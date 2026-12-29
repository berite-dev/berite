// Package queue is a Postgres job queue: FOR UPDATE SKIP LOCKED to claim, LISTEN/NOTIFY to wake.
// The worker sleeps until a NOTIFY or the next due retry/lease expiry; it never polls an idle table.
package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const channel = "berite_job"

// Handler runs one job. Delivery is at-least-once, so handlers must be idempotent.
type Handler func(ctx context.Context, payload []byte) error

// ErrNoRetry in a handler error's chain dead-letters the job at once: a deterministic failure a retry cannot fix.
var ErrNoRetry = errors.New("not retried")

// Recover, deferred with the deferring function's named error, turns a panic into an ErrNoRetry error (the same
// input panics again) and logs its stack once. runOne defers it for every handler, so a bug never kills the worker.
func Recover(err *error) {
	if r := recover(); r != nil {
		slog.Error("job panicked", "panic", r, "stack", string(debug.Stack()))
		*err = fmt.Errorf("%w: panic: %v", ErrNoRetry, r)
	}
}

type lastAttemptKey struct{}

// LastAttempt reports whether a failure of the handler run under ctx is final (no retry follows).
func LastAttempt(ctx context.Context) bool {
	last, _ := ctx.Value(lastAttemptKey{}).(bool)
	return last
}

// Enqueue inserts a job inside tx; the NOTIFY is delivered only if tx commits (transactional outbox).
func Enqueue(ctx context.Context, tx pgx.Tx, kind string, payload any) error {
	return EnqueueTries(ctx, tx, kind, payload, 3)
}

// EnqueueOnce is Enqueue for a job that must not run twice: one attempt, no retry, no re-claim after its worker died.
// The limit is set in the INSERT: the api role may only INSERT into job.
func EnqueueOnce(ctx context.Context, tx pgx.Tx, kind string, payload any) error {
	return EnqueueTries(ctx, tx, kind, payload, 1)
}

// EnqueueTries is Enqueue with its own number of attempts, 1 to 10 (the table's CHECK).
func EnqueueTries(ctx context.Context, tx pgx.Tx, kind string, payload any, tries int) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "INSERT INTO job (kind, payload, max_attempts) VALUES ($1, $2, $3)", kind, b, tries)
	if err == nil {
		_, err = tx.Exec(ctx, "SELECT pg_notify($1, '')", channel)
	}
	return err
}

// Worker claims and runs jobs one at a time, only of the kinds it has a handler for: two workers with disjoint
// handlers (scans and AI calls) share the table without waiting for each other.
// shortcut: one job at a time and one worker per database (docs/run/prerequisites.md), until scans must run in parallel.
type Worker struct {
	Pool     *pgxpool.Pool
	Handlers map[string]Handler
	Lease    time.Duration // the handler's timeout; its job stays invisible to other workers a minute longer
}

func (w *Worker) kinds() []string { return slices.Collect(maps.Keys(w.Handlers)) }

// Run blocks until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) {
	for {
		err := w.listen(ctx)
		if ctx.Err() != nil {
			return
		}
		slog.Error("worker: listen failed, retrying in 5s", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (w *Worker) listen(ctx context.Context) error {
	conn, err := w.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "LISTEN "+channel); err != nil {
		return err
	}
	for {
		for {
			ran, err := w.runOne(ctx)
			if err != nil {
				return err
			}
			if !ran {
				break
			}
		}
		wait, err := w.nextWake(ctx)
		if err != nil {
			return err
		}
		wctx, cancel := ctx, context.CancelFunc(func() {})
		if wait >= 0 {
			wctx, cancel = context.WithTimeout(ctx, wait)
		}
		_, err = conn.Conn().WaitForNotification(wctx)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil && !errors.Is(err, context.DeadlineExceeded) && !pgconnTimeout(err) {
			return err
		}
	}
}

// nextWake returns how long until the earliest pending job becomes claimable, or -1 if there is none.
func (w *Worker) nextWake(ctx context.Context) (time.Duration, error) {
	var secs *float64
	err := w.Pool.QueryRow(ctx, `SELECT EXTRACT(EPOCH FROM min(greatest(run_at, coalesce(locked_until, run_at))) - now())
		FROM job WHERE attempts < max_attempts AND kind = ANY($1)`, w.kinds()).Scan(&secs)
	if err != nil || secs == nil {
		return -1, err
	}
	return max(time.Duration(*secs*float64(time.Second)), 0) + 100*time.Millisecond, nil
}

// maxPayload bounds the job payload a claim loads: the api role writes payloads, and the worker has 64 MiB. Berite's
// own are ids and short names (at most a few KiB).
const maxPayload = 64 << 10

// runOne claims one due job, runs it and records the outcome. ran=false means nothing was due. A job whose payload says
// scheduled goes last: 100 registry lines of a slow registry would hold up everybody's scans for most of a day.
func (w *Worker) runOne(ctx context.Context) (ran bool, err error) {
	var (
		id                 int64
		kind               string
		payload            []byte
		attempts, maxTries int
	)
	err = w.Pool.QueryRow(ctx, `UPDATE job SET attempts = attempts + 1, locked_until = now() + make_interval(secs => $1)
		WHERE id = (SELECT id FROM job
			WHERE attempts < max_attempts AND run_at <= now() AND (locked_until IS NULL OR locked_until < now()) AND kind = ANY($2)
			ORDER BY coalesce(payload->>'scheduled', '') = 'true', run_at, id FOR UPDATE SKIP LOCKED LIMIT 1)
		RETURNING id, kind, CASE WHEN octet_length(payload::text) <= $3 THEN payload END, attempts, max_attempts`,
		(w.Lease+time.Minute).Seconds(), w.kinds(), maxPayload).Scan(&id, &kind, &payload, &attempts, &maxTries)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	h := w.Handlers[kind]
	switch {
	case payload == nil: // payload is NOT NULL: the claim left it out
		err = fmt.Errorf("%w: the job's payload is over %d KiB", ErrNoRetry, maxPayload>>10)
	case h == nil:
		err = fmt.Errorf("no handler for job kind %q", kind)
	default:
		hctx, cancel := context.WithTimeout(context.WithValue(ctx, lastAttemptKey{}, attempts >= maxTries), w.Lease)
		err = func() (err error) {
			defer Recover(&err)
			return h(hctx, payload)
		}()
		cancel()
	}
	// Record the outcome even if ctx is being cancelled, so the lease is not left dangling.
	octx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err == nil {
		_, err = w.Pool.Exec(octx, "DELETE FROM job WHERE id = $1", id)
		return true, err
	}
	slog.Error("job failed", "id", id, "kind", kind, "attempt", attempts, "max", maxTries, "err", err)
	backoff := retryDelay(attempts)
	_, uerr := w.Pool.Exec(octx, `UPDATE job SET locked_until = NULL, last_error = $2, run_at = now() + make_interval(secs => $3),
		attempts = CASE WHEN $4 THEN max_attempts ELSE attempts END
		WHERE id = $1`, id, truncate(err.Error(), 1000), backoff.Seconds(), errors.Is(err, ErrNoRetry))
	return true, uerr
}

// retryDelay is the wait before retry n: 30s, 60s, 120s… up to about 4 h; the shift is clamped so a bad row can't
// make it negative or overflow.
func retryDelay(attempts int) time.Duration {
	return time.Duration(30<<(min(max(attempts, 1), 10)-1)) * time.Second
}

func truncate(s string, n int) string {
	return strings.ToValidUTF8(s[:min(len(s), n)], "") // Postgres refuses a split rune, or a file's name that is no UTF-8
}

func pgconnTimeout(err error) bool {
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}
