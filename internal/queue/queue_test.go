package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/db"
)

// Needs a throwaway Postgres; skipped when DATABASE_URL is unset.
func TestWorker(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	pool.Exec(ctx, "DELETE FROM job WHERE kind LIKE 'test.%'")

	done := make(chan string, 4)
	fail := func(ctx context.Context, _ []byte) error {
		done <- fmt.Sprint("fail last=", LastAttempt(ctx))
		return errors.New("boom")
	}
	w := &Worker{Pool: pool, Lease: time.Minute, Handlers: map[string]Handler{
		"test.ok":   func(_ context.Context, p []byte) error { done <- string(p); return nil },
		"test.fail": fail,
		"test.last": fail,
		"test.final": func(context.Context, []byte) error {
			done <- "final"
			return fmt.Errorf("%w: deterministic", ErrNoRetry)
		},
	}}
	wctx, stop := context.WithCancel(ctx)
	go w.Run(wctx)
	defer stop()
	time.Sleep(200 * time.Millisecond) // let it LISTEN and go idle; the jobs below must wake it via NOTIFY

	for _, kind := range []string{"test.ok", "test.fail", "test.final"} {
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return Enqueue(ctx, tx, kind, map[string]int{"n": 1}) }); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `WITH j AS (INSERT INTO job (kind, payload, attempts) VALUES ('test.last', '{}', 2))
		SELECT pg_notify($1, '')`, channel); err != nil { // one attempt left (max_attempts 3)
		t.Fatal(err)
	}
	for _, want := range []string{`{"n": 1}`, "fail last=false", "final", "fail last=true"} {
		select {
		case got := <-done:
			if got != want {
				t.Fatalf("handler got %q, want %q", got, want)
			}
		case <-ctx.Done():
			t.Fatal("job not picked up: NOTIFY did not wake the worker")
		}
	}
	time.Sleep(200 * time.Millisecond)
	var okLeft, failAttempts int
	var lastErr string
	var retryIn float64
	pool.QueryRow(ctx, "SELECT count(*) FROM job WHERE kind = 'test.ok'").Scan(&okLeft)
	pool.QueryRow(ctx, `SELECT attempts, last_error, EXTRACT(EPOCH FROM run_at - now()) FROM job WHERE kind = 'test.fail'`).
		Scan(&failAttempts, &lastErr, &retryIn)
	if okLeft != 0 {
		t.Error("successful job not deleted")
	}
	if failAttempts != 1 || lastErr != "boom" || retryIn < 20 {
		t.Errorf("failed job: attempts=%d err=%q retry in %.0fs", failAttempts, lastErr, retryIn)
	}
	finalLeft := -1
	pool.QueryRow(ctx, "SELECT max_attempts - attempts FROM job WHERE kind = 'test.final'").Scan(&finalLeft)
	if finalLeft != 0 {
		t.Errorf("ErrNoRetry job: %d attempts left, want 0", finalLeft)
	}
	pool.Exec(ctx, "DELETE FROM job WHERE kind LIKE 'test.%'")
}

// A handler that panics fails its job for good (the same input panics again) and frees its lease; the worker lives
// on and runs the next job.
func TestWorkerPanic(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(context.Background(), "DELETE FROM job WHERE kind LIKE 'test.panic%'")
	ran := make(chan struct{}, 1)
	w := &Worker{Pool: pool, Lease: time.Minute, Handlers: map[string]Handler{
		"test.panic":      func(context.Context, []byte) error { var m map[string]int; m["x"] = 1; return nil },
		"test.panic.next": func(context.Context, []byte) error { ran <- struct{}{}; return nil },
	}}
	// run_at in the past: the panicking job is claimed first
	if _, err := pool.Exec(ctx, `INSERT INTO job (kind, payload, run_at) VALUES ('test.panic', '{}', now() - interval '1 year'),
		('test.panic.next', '{}', now() - interval '1 day')`); err != nil {
		t.Fatal(err)
	}
	wctx, stop := context.WithCancel(ctx)
	defer stop()
	go w.Run(wctx)
	select {
	case <-ran:
	case <-ctx.Done():
		t.Fatal("the job after the panic never ran")
	}
	var left int
	var leased bool
	var lastErr string
	if err := pool.QueryRow(ctx, "SELECT max_attempts - attempts, locked_until IS NOT NULL, last_error FROM job WHERE kind = 'test.panic'").
		Scan(&left, &leased, &lastErr); err != nil {
		t.Fatal(err)
	}
	if left != 0 || leased || !strings.Contains(lastErr, "panic: assignment to entry in nil map") {
		t.Errorf("panicked job: %d attempts left, leased %v, last_error %q; want 0, false, the panic", left, leased, lastErr)
	}
}

// The retry wait stays between 30 s and about 4 h for any attempts value a row could hold.
func TestRetryDelay(t *testing.T) {
	for _, n := range []int{math.MinInt, -1, 0, 1, 2, 3, 10, 11, 63, 64, 1000, math.MaxInt} {
		if d := retryDelay(n); d < 30*time.Second || d > 8*time.Hour {
			t.Errorf("retryDelay(%d) = %s", n, d)
		}
	}
	if retryDelay(1) != 30*time.Second || retryDelay(3) != 120*time.Second {
		t.Errorf("retryDelay(1), (3) = %s, %s; want 30s, 2m", retryDelay(1), retryDelay(3))
	}
}

// A claimed job stays leased past its handler's timeout, so the handler's cleanup ends before the job can be
// claimed again.
func TestLeaseOutlivesHandler(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(context.Background(), "DELETE FROM job WHERE kind = 'test.lease'")
	// run_at a year ago: claimed before any other due job in the DB
	if _, err := pool.Exec(ctx, `INSERT INTO job (kind, payload, run_at) VALUES ('test.lease', '{}', now() - interval '1 year')`); err != nil {
		t.Fatal(err)
	}
	var deadline, leased time.Time
	w := &Worker{Pool: pool, Lease: 5 * time.Second, Handlers: map[string]Handler{"test.lease": func(ctx context.Context, _ []byte) error {
		deadline, _ = ctx.Deadline()
		return pool.QueryRow(ctx, "SELECT locked_until FROM job WHERE kind = 'test.lease'").Scan(&leased)
	}}}
	if ran, err := w.runOne(ctx); !ran || err != nil {
		t.Fatalf("runOne: ran %v, %v", ran, err)
	}
	if margin := leased.Sub(deadline); margin < 30*time.Second {
		t.Errorf("job leased until %s after the handler's timeout, want at least 30s", margin.Round(time.Millisecond))
	}
}

// A worker claims only the kinds it has handlers for, so the AI worker never takes a scan job and the other way round.
func TestWorkerKinds(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(context.Background(), "DELETE FROM job WHERE kind = 'test.other'")
	if _, err := pool.Exec(ctx, `INSERT INTO job (kind, payload, run_at) VALUES ('test.other', '{}', now() - interval '1 year')`); err != nil {
		t.Fatal(err)
	}
	w := &Worker{Pool: pool, Lease: time.Second, Handlers: map[string]Handler{"test.mine": func(context.Context, []byte) error { return nil }}}
	if ran, err := w.runOne(ctx); ran || err != nil {
		t.Fatalf("runOne took another kind's job: ran %v, %v", ran, err)
	}
	if wait, err := w.nextWake(ctx); err != nil || wait != -1 {
		t.Errorf("nextWake = %s, %v; want -1: another kind's due job must not wake it", wait, err)
	}
}

// Each Worker holds a pool connection for LISTEN, so n workers sharing a pool need n+1 connections: the worker's
// two (scans, AI calls) hang on its first job with pool_max_conns=2 and run it with 3, the floor cmd/berite checks.
func TestWorkersPoolSize(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	owner, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := db.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	purge := func() { owner.Exec(context.Background(), "DELETE FROM job WHERE kind LIKE 'test.pool.%'") }
	defer purge()
	for _, conns := range []int32{2, 3} {
		purge()
		cfg, err := pgxpool.ParseConfig(url)
		if err != nil {
			t.Fatal(err)
		}
		cfg.MaxConns = conns
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		ran := make(chan string, 2)
		wctx, stop := context.WithCancel(ctx)
		for _, kind := range []string{"test.pool.scan", "test.pool.ai"} {
			w := &Worker{Pool: pool, Lease: time.Minute, Handlers: map[string]Handler{kind: func(context.Context, []byte) error { ran <- kind; return nil }}}
			go w.Run(wctx)
		}
		time.Sleep(300 * time.Millisecond) // both LISTEN and go idle; the job below must wake them via NOTIFY
		if err := pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error { return Enqueue(ctx, tx, "test.pool.scan", struct{}{}) }); err != nil {
			t.Fatal(err)
		}
		var got string
		select {
		case got = <-ran:
		case <-time.After(2 * time.Second):
		}
		stop()
		pool.Close() // waits for both workers to release their connections
		if want := conns >= 3; (got != "") != want {
			t.Errorf("pool_max_conns=%d: due job ran %v (%q), want %v", conns, got != "", got, want)
		}
	}
}

// A payload over maxPayload (only the api role could write one) is never loaded: the claim leaves it out and the job
// fails for good without its handler; a payload at the cap runs.
func TestWorkerPayloadCap(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(context.Background(), "DELETE FROM job WHERE kind LIKE 'test.cap%'")
	var got []int
	w := &Worker{Pool: pool, Lease: time.Minute, Handlers: map[string]Handler{
		"test.cap": func(_ context.Context, p []byte) error { got = append(got, len(p)); return nil },
	}}
	// {"p": "x…"} is 9 bytes as jsonb text around the string
	if _, err := pool.Exec(ctx, `INSERT INTO job (kind, payload, run_at) VALUES ('test.cap', jsonb_build_object('p', repeat('x', $1::int - 9)), now() - interval '2 day'),
		('test.cap', jsonb_build_object('p', repeat('x', $1::int - 8)), now() - interval '1 day')`, maxPayload); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if ran, err := w.runOne(ctx); !ran || err != nil {
			t.Fatalf("runOne: %v %v", ran, err)
		}
	}
	var left int
	var lastErr string
	if err := pool.QueryRow(ctx, "SELECT max_attempts - attempts, last_error FROM job WHERE kind = 'test.cap'").Scan(&left, &lastErr); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != maxPayload || left != 0 || lastErr != "not retried: the job's payload is over 64 KiB" {
		t.Errorf("handler got %v; over-cap job: %d attempts left, last_error %q", got, left, lastErr)
	}
}

// A scheduled job waits for every other due one, however long it has been due.
func TestScheduledLast(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	pool.Exec(ctx, "DELETE FROM job WHERE kind LIKE 'test.%'")
	for _, p := range []map[string]any{{"n": 1, "scheduled": true}, {"n": 2, "scheduled": true}, {"n": 3, "scheduled": false}, {"n": 4}} {
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return Enqueue(ctx, tx, "test.order", p) }); err != nil {
			t.Fatal(err)
		}
	}
	got := ""
	w := &Worker{Pool: pool, Lease: time.Minute, Handlers: map[string]Handler{"test.order": func(_ context.Context, p []byte) error {
		var j struct{ N int }
		json.Unmarshal(p, &j)
		got += fmt.Sprint(j.N)
		return nil
	}}}
	for range 4 {
		if ran, err := w.runOne(ctx); !ran || err != nil {
			t.Fatal(ran, err)
		}
	}
	if got != "3412" {
		t.Errorf("order %s, want 3412", got)
	}
}

// An error that quotes a file name of a scanned image is stored whatever bytes it has: else the job's end is lost.
func TestTruncate(t *testing.T) {
	for in, want := range map[string]string{"a\xffb": "ab", "abcdé": "abcd", "abc": "abc"} {
		if got := truncate(in, 5); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
