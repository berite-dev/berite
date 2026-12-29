package scan

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/web"
)

// scanStatuses are the values scan.status can have.
var scanStatuses = []string{"queued", "running", "done", "failed", "canceled"}

// scansByStatus counts all scans; a status that has none is missing.
func (s *Service) scansByStatus(ctx context.Context) (map[string]int, error) {
	n := map[string]int{}
	rows, _ := s.Pool.Query(ctx, `SELECT status, count(*) FROM scan GROUP BY status`)
	var status string
	var count int
	_, err := pgx.ForEachRow(rows, []any{&status, &count}, func() error { n[status] = count; return nil })
	return n, err
}

// workerReport is what the worker last wrote about itself and the vulnerability data; nil = not known.
type workerReport struct {
	seen, vulnDB     *time.Time // vulnDB: the last complete dbupdate
	vulnDBMaxSeconds *int64     // BERITE_VULNDB_MAX_AGE
}

func (s *Service) workerReport(ctx context.Context) (r workerReport, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT (SELECT max(seen_at) FROM git_provider), (SELECT data_at FROM vulndb_state), (SELECT max_age_seconds FROM vulndb_state)`).
		Scan(&r.seen, &r.vulnDB, &r.vulnDBMaxSeconds)
	return r, err
}

// Metrics handles GET /metrics: totals in Prometheus' text format 0.0.4. Label values come only from the lists in the
// code, so no name, path or address can get in. It runs in the counts' slot: scrapes take no further connection, and
// ones that ask at the same time share one answer.
func (s *Service) Metrics(w http.ResponseWriter, r *http.Request) {
	asked := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), countsTimeout)
	defer cancel()
	var text []byte
	err := inSlot(ctx, countsSlot, func(ctx context.Context) (err error) {
		if s.scraped.at.Before(asked) { // else another scrape read them while this one waited
			if text, err = s.metrics(ctx); err != nil {
				return err
			}
			s.scraped.at, s.scraped.text = time.Now(), text
		}
		text = s.scraped.text
		return nil
	})
	if r.Context().Err() != nil {
		return // nobody to answer
	}
	if err != nil {
		slog.Error("metrics", "err", err)
		web.JSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the database didn't answer"})
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(text)
}

// metrics is Metrics' whole answer, or an error: never a part of it. A number that isn't known is left out, because 0
// would be a wrong one.
func (s *Service) metrics(ctx context.Context) ([]byte, error) {
	problems, err := s.openProblems(ctx)
	if err != nil {
		return nil, err
	}
	scans, err := s.scansByStatus(ctx)
	if err != nil {
		return nil, err
	}
	worker, err := s.workerReport(ctx)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	gauge := func(name, help string) { fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %[1]s gauge\n", name, help) }
	gauge("berite_build_info", "The version of Berite that answers, always 1.")
	fmt.Fprintf(&b, "berite_build_info{version=%q} 1\n", s.Tool.Version)
	gauge("berite_open_problems", "Open problems by kind and highest severity, counted as in the app.")
	for _, kind := range Kinds {
		for _, severity := range severities {
			fmt.Fprintf(&b, "berite_open_problems{kind=%q,severity=%q} %d\n", kind, severity, problems[problemGroup{kind, severity}])
		}
	}
	// a gauge: scans are never deleted, but each leaves queued and running again
	gauge("berite_scans", "Scans by status, all since the install.")
	for _, status := range scanStatuses {
		fmt.Fprintf(&b, "berite_scans{status=%q} %d\n", status, scans[status])
	}
	if worker.seen != nil {
		gauge("berite_worker_last_seen_timestamp_seconds", "When the worker last gave a sign of life, which it does every 30 seconds.")
		fmt.Fprintf(&b, "berite_worker_last_seen_timestamp_seconds %d\n", worker.seen.Unix())
	}
	if worker.vulnDB != nil {
		gauge("berite_vulndb_updated_timestamp_seconds", "When the vulnerability data was last updated completely.")
		fmt.Fprintf(&b, "berite_vulndb_updated_timestamp_seconds %d\n", worker.vulnDB.Unix())
	}
	if worker.vulnDBMaxSeconds != nil {
		gauge("berite_vulndb_max_age_seconds", "How old the vulnerability data may be before scans fail.")
		fmt.Fprintf(&b, "berite_vulndb_max_age_seconds %d\n", *worker.vulnDBMaxSeconds)
	}
	return b.Bytes(), nil
}
