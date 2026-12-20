package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// shippedWorker is the worker's pool as shipped (pool_max_conns=3, berite_worker) with its two queue workers' LISTEN
// holding two connections, so progress writes compete with the scan for the one left.
func shippedWorker(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["role"], cfg.MaxConns = "berite_worker", 3
	worker, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(worker.Close)
	for range 2 {
		listen, err := worker.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(listen.Release)
		if _, err := listen.Exec(ctx, "LISTEN berite_test_d71"); err != nil {
			t.Fatal(err)
		}
	}
	return worker
}

// watched is one poll of GET /v1/scans/{id}.
type watched struct {
	Status   string
	Progress *Progress
}

// runWatched runs job on the worker pool while it polls the scan through the api's Get every 50 ms, and returns
// every poll, the last one after the job returned.
func runWatched(t *testing.T, ctx context.Context, s *Service, worker *pgxpool.Pool, id int64, payload string) (polls []watched, err error) {
	t.Helper()
	get := func() watched {
		sid := strconv.FormatInt(id, 10)
		var w watched
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+sid, "id", sid).Body.Bytes(), &w)
		return w
	}
	ws := *s
	ws.Pool = worker
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- ws.RunJob(ctx, []byte(payload)) }()
	for {
		select {
		case err = <-done:
			return append(polls, get()), err
		case <-time.After(50 * time.Millisecond):
			// a retry shows the previous attempt's progress until its own first write
			if w := get(); w.Progress == nil || !w.Progress.UpdatedAt.Before(start) {
				polls = append(polls, w)
			}
		}
	}
}

// checkPolls: done never goes down or past total while the scan runs, and the scan ends with status and progress want.
func checkPolls(t *testing.T, what string, polls []watched, status string, want Progress) {
	t.Helper()
	last, prev := polls[len(polls)-1], 0
	for _, w := range polls {
		if w.Progress == nil {
			continue
		}
		if w.Progress.Done < prev || w.Progress.Done > w.Progress.Total {
			t.Errorf("%s: progress went %d → %+v", what, prev, *w.Progress)
		}
		prev = w.Progress.Done
	}
	if last.Status != status || last.Progress == nil || last.Progress.Total != want.Total || last.Progress.Done != want.Done ||
		!slices.Equal(last.Progress.Running, want.Running) || time.Since(last.Progress.UpdatedAt) > time.Minute {
		t.Errorf("%s: ended %s %+v, want %s %+v", what, last.Status, last.Progress, status, want)
	}
}

// TestProgressE2E with the shipped worker grants and pool: a path scan of a small fixture goes queued (progress
// null) → running with progress → done with 11 of 11; a scan failing in Trivy keeps 6 of 11 with Trivy running; its
// retry restarts at 0; an image scan ends 8 of 8 and a SARIF import 1 of 1. Needs DATABASE_URL, BERITE_VULNDB_DIR,
// Docker, the scanner images and alpine:3.22.
func TestProgressE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	worker := shippedWorker(t, ctx)
	app := filepath.Join(root, "app")
	os.Mkdir(app, 0o700)
	os.WriteFile(filepath.Join(app, "run.py"), []byte("import subprocess\nsubprocess.call(\"ls\", shell=True)\n"), 0o600)
	os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}}`), 0o600)
	os.WriteFile(filepath.Join(app, "package-lock.json"), []byte(`{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,
		"packages":{"":{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}},
		"node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}}}`), 0o600)
	newScan := func() (id int64) {
		if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, include_untracked) VALUES ($1, $2, true) RETURNING id", app, scanners).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	job := func(id int64) string { return fmt.Sprintf(`{"scan_id":%d}`, id) }

	id := newScan()
	var queued watched
	sid := strconv.FormatInt(id, 10)
	if json.Unmarshal(call(t, s.Get, "/v1/scans/"+sid, "id", sid).Body.Bytes(), &queued); queued.Status != "queued" || queued.Progress != nil {
		t.Errorf("queued scan: %+v, want progress null", queued)
	}
	polls, err := runWatched(t, ctx, s, worker, id, job(id))
	if err != nil {
		t.Fatalf("path scan: %v", err)
	}
	running := slices.IndexFunc(polls, func(w watched) bool {
		return w.Status == "running" && w.Progress != nil && w.Progress.Done < w.Progress.Total
	})
	if running < 0 {
		t.Errorf("path scan: never seen running with progress in %d polls", len(polls))
	}
	checkPolls(t, "path scan", polls, "done", Progress{Total: 11, Done: 11, Running: []string{}})

	// A failing check: the progress stays where it was. Bandit's argparse refuses Trivy's arguments: scanner_failed.
	id = newScan()
	s.Images["trivy"] = "berite-bandit:1.9.4-b2"
	polls, err = runWatched(t, ctx, s, worker, id, job(id))
	delete(s.Images, "trivy")
	if err == nil {
		t.Fatal("scan with a broken Trivy passed")
	}
	checkPolls(t, "failed scan", polls, "failed", Progress{Total: 11, Done: 6, Running: []string{"Trivy"}})
	// Its retry starts again at 0 (here it fails before the first check: no vuln DB). Both failures are final, so
	// the scan is put back to queued as a retryable failure leaves it.
	vulndb := s.VulnDB
	s.VulnDB = t.TempDir()
	requeue := func() { s.Pool.Exec(ctx, "UPDATE scan SET status = 'queued' WHERE id = $1", id) }
	requeue()
	polls, _ = runWatched(t, ctx, s, worker, id, job(id))
	s.VulnDB = vulndb
	checkPolls(t, "retry", polls, "failed", Progress{Total: 11, Done: 0, Running: []string{}})
	requeue()
	polls, err = runWatched(t, ctx, s, worker, id, job(id))
	if err != nil {
		t.Fatalf("second retry: %v", err)
	}
	checkPolls(t, "second retry", polls, "done", Progress{Total: 11, Done: 11, Running: []string{}})

	// Image scan: the 8 checks planned() names.
	ref := "berite-progress-test/" + strings.ToLower(randHex(4)) + ":app"
	repo, tag, _ := strings.Cut(ref, ":")
	dockerAPI(t, ctx, "POST", "/images/alpine:3.22/tag?repo="+url.QueryEscape(repo)+"&tag="+tag, nil, nil)
	t.Cleanup(func() {
		bg := context.Background()
		dockerAPI(t, bg, "DELETE", "/images/"+ref+"?noprune=1", nil, nil)
		s.Pool.Exec(bg, "DELETE FROM finding WHERE asset = $1", ref)
		s.Pool.Exec(bg, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)", ref)
		s.Pool.Exec(bg, "DELETE FROM scan WHERE path = $1", ref)
	})
	code, id := create(t, s, `{"image": "`+ref+`"}`)
	if code != 202 {
		t.Fatalf("image: create %d", code)
	}
	s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(id, 10)) // run here, not by a worker
	polls, err = runWatched(t, ctx, s, worker, id, job(id))
	if err != nil {
		t.Fatalf("image scan: %v", err)
	}
	checkPolls(t, "image scan", polls, "done", Progress{Total: 8, Done: 8, Running: []string{}})

	// SARIF import: one check.
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, type) VALUES ($1, 'import', 'import') RETURNING id`, app).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO import_result (scan_id, tool, rule_id, title, description, file, line, snippet, plain, severity,
		confidence, cwe, refs) VALUES ($1::bigint, 'Semgrep', 'r1', 'T', 'D', 'run.py', 2, 'x', md5($1::bigint::text), 'medium', '', '{}', '{}')`, id); err != nil {
		t.Fatal(err)
	}
	polls, err = runWatched(t, ctx, s, worker, id, fmt.Sprintf(`{"scan_id":%d,"tools":["Semgrep"]}`, id))
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	checkPolls(t, "import", polls, "done", Progress{Total: 1, Done: 1, Running: []string{}})
}
