package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCancelSummary: a canceled PR/MR scan's commit status is error "scan canceled".
func TestCancelSummary(t *testing.T) {
	state, desc, body, err := (&Service{}).summary(context.Background(), 7, "canceled", new("canceled"), "0123456789abcdef", "")
	if err != nil || state != "error" || desc != "Berite scan canceled" || body == "" {
		t.Errorf("summary: %q %q %q %v", state, desc, body, err)
	}
}

// TestCancelE2E with the shipped grants (api cancels, worker runs): a queued scan is canceled at once and its job
// never runs; twice → 409, unknown → 404, a done scan → 409; a cancel racing the worker's claim always ends canceled; a
// running scan stops within 15 s, writes no finding, leaves no sandbox and no scan dir, keeps its last progress and is
// not retried; GET /v1/scans?status=canceled lists it. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the images.
func TestCancelE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	owner := s.Pool
	api, worker := rolePool(t, ctx, "berite_api"), shippedWorker(t, ctx)
	t.Cleanup(func() {
		owner.Exec(context.Background(), `DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1)`, root+"/%")
	})
	app := filepath.Join(root, "app")
	os.Mkdir(app, 0o700)
	os.WriteFile(filepath.Join(app, "run.py"), []byte("import subprocess\nsubprocess.call(\"ls\", shell=True)\n"), 0o600)
	os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}}`), 0o600)
	os.WriteFile(filepath.Join(app, "package-lock.json"), []byte(`{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,
		"packages":{"":{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}},
		"node_modules/lodash":{"version":"4.17.15"}}}`), 0o600)
	s.Root = root
	enqueue := func() int64 { // as the api does it: scan + job
		id, err := s.enqueue(ctx, owner, app, scanners, true, nil, nil, nil, nil, nil, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	cancel := func(id int64) (int, scanRow) { // POST /v1/scans/{id}/cancel as berite_api
		as := *s
		as.Pool = api
		sid := strconv.FormatInt(id, 10)
		code, b := req(as.Cancel, "POST", "/v1/scans/"+sid+"/cancel", "", nil, "id", sid)
		var sc scanRow
		json.Unmarshal(b, &sc)
		return code, sc
	}
	get := func(id int64) (sc scanRow) {
		sid := strconv.FormatInt(id, 10)
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+sid, "id", sid).Body.Bytes(), &sc)
		return sc
	}
	job := func(id int64) []byte { return fmt.Appendf(nil, `{"scan_id":%d}`, id) }
	ws := *s
	ws.Pool = worker
	findings := func() (n int) {
		owner.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = $1", app).Scan(&n)
		return n
	}

	// Queued: canceled at once; the worker drops its job without running it.
	id := enqueue()
	code, sc := cancel(id)
	if code != http.StatusAccepted || sc.Status != "canceled" || sc.Error == nil || *sc.Error != "canceled" || sc.FinishedAt == nil {
		t.Fatalf("cancel queued: %d %+v", code, sc)
	}
	if code, _ := cancel(id); code != http.StatusConflict {
		t.Errorf("cancel twice: %d, want 409", code)
	}
	if code, _ := cancel(1 << 50); code != http.StatusNotFound {
		t.Errorf("cancel unknown: %d, want 404", code)
	}
	if err := ws.RunJob(ctx, job(id)); err != nil {
		t.Errorf("job of a canceled scan: %v", err)
	}
	if sc := get(id); sc.Status != "canceled" || sc.StartedAt != nil || string(sc.Progress) != "null" {
		t.Errorf("canceled scan ran: %+v", sc)
	}
	var list struct{ Scans []scanRow }
	json.Unmarshal(call(t, s.List, "/v1/scans?status=canceled").Body.Bytes(), &list)
	if len(list.Scans) == 0 || list.Scans[0].ID != id || slices.ContainsFunc(list.Scans, func(r scanRow) bool { return r.Status != "canceled" }) {
		t.Errorf("?status=canceled: %+v", list.Scans)
	}

	// Canceled while its retry is pending (a worker restart failed the attempt, back to queued with error,
	// its files left): the dropped job removes the scan dir like a running cancel does
	id = enqueue()
	dir := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(id, 10))
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "sbom.cdx.json"), []byte("{}"), 0o600)
	owner.Exec(ctx, "UPDATE scan SET error = 'worker restarted' WHERE id = $1", id)
	owner.Exec(ctx, `INSERT INTO import_result VALUES ($1, 't', 'r', 't', 'd', 'f', 1, 's', 'p', 'low', 'low', '{}', '{}')`, id)
	if code, _ := cancel(id); code != http.StatusAccepted {
		t.Errorf("cancel pending retry: %d", code)
	}
	if err := ws.RunJob(ctx, job(id)); err != nil {
		t.Errorf("job of a canceled retry: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("canceled retry's scan dir kept: %v", err)
	}
	if n := -1; owner.QueryRow(ctx, "SELECT count(*) FROM import_result WHERE scan_id = $1", id).Scan(&n) != nil || n != 0 {
		t.Errorf("canceled retry's staged rows kept: %d", n)
	}

	// A cancel racing the worker's claim: 202 always ends canceled (here the scan fails at once: no vuln DB).
	vulndb := s.VulnDB
	ws.VulnDB = t.TempDir()
	for i := range 6 {
		id := enqueue()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); ws.RunJob(ctx, job(id)) }()
		if i%2 == 1 {
			time.Sleep(time.Duration(i) * time.Millisecond)
		}
		code, _ := cancel(id)
		wg.Wait()
		sc := get(id)
		if code == http.StatusAccepted && sc.Status != "canceled" || code == http.StatusConflict && sc.Status != "failed" || code != 202 && code != 409 {
			t.Errorf("race %d: cancel %d, scan %s %v", i, code, sc.Status, sc.Error)
		}
	}
	ws.VulnDB = vulndb

	// A done scan can't be canceled.
	id = enqueue()
	if err := ws.RunJob(ctx, job(id)); err != nil {
		t.Fatal(err)
	}
	if code, _ := cancel(id); code != http.StatusConflict || get(id).Status != "done" {
		t.Errorf("cancel done: %d", code)
	}
	before := findings()

	// Running: canceled within 15 s while Grype runs; nothing written, nothing left behind, not retried.
	owner.Exec(ctx, "DELETE FROM finding WHERE asset = $1", app) // a fresh asset: any finding would come from the canceled scan
	id = enqueue()
	done := make(chan error, 1)
	go func() { done <- ws.RunJob(ctx, job(id)) }()
	var at time.Time
	for at.IsZero() {
		if p := get(id).Progress; p != nil && strings.Contains(string(p), `"Grype"`) {
			code, _ := cancel(id)
			if code != http.StatusAccepted {
				t.Fatalf("cancel running: %d", code)
			}
			at = time.Now()
		}
		time.Sleep(20 * time.Millisecond)
	}
	err := <-done
	took := time.Since(at)
	sc = get(id)
	var p Progress
	json.Unmarshal(sc.Progress, &p)
	if err != nil || sc.Status != "canceled" || sc.Error == nil || *sc.Error != "canceled" || sc.FinishedAt == nil || took > 15*time.Second {
		t.Errorf("cancel running: %v, %+v after %s", err, sc, took)
	}
	if p.Total != 11 || p.Done < 3 || p.Done >= 11 { // a path scan's 11 steps (TestPlanned)
		t.Errorf("canceled scan's progress %s, want its last value", sc.Progress)
	}
	if n := findings(); n != 0 {
		t.Errorf("canceled scan wrote %d findings (before: %d)", n, before)
	}
	var left []any
	dockerAPI(t, ctx, "GET", `/containers/json?all=1&filters={"label":["io.berite.worker=`+s.Docker.Labels()["io.berite.worker"]+`"]}`, nil, &left)
	if len(left) != 0 {
		t.Errorf("%d sandboxes left", len(left))
	}
	if _, err := os.Stat(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(id, 10))); !os.IsNotExist(err) {
		t.Errorf("scan dir left: %v", err)
	}
	// err == nil above: the queue deletes the job, so a canceled scan is never retried.
	t.Logf("running scan canceled in %s at %d of %d", took.Round(time.Millisecond), p.Done, p.Total)
}
