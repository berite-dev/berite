package scan

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestRunJobFinished: the queue may deliver a job again after its scan ended (the worker died before deleting it).
// A done or failed scan's job then does nothing: a re-run import would see no staged result and mark every finding
// of a newer import fixed. A scan still running (its worker crashed) is run again.
func TestRunJobFinished(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	owner := s.Pool
	app := filepath.Join(root, "app")
	os.Mkdir(app, 0o700)
	api, worker := rolePool(t, ctx, "berite_api"), rolePool(t, ctx, "berite_worker")
	t.Cleanup(func() {
		owner.Exec(t.Context(), `DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1)`, root+"/%")
	})
	sarif, err := os.ReadFile("testdata/codeql.sarif")
	if err != nil {
		t.Fatal(err)
	}
	// stage stages an import as berite_api and takes its job off the queue, as the worker would.
	stage := func() (int64, []byte) {
		t.Helper()
		as := *s
		as.Pool = api
		code, b := req(as.Import, "POST", "/v1/imports?path=app", string(sarif), map[string]string{"Content-Type": "application/sarif+json"})
		if code != http.StatusAccepted {
			t.Fatalf("import: %d %s", code, b)
		}
		var out struct{ ID int64 }
		json.Unmarshal(b, &out)
		var payload []byte
		if err := owner.QueryRow(ctx, `DELETE FROM job WHERE payload->>'scan_id' = $1 RETURNING payload`, strconv.FormatInt(out.ID, 10)).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		return out.ID, payload
	}
	ws := *s
	ws.Pool = worker
	state := func(id int64) (status string, finished time.Time) {
		owner.QueryRow(ctx, "SELECT status, coalesce(finished_at, 'epoch') FROM scan WHERE id = $1", id).Scan(&status, &finished)
		return
	}
	open := func() (n int) {
		owner.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = $1 AND status = 'open'", app).Scan(&n)
		return n
	}

	// A scan still running when its worker crashed is run again by the redelivered job.
	old, oldJob := stage()
	owner.Exec(ctx, "UPDATE scan SET status = 'running', started_at = now() WHERE id = $1", old)
	if err := ws.RunJob(ctx, oldJob); err != nil {
		t.Fatal(err)
	}
	if st, _ := state(old); st != "done" || open() != 3 {
		t.Fatalf("crashed scan's retry: %s, %d open", st, open())
	}
	// A newer import of the same results, then the old job again: nothing runs, nothing is fixed.
	newer, newerJob := stage()
	if err := ws.RunJob(ctx, newerJob); err != nil {
		t.Fatal(err)
	}
	_, at := state(old)
	if err := ws.RunJob(ctx, oldJob); err != nil {
		t.Errorf("done scan's job again: %v", err)
	}
	if st, again := state(old); st != "done" || !again.Equal(at) || open() != 3 {
		t.Errorf("done scan ran again: %s, finished %v then %v, %d open", st, at, again, open())
	}
	// A failed scan's job again: it stays failed with its error.
	owner.Exec(ctx, "UPDATE scan SET status = 'failed', error = 'scanner_failed' WHERE id = $1", newer)
	if err := ws.RunJob(ctx, newerJob); err != nil {
		t.Errorf("failed scan's job again: %v", err)
	}
	var errText string
	owner.QueryRow(ctx, "SELECT error FROM scan WHERE id = $1", newer).Scan(&errText)
	if st, _ := state(newer); st != "failed" || errText != "scanner_failed" || open() != 3 {
		t.Errorf("failed scan ran again: %s %q, %d open", st, errText, open())
	}
}
