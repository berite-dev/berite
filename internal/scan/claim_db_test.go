package scan

import (
	"context"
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
// of a newer import fixed. A scan still running (its worker crashed) is run again. A done PR/MR scan posts its feedback
// again: the worker may have died before it did.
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

	// A done PR scan's job again (its worker died before the feedback): it posts the status and the comment.
	_, _, gt, err := NewGitHosts(envOf("BERITE_GITEA_URL", "https://gitea.test"))
	if err != nil {
		t.Fatal(err)
	}
	project, token := "bt"+randHex(4)+"/app", "fake-"+randHex(16)
	f := fakeForge(t, "gitea", token, project, 7)
	ws.Gitea = gt
	ws.Gitea.API, ws.Gitea.Token = f.URL+"/api/v1", token
	var repoID, pr int64
	if err := owner.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ('gitea', $1) RETURNING id`, "https://gitea.test/"+project).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		owner.Exec(context.Background(), `DELETE FROM scan WHERE repo_id = $1`, repoID)
		owner.Exec(context.Background(), `DELETE FROM repo WHERE id = $1`, repoID)
	})
	sha := randHex(20)
	if err := owner.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status, finished_at) VALUES ($1, $2, $3, $4, $4, 7, 'done', now())
		RETURNING id`, root+"/pr", scanners, repoID, sha).Scan(&pr); err != nil {
		t.Fatal(err)
	}
	if err := ws.RunJob(ctx, []byte(`{"scan_id":`+strconv.FormatInt(pr, 10)+`}`)); err != nil {
		t.Errorf("done PR scan's job again: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.statuses) != 1 || f.statuses[0]["state"] != "success" || f.creates != 1 {
		t.Errorf("done PR scan's job again: statuses %v, %d comments", f.statuses, f.creates)
	}
}

// TestRunJobEndedMeanwhile: when the scan ended while an attempt still ran (its lease ran out and another attempt
// finished it), the attempt's failure leaves the ended scan as it is. A trigger marks the scan done at the attempt's
// first progress write; the attempt then fails on its path.
func TestRunJobEndedMeanwhile(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	var id int64
	if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner) VALUES ($1, $2) RETURNING id", filepath.Join(root, "gone"), scanners).Scan(&id); err != nil {
		t.Fatal(err)
	}
	fn := "test_scan_ends_" + randHex(4)
	for _, q := range []string{
		`CREATE FUNCTION ` + fn + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			UPDATE scan SET status = 'done', finished_at = now() WHERE id = NEW.id AND status = 'running'; RETURN NULL; END $$`,
		`CREATE TRIGGER ` + fn + ` AFTER UPDATE OF progress ON scan FOR EACH ROW WHEN (NEW.id = ` + strconv.FormatInt(id, 10) + `) EXECUTE FUNCTION ` + fn + `()`,
	} {
		if _, err := s.Pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		s.Pool.Exec(context.Background(), `DROP TRIGGER `+fn+` ON scan`)
		s.Pool.Exec(context.Background(), `DROP FUNCTION `+fn+`()`)
	})
	if err := s.RunJob(ctx, []byte(`{"scan_id":`+strconv.FormatInt(id, 10)+`}`)); err != nil {
		t.Errorf("RunJob: %v, want nil (the scan already ended)", err)
	}
	var status string
	var class *string
	if err := s.Pool.QueryRow(ctx, "SELECT status, error FROM scan WHERE id = $1", id).Scan(&status, &class); err != nil || status != "done" || class != nil {
		t.Errorf("scan %s (error %v), want done with no error: %v", status, deref(class), err)
	}
}
