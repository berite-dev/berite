package scan

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// TestSavingKept with the shipped grants: once a scan has started saving it is never canceled, even after an attempt
// failed while saving and the scan waits for its retry; and a save that fails partway writes none of its findings,
// not its first batches of 1,000. Needs DATABASE_URL.
func TestSavingKept(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	owner := s.Pool
	api := rolePool(t, ctx, "berite_api")
	ws := *s
	ws.Pool = rolePool(t, ctx, "berite_worker")
	app := filepath.Join(root, "app")
	findings := func() (n int) {
		if err := owner.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = $1", app).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	cancel := func(id int64) int { // POST /v1/scans/{id}/cancel as berite_api
		as := *s
		as.Pool = api
		sid := strconv.FormatInt(id, 10)
		code, _ := req(as.Cancel, "POST", "/v1/scans/"+sid+"/cancel", "", nil, "id", sid)
		return code
	}
	state := func(id int64) (status string, saving bool) {
		if err := owner.QueryRow(ctx, "SELECT status, saving_at IS NOT NULL FROM scan WHERE id = $1", id).Scan(&status, &saving); err != nil {
			t.Fatal(err)
		}
		return status, saving
	}

	// A save that fails in its second batch of 1,000 (a bad row) writes none of its findings, not its first batch.
	var id int64
	if err := owner.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, 'gitleaks', 'running') RETURNING id", app).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := ws.saving(ctx, id); err != nil {
		t.Fatal(err)
	}
	queue, flush := ws.upserter(ctx, id, "", app)
	for i := range 1500 {
		u := up{key: fmt.Sprintf("test-saving-%s-%d", app, i), kind: "secret", scanner: gitleaks.name, ruleID: "r", title: "t",
			file: fmt.Sprintf("f%d", i), severity: "high"}
		if i == 1200 {
			u.compliance = "{" // not JSON: Postgres refuses this row
		}
		if err := queue(u); err != nil {
			t.Fatal(err)
		}
	}
	if err := flush(); err == nil {
		t.Error("flush of a bad row did not fail")
	}
	if n := findings(); n != 0 {
		t.Errorf("failed save left %d of its findings, want 0", n)
		owner.Exec(ctx, "DELETE FROM finding WHERE asset = $1", app)
	}

	// An import whose attempt fails after its findings are written (its scan dir can't be made): while its retry is
	// pending the scan still counts as saving, so a cancel (the API's or the webhook's) can't end it canceled.
	if err := owner.QueryRow(ctx, "INSERT INTO scan (path, scanner, type) VALUES ($1, 't', 'import') RETURNING id", app).Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"a.py", "b.py"} {
		if _, err := owner.Exec(ctx, `INSERT INTO import_result VALUES ($1, 't', 'r', 't', 'd', $2, 1, 's', $2, 'low', 'low', '{}', '{}')`, id, f); err != nil {
			t.Fatal(err)
		}
	}
	job := fmt.Appendf(nil, `{"scan_id":%d,"tools":["t"]}`, id)
	blob := ws.BlobDir
	ws.BlobDir = filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(ws.BlobDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ws.RunJob(ctx, job); err == nil {
		t.Fatal("attempt with no scan dir did not fail")
	}
	if st, saving := state(id); st != "queued" || !saving || findings() != 2 {
		t.Errorf("after the failed save: %s, saving %v, %d findings; want queued, saving, 2", st, saving, findings())
	}
	if code := cancel(id); code != http.StatusConflict {
		t.Errorf("cancel after a failed save: %d, want 409", code)
	}
	if st, _ := state(id); st == "canceled" {
		t.Fatalf("scan ended canceled with %d findings saved", findings())
	}
	ws.BlobDir = blob
	if err := ws.RunJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	if st, saving := state(id); st != "done" || !saving || findings() != 2 {
		t.Errorf("retry: %s, saving %v, %d findings; want done, saving, 2", st, saving, findings())
	}
}

// TestImportRetrySuperseded with the shipped grants: a SARIF import whose first attempt failed is retried after a newer
// import of the same tool on that asset finished. It ends canceled, writes nothing and fixes nothing of the newer one's;
// a newer import of another tool or on another branch doesn't stop it. Needs DATABASE_URL.
func TestImportRetrySuperseded(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	ws, broken := *s, *s
	ws.Pool = rolePool(t, ctx, "berite_worker")
	broken.Pool, broken.BlobDir = ws.Pool, filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(broken.BlobDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, tool, ref, old, oldFinding, newFinding string }{
		{"same tool", "t", "HEAD", "canceled", "fixed", "open"},
		{"another tool", "u", "HEAD", "done", "open", "open"},
		{"another branch", "t", "dev", "done", "open", "open"},
	} {
		t.Run(c.name, func(t *testing.T) {
			app := filepath.Join(root, c.name)
			add := func(tool, ref, file string) (id int64, job []byte) {
				if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, type, ref) VALUES ($1, 'import', 'import', $2) RETURNING id", app, ref).Scan(&id); err != nil {
					t.Fatal(err)
				}
				if _, err := s.Pool.Exec(ctx, `INSERT INTO import_result VALUES ($1, $2, 'r', 't', 'd', $3, 1, 's', $4, 'low', 'low', '{}', '{}')`,
					id, tool, file, app+file); err != nil {
					t.Fatal(err)
				}
				return id, fmt.Appendf(nil, `{"scan_id":%d,"tools":[%q]}`, id, tool)
			}
			status := func(q string, arg any) (st string) {
				if err := s.Pool.QueryRow(ctx, q, arg).Scan(&st); err != nil {
					t.Fatal(err)
				}
				return st
			}
			old, oldJob := add("t", "HEAD", "old.py")
			if err := broken.RunJob(ctx, oldJob); err == nil || status("SELECT status FROM scan WHERE id = $1", old) != "queued" {
				t.Fatalf("first attempt: %v, want an error and a pending retry", err)
			}
			_, newJob := add(c.tool, c.ref, "new.py")
			if err := ws.RunJob(ctx, newJob); err != nil {
				t.Fatal(err)
			}
			if err := ws.RunJob(ctx, oldJob); err != nil {
				t.Fatalf("retry: %v", err)
			}
			const finding = "SELECT status FROM finding WHERE key = $1"
			st, was, is := status("SELECT status FROM scan WHERE id = $1", old), status(finding, s.fingerprint(app+"old.py")), status(finding, s.fingerprint(app+"new.py"))
			if st != c.old || was != c.oldFinding || is != c.newFinding {
				t.Errorf("retried import %s, its finding %s, the newer import's %s; want %s, %s, %s", st, was, is, c.old, c.oldFinding, c.newFinding)
			}
			if n := status("SELECT count(*)::text FROM import_result WHERE scan_id = $1", old); n != "0" {
				t.Errorf("%s staged results left", n)
			}
		})
	}
}
