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
