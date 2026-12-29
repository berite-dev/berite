package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// opFinding inserts a finding of a done scan on asset and returns its id; dbService deletes it afterwards.
func opFinding(t *testing.T, ctx context.Context, s *Service, asset, kind, severity, title, file string, line int) int64 {
	t.Helper()
	var scanID, id int64
	err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'test', 'done') RETURNING id`, asset).Scan(&scanID)
	if err == nil {
		err = s.Pool.QueryRow(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, line, severity, last_seen_scan_id)
			VALUES ($1, $2, $3, 'test', 'rule-1', $4, $5, NULLIF($6, 0), $7, $8) RETURNING id`, asset+file+title, asset, kind, title, file, line,
			severity, scanID).Scan(&id)
	}
	if err == nil {
		_, err = s.Pool.Exec(ctx, `INSERT INTO finding_source (finding_id, scanner, rule_id, last_seen_scan_id) VALUES ($1, 'test', 'rule-1', $2)`, id, scanID)
	}
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// opCleanup removes the singleton state and the OpenProject jobs a test left (sends go with their findings).
func opCleanup(t *testing.T, s *Service) {
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, `DELETE FROM job WHERE kind IN ($1, $2)`, OpenProjectSendJob, OpenProjectProjectsJob)
		s.Pool.Exec(c, `DELETE FROM openproject_state`)
	})
}

// lastSendIs checks last_send in the answer of GET /v1/openproject or /v1/taiga: its status and error, its time, nothing
// else. status "" = it is null.
func lastSendIs(t *testing.T, info map[string]any, status, class string) {
	t.Helper()
	v, ok := info["last_send"]
	last, _ := v.(map[string]any)
	if status == "" {
		if !ok || v != nil {
			t.Errorf("last_send: %v (in the answer: %t), want null", v, ok)
		}
		return
	}
	var want any
	if class != "" {
		want = class
	}
	at, err := time.Parse(time.RFC3339, fmt.Sprint(last["at"]))
	if len(last) != 3 || last["status"] != status || last["error"] != want || err != nil || time.Since(at).Abs() > time.Hour {
		t.Errorf("last_send: %v, want %s %q and when", v, status, class)
	}
}

// TestOpenProjectAPI drives the four routes as berite_api and the worker's side as berite_worker, with the shipped
// grants and no OpenProject (a worker without the token fails each send openproject_off): every answer the app
// shows, the once-per-finding row, Try again and Send again, the remembered project, and the stale sweep.
func TestOpenProjectAPI(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	opCleanup(t, s)
	s.Pool.Exec(ctx, `DELETE FROM openproject_state`)
	api, worker := *s, *s
	api.Pool, worker.Pool = rolePool(t, ctx, "berite_api"), rolePool(t, ctx, "berite_worker")
	f1 := opFinding(t, ctx, s, root+"/repo", "code", "high", "Command injection", "app/run.py", 7)
	f2 := opFinding(t, ctx, s, root+"/repo#pr/3", "secret", "critical", "generic-api-key", "config.py", 3)
	f3 := opFinding(t, ctx, s, root+"/other", "code", "low", "Weak hash", "h.py", 1)
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	post := func(f int64, q, body string, hdr map[string]string) (int, opRecord) {
		t.Helper()
		code, b := req(api.OpenProjectSend, "POST", "/v1/findings/"+id(f)+"/openproject"+q, body, hdr, "id", id(f))
		var rec opRecord
		json.Unmarshal(b, &rec)
		return code, rec
	}
	get := func(f int64) (int, opRecord) {
		t.Helper()
		code, b := req(api.OpenProjectFinding, "GET", "/v1/findings/x/openproject", "", nil, "id", id(f))
		var rec opRecord
		json.Unmarshal(b, &rec)
		return code, rec
	}
	info := func() map[string]any {
		t.Helper()
		code, b := req(api.OpenProjectInfo, "GET", "/v1/openproject", "", nil)
		var out map[string]any
		if json.Unmarshal(b, &out); code != 200 {
			t.Fatalf("GET /v1/openproject: %d %s", code, b)
		}
		return out
	}
	send := func(f int64) {
		t.Helper()
		if err := worker.RunOpenProjectSend(ctx, []byte(`{"finding_id":`+id(f)+`}`)); err != nil {
			t.Fatal(err)
		}
	}

	// off: 409 with the contract's text, {"enabled": false} and nothing else
	if code, b := req(api.OpenProjectSend, "POST", "/v1/findings/x/openproject", `{"project_id":3}`, nil, "id", id(f1)); code != 409 ||
		string(b) != `{"error":"`+opOff+`"}`+"\n" {
		t.Errorf("off: %d %s", code, b)
	}
	if code, _ := req(api.OpenProjectRefresh, "POST", "/v1/openproject/refresh", "", nil); code != 409 {
		t.Errorf("refresh while off: %d", code)
	}
	if out := info(); len(out) != 1 || out["enabled"] != false {
		t.Errorf("off: %v", out)
	}

	op, err := NewOpenProject(envOf("BERITE_OPENPROJECT_URL", "https://op.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	api.OpenProject, worker.OpenProject = op, op
	if out := info(); out["enabled"] != true || out["host"] != "op.example.org" || out["token_set"] != nil || len(out["projects"].([]any)) != 0 {
		t.Errorf("before a worker reported: %v", out)
	}
	lastSendIs(t, info(), "", "")
	if code, _ := post(f1, "", `{"project_id":3}`, nil); code != 400 {
		t.Errorf("no project list yet: %d", code)
	}
	// the worker without a token: token_set false, the refresh fails openproject_off
	if err := worker.ReportOpenProject(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.RunOpenProjectProjects(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if out := info(); out["token_set"] != false || out["error"] != "openproject_off" || out["refreshed_at"] != nil {
		t.Errorf("no token: %v", out)
	}
	// a list as a refresh stores it (the refresh itself runs against OpenProject in TestOpenProjectE2E)
	if _, err := s.Pool.Exec(ctx, `UPDATE openproject_state SET token_set = true, error = NULL, refreshed_at = now(),
		projects = '[{"id":3,"identifier":"berite-test","name":"Berite test"},{"id":5,"identifier":"ops","name":"Ops"}]'`); err != nil {
		t.Fatal(err)
	}
	if out := info(); out["token_set"] != true || len(out["projects"].([]any)) != 2 || out["error"] != nil {
		t.Errorf("ready: %v", out)
	}
	if code, b := req(api.OpenProjectRefresh, "POST", "/v1/openproject/refresh", "", nil); code != 202 || string(b) != `{"status":"queued"}`+"\n" {
		t.Errorf("refresh: %d %s", code, b)
	}

	for _, c := range []struct {
		q, body, ct string
		f           int64
		want        int
	}{
		{"", `{"project_id":4}`, "", f1, 400}, // not in the list
		{"", `{"project_id":"3"}`, "", f1, 400},
		{"", `{}`, "", f1, 400},
		{"?again=2", `{"project_id":3}`, "", f1, 400},
		{"", `{"project_id":3}`, "text/plain", f1, 415},
		{"", `{"project_id":3}`, "", 1 << 60, 404},
	} {
		hdr := map[string]string{}
		if c.ct != "" {
			hdr["Content-Type"] = c.ct
		}
		if code, _ := post(c.f, c.q, c.body, hdr); code != c.want {
			t.Errorf("%s %s %s: %d, want %d", c.q, c.body, c.ct, code, c.want)
		}
	}
	if code, rec := get(f1); code != 200 || rec.Status != "none" || rec.ProjectID != nil || rec.SuggestedProjectID != nil {
		t.Errorf("before a send: %d %+v", code, rec)
	}
	if code, _ := get(1 << 60); code != 404 {
		t.Errorf("unknown finding: %d", code)
	}

	// first send: 202 pending; a second click while pending: 200, the same row, no second job
	code, rec := post(f1, "", `{"project_id":3}`, nil)
	if code != 202 || rec.Status != "pending" || *rec.ProjectID != 3 || *rec.ProjectName != "Berite test" || rec.RequestedAt == nil {
		t.Errorf("send: %d %+v", code, rec)
	}
	if code, rec := post(f1, "", `{"project_id":5}`, nil); code != 200 || rec.Status != "pending" || *rec.ProjectID != 3 {
		t.Errorf("send while pending: %d %+v", code, rec)
	}
	var jobs int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM job WHERE kind = $1 AND payload = $2`, OpenProjectSendJob, `{"finding_id":`+id(f1)+`}`).Scan(&jobs)
	if jobs != 1 {
		t.Errorf("%d send jobs, want 1", jobs)
	}
	// the worker has no token: failed openproject_off, then Try again in another project queues a new send
	send(f1)
	if _, rec := get(f1); rec.Status != "failed" || *rec.Error != "openproject_off" || rec.Message != nil || rec.SentAt != nil {
		t.Errorf("no token: %+v", rec)
	}
	lastSendIs(t, info(), "failed", "openproject_off")
	if code, rec := post(f1, "", `{"project_id":5}`, nil); code != 202 || rec.Status != "pending" || *rec.ProjectName != "Ops" || rec.Error != nil {
		t.Errorf("try again: %d %+v", code, rec)
	}
	lastSendIs(t, info(), "", "") // under way: not known yet
	// sent (as the worker stores it): a second POST shows the link and queues nothing; ?again=1 queues a re-check
	if _, err := s.Pool.Exec(ctx, `UPDATE openproject_send SET status = 'sent', work_package_id = 55, url = 'https://op.example.org/work_packages/55',
		sent_at = now() WHERE finding_id = $1`, f1); err != nil {
		t.Fatal(err)
	}
	if code, rec := post(f1, "", `{"project_id":3}`, nil); code != 200 || rec.Status != "sent" || *rec.WorkPackageID != 55 ||
		*rec.URL != "https://op.example.org/work_packages/55" || rec.SentAt == nil {
		t.Errorf("sent: %d %+v", code, rec)
	}
	lastSendIs(t, info(), "sent", "")
	if code, rec := post(f1, "?again=1", `{"project_id":5}`, nil); code != 202 || rec.Status != "pending" || *rec.WorkPackageID != 55 {
		t.Errorf("send again: %d %+v", code, rec)
	}
	var again bool
	s.Pool.QueryRow(ctx, `SELECT again FROM openproject_send WHERE finding_id = $1`, f1).Scan(&again)
	if !again {
		t.Error("send again: again not set")
	}

	// the PR's finding gets the repo's last project; another asset gets none; a project gone from the list neither
	if _, rec := get(f2); rec.SuggestedProjectID == nil || *rec.SuggestedProjectID != 5 {
		t.Errorf("suggested for the PR's finding: %+v", rec.SuggestedProjectID)
	}
	if _, rec := get(f3); rec.SuggestedProjectID != nil {
		t.Errorf("suggested for another asset: %v", *rec.SuggestedProjectID)
	}
	s.Pool.Exec(ctx, `UPDATE openproject_state SET projects = '[{"id":3,"identifier":"berite-test","name":"Berite test"}]'`)
	if _, rec := get(f2); rec.SuggestedProjectID != nil {
		t.Errorf("suggested a project no longer listed: %v", *rec.SuggestedProjectID)
	}

	// the stale sweep: a pending send whose job can still run stays; one whose job is gone (worker died) after 3 min
	// fails interrupted
	if n, err := worker.FailStaleOpenProject(ctx); err != nil || n != 0 {
		t.Errorf("sweep, fresh: %d %v", n, err)
	}
	s.Pool.Exec(ctx, `UPDATE openproject_send SET requested_at = now() - interval '4 minutes' WHERE finding_id = $1`, f1)
	if n, err := worker.FailStaleOpenProject(ctx); err != nil || n != 0 {
		t.Errorf("sweep, job still queued: %d %v", n, err)
	}
	s.Pool.Exec(ctx, `UPDATE job SET attempts = 1, locked_until = now() - interval '1 second' WHERE kind = $1 AND payload->>'finding_id' = $2`, OpenProjectSendJob, id(f1))
	if n, err := worker.FailStaleOpenProject(ctx); err != nil || n != 1 {
		t.Errorf("sweep, job dead: %d %v", n, err)
	}
	if _, rec := get(f1); rec.Status != "failed" || *rec.Error != "interrupted" || *rec.WorkPackageID != 55 {
		t.Errorf("swept: %+v", rec)
	}
	// the newest one counts, by when it was asked for
	lastSendIs(t, info(), "failed", "interrupted")
	if _, err := s.Pool.Exec(ctx, `INSERT INTO openproject_send (finding_id, status, project_id, project_name, error, message, requested_at)
		VALUES ($1, 'failed', 3, 'Berite test', 'openproject_auth', 'not for this answer', now())`, f2); err != nil {
		t.Fatal(err)
	}
	lastSendIs(t, info(), "failed", "openproject_auth")
	s.Pool.Exec(ctx, `UPDATE openproject_send SET requested_at = now() - interval '1 hour' WHERE finding_id = $1`, f2)
	lastSendIs(t, info(), "failed", "interrupted")
	// a send of a deleted finding: the row went with it, the job ends quietly
	if code, _ := post(f3, "", `{"project_id":3}`, nil); code != 202 {
		t.Fatal(code)
	}
	s.Pool.Exec(ctx, `DELETE FROM finding WHERE id = $1`, f3)
	send(f3)
	var rows int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM openproject_send WHERE finding_id = $1`, f3).Scan(&rows)
	if rows != 0 {
		t.Errorf("%d rows for a deleted finding", rows)
	}
}

// TestOpenProjectRetryElsewhere: a send to project 3 made work package 77 but its answer was lost (failed row); Try
// again in listed project 5, and Send again in 5 while 77 exists, both link 77 and keep "Berite test", its project:
// no second work package, and the app never says "Sent to Ops" for one in another project. The fake OpenProject
// answers like the real one (a project filter hides work packages of other projects).
func TestOpenProjectRetryElsewhere(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	opCleanup(t, s)
	s.Pool.Exec(ctx, `DELETE FROM openproject_state`)
	f := opFinding(t, ctx, s, root+"/repo", "code", "high", "Command injection", "app/run.py", 7)
	marker := opMarker(f)
	var creates atomic.Int32
	wp := `{"id":77,"subject":"` + marker + `high: Command injection","_links":{"project":{"href":"/api/v3/projects/3","title":"Berite test"}}}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v3/work_packages":
			filters := r.URL.Query().Get("filters")
			if strings.Contains(filters, `{"project":`) && !strings.Contains(filters, `"values":["3"]`) {
				w.Write([]byte(`{"_embedded":{"elements":[]}}`))
				return
			}
			w.Write([]byte(`{"_embedded":{"elements":[` + wp + `]}}`))
		case r.Method == "GET" && r.URL.Path == "/api/v3/work_packages/77":
			w.Write([]byte(wp))
		case r.Method == "GET" && r.URL.Path == "/api/v3/priorities":
			w.Write([]byte(`{"_embedded":{"elements":[]}}`))
		case r.Method == "POST" && r.URL.Path == "/api/v3/work_packages":
			creates.Add(1)
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"id":78}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	api, worker := *s, *s
	api.Pool, worker.Pool = rolePool(t, ctx, "berite_api"), rolePool(t, ctx, "berite_worker")
	api.OpenProject = OpenProject{URL: srv.URL}
	worker.OpenProject = OpenProject{URL: srv.URL, Token: "tok-" + randHex(8), client: srv.Client()}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO openproject_state (id, token_set, projects, refreshed_at) VALUES (1, true,
		'[{"id":3,"identifier":"berite-test","name":"Berite test"},{"id":5,"identifier":"ops","name":"Ops"}]', now())`); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(f, 10)
	resend := func(q string) opRecord {
		t.Helper()
		if code, b := req(api.OpenProjectSend, "POST", "/v1/findings/x/openproject"+q, `{"project_id":5}`, nil, "id", id); code != 202 {
			t.Fatalf("POST%s: %d %s", q, code, b)
		}
		if err := worker.RunOpenProjectSend(ctx, []byte(`{"finding_id":`+id+`}`)); err != nil {
			t.Fatal(err)
		}
		s.Pool.Exec(ctx, `DELETE FROM job WHERE kind = $1`, OpenProjectSendJob)
		_, b := req(api.OpenProjectFinding, "GET", "/v1/findings/x/openproject", "", nil, "id", id)
		var rec opRecord
		json.Unmarshal(b, &rec)
		return rec
	}
	check := func(q string) {
		t.Helper()
		rec := resend(q)
		if rec.Status != "sent" || deref(rec.URL) != srv.URL+"/work_packages/77" || rec.ProjectID == nil || *rec.ProjectID != 3 || deref(rec.ProjectName) != "Berite test" {
			t.Errorf("POST%s in project 5: status %s, url %s, project %s", q, rec.Status, deref(rec.URL), deref(rec.ProjectName))
		}
	}
	// Try again: a failed row with no link yet
	if _, err := s.Pool.Exec(ctx, `INSERT INTO openproject_send (finding_id, status, project_id, project_name, error)
		VALUES ($1, 'failed', 3, 'Berite test', 'openproject_unreachable')`, f); err != nil {
		t.Fatal(err)
	}
	check("")
	// Send again: the row sent as 77 in project 3 (set again, so this case stands on its own)
	if _, err := s.Pool.Exec(ctx, `UPDATE openproject_send SET project_id = 3, project_name = 'Berite test', work_package_id = 77,
		url = $2 || '/work_packages/77' WHERE finding_id = $1`, f, srv.URL); err != nil {
		t.Fatal(err)
	}
	check("?again=1")
	if n := creates.Load(); n != 0 {
		t.Errorf("%d work packages created, want 0", n)
	}
}
