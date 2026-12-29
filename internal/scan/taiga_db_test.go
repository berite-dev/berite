package scan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// tgCleanup removes the singleton state and the Taiga jobs a test left (sends go with their findings).
func tgCleanup(t *testing.T, s *Service) {
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, `DELETE FROM job WHERE kind IN ($1, $2)`, TaigaSendJob, TaigaProjectsJob)
		s.Pool.Exec(c, `DELETE FROM taiga_state`)
	})
}

// TestTaigaAPI drives the four routes as berite_api and the worker's side as berite_worker, with the shipped grants
// and no Taiga (a worker without the token fails each send taiga_off): every answer the app shows, the
// once-per-finding row, Try again and Send again, the remembered project, the stale sweep, and OpenProject's own row
// for the same finding untouched (both may be on).
func TestTaigaAPI(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	tgCleanup(t, s)
	opCleanup(t, s)
	s.Pool.Exec(ctx, `DELETE FROM taiga_state`)
	api, worker := *s, *s
	api.Pool, worker.Pool = rolePool(t, ctx, "berite_api"), rolePool(t, ctx, "berite_worker")
	f1 := opFinding(t, ctx, s, root+"/repo", "code", "high", "Command injection", "app/run.py", 7)
	f2 := opFinding(t, ctx, s, root+"/repo#pr/3", "secret", "critical", "generic-api-key", "config.py", 3)
	f3 := opFinding(t, ctx, s, root+"/other", "code", "low", "Weak hash", "h.py", 1)
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	post := func(f int64, q, body string, hdr map[string]string) (int, tgRecord) {
		t.Helper()
		code, b := req(api.TaigaSend, "POST", "/v1/findings/"+id(f)+"/taiga"+q, body, hdr, "id", id(f))
		var rec tgRecord
		json.Unmarshal(b, &rec)
		return code, rec
	}
	get := func(f int64) (int, tgRecord) {
		t.Helper()
		code, b := req(api.TaigaFinding, "GET", "/v1/findings/x/taiga", "", nil, "id", id(f))
		var rec tgRecord
		json.Unmarshal(b, &rec)
		return code, rec
	}
	info := func() map[string]any {
		t.Helper()
		code, b := req(api.TaigaInfo, "GET", "/v1/taiga", "", nil)
		var out map[string]any
		if json.Unmarshal(b, &out); code != 200 {
			t.Fatalf("GET /v1/taiga: %d %s", code, b)
		}
		return out
	}
	send := func(f int64) {
		t.Helper()
		if err := worker.RunTaigaSend(ctx, []byte(`{"finding_id":`+id(f)+`}`)); err != nil {
			t.Fatal(err)
		}
	}

	// off: 409 with the contract's text, {"enabled": false} and nothing else
	if code, b := req(api.TaigaSend, "POST", "/v1/findings/x/taiga", `{"project_id":3}`, nil, "id", id(f1)); code != 409 ||
		string(b) != `{"error":"Taiga is off: set BERITE_TAIGA_URL and BERITE_TAIGA_TOKEN"}`+"\n" {
		t.Errorf("off: %d %s", code, b)
	}
	if code, _ := req(api.TaigaRefresh, "POST", "/v1/taiga/refresh", "", nil); code != 409 {
		t.Errorf("refresh while off: %d", code)
	}
	if out := info(); len(out) != 1 || out["enabled"] != false {
		t.Errorf("off: %v", out)
	}

	tg, err := NewTaiga(envOf("BERITE_TAIGA_URL", "https://taiga.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	api.Taiga, worker.Taiga = tg, tg
	if out := info(); out["enabled"] != true || out["host"] != "taiga.example.org" || out["token_set"] != nil || len(out["projects"].([]any)) != 0 {
		t.Errorf("before a worker reported: %v", out)
	}
	lastSendIs(t, info(), "", "")
	if code, _ := post(f1, "", `{"project_id":3}`, nil); code != 400 {
		t.Errorf("no project list yet: %d", code)
	}
	// the worker without a token: token_set false, the refresh fails taiga_off
	if err := worker.ReportTaiga(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.RunTaigaProjects(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if out := info(); out["token_set"] != false || out["error"] != "taiga_off" || out["refreshed_at"] != nil {
		t.Errorf("no token: %v", out)
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE taiga_state SET token_set = true, error = NULL, refreshed_at = now(),
		projects = '[{"id":3,"slug":"berite-test","name":"Berite test"},{"id":5,"slug":"ops","name":"Ops"}]'`); err != nil {
		t.Fatal(err)
	}
	if out := info(); out["token_set"] != true || len(out["projects"].([]any)) != 2 || out["error"] != nil {
		t.Errorf("ready: %v", out)
	}
	if code, b := req(api.TaigaRefresh, "POST", "/v1/taiga/refresh", "", nil); code != 202 || string(b) != `{"status":"queued"}`+"\n" {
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
	if code, b := req(api.TaigaSend, "POST", "/v1/findings/x/taiga", `{"project_id":4}`, nil, "id", id(f1)); !strings.Contains(string(b), "GET /v1/taiga") {
		t.Errorf("not listed: %d %s", code, b)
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
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM job WHERE kind = $1 AND payload = $2`, TaigaSendJob, `{"finding_id":`+id(f1)+`}`).Scan(&jobs)
	if jobs != 1 {
		t.Errorf("%d send jobs, want 1", jobs)
	}
	// the worker has no token: failed taiga_off, then Try again in another project queues a new send
	send(f1)
	if _, rec := get(f1); rec.Status != "failed" || *rec.Error != "taiga_off" || rec.Message != nil || rec.SentAt != nil {
		t.Errorf("no token: %+v", rec)
	}
	lastSendIs(t, info(), "failed", "taiga_off")
	if code, rec := post(f1, "", `{"project_id":5}`, nil); code != 202 || rec.Status != "pending" || *rec.ProjectName != "Ops" || rec.Error != nil {
		t.Errorf("try again: %d %+v", code, rec)
	}
	lastSendIs(t, info(), "", "") // under way: not known yet
	// sent (as the worker stores it): a second POST shows the link and queues nothing; ?again=1 queues a re-check
	if _, err := s.Pool.Exec(ctx, `UPDATE taiga_send SET status = 'sent', issue_id = 55, issue_ref = 4,
		url = 'https://taiga.example.org/project/ops/issue/4', sent_at = now() WHERE finding_id = $1`, f1); err != nil {
		t.Fatal(err)
	}
	if code, rec := post(f1, "", `{"project_id":3}`, nil); code != 200 || rec.Status != "sent" || *rec.IssueID != 55 || *rec.IssueRef != 4 ||
		*rec.URL != "https://taiga.example.org/project/ops/issue/4" || rec.SentAt == nil {
		t.Errorf("sent: %d %+v", code, rec)
	}
	lastSendIs(t, info(), "sent", "")
	if code, rec := post(f1, "?again=1", `{"project_id":5}`, nil); code != 202 || rec.Status != "pending" || *rec.IssueID != 55 {
		t.Errorf("send again: %d %+v", code, rec)
	}
	var again bool
	s.Pool.QueryRow(ctx, `SELECT again FROM taiga_send WHERE finding_id = $1`, f1).Scan(&again)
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
	s.Pool.Exec(ctx, `UPDATE taiga_state SET projects = '[{"id":3,"slug":"berite-test","name":"Berite test"}]'`)
	if _, rec := get(f2); rec.SuggestedProjectID != nil {
		t.Errorf("suggested a project no longer listed: %v", *rec.SuggestedProjectID)
	}

	// the stale sweep: a pending send whose job can still run stays; one whose job is gone (worker died) after 3 min
	// fails interrupted
	if n, err := worker.FailStaleTaiga(ctx); err != nil || n != 0 {
		t.Errorf("sweep, fresh: %d %v", n, err)
	}
	s.Pool.Exec(ctx, `UPDATE taiga_send SET requested_at = now() - interval '4 minutes' WHERE finding_id = $1`, f1)
	if n, err := worker.FailStaleTaiga(ctx); err != nil || n != 0 {
		t.Errorf("sweep, job still queued: %d %v", n, err)
	}
	s.Pool.Exec(ctx, `UPDATE job SET attempts = 1, locked_until = now() - interval '1 second' WHERE kind = $1 AND payload->>'finding_id' = $2`, TaigaSendJob, id(f1))
	if n, err := worker.FailStaleTaiga(ctx); err != nil || n != 1 {
		t.Errorf("sweep, job dead: %d %v", n, err)
	}
	if _, rec := get(f1); rec.Status != "failed" || *rec.Error != "interrupted" || *rec.IssueID != 55 {
		t.Errorf("swept: %+v", rec)
	}
	// the newest one counts, by when it was asked for
	lastSendIs(t, info(), "failed", "interrupted")
	if _, err := s.Pool.Exec(ctx, `INSERT INTO taiga_send (finding_id, status, project_id, project_name, error, message, requested_at)
		VALUES ($1, 'failed', 3, 'Berite test', 'taiga_auth', 'not for this answer', now())`, f2); err != nil {
		t.Fatal(err)
	}
	lastSendIs(t, info(), "failed", "taiga_auth")
	s.Pool.Exec(ctx, `UPDATE taiga_send SET requested_at = now() - interval '1 hour' WHERE finding_id = $1`, f2)
	lastSendIs(t, info(), "failed", "interrupted")
	// both trackers may be on: the same finding's OpenProject row is its own
	if _, err := s.Pool.Exec(ctx, `INSERT INTO openproject_send (finding_id, status, project_id, project_name) VALUES ($1, 'pending', 9, 'OP')`, f1); err != nil {
		t.Fatal(err)
	}
	if n, _ := worker.FailStaleOpenProject(ctx); n != 0 {
		t.Errorf("OpenProject's sweep took %d rows", n)
	}
	if _, rec := get(f1); rec.Status != "failed" || *rec.ProjectID != 5 {
		t.Errorf("after an OpenProject row: %+v", rec)
	}
	// a send of a deleted finding: the row went with it, the job ends quietly
	if code, _ := post(f3, "", `{"project_id":3}`, nil); code != 202 {
		t.Fatal(code)
	}
	s.Pool.Exec(ctx, `DELETE FROM finding WHERE id = $1`, f3)
	send(f3)
	var rows int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM taiga_send WHERE finding_id = $1`, f3).Scan(&rows)
	if rows != 0 {
		t.Errorf("%d rows for a deleted finding", rows)
	}
}

// TestTaigaSendFake: the worker's send against a fake Taiga that answers like the real one (tags and owner filter the
// list; Issues off still creates): a first send creates one issue of type Bug with severity Important and priority
// High (ids by name), tag berite-<id>, and stores the link /project/<slug>/issue/<ref>; Try again in another listed
// project, and Send again while the issue exists, link it and name its own project, creating nothing; Send again
// after a 403 on the linked issue fails taiga_forbidden and creates nothing; a project with Issues off is refused
// before any create.
func TestTaigaSendFake(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	tgCleanup(t, s)
	s.Pool.Exec(ctx, `DELETE FROM taiga_state`)
	f := opFinding(t, ctx, s, root+"/repo", "code", "high", "Command injection", "app/run.py", 7)
	tag := "berite-" + strconv.FormatInt(f, 10)
	var creates atomic.Int32
	var created, linked atomic.Value // the POST body; the linked issue's answer
	linked.Store("200")
	issue := `{"id":77,"ref":4,"project":3,"owner":7,"tags":[["` + tag + `",null]],"project_extra_info":{"id":3,"slug":"berite-test","name":"Berite test"}}`
	project := func(id string, on bool) string {
		return `{"id":` + id + `,"slug":"p` + id + `","name":"P` + id + `","is_issues_activated":` + strconv.FormatBool(on) + `,"blocked_code":null,
			"my_permissions":["view_project","view_issues","add_issue"],"issue_types":[{"id":11,"name":"Bug"},{"id":12,"name":"Question"}],
			"severities":[{"id":21,"name":"Normal"},{"id":22,"name":"Important"}],"priorities":[{"id":31,"name":"Normal"},{"id":32,"name":"High"}]}`
	}
	exists := false // whether issue 77 exists yet
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/users/me":
			w.Write([]byte(`{"id":7}`))
		case r.Method == "GET" && r.URL.Path == "/api/v1/issues":
			if q := r.URL.Query(); !exists || q.Get("owner") != "7" || q.Get("tags") != tag {
				w.Write([]byte(`[]`))
				return
			}
			w.Write([]byte(`[` + issue + `]`))
		case r.Method == "GET" && r.URL.Path == "/api/v1/issues/77":
			if linked.Load() == "403" {
				w.WriteHeader(403)
				w.Write([]byte(`{"_error_message":"You do not have permission to perform this action."}`))
				return
			}
			w.Write([]byte(issue))
		case r.Method == "GET" && r.URL.Path == "/api/v1/projects/3":
			w.Write([]byte(project("3", true)))
		case r.Method == "GET" && r.URL.Path == "/api/v1/projects/6":
			w.Write([]byte(project("6", false)))
		case r.Method == "POST" && r.URL.Path == "/api/v1/issues":
			b, _ := io.ReadAll(r.Body)
			created.Store(string(b))
			creates.Add(1)
			exists = true
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(issue))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	api, worker := *s, *s
	api.Pool, worker.Pool = rolePool(t, ctx, "berite_api"), rolePool(t, ctx, "berite_worker")
	api.Taiga = Taiga{URL: srv.URL}
	worker.Taiga = Taiga{URL: srv.URL, Token: "tok-" + randHex(8), client: srv.Client()}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO taiga_state (id, token_set, projects, refreshed_at) VALUES (1, true,
		'[{"id":3,"slug":"berite-test","name":"Berite test"},{"id":5,"slug":"ops","name":"Ops"},{"id":6,"slug":"p6","name":"P6"}]', now())`); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(f, 10)
	send := func(q, project string) tgRecord {
		t.Helper()
		if code, b := req(api.TaigaSend, "POST", "/v1/findings/x/taiga"+q, `{"project_id":`+project+`}`, nil, "id", id); code != 202 {
			t.Fatalf("POST%s: %d %s", q, code, b)
		}
		if err := worker.RunTaigaSend(ctx, []byte(`{"finding_id":`+id+`}`)); err != nil {
			t.Fatal(err)
		}
		s.Pool.Exec(ctx, `DELETE FROM job WHERE kind = $1`, TaigaSendJob)
		_, b := req(api.TaigaFinding, "GET", "/v1/findings/x/taiga", "", nil, "id", id)
		var rec tgRecord
		json.Unmarshal(b, &rec)
		return rec
	}
	link := srv.URL + "/project/berite-test/issue/4"
	sent := func(what string, rec tgRecord) {
		t.Helper()
		if rec.Status != "sent" || deref(rec.URL) != link || *rec.IssueID != 77 || *rec.IssueRef != 4 || *rec.ProjectID != 3 || deref(rec.ProjectName) != "Berite test" {
			t.Errorf("%s: %+v (url %s, project %s)", what, rec, deref(rec.URL), deref(rec.ProjectName))
		}
	}
	// a project with Issues off: refused before any create
	if rec := send("", "6"); rec.Status != "failed" || deref(rec.Error) != "taiga_forbidden" || !strings.Contains(deref(rec.Message), "Issues module") || creates.Load() != 0 {
		t.Errorf("issues off: %+v %s, %d creates", rec, deref(rec.Message), creates.Load())
	}
	sent("first send", send("", "3"))
	var body map[string]any
	json.Unmarshal([]byte(created.Load().(string)), &body)
	if body["type"] != 11.0 || body["severity"] != 22.0 || body["priority"] != 32.0 || body["project"] != 3.0 ||
		body["subject"] != "[Berite "+id+"] high: Command injection" || len(body["tags"].([]any)) != 1 || body["tags"].([]any)[0] != tag ||
		!strings.HasPrefix(body["description"].(string), "| | |\n|---|---|\n| Severity | high |") {
		t.Errorf("created: %v", body)
	}
	// Try again (a lost answer: the row failed) in another listed project, then Send again while it exists
	s.Pool.Exec(ctx, `UPDATE taiga_send SET status = 'failed', error = 'taiga_unreachable' WHERE finding_id = $1`, f)
	sent("try again in Ops", send("", "5"))
	sent("send again in Ops", send("?again=1", "5"))
	// the bot lost the project: Send again fails, never a second issue
	linked.Store("403")
	if rec := send("?again=1", "3"); rec.Status != "failed" || deref(rec.Error) != "taiga_forbidden" || deref(rec.URL) != link {
		t.Errorf("403 on the linked issue: %+v", rec)
	}
	if n := creates.Load(); n != 1 {
		t.Errorf("%d issues created, want 1", n)
	}
}
