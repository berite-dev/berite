package scan

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/auth"
)

// forge is a fake GitHub, GitLab or Gitea REST API: commit statuses, the token owner (/user), PR comments / MR notes. It
// answers 401 without the token and 403 when someone edits a comment they don't own, like the real ones.
type forge struct {
	*httptest.Server
	mu       sync.Mutex
	statuses []map[string]string // + "sha"
	comments []fcomment
	creates  int
	edits    int
	bad      int  // requests without the right token
	fork     bool // GitLab: the MR comes from a fork, so a status on its commit is refused
}

type fcomment struct {
	ID         int64
	Body, User string
}

const forgeUser = "berite-bot"

func fakeForge(t *testing.T, provider, token, project string, pr int) *forge {
	t.Helper()
	f := &forge{}
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			ok := r.Header.Get("Authorization") == "Bearer "+token
			if provider == "gitlab" {
				ok = r.Header.Get("PRIVATE-TOKEN") == token && r.Header.Get("Authorization") == ""
			}
			if !ok || r.UserAgent() != "berite" {
				f.mu.Lock()
				f.bad++
				f.mu.Unlock()
				http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
				return
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			h(w, r)
		}
	}
	list := func(w http.ResponseWriter, r *http.Request) {
		out := []map[string]any{}
		if r.URL.Query().Get("page") == "1" || provider == "gitea" { // Gitea ignores page: every comment, every time
			for _, c := range f.comments {
				who := map[string]any{"login": c.User}
				if provider == "gitlab" {
					out = append(out, map[string]any{"id": c.ID, "body": c.Body, "author": map[string]any{"username": c.User}, "system": false})
					continue
				}
				out = append(out, map[string]any{"id": c.ID, "body": c.Body, "user": who})
			}
		}
		json.NewEncoder(w).Encode(out)
	}
	create := func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Body string }
		json.NewDecoder(r.Body).Decode(&in)
		f.creates++
		f.comments = append(f.comments, fcomment{int64(100 + len(f.comments)), in.Body, forgeUser})
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{}`))
	}
	edit := func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		var in struct{ Body string }
		json.NewDecoder(r.Body).Decode(&in)
		for i, c := range f.comments {
			if c.ID == id {
				if c.User != forgeUser {
					http.Error(w, `{"message":"forbidden"}`, http.StatusForbidden)
					return
				}
				f.comments[i].Body = in.Body
				f.edits++
				w.Write([]byte(`{}`))
				return
			}
		}
		http.NotFound(w, r)
	}
	status := func(w http.ResponseWriter, r *http.Request) {
		if f.fork {
			http.Error(w, `{"message":"404 References for commit Not Found"}`, http.StatusNotFound)
			return
		}
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		in["sha"] = r.PathValue("sha")
		if n := len(f.statuses); n > 0 && in["state"] == "running" && f.statuses[n-1]["state"] == "running" && f.statuses[n-1]["sha"] == in["sha"] { // GitLab's own answer
			http.Error(w, `{"message":"Cannot transition status via :run from :running (Reason(s): Status cannot transition via \"run\")"}`, http.StatusBadRequest)
			return
		}
		f.statuses = append(f.statuses, in)
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{}`))
	}
	n := strconv.Itoa(pr)
	if provider != "gitlab" { // Gitea: GitHub's routes under /api/v1
		v := map[string]string{"gitea": "/api/v1"}[provider]
		mux.HandleFunc("GET /rate_limit", auth(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"resources":{}}`) })) // GitHub's token check
		mux.HandleFunc("GET "+v+"/user", auth(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, `{"login":%q}`, forgeUser) }))
		mux.HandleFunc("POST "+v+"/repos/"+project+"/statuses/{sha}", auth(status))
		mux.HandleFunc("GET "+v+"/repos/"+project+"/issues/"+n+"/comments", auth(list))
		mux.HandleFunc("POST "+v+"/repos/"+project+"/issues/"+n+"/comments", auth(create))
		mux.HandleFunc("PATCH "+v+"/repos/"+project+"/issues/comments/{id}", auth(edit))
	} else {
		// The project id is the escaped path (g%2Fsub%2Fp): one segment, so a raw "/" in it would 404 here.
		p := "/api/v4/projects/" + strings.ReplaceAll(project, "/", "%2F")
		mux.HandleFunc("GET /api/v4/personal_access_tokens/self", auth(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"active":true}`) })) // the token check
		mux.HandleFunc("GET /api/v4/user", auth(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, `{"username":%q}`, forgeUser) }))
		mux.HandleFunc("POST "+p+"/statuses/{sha}", auth(status))
		mux.HandleFunc("GET "+p+"/merge_requests/"+n, auth(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"iid":%d,"project_id":7,"source_project_id":%d,"source_branch":"feature"}`, pr, map[bool]int{false: 7, true: 8}[f.fork])
		}))
		mux.HandleFunc("GET "+p+"/merge_requests/"+n+"/notes", auth(list))
		mux.HandleFunc("POST "+p+"/merge_requests/"+n+"/notes", auth(create))
		mux.HandleFunc("PUT "+p+"/merge_requests/"+n+"/notes/{id}", auth(edit))
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("fake %s: unexpected %s %s", provider, r.Method, r.URL.EscapedPath())
		http.NotFound(w, r)
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// gitDBService is a dbService with every provider configured: repos on github.com, gitlab.test and gitea.test,
// unique owner names per run, and everything the test registers deleted afterwards.
func gitDBService(t *testing.T) (*Service, context.Context, string) {
	t.Helper()
	s, ctx := dbService(t, t.TempDir())
	gh, gl, gt, err := NewGitHosts(envOf("BERITE_GITLAB_URL", "https://gitlab.test", "BERITE_GITEA_URL", "https://gitea.test"))
	if err != nil {
		t.Fatal(err)
	}
	s.GitHub, s.GitLab, s.Gitea = gh, gl, gt
	s.RepoMaxBytes, s.RepoMaxFiles, s.ChatRoles = 1<<30, 300000, chatRoles
	owner := "bt" + randHex(4)
	t.Cleanup(func() {
		c := context.Background()
		like := "%/" + owner + "/%"
		s.Pool.Exec(c, `DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1)`, like)
		s.Pool.Exec(c, `DELETE FROM finding WHERE asset LIKE $1`, like)
		s.Pool.Exec(c, `DELETE FROM scan WHERE path LIKE $1`, like)
		s.Pool.Exec(c, `DELETE FROM repo WHERE url LIKE $1`, like)
	})
	return s, ctx, owner
}

// chatRoles is the list in cmd/berite.
var chatRoles = map[string]auth.Role{"help": auth.Viewer, "status": auth.Viewer, "scan": auth.Member}

// asAdmin is r from somebody who may do everything.
func asAdmin(r *http.Request) *http.Request {
	return r.WithContext(auth.With(r.Context(), auth.Person{Admin: true}))
}

// adminServer serves h for an Admin.
func adminServer(h http.HandlerFunc) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h(w, asAdmin(r)) }))
}

// req calls h with a JSON body (and path values) as an Admin and returns status + body.
func req(h http.HandlerFunc, method, target, body string, hdr map[string]string, pv ...string) (int, []byte) {
	r := asAdmin(httptest.NewRequest(method, target, strings.NewReader(body)))
	r.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	for i := 0; i+1 < len(pv); i += 2 {
		r.SetPathValue(pv[i], pv[i+1])
	}
	w := httptest.NewRecorder()
	h(w, r)
	return w.Code, w.Body.Bytes()
}

func ghSig(secret string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// TestProvidersSince: GET /v1/repos says for every provider since when the worker's settings count: null before a worker
// started, then its last start, also for a provider without a token.
func TestProvidersSince(t *testing.T) {
	s, ctx, _ := gitDBService(t)
	clean := func() { s.Pool.Exec(context.Background(), `DELETE FROM git_provider`) }
	clean()
	t.Cleanup(clean)
	api := *s
	api.Pool = rolePool(t, ctx, "berite_api")
	since := func() (out [3]*time.Time) {
		t.Helper()
		var list struct{ Providers []map[string]json.RawMessage }
		code, b := req(api.ListRepos, "GET", "/v1/repos", "", nil)
		if err := json.Unmarshal(b, &list); err != nil || code != 200 || len(list.Providers) != 3 {
			t.Fatalf("%d %s", code, b)
		}
		for i, p := range list.Providers {
			if err := json.Unmarshal(p["since"], &out[i]); err != nil {
				t.Fatalf("since: %v in %s", err, b)
			}
		}
		return out
	}
	if got := since(); got != [3]*time.Time{} {
		t.Errorf("before a worker started: %v", got)
	}
	last := time.Now().Add(-time.Minute)
	for _, token := range []string{"", "x"} { // two starts, the second with a token for one provider
		s.GitHub.Token = token
		if err := s.ReportProviders(ctx); err != nil {
			t.Fatal(err)
		}
		next := time.Now()
		for i, at := range since() {
			if at == nil || !at.After(last) || at.After(next.Add(time.Second)) {
				t.Errorf("provider %d: %v, want between %v and %v", i, at, last, next)
			}
		}
		last = next
		time.Sleep(20 * time.Millisecond) // the database's clock is this one's, but not to the microsecond
	}
}

// TestReposAndHooks: /v1/repos (create, idempotent re-create, 400s, list with provider state, delete), POST /v1/scans
// with repo_id, and both webhooks end to end up to the queued scan: the right repo/ref/pr, acked < 1 s, 204 for
// repos that aren't registered and for events that start no scan.
func TestReposAndHooks(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	s.GitHubSecret, s.GitLabSecret = randHex(16), randHex(16)
	s.GitHub.Token = "x" // ReportProviders only stores whether it is set
	if err := s.ReportProviders(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Pool.Exec(context.Background(), `DELETE FROM git_provider`) })
	// The handlers run as berite_api with its shipped grants (a row lock needs UPDATE, which it doesn't have); the
	// worker's and the test's own writes go through ownerPool.
	ownerPool := s.Pool
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["role"] = "berite_api"
	api, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.Pool = api
	t.Cleanup(func() { api.Close(); s.Pool = ownerPool }) // runs before gitDBService's cleanup, which deletes as owner

	create := func(url string) (int, repoRow) {
		code, b := req(s.CreateRepo, "POST", "/v1/repos", fmt.Sprintf(`{"url":%q}`, url), nil)
		var r repoRow
		json.Unmarshal(b, &r)
		return code, r
	}
	code, gh := create("https://github.com/" + owner + "/App.git")
	if code != 201 || gh.Provider != "github" || gh.URL != "https://github.com/"+owner+"/App" || gh.FullName != owner+"/App" {
		t.Fatalf("create: %d %+v", code, gh)
	}
	if code, again := create("https://GITHUB.com/" + owner + "/app/"); code != 200 || again.ID != gh.ID {
		t.Errorf("re-create: %d %+v, want 200 and id %d", code, again, gh.ID)
	}
	code, gl := create("https://gitlab.test/" + owner + "/sub/proj")
	if code != 201 || gl.Provider != "gitlab" {
		t.Fatalf("create gitlab: %d %+v", code, gl)
	}
	if code, _ := create("http://github.com/" + owner + "/x"); code != 400 {
		t.Errorf("http URL: %d", code)
	}
	if code, _ := req(s.CreateRepo, "POST", "/v1/repos", `{"url":"https://github.com/o/r"}`, map[string]string{"Content-Type": "text/plain"}); code != 415 {
		t.Errorf("text/plain: %d", code)
	}

	code, b := req(s.ListRepos, "GET", "/v1/repos", "", nil)
	var list struct {
		Repos     []repoRow
		Providers []struct {
			Name, Host string
			TokenSet   *bool `json:"token_set"`
			Webhook    bool
		}
	}
	json.Unmarshal(b, &list)
	if code != 200 || len(list.Repos) < 2 || list.Repos[0].ID != gl.ID || len(list.Providers) != 3 ||
		list.Providers[0].Name != "github" || list.Providers[0].TokenSet == nil || !*list.Providers[0].TokenSet || !list.Providers[0].Webhook ||
		list.Providers[1].Host != "gitlab.test" || list.Providers[1].TokenSet == nil || *list.Providers[1].TokenSet ||
		list.Providers[2].Name != "gitea" || list.Providers[2].Host != "gitea.test" || list.Providers[2].Webhook {
		t.Errorf("list: %d %s", code, b)
	}
	if bytes.Contains(b, []byte(s.GitHubSecret)) || bytes.Contains(b, []byte(s.GitLabSecret)) {
		t.Error("list leaks a webhook secret")
	}

	// POST /v1/scans with repo_id
	id := strconv.FormatInt(gh.ID, 10)
	for body, want := range map[string]int{
		`{"repo_id":` + id + `,"ref":"main"}`:                202,
		`{"repo_id":` + id + `}`:                             202, // HEAD
		`{"repo_id":999999999,"ref":"main"}`:                 400,
		`{"repo_id":` + id + `,"ref":"-x"}`:                  400,
		`{"repo_id":` + id + `,"ref":"a:b"}`:                 400,
		`{"repo_id":` + id + `,"ref":"20fdeeb"}`:             400, // a short sha
		`{"repo_id":` + id + `,"ref":"` + randHex(20) + `"}`: 202, // a full one
		`{"repo_id":` + id + `,"ref":"v1.2.3"}`:              202, // a tag
		`{"repo_id":` + id + `,"ref":"refs/heads/20fdeeb"}`:  202, // a branch named like a short sha
		`{"ref":"main"}`:                                     400,
		`{"repo_id":` + id + `,"path":"x"}`:                  400,
		`{"repo_id":` + id + `,"target":"http://a.test/"}`:   400,
	} {
		code, b := req(s.Create, "POST", "/v1/scans", body, nil)
		if code != want {
			t.Errorf("POST /v1/scans %s: %d %s, want %d", body, code, b, want)
		}
		if code == 202 {
			var out struct{ ID int64 }
			json.Unmarshal(b, &out)
			var sc scanRow
			json.Unmarshal(call(t, s.Get, "/v1/scans/x", "id", strconv.FormatInt(out.ID, 10)).Body.Bytes(), &sc)
			if sc.Repo == nil || *sc.Repo != gh.URL || sc.Path != nil || sc.Target != nil || sc.RepoID == nil || *sc.RepoID != gh.ID ||
				sc.Ref == nil || (!strings.Contains(body, `"ref":"`+*sc.Ref+`"`) && *sc.Ref != "HEAD") || sc.PR != nil || sc.Status != "queued" {
				t.Errorf("repo scan row: %+v", sc)
			}
			if *sc.Ref != "main" && *sc.Ref != "HEAD" { // the webhook checks below count this repo's queued scans
				sid := strconv.FormatInt(out.ID, 10)
				if code, b := req(s.Cancel, "POST", "/v1/scans/"+sid+"/cancel", "", nil, "id", sid); code != 202 {
					t.Errorf("cancel %s: %d %s", sid, code, b)
				}
			}
		}
	}

	// Webhooks: signed GitHub events, GitLab token events.
	sha, sha2 := randHex(20), randHex(20)
	hook := func(h http.HandlerFunc, hdr map[string]string, body []byte) (int, scanRow) {
		start := time.Now()
		code, b := req(h, "POST", "/v1/hooks/x", string(body), hdr)
		if d := time.Since(start); d > time.Second {
			t.Errorf("webhook ack took %s", d)
		}
		var sc scanRow
		if code == 202 {
			var out struct{ ID int64 }
			json.Unmarshal(b, &out)
			json.Unmarshal(call(t, s.Get, "/v1/scans/x", "id", strconv.FormatInt(out.ID, 10)).Body.Bytes(), &sc)
		}
		return code, sc
	}
	gitHub := func(event string, body []byte) (int, scanRow) {
		return hook(s.GitHubHook, map[string]string{"X-GitHub-Event": event, "X-Hub-Signature-256": ghSig(s.GitHubSecret, body)}, body)
	}
	repoJSON := `"repository":{"html_url":"https://github.com/` + owner + `/App","default_branch":"main"}`
	pull := []byte(`{"action":"opened","number":7,"pull_request":{"head":{"sha":"` + sha + `"},"base":{"ref":"release"}},` + repoJSON + `}`)
	code, prScan := gitHub("pull_request", pull)
	if code != 202 || prScan.PR == nil || *prScan.PR != 7 || *prScan.Ref != sha || *prScan.RepoID != gh.ID {
		t.Errorf("pull_request opened: %d %+v", code, prScan)
	}
	// The job carries the PR's target branch, whose .beriteignore the worker reads.
	var payload string
	if err := ownerPool.QueryRow(ctx, `SELECT payload::text FROM job WHERE payload->>'scan_id' = $1`, strconv.FormatInt(prScan.ID, 10)).Scan(&payload); err != nil ||
		payload != fmt.Sprintf(`{"base": "release", "scan_id": %d}`, prScan.ID) {
		t.Errorf("PR job payload: %s %v", payload, err)
	}
	push := func(after string) []byte {
		return []byte(`{"ref":"refs/heads/main","after":"` + after + `",` + repoJSON + `}`)
	}
	// A push queues HEAD: here it reuses the queued HEAD scan of POST /v1/scans.
	if code, sc := gitHub("push", push(sha2)); code != 202 || sc.PR != nil || *sc.Ref != "HEAD" {
		t.Errorf("push main: %d %+v", code, sc)
	}
	// A replay (or redelivery) of a queued or running scan's event answers with that scan.
	replay := func(what string) {
		t.Helper()
		if code, again := gitHub("pull_request", pull); code != 202 || again.ID != prScan.ID {
			t.Errorf("replay (%s): %d scan %d, want 202 scan %d", what, code, again.ID, prScan.ID)
		}
	}
	replay("queued")
	replay("queued")
	opened := func(n int) []byte {
		return fmt.Appendf(nil, `{"action":"opened","number":%d,"pull_request":{"head":{"sha":"%s"},"base":{"ref":"main"}},%s}`, n, randHex(20), repoJSON)
	}
	if code, _ := gitHub("pull_request", opened(8)); code != 202 {
		t.Errorf("4th queued scan: %d", code)
	}
	// 20 concurrent deliveries of one new event: all 202 with one scan.
	// shortcut: a smoke test, the race window is too small to fail reliably without the advisory lock.
	codes, ids := make([]int, 20), make([]int64, 20)
	fifth := opened(9)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Go(func() {
			code, b := req(s.GitHubHook, "POST", "/v1/hooks/x", string(fifth), map[string]string{"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": ghSig(s.GitHubSecret, fifth)})
			var out struct{ ID int64 }
			json.Unmarshal(b, &out)
			codes[i], ids[i] = code, out.ID
		})
	}
	wg.Wait()
	for i := range codes {
		if codes[i] != 202 || ids[i] != ids[0] {
			t.Errorf("concurrent 5th queued scan: %v %v, want 202 and one id", codes, ids)
			break
		}
	}
	// The cap counts PR/MR scans apart from the rest: PRs 7 to last fill it (the 2 POST /v1/scans don't count), the next
	// PR gets 429, and a push to the default branch still gets its scan.
	last := 6 + maxQueuedPRs
	for n := 10; n <= last; n++ {
		if code, _ := gitHub("pull_request", opened(n)); code != 202 {
			t.Errorf("PR #%d, queued PR scan %d: %d, want 202", n, n-6, code)
		}
	}
	if code, _ := gitHub("pull_request", opened(last+1)); code != 429 {
		t.Errorf("queued PR scan %d: %d, want 429", maxQueuedPRs+1, code)
	}
	// Closing a PR cancels its queued scan, which frees its place for another PR.
	var closedScan int64
	var status string
	ownerPool.QueryRow(ctx, `SELECT id FROM scan WHERE repo_id = $1 AND pr = 11`, gh.ID).Scan(&closedScan)
	if code, _ := gitHub("pull_request", fmt.Appendf(nil, `{"action":"closed","number":11,"pull_request":{"head":{"sha":"%s"}},%s}`, randHex(20), repoJSON)); code != 204 {
		t.Errorf("PR #11 closed: %d, want 204", code)
	}
	if ownerPool.QueryRow(ctx, `SELECT status FROM scan WHERE id = $1`, closedScan).Scan(&status); status != "canceled" {
		t.Errorf("closed PR's queued scan %d: %q, want canceled", closedScan, status)
	}
	if code, _ := gitHub("pull_request", opened(last+1)); code != 202 {
		t.Errorf("PR #%d after PR #11 closed: %d, want 202", last+1, code)
	}
	ownerPool.Exec(ctx, `UPDATE scan SET status = 'running' WHERE repo_id = $1 AND ref = 'HEAD'`, gh.ID) // no queued HEAD scan to reuse
	if code, sc := gitHub("push", push(randHex(20))); code != 202 || sc.PR != nil || *sc.Ref != "HEAD" || sc.Status != "queued" {
		t.Errorf("push main with %d queued PR scans: %d %+v, want 202 and a new HEAD scan", maxQueuedPRs, code, sc)
	}
	ownerPool.Exec(ctx, `UPDATE scan SET status = 'running' WHERE id = $1`, prScan.ID)
	replay("running")
	// A delivery is remembered for hookWindow, also after its scan finished, by delivery id or by
	// body (the header is not signed, so a replay with a new id is still the same body).
	gitHubID := func(event, delivery string, body []byte) (int, int64) {
		code, b := req(s.GitHubHook, "POST", "/v1/hooks/x", string(body), map[string]string{"X-GitHub-Event": event,
			"X-GitHub-Delivery": delivery, "X-Hub-Signature-256": ghSig(s.GitHubSecret, body)})
		var out struct{ ID int64 }
		json.Unmarshal(b, &out)
		return code, out.ID
	}
	ownerPool.Exec(ctx, `UPDATE scan SET status = 'done' WHERE id = $1`, prScan.ID)
	replay("done")
	if code, id := gitHubID("pull_request", "a-new-delivery-id", pull); code != 202 || id != prScan.ID {
		t.Errorf("replay with another delivery id: %d scan %d, want 202 scan %d", code, id, prScan.ID)
	}
	ownerPool.Exec(ctx, `UPDATE scan SET status = 'done' WHERE repo_id = $1`, gh.ID) // no queued HEAD scan to reuse
	_, pushID := gitHubID("push", "delivery-6", push(randHex(20)))
	if code, id := gitHubID("push", "delivery-6", push(randHex(20))); code != 202 || id != pushID || id == 0 {
		t.Errorf("same delivery id, other body: %d scan %d, want 202 scan %d", code, id, pushID)
	}
	var seen int
	ownerPool.QueryRow(ctx, `SELECT count(*) FROM scan WHERE repo_id = $1 AND (pr = 7 OR id >= $2)`, gh.ID, pushID).Scan(&seen)
	if seen != 2 {
		t.Errorf("%d scans after replays of finished scans, want 2", seen)
	}
	// After the window the delivery is forgotten (rows pruned): the replay is a new event again.
	ownerPool.Exec(ctx, `UPDATE hook_delivery SET received_at = now() - interval '31 days'`)
	if code, id := gitHubID("pull_request", "", pull); code != 202 || id == prScan.ID {
		t.Errorf("replay after the window: %d scan %d, want 202 and a new scan", code, id)
	}
	if ownerPool.QueryRow(ctx, `SELECT count(*) FROM hook_delivery WHERE received_at < now() - interval '30 days'`).Scan(&seen); seen != 0 {
		t.Errorf("%d deliveries older than the window left", seen)
	}
	// Retargeting the PR (edited + changes.base) rescans it against the new target, even while a scan of the
	// same head and PR (against the old target) is still queued; an edit of anything else does not.
	queuedID := int64(0)
	ownerPool.QueryRow(ctx, `SELECT max(id) FROM scan WHERE repo_id = $1 AND pr = 7 AND status = 'queued'`, gh.ID).Scan(&queuedID)
	retarget := []byte(`{"action":"edited","number":7,"changes":{"base":{"ref":{"from":"release"}}},"pull_request":{"head":{"sha":"` + sha + `"},"base":{"ref":"main"}},` + repoJSON + `}`)
	if code, sc := gitHub("pull_request", retarget); code != 202 || queuedID == 0 || sc.ID == queuedID || sc.PR == nil || *sc.PR != 7 || *sc.Ref != sha {
		t.Errorf("PR retargeted: %d %+v, want 202 and a scan other than the queued %d", code, sc, queuedID)
	} else if ownerPool.QueryRow(ctx, `SELECT payload->>'base' FROM job WHERE payload->>'scan_id' = $1`, strconv.FormatInt(sc.ID, 10)).Scan(&payload); payload != "main" {
		t.Errorf("retargeted PR's job: base %q, want main", payload)
	}
	for name, c := range map[string]struct {
		event string
		body  string
	}{
		"push other branch": {"push", `{"ref":"refs/heads/dev","after":"` + sha2 + `",` + repoJSON + `}`},
		"push deleted":      {"push", `{"ref":"refs/heads/main","deleted":true,"after":"` + strings.Repeat("0", 40) + `",` + repoJSON + `}`},
		"pr closed":         {"pull_request", `{"action":"closed","number":7,"pull_request":{"head":{"sha":"` + sha + `"}},` + repoJSON + `}`},
		"pr title edited":   {"pull_request", `{"action":"edited","number":7,"changes":{"title":{"from":"x"}},"pull_request":{"head":{"sha":"` + sha + `"},"base":{"ref":"main"}},` + repoJSON + `}`},
		"unregistered repo": {"pull_request", `{"action":"opened","number":7,"pull_request":{"head":{"sha":"` + sha + `"}},"repository":{"html_url":"https://github.com/` + owner + `/other"}}`},
		"gitlab repo url":   {"push", `{"ref":"refs/heads/main","after":"` + sha2 + `","repository":{"html_url":"https://gitlab.test/` + owner + `/sub/proj","default_branch":"main"}}`},
		"ping":              {"ping", `{"zen":"x"}`},
	} {
		if code, _ := gitHub(c.event, []byte(c.body)); code != 204 {
			t.Errorf("%s: %d, want 204", name, code)
		}
	}
	if code, _ := gitHub("pull_request", []byte(`{"action":"opened","number":7,"pull_request":{"head":{"sha":"main"}},`+repoJSON+`}`)); code != 400 {
		t.Errorf("non-sha head: %d", code)
	}
	if code, _ := gitHub("pull_request", []byte(`{"action":"opened","number":8,"pull_request":{"head":{"sha":"`+sha+`"},"base":{"ref":"-x/../y"}},`+repoJSON+`}`)); code != 400 {
		t.Errorf("bad target branch: %d", code)
	}
	// A valid signature replayed with another body (here: the push body) is refused.
	if code, _ := hook(s.GitHubHook, map[string]string{"X-GitHub-Event": "push", "X-Hub-Signature-256": ghSig(s.GitHubSecret, pull)},
		[]byte(`{"ref":"refs/heads/main","after":"`+sha2+`",`+repoJSON+`}`)); code != 401 {
		t.Errorf("replayed signature: %d", code)
	}

	gitLab := func(event, body string) (int, scanRow) {
		return hook(s.GitLabHook, map[string]string{"X-Gitlab-Event": event, "X-Gitlab-Token": s.GitLabSecret}, []byte(body))
	}
	project := `"project":{"web_url":"https://gitlab.test/` + owner + `/sub/proj","default_branch":"main"}`
	mr := func(action, oldrev string) string {
		return `{"object_kind":"merge_request",` + project + `,"object_attributes":{"iid":3,"action":"` + action + `","oldrev":"` + oldrev +
			`","target_branch":"develop","last_commit":{"id":"` + sha + `"}}}`
	}
	if code, sc := gitLab("Merge Request Hook", mr("open", "")); code != 202 || sc.PR == nil || *sc.PR != 3 || *sc.Ref != sha || *sc.RepoID != gl.ID {
		t.Errorf("MR open: %d %+v", code, sc)
	} else if ownerPool.QueryRow(ctx, `SELECT payload->>'base' FROM job WHERE payload->>'scan_id' = $1`, strconv.FormatInt(sc.ID, 10)).Scan(&payload); payload != "develop" {
		t.Errorf("MR job's target branch: %q", payload)
	}
	if code, sc := gitLab("Merge Request Hook", mr("update", sha2)); code != 202 || sc.PR == nil {
		t.Errorf("MR update with commits: %d %+v", code, sc)
	}
	if code, _ := gitLab("Merge Request Hook", mr("update", "")); code != 204 {
		t.Errorf("MR update without commits (title edit): %d", code)
	}
	// An update that retargets the MR (changes.target_branch, no new commits) rescans it, not reusing the
	// queued scan of the same head against the old target.
	var mrQueued int64
	ownerPool.QueryRow(ctx, `SELECT min(id) FROM scan WHERE repo_id = $1 AND pr = 3 AND ref = $2 AND status = 'queued'`, gl.ID, sha).Scan(&mrQueued)
	retargetMR := `{"object_kind":"merge_request",` + project + `,"changes":{"target_branch":{"previous":"develop","current":"main"}},` +
		`"object_attributes":{"iid":3,"action":"update","target_branch":"main","last_commit":{"id":"` + sha + `"}}}`
	if code, sc := gitLab("Merge Request Hook", retargetMR); code != 202 || mrQueued == 0 || sc.ID == mrQueued || sc.PR == nil || *sc.PR != 3 {
		t.Errorf("MR retargeted: %d %+v, want 202 and a scan other than the queued %d", code, sc, mrQueued)
	} else if ownerPool.QueryRow(ctx, `SELECT payload->>'base' FROM job WHERE payload->>'scan_id' = $1`, strconv.FormatInt(sc.ID, 10)).Scan(&payload); payload != "main" {
		t.Errorf("retargeted MR's job: base %q, want main", payload)
	}
	if code, sc := gitLab("Push Hook", `{"ref":"refs/heads/main","checkout_sha":"`+sha2+`",`+project+`}`); code != 202 || sc.PR != nil || *sc.Ref != "HEAD" {
		t.Errorf("GitLab push: %d %+v", code, sc)
	}
	// GitLab's delivery id is X-Gitlab-Event-UUID; remembered after the scan finished
	glPush := func(uuid string) (int, scanRow) {
		return hook(s.GitLabHook, map[string]string{"X-Gitlab-Event": "Push Hook", "X-Gitlab-Token": s.GitLabSecret, "X-Gitlab-Event-UUID": uuid},
			[]byte(`{"ref":"refs/heads/main","checkout_sha":"`+randHex(20)+`",`+project+`}`))
	}
	_, first := glPush("uuid-1")
	ownerPool.Exec(ctx, `UPDATE scan SET status = 'done' WHERE repo_id = $1`, gl.ID)
	if code, sc := glPush("uuid-1"); code != 202 || sc.ID != first.ID || first.ID == 0 {
		t.Errorf("GitLab redelivery of uuid-1: %d scan %d, want scan %d", code, sc.ID, first.ID)
	}
	if code, _ := hook(s.GitLabHook, map[string]string{"X-Gitlab-Event": "Push Hook", "X-Gitlab-Token": s.GitHubSecret}, []byte(mr("open", ""))); code != 401 {
		t.Errorf("GitLab wrong token: %d", code)
	}

	// Delete: 204, then 404; its scans stay (repo_id null) and a queued one fails with repo_deleted, without retry.
	if code, _ := req(s.DeleteRepo, "DELETE", "/v1/repos/x", "", nil, "id", strconv.FormatInt(gl.ID, 10)); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := req(s.DeleteRepo, "DELETE", "/v1/repos/x", "", nil, "id", strconv.FormatInt(gl.ID, 10)); code != 404 {
		t.Errorf("delete again: %d", code)
	}
	var orphan int64
	if err := s.Pool.QueryRow(ctx, `SELECT id FROM scan WHERE path = $1 AND repo_id IS NULL AND cancel_requested_at IS NULL ORDER BY id LIMIT 1`, gl.URL).Scan(&orphan); err != nil {
		t.Fatalf("scans of a deleted repo: %v", err)
	}
	// Files of a killed attempt are removed before the repo lookup fails. Worker side.
	s.Pool = ownerPool
	s.Pool.Exec(ctx, `UPDATE scan SET status = 'queued' WHERE id = $1`, orphan) // all of them were marked done above
	s.CloneDir = t.TempDir()
	n := strconv.FormatInt(orphan, 10)
	left := []string{filepath.Join(s.CloneDir, n, "big"), filepath.Join(s.CloneDir, n+".token"), filepath.Join(s.BlobDir, "scans", n, "src", "big")}
	for _, p := range left {
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, nil, 0o600)
	}
	if err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, orphan)); err == nil || !strings.Contains(err.Error(), "not retried") {
		t.Errorf("scan of a deleted repo: %v", err)
	}
	for _, p := range left {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s left after the attempt", p)
		}
	}
	var sc scanRow
	json.Unmarshal(call(t, s.Get, "/v1/scans/x", "id", strconv.FormatInt(orphan, 10)).Body.Bytes(), &sc)
	if sc.Status != "failed" || sc.Error == nil || *sc.Error != "repo_deleted" || sc.Repo == nil || *sc.Repo != gl.URL {
		t.Errorf("orphan scan: %+v", sc)
	}
}

// TestFeedback posts the summary of a seeded PR/MR scan to fake GitHub, GitLab and Gitea APIs, twice: one status per
// scan, one comment created then edited (never a second one), a look-alike comment by someone else left alone, repo
// text escaped, the app link; a failed scan gets an error status; no token = no request at all.
func TestFeedback(t *testing.T) {
	for _, provider := range []string{"github", "gitlab", "gitea"} {
		t.Run(provider, func(t *testing.T) {
			s, ctx, owner := gitDBService(t)
			project, base := owner+"/app", "https://github.com/"
			switch provider {
			case "gitlab":
				project, base = owner+"/sub/app", "https://gitlab.test/"
			case "gitea":
				base = "https://gitea.test/"
			}
			token := "fake-" + randHex(16)
			f := fakeForge(t, provider, token, project, 5)
			h := s.host(provider)
			h.API = f.URL + map[string]string{"gitlab": "/api/v4", "gitea": "/api/v1"}[provider]
			s.PublicURL = "https://berite.example"
			var repoID int64
			if err := s.Pool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ($1, $2) RETURNING id`, provider, base+project).Scan(&repoID); err != nil {
				t.Fatal(err)
			}
			f.comments = append(f.comments, fcomment{1, summaryMarker + " planted", "mallory"}, fcomment{2, "LGTM", forgeUser})
			scan := func(status string, findings []up) (int64, string) {
				sha := randHex(20)
				var id int64
				if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status, error) VALUES ($1, $2, $3, $4, $4, 5, $5,
					CASE WHEN $5 = 'failed' THEN 'clone_failed' END) RETURNING id`, base+project, scanners, repoID, sha, status).Scan(&id); err != nil {
					t.Fatal(err)
				}
				for _, u := range findings { // as run stores a PR/MR scan's findings
					u.key += "#pr/5"
					if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(u, base+project+"#pr/5", id)...); err != nil {
						t.Fatal(err)
					}
				}
				return id, sha
			}
			hostile := up{key: randHex(8), kind: "secret", scanner: "gitleaks", ruleID: "aws-access-token", title: "<img src=x onerror=alert(1)> @alice",
				file: "x|y](http://evil.example)", line: 3, severity: "high"}
			dep := up{key: randHex(8), kind: "dependency", scanner: "grype", ruleID: "CVE-2021-23337", title: "Command injection in lodash",
				file: "package-lock.json", severity: "medium", purl: "pkg:npm/lodash@4.17.15"}
			twin := dep // another advisory of the package, with the same title
			twin.key, twin.ruleID = randHex(8), "GHSA-aaaa-bbbb-cccc"

			// Without a token: nothing is sent.
			id1, _ := scan("done", []up{hostile, dep, twin})
			s.feedback(ctx, id1)
			if len(f.statuses)+f.creates+f.bad != 0 {
				t.Fatalf("no token, but the fake got %d statuses, %d comments, %d bad", len(f.statuses), f.creates, f.bad)
			}
			h.Token = token
			s.feedback(ctx, id1)
			f.mu.Lock()
			body := ""
			if len(f.comments) == 3 {
				body = f.comments[2].Body
			}
			f.mu.Unlock()
			for _, want := range []string{summaryMarker + "\n", "**3 open findings, 3 new.**", "| Open | 0 | 1 | 2 | 0 | 0 |", "| New | 0 | 1 | 2 | 0 | 0 |",
				"By kind: dependency 2 · secret 1",
				"| high | secret | `<img src=x onerror=alert(1)> @alice` | `x\\|y](http://evil.example):3` |",
				"| medium | dependency | `CVE-2021-23337: Command injection in lodash (pkg:npm/lodash@4.17.15)` | `package-lock.json` |",
				"| medium | dependency | `GHSA-aaaa-bbbb-cccc: Command injection in lodash (pkg:npm/lodash@4.17.15)` | `package-lock.json` |",
				fmt.Sprintf("[Scan %d in Berite](https://berite.example/app/#/scans/%d)", id1, id1)} {
				if !strings.Contains(body, want) {
					t.Errorf("summary lacks %q:\n%s", want, body)
				}
			}
			if strings.Index(body, "| high |") > strings.Index(body, "| medium |") {
				t.Errorf("top findings not by severity:\n%s", body)
			}
			// The base branch has lodash now (a branch scan): the next PR scan still sees it, but it is not new.
			var branch int64
			if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, status) VALUES ($1, $2, $3, 'main', 'done') RETURNING id`,
				base+project, scanners, repoID).Scan(&branch); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(dep, base+project, branch)...); err != nil {
				t.Fatal(err)
			}
			id2, sha2 := scan("done", []up{dep}) // second push to the PR: the secret is gone, lodash stays (not new)
			s.feedback(ctx, id2)
			id3, sha3 := scan("failed", nil)
			s.feedback(ctx, id3)

			f.mu.Lock()
			defer f.mu.Unlock()
			if f.bad != 0 || f.creates != 1 || f.edits != 2 || len(f.comments) != 3 || f.comments[0].Body != summaryMarker+" planted" {
				t.Fatalf("comments: %d bad, %d created, %d edited, %+v", f.bad, f.creates, f.edits, f.comments)
			}
			if len(f.statuses) != 3 {
				t.Fatalf("statuses: %+v", f.statuses)
			}
			fail, ok, errState, name := "failure", "success", "error", "context"
			if provider == "gitlab" {
				fail, errState, name = "failed", "failed", "name"
			}
			st := f.statuses
			if st[0]["state"] != fail || st[0][name] != "berite" || st[0]["target_url"] != fmt.Sprintf("https://berite.example/app/#/scans/%d", id1) ||
				st[0]["description"] != "3 new (1 critical/high), 3 open" || st[1]["state"] != ok || st[1]["sha"] != sha2 ||
				st[1]["description"] != "0 new (0 critical/high), 1 open" || st[2]["state"] != errState || st[2]["sha"] != sha3 {
				t.Errorf("statuses: %+v", st)
			}
			if c := f.comments[2].Body; !strings.HasPrefix(c, summaryMarker) || !strings.Contains(c, "could not scan") || !strings.Contains(c, "`clone_failed`") {
				t.Errorf("comment after the failed scan: %q", c)
			}
		})
	}
}

// TestFeedbackSameCommit: two scans of one PR head (a retarget rescans the same commit). The newer one posts first; the
// older one ending late then leaves both the commit status and the comment alone.
func TestFeedbackSameCommit(t *testing.T) {
	for _, provider := range []string{"github", "gitea"} {
		t.Run(provider, func(t *testing.T) {
			s, ctx, owner := gitDBService(t)
			project, base := owner+"/app", map[string]string{"github": "https://github.com/", "gitea": "https://gitea.test/"}[provider]
			token := "fake-" + randHex(16)
			f := fakeForge(t, provider, token, project, 5)
			h := s.host(provider)
			h.API, h.Token = f.URL+map[string]string{"gitea": "/api/v1"}[provider], token
			var repoID, older, newer int64
			if err := s.Pool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ($1, $2) RETURNING id`, provider, base+project).Scan(&repoID); err != nil {
				t.Fatal(err)
			}
			sha := randHex(20)
			for _, c := range []struct {
				id     *int64
				status string
			}{{&older, "failed"}, {&newer, "done"}} {
				if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status, error) VALUES ($1, $2, $3, $4, $4, 5, $5,
					CASE WHEN $5 = 'failed' THEN 'clone_failed' END) RETURNING id`, base+project, scanners, repoID, sha, c.status).Scan(c.id); err != nil {
					t.Fatal(err)
				}
			}
			s.feedback(ctx, newer)
			s.feedback(ctx, older)
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.bad != 0 || len(f.statuses) != 1 || f.statuses[0]["state"] != "success" || f.statuses[0]["sha"] != sha || f.creates != 1 || f.edits != 0 {
				t.Errorf("%d bad, statuses %+v, %d comments created, %d edited; want only the newer scan's", f.bad, f.statuses, f.creates, f.edits)
			}
		})
	}
}

// TestFeedbackIgnoreFile: a PR/MR's new findings that the target branch's .beriteignore ignored are counted in
// the status and the comment and listed, so code added under an ignored folder shows up in review; one the base has
// too is not new. They do not fail the status.
func TestFeedbackIgnoreFile(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	asset := "https://github.com/" + owner + "/app"
	var id, baseID int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, ref, pr, status) VALUES ($1, $2, $3, 5, 'done') RETURNING id`,
		asset, scanners, randHex(20)).Scan(&id); err != nil {
		t.Fatal(err)
	}
	s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, ref, status) VALUES ($1, $2, 'main', 'done') RETURNING id`, asset, scanners).Scan(&baseID)
	open := up{key: randHex(8), kind: "sast", scanner: "bandit", ruleID: "B602", title: "shell=True", file: "src/app.py", line: 4, severity: "medium"}
	hidden := up{key: randHex(8), kind: "sast", scanner: "bandit", ruleID: "B307", title: "eval", file: "rules/js/evil.py", line: 2, severity: "high"}
	old := up{key: randHex(8), kind: "sast", scanner: "bandit", ruleID: "B101", title: "assert", file: "rules/js/old.py", line: 1, severity: "low"}
	// old is on the base too: not new.
	if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(old, asset, baseID)...); err != nil {
		t.Fatal(err)
	}
	for _, u := range []up{open, hidden, old} {
		u.key += "#pr/5"
		if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(u, asset+"#pr/5", id)...); err != nil {
			t.Fatal(err)
		}
	}
	s.Pool.Exec(ctx, `UPDATE finding SET status = 'ignored', ignored_reason = 'ignore_file', ignored_note = 'rules/js/ (line 1)', ignored_at = now()
		WHERE asset = $1 AND file LIKE 'rules/js/%'`, asset+"#pr/5")
	state, desc, body, err := s.summary(ctx, id, "done", nil, randHex(20), "")
	if err != nil || state != "success" || desc != "1 new (0 critical/high), 1 open, 1 ignored by .beriteignore" {
		t.Errorf("status: %v %q %q", err, state, desc)
	}
	for _, want := range []string{"**1 open findings, 1 new.** **1 new ignored by .beriteignore.**", "**New findings** (top 1 of 1)",
		"**New findings ignored by .beriteignore** (top 1 of 1)", "| high | sast | `eval` | `rules/js/evil.py:2` |"} {
		if !strings.Contains(body, want) {
			t.Errorf("comment lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "old.py") || strings.Index(body, "evil.py") < strings.Index(body, "src/app.py") {
		t.Errorf("comment lists the base's finding or puts the ignored ones first:\n%s", body)
	}
}

// TestFeedbackBlinded: a PR/MR scan where a SAST tool's results are missing (by_tool null, its blind "." gap), or
// a secrets scanner's (a secrets gap; one stored before Betterleaks names no scanner: Gitleaks'),
// gets an error status naming the tool and one comment line per blinded tool, even with no new finding; the same PR
// with all tools' results fails on its new high; a clean one passes.
func TestFeedbackBlinded(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	asset := "https://github.com/" + owner + "/app"
	high := up{key: randHex(8), kind: "sast", scanner: "bandit", ruleID: "B602", title: "shell=True", file: "deploy.py", line: 5, severity: "high"}
	gap := func(eco, what, reason string) string {
		return fmt.Sprintf(`{"file": ".", "check": "code", "ecosystem": %q, "count": 1, "examples": [%q], "reason": %q}`, eco, what, reason)
	}
	banditGap, ogGap := fmt.Sprintf(capGapReason, "Bandit", "report had over 20000 findings"), fmt.Sprintf(opengrepUnfinished, "still running after 10m0s")
	for _, c := range []struct {
		name, byTool, gaps string
		findings           []up
		state, desc        string
		body               []string
	}{
		{"control", `{"bandit": 0, "gosec": 0, "opengrep": 0}`, `[]`, []up{high}, "failure", "1 new (1 critical/high), 1 open", nil},
		{"clean", `{"bandit": 0, "gosec": 0, "opengrep": 0}`, `[]`, nil, "success", "0 new (0 critical/high), 0 open", nil},
		// a parse gap of the same ecosystem comes first: the reason is drop's, the last one
		{"bomb", `{"bandit": null, "gosec": 0, "opengrep": null}`,
			`[{"file": ".", "check": "code", "ecosystem": "Python", "count": 1, "examples": ["x"], "reason": "parse"}, ` + gap("Python", "report had over 20000 findings", banditGap) + `, ` + gap("Code", "still running after 10m0s", ogGap) + `]`,
			nil, "error", "Bandit's results are missing (report had over 20000 findings); Opengrep's results are missing (still running after 10m0s); 0 new (0 critica…",
			[]string{"**Not checked**", "- " + banditGap + "\n", "- " + ogGap + "\n"}},
		// gosec loaded nothing (an error without a package); its blind "." gap is the parse's own
		{"gosec", `{"bandit": 0, "gosec": null, "opengrep": 0}`,
			`[{"file": ".", "check": "code", "ecosystem": "Go", "count": 1, "examples": ["/usr/local/go/pkg/tool/linux_amd64/compile: signal: killed"], "reason": "` + gosecTreeGap + `"}]`,
			nil, "error", "gosec's results are missing (/usr/local/go/pkg/tool/linux_amd64/compile: signal: killed); 0 new (0 critical/high), 0 open",
			[]string{"**Not checked**", "- " + gosecTreeGap + "\n"}},
		// the same next to a sub-package's non-blind types gap (a non-vendored module, offline)
		{"gosec-sub", `{"bandit": 0, "gosec": null, "opengrep": 0}`,
			`[{"file": ".", "check": "code", "ecosystem": "Go", "count": 1, "examples": ["/usr/local/go/pkg/tool/linux_amd64/compile: signal: killed"], "reason": "` + gosecTreeGap + `"}, ` +
				`{"file": "sub", "check": "code", "ecosystem": "Go", "count": 1, "examples": ["could not import github.com/pkg/errors (invalid package name: \"\")"], "reason": "` + gosecTypesGap + `"}]`,
			nil, "error", "gosec's results are missing (/usr/local/go/pkg/tool/linux_amd64/compile: signal: killed); 0 new (0 critical/high), 0 open",
			[]string{"**Not checked**", "- " + gosecTreeGap + "\n"}},
		// Gitleaks ran out of memory: no file was checked for secrets
		{"secrets", `{"bandit": 0, "gosec": 0, "opengrep": 0}`,
			`[{"file": ".", "check": "secrets", "ecosystem": "", "count": 1, "examples": ["killed at its memory limit"], "reason": "` + "Gitleaks" + secretsOOMReason + `"}]`,
			nil, "error", "Gitleaks' results are missing (killed at its memory limit); 0 new (0 critical/high), 0 open",
			[]string{"**Not checked**", "- " + "Gitleaks" + secretsOOMReason}},
		// both secrets scanners: Gitleaks out of memory, Betterleaks unfinished
		{"secrets-both", `{"bandit": 0, "gosec": 0, "opengrep": 0}`,
			`[{"file": ".", "check": "secrets", "scanner": "gitleaks", "ecosystem": "", "count": 1, "examples": ["killed at its memory limit"], "reason": "` + "Gitleaks" + secretsOOMReason + `"}, ` +
				`{"file": ".", "check": "secrets", "scanner": "betterleaks", "ecosystem": "", "count": 1, "examples": ["scan incomplete"], "reason": "Betterleaks did not finish"}]`,
			nil, "error", "Gitleaks' results are missing (killed at its memory limit); Betterleaks' results are missing (scan incomplete); 0 new (0 critical/high), 0 …",
			[]string{"**Not checked**", "- " + "Gitleaks" + secretsOOMReason + "\n", "- Betterleaks did not finish"}},
	} {
		var id int64
		if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, ref, pr, status, sast_not_reported, coverage_gaps)
			VALUES ($1, $2, $3, 5, 'done', jsonb_build_object('count', 0, 'by_tool', $4::jsonb, 'min_severity', 'medium'), $5::jsonb) RETURNING id`,
			asset, scanners, randHex(20), c.byTool, c.gaps).Scan(&id); err != nil {
			t.Fatal(err)
		}
		for _, u := range c.findings {
			u.key += "#pr/5"
			if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(u, asset+"#pr/5", id)...); err != nil {
				t.Fatal(err)
			}
		}
		state, desc, body, err := s.summary(ctx, id, "done", nil, randHex(20), "")
		if err != nil || state != c.state || desc != c.desc {
			t.Errorf("%s: %v %s %q", c.name, err, state, desc)
		}
		for _, want := range c.body {
			if !strings.Contains(body, want) {
				t.Errorf("%s: comment lacks %q:\n%s", c.name, want, body)
			}
		}
		if (c.state == "error") != strings.Contains(body, "Not checked") || strings.Contains(body, "parse") {
			t.Errorf("%s: comment:\n%s", c.name, body)
		}
	}
}

// TestFeedbackNewGaps: a PR/MR's code and dependency gaps the default branch's latest scan lacks (same check and
// file) are named in the comment, at most 5 then a count, file names inert; the status stays as it was. A gap the
// default branch has too (a vendored jquery.min.js) is not named, nor one listed as an error already.
func TestFeedbackNewGaps(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	asset := "https://github.com/" + owner + "/app"
	var repoID int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ('github', $1) RETURNING id`, asset).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	gap := func(check, file string) string {
		return fmt.Sprintf(`{"file": %q, "check": %q, "ecosystem": "JavaScript", "count": 1, "examples": [], "reason": "why"}`, file, check)
	}
	scan := func(pr any, ref, byTool string, gaps ...string) int64 {
		var id int64
		if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, pr, status, sast_not_reported, coverage_gaps)
			VALUES ($1, $2, $3, $4, $5, 'done', jsonb_build_object('count', 0, 'by_tool', $6::jsonb, 'min_severity', 'medium'), $7::jsonb) RETURNING id`,
			asset, scanners, repoID, ref, pr, byTool, "["+strings.Join(gaps, ", ")+"]").Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	ok := `{"bandit": 0, "gosec": 0, "opengrep": 0}`
	scan(nil, "HEAD", ok, gap("code", "vendor/jquery.min.js"), gap("code", "evil.min.js")) // an older default-branch scan
	scan(nil, "HEAD", ok, gap("code", "vendor/jquery.min.js"), gap("vulnerabilities", "evil.min.js"))
	scan(nil, "feature", ok, gap("code", "lib.min.js")) // another branch's gap is no base
	hostile := "x` @admin <img src=x>|[a](http://e).min.js"
	for _, c := range []struct {
		name, byTool string
		gaps         []string
		want         []string
		not          []string
	}{
		{"one new", ok, []string{gap("code", "vendor/jquery.min.js"), gap("code", "evil.min.js")},
			[]string{"**Left unchecked by this change**", "\n- code: `evil.min.js`"}, []string{"jquery"}},
		{"base only", ok, []string{gap("code", "vendor/jquery.min.js")}, nil, []string{"Left unchecked"}},
		{"seven", ok, []string{gap("code", "a1.js"), gap("code", "a2.js"), gap("vulnerabilities", "package-lock.json"), gap("code", "a4.js"),
			gap("code", "a5.js"), gap("code", "a6.js"), gap("code", "lib.min.js")},
			[]string{"\n- code: `a1.js`\n- code: `a2.js`\n- dependencies: `package-lock.json`\n- code: `a4.js`\n- code: `a5.js`\n- and 2 more, listed in the scan"},
			[]string{"a6.js"}},
		{"hostile", ok, []string{gap("code", hostile)}, []string{"\n- code: `x' @admin <img src=x>\\|[a](http://e).min.js`"}, nil},
		// Opengrep's results missing: its "." gap is an error line already
		{"error", `{"bandit": 0, "gosec": 0, "opengrep": null}`, []string{`{"file": ".", "check": "code", "ecosystem": "Code", "count": 1, "examples": ["x"], "reason": "unfinished"}`},
			[]string{"**Not checked**", "\n- unfinished"}, []string{"Left unchecked"}},
	} {
		id := scan(5, randHex(20), c.byTool, c.gaps...)
		state, desc, body, err := s.summary(ctx, id, "done", nil, randHex(20), "")
		if want := map[bool]string{true: "error", false: "success"}[c.name == "error"]; err != nil || state != want || !strings.HasSuffix(desc, "0 new (0 critical/high), 0 open") {
			t.Errorf("%s: %v %s %q", c.name, err, state, desc)
		}
		for _, w := range c.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: comment lacks %q:\n%s", c.name, w, body)
			}
		}
		for _, w := range c.not {
			if strings.Contains(body, w) {
				t.Errorf("%s: comment has %q:\n%s", c.name, w, body)
			}
		}
	}
}
