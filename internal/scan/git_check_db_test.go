package scan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

// gitCheckService is a gitDBService whose pool has the worker's grants, with no provider reported yet, and state, which
// reads one provider and the worker's state from GET /v1/repos as the api role.
func gitCheckService(t *testing.T) (s *Service, api *Service, ctx context.Context, owner string, state func(name string) (gitCheckRow, string)) {
	t.Helper()
	s, ctx, owner = gitDBService(t)
	admin := s.Pool
	clean := func() {
		admin.Exec(context.Background(), `DELETE FROM git_provider`)
		admin.Exec(context.Background(), `DELETE FROM repo WHERE url LIKE $1`, "%/"+owner+"/%") // gitDBService's own runs as the worker's role by then
	}
	clean()
	t.Cleanup(clean)
	a := *s
	a.Pool = rolePool(t, ctx, "berite_api")
	api = &a
	s.Pool = rolePool(t, ctx, "berite_worker")
	return s, api, ctx, owner, func(name string) (gitCheckRow, string) {
		t.Helper()
		code, b := req(api.ListRepos, "GET", "/v1/repos", "", nil)
		var list struct {
			Worker    string
			Providers []gitCheckRow
		}
		if err := json.Unmarshal(b, &list); err != nil || code != 200 {
			t.Fatalf("%d %s", code, b)
		}
		for _, p := range list.Providers {
			if p.Name == name {
				return p, list.Worker
			}
		}
		t.Fatalf("no %s in %s", name, b)
		return gitCheckRow{}, ""
	}
}

type gitCheckRow struct {
	Name       string
	Since      *time.Time
	CheckedAt  *time.Time `json:"checked_at"`
	CheckError *string    `json:"check_error"`
}

// checked waits for the check's outcome: nothing else waits for it.
func checked(t *testing.T, state func(string) (gitCheckRow, string), name string) gitCheckRow {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if p, _ := state(name); p.CheckedAt != nil {
			return p
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not checked after 20 s", name)
		}
	}
}

// What a Gitea 28.4.0, a Forgejo 17.0.2 and a GitLab 19.6.3 answered; [token] stands for the token, which Forgejo
// repeats. GitLab gave 200 to every project and group token; the classic scope answer is from its API docs.
const (
	giteaScope     = `{"message":"token does not have at least one of required scope(s), required=[read:user], token scope=read:repository","url":"https://localhost:3000/api/swagger"}`
	forgejoScope   = `{"message":"token does not have at least one of required scope(s): [read:user]","url":"https://localhost:3000/api/swagger"}`
	forgejoRefused = `{"message":"token is malformed: token contains an invalid number of segments\naccess token does not exist [sha: [token]]\ntask with token \"[token]\": resource does not exist"}`
	giteaBlocked   = `{"message":"This account is prohibited from signing in, please contact your site administrator."}`
	gitlabFine     = `{"error":"insufficient_granular_scope"}`
	gitlabBlocked  = `{"message":"403 Forbidden - Your account has been blocked."}`
	gitlabScope    = `{"error":"insufficient_scope","error_description":"The request requires higher privileges than provided by the access token.","scope":"api read_api"}`
)

// TestTokenCheck: one GET with the token says whether the host knows it, and only the time and a class are stored, never
// the token or the answer. A 403 counts as known only when it names the missing scope: a blocked user's token gets a 403
// too, and that one can't clone. A redirect is not followed, so the token stays with its host. since, the worker's start,
// is not touched.
func TestTokenCheck(t *testing.T) {
	s, _, ctx, _, state := gitCheckService(t)
	logs := captureLogs(t)
	token := "made-up-" + randHex(16)
	old := gitCheckTimeout
	gitCheckTimeout = 500 * time.Millisecond
	t.Cleanup(func() { gitCheckTimeout = old })
	var strayed atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { strayed.Add(1) }))
	t.Cleanup(other.Close)
	path := map[string]string{"github": "/rate_limit", "gitlab": "/personal_access_tokens/self", "gitea": "/user"}

	for _, c := range []struct {
		what, provider string
		code           int
		body           string
		header         []string
		want           string // "" = accepted
	}{
		{"accepted", "github", 200, `{"resources":{"core":{"limit":5000}}}`, nil, ""},
		{"accepted", "gitlab", 200, `{"id":4,"active":true}`, nil, ""},
		{"accepted", "gitea", 200, `{"id":2,"login":"bot"}`, nil, ""},
		{"clone only, Gitea", "gitea", 403, giteaScope, nil, ""},
		{"clone only, Forgejo", "gitea", 403, forgejoScope, nil, ""},
		{"clone only", "gitlab", 403, gitlabScope, nil, ""},
		{"fine-grained, without the right to read itself", "gitlab", 403, gitlabFine, nil, ""},
		{"unknown", "github", 401, `{"message":"Bad credentials"}`, nil, "refused"},
		{"unknown", "gitlab", 401, `{"message":"401 Unauthorized"}`, nil, "refused"},
		{"unknown, the answer has the token in it", "gitea", 401, forgejoRefused, nil, "refused"},
		{"its user is blocked", "gitea", 403, giteaBlocked, nil, "refused"},
		{"its user is blocked", "gitlab", 403, gitlabBlocked, nil, "refused"},
		{"revoked or expired", "gitlab", 401, `{"error":"invalid_token"}`, nil, "refused"},
		{"rate limited", "github", 403, `{"message":"API rate limit exceeded"}`, []string{"X-RateLimit-Remaining", "0"}, "unreachable"},
		{"locked for a while after bad logins, a valid token too", "github", 403, `{"message":"Maximum number of login attempts exceeded."}`, nil, "unreachable"},
		{"no such route", "gitlab", 404, `{"error":"404 Not Found"}`, nil, "unreachable"},
		{"server error", "github", 500, `[token]`, nil, "unreachable"},
		{"a proxy's sign-in page", "gitea", 200, `<html>Sign in</html>`, nil, "unreachable"},
		{"a gateway's sign-in answer", "gitlab", 200, `{"error":"login_required"}`, nil, "unreachable"},
		{"maintenance", "github", 200, `{"status":"maintenance"}`, nil, "unreachable"},
		{"cut short", "gitea", 200, `{"login":"bot"`, nil, "unreachable"},
		{"headers over the limit", "gitea", 200, `{"login":"bot"}`, []string{"X-Long", strings.Repeat("a", 70<<10)}, "unreachable"},
		{"a web page of a 403", "gitea", 403, `<html itemscope itemtype="http://schema.org/WebPage">Access denied</html>`, nil, "refused"},
		{"rate limited, by scope", "gitlab", 403, `{"message":"limit for \"insufficient_scope\" answers"}`, []string{"Retry-After", "60"}, "unreachable"},
		{"rate limited, by scope", "github", 403, `{"message":"limit for this scope"}`, nil, "unreachable"},
		{"redirect to another host", "gitlab", 302, ``, []string{"Location", other.URL}, "unreachable"},
		{"hangs", "github", 0, ``, nil, "unreachable"},
	} {
		t.Run(c.provider+" "+c.what, func(t *testing.T) {
			asked := make(chan string, 9)
			release := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got := r.Header.Get("Authorization")
				if c.provider == "gitlab" {
					got = "Bearer " + r.Header.Get("PRIVATE-TOKEN")
				}
				asked <- r.Method + " " + r.URL.String() + " " + got
				if c.code == 0 {
					<-release
					return
				}
				for i := 0; i+1 < len(c.header); i += 2 {
					w.Header().Set(c.header[i], c.header[i+1])
				}
				w.WriteHeader(c.code)
				io.WriteString(w, strings.ReplaceAll(c.body, "[token]", token))
			}))
			defer srv.Close()
			defer close(release)
			h := s.host(c.provider)
			h.API, h.Token = srv.URL, token
			defer func() { h.Token = "" }()
			if err := s.ReportProviders(ctx); err != nil { // a new start: nothing is checked yet
				t.Fatal(err)
			}
			before, _ := state(c.provider)
			if before.CheckedAt != nil || before.CheckError != nil {
				t.Errorf("after a start: checked %v %v", before.CheckedAt, before.CheckError)
			}
			start := time.Now()
			s.checkToken(ctx, *h)
			if d := time.Since(start); d > 10*time.Second { // the client's own limit is 20 s
				t.Errorf("the check took %s", d)
			}
			after, _ := state(c.provider)
			if after.CheckedAt == nil || time.Since(*after.CheckedAt).Abs() > time.Minute || deref(after.CheckError) != c.want {
				t.Errorf("checked %v, error %q, want %q", after.CheckedAt, deref(after.CheckError), c.want)
			}
			if !after.Since.Equal(*before.Since) {
				t.Errorf("the check moved since: %v, was %v", after.Since, before.Since)
			}
			if want := "GET " + path[c.provider] + " Bearer " + token; len(asked) != 1 || <-asked != want {
				t.Errorf("want one request, %q", want)
			}
		})
	}
	if strayed.Load() != 0 {
		t.Error("the check followed a redirect to another host")
	}

	h := s.host("gitea")
	h.Token = token
	h.API = "http://127.0.0.1:1" // nothing listens there
	s.checkToken(ctx, *h)
	if p, _ := state("gitea"); deref(p.CheckError) != "unreachable" {
		t.Errorf("no server: %q", deref(p.CheckError))
	}
	if strings.Contains(logs.String(), token) || strings.Contains(logs.String(), "prohibited") || strings.Contains(logs.String(), "Bad credentials") {
		t.Errorf("the token or the server's answer in the log: %s", logs)
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM git_provider x WHERE strpos(x::text, $1) > 0`, token).Scan(&n); err != nil || n != 0 {
		t.Errorf("the token in %d rows (%v)", n, err)
	}
}

// TestTokenCheckWaits: neither the worker's start nor a repository scan waits for a check, a host without a token gets no
// request, and a scan checks its own host only. The server here never answers before the test lets it.
func TestTokenCheckWaits(t *testing.T) {
	s, api, ctx, owner, state := gitCheckService(t)
	s.Docker = docker.New(filepath.Join(t.TempDir(), "none.sock")) // no Docker: the clone fails at once
	release := make(chan struct{})
	var asked [3]atomic.Int32
	for i, h := range []*GitHost{&s.GitHub, &s.GitLab, &s.Gitea} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked[i].Add(1)
			<-release
			io.WriteString(w, `{"resources":{},"login":"bot"}`)
		}))
		t.Cleanup(srv.Close)
		h.API = srv.URL
	}
	t.Cleanup(func() { close(release) })                 // before the servers' Close, which waits for what they still hold
	s.GitHub.Token, s.Gitea.Token = "made-up", "made-up" // none for GitLab

	start := time.Now()
	if err := s.ReportProviders(ctx); err != nil {
		t.Fatal(err)
	}
	s.CheckTokens(ctx)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the start waited %s for a server that doesn't answer", d)
	}
	if p, _ := state("github"); p.CheckedAt != nil {
		t.Error("checked before the server answered")
	}
	for asked[0].Load() == 0 || asked[2].Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	release <- struct{}{}
	release <- struct{}{}
	at := *checked(t, state, "github").CheckedAt
	checked(t, state, "gitea")
	if p, _ := state("gitlab"); p.CheckedAt != nil || asked[1].Load() != 0 {
		t.Errorf("no token: %d requests, checked %v", asked[1].Load(), p.CheckedAt)
	}

	code, b := req(api.CreateRepo, "POST", "/v1/repos", `{"url":"https://github.com/`+owner+`/app"}`, nil)
	var repo, sc struct{ ID int64 }
	if json.Unmarshal(b, &repo); code != 201 {
		t.Fatalf("%d %s", code, b)
	}
	code, b = req(api.Create, "POST", "/v1/scans", `{"repo_id":`+strconv.FormatInt(repo.ID, 10)+`}`, nil)
	if json.Unmarshal(b, &sc); code != 202 {
		t.Fatalf("%d %s", code, b)
	}
	start = time.Now()
	if err := s.RunJob(ctx, []byte(`{"scan_id":`+strconv.FormatInt(sc.ID, 10)+`}`)); err == nil {
		t.Error("the scan worked without Docker")
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("the scan waited %s for a server that doesn't answer", d)
	}
	for deadline := time.Now().Add(10 * time.Second); asked[0].Load() < 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the scan of a GitHub repository didn't check the GitHub token")
		}
	}
	release <- struct{}{}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if p, _ := state("github"); p.CheckedAt.After(at) {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("the check after the scan was not stored")
		}
	}
	if a, l := asked[2].Load(), asked[1].Load(); a != 1 || l != 0 {
		t.Errorf("a GitHub scan: %d requests to Gitea and %d to GitLab, want 1 (the start's) and 0", a, l)
	}
}

// TestWorkerState: a worker that can't start with new settings must not pass for a running one because an old one once
// reported. An api that restarted alone and a worker that needs a minute are no alarm.
func TestWorkerState(t *testing.T) {
	s, api, ctx, _, state := gitCheckService(t)
	is := func(want string, up time.Duration, what string) {
		t.Helper()
		api.Started = time.Now().Add(-up)
		if _, got := state("github"); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	set := func(since, seen string) {
		t.Helper()
		if _, err := s.Pool.Exec(ctx, `UPDATE git_provider SET updated_at = now() - $1::interval, seen_at = now() - $2::interval`, since, seen); err != nil {
			t.Fatal(err)
		}
	}
	is("starting", 20*time.Second, "a new install, no worker yet")
	is("stopped", 5*time.Minute, "a new install, its worker never came")
	if err := s.ReportProviders(ctx); err != nil {
		t.Fatal(err)
	}
	is("running", 20*time.Second, "the worker started after the api")
	set("1 hour", "10 seconds")
	is("starting", 20*time.Second, "both restart: the last sign of life may be the old worker's")
	is("running", 3*time.Minute, "the api restarted alone")
	set("1 hour", "3 minutes")
	is("starting", time.Minute, "the worker needs a minute")
	is("stopped", 3*time.Minute, "the worker can't start")
	is("stopped", 48*time.Hour, "the worker stopped, the api runs on")

	before, _ := state("github")
	old := workerBeat
	workerBeat = 10 * time.Millisecond
	bctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { s.RunBeat(bctx); close(done) }()
	defer func() { stop(); <-done; workerBeat = old }()
	for range 2 { // not only once
		set("1 hour", "3 minutes")
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if _, got := state("github"); got == "running" {
				break
			} else if time.Now().After(deadline) {
				t.Fatal("no sign of life from a running worker")
			}
		}
	}
	if after, _ := state("github"); after.Since.Sub(*before.Since).Abs() > time.Minute {
		t.Errorf("a sign of life moved since: %v, was %v", after.Since, before.Since)
	}
}

// TestTokenCheckOnce: scans that end together cause one request, and the next check runs again.
func TestTokenCheckOnce(t *testing.T) {
	s, _, ctx, _, state := gitCheckService(t)
	var asked atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		<-release
		io.WriteString(w, `{"resources":{}}`)
	}))
	t.Cleanup(srv.Close)
	s.GitHub.API, s.GitHub.Token = srv.URL, "made-up"
	if err := s.ReportProviders(ctx); err != nil {
		t.Fatal(err)
	}
	first := make(chan struct{})
	go func() { s.checkToken(ctx, s.GitHub); close(first) }()
	for asked.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	for range 50 { // each would wait for the server if it asked
		s.checkToken(ctx, s.GitHub)
	}
	close(release)
	<-first
	checked(t, state, "github")
	if n := asked.Load(); n != 1 {
		t.Errorf("51 checks at once: %d requests, want 1", n)
	}
	if s.checkToken(ctx, s.GitHub); asked.Load() != 2 {
		t.Errorf("a later check: %d requests, want 2", asked.Load())
	}
}

// TestTokenCheckDefaultGitLab: without BERITE_GITLAB_URL the start sends a GitLab token to gitlab.com only once a
// repository there is registered: it may be for a GitLab whose address was forgotten.
func TestTokenCheckDefaultGitLab(t *testing.T) {
	s, _, ctx, owner, state := gitCheckService(t)
	gh, gl, gt, err := NewGitHosts(envOf())
	if err != nil {
		t.Fatal(err)
	}
	s.GitHub, s.GitLab, s.Gitea = gh, gl, gt
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		io.WriteString(w, `{"active":true}`)
	}))
	t.Cleanup(srv.Close)
	s.GitLab.API, s.GitLab.Token = srv.URL, "made-up"
	if err := s.ReportProviders(ctx); err != nil {
		t.Fatal(err)
	}
	s.CheckTokens(ctx)
	time.Sleep(500 * time.Millisecond)
	if n := asked.Load(); n != 0 {
		t.Errorf("no repository on gitlab.com: %d requests with the token, want 0", n)
	}
	api := *s
	api.Pool = rolePool(t, ctx, "berite_api")
	if code, b := req(api.CreateRepo, "POST", "/v1/repos", `{"url":"https://gitlab.com/`+owner+`/app"}`, nil); code != 201 {
		t.Fatalf("%d %s", code, b)
	}
	s.CheckTokens(ctx)
	if p := checked(t, state, "gitlab"); p.CheckError != nil || asked.Load() != 1 {
		t.Errorf("a repository on gitlab.com: %d requests, error %q", asked.Load(), deref(p.CheckError))
	}
}

// TestTokenCheckAgain: the worker and its proxy start side by side, so the start asks once more after no clear answer.
func TestTokenCheckAgain(t *testing.T) {
	s, _, ctx, _, state := gitCheckService(t)
	old := gitCheckAgain
	gitCheckAgain = 10 * time.Millisecond
	t.Cleanup(func() { gitCheckAgain = old })
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if asked.Add(1) == 1 {
			w.WriteHeader(502) // the proxy isn't up yet
		}
		io.WriteString(w, `{"resources":{},"login":"bot"}`)
	}))
	t.Cleanup(srv.Close)
	s.GitHub.API, s.GitHub.Token = srv.URL, "made-up"
	if err := s.ReportProviders(ctx); err != nil {
		t.Fatal(err)
	}
	s.CheckTokens(ctx)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if p, _ := state("github"); asked.Load() == 2 && p.CheckedAt != nil && p.CheckError == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("after 502, then 200: %d requests, error %q", asked.Load(), deref(p.CheckError))
		}
	}
}
