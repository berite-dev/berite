package scan

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

// hook gives the connection id a webhook secret, as the api's NewHook does.
func (c *connections) hook(id int64, kind string) (secret string) {
	c.t.Helper()
	secret = randHex(16)
	if sum := sha256.Sum256([]byte(secret)); kind == "gitlab" {
		c.exec(`INSERT INTO connection_hook (connection_id, hash) VALUES ($1, $2)`, id, sum[:])
	} else {
		c.exec(`INSERT INTO connection_hook (connection_id, secret) VALUES ($1, $2)`, id, secret)
	}
	return secret
}

// repo registers a repository with the connection id (0: whichever Berite takes) and returns its number.
func (c *connections) repo(url string, id int64) int64 {
	c.t.Helper()
	body := `{"url":"` + url + `"}`
	if id != 0 {
		body = fmt.Sprintf(`{"url":"%s","connection":%d}`, url, id)
	}
	code, b := req(c.api.CreateRepo, "POST", "/v1/repos", body, nil)
	var out struct{ ID int64 }
	if json.Unmarshal(b, &out); code != 201 {
		c.t.Fatalf("%s: %d %s", body, code, b)
	}
	return out.ID
}

// event sends a push to the default branch, or a pull request's action, about the repository name on web. address is the
// webhook's: a connection's number or the kind.
func (c *connections) event(address, kind, secret, what, web, name, sha, delivery string) int {
	c.t.Helper()
	var body, event string
	header := map[string]string{}
	if kind == "gitlab" {
		event = map[bool]string{true: "Push Hook", false: "Merge Request Hook"}[what == "push"]
		body = fmt.Sprintf(`{"ref":"refs/heads/main","checkout_sha":"%s","project":{"web_url":"%s/%s","default_branch":"main"},"object_attributes":{"iid":7,"action":"%s","last_commit":{"id":"%[1]s"}}}`, sha, web, name,
			map[string]string{"opened": "open", "closed": "close"}[what])
		header["X-Gitlab-Token"] = secret
	} else {
		event = map[bool]string{true: "push", false: "pull_request"}[what == "push"]
		body = fmt.Sprintf(`{"ref":"refs/heads/main","after":"%[1]s","action":"%[2]s","number":7,"pull_request":{"head":{"sha":"%[1]s"},"base":{"ref":"main"}},"repository":{"full_name":"%[3]s","html_url":"%[4]s/%[3]s","default_branch":"main"}}`, sha, what, name, web)
		sum := ghSig(secret, []byte(body))
		header["X-Hub-Signature-256"], header["X-Gitea-Signature"] = sum, strings.TrimPrefix(sum, "sha256=")
	}
	for _, k := range []string{"X-GitHub-Event", "X-Gitea-Event", "X-Gitlab-Event"} {
		header[k] = event
	}
	for _, k := range deliveryHeader {
		header[k] = delivery
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/hooks/c/{id}", c.api.ConnectionHook)
	mux.HandleFunc("POST /v1/hooks/github", c.api.GitHubHook)
	mux.HandleFunc("POST /v1/hooks/gitlab", c.api.GitLabHook)
	mux.HandleFunc("POST /v1/hooks/gitea", c.api.GiteaHook)
	code, _ := req(mux.ServeHTTP, "POST", "/v1/hooks/"+address, body, header)
	return code
}

// A webhook can't start, stop or close anything of another server, nor of another login for the same one, whatever it
// says about itself. Both have a repository of the same name.
func TestWebhookOfAnotherServer(t *testing.T) {
	for _, x := range []struct{ kind, a, b string }{
		{"gitea", "https://gitea.example.org", "https://gitea.example.org:3000"},
		{"gitlab", "https://gitlab.example.org", "https://gitlab.example.org.evil.example"},
		{"github", "https://github.com", "https://github.com"}, // two logins
	} {
		t.Run(x.kind, func(t *testing.T) {
			c := connectionsDB(t)
			a, b := c.save(0, x.kind, x.a, "", "first"), c.save(0, x.kind, x.b, "", "second")
			as, bs := c.hook(a, x.kind), c.hook(b, x.kind)
			name := map[bool]string{true: "o/app", false: "o/other"}
			ours, theirs := name[true], name[x.a != x.b]
			c.repo(x.a+"/"+ours, a)
			victim := c.repo(x.b+"/"+theirs, b)
			A, B := fmt.Sprint("c/", a), fmt.Sprint("c/", b)
			send := func(want int, address, secret, what, web, name, sha string) {
				t.Helper()
				if code := c.event(address, x.kind, secret, what, web, name, sha, randHex(8)); code != want {
					t.Errorf("%s of %s/%s to %s: %d, want %d", what, web, name, address, code, want)
				}
			}
			// what B has: a scan of a pull request that waits, one that runs, and findings of it
			head := randHex(20)
			send(202, B, bs, "opened", x.b, theirs, head)
			c.exec(`INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id) SELECT 'k' || p, r.url || p, 'secret', 'x', 'r', 't', 'f', 'high', (SELECT max(id) FROM scan)
				FROM repo r, unnest(ARRAY['', '#pr/7']) p WHERE r.id = $1`, victim)
			state := func() string {
				t.Helper()
				return c.ask(`SELECT concat_ws(' ', s.id, s.ref, s.pr, s.status, s.cancel_requested_at) FROM scan s WHERE s.repo_id = $1 UNION ALL SELECT concat_ws(' ', f.asset, f.status) FROM finding f
					JOIN repo r ON r.id = $1 AND f.asset IN (r.url, r.url || '#pr/7') ORDER BY 1`, victim)
			}
			before := state()
			if !strings.Contains(before, head) || strings.Count(before, " open") != 2 {
				t.Fatalf("at first: %s", before)
			}

			for _, what := range []string{"push", "opened", "closed"} {
				want := 204
				if x.kind == "gitea" && what != "closed" { // only the full name counts there: this is A's own repository
					want = 202
				}
				send(want, A, as, what, x.b, theirs, randHex(20))
				send(401, B, as, what, x.b, theirs, randHex(20)) // A's secret at B's address
				send(401, A, bs, what, x.a, ours, randHex(20))
				send(401, B, "", what, x.b, theirs, randHex(20))
			}
			if got := state(); got != before {
				t.Errorf("A's webhooks changed B's repository:\n%s\nwas\n%s", got, before)
			}
			if n := c.ask(`SELECT count(*)::text FROM hook_delivery`); n != "1" && x.kind != "gitea" {
				t.Errorf("%s deliveries stored: one of a repository that isn't the sender's leaves nothing", n)
			}

			// A's own work, and the same delivery of both: each counts for its own server
			for _, what := range []string{"push", "opened"} {
				send(202, A, as, what, x.a, ours, randHex(20))
			}
			sha, id := randHex(20), randHex(8)
			if x.a != x.b {
				if code := c.event(A, x.kind, as, "closed", x.a, ours, sha, id); code != 204 {
					t.Errorf("A closes its own: %d", code)
				}
				if got := state(); got != before {
					t.Errorf("A closed its own, and B's changed:\n%s\nwas\n%s", got, before)
				}
			}
			if code := c.event(B, x.kind, bs, "closed", x.b, theirs, sha, id); code != 204 {
				t.Errorf("B closes its own with a delivery number that A used: %d", code)
			}
			if got := state(); strings.Count(got, " fixed") != 1 || !strings.Contains(got, "canceled") {
				t.Errorf("B's own close: %s", got)
			}

			// a push to both with one delivery number: each starts its own scan
			sha, id = randHex(20), randHex(8)
			c.event(A, x.kind, as, "push", x.a, ours, sha, id)
			c.event(B, x.kind, bs, "push", x.b, theirs, sha, id)
			if got := state(); !strings.Contains(got, "HEAD queued") {
				t.Errorf("A's delivery number swallowed B's push: %s", got)
			}

			// no such webhook
			for _, no := range []string{"c/999", "c/x", "c/0", "c/-1", "c/99999999999999999999", "c/2"} {
				send(404, no, as, "push", x.a, ours, sha)
			}
			c.exec(`DELETE FROM connection_hook WHERE connection_id = $1`, a)
			c.delete(a)
			send(404, A, as, "push", x.a, ours, sha)
			for _, secret := range []string{as, bs} {
				if strings.Contains(c.ask(`SELECT a::text FROM audit a`), secret) {
					t.Error("a webhook's secret is in the log")
				}
			}
			if got := c.ask(`SELECT DISTINCT who || ' ' || via FROM audit WHERE action LIKE 'hook.%' ORDER BY 1`); got != "webhook c2 webhook\nwebhook c3 webhook" {
				t.Errorf("who did it: %q", got)
			}
		})
	}
}

// An old address speaks for the connection that came from .env, and for no other of its kind. That one may have a new
// address besides.
func TestOldWebhookAddress(t *testing.T) {
	c := connectionsDB(t)
	env := envOf("BERITE_GITEA_URL", "https://gitea.example.org", "BERITE_GITEA_TOKEN", "made-up")
	var err error
	if c.api.GitHub, c.api.GitLab, c.api.Gitea, err = NewGitHosts(env); err != nil {
		t.Fatal(err)
	}
	c.worker.Gitea, c.api.GiteaSecret = c.api.Gitea, randHex(16)
	c.exec("DELETE FROM env_state") // as before the first start with the key
	old := c.repo("https://gitea.example.org/o/app", 0)
	push := func(address, secret, web string) int {
		t.Helper()
		return c.event(address, "gitea", secret, "push", web, "o/app", randHex(20), randHex(8))
	}
	if code := push("gitea", c.api.GiteaSecret, "x"); code != 202 {
		t.Errorf("from .env: %d", code)
	}
	c.takeOver(env)
	var taken int64
	if err := c.owner.Pool.QueryRow(c.ctx, `SELECT connection_id FROM repo WHERE id = $1`, old).Scan(&taken); err != nil || taken < 3 {
		t.Fatalf("its connection is %d: %v", taken, err)
	}
	webhook := func() (on bool) { // as GET /v1/repos says it
		t.Helper()
		_, out := req(c.api.ListRepos, "GET", "/v1/repos", "", nil)
		var list struct {
			Providers []struct {
				Connection int64
				Webhook    bool
			}
		}
		if err := json.Unmarshal(out, &list); err != nil {
			t.Fatal(err)
		}
		for _, p := range list.Providers {
			on = on || p.Connection == taken && p.Webhook
		}
		return on
	}
	inEnv := c.api.GiteaSecret
	with := webhook()
	c.api.GiteaSecret = ""
	if without := webhook(); !with || without {
		t.Errorf("the list shows its old webhook %v, and without a secret in .env %v", with, without)
	}
	c.api.GiteaSecret = inEnv
	other := c.save(0, "gitea", "https://gitea.example.org", "", "second") // another login for the same server
	moved := c.repo("https://gitea.example.org/o/moved", other)
	secret := c.hook(taken, "gitea")
	for _, x := range []struct {
		address, secret string
		want            int
	}{{"gitea", c.api.GiteaSecret, 202}, {fmt.Sprint("c/", taken), secret, 202}, {fmt.Sprint("c/", taken), c.api.GiteaSecret, 401}, {"gitea", secret, 401}} {
		if code := push(x.address, x.secret, "x"); code != x.want {
			t.Errorf("%s: %d, want %d", x.address, code, x.want)
		}
	}
	if code := c.event("gitea", "gitea", c.api.GiteaSecret, "push", "x", "o/moved", randHex(20), randHex(8)); code != 204 || c.ask(`SELECT count(*)::text FROM scan WHERE repo_id = $1`, moved) != "0" {
		t.Errorf("the old address starts a scan of another connection's repository: %d", code)
	}
	// the connection goes to another server: the one before still has the secret
	c.save(taken, "gitea", "https://new.example.org", "", "third")
	c.exec(`DELETE FROM connection_hook WHERE connection_id = $1`, taken) // as the api does then
	moved = c.repo("https://new.example.org/o/app", taken)
	if code := push("gitea", c.api.GiteaSecret, "x"); code != 204 || c.ask(`SELECT count(*)::text FROM scan WHERE repo_id = $1`, moved) != "0" || webhook() {
		t.Errorf("the old server starts a scan on the new one: %d, and the list shows its webhook %v", code, webhook())
	}
}

// git-api-proxy has 32 places for everybody, and each use of a saved connection with a CA makes a client of its own.
func TestClientWithCALeavesNothingOpen(t *testing.T) {
	var open atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed:
			open.Add(-1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	for range 3 {
		resp, err := trusting(ca).Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	for end := time.Now().Add(5 * time.Second); open.Load() > 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d connections are still open after 5 s", open.Load())
		}
	}
}

// Two servers of a kind, each with its own CA, a repository of the same name on both, and a second login for one of them:
// the clone, the comments and statuses and the check of the token each use the repository's own login, and trust only
// that server's certificate. An answer that leads to the other server gets nothing there.
func TestTwoServersOfOneKind(t *testing.T) {
	for _, kind := range []string{"gitea", "gitlab"} {
		t.Run(kind, func(t *testing.T) { twoServers(t, kind) })
	}
}

func twoServers(t *testing.T, kind string) {
	c := connectionsDB(t)
	s := c.worker
	s.ProxyDir, s.GitProxy, s.APIProxy, s.GitNetwork, s.RepoMaxBytes, s.RepoMaxFiles = t.TempDir(), "http://git-proxy:3128", "http://git-api-proxy:3128", "git", 1<<20, 100
	openClone := playProxy(t, s.ProxyDir, "git-proxy", "clone")
	openAPI := playProxy(t, s.ProxyDir, "git-api-proxy", "feedback")
	type server struct {
		answers http.HandlerFunc
		mu      sync.Mutex
		asked   []string // path and login of each request
		srv     *httptest.Server
	}
	type login struct {
		name, web, path, token, ca string
		id, repo                   int64
		on                         *server
	}
	a, b := &login{name: "a", web: "https://git-a.example.org", path: "/o/app", token: "first"}, &login{name: "b", web: "https://git-b.example.org:3000", path: "/o/app", token: "second"}
	all := []*login{a, b, {name: "b's second", web: b.web, path: "/o/lib", token: "third"}}
	dial := gitTransport.DialContext
	defer func() { gitTransport.DialContext = dial }()
	gitTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		for _, x := range all {
			if addr == hostPort(strings.TrimPrefix(x.web, "https://")) {
				return (&net.Dialer{}).DialContext(ctx, network, x.on.srv.Listener.Addr().String())
			}
		}
		return nil, fmt.Errorf("a request to %s", addr)
	}
	ok := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/user"), strings.HasSuffix(r.URL.Path, "/self"):
			io.WriteString(w, `{"login": "bot", "username": "bot", "active": true}`)
		case r.Method == "GET":
			io.WriteString(w, map[bool]string{true: `{}`, false: `[]`}[strings.HasSuffix(r.URL.Path, "/merge_requests/7")])
		default:
			w.WriteHeader(201)
		}
	}
	for _, x := range []*login{a, b} {
		ca, leaf := testCA(t, strings.Split(strings.TrimPrefix(x.web, "https://"), ":")[0])
		on := &server{answers: ok}
		on.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			on.mu.Lock()
			on.asked = append(on.asked, r.Method+" "+r.URL.Path+" "+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")+r.Header.Get("PRIVATE-TOKEN"))
			h := on.answers
			on.mu.Unlock()
			h(w, r)
		}))
		on.srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
		on.srv.StartTLS()
		defer on.srv.Close()
		x.ca, x.on = string(ca), on
	}
	all[2].ca, all[2].on = b.ca, b.on
	for _, x := range all {
		x.id = c.save(0, kind, x.web, x.ca, x.token)
		x.repo = c.repo(x.web+x.path, x.id)
	}
	requests := func(x *server) []string {
		x.mu.Lock()
		defer x.mu.Unlock()
		out := x.asked
		x.asked = nil
		return out
	}

	// what each clone's sandbox gets
	var got []string
	s.Sandbox = runBox(func(_ context.Context, sp docker.Spec, _ func(io.Reader) error) (int, string, error) {
		got = []string{"open: " + strings.Join(openClone(), " ")}
		for _, m := range sp.Mounts {
			if b, err := os.ReadFile(m.Source); err == nil {
				got = append(got, m.Target+": "+string(b))
			}
		}
		for _, e := range sp.Env {
			if strings.Contains(e, "sslCAInfo") || strings.Contains(e, "credential.") {
				_, v, _ := strings.Cut(e, "=")
				got = append(got, strings.SplitN(v, "!", 2)[0])
			}
		}
		got = append(got, sp.Cmd[4])
		return 1, "stop here", nil
	})
	for i, x := range all {
		if err := s.runRepo(c.ctx, int64(90+i), x.web+x.path, &x.repo, "HEAD", nil, ""); errClass(c.ctx, err) != "clone_failed" {
			t.Errorf("%s: %v", x.name, err)
		}
		host := "^" + strings.ReplaceAll(hostPort(strings.TrimPrefix(x.web, "https://")), ".", `\.`) + "$"
		want := []string{"open: " + host, "/run/berite/token: " + x.token, "/run/berite/ca.pem: " + x.ca, "credential." + x.web + ".helper", "http." + x.web + ".sslCAInfo", x.web + x.path + ".git"}
		if !slices.Equal(got, want) {
			t.Errorf("the clone on %s got\n%q\nwant\n%q", x.name, got, want)
		}
		// the check of the token after the scan
		for end := time.Now().Add(5 * time.Second); c.ask(`SELECT answer FROM connection_state WHERE connection_id = $1`, x.id) != "works"; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: the token isn't checked after the scan", x.name)
			}
		}
		for _, y := range []*login{a, b} {
			for _, r := range requests(y.on) {
				if y.on != x.on || !strings.HasSuffix(r, " "+x.token) {
					t.Errorf("a scan on %s: %s got %q", x.name, y.name, r)
				}
			}
		}
	}

	// the feedback on a pull request
	feedback := func(x *login) error {
		t.Helper()
		var id int64
		if err := c.owner.Pool.QueryRow(c.ctx, `INSERT INTO scan (path, scanner, status, repo_id, ref, commit_sha, pr) VALUES ($1, 'gitleaks', 'done', $2, $3, $3, 7) RETURNING id`, x.web+x.path, x.repo, randHex(20)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		s.startFeedback(c.ctx, id)
		return s.postFeedback(c.ctx, id, false)
	}
	for _, x := range all {
		if err := feedback(x); err != nil {
			t.Errorf("%s: %v", x.name, err)
		}
		for _, y := range []*login{a, b} {
			r := requests(y.on)
			posts := slices.DeleteFunc(slices.Clone(r), func(r string) bool { return !strings.HasPrefix(r, "POST ") })
			if y.on == x.on && len(posts) != 3 || y.on != x.on && len(r) != 0 || slices.ContainsFunc(r, func(r string) bool { return !strings.HasSuffix(r, " "+x.token) }) {
				t.Errorf("a pull request on %s: %s got %q", x.name, y.name, r)
			}
		}
	}
	if open := openAPI(); len(open) != 2 {
		t.Fatalf("git-api-proxy opens %q: a redirect must be refused by the worker itself", open)
	}

	// an answer that leads to the other saved server, whose certificate would be trusted here
	c.save(a.id, kind, a.web, a.ca+b.ca, a.token)
	for _, code := range []int{301, 302, 307, 308} {
		a.on.mu.Lock()
		a.on.answers = func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, b.web+r.URL.Path, code) }
		a.on.mu.Unlock()
		if err := feedback(a); err == nil {
			t.Errorf("%d: the redirect counts as an answer", code)
		}
		if class := s.checkToken(c.ctx, *hostNamed(t, c, a.id)); class != "unreachable" {
			t.Errorf("%d: the check says %q", code, class)
		}
		if r := requests(b.on); len(r) != 0 {
			t.Errorf("%d: the other server got %q", code, r)
		}
	}
	requests(a.on)

	// each certificate is trusted for its own server only
	c.save(a.id, kind, a.web, b.ca, a.token)
	c.save(b.id, kind, b.web, "", b.token)
	for _, x := range []*login{a, b} {
		if class := s.checkToken(c.ctx, *hostNamed(t, c, x.id)); class != "untrusted" {
			t.Errorf("%s without its own CA: %q", x.name, class)
		}
		if err := feedback(x); err == nil {
			t.Errorf("%s without its own CA: the feedback was sent", x.name)
		}
		if r := requests(x.on); len(r) != 0 {
			t.Errorf("%s got %q from a worker that doesn't trust it", x.name, r)
		}
	}
}

// hostNamed is the connection id as the worker has it.
func hostNamed(t *testing.T, c *connections, id int64) *GitHost {
	t.Helper()
	hosts, err := c.worker.gitHosts(c.ctx)
	if own := only(hosts, &id); err == nil && len(own) == 1 {
		return &own[0]
	}
	t.Fatalf("no connection %d: %v", id, err)
	return nil
}

// Each repository remembers its connection: two may have logins for one server. POST /v1/repos says which, and moves one
// that is registered. Its address, and so its findings, never change.
func TestRepoKeepsItsConnection(t *testing.T) {
	c := connectionsDB(t)
	const web, url = "https://gitea.example.org", "https://gitea.example.org/o/app"
	first := c.save(0, "gitea", web, "", "first")
	second := c.save(0, "gitea", web, "", "second")
	elsewhere := c.save(0, "gitea", "https://gitea.example.org:3000", "", "third")
	a, b := c.repo(url, 0), c.repo(web+"/o/lib", second)
	post := func(body string, code int, want string) {
		t.Helper()
		if got, b := req(c.api.CreateRepo, "POST", "/v1/repos", body, nil); got != code || !strings.Contains(string(b), want) {
			t.Errorf("%s: %d %s, want %d with %s", body, got, b, code, want)
		}
	}
	login := func(repo int64) string {
		t.Helper()
		var url string
		var conn *int64
		if err := c.owner.Pool.QueryRow(c.ctx, `SELECT url, connection_id FROM repo WHERE id = $1`, repo).Scan(&url, &conn); err != nil {
			t.Fatal(err)
		}
		hosts, err := c.worker.gitHosts(c.ctx)
		if err != nil {
			t.Fatal(err)
		}
		h, err := hostOfRepo(hosts, "gitea", url, conn)
		if err != nil {
			return "none"
		}
		return h.Token
	}
	if login(a) != "first" || login(b) != "second" {
		t.Errorf("logins: %s and %s", login(a), login(b))
	}
	in := func(url string, id int64) string { return fmt.Sprintf(`{"url":"%s","connection":%d}`, url, id) }
	conn := func(id int64) string { return fmt.Sprintf(`"connection":%d,`, id) }
	post(`{"url":"`+url+`"}`, 200, conn(first))
	post(in(url, first), 200, conn(first))
	post(in(url, 999), 400, `"unknown connection"`)
	post(in(url, elsewhere), 400, fmt.Sprintf(`"connection %d has another address"`, elsewhere))
	post(in(url, 1), 400, `"connection 1 has another address"`)
	post(in("https://gitea.example.org.evil.example/o/app", first), 400, "host must be")
	post(in("https://gitea.example.org:443/o/app", first), 200, conn(first)) // the same one, in another spelling
	if log := c.ask(`SELECT count(*)::text FROM audit WHERE action = 'repo.change'`); log != "0" {
		t.Errorf("%s repositories moved, and nobody asked for it", log)
	}
	post(in(url, second), 200, conn(second))
	if login(a) != "second" || c.ask(`SELECT thing || ' ' || detail::text FROM audit WHERE action = 'repo.change'`) != fmt.Sprintf(`%s {"repo": %d, "connection": %d}`, url, a, second) {
		t.Errorf("moved: login %s, log %q", login(a), c.ask(`SELECT thing || ' ' || detail::text FROM audit WHERE action = 'repo.change'`))
	}
	post(`{"url":"`+url+`"}`, 200, conn(second)) // stays there

	// its connection is deleted: no other login steps in by itself, and adding it again is enough
	c.delete(second)
	if login(a) != "none" || login(b) != "none" {
		t.Errorf("after the deletion: %s and %s", login(a), login(b))
	}
	post(`{"url":"`+url+`"}`, 200, conn(first))
	if login(a) != "first" || login(b) != "none" {
		t.Errorf("added again: %s and %s", login(a), login(b))
	}
	if got := c.ask(`SELECT id || ' ' || url FROM repo ORDER BY id`); got != fmt.Sprintf("%d %s\n%d %s/o/lib", a, url, b, web) {
		t.Errorf("repositories: %s", got)
	}

	// one from .env's time with :443 isn't registered a second time under a new name
	c.exec(`UPDATE repo SET url = 'https://gitea.example.org:443/o/app' WHERE id = $1`, a)
	for _, u := range []string{url, "https://gitea.example.org:443/o/app", "https://gitea.example.org/O/App"} {
		post(`{"url":"`+u+`"}`, 200, `"url":"https://gitea.example.org:443/o/app"`)
	}

	// the list
	c.api.GiteaSecret = ""
	c.hook(first, "gitea")
	_, out := req(c.api.ListRepos, "GET", "/v1/repos", "", nil)
	var list struct {
		Repos     []struct{ ID, Connection int64 }
		Providers []struct {
			Connection int64
			Title      string
			Webhook    bool
			SavedAt    *time.Time `json:"saved_at"`
		}
	}
	if err := json.Unmarshal(out, &list); err != nil || len(list.Repos) != 2 || list.Repos[0].Connection != second || list.Repos[1].Connection != first {
		t.Errorf("%v: %s", err, out)
	}
	for _, p := range list.Providers {
		if p.Title != c.ask(`SELECT name FROM connection WHERE id = $1`, p.Connection) || p.Webhook != (p.Connection == first) || (p.SavedAt == nil) != (p.Connection < 3) {
			t.Errorf("provider %+v", p)
		}
	}
	if _, out := req(c.api.Outbound, "GET", "/v1/outbound", "", nil); strings.Count(string(out), `"gitea.example.org"`) != 1 {
		t.Errorf("outbound: %s", out)
	}
}

// What becomes of a deleted connection's repositories: a scan of them fails at once with a class that says what is
// missing, and closes nothing. Scheduled scans go on, so they work again once the connection is saved anew.
func TestScanWithoutItsConnection(t *testing.T) {
	c := connectionsDB(t)
	id := c.save(0, "gitea", "https://gitea.example.org", "", "first")
	repo := c.repo("https://gitea.example.org/o/app", 0)
	c.worker.Sandbox = runBox(func(context.Context, docker.Spec, func(io.Reader) error) (int, string, error) {
		t.Error("a sandbox started")
		return 1, "", nil
	})
	c.exec(`WITH s AS (INSERT INTO scan (path, scanner, status, repo_id, ref) VALUES ('https://gitea.example.org/o/app', 'x', 'done', $1, 'HEAD') RETURNING id, path)
		INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id) SELECT 'k', path, 'secret', 'x', 'r', 't', 'f', 'high', id FROM s`, repo)
	finding := c.ask(`SELECT f::text FROM finding f`)
	for _, x := range []struct {
		class string
		do    func()
	}{
		{"connection_unusable", func() { c.exec(`UPDATE connection SET settings = settings || '{"ca": "x"}' WHERE id = $1`, id) }},
		{"connection_address", func() { c.save(id, "gitea", "https://gitea.example.org:3000", "", "first") }},
		{"connection_deleted", func() { c.delete(id) }},
		{"repo_rejected", func() { c.exec(`UPDATE repo SET connection_id = NULL`) }}, // .env has no such server
	} {
		x.do()
		c.exec(`DELETE FROM job`)
		code, b := req(c.api.Create, "POST", "/v1/scans", fmt.Sprintf(`{"repo_id":%d,"ref":"HEAD"}`, repo), nil)
		if code != 202 {
			t.Fatalf("%d %s", code, b)
		}
		if err := c.worker.RunJob(c.ctx, []byte(c.ask(`SELECT payload::text FROM job WHERE kind = $1`, JobKind))); err == nil {
			t.Errorf("%s: the scan worked", x.class)
		}
		if got := c.ask(`SELECT status || ' ' || error FROM scan ORDER BY id DESC LIMIT 1`); got != "failed "+x.class {
			t.Errorf("%s, want failed %s", got, x.class)
		}
		if c.ask(`SELECT f::text FROM finding f`) != finding {
			t.Errorf("%s: the finding changed", x.class)
		}
		if x.class != "repo_rejected" {
			c.exec(`UPDATE scan SET finished_at = now() - interval '2 hours'`)
			if n, err := c.worker.Rescan(c.ctx, time.Hour); n != 1 || err != nil {
				t.Errorf("%s: %d scheduled scans (%v), want 1", x.class, n, err)
			}
			c.exec(`UPDATE scan SET status = 'failed', error = $1, finished_at = now() WHERE status = 'queued'`, x.class)
		}
	}
}
