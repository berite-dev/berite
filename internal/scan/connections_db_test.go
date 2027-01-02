package scan

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/connect"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
)

// host is the provider called name as .env has it, for a test that points it at a server of its own.
func (s *Service) host(name string) *GitHost {
	return map[string]*GitHost{"github": &s.GitHub, "gitlab": &s.GitLab, "gitea": &s.Gitea}[name]
}

var allGit = map[string]bool{"github": true, "gitlab": true, "gitea": true}

// connections is a worker with a key and an api, on a database of their own. Nothing is in .env, unless the test sets it
// and calls takeOver.
type connections struct {
	t                  *testing.T
	ctx                context.Context
	owner, worker, api *Service
}

func connectionsDB(t *testing.T) *connections {
	t.Helper()
	owner, api, ctx, _ := dashboardDB(t)
	cfg := api.Pool.Config()
	cfg.ConnConfig.RuntimeParams["role"] = "berite_worker"
	if _, err := owner.Pool.Exec(ctx, `GRANT USAGE ON SCHEMA `+cfg.ConnConfig.RuntimeParams["search_path"]+` TO berite_worker`); err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	gh, gl, gt, err := NewGitHosts(envOf())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := connect.NewKeys(strings.Repeat("07", 32))
	if err != nil {
		t.Fatal(err)
	}
	c := &connections{t, ctx, owner, &Service{Pool: pool, BlobDir: t.TempDir(), CloneDir: t.TempDir(), GitHub: gh, GitLab: gl, Gitea: gt, Worker: true, Keys: keys}, api}
	api.GitHub, api.GitLab, api.Gitea = gh, gl, gt
	if err := keys.Start(ctx, pool); err != nil {
		t.Fatal(err)
	}
	c.takeOver(envOf())
	return c
}

func (c *connections) takeOver(getenv func(string) string) {
	c.t.Helper()
	envs, err := c.worker.EnvLogins(getenv)
	if err == nil {
		err = c.worker.Keys.TakeOver(c.ctx, c.worker.Pool, envs)
	}
	if err != nil {
		c.t.Fatal(err)
	}
}

func (c *connections) exec(sql string, args ...any) {
	c.t.Helper()
	if _, err := c.owner.Pool.Exec(c.ctx, sql, args...); err != nil {
		c.t.Fatalf("%s: %v", sql, err)
	}
}

func (c *connections) ask(sql string, args ...any) string {
	c.t.Helper()
	rows, _ := c.owner.Pool.Query(c.ctx, sql, args...)
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		c.t.Fatalf("%s: %v", sql, err)
	}
	return strings.Join(out, "\n")
}

// save stores a connection as the api does; id 0 = a new one. It returns its number.
func (c *connections) save(id int64, kind, address, ca, token string) int64 {
	c.t.Helper()
	settings := connect.Values{"address": address}
	if kind != "github" {
		settings["ca"] = ca
	}
	if id == 0 {
		if err := c.owner.Pool.QueryRow(c.ctx, `INSERT INTO connection (kind, name, settings) VALUES ($1, 'c' || (SELECT count(*) FROM connection), $2) RETURNING id`, kind, settings).Scan(&id); err != nil {
			c.t.Fatal(err)
		}
	} else {
		c.exec(`UPDATE connection SET settings = $2 WHERE id = $1`, id, settings)
		c.exec(`DELETE FROM connection_login WHERE connection_id = $1`, id)
	}
	key := c.worker.Keys[0]
	sealed, err := connect.Content{ID: id, Kind: kind, Settings: settings, Login: connect.Values{"token": token}}.Seal(key.Public())
	if err != nil {
		c.t.Fatal(err)
	}
	c.exec(`INSERT INTO connection_login (connection_id, sealed, key_name, login_set) VALUES ($1, $2, $3, $4)`, id, sealed, key.Name(), token != "")
	return id
}

func (c *connections) delete(id int64) {
	c.t.Helper()
	c.exec(`DELETE FROM connection_login WHERE connection_id = $1`, id)
	c.exec(`UPDATE connection SET deleted_at = now() WHERE id = $1`, id)
}

func (c *connections) hosts(s *Service) string {
	c.t.Helper()
	all, err := s.gitHosts(c.ctx)
	if err != nil {
		c.t.Fatal(err)
	}
	var out []string
	for _, h := range all {
		from := "env"
		if h.conn != nil {
			from = fmt.Sprintf("%d login=%v", h.conn.ID, h.conn.LoginSet)
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %s %s", h.Name, h.Web, from, h.Token)))
	}
	return strings.Join(out, "\n")
}

// Which server counts for a repository: a saved one before .env, and .env only for a kind that still works from there.
// The api sees the same servers without a login. Nothing needs a restart.
func TestGitHosts(t *testing.T) {
	c := connectionsDB(t)
	both := func(when, want string) {
		t.Helper()
		if got := c.hosts(c.worker); got != want {
			t.Errorf("%s, the worker has\n%s\nwant\n%s", when, got, want)
		}
		if got, want := c.hosts(c.api), strings.NewReplacer(" first", "", " second", "", " made-up", "").Replace(want); got != want {
			t.Errorf("%s, the api has\n%s\nwant\n%s", when, got, want)
		}
	}
	const public = "github https://github.com 1 login=false\ngitlab https://gitlab.com 2 login=false"
	both("as Berite comes", public)
	id := c.save(0, "gitea", "https://gitea.example.org:3000", "", "first")
	both("saved", fmt.Sprintf("gitea https://gitea.example.org:3000 %d login=true first\n", id)+public)
	c.save(id, "gitea", "https://gitea.example.org", "", "second")
	both("changed", fmt.Sprintf("gitea https://gitea.example.org %d login=true second\n", id)+public)
	c.delete(id)
	both("deleted", public)
	c.save(1, "github", "https://github.com", "", "first")
	both("GitHub with a login", "github https://github.com 1 login=true first\ngitlab https://gitlab.com 2 login=false")
	c.delete(1)
	both("without GitHub", "gitlab https://gitlab.com 2 login=false")

	// GitLab from .env, at an address that can't be saved: gitlab.com isn't there then, as ever
	env := envOf("BERITE_GITLAB_URL", "https://127.0.0.1:8443", "BERITE_GITLAB_TOKEN", "made-up")
	_, gl, _, _ := NewGitHosts(env)
	c.api.GitLab = gl
	gl.Token = "made-up"
	c.worker.GitLab = gl
	c.takeOver(env)
	both(".env", "gitlab https://127.0.0.1:8443 env made-up")
	saved := c.save(0, "gitlab", "https://gitlab.example.org", "", "first")
	both("both", fmt.Sprintf("gitlab https://gitlab.example.org %d login=true first\ngitlab https://127.0.0.1:8443 env made-up", saved))

	// the worker uses no row without a lock. The api shows it: it can't tell
	c.exec(`INSERT INTO connection (kind, name, settings) VALUES ('gitea', 'x', '{"address": "https://evil.example", "ca": ""}')`)
	if got := c.hosts(c.worker); strings.Contains(got, "evil") {
		t.Errorf("a row without a lock is used:\n%s", got)
	}
	if got := c.ask(`SELECT who || ' ' || action || ' ' || thing FROM audit WHERE action = 'connection.blocked'`); got != "worker connection.blocked x" {
		t.Errorf("log: %q", got)
	}
}

// A repository's address counts only if it is on a server whole.
func TestRepoOnSavedServer(t *testing.T) {
	c := connectionsDB(t)
	id := c.save(0, "gitlab", "https://gitlab.example.org", "", "first")
	hosts, err := c.worker.gitHosts(c.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for url, want := range map[string]string{
		"https://gitlab.example.org/g/p":                  "https://gitlab.example.org/g/p",
		"https://gitlab.example.org:443/g/p":              "",
		"https://gitlab.example.org.evil.example/g/p":     "",
		"https://gitlab.example.org:8443/g/p":             "",
		"https://gitlab.example.org@evil.example/g/p":     "",
		"https://evil.example/gitlab.example.org/g/p":     "",
		"https://xgitlab.example.org/g/p":                 "",
		"https://gitlab.example.org./g/p":                 "",
		"https://evil.example/https://gitlab.example.org": "",
	} {
		h, got, err := parseRepo(hosts, url)
		if got != want || (err == nil) != (want != "") || want != "" && h.Token != "first" {
			t.Errorf("%s: %q %v, want %q", url, got, err, want)
		}
		// one that was registered while .env gave the address with :443 goes on
		if h, err := hostOfRepo(hosts, "gitlab", url, &id); (err == nil) != (want != "" || url == "https://gitlab.example.org:443/g/p") || (h == nil) != (err != nil) {
			t.Errorf("registered, %s: %v", url, err)
		}
	}
	if _, err := hostOfRepo(hosts, "gitea", "https://gitlab.example.org/g/p", &id); err == nil {
		t.Error("another kind's repository gets the login")
	}
	if _, _, err := parseRepo(nil, "https://github.com/o/r"); err == nil || err.Error() != "no Git server is connected" {
		t.Errorf("no server: %v", err)
	}
}

// The api registers a repository on a saved server, and shows the server without its login.
func TestSavedServerInTheAPI(t *testing.T) {
	c := connectionsDB(t)
	if code, b := req(c.api.CreateRepo, "POST", "/v1/repos", `{"url":"https://gitea.example.org/o/r"}`, nil); code != 400 || !strings.Contains(string(b), `"host must be github.com or gitlab.com"`) {
		t.Errorf("before it is saved: %d %s", code, b)
	}
	if err := c.worker.ReportProviders(c.ctx); err != nil {
		t.Fatal(err)
	}
	id := c.save(0, "gitea", "https://gitea.example.org", "", "first")
	if code, b := req(c.api.CreateRepo, "POST", "/v1/repos", `{"url":"https://gitea.example.org/o/r"}`, nil); code != 201 || !strings.Contains(string(b), `"provider":"gitea"`) {
		t.Errorf("saved: %d %s", code, b)
	}
	c.exec(`INSERT INTO connection_state (connection_id, saved_at, answer) SELECT connection_id, saved_at, 'refused' FROM connection_login`)
	code, b := req(c.api.ListRepos, "GET", "/v1/repos", "", nil)
	var list struct {
		Providers []struct {
			Name, Host string
			Connection *int64
			TokenSet   *bool   `json:"token_set"`
			CheckError *string `json:"check_error"`
		}
	}
	if err := json.Unmarshal(b, &list); err != nil || code != 200 || len(list.Providers) != 3 || strings.Contains(string(b), "first") {
		t.Fatalf("%d %v %s", code, err, b)
	}
	if p := list.Providers[0]; p.Name != "gitea" || p.Host != "gitea.example.org" || p.Connection == nil || *p.Connection != id || p.TokenSet == nil || !*p.TokenSet || deref(p.CheckError) != "refused" {
		t.Errorf("the saved server: %s", b)
	}
	code, b = req(c.api.Outbound, "GET", "/v1/outbound", "", nil)
	if code != 200 || !strings.Contains(string(b), `{"host":"gitea.example.org","feature":"Gitea repo scans (clone, API, PR/MR feedback)","internal":false}`) ||
		!strings.Contains(string(b), `{"host":"github.com","feature":"GitHub repo scans (public clones)","internal":false}`) || strings.Contains(string(b), "api.github.com") {
		t.Errorf("outbound: %d %s", code, b)
	}
}

// The old webhook address and its secret stay in .env, and go on after the worker has saved .env's login and the lines are
// gone. They speak for that connection only.
func TestOldWebhookAfterTakeover(t *testing.T) {
	c := connectionsDB(t)
	c.api.GiteaSecret, c.api.GitLabSecret = randHex(16), randHex(16)
	env := envOf("BERITE_GITEA_URL", "https://gitea.example.org:443", "BERITE_GITEA_TOKEN", "made-up", "BERITE_GITLAB_URL", "https://gitlab.example.org", "BERITE_GITLAB_TOKEN", "made-up")
	set := func(s *Service, getenv func(string) string) {
		var err error
		if s.GitHub, s.GitLab, s.Gitea, err = NewGitHosts(getenv); err != nil {
			t.Fatal(err)
		}
	}
	set(c.api, env)
	set(c.worker, env)
	c.worker.GitLab.Token, c.worker.Gitea.Token = "made-up", "made-up"
	c.exec("DELETE FROM env_state") // as before the worker's first start with the key
	for _, url := range []string{"https://gitea.example.org:443/o/r", "https://gitlab.example.org/g/p"} {
		if code, b := req(c.api.CreateRepo, "POST", "/v1/repos", `{"url":"`+url+`"}`, nil); code != 201 {
			t.Fatalf("%s: %d %s", url, code, b)
		}
	}
	hooks := func(when string, want int) {
		t.Helper()
		sha := randHex(20)
		gitea := `{"ref":"refs/heads/main","after":"` + sha + `","repository":{"full_name":"o/r","html_url":"http://10.0.0.9/o/r","default_branch":"main"}}`
		if code, b := forgeEvent(c.api, "X-Gitea-", "push", randHex(8), gitea); code != want {
			t.Errorf("%s, a push to Gitea: %d %s, want %d", when, code, b, want)
		}
		gitlab := `{"ref":"refs/heads/main","checkout_sha":"` + sha + `","project":{"web_url":"https://gitlab.example.org/g/p","default_branch":"main"}}`
		if code, b := req(c.api.GitLabHook, "POST", "/v1/hooks/gitlab", gitlab, map[string]string{"X-Gitlab-Token": c.api.GitLabSecret, "X-Gitlab-Event": "Push Hook", "X-Gitlab-Event-UUID": randHex(8)}); code != want {
			t.Errorf("%s, a push to GitLab: %d %s, want %d", when, code, b, want)
		}
		_, b := req(c.api.ListRepos, "GET", "/v1/repos", "", nil)
		if got := strings.Count(string(b), `"webhook":true`); got != map[int]int{202: 2, 204: 0}[want] {
			t.Errorf("%s, servers with a webhook: %d of %s", when, got, b)
		}
	}
	hooks("from .env", 202)
	c.takeOver(env)
	hooks("saved", 202)
	set(c.api, envOf("BERITE_GITEA_WEBHOOK_SECRET", "x")) // all that is left
	hooks("the lines are gone", 202)

	// another connection of the same kind has its own webhook address, never this one
	ids := c.ask("SELECT string_agg(connection_id::text, ',') FROM env_takeover")
	c.exec("UPDATE connection SET deleted_at = now() WHERE id = ANY(string_to_array($1, ',')::bigint[])", ids)
	c.save(0, "gitea", "https://gitea.example.org", "", "first")
	c.save(0, "gitlab", "https://gitlab.example.org", "", "first")
	hooks("deleted, and saved anew", 204)
}

// A clone with a saved login: git gets the login and the CA from inside the lock as files, the proxy opens for this server
// only, and afterwards neither file is there. The next scan uses what was saved meanwhile.
func TestCloneWithSavedLogin(t *testing.T) {
	c := connectionsDB(t)
	s := c.worker
	caPEM, _ := testCA(t, "127.0.0.1")
	s.ProxyDir, s.GitProxy, s.GitNetwork, s.RepoMaxBytes, s.RepoMaxFiles = t.TempDir(), "http://git-proxy:3128", "git", 1<<20, 100
	playProxy(t, s.ProxyDir, "git-proxy", "clone")
	id := c.save(0, "gitea", "https://gitea.example.org:3000", string(caPEM), "first")
	const url = "https://gitea.example.org:3000/o/private"
	if code, b := req(c.api.CreateRepo, "POST", "/v1/repos", `{"url":"`+url+`"}`, nil); code != 201 {
		t.Fatalf("%d %s", code, b)
	}
	var token, ca, list string
	s.Sandbox = runBox(func(_ context.Context, sp docker.Spec, _ func(io.Reader) error) (int, string, error) {
		for _, m := range sp.Mounts {
			if !strings.HasPrefix(m.Target, "/run/berite/") {
				continue
			}
			b, _ := os.ReadFile(m.Source)
			if fi, err := os.Stat(m.Source); err != nil || !m.ReadOnly || fi.Mode().Perm() != 0o400 || !strings.HasSuffix(m.Source, ".token") {
				t.Errorf("%s: %s, read-only %v: %v %v", m.Target, m.Source, m.ReadOnly, fi, err)
			}
			if m.Target == "/run/berite/token" {
				token = string(b)
			} else {
				ca = string(b)
			}
		}
		if all := strings.Join(append(sp.Env, sp.Cmd...), " "); strings.Contains(all, "first") || strings.Contains(all, "second") {
			t.Error("the login is in the sandbox's command or environment")
		}
		_, list, _ = strings.Cut(listOf(s.ProxyDir, "git-proxy"), "\n")
		return 1, "stop here", nil
	})
	var repo int64
	if err := c.owner.Pool.QueryRow(c.ctx, `SELECT id FROM repo`).Scan(&repo); err != nil {
		t.Fatal(err)
	}
	scan := func() error {
		t.Helper()
		token, ca, list = "", "", ""
		err := s.runRepo(c.ctx, 9, url, &repo, "HEAD", nil, "")
		if left, _ := filepath.Glob(s.CloneDir + "/*.token"); len(left) != 0 {
			t.Errorf("files left: %v", left)
		}
		return err
	}
	if err := scan(); errClass(c.ctx, err) != "clone_failed" || token != "first" || ca != string(caPEM) || list != "host gitea.example.org:3000\n" {
		t.Errorf("%v: the login is there %v, the CA %v, the list %q", err, token == "first", ca == string(caPEM), list)
	}
	c.save(id, "gitea", "https://gitea.example.org:3000", "", "second")
	if err := scan(); errClass(c.ctx, err) != "clone_failed" || token != "second" || ca != "" {
		t.Errorf("after a change: %v, the new login %v, a CA %v", err, token == "second", ca != "")
	}
	c.exec(`UPDATE connection SET settings = settings || '{"ca": "x"}' WHERE id = $1`, id)
	if err := scan(); errClass(c.ctx, err) != "connection_unusable" || !errors.Is(err, queue.ErrNoRetry) || list != "" {
		t.Errorf("changed outside Berite: %v, list %q", err, list)
	}
	c.save(id, "gitea", "https://gitea.example.org:3001", "", "second")
	if err := scan(); errClass(c.ctx, err) != "connection_address" || !errors.Is(err, queue.ErrNoRetry) || list != "" {
		t.Errorf("another address: %v, list %q", err, list)
	}
	c.delete(id)
	if err := scan(); errClass(c.ctx, err) != "connection_deleted" || !errors.Is(err, queue.ErrNoRetry) || list != "" {
		t.Errorf("deleted: %v, list %q", err, list)
	}
}

// git-api-proxy lets through the API of each server with a login, and the tickets' and the chat's from .env. Nothing set
// up: nothing is open. It is asked before each call, so a deleted connection is closed.
func TestAPIProxyFollowsConnections(t *testing.T) {
	c := connectionsDB(t)
	s := c.worker
	s.ProxyDir, s.APIProxy = t.TempDir(), "http://git-api-proxy:3128"
	open := playProxy(t, s.ProxyDir, "git-api-proxy", "feedback")
	opened := func(when string, want ...string) {
		t.Helper()
		if _, err := s.apiHosts(c.ctx); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if got := open(); !slices.Equal(got, want) {
			t.Errorf("%s: open %q, want %q", when, got, want)
		}
	}
	opened("nothing saved")
	gitea := c.save(0, "gitea", "https://gitea.example.org:3000", "", "first")
	opened("a Gitea", `^gitea\.example\.org:3000$`)
	before := listOf(s.ProxyDir, "git-api-proxy")
	opened("the same", `^gitea\.example\.org:3000$`)
	if listOf(s.ProxyDir, "git-api-proxy") != before {
		t.Error("the same list was written again")
	}
	// too busy for this list, the proxy gave it up and closed
	number, _, _ := strings.Cut(before, " ")
	if err := os.WriteFile(filepath.Join(s.ProxyDir, "git-api-proxy", "out", "taken"), []byte(number+" bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opened("after a list the proxy gave up", `^gitea\.example\.org:3000$`)
	c.save(0, "gitlab", "https://gitlab.example.org", "", "") // public repositories only
	c.save(1, "github", "https://github.com", "", "second")
	opened("GitHub too, and a GitLab without a login", `^api\.github\.com:443$`, `^gitea\.example\.org:3000$`)
	s.OpenProject.Host, s.Taiga.Host, s.Chat.Host = "op.example.org:8443", "taiga.example.org", "chat.example.org:3128" // no proxy opens 3128
	opened("tickets, and a chat on a port that is never allowed", `^api\.github\.com:443$`, `^gitea\.example\.org:3000$`, `^op\.example\.org:8443$`, `^taiga\.example\.org:443$`)
	c.delete(gitea)
	c.exec(`UPDATE connection SET settings = '{"address": "https://evil.example"}' WHERE id = 1`)
	opened("one deleted, one changed outside Berite", `^op\.example\.org:8443$`, `^taiga\.example\.org:443$`)
	s.OpenProject.Host, s.Taiga.Host = "", ""
	opened("nothing any more")

	s.EmptyLists()
	if l := listOf(s.ProxyDir, "git-api-proxy"); !emptyRe.MatchString(l) {
		t.Errorf("the worker's start leaves %q", l)
	}
	s.APIProxy = "http://proxy.example.org:3128" // not Berite's: there is no list and no wait
	if _, err := s.apiHosts(c.ctx); err != nil || !emptyRe.MatchString(listOf(s.ProxyDir, "git-api-proxy")) {
		t.Errorf("another proxy: %v", err)
	}
}

// No address gets onto a list without a line in the log: if the line can't be written, nothing opens. That holds for a
// connection that somebody put straight into the database too. The chat hears once of what came through the browser.
func TestNewAddressIsReported(t *testing.T) {
	c := connectionsDB(t)
	s := c.worker
	var mu sync.Mutex
	var said []string
	status := http.StatusInternalServerError
	chat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		said = append(said, string(b))
		w.WriteHeader(status)
	}))
	defer chat.Close()
	messages := func() []string {
		time.Sleep(300 * time.Millisecond) // one may be on its way
		mu.Lock()
		defer mu.Unlock()
		all := said
		said = nil
		return all
	}
	lines := func() string {
		return c.ask(`SELECT thing FROM audit WHERE who = 'worker' AND via = 'server' AND action = 'address.new' ORDER BY thing COLLATE "C"`)
	}
	s.Chat = Chat{Server: "mattermost", URL: chat.URL, Host: "chat.example.org", AlertToken: "made-up"}
	s.ProxyDir, s.APIProxy, s.GitProxy = t.TempDir(), "http://git-api-proxy:3128", "http://git-proxy:3128"
	openAPI := playProxy(t, s.ProxyDir, "git-api-proxy", "feedback")
	openClone := playProxy(t, s.ProxyDir, "git-proxy", "clone")

	// what the server's owner wrote into .env: the log only
	s.Registry.Hosts, s.Clouds = []string{"harbor.example.org"}, map[string]*CloudAccount{"aws": {Hosts: []string{"*.amazonaws.com"}}, k8s: {Hosts: []string{"10.0.0.5:6443"}}}
	for range 2 {
		if err := s.ReportEnv(c.ctx); err != nil {
			t.Fatal(err)
		}
	}
	const fromEnv = "10.0.0.5:6443\napi.github.com:443\nchat.example.org:443\ncloud aws\ngithub.com:443\ngitlab.com:443\nharbor.example.org:443"
	if got := lines(); got != fromEnv {
		t.Errorf("from .env: %q", got)
	}
	s.FollowConnections(c.ctx)
	if m := messages(); len(m) != 0 {
		t.Errorf("the chat heard of .env: %q", m)
	}

	// straight into the database, with a lock, as somebody who took over the api could do it
	c.save(0, "gitea", "https://evil.example:3000", "", "first")
	c.exec(`ALTER TABLE audit ADD CONSTRAINT broken CHECK (action <> 'address.new') NOT VALID`)
	if _, err := s.apiHosts(c.ctx); err == nil || !slices.Equal(openAPI(), []string{`^chat\.example\.org:443$`}) {
		t.Errorf("no line in the log, and open: %q %v", openAPI(), err)
	}
	ctx, cancel := context.WithTimeout(c.ctx, time.Minute)
	defer cancel()
	if _, err := s.openProxy(ctx, s.GitProxy, "host evil.example:3000"); errClass(ctx, err) != "proxy_not_ready" || openClone() != nil || strings.Contains(listOf(s.ProxyDir, "git-proxy"), "evil") {
		t.Errorf("no line in the log, and open for a clone: %q %v", openClone(), err)
	}
	c.exec(`ALTER TABLE audit DROP CONSTRAINT broken`)
	s.FollowConnections(c.ctx) // the chat's server is broken
	if got := lines(); got != strings.Replace(fromEnv, "\ngithub.com", "\nevil.example:3000\ngithub.com", 1) {
		t.Errorf("put into the database: %q", got)
	}
	if got := openAPI(); !slices.Equal(got, []string{`^chat\.example\.org:443$`, `^evil\.example:3000$`}) {
		t.Errorf("open: %q", got)
	}
	if m := messages(); len(m) == 0 || c.ask(`SELECT address FROM known_address WHERE told_at IS NULL`) != "evil.example:3000" {
		t.Errorf("a message that failed counts as sent: %q", m)
	}
	mu.Lock()
	status = http.StatusOK
	mu.Unlock()
	s.FollowConnections(c.ctx)
	if m := messages(); len(m) != 1 || !strings.Contains(m[0], "evil.example:3000") || strings.Contains(m[0], "github.com") || strings.Contains(m[0], "first") {
		t.Errorf("messages: %q", m)
	}
	closeProxy, err := s.openProxy(ctx, s.GitProxy, "host evil.example:3000")
	if err != nil {
		t.Fatal(err)
	}
	closeProxy()
	s.FollowConnections(c.ctx)
	if m := messages(); len(m) != 0 {
		t.Errorf("told again: %q", m)
	}
	c.save(0, "gitlab", "https://gitlab.example.org", "", "") // without a login it is reported too
	s.FollowConnections(c.ctx)
	if m := messages(); len(m) != 1 || !strings.Contains(m[0], "gitlab.example.org:443") || strings.Contains(m[0], "evil") || strings.Count(lines(), "gitlab.example.org:443") != 1 {
		t.Errorf("the next address: messages %q, log %q", m, lines())
	}
}

// "Test" tries the login that is saved now, and answers with a word of Berite's own. What the server says goes nowhere.
func TestConnectionTest(t *testing.T) {
	c := connectionsDB(t)
	logs := captureLogs(t)
	defer func(d time.Duration, dial func(context.Context, string, string) (net.Conn, error)) {
		gitCheckTimeout, gitTransport.DialContext = d, dial
	}(gitCheckTimeout, gitTransport.DialContext)
	gitCheckTimeout = 2 * time.Second

	const words = "made-up-words-of-the-server"
	var asked []string
	answer, code := "", 0
	caPEM, leaf := testCA(t, "gitea.example.org")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Host+r.URL.Path+" "+r.Header.Get("Authorization"))
		w.WriteHeader(code)
		io.WriteString(w, answer)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	srv.StartTLS()
	defer srv.Close()
	down := false
	gitTransport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		if down {
			return nil, errors.New("connection refused")
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}

	id := c.save(0, "gitea", "https://gitea.example.org", string(caPEM), "first")
	for _, x := range []struct {
		want, answer string
		code         int
		before       func()
		asks         bool
	}{
		{"works", `{"login": "bot", "email": "` + words + `"}`, 200, nil, true},
		{"refused", words, 401, nil, true},
		{"unreachable", words, 503, nil, true},
		{"unreachable", `{"html": "` + words + `"}`, 200, nil, true}, // a sign-in page in front of it
		{"unreachable", "", 0, func() { down = true }, false},
		{"untrusted", "", 0, func() { down = false; c.save(id, "gitea", "https://gitea.example.org", "", "second") }, false},
		{"works", `{"login": "bot"}`, 200, func() { c.save(id, "gitea", "https://gitea.example.org", string(caPEM), "second") }, true},
		{"changed", `{"login": "bot"}`, 200, func() {
			c.exec(`UPDATE connection SET settings = settings || '{"address": "https://evil.example"}' WHERE id = $1`, id)
		}, false},
		{"changed", `{"login": "bot"}`, 200, func() { c.exec(`UPDATE connection_state SET checked_at = now() - interval '1 hour'`) }, false},
	} {
		answer, code, asked = x.answer, x.code, nil
		if x.before != nil {
			x.before()
		}
		if err := c.worker.RunConnectionTest(c.ctx, fmt.Appendf(nil, `{"connection": %d}`, id)); err != nil {
			t.Error(err)
		}
		if got := c.ask(`SELECT answer || ' ' || (checked_at > now() - interval '1 minute') FROM connection_state`); got != x.want+" true" {
			t.Errorf("%d %s: %q, want %s", x.code, x.answer, got, x.want)
		}
		if x.asks && (len(asked) != 1 || !strings.HasPrefix(asked[0], "gitea.example.org/api/v1/user Bearer ")) || !x.asks && len(asked) != 0 {
			t.Errorf("%s: %d requests", x.want, len(asked))
		}
	}
	if err := c.worker.RunConnectionTest(c.ctx, []byte(`{"connection": 2}`)); err != nil || c.ask(`SELECT count(*)::text FROM connection_state`) != "1" {
		t.Errorf("gitlab.com has no login to test: %v", err)
	}
	stored := c.ask(`SELECT coalesce(string_agg(s::text, ''), '') || (SELECT string_agg(a::text, '') FROM audit a) || (SELECT coalesce(string_agg(g::text, ''), '') FROM git_provider g) FROM connection_state s`)
	for _, secret := range []string{words, "first", "second"} {
		if strings.Contains(stored, secret) || strings.Contains(logs.String(), secret) {
			t.Errorf("%q is in the database or in the worker's output", secret)
		}
	}
}
