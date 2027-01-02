package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/mcp"
	"github.com/berite-dev/berite/internal/scan"
)

// routeTable says who may use each route. It is typed by hand from the design, never made from the list: a route that is in
// only one of the two fails the test. "browser": no token gets in. "token": no cookie does.
var routeTable = map[string]string{
	"GET /": "open", "GET /healthz": "open", "GET /readyz": "open", "GET /v1/meta": "open",
	"POST /v1/session": "open", "POST /v1/link": "open",
	"POST /v1/hooks/github": "open", "POST /v1/hooks/gitlab": "open", "POST /v1/hooks/gitea": "open",
	"POST /v1/hooks/c/{id}": "open", "POST /v1/hooks/mattermost": "open", "POST /v1/hooks/zulip": "open",
	"GET /metrics": "metrics",

	"GET /v1/me": "viewer", "DELETE /v1/session": "viewer browser", "DELETE /v1/sessions": "viewer browser", "PUT /v1/me/password": "viewer browser",
	"GET /v1/tokens": "viewer browser", "POST /v1/tokens": "viewer browser", "DELETE /v1/tokens/{id}": "viewer browser",
	"GET /v1/accounts": "admin browser", "POST /v1/accounts": "admin browser", "PATCH /v1/accounts/{id}": "admin browser",
	"POST /v1/accounts/{id}/link": "admin browser", "PUT /v1/shared-token": "admin browser", "GET /v1/audit": "admin browser",
	"GET /v1/connections": "admin browser", "POST /v1/connections": "admin browser", "PUT /v1/connections/{id}": "admin browser",
	"PATCH /v1/connections/{id}": "admin browser", "DELETE /v1/connections/{id}": "admin browser", "POST /v1/connections/{id}/test": "admin browser",
	"POST /v1/connections/{id}/hook": "admin browser",

	"GET /v1/dashboard": "viewer",
	"GET /v1/scans":     "viewer", "GET /v1/scans/{id}": "viewer", "GET /v1/scans/{id}/sbom": "viewer", "GET /v1/scans/{id}/sbom.csv": "viewer",
	"GET /v1/scans/{id}/spdx": "viewer", "GET /v1/scans/{id}/sarif": "viewer",
	"POST /v1/scans": "member", "POST /v1/scans/{id}/cancel": "member",
	"GET /v1/findings": "viewer", "GET /v1/findings.csv": "viewer", "GET /v1/findings/groups": "viewer", "GET /v1/findings/counts": "viewer", "GET /v1/findings/{id}": "viewer",
	"PATCH /v1/findings": "member", "PATCH /v1/findings/{id}": "member",
	"GET /v1/findings/{id}/ai": "viewer", "GET /v1/findings/{id}/openproject": "viewer", "GET /v1/findings/{id}/taiga": "viewer",
	"POST /v1/findings/{id}/ai/{action}": "member", "POST /v1/findings/{id}/openproject": "member", "POST /v1/findings/{id}/taiga": "member",
	"GET /v1/openproject": "member", "GET /v1/taiga": "member", "GET /v1/registry": "member",
	"POST /v1/openproject/refresh": "lead", "POST /v1/taiga/refresh": "lead",
	"POST /v1/imports": "member",
	"GET /v1/vex":      "viewer", "POST /v1/vex": "member", "DELETE /v1/vex/{id}": "member",
	"GET /v1/repos": "viewer", "POST /v1/repos": "admin", "DELETE /v1/repos/{id}": "lead",
	"GET /v1/chat": "admin", "GET /v1/outbound": "admin",

	"GET /mcp": "viewer token", "POST /mcp": "viewer token", "PUT /mcp": "viewer token", "PATCH /mcp": "viewer token", "DELETE /mcp": "viewer token", "OPTIONS /mcp": "viewer token",
}

var toolTable = map[string]string{
	"list_repos": "viewer", "list_scans": "viewer", "get_scan": "viewer", "list_findings": "viewer", "get_finding": "viewer", "get_fix_context": "viewer",
	"start_scan": "member", "cancel_scan": "member", "set_finding_status": "member",
}

var chatTable = map[string]string{"help": "viewer", "status": "viewer", "scan": "member"}

// anyHost are the routes that answer under every host name, for probes and Prometheus.
var anyHost = []string{"GET /", "GET /healthz", "GET /readyz", "GET /v1/meta", "GET /metrics"}

// getsThatChange may change something although they are a GET, which the check against forged requests lets through.
var getsThatChange = []string{}

var rank = map[string]int{"viewer": 1, "member": 2, "lead": 3, "admin": 4}

// listed is the list with everything on, in the table's words.
func listed() map[string]string {
	a := auth.New(nil, auth.DefaultAddress)
	a.MetricsToken = "m"
	nothing := func(http.ResponseWriter, *http.Request) {}
	all := map[string]string{}
	for _, rt := range routes(&scan.Service{}, a, site{files: http.HandlerFunc(nothing)}, nothing) {
		all[rt.Pattern] = map[auth.Role]string{auth.Open: "open", auth.Metrics: "metrics", auth.Viewer: "viewer", auth.Member: "member", auth.Lead: "lead", auth.Admin: "admin"}[rt.Role] +
			map[bool]string{true: " browser"}[rt.BrowserOnly] + map[bool]string{true: " token"}[rt.TokenOnly]
	}
	return all
}

// caller is one way to ask, and what it is worth.
type caller struct {
	name             string
	role             string // "" = nobody
	browser, reading bool
	b                *browser
	session          string // to put back what signing out removed
	account          int64
}

// callers are every role with a cookie and with a token, and everybody who must not get in.
func callers(t *testing.T, owner *pgxpool.Pool, base string) []*caller {
	t.Helper()
	var all []*caller
	for _, role := range []string{"viewer", "member", "lead", "admin"} {
		stored := role
		if role == "admin" {
			stored = "viewer"
		}
		id := addPerson(t, owner, role, role == "admin", stored, 1)
		c := &caller{name: role, role: role, browser: true, b: newBrowser(t, base), session: "session of " + role, account: id}
		c.b.jar["berite_session"] = c.session
		c.back(t, owner)
		full, reading := c.b.newToken(`{"name":"full"}`), c.b.newToken(`{"name":"reading","read_only":true}`)
		all = append(all, c, &caller{name: role + "'s token", role: role, b: script(t, base, full)}, &caller{name: role + "'s reading token", role: role, reading: true, b: script(t, base, reading)})
	}
	exec(t, owner, `INSERT INTO token (account_id, name, hash, read_only, expires_at) SELECT id, 'old', sha256('brt_expired'), false, now() - interval '1 second' FROM account WHERE admin`)
	strange := newBrowser(t, base)
	strange.jar["berite_session"] = "somebody"
	return append(all, &caller{name: "shared token", role: "admin", b: script(t, base, "tok")},
		&caller{name: "nobody", b: newBrowser(t, base)}, &caller{name: "a wrong cookie", browser: true, b: strange}, &caller{name: "a wrong token", b: script(t, base, "wrong")},
		&caller{name: "an unknown brt_ token", b: script(t, base, "brt_wrong")}, &caller{name: "an expired token", b: script(t, base, "brt_expired")},
		&caller{name: "the exporter's token", b: script(t, base, "metrics-tok")})
}

func (c *caller) back(t *testing.T, owner *pgxpool.Pool) {
	if c.session != "" {
		h := sha256.Sum256([]byte(c.session))
		exec(t, owner, `INSERT INTO session (hash, account_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, h[:], c.account)
	}
}

// verdict is what a check in front of a handler answers; "in" = none of them stopped it.
func verdict(code int, out string) string {
	for _, v := range []struct {
		code int
		text string
	}{{401, "not signed in"}, {401, "unauthorized"}, {403, "your role can't do this"}, {403, "this token may only read"}, {403, "this request came from another address"}} {
		if code == v.code && out == `{"error":"`+v.text+`"}` {
			return v.text
		}
	}
	return "in"
}

// due is what c must get for a line of the table.
func (c *caller) due(line, method string) string {
	role, only, _ := strings.Cut(line, " ")
	switch {
	case role == "open":
		return "in"
	case role == "metrics" && c.name == "the exporter's token":
		return "in"
	case role == "metrics":
		return "unauthorized"
	case c.role == "" || only == "token" && c.browser:
		return "not signed in"
	case only == "browser" && !c.browser, rank[c.role] < rank[role]:
		return "your role can't do this"
	case c.reading && method != "GET" && only != "token":
		return "this token may only read"
	}
	return "in"
}

// contents is every table's rows, without the columns that say when something was used last.
func contents(t *testing.T, owner *pgxpool.Pool) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, table := range column(t, owner, `SELECT tablename::text FROM pg_tables WHERE schemaname = current_schema()`) {
		out[table] = column(t, owner, `SELECT coalesce(string_agg((to_jsonb(x) - 'used_at')::text, ',' ORDER BY to_jsonb(x)::text), '') FROM `+table+` x`)[0]
	}
	return out
}

func changed(before, after map[string]string) (tables []string) {
	for table := range after {
		if before[table] != after[table] {
			tables = append(tables, table)
		}
	}
	return tables
}

// fill makes one row 1 in each table a route's {id} may mean
func fill(t *testing.T, owner *pgxpool.Pool, blob, path string) {
	t.Helper()
	exec(t, owner, `INSERT INTO scan (path, scanner, status, finished_at) VALUES ('`+path+`', 'gitleaks', 'done', now());
		INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id) VALUES ('k', '`+path+`', 'secret', 'gitleaks', 'r', 't', 'f', 'high', 1);
		INSERT INTO repo (provider, url) VALUES ('github', 'https://github.com/team/app');
		INSERT INTO vex_document (asset, source, format, doc_id, version) VALUES ('`+path+`', 'upload', 'openvex', 'd', 1)`)
	writeBlobs(blob, 1)
}

func withID(pattern, id string) (method, path string) {
	method, path, _ = strings.Cut(pattern, " ")
	return method, strings.NewReplacer("{id}", id, "{action}", "explain").Replace(path)
}

func rpc(method, name, args string) string {
	if name == "" {
		return `{"jsonrpc":"2.0","id":1,"method":"` + method + `"}`
	}
	return `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{"name":"` + name + `","arguments":` + args + `}}`
}

// Every route, tool and command against the typed table: as each role, with each kind of token, as nobody, and from
// another address. Before that every GET as an Admin, which must change nothing.
func TestWhoMayDoWhat(t *testing.T) {
	have := listed()
	list := slices.Sorted(maps.Keys(have))
	for _, pattern := range list {
		if routeTable[pattern] != have[pattern] {
			t.Errorf("%s is %q in the list and %q in the typed table", pattern, have[pattern], routeTable[pattern])
		}
	}
	if len(have) != len(routeTable) {
		t.Fatalf("%d routes in the list, %d in the typed table", len(have), len(routeTable))
	}
	for name, tables := range map[string][2]any{"tools": {toolRoles, toolTable}, "chat commands": {chatRoles, chatTable}} {
		typed := map[string]auth.Role{}
		for k, v := range tables[1].(map[string]string) {
			typed[k] = map[string]auth.Role{"viewer": auth.Viewer, "member": auth.Member, "lead": auth.Lead, "admin": auth.Admin}[v]
		}
		if !maps.Equal(tables[0].(map[string]auth.Role), typed) {
			t.Errorf("%s: %v, want %v", name, tables[0], typed)
		}
	}

	owner, api := accountsDB(t)
	blob := t.TempDir()
	base, _ := startService(t, &scan.Service{Pool: api, BlobDir: blob, GitHubSecret: "s", ChatRoles: chatRoles}, map[string]string{"BERITE_METRICS_TOKEN": "metrics-tok"})
	all := callers(t, owner, base)
	fill(t, owner, blob, "/there")
	admin := all[slices.IndexFunc(all, func(c *caller) bool { return c.name == "admin" })]
	// first: a call as another role could have made the change already
	before := contents(t, owner)
	for _, pattern := range list {
		method, path := withID(pattern, "1")
		if method != "GET" || slices.Contains(getsThatChange, pattern) {
			continue
		}
		if code, out := admin.b.ask(method, path, ""); code >= 500 {
			t.Errorf("%s: %d %s", pattern, code, out)
		}
		after := contents(t, owner)
		if tables := changed(before, after); tables != nil {
			t.Errorf("%s changed %q", pattern, tables)
		}
		before = after
	}

	for _, pattern := range list {
		method, path := withID(pattern, "999999") // nobody has that one, so nothing changes
		foreign := script(t, base, "tok")
		foreign.host = "evil.example.org"
		if code, out := foreign.ask(method, path, "{}"); (code != 421) != slices.Contains(anyHost, pattern) {
			t.Errorf("%s under another host name: %d %s", pattern, code, out)
		}
		for _, c := range all {
			c.back(t, owner)
			code, out := c.b.ask(method, path, "{}")
			if c.browser {
				c.b.jar["berite_session"] = c.session
			}
			if got, want := verdict(code, out), c.due(routeTable[pattern], method); got != want {
				t.Errorf("%s as %s: %d %s, want: %s", pattern, c.name, code, out, want)
			}
			if code >= 500 {
				t.Errorf("%s as %s: %d %s", pattern, c.name, code, out)
			}
		}
	}

	for _, c := range all {
		c.back(t, owner)
		if c.role == "" || c.browser {
			continue
		}
		var want []string
		for tool, role := range toolTable {
			due := c.due(role, map[bool]string{true: "GET", false: "POST"}[role == "viewer"])
			if due == "in" {
				want = append(want, tool)
			}
			_, out := c.b.ask("POST", "/mcp", rpc("tools/call", tool, `{"id":999999}`))
			var res struct {
				Result struct {
					IsError bool
					Content []struct{ Text string }
				}
				Error any
			}
			json.Unmarshal([]byte(out), &res)
			refused := res.Result.IsError && (res.Result.Content[0].Text == "your role can't do this" || res.Result.Content[0].Text == "this token may only read")
			if due == "in" && (refused || out == "") || due != "in" && (!refused || res.Result.Content[0].Text != due) {
				t.Errorf("%s as %s: %s, want: %s", tool, c.name, out, due)
			}
		}
		slices.Sort(want)
		var got struct {
			Result struct{ Tools []struct{ Name string } }
		}
		_, out := c.b.ask("POST", "/mcp", rpc("tools/list", "", ""))
		json.Unmarshal([]byte(out), &got)
		var names []string
		for _, tool := range got.Result.Tools {
			names = append(names, tool.Name)
		}
		if slices.Sort(names); !slices.Equal(names, want) {
			t.Errorf("tools/list as %s: %q, want %q", c.name, names, want)
		}
	}

	// row 1 is there now, and the Admin's cookie is good: only the address is wrong
	before = contents(t, owner)
	for _, pattern := range list {
		method, path := withID(pattern, "1")
		if method == "GET" || method == "OPTIONS" { // no browser sends a cookie with OPTIONS, and it only ever means /mcp
			continue
		}
		for _, from := range []map[string]string{{"Sec-Fetch-Site": "same-site"}, {"Origin": "http://127.0.0.1:9999"}} {
			r, _ := http.NewRequest(method, base+path, strings.NewReader("{}"))
			r.Host = "127.0.0.1:8080"
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Cookie", "berite_session="+admin.session)
			for k, v := range from {
				r.Header.Set(k, v)
			}
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			var out struct{ Error string }
			json.NewDecoder(res.Body).Decode(&out)
			res.Body.Close()
			if res.StatusCode != 403 || out.Error != "this request came from another address" {
				t.Errorf("forged %s with %v: %d %s", pattern, from, res.StatusCode, out.Error)
			}
		}
	}
	if tables := changed(before, contents(t, owner)); tables != nil {
		t.Errorf("forged requests changed %q", tables)
	}

	t.Logf("%d routes, %d tools, %d chat commands", len(list), len(toolRoles), len(chatRoles))
}

// Without BERITE_API_TOKEN nothing gets in without a session or a token of a person, whatever stands behind "Bearer".
func TestNoSharedToken(t *testing.T) {
	_, api := accountsDB(t)
	for _, setting := range []string{"", " "} {
		base, stop := startAPI(t, api, map[string]string{"BERITE_API_TOKEN": setting})
		for pattern, line := range routeTable {
			if line == "open" || line == "metrics" {
				continue
			}
			method, path := withID(pattern, "1")
			for _, header := range []string{"none", "", " ", "Bearer", "Bearer ", "Bearer  ", "bearer ", "Bearer \t", "Bearer tok", "Bearer null", "Bearer brt_", "Basic Og==", "tok"} {
				r, _ := http.NewRequest(method, base+path, strings.NewReader("{}"))
				r.Host = "localhost"
				r.Header.Set("Content-Type", "application/json")
				if header != "none" {
					r.Header.Set("Authorization", header)
				}
				res, err := http.DefaultClient.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.StatusCode != 401 {
					t.Errorf("BERITE_API_TOKEN=%q, %s with Authorization %q: %d", setting, pattern, header, res.StatusCode)
				}
			}
		}
		stop()
	}
}

// The api doesn't start with a line that has no role, and only the list registers routes.
func TestListIsComplete(t *testing.T) {
	a := auth.New(nil, auth.DefaultAddress)
	do := func(http.ResponseWriter, *http.Request) {}
	for _, rt := range []auth.Route{{Pattern: "GET /x", Do: do}, {Pattern: "GET /x", Role: auth.Admin + 1, Do: do}, {Pattern: "GET /x", Role: auth.Open}} {
		if _, err := a.Mux(nil, []auth.Route{rt}); err == nil || !strings.Contains(err.Error(), "GET /x") {
			t.Errorf("%+v: %v", rt, err)
		}
	}
	roles := maps.Clone(toolRoles)
	delete(roles, "cancel_scan")
	if _, err := mcp.New(&scan.Service{}, "on", "test", roles); err == nil || !strings.Contains(err.Error(), "cancel_scan") {
		t.Errorf("a tool without a role: %v", err)
	}
	pool, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	t.Setenv("BERITE_WEB_DIR", t.TempDir())
	t.Setenv("BERITE_HTTP_ADDR", "127.0.0.1:0")
	chatRoles["new"] = 0
	defer delete(chatRoles, "new")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := serve(ctx, pool, &scan.Service{Pool: pool}); err == nil || !strings.Contains(err.Error(), "chat command new") {
		t.Errorf("a chat command without a role: %v", err)
	}

	register := regexp.MustCompile(`\.Handle(Func)?\(|NewServeMux|DefaultServeMux`)
	for _, dir := range []string{".", "../../internal"} {
		filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				t.Fatal(err)
			}
			if d.IsDir() && d.Name() == "testdata" {
				return filepath.SkipDir
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || path == "../../internal/auth/routes.go" {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if at := register.FindIndex(b); at != nil {
				t.Errorf("%s:%d registers a route outside the list", path, 1+strings.Count(string(b[:at[0]]), "\n"))
			}
			return nil
		})
	}
}

// What Berite doesn't know yet is for Admins: everybody else gets one and the same answer, whether it is on the server or
// not, and before the disk or Docker is asked.
func TestNewOrKnown(t *testing.T) {
	owner, api := accountsDB(t)
	root, _ := filepath.EvalSymlinks(t.TempDir())
	for _, dir := range []string{"there", "known", "secret"} {
		os.Mkdir(filepath.Join(root, dir), 0o755)
	}
	os.Symlink(filepath.Join(root, "known"), filepath.Join(root, "link"))
	rootLink := filepath.Join(t.TempDir(), "code")
	os.Symlink(root, rootLink)
	var asked atomic.Int32
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hub := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if !regexp.MustCompile(`/images/(docker\.io/library/)?app:(latest|1)/json$`).MatchString(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"Id":"sha256:`+strings.Repeat("a", 64)+`"}`)
	})}
	go hub.Serve(l)
	t.Cleanup(func() { hub.Close() })
	registry, err := scan.NewRegistry(func(k string) string {
		return map[string]string{"BERITE_SCAN_REGISTRY_URL": "https://harbor.example.org", "BERITE_SCAN_REGISTRY_IMAGES": "tools/api:v2.*"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	targets, err := scan.ParseTargets("http://shop.example.org:3000")
	if err != nil {
		t.Fatal(err)
	}
	svc := &scan.Service{Pool: api, Root: rootLink, BlobDir: t.TempDir(), Docker: docker.New(sock), Registry: registry, DASTTargets: targets, DASTArtemis: "off", DASTNuclei: "detect"}
	svc.GitHub, svc.GitLab, svc.Gitea, _ = scan.NewGitHosts(func(string) string { return "" })
	base, _ := startService(t, svc, nil)
	who := map[string]*browser{}
	for _, role := range []string{"admin", "lead", "member"} {
		addPerson(t, owner, role, role == "admin", map[bool]string{true: "viewer", false: role}[role == "admin"], 1)
		who[role] = newBrowser(t, base).signIn(role)
	}
	member, lead, admin := who["member"], who["lead"], who["admin"]
	agent := script(t, base, member.newToken(`{"name":"agent"}`))
	admin.want(202, "", "POST", "/v1/scans", `{"path":"known"}`)
	rows := func() string { return column(t, owner, `SELECT count(*)::text FROM scan`)[0] }

	const no = `{"error":"Not in one of your teams. Ask an Admin"}`
	quote := func(v string) string { b, _ := json.Marshal(v); return string(b) }
	scans := []string{`{"path":"there"}`, `{"path":"missing"}`, `{"path":` + quote(root+"/there") + `}`, `{"path":"known/../there"}`, `{"path":"known/sub"}`, `{"path":"link"}`,
		`{"path":"../etc"}`, `{"path":"/etc"}`, `{"path":""}`, `{"path":"a\u0000"}`, `{}`,
		`{"image":"app"}`, `{"image":"app:1"}`, `{"image":"docker.io/library/app"}`, `{"image":"nothere"}`, `{"image":"nothere:1"}`, `{"image":"sha256:` + strings.Repeat("a", 64) + `"}`,
		`{"image":"harbor.example.org/tools/api:v2.*"}`, `{"image":"harbor.example.org/tools/none:v2.*"}`, `{"image":"no image"}`,
		`{"target":"http://shop.example.org:3000"}`, `{"target":"http://other.example.org"}`, `{"cloud":"aws"}`, `{"cloud":"none"}`}
	n := rows()
	for role, b := range map[string]*browser{"member": member, "lead": lead} {
		for _, body := range scans {
			if code, out := b.ask("POST", "/v1/scans", body); code != 403 || out != no {
				t.Errorf("%s scans the new %s: %d %s", role, body, code, out)
			}
		}
		for _, path := range []string{"there", "missing", root + "/there", "link", "../etc"} {
			if code, out := b.ask("POST", "/v1/imports?path="+path, `{"version":"2.1.0","runs":[]}`); code != 403 || out != no {
				t.Errorf("%s imports into the new %s: %d %s", role, path, code, out)
			}
		}
	}
	for _, body := range []string{`{"path":"there"}`, `{"path":"missing"}`} {
		agent.want(200, `"text":"Not in one of your teams. Ask an Admin"`, "POST", "/mcp", rpc("tools/call", "start_scan", body))
	}
	if asked.Load() != 0 || rows() != n {
		t.Errorf("Docker was asked %d times, %s scans instead of %s", asked.Load(), rows(), n)
	}

	// an Admin's scan makes each known, by whatever spelling
	for _, c := range []struct {
		admin  string
		member []string
	}{
		{`{"path":"there"}`, []string{`{"path":"there"}`, `{"path":"./there/"}`, `{"path":` + quote(root+"/./there") + `}`, `{"path":` + quote(rootLink+"/there") + `}`}},
		{`{"image":"app:1"}`, []string{`{"image":"app"}`, `{"image":"app:1"}`, `{"image":"docker.io/library/app"}`}},
		{`{"image":"harbor.example.org/tools/api:v2.*"}`, []string{`{"image":"harbor.example.org/tools/api:v2.*"}`}},
		{`{"target":"http://shop.example.org:3000/"}`, []string{`{"target":"http://SHOP.example.org:3000/cart"}`}},
	} {
		admin.want(202, "", "POST", "/v1/scans", c.admin)
		for _, body := range c.member {
			member.want(202, "queued", "POST", "/v1/scans", body)
		}
	}
	agent.want(200, `"status":"queued"`, "POST", "/mcp", rpc("tools/call", "start_scan", `{"path":"there"}`))
	member.want(403, "your role can't do this", "POST", "/v1/repos", `{"url":"https://github.com/team/app"}`)
	lead.want(403, "your role can't do this", "POST", "/v1/repos", `{"url":"https://github.com/team/app"}`)
	admin.want(201, "", "POST", "/v1/repos", `{"url":"https://github.com/team/app"}`)
	member.want(202, "queued", "POST", "/v1/scans", `{"repo_id":1}`)
	// a known folder that became a link leads to one that nobody scanned
	os.Remove(filepath.Join(root, "known"))
	os.Symlink(filepath.Join(root, "secret"), filepath.Join(root, "known"))
	member.want(403, "Not in one of your teams", "POST", "/v1/scans", `{"path":"known"}`)
	member.want(403, "Not in one of your teams", "POST", "/v1/imports?path=known", `{"version":"2.1.0","runs":[]}`)

	// a new product: a Team lead may, also with the name from the file
	sbom := func(b *browser, query, product string) (int, string) {
		r, _ := http.NewRequest("POST", base+"/v1/imports"+query, strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"`+product+`"}},
			"components":[{"type":"library","name":"left-pad","version":"1.3.0","purl":"pkg:npm/left-pad@1.3.0"}]}`))
		r.Host = "localhost"
		r.Header.Set("Content-Type", "application/vnd.cyclonedx+json")
		r.AddCookie(&http.Cookie{Name: "berite_session", Value: b.jar["berite_session"]})
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out struct{ Error, Status string }
		json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out.Error + out.Status
	}
	for _, c := range []struct {
		b              *browser
		query, product string
		code           int
		text           string
	}{
		{member, "?name=shop", "x", 403, "Not in one of your teams. Ask an Admin"}, {member, "", "shop", 403, "Not in one of your teams. Ask an Admin"},
		{lead, "?name=shop", "x", 202, "queued"}, {lead, "", "till", 202, "queued"}, {member, "?name=shop", "x", 202, "queued"}, {member, "?name=Shop", "x", 403, "Not in one of your teams. Ask an Admin"},
	} {
		if code, text := sbom(c.b, c.query, c.product); code != c.code || text != c.text {
			t.Errorf("import %s of %s: %d %s, want %d %s", c.query, c.product, code, text, c.code, c.text)
		}
	}
	// a script from before there were accounts
	script(t, base, "tok").want(202, "queued", "POST", "/v1/scans", `{"path":"secret"}`)
}
