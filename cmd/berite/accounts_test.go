package main

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/internal/scan"
)

const goodPassword = "correct horse battery"

// accountsDB is an empty schema of its own: owner may do anything, api is berite_api with compose.yaml's 4 connections.
func accountsDB(t *testing.T) (owner, api *pgxpool.Pool) {
	t.Helper()
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, schema := context.Background(), "accounts_"+strings.ToLower(rand.Text()[:8])
	open := func(role string) *pgxpool.Pool {
		cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
		if err != nil {
			t.Fatal(err)
		}
		cfg.MaxConns = 4
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		if role != "" {
			cfg.ConnConfig.RuntimeParams["role"] = role
		}
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return pool
	}
	owner = open("")
	exec(t, owner, "CREATE SCHEMA "+schema+"; GRANT USAGE ON SCHEMA "+schema+" TO berite_api")
	t.Cleanup(func() { owner.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE") })
	if err := db.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	return owner, open("berite_api")
}

func exec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func column(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) []string {
	t.Helper()
	rows, _ := pool.Query(context.Background(), sql, args...)
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return out
}

// auditLines leaves out when the first wrong password came.
func auditLines(t *testing.T, owner *pgxpool.Pool) []string {
	t.Helper()
	return column(t, owner, `SELECT concat_ws('|', coalesce(account_id::text, '-'), who, via, action, thing, detail - 'since') FROM audit ORDER BY id`)
}

// addPerson stores an account with goodPassword, hashed with few rounds unless the time matters.
func addPerson(t *testing.T, owner *pgxpool.Pool, name string, admin bool, role string, rounds int) (id int64) {
	t.Helper()
	salt := []byte("0123456789abcdef")
	h, err := pbkdf2.Key(sha256.New, goodPassword, salt, rounds, 32)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawStdEncoding.EncodeToString
	if err := owner.QueryRow(context.Background(), `WITH a AS (INSERT INTO account (name, admin, password) VALUES ($1, $2, $3) RETURNING id)
		INSERT INTO membership SELECT id, 1, $4 FROM a RETURNING account_id`,
		name, admin, fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", rounds, enc(salt), enc(h)), role).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// startAPI runs the api's whole server; env comes on top of what it needs. It stops at the end of the test or with stop.
func startAPI(t *testing.T, pool *pgxpool.Pool, env map[string]string) (base string, stop func()) {
	t.Helper()
	return startService(t, &scan.Service{Pool: pool, PublicURL: env["BERITE_PUBLIC_URL"], GitHubSecret: "s", ChatRoles: chatRoles}, env)
}

// startService is startAPI with a scan service of the test's own.
func startService(t *testing.T, svc *scan.Service, env map[string]string) (base string, stop func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	set := map[string]string{"BERITE_HTTP_ADDR": addr, "BERITE_WEB_DIR": t.TempDir(), "BERITE_API_TOKEN": "tok", "BERITE_METRICS_TOKEN": "", "BERITE_SITE": "",
		"BERITE_ALLOWED_HOSTS": "", "BERITE_MCP": "on"}
	maps.Copy(set, env)
	for k, v := range set {
		t.Setenv(k, v)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, svc.Pool, svc)
	}()
	stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(stop)
	for range 100 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return "http://" + addr, stop
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("serve never listened")
	return "", nil
}

// browser keeps cookies as one does. host is what the api gets to see, origin the address the browser is on.
type browser struct {
	t                  *testing.T
	base, host, origin string
	jar                map[string]string
	token              string      // a script's: then nothing a browser sends
	header             http.Header // of the last answer
}

func newBrowser(t *testing.T, base string) *browser {
	return &browser{t: t, base: base, host: "berite.localhost:8080", origin: "http://berite.localhost:8080", jar: map[string]string{}}
}

// script asks with a token.
func script(t *testing.T, base, token string) *browser {
	b := newBrowser(t, base)
	b.token = token
	return b
}

func (b *browser) ask(method, path, body string) (int, string) {
	b.t.Helper()
	r, err := http.NewRequest(method, b.base+path, strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	r.Host = b.host
	if method != "GET" {
		r.Header.Set("Content-Type", "application/json")
	}
	if b.token != "" {
		r.Header.Set("Authorization", "Bearer "+b.token)
	} else {
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if method != "GET" {
			r.Header.Set("Origin", b.origin)
		}
	}
	for k, v := range b.jar {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 {
			delete(b.jar, c.Name)
		} else {
			b.jar[c.Name] = c.Value
		}
	}
	b.header = res.Header
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, strings.TrimSpace(string(out))
}

func (b *browser) want(code int, text, method, path, body string) string {
	b.t.Helper()
	got, out := b.ask(method, path, body)
	if got != code || !strings.Contains(out, text) {
		b.t.Errorf("%s %s: %d %s, want %d with %q", method, path, got, linkSecret.ReplaceAllString(out, "<a link>"), code, text)
	}
	return out
}

func credentials(name, password string) string {
	b, _ := json.Marshal(map[string]string{"name": name, "password": password})
	return string(b)
}

func (b *browser) signIn(name string) *browser {
	b.t.Helper()
	b.want(200, name, "POST", "/v1/session", credentials(name, goodPassword))
	return b
}

// newToken makes a token and returns it.
func (b *browser) newToken(body string) string {
	b.t.Helper()
	var out struct{ Token string }
	code, s := b.ask("POST", "/v1/tokens", `{"confirm":"`+goodPassword+`",`+body[1:])
	if err := json.Unmarshal([]byte(s), &out); code != 201 || err != nil || !strings.HasPrefix(out.Token, "brt_") || len(out.Token) != 47 {
		b.t.Fatalf("new token: %d", code) // not s: it may hold one
	}
	return out.Token
}

// captureLog collects the process's output; read it after the server has stopped.
func captureLog(t *testing.T) *bytes.Buffer {
	var out bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &out
}

var linkSecret = regexp.MustCompile(`/app/#/link/([\w-]{43})`)

func secretOf(t *testing.T, out string) string {
	t.Helper()
	m := linkSecret.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no link in %d bytes of output", len(out))
	}
	return m[1]
}

func setPassword(secret, password string) string {
	b, _ := json.Marshal(map[string]string{"secret": secret, "password": password})
	return string(b)
}

// From nothing to signed in and out: the command on the server, its link, a session, and what the log says about it.
func TestFirstAdmin(t *testing.T) {
	owner, api := accountsDB(t)
	log := captureLog(t)
	base, stop := startAPI(t, api, nil)
	b := newBrowser(t, base)
	b.want(200, `"accounts":false`, "GET", "/v1/meta", "")
	b.want(401, "not signed in", "GET", "/v1/me", "")
	server := auth.New(api, "https://berite.example.org")
	var out bytes.Buffer
	if err := server.Command(t.Context(), []string{"Ayşe"}, &out); err != nil {
		t.Fatal(err)
	}
	first := secretOf(t, out.String())
	if !strings.Contains(out.String(), "https://berite.example.org/app/#/link/") {
		t.Errorf("the link doesn't start with BERITE_PUBLIC_URL")
	}
	b.want(200, `"accounts":true`, "GET", "/v1/meta", "")
	b.want(401, "name or password is wrong", "POST", "/v1/session", credentials("Ayşe", goodPassword)) // no password yet
	b.want(400, "15 to 200", "POST", "/v1/link", setPassword(first, "fourteen chars"))                 // uses nothing up
	if code, _ := b.ask("GET", "/v1/link?secret="+first, ""); code != 404 {
		t.Errorf("GET /v1/link: %d", code)
	}
	b.want(204, "", "POST", "/v1/link", setPassword(first, goodPassword))
	b.want(410, "this link was used or is too old", "POST", "/v1/link", setPassword(first, goodPassword+"2"))
	// "AYŞE": the C locale of compose's database wouldn't fold the Ş
	me := b.want(200, "", "POST", "/v1/session", credentials(" AYŞE ", goodPassword))
	if want := `{"admin":true,"id":1,"name":"Ayşe","read_only":false,"role":"viewer","shared_token":{"on":true,"last_used":null},"via":"session"}`; me != want {
		t.Errorf("signed in as %s, want %s", me, want)
	}
	if got := b.want(200, "", "GET", "/v1/me", ""); got != me {
		t.Errorf("GET /v1/me: %s, want %s", got, me)
	}
	session, known := b.jar["berite_session"], b.jar["berite_known"]
	if len(session) != 43 || len(known) != 43 || len(b.jar) != 2 {
		t.Errorf("cookies: %v", slices.Collect(maps.Keys(b.jar)))
	}
	b.want(200, `{"scans":[]}`, "GET", "/v1/scans", "")
	b.want(204, "", "DELETE", "/v1/session", "")
	b.want(401, "not signed in", "GET", "/v1/scans", "")
	if b.jar["berite_session"] != "" || b.jar["berite_known"] != known {
		t.Error("signing out must delete the session's cookie and keep the known browser's")
	}
	b.jar["berite_session"] = session
	b.want(401, "not signed in", "GET", "/v1/me", "")
	stop()
	want := []string{`-|server|server|account.new|Ayşe|{"link": true, "admin": true, "active": true}`, `1|Ayşe|link|password.set|Ayşe|{}`,
		`1|Ayşe|session|session.start|Ayşe|{}`, `1|Ayşe|session|session.end|Ayşe|{}`, `-||session|session.fail|Ayşe|{"tries": 1}`}
	if got := auditLines(t, owner); !slices.Equal(got, want) {
		t.Errorf("log:\n got %q\nwant %q", got, want)
	}
	for _, action := range []string{"account.new", "password.set", "session.start", "session.end", "session.fail"} {
		if strings.Count(log.String(), "msg=audit") != 5 || strings.Count(log.String(), "action="+action) != 1 {
			t.Errorf("%s isn't in the process's output once", action)
		}
	}
	stored := strings.Join(column(t, owner, `SELECT row_to_json(a)::text FROM audit a UNION ALL SELECT row_to_json(a)::text FROM account a
		UNION ALL SELECT row_to_json(s)::text FROM session s UNION ALL SELECT row_to_json(k)::text FROM known_browser k UNION ALL SELECT row_to_json(l)::text FROM link l`), "\n")
	for what, secret := range map[string]string{"link": first, "password": goodPassword, "session": session, "known browser": known} {
		if strings.Contains(log.String(), secret) || strings.Contains(stored, secret) || strings.Contains(stored, hex.EncodeToString([]byte(secret)[:16])) {
			t.Errorf("the %s is in the output or the database", what)
		}
	}
}

// One link per account, once, for 24 hours. Setting a password ends the account's sessions.
func TestLinks(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	addPerson(t, owner, "root", true, "viewer", 1)
	id := addPerson(t, owner, "efe", false, "member", 1)
	admin, efe := newBrowser(t, base).signIn("root"), newBrowser(t, base).signIn("efe")
	newLink := func() string {
		t.Helper()
		return secretOf(t, admin.want(201, "expires_at", "POST", fmt.Sprintf("/v1/accounts/%d/link", id), `{"confirm":"`+goodPassword+`"}`))
	}
	b := newBrowser(t, base)
	old, link := newLink(), newLink()
	b.want(410, "too old", "POST", "/v1/link", setPassword(old, goodPassword))
	exec(t, owner, `UPDATE link SET expires_at = expires_at - interval '25 hours'`)
	b.want(410, "too old", "POST", "/v1/link", setPassword(link, goodPassword))
	link = newLink()
	exec(t, owner, `UPDATE link SET expires_at = expires_at - interval '23 hours'`)
	efe.want(200, "efe", "GET", "/v1/me", "")
	for i := range 10 {
		b.want(401, "wrong", "POST", "/v1/session", credentials("efe", fmt.Sprint("forgotten ", i)))
	}
	b.want(429, "too many", "POST", "/v1/session", credentials("efe", goodPassword))
	codes := make(chan int, 5)
	for range cap(codes) {
		go func() {
			c, _ := newBrowser(t, base).ask("POST", "/v1/link", setPassword(link, "another good password"))
			codes <- c
		}()
	}
	got := map[int]int{}
	for range cap(codes) {
		got[<-codes]++
	}
	if got[204] != 1 || got[410] != 4 {
		t.Errorf("one link, five times at once: %v", got)
	}
	efe.want(401, "not signed in", "GET", "/v1/me", "")
	b.want(401, "wrong", "POST", "/v1/session", credentials("efe", goodPassword))
	b.want(200, "efe", "POST", "/v1/session", credentials("efe", "another good password")) // the link ended the waiting too
	b.want(410, "too old", "POST", "/v1/link", setPassword("", goodPassword))
	// whoever used the link gets in from that browser, whatever strangers do to the name meanwhile
	link = newLink()
	owns, stranger := newBrowser(t, base), newBrowser(t, base)
	owns.want(204, "", "POST", "/v1/link", setPassword(link, goodPassword))
	for i := range 10 {
		stranger.want(401, "wrong", "POST", "/v1/session", credentials("efe", fmt.Sprint("guess ", i)))
	}
	stranger.want(429, "too many", "POST", "/v1/session", credentials("efe", goodPassword))
	owns.want(200, "efe", "POST", "/v1/session", credentials("efe", goodPassword))
	exec(t, owner, `UPDATE account SET active = false WHERE id = $1`, id)
	admin.want(409, "switched off", "POST", fmt.Sprintf("/v1/accounts/%d/link", id), `{"confirm":"`+goodPassword+`"}`)
	admin.want(404, "not found", "POST", "/v1/accounts/999/link", `{"confirm":"`+goodPassword+`"}`)
	admin.want(404, "not found", "POST", "/v1/accounts/x/link", `{"confirm":"`+goodPassword+`"}`)
}

// A session ends after 12 hours without use and after 7 days, and at once when the account is switched off. Its last
// use is written once a minute at most.
func TestSessions(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	id := addPerson(t, owner, "efe", false, "member", 1)
	b := newBrowser(t, base).signIn("efe")
	age := func(created, used string) {
		t.Helper()
		exec(t, owner, `UPDATE session SET created_at = now() - $1::interval, used_at = now() - $2::interval`, created, used)
	}
	used := func() string { return column(t, owner, `SELECT used_at::text FROM session`)[0] }
	age("6 days 23 hours", "11 hours 59 minutes")
	b.want(200, `"role":"member"`, "GET", "/v1/me", "")
	if n := column(t, owner, `SELECT (now() - used_at < interval '10 seconds')::text FROM session`); n[0] != "true" {
		t.Error("the last use isn't written")
	}
	age("1 hour", "30 seconds")
	before := used()
	b.want(200, "efe", "GET", "/v1/me", "")
	if used() != before {
		t.Error("the last use is written twice in a minute")
	}
	age("13 hours", "12 hours 1 second")
	b.want(401, "not signed in", "GET", "/v1/me", "")
	age("7 days 1 second", "1 second")
	b.want(401, "not signed in", "GET", "/v1/me", "")
	newBrowser(t, base).signIn("efe") // tidies up
	if n := column(t, owner, `SELECT count(*)::text FROM session`); n[0] != "1" {
		t.Errorf("%s sessions left", n[0])
	}
	b.signIn("efe")
	exec(t, owner, `UPDATE membership SET role = 'viewer'`)
	b.want(200, `"role":"viewer"`, "GET", "/v1/me", "") // counts at the next request
	exec(t, owner, `UPDATE account SET active = false WHERE id = $1`, id)
	b.want(401, "not signed in", "GET", "/v1/me", "")
	b.want(401, "name or password is wrong", "POST", "/v1/session", credentials("efe", goodPassword))
}

func TestOwnPassword(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	addPerson(t, owner, "efe", false, "member", 1)
	addPerson(t, owner, "other", false, "member", 1)
	b, phone, other := newBrowser(t, base).signIn("efe"), newBrowser(t, base).signIn("efe"), newBrowser(t, base).signIn("other")
	change := func(code int, text, old, password string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"old": old, "password": password})
		b.want(code, text, "PUT", "/v1/me/password", string(body))
	}
	change(400, "15 to 200", goodPassword, "fourteen chars")
	change(403, "again", "", "another good password")
	change(403, "your password is wrong", "wrong", "another good password")
	phone.want(200, "efe", "GET", "/v1/me", "")
	change(204, "", goodPassword, "another good password")
	b.want(200, "efe", "GET", "/v1/me", "")
	phone.want(401, "not signed in", "GET", "/v1/me", "")
	other.want(200, "other", "GET", "/v1/me", "")
	phone.want(401, "wrong", "POST", "/v1/session", credentials("efe", goodPassword))
	phone.want(200, "efe", "POST", "/v1/session", credentials("efe", "another good password"))
	phone.want(204, "", "DELETE", "/v1/sessions", "")
	b.want(401, "not signed in", "GET", "/v1/me", "")
	other.want(200, "other", "GET", "/v1/me", "")
}

// What an Admin does to accounts, and that nobody else can. A new account, a new Admin and a link need his password in
// the same request; wrong ones count.
func TestAccounts(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	root := addPerson(t, owner, "root", true, "viewer", 1)
	efe := addPerson(t, owner, "efe", false, "member", 1)
	nobody, member, admin := newBrowser(t, base), newBrowser(t, base).signIn("efe"), newBrowser(t, base).signIn("root")
	ok := `,"confirm":"` + goodPassword + `"}`
	path := fmt.Sprintf("/v1/accounts/%d", efe)
	for _, c := range [][3]string{{"GET", "/v1/accounts", ""}, {"POST", "/v1/accounts", `{"name":"x","role":"viewer"` + ok}, {"PATCH", path, `{"admin":true` + ok},
		{"POST", path + "/link", `{"confirm":"` + goodPassword + `"}`}} {
		nobody.want(401, "not signed in", c[0], c[1], c[2])
		member.want(403, "your role can't do this", c[0], c[1], c[2])
	}
	before := auditLines(t, owner)
	for _, confirm := range []string{`}`, `,"confirm":""}`, `,"confirm":"wrong"}`} {
		admin.want(403, "password", "POST", "/v1/accounts", `{"name":"x","role":"viewer"`+confirm)
		admin.want(403, "password", "PATCH", path, `{"admin":true`+confirm)
		admin.want(403, "password", "POST", path+"/link", `{`+strings.TrimPrefix(confirm, ","))
	}
	if n := column(t, owner, `SELECT count(*)::text || ' ' || count(*) FILTER (WHERE admin) || ' ' || (SELECT count(*) FROM link) FROM account`); n[0] != "2 1 0" || len(auditLines(t, owner)) != len(before) {
		t.Errorf("without the password: %s accounts, Admins and links", n[0])
	}
	for body, text := range map[string]string{`{"name":"-x","role":"viewer"`: "name must be", `{"name":"a\u0000","role":"viewer"`: "name must be", `{"name":"x"`: "role must be",
		`{"name":"x","role":"admin"`: "role must be", `{"name":"x","role":"viewer","ci":true,"admin":true`: "can't be an Admin", `{"name":"x","rôle":"viewer"`: "unknown field"} {
		admin.want(400, text, "POST", "/v1/accounts", body+ok)
	}
	made := admin.want(201, `"has_password":false`, "POST", "/v1/accounts", `{"name":"Şule","role":"lead"`+ok)
	secretOf(t, made)
	admin.want(409, "this name is taken", "POST", "/v1/accounts", `{"name":"şULE","role":"lead"`+ok)
	ci := admin.want(201, `"ci":true`, "POST", "/v1/accounts", `{"name":"build","role":"member","ci":true`+ok)
	if strings.Contains(ci, "link") {
		t.Error("an account for CI gets a link")
	}
	var list struct {
		Accounts []struct {
			ID         int64
			Name, Role string
			Admin, CI  bool
		}
	}
	if err := json.Unmarshal([]byte(admin.want(200, "", "GET", "/v1/accounts", "")), &list); err != nil || len(list.Accounts) != 4 || list.Accounts[0].Name != "build" ||
		list.Accounts[3].Name != "Şule" || list.Accounts[3].Role != "lead" || list.Accounts[1].Role != "member" {
		t.Fatalf("%+v %v", list, err)
	}
	build := fmt.Sprintf("/v1/accounts/%d", list.Accounts[0].ID)
	admin.want(400, "can't be an Admin", "PATCH", build, `{"admin":true`+ok)
	admin.want(409, "no password", "POST", build+"/link", `{"confirm":"`+goodPassword+`"}`)
	admin.want(404, "not found", "PATCH", "/v1/accounts/999", `{"role":"lead"}`)
	admin.want(400, "role must be", "PATCH", path, `{"role":"owner"}`)

	admin.want(200, `"role":"lead"`, "PATCH", path, `{"role":"lead"}`) // no password needed
	member.want(200, `"role":"lead"`, "GET", "/v1/me", "")
	lines := len(auditLines(t, owner))
	admin.want(200, `"role":"lead"`, "PATCH", path, `{"role":"lead"}`) // changes nothing
	if len(auditLines(t, owner)) != lines {
		t.Error("a line about no change")
	}
	secretOf(t, admin.want(201, "", "POST", path+"/link", `{"confirm":"`+goodPassword+`"}`))
	admin.want(200, `"active":false`, "PATCH", path, `{"active":false}`)
	member.want(401, "not signed in", "GET", "/v1/me", "")
	if n := column(t, owner, `SELECT count(*)::text FROM link WHERE account_id = $1`, efe); n[0] != "0" {
		t.Error("his link still works")
	}
	admin.want(200, `"admin":true`, "PATCH", path, `{"admin":true}`) // still switched off
	admin.want(403, "own password again", "PATCH", path, `{"active":true}`)
	admin.want(200, `"active":true`, "PATCH", path, `{"active":true`+ok)
	member.want(401, "not signed in", "GET", "/v1/me", "") // his old session stays dead
	last := auditLines(t, owner)
	if got, want := last[len(last)-1], fmt.Sprintf(`%d|root|session|account.change|efe|{"active": true}`, root); got != want {
		t.Errorf("log: %s, want %s", got, want)
	}
	// 3 wrong ones above; 7 more, and then not even the right one counts
	for range 7 {
		admin.want(403, "your password is wrong", "POST", path+"/link", `{"confirm":"wrong"}`)
	}
	admin.want(429, "too many tries", "POST", path+"/link", `{"confirm":"`+goodPassword+`"}`)
	if n, _ := strconv.Atoi(admin.header.Get("Retry-After")); n < 600 || n > 901 {
		t.Errorf("Retry-After: %d", n)
	}
	newBrowser(t, base).signIn("root") // signing in counts apart
}

// Somebody who stopped being an Admin during his request can't finish it.
func TestAdminRace(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	ids := []int64{addPerson(t, owner, "a", true, "viewer", 1), addPerson(t, owner, "b", true, "viewer", 1)}
	browsers := []*browser{newBrowser(t, base).signIn("a"), newBrowser(t, base).signIn("b")}
	for round := range 2 { // each himself, then each the other one
		exec(t, owner, `UPDATE account SET admin = true`)
		// both requests get as far as they can before one ends: membership is written after the account
		tx, err := owner.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), `LOCK TABLE membership IN SHARE MODE`); err != nil {
			t.Fatal(err)
		}
		codes := make(chan int, 2)
		for i, b := range browsers {
			go func() {
				c, _ := b.ask("PATCH", fmt.Sprintf("/v1/accounts/%d", ids[(i+round)%2]), `{"admin":false}`)
				codes <- c
			}()
		}
		for range 200 {
			if n := column(t, owner, `SELECT count(*)::text FROM pg_locks WHERE NOT granted AND pid IN (SELECT pid FROM pg_stat_activity WHERE datname = current_database())`); n[0] == "2" {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		tx.Rollback(t.Context())
		got := []int{<-codes, <-codes}
		slices.Sort(got)
		left := column(t, owner, `SELECT name FROM account WHERE admin`)
		if want := []int{200, 409 - 6*round}; !slices.Equal(got, want) || len(left) != 1 { // the other one: 403, no Admin any more
			t.Errorf("round %d: %v, want %v; Admins left: %v", round, got, want, left)
		}
	}
	// an Admin without a password can't sign in, so he isn't one that is left
	exec(t, owner, `UPDATE account SET admin = true, password = CASE name WHEN 'a' THEN password END`)
	for _, body := range []string{`{"admin":false}`, `{"active":false}`} {
		browsers[0].want(409, "last Admin", "PATCH", fmt.Sprintf("/v1/accounts/%d", ids[0]), body)
	}
}

// Wrong passwords for an Admin's name stop strangers, not the browser he signed in with. The log gets one line with the
// number, and one for all unknown names, without them.
func TestGuessing(t *testing.T) {
	owner, api := accountsDB(t)
	log := captureLog(t)
	base, stop := startAPI(t, api, nil)
	id := addPerson(t, owner, "efe", true, "viewer", 1)
	b := newBrowser(t, base).signIn("efe")
	delete(b.jar, "berite_session")
	stranger, codes := newBrowser(t, base), map[int]int{}
	for i := range 1000 {
		code, _ := stranger.ask("POST", "/v1/session", credentials([]string{"efe", "EFE", " Efe"}[i%3], fmt.Sprint("guess ", i)))
		codes[code]++
	}
	if codes[401] != 10 || codes[429] != 990 {
		t.Errorf("1000 guesses: %v", codes)
	}
	stranger.want(429, "too many tries", "POST", "/v1/session", credentials("efe", goodPassword))
	if n, _ := strconv.Atoi(stranger.header.Get("Retry-After")); n < 600 || n > 901 {
		t.Errorf("Retry-After: %d", n)
	}
	b.signIn("efe")
	// a made-up cookie, or another account's, doesn't open the place for known browsers
	stranger.jar["berite_known"] = strings.Repeat("A", 43)
	stranger.want(429, "too many tries", "POST", "/v1/session", credentials("efe", goodPassword))
	addPerson(t, owner, "eve", false, "viewer", 1)
	eve := newBrowser(t, base).signIn("eve")
	eve.want(429, "too many tries", "POST", "/v1/session", credentials("efe", goodPassword))
	// a known browser has only ten tries as well, and an old one isn't known any more
	exec(t, owner, `UPDATE known_browser SET expires_at = now() WHERE account_id <> $1`, id)
	exec(t, owner, `UPDATE account SET unlocked_at = now()`)
	for i := range 10 {
		b.want(401, "wrong", "POST", "/v1/session", credentials("efe", fmt.Sprint("typo ", i)))
	}
	b.want(429, "too many tries", "POST", "/v1/session", credentials("efe", goodPassword))
	stranger.want(200, "efe", "POST", "/v1/session", credentials("efe", goodPassword)) // counts apart
	exec(t, owner, `UPDATE known_browser SET expires_at = now()`)
	b.want(200, "efe", "POST", "/v1/session", credentials("efe", goodPassword)) // as a stranger

	for i := range 5 {
		stranger.want(401, "name or password is wrong", "POST", "/v1/session", credentials(fmt.Sprintf("hunter2-%d", i), "x"))
	}
	stop()
	var fails []string
	for _, l := range auditLines(t, owner) {
		if strings.Contains(l, "|session.fail|") {
			fails = append(fails, l)
		}
	}
	slices.Sort(fails)
	if want := []string{`-||session|session.fail|efe|{"tries": 1014}`, `-||session|session.fail|unknown names|{"tries": 5}`}; !slices.Equal(fails, want) {
		t.Errorf("log: %q, want %q", fails, want)
	}
	if strings.Contains(log.String(), "hunter2") || strings.Contains(log.String(), "guess") || strings.Count(log.String(), "\n") > 20 {
		t.Errorf("the output has typed text or a line per guess: %d lines", strings.Count(log.String(), "\n"))
	}
}

// No change without its line in the log, and no line in the output about a change that didn't happen.
func TestNoLineNoChange(t *testing.T) {
	owner, api := accountsDB(t)
	log := captureLog(t)
	base, stop := startAPI(t, api, nil)
	addPerson(t, owner, "root", true, "viewer", 1)
	admin := newBrowser(t, base).signIn("root")
	// a change that fails at the very end takes its line along
	exec(t, owner, `CREATE FUNCTION no() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE ''no''; END';
		CREATE CONSTRAINT TRIGGER no AFTER INSERT ON account DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION no()`)
	admin.want(500, `{"error":"internal error"}`, "POST", "/v1/accounts", `{"name":"x","role":"viewer","confirm":"`+goodPassword+`"}`)
	if got := auditLines(t, owner); len(got) != 1 {
		t.Errorf("log: %q", got)
	}
	exec(t, owner, `DROP TRIGGER no ON account; ALTER TABLE audit ADD CHECK (action NOT IN ('account.new', 'session.end'))`)
	admin.want(500, `{"error":"internal error"}`, "POST", "/v1/accounts", `{"name":"x","role":"viewer","confirm":"`+goodPassword+`"}`)
	admin.want(500, `{"error":"internal error"}`, "DELETE", "/v1/session", "")
	admin.want(200, "root", "GET", "/v1/me", "")
	if n := column(t, owner, `SELECT count(*)::text FROM account`); n[0] != "1" {
		t.Errorf("%s accounts", n[0])
	}
	stop()
	if n := strings.Count(log.String(), "msg=audit"); n != 1 {
		t.Errorf("%d lines in the output, want the one about signing in", n)
	}
}

// `berite admin <name>` ends the waiting in the running api, whose counters it can't reach.
func TestCommandUnlocks(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	addPerson(t, owner, "efe", false, "member", 1)
	exec(t, owner, `UPDATE account SET active = false`)
	b := newBrowser(t, base)
	for range 10 {
		b.want(401, "wrong", "POST", "/v1/session", credentials("efe", goodPassword))
	}
	b.want(429, "too many", "POST", "/v1/session", credentials("efe", goodPassword))
	var out bytes.Buffer
	server := auth.New(api, auth.DefaultAddress)
	server.SharedToken = "tok"
	if err := server.Command(t.Context(), []string{"EFE"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "efe is an Admin.") || !strings.Contains(out.String(), "http://berite.localhost:8080/app/#/link/") {
		t.Error("the answer has another name or address")
	}
	b.want(200, `"admin":true`, "POST", "/v1/session", credentials("efe", goodPassword)) // the old password still works until the link is used
	if n := column(t, owner, `SELECT count(*)::text FROM account`); n[0] != "1" {
		t.Errorf("%s accounts", n[0])
	}
	exec(t, owner, `INSERT INTO account (name, ci) VALUES ('build', true); INSERT INTO token (account_id, name, hash, read_only, expires_at, used_at)
		SELECT a.id, t.name, sha256(t.name::bytea), t.name = 'nightly', '2027-03-01 12:00Z', t.used FROM account a,
			(VALUES ('nightly', timestamptz '2026-12-01 12:00Z'), ('deploy', NULL)) t (name, used) WHERE a.name = 'build'`)
	for _, args := range [][]string{{}, {"a", "b"}, {"--help"}, {"-x"}, {"a\x1b[2J"}, {""}, {"build"}} {
		out.Reset()
		if err := server.Command(t.Context(), args, &out); err == nil || out.Len() > 0 {
			t.Errorf("admin %q: %v", args, err)
		}
	}
	if err := server.Command(t.Context(), []string{"--list"}, &out); err != nil {
		t.Fatal(err)
	}
	if got := regexp.MustCompile(`\d{4}-\d\d-\d\d \d\d:\d\d UTC`).ReplaceAllString(out.String(), "<time>"); got !=
		"NAME   ROLE   STATE   LAST SIGN-IN          CREATED\nefe    Admin  on      <time>  <time>\nbuild         for CI  never                 <time>\n\n"+
			"TOKEN    ACCOUNT  MAY                  LAST USE              ENDS\n"+
			"nightly  build    read                 <time>  <time>\ndeploy   build    all its account may  never                 <time>\n\n"+
			"The shared token (BERITE_API_TOKEN) is on. Last use: never\n" {
		t.Errorf("admin --list:\n%s", got)
	}
}

func TestCommandSignOut(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	addPerson(t, owner, "root", true, "viewer", 1)
	efe := addPerson(t, owner, "efe", false, "member", 1)
	admin, member := newBrowser(t, base).signIn("root"), newBrowser(t, base).signIn("efe")
	link := secretOf(t, admin.want(201, "", "POST", fmt.Sprintf("/v1/accounts/%d/link", efe), `{"confirm":"`+goodPassword+`"}`))
	token := member.newToken(`{"name":"script"}`)
	for _, tok := range []string{token, "tok"} {
		script(t, base, tok).want(200, "", "GET", "/v1/scans", "")
	}
	var out bytes.Buffer
	if err := auth.New(api, auth.DefaultAddress).Command(t.Context(), []string{"--signout"}, &out); err != nil {
		t.Fatal(err)
	}
	admin.want(401, "not signed in", "GET", "/v1/me", "")
	member.want(401, "not signed in", "GET", "/v1/me", "")
	member.want(410, "too old", "POST", "/v1/link", setPassword(link, goodPassword))
	for _, tok := range []string{token, "tok"} {
		script(t, base, tok).want(401, "not signed in", "GET", "/v1/scans", "")
	}
	if out.String() != "Ended: 2 sessions, 1 tokens and 1 open links. 2 browsers count as new ones. The shared token is off.\n" {
		t.Error(out.String())
	}
	lines := auditLines(t, owner)
	if got := lines[len(lines)-1]; got != `-|server|server|session.end|everybody|{"link": 1, "token": 1, "session": 2, "shared_token": true, "known_browser": 2}` {
		t.Errorf("log: %s", got)
	}
}

// A thief who asks for tokens while --signout runs is left with none, whichever of the two gets to the accounts first.
func TestSignOutLeavesNoToken(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	addPerson(t, owner, "efe", false, "member", 1)
	for first, stop := range map[string]string{
		"token":   `SELECT 1 FROM account FOR UPDATE`,                          // holds the new token between its insert and its commit
		"signout": fmt.Sprintf(`SELECT pg_advisory_xact_lock(%d)`, 0x5742414f), // lockAccounts'
	} {
		thief := newBrowser(t, base).signIn("efe")
		hold, err := owner.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hold.Exec(t.Context(), stop); err != nil {
			t.Fatal(err)
		}
		waiting := func(n int) { // or 2 s: a --signout that doesn't wait is what this test is about
			for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				if got, _ := strconv.Atoi(column(t, owner, `SELECT count(*)::text FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()`)[0]); got >= n {
					return
				}
			}
		}
		steps := map[string]func(){
			"token": func() { thief.ask("POST", "/v1/tokens", `{"name":"thief","confirm":"`+goodPassword+`"}`) },
			"signout": func() {
				if err := auth.New(api, auth.DefaultAddress).Command(context.Background(), []string{"--signout"}, io.Discard); err != nil {
					t.Error(err)
				}
			},
		}
		var wg sync.WaitGroup
		wg.Go(steps[first])
		waiting(1)
		delete(steps, first)
		for _, second := range steps {
			wg.Go(second)
		}
		waiting(2)
		if err := hold.Rollback(t.Context()); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		if n := column(t, owner, `SELECT count(*)::text FROM token`)[0]; n != "0" {
			t.Errorf("the %s first: %s tokens left", first, n)
		}
	}
}

// Whether a name has an account shows neither in the answer nor in the time it takes.
func TestUnknownNameTakesAsLong(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	n := 50
	kinds := []string{"known", "no password", "switched off", "unknown"}
	for i := range n {
		for _, k := range kinds[:3] {
			addPerson(t, owner, fmt.Sprint(k, i), false, "viewer", 1)
		}
	}
	// the same hash for all: making 150 takes longer than the test
	addPerson(t, owner, "slow", false, "viewer", 600_000)
	exec(t, owner, `UPDATE account SET password = CASE WHEN name NOT LIKE 'no password%' THEN (SELECT password FROM account WHERE name = 'slow') END, active = name NOT LIKE 'switched off%'`)
	times, b := map[string][]time.Duration{}, newBrowser(t, base)
	for i := 0; i < n; i++ {
		if i == 5 && times["known"][0] > 500*time.Millisecond {
			n = i // the race detector makes a check ten times slower: 50 would take minutes
			break
		}
		for _, k := range kinds {
			start := time.Now()
			code, out := b.ask("POST", "/v1/session", credentials(fmt.Sprint(k, i), "wrong"))
			times[k] = append(times[k], time.Since(start))
			if code != 401 || out != `{"error":"name or password is wrong"}` || len(b.header["Set-Cookie"]) > 0 {
				t.Fatalf("%s: %d %s", k, code, out)
			}
		}
	}
	median := func(k string) time.Duration { slices.Sort(times[k]); return times[k][n/2] }
	known := median("known")
	for _, k := range kinds {
		t.Logf("%s: median %s, fastest %s, slowest %s", k, median(k), times[k][0], times[k][n-1])
		if d := median(k); d < known*8/10 || d > known*12/10 {
			t.Errorf("%s takes %s, a known name %s", k, d, known)
		}
	}
}

// Every host the api answers to: BERITE_ALLOWED_HOSTS and always its own address, on /v1, /mcp and the webhooks.
func TestOwnHost(t *testing.T) {
	_, api := accountsDB(t)
	for _, c := range []struct {
		hosts, public string
		ok, refused   []string
	}{
		{"", "", []string{"localhost", "127.0.0.1:8080", "[::1]:8080", "berite.localhost:8080"}, []string{"berite.example.org", "other.localhost"}},
		{"other.example.org", "", []string{"other.example.org", "berite.localhost:8080"}, []string{"127.0.0.1:8080", "berite.example.org"}},
		{"", "https://berite.example.org", []string{"berite.example.org", "berite.localhost:8080", "127.0.0.1:8080"}, []string{"example.org"}},
		{"other.example.org", "https://Berite.example.org:8443/x", []string{"other.example.org", "berite.example.org"}, []string{"berite.localhost", "example.org"}},
	} {
		base, stop := startAPI(t, api, map[string]string{"BERITE_ALLOWED_HOSTS": c.hosts, "BERITE_PUBLIC_URL": c.public})
		for _, host := range slices.Concat(c.ok, c.refused) {
			b := newBrowser(t, base)
			b.host, b.origin = host, "http://"+host
			for _, r := range [][2]string{{"GET", "/v1/me"}, {"GET", "/v1/scans"}, {"POST", "/v1/session"}, {"POST", "/v1/link"}, {"POST", "/mcp"}, {"POST", "/v1/hooks/github"}} {
				code, out := b.ask(r[0], r[1], "{}")
				if refused := slices.Contains(c.refused, host); refused != (code == 421) || code == 403 {
					t.Errorf("%+v: %s %s on %s: %d %s", c, r[0], r[1], host, code, out)
				}
			}
		}
		stop()
	}
}

// Another app on this computer, or on a sister name, can't change anything through somebody's browser, on no route.
func TestCrossOrigin(t *testing.T) {
	owner, api := accountsDB(t)
	addPerson(t, owner, "efe", true, "viewer", 1)
	base, _ := startAPI(t, api, nil)
	b := newBrowser(t, base).signIn("efe")
	ask := func(method, path string, header map[string]string) (int, string, string) {
		t.Helper()
		r, _ := http.NewRequest(method, base+path, strings.NewReader("{}"))
		r.Host = "127.0.0.1:8080"
		r.Header.Set("Cookie", "berite_session="+b.jar["berite_session"])
		for k, v := range header {
			r.Header.Set(k, v)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		return res.StatusCode, strings.TrimSpace(string(out)), res.Header.Get("Content-Type")
	}
	js := map[string]string{"Content-Type": "application/json"}
	for _, r := range []struct {
		method, path string
		header       map[string]string
		code         int // without a browser's headers
	}{
		{"POST", "/v1/session", js, 401}, {"POST", "/v1/link", js, 400}, {"DELETE", "/v1/session", nil, 204}, {"POST", "/v1/scans", nil, 401},
		{"POST", "/v1/hooks/github", nil, 401}, {"POST", "/v1/hooks/zulip", nil, 404}, {"POST", "/mcp", js, 401}, {"POST", "/v1/none", nil, 404},
	} {
		for _, from := range []map[string]string{{"Origin": "http://127.0.0.1:9999"}, {"Origin": "http://127.0.0.1:9999", "Sec-Fetch-Site": "same-site"},
			{"Sec-Fetch-Site": "same-site"}, {"Sec-Fetch-Site": "cross-site"}, {"Origin": "null"}} {
			h := maps.Clone(from)
			maps.Copy(h, r.header)
			if code, out, ctype := ask(r.method, r.path, h); code != 403 || out != `{"error":"this request came from another address"}` || ctype != "application/json" {
				t.Errorf("%s %s from %v: %d %s %s", r.method, r.path, from, code, ctype, out)
			}
		}
		if r.method != "DELETE" { // still signed in then
			b.want(200, "efe", "GET", "/v1/me", "")
		}
	}
	for _, r := range []struct {
		method, path string
		header       map[string]string
		code         int
	}{{"POST", "/v1/hooks/github", nil, 401}, {"POST", "/mcp", js, 401}, {"POST", "/v1/scans", nil, 415}, {"POST", "/v1/session", nil, 415}, {"POST", "/v1/link", nil, 415}, {"DELETE", "/v1/session", nil, 204}} {
		if code, out, _ := ask(r.method, r.path, r.header); code != r.code || strings.Contains(out, "another address") {
			t.Errorf("a script's %s %s: %d %s, want %d", r.method, r.path, code, out, r.code)
		}
	}
}

// Behind an HTTPS proxy the cookie is a __Host- one, also if the proxy doesn't pass Host on. Next to it, a planted plain
// one never counts, and it never counts on a change.
func TestCookieBehindProxy(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, map[string]string{"BERITE_PUBLIC_URL": "https://berite.example.org", "BERITE_ALLOWED_HOSTS": "127.0.0.1"})
	addPerson(t, owner, "efe", true, "viewer", 1)
	addPerson(t, owner, "eve", false, "viewer", 1)
	local := newBrowser(t, base)
	local.host, local.origin = "127.0.0.1:8080", "http://127.0.0.1:8080"
	planted := local.signIn("eve").jar["berite_session"]
	for _, host := range []string{"berite.example.org", "127.0.0.1:8080"} {
		b := newBrowser(t, base)
		b.host, b.origin = host, "https://berite.example.org"
		b.jar["berite_session"], b.jar["berite_known"] = planted, local.jar["berite_known"]
		if host == "berite.example.org" {
			b.want(401, "not signed in", "GET", "/v1/me", "")
		} else {
			b.want(200, "eve", "GET", "/v1/me", "") // the known gap: looking only
		}
		b.want(401, "not signed in", "DELETE", "/v1/sessions", "")
		b.want(401, "not signed in", "PUT", "/v1/me/password", `{"old":"`+goodPassword+`","password":"another good password"}`)
		b.signIn("efe")
		if len(b.jar) != 2 || b.jar["__Host-berite_session"] == "" || b.jar["__Host-berite_known"] == "" {
			t.Fatalf("%s: %v", host, slices.Collect(maps.Keys(b.jar)))
		}
		b.jar["berite_session"] = planted
		b.want(200, "efe", "GET", "/v1/me", "")
		dead := b.jar["__Host-berite_session"]
		b.want(204, "", "DELETE", "/v1/sessions", "")
		b.jar["__Host-berite_session"], b.jar["berite_session"] = dead, planted
		b.want(401, "not signed in", "GET", "/v1/me", "") // the dead one wins over the good plain one
	}
	local.want(200, "eve", "GET", "/v1/me", "") // nobody could sign her out
	// twice on a local address: 401 with its own text, and signing in still works
	r, _ := http.NewRequest("GET", base+"/v1/me", nil)
	r.Host = "127.0.0.1:8080"
	r.Header.Set("Cookie", "berite_session="+planted+"; berite_session=x")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if out, _ := io.ReadAll(res.Body); res.StatusCode != 401 || strings.TrimSpace(string(out)) != `{"error":"another app on this address uses the same cookie"}` {
		t.Errorf("the plain cookie twice: %d %s", res.StatusCode, out)
	}
	r, _ = http.NewRequest("POST", base+"/v1/session", strings.NewReader(credentials("eve", goodPassword)))
	r.Host = "127.0.0.1:8080"
	r.Header = http.Header{"Cookie": {"berite_session=" + planted + "; berite_session=x; berite_known=x; berite_known=y"}, "Origin": {"http://127.0.0.1:8080"}, "Content-Type": {"application/json"}}
	if res, err = http.DefaultClient.Do(r); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Errorf("signing in with cookies that came twice: %d", res.StatusCode)
	}
}
