package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/connect"
	"github.com/berite-dev/berite/internal/scan"
)

// connectionKey is a worker's key. The real one is BERITE_CONNECTION_KEY.
func connectionKey(t *testing.T) connect.Key {
	t.Helper()
	k, err := connect.NewKey(strings.Repeat("07", 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// addKey does what the worker does at its start. nil: it has no key.
func addKey(t *testing.T, owner *pgxpool.Pool, name string, public []byte) {
	t.Helper()
	exec(t, owner, `INSERT INTO connection_key (name, public) VALUES ($1, $2)`, name, public)
}

// unlocked is the connection as the worker reads it, with the name of the key.
func unlocked(t *testing.T, owner *pgxpool.Pool, k connect.Key, id int64) (connect.Content, string) {
	t.Helper()
	var kind, key string
	var settings, sealed []byte
	if err := owner.QueryRow(context.Background(), `SELECT kind, settings, sealed, key_name FROM connection JOIN connection_login ON connection_id = id WHERE id = $1`, id).Scan(&kind, &settings, &sealed, &key); err != nil {
		t.Fatal(err)
	}
	c, err := k.Open(sealed, id, kind, settings)
	if err != nil {
		t.Errorf("connection %d: %v", id, err)
	}
	return c, key
}

type shown struct {
	ID        int64
	Name      string
	LoginSet  bool `json:"login_set"`
	State     *string
	CheckedAt *time.Time `json:"checked_at"`
	Testing   bool
}

func (b *browser) connection(id int64) (c shown) {
	b.t.Helper()
	var out struct{ Connections []shown }
	if err := json.Unmarshal([]byte(b.want(200, "", "GET", "/v1/connections", "")), &out); err != nil {
		b.t.Fatal(err)
	}
	for _, c := range out.Connections {
		if c.ID == id {
			return c
		}
	}
	b.t.Fatalf("no connection %d", id)
	return c
}

// The whole life of a connection. Nothing the api says, logs or stores in clear text holds a login.
func TestConnections(t *testing.T) {
	owner, api := accountsDB(t)
	log := captureLog(t)
	base, stop := startAPI(t, api, nil)
	addPerson(t, owner, "root", true, "viewer", 1)
	admin := newBrowser(t, base).signIn("root")
	const first, second = "made-up-first-login", "made-up-second-login"
	var said strings.Builder // every answer
	want := func(code int, text, method, path, body string) string {
		t.Helper()
		out := admin.want(code, text, method, "/v1/connections"+path, body)
		said.WriteString(out + "\n")
		return out
	}
	body := func(head, address, token string) string {
		return `{` + head + `"settings":{"address":"` + address + `","ca":""},"login":{"token":"` + token + `"},"confirm":"` + goodPassword + `"}`
	}
	ours := body(`"kind":"gitlab","name":" our GitLab ",`, "https://GitLab.example.org:443/", first)
	hub := `{"settings":{"address":"https://github.com"},"login":{"token":"` + first + `"},"confirm":"` + goodPassword + `"}`

	// from the start: two public servers, no login. Without a key none can be saved, and the api says what is missing
	out := want(200, `"key_set":false`, "GET", "", "")
	for _, c := range []string{`{"id":1,"kind":"github","name":"github.com","settings":{"address":"https://github.com"},"login_set":false,"saved_at":null,"state":null,"checked_at":null,"testing":false,"created_at":"`,
		`{"id":2,"kind":"gitlab","name":"gitlab.com","settings":{"ca":"","address":"https://gitlab.com"},"login_set":false,`} {
		if !strings.Contains(out, c) {
			t.Errorf("the list has no %s:\n%s", c, out)
		}
	}
	for _, key := range []bool{false, true} { // the second time: the worker had one and lost it
		if key {
			addKey(t, owner, "old", connectionKey(t).Public())
			want(200, `"key_set":true`, "GET", "", "")
			addKey(t, owner, "", nil)
			want(200, `"key_set":false`, "GET", "", "")
		}
		want(409, "set BERITE_CONNECTION_KEY", "POST", "", ours)
		want(409, "set BERITE_CONNECTION_KEY", "PUT", "/1", hub)
	}
	if n := column(t, owner, `SELECT count(*)::text || ' ' || (SELECT count(*) FROM connection_login) FROM connection`)[0]; n != "2 0" {
		t.Errorf("connections and logins without a key: %s", n)
	}
	want(200, `"name":"GitHub"`, "PATCH", "/1", `{"name":"GitHub"}`) // needs neither key nor password

	// saved, for the worker only
	key := connectionKey(t)
	addKey(t, owner, key.Name(), key.Public())
	out = want(201, `"kind":"gitlab","name":"our GitLab","settings":{"ca":"","address":"https://gitlab.example.org"},"login_set":true,"saved_at":"2`, "POST", "", ours)
	var made struct{ ID int64 }
	json.Unmarshal([]byte(out), &made)
	id, path := made.ID, "/"+strconv.FormatInt(made.ID, 10)
	if c, name := unlocked(t, owner, key, id); c.ID != id || c.Kind != "gitlab" || c.Settings["address"] != "https://gitlab.example.org" || c.Settings["ca"] != "" || c.Login["token"] != first || name != key.Name() {
		t.Errorf("the worker reads connection %d of %s with the key %s", c.ID, c.Settings["address"], name) // not c: it holds the login
	}
	want(200, `"login_set":true`, "PUT", "/1", hub) // the first login of a connection that had none
	if c, _ := unlocked(t, owner, key, 1); c.Login["token"] != first {
		t.Error("github.com has another login")
	}

	// a test: a job for the worker, one at a time, and its answer counts for this login only
	jobs := func() string {
		return strings.Join(column(t, owner, `SELECT kind || ' ' || payload::text || ' ' || max_attempts FROM job ORDER BY id`), ",")
	}
	job := fmt.Sprintf(`connection.test {"connection": %d} 1`, id)
	want(202, `"testing":true`, "POST", path+"/test", "")
	want(202, `"testing":true`, "POST", path+"/test", "")
	if got := jobs(); got != job {
		t.Errorf("jobs: %s, want %s", got, job)
	}
	exec(t, owner, `UPDATE connection SET test_asked_at = now() - interval '61 seconds'`)
	if admin.connection(id).Testing {
		t.Error("still testing after a minute without an answer")
	}
	want(202, `"testing":true`, "POST", path+"/test", "")
	if got := jobs(); got != job+","+job {
		t.Errorf("jobs after a minute: %s", got)
	}
	exec(t, owner, `INSERT INTO connection_state (connection_id, saved_at, answer) SELECT connection_id, saved_at, 'refused' FROM connection_login WHERE connection_id = $1`, id)
	if c := admin.connection(id); c.Testing || c.State == nil || *c.State != "refused" || c.CheckedAt == nil {
		t.Errorf("after the worker's answer: %+v", c)
	}
	want(202, `"testing":true`, "POST", path+"/test", "") // the last answer is old now

	// changed: a new lock with the newest key, and the old answer says nothing about it
	next, err := connect.NewKey(strings.Repeat("08", 32))
	if err != nil {
		t.Fatal(err)
	}
	addKey(t, owner, next.Name(), next.Public())
	want(200, `"settings":{"ca":"","address":"https://10.0.0.5:8443"},"login_set":true`, "PUT", path, body("", "https://10.0.0.5:8443", second))
	if c, name := unlocked(t, owner, next, id); c.Settings["address"] != "https://10.0.0.5:8443" || c.Login["token"] != second || name != next.Name() {
		t.Errorf("after the change, the worker reads %s with the key %s", c.Settings["address"], name)
	}
	if c := admin.connection(id); c.State != nil || c.CheckedAt != nil || c.Testing {
		t.Errorf("the old login's answer or test is shown for the new one: %+v", c)
	}
	before := len(strings.Split(jobs(), ","))
	want(202, `"testing":true`, "POST", path+"/test", "")
	if got := len(strings.Split(jobs(), ",")); got != before+1 {
		t.Errorf("a test right after the change: %d jobs, and %d before", got, before)
	}
	want(200, `"login_set":false`, "PUT", path, body("", "https://10.0.0.5:8443", ""))
	if c, _ := unlocked(t, owner, next, id); c.Settings["address"] != "https://10.0.0.5:8443" || c.HasLogin() {
		t.Error("without a login, the address must be locked all the same")
	}
	want(409, "no login to test", "POST", path+"/test", "")
	want(409, "no login to test", "POST", "/2/test", "")

	// names
	want(409, "this name is taken", "POST", "", body(`"kind":"gitea","name":"OUR GitLab",`, "https://gitea.example.org", ""))
	want(409, "this name is taken", "PATCH", path, `{"name":"GITLAB.com"}`)
	want(200, `"name":"Our GitLab"`, "PATCH", path, `{"name":" Our GitLab "}`)
	for _, name := range []string{"", " ", "-x", `a\nb`, strings.Repeat("a", 65)} {
		want(400, "name must be", "PATCH", path, `{"name":"`+name+`"}`)
		want(400, "name must be", "POST", "", body(`"kind":"gitea","name":"`+name+`",`, "https://gitea.example.org", ""))
	}

	// refused before anything is stored, and no text repeats what was typed
	rows := contents(t, owner)
	for head, c := range map[string][2]string{`"kind":"aws","name":"x",`: {"https://a.example.org", "kind must be one of"}, `"name":"x",`: {"https://a.example.org", "kind must be one of"}, `"kind":"gitea","name":"x",`: {"https://127.1", "four plain numbers"},
		`"kind":"gitlab","name":"x",`: {"https://" + first + "@a.example.org", "address must be https://"}, `"kind":"gitea","name":"y",`: {"https://a.example.org:10250", "port 80, 3128 or 10250"}} {
		want(400, c[1], "POST", "", body(head, c[0], first))
	}
	want(400, "address must be https://github.com", "PUT", "/1", strings.Replace(hub, "github.com", "gitlab.com", 1))
	want(400, "settings must have these fields and no other", "PUT", path, hub) // no ca
	want(400, "login must have these fields and no other", "PUT", "/1", `{"settings":{"address":"https://github.com"},"confirm":"`+goodPassword+`"}`)
	want(400, "invalid JSON body", "PUT", "/1", strings.Replace(hub, `{"token":"`+first+`"}`, `"`+first+`"`, 1))
	want(400, `unknown field \"kind\"`, "PUT", "/1", `{"kind":"gitea",`+hub[1:])
	if tables := changed(rows, contents(t, owner)); tables != nil {
		t.Errorf("refused requests changed %q", tables)
	}

	// deleted: the login is gone, the row stays, the name is free again
	exec(t, owner, `INSERT INTO connection_hook (connection_id, secret) VALUES (1, 'made-up')`)
	want(204, "", "DELETE", path, "")
	want(204, "", "DELETE", "/1", "")
	if left := column(t, owner, `SELECT concat_ws(' ', (SELECT count(*) FROM connection_login), (SELECT count(*) FROM connection_hook), count(*)) FROM connection WHERE deleted_at IS NOT NULL`)[0]; left != "0 0 2" {
		t.Errorf("logins, webhook secrets and deleted rows: %s", left)
	}
	if out := want(200, "", "GET", "", ""); strings.Contains(out, `"id":1,`) || !strings.Contains(out, `"id":2,`) {
		t.Errorf("the list after the deletion: %s", out)
	}
	for _, gone := range []string{path, "/1", "/999", "/x", "/99999999999999999999"} {
		want(404, "connection not found", "DELETE", gone, "")
		want(404, "connection not found", "PATCH", gone, `{"name":"x"}`)
		want(404, "connection not found", "PUT", gone, hub)
		want(404, "connection not found", "POST", gone+"/test", "")
	}
	want(201, `"name":"our GitLab"`, "POST", "", ours)

	stop()
	stored := strings.Join(slices.Collect(maps.Values(contents(t, owner))), "\n") + log.String() + said.String()
	for what, login := range map[string]string{"first": first, "second": second} {
		for how, v := range map[string]string{"clear text": login, "hex": hex.EncodeToString([]byte(login)), "base64": base64.RawStdEncoding.EncodeToString([]byte(login))[:20]} {
			if strings.Contains(stored, v) {
				t.Errorf("the %s login stands in the database, the output or an answer as %s", what, how)
			}
		}
	}
	// nor the lock, outside of its table
	for _, sealed := range column(t, owner, `SELECT encode(sealed, 'hex') FROM connection_login`) {
		if b, _ := hex.DecodeString(sealed); strings.Contains(log.String()+said.String(), sealed[:32]) || bytes.Contains([]byte(said.String()), []byte(base64.StdEncoding.EncodeToString(b)[:32])) {
			t.Error("a lock is in the output or an answer")
		}
	}
}

// A new address or login needs the Admin's own password in the same request, and he must be an Admin still when it is
// saved. TestWhoMayDoWhat has everybody else: tokens, Team leads, Members and Viewers.
func TestConnectionNeedsPassword(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	root := addPerson(t, owner, "root", true, "viewer", 1)
	addPerson(t, owner, "other", true, "viewer", 1)
	admin := newBrowser(t, base).signIn("root")
	addKey(t, owner, "k", connectionKey(t).Public())
	const body = `"settings":{"address":"https://gitlab.example.org","ca":""},"login":{"token":"made-up"}`
	requests := map[string]string{"POST /v1/connections": `{"kind":"gitlab","name":"x",` + body + `,`, "PUT /v1/connections/2": `{` + body + `,`, "POST /v1/connections/2/hook": `{`}
	before := contents(t, owner)
	for request, body := range requests {
		method, path, _ := strings.Cut(request, " ")
		admin.want(403, "this needs your own password again", method, path, strings.TrimSuffix(body, ",")+`}`)
		admin.want(403, "this needs your own password again", method, path, body+`"confirm":""}`)
		admin.want(403, "your password is wrong", method, path, body+`"confirm":"another good password"}`)
	}
	if tables := changed(before, contents(t, owner)); tables != nil {
		t.Errorf("without the password: %q changed", tables)
	}

	// he has typed it right, and loses his rights before the change gets its turn
	for request := range requests {
		requests[request] += `"confirm":"` + goodPassword + `"}`
	}
	maps.Copy(requests, map[string]string{"PATCH /v1/connections/2": `{"name":"y"}`, "DELETE /v1/connections/2": ``, "POST /v1/connections/2/test": ``})
	for request, body := range requests {
		err := pgx.BeginFunc(t.Context(), owner, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `SELECT pg_advisory_xact_lock($1)`, 0x5742414f); err != nil { // lockAccounts'
				return err
			}
			method, path, _ := strings.Cut(request, " ")
			got := make(chan string, 1)
			go func() {
				code, out := admin.ask(method, path, body)
				got <- fmt.Sprint(code, " ", out)
			}()
			for end := time.Now().Add(5 * time.Second); column(t, owner, `SELECT count(*)::text FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()`)[0] == "0"; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(end) {
					t.Errorf("%s doesn't wait for its turn", request)
					break
				}
			}
			if _, err := tx.Exec(t.Context(), `UPDATE account SET admin = false WHERE id = $1`, root); err != nil {
				return err
			}
			if err := tx.Commit(t.Context()); err != nil {
				return err
			}
			if a := <-got; a != `403 {"error":"your role can't do this"}` {
				t.Errorf("%s of somebody who is no Admin any more: %s", request, a)
			}
			return nil
		})
		if err != nil && err != pgx.ErrTxClosed {
			t.Fatal(err)
		}
		exec(t, owner, `UPDATE account SET admin = true`)
	}
	if tables := changed(before, contents(t, owner)); tables != nil {
		t.Errorf("somebody who is no Admin any more changed %q", tables)
	}
}

// A connection's webhook secret is shown once. A new one ends the old one at once, and so does deleting the connection.
func TestConnectionHookSecret(t *testing.T) {
	owner, api := accountsDB(t)
	log := captureLog(t)
	base, stop := startService(t, &scan.Service{Pool: api, GitLabSecret: "made-up-old-secret", ChatRoles: chatRoles}, nil)
	addPerson(t, owner, "root", true, "viewer", 1)
	admin := newBrowser(t, base).signIn("root")
	exec(t, owner, `INSERT INTO connection (kind, name, settings) VALUES ('gitea', 'ours', '{"address": "https://gitea.example.org", "ca": ""}');
		INSERT INTO env_takeover (name, connection_id, address, lines, key_name) VALUES ('env:gitlab', 2, 'https://gitlab.com', '{}', 'k'), ('env:gitea', 3, 'https://gitea.example.org', '{}', 'k');
		INSERT INTO repo (provider, url, connection_id) VALUES ('gitlab', 'https://gitlab.com/g/p', 2), ('gitlab', 'https://gitlab.com/g/q', 2), ('gitea', 'https://gitea.example.org/o/r', 3)`)
	type shown struct {
		ID      int64
		Webhook bool
		OldHook bool `json:"old_hook"`
		Repos   int
	}
	list := func() string {
		t.Helper()
		var out struct{ Connections []shown }
		if err := json.Unmarshal([]byte(admin.want(200, "", "GET", "/v1/connections", "")), &out); err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(out.Connections, func(a, b shown) int { return int(a.ID - b.ID) })
		return fmt.Sprint(out.Connections)
	}
	// the old address needs its secret in .env, which only GitLab has here
	if got := list(); got != "[{1 false false 0} {2 false true 2} {3 false false 1}]" {
		t.Errorf("at first: %s", got)
	}
	event := func(id int, secret string) int {
		t.Helper()
		body := `{"ref":"refs/heads/other","repository":{"default_branch":"main"},"project":{"default_branch":"main"}}` // starts nothing
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte(body))
		sum := hex.EncodeToString(m.Sum(nil))
		code, _ := send(t, base, "POST", fmt.Sprint("/v1/hooks/c/", id), body, "X-Gitlab-Token", secret, "X-Gitlab-Event", "Push Hook", "X-Gitea-Signature", sum, "X-Gitea-Event", "push", "X-Hub-Signature-256", "sha256="+sum, "X-GitHub-Event", "push")
		return code
	}
	var secrets []string
	for id, kind := range map[int]string{1: "github", 2: "gitlab", 3: "gitea"} {
		if code := event(id, ""); code != 404 {
			t.Errorf("%s without a secret: %d", kind, code)
		}
		var last string
		for range 2 {
			var out struct {
				Secret     string
				Connection struct {
					ID      int
					Webhook bool
				}
			}
			code, b := admin.ask("POST", fmt.Sprintf("/v1/connections/%d/hook", id), `{"confirm":"`+goodPassword+`"}`)
			if json.Unmarshal([]byte(b), &out); code != 201 || !hookSecretRe.MatchString(b) || out.Secret == last || out.Connection.ID != id || !out.Connection.Webhook {
				t.Fatalf("%s: %d", kind, code)
			}
			if last != "" && event(id, last) != 401 {
				t.Errorf("%s: the old secret still works", kind)
			}
			if code := event(id, out.Secret); code != 204 {
				t.Errorf("%s: %d with its secret", kind, code)
			}
			last = out.Secret
			secrets = append(secrets, last)
		}
		for other := range 4 {
			if code := event(other, last); other != id && code == 204 {
				t.Errorf("%s's secret works for connection %d", kind, other)
			}
		}
		sum := sha256.Sum256([]byte(last))
		if got := column(t, owner, `SELECT coalesce(secret, encode(hash, 'hex')) FROM connection_hook WHERE connection_id = $1`, id)[0]; got != map[bool]string{true: hex.EncodeToString(sum[:]), false: last}[kind == "gitlab"] {
			t.Errorf("%s: not stored as it should be", kind) // not got: it may be the secret
		}
	}
	if got := list(); got != "[{1 true false 0} {2 true true 2} {3 true false 1}]" {
		t.Errorf("with secrets: %s", got)
	}
	// another login or CA is the same server, another address isn't: the one before still knows the secret
	addKey(t, owner, "k", connectionKey(t).Public())
	change := func(address, token string) {
		t.Helper()
		admin.want(200, "", "PUT", "/v1/connections/2", `{"settings":{"address":"`+address+`","ca":""},"login":{"token":"`+token+`"},"confirm":"`+goodPassword+`"}`)
	}
	change("https://gitlab.com", "made-up")
	if got := list(); got != "[{1 true false 0} {2 true true 2} {3 true false 1}]" {
		t.Errorf("after another login: %s", got)
	}
	change("https://gitlab.example.org", "made-up")
	if got := list(); got != "[{1 true false 0} {2 false false 2} {3 true false 1}]" {
		t.Errorf("after another address: %s", got)
	}
	for _, secret := range secrets {
		if code := event(2, secret); code != 404 {
			t.Errorf("a secret from before the other address: %d", code)
		}
	}
	change("https://gitlab.com", "made-up") // the secret in .env is still that server's
	if got := list(); got != "[{1 true false 0} {2 false true 2} {3 true false 1}]" {
		t.Errorf("back at the first address: %s", got)
	}
	admin.want(404, "connection not found", "POST", "/v1/connections/9/hook", `{"confirm":"`+goodPassword+`"}`)
	admin.want(204, "", "DELETE", "/v1/connections/3", "")
	admin.want(404, "connection not found", "POST", "/v1/connections/3/hook", `{"confirm":"`+goodPassword+`"}`)
	if code := event(3, secrets[len(secrets)-1]); code != 404 {
		t.Errorf("a deleted connection's webhook: %d", code)
	}
	said := admin.want(200, "", "GET", "/v1/connections", "") + admin.want(200, "", "GET", "/v1/repos", "") + admin.want(200, "connection.hook", "GET", "/v1/audit", "")
	stop()
	for _, secret := range secrets {
		if strings.Contains(said+log.String(), secret) {
			t.Error("a secret is in an answer, the log or the output")
		}
	}
}

// Whoever has the api's own secrets, as everybody who used Berite before accounts has BERITE_API_TOKEN, must not have the key.
func TestConnectionKeyIsNoOtherSecret(t *testing.T) {
	owner, api := accountsDB(t)
	same := strings.Repeat("07", 32) // connectionKey's
	base, _ := startAPI(t, api, map[string]string{"BERITE_API_TOKEN": same})
	addPerson(t, owner, "root", true, "viewer", 1)
	admin := newBrowser(t, base).signIn("root")
	addKey(t, owner, "k", connectionKey(t).Public())
	body := `"settings":{"address":"https://gitlab.example.org","ca":""},"login":{"token":"made-up"},"confirm":"` + goodPassword + `"}`
	before := contents(t, owner)
	admin.want(409, "BERITE_CONNECTION_KEY must not be BERITE_API_TOKEN", "POST", "/v1/connections", `{"kind":"gitlab","name":"x",`+body)
	admin.want(409, "BERITE_CONNECTION_KEY must not be BERITE_API_TOKEN", "PUT", "/v1/connections/2", `{`+body)
	if tables := changed(before, contents(t, owner)); tables != nil {
		t.Errorf("refused, but %q changed", tables)
	}
}

// What becomes of the repositories when connections come, change and go: none is lost, and each keeps its own as long as
// that one is on its server.
func TestRepositoriesFollowConnections(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	addPerson(t, owner, "root", true, "viewer", 1)
	admin := newBrowser(t, base).signIn("root")
	addKey(t, owner, "k", connectionKey(t).Public())
	exec(t, owner, `INSERT INTO env_state (kind, used, settings) VALUES ('github', false, '{}'), ('gitlab', false, '{}'), ('gitea', false, '{}')`)
	const web, other = "https://gitea.example.org", "https://gitea.example.org:3000"
	body := func(head, address string) string {
		return `{` + head + `"settings":{"address":"` + address + `","ca":""},"login":{"token":"made-up"},"confirm":"` + goodPassword + `"}`
	}
	add := func(kind, name, address string, repos int) (path string) {
		t.Helper()
		var out struct{ ID int64 }
		json.Unmarshal([]byte(admin.want(201, fmt.Sprintf(`"repos":%d}`, repos), "POST", "/v1/connections", body(`"kind":"`+kind+`","name":"`+name+`",`, address))), &out)
		return fmt.Sprint("/v1/connections/", out.ID)
	}
	state := func(when, want string) {
		t.Helper()
		if got := strings.Join(column(t, owner, `SELECT coalesce(c.name, '-') FROM repo r LEFT JOIN connection c ON c.id = r.connection_id ORDER BY r.id`), " "); got != want {
			t.Errorf("%s: %s, want %s", when, got, want)
		}
	}
	// from .env's time, before the worker knew its server
	exec(t, owner, `INSERT INTO repo (provider, url) VALUES ('gitea', 'https://gitea.example.org:443/o/old'), ('gitea', 'https://gitea.example.org.evil.example/o/old'), ('gitlab', 'https://gitea.example.org/o/lab')`)
	a := add("gitea", "a", web, 1)
	state("the first connection", "a - -")
	admin.want(201, `"connection":3`, "POST", "/v1/repos", `{"url":"`+web+`/o/one"}`)
	b := add("gitea", "b", web, 0)
	admin.want(201, `"connection":4`, "POST", "/v1/repos", `{"url":"`+web+`/o/two","connection":4}`)
	state("a second login", "a - - a b")
	before := column(t, owner, `SELECT (to_jsonb(r) - 'connection_id')::text FROM repo r ORDER BY id`)

	admin.want(204, "", "DELETE", a, "")
	state("deleted", "a - - a b")
	admin.want(200, `"repos":1}`, "PUT", b, body("", other))
	state("another address", "a - - a b")
	c := add("gitea", "c", web, 3) // those of a, and b's, which is somewhere else now
	state("saved anew", "c - - c c")
	admin.want(200, `"repos":0}`, "PUT", b, body("", web))
	state("the address of b is right again, and c has them", "c - - c c")
	admin.want(204, "", "DELETE", c, "")
	admin.want(200, `"repos":3}`, "PUT", b, body("", web))
	state("b saved again", "b - - b b")
	if after := column(t, owner, `SELECT (to_jsonb(r) - 'connection_id')::text FROM repo r ORDER BY id`); !slices.Equal(before, after) {
		t.Errorf("a repository changed:\n%s\nwas\n%s", after, before)
	}
}
