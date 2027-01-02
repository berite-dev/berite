package connect

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/db"
)

// workerDB is a new database, as its owner and as the worker.
func workerDB(t *testing.T) (owner, worker *pgxpool.Pool) {
	t.Helper()
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, schema := context.Background(), "connect_"+strings.ToLower(rand.Text()[:8])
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
	run(t, owner, "CREATE SCHEMA "+schema+"; GRANT USAGE ON SCHEMA "+schema+" TO berite_worker")
	t.Cleanup(func() { owner.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE") })
	if err := db.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	return owner, open("berite_worker")
}

func run(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// ask returns the one text that sql gives, with a line for each row.
func ask(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) string {
	t.Helper()
	rows, _ := pool.Query(context.Background(), sql, args...)
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return strings.Join(out, "\n")
}

const (
	logSQL = `SELECT who || ' ' || action || ' ' || thing FROM audit ORDER BY id`
	envSQL = `SELECT kind || ' ' || used || ' ' || coalesce(state, '-') || ' ' || array_to_string(settings, ',') FROM env_state ORDER BY kind`
	// what counts: an answer about another login than today's doesn't
	stateSQL = `SELECT connection_id || ' ' || answer FROM connection_state s LEFT JOIN connection_login l USING (connection_id) WHERE s.saved_at IS NOT DISTINCT FROM l.saved_at ORDER BY 1`
)

// save stores c as the api does, under a new number, and returns c with that number. lock: with this key.
func store(t *testing.T, owner *pgxpool.Pool, lock Key, name string, c Content) Content {
	t.Helper()
	if err := owner.QueryRow(context.Background(), `INSERT INTO connection (kind, name, settings) VALUES ($1, $2, $3) RETURNING id`, c.Kind, name, c.Settings).Scan(&c.ID); err != nil {
		t.Fatal(err)
	}
	sealed, err := c.Seal(lock.Public())
	if err != nil {
		t.Fatal(err)
	}
	run(t, owner, `INSERT INTO connection_login (connection_id, sealed, key_name, login_set) VALUES ($1, $2, $3, $4)`, c.ID, sealed, lock.Name(), c.HasLogin())
	return c
}

func keys(t *testing.T, setting string) Keys {
	t.Helper()
	k, err := NewKeys(setting)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var keyA, keyB, keyC = strings.Repeat("0a", 32), strings.Repeat("0b", 32), strings.Repeat("0c", 32)

func TestNewKeys(t *testing.T) {
	for setting, want := range map[string]int{"": 0, " \n": 0, keyA: 1, keyA + "\n": 1, keyA + "," + keyB: 2, keyA + ", " + keyB: 2, keyA + "," + keyA: 1} {
		if k, err := NewKeys(setting); err != nil || len(k) != want {
			t.Errorf("%d keys, want %d: %v", len(k), want, err)
		}
	}
	for _, setting := range []string{",", keyA + ",", "," + keyA, keyA + "," + keyB + "," + keyC, keyA[2:], "x" + keyA[1:]} {
		if k, err := NewKeys(setting); err == nil || k != nil || !strings.Contains(err.Error(), "BERITE_CONNECTION_KEY") || strings.Contains(err.Error(), "0a0a") {
			t.Errorf("a wrong setting: %v", err)
		}
	}
}

// loaded are the connections the worker uses, as number and login.
func loaded(t *testing.T, k Keys, worker *pgxpool.Pool) string {
	t.Helper()
	all, err := k.Load(context.Background(), worker)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range all {
		out = append(out, fmt.Sprintf("%d %s", c.ID, c.Login["token"]))
	}
	return strings.Join(out, ", ")
}

// Whoever can write the database can change a connection's row. Whatever differs from what was locked, the worker doesn't
// use the connection, says so once in the log, and uses it again once the row is put right.
func TestChangedOutsideBerite(t *testing.T) {
	owner, worker := workerDB(t)
	k := keys(t, keyA)
	if err := k.Start(context.Background(), worker); err != nil {
		t.Fatal(err)
	}
	c := store(t, owner, k[0], "ours", Content{Kind: "gitea", Settings: Values{"address": "https://gitea.example.org", "ca": testCA(t)}, Login: Values{"token": "first"}})
	other := store(t, owner, k[0], "other", Content{Kind: "gitea", Settings: c.Settings, Login: Values{"token": "second"}})
	good := "1 , 2 , 3 first, 4 second"
	if got := loaded(t, k, worker); got != good || c.ID != 3 || other.ID != 4 {
		t.Fatalf("unchanged: %s", got)
	}
	run(t, owner, `CREATE TABLE kept AS SELECT * FROM connection; CREATE TABLE kept_login AS SELECT * FROM connection_login`)
	lines := 0
	for what, sql := range map[string]string{
		"the address":                  `UPDATE connection SET settings = settings || '{"address": "https://evil.example"}' WHERE id = 3`,
		"the address in other letters": `UPDATE connection SET settings = settings || '{"address": "https://GITEA.example.org"}' WHERE id = 3`,
		"the certificate":              `UPDATE connection SET settings = settings || '{"ca": ""}' WHERE id = 3`,
		"a field more":                 `UPDATE connection SET settings = settings || '{"proxy": "x"}' WHERE id = 3`,
		"a field less":                 `UPDATE connection SET settings = settings - 'ca' WHERE id = 3`,
		"the kind":                     `UPDATE connection SET kind = 'gitlab' WHERE id = 3`,
		"another one's lock":           `UPDATE connection_login SET sealed = (SELECT sealed FROM connection_login WHERE connection_id = 4) WHERE connection_id = 3`,
		"one byte of the lock":         `UPDATE connection_login SET sealed = set_byte(sealed, 60, get_byte(sealed, 60) # 1) WHERE connection_id = 3`,
		"the key's name":               `UPDATE connection_login SET key_name = 'made-up' WHERE connection_id = 3`,
		"no lock":                      `DELETE FROM connection_login WHERE connection_id = 3`,
	} {
		run(t, owner, sql)
		for range 2 { // the second time it is known
			if got := loaded(t, k, worker); got != "1 , 2 , 4 second" {
				t.Errorf("%s changed: the worker uses %s", what, got)
			}
		}
		lines++
		if got := ask(t, owner, logSQL); got != strings.TrimSuffix(strings.Repeat("worker connection.blocked ours\n", lines), "\n") {
			t.Fatalf("%s changed: the log has %q", what, got)
		}
		if got := ask(t, owner, stateSQL); got != "3 changed" {
			t.Errorf("%s changed: states %q", what, got)
		}
		var at *time.Time // of the login that a test began with; null: its lock is gone
		if err := owner.QueryRow(context.Background(), "SELECT max(saved_at) FROM connection_login WHERE connection_id = 3").Scan(&at); err != nil {
			t.Fatal(err)
		}
		if err := SetState(context.Background(), worker, 3, at, "works"); err != nil || ask(t, owner, stateSQL) != "3 changed" {
			t.Errorf("%s changed: a test's answer replaced it: %v", what, err)
		}
		run(t, owner, `DELETE FROM connection_login; INSERT INTO connection_login SELECT * FROM kept_login;
			UPDATE connection c SET kind = k.kind, settings = k.settings FROM kept k WHERE k.id = c.id`)
		if got := loaded(t, k, worker); got != good || ask(t, owner, stateSQL) != "" {
			t.Errorf("%s put right: the worker uses %s, states %q", what, got, ask(t, owner, stateSQL))
		}
	}

	// two parts of the worker notice it at the same moment: one line
	run(t, owner, "UPDATE connection SET settings = settings || '{\"ca\": \"\"}' WHERE id = 3")
	hold, err := owner.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hold.Exec(context.Background(), "LOCK TABLE connection_state IN SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for range 2 {
		go func() { _, err := k.Load(context.Background(), worker); done <- err }()
	}
	for i := 0; ask(t, owner, "SELECT count(*)::text FROM pg_locks WHERE NOT granted AND relation = 'connection_state'::regclass") != "2"; i++ {
		if i == 500 {
			t.Fatal("they don't wait for each other")
		}
		time.Sleep(10 * time.Millisecond)
	}
	hold.Rollback(context.Background())
	if err := errors.Join(<-done, <-done); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(ask(t, owner, logSQL), "connection.blocked"); got != lines+1 {
		t.Errorf("noticed twice at once: %d lines, want %d", got, lines+1)
	}
	run(t, owner, "UPDATE connection c SET settings = k.settings FROM kept k WHERE k.id = c.id")

	// github.com and gitlab.com have no lock, so nothing of them may change either
	for _, sql := range []string{`UPDATE connection SET settings = '{"address": "https://evil.example"}' WHERE id = 1`, `UPDATE connection SET settings = '{"address": "https://gitlab.com", "ca": "x"}' WHERE id = 2`} {
		run(t, owner, sql)
	}
	if got := loaded(t, k, worker); got != "3 first, 4 second" {
		t.Errorf("a public server with another address: %s", got)
	}
	run(t, owner, `UPDATE connection SET deleted_at = now() WHERE id = 4`)
	if got := loaded(t, k, worker); got != "3 first" {
		t.Errorf("deleted, and used: %s", got)
	}
}

// Whoever took over the api can lock anything with the public key. The worker checks every field again: a line break would
// end a line of a proxy's list, of git's settings or of a request's header.
func TestWorkerRefusesLineBreaks(t *testing.T) {
	owner, worker := workerDB(t)
	k := keys(t, keyA)
	if err := k.Start(context.Background(), worker); err != nil {
		t.Fatal(err)
	}
	n := 0
	for kind, example := range examples(t) {
		for _, login := range []bool{false, true} {
			fields := example.Settings
			if login {
				fields = example.Login
			}
			for field, v := range fields {
				for _, bad := range []string{v.(string) + "\nhost evil.example:443", v.(string) + "\n", "\n" + v.(string), v.(string) + "\r"} {
					c := example
					c.Settings, c.Login = maps.Clone(c.Settings), maps.Clone(c.Login)
					if login {
						c.Login[field] = bad
					} else {
						c.Settings[field] = bad
					}
					n++
					c = store(t, owner, k[0], fmt.Sprint("n", n), c)
					if got := loaded(t, k, worker); got != "1 , 2 " {
						t.Errorf("%s with %q in %s is used", kind, strings.ReplaceAll(bad, v.(string), "…"), field)
					}
					run(t, owner, `UPDATE connection SET deleted_at = now() WHERE id = $1`, c.ID)
				}
			}
		}
	}
	if n != 4*8 { // github: 2 fields, the others 3
		t.Errorf("%d cases", n)
	}
}

// A new key in the setting, step by step. No login is lost on the way, also none that the api locks meanwhile.
func TestKeyChange(t *testing.T) {
	ctx := context.Background()
	owner, worker := workerDB(t)
	public := `SELECT name || ' ' || coalesce(encode(public, 'hex'), 'none') FROM connection_key ORDER BY id`
	none, a, ba, b := keys(t, ""), keys(t, keyA), keys(t, keyB+","+keyA), keys(t, keyB)
	nameA, nameB := a[0].Name(), b[0].Name()
	start := func(k Keys, want ...string) {
		t.Helper()
		err := k.Start(ctx, worker)
		if len(want) == 0 && err != nil || len(want) > 0 && err == nil {
			t.Fatalf("start: %v, want %q", err, want)
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("start: %v, want %q", err, w)
			}
		}
		if err != nil && (strings.Contains(err.Error(), keyA[:8]) || strings.Contains(err.Error(), keyB[:8])) {
			t.Errorf("the message has a key: %v", err)
		}
	}
	start(none)
	if got := ask(t, owner, public); got != "" {
		t.Errorf("a start without a key wrote %s", got)
	}
	start(a)
	start(a)
	rowA := fmt.Sprintf("%s %x", nameA, a[0].Public())
	if got := ask(t, owner, public); got != rowA {
		t.Errorf("the api gets %s, want %s once", got, rowA)
	}
	ours := Content{Kind: "gitlab", Settings: Values{"address": "https://gitlab.example.org", "ca": ""}, Login: Values{"token": "first"}}
	store(t, owner, a[0], "one", ours)
	saved := ask(t, owner, `SELECT saved_at::text FROM connection_login`)

	// without the old key it must not go on: it would act like a new install
	before := ask(t, owner, public)
	start(none, "BERITE_CONNECTION_KEY is missing", "1 saved connection(s)", nameA)
	start(b, "the key named "+nameB, nameA, "<new key>,<old key>", "worker --new-key "+nameB, "worker.newKey")
	if got := ask(t, owner, public); got != before {
		t.Errorf("a start that failed told the api about a key: %s", got)
	}
	run(t, owner, `INSERT INTO connection (kind, name, settings) VALUES ('gitlab', 'made up', '{}'); INSERT INTO connection_login VALUES (4, 'x', 'evil', true)`)
	start(a) // a key's name that somebody made up stops nothing
	run(t, owner, `DELETE FROM connection_login WHERE connection_id = 4`)

	start(ba)
	rowB := fmt.Sprintf("%s %x", nameB, b[0].Public())
	if got := ask(t, owner, public); got != rowA+"\n"+rowB {
		t.Errorf("the api gets %s", got)
	}
	if got := ask(t, owner, `SELECT key_name || ' ' || saved_at FROM connection_login`); got != nameB+" "+saved {
		t.Errorf("after the change: %s, want the key %s and the time of the login, %s", got, nameB, saved)
	}
	// the api had read the old public key just before, and saves only now
	ours.Login = Values{"token": "late"}
	store(t, owner, a[0], "late", ours)
	if got := loaded(t, ba, worker); got != "1 , 2 , 3 first, 5 late" {
		t.Errorf("during the change: %s", got)
	}
	start(b, nameA, "1 saved connection(s)") // too early
	if err := ba.Relock(ctx, worker); err != nil {
		t.Fatal(err)
	}
	start(b)
	if got := loaded(t, b, worker); got != "1 , 2 , 3 first, 5 late" {
		t.Errorf("after the change: %s", got)
	}

	// a lock that even the old key doesn't open stays as it is, and holds up nothing
	run(t, owner, `UPDATE connection_login SET sealed = 'x', key_name = $1 WHERE connection_id = 3`, nameA)
	start(ba)
	if got := loaded(t, ba, worker); got != "1 , 2 , 5 late" {
		t.Errorf("with a broken lock: %s", got)
	}
	run(t, owner, `DELETE FROM connection_login`)
	start(none)
	if got := ask(t, owner, public); got != rowA+"\n"+rowB+"\n none" {
		t.Errorf("the key is gone, and the api gets %s", got)
	}
}

// For a lost key: only what today's key doesn't open is deleted, only if it is the key the person means, and a name that
// stays in the chart's values deletes nothing later.
func TestNewKeyForgets(t *testing.T) {
	ctx := context.Background()
	owner, worker := workerDB(t)
	a, b := keys(t, keyA), keys(t, keyB)
	if err := a.Start(ctx, worker); err != nil {
		t.Fatal(err)
	}
	ours := Content{Kind: "gitlab", Settings: Values{"address": "https://gitlab.example.org", "ca": ""}, Login: Values{"token": "first"}}
	store(t, owner, a[0], "one", ours)
	store(t, owner, a[0], "two", ours)
	logins := func() string {
		return ask(t, owner, `SELECT connection_id || ' ' || key_name FROM connection_login ORDER BY connection_id`)
	}
	before := logins()
	forget := func(k Keys, name, want string) {
		t.Helper()
		said, err := k.Forget(ctx, worker, name)
		if err != nil || !strings.HasPrefix(said, want) || strings.Contains(said, keyC) {
			t.Errorf("--new-key %s: %q %v, want %q", name, said, err, want)
		}
	}
	if _, err := keys(t, "").Forget(ctx, worker, b[0].Name()); err == nil || logins() != before {
		t.Errorf("without a key: %v, left %s", err, logins())
	}
	// a typing mistake in the setting, the lost key's name, and no mistake at all
	forget(keys(t, keyC), b[0].Name(), "Nothing deleted: BERITE_CONNECTION_KEY is the key named "+keys(t, keyC)[0].Name()+", and another name was given.")
	forget(b, a[0].Name(), "Nothing deleted")
	forget(b, keyC, "Nothing deleted") // a key instead of its name
	forget(a, a[0].Name(), "Nothing deleted: every saved login opens")
	if got := logins(); got != before || ask(t, owner, logSQL) != "" {
		t.Fatalf("left: %s", got)
	}

	forget(b, b[0].Name(), "Deleted: 2 login(s)")
	if got := ask(t, owner, logSQL); logins() != "" || ask(t, owner, stateSQL) != "3 lost\n4 lost" || got != "worker connection.lost one\nworker connection.lost two" {
		t.Errorf("left %q, states %q, log %q", logins(), ask(t, owner, stateSQL), got)
	}
	if err := b.Start(ctx, worker); err != nil {
		t.Fatal(err)
	}
	if got := loaded(t, b, worker); got != "1 , 2 " || ask(t, owner, stateSQL) != "3 lost\n4 lost" || strings.Contains(ask(t, owner, logSQL), "blocked") {
		t.Errorf("used: %s, states %q", got, ask(t, owner, stateSQL))
	}
	sealed, err := Content{3, "gitlab", ours.Settings, Values{"token": "typed-again"}}.Seal(b[0].Public())
	if err != nil {
		t.Fatal(err)
	}
	run(t, owner, `INSERT INTO connection_login (connection_id, sealed, key_name, login_set) VALUES (3, $1, $2, true)`, sealed, b[0].Name())
	forget(b, b[0].Name(), "Nothing deleted") // the pod starts again with the same value
	if got := loaded(t, b, worker); got != "1 , 2 , 3 typed-again" {
		t.Errorf("a login saved in between: %s", got)
	}
}

// envs is .env with a login for each kind; the CA is for GitLab and Gitea.
func envs(ca string) []Env {
	return []Env{
		{"github", map[string]string{"BERITE_GITHUB_TOKEN": "hub-login"}, Values{"address": "https://github.com"}, Values{"token": "hub-login"}},
		{"gitlab", map[string]string{"BERITE_GITLAB_URL": "https://GitLab.example.org:443", "BERITE_GITLAB_TOKEN": "lab-login", "BERITE_GIT_CA_FILE": ca},
			Values{"address": "https://gitlab.example.org:443", "ca": ca}, Values{"token": "lab-login"}},
		{"gitea", map[string]string{"BERITE_GITEA_URL": "https://gitea.example.org:3000", "BERITE_GITEA_TOKEN": "tea-login", "BERITE_GIT_CA_FILE": ca},
			Values{"address": "https://gitea.example.org:3000", "ca": ca}, Values{"token": "tea-login"}},
	}
}

func TestTakeOver(t *testing.T) {
	ctx := context.Background()
	owner, worker := workerDB(t)
	a, ca := keys(t, keyA), testCA(t)
	all := envs(ca)
	takeOver := func(k Keys, e []Env, want string) {
		t.Helper()
		if err := k.Start(ctx, worker); err != nil {
			t.Fatal(err)
		}
		if err := k.TakeOver(ctx, worker, e); err != nil {
			t.Fatal(err)
		}
		if got := ask(t, owner, envSQL); got != want {
			t.Errorf(".env is\n%s\nwant\n%s", got, want)
		}
	}
	const gitea, github, gitlab = "BERITE_GITEA_TOKEN,BERITE_GITEA_URL,BERITE_GIT_CA_FILE", "BERITE_GITHUB_TOKEN", "BERITE_GITLAB_TOKEN,BERITE_GITLAB_URL,BERITE_GIT_CA_FILE"

	// no key: all of .env works as ever, and nothing is saved
	takeOver(nil, all, "gitea true env "+gitea+"\ngithub true env "+github+"\ngitlab true env "+gitlab)
	if n := ask(t, owner, `SELECT (SELECT count(*) FROM connection) || ' ' || (SELECT count(*) FROM env_takeover) || ' ' || (SELECT count(*) FROM audit)`); n != "2 0 0" {
		t.Errorf("without a key: %s connections, marks and lines", n)
	}
	if used, err := EnvUsed(ctx, worker); err != nil || !reflect.DeepEqual(used, map[string]bool{"github": true, "gitlab": true, "gitea": true}) {
		t.Errorf("used without a key: %v %v", used, err)
	}

	// with one: each is a connection, github.com the one that is there. All of it, or nothing
	run(t, owner, `ALTER TABLE env_takeover ADD CONSTRAINT broken CHECK (name <> 'env:gitea')`)
	if err := a.Start(ctx, worker); err != nil {
		t.Fatal(err)
	}
	if err := a.TakeOver(ctx, worker, all); err == nil || ask(t, owner, `SELECT (SELECT count(*) FROM connection) || ' ' || (SELECT count(*) FROM connection_login) || ' ' || (SELECT count(*) FROM audit)`) != "2 0 0" {
		t.Errorf("half of it was saved: %v", err)
	}
	run(t, owner, `ALTER TABLE env_takeover DROP CONSTRAINT broken`)
	run(t, owner, `INSERT INTO connection (kind, name, settings) OVERRIDING SYSTEM VALUE VALUES ('gitlab', 'GITLAB.example.org', '{}')`) // the name is taken
	taken := "gitea false taken " + gitea + "\ngithub false taken " + github + "\ngitlab false taken " + gitlab
	takeOver(a, all, taken)
	run(t, owner, `UPDATE connection SET deleted_at = now() WHERE name = 'GITLAB.example.org'`)
	loadedNames := func(k Keys) string {
		t.Helper()
		saved, err := k.Load(ctx, worker)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range saved {
			out = append(out, fmt.Sprintf("%s=%s %s %v", c.Name, c.Settings["address"], c.Login["token"], c.Settings["ca"] == ca))
		}
		slices.Sort(out)
		return strings.Join(out, "\n")
	}
	saved := "gitea.example.org:3000=https://gitea.example.org:3000 tea-login true\ngithub.com=https://github.com hub-login false\n" +
		"gitlab.com=https://gitlab.com  false\ngitlab.example.org 2=https://gitlab.example.org lab-login true"
	if got := loadedNames(a); got != saved {
		t.Errorf("saved:\n%s\nwant\n%s", got, saved)
	}
	log := ask(t, owner, logSQL)
	if log != "worker connection.add github.com\nworker connection.add gitlab.example.org 2\nworker connection.add gitea.example.org:3000" {
		t.Errorf("log: %s", log)
	}
	if out := ask(t, owner, `SELECT (SELECT string_agg(a::text, '') FROM audit a) || (SELECT string_agg(e::text, '') FROM env_takeover e) || (SELECT string_agg(s::text, '') FROM env_state s)`); strings.Contains(out, "-login") {
		t.Errorf("a login in clear text: %s", out)
	}
	takeOver(a, all, taken) // the next start
	if got := loadedNames(a); got != saved || ask(t, owner, logSQL) != log {
		t.Errorf("the next start saved it again:\n%s", got)
	}

	// a changed line is reported and not used; also a new one, a changed CA, and one that is back after it was gone
	for what, e := range map[string]Env{
		"another token":  {"github", map[string]string{"BERITE_GITHUB_TOKEN": "new"}, all[0].Settings, Values{"token": "new"}},
		"a line more":    {"github", map[string]string{"BERITE_GITHUB_TOKEN": "hub-login", "BERITE_GITHUB_URL": "x"}, all[0].Settings, all[0].Login},
		"another's hash": {"github", map[string]string{"BERITE_GITLAB_TOKEN": "hub-login"}, all[0].Settings, all[0].Login},
	} {
		if err := a.TakeOver(ctx, worker, []Env{e, all[1], all[2]}); err != nil || !strings.Contains(ask(t, owner, envSQL), "github false changed ") || loadedNames(a) != saved {
			t.Errorf("%s: %v\n%s\n%s", what, err, ask(t, owner, envSQL), loadedNames(a))
		}
	}
	// the lines that are gone need no attention, and the others can go
	gone := Env{Kind: "gitlab", Settings: Values{"address": "https://gitlab.com", "ca": ""}, Login: Values{"token": ""}}
	takeOver(a, []Env{all[0], gone, all[2]}, "gitea false taken "+gitea+"\ngithub false taken "+github+"\ngitlab false - ")

	// a deleted one stays deleted, with its line still there and with another one
	run(t, owner, `UPDATE connection SET deleted_at = now() WHERE name = 'gitea.example.org:3000'; DELETE FROM connection_login WHERE connection_id = (SELECT id FROM connection WHERE name = 'gitea.example.org:3000')`)
	saved = strings.SplitN(saved, "\n", 2)[1]
	other := all[2]
	other.Lines, other.Login = map[string]string{"BERITE_GITEA_TOKEN": "tea2", "BERITE_GITEA_URL": "https://gitea.example.org:3000"}, Values{"token": "tea2"}
	takeOver(a, all, taken)
	takeOver(a, []Env{all[0], all[1], other}, strings.Replace(taken, "gitea false taken "+gitea, "gitea false changed BERITE_GITEA_TOKEN,BERITE_GITEA_URL", 1))
	if got := loadedNames(a); got != saved {
		t.Errorf("after a deletion:\n%s\nwant\n%s", got, saved)
	}

	// a new key compares with the old one's hashes, once, and a changed line stays changed
	changed := []Env{{"github", map[string]string{"BERITE_GITHUB_TOKEN": "new"}, all[0].Settings, Values{"token": "new"}}, all[1], all[2]}
	want := strings.Replace(taken, "github false taken", "github false changed", 1)
	takeOver(keys(t, keyB+","+keyA), changed, want)
	takeOver(keys(t, keyB), changed, want)
	takeOver(keys(t, keyB), all, want) // the old line is back: after a change of the key nobody can tell any more
	if got := loadedNames(keys(t, keyB)); got != saved {
		t.Errorf("after a new key:\n%s\nwant\n%s", got, saved)
	}

	// the key is lost: nothing can be compared, so what stands there now counts as known. Nothing is saved again
	c := keys(t, keyC)
	if _, err := c.Forget(ctx, worker, c[0].Name()); err != nil {
		t.Fatal(err)
	}
	takeOver(c, changed, taken)
	takeOver(c, all, want)
	if got := loadedNames(c); got != "github.com=https://github.com  false\ngitlab.com=https://gitlab.com  false" {
		t.Errorf("after a lost key: %s", got)
	}
}

// A line that can't be saved goes on working from .env, and the app says why. The other kinds are saved all the same.
func TestTakeOverRefused(t *testing.T) {
	ctx := context.Background()
	owner, worker := workerDB(t)
	a := keys(t, keyA)
	if err := a.Start(ctx, worker); err != nil {
		t.Fatal(err)
	}
	all := envs(testCA(t))
	all[1].Settings["address"] = "https://127.0.0.1:8443"
	for range 2 {
		if err := a.TakeOver(ctx, worker, all); err != nil {
			t.Fatal(err)
		}
		// the CA is GitLab's too, which still needs it: only Gitea's other lines can go
		want := "gitea false taken BERITE_GITEA_TOKEN,BERITE_GITEA_URL\ngithub false taken BERITE_GITHUB_TOKEN\ngitlab true refused BERITE_GITLAB_TOKEN,BERITE_GITLAB_URL,BERITE_GIT_CA_FILE"
		if got := ask(t, owner, envSQL); got != want {
			t.Errorf(".env is\n%s\nwant\n%s", got, want)
		}
		if got := ask(t, owner, `SELECT reason FROM env_state WHERE reason IS NOT NULL`); got != errOwn.Error() {
			t.Errorf("reason: %s", got)
		}
		if used, err := EnvUsed(ctx, worker); err != nil || !reflect.DeepEqual(used, map[string]bool{"github": false, "gitlab": true, "gitea": false}) {
			t.Errorf("used: %v %v", used, err)
		}
	}
	// somebody put the line right
	all[1].Settings["address"] = "https://gitlab.example.org"
	if err := a.TakeOver(ctx, worker, all); err != nil || !strings.Contains(ask(t, owner, envSQL), "gitlab false taken") || ask(t, owner, `SELECT coalesce(string_agg(reason, ''), '') FROM env_state`) != "" {
		t.Errorf("a line put right: %v\n%s", err, ask(t, owner, envSQL))
	}
}

// A slow test never replaces the answer about a login that was saved after it began.
func TestSetState(t *testing.T) {
	ctx := context.Background()
	owner, worker := workerDB(t)
	k := keys(t, keyA)
	c := store(t, owner, k[0], "one", Content{Kind: "gitlab", Settings: Values{"address": "https://gitlab.example.org", "ca": ""}, Login: Values{"token": "first"}})
	at := func() *Saved {
		t.Helper()
		all, err := k.Load(ctx, worker)
		if err != nil || len(all) != 3 {
			t.Fatal(len(all), err)
		}
		return &all[2]
	}
	old := at()
	if old.State != "" || old.CheckedAt != nil || !old.LoginSet || old.ID != c.ID {
		t.Errorf("before a test: %q %v", old.State, old.CheckedAt)
	}
	for _, answer := range []string{"refused", "works"} {
		if err := SetState(ctx, worker, c.ID, old.SavedAt, answer); err != nil || at().State != answer || at().CheckedAt == nil {
			t.Errorf("%s: %v, %q", answer, err, at().State)
		}
	}
	run(t, owner, `UPDATE connection_login SET saved_at = now() + interval '1 second'`)
	if s := at().State; s != "" {
		t.Errorf("a new login, and it is already %s", s)
	}
	if err := SetState(ctx, worker, c.ID, at().SavedAt, "refused"); err != nil {
		t.Fatal(err)
	}
	if err := SetState(ctx, worker, c.ID, old.SavedAt, "works"); err != nil || at().State != "refused" {
		t.Errorf("the old login's answer replaced the new one's: %v, %q", err, at().State)
	}
}

// The api sees the rows, never a login, and passes on no settings that Berite doesn't save.
func TestShown(t *testing.T) {
	ctx := context.Background()
	owner, _ := workerDB(t)
	k := keys(t, keyA)
	store(t, owner, k[0], "one", Content{Kind: "gitlab", Settings: Values{"address": "https://gitlab.example.org", "ca": ""}, Login: Values{"token": "first"}})
	store(t, owner, k[0], "two", Content{Kind: "gitea", Settings: Values{"address": "https://a.example.org\nhost b:443", "ca": ""}, Login: Values{"token": "second"}})
	run(t, owner, `INSERT INTO connection (kind, name, settings) VALUES ('unknown', 'three', '{"address": "https://c.example.org"}'), ('gitea', 'four', '{"address": 7, "ca": ""}'); GRANT USAGE ON SCHEMA `+ask(t, owner, `SELECT current_schema()::text`)+` TO berite_api`)
	var b bytes.Buffer
	err := pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error { return nil })
	if err == nil {
		cfg := owner.Config()
		cfg.ConnConfig.RuntimeParams["role"] = "berite_api"
		api, aerr := pgxpool.NewWithConfig(ctx, cfg)
		if aerr != nil {
			t.Fatal(aerr)
		}
		defer api.Close()
		var all []Saved
		if all, err = Shown(ctx, api); err == nil {
			err = json.NewEncoder(&b).Encode(all)
		}
		for _, c := range all {
			if c.LoginSet != (c.Name == "one") || (c.SavedAt != nil) != (c.Name == "one") || c.HasLogin() {
				t.Errorf("%s: %v %v", c.Name, c.LoginSet, c.SavedAt)
			}
		}
		if len(all) != 3 {
			t.Errorf("%d connections: %s", len(all), b.String())
		}
		var out strings.Builder
		if err := Print(ctx, api, &out); err != nil || !strings.Contains(out.String(), "one") || strings.Count(out.String(), "\n") != 8 || strings.Contains(out.String(), "first") {
			t.Errorf("berite admin --list: %v\n%s", err, out.String())
		}
	}
	if err != nil || strings.Contains(b.String(), "first") {
		t.Errorf("%v %s", err, b.String())
	}
}

// A login saved at the very moment of a key change: both have read the old one by then, and must leave the new one alone.
func TestKeyChangeWhileSaving(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(*pgxpool.Pool) error{
		"<new key>,<old key>": func(db *pgxpool.Pool) error { return keys(t, keyB+","+keyA).Relock(ctx, db) },
		"--new-key": func(db *pgxpool.Pool) error {
			b := keys(t, keyB)
			_, err := b.Forget(ctx, db, b[0].Name())
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			owner, worker := workerDB(t)
			a, b := keys(t, keyA), keys(t, keyB)
			c := store(t, owner, a[0], "one", Content{Kind: "gitlab", Settings: Values{"address": "https://gitlab.example.org", "ca": ""}, Login: Values{"token": "old"}})
			c.Login = Values{"token": "new"}
			sealed, err := c.Seal(b[0].Public())
			if err != nil {
				t.Fatal(err)
			}
			tx, err := owner.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `UPDATE connection_login SET sealed = $2, key_name = $3, saved_at = now() WHERE connection_id = $1`, c.ID, sealed, b[0].Name()); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- change(worker) }()
			for waits := false; !waits; { // until it has read the old login and waits for this row
				select {
				case err := <-done:
					t.Fatalf("it didn't wait: %v", err)
				case <-time.After(10 * time.Millisecond):
				}
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waits); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if got := loaded(t, b, worker); got != "1 , 2 , 3 new" {
				t.Errorf("after it: %s", got)
			}
		})
	}
}

// Each repository gets the connection of its server, host and port compared whole, and keeps it. Nothing else of it
// changes, nor of its scans and findings: an address is an asset's name and a part of each finding's key.
func TestRepositoriesGetTheirConnection(t *testing.T) {
	ctx := context.Background()
	owner, worker := workerDB(t)
	a, all := keys(t, keyA), envs(testCA(t))
	run(t, owner, `INSERT INTO repo (provider, url) VALUES ('github', 'https://github.com/o/r'), ('gitlab', 'https://gitlab.com/g/p'), ('gitlab', 'https://gitlab.example.org:443/g/p'), ('gitlab', 'https://gitlab.example.org/G/q'),
		('gitlab', 'https://gitlab.example.org.evil.example/g/p'), ('gitlab', 'https://gitlab.example.org:8443/g/p'), ('gitea', 'https://gitea.example.org:3000/o/r'), ('gitea', 'https://gitea.example.org/o/r'), ('gitea', 'https://github.com/o/r2')`)
	run(t, owner, `INSERT INTO scan (path, scanner, status, repo_id, ref, pr) SELECT url, 'x', 'done', id, 'HEAD', p FROM repo, unnest(ARRAY[NULL, 7]) p;
		INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, first_seen_scan_id, last_seen_scan_id)
		SELECT 'key of ' || path || coalesce('#pr/' || pr, ''), path || coalesce('#pr/' || pr, ''), 'secret', 'x', 'r', 't', 'f', 'high', id, id FROM scan`)
	rest := func() string {
		return ask(t, owner, `SELECT (SELECT string_agg(f::text, '|' ORDER BY id) FROM finding f) || (SELECT string_agg(s::text, '|' ORDER BY id) FROM scan s)
			|| (SELECT string_agg((to_jsonb(r) - 'connection_id')::text, '|' ORDER BY id) FROM repo r)`)
	}
	before := rest()
	start := func(when string, k Keys, e []Env, want string) {
		t.Helper()
		if err := k.Start(ctx, worker); err != nil {
			t.Fatal(err)
		}
		if err := k.TakeOver(ctx, worker, e); err != nil {
			t.Fatal(err)
		}
		if got := ask(t, owner, `SELECT string_agg(coalesce(connection_id::text, '-'), ' ' ORDER BY id) FROM repo`); got != want {
			t.Errorf("%s: %s, want %s", when, got, want)
		}
		if rest() != before {
			t.Errorf("%s: a repository's address, a scan or a finding changed", when)
		}
	}
	none := []Env{{Kind: "github"}, {Kind: "gitlab"}, {Kind: "gitea"}}
	start("no key", nil, none, "- - - - - - - - -")
	start("a key, and nothing in .env", a, none, "1 2 - - - - - - -")
	start("no key again: all work from .env", nil, none, "- - - - - - - - -")
	start("taken over", a, all, "1 2 3 3 - - 4 - -")

	// a second login for a server takes none away, and no other steps in for a deleted one
	tea := Content{Kind: "gitea", Settings: Values{"address": "https://gitea.example.org:3000", "ca": ""}, Login: Values{"token": "second"}}
	store(t, owner, a[0], "second", tea)
	start("a second login", a, all, "1 2 3 3 - - 4 - -")
	run(t, owner, `UPDATE connection SET deleted_at = now() WHERE id = 4; DELETE FROM connection_login WHERE connection_id = 4`)
	start("the first one deleted", a, all, "1 2 3 3 - - 4 - -")

	// one that has none goes to a saved server before one that came with Berite, and to the lowest number
	hub := Content{Kind: "github", Settings: Values{"address": "https://github.com"}, Login: Values{"token": "second"}}
	run(t, owner, `DELETE FROM connection_login WHERE connection_id = 1`)
	store(t, owner, a[0], "hub", hub)
	store(t, owner, a[0], "hub 2", hub)
	run(t, owner, `UPDATE repo SET connection_id = NULL`)
	run(t, owner, `INSERT INTO connection (kind, name, settings, deleted_at) VALUES ('gitea', 'deleted', '{"address": "https://gitea.example.org", "ca": ""}', now())`)
	start("all without one", a, all, "6 2 3 3 - - 5 - -")
}
