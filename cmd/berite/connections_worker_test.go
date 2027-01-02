package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/connect"
)

// The worker's start and the key, from an install that has only .env to a lost key. A wrong key stops it before it changes
// anything: a worker that went on would act like a new install, save .env again and bring deleted connections back.
func TestWorkerStartWithConnectionKey(t *testing.T) {
	owner, api := accountsDB(t)
	schema := column(t, owner, `SELECT current_schema()::text`)[0]
	exec(t, owner, `GRANT USAGE ON SCHEMA `+schema+` TO berite_worker`)
	url := os.Getenv("DATABASE_URL")
	for _, kv := range [][2]string{{"DATABASE_URL", url + map[bool]string{true: "&", false: "?"}[strings.Contains(url, "?")] + "search_path=" + schema + "&role=berite_worker"},
		{"BERITE_GITLAB_URL", "https://gitlab.example.org"}, {"BERITE_GITLAB_TOKEN", "made-up-login"}, {"BERITE_CLONE_DIR", t.TempDir()}, {"BERITE_VULNDB_DIR", t.TempDir()},
		{"BERITE_SANDBOX", "kubernetes"}, {"BERITE_OPENGREP_RULES", t.TempDir()}} { // the last two: a pair the worker refuses, so it takes no job
		t.Setenv(kv[0], kv[1])
	}
	log := captureLog(t)
	a, b := strings.Repeat("0a", 32), strings.Repeat("0b", 32)
	name := func(setting string) string {
		k, err := connect.NewKey(setting)
		if err != nil {
			t.Fatal(err)
		}
		return k.Name()
	}
	start := func(key string, want ...string) {
		t.Helper()
		t.Setenv("BERITE_CONNECTION_KEY", key)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		err := run(ctx, "worker")
		if err == nil {
			t.Fatal("the worker ran")
		}
		if want == nil {
			want = []string{"BERITE_OPENGREP_RULES are host dirs"} // it got past the key
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("start: %v, want %q", err, w)
			}
		}
	}
	state := func(want string) {
		t.Helper()
		if got := column(t, owner, `SELECT (SELECT count(*) FROM connection) || ' connections, ' || (SELECT count(*) FROM connection_login) || ' logins, ' || (SELECT count(*) FROM env_takeover)
			|| ' marks, gitlab from .env: ' || used || ' ' || coalesce(state, '-') FROM env_state WHERE kind = 'gitlab'`)[0]; got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
	start("")
	state("2 connections, 0 logins, 0 marks, gitlab from .env: true env")
	start(a[1:], "BERITE_CONNECTION_KEY: want 32 bytes as hex")
	start(a)
	state("3 connections, 1 logins, 1 marks, gitlab from .env: false taken")
	marks := func() string {
		return column(t, owner, "SELECT coalesce(string_agg(e::text, ''), '') FROM env_takeover e")[0]
	}
	before := marks()
	start(b, "BERITE_CONNECTION_KEY is the key named "+name(b), "1 saved connection(s) need the key named "+name(a), "--new-key "+name(b))
	start("", "BERITE_CONNECTION_KEY is missing", name(a))
	if marks() != before {
		t.Error("a worker that stops because of its key changed what was taken over")
	}
	state("3 connections, 1 logins, 1 marks, gitlab from .env: false taken")

	base, stop := startAPI(t, api, nil)
	addPerson(t, owner, "root", true, "viewer", 1)
	admin := newBrowser(t, base).signIn("root")
	admin.want(200, `"env":[{"kind":"gitlab","state":"taken","reason":null,"settings":["BERITE_GITLAB_TOKEN","BERITE_GITLAB_URL"]}]`, "GET", "/v1/connections", "")
	start(b + "," + a)
	admin.want(200, `"key_set":true,"old_key":0`, "GET", "/v1/connections", "")
	exec(t, owner, `UPDATE connection_login SET key_name = $1`, name(a)) // as if the api had saved it a moment too late
	admin.want(200, `"key_set":true,"old_key":1`, "GET", "/v1/connections", "")
	exec(t, owner, `UPDATE connection_login SET key_name = $1`, name(b))

	// the key is lost
	c := strings.Repeat("0c", 32)
	start(c, "--new-key "+name(c))
	for _, args := range [][]string{{"--new-key"}, {"--new-key", ""}, {"--key", name(c)}, {"--new-key", name(c), "x"}} {
		if err := newKey(t.Context(), args); err == nil || !strings.Contains(err.Error(), "usage: berite worker") {
			t.Errorf("%q: %v", args, err)
		}
	}
	if err := newKey(t.Context(), []string{"--new-key", name(b)}); err != nil { // another key's name
		t.Error(err)
	}
	state("3 connections, 1 logins, 1 marks, gitlab from .env: false taken")
	if err := newKey(t.Context(), []string{"--new-key", name(c)}); err != nil {
		t.Error(err)
	}
	start(c)
	state("3 connections, 0 logins, 1 marks, gitlab from .env: false taken") // not saved again
	admin.want(200, `"login_set":false,"saved_at":null,"state":"lost"`, "GET", "/v1/connections", "")
	stop()
	for _, secret := range []string{"made-up-login", a[:16], b[:16], c[:16]} {
		if strings.Contains(log.String(), secret) {
			t.Error("a login or a key is in the worker's output")
		}
	}
}
