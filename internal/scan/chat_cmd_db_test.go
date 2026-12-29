package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestChatCommands drives both hooks as berite_api with the shipped grants: who may do what (ids, never names),
// the repo argument (an id or a URL path, never a URL; ambiguity), the reuse of a queued HEAD scan, replays (the scan
// they got first; Zulip answers none), the per-repo cap, status of repo scans only, the rate limit, and GET /v1/chat
// and /v1/outbound before and after the worker reports.
func TestChatCommands(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	chatCleanup(t, s)
	repo := func(u string) int64 {
		code, b := req(s.CreateRepo, "POST", "/v1/repos", `{"url":"`+u+`"}`, nil)
		var r struct{ ID int64 }
		if json.Unmarshal(b, &r); code != 201 {
			t.Fatalf("register %s: %d %s", u, code, b)
		}
		return r.ID
	}
	lib, app1, app2, full := repo("https://github.com/"+owner+"/lib"), repo("https://github.com/"+owner+"/app"), repo("https://gitlab.test/"+owner+"/app"),
		repo("https://github.com/"+owner+"/full")
	for range maxQueuedHooks { // a repo at the cap: 5 queued scans of other commits
		if _, err := s.Pool.Exec(ctx, `INSERT INTO scan (path, scanner, repo_id, ref) VALUES ($1, $2, $3, $4)`, "https://github.com/"+owner+"/full", scanners, full, randHex(20)); err != nil {
			t.Fatal(err)
		}
	}
	var dirScan int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'test', 'done') RETURNING id`, s.Root+"/secret-dir").Scan(&dirScan); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Pool.Exec(context.Background(), `DELETE FROM scan WHERE id = $1`, dirScan) })
	queued := func(id int64) int {
		var n int
		s.Pool.QueryRow(ctx, `SELECT count(*) FROM scan WHERE repo_id = $1 AND status = 'queued' AND ref = 'HEAD'`, id).Scan(&n)
		return n
	}

	k, pub := mmKey(t)
	ids := mmIDs(6)
	tok, ops, other, alice, mallory := ids[0], ids[1], ids[2], ids[3], ids[4]
	c, err := NewChat(envOf("BERITE_CHAT", "mattermost", "BERITE_CHAT_URL", "https://chat.example.org", "BERITE_CHAT_COMMAND_TOKEN", tok,
		"BERITE_CHAT_SIGNING_KEY", pub, "BERITE_CHAT_CHANNELS", ops, "BERITE_CHAT_USERS", alice))
	if err != nil {
		t.Fatal(err)
	}
	api := *s
	api.Pool, api.Chat, api.PublicURL = rolePool(t, ctx, "berite_api"), c, "https://berite.example.org"
	var lastBody string
	mm := func(user, channel, text string) string {
		t.Helper()
		lastBody = url.Values{"user_id": {user}, "user_name": {"secadmin"}, "channel_id": {channel}, "text": {text}, "token": {tok},
			"trigger_id": {mmTriggerID(t, k, randHex(13), user, channel, time.Now())}}.Encode()
		return mmSend(t, &api, tok, lastBody)
	}
	scanID := regexp.MustCompile(`^Scan (\d+) `)
	first := mm(alice, ops, "scan "+owner+"/lib")
	m := scanID.FindStringSubmatch(first)
	if want := " of `https://github.com/" + owner + "/lib` queued.\n[Open scan "; m == nil || !strings.Contains(first, want) || queued(lib) != 1 {
		t.Fatalf("alice scan: %q, %d queued", first, queued(lib))
	}
	if again := mmSend(t, &api, tok, lastBody); again != "Scan "+m[1]+" was queued for this command already." || queued(lib) != 1 {
		t.Errorf("replay: %q", again)
	}
	for _, c := range []struct{ name, user, channel, text, want string }{
		{"a second scan within a minute", alice, ops, "scan " + strconv.FormatInt(lib, 10), "One scan a minute: try again in "},
		{"mallory scans", mallory, ops, "scan " + owner + "/lib", "Only the users in BERITE_CHAT_USERS may start scans."},
		{"mallory's status of the scan", mallory, ops, "status " + m[1], "**Scan " + m[1] + "** of `https://github.com/" + owner + "/lib` at `HEAD`: queued\n" +
			"Open: critical 0, high 0, medium 0, low 0, info 0\nNew: critical 0, high 0, medium 0, low 0, info 0\nStarted not yet, finished not yet.\n" +
			"[Open scan " + m[1] + " in Berite](https://berite.example.org/app/#/scans/" + m[1] + ")"},
		{"status by repo path, any case", mallory, ops, "status " + strings.ToUpper(owner) + "/LIB.git", "**Scan " + m[1] + "** of"},
		{"another channel", alice, other, "help", "Berite takes no commands in this channel: its id isn't in BERITE_CHAT_CHANNELS."},
		{"status of a folder scan", mallory, ops, "status " + strconv.FormatInt(dirScan, 10), "Scan " + strconv.FormatInt(dirScan, 10) + " isn't a repository scan."},
		{"status of no scan", mallory, ops, "status 999999999", "No such scan."},
		{"a URL", mallory, ops, "status https://github.com/" + owner + "/lib", "No registered repository matches `https://github.com/" + owner + "/lib`."},
		{"hostile input", mallory, ops, "status @channel\u202e", "No registered repository matches `@channel `."},
		{"help", mallory, ops, "", "Berite commands (type /berite and one of these):\n- `status <scan id>`"},
		{"unknown word", mallory, ops, "deploy prod", "Berite commands"},
	} {
		if got := mm(c.user, c.channel, c.text); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q, want %q…", c.name, got, c.want)
		}
	}
	chatLimit.users = map[string]*chatUse{}
	for _, c := range []struct{ name, text, want string }{
		{"queued already", "scan " + owner + "/lib", "Scan " + m[1] + " of `https://github.com/" + owner + "/lib` is already queued."},
		{"two hosts, one path", "scan " + owner + "/app", fmt.Sprintf("More than one registered repository has that path: use the id, one of %d, %d.", app1, app2)},
		{"at the cap", "scan " + owner + "/full", "`https://github.com/" + owner + "/full` already has 5 queued scans: try again later."},
		{"by id", "scan " + strconv.FormatInt(app2, 10), "Scan "},
	} {
		chatLimit.users = map[string]*chatUse{}
		if got := mm(alice, ops, c.text); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q, want %q…", c.name, got, c.want)
		}
	}
	if queued(app2) != 1 || queued(app1) != 0 || queued(full) != 0 {
		t.Errorf("queued: app1 %d, app2 %d, full %d", queued(app1), queued(app2), queued(full))
	}
	chatLimit.users = map[string]*chatUse{}
	for i := range 11 {
		if got := mm(mallory, ops, "help"); (i < 10) != strings.HasPrefix(got, "Berite commands") {
			t.Errorf("command %d: %q", i+1, got)
		}
	}

	// Zulip: the sender_id and stream the body claims, direct messages from listed users only, a replay answers none
	ztok := "Zq" + randHex(15)
	zc, err := NewChat(envOf("BERITE_CHAT", "zulip", "BERITE_CHAT_URL", "https://zulip.example.org", "BERITE_CHAT_COMMAND_TOKEN", ztok,
		"BERITE_CHAT_CHANNELS", "7", "BERITE_CHAT_USERS", "9"))
	if err != nil {
		t.Fatal(err)
	}
	zapi := api
	zapi.Chat = zc
	zmsg := 100 + time.Now().UnixNano()%1e9
	zu := func(sender int, where, text string) (int, string) {
		t.Helper()
		zmsg++
		lastBody = fmt.Sprintf(`{"token":%q,"data":%q,"trigger":"mention","bot_full_name":"Berite","message":{"id":%d,"sender_id":%d,%s}}`, ztok, text, zmsg, sender, where)
		code, b := req(zapi.ZulipHook, "POST", "/v1/hooks/zulip", lastBody, nil)
		return code, string(b)
	}
	chatLimit.users = map[string]*chatUse{}
	stream, dm := `"type":"stream","stream_id":7,"subject":"scans"`, `"type":"private","display_recipient":[{"id":9},{"id":12}]`
	code, b := zu(9, stream, "@**Berite** scan "+owner+"/lib")
	if want := `{"content":"Scan ` + m[1] + ` of ` + "`https://github.com/" + owner + "/lib`" + ` is already queued."}`; code != 200 || strings.TrimSpace(b) != want {
		t.Errorf("zulip scan: %d %s, want %s", code, b, want)
	}
	if code, b := req(zapi.ZulipHook, "POST", "/v1/hooks/zulip", lastBody, nil); code != 200 || strings.TrimSpace(string(b)) != `{"response_not_required":true}` {
		t.Errorf("zulip replay: %d %s", code, b)
	}
	for _, c := range []struct {
		name   string
		sender int
		where  string
		text   string
		want   string
	}{
		{"listed user's DM", 9, dm, "status " + m[1], `{"content":"**Scan ` + m[1] + `** of`},
		{"unlisted user's DM", 12, dm, "status " + m[1], `{"content":"Berite answers direct messages only from the users in BERITE_CHAT_USERS."}`},
		{"unlisted stream", 9, `"type":"stream","stream_id":8`, "help", `{"content":"Berite takes no commands in this channel`},
		{"unlisted user scans", 12, stream, "@**Berite** scan " + owner + "/lib", `{"content":"Only the users in BERITE_CHAT_USERS may start scans."}`},
	} {
		if code, b := zu(c.sender, c.where, c.text); code != 200 || !strings.HasPrefix(b, c.want) {
			t.Errorf("zulip %s: %d %s, want %s…", c.name, code, b, c.want)
		}
	}
	var n int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM hook_delivery WHERE provider IN ('mattermost', 'zulip')`).Scan(&n)
	if n != 4 { // alice's scan, its reuse, app2's, Zulip's reuse; never a status or a refusal
		t.Errorf("%d chat deliveries recorded, want 4", n)
	}

	// GET /v1/chat and /v1/outbound: off, then on before and after the worker reports and sends
	off := api
	off.Chat = Chat{}
	if code, b := req(off.ChatInfo, "GET", "/v1/chat", "", nil); code != 200 || strings.TrimSpace(string(b)) != `{"server":null}` {
		t.Errorf("off: %d %s", code, b)
	}
	if code, b := req(api.ChatInfo, "GET", "/v1/chat", "", nil); code != 200 || strings.TrimSpace(string(b)) !=
		`{"alerts":{"last":null,"on":false,"token_set":null},"commands":{"channels":1,"on":true,"users":1},"host":"chat.example.org","server":"mattermost"}` {
		t.Errorf("before a worker reported: %d %s", code, b)
	}
	outbound := func() string {
		_, b := req(api.Outbound, "GET", "/v1/outbound", "", nil)
		return string(b)
	}
	if strings.Contains(outbound(), "Chat alerts") {
		t.Error("outbound lists chat alerts without the worker's token")
	}
	worker := *s
	worker.Pool, worker.Chat = rolePool(t, ctx, "berite_worker"), Chat{Server: "mattermost", URL: c.URL, Host: c.Host, AlertToken: mmIDs(1)[0]}
	if err := worker.ReportChat(ctx); err != nil {
		t.Fatal(err)
	}
	s.Pool.Exec(ctx, `UPDATE chat_state SET last_scan_id = 41, last_status = 'failed', last_error = 'chat_auth', last_message = 'Invalid API key', last_at = '2026-12-19T10:00:00Z', last_server = 'mattermost chat.example.org'`)
	if code, b := req(api.ChatInfo, "GET", "/v1/chat", "", nil); code != 200 || !strings.HasPrefix(string(b),
		`{"alerts":{"last":{"at":"20`) || !strings.Contains(string(b), `","error":"chat_auth","message":"Invalid API key","scan_id":41,"status":"failed"},"on":true,"token_set":true}`) {
		t.Errorf("after: %d %s", code, b)
	}
	// after a change of the chat server, the old one's last alert says nothing about the new one; nor does one from before last_server
	for what, change := range map[string]string{"another server": `UPDATE chat_state SET last_server = 'zulip chat.example.org'`,
		"another host": `UPDATE chat_state SET last_server = 'mattermost old.example.org'`, "not known": `UPDATE chat_state SET last_server = NULL`} {
		s.Pool.Exec(ctx, change)
		if _, b := req(api.ChatInfo, "GET", "/v1/chat", "", nil); !strings.HasPrefix(string(b), `{"alerts":{"last":null,"on":true,"token_set":true}`) {
			t.Errorf("the last alert went to %s: %s", what, b)
		}
	}
	if o := outbound(); strings.Count(o, `{"host":"chat.example.org","feature":"Chat alerts (Mattermost)","internal":false}`) != 1 {
		t.Errorf("outbound: %s", o)
	}
}

// mmSend posts a slash command's form with the command token and returns the ephemeral reply's text.
func mmSend(t *testing.T, api *Service, tok, body string) string {
	t.Helper()
	code, b := req(api.MattermostHook, "POST", "/v1/hooks/mattermost", body, map[string]string{"Authorization": "Token " + tok,
		"Content-Type": "application/x-www-form-urlencoded"})
	var out struct {
		ResponseType string `json:"response_type"`
		Text         string
	}
	if json.Unmarshal(b, &out); code != 200 || out.ResponseType != "ephemeral" {
		t.Fatalf("mattermost: %d %s", code, b)
	}
	return out.Text
}

// TestZulipStatusForged: a leaked Zulip command token picks any sender_id. One id stays at 10 commands a minute;
// fresh forged ids hit the provider's 60 a minute in total. 50 copies of one scan message queue one scan.
func TestZulipStatusForged(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	chatCleanup(t, s)
	if code, b := req(s.CreateRepo, "POST", "/v1/repos", `{"url":"https://github.com/`+owner+`/lib"}`, nil); code != 201 {
		t.Fatalf("repo: %d %s", code, b)
	}
	tok := randHex(16)
	c, err := NewChat(envOf("BERITE_CHAT", "zulip", "BERITE_CHAT_URL", "https://zulip.example.org", "BERITE_CHAT_COMMAND_TOKEN", tok,
		"BERITE_CHAT_CHANNELS", "7", "BERITE_CHAT_USERS", "9"))
	if err != nil {
		t.Fatal(err)
	}
	api := *s
	api.Pool, api.Chat = rolePool(t, ctx, "berite_api"), c
	chatLimit.users = map[string]*chatUse{}
	answered, slow := 0, 0
	for i := range 300 {
		sender := 9 // one real id: the per-user limit holds
		if i >= 30 {
			sender = 1000 + i // then a fresh forged id each time
		}
		body := fmt.Sprintf(`{"token":%q,"data":"@**Berite** status %s/lib","message":{"id":%d,"sender_id":%d,"type":"stream","stream_id":7}}`, tok, owner, 5000+i, sender)
		_, b := req(api.ZulipHook, "POST", "/v1/hooks/zulip", body, nil)
		switch {
		case strings.Contains(string(b), "Slow down"):
			slow++
		case strings.Contains(string(b), "No such scan") || strings.Contains(string(b), "**Scan "):
			answered++
		}
		if i == 29 {
			if answered != 10 || slow != 20 {
				t.Errorf("one sender id, 30 status: %d answered, %d slow down", answered, slow)
			}
			answered, slow = 0, 0
		}
	}
	if answered != 50 || slow != 220 {
		t.Errorf("270 forged sender ids, 1 status each: %d answered, %d slow down, want 50 and 220", answered, slow)
	}

	chatLimit.users = map[string]*chatUse{}
	body := fmt.Sprintf(`{"token":%q,"data":"@**Berite** scan %s/lib","message":{"id":777001,"sender_id":9,"type":"stream","stream_id":7}}`, tok, owner)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { req(api.ZulipHook, "POST", "/v1/hooks/zulip", body, nil) })
	}
	wg.Wait()
	var n, d int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM scan WHERE path = $1 AND status = 'queued'`, "https://github.com/"+owner+"/lib").Scan(&n)
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM hook_delivery WHERE provider = 'zulip'`).Scan(&d)
	if n != 1 || d != 1 {
		t.Errorf("50 copies of one Zulip scan message: %d queued scans, %d deliveries", n, d)
	}
}
