package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// mxFakeToken is a fake Matrix access token, made at run time.
func mxFakeToken() string { return "syt_" + randHex(8) + "_" + randHex(10) }

// TestMatrixSettings: Matrix's refusals with their exact texts, room and user id shapes, and good values.
func TestMatrixSettings(t *testing.T) {
	tok := mxFakeToken()
	mx := []string{"BERITE_CHAT", "matrix", "BERITE_CHAT_URL", "https://matrix.example.org"}
	for _, c := range []struct {
		env  []string
		want string
	}{
		{[]string{"BERITE_CHAT", "slack", "BERITE_CHAT_URL", "https://x.example.org"}, "BERITE_CHAT: want mattermost, zulip or matrix, or empty for no chat"},
		{[]string{"BERITE_CHAT_URL", "https://x.example.org"}, "BERITE_CHAT_URL needs BERITE_CHAT: set it to mattermost, zulip or matrix, or leave every BERITE_CHAT_* setting empty"},
		{[]string{"BERITE_CHAT", "matrix"}, "BERITE_CHAT_URL is required with BERITE_CHAT: the chat server's https://<host>[:port]"},
		{[]string{"BERITE_CHAT", "matrix", "BERITE_CHAT_URL", "https://matrix.example.org/_matrix"}, "BERITE_CHAT_URL: want https://<host>[:port] (no path, no credentials)"},
		{append(mx, "BERITE_CHAT_ALERT_BOT", "b@x.org"), "BERITE_CHAT_ALERT_BOT is for Zulip: on Matrix, Berite posts as the bot BERITE_CHAT_ALERT_TOKEN belongs to; leave it empty"},
		{append(mx, "BERITE_CHAT_COMMAND_TOKEN", tok), "BERITE_CHAT_COMMAND_TOKEN: Matrix needs no command token: the worker reads commands with BERITE_CHAT_ALERT_TOKEN; leave it empty"},
		{append(mx, "BERITE_CHAT_SIGNING_KEY", "MFkw"), "BERITE_CHAT_SIGNING_KEY is for Mattermost: a Matrix homeserver sets each command's sender itself; leave it empty"},
		{append(mx, "BERITE_CHAT_ALERT_TOKEN", "short"), "BERITE_CHAT_ALERT_TOKEN: want the Matrix bot's access token (16 to 1024 letters, digits and . _ ~ + / = -)"},
		{append(mx, "BERITE_CHAT_ALERT_TOKEN", tok+" x"), "BERITE_CHAT_ALERT_TOKEN: want the Matrix bot's access token (16 to 1024 letters, digits and . _ ~ + / = -)"},
		{append(mx, "BERITE_CHAT_ALERT_TOKEN", strings.Repeat("a", 1025)), "BERITE_CHAT_ALERT_TOKEN: want the Matrix bot's access token (16 to 1024 letters, digits and . _ ~ + / = -)"},
		{append(mx, "BERITE_CHAT_ALERT_CHANNEL", "#ops:example.org"), "BERITE_CHAT_ALERT_CHANNEL: want the alert room's id, like !abc123:example.org (Element: Room settings, Advanced)"},
		{append(mx, "BERITE_CHAT_ALERT_CHANNEL", "!a b"), "BERITE_CHAT_ALERT_CHANNEL: want the alert room's id, like !abc123:example.org (Element: Room settings, Advanced)"},
		{append(mx, "BERITE_CHAT_ALERT_CHANNEL", "!"+strings.Repeat("a", 255)), "BERITE_CHAT_ALERT_CHANNEL: want the alert room's id, like !abc123:example.org (Element: Room settings, Advanced)"},
		{append(mx, "BERITE_CHAT_CHANNELS", "!a:x.org,#b:x.org"), "BERITE_CHAT_CHANNELS: want a comma list of Matrix room ids, like !abc123:example.org"},
		{append(mx, "BERITE_CHAT_CHANNELS", "!a\u202e:x.org"), "BERITE_CHAT_CHANNELS: want a comma list of Matrix room ids, like !abc123:example.org"},
		{append(mx, "BERITE_CHAT_USERS", "alice"), "BERITE_CHAT_USERS: want a comma list of Matrix user ids, like @alice:example.org"},
		{append(mx, "BERITE_CHAT_USERS", "@Alice:x.org"), "BERITE_CHAT_USERS: want a comma list of Matrix user ids, like @alice:example.org"},
		{append(mx, "BERITE_CHAT_USERS", "@alice"), "BERITE_CHAT_USERS: want a comma list of Matrix user ids, like @alice:example.org"},
	} {
		if _, err := NewChat(envOf(c.env...)); err == nil || err.Error() != c.want {
			t.Errorf("%v: %v, want %q", c.env, err, c.want)
		}
	}
	v12 := "!" + strings.Repeat("Ab-_9", 8) + "xyz" // room version 12: ! and 43 base64url characters, no server
	c, err := NewChat(envOf(append(mx, "BERITE_CHAT_ALERT_TOKEN", tok, "BERITE_CHAT_ALERT_CHANNEL", v12,
		"BERITE_CHAT_CHANNELS", "!old:matrix.example.org, "+v12, "BERITE_CHAT_USERS", "@alice:example.org,@bob.x=1/2+3-4_5:example.org:8448")...))
	if err != nil || c.Server != "matrix" || c.Host != "matrix.example.org" || c.AlertToken != tok || len(c.Channels) != 2 || c.Channels[1] != v12 ||
		len(c.Users) != 2 || !c.alertsOn() {
		t.Errorf("matrix: %+v %v", c, err)
	}
	if c, err := NewChat(envOf(append(mx, "BERITE_CHAT_ALERT_TOKEN", tok)...)); err != nil || c.alertsOn() {
		t.Errorf("a token and no alert room: alerts on %v (%v)", c.alertsOn(), err)
	}
	if c.outbound(true)[0].Feature != "Chat alerts and commands (Matrix)" {
		t.Errorf("outbound: %+v", c.outbound(true))
	}
}

// mxHostile are the alert payloads of the design's tests plus a way out of <code>, each a finding title.
func mxHostile() []string {
	return []string{chatHostile, "</code><img src=mxc://evil.test/x><a href=\"https://evil.test\">x</a>", "&amp; \"quoted\" 'single' <script>",
		"https://evil.test/in-code @room #lobby:evil.test @alice:berite.test", "**bold** [md](https://evil.test/md) ![i](mxc://evil.test/i)",
		strings.Repeat("ä<", 2500)}
}

// mxAlertMD builds an alert as chatAlert does (the same mdText calls), for the converter tests.
func mxAlertMD(public string, titles ...string) string {
	var b strings.Builder
	b.WriteString("[Berite scan 41] **6 new critical or high findings** in " + mdText("/scan/@room https://evil.test/asset", 120) + " at " + mdText("main|x", 60) +
		"\n\n| Severity | Finding | Where |\n|---|---|---|\n")
	for i, title := range titles {
		b.WriteString("| " + []string{"critical", "high (back)"}[i%2] + " | " + mdText(title, 120) + " | " + mdText("src/"+title+":12", 120) + " |\n")
	}
	b.WriteString("\nand 1 more.\n\n[Open scan 41 in Berite](" + public + "/app/#/scans/41)")
	return b.String()
}

// TestMatrixHTML: the HTML has fixed tags only, every scanned value inside <code> (escaped), one link (Berite's);
// the body has no scanned text; a link elsewhere stays text.
func TestMatrixHTML(t *testing.T) {
	public := "https://berite.example.org"
	md := mxAlertMD(public, mxHostile()...)
	h := matrixHTML(md, public)
	tags := regexp.MustCompile(`<[^>]*>`).FindAllString(h, -1)
	allowed := map[string]bool{"<b>": true, "</b>": true, "<br>": true, "<code>": true, "</code>": true, "<table>": true, "</table>": true, "<tr>": true,
		"</tr>": true, "<th>": true, "</th>": true, "<td>": true, "</td>": true, `<a href="https://berite.example.org/app/#/scans/41">`: true, "</a>": true}
	links := 0
	for _, tag := range tags {
		if !allowed[tag] {
			t.Errorf("tag %q in %s", tag, h)
		}
		if strings.HasPrefix(tag, "<a ") {
			links++
		}
	}
	if links != 1 || strings.Count(h, "<code>") != 14 || strings.Count(h, "<table>") != 1 || strings.Count(h, "<th>") != 3 || strings.Count(h, "<tr>") != 7 {
		t.Errorf("%d links, %d code, %d tables, %d th, %d tr:\n%s", links, strings.Count(h, "<code>"), strings.Count(h, "<table>"), strings.Count(h, "<th>"), strings.Count(h, "<tr>"), h)
	}
	// outside <code> only Berite's words are left
	outside := regexp.MustCompile(`(?s)<code>.*?</code>`).ReplaceAllString(h, "")
	for _, bad := range []string{"evil", "@room", "@alice", "#lobby", "mxc:", "script", "\u202e", "main"} {
		if strings.Contains(outside, bad) {
			t.Errorf("%q outside <code>: %s", bad, outside)
		}
	}
	if !strings.HasPrefix(h, "[Berite scan 41] <b>6 new critical or high findings</b> in <code>/scan/@room https://evil.test/asset</code> at <code>main|x</code><br><table><tr><th>Severity</th>") ||
		!strings.HasSuffix(h, "</table><br>and 1 more.<br><br><a href=\"https://berite.example.org/app/#/scans/41\">Open scan 41 in Berite</a>") ||
		!strings.Contains(h, "<td><code>&lt;/code&gt;&lt;img src=mxc://evil.test/x&gt;&lt;a href=&#34;https://evil.test&#34;&gt;x&lt;/a&gt;</code></td>") {
		t.Errorf("html:\n%s", h)
	}
	if len(h) > 16<<10 {
		t.Errorf("html is %d bytes", len(h))
	}
	body := matrixBody(md)
	if want := "[Berite scan 41] **6 new critical or high findings** in […] at […]\n\nand 1 more.\n\n[Open scan 41 in Berite](https://berite.example.org/app/#/scans/41)"; body != want {
		t.Errorf("body:\n%q\nwant\n%q", body, want)
	}
	// a link not under BERITE_PUBLIC_URL, or with no BERITE_PUBLIC_URL, stays text; an unclosed span hides the rest
	for _, c := range []struct{ md, public, want string }{
		{"see [x](https://evil.test/a) now", public, "see [x](https://evil.test/a) now"},
		{"[Open](https://berite.example.org.evil.test/a)", public, "[Open](https://berite.example.org.evil.test/a)"},
		{"[Open](https://berite.example.org/app)", "", "[Open](https://berite.example.org/app)"},
		{"a `b` <i>c **d", public, "a <code>b</code> &lt;i&gt;c <b>d</b>"},
		{"x `open <b>", public, "x `open &lt;b&gt;"},
	} {
		if got := matrixHTML(c.md, c.public); got != c.want {
			t.Errorf("matrixHTML(%q) = %q, want %q", c.md, got, c.want)
		}
	}
	if got := matrixBody("x `open <b> https://evil.test"); got != "x […]" {
		t.Errorf("body of an unclosed span: %q", got)
	}
}

// TestMatrixGate: which events of a listed room are commands (§3's table).
func TestMatrixGate(t *testing.T) {
	ev := func(typ, sender, msgtype, body string, age int64, rel string) mxEvent {
		var e mxEvent
		e.Type, e.Sender, e.EventID, e.Content.Msgtype, e.Content.Body, e.Content.RelatesTo.RelType = typ, sender, "$e1", msgtype, body, rel
		if age >= 0 {
			e.Unsigned.Age = &age
		}
		return e
	}
	bot := "@berite:example.org"
	for _, c := range []struct {
		name       string
		ev         mxEvent
		what, text string
	}{
		{"command", ev("m.room.message", "@alice:example.org", "m.text", "!berite scan team/app", 131, ""), "command", "scan team/app"},
		{"other case", ev("m.room.message", "@alice:example.org", "m.text", "!BeRiTe  status 12 ", 5, ""), "command", "status 12"},
		{"bare prefix", ev("m.room.message", "@alice:example.org", "m.text", "!berite", 5, ""), "command", ""},
		{"encrypted message, room not encrypted", ev("m.room.encrypted", "@carol:example.org", "", "", 5, ""), "", ""},
		{"encryption on", ev("m.room.encryption", "@carol:example.org", "", "", 5, ""), "encrypted", ""},
		{"user of another server", ev("m.room.message", "@eve:evil.example", "m.text", "!berite status 1", 5, ""), "", ""},
		{"same name, another server", ev("m.room.message", "@alice:evil.example", "m.text", "!berite help", 5, ""), "", ""},
		{"own event", ev("m.room.message", bot, "m.text", "!berite status 1", 5, ""), "", ""},
		{"notice", ev("m.room.message", "@other-bot:example.org", "m.notice", "!berite scan team/app", 5, ""), "", ""},
		{"edit", ev("m.room.message", "@alice:example.org", "m.text", "!berite scan team/app", 5, "m.replace"), "", ""},
		{"60,001 ms old", ev("m.room.message", "@alice:example.org", "m.text", "!berite scan team/app", 60001, ""), "old", ""},
		{"60,000 ms old", ev("m.room.message", "@alice:example.org", "m.text", "!berite help", 60000, ""), "command", "help"},
		{"no age", ev("m.room.message", "@alice:example.org", "m.text", "!berite help", -1, ""), "old", ""},
		{"no prefix", ev("m.room.message", "@alice:example.org", "m.text", "berite scan team/app", 5, ""), "", ""},
		{"prefix inside a word", ev("m.room.message", "@alice:example.org", "m.text", "!beritex scan", 5, ""), "", ""},
		{"prefix later", ev("m.room.message", "@alice:example.org", "m.text", "> quote\n!berite scan", 5, ""), "", ""},
		{"other type", ev("m.reaction", "@alice:example.org", "", "!berite help", 5, ""), "", ""},
		{"old chatter", ev("m.room.message", "@alice:example.org", "m.text", "hello", 99999, ""), "", ""},
	} {
		if what, text := mxGate(c.ev, bot); what != c.what || text != c.text {
			t.Errorf("%s: %q %q, want %q %q", c.name, what, text, c.what, c.text)
		}
	}
	if a, b := mxTxn("berite-reply-", "$e1"), mxTxn("berite-reply-", "$e2"); a == b || len(a) != len("berite-reply-")+32 || a != mxTxn("berite-reply-", "$e1") ||
		!regexp.MustCompile(`^berite-reply-[0-9a-f]{32}$`).MatchString(a) {
		t.Errorf("txn ids %q %q", a, b)
	}
}

// fakeHS is a homeserver stand-in: handlers by "METHOD path" (path after /_matrix/client/v3), every request logged.
type fakeHS struct {
	mu   sync.Mutex
	reqs []string
	sent []map[string]any // PUT send contents
	txns []string
	h    map[string]func(w http.ResponseWriter, r *http.Request)
}

func newFakeHS(t *testing.T, tok string) (*fakeHS, *httptest.Server) {
	f := &fakeHS{h: map[string]func(http.ResponseWriter, *http.Request){}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.EscapedPath(), "/_matrix/client/v3")
		key := r.Method + " " + p
		f.mu.Lock()
		f.reqs = append(f.reqs, key)
		f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(401)
			io.WriteString(w, `{"errcode":"M_UNKNOWN_TOKEN","error":"Unknown token `+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")+`"}`)
			return
		}
		if strings.Contains(p, "/send/m.room.message/") && r.Method == "PUT" {
			var c map[string]any
			json.NewDecoder(r.Body).Decode(&c)
			c["room"] = strings.Split(p, "/")[2] // the room, for the tests
			f.mu.Lock()
			f.sent, f.txns = append(f.sent, c), append(f.txns, p[strings.LastIndex(p, "/")+1:])
			f.mu.Unlock()
		}
		f.mu.Lock()
		var h func(http.ResponseWriter, *http.Request)
		best := -1
		for k, kh := range f.h { // the longest matching prefix
			if strings.HasPrefix(key, k) && len(k) > best {
				h, best = kh, len(k)
			}
		}
		f.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		w.WriteHeader(404)
		io.WriteString(w, `{"errcode":"M_NOT_FOUND","error":"Event not found."}`)
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

// snap is what was sent so far, and the txn ids.
func (f *fakeHS) snap() ([]map[string]any, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.sent...), append([]string(nil), f.txns...)
}

func (f *fakeHS) on(key string, h func(w http.ResponseWriter, r *http.Request)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.h[key] = h
}

func (f *fakeHS) count(prefix string) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.reqs {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

func answer(code int, body string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code); io.WriteString(w, body) }
}

// matrixService is a worker Service for the fake homeserver (no database).
func matrixService(t *testing.T, srv *httptest.Server, tok string) *Service {
	c, err := NewChat(envOf("BERITE_CHAT", "matrix", "BERITE_CHAT_URL", srv.URL, "BERITE_CHAT_ALERT_TOKEN", tok, "BERITE_CHAT_ALERT_CHANNEL", "!alerts:example.org"))
	if err != nil {
		t.Fatal(err)
	}
	c.client = srv.Client()
	c.client.Timeout = 10 * time.Second
	return &Service{Chat: c, ChatRoles: chatRoles, PublicURL: "https://berite.example.org"}
}

// TestMatrixClient: the alert's three calls (join, the encryption check, the send with the scan's txn id), each
// refusal's class (the token hidden), the one wait on a 429.
func TestMatrixClient(t *testing.T) {
	tok := mxFakeToken()
	f, srv := newFakeHS(t, tok)
	s := matrixService(t, srv, tok)
	f.on("POST /join/", answer(200, `{"room_id":"!alerts:example.org"}`))
	f.on("PUT /rooms/", answer(200, `{"event_id":"$x"}`))
	md := mxAlertMD(s.PublicURL, mxHostile()[0])
	if class, msg := s.matrixAlert(context.Background(), "berite-alert-41", md); class != "" {
		t.Fatalf("alert: %s %s", class, msg)
	}
	sent, txns := f.snap()
	if f.count("POST /join/%21alerts:example.org") != 1 || f.count("GET /rooms/%21alerts:example.org/state/m.room.encryption/") != 1 || len(sent) != 1 ||
		txns[0] != "berite-alert-41" {
		t.Fatalf("sent %v, txns %v", sent, txns)
	}
	c := sent[0]
	if c["msgtype"] != "m.notice" || c["format"] != "org.matrix.custom.html" || c["body"] != matrixBody(md) || c["formatted_body"] != matrixHTML(md, s.PublicURL) ||
		len(c["m.mentions"].(map[string]any)) != 0 || c["m.relates_to"] != nil || c["room"] != "%21alerts:example.org" {
		t.Errorf("content %v", c)
	}
	// encrypted alert room: nothing sent
	f.on("GET /rooms/", answer(200, `{"algorithm":"m.megolm.v1.aes-sha2"}`))
	if class, _ := s.matrixAlert(context.Background(), "berite-alert-42", md); class != "chat_encrypted" || f.count("PUT ") != 1 {
		t.Errorf("encrypted room: %s, %d sent", class, f.count("PUT "))
	}
	f.on("GET /rooms/", answer(404, `{"errcode":"M_NOT_FOUND"}`))
	f.on("POST /join/", answer(403, `{"errcode":"M_FORBIDDEN","error":"You are not invited to this room."}`))
	if class, msg := s.matrixAlert(context.Background(), "berite-alert-43", md); class != "chat_not_joined" || msg != "M_FORBIDDEN: You are not invited to this room." {
		t.Errorf("not invited: %s %q", class, msg)
	}
	f.on("POST /join/", answer(200, `{}`))
	wrong := *s
	wrong.Chat.AlertToken = mxFakeToken()
	if class, msg := wrong.matrixAlert(context.Background(), "berite-alert-44", md); class != "chat_auth" || strings.Contains(msg, wrong.Chat.AlertToken) || !strings.Contains(msg, "[redacted]") {
		t.Errorf("wrong token: %s %q", class, msg)
	}
	// 429: one wait when asked for at most 10 s, else the error
	n := 0
	f.on("GET /account/whoami", func(w http.ResponseWriter, r *http.Request) {
		if n++; n == 1 {
			answer(429, `{"errcode":"M_LIMIT_EXCEEDED","error":"Too Many Requests","retry_after_ms":50}`)(w, r)
			return
		}
		answer(200, `{"user_id":"@berite:example.org"}`)(w, r)
	})
	start := time.Now()
	if _, class, _ := s.mx(context.Background(), s.chatClient(), "GET", "/account/whoami", nil, nil); class != "" || n != 2 || time.Since(start) < 50*time.Millisecond {
		t.Errorf("429 then 200: %q after %d calls", class, n)
	}
	f.on("GET /account/whoami", answer(429, `{"errcode":"M_LIMIT_EXCEEDED","error":"Too Many Requests","retry_after_ms":20}`))
	if code, class, _ := s.mx(context.Background(), s.chatClient(), "GET", "/account/whoami", nil, nil); code != 429 || class != "chat_error" {
		t.Errorf("429 twice: %d %q", code, class)
	}
	before := f.count("GET /account/whoami")
	f.on("GET /account/whoami", answer(429, `{"errcode":"M_LIMIT_EXCEEDED","error":"Too Many Requests","retry_after_ms":235456}`))
	if _, class, msg := s.mx(context.Background(), s.chatClient(), "GET", "/account/whoami", nil, nil); class != "chat_error" || f.count("GET /account/whoami") != before+1 ||
		msg != "M_LIMIT_EXCEEDED: Too Many Requests" {
		t.Errorf("429 for 4 min: %q %q, %d calls", class, msg, f.count("GET /account/whoami")-before)
	}
}

// TestMatrixSyncCap: a /sync answer with more than mxMax events in one list or rooms in one map, or an oversized
// sync position, is refused as chat_error before it is built; a filter-sized answer is read (then the position can't
// be stored: no database).
func TestMatrixSyncCap(t *testing.T) {
	tok := mxFakeToken()
	f, srv := newFakeHS(t, tok)
	s := matrixService(t, srv, tok)
	s.Chat.Channels = []string{"!r:example.org"}
	pool, err := pgxpool.New(context.Background(), "postgres://x@127.0.0.1:1/x?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	s.Pool = pool
	f.on("GET /account/whoami", answer(200, `{"user_id":"@berite:example.org"}`))
	f.on("POST /join/", answer(200, `{}`))
	events := func(n int) string { return strings.TrimSuffix(strings.Repeat("{},", n), ",") }
	rooms := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `"!%d:example.org":{},`, i)
		}
		return strings.TrimSuffix(b.String(), ",")
	}
	for _, c := range []struct {
		name, body string
		synced     bool
		msg        string
	}{
		{"20 events", `{"next_batch":"s1","rooms":{"join":{"!r:example.org":{"timeline":{"events":[` + events(20) + `]}}}}}`, true, "storing the sync position"},
		{"101 events", `{"next_batch":"s1","rooms":{"join":{"!r:example.org":{"timeline":{"events":[` + events(mxMax+1) + `]}}}}}`, false, "over 100 items"},
		{"101 state events", `{"next_batch":"s1","rooms":{"join":{"!r:example.org":{"state":{"events":[` + events(mxMax+1) + `]}}}}}`, false, "over 100 items"},
		{"101 joined rooms", `{"next_batch":"s1","rooms":{"join":{` + rooms(mxMax+1) + `}}}`, false, "over 100 items"},
		{"101 left rooms", `{"next_batch":"s1","rooms":{"leave":{` + rooms(mxMax+1) + `}}}`, false, "over 100 items"},
		{"long position", `{"next_batch":"` + strings.Repeat("s", 1025) + `"}`, false, "sync position is over 1 KiB"},
	} {
		f.on("GET /sync", answer(200, c.body))
		synced, class, msg := (&mxSync{s: s, cl: s.chatClient(), told: map[string]bool{}}).listen(context.Background())
		if synced != c.synced || class != "chat_error" || !strings.Contains(msg, c.msg) {
			t.Errorf("%s: synced %v, %s %q", c.name, synced, class, msg)
		}
	}
}
