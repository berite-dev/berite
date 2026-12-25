package scan

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/queue"
)

// synapseImage is Synapse 1.167.1 (AGPL-3.0), pinned by digest and never pulled here (without it the test skips).
const synapseImage = "ghcr.io/element-hq/synapse@sha256:51cd87504ab4e6816d5587f2c75f5a3f7da3af348fa74feaf5003c01906e0d2e"

// TestMatrixE2E: alerts and commands against a real Synapse (SQLite, federation off) on a fresh internal docker
// network (no internet, no published port), as matrix.berite.test, serving TLS itself with a leaf from a throwaway CA.
// Seeded over REST only: alice (in BERITE_CHAT_USERS), mallory and the bot by the shared-secret registration; alice's
// rooms alerts, ops (listed), other. Berite's worker talks to it as in production: its settings, the real
// git-api-proxy (feedback role), BERITE_CHAT_CA_FILE. Checked: one alert event for a scan with every hostile payload,
// as a notice with one link (Berite's) and no scanned text in its body, no notification for alice, no preview fetch
// (a control message does notify and a control preview is fetched); the job run twice posts once; no alert for a PR
// scan or a scan with nothing new; commands through the sync loop (alice's scan queued once and answered as a reply,
// mallory refused, mallory's status, nothing from an unlisted room); a command typed while the loop was down over
// 60 s is skipped; an encrypted message gets one reply and chat_encrypted, an encrypted alert room gets nothing; a
// wrong token is chat_auth. The proxy CONNECTs only to matrix.berite.test:8443; no token is in a log line or DB row.
// Needs DATABASE_URL, the Docker socket, the pinned image, the git-proxy image compose.yaml names. About 3 min.
func TestMatrixE2E(t *testing.T) {
	c := newChatRun(t, "matrix", "Synapse", "matrix.berite.test", 8443, func(s *Service) http.HandlerFunc { return s.ChatInfo }, synapseImage)
	f := c.forgeRun
	data := filepath.Join(f.tmp, "synapse")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	rand.Read(seed)
	secret := randHex(16)
	cfg := fmt.Sprintf(`server_name: berite.test
pid_file: /data/homeserver.pid
listeners:
  - {port: 8443, type: http, tls: true, resources: [{names: [client], compress: false}]}
tls_certificate_path: /tls/leaf.pem
tls_private_key_path: /tls/leaf.key
database: {name: sqlite3, args: {database: /data/homeserver.db}}
media_store_path: /data/media_store
signing_key_path: /data/signing.key
report_stats: false
registration_shared_secret: %q
macaroon_secret_key: %q
form_secret: %q
enable_registration: false
trusted_key_servers: []
federation_domain_whitelist: []
suppress_key_server_warning: true
presence: {enabled: false}
url_preview_enabled: true
url_preview_ip_range_blacklist: ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', '::1/128', 'fe80::/10', 'fc00::/7']
url_preview_ip_range_whitelist: ['%s/32']
rc_message: {per_second: 100, burst_count: 200}
rc_registration: {per_second: 100, burst_count: 100}
rc_joins: {local: {per_second: 100, burst_count: 100}}
rc_invites: {per_room: {per_second: 100, burst_count: 100}, per_user: {per_second: 100, burst_count: 100}}
`, secret, randHex(16), randHex(16), c.relayIP)
	for name, b := range map[string]string{"homeserver.yaml": cfg, "signing.key": "ed25519 a_test " + base64.RawStdEncoding.EncodeToString(seed) + "\n"} {
		if err := os.WriteFile(filepath.Join(data, name), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ip := f.container(f.name, map[string]any{"Image": synapseImage, "User": fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "WorkingDir": "/data",
		"Entrypoint":       []string{"python", "-m", "synapse.app.homeserver", "--config-path", "/data/homeserver.yaml"},
		"HostConfig":       map[string]any{"NetworkMode": f.network, "Memory": 1 << 30, "MemorySwap": 1 << 30, "Binds": []string{data + ":/data", c.tlsDir + ":/tls:ro"}},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{f.network: map[string]any{"Aliases": []string{c.host}}}}})
	c.peak(f.name)
	hc, base := c.client(ip, 8443)
	// hs calls Synapse directly (not through Berite's proxy) as tok and returns the status
	hs := func(tok, method, path string, in, out any) int {
		t.Helper()
		var body io.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			body = bytes.NewReader(b)
		}
		r, _ := http.NewRequestWithContext(f.ctx, method, base+path, body)
		r.Header.Set("Content-Type", "application/json")
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := hc.Do(r)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if out != nil {
			json.Unmarshal(b, out)
		}
		return resp.StatusCode
	}
	for hs("", "GET", "/_matrix/client/versions", nil, nil) != 200 {
		if time.Since(c.start) > 3*time.Minute {
			t.Fatalf("Synapse not up after 3 min:\n%s", f.logTail(f.name))
		}
		time.Sleep(time.Second)
	}
	t.Logf("Synapse answered after %s", time.Since(c.start).Round(time.Second))

	// seed: users by the shared secret, alice's rooms
	pw := randHex(12)
	register := func(name string) (id, tok string) {
		var n struct{ Nonce string }
		hs("", "GET", "/_synapse/admin/v1/register", nil, &n)
		mac := hmac.New(sha1.New, []byte(secret))
		mac.Write([]byte(n.Nonce + "\x00" + name + "\x00" + pw + "\x00notadmin"))
		var r struct {
			UserID      string `json:"user_id"`
			AccessToken string `json:"access_token"`
		}
		if code := hs("", "POST", "/_synapse/admin/v1/register", map[string]any{"nonce": n.Nonce, "username": name, "password": pw, "admin": false,
			"mac": hex.EncodeToString(mac.Sum(nil))}, &r); code != 200 || r.AccessToken == "" {
			t.Fatalf("register %s: %d\n%s", name, code, f.logTail(f.name))
		}
		return r.UserID, r.AccessToken
	}
	alice, aliceTok := register("alice")
	mallory, malloryTok := register("mallory")
	bot, botTok := register("berite")
	room := func(name string, invite ...string) string {
		var r struct {
			RoomID string `json:"room_id"`
		}
		if code := hs(aliceTok, "POST", "/_matrix/client/v3/createRoom", map[string]any{"name": name, "preset": "private_chat", "invite": invite}, &r); code != 200 {
			t.Fatalf("createRoom %s: %d", name, code)
		}
		return r.RoomID
	}
	alerts, ops, other, encAlerts := room("alerts", bot, mallory), room("ops", bot, mallory), room("other", bot), room("enc-alerts", bot)
	for _, r := range []string{alerts, ops} {
		hs(malloryTok, "POST", "/_matrix/client/v3/join/"+url.PathEscape(r), map[string]any{}, nil)
	}
	hs(botTok, "POST", "/_matrix/client/v3/join/"+url.PathEscape(other), map[string]any{}, nil) // a room the bot is in but isn't listed
	hs(aliceTok, "PUT", "/_matrix/client/v3/rooms/"+url.PathEscape(encAlerts)+"/state/m.room.encryption/", map[string]any{"algorithm": "m.megolm.v1.aes-sha2"}, nil)
	n := 0
	send := func(tok, r, typ string, content map[string]any) string {
		t.Helper()
		n++
		var ev struct {
			EventID string `json:"event_id"`
		}
		if code := hs(tok, "PUT", "/_matrix/client/v3/rooms/"+url.PathEscape(r)+"/send/"+typ+"/t"+strconv.Itoa(n), content, &ev); code != 200 {
			t.Fatalf("send to %s: %d", r, code)
		}
		return ev.EventID
	}
	text := func(tok, r, body string) string {
		return send(tok, r, "m.room.message", map[string]any{"msgtype": "m.text", "body": body})
	}
	type event struct {
		Type, Sender string
		EventID      string `json:"event_id"`
		Content      map[string]any
	}
	fromBot := func(r string) (out []event) {
		var m struct{ Chunk []event }
		hs(aliceTok, "GET", "/_matrix/client/v3/rooms/"+url.PathEscape(r)+"/messages?dir=b&limit=100", nil, &m)
		for _, e := range m.Chunk {
			if e.Sender == bot && e.Type == "m.room.message" {
				out = append(out, e)
			}
		}
		return out
	}
	replyTo := func(r, eventID string) *event {
		for _, e := range fromBot(r) {
			if rel, _ := e.Content["m.relates_to"].(map[string]any); rel != nil {
				if irt, _ := rel["m.in_reply_to"].(map[string]any); irt != nil && irt["event_id"] == eventID {
					return &e
				}
			}
		}
		return nil
	}
	waitReply := func(r, eventID string) *event {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
			if e := replyTo(r, eventID); e != nil {
				return e
			}
		}
		t.Fatalf("no reply to %s:\n%s", eventID, c.logs.String())
		return nil
	}
	polls := 0
	unread := func() [2]float64 {
		var s struct {
			Rooms struct {
				Join map[string]struct {
					Unread struct {
						N float64 `json:"notification_count"`
						H float64 `json:"highlight_count"`
					} `json:"unread_notifications"`
				}
			}
		}
		// Synapse caches a sync answer per request for 2 min: a new filter each time
		polls++
		hs(aliceTok, "GET", "/_matrix/client/v3/sync?timeout=0&filter="+url.QueryEscape(fmt.Sprintf(`{"presence":{"not_types":["berite.%d"]}}`, polls)), nil, &s)
		u := s.Rooms.Join[alerts].Unread
		return [2]float64{u.N, u.H}
	}
	t.Logf("seeded after %s", time.Since(c.start).Round(time.Second))

	// Berite's worker: the bot's token through the proxy; the api: the lists, for GET /v1/chat
	chatURL := "https://" + c.hostPort
	proxy, proxyName := f.proxy("feedback", "BERITE_CHAT_URL="+chatURL)
	env := []string{"BERITE_CHAT", "matrix", "BERITE_CHAT_URL", chatURL, "BERITE_CHAT_ALERT_TOKEN", botTok, "BERITE_CHAT_ALERT_CHANNEL", alerts,
		"BERITE_CHAT_CA_FILE", c.caFile, "BERITE_CHAT_CHANNELS", ops, "BERITE_CHAT_USERS", alice}
	worker := c.worker(envOf(env...), proxy)
	if err := worker.ReportChat(f.ctx); err != nil {
		t.Fatal(err)
	}
	api := c.setAPI(envOf("BERITE_CHAT", "matrix", "BERITE_CHAT_URL", chatURL, "BERITE_CHAT_CHANNELS", ops, "BERITE_CHAT_USERS", alice))

	// 1. the alert: one notice, one link (Berite's), no scanned text in body, no notification, no preview fetch
	before := unread()
	sc, payload := c.alertScan(worker)
	for range 2 { // 2. the job run twice posts once
		if err := worker.RunChatAlert(f.ctx, payload); err != nil {
			t.Fatalf("alert: %v\nproxy:\n%s", err, f.logTail(proxyName))
		}
	}
	c.stateIs("sent", "")
	got := fromBot(alerts)
	if len(got) != 1 {
		t.Fatalf("alerts room: %d events from the bot: %v", len(got), got)
	}
	a := got[0].Content
	fb, _ := a["formatted_body"].(string)
	body, _ := a["body"].(string)
	links := regexp.MustCompile(`<a href="([^"]*)"`).FindAllStringSubmatch(fb, -1)
	if a["msgtype"] != "m.notice" || a["format"] != "org.matrix.custom.html" || len(links) != 1 || links[0][1] != fmt.Sprintf("https://berite.example.org/app/#/scans/%d", sc) ||
		strings.Contains(fb, "<img") || !strings.HasPrefix(body, fmt.Sprintf("[Berite scan %d] **5 new critical or high findings** in […]", sc)) ||
		strings.Contains(body, c.relayIP) || strings.Contains(body, "@") || !strings.Contains(fb, "<td><code>rule-1: @channel @all @here @alice @mallory</code></td>") ||
		!strings.Contains(fb, "&lt;img src=http://"+c.relayIP) {
		t.Errorf("alert:\nbody %q\nformatted_body %q", body, fb)
	}
	for _, l := range links {
		var p map[string]any
		hs(aliceTok, "GET", "/_matrix/client/v1/media/preview_url?url="+url.QueryEscape(l[1]), nil, &p)
	}
	time.Sleep(3 * time.Second)
	if after, fetched := unread(), c.fetches(); after != before || len(fetched) != 0 {
		t.Errorf("after the alert: alice's unread %v → %v; fetched %v", before, after, fetched)
	}
	// the controls: a mention from mallory notifies alice, a preview of the probe is fetched
	send(malloryTok, alerts, "m.room.message", map[string]any{"msgtype": "m.text", "body": "control " + alice, "m.mentions": map[string]any{"user_ids": []string{alice}}})
	hs(aliceTok, "GET", "/_matrix/client/v1/media/preview_url?url="+url.QueryEscape(c.fetchURL+"/control-link"), nil, nil)
	// Synapse counts unread notifications in the background: wait for the count too
	for deadline := time.Now().Add(30 * time.Second); (len(c.fetches()) == 0 || unread() == before) && time.Now().Before(deadline); time.Sleep(time.Second) {
	}
	if after, fetched := unread(), c.fetches(); after[0] != before[0]+1 || after[1] != before[1]+1 || len(fetched) == 0 || !strings.Contains(fetched[0], "/control-link") {
		t.Errorf("controls: alice's unread %v → %v; fetched %v", before, after, fetched)
	}

	// 3. no alert for a PR scan or a scan with nothing new
	c.noAlert(worker)

	// 4. commands through the sync loop
	repo := "https://github.com/" + f.owner + "/app"
	repoID := f.register(repo)
	f.register("https://github.com/" + f.owner + "/lib")
	heads := func(name string) (n int) {
		f.s.Pool.QueryRow(f.ctx, `SELECT count(*) FROM scan WHERE path = $1 AND ref = 'HEAD'`, "https://github.com/"+f.owner+"/"+name).Scan(&n)
		return n
	}
	resetLimit := func() {
		chatLimit.mu.Lock()
		chatLimit.users = map[string]*chatUse{}
		chatLimit.mu.Unlock()
	}
	listen := func(w *Service) func() {
		ctx, cancel := context.WithCancel(f.ctx)
		done := make(chan struct{})
		go func() { w.RunMatrixSync(ctx); close(done) }()
		return func() { cancel(); <-done }
	}
	syncAt := func() (at time.Time, class string) {
		var cl *string
		f.s.Pool.QueryRow(f.ctx, `SELECT coalesce(sync_at, 'epoch'), sync_error FROM chat_state WHERE id = 1`).Scan(&at, &cl)
		return at, deref(cl)
	}
	waitSync := func(after time.Time) {
		t.Helper()
		for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			if at, _ := syncAt(); at.After(after) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("no sync after %s:\n%s", after, c.logs.String())
			}
		}
	}
	start := time.Now()
	stop := listen(worker)
	waitSync(start)
	ev := text(aliceTok, ops, "!berite scan "+f.owner+"/app")
	r := waitReply(ops, ev)
	m := regexp.MustCompile(`^Scan (\d+) of \[…\] queued\.`).FindStringSubmatch(fmt.Sprint(r.Content["body"]))
	if m == nil || heads("app") != 1 || r.Content["msgtype"] != "m.notice" || !strings.Contains(fmt.Sprint(r.Content["formatted_body"]), "<code>"+repo+"</code>") {
		t.Fatalf("alice's scan: %v, %d HEAD scans", r.Content, heads("app"))
	}
	resetLimit()
	for _, x := range []struct{ name, tok, room, command, want string }{
		{"alice again", aliceTok, ops, "!berite scan " + f.owner + "/app", "Scan " + m[1] + " of […] is already queued."},
		{"mallory scans", malloryTok, ops, "!berite scan " + f.owner + "/app", "Only the users in BERITE_CHAT_USERS may start scans."},
		{"mallory's status", malloryTok, ops, "!BERITE status " + m[1], "**Scan " + m[1] + "** of […] at […]: queued\nOpen: critical 0"},
	} {
		if got := fmt.Sprint(waitReply(x.room, text(x.tok, x.room, x.command)).Content["body"]); !strings.HasPrefix(got, x.want) {
			t.Errorf("%s: %q, want %q…", x.name, got, x.want)
		}
	}
	otherEv := text(aliceTok, other, "!berite scan "+f.owner+"/lib")
	waitReply(ops, text(aliceTok, ops, "!berite help")) // the loop is past the unlisted room's command
	if replyTo(other, otherEv) != nil || heads("lib") != 0 || heads("app") != 1 || f.s.Pool.QueryRow(f.ctx, `SELECT 1 FROM repo WHERE id = $1`, repoID).Scan(new(int)) != nil {
		t.Errorf("unlisted room: reply %v, %d lib and %d app HEAD scans", replyTo(other, otherEv), heads("lib"), heads("app"))
	}

	// 5. a command typed while the loop was down, over 60 s ago: skipped with a log line
	stop()
	oldEv := text(aliceTok, ops, "!berite scan "+f.owner+"/lib")
	time.Sleep(61 * time.Second)
	start = time.Now()
	stop = listen(worker)
	waitSync(start)
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(c.logs.String(), "event="+oldEv) && time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
	}
	if !strings.Contains(c.logs.String(), "matrix command skipped: older than 60 s, typed while Berite wasn't listening\" room="+ops+" event="+oldEv) ||
		replyTo(ops, oldEv) != nil || heads("lib") != 0 {
		t.Errorf("the old command: reply %v, %d lib HEAD scans\n%s", replyTo(ops, oldEv), heads("lib"), c.logs.String())
	}

	// 6. a listed room turns encryption on: one reply, chat_encrypted; an encrypted message before that changes
	// nothing; an encrypted alert room gets nothing
	enc := map[string]any{"algorithm": "m.megolm.v1.aes-sha2", "ciphertext": "AwgA", "device_id": "X", "sender_key": "x", "session_id": "x"}
	send(aliceTok, ops, "m.room.encrypted", enc)
	hs(aliceTok, "PUT", "/_matrix/client/v3/rooms/"+url.PathEscape(ops)+"/state/m.room.encryption/", map[string]any{"algorithm": "m.megolm.v1.aes-sha2"}, nil)
	send(aliceTok, ops, "m.room.encrypted", enc)
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		if _, class := syncAt(); class == "chat_encrypted" {
			break
		}
	}
	told := 0
	for _, e := range fromBot(ops) {
		if e.Content["body"] == "This room is encrypted, so Berite can't read commands here. Use an unencrypted room." {
			told++
		}
	}
	if _, class := syncAt(); class != "chat_encrypted" || told != 1 {
		t.Errorf("encrypted message: sync_error %q, %d replies", class, told)
	}
	info := func() map[string]any {
		_, b := req(api.ChatInfo, "GET", "/v1/chat", "", nil)
		var m map[string]any
		json.Unmarshal(b, &m)
		return m
	}
	if m := info(); m["server"] != "matrix" || m["alerts"].(map[string]any)["on"] != true || m["commands"].(map[string]any)["on"] != true ||
		m["sync"].(map[string]any)["error"] != "chat_encrypted" || m["sync"].(map[string]any)["at"] == nil {
		t.Errorf("GET /v1/chat: %v", m)
	}
	stop()
	encWorker := *worker
	encWorker.Chat.AlertChannel = encAlerts
	if err := encWorker.RunChatAlert(f.ctx, payload); !errors.Is(err, queue.ErrNoRetry) || len(fromBot(encAlerts)) != 0 {
		t.Errorf("encrypted alert room: %v, %d events", err, len(fromBot(encAlerts)))
	}
	c.stateIs("failed", "chat_encrypted")

	// 7. a wrong token: chat_auth for alerts and the loop, not retried, the token hidden
	wrong := *worker
	wrong.Chat.AlertToken = "syt_" + randHex(8) + "_" + randHex(10)
	if err := wrong.RunChatAlert(f.ctx, payload); !errors.Is(err, queue.ErrNoRetry) {
		t.Errorf("wrong token: %v", err)
	}
	c.stateIs("failed", "chat_auth")
	stop = listen(&wrong)
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if _, class := syncAt(); class == "chat_auth" {
			break
		}
	}
	stop()
	if _, class := syncAt(); class != "chat_auth" {
		t.Errorf("the loop with a wrong token: %q", class)
	}
	c.checkPath(proxyName, botTok, wrong.Chat.AlertToken)
}
