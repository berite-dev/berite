package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/queue"
)

// TestZulipE2E: alerts and commands against a real Zulip Server (docker-zulip 13.5-0, with its PostgreSQL, RabbitMQ,
// Redis and memcached) on a fresh internal docker network (no internet, no published port), as zulip.berite.test with
// CERTIFICATES=manual and a leaf from a throwaway CA. Seeded with manage.py (realm, admin, alice, mallory) and REST
// (streams alerts, ops and other; an incoming-webhook bot; an outgoing-webhook bot "Berite" that posts to Berite's
// hook through the relay, which Zulip's proxy may reach). Alerts go as in production through the real git-api-proxy
// with BERITE_CHAT_CA_FILE. Checked: exactly one message for a scan with every §3 payload, no mention flag for alice
// or mallory, exactly one link (Berite's) and no image (a raw @**all** from the same bot, the control, does mention);
// no alert for a PR scan or a scan with nothing new; a wrong key fails chat_auth, an unknown stream chat_rejected;
// commands through the real server (scan by a listed user, queued once; mallory refused; status for anyone in ops,
// hostile input echoed inert; another stream refused; direct messages from listed users only). Zulip signs nothing:
// a forged sender_id with the right token is accepted, which the test asserts (the documented limit); a replayed
// request queues nothing. The proxy CONNECTs only to zulip.berite.test:443; no token is in a log line or DB row.
// Same needs as TestMattermostE2E; Zulip takes about 4 GiB and two to three minutes to start.
func TestZulipE2E(t *testing.T) {
	c := newChatRun(t, "zulip", "Zulip", "zulip.berite.test", 443, func(s *Service) http.HandlerFunc { return s.ZulipHook },
		zulipImage, zulipPostgres, zulipMemcached, zulipRabbitMQ, zulipRedis)
	f := c.forgeRun
	pw := map[string]string{}
	for _, k := range []string{"postgres_password", "memcached_password", "rabbitmq_password", "redis_password", "secret_key"} {
		pw[k] = randHex(24)
	}
	side := func(alias, image string, env []string, cmd ...string) {
		cfg := map[string]any{"Image": image, "Env": env, "HostConfig": map[string]any{"NetworkMode": f.network, "Memory": 512 << 20},
			"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{f.network: map[string]any{"Aliases": []string{alias}}}}}
		if len(cmd) > 0 {
			cfg["Cmd"] = cmd
		}
		f.container(f.name+"-"+alias, cfg)
	}
	// as docker-zulip's compose file at 13.5-0 runs them, the passwords from env instead of secret files
	side("database", zulipPostgres, []string{"POSTGRES_DB=zulip", "POSTGRES_USER=zulip", "POSTGRES_PASSWORD=" + pw["postgres_password"]})
	side("memcached", zulipMemcached, []string{"PW=" + pw["memcached_password"], "SASL_CONF_PATH=/home/memcache/memcached.conf", "MEMCACHED_SASL_PWDB=/home/memcache/memcached-sasl-db"},
		"sh", "-euc", `echo 'mech_list: plain' > "$SASL_CONF_PATH"; echo "zulip@$HOSTNAME:$PW" > "$MEMCACHED_SASL_PWDB"; echo "zulip@localhost:$PW" >> "$MEMCACHED_SASL_PWDB"; exec memcached -S`)
	side("rabbitmq", zulipRabbitMQ, []string{"RABBITMQ_DEFAULT_USER=zulip", "RABBITMQ_DEFAULT_PASS=" + pw["rabbitmq_password"]},
		"sh", "-euc", `echo 'default_user = $(RABBITMQ_DEFAULT_USER)' >> /etc/rabbitmq/rabbitmq.conf; echo 'default_pass = $(RABBITMQ_DEFAULT_PASS)' >> /etc/rabbitmq/rabbitmq.conf; exec docker-entrypoint.sh rabbitmq-server`)
	side("redis", zulipRedis, []string{"PW=" + pw["redis_password"]}, "sh", "-euc", `exec docker-entrypoint.sh --requirepass "$PW"`)
	certs := c.tlsDir + "/zulip"
	if err := os.MkdirAll(certs, 0o755); err != nil {
		t.Fatal(err)
	}
	ca, _ := os.ReadFile(c.caFile)
	os.WriteFile(certs+"/zulip.key", c.keyPEM, 0o644)
	os.WriteFile(certs+"/zulip.combined-chain.crt", append(append([]byte{}, c.leafPEM...), ca...), 0o644)
	env := []string{"SETTING_REMOTE_POSTGRES_HOST=database", "SETTING_MEMCACHED_LOCATION=memcached:11211", "SETTING_RABBITMQ_HOST=rabbitmq",
		"SETTING_REDIS_HOST=redis", "SETTING_EXTERNAL_HOST=" + c.host, "SETTING_ZULIP_ADMINISTRATOR=admin@example.test", "CERTIFICATES=manual",
		"SETTING_ZULIP_SERVICE_PUSH_NOTIFICATIONS=False", "SETTING_ZULIP_SERVICE_SUBMIT_USAGE_STATISTICS=False",
		"CONFIG_http_proxy__allow_addresses=" + c.relayIP} // its outgoing webhooks may reach the relay; an empty CONFIG_ value kills 13.5-0's entrypoint
	for k, v := range pw {
		env = append(env, "SECRETS_"+k+"="+v)
	}
	ip := f.container(f.name, map[string]any{"Image": zulipImage, "Env": env,
		"HostConfig":       map[string]any{"NetworkMode": f.network, "Memory": 4 << 30, "MemorySwap": 4 << 30, "Binds": []string{certs + ":/data/certs/manual:ro"}},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{f.network: map[string]any{"Aliases": []string{c.host}}}}})
	c.peak(f.name)
	hc, base := c.client(ip, 443)
	// zu calls the API as email:key (Basic); form values, a JSON answer into out; any non-2xx fails unless want says so
	zu := func(email, key, method, path string, form url.Values, out any, want ...int) int {
		t.Helper()
		r, _ := http.NewRequestWithContext(f.ctx, method, base+path, strings.NewReader(form.Encode()))
		r.Host = c.host // Zulip finds the realm by the Host header
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if email != "" {
			r.SetBasicAuth(email, key)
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
		if resp.StatusCode/100 != 2 && !slices.Contains(want, resp.StatusCode) {
			t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
		}
		return resp.StatusCode
	}
	for zu("", "", "GET", "/api/v1/server_settings", nil, nil, 0, 502, 503, 404) != 200 {
		var st struct{ State struct{ Running bool } }
		if dockerGet(f.ctx, "/containers/"+f.name+"/json", &st); !st.State.Running || time.Since(c.start) > 8*time.Minute {
			t.Fatalf("Zulip not up after %s:\n%s", time.Since(c.start).Round(time.Second), f.logTail(f.name))
		}
		time.Sleep(3 * time.Second)
	}
	t.Logf("Zulip answered after %s", time.Since(c.start).Round(time.Second))

	// seed: the realm and its users (manage.py), keys, streams, the two bots
	upw := "Aa1!" + randHex(12)
	if code, out := c.execCode(f.name, []string{"PW=" + upw}, "sh", "-ec", `printf %s "$PW" > /tmp/pw && chown zulip /tmp/pw && cd /home/zulip/deployments/current &&
		su zulip -c "./manage.py create_realm 'Berite e2e' admin@example.test Admin --string-id '' --password-file /tmp/pw --automated" &&
		su zulip -c "./manage.py create_user -r '' --password-file /tmp/pw --automated alice@example.test Alice" &&
		su zulip -c "./manage.py create_user -r '' --password-file /tmp/pw --automated mallory@example.test Mallory" && rm /tmp/pw`); code != 0 {
		t.Fatalf("seed: %d %s", code, out)
	}
	type user struct {
		email, key string
		id         int64
	}
	users := map[string]*user{}
	for _, n := range []string{"admin", "alice", "mallory"} {
		var r struct {
			APIKey string `json:"api_key"`
			UserID int64  `json:"user_id"`
		}
		zu("", "", "POST", "/api/v1/fetch_api_key", url.Values{"username": {n + "@example.test"}, "password": {upw}}, &r)
		users[n] = &user{n + "@example.test", r.APIKey, r.UserID}
	}
	admin, alice, mallory := users["admin"], users["alice"], users["mallory"]
	streams := map[string]int64{}
	for _, s := range []string{"alerts", "ops", "other"} {
		zu(admin.email, admin.key, "POST", "/api/v1/users/me/subscriptions", url.Values{"subscriptions": {`[{"name":"` + s + `"}]`},
			"principals": {fmt.Sprintf("[%d,%d,%d]", admin.id, alice.id, mallory.id)}}, nil)
		var r struct {
			StreamID int64 `json:"stream_id"`
		}
		zu(admin.email, admin.key, "GET", "/api/v1/get_stream_id?stream="+s, nil, &r)
		streams[s] = r.StreamID
	}
	var in, out struct {
		APIKey string `json:"api_key"`
		UserID int64  `json:"user_id"`
	}
	zu(admin.email, admin.key, "POST", "/api/v1/bots", url.Values{"full_name": {"Berite alerts"}, "short_name": {"berite-alerts"}, "bot_type": {"2"}}, &in)
	zu(admin.email, admin.key, "POST", "/api/v1/bots", url.Values{"full_name": {"Berite"}, "short_name": {"berite"}, "bot_type": {"3"},
		"payload_url": {strconv.Quote(c.hookURL)}, "interface_type": {"1"}}, &out)
	var reg struct {
		RealmBots []struct {
			UserID   int64 `json:"user_id"`
			Services []struct{ Token string }
		} `json:"realm_bots"`
	}
	zu(admin.email, admin.key, "POST", "/api/v1/register", url.Values{"fetch_event_types": {`["realm_bot"]`}}, &reg)
	var cmdToken string
	for _, b := range reg.RealmBots {
		if b.UserID == out.UserID && len(b.Services) == 1 {
			cmdToken = b.Services[0].Token
		}
	}
	var bot struct { // the incoming bot's login email (an admin sees it; email may be a stand-in)
		User struct {
			DeliveryEmail string `json:"delivery_email"`
		}
	}
	zu(admin.email, admin.key, "GET", "/api/v1/users/"+strconv.FormatInt(in.UserID, 10), nil, &bot)
	inEmail := bot.User.DeliveryEmail
	if inEmail == "" || cmdToken == "" {
		t.Fatalf("bots: no email or no outgoing token (%d bots)", len(reg.RealmBots))
	}
	t.Logf("seeded after %s", time.Since(c.start).Round(time.Second))

	// Berite
	chatURL := "https://" + c.host
	proxy, proxyName := f.proxy("feedback", "BERITE_CHAT_URL="+chatURL)
	wenv := []string{"BERITE_CHAT", "zulip", "BERITE_CHAT_URL", chatURL, "BERITE_CHAT_ALERT_TOKEN", in.APIKey, "BERITE_CHAT_ALERT_BOT", inEmail,
		"BERITE_CHAT_ALERT_CHANNEL", "alerts", "BERITE_CHAT_CA_FILE", c.caFile}
	worker := c.worker(envOf(wenv...), proxy)
	api := c.setAPI(envOf("BERITE_CHAT", "zulip", "BERITE_CHAT_URL", chatURL, "BERITE_CHAT_COMMAND_TOKEN", cmdToken,
		"BERITE_CHAT_CHANNELS", strconv.FormatInt(streams["ops"], 10), "BERITE_CHAT_USERS", strconv.FormatInt(alice.id, 10)))
	type message struct {
		ID       int64
		SenderID int64 `json:"sender_id"`
		Content  string
		Flags    []string
	}
	// messages are the last 50 of a stream (or of u's direct messages, stream ""), as u reads them; raw = Markdown
	messages := func(u *user, stream string, raw bool) []message {
		narrow := `[{"operator":"stream","operand":"` + stream + `"}]`
		if stream == "" {
			narrow = `[{"operator":"is","operand":"dm"}]`
		}
		var r struct{ Messages []message }
		zu(u.email, u.key, "GET", "/api/v1/messages?anchor=newest&num_before=50&num_after=0&apply_markdown="+strconv.FormatBool(!raw)+"&narrow="+url.QueryEscape(narrow), nil, &r)
		return r.Messages
	}
	flagged := func(u *user, after int64) (n int) {
		for _, m := range messages(u, "alerts", false) {
			if m.ID > after && slices.ContainsFunc(m.Flags, func(f string) bool { return strings.Contains(f, "mentioned") }) {
				n++
			}
		}
		return n
	}

	// 1. the alert: one message, no mention, one link (Berite's), no image, no fetch
	sc, payload := c.alertScan(worker)
	if err := worker.RunChatAlert(f.ctx, payload); err != nil {
		t.Fatalf("alert: %v\nproxy:\n%s", err, f.logTail(proxyName))
	}
	c.stateIs("sent", "")
	var alert []message
	for _, m := range messages(admin, "alerts", true) {
		if m.SenderID == in.UserID {
			alert = append(alert, m)
		}
	}
	if len(alert) != 1 || !strings.HasPrefix(alert[0].Content, "[Berite scan "+strconv.FormatInt(sc, 10)+"] **5 new critical or high findings** in `@channel ") {
		t.Fatalf("alerts stream: %+v", alert)
	}
	var html string
	for _, m := range messages(admin, "alerts", false) {
		if m.ID == alert[0].ID {
			html = m.Content
		}
	}
	if strings.Count(html, "<a ") != 1 || !strings.Contains(html, `href="https://berite.example.org/app/#/scans/`+strconv.FormatInt(sc, 10)+`"`) ||
		strings.Contains(html, "<img") || strings.Contains(html, "katex") || strings.Contains(html, "user-mention") {
		t.Errorf("alert's HTML:\n%s", html)
	}
	time.Sleep(10 * time.Second)
	if a, m, got := flagged(alice, 0), flagged(mallory, 0), c.fetches(); a != 0 || m != 0 || len(got) != 0 {
		t.Errorf("after the alert: alice %d, mallory %d mentioned messages; fetched %v", a, m, got)
	}
	// the control: the same bot, a raw @**all**, mentions both
	zu(inEmail, in.APIKey, "POST", "/api/v1/messages", url.Values{"type": {"stream"}, "to": {"alerts"}, "topic": {"control"}, "content": {"control @**all**"}}, nil)
	if a, m := flagged(alice, 0), flagged(mallory, 0); a != 1 || m != 1 {
		t.Errorf("control: alice %d, mallory %d mentioned messages, want 1, 1", a, m)
	}

	// 2. no alert for a PR scan or a scan with nothing new
	c.noAlert(worker)

	// 3. a wrong key: chat_auth; an unknown stream: chat_rejected; neither retried
	for _, x := range []struct {
		name, key, stream, class string
	}{{"wrong key", "Zz" + randHex(15), "alerts", "chat_auth"}, {"unknown stream", in.APIKey, "nope", "chat_rejected"}} {
		w := c.worker(envOf(append(slices.Clone(wenv[:4]), "BERITE_CHAT_ALERT_TOKEN", x.key, "BERITE_CHAT_ALERT_BOT", inEmail,
			"BERITE_CHAT_ALERT_CHANNEL", x.stream, "BERITE_CHAT_CA_FILE", c.caFile)...), proxy)
		if err := w.RunChatAlert(f.ctx, payload); !errors.Is(err, queue.ErrNoRetry) {
			t.Errorf("%s: %v", x.name, err)
		}
		if msg := c.stateIs("failed", x.class); msg == "" || strings.Contains(msg, x.key) {
			t.Errorf("%s: message %q", x.name, msg)
		}
	}

	// 4. commands through Zulip: a mention in a stream, or a direct message; the bot answers in the same place
	repo := "https://github.com/" + f.owner + "/app"
	repoID := f.register(repo)
	heads := func() (n int) {
		f.s.Pool.QueryRow(f.ctx, `SELECT count(*) FROM scan WHERE repo_id = $1 AND ref = 'HEAD'`, repoID).Scan(&n)
		return n
	}
	var last int64
	say := func(u *user, stream, text string) string { // the bot's reply to u's message
		t.Helper()
		form := url.Values{"type": {"stream"}, "to": {stream}, "topic": {"scans"}, "content": {"@**Berite** " + text}}
		if stream == "" {
			form = url.Values{"type": {"direct"}, "to": {fmt.Sprintf("[%d]", out.UserID)}, "content": {text}}
		}
		var sent struct{ ID int64 }
		zu(u.email, u.key, "POST", "/api/v1/messages", form, &sent)
		for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
			for _, m := range messages(u, stream, true) {
				if m.SenderID == out.UserID && m.ID > sent.ID && m.ID > last {
					last = m.ID
					return m.Content
				}
			}
		}
		t.Fatalf("no reply to %q within a minute:\n%s", text, f.logTail(f.name))
		return ""
	}
	first := say(alice, "ops", "scan "+f.owner+"/app")
	m := regexp.MustCompile(`^Scan (\d+) of ` + "`" + regexp.QuoteMeta(repo) + "`" + ` queued\.`).FindStringSubmatch(first)
	if m == nil || heads() != 1 {
		t.Fatalf("alice's scan: %q, %d HEAD scans", first, heads())
	}
	aliceScan := c.lastBody()
	chatLimit.users = map[string]*chatUse{}
	for _, x := range []struct {
		name   string
		u      *user
		stream string
		text   string
		want   string
	}{
		{"alice again", alice, "ops", "scan " + f.owner + "/app", "Scan " + m[1] + " of `" + repo + "` is already queued."},
		{"mallory scans", mallory, "ops", "scan " + f.owner + "/app", "Only the users in BERITE_CHAT_USERS may start scans."},
		{"hostile input", mallory, "ops", "status @**all**", "No registered repository matches `@**all**`."},
		{"another stream", alice, "other", "help", "Berite takes no commands in this channel: its id isn't in BERITE_CHAT_CHANNELS."},
		{"mallory's direct message", mallory, "", "status " + m[1], "Berite answers direct messages only from the users in BERITE_CHAT_USERS."},
		{"alice's direct message", alice, "", "status " + m[1], "**Scan " + m[1] + "** of `" + repo + "` at `HEAD`: queued\nOpen: critical 0"},
		{"mallory's status", mallory, "ops", "status " + m[1], "**Scan " + m[1] + "** of `" + repo + "` at `HEAD`: queued\nOpen: critical 0"},
	} {
		if got := say(x.u, x.stream, x.text); !strings.HasPrefix(got, x.want) {
			t.Errorf("%s: %q, want %q…", x.name, got, x.want)
		}
	}
	malloryStatus := c.lastBody()
	if heads() != 1 {
		t.Errorf("%d HEAD scans, want 1", heads())
	}
	for _, s := range []string{"ops", "other"} { // the bot's replies mention nobody
		for _, msg := range messages(alice, s, false) {
			if msg.SenderID == out.UserID && slices.ContainsFunc(msg.Flags, func(f string) bool { return strings.Contains(f, "mentioned") }) {
				t.Errorf("alice mentioned in %s: %s", s, msg.Content)
			}
		}
	}

	// 5. Zulip signs nothing: mallory's real request with alice's sender_id and the right token is accepted (the
	// documented limit; the reverse proxy must take this route only from the Zulip server); a replay queues nothing
	var forged map[string]any
	json.Unmarshal([]byte(malloryStatus), &forged)
	forged["message"].(map[string]any)["sender_id"] = alice.id
	forged["message"].(map[string]any)["id"] = 999999999
	forged["data"] = "@**Berite** scan " + f.owner + "/app"
	fb, _ := json.Marshal(forged)
	chatLimit.users = map[string]*chatUse{}
	if code, b := req(api.ZulipHook, "POST", "/v1/hooks/zulip", string(fb), nil); code != 200 || !strings.Contains(string(b), "Scan "+m[1]+" of") {
		t.Errorf("forged sender: %d %s", code, b)
	}
	if code, b := req(api.ZulipHook, "POST", "/v1/hooks/zulip", aliceScan, nil); code != 200 || strings.TrimSpace(string(b)) != `{"response_not_required":true}` || heads() != 1 {
		t.Errorf("replay: %d %s, %d HEAD scans", code, b, heads())
	}
	c.checkPath(proxyName, in.APIKey, cmdToken)
}
