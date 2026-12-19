package scan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/queue"
)

// The chat servers the e2e tests run, pinned by digest and never pulled here (without them the tests skip):
// Mattermost Team Edition 12.1.2 with PostgreSQL 18, and docker-zulip 13.5-0 with its PostgreSQL, RabbitMQ, Redis and
// memcached (the images docker-zulip's compose file names at that tag).
const (
	mattermostImage = "mattermost/mattermost-team-edition@sha256:961aefad948b32bf09954db0bfffcc853cf79034118ca2f5cfe2efeddaff9274"
	mmPostgresImage = "postgres@sha256:4da1a4828be12604092fa55311276f08f9224a74a62dcb4708bd7439e2a03911"
	zulipImage      = "ghcr.io/zulip/zulip-server@sha256:1c928100b3e7744ab34da01418dbf8529a2403188ad4d7e1c5bc20792cf95fa6"
	zulipPostgres   = "zulip/zulip-postgresql@sha256:e71ba8616fa42cdc1b248f51263d9290c29681cb8c1992eb9b498af0bb656b29"
	zulipMemcached  = "memcached@sha256:6cddaa7796e9322de7ca2778b48ed7878c51b6514acaa68773f3282a75c76f32"
	zulipRabbitMQ   = "rabbitmq@sha256:0b7d3c89232873db9efac8827086e3a886be3a44e5fd44ad6576988458e1925f"
	zulipRedis      = "redis@sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2"
)

// chatRun is a forgeRun for a chat server: its TLS files, a listener on the gateway that stands in for an attacker's
// host (any fetch of a link or image in a message shows up there), and Berite's command hook on the gateway.
type chatRun struct {
	*forgeRun
	host, hostPort string
	caFile, tlsDir string
	leafPEM        []byte
	keyPEM         []byte
	fetchURL       string
	relay, relayIP string // the relay's control URL and its address on the network
	mu             sync.Mutex
	bodies         []string // the command requests the chat server sent, as received
	api            atomic.Pointer[Service]
	hookURL        string
	start          time.Time
}

// newChatRun skips without any of images; hook is the api's handler for the chat server's commands.
func newChatRun(t *testing.T, kind, title, host string, port int, hook func(*Service) http.HandlerFunc, images ...string) *chatRun {
	f := newForgeRun(t, kind, title, images[0])
	var img struct{ ID string }
	for _, i := range images[1:] {
		if code := dockerGet(f.ctx, "/images/"+i+"/json", &img); code != http.StatusOK {
			t.Skipf("image %s not present (Docker answered %d): docker pull it to run this test; it is never pulled here", i, code)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	t.Cleanup(cancel)
	f.ctx = ctx
	c := &chatRun{forgeRun: f, host: host, hostPort: host + ":" + strconv.Itoa(port), start: time.Now()}
	chatCleanup(t, f.s)
	caPEM, leaf := testCA(t, host)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	c.leafPEM, c.keyPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	c.tlsDir = filepath.Join(f.tmp, "tls")
	c.caFile = filepath.Join(c.tlsDir, "ca.pem")
	for name, b := range map[string][]byte{"ca.pem": caPEM, "leaf.pem": c.leafPEM, "leaf.key": c.keyPEM} {
		if err := os.MkdirAll(c.tlsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(c.tlsDir, name), b, 0o644); err != nil { // the server runs as its own user
			t.Fatal(err)
		}
	}
	os.Chmod(f.tmp, 0o755)
	os.Chmod(c.tlsDir, 0o755)
	// the relay (testdata/chatrelay) on the test network: Berite's hook and the attacker's host
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	bin := filepath.Join(f.tmp, "chatrelay")
	build := exec.Command(goBin, "build", "-o", bin, "./testdata/chatrelay")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the relay: %v %s", err, out)
	}
	os.Chmod(bin, 0o755)
	ip := f.container(f.name+"-relay", map[string]any{"Image": f.proxyImage, "Entrypoint": []string{"/chatrelay"},
		"HostConfig": map[string]any{"NetworkMode": f.network, "ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "Binds": []string{bin + ":/chatrelay:ro"}}})
	c.relayIP, c.relay, c.hookURL, c.fetchURL = ip, "http://"+ip+":9098", "http://"+ip+":9099/hook", "http://"+ip+":9099/probe"
	go c.serve(func(w http.ResponseWriter, r *http.Request) { hook(c.api.Load())(w, r) })
	return c
}

// serve answers the commands the relay holds with Berite's hook, until the test ends.
func (c *chatRun) serve(hook http.HandlerFunc) {
	hc := &http.Client{Timeout: 30 * time.Second}
	for c.ctx.Err() == nil {
		resp, err := hc.Get(c.relay + "/next")
		if err != nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		var in struct {
			ID, Method, Path string
			Header           http.Header
			Body             []byte
		}
		ok := resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&in) == nil
		resp.Body.Close()
		if !ok {
			continue
		}
		c.mu.Lock()
		c.bodies = append(c.bodies, string(in.Body))
		c.mu.Unlock()
		r := httptest.NewRequest(in.Method, in.Path, bytes.NewReader(in.Body))
		r.Header = in.Header
		rec := httptest.NewRecorder()
		hook(rec, r)
		b, _ := json.Marshal(map[string]any{"status": rec.Code, "header": rec.Header(), "body": rec.Body.Bytes()})
		if resp, err := hc.Post(c.relay+"/reply?id="+in.ID, "application/json", bytes.NewReader(b)); err == nil {
			resp.Body.Close()
		}
	}
}

// fetches are the requests the attacker's host got so far.
func (c *chatRun) fetches() []string {
	var out []string
	if resp, err := http.Get(c.relay + "/fetches"); err == nil {
		json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
	}
	return out
}

// lastBody is the last command request the chat server sent Berite.
func (c *chatRun) lastBody() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.bodies) == 0 {
		c.t.Fatal("no command request reached Berite")
	}
	return c.bodies[len(c.bodies)-1]
}

// peak logs a container's memory.peak at the end (cgroup v2 hosts), before its removal.
func (c *chatRun) peak(name string) {
	c.t.Cleanup(func() {
		var ct struct{ Id string }
		dockerGet(context.Background(), "/containers/"+name+"/json", &ct)
		if b, err := os.ReadFile("/sys/fs/cgroup/system.slice/docker-" + ct.Id + ".scope/memory.peak"); err == nil {
			p, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
			c.t.Logf("%s: memory.peak %d MiB; the test took %s", name, p>>20, time.Since(c.start).Round(time.Second))
		}
	})
}

// execCode runs cmd in container name and returns its exit code and output (never fails the test).
func (c *chatRun) execCode(name string, env []string, cmd ...string) (int, string) {
	var ex struct{ Id string }
	dockerAPI(c.t, c.ctx, "POST", "/containers/"+name+"/exec", map[string]any{"Cmd": cmd, "Env": env, "AttachStdout": true, "AttachStderr": true}, &ex)
	var out []byte
	dockerAPI(c.t, c.ctx, "POST", "/exec/"+ex.Id+"/start", map[string]any{"Detach": false, "Tty": false}, &out)
	var st struct{ ExitCode int }
	dockerAPI(c.t, c.ctx, "GET", "/exec/"+ex.Id+"/json", nil, &st)
	return st.ExitCode, string(out)
}

// client calls the chat server at ip directly (not through Berite's proxy), trusting the test's CA for its name.
func (c *chatRun) client(ip string, port int) (*http.Client, string) {
	roots := x509.NewCertPool()
	b, _ := os.ReadFile(c.caFile)
	roots.AppendCertsFromPEM(b)
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: c.host}}},
		"https://" + net.JoinHostPort(ip, strconv.Itoa(port))
}

// worker is the worker's chat settings as main reads them (NewChat, ChatCA), with the alert token and its client
// through git-api-proxy (HTTPS_PROXY, set on the transport: Go reads the env once).
func (c *chatRun) worker(env func(string) string, proxy string) *Service {
	c.t.Helper()
	cfg, err := NewChat(env)
	if err == nil {
		err = ChatCA(env, &cfg)
	}
	if err != nil || cfg.client == nil || cfg.AlertToken == "" {
		c.t.Fatalf("worker settings: %v", err)
	}
	u, _ := url.Parse(proxy)
	cfg.client.Transport.(*http.Transport).Proxy = http.ProxyURL(u)
	w := *c.s
	w.Pool, w.Chat, w.PublicURL = rolePool(c.t, c.ctx, "berite_worker"), cfg, "https://berite.example.org"
	return &w
}

// setAPI makes the api (as berite_api) with env's chat settings the hook's handler.
func (c *chatRun) setAPI(env func(string) string) *Service {
	c.t.Helper()
	cfg, err := NewChat(env)
	if err != nil {
		c.t.Fatalf("api settings: %v", err)
	}
	api := *c.s
	api.Pool, api.Chat, api.PublicURL = rolePool(c.t, c.ctx, "berite_api"), cfg, "https://berite.example.org"
	c.api.Store(&api)
	return &api
}

// chatPayloads are §3's payloads, each within a cell's 120 runes; link and image targets point at the probe.
func (c *chatRun) chatPayloads() []string {
	p := c.fetchURL
	return []string{"@channel @all @here @alice @mallory", "@**all** @**everyone** @**channel** @**stream** @**alice**",
		p + "/raw-link ![p](" + p + "/raw-img.png)", "[x](" + p + "/md-link) <img src=" + p + "/html-img.png> <b>b</b>",
		"`code` | pipe \u202ebidi\u202c \u200bzero ＠channel x@channel", "@*role:members* #**ops** $$x^2$$ :smile: www.example.com"}
}

// alertScan inserts a running scan of a hostile folder with five new critical or high findings carrying every
// payload (one of them back after a fix), finishes it as the worker, and returns its id and the alert job's payload.
func (c *chatRun) alertScan(w *Service) (int64, []byte) {
	c.t.Helper()
	ps := c.chatPayloads()
	asset := c.s.Root + "/@channel " + c.fetchURL + "/asset-link"
	old := chatScan(c.t, c.ctx, c.s, asset, nil)
	id := chatScan(c.t, c.ctx, c.s, asset, nil)
	for i := range 5 {
		first, back := id, int64(0)
		if i == 4 {
			first, back = old, id
		}
		chatFinding(c.t, c.ctx, c.s, id, first, back, asset, []string{"critical", "high"}[i%2], ps[i], ps[(i+1)%len(ps)], i+1, map[int]string{2: ps[5]}[i])
	}
	if err := w.finish(c.ctx, id, asset, 5, nil, nil); err != nil {
		c.t.Fatal(err)
	}
	var payload []byte
	if err := c.s.Pool.QueryRow(c.ctx, `DELETE FROM job WHERE kind = $1 AND payload->>'scan_id' = $2 RETURNING payload`, ChatAlertJob, strconv.FormatInt(id, 10)).Scan(&payload); err != nil {
		c.t.Fatalf("no chat.alert job for scan %d: %v", id, err)
	}
	return id, payload
}

// noAlert: a PR scan and a scan with nothing new queue no alert.
func (c *chatRun) noAlert(w *Service) {
	c.t.Helper()
	pr := 4
	for name, p := range map[string]*int{"pr": &pr, "unchanged": nil} {
		a := c.s.Root + "/" + name
		prev := chatScan(c.t, c.ctx, c.s, a, nil)
		id := chatScan(c.t, c.ctx, c.s, a, p)
		first := prev
		if p != nil {
			first = id
		}
		chatFinding(c.t, c.ctx, c.s, id, first, 0, a, "critical", "t", "f", 1, "")
		if err := w.finish(c.ctx, id, a, 1, nil, nil); err != nil {
			c.t.Fatal(err)
		}
		if n := alertJobs(c.t, c.ctx, c.s, id); n != 0 {
			c.t.Errorf("%s scan: %d alert jobs", name, n)
		}
	}
}

// stateIs checks chat_state's last alert.
func (c *chatRun) stateIs(status, class string) string {
	c.t.Helper()
	var st string
	var cl, msg *string
	if err := c.s.Pool.QueryRow(c.ctx, `SELECT last_status, last_error, last_message FROM chat_state WHERE id = 1`).Scan(&st, &cl, &msg); err != nil {
		c.t.Fatal(err)
	}
	if st != status || deref(cl) != class {
		c.t.Errorf("chat_state: %s %s %s, want %s %s", st, deref(cl), deref(msg), status, class)
	}
	return deref(msg)
}

// checkPath: the proxy only CONNECTed to the chat server's host:port, and no secret is in a log line or DB row.
func (c *chatRun) checkPath(proxyName string, secrets ...string) {
	c.t.Helper()
	var raw []byte
	dockerAPI(c.t, c.ctx, "GET", "/containers/"+proxyName+"/logs?stdout=1&stderr=1", nil, &raw)
	lines := proxyRequest.FindAllStringSubmatch(string(raw), -1)
	for _, l := range lines {
		if fs := strings.Fields(l[1]); len(fs) < 2 || fs[0]+" "+fs[1] != "CONNECT "+c.hostPort {
			c.t.Errorf("proxy: request %q, want only CONNECT %s", l[1], c.hostPort)
		}
	}
	if len(lines) == 0 {
		c.t.Errorf("proxy: no CONNECT in its log:\n%s", raw)
	}
	for i, tok := range secrets {
		if strings.Contains(c.logs.String(), tok) || strings.Contains(string(raw), tok) {
			c.t.Errorf("secret %d in a log", i)
		}
		var n int
		if err := c.s.Pool.QueryRow(c.ctx, `SELECT count(*) FROM (SELECT x::text t FROM chat_state x UNION ALL SELECT x::text FROM job x
			UNION ALL SELECT x::text FROM hook_delivery x UNION ALL SELECT x::text FROM scan x) r WHERE strpos(t, $1) > 0`, tok).Scan(&n); err != nil || n != 0 {
			c.t.Errorf("secret %d in %d DB rows (%v)", i, n, err)
		}
	}
}

// TestMattermostE2E: alerts and commands against a real Mattermost Team Edition on a fresh internal docker network (no
// internet, no published port), as mm.berite.test, serving TLS itself with a leaf from a throwaway CA. Seeded over
// REST only: admin (the first user), alice (in BERITE_CHAT_USERS) and mallory, channels alerts, ops (listed) and other,
// an incoming webhook locked to alerts, the slash command /berite to Berite's hook on the network's gateway. Alerts go
// as in production: the worker's settings, the real git-api-proxy (feedback role), BERITE_CHAT_CA_FILE. Checked:
// exactly one message for a scan with every §3 payload, no mention for alice or mallory and no fetch of any link (a
// raw @channel and link from the same webhook, the control, do both); no alert for a PR scan or a scan with nothing
// new; a wrong key fails chat_rejected with the key hidden; commands through the real server (scan by a listed user,
// queued once; mallory refused; status for anyone in ops; another channel refused), each reply ephemeral (no post);
// a forged user with the right token is 401 bad trigger, a replayed request gets the same scan. The proxy CONNECTs
// only to mm.berite.test:8065; no token is in a log line or DB row. Needs DATABASE_URL, the Docker socket, the pinned
// images, the git-proxy image compose.yaml names, git on the host (newForgeRun's check), and a host firewall that lets
// the test network reach its gateway (BERITE_TEST_SUBNET picks the network). About a minute.
func TestMattermostE2E(t *testing.T) {
	c := newChatRun(t, "mattermost", "Mattermost", "mm.berite.test", 8065, func(s *Service) http.HandlerFunc { return s.MattermostHook },
		mattermostImage, mmPostgresImage)
	f := c.forgeRun
	dbPW := randHex(16)
	db := f.name + "-db"
	f.container(db, map[string]any{"Image": mmPostgresImage, "Env": []string{"POSTGRES_USER=mm", "POSTGRES_PASSWORD=" + dbPW, "POSTGRES_DB=mm"},
		"HostConfig": map[string]any{"NetworkMode": f.network, "Memory": 512 << 20}})
	for code := -1; code != 0; time.Sleep(time.Second) { // its first start restarts once after initdb
		if time.Since(c.start) > 2*time.Minute {
			t.Fatalf("PostgreSQL not ready:\n%s", f.logTail(db))
		}
		code, _ = c.execCode(db, nil, "pg_isready", "-h", "127.0.0.1", "-U", "mm")
	}
	ip := f.container(f.name, map[string]any{"Image": mattermostImage,
		"Env": []string{"MM_SQLSETTINGS_DRIVERNAME=postgres", "MM_SQLSETTINGS_DATASOURCE=postgres://mm:" + dbPW + "@" + db + ":5432/mm?sslmode=disable&connect_timeout=10",
			"MM_SERVICESETTINGS_SITEURL=https://" + c.hostPort, "MM_SERVICESETTINGS_CONNECTIONSECURITY=TLS", "MM_SERVICESETTINGS_TLSCERTFILE=/tls/leaf.pem",
			"MM_SERVICESETTINGS_TLSKEYFILE=/tls/leaf.key", "MM_SERVICESETTINGS_ALLOWEDUNTRUSTEDINTERNALCONNECTIONS=" + c.relayIP,
			"MM_LOGSETTINGS_ENABLEDIAGNOSTICS=false", "MM_SERVICESETTINGS_ENABLESECURITYFIXALERT=false", "MM_PLUGINSETTINGS_ENABLEMARKETPLACE=false",
			"MM_PLUGINSETTINGS_AUTOMATICPREPACKAGEDPLUGINS=false", "MM_PLUGINSETTINGS_ENABLE=false"},
		"HostConfig":       map[string]any{"NetworkMode": f.network, "Memory": 2 << 30, "MemorySwap": 2 << 30, "Binds": []string{c.tlsDir + ":/tls:ro"}},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{f.network: map[string]any{"Aliases": []string{c.host}}}}})
	c.peak(f.name)
	hc, base := c.client(ip, 8065)
	mm := func(tok, method, path string, in, out any) (int, http.Header) {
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
			return 0, nil
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if out != nil {
			json.Unmarshal(b, out)
		}
		if resp.StatusCode/100 != 2 && path != "/api/v4/system/ping" && !strings.HasPrefix(path, "/hooks/") {
			t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
		}
		return resp.StatusCode, resp.Header
	}
	for code, _ := mm("", "GET", "/api/v4/system/ping", nil, nil); code != 200; code, _ = mm("", "GET", "/api/v4/system/ping", nil, nil) {
		if time.Since(c.start) > 3*time.Minute {
			t.Fatalf("Mattermost not up after 3 min:\n%s", f.logTail(f.name))
		}
		time.Sleep(time.Second)
	}
	t.Logf("Mattermost answered after %s", time.Since(c.start).Round(time.Second))

	// seed: users, team, channels, webhook, slash command, signing key
	type obj struct{ ID, Token string }
	pw := "Aa1!" + randHex(12)
	login := func(name string) string {
		_, h := mm("", "POST", "/api/v4/users/login", map[string]string{"login_id": name, "password": pw}, nil)
		return h.Get("Token")
	}
	var admin, alice, mallory, team, alerts, ops, other, hook, cmd obj
	mm("", "POST", "/api/v4/users", map[string]string{"email": "admin@example.test", "username": "admin", "password": pw}, &admin)
	at := login("admin")
	mm(at, "POST", "/api/v4/users", map[string]string{"email": "alice@example.test", "username": "alice", "password": pw}, &alice)
	mm(at, "POST", "/api/v4/users", map[string]string{"email": "mallory@example.test", "username": "mallory", "password": pw}, &mallory)
	mm(at, "POST", "/api/v4/teams", map[string]string{"name": "berite", "display_name": "Berite", "type": "O"}, &team)
	for _, u := range []obj{alice, mallory} {
		mm(at, "POST", "/api/v4/teams/"+team.ID+"/members", map[string]string{"team_id": team.ID, "user_id": u.ID}, nil)
	}
	for name, ch := range map[string]*obj{"alerts": &alerts, "ops": &ops, "other": &other} {
		mm(at, "POST", "/api/v4/channels", map[string]string{"team_id": team.ID, "name": name, "display_name": name, "type": "O"}, ch)
		for _, u := range []obj{alice, mallory} {
			mm(at, "POST", "/api/v4/channels/"+ch.ID+"/members", map[string]string{"user_id": u.ID}, nil)
		}
	}
	mm(at, "POST", "/api/v4/hooks/incoming", map[string]any{"channel_id": alerts.ID, "display_name": "Berite", "channel_locked": true}, &hook)
	mm(at, "POST", "/api/v4/commands", map[string]any{"team_id": team.ID, "trigger": "berite", "method": "P", "url": c.hookURL, "display_name": "Berite"}, &cmd)
	var client struct{ AsymmetricSigningPublicKey string }
	mm("", "GET", "/api/v4/config/client?format=old", nil, &client)
	aliceTok, malloryTok := login("alice"), login("mallory")
	t.Logf("seeded after %s", time.Since(c.start).Round(time.Second))

	// Berite: the worker with the alert key through the proxy, the api with the command settings
	chatURL := "https://" + c.hostPort
	proxy, proxyName := f.proxy("feedback", "BERITE_CHAT_URL="+chatURL)
	worker := c.worker(envOf("BERITE_CHAT", "mattermost", "BERITE_CHAT_URL", chatURL, "BERITE_CHAT_ALERT_TOKEN", hook.ID, "BERITE_CHAT_CA_FILE", c.caFile), proxy)
	c.setAPI(envOf("BERITE_CHAT", "mattermost", "BERITE_CHAT_URL", chatURL, "BERITE_CHAT_COMMAND_TOKEN", cmd.Token,
		"BERITE_CHAT_SIGNING_KEY", client.AsymmetricSigningPublicKey, "BERITE_CHAT_CHANNELS", ops.ID, "BERITE_CHAT_USERS", alice.ID))
	mentions := func(u obj) int {
		var r struct {
			MentionCount int `json:"mention_count"`
		}
		mm(at, "GET", "/api/v4/users/"+u.ID+"/channels/"+alerts.ID+"/unread", nil, &r)
		return r.MentionCount
	}
	webhookPosts := func(channel string) (out []string) {
		var r struct {
			Order []string
			Posts map[string]struct {
				Message string
				Props   map[string]any
			}
		}
		mm(at, "GET", "/api/v4/channels/"+channel+"/posts?per_page=200", nil, &r)
		for _, id := range r.Order {
			if p := r.Posts[id]; p.Props["from_webhook"] == "true" {
				out = append(out, p.Message)
			}
		}
		return out
	}

	// 1. the alert: one message, no mention, no fetch
	aliceBefore, malloryBefore := mentions(alice), mentions(mallory)
	sc, payload := c.alertScan(worker)
	if err := worker.RunChatAlert(f.ctx, payload); err != nil {
		t.Fatalf("alert: %v\nproxy:\n%s", err, f.logTail(proxyName))
	}
	c.stateIs("sent", "")
	posts := webhookPosts(alerts.ID)
	if len(posts) != 1 || !strings.HasPrefix(posts[0], "[Berite scan "+strconv.FormatInt(sc, 10)+"] **5 new critical or high findings** in `@channel ") {
		t.Fatalf("alerts channel: %q", posts)
	}
	time.Sleep(10 * time.Second) // link previews are fetched right after a post
	if a, m, got := mentions(alice), mentions(mallory), c.fetches(); a != aliceBefore || m != malloryBefore || len(got) != 0 {
		t.Errorf("after the alert: alice %d → %d, mallory %d → %d mentions; fetched %v", aliceBefore, a, malloryBefore, m, got)
	}
	// the control: the same webhook with a raw @channel and a raw link mentions both and is fetched
	mm("", "POST", "/hooks/"+hook.ID, map[string]string{"text": "control @channel " + c.fetchURL + "/control-link"}, nil)
	for deadline := time.Now().Add(30 * time.Second); len(c.fetches()) == 0 && time.Now().Before(deadline); time.Sleep(time.Second) {
	}
	if a, m, got := mentions(alice), mentions(mallory), c.fetches(); a != aliceBefore+1 || m != malloryBefore+1 || len(got) == 0 || !strings.Contains(got[0], "/control-link") {
		t.Errorf("control: alice %d, mallory %d mentions (want %d, %d); fetched %v", a, m, aliceBefore+1, malloryBefore+1, got)
	}

	// 2. no alert for a PR scan or a scan with nothing new
	c.noAlert(worker)

	// 3. a wrong key: chat_rejected, not retried, the key hidden
	wrong := *worker
	wrong.Chat.AlertToken = mmIDs(1)[0]
	if err := wrong.RunChatAlert(f.ctx, payload); !errors.Is(err, queue.ErrNoRetry) {
		t.Errorf("wrong key: %v", err)
	}
	if msg := c.stateIs("failed", "chat_rejected"); strings.Contains(msg, wrong.Chat.AlertToken) || msg == "" {
		t.Errorf("wrong key's message: %q", msg)
	}

	// 4. commands through Mattermost
	repo := "https://github.com/" + f.owner + "/app"
	repoID := f.register(repo)
	run := func(tok, channel, command string) string {
		t.Helper()
		var r struct {
			ResponseType string `json:"response_type"`
			Text         string
		}
		mm(tok, "POST", "/api/v4/commands/execute", map[string]string{"channel_id": channel, "command": command}, &r)
		return r.Text
	}
	heads := func() (n int) {
		f.s.Pool.QueryRow(f.ctx, `SELECT count(*) FROM scan WHERE repo_id = $1 AND ref = 'HEAD'`, repoID).Scan(&n)
		return n
	}
	first := run(aliceTok, ops.ID, "/berite scan "+f.owner+"/app")
	m := regexp.MustCompile(`^Scan (\d+) of ` + "`" + regexp.QuoteMeta(repo) + "`" + ` queued\.`).FindStringSubmatch(first)
	if m == nil || heads() != 1 {
		t.Fatalf("alice's scan: %q, %d HEAD scans\n%s", first, heads(), c.logs.String())
	}
	aliceScan := c.lastBody()
	chatLimit.users = map[string]*chatUse{}
	for _, x := range []struct{ name, tok, channel, command, want string }{
		{"alice again", aliceTok, ops.ID, "/berite scan " + f.owner + "/app", "Scan " + m[1] + " of `" + repo + "` is already queued."},
		{"mallory scans", malloryTok, ops.ID, "/berite scan " + f.owner + "/app", "Only the users in BERITE_CHAT_USERS may start scans."},
		{"another channel", aliceTok, other.ID, "/berite help", "Berite takes no commands in this channel: its id isn't in BERITE_CHAT_CHANNELS."},
		{"mallory's status", malloryTok, ops.ID, "/berite status " + m[1], "**Scan " + m[1] + "** of `" + repo + "` at `HEAD`: queued\nOpen: critical 0"},
	} {
		if got := run(x.tok, x.channel, x.command); !strings.HasPrefix(got, x.want) {
			t.Errorf("%s: %q, want %q…", x.name, got, x.want)
		}
	}
	malloryStatus := c.lastBody()
	if heads() != 1 {
		t.Errorf("%d HEAD scans, want 1", heads())
	}
	for _, ch := range []string{ops.ID, other.ID} { // ephemeral: nothing is posted
		var r struct {
			Posts map[string]struct{ Message string }
		}
		mm(at, "GET", "/api/v4/channels/"+ch+"/posts", nil, &r)
		for _, p := range r.Posts {
			if strings.Contains(p.Message, "Scan ") || strings.Contains(p.Message, "Berite") {
				t.Errorf("a reply was posted: %q", p.Message)
			}
		}
	}

	// 5. forgery and replay, straight to Berite's hook with the right token
	api := c.api.Load()
	post := func(body string) (int, string) {
		code, b := req(api.MattermostHook, "POST", "/v1/hooks/mattermost", body, map[string]string{"Authorization": "Token " + cmd.Token,
			"Content-Type": "application/x-www-form-urlencoded"})
		return code, string(b)
	}
	forged, _ := url.ParseQuery(malloryStatus)
	forged.Set("user_id", alice.ID)
	forged.Set("text", "scan "+f.owner+"/app")
	if code, b := post(forged.Encode()); code != 401 || strings.TrimSpace(b) != `{"error":"bad trigger"}` {
		t.Errorf("mallory as alice: %d %s", code, b)
	}
	if code, b := post(aliceScan); code != 200 || !strings.Contains(b, "Scan "+m[1]+" was queued for this command already.") || heads() != 1 {
		t.Errorf("replay: %d %s, %d HEAD scans", code, b, heads())
	}
	c.checkPath(proxyName, hook.ID, wrong.Chat.AlertToken, cmd.Token)
}
