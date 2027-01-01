package scan

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/docker"
)

// giteaImage is the Gitea the e2e test runs: gitea/gitea:28.4.0-rootless (SQLite, non-root), pinned by digest. The
// test never pulls it; without it the test skips.
const giteaImage = "gitea/gitea@sha256:15ab7fadb44981a2b781f40c712cad07066197f395100ea1c6326e14e5bb073a"

// forgejoImage is the Forgejo the e2e test runs: data.forgejo.org/forgejo/forgejo:17.0.2-rootless (SQLite, non-root),
// pinned by digest. Never pulled here either.
const forgejoImage = "data.forgejo.org/forgejo/forgejo@sha256:39362ab93a94c0c9b8b330d2a877ddbb3f02fa8c0cba1b8d686d437b39f36a04"

// TestGiteaE2E: a real Gitea in a container on a fresh internal docker network, serving https as gitea.berite.test
// with a certificate from a throwaway CA the test makes, seeded through its own CLI and API (an admin, a repo owner,
// a bot user with Write access and a token scoped write:repository + write:issue + read:user, a private repo, a
// webhook with a secret to Berite's /v1/hooks/gitea on the network's gateway). Berite gets BERITE_GITEA_URL =
// https://gitea.berite.test:3000 and BERITE_GIT_CA_FILE = that CA, and reaches Gitea as in production: clones through
// git-proxy, the API through git-api-proxy (the real image, two roles); the host can't resolve the name, so nothing
// else gets through. Everything after the seeding is driven by Gitea's own signed deliveries: a push to main queues a
// HEAD scan; the same clone without BERITE_GIT_CA_FILE fails git_cert, naming the fix (as does the API call); a PR
// opened from a branch that adds a secret queues a scan of its head, which clones the private repo with the token and
// posts a failure status and one comment through Gitea's API; a new commit on the PR (synchronized) rescans and edits
// that comment in place; closing the PR fixes its findings. Gitea answers what Berite posted. With AI assist on
// against a fake model the test serves: PR notes off makes no AI call; on, a new commit gets the same status and,
// once the model answered, one escaped hint line in the comment; a hint that comes after a newer commit's scan is
// dropped. The token reaches Gitea
// and appears nowhere else: not in the Docker API requests, the log, the DB, the clone dir or the blob dir. Needs
// DATABASE_URL, BERITE_VULNDB_DIR, the Docker socket, the git image (BERITE_GIT_IMAGE or berite-git:2.56.1), the
// pinned Gitea and Forgejo images, the git-proxy image compose.yaml names (`docker compose build git-proxy`) and git on
// the host. Sends nothing off this host. Forgejo (a Gitea fork) runs the same steps with the Gitea settings and route,
// its webhook of Forgejo's own type.
func TestGiteaE2E(t *testing.T) {
	for _, c := range []struct{ kind, image string }{{"gitea", giteaImage}, {"forgejo", forgejoImage}} {
		t.Run(c.kind, func(t *testing.T) { forgeE2E(t, c.kind, c.image) })
	}
}

// forgeE2E is one TestGiteaE2E row: kind (gitea or forgejo) names the image, its host name and the webhook type;
// both share the CLI, the GITEA__ settings, the API and the payloads.
func forgeE2E(t *testing.T, kind, image string) {
	title := strings.ToUpper(kind[:1]) + kind[1:]
	f := newForgeRun(t, kind, title, image)
	s, ctx, owner := f.s, f.ctx, f.owner
	adminPW, ownerPW, botPW, secret := randHex(16), randHex(16), randHex(16), randHex(32)
	webHost := kind + ".berite.test"
	webURL := "https://" + webHost + ":3000"
	caPEM, leaf := testCA(t, webHost)
	caFile := filepath.Join(f.tmp, "git-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)

	// Gitea or Forgejo (both read GITEA__ settings): SQLite, https on :3000 with the leaf (passed in env, written by the
	// container itself), as <kind>.berite.test.
	env := []string{"GITEA__database__DB_TYPE=sqlite3", "GITEA__security__INSTALL_LOCK=true", "GITEA__server__ROOT_URL=" + webURL + "/",
		"GITEA__server__PROTOCOL=https", "GITEA__server__CERT_FILE=/var/lib/gitea/tls/cert.pem", "GITEA__server__KEY_FILE=/var/lib/gitea/tls/key.pem",
		"GITEA__server__HTTP_PORT=3000", "GITEA__server__DISABLE_SSH=true", "GITEA__server__START_SSH_SERVER=false", "GITEA__server__OFFLINE_MODE=true",
		"GITEA__service__DISABLE_REGISTRATION=true", "GITEA__mailer__ENABLED=false", "GITEA__cron.update_checker__ENABLED=false",
		"GITEA__picture__DISABLE_GRAVATAR=true", "GITEA__webhook__ALLOWED_HOST_LIST=private", "GITEA__repository__DEFAULT_BRANCH=main", "ADMIN_PW=" + adminPW,
		"TLS_CERT=" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})),
		"TLS_KEY=" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))}
	webIP := f.container(f.name, map[string]any{"Image": image, "Env": env,
		"Cmd": []string{"sh", "-c", `mkdir -p /var/lib/gitea/tls && printf %s "$TLS_CERT" >/var/lib/gitea/tls/cert.pem && printf %s "$TLS_KEY" >/var/lib/gitea/tls/key.pem && ` +
			`gitea -c "$GITEA_APP_INI" migrate >/dev/null && gitea -c "$GITEA_APP_INI" admin user create --admin --username beriteadmin ` +
			`--password "$ADMIN_PW" --email admin@gitea.test --must-change-password=false >/dev/null && exec gitea -c "$GITEA_APP_INI" web`},
		"HostConfig":       map[string]any{"NetworkMode": f.network},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{f.network: map[string]any{"Aliases": []string{webHost}}}}})
	// The test's own calls go to the IP (so a PR opened here gets an html_url on the IP), verified against the CA.
	base := "https://" + webIP + ":3000"
	seed := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: webHost}}}

	cloneProxy, cloneProxyName := f.cloneProxy()
	apiProxy, apiProxyName := f.proxy("feedback", "BERITE_GITEA_URL="+webURL)
	apiProxyURL, _ := url.Parse(apiProxy)
	api := func(method, path, user, pw string, in, out any) int {
		t.Helper()
		var body io.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			body = bytes.NewReader(b)
		}
		r, _ := http.NewRequestWithContext(ctx, method, base+"/api/v1"+path, body)
		r.Header.Set("Content-Type", "application/json")
		if user != "" { // Forgejo refuses an empty basic auth (401), even on /version
			r.SetBasicAuth(user, pw)
		}
		resp, err := seed.Do(r)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		if out != nil {
			json.NewDecoder(resp.Body).Decode(out)
		}
		return resp.StatusCode
	}
	for deadline := time.Now().Add(90 * time.Second); api("GET", "/version", "", "", nil, nil) != 200; time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("%s not up after 90 s: %s", title, f.logTail(f.name))
		}
	}

	s.GiteaSecret = secret
	hookURL := f.listen(s.GiteaHook, "X-"+title+"-Event", func(b []byte) string {
		var ev struct{ Action string }
		json.Unmarshal(b, &ev)
		return ev.Action
	})

	// Seeding through the forge's API: users, a private repo, the bot as a Write collaborator, its token, the webhook.
	for _, u := range [][2]string{{owner, ownerPW}, {"berite-bot", botPW}} {
		if c := api("POST", "/admin/users", "beriteadmin", adminPW, map[string]any{"username": u[0], "password": u[1], "email": u[0] + "@gitea.test",
			"must_change_password": false}, nil); c != 201 {
			t.Fatalf("create user %s: %d", u[0], c)
		}
	}
	if c := api("POST", "/admin/users/"+owner+"/repos", "beriteadmin", adminPW, map[string]any{"name": "app", "private": true, "default_branch": "main"}, nil); c != 201 {
		t.Fatalf("create repo: %d", c)
	}
	if c := api("PUT", "/repos/"+owner+"/app/collaborators/berite-bot", owner, ownerPW, map[string]any{"permission": "write"}, nil); c != 204 {
		t.Fatalf("add collaborator: %d", c)
	}
	var tok struct{ SHA1 string }
	if c := api("POST", "/users/berite-bot/tokens", "berite-bot", botPW, map[string]any{"name": "berite",
		"scopes": []string{"write:repository", "write:issue", "read:user"}}, &tok); c != 201 || len(tok.SHA1) < 20 {
		t.Fatalf("create token: %d", c)
	}
	token := tok.SHA1
	if c := api("POST", "/repos/"+owner+"/app/hooks", owner, ownerPW, map[string]any{"type": kind, "active": true, "events": []string{"push", "pull_request"},
		"config": map[string]string{"url": hookURL + "/v1/hooks/gitea", "content_type": "json", "secret": secret}}, nil); c != 201 {
		t.Fatalf("create webhook: %d", c)
	}
	repoURL := webURL + "/" + owner + "/app"
	// The worker's settings: the hosts and BERITE_GIT_CA_FILE as main reads them, the token, and the proxies
	// (BERITE_GIT_PROXY; the feedback client's HTTPS_PROXY, set on its transport here: Go reads the env only once).
	h := f.worker(envOf("BERITE_GITLAB_URL", "https://gitlab.test", "BERITE_GITEA_URL", webURL, "BERITE_GIT_CA_FILE", caFile), "gitea", token, cloneProxy, apiProxyURL)
	sock, requests := recordDocker(t)
	s.Docker = docker.New(sock)
	repoID := f.register(repoURL)

	// The fixture, pushed by the owner over https (the CA, the name resolved to the forge's IP).
	work := filepath.Join(f.tmp, "work")
	git := f.pusher(work, caFile, webHost+":3000", webIP, ownerPW)
	remote := "https://" + owner + ":" + ownerPW + "@" + webHost + ":3000/" + owner + "/app.git"
	mainSHA := pushMain(git, work, remote)
	sc1 := f.run(f.next("push", ""), "push to main")
	if _, ign := f.left(repoURL); sc1.Status != "done" || *sc1.Ref != "HEAD" || *sc1.Commit != mainSHA || sc1.PR != nil || ign < 1 {
		t.Fatalf("main scan: %+v %s", sc1, sc1.ByKind)
	}
	f.noCA(h, repoID, apiProxyURL)

	prSHA := pushSecret(git, work, remote)
	if a := f.next("push", ""); a.code != 204 { // not the default branch
		t.Errorf("push to feature: %d %s", a.code, a.body)
	}
	calls := f.aiModel() // AI assist on, PR notes off
	var pr struct{ Number int }
	if c := api("POST", "/repos/"+owner+"/app/pulls", owner, ownerPW, map[string]any{"head": "feature", "base": "main", "title": "Add config"}, &pr); c != 201 {
		t.Fatalf("open PR: %d", c)
	}
	// Opened through the API on the forge's IP, so this delivery's html_url is http://<ip>/…: Berite goes by full_name.
	sc2 := f.run(f.next("pull_request", "opened"), "PR opened")
	if sc2.Status != "done" || *sc2.Commit != prSHA || sc2.PR == nil || *sc2.PR != pr.Number || byKind(sc2)["secret"] != 1 {
		t.Errorf("PR scan: %+v %s", sc2, sc2.ByKind)
	}
	// What the forge shows on the PR: the bot's status on the head (its list keeps the pending one the scan started with,
	// checked and left out here) and exactly one comment by the bot.
	feedback := func(sha string) (states []string, comments []string) {
		t.Helper()
		var st []struct{ Status, Context, Description string }
		api("GET", "/repos/"+owner+"/app/commits/"+sha+"/statuses", owner, ownerPW, nil, &st)
		pending := 0
		for _, x := range st {
			if x.Status == "pending" {
				pending++
				continue
			}
			states = append(states, x.Context+":"+x.Status+":"+x.Description)
		}
		if pending != 1 {
			t.Errorf("%d pending statuses on %s, want 1: %+v", pending, sha, st)
		}
		var cs []struct {
			Body string
			User struct{ Login string }
		}
		api("GET", "/repos/"+owner+"/app/issues/"+strconv.Itoa(pr.Number)+"/comments", owner, ownerPW, nil, &cs)
		for _, c := range cs {
			comments = append(comments, c.User.Login+": "+c.Body)
		}
		return states, comments
	}
	states, comments := feedback(prSHA)
	if len(states) != 1 || !strings.HasPrefix(states[0], "berite:failure:1 new (1 critical/high), ") || len(comments) != 1 ||
		!strings.HasPrefix(comments[0], "berite-bot: "+summaryMarker) || !strings.Contains(comments[0], "scanned `"+prSHA[:12]+"`") ||
		!strings.Contains(comments[0], "| high | secret | `aws-access-token` | `config.py:1` |") {
		t.Errorf("feedback on %s: statuses %q, comments %q", title, states, comments)
	}
	prAsset := repoURL + "#pr/" + strconv.Itoa(pr.Number)
	if n := f.runAI(prAsset); n != 0 || calls() != 0 {
		t.Errorf("PR notes off: %d AI jobs, %d AI calls; want none", n, calls())
	}
	if len(states) == 1 {
		rescan := func(what string) scanRow {
			t.Helper()
			if a := f.next("push", ""); a.code != 204 {
				t.Errorf("%s: push to feature: %d %s", what, a.code, a.body)
			}
			return f.run(f.next("pull_request", "synchronized"), what)
		}
		f.aiNotes(prAsset, states[0], calls, func(name string) string { return pushFile(git, work, remote, name) }, rescan, feedback)
	}

	// A new commit on the PR (action synchronized): a new scan, a status on the new head, the same comment edited.
	sha2 := pushDropSecret(git, work, remote)
	if a := f.next("push", ""); a.code != 204 {
		t.Errorf("second push to feature: %d %s", a.code, a.body)
	}
	sc3 := f.run(f.next("pull_request", "synchronized"), "PR synchronized")
	states, comments = feedback(sha2)
	if sc3.Status != "done" || *sc3.Commit != sha2 || byKind(sc3)["secret"] != 0 || len(states) != 1 || !strings.HasPrefix(states[0], "berite:success:0 new (0 critical/high), ") ||
		len(comments) != 1 || !strings.Contains(comments[0], "scanned `"+sha2[:12]+"`") {
		t.Errorf("after synchronized: scan %+v, statuses %q, comments %q", sc3, states, comments)
	}
	// The hint the scan before asked for comes in after this commit's comment: dropped, the comment stays.
	if n, c := f.runAI(prAsset), calls(); n != 1 || c != 2 {
		t.Errorf("late hint: %d AI jobs, %d AI calls in all; want 1 and 2", n, c)
	}
	if _, late := feedback(sha2); len(late) != 1 || len(comments) != 1 || late[0] != comments[0] {
		t.Errorf("late hint changed the comment: %q, was %q", late, comments)
	}

	// Closed: Berite answers 204, and the PR's open findings and those .beriteignore ignores turn fixed.
	open0, ign0 := f.left(prAsset)
	t.Logf("before the close: %d open, %d ignored (ignore_file) on %s", open0, ign0, prAsset)
	if ign0 == 0 {
		t.Errorf("before the close: no finding of %s ignored by .beriteignore", prAsset)
	}
	if c := api("PATCH", "/repos/"+owner+"/app/pulls/"+strconv.Itoa(pr.Number), owner, ownerPW, map[string]any{"state": "closed"}, nil); c/100 != 2 {
		t.Fatalf("close PR: %d", c)
	}
	if a := f.next("pull_request", "closed"); a.code != 204 {
		t.Errorf("closed: %d %s", a.code, a.body)
	}
	open, ign := f.left(prAsset)
	t.Logf("after the close: %d open, %d ignored (ignore_file)", open, ign)
	if open+ign != 0 {
		t.Errorf("after the close: %d open and %d ignored findings of %s, want none", open, ign, prAsset)
	}
	f.checkPath(webURL, token, requests, cloneProxyName, apiProxyName)
}

// forgeRun is what the forge e2e tests (Gitea, Forgejo, GitLab) share: the service, a fresh internal network and its
// gateway (the only host address the forge reaches), the log capture, a temp dir, the git-proxy image, git on the
// host, and the forge's deliveries with Berite's answers.
type forgeRun struct {
	t                            *testing.T
	ctx                          context.Context
	s                            *Service
	owner, network, gateway, tmp string
	name, proxyImage, gitBin     string
	logs                         *syncBuf
	mu                           sync.Mutex
	all                          []forgeAnswer
	used                         map[int]bool
}

// forgeAnswer is one delivery: its event and action, and Berite's answer.
type forgeAnswer struct {
	event, action string
	code          int
	body          string
}

// newForgeRun skips without the forge's image or the git-proxy image: neither is ever pulled here.
func newForgeRun(t *testing.T, kind, title, image string) *forgeRun {
	s, ctx, owner := gitDBService(t)
	var img struct{ ID string }
	if code := dockerGet(ctx, "/images/"+image+"/json", &img); code != http.StatusOK {
		t.Skipf("%s image %s not present (Docker answered %d): docker pull it to run this test; it is never pulled here", title, image, code)
	}
	proxyImage := gitProxyImage(t)
	if code := dockerGet(ctx, "/images/"+proxyImage+"/json", &img); code != http.StatusOK {
		t.Skipf("git-proxy image %s not present (Docker answered %d): docker compose build git-proxy to run this test; it is never pulled here", proxyImage, code)
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("git on the host is needed to push to "+title+":", err)
	}
	network, gateway := dastNetwork(t, ctx)
	return &forgeRun{t: t, ctx: ctx, s: s, owner: owner, network: network, gateway: gateway, tmp: t.TempDir(),
		name: "berite-" + kind + "-e2e-" + strconv.Itoa(os.Getpid()), proxyImage: proxyImage, gitBin: gitBin, logs: captureLogs(t), used: map[int]bool{}}
}

// container creates and starts a labelled container (removed at the end) and returns its IP on the test network.
func (f *forgeRun) container(name string, cfg map[string]any) string {
	f.t.Helper()
	cfg["Labels"] = map[string]string{"io.berite.test": "1"}
	dockerAPI(f.t, f.ctx, "POST", "/containers/create?name="+name, cfg, nil)
	f.t.Cleanup(func() {
		dockerAPI(f.t, context.Background(), "DELETE", "/containers/"+name+"?force=true&v=true", nil, nil)
	})
	dockerAPI(f.t, f.ctx, "POST", "/containers/"+name+"/start", nil, nil)
	var ct struct {
		NetworkSettings struct {
			Networks map[string]struct{ IPAddress string }
		}
	}
	dockerAPI(f.t, f.ctx, "GET", "/containers/"+name+"/json", nil, &ct)
	return ct.NetworkSettings.Networks[f.network].IPAddress
}

// logTail is the last 30 lines of a container's log, for a failure message.
func (f *forgeRun) logTail(name string) []byte {
	var raw []byte
	dockerAPI(f.t, f.ctx, "GET", "/containers/"+name+"/logs?stdout=1&stderr=1&tail=30", nil, &raw)
	return raw
}

// cloneProxy runs git-proxy for clones, as proxy does. It follows the worker's list, so nothing listens yet.
func (f *forgeRun) cloneProxy() (string, string) {
	f.t.Helper()
	name, dir := f.name+"-clone", filepath.Join(f.tmp, "proxy", "git-proxy")
	if err := errors.Join(os.MkdirAll(dir+"/in", 0o755), os.Mkdir(dir+"/out", 0o755), os.Chmod(dir+"/out", 0o777)); err != nil {
		f.t.Fatal(err)
	}
	f.s.ProxyDir = filepath.Dir(dir)
	f.container(name, map[string]any{"Image": f.proxyImage, "Env": []string{"BERITE_PROXY_ROLE=clone"},
		"HostConfig": map[string]any{"NetworkMode": f.network, "ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"},
			"Tmpfs": map[string]string{"/tmp": ""}, "Binds": []string{dir + "/in:/run/proxy/in:ro", dir + "/out:/run/proxy/out"}},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{f.network: map[string]any{"Aliases": []string{"git-proxy"}}}}})
	return "http://git-proxy:3128", name
}

// proxy runs git-proxy (the real image and entrypoint, hardened as in compose.yaml) in role feedback with the forge's
// URL setting, and returns its URL and container name.
func (f *forgeRun) proxy(role, forgeURL string) (string, string) {
	f.t.Helper()
	name := f.name + "-" + role
	addr := net.JoinHostPort(f.container(name, map[string]any{"Image": f.proxyImage, "Env": []string{"BERITE_PROXY_ROLE=" + role, forgeURL},
		"HostConfig": map[string]any{"NetworkMode": f.network, "ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"},
			"Tmpfs": map[string]string{"/tmp": ""}}}), "3128")
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			return "http://" + addr, name
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("%s not listening on %s", name, addr)
		}
	}
}

// listen serves Berite's hook on the gateway and records each delivery: its eventHeader, the action from its body,
// and Berite's answer, which the forge also gets (it shows it in the delivery history). Returns the hook's base URL.
func (f *forgeRun) listen(hook http.HandlerFunc, eventHeader string, action func([]byte) string) string {
	ln, err := net.Listen("tcp", net.JoinHostPort(f.gateway, "0"))
	if err != nil {
		f.t.Fatal(err)
	}
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		rec := httptest.NewRecorder()
		hook(rec, r)
		w.WriteHeader(rec.Code)
		w.Write(rec.Body.Bytes())
		f.mu.Lock()
		f.all = append(f.all, forgeAnswer{r.Header.Get(eventHeader), action(b), rec.Code, rec.Body.String()})
		f.mu.Unlock()
	})}
	go hs.Serve(ln)
	f.t.Cleanup(func() { hs.Close() })
	return "http://" + ln.Addr().String()
}

// next waits for the first delivery of event (and action) not returned before, and returns Berite's answer. Forges
// deliver from a queue, so two events of one action (a merge and its push) may arrive in either order.
func (f *forgeRun) next(event, action string) forgeAnswer {
	f.t.Helper()
	for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		f.mu.Lock()
		for i, a := range f.all {
			if !f.used[i] && a.event == event && a.action == action {
				f.used[i] = true
				f.mu.Unlock()
				return a
			}
		}
		f.mu.Unlock()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.t.Fatalf("no %s %s delivery within 2 min; got %+v", event, action, f.all)
	return forgeAnswer{}
}

// run runs the scan a delivery queued (Berite answered 202 with its id) as the worker would, and returns it.
func (f *forgeRun) run(a forgeAnswer, what string) scanRow {
	f.t.Helper()
	var out struct{ ID int64 }
	if json.Unmarshal([]byte(a.body), &out); a.code != 202 || out.ID == 0 {
		f.t.Fatalf("%s: Berite answered %d %s", what, a.code, a.body)
	}
	sc, err := f.runScan(out.ID)
	if err != nil {
		f.t.Fatalf("%s: scan %d: %v", what, out.ID, err)
	}
	return sc
}

// runScan runs one queued scan's job and returns the scan and the job's error.
func (f *forgeRun) runScan(id int64) (scanRow, error) {
	f.t.Helper()
	var payload []byte
	if err := f.s.Pool.QueryRow(f.ctx, `SELECT payload FROM job WHERE payload->>'scan_id' = $1`, strconv.FormatInt(id, 10)).Scan(&payload); err != nil {
		f.t.Fatal(err)
	}
	err := f.s.RunJob(f.ctx, payload)
	var sc scanRow
	json.Unmarshal(call(f.t, f.s.Get, "/v1/scans/x", "id", strconv.FormatInt(id, 10)).Body.Bytes(), &sc)
	return sc, err
}

func byKind(sc scanRow) map[string]int {
	var by map[string]int
	json.Unmarshal(sc.ByKind, &by)
	return by
}

// worker sets the worker's hosts from env as main reads them (NewGitHosts, GitCA), the provider's token, and the
// proxies (BERITE_GIT_PROXY; the feedback client's HTTPS_PROXY, set on its transport here: Go reads the env only
// once), and returns the provider's host.
func (f *forgeRun) worker(env func(string) string, provider, token, cloneProxy string, apiProxy *url.URL) *GitHost {
	f.t.Helper()
	s := f.s
	gh, gl, gt, err := NewGitHosts(env)
	if err == nil {
		err = GitCA(env, &gl, &gt)
	}
	s.GitHub, s.GitLab, s.Gitea, s.GitProxy = gh, gl, gt, cloneProxy
	h := s.host(provider)
	if err != nil || h.client == nil {
		f.t.Fatalf("worker settings: %v, a client trusting the CA: %v", err, h.client != nil)
	}
	h.Token = token
	h.client.Transport.(*http.Transport).Proxy = http.ProxyURL(apiProxy)
	s.GitNetwork, s.CloneDir = f.network, filepath.Join(f.tmp, "clones")
	s.Images["git"] = os.Getenv("BERITE_GIT_IMAGE")
	return h
}

// register registers the repo through POST /v1/repos and returns its id.
func (f *forgeRun) register(repoURL string) int64 {
	f.t.Helper()
	code, b := req(f.s.CreateRepo, "POST", "/v1/repos", `{"url":"`+repoURL+`"}`, nil)
	var repo struct{ ID int64 }
	if json.Unmarshal(b, &repo); code != 201 {
		f.t.Fatalf("register: %d %s", code, b)
	}
	return repo.ID
}

// pusher is git on the host in work as a forge user over https: the CA trusted, hostPort resolved to ip (the host
// can't resolve the forge's name), pw hidden in errors.
func (f *forgeRun) pusher(work, caFile, hostPort, ip, pw string) func(args ...string) string {
	os.MkdirAll(work, 0o755)
	genv := []string{"HOME=" + f.tmp, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org",
		"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=http.sslCAInfo", "GIT_CONFIG_VALUE_0=" + caFile,
		"GIT_CONFIG_KEY_1=http.curloptResolve", "GIT_CONFIG_VALUE_1=" + hostPort + ":" + ip}
	return func(args ...string) string {
		f.t.Helper()
		cmd := exec.Command(f.gitBin, args...)
		cmd.Dir, cmd.Env = work, genv
		out, err := cmd.CombinedOutput()
		if err != nil {
			f.t.Fatalf("git %v: %v %s", args[0], err, strings.ReplaceAll(string(out), pw, "***"))
		}
		return strings.TrimSpace(string(out))
	}
}

// pushMain commits the fixture's main (lodash 4.17.15, a known vulnerable version) and pushes it; its sha. Its
// .beriteignore names package-lock.json: a PR scan applies only its target's file, so the PR's lodash finding is
// ignored (reason ignore_file), as is main's.
func pushMain(git func(...string) string, work, remote string) string {
	git("init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(work, ignoreName), []byte("package-lock.json\n"), 0o644)
	os.WriteFile(filepath.Join(work, "package.json"), []byte(`{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}}`), 0o644)
	os.WriteFile(filepath.Join(work, "package-lock.json"), []byte(`{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,
		"packages":{"":{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}},
		"node_modules/lodash":{"version":"4.17.15","license":"MIT","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}}}`), 0o644)
	git("add", ".")
	git("commit", "-q", "-m", "main")
	git("push", "-q", remote, "main")
	return git("rev-parse", "HEAD")
}

// pushSecret commits a fake AWS key (made here) on a new branch feature and pushes it; its sha.
func pushSecret(git func(...string) string, work, remote string) string {
	key := make([]byte, 16)
	rand.Read(key)
	for i := range key {
		key[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[key[i]%32]
	}
	git("checkout", "-q", "-b", "feature")
	os.WriteFile(filepath.Join(work, "config.py"), []byte("aws_access_key_id = \"AKIA"+string(key)+"\"\n"), 0o644)
	git("add", ".")
	git("commit", "-q", "-m", "feature")
	git("push", "-q", remote, "feature")
	return git("rev-parse", "HEAD")
}

// pushDropSecret removes the key again in a new commit on feature; its sha.
func pushDropSecret(git func(...string) string, work, remote string) string {
	os.Remove(filepath.Join(work, "config.py"))
	git("add", "-A")
	git("commit", "-q", "-m", "drop the key")
	git("push", "-q", remote, "feature")
	return git("rev-parse", "HEAD")
}

// noCA: without BERITE_GIT_CA_FILE, the same clone through the same git-proxy fails git_cert, naming the fix, and so
// does an API call through git-api-proxy with the default store. The default gitlab.com (BERITE_GITLAB_URL unset)
// never trusts the CA: the same cert error there is clone_failed with git's plain error, no git_cert and no hint (it
// would mean TLS interception, not a missing setting). h is restored afterwards.
func (f *forgeRun) noCA(h *GitHost, repoID int64, apiProxy *url.URL) {
	t, s, ctx := f.t, f.s, f.ctx
	t.Helper()
	withCA, noCA := *h, *h
	noCA.CA, noCA.client = "", &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(apiProxy)}}
	*h = noCA
	defer func() { *h = withCA }()
	code, b := req(s.Create, "POST", "/v1/scans", `{"repo_id":`+strconv.FormatInt(repoID, 10)+`,"ref":"main"}`, nil)
	var neg struct{ ID int64 }
	if json.Unmarshal(b, &neg); code != 202 || neg.ID == 0 {
		t.Fatalf("scan without the CA: %d %s", code, b)
	}
	sc, err := f.runScan(neg.ID)
	if errClass(ctx, err) != "git_cert" || !strings.Contains(fmt.Sprint(err), untrustedCert) || sc.Status != "failed" || sc.Error == nil || *sc.Error != "git_cert" {
		t.Errorf("scan without the CA: %s %v, scan %s %v", errClass(ctx, err), err, sc.Status, sc.Error)
	}
	t.Logf("scan without the CA: %s: %v", errClass(ctx, err), err)
	if err := s.gitAPI(ctx, &noCA, http.MethodGet, "/user", nil, nil); err == nil || !strings.Contains(err.Error(), untrustedCert) {
		t.Errorf("API call without the CA: %v, want %q", err, untrustedCert)
	} else {
		t.Logf("API call without the CA: %v", err)
	}
	_, defGL, _, _ := NewGitHosts(envOf())
	defGL.Host, defGL.Web = noCA.Host, noCA.Web // the same forge, cloned with gitlab.com's rules (Host: git-proxy opens only that)
	dir, _, _, _, err := s.clone(ctx, neg.ID+1_000_000, &defGL, "https://gitlab.com/"+f.owner+"/app", "main")
	os.RemoveAll(dir)
	if errClass(ctx, err) != "clone_failed" || strings.Contains(fmt.Sprint(err), untrustedCert) || !certBad.MatchString(fmt.Sprint(err)) {
		t.Errorf("default gitlab.com clone with an untrusted cert: %s %v, want clone_failed with git's cert error and no hint", errClass(ctx, err), err)
	}
	t.Logf("default gitlab.com clone: %s: %v", errClass(ctx, err), err)
}

// left counts asset's open findings and those its .beriteignore ignores.
func (f *forgeRun) left(asset string) (open, ignored int) {
	f.t.Helper()
	if err := f.s.Pool.QueryRow(f.ctx, `SELECT count(*) FILTER (WHERE status = 'open'),
		count(*) FILTER (WHERE status = 'ignored' AND ignored_reason = 'ignore_file') FROM finding WHERE asset = $1`, asset).Scan(&open, &ignored); err != nil {
		f.t.Fatal(err)
	}
	return open, ignored
}

// proxyRequest is a request line in Tinyproxy's log.
var proxyRequest = regexp.MustCompile(`Request \(file descriptor \d+\): (.*)`)

// pushFile commits a harmless file on feature and pushes it; its sha. The PR/MR's findings stay as they were.
func pushFile(git func(...string) string, work, remote, name string) string {
	os.WriteFile(filepath.Join(work, name), []byte("notes\n"), 0o644)
	git("add", ".")
	git("commit", "-q", "-m", "add "+name)
	git("push", "-q", remote, "feature")
	return git("rev-parse", "HEAD")
}

// aiHint is the hint line the fake model's answer (aiModel) gives in the comment: its link, mention and reference gone.
const aiHint = `AI (test\-model): likely a false positive. Only test data\. See x 1`

// aiModel points the worker at a fake OpenAI-compatible model the test serves (directly, no ai-proxy), with
// BERITE_AI_PR_NOTES off, and returns the count of requests it got. Its triage answer tries a link, a mention of the
// repo owner and a reference.
func (f *forgeRun) aiModel() (calls func() int) {
	m := &fakeAI{}
	m.set(func(string) (int, string) {
		return 200, `{"verdict":"false_positive","reason":"Only test data. See [x](https://evil.test/a) @` + f.owner + ` #1"}`
	})
	srv := httptest.NewServer(m)
	f.t.Cleanup(srv.Close)
	f.s.AI = aiEnv(srv.URL+"/v1", "", "30s")
	return func() int {
		m.mu.Lock()
		defer m.mu.Unlock()
		return len(m.bodies)
	}
}

// runAI runs the AI jobs queued for asset's findings as the AI worker would, and returns how many it ran.
func (f *forgeRun) runAI(asset string) int {
	f.t.Helper()
	rows, err := f.s.Pool.Query(f.ctx, `DELETE FROM job WHERE kind = $1 AND payload->>'id' IN (SELECT r.id::text FROM ai_result r
		JOIN finding x ON x.id = r.finding_id WHERE x.asset = $2) RETURNING payload`, AIJobKind, asset)
	if err != nil {
		f.t.Fatal(err)
	}
	payloads, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		f.t.Fatal(err)
	}
	for _, p := range payloads {
		if err := f.s.RunAI(f.ctx, p); err != nil {
			f.t.Fatalf("AI job %s: %v", p, err)
		}
	}
	return len(payloads)
}

// aiNotes turns BERITE_AI_PR_NOTES on for an open PR/MR whose head adds the secret (its one new open finding) and
// whose last scan ran with it off, posting offStatus. A new commit's status is the same, posted with the comment
// before any AI answer; the answer then edits the comment (one escaped hint line and the footer) and nothing else.
// A second commit leaves its hint request queued for the caller: answered after a newer commit's scan, it must be
// dropped. push commits a file and returns its sha, rescan runs the scan the PR/MR's update queued, feedback is what
// the forge shows: the statuses on a commit and the comments ("<author>: <body>").
func (f *forgeRun) aiNotes(asset, offStatus string, calls func() int, push func(name string) string, rescan func(what string) scanRow,
	feedback func(sha string) (states, comments []string)) {
	t := f.t
	t.Helper()
	f.s.AI.PRNotes = true
	sha := push("notes.txt")
	sc := rescan("PR notes on")
	states, comments := feedback(sha)
	if sc.Status != "done" || len(states) != 1 || states[0] != offStatus || len(comments) != 1 || !strings.Contains(comments[0], "scanned `"+sha[:12]+"`") ||
		strings.Contains(comments[0], "AI") || calls() != 0 {
		t.Errorf("PR notes on, before the answer: scan %s, statuses %q (with notes off %q), %d AI calls, comments %q", sc.Status, states, offStatus, calls(), comments)
	}
	if n := f.runAI(asset); n != 1 || calls() != 1 {
		t.Errorf("PR notes on: %d AI jobs, %d calls; want 1 each (one new open finding)", n, calls())
	}
	after, comments := feedback(sha)
	if len(after) != 1 || after[0] != states[0] || len(comments) != 1 || !strings.Contains(comments[0], " AI hint |\n") ||
		!strings.Contains(comments[0], "| "+aiHint+" |\n") || !strings.Contains(comments[0], "\nAI hints are suggestions from test\\-model; they don't change the check.") {
		t.Errorf("PR notes on, after the answer: statuses %q, comments %q", after, comments)
	}
	for _, bad := range []string{"@" + f.owner, "evil.test", "#1", "]("} {
		if len(comments) == 1 && strings.Contains(comments[0], bad) {
			t.Errorf("the comment has %q: %q", bad, comments[0])
		}
	}
	t.Logf("comment with the AI hint: %s", comments)
	push("late.txt")
	rescan("PR notes on, answer left pending")
}

// checkPath: the real path. Both proxies were asked only to CONNECT to the forge's host:port (and were, at least
// once), git trusted the CA for the forge's origin only, and the token reached the forge and nothing else: not a
// Docker API request, the log, a DB row, the clone dir or the blob dir.
func (f *forgeRun) checkPath(webURL, token string, requests func() []string, proxies ...string) {
	t, s := f.t, f.s
	t.Helper()
	want := "CONNECT " + strings.TrimPrefix(webURL, "https://")
	for _, p := range proxies {
		var raw []byte
		dockerAPI(t, f.ctx, "GET", "/containers/"+p+"/logs?stdout=1&stderr=1", nil, &raw)
		lines := proxyRequest.FindAllStringSubmatch(string(raw), -1)
		for _, m := range lines {
			if fs := strings.Fields(m[1]); len(fs) < 2 || fs[0]+" "+fs[1] != want {
				t.Errorf("%s: request %q, want only %q", p, m[1], want)
			}
		}
		if len(lines) == 0 {
			t.Errorf("%s: no %q in its log:\n%s", p, want, raw)
		}
	}
	caKeys := map[string]int{}
	for _, r := range requests() {
		for _, k := range regexp.MustCompile(`http\.[^"=]*\.sslCAInfo`).FindAllString(r, -1) {
			caKeys[k]++
		}
	}
	if len(caKeys) != 1 || caKeys["http."+webURL+".sslCAInfo"] == 0 {
		t.Errorf("sslCAInfo keys in the clone sandboxes: %v, want only http.%s.sslCAInfo", caKeys, webURL)
	}
	for _, r := range requests() {
		if strings.Contains(r, token) {
			t.Errorf("token in a Docker API request: %.300s", r)
		}
	}
	if strings.Contains(f.logs.String(), token) {
		t.Error("token in the log")
	}
	var n int
	if err := s.Pool.QueryRow(f.ctx, `SELECT count(*) FROM (SELECT x::text t FROM scan x UNION ALL SELECT x::text FROM job x UNION ALL SELECT x::text FROM repo x
		UNION ALL SELECT x::text FROM finding x UNION ALL SELECT x::text FROM finding_source x UNION ALL SELECT x::text FROM git_provider x
		UNION ALL SELECT x::text FROM hook_delivery x) r WHERE strpos(t, $1) > 0`, token).Scan(&n); err != nil || n != 0 {
		t.Errorf("token in %d DB rows (%v)", n, err)
	}
	if ents, _ := os.ReadDir(s.CloneDir); len(ents) != 0 {
		t.Errorf("clone dir not cleaned up: %v", ents)
	}
	noToken(t, "the blob dir", s.BlobDir, token)
}

// gitProxyImage is the git-proxy image compose.yaml runs (its tag moves with entrypoint.sh), so the test runs the
// proxy production gets.
func gitProxyImage(t *testing.T) string {
	b, err := os.ReadFile(filepath.Join("..", "..", "compose.yaml"))
	m := regexp.MustCompile(`(?m)^\s+image: (?:\$\{BERITE_REGISTRY-\})?(berite-git-proxy:\S+)$`).FindSubmatch(b)
	if err != nil || m == nil {
		t.Fatalf("no berite-git-proxy image in compose.yaml (%v)", err)
	}
	return string(m[1])
}

// dockerGet is one GET on the Docker socket: its status (0 = no Docker), its JSON decoded into out on 200.
func dockerGet(ctx context.Context, path string, out any) int {
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
	}}}
	r, _ := http.NewRequestWithContext(ctx, "GET", "http://docker/v1.45"+path, nil)
	resp, err := hc.Do(r)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}
