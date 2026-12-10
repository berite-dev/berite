package scan

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
// that comment in place; closing the PR fixes its findings. Gitea answers what Berite posted. The token reaches Gitea
// and appears nowhere else: not in the Docker API requests, the log, the DB, the clone dir or the blob dir. Needs
// DATABASE_URL, BERITE_VULNDB_DIR, the Docker socket, the git image (BERITE_GIT_IMAGE or berite-git:2.54.0), the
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
	s, ctx, owner := gitDBService(t)
	title := strings.ToUpper(kind[:1]) + kind[1:]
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
	logs := captureLogs(t)
	tmp := t.TempDir()
	adminPW, ownerPW, botPW, secret := randHex(16), randHex(16), randHex(16), randHex(32)
	webHost := kind + ".berite.test"
	webURL := "https://" + webHost + ":3000"
	caPEM, leaf := testCA(t, webHost)
	caFile := filepath.Join(tmp, "git-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)

	// Gitea or Forgejo (both read GITEA__ settings): SQLite, https on :3000 with the leaf (passed in env, written by the
	// container itself), as <kind>.berite.test.
	name := "berite-" + kind + "-e2e-" + strconv.Itoa(os.Getpid())
	env := []string{"GITEA__database__DB_TYPE=sqlite3", "GITEA__security__INSTALL_LOCK=true", "GITEA__server__ROOT_URL=" + webURL + "/",
		"GITEA__server__PROTOCOL=https", "GITEA__server__CERT_FILE=/var/lib/gitea/tls/cert.pem", "GITEA__server__KEY_FILE=/var/lib/gitea/tls/key.pem",
		"GITEA__server__HTTP_PORT=3000", "GITEA__server__DISABLE_SSH=true", "GITEA__server__START_SSH_SERVER=false", "GITEA__server__OFFLINE_MODE=true",
		"GITEA__service__DISABLE_REGISTRATION=true", "GITEA__mailer__ENABLED=false", "GITEA__cron.update_checker__ENABLED=false",
		"GITEA__picture__DISABLE_GRAVATAR=true", "GITEA__webhook__ALLOWED_HOST_LIST=private", "GITEA__repository__DEFAULT_BRANCH=main", "ADMIN_PW=" + adminPW,
		"TLS_CERT=" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})),
		"TLS_KEY=" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))}
	dockerAPI(t, ctx, "POST", "/containers/create?name="+name, map[string]any{"Image": image, "Env": env, "Labels": map[string]string{"io.berite.test": "1"},
		"Cmd": []string{"sh", "-c", `mkdir -p /var/lib/gitea/tls && printf %s "$TLS_CERT" >/var/lib/gitea/tls/cert.pem && printf %s "$TLS_KEY" >/var/lib/gitea/tls/key.pem && ` +
			`gitea -c "$GITEA_APP_INI" migrate >/dev/null && gitea -c "$GITEA_APP_INI" admin user create --admin --username beriteadmin ` +
			`--password "$ADMIN_PW" --email admin@gitea.test --must-change-password=false >/dev/null && exec gitea -c "$GITEA_APP_INI" web`},
		"HostConfig":       map[string]any{"NetworkMode": network},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{network: map[string]any{"Aliases": []string{webHost}}}}}, nil)
	t.Cleanup(func() {
		dockerAPI(t, context.Background(), "DELETE", "/containers/"+name+"?force=true&v=true", nil, nil)
	})
	dockerAPI(t, ctx, "POST", "/containers/"+name+"/start", nil, nil)
	ip := func(container string) string {
		var ct struct {
			NetworkSettings struct {
				Networks map[string]struct{ IPAddress string }
			}
		}
		dockerAPI(t, ctx, "GET", "/containers/"+container+"/json", nil, &ct)
		return ct.NetworkSettings.Networks[network].IPAddress
	}
	webIP := ip(name)
	// The test's own calls go to the IP (so a PR opened here gets an html_url on the IP), verified against the CA.
	base := "https://" + webIP + ":3000"
	seed := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: webHost}}}

	// git-proxy (clone) and git-api-proxy (feedback): the real image and entrypoint, hardened as in compose.yaml.
	proxy := func(role string) (addr, container string) {
		container = name + "-" + role
		dockerAPI(t, ctx, "POST", "/containers/create?name="+container, map[string]any{"Image": proxyImage, "Labels": map[string]string{"io.berite.test": "1"},
			"Env": []string{"BERITE_PROXY_ROLE=" + role, "BERITE_GITEA_URL=" + webURL},
			"HostConfig": map[string]any{"NetworkMode": network, "ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"},
				"Tmpfs": map[string]string{"/tmp": ""}}}, nil)
		t.Cleanup(func() {
			dockerAPI(t, context.Background(), "DELETE", "/containers/"+container+"?force=true&v=true", nil, nil)
		})
		dockerAPI(t, ctx, "POST", "/containers/"+container+"/start", nil, nil)
		addr = net.JoinHostPort(ip(container), "3128")
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s not listening on %s", container, addr)
			}
		}
		return "http://" + addr, container
	}
	cloneProxy, cloneProxyName := proxy("clone")
	apiProxy, apiProxyName := proxy("feedback")
	apiProxyURL, _ := url.Parse(apiProxy)
	proxyLog := func(container string) string {
		var raw []byte
		dockerAPI(t, ctx, "GET", "/containers/"+container+"/logs?stdout=1&stderr=1", nil, &raw)
		return string(raw)
	}
	type answer struct {
		event, action string
		code          int
		body          string
	}
	var mu sync.Mutex
	var all []answer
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
			var raw []byte
			dockerAPI(t, ctx, "GET", "/containers/"+name+"/logs?stdout=1&stderr=1&tail=30", nil, &raw)
			t.Fatalf("%s not up after 90 s: %s", title, raw)
		}
	}

	// Berite's side: the hook on the gateway (the only host address the forge can reach), the clone sandbox on the network.
	ln, err := net.Listen("tcp", net.JoinHostPort(gateway, "0"))
	if err != nil {
		t.Fatal(err)
	}
	s.GiteaSecret = secret
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		var ev struct{ Action string }
		json.Unmarshal(b, &ev)
		rec := httptest.NewRecorder()
		s.GiteaHook(rec, r)
		w.WriteHeader(rec.Code) // the forge records Berite's answer in its delivery history
		w.Write(rec.Body.Bytes())
		mu.Lock()
		all = append(all, answer{r.Header.Get("X-" + title + "-Event"), ev.Action, rec.Code, rec.Body.String()})
		mu.Unlock()
	})}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	// next waits for the first unseen delivery of event (and action) and returns Berite's answer.
	seen := 0
	next := func(event, action string) answer {
		t.Helper()
		for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			mu.Lock()
			for i := seen; i < len(all); i++ {
				if all[i].event == event && all[i].action == action {
					seen = i + 1
					a := all[i]
					mu.Unlock()
					return a
				}
			}
			mu.Unlock()
		}
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("no %s %s delivery within 60 s; got %+v", event, action, all)
		return answer{}
	}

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
		"config": map[string]string{"url": "http://" + ln.Addr().String() + "/v1/hooks/gitea", "content_type": "json", "secret": secret}}, nil); c != 201 {
		t.Fatalf("create webhook: %d", c)
	}
	repoURL := webURL + "/" + owner + "/app"
	// The worker's settings: the hosts and BERITE_GIT_CA_FILE as main reads them, the token, and the proxies
	// (BERITE_GIT_PROXY; the feedback client's HTTPS_PROXY, set on its transport here: Go reads the env only once).
	workerEnv := envOf("BERITE_GITLAB_URL", "https://gitlab.test", "BERITE_GITEA_URL", webURL, "BERITE_GIT_CA_FILE", caFile)
	gh, gl, gt, err := NewGitHosts(workerEnv)
	if err == nil {
		err = GitCA(workerEnv, &gl, &gt)
	}
	s.GitHub, s.GitLab, s.Gitea, s.GitProxy = gh, gl, gt, cloneProxy
	h := &s.Gitea
	if err != nil || h.client == nil {
		t.Fatalf("worker settings: %v, a client trusting the CA: %v", err, h.client != nil)
	}
	h.Token = token
	h.client.Transport.(*http.Transport).Proxy = http.ProxyURL(apiProxyURL)
	s.GitNetwork, s.CloneDir = network, filepath.Join(tmp, "clones")
	s.Images["git"] = os.Getenv("BERITE_GIT_IMAGE")
	sock, requests := recordDocker(t)
	s.Docker = docker.New(sock)
	code, b := req(s.CreateRepo, "POST", "/v1/repos", `{"url":"`+repoURL+`"}`, nil)
	var repo struct{ ID int64 }
	if json.Unmarshal(b, &repo); code != 201 {
		t.Fatalf("register: %d %s", code, b)
	}

	// The fixture, pushed by the owner over https (the CA, the name resolved to the forge's IP): main = lodash 4.17.15;
	// feature = main + a secret.
	work := filepath.Join(tmp, "work")
	os.MkdirAll(work, 0o755)
	genv := []string{"HOME=" + tmp, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org",
		"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=http.sslCAInfo", "GIT_CONFIG_VALUE_0=" + caFile,
		"GIT_CONFIG_KEY_1=http.curloptResolve", "GIT_CONFIG_VALUE_1=" + webHost + ":3000:" + webIP}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(gitBin, args...)
		cmd.Dir, cmd.Env = work, genv
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args[0], err, strings.ReplaceAll(string(out), ownerPW, "***"))
		}
		return strings.TrimSpace(string(out))
	}
	remote := "https://" + owner + ":" + ownerPW + "@" + webHost + ":3000/" + owner + "/app.git"
	git("init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(work, "package.json"), []byte(`{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}}`), 0o644)
	os.WriteFile(filepath.Join(work, "package-lock.json"), []byte(`{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,
		"packages":{"":{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}},
		"node_modules/lodash":{"version":"4.17.15","license":"MIT","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}}}`), 0o644)
	git("add", ".")
	git("commit", "-q", "-m", "main")
	git("push", "-q", remote, "main")
	runHook := func(a answer, what string) scanRow {
		t.Helper()
		var out struct{ ID int64 }
		if json.Unmarshal([]byte(a.body), &out); a.code != 202 || out.ID == 0 {
			t.Fatalf("%s: Berite answered %d %s", what, a.code, a.body)
		}
		var payload []byte
		if err := s.Pool.QueryRow(ctx, `SELECT payload FROM job WHERE payload->>'scan_id' = $1`, strconv.FormatInt(out.ID, 10)).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		if err := s.RunJob(ctx, payload); err != nil {
			t.Fatalf("%s: scan %d: %v", what, out.ID, err)
		}
		var sc scanRow
		json.Unmarshal(call(t, s.Get, "/v1/scans/x", "id", strconv.FormatInt(out.ID, 10)).Body.Bytes(), &sc)
		return sc
	}
	byKind := func(sc scanRow) map[string]int {
		var by map[string]int
		json.Unmarshal(sc.ByKind, &by)
		return by
	}
	mainSHA := git("rev-parse", "HEAD")
	sc1 := runHook(next("push", ""), "push to main")
	if sc1.Status != "done" || *sc1.Ref != "HEAD" || *sc1.Commit != mainSHA || sc1.PR != nil || byKind(sc1)["dependency"] < 1 {
		t.Fatalf("main scan: %+v %s", sc1, sc1.ByKind)
	}

	// Without BERITE_GIT_CA_FILE: the same clone through the same git-proxy fails git_cert, naming the fix, and so
	// does an API call through git-api-proxy with the default store.
	withCA, noCA := *h, *h
	noCA.CA, noCA.client = "", &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(apiProxyURL)}}
	*h = noCA
	code, b = req(s.Create, "POST", "/v1/scans", `{"repo_id":`+strconv.FormatInt(repo.ID, 10)+`,"ref":"main"}`, nil)
	var neg struct{ ID int64 }
	if json.Unmarshal(b, &neg); code != 202 || neg.ID == 0 {
		t.Fatalf("scan without the CA: %d %s", code, b)
	}
	var payload []byte
	if err := s.Pool.QueryRow(ctx, `SELECT payload FROM job WHERE payload->>'scan_id' = $1`, strconv.FormatInt(neg.ID, 10)).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	err = s.RunJob(ctx, payload)
	var sc scanRow
	json.Unmarshal(call(t, s.Get, "/v1/scans/x", "id", strconv.FormatInt(neg.ID, 10)).Body.Bytes(), &sc)
	if errClass(ctx, err) != "git_cert" || !strings.Contains(fmt.Sprint(err), untrustedCert) || sc.Status != "failed" || sc.Error == nil || *sc.Error != "git_cert" {
		t.Errorf("scan without the CA: %s %v, scan %s %v", errClass(ctx, err), err, sc.Status, sc.Error)
	}
	t.Logf("scan without the CA: %s: %v", errClass(ctx, err), err)
	if err := s.gitAPI(ctx, &noCA, http.MethodGet, "/user", nil, nil); err == nil || !strings.Contains(err.Error(), untrustedCert) {
		t.Errorf("API call without the CA: %v, want %q", err, untrustedCert)
	} else {
		t.Logf("API call without the CA: %v", err)
	}
	// The default gitlab.com (BERITE_GITLAB_URL unset) never trusts the CA: the same cert error there is clone_failed
	// with git's plain error, no git_cert and no hint (it would mean TLS interception, not a missing setting).
	_, defGL, _, _ := NewGitHosts(envOf())
	defGL.Web = noCA.Web // tests point Web at a local server: the same forge, cloned as gitlab.com
	dir, _, _, _, err := s.clone(ctx, neg.ID+1_000_000, &defGL, "https://gitlab.com/"+owner+"/app", "main")
	os.RemoveAll(dir)
	if errClass(ctx, err) != "clone_failed" || strings.Contains(fmt.Sprint(err), untrustedCert) || !certBad.MatchString(fmt.Sprint(err)) {
		t.Errorf("default gitlab.com clone with an untrusted cert: %s %v, want clone_failed with git's cert error and no hint", errClass(ctx, err), err)
	}
	t.Logf("default gitlab.com clone: %s: %v", errClass(ctx, err), err)
	*h = withCA

	key := make([]byte, 16)
	rand.Read(key)
	for i := range key {
		key[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[key[i]%32]
	}
	git("checkout", "-q", "-b", "feature")
	os.WriteFile(filepath.Join(work, "config.py"), []byte("aws_access_key_id = \"AKIA"+string(key)+"\"\n"), 0o644)
	git("add", ".")
	git("commit", "-q", "-m", "feature")
	prSHA := git("rev-parse", "HEAD")
	git("push", "-q", remote, "feature")
	if a := next("push", ""); a.code != 204 { // not the default branch
		t.Errorf("push to feature: %d %s", a.code, a.body)
	}
	var pr struct{ Number int }
	if c := api("POST", "/repos/"+owner+"/app/pulls", owner, ownerPW, map[string]any{"head": "feature", "base": "main", "title": "Add config"}, &pr); c != 201 {
		t.Fatalf("open PR: %d", c)
	}
	// Opened through the API on the forge's IP, so this delivery's html_url is http://<ip>/…: Berite goes by full_name.
	sc2 := runHook(next("pull_request", "opened"), "PR opened")
	if sc2.Status != "done" || *sc2.Commit != prSHA || sc2.PR == nil || *sc2.PR != pr.Number || byKind(sc2)["secret"] != 1 {
		t.Errorf("PR scan: %+v %s", sc2, sc2.ByKind)
	}
	// What the forge shows on the PR: the bot's status on the head and exactly one comment by the bot.
	feedback := func(sha string) (states []string, comments []string) {
		t.Helper()
		var st []struct{ Status, Context, Description string }
		api("GET", "/repos/"+owner+"/app/commits/"+sha+"/statuses", owner, ownerPW, nil, &st)
		for _, x := range st {
			states = append(states, x.Context+":"+x.Status+":"+x.Description)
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

	// A new commit on the PR (action synchronized): a new scan, a status on the new head, the same comment edited.
	os.Remove(filepath.Join(work, "config.py"))
	git("add", "-A")
	git("commit", "-q", "-m", "drop the key")
	sha2 := git("rev-parse", "HEAD")
	git("push", "-q", remote, "feature")
	if a := next("push", ""); a.code != 204 {
		t.Errorf("second push to feature: %d %s", a.code, a.body)
	}
	sc3 := runHook(next("pull_request", "synchronized"), "PR synchronized")
	states, comments = feedback(sha2)
	if sc3.Status != "done" || *sc3.Commit != sha2 || byKind(sc3)["secret"] != 0 || len(states) != 1 || !strings.HasPrefix(states[0], "berite:success:0 new (0 critical/high), ") ||
		len(comments) != 1 || !strings.Contains(comments[0], "scanned `"+sha2[:12]+"`") {
		t.Errorf("after synchronized: scan %+v, statuses %q, comments %q", sc3, states, comments)
	}

	// Closed: Berite answers 204 and the PR's remaining open findings turn fixed.
	if c := api("PATCH", "/repos/"+owner+"/app/pulls/"+strconv.Itoa(pr.Number), owner, ownerPW, map[string]any{"state": "closed"}, nil); c/100 != 2 {
		t.Fatalf("close PR: %d", c)
	}
	if a := next("pull_request", "closed"); a.code != 204 {
		t.Errorf("closed: %d %s", a.code, a.body)
	}
	var open int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM finding WHERE asset = $1 AND status = 'open'`, repoURL+"#pr/"+strconv.Itoa(pr.Number)).Scan(&open)
	if open != 0 {
		t.Errorf("%d findings of the closed PR still open", open)
	}

	// The real path: both proxies saw a CONNECT to the forge's name, and git trusted the CA for that origin only.
	for _, p := range []string{cloneProxyName, apiProxyName} {
		if l := proxyLog(p); !strings.Contains(l, "CONNECT "+webHost+":3000") {
			t.Errorf("%s: no CONNECT %s:3000 in its log:\n%s", p, webHost, l)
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

	// The token: nowhere but on its way to the forge.
	for _, r := range requests() {
		if strings.Contains(r, token) {
			t.Errorf("token in a Docker API request: %.300s", r)
		}
	}
	if strings.Contains(logs.String(), token) {
		t.Error("token in the log")
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT x::text t FROM scan x UNION ALL SELECT x::text FROM job x UNION ALL SELECT x::text FROM repo x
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
	m := regexp.MustCompile(`(?m)^\s+image: (berite-git-proxy:\S+)$`).FindSubmatch(b)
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
