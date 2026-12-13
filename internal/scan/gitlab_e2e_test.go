package scan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

// gitlabImage is the GitLab the e2e test runs: gitlab/gitlab-ce:19.6.3-ce.0 (Omnibus, about 5.4 GB), pinned by
// digest. The test never pulls it; without it the test skips, so CI runs it only where the image was pulled.
const gitlabImage = "gitlab/gitlab-ce@sha256:e77539eb7fdda954ae9abee29c893656b3e9978e123765bab4c409e742a1bc1e"

// gitlabOmnibus turns off what Berite doesn't need (monitoring, registry, Pages, KAS, mail, packages, usage data)
// and keeps one Puma process and a few Sidekiq threads, so GitLab fits the test's 5 GiB. Settings aren't cached, so
// Sidekiq sends the first push's webhook with the seed's outbound allowlist, not a 60 s old copy that blocks it.
const gitlabOmnibus = `letsencrypt['enable'] = false
nginx['ssl_certificate'] = '/etc/gitlab/ssl/leaf.pem'
nginx['ssl_certificate_key'] = '/etc/gitlab/ssl/leaf.key'
prometheus_monitoring['enable'] = false
alertmanager['enable'] = false
gitlab_exporter['enable'] = false
node_exporter['enable'] = false
redis_exporter['enable'] = false
postgres_exporter['enable'] = false
registry['enable'] = false
gitlab_rails['registry_enabled'] = false
gitlab_pages['enable'] = false
gitlab_kas['enable'] = false
gitlab_rails['gitlab_kas_enabled'] = false
gitlab_rails['smtp_enable'] = false
gitlab_rails['gitlab_email_enabled'] = false
gitlab_rails['incoming_email_enabled'] = false
gitlab_rails['usage_ping_enabled'] = false
gitlab_rails['packages_enabled'] = false
gitlab_rails['dependency_proxy_enabled'] = false
puma['worker_processes'] = 0
sidekiq['concurrency'] = 5
postgresql['shared_buffers'] = '128MB'
gitlab_rails['application_settings_cache_seconds'] = 0
`

// gitlabSeed runs once after GitLab's first reconfigure (gitlab-rails runner): a root token with the value the test
// made, no version check, usage data, Gravatar or Auto DevOps (its pipelines would add statuses no runner ever
// takes), and webhooks may reach the test's gateway only (GitLab refuses local addresses by default).
const gitlabSeed = `u = User.find_by_username!('root')
t = u.personal_access_tokens.build(name: 'seed', scopes: %w[api sudo], expires_at: 2.days.from_now, organization: u.organization || Organizations::Organization.first)
t.set_token(ENV.fetch('ROOT_TOKEN'))
t.save!
ApplicationSetting.current.update!(version_check_enabled: false, usage_ping_enabled: false, gravatar_enabled: false, auto_devops_enabled: false,
  outbound_local_requests_whitelist: [ENV.fetch('HOOK_HOST')])
`

// TestGitLabE2E: a real self-hosted GitLab CE on a fresh internal docker network, serving https as
// gitlab.berite.test:8443 with a certificate from a throwaway CA the test makes, capped at 5 GiB. Seeded through its
// own rails runner (a root token) and API: a user, a private project, a project access token (Developer, scope api:
// the smallest that posts a commit status), a webhook with a secret token for push and merge request events to
// Berite's /v1/hooks/gitlab on the network's gateway. Berite gets BERITE_GITLAB_URL and BERITE_GIT_CA_FILE and
// reaches GitLab as in production: clones through git-proxy, the API through git-api-proxy. Driven by GitLab's own
// deliveries: a push to main queues a HEAD scan; without the CA the clone fails git_cert; a merge request opened from
// a branch that adds a secret is scanned and gets a failed commit status and one note by the token's bot; a new
// commit (update) rescans, a success status on the new head and the same note edited; the merge fixes its findings and
// posts nothing (its push to main scans main, no status). The AI hints part runs as in TestGiteaE2E. The token
// appears nowhere but on its way to GitLab. Needs
// what TestGiteaE2E needs, with the pinned GitLab image instead of Gitea's; GitLab takes about 5 minutes to start.
func TestGitLabE2E(t *testing.T) {
	f := newForgeRun(t, "gitlab", "GitLab", gitlabImage)
	// GitLab's start would eat most of the 8 minutes dbService's context gives the whole test
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	t.Cleanup(cancel)
	f.ctx = ctx
	s, owner := f.s, f.owner
	ownerPW, rootToken, secret := randHex(16), "glpat-"+randHex(16), randHex(32)
	webHost, hostPort := "gitlab.berite.test", "gitlab.berite.test:8443"
	webURL := "https://" + hostPort
	caPEM, leaf := testCA(t, webHost)
	caFile := filepath.Join(f.tmp, "git-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)

	start := time.Now()
	webIP := f.container(f.name, map[string]any{"Image": gitlabImage,
		"Env": []string{"GITLAB_OMNIBUS_CONFIG=external_url '" + webURL + "'\n" + gitlabOmnibus, "GITLAB_POST_RECONFIGURE_SCRIPT=gitlab-rails runner \"$SEED_RB\"",
			"SEED_RB=" + gitlabSeed, "ROOT_TOKEN=" + rootToken, "HOOK_HOST=" + f.gateway,
			"TLS_CERT=" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})),
			"TLS_KEY=" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))},
		"Entrypoint": []string{"sh", "-c", `mkdir -p /etc/gitlab/ssl && printf %s "$TLS_CERT" >/etc/gitlab/ssl/leaf.pem && ` +
			`printf %s "$TLS_KEY" >/etc/gitlab/ssl/leaf.key && chmod 600 /etc/gitlab/ssl/leaf.key && exec /assets/init-container`},
		"HostConfig":       map[string]any{"NetworkMode": f.network, "Memory": 5 << 30, "MemorySwap": 5 << 30, "ShmSize": 256 << 20},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{f.network: map[string]any{"Aliases": []string{webHost}}}}})
	t.Cleanup(func() { // runs before the container's removal: its cgroup's peak memory (cgroup v2 hosts only)
		var ct struct{ Id string }
		dockerGet(context.Background(), "/containers/"+f.name+"/json", &ct)
		if b, err := os.ReadFile("/sys/fs/cgroup/system.slice/docker-" + ct.Id + ".scope/memory.peak"); err == nil {
			n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
			t.Logf("GitLab's peak memory: %d MiB", n>>20)
		}
	})

	// The test's own calls go to the IP, verified against the CA, as root (with Sudo: the owner) or as the bot.
	seed := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: webHost}}}
	api := func(method, path, token, sudo string, in, out any) int {
		t.Helper()
		var body io.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			body = bytes.NewReader(b)
		}
		r, _ := http.NewRequestWithContext(ctx, method, "https://"+webIP+":8443/api/v4"+path, body)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("PRIVATE-TOKEN", token)
		if sudo != "" {
			r.Header.Set("Sudo", sudo)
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
	// Up = the seed's root token works (the seed runs after the first reconfigure).
	for deadline := time.Now().Add(15 * time.Minute); api("GET", "/user", rootToken, "", nil, nil) != 200; time.Sleep(5 * time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("GitLab not up after 15 min: %s", f.logTail(f.name))
		}
	}
	var version struct{ Version, Revision string }
	api("GET", "/version", rootToken, "", nil, &version)
	t.Logf("GitLab %s (%s) up and seeded in %s", version.Version, version.Revision, time.Since(start).Round(time.Second))

	cloneProxy, cloneProxyName := f.proxy("clone", "BERITE_GITLAB_URL="+webURL)
	apiProxy, apiProxyName := f.proxy("feedback", "BERITE_GITLAB_URL="+webURL)
	apiProxyURL, _ := url.Parse(apiProxy)
	s.GitLabSecret = secret
	// The action of a merge request event; an update that brings commits (oldrev set) is "update+commits".
	hookURL := f.listen(s.GitLabHook, "X-Gitlab-Event", func(b []byte) string {
		var ev struct {
			Attrs struct{ Action, OldRev string } `json:"object_attributes"`
		}
		json.Unmarshal(b, &ev)
		if ev.Attrs.OldRev != "" {
			return ev.Attrs.Action + "+commits"
		}
		return ev.Attrs.Action
	})

	// Seeding through GitLab's API: the owner, a private project, its access token for Berite, the webhook.
	var user, project struct{ ID int }
	if c := api("POST", "/users", rootToken, "", map[string]any{"username": owner, "name": owner, "email": owner + "@gitlab.berite.test",
		"password": ownerPW, "skip_confirmation": true}, &user); c != 201 {
		t.Fatalf("create user: %d", c)
	}
	if c := api("POST", "/projects/user/"+strconv.Itoa(user.ID), rootToken, "", map[string]any{"name": "app", "path": "app", "visibility": "private"}, &project); c != 201 {
		t.Fatalf("create project: %d", c)
	}
	p := "/projects/" + strconv.Itoa(project.ID)
	var tok struct{ Token string }
	if c := api("POST", p+"/access_tokens", rootToken, "", map[string]any{"name": "berite", "scopes": []string{"api"}, "access_level": 30,
		"expires_at": time.Now().AddDate(0, 0, 2).Format(time.DateOnly)}, &tok); c != 201 || len(tok.Token) < 20 {
		t.Fatalf("create project access token: %d", c)
	}
	token := tok.Token
	var bot struct{ Username string }
	if c := api("GET", "/user", token, "", nil, &bot); c != 200 || bot.Username == "" {
		t.Fatalf("the token's bot user: %d", c)
	}
	if c := api("POST", p+"/hooks", rootToken, "", map[string]any{"url": hookURL + "/v1/hooks/gitlab", "token": secret, "push_events": true,
		"merge_requests_events": true, "enable_ssl_verification": false}, nil); c != 201 {
		t.Fatalf("create webhook: %d", c)
	}
	repoURL := webURL + "/" + owner + "/app"
	h := f.worker(envOf("BERITE_GITLAB_URL", webURL, "BERITE_GIT_CA_FILE", caFile), "gitlab", token, cloneProxy, apiProxyURL)
	sock, requests := recordDocker(t)
	s.Docker = docker.New(sock)
	repoID := f.register(repoURL)

	work := filepath.Join(f.tmp, "work")
	git := f.pusher(work, caFile, hostPort, webIP, ownerPW)
	remote := "https://" + owner + ":" + ownerPW + "@" + hostPort + "/" + owner + "/app.git"
	mainSHA := pushMain(git, work, remote)
	sc1 := f.run(f.next("Push Hook", ""), "push to main")
	if _, ign := f.left(repoURL); sc1.Status != "done" || *sc1.Ref != "HEAD" || *sc1.Commit != mainSHA || sc1.PR != nil || ign < 1 {
		t.Fatalf("main scan: %+v %s", sc1, sc1.ByKind)
	}
	f.noCA(h, repoID, apiProxyURL)

	prSHA := pushSecret(git, work, remote)
	if a := f.next("Push Hook", ""); a.code != 204 { // not the default branch
		t.Errorf("push to feature: %d %s", a.code, a.body)
	}
	calls := f.aiModel() // AI assist on, PR notes off
	var mr struct{ IID int }
	if c := api("POST", p+"/merge_requests", rootToken, owner, map[string]any{"source_branch": "feature", "target_branch": "main", "title": "Add config"}, &mr); c != 201 {
		t.Fatalf("open MR: %d", c)
	}
	sc2 := f.run(f.next("Merge Request Hook", "open"), "MR opened")
	if sc2.Status != "done" || *sc2.Commit != prSHA || sc2.PR == nil || *sc2.PR != mr.IID || byKind(sc2)["secret"] != 1 {
		t.Errorf("MR scan: %+v %s", sc2, sc2.ByKind)
	}
	// What GitLab shows on the MR: the statuses on a commit and the notes that aren't system notes, with their ids.
	type note struct {
		ID     int64
		Body   string
		System bool
		Author struct{ Username string }
	}
	feedback := func(sha string) (states []string, notes []note) {
		t.Helper()
		var st []struct{ Name, Status, Description string }
		api("GET", p+"/repository/commits/"+sha+"/statuses", rootToken, "", nil, &st)
		for _, x := range st {
			states = append(states, x.Name+":"+x.Status+":"+x.Description)
		}
		var ns []note
		api("GET", p+"/merge_requests/"+strconv.Itoa(mr.IID)+"/notes?per_page=100", rootToken, "", nil, &ns)
		for _, n := range ns {
			if !n.System {
				notes = append(notes, n)
			}
		}
		return states, notes
	}
	states, notes := feedback(prSHA)
	if len(states) != 1 || !strings.HasPrefix(states[0], "berite:failed:1 new (1 critical/high), ") || len(notes) != 1 || notes[0].Author.Username != bot.Username ||
		!strings.HasPrefix(notes[0].Body, summaryMarker) || !strings.Contains(notes[0].Body, "scanned `"+prSHA[:12]+"`") ||
		!strings.Contains(notes[0].Body, "| high | secret | `aws-access-token` | `config.py:1` |") {
		t.Errorf("feedback: statuses %q, notes %+v", states, notes)
	}
	mrAsset := repoURL + "#pr/" + strconv.Itoa(mr.IID)
	if n := f.runAI(mrAsset); n != 0 || calls() != 0 {
		t.Errorf("PR notes off: %d AI jobs, %d AI calls; want none", n, calls())
	}
	bodies := func(sha string) (states, comments []string) { // the notes as "<author>: <body>"
		states, ns := feedback(sha)
		for _, n := range ns {
			comments = append(comments, n.Author.Username+": "+n.Body)
		}
		return states, comments
	}
	if len(states) == 1 {
		rescan := func(what string) scanRow {
			t.Helper()
			if a := f.next("Push Hook", ""); a.code != 204 {
				t.Errorf("%s: push to feature: %d %s", what, a.code, a.body)
			}
			return f.run(f.next("Merge Request Hook", "update+commits"), what)
		}
		f.aiNotes(mrAsset, states[0], calls, func(name string) string { return pushFile(git, work, remote, name) }, rescan, bodies)
	}

	// A new commit on the MR (update with oldrev): a new scan, a status on the new head, the same note edited.
	sha2 := pushDropSecret(git, work, remote)
	if a := f.next("Push Hook", ""); a.code != 204 {
		t.Errorf("second push to feature: %d %s", a.code, a.body)
	}
	sc3 := f.run(f.next("Merge Request Hook", "update+commits"), "MR updated")
	states, notes2 := feedback(sha2)
	if sc3.Status != "done" || *sc3.Commit != sha2 || byKind(sc3)["secret"] != 0 || len(states) != 1 || !strings.HasPrefix(states[0], "berite:success:0 new (0 critical/high), ") ||
		len(notes2) != 1 || len(notes) != 1 || notes2[0].ID != notes[0].ID || !strings.Contains(notes2[0].Body, "scanned `"+sha2[:12]+"`") {
		t.Errorf("after update: scan %+v, statuses %q, notes %+v", sc3, states, notes2)
	}
	// The hint the scan before asked for comes in after this commit's note: dropped, the note stays.
	if n, c := f.runAI(mrAsset), calls(); n != 1 || c != 2 {
		t.Errorf("late hint: %d AI jobs, %d AI calls in all; want 1 and 2", n, c)
	}
	if _, late := feedback(sha2); len(late) != 1 || len(notes2) != 1 || late[0].Body != notes2[0].Body {
		t.Errorf("late hint changed the note: %+v, was %+v", late, notes2)
	}

	// Merged: Berite answers 204 and fixes the MR's findings, also those .beriteignore ignores; the merge's push to
	// main scans main and posts nothing.
	open0, ign0 := f.left(mrAsset)
	t.Logf("before the merge: %d open, %d ignored (ignore_file) on %s", open0, ign0, mrAsset)
	if ign0 == 0 {
		t.Errorf("before the merge: no finding of %s ignored by .beriteignore", mrAsset)
	}
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(2 * time.Second) { // 405/422 while GitLab checks mergeability
		c := api("PUT", p+"/merge_requests/"+strconv.Itoa(mr.IID)+"/merge", rootToken, owner, nil, nil)
		if c == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("merge MR: %d", c)
		}
	}
	if a := f.next("Merge Request Hook", "merge"); a.code != 204 {
		t.Errorf("merged: %d %s", a.code, a.body)
	}
	open, ign := f.left(mrAsset)
	t.Logf("after the merge: %d open, %d ignored (ignore_file)", open, ign)
	if open+ign != 0 {
		t.Errorf("after the merge: %d open and %d ignored findings of %s, want none", open, ign, mrAsset)
	}
	sc4 := f.run(f.next("Push Hook", ""), "the merge's push to main")
	if sc4.Status != "done" || *sc4.Ref != "HEAD" || sc4.PR != nil || *sc4.Commit == mainSHA {
		t.Errorf("main after the merge: %+v", sc4)
	}
	after, notes3 := feedback(sha2)
	onMain, _ := feedback(*sc4.Commit)
	if len(after) != 1 || len(notes3) != 1 || notes3[0].Body != notes2[0].Body || len(onMain) != 0 {
		t.Errorf("after the merge: statuses %q, notes %+v, statuses on main %q; want nothing new", after, notes3, onMain)
	}
	f.checkPath(webURL, token, requests, cloneProxyName, apiProxyName)
}
