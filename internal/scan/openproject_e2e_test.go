package scan

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
	"unicode/utf8"
)

// openprojectImage is the OpenProject the e2e test runs: openproject/openproject:18.0.2 (Community, all in one:
// PostgreSQL, memcached, web and background worker), pinned by digest. The test never pulls it; without it the test
// skips.
const openprojectImage = "openproject/openproject@sha256:bcd112ad559909aada54c980a4a0803206fb8aff494d142fd269524186681188"

// opSeed runs once in OpenProject's rails runner (each call costs about 30 s): users berite-bot and alice, projects
// berite-e2e (both Members), berite-other (alice only) and berite-two (the bot only), and API tokens with the values
// the test made for admin, the bot and alice (a token's stored value is an HMAC of the plain one). Prints the three
// project ids and alice's.
const opSeed = `admin = User.find_by!(login: 'admin')
tok = ->(u, v) { t = Token::API.create!(user: u); t.update_column(:value, Token::API.hash_function(v)) }
users = %w[berite-bot alice].to_h do |l|
  r = Users::CreateService.new(user: admin).call(login: l, firstname: l, lastname: 'Test', mail: "#{l}@example.test", status: :active,
    password: ENV.fetch('PW'), password_confirmation: ENV.fetch('PW'), language: 'en')
  raise r.errors.full_messages.join(', ') unless r.success?
  [l, r.result]
end
role = Role.find_by!(name: 'Member')
projects = [%w[berite-e2e Berite\ e2e], %w[berite-other Berite\ other], %w[berite-two Berite\ two]].map do |id, name|
  r = Projects::CreateService.new(user: admin).call(identifier: id, name: name, workspace_type: 'project')
  raise r.errors.full_messages.join(', ') unless r.success?
  r.result
end
[[projects[0], users['berite-bot']], [projects[0], users['alice']], [projects[1], users['alice']], [projects[2], users['berite-bot']]].each do |p, u|
  r = Members::CreateService.new(user: admin).call(project: p, principal: u, roles: [role])
  raise r.errors.full_messages.join(', ') unless r.success?
end
tok.(admin, ENV.fetch('ADMIN_TOKEN'))
tok.(users['berite-bot'], ENV.fetch('BOT_TOKEN'))
tok.(users['alice'], ENV.fetch('ALICE_TOKEN'))
puts "seeded #{projects.map(&:id).join(' ')} #{users['alice'].id}"
`

// TestOpenProjectE2E: Send to OpenProject against a real OpenProject Community on a fresh internal docker network (no
// internet, no published port), capped at 4 GiB, as openproject.berite.test. Its own Caddy serves https on :8443 with
// a certificate from a throwaway CA the test makes (OpenProject itself speaks plain HTTP). Berite's worker reaches it as
// in production: BERITE_OPENPROJECT_URL + BERITE_OPENPROJECT_CA_FILE, through the real git-api-proxy (feedback
// role), with a non-admin bot user's API token (Member in two projects). The api handlers run as berite_api, the
// worker's as berite_worker. Steps: the refresh lists exactly the bot's projects; a high finding with a hostile title
// and file becomes one work package (marker, ≤ 255 characters, priority High, type Task, a description with one link
// and no image, mention, macro or embed) and alice, mentioned every way the text can, gets no notification (a real
// mention as the control does notify her); a second send, a failed row sent again (in its project or another listed
// one) and Send again while it exists (asked for another project) all keep the one work package and its project
// name; once deleted, Send again makes a new one. Without the CA the send fails openproject_cert,
// with a wrong token openproject_auth, to a project the bot isn't in openproject_forbidden. The proxy was asked only to
// CONNECT to OpenProject's host:port, and the token is in no log line or DB row. Needs DATABASE_URL, the Docker socket,
// the pinned OpenProject image, the git-proxy image compose.yaml names and git on the host (newForgeRun's check).
// About 3 minutes, most of it OpenProject's start.
func TestOpenProjectE2E(t *testing.T) {
	f := newForgeRun(t, "openproject", "OpenProject", openprojectImage)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute) // OpenProject's start + one runner call
	t.Cleanup(cancel)
	f.ctx = ctx
	s := f.s
	opCleanup(t, s)
	s.Pool.Exec(ctx, `DELETE FROM openproject_state`)
	host := "openproject.berite.test"
	caPEM, leaf := testCA(t, host)
	caFile := filepath.Join(f.tmp, "op-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	hostPort := host + ":8443"
	opURL := "https://" + hostPort
	adminPW, adminTok, botTok, aliceTok := "Aa1%"+randHex(12), "opapi-"+randHex(32), "opapi-"+randHex(32), "opapi-"+randHex(32)

	// The image's own Caddy (its proxy in front of Puma) serves https on :8443 with the leaf, and plain :80 for the
	// test's own calls. OpenProject answers only requests for its own host:port.
	start := time.Now()
	ip := f.container(f.name, map[string]any{"Image": openprojectImage,
		"Env": []string{"SECRET_KEY_BASE=" + randHex(64), "OPENPROJECT_HOST__NAME=" + hostPort, "OPENPROJECT_HTTPS=false",
			"OPENPROJECT_DEFAULT__LANGUAGE=en", "OPENPROJECT_SEED_ADMIN_USER_PASSWORD=" + adminPW, "OPENPROJECT_SEED_ADMIN_USER_PASSWORD_RESET=false",
			"TLS_CERT=" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})),
			"TLS_KEY=" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
			"CADDYFILE={\n	admin off\n	persist_config off\n	auto_https off\n}\n:80 {\n	reverse_proxy 127.0.0.1:8080\n}\nhttps://" + hostPort +
				" {\n	tls /etc/caddy/leaf.pem /etc/caddy/leaf.key\n	reverse_proxy 127.0.0.1:8080\n}\n"},
		"Entrypoint": []string{"sh", "-c", `printf %s "$TLS_CERT" >/etc/caddy/leaf.pem && printf %s "$TLS_KEY" >/etc/caddy/leaf.key && ` +
			`printf %s "$CADDYFILE" >/etc/caddy/Caddyfile && chown app /etc/caddy/leaf.key && chmod 600 /etc/caddy/leaf.key && ` +
			`exec ./docker/prod/entrypoint.sh ./docker/prod/supervisord`},
		"HostConfig":       map[string]any{"NetworkMode": f.network, "Memory": 4 << 30, "MemorySwap": 4 << 30},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{f.network: map[string]any{"Aliases": []string{host}}}}})
	t.Cleanup(func() { // runs before the container's removal: its cgroup's memory (cgroup v2 hosts only)
		var ct struct{ Id string }
		dockerGet(context.Background(), "/containers/"+f.name+"/json", &ct)
		dir := "/sys/fs/cgroup/system.slice/docker-" + ct.Id + ".scope/"
		peak, err := os.ReadFile(dir + "memory.peak")
		stat, _ := os.ReadFile(dir + "memory.stat")
		if err == nil {
			p, _ := strconv.ParseInt(strings.TrimSpace(string(peak)), 10, 64)
			var anon int64 // the processes' own memory now, without the page cache
			fmt.Sscanf(string(stat), "anon %d", &anon)
			t.Logf("OpenProject's memory: peak %d MiB (page cache included), anon at the end %d MiB; the whole test took %s", p>>20, anon>>20,
				time.Since(start).Round(time.Second))
		}
	})

	// The test's own calls go straight to OpenProject's IP (plain :80) with its Host header.
	direct := &http.Client{Transport: &http.Transport{}, Timeout: 30 * time.Second}
	op := func(method, path, token string, in, out any) int {
		t.Helper()
		var body io.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			body = bytes.NewReader(b)
		}
		r, _ := http.NewRequestWithContext(ctx, method, "http://"+ip+path, body)
		r.Host = hostPort
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.SetBasicAuth("apikey", token)
		}
		resp, err := direct.Do(r)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		if out != nil {
			json.NewDecoder(resp.Body).Decode(out)
		}
		return resp.StatusCode
	}
	for op("GET", "/health_checks/default", "", nil, nil) != 200 {
		if time.Since(start) > 8*time.Minute {
			t.Fatalf("OpenProject not up after 8 min:\n%s", f.logTail(f.name))
		}
		time.Sleep(3 * time.Second)
	}
	t.Logf("OpenProject answered after %s", time.Since(start).Round(time.Second))
	seeded := time.Now()
	out := f.exec(f.name, []string{"SEED_RB=" + opSeed, "PW=Aa1%" + randHex(12), "ADMIN_TOKEN=" + adminTok, "BOT_TOKEN=" + botTok, "ALICE_TOKEN=" + aliceTok},
		"bash", "-c", `cd /app && bundle exec rails runner "$SEED_RB"`)
	m := regexp.MustCompile(`seeded (\d+) (\d+) (\d+) (\d+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("seed: %s", out)
	}
	p1, _ := strconv.ParseInt(m[1], 10, 64)
	p3, _ := strconv.ParseInt(m[3], 10, 64)
	p2, alice := m[2], m[4]
	t.Logf("seeded in %s", time.Since(seeded).Round(time.Second))

	// Berite: the worker's settings as main reads them, its proxy, the api and worker handlers with their grants.
	env := envOf("BERITE_OPENPROJECT_URL", opURL, "BERITE_OPENPROJECT_CA_FILE", caFile)
	cfg, err := NewOpenProject(env)
	if err == nil {
		err = OpenProjectCA(env, &cfg)
	}
	if err != nil || cfg.client == nil {
		t.Fatalf("worker settings: %v", err)
	}
	proxy, proxyName := f.proxy("feedback", "BERITE_OPENPROJECT_URL="+opURL)
	proxyURL, _ := url.Parse(proxy)
	cfg.client.Transport.(*http.Transport).Proxy = http.ProxyURL(proxyURL) // HTTPS_PROXY, which Go reads only once
	cfg.Token = botTok
	s.OpenProject, s.PublicURL = cfg, "https://berite.example.org"
	api, worker := *s, *s
	api.Pool, worker.Pool = rolePool(t, ctx, "berite_api"), rolePool(t, ctx, "berite_worker")
	api.OpenProject.Token = ""
	notifications := func() int {
		var n struct{ Total int }
		if code := op("GET", "/api/v3/notifications", aliceTok, nil, &n); code != 200 {
			t.Fatalf("alice's notifications: %d", code)
		}
		return n.Total
	}
	before := notifications()

	// 1. refresh: exactly the projects the bot is a Member of (not the public demo projects, not berite-other)
	if err := worker.ReportOpenProject(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.RunOpenProjectProjects(ctx, nil); err != nil {
		t.Fatal(err)
	}
	code, b := req(api.OpenProjectInfo, "GET", "/v1/openproject", "", nil)
	if want := fmt.Sprintf(`"projects":[{"id":%d,"name":"Berite e2e","identifier":"berite-e2e"},{"id":%d,"name":"Berite two","identifier":"berite-two"}]`, p1, p3); code != 200 || !strings.Contains(string(b), want) ||
		!strings.Contains(string(b), `"token_set":true`) || !strings.Contains(string(b), `"error":null`) {
		t.Fatalf("GET /v1/openproject: %d %s, want %s\nproxy log:\n%s", code, b, want, f.logTail(proxyName))
	}

	// 2. a hostile finding: every mention form for alice, links, images, macros, embeds, bidi and zero-width runes
	hostile := `user#` + alice + ` User#` + alice + ` group#1 user:"alice" @alice <mention class="mention" data-id="` + alice + `" data-type="user" data-text="@alice">@alice</mention> ` +
		`data-id="` + alice + `" data-type="user" [x](https://evil.test) ![p](https://evil.test/p.png) <img src="https://evil.test/i.png"> {{toc}} [[Wiki]] ###38 #38 ` +
		`version#1 project:"x" workPackageValue:38:subject projectValue:1:name ` + "`code` | pipe \u202ebidi \u200bzero [Berite 99] fake\n"
	title := string([]rune(hostile + strings.Repeat("x", 5000))[:5000])
	fid := opFinding(t, ctx, s, s.Root+"/repo", "code", "high", title, hostile, 7)
	id := strconv.FormatInt(fid, 10)
	post := func(f int64, q string, project any) (int, opRecord) {
		t.Helper()
		code, b := req(api.OpenProjectSend, "POST", "/v1/findings/x/openproject"+q, fmt.Sprintf(`{"project_id":%v}`, project), nil, "id", strconv.FormatInt(f, 10))
		var rec opRecord
		json.Unmarshal(b, &rec)
		return code, rec
	}
	run := func(f int64, w *Service) opRecord { // the queued job, as the worker runs it
		t.Helper()
		payload := []byte(`{"finding_id":` + strconv.FormatInt(f, 10) + `}`)
		if tag, err := s.Pool.Exec(ctx, `DELETE FROM job WHERE kind = $1 AND payload = $2`, OpenProjectSendJob, payload); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("finding %d: %d send jobs queued (%v)", f, tag.RowsAffected(), err)
		}
		if err := w.RunOpenProjectSend(ctx, payload); err != nil {
			t.Fatal(err)
		}
		code, b := req(api.OpenProjectFinding, "GET", "/v1/findings/x/openproject", "", nil, "id", strconv.FormatInt(f, 10))
		var rec opRecord
		if json.Unmarshal(b, &rec); code != 200 {
			t.Fatalf("GET: %d %s", code, b)
		}
		return rec
	}
	marked := func() int { // work packages with this finding's marker, whoever made them
		var res struct{ Total int }
		op("GET", "/api/v3/work_packages?filters="+url.QueryEscape(`[{"subject":{"operator":"~","values":["[Berite `+id+`]"]}},{"status":{"operator":"*","values":[]}}]`), adminTok, nil, &res)
		return res.Total
	}
	if code, rec := post(fid, "", p1); code != 202 || rec.Status != "pending" {
		t.Fatalf("send: %d %+v", code, rec)
	}
	sent := run(fid, &worker)
	if sent.Status != "sent" || sent.WorkPackageID == nil || *sent.URL != opURL+"/work_packages/"+strconv.FormatInt(*sent.WorkPackageID, 10) || sent.SentAt == nil {
		t.Fatalf("sent: %+v", sent)
	}
	wpPath := "/api/v3/work_packages/" + strconv.FormatInt(*sent.WorkPackageID, 10)
	var wp struct {
		Subject     string
		Description struct{ HTML string }
		Links       struct{ Priority, Type, Author, Project struct{ Title string } } `json:"_links"`
	}
	if code := op("GET", wpPath, adminTok, nil, &wp); code != 200 {
		t.Fatalf("GET %s: %d", wpPath, code)
	}
	html := wp.Description.HTML
	if !strings.HasPrefix(wp.Subject, "[Berite "+id+"] high: ") || utf8.RuneCountInString(wp.Subject) > 255 || strings.Contains(wp.Subject, "user#") ||
		wp.Links.Priority.Title != "High" || wp.Links.Type.Title != "Task" || wp.Links.Project.Title != "Berite e2e" || wp.Links.Author.Title != "berite-bot Test" {
		t.Errorf("work package: %q, links %+v", wp.Subject, wp.Links)
	}
	for _, c := range []struct {
		s    string
		want int
	}{{"<a ", 1}, {`href="https://berite.example.org/app/#/findings?f=` + id + `&amp;status=all"`, 1}, {"<img", 0}, {"<mention", 0}, {"<macro", 0}, {"opce-", 0}, {`href="https://evil`, 0}} {
		if n := strings.Count(html, c.s); n != c.want {
			t.Errorf("description has %d × %q, want %d:\n%s", n, c.s, c.want, html)
		}
	}

	// 3. a second send: 200, the same link, nothing queued
	if code, rec := post(fid, "", p1); code != 200 || rec.Status != "sent" || *rec.URL != *sent.URL {
		t.Errorf("second send: %d %+v", code, rec)
	}
	// 4. a failed row sent again (a lost answer): the lookup finds the same work package, in the same project or (Try
	// again in another listed project) in its own, which the row then names
	for _, project := range []int64{p1, p3} {
		s.Pool.Exec(ctx, `UPDATE openproject_send SET status = 'failed', error = 'openproject_unreachable' WHERE finding_id = $1`, fid)
		if code, _ := post(fid, "", project); code != 202 {
			t.Fatalf("try again in %d: %d", project, code)
		}
		if rec := run(fid, &worker); rec.Status != "sent" || *rec.WorkPackageID != *sent.WorkPackageID || !rec.SentAt.Equal(*sent.SentAt) ||
			*rec.ProjectID != p1 || *rec.ProjectName != "Berite e2e" {
			t.Errorf("try again in %d: %+v (project %s), want work package %d in Berite e2e", project, rec, deref(rec.ProjectName), *sent.WorkPackageID)
		}
	}
	// 5. Send again while it exists keeps the link and its project, even when asked for another; once deleted, a new
	// one replaces it
	if code, _ := post(fid, "?again=1", p3); code != 202 {
		t.Fatalf("send again: %d", code)
	}
	if rec := run(fid, &worker); rec.Status != "sent" || *rec.WorkPackageID != *sent.WorkPackageID || *rec.ProjectName != "Berite e2e" {
		t.Errorf("send again, still there: %+v (project %s)", rec, deref(rec.ProjectName))
	}
	if n := marked(); n != 1 {
		t.Errorf("%d work packages with the marker, want 1", n)
	}
	if code := op("DELETE", wpPath, adminTok, nil, nil); code != 204 {
		t.Fatalf("DELETE %s: %d", wpPath, code)
	}
	post(fid, "?again=1", p1)
	if rec := run(fid, &worker); rec.Status != "sent" || *rec.WorkPackageID == *sent.WorkPackageID || *rec.URL == *sent.URL || marked() != 1 {
		t.Errorf("send again, deleted: %+v, %d with the marker", rec, marked())
	}

	// 6. the failures the app explains: no CA, a wrong token, a project the bot isn't in
	f2 := opFinding(t, ctx, s, s.Root+"/repo", "secret", "critical", "generic-api-key", "config.py", 3)
	noCA, wrongTok := worker, worker
	noCA.OpenProject.client = &http.Client{Timeout: gitHTTP.Timeout, CheckRedirect: gitHTTP.CheckRedirect, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	wrongTok.OpenProject.Token = "opapi-" + randHex(32)
	for _, c := range []struct {
		name    string
		w       *Service
		project string
		class   string
		msg     string
	}{
		{"no CA", &noCA, "", "openproject_cert", "BERITE_OPENPROJECT_CA_FILE"},
		{"wrong token", &wrongTok, "", "openproject_auth", ""},
		{"not a member", &worker, p2, "openproject_forbidden", "not authorized"}, // OpenProject refuses the create (403)
	} {
		if code, _ := post(f2, "", p1); code != 202 {
			t.Fatalf("%s: %d", c.name, code)
		}
		if c.project != "" { // the api refuses a project the worker didn't list
			s.Pool.Exec(ctx, `UPDATE openproject_send SET project_id = $2 WHERE finding_id = $1`, f2, c.project)
		}
		if rec := run(f2, c.w); rec.Status != "failed" || *rec.Error != c.class || c.msg != "" && !strings.Contains(*rec.Message, c.msg) {
			t.Errorf("%s: %+v (message %v)", c.name, rec, deref(rec.Message))
		}
	}
	if err := wrongTok.RunOpenProjectProjects(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, b := req(api.OpenProjectInfo, "GET", "/v1/openproject", "", nil); !strings.Contains(string(b), `"error":"openproject_auth"`) || !strings.Contains(string(b), "berite-e2e") {
		t.Errorf("refresh with a wrong token: %s", b)
	}

	// alice: no notification from Berite's work packages, then one from a real mention (the control)
	if code := op("POST", "/api/v3/work_packages", adminTok, map[string]any{"subject": "control", "description": map[string]string{"format": "markdown",
		"raw": "`user#" + alice + "`"}, "_links": map[string]any{"project": map[string]string{"href": "/api/v3/projects/" + m[1]}}}, nil); code != 201 {
		t.Fatalf("control work package: %d", code)
	}
	for deadline := time.Now().Add(time.Minute); notifications() == before && time.Now().Before(deadline); time.Sleep(time.Second) {
	}
	time.Sleep(3 * time.Second) // a late notification from Berite's would come with or before the control's
	if n := notifications(); n != before+1 {
		t.Errorf("alice has %d new notifications, want 1 (the control's)", n-before)
	}

	// 7. the path: the proxy CONNECTed only to OpenProject's host:port; the token is in no log line or DB row
	var raw []byte
	dockerAPI(t, ctx, "GET", "/containers/"+proxyName+"/logs?stdout=1&stderr=1", nil, &raw)
	lines := proxyRequest.FindAllStringSubmatch(string(raw), -1)
	for _, l := range lines {
		if fs := strings.Fields(l[1]); len(fs) < 2 || fs[0]+" "+fs[1] != "CONNECT "+hostPort {
			t.Errorf("proxy: request %q, want only CONNECT %s", l[1], hostPort)
		}
	}
	if len(lines) == 0 {
		t.Errorf("proxy: no CONNECT in its log:\n%s", raw)
	}
	for _, tok := range []string{botTok, wrongTok.OpenProject.Token} {
		if strings.Contains(f.logs.String(), tok) {
			t.Error("a token in the log")
		}
		var n int
		if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT x::text t FROM openproject_send x UNION ALL SELECT x::text FROM openproject_state x
			UNION ALL SELECT x::text FROM job x UNION ALL SELECT x::text FROM finding x) r WHERE strpos(t, $1) > 0`, tok).Scan(&n); err != nil || n != 0 {
			t.Errorf("a token in %d DB rows (%v)", n, err)
		}
	}
}

// exec runs cmd in container name with env and returns its output (Docker's stream framing included); a non-zero
// exit fails the test.
func (f *forgeRun) exec(name string, env []string, cmd ...string) string {
	f.t.Helper()
	var ex struct{ Id string }
	dockerAPI(f.t, f.ctx, "POST", "/containers/"+name+"/exec", map[string]any{"Cmd": cmd, "Env": env, "AttachStdout": true, "AttachStderr": true}, &ex)
	var out []byte
	dockerAPI(f.t, f.ctx, "POST", "/exec/"+ex.Id+"/start", map[string]any{"Detach": false, "Tty": false}, &out)
	var st struct{ ExitCode int }
	dockerAPI(f.t, f.ctx, "GET", "/exec/"+ex.Id+"/json", nil, &st)
	if st.ExitCode != 0 {
		f.t.Fatalf("exec %v: exit %d: %s", cmd[:1], st.ExitCode, out[max(0, len(out)-3000):])
	}
	return string(out)
}
