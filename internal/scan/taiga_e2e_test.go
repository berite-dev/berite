package scan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
	"unicode/utf8"
)

// The images TestTaigaE2E runs, pinned by digest and never pulled (the test skips without them): taiga-back 6.10.2
// (Taiga's API, MPL-2.0) and the PostgreSQL 19 Berite's own tests use.
const (
	taigaImage   = "taigaio/taiga-back@sha256:4beed8f62c9ffbbcea824aa01c48fa72a2c2f713be6732e2ee37d2e777843f51"
	taigaDBImage = "postgres@sha256:49d9f0e13889c07cc04f112a627f3a8804eaf61a01048f646de94e54eca54a04" // 19.0-alpine3.24
)

// tgSeed runs once in taiga-back's Django shell: users carol (owns the projects), berite-bot (no projects of its own)
// and alice, the Berite Application, and the bot's application token with the value the test made (Taiga looks
// tokens up by equality). Prints the bot's and alice's ids.
const tgSeed = `import os
from django.contrib.auth import get_user_model
from taiga.external_apps.models import Application, ApplicationToken
U = get_user_model()
ids = {}
for name in ["carol", "berite-bot", "alice"]:
    u = U.objects.create(username=name, email=name + "@berite.test", full_name=name, is_active=True)
    u.set_password(os.environ["PW"])
    if name == "berite-bot":
        u.max_private_projects = 0
        u.max_public_projects = 0
    u.save()
    ids[name] = u.id
app = Application.objects.create(name="Berite", next_url="https://berite.example.org/")
ApplicationToken.objects.create(user_id=ids["berite-bot"], application=app, token=os.environ["BOT_TOKEN"])
print("seeded", ids["berite-bot"], ids["alice"])
`

// TestTaigaE2E: Send to Taiga against a real taiga-back on a fresh internal docker network (no internet, no
// published port), as taiga.berite.test: its gunicorn serves https on :8000 with a certificate from a throwaway CA the
// test makes. No RabbitMQ and no async worker (tasks run inline; the brokers point at the database, which refuses),
// telemetry off. Berite's worker reaches it as in production: BERITE_TAIGA_URL + BERITE_TAIGA_CA_FILE, through the
// real git-api-proxy (feedback role), with the application token of a non-admin bot that has the Berite role (view
// project, view issues, add issue). The api handlers run as berite_api, the worker's as berite_worker. Steps: the
// refresh lists exactly the bot's projects with Issues on; a high finding with a hostile title and file becomes one
// issue (subject with no '<', tag berite-<id>, Bug / Important / High by name, a description with one link and no
// image or mention, no watchers) and alice, mentioned every way the text can, gets no notification (a raw mention as
// the control does notify her); a second send, Try again in another project and Send again while it exists keep the
// one issue; once deleted, Send again makes a new one; after the bot loses the project, Send again fails
// taiga_forbidden and makes none. A project with Issues off fails taiga_forbidden, no CA taiga_cert, a wrong token
// taiga_auth. The proxy was asked only to CONNECT to Taiga's host:port, and the token is in no log line or DB row.
// Needs DATABASE_URL, the Docker socket, both pinned images, the git-proxy image compose.yaml names and git on the
// host (newForgeRun's check). About 40 seconds, most of it Taiga's migrations.
func TestTaigaE2E(t *testing.T) {
	f := newForgeRun(t, "taiga", "Taiga", taigaImage)
	var img struct{ ID string }
	if code := dockerGet(f.ctx, "/images/"+taigaDBImage+"/json", &img); code != http.StatusOK {
		t.Skipf("PostgreSQL image %s not present (Docker answered %d): docker pull it to run this test; it is never pulled here", taigaDBImage, code)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	f.ctx = ctx
	s := f.s
	tgCleanup(t, s)
	s.Pool.Exec(ctx, `DELETE FROM taiga_state`)
	host := "taiga.berite.test"
	hostPort := host + ":8000"
	tgURL := "https://" + hostPort
	caPEM, leaf := testCA(t, host)
	caFile := f.tmp + "/taiga-ca.pem"
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	dbPW, pw, botTok := randHex(16), "Aa1%"+randHex(12), randHex(20)+":"+randHex(20)+":"+randHex(10)

	start := time.Now()
	peak := func(name string) { // logged before the container's removal: its cgroup's memory (cgroup v2 hosts only)
		t.Cleanup(func() {
			var ct struct{ Id string }
			dockerGet(context.Background(), "/containers/"+name+"/json", &ct)
			if b, err := os.ReadFile("/sys/fs/cgroup/system.slice/docker-" + ct.Id + ".scope/memory.peak"); err == nil {
				p, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
				t.Logf("%s: memory peak %d MiB; the whole test took %s", name, p>>20, time.Since(start).Round(time.Second))
			}
		})
	}
	db := f.name + "-db"
	f.container(db, map[string]any{"Image": taigaDBImage, "Env": []string{"POSTGRES_DB=taiga", "POSTGRES_USER=taiga", "POSTGRES_PASSWORD=" + dbPW},
		"HostConfig":       map[string]any{"NetworkMode": f.network, "Memory": 256 << 20, "MemorySwap": 256 << 20},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{f.network: map[string]any{"Aliases": []string{"taiga-db"}}}}})
	peak(db)
	f.exec(db, nil, "sh", "-c", "for i in $(seq 120); do pg_isready -q -h 127.0.0.1 -U taiga && exit 0; sleep 0.5; done; exit 1")
	// The image's entrypoint migrates, then runs gunicorn with these arguments appended: one worker, TLS with the leaf.
	ip := f.container(f.name, map[string]any{"Image": taigaImage,
		"Env": []string{"POSTGRES_DB=taiga", "POSTGRES_USER=taiga", "POSTGRES_PASSWORD=" + dbPW, "POSTGRES_HOST=taiga-db",
			"TAIGA_SECRET_KEY=" + randHex(32), "TAIGA_SITES_SCHEME=https", "TAIGA_SITES_DOMAIN=" + hostPort, "TAIGA_SUBPATH=",
			"EMAIL_BACKEND=django.core.mail.backends.console.EmailBackend", "DEFAULT_FROM_EMAIL=taiga@berite.test",
			"ENABLE_TELEMETRY=False", "PUBLIC_REGISTER_ENABLED=False", "CELERY_ENABLED=False",
			"TAIGA_EVENTS_RABBITMQ_HOST=taiga-db", "TAIGA_ASYNC_RABBITMQ_HOST=taiga-db", "RABBITMQ_USER=taiga", "RABBITMQ_PASS=" + randHex(8),
			"TLS_CERT=" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})),
			"TLS_KEY=" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))},
		"Entrypoint": []string{"sh", "-c", `printf %s "$TLS_CERT" >/taiga-back/leaf.pem && printf %s "$TLS_KEY" >/taiga-back/leaf.key && ` +
			`chmod 600 /taiga-back/leaf.key && exec ./docker/entrypoint.sh --workers 1 --certfile /taiga-back/leaf.pem --keyfile /taiga-back/leaf.key`},
		"HostConfig":       map[string]any{"NetworkMode": f.network, "Memory": 768 << 20, "MemorySwap": 768 << 20},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{f.network: map[string]any{"Aliases": []string{host}}}}})
	peak(f.name)

	// The test's own calls go straight to taiga-back's IP, verifying the leaf for taiga.berite.test.
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	direct := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: host}}, Timeout: 30 * time.Second}
	tg := func(method, path, jwt string, in, out any) int {
		t.Helper()
		var body io.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			body = bytes.NewReader(b)
		}
		r, _ := http.NewRequestWithContext(ctx, method, "https://"+ip+":8000/api/v1"+path, body)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Disable-Pagination", "1")
		if jwt != "" {
			r.Header.Set("Authorization", "Bearer "+jwt)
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
	for tg("GET", "/", "", nil, nil) != 200 {
		if time.Since(start) > 5*time.Minute {
			t.Fatalf("Taiga not up after 5 min:\n%s", f.logTail(f.name))
		}
		time.Sleep(time.Second)
	}
	t.Logf("Taiga answered after %s", time.Since(start).Round(time.Second))

	// seed: users, the Application and the bot's token in one shell; then, as carol, the projects, roles and members
	out := f.exec(f.name, []string{"PW=" + pw, "BOT_TOKEN=" + botTok}, "python", "manage.py", "shell", "-c", tgSeed)
	m := regexp.MustCompile(`seeded (\d+) (\d+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("seed: %s", out)
	}
	bot, _ := strconv.ParseInt(m[1], 10, 64)
	alice, _ := strconv.ParseInt(m[2], 10, 64)
	login := func(user string) string {
		t.Helper()
		var a struct {
			AuthToken string `json:"auth_token"`
		}
		if code := tg("POST", "/auth", "", map[string]string{"type": "normal", "username": user, "password": pw}, &a); code != 200 || a.AuthToken == "" {
			t.Fatalf("login %s: %d", user, code)
		}
		return a.AuthToken
	}
	carol, aliceJWT := login("carol"), login("alice")
	type project struct {
		ID         int64
		Slug, Name string
		Roles      []struct{ ID int64 }
	}
	newProject := func(name string) project {
		t.Helper()
		var p project
		if code := tg("POST", "/projects", carol, map[string]any{"name": name, "description": "e2e", "is_private": true}, &p); code != 201 {
			t.Fatalf("project %s: %d", name, code)
		}
		return p
	}
	memberships := map[[2]int64]int64{} // project, user -> membership
	member := func(p project, user int64, email string, role int64) {
		t.Helper()
		var m struct{ ID int64 }
		if code := tg("POST", "/memberships", carol, map[string]any{"project": p.ID, "role": role, "username": email}, &m); code != 201 {
			t.Fatalf("member %s of %s: %d", email, p.Name, code)
		}
		memberships[[2]int64{p.ID, user}] = m.ID
	}
	beriteRole := func(p project) int64 { // exactly view project, view issues, add issue
		t.Helper()
		var r struct{ ID int64 }
		if code := tg("POST", "/roles", carol, map[string]any{"project": p.ID, "name": "Berite", "permissions": []string{"view_project", "view_issues", "add_issue"}}, &r); code != 201 {
			t.Fatalf("role in %s: %d", p.Name, code)
		}
		return r.ID
	}
	p1, p2, off, outside := newProject("Berite e2e"), newProject("Other"), newProject("Issues off"), newProject("Not the bot's")
	for _, p := range []project{p1, p2, off} {
		member(p, bot, "berite-bot@berite.test", beriteRole(p))
	}
	member(p1, alice, "alice@berite.test", p1.Roles[0].ID)
	member(outside, alice, "alice@berite.test", outside.Roles[0].ID)
	if code := tg("PATCH", "/projects/"+strconv.FormatInt(off.ID, 10), carol, map[string]bool{"is_issues_activated": false}, nil); code != 200 {
		t.Fatalf("issues off: %d", code)
	}

	// Berite: the worker's settings as main reads them, its proxy, the api and worker handlers with their grants.
	env := envOf("BERITE_TAIGA_URL", tgURL, "BERITE_TAIGA_CA_FILE", caFile)
	cfg, err := NewTaiga(env)
	if err == nil {
		err = TaigaCA(env, &cfg)
	}
	if err != nil || cfg.client == nil {
		t.Fatalf("worker settings: %v", err)
	}
	proxy, proxyName := f.proxy("feedback", "BERITE_TAIGA_URL="+tgURL)
	proxyURL, _ := url.Parse(proxy)
	cfg.client.Transport.(*http.Transport).Proxy = http.ProxyURL(proxyURL) // HTTPS_PROXY, which Go reads only once
	cfg.Token = botTok
	s.Taiga, s.PublicURL = cfg, "https://berite.example.org"
	api, worker := *s, *s
	api.Pool, worker.Pool = rolePool(t, ctx, "berite_api"), rolePool(t, ctx, "berite_worker")
	api.Taiga.Token = ""
	notifications := func() int {
		t.Helper()
		r, _ := http.NewRequestWithContext(ctx, "GET", "https://"+ip+":8000/api/v1/web-notifications", nil)
		r.Header.Set("Authorization", "Bearer "+aliceJWT)
		resp, err := direct.Do(r)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("alice's notifications: %v", err)
		}
		defer resp.Body.Close()
		var n struct{ Total int }
		json.NewDecoder(resp.Body).Decode(&n)
		return n.Total
	}
	before := notifications()

	// 1. refresh: exactly the bot's projects with Issues on (not the Issues-off one, not one it isn't in)
	if err := worker.ReportTaiga(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.RunTaigaProjects(ctx, nil); err != nil {
		t.Fatal(err)
	}
	code, b := req(api.TaigaInfo, "GET", "/v1/taiga", "", nil)
	if want := fmt.Sprintf(`"projects":[{"id":%d,"name":"Berite e2e","slug":%q},{"id":%d,"name":"Other","slug":%q}]`, p1.ID, p1.Slug, p2.ID, p2.Slug); code != 200 ||
		!strings.Contains(string(b), want) || !strings.Contains(string(b), `"token_set":true`) || !strings.Contains(string(b), `"error":null`) {
		t.Fatalf("GET /v1/taiga: %d %s, want %s\nproxy log:\n%s", code, b, want, f.logTail(proxyName))
	}

	// 2. a hostile finding: mentions of alice and carol, links, images, HTML, emoji, refs, bidi and zero-width runes
	hostile := `@alice @carol #1 [[home]] &#64;alice <img src="http://evil.berite.test:9099/px.png"> ![p](http://evil.berite.test:9099/md.png) ` +
		`[c](javascript:alert(1)) http://evil.berite.test/a www.evil.berite.test bob@evil.berite.test :smile: <a href="http://evil.berite.test/a">a</a> ` +
		`<script>alert(1)</script> <iframe src="http://evil.berite.test"></iframe> <svg onload=alert(1)> ` + "` @alice ` | x | [Berite 1] \u202ebidi \u200bzero {{7*7}} ${7*7}\n"
	title := string([]rune(hostile + strings.Repeat("x", 5000))[:5000])
	fid := opFinding(t, ctx, s, s.Root+"/repo", "code", "high", title, "src/@alice/#1/<b>x</b>`.py", 7)
	id := strconv.FormatInt(fid, 10)
	post := func(f int64, q string, project int64) (int, tgRecord) {
		t.Helper()
		code, b := req(api.TaigaSend, "POST", "/v1/findings/x/taiga"+q, fmt.Sprintf(`{"project_id":%d}`, project), nil, "id", strconv.FormatInt(f, 10))
		var rec tgRecord
		json.Unmarshal(b, &rec)
		return code, rec
	}
	run := func(f int64, w *Service) tgRecord { // the queued job, as the worker runs it
		t.Helper()
		payload := []byte(`{"finding_id":` + strconv.FormatInt(f, 10) + `}`)
		if tag, err := s.Pool.Exec(ctx, `DELETE FROM job WHERE kind = $1 AND payload = $2`, TaigaSendJob, payload); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("finding %d: %d send jobs queued (%v)", f, tag.RowsAffected(), err)
		}
		if err := w.RunTaigaSend(ctx, payload); err != nil {
			t.Fatal(err)
		}
		code, b := req(api.TaigaFinding, "GET", "/v1/findings/x/taiga", "", nil, "id", strconv.FormatInt(f, 10))
		var rec tgRecord
		if json.Unmarshal(b, &rec); code != 200 {
			t.Fatalf("GET: %d %s", code, b)
		}
		return rec
	}
	tagged := func() int { // issues with this finding's tag, whoever made them, in carol's projects
		var res []struct{ ID int64 }
		tg("GET", "/issues?tags=berite-"+id, carol, nil, &res)
		return len(res)
	}
	if code, rec := post(fid, "", p1.ID); code != 202 || rec.Status != "pending" {
		t.Fatalf("send: %d %+v", code, rec)
	}
	sent := run(fid, &worker)
	if sent.Status != "sent" || sent.IssueID == nil || *sent.URL != tgURL+"/project/"+p1.Slug+"/issue/"+strconv.FormatInt(*sent.IssueRef, 10) ||
		*sent.ProjectID != p1.ID || deref(sent.ProjectName) != "Berite e2e" || sent.SentAt == nil {
		t.Fatalf("sent: %+v (url %s, message %s)", sent, deref(sent.URL), deref(sent.Message))
	}
	var is struct {
		Subject                         string
		HTML                            string `json:"description_html"`
		Tags                            [][]any
		Type, Severity, Priority, Owner int64
		Watchers                        []int64
	}
	if code := tg("GET", "/issues/"+strconv.FormatInt(*sent.IssueID, 10), carol, nil, &is); code != 200 {
		t.Fatalf("GET issue: %d", code)
	}
	var values struct {
		IssueTypes []tgValue `json:"issue_types"`
		Severities []tgValue
		Priorities []tgValue
	}
	tg("GET", "/projects/"+strconv.FormatInt(p1.ID, 10), carol, nil, &values)
	name := func(vs []tgValue, id int64) string {
		i := slices.IndexFunc(vs, func(v tgValue) bool { return v.ID == id })
		if i < 0 {
			return ""
		}
		return vs[i].Name
	}
	if !strings.HasPrefix(is.Subject, "[Berite "+id+"] high: ") || strings.ContainsAny(is.Subject, "<>") || utf8.RuneCountInString(is.Subject) > 255 ||
		len(is.Tags) != 1 || len(is.Tags[0]) != 2 || is.Tags[0][0] != "berite-"+id || is.Tags[0][1] != nil || is.Owner != bot || len(is.Watchers) != 0 ||
		name(values.IssueTypes, is.Type) != "Bug" || name(values.Severities, is.Severity) != "Important" || name(values.Priorities, is.Priority) != "High" {
		t.Errorf("issue: %q, tags %v, owner %d, watchers %v, type %q, severity %q, priority %q", is.Subject, is.Tags, is.Owner, is.Watchers,
			name(values.IssueTypes, is.Type), name(values.Severities, is.Severity), name(values.Priorities, is.Priority))
	}
	for _, c := range []struct {
		s    string
		want int
	}{{"<a ", 1}, {`href="https://berite.example.org/app/#/findings?f=` + id + `&amp;status=all"`, 1}, {"<img", 0}, {`class="mention"`, 0},
		{"<script", 0}, {"<iframe", 0}, {"<svg", 0}, {`<a href="http://`, 0}, {"<table>", 1}} {
		if n := strings.Count(is.HTML, c.s); n != c.want {
			t.Errorf("description has %d × %q, want %d:\n%s", n, c.s, c.want, is.HTML)
		}
	}

	// 3. a second send: 200, the same link, nothing queued
	if code, rec := post(fid, "", p1.ID); code != 200 || rec.Status != "sent" || *rec.URL != *sent.URL {
		t.Errorf("second send: %d %+v", code, rec)
	}
	// 4. a failed row sent again (a lost answer) in another listed project: the lookup finds the same issue in its own
	// project, which the row then names
	s.Pool.Exec(ctx, `UPDATE taiga_send SET status = 'failed', error = 'taiga_unreachable' WHERE finding_id = $1`, fid)
	if code, _ := post(fid, "", p2.ID); code != 202 {
		t.Fatalf("try again: %d", code)
	}
	if rec := run(fid, &worker); rec.Status != "sent" || *rec.IssueID != *sent.IssueID || !rec.SentAt.Equal(*sent.SentAt) || *rec.ProjectID != p1.ID ||
		deref(rec.ProjectName) != "Berite e2e" || tagged() != 1 {
		t.Errorf("try again in Other: %+v (project %s), %d tagged, want issue %d in Berite e2e", rec, deref(rec.ProjectName), tagged(), *sent.IssueID)
	}
	// 5. Send again while it exists keeps the link, even when asked for another project; once deleted, a new one
	if code, _ := post(fid, "?again=1", p2.ID); code != 202 {
		t.Fatalf("send again: %d", code)
	}
	if rec := run(fid, &worker); rec.Status != "sent" || *rec.IssueID != *sent.IssueID || *rec.URL != *sent.URL || tagged() != 1 {
		t.Errorf("send again, still there: %+v", rec)
	}
	if code := tg("DELETE", "/issues/"+strconv.FormatInt(*sent.IssueID, 10), carol, nil, nil); code != 204 {
		t.Fatalf("DELETE issue: %d", code)
	}
	post(fid, "?again=1", p1.ID)
	again := run(fid, &worker)
	if again.Status != "sent" || *again.IssueID == *sent.IssueID || *again.URL == *sent.URL || tagged() != 1 {
		t.Errorf("send again, deleted: %+v, %d tagged", again, tagged())
	}
	// 6. the bot lost the project: Send again fails taiga_forbidden and makes no second issue
	if code := tg("DELETE", "/memberships/"+strconv.FormatInt(memberships[[2]int64{p1.ID, bot}], 10), carol, nil, nil); code != 204 {
		t.Fatalf("remove the bot: %d", code)
	}
	post(fid, "?again=1", p2.ID)
	if rec := run(fid, &worker); rec.Status != "failed" || deref(rec.Error) != "taiga_forbidden" || *rec.IssueID != *again.IssueID || tagged() != 1 {
		t.Errorf("send again, bot removed: %+v (message %s), %d tagged", rec, deref(rec.Message), tagged())
	}

	// 7. the failures the app explains: Issues off, a project the bot isn't in, no CA, a wrong token
	f2 := opFinding(t, ctx, s, s.Root+"/repo", "secret", "critical", "generic-api-key", "config.py", 3)
	noCA, wrongTok := worker, worker
	noCA.Taiga.client = &http.Client{Timeout: gitHTTP.Timeout, CheckRedirect: gitHTTP.CheckRedirect, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	wrongTok.Taiga.Token = randHex(20) + ":" + randHex(20) + ":" + randHex(10)
	for _, c := range []struct {
		name    string
		w       *Service
		project int64
		class   string
		msg     string
	}{
		{"issues off", &worker, off.ID, "taiga_forbidden", "Issues module turned off"},
		{"not a member", &worker, outside.ID, "taiga_forbidden", ""},
		{"no CA", &noCA, 0, "taiga_cert", "BERITE_TAIGA_CA_FILE"},
		{"wrong token", &wrongTok, 0, "taiga_auth", "Invalid token"},
	} {
		if code, _ := post(f2, "", p2.ID); code != 202 {
			t.Fatalf("%s: %d", c.name, code)
		}
		if c.project != 0 { // the api refuses a project the worker didn't list
			s.Pool.Exec(ctx, `UPDATE taiga_send SET project_id = $2 WHERE finding_id = $1`, f2, c.project)
		}
		if rec := run(f2, c.w); rec.Status != "failed" || deref(rec.Error) != c.class || !strings.Contains(deref(rec.Message), c.msg) {
			t.Errorf("%s: %+v (message %s)", c.name, rec, deref(rec.Message))
		}
	}
	if err := wrongTok.RunTaigaProjects(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, b := req(api.TaigaInfo, "GET", "/v1/taiga", "", nil); !strings.Contains(string(b), `"error":"taiga_auth"`) || !strings.Contains(string(b), p1.Slug) {
		t.Errorf("refresh with a wrong token: %s", b)
	}

	// alice: no notification from Berite's issues, then one from a raw mention (the control)
	if code := tg("POST", "/issues", carol, map[string]any{"project": p1.ID, "subject": "control", "description": "@alice"}, nil); code != 201 {
		t.Fatalf("control issue: %d", code)
	}
	if n := notifications(); n != before+1 {
		t.Errorf("alice has %d new notifications, want 1 (the control's)", n-before)
	}

	// 8. the path: the proxy CONNECTed only to Taiga's host:port; the token is in no log line or DB row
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
	for _, tok := range []string{botTok, wrongTok.Taiga.Token} {
		if strings.Contains(f.logs.String(), tok) {
			t.Error("a token in the log")
		}
		var n int
		if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT x::text t FROM taiga_send x UNION ALL SELECT x::text FROM taiga_state x
			UNION ALL SELECT x::text FROM job x UNION ALL SELECT x::text FROM finding x) r WHERE strpos(t, $1) > 0`, tok).Scan(&n); err != nil || n != 0 {
			t.Errorf("a token in %d DB rows (%v)", n, err)
		}
	}
}
