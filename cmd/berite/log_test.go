package main

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/ai"
	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/scan"
)

// send is a request with headers of its own, for what neither browser nor script sends.
func send(t *testing.T, base, method, path, body string, header ...string) (int, string) {
	t.Helper()
	r, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "localhost"
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, strings.TrimSpace(string(out))
}

// logCall is one call of a route, an MCP tool ("tool …") or a chat command ("chat …") and the line it must leave in the
// log, as auditLines has it, with {scan} for the newest scan's id and so on. "" = none: it changes nothing.
type logCall struct {
	what, line string
	do         func() (int, string)
}

var hookSecretRe = regexp.MustCompile(`"secret":"([A-Z2-7]{26,})"`)

// noLine are the routes that aren't a GET and change nothing somebody decides: they read a list of projects again.
var noLine = []string{"POST /v1/openproject/refresh", "POST /v1/taiga/refresh"}

// Every route, tool and command that changes something writes exactly one line, with who did it and how. If the line
// can't be written, nothing changes. A new one without an entry in calls fails the test.
func TestEveryChangeHasItsLine(t *testing.T) {
	owner, api := accountsDB(t)
	log := captureLog(t)
	root, _ := filepath.EvalSymlinks(t.TempDir())
	os.Mkdir(filepath.Join(root, "app"), 0o755)
	os.Mkdir(filepath.Join(root, "aws"), 0o755) // not the cloud
	asset, blob := filepath.Join(root, "app"), t.TempDir()

	// everything is on
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hub := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"Id":"sha256:`+strings.Repeat("a", 64)+`"}`)
	})}
	go hub.Serve(l)
	t.Cleanup(func() { hub.Close() })
	const hookSecret, shared, chatToken = "made-up-hook-secret", "made-up-shared-token", "made-up-chat-token"
	env := func(k string) string {
		return map[string]string{"BERITE_SCAN_REGISTRY_URL": "https://harbor.example.org", "BERITE_SCAN_REGISTRY_IMAGES": "tools/api:v2.*",
			"BERITE_GITEA_URL": "https://gitea.example.org", "BERITE_OPENPROJECT_URL": "https://op.example.org", "BERITE_TAIGA_URL": "https://taiga.example.org"}[k]
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := func(chat string) *scan.Service {
		svc := &scan.Service{Pool: api, Root: root, BlobDir: blob, Docker: docker.New(sock), DASTArtemis: "off", DASTNuclei: "detect", ChatRoles: chatRoles,
			GitHubSecret: hookSecret, GitLabSecret: hookSecret, GiteaSecret: hookSecret, AI: ai.Config{BaseURL: "http://127.0.0.1:1", Model: "m"},
			Chat: scan.Chat{Server: chat, CommandToken: chatToken, SigningKey: &key.PublicKey, Channels: []string{"7"}, Users: []string{"1", "2"}}}
		var err [5]error
		svc.DASTTargets, err[0] = scan.ParseTargets("http://shop.example.org:3000")
		svc.Registry, err[1] = scan.NewRegistry(env)
		svc.GitHub, svc.GitLab, svc.Gitea, err[2] = scan.NewGitHosts(env)
		svc.OpenProject, err[3] = scan.NewOpenProject(env)
		svc.Taiga, err[4] = scan.NewTaiga(env)
		for _, err := range err {
			if err != nil {
				t.Fatal(err)
			}
		}
		return svc
	}
	base, stop := startService(t, service("mattermost"), map[string]string{"BERITE_API_TOKEN": shared, "BERITE_METRICS_TOKEN": "metrics-tok"})
	zulip, stopZulip := startService(t, service("zulip"), map[string]string{"BERITE_API_TOKEN": shared})

	for i, role := range []string{"admin", "member", "lead", "pat"} { // ids 1 to 4
		if id := addPerson(t, owner, role, i == 0, map[string]string{"lead": "lead"}[role]+map[bool]string{true: "member"}[role != "lead"], 1); id != int64(i+1) {
			t.Fatalf("%s has id %d", role, id)
		}
	}
	admin, member, lead := newBrowser(t, base).signIn("admin"), newBrowser(t, base).signIn("member"), newBrowser(t, base).signIn("lead")
	pat := newBrowser(t, base)
	laptop, old := member.newToken(`{"name":"laptop"}`), member.newToken(`{"name":"old"}`)
	agent, script := script(t, base, laptop), script(t, base, shared)
	fill(t, owner, blob, asset)
	exec(t, owner, `DELETE FROM repo; UPDATE scan SET status = 'done';
		INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, purl, severity, last_seen_scan_id) SELECT 'k' || n, '`+asset+`', 'dependency', 'grype', 'CVE-2026-' || n, 'title', 'f',
			'pkg:npm/p' || n || '@1.0.0', 'high', 1 FROM generate_series(2, 9) n;
		INSERT INTO repo (provider, url, connection_id) VALUES ('gitea', 'https://gitea.example.org/team/moved', 1); -- that isn't its server
		INSERT INTO cloud_provider (name, configured) VALUES ('aws', true);
		INSERT INTO connection_key (name, public) VALUES ('k', decode('`+hex.EncodeToString(connectionKey(t).Public())+`', 'hex'));
		INSERT INTO openproject_state (id, token_set, projects) VALUES (1, true, '[{"id":3,"identifier":"shop","name":"Shop"}]');
		INSERT INTO taiga_state (id, token_set, projects) VALUES (1, true, '[{"id":3,"slug":"shop","name":"Shop"}]')`)

	const newPassword, typedNote, fileText = "another good password", "my note: hunter2", "content of a file"
	sha := func(c string) string { return strings.Repeat(c, 40) }
	newest := func(table string) string { return column(t, owner, `SELECT coalesce(max(id), 0)::text FROM `+table)[0] }
	ask := func(b *browser, method, path, body string) func() (int, string) {
		return func() (int, string) { return b.ask(method, path, body) }
	}
	tool := func(name, args string) func() (int, string) {
		return func() (int, string) {
			return agent.ask("POST", "/mcp", rpc("tools/call", name, strings.ReplaceAll(args, "{scan}", newest("scan"))))
		}
	}
	upload := func(path, ctype, body string) func() (int, string) {
		return func() (int, string) {
			return send(t, base, "POST", strings.ReplaceAll(path, "{repo}", newest("repo")), body, "Content-Type", ctype, "Cookie", "berite_session="+admin.jar["berite_session"])
		}
	}
	n := 0
	hook := func(provider, event, body string) func() (int, string) {
		return func() (int, string) {
			n++
			body := strings.Replace(body, "{", fmt.Sprintf(`{"n":%d,`, n), 1) // each delivery is a new one
			m := hmac.New(sha256.New, []byte(hookSecret))
			m.Write([]byte(body))
			sum := hex.EncodeToString(m.Sum(nil))
			return send(t, base, "POST", "/v1/hooks/"+provider, body, "X-GitHub-Event", event, "X-Hub-Signature-256", "sha256="+sum,
				"X-Gitea-Event", event, "X-Gitea-Signature", sum, "X-Gitlab-Event", event, "X-Gitlab-Token", hookSecret)
		}
	}
	pr := func(action, commit string) string {
		return `{"action":"` + action + `","number":7,"pull_request":{"head":{"sha":"` + sha(commit) + `"},"base":{"ref":"main"}},"repository":{"html_url":"https://github.com/team/app"}}`
	}
	// chat asks as another user each time: one of them starts one scan a minute at most
	mattermost := func(user, text string) func() (int, string) {
		return func() (int, string) {
			n++
			data := fmt.Sprintf("c%d:%s:%d:7:", n, user, time.Now().UnixMilli())
			sum := sha256.Sum256([]byte(data))
			sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
			trigger := base64.StdEncoding.EncodeToString([]byte(data + base64.StdEncoding.EncodeToString(sig)))
			return send(t, base, "POST", "/v1/hooks/mattermost", "user_id="+user+"&channel_id=7&text="+strings.ReplaceAll(text, " ", "+")+"&trigger_id="+strings.NewReplacer("+", "%2B", "=", "%3D", "/", "%2F").Replace(trigger),
				"Authorization", "Token "+chatToken)
		}
	}
	mention := func(user, text string) func() (int, string) {
		return func() (int, string) {
			n++
			return send(t, zulip, "POST", "/v1/hooks/zulip", fmt.Sprintf(`{"token":"%s","data":"@**Berite** %s","message":{"id":%d,"sender_id":%s,"type":"stream","stream_id":7}}`, chatToken, text, n, user))
		}
	}
	// otherUser: the first time, while the log is broken, as user 1, then as user 2
	otherUser := func(as func(user, text string) func() (int, string), text string) func() (int, string) {
		user := 0
		return func() (int, string) {
			user++
			return as(fmt.Sprint(user), text)()
		}
	}
	var link, newHook string
	confirm := `"confirm":"` + goodPassword + `"}`
	session := func(name, path string) func() (int, string) { // signed in without the route
		h := sha256.Sum256([]byte(name))
		exec(t, owner, `INSERT INTO session (hash, account_id) VALUES ($1, 4)`, h[:])
		return func() (int, string) {
			pat.jar["berite_session"] = name
			return pat.ask("DELETE", path, "")
		}
	}
	onConnection := func(method, path, body string) func() (int, string) { // the newest one
		return func() (int, string) { return admin.ask(method, "/v1/connections/"+newest("connection")+path, body) }
	}
	gitLab := func(host, token string) string {
		return `"settings":{"address":"https://` + host + `","ca":""},"login":{"token":"` + token + `"},` + confirm
	}
	const savedLogin = "made-up-git-login"
	ignore := `"status":"ignored","reason":"false_positive","note":"` + typedNote + `"`
	const git = "https://github.com/team/app"

	calls := []logCall{
		{"DELETE /v1/session", `4|pat|session|session.end|pat|{}`, session("made-up-session-1", "/v1/session")},
		{"DELETE /v1/sessions", `4|pat|session|session.end|pat|{"all": true}`, session("made-up-session-2", "/v1/sessions")},
		{"POST /v1/session", `4|pat|session|session.start|pat|{}`, ask(pat, "POST", "/v1/session", credentials("pat", goodPassword))},
		{"PUT /v1/me/password", `4|pat|session|password.set|pat|{}`, ask(pat, "PUT", "/v1/me/password", `{"old":"`+goodPassword+`","password":"`+newPassword+`"}`)},
		{"POST /v1/accounts", `1|admin|session|account.new|new|{"ci": false, "role": "viewer", "admin": false}`, ask(admin, "POST", "/v1/accounts", `{"name":"new","role":"viewer",`+confirm)},
		{"PATCH /v1/accounts/{id}", `1|admin|session|account.change|pat|{"role": "lead"}`, ask(admin, "PATCH", "/v1/accounts/4", `{"role":"lead"}`)},
		{"PATCH /v1/accounts/{id}", "", ask(admin, "PATCH", "/v1/accounts/4", `{"role":"lead"}`)},
		{"POST /v1/accounts/{id}/link", `1|admin|session|link.new|pat|{}`, func() (int, string) {
			code, out := admin.ask("POST", "/v1/accounts/4/link", "{"+confirm)
			if m := linkSecret.FindStringSubmatch(out); m != nil {
				link = m[1]
			}
			return code, linkSecret.ReplaceAllString(out, "")
		}},
		{"POST /v1/link", `4|pat|link|password.set|pat|{}`, func() (int, string) { return pat.ask("POST", "/v1/link", setPassword(link, newPassword)) }},
		{"POST /v1/tokens", `2|member|session|token.new|phone|{"days": 90, "account": "member", "read_only": false}`, func() (int, string) {
			code, _ := member.ask("POST", "/v1/tokens", `{"name":"phone",`+confirm)
			return code, ""
		}},
		{"DELETE /v1/tokens/{id}", `2|member|session|token.delete|old|{"account": "member"}`, ask(member, "DELETE", "/v1/tokens/2", "")},

		{"POST /v1/connections", `1|admin|session|connection.add|our GitLab|{"kind": "gitlab", "login": true, "address": "https://gitlab.example.org", "connection": {connection}}`,
			ask(admin, "POST", "/v1/connections", `{"kind":"gitlab","name":"our GitLab",`+gitLab("GitLab.example.org", savedLogin))},
		{"PATCH /v1/connections/{id}", `1|admin|session|connection.rename|our GitLab|{"kind": "gitlab", "name": "GitLab", "connection": {connection}}`, onConnection("PATCH", "", `{"name":"GitLab"}`)},
		{"PATCH /v1/connections/{id}", "", onConnection("PATCH", "", `{"name":"GitLab"}`)},
		{"POST /v1/connections/{id}/test", `1|admin|session|connection.test|GitLab|{"kind": "gitlab", "connection": {connection}}`, onConnection("POST", "/test", "")},
		{"POST /v1/connections/{id}/test", "", onConnection("POST", "/test", "")}, // the answer is on its way
		{"PUT /v1/connections/{id}", `1|admin|session|connection.change|GitLab|{"kind": "gitlab", "login": false, "address": "https://10.0.0.5", "connection": {connection}}`, onConnection("PUT", "", "{"+gitLab("10.0.0.5", ""))},
		{"POST /v1/repos", `1|admin|session|repo.change|https://gitea.example.org/team/moved|{"repo": {repo}, "connection": null}`, ask(admin, "POST", "/v1/repos", `{"url":"https://gitea.example.org/team/moved"}`)},
		{"POST /v1/repos", "", ask(admin, "POST", "/v1/repos", `{"url":"https://gitea.example.org/team/moved"}`)},
		{"POST /v1/connections/{id}/hook", `1|admin|session|connection.hook|GitLab|{"kind": "gitlab", "connection": {connection}}`, func() (int, string) {
			code, out := onConnection("POST", "/hook", "{"+confirm)()
			if m := hookSecretRe.FindStringSubmatch(out); m != nil {
				newHook = m[1]
			}
			return code, ""
		}},
		{"POST /v1/repos", `1|admin|session|repo.add|https://10.0.0.5/team/app|{"repo": {repo}}`, ask(admin, "POST", "/v1/repos", `{"url":"https://10.0.0.5/team/app"}`)},
		{"POST /v1/hooks/c/{id}", `-|webhook GitLab|webhook|hook.scan|https://10.0.0.5/team/app|{"ref": "HEAD", "scan": {scan}}`, func() (int, string) {
			return send(t, base, "POST", "/v1/hooks/c/"+newest("connection"), `{"ref":"refs/heads/main","checkout_sha":"`+sha("a")+`","project":{"web_url":"https://10.0.0.5/team/app","default_branch":"main"}}`,
				"X-Gitlab-Event", "Push Hook", "X-Gitlab-Token", newHook)
		}},
		{"DELETE /v1/connections/{id}", `1|admin|session|connection.delete|GitLab|{"kind": "gitlab", "connection": {connection}}`, onConnection("DELETE", "", "")},

		{"POST /v1/repos", `1|admin|session|repo.add|` + git + `|{"repo": {repo}}`, ask(admin, "POST", "/v1/repos", `{"url":"`+git+`"}`)},
		{"POST /v1/repos", "", ask(admin, "POST", "/v1/repos", `{"url":"`+git+`"}`)},

		{"POST /v1/scans", `1|admin|session|scan.start|aws|{"scan": {scan}}`, ask(admin, "POST", "/v1/scans", `{"path":"aws"}`)},
		{"POST /v1/scans/{id}/cancel", `3|lead|session|scan.cancel|aws|{"scan": {scan}}`, func() (int, string) { return lead.ask("POST", "/v1/scans/"+newest("scan")+"/cancel", "") }},
		{"POST /v1/scans", `2|member|token laptop|scan.start|app|{"scan": {scan}}`, ask(agent, "POST", "/v1/scans", `{"path":"app"}`)},
		{"POST /v1/scans", `-|shared token|shared token|scan.start|` + git + `|{"ref": "main", "scan": {scan}}`, func() (int, string) {
			return script.ask("POST", "/v1/scans", `{"repo_id":`+newest("repo")+`,"ref":"main"}`)
		}},
		{"POST /v1/scans", `1|admin|session|scan.start|http://shop.example.org:3000/|{"scan": {scan}}`, ask(admin, "POST", "/v1/scans", `{"target":"http://shop.example.org:3000/"}`)},
		{"POST /v1/scans", `1|admin|session|scan.start|tool:latest|{"scan": {scan}}`, ask(admin, "POST", "/v1/scans", `{"image":"tool"}`)},
		{"POST /v1/scans", `1|admin|session|scan.start|harbor.example.org/tools/api:v2.*|{"scan": {scan}}`, ask(admin, "POST", "/v1/scans", `{"image":"harbor.example.org/tools/api:v2.*"}`)},
		{"POST /v1/scans", `1|admin|session|scan.start|AWS|{"scan": {scan}}`, ask(admin, "POST", "/v1/scans", `{"cloud":"aws"}`)},
		{"POST /v1/scans", "", ask(admin, "POST", "/v1/scans", `{"cloud":"aws"}`)}, // one is queued: that one is the answer

		// three at once as a Member in the app, and one by his agent
		{"PATCH /v1/findings", `2|member|session|finding.ignore|3 findings|{"reason": "false_positive", "findings": [2, 3, 4]}`, ask(member, "PATCH", "/v1/findings", `{"ids":[4,3,2,3,999],`+ignore+`}`)},
		{"tool set_finding_status", `2|member|MCP|finding.ignore|finding 5: CVE-2026-5 in app|{"token": "laptop", "reason": "accepted_risk", "findings": [5]}`,
			tool("set_finding_status", `{"id":5,"status":"ignored","reason":"accepted_risk","note":"`+typedNote+`"}`)},
		{"PATCH /v1/findings", "", ask(member, "PATCH", "/v1/findings", `{"ids":[2,3,4],`+ignore+`}`)}, // they are ignored already
		{"PATCH /v1/findings", `2|member|session|finding.restore|finding 3: CVE-2026-3 in app|{"findings": [3]}`, ask(member, "PATCH", "/v1/findings", `{"ids":[3],"status":"open"}`)},
		{"PATCH /v1/findings/{id}", `2|member|session|finding.ignore|finding 1: r in app|{"reason": "false_positive", "findings": [1]}`, ask(member, "PATCH", "/v1/findings/1", `{`+ignore+`}`)},
		{"PATCH /v1/findings/{id}", `3|lead|session|finding.restore|finding 1: r in app|{"findings": [1]}`, ask(lead, "PATCH", "/v1/findings/1", `{"status":"open"}`)},
		{"PATCH /v1/findings/{id}", "", ask(lead, "PATCH", "/v1/findings/1", `{"status":"open"}`)}, // it is open
		{"tool set_finding_status", `2|member|MCP|finding.restore|finding 5: CVE-2026-5 in app|{"token": "laptop", "findings": [5]}`, tool("set_finding_status", `{"id":5,"status":"open"}`)},
		{"PATCH /v1/findings/{id}", `3|lead|session|finding.restore|finding 5: CVE-2026-5 in app|{"findings": [5]}`, ask(lead, "PATCH", "/v1/findings/5", `{"status":"open"}`)}, // removes the agent's note
		{"tool start_scan", `2|member|MCP|scan.start|app|{"scan": {scan}, "token": "laptop"}`, tool("start_scan", `{"path":"app"}`)},
		{"tool cancel_scan", `2|member|MCP|scan.cancel|app|{"scan": {scan}, "token": "laptop"}`, tool("cancel_scan", `{"id":{scan}}`)},

		{"POST /v1/findings/{id}/ai/{action}", `2|member|session|ai.ask|finding 2: CVE-2026-2 in app|{"findings": [2], "question": "explain"}`, ask(member, "POST", "/v1/findings/2/ai/explain", "")},
		{"POST /v1/findings/{id}/ai/{action}", "", ask(member, "POST", "/v1/findings/2/ai/explain", "")}, // still waiting
		{"POST /v1/findings/{id}/openproject", `2|member|session|ticket.send|finding 2: CVE-2026-2 in app|{"to": "OpenProject", "project": "Shop", "findings": [2]}`, ask(member, "POST", "/v1/findings/2/openproject", `{"project_id":3}`)},
		{"POST /v1/findings/{id}/openproject", "", ask(member, "POST", "/v1/findings/2/openproject", `{"project_id":3}`)},
		{"POST /v1/findings/{id}/taiga", `2|member|session|ticket.send|finding 2: CVE-2026-2 in app|{"to": "Taiga", "project": "Shop", "findings": [2]}`, ask(member, "POST", "/v1/findings/2/taiga", `{"project_id":3}`)},
		{"POST /v1/findings/{id}/taiga", "", ask(member, "POST", "/v1/findings/2/taiga", `{"project_id":3}`)},
		{"POST /v1/openproject/refresh", "", ask(lead, "POST", "/v1/openproject/refresh", "")},
		{"POST /v1/taiga/refresh", "", ask(lead, "POST", "/v1/taiga/refresh", "")},

		{"POST /v1/imports", `1|admin|session|import.add|app|{"scan": {scan}, "format": "SARIF", "results": 1}`, upload("/v1/imports?path=app", "application/sarif+json",
			`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint"}},"results":[{"ruleId":"r","message":{"text":"`+fileText+`"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"},"region":{"startLine":1,"snippet":{"text":"`+fileText+`"}}}}]}]}]}`)},
		{"POST /v1/imports", `1|admin|session|import.add|` + git + `@main|{"scan": {scan}, "format": "SARIF", "results": 0}`, upload("/v1/imports?repo_id={repo}&ref=main", "application/json",
			`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"lint"}},"results":[]}]}`)},
		{"POST /v1/imports", `1|admin|session|import.add|shop (SBOM)|{"scan": {scan}, "format": "CycloneDX", "components": 1}`, upload("/v1/imports?name=shop", "application/vnd.cyclonedx+json",
			`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"left-pad","version":"1.3.0","purl":"pkg:npm/left-pad@1.3.0"}]}`)},
		{"POST /v1/imports", `1|admin|session|import.add|till (SBOM)|{"scan": {scan}, "format": "CSV", "components": 1}`, upload("/v1/imports?name=till", "text/csv", "name,version,purl\nleft-pad,1.3.0,pkg:npm/left-pad@1.3.0\n")},
		{"POST /v1/scans/{id}/cancel", `3|lead|session|scan.cancel|till (SBOM)|{"scan": {scan}}`, func() (int, string) { return lead.ask("POST", "/v1/scans/"+newest("scan")+"/cancel", "") }},
		{"POST /v1/vex", `1|admin|session|vex.add|app|{"ignored": 1, "document": {vex_document}, "statements": 1}`, upload("/v1/vex?asset=app", "application/openvex+json",
			`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/vex/1","author":"vendor","timestamp":"2026-12-01T00:00:00Z","version":1,
			"statements":[{"vulnerability":{"name":"CVE-2026-6"},"products":[{"@id":"pkg:npm/p6@1.0.0"}],"status":"not_affected","justification":"component_not_present","impact_statement":"`+fileText+`"}]}`)},
		{"DELETE /v1/vex/{id}", `3|lead|session|vex.delete|app|{"document": 1}`, ask(lead, "DELETE", "/v1/vex/1", "")},

		{"POST /v1/hooks/github", `-|webhook GitHub|webhook|hook.scan|` + git + `|{"ref": "HEAD", "scan": {scan}}`,
			hook("github", "push", `{"ref":"refs/heads/main","after":"`+sha("a")+`","repository":{"html_url":"`+git+`","default_branch":"main"}}`)},
		{"POST /v1/hooks/github", "", hook("github", "ping", `{"zen":"x"}`)},
		{"POST /v1/hooks/github", `-|webhook GitHub|webhook|hook.scan|` + git + `#pr/7|{"ref": "` + sha("b") + `", "scan": {scan}}`, hook("github", "pull_request", pr("opened", "b"))},
		{"POST /v1/hooks/github", "", hook("github", "pull_request", pr("reopened", "b"))}, // the same commit: its scan is queued
		{"POST /v1/hooks/github", `-|webhook GitHub|webhook|hook.scan|` + git + `#pr/7|{"ref": "` + sha("c") + `", "scan": {scan}, "canceled": 1}`, hook("github", "pull_request", pr("synchronize", "c"))},
		{"POST /v1/hooks/github", `-|webhook GitHub|webhook|hook.close|` + git + `#pr/7|{"fixed": 1, "canceled": 1}`, hook("github", "pull_request", pr("closed", "c"))},
		{"POST /v1/hooks/github", "", hook("github", "pull_request", pr("closed", "c"))}, // nothing is left to close
		{"POST /v1/hooks/gitlab", `-|webhook GitLab|webhook|hook.scan|https://gitlab.com/team/app|{"ref": "HEAD", "scan": {scan}}`,
			hook("gitlab", "Push Hook", `{"ref":"refs/heads/main","checkout_sha":"`+sha("a")+`","project":{"web_url":"https://gitlab.com/team/app","default_branch":"main"}}`)},
		{"POST /v1/hooks/gitea", `-|webhook Gitea|webhook|hook.scan|https://gitea.example.org/team/app|{"ref": "HEAD", "scan": {scan}}`,
			hook("gitea", "push", `{"ref":"refs/heads/main","after":"`+sha("a")+`","repository":{"full_name":"team/app","default_branch":"main"}}`)},

		{"chat help", "", mattermost("1", "help")},
		{"chat status", "", mattermost("1", "status github/chat")},
		{"chat scan", `-|chat|chat|scan.start|https://github.com/github/chat|{"ref": "HEAD", "scan": {scan}}`, otherUser(mattermost, "scan github/chat")},
		{"POST /v1/hooks/mattermost", "", mattermost("3", "scan github/chat")}, // not one of the listed users
		{"POST /v1/hooks/zulip", `-|chat|chat|scan.start|https://github.com/zulip/chat|{"ref": "HEAD", "scan": {scan}}`, otherUser(mention, "scan zulip/chat")},

		{"DELETE /v1/repos/{id}", `3|lead|session|repo.delete|` + git + `|{"repo": {gone}}`, func() (int, string) {
			return lead.ask("DELETE", "/v1/repos/"+cmp.Or(append(column(t, owner, `SELECT id::text FROM repo WHERE url = '`+git+`'`), "")[0], "0"), "")
		}},
		{"PUT /v1/shared-token", `1|admin|session|shared_token.off|shared token|{}`, ask(admin, "PUT", "/v1/shared-token", `{"on":false}`)},
		{"PUT /v1/shared-token", "", ask(admin, "PUT", "/v1/shared-token", `{"on":false}`)},
		{"PUT /v1/shared-token", `1|admin|session|shared_token.on|shared token|{}`, ask(admin, "PUT", "/v1/shared-token", `{"on":true,`+confirm)},
	}
	exec(t, owner, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id) VALUES ('pr', '`+git+`#pr/7', 'sast', 'x', 'r', 't', 'f', 'high', 1)`)

	called := map[string]bool{}
	for _, c := range calls {
		if c.line != "" || slices.Contains(noLine, c.what) {
			called[c.what] = true
		}
	}
	called["POST /v1/hooks/mattermost"] = called["chat scan"]
	for pattern := range listed() {
		if method, path, _ := strings.Cut(pattern, " "); method != "GET" && path != "/mcp" && !called[pattern] {
			t.Errorf("%s isn't a GET, and this test has no call of it that writes a line", pattern)
		}
	}
	for name, role := range toolRoles {
		if role > auth.Viewer && !called["tool "+name] {
			t.Errorf("the MCP tool %s changes something, and this test has no call of it that writes a line", name)
		}
	}
	for name, role := range chatRoles {
		if role > auth.Viewer && !called["chat "+name] {
			t.Errorf("the chat command %s changes something, and this test has no call of it that writes a line", name)
		}
	}

	for i, c := range calls {
		if strings.HasSuffix(c.what, "/gitlab") { // not earlier: "{repo}" is the newest repository
			exec(t, owner, `INSERT INTO repo (provider, url) VALUES ('gitlab', 'https://gitlab.com/team/app'), ('gitea', 'https://gitea.example.org/team/app'),
				('github', 'https://github.com/github/chat'), ('github', 'https://github.com/zulip/chat')`)
		}
		gone := cmp.Or(append(column(t, owner, `SELECT id::text FROM repo WHERE url = '`+git+`'`), "")[0], "none")
		name := fmt.Sprintf("call %d, %s", i+1, c.what)
		before, lines := contents(t, owner), auditLines(t, owner)
		if c.line != "" {
			exec(t, owner, `REVOKE INSERT ON audit FROM berite_api`)
			code, out := c.do()
			exec(t, owner, `GRANT INSERT (account_id, who, via, action, thing, detail) ON audit TO berite_api`)
			if code < 500 && !strings.Contains(out, `"text":"internal error"`) && !strings.Contains(out, "couldn't queue the scan") {
				t.Errorf("%s without its line: %d %s", name, code, out)
			}
			if tables := changed(before, contents(t, owner)); tables != nil {
				t.Errorf("%s changed %q without its line", name, tables)
			}
		}
		if code, out := c.do(); code > 299 || strings.Contains(out, `"isError":true`) {
			t.Errorf("%s: %d %s", name, code, out)
		}
		var want []string
		if c.line != "" {
			want = []string{regexp.MustCompile(`\{(scan|repo|vex_document|connection)\}`).ReplaceAllStringFunc(strings.ReplaceAll(c.line, "{gone}", gone), func(table string) string {
				return newest(strings.Trim(table, "{}"))
			})}
		}
		if got := auditLines(t, owner)[len(lines):]; !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
	}
	// scheduled rescans leave none, and reading doesn't, whoever does it
	lines := len(auditLines(t, owner))
	exec(t, owner, `UPDATE scan SET status = 'done', finished_at = now() - interval '2 hours'`)
	if n, err := service("mattermost").Rescan(t.Context(), time.Hour); n < 5 || err != nil {
		t.Errorf("%d rescans: %v", n, err)
	}
	for name, role := range toolRoles {
		if role == auth.Viewer {
			tool(name, map[bool]string{true: `{}`, false: `{"id":1}`}[strings.HasPrefix(name, "list_")])()
		}
	}
	if code, _ := send(t, base, "GET", "/metrics", "", "Authorization", "Bearer metrics-tok"); code != 200 {
		t.Errorf("/metrics: %d", code)
	}
	if got := auditLines(t, owner)[lines:]; len(got) != 0 {
		t.Errorf("rescans or reading wrote %q", got)
	}

	stop()
	stopZulip()
	if n := strings.Count(log.String(), "msg=audit"); n != lines {
		t.Errorf("%d lines in the output, %d in the log", n, lines)
	}
	stored := strings.Join(column(t, owner, `SELECT row_to_json(a)::text FROM audit a`), "\n")
	for what, secret := range map[string]string{"password": goodPassword, "new password": newPassword, "token": laptop, "deleted token": old, "shared token": shared, "link": link, "session": admin.jar["berite_session"],
		"made-up session": "made-up-session", "webhook secret": hookSecret, "connection's webhook secret": newHook, "chat token": chatToken, "note": typedNote, "file": fileText, "git login": savedLogin, "host's folders": root} {
		if secret == "" || strings.Contains(stored, secret) {
			t.Errorf("the %s is in the log", what)
		}
		if what != "host's folders" && strings.Contains(log.String(), secret) {
			t.Errorf("the %s is in the output", what)
		}
	}
}

// GET /v1/audit: newest first, a page at a time, by person and by action.
func TestReadLog(t *testing.T) {
	owner, api := accountsDB(t)
	base, _ := startAPI(t, api, nil)
	addPerson(t, owner, "root", true, "viewer", 1)
	efe := addPerson(t, owner, "efe", false, "member", 1)
	admin := newBrowser(t, base).signIn("root") // line 1
	exec(t, owner, `INSERT INTO audit (at, account_id, who, via, action, thing, detail) SELECT '2026-12-30 12:00Z', CASE WHEN n % 2 = 0 THEN $1::bigint END, 'w' || n, 'v',
		CASE WHEN n % 3 = 0 THEN 'scan.start' ELSE 'scan.cancel' END, 't', '{"scan": 7}' FROM generate_series(2, 150) n ORDER BY n`, efe)
	type page struct {
		Lines []struct {
			ID  int
			Who string
		}
	}
	read := func(query string) (ids []int) {
		t.Helper()
		var p page
		if err := json.Unmarshal([]byte(admin.want(200, "", "GET", "/v1/audit"+query, "")), &p); err != nil {
			t.Fatal(err)
		}
		for _, l := range p.Lines {
			ids = append(ids, l.ID)
		}
		return ids
	}
	down := func(from, to, step int) (ids []int) {
		for i := from; i >= to; i -= step {
			ids = append(ids, i)
		}
		return ids
	}
	for query, want := range map[string][]int{"": down(150, 51, 1), "?before=51": down(50, 1, 1), "?limit=2": {150, 149}, "?limit=100&before=4": {3, 2, 1}, "?before=1": nil,
		fmt.Sprintf("?account=%d&limit=3", efe): {150, 148, 146}, "?account=1": {1}, "?account=99": nil, "?action=scan.start&limit=3": {150, 147, 144}, "?action=scan": nil,
		fmt.Sprintf("?account=%d&action=scan.start&before=150&limit=2", efe): {144, 138}} {
		if got := read(query); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", query, got, want)
		}
	}
	at := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC).Local().Format(time.RFC3339)
	admin.want(200, `{"lines":[{"id":150,"at":"`+at+`","who":"w150","via":"v","action":"scan.start","thing":"t","detail":{"scan":7}}]}`, "GET", "/v1/audit?limit=1", "")
	admin.want(200, `{"lines":[]}`, "GET", "/v1/audit?before=1", "")
	for query, text := range map[string]string{"?limit=0": "limit must be", "?limit=101": "limit must be", "?limit=x": "limit must be", "?limit=": "limit must be", "?before=0": "before must be", "?before=x": "before must be",
		"?account=0": "account must be", "?account=efe": "account must be", "?action=": "action must be", "?action=%00": "action must be", "?action=%ff": "action must be", "?acount=1": "unknown parameter"} {
		admin.want(400, text, "GET", "/v1/audit"+query, "")
	}
}

// The worker removes lines that are over a year old when it starts, and only those.
func TestWorkerPrunesLog(t *testing.T) {
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := run(ctx, "migrate"); err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	exec(t, pool, `INSERT INTO audit (at, who, via, action, thing) SELECT now() - make_interval(days => d), 'w', 'v', 'prune-test', d::text FROM unnest(ARRAY[400, 10]) d`)
	// a pair the worker refuses after it has tidied up: this start takes no job and needs no Docker
	t.Setenv("BERITE_CLONE_DIR", t.TempDir())
	t.Setenv("BERITE_SANDBOX", "kubernetes")
	t.Setenv("BERITE_OPENGREP_RULES", t.TempDir())
	if err := run(ctx, "worker"); err == nil || !strings.Contains(err.Error(), "BERITE_OPENGREP_RULES are host dirs") {
		t.Fatalf("worker start: %v", err)
	}
	if left := column(t, pool, `DELETE FROM audit WHERE action = 'prune-test' RETURNING thing`); !slices.Equal(left, []string{"10"}) {
		t.Errorf("lines left, by their age in days: %v", left)
	}
}
