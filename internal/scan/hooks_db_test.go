package scan

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

// hookService is gitDBService with both webhook secrets, the GitHub repo <owner>/app and the GitLab repo
// <owner>/proj registered, and the handlers on berite_api with its shipped grants (the test's own writes use owner).
func hookService(t *testing.T) (s *Service, owner *Service, ctx context.Context, gh, gl string) {
	t.Helper()
	s, ctx, o := gitDBService(t)
	s.GitHubSecret, s.GitLabSecret = randHex(16), randHex(16)
	gh, gl = "https://github.com/"+o+"/app", "https://gitlab.test/"+o+"/proj"
	for _, u := range []string{gh, gl} {
		if code, b := req(s.CreateRepo, "POST", "/v1/repos", fmt.Sprintf(`{"url":%q}`, u), nil); code != 201 {
			t.Fatalf("register %s: %d %s", u, code, b)
		}
	}
	owner = &Service{Pool: s.Pool}
	ownerPool := s.Pool
	s.Pool = rolePool(t, ctx, "berite_api")
	t.Cleanup(func() { s.Pool = ownerPool }) // before gitDBService's cleanup, which deletes as owner
	return s, owner, ctx, gh, gl
}

func ghEvent(s *Service, event, body string) (int, string) {
	code, b := req(s.GitHubHook, "POST", "/v1/hooks/github", body, map[string]string{"X-GitHub-Event": event, "X-Hub-Signature-256": ghSig(s.GitHubSecret, []byte(body))})
	return code, string(b)
}

func glEvent(s *Service, event, body string) (int, string) {
	code, b := req(s.GitLabHook, "POST", "/v1/hooks/gitlab", body, map[string]string{"X-Gitlab-Event": event, "X-Gitlab-Token": s.GitLabSecret})
	return code, string(b)
}

// gtEvent sends body as Gitea does: X-Gitea-Event, X-Gitea-Delivery and the bare-hex HMAC-SHA256 X-Gitea-Signature.
func gtEvent(s *Service, event, delivery, body string) (int, string) {
	return forgeEvent(s, "X-Gitea-", event, delivery, body)
}

// forgeEvent sends body to /v1/hooks/gitea with the event, delivery id and signature in prefix's headers: X-Gitea-*,
// or X-Forgejo-* as Forgejo names them.
func forgeEvent(s *Service, prefix, event, delivery, body string) (int, string) {
	code, b := req(s.GiteaHook, "POST", "/v1/hooks/gitea", body, map[string]string{prefix + "Event": event, prefix + "Delivery": delivery,
		prefix + "Signature": strings.TrimPrefix(ghSig(s.GiteaSecret, []byte(body)), "sha256=")})
	return code, string(b)
}

// TestHookCloseUnknownRepo: a signed closed-PR delivery for a repo Berite doesn't know answers 204 and writes nothing,
// not even its delivery row (GitHub and Gitea; GitLab shares the same close handler).
func TestHookCloseUnknownRepo(t *testing.T) {
	s, owner, ctx, gh, _ := hookService(t)
	s.GiteaSecret = randHex(16)
	o := strings.Split(gh, "/")[3]
	var sums [][]byte
	for i := range 3 {
		name := fmt.Sprintf("%s/unknown%d", o, i)
		for _, p := range []string{"github", "gitea"} {
			body := `{"action":"closed","number":1,"pull_request":{"number":1,"merged":false},"repository":{"full_name":"` + name +
				`","html_url":"https://github.com/` + name + `","default_branch":"main"},"sender":{"login":"` + p + `"}}`
			sum := sha256.Sum256([]byte(body))
			sums = append(sums, sum[:])
			var code int
			var b string
			if p == "github" {
				code, b = ghEvent(s, "pull_request", body)
			} else {
				code, b = gtEvent(s, "pull_request", randHex(16), body)
			}
			if code != 204 {
				t.Errorf("%s closed for %s: %d %s, want 204", p, name, code, b)
			}
		}
	}
	var n int
	if err := owner.Pool.QueryRow(ctx, `SELECT count(*) FROM hook_delivery WHERE body_sha256 = ANY($1)`, sums).Scan(&n); err != nil || n != 0 {
		t.Errorf("closed deliveries for unknown repos wrote %d hook_delivery rows (%v)", n, err)
	}
}

// TestGiteaHooks: Gitea's deliveries (payload shapes as Gitea 28 sends them) through the shared hook logic. A push to
// the default branch queues HEAD and its redelivery answers the same scan; other branches, a deleted branch (zero sha),
// comments, title edits and a repo Berite doesn't know (by full_name: html_url follows the request's host) do nothing; a
// bad signature changes nothing. A PR's opened and
// synchronized queue its head and cancel its older scans, a running one too (stopped by the worker); a retarget
// (changes.ref) rescans the same commit against the new target; closed fixes its open findings once. The same again
// with only Forgejo's own header names (X-Forgejo-Event, -Delivery, -Signature).
func TestGiteaHooks(t *testing.T) {
	for _, prefix := range []string{"X-Gitea-", "X-Forgejo-"} {
		t.Run(strings.Trim(prefix, "X-"), func(t *testing.T) { giteaHooks(t, prefix) })
	}
}

func giteaHooks(t *testing.T, prefix string) {
	s, owner, ctx, gh, _ := hookService(t)
	s.GiteaSecret = randHex(16)
	gtEvent := func(_ *Service, event, delivery, body string) (int, string) {
		return forgeEvent(s, prefix, event, delivery, body)
	}
	o := strings.Split(gh, "/")[3]
	gt := "https://gitea.test/" + o + "/app"
	if code, b := req(s.CreateRepo, "POST", "/v1/repos", fmt.Sprintf(`{"url":%q}`, gt), nil); code != 201 || !strings.Contains(string(b), `"provider":"gitea"`) {
		t.Fatalf("register %s: %d %s", gt, code, b)
	}
	repo := func(url string) string {
		return `"repository":{"id":1,"name":"app","full_name":"` + o + `/app","html_url":"` + url + `","private":true,"default_branch":"main"}`
	}
	push := func(ref, after string) string {
		return `{"ref":"` + ref + `","before":"` + randHex(20) + `","after":"` + after + `","compare_url":"","commits":[],` + repo(gt) + `}`
	}
	pull := func(action, sha, base, changes string) string {
		return `{"action":"` + action + `","number":1,"pull_request":{"id":1,"number":1,"head":{"ref":"feature","sha":"` + sha + `"},"base":{"ref":"` + base +
			`"},"merged":false},` + changes + repo(gt) + `,"commit_id":""}`
	}
	scanOf := func(code int, b string) (id int64) {
		t.Helper()
		if fmt.Sscanf(b, `{"id":%d`, &id); code != 202 || id == 0 {
			t.Fatalf("%d %s, want 202 and a scan", code, b)
		}
		return id
	}
	state := func(id int64) (st string) {
		owner.Pool.QueryRow(ctx, `SELECT s.status || ':' || coalesce(s.ref, '') || ':' || coalesce(s.pr::text, '') || ':' || (s.cancel_requested_at IS NOT NULL)::text ||
			':' || coalesce(j.payload->>'base', '') FROM scan s LEFT JOIN job j ON j.payload->>'scan_id' = s.id::text WHERE s.id = $1`, id).Scan(&st)
		return st
	}
	var before int
	owner.Pool.QueryRow(ctx, `SELECT count(*) FROM scan WHERE path = $1`, gt).Scan(&before)

	// A bad signature, and events that start nothing.
	if code, _ := req(s.GiteaHook, "POST", "/v1/hooks/gitea", push("refs/heads/main", randHex(20)), map[string]string{prefix + "Event": "push", prefix + "Signature": randHex(32)}); code != 401 {
		t.Errorf("forged push: %d", code)
	}
	for name, c := range map[string][2]string{
		"other branch":   {"push", push("refs/heads/feature", randHex(20))},
		"deleted branch": {"push", push("refs/heads/main", strings.Repeat("0", 40))},
		"comment":        {"issue_comment", `{"action":"created","issue":{"number":1},"comment":{"body":"hi"},"is_pull":true,` + repo(gt) + `}`},
		"title edit":     {"pull_request", pull("edited", randHex(20), "main", `"changes":{"title":{"from":"x"},"added_labels":null},`)},
		"label":          {"pull_request", pull("label_updated", randHex(20), "main", "")},
		"unknown repo":   {"push", strings.Replace(push("refs/heads/main", randHex(20)), `"full_name":"`+o+`/app"`, `"full_name":"`+o+`/other"`, 1)},
		"bad full_name":  {"push", strings.Replace(push("refs/heads/main", randHex(20)), `"full_name":"`+o+`/app"`, `"full_name":"`+o+`/app/../x"`, 1)},
	} {
		if code, b := gtEvent(s, c[0], randHex(16), c[1]); code != 204 {
			t.Errorf("%s: %d %s, want 204", name, code, b)
		}
	}
	var n int
	if owner.Pool.QueryRow(ctx, `SELECT count(*) FROM scan WHERE path = $1`, gt).Scan(&n); n != before {
		t.Fatalf("%d scans after events that start none", n-before)
	}

	// A push to main queues HEAD; Gitea's redelivery (same X-Gitea-Delivery and body) answers that scan.
	body, delivery := push("refs/heads/main", randHex(20)), randHex(16)
	first := scanOf(gtEvent(s, "push", delivery, body))
	if again, b := gtEvent(s, "push", delivery, body); again != 202 || b != fmt.Sprintf(`{"id":%d,"status":"duplicate"}`, first)+"\n" {
		t.Errorf("redelivery: %d %s", again, b)
	}
	if st := state(first); st != "queued:HEAD::false:" {
		t.Errorf("push scan: %s", st)
	}

	// PR opened, then a new commit while that scan runs: the running one is told to stop, the new head is queued.
	a := scanOf(gtEvent(s, "pull_request", randHex(16), pull("opened", randHex(20), "main", "")))
	owner.Pool.Exec(ctx, `UPDATE scan SET status = 'running', started_at = now() WHERE id = $1`, a)
	shaB := randHex(20)
	b := scanOf(gtEvent(s, "pull_request", randHex(16), pull("synchronized", shaB, "main", "")))
	if sa, sb := state(a), state(b); !strings.HasPrefix(sa, "running:") || !strings.HasSuffix(sa, ":1:true:main") || sb != "queued:"+shaB+":1:false:main" {
		t.Errorf("after synchronized: old %s, new %s", sa, sb)
	}
	// Retargeted to release (changes.ref): the same commit again, against release's file; the queued scan is canceled.
	c := scanOf(gtEvent(s, "pull_request", randHex(16), pull("edited", shaB, "release", `"changes":{"ref":{"from":"release"},"added_labels":null},`)))
	if sb, sc := state(b), state(c); c == b || sb != "canceled:"+shaB+":1:true:main" || sc != "queued:"+shaB+":1:false:release" {
		t.Errorf("after the retarget: %d %s, %d %s", b, sb, c, sc)
	}

	// Closed: the PR's open findings turn fixed; its redelivery fixes nothing more.
	if _, err := owner.Pool.Exec(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, status, last_seen_scan_id)
		VALUES ($1, $2, 'secret', 'gitleaks', 'r', 'r', 'a.txt', 'high', 'open', $3)`, randHex(8), gt+"#pr/1", first); err != nil {
		t.Fatal(err)
	}
	closed, cd := pull("closed", shaB, "release", ""), randHex(16)
	if code, b := gtEvent(s, "pull_request", cd, closed); code != 204 {
		t.Errorf("closed: %d %s", code, b)
	}
	var fixed int
	owner.Pool.QueryRow(ctx, `SELECT count(*) FROM finding WHERE asset = $1 AND status = 'fixed'`, gt+"#pr/1").Scan(&fixed)
	owner.Pool.Exec(ctx, `UPDATE finding SET status = 'open', fixed_at = NULL WHERE asset = $1`, gt+"#pr/1")
	if code, b := gtEvent(s, "pull_request", cd, closed); fixed != 1 || code != 202 || !strings.Contains(b, `"duplicate"`) {
		t.Errorf("close: %d fixed; replay %d %s", fixed, code, b)
	}
}

// A closed or merged pull/merge request's open findings, and those ignored by .beriteignore or VEX, turn fixed (its
// asset is never scanned again); ignores set by hand, other PRs' and the branch's findings stay, and so does every
// finding on a bad signature. Reopened, a replay of the same close delivery fixes nothing (202 duplicate); a new
// close does.
func TestHookPRClosed(t *testing.T) {
	s, owner, ctx, gh, gl := hookService(t)
	var scanID int64
	if err := owner.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'gitleaks', 'done') RETURNING id`, gh).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct{ asset, status, reason, note string }{
		{gh + "#pr/7", "open", "", ""}, {gh + "#pr/7", "open", "", "[via MCP] restored (was ignored as vex)"},
		{gh + "#pr/7", "ignored", "accepted_risk", ""}, {gh + "#pr/7", "ignored", "ignore_file", "test data"},
		{gh + "#pr/7", "ignored", "vex", ""}, {gh + "#pr/70", "open", "", ""}, {gh, "open", "", ""}, {gh, "ignored", "vex", ""},
		{gl + "#pr/3", "open", "", ""}, {gl + "#pr/4", "open", "", ""}, {gl + "#pr/5", "open", "", ""},
	} {
		if _, err := owner.Pool.Exec(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, status, last_seen_scan_id, ignored_reason, ignored_note, ignored_at)
			VALUES ($1, $2, 'secret', 'gitleaks', 'r', 'r', 'a.txt', 'high', $3, $4, NULLIF($5, ''), NULLIF($6, ''), CASE WHEN $3 = 'ignored' THEN now() END)`,
			randHex(8), f.asset, f.status, scanID, f.reason, f.note); err != nil {
			t.Fatal(err)
		}
	}
	repo := func(url string) string { return `"repository":{"html_url":"` + url + `","default_branch":"main"}` }
	closed := `{"action":"closed","number":7,"pull_request":{"merged":true,"head":{"sha":"` + randHex(20) + `"}},` + repo(gh) + `}`
	if code, _ := req(s.GitHubHook, "POST", "/v1/hooks/github", closed, map[string]string{"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=00"}); code != 401 {
		t.Errorf("unsigned close: %d", code)
	}
	if code, b := ghEvent(s, "pull_request", closed); code != 204 {
		t.Errorf("GitHub closed: %d %s", code, b)
	}
	mr := func(iid int, action string) string {
		return fmt.Sprintf(`{"object_kind":"merge_request","project":{"web_url":%q,"default_branch":"main"},"object_attributes":{"iid":%d,"action":%q,"last_commit":{"id":"%s"}}}`, gl, iid, action, randHex(20))
	}
	glBodies := map[int]string{3: mr(3, "merge"), 4: mr(4, "close")}
	for iid, body := range glBodies {
		if code, b := glEvent(s, "Merge Request Hook", body); code != 204 {
			t.Errorf("GitLab %d: %d %s", iid, code, b)
		}
	}
	var got []string
	findings := func() []string {
		t.Helper()
		got = nil
		rows, err := owner.Pool.Query(ctx, `SELECT replace(replace(asset, $1, 'gh'), $2, 'gl') || '=' || status || (fixed_at IS NOT NULL)::text
		FROM finding WHERE asset LIKE $1 || '%' OR asset LIKE $2 || '%'`, gh, gl)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var x string
			rows.Scan(&x)
			got = append(got, x)
		}
		slices.Sort(got)
		return got
	}
	want := strings.Fields("gh=openfalse gh=ignoredfalse gh#pr/7=fixedtrue gh#pr/7=fixedtrue gh#pr/7=fixedtrue gh#pr/7=fixedtrue " +
		"gh#pr/7=ignoredfalse gh#pr/70=openfalse gl#pr/3=fixedtrue gl#pr/4=fixedtrue gl#pr/5=openfalse")
	if slices.Sort(want); !slices.Equal(findings(), want) {
		t.Errorf("findings %v\nwant %v", got, want)
	}
	var cleared, marked int
	if err := owner.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE ignored_reason IS NULL AND ignored_note IS NULL AND ignored_at IS NULL),
		count(*) FILTER (WHERE ignored_note LIKE '[via MCP] restored%') FROM finding WHERE asset = $1 AND status = 'fixed'`, gh+"#pr/7").Scan(&cleared, &marked); err != nil || cleared != 3 || marked != 1 {
		t.Errorf("fixed #pr/7 findings: %d with no ignore fields (want 3), %d with the MCP mark (want 1), err %v", cleared, marked, err)
	}

	// Reopened (as their next scan would), a replay of the same close fixes nothing: 202 duplicate. A new close does.
	owner.Pool.Exec(ctx, `UPDATE finding SET status = 'open', fixed_at = NULL WHERE status = 'fixed' AND (asset LIKE $1 || '%' OR asset LIKE $2 || '%')`, gh, gl)
	if code, b := ghEvent(s, "pull_request", closed); code != 202 || b != `{"status":"duplicate"}`+"\n" {
		t.Errorf("GitHub close replayed: %d %q", code, b)
	}
	if code, b := glEvent(s, "Merge Request Hook", glBodies[4]); code != 202 || !strings.Contains(b, `"duplicate"`) {
		t.Errorf("GitLab close replayed: %d %s", code, b)
	}
	reopened := strings.Fields("gh=openfalse gh=ignoredfalse gh#pr/7=openfalse gh#pr/7=openfalse gh#pr/7=openfalse gh#pr/7=openfalse " +
		"gh#pr/7=ignoredfalse gh#pr/70=openfalse gl#pr/3=openfalse gl#pr/4=openfalse gl#pr/5=openfalse")
	if slices.Sort(reopened); !slices.Equal(findings(), reopened) {
		t.Errorf("after the replays: findings %v\nwant %v", got, reopened)
	}
	if code, b := ghEvent(s, "pull_request", strings.Replace(closed, `"merged":true`, `"merged":false`, 1)); code != 204 {
		t.Errorf("GitHub closed again: %d %s", code, b)
	}
	if f := findings(); !slices.Contains(f, "gh#pr/7=fixedtrue") || !slices.Contains(f, "gl#pr/4=openfalse") {
		t.Errorf("after a new close: %v", f)
	}
}

// TestHookStopsRunningPRScan: a PR scan of an older commit is running when a new commit arrives; its attempt then
// times out. It ends canceled instead of queuing a retry, saves nothing, and once the newer commit's scan has posted
// its comment, a late run of the old job (a retry the queue already held) leaves that comment alone.
func TestHookStopsRunningPRScan(t *testing.T) {
	s, owner, ctx, gh, _ := hookService(t)
	token := "fake-" + randHex(16)
	fake := fakeForge(t, "github", token, strings.TrimPrefix(gh, "https://github.com/"), 9)
	// The worker: its clone's first Docker call hangs until the attempt's deadline, like a stuck clone.
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	cloning := make(chan struct{}, 4)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloning <- struct{}{}
		<-r.Context().Done()
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	ws := *s
	ws.Pool, ws.Docker, ws.GitNetwork, ws.CloneDir = shippedWorker(t, ctx), docker.New(sock), "git-net", t.TempDir()
	ws.GitHub.API, ws.GitHub.Token = fake.URL, token
	pr := func(sha string) (id int64, job []byte) {
		t.Helper()
		body := `{"action":"synchronize","number":9,"pull_request":{"head":{"sha":"` + sha + `"},"base":{"ref":"main"}},"repository":{"html_url":"` + gh + `","default_branch":"main"}}`
		code, b := ghEvent(s, "pull_request", body)
		if fmt.Sscanf(b, `{"id":%d`, &id); code != 202 || id == 0 {
			t.Fatalf("webhook: %d %s", code, b)
		}
		owner.Pool.QueryRow(ctx, `SELECT payload FROM job WHERE payload->>'scan_id' = $1`, strconv.FormatInt(id, 10)).Scan(&job)
		return id, job
	}
	comment := func() string {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if len(fake.comments) != 1 {
			return fmt.Sprint(fake.comments)
		}
		return fake.comments[0].Body
	}

	old, sha2 := randHex(20), randHex(20)
	a, jobA := pr(old)
	done := make(chan error, 1)
	actx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	go func() { done <- ws.RunJob(actx, jobA) }()
	select {
	case <-cloning:
	case <-time.After(30 * time.Second):
		t.Fatal("the old scan never started cloning")
	}
	b, _ := pr(sha2) // the new commit, while the old one runs
	var st string
	err = <-done
	owner.Pool.QueryRow(ctx, `SELECT status || ':' || coalesce(error, '') FROM scan WHERE id = $1`, a).Scan(&st)
	if err != nil || st != "canceled:canceled" {
		t.Errorf("old scan after its failed attempt: %s, job err %v; want canceled:canceled and no retry", st, err)
	}

	// The newer scan finishes and posts its comment; then the old job runs once more.
	owner.Pool.Exec(ctx, `UPDATE scan SET status = 'done', started_at = now(), finished_at = now() WHERE id = $1`, b)
	ws.feedback(ctx, b)
	if c := comment(); !strings.Contains(c, "scanned `"+sha2[:12]+"`") {
		t.Fatalf("newer scan's comment: %s", c)
	}
	rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
	defer rcancel()
	ws.RunJob(rctx, jobA)
	var saved int
	owner.Pool.QueryRow(ctx, `SELECT count(*) FROM finding WHERE last_seen_scan_id = $1`, a).Scan(&saved)
	if c := comment(); saved != 0 || !strings.Contains(c, "scanned `"+sha2[:12]+"`") {
		t.Errorf("after the old job's late run: %d findings saved, comment %s", saved, c)
	}

	// A running scan whose worker died after the cancel: its retry stops at its first progress write, before it
	// clones, and ends canceled.
	c, jobC := pr(randHex(20))
	owner.Pool.Exec(ctx, `UPDATE scan SET status = 'running', started_at = now() WHERE id = $1`, c)
	pr(randHex(20))
	cctx, ccancel := context.WithTimeout(ctx, 3*time.Second)
	defer ccancel()
	err = ws.RunJob(cctx, jobC)
	owner.Pool.QueryRow(ctx, `SELECT status || ':' || coalesce(error, '') || ':' || (finished_at IS NOT NULL)::text FROM scan WHERE id = $1`, c).Scan(&st)
	if err != nil || st != "canceled:canceled:true" || len(cloning) != 0 {
		t.Errorf("retry after a dead worker: %s, job err %v, %d clone starts", st, err, len(cloning))
	}
}

// A push to the default branch queues HEAD, and while that scan waits later pushes reuse it, so a busy main never
// leaves <repo>@<sha> copies. A PR's new commit cancels its older scans (a running one stops at its next progress
// write or failure), so the newest commit always gets a slot.
func TestHookStaleScans(t *testing.T) {
	s, owner, ctx, gh, gl := hookService(t)
	repo := `"repository":{"html_url":"` + gh + `","default_branch":"main"}`
	scanOf := func(code int, b string) (id int64) {
		t.Helper()
		if code != 202 {
			t.Fatalf("%d %s, want 202", code, b)
		}
		fmt.Sscanf(b, `{"id":%d`, &id)
		return id
	}
	push := func() int64 {
		return scanOf(ghEvent(s, "push", `{"ref":"refs/heads/main","after":"`+randHex(20)+`",`+repo+`}`))
	}
	first := push()
	if again := push(); again != first {
		t.Errorf("second push: scan %d, want the queued %d", again, first)
	}
	owner.Pool.Exec(ctx, `UPDATE scan SET status = 'running' WHERE id = $1`, first)
	third := push()
	glPush := scanOf(glEvent(s, "Push Hook", `{"ref":"refs/heads/main","checkout_sha":"`+randHex(20)+`","project":{"web_url":"`+gl+`","default_branch":"main"}}`))
	var refs string
	owner.Pool.QueryRow(ctx, `SELECT string_agg(ref || ':' || status, ' ' ORDER BY id) FROM scan WHERE id IN ($1, $2, $3)`, first, third, glPush).Scan(&refs)
	if third == first || refs != "HEAD:running HEAD:queued HEAD:queued" {
		t.Errorf("pushes: %d %d, scans %q", first, third, refs)
	}

	pr := func(action string) int64 {
		return scanOf(ghEvent(s, "pull_request", `{"action":"`+action+`","number":9,"pull_request":{"head":{"sha":"`+randHex(20)+`"},"base":{"ref":"main"}},`+repo+`}`))
	}
	ids := []int64{pr("opened")}
	const more = maxQueuedPRs + 2 // more than the repo's queued slots
	for range more {
		ids = append(ids, pr("synchronize"))
	}
	owner.Pool.Exec(ctx, `UPDATE scan SET status = 'running' WHERE id = $1`, ids[len(ids)-1])
	ids = append(ids, pr("synchronize"))
	var states []string
	rows, err := owner.Pool.Query(ctx, `SELECT status || coalesce(':' || error, '') || ':' || (finished_at IS NOT NULL AND cancel_requested_at IS NOT NULL)::text
		FROM scan WHERE id = ANY($1) ORDER BY id`, ids)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var x string
		rows.Scan(&x)
		states = append(states, x)
	}
	if want := strings.Repeat("canceled:canceled:true ", more) + "running:false queued:false"; strings.Join(states, " ") != want {
		t.Errorf("PR scans %v\nwant %s", states, want)
	}
	// Closed while its scan is still stopping, then reopened at the same commit: a new scan, not the canceled one.
	sha := randHex(20)
	open := func(action string) int64 {
		return scanOf(ghEvent(s, "pull_request", `{"action":"`+action+`","number":11,"pull_request":{"head":{"sha":"`+sha+`"},"base":{"ref":"main"}},`+repo+`}`))
	}
	first = open("opened")
	owner.Pool.Exec(ctx, `UPDATE scan SET status = 'running' WHERE id = $1`, first)
	if code, b := ghEvent(s, "pull_request", `{"action":"closed","number":11,"pull_request":{"merged":false,"head":{"sha":"`+sha+`"}},`+repo+`}`); code != 204 {
		t.Fatalf("closed: %d %s", code, b)
	}
	if again := open("reopened"); again == first {
		t.Errorf("reopened PR reused scan %d, which is being canceled", first)
	}
	// MR updates with new commits do the same
	mr := func() int64 {
		return scanOf(glEvent(s, "Merge Request Hook", `{"object_kind":"merge_request","project":{"web_url":"`+gl+`","default_branch":"main"},`+
			`"object_attributes":{"iid":2,"action":"update","oldrev":"`+randHex(20)+`","target_branch":"main","last_commit":{"id":"`+randHex(20)+`"}}}`))
	}
	a, b := mr(), mr()
	var st string
	owner.Pool.QueryRow(ctx, `SELECT string_agg(status, ' ' ORDER BY id) FROM scan WHERE id IN ($1, $2)`, a, b).Scan(&st)
	if st != "canceled queued" {
		t.Errorf("MR scans: %s", st)
	}
}

// TestDeleteOldPRFindings: the worker's sweep (as berite_worker) deletes a PR's findings fixed over 90 days ago, with
// their sources, AI answers and tracker sends, one batch at a time. Each other row stays: fixed 89 days ago, open or
// ignored with an old fixed_at, the default branch's, the default branch's under a PR scan, and a non-PR scan's
// asset that only reads like a PR's.
func TestDeleteOldPRFindings(t *testing.T) {
	s, ctx, o := gitDBService(t)
	gh := "https://github.com/" + o + "/app"
	newScan := func(path string, pr *int) (id int64) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status, pr) VALUES ($1, 'gitleaks', 'done', $2) RETURNING id`, path, pr).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	seven := 7
	prScan, defScan, textScan := newScan(gh, &seven), newScan(gh, nil), newScan(gh+"#pr/8", nil)
	ids := map[string]int64{}
	for _, f := range []struct {
		name, asset, status string
		days                int
		scan                int64
	}{
		{"gone", gh + "#pr/7", "fixed", 91, prScan}, {"gone2", gh + "#pr/7", "fixed", 400, prScan},
		{"young", gh + "#pr/7", "fixed", 89, prScan}, {"open", gh + "#pr/7", "open", 91, prScan},
		{"ignored", gh + "#pr/7", "ignored", 91, prScan}, {"default", gh, "fixed", 91, defScan},
		{"defaultPRScan", gh, "fixed", 91, prScan}, {"text", gh + "#pr/8", "fixed", 91, textScan},
	} {
		var id int64
		if err := s.Pool.QueryRow(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, status, last_seen_scan_id,
			fixed_at, ignored_reason, ignored_at) VALUES ($1, $2, 'secret', 'gitleaks', 'r', 'r', 'a.txt', 'high', $3, $4, now() - make_interval(days => $5),
			CASE WHEN $3 = 'ignored' THEN 'accepted_risk' END, CASE WHEN $3 = 'ignored' THEN now() END) RETURNING id`,
			randHex(8), f.asset, f.status, f.scan, f.days).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[f.name] = id
		for _, q := range []string{`INSERT INTO finding_source (finding_id, scanner, rule_id, last_seen_scan_id) VALUES ($1, 'gitleaks', 'r', $2)`,
			`INSERT INTO ai_result (finding_id, action, model, scan_id) VALUES ($1, 'explain', 'm', $2)`,
			`INSERT INTO openproject_send (finding_id, project_id, project_name) VALUES ($1, $2, 'p')`,
			`INSERT INTO taiga_send (finding_id, project_id, project_name) VALUES ($1, $2, 'p')`} {
			if _, err := s.Pool.Exec(ctx, q, id, f.scan); err != nil {
				t.Fatal(err)
			}
		}
	}
	defer func(b int) { prFindingBatch = b }(prFindingBatch)
	prFindingBatch = 1 // two rows: two full batches, then an empty one
	worker := &Service{Pool: rolePool(t, ctx, "berite_worker")}
	if n, err := worker.DeleteOldPRFindings(ctx); n != 2 || err != nil {
		t.Errorf("deleted %d, %v; want 2", n, err)
	}
	var left []string
	for name, id := range ids {
		var n int
		s.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM finding WHERE id = $1) + (SELECT count(*) FROM finding_source WHERE finding_id = $1) +
			(SELECT count(*) FROM ai_result WHERE finding_id = $1) + (SELECT count(*) FROM openproject_send WHERE finding_id = $1) +
			(SELECT count(*) FROM taiga_send WHERE finding_id = $1)`, id).Scan(&n)
		if strings.HasPrefix(name, "gone") != (n == 0) || n != 0 && n != 5 {
			left = append(left, fmt.Sprintf("%s:%d", name, n))
		}
	}
	if len(left) > 0 {
		t.Errorf("rows (finding + 4 linked) wrong for %v: want 0 for gone, 5 for the rest", left)
	}
	if n, err := worker.DeleteOldPRFindings(ctx); n != 0 || err != nil {
		t.Errorf("second sweep deleted %d, %v", n, err)
	}
}
