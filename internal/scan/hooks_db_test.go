package scan

import (
	"context"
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

// A closed or merged pull/merge request's open findings turn fixed (its asset is never scanned again); ignored ones,
// other PRs' and the branch's stay, and so does every finding on a bad signature. Reopened, a replay of the same close
// delivery fixes nothing (202 duplicate); a new close does.
func TestHookPRClosed(t *testing.T) {
	s, owner, ctx, gh, gl := hookService(t)
	var scanID int64
	if err := owner.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'gitleaks', 'done') RETURNING id`, gh).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct{ asset, status string }{
		{gh + "#pr/7", "open"}, {gh + "#pr/7", "open"}, {gh + "#pr/7", "ignored"}, {gh + "#pr/70", "open"}, {gh, "open"},
		{gl + "#pr/3", "open"}, {gl + "#pr/4", "open"}, {gl + "#pr/5", "open"},
	} {
		if _, err := owner.Pool.Exec(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, status, last_seen_scan_id, ignored_reason, ignored_at)
			VALUES ($1, $2, 'secret', 'gitleaks', 'r', 'r', 'a.txt', 'high', $3, $4, CASE WHEN $3 = 'ignored' THEN 'accepted_risk' END, CASE WHEN $3 = 'ignored' THEN now() END)`, randHex(8), f.asset, f.status, scanID); err != nil {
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
	want := strings.Fields("gh=openfalse gh#pr/7=fixedtrue gh#pr/7=fixedtrue gh#pr/7=ignoredfalse gh#pr/70=openfalse gl#pr/3=fixedtrue gl#pr/4=fixedtrue gl#pr/5=openfalse")
	if slices.Sort(want); !slices.Equal(findings(), want) {
		t.Errorf("findings %v\nwant %v", got, want)
	}

	// Reopened (as their next scan would), a replay of the same close fixes nothing: 202 duplicate. A new close does.
	owner.Pool.Exec(ctx, `UPDATE finding SET status = 'open', fixed_at = NULL WHERE status = 'fixed' AND (asset LIKE $1 || '%' OR asset LIKE $2 || '%')`, gh, gl)
	if code, b := ghEvent(s, "pull_request", closed); code != 202 || b != `{"status":"duplicate"}`+"\n" {
		t.Errorf("GitHub close replayed: %d %q", code, b)
	}
	if code, b := glEvent(s, "Merge Request Hook", glBodies[4]); code != 202 || !strings.Contains(b, `"duplicate"`) {
		t.Errorf("GitLab close replayed: %d %s", code, b)
	}
	reopened := strings.Fields("gh=openfalse gh#pr/7=openfalse gh#pr/7=openfalse gh#pr/7=ignoredfalse gh#pr/70=openfalse gl#pr/3=openfalse gl#pr/4=openfalse gl#pr/5=openfalse")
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
	for range 7 { // more than the repo's 5 queued slots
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
	if want := strings.Repeat("canceled:canceled:true ", 7) + "running:false queued:false"; strings.Join(states, " ") != want {
		t.Errorf("PR scans %v\nwant %s", states, want)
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
