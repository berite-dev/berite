package scan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
)

// TestRepoScanE2E: a repo on a local git server (git http-backend behind basic auth that wants a fake token)
// on the gateway of a fresh internal docker network, registered as https://github.com/<owner>/app. A scan by repo_id
// of main (lodash 4.17.15), then a signed pull_request webhook for a branch that adds a secret and drops the lockfile
// (new secret on the PR's own asset; one failure status + one comment on the fake GitHub API), then main again (lodash
// stays, the PR's secret never reached main). A tree over BERITE_REPO_MAX_BYTES fails repo_too_large before checkout,
// a missing ref or a refused token fail clone_failed without retry. The token must reach the git server and appear
// nowhere else: not in the Docker API requests (container Cmd/Env/mounts), the worker log, the DB, the clone (which has
// no .git at all) or the blob dir. A non-internal network → git_network.
// Needs DATABASE_URL, BERITE_VULNDB_DIR, the Docker socket, the git image (BERITE_GIT_IMAGE or berite-git:2.56.1)
// and git on the host. Sends nothing off this host.
func TestRepoScanE2E(t *testing.T) {
	if os.Getenv("BERITE_VULNDB_DIR") == "" { // gitDBService needs only the DB; this test runs the scanners
		t.Skip("DATABASE_URL or BERITE_VULNDB_DIR not set")
	}
	s, ctx, owner := gitDBService(t)
	network, gateway := dastNetwork(t, ctx)
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("git on the host is needed for the fixture server:", err)
	}
	tmp := t.TempDir()
	token := "ghp_" + randHex(18) // fake, made at run time
	logs := captureLogs(t)

	// The fixture repo: main = package.json + lockfile with lodash 4.17.15; feature = main + a secret − the lockfile.
	srvRoot, work := filepath.Join(tmp, "srv"), filepath.Join(tmp, "work")
	bare := filepath.Join(srvRoot, owner, "app.git")
	env := []string{"HOME=" + tmp, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org"}
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command(gitBin, args...)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	os.MkdirAll(bare, 0o755)
	os.MkdirAll(work, 0o755)
	git(bare, "init", "-q", "--bare", "-b", "main")
	git(bare, "config", "uploadpack.allowReachableSHA1InWant", "true") // as on GitHub/GitLab: fetch a PR head by sha
	git(bare, "config", "uploadpack.allowFilter", "true")              // and partial fetches (the target branch's .beriteignore)
	git(work, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(work, "package.json"), []byte(`{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}}`), 0o644)
	os.WriteFile(filepath.Join(work, "package-lock.json"), []byte(`{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,
		"packages":{"":{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}},
		"node_modules/lodash":{"version":"4.17.15","license":"MIT","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}}}`), 0o644)
	os.WriteFile(filepath.Join(work, ignoreName), []byte("vendor/\n"), 0o644) // the base's file, 1 pattern
	git(work, "add", ".")
	git(work, "commit", "-q", "-m", "main")
	mainSHA := git(work, "rev-parse", "HEAD")
	// The PR's target branch has its own .beriteignore (2 patterns); on "linked" it is a symlink.
	git(work, "checkout", "-q", "-b", "release")
	os.WriteFile(filepath.Join(work, ignoreName), []byte("vendor/\nsrc/\n"), 0o644)
	git(work, "commit", "-q", "-am", "release")
	git(work, "checkout", "-q", "-b", "linked", "main")
	os.Remove(filepath.Join(work, ignoreName))
	os.Symlink("package.json", filepath.Join(work, ignoreName))
	git(work, "add", ".")
	git(work, "commit", "-q", "-m", "linked")
	// "fixtures" is over half vendor/ (4 of 7 files) with main's .beriteignore; "fixtures2" changes it by one byte.
	git(work, "checkout", "-q", "-b", "fixtures", "main")
	for i := range 4 {
		os.MkdirAll(filepath.Join(work, "vendor"), 0o755)
		os.WriteFile(filepath.Join(work, "vendor", strconv.Itoa(i)+".txt"), []byte("x\n"), 0o644)
	}
	git(work, "add", ".")
	git(work, "commit", "-q", "-m", "fixtures")
	git(work, "checkout", "-q", "-b", "fixtures2")
	os.WriteFile(filepath.Join(work, ignoreName), []byte("vendor/\n\n"), 0o644)
	git(work, "commit", "-q", "-am", "fixtures2")
	git(work, "checkout", "-q", "-b", "feature", "main")
	key := make([]byte, 16)
	rand.Read(key)
	for i := range key {
		key[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[key[i]%32]
	}
	os.WriteFile(filepath.Join(work, "config.py"), []byte("aws_access_key_id = \"AKIA"+string(key)+"\"\n"), 0o644)
	git(work, "rm", "-q", "package-lock.json", "package.json")
	os.WriteFile(filepath.Join(work, ignoreName), []byte("*.py\nconfig.py\n"), 0o644) // the PR's own file: never read for the PR scan
	// The PR's own VEX file, which would hide its findings if a PR scan read it.
	os.MkdirAll(filepath.Join(work, ".vex"), 0o755)
	os.WriteFile(filepath.Join(work, ".vex/hide.json"), []byte(openVEXDoc("https://example.com/vex/hide", 1, "2026-11-01T00:00:00Z",
		ovStmt("CVE-2021-23337", "pkg:npm/lodash@4.17.15", "not_affected", ""))), 0o644)
	for _, f := range []string{"README.md", "NOTICE", "CHANGES"} { // so *.py is under half the branch's files
		os.WriteFile(filepath.Join(work, f), []byte(f+"\n"), 0o644)
	}
	git(work, "add", ".")
	git(work, "commit", "-q", "-m", "feature")
	prSHA := git(work, "rev-parse", "HEAD")
	git(work, "push", "-q", bare, "main", "feature", "release", "linked", "fixtures", "fixtures2")

	// The git server: basic auth with the token, then git http-backend (CGI).
	var authed, denied atomic.Int32
	backend := &cgi.Handler{Path: gitBin, Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + srvRoot, "GIT_HTTP_EXPORT_ALL=1", "HOME=" + tmp, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}}
	ln, err := net.Listen("tcp", net.JoinHostPort(gateway, "0"))
	if err != nil {
		t.Fatal(err)
	}
	gs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "x-access-token" || p != token {
			denied.Add(1)
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "auth required", http.StatusUnauthorized)
			return
		}
		authed.Add(1)
		backend.ServeHTTP(w, r)
	})}
	go gs.Serve(ln)
	t.Cleanup(func() { gs.Close() })

	repoURL := "https://github.com/" + owner + "/app"
	fake := fakeForge(t, "github", token, owner+"/app", 9)
	s.GitHub.Web, s.GitHub.API, s.GitHub.Token = "http://"+ln.Addr().String(), fake.URL, token
	s.GitNetwork, s.CloneDir, s.GitHubSecret = network, filepath.Join(tmp, "clones"), randHex(16)
	s.Images["git"] = os.Getenv("BERITE_GIT_IMAGE")
	sock, requests := recordDocker(t)
	s.Docker = docker.New(sock)

	code, b := req(s.CreateRepo, "POST", "/v1/repos", `{"url":"`+repoURL+`"}`, nil)
	var repo repoRow
	json.Unmarshal(b, &repo)
	if code != 201 {
		t.Fatalf("register: %d %s", code, b)
	}
	runRepoScan := func(h http.HandlerFunc, body string, hdr map[string]string) scanRow {
		t.Helper()
		code, b := req(h, "POST", "/v1/x", body, hdr)
		var out struct{ ID int64 }
		json.Unmarshal(b, &out)
		if code != 202 {
			t.Fatalf("enqueue: %d %s", code, b)
		}
		var payload []byte // the job as queued (a PR's carries its target branch)
		if err := s.Pool.QueryRow(ctx, `SELECT payload FROM job WHERE payload->>'scan_id' = $1`, strconv.FormatInt(out.ID, 10)).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		if err := s.RunJob(ctx, payload); err != nil {
			t.Fatalf("scan %d: %v", out.ID, err)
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

	// 1. main by repo_id
	sc1 := runRepoScan(s.Create, fmt.Sprintf(`{"repo_id":%d,"ref":"main"}`, repo.ID), nil)
	if sc1.Status != "done" || sc1.Repo == nil || *sc1.Repo != repoURL || sc1.Path != nil || *sc1.Ref != "main" || sc1.Commit == nil ||
		*sc1.Commit != mainSHA || sc1.PR != nil || byKind(sc1)["dependency"] < 1 || byKind(sc1)["secret"] != 0 || string(sc1.IgnoreFile) != `{"gaps":0,"ignored":0,"patterns":1}` {
		t.Fatalf("main scan: %+v %s", sc1, sc1.ByKind)
	}
	lodash := byKind(sc1)["dependency"]

	// 2. PR webhook into release → scan of the head + feedback; release's .beriteignore applies (2 patterns), not main's
	// (1) and not the head's own.
	pull := []byte(fmt.Sprintf(`{"action":"opened","number":9,"pull_request":{"head":{"sha":%q},"base":{"ref":"release"}},"repository":{"html_url":%q,"default_branch":"main"}}`, prSHA, repoURL))
	sc2 := runRepoScan(s.GitHubHook, string(pull), map[string]string{"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": ghSig(s.GitHubSecret, pull)})
	if sc2.Status != "done" || *sc2.Commit != prSHA || sc2.PR == nil || *sc2.PR != 9 || byKind(sc2)["secret"] != 1 || byKind(sc2)["dependency"] != 0 ||
		*sc2.NewFindings != 1 || *sc2.FixedFindings != 0 || string(sc2.IgnoreFile) != `{"gaps":0,"ignored":0,"patterns":2}` || string(sc2.VEX) != "null" {
		t.Errorf("PR scan: %+v %s, vex %s (the head's .vex/ must not be read)", sc2, sc2.ByKind, sc2.VEX)
	}
	var open, onMain int
	s.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE kind = 'dependency'), count(*) FILTER (WHERE kind = 'secret') FROM finding
		WHERE asset = $1 AND status = 'open'`, repoURL).Scan(&open, &onMain)
	if open != lodash || onMain != 0 {
		t.Errorf("after the PR scan the repo's own asset has %d of %d dependency and %d secret findings open: PR scans go to %s#pr/9",
			open, lodash, onMain, repoURL)
	}
	fake.mu.Lock()
	if len(fake.statuses) != 2 || fake.statuses[0]["state"] != "pending" || fake.statuses[1]["sha"] != prSHA || fake.statuses[1]["state"] != "failure" || fake.creates != 1 || fake.edits != 0 ||
		len(fake.comments) != 1 || !strings.Contains(fake.comments[0].Body, "| high | secret | `aws-access-token` | `config.py:1` |") || fake.bad != 0 {
		t.Errorf("feedback: statuses %+v, %d created, %d edited, comments %+v, %d bad", fake.statuses, fake.creates, fake.edits, fake.comments, fake.bad)
	}
	fake.mu.Unlock()

	// 2b. The same branch by name: its own asset url@feature; then main again below must change nothing.
	sc2b := runRepoScan(s.Create, fmt.Sprintf(`{"repo_id":%d,"ref":"feature"}`, repo.ID), nil)
	var onFeature int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM finding WHERE asset = $1 AND kind = 'secret' AND status = 'open'`, repoURL+"@feature").Scan(&onFeature)
	// A branch scan (not a PR) reads its own .beriteignore and VEX files: 2 patterns, 1 VEX file.
	if sc2b.Status != "done" || *sc2b.NewFindings != 1 || onFeature != 1 || string(sc2b.IgnoreFile) != `{"gaps":0,"ignored":0,"patterns":2}` ||
		!strings.Contains(string(sc2b.VEX), `"files":1,`) {
		t.Errorf("feature scan: %+v, %d secrets on %s@feature, vex %s", sc2b, onFeature, repoURL, sc2b.VEX)
	}

	// 3. main again: lodash stays, nothing fixed, reopened or new (the secret is on the PR's and the branch's assets only).
	sc3 := runRepoScan(s.Create, fmt.Sprintf(`{"repo_id":%d,"ref":"main"}`, repo.ID), nil)
	if sc3.Status != "done" || *sc3.FixedFindings != 0 || *sc3.Reopened != 0 || byKind(sc3)["dependency"] != lodash || *sc3.NewFindings != 0 {
		t.Errorf("main rescan: %+v %s", sc3, sc3.ByKind)
	}

	// 4. A branch scan: main's .beriteignore applies in full on fixtures, whose own file is byte-identical to it, though
	// vendor/ is over half its files; fixtures2's file differs by one byte, and with main's HEAD gone fixtures' own
	// can't be compared: the 50 % check applies to both.
	ignoreFile := func(ref string) string {
		return string(runRepoScan(s.Create, fmt.Sprintf(`{"repo_id":%d,"ref":%q}`, repo.ID, ref), nil).IgnoreFile)
	}
	if got := ignoreFile("fixtures"); got != `{"gaps":0,"ignored":0,"patterns":1}` {
		t.Errorf("fixtures, main's file: %s", got)
	}
	if got := ignoreFile("fixtures2"); got != `{"gaps":1,"ignored":0,"patterns":0}` {
		t.Errorf("fixtures2, a changed file: %s", got)
	}
	git(bare, "symbolic-ref", "HEAD", "refs/heads/gone")
	got := ignoreFile("fixtures")
	git(bare, "symbolic-ref", "HEAD", "refs/heads/main")
	if got != `{"gaps":1,"ignored":0,"patterns":0}` {
		t.Errorf("fixtures, the default branch can't be fetched: %s", got)
	}
	// A PR/MR into fixtures: its target's file is main's, so it applies in full too; into fixtures2 it does not.
	for _, c := range []struct {
		target string
		owners bool
	}{{"fixtures", true}, {"fixtures2", false}} {
		dir, _, _, ignore, err := s.clone(ctx, 1<<40+8, &s.GitHub, repoURL, "feature", c.target, "HEAD")
		if err != nil || len(ignore) != 2 || (ignore[0].files == nil) != c.owners || ignore[1].files != nil {
			t.Errorf("PR into %s: %+v %v", c.target, ignore, err)
		}
		os.RemoveAll(dir)
	}

	// The clone itself, kept for a look: the commit's files only (no .git, so no remote or config), no token, token file gone.
	// As a PR scan without a known target: the default branch's .beriteignore comes back once (the target is the
	// default branch: same commit), applied in full as the default branch's; the head's own stays in the tree, unread.
	dir, commit, base, ignore, err := s.clone(ctx, 1<<40, &s.GitHub, repoURL, "feature", "HEAD", "HEAD")
	if err != nil || commit != prSHA || base || len(ignore) != 1 || ignore[0].data == nil || *ignore[0].data != "vendor/\n" ||
		ignore[0].files != nil || len(ignore[0].vex) != 0 {
		t.Fatalf("clone: %q base=%v ignore=%+v %v", commit, base, ignore, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".vex/hide.json")); err != nil {
		t.Errorf("the head's .vex/hide.json is not in the clone: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, ignoreName)); string(b) != "*.py\nconfig.py\n" {
		t.Errorf("the head's .beriteignore in the clone: %q", b)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
		t.Error(".git left in the clone")
	}
	noToken(t, "the clone", dir, token)
	os.RemoveAll(dir)
	if _, err := os.Stat(dir + ".token"); err == nil {
		t.Error("token file left next to the clone")
	}
	if n := authed.Load(); n == 0 || denied.Load() == 0 {
		t.Errorf("git server: %d authenticated, %d denied requests; want both > 0 (git asks for credentials after a 401)", n, denied.Load())
	}

	// A symlinked .beriteignore on the target branch is refused (a gap in the scan), never read as its target;
	// main's file comes second, labelled as the default branch's.
	dir, _, _, ignore, err = s.clone(ctx, 1<<40+6, &s.GitHub, repoURL, "feature", "linked", "HEAD")
	if err != nil || len(ignore) != 2 {
		t.Fatalf("clone into linked: %+v %v", ignore, err)
	}
	if got := ignore[0]; got.data != nil || got.err == nil || !strings.Contains(got.err.Error(), "git mode 120000") ||
		ignore[1].data == nil || *ignore[1].data != "vendor/\n" || ignore[1].label != ignoreName+" (default branch)" {
		t.Errorf("symlinked .beriteignore on linked: %+v", ignore)
	}
	os.RemoveAll(dir)

	// A tag named like a branch never stands in for it, neither as the target branch nor as the scanned ref.
	git(work, "push", "-q", bare, "release:refs/tags/main")
	dir, commit, _, ignore, err = s.clone(ctx, 1<<40+7, &s.GitHub, repoURL, "main", "main")
	if err != nil || commit != mainSHA || len(ignore) != 1 || ignore[0].data == nil || *ignore[0].data != "vendor/\n" {
		t.Errorf("tag main = release's commit: commit %s (main %s), ignore %+v, %v", commit, mainSHA, ignore, err)
	}
	os.RemoveAll(dir)
	git(bare, "tag", "-d", "main")

	// A branch and a tag named like a short sha (the API refuses the bare name): by their full ref names.
	git(work, "tag", "-a", "-m", "t", "c0ffee1", "main")
	git(work, "push", "-q", bare, "feature:refs/heads/c0ffee1", "refs/tags/c0ffee1")
	for ref, want := range map[string]string{"refs/heads/c0ffee1": prSHA, "refs/tags/c0ffee1": mainSHA} {
		dir, commit, _, _, err := s.clone(ctx, 1<<40+9, &s.GitHub, repoURL, ref)
		if err != nil || commit != want {
			t.Errorf("%s: commit %s, want %s, %v", ref, commit, want, err)
		}
		os.RemoveAll(dir)
	}

	// Refusals. A tree over the cap: nothing checked out; no retry for it, a missing ref or a refused token.
	s.RepoMaxBytes = 100 // main's three files are ~400 bytes
	dir, _, _, _, err = s.clone(ctx, 1<<40+3, &s.GitHub, repoURL, "main")
	if ents, _ := os.ReadDir(dir); errClass(ctx, err) != "repo_too_large" || !errors.Is(err, queue.ErrNoRetry) || len(ents) != 1 || ents[0].Name() != ".git" {
		t.Errorf("over BERITE_REPO_MAX_BYTES: %v, clone dir %v", err, ents)
	}
	os.RemoveAll(dir)
	s.RepoMaxBytes, s.RepoMaxFiles = 1<<30, 1 // main has three files
	dir, _, _, _, err = s.clone(ctx, 1<<40+5, &s.GitHub, repoURL, "main")
	if ents, _ := os.ReadDir(dir); errClass(ctx, err) != "repo_too_large" || !errors.Is(err, queue.ErrNoRetry) || len(ents) != 1 || ents[0].Name() != ".git" {
		t.Errorf("over BERITE_REPO_MAX_FILES: %v, clone dir %v", err, ents)
	}
	os.RemoveAll(dir)
	s.RepoMaxFiles = 300000
	if dir, _, _, _, err := s.clone(ctx, 1<<40+4, &s.GitHub, repoURL, "no-such-branch"); errClass(ctx, err) != "clone_failed" || !errors.Is(err, queue.ErrNoRetry) {
		t.Errorf("missing ref: %v", err)
	} else {
		os.RemoveAll(dir)
	}
	s.GitHub.Token = "ghp_" + randHex(18)
	if dir, _, _, _, err := s.clone(ctx, 1<<40+1, &s.GitHub, repoURL, "main"); errClass(ctx, err) != "clone_failed" || !errors.Is(err, queue.ErrNoRetry) {
		t.Errorf("wrong token: %v", err)
	} else {
		os.RemoveAll(dir)
	}
	s.GitHub.Token, s.GitNetwork = token, "bridge"
	if _, _, _, _, err := s.clone(ctx, 1<<40+2, &s.GitHub, repoURL, "main"); errClass(ctx, err) != "git_network" {
		t.Errorf("bridge network: %v", err)
	}

	// Nowhere else: Docker API requests, the log, the DB, the clone dir, the blob dir.
	reqs := requests()
	gitCreates := 0
	for _, r := range reqs {
		if strings.Contains(r, token) {
			t.Errorf("token in a Docker API request: %.300s", r)
		}
		if strings.HasPrefix(r, "POST /v1.45/containers/create") && strings.Contains(r, `"sh","-c","set -e`) {
			gitCreates++
			var c struct {
				Cmd        []string
				User       string
				HostConfig struct {
					NetworkMode    string
					ReadonlyRootfs bool
					CapDrop        []string
					Mounts         []docker.Mount
				}
			}
			json.Unmarshal([]byte(r[strings.Index(r, "{"):]), &c)
			hc := c.HostConfig
			if hc.NetworkMode != network && hc.NetworkMode != "bridge" || !hc.ReadonlyRootfs || len(hc.CapDrop) != 1 || c.User == "" || strings.HasPrefix(c.User, "0:") ||
				len(hc.Mounts) < 2 || hc.Mounts[0].Target != "/out" || !strings.HasPrefix(hc.Mounts[0].Source, s.CloneDir+"/") ||
				len(hc.Mounts) == 3 && (hc.Mounts[2].Target != "/run/berite/token" || !hc.Mounts[2].ReadOnly) || !strings.HasPrefix(c.Cmd[4], "http://") {
				t.Errorf("git sandbox: %.600s", r)
			}
		}
	}
	if gitCreates != 18 { // 7 scans, 2 PR clones, the kept clone, the linked clone, the tag clone, the short-sha-named branch and tag, too large (bytes, files), missing ref, the wrong token (a non-internal network is refused before Docker)
		t.Errorf("%d git containers created, want 18", gitCreates)
	}
	if strings.Contains(logs.String(), token) {
		t.Error("token in the log")
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT x::text t FROM scan x UNION ALL SELECT x::text FROM job x UNION ALL SELECT x::text FROM repo x
		UNION ALL SELECT x::text FROM finding x UNION ALL SELECT x::text FROM finding_source x UNION ALL SELECT x::text FROM git_provider x) r WHERE strpos(t, $1) > 0`,
		token).Scan(&n); err != nil || n != 0 {
		t.Errorf("token in %d DB rows (%v)", n, err)
	}
	if ents, _ := os.ReadDir(s.CloneDir); len(ents) != 0 {
		t.Errorf("clone dir not cleaned up: %v", ents)
	}
	noToken(t, "the blob dir", s.BlobDir, token)
}

// noToken fails if any file under dir contains token.
func noToken(t *testing.T, what, dir, token string) {
	t.Helper()
	files := 0
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		files++
		if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte(token)) {
			t.Errorf("token in %s: %s", what, p)
		}
		return nil
	})
	if files == 0 {
		t.Errorf("%s is empty: nothing was checked", what)
	}
}

// recordDocker puts a recording proxy in front of the Docker socket and returns its socket and the requests so far
// ("METHOD path body").
func recordDocker(t *testing.T) (string, func() []string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []string
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) { pr.Out.URL.Scheme, pr.Out.URL.Host = "http", "docker" },
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
		}},
		FlushInterval: -1, // follow=1 log streams
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.RequestURI()+" "+string(b))
		mu.Unlock()
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
		rp.ServeHTTP(w, r)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return sock, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncBuf) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncBuf) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// captureLogs tees the default slog logger into a buffer for the test's duration.
func captureLogs(t *testing.T) *syncBuf {
	buf, old := &syncBuf{}, slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.MultiWriter(buf, os.Stderr), nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}
