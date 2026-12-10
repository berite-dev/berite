package scan

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestCloneNoMaintenance: `git fetch` starts a detached `git maintenance run --auto` that writes into .git
// while the clone script's `rm -rf .git` walks it; with cloneConfig it starts none. Host git, a file:// remote.
func TestCloneNoMaintenance(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git on the host:", err)
	}
	tmp := t.TempDir()
	run := func(dir string, cfg []string, args ...string) string {
		t.Helper()
		os.MkdirAll(dir, 0o700)
		cmd := exec.Command(gitBin, args...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + tmp, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TRACE=1", "GIT_AUTHOR_NAME=t",
			"GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org", "GIT_CONFIG_COUNT=" + fmt.Sprint(len(cfg))}
		for i, c := range cfg { // as clone passes its config
			k, v, _ := strings.Cut(c, "=")
			cmd.Env = append(cmd.Env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, k), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, v))
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return string(out)
	}
	src := filepath.Join(tmp, "src")
	run(src, nil, "init", "-q")
	run(src, nil, "commit", "-q", "--allow-empty", "-m", "x")
	for _, c := range []struct {
		name  string
		cfg   []string
		maint bool
	}{{"git's defaults", nil, true}, {"cloneConfig", append([]string{"protocol.file.allow=always"}, cloneConfig...), false}} {
		dst := filepath.Join(tmp, c.name)
		run(dst, nil, "init", "-q")
		if out := run(dst, c.cfg, "fetch", "-q", "--depth", "1", "--no-tags", "--", "file://"+src, "HEAD"); strings.Contains(out, "maintenance run") != c.maint {
			t.Errorf("%s: maintenance started = %v, want %v:\n%s", c.name, !c.maint, c.maint, out)
		}
	}
}

func gitService(t *testing.T) *Service {
	t.Helper()
	gh, gl, err := NewGitHosts("https://GitLab.Example:8443")
	if err != nil {
		t.Fatal(err)
	}
	return &Service{GitHub: gh, GitLab: gl}
}

// TestCloneScript runs cloneScript itself with host git and sh on a file:// remote (/out and /tmp moved into the test
// dir). A tag "main" on release's commit stands in neither for the scanned ref "main" nor for the target
// branch main. Each branch section lists that branch's regular files (no symlink, no node_modules, quoted
// names decoded), not the head's. The target's and the default branch's sections, in that order.
func TestCloneScript(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git on the host:", err)
	}
	tmp := t.TempDir()
	src, out, scratch := filepath.Join(tmp, "src"), filepath.Join(tmp, "out"), filepath.Join(tmp, "tmp")
	for _, d := range []string{src, out, scratch} {
		os.MkdirAll(d, 0o700)
	}
	env := []string{"HOME=" + tmp, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t",
		"GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org"}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(gitBin, args...)
		cmd.Dir, cmd.Env = src, env
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, b)
		}
		return strings.TrimSpace(string(b))
	}
	write := func(name, body string) {
		os.MkdirAll(filepath.Dir(filepath.Join(src, name)), 0o700)
		os.WriteFile(filepath.Join(src, name), []byte(body), 0o600)
	}
	git("init", "-q", "-b", "main")
	git("config", "uploadpack.allowFilter", "true")
	write(ignoreName, "vendor/\n")
	write("a.go", "package a\n")
	write("tab	here.go", "package a\n")
	write("node_modules/x/i.js", "x\n")
	os.Symlink("a.go", filepath.Join(src, "link.go"))
	git("add", "-A")
	git("commit", "-q", "-m", "main")
	mainSHA := git("rev-parse", "HEAD")
	git("checkout", "-q", "-b", "release")
	write(ignoreName, "vendor/\nsrc/\n")
	write("src/b.go", "package b\n")
	git("add", "-A")
	git("commit", "-q", "-m", "release")
	git("tag", "main") // the tag shadows the branch for `git fetch <url> main`
	git("checkout", "-q", "main")

	run := func(out, refs, soft string) ([]byte, error) {
		os.MkdirAll(out, 0o700)
		// /tmp/ first: when TMPDIR is /tmp (as in CI), out itself starts with /tmp/ and must not be rewritten.
		script := strings.Replace(strings.ReplaceAll(cloneScript, "/tmp/", scratch+"/"), "cd /out", "cd "+out, 1)
		cmd := exec.Command("sh", "-c", script, "sh", "file://"+src, "main", "1000000", "1000", refs, strconv.Itoa(maxIgnoreBytes+1), "main", soft)
		cfg := append([]string{"protocol.file.allow=always"}, cloneConfig...)
		cmd.Env = append(env, "GIT_CONFIG_COUNT="+strconv.Itoa(len(cfg)))
		for i, c := range cfg {
			k, v, _ := strings.Cut(c, "=")
			cmd.Env = append(cmd.Env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, k), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, v))
		}
		var stderr strings.Builder
		cmd.Stderr = &stderr
		b, err := cmd.Output()
		if err != nil {
			err = fmt.Errorf("%w\n%s", err, stderr.String())
		}
		return b, err
	}
	// A branch scan's default branch section is soft: a branch that can't be fetched ends the sections; else it fails.
	if b, err := run(filepath.Join(tmp, "soft"), "gone", "1"); err != nil || bytes.Contains(b, []byte(baseMarker)) {
		t.Errorf("soft, a missing branch: %v\n%s", err, b)
	}
	if _, err := run(filepath.Join(tmp, "hard"), "gone", ""); err == nil {
		t.Error("a PR scan's missing target branch did not fail the clone")
	}
	b, err := run(out, "main HEAD", "")
	if err != nil {
		t.Fatalf("cloneScript: %v", err)
	}
	head, sections, ok := strings.Cut(string(b), "\n"+baseMarker+"\n")
	if commit, _, _ := strings.Cut(head, "\n"); !ok || commit != mainSHA {
		t.Fatalf("head commit %q, want main's %s (not the tag's):\n%s", commit, mainSHA, b)
	}
	if _, err := os.Stat(filepath.Join(out, "src")); err == nil {
		t.Error("the clone has release's src/: the tag was checked out")
	}
	bases, err := parseBases(baseMarker + "\n" + sections)
	if err != nil || len(bases) != 2 {
		t.Fatalf("sections: %v %+v\n%s", err, bases, b)
	}
	for i, base := range bases {
		if base.commit != mainSHA || base.mode != "100644" || base.data != "vendor/\n" || strings.Join(base.files, "|") != ".beriteignore|a.go|tab	here.go" {
			t.Errorf("section %d: %+v, want main's file and tree", i, base)
		}
	}
	// A cut-off section is an error, not a shorter list.
	if _, err := parseBases(baseMarker + "\n" + sections[:len(sections)-3]); err == nil {
		t.Error("parseBases accepted a truncated section")
	}
	// An unborn remote HEAD with a branch named HEAD on release's commit: `git fetch <url> HEAD` takes that branch,
	// ls-remote prints no HEAD line, so the section is not the default branch's and a ref=HEAD scan isn't one either.
	git("update-ref", "refs/heads/HEAD", git("rev-parse", "release"))
	git("symbolic-ref", "HEAD", "refs/heads/gone")
	b, err = run(filepath.Join(tmp, "unborn"), "HEAD", "1")
	if err != nil {
		t.Fatalf("cloneScript, unborn HEAD: %v", err)
	}
	head, sections, _ = strings.Cut(string(b), "\n"+baseMarker+"\n")
	lines := strings.Split(strings.TrimSpace(head), "\n")
	sha, base := remoteHead(lines[1:], "HEAD", lines[0])
	bases, err = parseBases(baseMarker + "\n" + sections)
	if err != nil || len(bases) != 1 || bases[0].data != "vendor/\nsrc/\n" {
		t.Fatalf("unborn HEAD sections: %v %+v\n%s", err, bases, b)
	}
	if src := baseIgnores(bases, []string{"HEAD"}, sha); sha != "" || base || len(src) != 1 || src[0].err == nil {
		t.Errorf("unborn HEAD: sha %q base %v sources %+v, want no default branch", sha, base, src)
	}
}

func TestParseRepoURL(t *testing.T) {
	s := gitService(t)
	for _, c := range []struct{ in, provider, want string }{
		{"https://github.com/o/r", "github", "https://github.com/o/r"},
		{"https://GitHub.com/Owner/Repo.git", "github", "https://github.com/Owner/Repo"},
		{"https://github.com/o/r/", "github", "https://github.com/o/r"},
		{"https://github.com/o_1/r.js", "github", "https://github.com/o_1/r.js"},
		{"https://gitlab.example:8443/g/sub/p", "gitlab", "https://gitlab.example:8443/g/sub/p"},
		{"https://GITLAB.example:8443/g/p.git", "gitlab", "https://gitlab.example:8443/g/p"},
		// refused
		{"http://github.com/o/r", "", ""},                       // not https
		{"ssh://git@github.com/o/r", "", ""},                    // other scheme
		{"git@github.com:o/r.git", "", ""},                      // scp syntax
		{"https://user:pass@github.com/o/r", "", ""},            // credentials
		{"https://tok@github.com/o/r", "", ""},                  // token as user
		{"https://github.com/o", "", ""},                        // no repo
		{"https://github.com/o/r/tree/main", "", ""},            // GitHub: exactly owner/repo
		{"https://github.com:443/o/r", "", ""},                  // port
		{"https://evil.example/o/r", "", ""},                    // other host
		{"https://github.com.evil.example/o/r", "", ""},         // suffix trick
		{"https://GITHUB.COM./o/r", "", ""},                     // trailing dot
		{"https://gіthub.com/o/r", "", ""},                      // Cyrillic і
		{"https://github.com/o/r?x=1", "", ""},                  // query
		{"https://github.com/o/r?", "", ""},                     // empty query
		{"https://github.com/o/r#readme", "", ""},               // fragment
		{"https://github.com/o/%2e%2e", "", ""},                 // escape
		{"https://github.com/o%2Fr/x", "", ""},                  // escaped slash
		{"https://github.com/../r", "", ""},                     // dot segment
		{"https://github.com/-o/r", "", ""},                     // option-like
		{"https://github.com/o/.git", "", ""},                   // empty repo
		{"https://github.com//o/r", "", ""},                     // empty segment
		{"https://github.com/o/r x", "", ""},                    // space
		{"https://github.com\\@evil.example/o/r", "", ""},       // backslash
		{"https://gitlab.example:8443/g/-/tree/main", "", ""},   // GitLab UI path
		{"https://gitlab.example:8443/api/v4/projects", "", ""}, // GitLab reserved route
		{"https://gitlab.example:8443/Users/x", "", ""},         // also in another case
		{"https://gitlab.example/g/p", "", ""},                  // GitLab host without its port
		{"", "", ""},
	} {
		h, got, err := s.parseRepo(c.in)
		switch {
		case c.want == "" && err == nil:
			t.Errorf("%q accepted as %s", c.in, got)
		case c.want != "" && (err != nil || h.Name != c.provider || got != c.want):
			t.Errorf("%q = %v %q %v, want %s %q", c.in, h, got, err, c.provider, c.want)
		}
	}
	if _, _, err := NewGitHosts(""); err != nil {
		t.Errorf("default BERITE_GITLAB_URL: %v", err)
	}
	for _, bad := range []string{"http://gitlab.example", "https://gitlab.example/sub", "https://u@gitlab.example", "gitlab.example"} {
		if _, _, err := NewGitHosts(bad); err == nil {
			t.Errorf("BERITE_GITLAB_URL %q accepted", bad)
		}
	}
}

// TestCloneFinal: a rate limit (429) or request timeout (408) from the git host is retried; other 3xx/4xx answers
// and refused auth fail the clone for good.
func TestCloneFinal(t *testing.T) {
	for msg, final := range map[string]bool{
		"error: RPC failed; HTTP 429 curl 22 The requested URL returned error: 429":                                   false,
		"fatal: unable to access 'https://github.com/o/r/': The requested URL returned error: 429":                    false,
		"error: RPC failed; HTTP 408 curl 22 The requested URL returned error: 408":                                   false,
		"fatal: unable to access 'https://github.com/o/r/': The requested URL returned error: 404":                    true,
		"error: RPC failed; HTTP 404 curl 22 The requested URL returned error: 404":                                   true,
		"fatal: unable to access 'https://github.com/o/r/': The requested URL returned error: 403":                    true,
		"fatal: Authentication failed for 'https://github.com/o/r/'":                                                  true,
		"fatal: unable to access 'https://github.com/o/r/': The requested URL returned error: 502":                    false,
		"fatal: unable to access 'https://github.com/o/r/': Failed to connect to proxy port 3128: Connection refused": false,
	} {
		if cloneFinal.MatchString(msg) != final {
			t.Errorf("final = %v, want %v: %s", !final, final, msg)
		}
	}
}

func TestValidRef(t *testing.T) {
	for _, ok := range []string{"main", "feature/x-1", "v1.2.3", "HEAD", strings.Repeat("a", 40), "release_2026"} {
		if !validRef(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "-x", "--upload-pack=x", "a..b", "a:b", "+a", "a b", "a//b", "a/", "a.", "a.lock", "@{u}", "a~1", "a^", "/a", ".a"} {
		if validRef(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMDText(t *testing.T) {
	got := mdText("<img src=x> @alice #1 | [x](http://e)\n`a`\u202egpj.exe\u0085", 200)
	if want := "`<img src=x> @alice #1 \\| [x](http://e) 'a' gpj.exe `"; got != want {
		t.Errorf("mdText = %q, want %q", got, want)
	}
	if got := mdText("abcdef", 3); got != "`abc…`" {
		t.Errorf("cap: %q", got)
	}
	if got := mdText("", 3); got != "" {
		t.Errorf("empty: %q", got)
	}
	// The same cleaning for JSON data (MCP), minus the Markdown escapes: newlines and tabs stay.
	got = Inert("a\u202eb\u0085c\r\n\td\x00e\u2066`|\x7f", 200)
	if want := "a b c \n\td e `| "; got != want {
		t.Errorf("Inert = %q, want %q", got, want)
	}
	if got := Inert("abcdef", 3); got != "abc…" {
		t.Errorf("Inert cap: %q", got)
	}
	// Invisible format characters (tag chars spelling "hi", ZWSP/ZWNJ/ZWJ, WJ, BOM, soft hyphen, MVS, LS, PS)
	got = Inert("a\U000E0068\U000E0069b\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e\u2028\u2029c é", 200)
	if want := "a  b         c é"; got != want {
		t.Errorf("Inert Cf = %q, want %q", got, want)
	}
	// The other default-ignorables, which can carry hidden text too: variation selectors (VS16, VS17, Mongolian FVS1),
	// Hangul fillers, combining grapheme joiner. Inert spaces them, inert (stored text) drops them; both space LS/PS.
	odd := "a\ufe0f\U000E0100\u180bb\u3164\u115f\uffa0c\u034fd\u2028e\u2029f"
	if got, want := Inert(odd, 200), "a   b   c d e f"; got != want {
		t.Errorf("Inert default-ignorables = %q, want %q", got, want)
	}
	if got, want := inert(odd), "abcd e f"; got != want {
		t.Errorf("inert default-ignorables = %q, want %q", got, want)
	}
}

// TestHookAuth: the checks before any DB access. 404 while the secret is unset; 401 for a missing, wrong or
// replayed (other body) signature/token; 413 over the body cap.
func TestHookAuth(t *testing.T) {
	s := gitService(t)
	body := `{"zen":"x"}`
	sig := func(secret, b string) string {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte(b))
		return "sha256=" + hex.EncodeToString(m.Sum(nil))
	}
	send := func(h http.HandlerFunc, body string, hdr map[string]string) int {
		r := httptest.NewRequest("POST", "/v1/hooks/x", strings.NewReader(body))
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h(w, r)
		return w.Code
	}
	if c := send(s.GitHubHook, body, map[string]string{"X-Hub-Signature-256": sig("", body)}); c != 404 {
		t.Errorf("github, no secret: %d", c)
	}
	if c := send(s.GitLabHook, body, map[string]string{"X-Gitlab-Token": ""}); c != 404 {
		t.Errorf("gitlab, no secret: %d", c)
	}
	s.GitHubSecret, s.GitLabSecret = "gh-hook-secret", "gl-hook-secret"
	for name, c := range map[string]struct {
		hdr  map[string]string
		body string
		want int
	}{
		"github valid ping":    {map[string]string{"X-Hub-Signature-256": sig("gh-hook-secret", body), "X-GitHub-Event": "ping"}, body, 204},
		"github missing":       {map[string]string{"X-GitHub-Event": "ping"}, body, 401},
		"github wrong secret":  {map[string]string{"X-Hub-Signature-256": sig("other", body), "X-GitHub-Event": "ping"}, body, 401},
		"github other body":    {map[string]string{"X-Hub-Signature-256": sig("gh-hook-secret", body), "X-GitHub-Event": "ping"}, `{"zen":"y"}`, 401},
		"github sha1 header":   {map[string]string{"X-Hub-Signature": "sha1=00", "X-GitHub-Event": "ping"}, body, 401},
		"github bare hex":      {map[string]string{"X-Hub-Signature-256": strings.TrimPrefix(sig("gh-hook-secret", body), "sha256="), "X-GitHub-Event": "ping"}, body, 401},
		"github too big":       {map[string]string{"X-Hub-Signature-256": sig("gh-hook-secret", body)}, strings.Repeat(" ", maxHook+1), 413},
		"gitlab valid, other":  {map[string]string{"X-Gitlab-Token": "gl-hook-secret", "X-Gitlab-Event": "Note Hook"}, body, 204},
		"gitlab missing":       {map[string]string{"X-Gitlab-Event": "Push Hook"}, body, 401},
		"gitlab wrong":         {map[string]string{"X-Gitlab-Token": "gl-hook-secreT", "X-Gitlab-Event": "Push Hook"}, body, 401},
		"gitlab github secret": {map[string]string{"X-Gitlab-Token": "gh-hook-secret", "X-Gitlab-Event": "Push Hook"}, body, 401},
	} {
		h := s.GitHubHook
		if strings.HasPrefix(name, "gitlab") {
			h = s.GitLabHook
		}
		if got := send(h, c.body, c.hdr); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}
