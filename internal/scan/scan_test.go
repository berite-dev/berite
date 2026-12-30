package scan

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/sarif"
)

// fakeRows yields n rows, then ends with err (as pgx does when the connection breaks mid-list).
type fakeRows struct {
	pgx.Rows
	n   int
	err error
}

func (r *fakeRows) Next() bool { r.n--; return r.n >= 0 }
func (r *fakeRows) Err() error { return r.err }
func (r *fakeRows) Close()     {}

// TestStreamCut: a list cut by a row or query error must not end as valid JSON, or the app's paging and MCP's
// next_cursor take the short list for the last page.
func TestStreamCut(t *testing.T) {
	for name, c := range map[string]struct {
		rows   *fakeRows
		badRow int
	}{
		"row scan": {&fakeRows{n: 3}, 1},
		"rows.Err": {&fakeRows{n: 2, err: errors.New("conn reset")}, -1},
	} {
		w, i := httptest.NewRecorder(), 0
		stream(w, c.rows, "findings", func() (any, error) {
			if i++; i-1 == c.badRow {
				return nil, errors.New("cannot scan")
			}
			return map[string]int{"id": i}, nil
		})
		if json.Valid(w.Body.Bytes()) {
			t.Errorf("%s: body %q is valid JSON, want it cut", name, w.Body)
		}
	}
	w := httptest.NewRecorder()
	stream(w, &fakeRows{n: 2}, "findings", func() (any, error) { return map[string]int{"id": 1}, nil })
	if !json.Valid(w.Body.Bytes()) {
		t.Errorf("whole list: %q", w.Body)
	}
}

// fakeAWSKey generates an AWS-access-key-shaped string at test time (never committed, brief "Rules").
func fakeAWSKey() string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b := make([]byte, 16)
	rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return "AKIA" + string(b)
}

func TestNormalizeSecretFingerprint(t *testing.T) {
	dir := t.TempDir()
	secret := fakeAWSKey()
	// Line 1 and line 2 cases use the columns real gitleaks 8.28.0 and 8.30.1 report for these layouts.
	os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(fmt.Sprintf("config:\n  aws_access_key_id = %q\n", secret)), 0o600)
	os.WriteFile(filepath.Join(dir, "b.txt"), []byte(fmt.Sprintf("key = %q\nx\n", secret)), 0o600)
	report := fmt.Sprintf(`{"runs":[{"results":[
	  {"ruleId":"aws-access-token","locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/a.yaml"},
	    "region":{"startLine":2,"startColumn":25,"endLine":2,"endColumn":44,"snippet":{"text":"REDACTED"}}}}]},
	  {"ruleId":"aws-access-token","locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/b.txt"},
	    "region":{"startLine":1,"startColumn":8,"endLine":1,"endColumn":27,"snippet":{"text":"REDACTED"}}}}]},
	  {"ruleId":"aws-access-token","locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/../../etc/passwd"},
	    "region":{"startLine":1,"startColumn":1,"endLine":1,"endColumn":5}}}]}
	]}]}`)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	h := sha256.Sum256([]byte(secret))
	secretHash := hex.EncodeToString(h[:])
	var got []finding
	if err := sarif.Each(strings.NewReader(report), func(r *sarif.Result) error {
		got = append(got, normalize(&gitleaks, dir, root, r))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d findings", len(got))
	}
	if want := key("secret", dir, "a.yaml", secretHash); got[0].key != want {
		t.Errorf("a.yaml key is not derived from the secret's SHA-256")
	}
	if want := key("secret", dir, "b.txt", secretHash); got[1].key != want {
		t.Errorf("b.txt key is not derived from the secret's SHA-256")
	}
	if got[0].file != "a.yaml" || got[0].line != 2 || got[0].severity != "high" || got[0].title != "aws-access-token" {
		t.Errorf("normalized fields: %+v", got[0])
	}
	// Path escaping the scanned dir: os.Root refuses, we fall back to the rule+file+line key.
	if want := key("secret", dir, "../../etc/passwd", "aws-access-token", "1"); got[2].key != want {
		t.Errorf("escape case should use fallback key")
	}
	for _, f := range got {
		if strings.Contains(fmt.Sprintf("%+v", f), secret) {
			t.Fatal("raw secret in normalized finding")
		}
	}
}

func TestReadSpanMultiLine(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "k"), []byte("a\nxxBEGIN\nmid\nEND\n"), 0o600)
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	// gitleaks columns on lines > 1 are one higher: "BEGIN" starts at 0-based 2 → startColumn 4; "END" ends at 3 → endColumn 4.
	span := readSpan(nil, root, "k", sarif.Region{StartLine: 2, StartColumn: 4, EndLine: 4, EndColumn: 4})
	if string(span) != "BEGIN\nmid\nEND" {
		t.Fatalf("span = %q", span)
	}
	if readSpan(nil, root, "k", sarif.Region{StartLine: 2, StartColumn: 4, EndLine: 2, EndColumn: 99}) != nil {
		t.Fatal("out-of-range span should be nil")
	}
}

// TestInRoot: the clone dir check at startup sees a dir in the scan root through a symlinked root or clone dir, and
// a sibling named "..clones" lies inside the root, not outside.
func TestInRoot(t *testing.T) {
	base := t.TempDir()
	root, outside := filepath.Join(base, "root"), filepath.Join(base, "outside")
	os.MkdirAll(filepath.Join(root, "real-clones"), 0o700)
	os.Mkdir(outside, 0o700)
	os.Symlink(root, filepath.Join(base, "root-link"))
	os.Symlink(filepath.Join(root, "real-clones"), filepath.Join(base, "clones-link"))
	for dir, want := range map[string]bool{
		filepath.Join(root, "clones"):      true,
		root:                               true,
		filepath.Join(root, "..clones"):    true,
		filepath.Join(base, "clones-link"): true,
		filepath.Join(base, "clones-link", "missing", "x"): true,
		filepath.Join(base, "root-link", "clones"):         true,
		filepath.Join(outside, "clones"):                   false,
		filepath.Join(base, "rootclones"):                  false,
		base:                                               false,
	} {
		if got := InRoot(root, dir); got != want {
			t.Errorf("InRoot(root, %q) = %v, want %v", dir, got, want)
		}
	}
	if !InRoot(filepath.Join(base, "root-link"), filepath.Join(root, "clones")) || InRoot("", root) {
		t.Error("a symlinked root must see its target's clone dir; no root holds nothing")
	}
}

func TestResolve(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(root, "repo", "sub"), outside} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(root, "file"), nil, 0o600)
	os.Symlink(outside, filepath.Join(root, "escape"))
	os.Symlink(filepath.Join(root, "repo"), filepath.Join(root, "inside-link"))

	ok := map[string]string{
		"repo":                             filepath.Join(root, "repo"),
		filepath.Join(root, "repo", "sub"): filepath.Join(root, "repo", "sub"),
		"repo/sub/..":                      filepath.Join(root, "repo"),
		"inside-link":                      filepath.Join(root, "repo"),
		".":                                root,
	}
	for in, want := range ok {
		got, err := Resolve(root, in)
		if err != nil || got != want {
			t.Errorf("Resolve(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"", "..", "../outside", "repo/../../outside", outside, "/etc", "escape", "escape/", "file", "missing", "repo\x00"}
	for _, in := range bad {
		if got, err := Resolve(root, in); err == nil {
			t.Errorf("Resolve(%q) = %q, want error", in, got)
		}
	}
	if _, err := Resolve("", "repo"); err == nil {
		t.Error("empty root must disable scanning")
	}
	// Outside the root, an existing and a missing path get the same answer (no existence oracle), through a
	// symlink that leaves the root too; inside it, a missing path says so.
	os.WriteFile(filepath.Join(outside, "exists"), nil, 0o600)
	for _, in := range []string{"/etc", "/etc/nonexistent-xyz", "../nope", outside, filepath.Join(outside, "nope"),
		"escape/exists", "escape/nope", "escape/nope/deeper", "escape/exists/x", filepath.Join(root, "escape", "nope")} {
		if _, err := Resolve(root, in); err != errOutside {
			t.Errorf("Resolve(%q) err = %v, want %v", in, err, errOutside)
		}
	}
	for _, in := range []string{"missing", "inside-link/missing", "repo/missing/deeper", "file/x"} {
		if _, err := Resolve(root, in); err == nil || err.Error() != "path does not exist" {
			t.Errorf("Resolve(%q) err = %v, want path does not exist", in, err)
		}
	}
	// A root given through a symlink still accepts absolute paths spelled with that symlink.
	link := filepath.Join(base, "rootlink")
	os.Symlink(root, link)
	if got, err := Resolve(link, filepath.Join(link, "repo")); err != nil || got != filepath.Join(root, "repo") {
		t.Errorf("symlinked root: %q, %v", got, err)
	}
}

func TestFindingsParams(t *testing.T) { // invalid params are rejected before any DB access
	s := &Service{}
	for _, q := range []string{"limit=0", "limit=-5", "limit=abc", "limit=1001", "limit=1.5", "before=abc", "before=-1", "before=0"} {
		w := httptest.NewRecorder()
		s.Findings(w, httptest.NewRequest("GET", "/v1/findings?"+q, nil))
		if w.Code != 400 {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
}

func TestCreateRejects(t *testing.T) { // a wrong content type (415) and trailing data are rejected before any DB access
	s := &Service{Root: t.TempDir(), DASTTargets: []string{"http://juice-shop:3000"}}
	for _, c := range []struct {
		ct, body string
		want     int
	}{
		{"text/plain", `{"path":"."}`, 415},
		{"", `{"path":"."}`, 415},
		{"application/x-www-form-urlencoded", `path=.`, 415},
		{"multipart/form-data; boundary=x", `{"path":"."}`, 415},
		{"application/json", `{"path":"."} {"path":"/"}`, 400},
		{"application/json; charset=utf-8", `{"path":"missing"}`, 400},
		// Every rejected target is a 400 before any DB access
		{"application/json", `{"target":"http://juice-shop:3000/","path":"."}`, 400},
		{"application/json", `{"target":"http://juice-shop:3000/","include_untracked":true}`, 400},
		{"application/json", `{"target":"http://evil.test/"}`, 400},
		{"application/json", `{"target":""}`, 400},
		{"application/json", `{"target":null}`, 400}, // null = no target: a path scan of "" (missing → 400)
	} {
		r := asAdmin(httptest.NewRequest("POST", "/v1/scans", strings.NewReader(c.body)))
		if c.ct != "" {
			r.Header.Set("Content-Type", c.ct)
		}
		w := httptest.NewRecorder()
		s.Create(w, r)
		if w.Code != c.want {
			t.Errorf("%q %q: %d, want %d", c.ct, c.body, w.Code, c.want)
		}
	}
	// DAST off (empty BERITE_DAST_TARGETS): the exact message the UI shows.
	s.DASTTargets = nil
	r := asAdmin(httptest.NewRequest("POST", "/v1/scans", strings.NewReader(`{"target":"http://juice-shop:3000/"}`)))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Create(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), `"DAST disabled"`) {
		t.Errorf("DAST off: %d %s", w.Code, w.Body)
	}
}

func TestSandbox(t *testing.T) {
	dir := t.TempDir()
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	spec, _ := sandbox(&gitleaks, dir, "1000:1000", root)
	if len(spec.Mounts) != 1 {
		t.Fatalf("no ignore file: mounts = %+v", spec.Mounts)
	}
	if !slices.Contains(spec.Cmd, "--ignore-gitleaks-allow") || !strings.Contains(strings.Join(spec.Cmd, " "), " --config "+secretsConfig+" ") || spec.Env != nil {
		t.Errorf("repo-controlled suppression still possible: cmd %v env %q", spec.Cmd, spec.Env)
	}
	os.WriteFile(filepath.Join(dir, ".gitleaksignore"), []byte("x"), 0o600)
	spec, err := sandbox(&gitleaks, dir, "1000:1000", root)
	want := docker.Mount{Type: "bind", Source: "/dev/null", Target: "/src/.gitleaksignore", ReadOnly: true}
	if err != nil || len(spec.Mounts) != 2 || spec.Mounts[1] != want {
		t.Errorf("ignore file not masked: %+v %v", spec.Mounts, err)
	}
	// A symlink would mask its target (a.env) instead, and a directory can't be masked: both fail the scan.
	os.Remove(filepath.Join(dir, ".gitleaksignore"))
	os.Symlink("a.env", filepath.Join(dir, ".gitleaksignore"))
	var ce *classErr
	if _, err := sandbox(&gitleaks, dir, "1000:1000", root); !errors.As(err, &ce) || ce.class != "path_rejected" {
		t.Errorf("symlinked ignore file: %v, want path_rejected", err)
	}
	os.Remove(filepath.Join(dir, ".gitleaksignore"))
	os.Mkdir(filepath.Join(dir, ".gitleaksignore"), 0o700)
	if _, err := sandbox(&gitleaks, dir, "1000:1000", root); !errors.As(err, &ce) || ce.class != "path_rejected" {
		t.Errorf("ignore dir: %v, want path_rejected", err)
	}
}

func TestSameDir(t *testing.T) {
	base := t.TempDir()
	dir, other := filepath.Join(base, "repo"), filepath.Join(base, "other")
	os.Mkdir(dir, 0o700)
	os.Mkdir(other, 0o700)
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	if !sameDir(root, dir) {
		t.Fatal("unchanged dir reported as changed")
	}
	os.Rename(dir, dir+".old")
	os.Symlink(other, dir) // swapped for a symlink after the check
	if sameDir(root, dir) {
		t.Fatal("swapped dir not detected")
	}
}

func TestFingerprint(t *testing.T) {
	plain := key("secret", "/a", "f", "abc")
	if got := (&Service{}).fingerprint(plain); got != plain {
		t.Error("no key: want the legacy value")
	}
	k1, k2 := &Service{FPKey: bytes.Repeat([]byte{1}, 32)}, &Service{FPKey: bytes.Repeat([]byte{2}, 32)}
	a, b := k1.fingerprint(plain), k2.fingerprint(plain)
	if !strings.HasPrefix(a, "h1:") || len(a) != 3+64 || a == b || a != k1.fingerprint(plain) || strings.Contains(a, plain) {
		t.Errorf("keyed fingerprints: %q %q", a, b)
	}
}

func TestErrClass(t *testing.T) {
	live := context.Background()
	dead, cancel := context.WithTimeout(live, 0)
	defer cancel()
	<-dead.Done()
	for _, c := range []struct {
		ctx  context.Context
		err  error
		want string
	}{
		{live, &classErr{"scanner_failed", errors.New("gitleaks exited 1: /home/user/...")}, "scanner_failed"},
		{live, fmt.Errorf("wrapped: %w", &classErr{"path_rejected", errors.New("x")}), "path_rejected"},
		{live, errors.New("pg: connection refused"), "internal_error"},
		{dead, &classErr{"sandbox_error", errors.New("x")}, "timeout"},
	} {
		if got := errClass(c.ctx, c.err); got != c.want {
			t.Errorf("errClass(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

// A missing file is 404; any other open error (here EACCES) is 500, never 404. Both before any DB access; the
// done / not-done cases need the DB and are in cmd/berite TestExportRoutes.
func TestServeBlobErrors(t *testing.T) {
	s := &Service{BlobDir: t.TempDir()}
	dir := filepath.Join(s.BlobDir, "scans", "7")
	os.MkdirAll(dir, 0o750)
	for _, c := range []struct {
		mode os.FileMode // 0 = no file
		want int
	}{{0, 404}, {0o000, 500}} {
		os.Remove(filepath.Join(dir, "findings.sarif"))
		if c.want != 404 {
			if err := os.WriteFile(filepath.Join(dir, "findings.sarif"), []byte("{}"), c.mode); err != nil {
				t.Fatal(err)
			}
		}
		r := httptest.NewRequest("GET", "/v1/scans/7/sarif", nil)
		r.SetPathValue("id", "7")
		w := httptest.NewRecorder()
		s.SARIF(w, r)
		if w.Code != c.want || strings.Contains(w.Body.String(), s.BlobDir) {
			t.Errorf("mode %o: %d %s, want %d", c.mode, w.Code, w.Body, c.want)
		}
	}
}

// A dir chowned to a user but left in group 0 must still scan: docker-guard refuses gid 0 (A2).
func TestRunAsGidZero(t *testing.T) {
	for _, c := range []struct {
		uid, gid uint32
		want     string
	}{{1000, 0, "1000:65534"}, {1000, 1000, "1000:1000"}, {1000, 5, "1000:5"}} {
		if got := runAs(&syscall.Stat_t{Uid: c.uid, Gid: c.gid}); got != c.want {
			t.Errorf("runAs(%d:%d) = %q, want %q", c.uid, c.gid, got, c.want)
		}
	}
}

// A misspelled name gets a 400 that says it, before anything is read or started (the Service has no database here).
func TestUnknownNames(t *testing.T) {
	s := &Service{}
	js := map[string]string{"Content-Type": "application/json"}
	for _, c := range []struct {
		h                    http.HandlerFunc
		method, target, body string
		want                 string
	}{
		{s.Findings, "GET", "/v1/findings?stauts=open", "", `{"error":"unknown parameter \"stauts\""}`},
		{s.Findings, "GET", "/v1/findings?status=open&severity=high", "", `{"error":"unknown parameter \"severity\""}`}, // the groups list's
		{s.Groups, "GET", "/v1/findings/groups?severty=high", "", `{"error":"unknown parameter \"severty\""}`},
		{s.Counts, "GET", "/v1/findings/counts?status=open", "", `{"error":"unknown parameter \"status\""}`}, // it takes none
		{s.Counts, "GET", "/v1/findings/counts?limit=5", "", `{"error":"unknown parameter \"limit\""}`},
		{s.List, "GET", "/v1/scans?limit=5&kind=sast", "", `{"error":"unknown parameter \"kind\""}`},
		{s.Create, "POST", "/v1/scans", `{"path":"a","include_untraked":true}`, `{"error":"unknown field \"include_untraked\""}`},
		{s.CreateRepo, "POST", "/v1/repos", `{"repo":"https://github.com/a/b"}`, `{"error":"unknown field \"repo\""}`},
		{s.TriageMany, "PATCH", "/v1/findings", `{"ids":[1],"stauts":"open"}`, `{"error":"unknown field \"stauts\""}`},
	} {
		if code, b := req(c.h, c.method, c.target, c.body, js); code != 400 || strings.TrimSpace(string(b)) != c.want {
			t.Errorf("%s %s %s: %d %s, want 400 %s", c.method, c.target, c.body, code, b, c.want)
		}
	}
	for _, p := range filterParams { // known: the next check, of limit, answers
		if _, b := req(s.Findings, "GET", "/v1/findings?limit=0&"+p+"=x", "", nil); !strings.Contains(string(b), "limit must be") {
			t.Errorf("%s: %s", p, b)
		}
	}
}

// The sandbox may run the download image, and BERITE_FETCH_IMAGE overrides it. The Kubernetes start check takes the
// first two images by place (sandboxChecks in cmd/berite, CheckPolicy): the git image, then a scanner's.
func TestSandboxImages(t *testing.T) {
	got := SandboxImages(nil)
	if got[0] != gitImage || got[1] != gitleaks.image {
		t.Errorf("the first two images are %q, want git's and Gitleaks'", got[:2])
	}
	if !slices.Contains(got, fetchImage) || !slices.Contains(SandboxImages(map[string]string{"fetch": "f:test"}), "f:test") {
		t.Error("SandboxImages lacks the download image")
	}
}
