package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/sarif"
)

// TestParseBandit: Bandit 1.9.4's JSON on testdata/sast (recorded with the sandbox flags, `--ini /dev/null
// --ignore-nosec`): the repo's .bandit skips and the `# nosec` are not honoured, the flagged line is the snippet (no
// context, no line numbers), the hard-coded password is redacted, the unparsable file is a blind code gap.
func TestParseBandit(t *testing.T) {
	f, err := os.Open("testdata/bandit.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var reps []sastReport
	var gaps []coverageGap
	totals := map[string]int{}
	if err := parseBandit(f, func(r sastReport) { reps = append(reps, r) }, func(g coverageGap) { gaps = append(gaps, g) },
		func(sev string, n int) { totals[sev] += n }); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(totals) != "map[high:3 info:0 low:3 medium:0]" { // metrics._totals only, not the per-file metrics
		t.Errorf("totals %v", totals)
	}
	var ids []string
	for _, r := range reps {
		ids = append(ids, r.ruleID)
	}
	if !slices.Equal(ids, []string{"B404", "B105", "B602", "B324", "B324", "B101"}) {
		t.Fatalf("rules %v", ids)
	}
	pw, shell, md5a, md5b := reps[1], reps[2], reps[3], reps[4]
	if pw.snippet != `password = "[redacted]"` || pw.title != "Possible hardcoded password: '[redacted]'" || strings.Contains(pw.snippet+pw.title, "changeme") || pw.file != "app.py" || pw.line != 5 ||
		pw.severity != "low" || pw.confidence != "medium" || !slices.Equal(pw.cwe, []string{"CWE-259"}) {
		t.Errorf("B105: %+v", pw)
	}
	if shell.snippet != "    subprocess.call(cmd, shell=True)" || shell.severity != "high" || shell.confidence != "high" ||
		!slices.Equal(shell.cwe, []string{"CWE-78"}) || len(shell.refs) != 1 || !strings.HasPrefix(shell.refs[0], "https://bandit.readthedocs.io/") ||
		shell.title != "subprocess call with shell=True identified, security issue." {
		t.Errorf("B602: %+v", shell)
	}
	if md5a.norm != "return hashlib.md5(b).hexdigest()" || md5a.norm != md5b.norm || md5a.line == md5b.line {
		t.Errorf("B324 twice: %+v %+v", md5a, md5b)
	}
	if len(gaps) != 1 || gaps[0].File != "broken.py" || gaps[0].Check != "code" || gaps[0].Ecosystem != "Python" || !gaps[0].blind ||
		gaps[0].Reason != banditReason || !slices.Equal(gaps[0].Examples, []string{"syntax error while parsing AST from file"}) {
		t.Errorf("gaps %+v", gaps)
	}
}

// The pinned Bandit checks Python under folders whose names hold one of its default exclusions (.github has .git,
// CVSutil has CVS), and .tox; only .git itself stays out. Needs Docker and the image (gated like the other e2e tests).
func TestBanditDotDirsE2E(t *testing.T) {
	if os.Getenv("BERITE_VULNDB_DIR") == "" {
		t.Skip("BERITE_VULNDB_DIR not set")
	}
	dir := t.TempDir()
	for _, d := range []string{".github/scripts", "src/CVSutil", ".tox/py", ".git/hooks", "lib/.git"} {
		os.MkdirAll(filepath.Join(dir, d), 0o700)
		os.WriteFile(filepath.Join(dir, d, "t.py"), []byte("import subprocess\n\ndef f(x):\n    subprocess.call(x, shell=True)\n"), 0o600)
	}
	user, err := owner(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s := &Service{Docker: docker.New("/var/run/docker.sock")}
	files := map[string]bool{}
	spec := docker.Spec{User: user, Mounts: []docker.Mount{{Type: "bind", Source: dir, Target: "/src", ReadOnly: true}, docker.Tmp}}
	if err := s.sandboxed(ctx, &bandit, spec, func(r io.Reader) error {
		return parseBandit(r, func(r sastReport) { files[r.file] = true }, func(coverageGap) {}, func(string, int) {})
	}); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(files)); !slices.Equal(got, []string{".github/scripts/t.py", ".tox/py/t.py", "src/CVSutil/t.py"}) {
		t.Errorf("Bandit reported %v", got)
	}
}

// TestParseGosec: gosec 2.30.0's JSON, offline. testdata/gosec.json (testdata/sast/gofx, its yaml.v3 dependency
// missing): `#nosec` not honoured, AST rules still report, the type errors are one non-blind gap for the package.
// testdata/gosec-errors.json (4 small modules): a package that did not load at all (go.mod wants Go 1.99) is blind; a
// syntax error and a missing import are type gaps; gosec's "" repeat of the syntax error is dropped.
func TestParseGosec(t *testing.T) {
	parse := func(name string) ([]sastReport, []coverageGap) {
		t.Helper()
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var reps []sastReport
		var gaps []coverageGap
		if err := parseGosec(f, func(r sastReport) { reps = append(reps, r) }, func(g coverageGap) { gaps = append(gaps, g) }); err != nil {
			t.Fatal(err)
		}
		return reps, gaps
	}
	reps, gaps := parse("testdata/gosec.json")
	got := map[string]sastReport{}
	for _, r := range reps {
		got[r.ruleID+":"+r.snippet] = r
	}
	g204 := got["G204:\texec.Command(os.Args[1]).Run() // #nosec G204"]
	if len(reps) != 6 || g204.file != "gofx/main.go" || g204.line != 16 || g204.severity != "medium" || g204.confidence != "high" ||
		!slices.Equal(g204.cwe, []string{"CWE-78"}) || g204.title != "Subprocess launched with a potential tainted input or cmd arguments" {
		t.Errorf("%d reports, G204 %+v", len(reps), g204)
	}
	if len(gaps) != 1 || gaps[0].File != "gofx" || gaps[0].Check != "code" || gaps[0].Ecosystem != "Go" || gaps[0].blind ||
		gaps[0].Reason != gosecTypesGap || gaps[0].Count != 2 || gaps[0].Examples[0] != `could not import gopkg.in/yaml.v3 (invalid package name: "")` {
		t.Errorf("gaps %+v", gaps)
	}

	_, gaps = parse("testdata/gosec-errors.json")
	var dirs []string
	for _, g := range gaps {
		dirs = append(dirs, g.File)
	}
	if !slices.Equal(dirs, []string{"a", "b/sub", "c"}) || gaps[0].blind || gaps[1].blind || !gaps[2].blind || gaps[2].Reason != gosecLoadGap ||
		!strings.Contains(gaps[2].Examples[0], "go.mod requires go >= 1.99") || gaps[1].Count != 4 {
		t.Errorf("gaps %+v", gaps)
	}

	// An error under "" alone (no package path) is a blind gap on the whole tree
	gaps = nil
	err := parseGosec(strings.NewReader(`{"Golang errors": {"": [{"line": 0, "column": 0, "error": "/usr/local/go/pkg/tool/linux_amd64/compile: signal: killed"}]}, "Issues": []}`),
		func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) })
	if err != nil || len(gaps) != 1 || gaps[0].File != "." || !gaps[0].blind || gaps[0].Reason != gosecTreeGap || gaps[0].Examples[0] != "/usr/local/go/pkg/tool/linux_amd64/compile: signal: killed" {
		t.Errorf("%v: gaps %+v", err, gaps)
	}

	// A blind "" error still blinds the tree when other keys came (a sub-package's offline type error, a root
	// package's types gap folds in); "" holding only "# command-line-arguments" repeats is dropped
	for _, c := range []struct{ name, golangErrors, want string }{
		{"killed+sub", `"": [{"line": 0, "error": "/usr/local/go/pkg/tool/linux_amd64/compile: signal: killed"}, {"line": 0, "error": "# command-line-arguments\nsub/x.go:3:9: undefined: Nope"}], "/src/sub/x.go": [{"line": 3, "error": "undefined: Nope"}]`,
			`.:true:1:[/usr/local/go/pkg/tool/linux_amd64/compile: signal: killed] sub:false:1:[undefined: Nope]`},
		{"repeat-first+root", `"": [{"line": 0, "error": "# command-line-arguments\nx"}, {"line": 0, "error": "/usr/local/go/pkg/tool/linux_amd64/compile: signal: killed"}], "/src/main.go": [{"line": 7, "error": "could not import github.com/pkg/errors (invalid package name: \"\")"}]`,
			`.:true:2:[/usr/local/go/pkg/tool/linux_amd64/compile: signal: killed could not import github.com/pkg/errors (invalid package name: "")]`},
		{"repeats only", `"": [{"line": 0, "error": "# command-line-arguments\nsub/x.go:3:9: undefined: Nope"}], "/src/sub/x.go": [{"line": 3, "error": "undefined: Nope"}]`,
			`sub:false:1:[undefined: Nope]`},
	} {
		var got []string
		err := parseGosec(strings.NewReader(`{"Golang errors": {`+c.golangErrors+`}, "Issues": []}`), func(sastReport) {}, func(g coverageGap) {
			if g.blind && g.Reason != gosecTreeGap {
				t.Errorf("%s: reason %q", c.name, g.Reason)
			}
			got = append(got, fmt.Sprintf("%s:%v:%d:%v", g.File, g.blind, g.Count, g.Examples))
		})
		if err != nil || strings.Join(got, " ") != c.want {
			t.Errorf("%s: %v\n got %s\nwant %s", c.name, err, strings.Join(got, " "), c.want)
		}
	}
}

// TestSASTFingerprint: the key is tool + rule + file + normalised code. Moving a finding down 10 lines (or
// re-indenting it) keeps its key; two identical lines in one file are two findings, numbered in line order, and stay
// the same two when both move.
func TestSASTFingerprint(t *testing.T) {
	r := func(line int, code string) sastReport {
		return newSAST(sastReport{ruleID: "B324", title: "md5", file: "app.py", line: line}, code)
	}
	a, moved, reindented := r(13, "    return hashlib.md5(b).hexdigest()"), r(23, "    return hashlib.md5(b).hexdigest()"), r(13, "\treturn  hashlib.md5(b).hexdigest()")
	if sastBase("/a", "bandit", &a) != sastBase("/a", "bandit", &moved) || sastBase("/a", "bandit", &a) != sastBase("/a", "bandit", &reindented) {
		t.Error("moving or re-indenting a finding changed its key")
	}
	other := r(13, "    return hashlib.sha1(b).hexdigest()")
	if sastBase("/a", "bandit", &a) == sastBase("/a", "bandit", &other) || sastBase("/a", "bandit", &a) == sastBase("/a", "gosec", &a) ||
		sastBase("/a", "bandit", &a) == sastBase("/b", "bandit", &a) {
		t.Error("code, tool or asset not in the key")
	}
	keys := func(lines ...int) []string {
		var o occ
		var out []string
		for _, l := range lines {
			k, dup := o.next("base", l)
			if !dup {
				out = append(out, k)
			}
		}
		return out
	}
	before, after := keys(13, 17), keys(23, 27)
	if len(before) != 2 || before[0] != "base" || before[0] == before[1] || !slices.Equal(before, after) {
		t.Errorf("occurrences %v → %v", before, after)
	}
	if got := keys(13, 13); len(got) != 1 {
		t.Errorf("the same line twice is one finding: %v", got)
	}
	if got := keys(0, 0); len(got) != 2 || got[0] == got[1] {
		t.Errorf("no line (location dropped): numbered, never merged: %v", got)
	}
	// no code at all: the title is the code part, still line-free
	if n := r(5, "").norm; n != "md5" {
		t.Errorf("empty snippet norm %q", n)
	}
}

// TestSeverity: every SARIF level maps the same way for imported reports and the built-in scanners.
func TestSeverity(t *testing.T) {
	for level, want := range map[string]string{"error": "high", "warning": "medium", "note": "low", "none": "info", "": "info", "ERROR": "info"} {
		if got := severity(level, "info"); got != want {
			t.Errorf("severity(%q) = %q, want %q", level, got, want)
		}
	}
}

// TestImportPath: an artifactLocation.uri becomes a path inside the asset or nothing (no file access from URIs).
func TestImportPath(t *testing.T) {
	for uri, want := range map[string]string{
		"app/db.py": "app/db.py", "./app/db.py": "app/db.py", "src/a%20b.py": "src/a b.py", "a/./b/../c.py": "a/c.py", "a.py?x=1#f": "a.py",
		"/etc/passwd": "", "file:///etc/passwd": "", "file:app.py": "", "http://evil.test/x.py": "", "//evil.test/x": "",
		"../x.py": "", "a/../../x.py": "", "%2e%2e/x.py": "", "..": "", ".": "", "": "", `C:\x\y.py`: "", `a\..\..\x`: "",
		"a%00.py": "", "a%0a.py": "", "%2Fetc/passwd": "", "..%2Fx.py": "", "a/..%2F..%2Fx.py": "", "C%23/P.cs": "C#/P.cs", "100%25.py": "100%.py", strings.Repeat("a/", 600) + "x": "",
		"src/\u202eyp.exe": "src/yp.exe", "src/%E2%80%AEyp.exe": "src/yp.exe", "a\u200b.py": "a.py", "..\u200b/x.py": "", "a%ff.py": "",
		// not Cf, still hidden: variation selectors, a Hangul filler, CGJ, a Mongolian FVS, a line separator
		"s\ufe0f\U000e0100\u3164\u034f\u180b\u2028.py": "s.py",
	} {
		if got := importPath(uri); got != want {
			t.Errorf("importPath(%q) = %q, want %q", uri, got, want)
		}
	}
}

// TestSARIFRoundTrip: Berite's own import reads back each file of its export, however it is named; a dast URL is
// written as it is (and the import, which takes only relative paths, drops it).
func TestSARIFRoundTrip(t *testing.T) {
	files := []string{"C#/Program.cs", "100%.py", "src/x?.go", "my file.py", "src/ünï 文件.go", "a:b.go", "src/#x.go", "/layer/etc/key"}
	var outs []sarif.Out
	for _, f := range files {
		outs = append(outs, sarif.Out{RuleID: "r", Level: "warning", Message: f, URI: f, Line: 3})
	}
	dast := "http://app.test:8080/a b/?q=1#frag"
	outs = append(outs, sarif.Out{RuleID: "r", Level: "warning", Message: dast, URI: dast, URL: true})
	var buf strings.Builder
	if err := sarif.Write(&buf, sarif.Tool{Name: "Berite"}, nil, slices.Values(outs)); err != nil {
		t.Fatal(err)
	}
	got := map[string]sastReport{}
	if err := sarif.Import(strings.NewReader(buf.String()), func(string) error { return nil }, func(_ string, rule *sarif.Rule, f *sarif.Finding) error {
		got[f.Message.Text] = importReport(rule, f)
		return nil
	}); err != nil {
		t.Fatalf("import of the export: %v\n%s", err, buf.String())
	}
	for _, f := range files[:len(files)-1] {
		if r := got[f]; r.file != f || r.line != 3 {
			t.Errorf("%q came back as file %q line %d", f, r.file, r.line)
		}
	}
	if r, ok := got["/layer/etc/key"]; !ok || r.file != "" { // an image path stays absolute, which the import never takes
		t.Errorf("absolute image path came back as %q (present %v)", r.file, ok)
	}
	if !strings.Contains(buf.String(), `"uri":"`+dast+`"`) {
		t.Errorf("dast URL not written as it is:\n%s", buf.String())
	}
	if r, ok := got[dast]; !ok || r.file != "" {
		t.Errorf("dast URL came back as file %q (present %v)", r.file, ok)
	}
}

// TestImportReport: CodeQL and Semgrep results normalised. Severity from security-severity, else level, else the
// rule's default; CWE from either tag style; text only (HTML stays literal text, markdown help is never read); a
// non-http helpUri is dropped; snippets redacted; a Berite scanner's name can't be borrowed.
func TestImportReport(t *testing.T) {
	read := func(name string) map[string]sastReport {
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		out := map[string]sastReport{}
		if err := sarif.Import(f, func(string) error { return nil }, func(tool string, rule *sarif.Rule, r *sarif.Finding) error {
			out[tool+" "+r.RuleID] = importReport(rule, r)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	cq := read("testdata/codeql.sarif")
	sql, hash, log := cq["CodeQL py/sql-injection"], cq["CodeQL py/weak-sensitive-data-hashing"], cq["CodeQL py/clear-text-logging-sensitive-data"]
	if sql.title != "SQL query built from user-controlled sources" || sql.severity != "high" || sql.confidence != "high" || sql.file != "app/db.py" ||
		sql.line != 12 || !slices.Equal(sql.cwe, []string{"CWE-89"}) || sql.snippet != "" || sql.norm != "4d6a1c3f2b8e9a01" ||
		sql.description != "This SQL query depends on a [user-provided value](1)." || strings.Contains(sql.description+sql.title, "script") {
		t.Errorf("sql: %+v", sql)
	}
	if hash.severity != "high" || !slices.Equal(hash.cwe, []string{"CWE-327", "CWE-328", "CWE-916"}) ||
		!slices.Equal(hash.refs, []string{"https://codeql.github.com/codeql-query-help/python/py-weak-sensitive-data-hashing/"}) {
		t.Errorf("hash: %+v", hash)
	}
	if log.description != "This expression logs <b>sensitive data</b> (password) as clear text." || len(log.refs) != 0 || log.line != 41 {
		t.Errorf("clear-text log (HTML kept as text, javascript: helpUri dropped): %+v", log)
	}
	sg := read("testdata/semgrep.sarif")
	shell, tok := sg["Semgrep OSS python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"], sg["Semgrep OSS generic.secrets.hardcoded-token"]
	if shell.severity != "high" || shell.confidence != "high" || !slices.Equal(shell.cwe, []string{"CWE-78"}) || shell.line != 9 ||
		shell.snippet != "    subprocess.call(cmd,   shell=True)" || shell.norm != "subprocess.call(cmd, shell=True)" {
		t.Errorf("shell: %+v", shell)
	}
	if tok.snippet != `API_TOKEN = "[redacted]"` || tok.severity != "medium" || tok.confidence != "medium" || !slices.Equal(tok.cwe, []string{"CWE-798"}) {
		t.Errorf("token: %+v", tok)
	}
	// a dropped location keeps the log's own snippet (no file is read), so such results stay apart
	var f sarif.Finding
	json.Unmarshal([]byte(`{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"/etc/passwd"},
		"region":{"startLine":7,"snippet":{"text":"run(x)"}}}}]}`), &f)
	if d := importReport(nil, &f); d.file != "" || d.line != 0 || d.snippet != "run(x)" || d.norm != "run(x)" {
		t.Errorf("dropped location: %+v", d)
	}
	for in, want := range map[string]string{"Bandit": "Bandit (import)", "gitleaks": "gitleaks (import)", "Semgrep, Inc": "Semgrep  Inc",
		"x\x00y\u202e": "x y", strings.Repeat("é", 200): strings.Repeat("é", maxTool-1) + "…", "bandit\u200b": "bandit (import)",
		"\ufeffgo\u2060sec": "gosec (import)", "gosec\u3164": "gosec (import)", "Bandit\u034f": "Bandit (import)",
		"g\u115fo\u1160s\uffa0e\ufe0fc\U000E0100": "gosec (import)"} {
		if got := importTool(in); got != want {
			t.Errorf("importTool(%q) = %q, want %q", in, got, want)
		}
	}
	// Invisible characters leave the snippet (ESC becomes a space), the fingerprint keeps the raw code.
	// Only the first 4 KiB are redacted (a cut-off last word dropped); AWS key ids are redacted.
	snippet := func(code string) sastReport {
		var f sarif.Finding
		b, _ := json.Marshal(code)
		json.Unmarshal([]byte(`{"ruleId":"r","locations":[{"physicalLocation":{"region":{"snippet":{"text":`+string(b)+`}}}}]}`), &f)
		return importReport(nil, &f)
	}
	if r := snippet("a\u202eb\x1b[31mc\u2066 d\r\n"); r.snippet != "ab [31mc d \n" || r.norm != "a\u202eb\x1b[31mc\u2066 d" {
		t.Errorf("invisible characters: %q %q", r.snippet, r.norm)
	}
	if r := snippet("key = AKIAIOSFODNN7EXAMPLE"); r.snippet != "key = [redacted]" {
		t.Errorf("AWS key id: %q", r.snippet)
	}
	// a 40-character token across the 4 KiB cut: its first 31 characters alone would pass the 32+ rule
	long := strings.Repeat("A", maxCode-32) + " " + strings.Repeat("Z", 40)
	if r := snippet(long); len(r.norm) != len(long) || r.snippet != "[redacted] " {
		t.Errorf("long snippet: %d %q", len(r.norm), r.snippet)
	}
	// gosec's SARIF (level "error" for every non-low issue): severity from its HIGH/MEDIUM/LOW tag, CWE from relationships
	var gs struct{ Rules []sarif.Rule }
	json.Unmarshal([]byte(`{"rules":[{"id":"G304","properties":{"precision":"high","tags":["security","MEDIUM"]},
		"relationships":[{"kinds":["superset"],"target":{"id":"22","toolComponent":{"name":"CWE"}}}]}]}`), &gs)
	var gf sarif.Finding
	json.Unmarshal([]byte(`{"ruleId":"G304","level":"error","message":{"text":"Potential file inclusion"}}`), &gf)
	if g := importReport(&gs.Rules[0], &gf); g.severity != "medium" || !slices.Equal(g.cwe, []string{"CWE-22"}) || g.confidence != "high" {
		t.Errorf("gosec import: %+v", g)
	}
	// 8 redaction probes, in snippet and message: the secret part never survives
	key := "AKIA" + "QA41TESTKEY0" + "XYZ1"
	for code, secret := range map[string]string{
		`client = boto3.client("s3", aws_access_key_id="` + key + `")`: "QA41TESTKEY0",
		`KEY_ID = ` + key: "QA41TESTKEY0",
		`db = connect("postgres://app:` + "Qa41pw-Secret" + `@db:5432/app")`:                    "Qa41pw-Secret",
		"password = \"Qa41-" + "hunter2\"":                                                      "Qa41-hunter2", // split so the repo's own secret scan doesn't flag the fake
		"-----BEGIN RSA " + "PRIVATE KEY----- MIIEow":                                           "MIIEow",
		"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\nkqhkiG9w0B\n-----END PRIVATE KEY-----\nx": "kqhkiG9w0B",
		`tok = "ghp_` + strings.Repeat("Qa41", 9) + `"`:                                         "Qa41Qa41Qa41",
		`hook = "xoxb-4-` + "Qa41short" + `"`:                                                   "Qa41short",
		`headers = {"Authorization": "Bearer qa41tokenvalue"}`:                                  "qa41tokenvalue",
		`requests.get(u, headers=h, auth=None)  # Bearer qa41tokenvalue`:                        "qa41tokenvalue",
	} {
		var f sarif.Finding
		b, _ := json.Marshal(code)
		json.Unmarshal([]byte(`{"ruleId":"r","message":{"text":`+string(b)+`},"locations":[{"physicalLocation":{"region":{"snippet":{"text":`+string(b)+`}}}}]}`), &f)
		if r := importReport(nil, &f); strings.Contains(r.snippet, secret) || strings.Contains(r.description, secret) || r.snippet == "" {
			t.Errorf("redaction leaks %q: %q / %q", secret, r.snippet, r.description)
		}
	}
	if got := redact("GET http://example.test:8080/a@b and postgres://db/x"); got != "GET http://example.test:8080/a@b and postgres://db/x" {
		t.Errorf("no userinfo, redacted anyway: %q", got)
	}
}

// TestRedactShapes: secret shapes (Go, Python, YAML/JSON, env, DSN, Basic) in snippet, title
// and description never keep the secret; the key name and the code around it stay readable.
func TestRedactShapes(t *testing.T) {
	sec := "Zq7vXk2mPw9R-h3Tn8Lb4Yc6" // fake, 24 characters: under the generic 32+ rule
	for _, c := range []string{
		`password := "` + sec + `"`, `dbPassword := "` + sec + `"`, `const apiKey = "` + sec + `"`, `var password string = "` + sec + `"`,
		`password = "` + sec + `"`, `SECRET_KEY = '` + sec + `'`, `PASSWORD: str = "` + sec + `"`, `private_key = "` + sec + `"`,
		`credentials = "` + sec + `"`, `client_secret="` + sec + `"`, `connect(user="u", passwd="` + sec + `")`, `pw = {'password': '` + sec + `'}`,
		`{"api_key": "` + sec + `", "x": 1}`, `  password: ` + sec, `  token: "` + sec + `"`, `DB_PASSWORD=` + sec, `export AWS_SECRET_ACCESS_KEY=` + sec,
		`headers["Authorization"] = "Basic ` + sec + `"`, `Authorization: Basic ` + sec, `req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")`,
		`"root:` + sec + `@tcp(db:3306)/x"`, `"root:` + sec + `@/x"`, "postgres://admin:" + sec + "@db:5432/x", "https://:" + sec + "@host/",
		`password = "with spaces ` + sec + `"`, `password = b"` + sec + `"`, "password := `" + sec + "`", `if password == "` + sec + `" {`,
		`Possible hardcoded password: '` + sec + `'`, `$password => "` + sec + `",`,
		// the rest of gosec G101's own name pattern (pw, cred, bearer)
		`pw := "` + sec + `"`, `creds := "` + sec + `"`, `cred = "` + sec + `"`, `const bearer = "` + sec + `"`,
		// the other quote or an escaped quote inside, triple quotes, Setenv, XML, mysql -p
		`password = "ab'` + sec + `"`, `password = "ab\"` + sec + `"`, "password = \"\"\"\n" + sec + "\n\"\"\"", `password = '''` + sec + `'''`,
		`os.Setenv("PASSWORD", "` + sec + `")`, `<password>` + sec + `</password>`, `mysql -uroot -p` + sec + ` db`,
		// a keyword key whose value is the next key, chained / indexed keys
		`auth: {password: ` + sec + `}`, `cred: db_cred: ` + sec, `config.db.password = "` + sec + `"`,
		`cfg["api"]["token"] = "` + sec + `"`, `self.secret_key = "` + sec + `"`,
		// T-SQL N'…', a shell value with a quoted part, an unquoted value behind any key (credential rules)
		`PASSWORD = N'` + sec + `'`, `DBPW=abc'` + sec + `'`,
		// a space-separated flag value, any rule
		`docker login -u ci --password ` + sec + ` reg`, `curl --token "` + sec + `" x`,
	} {
		// the name list (any rule), and a credential rule's every-literal redaction (G101, Bandit B106, an import tagged CWE-798)
		for _, rule := range []sastReport{{}, {ruleID: "G101"}, {ruleID: "B106"}, {ruleID: "x", cwe: []string{"CWE-798"}}} {
			rule.title, rule.description = c, c
			r := newSAST(rule, c)
			for f, v := range map[string]string{"snippet": r.snippet, "title": r.title, "description": r.description} {
				if strings.Contains(v, sec[:8]) || strings.Contains(v, sec[12:20]) || strings.Contains(v, "dXNlcjpw") || !strings.Contains(v, "[redacted]") {
					t.Errorf("%s %s leaks: %q", rule.ruleID, f, v)
				}
			}
		}
	}
	for in, want := range map[string]string{
		`password := "` + sec + `"`:                                     `password := "[redacted]"`,
		`PASSWORD: str = "` + sec + `"`:                                 `PASSWORD: str = "[redacted]"`,
		`  password: ` + sec:                                            `  password: [redacted]`,
		`{"password": "` + sec + `"}`:                                   `{"password": "[redacted]"}`,
		`headers["Authorization"] = "Basic ` + sec + `"`:                `headers["Authorization"] = "[redacted]"`,
		`db, _ := sql.Open("mysql", "root:` + sec + `@tcp(db:3306)/x")`: `db, _ := sql.Open("mysql", "root:[redacted]@tcp(db:3306)/x")`,
		// a call is redacted like any unquoted value; its arguments stay
		`password := os.Getenv("PW")`: `password := [redacted]("PW")`,
		// normal code and prose stay as they are
		`if password == "" {`:                        `if password == "" {`,
		`func check(password string) error {`:        `func check(password string) error {`,
		`Use of HTTP Basic Authentication`:           `Use of HTTP Basic Authentication`,
		`Potential hardcoded credentials`:            `Potential hardcoded credentials`,
		`mailto:bob@example.com and time 12:30@noon`: `mailto:bob@example.com and time 12:30@noon`,
		"Password string `json:\"password\"`":        "Password string `json:\"password\"`",
	} {
		if got := redact(in); got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestCredentialRule: a credential rule's snippet, title and description lose every string literal (any key
// or none, every quoting style), the code around them stays; other rules keep their literals.
func TestCredentialRule(t *testing.T) {
	sec := "Qa43-" + "hunter2-Xk2mPw9R" // fake, split so the repo's own secret scan stays clean
	for in, want := range map[string]string{
		`x := "` + sec + `"`:                         `x := "[redacted]"`,
		`connect("db", "u", "` + sec + `")`:          `connect("[redacted]", "[redacted]", "[redacted]")`,
		"k := `" + sec + "` // don't log it":         "k := `[redacted]` //[redacted]",
		`hash = rb'` + sec + `' + f"{x}"`:            `hash = rb'[redacted]' + f"[redacted]"`,
		"v = '''\n" + sec + "\n'''":                  "v = '''[redacted]'''",
		`s = "ab\"` + sec + `"; t = 'it''s'`:         `s = "[redacted]"; t = [redacted]`, // two literals in a row: one value
		`if pw == "" { return 'x' }`:                 `if pw == "" { return '[redacted]' }`,
		`Possible hardcoded password: '` + sec + `'`: `Possible hardcoded password: '[redacted]'`,
		`It's Bob's key: "` + sec:                    `It's Bob's key: "[redacted]`, // cut off: to the end of the line
		// any key's unquoted or shell-style value, T-SQL N'…'
		`conn_str: ` + sec:              `conn_str: [redacted]`,
		`PASSWORD = N'` + sec + `'`:     `PASSWORD = N'[redacted]'`,
		`DBPW=abc'` + sec + `' ./run`:   `DBPW=[redacted]`,
		`auth: {password: ` + sec + `}`: `auth: {password: [redacted]`,
		// an unquoted value to the end of its line; block scalars, YAML lists, heredocs to the end; -p / --password V
		`password: abc,` + sec:                          `password: [redacted]`,
		`password = abc&` + sec + "\nnext()":            "password = [redacted]\nnext()",
		`password = %q(` + sec + `)`:                    `password = [redacted]`,
		"secret: |\n  " + sec:                           "secret: [redacted]",
		"key: >-\n  " + sec + "\nother: 1":              "key: >- [redacted]",
		"secrets:\n  - " + sec + "\n  - " + sec:         "secrets:\n  [redacted]",
		"cat <<EOF > .env\nPW=" + sec + "\nEOF":         "cat <<EOF [redacted]",
		`docker login -u ci --password ` + sec + ` reg`: `docker login -u ci --password [redacted] reg`,
		`run -p ` + sec + ` db`:                         `run -p [redacted] db`,
		// Rust byte and raw strings (a `"` inside a raw string too): each cut to the end of the line
		`EncodingKey::from_secret(b"` + sec + `")`: `EncodingKey:[redacted]`,
		`const API_KEY: &str = r#"` + sec + `"#;`:  `const API_KEY: &str = [redacted]`,
		`const K: &str = r#"a"` + sec + `"#;`:      `const K: &str = [redacted]`,
		// a comment on the flagged line, // to the end of its line, /* … */ (or to the end if unclosed)
		`let pw = "x"; // was ` + sec + "\nf(\"http://a\") /* " + sec + ` */ g() /* ` + sec: "let pw = \"[redacted]\"; //[redacted]\nf(\"[redacted]\") /*[redacted]*/ g() /*[redacted]",
	} {
		for _, rule := range []sastReport{{ruleID: "B105"}, {ruleID: "G101"}, {ruleID: "g101"}, {cwe: []string{"CWE-259"}}, {cwe: []string{"CWE-321"}}} {
			rule.title, rule.description = in, in
			if r := newSAST(rule, in); r.snippet != want || r.description != want {
				t.Errorf("%v: %q → %q / %q, want %q", rule.ruleID+strings.Join(rule.cwe, ""), in, r.snippet, r.description, want)
			}
		}
	}
	for _, rule := range []sastReport{{ruleID: "G304", cwe: []string{"CWE-22"}}, {ruleID: "B602"}, {}} {
		for _, c := range []string{`f, err := os.Open("config.yaml")`, `subprocess.call("ls -l", shell=True)`} {
			if r := newSAST(rule, c); r.snippet != c {
				t.Errorf("%s: %q changed to %q", rule.ruleID, c, r.snippet)
			}
		}
	}
	// CWE-798 as the 11th tag still makes it a credential rule
	var f sarif.Finding
	if err := json.Unmarshal([]byte(`{"ruleId": "x", "properties": {"tags": ["cwe-1", "cwe-2", "cwe-3", "cwe-4", "cwe-5", "cwe-6",
		"cwe-7", "cwe-8", "cwe-9", "cwe-10", "cwe-11", "external/cwe/cwe-798"]},
		"locations": [{"physicalLocation": {"region": {"snippet": {"text": "v := \"`+sec+`\""}}}}]}`), &f); err != nil {
		t.Fatal(err)
	}
	if r := importReport(nil, &f); r.snippet != `v := "[redacted]"` || len(r.cwe) != 11 || !slices.Contains(r.cwe, "CWE-798") {
		t.Errorf("11th tag: %q %v", r.snippet, r.cwe)
	}
}

// TestParseOpengrep: Opengrep 1.33.1's JSON (--json --verbose) on testdata/opengrep with rules/ (recorded with the
// adapter's flags): rule id, file, line, severity, confidence, CWE and fix hint per result; the credential rule's
// snippet loses its literals; the file it parsed only in part is a non-blind code gap. Hand-made: a skipped file
// over the size limit is a blind gap, a broken rule (an error without a path) fails the scan.
func TestParseOpengrep(t *testing.T) {
	f, err := os.Open("testdata/opengrep.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var reps []sastReport
	var gaps []coverageGap
	if err := parseOpengrep(f, func(r sastReport) { reps = append(reps, r) }, func(g coverageGap) { gaps = append(gaps, g) }, nil); err != nil {
		t.Fatal(err)
	}
	got := map[string]sastReport{}
	for _, r := range reps {
		got[r.ruleID+" "+r.file] = r
	}
	sqli, secret, decode := got["berite.js.sql-injection app.js"], got["berite.js.hardcoded-session-secret app.js"], got["berite.js.jwt-decode-unverified lib/token.ts"]
	if len(reps) != 9 || sqli.line != 12 || sqli.severity != "high" || sqli.confidence != "high" || !slices.Equal(sqli.cwe, []string{"CWE-89"}) ||
		sqli.title != "Request data reaches the text of an SQL query." || !strings.Contains(sqli.description, "\n\nFix: Pass request values as bound parameters") ||
		sqli.norm != `const rows = await db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'")` ||
		!slices.Equal(sqli.refs, []string{"https://cwe.mitre.org/data/definitions/89.html"}) {
		t.Errorf("%d reports, sql-injection %+v", len(reps), sqli)
	}
	if secret.snippet != `app.use(session({ secret: '[redacted]' + '[redacted]', resave: [redacted]` || strings.Contains(secret.snippet+secret.description, "cookie-signing") ||
		secret.severity != "medium" || !slices.Equal(secret.cwe, []string{"CWE-798"}) || !strings.Contains(secret.description, "Fix: Read the secret from the environment") {
		t.Errorf("hardcoded secret redacted: %+v", secret)
	}
	if decode.severity != "medium" || decode.confidence != "low" || !slices.Equal(decode.cwe, []string{"CWE-345", "CWE-347"}) || decode.line != 10 {
		t.Errorf("jwt decode: %+v", decode)
	}
	if len(gaps) != 1 || gaps[0].File != "broken.js" || gaps[0].Check != "code" || gaps[0].Ecosystem != "JavaScript" || !gaps[0].blind ||
		gaps[0].Count != 1 || !strings.HasPrefix(gaps[0].Examples[0], "PartialParsing: 3: `@@@ ^^^ let = = =` was unexpected") ||
		!strings.HasPrefix(gaps[0].Reason, "Opengrep checked this file only in part") || !strings.HasSuffix(gaps[0].Reason, "so its earlier findings stay open") {
		t.Errorf("gaps %+v", gaps)
	}

	var scanned []string
	parse := func(doc string) ([]coverageGap, error) {
		var gaps []coverageGap
		err := parseOpengrep(strings.NewReader(doc), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) }, func(p string) { scanned = append(scanned, p) })
		return gaps, err
	}
	// A file skipped as minified is a blind gap, not a silent skip (its findings would close as fixed). Files
	// no rule reads (a font, a cache the ERB regex rule made Opengrep look at) are no gap; an extension-less
	// script is (Ruby/JS with a shebang). Our --exclude lists each node_modules folder once: a non-blind gap each
	// (code committed there is not checked, but no finding was ever there); .git is no gap
	gaps, err = parse(`{"results": [], "errors": [], "paths": {"scanned": ["/src/a.ts"], "skipped": [
		{"path": "/src/dist/app.js", "reason": "exceeded_size_limit"}, {"path": "/src/node_modules", "reason": "cli_exclude_flags_match"},
		{"path": "/src/lib/node_modules", "reason": "cli_exclude_flags_match"}, {"path": "/src/.git", "reason": "cli_exclude_flags_match"},
		{"path": "/src/app.min.js", "reason": "minified"}, {"path": "/src/font/a.ttf", "reason": "minified"},
		{"path": "/src/cache/schema.cache", "reason": "minified"}, {"path": "/src/docs/big.pdf", "reason": "exceeded_size_limit"},
		{"path": "/src/bin/tool", "reason": "minified"}, {"path": "/src/server.min.js", "reason": "always_skipped"}]}}`)
	if err != nil || len(gaps) != 6 || gaps[0].File != "app.min.js" || !gaps[0].blind || gaps[0].Reason != "Opengrep could not check this file (skipped: minified), so its earlier findings stay open" ||
		gaps[1].File != "bin/tool" || !gaps[1].blind ||
		gaps[2].File != "dist/app.js" || !gaps[2].blind || !strings.HasPrefix(gaps[2].Reason, "Opengrep could not check this file (skipped: exceeded_size_limit)") ||
		gaps[3].File != "lib/node_modules" || gaps[3].blind || gaps[3].Check != "code" || gaps[3].Reason != nodeModulesGapReason ||
		gaps[4].File != "node_modules" || gaps[4].blind ||
		gaps[5].File != "server.min.js" || !gaps[5].blind || !strings.HasPrefix(gaps[5].Reason, "Opengrep could not check this file (skipped: always_skipped)") {
		t.Errorf("skipped: %+v %v", gaps, err)
	}
	if fmt.Sprint(scanned) != "[a.ts]" { // paths.scanned, /src/ cut
		t.Errorf("scanned %v", scanned)
	}
	if _, err := parse(`{"results": [], "errors": [{"code": 7, "level": "error", "type": "Rule parse error", "message": "Invalid rule schema"}]}`); err == nil ||
		!strings.Contains(err.Error(), "opengrep: Invalid rule schema") {
		t.Errorf("broken rule: %v", err)
	}
	// opengrep-core killed in the sandbox (no path, the wrapper's message) is an OOM, not a broken rule
	var ce *classErr
	if _, err := parse(`{"results": [], "errors": [{"level": "error", "type": "SemgrepError", "path": null, "message": "Error while running rules: \n You are seeing this because the engine was killed.\n"}]}`); !errors.As(err, &ce) || ce.class != "scanner_oom" {
		t.Errorf("engine killed: %v", err)
	}
	if gaps, err := parse(`{"errors": [{"level": "warn", "type": "Timeout", "path": "/src/big.ts", "message": "timeout"},
		{"level": "error", "type": ["Syntax error", []], "path": "/src/big.ts", "message": "x"}]}`); err != nil || len(gaps) != 1 || !gaps[0].blind ||
		gaps[0].Count != 2 || gaps[0].Ecosystem != "TypeScript" {
		t.Errorf("timeout + syntax error in one file: one blind gap, %+v %v", gaps, err)
	}
	// A timeout alone is blind too (Opengrep drops the file's remaining rules after 3); Ruby files are Ruby
	if gaps, err := parse(`{"errors": [{"level": "warn", "type": "Timeout", "path": "/src/app/models/u.rb", "message": "timeout"}]}`); err != nil ||
		len(gaps) != 1 || !gaps[0].blind || gaps[0].Ecosystem != "Ruby" || !strings.HasPrefix(gaps[0].Reason, "Opengrep checked this file only in part (Timeout") {
		t.Errorf("timeout: %+v %v", gaps, err)
	}
	// The file's own path in the message is shown (not eaten by the long-token redaction), the rest still scrubbed
	if gaps, err := parse(`{"errors": [{"level": "warn", "type": "Timeout", "path": "/src/crates/crawlx-worker/src/frontier/url_plane.rs",
		"message": "Timeout when running r on /src/crates/crawlx-worker/src/frontier/url_plane.rs: token=abcdefghijklmnopqrstuvwxyz0123456789"}]}`); err != nil ||
		len(gaps) != 1 || fmt.Sprint(gaps[0].Examples) != "[Timeout: Timeout when running r on crates/crawlx-worker/src/frontier/url_plane.rs: token=[redacted]]" {
		t.Errorf("timeout text: %+v %v", gaps, err)
	}
}

// TestUnparsedGaps: ERB templates and Ruby files Opengrep doesn't read (.rake, .ru, Rakefile) are one non-blind
// code gap per directory and kind.
func TestUnparsedGaps(t *testing.T) {
	gaps := unparsedGaps([]string{"views/a.erb", "views/b.html.erb", "Rakefile", "config.ru", "views/x/c.erb", "lib/tasks/t.rake", "views/d.html.haml", "views/e.slim", "x.gemspec"})
	got := []string{}
	for _, g := range gaps {
		if g.Check != "code" || g.Ecosystem != "Ruby" || g.blind {
			t.Errorf("gap %+v", g)
		}
		got = append(got, fmt.Sprintf("%s %d %v %v", g.File, g.Count, g.Examples, map[string]string{erbGapReason: "erb", templateGapReason: "tpl", rubyExtGapReason: "rb"}[g.Reason]))
	}
	if want := "[. 3 [Rakefile config.ru x.gemspec] rb lib/tasks 1 [t.rake] rb views 2 [a.erb b.html.erb] erb views 2 [d.html.haml e.slim] tpl views/x 1 [c.erb] erb]"; fmt.Sprint(got) != want {
		t.Errorf("got %v", got)
	}
}

// TestSASTTargets: Opengrep runs only with a code file it reads (JavaScript/TypeScript, Ruby, Python, ...) or a template
// outside node_modules.
func TestSASTTargets(t *testing.T) {
	dir := t.TempDir()
	open := func() *os.Root {
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		return r
	}
	os.MkdirAll(filepath.Join(dir, "node_modules", "x"), 0o700)
	os.WriteFile(filepath.Join(dir, "node_modules", "x", "index.js"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "README.md"), nil, 0o600)
	if py, gomod, og, _, _, _, _, _ := sastTargets(open()); py || gomod || og {
		t.Errorf("node_modules only: %v %v %v", py, gomod, og)
	}
	os.WriteFile(filepath.Join(dir, "main.py"), nil, 0o600)
	if py, gomod, og, _, _, _, _, _ := sastTargets(open()); !py || gomod || !og {
		t.Errorf("py + node_modules: %v %v %v", py, gomod, og)
	}
	os.WriteFile(filepath.Join(dir, "app.tsx"), nil, 0o600)
	if _, _, og, _, _, _, _, _ := sastTargets(open()); !og {
		t.Error("app.tsx not seen")
	}
	os.Remove(filepath.Join(dir, "app.tsx"))
	// gosec needs no go.mod, only a file it checks: it leaves tests out
	os.WriteFile(filepath.Join(dir, "x_test.go"), nil, 0o600)
	if _, golang, _, _, _, _, _, _ := sastTargets(open()); golang {
		t.Error("x_test.go alone runs gosec")
	}
	os.WriteFile(filepath.Join(dir, "x.go"), nil, 0o600)
	if _, golang, _, _, _, _, _, _ := sastTargets(open()); !golang {
		t.Error("x.go without a go.mod does not run gosec")
	}
	os.WriteFile(filepath.Join(dir, "user.rb"), nil, 0o600)
	if _, _, og, unparsed, _, _, _, _ := sastTargets(open()); !og || len(unparsed) != 0 {
		t.Errorf("user.rb: %v %v", og, unparsed)
	}
	os.Remove(filepath.Join(dir, "user.rb"))
	os.WriteFile(filepath.Join(dir, "show.html.erb"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "Rakefile"), nil, 0o600)
	if _, _, og, unparsed, _, _, _, _ := sastTargets(open()); !og || fmt.Sprint(unparsed) != "[Rakefile show.html.erb]" {
		t.Errorf("erb + Rakefile: %v %v", og, unparsed)
	}
	// HAML, Gemfile and a non-executable ruby script are listed (an executable one is a script: a gap only if
	// Opengrep doesn't list it as scanned), a non-ruby one is no Ruby; a Latin-1 byte in a code file
	// (.rb, .erb, .js) makes it invalid
	os.WriteFile(filepath.Join(dir, "a.html.haml"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "Gemfile"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "plain"), []byte("#!/usr/bin/env ruby\nputs 1\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "tool"), []byte("#!/usr/bin/env ruby\nputs 1\n"), 0o700)
	os.WriteFile(filepath.Join(dir, "notes"), []byte("#!/bin/sh\nruby x\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "l1.rb"), []byte("# caf\xe9\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "show.html.erb"), []byte("<p>caf\xe9</p>"), 0o600)
	os.WriteFile(filepath.Join(dir, "ok.js"), []byte("// café\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "x.py"), []byte("# caf\xe9\n"), 0o600)
	if _, _, og, unparsed, invalid, _, scripts, _ := sastTargets(open()); !og || fmt.Sprint(unparsed) != "[Gemfile Rakefile a.html.haml plain show.html.erb]" ||
		fmt.Sprint(invalid) != "[l1.rb show.html.erb x.py]" || fmt.Sprint(scripts) != "map[tool:Ruby]" {
		t.Errorf("Ruby targets and unparsed files: %v %v %v %v", og, unparsed, invalid, scripts)
	}
}

// TestUnreadScripts: an executable ruby script Opengrep did not list as scanned is a gap per directory, and
// blind per file (not per directory: "." would keep every finding open).
func TestUnreadScripts(t *testing.T) {
	gaps, files := unreadScripts(map[string]string{"tool": "Ruby", "bin/a": "Ruby", "bin/c": "Ruby"})
	if got := gapLines(gaps); got != "[. code Ruby 1 [tool] true bin code Ruby 2 [a c] true]" || fmt.Sprint(files) != "[bin/a bin/c tool]" {
		t.Errorf("gaps %v files %v", got, files)
	}
	if gaps, files := unreadScripts(map[string]string{}); gaps != nil || files != nil {
		t.Errorf("all read: %v %v", gaps, files)
	}
}

func gapLines(gaps []coverageGap) string {
	got := []string{}
	for _, g := range gaps {
		got = append(got, fmt.Sprintf("%s %s %s %d %v %v", g.File, g.Check, g.Ecosystem, g.Count, g.Examples, g.Reason == unreadScriptReason))
	}
	return fmt.Sprint(got)
}

// TestUnreadJSScripts: executable extension-less scripts whose #! line names node (`#!/bin/env node`,
// which Opengrep 2.x does not read) or bun (read by no version) are scripts of ecosystem JavaScript; unread, they
// make one blind JavaScript gap per directory, next to a Ruby one in the same directory. A non-executable node
// script is no script, and a sh script running node is a Bash script.
func TestUnreadJSScripts(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "bin"), 0o700)
	put := func(p, s string, mode os.FileMode) { os.WriteFile(filepath.Join(dir, p), []byte(s), mode) }
	put("bin/node2", "#!/bin/env node\neval(process.argv[2])\n", 0o700)
	put("bin/b", "#!/usr/bin/env bun\neval(process.argv[2])\n", 0o700)
	put("bin/r", "#!/bin/env ruby\nputs 1\n", 0o700)
	put("bin/plain", "#!/bin/env node\n", 0o600)
	put("bin/sh", "#!/bin/sh\nexec node x\n", 0o700)
	put("d", "#!/usr/bin/env -S deno run\n", 0o700)
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, _, og, unparsed, _, _, scripts, _ := sastTargets(r)
	if !og || unparsed != nil || fmt.Sprint(scripts) != "map[bin/b:JavaScript bin/node2:JavaScript bin/r:Ruby bin/sh:Bash d:JavaScript]" {
		t.Fatalf("og %v unparsed %v scripts %v", og, unparsed, scripts)
	}
	delete(scripts, "d") // read by Opengrep, like bin/sh
	delete(scripts, "bin/sh")
	gaps, files := unreadScripts(scripts)
	if got := gapLines(gaps); got != "[bin code JavaScript 2 [b node2] true bin code Ruby 1 [r] true]" || fmt.Sprint(files) != "[bin/b bin/node2 bin/r]" {
		t.Errorf("gaps %v files %v", got, files)
	}
}

// TestSASTTargetsBashJSON: .sh and .bash files are Bash, package.json (the one JSON file the rules read) is JSON, and
// either alone runs Opengrep; other JSON, zsh and ksh files don't. Executable extension-less scripts whose #! line
// names sh or bash are Bash scripts (Opengrep reads them); dash and non-executable ones are no scripts.
func TestSASTTargetsBashJSON(t *testing.T) {
	for p, want := range map[string]string{"a.sh": "Bash", "lib/b.bash": "Bash", "package.json": "JSON", "web/package.json": "JSON",
		"tsconfig.json": "", "package.json5": "", "c.zsh": "", "d.ksh": ""} {
		if got := codeEcosystem(p); got != want {
			t.Errorf("codeEcosystem(%s) = %q, want %q", p, got, want)
		}
	}
	for file, want := range map[string]bool{"install.sh": true, "package.json": true, "tsconfig.json": false, "c.zsh": false} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, file), []byte("x\n"), 0o600)
		r, _ := os.OpenRoot(dir)
		_, _, og, _, _, _, _, _ := sastTargets(r)
		r.Close()
		if og != want {
			t.Errorf("%s alone: og %v", file, og)
		}
	}
	dir := t.TempDir()
	put := func(p, s string, mode os.FileMode) { os.WriteFile(filepath.Join(dir, p), []byte(s), mode) }
	put("run", "#!/bin/sh\neval \"$1\"\n", 0o700)
	put("deploy", "#!/usr/bin/env bash\n", 0o700)
	put("d", "#!/bin/dash\n", 0o700)
	put("plain", "#!/bin/bash\n", 0o600)
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, _, og, _, _, _, scripts, _ := sastTargets(r); !og || fmt.Sprint(scripts) != "map[deploy:Bash run:Bash]" {
		t.Errorf("og %v scripts %v", og, scripts)
	}
}

// TestSASTTargetsRust: a .rs file runs Opengrep (ecosystem Rust). target/ and vendor/ next to a Cargo.toml and
// any .cargo dir are skipped and listed for --exclude; their files make no UTF-8 gap. A target/ without a Cargo.toml
// is scanned, and so is a skip dir whose pattern would also hide it (Opengrep's --exclude matches path ends).
func TestSASTTargetsRust(t *testing.T) {
	dir := t.TempDir()
	put := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte(s), 0o600)
	}
	run := func() (bool, []string, []string) {
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		_, _, og, _, invalid, skip, _, _ := sastTargets(r)
		return og, invalid, skip
	}
	put("vendor/x/lib.rs", "fn x() {}\n") // no Cargo.toml yet: scanned
	if og, _, skip := run(); !og || len(skip) != 0 || codeEcosystem("a/b.rs") != "Rust" {
		t.Errorf("plain vendor/: %v %v", og, skip)
	}
	put("Cargo.toml", "[package]\n")
	put("src/main.rs", "fn main() {}\n")
	put("target/debug/build/out.rs", "caf\xe9")
	put("crates/a/Cargo.toml", "[package]\n")
	put("crates/a/vendor/y/lib.rs", "caf\xe9")
	put(".cargo/registry/z/lib.rs", "fn z() {}\n")
	put("tools/target/keep.rs", "caf\xe9") // no Cargo.toml in tools/: real code
	og, invalid, skip := run()
	if !og || fmt.Sprint(skip) != "[.cargo crates/a/vendor vendor]" || fmt.Sprint(invalid) != "[tools/target/keep.rs target/debug/build/out.rs]" {
		// "target" would also hide tools/target, so the top-level target/ is scanned (and its bad file is a gap)
		t.Errorf("skip %v invalid %v", skip, invalid)
	}
	os.RemoveAll(filepath.Join(dir, "tools"))
	if _, invalid, skip := run(); fmt.Sprint(skip) != "[.cargo crates/a/vendor target vendor]" || len(invalid) != 0 {
		t.Errorf("without tools/target: skip %v invalid %v", skip, invalid)
	}
	// A crate dir named like an option is skipped like any other (runSAST passes --exclude=-x/target)
	put("-x/Cargo.toml", "[package]\n")
	put("-x/target/out.rs", "fn o() {}\n")
	if _, _, skip := run(); fmt.Sprint(skip) != "[-x/target .cargo crates/a/vendor target vendor]" {
		t.Errorf("-x crate: skip %v", skip)
	}
}

// TestObjCHeaderGaps: on a tree with an iOS app, Opengrep reads every Objective-C .h as C and fails on most of them.
// Pods/ next to a Podfile is left out like vendor/ (one CocoaPods gap), the app's headers next to .m files give one
// gap per folder, so a Lua file's gap is still listed under the cap, and a C project's .h stays scanned and its own gap.
func TestObjCHeaderGaps(t *testing.T) {
	dir := t.TempDir()
	put := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte(s), 0o600)
	}
	objc := "@interface ViewController : UIViewController\n@property (nonatomic) NSString *name;\n@end\n"
	put("ios/Podfile", "platform :ios, '12.0'\n")
	put("ios/Pods/Realm/include/RLMRealm.h", objc)
	put("ios/App/ViewController.m", "#import \"ViewController.h\"\n@implementation ViewController\n@end\n")
	put("ios/App/ViewController.h", objc)
	put("docs/Pods/a.h", "int a(void);\n") // no Podfile next to it: scanned
	put("c/include/a.h", "int a(void);\n")
	put("c/src/a.c", "int a(void) { return 1; }\n")
	put("lua/x.lua", "#!/usr/bin/env lua\nprint(1)\n")
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, _, og, _, _, skip, _, _ := sastTargets(r)
	sg := skipGaps(r, skip)
	if !og || fmt.Sprint(skip) != "[ios/Pods]" || len(sg) != 1 || sg[0].Ecosystem != "CocoaPods" || sg[0].Reason != podsGapReason ||
		fmt.Sprint(sg[0].Examples) != "[ios/Pods]" || sg[0].blind || codeEcosystem("c/include/a.h") != "C" {
		t.Fatalf("og %v skip %v gaps %+v", og, skip, sg)
	}
	// Opengrep's gaps as parseOpengrep gives them (sorted by file): the C header, 2,000 app headers, the Lua file
	partial := func(f string) coverageGap {
		return coverageGap{File: f, Check: "code", Ecosystem: codeEcosystem(f), Count: 1, blind: true,
			Examples: []string{"PartialParsing: " + f}, Reason: fmt.Sprintf(opengrepPartial, "PartialParsing: "+f)}
	}
	ogGaps := []coverageGap{partial("c/include/a.h"), partial("ios/App/ViewController.h")}
	for i := range 2000 {
		ogGaps = append(ogGaps, partial(fmt.Sprintf("ios/App/H%04d.h", i)))
	}
	ogGaps = append(ogGaps, partial("lua/x.lua"))
	listed := func(gs []coverageGap) (files []string) {
		for _, g := range gs {
			files = append(files, g.File)
		}
		return files
	}
	if slices.Contains(listed(capGaps(slices.Clone(ogGaps))), "lua/x.lua") {
		t.Fatal("the fixture must overflow the cap without the fold")
	}
	gaps, headers := objcHeaderGaps(r, ogGaps)
	capped := capGaps(gaps)
	if len(headers) != 2001 || fmt.Sprint(listed(capped)) != "[c/include/a.h lua/x.lua ios/App]" {
		t.Fatalf("headers %d gaps %v", len(headers), listed(capped))
	}
	if g := capped[2]; g.Ecosystem != "Objective-C" || g.Count != 2001 || g.Reason != objcHeaderGapReason || g.blind ||
		len(g.Examples) != maxGapExamples || capped[0].Ecosystem != "C" || !capped[0].blind || capped[1].Ecosystem != "Lua" {
		t.Errorf("gaps %+v", capped)
	}
}

// TestSASTTargetsPHP: .php and .phtml run Opengrep (ecosystem PHP). Blade templates are read only in part, and PHP
// in extensions Opengrep skips (.php5, a .inc starting with <?php) is not read: one non-blind PHP gap per directory
// and kind. A .inc or .theme without a PHP tag is no PHP; an executable php script is a script.
func TestSASTTargetsPHP(t *testing.T) {
	dir := t.TempDir()
	put := func(p, s string, mode os.FileMode) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte(s), mode)
	}
	run := func() (bool, []string, map[string]string) {
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		_, _, og, unparsed, _, _, scripts, _ := sastTargets(r)
		return og, unparsed, scripts
	}
	put("app/Http/UserController.php", "<?php\n", 0o600)
	if og, unparsed, _ := run(); !og || unparsed != nil || codeEcosystem("a/b.php") != "PHP" || codeEcosystem("v.phtml") != "PHP" {
		t.Errorf("php: %v %v", og, unparsed)
	}
	put("resources/views/home.blade.php", "<p>{!! $x !!}</p>\n", 0o600)
	put("legacy/db.inc", "<?php\n$db = 1;\n", 0o600)
	put("legacy/old.php5", "<?php\n", 0o600)
	put("asm/macros.inc", "%macro x 0\n", 0o600)
	put("themes/dark.theme", "[Theme]\nName=dark\n", 0o600)
	put("artisan", "#!/usr/bin/env php\n<?php\n", 0o700)
	og, unparsed, scripts := run()
	if !og || fmt.Sprint(unparsed) != "[legacy/db.inc legacy/old.php5 resources/views/home.blade.php]" || fmt.Sprint(scripts) != "map[artisan:PHP]" {
		t.Fatalf("og %v unparsed %v scripts %v", og, unparsed, scripts)
	}
	got := []string{}
	for _, g := range unparsedGaps(unparsed) {
		got = append(got, fmt.Sprintf("%s %s %d %v %v %v", g.File, g.Ecosystem, g.Count, g.Examples, g.blind,
			map[string]string{bladeGapReason: "blade", phpExtGapReason: "php"}[g.Reason]))
	}
	if want := "[legacy PHP 2 [db.inc old.php5] false php resources/views PHP 1 [home.blade.php] false blade]"; fmt.Sprint(got) != want {
		t.Errorf("gaps %v", got)
	}
}

// TestSASTTargetsJVM: .java, .kt/.kts/.ktm and .scala files run Opengrep with ecosystems Java, Kotlin and Scala (the
// extensions its parsers take). Scala scripts and sbt builds are never read: a non-blind Scala gap. A file Opengrep
// parses only in part (errors recorded from real Java 21 and Kotlin 2 code) is a blind gap of its ecosystem.
func TestSASTTargetsJVM(t *testing.T) {
	for p, want := range map[string]string{"A.java": "Java", "a/b.kt": "Kotlin", "build.gradle.kts": "Kotlin", "x.ktm": "Kotlin",
		"Main.scala": "Scala", "build.sbt": "", "s.sc": "", "b.groovy": ""} {
		if got := codeEcosystem(p); got != want {
			t.Errorf("codeEcosystem(%s) = %q, want %q", p, got, want)
		}
	}
	dir := t.TempDir()
	put := func(p string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte("object A\n"), 0o600)
	}
	run := func() (bool, []string) {
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		_, _, og, unparsed, _, _, _, _ := sastTargets(r)
		return og, unparsed
	}
	put("build.sbt")
	put("project/plugins.sbt")
	put("scripts/run.sc")
	og, unparsed := run()
	gaps := unparsedGaps(unparsed)
	if !og || gapLines(gaps) != "[. code Scala 1 [build.sbt] false project code Scala 1 [plugins.sbt] false scripts code Scala 1 [run.sc] false]" ||
		gaps[0].Reason != scalaExtGapReason {
		t.Errorf("sbt and .sc only: og %v gaps %v", og, gapLines(gaps))
	}
	for _, p := range []string{"src/main/java/A.java", "app/src/main/kotlin/B.kt", "app/Main.scala"} {
		os.RemoveAll(dir)
		put(p)
		if og, unparsed := run(); !og || unparsed != nil {
			t.Errorf("%s: og %v unparsed %v", p, og, unparsed)
		}
	}
	rep := `{"results": [], "errors": [
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/api/Role.java", "start": {"line": 103, "col": 32, "offset": 0}, "end": {"line": 103, "col": 58, "offset": 26}}]],
	 "message": "Syntax error at line /src/api/Role.java:103:\n ` + "`String @Nullable ... items`" + ` was unexpected", "path": "/src/api/Role.java"},
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/app/TimeProvider.kt", "start": {"line": 34, "col": 69, "offset": 0}, "end": {"line": 42, "col": 16, "offset": 259}}]],
	 "message": "Syntax error at line /src/app/TimeProvider.kt:34:\n ` + "`field =`" + ` was unexpected", "path": "/src/app/TimeProvider.kt"}]}`
	gaps = nil
	if err := parseOpengrep(strings.NewReader(rep), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) }, nil); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(gaps, func(a, b coverageGap) int { return strings.Compare(a.File, b.File) })
	if len(gaps) != 2 || gaps[0].File != "api/Role.java" || gaps[0].Ecosystem != "Java" || gaps[1].Ecosystem != "Kotlin" ||
		!gaps[0].blind || !strings.HasPrefix(gaps[1].Reason, "Opengrep checked this file only in part") {
		t.Errorf("partial parse gaps %+v", gaps)
	}
}

// TestSASTTargetsDotnet: .cs, .vb and .cls/.trigger run Opengrep with ecosystems C#, Visual Basic and Apex (the
// extensions its parsers take). Razor and Web Forms pages are read only by the template rules, and so are Visualforce
// pages and components next to their -meta.xml (without one, a .page is no Salesforce file): a non-blind gap each. C#
// scripts and .ashx/.asmx handlers are never read. A file Opengrep parses only in part (errors recorded from real C# 12
// and Apex user-mode DML) is a blind gap of its ecosystem.
func TestSASTTargetsDotnet(t *testing.T) {
	for p, want := range map[string]string{"A.cs": "C#", "Views/Home/Index.cshtml": "C#", "Pages/Counter.razor": "C#",
		"M.vb": "Visual Basic", "Views/x.vbhtml": "Visual Basic", "classes/Svc.cls": "Apex", "triggers/T.trigger": "Apex",
		"Default.aspx": ".NET", "build.cake": "", "s.csx": "", "H.ashx": "", "a.page": ""} {
		if got := codeEcosystem(p); got != want {
			t.Errorf("codeEcosystem(%s) = %q, want %q", p, got, want)
		}
	}
	dir := t.TempDir()
	put := func(p string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte("x\n"), 0o600)
	}
	run := func() (bool, []string) {
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		_, _, og, unparsed, _, _, _, _ := sastTargets(r)
		return og, unparsed
	}
	for _, p := range []string{"src/Api/UserController.cs", "src/App/Module1.vb", "force-app/classes/Svc.cls", "force-app/triggers/T.trigger"} {
		os.RemoveAll(dir)
		put(p)
		if og, unparsed := run(); !og || unparsed != nil {
			t.Errorf("%s: og %v unparsed %v", p, og, unparsed)
		}
	}
	os.RemoveAll(dir)
	for _, p := range []string{"Views/Home/Index.cshtml", "Views/Home/Old.vbhtml", "Web/Default.aspx", "Web/Site.master",
		"Web/Upload.ashx", "tools/build.cake", "vf/pages/Edit.page", "vf/pages/Edit.page-meta.xml", "vf/components/Out.component",
		"vf/components/Out.component-meta.xml", "site/home.page"} {
		put(p)
	}
	og, unparsed := run()
	got := []string{}
	for _, g := range unparsedGaps(unparsed) {
		got = append(got, fmt.Sprintf("%s %s %d %v %v %v", g.File, g.Ecosystem, g.Count, g.Examples, g.blind,
			map[string]string{razorGapReason: "razor", webFormsGapReason: "webforms", csxGapReason: "csx", visualforceGapReason: "vf"}[g.Reason]))
	}
	if want := "[Views/Home C# 1 [Index.cshtml] false razor Views/Home Visual Basic 1 [Old.vbhtml] false razor " +
		"Web .NET 3 [Default.aspx Site.master Upload.ashx] false webforms tools C# 1 [build.cake] false csx " +
		"vf/components Apex 1 [Out.component] false vf vf/pages Apex 1 [Edit.page] false vf]"; !og || fmt.Sprint(got) != want {
		t.Errorf("og %v gaps %v", og, got)
	}
	rep := `{"results": [], "errors": [
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/Core/Models/Data.cs", "start": {"line": 67, "col": 20, "offset": 0}, "end": {"line": 67, "col": 21, "offset": 1}}]],
	 "message": "Syntax error at line /src/Core/Models/Data.cs:67:\n ` + "`.`" + ` was unexpected", "path": "/src/Core/Models/Data.cs"},
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/classes/AccountService.cls", "start": {"line": 128, "col": 13, "offset": 0}, "end": {"line": 128, "col": 27, "offset": 14}}]],
	 "message": "Syntax error at line /src/classes/AccountService.cls:128:\n ` + "`update as user`" + ` was unexpected", "path": "/src/classes/AccountService.cls"}]}`
	var gaps []coverageGap
	if err := parseOpengrep(strings.NewReader(rep), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) }, nil); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(gaps, func(a, b coverageGap) int { return strings.Compare(a.File, b.File) })
	if len(gaps) != 2 || gaps[0].File != "Core/Models/Data.cs" || gaps[0].Ecosystem != "C#" || gaps[1].Ecosystem != "Apex" ||
		!gaps[1].blind || !strings.HasPrefix(gaps[1].Reason, "Opengrep checked this file only in part") {
		t.Errorf("partial parse gaps %+v", gaps)
	}
}

// TestSASTTargetsPythonGo: .py/.pyi and .go files run Opengrep with ecosystems Python and Go (.pyw is not read by its
// parser), an executable #! python script is a Python script, and vendor/ next to a go.mod is left out (one non-blind
// Go gap) unless another dir named vendor would be hidden too. A Go file Opengrep parses only in part (error recorded
// from Opengrep 2.1.0) is a blind Go gap.
func TestSASTTargetsPythonGo(t *testing.T) {
	for p, want := range map[string]string{"app.py": "Python", "stubs/x.pyi": "Python", "gui.pyw": "", "main.go": "Go",
		"go.mod": "", "a/b.go": "Go"} {
		if got := codeEcosystem(p); got != want {
			t.Errorf("codeEcosystem(%s) = %q, want %q", p, got, want)
		}
	}
	dir := t.TempDir()
	put := func(p, s string, mode os.FileMode) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte(s), mode)
	}
	put("web/app.py", "import os\n", 0o600)
	put("bin/tool", "#!/usr/bin/env python3\nimport os\n", 0o700)
	put("bin/notes", "#!/usr/bin/env python3\n", 0o600)
	put("go.mod", "module example.com/m\n", 0o600)
	put("main.go", "package main\n", 0o600)
	put("vendor/github.com/x/y/y.go", "package y\n", 0o600)
	run := func() (py, gomod, og bool, unparsed, skip []string, scripts map[string]string, gaps []coverageGap) {
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		py, gomod, og, unparsed, _, skip, scripts, _ = sastTargets(r)
		return py, gomod, og, unparsed, skip, scripts, skipGaps(r, append(skip, "crate/target"))
	}
	py, gomod, og, unparsed, skip, scripts, gaps := run()
	if !py || !gomod || !og || unparsed != nil || fmt.Sprint(skip) != "[vendor]" || fmt.Sprint(scripts) != "map[bin/tool:Python]" {
		t.Fatalf("py %v gomod %v og %v unparsed %v skip %v scripts %v", py, gomod, og, unparsed, skip, scripts)
	}
	if got := gapLines(gaps); got != "[. code Rust 1 [crate/target] false . code Go 1 [vendor] false]" {
		t.Errorf("skip gaps %v", got)
	}
	// --exclude=vendor would also hide this one, so both are scanned
	put("web/static/vendor/lib.py", "x = 1\n", 0o600)
	if _, _, _, _, skip, _, _ := run(); len(skip) != 0 {
		t.Errorf("skip with a second vendor dir: %v", skip)
	}
	rep := `{"results": [], "errors": [
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/pkg/broken.go", "start": {"line": 3, "col": 1, "offset": 0}, "end": {"line": 3, "col": 10, "offset": 9}}]],
	 "message": "Syntax error at line /src/pkg/broken.go:3", "path": "/src/pkg/broken.go"}]}`
	gaps = nil
	if err := parseOpengrep(strings.NewReader(rep), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) }, nil); err != nil {
		t.Fatal(err)
	}
	if len(gaps) != 1 || gaps[0].File != "pkg/broken.go" || gaps[0].Ecosystem != "Go" || !gaps[0].blind {
		t.Errorf("partial parse gaps %+v", gaps)
	}
}

// TestSASTTargetsNative: C and C++ (.c/.h and the C++ extensions Opengrep 2.1.0 reads), Swift and Dart files run
// Opengrep with their ecosystems. .H, .h++ and Arduino .ino are C++ it never reads: a non-blind gap. A file Opengrep
// parses only in part (errors recorded from real C, Swift and Dart code) is a blind gap of its ecosystem.
func TestSASTTargetsNative(t *testing.T) {
	for p, want := range map[string]string{"a.c": "C", "inc/a.h": "C", "a.cc": "C++", "a.cpp": "C++", "a.cxx": "C++",
		"a.c++": "C++", "a.C": "C++", "a.hh": "C++", "a.hpp": "C++", "a.hxx": "C++", "a.inl": "C++", "a.ipp": "C++",
		"a.tpp": "C++", "App.swift": "Swift", "lib/main.dart": "Dart", "a.H": "", "a.h++": "", "s.ino": "", "a.m": ""} {
		if got := codeEcosystem(p); got != want {
			t.Errorf("codeEcosystem(%s) = %q, want %q", p, got, want)
		}
	}
	dir := t.TempDir()
	put := func(p string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte("x\n"), 0o600)
	}
	run := func() (bool, []string) {
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		_, _, og, unparsed, _, _, _, _ := sastTargets(r)
		return og, unparsed
	}
	for _, p := range []string{"src/main.c", "include/util.h", "src/engine.cpp", "Sources/App/routes.swift", "lib/main.dart"} {
		os.RemoveAll(dir)
		put(p)
		if og, unparsed := run(); !og || unparsed != nil {
			t.Errorf("%s: og %v unparsed %v", p, og, unparsed)
		}
	}
	os.RemoveAll(dir)
	for _, p := range []string{"src/Point.H", "src/vec.h++", "sketch/blink.ino", "ios/AppDelegate.m"} {
		put(p)
	}
	og, unparsed := run()
	got := []string{}
	for _, g := range unparsedGaps(unparsed) {
		got = append(got, fmt.Sprintf("%s %s %d %v %v %v", g.File, g.Ecosystem, g.Count, g.Examples, g.blind, g.Reason == cppExtGapReason))
	}
	if want := "[sketch C++ 1 [blink.ino] false true src C++ 2 [Point.H vec.h++] false true]"; !og || fmt.Sprint(got) != want {
		t.Errorf("og %v gaps %v", og, got)
	}
	rep := `{"results": [], "errors": [
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/net/transfer.c", "start": {"line": 1772, "col": 35, "offset": 0}, "end": {"line": 1772, "col": 44, "offset": 9}}]],
	 "message": "Syntax error at line /src/net/transfer.c:1772:\n ` + "`FMT_LEN`" + ` was unexpected", "path": "/src/net/transfer.c"},
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/Sources/App/Report.swift", "start": {"line": 210, "col": 27, "offset": 0}, "end": {"line": 210, "col": 31, "offset": 4}}]],
	 "message": "Syntax error at line /src/Sources/App/Report.swift:210:\n ` + "`else`" + ` was unexpected", "path": "/src/Sources/App/Report.swift"},
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/lib/pages/options.dart", "start": {"line": 466, "col": 34, "offset": 0}, "end": {"line": 466, "col": 119, "offset": 85}}]],
	 "message": "Syntax error at line /src/lib/pages/options.dart:466:\n ` + "`switch (a != null || b != null)`" + ` was unexpected", "path": "/src/lib/pages/options.dart"}]}`
	var gaps []coverageGap
	if err := parseOpengrep(strings.NewReader(rep), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) }, nil); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(gaps, func(a, b coverageGap) int { return strings.Compare(a.File, b.File) })
	if len(gaps) != 3 || gaps[0].Ecosystem != "Swift" || gaps[1].Ecosystem != "Dart" || gaps[2].File != "net/transfer.c" ||
		gaps[2].Ecosystem != "C" || !gaps[2].blind || !strings.HasPrefix(gaps[2].Reason, "Opengrep checked this file only in part") {
		t.Errorf("partial parse gaps %+v", gaps)
	}
}

// TestSASTTargetsBeamSol: .ex/.exs, .sol and .lua run Opengrep with ecosystems Elixir, Solidity and Lua (the
// extensions its parsers take). EEx/HEEx templates are read only by the template rule, and the Lua inside an nginx
// config (*_by_lua_block, *_by_lua) is never read: a non-blind gap each. A config with only *_by_lua_file is no Lua.
// Executable elixir and lua scripts are scripts. A .lua file with a #! line (error recorded from Opengrep 2.1.0) is a
// blind Lua gap.
func TestSASTTargetsBeamSol(t *testing.T) {
	for p, want := range map[string]string{"lib/app.ex": "Elixir", "mix.exs": "Elixir", "lib/app_web/page.html.heex": "Elixir",
		"t/x.eex": "Elixir", "contracts/Vault.sol": "Solidity", "src/init.lua": "Lua", "nginx.conf": "", "a.erl": ""} {
		if got := codeEcosystem(p); got != want {
			t.Errorf("codeEcosystem(%s) = %q, want %q", p, got, want)
		}
	}
	dir := t.TempDir()
	put := func(p, s string, mode os.FileMode) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte(s), mode)
	}
	run := func() (bool, []string, map[string]string) {
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		_, _, og, unparsed, _, _, scripts, _ := sastTargets(r)
		return og, unparsed, scripts
	}
	for _, p := range []string{"lib/app.ex", "contracts/Vault.sol", "src/init.lua"} {
		os.RemoveAll(dir)
		put(p, "x\n", 0o600)
		if og, unparsed, _ := run(); !og || unparsed != nil {
			t.Errorf("%s: og %v unparsed %v", p, og, unparsed)
		}
	}
	os.RemoveAll(dir)
	put("conf/nginx.conf", "location / {\n  content_by_lua_block {\n    ngx.say(ngx.var.arg_x)\n  }\n}\n", 0o600)
	put("conf/inline.conf", "set_by_lua $x 'return ngx.var.arg_x';\n", 0o600)
	put("conf/file.conf", "location / {\n  content_by_lua_file lua/app.lua;\n}\n", 0o600)
	put("lib/app_web/page.html.heex", "<p><%= raw @x %></p>\n", 0o600)
	put("bin/migrate", "#!/usr/bin/env elixir\nIO.puts 1\n", 0o700)
	put("bin/tool", "#!/usr/bin/env luajit\nprint(1)\n", 0o700)
	put("bin/resty-tool", "#!/usr/local/openresty/bin/resty\nngx.say(1)\n", 0o700)
	og, unparsed, scripts := run()
	got := []string{}
	for _, g := range unparsedGaps(unparsed) {
		got = append(got, fmt.Sprintf("%s %s %d %v %v %v", g.File, g.Ecosystem, g.Count, g.Examples, g.blind,
			map[string]string{eexGapReason: "eex", nginxLuaGapReason: "nginx"}[g.Reason]))
	}
	if want := "[conf Lua 2 [inline.conf nginx.conf] false nginx lib/app_web Elixir 1 [page.html.heex] false eex]"; !og || fmt.Sprint(got) != want ||
		fmt.Sprint(scripts) != "map[bin/migrate:Elixir bin/resty-tool:Lua bin/tool:Lua]" {
		t.Errorf("og %v gaps %v scripts %v", og, got, scripts)
	}
	rep := `{"results": [], "errors": [
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/s.lua", "start": {"line": 1, "col": 2, "offset": 0}, "end": {"line": 2, "col": 11, "offset": 28}}]],
	 "message": "Syntax error at line /src/s.lua:1:\n ` + "`!/usr/bin/env lua\\nos.execute`" + ` was unexpected", "path": "/src/s.lua"}]}`
	var gaps []coverageGap
	if err := parseOpengrep(strings.NewReader(rep), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) }, nil); err != nil {
		t.Fatal(err)
	}
	if len(gaps) != 1 || gaps[0].File != "s.lua" || gaps[0].Ecosystem != "Lua" || !gaps[0].blind ||
		!strings.HasPrefix(gaps[0].Reason, "Opengrep checked this file only in part") {
		t.Errorf("#! lua gap %+v", gaps)
	}
}

// TestSASTTargetsRare: .clj/.cljs/.cljc/.edn, .cr, .jl, .ml/.mli and .r/.R run Opengrep with ecosystems Clojure,
// Crystal, Julia, OCaml and R (the extensions its parsers take). Lisp and Scheme files have no rules, so they alone
// don't run it. Executable scripts whose #! line names one of these languages are tracked, so one Opengrep doesn't
// read becomes a gap. A file it parses only in part (errors recorded from real Crystal and a Dream OCaml template) is a
// blind gap of its ecosystem.
func TestSASTTargetsRare(t *testing.T) {
	for p, want := range map[string]string{"src/app/core.clj": "Clojure", "web/ui.cljs": "Clojure", "a.cljc": "Clojure",
		"resources/config.edn": "Clojure", "src/app.cr": "Crystal", "src/App.jl": "Julia", "bin/main.ml": "OCaml",
		"lib/x.mli": "OCaml", "R/api.R": "R", "analysis.r": "R", "a.lisp": "", "b.el": "", "c.scm": "", "d.ss": "",
		"e.Rmd": "", "f.bb": ""} {
		if got := codeEcosystem(p); got != want {
			t.Errorf("codeEcosystem(%s) = %q, want %q", p, got, want)
		}
	}
	dir := t.TempDir()
	put := func(p, body string, mode os.FileMode) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte(body), mode)
	}
	run := func() (bool, []string, map[string]string) {
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		_, _, og, unparsed, _, _, scripts, _ := sastTargets(r)
		return og, unparsed, scripts
	}
	for _, p := range []string{"src/app/core.clj", "src/server.cr", "src/App.jl", "bin/main.ml", "R/plumber.R"} {
		os.RemoveAll(dir)
		put(p, "x\n", 0o600)
		if og, unparsed, _ := run(); !og || unparsed != nil {
			t.Errorf("%s: og %v unparsed %v", p, og, unparsed)
		}
	}
	os.RemoveAll(dir)
	put("src/a.lisp", "(defun f (x) x)\n", 0o600)
	put("lib/b.scm", "(define (f x) x)\n", 0o600)
	if og, _, _ := run(); og {
		t.Error("Lisp and Scheme only: Opengrep runs")
	}
	for body, want := range map[string]string{"#!/usr/bin/env Rscript\n": "R", "#!/usr/bin/env -S julia --startup-file=no\n": "Julia",
		"#!/usr/bin/env bb\n": "Clojure", "#!/usr/bin/env crystal\n": "Crystal", "#!/usr/bin/ocaml\n": "OCaml", "#!/bin/zsh\n": ""} {
		os.RemoveAll(dir)
		put("bin/tool", body+"x\n", 0o700)
		if og, _, scripts := run(); scripts["bin/tool"] != want || og != (want != "") {
			t.Errorf("%q: og %v scripts %v", body, og, scripts)
		}
	}
	rep := `{"results": [], "errors": [
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/src/db/users.cr", "start": {"line": 103, "col": 72, "offset": 0}, "end": {"line": 103, "col": 73, "offset": 1}}]],
	 "message": "Syntax error at line /src/src/db/users.cr:103:\n ` + "`:`" + ` was unexpected", "path": "/src/src/db/users.cr"},
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/web/page.eml.ml", "start": {"line": 20, "col": 3, "offset": 0}, "end": {"line": 20, "col": 5, "offset": 2}}]],
	 "message": "Syntax error at line /src/web/page.eml.ml:20:\n ` + "`<!`" + ` was unexpected", "path": "/src/web/page.eml.ml"}]}`
	var gaps []coverageGap
	if err := parseOpengrep(strings.NewReader(rep), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) }, nil); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(gaps, func(a, b coverageGap) int { return strings.Compare(a.File, b.File) })
	if len(gaps) != 2 || gaps[0].File != "src/db/users.cr" || gaps[0].Ecosystem != "Crystal" || gaps[1].Ecosystem != "OCaml" ||
		!gaps[0].blind || !strings.HasPrefix(gaps[1].Reason, "Opengrep checked this file only in part") {
		t.Errorf("partial parse gaps %+v", gaps)
	}
}

// TestSASTTargetsTemplates: HTML, XML and template files run Opengrep (ecosystems HTML, XML and Templates), for the
// text rules only: no extension a language parser takes is among them, and .tpl and web.config stay unmapped (.vue is
// Vue's, see TestSASTTargetsVue).
// Template files (not .html, which may be plain HTML) are read only in part: one non-blind Templates gap per directory.
func TestSASTTargetsTemplates(t *testing.T) {
	for p, want := range map[string]string{"index.html": "HTML", "a/b.htm": "HTML", "x.xhtml": "HTML",
		"app/src/main/AndroidManifest.xml": "XML", "pom.xml": "XML", "t.xsl": "XML", "t.xslt": "XML",
		"templates/a.jinja": "Templates", "a.jinja2": "Templates", "a.j2": "Templates", "a.njk": "Templates",
		"templates/base.html.twig": "Templates", "a.liquid": "Templates", "a.hbs": "Templates", "a.handlebars": "Templates",
		"a.mustache": "Templates", "views/a.ejs": "Templates", "a.tmpl": "Templates", "a.gohtml": "Templates",
		"a.gotmpl": "Templates", "show.html.erb": "Ruby", "app.js": "JavaScript", "App.vue": "Vue", "a.tpl": "", "web.config": ""} {
		if got := codeEcosystem(p); got != want {
			t.Errorf("codeEcosystem(%s) = %q, want %q", p, got, want)
		}
	}
	dir := t.TempDir()
	put := func(p string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte("<p>{{ x }}</p>\n"), 0o600)
	}
	run := func() (bool, []string) {
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		_, _, og, unparsed, _, _, _, _ := sastTargets(r)
		return og, unparsed
	}
	for _, p := range []string{"site/index.html", "app/src/main/AndroidManifest.xml"} {
		os.RemoveAll(dir)
		put(p)
		if og, unparsed := run(); !og || unparsed != nil {
			t.Errorf("%s: og %v unparsed %v", p, og, unparsed)
		}
	}
	os.RemoveAll(dir)
	for _, p := range []string{"templates/base.html", "templates/page.jinja", "templates/home.html.twig", "views/a.ejs",
		"views/b.hbs", "layouts/c.gohtml", "README.md"} {
		put(p)
	}
	og, unparsed := run()
	got := []string{}
	for _, g := range unparsedGaps(unparsed) {
		got = append(got, fmt.Sprintf("%s %s %d %v %v %v", g.File, g.Ecosystem, g.Count, g.Examples, g.blind, g.Reason == textTemplateGapReason))
	}
	if want := "[layouts Templates 1 [c.gohtml] false true templates Templates 2 [home.html.twig page.jinja] false true " +
		"views Templates 2 [a.ejs b.hbs] false true]"; !og || fmt.Sprint(got) != want {
		t.Errorf("og %v gaps %v", og, got)
	}
}

// TestSASTTargetsVue: .vue files run Opengrep (ecosystem Vue) and are listed for runSAST, which copies their script
// blocks out (vueScripts) instead of a Vue gap per directory. Every path of the copies (/vue/<path>.<ext>) maps back
// to the component on the same line, in findings, gaps and the scanned list: a component Opengrep parses only in part
// or skips is a blind Vue gap of its own, one with the Vue rules' timeout on the same file.
func TestSASTTargetsVue(t *testing.T) {
	if got := codeEcosystem("src/App.vue"); got != "Vue" {
		t.Errorf("codeEcosystem(App.vue) = %q", got)
	}
	dir := t.TempDir()
	for _, p := range []string{"src/App.vue", "src/components/Nav.vue", "src/components/Card.vue"} {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte("<template><p v-html=\"x\"></p></template>\n"), 0o600)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, _, og, unparsed, _, _, _, _ := sastTargets(r)
	if !og || fmt.Sprint(unparsed) != "[src/App.vue src/components/Card.vue src/components/Nav.vue]" {
		t.Errorf("og %v unparsed %v", og, unparsed)
	}
	rep := `{"results": [{"check_id": "berite.js.dom-xss-sink", "path": "/vue/src/A.vue.ts", "start": {"line": 15},
	"extra": {"message": "Browser data in HTML.", "severity": "MEDIUM", "lines": "  el.innerHTML = location.hash", "metadata": {"cwe": ["CWE-79"]}}}],
	"errors": [
	{"code": 3, "level": "warn", "type": "Timeout", "message": "Timeout when running berite.vue.v-html-dynamic on /src/src/Big.vue", "path": "/src/src/Big.vue"},
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/vue/src/Big.vue.js", "start": {"line": 3, "col": 1, "offset": 0}, "end": {"line": 3, "col": 4, "offset": 3}}]],
	 "message": "Syntax error at line /vue/src/Big.vue.js:3", "path": "/vue/src/Big.vue.js"}],
	"paths": {"scanned": ["/src/src/App.vue", "/vue/src/App.vue.tsx"], "skipped": [{"path": "/src/dist/huge.vue", "reason": "exceeded_size_limit"},
	{"path": "/vue/dist/min.vue.js", "reason": "minified"}, {"path": "/src/logo.png", "reason": "exceeded_size_limit"}]}}`
	var gaps []coverageGap
	var reps []sastReport
	var scanned []string
	if err := parseOpengrep(strings.NewReader(rep), func(r sastReport) { reps = append(reps, r) }, func(g coverageGap) { gaps = append(gaps, g) },
		func(p string) { scanned = append(scanned, p) }); err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, g := range gaps {
		got = append(got, fmt.Sprintf("%s %s %d %v %v", g.File, g.Ecosystem, g.Count, g.blind, strings.Contains(fmt.Sprint(g.Examples, g.Reason), "/vue")))
	}
	if fmt.Sprint(got) != "[dist/huge.vue Vue 1 true false dist/min.vue Vue 1 true false src/Big.vue Vue 2 true false]" ||
		len(reps) != 1 || reps[0].file != "src/A.vue" || reps[0].line != 15 || fmt.Sprint(scanned) != "[src/App.vue src/App.vue]" {
		t.Errorf("gaps %v reports %+v scanned %v", got, reps, scanned)
	}
}

// TestSASTTargetsRare2: .hack/.hck, .move and .circom run Opengrep with ecosystems Hack, Move and Circom (the
// extensions its parsers take). .hh is C++ (a C++ header far more often than Hack; the Hack rules skip it), and .cairo
// (no rules) alone doesn't run it.
// An executable #!/usr/bin/env hhvm script is a Hack script. A Move or Circom file Opengrep parses only in part (errors
// recorded from Opengrep 2.1.0 on real Sui Move and Circom code) is a blind gap of its ecosystem.
func TestSASTTargetsRare2(t *testing.T) {
	for p, want := range map[string]string{"src/Router.hack": "Hack", "a.hck": "Hack", "web/index.php": "PHP",
		"sources/pool.move": "Move", "circuits/eddsa.circom": "Circom", "include/a.hh": "C++", "src/lib.cairo": ""} {
		if got := codeEcosystem(p); got != want {
			t.Errorf("codeEcosystem(%s) = %q, want %q", p, got, want)
		}
	}
	dir := t.TempDir()
	put := func(p, body string, mode os.FileMode) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte(body), mode)
	}
	run := func() (bool, []string, map[string]string) {
		r, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		_, _, og, unparsed, _, _, scripts, _ := sastTargets(r)
		return og, unparsed, scripts
	}
	for _, p := range []string{"src/Router.hack", "sources/pool.move", "circuits/eddsa.circom"} {
		os.RemoveAll(dir)
		put(p, "x\n", 0o600)
		if og, unparsed, _ := run(); !og || unparsed != nil {
			t.Errorf("%s: og %v unparsed %v", p, og, unparsed)
		}
	}
	os.RemoveAll(dir)
	put("src/lib.cairo", "fn main() {}\n", 0o600)
	if og, _, _ := run(); og {
		t.Error(".cairo only: Opengrep runs")
	}
	put("bin/serve", "#!/usr/bin/env hhvm\n<?hh\n", 0o700)
	if og, _, scripts := run(); !og || scripts["bin/serve"] != "Hack" {
		t.Errorf("hhvm script: og %v scripts %v", og, scripts)
	}
	rep := `{"results": [], "errors": [
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/sources/vault.move", "start": {"line": 374, "col": 5, "offset": 0}, "end": {"line": 374, "col": 10, "offset": 5}}]],
	 "message": "Syntax error at line /src/sources/vault.move:374:\n ` + "`abort`" + ` was unexpected", "path": "/src/sources/vault.move"},
	{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "/src/circuits/hash/consts.circom", "start": {"line": 23, "col": 15, "offset": 0}, "end": {"line": 23, "col": 22, "offset": 7}}]],
	 "message": "Syntax error at line /src/circuits/hash/consts.circom:23:\n ` + "`0x6a09e`" + ` was unexpected", "path": "/src/circuits/hash/consts.circom"}]}`
	var gaps []coverageGap
	if err := parseOpengrep(strings.NewReader(rep), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) }, nil); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(gaps, func(a, b coverageGap) int { return strings.Compare(a.File, b.File) })
	if len(gaps) != 2 || gaps[0].Ecosystem != "Circom" || gaps[1].File != "sources/vault.move" ||
		gaps[1].Ecosystem != "Move" || !gaps[1].blind || !strings.HasPrefix(gaps[1].Reason, "Opengrep checked this file only in part") {
		t.Errorf("partial parse gaps %+v", gaps)
	}
}

// TestSASTBelow: the severity threshold. At low everything is reported (info too); medium drops low and info; high keeps
// only high and critical.
func TestSASTBelow(t *testing.T) {
	for _, c := range []struct {
		min    string
		below  []string
		report []string
	}{
		{"low", nil, []string{"info", "low", "medium", "high", "critical"}},
		{"medium", []string{"info", "low"}, []string{"medium", "high", "critical"}},
		{"high", []string{"info", "low", "medium"}, []string{"high", "critical"}},
	} {
		for _, sev := range c.below {
			if !sastBelow(sev, c.min) {
				t.Errorf("min %s: %s should not be reported", c.min, sev)
			}
		}
		for _, sev := range c.report {
			if sastBelow(sev, c.min) {
				t.Errorf("min %s: %s should be reported", c.min, sev)
			}
		}
	}
	if (&Service{}).sastMin() != "low" || !slices.Equal(SASTSeverities, []string{"low", "medium", "high"}) {
		t.Error("a Service built in code reports everything; the env var takes low|medium|high")
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// TestCapRead: output up to the cap is parsed as is; one byte over is an *overCap naming the cap, whatever the
// parser said, and reading stops there (an endless stream ends). A govulncheck stream cut right after a whole object
// parses without error, so only the cap tells it is incomplete.
func TestCapRead(t *testing.T) {
	var oc *overCap
	n := int64(0)
	err := capRead(zeros{}, maxSASTOutput, 3, func(r io.Reader) (err error) { n, err = io.Copy(io.Discard, r); return err })
	if !errors.As(err, &oc) || err.Error() != "report was over 32 MB" || n != maxSASTOutput+1 {
		t.Errorf("endless: %v after %d bytes", err, n)
	}
	first := `{"osv":{"id":"GO-2021-0001","aliases":["CVE-2021-1"]}}` + "\n"
	stream := first + `{"finding":{"osv":"GO-2021-0001","trace":[{"module":"m","function":"F"}]}}` + "\n"
	var res map[string]bool
	parse := func(r io.Reader) (err error) { res, err = parseGovulncheck(r); return err }
	if err := capRead(strings.NewReader(stream), int64(len(stream)), 0, parse); err != nil || !res["m\x00CVE-2021-1"] {
		t.Errorf("at the cap: %v %v", err, res)
	}
	if res, err := parseGovulncheck(strings.NewReader(first)); err != nil || len(res) != 0 {
		t.Fatalf("a cut stream should parse silently: %v %v", err, res)
	}
	if err := capRead(strings.NewReader(stream), int64(len(first)), 0, parse); !errors.As(err, &oc) {
		t.Errorf("cut after the first object: %v", err)
	}
}

// TestCapReadValues: one endless string or one endless value in a Bandit, gosec, Opengrep or govulncheck
// report is an *overCap after about the cap plus one read buffer, so the decoder never holds it and the scanner gets
// a blind gap instead of the worker an OOM. Opengrep's paths.scanned (one long list of short strings) is not cut.
func TestCapReadValues(t *testing.T) {
	parse := map[string]func(io.Reader) error{
		"bandit": func(r io.Reader) error {
			return parseBandit(r, func(sastReport) {}, func(coverageGap) {}, func(string, int) {})
		},
		"gosec":    func(r io.Reader) error { return parseGosec(r, func(sastReport) {}, func(coverageGap) {}) },
		"opengrep": func(r io.Reader) error { return parseOpengrep(r, func(sastReport) {}, func(coverageGap) {}, nil) },
		"govulncheck": func(r io.Reader) error {
			_, err := parseGovulncheck(r)
			return err
		},
	}
	str, val := "report had a string over 1 MB", "report had a value over 4 MB"
	for _, c := range []struct{ tool, prefix, pat, what string }{
		{"bandit", `{"results": [{"code": "1 `, "a", str},
		{"bandit", `{"results": [{"line_range": [`, "1,", val},
		{"gosec", `{"Issues": [{"code": "`, "a", str},
		{"gosec", `{"Issues": [{"cwe": {"id": [`, `"1",`, val},
		{"opengrep", `{"results": [{"extra": {"lines": "`, "a", str},
		{"opengrep", `{"results": [{"extra": {"dataflow_trace": [`, `"x",`, val},
		{"govulncheck", `{"finding": {"osv": "GO-1", "trace": [{"function": "`, "a", str},
		{"govulncheck", `{"finding": {"trace": [`, `{"module": "m"},`, val},
	} {
		base := map[bool]int{true: 0, false: 3}[c.tool == "govulncheck"]
		e := &endless{pat: c.pat}
		err := capRead(io.MultiReader(strings.NewReader(c.prefix), e), maxSASTOutput, base, parse[c.tool])
		var oc *overCap
		if !errors.As(err, &oc) || oc.what != c.what || e.n > maxJSONValue+1<<20 {
			t.Errorf("%s %q: %v after %d bytes", c.tool, c.prefix, err, e.n)
		}
	}
	var b strings.Builder
	b.WriteString(`{"results": [], "errors": [], "paths": {"scanned": [`)
	for i := range 300_000 { // ~ 6.5 MB, one value at depth 2
		fmt.Fprintf(&b, `"/src/dir/file%06d.js",`, i)
	}
	b.WriteString(`"/src/last.js"]}}`)
	if err := capRead(strings.NewReader(b.String()), maxSASTOutput, 3, parse["opengrep"]); err != nil {
		t.Errorf("long paths.scanned: %v", err)
	}
}

// TestSASTRetained: a Bandit report at maxSASTOutput with 20,000 reports leaves at most about the report's
// size on the heap once runSAST's add has kept them, so it fits the worker's GOMEMLIMIT (48 MiB) next to its other
// memory. Worst case: a report keeps its path whole, but its flagged code (snippet) only up to 500 characters and its
// title up to 120, so the path takes the rest of each report's share.
func TestSASTRetained(t *testing.T) {
	code, title := strings.Repeat("c", 500), strings.Repeat("t", 120)
	path := int(maxSASTOutput)/(maxSASTReports+1) - 1080 // the rest: keys, short values, code and title
	var b strings.Builder
	b.Grow(int(maxSASTOutput))
	b.WriteString(`{"results": [`)
	for i := range maxSASTReports {
		if i > 0 {
			b.WriteByte(',')
		}
		dir := fmt.Sprintf("/src/%07d/", i)
		fmt.Fprintf(&b, `{"code": "%d eval(x) # %s\n", "filename": "%s%s.py", "issue_confidence": "HIGH", "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"}, `+
			`"issue_severity": "MEDIUM", "issue_text": "Use of possibly insecure function %s", "line_number": %d, "line_range": [%d], `+
			`"more_info": "https://bandit.readthedocs.io/en/1.9.4/blacklists/blacklist_calls.html#b307-eval", "test_id": "B307"}`,
			i+1, code, dir, strings.Repeat("p", max(0, path-len(dir))), title, i+1, i+1)
	}
	b.WriteString(`], "errors": []}`)
	if int64(b.Len()) > maxSASTOutput {
		t.Fatalf("report %d bytes, over the cap", b.Len())
	}
	var reps []sastReport
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err := capRead(strings.NewReader(b.String()), maxSASTOutput, 3, func(r io.Reader) error {
		return parseBandit(r, func(r sastReport) { // as runSAST's add
			r.norm = sastBase("/a", "bandit", &r)
			reps = append(reps, r)
		}, func(coverageGap) {}, func(string, int) {})
	})
	runtime.GC()
	runtime.ReadMemStats(&after)
	kept := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("report %.1f MiB, %d reports kept, heap %+.1f MiB", float64(b.Len())/(1<<20), len(reps), float64(kept)/(1<<20))
	if err != nil || len(reps) != maxSASTReports || kept > 24<<20 { // half the worker's GOMEMLIMIT; 64 MiB of output kept 51.9 MiB
		t.Errorf("%v: %d reports, %d bytes kept", err, len(reps), kept)
	}
	runtime.KeepAlive(reps)
}

// TestGosecErrorsRetained: a gosec report just under maxSASTOutput that is nearly all "Golang errors" (3,000
// files × a 10 KB type error each) stays a few MiB over the report itself
// while it streams in: live heap sampled after a GC every 1 MiB read.
func TestGosecErrorsRetained(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"Golang errors": {`)
	n := 0
	for ; int64(b.Len()) < maxSASTOutput-(11<<10)-100; n++ {
		if n > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"/src/e%d.go": [{"line": 3, "column": 9, "error": "undefined: U%d%s"}]`, n, n, strings.Repeat("u", 10<<10))
	}
	b.WriteString(`}, "Issues": [], "Stats": {}}`)
	rep := b.String()
	b = strings.Builder{}
	var m runtime.MemStats
	live := func() int64 { runtime.GC(); runtime.ReadMemStats(&m); return int64(m.HeapAlloc) }
	before := live()
	peak, samples := before, 0
	var gaps []coverageGap
	err := capRead(&sampled{r: strings.NewReader(rep), fn: func() { peak, samples = max(peak, live()), samples+1 }}, maxSASTOutput, 3, func(r io.Reader) error {
		return parseGosec(r, func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) })
	})
	rise := peak - before
	t.Logf("report %.1f MiB, %d errors, live heap peak %+.1f MiB over %d samples", float64(len(rep))/(1<<20), n, float64(rise)/(1<<20), samples)
	if err != nil || len(gaps) != 1 || gaps[0].File != "." || gaps[0].Count != n || len(gaps[0].Examples) != maxGapExamples || samples < 30 || rise > 8<<20 {
		t.Errorf("%v: %d gaps, rise %d bytes", err, len(gaps), rise)
	}
	runtime.KeepAlive(rep)
}

// sampled calls fn after every 1 MiB read from r.
type sampled struct {
	r     io.Reader
	n, at int
	fn    func()
}

func (s *sampled) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if s.n += n; s.n-s.at >= 1<<20 {
		s.at = s.n
		s.fn()
	}
	return n, err
}

// TestOpengrepListedRetained: Opengrep's list of the 300,000 files it scanned (a repo at the file cap) leaves little
// on the heap; only extension-less files are kept, as only those are looked up for open findings.
func TestOpengrepListedRetained(t *testing.T) {
	const files = 300_000
	var b strings.Builder
	b.WriteString(`{"results": [], "errors": [], "paths": {"scanned": [`)
	for i := range files {
		if i > 0 {
			b.WriteByte(',')
		}
		if i%1000 == 0 {
			fmt.Fprintf(&b, `"/src/bin/tool%06d"`, i)
		} else {
			fmt.Fprintf(&b, `"/src/packages/module-%03d/src/components/widget/Component%06d.tsx"`, i%500, i)
		}
	}
	b.WriteString(`]}}`)
	listed, unread := map[string]bool{}, map[string]string{"bin/tool000000": "Code"}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err := parseOpengrep(strings.NewReader(b.String()), func(sastReport) {}, func(coverageGap) {}, opengrepScanned(listed, unread))
	runtime.GC()
	runtime.ReadMemStats(&after)
	kept := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("report %.1f MiB, %d listed, heap %+.1f MiB", float64(b.Len())/(1<<20), len(listed), float64(kept)/(1<<20))
	if err != nil || len(listed) != files/1000 || !listed["bin/tool001000"] || len(unread) != 0 || kept > 2<<20 {
		t.Errorf("%v: %d listed, %d unread, %d bytes kept", err, len(listed), len(unread), kept)
	}
	runtime.KeepAlive(listed)
}

// Bandit's and Opengrep's per-file gaps fold past maxHeldGaps too, blind: their scanner's findings then stay open.
func TestSASTGapsHeld(t *testing.T) {
	defer func(n int) { maxHeldGaps = n }(maxHeldGaps)
	maxHeldGaps = 10
	var errs, skipped []map[string]string
	for i := range 15 {
		errs = append(errs, map[string]string{"filename": fmt.Sprintf("/src/py%02d.py", i), "reason": "syntax error while parsing AST from file"})
		skipped = append(skipped, map[string]string{"path": fmt.Sprintf("/src/js%02d.min.js", i), "reason": "minified"})
	}
	b, _ := json.Marshal(map[string]any{"results": []any{}, "errors": errs})
	var gaps []coverageGap
	if err := parseBandit(strings.NewReader(string(b)), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) }, func(string, int) {}); err != nil {
		t.Fatal(err)
	}
	foldOf(t, "15 Bandit errors", gaps, 10, 5, true)
	b, _ = json.Marshal(map[string]any{"results": []any{}, "errors": []any{}, "paths": map[string]any{"scanned": []any{}, "skipped": skipped}})
	gaps = nil
	if err := parseOpengrep(strings.NewReader(string(b)), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) }, nil); err != nil {
		t.Fatal(err)
	}
	// Opengrep emits its gaps sorted by file: "." first, then the 10 files held
	if len(gaps) != 11 || gaps[0].File != "." || gaps[0].Count != 5 || !gaps[0].blind || gaps[0].Reason != fmt.Sprintf(moreGapsReason, 5) {
		t.Errorf("15 skipped files: %d gaps, first %+v", len(gaps), gaps[0])
	}
}
