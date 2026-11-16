package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
	if err := parseBandit(f, func(r sastReport) { reps = append(reps, r) }, func(g coverageGap) { gaps = append(gaps, g) }); err != nil {
		t.Fatal(err)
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

// TestImportPath: an artifactLocation.uri becomes a path inside the asset or nothing (D41: no file access from URIs).
func TestImportPath(t *testing.T) {
	for uri, want := range map[string]string{
		"app/db.py": "app/db.py", "./app/db.py": "app/db.py", "src/a%20b.py": "src/a b.py", "a/./b/../c.py": "a/c.py", "a.py?x=1#f": "a.py",
		"/etc/passwd": "", "file:///etc/passwd": "", "file:app.py": "", "http://evil.test/x.py": "", "//evil.test/x": "",
		"../x.py": "", "a/../../x.py": "", "%2e%2e/x.py": "", "..": "", ".": "", "": "", `C:\x\y.py`: "", `a\..\..\x`: "",
		"a%00.py": "", "a%0a.py": "", strings.Repeat("a/", 600) + "x": "",
		"src/\u202eyp.exe": "src/yp.exe", "src/%E2%80%AEyp.exe": "src/yp.exe", "a\u200b.py": "a.py", "..\u200b/x.py": "", "a%ff.py": "",
	} {
		if got := importPath(uri); got != want {
			t.Errorf("importPath(%q) = %q, want %q", uri, got, want)
		}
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
		"\ufeffgo\u2060sec": "gosec (import)", "gosec\u3164": "gosec (import)", "Bandit\u034f": "Bandit (import)", // D41-11
		"g\u115fo\u1160s\uffa0e\ufe0fc\U000E0100": "gosec (import)"} {
		if got := importTool(in); got != want {
			t.Errorf("importTool(%q) = %q, want %q", in, got, want)
		}
	}
	// D41-06: invisible characters leave the snippet (ESC becomes a space), the fingerprint keeps the raw code.
	// D41-05/08: only the first 4 KiB are redacted (a cut-off last word dropped); AWS key ids are redacted.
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
	// BUG-44: gosec's SARIF (level "error" for every non-low issue): severity from its HIGH/MEDIUM/LOW tag, CWE from relationships
	var gs struct{ Rules []sarif.Rule }
	json.Unmarshal([]byte(`{"rules":[{"id":"G304","properties":{"precision":"high","tags":["security","MEDIUM"]},
		"relationships":[{"kinds":["superset"],"target":{"id":"22","toolComponent":{"name":"CWE"}}}]}]}`), &gs)
	var gf sarif.Finding
	json.Unmarshal([]byte(`{"ruleId":"G304","level":"error","message":{"text":"Potential file inclusion"}}`), &gf)
	if g := importReport(&gs.Rules[0], &gf); g.severity != "medium" || !slices.Equal(g.cwe, []string{"CWE-22"}) || g.confidence != "high" {
		t.Errorf("gosec import: %+v", g)
	}
	// BUG-42: QA's 8 probes (docs/qa/d41/gen_redact.py), in snippet and message: the secret part never survives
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

// TestRedactShapes (D41-09): security's round-2 shapes (Go, Python, YAML/JSON, env, DSN, Basic) in snippet, title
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
		// D41-09 round 3: the rest of gosec G101's own name pattern (pw, cred, bearer)
		`pw := "` + sec + `"`, `creds := "` + sec + `"`, `cred = "` + sec + `"`, `const bearer = "` + sec + `"`,
		// D41-12: the other quote or an escaped quote inside, triple quotes, Setenv, XML, mysql -p
		`password = "ab'` + sec + `"`, `password = "ab\"` + sec + `"`, "password = \"\"\"\n" + sec + "\n\"\"\"", `password = '''` + sec + `'''`,
		`os.Setenv("PASSWORD", "` + sec + `")`, `<password>` + sec + `</password>`, `mysql -uroot -p` + sec + ` db`,
		// BUG-45: a keyword key whose value is the next key, chained / indexed keys
		`auth: {password: ` + sec + `}`, `cred: db_cred: ` + sec, `config.db.password = "` + sec + `"`,
		`cfg["api"]["token"] = "` + sec + `"`, `self.secret_key = "` + sec + `"`,
		// D41-13: T-SQL N'…', a shell value with a quoted part, an unquoted value behind any key (credential rules)
		`PASSWORD = N'` + sec + `'`, `DBPW=abc'` + sec + `'`,
		// D44-01: a space-separated flag value, any rule
		`docker login -u ci --password ` + sec + ` reg`, `curl --token "` + sec + `" x`,
	} {
		// the name list (any rule), and D43's every-literal redaction (G101, Bandit B106, an import tagged CWE-798)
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

// TestCredentialRule (D43): a credential rule's snippet, title and description lose every string literal (any key
// or none, every quoting style), the code around them stays; other rules keep their literals.
func TestCredentialRule(t *testing.T) {
	sec := "Qa43-" + "hunter2-Xk2mPw9R" // fake, split so the repo's own secret scan stays clean
	for in, want := range map[string]string{
		`x := "` + sec + `"`:                         `x := "[redacted]"`,
		`connect("db", "u", "` + sec + `")`:          `connect("[redacted]", "[redacted]", "[redacted]")`,
		"k := `" + sec + "` // don't log it":         "k := `[redacted]` // don't log it",
		`hash = rb'` + sec + `' + f"{x}"`:            `hash = rb'[redacted]' + f"[redacted]"`,
		"v = '''\n" + sec + "\n'''":                  "v = '''[redacted]'''",
		`s = "ab\"` + sec + `"; t = 'it''s'`:         `s = "[redacted]"; t = [redacted]`, // two literals in a row: one value
		`if pw == "" { return 'x' }`:                 `if pw == "" { return '[redacted]' }`,
		`Possible hardcoded password: '` + sec + `'`: `Possible hardcoded password: '[redacted]'`,
		`It's Bob's key: "` + sec:                    `It's Bob's key: "[redacted]`, // cut off: to the end of the line
		// D41-13: any key's unquoted or shell-style value, T-SQL N'…'
		`conn_str: ` + sec:              `conn_str: [redacted]`,
		`PASSWORD = N'` + sec + `'`:     `PASSWORD = N'[redacted]'`,
		`DBPW=abc'` + sec + `' ./run`:   `DBPW=[redacted]`,
		`auth: {password: ` + sec + `}`: `auth: {password: [redacted]`,
		// D44-01: an unquoted value to the end of its line; block scalars, YAML lists, heredocs to the end; -p / --password V
		`password: abc,` + sec:                          `password: [redacted]`,
		`password = abc&` + sec + "\nnext()":            "password = [redacted]\nnext()",
		`password = %q(` + sec + `)`:                    `password = [redacted]`,
		"secret: |\n  " + sec:                           "secret: [redacted]",
		"key: >-\n  " + sec + "\nother: 1":              "key: >- [redacted]",
		"secrets:\n  - " + sec + "\n  - " + sec:         "secrets:\n  [redacted]",
		"cat <<EOF > .env\nPW=" + sec + "\nEOF":         "cat <<EOF [redacted]",
		`docker login -u ci --password ` + sec + ` reg`: `docker login -u ci --password [redacted] reg`,
		`run -p ` + sec + ` db`:                         `run -p [redacted] db`,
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
	// D41-13: CWE-798 as the 11th tag still makes it a credential rule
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
// snippet loses its literals (D43); the file it parsed only in part is a non-blind code gap. Hand-made: a skipped file
// over the size limit is a blind gap, a broken rule (an error without a path) fails the scan.
func TestParseOpengrep(t *testing.T) {
	f, err := os.Open("testdata/opengrep.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var reps []sastReport
	var gaps []coverageGap
	if err := parseOpengrep(f, func(r sastReport) { reps = append(reps, r) }, func(g coverageGap) { gaps = append(gaps, g) }); err != nil {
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
		t.Errorf("hardcoded secret (D43): %+v", secret)
	}
	if decode.severity != "medium" || decode.confidence != "low" || !slices.Equal(decode.cwe, []string{"CWE-345", "CWE-347"}) || decode.line != 10 {
		t.Errorf("jwt decode: %+v", decode)
	}
	if len(gaps) != 1 || gaps[0].File != "broken.js" || gaps[0].Check != "code" || gaps[0].Ecosystem != "JavaScript" || !gaps[0].blind ||
		gaps[0].Count != 1 || !strings.HasPrefix(gaps[0].Examples[0], "PartialParsing: 3: `@@@ ^^^ let = = =` was unexpected") ||
		!strings.HasPrefix(gaps[0].Reason, "Opengrep checked this file only in part") || !strings.HasSuffix(gaps[0].Reason, "so its earlier findings stay open") {
		t.Errorf("gaps %+v", gaps)
	}

	parse := func(doc string) ([]coverageGap, error) {
		var gaps []coverageGap
		err := parseOpengrep(strings.NewReader(doc), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) })
		return gaps, err
	}
	// D46-01: a file skipped as minified is a blind gap, not a silent skip (its findings would close as fixed). D49:
	// files no rule reads (a font, a cache the ERB regex rule made Opengrep look at) are no gap; an extension-less
	// script is (Ruby/JS with a shebang)
	gaps, err = parse(`{"results": [], "errors": [], "paths": {"scanned": ["/src/a.ts"], "skipped": [
		{"path": "/src/dist/app.js", "reason": "exceeded_size_limit"}, {"path": "/src/node_modules/x.js", "reason": "cli_exclude_flags_match"},
		{"path": "/src/app.min.js", "reason": "minified"}, {"path": "/src/font/a.ttf", "reason": "minified"},
		{"path": "/src/cache/schema.cache", "reason": "minified"}, {"path": "/src/docs/big.pdf", "reason": "exceeded_size_limit"},
		{"path": "/src/bin/tool", "reason": "minified"}]}}`)
	if err != nil || len(gaps) != 3 || gaps[0].File != "app.min.js" || !gaps[0].blind || gaps[0].Reason != "Opengrep could not check this file (skipped: minified), so its earlier findings stay open" ||
		gaps[1].File != "bin/tool" || !gaps[1].blind ||
		gaps[2].File != "dist/app.js" || !gaps[2].blind || !strings.HasPrefix(gaps[2].Reason, "Opengrep could not check this file (skipped: exceeded_size_limit)") {
		t.Errorf("skipped: %+v %v", gaps, err)
	}
	if _, err := parse(`{"results": [], "errors": [{"code": 7, "level": "error", "type": "Rule parse error", "message": "Invalid rule schema"}]}`); err == nil ||
		!strings.Contains(err.Error(), "opengrep: Invalid rule schema") {
		t.Errorf("broken rule: %v", err)
	}
	// BUG-53: opengrep-core killed in the sandbox (no path, the wrapper's message) is an OOM, not a broken rule
	var ce *classErr
	if _, err := parse(`{"results": [], "errors": [{"level": "error", "type": "SemgrepError", "path": null, "message": "Error while running rules: \n You are seeing this because the engine was killed.\n"}]}`); !errors.As(err, &ce) || ce.class != "scanner_oom" {
		t.Errorf("engine killed: %v", err)
	}
	if gaps, err := parse(`{"errors": [{"level": "warn", "type": "Timeout", "path": "/src/big.ts", "message": "timeout"},
		{"level": "error", "type": ["Syntax error", []], "path": "/src/big.ts", "message": "x"}]}`); err != nil || len(gaps) != 1 || !gaps[0].blind ||
		gaps[0].Count != 2 || gaps[0].Ecosystem != "TypeScript" {
		t.Errorf("timeout + syntax error in one file: one blind gap, %+v %v", gaps, err)
	}
	// D46-02: a timeout alone is blind too (Opengrep drops the file's remaining rules after 3); Ruby files are Ruby
	if gaps, err := parse(`{"errors": [{"level": "warn", "type": "Timeout", "path": "/src/app/models/u.rb", "message": "timeout"}]}`); err != nil ||
		len(gaps) != 1 || !gaps[0].blind || gaps[0].Ecosystem != "Ruby" || !strings.HasPrefix(gaps[0].Reason, "Opengrep checked this file only in part (Timeout") {
		t.Errorf("timeout: %+v %v", gaps, err)
	}
}

// TestUnparsedGaps (D49): ERB templates and Ruby files Opengrep doesn't read (.rake, .ru, Rakefile) are one non-blind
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

// TestSASTTargets: Opengrep runs only with a JavaScript/TypeScript or Ruby file (or a template) outside node_modules.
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
	os.WriteFile(filepath.Join(dir, "main.py"), nil, 0o600)
	if py, gomod, og, _, _ := sastTargets(open()); !py || gomod || og {
		t.Errorf("py + node_modules only: %v %v %v", py, gomod, og)
	}
	os.WriteFile(filepath.Join(dir, "app.tsx"), nil, 0o600)
	if _, _, og, _, _ := sastTargets(open()); !og {
		t.Error("app.tsx not seen")
	}
	os.Remove(filepath.Join(dir, "app.tsx"))
	os.WriteFile(filepath.Join(dir, "user.rb"), nil, 0o600)
	if _, _, og, unparsed, _ := sastTargets(open()); !og || len(unparsed) != 0 {
		t.Errorf("user.rb: %v %v", og, unparsed)
	}
	os.Remove(filepath.Join(dir, "user.rb"))
	os.WriteFile(filepath.Join(dir, "show.html.erb"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "Rakefile"), nil, 0o600)
	if _, _, og, unparsed, _ := sastTargets(open()); !og || fmt.Sprint(unparsed) != "[Rakefile show.html.erb]" {
		t.Errorf("erb + Rakefile: %v %v", og, unparsed)
	}
	// D49-05: HAML, Gemfile and a non-executable ruby script are listed (an executable one is read by Opengrep, a
	// non-ruby one is no Ruby); D49-01: a Latin-1 byte in a code file (.rb, .erb, .js) makes it invalid
	os.WriteFile(filepath.Join(dir, "a.html.haml"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "Gemfile"), nil, 0o600)
	os.WriteFile(filepath.Join(dir, "plain"), []byte("#!/usr/bin/env ruby\nputs 1\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "tool"), []byte("#!/usr/bin/env ruby\nputs 1\n"), 0o700)
	os.WriteFile(filepath.Join(dir, "notes"), []byte("#!/bin/sh\nruby x\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "l1.rb"), []byte("# caf\xe9\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "show.html.erb"), []byte("<p>caf\xe9</p>"), 0o600)
	os.WriteFile(filepath.Join(dir, "ok.js"), []byte("// café\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "x.py"), []byte("# caf\xe9\n"), 0o600)
	if _, _, og, unparsed, invalid := sastTargets(open()); !og || fmt.Sprint(unparsed) != "[Gemfile Rakefile a.html.haml plain show.html.erb]" ||
		fmt.Sprint(invalid) != "[l1.rb show.html.erb]" {
		t.Errorf("D49-05/01: %v %v %v", og, unparsed, invalid)
	}
}

// TestSASTBelow: the D42 threshold. At low everything is reported (info too); medium drops low and info; high keeps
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
