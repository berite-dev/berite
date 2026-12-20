package scan

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// TestOpenProjectSettings: the api and the worker refuse to start on a BERITE_OPENPROJECT_* value OpenProject or
// git-api-proxy can't use safely, each message naming the setting; good values parse.
func TestOpenProjectSettings(t *testing.T) {
	urlErr := "BERITE_OPENPROJECT_URL: want https://<host>[:port] (no path, no credentials)"
	needURL := "BERITE_OPENPROJECT_TOKEN and BERITE_OPENPROJECT_CA_FILE need BERITE_OPENPROJECT_URL: set it, or leave all three empty"
	for _, c := range []struct{ url, token, ca, want string }{
		{"http://op.example.org", "", "", urlErr},
		{"http://op.example.org:8080", "t", "", urlErr},
		{"https://op.example.org/openproject", "", "", urlErr}, // a sub-path
		{"https://bot:pw@op.example.org", "", "", urlErr},
		{"https://op.example.org?x=1", "", "", urlErr},
		{"https://op.example.org#x", "", "", urlErr},
		{"https://op.example.org:0", "", "", urlErr},
		{"https://op.example.org:65536", "", "", urlErr},
		{"https://op_example.org", "", "", urlErr},
		{"https://op.example.org.", "", "", urlErr},
		{"op.example.org", "", "", urlErr},
		{"", "opapi-x", "", needURL},
		{"", "", "/etc/ca.pem", needURL},
	} {
		_, err := NewOpenProject(envOf("BERITE_OPENPROJECT_URL", c.url, "BERITE_OPENPROJECT_TOKEN", c.token, "BERITE_OPENPROJECT_CA_FILE", c.ca))
		if err == nil || err.Error() != c.want {
			t.Errorf("%q %q %q: %v, want %q", c.url, c.token, c.ca, err, c.want)
		}
	}
	for raw, want := range map[string]OpenProject{"": {}, "https://OP.example.org/": {URL: "https://op.example.org", Host: "op.example.org"},
		"https://op.example.org:8443": {URL: "https://op.example.org:8443", Host: "op.example.org:8443"}} {
		if op, err := NewOpenProject(envOf("BERITE_OPENPROJECT_URL", raw)); err != nil || op != want {
			t.Errorf("%q: %+v %v, want %+v", raw, op, err, want)
		}
	}

	dir := t.TempDir()
	caPEM, leaf := testCA(t, "op.example.org")
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := write("ca.pem", caPEM)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	withKey := write("ca-key.pem", append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...))
	fileErr := "BERITE_OPENPROJECT_CA_FILE: want the absolute path of a PEM CA file the worker can read"
	cloud := "BERITE_OPENPROJECT_CA_FILE: BERITE_OPENPROJECT_URL is OpenProject's cloud, which never needs a private CA"
	for _, c := range []struct{ url, ca, want string }{
		{"https://acme.openproject.com", ca, cloud},
		{"https://OpenProject.com:443", ca, cloud},
		{"https://op.example.org", withKey, "BERITE_OPENPROJECT_CA_FILE: holds a private key; keep only the CA certificate(s)"},
		{"https://op.example.org", write("text.pem", []byte("not PEM")), fileErr},
		{"https://op.example.org", filepath.Join(dir, "missing.pem"), fileErr},
		{"https://op.example.org", dir, fileErr},
		{"https://op.example.org", "ca.pem", fileErr},
		{"https://op.example.org", dir + "/../" + filepath.Base(dir) + "/ca.pem", fileErr},
	} {
		env := envOf("BERITE_OPENPROJECT_URL", c.url, "BERITE_OPENPROJECT_CA_FILE", c.ca)
		op, err := NewOpenProject(env)
		if err == nil {
			err = OpenProjectCA(env, &op)
		}
		if err == nil || err.Error() != c.want {
			t.Errorf("%s %s: %v, want %q", c.url, c.ca, err, c.want)
		}
	}
	env := envOf("BERITE_OPENPROJECT_URL", "https://op.example.org:8443", "BERITE_OPENPROJECT_CA_FILE", ca)
	op, err := NewOpenProject(env)
	if err == nil {
		err = OpenProjectCA(env, &op)
	}
	if err != nil || op.CA != ca || op.client == nil {
		t.Errorf("good CA: %v, CA %q, client %v", err, op.CA, op.client != nil)
	}
	if op, _ := NewOpenProject(envOf("BERITE_OPENPROJECT_URL", "https://op.example.org")); OpenProjectCA(envOf(), &op) != nil || op.client != nil {
		t.Error("no CA file: want the default client")
	}
}

// TestOpText: every mention form OpenProject reads (MENTION_PATTERN: user#N, group#N, user:"login", data-id="N" …
// data-type="user|group") comes out broken, inside a code span with Markdown's specials neutralised; what
// OpenProject doesn't read is left as it is.
func TestOpText(t *testing.T) {
	for in, want := range map[string]string{
		"user#6":                       "`user #6`",
		"group#1":                      "`group #1`",
		"USER#12 and Group#3":          "`USER #12 and Group #3`",
		"(user#6)":                     "`(user #6)`",
		"user#user#6":                  "`user#user #6`",
		`user:"alice"`:                 "`user:'alice'`",
		`data-id="6" data-type="user"`: "`data-id='6' data-type='user'`",
		`<mention class="mention" data-id="6" data-type="user" data-text="@alice">@alice</mention>`: "`<mention class='mention' data-id='6' data-type='user' data-text='@alice'>@alice</mention>`",
		`<mention data-id="1" data-type="group">`:                                                   "`<mention data-id='1' data-type='group'>`",
		"user:alice":                  "`user:alice`",
		"@alice":                      "`@alice`",
		`user\#6`:                     "`user\\#6`",
		"user&#35;6":                  "`user&#35;6`",
		"xuser#6":                     "`xuser#6`",
		"user\u200b#6":                "`user #6`", // a hidden rune becomes a space before the breaker runs
		"user\u202e#6":                "`user #6`", // bidi
		"user#\u200b6":                "`user# 6`", // not a mention: no digit right after #
		"a`b|c\nd\te":                 "`a'b\\|c d e`",
		"[x](https://evil.test)":      "`[x](https://evil.test)`",
		"![p](https://evil.test)":     "`![p](https://evil.test)`",
		"{{toc}} ###38 #38":           "`{{toc}} ###38 #38`",
		"workPackageValue:38:subject": "`workPackageValue:38:subject`",
		"":                            "",
	} {
		if got := opText(in, 300); got != want {
			t.Errorf("opText(%q) = %q, want %q", in, got, want)
		}
	}
	if got := opText(strings.Repeat("é", 400), 300); utf8.RuneCountInString(got) != 303 || !strings.HasSuffix(got, "…`") {
		t.Errorf("cut: %d runes, %q", utf8.RuneCountInString(got), got[len(got)-8:])
	}
}

// TestOpSubject: one line, the marker first, brackets in the title turned into parentheses (no fake marker), the
// breaker applied, at most 255 runes.
func TestOpSubject(t *testing.T) {
	for title, want := range map[string]string{
		"Command injection in exec()":                 "[Berite 7] high: Command injection in exec()",
		"[Berite 8] user#6 says \"hi\"\n\tnext  line": "[Berite 7] high: (Berite 8) user #6 says 'hi' next line",
		"a\u202eb\u200bc":                             "[Berite 7] high: a b c",
		"":                                            "[Berite 7] high:",
	} {
		if got := opSubject(&findingRow{ID: 7, Severity: "high", Title: title}); got != want {
			t.Errorf("opSubject(%q) = %q, want %q", title, got, want)
		}
	}
	long := opSubject(&findingRow{ID: 7, Severity: "critical", Title: strings.Repeat("x", 5000)})
	if n := utf8.RuneCountInString(long); n > 255 || !strings.HasPrefix(long, opMarker(7)+"critical: x") {
		t.Errorf("long title: %d runes, %.40q", n, long)
	}
}

// TestOpDescription: the table holds Berite's fields through opText and nothing of the free-text fields; a hostile
// 5,000-character title keeps it under 8 KiB.
func TestOpDescription(t *testing.T) {
	line, purl, url, method, param, res := 12, "pkg:npm/left-pad@1.0.0", "https://app.test/a/b?token=SECRET#frag", "POST", "q", "arn:aws:s3:::b"
	desc, snippet, evidence, resolution, note := "DESC-TEXT", "SNIPPET-TEXT", "EVIDENCE-TEXT", "RESOLUTION-TEXT", "NOTE-TEXT"
	f := findingRow{ID: 7, Asset: "https://github.com/o/r#pr/3", Kind: "dependency", Title: "Prototype pollution", File: "package-lock.json",
		Line: &line, PURL: &purl, Severity: "high", Sources: json.RawMessage(`[{"scanner":"grype","rule_id":"CVE-2024-1"},{"scanner":"osv-scanner","rule_id":"GHSA-x"}]`),
		FixedIn: []string{"1.0.1"}, Aliases: []string{"CVE-2024-1", "GHSA-x"}, CWE: []string{"CWE-1321"},
		Description: &desc, Snippet: &snippet, Evidence: &evidence, Resolution: &resolution, IgnoredNote: &note, References: []string{"https://ref.test"}}
	s := &Service{PublicURL: "https://berite.example.org"}
	want := "| | |\n|---|---|\n| Severity | high |\n| Kind | dependency |\n| Title | `Prototype pollution (pkg:npm/left-pad@1.0.0)` |\n" +
		"| Rule | `grype CVE-2024-1, osv-scanner GHSA-x` |\n| Location | `package-lock.json:12` |\n| Fixed in | `1.0.1` |\n" +
		"| Vulnerability ids | `CVE-2024-1, GHSA-x` |\n| CWE | `CWE-1321` |\n| Asset | `https://github.com/o/r#pr/3` |\n" +
		"| Berite | [Finding 7 in Berite](https://berite.example.org/app/#/findings?f=7&status=all) |\n"
	if got := s.opDescription(&f); got != want {
		t.Errorf("description:\n%s\nwant:\n%s", got, want)
	}
	s.PublicURL = ""
	if got := s.opDescription(&f); !strings.HasSuffix(got, "| Berite | Finding 7 in Berite |\n") {
		t.Errorf("no BERITE_PUBLIC_URL: %q", got)
	}
	f.Kind, f.URL, f.Method, f.Parameter = "dast", &url, &method, &param
	if got := opLocation(&f); got != "POST https://app.test/a/b (parameter q)" {
		t.Errorf("dast location: %q", got)
	}
	f.Kind, f.Resource = "cloud", &res
	if got := opLocation(&f); got != res {
		t.Errorf("cloud location: %q", got)
	}
	f.Kind, f.Line = "secret", nil
	if got := opLocation(&f); got != "package-lock.json" {
		t.Errorf("no line: %q", got)
	}
	hostile := strings.Repeat("user#6 user:\"alice\" <mention data-id=\"6\" data-type=\"user\"> | ` [x](https://evil.test) \u202e\u200b\n", 60)[:5000]
	f.Title, f.File, f.Asset = hostile, hostile, hostile
	for i := range 30 {
		f.Aliases = append(f.Aliases, "CVE-2024-"+strings.Repeat("9", i+1))
	}
	got := s.opDescription(&f)
	for _, bad := range []string{"user#", `"`, "\u202e", "\u200b", desc, snippet, evidence, resolution, note, "ref.test", "SECRET", "frag"} {
		if strings.Contains(got, bad) {
			t.Errorf("description has %q", bad)
		}
	}
	if len(got) > 8<<10 || strings.Count(got, "\n") != 12 || strings.Count(got, "CVE-2024-9") != 8 {
		t.Errorf("hostile description: %d bytes, %d lines, %d aliases", len(got), strings.Count(got, "\n"), strings.Count(got, "CVE-2024-9"))
	}
}

// TestOpMsg: the token is hidden before the 2000-rune cut, so a token the cut splits leaves no part of itself (the
// bearer value before it shrinks to a few runes, so the cut's end lands inside the 300 shown).
func TestOpMsg(t *testing.T) {
	tok := "opapi-" + randHex(32)
	s := &Service{OpenProject: OpenProject{Token: tok}}
	m := "Bearer " + strings.Repeat("a", 1982) + " " + tok + " after"
	if i := strings.Index(m, tok); i >= 2000 || i+len(tok) <= 2000 {
		t.Fatalf("the token is at %d..%d, want it across rune 2000", i, i+len(tok))
	}
	got := s.opMsg(m)
	if strings.Contains(got, tok[:8]) || utf8.RuneCountInString(got) > 300 {
		t.Errorf("opMsg = %q, want no part of the token", got)
	}
}

// TestOpAnswerCaps: an answer over jsonstream's item cap is refused as openproject_error before it is built, a normal
// one is still found, and opProjects keeps the 100 a page it asks for, so its 500 max holds.
func TestOpAnswerCaps(t *testing.T) {
	flood := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v3/projects":
			w.Write([]byte(`{"total":1000,"_embedded":{"elements":[` + strings.TrimSuffix(strings.Repeat(`{"_type":"Project","id":9,"identifier":"p","name":"p"},`, 200), ",") + `]}}`))
		case flood:
			w.Write([]byte(`{"_embedded":{"elements":[` + strings.TrimSuffix(strings.Repeat("{},", 2*jsonstream.MaxItems), ",") + `]}}`))
		default:
			w.Write([]byte(`{"_embedded":{"elements":[{"id":3,"subject":"` + opMarker(7) + ` x"}]}}`))
		}
	}))
	t.Cleanup(srv.Close)
	s := &Service{OpenProject: OpenProject{URL: srv.URL, Token: "t", client: srv.Client()}}
	if wp, err := s.opFind(context.Background(), 7); err != nil || wp == nil || wp.ID != 3 {
		t.Errorf("normal answer: %+v %v", wp, err)
	}
	flood = true
	if wp, err := s.opFind(context.Background(), 7); func() bool { c, _ := s.opClass(err); return wp != nil || c != "openproject_error" }() {
		t.Errorf("%d items: %+v %v", 2*jsonstream.MaxItems, wp, err)
	}
	if ps, err := s.opProjects(context.Background()); err != nil || len(ps) != 500 {
		t.Errorf("projects: %d %v", len(ps), err)
	}
}
