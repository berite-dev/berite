package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The allow-list: only an exact scheme+host+port match after normalising passes; every spelling trick that
// could name another host, or the same host in a way the list does not, is refused.
func TestCheckTarget(t *testing.T) {
	allowed, err := ParseTargets(" http://Juice-Shop:3000 , https://app.example.test., http://172.31.250.1:18099,http://[::1]:8080,https://xn--bcher-kva.example")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"http://juice-shop:3000", "https://app.example.test:443", "http://172.31.250.1:18099", "http://[::1]:8080",
		"https://xn--bcher-kva.example:443"}; !slices.Equal(allowed, want) {
		t.Fatalf("ParseTargets: %q, want %q", allowed, want)
	}
	for _, c := range []struct{ in, want string }{ // want "" = rejected
		{"http://juice-shop:3000", "http://juice-shop:3000/"},
		{"http://juice-shop:3000/#/login", ""},                                           // fragment
		{"HTTP://JUICE-SHOP:3000/rest/products", "http://juice-shop:3000/rest/products"}, // case
		{"http://juice-shop.:3000/", "http://juice-shop:3000/"},                          // trailing dot = same host
		{"http://juice-shop:03000/", "http://juice-shop:3000/"},                          // leading zero in the port
		{"https://app.example.test", "https://app.example.test:443/"},                    // default port
		{"https://app.example.test:443/a/b", "https://app.example.test:443/a/b"},
		{"https://app.example.test:8443/", ""},                                   // other port
		{"http://app.example.test/", ""},                                         // other scheme
		{"http://juice-shop:3001/", ""},                                          // other port
		{"https://juice-shop:3000/", ""},                                         // other scheme
		{"http://juice-shop/", ""},                                               // default port is 80, not 3000
		{"http://juice-shop..:3000/", ""},                                        // two dots
		{"http://juice-shop.evil.test:3000/", ""},                                // suffix
		{"http://evil.test/juice-shop:3000/", ""},                                // host in the path
		{"http://juice-shop:3000@evil.test/", ""},                                // userinfo: the real host is evil.test
		{"http://evil.test@juice-shop:3000/", ""},                                // userinfo on the allowed host
		{"http://user:pw@juice-shop:3000/", ""},                                  // credentials
		{"http://juice-shop:3000\\@evil.test/", ""},                              // backslash (browsers read it as a path separator)
		{"http://juice-shop%2eevil.test:3000/", ""},                              // escaped dot
		{"http://juice-shop:3000/?q=1", ""},                                      // query
		{"http://juice shop:3000/", ""},                                          // space
		{" http://juice-shop:3000/", ""},                                         // leading space
		{"http://juice-shop:3000/\n", ""},                                        // control character
		{"http://jüice-shop:3000/", ""},                                          // IDN in Unicode
		{"https://bücher.example/", ""},                                          // IDN: only the xn-- form is accepted …
		{"https://xn--bcher-kva.example/", "https://xn--bcher-kva.example:443/"}, // … like this
		{"http://јuice-shop:3000/", ""},                                          // Cyrillic ј homoglyph
		{"http://172.31.250.1:18099/", "http://172.31.250.1:18099/"},
		{"http://2887776769:18099/", ""},                                      // 172.31.250.1 as one decimal number
		{"http://0xac1ffa01:18099/", ""},                                      // … as hex
		{"http://172.31.250.01:18099/", ""},                                   // leading zero (octal in some resolvers)
		{"http://172.31.64001:18099/", ""},                                    // shorthand
		{"http://[::ffff:172.31.250.1]:18099/", "http://172.31.250.1:18099/"}, // IPv4-mapped IPv6 is the same address
		{"http://[::1]:8080/", "http://[::1]:8080/"},
		{"http://[0:0:0:0:0:0:0:1]:8080/x", "http://[::1]:8080/x"},
		{"http://[fe80::1%25eth0]:8080/", ""}, // zone
		{"ftp://juice-shop:3000/", ""},
		{"javascript:alert(1)", ""},
		{"//juice-shop:3000/", ""},
		{"juice-shop:3000", ""},
		{"http://juice-shop:0/", ""},
		{"http://juice-shop:65536/", ""},
		{"http://juice-shop:/", ""},                                              // empty port
		{"http://juice-shop:3000/x,http://juice-shop:3001/,juice-shop:3002", ""}, // a comma: Nuclei's target list
		{"http://juice-shop:3000/%2Chttp:%2F%2Fjuice-shop:3001%2F^", ""},         // … that the canonical form decodes
		{"http://juice-shop:3000/a%2Cb", "http://juice-shop:3000/a%2Cb"},         // an escaped one stays
		{"", ""},
		{"http://" + strings.Repeat("a", 2048) + "/", ""},
	} {
		got, err := CheckTarget(allowed, c.in)
		if got != c.want || (c.want == "") != (err != nil) {
			t.Errorf("%q: %q %v, want %q", c.in, got, err, c.want)
		}
	}
	if _, err := CheckTarget(nil, "http://juice-shop:3000/"); err == nil || err.Error() != "DAST disabled" {
		t.Errorf("empty list: %v, want DAST disabled", err)
	}
	for _, bad := range []string{"http://juice-shop:3000/app", "juice-shop:3000", "http://u@h:1", "http://h/?x", "http://2130706433"} {
		if _, err := ParseTargets(bad); err == nil {
			t.Errorf("ParseTargets(%q) accepted", bad)
		}
	}
	if l, err := ParseTargets(" , "); err != nil || l != nil {
		t.Errorf("blank list: %v %v", l, err)
	}
}

// Parsers on recorded output: ZAP 2.17.0 baseline and Nuclei v3.11.1 (templates v10.5.1) against a Python
// http.server fixture without security headers.
func TestParseDAST(t *testing.T) {
	zapReps := parseFile(t, "testdata/zap-baseline.json", parseZAP)
	nucReps := parseFile(t, "testdata/nuclei.jsonl", parseNuclei)
	if len(zapReps) != 26 || len(nucReps) != 12 {
		t.Fatalf("zap %d reports, nuclei %d: want 26, 12", len(zapReps), len(nucReps))
	}
	csrf := zapReps[0]
	if csrf.ruleID != "10202" || csrf.title != "Absence of Anti-CSRF Tokens" || csrf.severity != "medium" || csrf.method != "GET" ||
		csrf.url != "http://172.31.250.1:18099/" || csrf.evidence != `<form action="/login" method="post">` ||
		!strings.HasPrefix(csrf.description, "No Anti-CSRF tokens were found in a HTML submission form.\n") || strings.Contains(csrf.description, "<p>") ||
		len(csrf.refs) < 2 || !strings.HasPrefix(csrf.refs[0], "https://cheatsheetseries.owasp.org/") || csrf.solution == "" {
		t.Errorf("zap CSRF: %+v", csrf)
	}
	i := slices.IndexFunc(zapReps, func(r dastReport) bool { return r.ruleID == "10020-1" })
	if i < 0 || zapReps[i].param != "x-frame-options" || zapReps[i].severity != "medium" {
		t.Errorf("zap 10020-1: %+v", zapReps[i])
	}
	h := nucReps[0]
	if h.ruleID != "http-missing-security-headers:x-content-type-options" || h.title != "HTTP Missing Security Headers (x-content-type-options)" ||
		h.severity != "info" || h.method != "GET" || h.url != "http://172.31.250.1:18099/" || h.evidence != "" {
		t.Errorf("nuclei header: %+v", h)
	}
	if tech := nucReps[11]; tech.ruleID != "tech-detect:python" || tech.severity != "info" {
		t.Errorf("nuclei tech-detect: %+v", tech)
	}
	// A result without matcher, with a string reference, extracted results and an unknown severity.
	var r []dastReport
	err := parseNuclei(strings.NewReader(`{"template-id":"x-exposed","info":{"name":"X","severity":"unknown","reference":"https://a.test/x"},`+
		`"matched-at":"http://h:1/a","extracted-results":["v1","v2"]}`+"\n"), func(d dastReport) { r = append(r, d) })
	if err != nil || len(r) != 1 || r[0].ruleID != "x-exposed" || r[0].title != "X" || r[0].severity != "info" || r[0].evidence != "v1, v2" ||
		!slices.Equal(r[0].refs, []string{"https://a.test/x"}) || r[0].method != "" {
		t.Errorf("nuclei edge case: %+v %v", r, err)
	}
	if err := parseNuclei(strings.NewReader(`{"template-id":`), func(dastReport) {}); err == nil {
		t.Error("truncated nuclei output accepted")
	}

	// Artemis (deploy/artemis/run.py's lines, recorded against a fixture that answers like vulnerable code).
	art := parseFile(t, "testdata/artemis.jsonl", parseArtemis("artemis"))
	inj := parseFile(t, "testdata/artemis-inject.jsonl", parseArtemis("artemis-inject"))
	if len(art) != 5 || len(inj) != 3 {
		t.Fatalf("artemis %d reports, artemis-inject %d: want 5, 3", len(art), len(inj))
	}
	if g := art[4]; g.scanner != "artemis" || g.ruleID != "vcs:exposed_version_control_folder" || g.title != "Exposed version control folder" ||
		g.severity != "high" || g.url != "http://fixture:8000/.git/config" || g.description != "Found version control system data: git" || g.param != "" {
		t.Errorf("artemis vcs: %+v", g)
	}
	if d := art[0]; d.ruleID != "directory_index:directory_index" || d.severity != "medium" || d.url != "http://fixture:8000/static/css/" ||
		art[3].title != "Exposed SQL dump" {
		t.Errorf("artemis directory index: %+v", d)
	}
	lfi := inj[1]
	if lfi.scanner != "artemis-inject" || lfi.ruleID != "lfi_detector:lfi_vulnerability" || lfi.title != "LFI vulnerability" || lfi.severity != "high" ||
		lfi.param != "name" || lfi.evidence != "/etc/passwd" || !strings.HasPrefix(lfi.url, "http://fixture:8000/file?name=") ||
		!strings.HasPrefix(lfi.description, "It appears that this URL is vulnerable to LFI") {
		t.Errorf("artemis-inject lfi: %+v", lfi)
	}
	if sq := inj[2]; sq.ruleID != "sql_injection_detector:sql_injection:core" || sq.title != "SQL injection" || sq.param != "id" ||
		sq.url != `http://fixture:8000/item?id='"` {
		t.Errorf("artemis-inject sqli: %+v", sq)
	}
	if ci := inj[0]; ci.ruleID != "command_injection_detector:command_injection" || ci.param != "" || !strings.HasPrefix(ci.url, "http://fixture:8000/ping?") {
		t.Errorf("artemis-inject command injection: %+v", ci) // the payload went into many parameters at once
	}
	// A severity Artemis' map lacks is info; a truncated line fails the parse.
	var a []dastReport
	if err := parseArtemis("artemis")(strings.NewReader(`{"module": "m", "type": "t", "severity": "", "url": "http://h:1/"}`+"\n"),
		func(d dastReport) { a = append(a, d) }); err != nil || len(a) != 1 || a[0].severity != "info" || a[0].title != "T" {
		t.Errorf("artemis edge case: %+v %v", a, err)
	}
	// Its reason lists the target's URLs: redacted like evidence.
	key := "AKIA" + strings.Repeat("Q7", 8)
	a = nil
	if err := parseArtemis("artemis")(strings.NewReader(`{"module": "m", "type": "t", "url": "http://h:1/", "reason": "Found: http://h:1/keys/`+key+`/"}`+"\n"),
		func(d dastReport) { a = append(a, d) }); err != nil || len(a) != 1 || a[0].description != "Found: http://h:1/keys/[redacted]/" {
		t.Errorf("artemis reason not redacted: %+v %v", a, err)
	}
	if err := parseArtemis("artemis")(strings.NewReader(`{"module":`), func(dastReport) {}); err == nil {
		t.Error("truncated artemis output accepted")
	}
}

func parseFile(t *testing.T, name string, parse func(io.Reader, func(dastReport)) error) []dastReport {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []dastReport
	if err := parse(f, func(r dastReport) { out = append(out, r) }); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return out
}

// Dedupe: ZAP and Nuclei reporting the same missing header on the same URL template are one finding with two
// sources; ids in paths collapse to {id}; reports on another origin are dropped.
func TestMergeDAST(t *testing.T) {
	reps := append(parseFile(t, "testdata/zap-baseline.json", parseZAP), parseFile(t, "testdata/nuclei.jsonl", parseNuclei)...)
	reps = append(reps, dastReport{scanner: "zap", ruleID: "10202", url: "http://evil.test/", severity: "high"}) // another origin
	got, raw := mergeDAST("http://172.31.250.1:18099", reps)
	if raw != 38 {
		t.Errorf("raw %d, want 38 (26 zap + 12 nuclei, the other origin not counted)", raw)
	}
	both := map[string]bool{}
	for _, f := range got {
		if len(f.sources) == 2 {
			if f.sources[0].scanner != "zap" || f.sources[1].scanner != "nuclei" || f.template != "*" || f.url != "http://172.31.250.1:18099/" {
				t.Errorf("merged: %+v", f)
			}
			both[f.param] = true
		}
		if strings.Contains(f.url, "evil.test") {
			t.Errorf("other origin kept: %+v", f)
		}
	}
	// ZAP reports 10035 (HSTS) only over https, so 7 of Nuclei's 8 missing headers are shared.
	if want := []string{"content-security-policy", "cross-origin-embedder-policy", "cross-origin-opener-policy", "cross-origin-resource-policy",
		"permissions-policy", "x-content-type-options", "x-frame-options"}; !slices.Equal(sortedKeys(both), want) {
		t.Errorf("shared headers %v, want %v", sortedKeys(both), want)
	}
	// A missing header is one finding per origin, whichever pages reported it (ZAP: 5 for CSP); url = the smallest.
	if n := countFunc(got, func(f dastFinding) bool { return f.class == "missing-header:content-security-policy" }); n != 1 {
		t.Errorf("%d CSP findings, want 1 per origin", n)
	}
	csp := got[slices.IndexFunc(got, func(f dastFinding) bool { return f.param == "content-security-policy" })]
	if csp.ruleID != "missing-header:content-security-policy" || csp.severity != "medium" || csp.title != "Content Security Policy (CSP) Header Not Set" ||
		csp.sources[0].id != "10038-1" || csp.sources[1].id != "http-missing-security-headers:content-security-policy" || !slices.IsSorted(csp.refs) {
		t.Errorf("csp: %+v", csp)
	}
	// ZAP alerts are one finding per site and parameter (its 5 example pages rotate between runs).
	var leak []string
	for _, f := range got {
		if f.class == "zap:10036-2" {
			leak = append(leak, f.template)
		}
	}
	if !slices.Equal(leak, []string{"*"}) {
		t.Errorf("10036-2 templates %v", leak)
	}
	t.Logf("%d findings from %d reports", len(got), raw)

	// Artemis and Nuclei reporting one exposed file on one URL are one finding with both sources, under Nuclei's class
	// (its findings keep their keys); the same Artemis check on another URL, or one Nuclei lacks, stays its own.
	art := parseFile(t, "testdata/artemis.jsonl", parseArtemis("artemis"))
	nuc := []dastReport{{scanner: "nuclei", ruleID: "git-config", url: "http://fixture:8000/.git/config", severity: "medium"},
		{scanner: "nuclei", ruleID: "mysql-dump", url: "http://fixture:8000/backup.sql", severity: "medium"}}
	merged, _ := mergeDAST("http://fixture:8000", append(nuc, art...))
	byClass := map[string]dastFinding{}
	for _, f := range merged {
		byClass[f.class] = f
	}
	if g := byClass["nuclei:git-config"]; len(g.sources) != 2 || g.sources[1].scanner != "artemis" || g.sources[1].id != "vcs:exposed_version_control_folder" ||
		g.severity != "high" {
		t.Errorf("git config: %+v", g)
	}
	if d := byClass["nuclei:mysql-dump"]; len(d.sources) != 2 || d.template != "/backup.sql" {
		t.Errorf("sql dump: %+v", d)
	}
	// Nuclei's rule id even when only Artemis saw it, so it doesn't depend on which scanner saw it first.
	if p := byClass["nuclei:htpasswd-detection"]; len(p.sources) != 1 || p.sources[0].scanner != "artemis" || p.ruleID != "htpasswd-detection" {
		t.Errorf("password file without its Nuclei report: %+v", p)
	}
	if n := countFunc(merged, func(f dastFinding) bool { return f.class == "artemis:directory_index:directory_index" }); n != 2 {
		t.Errorf("%d directory listings, want 2 (/static/, /static/css/)", n)
	}

	// An SVN folder isn't Nuclei's git-config. Sampled checks key without their parameter: an injection check
	// reports a batch probe ("") or the minimised parameter at random, so both are one finding, parameter kept.
	got, _ = mergeDAST("http://h:80", []dastReport{
		{scanner: "artemis", ruleID: "vcs:exposed_version_control_folder", url: "http://h/.svn/wc.db"},
		{scanner: "artemis-inject", ruleID: "sql_injection_detector:sql_injection:core", url: "http://h/item?id='\"&a='\"", param: ""},
		{scanner: "artemis-inject", ruleID: "sql_injection_detector:sql_injection:core", url: "http://h/item?id='\"", param: "id"},
		{scanner: "artemis", ruleID: "directory_index:directory_index", url: "http://h/files/", param: "x"},
	})
	if len(got) != 3 || got[0].class != "artemis:vcs:exposed_version_control_folder" || got[0].ruleID != "vcs:exposed_version_control_folder" ||
		got[1].keyParam != "" || got[1].param != "" || len(got[1].sources) != 1 || got[2].keyParam != "" || got[2].param != "x" {
		t.Errorf("svn, sampled checks: %+v", got)
	}

	// Nuclei's other classes stay per URL template; the stable url pick.
	got, _ = mergeDAST("http://h:80", []dastReport{
		{scanner: "nuclei", ruleID: "x", url: "http://h/api/Users/13", severity: "low"},
		{scanner: "nuclei", ruleID: "x", url: "http://H:80/api/Users/12", severity: "medium", method: "POST"},
		{scanner: "nuclei", ruleID: "x", url: "http://h/api/Users/550e8400-e29b-41d4-a716-446655440000"},
		{scanner: "nuclei", ruleID: "x", url: "http://h/api/Users/me"},
		{scanner: "nuclei", ruleID: "x", url: "http://h/api/Users/12", param: "q"},
		{scanner: "nuclei", ruleID: "x", url: "http://h/" + strings.Repeat("é", 2000)},
	})
	if len(got) != 4 || got[0].template != "/api/Users/{id}" || got[0].url != "http://H:80/api/Users/12" || got[0].method != "POST" ||
		got[0].severity != "medium" || got[1].template != "/api/Users/me" || got[2].param != "q" ||
		len(got[3].url) > maxURL || !utf8.ValidString(got[3].url) {
		t.Errorf("templates: %+v", got)
	}
}

func sortedKeys(m map[string]bool) []string {
	var k []string
	for s := range m {
		k = append(k, s)
	}
	slices.Sort(k)
	return k
}

func countFunc[T any](s []T, f func(T) bool) (n int) {
	for _, v := range s {
		if f(v) {
			n++
		}
	}
	return n
}

func TestRedact(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxIn0." + "c2lnbmF0dXJl"
	in := "Set-Cookie: token=" + jwt + "; Path=/\nAuthorization: Bearer abc.def\npassword=hunter2&x=1 " +
		`"apiKey": "k-123" session_id=` + strings.Repeat("Ab9", 12) + " ok\x00"
	got := redact(in)
	for _, leak := range []string{jwt, "abc.def", "hunter2", "k-123", strings.Repeat("Ab9", 12), "\x00"} {
		if strings.Contains(got, leak) {
			t.Errorf("redact left %q in %q", leak, got)
		}
	}
	if !strings.Contains(got, "Set-Cookie: [redacted]") || !strings.Contains(got, "x=1") || !strings.Contains(got, " ok") {
		t.Errorf("redact: %q", got)
	}
	if got := redact(`<form action="/login" method="post">`); got != `<form action="/login" method="post">` {
		t.Errorf("harmless evidence changed: %q", got)
	}
	pw := strings.Repeat("q7", 6)
	for in, want := range map[string]string{ // curl/wget user:password flags; the user stays
		"curl -fsSL -u deploy:" + pw + " https://h.invalid/":   "curl -fsSL -u deploy:[redacted] https://h.invalid/",
		"curl -udeploy:" + pw:                                  "curl -udeploy:[redacted]",
		"curl --user 'deploy:" + pw + "' x":                    "curl --user 'deploy:[redacted]' x",
		"curl --proxy-user=p:" + pw:                            "curl --proxy-user=p:[redacted]",
		"curl -sSu deploy:" + pw + " x":                        "curl -sSu deploy:[redacted] x",
		"curl -u :" + pw + " x":                                "curl -u :[redacted] x",
		"wget --http-password " + pw + " x":                    "wget --http-password [redacted] x",
		"sort -u list.txt && curl --user-agent a:b https://x/": "sort -u list.txt && curl --user-agent a:b https://x/",
	} {
		if got := redact(in); got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
	long := redact(strings.Repeat("é ", 400))
	if utf8.RuneCountInString(long) != maxEvidence || !strings.HasSuffix(long, "…") || !utf8.ValidString(long) {
		t.Errorf("long evidence: %d characters", utf8.RuneCountInString(long))
	}
}

// The DAST guard: stamp age, then dast/metadata.json naming this build's release, at least as
// many templates as dbupdate counted and the add-on with its pinned sha256. Missing/empty/partial/stale all fail.
func TestCheckDAST(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	os.WriteFile(filepath.Join(dir, "updated"), []byte(now.Format(time.RFC3339)), 0o600)
	for _, c := range []struct {
		name         string
		setup        func()
		class, cause string
	}{
		{"missing", func() {}, "vulndb_missing", "DAST data missing"},
		{"ok", func() { fakeDAST(t, dir, minTemplates, minTemplates, nucleiTemplatesRelease, true) }, "ok", ""},
		{"empty templates", func() { fakeDAST(t, dir, 0, 14104, nucleiTemplatesRelease, true) }, "vulndb_missing", "incomplete: 0 of 14104"},
		{"partial templates", func() { fakeDAST(t, dir, 6000, 6001, nucleiTemplatesRelease, true) }, "vulndb_missing", "incomplete: 6000 of 6001"},
		{"too few for any release", func() { fakeDAST(t, dir, 10, 10, nucleiTemplatesRelease, true) }, "vulndb_missing", "incomplete: 10 of 5000"},
		{"no add-on", func() { fakeDAST(t, dir, minTemplates, 0, nucleiTemplatesRelease, false) }, "vulndb_missing", "missing"},
		{"damaged add-on", func() {
			fakeDAST(t, dir, minTemplates, 0, nucleiTemplatesRelease, true)
			os.WriteFile(filepath.Join(dir, "dast", "zap-addons", zapAddon), []byte("x"), 0o644)
		}, "vulndb_missing", "does not match its pinned sha256"},
		{"older release", func() { fakeDAST(t, dir, minTemplates, 0, "v10.0.0", true) }, "vulndb_stale", "this build pins " + nucleiTemplatesRelease},
		{"not pruned (from an older dbupdate)", func() {
			fakeDAST(t, dir, minTemplates, 0, nucleiTemplatesRelease, true)
			os.WriteFile(filepath.Join(dir, "dast", "metadata.json"), fmt.Appendf(nil, `{"Release":%q,"Digest":"sha256:%s","Templates":%d}`,
				nucleiTemplatesRelease, nucleiTemplatesSHA256, minTemplates), 0o644)
		}, "vulndb_stale", "pruning: false"},
		{"template edited after dbupdate", func() {
			fakeDAST(t, dir, minTemplates, 0, nucleiTemplatesRelease, true)
			os.WriteFile(filepath.Join(dir, "dast", "nuclei-templates", "http", "t7.yaml"), []byte("method: POST"), 0o644)
		}, "vulndb_missing", "do not match the digest"},
		{"symlink added", func() {
			fakeDAST(t, dir, minTemplates, 0, nucleiTemplatesRelease, true)
			os.Symlink("/etc", filepath.Join(dir, "dast", "nuclei-templates", "x"))
		}, "vulndb_missing", "not a regular file"},
		{"no metadata", func() {
			fakeDAST(t, dir, minTemplates, 0, nucleiTemplatesRelease, true)
			os.Remove(filepath.Join(dir, "dast", "metadata.json"))
		}, "vulndb_missing", "missing"},
		{"stale stamp", func() {
			fakeDAST(t, dir, minTemplates, 0, nucleiTemplatesRelease, true)
			os.WriteFile(filepath.Join(dir, "updated"), []byte(now.Add(-49*time.Hour).Format(time.RFC3339)), 0o600)
		}, "vulndb_stale", "old"},
	} {
		c.setup()
		err := CheckDAST(dir, 48*time.Hour, now, false)
		var ce *classErr
		got := "ok"
		if errors.As(err, &ce) {
			got = ce.class
		} else if err != nil {
			got = "unclassified"
		}
		if got != c.class || (err != nil && !strings.Contains(err.Error(), c.cause)) {
			t.Errorf("%s: %s %v, want %s %q", c.name, got, err, c.class, c.cause)
		}
	}
}

// fakeDAST replaces dir/dast with n template files (.yaml), metadata naming release and count (0 = no count) and,
// with addon, an add-on file whose sha256 becomes the pin for this test.
func fakeDAST(t *testing.T, dir string, n, count int, release string, addon bool) {
	t.Helper()
	dast := filepath.Join(dir, "dast")
	os.RemoveAll(dast)
	tpl := filepath.Join(dast, "nuclei-templates", "http")
	if err := os.MkdirAll(tpl, 0o755); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dast, "zap-addons"), 0o755)
	os.WriteFile(filepath.Join(tpl, "README.md"), nil, 0o644)
	for i := range n {
		os.WriteFile(filepath.Join(tpl, fmt.Sprintf("t%d.yaml", i)), nil, 0o644)
	}
	tree, err := treeDigest(filepath.Join(dast, "nuclei-templates"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dast, "metadata.json"), fmt.Appendf(nil, `{"Release":%q,"Digest":"sha256:%s","Templates":%d,"Tree":%q}`,
		release, nucleiTemplatesSHA256, count, tree), 0o644)
	if addon {
		b := []byte("PK fake add-on")
		sum := sha256.Sum256(b)
		pin := zapAddonSHA256
		zapAddonSHA256 = hex.EncodeToString(sum[:])
		t.Cleanup(func() { zapAddonSHA256 = pin })
		os.WriteFile(filepath.Join(dast, "zap-addons", zapAddon), b, 0o644)
	}
}

// Detection-only pruning: what dbupdate deletes, and that text in info, matchers and extractors
// (what to look for, never sent) keeps a template.
func TestAttacks(t *testing.T) {
	head := "id: x\ninfo:\n  name: X\n  description: finds /etc/passwd, password= and https://oast.me\n  tags: tech,exposure\n"
	get := "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/status\"\n"
	for _, c := range []struct {
		name, tpl string
		want      bool
	}{
		{"plain detection", head + get, false},
		{"matchers and extractors quote payloads", head + get + "    matchers:\n    - type: word\n      words:\n        - \"sleep(5)\"\n        - \"password=\"\n" +
			"    extractors:\n      - type: regex\n        regex:\n          - \"https://interact.sh/[a-z]+\"\n", false},
		{"HEAD and OPTIONS", head + "http:\n  - method: HEAD\n    path: [\"{{BaseURL}}\"]\n  - raw:\n      - |\n        OPTIONS / HTTP/1.1\n        Host: {{Hostname}}\n", false},
		{"intrusive tag under metadata", "id: CVE-2026-1890\ninfo:\n  name: X\n  metadata:\n    tags: cve,wordpress,intrusive\n" + get, true},
		{"attack tag at the top", strings.Replace(head, "tech,exposure", "exposure,sqli", 1) + get, true},
		{"POST", head + strings.Replace(get, "GET", "post", 1), true},
		{"raw PUT", head + "http:\n  - raw:\n      - |+\n        PUT /x HTTP/1.1\n        Host: {{Hostname}}\n", true},
		{"PURGE", head + strings.Replace(get, "GET", "PURGE", 1), true},
		{"third-party API", head + strings.Replace(get, "{{BaseURL}}/status", "https://api.slack.com/api/auth.test", 1), true},
		{"raw Host header", head + "http:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: login.microsoftonline.com\n", true},
		{"traversal", head + strings.Replace(get, "/status", "/?f=../../../../etc/passwd", 1), true},
		{"callback host", head + strings.Replace(get, "/status", "/render?url=oast.live", 1), true},
		{"interactsh", head + strings.Replace(get, "/status", "/?u={{interactsh-url}}", 1), true},
		{"command", head + strings.Replace(get, "/status", "/?c=$(id)", 1), true},
		{"login", head + strings.Replace(get, "/status", "/login?user=admin&password=admin", 1), true},
		{"payload file", head + get + "    payloads:\n      p: helpers/payloads/command-injection.txt\n", true},
		{"other port", head + strings.Replace(get, "{{BaseURL}}", "{{BaseURL}}:9091", 1), true},
		{"other port in a raw request", head + "http:\n  - raw:\n      - |\n        @Host: http://{{Host}}:8081\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n", true},
		{"plain range", head + "http:\n  - raw:\n      - |\n        GET /dump.sql HTTP/1.1\n        Host: {{Hostname}}\n        Range: bytes=0-3000\n", false},
		{"crafted range", head + "http:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n        Range: bytes=-10000,-9223372036854765808\n", true},
		{"placeholder", head + strings.Replace(get, "/status", "/?format=a%23_CONTACTMETA%7Bx%7Da", 1), true},
		{"made-up key", head + "http:\n  - raw:\n      - |\n        GET /validate HTTP/1.1\n        Host: {{Hostname}}\n        X-Vendor-Key: {{probe}}\n", true},
		{"export made on demand", head + strings.Replace(get, "/status", "/api/v1/database/export", 1), true},
		{"copies a password", strings.Replace(head, "id: x", "id: CVE-2026-107659", 1) + get, true},
		{"longer id", strings.Replace(head, "id: x", "id: CVE-2026-1076590", 1) + get, false},
	} {
		if got := attacks([]byte(c.tpl)); got != c.want {
			t.Errorf("%s: attacks = %v\n%s", c.name, got, requestText(c.tpl))
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "keep.yaml"), []byte(head+get), 0o644)
	os.WriteFile(filepath.Join(dir, "drop.yaml"), []byte(head+strings.Replace(get, "GET", "DELETE", 1)), 0o644)
	os.WriteFile(filepath.Join(dir, "notes.md"), []byte("method: POST"), 0o644)
	if n, err := pruneTemplates(dir, t.TempDir()); n != 1 || err != nil {
		t.Errorf("pruned %d, %v", n, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 2 {
		t.Errorf("left %v", left)
	}
}

// What dbupdate keeps for an active run: attack templates that stay on the target and don't stop or wipe it. The rest of
// what it takes out of the detection templates is deleted.
func TestActiveTemplate(t *testing.T) {
	head := "id: x\ninfo:\n  name: X\n  description: see https://vendor.test/advisory\n  tags: cve,lfi\n"
	get := "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/?f=../../../../etc/passwd\"\n"
	path := func(p string) string { return head + strings.Replace(get, "/?f=../../../../etc/passwd", p, 1) }
	for _, c := range []struct {
		name, tpl string
		want      bool
	}{
		{"path traversal", head + get, true},
		{"POST", head + strings.Replace(get, "GET", "POST", 1), true},
		{"the target's own URL as a value", path("/?next={{RootURL}}&enc=https%3A%2F%2F{{Hostname}}"), true},
		{"file and php URLs", path("/?a=file:///etc/passwd&b=php://filter/x"), true},
		{"private address", path("/?ip=127.0.0.1&gw=10.0.0.1&any=0.0.0.0"), true},
		{"dos tag", strings.Replace(head, "lfi", "dos", 1) + get, false},
		{"intrusive tag under metadata", strings.Replace(head, "  tags:", "  metadata:\n    tags: intrusive\n  tags:", 1) + get, false},
		{"default login", strings.Replace(head, "lfi", "default-login", 1) + get, false},
		{"network protocol", head + strings.Replace(get, "http:", "tcp:", 1), false},
		{"code next to http", head + get + "code:\n  - engine: [sh]\n", false},
		{"fuzzing", head + get + "    fuzzing:\n      - part: query\n", false},
		{"other port", head + strings.Replace(get, "{{BaseURL}}", "http://{{Host}}:8080", 1), false},
		{"literal host", path("/?u=http://example.com/x"), false},
		{"encoded host", path("/?x=%22https%3A%2F%2Fexample.com"), false},
		{"twice encoded host", path("/?x=http%253A%252F%252Fexample.com"), false},
		{"other scheme", path("/?x=ldap://example.com/o"), false},
		{"public address", path("/?ip=8.8.8.8"), false},
		{"callback", path("/?u={{interactsh-url}}"), false},
		{"deletes files", path("/?c=;rm+-rf+/tmp/x"), false},
		{"drops a table", path("/?q=1;DROP TABLE users"), false},
	} {
		if got := activeTemplate([]byte(c.tpl)); got != c.want {
			t.Errorf("%s: activeTemplate = %v\n%s", c.name, got, c.tpl)
		}
	}

	dir, active := t.TempDir(), t.TempDir()
	os.Mkdir(filepath.Join(dir, "http"), 0o755)
	os.WriteFile(filepath.Join(dir, "http", "detect.yaml"), []byte("id: x\ninfo:\n  tags: tech\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}\"]\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "http", "attack.yaml"), []byte(head+get), 0o644)
	os.WriteFile(filepath.Join(dir, "http", "dos.yaml"), []byte(strings.Replace(head, "lfi", "dos", 1)+get), 0o644)
	if n, err := pruneTemplates(dir, active); n != 2 || err != nil {
		t.Errorf("pruned %d, %v", n, err)
	}
	for d, want := range map[string]string{dir: "detect.yaml", active: "attack.yaml"} {
		if got, _ := filepath.Glob(filepath.Join(d, "http", "*")); len(got) != 1 || filepath.Base(got[0]) != want {
			t.Errorf("%v, want only %s", got, want)
		}
	}
}

// An active scan needs the attack templates as dbupdate recorded them; any other scan runs without them, so data an
// older dbupdate wrote still serves it.
func TestCheckDASTActive(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	os.WriteFile(filepath.Join(dir, "updated"), []byte(now.UTC().Format(time.RFC3339)), 0o600)
	fakeDAST(t, dir, minTemplates, 0, nucleiTemplatesRelease, true)
	check := func(name string, active bool, class, cause string) {
		t.Helper()
		err := CheckDAST(dir, time.Hour, now, active)
		var ce *classErr
		if class == "" && err != nil || class != "" && (!errors.As(err, &ce) || ce.class != class || !strings.Contains(err.Error(), cause)) {
			t.Errorf("%s: %v, want %q %q", name, err, class, cause)
		}
	}
	check("older data, detect", false, "", "")
	check("older data, active", true, "vulndb_stale", "no attack templates")

	dast := filepath.Join(dir, "dast")
	os.MkdirAll(filepath.Join(dast, "nuclei-active"), 0o755)
	tpl := filepath.Join(dast, "nuclei-active", "a.yaml")
	os.WriteFile(tpl, []byte("id: a"), 0o644)
	var meta dastMeta
	b, _ := os.ReadFile(filepath.Join(dast, "metadata.json"))
	json.Unmarshal(b, &meta)
	meta.Active = 1
	meta.ActiveTree, _ = treeDigest(filepath.Join(dast, "nuclei-active"))
	b, _ = json.Marshal(meta)
	os.WriteFile(filepath.Join(dast, "metadata.json"), b, 0o644)
	check("active", true, "", "")
	os.WriteFile(tpl, []byte("id: b"), 0o644)
	check("attack template edited after dbupdate", true, "vulndb_missing", "attack templates do not match")
}

// An attack's path holds its payload, often random and not always a valid URL: every report of one template on the
// site is one finding, and none is dropped.
func TestParseNucleiActive(t *testing.T) {
	line := func(path string) string {
		return `{"template-id":"generic-lfi","info":{"name":"LFI","severity":"high"},"matched-at":"http://app:8080` + path + `"}` + "\n"
	}
	var reps []dastReport
	if err := parseNucleiActive(strings.NewReader(line("/.%%32%65/etc/passwd")+line("/a7f3/etc/passwd%")+line("/a%2Fb?x=1 2")),
		func(r dastReport) { reps = append(reps, r) }); err != nil || len(reps) != 3 {
		t.Fatalf("%d reports, %v", len(reps), err)
	}
	if got := reps[0].url + " " + reps[2].url; got != "http://app:8080/.%25%32%65/etc/passwd http://app:8080/a%2Fb?x=1%202" {
		t.Errorf("urls %s", got)
	}
	found, raw := mergeDAST("http://app:8080", reps)
	if raw != 3 || len(found) != 1 || found[0].template != "*" || found[0].class != "nuclei-active:generic-lfi" ||
		len(found[0].sources) != 1 || found[0].sources[0].scanner != "nuclei-active" {
		t.Errorf("raw %d, %+v", raw, found)
	}
}

// One hole that reads any file, hit by 26 templates for products that aren't there (recorded from the real active run
// against a small app that opens ?file=), is one finding. A template that hit on its own path stays as it is, and so do
// two that share a parameter: they can be two real products.
func TestActiveFileRead(t *testing.T) {
	const origin = "http://app:8080"
	reps := parseFile(t, "testdata/nuclei-active-file.jsonl", parseNucleiActive)
	line := func(id, path string) dastReport {
		return dastReport{scanner: nucleiActive.name, ruleID: id, title: id, severity: "critical", url: origin + path, site: true}
	}
	own := []dastReport{line("CVE-1", "/shop.php?id=1'"), line("CVE-2", "/a.php?tpl=../../etc/passwd"), line("CVE-3", "/b.php?tpl=/etc/passwd"),
		line("CVE-4", "/x.php?img=../etc/passwd"), line("CVE-5", "/x.php?img=/etc/passwd"), line("CVE-6", "/x.php?img=%2Fetc%2Fpasswd"),
		{scanner: "nuclei", ruleID: "d", url: origin + "/c.php?tpl=/etc/passwd"}}
	found, raw := mergeDAST(origin, append(reps, own...))
	if raw != 26+len(own) || len(found) != 1+len(own) {
		t.Fatalf("raw %d, %d findings, want %d and %d", raw, len(found), 26+len(own), 1+len(own))
	}
	f := found[0]
	if f.ruleID != "file-read" || f.class != "nuclei-active:file-read" || f.template != "*" || f.keyParam != "file" || f.param != "file" || f.severity != "high" ||
		f.title != `Any file can be read through the parameter "file"` || len(f.sources) != 1 || f.sources[0].scanner != nucleiActive.name ||
		!strings.Contains(f.description, "on 26 different paths") || !strings.Contains(f.description, "CVE-2018-16299, ") || !strings.Contains(f.description, "xerox-efi-lfi") {
		t.Errorf("the hole: %+v", f)
	}
	for i, f := range found[1:] {
		if f.ruleID != own[i].ruleID || f.title != own[i].title || f.severity != own[i].severity {
			t.Errorf("%s changed: %+v", own[i].ruleID, f)
		}
	}
	// the finding stays the same one whatever templates hit it next time
	again, _ := mergeDAST(origin, parseFile(t, "testdata/nuclei-active-file.jsonl", parseNucleiActive)[5:12])
	if len(again) != 1 || again[0].class != f.class || again[0].template != f.template || again[0].keyParam != f.keyParam {
		t.Errorf("a later run with fewer hits: %+v", again)
	}
}

// A Nuclei run counts only with a final stats line at 100 % and errors for at most a tenth of its requests: the two
// recorded lines are a run against a healthy local target and one against that target stopped.
func TestNucleiDone(t *testing.T) {
	stats := func(p string) string {
		return `{"duration":"0:04:21","errors":"3","hosts":"1","matched":"19","percent":"` + p + `","requests":"8718","templates":"4560","total":"15522"}`
	}
	for in, want := range map[string]string{
		"WARNING: sonic/ast …\n" + stats("0") + "\n" + stats("100") + "\n": "",
		stats("100") + "\n" + stats("56") + "\n":                           "scanner_incomplete",
		"[WRN] host unresponsive\n":                                        "scanner_incomplete",
		`{"duration":"0:00:42","errors":"34","hosts":"1","matched":"12","percent":"100","requests":"6615","rps":"157","templates":"4643","total":"6600"}`: "",
		// seen on Berite 0.16.0 itself: a finished run with more requests than Nuclei estimated
		`{"duration":"0:01:48","errors":"6","hosts":"1","matched":"0","percent":"101","requests":"6983","rps":"64","templates":"3679","total":"6908"}`:      "",
		`{"duration":"0:00:42","errors":"10131","hosts":"1","matched":"0","percent":"100","requests":"6615","rps":"156","templates":"4643","total":"6600"}`: "scanner_incomplete",
	} {
		err := nucleiDone(in)
		var ce *classErr
		if want == "" && err != nil || want != "" && (!errors.As(err, &ce) || ce.class != want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
}

// artemisDone accepts only a stats line with tasks and no crashed task, error result or unanswered request; run.py
// prints it last. Some crashed tasks or error results are "cut", with the modules it names; none finished is a failure.
func TestArtemisDone(t *testing.T) {
	stats := func(tasks, crashed, errors int) string {
		return fmt.Sprintf(`{"tasks": %d, "crashed": %d, "errors": %d, "reports": 5, "requests": 3577, "refused": 2}`,
			tasks, crashed, errors)
	}
	failed := `{"error": {"module": "bruter", "reason": "connection to the target failed"}}` + "\n"
	for in, want := range map[string]string{
		"a log line\n" + stats(6, 0, 0) + "\n": "",
		stats(6, 1, 0):                         "cut",
		failed + stats(6, 0, 1) + "\n":         "cut bruter",
		failed + failed + stats(6, 2, 2):       "cut bruter",
		stats(3, 3, 0):                         "scanner_incomplete", // no check finished
		failed + stats(3, 1, 3):                "scanner_incomplete",
		`{"tasks": 6, "crashed": 1, "errors": 0, "reports": 0, "requests": 40, "refused": 0, "unreached": 5}`: "scanner_incomplete", // crashed, and the target went down
		stats(0, 0, 0): "scanner_incomplete", // nothing ran
		`{"tasks": 6, "crashed": 0, "errors": 0, "reports": 0, "requests": 40, "refused": 0, "unreached": 5}`: "scanner_incomplete", // the target went down
		`{"tasks": 6, "crashed": 0, "errors": 0, "reports": 0, "requests": 40, "refused": 0, "unreached": 4}`: "",                   // one refused now and then
		`{"tasks": 6, "crashed": 0, "errors": 0, "reports": 0, "requests": 0, "refused": 0}`:                  "scanner_incomplete", // nothing sent
		`{"failed": "postgres exited 1: …"}`: "scanner_incomplete",
		"":                                   "scanner_incomplete",
	} {
		err := artemisDone(in)
		got := ""
		if ce := (*classErr)(nil); errors.As(err, &ce) {
			got = ce.class
		} else if cut := (*artemisCut)(nil); errors.As(err, &cut) {
			got = strings.TrimSpace("cut " + strings.Join(cut.checks, " "))
		}
		if got != want {
			t.Errorf("%q: %v (%q), want %q", in, err, got, want)
		}
		if strings.HasPrefix(in, failed) && !strings.Contains(fmt.Sprint(err), "connection to the target failed") {
			t.Errorf("%v: the error result's reason is missing", err)
		}
	}
}

// BERITE_DAST_ARTEMIS sets what a new dast scan records (and so runs); the worker refuses a recorded Artemis run its
// own setting does not allow before it sends any request.
func TestDASTArtemisMode(t *testing.T) {
	for mode, want := range map[string]string{"": "zap,nuclei", "off": "zap,nuclei", "detect": "zap,nuclei,artemis",
		"inject": "zap,nuclei,artemis,artemis-inject"} {
		if got := (&Service{DASTArtemis: mode}).dastNames(); got != want {
			t.Errorf("%q: %q, want %q", mode, got, want)
		}
	}
	for _, c := range []struct {
		mode, names string
		refused     bool
	}{
		{"off", "zap,nuclei,artemis", true},
		{"", "zap,nuclei,artemis", true},
		{"detect", "zap,nuclei,artemis,artemis-inject", true},
		{"detect", "zap,nuclei,artemis", false},
		{"inject", "zap,nuclei,artemis,artemis-inject", false},
		{"off", "zap,nuclei", false},
	} {
		// VulnDB is empty, so a scan that passes the check fails right after it, at the DAST data guard.
		s := &Service{DASTTargets: []string{"http://app:8080"}, DASTArtemis: c.mode}
		err := s.runDAST(context.Background(), 1, "http://app:8080/", c.names)
		var ce *classErr
		if refused := errors.As(err, &ce) && ce.class == "dast_artemis"; refused != c.refused || err == nil {
			t.Errorf("%q running %s: %v, want refused %t", c.mode, c.names, err, c.refused)
		}
	}
}

// Same for BERITE_DAST_NUCLEI and the active run, which comes last whatever Artemis runs are on.
func TestDASTNucleiMode(t *testing.T) {
	for _, c := range []struct{ nuclei, artemis, want string }{
		{"", "", "zap,nuclei"}, {"detect", "off", "zap,nuclei"}, {"active", "off", "zap,nuclei,nuclei-active"},
		{"active", "inject", "zap,nuclei,artemis,artemis-inject,nuclei-active"},
	} {
		if got := (&Service{DASTNuclei: c.nuclei, DASTArtemis: c.artemis}).dastNames(); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
	for _, c := range []struct {
		mode, names string
		refused     bool
	}{
		{"", "zap,nuclei,nuclei-active", true},
		{"detect", "zap,nuclei,nuclei-active", true},
		{"active", "zap,nuclei,nuclei-active", false},
		{"active", "zap,nuclei", false},
	} {
		s := &Service{DASTTargets: []string{"http://app:8080"}, DASTNuclei: c.mode}
		err := s.runDAST(context.Background(), 1, "http://app:8080/", c.names)
		var ce *classErr
		if refused := errors.As(err, &ce) && ce.class == "dast_nuclei"; refused != c.refused || err == nil {
			t.Errorf("%q running %s: %v, want refused %t", c.mode, c.names, err, c.refused)
		}
	}
}

// More than maxDASTOutput bytes from a scanner fail the scan; exactly that many parse.
func TestCapped(t *testing.T) {
	drain := func(r io.Reader, _ func(dastReport)) error { _, err := io.Copy(io.Discard, r); return err }
	if err := capped(drain, nil)(bytes.NewReader(make([]byte, maxDASTOutput))); err != nil {
		t.Errorf("at the cap: %v", err)
	}
	var ce *classErr
	if err := capped(drain, nil)(bytes.NewReader(make([]byte, maxDASTOutput+1))); !errors.As(err, &ce) || ce.class != "scanner_failed" {
		t.Errorf("over the cap: %v", err)
	}
}

// TestStopAtFirstMatch: a stop-at-first-match template's report is one finding per site, whichever path
// answered first, so swagger.json one scan and swagger.yaml the next is the same finding.
func TestStopAtFirstMatch(t *testing.T) {
	if !stopFirst.MatchString("http:\n  - method: GET\n    stop-at-first-match: true\n") || stopFirst.MatchString("stop-at-first-match: false\n") {
		t.Fatal("stopFirst")
	}
	key := func(path string) string {
		found, _ := mergeDAST("http://h:8000", []dastReport{{scanner: "nuclei", ruleID: "swagger-api", url: "http://h:8000" + path, site: true}})
		return found[0].template
	}
	if a, b := key("/swagger.json"), key("/api/swagger.yaml"); a != "*" || a != b {
		t.Errorf("templates %q, %q, want * for both", a, b)
	}
	var got []dastReport
	parseNuclei(strings.NewReader(`{"template-id":"swagger-api","template-path":"/templates/x.yaml","matched-at":"http://h:8000//api-docs"}`),
		func(r dastReport) { got = append(got, r) })
	if len(got) != 1 || got[0].url != "http://h:8000/api-docs" || got[0].tpl != "/templates/x.yaml" {
		t.Errorf("parseNuclei: %+v", got)
	}
}

// Nuclei's ssl templates report host:port, no scheme (real berite-nuclei 3.11.1 output against a local self-signed
// server): read as https on that port, so they stay on the target's origin instead of being dropped.
func TestNucleiSSLResults(t *testing.T) {
	found, _ := mergeDAST("https://tls-target:443", parseFile(t, "testdata/nuclei-ssl.jsonl", parseNuclei))
	var got []string
	for _, f := range found {
		got = append(got, f.ruleID+" "+f.url)
	}
	slices.Sort(got)
	if want := []string{"self-signed-ssl https://tls-target:443/", "tls-version https://tls-target:443/"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The ZAP wrapper gets the API-supplied target, so it must not run under BusyBox ash.
func TestZAPWrapperShell(t *testing.T) {
	if zap.cmd[0] != "bash" {
		t.Fatalf("zap.cmd[0] = %q, want bash", zap.cmd[0])
	}
}

// A report's 5 MB evidence (one long HTML tag) is cut before redaction: mergeDAST allocates a few MiB, not
// redaction's many copies of it.
func TestMergeDASTEvidenceCap(t *testing.T) {
	ev := "<div data-x=\"" + strings.Repeat("a", 5<<20) + "\"> password=hunter2"
	reps := []dastReport{{scanner: "zap", ruleID: "10096", title: "t", severity: "low", url: "http://t.test:80/", evidence: ev}}
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	before := m.TotalAlloc
	out, _ := mergeDAST("http://t.test:80", reps)
	runtime.ReadMemStats(&m)
	t.Logf("%.2f MiB allocated", float64(m.TotalAlloc-before)/(1<<20))
	if len(out) != 1 || len(out[0].evidence) > maxEvidence || m.TotalAlloc-before > 4<<20 {
		t.Errorf("%d findings, evidence %d bytes, %.1f MiB allocated", len(out), len(out[0].evidence), float64(m.TotalAlloc-before)/(1<<20))
	}
}
