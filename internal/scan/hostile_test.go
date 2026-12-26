package scan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeSecret is a random hex string made at run time, so no secret-looking value is committed.
func fakeSecret(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Inline Trivy and tfsec ignore tokens are found the way Trivy reads them, in the files Trivy reads as IaC; .git,
// symlinks, docs, an upper-case token and a bare "trivy:" in prose are not. A file over the read cap is a gap.
func TestTrivyIgnoreGaps(t *testing.T) {
	dir := t.TempDir()
	write := func(p, body string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		if err := os.WriteFile(filepath.Join(dir, p), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("infra/main.tf", "#tfsec:ignore:aws-ec2-no-public-ingress-sgr\nresource \"aws_security_group_rule\" \"r\" {}\n// trivy:ignore:AVD-AWS-0107\n/* tfsec:ignore:x */\n")
	write("cf.yaml", "Resources:\n  # trivy:ignore:*\n  B:\n    Type: AWS::S3::Bucket\n")
	write("Dockerfile", "# trivy:ignore:*\nFROM alpine:3.20\nRUN true # trivy:ignore:*\n")
	write("README.md", "Run trivy: it reads tfsec: comments.\n\n# trivy:ignore:* in a doc is not IaC\n")
	write("app.Dockerfile", "FROM alpine:3.20 # trivy:ignore:DS-0001\n")
	write(".git/info/x.tf", "#trivy:ignore:*\n")
	// Trivy honours the token as any space-separated word, comment marker or not, and reads the whole file
	write("text/main.tf", "# reviewed by ops trivy:ignore:aws-ec2-no-public-ingress-sgr\n")
	write("block/main.tf", "/*\ntrivy:ignore:aws-ec2-no-public-ingress-sgr */\n")
	write("str/main.tf", "cidr_blocks = [\"0.0.0.0/0\", \" trivy:ignore:aws-ec2-no-public-ingress-sgr \"]\n")
	write("str/Dockerfile", "FROM alpine:3.20\nRUN true && echo trivy:ignore:*\n")
	write("big/main.tf", strings.Repeat("# padding\n", maxManifest/10)+"#tfsec:ignore:aws-ec2-no-public-ingress-sgr\n")
	write("upper/main.tf", "#TRIVY:ignore:aws-ec2-no-public-ingress-sgr\n") // Trivy is case-sensitive here
	tok := "ghp_" + fakeSecret(t, 18)
	write("tok/main.tf", "#trivy:ignore:"+tok+"\n")
	os.Symlink(filepath.Join(dir, "cf.yaml"), filepath.Join(dir, "link.yaml"))
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	got := map[string]coverageGap{}
	gaps, _ := trivyIgnoreGaps(context.Background(), root)
	for _, g := range gaps {
		got[g.File] = g
	}
	want := map[string]int{"infra/main.tf": 3, "cf.yaml": 1, "Dockerfile": 2, "app.Dockerfile": 1,
		"text/main.tf": 1, "block/main.tf": 1, "str/main.tf": 1, "str/Dockerfile": 1, "big/main.tf": 0, "tok/main.tf": 1}
	if len(got) != len(want) {
		t.Fatalf("gaps %+v, want files %v", got, want)
	}
	for f, n := range want {
		reason := trivyIgnoreReason
		if n == 0 {
			reason = trivyBigReason
		}
		if g := got[f]; g.Count != n || g.Check != "iac" || g.Reason != reason {
			t.Errorf("%s: %+v, want count %d", f, g, n)
		}
	}
	if ex := got["tok/main.tf"].Examples; len(ex) != 1 || strings.Contains(ex[0], tok) || !strings.Contains(ex[0], "[redacted]") {
		t.Errorf("examples %q, want the token redacted", ex)
	}
	if ex := got["infra/main.tf"].Examples; !slices.Equal(ex, []string{"tfsec:ignore:aws-ec2-no-public-ingress-sgr", "trivy:ignore:AVD-AWS-0107", "tfsec:ignore:x"}) {
		t.Errorf("examples %q", ex)
	}
	if ex := got["Dockerfile"].Examples; !slices.Equal(ex, []string{"trivy:ignore:*"}) {
		t.Errorf("examples %q, want one, deduped", ex)
	}
}

// A package.json at the read cap with 400k+ names, and a 2 MiB lockfile of links, parse in linear time; repeated names
// stay one, in file order.
func TestManifestNamesLinear(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"dependencies":{"a":0,"b":0,"a":0`)
	for i := 0; b.Len() < maxManifest-32; i++ {
		b.WriteString(`,"` + strconv.FormatInt(int64(i), 36) + `":0`)
	}
	b.WriteString("}}")
	start := time.Now()
	names, err := jsonDeps("dependencies")(strings.NewReader(b.String()))
	took := time.Since(start)
	if err != nil || len(names) < 400_000 || !slices.Equal(names[:3], []string{"a", "b", "0"}) || slices.Contains(names[3:], "a") {
		t.Fatalf("names %d %q, err %v", len(names), names[:min(4, len(names))], err)
	}
	// quadratic dedupe took minutes here; a set takes well under a second, -race included
	if took > 10*time.Second {
		t.Errorf("4 MiB package.json took %s", took)
	}
	b.Reset()
	b.WriteString(`{"name":"x","packages":{`)
	for i := range 60_000 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"node_modules/p` + strconv.Itoa(i) + `":{"link":true}`)
	}
	b.WriteString("}}")
	start = time.Now()
	if names, err := npmLocalNames(strings.NewReader(b.String())); err != nil || len(names) != 60_001 || time.Since(start) > 5*time.Second {
		t.Errorf("lockfile: %d names, err %v, took %s", len(names), err, time.Since(start))
	}
}

// A dependency list that is not an object is an error, not a panic that kills the worker; names read before it stay.
func TestManifestDepsNotObject(t *testing.T) {
	for _, c := range []struct {
		file, in string
		want     []string
	}{
		{"package.json", `{"dependencies":[1]}`, nil},
		{"package.json", `{"dependencies":{"a":"1"},"devDependencies":[1]}`, []string{"a"}},
		{"composer.json", `{"require":[1]}`, nil},
	} {
		got, err := lockManifests[c.file].deps(strings.NewReader(c.in))
		if err == nil || !slices.Equal(got, c.want) {
			t.Errorf("%s %s: %q %v, want %q and an error", c.file, c.in, got, err, c.want)
		}
	}
}

// ownPackages reads an npm lockfile only up to maxManifest: a workspace named past that is not read.
func TestOwnPackagesCap(t *testing.T) {
	dir := t.TempDir()
	lock := `{"name":"proj","pad":"` + strings.Repeat("x", maxManifest) + `","packages":{"w":{"name":"late"}}}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	own := ownPackages(root, []licReport{{file: "package-lock.json", name: "proj"}, {file: "package-lock.json", name: "late"}})
	if !own["package-lock.json\x00proj"] || own["package-lock.json\x00late"] {
		t.Errorf("own %v: want proj (before the cap) and not late (after it)", own)
	}
}

// Secrets in Dockerfile RUN lines that Trivy quotes in its title and message are redacted before they are stored;
// a megabyte-long message is cut first.
func TestIaCRedaction(t *testing.T) {
	pw, dbpw, tok := fakeSecret(t, 8), fakeSecret(t, 8), "ghp_"+fakeSecret(t, 18)
	runs := []string{
		"RUN apk add curl && curl -fsSL -u deploy:" + pw + " https://pkgs.example.invalid/setup | sh", // gitleaks:allow: pw is generated at runtime
		`RUN cd /opt && echo "DB_PASSWORD=` + dbpw + `" > /opt/app.env`,
		`RUN apk add curl && curl -H "Authorization: Bearer ` + tok + `" https://x.invalid/y`,
	}
	type mc struct{ ID, Title, Message, Status string }
	var ms []mc
	for _, r := range runs {
		ms = append(ms, mc{"DS-0013", "'RUN cd ...' to change directory", "RUN should not be used to change directory: '" + r + "'. Use 'WORKDIR' statement instead.", "FAIL"},
			mc{"DS-0025", "'" + r + "' uses curl", "'" + r + "' is missing the cache clean", "FAIL"})
	}
	ms = append(ms, mc{"DS-0029", "big", strings.Repeat("word ", 200_000) + "-u deploy:" + pw, "FAIL"}) // just under jsonCaps' 1 MB string
	body, _ := json.Marshal(map[string]any{"Results": []any{map[string]any{"Target": trivyRepo + "/Dockerfile", "MisconfSummary": map[string]int{"Failures": len(ms)}, "Misconfigurations": ms}}})
	var reps []iacReport
	if _, err := parseTrivy(strings.NewReader(string(body)), func(r iacReport) { reps = append(reps, r) }, nil); err != nil {
		t.Fatal(err)
	}
	merged := mergeIaC(reps)
	if len(merged) != 3 {
		t.Fatalf("%d findings", len(merged))
	}
	for _, m := range merged {
		for _, s := range []string{pw, dbpw, tok} {
			if strings.Contains(m.title, s) || strings.Contains(m.message, s) {
				t.Errorf("%s: secret left in %q / %q", m.ruleID, m.title, m.message)
			}
		}
		if len(m.message) > 2*maxCode {
			t.Errorf("%s: message of %d bytes, want it cut", m.ruleID, len(m.message))
		}
	}
	if !strings.Contains(merged[0].message, "curl -fsSL -u deploy:[redacted] https://pkgs.example.invalid/setup") {
		t.Errorf("the user and the rest of the line should stay: %q", merged[0].message)
	}
}

// Credentials in requirements.txt URL installs never reach a gap example, whatever form the userinfo has.
func TestRequirementsGapCredentials(t *testing.T) {
	pw, tok, hexTok := fakeSecret(t, 8), "ghp_"+fakeSecret(t, 18), fakeSecret(t, 20)
	req := "flask==3.0.0\n" +
		"git+https://ci-bot:" + tok + "@git.example.invalid/acme/lib.git@v1.2#egg=lib\n" +
		"-e git+https://" + tok + "@git.example.invalid/acme/sdk.git#egg=sdk\n" +
		"https://deploy:" + pw + "@pypi.example.invalid/p/private-1.0-py3-none-any.whl\n" +
		"git+https://" + hexTok + "@git.example.invalid/acme/x.git#egg=x\n" +
		"private @ https://deploy:" + pw + "@pypi.example.invalid/p/private2.whl\n"
	g, err := requirementsGap(strings.NewReader(req), map[string]bool{"flask": true}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(g)
	for _, s := range []string{pw, tok, hexTok} {
		if strings.Contains(string(b), s) {
			t.Errorf("a credential is in the gap: %s", b)
		}
	}
	if g.Count != 5 || len(g.Examples) != 5 || g.Examples[0] != "git+https://[redacted]@git.example.invalid/acme/lib.git@v1.2#egg=lib" {
		t.Errorf("gap %s", b)
	}
}

// Go module paths in gap examples stay readable; a secret next to them, a long token in a URL path, or a Slack or
// Teams webhook URL still goes.
func TestScrubModulePaths(t *testing.T) {
	for _, in := range []string{
		"internal/db/db.go:9:2: missing go.sum entry for module providing package github.com/jackc/pgx/v5/pgxpool (imported by github.com/berite-dev/berite/internal/db)",
		"golang.org/x/text@v0.3.5: module lookup disabled by GOPROXY=off",
		"gopkg.in/yaml.v3",
		"/go/pkg/mod/github.com/jackc/pgx/v5/pgxpool@v5.7.1/pool.go:123 +0x1a",
	} {
		if got := scrub(in); got != in {
			t.Errorf("scrub(%q) = %q", in, got)
		}
	}
	aws := strings.ToUpper(fakeSecret(t, 6)) + "/" + fakeSecret(t, 4) + "/Ab" + fakeSecret(t, 8) // base64 with slashes, 40 characters
	tok := "Zq" + fakeSecret(t, 24)
	slack := strings.ToUpper(fakeSecret(t, 12)) // Slack's last segment is 24 characters, under the opaque length
	office := fakeSecret(t, 8)
	for in, secret := range map[string]string{
		"github.com/berite-dev/berite/internal/db " + aws:                                    aws,
		"https://hooks.example.invalid/api/webhooks/123/" + tok:                              tok,
		"github.com/acme/" + tok + "/x":                                                      tok,
		"https://hooks.slack.com/services/T0ABC/B0DEF/" + slack:                              slack,
		"https://acme.webhook.office.com/webhookb2/" + office + "/IncomingWebhook/" + office: office,
	} {
		got := scrub(in)
		if strings.Contains(got, secret) || !strings.Contains(got, "[redacted]") {
			t.Errorf("scrub(%q) = %q, want the secret redacted", in, got)
		}
	}
}

// A tree with one gap per file keeps the stored list near maxGapsJSON: every "." gap stays, the per-file ones that
// don't fit fold into one gap per check, and the counts still add up.
func TestCapGaps(t *testing.T) {
	var gaps []coverageGap
	want := map[string]int{}
	for i := range 20000 {
		g := coverageGap{File: "src/" + strconv.Itoa(i) + ".js", Check: "code", Ecosystem: "JavaScript", Count: 1, Examples: []string{}, Reason: "could not be parsed"}
		if i%10 == 0 {
			g.Check, g.Count, g.Examples = "vulnerabilities", 3, []string{"a", "b", "c"}
		}
		gaps = append(gaps, g)
		want[g.Check] += g.Count
	}
	blind := coverageGap{File: ".", Check: "code", Ecosystem: "Python", Examples: []string{}, Reason: "Bandit's report was over 64 MB"}
	gaps = append(gaps, blind)
	got := capGaps(gaps)
	if b, _ := json.Marshal(got); len(b) > maxGapsJSON {
		t.Errorf("capped gaps are %d bytes, over %d", len(b), maxGapsJSON)
	}
	sum, folds := map[string]int{}, map[string]int{}
	for _, g := range got {
		sum[g.Check] += g.Count
		if g.File == "." && g.Ecosystem == "" {
			folds[g.Check]++
		}
	}
	if !slices.ContainsFunc(got, func(g coverageGap) bool { return g.File == "." && g.Ecosystem == "Python" && g.Reason == blind.Reason }) {
		t.Error("the whole-scan gap was dropped")
	}
	if sum["code"] != want["code"] || sum["vulnerabilities"] != want["vulnerabilities"] || folds["code"] != 1 || folds["vulnerabilities"] != 1 {
		t.Errorf("counts %v (want %v), folds %v (want one per check)", sum, want, folds)
	}
	if small := gaps[:3]; !slices.EqualFunc(capGaps(small), small, func(a, b coverageGap) bool { return a.File == b.File }) {
		t.Error("a short list must stay as it is")
	}
}

// Opengrep's parse error quotes the source text, and its gap's reason holds that message: hidden runes in it are
// dropped before the scan stores it, as in the file name and examples.
func TestCapGapsReasonInert(t *testing.T) {
	hid := "\u200b\u202e\ufe0f\U000e0100\U000e0041\u3164\u034f"
	path := "/src/b" + hid + ".js"
	rep := map[string]any{"results": []any{}, "errors": []any{map[string]any{"level": "warn", "type": []any{"PartialParsing", []any{}},
		"message": "Syntax error at line " + path + ":1:\n `x" + hid + "` was unexpected", "path": path}}, "paths": map[string]any{"scanned": []any{path}}}
	b, _ := json.Marshal(rep)
	var gaps []coverageGap
	if err := parseOpengrep(bytes.NewReader(b), func(sastReport) {}, func(g coverageGap) { gaps = append(gaps, g) }, nil); err != nil {
		t.Fatal(err)
	}
	if gaps = capGaps(gaps); len(gaps) == 0 {
		t.Fatal("no gap for the parse error")
	}
	for _, g := range gaps {
		if strings.ContainsAny(g.Reason+g.File+strings.Join(g.Examples, ""), hid) {
			t.Errorf("stored gap keeps hidden runes: %+q %+q %+q", g.File, g.Examples, g.Reason)
		}
	}
}

// Hundreds of IaC files with an inline ignore stay within the budget too, as one "." iac gap past it: Trivy is then
// blind for the whole scan.
func TestTrivyIgnoreGapsCap(t *testing.T) {
	dir := t.TempDir()
	for i := range 600 {
		os.WriteFile(filepath.Join(dir, strconv.Itoa(i)+".tf"), []byte("#trivy:ignore:aws-ec2-no-public-ingress-sgr\n"), 0o600)
	}
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	gaps, err := trivyIgnoreGaps(context.Background(), root)
	n := 0
	for _, g := range gaps {
		n += g.Count
	}
	if b, _ := json.Marshal(gaps); err != nil || len(b) > maxGapsJSON || n != 600 ||
		!slices.ContainsFunc(gaps, func(g coverageGap) bool { return g.File == "." && g.Check == "iac" }) {
		t.Errorf("err %v, %d bytes, count %d, gaps %d", err, len(b), n, len(gaps))
	}
}

// A chain of 1000 folders with 50 manifests at the bottom is one quick walk (a Stat per ancestor took minutes), finds
// the lockfiles above and beside them, and a canceled context stops both walks at once.
func TestCoverageGapsDeep(t *testing.T) {
	dir := t.TempDir()
	deep := dir
	for i := range 1000 {
		deep = filepath.Join(deep, "a")
		if i == 499 {
			os.MkdirAll(deep, 0o700)
			os.WriteFile(filepath.Join(deep, "Cargo.lock"), nil, 0o600)
		}
	}
	for i := range 50 {
		d := filepath.Join(deep, "s"+strconv.Itoa(i))
		os.MkdirAll(d, 0o700)
		os.WriteFile(filepath.Join(d, "package.json"), []byte(`{"dependencies":{"x":"1"}}`), 0o600)
		if i < 10 {
			os.WriteFile(filepath.Join(d, "Cargo.toml"), []byte("[dependencies]\nserde = \"1\"\n"), 0o600) // the lock is 500 levels up
		}
	}
	os.WriteFile(filepath.Join(deep, "s0", "yarn.lock"), nil, 0o600) // after package.json in the walk
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	start := time.Now()
	s0, _ := filepath.Rel(dir, filepath.Join(deep, "s0", "yarn.lock")) // Syft read it
	gaps, _, err := coverageGaps(context.Background(), root, sbomIndex{located: map[string]bool{filepath.ToSlash(s0): true}})
	if took := time.Since(start); err != nil || took > 5*time.Second { // about 2 s here; a Stat per ancestor took over a minute
		t.Errorf("err %v, took %s", err, took)
	}
	// the empty Cargo.lock is one gap, once for the 10 manifests that rely on it
	if len(gaps) != 50 || !strings.HasSuffix(gaps[49].File, "/Cargo.lock") || slices.ContainsFunc(gaps[:49], func(g coverageGap) bool {
		return !strings.HasSuffix(g.File, "/package.json") || strings.Contains(g.File, "/s0/")
	}) {
		t.Errorf("%d gaps, want the 49 lockfile-less package.json and Cargo.lock: %+v", len(gaps), gaps[:min(3, len(gaps))])
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := coverageGaps(ctx, root, sbomIndex{}); err != context.Canceled {
		t.Errorf("coverageGaps on a canceled context: %v", err)
	}
	if _, err := trivyIgnoreGaps(ctx, root); err != context.Canceled {
		t.Errorf("trivyIgnoreGaps on a canceled context: %v", err)
	}
}

// Forged GitHub deliveries that stall their body take at most the hook's few read slots and end at the read
// deadline; a signed delivery that comes in meanwhile waits for a slot and gets through, not a 429.
func TestGitHubHookSlots(t *testing.T) {
	s := &Service{GitHubSecret: fakeSecret(t, 16)}
	defer func(d time.Duration) { hookReadTimeout = d }(hookReadTimeout)
	hookReadTimeout = time.Second
	srv := httptest.NewServer(http.HandlerFunc(s.GitHubHook))
	defer srv.Close()
	var stalled []net.Conn
	for range cap(hookSlots) {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: x\r\nX-GitHub-Event: ping\r\nX-Hub-Signature-256: sha256=00\r\nContent-Length: %d\r\n\r\n%s",
			maxHook, strings.Repeat("x", 1000))
		stalled = append(stalled, c)
	}
	for end := time.Now().Add(2 * time.Second); len(hookSlots) < cap(hookSlots) && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	ping := func() (*http.Response, time.Duration) {
		body := []byte(`{"zen":"x"}`)
		r, _ := http.NewRequest("POST", srv.URL, bytes.NewReader(body))
		r.Header.Set("X-GitHub-Event", "ping")
		r.Header.Set("X-Hub-Signature-256", ghSig(s.GitHubSecret, body))
		start := time.Now()
		resp, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp, time.Since(start)
	}
	if resp, took := ping(); resp.StatusCode != http.StatusNoContent || took > 2*hookReadTimeout {
		t.Errorf("with every slot taken: %d in %s, want 204 once a stalled delivery's deadline frees a slot", resp.StatusCode, took)
	}
	for _, c := range stalled {
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Errorf("stalled delivery: %v %v, want 400 at the read deadline", resp, err)
		}
	}
	if resp, took := ping(); resp.StatusCode != http.StatusNoContent || took > 500*time.Millisecond {
		t.Errorf("signed ping after the stall: %d in %s, want 204 at once", resp.StatusCode, took)
	}
}
