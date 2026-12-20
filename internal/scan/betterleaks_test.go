package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/berite-dev/berite/internal/sarif"
)

// TestBetterleaksArgs: every Betterleaks run keeps validation and analysis off with =false (an env var could switch
// a bare default on), redacts, reports allow-marked lines and loads only Berite's config and no ignore file; its
// image is one the sandbox may run, BERITE_BETTERLEAKS_IMAGE overriding it.
func TestBetterleaksArgs(t *testing.T) {
	cmd := " " + strings.Join(betterleaks.cmd, " ") + " "
	for _, want := range []string{"fs /src", "--config " + secretsConfig, "--validate=false", "--analyze=false", "--redact", "--no-allow-signatures", "--exit-code 0", "--jsonl -o -"} {
		if !strings.Contains(cmd, " "+want+" ") {
			t.Errorf("betterleaks cmd%slacks %s", cmd, want)
		}
	}
	for i, a := range betterleaks.cmd {
		if slices.Contains([]string{"-v", "-a", "--validate", "--analyze", "-c"}, a) || strings.HasPrefix(a, "--config") && betterleaks.cmd[i+1] != secretsConfig ||
			strings.HasPrefix(a, "--ignore-file") || strings.HasPrefix(a, "--hmac-key") {
			t.Errorf("betterleaks cmd has %s", a)
		}
	}
	// each run adds its own random fingerprint key (32 bytes, hex), so the report holds no plain SHA-256 of a secret
	n := len(betterleaks.cmd)
	a, b := betterleaksRun().cmd, betterleaksRun().cmd
	if len(a) != n+2 || len(b) != n+2 || !slices.Equal(a[:n], betterleaks.cmd) || a[n] != "--hmac-key" ||
		!regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(a[n+1]) || a[n+1] == b[n+1] || len(betterleaks.cmd) != n {
		t.Errorf("per-run key: %q, then %q", a[min(n, len(a)):], b[min(n, len(b)):])
	}
	if betterleaks.env != nil || betterleaks.title != "Betterleaks" || betterleaks.kind != "secret" {
		t.Errorf("betterleaks: %+v", betterleaks)
	}
	if !slices.Contains(SandboxImages(nil), betterleaks.image) || !slices.Contains(SandboxImages(map[string]string{"betterleaks": "bl:test"}), "bl:test") {
		t.Errorf("SandboxImages lacks Betterleaks' image")
	}
	if !strings.Contains(","+scanners+",", ",betterleaks,") || !strings.Contains(","+imageScanners+",", ",betterleaks,") {
		t.Errorf("scanners %q, image scanners %q", scanners, imageScanners)
	}
}

// blLine is one finding line of Betterleaks' JSONL report, with its match fields as the redacted report has them.
func blLine(rule, hash, conf, path string, line, startCol, endCol int, secret string) string {
	h := sha256.Sum256([]byte(secret))
	b, _ := json.Marshal(map[string]any{"schema_version": "1", "finding": map[string]any{
		"rule_id": rule, "rule_hash": hash, "description": "d", "confidence": conf,
		"match":    map[string]any{"full": "REDACTED", "value": "REDACTED", "fingerprint": hex.EncodeToString(h[:])},
		"location": map[string]any{"path": "/src/" + path, "start_line": line, "end_line": line, "start_column": startCol, "end_column": endCol}}})
	return string(b) + "\n"
}

const (
	ruleHashGenericPW = "ff0bd633dac07abf09ebbbe08faad87bbcbbf056c1723252f111d6266556c3c2" // generic-password in Betterleaks 2.0.3
	ruleHashGitHub    = "f7391ef451e3d3fc18843cdc3b2d12c1a87e70fd3c49caa5f8e9c26fd9c54652" // github-pat
)

// TestEachBetterleaks: Betterleaks' report read as Gitleaks results. A secret both scanners find gets one key (plain
// columns turned into Gitleaks' count); the rule id comes from the rule hash when --redact rewrote rule_id; a path
// --redact rewrote resolves to the one file that fits, and stays as it is when two do; an archive member is its
// outer file with the member in the title; confidence sets the severity; the scan's state decides complete. No
// result holds the secret or its SHA-256.
func TestEachBetterleaks(t *testing.T) {
	dir := t.TempDir()
	tok, pw := "ghp_"+randFrom(alnum, 36), "postgres"
	files := map[string]string{
		"app/main.py":                     "import os\nTOKEN = \"" + tok + "\"\n",
		"spec/postgres/postgres_spec.yml": "db:\n  password: " + pw + "\n",
		"cfg/alpha1.yml":                  "password: alpha1\n",
		"cfg/beta22.yml":                  "password: beta22\n",
		"dist/bundle.zip":                 "PK\x03\x04 not really a zip",
	}
	for name, body := range files {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o755)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	col := strings.Index(files["app/main.py"][10:], tok) + 1 // 1-based on line 2
	report := blLine("github-pat", ruleHashGitHub, "high", "app/main.py", 2, col, col+len(tok)-1, tok) +
		blLine("generic-REDACTED", ruleHashGenericPW, "low", "spec/REDACTED/REDACTED_spec.yml", 2, 3, 20, pw) +
		blLine("generic-password", ruleHashGenericPW, "medium", "cfg/REDACTED.yml", 1, 1, 16, "x") + // two files fit
		blLine("github-pat", ruleHashGitHub, "high", "dist/bundle.zip!inner/settings.py", 3, 9, 48, tok) +
		blLine("custom-rule", "no-such-hash", "none", "app/main.py", 1, 1, 9, "import os") +
		`{"schema_version":"1","scan":{"state":"complete","num_findings":5}}` + "\n"
	var got []finding
	complete, err := eachBetterleaks(strings.NewReader(report), root, newSpans(t.Context()), func(r *sarif.Result) error {
		got = append(got, normalize(&betterleaks, dir, root, r))
		return nil
	})
	if err != nil || !complete || len(got) != 5 {
		t.Fatalf("complete %v, %d findings, %v", complete, len(got), err)
	}
	gl := normalize(&gitleaks, dir, root, gitleaksResult(t, "github-pat", "/src/app/main.py", 2, col+1, col+len(tok)))
	th := sha256.Sum256([]byte(tok))
	if got[0].key != gl.key || got[0].key != key("secret", dir, "app/main.py", hex.EncodeToString(th[:])) ||
		got[0].ruleID != "github-pat" || got[0].severity != "high" || got[0].line != 2 {
		t.Errorf("shared secret: %+v, Gitleaks' key %s", got[0], gl.key)
	}
	h := sha256.Sum256([]byte("password: " + pw))
	if want := key("secret", dir, "spec/postgres/postgres_spec.yml", hex.EncodeToString(h[:])); got[1].key != want ||
		got[1].file != "spec/postgres/postgres_spec.yml" || got[1].ruleID != "generic-password" || got[1].severity != "low" {
		t.Errorf("redacted path and rule id: %+v", got[1])
	}
	if got[2].file != "cfg/REDACTED.yml" || got[2].key != key("secret", dir, "cfg/REDACTED.yml", "generic-password", "1") || got[2].severity != "medium" {
		t.Errorf("two files fit: %+v", got[2])
	}
	if got[3].file != "dist/bundle.zip" || got[3].line != 3 || got[3].title != "github-pat in archive member inner/settings.py" ||
		got[3].key != key("secret", dir, "dist/bundle.zip", "github-pat", "3", "inner/settings.py") {
		t.Errorf("archive member: %+v", got[3])
	}
	if got[4].ruleID != "custom-rule" || got[4].severity != "low" {
		t.Errorf("unknown hash, confidence none: %+v", got[4])
	}
	for _, f := range got {
		if s := fmt.Sprintf("%+v", f); strings.Contains(s, tok) || strings.Contains(s, hex.EncodeToString(th[:])) {
			t.Errorf("secret or its SHA-256 in %s", s)
		}
	}
	for state, r := range map[string]string{
		"incomplete": blLine("github-pat", ruleHashGitHub, "high", "app/main.py", 2, col, col+len(tok)-1, tok) + `{"scan":{"state":"incomplete"}}`,
		"no state":   blLine("github-pat", ruleHashGitHub, "high", "app/main.py", 2, col, col+len(tok)-1, tok),
	} {
		n := 0
		if complete, err := eachBetterleaks(strings.NewReader(r), root, newSpans(t.Context()), func(*sarif.Result) error { n++; return nil }); complete || err != nil || n != 1 {
			t.Errorf("%s: complete %v, %d findings, %v", state, complete, n, err)
		}
	}
	if _, err := eachBetterleaks(strings.NewReader(`{"finding":`), root, newSpans(t.Context()), func(*sarif.Result) error { return nil }); err == nil {
		t.Error("a cut report read without error")
	}
}
