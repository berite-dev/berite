package scan

import (
	"bytes"
	"os"
	"path"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/berite-dev/berite/internal/sarif"
)

// FuzzImportReport: every result of an uploaded SARIF log, as importReport stores it: the kept location is a clean
// relative path inside the asset (no "..", no absolute path, no scheme such as file://, no backslash or control
// character), and the stored text is capped and free of bidi and control characters.
func FuzzImportReport(f *testing.F) {
	for _, name := range []string{"testdata/codeql.sarif", "testdata/semgrep.sarif", "../sarif/testdata/golden.sarif"} {
		if b, err := os.ReadFile(name); err == nil {
			f.Add(b)
		}
	}
	for _, uri := range []string{"src/a.go", "../etc/passwd", "/etc/passwd", "file:///etc/passwd", "a/../../b", "%2e%2e/x",
		`..\\x`, "//host/x", "C:/x", "a/%2E%2E/%2E%2E/x", "src/\u202eyp.exe", "./a//b/./c", "a%00b", "a\u0085b"} {
		f.Add([]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t","rules":[{"id":"r","shortDescription":{"text":"t\u202e"},` +
			`"properties":{"tags":["CWE-798"]}}]}},"results":[{"ruleId":"r","message":{"text":"m\u0007"},"locations":[{"physicalLocation":` +
			`{"artifactLocation":{"uri":"` + uri + `"},"region":{"startLine":3,"snippet":{"text":"password = \"x\""}}}}]}]}]}`))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		sarif.Import(bytes.NewReader(b), func(string) error { return nil }, func(tool string, rule *sarif.Rule, f *sarif.Finding) error {
			if tool = importTool(tool); utf8.RuneCountInString(tool) > maxTool || strings.Contains(tool, ",") || badRune(tool) {
				t.Fatalf("tool %q", tool)
			}
			rep := importReport(rule, f)
			if p := rep.file; p != "" {
				if strings.HasPrefix(p, "/") || p == ".." || strings.HasPrefix(p, "../") || strings.Contains(p, "/../") ||
					strings.HasSuffix(p, "/..") || strings.Contains(p, "://") || strings.HasPrefix(strings.ToLower(p), "file:") || strings.Contains(p, `\`) || path.Clean(p) != p || p == "." || len(p) > maxPath || !utf8.ValidString(p) || badRune(p) {
					t.Fatalf("kept location %q", p)
				}
			} else if rep.line != 0 {
				t.Fatalf("line %d without a file", rep.line)
			}
			if rep.line < 0 || rep.line > maxLine {
				t.Fatalf("line %d", rep.line)
			}
			for _, c := range []struct {
				what, s string
				max     int
			}{{"rule id", rep.ruleID, maxRuleID}, {"title", rep.title, maxTitle}, {"description", rep.description, 1 << 30}, {"snippet", rep.snippet, maxEvidence}} {
				if n := utf8.RuneCountInString(c.s); n > c.max || !utf8.ValidString(c.s) || strings.Contains(c.s, "\x00") || badRune(c.s) {
					t.Fatalf("%s (%d runes): %q", c.what, n, c.s)
				}
			}
			return nil
		})
	})
}
