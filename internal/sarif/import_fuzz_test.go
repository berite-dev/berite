package sarif

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// FuzzImport: an uploaded SARIF log (untrusted) never panics Import; what it hands on stays under the caps; an
// accepted log is valid JSON nested at most jsonstream.MaxDepth deep; every refusal is an *InvalidError (a 400, never a 500);
// and a body cut by the caller's MaxBytesReader is never accepted.
func FuzzImport(f *testing.F) {
	for _, name := range []string{"testdata/golden.sarif", "../scan/testdata/codeql.sarif", "../scan/testdata/semgrep.sarif"} {
		if b, err := os.ReadFile(name); err == nil {
			f.Add(b)
		}
	}
	for _, s := range []string{
		`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t","rules":[{"id":"r","properties":{"tags":["CWE-79"]}}]}},` +
			`"results":[{"ruleIndex":0,"level":"error","message":{"text":"m"},"locations":[{"physicalLocation":` +
			`{"artifactLocation":{"uri":"../etc/passwd"},"region":{"startLine":3,"snippet":{"text":"x"}}}}]}]}]}`,
		`{"runs":[{"results":[{"ruleId":"a"}],"tool":{"driver":{"name":"semgrep"}}}],"version":"2.1.0"}`,
		`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"},"extensions":[{"rules":[{"id":"x"}]}]},"results":[{"rule":{"index":0}}]}]}`,
		`{"version":"2.1.0","runs":[]}`,
		`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"ruleId":"r","properties":{"security-severity":"9.1"}}]}]} x`,
		`[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		runs, results := 0, 0
		err := Import(bytes.NewReader(b), func(tool string) error {
			if runs++; strings.TrimSpace(tool) == "" || len(tool) > jsonstream.MaxString {
				t.Fatalf("run with tool name of %d bytes", len(tool))
			}
			return nil
		}, func(tool string, rule *Rule, f *Finding) error {
			results++
			if f.RuleID == "" {
				t.Fatal("result handed on without a ruleId")
			}
			strs := []string{tool, f.RuleID, f.Message.Text}
			for _, l := range f.Locations {
				strs = append(strs, l.PhysicalLocation.ArtifactLocation.URI, l.PhysicalLocation.Region.Snippet.Text)
			}
			if rule != nil {
				strs = append(strs, rule.ID, rule.Name, rule.ShortDescription.Text, rule.HelpURI)
			}
			for _, s := range strs {
				if len(s) > jsonstream.MaxString {
					t.Fatalf("string of %d bytes handed on", len(s))
				}
			}
			return nil
		})
		if runs > MaxRuns || results > MaxResults {
			t.Fatalf("%d runs, %d results handed on", runs, results)
		}
		if err == nil {
			if !json.Valid(b) {
				t.Fatal("accepted a body that is not valid JSON")
			}
			if d := depth(b); d > jsonstream.MaxDepth {
				t.Fatalf("accepted JSON nested %d deep", d)
			}
		} else if _, ok := errors.AsType[*InvalidError](err); !ok {
			t.Fatalf("refusal is %T, not *InvalidError: %v", err, err)
		}
		// the 20 MiB body cap is the caller's: a body cut by it must fail, never import part of the log
		if len(b) > 1 {
			err := Import(http.MaxBytesReader(nil, nopCloser{bytes.NewReader(b)}, int64(len(b)-1)),
				func(string) error { return nil }, func(string, *Rule, *Finding) error { return nil })
			if err == nil {
				t.Fatal("a body over the caller's cap was accepted")
			}
		}
	})
}

type nopCloser struct{ *bytes.Reader }

func (nopCloser) Close() error { return nil }

// depth is the deepest nesting of objects and arrays in b, brackets in strings not counted.
func depth(b []byte) int {
	d, top, str, esc := 0, 0, false, false
	for _, c := range b {
		switch {
		case esc:
			esc = false
		case str:
			esc, str = c == '\\', c != '"'
		case c == '"':
			str = true
		case c == '{' || c == '[':
			if d++; d > top {
				top = d
			}
		case c == '}' || c == ']':
			d--
		}
	}
	return top
}
