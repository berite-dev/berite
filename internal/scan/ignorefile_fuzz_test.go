package scan

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// fuzzTree is a scanned tree as treeFiles gives it: maxShareFiles slash paths, ten folders, ten extensions.
func fuzzTree() []string {
	dirs := []string{"src", "src/app", "lib", "test", "docs", "vendor/x", ".github/workflows", "rules/js", "cmd/berite", "internal/scan"}
	exts := []string{".go", ".js", ".py", ".md", ".yaml", ".ts", ".rb", ".rs", ".json", ".txt"}
	files := make([]string, 0, maxShareFiles)
	for i := range maxShareFiles {
		files = append(files, fmt.Sprintf("%s/f%d%s", dirs[i%10], i, exts[i/10%10]))
	}
	return append(files[:maxShareFiles-3], "a b/[x].go", "ünï/çode.py", strings.Repeat("d/", 120)+"deep.go")
}

// FuzzParseIgnore: a repo-controlled .beriteignore never panics parseIgnore; one input takes at most 1 s against a
// full-size tree; every pattern line is either applied or counted in a gap (never silently dropped); and no applied
// rule, alone or together with the others, matches half or more of the tree (over-broad → gap, never applied).
func FuzzParseIgnore(f *testing.F) {
	for _, s := range []string{"# fixtures\r\n\nrules/js/\r\n*\n**\n/\n*/\n/*\n?*\n!*\n[abc\ntrail\\\nok.go  \nsp\\ \n\xff\n",
		"\ufeffvendor/\n!vendor/keep.go\n", "src/\nlib/\ntest/\ndocs/\nvendor/\n", "**/*.go\n", "[!a]*\n\\#x\n\\!y\n",
		"/**/\n**/\n/**\n", "a/**/b\n*.[jt]s\n", "[]]\n[!]]\n[^-]\n", "x\x00y", strings.Repeat("**/*a*b*c*d*e*f*\n", 3)} {
		f.Add(s)
	}
	files := fuzzTree()
	f.Fuzz(func(t *testing.T, data string) {
		start := time.Now()
		rules, gaps := parseIgnore(data, files)
		if d := time.Since(start); d > time.Second && !knownBug("ignore-slow") {
			t.Fatalf("parseIgnore took %s on %d bytes", d, len(data))
		}
		if len(data) > maxIgnoreBytes || strings.Contains(data, "\x00") {
			if rules != nil || len(gaps) != 1 {
				t.Fatalf("a too large or binary file: %d rules, %d gaps", len(rules), len(gaps))
			}
			return
		}
		lines := 0
		for l := range strings.SplitSeq(strings.TrimPrefix(data, "\ufeff"), "\n") {
			if l = strings.TrimRight(strings.TrimSuffix(l, "\r"), " "); l != "" && l[0] != '#' {
				lines++
			}
		}
		counted := len(rules)
		for _, g := range gaps {
			counted += g.Count
		}
		if counted != lines && !knownBug("ignore-count") {
			t.Fatalf("%d pattern lines, %d applied + in gaps", lines, counted)
		}
		var pos []ignoreRule
		for _, r := range rules {
			if r.re == nil {
				t.Fatalf("line %d %q (the root) applied", r.line, r.text)
			}
			if r.neg {
				continue
			}
			pos = append(pos, r)
			n := 0
			for _, f := range files {
				if r.hits(f) {
					n++
				}
			}
			if 2*n >= len(files) {
				t.Fatalf("over-broad line %d %q (%d of %d files) applied", r.line, r.text, n, len(files))
			}
		}
		n := 0
		for _, f := range files {
			if matchIgnore(pos, f) != nil {
				n++
			}
		}
		if 2*n >= len(files) {
			t.Fatalf("applied rules together match %d of %d files", n, len(files))
		}
	})
}
