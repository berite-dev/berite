package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestIgnoreMatch (D60): gitignore-style patterns, one file at a time; the last matching line wins.
func TestIgnoreMatch(t *testing.T) {
	for _, c := range []struct {
		patterns string
		file     string
		want     string // the pattern that ignores file, "" = not ignored
	}{
		// a name without a slash matches at any depth, a file or a folder
		{"foo.py", "foo.py", "foo.py"},
		{"foo.py", "a/b/foo.py", "foo.py"},
		{"foo.py", "a/foo.pyc", ""},
		{"testdata", "x/testdata/y/z.go", "testdata"},
		{"*.ts", "web/a.ts", "*.ts"},
		{"*.ts", "web/a.tsx", ""},
		{"a?c.go", "abc.go", "a?c.go"},
		{"a?c.go", "a/c.go", ""},
		// leading "/" and a middle "/" anchor to the root
		{"/foo.py", "foo.py", "/foo.py"},
		{"/foo.py", "a/foo.py", ""},
		{"rules/js", "rules/js/ssrf.ts", "rules/js"},
		{"rules/js", "x/rules/js/ssrf.ts", ""},
		{"rules/*.yaml", "rules/a.yaml", "rules/*.yaml"},
		{"rules/*.yaml", "rules/js/a.yaml", ""},
		// trailing "/": folders only
		{"rules/js/", "rules/js/ssrf.ts", "rules/js/"},
		{"rules/js/", "rules/js", ""},
		{"build/", "a/build/x.js", "build/"},
		{"build/", "a/build", ""},
		// "**"
		{"**/fixtures", "a/b/fixtures/x.rb", "**/fixtures"},
		{"**/fixtures", "fixtures/x.rb", "**/fixtures"},
		{"internal/**/testdata/", "internal/scan/testdata/x.json", "internal/**/testdata/"},
		{"internal/**/testdata/", "internal/testdata/x.json", "internal/**/testdata/"},
		{"internal/**/testdata/", "cmd/scan/testdata/x.json", ""},
		{"rules/**", "rules/js/a.ts", "rules/**"},
		{"rules/**", "rules", ""},
		{"a**b.go", "axxb.go", "a**b.go"},
		{"a**b.go", "a/b.go", ""},
		// "!" takes a file back out, also out of an ignored folder (unlike git)
		{"rules/js/\n!rules/js/keep.ts", "rules/js/keep.ts", ""},
		{"rules/js/\n!rules/js/keep.ts", "rules/js/other.ts", "rules/js/"},
		{"!keep.ts\n*.ts", "keep.ts", "*.ts"},
		// classes, escapes
		{"[ab].go", "a.go", "[ab].go"},
		{"[!ab].go", "c.go", "[!ab].go"},
		{"[!ab].go", "a.go", ""},
		{"[a-c]x", "bx", "[a-c]x"},
		{`\#notes`, "#notes", `\#notes`},
		{`\!bang`, "!bang", `\!bang`},
		{"f.go", "./f.go", "f.go"},
		{"a+b(c).go", "a+b(c).go", "a+b(c).go"},
		// one regex per rule matches the path or any folder of it (D60-02)
		{"rules/js/", "rules/js/sub/deep/x.ts", "rules/js/"},
		{"*.py", "a/b.py/c", "*.py"},
		{"build/", "a/build/b/build", "build/"},
		{"/foo", "foo/bar", "/foo"},
		{"/foo", "foobar", ""},
	} {
		rules, gaps := parseIgnore(c.patterns, nil)
		if len(gaps) > 0 {
			t.Errorf("%q: gaps %+v", c.patterns, gaps)
		}
		got := ""
		if r := matchIgnore(rules, c.file); r != nil {
			got = r.text
		}
		if got != c.want {
			t.Errorf("%q on %q: %q, want %q", c.patterns, c.file, got, c.want)
		}
	}
}

// TestParseIgnore (D60): comments and blanks skipped, line numbers kept, bad and over-broad lines are gaps.
func TestParseIgnore(t *testing.T) {
	tree := []string{"rules/js/a.ts", "src/a.go", "src/b.go", "README.md", "ok.go"}
	rules, gaps := parseIgnore("# fixtures\r\n\nrules/js/\r\n*\n**\n/\n*/\n/*\n?*\n!*\n[abc\ntrail\\\nok.go  \nsp\\ \n\xff\n"+strings.Repeat("x", 401)+"\n", tree)
	var got []string
	for _, r := range rules {
		got = append(got, r.text)
	}
	if strings.Join(got, "|") != "rules/js/|!*|ok.go|sp\\ " || rules[0].line != 3 {
		t.Errorf("rules %q, first on line %d", got, rules[0].line)
	}
	if len(gaps) != 2 || gaps[0].Count != 4 || gaps[0].Reason != ignoreBadReason || gaps[0].Check != "ignore_file" || gaps[0].File != ".beriteignore" ||
		strings.Join(gaps[0].Examples, "|") != "line 11: [abc (unclosed [)|line 12: trail\\ (trailing backslash)|line 15: not UTF-8|line 16: over 400 bytes" ||
		gaps[1].Count != 6 || gaps[1].Reason != ignoreBroadReason || len(gaps[1].Examples) != 5 || gaps[1].Examples[0] != "line 6: /" ||
		gaps[1].Examples[1] != "line 4: * (100 % of files)" || gaps[1].Examples[3] != "line 7: */ (60 % of files)" {
		t.Errorf("gaps %+v", gaps)
	}
	if r := matchIgnore(rules, "sp "); r == nil || r.text != `sp\ ` {
		t.Errorf(`"sp\ " keeps its space: %+v`, r)
	}
	if _, gaps := parseIgnore(strings.Repeat("a\n", maxIgnoreBytes/2+1), nil); len(gaps) != 1 || gaps[0].Examples[0] != "over 64 KiB" {
		t.Errorf("over the size cap: %+v", gaps)
	}
	rules, gaps = parseIgnore(strings.Repeat("a\n", maxIgnorePatterns+2), nil)
	if len(rules) != maxIgnorePatterns || len(gaps) != 1 || gaps[0].Count != 2 || gaps[0].Examples[0] != "line 1001: over 1000 patterns" {
		t.Errorf("over the pattern cap: %d rules, %+v", len(rules), gaps)
	}
	// "!/" would have no regex at all: a gap, not a crash in matchIgnore.
	if rules, gaps := parseIgnore("!/\n", nil); len(rules) != 0 || len(gaps) != 1 || gaps[0].Reason != ignoreBroadReason {
		t.Errorf("!/: %d rules, %+v", len(rules), gaps)
	}
}

// TestIgnoreBOMBinary (BUG-60-01): a leading UTF-8 BOM is cut, so line 1 applies; a file with a NUL byte (binary) is
// one gap and applies nothing, not its odd lines that happen to be valid UTF-8.
func TestIgnoreBOMBinary(t *testing.T) {
	rules, gaps := parseIgnore("\ufefffixtures/\nDockerfile\n", nil)
	if len(gaps) != 0 || len(rules) != 2 || matchIgnore(rules, "fixtures/vuln.js") == nil || rules[0].text != "fixtures/" {
		t.Errorf("BOM: %d rules %+v, gaps %+v", len(rules), rules, gaps)
	}
	rules, gaps = parseIgnore("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\nsrc/\n", nil)
	if len(rules) != 0 || len(gaps) != 1 || gaps[0].Count != 1 || gaps[0].Examples[0] != "NUL bytes" ||
		gaps[0].Reason != "The .beriteignore file is binary, so none of it was applied" {
		t.Errorf("binary: %d rules, gaps %+v", len(rules), gaps)
	}
}

// TestIgnoreOverBroad (D60-03, BUG-60-02): breadth is measured on the tree's files. A line matching ≥ 50 % of them is
// a gap and not applied (*.*, ??*, the root), and so is the whole file when its lines together match ≥ 50 % (five
// narrow lines that each match ≤ 30 %); the rest still applies. Narrow lines pass.
func TestIgnoreOverBroad(t *testing.T) {
	tree := []string{"a.go", "b.go", "c.go", "n.go", "o.go", "p.go", "A.md", "B.md", ".env", "0.txt"}
	for _, p := range []string{"*.*", "??*", "**/*.*", "?[!/]*", "*[!/]?", "[!Z]*", "/[!Z]*", "*"} {
		rules, gaps := parseIgnore("a.go\n"+p+"\n", tree)
		if len(rules) != 1 || rules[0].text != "a.go" || len(gaps) != 1 || gaps[0].Reason != ignoreBroadReason || !strings.HasPrefix(gaps[0].Examples[0], "line 2: "+p+" (") {
			t.Errorf("%q: want a gap and a.go still applied, got %d rules, %+v", p, len(rules), gaps)
		}
	}
	rules, gaps := parseIgnore("[a-m]*\n[n-z]*\n[A-Z]*\n.*\n[0-9_]*\n", tree)
	if len(rules) != 0 || len(gaps) != 1 || gaps[0].Reason != ignoreAllReason || gaps[0].Count != 5 || gaps[0].Examples[0] != "together: 10 of 10 files" {
		t.Errorf("five narrow lines: %d rules, %+v", len(rules), gaps)
	}
	// 4 of 10 together: applied. 5 of 10: exactly half is over-broad.
	if rules, gaps := parseIgnore("a.go\nb.go\n*.md\n", tree); len(rules) != 3 || gaps != nil {
		t.Errorf("40 %%: %d rules, %+v", len(rules), gaps)
	}
	if rules, gaps := parseIgnore("[a-c].go\n*.md\n", tree); len(rules) != 0 || len(gaps) != 1 || gaps[0].Reason != ignoreAllReason {
		t.Errorf("50 %%: %d rules, %+v", len(rules), gaps)
	}
	// "!" lines never count as broad, and a file left with only them ignores nothing.
	if rules, gaps := parseIgnore("!*\n", tree); len(rules) != 1 || gaps != nil {
		t.Errorf("!*: %d rules, %+v", len(rules), gaps)
	}
	// D60-11: nor do they lower the "together" share: 5 of 10 with or without the "!" lines.
	if rules, gaps := parseIgnore("[a-c].go\n*.md\n!A.md\n!B.md\n", tree); len(rules) != 0 || len(gaps) != 1 || gaps[0].Examples[0] != "together: 5 of 10 files" {
		t.Errorf("! lines in the share: %d rules, %+v", len(rules), gaps)
	}
}

// TestBeriteIgnoreOwn: Berite's own .beriteignore (3 fixture folders, ~17 % of the tree's files) applies with no gap,
// while "*.*" on the same tree is over-broad. Common narrow patterns pass on it too.
func TestBeriteIgnoreOwn(t *testing.T) {
	root, err := os.OpenRoot("../..")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	files := treeFiles(root)
	data, err := readIgnoreFile(root)
	if err != nil || data == nil || len(files) < 500 || len(files) > maxShareFiles {
		t.Fatalf("%d files, .beriteignore %v %v", len(files), data, err)
	}
	if rules, gaps := parseIgnore(*data, files); len(rules) != 3 || gaps != nil {
		t.Errorf("Berite's own file: %d rules, gaps %+v", len(rules), gaps)
	}
	for _, p := range []string{"rules/", "**/*.ts", "docs/**", "a*", "*.go", "internal/scan/testdata/", "vendor/"} {
		if rules, gaps := parseIgnore(p, files); len(rules) != 1 || gaps != nil {
			t.Errorf("%q is not over-broad on Berite: %+v", p, gaps)
		}
	}
	if _, gaps := parseIgnore("*.*", files); len(gaps) != 1 {
		t.Errorf("*.* on Berite: %+v", gaps)
	}
}

// TestTreeFiles: regular files only; .git, node_modules and paths over maxSharePath skipped; an even sample past
// maxShareFiles.
func TestTreeFiles(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"a.go", "src/b.go", ".git/HEAD", "web/node_modules/x/i.js", strings.Repeat("d/", 130) + "deep.go"} {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0o700)
		os.WriteFile(filepath.Join(dir, f), nil, 0o600)
	}
	os.Symlink("a.go", filepath.Join(dir, "l.go"))
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	if got := strings.Join(treeFiles(root), " "); got != "a.go src/b.go" {
		t.Errorf("tree files: %q", got)
	}
	for i := range maxShareFiles + 500 {
		os.WriteFile(filepath.Join(dir, "src", fmt.Sprintf("f%05d", i)), nil, 0o600)
	}
	if files := treeFiles(root); len(files) != maxShareFiles || files[0] != "a.go" {
		t.Errorf("sample: %d files, first %q", len(files), files[0])
	}
}

// TestIgnoreMatchCost (D60-02, BUG-60-05): matching is one regex per rule, so 1,000 unanchored rules against a
// 4 KB path 2,000 folders deep take well under the bound (the old prefix loop: ~96 s for 1,000 "b*" rules).
func TestIgnoreMatchCost(t *testing.T) {
	var b strings.Builder
	for i := range maxIgnorePatterns {
		fmt.Fprintf(&b, "b%d*\n", i)
	}
	rules, gaps := parseIgnore(b.String(), nil)
	deep := strings.Repeat("a/", 2000) + "x.py"
	start := time.Now()
	if len(rules) != maxIgnorePatterns || gaps != nil || matchIgnore(rules, deep) != nil {
		t.Fatalf("%d rules, %+v", len(rules), gaps)
	}
	// measured 0.1 s, 1.9–2.4 s under -race on a loaded box; the old prefix loop took 90 s here
	const bound = 10 * time.Second
	if d := time.Since(start); d > bound {
		t.Errorf("1,000 rules × a %d-byte path: %s, over %s", len(deep), d, bound)
	} else {
		t.Logf("1,000 rules × a %d-byte path: %s", len(deep), d)
	}
}
