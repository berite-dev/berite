package scan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestIgnoreMatch: gitignore-style patterns, one file at a time; the last matching line wins.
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
		// one regex per rule matches the path or any folder of it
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

// TestParseIgnore: comments and blanks skipped, line numbers kept, bad and over-broad lines are gaps.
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

// TestIgnoreBOMBinary: a leading UTF-8 BOM is cut, so line 1 applies; a file with a NUL byte (binary) is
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

// TestIgnoreOverBroad: breadth is measured on the tree's files. A line matching ≥ 50 % of them is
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
	// Nor do they lower the "together" share: 5 of 10 with or without the "!" lines.
	if rules, gaps := parseIgnore("[a-c].go\n*.md\n!A.md\n!B.md\n", tree); len(rules) != 0 || len(gaps) != 1 || gaps[0].Examples[0] != "together: 5 of 10 files" {
		t.Errorf("! lines in the share: %d rules, %+v", len(rules), gaps)
	}
}

// TestBeriteIgnoreOwn: Berite's own .beriteignore (2 rules: the rule-pack folders and the scanner test data) applies
// in full with no gap as the default branch's file, whatever share of the tree the fixtures are; "*.*" on the same tree
// is over-broad. Common narrow patterns pass on it too.
func TestBeriteIgnoreOwn(t *testing.T) {
	root, err := os.OpenRoot("../..")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	files := treeFiles(root)
	data, err := readTreeFile(root, ignoreName, maxIgnoreBytes)
	if err != nil || data == nil || len(files) < 500 || len(files) > maxShareFiles {
		t.Fatalf("%d files, .beriteignore %v %v", len(files), data, err)
	}
	if own := ownIgnore(root, root, &ignoreSrc{data: data}); own.files != nil {
		t.Errorf("Berite's own file, byte-identical to the default branch's, is share-checked: %d files", len(own.files))
	} else if rules, gaps := parseIgnore(*own.data, own.files); len(rules) != 2 || gaps != nil {
		t.Errorf("Berite's own file: %d rules, gaps %+v", len(rules), gaps)
	}
	for _, p := range []string{"rules/go/", "**/*.ts", "docs/**", "a*", "*.go", "internal/scan/testdata/", "vendor/"} {
		if rules, gaps := parseIgnore(p, files); len(rules) != 1 || gaps != nil {
			t.Errorf("%q is not over-broad on Berite: %+v", p, gaps)
		}
	}
	if _, gaps := parseIgnore("*.*", files); len(gaps) != 1 {
		t.Errorf("*.* on Berite: %+v", gaps)
	}
}

// TestIgnoreDefaultBranch: Berite's own file on a tree that is over half rule fixtures applies in full when it is the
// owner's (a path scan or the default branch's own scan: no def; or byte-identical to the default branch's) and gets
// the 50 % check otherwise: another file, none, or one that could not be read on the default branch. The same for a
// PR/MR scan's target branch file (baseIgnores), whose default branch section is HEAD's.
func TestIgnoreDefaultBranch(t *testing.T) {
	b, err := os.ReadFile("../../" + ignoreName)
	if err != nil {
		t.Fatal(err)
	}
	own := string(b)
	dir := t.TempDir()
	tree := map[string]string{ignoreName: own, "main.go": "package main\n", "README.md": "x\n"}
	for i := range 4 { // 4 of 7 files: the guard refuses rules/*/ and keeps internal/scan/testdata/ (1 rule)
		tree[fmt.Sprintf("rules/c/f%d.c", i)] = "x\n"
	}
	for p, body := range tree {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte(body), 0o600)
	}
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	files := treeFiles(root)
	applied := func(src ignoreSrc) int {
		if src.data == nil || src.err != nil {
			return -1
		}
		rules, _ := parseIgnore(*src.data, src.files)
		return len(rules)
	}
	big := own + strings.Repeat("#", maxIgnoreBytes) // cut at the limit + 1 byte, as cloneScript sends it
	for _, c := range []struct {
		what string
		def  *ignoreSrc
		want int
	}{
		{"a path scan or the default branch", nil, 2},
		{"identical to the default branch's", &ignoreSrc{data: &own}, 2},
		{"changed: one more byte", &ignoreSrc{data: new(own + "\n")}, 1},
		{"none on the default branch", &ignoreSrc{data: new("")}, 1},
		{"the default branch could not be fetched", &ignoreSrc{err: errors.New("x")}, 1},
		{"the default branch's is cut at the limit", &ignoreSrc{data: new(big[:maxIgnoreBytes+1])}, 1},
	} {
		if got := applied(ownIgnore(root, root, c.def)); got != c.want {
			t.Errorf("branch scan, %s: %d rules applied, want %d", c.what, got, c.want)
		}
	}

	// PR/MR scans: sections for the target, then HEAD.
	tgt, def := baseTree{commit: strings.Repeat("b", 40), mode: "100644", data: own, files: files}, baseTree{commit: strings.Repeat("a", 40), mode: "100644", data: own, files: files}
	with := func(b baseTree, mode, data string) baseTree { b.mode, b.data = mode, data; return b }
	for _, c := range []struct {
		what  string
		bases []baseTree
		refs  []string
		want  []int
	}{
		{"into the default branch", []baseTree{def, def}, []string{"HEAD", "HEAD"}, []int{2}},
		{"into a branch with the same file", []baseTree{tgt, def}, []string{"release", "HEAD"}, []int{2, 2}},
		{"into a branch that changed it", []baseTree{with(tgt, "100644", own+"\n"), def}, []string{"release", "HEAD"}, []int{1, 2}},
		{"none on the default branch", []baseTree{tgt, with(def, "", "")}, []string{"release", "HEAD"}, []int{1, 0}},
		{"a symlink on the default branch", []baseTree{tgt, with(def, "120000", "")}, []string{"release", "HEAD"}, []int{1, -1}},
		{"cut at the limit on the default branch", []baseTree{tgt, with(def, "100644", big[:maxIgnoreBytes+1])}, []string{"release", "HEAD"}, []int{1, 0}},
		{"no default branch section", []baseTree{tgt}, []string{"release"}, []int{1}},
	} {
		var got []int
		for _, src := range baseIgnores(c.bases, c.refs, def.commit) {
			got = append(got, applied(src))
		}
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("PR scan %s: %v rules applied, want %v", c.what, got, c.want)
		}
	}
	// An unborn remote HEAD prints no sha, so a HEAD section (a pushed branch or tag named HEAD) is never the owner's.
	var got []int
	for _, src := range baseIgnores([]baseTree{tgt, def}, []string{"release", "HEAD"}, "") {
		got = append(got, applied(src))
	}
	if fmt.Sprint(got) != "[1 -1]" {
		t.Errorf("PR scan, unborn remote HEAD: %v rules applied, want [1 -1]", got)
	}
	// A branch scan's own file equal to that section's bytes still gets the 50 % check.
	if d := baseIgnores([]baseTree{def}, []string{"HEAD"}, ""); len(d) != 1 || applied(ownIgnore(root, root, &d[0])) != 1 {
		t.Errorf("branch scan, unborn remote HEAD: %+v", d)
	}
}

// TestRemoteHead: ref at commit is the default branch only by the remote's HEAD symref name or sha; with an unborn
// HEAD (no lines) nothing is, not even ref HEAD.
func TestRemoteHead(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	lines := []string{"ref: refs/heads/main\tHEAD", a + "\tHEAD"}
	for _, c := range []struct {
		lines       []string
		ref, commit string
		sha         string
		base        bool
	}{
		{lines, "HEAD", a, a, true},
		{lines, "main", a, a, true},
		{lines, "refs/heads/main", a, a, true},
		{lines, "release", a, a, true}, // the same commit as the default branch: the same tree
		{lines, "release", b, a, false},
		{lines, "HEAD", b, a, false}, // HEAD moved between ls-remote and the fetch
		{nil, "HEAD", a, "", false},  // unborn HEAD
		{[]string{"x\tHEAD"}, "HEAD", a, "", false},
	} {
		if sha, base := remoteHead(c.lines, c.ref, c.commit); sha != c.sha || base != c.base {
			t.Errorf("remoteHead(%q, %s, %.7s) = %.7s %v, want %.7s %v", c.lines, c.ref, c.commit, sha, base, c.sha, c.base)
		}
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

// TestIgnoreMatchCost: matching is one regex per rule, so 1,000 unanchored rules against a
// 4 KB path 2,000 folders deep take well under the bound.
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

// A deep tree with a full batch of long names in every folder: walkRoot holds a smaller batch the deeper it goes, so
// at the bottom of 64 levels it holds under 3 MiB (a full batch per level held ~5 MiB).
func TestWalkRootDeep(t *testing.T) {
	dir := t.TempDir()
	p := dir
	for range 64 {
		for i := range walkDirBatch - 1 {
			os.WriteFile(filepath.Join(p, fmt.Sprintf("%03d%s", i, strings.Repeat("n", 237))), nil, 0o600)
		}
		p = filepath.Join(p, "d")
		os.Mkdir(p, 0o700)
	}
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	base, held := heap(), uint64(0)
	walkRoot(root, ".", func(p string, d fs.DirEntry, err error) error {
		if held == 0 && strings.Count(p, "/") == 63 {
			held = max(heap(), base) - base
		}
		return err
	})
	t.Logf("held %.2f MiB at the bottom", float64(held)/(1<<20))
	if held == 0 || held > 3<<20 {
		t.Errorf("held %.2f MiB at the bottom of 64 levels (0: never got there)", float64(held)/(1<<20))
	}
}
