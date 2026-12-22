package scan

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestVueScript: only top-level <script> blocks without src are kept, on their own lines (every other line empty,
// a tag on a code line turned into spaces), in the language their lang names; CRLF lines end in LF.
func TestVueScript(t *testing.T) {
	for _, c := range []struct{ name, in, want, ext string }{
		{"lines and lang", "<template>\n  <p>{{ msg }}</p>\n</template>\n\n<script setup lang=\"ts\">\nconst a: number = 1\n\nrun(a)\n</script>\n",
			"\n\n\n\n\nconst a: number = 1\n\nrun(a)\n\n", ".ts"},
		{"script in a comment, a string, an interpolation and a nested template",
			"<!-- <script>top()</script> -->\n<template>\n<!-- </template> -->\n<p :title=\"'</template>'\" alt=\"<script>s()</script>\">{{ '</template>' }}</p>\n" +
				"<template v-if=\"x\"><p/></template>\n<script>n('<template>')</script>\n</template>\n<script>\nok()\n</script>\n",
			"\n\n\n\n\n\n\n\nok()\n\n", ".js"},
		{"two blocks, one file", "<script lang=\"ts\">\nexport default {}\n</script>\n<template><p/></template>\n<script setup lang=\"ts\">\nconst b = 2\n</script>\n",
			"\nexport default {}\n\n\n\nconst b = 2\n\n", ".ts"},
		{"external script left alone", "<script src=\"./a.js\"></script>\n<script setup lang='ts' src='./b.ts'/>\n<template><p/></template>\n", "", ""},
		{"CRLF", "<template>\r\n<p/>\r\n</template>\r\n<script>\r\n  run()\r\n</script>\r\n", "\n\n\n\n  run()\n\n", ".js"},
		{"code on a tag line keeps its column", "<script>const a = 1\nb()</script><style>p{}</style>\n", "        const a = 1\nb()\n", ".js"},
		{"tsx", "<script lang=\"tsx\">\nx()\n</script>", "\nx()\n", ".tsx"},
		{"jsx and ts", "<script lang=\"jsx\">\nx()\n</script>\n<script setup lang=\"ts\">\ny()\n</script>", "\nx()\n\n\ny()\n", ".tsx"},
		{"non-HTML template and custom blocks are raw text", "<template lang=\"pug\">\ndiv\n  <script>p()</script>\n</template>\n<docs>\n<script>d()</script>\n</docs>\n<script>\nr()\n</script>\n",
			"\n\n\n\n\n\n\n\nr()\n\n", ".js"},
		{"no script", "<template><p>a < b</p></template>\n<style>a{}</style>\n", "", ""},
		{"unterminated tag", "<template><p title=\"x\n<script>\nz()\n</script>\n", "", ""},
		// as in Vue's own parser
		{"empty src is no src", "<script src>\na()\n</script>\n<script setup src=\"\">\nb()\n</script>", "\na()\n\n\nb()\n", ".js"},
		{"end tag in any case", "<script>\na()\n</SCRIPT>\n<docs>\n/*\n</docs>\n", "\na()\n\n\n\n\n", ".js"},
		{"short comments", "<!-->\n<script>\na()\n</script>\n<!--->\n<script setup>\nb()\n</script>\n", "\n\na()\n\n\n\nb()\n\n", ".js"},
		{"bogus comments", "</<template>\n<!<div>\n<?<div>\n<script>\na()\n</script>\n", "\n\n\n\na()\n\n", ".js"},
		{"v-pre", "<template>\n<p v-pre><p>x</p>{{</p>\n</template>\n<script>\na()\n</script>\n", "\n\n\n\na()\n\n", ".js"},
		{"blocks on one line", "<script>export default {} // x</script><script setup>eval(y)</script>\n",
			"        export default {} // x" + strings.Repeat(" ", 21) + "\r;eval(y)\n", ".js"},
		{"v-pre template", "<template v-pre>{{</template>\n<script>\na()\n</script>\n", "\n\na()\n\n", ".js"},
	} {
		out, ext, err := vueScript([]byte(c.in))
		if err != nil || string(out) != c.want || ext != c.ext || (out == nil) != (c.want == "") {
			t.Errorf("%s: %q %q %v, want %q %q", c.name, out, ext, err, c.want, c.ext)
		}
		if c.want != "" && strings.Count(string(out), "\n") > strings.Count(c.in, "\n") {
			t.Errorf("%s: lines added", c.name)
		}
	}
	if _, _, err := vueScript([]byte("<script lang=\"coffee\">\nx = 1\n</script>\n")); err == nil || !strings.Contains(err.Error(), `"coffee"`) {
		t.Errorf("coffee: %v", err)
	}
}

// TestVueScriptLinear: the parser runs on untrusted files, so a crafted 1 MB component takes milliseconds, not the
// minutes a search restarted at every tag would take.
func TestVueScriptLinear(t *testing.T) {
	for name, in := range map[string]string{
		"open tags":      strings.Repeat("<a ", 333_000),
		"templates":      strings.Repeat("<template>", 100_000),
		"mustaches":      "<template>" + strings.Repeat("{{}}", 250_000) + "<",
		"end tags":       "<script>" + strings.Repeat("</scrip", 140_000),
		"template ends":  "<template>" + strings.Repeat("</templat", 110_000),
		"comments":       strings.Repeat("<!--", 250_000),
		"attributes":     "<template><p " + strings.Repeat("a=\"x\" ", 160_000),
		"nested scripts": "<template>" + strings.Repeat("<script></scrip", 60_000),
		"v-pre":          "<template><p v-pre>" + strings.Repeat("<p>{{</P ", 100_000),
		"bogus comments": strings.Repeat("</1<!x<?", 120_000) + strings.Repeat(">", 100_000),
	} {
		start := time.Now()
		vueScript([]byte(in))
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: %s", name, d)
		}
	}
}

// TestVueScripts: the scripts land under the new dst as <path><ext>, world-readable whatever the umask, and nothing
// else (a leftover of an earlier attempt goes); a component that can't be read (symlink, FIFO, over 1 MB, an unknown
// lang, past a cap) is a blind Vue gap of its own; a component without a script block is neither.
func TestVueScripts(t *testing.T) {
	src, dst := t.TempDir(), filepath.Join(t.TempDir(), "vue")
	put := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(src, p)), 0o700)
		os.WriteFile(filepath.Join(src, p), []byte(s), 0o600)
	}
	put("a.vue", "<script>\na()\n</script>\n")
	put("src/deep/b.vue", "<template><p/></template>\n<script setup lang=\"ts\">\nb()\n</script>\n")
	put("plain.vue", "<template><p/></template>\n")
	put("big.vue", "<script>\n"+strings.Repeat("x()\n", 300_000)+"</script>\n")
	put("coffee.vue", "<script lang=\"coffee\">\nx = 1\n</script>\n")
	os.Symlink("a.vue", filepath.Join(src, "link.vue"))
	syscall.Mkfifo(filepath.Join(src, "fifo.vue"), 0o600)
	os.MkdirAll(dst, 0o700)
	os.WriteFile(filepath.Join(dst, "stale.js"), []byte("eval(x)\n"), 0o600)
	root, err := os.OpenRoot(src)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	defer syscall.Umask(syscall.Umask(0o077))
	files := []string{"a.vue", "big.vue", "coffee.vue", "fifo.vue", "link.vue", "plain.vue", "src/deep/b.vue"}
	n, gaps, err := vueScripts(root, files, dst, 1<<20, 100)
	got := []string{}
	filepath.Walk(dst, func(p string, fi os.FileInfo, err error) error {
		r, _ := filepath.Rel(dst, p)
		got = append(got, fmt.Sprintf("%s %o", r, fi.Mode().Perm()))
		return nil
	})
	if b, _ := os.ReadFile(filepath.Join(dst, "src/deep/b.vue.ts")); err != nil || n != 2 || string(b) != "\n\nb()\n\n" ||
		fmt.Sprint(got) != "[. 755 a.vue.js 644 src 755 src/deep 755 src/deep/b.vue.ts 644]" {
		t.Errorf("n %d err %v files %v b %q", n, err, got, b)
	}
	var gl []string
	for _, g := range gaps {
		gl = append(gl, fmt.Sprintf("%s %s %s %v %v", g.File, g.Ecosystem, g.Examples, g.blind, strings.HasSuffix(g.Reason, "stay open")))
	}
	if fmt.Sprint(gl) != `[big.vue Vue [over 1 MB] true true coffee.vue Vue [script lang "coffee" is not JavaScript or TypeScript] true true `+
		`fifo.vue Vue [not readable as a regular file] true true link.vue Vue [not readable as a regular file] true true]` {
		t.Errorf("gaps %v", gl)
	}
	// the caps: one file, or fewer bytes than the second script
	for _, c := range [][2]int64{{1 << 20, 1}, {10, 100}} {
		n, gaps, err := vueScripts(root, []string{"a.vue", "src/deep/b.vue"}, dst, c[0], c[1])
		if err != nil || n != 1 || len(gaps) != 1 || gaps[0].File != "src/deep/b.vue" || gaps[0].Examples[0] != "past the scan's size or file limit" {
			t.Errorf("caps %v: n %d gaps %+v err %v", c, n, gaps, err)
		}
	}
	// past maxHeldGaps unreadable components the rest fold into one blind "." gap
	defer func(n int) { maxHeldGaps = n }(maxHeldGaps)
	maxHeldGaps = 2
	if _, gaps, err := vueScripts(root, files, dst, 1<<20, 100); err != nil {
		t.Error(err)
	} else {
		foldOf(t, "4 unreadable components", gaps, 2, 2, true)
	}
}

// FuzzVueScript: a crafted component never panics vueScript, takes at most 1 s, and its copy holds only bytes of a
// top-level script block, each at its own line and column (or the "\r;" between two blocks on one line).
func FuzzVueScript(f *testing.F) {
	for _, s := range []string{"<template><p>{{ a }}</p></template>\n<script setup lang=\"ts\">\nx()\n</script>",
		"<!-- <script> --><script src>a()</script>", "<template v-pre>{{</template><script>a()</SCRIPT>", "</<x><?y><!z><script>",
		"<script>a() // b</script><script setup>c()</script>", "<script lang=", "<", "</", "<!--"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		start := time.Now()
		spans, _ := vueBlocks(b)
		out, _, err := vueScript(b)
		if d := time.Since(start); d > time.Second {
			t.Fatalf("took %s on %d bytes", d, len(b))
		}
		if err != nil || out == nil {
			return
		}
		lines, olines := bytes.Split(b, []byte("\n")), bytes.Split(out, []byte("\n"))
		if len(olines) > len(lines) {
			t.Fatal("lines added")
		}
		off := 0
		for li, ol := range olines {
			for c, x := range ol {
				if x == ' ' || x == '\t' || x == '\r' || x == ';' && c > 0 && ol[c-1] == '\r' {
					continue
				}
				if c >= len(lines[li]) || lines[li][c] != x || !slices.ContainsFunc(spans, func(s [2]int) bool { return s[0] <= off+c && off+c < s[1] }) {
					t.Fatalf("byte %q at line %d column %d is not a script byte", x, li+1, c+1)
				}
			}
			off += len(lines[li]) + 1
		}
	})
}
