package scan

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
)

// Opengrep has no Vue parser, so before it runs the script blocks of each component are copied into a scratch tree
// that Opengrep reads at /vue, as <component path>.<js|ts|jsx|tsx>, for the JavaScript and TypeScript rules.
// parseOpengrep maps every path there back to the component (ogPath); lines are kept, so a line is the component's.

// vueTag is a start tag: its name ("" when no tag starts there), lang, whether it has a non-empty src attribute, a
// v-pre attribute or ends in "/>", and the index after its '>' (-1 when it never ends).
type vueTag struct {
	name, lang     string
	src, pre, self bool
	end            int
}

func htmlSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' }

func letter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

// readTag reads the tag at b[i] == '<'. Quoted attribute values may hold '>'.
func readTag(b []byte, i int) (t vueTag) {
	j := i + 1
	for j < len(b) && !htmlSpace(b[j]) && b[j] != '/' && b[j] != '>' {
		j++
	}
	if t.name = string(b[i+1 : j]); t.name == "" || !letter(t.name[0]) {
		return vueTag{end: i + 1}
	}
	for j < len(b) {
		switch c := b[j]; {
		case c == '>':
			t.end, t.self = j+1, b[j-1] == '/'
			return t
		case htmlSpace(c) || c == '/':
			j++
			continue
		}
		k := j + 1 // at least one byte: a stray '=' is a name of its own
		for k < len(b) && !htmlSpace(b[k]) && b[k] != '=' && b[k] != '>' && b[k] != '/' {
			k++
		}
		name, val := string(b[j:k]), ""
		for j = k; j < len(b) && htmlSpace(b[j]); j++ {
		}
		if j < len(b) && b[j] == '=' {
			for j++; j < len(b) && htmlSpace(b[j]); j++ {
			}
			if j < len(b) && (b[j] == '"' || b[j] == '\'') {
				q := bytes.IndexByte(b[j+1:], b[j])
				if q < 0 {
					break
				}
				val, j = string(b[j+1:j+1+q]), j+q+2
			} else {
				for k = j; j < len(b) && !htmlSpace(b[j]) && b[j] != '>'; j++ {
				}
				val = string(b[k:j])
			}
		}
		switch name {
		case "lang":
			t.lang = val
		case "src":
			t.src = val != "" // Vue compiles the content of a script whose src is empty
		case "v-pre":
			t.pre = true
		}
	}
	t.end = -1
	return t
}

// past is the index after the first s in b from i, len(b) for none.
func past(b []byte, i int, s string) int {
	if k := bytes.Index(b[i:], []byte(s)); k >= 0 {
		return i + k + len(s)
	}
	return len(b)
}

// endTag reports whether the end tag </name starts at b[i], in any case as in HTML (</SCRIPT> ends a script).
func endTag(b []byte, i int, name string) bool {
	e := i + 2 + len(name)
	return e <= len(b) && bytes.HasPrefix(b[i:], []byte("</")) && bytes.EqualFold(b[i+2:e], []byte(name)) &&
		(e == len(b) || htmlSpace(b[e]) || b[e] == '>' || b[e] == '/')
}

// commentEnd is the index after the comment at b[i] ('<'), -1 when none starts there: <!-- --> (HTML also ends <!-->
// and <!---> at once), or a bogus comment up to the next '>': <!x, <?x or </ before a non-letter.
func commentEnd(b []byte, i int) int {
	switch {
	case bytes.HasPrefix(b[i:], []byte("<!-->")):
		return i + 5
	case bytes.HasPrefix(b[i:], []byte("<!--->")):
		return i + 6
	case bytes.HasPrefix(b[i:], []byte("<!--")):
		return past(b, i+4, "-->")
	case bytes.HasPrefix(b[i:], []byte("<!")) || bytes.HasPrefix(b[i:], []byte("<?")) ||
		bytes.HasPrefix(b[i:], []byte("</")) && i+2 < len(b) && !letter(b[i+2]):
		return past(b, i+2, ">")
	}
	return -1
}

// rawEnd is the index of the end tag </name at or after i (len(b) for none): the content of a raw-text element ends
// there whatever it holds.
func rawEnd(b []byte, i int, name string) int {
	for {
		k := bytes.Index(b[i:], []byte("</"))
		if k < 0 {
			return len(b)
		}
		if i += k; endTag(b, i, name) {
			return i
		}
		i++
	}
}

// templateEnd is the index after the </template> that closes a template whose content starts at i: comments,
// {{ }} (not inside a v-pre element; pre: the template has v-pre) and the raw text of nested script, style, textarea
// and title elements don't count, nested <template>s do.
func templateEnd(b []byte, i int, pre bool) int {
	depth, mu := 1, -1 // mu: the next {{ at or after i
	vpre, vd := "", 0  // the v-pre element and how deep its own name nests, as interpolation is off until it ends
	if pre {
		vpre, vd = "template", 1
	}
	for i < len(b) {
		if vpre != "" {
			mu = len(b)
		} else if mu < i {
			if mu = bytes.Index(b[i:], []byte("{{")); mu < 0 {
				mu = len(b)
			} else {
				mu += i
			}
		}
		lt := bytes.IndexByte(b[i:mu], '<') // only up to the next {{: a far '<' would be searched again on every {{ }}
		if lt < 0 {
			if mu == len(b) {
				return len(b)
			}
			i = past(b, mu+2, "}}")
			continue
		}
		i += lt
		if k := commentEnd(b, i); k >= 0 {
			i = k
			continue
		}
		if vpre != "" && endTag(b, i, vpre) {
			if vd--; vd == 0 {
				vpre, mu = "", -1
			}
		}
		if endTag(b, i, "template") {
			if depth--; depth == 0 {
				return past(b, i, ">")
			}
			i += 2
			continue
		}
		t := readTag(b, i)
		if t.end < 0 {
			return len(b)
		}
		i = t.end
		switch {
		case t.self:
		case t.name == "script" || t.name == "style" || t.name == "textarea" || t.name == "title":
			i = past(b, rawEnd(b, i, t.name), ">")
		default:
			if t.name == "template" {
				depth++
			}
			if t.name == vpre || vpre == "" && t.pre {
				vpre, vd = t.name, vd+1
			}
		}
	}
	return len(b)
}

// vueBlocks returns the content spans [from, to) of a component's top-level <script> blocks without a src file,
// and their lang attributes. As in Vue's own parser only top-level tags count: every top-level block but an HTML
// <template> is raw text up to its end tag, so a <script> inside the template, a comment or a string is no block.
func vueBlocks(b []byte) (spans [][2]int, langs []string) {
	for i := 0; i < len(b); {
		lt := bytes.IndexByte(b[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		if k := commentEnd(b, i); k >= 0 {
			i = k
			continue
		}
		t := readTag(b, i)
		if t.end < 0 {
			break
		}
		i = t.end
		switch {
		case t.name == "" || t.self:
		case t.name == "template" && (t.lang == "" || t.lang == "html"):
			i = templateEnd(b, i, t.pre)
		default:
			end := rawEnd(b, i, t.name)
			if t.name == "script" && !t.src {
				spans, langs = append(spans, [2]int{i, end}), append(langs, t.lang)
			}
			i = past(b, end, ">")
		}
	}
	return spans, langs
}

// vueScript is the component src with everything but its script blocks blanked, and the extension of their language
// (lang="ts"/"tsx"/"jsx", else JavaScript). Lines stay where they are: a line with no script code is empty; on a line
// shared with a tag (<script>const a = 1) the code is kept at its column and the rest becomes spaces. Trailing
// blanks are dropped. Two blocks (<script> and <script setup>) go into one file, as Vue compiles them; when one starts
// on the line the other ends on, "\r;" ends the first one's line comment and statement. nil: no block to read.
func vueScript(src []byte) (out []byte, ext string, err error) {
	spans, langs := vueBlocks(src)
	if len(spans) == 0 {
		return nil, "", nil
	}
	var ts, x bool
	for _, l := range langs {
		switch l {
		case "", "js", "javascript":
		case "ts", "typescript":
			ts = true
		case "jsx":
			x = true
		case "tsx":
			ts, x = true, true
		default:
			return nil, "", fmt.Errorf("script lang %.40q is not JavaScript or TypeScript", l)
		}
	}
	ext = map[[2]bool]string{{false, false}: ".js", {true, false}: ".ts", {false, true}: ".jsx", {true, true}: ".tsx"}[[2]bool{ts, x}]
	out = make([]byte, 0, len(src)/2)
	last, line, k := 0, 0, 0 // last: len(out) after the line's last non-blank script byte; line: where the line starts
	for i, c := range src {
		for k < len(spans) && i >= spans[k][1] {
			k++
		}
		if k < len(spans) && i == spans[k][0] && last > line {
			// a block on the line another one ends on: end that one's // comment and statement in the tags' spaces
			out[len(out)-2], out[len(out)-1] = '\r', ';'
		}
		switch {
		case c == '\n':
			out = append(out[:last], '\n')
			last, line = len(out), len(out)
		case k < len(spans) && i >= spans[k][0]:
			if out = append(out, c); c != ' ' && c != '\t' && c != '\r' {
				last = len(out)
			}
		default:
			out = append(out, ' ')
		}
	}
	return out[:last], ext, nil
}

// vueScripts writes the script blocks (vueScript) of the components files (paths under root, from sastTargets' walk)
// into a new dir dst as <path><ext>, at most maxBytes and maxFiles in all; files and dirs are world-readable, as the
// sandbox may run as another user (dst's parent keeps others out). A component it could not read (not a regular
// file, over Opengrep's 1 MB, past a cap, an unknown lang) is a blind code gap of its own. n is the files written.
func vueScripts(root *os.Root, files []string, dst string, maxBytes, maxFiles int64) (n int, gaps []coverageGap, err error) {
	if err := os.RemoveAll(dst); err != nil {
		return 0, nil, err
	}
	if err := os.Mkdir(dst, 0o755); err != nil {
		return 0, nil, err
	}
	if err := os.Chmod(dst, 0o755); err != nil { // the umask
		return 0, nil, err
	}
	out, err := os.OpenRoot(dst)
	if err != nil {
		return 0, nil, err
	}
	defer out.Close()
	var total int64
	var held heldGaps // a tree can hold any number of unreadable components
	for _, f := range files {
		why := ""
		if b, err := readTreeFile(root, f, opengrepMaxBytes); err != nil {
			why = "not readable as a regular file"
			if errors.Is(err, fs.ErrPermission) {
				why = "permission denied"
			}
		} else if b == nil { // gone since the walk
			continue
		} else if len(*b) > opengrepMaxBytes {
			why = "over 1 MB"
		} else if s, ext, err := vueScript([]byte(*b)); err != nil {
			why = err.Error()
		} else if s == nil {
			continue
		} else if int64(n) >= maxFiles || total+int64(len(s)) > maxBytes {
			why = "past the scan's size or file limit"
		} else if err := writeReadable(out, f+ext, s); err != nil {
			why = "could not be copied"
		} else {
			n, total = n+1, total+int64(len(s))
		}
		if why != "" {
			held.add(coverageGap{File: f, Check: "code", Ecosystem: "Vue", Count: 1, Examples: []string{why},
				Reason: fmt.Sprintf(vueScriptGapReason, why), blind: true})
		}
	}
	return n, held.list, nil
}

// writeReadable writes name under root, it and its dirs world-readable whatever the umask.
func writeReadable(root *os.Root, name string, b []byte) error {
	if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
		return err
	}
	for d := path.Dir(name); d != "."; d = path.Dir(d) {
		if err := root.Chmod(d, 0o755); err != nil {
			return err
		}
	}
	if err := root.WriteFile(name, b, 0o644); err != nil {
		return err
	}
	return root.Chmod(name, 0o644)
}

const vueScriptGapReason = "Berite could not read the script blocks of this component (%s), so the JavaScript and TypeScript rules did not check them and its earlier findings stay open"
