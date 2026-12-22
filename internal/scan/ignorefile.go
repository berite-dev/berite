package scan

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// .beriteignore: gitignore-style path patterns at the root of the scanned tree. A sast, iac, dependency or license
// finding (never a secret) whose file matches is ignored with reason ignore_file; the worker recomputes that on every
// scan, so removing a pattern reopens its findings, while a hand-made ignore (false_positive, accepted_risk) is sticky.

const (
	ignoreName        = ".beriteignore"
	maxIgnoreBytes    = 64 << 10
	maxIgnorePatterns = 1000
	maxIgnoreLine     = 400 // bytes; the note "<pattern> (line N)" must fit ignored_note's 500 characters
)

// ignoreRule is one pattern line.
type ignoreRule struct {
	line    int
	text    string // the line as written (trailing spaces cut), for the note
	neg     bool   // "!pattern": a match keeps the file in
	dirOnly bool   // "pattern/": matches folders only
	re      *regexp.Regexp
	lits    []string // the pattern's literal runs: a path that lacks one cannot match, so re never runs on it
	// shortcut: 1,000 lines whose literals are in every path still run 1M regexes (~0.3 s; ~5 s under -race); a regexp-free glob matcher if that ever matters.
}

// hits reports whether r matches file (a slash path relative to the root) or one of its folders; a dirOnly rule only
// its folders. So "rules/js/" ignores every file under it. One match per rule: re itself ends in "(/.*)?$".
func (r *ignoreRule) hits(file string) bool {
	for _, l := range r.lits {
		if !strings.Contains(file, l) {
			return false
		}
	}
	return r.re.MatchString(file)
}

// matchIgnore returns the last rule that hits file, nil if none does or that one is a "!" rule. Unlike git, "!" can
// take a file back out of an ignored folder.
func matchIgnore(rules []ignoreRule, file string) *ignoreRule {
	file = strings.TrimPrefix(strings.TrimPrefix(file, "./"), "/")
	for i := len(rules) - 1; i >= 0; i-- {
		if rules[i].hits(file) {
			if rules[i].neg {
				return nil
			}
			return &rules[i]
		}
	}
	return nil
}

// compileIgnore turns one pattern into a rule (gitignore(5): "*", "?", "[…]", "**/", "/**", "/**/", a leading or
// middle "/" anchors to the root, a trailing "/" means folders, "\" escapes). re nil = the pattern is the root itself.
func compileIgnore(s string) (ignoreRule, error) {
	r := ignoreRule{text: s}
	p := s
	if strings.HasPrefix(p, "!") {
		r.neg, p = true, p[1:]
	} else if strings.HasPrefix(p, `\!`) || strings.HasPrefix(p, `\#`) {
		p = p[1:]
	}
	if strings.HasSuffix(p, "/") {
		r.dirOnly, p = true, strings.TrimRight(p, "/")
	}
	anchored := strings.Contains(p, "/")
	if p = strings.TrimPrefix(p, "/"); p == "" {
		return r, nil
	}
	var b, run strings.Builder
	flush := func() {
		if run.Len() > 0 && !slices.Contains(r.lits, run.String()) {
			r.lits = append(r.lits, run.String())
		}
		run.Reset()
	}
	b.WriteString("^")
	if !anchored {
		b.WriteString("(?:.*/)?")
	}
	for i := 0; i < len(p); {
		switch {
		case strings.HasPrefix(p[i:], "**/") && (i == 0 || p[i-1] == '/'):
			b.WriteString("(?:.*/)?")
			for i += 3; strings.HasPrefix(p[i:], "**/"); i += 3 { // "**/**/" = "**/", as in git; one group per run
			}
		case p[i:] == "/**":
			b.WriteString("/.*")
			i += 3
		case p[i] == '*':
			for i < len(p) && p[i] == '*' {
				i++
			}
			b.WriteString("[^/]*")
		case p[i] == '?':
			b.WriteString("[^/]")
			i++
		case p[i] == '[':
			j := i + 1
			if j < len(p) && (p[j] == '!' || p[j] == '^') {
				j++
			}
			if j < len(p) && p[j] == ']' {
				j++
			}
			end := strings.IndexByte(p[j:], ']')
			if end < 0 {
				return r, errors.New("unclosed [")
			}
			body, neg := p[i+1:j+end], false
			if body[0] == '!' || body[0] == '^' {
				body, neg = body[1:], true
			}
			b.WriteString("[")
			if neg {
				b.WriteString("^/")
			}
			for _, c := range body {
				if c == '-' {
					b.WriteByte('-')
				} else {
					b.WriteString(regexp.QuoteMeta(string(c)))
				}
			}
			b.WriteString("]")
			i = j + end + 1
		case p[i] == '\\':
			if i+1 == len(p) {
				return r, errors.New("trailing backslash")
			}
			c, n := utf8.DecodeRuneInString(p[i+1:])
			b.WriteString(regexp.QuoteMeta(string(c)))
			run.WriteRune(c)
			i += 1 + n
			continue
		default:
			c, n := utf8.DecodeRuneInString(p[i:])
			b.WriteString(regexp.QuoteMeta(string(c)))
			run.WriteRune(c)
			i += n
			continue
		}
		flush() // a wildcard ends the literal run
	}
	flush()
	// The path itself or a path under it (a folder): one regex, not one per ancestor folder.
	if r.dirOnly {
		b.WriteString("/.*$")
	} else {
		b.WriteString("(?:/.*)?$")
	}
	var err error
	r.re, err = regexp.Compile(b.String())
	return r, err
}

const (
	ignoreBadReason   = "These .beriteignore lines could not be read, so they were not applied"
	ignoreBroadReason = "These .beriteignore patterns match half or more of the scanned files, so they were not applied; name the folders or files to ignore instead"
	ignoreAllReason   = "Together, these .beriteignore patterns match half or more of the scanned files, so none of them were applied; name the folders or files to ignore instead"
)

// parseIgnore reads a .beriteignore: a leading BOM is cut, blank and "#" lines are skipped; a line that is not valid
// UTF-8, too long, past maxIgnorePatterns or not a valid pattern is a bad line. Over-broad: a line that
// matches the root itself, or ≥ 50 % of files (the scanned tree's files, see treeFiles; nil = not checked), and then
// the whole file if its patterns together still match ≥ 50 %. None of these are applied; each kind is one coverage gap
// (first 5 lines as examples). A file over maxIgnoreBytes or with a NUL byte (binary) is not applied at all.
func parseIgnore(data string, files []string) (rules []ignoreRule, gaps []coverageGap) {
	whole := func(why, what string) []coverageGap {
		return []coverageGap{{File: ignoreName, Check: "ignore_file", Count: 1, Examples: []string{why},
			Reason: "The .beriteignore file is " + what + ", so none of it was applied"}}
	}
	switch {
	case len(data) > maxIgnoreBytes:
		return nil, whole("over "+strconv.Itoa(maxIgnoreBytes>>10)+" KiB", "too large")
	case strings.IndexByte(data, 0) >= 0:
		return nil, whole("NUL bytes", "binary")
	}
	data = strings.TrimPrefix(data, "\ufeff") // Notepad, PowerShell 5 and "UTF-8 with signature" write one; git skips it
	bad := coverageGap{File: ignoreName, Check: "ignore_file", Reason: ignoreBadReason}
	broad := coverageGap{File: ignoreName, Check: "ignore_file", Reason: ignoreBroadReason}
	all := coverageGap{File: ignoreName, Check: "ignore_file", Reason: ignoreAllReason}
	add := func(g *coverageGap, ln int, what string) {
		if g.Count++; len(g.Examples) < 5 {
			g.Examples = append(g.Examples, fmt.Sprintf("line %d: %s", ln, what))
		}
	}
	for i, line := range strings.Split(data, "\n") {
		ln := i + 1
		line = strings.TrimSuffix(line, "\r")
		if t := strings.TrimRight(line, " "); strings.HasSuffix(t, `\`) && len(t) < len(line) {
			line = t + " " // "\ " keeps one trailing space
		} else {
			line = t
		}
		switch {
		case line == "" || line[0] == '#':
			continue
		case !utf8.ValidString(line):
			add(&bad, ln, "not UTF-8")
			continue
		case len(line) > maxIgnoreLine:
			add(&bad, ln, "over "+strconv.Itoa(maxIgnoreLine)+" bytes")
			continue
		case len(rules) == maxIgnorePatterns:
			add(&bad, ln, "over "+strconv.Itoa(maxIgnorePatterns)+" patterns")
			continue
		}
		r, err := compileIgnore(line)
		switch {
		case err != nil:
			add(&bad, ln, line+" ("+err.Error()+")")
		case r.re == nil: // "/", "!/": the root itself
			add(&broad, ln, line)
		default:
			r.line = ln
			rules = append(rules, r)
		}
	}
	// Breadth by the tree, not by probe names: first each line on its own, then what is left together.
	if len(files) > 0 && len(rules) > 0 {
		hits := make([]int, len(rules))
		hit := make([]bool, len(files)*len(rules)) // [file*len(rules)+rule]: "together" reuses it, no second regex pass
		same := map[string]int{}                   // a repeated pattern is matched once
		for j := range rules {
			if rules[j].neg {
				continue
			}
			k, dup := same[rules[j].re.String()]
			if !dup {
				same[rules[j].re.String()] = j
			}
			for i, f := range files {
				if dup && hit[i*len(rules)+k] || !dup && rules[j].hits(f) {
					hits[j]++
					hit[i*len(rules)+j] = true
				}
			}
		}
		kept := rules[:0:0]
		pos := make([]bool, len(rules)) // kept and not "!": "!" lines never lower the share
		for j, r := range rules {
			if 2*hits[j] >= len(files) {
				add(&broad, r.line, fmt.Sprintf("%s (%d %% of files)", r.text, 100*hits[j]/len(files)))
			} else {
				kept, pos[j] = append(kept, r), !r.neg
			}
		}
		n := 0
		for i := range files {
			for j := range rules {
				if pos[j] && hit[i*len(rules)+j] {
					n++
					break
				}
			}
		}
		if rules = kept; 2*n >= len(files) {
			all.Examples = []string{fmt.Sprintf("together: %d of %d files", n, len(files))}
			for _, r := range rules {
				add(&all, r.line, r.text)
			}
			rules = nil
		}
	}
	for _, g := range []coverageGap{bad, broad, all} {
		if g.Count > 0 {
			gaps = append(gaps, g)
		}
	}
	return rules, gaps
}

var (
	errSymlink    = errors.New("a symlink, not a regular file")
	errNotRegular = errors.New("not a regular file")
)

// openRegular opens the regular file name under root for reading. O_NONBLOCK so a FIFO there cannot hang the worker;
// anything but a regular file is errNotRegular, a symlink errSymlink (os.Root follows in-root links and ignores
// O_NOFOLLOW, so the name's own Lstat must be the opened file). No file: an fs.ErrNotExist error.
func openRegular(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		// a dangling symlink, or one out of the tree that os.Root refuses before O_NOFOLLOW: say so, not the raw error
		if fi, lerr := root.Lstat(name); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
			return nil, errSymlink
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errNotRegular
	}
	if li, err := root.Lstat(name); err != nil || !os.SameFile(fi, li) {
		f.Close()
		return nil, errSymlink
	}
	return f, nil
}

// readTreeFile reads the file name under root (openRegular): nil if there is none; at most max+1 bytes (the parser
// refuses more).
func readTreeFile(root *os.Root, name string, max int64) (*string, error) {
	f, err := openRegular(root, name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	s := string(b)
	return &s, nil
}

// maxShareFiles caps the files the over-broad check matches against (rules × files regex runs, twice): past it, an
// even sample of the walk order. maxSharePath leaves out deeper paths, which a PR author controls and which cost a
// regex run per byte. shortcut: a sample, so the share is ±~3 % on huge trees; fine for a 50 % line.
const (
	maxShareFiles = 1000
	maxSharePath  = 256
)

// treeFiles lists the regular files under root as slash paths, as the over-broad check sees the tree: .git and
// node_modules skipped, like the other walks (a `node_modules/` line must not count as half the tree), and paths over
// maxSharePath bytes. nil on an empty tree.
func treeFiles(root *os.Root) (files []string) {
	walkRoot(root, ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
		case d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || len(p) > maxSharePath):
			return fs.SkipDir
		case d.Type().IsRegular() && len(p) <= maxSharePath:
			files = append(files, p)
		}
		return nil
	})
	if n := len(files); n > maxShareFiles {
		sample := make([]string, maxShareFiles)
		for i := range sample {
			sample[i] = files[i*n/maxShareFiles]
		}
		files = sample
	}
	return files
}

// walkDirBatch is how many entries walkRoot reads and holds at a time in a top-level folder; a folder n levels down
// holds walkDirBatch/n, so the batches held down a deep tree add up to ~walkDirBatch × ln(depth), not × depth.
// shortcut: each open level still holds an fd and Go's 8 KiB directory buffer (3.4 MiB at 430 levels); cap the depth
// if trees deeper than PATH_MAX allows show up.
const walkDirBatch = 256

// walkRoot is fs.WalkDir(root.FS(), dir, fn) without holding a whole folder's listing: os.Root's FS reads a folder in
// one go, lstats and sorts every entry, and a PR author picks how many a folder holds (the tree caps count files,
// not entries per folder). It reads a batch of entries at a time, each batch in lexical order, so a folder of up to
// its batch is walked in fs.WalkDir's order. shortcut: a bigger folder is walked in batch order, not
// lexical order; nothing here depends on the order across batches.
func walkRoot(root *os.Root, dir string, fn fs.WalkDirFunc) error {
	fi, err := root.Stat(dir)
	if err != nil {
		err = fn(dir, nil, err)
	} else {
		err = walkRootDir(root, dir, fs.FileInfoToDirEntry(fi), fn)
	}
	if err == fs.SkipDir || err == fs.SkipAll {
		return nil
	}
	return err
}

// walkRootDir is fs.WalkDir's walkDir on batches.
func walkRootDir(root *os.Root, p string, d fs.DirEntry, fn fs.WalkDirFunc) error {
	if err := fn(p, d, nil); err != nil || !d.IsDir() {
		if err == fs.SkipDir && d.IsDir() {
			err = nil
		}
		return err
	}
	f, err := root.Open(p)
	if err == nil {
		defer f.Close()
	}
	for err == nil {
		var ents []fs.DirEntry
		if ents, err = f.ReadDir(max(1, walkDirBatch/(strings.Count(p, "/")+1))); err == io.EOF {
			return nil
		}
		slices.SortFunc(ents, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
		for _, e := range ents {
			if err := walkRootDir(root, path.Join(p, e.Name()), e, fn); err == fs.SkipDir {
				return nil
			} else if err != nil {
				return err
			}
		}
	}
	if err = fn(p, d, err); err == fs.SkipDir { // the second call reports the read error, as fs.WalkDir's
		err = nil
	}
	return err
}

// ignoreSrc is one .beriteignore to apply and the tree its over-broad share is measured on.
type ignoreSrc struct {
	data  *string   // nil: there is none
	err   error     // it could not be read: a gap, nothing applied
	files []string  // its tree's files (treeFiles, or the branch's from cloneScript); nil: the owner's, no 50 % check
	label string    // the gaps' file: "" = .beriteignore
	vex   []vexFile // the same branch's VEX files, which a PR/MR scan reads from there too
}

// owners reports whether src is byte-identical to def, the default branch's .beriteignore, and so the owner's file:
// it then gets no 50 % check. Never when either could not be read (no data); a file
// cut at the size limit is over it, so parseIgnore refuses all of it anyway.
func (src ignoreSrc) owners(def ignoreSrc) bool {
	return src.data != nil && def.data != nil && *src.data == *def.data
}

// ownIgnore reads the .beriteignore of the tree the scanners saw (droot: root itself, or a tracked-only scan's copy,
// which skips symlinks: one in root is still refused). def nil (a path scan, the default branch): the owner's own
// input, no 50 % check. Else (another ref of a repo) only when it is def's bytes; otherwise its share is measured.
func ownIgnore(root, droot *os.Root, def *ignoreSrc) (own ignoreSrc) {
	if fi, err := root.Lstat(ignoreName); droot != root && err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		own.err = errors.New("a symlink, not a regular file")
	} else {
		own.data, own.err = readTreeFile(droot, ignoreName, maxIgnoreBytes)
	}
	if def != nil && !own.owners(*def) {
		own.files = treeFiles(droot)
	}
	return own
}

// applyIgnoreFile applies srcs (one; a PR/MR into another branch: the target's, then the default branch's)
// to the findings of scan scanID on asset, before keepOpen and finish. An open sast/iac/dependency/license finding
// this scan reported whose file every src matches is ignored (ignore_file, note "<pattern> (line N)" from the first);
// an ignore_file finding that no longer matches is open again (finish then fixes it if this scan could have seen it and
// did not). An ignore_file finding this scan did not report keeps its ignore while its pattern is there. Hand-made
// ignores and secrets are never touched. It stores scan.ignore_file {patterns (the first's), ignored, gaps (all)}
// (NULL without any file) and returns the gaps for coverage_gaps.
func (s *Service) applyIgnoreFile(ctx context.Context, scanID int64, asset string, srcs ...ignoreSrc) ([]coverageGap, error) {
	sets := make([][]ignoreRule, len(srcs))
	var gaps []coverageGap
	has := false // any file at all (else scan.ignore_file stays NULL)
	for i, src := range srcs {
		var g []coverageGap
		switch {
		case src.err != nil:
			g = []coverageGap{{File: ignoreName, Check: "ignore_file", Count: 1, Examples: []string{src.err.Error()},
				Reason: "The .beriteignore file could not be read, so none of it was applied"}}
		case src.data != nil:
			sets[i], g = parseIgnore(*src.data, src.files)
		}
		for j := range g {
			g[j].File = cmp.Or(src.label, ignoreName)
		}
		gaps, has = append(gaps, g...), has || src.data != nil || src.err != nil
	}
	match := func(file string) *ignoreRule { // every file must ignore it: the stricter of the target's and the default's
		var first *ignoreRule
		for i := range sets {
			r := matchIgnore(sets[i], file)
			if r == nil {
				return nil
			}
			first = cmp.Or(first, r)
		}
		return first
	}
	rows, _ := s.Pool.Query(ctx, `SELECT id, coalesce(file, ''), last_seen_scan_id = $2, ignored_reason IS NOT NULL FROM finding
		WHERE asset = $1 AND kind IN ('sast', 'iac', 'dependency', 'license')
		AND (ignored_reason = 'ignore_file' OR status = 'open' AND last_seen_scan_id = $2)`, asset, scanID)
	var ign, reopen []int64
	var notes []string
	var id int64
	var file string
	var seen, byFile bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &file, &seen, &byFile}, func() error {
		if err := ctx.Err(); err != nil {
			return err // the scan's deadline holds here too
		}
		switch r := match(file); {
		case r != nil && seen:
			ign, notes = append(ign, id), append(notes, r.text+" (line "+strconv.Itoa(r.line)+")")
		case r == nil && byFile:
			reopen = append(reopen, id)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return gaps, pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		// The status guards keep a hand-made ignore set meanwhile through PATCH /v1/findings.
		tag, err := tx.Exec(ctx, `UPDATE finding f SET status = 'ignored', ignored_reason = 'ignore_file', ignored_note = v.note,
			ignored_at = coalesce(f.ignored_at, now()) FROM unnest($1::bigint[], $2::text[]) v(id, note)
			WHERE f.id = v.id AND (f.status = 'open' OR f.ignored_reason = 'ignore_file')`, ign, notes)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE finding SET status = 'open', ignored_reason = NULL, ignored_note = NULL, ignored_at = NULL
			WHERE id = ANY($1) AND ignored_reason = 'ignore_file'`, reopen); err != nil {
			return err
		}
		var summary []byte // NULL: no .beriteignore
		if has {
			n := 0
			for _, g := range gaps {
				n += g.Count
			}
			summary, _ = json.Marshal(map[string]int{"patterns": len(sets[0]), "ignored": int(tag.RowsAffected()), "gaps": n})
		}
		_, err = tx.Exec(ctx, `UPDATE scan SET ignore_file = $2 WHERE id = $1`, scanID, summary)
		return err
	})
}
