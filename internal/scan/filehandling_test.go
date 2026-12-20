package scan

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/sarif"
)

// mustFinish fails the test if f has not returned within a second, after opening fifo for writing so a reader blocked
// on it goes.
func mustFinish(t *testing.T, fifo string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		w, _ := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		w.Close()
		<-done
		t.Fatal("blocked on a FIFO")
	}
}

// A FIFO that a redacted Betterleaks path's glob also matches is skipped, not opened blocking, and the path still
// resolves to the secret's file.
func TestScannedFIFO(t *testing.T) {
	dir := t.TempDir()
	tok := "ghp_" + randFrom(alnum, 36)
	os.WriteFile(filepath.Join(dir, "cfg-"+tok+".env"), []byte("TOKEN="+tok+"\n"), 0o600)
	fifo := filepath.Join(dir, "cfg-0.env")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var f string
	mustFinish(t, fifo, func() {
		f, _ = blPath(newSpans(t.Context()), root, "cfg-REDACTED.env", sarif.Region{StartLine: 1, StartColumn: 7, EndLine: 1, EndColumn: 46})
	})
	if f != "cfg-"+tok+".env" {
		t.Errorf("resolved %q", f)
	}
	mustFinish(t, fifo, func() {
		readSpan(nil, root, "cfg-0.env", sarif.Region{StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 2})
	})
}

// The AI code window skips a FIFO at the finding's file instead of blocking the AI worker on it.
func TestReadLinesFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "cfg-0.env")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	var lines []string
	os.WriteFile(filepath.Join(dir, "app.py"), []byte("a\nb\n"), 0o600)
	if lines, _ = readLines(filepath.Dir(dir), dir, "app.py", 1, 5); len(lines) != 2 {
		t.Fatalf("code window: %q", lines)
	}
	mustFinish(t, fifo, func() { lines, _ = readLines(filepath.Dir(dir), dir, "cfg-0.env", 1, 5) })
	if lines != nil {
		t.Errorf("FIFO code window: %q", lines)
	}
}

// Many findings deep in one file read it about once, not once each, and each still gets its own span.
func TestReadSpanOnce(t *testing.T) {
	dir := t.TempDir()
	var b bytes.Buffer
	for range 20_000 { // 1 MB before the secrets
		b.WriteString(strings.Repeat("x", 49) + "\n")
	}
	toks := make([]string, 50)
	for i := range toks {
		toks[i] = "ghp_" + randFrom(alnum, 36)
		b.WriteString("t=" + toks[i] + "\r\n")
	}
	os.WriteFile(filepath.Join(dir, "big.txt"), b.Bytes(), 0o600)
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	c := newSpans(t.Context())
	for i, tok := range slices.Backward(toks) {
		l := 20_001 + i
		if span := readSpan(c, root, "big.txt", sarif.Region{StartLine: l, StartColumn: 4, EndLine: l, EndColumn: 43}); string(span) != tok {
			t.Fatalf("line %d: %q, want %q", l, span, tok)
		}
	}
	if read := maxSpanBytes - c.left; read > 4<<20 {
		t.Errorf("50 spans after a 1 MB prefix read %d bytes", read)
	}
}

// reportBox is a Sandbox that prints a canned report per scanner image.
type reportBox map[string]string

func (b reportBox) Run(_ context.Context, s docker.Spec, stdout func(io.Reader) error) (int, string, error) {
	return 0, "", stdout(strings.NewReader(b[s.Image]))
}
func (reportBox) Internal(context.Context, string) (bool, error)           { return true, nil }
func (reportBox) Members(context.Context, string) ([]docker.Member, error) { return nil, nil }
func (reportBox) RemoveLeftovers(context.Context) (int, error)             { return 0, nil }

// The secrets replay runs after the sandboxes: it stops when the scan's context ends, and past its read budget it
// stops with a gap naming the scanner (its earlier findings stay open) instead of reading on.
func TestSecretsReplayBounds(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "big.txt"), append(bytes.Repeat([]byte("x\n"), 300_000), "t=AKIA0000\n"...), 0o600)
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	res := `{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/big.txt"},` +
		`"region":{"startLine":300001,"startColumn":3,"endLine":300001,"endColumn":10}}}]}`
	gl := `{"version":"2.1.0","runs":[{"results":[` + strings.Repeat(res+",", 9) + res + `]}]}`
	s := &Service{Sandbox: reportBox{gitleaks.image: gl, betterleaks.image: `{"scan":{"state":"complete"}}`}}
	ctx, cancel := context.WithCancel(t.Context())
	n := 0
	_, err := s.runSecrets(ctx, t.TempDir(), docker.Spec{}, root, nil, func(sc *scanner, r *sarif.Result) error {
		if n++; n == 2 {
			cancel()
		}
		normalize(sc, dir, root, r)
		return nil
	})
	if !errors.Is(err, context.Canceled) || n != 2 {
		t.Errorf("canceled: %d results, %v", n, err)
	}
	defer func(b int64) { maxSpanBytes = b }(maxSpanBytes)
	maxSpanBytes = 64 << 10 // the first span's read passes it
	n = 0
	gaps, err := s.runSecrets(t.Context(), t.TempDir(), docker.Spec{}, root, nil, func(sc *scanner, r *sarif.Result) error {
		n++
		normalize(sc, dir, root, r)
		return nil
	})
	if err != nil || n != 1 || len(gaps) != 1 || gaps[0].Scanner != "gitleaks" || !strings.Contains(gaps[0].Reason, "8 GiB") {
		t.Errorf("over budget: %d results, gaps %+v, %v", n, gaps, err)
	}
}

// A redacted path's glob is walked once for a run of its findings, not once each; past the report's candidate reads
// or maxGlobMatches matches, the path stays unresolved.
func TestBlPathGlobOnce(t *testing.T) {
	dir := t.TempDir()
	tok := "ghp_" + randFrom(alnum, 36)
	for _, d := range []string{"d", "e"} {
		os.Mkdir(filepath.Join(dir, d), 0o700)
		os.WriteFile(filepath.Join(dir, d, tok), []byte(strings.Repeat("t="+tok+"\n", 100)), 0o600)
	}
	for i := range 2000 {
		os.Mkdir(filepath.Join(dir, "d", fmt.Sprintf("f%04d", i)), 0o700) // walked, never a candidate
	}
	for i := range maxGlobMatches - 1 {
		os.WriteFile(filepath.Join(dir, "e", fmt.Sprintf("f%04d", i)), nil, 0o600) // a candidate read per finding
	}
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	reg := func(l int) sarif.Region {
		if l == 1 {
			return sarif.Region{StartLine: 1, StartColumn: 3, EndLine: 1, EndColumn: 42}
		}
		return sarif.Region{StartLine: l, StartColumn: 4, EndLine: l, EndColumn: 43}
	}
	c := newSpans(t.Context())
	for l := 1; l <= 100; l++ {
		if f, _ := blPath(c, root, "d/REDACTED", reg(l)); f != "d/"+tok {
			t.Fatalf("line %d: %q", l, f)
		}
	}
	if walked := maxGlobWalk - c.walk; walked > 5000 {
		t.Errorf("100 findings walked %d entries", walked)
	}
	c = newSpans(t.Context())
	for l := 1; l <= maxSpanReads/maxGlobMatches+1; l++ {
		want := "e/" + tok
		if l > maxSpanReads/maxGlobMatches {
			want = "e/REDACTED"
		}
		if f, _ := blPath(c, root, "e/REDACTED", reg(l)); f != want {
			t.Errorf("line %d: %q, want %q", l, f, want)
		}
	}
	os.WriteFile(filepath.Join(dir, "e", "f9999"), nil, 0o600)
	if f, _ := blPath(newSpans(t.Context()), root, "e/REDACTED", reg(1)); f != "e/REDACTED" {
		t.Errorf("over maxGlobMatches: resolved %q", f)
	}
}

// walkRoot walks as fs.WalkDir does (SkipDir on a folder and on a file) without holding a big folder's listing.
func TestWalkRoot(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"a/skip", "a/b", "big", "z"} {
		os.MkdirAll(filepath.Join(dir, d), 0o700)
	}
	for _, f := range []string{"a/b/1", "a/b/2", "a/skip/x", "a/c", "z/1", "z/2", "z/3"} {
		os.WriteFile(filepath.Join(dir, f), nil, 0o600)
	}
	for i := range 10_000 {
		os.WriteFile(filepath.Join(dir, "big", fmt.Sprintf("%05d", i)), nil, 0o600)
	}
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	visit := func(walk func(fs.WalkDirFunc) error) (paths []string) {
		walk(func(p string, d fs.DirEntry, err error) error {
			paths = append(paths, p)
			switch {
			case p == "a/skip" || p == "z/2":
				return fs.SkipDir
			case p == "big":
				return fs.SkipDir
			}
			return nil
		})
		return paths
	}
	want := visit(func(fn fs.WalkDirFunc) error { return fs.WalkDir(root.FS(), ".", fn) })
	if got := visit(func(fn fs.WalkDirFunc) error { return walkRoot(root, ".", fn) }); !slices.Equal(got, want) {
		t.Errorf("walk order %q, want %q", got, want)
	}
	var before, at runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	n := 0
	walkRoot(root, "big", func(p string, d fs.DirEntry, err error) error {
		if n++; n == 5000 {
			runtime.GC()
			runtime.ReadMemStats(&at)
		}
		return nil
	})
	if n != 10_001 || int64(at.HeapAlloc)-int64(before.HeapAlloc) > 512<<10 {
		t.Errorf("%d entries, %d bytes held mid-walk", n, int64(at.HeapAlloc)-int64(before.HeapAlloc))
	}
}

// The other readers of a folder its author fills (a PR's .h folder and .vex/, an unpacked image) read it in batches
// too: a folder of 60,000 entries keeps under 3 MiB of live heap through each. The old whole listings grow with the
// folder (3.5 to 9.7 MB at 30,000); the bound leaves room for other tests' goroutines in the package-wide heap.
func TestFolderReadersHeld(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "1", ".vex"), 0o700)
	for i := range 60_000 {
		os.WriteFile(filepath.Join(dir, "1", ".vex", fmt.Sprintf("%05d", i)), nil, 0o600)
	}
	tree, _ := os.OpenRoot(filepath.Join(dir, "1"))
	defer tree.Close()
	image, _ := os.OpenRoot(dir)
	defer image.Close()
	for name, read := range map[string]func(){
		"objcHeaderGaps": func() { objcHeaderGaps(tree, []coverageGap{{File: ".vex/x.h"}}) },
		"readVEXFiles":   func() { readVEXFiles(tree) },
		"cryptoFiles":    func() { cryptoFiles(dir) },
		"chownTree":      func() { chownTree(image, os.Getuid(), os.Getgid()) },
	} {
		if held := peakHeld(read); held > 3<<20 {
			t.Errorf("%s: %d bytes held", name, held)
		} else {
			t.Logf("%s: %d KiB held", name, held>>10)
		}
	}
}

// peakHeld is the most live heap f holds over the heap before it, sampled after a GC each time by another goroutine.
func peakHeld(f func()) (peak int64) {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	base := int64(m.HeapAlloc)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		var s runtime.MemStats
		for {
			runtime.GC()
			runtime.ReadMemStats(&s)
			peak = max(peak, int64(s.HeapAlloc)-base)
			select {
			case <-done:
				return
			default:
			}
		}
	})
	f()
	close(done)
	wg.Wait()
	return peak
}

// An index cannot make copyTracked read or keep more than a real tree needs: a name of maxIndexName bytes or more
// (read whole, or rebuilt by v4 prefix compression) fails git_unsupported; names over maxTrackedNames fail
// repo_too_large with no retry.
func TestCopyTrackedNameBytes(t *testing.T) {
	long := "zz/" + strings.Repeat(strings.Repeat("a", 200)+"/", 163) + "f" // 32,767 bytes, absent from the work tree
	for _, c := range []struct {
		suffixes []string // v4 entries, each keeping all of the previous name
		class    string
	}{
		{append([]string{long}, make([]string, 1023)...), "repo_too_large"}, // 1,024 entries repeat it: 32 MiB of names
		{[]string{long + long + long}, "git_unsupported"},                   // one 96 KiB name
		{[]string{long, long, long}, "git_unsupported"},                     // a 96 KiB name from 32 KiB suffixes
	} {
		src := t.TempDir()
		os.Mkdir(filepath.Join(src, ".git"), 0o700)
		b := binary.BigEndian.AppendUint32([]byte("DIRC\x00\x00\x00\x04"), uint32(len(c.suffixes)))
		for _, s := range c.suffixes {
			e := make([]byte, 62)
			binary.BigEndian.PutUint32(e[24:], 0o100644)
			binary.BigEndian.PutUint16(e[60:], 0xfff)
			b = append(append(append(append(b, e...), 0), s...), 0) // strip 0 bytes of the previous name
		}
		os.WriteFile(filepath.Join(src, ".git", "index"), append(b, make([]byte, 20)...), 0o600)
		root, _ := os.OpenRoot(src)
		var ce *classErr
		_, err := copyTracked(root, filepath.Join(t.TempDir(), "src"), false, 300_000, 2<<30)
		if root.Close(); !errors.As(err, &ce) || ce.class != c.class || c.class == "repo_too_large" && !errors.Is(err, queue.ErrNoRetry) {
			t.Errorf("%d entries: %.300v, want %s", len(c.suffixes), err, c.class)
		}
	}
}

// A tracked file the work tree replaced with a symlink is skipped, not copied from its target, and the copied bytes
// are capped: over maxBytes fails repo_too_large with no retry.
func TestCopyTrackedLinksBytes(t *testing.T) {
	src := gitRepo(t, "2")
	os.Remove(filepath.Join(src, "a.txt"))
	os.Symlink(".env", filepath.Join(src, "a.txt")) // the untracked .env holds "secret"
	root, _ := os.OpenRoot(src)
	defer root.Close()
	dst := filepath.Join(t.TempDir(), "src")
	if _, err := copyTracked(root, dst, false, 300_000, 2<<30); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "a.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("symlinked a.txt copied: %q %v", b, err)
	}
	var ce *classErr
	if _, err := copyTracked(root, filepath.Join(t.TempDir(), "src"), false, 300_000, 2); !errors.As(err, &ce) ||
		ce.class != "repo_too_large" || !errors.Is(err, queue.ErrNoRetry) || !strings.Contains(err.Error(), "BERITE_REPO_MAX_BYTES") {
		t.Errorf("over 2 bytes: %v", err)
	}
	if _, err := copyTracked(root, filepath.Join(t.TempDir(), "src"), false, 300_000, int64(len(".env\nbin/\n")+2)); err != nil {
		t.Errorf("exactly at the cap: %v", err)
	}
}
