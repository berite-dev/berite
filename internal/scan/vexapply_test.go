package scan

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"
)

// Repo VEX files: .openvex.json and the .json files right inside .vex/ are read through os.Root (a leading BOM
// dropped); a .txt there is not a VEX file; a nested folder, a symlink, a FIFO (without hanging), a file over 1 MiB,
// CSAF, malformed JSON, a .vex that is a file and more than 32 files are each a vex gap, never applied in part.
func TestReadVEXFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc := openVEXDoc("https://example.com/v", 1, "2026-11-01T00:00:00Z", ovStmt("CVE-2026-1", "pkg:npm/a@1.0.0", "not_affected", ""))
	write(vexFileName, "\uFEFF"+doc)
	write(".vex/a.json", doc)
	write(".vex/notes.txt", "not VEX")
	write(".vex/nested/b.json", doc)
	write(".vex/big.json", `{"x":"`+strings.Repeat("a", maxVEXFile)+`"}`)
	write(".vex/csaf.json", `{"document":{"csaf_version":"2.0"}}`)
	write(".vex/broken.json", `{"@context":`)
	write("outside.json", doc)
	os.Symlink("../outside.json", filepath.Join(dir, ".vex/link.json"))
	os.Symlink("../../out-of-tree.json", filepath.Join(dir, ".vex/escape.json")) // os.Root refuses it before O_NOFOLLOW
	if err := syscall.Mkfifo(filepath.Join(dir, ".vex/fifo.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	done := make(chan []vexFile)
	go func() { done <- readVEXFiles(root) }()
	var files []vexFile
	select {
	case files = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("readVEXFiles hangs (FIFO)")
	}
	stmts, read, _, gaps := parseVEXFiles(files, "", time.Now())
	got := map[string]string{}
	for _, g := range gaps {
		got[g.File] = g.Examples[0]
	}
	want := map[string]string{
		".vex/big.json":    "over 1 MiB",
		".vex/broken.json": "invalid VEX: the JSON ends early",
		".vex/csaf.json":   "CSAF is not supported",
		".vex/fifo.json":   "not a regular file",
		".vex/link.json":   "a symlink",
		".vex/escape.json": "a symlink",
		".vex/nested":      "a folder",
	}
	for f, w := range want {
		if !strings.Contains(got[f], w) {
			t.Errorf("gap for %s: %q, want %q", f, got[f], w)
		}
	}
	if read != 2 || len(stmts) != 2 || len(gaps) != len(want) || stmts[0].Source != vexFileName || stmts[1].Source != ".vex/a.json" {
		t.Errorf("read %d, statements %+v, gaps %+v", read, stmts, gaps)
	}

	// .vex as a file; then 40 files in .vex: 32 read, one gap for the rest.
	os.RemoveAll(filepath.Join(dir, ".vex"))
	write(".vex", doc)
	if _, _, _, gaps := parseVEXFiles(readVEXFiles(root), "", time.Now()); len(gaps) != 1 || gaps[0].File != ".vex" || gaps[0].Examples[0] != "not a folder" {
		t.Errorf(".vex as a file: %+v", gaps)
	}
	os.Remove(filepath.Join(dir, ".vex"))
	os.Remove(filepath.Join(dir, vexFileName))
	for i := range 40 {
		write(".vex/"+string(rune('a'+i/26))+string(rune('a'+i%26))+".json", doc)
	}
	if _, read, _, gaps := parseVEXFiles(readVEXFiles(root), " (default branch)", time.Now()); read != maxVEXFiles || len(gaps) != 1 ||
		gaps[0].File != ".vex (default branch)" || !strings.Contains(gaps[0].Reason, "More than 32") {
		t.Errorf("40 files: %d read, gaps %+v", read, gaps)
	}
}

// Reading stops once the files pass 8 MiB together, so 33 files of 1 MiB never sit in the worker at once; each file
// left is a gap.
func TestReadVEXFilesTreeCap(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, ".vex"), 0o700)
	for i := range 12 {
		if err := os.WriteFile(filepath.Join(dir, ".vex", string(rune('a'+i))+".json"), make([]byte, maxVEXFile), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	files, held := readVEXFiles(root), 0
	for _, f := range files {
		held += len(f.data)
	}
	_, _, _, gaps := parseVEXFiles(files, "", time.Now())
	over := 0
	for _, g := range gaps {
		if strings.Contains(g.Examples[0], "over 8 MiB together") {
			over++
		}
	}
	if len(files) != 12 || held > maxVEXTree+maxVEXFile || over != 4 {
		t.Errorf("%d files, %d MiB held, %d gaps over 8 MiB together; want 12, at most 9, 4", len(files), held>>20, over)
	}
}

// On a path scan .vex/ names are read from the folder as they are: one outside the clone's name set (letters,
// digits, space and . _ / -), such as bidi, ESC, BEL or newline, is not read but a gap, as on a clone, and the gap
// names the file without those characters.
func TestReadVEXFilesOddNames(t *testing.T) {
	dir := t.TempDir()
	doc := openVEXDoc("https://example.com/v", 1, "2026-11-01T00:00:00Z", ovStmt("CVE-2026-1", "pkg:npm/a@1.0.0", "not_affected", ""))
	names := []string{"\u202eevil\x1b[2J\x07.json", "\x1b[31mred.json", "a\nb\u202e<img src=x onerror=alert(1)>.json", "ok -_.json"}
	for _, n := range names {
		os.MkdirAll(filepath.Join(dir, ".vex"), 0o700)
		if err := os.WriteFile(filepath.Join(dir, ".vex", n), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	stmts, read, _, gaps := parseVEXFiles(readVEXFiles(root), "", time.Now())
	if read != 1 || len(stmts) != 1 || stmts[0].Source != ".vex/ok -_.json" || len(gaps) != 3 {
		t.Fatalf("read %d, statements %+v, gaps %+v", read, stmts, gaps)
	}
	for _, g := range gaps {
		if g.Examples[0] != "not read: its name has characters other than letters, digits, space and . _ / -" ||
			strings.ContainsFunc(g.File, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
			t.Errorf("gap %q: %q", g.File, g.Examples[0])
		}
	}
}

// readCounter counts the bytes a handler pulls from a request body.
type readCounter struct {
	r io.Reader
	n int
}

func (c *readCounter) Read(p []byte) (int, error) { n, err := c.r.Read(p); c.n += n; return n, err }

// An upload waits for the import slot before it reads or parses the body, so parallel uploads cannot
// each hold a parse's memory.
func TestPostVEXBusy(t *testing.T) {
	importSlot <- struct{}{}
	defer func() { <-importSlot }()
	body := &readCounter{r: strings.NewReader(openVEXDoc("https://example.com/v", 1, "2026-11-01T00:00:00Z", ovStmt("CVE-2026-1", "pkg:npm/a@1.0.0", "not_affected", "")))}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/v1/vex?asset=shop", body)
	r.Header.Set("Content-Type", "application/openvex+json")
	(&Service{}).PostVEX(w, r)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "10" || body.n != 0 {
		t.Errorf("busy: %d Retry-After %q, %d bytes read: %s", w.Code, w.Header().Get("Retry-After"), body.n, w.Body)
	}
}
