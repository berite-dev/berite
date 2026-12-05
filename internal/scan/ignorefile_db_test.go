package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
)

// TestIgnoreFileLifecycle on the DB, without scanners: findings are upserted as a scan would, then
// applyIgnoreFile and finish run. A matching sast/iac finding is ignored (ignore_file, note "<pattern> (line N)"), a
// secret never; a hand-made ignore stays as it is; changing or removing the pattern reopens; an ignore_file finding no
// scan reports any more and no pattern covers is fixed. Ignored findings are not counted open or new. The SARIF export
// marks them inSource. Needs DATABASE_URL (throwaway DB).
func TestIgnoreFileLifecycle(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	asset := "/test-ignorefile-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() {
		c := context.Background()
		pool.Exec(c, "DELETE FROM finding WHERE asset = $1", asset)
		pool.Exec(c, "DELETE FROM scan WHERE path = $1", asset)
	})
	s := &Service{Pool: pool, BlobDir: t.TempDir()}
	all := map[string]up{
		"A": {kind: "sast", scanner: "bandit", ruleID: "B1", file: "rules/js/a.ts", severity: "high"},
		"B": {kind: "iac", scanner: "trivy", ruleID: "T1", file: "rules/js/main.tf", severity: "medium"},
		"C": {kind: "secret", scanner: "gitleaks", ruleID: "aws", file: "rules/js/key.txt", line: 1, severity: "high"},
		"D": {kind: "sast", scanner: "bandit", ruleID: "B2", file: "src/app.py", severity: "high"},
		"E": {kind: "dependency", scanner: "grype", ruleID: "CVE-1", file: "rules/js/package-lock.json", severity: "high"},
		"F": {kind: "license", scanner: "grant", ruleID: "license-denied", file: "rules/js/new/package-lock.json", severity: "low"},
	}
	tree := []string{"rules/js/a.ts", "src/app.py", "src/b.py", "README.md", "go.mod"}
	scan := func(file *string, keys string, more ...ignoreSrc) (sc scanRow) {
		t.Helper()
		var id int64
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, 'gitleaks', 'running') RETURNING id", asset).Scan(&id); err != nil {
			t.Fatal(err)
		}
		queue, flush := s.upserter(ctx, id, "", asset)
		for _, k := range keys {
			u := all[string(k)]
			u.key, u.title = asset+string(k), string(k)
			if err := queue(u); err != nil {
				t.Fatal(err)
			}
		}
		if err := flush(); err != nil {
			t.Fatal(err)
		}
		gaps, err := s.applyIgnoreFile(ctx, id, asset, append([]ignoreSrc{{data: file, files: tree}}, more...)...)
		if err == nil {
			err = s.finish(ctx, id, asset, len(keys), nil, gaps)
		}
		if err == nil {
			err = s.writeSARIF(ctx, id, filepath.Join(s.BlobDir, strconv.FormatInt(id, 10)+".sarif"))
		}
		if err != nil {
			t.Fatal(err)
		}
		json.Unmarshal(call(t, s.Get, "/v1/scans/x", "id", strconv.FormatInt(id, 10)).Body.Bytes(), &sc)
		return sc
	}
	state := func() string { // "<key>=<status>[:<reason>:<note>]" in key order
		t.Helper()
		rows, _ := pool.Query(ctx, `SELECT title || '=' || status || coalesce(':' || ignored_reason, '') || coalesce(':' || ignored_note, '')
			FROM finding WHERE asset = $1 ORDER BY title`, asset)
		var out []string
		for rows.Next() {
			var x string
			rows.Scan(&x)
			out = append(out, x)
		}
		return strings.Join(out, " ")
	}
	str := func(s string) *string { return &s }

	// 0. No .beriteignore: everything open, ignore_file null. Then E is ignored by hand.
	sc := scan(nil, "ABCDE")
	if *sc.Findings != 5 || string(sc.IgnoreFile) != "null" {
		t.Fatalf("scan 0: %d open, ignore_file %s", *sc.Findings, sc.IgnoreFile)
	}
	pool.Exec(ctx, `UPDATE finding SET status = 'ignored', ignored_reason = 'false_positive', ignored_note = 'by hand', ignored_at = now()
		WHERE key = $1`, asset+"E")

	// 1. rules/js/ ignores A, B and the new F (not new: ignored); the secret C stays open; E keeps its own reason; "*" is a gap.
	sc = scan(str("# fixtures\nrules/js/\n*\n"), "ABCDEF")
	want := "A=ignored:ignore_file:rules/js/ (line 2) B=ignored:ignore_file:rules/js/ (line 2) C=open D=open " +
		"E=ignored:false_positive:by hand F=ignored:ignore_file:rules/js/ (line 2)"
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	if got := state(); got != want || *sc.Findings != 2 || *sc.NewFindings != 0 || string(sc.IgnoreFile) != `{"gaps":1,"ignored":3,"patterns":1}` ||
		len(gaps) != 1 || gaps[0].Check != "ignore_file" || gaps[0].Examples[0] != "line 3: * (100 % of files)" {
		t.Errorf("scan 1:\n got %s\nwant %s\n%d open, %d new, ignore_file %s, gaps %s", got, want, *sc.Findings, *sc.NewFindings, sc.IgnoreFile, sc.CoverageGaps)
	}
	b, _ := os.ReadFile(filepath.Join(s.BlobDir, strconv.FormatInt(sc.ID, 10)+".sarif"))
	if !strings.Contains(string(b), `"suppressions":[{"kind":"inSource","status":"accepted","justification":"ignore_file: rules/js/ (line 2)"}]`) ||
		!strings.Contains(string(b), `"suppressions":[{"kind":"external","status":"accepted","justification":"false_positive: by hand"}]`) {
		t.Errorf("SARIF: want inSource for ignore_file, external for by hand:\n%s", b)
	}

	// 2. "!rules/js/a.ts" takes A back (open again, not new, not counted as reopened); B and F keep their ignore, with the new line.
	sc = scan(str("rules/js/\n!rules/js/a.ts\n"), "ABCDEF")
	want = "A=open B=ignored:ignore_file:rules/js/ (line 1) C=open D=open E=ignored:false_positive:by hand F=ignored:ignore_file:rules/js/ (line 1)"
	if got := state(); got != want || *sc.Findings != 3 || *sc.NewFindings != 0 || *sc.Reopened != 0 || string(sc.IgnoreFile) != `{"gaps":0,"ignored":2,"patterns":2}` {
		t.Errorf("scan 2:\n got %s\nwant %s\n%+v %s", got, want, sc, sc.IgnoreFile)
	}

	// 3. No .beriteignore and F is gone: B is open again, F (not reported, no pattern) fixed, E still by hand.
	sc = scan(nil, "ABCDE")
	want = "A=open B=open C=open D=open E=ignored:false_positive:by hand F=fixed"
	if got := state(); got != want || *sc.Findings != 4 || *sc.NewFindings != 0 || string(sc.IgnoreFile) != "null" {
		t.Errorf("scan 3:\n got %s\nwant %s\n%+v %s", got, want, sc, sc.IgnoreFile)
	}

	// 3b. A PR into another branch whose file also hides src/ (D): only what the default branch's file ignores
	// too is ignored, with the target's note; the default file's bad line is its own, labelled gap.
	sc = scan(str("rules/js/\nsrc/app.py\n"), "ABCDEF", ignoreSrc{data: str("rules/js/\n*\n"), files: tree, label: ignoreName + " (default branch)"})
	want = "A=ignored:ignore_file:rules/js/ (line 1) B=ignored:ignore_file:rules/js/ (line 1) C=open D=open " +
		"E=ignored:false_positive:by hand F=ignored:ignore_file:rules/js/ (line 1)"
	gaps = nil
	json.Unmarshal(sc.CoverageGaps, &gaps)
	if got := state(); got != want || string(sc.IgnoreFile) != `{"gaps":1,"ignored":3,"patterns":2}` || len(gaps) != 1 ||
		gaps[0].File != ignoreName+" (default branch)" || gaps[0].Examples[0] != "line 2: * (100 % of files)" {
		t.Errorf("scan 3b:\n got %s\nwant %s\n%s %s", got, want, sc.IgnoreFile, sc.CoverageGaps)
	}
	// The default branch without a file: nothing is ignored, whatever the target's says (F, not reported: fixed).
	scan(str("rules/js/\n"), "ABCDE", ignoreSrc{data: new(""), files: tree})
	if got, want := state(), "A=open B=open C=open D=open E=ignored:false_positive:by hand F=fixed"; got != want {
		t.Errorf("scan 3c:\n got %s\nwant %s", got, want)
	}

	// 4. An unreadable file is one gap and ignores nothing.
	var id int64
	pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, 'gitleaks', 'running') RETURNING id", asset).Scan(&id)
	gaps, err = s.applyIgnoreFile(ctx, id, asset, ignoreSrc{err: os.ErrPermission})
	var summary string
	pool.QueryRow(ctx, "SELECT ignore_file::text FROM scan WHERE id = $1", id).Scan(&summary)
	if err != nil || len(gaps) != 1 || gaps[0].Examples[0] != "permission denied" || summary != `{"gaps": 1, "ignored": 0, "patterns": 0}` {
		t.Errorf("unreadable: %v %+v %s", err, gaps, summary)
	}
}

// TestReadIgnoreFile: none → nil; a regular file → its text; a folder or FIFO → an error, without hanging.
func TestReadIgnoreFile(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if s, err := readTreeFile(root, ignoreName, maxIgnoreBytes); s != nil || err != nil {
		t.Errorf("none: %v %v", s, err)
	}
	os.WriteFile(filepath.Join(dir, ignoreName), []byte("a/\n"), 0o600)
	if s, err := readTreeFile(root, ignoreName, maxIgnoreBytes); s == nil || *s != "a/\n" || err != nil {
		t.Errorf("file: %v %v", s, err)
	}
	os.Remove(filepath.Join(dir, ignoreName))
	os.Mkdir(filepath.Join(dir, ignoreName), 0o700)
	if _, err := readTreeFile(root, ignoreName, maxIgnoreBytes); err == nil {
		t.Error("folder: no error")
	}
	os.Remove(filepath.Join(dir, ignoreName))
	if err := syscall.Mkfifo(filepath.Join(dir, ignoreName), 0o600); err != nil {
		t.Skip(err)
	}
	if _, err := readTreeFile(root, ignoreName, maxIgnoreBytes); err == nil || err.Error() != "not a regular file" {
		t.Errorf("FIFO: %v", err)
	}
	// A symlink is refused, to a file inside the root too (os.Root alone would follow it), and a dangling one.
	os.Remove(filepath.Join(dir, ignoreName))
	os.WriteFile(filepath.Join(dir, ".env"), []byte("TOKEN=x\n"), 0o600)
	os.Symlink(".env", filepath.Join(dir, ignoreName))
	if s, err := readTreeFile(root, ignoreName, maxIgnoreBytes); s != nil || err == nil || err.Error() != "a symlink, not a regular file" {
		t.Errorf("symlink in the root: %v %v", s, err)
	}
	os.Remove(filepath.Join(dir, ignoreName))
	os.Symlink("gone", filepath.Join(dir, ignoreName))
	if s, err := readTreeFile(root, ignoreName, maxIgnoreBytes); s != nil || err == nil {
		t.Errorf("dangling symlink: %v %v", s, err)
	}
}
