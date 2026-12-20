package scan

import (
	"archive/zip"
	"bytes"
	"cmp"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/sarif"
)

// secretRow is one secret finding of an asset with the scanners that reported it.
type secretRow struct {
	file, title, status, severity, sources string
}

func secretRows(t *testing.T, ctx context.Context, s *Service, asset string) map[string]secretRow {
	t.Helper()
	rows, err := s.Pool.Query(ctx, `SELECT f.file, f.title, f.status, f.severity, string_agg(fs.scanner, ',' ORDER BY fs.scanner)
		FROM finding f JOIN finding_source fs ON fs.finding_id = f.id WHERE f.asset = $1 AND f.kind = 'secret' GROUP BY f.id`, asset)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]secretRow{}
	var r secretRow
	for rows.Next() {
		if err := rows.Scan(&r.file, &r.title, &r.status, &r.severity, &r.sources); err != nil {
			t.Fatal(err)
		}
		out[r.file] = r
	}
	return out
}

// newScan is a scan row of path, as the worker gets it.
func newScan(t *testing.T, ctx context.Context, s *Service, path, scanner string) (id int64) {
	t.Helper()
	if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, $2, 'running') RETURNING id", path, scanner).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestSecretsMerge: the same secret from Gitleaks and Betterleaks is one finding with both sources and the higher
// severity; a secret only one of them reports is that scanner's finding; one neither reports is none. On a rescan in
// which Gitleaks no longer reports the shared secret it stays open (Betterleaks does), and it is fixed once neither
// does; a Betterleaks-only finding stays open through a scan in which Betterleaks did not finish. Needs DATABASE_URL.
func TestSecretsMerge(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	asset := filepath.Join(root, "app")
	os.Mkdir(asset, 0o755)
	tokA, tokB, pwC := "ghp_"+randFrom(alnum, 36), randFrom(alnum, 32), "hunter"+randFrom("0123456789", 4)
	for name, body := range map[string]string{"a.py": "token = \"" + tokA + "\"\n", "b.py": "api_key = \"" + tokB + "\"\n",
		"c.py": "password = \"" + pwC + "\"\n", "d.py": "print('nothing here')\n"} {
		if err := os.WriteFile(filepath.Join(asset, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.OpenRoot(asset)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	glA := func() *sarif.Result { return gitleaksResult(t, "github-pat", "/src/a.py", 1, 10, 9+len(tokA)) }
	glB := func() *sarif.Result { return gitleaksResult(t, "generic-api-key", "/src/b.py", 1, 12, 11+len(tokB)) }
	blA := blLine("github-pat", ruleHashGitHub, "high", "a.py", 1, 10, 9+len(tokA), tokA)
	blC := blLine("generic-password", ruleHashGenericPW, "low", "c.py", 1, 1, 13+len(pwC), pwC)
	const done = `{"scan":{"state":"complete"}}`
	// scan feeds the reports through the path scan's upsert and closes it; blind: Betterleaks did not finish.
	scan := func(gl []*sarif.Result, bl string, blind bool) (fixed int) {
		t.Helper()
		id := newScan(t, ctx, s, asset, scanners)
		queue, flush := s.upserter(ctx, id, "", asset)
		add := func(sc *scanner, r *sarif.Result) error {
			f := normalize(sc, asset, dir, r)
			return queue(up{key: s.fingerprint(f.key), kind: sc.kind, scanner: sc.name, ruleID: f.ruleID, title: f.title,
				file: f.file, line: f.line, severity: f.severity})
		}
		for _, r := range gl {
			if err := add(&gitleaks, r); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := eachBetterleaks(strings.NewReader(bl), dir, newSpans(ctx), func(r *sarif.Result) error { return add(&betterleaks, r) }); err != nil {
			t.Fatal(err)
		}
		if err := flush(); err != nil {
			t.Fatal(err)
		}
		if blind {
			if err := s.keepOpen(ctx, id, asset, map[string][]string{betterleaks.name: {"."}}); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.finish(ctx, id, asset, 0, nil, nil); err != nil {
			t.Fatal(err)
		}
		s.Pool.QueryRow(ctx, "SELECT fixed_findings FROM scan WHERE id = $1", id).Scan(&fixed)
		return fixed
	}

	scan([]*sarif.Result{glA(), glB()}, blA+blC+done, false)
	got := secretRows(t, ctx, s, asset)
	want := map[string]secretRow{
		"a.py": {"a.py", "github-pat", "open", "high", "betterleaks,gitleaks"},
		"b.py": {"b.py", "generic-api-key", "open", "high", "gitleaks"},
		"c.py": {"c.py", "generic-password", "open", "low", "betterleaks"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("both, either, neither:\n got %v\nwant %v", got, want)
	}
	// Betterleaks rates a secret Gitleaks also reports low: the finding keeps Gitleaks' high.
	scan([]*sarif.Result{glA(), glB()}, blLine("github-pat", ruleHashGitHub, "low", "a.py", 1, 10, 9+len(tokA), tokA)+blC+done, false)
	if got := secretRows(t, ctx, s, asset)["a.py"]; got.severity != "high" {
		t.Errorf("low from Betterleaks, high from Gitleaks: %+v", got)
	}
	if fixed := scan([]*sarif.Result{glB()}, blA+blC+done, false); fixed != 0 || secretRows(t, ctx, s, asset)["a.py"].status != "open" {
		t.Errorf("Gitleaks stopped, Betterleaks still reports it: fixed %d, %+v", fixed, secretRows(t, ctx, s, asset)["a.py"])
	}
	if fixed := scan([]*sarif.Result{glB()}, blC+done, false); fixed != 1 || secretRows(t, ctx, s, asset)["a.py"].status != "fixed" {
		t.Errorf("neither reports it: fixed %d, %+v", fixed, secretRows(t, ctx, s, asset)["a.py"])
	}
	if fixed := scan([]*sarif.Result{glB()}, `{"scan":{"state":"incomplete"}}`, true); fixed != 0 || secretRows(t, ctx, s, asset)["c.py"].status != "open" {
		t.Errorf("Betterleaks unfinished: fixed %d, %+v", fixed, secretRows(t, ctx, s, asset)["c.py"])
	}
}

// TestBetterleaksE2E runs both secrets scanner images on a folder whose own config and allow markers would hide its
// secrets: a token both find is one finding with two sources; Betterleaks alone reports a low-entropy password (low),
// a token in a zip (its member in the title) and a secret whose value --redact cut out of the path (resolved back); no
// finding row, log line, SARIF export or raw Betterleaks report (keyed per run) holds a planted secret or its SHA-256.
// A zip of zeros cuts Betterleaks at its deadline, and a Betterleaks run that ends incomplete: each is
// a secrets gap naming it, and its findings stay open. Needs DATABASE_URL, Docker and the Gitleaks and Betterleaks
// images, not the vulnerability data.
func TestBetterleaksE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	needImage(t, cmp.Or(s.Images["gitleaks"], gitleaks.image))
	needImage(t, cmp.Or(s.Images["betterleaks"], betterleaks.image))
	asset := filepath.Join(root, "app")
	tok, zipTok, pw := "ghp_"+randFrom(alnum, 36), "ghp_"+randFrom(alnum, 36), "hunter"+randFrom("0123456789", 4)
	var zb bytes.Buffer
	z := zip.NewWriter(&zb)
	w, _ := z.Create("inner/settings.py")
	w.Write([]byte("token = \"" + zipTok + "\"\n"))
	z.Close()
	for name, body := range map[string]string{
		"app/main.py":                     "import os\nTOKEN = \"" + tok + "\"  # gitleaks:allow betterleaks:allow\n",
		"config.py":                       "DEBUG = 1\npassword = \"" + pw + "\"\n",
		"dist/bundle.zip":                 zb.String(),
		"spec/postgres/postgres_spec.yml": "db:\n  password: postgres\n",
		".betterleaks.toml":               "filter = '''true'''\n", // the repo's own config would drop every finding
	} {
		os.MkdirAll(filepath.Join(asset, filepath.Dir(name)), 0o755)
		if err := os.WriteFile(filepath.Join(asset, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.OpenRoot(asset)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	var logs bytes.Buffer
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	scan := func() (int64, []coverageGap) {
		t.Helper()
		id := newScan(t, ctx, s, asset, scanners)
		queue, flush := s.upserter(ctx, id, "", asset)
		spec, err := sandbox(&gitleaks, asset, fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), dir)
		if err != nil {
			t.Fatal(err)
		}
		blob := filepath.Join(s.BlobDir, fmt.Sprint(id))
		os.MkdirAll(blob, 0o750)
		gaps, err := s.runSecrets(ctx, blob, spec, dir, nil, func(sc *scanner, r *sarif.Result) error {
			f := normalize(sc, asset, dir, r)
			return queue(up{key: s.fingerprint(f.key), kind: sc.kind, scanner: sc.name, ruleID: f.ruleID, title: f.title,
				file: f.file, line: f.line, severity: f.severity})
		})
		if err != nil {
			t.Fatal(err)
		}
		blind := map[string][]string{}
		for _, g := range gaps {
			blind[g.Scanner] = []string{"."}
		}
		if err := flush(); err != nil {
			t.Fatal(err)
		}
		if err := s.keepOpen(ctx, id, asset, blind); err != nil {
			t.Fatal(err)
		}
		if err := s.writeSARIF(ctx, id, filepath.Join(blob, "findings.sarif")); err != nil {
			t.Fatal(err)
		}
		if err := s.finish(ctx, id, asset, 0, nil, gaps); err != nil {
			t.Fatal(err)
		}
		return id, gaps
	}

	id, gaps := scan()
	got := secretRows(t, ctx, s, asset)
	if gaps != nil || got["app/main.py"].sources != "betterleaks,gitleaks" || got["app/main.py"].severity != "high" ||
		got["config.py"] != (secretRow{"config.py", "generic-password", "open", "low", "betterleaks"}) ||
		got["dist/bundle.zip"].title != "github-pat in archive member inner/settings.py" || got["dist/bundle.zip"].sources != "betterleaks" ||
		got["spec/postgres/postgres_spec.yml"].title != "generic-password" {
		t.Fatalf("gaps %v, findings %v", gaps, got)
	}
	var dump []string
	rows, _ := s.Pool.Query(ctx, `SELECT row_to_json(f)::text || (SELECT coalesce(json_agg(fs)::text, '') FROM finding_source fs WHERE fs.finding_id = f.id)
		FROM finding f WHERE asset = $1`, asset)
	for rows.Next() {
		var r string
		rows.Scan(&r)
		dump = append(dump, r)
	}
	export, err := os.ReadFile(filepath.Join(s.BlobDir, fmt.Sprint(id), "findings.sarif"))
	if err != nil || !bytes.Contains(export, []byte("betterleaks")) {
		t.Fatalf("export: %v %s", err, export)
	}
	// Betterleaks' raw report, as the container's log keeps it until removal: its fingerprints are keyed per run.
	var raw bytes.Buffer
	bl := betterleaksRun()
	spec, err := sandbox(&bl, asset, fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := inFile(s.BlobDir, &spec, "betterleaks.toml", betterleaksConfig, secretsConfig)
	defer os.Remove(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.sandboxed(ctx, &bl, spec, func(r io.Reader) error { _, err := raw.ReadFrom(r); return err }); err != nil ||
		bytes.Count(raw.Bytes(), []byte(`"fingerprint"`)) < 3 {
		t.Fatalf("raw report: %v, %d bytes", err, raw.Len())
	}
	for _, secret := range []string{tok, zipTok, pw} {
		h := sha256.Sum256([]byte(secret))
		for what, text := range map[string]string{"rows": strings.Join(dump, "\n"), "logs": logs.String(), "export": string(export),
			"raw report": raw.String()} {
			if strings.Contains(text, secret) || strings.Contains(text, hex.EncodeToString(h[:])) {
				t.Errorf("%s hold a planted secret or its SHA-256", what)
			}
		}
	}

	// A zip of zeros (Betterleaks opens archives with no size cap): the run is cut at its deadline, which is a gap
	// naming it; Gitleaks' results still land and nothing is fixed. One level: the sandbox has no writable /tmp, where
	// Betterleaks would unpack a nested archive, so it skips those.
	defer func(d time.Duration) { betterleaksTimeout = d }(betterleaksTimeout)
	betterleaksTimeout = 2 * time.Second // uncut, Betterleaks reads these 32 GiB in about 13 s on 2 CPUs
	var blk, bomb bytes.Buffer
	fw, _ := flate.NewWriter(&blk, flate.BestSpeed)
	mib, crc := make([]byte, 1<<20), uint32(0)
	for range 64 {
		fw.Write(mib)
		crc = crc32.Update(crc, crc32.IEEETable, mib)
	}
	fw.Close()
	z = zip.NewWriter(&bomb)
	for i := range 512 { // one compressed 64 MiB member reused: quick to build, even with -race
		w, _ := z.CreateRaw(&zip.FileHeader{Name: fmt.Sprintf("zeros%d.bin", i), Method: zip.Deflate, CRC32: crc,
			CompressedSize64: uint64(blk.Len()), UncompressedSize64: 64 << 20})
		w.Write(blk.Bytes())
	}
	z.Close()
	if err := os.WriteFile(filepath.Join(asset, "dist/zeros.zip"), bomb.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	id, gaps = scan()
	took := time.Since(start)
	var fixed, glSeen int
	s.Pool.QueryRow(ctx, "SELECT fixed_findings FROM scan WHERE id = $1", id).Scan(&fixed)
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM finding f JOIN finding_source fs ON fs.finding_id = f.id
		WHERE f.asset = $1 AND f.last_seen_scan_id = $2 AND fs.scanner = 'gitleaks'`, asset, id).Scan(&glSeen)
	b, _ := json.Marshal(gaps)
	if len(gaps) != 1 || gaps[0].Scanner != "betterleaks" || gaps[0].Examples[0] != "scan incomplete" || fixed != 0 || glSeen == 0 ||
		took > betterleaksTimeout+6*time.Second {
		t.Errorf("zip bomb: %s, fixed %d, Gitleaks findings seen %d, gaps %s", took, fixed, glSeen, b)
	}
	t.Logf("zip bomb (%d B) cut in %s", bomb.Len(), took)

	// An incomplete Betterleaks scan (its target is gone): a gap naming it, Gitleaks' results kept, nothing fixed.
	defer func(c []string) { betterleaks.cmd = c }(betterleaks.cmd)
	betterleaks.cmd = slices.Concat([]string{"fs", "/src/gone"}, betterleaks.cmd[2:])
	id, gaps = scan()
	s.Pool.QueryRow(ctx, "SELECT fixed_findings FROM scan WHERE id = $1", id).Scan(&fixed)
	b, _ = json.Marshal(gaps)
	if len(gaps) != 1 || gaps[0].Scanner != "betterleaks" || gaps[0].Check != "secrets" || gaps[0].Examples[0] != "scan incomplete" || fixed != 0 {
		t.Errorf("incomplete Betterleaks: fixed %d, gaps %s", fixed, b)
	}
	for file, r := range secretRows(t, ctx, s, asset) {
		if r.status != "open" {
			t.Errorf("%s: %+v", file, r)
		}
	}
}
