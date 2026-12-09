package scan

import (
	"context"
	"fmt"
	"hash/maphash"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/migrations"
)

// mergeRow is one stored code finding with its sources ("scanner:rule", sorted) and their src_keys.
type mergeRow struct {
	id                            int64
	key, file, status, reason     string
	note, severity, sources, srcs string
	line                          int
	cwe                           []string
}

// sastRows lists asset's code findings by id.
func sastRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, asset string) []mergeRow {
	t.Helper()
	rows, _ := pool.Query(ctx, `SELECT f.id, f.key, f.file, f.status, coalesce(f.ignored_reason, ''), coalesce(f.ignored_note, ''), f.severity,
		(SELECT string_agg(scanner || ':' || rule_id, ',' ORDER BY scanner) FROM finding_source WHERE finding_id = f.id),
		(SELECT coalesce(string_agg(scanner || '=' || src_key, ',' ORDER BY scanner), '') FROM finding_source WHERE finding_id = f.id AND src_key IS NOT NULL),
		coalesce(f.line, 0), f.cwe FROM finding f WHERE f.asset = $1 AND f.kind = 'sast' ORDER BY f.id`, asset)
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (m mergeRow, err error) {
		err = r.Scan(&m.id, &m.key, &m.file, &m.status, &m.reason, &m.note, &m.severity, &m.sources, &m.srcs, &m.line, &m.cwe)
		return m, err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// at returns the finding at file:line whose sources are exactly sources (comma list), or a zero row.
func at(rows []mergeRow, file string, line int, sources string) mergeRow {
	for _, r := range rows {
		if r.file == file && r.line == line && r.sources == sources {
			return r
		}
	}
	return mergeRow{}
}

// mergeService is an e2e Service with Bandit and Opengrep on the test rules in a copy (rules), every severity reported.
func mergeService(t *testing.T, root string) (s *Service, ctx context.Context, rules string) {
	s, ctx = e2eService(t, root)
	s.Images["bandit"], s.Images["opengrep"] = os.Getenv("BERITE_BANDIT_IMAGE"), os.Getenv("BERITE_OPENGREP_IMAGE")
	s.SASTMinSeverity = "low"
	rules = filepath.Join(root, "rules")
	if err := os.CopyFS(rules, os.DirFS("testdata/merge/rules")); err != nil {
		t.Fatal(err)
	}
	s.OpengrepRules = rules
	return s, ctx, rules
}

// TestSASTMergeE2E: Bandit and Opengrep (test rules) on one Python file. Same line and weakness: one finding with both
// scanners under its sources (CWE-327 and CWE-328 are one weakness); different lines, or different CWEs on one line:
// separate findings. Lifecycle: the finding first made by one scanner keeps its id when the other joins; it stays open
// while either still reports it, and while a scanner of it did not run on the file; it is fixed only when both ran
// and neither reports it. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the Bandit and Opengrep images.
func TestSASTMergeE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx, rules := mergeService(t, root)
	app := filepath.Join(root, "app")
	if err := os.CopyFS(app, os.DirFS("testdata/merge/app")); err != nil {
		t.Fatal(err)
	}
	defer func(r int) { maxSASTReports = r }(maxSASTReports)
	const shell, md5, yaml, concat, imp = 9, 13, 17, 8, 3 // app.py's lines
	both := map[int]string{shell: "bandit:B602,opengrep:berite.py.test-shell", md5: "bandit:B324,opengrep:berite.py.test-md5"}
	// 1. Bandit over a report cap of 4 (it has 5): only Opengrep's findings are made
	maxSASTReports = 4
	if sc := runScan(t, ctx, s, app, true); sc.Status != "done" {
		t.Fatalf("scan 1: %+v", sc)
	}
	first := sastRows(t, ctx, s.Pool, app)
	ogShell, ogMD5 := at(first, "app.py", shell, "opengrep:berite.py.test-shell"), at(first, "app.py", md5, "opengrep:berite.py.test-md5")
	if len(first) != 4 || ogShell.id == 0 || ogMD5.id == 0 {
		t.Fatalf("scan 1 (Opengrep only): %+v", first)
	}
	// 2. Bandit joins: the same line and weakness merge into Opengrep's findings (same ids and keys); other lines
	// and the yaml line (CWE-20 vs CWE-502) stay apart
	maxSASTReports = 20000
	sc2 := runScan(t, ctx, s, app, true)
	two := sastRows(t, ctx, s.Pool, app)
	t.Logf("scan 2: %+v", two)
	mShell, mMD5 := at(two, "app.py", shell, both[shell]), at(two, "app.py", md5, both[md5])
	if sc2.Status != "done" || *sc2.FixedFindings != 0 || len(two) != 7 || mShell.id != ogShell.id || mShell.key != ogShell.key ||
		mMD5.id != ogMD5.id || mShell.severity != "high" || mMD5.severity != "high" || !slices.Equal(mMD5.cwe, []string{"CWE-327", "CWE-328"}) ||
		!strings.HasPrefix(mShell.srcs, "bandit=") || at(two, "app.py", yaml, "bandit:B506").id == 0 ||
		at(two, "app.py", yaml, "opengrep:berite.py.test-yaml").id == 0 || at(two, "app.py", concat, "opengrep:berite.py.test-concat").id == 0 ||
		at(two, "app.py", imp, "bandit:B404").id == 0 {
		t.Fatalf("scan 2 (merged): %+v", sc2)
	}
	// 3. unchanged: nothing new, nothing fixed, the same findings
	if sc3 := runScan(t, ctx, s, app, true); *sc3.NewFindings != 0 || *sc3.FixedFindings != 0 || !slices.Equal(ids(sastRows(t, ctx, s.Pool, app)), ids(two)) {
		t.Fatalf("scan 3 (unchanged): %+v", sc3)
	}
	// 4. Opengrep's shell rule gone and Bandit over its report cap (blind): Bandit can't say it is gone, so the
	// finding (Opengrep's key) stays open
	py, _ := os.ReadFile(filepath.Join(rules, "py.yaml"))
	noShell, _, _ := strings.Cut(string(py), "  - id: berite.py.test-shell")
	_, rest, _ := strings.Cut(string(py), "  - id: berite.py.test-concat")
	os.WriteFile(filepath.Join(rules, "py.yaml"), []byte(noShell+"  - id: berite.py.test-concat"+rest), 0o644)
	maxSASTReports = 4
	sc4 := runScan(t, ctx, s, app, true)
	if r := sastRows(t, ctx, s.Pool, app); *sc4.FixedFindings != 0 || at(r, "app.py", shell, both[shell]).status != "open" {
		t.Fatalf("scan 4 (Opengrep stopped, Bandit blind): %+v %+v", sc4, r)
	}
	// 5. Bandit back, every line 2 further down: Bandit still reports it (found through its src_key, not the line),
	// so it stays open with its id
	maxSASTReports = 20000
	src, _ := os.ReadFile(filepath.Join(app, "app.py"))
	os.WriteFile(filepath.Join(app, "app.py"), append([]byte("#\n#\n"), src...), 0o600)
	sc5 := runScan(t, ctx, s, app, true)
	if r := sastRows(t, ctx, s.Pool, app); *sc5.FixedFindings != 0 || *sc5.NewFindings != 0 || at(r, "app.py", shell+2, both[shell]).id != mShell.id ||
		at(r, "app.py", shell+2, both[shell]).status != "open" {
		t.Fatalf("scan 5 (Opengrep stopped, lines moved): %+v %+v", sc5, r)
	}
	os.WriteFile(filepath.Join(rules, "py.yaml"), py, 0o644)
	// 6. the shell line removed; Bandit ran, Opengrep ran but read no Python file (JavaScript rules only): kept open
	os.WriteFile(filepath.Join(app, "app.py"), []byte(strings.Replace(string(src), "    subprocess.call(cmd, shell=True)\n", "    print(cmd)\n", 1)), 0o600)
	s.OpengrepRules, _ = filepath.Abs("testdata/merge/rules-js")
	if sc6 := runScan(t, ctx, s, app, true); byID(sastRows(t, ctx, s.Pool, app), mShell.id).status != "open" {
		t.Fatalf("scan 6 (Opengrep did not read app.py): %+v %+v", sc6, sastRows(t, ctx, s.Pool, app))
	}
	// 7. Opengrep not run at all (no file it has rules for): kept open
	s.OpengrepRules = rules
	os.Rename(filepath.Join(app, "web.js"), filepath.Join(root, "web.js"))
	if sc7 := runScan(t, ctx, s, app, true); byID(sastRows(t, ctx, s.Pool, app), mShell.id).status != "open" {
		t.Fatalf("scan 7 (Opengrep not run): %+v %+v", sc7, sastRows(t, ctx, s.Pool, app))
	}
	// 8. both ran, neither reports it: fixed; the merged md5 finding is still open
	os.Rename(filepath.Join(root, "web.js"), filepath.Join(app, "web.js"))
	sc8 := runScan(t, ctx, s, app, true)
	eight := sastRows(t, ctx, s.Pool, app)
	if byID(eight, mShell.id).status != "fixed" || at(eight, "app.py", md5, both[md5]).status != "open" || *sc8.FixedFindings != 1 {
		t.Fatalf("scan 8 (both ran): %+v %+v", sc8, eight)
	}
}

func ids(rows []mergeRow) (out []int64) {
	for _, r := range rows {
		out = append(out, r.id)
	}
	return out
}

func byID(rows []mergeRow, id int64) mergeRow {
	for _, r := range rows {
		if r.id == id {
			return r
		}
	}
	return mergeRow{}
}

// TestSASTMergeUpgrade: a database with the previous release's schema (migrations up to 0031_cloud_oci) and its
// code findings (Bandit's, keyed as it keyed them; legacy unkeyed ones; triage: false positive, accepted risk,
// .beriteignore; PR and branch keys) is migrated, rekeyed and scanned with Bandit and Opengrep. Every finding keeps its
// id, key and triage; Opengrep's reports on the same lines join them as a second source instead of new findings.
// Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the Bandit and Opengrep images.
func TestSASTMergeUpgrade(t *testing.T) {
	root := t.TempDir()
	s, ctx, _ := mergeService(t, root)
	owner := s.Pool
	schema := "upgrade_" + randHex(4)
	if _, err := owner.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	// the previous release's schema: its migrations, recorded as `berite migrate` records them
	names, _ := fs.Glob(migrations.FS, "*.up.sql")
	pool.Exec(ctx, `CREATE TABLE schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`)
	last := ""
	for _, n := range names {
		if n > "0031_cloud_oci.up.sql" {
			break
		}
		sql, _ := fs.ReadFile(migrations.FS, n)
		last = strings.TrimSuffix(n, ".up.sql")
		if _, err := pool.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		pool.Exec(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", last)
	}
	if last != "0031_cloud_oci" {
		t.Fatalf("old schema ends at %q", last)
	}
	app := filepath.Join(root, "app")
	if err := os.CopyFS(app, os.DirFS("testdata/merge/app")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(app, "legacy.py"), []byte("def f(x):\n    return eval(x)\n"), 0o600)
	os.WriteFile(filepath.Join(app, ".beriteignore"), []byte("legacy.py\n"), 0o600)
	// its data, as the previous release wrote it: fingerprint = sast + asset + tool + rule + file + the flagged code
	var scanID int64
	if err := pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status, finished_at) VALUES ($1, 'gitleaks', 'done', now()) RETURNING id`,
		app).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	plain := func(rule, file, code string) string { return key("sast", app, "bandit", rule, file, code) }
	repo := "https://github.com/bt" + randHex(4) + "/app"
	type old struct {
		asset, key, rule, file, code, cwe, status, reason, note string
		line                                                    int
	}
	rows := []old{
		{app, plain("B602", "app.py", "subprocess.call(cmd, shell=True)"), "B602", "app.py", "", "CWE-78", "ignored", "false_positive", "only a test", 9}, // unkeyed: rekeyed
		{app, s.fingerprint(plain("B324", "app.py", "return hashlib.md5(b).hexdigest()")), "B324", "app.py", "", "CWE-327", "ignored", "accepted_risk", "", 13},
		{app, s.fingerprint(plain("B404", "app.py", "import subprocess")), "B404", "app.py", "", "CWE-78", "open", "", "", 3},
		{app, s.fingerprint(plain("B307", "legacy.py", "return eval(x)")), "B307", "legacy.py", "", "CWE-78", "ignored", "ignore_file", "`legacy.py` (line 1)", 2},
		{app + "#pr/7", plain("B602", "app.py", "subprocess.call(cmd, shell=True)") + "#pr/7", "B602", "app.py", "", "CWE-78", "ignored", "false_positive", "pr", 9},
		{repo + "@dev", key("sast", repo, "bandit", "B602", "app.py", "subprocess.call(cmd, shell=True)") + "@dev", "B602", "app.py", "", "CWE-78", "ignored", "accepted_risk", "branch", 9},
	}
	before := map[string]int64{}
	for _, r := range rows {
		var id int64
		if err := pool.QueryRow(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, line, severity, first_seen_scan_id,
			last_seen_scan_id, cwe, status, ignored_reason, ignored_note, ignored_at)
			VALUES ($1, $2, 'sast', 'bandit', $3, 't', $4, $5, 'high', $6, $6, ARRAY[$7], $8, NULLIF($9, ''), NULLIF($10, ''),
				CASE WHEN $8 = 'ignored' THEN now() END) RETURNING id`, r.key, r.asset, r.rule, r.file, r.line, scanID, r.cwe, r.status, r.reason, r.note).Scan(&id); err != nil {
			t.Fatal(err)
		}
		pool.Exec(ctx, `INSERT INTO finding_source (finding_id, scanner, rule_id, last_seen_scan_id) VALUES ($1, 'bandit', $2, $3)`, id, r.rule, scanID)
		before[r.asset+" "+r.rule] = id
	}
	// upgrade: migrate, rekey (as the worker does at start), scan
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	s.Pool = pool
	if _, err := s.Rekey(ctx); err != nil {
		t.Fatal(err)
	}
	sc := runScan(t, ctx, s, app, true)
	got := sastRows(t, ctx, pool, app)
	t.Logf("after the upgrade scan: %+v", got)
	shell, md5 := at(got, "app.py", 9, "bandit:B602,opengrep:berite.py.test-shell"), at(got, "app.py", 13, "bandit:B324,opengrep:berite.py.test-md5")
	imp, legacy := at(got, "app.py", 3, "bandit:B404"), at(got, "legacy.py", 2, "bandit:B307")
	if sc.Status != "done" || *sc.FixedFindings != 0 ||
		shell.id != before[app+" B602"] || shell.key != s.fingerprint(rows[0].key) || shell.status != "ignored" || shell.reason != "false_positive" || shell.note != "only a test" ||
		md5.id != before[app+" B324"] || md5.key != rows[1].key || md5.status != "ignored" || md5.reason != "accepted_risk" ||
		imp.id != before[app+" B404"] || imp.key != rows[2].key || imp.status != "open" ||
		legacy.id != before[app+" B307"] || legacy.key != rows[3].key || legacy.status != "ignored" || legacy.reason != "ignore_file" {
		t.Fatalf("upgrade scan %+v: findings %+v", sc, got)
	}
	// Opengrep's shell and md5 reports joined those two: no finding of its own on lines 9 and 13
	for _, r := range got {
		if r.sources == "opengrep:berite.py.test-shell" || r.sources == "opengrep:berite.py.test-md5" {
			t.Errorf("not merged: %+v", r)
		}
	}
	// a src_key is a fingerprint like a key: one written before BERITE_FINGERPRINT_KEY was set is rekeyed too
	ogPlain := key("sast", app, "opengrep", "berite.py.test-shell", "app.py", "subprocess.call(cmd, shell=True)")
	if shell.srcs != "opengrep="+s.fingerprint(ogPlain) {
		t.Errorf("src_key %q, want Opengrep's own key", shell.srcs)
	}
	pool.Exec(ctx, `UPDATE finding_source SET src_key = $2 WHERE finding_id = $1 AND scanner = 'opengrep'`, shell.id, ogPlain)
	if _, err := s.Rekey(ctx); err != nil || at(sastRows(t, ctx, pool, app), "app.py", 9, shell.sources).srcs != shell.srcs {
		t.Errorf("rekey of a legacy src_key: %v %+v", err, sastRows(t, ctx, pool, app))
	}
	// PR and branch findings: rekeyed to the key a scan of them computes now (its keyed form + the suffix), triage kept
	for i, r := range rows[4:] {
		var k, status, reason string
		pool.QueryRow(ctx, `SELECT key, status, ignored_reason FROM finding WHERE id = $1`, before[r.asset+" "+r.rule]).Scan(&k, &status, &reason)
		base, suffix, _ := strings.Cut(r.key, map[int]string{0: "#", 1: "@"}[i])
		if want := s.fingerprint(base) + r.key[len(base):]; k != want || status != "ignored" || reason != r.reason || suffix == "" {
			t.Errorf("%s: key %s status %s %s, want %s", r.asset, k, status, reason, want)
		}
	}
}

// TestSASTMergeVolume: two scanners' reports at the report cap (20,000 each, KB-long paths), half of Opengrep's on
// Bandit's lines, through the merge: each pair is one finding with two sources, no finding gets two reports of one
// scanner, every other report keeps its own key, and the merge state stays small. Needs DATABASE_URL.
func TestSASTMergeVolume(t *testing.T) {
	s, ctx := dbService(t, t.TempDir())
	asset := "/test-merge-volume/" + randHex(4) // nothing is stored: upsert below only records
	dir := strings.Repeat("d", 1000)
	reps := func(tool string, line func(i int) int) []sastReport {
		out := make([]sastReport, maxSASTReports)
		for i := range out {
			r := sastReport{ruleID: tool + "-rule", file: fmt.Sprintf("%s/f%d.py", dir, i/10), line: line(i), cwe: []string{"CWE-78"}, severity: "high"}
			r.norm = s.fingerprint(key("sast", asset, tool, r.ruleID, r.file, fmt.Sprint(i)))
			out[i] = r
		}
		return out
	}
	b := reps("bandit", func(i int) int { return i%10 + 1 })
	o := reps("opengrep", func(i int) int { return i%10 + 1 + 10*(i%2) }) // even i: Bandit's line in the same file
	type got struct{ key, scanner, src string }
	ups := make([]got, 0, 2*maxSASTReports)
	upsert := func(u up) error { ups = append(ups, got{u.key, u.scanner, u.srcKey}); return nil }
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	heap := m.HeapAlloc
	start := time.Now()
	mg := sastMerger{seed: maphash.MakeSeed(), at: map[sastSpot][]string{}}
	if err := mg.queue(ctx, s, "bandit", asset, "", b, upsert); err != nil {
		t.Fatal(err)
	}
	if err := mg.queue(ctx, s, "opengrep", asset, "", o, upsert); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	runtime.GC()
	runtime.ReadMemStats(&m)
	kept := int64(m.HeapAlloc) - int64(heap) // the merge state (at): what a scan holds on top of one scanner's reports
	runtime.KeepAlive(b)
	runtime.KeepAlive(o)
	runtime.KeepAlive(mg)
	perKey := map[string]map[string]int{}
	merged := 0
	for _, u := range ups {
		if perKey[u.key] == nil {
			perKey[u.key] = map[string]int{}
		}
		perKey[u.key][u.scanner]++
		if u.scanner == "opengrep" && u.key != u.src {
			merged++
		}
	}
	twice := 0
	for _, n := range perKey {
		if n["bandit"] > 1 || n["opengrep"] > 1 {
			twice++
		}
	}
	t.Logf("%d upserts, %d findings, %d merged, %s, merge state + upserts %.1f MiB", len(ups), len(perKey), merged, took, float64(kept)/(1<<20))
	if len(ups) != 2*maxSASTReports || len(perKey) != 30000 || merged != 10000 || twice != 0 || took > time.Minute || kept > 24<<20 {
		t.Errorf("%d upserts, %d findings, %d merged, %d with two reports of one scanner, %s, %d bytes", len(ups), len(perKey), merged, twice, took, kept)
	}
}
