package scan

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/migrations"
)

// iacRow is one stored iac finding with its sources ("scanner:rule", sorted).
type iacRow struct {
	id                                                  int64
	key, file, status, reason, note, severity, resource string
	title, snippet, sources                             string
	line                                                int
}

// iacRows lists asset's iac findings by id.
func iacRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, asset string) []iacRow {
	t.Helper()
	rows, _ := pool.Query(ctx, `SELECT f.id, f.key, f.file, f.status, coalesce(f.ignored_reason, ''), coalesce(f.ignored_note, ''), f.severity,
		coalesce(f.resource, ''), f.title, coalesce(f.snippet, ''),
		(SELECT string_agg(scanner || ':' || rule_id, ',' ORDER BY scanner) FROM finding_source WHERE finding_id = f.id), coalesce(f.line, 0)
		FROM finding f WHERE f.asset = $1 AND f.kind = 'iac' ORDER BY f.id`, asset)
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (m iacRow, err error) {
		err = r.Scan(&m.id, &m.key, &m.file, &m.status, &m.reason, &m.note, &m.severity, &m.resource, &m.title, &m.snippet, &m.sources, &m.line)
		return m, err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// iacAt returns the iac finding at file:line whose sources are exactly sources, or a zero row.
func iacAt(rows []iacRow, file string, line int, sources string) iacRow {
	for _, r := range rows {
		if r.file == file && r.line == line && r.sources == sources {
			return r
		}
	}
	return iacRow{}
}

// iacService is an e2e Service with Opengrep on a copy of the IaC test rules (rules) and the IaC test tree in app.
// The threshold is medium: the compose rule is low, and IaC findings are reported at every severity.
func iacService(t *testing.T, root string) (s *Service, ctx context.Context, rules, app string) {
	s, ctx = e2eService(t, root)
	s.Images["opengrep"] = os.Getenv("BERITE_OPENGREP_IMAGE")
	s.SASTMinSeverity = "medium"
	rules, app = filepath.Join(root, "rules"), filepath.Join(root, "app")
	if err := os.CopyFS(rules, os.DirFS("testdata/iacmerge/rules")); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(app, os.DirFS("testdata/iacmerge/app")); err != nil {
		t.Fatal(err)
	}
	s.OpengrepRules = rules
	return s, ctx, rules, app
}

const (
	rootUser = "opengrep:berite.dockerfile.test-root-user"
	rootBoth = rootUser + ",trivy:DS-0002"
	aclBoth  = "opengrep:berite.terraform.test-public-acl,trivy:AWS-0086"
)

// TestIaCMergeE2E: Trivy and Opengrep (test rules naming Trivy checks in metadata.trivy) on a Dockerfile, a Terraform
// file and a compose file. A report of a rule naming the check, in the file and inside the Trivy resource's lines, is
// one iac finding with both sources and Trivy's key; the same rule outside those lines, and a rule naming no check on
// Trivy's line, are iac findings of their own; a low rule is reported (no code threshold for IaC). Lifecycle: the
// merged finding stays open while Opengrep still reports it, while Opengrep did not read the file, and while
// Opengrep could not check it (an iac gap); it is fixed only when both ran and neither reports it. Needs
// DATABASE_URL, BERITE_VULNDB_DIR, Docker and the Opengrep image.
func TestIaCMergeE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx, rules, app := iacService(t, root)
	dockerfile := filepath.Join(app, "Dockerfile")
	orig, _ := os.ReadFile(dockerfile)
	// 1. both report: one finding where they agree, the rest apart
	sc1 := runScan(t, ctx, s, app, true)
	one := iacRows(t, ctx, s.Pool, app)
	t.Logf("scan 1: %+v", one)
	m := iacAt(one, "Dockerfile", 4, rootBoth)
	tf := iacAt(one, "infra/main.tf", 1, aclBoth)
	alone, apk := iacAt(one, "Dockerfile", 2, rootUser), iacAt(one, "Dockerfile", 3, "opengrep:berite.dockerfile.test-apk")
	compose := iacAt(one, "compose.yaml", 4, "opengrep:berite.yaml.test-privileged")
	var nSAST, notReported int
	s.Pool.QueryRow(ctx, `SELECT count(*), (SELECT (sast_not_reported->>'count')::int FROM scan WHERE id = $2) FROM finding
		WHERE asset = $1 AND kind = 'sast'`, app, sc1.ID).Scan(&nSAST, &notReported)
	if sc1.Status != "done" || m.id == 0 || m.key != s.fingerprint(key("iac", app, "DS-0002", "Dockerfile", "")) || m.snippet != "USER root" ||
		m.title == "The image runs as root." || m.severity != "high" ||
		tf.id == 0 || tf.key != s.fingerprint(key("iac", app, "AWS-0086", "infra/main.tf", "aws_s3_bucket.b")) || tf.resource != "aws_s3_bucket.b" ||
		alone.id == 0 || apk.id == 0 || iacAt(one, "Dockerfile", 3, "trivy:DS-0025").id == 0 ||
		compose.id == 0 || compose.severity != "low" || nSAST != 0 || notReported != 0 {
		t.Fatalf("scan 1: %+v, %d code findings, %d not reported", sc1, nSAST, notReported)
	}
	// 2. Trivy stops (the last USER is not root), Opengrep still reports it: open, same id, nothing fixed
	os.WriteFile(dockerfile, append(append([]byte{}, orig...), "USER app\n"...), 0o600)
	sc2 := runScan(t, ctx, s, app, true)
	var trivySeen int64
	s.Pool.QueryRow(ctx, `SELECT last_seen_scan_id FROM finding_source WHERE finding_id = $1 AND scanner = 'trivy'`, m.id).Scan(&trivySeen)
	if two := iacRows(t, ctx, s.Pool, app); trivySeen == sc2.ID || *sc2.FixedFindings != 0 || *sc2.NewFindings != 0 ||
		iacAt(two, "Dockerfile", 4, rootBoth).id != m.id || iacAt(two, "Dockerfile", 4, rootBoth).status != "open" {
		t.Fatalf("scan 2 (Trivy stopped): %+v %+v", sc2, two)
	}
	// 3. Opengrep ran without Dockerfile rules (did not read it), Trivy still not reporting: kept open, as is every
	// Opengrep finding in that file (a file it did not read is blind for it)
	y, _ := os.ReadFile(filepath.Join(rules, "iac.yaml"))
	_, rest, _ := strings.Cut(string(y), "  - id: berite.terraform.test-public-acl")
	keep, _, _ := strings.Cut(rest, "  - id: berite.dockerfile.test-apk")
	os.WriteFile(filepath.Join(rules, "iac.yaml"), []byte("rules:\n  - id: berite.terraform.test-public-acl"+keep), 0o644)
	sc3 := runScan(t, ctx, s, app, true)
	if r := iacRows(t, ctx, s.Pool, app); iacAt(r, "Dockerfile", 4, rootBoth).status != "open" || strings.Contains(string(sc3.CoverageGaps), unreadScriptReason) {
		t.Fatalf("scan 3 (Opengrep did not read the Dockerfile; it is no script): %+v %s %+v", sc3, sc3.CoverageGaps, r)
	}
	// 4. Opengrep could not check it (over its size limit), Trivy still not reporting: kept open, an iac gap says why
	os.WriteFile(filepath.Join(rules, "iac.yaml"), y, 0o644)
	big := append(append([]byte{}, orig...), "USER app\n"...)
	for len(big) <= opengrepMaxBytes {
		big = append(big, "# padding padding padding padding padding padding padding padding\n"...)
	}
	os.WriteFile(dockerfile, big, 0o600)
	sc4 := runScan(t, ctx, s, app, true)
	var gaps []coverageGap
	json.Unmarshal(sc4.CoverageGaps, &gaps)
	gap := false
	for _, g := range gaps {
		gap = gap || g.File == "Dockerfile" && g.Check == "iac" && g.Ecosystem == "Dockerfile"
	}
	if r := iacRows(t, ctx, s.Pool, app); !gap || *sc4.FixedFindings != 0 || iacAt(r, "Dockerfile", 4, rootBoth).status != "open" {
		t.Fatalf("scan 4 (Opengrep could not check the Dockerfile): %+v %s %+v", sc4, sc4.CoverageGaps, r)
	}
	// 5. both ran, neither reports it: fixed, with the rule's other report (outside Trivy's lines); the rest stays
	os.WriteFile(dockerfile, []byte(strings.ReplaceAll(string(orig), "USER root", "USER nobody")), 0o600)
	sc5 := runScan(t, ctx, s, app, true)
	five := iacRows(t, ctx, s.Pool, app)
	if iacAt(five, "Dockerfile", 4, rootBoth).status != "fixed" || iacAt(five, "Dockerfile", 2, rootUser).status != "fixed" || *sc5.FixedFindings != 2 ||
		iacAt(five, "infra/main.tf", 1, aclBoth).status != "open" || iacAt(five, "compose.yaml", 4, compose.sources).status != "open" {
		t.Fatalf("scan 5 (both ran): %+v %+v", sc5, five)
	}
}

// TestIaCMergeUpgrade: a database with the previous schema (every migration up to 0033_sast_merge) and its iac
// findings (Trivy's, keyed as it keyed them; a legacy unkeyed one; triage: false positive with a note, accepted risk;
// a PR key) is migrated, rekeyed and scanned with Trivy and Opengrep. Every finding keeps its id, key, resource and
// triage; Opengrep's reports on the same resources join them as a second source instead of new findings. Needs
// DATABASE_URL, BERITE_VULNDB_DIR, Docker and the Opengrep image.
func TestIaCMergeUpgrade(t *testing.T) {
	root := t.TempDir()
	s, ctx, _, app := iacService(t, root)
	schema := "upgrade_" + randHex(4)
	if _, err := s.Pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Pool.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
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
	names, _ := fs.Glob(migrations.FS, "*.up.sql")
	pool.Exec(ctx, `CREATE TABLE schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`)
	last := ""
	for _, n := range names {
		if n > "0033_sast_merge.up.sql" {
			break
		}
		sql, _ := fs.ReadFile(migrations.FS, n)
		last = strings.TrimSuffix(n, ".up.sql")
		if _, err := pool.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		pool.Exec(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", last)
	}
	if last != "0033_sast_merge" {
		t.Fatalf("old schema ends at %q", last)
	}
	var scanID int64
	if err := pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status, finished_at) VALUES ($1, 'trivy', 'done', now()) RETURNING id`,
		app).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	// as the previous release wrote them: fingerprint = iac + asset + check + file + resource
	plain := func(check, file, resource string) string { return key("iac", app, check, file, resource) }
	type old struct {
		asset, key, check, file, resource, status, reason, note string
		line                                                    int
	}
	rows := []old{
		{app, s.fingerprint(plain("DS-0002", "Dockerfile", "")), "DS-0002", "Dockerfile", "", "ignored", "false_positive", "builder stage only", 4},
		{app, plain("AWS-0086", "infra/main.tf", "aws_s3_bucket.b"), "AWS-0086", "infra/main.tf", "aws_s3_bucket.b", "ignored", "accepted_risk", "", 1}, // unkeyed: rekeyed
		{app, s.fingerprint(plain("DS-0025", "Dockerfile", "")), "DS-0025", "Dockerfile", "", "open", "", "", 3},
		{app + "#pr/7", plain("DS-0002", "Dockerfile", "") + "#pr/7", "DS-0002", "Dockerfile", "", "ignored", "false_positive", "pr", 4},
	}
	before := map[string]int64{}
	for _, r := range rows {
		var id int64
		if err := pool.QueryRow(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, line, severity, resource,
			first_seen_scan_id, last_seen_scan_id, status, ignored_reason, ignored_note, ignored_at)
			VALUES ($1, $2, 'iac', 'trivy', $3, 't', $4, $5, 'high', NULLIF($6, ''), $7, $7, $8, NULLIF($9, ''), NULLIF($10, ''),
				CASE WHEN $8 = 'ignored' THEN now() END) RETURNING id`, r.key, r.asset, r.check, r.file, r.line, r.resource, scanID,
			r.status, r.reason, r.note).Scan(&id); err != nil {
			t.Fatal(err)
		}
		pool.Exec(ctx, `INSERT INTO finding_source (finding_id, scanner, rule_id, last_seen_scan_id) VALUES ($1, 'trivy', $2, $3)`, id, r.check, scanID)
		before[r.asset+" "+r.check] = id
	}
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	s.Pool = pool
	if _, err := s.Rekey(ctx); err != nil {
		t.Fatal(err)
	}
	sc := runScan(t, ctx, s, app, true)
	got := iacRows(t, ctx, pool, app)
	t.Logf("after the upgrade scan: %+v", got)
	root4, acl := iacAt(got, "Dockerfile", 4, rootBoth), iacAt(got, "infra/main.tf", 1, aclBoth)
	apk := iacAt(got, "Dockerfile", 3, "trivy:DS-0025")
	if sc.Status != "done" || *sc.FixedFindings != 0 ||
		root4.id != before[app+" DS-0002"] || root4.key != rows[0].key || root4.status != "ignored" || root4.reason != "false_positive" ||
		root4.note != "builder stage only" ||
		acl.id != before[app+" AWS-0086"] || acl.key != s.fingerprint(rows[1].key) || acl.status != "ignored" || acl.reason != "accepted_risk" ||
		acl.resource != "aws_s3_bucket.b" ||
		apk.id != before[app+" DS-0025"] || apk.key != rows[2].key || apk.status != "open" {
		t.Fatalf("upgrade scan %+v: findings %+v", sc, got)
	}
	for _, r := range got { // Opengrep's reports on those resources joined them: no finding of its own there
		if r.line == 4 && r.sources == rootUser || r.sources == "opengrep:berite.terraform.test-public-acl" {
			t.Errorf("not merged: %+v", r)
		}
	}
	// the PR finding: rekeyed to the key a scan of it computes now (its keyed form + the suffix), triage kept
	var k, status, reason string
	pool.QueryRow(ctx, `SELECT key, status, ignored_reason FROM finding WHERE id = $1`, before[app+"#pr/7 DS-0002"]).Scan(&k, &status, &reason)
	if want := s.fingerprint(plain("DS-0002", "Dockerfile", "")) + "#pr/7"; k != want || status != "ignored" || reason != "false_positive" {
		t.Errorf("PR finding: key %s status %s %s, want %s", k, status, reason, want)
	}
}

// TestIaCBlindOpengrep: a scan in which Trivy ran no check fails only for open iac findings Trivy is a source of; an
// Opengrep-only iac finding can't be hidden by Trivy's checks bundle, so it doesn't fail the scan. Opengrep's iac
// gaps don't make a PR's status error (Trivy's do). Needs DATABASE_URL.
func TestIaCBlindOpengrep(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	asset := filepath.Join(root, "app")
	os.MkdirAll(asset, 0o700)
	os.WriteFile(filepath.Join(asset, "Dockerfile"), []byte("FROM alpine\nUSER root\n"), 0o600)
	r, err := os.OpenRoot(asset)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var scanID int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status, finished_at) VALUES ($1, 'opengrep', 'done', now()) RETURNING id`,
		asset).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	add := func(scanner, rule string) {
		u := up{key: s.fingerprint(key("iac", asset, scanner, rule)), kind: "iac", scanner: scanner, ruleID: rule, title: "t", file: "Dockerfile",
			line: 2, severity: "high"}
		if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(u, asset, scanID)...); err != nil {
			t.Fatal(err)
		}
	}
	add("opengrep", "berite.dockerfile.test-root-user")
	if err := s.iacBlind(ctx, asset, r); err != nil {
		t.Errorf("an Opengrep-only iac finding failed the scan: %v", err)
	}
	add("trivy", "DS-0002")
	if err := s.iacBlind(ctx, asset, r); err == nil {
		t.Error("a Trivy iac finding did not fail the scan")
	}
	// PR feedback: an Opengrep iac gap (it names the file type) is not an error, a Trivy one is
	for _, tc := range []struct{ gap, state string }{
		{`[{"file": "Dockerfile", "check": "iac", "ecosystem": "Dockerfile", "count": 1, "examples": ["skipped"], "reason": "r"}]`, "success"},
		{`[{"file": "Dockerfile", "check": "iac", "ecosystem": "", "count": 1, "examples": [], "reason": "r"}]`, "error"},
	} {
		s.Pool.Exec(ctx, `UPDATE scan SET coverage_gaps = $2 WHERE id = $1`, scanID, tc.gap)
		s.Pool.Exec(ctx, `UPDATE finding SET status = 'fixed' WHERE asset = $1`, asset) // no new high finding: success unless a gap
		if state, desc, _, err := s.summary(ctx, scanID, "done", nil, strings.Repeat("a", 40), ""); err != nil || state != tc.state {
			t.Errorf("gap %s: state %s (%s), want %s: %v", tc.gap, state, desc, tc.state, err)
		}
	}
}
