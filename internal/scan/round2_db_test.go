package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/internal/queue"
)

// GET /v1/findings?kind= (D35): each kind alone, with status, "all"; the iac and license fields; findings_by_kind
// at finish; tracked-only fixing treats license like dependency; SARIF carries the new kinds in the one run.
// Needs a throwaway Postgres (docs/backend/run.md).
func TestKinds(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close) // registered first, so it runs after the deletes below (a defer would close it before them)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	asset := "/test-kinds-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() {
		pool.Exec(context.Background(), "DELETE FROM finding WHERE asset = $1", asset)
		pool.Exec(context.Background(), "DELETE FROM scan WHERE path = $1", asset)
	})
	newScan := func() (id int64) {
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner) VALUES ($1, 'x') RETURNING id", asset).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	s := &Service{Pool: pool}
	upsert := func(scanID int64, u up) {
		t.Helper()
		if _, err := pool.Exec(ctx, upsertFinding, upArgs(u, asset, scanID)...); err != nil {
			t.Fatal(err)
		}
	}
	reports := []up{
		{key: key("secret", asset, "a"), kind: "secret", scanner: "gitleaks", ruleID: "aws", title: "aws", file: "a", line: 1, severity: "high"},
		{key: key("dependency", asset, "x"), kind: "dependency", scanner: "grype", ruleID: "CVE-1", title: "t", file: "package-lock.json", severity: "high", purl: "pkg:npm/x@1"},
		{key: key("iac", asset, "AWS-0107", "infra/main.tf", "aws_security_group.ssh"), kind: "iac", scanner: "trivy", ruleID: "AWS-0107",
			title: "Security groups should not allow unrestricted ingress to SSH", file: "infra/main.tf", line: 9, severity: "high",
			description: "Security group rule allows unrestricted ingress from any IP address.", resource: "aws_security_group.ssh",
			resolution: "Set a more restrictive cidr range", refs: []string{"https://avd.aquasec.com/misconfig/aws-0107"}},
		{key: key("license", asset, "pkg:npm/y", "unknown"), kind: "license", scanner: "grant", ruleID: "license-unknown",
			title: "No license found for y", file: "package-lock.json", severity: "low", purl: "pkg:npm/y@2", license: "unknown"},
	}
	scan1 := newScan()
	for _, u := range reports {
		upsert(scan1, u)
	}
	if err := s.finish(ctx, scan1, asset, 4, nil, nil); err != nil {
		t.Fatal(err)
	}
	var byKind map[string]int
	if err := pool.QueryRow(ctx, "SELECT findings_by_kind FROM scan WHERE id = $1", scan1).Scan(&byKind); err != nil ||
		len(byKind) != 7 || byKind["cloud"] != 0 || byKind["dast"] != 0 || byKind["sast"] != 0 || byKind["secret"] != 1 || byKind["dependency"] != 1 || byKind["iac"] != 1 || byKind["license"] != 1 {
		t.Errorf("findings_by_kind %v %v", byKind, err)
	}

	type item struct {
		Asset, Kind, File              string
		RuleID                         string `json:"rule_id"`
		Line                           *int
		Description, Resource, License *string
		Resolution                     *string
		References                     []string
		PURL                           *string
	}
	list := func(q string) []item { // this test's findings only
		var out struct{ Findings []item }
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&"+q).Body.Bytes(), &out)
		var got []item
		for _, f := range out.Findings {
			if f.Asset == asset {
				got = append(got, f)
			}
		}
		return got
	}
	for _, c := range []struct {
		q, kind string
		n       int
	}{{"kind=iac", "iac", 1}, {"kind=license", "license", 1}, {"kind=secret", "secret", 1}, {"kind=dependency", "dependency", 1},
		{"kind=all&status=open", "", 4}, {"", "", 4}, {"kind=iac&status=fixed", "iac", 0}} {
		got := list(c.q)
		if len(got) != c.n {
			t.Errorf("?%s: %d findings, want %d", c.q, len(got), c.n)
		}
		for _, f := range got {
			if c.kind != "" && f.Kind != c.kind {
				t.Errorf("?%s returned a %s finding", c.q, f.Kind)
			}
		}
	}
	iac := list("kind=iac")[0]
	if iac.RuleID != "AWS-0107" || iac.Resource == nil || *iac.Resource != "aws_security_group.ssh" || iac.Description == nil ||
		iac.Resolution == nil || len(iac.References) != 1 || iac.Line == nil || *iac.Line != 9 || iac.License != nil || iac.PURL != nil {
		t.Errorf("iac item: %+v", iac)
	}
	lic := list("kind=license")[0]
	if lic.RuleID != "license-unknown" || lic.License == nil || *lic.License != "unknown" || lic.PURL == nil || *lic.PURL != "pkg:npm/y@2" ||
		lic.Resource != nil || lic.References == nil || len(lic.References) != 0 {
		t.Errorf("license item: %+v", lic)
	}

	// SARIF: the new kinds are results of the same Berite run, with their own scanner in properties.sources.
	dst := filepath.Join(t.TempDir(), "findings.sarif")
	if err := s.writeSARIF(ctx, scan1, dst); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(dst)
	for _, want := range []string{`"ruleId":"AWS-0107"`, `(aws_security_group.ssh)`, `"scanner":"trivy","version":"0.76.1"`,
		`"ruleId":"license-unknown"`, `No license found for y (pkg:npm/y@2)`, `"scanner":"grant","version":"0.6.8"`} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Errorf("SARIF lacks %s:\n%s", want, raw)
		}
	}
	if n := bytes.Count(raw, []byte(`"ruleId":"`)); n != 8 { // 4 results × (result + its one source)
		t.Errorf("SARIF: %d ruleIds, want 8", n)
	}

	// Rescan, tracked-only, seeing nothing: the license finding is fixed like a dependency (whole-asset SBOM), the
	// secret in tracked file "a" too; the iac finding in a file outside the tracked set is not (BUG-13 rule).
	scan2 := newScan()
	if err := s.finish(ctx, scan2, asset, 0, []string{"a"}, nil); err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	rows, _ := pool.Query(ctx, "SELECT kind, status FROM finding WHERE asset = $1", asset)
	for rows.Next() {
		var k, st string
		rows.Scan(&k, &st)
		status[k] = st
	}
	rows.Close()
	if status["license"] != "fixed" || status["dependency"] != "fixed" || status["secret"] != "fixed" || status["iac"] != "open" {
		t.Errorf("after a tracked-only scan of [a]: %v", status)
	}
	// It comes back: reopened, counted per kind.
	scan3 := newScan()
	upsert(scan3, reports[3])
	if err := s.finish(ctx, scan3, asset, 1, nil, nil); err != nil {
		t.Fatal(err)
	}
	var reopened int
	pool.QueryRow(ctx, "SELECT reopened_findings, findings_by_kind FROM scan WHERE id = $1", scan3).Scan(&reopened, &byKind)
	if reopened != 1 || byKind["license"] != 1 || byKind["iac"] != 0 {
		t.Errorf("scan 3: reopened %d, by kind %v", reopened, byKind)
	}
}

// TestRound2ScanE2E runs the real pipeline (D35, D36) on small fixtures written at test time: a Terraform security
// group open to SSH from anywhere (Trivy AWS-0107), an npm package-lock v2 (license data: a package without a
// license → low, a BUSL-1.1 package → medium, the project itself and its workspace → nothing), a package.json
// without a lockfile (coverage gap), and a second repo with only a bun.lock (no license data: a "licenses" gap, no
// findings). Needs DATABASE_URL, BERITE_VULNDB_DIR from `berite dbupdate` (with the Trivy checks bundle) and Docker.
func TestRound2ScanE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.LicenseDeny = ParseDeny(DefaultLicenseDeny)
	repo := filepath.Join(root, "r2")
	write := func(p, body string) {
		os.MkdirAll(filepath.Dir(filepath.Join(repo, p)), 0o700)
		if err := os.WriteFile(filepath.Join(repo, p), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("infra/main.tf", `resource "aws_security_group" "ssh" {
  name        = "ssh"
  description = "ssh in"
  ingress {
    description = "ssh from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`)
	// npm writes each package's license into package-lock.json (v2+); Syft reads it from there. left-pad's entry has
	// none (low); the project itself and its workspace w have none either but are the project's own (no finding).
	write("js/package.json", `{"name":"js","version":"1.0.0","workspaces":["w"],"dependencies":{"left-pad":"1.3.0","busl-pkg":"2.0.0"}}`)
	write("js/package-lock.json", `{"name":"js","version":"1.0.0","lockfileVersion":2,"requires":true,
		"packages":{"":{"name":"js","version":"1.0.0","workspaces":["w"],"dependencies":{"left-pad":"1.3.0","busl-pkg":"2.0.0"}},
		"node_modules/w":{"resolved":"w","link":true},
		"w":{"name":"w","version":"0.1.0"},
		"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
		"node_modules/busl-pkg":{"version":"2.0.0","resolved":"https://registry.npmjs.org/busl-pkg/-/busl-pkg-2.0.0.tgz","license":"BUSL-1.1"}}}`)
	write("web/package.json", `{"name":"web","dependencies":{"vue":"^3.4.0"},"devDependencies":{"vite":"^5.0.0"}}`)

	sc := runScan(t, ctx, s, repo, false)
	var by map[string]int
	json.Unmarshal(sc.ByKind, &by)
	if sc.Status != "done" || by["iac"] < 1 || by["license"] < 2 || by["secret"] != 0 {
		t.Fatalf("scan: %+v, by kind %s", sc, sc.ByKind)
	}
	var list struct {
		Findings []struct {
			Asset, Kind, Title, File, Severity  string
			RuleID                              string `json:"rule_id"`
			Line                                *int
			PURL, Resource, Resolution, License *string
			References                          []string
		}
	}
	json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=iac").Body.Bytes(), &list)
	found := false
	for _, f := range list.Findings {
		if f.Kind != "iac" {
			t.Errorf("kind=iac returned a %s finding", f.Kind)
		}
		if f.Asset == repo && f.RuleID == "AWS-0107" && f.File == "infra/main.tf" && f.Resource != nil && *f.Resource == "aws_security_group.ssh" &&
			f.Severity == "high" && f.Line != nil && *f.Line == 9 && f.Resolution != nil && len(f.References) > 0 {
			found = true
		}
	}
	if !found {
		t.Errorf("no AWS-0107 on infra/main.tf: %+v", list.Findings)
	}
	list.Findings = nil
	json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=license&status=open").Body.Bytes(), &list)
	lic := map[string]string{} // purl → license/severity/rule
	for _, f := range list.Findings {
		if f.Asset == repo && f.PURL != nil && f.License != nil {
			lic[*f.PURL] = *f.License + "/" + f.Severity + "/" + f.RuleID
		}
	}
	if lic["pkg:npm/left-pad@1.3.0"] != "unknown/low/license-unknown" || lic["pkg:npm/busl-pkg@2.0.0"] != "BUSL-1.1/medium/license-denied" ||
		len(lic) != 2 {
		t.Errorf("license findings %v", lic)
	}
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	if len(gaps) != 1 || gaps[0].File != "web/package.json" || gaps[0].Check != "vulnerabilities" || gaps[0].Ecosystem != "npm" || gaps[0].Count != 2 || gaps[0].Fix != "lockfile" ||
		*sc.Unchecked != 2 {
		t.Errorf("coverage: %s (unchecked %v)", sc.CoverageGaps, sc.Unchecked)
	}

	// Rescan unchanged: same findings, nothing new (fingerprints are stable); then fix the security group.
	sc2 := runScan(t, ctx, s, repo, false)
	if *sc2.NewFindings != 0 || *sc2.Findings != *sc.Findings || *sc2.FixedFindings != 0 {
		t.Errorf("unchanged rescan: %+v", sc2)
	}

	// BUG-21: a broken checks bundle fails the scan, no retry, and the open iac finding stays open. Empty bundle: the
	// guard stops the scan before any scanner runs. A bundle of 200 .rego files without checks passes the guard, and
	// Trivy then runs 0 checks while infra/main.tf is still there: the defensive rule fails the scan.
	vdb := t.TempDir()
	for _, d := range []string{"grype", "osv"} {
		os.Symlink(filepath.Join(s.VulnDB, d), filepath.Join(vdb, d))
	}
	stamp, _ := os.ReadFile(filepath.Join(s.VulnDB, "updated"))
	os.WriteFile(filepath.Join(vdb, "updated"), stamp, 0o600)
	good := s.VulnDB
	s.VulnDB = vdb
	for _, c := range []struct {
		name, cause string
		files       int
	}{{"empty bundle", "trivy checks bundle incomplete", 0}, {"bundle without checks", "trivy ran 0 checks", minRegoFiles}} {
		fakeBundle(t, vdb, c.files, minRegoFiles) // metadata counts 200: a bundle without a count fails earlier (BUG-25)
		var id int64
		s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner) VALUES ($1, $2) RETURNING id", repo, scanners).Scan(&id)
		err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id))
		var st, class, status string
		s.Pool.QueryRow(ctx, "SELECT status, error FROM scan WHERE id = $1", id).Scan(&st, &class)
		s.Pool.QueryRow(ctx, `SELECT status FROM finding WHERE asset = $1 AND rule_id = 'AWS-0107'`, repo).Scan(&status)
		if !errors.Is(err, queue.ErrNoRetry) || !strings.Contains(err.Error(), c.cause) || st != "failed" || class != "vulndb_missing" || status != "open" {
			t.Errorf("%s: err %v, scan %s %s, AWS-0107 %s (want failed vulndb_missing, open)", c.name, err, st, class, status)
		}
	}
	s.VulnDB = good

	write("infra/main.tf", `resource "aws_security_group" "ssh" {
  name        = "ssh"
  description = "ssh in"
}
`)
	sc3 := runScan(t, ctx, s, repo, false)
	json.Unmarshal(sc3.ByKind, &by)
	if *sc3.FixedFindings < 1 || *sc3.NewFindings != 0 {
		t.Errorf("after the fix: %+v %s", sc3, sc3.ByKind)
	}
	var status string
	s.Pool.QueryRow(ctx, `SELECT status FROM finding WHERE asset = $1 AND rule_id = 'AWS-0107'`, repo).Scan(&status)
	if status != "fixed" {
		t.Errorf("AWS-0107 is %q after the fix", status)
	}

	// A repo with only a bun.lock: bun writes no licenses, so no license findings and one "licenses" gap (D36).
	bun := filepath.Join(root, "bunonly")
	os.MkdirAll(bun, 0o700)
	if err := os.WriteFile(filepath.Join(bun, "bun.lock"), []byte(`{
  "lockfileVersion": 1,
  "workspaces": { "": { "name": "bunapp", "dependencies": { "left-pad": "1.3.0" } } },
  "packages": {
    "left-pad": ["left-pad@1.3.0", "", {}, "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQEWHe9sJxKhpRhETn5BPdAvdzlETJXbqtm9Tct55s23ZwAvw=="],
  },
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	sb := runScan(t, ctx, s, bun, false)
	json.Unmarshal(sb.ByKind, &by)
	gaps = nil
	json.Unmarshal(sb.CoverageGaps, &gaps)
	if sb.Status != "done" || by["license"] != 0 || len(gaps) != 1 || gaps[0].File != "bun.lock" || gaps[0].Check != "licenses" ||
		gaps[0].Count != 1 || !slices.Equal(gaps[0].Examples, []string{"left-pad"}) || gaps[0].Reason != noLicenseDataReason || *sb.Unchecked != 0 {
		t.Errorf("bun.lock only: %+v by kind %s gaps %s", sb, sb.ByKind, sb.CoverageGaps)
	}
}
