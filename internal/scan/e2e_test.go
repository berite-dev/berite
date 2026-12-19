package scan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/sarif"
)

// TestDependencyScanE2E runs the real dependency pipeline (Gitleaks, Syft → Grype + OSV-Scanner, dedupe, SBOM and
// SARIF export) on a fixture whose lockfile pins lodash 4.17.15, written at test time.
// Needs DATABASE_URL (throwaway DB), BERITE_VULNDB_DIR filled by `berite dbupdate`, the Docker socket and the
// scanner images (the upstream digests `docker pull`ed by hand; berite-gitleaks built locally).
func TestDependencyScanE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	repo := filepath.Join(root, "app")
	os.Mkdir(repo, 0o700)
	os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}}`), 0o600)
	os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(`{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,
		"packages":{"":{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}},
		"node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}}}`), 0o600)
	// Coverage: an unpinned requirement, a pin Syft leaves out and an editable VCS install are gaps; a plain pin
	// (in the SBOM), "-e ." and a comment are not. None of them has a known vuln.
	os.WriteFile(filepath.Join(repo, "requirements.txt"), []byte("# tools\nrequests>=2.31\nsix==1.17.0\nDjango==4.2.7,!=4.2.6\n"+
		"-e .\n-e git+https://example.org/z.git#egg=z\n"), 0o600)
	scanOnce := func() scanRow { return runScan(t, ctx, s, repo, false) }

	sc := scanOnce()
	if sc.Status != "done" || sc.Path == nil || *sc.Path != "app" || sc.Findings == nil || *sc.Findings < 1 || sc.RawFindings == nil || sc.DupRatio == nil {
		t.Fatalf("scan: %+v", sc)
	}
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	if sc.Unchecked == nil || *sc.Unchecked != 3 || len(gaps) != 2 || gaps[0].File != "requirements.txt" || gaps[0].Check != "vulnerabilities" || gaps[0].Ecosystem != "PyPI" ||
		gaps[0].Count != 3 || !slices.Equal(gaps[0].Examples, []string{"requests", "Django", "git+https://example.org/z.git#egg=z"}) ||
		gaps[0].Reason != uncheckedReason+"; 1 of them are URL, path or -e installs, which have no version to pin" || gaps[0].Fix != "pin" ||
		// requirements.txt carries no license data: six, the one package in the SBOM, is a licenses gap
		gaps[1].File != "requirements.txt" || gaps[1].Check != "licenses" || gaps[1].Count != 1 || !slices.Equal(gaps[1].Examples, []string{"six"}) {
		t.Errorf("coverage: unchecked %v, gaps %s, want requests, Django, the git URL in requirements.txt", sc.Unchecked, sc.CoverageGaps)
	}
	t.Logf("findings %d, raw %d, dup ratio %.2f, new %d", *sc.Findings, *sc.RawFindings, *sc.DupRatio, *sc.NewFindings)
	if *sc.DupRatio < 1.5 || *sc.NewFindings != *sc.Findings {
		t.Errorf("both matchers report lodash, so raw/deduped should be ~2: %+v", sc)
	}

	// Findings API: the lodash vulns are deduped, each with a grype and an osv-scanner source.
	var list struct {
		Findings []struct {
			Asset, Kind, RuleID string
			PURL                *string
			Sources             []struct{ Scanner, RuleID string }
			FixedIn             []string `json:"fixed_in"`
		}
	}
	json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000").Body.Bytes(), &list)
	two := 0
	for _, f := range list.Findings {
		if f.Asset == repo && f.Kind == "dependency" && f.PURL != nil && *f.PURL == "pkg:npm/lodash@4.17.15" &&
			len(f.Sources) == 2 && f.Sources[0].Scanner == "grype" && f.Sources[1].Scanner == "osv-scanner" {
			two++
		}
		// Every lodash 4.17.15 vuln has a fix release (4.17.16 … 4.17.21): all above the installed version, sorted.
		if f.Asset == repo && f.Kind == "dependency" && (len(f.FixedIn) == 0 || !slices.IsSortedFunc(f.FixedIn, cmpVersion) || cmpVersion(f.FixedIn[0], "4.17.15") <= 0) {
			t.Errorf("%s fixed_in %v", f.RuleID, f.FixedIn)
		}
	}
	if two < 1 || two != depCount(t, sc) {
		t.Errorf("%d of %d dependency findings have 2 sources: %+v", two, depCount(t, sc), list.Findings)
	}

	// Scan list: newest first, path relative to the root, with the counts.
	var scans struct{ Scans []scanRow }
	json.Unmarshal(call(t, s.List, "/v1/scans?limit=5").Body.Bytes(), &scans)
	if len(scans.Scans) == 0 || scans.Scans[0].ID != sc.ID || *scans.Scans[0].Path != "app" || *scans.Scans[0].DupRatio != *sc.DupRatio {
		t.Errorf("list: %+v", scans.Scans)
	}

	// SBOM: valid CycloneDX ≥ 1.5 with components.
	id := strconv.FormatInt(sc.ID, 10)
	w := call(t, s.SBOM, "/v1/scans/"+id+"/sbom", "id", id)
	var bom struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct{ Component struct{ Name string } }
		Components  []struct{ PURL string }
	}
	if err := json.Unmarshal(w.Body.Bytes(), &bom); err != nil || w.Header().Get("Content-Type") != "application/vnd.cyclonedx+json" {
		t.Fatalf("sbom: %v %q", err, w.Header().Get("Content-Type"))
	}
	minor, _ := strconv.Atoi(bom.SpecVersion[min(2, len(bom.SpecVersion)):])
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion[:2] != "1." || minor < 5 || len(bom.Components) == 0 {
		t.Errorf("sbom: %s %s, %d components", bom.BOMFormat, bom.SpecVersion, len(bom.Components))
	}
	if bom.Metadata.Component.Name != "app" { // the asset dir, not the /src mount
		t.Errorf("sbom root component %q, want app", bom.Metadata.Component.Name)
	}

	// SARIF: one result per deduped finding, with no fingerprint repeated.
	w = call(t, s.SARIF, "/v1/scans/"+id+"/sarif", "id", id)
	fps := map[string]int{}
	if !bytes.Contains(w.Body.Bytes(), []byte(`"fixed_in":["4.17.`)) {
		t.Error("sarif: no result has properties.fixed_in")
	}
	if err := sarif.Each(bytes.NewReader(w.Body.Bytes()), func(r *sarif.Result) error {
		fps[r.PartialFingerprints[sarif.FingerprintKey]]++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(fps) != *sc.Findings {
		t.Errorf("sarif: %d fingerprints for %d findings", len(fps), *sc.Findings)
	}
	for k, n := range fps {
		if n != 1 || k == "" {
			t.Errorf("sarif fingerprint %q appears %d times", k, n)
		}
	}

	// The dependency goes away: the next full scan marks every lodash finding fixed, and lodash's license finding (its
	// lock entry has no license while the lock carries license data: "unknown"). six is only a licenses gap.
	os.Remove(filepath.Join(repo, "package-lock.json"))
	os.Remove(filepath.Join(repo, "package.json"))
	sc2 := scanOnce()
	if sc2.Status != "done" || depCount(t, sc2) != 0 || *sc2.FixedFindings != depCount(t, sc)+1 || *sc2.Findings != 0 {
		t.Errorf("rescan without lockfile: %+v %s", sc2, sc2.ByKind)
	}
}

// depCount is the scan's open dependency findings (findings_by_kind).
func depCount(t *testing.T, sc scanRow) int {
	t.Helper()
	var by map[string]int
	if err := json.Unmarshal(sc.ByKind, &by); err != nil {
		t.Fatalf("findings_by_kind %s: %v", sc.ByKind, err)
	}
	return by["dependency"]
}

// call calls h like the mux would (path values set) and returns the recorded response.
func call(t *testing.T, h func(w http.ResponseWriter, r *http.Request), target string, pv ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", target, nil)
	for i := 0; i+1 < len(pv); i += 2 {
		r.SetPathValue(pv[i], pv[i+1])
	}
	w := httptest.NewRecorder()
	h(w, r)
	if w.Code != 200 {
		t.Fatalf("GET %s: %d %s", target, w.Code, w.Body.String())
	}
	return w
}

// e2eService is dbService for tests that run real scanners: it also skips without BERITE_VULNDB_DIR.
func e2eService(t *testing.T, root string) (*Service, context.Context) {
	t.Helper()
	if os.Getenv("DATABASE_URL") == "" || os.Getenv("BERITE_VULNDB_DIR") == "" {
		t.Skip("DATABASE_URL or BERITE_VULNDB_DIR not set")
	}
	return dbService(t, root)
}

// jobCtx bounds one scan a test runs as the worker bounds a job: its own deadline, at BERITE_SCAN_TIMEOUT's default
// 15 min, so a slow scan under load can't starve the next one of a deadline they share. The slowest big SBOM scan
// measured under load took 355 s (141 s idle).
func jobCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// dbService is a worker Service rooted at root on DATABASE_URL (migrated), the real Docker socket and
// BERITE_VULNDB_DIR, with a random fingerprint key. Scans and findings under root are deleted afterwards.
// It skips only without DATABASE_URL, so CI (no vulnerability data) runs the tests that start no scanner.
func dbService(t *testing.T, root string) (*Service, context.Context) {
	t.Helper()
	url, vulndb := os.Getenv("DATABASE_URL"), os.Getenv("BERITE_VULNDB_DIR")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c := context.Background()
		pool.Exec(c, "DELETE FROM finding WHERE asset LIKE $1", root+"/%") // finding_source rows cascade
		pool.Exec(c, "DELETE FROM scan WHERE path LIKE $1", root+"/%")
	})
	fp := make([]byte, 32)
	rand.Read(fp)
	maxAge := 48 * time.Hour
	if v, err := time.ParseDuration(os.Getenv("BERITE_VULNDB_MAX_AGE")); err == nil { // an older DB
		maxAge = v
	}
	return &Service{Pool: pool, Root: root, BlobDir: t.TempDir(), Docker: docker.New("/var/run/docker.sock"), FPKey: fp,
		VulnDB: vulndb, VulnDBMaxAge: maxAge, Images: map[string]string{"gitleaks": os.Getenv("BERITE_GITLEAKS_IMAGE"),
			"betterleaks": os.Getenv("BERITE_BETTERLEAKS_IMAGE")}}, ctx
}

// runScan runs one full scan of path like the worker does and returns it as GET /v1/scans/{id} shows it.
func runScan(t *testing.T, ctx context.Context, s *Service, path string, untracked bool) (sc scanRow) {
	t.Helper()
	var id int64
	if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, include_untracked) VALUES ($1, $2, $3) RETURNING id",
		path, scanners, untracked).Scan(&id); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id)); err != nil {
		t.Fatalf("scan %d: %v", id, err)
	}
	t.Logf("scan %d took %s", id, time.Since(start).Round(time.Millisecond))
	w := call(t, s.Get, "/v1/scans/"+strconv.FormatInt(id, 10), "id", strconv.FormatInt(id, 10))
	json.Unmarshal(w.Body.Bytes(), &sc)
	return sc
}

// go1.14.6 stdlib is affected by GO-2021-0142 (CVE-2020-16845, fixed in 1.14.7); 1.27.3 is not.
var stdlibVuln = []string{"GO-2021-0142", "CVE-2020-16845"}

// TestStdlibMatch: the matchers on a Syft-shaped SBOM. Positive control: both Grype and OSV-Scanner match old
// stdlib 1.14.6. Negative: neither reports GO-2021-0142 for 1.27.3 once its version is fixed. Root cause: the
// same component left as Syft writes it ("go1.27.3", key order chosen so stdlibFix skips it) is matched by
// OSV-Scanner. Needs Docker and BERITE_VULNDB_DIR, no DB.
func TestStdlibMatch(t *testing.T) {
	vulndb := os.Getenv("BERITE_VULNDB_DIR")
	if vulndb == "" {
		t.Skip("BERITE_VULNDB_DIR not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dbUser, err := owner(vulndb)
	if err != nil {
		t.Fatal(err)
	}
	comp := func(v, x string) string { // as Syft v1.58.0 writes a stdlib found in a Go binary; x: a GOEXPERIMENT suffix
		p := v + strings.ReplaceAll(x, ":", "%3A")
		return fmt.Sprintf(`{"bom-ref":"pkg:golang/stdlib@%s?package-id=%s","type":"library","name":"stdlib","version":"go%s",`+
			`"cpe":"cpe:2.3:a:golang:go:%s:-:*:*:*:*:*:*","purl":"pkg:golang/stdlib@%s","properties":[`+
			`{"name":"syft:package:foundBy","value":"go-module-binary-cataloger"},{"name":"syft:package:language","value":"go"},`+
			`{"name":"syft:package:type","value":"go-module"},{"name":"syft:location:0:path","value":"/bin/app%s"}]}`, p, v, v+x, v, p, v)
	}
	unfixed := `{"bom-ref":"ctl","type":"library","version":"go1.26.0","name":"stdlib","purl":"pkg:golang/stdlib@1.26.0"}`
	// 1.14.5/1.14.7 built with an experiment: still affected / fixed, like the plain versions.
	bom := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` + comp("1.14.6", "") + "," + comp("1.27.3", "") + "," +
		comp("1.14.5", "-X:nodwarf5") + "," + comp("1.14.7", "-X:nodwarf5") + "," + unfixed + "]}"
	sbom := filepath.Join(t.TempDir(), "sbom.cdx.json")
	if err := writeFile(sbom, func(w io.Writer) error {
		fix := &stdlibFix{w: w}
		for i := range len(bom) { // one byte per Write: every split of the pattern
			fix.Write([]byte{bom[i]})
		}
		return fix.flush()
	}); err != nil {
		t.Fatal(err)
	}
	os.Chmod(sbom, 0o644)
	got, _ := os.ReadFile(sbom)
	if strings.Count(string(got), `"version":"go`) != 1 {
		t.Fatalf("stdlibFix: %s", got)
	}
	if strings.Contains(string(got), "nodwarf5") {
		t.Errorf("stdlibFix left an experiment suffix: %s", got)
	}
	s := &Service{Docker: docker.New("/var/run/docker.sock"), VulnDB: vulndb}
	var reports []report
	gaps, _, err := s.match(ctx, sbom, dbUser, func(r report) error { reports = append(reports, r); return nil })
	if err != nil || gaps != nil { // gaps: OSV-Scanner failed
		t.Fatal(err, gaps)
	}
	hit := map[string][]string{} // purl version (without an experiment suffix) → scanners reporting GO-2021-0142
	for _, r := range reports {
		if slices.ContainsFunc(append([]string{r.id}, r.aliases...), func(id string) bool { return slices.Contains(stdlibVuln, id) }) {
			_, v, _ := strings.Cut(r.purl, "@")
			v, _, _ = strings.Cut(v, "-")
			hit[v] = append(hit[v], r.scanner)
		}
	}
	t.Logf("GO-2021-0142 reported by: %v (%d reports)", hit, len(reports))
	for _, v := range []string{"1.14.6", "1.14.5"} {
		if !slices.Contains(hit[v], "grype") || !slices.Contains(hit[v], "osv-scanner") {
			t.Errorf("positive control: stdlib %s must be matched by both scanners, got %v", v, hit[v])
		}
	}
	for _, v := range []string{"1.27.3", "1.14.7"} {
		if len(hit[v]) != 0 {
			t.Errorf("stdlib %s reported GO-2021-0142 by %v", v, hit[v])
		}
	}
	if !slices.Contains(hit["1.26.0"], "osv-scanner") {
		t.Errorf("root-cause control: OSV-Scanner no longer matches a go-prefixed version; stdlibFix may be obsolete")
	}
}

// TestStdlibScanE2E: the real pipeline on a dir holding a Go binary (this test binary). Syft finds its stdlib;
// the stored SBOM carries the plain version and no GO-2021-0142 finding comes out.
func TestStdlibScanE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	dir := filepath.Join(root, "gobin")
	os.Mkdir(dir, 0o700)
	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "app"), exe, 0o700)
	sc := runScan(t, ctx, s, dir, false)
	if sc.Status != "done" {
		t.Fatalf("scan: %+v", sc)
	}
	id := strconv.FormatInt(sc.ID, 10)
	var bom struct {
		Components []struct{ Name, Version, PURL string }
	}
	json.Unmarshal(call(t, s.SBOM, "/v1/scans/"+id+"/sbom", "id", id).Body.Bytes(), &bom)
	want, _, _ := strings.Cut(strings.TrimPrefix(runtime.Version(), "go"), "-X:") // a toolchain built with a GOEXPERIMENT
	i := slices.IndexFunc(bom.Components, func(c struct{ Name, Version, PURL string }) bool { return c.Name == "stdlib" })
	if i < 0 || bom.Components[i].Version != want || bom.Components[i].PURL != "pkg:golang/stdlib@"+want {
		t.Fatalf("stdlib component: %+v, want version %s", bom.Components[max(i, 0):min(i+1, len(bom.Components))], want)
	}
	var n, stdlib int
	s.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE f.rule_id = ANY($2) OR fs.rule_id = ANY($2)),
		count(DISTINCT f.id) FILTER (WHERE f.purl LIKE 'pkg:golang/stdlib@%')
		FROM finding f JOIN finding_source fs ON fs.finding_id = f.id WHERE f.asset = $1`, dir, stdlibVuln).Scan(&n, &stdlib)
	t.Logf("stdlib %s findings: %d", want, stdlib)
	if n != 0 {
		t.Errorf("GO-2021-0142 reported %d times for stdlib %s", n, want)
	}
}

// TestEmptyGrypeDB: Grype on an empty DB dir exits 1 with no output. The scan error is the exit code
// (scanner_failed), not the EOF the empty output gives the parser. Needs Docker and BERITE_VULNDB_DIR (opt-in), no DB.
func TestEmptyGrypeDB(t *testing.T) {
	if os.Getenv("BERITE_VULNDB_DIR") == "" {
		t.Skip("BERITE_VULNDB_DIR not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	vdb := t.TempDir()
	os.Mkdir(filepath.Join(vdb, "grype"), 0o700)
	sbom := filepath.Join(vdb, "sbom.cdx.json")
	os.WriteFile(sbom, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}`), 0o644)
	dbUser, _ := owner(vdb)
	s := &Service{Docker: docker.New("/var/run/docker.sock"), VulnDB: vdb}
	_, _, err := s.match(ctx, sbom, dbUser, func(report) error { return nil })
	if errClass(ctx, err) != "scanner_failed" || !strings.Contains(err.Error(), "grype exited") {
		t.Errorf("empty grype DB: %s %v, want scanner_failed (grype exited …)", errClass(ctx, err), err)
	}
}

// TestOldGrypeDB: Grype's own build-age check (120h default) must not fail a match on a DB that
// BERITE_VULNDB_MAX_AGE still accepts. A 1s max allowed age makes any real DB "too old" without aging one.
// Needs Docker and BERITE_VULNDB_DIR filled by `berite dbupdate`, no DB.
func TestOldGrypeDB(t *testing.T) {
	vdb := os.Getenv("BERITE_VULNDB_DIR")
	if vdb == "" {
		t.Skip("BERITE_VULNDB_DIR not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	env := grype.env
	grype.env = append(slices.Clip(env), "GRYPE_DB_MAX_ALLOWED_BUILT_AGE=1s")
	t.Cleanup(func() { grype.env = env })
	sbom := filepath.Join(t.TempDir(), "sbom.cdx.json")
	os.WriteFile(sbom, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[`+
		`{"type":"library","name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15"}]}`), 0o644)
	dbUser, err := owner(vdb)
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Docker: docker.New("/var/run/docker.sock"), VulnDB: vdb}
	var reports []report
	_, _, err = s.match(ctx, sbom, dbUser, func(r report) error { reports = append(reports, r); return nil })
	if err != nil || !slices.ContainsFunc(reports, func(r report) bool { return r.scanner == grype.name }) {
		t.Errorf("match on a DB past Grype's max built age: %v, %d reports, want Grype's lodash findings", err, len(reports))
	}
}

// TestOSVGitHubActionsE2E: a workflow `uses:` of an action with an OSV advisory (actions/download-artifact@v3) made
// OSV-Scanner 2.7.0 panic (google/osv-scanner#2831) and the scan fail. Its pkg:github component stays in the SBOM
// (Grype) but out of OSV-Scanner's copy: the scan is done with lodash from both matchers. Then OSV-Scanner fails for
// real (an OSV DB dir without DBs: exit 127): the scan is still done, Grype's findings are kept, package-lock.json is
// a vulnerabilities gap (fx, the root package Syft lists, and lodash), and a finding only OSV-Scanner reported stays
// open; the next normal scan fixes it.
func TestOSVGitHubActionsE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	repo := filepath.Join(root, "app")
	os.MkdirAll(filepath.Join(repo, ".github", "workflows"), 0o700)
	os.WriteFile(filepath.Join(repo, ".github", "workflows", "ci.yml"), []byte("on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"+
		"    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/download-artifact@v3\n"), 0o600)
	os.WriteFile(filepath.Join(repo, "package.json"), []byte(`{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}}`), 0o600)
	os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(`{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,
		"packages":{"":{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}},
		"node_modules/lodash":{"version":"4.17.15","license":"MIT"}}}`), 0o600)
	sources := func() map[string]int { // dependency findings of repo by scanner
		n := map[string]int{}
		rows, _ := s.Pool.Query(ctx, `SELECT fs.scanner FROM finding f JOIN finding_source fs ON fs.finding_id = f.id
			WHERE f.asset = $1 AND f.kind = 'dependency' AND f.status = 'open'`, repo)
		for rows.Next() {
			var sc string
			rows.Scan(&sc)
			n[sc]++
		}
		return n
	}

	sc := runScan(t, ctx, s, repo, false)
	id := strconv.FormatInt(sc.ID, 10)
	sbom := call(t, s.SBOM, "/v1/scans/"+id+"/sbom", "id", id).Body.String()
	src := sources()
	t.Logf("scan 1: %s, by kind %s, sources %v", sc.Status, sc.ByKind, src)
	if sc.Status != "done" || !strings.Contains(sbom, "pkg:github/actions/download-artifact@v3") || src["grype"] == 0 || src["osv-scanner"] == 0 {
		t.Fatalf("scan with a workflow: %+v, sources %v", sc, src)
	}
	if _, err := os.Stat(filepath.Join(s.BlobDir, "scans", id, "osv.cdx.json")); err == nil {
		t.Error("OSV-Scanner's SBOM copy left in the blob dir")
	}

	// A finding only OSV-Scanner reported, then a vuln DB dir whose osv/ has no DBs (the rest links to the real one).
	if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(up{key: "osv-only-" + id, kind: "dependency", scanner: osv.name, ruleID: "GHSA-test-osv-only",
		title: "osv only", severity: "high", purl: "pkg:npm/gone@1.0.0"}, repo, sc.ID)...); err != nil {
		t.Fatal(err)
	}
	real := s.VulnDB
	s.VulnDB = t.TempDir()
	for _, d := range []string{"grype", "trivy", "dast", "updated"} {
		os.Symlink(filepath.Join(real, d), filepath.Join(s.VulnDB, d))
	}
	os.Mkdir(filepath.Join(s.VulnDB, "osv"), 0o755)
	sc2 := runScan(t, ctx, s, repo, false)
	var gaps []coverageGap
	json.Unmarshal(sc2.CoverageGaps, &gaps)
	i := slices.IndexFunc(gaps, func(g coverageGap) bool { return g.Reason == osvFailedReason })
	t.Logf("scan 2 (OSV-Scanner fails): %s, fixed %v, by kind %s, gaps %s", sc2.Status, *sc2.FixedFindings, sc2.ByKind, sc2.CoverageGaps)
	if sc2.Status != "done" || i < 0 || gaps[i].File != "package-lock.json" || gaps[i].Check != "vulnerabilities" || gaps[i].Ecosystem != "npm" ||
		gaps[i].Count != 2 || !slices.Equal(gaps[i].Examples, []string{"fx", "lodash"}) || *sc2.FixedFindings != 0 || depCount(t, sc2) != depCount(t, sc)+1 {
		t.Errorf("scan with OSV-Scanner failing: %+v", sc2)
	}
	if src2 := sources(); src2["grype"] != src["grype"] {
		t.Errorf("Grype findings %d, want %d", src2["grype"], src["grype"])
	}

	s.VulnDB = real
	sc3 := runScan(t, ctx, s, repo, false)
	json.Unmarshal(sc3.CoverageGaps, &gaps)
	if sc3.Status != "done" || *sc3.FixedFindings != 1 || depCount(t, sc3) != depCount(t, sc) ||
		slices.ContainsFunc(gaps, func(g coverageGap) bool { return g.Reason == osvFailedReason }) {
		t.Errorf("scan 3, OSV-Scanner back: fixed %v, by kind %s, gaps %s", *sc3.FixedFindings, sc3.ByKind, sc3.CoverageGaps)
	}
}
