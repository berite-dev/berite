package scan

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

// TestExploitE2E (D72), the analyst's pass bar, with the shipped grants (scan as berite_worker, API as berite_api): a
// pom.xml pinning log4j-core 2.14.1 gives CVE-2021-44228 (Grype + OSV-Scanner merged) kev, ransomware, epss ≥ 0.9,
// risk 100, first under ?sort=risk; ?kev=true keeps only KEV findings; an OSV-only finding is null; a rescan refreshes
// the values; bad kev/sort values are 400; the default order and keyset paging hold; SARIF results carry the fields.
// Needs DATABASE_URL (with the runtime roles), BERITE_VULNDB_DIR, Docker and the scanner images.
func TestExploitE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	owner := s.Pool
	s.Pool = rolePool(t, ctx, "berite_worker")
	api := &Service{Pool: rolePool(t, ctx, "berite_api")}
	repo := filepath.Join(root, "app")
	os.Mkdir(repo, 0o700)
	os.WriteFile(filepath.Join(repo, "pom.xml"), []byte(`<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
<groupId>x</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency>
<groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>`), 0o600)
	listAll := func(query string) []findingRow {
		t.Helper()
		var out struct{ Findings []findingRow }
		json.Unmarshal(call(t, api.Findings, "/v1/findings?"+query).Body.Bytes(), &out)
		return out.Findings
	}
	list := func(query string) (fs []findingRow) { // this test's rows of one page (other tests' assets may share the DB)
		t.Helper()
		for _, f := range listAll(query) {
			if f.Asset == repo {
				fs = append(fs, f)
			}
		}
		return fs
	}
	sc := runScan(t, ctx, s, repo, false)
	byRisk := list("kind=dependency&sort=risk&limit=1000")
	if sc.Status != "done" || len(byRisk) < 3 {
		t.Fatalf("scan %+v, %d dependency findings", sc, len(byRisk))
	}
	l4s := byRisk[0]
	var src []struct{ Scanner string }
	json.Unmarshal(l4s.Sources, &src)
	if l4s.RuleID != "CVE-2021-44228" || len(src) != 2 || l4s.KEV == nil || !*l4s.KEV || l4s.KEVRansomware == nil || !*l4s.KEVRansomware ||
		l4s.KEVAdded == nil || *l4s.KEVAdded != "2021-12-10" || l4s.EPSS == nil || *l4s.EPSS < 0.9 || l4s.EPSSPercentile == nil ||
		l4s.Risk == nil || *l4s.Risk != 100 {
		t.Errorf("log4shell first under sort=risk: %s %s kev %v %v %v epss %v risk %v", l4s.RuleID, l4s.Sources, l4s.KEV, l4s.KEVRansomware, l4s.KEVAdded, l4s.EPSS, l4s.Risk)
	}
	for i := 1; i < len(byRisk); i++ { // risk desc, not rated last, then id desc
		a, b := byRisk[i-1], byRisk[i]
		ra, rb := -1.0, -1.0
		if a.Risk != nil {
			ra = *a.Risk
		}
		if b.Risk != nil {
			rb = *b.Risk
		}
		if ra < rb || ra == rb && a.ID < b.ID {
			t.Errorf("sort=risk order at %d: %v/%d before %v/%d", i, a.Risk, a.ID, b.Risk, b.ID)
		}
	}
	// keyset paging under sort=risk (before = the last row's id) gives the same order, 2 at a time
	var paged []int64
	for before := ""; ; {
		page := listAll("kind=dependency&sort=risk&limit=2" + before)
		if len(page) == 0 {
			break
		}
		for _, f := range page {
			if f.Asset == repo {
				paged = append(paged, f.ID)
			}
		}
		before = "&before=" + strconv.FormatInt(page[len(page)-1].ID, 10)
	}
	ids := func(fs []findingRow) (out []int64) {
		for _, f := range fs {
			out = append(out, f.ID)
		}
		return out
	}
	if !slices.Equal(paged, ids(byRisk)) {
		t.Errorf("paged %v, want %v", paged, ids(byRisk))
	}
	// the default order is still newest first
	def := ids(list("limit=1000"))
	if !slices.IsSortedFunc(def, func(a, b int64) int { return int(b - a) }) {
		t.Errorf("default order %v", def)
	}
	kev := list("kev=true&limit=1000")
	if len(kev) == 0 || slices.ContainsFunc(kev, func(f findingRow) bool { return f.KEV == nil || !*f.KEV }) {
		t.Errorf("kev=true: %d findings", len(kev))
	}
	for _, q := range []string{"kev=false", "kev=1", "sort=bad", "sort=", "kev="} {
		r := httptest.NewRequest("GET", "/v1/findings?"+q, nil)
		w := httptest.NewRecorder()
		api.Findings(w, r)
		if want := map[bool]int{true: 200, false: 400}[q == "sort=" || q == "kev="]; w.Code != want {
			t.Errorf("%s: %d, want %d", q, w.Code, want)
		}
	}
	// SARIF result properties
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID     string `json:"ruleId"`
				Properties map[string]any
			}
		}
	}
	b, _ := os.ReadFile(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(sc.ID, 10), "findings.sarif"))
	json.Unmarshal(b, &log)
	i := slices.IndexFunc(log.Runs[0].Results, func(r struct {
		RuleID     string `json:"ruleId"`
		Properties map[string]any
	}) bool {
		return r.RuleID == "CVE-2021-44228"
	})
	if i < 0 || log.Runs[0].Results[i].Properties["kev"] != true || log.Runs[0].Results[i].Properties["risk"] != 100.0 ||
		log.Runs[0].Results[i].Properties["kev_added"] != "2021-12-10" || log.Runs[0].Results[i].Properties["kev_ransomware"] != true {
		t.Errorf("SARIF: %d %+v", i, log.Runs[0].Results)
	}
	// an OSV-only finding is not rated; a rescan refreshes Grype's values (and drops the stale ones)
	if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(up{key: "osv-only-d72-" + randHex(4), kind: "dependency", scanner: osv.name,
		ruleID: "GHSA-test-osv-only", title: "osv only", severity: "high", purl: "pkg:npm/gone@1.0.0"}, repo, sc.ID)...); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(context.Background(), `UPDATE finding SET kev = false, kev_ransomware = NULL, epss = 0.1, risk = 1
		WHERE asset = $1 AND rule_id = 'CVE-2021-44228'`, repo); err != nil {
		t.Fatal(err)
	}
	all := list("kind=dependency&limit=1000")
	if i := slices.IndexFunc(all, func(f findingRow) bool { return f.RuleID == "GHSA-test-osv-only" }); i < 0 ||
		all[i].KEV != nil || all[i].KEVRansomware != nil || all[i].KEVAdded != nil || all[i].EPSS != nil || all[i].EPSSPercentile != nil || all[i].Risk != nil {
		t.Errorf("OSV-only finding: %+v", all)
	}
	runScan(t, ctx, s, repo, false)
	if f := list("kind=dependency&sort=risk&limit=1")[0]; f.RuleID != "CVE-2021-44228" || f.KEV == nil || !*f.KEV || f.EPSS == nil || *f.EPSS < 0.9 || f.Risk == nil || *f.Risk != 100 {
		t.Errorf("after rescan: %s kev %v epss %v risk %v", f.RuleID, f.KEV, f.EPSS, f.Risk)
	}
	t.Logf("%d dependency findings, %d kev, log4shell id %d", len(byRisk), len(kev), l4s.ID)
}
