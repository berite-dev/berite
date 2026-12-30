package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestSBOMScanE2E: SBOM imports matched by the worker, offline. A CycloneDX and an SPDX SBOM holding lodash 4.17.20
// find the same vulnerabilities a dir scan of that lockfile finds, with the coverage gaps, licences and all three
// exports. The product's next SBOM without lodash fixes lodash there only (not in the other product); a broken one
// that keeps 1 of 7 components fixes what it lost and says so; a rescan re-matches the stored SBOM with no upload; the
// first SBOM again reopens the same findings. Trivy's alpine SPDX gets its OS packages matched and the EOL gap; an SBOM
// without licences gets one SBOM-worded gap. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the scanner images.
func TestSBOMScanE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	tag := "be2e-" + randHex(4)
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset LIKE $1", "sbom://"+tag+"%")
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1)", "sbom://"+tag+"%")
		s.Pool.Exec(c, "DELETE FROM scan WHERE path LIKE $1", "sbom://"+tag+"%")
	})
	gw, other := "sbom://"+tag+"-gw", "sbom://"+tag+"-spdx"
	run := func(id int64, payload string) scanRow {
		t.Helper()
		s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(id, 10)) // run here, not by a worker
		start := time.Now()
		if err := s.RunJob(ctx, []byte(payload)); err != nil {
			t.Fatalf("scan %d: %v", id, err)
		}
		t.Logf("sbom scan %d took %s", id, time.Since(start).Round(time.Millisecond))
		var sc scanRow
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+strconv.FormatInt(id, 10), "id", strconv.FormatInt(id, 10)).Body.Bytes(), &sc)
		if sc.Status != "done" {
			t.Fatalf("scan %d: %s %v", id, sc.Status, sc.Error)
		}
		return sc
	}
	upload := func(query, ctype, body string) scanRow {
		t.Helper()
		r := asAdmin(httptest.NewRequest("POST", "/v1/imports?"+query, strings.NewReader(body)))
		r.Header.Set("Content-Type", ctype)
		w := httptest.NewRecorder()
		s.Import(w, r)
		var out struct{ ID int64 }
		if json.Unmarshal(w.Body.Bytes(), &out); w.Code != http.StatusAccepted {
			t.Fatalf("import %s: %d %s", query, w.Code, w.Body)
		}
		return run(out.ID, fmt.Sprintf(`{"scan_id":%d}`, out.ID))
	}
	type item struct {
		ID                 int64
		Kind, Status, File string
		Purl               string
		RuleID             string `json:"rule_id"`
	}
	sbomField := func(sc scanRow) (m map[string]any) {
		json.Unmarshal(sc.SBOM, &m)
		return m
	}
	byAsset := func(asset, status string) map[string]item {
		var out struct {
			Findings []struct {
				item
				Asset string
			}
		}
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&status="+status).Body.Bytes(), &out)
		m := map[string]item{}
		for _, f := range out.Findings {
			if f.Asset == asset {
				m[f.Kind+" "+f.Purl+" "+f.RuleID] = f.item
			}
		}
		return m
	}
	lodash := func(m map[string]item) (ids []string) {
		for k, f := range m {
			if f.Kind == "dependency" && strings.Contains(k, "pkg:npm/lodash@4.17.20") {
				ids = append(ids, f.RuleID)
			}
		}
		slices.Sort(ids)
		return ids
	}

	// Parity: a dir scan of the lockfile the fixtures were made from
	app := filepath.Join(root, "app")
	writeFiles(t, app, map[string]string{"package.json": `{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.20"}}`,
		"package-lock.json": `{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"app","version":"1.0.0",` +
			`"dependencies":{"lodash":"4.17.20"}},"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz","license":"MIT"}}}`})
	runScan(t, ctx, s, app, true)
	dir := lodash(byAsset(app, "open"))
	if len(dir) == 0 {
		t.Fatal("dir scan found no lodash vulnerability")
	}
	t.Logf("dir scan: lodash 4.17.20 %v", dir)

	// SPDX, made by the pinned Syft from that lockfile
	spdxBody, err := os.ReadFile("testdata/sbom-syft.spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	sp := upload("name="+tag+"-spdx", "application/spdx+json", string(spdxBody))
	if got := lodash(byAsset(other, "open")); !slices.Equal(got, dir) {
		t.Errorf("SPDX import: lodash %v, dir scan %v", got, dir)
	}
	var pr Progress
	if json.Unmarshal(sp.Progress, &pr); pr.Total != 4 || pr.Done != 4 {
		t.Errorf("progress %s", sp.Progress)
	}

	// CycloneDX v1: lodash + minimist (vulnerable), left-pad, one without a purl, one pkg:generic
	comp := func(name, version, purl, lic string) string {
		c := fmt.Sprintf(`{"type":"library","name":%q,"version":%q`, name, version)
		if purl != "" {
			c += fmt.Sprintf(`,"purl":%q`, purl)
		}
		if lic != "" {
			c += `,"licenses":[{"license":{"id":"` + lic + `"}}]`
		}
		return c + "}"
	}
	v := func(version string, comps ...string) string {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"acme","version":"` + version +
			`"}},"components":[` + strings.Join(comps, ",") + `]}`
	}
	lo, mini := comp("lodash", "4.17.20", "pkg:npm/lodash@4.17.20", "MIT"), comp("minimist", "1.2.5", "pkg:npm/minimist@1.2.5", "MIT")
	pad, blob, tool := comp("left-pad", "1.3.0", "pkg:npm/left-pad@1.3.0", "MIT"), comp("blob", "1", "", ""), comp("tool", "2", "pkg:generic/tool@2", "")
	v1 := upload("name="+tag+"-gw", "application/vnd.cyclonedx+json", v("1.0", lo, mini, pad, blob, tool))
	open1 := byAsset(gw, "open")
	if got := lodash(open1); !slices.Equal(got, dir) {
		t.Errorf("CycloneDX import: lodash %v, dir scan %v", got, dir)
	}
	var gaps []coverageGap
	json.Unmarshal(v1.CoverageGaps, &gaps)
	gapKeys := []string{}
	for _, g := range gaps {
		gapKeys = append(gapKeys, fmt.Sprintf("%s %s %s %d %v", g.File, g.Check, g.Ecosystem, g.Count, g.Examples))
	}
	if want := []string{". vulnerabilities  1 [blob]", ". vulnerabilities generic 1 [generic/tool]"}; !slices.Equal(gapKeys, want) || *v1.Unchecked != 2 {
		t.Errorf("gaps %q (unchecked %d), want %q", gapKeys, *v1.Unchecked, want)
	}
	for _, k := range []string{"license pkg:generic/tool@2 license-unknown", "license pkg:generic/blob@1 license-unknown"} {
		if f, ok := open1[k]; !ok || f.File != "." {
			t.Errorf("%s: %+v (open: %v)", k, f, open1)
		}
	}
	for k, f := range open1 {
		if f.File != "." || strings.Contains(k, tag) { // the product itself is no finding
			t.Errorf("finding %s: file %q", k, f.File)
		}
	}
	if m := sbomField(v1); m["previous_components"] != nil || m["warning"] != nil || m["components"] != float64(5) {
		t.Errorf("first SBOM: %v", m)
	}
	id1 := strconv.FormatInt(v1.ID, 10)
	cdxOut := call(t, s.SBOM, "/v1/scans/"+id1+"/sbom", "id", id1).Body.Bytes()
	spdxOut := call(t, s.SPDX, "/v1/scans/"+id1+"/spdx", "id", id1).Body.Bytes()
	sarifOut := call(t, s.SARIF, "/v1/scans/"+id1+"/sarif", "id", id1).Body.Bytes()
	if !bytes.Contains(cdxOut, []byte(`"specVersion":"1.6"`)) || !bytes.Contains(spdxOut, []byte(`"SPDX-2.3"`)) ||
		!bytes.Contains(spdxOut, []byte("minimist")) || !bytes.Contains(sarifOut, []byte("pkg:npm/lodash@4.17.20")) {
		t.Errorf("exports: cdx %.200s\nspdx %.200s\nsarif %.200s", cdxOut, spdxOut, sarifOut)
	}
	// the SPDX export names the product and its version, as the CycloneDX one does (not Syft's "unknown")
	var spdxDoc struct {
		Name     string
		Packages []struct{ Name, SPDXID, VersionInfo string }
	}
	json.Unmarshal(spdxOut, &spdxDoc)
	i := slices.IndexFunc(spdxDoc.Packages, func(p struct{ Name, SPDXID, VersionInfo string }) bool {
		return strings.HasPrefix(p.SPDXID, "SPDXRef-DocumentRoot-")
	})
	if spdxDoc.Name != tag+"-gw" || i < 0 || spdxDoc.Packages[i].Name != tag+"-gw" || spdxDoc.Packages[i].VersionInfo != "1.0" {
		t.Errorf("SPDX export named %q, root %+v, want %q 1.0", spdxDoc.Name, spdxDoc.Packages, tag+"-gw")
	}

	// v2 without lodash (4 of 5 components): lodash fixed on this product only, no warning
	v2 := upload("name="+tag+"-gw", "application/vnd.cyclonedx+json", v("1.1", mini, pad, blob, tool))
	all2 := byAsset(gw, "all")
	for _, id := range dir {
		if f := all2["dependency pkg:npm/lodash@4.17.20 "+id]; f.Status != "fixed" {
			t.Errorf("v2: lodash %s is %q, want fixed", id, f.Status)
		}
	}
	if got := lodash(byAsset(other, "open")); !slices.Equal(got, dir) {
		t.Errorf("v2 of another product fixed lodash here: %v", got)
	}
	if m := sbomField(v2); *v2.FixedFindings < len(dir) || m["previous_components"] != float64(5) || m["warning"] != nil {
		t.Errorf("v2: fixed %d, sbom %v", *v2.FixedFindings, m)
	}

	// broken v3: 6 of its 7 components are files (dropped), so it lists 1 of the last 4; minimist is fixed, visibly
	files := []string{pad}
	for i := range 6 {
		files = append(files, fmt.Sprintf(`{"type":"file","name":"/usr/lib/node_modules/pkg%d/index.js"}`, i))
	}
	v3 := upload("name="+tag+"-gw", "application/vnd.cyclonedx+json", v("1.2", files...))
	m3 := sbomField(v3)
	t.Logf("broken v3: fixed %d, sbom %v", *v3.FixedFindings, m3)
	if want := "This SBOM lists 1 component, the last one listed 4. Findings missing from it were marked fixed."; m3["warning"] != want ||
		m3["previous_components"] != float64(4) || *v3.FixedFindings == 0 {
		t.Errorf("broken v3: fixed %d, sbom %v", *v3.FixedFindings, m3)
	}
	for k, f := range byAsset(gw, "all") {
		if strings.Contains(k, "minimist") && f.Status != "fixed" {
			t.Errorf("v3: %s is %s", k, f.Status)
		}
	}
	open3 := byAsset(gw, "open")

	// rescan: a copy of v3 re-matches its stored SBOM (no upload); same findings, no warning against itself
	s.Pool.Exec(ctx, "UPDATE scan SET finished_at = now() - interval '2 hours' WHERE path LIKE $1", "sbom://"+tag+"%")
	var before int64
	s.Pool.QueryRow(ctx, "SELECT max(id) FROM scan").Scan(&before)
	if _, err := s.Rescan(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	var rid int64
	var payload string
	if err := s.Pool.QueryRow(ctx, `SELECT s.id, j.payload::text FROM scan s JOIN job j ON j.payload->>'scan_id' = s.id::text
		WHERE s.path = $1 AND s.id > $2`, gw, before).Scan(&rid, &payload); err != nil {
		t.Fatalf("no rescan of %s: %v", gw, err)
	}
	re := run(rid, payload)
	t.Logf("rescan job %s: %s, sbom %s", payload, re.Status, re.SBOM)
	rid3, ridS := strconv.FormatInt(v3.ID, 10), strconv.FormatInt(rid, 10)
	a, _ := os.ReadFile(filepath.Join(s.BlobDir, "scans", rid3, "sbom.cdx.json"))
	b, _ := os.ReadFile(filepath.Join(s.BlobDir, "scans", ridS, "sbom.cdx.json"))
	if mr := sbomField(re); !strings.Contains(payload, fmt.Sprintf(`"from": %d`, v3.ID)) || len(a) == 0 || !bytes.Equal(a, b) ||
		mr["warning"] != nil || mr["previous_components"] != float64(1) || *re.NewFindings != 0 || *re.FixedFindings != 0 ||
		len(byAsset(gw, "open")) != len(open3) {
		t.Errorf("rescan %s: %v, sbom %v, new %d fixed %d", payload, re.Status, mr, *re.NewFindings, *re.FixedFindings)
	}

	// v1 again: lodash and minimist come back with their ids, reopened
	v4 := upload("name="+tag+"-gw", "application/vnd.cyclonedx+json", v("1.0", lo, mini, pad, blob, tool))
	open4 := byAsset(gw, "open")
	for k, f := range open1 {
		if open4[k].ID != f.ID {
			t.Errorf("v1 again: %s id %d, was %d", k, open4[k].ID, f.ID)
		}
	}
	if *v4.Reopened == 0 {
		t.Errorf("v1 again: reopened %d", *v4.Reopened)
	}

	// Trivy's SPDX of alpine:3.12.0: its purls say distro=3.12.0, which Grype only reads as alpine-3.12.0
	trivyBody, err := os.ReadFile("testdata/sbom-trivy.spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	tr := upload("name="+tag+"-trivy", "application/spdx+json", string(trivyBody))
	apk := 0
	for k := range byAsset("sbom://"+tag+"-trivy", "open") {
		if strings.HasPrefix(k, "dependency pkg:apk/alpine/") {
			apk++
		}
	}
	gaps = nil
	json.Unmarshal(tr.CoverageGaps, &gaps)
	t.Logf("trivy SPDX: %d apk findings, gaps %+v", apk, gaps)
	if apk == 0 || !slices.ContainsFunc(gaps, func(g coverageGap) bool { return g.Ecosystem == "alpine 3.12" && g.Count >= 14 }) {
		t.Errorf("trivy SPDX: %d apk findings, gaps %+v; want findings and the alpine 3.12 EOL gap", apk, gaps)
	}

	// A Debian package whose distro qualifier is only the version, and no licence anywhere: one SBOM-worded gap
	deb := upload("name="+tag+"-deb", "application/vnd.cyclonedx+json", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`+
		`{"type":"operating-system","name":"debian","version":"12.5"},`+
		`{"type":"library","name":"openssl","version":"3.0.11-1~deb12u1","purl":"pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=amd64&distro=12.5"}]}`)
	debFound := 0
	for k := range byAsset("sbom://"+tag+"-deb", "open") {
		if strings.HasPrefix(k, "dependency pkg:deb/debian/openssl@") {
			debFound++
		}
	}
	gaps = nil
	json.Unmarshal(deb.CoverageGaps, &gaps)
	t.Logf("deb: %d openssl findings, gaps %+v", debFound, gaps)
	if want := []coverageGap{{File: ".", Check: "licenses", Count: 1, Examples: []string{"openssl"}, Reason: sbomNoLicenseReason}}; debFound == 0 ||
		!reflect.DeepEqual(gaps, want) {
		t.Errorf("deb: %d openssl findings, gaps %+v, want findings and %+v", debFound, gaps, want)
	}
}

// TestSBOMStaleBlob: scan ids restart with a recreated or restored DB, the blob dir doesn't. An import or rescan whose
// scans/<id>/sbom.cdx.json is a past scan's writes its own copy and matches it; a retry after the copy was written
// keeps it (the staged components are gone); a failed import that never wrote its copy leaves no file to rescan.
func TestSBOMStaleBlob(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	tag := "bstale-" + randHex(4)
	asset := "sbom://" + tag
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset LIKE $1", asset+"%")
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1)", asset+"%")
		s.Pool.Exec(c, "DELETE FROM scan WHERE path LIKE $1", asset+"%")
	})
	cdx := func(name, version string) string {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"` + name + `","version":"` + version +
			`","purl":"pkg:npm/` + name + `@` + version + `","licenses":[{"license":{"id":"MIT"}}]}]}`
	}
	stale := cdx("minimist", "1.2.5") // what an old scan with the same id left
	copyOf := func(id string) string {
		b, _ := os.ReadFile(filepath.Join(s.BlobDir, "scans", id, "sbom.cdx.json"))
		return string(b)
	}
	plant := func(id string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(s.BlobDir, "scans", id), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.BlobDir, "scans", id, "sbom.cdx.json"), []byte(stale), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	accept := func(name, body string) string {
		t.Helper()
		r := asAdmin(httptest.NewRequest("POST", "/v1/imports?name="+name, strings.NewReader(body)))
		r.Header.Set("Content-Type", "application/vnd.cyclonedx+json")
		w := httptest.NewRecorder()
		s.Import(w, r)
		var out struct{ ID int64 }
		if json.Unmarshal(w.Body.Bytes(), &out); w.Code != http.StatusAccepted {
			t.Fatalf("import: %d %s", w.Code, w.Body)
		}
		id := strconv.FormatInt(out.ID, 10)
		s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", id) // run here, not by a worker
		return id
	}
	run := func(id, payload string) {
		t.Helper()
		if err := s.RunJob(ctx, []byte(payload)); err != nil {
			t.Fatalf("scan %s: %v", id, err)
		}
		var sc scanRow
		if json.Unmarshal(call(t, s.Get, "/v1/scans/"+id, "id", id).Body.Bytes(), &sc); sc.Status != "done" {
			t.Fatalf("scan %s: %s %v", id, sc.Status, sc.Error)
		}
	}
	deps := func() (lodash, minimist int) {
		var out struct {
			Findings []struct{ Asset, Kind, Purl string }
		}
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&status=open").Body.Bytes(), &out)
		for _, f := range out.Findings {
			if f.Asset == asset && f.Kind == "dependency" {
				lodash += strings.Count(f.Purl, "lodash@4.17.20")
				minimist += strings.Count(f.Purl, "minimist@1.2.5")
			}
		}
		return
	}
	fresh := cdx("lodash", "4.17.20")

	// the import's id already has a past scan's copy
	id := accept(tag, fresh)
	plant(id)
	run(id, `{"scan_id":`+id+`}`)
	got := call(t, s.SBOM, "/v1/scans/"+id+"/sbom", "id", id).Body.String()
	lo, mini := deps()
	if !strings.Contains(got, "lodash") || strings.Contains(got, "minimist") || lo == 0 || mini != 0 {
		t.Errorf("import over a stale copy: GET sbom %.300s; findings lodash %d, minimist %d", got, lo, mini)
	}

	// a retry after the copy was written: no staged components left, the copy is kept
	run(id, `{"scan_id":`+id+`}`)
	if again := copyOf(id); again != got {
		t.Errorf("retry rewrote the copy: %.300s, was %.300s", again, got)
	}

	// a rescan whose id has a past scan's copy re-matches its from scan's
	s.Pool.Exec(ctx, "UPDATE scan SET finished_at = now() - interval '2 hours' WHERE path = $1", asset)
	var before int64
	s.Pool.QueryRow(ctx, "SELECT max(id) FROM scan").Scan(&before)
	if _, err := s.Rescan(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	var rid int64
	var payload string
	if err := s.Pool.QueryRow(ctx, `SELECT s.id, j.payload::text FROM scan s JOIN job j ON j.payload->>'scan_id' = s.id::text
		WHERE s.path = $1 AND s.id > $2`, asset, before).Scan(&rid, &payload); err != nil {
		t.Fatalf("no rescan of %s: %v", asset, err)
	}
	rs := strconv.FormatInt(rid, 10)
	s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", rs)
	plant(rs)
	run(rs, payload)
	if c := copyOf(rs); c != got {
		t.Errorf("rescan over a stale copy: %.300s, want scan %s's %.300s", c, id, got)
	}
	if lo, mini := deps(); lo == 0 || mini != 0 {
		t.Errorf("rescan findings: lodash %d, minimist %d", lo, mini)
	}

	// an import that fails before writing its copy: the past scan's file goes with its staged components
	fid := accept(tag+"-failed", fresh)
	plant(fid)
	n, _ := strconv.ParseInt(fid, 10, 64)
	s.dropStaged(n)
	if _, err := os.Stat(filepath.Join(s.BlobDir, "scans", fid, "sbom.cdx.json")); !os.IsNotExist(err) {
		t.Errorf("failed import kept a past scan's copy for its rescan: %v", err)
	}
}

// TestSBOMRetrySuperseded: an SBOM import, and a scheduled rescan of a stored SBOM, whose first attempt failed are
// retried after a newer SBOM of the product finished. Both end canceled and leave the newer SBOM's findings open. Needs
// DATABASE_URL, BERITE_VULNDB_DIR, Docker and the scanner images.
func TestSBOMRetrySuperseded(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	tag := "bretry-" + randHex(4)
	asset := "sbom://" + tag
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset = $1", asset)
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)", asset)
		s.Pool.Exec(c, "DELETE FROM scan WHERE path = $1", asset)
	})
	broken := *s // its scan dir can't be made
	broken.BlobDir = filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(broken.BlobDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// queued is the product's newest scan and its job, taken off the queue to run here
	queued := func() (id int64, job []byte) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, `DELETE FROM job j USING scan s WHERE j.payload->>'scan_id' = s.id::text AND s.path = $1 RETURNING s.id, j.payload`,
			asset).Scan(&id, &job); err != nil {
			t.Fatal(err)
		}
		return id, job
	}
	upload := func(name, version string) (int64, []byte) {
		t.Helper()
		r := httptest.NewRequest("POST", "/v1/imports?name="+tag, strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"`+
			name+`","version":"`+version+`","purl":"pkg:npm/`+name+`@`+version+`","licenses":[{"license":{"id":"MIT"}}]}]}`))
		r.Header.Set("Content-Type", "application/vnd.cyclonedx+json")
		w := httptest.NewRecorder()
		if s.Import(w, asAdmin(r)); w.Code != http.StatusAccepted {
			t.Fatalf("import: %d %s", w.Code, w.Body)
		}
		return queued()
	}
	status := func(id int64) (st string) {
		s.Pool.QueryRow(ctx, "SELECT status FROM scan WHERE id = $1", id).Scan(&st)
		return st
	}
	open := func(name string) (n int) {
		s.Pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = $1 AND status = 'open' AND purl LIKE 'pkg:npm/' || $2 || '@%'", asset, name).Scan(&n)
		return n
	}
	// overtaken fails old's first attempt, runs a newer SBOM listing only name@version, then retries old
	overtaken := func(what string, old int64, oldJob []byte, name, version string) {
		t.Helper()
		if err := broken.RunJob(ctx, oldJob); err == nil || status(old) != "queued" {
			t.Fatalf("%s, first attempt: %v, scan %s; want an error and a pending retry", what, err, status(old))
		}
		id, job := upload(name, version)
		if err := s.RunJob(ctx, job); err != nil || status(id) != "done" {
			t.Fatalf("newer SBOM: %v, scan %s", err, status(id))
		}
		want := open(name)
		if err := s.RunJob(ctx, oldJob); err != nil {
			t.Fatalf("%s, retry: %v", what, err)
		}
		if st, got := status(old), open(name); want == 0 || got != want || st != "canceled" {
			t.Errorf("%s: retry ended %s, %d of the newer SBOM's %d findings open; want canceled, all of them", what, st, got, want)
		}
		if _, err := os.Stat(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(old, 10))); !os.IsNotExist(err) {
			t.Errorf("%s: scan dir left: %v", what, err)
		}
	}
	old, oldJob := upload("minimist", "1.2.5")
	overtaken("import", old, oldJob, "lodash", "4.17.20")

	s.Pool.Exec(ctx, "UPDATE scan SET finished_at = now() - interval '2 hours' WHERE path = $1", asset)
	if _, err := s.Rescan(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	old, oldJob = queued()
	if !bytes.Contains(oldJob, []byte(`"from"`)) {
		t.Fatalf("job %s is no rescan", oldJob)
	}
	overtaken("rescan", old, oldJob, "minimist", "1.2.5")
}

// TestSBOMScanRealShapes: shapes from real image SBOMs. Trivy's CycloneDX gives a scoped npm package and a Maven
// artifact a group: each matches as itself, never as its unscoped (or other-group) namesake. Syft's SPDX of a Debian
// image describes the image by an oci purl with %2F and gives libc6 a 749-character licence expression: it imports,
// and the image's own package is never staged, written to the copy or matched.
func TestSBOMScanRealShapes(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	tag := "bqa-" + randHex(4)
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset LIKE $1", "sbom://"+tag+"%")
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1)", "sbom://"+tag+"%")
		s.Pool.Exec(c, "DELETE FROM scan WHERE path LIKE $1", "sbom://"+tag+"%")
	})
	// upload imports body and runs its scan here; staged is what the api left in import_component for the worker
	upload := func(name, ctype, body string) (sc scanRow, staged string) {
		t.Helper()
		r := asAdmin(httptest.NewRequest("POST", "/v1/imports?name="+name, strings.NewReader(body)))
		r.Header.Set("Content-Type", ctype)
		w := httptest.NewRecorder()
		s.Import(w, r)
		var out struct{ ID int64 }
		if json.Unmarshal(w.Body.Bytes(), &out); w.Code != http.StatusAccepted {
			t.Fatalf("import %s: %d %s", name, w.Code, w.Body)
		}
		s.Pool.QueryRow(ctx, "SELECT string_agg(name || ' ' || coalesce(purl, ''), ', ') FROM import_component WHERE scan_id = $1", out.ID).Scan(&staged)
		id := strconv.FormatInt(out.ID, 10)
		s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", id)
		if err := s.RunJob(ctx, []byte(`{"scan_id":`+id+`}`)); err != nil {
			t.Fatalf("scan %s: %v", id, err)
		}
		if json.Unmarshal(call(t, s.Get, "/v1/scans/"+id, "id", id).Body.Bytes(), &sc); sc.Status != "done" {
			t.Fatalf("scan %s: %s %v", id, sc.Status, sc.Error)
		}
		return sc, staged
	}
	findings := func(asset string) map[string]bool {
		var out struct {
			Findings []struct{ Asset, Kind, Purl, File string }
		}
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&status=open").Body.Bytes(), &out)
		m := map[string]bool{}
		for _, f := range out.Findings {
			if f.Asset == asset {
				m[f.Kind+" "+f.Purl+" "+f.File] = true
			}
		}
		return m
	}

	// Trivy's CycloneDX of an image (metadata.component has the image's oci purl); a log4j-core of the real groupId
	// shows the matchers work
	_, _ = upload(tag+"-trivy", "application/vnd.cyclonedx+json", `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container",
		"name":"bkimminich/juice-shop:v20.3.0","purl":"pkg:oci/juice-shop@sha256%3A7e43?repository_url=index.docker.io%2Fbkimminich%2Fjuice-shop"}},"components":[
		{"type":"library","group":"@babel","name":"helper-validator-identifier","version":"7.29.7","purl":"pkg:npm/%40babel/helper-validator-identifier@7.29.7","licenses":[{"license":{"id":"MIT"}}]},
		{"type":"library","group":"@types","name":"ws","version":"8.18.2","purl":"pkg:npm/%40types/ws@8.18.2"},
		{"type":"library","group":"org.example","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.example/log4j-core@2.14.1"},
		{"type":"library","group":"org.apache.logging.log4j","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1","licenses":[{"license":{"id":"Apache-2.0"}}]}]}`)
	got := findings("sbom://" + tag + "-trivy")
	t.Logf("trivy shapes: %v", got)
	log4j := false
	for k := range got {
		switch {
		case strings.HasPrefix(k, "dependency pkg:npm/%40") || strings.HasPrefix(k, "dependency pkg:maven/org.example/"):
			t.Errorf("a scoped or other-group package matched as its namesake: %s", k)
		case strings.HasPrefix(k, "dependency pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1 "):
			log4j = true
		}
	}
	// @types/ws and org.example's log4j-core have no licence: their findings carry their own purls, found by the names
	// Grant gives them
	if !log4j || !got["license pkg:npm/%40types/ws@8.18.2 ."] || !got["license pkg:maven/org.example/log4j-core@2.14.1 ."] {
		t.Errorf("want log4j-core's vulnerabilities and the licence findings of @types/ws and org.example's log4j-core: %v", got)
	}

	// Syft's SPDX of a Debian image, the described image last (as Syft writes it)
	sc, staged := upload(tag+"-deb", "application/spdx+json", spdx(`{"SPDXID":"SPDXRef-Package-deb-libc6","name":"libc6","versionInfo":"2.41-12+deb13u4",
		"licenseDeclared":"`+libc6Licence+`","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:deb/debian/libc6@2.41-12%2Bdeb13u4?arch=amd64&distro=debian-13"}]},
		{"SPDXID":"SPDXRef-DocumentRoot-Image-w-node14.tar","name":"/w/node14.tar","versionInfo":"sha256:7e434eee6bb74d5cbf006ada499e8f25850e840cda461e03af75019acb4ca2e1",
		"externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:oci/%2Fw%2Fnode14.tar@sha256%3A7e434eee6bb74d5cbf006ada499e8f25850e840cda461e03af75019acb4ca2e1?arch=amd64"}]}`,
		`,"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relatedSpdxElement":"SPDXRef-DocumentRoot-Image-w-node14.tar","relationshipType":"DESCRIBES"}]`))
	id := strconv.FormatInt(sc.ID, 10)
	cp, _ := os.ReadFile(filepath.Join(s.BlobDir, "scans", id, "sbom.cdx.json"))
	t.Logf("deb: staged %q, copy %s", staged, cp)
	if staged != "libc6 pkg:deb/debian/libc6@2.41-12%2Bdeb13u4?arch=amd64&distro=debian-13" || !bytes.Contains(cp, []byte(`"expression":"BSD-2-Clause AND`)) {
		t.Errorf("deb: staged %q, copy %s", staged, cp)
	}
	for _, root := range []string{"node14.tar", "pkg:oci"} {
		if bytes.Contains(cp, []byte(root)) {
			t.Errorf("the image's own package is in the copy the matchers read: %s", cp)
		}
		for k := range findings("sbom://" + tag + "-deb") {
			if strings.Contains(k, root) {
				t.Errorf("the image's own package has a finding: %s", k)
			}
		}
	}

	// Trivy keeps an OS package's source package in its properties (nginx:1.30.7-alpine's libcrypto3 is built from
	// openssl, whose advisories Grype matches it by)
	src := func(name string) string {
		return `"properties":[{"name":"aquasecurity:trivy:SrcName","value":"` + name + `"}]`
	}
	upload(tag+"-apk", "application/vnd.cyclonedx+json", cdx(`{"type":"operating-system","name":"alpine","version":"3.24.4"},
		{"type":"library","name":"libcrypto3","version":"3.5.9-r0","purl":"pkg:apk/alpine/libcrypto3@3.5.9-r0?arch=x86_64&distro=3.24.4",`+src("openssl")+`}`))
	n := 0
	for k := range findings("sbom://" + tag + "-apk") {
		if strings.HasPrefix(k, "dependency pkg:apk/alpine/libcrypto3@3.5.9-r0?") && strings.Contains(k, "upstream=openssl") {
			n++
		}
	}
	if n == 0 {
		t.Errorf("libcrypto3 has no finding of openssl's: %v", findings("sbom://"+tag+"-apk"))
	}

	// Syft's SPDX of penpotapp/backend: Maven packages have no group there, and args4j's group is its name; their
	// licence findings carry their Maven purls, as from the image's CycloneDX
	mvn := func(id, name, purl, lic string) string {
		return `{"SPDXID":"SPDXRef-` + id + `","name":"` + name + `","versionInfo":"` + purl[strings.LastIndexByte(purl, '@')+1:] + `","licenseDeclared":"` + lic +
			`","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"` + purl + `"}]}`
	}
	upload(tag+"-mvn", "application/spdx+json", spdx(mvn("a", "args4j", "pkg:maven/args4j/args4j@2.33", "NOASSERTION")+","+
		mvn("b", "scrypt", "pkg:maven/clojurewerkz/scrypt@1.2.0", "NOASSERTION")+","+mvn("c", "scrypt", "pkg:maven/com.lambdaworks/scrypt@1.4.0", "Apache-2.0"), ""))
	got = findings("sbom://" + tag + "-mvn")
	if !got["license pkg:maven/args4j/args4j@2.33 ."] || !got["license pkg:maven/clojurewerkz/scrypt@1.2.0 ."] {
		t.Errorf("Maven licence findings from SPDX: %v", got)
	}
}
