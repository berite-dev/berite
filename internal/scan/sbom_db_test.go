package scan

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
)

// TestSBOMImport: POST /v1/imports with a CycloneDX or SPDX JSON body, as berite_api (the shipped grants). The api
// stages the normalised components (deduped, the SBOM's own product left out) in import_component and queues an
// sbom scan of the asset sbom://<product>; refused uploads get their status and message and leave no scan.
func TestSBOMImport(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	owner, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := db.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	tag := "bt" + randHex(4)
	t.Cleanup(func() {
		c := context.Background()
		owner.Exec(c, `DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1)`, "sbom://"+tag+"%")
		owner.Exec(c, `DELETE FROM scan WHERE path LIKE $1`, "sbom://"+tag+"%")
	})
	s := &Service{Pool: rolePool(t, ctx, "berite_api"), Root: t.TempDir()}
	os.Mkdir(s.Root+"/app", 0o700)
	scans := func() (n int) {
		owner.QueryRow(ctx, `SELECT count(*) FROM scan`).Scan(&n)
		return n
	}
	post := func(query, ctype, body string) (int, map[string]any, http.Header) {
		t.Helper()
		r := httptest.NewRequest("POST", "/v1/imports?"+query, strings.NewReader(body))
		r.Header.Set("Content-Type", ctype)
		w := httptest.NewRecorder()
		s.Import(w, r)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %d %q", query, w.Code, w.Body)
		}
		return w.Code, out, w.Header()
	}
	type row struct {
		Type, Name, Version string
		PURL, CPE           *string
		Licenses            []string
	}
	staged := func(id int64) (out []row) {
		rows, _ := owner.Query(ctx, `SELECT type, name, version, purl, cpe, licenses FROM import_component WHERE scan_id = $1 ORDER BY name, version`, id)
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.Type, &r.Name, &r.Version, &r.PURL, &r.CPE, &r.Licenses); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}
	// accepted checks a 202 and returns the scan's id, path, type, scanner and sbom column.
	accepted := func(name string, code int, out map[string]any, hdr http.Header, components, withoutPURL int) (int64, string, map[string]any) {
		t.Helper()
		id, _ := out["id"].(float64)
		if code != 202 || out["status"] != "queued" || out["components"] != float64(components) || out["without_purl"] != float64(withoutPURL) ||
			hdr.Get("Location") != "/v1/scans/"+strconv.FormatInt(int64(id), 10) {
			t.Fatalf("%s: %d %v %v", name, code, out, hdr)
		}
		var path, typ, scanner string
		var sbom map[string]any
		var jobs int
		if err := owner.QueryRow(ctx, `SELECT path, type, scanner, sbom, (SELECT count(*) FROM job WHERE payload->>'scan_id' = scan.id::text) FROM scan WHERE id = $1`,
			int64(id)).Scan(&path, &typ, &scanner, &sbom, &jobs); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if typ != "sbom" || scanner != "grype,osv-scanner,grant" || jobs != 1 {
			t.Errorf("%s: type %q scanner %q, %d jobs", name, typ, scanner, jobs)
		}
		return int64(id), path, sbom
	}
	str := func(s string) *string { return &s }

	// CycloneDX: duplicates staged once, file components dropped, the version stays out of the asset.
	body := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"Vendor Name","version":"2.4.1"}},"components":[
		{"name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20","licenses":[{"license":{"id":"MIT"}}]},
		{"name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20","licenses":[{"license":{"id":"MIT"}}]},
		{"type":"file","name":"/etc/passwd"},{"name":"blob\u0000\u202e","version":"1"}]}`
	code, out, hdr := post("name="+tag+"-gw", "application/vnd.cyclonedx+json", body)
	id, path, sbom := accepted("cyclonedx", code, out, hdr, 2, 1)
	want := map[string]any{"format": "CycloneDX", "spec_version": "1.6", "product": tag + "-gw", "version": "2.4.1", "components": float64(2), "without_purl": float64(1)}
	if path != "sbom://"+tag+"-gw" || !reflect.DeepEqual(sbom, want) {
		t.Errorf("cyclonedx: %s %v", path, sbom)
	}
	if got := staged(id); !reflect.DeepEqual(got, []row{{"library", "blob", "1", nil, nil, []string{}},
		{"library", "lodash", "4.17.20", str("pkg:npm/lodash@4.17.20"), nil, []string{"MIT"}}}) {
		t.Errorf("cyclonedx staged: %+v", got)
	}
	// The next version of the same product lands on the same asset; the product defaults to the SBOM's name.
	code, out, hdr = post("name="+tag+"-gw", "application/vnd.cyclonedx+json", strings.Replace(body, "2.4.1", "2.5.0", 1))
	if _, p, _ := accepted("next version", code, out, hdr, 2, 1); p != path {
		t.Errorf("next version: %s, want %s", p, path)
	}
	code, out, hdr = post("", "application/vnd.cyclonedx+json; charset=utf-8", strings.Replace(body, "Vendor Name", tag+" Vendor", 1))
	if _, p, sb := accepted("product from the SBOM", code, out, hdr, 2, 1); p != "sbom://"+tag+" Vendor" || sb["product"] != tag+" Vendor" {
		t.Errorf("product from the SBOM: %s %v", p, sb)
	}
	// Another vendor's SBOM naming an existing product doesn't take it over without ?name=; with it, it is a version.
	victim := tag + "-victim-app"
	if _, out, _ = post("name="+victim, "application/vnd.cyclonedx+json", body); out["product"] != victim {
		t.Errorf("victim-app: %v, want product %s", out, victim)
	}
	other := strings.Replace(body, "Vendor Name", victim, 1)
	code, out, _ = post("", "application/vnd.cyclonedx+json", other)
	if wantErr := "this SBOM names an existing product, " + victim + "; pass ?name=" + victim + " to add a version of it"; code != 400 || out["error"] != wantErr {
		t.Errorf("takeover: %d %v, want 400 %q", code, out, wantErr)
	}
	code, out, hdr = post("name="+victim, "application/vnd.cyclonedx+json", other)
	if _, p, _ := accepted("takeover with ?name=", code, out, hdr, 2, 1); p != "sbom://"+victim || out["product"] != victim {
		t.Errorf("takeover with ?name=: %s %v", p, out)
	}

	// SPDX (the pinned Trivy's output for alpine 3.12): the described image is the product, not a component.
	trivy, err := os.ReadFile("testdata/sbom-trivy.spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	code, out, hdr = post("name="+tag+"-alpine", "application/spdx+json", string(trivy))
	id, path, sbom = accepted("spdx", code, out, hdr, 15, 0)
	// the operating system has no purl but isn't an unchecked package: Grype reads the distro from it
	want = map[string]any{"format": "SPDX", "spec_version": "2.3", "product": tag + "-alpine", "version": "", "components": float64(15), "without_purl": float64(0)}
	got := staged(id)
	if path != "sbom://"+tag+"-alpine" || !reflect.DeepEqual(sbom, want) || len(got) != 15 {
		t.Errorf("spdx: %s %v %+v", path, sbom, got)
	}
	for _, r := range got {
		if r.Name == "/w/a.tar" || r.Name == "alpine" && (r.Type != "operating-system" || r.PURL != nil) {
			t.Errorf("spdx staged: %+v", r)
		}
	}
	code, out, hdr = post("", "application/spdx+json", `{"spdxVersion":"SPDX-2.2","packages":[{"SPDXID":"SPDXRef-root","name":"`+tag+`-app","versionInfo":"3.0"},
		{"SPDXID":"SPDXRef-x","name":"x","versionInfo":"1","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/x@1"}]}],
		"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relatedSpdxElement":"SPDXRef-root","relationshipType":"DESCRIBES"}]}`)
	if _, p, sb := accepted("spdx product", code, out, hdr, 1, 0); p != "sbom://"+tag+"-app" || sb["version"] != "3.0" || sb["spec_version"] != "2.2" {
		t.Errorf("spdx product: %s %v", p, sb)
	}
	// Trivy's SPDX names the described image name:tag with no version, as its CycloneDX does: the tag is the version
	code, out, hdr = post("", "application/spdx+json", strings.ReplaceAll(string(trivy), "/w/a.tar", tag+"-img:3.12-alpine"))
	if _, p, sb := accepted("spdx image tag", code, out, hdr, 15, 0); p != "sbom://"+tag+"-img" || sb["product"] != tag+"-img" || sb["version"] != "3.12-alpine" {
		t.Errorf("spdx image tag: %s %v", p, sb)
	}

	// The scan API shows the SBOM line and filters by type.
	w := call(t, s.Get, "/v1/scans/"+strconv.FormatInt(id, 10), "id", strconv.FormatInt(id, 10))
	var sc map[string]any
	json.Unmarshal(w.Body.Bytes(), &sc)
	if sc["path"] != "sbom://"+tag+"-alpine" || sc["type"] != "sbom" || !reflect.DeepEqual(sc["sbom"], want) {
		t.Errorf("GET scan: %v", sc)
	}
	var list struct{ Scans []map[string]any }
	json.Unmarshal(call(t, s.List, "/v1/scans?type=sbom&limit=1000").Body.Bytes(), &list)
	n := 0
	for _, sc := range list.Scans {
		if sc["type"] != "sbom" {
			t.Errorf("?type=sbom listed %v", sc)
		}
		if strings.HasPrefix(sc["path"].(string), "sbom://"+tag) {
			n++
		}
	}
	if n != 8 {
		t.Errorf("?type=sbom: %d of 8", n)
	}
	r := httptest.NewRequest("GET", "/v1/scans?type=bogus", nil)
	rw := httptest.NewRecorder()
	s.List(rw, r)
	if rw.Code != 400 || !strings.Contains(rw.Body.String(), "type must be scan, import, sbom or registry") {
		t.Errorf("?type=bogus: %d %s", rw.Code, rw.Body)
	}

	// Refused: nothing is created.
	before := scans()
	cyclone := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"a"}]}`
	for _, c := range []struct {
		name, query, ctype, body string
		code                     int
		err                      string
	}{
		{"path with an SBOM", "path=app", "application/vnd.cyclonedx+json", cyclone, 400, "an SBOM import takes name, not path, repo_id or ref"},
		{"repo with an SBOM", "repo_id=1", "application/spdx+json", cyclone, 400, "an SBOM import takes name, not path, repo_id or ref"},
		{"ref with an SBOM", "name=x&ref=main", "application/spdx+json", cyclone, 400, "an SBOM import takes name, not path, repo_id or ref"},
		{"name with SARIF", "path=app&name=x", "application/sarif+json", `{"version":"2.1.0","runs":[]}`, 400, "name is for SBOM imports"},
		{"bad name", "name=%20x", "application/vnd.cyclonedx+json", cyclone, 400, "name must be 1-200 characters"},
		{"name with a bidi override", "name=a%E2%80%AEb", "application/vnd.cyclonedx+json", cyclone, 400, "name must be 1-200 characters"},
		{"empty name", "name=", "application/vnd.cyclonedx+json", cyclone, 400, "name must be 1-200 characters"},
		{"no product", "", "application/vnd.cyclonedx+json", cyclone, 400, "give ?name=: this SBOM names no product"},
		{"product with a leading /", "", "application/spdx+json", string(trivy), 400, "give ?name=: the SBOM's product name"},
		{"CycloneDX XML", "", "application/vnd.cyclonedx+xml", `<bom/>`, 415, "CycloneDX XML is not supported; export CycloneDX JSON"},
		{"SPDX tag-value", "", "text/spdx", "SPDXVersion: SPDX-2.3", 415, "SPDX tag-value is not supported; export SPDX 2.3 JSON"},
		{"SPDX 3 JSON-LD type", "", "application/ld+json", `{}`, 415, "SPDX 3 is not supported yet; export SPDX 2.3 JSON"},
		{"SPDX 3 JSON-LD body", "name=x", "application/spdx+json", `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[]}`, 400, "SPDX 3 is not supported yet"},
		{"text/plain", "", "text/plain", cyclone, 415, "Content-Type must be application/sarif+json, application/json, application/vnd.cyclonedx+json, application/spdx+json or text/csv"},
		{"over 50 MiB", "name=x", "application/vnd.cyclonedx+json", `{"bomFormat":"CycloneDX",` + strings.Repeat(" ", 50<<20) + `"components":[]}`, 413, "SBOM body over 50 MiB"},
		{"too deep", "name=x", "application/vnd.cyclonedx+json", `{"bomFormat":"CycloneDX","x":` + strings.Repeat("[", 64), 400, "JSON nested deeper than 64 levels"},
		{"bad purl", "name=x", "application/vnd.cyclonedx+json", strings.Replace(cyclone, `"a"`, `"a","purl":"pkg:npm/../../etc"`, 1), 400, "components[0].purl is not a valid package URL"},
		{"refused after components were staged", "name=x", "application/vnd.cyclonedx+json", `{"components":[{"name":"a"}],"bomFormat":"SPDX"}`, 400, `bomFormat must be "CycloneDX"`},
	} {
		code, out, _ := post(c.query, c.ctype, c.body)
		if code != c.code || !strings.Contains(out["error"].(string), c.err) {
			t.Errorf("%s: %d %v, want %d %q", c.name, code, out, c.code, c.err)
		}
	}
	if n := scans(); n != before {
		t.Errorf("refused imports created %d scans", n-before)
	}

	// One import at a time (shared with SARIF), and a stalled upload gets 408.
	importSlot <- struct{}{}
	code, out, hdr = post("name=x", "application/vnd.cyclonedx+json", cyclone)
	<-importSlot
	if code != 429 || hdr.Get("Retry-After") == "" {
		t.Errorf("busy: %d %v", code, out)
	}
	defer func(d time.Duration) { importReadTimeout = d }(importReadTimeout)
	importReadTimeout = 500 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(s.Import))
	defer srv.Close()
	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write([]byte(`{"bomFormat":"CycloneDX","components":[`)) // then nothing
	resp, err := http.Post(srv.URL+"/v1/imports?name=x", "application/vnd.cyclonedx+json", pr)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestTimeout || !strings.Contains(string(b), "upload too slow") || scans() != before {
		t.Errorf("stalled: %d %s", resp.StatusCode, b)
	}
}

// TestSBOMImportBig: a 45 MiB upload of components at the text caps (2 KiB purls; licences up to their 4 MiB total,
// 32 of 490 characters each) is staged in batches, so the api's heap stays under its 48 MiB GOMEMLIMIT; the URLs in
// it are never fetched.
func TestSBOMImportBig(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	owner, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := db.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	product := "bt" + randHex(4) + "-big"
	t.Cleanup(func() {
		c := context.Background()
		owner.Exec(c, `DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)`, "sbom://"+product)
		owner.Exec(c, `DELETE FROM scan WHERE path = $1`, "sbom://"+product)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			c.Close()
		}
	}()
	defer ln.Close()
	s := &Service{Pool: rolePool(t, ctx, "berite_api")}

	pr, pw := io.Pipe()
	n := 0
	go func() { // written as it is read: the test holds none of it
		lic, pad := strings.Repeat("x", 490), strings.Repeat("b", 1900)
		pw.Write([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`))
		for size := 0; size < 45<<20; n++ {
			var b strings.Builder
			if n > 0 {
				b.WriteString(",")
			}
			b.WriteString(`{"name":"p` + strconv.Itoa(n) + `","version":"1","purl":"pkg:npm/p` + strconv.Itoa(n) + pad + `@1","externalReferences":[{"type":"website","url":"http://` +
				ln.Addr().String() + `/"}],"licenses":[`)
			nl := 0
			if n < 260 { // 260 × 32 × ~492 bytes: just under the 4 MiB of licences
				nl = 32
			}
			for i := range nl {
				if i > 0 {
					b.WriteString(",")
				}
				b.WriteString(`{"license":{"name":"` + strconv.Itoa(i) + lic + `"}}`)
			}
			b.WriteString("]}")
			size += b.Len()
			pw.Write([]byte(b.String()))
		}
		pw.Write([]byte("]}"))
		pw.Close()
	}()
	runtime.GC() // earlier tests' garbage is not this upload's
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	base := m.HeapInuse
	var peak atomic.Uint64
	done := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
			select {
			case <-done:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	start := time.Now()
	r := httptest.NewRequest("POST", "/v1/imports?name="+product, pr)
	r.Header.Set("Content-Type", "application/vnd.cyclonedx+json")
	w := httptest.NewRecorder()
	s.Import(w, r)
	close(done)
	var out struct{ Components int }
	json.Unmarshal(w.Body.Bytes(), &out)
	grew := peak.Load() - min(base, peak.Load())
	t.Logf("%d components (45 MiB) staged in %s, heap in use %d MiB before, at most %d MiB more", out.Components, time.Since(start).Round(time.Millisecond), base>>20, grew>>20)
	if w.Code != 202 || out.Components != n {
		t.Fatalf("%d %s, want 202 with %d components", w.Code, w.Body, n)
	}
	if grew > 32<<20 { // the api's GOMEMLIMIT is 48 MiB for everything
		t.Errorf("the upload took %d MiB of heap", grew>>20)
	}
	if hits.Load() != 0 {
		t.Errorf("%d connections to the URL in the SBOM", hits.Load())
	}
}
