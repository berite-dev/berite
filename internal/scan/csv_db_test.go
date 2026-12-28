package scan

import (
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/docker"
)

// csvDB is an api Service under the shipped grants, the owner's (for what only a worker may do), and post, an upload.
func csvDB(t *testing.T, prefix string) (api, owner *Service, ctx context.Context, post func(query, ctype, body string) (int, map[string]any)) {
	t.Helper()
	owner, ctx = vexDB(t, prefix)
	api = &Service{Pool: rolePool(t, ctx, "berite_api"), BlobDir: owner.BlobDir}
	return api, owner, ctx, func(query, ctype, body string) (int, map[string]any) {
		t.Helper()
		r := httptest.NewRequest("POST", "/v1/imports?"+query, strings.NewReader(body))
		r.Header.Set("Content-Type", ctype)
		w := httptest.NewRecorder()
		api.Import(w, r)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %d %q", query, w.Code, w.Body)
		}
		return w.Code, out
	}
}

// TestCSVImport: POST /v1/imports with a table: the answer names the columns that were ignored, the scan's sbom has
// the format and no version of it, and a refused table leaves no scan.
func TestCSVImport(t *testing.T) {
	const prefix = "sbom://csv-import-"
	_, s, ctx, post := csvDB(t, prefix)
	name := "name=" + strings.TrimPrefix(prefix, "sbom://") + "shop"
	code, out := post(name, "text/csv", "Name;Version;Ecosystem;Supplier\nlodash;4.17.20;npm;ACME\nlodash;4.17.20;npm;Other\nvendor-sdk;1;;\n")
	id, _ := out["id"].(float64)
	delete(out, "id")
	if want := map[string]any{"status": "queued", "product": "csv-import-shop", "components": 2.0, "without_purl": 1.0, "ignored_columns": []any{"Supplier"}}; code != 202 || !reflect.DeepEqual(out, want) {
		t.Errorf("%d %v, want %v", code, out, want)
	}
	var sbom map[string]any
	if err := s.Pool.QueryRow(ctx, "SELECT sbom FROM scan WHERE id = $1", int64(id)).Scan(&sbom); err != nil {
		t.Fatal(err)
	}
	if want := map[string]any{"format": "CSV", "product": "csv-import-shop", "version": "", "components": 2.0, "without_purl": 1.0}; !reflect.DeepEqual(sbom, want) {
		t.Errorf("sbom %v, want %v", sbom, want)
	}
	if code, out = post(name, "text/csv; charset=utf-8; header=present", "name\nx\n"); code != 202 || !reflect.DeepEqual(out["ignored_columns"], []any{}) {
		t.Errorf("no ignored column: %d %v", code, out)
	}
	if code, out = post(name, "application/vnd.cyclonedx+json", cdx(`{"name":"a"}`)); code != 202 || out["ignored_columns"] != nil {
		t.Errorf("CycloneDX: %d %v", code, out)
	}
	scans := func() (n int) {
		s.Pool.QueryRow(ctx, "SELECT count(*) FROM scan").Scan(&n)
		return n
	}
	before := scans()
	for _, c := range []struct {
		name, query, ctype, body string
		code                     int
		err                      string
	}{
		{"no product", "", "text/csv", "name\nx\n", 400, "give ?name=: this SBOM names no product"},
		{"a path", "path=app", "text/csv", "name\nx\n", 400, "an SBOM import takes name, not path, repo_id or ref"},
		{"a bad row after a batch", name, "text/csv", "name,purl\n" + strings.Repeat("x,\n", 1500) + "y,lodash\n", 400, "invalid SBOM: row 1502: purl is not a valid package URL"},
		{"over 50 MiB", name, "text/csv", "name,x\n" + strings.Repeat("a,"+strings.Repeat("b", 1000)+"\n", 53<<10), 413, "SBOM body over 50 MiB"},
		{"another type", name, "text/plain", "name\nx\n", 415, "Content-Type must be application/sarif+json, application/json, application/vnd.cyclonedx+json, application/spdx+json or text/csv"},
	} {
		if code, out := post(c.query, c.ctype, c.body); code != c.code || out["error"] != c.err {
			t.Errorf("%s: %d %v, want %d %q", c.name, code, out, c.code, c.err)
		}
	}
	// an upload that stalls
	defer func(d time.Duration) { importReadTimeout = d }(importReadTimeout)
	importReadTimeout = 300 * time.Millisecond
	api := &Service{Pool: s.Pool}
	srv := httptest.NewServer(http.HandlerFunc(api.Import))
	defer srv.Close()
	for _, rows := range []int{1, 1500} { // 1500: a batch goes to the database before the next read
		pr, pw := io.Pipe()
		defer pw.Close()
		go pw.Write([]byte("name\n" + strings.Repeat("x\n", rows))) // then nothing
		resp, err := http.Post(srv.URL+"/v1/imports?"+name, "text/csv", pr)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestTimeout {
			t.Errorf("stalled after %d rows: %d", rows, resp.StatusCode)
		}
	}
	if n := scans(); n != before {
		t.Errorf("refused imports created %d scans", n-before)
	}
}

// sbomScans returns a func that imports body as the next SBOM of a product (its name without prefix) and runs its scan
// with canned reports: Grype finds two vulnerabilities in lodash 4.17.20 if it gets its package URL, the others find
// nothing. open is the product's open findings afterwards.
func sbomScans(t *testing.T, prefix string) func(product, ctype, body string) (code int, answer, sbom map[string]any, open int) {
	t.Helper()
	_, s, ctx, post := csvDB(t, prefix)
	vdb := t.TempDir()
	os.MkdirAll(filepath.Join(vdb, "grype", "6"), 0o700)
	os.WriteFile(filepath.Join(vdb, "grype", "6", "vulnerability.db"), nil, 0o600)
	os.WriteFile(filepath.Join(vdb, "updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600)
	fakeBundle(t, vdb, minRegoFiles, minRegoFiles)
	s.VulnDB, s.VulnDBMaxAge = vdb, time.Hour
	s.Sandbox = funcBox(func(sp docker.Spec) string {
		if sp.Image == grype.image {
			for _, m := range sp.Mounts {
				if b, _ := os.ReadFile(m.Source); strings.Contains(string(b), `"pkg:npm/lodash@4.17.20"`) {
					const match = `{"vulnerability":{"id":"CVE-2020-000%d","severity":"High"},"artifact":{"name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}}`
					return `{"matches":[` + fmt.Sprintf(match, 1) + "," + fmt.Sprintf(match, 2) + `]}`
				}
			}
		}
		return "{}"
	})
	return func(product, ctype, body string) (code int, answer, sbom map[string]any, open int) {
		t.Helper()
		if code, answer = post("name="+strings.TrimPrefix(prefix, "sbom://")+product, ctype, body); code == 202 {
			id := int64(answer["id"].(float64))
			if err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id)); err != nil {
				t.Fatal(err)
			}
			var status string
			if err := s.Pool.QueryRow(ctx, "SELECT status, sbom FROM scan WHERE id = $1", id).Scan(&status, &sbom); err != nil || status != "done" {
				t.Fatalf("scan %d: %s, %v", id, status, err)
			}
		}
		if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = $1 AND status = 'open'", prefix+product).Scan(&open); err != nil {
			t.Fatal(err)
		}
		return code, answer, sbom, open
	}
}

// TestCSVNoComponents: a table that lists nothing, because of its line ends or otherwise, is refused. As the product's
// next SBOM it would mark every finding of the product fixed.
func TestCSVNoComponents(t *testing.T) {
	run := sbomScans(t, "sbom://csv-none-")
	const good, noComponents = "name,version,ecosystem\r\nlodash,4.17.20,npm\r\n", "invalid SBOM: the table has no components"
	if code, out, _, open := run("shop", "text/csv", good); code != 202 || open != 2 {
		t.Fatalf("%d %v, %d open findings, want 2", code, out, open)
	}
	for _, c := range []struct{ name, body, err string }{
		{"old Mac line ends", strings.ReplaceAll(good, "\r\n", "\r"), `invalid SBOM: row 1 has line ends of old Macs: save the file as "CSV UTF-8 (Comma delimited)"`},
		{"only a header row", "name,version,ecosystem\r\n", noComponents},
		{"only empty rows", "name,version,ecosystem\r\n,,\r\n\r\n,,\r\n", noComponents},
		{"only files", "name,version,type\r\n/etc/passwd,1,file\r\n", noComponents},
	} {
		if code, out, _, open := run("shop", "text/csv", c.body); code != 400 || out["error"] != c.err || open != 2 {
			t.Errorf("%s: %d %v, %d open findings; want 400 %q and 2", c.name, code, out, open, c.err)
			run("shop", "text/csv", good) // open again for the next one
		}
	}
	// an empty CycloneDX file is taken at its word: a product can lose its last component
	if code, out, _, open := run("shop", "application/vnd.cyclonedx+json", cdx("")); code != 202 || open != 0 {
		t.Errorf("empty CycloneDX: %d %v, %d open findings, want 0", code, out, open)
	}
}

// TestSBOMDropWarning: the warning goes by all components and by those that can be checked. An SBOM that lost its package URLs
// closes the vulnerabilities as one that lost the components does.
func TestSBOMDropWarning(t *testing.T) {
	run := sbomScans(t, "sbom://csv-drop-")
	const table = "name,version,ecosystem\nlodash,4.17.20,npm\ndjango,4.2.1,pypi\n"
	comps := func(with, without int) string { // components with and without a package URL
		var cs []string
		for i := range with + without {
			purl := ""
			if i < with {
				purl = fmt.Sprintf(`,"purl":"pkg:npm/p%d@1"`, i)
			}
			cs = append(cs, fmt.Sprintf(`{"type":"library","name":"p%d","version":"1"%s}`, i, purl))
		}
		return cdx(strings.Join(cs, ","))
	}
	for i, c := range []struct{ name, ctype, last, next, warning string }{
		{"a table whose ecosystem column has another name", "text/csv", table, strings.Replace(table, "ecosystem", "package manager", 1),
			"This SBOM lists 0 components that can be checked, the last one listed 2. Findings missing from it were marked fixed."},
		{"package URLs lost", "", comps(4, 0), comps(1, 3), "This SBOM lists 1 component that can be checked, the last one listed 4. Findings missing from it were marked fixed."},
		{"components lost", "", comps(4, 1), comps(1, 0), "This SBOM lists 1 component, the last one listed 5. Findings missing from it were marked fixed."},
		{"both lost", "", comps(4, 6), comps(1, 1), "This SBOM lists 2 components, the last one listed 10. Findings missing from it were marked fixed."},
		{"only components without a package URL lost", "", comps(2, 4), comps(2, 0), "This SBOM lists 2 components, the last one listed 6. Findings missing from it were marked fixed."},
		{"half left", "", comps(4, 0), comps(2, 2), ""},
		{"never one with a package URL", "", comps(0, 4), comps(0, 1), "This SBOM lists 1 component, the last one listed 4. Findings missing from it were marked fixed."},
	} {
		product, ctype := strconv.Itoa(i), cmp.Or(c.ctype, "application/vnd.cyclonedx+json")
		run(product, ctype, c.last)
		_, _, sbom, _ := run(product, ctype, c.next)
		if w, _ := sbom["warning"].(string); w != c.warning {
			t.Errorf("%s: warning %q, want %q", c.name, w, c.warning)
		}
	}
}

// doneScan stores a done scan of path with this CycloneDX file.
func doneScan(t *testing.T, s *Service, ctx context.Context, path string, cdx []byte) (id int64) {
	t.Helper()
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'syft', 'done') RETURNING id`, path).Scan(&id); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(id, 10))
	if err := errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(filepath.Join(dir, "sbom.cdx.json"), cdx, 0o600)); err != nil {
		t.Fatal(err)
	}
	return id
}

func sbomCSV(t *testing.T, s *Service, id int64) string {
	t.Helper()
	n := strconv.FormatInt(id, 10)
	return call(t, s.SBOMCSV, "/v1/scans/"+n+"/sbom.csv", "id", n).Body.String()
}

// TestCSVRoundTrip: a scan's table, imported again, gives the components the scan's CycloneDX file gives, for the
// pinned Syft's SBOMs of an image and of an npm, a Maven and a Python project, and for names made to break it.
func TestCSVRoundTrip(t *testing.T) {
	const prefix = "sbom://csv-trip-"
	api, s, ctx, post := csvDB(t, prefix)
	staged := func(id float64) (out []string) {
		rows, err := s.Pool.Query(ctx, `SELECT to_jsonb(c) - 'scan_id' - 'id' FROM import_component c WHERE scan_id = $1 ORDER BY 1`, int64(id))
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err != nil {
				t.Fatal(err)
			}
			out = append(out, c)
		}
		return out
	}
	var odd strings.Builder
	n := 0
	put := func(c map[string]any) {
		b, _ := json.Marshal(c)
		if n++; n > 1 {
			odd.WriteByte(',')
		}
		odd.Write(b)
	}
	lic := func(names ...string) (out []any) {
		for _, l := range names {
			out = append(out, map[string]any{"license": map[string]string{"name": l}})
		}
		return out
	}
	for _, bad := range []string{"=1+1", "+1", "-1", "@x", "\t=1", "\r=1", "\n=1", "'=1", "''@x", " =1", "\"=1\"", "＝1", "a;=1", "a;\"=1", "a\n-1", "a\r\n=1", "a\rb", "x,\"y\";z", "1.0.0\t=2+2", "a\t\t=1", "a\t'=1", "a\tb", "ş ğ İ", "a | b", "||", "'"} {
		put(map[string]any{"type": "library", "name": bad, "version": bad, "group": bad, "licenses": lic(bad, "MIT", "| "+bad)})
		// a type, a package URL and a CPE can't start with one of these
		put(map[string]any{"type": bad, "name": "n" + strconv.Itoa(n), "purl": "pkg:generic/n;-1@1", "cpe": "cpe:2.3:a:;=1"})
	}
	put(map[string]any{"type": "operating-system", "name": "alpine", "version": "3.21"})
	put(map[string]any{"type": "library", "name": "c", "licenses": []any{map[string]string{"expression": "MIT OR (ISC AND BSD-2-Clause)"}, map[string]string{"expression": "NOASSERTION"}}})
	files := map[string][]byte{"odd": []byte(cdx(odd.String()))}
	for name, components := range map[string]int{"image": 16, "npm": 8, "maven": 5, "python": 5} {
		b, err := os.ReadFile("testdata/syft-" + name + ".cdx.json")
		if err != nil {
			t.Fatal(err)
		}
		files[name] = b
		if rows, err := csv.NewReader(strings.NewReader(sbomCSV(t, api, doneScan(t, s, ctx, prefix+name, b)))).ReadAll(); err != nil || len(rows) != components+1 {
			t.Errorf("%s: %d rows, want the header row and %d (%v)", name, len(rows), components, err)
		}
	}
	for name, file := range files {
		table := sbomCSV(t, api, doneScan(t, s, ctx, prefix+name, file))
		product := "name=" + strings.TrimPrefix(prefix, "sbom://") + name
		code, a := post(product+"-cdx", "application/vnd.cyclonedx+json", string(file))
		code2, b := post(product+"-csv", "text/csv", table)
		if code != 202 || code2 != 202 {
			t.Fatalf("%s: %d %v, %d %v", name, code, a, code2, b)
		}
		want, got := staged(a["id"].(float64)), staged(b["id"].(float64))
		if len(want) == 0 || !reflect.DeepEqual(got, want) || a["without_purl"] != b["without_purl"] {
			t.Errorf("%s: %d components, want %d\n got %s\nwant %s", name, len(got), len(want), strings.Join(got, "\n     "), strings.Join(want, "\n     "))
		}
		// and Berite's own copy of the import gives the same table again
		var tables [2]string
		for i, out := range []map[string]any{a, b} {
			id := int64(out["id"].(float64))
			dir := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(id, 10))
			os.MkdirAll(dir, 0o700)
			if err := s.storeSBOM(ctx, id, 0, &sbomDoc{Product: "x", Components: len(want)}, filepath.Join(dir, "sbom.cdx.json")); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Pool.Exec(ctx, "UPDATE scan SET status = 'done' WHERE id = $1", id); err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(sbomCSV(t, api, id), "\r\n")
			slices.Sort(lines) // two components of the same name and version have no order
			tables[i] = strings.Join(lines, "\r\n")
		}
		if tables[0] != tables[1] {
			t.Errorf("%s: the copies differ:\n%s\n%s", name, tables[0], tables[1])
		}
	}
}

// TestSBOMCSV: GET /v1/scans/{id}/sbom.csv.
func TestSBOMCSV(t *testing.T) {
	const prefix = "/csv-export/"
	api, s, ctx, _ := csvDB(t, prefix)
	id := doneScan(t, s, ctx, prefix+"a", []byte(cdx(`
		{"type":"library","group":"@babel","name":"core","version":"7.0.0","purl":"pkg:npm/%40babel/core@7.0.0","cpe":"cpe:2.3:a:babel:core:7.0.0:*:*:*:*:*:*:*","licenses":[{"license":{"id":"MIT"}},{"license":{"name":"Own, \"new\" | old"}},{"expression":"ISC OR 0BSD"}]},
		{"type":"file","name":"/etc/passwd"},
		{"type":"cryptographic-asset","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm"}},
		{"type":"operating-system","name":"=cmd","version":"İ\nı"}`)))
	w := call(t, api.SBOMCSV, "/v1/scans/x/sbom.csv", "id", strconv.FormatInt(id, 10))
	const want = "\uFEFFname,version,purl,type,group,cpe,licenses\r\n" +
		"core,7.0.0,pkg:npm/%40babel/core@7.0.0,library,'@babel,cpe:2.3:a:babel:core:7.0.0:*:*:*:*:*:*:*,\"MIT | Own, \"\"new\"\" || old | ISC OR 0BSD\"\r\n" +
		"'=cmd,\"İ\r\nı\",,operating-system,,,\r\n"
	if got := w.Body.String(); got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
	if h := w.Header(); h.Get("Content-Type") != "text/csv; charset=utf-8" || h.Get("Content-Disposition") != "attachment" {
		t.Errorf("headers %v", h)
	}
	if _, err := s.Pool.Exec(ctx, "UPDATE scan SET status = 'running' WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{strconv.FormatInt(id, 10), "999999999", "x", "0"} {
		if code, b := req(api.SBOMCSV, "GET", "/v1/scans/x/sbom.csv", "", nil, "id", id); code != 404 || string(b) != "{\"error\":\"not found\"}\n" {
			t.Errorf("scan %s: %d %s", id, code, b)
		}
	}
}

// TestSBOMCSVDownload: a slow reader gets a big table whole after the server's own write timeout, and a file that
// can't be read to its end gives a download that breaks off, never one that looks whole.
func TestSBOMCSVDownload(t *testing.T) {
	const prefix = "/csv-slow/"
	api, s, ctx, _ := csvDB(t, prefix)
	const n = 50_000 // about 25 MB, more than the sockets' buffers take in one go
	var b strings.Builder
	// no package, so its size doesn't matter: an algorithm is listed with every certificate that uses it
	b.WriteString(`{"type":"cryptographic-asset","name":"RSA-2048","evidence":{"occurrences":[{}` + strings.Repeat(`,{"location":"etc/ssl/certs/made-up.crt"}`, 60_000) + `]}},`)
	for i := range n {
		fmt.Fprintf(&b, `{"type":"library","name":"p%d","version":"1.0.0","purl":"pkg:npm/p%[1]d-%s@1.0.0"},`, i, strings.Repeat("x", 400))
	}
	file := cdx(strings.TrimSuffix(b.String(), ","))
	whole, cut := doneScan(t, s, ctx, prefix+"whole", []byte(file)), doneScan(t, s, ctx, prefix+"cut", []byte(file[:len(file)/2]))
	// ends with a package whose row is too big: 16 such downloads at once would stop the api
	licenses := strings.TrimSuffix(strings.Repeat(`{"license":{"name":"L"}},`, 40_000), ",")
	hostile := doneScan(t, s, ctx, prefix+"hostile", []byte(cdx(b.String()+`{"type":"library","name":"x","licenses":[`+licenses+`]}`)))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/scans/{id}/sbom.csv", api.SBOMCSV)
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.WriteTimeout = 200 * time.Millisecond
	srv.Start()
	defer srv.Close()
	get := func(id int64) (int, error) {
		resp, err := http.Get(fmt.Sprintf("%s/v1/scans/%d/sbom.csv", srv.URL, id))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		time.Sleep(2 * srv.Config.WriteTimeout) // the slow line
		b, err := io.ReadAll(resp.Body)
		return strings.Count(string(b), "\r\n"), err
	}
	if rows, err := get(whole); rows != n+1 || err != nil {
		t.Errorf("%d rows, want %d: %v", rows, n+1, err)
	}
	if rows, err := get(cut); rows < 1000 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a damaged file: %d rows, error %v; want one", rows, err)
	}
	if rows, err := get(hostile); rows < 1000 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a row too big to hold: %d rows, error %v; want one", rows, err)
	}
}

const findingColumns = "id,severity,status,kind,title,rule_id,aliases,asset,file,line,purl,fixed_in,confidence,reachable,risk,kev,epss,cwe,first_seen,last_seen,fixed_at,ignored_reason,ignored_note,scanners,url"

// findingsCSV are GET /v1/findings.csv's rows for query, without the header row.
func findingsCSV(t *testing.T, s *Service, query string) (rows []map[string]string) {
	t.Helper()
	body, ok := strings.CutPrefix(call(t, s.FindingsCSV, "/v1/findings.csv?"+query).Body.String(), "\uFEFF"+findingColumns+"\r\n")
	if !ok {
		t.Fatalf("%s: %.300q", query, body)
	}
	all, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	for _, cells := range all {
		row := map[string]string{}
		for i, name := range strings.Split(findingColumns, ",") {
			row[name] = cells[i]
		}
		rows = append(rows, row)
	}
	return rows
}

// listed are GET /v1/findings' items for query, over all its pages, in its order.
func listed(t *testing.T, s *Service, query string) (all []map[string]any) {
	t.Helper()
	for before := ""; ; {
		var out struct{ Findings []map[string]any }
		if err := json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&"+query+before).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		all = append(all, out.Findings...)
		if len(out.Findings) < 1000 {
			return all
		}
		before = fmt.Sprintf("&before=%.0f", all[len(all)-1]["id"])
	}
}

func setCSVPage(t *testing.T, n int) {
	old := csvPage
	csvPage = n
	t.Cleanup(func() { csvPage = old })
}

// TestFindingsCSVFilters: under every filter the table has the list's findings, in the list's order, whatever the size
// of the pages it is read in. severity is the one filter the list doesn't have.
func TestFindingsCSVFilters(t *testing.T) {
	const prefix = "/csv-filters/"
	s, put, set := groupsDB(t, prefix)
	ids := groupsFixture(t, prefix, put, set)
	var scan int64
	if err := s.Pool.QueryRow(t.Context(), "SELECT last_seen_scan_id FROM finding WHERE id = $1", ids["key"]).Scan(&scan); err != nil {
		t.Fatal(err)
	}
	queries := []string{"", "status=all", "status=open", "status=fixed", "status=ignored", "kind=all", "reachable=true", "reachable=false", "reachable=unknown",
		"kev=true", "sort=risk", "sort=risk&status=open&kind=dependency", like(ids["ssl2"]), like(ids["code1"]) + "&status=open",
		"asset=" + prefix + "repo", "asset=" + prefix + "repo%23pr/5", "asset=nothing", "account=2", "via=mcp", "via=vex", "via=mcp&sort=risk&status=ignored"}
	for _, k := range Kinds {
		queries = append(queries, "kind="+k)
	}
	setCSVPage(t, 3)
	for i, q := range queries {
		if i > 0 { // the first is without any filter; the rest needn't read what other tests left behind
			q += fmt.Sprint("&scan=", scan)
		}
		for _, severity := range append([]string{""}, severities...) {
			want, got := []string{}, []string{}
			for _, f := range listed(t, s, q) {
				if severity == "" || f["severity"] == severity {
					want = append(want, fmt.Sprintf("%.0f", f["id"]))
				}
			}
			for _, f := range findingsCSV(t, s, q+"&severity="+severity) {
				got = append(got, f["id"])
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s severity=%s:\n got %v\nwant %v", q, severity, got, want)
			}
		}
	}
	if n := len(findingsCSV(t, s, fmt.Sprint("scan=", scan))); n != len(ids) {
		t.Errorf("%d rows of the test's scan, want %d", n, len(ids))
	}
	for q, want := range map[string]string{
		"limit=10": `unknown parameter \"limit\"`, "before=5": `unknown parameter \"before\"`, "sevrity=high": `unknown parameter \"sevrity\"`,
		"severity=High": "severity must be critical, high, medium, low or info", "status=x": "status must be open, fixed, ignored or all",
		"scan=0": "scan must be a positive integer", "kind=x": "kind must be ",
	} {
		if c, b := req(s.FindingsCSV, "GET", "/v1/findings.csv?"+q, "", nil); c != 400 || !strings.Contains(string(b), want) {
			t.Errorf("%s: %d %s, want 400 %q", q, c, b, want)
		}
	}
}

// TestFindingsCSVRows: a row has the API's own values, for each kind, and never code, evidence or long texts.
func TestFindingsCSVRows(t *testing.T) {
	const prefix = "/csv-rows/"
	s, put, set := groupsDB(t, prefix)
	s.PublicURL = "https://berite.example.com"
	kev, epss, risk := true, 0.00005, 5.1937500000000005
	hidden := up{description: "DESCRIPTION", resolution: "RESOLUTION", evidence: "EVIDENCE", snippet: "SNIPPET", resource: "RESOURCE", refs: []string{"https://REFERENCE"}}
	note := "Checked, \"fine\";\r\nsee:\n=not a formula"
	for _, u := range []up{
		{kind: "dependency", scanner: "grype", ruleID: "CVE-2000-0001", title: "=HYPERLINK(\"http://evil.example\")", severity: "critical", purl: "pkg:npm/%40babel/core@7.0.0", file: "@app/package-lock.json",
			fixedIn: []string{"7.0.1", "8.0.0"}, aliases: []string{"CVE-2000-0001", "GHSA-aaaa-bbbb-cccc"}, cwe: []string{"CWE-506"}, reachable: &kev, exploit: exploit{kev: &kev, epss: &epss, risk: &risk}, confidence: "low"},
		{kind: "secret", scanner: "gitleaks", ruleID: "github-pat", title: "GitHub token", file: "şifre.py", line: 12, severity: "high"},
		{kind: "iac", scanner: "trivy", ruleID: "AWS-0001", title: "a;=b\t=c", file: "main.tf", line: 3, severity: "low"},
		{kind: "license", scanner: "grant", ruleID: "license-denied", title: "GPL", license: "GPL-3.0", purl: "pkg:npm/x@1", severity: "medium"},
		{kind: "dast", scanner: "zap", ruleID: "10020", title: "Header", file: "/login", url: "https://TESTED.example/login", method: "GET", parameter: "PARAMETER", severity: "info"},
		{kind: "sast", scanner: "bandit", ruleID: "B602", title: "shell", file: "-x.py", line: 7, cwe: []string{"CWE-78", "CWE-88"}, confidence: "high", severity: "high"},
		{kind: "cloud", scanner: "prowler", ruleID: "s3_public", title: "Public", account: "123456789012", severity: "critical"},
		{kind: "crypto", scanner: "trivy", ruleID: "berite.crypto.weak", title: "RSA-1024", severity: "medium"},
	} {
		u.description, u.resolution, u.evidence, u.snippet, u.resource, u.refs = hidden.description, hidden.resolution, hidden.evidence, hidden.snippet, hidden.resource, hidden.refs
		id := put(prefix+u.kind, "", u)
		switch u.kind {
		case "secret":
			set(id, ignored("false_positive", note))
		case "iac":
			set(id, wasFixed)
		}
	}
	var scan int64
	if err := s.Pool.QueryRow(t.Context(), "SELECT last_seen_scan_id FROM finding WHERE starts_with(asset, $1) LIMIT 1", prefix).Scan(&scan); err != nil {
		t.Fatal(err)
	}
	q := fmt.Sprint("scan=", scan)
	want, got := listed(t, s, q), findingsCSV(t, s, q)
	if len(got) != len(Kinds) || len(want) != len(got) {
		t.Fatalf("%d rows, %d in the list", len(got), len(want))
	}
	for i, f := range want {
		var scanners []any
		for _, src := range f["sources"].([]any) {
			scanners = append(scanners, src.(map[string]any)["scanner"])
		}
		f["scanners"], f["url"] = scanners, fmt.Sprintf("https://berite.example.com/app/#/findings?f=%.0f&status=all", f["id"])
		for name, cell := range got[i] {
			var api string
			switch v := f[name].(type) {
			case nil:
			case []any:
				for j, x := range v {
					if j > 0 {
						api += listSep
					}
					api += x.(string)
				}
			case float64:
				n, err := strconv.ParseFloat(cell, 64)
				if api = cell; err != nil || n != v {
					t.Errorf("%s %s: %q, the API says %v", f["kind"], name, cell, v)
				}
			default:
				api = strings.ReplaceAll(fmt.Sprint(v), "\r\n", "\n") // encoding/csv reads \r\n in a cell as \n
			}
			if csvValue(cell) != api {
				t.Errorf("%s %s: %q, the API says %q", f["kind"], name, cell, api)
			}
		}
	}
	raw := call(t, s.FindingsCSV, "/v1/findings.csv?"+q)
	for _, no := range []string{"DESCRIPTION", "RESOLUTION", "EVIDENCE", "SNIPPET", "RESOURCE", "REFERENCE", "TESTED", "PARAMETER", "h1:"} {
		if strings.Contains(raw.Body.String(), no) {
			t.Errorf("the table has the finding's %s", no)
		}
	}
	for _, yes := range []string{",5.1937500000000005,true,0.00005,CWE-506,", ",\"'=HYPERLINK(\"\"http://evil.example\"\")\",", ",'@app/package-lock.json,", ",'-x.py,", ",a;'=b\t'=c,", ",\"Checked, \"\"fine\"\";\r\nsee:\r\n'=not a formula\",gitleaks,"} {
		if !strings.Contains(raw.Body.String(), yes) {
			t.Errorf("no %q in\n%s", yes, raw.Body)
		}
	}
	if h := raw.Header(); h.Get("Content-Type") != "text/csv; charset=utf-8" || h.Get("Content-Disposition") != "attachment" {
		t.Errorf("headers %v", h)
	}
	s.PublicURL = ""
	for _, f := range findingsCSV(t, s, q) {
		if f["url"] != "" {
			t.Errorf("a url without BERITE_PUBLIC_URL: %q", f["url"])
		}
	}
}

// failAfter lets n queries of a connection through and fails the next ones, as a database that went away.
type failAfter struct{ n int }

func (f *failAfter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	if f.n--; f.n >= 0 {
		return ctx
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	return ctx
}
func (*failAfter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// manyFindings stores n findings of one scan of asset, id by id with a rising risk, and returns the query for them.
func manyFindings(t *testing.T, s *Service, asset string, n int) string {
	t.Helper()
	var scan int64
	if err := s.Pool.QueryRow(t.Context(), `WITH s AS (INSERT INTO scan (path, scanner, status) VALUES ($1, 'x', 'done') RETURNING id),
		f AS (INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, purl, first_seen_scan_id, last_seen_scan_id, fixed_in, aliases, risk, description, snippet)
			SELECT $1 || i, $1, 'dependency', 'grype', 'CVE-2000-' || i, 'A made-up vulnerability in package ' || i, 'services/shop-' || i % 50 || '/package-lock.json',
				(ARRAY['low', 'medium', 'high', 'critical'])[1 + i % 4], 'pkg:npm/package-' || i || '@1.0.0', s.id, s.id, '{1.0.1}', ARRAY['CVE-2000-' || i, 'GHSA-' || i],
				i / 2000.0, repeat('d', 1500), repeat('s', 400) FROM s, generate_series(1, $2::int) i RETURNING id)
		SELECT s.id FROM s, (SELECT count(*) FROM f) c`, asset, n).Scan(&scan); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprint("scan=", scan)
}

// TestFindingsCSVBreaks: an error before the first row is a 500; one after it breaks the download off, so that nobody
// takes a part of the file for all of it. A finished one takes longer than the server's own write timeout if it must.
func TestFindingsCSVBreaks(t *testing.T) {
	const prefix = "/csv-breaks/"
	s, _ := vexDB(t, prefix)
	q := manyFindings(t, s, prefix+"a", 250)
	setCSVPage(t, 50)
	get := func(queries int) (int, int, error) {
		cfg := s.Pool.Config()
		cfg.MaxConns, cfg.ConnConfig.Tracer = 1, &failAfter{queries}
		pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		h := (&Service{Pool: pool}).FindingsCSV
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if queries > 0 {
				time.Sleep(300 * time.Millisecond)
			}
			h(w, r)
		}))
		srv.Config.WriteTimeout = 200 * time.Millisecond
		srv.Start()
		defer srv.Close()
		resp, err := http.Get(srv.URL + "/v1/findings.csv?" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.Count(string(b), "\r\n"), err
	}
	if code, rows, err := get(99); code != 200 || rows != 251 || err != nil {
		t.Errorf("no error: %d, %d rows, %v", code, rows, err)
	}
	if code, rows, err := get(0); code != 500 || rows != 0 || err != nil {
		t.Errorf("an error before the first row: %d, %d rows, %v", code, rows, err)
	}
	for _, queries := range []int{1, 2, 5} { // 5: every row is out, but nobody knows that yet
		if code, rows, err := get(queries); code != 200 || rows == 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("an error after %d pages: %d, %d rows, %v; want a download that breaks off", queries, code, rows, err)
		}
	}
}

// onWrite calls fn before the second write that reaches the client, after the first page.
type onWrite struct {
	*httptest.ResponseRecorder
	fn func()
}

func (w *onWrite) Write(b []byte) (int, error) {
	if w.Body.Len() > 10 && w.fn != nil { // more than the byte order mark
		fn := w.fn
		w.fn = nil
		fn()
	}
	return w.ResponseRecorder.Write(b)
}

// TestFindingsCSVMeanwhile: what changes while the download runs. Every finding there at the start is in the file, also
// after the last one read is gone or has another risk, and a reader that is slow keeps no database connection.
func TestFindingsCSVMeanwhile(t *testing.T) {
	const prefix = "/csv-meanwhile/"
	s, ctx := vexDB(t, prefix)
	setCSVPage(t, 40)
	for _, sort := range []string{"", "&sort=risk"} {
		for name, sql := range map[string]string{"gone": "DELETE FROM finding WHERE asset = $1 AND risk > 260/2000.0", "another risk": "UPDATE finding SET risk = 0 WHERE asset = $1 AND risk > 260/2000.0"} {
			asset := prefix + name + sort
			q := manyFindings(t, s, asset, 300)
			w := &onWrite{ResponseRecorder: httptest.NewRecorder()}
			w.fn = func() {
				if tag, err := s.Pool.Exec(ctx, sql, asset); err != nil || tag.RowsAffected() != 40 {
					t.Errorf("%s: %v %v", name, tag, err)
				}
			}
			s.FindingsCSV(w, httptest.NewRequest("GET", "/v1/findings.csv?"+q+sort, nil))
			seen := map[string]bool{}
			for line := range strings.Lines(w.Body.String()) {
				id, _, _ := strings.Cut(line, ",")
				seen[id] = true
			}
			if len(seen) < 300 || w.fn != nil { // and the header row
				t.Errorf("%s%s: %d findings, want 300", name, sort, len(seen)-1)
			}
		}
	}

	cfg := s.Pool.Config()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	q := manyFindings(t, s, prefix+"slow", 300)
	// long ones: the page ends before its last row
	if _, err := s.Pool.Exec(ctx, "UPDATE finding SET title = repeat('x', 32768) WHERE asset = $1", prefix+"slow"); err != nil {
		t.Fatal(err)
	}
	one := &Service{Pool: pool}
	w := stuck{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	var wg sync.WaitGroup
	wg.Go(func() { one.FindingsCSV(w, httptest.NewRequest("GET", "/v1/findings.csv?"+q, nil)) })
	<-w.writing
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rec := httptest.NewRecorder()
	if one.Findings(rec, httptest.NewRequestWithContext(c, "GET", "/v1/findings", nil)); rec.Code != 200 {
		t.Errorf("the Findings page beside a slow download: %d %s", rec.Code, rec.Body)
	}
	close(w.read)
	wg.Wait()
}

// TestFindingsCSVBig: 100,000 findings, each once, without holding them (the api's limit is 64 MB), also when each is
// as long as a finding can be.
func TestFindingsCSVBig(t *testing.T) {
	const prefix = "/csv-big/"
	s, ctx := vexDB(t, prefix)
	run := func(q string) (rows int, peak uint64) {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		base := m.HeapAlloc
		defer debug.SetGCPercent(debug.SetGCPercent(10))
		pr, pw := io.Pipe()
		go func() {
			s.FindingsCSV(&pipeWriter{httptest.NewRecorder(), pw}, httptest.NewRequest("GET", "/v1/findings.csv?"+q, nil))
			pw.Close()
		}()
		r, last := csv.NewReader(pr), int64(1<<62)
		r.ReuseRecord = true
		r.Read()
		for {
			cells, err := r.Read()
			if err == io.EOF {
				return rows, peak
			} else if err != nil {
				t.Fatal(err)
			}
			id, _ := strconv.ParseInt(cells[0], 10, 64)
			if id >= last {
				t.Fatalf("id %d after %d", id, last)
			}
			last = id
			if rows++; rows%500 == 0 {
				runtime.ReadMemStats(&m)
				peak = max(peak, m.HeapAlloc-min(base, m.HeapAlloc))
			}
		}
	}
	const n = 100_000
	from := time.Now()
	rows, peak := run(manyFindings(t, s, prefix+"many", n))
	t.Logf("%d rows, peak heap +%.1f MiB, %v with the inserts", rows, float64(peak)/(1<<20), time.Since(from))
	if rows != n || peak > 16<<20 {
		t.Errorf("%d rows, peak heap +%d MiB", rows, peak>>20)
	}
	q := manyFindings(t, s, prefix+"long", 1000)
	if _, err := s.Pool.Exec(ctx, `UPDATE finding SET title = repeat('ş', 32768), file = repeat('ş', 8192) WHERE asset = $1`, prefix+"long"); err != nil {
		t.Fatal(err)
	}
	rows, peak = run(q)
	t.Logf("%d long rows, peak heap +%.1f MiB", rows, float64(peak)/(1<<20))
	if rows != 1000 || peak > 16<<20 {
		t.Errorf("%d long rows, peak heap +%d MiB", rows, peak>>20)
	}
}

type pipeWriter struct {
	*httptest.ResponseRecorder
	w io.Writer
}

func (p *pipeWriter) Write(b []byte) (int, error)       { return p.w.Write(b) }
func (p *pipeWriter) WriteString(s string) (int, error) { return io.WriteString(p.w, s) }
