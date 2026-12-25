package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// rolePool connects to DATABASE_URL as role (berite_api / berite_worker), so a test runs with the shipped grants.
func rolePool(t *testing.T, ctx context.Context, role string) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["role"] = role
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// TestImports: POST /v1/imports end to end with the shipped grants (api: validate + stage, worker: findings). CodeQL-
// and Semgrep-shaped SARIF become sast findings on the asset; hostile bodies are refused without leaving a scan; an
// import fixes only its own tool's findings on its own asset, and a scan never fixes imported ones.
func TestImports(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	owner := s.Pool
	app := filepath.Join(root, "app")
	os.Mkdir(app, 0o700)
	api, worker := rolePool(t, ctx, "berite_api"), rolePool(t, ctx, "berite_worker")
	repoURL := "https://github.com/bt" + randHex(4) + "/app"
	t.Cleanup(func() {
		c := context.Background()
		owner.Exec(c, `DELETE FROM finding WHERE asset LIKE $1`, repoURL+"%")
		owner.Exec(c, `DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1 OR path = $2)`, root+"/%", repoURL)
		owner.Exec(c, `DELETE FROM scan WHERE path = $1`, repoURL)
		owner.Exec(c, `DELETE FROM repo WHERE url = $1`, repoURL)
	})
	var repoID int64
	if err := owner.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ('github', $1) RETURNING id`, repoURL).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	codeql, semgrep := read("codeql.sarif"), read("semgrep.sarif")
	scans := func() (n int) {
		owner.QueryRow(ctx, `SELECT count(*) FROM scan WHERE path LIKE $1 OR path = $2`, root+"/%", repoURL).Scan(&n)
		return n
	}
	// post sends the import as berite_api; a 202 is run by the worker (as berite_worker) and returns the scan.
	post := func(query, body string, hdr map[string]string) (int, string, scanRow) {
		t.Helper()
		s.Pool = api
		code, b := req(s.Import, "POST", "/v1/imports?"+query, body, hdr)
		s.Pool = owner
		var sc scanRow
		if code != http.StatusAccepted {
			return code, string(b), sc
		}
		var out struct{ ID int64 }
		json.Unmarshal(b, &out)
		var payload []byte
		if err := owner.QueryRow(ctx, `DELETE FROM job WHERE payload->>'scan_id' = $1 RETURNING payload`, strconv.FormatInt(out.ID, 10)).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		s.Pool = worker
		if err := s.RunJob(ctx, payload); err != nil {
			t.Fatalf("import %d: %v", out.ID, err)
		}
		s.Pool = owner
		id := strconv.FormatInt(out.ID, 10)
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+id, "id", id).Body.Bytes(), &sc)
		return code, string(b), sc
	}
	type item struct {
		ID                                        int64
		Asset, Kind, Scanner, File, Title, Status string
		RuleID                                    string `json:"rule_id"`
		Description, Snippet, Confidence          *string
		Line                                      *int
		CWE, References                           []string
		Severity                                  string
	}
	findings := func(asset string) map[string]item {
		var out struct{ Findings []item }
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=sast").Body.Bytes(), &out)
		m := map[string]item{}
		for _, f := range out.Findings {
			if f.Asset == asset {
				m[f.Scanner+" "+f.RuleID] = f
			}
		}
		return m
	}

	// CodeQL (tool first, rules in extensions, no snippets, HTML in a message). Imports are never filtered by
	// BERITE_SAST_MIN_SEVERITY: Semgrep's medium finding below is stored at high.
	s.SASTMinSeverity = "high"
	code, body, sc := post("path=app", codeql, map[string]string{"Content-Type": "application/sarif+json"})
	if code != 202 || !strings.Contains(body, `"results":3`) || sc.Status != "done" || sc.Type != "import" || sc.Scanner != "CodeQL" ||
		*sc.Path != "app" || *sc.Findings != 3 || *sc.NewFindings != 3 || !strings.Contains(string(sc.ByKind), `"sast":3`) || string(sc.NotReported) != "null" {
		t.Fatalf("codeql: %d %s %+v %s", code, body, sc, sc.ByKind)
	}
	f := findings(app)
	sql, log := f["CodeQL py/sql-injection"], f["CodeQL py/clear-text-logging-sensitive-data"]
	if sql.Kind != "sast" || sql.Severity != "high" || sql.File != "app/db.py" || *sql.Line != 12 || !slices.Equal(sql.CWE, []string{"CWE-89"}) ||
		*sql.Confidence != "high" || sql.Snippet != nil || sql.Title != "SQL query built from user-controlled sources" || len(sql.References) != 0 {
		t.Errorf("sql: %+v", sql)
	}
	if *log.Description != "This expression logs <b>sensitive data</b> (password) as clear text." {
		t.Errorf("HTML message: %q", *log.Description)
	}
	raw := call(t, s.Findings, "/v1/findings?limit=1000&kind=sast").Body.String()
	if strings.Contains(raw, "<b>") || !strings.Contains(raw, `\u003cb\u003esensitive data\u003c/b\u003e`) || strings.Contains(raw, "<script>") {
		t.Error("the API must return imported text JSON-escaped, never as markup; help markdown must not be stored")
	}
	var staged int
	owner.QueryRow(ctx, `SELECT count(*) FROM import_result WHERE scan_id = $1`, sc.ID).Scan(&staged)
	if staged != 0 {
		t.Errorf("%d staged rows left after the import", staged)
	}

	// Semgrep (results before tool, version last, snippets): its own tool, nothing of CodeQL's fixed.
	_, _, sg := post("path=app", semgrep, nil)
	f = findings(app)
	tok := f["Semgrep OSS generic.secrets.hardcoded-token"]
	if sg.Status != "done" || sg.Scanner != "Semgrep OSS" || *sg.Findings != 2 || *sg.FixedFindings != 0 || len(f) != 5 ||
		f["Semgrep OSS generic.secrets.hardcoded-token"].Severity != "medium" ||
		tok.Snippet == nil || *tok.Snippet != `API_TOKEN = "[redacted]"` || f["CodeQL py/sql-injection"].Status != "open" {
		t.Errorf("semgrep: %+v, findings %d, token %+v", sg, len(f), tok)
	}
	// The same results 10 lines further down: the same findings (0 new, 0 fixed), lines updated.
	_, _, sg2 := post("path=app", strings.ReplaceAll(strings.ReplaceAll(semgrep, `"startLine": 9`, `"startLine": 19`), `"startLine": 3`, `"startLine": 13`), nil)
	if *sg2.NewFindings != 0 || *sg2.FixedFindings != 0 || *sg2.Findings != 2 || *findings(app)["Semgrep OSS generic.secrets.hardcoded-token"].Line != 13 {
		t.Errorf("moved semgrep import: %+v", sg2)
	}
	// CodeQL again without the SQL injection: that one is fixed, Semgrep's stay open.
	start := strings.Index(codeql, `        {
          "ruleId": "py/sql-injection"`)
	end := strings.Index(codeql, `        {
          "ruleId": "py/weak-sensitive-data-hashing"`)
	_, _, cq2 := post("path=app", codeql[:start]+codeql[end:], nil)
	f = findings(app)
	if *cq2.FixedFindings != 1 || f["CodeQL py/sql-injection"].Status != "fixed" || f["Semgrep OSS generic.secrets.hardcoded-token"].Status != "open" {
		t.Errorf("codeql rescan: %+v %v", cq2, f)
	}
	// A path scan (type scan) fixes the Bandit finding it no longer sees, never an imported one. Above the threshold a
	// low Bandit finding is left as it is; at low it is fixed.
	var scanA, scanB int64
	owner.QueryRow(ctx, `INSERT INTO scan (path, scanner) VALUES ($1, $2) RETURNING id`, app, scanners).Scan(&scanA)
	owner.Exec(ctx, upsertFinding, upArgs(up{key: "bandit-test-" + randHex(4), kind: "sast", scanner: "bandit", ruleID: "B101", title: "assert",
		file: "x.py", line: 1, severity: "low"}, app, scanA)...)
	owner.QueryRow(ctx, `INSERT INTO scan (path, scanner) VALUES ($1, $2) RETURNING id`, app, scanners).Scan(&scanB)
	s.SASTMinSeverity = "medium"
	if err := s.finish(ctx, scanB, app, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
	if st := findings(app)["bandit B101"].Status; st != "open" {
		t.Errorf("low Bandit finding at medium: %s, want open (untouched)", st)
	}
	s.SASTMinSeverity = "low"
	owner.QueryRow(ctx, `INSERT INTO scan (path, scanner) VALUES ($1, $2) RETURNING id`, app, scanners).Scan(&scanB)
	if err := s.finish(ctx, scanB, app, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
	f = findings(app)
	if f["bandit B101"].Status != "fixed" || f["Semgrep OSS generic.secrets.hardcoded-token"].Status != "open" || f["CodeQL py/weak-sensitive-data-hashing"].Status != "open" {
		t.Errorf("path scan fixed: %v", f)
	}
	// An upload that names itself after a Berite scanner neither merges with nor fixes that scanner's findings.
	_, _, bi := post("path=app", strings.Replace(semgrep, `"name": "Semgrep OSS"`, `"name": "bandit"`, 1), nil)
	if bi.Scanner != "bandit (import)" || *bi.NewFindings != 2 || findings(app)["bandit B101"].Status != "fixed" {
		t.Errorf("bandit-named import: %+v", bi)
	}

	// Locations from URIs that leave the asset are dropped; the result stays.
	hostile := strings.NewReplacer(`"uri": "app/run.py"`, `"uri": "/etc/passwd"`, `"uri": "app/settings.py"`, `"uri": "../../outside.py"`).Replace(semgrep)
	_, _, hs := post("path=app/", strings.Replace(hostile, `"name": "Semgrep OSS"`, `"name": "hostile"`, 1), nil)
	for _, it := range findings(app) {
		if it.Scanner == "hostile" && (it.File != "" || it.Line != nil) {
			t.Errorf("hostile URI kept: %+v", it)
		}
	}
	if hs.Status != "done" || *hs.Findings != 2 {
		t.Errorf("hostile URIs: %+v", hs)
	}

	// Repo imports: HEAD (or no ref) is the repo URL asset, another ref <url>@<ref>.
	_, _, r1 := post("repo_id="+strconv.FormatInt(repoID, 10), semgrep, nil)
	_, _, r2 := post("repo_id="+strconv.FormatInt(repoID, 10)+"&ref=feature", semgrep, nil)
	if r1.Repo == nil || *r1.Repo != repoURL || *r1.Ref != "HEAD" || len(findings(repoURL)) != 2 || len(findings(repoURL+"@feature")) != 2 || *r2.Ref != "feature" {
		t.Errorf("repo imports: %+v %+v", r1, r2)
	}

	// Refused: nothing is created.
	before := scans()
	deep := strings.Repeat("[", 65) + strings.Repeat("]", 65)
	big := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"properties":{"p":["` + strings.Repeat(strings.Repeat("x", 512<<10)+`","`, 41) + `"]}}]}`
	for _, c := range []struct {
		name, query, body, ctype string
		code                     int
		err                      string
	}{
		{"too big", "path=app", big, "", 413, "SARIF body over 20 MiB"},
		{"too deep", "path=app", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"properties":{"p":` + deep + `}}]}`, "", 400, "nested deeper than 64"},
		{"missing driver name", "path=app", strings.Replace(codeql, `"name": "CodeQL",`, "", 1), "", 400, "runs[0].tool.driver.name is required"},
		{"not SARIF", "path=app", `{"hello":"world"}`, "", 400, "version must be"},
		{"not JSON", "path=app", `<sarif/>`, "", 400, "invalid SARIF"},
		{"text/plain", "path=app", codeql, "text/plain", 415, "Content-Type"},
		{"path outside the root", "path=../../etc", codeql, "", 400, "outside"},
		{"no path", "", codeql, "", 400, "path is required"},
		{"unknown repo", "repo_id=999999999", codeql, "", 400, "unknown repo_id"},
		{"bad repo id", "repo_id=x", codeql, "", 400, "repo_id is an integer"},
		{"path and repo", "path=app&repo_id=" + strconv.FormatInt(repoID, 10), codeql, "", 400, "either path or repo_id"},
		{"ref without repo", "path=app&ref=main", codeql, "", 400, "ref needs repo_id"},
		{"bad ref", "repo_id=" + strconv.FormatInt(repoID, 10) + "&ref=--upload-pack=x", codeql, "", 400, "ref must be"},
		{"21 runs", "path=app", `{"version":"2.1.0","runs":[` + strings.Repeat(`{"tool":{"driver":{"name":"x"}}},`, 20) + `{"tool":{"driver":{"name":"x"}}}]}`, "", 400, "more than 20 runs"},
		{"11 tools", "path=app", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"a"}}},{"tool":{"driver":{"name":"b"}}},{"tool":{"driver":{"name":"c"}}},
			{"tool":{"driver":{"name":"d"}}},{"tool":{"driver":{"name":"e"}}},{"tool":{"driver":{"name":"f"}}},{"tool":{"driver":{"name":"g"}}},
			{"tool":{"driver":{"name":"h"}}},{"tool":{"driver":{"name":"i"}}},{"tool":{"driver":{"name":"j"}}},{"tool":{"driver":{"name":"k"}}}]}`, "", 400, "more than 10 tools"},
		{"big number", "path=app", `{"version":` + strings.Repeat("1", 100) + `}`, "", 400, "literal over 64 bytes"},
	} {
		hdr := map[string]string{}
		if c.ctype != "" {
			hdr["Content-Type"] = c.ctype
		}
		code, body, _ := post(c.query, c.body, hdr)
		if code != c.code || !strings.Contains(body, c.err) {
			t.Errorf("%s: %d %s, want %d %q", c.name, code, body, c.code, c.err)
		}
	}
	if n := scans(); n != before {
		t.Errorf("refused imports created %d scans", n-before)
	}
}

// TestImportLimits: an import of ≥ 500 results on the worker's shipped pool (2 connections, one held by LISTEN)
// completes without deadlock; a second import while one runs gets 429; a stalled upload gets 408 without a
// network address; a failed import's staged rows are deleted.
func TestImportLimits(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	owner := s.Pool
	app := filepath.Join(root, "app")
	os.Mkdir(app, 0o700)
	t.Cleanup(func() {
		owner.Exec(context.Background(), `DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1)`, root+"/%")
	})
	staged := func(id int64) (n int) {
		owner.QueryRow(ctx, `SELECT count(*) FROM import_result WHERE scan_id = $1`, id).Scan(&n)
		return n
	}
	// stage n results as the api would (n distinct fingerprints)
	stage := func(n int) int64 {
		var id int64
		if err := owner.QueryRow(ctx, `INSERT INTO scan (path, scanner, type) VALUES ($1, 'import', 'import') RETURNING id`, app).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(ctx, `INSERT INTO import_result (scan_id, tool, rule_id, title, description, file, line, snippet, plain, severity,
			confidence, cwe, refs) SELECT $1::bigint, 'Big', 'r' || i, 'T', 'D', 'a.py', i, 'x = ' || i, md5($1::bigint || ':' || i), 'medium', '', '{}', '{}'
			FROM generate_series(1, $2) i`, id, n); err != nil {
			t.Fatal(err)
		}
		return id
	}

	s.Pool = shippedWorker(t, ctx)
	for _, n := range []int{501, 5000} {
		id := stage(n)
		jctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		start := time.Now()
		err := s.RunJob(jctx, fmt.Appendf(nil, `{"scan_id":%d,"tools":["Big"]}`, id))
		cancel()
		var status string
		var findings int
		owner.QueryRow(ctx, `SELECT status, coalesce(findings, 0) FROM scan WHERE id = $1`, id).Scan(&status, &findings)
		if err != nil || status != "done" || findings != n || staged(id) != 0 {
			t.Fatalf("%d staged results: %v, %s, %d findings, %d staged left", n, err, status, findings, staged(id))
		}
		t.Logf("%d results imported in %s on the shipped worker pool (one free connection)", n, time.Since(start).Round(time.Millisecond))
	}
	s.Pool = owner

	// An import whose last attempt died keeps no staged rows.
	id := stage(3)
	if _, err := s.FailStale(ctx); err != nil || staged(id) != 0 {
		t.Errorf("FailStale: %v, %d staged rows left", err, staged(id))
	}

	// One import at a time.
	importSlot <- struct{}{}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/v1/imports?path=app", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/sarif+json")
	s.Import(w, r)
	<-importSlot
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Errorf("busy: %d %s", w.Code, w.Body)
	}

	// A stalled upload on a real connection → 408, no scan, no address in the answer.
	defer func(d time.Duration) { importReadTimeout = d }(importReadTimeout)
	importReadTimeout = time.Second
	srv := httptest.NewServer(http.HandlerFunc(s.Import))
	defer srv.Close()
	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write([]byte(`{"version":"2.1.0","runs":[`)) // then nothing
	before := 0
	owner.QueryRow(ctx, `SELECT count(*) FROM scan WHERE path = $1`, app).Scan(&before)
	resp, err := http.Post(srv.URL+"/v1/imports?path=app", "application/sarif+json", pr)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	after := 0
	owner.QueryRow(ctx, `SELECT count(*) FROM scan WHERE path = $1`, app).Scan(&after)
	if resp.StatusCode != http.StatusRequestTimeout || strings.Contains(string(b), "127.0.0.1") || after != before {
		t.Errorf("stalled upload: %d %s, %d scans added", resp.StatusCode, b, after-before)
	}
}

// TestSASTScanE2E: the real pipeline on testdata/sast (Python, plus a Go module whose dependency is missing offline):
// Bandit and gosec findings with the repo's .bandit / nosec comments not honoured, code gaps for the unparsable file
// and the package gosec could not type-check, a rescan at 0 new / 0 fixed, findings moved 10 lines down kept (same
// ids), a file Bandit can no longer parse keeps its findings open, a removed line fixes its finding.
// Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the images (BERITE_BANDIT_IMAGE / BERITE_GOSEC_IMAGE or the defaults).
func TestSASTScanE2E(t *testing.T) {
	root := t.TempDir()
	s, _ := e2eService(t, root) // each scan gets its own deadline (jobCtx): ten scans under one 8-min one ran out under load
	s.Images["bandit"], s.Images["gosec"] = os.Getenv("BERITE_BANDIT_IMAGE"), os.Getenv("BERITE_GOSEC_IMAGE")
	s.OpengrepRules, _ = filepath.Abs("../../rules") // this tree's rules, not whichever the local image was built with
	app := filepath.Join(root, "app")
	if err := os.CopyFS(app, os.DirFS("testdata/sast")); err != nil {
		t.Fatal(err)
	}
	type item struct {
		ID                   int64
		Asset, Scanner, File string
		RuleID               string `json:"rule_id"`
		Line                 *int
		Snippet, Confidence  *string
		Status               string
		CWE                  []string
	}
	sast := func() map[string]item { // scanner rule line-free snippet → finding
		var out struct{ Findings []item }
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=sast").Body.Bytes(), &out)
		m := map[string]item{}
		for _, f := range out.Findings {
			if f.Asset == app {
				k := f.Scanner + " " + f.RuleID + " " + f.File
				for m[k].ID != 0 {
					k += "+"
				}
				m[k] = f
			}
		}
		return m
	}
	codeGaps := func(sc scanRow) (out []string) {
		var gaps []coverageGap
		json.Unmarshal(sc.CoverageGaps, &gaps)
		for _, g := range gaps {
			if g.Check == "code" {
				out = append(out, g.Ecosystem+":"+g.File)
			}
		}
		slices.Sort(out)
		return out
	}
	sc := runScan(t, jobCtx(t), s, app, false)
	first := sast()
	byScanner := map[string]int{}
	for _, f := range first {
		byScanner[f.Scanner]++
	}
	t.Logf("sast findings %v, code gaps %v", byScanner, codeGaps(sc))
	if sc.Status != "done" || byScanner["bandit"] != 6 || byScanner["gosec"] != 6 || !strings.Contains(string(sc.ByKind), `"sast":12`) ||
		!slices.Equal(codeGaps(sc), []string{"Go:gofx", "Python:broken.py"}) {
		t.Fatalf("scan: %+v %s, sast %v", sc, sc.ByKind, first)
	}
	pw, g204 := first["bandit B105 app.py"], first["gosec G204 gofx/main.go"]
	if *pw.Snippet != `password = "[redacted]"` || *pw.Line != 5 || g204.ID == 0 || first["bandit B101 app.py"].ID == 0 || first["bandit B324 app.py+"].ID == 0 {
		t.Errorf("findings: %v", first)
	}
	// unchanged rescan
	if sc2 := runScan(t, jobCtx(t), s, app, false); *sc2.NewFindings != 0 || *sc2.FixedFindings != 0 || !strings.Contains(string(sc2.ByKind), `"sast":12`) {
		t.Errorf("rescan: %+v %s", sc2, sc2.ByKind)
	}
	// every finding 10 lines further down: same findings, new lines
	for _, f := range []string{"app.py", "gofx/main.go"} {
		b, _ := os.ReadFile(filepath.Join(app, f))
		pad := map[bool]string{true: "#\n", false: "//\n"}[strings.HasSuffix(f, ".py")]
		os.WriteFile(filepath.Join(app, f), append([]byte(strings.Repeat(pad, 10)), b...), 0o600)
	}
	sc3 := runScan(t, jobCtx(t), s, app, false)
	moved := sast()
	if *sc3.NewFindings != 0 || *sc3.FixedFindings != 0 || len(moved) != 12 {
		t.Errorf("moved: %+v, %d findings", sc3, len(moved))
	}
	for k, f := range first {
		if moved[k].ID != f.ID || *moved[k].Line != *f.Line+10 {
			t.Errorf("%s: %d line %d → %d line %d", k, f.ID, *f.Line, moved[k].ID, *moved[k].Line)
		}
	}
	// app.py no longer parses: Bandit could not check it, so its findings stay open (a blind gap, not a fix)
	good, _ := os.ReadFile(filepath.Join(app, "app.py"))
	os.WriteFile(filepath.Join(app, "app.py"), append(slices.Clone(good), "def (:\n"...), 0o600)
	sc4 := runScan(t, jobCtx(t), s, app, false)
	if *sc4.FixedFindings != 0 || !slices.Contains(codeGaps(sc4), "Python:app.py") || sast()["bandit B602 app.py"].Status != "open" {
		t.Errorf("unparsable app.py: %+v gaps %v", sc4, codeGaps(sc4))
	}
	// the shell=True line removed: exactly that finding is fixed
	os.WriteFile(filepath.Join(app, "app.py"), []byte(strings.Replace(string(good), "    subprocess.call(cmd, shell=True)\n", "    pass\n", 1)), 0o600)
	sc5 := runScan(t, jobCtx(t), s, app, false)
	if *sc5.FixedFindings != 1 || sast()["bandit B602 app.py"].Status != "fixed" || sast()["bandit B404 app.py"].Status != "open" {
		t.Errorf("B602 removed: %+v", sc5)
	}

	// Severity threshold. Open now: Bandit B404 B105 B101 (low), B324 ×2 (high); gosec G401 G204 G306 G501 (medium), G104 ×2 (low).
	// Opengrep's berite.go.weak-hash (medium) is merged into G401: one finding, but below the threshold each report counts.
	notReported := func(sc scanRow) (n nrCounts) {
		if err := json.Unmarshal(sc.NotReported, &n); err != nil {
			t.Fatalf("sast_not_reported %s: %v", sc.NotReported, err)
		}
		return n
	}
	if n := notReported(sc5); n.Count != 0 || n.Min != "low" || n.ByTool["bandit"] != 0 || n.ByTool["gosec"] != 0 {
		t.Errorf("at low: %+v", n)
	}
	open := func() (n int) {
		for _, f := range sast() {
			if f.Status == "open" {
				n++
			}
		}
		return n
	}
	// medium, and the assert (B101, low) removed: low findings are neither reported nor fixed, only counted
	s.SASTMinSeverity = "medium"
	cur, _ := os.ReadFile(filepath.Join(app, "app.py"))
	os.WriteFile(filepath.Join(app, "app.py"), []byte(strings.Replace(string(cur), "    assert x  # nosec\n", "    pass\n", 1)), 0o600)
	sc6 := runScan(t, jobCtx(t), s, app, false)
	if n := notReported(sc6); n.Count != 4 || n.Min != "medium" || n.ByTool["bandit"] != 2 || n.ByTool["gosec"] != 2 ||
		*sc6.FixedFindings != 0 || *sc6.NewFindings != 0 || !strings.Contains(string(sc6.ByKind), `"sast":6`) ||
		open() != 11 || sast()["bandit B101 app.py"].Status != "open" || sast()["gosec G104 gofx/main.go"].Status != "open" {
		t.Errorf("medium: %+v %s %+v, %d open", sc6, sc6.ByKind, n, open())
	}
	// high: the medium gosec and Opengrep reports join them, still nothing fixed
	s.SASTMinSeverity = "high"
	sc7 := runScan(t, jobCtx(t), s, app, false)
	if n := notReported(sc7); n.Count != 9 || n.ByTool["bandit"] != 2 || n.ByTool["gosec"] != 6 || n.ByTool["opengrep"] != 1 || n.Min != "high" ||
		*sc7.FixedFindings != 0 || !strings.Contains(string(sc7.ByKind), `"sast":2`) || open() != 11 {
		t.Errorf("high: %+v %s %+v, %d open", sc7, sc7.ByKind, n, open())
	}
	// back to low: everything reported as before (same findings, none new); B101, gone meanwhile, is fixed now
	s.SASTMinSeverity = "low"
	sc8 := runScan(t, jobCtx(t), s, app, false)
	if n := notReported(sc8); n.Count != 0 || *sc8.NewFindings != 0 || *sc8.FixedFindings != 1 || *sc8.Reopened != 0 ||
		sast()["bandit B101 app.py"].Status != "fixed" || open() != 10 || !strings.Contains(string(sc8.ByKind), `"sast":10`) {
		t.Errorf("low again: %+v %s %+v, %d open", sc8, sc8.ByKind, n, open())
	}
	// A go.mod without Go files makes gosec exit 1 ("No packages found"): the scan is done, with a Go code gap
	gm := filepath.Join(root, "gomodonly")
	os.Mkdir(gm, 0o700)
	os.WriteFile(filepath.Join(gm, "go.mod"), []byte("module example.test/x\n\ngo 1.22\n"), 0o600)
	if sc9 := runScan(t, jobCtx(t), s, gm, false); sc9.Status != "done" || !slices.Equal(codeGaps(sc9), []string{"Go:."}) {
		t.Errorf("go.mod only: %+v gaps %v", sc9, codeGaps(sc9))
	}
}

// TestSASTLooseGoE2E: gosec also checks Go files outside any module, next to a module or in a tree without one, so a
// go.mod that goes away closes no finding. A loose folder it can't load is a blind gap (no module cache hint: the go
// command reads the cache only for a module), and its findings are fixed once it loads again without them. Needs
// DATABASE_URL, BERITE_VULNDB_DIR, Docker and the gosec and Opengrep images.
func TestSASTLooseGoE2E(t *testing.T) {
	root := t.TempDir()
	s, _ := e2eService(t, root)
	s.Images["gosec"], s.Images["opengrep"] = os.Getenv("BERITE_GOSEC_IMAGE"), os.Getenv("BERITE_OPENGREP_IMAGE")
	s.OpengrepRules, _ = filepath.Abs("testdata/merge/rules-js") // no Go rules: a finding is gosec's alone
	app := filepath.Join(root, "app")
	// deliberately vulnerable fixture text for the scanner; never run
	bad := "package main\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n)\n\nfunc main() { _ = exec.Command(os.Args[1]).Run() }\n"
	writeFiles(t, app, map[string]string{"mod/go.mod": "module example.test/mod\n\ngo 1.22\n", "mod/main.go": bad, "tools/main.go": bad})
	check := func(step string, fixed bool, want, wantGaps map[string]string) {
		t.Helper()
		sc := runScan(t, jobCtx(t), s, app, true)
		got := map[string]string{} // file → status of its G204
		for _, r := range sastRows(t, jobCtx(t), s.Pool, app) {
			if r.sources == "gosec:G204" {
				got[r.file] = r.status
			}
		}
		var all []coverageGap
		json.Unmarshal(sc.CoverageGaps, &all)
		gaps := map[string]string{}
		for _, g := range all {
			if g.Check == "code" {
				gaps[g.File] = g.Reason + g.Fix
			}
		}
		if sc.Status != "done" || (*sc.FixedFindings > 0) != fixed || !maps.Equal(got, want) || !maps.Equal(gaps, wantGaps) {
			t.Errorf("%s: %s, %d fixed, G204 %v, code gaps %v; want fixed %t, %v, %v", step, sc.Status, *sc.FixedFindings, got, gaps, fixed, want, wantGaps)
		}
	}
	both := map[string]string{"mod/main.go": "open", "tools/main.go": "open"}
	check("a module and a loose folder", false, both, map[string]string{})
	os.Remove(filepath.Join(app, "mod", "go.mod"))
	check("no go.mod left", false, both, map[string]string{})
	// two packages in one folder: gosec loads neither
	writeFiles(t, app, map[string]string{"tools/main.go": "package main\n\nfunc main() {}\n", "tools/b.go": "package other\n"})
	check("a loose folder gosec can't load", false, both, map[string]string{"tools": gosecLoadGap})
	os.Remove(filepath.Join(app, "tools", "b.go"))
	check("it loads again, the call gone", true, map[string]string{"mod/main.go": "open", "tools/main.go": "fixed"}, map[string]string{})
}

// nrCounts reads sast_not_reported with a null tool entry (its results are missing) as 0.
type nrCounts struct {
	Count  int            `json:"count"`
	ByTool map[string]int `json:"by_tool"`
	Min    string         `json:"min_severity"`
}

// TestSASTCapE2E: a SAST scanner over its report cap, then all three over the output cap, each becomes one blind
// "." code gap naming the tool and the cap; the scan ends done, the other scanners' findings are stored, the dropped
// tool's earlier findings stay open (a line removed meanwhile is not fixed) and its not-reported count is null. With the
// caps back, that line is fixed. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the Bandit, gosec and Opengrep images.
func TestSASTCapE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["bandit"], s.Images["gosec"], s.Images["opengrep"] = os.Getenv("BERITE_BANDIT_IMAGE"), os.Getenv("BERITE_GOSEC_IMAGE"), os.Getenv("BERITE_OPENGREP_IMAGE")
	// JavaScript rules only: Opengrep reports web.js alone, so only Bandit goes over the report cap at scan 2
	s.OpengrepRules, _ = filepath.Abs("testdata/merge/rules-js")
	s.SASTMinSeverity = "low"
	app := filepath.Join(root, "app")
	os.MkdirAll(filepath.Join(app, "gox"), 0o700)
	// deliberately vulnerable fixture text for the scanners; never run
	py := "import hashlib\nimport subprocess\n\n\ndef run(cmd):\n    subprocess.call(cmd, shell=True)\n\n\ndef h(b):\n    return hashlib.md5(b).hexdigest()\n\n\ndef e(s):\n    return eval(s)\n"
	for f, body := range map[string]string{"app.py": py, "Dockerfile": "FROM alpine:3.20\nRUN echo hi\n",
		"web.js": "module.exports = (req) => eval(req.query.x)\n", "gox/go.mod": "module example.test/gox\n\ngo 1.22\n",
		"gox/main.go": "package main\n\nimport (\n	\"os\"\n	\"os/exec\"\n)\n\nfunc main() { _ = exec.Command(os.Args[1]).Run() }\n"} {
		if err := os.WriteFile(filepath.Join(app, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	type item struct {
		Asset, Scanner, Status string
		RuleID                 string `json:"rule_id"`
	}
	open := func() map[string]int { // scanner → its open findings; "B307" → 1 while B307 is open
		var out struct{ Findings []item }
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&status=all").Body.Bytes(), &out)
		m := map[string]int{}
		for _, f := range out.Findings {
			if f.Asset == app && f.Status == "open" {
				m[f.Scanner]++
			}
			if f.Asset == app && (f.RuleID == "B307" || f.RuleID == "G702") && f.Status == "open" {
				m[f.RuleID]++
			}
		}
		return m
	}
	codeGaps := func(sc scanRow) map[string]string { // ecosystem:file → reason
		var gaps []coverageGap
		json.Unmarshal(sc.CoverageGaps, &gaps)
		m := map[string]string{}
		for _, g := range gaps {
			if g.Check == "code" {
				m[g.Ecosystem+":"+g.File] = g.Reason
			}
		}
		return m
	}
	sc1 := runScan(t, ctx, s, app, true)
	first := open()
	t.Logf("open %v, by kind %s, gaps %v", first, sc1.ByKind, codeGaps(sc1))
	if sc1.Status != "done" || first["bandit"] != 4 || first["B307"] != 1 || first["gosec"] < 1 || first["gosec"] > 2 ||
		first["opengrep"] < 1 || first["opengrep"] > 2 || first["trivy"] < 1 || len(codeGaps(sc1)) != 0 {
		t.Fatalf("scan 1: %+v %s, open %v, gaps %v", sc1, sc1.ByKind, first, codeGaps(sc1))
	}
	// the eval line removed (a normal scan fixes B307), and Bandit's 3 reports over a report cap of 2
	os.WriteFile(filepath.Join(app, "app.py"), []byte(strings.Replace(py, "    return eval(s)\n", "    return s\n", 1)), 0o600)
	defer func(o int64, r int) { maxSASTOutput, maxSASTReports = o, r }(maxSASTOutput, maxSASTReports)
	maxSASTReports = 2
	sc2 := runScan(t, ctx, s, app, true)
	want := map[string]string{"Python:.": "Bandit's report had over 2 findings, so Bandit's results are missing from this scan and its earlier findings stay open"}
	if sc2.Status != "done" || *sc2.FixedFindings != 0 || fmt.Sprint(codeGaps(sc2)) != fmt.Sprint(want) || !maps.Equal(open(), first) ||
		!strings.Contains(string(sc2.NotReported), `"bandit":null`) || strings.Contains(string(sc2.NotReported), `"gosec":null`) {
		t.Errorf("report cap: %+v %s, open %v, gaps %v, not reported %s", sc2, sc2.ByKind, open(), codeGaps(sc2), sc2.NotReported)
	}
	// every SAST scanner over an output cap of 100 bytes: three gaps, still done, trivy's and gitleaks' results stored
	maxSASTReports, maxSASTOutput = 20000, 100
	sc3 := runScan(t, ctx, s, app, true)
	g3 := codeGaps(sc3)
	if sc3.Status != "done" || *sc3.FixedFindings != 0 || len(g3) != 3 || !maps.Equal(open(), first) ||
		g3["Go:."] != "gosec's report was over 0 MB, so gosec's results are missing from this scan and its earlier findings stay open" ||
		!strings.HasPrefix(g3["Code:."], "Opengrep's report was over") || !strings.HasPrefix(g3["Python:."], "Bandit's report was over") ||
		strings.Contains(string(sc3.ByKind), `"iac":0`) || !strings.Contains(string(sc3.NotReported), `{"gosec":null,"bandit":null,"opengrep":null}`) {
		t.Errorf("output cap: %+v %s, open %v, gaps %v", sc3, sc3.ByKind, open(), g3)
	}
	// caps back: B307 is fixed now
	maxSASTOutput = 64 << 20
	sc4 := runScan(t, ctx, s, app, true)
	if sc4.Status != "done" || *sc4.FixedFindings != 1 || open()["B307"] != 0 || open()["bandit"] != 3 || len(codeGaps(sc4)) != 0 {
		t.Errorf("caps back: %+v, open %v, gaps %v", sc4, open(), codeGaps(sc4))
	}
	// gosec loads nothing of the tree (its root go.mod wants Go 1.99): a blind "." gap, gosec's results missing
	// (by_tool null, so a PR/MR gets error), its findings kept open
	os.WriteFile(filepath.Join(app, "go.mod"), []byte("module example.test/app\n\ngo 1.99\n"), 0o600)
	os.WriteFile(filepath.Join(app, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600)
	sc5 := runScan(t, ctx, s, app, true)
	if sc5.Status != "done" || *sc5.FixedFindings != 0 || codeGaps(sc5)["Go:."] != gosecLoadGap || open()["gosec"] != first["gosec"] ||
		!strings.Contains(string(sc5.NotReported), `"gosec":null`) {
		t.Errorf("gosec blind: %+v, open %v, gaps %v, not reported %s", sc5, open(), codeGaps(sc5), sc5.NotReported)
	}
	// A normal non-vendored module (sub/ imports a required module: offline, a non-blind types gap) reports
	// G702; then a 70 MB identifier gets gosec's compile killed (its "" error next to the sub/ key): still blind, G702
	// stays open
	for f, body := range map[string]string{"go.mod": "module example.test/app\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n",
		"go.sum":   "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\ngithub.com/pkg/errors v0.9.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=\n",
		"main.go":  "package main\n\nimport (\n	\"os\"\n	\"os/exec\"\n)\n\nfunc main() { exec.Command(os.Args[1]).Run() }\n",
		"sub/x.go": "package sub\n\nimport \"github.com/pkg/errors\"\n\nfunc W(e error) error { return errors.Wrap(e, \"w\") }\n"} {
		os.MkdirAll(filepath.Join(app, "sub"), 0o700)
		if err := os.WriteFile(filepath.Join(app, f), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sc6 := runScan(t, ctx, s, app, true)
	six := open()
	if sc6.Status != "done" || six["G702"] < 1 || codeGaps(sc6)["Go:sub"] != gosecTypesGap || codeGaps(sc6)["Go:."] != "" ||
		strings.Contains(string(sc6.NotReported), `"gosec":null`) {
		t.Errorf("goom9 a: %+v, open %v, gaps %v, not reported %s", sc6, six, codeGaps(sc6), sc6.NotReported)
	}
	n := "F" + strings.Repeat("a", 70<<20) // a param-less function does not kill compile; this one does
	if err := os.WriteFile(filepath.Join(app, "big.go"), []byte("package main\n\nimport \"strings\"\n\nfunc init() { "+n+"(\"x\") }\n\nfunc "+n+"(s string) { strings.ToUpper(s) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Sandboxes get no swap (as in production), so this is the same on every host: at the default 1 GiB the compile is
	// killed and gosec itself still writes its report
	sc7 := runScan(t, ctx, s, app, true)
	if sc7.Status != "done" || *sc7.FixedFindings != 0 || codeGaps(sc7)["Go:."] != gosecTreeGap || !maps.Equal(open(), six) ||
		!strings.Contains(string(sc7.NotReported), `"gosec":null`) {
		t.Errorf("goom9 b: %+v, open %v, gaps %v, not reported %s", sc7, open(), codeGaps(sc7), sc7.NotReported)
	}
}
