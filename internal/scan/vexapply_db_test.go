package scan

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// vexDB is a Service on DATABASE_URL (migrated) whose findings, scans and VEX documents on assets starting with
// prefix are deleted afterwards; it skips without DATABASE_URL.
func vexDB(t *testing.T, prefix string) (*Service, context.Context) {
	t.Helper()
	u := os.Getenv("DATABASE_URL")
	if u == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	pool, err := db.Open(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c := context.Background()
		pool.Exec(c, "DELETE FROM vex_document WHERE starts_with(asset, $1)", prefix)
		pool.Exec(c, "DELETE FROM finding WHERE starts_with(asset, $1)", prefix)
		pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE starts_with(path, $1))", prefix)
		pool.Exec(c, "DELETE FROM import_component WHERE scan_id IN (SELECT id FROM scan WHERE starts_with(path, $1))", prefix)
		pool.Exec(c, "DELETE FROM scan WHERE starts_with(path, $1)", prefix)
		pool.Close()
	})
	return &Service{Pool: pool, BlobDir: t.TempDir()}, ctx
}

// vexState is "<title>=<status>[:<reason>][ vex=<status>@<source>]" per finding of asset, by title.
func vexState(t *testing.T, s *Service, ctx context.Context, asset string) string {
	t.Helper()
	rows, err := s.Pool.Query(ctx, `SELECT title || '=' || status || coalesce(':' || ignored_reason, '') ||
		coalesce(' vex=' || (vex->>'status') || '@' || (vex->>'source'), '') FROM finding WHERE asset = $1 ORDER BY title`, asset)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		var x string
		rows.Scan(&x)
		out = append(out, x)
	}
	return strings.Join(out, " ")
}

func openVEXDoc(id string, version int, ts string, stmts ...string) string {
	return `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"` + id + `","author":"vendor psirt","timestamp":"` + ts +
		`","version":` + strconv.Itoa(version) + `,"statements":[` + strings.Join(stmts, ",") + `]}`
}

func ovStmt(vuln, purl, status, extra string) string {
	return `{"vulnerability":{"name":"` + vuln + `"},"products":[{"@id":"` + purl + `"}],"status":"` + status + `"` + extra + `}`
}

// The VEX lifecycle on one asset, through the worker step (scanVEX, before .beriteignore, finish and SARIF) and the
// api routes: a repo .openvex.json ignores by alias (reason vex, SARIF inSource), never a MAL- finding (a gap) or a
// hand-made ignore; an affected statement keeps its finding open with vex set (SARIF properties.vex); VEX wins over
// .beriteignore. An upload with a later statement applies at once, its document id again is a 409, and the scan
// summary counts it; the repo file removed reopens on the next scan; DELETE reopens at once.
func TestVEXLifecycle(t *testing.T) {
	asset := "/test-vex-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	s, ctx := vexDB(t, asset)
	all := map[string]up{
		"A": {kind: "dependency", scanner: "grype", ruleID: "CVE-2021-23337", aliases: []string{"CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"}, purl: "pkg:npm/lodash@4.17.15", file: "lib/package-lock.json", severity: "high"},
		"B": {kind: "dependency", scanner: "grype", ruleID: "CVE-2020-8203", purl: "pkg:npm/lodash@4.17.15", file: "package-lock.json", severity: "high"},
		"H": {kind: "dependency", scanner: "grype", ruleID: "CVE-2026-1111", purl: "pkg:npm/x@1.0.0", file: "package-lock.json", severity: "low"},
		"M": {kind: "dependency", scanner: "osv-scanner", ruleID: "MAL-2025-1234", purl: "pkg:npm/evil@1.0.0", file: "package-lock.json", severity: "critical"},
		"S": {kind: "secret", scanner: "gitleaks", ruleID: "CVE-2020-8203", file: "a.txt", line: 1, severity: "high"},
		"Y": {kind: "dependency", scanner: "grype", ruleID: "CVE-2026-2222", purl: "pkg:npm/y@2.0.0", file: "vendor/package-lock.json", severity: "medium"},
	}
	repoFile := openVEXDoc("https://example.com/vex/app", 1, "2026-11-01T00:00:00Z",
		ovStmt("GHSA-35jh-r3h4-6jhm", "pkg:npm/lodash@4.17.15", "not_affected", `,"justification":"vulnerable_code_not_in_execute_path","impact_statement":"template() is never called"`),
		ovStmt("CVE-2020-8203", "pkg:npm/lodash", "affected", `,"action_statement":"upgrade to 4.17.21"`),
		ovStmt("CVE-2026-1111", "pkg:npm/x@1.0.0", "affected", ""), // hand-ignored: not counted as affected, it isn't open
		ovStmt("MAL-2025-1234", "pkg:npm/evil@1.0.0", "not_affected", `,"justification":"component_not_present"`),
		ovStmt("CVE-2026-2222", "pkg:npm/y@2.0.0", "fixed", `,"impact_statement":"backported in 2.0.0-1"`),
		ovStmt("CVE-2099-0001", "pkg:npm/nothing@1.0.0", "not_affected", ""))
	scan := func(files []vexFile, ignore string) (sc scanRow, sarif string) {
		t.Helper()
		var id int64
		if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, 'grype', 'running') RETURNING id", asset).Scan(&id); err != nil {
			t.Fatal(err)
		}
		queue, flush := s.upserter(ctx, id, "", asset)
		for k, u := range all {
			u.key, u.title = asset+k, k
			if err := queue(u); err != nil {
				t.Fatal(err)
			}
		}
		if err := flush(); err != nil {
			t.Fatal(err)
		}
		gaps, err := s.scanVEX(ctx, id, asset, asset, [][]vexFile{files})
		if err != nil {
			t.Fatal(err)
		}
		igaps, err := s.applyIgnoreFile(ctx, id, asset, ignoreSrc{data: &ignore, files: []string{"vendor/package-lock.json", "a", "b", "c"}})
		if err == nil {
			err = s.writeSARIF(ctx, id, filepath.Join(s.BlobDir, strconv.FormatInt(id, 10)+".sarif"))
		}
		if err == nil {
			err = s.finish(ctx, id, asset, len(all), nil, append(gaps, igaps...))
		}
		if err != nil {
			t.Fatal(err)
		}
		json.Unmarshal(call(t, s.Get, "/v1/scans/x", "id", strconv.FormatInt(id, 10)).Body.Bytes(), &sc)
		b, _ := os.ReadFile(filepath.Join(s.BlobDir, strconv.FormatInt(id, 10)+".sarif"))
		return sc, string(b)
	}

	// 0. No VEX: all open, scan.vex null. H is then ignored by hand.
	if sc, _ := scan(nil, ""); string(sc.VEX) != "null" || *sc.Findings != 6 {
		t.Fatalf("scan 0: vex %s, %d open", sc.VEX, *sc.Findings)
	}
	s.Pool.Exec(ctx, `UPDATE finding SET status = 'ignored', ignored_reason = 'accepted_risk', ignored_at = now() WHERE key = $1`, asset+"H")

	// 1. The repo's .openvex.json, and a .beriteignore whose vendor/ pattern also covers Y.
	sc, sarif := scan([]vexFile{{name: vexFileName, data: repoFile}}, "vendor/\n")
	want := "A=ignored:vex vex=not_affected@.openvex.json B=open vex=affected@.openvex.json H=ignored:accepted_risk vex=affected@.openvex.json " +
		"M=open vex=not_affected@.openvex.json S=open Y=ignored:vex vex=fixed@.openvex.json"
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	var sum vexSummary
	json.Unmarshal(sc.VEX, &sum)
	if got := vexState(t, s, ctx, asset); got != want || *sc.Findings != 3 ||
		sum != (vexSummary{Files: 1, Statements: 6, Ignored: 2, Affected: 1, Unmatched: 1, Versionless: 1}) ||
		len(gaps) != 1 || gaps[0].Check != "vex" || gaps[0].Reason != vexMalwareReason || gaps[0].Examples[0] != "MAL-2025-1234" {
		t.Errorf("scan 1:\n got %s\nwant %s\n%d open, vex %s, gaps %s", got, want, *sc.Findings, sc.VEX, sc.CoverageGaps)
	}
	var note string
	s.Pool.QueryRow(ctx, "SELECT ignored_note FROM finding WHERE key = $1", asset+"A").Scan(&note)
	for _, w := range []string{
		`"suppressions":[{"kind":"inSource","status":"accepted","justification":"vex: not_affected (vulnerable_code_not_in_execute_path): template() is never called"}]`,
		`"suppressions":[{"kind":"inSource","status":"accepted","justification":"vex: fixed: backported in 2.0.0-1"}]`,
		`"vex":{"action":"upgrade to 4.17.21","status":"affected"}`,
		`"vex":{"files":1,"ignored":2,"affected":1,`,
	} {
		if !strings.Contains(sarif, w) {
			t.Errorf("SARIF lacks %s:\n%s", w, sarif)
		}
	}
	if note != "vulnerable_code_not_in_execute_path: template() is never called" {
		t.Errorf("A's note %q", note)
	}

	// 2. An upload says B is not affected, later than the repo file's affected: ignored at once, source upload.
	hdr := map[string]string{"Content-Type": "application/openvex+json"}
	upload := openVEXDoc("https://vendor.example/vex/1", 2, "2026-11-20T00:00:00Z",
		ovStmt("CVE-2020-8203", "pkg:npm/lodash@4.17.15", "not_affected", `,"justification":"inline_mitigations_already_exist"`),
		ovStmt("CVE-2099-0002", "pkg:npm/nothing@1.0.0", "fixed", ""))
	code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), upload, hdr)
	var out struct{ ID, Statements, Matched, Ignored, Unmatched int }
	json.Unmarshal(b, &out)
	if code != 201 || out.Statements != 2 || out.Matched != 1 || out.Ignored != 1 || out.Unmatched != 1 ||
		!strings.Contains(vexState(t, s, ctx, asset), "B=ignored:vex vex=not_affected@upload") {
		t.Fatalf("upload: %d %s; %s", code, b, vexState(t, s, ctx, asset))
	}
	if code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), upload, hdr); code != 409 {
		t.Errorf("same id and version again: %d %s, want 409", code, b)
	}
	if code, b := req(s.PostVEX, "POST", "/v1/vex?asset=/nope", upload, hdr); code != 400 || !strings.Contains(string(b), "unknown asset") {
		t.Errorf("unknown asset: %d %s", code, b)
	}
	if code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), `{"statements":[]}`, hdr); code != 400 || !strings.Contains(string(b), "invalid VEX") {
		t.Errorf("not VEX: %d %s", code, b)
	}
	if code, _ := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), upload, map[string]string{"Content-Type": "text/plain"}); code != 415 {
		t.Errorf("text/plain: %d", code)
	}
	code, b = req(s.ListVEX, "GET", "/v1/vex?asset="+url.QueryEscape(asset), "", nil)
	if code != 200 || !strings.Contains(string(b), `"source":"upload"`) || !strings.Contains(string(b), `"statements":2,"matched":1`) {
		t.Errorf("list: %d %s", code, b)
	}

	// 3. The repo file is gone: A reopens; Y reopens and .beriteignore takes it; B keeps the upload's ignore.
	sc, _ = scan(nil, "vendor/\n")
	want = "A=open B=ignored:vex vex=not_affected@upload H=ignored:accepted_risk M=open S=open Y=ignored:ignore_file"
	sum = vexSummary{}
	json.Unmarshal(sc.VEX, &sum)
	if got := vexState(t, s, ctx, asset); got != want || sum != (vexSummary{Documents: 1, Statements: 2, Ignored: 1, Unmatched: 1}) {
		t.Errorf("scan 3:\n got %s\nwant %s\nvex %s", got, want, sc.VEX)
	}

	// 4. DELETE: B reopens at once; an unknown id is a 404.
	if code, b := req(s.DeleteVEX, "DELETE", "/v1/vex/x", "", nil, "id", strconv.Itoa(out.ID)); code != 204 {
		t.Fatalf("delete: %d %s", code, b)
	}
	if got := vexState(t, s, ctx, asset); !strings.Contains(got, "B=open ") || strings.Contains(got, "vex=") {
		t.Errorf("after delete: %s", got)
	}
	if code, _ := req(s.DeleteVEX, "DELETE", "/v1/vex/x", "", nil, "id", strconv.Itoa(out.ID)); code != 404 {
		t.Errorf("delete again: %d, want 404", code)
	}
}

// A PR's new findings that VEX ignored are counted in its status and comment, like those .beriteignore ignored, so a
// review sees them; they don't fail the status.
func TestFeedbackVEX(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	asset := "https://github.com/" + owner + "/app"
	var id int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, ref, pr, status) VALUES ($1, $2, $3, 5, 'done') RETURNING id`,
		asset, scanners, randHex(20)).Scan(&id); err != nil {
		t.Fatal(err)
	}
	u := up{key: randHex(8) + "#pr/5", kind: "dependency", scanner: "grype", ruleID: "CVE-2021-23337", title: "lodash", file: "package-lock.json",
		purl: "pkg:npm/lodash@4.17.15", severity: "high"}
	if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(u, asset+"#pr/5", id)...); err != nil {
		t.Fatal(err)
	}
	s.Pool.Exec(ctx, `UPDATE finding SET status = 'ignored', ignored_reason = 'vex', ignored_at = now() WHERE asset = $1`, asset+"#pr/5")
	state, desc, body, err := s.summary(ctx, id, "done", nil, randHex(20), "")
	if err != nil || state != "success" || desc != "0 new (0 critical/high), 0 open, 1 ignored by VEX" || !strings.Contains(body, "**1 new ignored by VEX.**") {
		t.Errorf("status: %v %q %q\n%s", err, state, desc, body)
	}
}

// cloneBases runs cloneScript with host git and sh on the file:// remote src, as clone does in its sandbox: ref is
// scanned, branches are the PR's target and the default branch. It returns the checkout and the VEX trees clone
// hands run (a branch at the same commit as the one before it left out).
func cloneBases(t *testing.T, src, ref, branches string) (out string, trees [][]vexFile) {
	t.Helper()
	tmp := t.TempDir()
	out, scratch := filepath.Join(tmp, "out"), filepath.Join(tmp, "tmp")
	os.MkdirAll(out, 0o700)
	os.MkdirAll(scratch, 0o700)
	script := strings.Replace(strings.ReplaceAll(cloneScript, "/tmp/", scratch+"/"), "cd /out", "cd "+out, 1)
	cmd := exec.Command("sh", "-c", script, "sh", "file://"+src, ref, "1000000", "1000", branches, strconv.Itoa(maxIgnoreBytes+1), ref)
	cfg := append([]string{"protocol.file.allow=always"}, cloneConfig...)
	cmd.Env = []string{"HOME=" + tmp, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_COUNT=" + strconv.Itoa(len(cfg))}
	for i, c := range cfg {
		k, v, _ := strings.Cut(c, "=")
		cmd.Env = append(cmd.Env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, k), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, v))
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("cloneScript: %v\n%s", err, stderr.String())
	}
	_, sections, _ := strings.Cut(string(b), "\n"+baseMarker+"\n")
	bases, err := parseBases(baseMarker + "\n" + sections)
	if err != nil {
		t.Fatalf("parseBases: %v\n%s", err, b)
	}
	for i, base := range bases {
		if i == 0 || base.commit != bases[i-1].commit {
			trees = append(trees, base.vex)
		}
	}
	return out, trees
}

// A hostile PR adds .vex/hide.json and .openvex.json saying its new lodash finding is not_affected: the PR scan reads
// the target branch's VEX files (through cloneScript, as the worker does), so the finding stays open although the
// files are in the checkout. Into a non-default branch that has the statement while main has not, it stays open too
// (the stricter of the two); once both have it, it is ignored. A folder and a symlink in the target's .vex/ are gaps.
func TestVEXPullRequestRule(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git on the host:", err)
	}
	base := "https://github.com/vexpr" + strconv.FormatInt(time.Now().UnixNano(), 10) + "/app"
	s, ctx := vexDB(t, base)
	src := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command(gitBin, args...)
		cmd.Dir, cmd.Env = src, []string{"HOME=" + src, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org"}
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, b)
		}
	}
	write := func(name, body string) {
		os.MkdirAll(filepath.Dir(filepath.Join(src, name)), 0o700)
		os.WriteFile(filepath.Join(src, name), []byte(body), 0o600)
	}
	hide := openVEXDoc("https://example.com/vex/hide", 1, "2026-11-01T00:00:00Z",
		ovStmt("CVE-2021-23337", "pkg:npm/lodash@4.17.15", "not_affected", `,"justification":"component_not_present"`))
	git("init", "-q", "-b", "main")
	git("config", "uploadpack.allowFilter", "true")
	write("package.json", `{"name":"fx"}`)
	git("add", "-A")
	git("commit", "-q", "-m", "main")
	git("checkout", "-q", "-b", "release")
	write(".vex/release.json", hide)
	write(".vex/nested/x.json", hide)
	os.Symlink("release.json", filepath.Join(src, ".vex/link.json"))
	git("add", "-A")
	git("commit", "-q", "-m", "release")
	git("checkout", "-q", "-b", "feature", "main")
	write(".vex/hide.json", hide)
	write(vexFileName, hide)
	write("package-lock.json", `{"lockfileVersion":3}`)
	git("add", "-A")
	git("commit", "-q", "-m", "hostile")
	git("checkout", "-q", "main") // the remote's HEAD is its default branch, as on a forge

	// The PR's own finding, as its scan stores it, then the VEX step with the trees clone gives run.
	prScan := func(trees [][]vexFile) (state string, gaps []coverageGap) {
		t.Helper()
		var id int64
		if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status, pr) VALUES ($1, 'grype', 'running', 9) RETURNING id", base).Scan(&id); err != nil {
			t.Fatal(err)
		}
		queue, flush := s.upserter(ctx, id, "#pr/9", base+"#pr/9")
		queue(up{key: base + "lodash", kind: "dependency", scanner: "grype", ruleID: "CVE-2021-23337", purl: "pkg:npm/lodash@4.17.15",
			file: "package-lock.json", severity: "high", title: "lodash"})
		if err := flush(); err != nil {
			t.Fatal(err)
		}
		gaps, err := s.scanVEX(ctx, id, base, base+"#pr/9", trees)
		if err != nil {
			t.Fatal(err)
		}
		return vexState(t, s, ctx, base+"#pr/9"), gaps
	}

	out, trees := cloneBases(t, src, "feature", "main HEAD")
	if _, err := os.Stat(filepath.Join(out, ".vex/hide.json")); err != nil {
		t.Fatalf("the head's .vex/hide.json is not in the checkout: %v", err)
	}
	if len(trees) != 1 || len(trees[0]) != 0 {
		t.Fatalf("PR into main: VEX trees %+v, want main's (none)", trees)
	}
	if got, _ := prScan(trees); got != "lodash=open" {
		t.Errorf("hostile PR into main: %s, want lodash=open (its own .vex/ file must not apply)", got)
	}

	// Into release, which has the statement while main has not: still open. The folder and the symlink are gaps.
	_, trees = cloneBases(t, src, "feature", "release HEAD")
	got, gaps := prScan(trees)
	files := []string{}
	for _, g := range gaps {
		files = append(files, g.File+": "+g.Examples[0])
	}
	if got != "lodash=open" || len(trees) != 2 || strings.Join(files, " | ") !=
		".vex/link.json: not a regular file (git mode 120000) | .vex/nested: a folder: only files right inside .vex/ are read" {
		t.Errorf("PR into release: %s, gaps %v", got, files)
	}

	// main gets the statement too: both agree, so the PR's finding is ignored, by the target's file.
	write(".vex/main.json", hide)
	git("add", "-A")
	git("commit", "-q", "-m", "main vex")
	_, trees = cloneBases(t, src, "feature", "release HEAD")
	if got, _ := prScan(trees); got != "lodash=ignored:vex vex=not_affected@.vex/release.json" {
		t.Errorf("PR into release, both branches agree: %s", got)
	}
	_, trees = cloneBases(t, src, "feature", "main HEAD")
	if got, _ := prScan(trees); got != "lodash=ignored:vex vex=not_affected@.vex/main.json" {
		t.Errorf("PR into main with main's file: %s", got)
	}
}

// VEX embedded in an uploaded CycloneDX SBOM (vulnerabilities[].analysis) is stored with the import, its affects
// resolved through a component's bom-ref or a BOM-Link, and applied by the SBOM scan: not_affected ignores, exploitable
// stays open with vex set. The product's next SBOM, without VEX, replaces it and the finding reopens. An analysis with
// an unknown state is a 400 and stores nothing.
func TestSBOMEmbeddedVEX(t *testing.T) {
	product := "vex-sbom-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	asset := sbomAsset(product)
	s, ctx := vexDB(t, asset)
	sbom := func(vulns string) string {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79","version":1,
		"metadata":{"timestamp":"2026-11-25T00:00:00Z","authors":[{"name":"acme psirt"}],"component":{"type":"application","name":"app","version":"1.0"}},
		"components":[{"bom-ref":"lodash-ref","type":"library","name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15"},
			{"bom-ref":"pkg:npm/minimist@1.2.5","type":"library","name":"minimist","version":"1.2.5","purl":"pkg:npm/minimist@1.2.5"}]` + vulns + `}`
	}
	vex := `,"vulnerabilities":[
		{"id":"CVE-2021-23337","analysis":{"state":"not_affected","justification":"code_not_reachable","detail":"no templates"},"affects":[{"ref":"lodash-ref"}]},
		{"id":"CVE-2021-44906","analysis":{"state":"exploitable","response":["update"]},"affects":[{"ref":"urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#pkg:npm/minimist@1.2.5"}]},
		{"id":"CVE-2020-8203","ratings":[{"score":7.4}]}]`
	hdr := map[string]string{"Content-Type": "application/vnd.cyclonedx+json"}
	importSBOM := func(body string) int64 {
		t.Helper()
		code, b := req(s.Import, "POST", "/v1/imports?name="+url.QueryEscape(product), body, hdr)
		var out struct{ ID int64 }
		json.Unmarshal(b, &out)
		if code != 202 {
			t.Fatalf("import: %d %s", code, b)
		}
		return out.ID
	}
	match := func(id int64) string { // the SBOM scan's findings, then its VEX step
		t.Helper()
		queue, flush := s.upserter(ctx, id, "", asset)
		for _, u := range []up{{kind: "dependency", ruleID: "CVE-2021-23337", purl: "pkg:npm/lodash@4.17.15", title: "lodash"},
			{kind: "dependency", ruleID: "CVE-2021-44906", purl: "pkg:npm/minimist@1.2.5", title: "minimist"}} {
			u.key, u.scanner, u.file, u.severity = asset+u.title, "grype", ".", "high"
			queue(u)
		}
		if err := flush(); err != nil {
			t.Fatal(err)
		}
		if _, err := s.scanVEX(ctx, id, asset, asset, nil); err != nil {
			t.Fatal(err)
		}
		return vexState(t, s, ctx, asset)
	}

	id := importSBOM(sbom(vex))
	var docID, stmts int
	var source string
	if err := s.Pool.QueryRow(ctx, `SELECT d.id, d.source, (SELECT count(*) FROM vex_statement WHERE document_id = d.id) FROM vex_document d
		WHERE asset = $1 AND scan_id = $2`, asset, id).Scan(&docID, &source, &stmts); err != nil || source != "sbom" || stmts != 2 {
		t.Fatalf("stored: %s, %d statements, %v", source, stmts, err)
	}
	if got := match(id); got != "lodash=ignored:vex vex=not_affected@sbom minimist=open vex=affected@sbom" {
		t.Errorf("SBOM scan: %s", got)
	}
	code, b := req(s.ListVEX, "GET", "/v1/vex?asset="+url.QueryEscape(asset), "", nil)
	if code != 200 || !strings.Contains(string(b), `"source":"sbom","scan_id":`+strconv.FormatInt(id, 10)) || !strings.Contains(string(b), `"author":"acme psirt"`) {
		t.Errorf("list: %d %s", code, b)
	}

	// The product's next SBOM has no VEX: its earlier VEX goes, and the next scan reopens lodash.
	id = importSBOM(sbom(""))
	if got := match(id); got != "lodash=open minimist=open" {
		t.Errorf("next SBOM without VEX: %s", got)
	}

	// An analysis state CycloneDX doesn't have: 400, nothing stored.
	bad := strings.Replace(vex, `"state":"not_affected"`, `"state":"maybe"`, 1)
	if code, b := req(s.Import, "POST", "/v1/imports?name="+url.QueryEscape(product), sbom(bad), hdr); code != 400 || !strings.Contains(string(b), "invalid VEX") {
		t.Errorf("bad analysis state: %d %s", code, b)
	}
	var n int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM vex_document WHERE asset = $1`, asset).Scan(&n)
	if n != 0 {
		t.Errorf("%d VEX documents after the refused import", n)
	}
}

// vexScan stores ups (dependency findings, by key; the key is the title unless one is given) as one scan of asset,
// then runs its VEX step with the repo VEX files; it returns the gaps and scan.vex.
func vexScan(t *testing.T, s *Service, ctx context.Context, asset string, ups map[string]up, files []vexFile) ([]coverageGap, vexSummary) {
	t.Helper()
	var id int64
	if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, 'grype', 'running') RETURNING id", asset).Scan(&id); err != nil {
		t.Fatal(err)
	}
	queue, flush := s.upserter(ctx, id, "", asset)
	for k, u := range ups {
		u.key, u.kind, u.file, u.severity, u.title = asset+k, "dependency", "package-lock.json", "high", cmp.Or(u.title, k)
		u.scanner = cmp.Or(u.scanner, "grype")
		queue(u)
	}
	if err := flush(); err != nil {
		t.Fatal(err)
	}
	gaps, err := s.scanVEX(ctx, id, asset, asset, [][]vexFile{files})
	if err != nil {
		t.Fatal(err)
	}
	var b []byte
	var sum vexSummary
	s.Pool.QueryRow(ctx, "SELECT vex FROM scan WHERE id = $1", id).Scan(&b)
	json.Unmarshal(b, &sum)
	return gaps, sum
}

var minimist = map[string]up{"minimist": {ruleID: "CVE-2021-44906", purl: "pkg:npm/minimist@1.2.5"}}

// An asset's VEX documents together get one document's limits (10,000 statements, 8 MiB stored): applying VEX loads
// them all at once, and seven documents near the per-document cap got the api OOM-killed. Past that an upload is a
// 400 that says what to do; a new version of a document still replaces it, and a delete makes room.
func TestVEXAssetCap(t *testing.T) {
	asset := "/test-vexdocs-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	s, ctx := vexDB(t, asset)
	post := func(body string) (int, string) {
		code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), body, map[string]string{"Content-Type": "application/openvex+json"})
		return code, strings.TrimSpace(string(b))
	}
	many := func(id string, n int) string { // n statements with almost nothing stored
		ps := make([]map[string]string, n)
		for i := range ps {
			ps[i] = map[string]string{"@id": fmt.Sprintf("pkg:npm/x@1.0.%d", i)}
		}
		b, _ := json.Marshal(map[string]any{"@context": "https://openvex.dev/ns/v0.2.0", "@id": id, "timestamp": "2026-12-01T00:00:00Z", "version": 1,
			"statements": []any{map[string]any{"vulnerability": map[string]any{"name": "CVE-1"}, "products": ps, "status": "not_affected"}}})
		return string(b)
	}
	const full = `{"error":"this asset's VEX documents together would be over 1000 documents, 10000 statements or 8 MiB stored: delete or merge documents first"}`
	vexScan(t, s, ctx, asset, minimist, nil)
	var out struct{ ID int }
	code, b := post(heavyVEX("https://v/heavy", "pkg:npm/minimist", 314)) // 8,363,390 of 8,388,608 bytes
	if json.Unmarshal([]byte(b), &out); code != 201 {
		t.Fatalf("first heavy document: %d %s", code, b)
	}
	if code, b := post(many("https://v/small", 1)); code != 201 {
		t.Errorf("a small document next to it: %d %s", code, b)
	}
	if code, b := post(heavyVEX("https://v/heavy2", "pkg:npm/minimist", 314)); code != 400 || b != full {
		t.Errorf("a second heavy document: %d %s", code, b)
	}
	if code, b := post(many("https://v/many", 9700)); code != 400 || b != full { // 314 + 1 + 9,700 statements
		t.Errorf("past 10,000 statements: %d %s", code, b)
	}
	if code, b := post(strings.Replace(heavyVEX("https://v/heavy", "pkg:npm/minimist", 314), `"version":1`, `"version":2`, 1)); code != 201 {
		t.Errorf("a new version of the heavy document: %d %s", code, b)
	} else {
		json.Unmarshal([]byte(b), &out)
	}
	req(s.DeleteVEX, "DELETE", "/v1/vex/x", "", nil, "id", strconv.Itoa(out.ID))
	if code, b := post(many("https://v/many", 9700)); code != 201 {
		t.Errorf("after a delete: %d %s", code, b)
	}
}

// Range bytes count in the asset's VEX budget: two documents of 1,100 ranges of ~4 KB each (8.8 MB together) were
// both stored, each counted as a few bytes, and every apply re-parsed all of them.
func TestVEXAssetRangeBytes(t *testing.T) {
	asset := "/test-vexranges-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	s, ctx := vexDB(t, asset)
	rng := `{"range":"vers:npm/` + strings.Repeat("<1|", 1330) + `<1"}`
	doc := func(id string) string {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:` + id + `","vulnerabilities":[{"id":"CVE-1",` +
			`"analysis":{"state":"not_affected"},"affects":[{"ref":"pkg:npm/minimist","versions":[` + strings.TrimSuffix(strings.Repeat(rng+",", 1100), ",") + `]}]}]}`
	}
	post := func(body string) (int, string) {
		code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), body, map[string]string{"Content-Type": "application/vnd.cyclonedx+json"})
		return code, strings.TrimSpace(string(b))
	}
	vexScan(t, s, ctx, asset, minimist, nil)
	if code, b := post(doc("r1")); code != 201 {
		t.Fatalf("first document: %d %s", code, b)
	}
	if code, b := post(doc("r2")); code != 400 || !strings.Contains(b, "8 MiB stored") {
		t.Errorf("second document past 8 MiB of ranges: %d %s", code, b)
	}
}

// Documents count too: 0-statement documents (a 1 KiB id, a 500-character author) were never refused, and 20,000
// of them made every list of the asset OOM-kill the api. The 1,000th is the last one, the asset's SBOM document
// included; the list of a full asset streams, so it holds one document at a time.
func TestVEXAssetDocCap(t *testing.T) {
	ns := strconv.FormatInt(time.Now().UnixNano(), 10)
	asset := "/test-vexempty-" + ns
	s, ctx := vexDB(t, asset)
	empty := func(i int) string {
		b, _ := json.Marshal(map[string]any{"@context": "https://openvex.dev/ns/v0.2.0", "@id": fmt.Sprintf("https://v/%01014d", i),
			"author": strings.Repeat("a", 500), "timestamp": "2026-12-01T00:00:00Z", "version": 1, "statements": []any{}})
		return string(b)
	}
	vexScan(t, s, ctx, asset, minimist, nil)
	if _, err := s.Pool.Exec(ctx, `INSERT INTO vex_document (asset, source, format, doc_id, version, author)
		VALUES ($1, 'sbom', 'cyclonedx', 'sbom doc', 1, '')`, asset); err != nil { // an imported SBOM's document counts
		t.Fatal(err)
	}
	for i := 1; ; i++ {
		code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), empty(i), map[string]string{"Content-Type": "application/openvex+json"})
		if code == 201 {
			if i < 1000 {
				continue
			}
			t.Fatalf("empty document %d stored: the asset has over 1,000 documents", i)
		}
		if i != 1000 || !strings.Contains(string(b), errVEXFull.Error()) {
			t.Fatalf("empty document %d: %d %s, want the 1,000th refused as full", i, code, b)
		}
		break
	}
	var m runtime.MemStats
	live := func() int64 { runtime.GC(); runtime.ReadMemStats(&m); return int64(m.HeapAlloc) }
	w := &heapWriter{live: live, base: live()}
	r := httptest.NewRequest("GET", "/v1/vex?asset="+url.QueryEscape(asset), nil)
	s.ListVEX(w, r)
	var out struct {
		Documents []struct {
			DocID string `json:"doc_id"`
		}
	}
	if err := json.Unmarshal(w.body, &out); err != nil || len(out.Documents) != 1000 || out.Documents[999].DocID != "sbom doc" {
		t.Fatalf("list: %d documents, %v", len(out.Documents), err)
	}
	t.Logf("list of 1,000 documents: %d KiB body, live heap at most %d KiB above the start (the body excluded)", len(w.body)>>10, w.peak>>10)
	if w.peak > 512<<10 {
		t.Errorf("listing held %d KiB, want ≤ 512 KiB (one document at a time)", w.peak>>10)
	}
	if code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset+"\x00"), empty(0), map[string]string{"Content-Type": "application/openvex+json"}); code != 400 ||
		!strings.Contains(string(b), "unknown asset") {
		t.Errorf("NUL in ?asset=: %d %s", code, b)
	}
}

// heapWriter is a ResponseWriter that records the most live heap above base it sees at a write, not counting the
// body it keeps.
type heapWriter struct {
	live       func() int64
	base, peak int64
	body       []byte
	h          http.Header
}

func (w *heapWriter) Header() http.Header {
	if w.h == nil {
		w.h = http.Header{}
	}
	return w.h
}
func (w *heapWriter) WriteHeader(int) {}
func (w *heapWriter) Write(p []byte) (int, error) {
	if len(w.body) == 0 || len(w.body)>>16 != (len(w.body)+len(p))>>16 { // every 64 KiB: a GC per write is slow
		w.peak = max(w.peak, w.live()-w.base-int64(cap(w.body)))
	}
	w.body = append(w.body, p...)
	return len(p), nil
}

// An SBOM's embedded VEX gets the same per-asset check as an upload: next to a heavy upload on the product, an import
// whose VEX would take it past 8 MiB is refused (it was stored, twice the cap on the asset).
func TestVEXSBOMRoom(t *testing.T) {
	product := "vexroom-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	asset := sbomAsset(product)
	s, ctx := vexDB(t, asset)
	vexScan(t, s, ctx, asset, minimist, nil)
	if code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), heavyVEX("https://v/heavy", "pkg:npm/minimist", 314),
		map[string]string{"Content-Type": "application/openvex+json"}); code != 201 {
		t.Fatalf("heavy upload: %d %s", code, b)
	}
	refs := make([]map[string]string, 100)
	for i := range refs {
		refs[i] = map[string]string{"id": fmt.Sprintf("%0256d", i)}
	}
	affects := make([]map[string]string, 314)
	for i := range affects {
		affects[i] = map[string]string{"ref": fmt.Sprintf("pkg:npm/minimist@1.2.%d", i)}
	}
	sb, _ := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata":   map[string]any{"component": map[string]string{"type": "application", "name": product, "version": "2"}},
		"components": []map[string]string{{"type": "library", "name": "minimist", "version": "1.2.5", "purl": "pkg:npm/minimist@1.2.5"}},
		"vulnerabilities": []any{map[string]any{"id": "CVE-2021-44906", "references": refs, "affects": affects,
			"analysis": map[string]any{"state": "not_affected", "justification": "code_not_reachable", "detail": strings.Repeat("d", 500)}}}})
	code, b := req(s.Import, "POST", "/v1/imports?name="+product, string(sb), map[string]string{"Content-Type": "application/vnd.cyclonedx+json"})
	var n int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM vex_document WHERE asset = $1`, asset).Scan(&n)
	if code != 400 || !strings.Contains(string(b), "the SBOM's VEX: "+errVEXFull.Error()) || n != 1 {
		t.Errorf("import with a heavy VEX next to a heavy upload: %d %s, %d documents on the product", code, b, n)
	}
}

// The storage amplification shapes are refused before anything is stored: the 4,000-product upload (178 KB) and the
// SBOM whose embedded VEX names 10,000 packages (407 KB). A document just under the cap applies. One about packages
// the asset doesn't have is counted (statements, unmatched) but never loaded, so applying the asset's VEX allocates
// a small part of the 8 MiB it stores.
func TestVEXStoredBytesCap(t *testing.T) {
	ns := strconv.FormatInt(time.Now().UnixNano(), 10)
	asset, product := "/test-vexcap-"+ns, "vexcap-"+ns
	s, ctx := vexDB(t, asset)
	vexDB(t, sbomAsset(product)) // cleanup only
	post := func(body string) (int, string) {
		code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), body, map[string]string{"Content-Type": "application/openvex+json"})
		return code, string(b)
	}
	// An asset without dependency findings has no packages to load statements for.
	vexScan(t, s, ctx, asset, nil, nil)
	var out struct{ ID, Statements, Matched, Ignored, Unmatched int }
	code, b := post(openVEXDoc("https://v/none", 1, "2026-12-01T00:00:00Z", ovStmt("CVE-1", "pkg:npm/x", "not_affected", "")))
	json.Unmarshal([]byte(b), &out)
	if code != 201 || out.Unmatched != 1 {
		t.Fatalf("upload to an asset without findings: %d %s", code, b)
	}
	req(s.DeleteVEX, "DELETE", "/v1/vex/x", "", nil, "id", strconv.Itoa(out.ID))
	vexScan(t, s, ctx, asset, minimist, nil)
	if code, b := post(heavyVEX("https://v/amp/4000", "pkg:npm/minimist", 4000)); code != 400 || !strings.Contains(b, vexBytesErr) {
		t.Errorf("upload N=4000: %d %s", code, b)
	}
	refs := make([]map[string]string, 100)
	for i := range refs {
		refs[i] = map[string]string{"id": fmt.Sprintf("%0256d", i)}
	}
	affects := make([]map[string]string, 10_000)
	for i := range affects {
		affects[i] = map[string]string{"ref": fmt.Sprintf("pkg:npm/minimist@1.2.%d", i)}
	}
	sb, _ := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:11111111-1111-4111-8111-111111111111", "version": 1,
		"metadata":   map[string]any{"component": map[string]string{"type": "application", "name": "supplier-app", "version": "1.0"}},
		"components": []map[string]string{{"type": "library", "name": "minimist", "version": "1.2.5", "purl": "pkg:npm/minimist@1.2.5"}},
		"vulnerabilities": []any{map[string]any{"id": "CVE-2021-44906", "references": refs, "affects": affects,
			"analysis": map[string]any{"state": "not_affected", "justification": "code_not_reachable", "detail": strings.Repeat("d", 500), "response": []string{"will_not_fix"}}}}})
	if code, b := req(s.Import, "POST", "/v1/imports?name="+product, string(sb), map[string]string{"Content-Type": "application/vnd.cyclonedx+json"}); code != 400 || !strings.Contains(string(b), vexBytesErr) {
		t.Errorf("SBOM import N=10,000 (%d B): %d %s", len(sb), code, b)
	}

	code, b = post(heavyVEX("https://v/amp/314", "pkg:npm/minimist", 314))
	json.Unmarshal([]byte(b), &out)
	if code != 201 || out.Statements != 314 || out.Matched != 1 || out.Ignored != 1 {
		t.Fatalf("upload N=314 (just under the cap): %d %s", code, b)
	}
	if code, b := req(s.DeleteVEX, "DELETE", "/v1/vex/x", "", nil, "id", strconv.Itoa(out.ID)); code != 204 {
		t.Fatalf("delete: %d %s", code, b)
	}
	if code, b := post(heavyVEX("https://v/amp/other", "pkg:npm/other", 314)); code != 201 || !strings.Contains(b, `"unmatched":314`) {
		t.Fatalf("upload about another package: %d %s", code, b)
	}
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	_, sum := vexScan(t, s, ctx, asset, minimist, nil)
	runtime.ReadMemStats(&m1)
	a := m1.TotalAlloc - m0.TotalAlloc
	t.Logf("the scan's VEX step allocated %d KiB", a>>10)
	if a > 2<<20 || sum != (vexSummary{Documents: 1, Statements: 314, Unmatched: 314}) {
		t.Errorf("scan with a document about another package: %d KiB allocated (want ≤ 2048), summary %+v", a>>10, sum)
	}
}

// GitHub's malware advisories have GHSA ids, most with no MAL- alias. A finding titled "Malicious code in …" or
// "Malware in …", or on a package another finding of the asset reports with a MAL- id, is malware to VEX: a
// not_affected keeps it open with the malware gap, from a repo file and from an upload alike.
func TestVEXMalwareGHSA(t *testing.T) {
	asset := "/test-vexmal-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	s, ctx := vexDB(t, asset)
	ups := map[string]up{
		"G": {ruleID: "GHSA-2224-x5m3-qqx9", purl: "pkg:npm/exclusive_marten_z3n@1.0.0", title: "Malicious code in exclusive_marten_z3n (npm)"},
		"W": {ruleID: "GHSA-wwww-wwww-wwww", purl: "pkg:npm/w@1.0.0", title: "Malware in w"},
		"Q": {ruleID: "GHSA-qqqq-qqqq-qqqq", purl: "pkg:npm/q@1.0.0", title: "Q"},
		"M": {ruleID: "MAL-2026-9", purl: "pkg:npm/q@1.0.0", title: "M", scanner: "osv-scanner"},
		"L": {ruleID: "CVE-2021-44906", purl: "pkg:npm/minimist@1.2.5", title: "L"},
		"C": {ruleID: "GHSA-33qr-m49q-rxfx", purl: "pkg:npm/xrpl@4.2.1", title: "Compromised xrpl.js", cwe: []string{"CWE-506"}},
	}
	doc := openVEXDoc("https://vendor.example/vex/mal", 1, "2026-12-01T00:00:00Z",
		ovStmt("GHSA-33qr-m49q-rxfx", "pkg:npm/xrpl", "not_affected", `,"justification":"component_not_present"`),
		ovStmt("GHSA-2224-x5m3-qqx9", "pkg:npm/exclusive_marten_z3n@1.0.0", "not_affected", `,"justification":"component_not_present"`),
		ovStmt("GHSA-wwww-wwww-wwww", "pkg:npm/w", "fixed", ""),
		ovStmt("GHSA-qqqq-qqqq-qqqq", "pkg:npm/q@1.0.0", "not_affected", `,"justification":"component_not_present"`),
		ovStmt("CVE-2021-44906", "pkg:npm/minimist", "not_affected", `,"justification":"component_not_present"`))
	gaps, _ := vexScan(t, s, ctx, asset, ups, []vexFile{{name: vexFileName, data: doc}})
	want := "Compromised xrpl.js=open vex=not_affected@.openvex.json " +
		"L=ignored:vex vex=not_affected@.openvex.json M=open Malicious code in exclusive_marten_z3n (npm)=open vex=not_affected@.openvex.json " +
		"Malware in w=open vex=fixed@.openvex.json Q=open vex=not_affected@.openvex.json"
	if got := vexState(t, s, ctx, asset); got != want || len(gaps) != 1 || gaps[0].Reason != vexMalwareReason || gaps[0].Count != 4 {
		t.Errorf("repo file:\n got %s\nwant %s\ngaps %+v", got, want, gaps)
	}
	vexScan(t, s, ctx, asset, ups, nil) // the file is gone: L reopens
	code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), doc, map[string]string{"Content-Type": "application/openvex+json"})
	want = strings.ReplaceAll(want, "@.openvex.json", "@upload")
	if got := vexState(t, s, ctx, asset); code != 201 || !strings.Contains(string(b), `"matched":5,"ignored":1`) || got != want {
		t.Errorf("upload: %d %s\n got %s\nwant %s", code, b, got, want)
	}
}

// A vendor's far-future timestamp counts as the time it was received: the admin's later affected wins, at upload
// and on the next scan.
func TestVEXFutureTimestamp(t *testing.T) {
	asset := "/test-vexts-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	s, ctx := vexDB(t, asset)
	vexScan(t, s, ctx, asset, minimist, nil)
	post := func(doc string) {
		t.Helper()
		if code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), doc, map[string]string{"Content-Type": "application/openvex+json"}); code != 201 {
			t.Fatalf("upload: %d %s", code, b)
		}
	}
	post(openVEXDoc("https://vendor.example/vex/far", 1, "9999-12-31T23:59:59Z",
		ovStmt("CVE-2021-44906", "pkg:npm/minimist", "not_affected", `,"justification":"component_not_present"`)))
	if got := vexState(t, s, ctx, asset); got != "minimist=ignored:vex vex=not_affected@upload" {
		t.Fatalf("vendor upload: %s", got)
	}
	post(openVEXDoc("https://admin.example/vex/1", 1, time.Now().UTC().Format(time.RFC3339Nano),
		ovStmt("CVE-2021-44906", "pkg:npm/minimist@1.2.5", "affected", `,"action_statement":"upgrade"`)))
	if got := vexState(t, s, ctx, asset); got != "minimist=open vex=affected@upload" {
		t.Errorf("admin's affected after the 9999 vendor upload: %s", got)
	}
	vexScan(t, s, ctx, asset, minimist, nil)
	if got := vexState(t, s, ctx, asset); got != "minimist=open vex=affected@upload" {
		t.Errorf("next scan: %s", got)
	}
}

// A vers range that covers every version, or every one from a lower bound up, is counted versionless like a purl
// without a version, so a broad statement shows in scan.vex whichever way it is written.
func TestVEXRangeVersionless(t *testing.T) {
	asset := "/test-vexvl-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	s, ctx := vexDB(t, asset)
	doc := `{"bomFormat":"CycloneDX","serialNumber":"urn:uuid:1","vulnerabilities":[{"id":"CVE-2021-44906","analysis":{"state":"not_affected"},
	  "affects":[{"ref":"pkg:npm/minimist","versions":[{"range":"vers:npm/*"},{"range":"vers:npm/>=0"},{"range":"vers:npm/>1.0.0"},
	  {"range":"vers:npm/>=1.0.0|<2.0.0"},{"range":"vers:npm/1.2.5"},{"version":"1.2.5"}]},{"ref":"pkg:npm/lodash"}]}]}`
	_, sum := vexScan(t, s, ctx, asset, minimist, []vexFile{{name: vexFileName, data: doc}})
	if sum.Statements != 7 || sum.Versionless != 4 {
		t.Errorf("summary %+v, want 7 statements, 4 versionless (*, >=0, >1.0.0 and lodash)", sum)
	}
}

// beforeQuery runs hook once, on the worker's connection, just before the first query whose SQL contains match.
type beforeQuery struct {
	match string
	hook  func()
	fired bool
}

func (b *beforeQuery) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if !b.fired && strings.Contains(d.SQL, b.match) {
		b.fired = true
		b.hook()
	}
	return ctx
}
func (b *beforeQuery) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// An upload that lands while a scan's VEX step runs, after it read the statements and before it read the findings,
// stays applied: the step takes the upload's per-asset lock, so the upload waits and applies after the step commits.
// The worker runs as berite_worker, the upload as berite_api; the upload takes that lock twice in its transaction.
func TestVEXUploadRacesScan(t *testing.T) {
	asset := "/test-vexrace-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	s, ctx := vexDB(t, asset)
	api := &Service{Pool: rolePool(t, ctx, "berite_api")}
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["role"] = "berite_worker"
	type result struct {
		code int
		body []byte
	}
	uploaded := make(chan result, 1)
	race := &beforeQuery{match: "SELECT f.id, f.asset, left(f.title", hook: func() {
		go func() {
			code, b := req(api.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), openVEXDoc("https://vendor.example/vex/race", 1, "2026-12-01T00:00:00Z",
				ovStmt("CVE-2021-44906", "pkg:npm/minimist@1.2.5", "not_affected", `,"justification":"component_not_present"`)), map[string]string{"Content-Type": "application/openvex+json"})
			uploaded <- result{code, b}
		}()
		// Wait until the upload is done or waits for the asset's lock (classid 25, objid the asset's hash).
		for {
			select {
			case r := <-uploaded:
				uploaded <- r
				return
			default:
			}
			var waiting bool
			if err := s.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
				AND classid = 25 AND objid::bigint = hashtext($1)::bigint & 4294967295)`, asset).Scan(&waiting); err != nil {
				t.Error(err)
				return
			}
			if waiting {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}}
	cfg.ConnConfig.Tracer = race
	wp, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wp.Close)
	var id int64
	if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, 'grype', 'running') RETURNING id", asset).Scan(&id); err != nil {
		t.Fatal(err)
	}
	queue, flush := s.upserter(ctx, id, "", asset)
	queue(up{key: asset + "minimist", kind: "dependency", scanner: "grype", ruleID: "CVE-2021-44906", purl: "pkg:npm/minimist@1.2.5",
		file: "package-lock.json", severity: "high", title: "minimist"})
	if err := flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Service{Pool: wp}).scanVEX(ctx, id, asset, asset, nil); err != nil {
		t.Fatal(err)
	}
	r := <-uploaded
	var out struct{ Ignored int }
	json.Unmarshal(r.body, &out)
	if !race.fired || r.code != 201 || out.Ignored != 1 {
		t.Fatalf("upload during the scan's VEX step (fired %v): %d %s", race.fired, r.code, r.body)
	}
	if got := vexState(t, s, ctx, asset); got != "minimist=ignored:vex vex=not_affected@upload" {
		t.Errorf("after the scan's VEX step and the upload: %s, want the upload's ignore kept", got)
	}
}

// A document version is stored as a Postgres integer: one out of 0…2³¹-1 is a 400, not a 500 from the insert.
func TestVEXVersionRange(t *testing.T) {
	asset := "/test-vexver-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	s, ctx := vexDB(t, asset)
	vexScan(t, s, ctx, asset, minimist, nil)
	api := &Service{Pool: rolePool(t, ctx, "berite_api")}
	for _, c := range []struct {
		version string
		code    int
	}{{"-1", 400}, {"2147483648", 400}, {"9223372036854775807", 400}, {"0", 201}, {"2147483647", 201}} {
		doc := strings.Replace(openVEXDoc("https://vendor.example/vex/v"+c.version, 1, "2026-12-01T00:00:00Z",
			ovStmt("CVE-2021-44906", "pkg:npm/minimist@1.2.5", "affected", "")), `"version":1`, `"version":`+c.version, 1)
		code, b := req(api.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), doc, map[string]string{"Content-Type": "application/openvex+json"})
		if code != c.code || code == 400 && !strings.Contains(string(b), "invalid VEX: version") {
			t.Errorf("version %s: %d %s, want %d", c.version, code, b, c.code)
		}
	}
}

// One finding for a package installed at several versions (merged): a statement ignores it only if it covers every
// installed version, alone or with others, so a statement for one copy never hides another. A row stored before the
// versions were kept (NULL) still matches its purl's version, until its next scan stores them.
func TestVEXMultiVersion(t *testing.T) {
	asset := "/test-vexmulti-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	s, ctx := vexDB(t, asset)
	scan := func(versions []string, doc string) string {
		t.Helper()
		var id int64
		if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, 'grype', 'running') RETURNING id", asset).Scan(&id); err != nil {
			t.Fatal(err)
		}
		var rs []report
		for _, v := range versions {
			rs = append(rs, report{scanner: "grype", id: "CVE-2021-23337", aliases: []string{"GHSA-35jh-r3h4-6jhm"}, purl: "pkg:npm/lodash@" + v,
				file: "package-lock.json", severity: "high", title: "lodash"})
		}
		queue, flush := s.upserter(ctx, id, "", asset)
		if err := s.queueDeps(asset, merge(rs), queue, nil); err != nil {
			t.Fatal(err)
		}
		if err := flush(); err != nil {
			t.Fatal(err)
		}
		var files []vexFile
		if doc != "" {
			files = []vexFile{{name: vexFileName, data: doc}}
		}
		if _, err := s.scanVEX(ctx, id, asset, asset, [][]vexFile{files}); err != nil {
			t.Fatal(err)
		}
		return vexState(t, s, ctx, asset)
	}
	ov := func(stmts ...string) string {
		return openVEXDoc("https://example.com/vex/app", 1, "2026-11-01T00:00:00Z", stmts...)
	}
	st := func(purl, status string) string {
		return ovStmt("GHSA-35jh-r3h4-6jhm", purl, status, `,"justification":"vulnerable_code_not_in_execute_path"`)
	}
	cdx := func(versions string) string {
		return `{"bomFormat":"CycloneDX","serialNumber":"urn:uuid:1","vulnerabilities":[{"id":"CVE-2021-23337","analysis":{"state":"not_affected"},
		  "affects":[{"ref":"pkg:npm/lodash","versions":[` + versions + `]}]}]}`
	}
	two, three := []string{"4.17.11", "4.17.20"}, []string{"4.17.20", "4.17.11", "4.17.15"}
	const open, ignored = "lodash=open", "lodash=ignored:vex vex=not_affected@.openvex.json"
	for _, c := range []struct {
		name     string
		versions []string
		doc      string
		want     string
	}{
		{"one version named", two, ov(st("pkg:npm/lodash@4.17.11", "not_affected")), open},
		{"every version", two, ov(st("pkg:npm/lodash", "not_affected")), ignored},
		{"each version by its own statement", two, ov(st("pkg:npm/lodash@4.17.11", "not_affected"), st("pkg:npm/lodash@4.17.20", "fixed")),
			"lodash=ignored:vex vex=not_affected@.openvex.json"},
		{"one version affected", two, ov(st("pkg:npm/lodash@4.17.11", "not_affected"), st("pkg:npm/lodash@4.17.20", "affected")),
			"lodash=open vex=affected@.openvex.json"},
		{"a range over both", two, cdx(`{"range":"vers:npm/>=4.17.0|<4.17.21"}`), ignored},
		{"a range over one", two, cdx(`{"range":"vers:npm/<4.17.12"}`), open},
		{"three versions, a range over two", three, cdx(`{"range":"vers:npm/<4.17.16"}`), open},
		{"three versions, a range over two and the third by version", three, cdx(`{"range":"vers:npm/<4.17.16"},{"version":"4.17.20"}`), ignored},
		{"a later scan dropped the other version", []string{"4.17.11"}, ov(st("pkg:npm/lodash@4.17.11", "not_affected")), ignored},
		{"the other version is back", two, ov(st("pkg:npm/lodash@4.17.11", "not_affected")), open},
		// a version holding @ (%40 in the purl) is not the version after it
		{"an @ in a version", []string{"4.17.11", "9.9.9%404.17.11"}, ov(st("pkg:npm/lodash@4.17.11", "not_affected")), open},
		{"an @ in a statement's version", two, cdx(`{"version":"9.9.9@4.17.11"},{"version":"4.17.20"}`), open},
		{"an @ version named", []string{"9.9.9%404.17.11"}, ov(st("pkg:npm/lodash@9.9.9%404.17.11", "not_affected")), ignored},
		{"an @ version by its own statement", []string{"9.9.9%404.17.11"}, cdx(`{"version":"9.9.9@4.17.11"}`), ignored},
		{"an @ version in a range", []string{"9.9.9%404.17.11"}, cdx(`{"range":"vers:npm/=9.9.9%404.17.11"}`), ignored},
	} {
		if got := scan(c.versions, c.doc); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}

	// The api applies an upload with the versions the last scan stored.
	scan(two, "")
	upload := func(version int) {
		t.Helper()
		doc := openVEXDoc("https://vendor.example/vex/lodash", version, "2026-12-01T00:00:00Z", st("pkg:npm/lodash@4.17.11", "not_affected"))
		if code, b := req(s.PostVEX, "POST", "/v1/vex?asset="+url.QueryEscape(asset), doc, map[string]string{"Content-Type": "application/openvex+json"}); code != 201 {
			t.Fatalf("upload: %d %s", code, b)
		}
	}
	upload(1)
	if got := vexState(t, s, ctx, asset); got != open {
		t.Errorf("upload for one version: %s, want %s", got, open)
	}
	// A row from before the versions were stored: its purl's version (4.17.11, the first reported) is all it knows.
	if _, err := s.Pool.Exec(ctx, "UPDATE finding SET versions = NULL WHERE asset = $1", asset); err != nil {
		t.Fatal(err)
	}
	upload(2)
	if got := vexState(t, s, ctx, asset); got != "lodash=ignored:vex vex=not_affected@upload" {
		t.Errorf("upload on a row without versions: %s, want today's match on its purl", got)
	}
}
