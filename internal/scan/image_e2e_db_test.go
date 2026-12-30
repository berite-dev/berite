package scan

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Image scan test images: pulled once by hand (`docker pull alpine:3.12.0 alpine:3.20.3`); the test never pulls.
const oldAlpine, newAlpine = "alpine:3.12.0", "alpine:3.20.3"

// create posts body to Create and returns the status and the scan id (0 unless 202).
func create(t *testing.T, s *Service, body string) (int, int64) {
	t.Helper()
	r := asAdmin(httptest.NewRequest("POST", "/v1/scans", strings.NewReader(body)))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Create(w, r)
	var out struct{ ID int64 }
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out.ID
}

// TestImageScanE2E: POST {"image"} for a local image: unknown → 400, a bad ref → 400; the scan exports the image
// (stored digest = its ID), Syft + Grype + OSV find alpine 3.12.0's CVEs, SPDX 2.3 is served next to CycloneDX. The
// asset is the ref: the same tag pointed at alpine 3.20.3 fixes the old CVEs, pointed back it reopens them. Needs
// DATABASE_URL, BERITE_VULNDB_DIR, Docker and both alpine images.
func TestImageScanE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	ref := "berite-img-test/" + strings.ToLower(randHex(4)) + ":app"
	repo, tag, _ := strings.Cut(ref, ":")
	tagged := false
	tagTo := func(src string) { // fails the test if src is missing: docker pull it first
		dockerAPI(t, ctx, "POST", "/images/"+src+"/tag?repo="+url.QueryEscape(repo)+"&tag="+tag, nil, nil)
		tagged = true
	}
	untag := func() {
		dockerAPI(t, context.Background(), "DELETE", "/images/"+ref+"?noprune=1", nil, nil) // untag only: the alpine images stay
		tagged = false
	}
	t.Cleanup(func() {
		if tagged {
			untag()
		}
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset = $1", ref)
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)", ref)
		s.Pool.Exec(c, "DELETE FROM scan WHERE path = $1", ref)
	})
	tagTo(oldAlpine)
	for body, want := range map[string]int{`{"image": "berite-img-none:1"}`: 400, `{"image": "../etc"}`: 400, `{"image": "Alpine"}`: 400,
		`{"image": "` + ref + `", "path": "x"}`: 400, `{"image": ""}`: 400} {
		if c, _ := create(t, s, body); c != want {
			t.Errorf("%s: %d, want %d", body, c, want)
		}
	}
	scan := func() scanRow {
		t.Helper()
		c, id := create(t, s, `{"image": "`+ref+`"}`)
		if c != http.StatusAccepted {
			t.Fatalf("create: %d", c)
		}
		s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(id, 10)) // run here, not by a worker
		start := time.Now()
		if err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id)); err != nil {
			t.Fatalf("scan %d: %v", id, err)
		}
		t.Logf("image scan %d took %s", id, time.Since(start).Round(time.Millisecond))
		var sc scanRow
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+strconv.FormatInt(id, 10), "id", strconv.FormatInt(id, 10)).Body.Bytes(), &sc)
		return sc
	}
	open := func() (ids []string) {
		var out struct{ Findings []findingRow }
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000").Body.Bytes(), &out)
		for _, f := range out.Findings {
			if f.Asset == ref && f.Status == "open" {
				ids = append(ids, f.RuleID)
			}
		}
		return ids
	}
	sc := scan()
	first := open()
	if sc.Status != "done" || sc.Image == nil || *sc.Image != ref || sc.Path != nil || sc.ImageDigest == nil || !strings.HasPrefix(*sc.ImageDigest, "sha256:") ||
		len(first) == 0 || *sc.Findings != len(first) || !strings.Contains(sc.Scanner, "syft") {
		t.Fatalf("first scan %+v, open %v", sc, first)
	}
	// SPDX 2.3 next to CycloneDX, same blob rules
	sid := strconv.FormatInt(sc.ID, 10)
	var spdx struct {
		SPDXVersion string `json:"spdxVersion"`
		Packages    []struct{ Name string }
	}
	w := call(t, s.SPDX, "/v1/scans/"+sid+"/spdx", "id", sid)
	json.Unmarshal(w.Body.Bytes(), &spdx)
	if w.Code != http.StatusOK || spdx.SPDXVersion != "SPDX-2.3" || w.Header().Get("Content-Type") != "application/spdx+json" ||
		!slices.ContainsFunc(spdx.Packages, func(p struct{ Name string }) bool { return p.Name == "musl" }) {
		t.Errorf("spdx: %d %s %d packages", w.Code, spdx.SPDXVersion, len(spdx.Packages))
	}
	// the api is another uid in the worker's group: a 0700 scan dir was a 500 there (same uid here, so check the mode)
	fi, err := os.Stat(filepath.Join(s.BlobDir, "scans", sid))
	if err == nil && fi.Mode().Perm() != 0o750 {
		err = fmt.Errorf("mode %v", fi.Mode())
	}
	if err != nil {
		t.Errorf("scan dir: %v, want 0750", err)
	}
	if _, err := os.Stat(filepath.Join(s.BlobDir, "scans", sid, "image.tar")); err == nil {
		t.Error("image.tar left behind")
	}
	// rescan of the same image: nothing new, nothing fixed
	if sc2 := scan(); *sc2.NewFindings != 0 || *sc2.FixedFindings != 0 || *sc2.ImageDigest != *sc.ImageDigest {
		t.Errorf("rescan: %+v", sc2)
	}
	// the tag moved to a newer alpine: the old CVEs are fixed; moved back: reopened
	tagTo(newAlpine)
	sc3 := scan()
	if *sc3.ImageDigest == *sc.ImageDigest || *sc3.FixedFindings == 0 || len(open()) >= len(first) {
		t.Errorf("newer image: %+v, open %d of %d", sc3, len(open()), len(first))
	}
	tagTo(oldAlpine)
	if sc4 := scan(); *sc4.Reopened != *sc3.FixedFindings || !slices.Equal(slices.Sorted(slices.Values(open())), slices.Sorted(slices.Values(first))) {
		t.Errorf("back to the old image: %+v", sc4)
	}
	// Layers that unpack over BERITE_IMAGE_MAX_FILES or _BYTES (alpine 3.12.0: ~500 entries, 5.6 MB unpacked,
	// 2.7 MB exported with containerd's compressed layers) fail image_too_large before Syft runs, not retried, and
	// leave nothing on disk
	for _, lim := range [][2]int64{{0, 100}, {4 << 20, 0}} {
		s.ImageMaxBytes, s.ImageMaxFiles = lim[0], lim[1]
		c, id := create(t, s, `{"image": "`+ref+`"}`)
		s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(id, 10))
		err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id))
		var st, cls string
		s.Pool.QueryRow(ctx, "SELECT status, error FROM scan WHERE id = $1", id).Scan(&st, &cls)
		_, serr := os.Stat(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(id, 10)))
		if c != 202 || err == nil || !strings.Contains(err.Error(), "BERITE_IMAGE_MAX") || st != "failed" || cls != "image_too_large" || !os.IsNotExist(serr) {
			t.Errorf("caps %v: %d %v, %s %s, scan dir %v", lim, c, err, st, cls, serr)
		}
	}
	s.ImageMaxBytes, s.ImageMaxFiles = 0, 0
	// the image gone at run time: failed image_missing, not retried
	untag()
	var id int64
	s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, image) VALUES ($1, $2, $1) RETURNING id", ref, imageScanners).Scan(&id)
	if err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id)); err == nil || !strings.Contains(err.Error(), "no such image") {
		t.Errorf("missing image: %v", err)
	}
	var st, cls string
	s.Pool.QueryRow(ctx, "SELECT status, error FROM scan WHERE id = $1", id).Scan(&st, &cls)
	if st != "failed" || cls != "image_missing" {
		t.Errorf("missing image: %s %s", st, cls)
	}
}

// TestReachabilityE2E: a tree with two Go modules. vend/ vendors x/text v0.3.5 and calls language.Parse:
// CVE-2021-38561 is reachable, CVE-2022-32149 (same package, other function) is not. dep/ needs yaml.v2 from the
// network: govulncheck can't load it offline, so its findings stay null and dep/go.mod gets a reachability gap. The
// reachable filter returns exactly those sets; a dir scan also gets its SPDX file. Needs DATABASE_URL,
// BERITE_VULNDB_DIR (with govulndb from dbupdate), Docker and the govulncheck image.
func TestReachabilityE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["govulncheck"] = os.Getenv("BERITE_GOVULNCHECK_IMAGE")
	app := filepath.Join(root, "app")
	if err := os.CopyFS(app, os.DirFS("testdata/reach")); err != nil {
		t.Fatal(err)
	}
	sc := runScan(t, ctx, s, app, true)
	type item struct {
		Asset, File, Purl string
		RuleID            string `json:"rule_id"`
		Reachable         *bool
	}
	get := func(q string) map[string]item {
		var out struct{ Findings []item }
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=dependency"+q).Body.Bytes(), &out)
		m := map[string]item{}
		for _, f := range out.Findings {
			if f.Asset == app {
				m[f.RuleID] = f
			}
		}
		return m
	}
	all := get("")
	str := func(b *bool) string {
		if b == nil {
			return "null"
		}
		return strconv.FormatBool(*b)
	}
	got := map[string]string{}
	for id, f := range all {
		got[id+" "+f.File] = str(f.Reachable)
	}
	for k, want := range map[string]string{"CVE-2021-38561 vend/go.mod": "true", "CVE-2022-32149 vend/go.mod": "false",
		"CVE-2019-11254 dep/go.mod": "null"} {
		if got[k] != want {
			t.Errorf("%s: %q, want %s (all: %v)", k, got[k], want, got)
		}
	}
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	var reach []string
	for _, g := range gaps {
		if g.Check == "reachability" {
			reach = append(reach, g.File+" "+g.Ecosystem)
			t.Logf("reachability gap example: %q", g.Examples)
			if len(g.Examples) != 1 || strings.Contains(g.Examples[0], "/src/") || !goErrLine.MatchString(g.Examples[0]) {
				t.Errorf("gap example %q: want one Go error line without the sandbox path", g.Examples)
			}
		}
	}
	if sc.Status != "done" || fmt.Sprint(reach) != "[dep/go.mod Go]" {
		t.Errorf("scan %s, reachability gaps %v (%s)", sc.Status, reach, sc.CoverageGaps)
	}
	for q, want := range map[string]func(item) bool{
		"&reachable=true":    func(f item) bool { return f.Reachable != nil && *f.Reachable },
		"&reachable=false":   func(f item) bool { return f.Reachable != nil && !*f.Reachable },
		"&reachable=unknown": func(f item) bool { return f.Reachable == nil },
	} {
		sub := get(q)
		for id, f := range all {
			if _, in := sub[id]; in != want(f) {
				t.Errorf("%s: %s in=%v reachable=%s", q, id, in, str(f.Reachable))
			}
		}
	}
	r := httptest.NewRequest("GET", "/v1/findings?reachable=maybe", nil)
	w := httptest.NewRecorder()
	s.Findings(w, r)
	if w.Code != 400 {
		t.Errorf("reachable=maybe: %d", w.Code)
	}
	sid := strconv.FormatInt(sc.ID, 10)
	if b := call(t, s.SPDX, "/v1/scans/"+sid+"/spdx", "id", sid).Body.Bytes(); !bytes.Contains(b, []byte(`"SPDX-2.3"`)) ||
		!bytes.Contains(b, []byte("golang.org/x/text")) {
		t.Errorf("dir scan spdx: %.300s", b)
	}
	// govulncheck's JSON over its cap (lowered to 100 bytes): vend/go.mod is a reachability gap naming the cap, its
	// findings' reachability unknown (a cut stream is never read as complete), the scan done
	defer func(n int64) { maxGovulncheckBytes = n }(maxGovulncheckBytes)
	maxGovulncheckBytes = 100
	sc2 := runScan(t, ctx, s, app, true)
	gaps = nil
	json.Unmarshal(sc2.CoverageGaps, &gaps)
	capGap := ""
	for _, g := range gaps {
		if g.Check == "reachability" && g.File == "vend/go.mod" {
			capGap = g.Reason
		}
	}
	if sc2.Status != "done" || capGap != "govulncheck's report was over 0 MB, so whether this module's vulnerable code is called is unknown" ||
		get("")["CVE-2021-38561"].Reachable != nil {
		t.Errorf("over the cap: %s, vend gap %q, CVE-2021-38561 reachable %s", sc2.Status, capGap, str(get("")["CVE-2021-38561"].Reachable))
	}
}

// TestRescanDB: Rescan enqueues one copy of the last scan per due asset (dir, repo+ref, image, allowed DAST
// target, SBOM import: an sbom scan re-matching the last one's stored SBOM) and nothing for an asset scanned recently,
// one with a queued scan, a deleted repo, a DAST target no longer allowed, an SBOM whose stored copy is gone, a git
// layout Berite cannot read, PR scans
// or SARIF imports; a second call enqueues nothing (the copies are queued). next_rescan_at is the last
// finished scan + the interval, only on an asset's newest scan as Rescan groups them (a repo's HEAD and shas, an image
// ID's names), and null for a target no longer allowed: never a past time once the due assets are queued. Needs DATABASE_URL.
func TestRescanDB(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	s.DASTTargets = []string{"http://shop.test:3000"}
	p := func(n string) string { return root + "/" + n }
	repoURL := "https://github.com/berite-test/" + randHex(4)
	var repoID int64
	if err := s.Pool.QueryRow(ctx, "INSERT INTO repo (provider, url) VALUES ('github', $1) RETURNING id", repoURL).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	img := "berite-img-rescan/" + strings.ToLower(randHex(4)) + ":1"
	gone := "http://gone.test:80/"
	// A repo with push shas, one with a queued webhook scan, an image under two names, a second
	// path on the DAST origin (each target is rescanned: only its own scans can fix what it saw), an image that is
	// gone, a dir whose last scan timed out
	var pushRepo, busyRepo, headRepo int64
	pushURL, busyURL, headURL := repoURL+"-push", repoURL+"-busy", repoURL+"-head"
	for u, id := range map[string]*int64{pushURL: &pushRepo, busyURL: &busyRepo, headURL: &headRepo} {
		if err := s.Pool.QueryRow(ctx, "INSERT INTO repo (provider, url) VALUES ('github', $1) RETURNING id", u).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	alias, admin := "sha256:"+strings.Repeat(strings.ToLower(randHex(4)), 16)[:64], "http://shop.test:3000/admin"
	imgGone := "berite-img-rescan/" + strings.ToLower(randHex(4)) + ":gone"
	imgFresh, imgMoved := "berite-img-rescan/"+strings.ToLower(randHex(4))+":fresh", "berite-img-rescan/"+strings.ToLower(randHex(4))+":moved"
	// SBOM imports: one due (re-matched from its stored SBOM), one whose stored SBOM is gone
	sbomP, sbomGone := "sbom://berite-rescan-"+randHex(4), "sbom://berite-rescan-gone-"+randHex(4)
	paths := []any{repoURL, img, "http://shop.test:3000/", gone, pushURL, busyURL, headURL, alias, admin, imgGone, imgFresh, imgMoved, sbomP, sbomGone}
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1 OR path = ANY($2))", root+"/%", paths)
		s.Pool.Exec(c, "DELETE FROM scan WHERE path = ANY($1)", paths)
		s.Pool.Exec(c, "DELETE FROM repo WHERE id IN ($1, $2, $3, $4)", repoID, pushRepo, busyRepo, headRepo)
	})
	old, recent := time.Now().Add(-3*time.Hour), time.Now().Add(-10*time.Minute)
	var first int64 // this test's scans are the ones after it
	s.Pool.QueryRow(ctx, "SELECT coalesce(max(id), 0) FROM scan").Scan(&first)
	ins := func(path string, finished time.Time, status string, extra string, args ...any) int64 {
		var id int64
		q := `INSERT INTO scan (path, scanner, status, finished_at, target, repo_id, ref, pr, image, type, include_untracked)
			SELECT $1, 'x', $2, $3, t.target, t.repo_id, t.ref, t.pr, t.image, coalesce(t.type, 'scan'), coalesce(t.untracked, false)
			FROM (SELECT ` + extra + `) t RETURNING id`
		if err := s.Pool.QueryRow(ctx, q, append([]any{path, status, finished}, args...)...).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	none := `NULL::text target, NULL::bigint repo_id, NULL::text ref, NULL::int pr, NULL::text image, NULL::text type, NULL::bool untracked`
	ins(p("dir"), old.Add(-time.Hour), "done", none)
	ins(p("dir"), old, "failed", `NULL::text target, NULL::bigint repo_id, NULL::text ref, NULL::int pr, NULL::text image, NULL::text type, true untracked`)
	ins(p("fresh"), recent, "done", none)
	ins(p("busy"), old, "done", none)
	ins(p("busy"), old, "queued", none)
	ins(p("imported"), old, "done", `NULL::text target, NULL::bigint repo_id, NULL::text ref, NULL::int pr, NULL::text image, 'import' type, NULL::bool untracked`)
	ins(repoURL, old, "done", `NULL::text target, $4::bigint repo_id, 'main' ref, NULL::int pr, NULL::text image, NULL::text type, NULL::bool untracked`, repoID)
	ins(repoURL, old, "done", `NULL::text target, $4::bigint repo_id, 'abc123' ref, 7 pr, NULL::text image, NULL::text type, NULL::bool untracked`, repoID)
	ins(repoURL, old, "done", `NULL::text target, NULL::bigint repo_id, 'gone' ref, NULL::int pr, NULL::text image, NULL::text type, NULL::bool untracked`)
	ins("http://shop.test:3000/", old, "done", `$1 target, NULL::bigint repo_id, NULL::text ref, NULL::int pr, NULL::text image, NULL::text type, NULL::bool untracked`)
	ins(gone, old, "done", `$1 target, NULL::bigint repo_id, NULL::text ref, NULL::int pr, NULL::text image, NULL::text type, NULL::bool untracked`)
	repo := func(id int64, ref string) string {
		return fmt.Sprintf(`NULL::text target, %d::bigint repo_id, '%s'::text ref, NULL::int pr, NULL::text image, NULL::text type, NULL::bool untracked`, id, ref)
	}
	for i := range 3 { // three push webhooks: one HEAD rescan, not three sha rescans
		ins(pushURL, old, "done", repo(pushRepo, strings.Repeat(strconv.Itoa(i), 40)))
	}
	ins(busyURL, old, "done", repo(busyRepo, strings.Repeat("a", 40)))
	ins(busyURL, old, "queued", repo(busyRepo, strings.Repeat("b", 40))) // a webhook scan waits: no rescan on top
	ins(headURL, old, "done", repo(headRepo, strings.Repeat("c", 40)))   // a push sha, then HEAD by hand: not due
	ins(headURL, recent, "done", repo(headRepo, "HEAD"))
	imgCols := `NULL::text target, NULL::bigint repo_id, NULL::text ref, NULL::int pr, $1 image, NULL::text type, NULL::bool untracked`
	digest := "sha256:" + strings.Repeat("d", 64)
	s.Pool.Exec(ctx, "UPDATE scan SET image_digest = $2 WHERE id = $1", ins(img, old.Add(-time.Hour), "done", imgCols), digest)
	s.Pool.Exec(ctx, "UPDATE scan SET image_digest = $2 WHERE id = $1", ins(alias, old, "done", imgCols), digest) // same image, other name
	// imgFresh at one image ID, then imgMoved at it too and rebuilt: imgFresh is that ID's newest name again, keeps its time
	f := "sha256:" + strings.Repeat("f", 64)
	s.Pool.Exec(ctx, "UPDATE scan SET image_digest = $2 WHERE id = $1", ins(imgFresh, recent, "done", imgCols), f)
	s.Pool.Exec(ctx, "UPDATE scan SET image_digest = $2 WHERE id = $1", ins(imgMoved, recent, "done", imgCols), f)
	s.Pool.Exec(ctx, "UPDATE scan SET image_digest = $2 WHERE id = $1", ins(imgMoved, recent, "done", imgCols), "sha256:"+strings.Repeat("e", 64))
	ins(admin, old, "done", `$1 target, NULL::bigint repo_id, NULL::text ref, NULL::int pr, NULL::text image, NULL::text type, NULL::bool untracked`)
	s.Pool.Exec(ctx, "UPDATE scan SET error = 'image_missing' WHERE id = $1", ins(imgGone, old, "failed", imgCols))
	s.Pool.Exec(ctx, "UPDATE scan SET error = 'timeout' WHERE id = $1", ins(p("slow"), old, "failed", none))
	s.Pool.Exec(ctx, "UPDATE scan SET error = 'git_unsupported' WHERE id = $1", ins(p("worktree"), old, "failed", none))
	sbomCols := `NULL::text target, NULL::bigint repo_id, NULL::text ref, NULL::int pr, NULL::text image, 'sbom' type, NULL::bool untracked`
	sbomID := ins(sbomP, old, "done", sbomCols)
	s.Pool.Exec(ctx, `UPDATE scan SET scanner = 'grype,osv-scanner,grant', sbom = '{"product": "p", "components": 3, "previous_components": 9, "warning": "w"}' WHERE id = $1`, sbomID)
	// a later import too big for its matchers: rescanning it would fail the same way, so the last good SBOM is re-matched
	s.Pool.Exec(ctx, `UPDATE scan SET error = 'scanner_oom', sbom = '{"product": "p", "components": 20000}' WHERE id = $1`, ins(sbomP, old, "failed", sbomCols))
	s.Pool.Exec(ctx, "UPDATE scan SET error = 'sbom_missing' WHERE id = $1", ins(sbomGone, old, "failed", sbomCols))
	var before int64
	s.Pool.QueryRow(ctx, "SELECT max(id) FROM scan").Scan(&before)
	n, err := s.Rescan(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Rescan is DB-wide, so rows other tests left may be due too: n counts every copy, the list only this test's assets.
	copies := func() (got []string, total int) {
		rows, _ := s.Pool.Query(ctx, `SELECT path, path || ' ' || coalesce(ref, '-') || ' ' || coalesce(image, '-') || ' ' || coalesce(target, '-') || ' ' || include_untracked
		|| ' ' || status || ' ' || (SELECT count(*) FROM job WHERE payload->>'scan_id' = scan.id::text) FROM scan WHERE id > $1`, before)
		for rows.Next() {
			var path, v string
			rows.Scan(&path, &v)
			if total++; strings.HasPrefix(path, root+"/") || slices.Contains(paths, any(path)) {
				got = append(got, strings.TrimPrefix(v, root+"/"))
			}
		}
		slices.Sort(got)
		return got, total
	}
	got, total := copies()
	want := []string{"dir - - - true queued 1", "slow - - - false queued 1", admin + " - - " + admin + " false queued 1",
		"http://shop.test:3000/ - - http://shop.test:3000/ false queued 1",
		alias + " - " + alias + " - false queued 1", repoURL + " main - - false queued 1", pushURL + " HEAD - - false queued 1",
		sbomP + " - - - false queued 1"}
	slices.Sort(want)
	if n != total || !slices.Equal(got, want) {
		t.Errorf("rescans %d of %d: %q, want %q", n, total, got, want)
	}
	// the SBOM's rescan is an sbom scan of the same product that re-matches the last one's stored SBOM (job "from")
	var typ, scanner, sb, from string
	if err := s.Pool.QueryRow(ctx, `SELECT type, scanner, sbom::text, (SELECT payload->>'from' FROM job WHERE payload->>'scan_id' = scan.id::text)
		FROM scan WHERE path = $1 AND id > $2`, sbomP, before).Scan(&typ, &scanner, &sb, &from); err != nil ||
		typ != "sbom" || scanner != "grype,osv-scanner,grant" || sb != `{"product": "p", "components": 3}` || from != strconv.FormatInt(sbomID, 10) {
		t.Errorf("sbom rescan: %v %s %s %s from %s, want from %d", err, typ, scanner, sb, from, sbomID)
	}
	n, err = s.Rescan(ctx, time.Hour)
	again, total2 := copies()
	if err != nil || n != total2-total || !slices.Equal(again, got) {
		t.Errorf("second pass: %d %v, copies %q", n, err, again)
	}
	// next_rescan_at: on fresh's (newest) scan = finished + interval; not on dir's old scans (a newer one is queued)
	s.RescanInterval = time.Hour
	var list struct{ Scans []scanRow }
	json.Unmarshal(call(t, s.List, "/v1/scans?limit=1000").Body.Bytes(), &list)
	for _, sc := range list.Scans {
		switch {
		case sc.Path != nil && *sc.Path == "fresh", sc.Repo != nil && *sc.Repo == headURL && *sc.Ref == "HEAD", sc.Image != nil && *sc.Image == imgFresh:
			if sc.NextRescanAt == nil || sc.NextRescanAt.Sub(*sc.FinishedAt) != time.Hour {
				t.Errorf("%d: next %v", sc.ID, sc.NextRescanAt)
			}
		case sc.Path != nil && *sc.Path == "dir", sc.Path != nil && *sc.Path == "imported", sc.Path != nil && *sc.Path == "worktree", sc.Image != nil && *sc.Image == imgGone,
			sc.Path != nil && *sc.Path == sbomGone:
			if sc.NextRescanAt != nil {
				t.Errorf("%s %d (%s): next %v", *cmp.Or(sc.Path, sc.Image), sc.ID, sc.Status, sc.NextRescanAt)
			}
		}
		// every due asset was just rescanned, so a past time is one Rescan skips: an older sha of a repo, an image's
		// other name, a target no longer allowed
		if sc.ID > first && sc.NextRescanAt != nil && sc.NextRescanAt.Before(time.Now()) {
			t.Errorf("%s %d (%s): next %v is in the past", *cmp.Or(sc.Path, sc.Repo, sc.Image, sc.Target), sc.ID, *cmp.Or(sc.Ref, new("-")), sc.NextRescanAt)
		}
	}
	s.RescanInterval = 0
	json.Unmarshal(call(t, s.List, "/v1/scans?limit=1000").Body.Bytes(), &list)
	for _, sc := range list.Scans {
		if sc.NextRescanAt != nil {
			t.Errorf("interval off, %d has next %v", sc.ID, sc.NextRescanAt)
		}
	}
}
