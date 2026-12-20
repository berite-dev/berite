package scan

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/sarif"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Needs a throwaway Postgres; skipped when DATABASE_URL is unset.
// Rekey touches every legacy row in that DB, which is fine for the throwaway dev DB only.
func TestFailStaleAndRekey(t *testing.T) {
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
	t.Cleanup(pool.Close) // not defer: that would close it before the cleanup below deletes the rows
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	ns := time.Now().UnixNano()
	tag := "/test-scan-" + strconv.FormatInt(ns, 10)
	deleteTestRows(t, pool, "/test-scan-", 0, ns-int64(10*time.Minute))
	// and a killed run's retry scans below, whose path is its temp dir
	if _, err := pool.Exec(ctx, `DELETE FROM scan WHERE path ~ '/TestFailStaleAndRekey[0-9]+/' AND created_at < now() - interval '10 minutes'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteTestRows(t, pool, "/test-scan-", ns, ns) })
	newScan := func(name, status string) (id int64) {
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, 'gitleaks', $2) RETURNING id",
			tag+name, status).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	job := func(scanID int64, attempts int, leased bool) {
		lock := "NULL"
		if leased {
			lock = "now() + interval '1 hour'"
		}
		if _, err := pool.Exec(ctx, `INSERT INTO job (kind, payload, attempts, locked_until) VALUES ($1, jsonb_build_object('scan_id', $2::bigint), $3, `+lock+`)`,
			JobKind, scanID, attempts); err != nil {
			t.Fatal(err)
		}
	}
	orphan := newScan("/orphan", "running") // job gone, e.g. lost "failed" update
	dead := newScan("/dead", "running")     // last attempt died, lease expired
	job(dead, 3, false)
	busy := newScan("/busy", "running") // last attempt still running on another worker
	job(busy, 3, true)
	queued := newScan("/queued", "queued")
	job(queued, 0, false)

	s := &Service{Pool: pool, CloneDir: t.TempDir(), BlobDir: t.TempDir()}
	leftovers := func(id int64) []string { // what a killed attempt leaves behind
		n := strconv.FormatInt(id, 10)
		return []string{filepath.Join(s.CloneDir, n, "a"), filepath.Join(s.CloneDir, n+".token"), filepath.Join(s.BlobDir, "scans", n, "src", "a")}
	}
	for _, id := range []int64{dead, busy} {
		for _, p := range leftovers(id) {
			os.MkdirAll(filepath.Dir(p), 0o700)
			os.WriteFile(p, nil, 0o600)
		}
	}
	if _, err := s.FailStale(ctx); err != nil {
		t.Fatal(err)
	}
	for id, gone := range map[int64]bool{dead: true, busy: false} {
		for _, p := range leftovers(id) {
			if _, err := os.Stat(p); (err == nil) == gone {
				t.Errorf("scan %d: %s exists = %v after FailStale", id, p, err == nil)
			}
		}
	}
	for id, want := range map[int64]string{orphan: "failed", dead: "failed", busy: "running", queued: "queued"} {
		var status string
		var errText *string
		pool.QueryRow(ctx, "SELECT status, error FROM scan WHERE id = $1", id).Scan(&status, &errText)
		if status != want || (want == "failed" && (errText == nil || *errText != "interrupted")) {
			t.Errorf("scan %d: %s %v, want %s", id, status, errText, want)
		}
	}

	// A retryable failure re-queues the scan (error says why, finished_at cleared); a deterministic one is
	// final at once and tells the queue not to retry. Not the last attempt here (no queue context).
	root, vdb := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(vdb, "grype", "6"), 0o700)
	os.WriteFile(filepath.Join(vdb, "grype", "6", "vulnerability.db"), nil, 0o600)
	fakeBundle(t, vdb, minRegoFiles, minRegoFiles)
	blobFile := filepath.Join(root, "blob") // a file, so the blob dir cannot be made: internal_error, retryable
	os.WriteFile(blobFile, nil, 0o600)
	worktree := filepath.Join(root, "worktree") // a linked worktree: .git is a file
	os.Mkdir(worktree, 0o700)
	os.WriteFile(filepath.Join(worktree, ".git"), []byte("gitdir: /elsewhere\n"), 0o600)
	s.Root, s.VulnDB, s.VulnDBMaxAge = root, vdb, time.Hour
	now := time.Now().UTC().Format(time.RFC3339)
	for _, c := range []struct {
		stamp, path, blob, status, class string
		noRetry                          bool
	}{
		{now, root, blobFile, "queued", "internal_error", false},
		{"2000-01-01T00:00:00Z", root, blobFile, "failed", "vulndb_stale", true},
		{"garbage", root, blobFile, "failed", "vulndb_missing", true},
		{now, worktree, t.TempDir(), "failed", "git_unsupported", true},
	} {
		os.WriteFile(filepath.Join(vdb, "updated"), []byte(c.stamp), 0o600)
		s.BlobDir = c.blob
		id := newScan("/retry", "queued")
		pool.Exec(ctx, "UPDATE scan SET path = $2, finished_at = now() WHERE id = $1", id, c.path) // finished_at: an earlier attempt
		err := s.RunJob(ctx, []byte(`{"scan_id":`+strconv.FormatInt(id, 10)+`}`))
		var status, class string
		var finished *time.Time
		pool.QueryRow(ctx, "SELECT status, error, finished_at FROM scan WHERE id = $1", id).Scan(&status, &class, &finished)
		pool.Exec(ctx, "DELETE FROM scan WHERE id = $1", id)
		if status != c.status || class != c.class || (finished != nil) != (status == "failed") || errors.Is(err, queue.ErrNoRetry) != c.noRetry {
			t.Errorf("%s: %s %s finished=%v err=%v", c.class, status, class, finished, err)
		}
	}

	// Without the key, a stored export's unkeyed secret, sast and iac values are blanked once, and values no finding has
	// any more; a dependency's stays (a second start reads nothing: the files stay as they are).
	secretKey, depKey, goneKey := key("secret", tag, "s", "1"), key("dependency", tag, "d", "1"), key("sast", tag, "g", "1")
	for k, kind := range map[string]string{secretKey: "secret", secretKey + "#pr/7": "secret", depKey: "dependency"} {
		if _, err := pool.Exec(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id)
			VALUES ($1, $2, $3, 'gitleaks', 'r', 'r', 'f', 'high', $4)`, k, tag+"/f", kind, queued); err != nil {
			t.Fatal(err)
		}
	}
	s.BlobDir = t.TempDir()
	old := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(queued, 10), "findings.sarif")
	os.MkdirAll(filepath.Dir(old), 0o700)
	write := func(fps ...string) {
		if err := writeFile(old, func(w io.Writer) error {
			return sarif.Write(w, sarif.Tool{Name: "berite"}, nil, func(yield func(sarif.Out) bool) {
				for i, fp := range fps {
					yield(sarif.Out{RuleID: "r", Message: "m", URI: strconv.Itoa(i), Fingerprint: fp})
				}
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	read := func() (fps []string) {
		f, _ := os.Open(old)
		defer f.Close()
		sarif.Each(f, func(r *sarif.Result) error {
			fps = append(fps, r.PartialFingerprints[sarif.FingerprintKey])
			return nil
		})
		return fps
	}
	write(secretKey, secretKey+"#pr/7", depKey, goneKey, "h1:"+goneKey)
	if _, err := s.Rekey(ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), []string{"", "", depKey, "", "h1:" + goneKey}; !slices.Equal(got, want) {
		t.Errorf("stored SARIF without a key: %q, want %q", got, want)
	}
	write(secretKey) // as if written before: a second start leaves it
	if _, err := s.Rekey(ctx); err != nil || !slices.Equal(read(), []string{secretKey}) {
		t.Errorf("second start without a key: %v, rewrote the stored SARIF: %q", err, read())
	}
	pool.Exec(ctx, "DELETE FROM finding WHERE asset = $1", tag+"/f")

	// Rekey: a legacy row gets HMAC(legacy); a legacy row whose keyed twin exists is dropped as a duplicate.
	s.FPKey = bytes.Repeat([]byte{7}, 32)
	legacy, dupLegacy := key("secret", tag, "a", "1"), key("secret", tag, "b", "2")
	for _, k := range []string{legacy, dupLegacy, s.fingerprint(dupLegacy)} {
		if _, err := pool.Exec(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id)
			VALUES ($1, $2, 'secret', 'gitleaks', 'r', 'r', 'f', 'high', $3)`, k, tag+"/f", queued); err != nil {
			t.Fatal(err)
		}
	}
	// A stored export keyed the same way: its plain values (a PR's keeps its suffix) become the rows' keyed ones.
	s.BlobDir = t.TempDir()
	export := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(queued, 10), "findings.sarif")
	os.MkdirAll(filepath.Dir(export), 0o700)
	already := s.fingerprint(dupLegacy)
	fps := []string{legacy, legacy + "#pr/7", already}
	if err := writeFile(export, func(w io.Writer) error {
		return sarif.Write(w, sarif.Tool{Name: "berite"}, nil, func(yield func(sarif.Out) bool) {
			for i, fp := range fps {
				yield(sarif.Out{RuleID: "r", Message: "m", URI: strconv.Itoa(i), Fingerprint: fp})
			}
		})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rekey(ctx); err != nil {
		t.Fatal(err)
	}
	ef, _ := os.Open(export)
	var gotFP []string
	sarif.Each(ef, func(r *sarif.Result) error {
		gotFP = append(gotFP, r.PartialFingerprints[sarif.FingerprintKey])
		return nil
	})
	ef.Close()
	if want := []string{s.fingerprint(legacy), s.fingerprint(legacy) + "#pr/7", already}; !slices.Equal(gotFP, want) {
		t.Errorf("stored SARIF after rekey: %q, want %q", gotFP, want)
	}
	if fi, err := os.Stat(export); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("stored SARIF after rekey: %v %v, want 0640", fi, err)
	}
	var keys []string
	rows, _ := pool.Query(ctx, "SELECT key FROM finding WHERE asset = $1 ORDER BY key", tag+"/f")
	for rows.Next() {
		var k string
		rows.Scan(&k)
		keys = append(keys, k)
	}
	if len(keys) != 2 || !slices.Contains(keys, s.fingerprint(legacy)) || !slices.Contains(keys, s.fingerprint(dupLegacy)) {
		t.Errorf("after rekey: %v", keys)
	}
	// A PR's and a branch's keys keep their suffix: only the plain part is keyed, so new scans still match them and a
	// PR finding the base branch has is still not new.
	pool.Exec(ctx, "DELETE FROM finding WHERE asset LIKE $1", tag+"%")
	branch := key("secret", tag, "c", "3")
	for k, asset := range map[string]string{legacy: tag + "/f", legacy + "#pr/7": tag + "/f#pr/7", dupLegacy + "#pr/7": tag + "/f#pr/7",
		branch + "@feature": tag + "/f@feature"} {
		if _, err := pool.Exec(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id)
			VALUES ($1, $2, 'secret', 'gitleaks', 'r', 'r', 'f', 'high', $3)`, k, asset, queued); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Rekey(ctx); err != nil {
		t.Fatal(err)
	}
	for want, isNew := range map[string]bool{s.fingerprint(legacy) + "#pr/7": false, s.fingerprint(dupLegacy) + "#pr/7": true, s.fingerprint(branch) + "@feature": false} {
		var got bool
		if err := pool.QueryRow(ctx, "SELECT "+notOnBase+" FROM finding f WHERE key = $1", want).Scan(&got); err != nil || got != isNew {
			t.Errorf("after rekey: %s: %v, new on its PR = %v, want %v", want, err, got, isNew)
		}
	}
	if n, err := s.Rekey(ctx); err != nil || n != 0 {
		t.Errorf("second rekey: %d %v, want 0 (idempotent)", n, err)
	}
}

// deleteTestRows deletes the scans (with their jobs) and findings under prefix + a UnixNano tag from lo to hi: a
// test's own rows, or the rows of runs over 10 minutes old that were killed before their cleanup ran. Rows of a run
// still going on the shared dev DB are younger, so they stay.
func deleteTestRows(t *testing.T, pool *pgxpool.Pool, prefix string, lo, hi int64) {
	tagged := func(col string) string {
		return "substring(" + col + " from '^" + prefix + `(\d{1,19})(/|$)')::bigint BETWEEN $1 AND $2`
	}
	for _, q := range []string{"DELETE FROM finding WHERE " + tagged("asset"),
		"DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE " + tagged("path") + ")",
		"DELETE FROM scan WHERE " + tagged("path")} {
		if _, err := pool.Exec(context.Background(), q, lo, hi); err != nil {
			t.Error(err)
		}
	}
}

func TestFindingsFingerprint(t *testing.T) { // /v1/findings carries SARIF's partialFingerprints value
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
	t.Cleanup(pool.Close) // not defer: that would close it before the cleanup below deletes the rows
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	ns := time.Now().UnixNano()
	asset := "/test-fp-" + strconv.FormatInt(ns, 10)
	deleteTestRows(t, pool, "/test-fp-", 0, ns-int64(10*time.Minute))
	t.Cleanup(func() { deleteTestRows(t, pool, "/test-fp-", ns, ns) })
	var scanID int64
	if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner) VALUES ($1, 'x') RETURNING id", asset).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	s := &Service{Pool: pool, FPKey: bytes.Repeat([]byte{9}, 32)}
	dep, keyed, unkeyed := key("dependency", asset, "pkg:npm/x", "CVE-1"), s.fingerprint(key("secret", asset, "a")), key("secret", asset, "b")
	for _, f := range []struct{ key, kind, scanner, file string }{
		{dep, "dependency", "grype", "package-lock.json"}, {dep, "dependency", "osv-scanner", "package-lock.json"},
		{keyed, "secret", "gitleaks", "a"}, {unkeyed, "secret", "gitleaks", "b"},
		// a code finding's plain key hashes the flagged line, a credential rule's literal included
		{key("sast", asset, "opengrep", "r", "c", `PASSWORD = "x"`), "sast", "opengrep", "c"}, {key("sast", asset, "opengrep", "r", "d", "y"), "iac", "opengrep", "d"}} {
		var fixedIn []string
		if f.kind == "dependency" {
			fixedIn = []string{"4.17.19", "4.17.21"}
		}
		if _, err := pool.Exec(ctx, upsertFinding, upArgs(up{key: f.key, kind: f.kind, scanner: f.scanner, ruleID: "r", title: "t", file: f.file,
			line: 1, severity: "high", fixedIn: fixedIn}, asset, scanID)...); err != nil {
			t.Fatal(err)
		}
	}
	var list struct {
		Findings []struct {
			Asset, File string
			FP          *string  `json:"fingerprint"`
			FixedIn     []string `json:"fixed_in"`
		}
	}
	json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000").Body.Bytes(), &list)
	got := map[string]string{} // file → fingerprint ("-" = field absent)
	for _, f := range list.Findings {
		if f.Asset == asset {
			got[f.File] = "-"
			if f.FP != nil {
				got[f.File] = *f.FP
			}
			if want := map[bool]int{true: 2, false: 0}[f.File == "package-lock.json"]; f.FixedIn == nil || len(f.FixedIn) != want {
				t.Errorf("%s: fixed_in %#v, want %d versions (never null)", f.File, f.FixedIn, want)
			}
		}
	}
	if want := map[string]string{"package-lock.json": dep, "a": keyed, "b": "-", "c": "-", "d": "-"}; !maps.Equal(got, want) {
		t.Errorf("fingerprints %v, want %v (an unkeyed secret or code hash must not be exposed)", got, want)
	}
	dst := filepath.Join(t.TempDir(), "findings.sarif")
	if err := s.writeSARIF(ctx, scanID, dst); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(dst)
	defer f.Close()
	sarifFP, n := map[string]string{}, 0
	sarif.Each(f, func(r *sarif.Result) error {
		uri, _ := r.Location()
		sarifFP[uri], n = cmp.Or(r.PartialFingerprints[sarif.FingerprintKey], "-"), n+1
		return nil
	})
	if !maps.Equal(sarifFP, got) || n != 5 { // the grype + osv-scanner finding is one result
		t.Errorf("SARIF fingerprints %v (%d results) differ from /v1/findings %v", sarifFP, n, got)
	}
	raw, _ := os.ReadFile(dst)
	if want := `"sources":[{"scanner":"grype","version":"` + grype.version + `","ruleId":"r"},{"scanner":"osv-scanner",`; !bytes.Contains(raw, []byte(want)) {
		t.Errorf("SARIF sources: want %s in\n%s", want, raw)
	}
	if n := bytes.Count(raw, []byte(`"fixed_in":["4.17.19","4.17.21"]`)); n != 1 || bytes.Count(raw, []byte(`fixed_in`)) != 1 {
		t.Errorf("SARIF properties.fixed_in on the dependency result only, got %d:\n%s", n, raw)
	}
}

func TestWriteSARIFMode(t *testing.T) { // the api reads it through the group bit in compose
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
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "findings.sarif")
	if err := (&Service{Pool: pool}).writeSARIF(ctx, -1, dst); err != nil { // no such scan: an empty SARIF log
		t.Fatal(err)
	}
	if fi, err := os.Stat(dst); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("findings.sarif: %v %v, want 0640", fi.Mode(), err)
	}
}

// TestWriteSARIFURI: the export percent-encodes a file's path and writes a dast finding's URL as it is.
func TestWriteSARIFURI(t *testing.T) {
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
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	ns := time.Now().UnixNano()
	asset := "/test-uri-" + strconv.FormatInt(ns, 10)
	t.Cleanup(func() { deleteTestRows(t, pool, "/test-uri-", ns, ns) })
	var scanID int64
	if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner) VALUES ($1, 'x') RETURNING id", asset).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	target := "http://app.test:8080/a b/?q=1"
	for _, u := range []up{{key: key("x", asset, "1"), kind: "secret", scanner: "gitleaks", ruleID: "r", title: "t", file: "C#/a b.cs", line: 1, severity: "high"},
		{key: key("x", asset, "2"), kind: "dast", scanner: "zap", ruleID: "r", title: "t", url: target, severity: "high"}} {
		if _, err := pool.Exec(ctx, upsertFinding, upArgs(u, asset, scanID)...); err != nil {
			t.Fatal(err)
		}
	}
	dst := filepath.Join(t.TempDir(), "findings.sarif")
	if err := (&Service{Pool: pool}).writeSARIF(ctx, scanID, dst); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(dst)
	if !bytes.Contains(raw, []byte(`"uri":"C%23/a%20b.cs"`)) || !bytes.Contains(raw, []byte(`"uri":"`+target+`"`)) {
		t.Errorf("want the file encoded and the dast URL as it is:\n%s", raw)
	}
}

// TestRescans: a fixed finding that comes back is reopened; a tracked-only scan fixes only what it could see.
// Scans are simulated: the upserts a scanner would trigger, then finish with that scan's tracked set.
func TestRescans(t *testing.T) {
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
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	tag := "/test-rescan-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() {
		c := context.Background()
		pool.Exec(c, "DELETE FROM finding WHERE asset LIKE $1", tag+"%")
		pool.Exec(c, "DELETE FROM scan WHERE path LIKE $1", tag+"%")
	})
	s := &Service{Pool: pool}
	type counts struct{ findings, new, fixed, reopened int }
	// scan reports files (secrets, "dep" = a dependency finding) on asset and finishes with tracked (nil = all).
	scan := func(asset string, tracked []string, files ...string) (int64, counts) {
		t.Helper()
		var id int64
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, include_untracked) VALUES ($1, 'x', $2) RETURNING id",
			asset, tracked == nil).Scan(&id); err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			kind := "secret"
			if f == "dep" {
				kind = "dependency"
			}
			if _, err := pool.Exec(ctx, upsertFinding, upArgs(up{key: key(kind, asset, f), kind: kind, scanner: "x", ruleID: "r", title: "t",
				file: f, line: 1, severity: "high"}, asset, id)...); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.finish(ctx, id, asset, len(files), tracked, nil); err != nil {
			t.Fatal(err)
		}
		var sc scanRow
		idS := strconv.FormatInt(id, 10)
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+idS, "id", idS).Body.Bytes(), &sc)
		if sc.Findings == nil || sc.NewFindings == nil || sc.FixedFindings == nil || sc.Reopened == nil {
			t.Fatalf("scan %d: counts missing: %+v", id, sc)
		}
		return id, counts{*sc.Findings, *sc.NewFindings, *sc.FixedFindings, *sc.Reopened}
	}
	type row struct {
		ID            int64
		Status        string
		ReopenedAt    *time.Time `json:"reopened_at"`
		ReopenCount   int        `json:"reopen_count"`
		IgnoredReason *string    `json:"ignored_reason"`
		IgnoredNote   *string    `json:"ignored_note"`
		IgnoredAt     *time.Time `json:"ignored_at"`
		FixedAt       *time.Time `json:"fixed_at"`
	}
	state := func(asset string, query ...string) map[string]row { // file → finding, via GET /v1/findings
		var list struct {
			Findings []struct {
				Asset, File string
				row
			}
		}
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000"+strings.Join(query, "")).Body.Bytes(), &list)
		got := map[string]row{}
		for _, f := range list.Findings {
			if f.Asset == asset {
				got[f.File] = f.row
			}
		}
		return got
	}
	check := func(what string, got, want counts) {
		t.Helper()
		if got != want {
			t.Errorf("%s: scan counts %+v, want %+v", what, got, want)
		}
	}

	// Found, fixed, back → the same finding, open, reopened once; the scan says 1 reopened, 0 new.
	a := tag + "/reopen"
	_, c := scan(a, nil, "config.go")
	check("first", c, counts{1, 1, 0, 0})
	_, c = scan(a, nil)
	check("fix", c, counts{0, 0, 1, 0})
	if r := state(a)["config.go"]; r.Status != "fixed" || r.ReopenCount != 0 || r.ReopenedAt != nil {
		t.Errorf("after fix: %+v", r)
	}
	reopenID, c := scan(a, nil, "config.go")
	check("reopen", c, counts{1, 0, 0, 1})
	if r := state(a)["config.go"]; r.Status != "open" || r.ReopenCount != 1 || r.ReopenedAt == nil {
		t.Errorf("after reopen: %+v, want open, reopen_count 1, reopened_at set", r)
	}
	var list struct{ Scans []scanRow }
	json.Unmarshal(call(t, s.List, "/v1/scans?limit=10").Body.Bytes(), &list)
	for _, sc := range list.Scans {
		if sc.ID == reopenID && (sc.Reopened == nil || *sc.Reopened != 1) {
			t.Errorf("GET /v1/scans item %d: reopened_findings %v, want 1", sc.ID, sc.Reopened)
		}
	}
	_, c = scan(a, nil, "config.go") // still there: no second reopen
	check("rescan", c, counts{1, 0, 0, 0})

	// An include_untracked scan, then a tracked-only one → .env (untracked) stays open, nothing fixed.
	b := tag + "/scope"
	_, c = scan(b, nil, "main.go", ".env", "dep")
	check("untracked", c, counts{3, 3, 0, 0})
	_, c = scan(b, []string{"main.go", "go.mod"}, "main.go", "dep")
	check("tracked-only", c, counts{2, 0, 0, 0})
	if r := state(b)[".env"]; r.Status != "open" {
		t.Errorf(".env after a tracked-only scan: %+v, want open", r)
	}
	// A tracked-only scan still fixes tracked files and dependencies (per asset) it no longer reports.
	_, c = scan(b, []string{"main.go", "go.mod"})
	check("tracked-only, all gone", c, counts{0, 0, 2, 0})
	if got := state(b); got[".env"].Status != "open" || got["main.go"].Status != "fixed" || got["dep"].Status != "fixed" {
		t.Errorf("after an empty tracked-only scan: %+v", got)
	}

	// Tracked-only, then include_untracked → .env is new, nothing else changes.
	d := tag + "/widen"
	_, c = scan(d, []string{"main.go"}, "main.go", "dep")
	check("tracked-only first", c, counts{2, 2, 0, 0})
	_, c = scan(d, nil, "main.go", "dep", ".env")
	check("widen", c, counts{3, 1, 0, 0})
	for f, r := range state(d) {
		if r.Status != "open" || r.ReopenCount != 0 {
			t.Errorf("%s after widening: %+v", f, r)
		}
	}

	// An ignored finding stays ignored when scans see it again, miss it, or see it once more, and is never
	// counted as open, new, fixed or reopened; restoring it makes it open (and counted) again.
	e := tag + "/ignore"
	_, c = scan(e, nil, "pem.go", "ci.yml")
	check("before ignore", c, counts{2, 2, 0, 0})
	triage := func(id int64, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("PATCH", "/v1/findings/"+strconv.FormatInt(id, 10), strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.SetPathValue("id", strconv.FormatInt(id, 10))
		w := httptest.NewRecorder()
		s.Triage(w, r)
		return w
	}
	pem := state(e)["pem.go"].ID
	w := triage(pem, `{"status":"ignored","reason":"false_positive","note":"PEM marker string in a parser, not a key"}`)
	var got row
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || got.ID != pem || got.Status != "ignored" || got.IgnoredReason == nil || *got.IgnoredReason != "false_positive" ||
		got.IgnoredNote == nil || got.IgnoredAt == nil {
		t.Fatalf("ignore: %d %s", w.Code, w.Body)
	}
	for _, step := range []struct {
		what  string
		files []string
		want  counts
	}{
		{"rescan, still reported", []string{"pem.go", "ci.yml"}, counts{1, 0, 0, 0}},
		{"rescan, gone", []string{"ci.yml"}, counts{1, 0, 0, 0}},
		{"rescan, back", []string{"pem.go", "ci.yml"}, counts{1, 0, 0, 0}},
	} {
		id, c := scan(e, nil, step.files...)
		check(step.what, c, step.want)
		// dup_ratio divides by the findings reported (open + ignored): 1.00 with nothing merged
		var sc scanRow
		idS := strconv.FormatInt(id, 10)
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+idS, "id", idS).Body.Bytes(), &sc)
		if sc.DupRatio == nil || *sc.DupRatio != 1 {
			t.Errorf("%s: dup_ratio %v, want 1", step.what, sc.DupRatio)
		}
		if r := state(e)["pem.go"]; r.Status != "ignored" || r.ReopenCount != 0 || r.IgnoredReason == nil || *r.IgnoredReason != "false_positive" {
			t.Errorf("%s: %+v, want still ignored", step.what, r)
		}
		// The export keeps an ignored finding it reported, as an accepted external suppression with the reason.
		dst := filepath.Join(t.TempDir(), "f.sarif")
		if err := s.writeSARIF(ctx, id, dst); err != nil {
			t.Fatal(err)
		}
		out, _ := os.ReadFile(dst)
		sup := `"suppressions":[{"kind":"external","status":"accepted","justification":"false_positive: PEM marker string in a parser, not a key"}]`
		suppressed := strings.Contains(string(out), sup) && strings.Count(string(out), "suppressions") == 1
		if want := step.files[0] == "pem.go"; strings.Count(string(out), `"ruleId":"r","level"`) != len(step.files) || suppressed != want ||
			!want && strings.Contains(string(out), "suppressions") {
			t.Errorf("%s: SARIF %s, want %d results, pem.go suppressed: %v", step.what, out, len(step.files), want)
		}
	}
	if ign := state(e, "&status=ignored"); len(ign) != 1 || ign["pem.go"].ID != pem {
		t.Errorf("status=ignored: %+v", ign)
	}
	if open := state(e, "&status=open"); len(open) != 1 || open["ci.yml"].Status != "open" {
		t.Errorf("status=open: %+v", open)
	}
	w = triage(pem, `{"status":"open"}`)
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || got.Status != "open" || got.IgnoredReason != nil || got.IgnoredNote != nil || got.IgnoredAt != nil {
		t.Errorf("restore: %d %s", w.Code, w.Body)
	}
	_, c = scan(e, nil, "pem.go", "ci.yml")
	check("after restore", c, counts{2, 0, 0, 0})
	// "open" on a fixed finding leaves it fixed; the DB checks reject what the handler lets through by mistake.
	_, c = scan(e, nil, "ci.yml")
	check("fix pem", c, counts{1, 0, 1, 0})
	if w = triage(pem, `{"status":"open"}`); w.Code != 200 || state(e)["pem.go"].Status != "fixed" {
		t.Errorf("open on a fixed finding: %d %s", w.Code, w.Body)
	}

	// Status filter: omitted and "all" mean every status (an unknown one is 400, TestExportRoutes).
	for _, q := range []struct {
		query string
		want  []string
	}{{"", []string{"ci.yml", "pem.go"}}, {"&status=all", []string{"ci.yml", "pem.go"}}, {"&status=open", []string{"ci.yml"}},
		{"&status=fixed", []string{"pem.go"}}, {"&status=ignored", nil}} {
		if got := slices.Sorted(maps.Keys(state(e, q.query))); !slices.Equal(got, q.want) {
			t.Errorf("GET /v1/findings%s: %v, want %v", q.query, got, q.want)
		}
	}

	// Fixed → ignored → restored is fixed again with its fixed_at, and the next scan does not fix it again.
	fixedAt := state(e)["pem.go"].FixedAt
	if w = triage(pem, `{"status":"ignored","reason":"accepted_risk"}`); w.Code != 200 {
		t.Fatalf("ignore a fixed finding: %d %s", w.Code, w.Body)
	}
	w = triage(pem, `{"status":"open"}`)
	got = row{}
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || got.Status != "fixed" || fixedAt == nil || got.FixedAt == nil || !got.FixedAt.Equal(*fixedAt) || got.IgnoredAt != nil {
		t.Errorf("restore a fixed finding: %d %s, want fixed, fixed_at %v", w.Code, w.Body, fixedAt)
	}
	_, c = scan(e, nil, "ci.yml")
	check("scan after restoring a fixed finding", c, counts{1, 0, 0, 0})
	// Fixed → ignored → seen again: it is in the code again, so restoring it makes it open, not fixed.
	triage(pem, `{"status":"ignored","reason":"accepted_risk"}`)
	_, c = scan(e, nil, "pem.go", "ci.yml")
	check("ignored fixed finding seen again", c, counts{1, 0, 0, 0})
	w = triage(pem, `{"status":"open"}`)
	got = row{}
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || got.Status != "open" || got.FixedAt != nil {
		t.Errorf("restore a finding seen while ignored: %d %s, want open, no fixed_at", w.Code, w.Body)
	}
	_, c = scan(e, nil, "pem.go", "ci.yml")
	check("after that restore", c, counts{2, 0, 0, 0})
	if _, err := pool.Exec(ctx, "UPDATE finding SET status = 'ignored' WHERE id = $1", pem); err == nil {
		t.Error("ignored without a reason accepted by the DB")
	}
	if w = triage(1<<62, `{"status":"open"}`); w.Code != 404 {
		t.Errorf("unknown id: %d", w.Code)
	}
}
