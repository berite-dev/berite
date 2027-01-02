package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/dockerguard"
	"github.com/berite-dev/berite/internal/mcp"
	"github.com/berite-dev/berite/internal/scan"
	"github.com/berite-dev/berite/internal/web"
)

type routeCase struct {
	path, auth string
	code       int
	ctype      string
}

// tokMux has the list's handlers without a database: "tok" is an Admin's token.
func tokMux(svc *scan.Service) *http.ServeMux {
	mux := http.NewServeMux()
	for _, rt := range routes(svc, &auth.Service{}, site{files: http.NotFoundHandler()}, nil) {
		if rt.Pattern == "GET /" {
			continue
		}
		mux.HandleFunc(rt.Pattern, web.RequireHost([]string{"localhost"}, web.RequireToken("tok", func(w http.ResponseWriter, r *http.Request) {
			rt.Do(w, r.WithContext(auth.With(r.Context(), auth.Person{Admin: true})))
		})))
	}
	return mux
}

func checkRoutes(t *testing.T, svc *scan.Service, cases []routeCase) {
	t.Helper()
	mux := tokMux(svc)
	for _, c := range cases {
		r := httptest.NewRequest("GET", "http://localhost"+c.path, nil)
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != c.code || (c.ctype != "" && w.Header().Get("Content-Type") != c.ctype) {
			t.Errorf("%s (%q): %d %q, want %d %q", c.path, c.auth, w.Code, w.Header().Get("Content-Type"), c.code, c.ctype)
		}
	}
}

func writeBlobs(blob string, id int64) {
	dir := filepath.Join(blob, "scans", strconv.FormatInt(id, 10))
	os.MkdirAll(dir, 0o750)
	os.WriteFile(filepath.Join(dir, "sbom.cdx.json"), []byte(`{"bomFormat":"CycloneDX"}`), 0o644)
	os.WriteFile(filepath.Join(dir, "findings.sarif"), []byte(`{"version":"2.1.0"}`), 0o644)
	os.WriteFile(filepath.Join(dir, "sbom.spdx.json"), []byte(`{"spdxVersion":"SPDX-2.3"}`), 0o644)
}

// The export routes need the bearer token and are 404 for bad ids and missing files. None of these cases reaches
// the DB.
func TestExportRoutes(t *testing.T) {
	blob := t.TempDir()
	writeBlobs(blob, 7)
	checkRoutes(t, &scan.Service{BlobDir: blob}, []routeCase{
		{"/v1/scans/7/sbom", "", 401, ""},
		{"/v1/scans/7/sbom", "Bearer wrong", 401, ""},
		{"/v1/scans/7/sarif", "", 401, ""},
		{"/v1/scans/7/spdx", "", 401, ""}, // same rules as the CycloneDX file
		{"/v1/scans/8/spdx", "Bearer tok", 404, ""},
		{"/v1/scans/7/sbom.csv", "", 401, ""},
		{"/v1/scans/8/sbom.csv", "Bearer tok", 404, ""},
		{"/v1/findings.csv", "", 401, ""},
		{"/v1/findings.csv?limit=5", "Bearer tok", 400, ""}, // always the whole result
		{"/v1/findings?reachable=yes", "Bearer tok", 400, ""},
		{"/v1/registry", "", 401, ""},
		{"/v1/scans", "", 401, ""},
		{"/v1/scans/8/sbom", "Bearer tok", 404, ""},  // no file
		{"/v1/scans/8/sarif", "Bearer tok", 404, ""}, // same
		{"/v1/scans/x/sbom", "Bearer tok", 404, ""},
		{"/v1/scans/-7/sarif", "Bearer tok", 404, ""},
		{"/v1/scans?limit=0", "Bearer tok", 400, ""}, // paging rules of /v1/findings, checked before any DB access
		{"/v1/scans?before=abc", "Bearer tok", 400, ""},
		{"/v1/findings?status=closed", "Bearer tok", 400, ""},
	})
	// the 400 names every accepted status
	svc := &scan.Service{}
	w := httptest.NewRecorder()
	svc.Findings(w, httptest.NewRequest("GET", "/v1/findings?status=Open", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "status must be open, fixed, ignored or all") {
		t.Errorf("status=Open: %d %s", w.Code, w.Body)
	}
	// same for kind, the 400 lists the accepted kinds
	for _, q := range []string{"kind=secrets", "kind=IAC", "kind=code", "status=open&kind=x"} {
		w = httptest.NewRecorder()
		svc.Findings(w, httptest.NewRequest("GET", "/v1/findings?"+q, nil))
		if w.Code != 400 || !strings.Contains(w.Body.String(), "kind must be secret, dependency, iac, license, dast, sast, cloud, crypto or all") {
			t.Errorf("%s: %d %s", q, w.Code, w.Body)
		}
	}
	// POST /v1/imports is behind the token; GET is not routed
	mux := tokMux(svc)
	for method, want := range map[string]int{"POST": 401, "GET": 405} {
		w = httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, "http://localhost/v1/imports?path=x", strings.NewReader("{}")))
		if w.Code != want {
			t.Errorf("%s /v1/imports without token: %d, want %d", method, w.Code, want)
		}
	}
}

// An unknown /v1/ path is a JSON 404 for any method, a known path with a wrong method keeps its 405, and the
// landing site's 404 stays HTML. GET /v1/findings/{id} checks the token, then the id, before any DB access.
func TestAPINotFound(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "404.html"), []byte("<!doctype html><title>Page not found</title>"), 0o644)
	static, err := web.Static(dir)
	if err != nil {
		t.Fatal(err)
	}
	mux := tokMux(&scan.Service{})
	mux.Handle("GET /", static)
	h := apiNotFound(mux)
	for _, c := range []struct {
		method, path, auth string
		code               int
		ctype, body        string
	}{
		{"GET", "/v1/nope", "", 404, "application/json", `{"error":"not found"}`},
		{"GET", "/v1/nope", "Bearer tok", 404, "application/json", `{"error":"not found"}`},
		{"POST", "/v1/nope", "Bearer tok", 404, "application/json", `{"error":"not found"}`},
		{"DELETE", "/v1/scans/7/nope", "", 404, "application/json", `{"error":"not found"}`},
		{"GET", "/v1/", "", 404, "application/json", `{"error":"not found"}`},
		{"GET", "/v1/imports", "", 404, "application/json", `{"error":"not found"}`}, // POST-only: no landing page
		{"DELETE", "/v1/scans", "", 405, "", ""},                                     // known path, wrong method
		{"PUT", "/v1/findings/7", "", 405, "", ""},
		{"GET", "/v1/findings/7", "", 401, "application/json", `{"error":"unauthorized"}`},
		{"GET", "/v1/findings/7", "Bearer wrong", 401, "application/json", `{"error":"unauthorized"}`},
		{"GET", "/v1/findings/x", "Bearer tok", 400, "application/json", `{"error":"id must be a positive integer"}`},
		{"GET", "/v1/findings/0", "Bearer tok", 400, "application/json", ""},
		{"GET", "/v1/findings/-3", "Bearer tok", 400, "application/json", ""},
		{"GET", "/v1/findings/1.5", "Bearer tok", 400, "application/json", ""},
		{"GET", "/v1/findings/99999999999999999999", "Bearer tok", 400, "application/json", ""},
		{"GET", "/nope", "", 404, "text/html; charset=utf-8", "<!doctype html><title>Page not found</title>"},
		{"GET", "/docs/nope", "", 404, "text/html; charset=utf-8", ""},
		{"GET", "/app/nope", "", 404, "text/html; charset=utf-8", ""},
		{"GET", "/blog/nope", "", 404, "text/html; charset=utf-8", ""},
		{"GET", "/v1nope", "", 404, "text/html; charset=utf-8", ""},
	} {
		r := httptest.NewRequest(c.method, "http://localhost"+c.path, nil)
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code || c.ctype != "" && w.Header().Get("Content-Type") != c.ctype ||
			c.body != "" && strings.TrimSpace(w.Body.String()) != c.body {
			t.Errorf("%s %s (%q): %d %q %s", c.method, c.path, c.auth, w.Code, w.Header().Get("Content-Type"), w.Body)
		}
	}
}

// GET /v1/findings/groups and /counts, PATCH /v1/findings and GET /v1/dashboard need the token and check the request before
// any DB access.
func TestGroupsRoutes(t *testing.T) {
	mux := tokMux(&scan.Service{})
	for _, c := range []struct {
		method, path, auth string
		code               int
		body               string
	}{
		{"GET", "/v1/findings/groups", "", 401, `{"error":"unauthorized"}`},
		{"PATCH", "/v1/findings", "Bearer wrong", 401, `{"error":"unauthorized"}`},
		{"GET", "/v1/findings/groups?severity=x", "Bearer tok", 400, `{"error":"severity must be critical, high, medium, low or info"}`},
		{"GET", "/v1/findings/counts", "", 401, `{"error":"unauthorized"}`},
		{"GET", "/v1/findings/counts?kind=sast", "Bearer tok", 400, `{"error":"unknown parameter \"kind\""}`},
		{"GET", "/v1/dashboard", "", 401, `{"error":"unauthorized"}`},
		{"GET", "/v1/dashboard?tz=Nowhere", "Bearer wrong", 401, `{"error":"unauthorized"}`},
		{"GET", "/v1/dashboard?tz=Nowhere", "Bearer tok", 400, `{"error":"tz must be the name of a time zone, for example Europe/Istanbul"}`},
		{"PATCH", "/v1/findings", "Bearer tok", 400, `{"error":"ids must be a list of 1 to 1000 positive integers"}`},
	} {
		r := httptest.NewRequest(c.method, "http://localhost"+c.path, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != c.code || strings.TrimSpace(w.Body.String()) != c.body {
			t.Errorf("%s %s (%q): %d %s", c.method, c.path, c.auth, w.Code, w.Body)
		}
	}
}

// PATCH /v1/findings/{id}: token, JSON only, 400 for a bad status/reason/note, 404 for an unknown id, 200 + the
// finding; "open" clears the triage fields. Needs a throwaway Postgres (DATABASE_URL).
func TestTriageRoute(t *testing.T) {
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
	tag := "/test-triage-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() {
		pool.Exec(context.Background(), "DELETE FROM finding WHERE asset = $1", tag)
		pool.Exec(context.Background(), "DELETE FROM scan WHERE path = $1", tag)
	})
	var id int64
	if err := pool.QueryRow(ctx, `WITH s AS (INSERT INTO scan (path, scanner) VALUES ($1, 'x') RETURNING id)
		INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id)
		SELECT $1, $1, 'secret', 'gitleaks', 'private-key', 't', 'pem.go', 'high', id FROM s RETURNING id`, tag).Scan(&id); err != nil {
		t.Fatal(err)
	}
	mux := tokMux(&scan.Service{Pool: pool})
	path := "/v1/findings/" + strconv.FormatInt(id, 10)
	long := `"` + strings.Repeat("é", 501) + `"`
	for _, c := range []struct {
		path, auth, ctype, body string
		code                    int
		status                  string // finding status in a 200 body
	}{
		{path, "", "application/json", `{"status":"ignored","reason":"false_positive"}`, 401, ""},
		{path, "Bearer wrong", "application/json", `{"status":"ignored","reason":"false_positive"}`, 401, ""},
		{path, "Bearer tok", "text/plain", `{"status":"ignored","reason":"false_positive"}`, 415, ""},
		{path, "Bearer tok", "application/json", `{"status":"closed"}`, 400, ""},
		{path, "Bearer tok", "application/json", `{"status":"ignored"}`, 400, ""}, // reason required
		{path, "Bearer tok", "application/json", `{"status":"ignored","reason":"wontfix"}`, 400, ""},
		{path, "Bearer tok", "application/json", `{"status":"ignored","reason":"accepted_risk","note":` + long + `}`, 400, ""},
		{path, "Bearer tok", "application/json", `{"status":"ignored","reason":"accepted_risk","note":"a\u0000b"}`, 400, ""},
		{path, "Bearer tok", "application/json", `{"status":"open","reason":"false_positive"}`, 400, ""},
		{path, "Bearer tok", "application/json", `{"status":`, 400, ""},
		{"/v1/findings/999999999999", "Bearer tok", "application/json", `{"status":"open"}`, 404, ""},
		{"/v1/findings/x", "Bearer tok", "application/json", `{"status":"open"}`, 404, ""},
		{path, "Bearer tok", "application/json", `{"status":"ignored","reason":"accepted_risk","note":"` + strings.Repeat("é", 500) + `"}`, 200, "ignored"},
		{path, "Bearer tok", "application/json", `{"status":"open"}`, 200, "open"},
		// 500 emoji \u-escaped as surrogate pairs (Python's json.dumps default) are ~6 KB: fits the 8 KiB cap
		{path, "Bearer tok", "application/json", `{"status":"ignored","reason":"false_positive","note":"` + strings.Repeat(`\ud83d\ude00`, 500) + `"}`, 200, "ignored"},
		{path, "Bearer tok", "application/json", `{"status":"ignored","reason":"false_positive","note":"` + strings.Repeat(`\ud83d\ude00`, 501) + `"}`, 400, ""},
		{path, "Bearer tok", "application/json", `{"status":"open","note":"` + strings.Repeat(" ", 8<<10) + `"}`, 400, ""}, // over 8 KiB
		{path, "Bearer tok", "application/json", `{"status":"open"}`, 200, "open"},
	} {
		r := httptest.NewRequest("PATCH", "http://localhost"+c.path, strings.NewReader(c.body))
		r.Header.Set("Content-Type", c.ctype)
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		var f struct {
			ID        int64
			Status    string
			IgnoredAt *string `json:"ignored_at"`
		}
		json.Unmarshal(w.Body.Bytes(), &f)
		if w.Code != c.code || c.code == 200 && (f.ID != id || f.Status != c.status || (f.IgnoredAt != nil) != (c.status == "ignored")) {
			t.Errorf("%s %s: %d %s, want %d %s", c.path, c.body[:min(len(c.body), 60)], w.Code, w.Body, c.code, c.status)
		}
	}
	// GET /v1/findings/{id} is the list's item for that id, triage included; an unknown id is a JSON 404
	if _, err := pool.Exec(ctx, `UPDATE finding SET status = 'ignored', ignored_reason = 'false_positive', ignored_note = 'n',
		ignored_at = now() WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	get := func(path string) (int, string, map[string]any) {
		r := httptest.NewRequest("GET", "http://localhost"+path, nil)
		r.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		apiNotFound(mux).ServeHTTP(w, r)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, w.Header().Get("Content-Type"), out
	}
	code, ctype, one := get(path)
	_, _, list := get("/v1/findings?status=all&limit=1&before=" + strconv.FormatInt(id+1, 10))
	items, _ := list["findings"].([]any)
	if code != 200 || ctype != "application/json" || len(items) != 1 || one["ignored_reason"] != "false_positive" {
		t.Fatalf("GET %s: %d %q %v; list %v", path, code, ctype, one, list)
	}
	a, _ := json.Marshal(one)
	b, _ := json.Marshal(items[0])
	if string(a) != string(b) {
		t.Errorf("GET %s differs from its list item:\n%s\n%s", path, a, b)
	}
	if code, ctype, out := get("/v1/findings/999999999999"); code != 404 || ctype != "application/json" || out["error"] != "not found" {
		t.Errorf("unknown id: %d %q %v", code, ctype, out)
	}
}

// A done scan's files are served with their media type. A scan that is not done is 404 even when its files
// already exist (Syft writes the SBOM mid-scan). Needs a throwaway Postgres (DATABASE_URL).
func TestExportRoutesDone(t *testing.T) {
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
	tag := "/test-export-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() { pool.Exec(context.Background(), "DELETE FROM scan WHERE path = $1", tag) })
	blob := t.TempDir()
	ids := map[string]string{}
	for _, status := range []string{"done", "running", "queued", "failed"} {
		var id int64
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, 'gitleaks', $2) RETURNING id",
			tag, status).Scan(&id); err != nil {
			t.Fatal(err)
		}
		writeBlobs(blob, id)
		ids[status] = "/v1/scans/" + strconv.FormatInt(id, 10)
	}
	checkRoutes(t, &scan.Service{BlobDir: blob, Pool: pool}, []routeCase{
		{ids["done"] + "/sbom", "Bearer tok", 200, "application/vnd.cyclonedx+json"},
		{ids["done"] + "/sarif", "Bearer tok", 200, "application/sarif+json"},
		{ids["done"] + "/spdx", "Bearer tok", 200, "application/spdx+json"},
		{ids["done"] + "/sbom.csv", "Bearer tok", 200, "text/csv; charset=utf-8"},
		{"/v1/findings.csv", "Bearer tok", 200, "text/csv; charset=utf-8"},
		{ids["running"] + "/spdx", "Bearer tok", 404, ""},
		{ids["running"] + "/sbom.csv", "Bearer tok", 404, ""},
		{ids["running"] + "/sbom", "Bearer tok", 404, ""},
		{ids["running"] + "/sarif", "Bearer tok", 404, ""},
		{ids["queued"] + "/sbom", "Bearer tok", 404, ""}, // retry pending
		{ids["failed"] + "/sbom", "Bearer tok", 404, ""},
	})
}

// Before it waits for the database, the worker empties the lists of the sandboxes' proxies and deletes the token files a
// killed worker left in BERITE_CLONE_DIR, and nothing else; a file it can't delete is logged without its content. The api
// touches neither.
func TestWorkerStartTidiesUpFirst(t *testing.T) {
	lists := t.TempDir()
	list := func(name string) string { return filepath.Join(lists, name, "in", "list") }
	open := "4711 1798480000\nhost git.example.org:443\n"
	for _, name := range []string{"git-proxy", "git-api-proxy", "cloud-proxy", "fetch-proxy"} {
		if err := errors.Join(os.MkdirAll(filepath.Dir(list(name)), 0o700), os.WriteFile(list(name), []byte(open), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("BERITE_PROXY_DIR", lists)
	dir, target := t.TempDir(), filepath.Join(t.TempDir(), "target")
	token, link := filepath.Join(dir, "7.token"), filepath.Join(dir, "8.token")
	stay := []string{filepath.Join(dir, "7", "a.token"), filepath.Join(dir, "7.token.txt"), target}
	os.Mkdir(filepath.Join(dir, "7"), 0o700)
	for _, p := range append(stay, token) {
		if err := os.WriteFile(p, []byte("made-up"), 0o400); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "9.token") // a folder os.Remove could delete
	os.Mkdir(empty, 0o700)

	t.Setenv("BERITE_CLONE_DIR", dir)
	t.Setenv("DATABASE_URL", "postgres://x@127.0.0.1:1/x") // nobody there
	start := func(role string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		if err := run(ctx, role); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s start: %v", role, err)
		}
	}
	start("api")
	if b, err := os.ReadFile(list("git-proxy")); string(b) != open {
		t.Errorf("the api's start changed a list: %q, %v", b, err)
	}
	if _, err := os.Lstat(token); err != nil {
		t.Errorf("the api's start touched a token file: %v", err)
	}
	start("worker")
	for _, name := range []string{"git-proxy", "git-api-proxy", "cloud-proxy", "fetch-proxy"} {
		if b, err := os.ReadFile(list(name)); !regexp.MustCompile("^[0-9]+ 0\n$").Match(b) {
			t.Errorf("%s's list after the start: %q, %v", name, b, err)
		}
	}
	if _, err := os.Lstat(token); !os.IsNotExist(err) {
		t.Errorf("leftover token file after the start: %v", err)
	}
	for _, p := range append(stay, link, empty) {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}

	if os.Getuid() == 0 {
		return // root can delete from a read-only folder
	}
	if err := os.WriteFile(token, []byte("made-up"), 0o400); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	var buf strings.Builder
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	start("worker")
	if out := buf.String(); !strings.Contains(out, token) || strings.Contains(out, "made-up") {
		t.Errorf("log: %s", out)
	}
}

// BERITE_RESCAN_INTERVAL: empty = off, a Go duration >= 1m, anything else refuses to start.
func TestRescanInterval(t *testing.T) {
	for v, want := range map[string]time.Duration{"": 0, "24h": 24 * time.Hour, "1m": time.Minute, "90m": 90 * time.Minute} {
		if d, err := rescanInterval(v); err != nil || d != want {
			t.Errorf("%q: %v %v", v, d, err)
		}
	}
	for _, v := range []string{"1d", "30s", "0", "-1h", "abc", "24"} {
		if _, err := rescanInterval(v); err == nil || !strings.Contains(err.Error(), "BERITE_RESCAN_INTERVAL") {
			t.Errorf("%q accepted: %v", v, err)
		}
	}
}

// BERITE_GO_MODCACHE: empty = off; a clean absolute path; where it exists, only a Go module cache (cache/download),
// never a broader dir such as a home; one that doesn't exist here passes (the guard leaves it out).
func TestGoModCache(t *testing.T) {
	dir := t.TempDir()
	cache, home := filepath.Join(dir, "go", "pkg", "mod"), filepath.Join(dir, "home")
	os.MkdirAll(filepath.Join(cache, "cache", "download"), 0o700)
	os.MkdirAll(home, 0o700)
	os.WriteFile(filepath.Join(home, "cache"), nil, 0o600) // cache/download can't be a dir under a file
	for v, want := range map[string]string{"": "", cache: cache, dir + "/nope": dir + "/nope"} {
		if p, err := goModCache(v); err != nil || p != want {
			t.Errorf("%q: %q %v", v, p, err)
		}
	}
	for _, v := range []string{"go/pkg/mod", cache + "/", dir + "/go/../go/pkg/mod", home, dir, "/"} {
		if p, err := goModCache(v); err == nil || p != "" || !strings.Contains(err.Error(), "BERITE_GO_MODCACHE") {
			t.Errorf("%q accepted: %q %v", v, p, err)
		}
	}
}

// TestFileRoots: a CA or key setting reaches docker-guard as a bind root only when it is a regular file (a symlink
// to one too); a folder, a missing path, a device or "" is left out.
func TestFileRoots(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	os.WriteFile(ca, []byte("x"), 0o644)
	os.Symlink(ca, filepath.Join(dir, "link.pem"))
	got := fileRoots("", dir, filepath.Join(dir, "nope.pem"), "/dev/null", ca, filepath.Join(dir, "link.pem"))
	if want := []string{ca, filepath.Join(dir, "link.pem")}; !slices.Equal(got, want) {
		t.Errorf("fileRoots: %q, want %q", got, want)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestGuardSockets: a sandbox with <vulndb>/grype.new writable is created only through dbupdate's guard socket; the
// worker's refuses it. Each socket controls only the sandboxes it created: the worker can't start or remove
// dbupdate's import, dbupdate can't read a worker sandbox's Env. Sockets in one folder, or one folder inside the
// other, are refused, as a compose mount of the worker's folder would then hold dbupdate's socket.
func TestGuardSockets(t *testing.T) {
	dir := t.TempDir()
	vdb, ws, ds := filepath.Join(dir, "vdb"), filepath.Join(dir, "w", "s"), filepath.Join(dir, "d", "s")
	for _, d := range []string{vdb + "/grype.new", dir + "/blob", dir + "/w", dir + "/d", dir + "/g/d"} {
		os.MkdirAll(d, 0o700)
	}
	var mu sync.Mutex
	created := map[string][]byte{} // container ID -> the create body Docker got
	up := roundTrip(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		w := httptest.NewRecorder()
		id, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1.45/containers/"), "/")
		switch {
		case id == "create":
			id = fmt.Sprintf("%064x", len(created)+1)
			created[id], _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"Id":%q}`, id)
		case rest == "json" && created[id] != nil:
			var b struct {
				Labels     map[string]string
				HostConfig json.RawMessage
			}
			json.Unmarshal(created[id], &b)
			json.NewEncoder(w).Encode(map[string]any{"Id": id, "Name": "/s", "Config": map[string]any{"Labels": b.Labels}, "HostConfig": b.HostConfig})
		case rest == "json":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
		return w.Result(), nil
	})
	img := scan.SandboxImages(nil)[0]
	guard := func(own string, exact ...string) *dockerguard.Guard {
		return dockerguard.New(up, []string{img}, nil, dockerguard.Only{}, nil, dockerguard.Vol{Dir: dir + "/blob", Name: "p_blobs"}, dockerguard.Vol{Dir: vdb, Name: "p_vulndb"}, exact, own)
	}
	ended, end := context.WithCancel(context.Background())
	end() // without the check, both would serve and stop at once
	for _, bad := range [][2]string{{ws, dir + "/w/other"}, {dir + "/g/s", dir + "/g/d/s"}, {dir + "/g/d/s", dir + "/g/s"}} {
		t.Setenv("BERITE_GUARD_SOCKET", bad[0])
		t.Setenv("BERITE_GUARD_DBUPDATE_SOCKET", bad[1])
		if err := serveGuards(ended, guard, vdb); err == nil {
			t.Errorf("sockets %q: no error", bad)
		}
	}
	t.Setenv("BERITE_GUARD_SOCKET", ws)
	t.Setenv("BERITE_GUARD_DBUPDATE_SOCKET", ds)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveGuards(ctx, guard, vdb) }()
	client := map[string]*http.Client{ws: {Transport: docker.Transport(ws), Timeout: 5 * time.Second}, ds: {Transport: docker.Transport(ds), Timeout: 5 * time.Second}}
	call := func(sock, method, path, body string) (int, string) {
		var resp *http.Response
		var err error
		for range 100 { // the listeners come up in the background
			req, _ := http.NewRequest(method, "http://docker/v1.45/containers/"+path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			if resp, err = client[sock].Do(req); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("%s: %v", sock, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	body := func(ro bool) string {
		return `{"Image":"` + img + `","User":"65534:65534","NetworkDisabled":true,"HostConfig":{"NetworkMode":"none",` +
			`"ReadonlyRootfs":true,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges"],"Memory":1073741824,"MemorySwap":1073741824,` +
			`"NanoCpus":1000000000,"PidsLimit":256,"LogConfig":{"Type":"json-file"},` +
			`"Mounts":[{"Type":"bind","Source":"` + vdb + `/grype.new","Target":"/out","ReadOnly":` + strconv.FormatBool(ro) + `}]},"Labels":{"io.berite.sandbox":"1"}}`
	}
	ids := map[string]string{} // socket -> the container created through it
	for _, c := range []struct {
		sock string
		ro   bool
		want int
	}{{ws, false, http.StatusForbidden}, {ds, false, http.StatusCreated}, {ws, true, http.StatusCreated}} {
		code, out := call(c.sock, "POST", "create", body(c.ro))
		if code != c.want {
			t.Errorf("%s: grype.new read-only=%v got %d %s, want %d", c.sock, c.ro, code, out, c.want)
		}
		var ct struct{ Id string }
		if json.Unmarshal([]byte(out), &ct) == nil && ct.Id != "" {
			ids[c.sock] = ct.Id
		}
	}
	for sock, owner := range map[string]string{ws: ds, ds: ws} {
		id := ids[owner]
		// inspect of another container stays open for the DAST network check, but only names, labels and networks
		if code, out := call(sock, "GET", id+"/json", ""); code != http.StatusOK || strings.Contains(out, "HostConfig") {
			t.Errorf("%s: inspect of %s's container: %d %s, want 200 without HostConfig", sock, owner, code, out)
		}
		for _, op := range []string{"POST /start", "POST /wait", "GET /logs?follow=1&stdout=1&stderr=1", "DELETE ?force=1"} {
			m, p, _ := strings.Cut(op, " ")
			if code, _ := call(sock, m, id+p, ""); code != http.StatusForbidden {
				t.Errorf("%s: %s on %s's container got %d, want 403", sock, op, owner, code)
			}
		}
		if code, _ := call(owner, "DELETE", id+"?force=1", ""); code != http.StatusNoContent {
			t.Errorf("%s: DELETE of its own container got %d, want 204", owner, code)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// docker-guard starts with its rule for the download network: there only the download image runs, which may also read
// the registry's CA file. Gitleaks beside it could reach the registry.
func TestGuardDownloadNetwork(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "harbor-ca.pem")
	os.WriteFile(ca, []byte("x"), 0o600)
	t.Setenv("BERITE_SCAN_REGISTRY_CA_FILE", ca)
	up := roundTrip(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		if strings.HasSuffix(r.URL.Path, "/networks/berite_fetch") {
			fmt.Fprint(w, `{"Name":"berite_fetch","Driver":"bridge","Scope":"local","Internal":true}`)
		} else {
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"Id":"%064x"}`, 1)
		}
		return w.Result(), nil
	})
	g := newGuard(up, []dockerguard.Vol{{Dir: dir + "/blobs", Name: "p_blobs"}, {Dir: dir + "/vulndb", Name: "p_vulndb"}}, "")("1")
	for image, want := range map[string]int{scan.FetchImage(images()): http.StatusCreated, scan.SandboxImages(images())[1]: http.StatusForbidden} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/v1.45/containers/create", strings.NewReader(`{"Image":"`+image+`","User":"12345:12345","HostConfig":{"NetworkMode":"berite_fetch",`+
			`"ReadonlyRootfs":true,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges"],"Memory":536870912,"MemorySwap":536870912,`+
			`"NanoCpus":1000000000,"PidsLimit":256,"LogConfig":{"Type":"json-file"},"Mounts":[{"Type":"bind","Source":"`+ca+`","Target":"/run/berite/ca.pem","ReadOnly":true}]},`+
			`"Labels":{"io.berite.sandbox":"1"}}`))
		r.Header.Set("Content-Type", "application/json")
		if g.ServeHTTP(w, r); w.Code != want {
			t.Errorf("%s on berite_fetch: %d %s, want %d", image, w.Code, w.Body, want)
		}
	}
}

// BERITE_MCP off (or empty) → /mcp is 404 for every method before any check; read/on → Host, Origin, token, then
// the MCP server (POST only). The static site's GET / keeps working next to it.
func TestMCPRoutes(t *testing.T) {
	for v, want := range map[string]string{"": "off", "off": "off", "read": "read", "on": "on"} {
		if got, err := mcp.Mode(v); err != nil || got != want {
			t.Errorf("BERITE_MCP=%q: %q %v", v, got, err)
		}
	}
	for _, v := range []string{"ON", "true", "1", "write"} {
		if _, err := mcp.Mode(v); err == nil {
			t.Errorf("BERITE_MCP=%q accepted", v)
		}
	}
	_, api := accountsDB(t)
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	type c struct {
		method, host, origin, auth string
		code                       int
	}
	for mode, cases := range map[string][]c{
		"off": {{"POST", "localhost", "", "Bearer tok", 404}, {"GET", "localhost", "", "", 404}, {"DELETE", "evil.example", "", "", 404}},
		"on": {
			{"POST", "localhost", "", "", 401}, {"POST", "localhost", "", "Bearer wrong", 401}, {"POST", "localhost", "", "tok", 401},
			{"POST", "localhost", "http://evil.example", "Bearer tok", 403}, {"POST", "localhost", "http://evil.example", "", 403},
			{"POST", "evil.example", "", "Bearer tok", 421}, {"GET", "localhost", "", "Bearer tok", 405},
			{"DELETE", "localhost", "", "Bearer tok", 405}, {"POST", "localhost", "", "Bearer tok", 200},
			{"POST", "localhost:8080", "http://localhost:8080", "Bearer tok", 200},
		},
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "index.html"), []byte("site"), 0o644)
		base, stop := startAPI(t, api, map[string]string{"BERITE_MCP": mode, "BERITE_WEB_DIR": dir})
		for _, x := range cases {
			r, _ := http.NewRequest(x.method, base+"/mcp", strings.NewReader(list))
			r.Host = x.host
			r.Header.Set("Content-Type", "application/json")
			for k, v := range map[string]string{"Origin": x.origin, "Authorization": x.auth} {
				if v != "" {
					r.Header.Set(k, v)
				}
			}
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != x.code || res.Header.Get("Access-Control-Allow-Origin") != "" {
				t.Errorf("%s %+v: %d", mode, x, res.StatusCode)
			}
		}
		if code, out := newBrowser(t, base).ask("GET", "/", ""); code != 200 || out != "site" {
			t.Errorf("%s: GET / %d %s", mode, code, out)
		}
		stop()
	}
}

// GET /v1/meta is public and says whether MCP is on, never the mode. Anybody can already tell from /mcp without a token.
func TestMetaMCP(t *testing.T) {
	pool, err := db.Open(context.Background(), "postgres://nobody@127.0.0.1:1/none") // nothing listens there: meta answers without a database
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for mode, want := range map[string]struct {
		mcp  string
		code int // POST /mcp without a token
	}{"": {`{"enabled":false}`, 404}, "off": {`{"enabled":false}`, 404}, "read": {`{"enabled":true}`, 401}, "on": {`{"enabled":true}`, 401}} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		l.Close()
		for k, v := range map[string]string{"BERITE_HTTP_ADDR": addr, "BERITE_WEB_DIR": t.TempDir(), "BERITE_API_TOKEN": "tok",
			"BERITE_SITE": "", "BERITE_ALLOWED_HOSTS": "127.0.0.1", "BERITE_MCP": mode} {
			t.Setenv(k, v)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- serve(ctx, pool, &scan.Service{}) }()
		var res *http.Response
		for range 50 {
			if res, err = http.Get("http://" + addr + "/v1/meta"); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		var meta map[string]json.RawMessage
		err = json.NewDecoder(res.Body).Decode(&meta)
		res.Body.Close()
		if err != nil || string(meta["mcp"]) != want.mcp || string(meta["accounts"]) != "true" { // no answer isn't "no accounts"
			t.Errorf("BERITE_MCP=%q: mcp %s, want %s, accounts %s (%v)", mode, meta["mcp"], want.mcp, meta["accounts"], err)
		}
		if res, err = http.Post("http://"+addr+"/mcp", "application/json", strings.NewReader("{}")); err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want.code {
			t.Errorf("BERITE_MCP=%q: /mcp without a token: %d, want %d", mode, res.StatusCode, want.code)
		}
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

// migrate asks only GET /v1.45/volumes/<vol>: 404 migrates, 200 stops with the upgrade error, and any other answer
// or no socket at all stops with a different one (never migrate on a guess).
func TestPG18Left(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	status := 0
	var got []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.RequestURI())
		w.WriteHeader(status)
		w.Write([]byte(`{"message":"hostile body text"}`)) // must never reach migrate's log line
	})}
	go srv.Serve(ln)
	defer srv.Close()
	ctx := context.Background()
	for _, c := range []struct {
		status int
		want   string // "" = migrate
	}{
		{404, ""},
		{200, "PostgreSQL 18's data is still in volume p_pg18; follow 'Upgrade to PostgreSQL 19' in the docs (Run, then Upgrading)"},
		{403, "can't tell whether volume p_pg18 (PostgreSQL 18's data) exists: docker api 403"},
		{500, "can't tell whether volume p_pg18 (PostgreSQL 18's data) exists: docker api 500"},
	} {
		status, got = c.status, nil
		err := pg18Left(ctx, docker.New(sock), "p_pg18")
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%d: err = %v, want %q", c.status, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "hostile") {
			t.Errorf("%d: the response body reached the error: %v", c.status, err)
		}
		if !slices.Equal(got, []string{"GET /v1.45/volumes/p_pg18"}) {
			t.Errorf("%d: calls = %q", c.status, got)
		}
	}
	if err := pg18Left(ctx, docker.New(filepath.Join(t.TempDir(), "none.sock")), "p_pg18"); err == nil ||
		!strings.Contains(err.Error(), "can't tell whether volume p_pg18") {
		t.Errorf("no socket: err = %v", err)
	}
}

// TestServeDrains: on stop, serve returns only after a request it is still reading has its full answer, and a client
// that never reads its answer holds it no longer than the 10 s limit.
func TestServeDrains(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "big.bin"), make([]byte, 64<<20), 0o644) // more than the sockets' buffers hold
	for k, v := range map[string]string{"BERITE_HTTP_ADDR": addr, "BERITE_WEB_DIR": dir, "BERITE_API_TOKEN": "tok",
		"BERITE_SITE": "", "BERITE_ALLOWED_HOSTS": "127.0.0.1", "BERITE_MCP": ""} {
		t.Setenv(k, v)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, nil, &scan.Service{GitHubSecret: "s"}) }()
	dial := func(head string) net.Conn {
		t.Helper()
		for range 50 {
			if c, err := net.Dial("tcp", addr); err == nil {
				t.Cleanup(func() { c.Close() })
				c.Write([]byte(head))
				return c
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("serve never listened")
		return nil
	}
	body := `{"zen":"half way"}`
	upload := dial("POST /v1/hooks/github HTTP/1.1\r\nHost: 127.0.0.1\r\nX-GitHub-Event: ping\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\n\r\n" + body[:5])
	dial("GET /big.bin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n") // never read
	time.Sleep(300 * time.Millisecond)
	stop := time.Now()
	cancel()
	select {
	case err := <-done:
		t.Fatalf("serve returned (%v) while a request was still being read", err)
	case <-time.After(500 * time.Millisecond):
	}
	upload.Write([]byte(body[5:]))
	res, err := http.ReadResponse(bufio.NewReader(upload), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(res.Body)
	if res.StatusCode != 401 || strings.TrimSpace(string(b)) != `{"error":"bad signature"}` || err != nil {
		t.Errorf("upload after the stop: %d %q %v", res.StatusCode, b, err)
	}
	select {
	case err := <-done:
		if d := time.Since(stop); err != nil || d < 9*time.Second {
			t.Errorf("serve: %v after %s, want nil after the 10 s limit", err, d)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve still running 15 s after the stop")
	}
}

// Every image compose.yaml hands the worker and docker-guard (BERITE_*_IMAGE) is one a sandbox may run.
func TestImages(t *testing.T) {
	b, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(b), "\nx-images: &images\n")
	list, _, _ = strings.Cut(list, "\n\n")
	names := regexp.MustCompile(`(?m)^  (BERITE_[A-Z]+_IMAGE):`).FindAllStringSubmatch(list, -1)
	for _, n := range names {
		t.Setenv(n[1], n[1])
	}
	got := scan.SandboxImages(images())
	for _, n := range names {
		if !slices.Contains(got, n[1]) {
			t.Errorf("%s is not read", n[1])
		}
	}
	if !slices.Contains(got, "BERITE_FETCH_IMAGE") {
		t.Errorf("compose.yaml sets no BERITE_FETCH_IMAGE: %q", names)
	}
}
