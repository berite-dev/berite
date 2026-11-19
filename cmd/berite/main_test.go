package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/internal/mcp"
	"github.com/berite-dev/berite/internal/scan"
	"github.com/berite-dev/berite/internal/web"
)

type routeCase struct {
	path, auth string
	code       int
	ctype      string
}

func checkRoutes(t *testing.T, svc *scan.Service, cases []routeCase) {
	t.Helper()
	mux := http.NewServeMux()
	routeV1(mux, svc, func(h http.HandlerFunc) http.HandlerFunc {
		return web.RequireHost([]string{"localhost"}, web.RequireToken("tok", h))
	})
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
		{"/v1/scans/7/spdx", "", 401, ""}, // D48: same rules as the CycloneDX file
		{"/v1/scans/8/spdx", "Bearer tok", 404, ""},
		{"/v1/findings?reachable=yes", "Bearer tok", 400, ""},
		{"/v1/scans", "", 401, ""},
		{"/v1/scans/8/sbom", "Bearer tok", 404, ""},  // no file
		{"/v1/scans/8/sarif", "Bearer tok", 404, ""}, // same
		{"/v1/scans/x/sbom", "Bearer tok", 404, ""},
		{"/v1/scans/-7/sarif", "Bearer tok", 404, ""},
		{"/v1/scans?limit=0", "Bearer tok", 400, ""}, // paging rules of /v1/findings, checked before any DB access
		{"/v1/scans?before=abc", "Bearer tok", 400, ""},
		{"/v1/findings?status=closed", "Bearer tok", 400, ""},
	})
	// D34: the 400 names every accepted status
	mux := http.NewServeMux()
	routeV1(mux, &scan.Service{}, func(h http.HandlerFunc) http.HandlerFunc { return h })
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/findings?status=Open", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "status must be open, fixed, ignored or all") {
		t.Errorf("status=Open: %d %s", w.Code, w.Body)
	}
	// D35, D38, D41: same for kind, the 400 lists the accepted kinds
	for _, q := range []string{"kind=secrets", "kind=IAC", "kind=code", "status=open&kind=x"} {
		w = httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/findings?"+q, nil))
		if w.Code != 400 || !strings.Contains(w.Body.String(), "kind must be secret, dependency, iac, license, dast, sast, cloud or all") {
			t.Errorf("%s: %d %s", q, w.Code, w.Body)
		}
	}
	// D41: POST /v1/imports is behind the token; GET is not routed
	mux = http.NewServeMux()
	routeV1(mux, &scan.Service{}, func(h http.HandlerFunc) http.HandlerFunc { return web.RequireToken("tok", h) })
	for method, want := range map[string]int{"POST": 401, "GET": 405} {
		w = httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, "/v1/imports?path=x", strings.NewReader("{}")))
		if w.Code != want {
			t.Errorf("%s /v1/imports without token: %d, want %d", method, w.Code, want)
		}
	}
}

// PATCH /v1/findings/{id} (D33): token, JSON only, 400 for a bad status/reason/note, 404 for an unknown id, 200 + the
// finding; "open" clears the triage fields. Needs a throwaway Postgres (docs/backend/run.md).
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
	mux := http.NewServeMux()
	routeV1(mux, &scan.Service{Pool: pool}, func(h http.HandlerFunc) http.HandlerFunc {
		return web.RequireHost([]string{"localhost"}, web.RequireToken("tok", h))
	})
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
		// BUG-20: 500 emoji \u-escaped as surrogate pairs (Python's json.dumps default) are ~6 KB: fits the 8 KiB cap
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
}

// A done scan's files are served with their media type. A scan that is not done is 404 even when its files
// already exist (BUG-11: Syft writes the SBOM mid-scan). Needs a throwaway Postgres (docs/backend/run.md).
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
		{ids["running"] + "/spdx", "Bearer tok", 404, ""},
		{ids["running"] + "/sbom", "Bearer tok", 404, ""},
		{ids["running"] + "/sarif", "Bearer tok", 404, ""},
		{ids["queued"] + "/sbom", "Bearer tok", 404, ""}, // retry pending (BUG-06)
		{ids["failed"] + "/sbom", "Bearer tok", 404, ""},
	})
}

// BERITE_RESCAN_INTERVAL (D48): empty = off, a Go duration >= 1m, anything else refuses to start.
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

// D70: BERITE_MCP off (or empty) → /mcp is 404 for every method before any check; read/on → Host, Origin, token, then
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
		mux := http.NewServeMux()
		mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("site")) })
		routeMCP(mux, mode, mcp.New(&scan.Service{}, mode, "test", "tok"), []string{"localhost"}, "tok")
		for _, x := range cases {
			r := httptest.NewRequest(x.method, "http://"+x.host+"/mcp", strings.NewReader(list))
			r.Header.Set("Content-Type", "application/json")
			for k, v := range map[string]string{"Origin": x.origin, "Authorization": x.auth} {
				if v != "" {
					r.Header.Set(k, v)
				}
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != x.code || w.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Errorf("%s %+v: %d %s", mode, x, w.Code, w.Body)
			}
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Body.String() != "site" {
			t.Errorf("%s: GET / %d", mode, w.Code)
		}
	}
}
