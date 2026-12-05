package scan

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"testing"
)

// TestFindingsScanFilter: ?scan=<id> lists only the findings whose latest sighting is that scan, with the other
// filters and paging; a scan id that isn't a positive integer is a 400.
func TestFindingsScanFilter(t *testing.T) {
	const asset = "/findings-scan-filter"
	s, ctx := vexDB(t, asset)
	var a, b int64
	for _, id := range []*int64{&a, &b} {
		if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'test', 'done') RETURNING id`, asset).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	for i, f := range []struct {
		kind string
		scan int64
	}{{"secret", a}, {"sast", a}, {"secret", b}, {"secret", a}} {
		if _, err := s.Pool.Exec(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id)
			VALUES ($1, $2, $3, 'test', 'r', $4, 'f', 'high', $5)`, fmt.Sprint(asset, i), asset, f.kind, fmt.Sprint("t", i), f.scan); err != nil {
			t.Fatal(err)
		}
	}
	titles := func(q string) []string {
		var out struct {
			Findings []struct {
				Title string
				Scan  int64 `json:"last_seen_scan_id"`
			}
		}
		if err := json.Unmarshal(call(t, s.Findings, "/v1/findings?"+q).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		var ts []string
		for _, f := range out.Findings {
			ts = append(ts, f.Title)
		}
		return ts
	}
	for q, want := range map[string][]string{
		fmt.Sprint("scan=", a):                             {"t3", "t1", "t0"},
		fmt.Sprint("scan=", b):                             {"t2"},
		fmt.Sprint("scan=", a, "&kind=secret"):             {"t3", "t0"},
		fmt.Sprint("scan=", a, "&limit=2"):                 {"t3", "t1"},
		fmt.Sprint("scan=", b+1000):                        nil,
		fmt.Sprint("scan=", a, "&sort=risk"):               {"t3", "t1", "t0"},
		fmt.Sprint("kind=secret&scan=", a, "&status=open"): {"t3", "t0"},
	} {
		if got := titles(q); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", q, got, want)
		}
	}
	for _, q := range []string{"scan=0", "scan=-1", "scan=x", "scan=1.5"} {
		w := httptest.NewRecorder()
		s.Findings(w, httptest.NewRequest("GET", "/v1/findings?"+q, nil))
		if w.Code != 400 || w.Body.String() != `{"error":"scan must be a positive integer"}`+"\n" {
			t.Errorf("%s: %d %.200s", q, w.Code, w.Body)
		}
	}
}
