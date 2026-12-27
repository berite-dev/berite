package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"
)

// cut keeps at most n characters, whole ones, and copies only those: a scanned text can be megabytes.
func TestCut(t *testing.T) {
	for _, c := range []struct {
		s    string
		n    int
		want string
	}{{"", 3, ""}, {"abc", 3, "abc"}, {"abcd", 3, "ab…"}, {"äöü", 3, "äöü"}, {"äöüß", 3, "äö…"}, {"钥匙a", 2, "钥…"}, {"ab", 1, "…"}} {
		if got := cut(c.s, c.n); got != c.want {
			t.Errorf("cut(%q, %d) = %q, want %q", c.s, c.n, got, c.want)
		}
	}
	long := strings.Repeat("ä", 2<<20)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := cut(long, 100)
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; utf8.RuneCountInString(got) != 100 || n > 1<<20 {
		t.Errorf("cut of a %d byte text: %d characters, %d bytes allocated", len(long), utf8.RuneCountInString(got), n)
	}
}

// longUp is a finding with every free text of up and every list far over its limit. The names start alike: two of them
// differ only in their last character, after the limits. The keys come from the whole texts, as in queueDeps.
func longUp(s *Service, asset, last string) up {
	text := strings.Repeat("ä", 3*maxText) + last
	u := up{kind: "license", scanner: "grant", severity: "low", confidence: "low", compliance: "{}", evidence: "e", snippet: "s"}
	u.key = s.fingerprint(key("license", asset, versionless("pkg:npm/"+text+"@1"), "unknown"))
	v := reflect.ValueOf(&u).Elem()
	for i := range v.NumField() {
		f := v.Field(i)
		p := reflect.NewAt(f.Type(), f.Addr().UnsafePointer()).Interface()
		switch p := p.(type) {
		case *string:
			if name := v.Type().Field(i).Name; *p == "" && name != "srcKey" {
				*p = text
			}
		case *[]string:
			*p = []string{"1", strings.Repeat("v", maxList), last}
		}
	}
	return u
}

// Every text a scan saves has a limit, whichever column it goes to. Findings whose stored texts are the same after the
// cut stay apart, through a second scan too, and one ignored by hand doesn't cover the other.
func TestLongTextsSaved(t *testing.T) {
	asset := "/longtexts-" + randHex(4)
	s, ctx := vexDB(t, asset)
	a, b := longUp(s, asset, "a"), longUp(s, asset, "b")
	short := up{key: s.fingerprint(key("license", asset, "pkg:npm/x", "unknown")), kind: "license", scanner: "grant", ruleID: "license-unknown",
		title: "No license found for x", file: "package-lock.json", severity: "low", purl: "pkg:npm/x@1", license: "unknown"}
	scan := func() {
		t.Helper()
		var id int64
		if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'grant', 'running') RETURNING id`, asset).Scan(&id); err != nil {
			t.Fatal(err)
		}
		queue, flush := s.upserter(ctx, id, "", asset)
		for _, u := range []up{a, b, short} {
			if err := queue(u); err != nil {
				t.Fatal(err)
			}
		}
		if err := flush(); err != nil {
			t.Fatal(err)
		}
		if err := s.finish(ctx, id, asset, 3, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	state := func() (out string) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, `SELECT string_agg(CASE key WHEN $2 THEN 'a' WHEN $3 THEN 'b' WHEN $4 THEN 'short' ELSE key END || '=' || status ||
			' ' || reopen_count, ', ' ORDER BY id) FROM finding WHERE asset = $1`, asset, a.key, b.key, short.key).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	scan()
	if got := state(); got != "a=open 0, b=open 0, short=open 0" {
		t.Errorf("first scan: %s", got)
	}
	rows, err := s.Pool.Query(ctx, `SELECT c.key, c.value FROM finding f, jsonb_each(to_jsonb(f)) c WHERE f.key = $1
		UNION ALL SELECT 'source ' || c.key, c.value FROM finding f JOIN finding_source fs ON fs.finding_id = f.id, jsonb_each(to_jsonb(fs)) c WHERE f.key = $1`, a.key)
	if err != nil {
		t.Fatal(err)
	}
	texts, lists := 0, 0
	for rows.Next() {
		var col string
		var v any
		if err := rows.Scan(&col, &v); err != nil {
			t.Fatal(err)
		}
		switch v := v.(type) {
		case string:
			limit := maxField
			switch col {
			case "title", "description", "resolution":
				limit = maxText
			case "rule_id", "source rule_id":
				limit = maxRuleID
			}
			n := utf8.RuneCountInString(v)
			if n > limit {
				t.Errorf("%s: %d characters stored, limit %d", col, n, limit)
			}
			if strings.HasSuffix(v, "ä…") {
				texts++
			}
		case []any:
			lists++
			want := []any{"1"}
			if col == "versions" {
				want = []any{"1", ""}
			}
			if !reflect.DeepEqual(v, want) {
				t.Errorf("%s: %d values stored, want %q", col, len(v), want)
			}
		}
	}
	if rows.Err() != nil || texts != 15 || lists != 5 {
		t.Errorf("%d cut texts and %d lists stored, want 15 and 5 (%v)", texts, lists, rows.Err())
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE finding SET status = 'ignored', ignored_reason = 'accepted_risk', ignored_at = now() WHERE key = $1`, a.key); err != nil {
		t.Fatal(err)
	}
	scan()
	if got := state(); got != "a=ignored 0, b=open 0, short=open 0" {
		t.Errorf("second scan: %s", got)
	}
	var row string
	if err := s.Pool.QueryRow(ctx, `SELECT concat_ws('|', rule_id, title, file, purl, license) FROM finding WHERE key = $1`, short.key).Scan(&row); err != nil {
		t.Fatal(err)
	}
	if want := "license-unknown|No license found for x|package-lock.json|pkg:npm/x@1|unknown"; row != want {
		t.Errorf("ordinary finding: %s, want %s", row, want)
	}
}

// A finding stored with longer texts than a scan saves now is listed, opened and exported with its texts cut, and the
// next scan cuts the row itself: the same finding, neither closed nor reopened.
func TestLongTextsStored(t *testing.T) {
	asset := "/longstored-" + randHex(4)
	s, ctx := vexDB(t, asset)
	long := strings.Repeat("ö", 3*maxText)
	purl := "pkg:npm/lodash@4.17.15-" + long
	k := s.fingerprint(key("dependency", asset, "pkg:npm/lodash", "CVE-2021-23337"))
	var scanID, id int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'grype', 'done') RETURNING id`, asset).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	if err := s.Pool.QueryRow(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, purl, description, resource, license, parameter,
		risk, last_seen_scan_id) VALUES ($1, $2, 'dependency', 'grype', 'CVE-2021-23337', $3, $3, 'high', $4, $3, $3, $3, $3, 100, $5) RETURNING id`,
		k, asset, long, purl, scanID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	check := func(what string, f findingRow) {
		t.Helper()
		if f.ID != id {
			t.Fatalf("%s: finding %d, want %d", what, f.ID, id)
		}
		for _, c := range []struct {
			name, v string
			limit   int
		}{{"title", f.Title, maxText}, {"file", f.File, maxField}, {"purl", deref(f.PURL), maxField}, {"description", deref(f.Description), maxText},
			{"resource", deref(f.Resource), maxField}, {"license", deref(f.License), maxField}, {"parameter", deref(f.Parameter), maxField}} {
			if n := utf8.RuneCountInString(c.v); n != c.limit {
				t.Errorf("%s: %s has %d characters, want %d", what, c.name, n, c.limit)
			}
		}
	}
	for _, q := range []string{"", "&sort=risk"} {
		var out struct{ Findings []findingRow }
		if err := json.Unmarshal(call(t, s.Findings, fmt.Sprintf("/v1/findings?scan=%d%s", scanID, q)).Body.Bytes(), &out); err != nil || len(out.Findings) != 1 {
			t.Fatal(len(out.Findings), err)
		}
		check("list"+q, out.Findings[0])
	}
	var one findingRow
	if err := json.Unmarshal(call(t, s.Finding, "/v1/findings/x", "id", fmt.Sprint(id)).Body.Bytes(), &one); err != nil {
		t.Fatal(err)
	}
	check("one", one)

	// the same package again, as a scan reports it
	vexScan(t, s, ctx, asset, nil, nil) // VEX reads rows the scan didn't refresh too
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'grype', 'running') RETURNING id`, asset).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	queue, flush := s.upserter(ctx, scanID, "", asset)
	if err := s.queueDeps(asset, merge([]report{{scanner: "grype", id: "CVE-2021-23337", purl: purl, title: long, severity: "high"}}), queue, nil); err != nil {
		t.Fatal(err)
	}
	if err := flush(); err != nil {
		t.Fatal(err)
	}
	if err := s.finish(ctx, scanID, asset, 1, nil, nil); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := s.Pool.QueryRow(ctx, `SELECT string_agg(concat_ws(' ', id, status, reopen_count, char_length(title), char_length(description), char_length(purl)), ', ') FROM finding WHERE asset = $1`, asset).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%d open 0 %d %d %d", id, maxTitle, maxText, maxField); got != want {
		t.Errorf("after the next scan: %s, want %s", got, want)
	}
}

// An advisory only Grype knows has a paragraph as its title: the finding gets a short title and the whole text as its
// description, and VEX still finds the malware words that are only in the rest of it.
func TestLongDependencyTitle(t *testing.T) {
	asset := "/longtitle-" + randHex(4)
	s, ctx := vexDB(t, asset)
	bug := "A flaw was found in the parser of this library. " + strings.Repeat("It reads past the end of its buffer when a header is cut short. ", 5)
	bad := strings.Repeat("This release was published by someone who took over the account of its author. ", 3) + "It holds malicious code."
	ups := map[string]up{}
	if err := s.queueDeps(asset, merge([]report{
		{scanner: "grype", id: "CVE-1", purl: "pkg:npm/bug@1.0.0", title: bug, severity: "high"},
		{scanner: "grype", id: "CVE-2", purl: "pkg:npm/bad@1.0.0", title: bad, severity: "high"},
		{scanner: "grype", id: "CVE-3", purl: "pkg:npm/short@1.0.0", title: "Prototype pollution", severity: "high"},
		{scanner: "grype", id: "CVE-4", purl: "pkg:npm/bundled@1.0.0", title: bad, severity: "high", files: []string{"node_modules/npm/docs/package.json"}},
	}), func(u up) error { ups[u.ruleID] = u; return nil }, nil); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string][2]string{
		"CVE-1": {"A flaw was found in the parser of this library", strings.TrimSpace(bug)},
		"CVE-2": {"This release was published by someone who took over the account of its author", bad},
		"CVE-3": {"Prototype pollution", ""},
		"CVE-4": {"This release was published by someone who took over the account of its author", bundledNote + "\n\n" + bad},
	} {
		if u := ups[id]; u.title != want[0] || u.description != want[1] {
			t.Errorf("%s: title %q, description %q, want %q", id, u.title, u.description, want)
		}
	}
	vexScan(t, s, ctx, asset, ups, []vexFile{{name: vexFileName, data: openVEXDoc("https://vendor.example/vex/long", 1, "2026-12-01T00:00:00Z",
		ovStmt("CVE-1", "pkg:npm/bug", "not_affected", `,"justification":"component_not_present"`),
		ovStmt("CVE-2", "pkg:npm/bad", "not_affected", `,"justification":"component_not_present"`))}})
	var got string
	if err := s.Pool.QueryRow(ctx, `SELECT string_agg(rule_id || ' ' || status, ', ' ORDER BY rule_id) FROM finding WHERE asset = $1`, asset).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "CVE-1 ignored, CVE-2 open, CVE-3 open, CVE-4 open"; got != want {
		t.Errorf("after VEX: %s, want %s", got, want)
	}
}

// The versions left out of a list over its limit stay unknown to VEX: a statement about some versions can't cover them.
func TestLongVersionList(t *testing.T) {
	u := up{versions: []string{"1.0.0", "1.0.1-" + strings.Repeat("a", maxList), "9.9.9"}}
	args := upArgs(u, "", 1)
	stored := args[len(args)-1].([]string)
	if !slices.Equal(stored, []string{"1.0.0", ""}) {
		t.Fatalf("%d versions stored", len(stored))
	}
	ids := []string{"CVE-1"}
	for _, c := range []struct {
		s    vexStatement
		want bool
	}{
		{vexStatement{Vulns: ids, PURL: "pkg:npm/a"}, true}, // every version
		{vexStatement{Vulns: ids, PURL: "pkg:npm/a", Range: "vers:npm/<2.0.0"}, false},
		{vexStatement{Vulns: ids, PURL: "pkg:npm/a", Range: "vers:npm/>=0"}, false},
		{vexStatement{Vulns: ids, PURL: "pkg:npm/a@1.0.0"}, false},
	} {
		if got := !slices.ContainsFunc(stored, func(v string) bool { return !c.s.matches("pkg:npm/a", v, ids) }); got != c.want {
			t.Errorf("%s %s covers every version: %v, want %v", c.s.PURL, c.s.Range, got, c.want)
		}
	}
}

// Saving many findings with long texts or long version lists holds a few MiB of them at a time, not all of them: the worker has 64 MiB.
func TestLongTextsHeap(t *testing.T) {
	asset := "/longheap-" + randHex(4)
	s, ctx := vexDB(t, asset)
	cfg := s.Pool.Config()
	var peak uint64
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		return liveConn{c, &peak}, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	w := &Service{Pool: pool, BlobDir: t.TempDir()}
	var id int64
	if err := pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'grant', 'running') RETURNING id`, asset).Scan(&id); err != nil {
		t.Fatal(err)
	}
	queue, flush := w.upserter(ctx, id, "", asset)
	const n = 1000
	for i := range n {
		text := fmt.Sprint(i, strings.Repeat("x", 20_000))
		u := up{key: key(asset, text), kind: "license", scanner: "grant", ruleID: "license-unknown", title: text, purl: text, severity: "low"}
		if i < 40 {
			u.versions = slices.Repeat([]string{strings.Repeat("v", 9_000)}, 100)
		}
		if err := queue(u); err != nil {
			t.Fatal(err)
		}
	}
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	if err := flush(); err != nil {
		t.Fatal(err)
	}
	if grow := (float64(peak) - float64(m.HeapAlloc)) / (1 << 20); peak == 0 || grow > 12 {
		t.Errorf("saving %d findings held %.1f MiB more (bound 12 MiB)", n, grow)
	}
}
