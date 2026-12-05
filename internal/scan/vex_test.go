package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var vexNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// mustVEX parses doc or fails the test.
func mustVEX(t *testing.T, doc string) *vexDoc {
	t.Helper()
	d, err := parseVEX(strings.NewReader(doc), vexNow)
	if err != nil {
		t.Fatalf("parseVEX: %v", err)
	}
	return d
}

func TestParseOpenVEX(t *testing.T) {
	d := mustVEX(t, `{
	  "@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.test/vex/1", "author": "Acme PSIRT",
	  "timestamp": "2026-11-20T10:00:00Z", "version": 3,
	  "statements": [
	    {"vulnerability": {"name": "CVE-2026-1", "aliases": ["GHSA-aaaa-bbbb-cccc"]},
	     "products": [{"@id": "pkg:npm/%40acme/lib@1.2.3?arch=x#sub", "subcomponents": [{"@id": "pkg:npm/left-pad@1.0.0"}, {"identifiers": {"purl": "pkg:PyPI/Foo_Bar"}}]},
	                  {"@id": "pkg:golang/example.test/m@v1.0.0"}],
	     "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path", "impact_statement": "the lookup is \u202eoff",
	     "action_statement": "none"},
	    {"vulnerability": {"name": "CVE-2026-2"}, "timestamp": "2026-11-21T10:00:00.5+01:00",
	     "products": [{"identifiers": {"cpe23": "cpe:2.3:a:acme:lib:1:*:*:*:*:*:*:*"}}, {"@id": "https://example.test/not-a-purl"}, {"@id": "pkg:npm/bad/../x"}],
	     "status": "fixed", "status_notes": "backported"}
	  ]}`)
	if d.Format != "openvex" || d.DocID != "https://example.test/vex/1" || d.Author != "Acme PSIRT" || d.Version != 3 ||
		!d.Issued.Equal(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("document: %+v", d)
	}
	var got []string
	for _, s := range d.Statements {
		got = append(got, strings.Join(s.Vulns, ",")+" "+s.PURL+" "+s.Status+" "+s.Justification+" | "+s.Note+" | "+s.Action+" "+s.TS.UTC().Format(time.RFC3339))
	}
	want := []string{ // subcomponents replace their product; the document timestamp cascades; bidi controls dropped
		"CVE-2026-1,GHSA-aaaa-bbbb-cccc pkg:npm/left-pad@1.0.0 not_affected vulnerable_code_not_in_execute_path | the lookup is off | none 2026-11-20T10:00:00Z",
		"CVE-2026-1,GHSA-aaaa-bbbb-cccc pkg:pypi/foo-bar not_affected vulnerable_code_not_in_execute_path | the lookup is off | none 2026-11-20T10:00:00Z",
		"CVE-2026-1,GHSA-aaaa-bbbb-cccc pkg:golang/example.test/m@v1.0.0 not_affected vulnerable_code_not_in_execute_path | the lookup is off | none 2026-11-20T10:00:00Z",
	}
	if !slices.Equal(got, want) {
		t.Errorf("statements:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if d.Unmatched != 3 { // a CPE, a non-purl @id and an invalid purl
		t.Errorf("unmatched %d, want 3", d.Unmatched)
	}
}

func TestParseCycloneDXVEX(t *testing.T) {
	d := mustVEX(t, `{
	  "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:1111", "version": 2,
	  "metadata": {"timestamp": "2026-11-22T00:00:00Z", "authors": [{"name": "Acme"}]},
	  "components": [{"bom-ref": "lib", "purl": "pkg:maven/org.acme/lib@2.0.0", "components": [{"bom-ref": "inner", "purl": "pkg:npm/inner@1.0.0"}]}],
	  "vulnerabilities": [
	    {"id": "CVE-2026-10", "references": [{"id": "GHSA-xxxx-yyyy-zzzz"}],
	     "analysis": {"state": "false_positive", "detail": "not our code", "lastUpdated": "2026-11-25T00:00:00Z"},
	     "affects": [{"ref": "urn:cdx:1111/2#lib"}, {"ref": "inner"}, {"ref": "pkg:npm/plain@3.0.0"}, {"ref": "urn:cdx:1111/2#pkg%3Anpm%2Fenc%401.0.0"}, {"ref": "nothing"}]},
	    {"id": "CVE-2026-11", "analysis": {"state": "resolved", "justification": "code_not_reachable", "firstIssued": "2026-11-23T00:00:00Z"},
	     "affects": [{"ref": "pkg:npm/ranged", "versions": [{"version": "1.0.0"}, {"range": "vers:npm/>=2.0.0|<3.0.0", "status": "unaffected"},
	       {"range": ">=4"}, {"version": "5.0.0", "status": "affected"}, {}]}]},
	    {"id": "CVE-2026-12", "analysis": {"state": "exploitable", "response": ["update", "workaround_available"]}, "affects": [{"ref": "pkg:npm/x@1.0.0"},
	       {"ref": "pkg:npm/y", "versions": [{"version": "2.0.0", "status": "unaffected"}, {"version": "1.5.0", "status": "affected"}]}]},
	    {"id": "CVE-2026-13", "analysis": {"state": "in_triage"}, "affects": [{"ref": "pkg:npm/x@1.0.0"},
	       {"ref": "pkg:npm/y", "versions": [{"range": "vers:npm/>=2.0.0", "status": "unaffected"}]}]},
	    {"id": "CVE-2026-14", "affects": [{"ref": "pkg:npm/x@1.0.0"}]}
	  ]}`)
	if d.Format != "cyclonedx" || d.DocID != "urn:uuid:1111" || d.Version != 2 || d.Author != "Acme" {
		t.Errorf("document: %+v", d)
	}
	var got []string
	for _, s := range d.Statements {
		got = append(got, strings.Join(s.Vulns, ",")+" "+s.PURL+" "+s.Range+" "+s.Status+" "+s.Justification+" | "+s.Note+" | "+s.Action+" "+s.TS.UTC().Format(time.RFC3339))
	}
	want := []string{ // a vulnerability without analysis is no statement
		"CVE-2026-10,GHSA-xxxx-yyyy-zzzz pkg:maven/org.acme/lib@2.0.0  not_affected false_positive | not our code |  2026-11-25T00:00:00Z",
		"CVE-2026-10,GHSA-xxxx-yyyy-zzzz pkg:npm/inner@1.0.0  not_affected false_positive | not our code |  2026-11-25T00:00:00Z",
		"CVE-2026-10,GHSA-xxxx-yyyy-zzzz pkg:npm/plain@3.0.0  not_affected false_positive | not our code |  2026-11-25T00:00:00Z",
		"CVE-2026-10,GHSA-xxxx-yyyy-zzzz pkg:npm/enc@1.0.0  not_affected false_positive | not our code |  2026-11-25T00:00:00Z",
		"CVE-2026-11 pkg:npm/ranged@1.0.0  fixed code_not_reachable |  |  2026-11-23T00:00:00Z",
		"CVE-2026-11 pkg:npm/ranged vers:npm/>=2.0.0|<3.0.0 fixed code_not_reachable |  |  2026-11-23T00:00:00Z",
		"CVE-2026-12 pkg:npm/x@1.0.0  affected  |  | update, workaround_available 2026-11-22T00:00:00Z",
		"CVE-2026-12 pkg:npm/y@1.5.0  affected  |  | update, workaround_available 2026-11-22T00:00:00Z",
		"CVE-2026-13 pkg:npm/x@1.0.0  under_investigation  |  |  2026-11-22T00:00:00Z",
	}
	if !slices.Equal(got, want) {
		t.Errorf("statements:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// "nothing" (no such bom-ref), a range that isn't vers, an "affected" version under a fixed state, an empty entry,
	// and two "unaffected" versions under exploitable and in_triage states
	if d.Unmatched != 6 {
		t.Errorf("unmatched %d, want 6", d.Unmatched)
	}
	// No timestamp anywhere: the time the document was received.
	d = mustVEX(t, `{"bomFormat": "CycloneDX", "vulnerabilities": [{"id": "CVE-1", "analysis": {"state": "in_triage"}, "affects": [{"ref": "pkg:npm/x"}]}]}`)
	if len(d.Statements) != 1 || !d.Statements[0].TS.Equal(vexNow) {
		t.Errorf("fallback time: %+v", d.Statements)
	}
}

func TestParseVEXRefused(t *testing.T) {
	ovex := func(stmts string) string {
		return `{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "x", "timestamp": "2026-11-20T10:00:00Z", "statements": [` + stmts + `]}`
	}
	stmt := `{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:npm/x@1"}], "status": "affected"}`
	for _, c := range []struct{ name, doc, want string }{
		{"empty", "", "the body is empty"},
		{"not JSON", "<bom/>", "malformed JSON"},
		{"closes first", "]]],[[1,2],{}]", "malformed JSON"},
		{"truncated", `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [`, "ends early"},
		{"trailing data", ovex(stmt) + ` {}`, "trailing data"},
		{"array", `[]`, "not a JSON object"},
		{"unknown format", `{"bomFormat": "SPDX"}`, "neither OpenVEX nor CycloneDX"},
		{"unknown status", ovex(strings.Replace(stmt, `"affected"`, `"maybe"`, 1)), "statements[0].status"},
		{"unknown state", `{"bomFormat": "CycloneDX", "vulnerabilities": [{"id": "CVE-1", "analysis": {"state": "maybe"}}]}`, "vulnerabilities[0].analysis.state"},
		{"no vulnerability name", ovex(strings.Replace(stmt, `"CVE-1"`, `""`, 1)), "statements[0].vulnerability.name"},
		{"no vulnerability id", `{"bomFormat": "CycloneDX", "vulnerabilities": [{"analysis": {"state": "in_triage"}}]}`, "vulnerabilities[0].id"},
		{"bad timestamp", ovex(strings.Replace(stmt, `"status"`, `"timestamp": "yesterday", "status"`, 1)), "statements[0].timestamp"},
		{"wrong type", ovex(`{"vulnerability": "CVE-1", "products": [], "status": "affected"}`), "wrong JSON type"},
		{"long document id", `{"bomFormat": "CycloneDX", "serialNumber": "` + strings.Repeat("a", 3000) + `"}`, "document id"},
		{"deep nesting", strings.Repeat("[", 65) + strings.Repeat("]", 65), "nested deeper than 64"},
		{"deep nesting inside", `{"bomFormat": "CycloneDX", "x": ` + strings.Repeat(`{"a":`, 70) + `1` + strings.Repeat("}", 70) + `}`, "nested deeper than 64"},
		{"over 5 MiB", `{"bomFormat": "CycloneDX", "x": [` + strings.Repeat(`"`+strings.Repeat("a", 1<<20-8)+`",`, 5) + `"ab"]}`, "over 5 MiB"},
		{"long string", `{"bomFormat": "CycloneDX", "x": "` + strings.Repeat("a", 1<<20+1) + `"}`, "a JSON string over 1 MiB"},
		{"too many values", ovex(`{"vulnerability": {"name": "CVE-1"}, "products": [` + strings.Repeat(`{"a":[],"b":[]},`, maxVEXValues/3) + `{}], "status": "affected"}`), "JSON objects and arrays"},
		{"too many statements", ovex(strings.TrimSuffix(strings.Repeat(stmt+",", maxVEXStatements+1), ",")), "more than 10000 statements"},
	} {
		_, err := parseVEX(strings.NewReader(c.doc), vexNow)
		var ve *vexError
		if !errors.As(err, &ve) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a vexError with %q", c.name, err, c.want)
		}
	}
}

// The parser never dereferences the JSON-LD @context or any @id.
func TestParseVEXNoRequests(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	mustVEX(t, `{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "`+srv.URL+`/doc", "statements": [{"@id": "`+srv.URL+`/s",
	  "vulnerability": {"@id": "`+srv.URL+`/v", "name": "CVE-1"}, "products": [{"@id": "`+srv.URL+`/p"}], "status": "affected"}]}`)
	if hits != 0 {
		t.Errorf("%d requests to the document's URLs, want 0", hits)
	}
}

func TestVEXMatch(t *testing.T) {
	t1, t2 := vexNow, vexNow.Add(time.Hour)
	st := func(status, purl, rng string, ts time.Time, vulns ...string) vexStatement {
		return vexStatement{Vulns: vulns, PURL: purl, Range: rng, Status: status, Justification: "component_not_present", Note: "gone", TS: ts}
	}
	na := st("not_affected", "pkg:npm/x@1.0.0", "", t1, "CVE-1")
	for _, c := range []struct {
		name       string
		stmts      []vexStatement
		kind, purl string
		ids        []string
		want       string // "-" = no statement applies, else status + "/ignored: note" or "/open"
	}{
		{"not_affected", []vexStatement{na}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "not_affected/ignored: component_not_present: gone"},
		{"fixed", []vexStatement{st("fixed", "pkg:npm/x@1.0.0", "", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "fixed/ignored: fixed: gone"},
		{"fixed without a note", []vexStatement{{Vulns: []string{"CVE-1"}, PURL: "pkg:npm/x", Status: "fixed"}}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "fixed/ignored: fixed"},
		{"affected", []vexStatement{st("affected", "pkg:npm/x@1.0.0", "", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "affected/open"},
		{"under_investigation", []vexStatement{st("under_investigation", "pkg:npm/x@1.0.0", "", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "under_investigation/open"},
		{"alias", []vexStatement{na}, "dependency", "pkg:npm/x@1.0.0", []string{"GHSA-aaaa-bbbb-cccc", "CVE-1"}, "not_affected/ignored: component_not_present: gone"},
		{"alias case", []vexStatement{st("not_affected", "pkg:npm/x", "", t1, "ghsa-AAAA-bbbb-cccc")}, "dependency", "pkg:npm/x@1.0.0", []string{"GHSA-aaaa-bbbb-cccc"}, "not_affected/ignored: component_not_present: gone"},
		{"other vulnerability", []vexStatement{na}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-2"}, "-"},
		{"other version", []vexStatement{na}, "dependency", "pkg:npm/x@1.0.1", []string{"CVE-1"}, "-"},
		{"other package", []vexStatement{na}, "dependency", "pkg:npm/y@1.0.0", []string{"CVE-1"}, "-"},
		{"versionless", []vexStatement{st("not_affected", "pkg:npm/x", "", t1, "CVE-1")}, "dependency", "pkg:npm/x@9.9.9", []string{"CVE-1"}, "not_affected/ignored: component_not_present: gone"},
		{"qualifiers, subpath and case", []vexStatement{st("not_affected", "pkg:pypi/foo-bar@1.0", "", t1, "CVE-1")}, "dependency", "pkg:PyPI/Foo_Bar@1.0?os=linux#src", []string{"CVE-1"}, "not_affected/ignored: component_not_present: gone"},
		{"encoded version", []vexStatement{st("not_affected", vexPURL("pkg:deb/debian/x@1.0%2Bdfsg-1"), "", t1, "CVE-1")}, "dependency", "pkg:deb/debian/x@1.0+dfsg-1?distro=debian-12", []string{"CVE-1"}, "not_affected/ignored: component_not_present: gone"},
		{"in range", []vexStatement{st("not_affected", "pkg:npm/x", "vers:npm/>=1.0.0|<2.0.0", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.5.0", []string{"CVE-1"}, "not_affected/ignored: component_not_present: gone"},
		{"range lower bound", []vexStatement{st("not_affected", "pkg:npm/x", "vers:npm/>=1.0.0|<2.0.0", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "not_affected/ignored: component_not_present: gone"},
		{"range upper bound", []vexStatement{st("not_affected", "pkg:npm/x", "vers:npm/>=1.0.0|<2.0.0", t1, "CVE-1")}, "dependency", "pkg:npm/x@2.0.0", []string{"CVE-1"}, "-"},
		{"below range", []vexStatement{st("not_affected", "pkg:npm/x", "vers:npm/>=1.0.0|<2.0.0", t1, "CVE-1")}, "dependency", "pkg:npm/x@0.9.0", []string{"CVE-1"}, "-"},
		{"second interval", []vexStatement{st("not_affected", "pkg:npm/x", "vers:npm/<1.0.0|>=3.0.0", t1, "CVE-1")}, "dependency", "pkg:npm/x@3.1.0", []string{"CVE-1"}, "not_affected/ignored: component_not_present: gone"},
		{"between intervals", []vexStatement{st("not_affected", "pkg:npm/x", "vers:npm/<1.0.0|>=3.0.0", t1, "CVE-1")}, "dependency", "pkg:npm/x@2.0.0", []string{"CVE-1"}, "-"},
		{"range excludes", []vexStatement{st("not_affected", "pkg:npm/x", "vers:npm/>=1.0.0|!=1.5.0|<2.0.0", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.5.0", []string{"CVE-1"}, "-"},
		{"range equals", []vexStatement{st("not_affected", "pkg:npm/x", "vers:npm/1.2.0|3.0.0", t1, "CVE-1")}, "dependency", "pkg:npm/x@3.0.0", []string{"CVE-1"}, "not_affected/ignored: component_not_present: gone"},
		{"range star", []vexStatement{st("not_affected", "pkg:npm/x", "vers:npm/*", t1, "CVE-1")}, "dependency", "pkg:npm/x@7", []string{"CVE-1"}, "not_affected/ignored: component_not_present: gone"},
		{"range without a version", []vexStatement{st("not_affected", "pkg:npm/x", "vers:npm/*", t1, "CVE-1")}, "dependency", "pkg:npm/x", []string{"CVE-1"}, "-"},
		{"latest wins", []vexStatement{st("affected", "pkg:npm/x@1.0.0", "", t1, "CVE-1"), st("not_affected", "pkg:npm/x", "", t2, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "not_affected/ignored: component_not_present: gone"},
		{"latest wins, reversed", []vexStatement{st("not_affected", "pkg:npm/x", "", t1, "CVE-1"), st("affected", "pkg:npm/x@1.0.0", "", t2, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "affected/open"},
		{"tie: affected beats not_affected", []vexStatement{na, st("affected", "pkg:npm/x", "", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "affected/open"},
		{"tie: under_investigation beats fixed", []vexStatement{st("under_investigation", "pkg:npm/x", "", t1, "CVE-1"), st("fixed", "pkg:npm/x", "", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "under_investigation/open"},
		{"tie: fixed beats not_affected", []vexStatement{na, st("fixed", "pkg:npm/x", "", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "fixed/ignored: fixed: gone"},
		{"malware never ignored", []vexStatement{st("not_affected", "pkg:npm/x", "", t1, "MAL-2026-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"MAL-2026-1"}, "not_affected/open"},
		{"malware by alias", []vexStatement{st("fixed", "pkg:npm/x", "", t1, "GHSA-mmmm-mmmm-mmmm")}, "dependency", "pkg:npm/x@1.0.0", []string{"GHSA-mmmm-mmmm-mmmm", "MAL-2026-2"}, "fixed/open"},
		{"not a dependency", []vexStatement{na}, "license", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "-"},
		{"range of another type", []vexStatement{st("not_affected", "pkg:npm/x", "vers:pypi/>=0", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "-"},
		{"range of another type, star", []vexStatement{st("not_affected", "pkg:npm/x", "vers:maven/*", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "-"},
		{"range type case", []vexStatement{st("not_affected", "pkg:npm/x", "vers:NPM/>=0", t1, "CVE-1")}, "dependency", "pkg:npm/x@1.0.0", []string{"CVE-1"}, "not_affected/ignored: component_not_present: gone"},
	} {
		s := vexDecide(c.stmts, c.kind, c.purl, c.ids)
		got := "-"
		if s != nil {
			note, ignore := vexIgnore(s, c.ids)
			got = s.Status + map[bool]string{true: "/ignored: " + note, false: "/open"}[ignore]
		}
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// Statement text is untrusted: made inert and capped, so the ignored note fits the finding's 500 characters.
func TestVEXNoteCapped(t *testing.T) {
	d := mustVEX(t, `{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [{"vulnerability": {"name": "CVE-1"},
	  "products": [{"@id": "pkg:npm/x"}], "status": "not_affected", "justification": "`+strings.Repeat("j", 300)+`",
	  "impact_statement": "a\u0000b`+strings.Repeat("é", 600)+`", "action_statement": "`+strings.Repeat("x", 600)+`"}]}`)
	s := d.Statements[0]
	note, _ := vexIgnore(&s, []string{"CVE-1"})
	for name, v := range map[string]string{"justification": s.Justification, "note": s.Note, "action": s.Action, "ignored note": note} {
		if n := len([]rune(v)); n > 500 || strings.ContainsRune(v, 0) {
			t.Errorf("%s: %d characters or a NUL", name, n)
		}
	}
	if !strings.HasPrefix(s.Note, "a b") {
		t.Errorf("note %.10q: control characters must become spaces", s.Note)
	}
}

// heavyVEX is the storage amplification shape: one OpenVEX statement whose vulnerability has 100 aliases of 256
// characters, with a 500-character impact and action statement, for n versions of pkg. Each row it splits into holds
// 26,635 bytes of ids and text, so 314 rows stay under 8 MiB and 315 don't.
func heavyVEX(id, pkg string, n int) string {
	al := make([]string, 100)
	for i := range al {
		al[i] = fmt.Sprintf("%0256d", i)
	}
	ps := make([]map[string]string, n)
	for i := range ps {
		ps[i] = map[string]string{"@id": fmt.Sprintf("%s@1.2.%d", pkg, i)}
	}
	b, _ := json.Marshal(map[string]any{"@context": "https://openvex.dev/ns/v0.2.0", "@id": id, "timestamp": "2026-12-01T00:00:00Z", "version": 1,
		"statements": []any{map[string]any{"vulnerability": map[string]any{"name": "CVE-2021-44906", "aliases": al}, "products": ps,
			"status": "not_affected", "justification": "component_not_present", "impact_statement": strings.Repeat("i", 500), "action_statement": strings.Repeat("a", 500)}}})
	return string(b)
}

const vexBytesErr = "invalid VEX: the statements are over 8 MiB once split per package"

// A statement's ids and text are stored again for each package it names, so the statement cap alone let a 180 KB
// document store hundreds of MB: past 8 MiB of them the document is refused, and a repo file that big is a gap.
func TestParseVEXStoredBytesCap(t *testing.T) {
	if d := mustVEX(t, heavyVEX("u", "pkg:npm/minimist", 314)); len(d.Statements) != 314 {
		t.Errorf("314 rows: %d statements", len(d.Statements))
	}
	for _, n := range []int{315, 4000} {
		if _, err := parseVEX(strings.NewReader(heavyVEX("u", "pkg:npm/minimist", n)), vexNow); err == nil || err.Error() != vexBytesErr {
			t.Errorf("%d rows: %v, want %q", n, err, vexBytesErr)
		}
	}
	stmts, read, _, gaps := parseVEXFiles([]vexFile{{name: ".vex/big.json", data: heavyVEX("f", "pkg:npm/minimist", 315)}}, "", vexNow)
	if len(stmts) != 0 || read != 0 || len(gaps) != 1 || gaps[0].File != ".vex/big.json" || gaps[0].Examples[0] != vexBytesErr {
		t.Errorf("repo file: %d statements, %d read, gaps %+v", len(stmts), read, gaps)
	}
}

// A repo VEX file of ~100,000 empty entries (just under the array items cap) once decoded each into a full
// statement struct, ~95 MiB for a 293 KiB file: entries are read one at a time and the empty ones dropped (2 MiB;
// about 19 MiB of short-lived garbage under -race, hence the 32 MiB bound).
func TestParseVEXEmptyEntries(t *testing.T) {
	empties := strings.TrimSuffix(strings.Repeat("{},", maxVEXItems-10), ",")
	for _, c := range []struct{ name, doc string }{
		{"openvex", `{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "x", "statements": [` + empties + `]}`},
		{"cyclonedx", `{"bomFormat": "CycloneDX", "vulnerabilities": [` + empties + `]}`},
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		d, err := parseVEX(strings.NewReader(c.doc), vexNow)
		runtime.ReadMemStats(&after)
		t.Logf("%s: allocated %.1f MiB", c.name, float64(after.TotalAlloc-before.TotalAlloc)/(1<<20))
		if mib := float64(after.TotalAlloc-before.TotalAlloc) / (1 << 20); err != nil || len(d.Statements) != 0 || mib > 32 {
			t.Errorf("%s, %d KiB: %v, allocated %.1f MiB, want no error and under 32 MiB", c.name, len(c.doc)>>10, err, mib)
		}
	}
}

// A 5 MiB document of empty strings opens no object or array, yet each "" (3 bytes) decodes to a 16-byte string:
// ~97 MiB before the 100-entry checks ran. Past maxVEXItems array items the body is refused before any decode.
func TestParseVEXItemsHeap(t *testing.T) {
	empties := strings.TrimSuffix(strings.Repeat(`"",`, (maxVEXBody-300)/3), ",")
	for _, c := range []struct{ name, doc string }{
		{"cyclonedx response", `{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"CVE-1","analysis":{"state":"not_affected","response":[` + empties + `]},"affects":[{"ref":"pkg:npm/a@1"}]}]}`},
		{"openvex aliases", `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","statements":[{"vulnerability":{"name":"CVE-1","aliases":[` + empties + `]},"products":[{"@id":"pkg:npm/a@1"}],"status":"fixed"}]}`},
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := parseVEX(strings.NewReader(c.doc), vexNow)
		runtime.ReadMemStats(&after)
		mib := float64(after.TotalAlloc-before.TotalAlloc) / (1 << 20)
		t.Logf("%s: allocated %.1f MiB, %v", c.name, mib, err)
		if want := "invalid VEX: more than 100000 JSON array items"; err == nil || err.Error() != want || mib > 16 {
			t.Errorf("%s: %v, allocated %.1f MiB; want %q under 16 MiB", c.name, err, mib, want)
		}
	}
}

// A timestamp after the document was received counts as the time it was received, so a far-future one can't beat
// the statements that come after it; earlier ones stay.
func TestVEXFutureTimestampClamped(t *testing.T) {
	d := mustVEX(t, openVEXDoc("x", 1, "9999-12-31T23:59:59Z", ovStmt("CVE-1", "pkg:npm/x", "not_affected", ""),
		ovStmt("CVE-2", "pkg:npm/x", "affected", `,"timestamp":"9999-01-01T00:00:00Z"`),
		ovStmt("CVE-3", "pkg:npm/x", "affected", `,"timestamp":"2026-11-01T00:00:00Z"`)))
	c := mustVEX(t, `{"bomFormat":"CycloneDX","serialNumber":"urn:uuid:1","metadata":{"timestamp":"9999-12-31T23:59:59Z"},
	  "vulnerabilities":[{"id":"CVE-1","analysis":{"state":"not_affected","lastUpdated":"9999-01-01T00:00:00Z"},"affects":[{"ref":"pkg:npm/x"}]},
	  {"id":"CVE-2","analysis":{"state":"not_affected"},"affects":[{"ref":"pkg:npm/x"}]}]}`)
	var got []string
	for _, s := range append(d.Statements, c.Statements...) {
		got = append(got, s.TS.UTC().Format(time.RFC3339))
	}
	if want := []string{"2026-12-01T12:00:00Z", "2026-12-01T12:00:00Z", "2026-11-01T00:00:00Z", "2026-12-01T12:00:00Z", "2026-12-01T12:00:00Z"}; !slices.Equal(got, want) ||
		!d.Issued.Equal(vexNow) || !c.Issued.Equal(vexNow) {
		t.Errorf("timestamps %v, issued %v %v; want %v and %v", got, d.Issued, c.Issued, want, vexNow)
	}
}

// FuzzParseVEX: any input gives a *vexError or statements with a known status, a valid range, capped text and a
// matcher that never panics on them.
func FuzzParseVEX(f *testing.F) {
	f.Add([]byte(`{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "x", "timestamp": "2026-11-20T10:00:00Z", "statements": [
	  {"vulnerability": {"name": "CVE-1", "aliases": ["GHSA-x"]}, "products": [{"@id": "pkg:npm/x@1", "subcomponents": [{"@id": "pkg:npm/y"}]}],
	   "status": "not_affected", "justification": "component_not_present", "impact_statement": "\u202e"}]}`))
	f.Add([]byte(`{"bomFormat": "CycloneDX", "serialNumber": "urn:uuid:1", "components": [{"bom-ref": "a", "purl": "pkg:npm/a@1"}],
	  "vulnerabilities": [{"id": "CVE-1", "analysis": {"state": "resolved"}, "affects": [{"ref": "urn:cdx:1/1#a"},
	  {"ref": "pkg:npm/b", "versions": [{"range": "vers:npm/>=1|<2|!=1.5"}, {"version": "3"}]}]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := parseVEX(bytes.NewReader(b), vexNow)
		var ve *vexError
		if err != nil {
			if !errors.As(err, &ve) {
				t.Fatalf("not a vexError: %v", err)
			}
			return
		}
		for i := range d.Statements {
			s := &d.Statements[i]
			if !slices.Contains(vexStatuses, s.Status) || len(s.Vulns) == 0 || s.Vulns[0] == "" || s.TS.IsZero() {
				t.Fatalf("statement %+v", s)
			}
			if _, ok := parseVers(s.Range); s.Range != "" && !ok {
				t.Fatalf("range %q", s.Range)
			}
			_, version := cutVersion(s.PURL)
			vexDecide(d.Statements, "dependency", s.PURL, s.Vulns)
			inVers(s.Range, version)
			note, _ := vexIgnore(s, s.Vulns)
			for _, v := range []string{s.Justification, s.Note, s.Action, note, d.Author} {
				if utf8.RuneCountInString(v) > maxVEXNote || badRune(v) {
					t.Fatalf("text %q", v)
				}
			}
		}
	})
}

// GitHub's malware advisories come under several titles, often with no MAL- id; VEX must never ignore any of them.
func TestMalwareTitle(t *testing.T) {
	for title, want := range map[string]bool{
		"Malicious code in exclusive_marten_z3n (npm)":          true,
		"Malware in npm-cli-docs":                               true,
		"Embedded malware in coa":                               true,
		"Malicious Package in cal_rd":                           true,
		"rustdecimal removed from crates.io for malicious code": true,
		"Malicious version of strong_password":                  true,
		"Prototype Pollution in lodash":                         false,
		"Regular Expression Denial of Service in minimist":      false,
	} {
		if got := malwareTitle(title); got != want {
			t.Errorf("malwareTitle(%q) = %v, want %v", title, got, want)
		}
	}
}

// vexDecide picks the statement that applies to a finding (nil = none): only dependency findings, the purl (its
// version, or in its range; versionless = every version), and any of the finding's ids. Of several, the latest
// timestamp wins and a tie goes to the safer status (affected, under_investigation, fixed, not_affected); a tie
// on both keeps the first, so the result follows the statements' order.
func vexDecide(stmts []vexStatement, kind, purl string, ids []string) *vexStatement {
	if kind != "dependency" {
		return nil
	}
	base, version := cutVersion(vexPURL(purl))
	var best *vexStatement
	for i := range stmts {
		if s := &stmts[i]; s.matches(base, version, ids) && s.beats(best) {
			best = s
		}
	}
	return best
}
