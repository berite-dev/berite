package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// merge runs reports through a merger in one call.
func merge(reports []report) []depFinding {
	var m merger
	for _, r := range reports {
		m.add(r) // small slices (tests): never past maxMatchHeld
	}
	return m.findings()
}

func TestMerge(t *testing.T) {
	g := func(id, purl string, aliases ...string) report {
		return report{scanner: "grype", id: id, aliases: aliases, purl: purl, file: "package-lock.json", severity: "high", title: "long description of " + id}
	}
	o := func(id, purl string, aliases ...string) report {
		return report{scanner: "osv-scanner", id: id, aliases: aliases, purl: purl, severity: "medium", title: "summary"}
	}
	type want struct {
		vulnID  string
		sources []string
	}
	for _, c := range []struct {
		name string
		in   []report
		want []want
	}{
		{"same GHSA from both tools → 1 finding, 2 sources",
			[]report{g("GHSA-p6mc-m468-83gw", "pkg:npm/lodash@4.17.15", "CVE-2020-8203"), o("GHSA-p6mc-m468-83gw", "pkg:npm/lodash@4.17.15", "CVE-2020-8203")},
			[]want{{"CVE-2020-8203", []string{"grype", "osv-scanner"}}}},
		{"CVE ↔ GHSA: grype reports the CVE, OSV the GHSA aliasing it",
			[]report{g("CVE-2021-23337", "pkg:npm/lodash@4.17.15"), o("GHSA-35jh-r3h4-6jhm", "pkg:npm/lodash@4.17.15", "CVE-2021-23337")},
			[]want{{"CVE-2021-23337", []string{"grype", "osv-scanner"}}}},
		{"GHSA ↔ OSV id (GO-…), no CVE: canonical is the GHSA",
			[]report{g("GHSA-xxxx-yyyy-zzzz", "pkg:golang/example.com/m@v1.0.0"), o("GO-2026-0001", "pkg:golang/example.com/m@v1.0.0", "GHSA-xxxx-yyyy-zzzz")},
			[]want{{"GHSA-xxxx-yyyy-zzzz", []string{"grype", "osv-scanner"}}}},
		{"transitive: A~B (grype), B~C (osv) → one finding",
			[]report{g("GHSA-aaaa-aaaa-aaaa", "pkg:pypi/django@2.0", "PYSEC-2019-1"), o("PYSEC-2019-1", "pkg:pypi/Django@2.0", "CVE-2019-9999")},
			[]want{{"CVE-2019-9999", []string{"grype", "osv-scanner"}}}},
		{"two versions of one package, same vuln → 1 finding, 1 source per tool",
			[]report{g("GHSA-p6mc-m468-83gw", "pkg:npm/lodash@4.17.15"), g("GHSA-p6mc-m468-83gw", "pkg:npm/lodash@4.17.11")},
			[]want{{"GHSA-p6mc-m468-83gw", []string{"grype"}}}},
		{"same id, different packages → 2 findings",
			[]report{g("CVE-2020-8203", "pkg:npm/lodash@4.17.15"), o("CVE-2020-8203", "pkg:npm/lodash-es@4.17.15")},
			[]want{{"CVE-2020-8203", []string{"grype"}}, {"CVE-2020-8203", []string{"osv-scanner"}}}},
		{"different vulns, same package → 2 findings",
			[]report{g("GHSA-1", "pkg:npm/a@1", "CVE-1"), o("GHSA-2", "pkg:npm/a@1", "CVE-2")},
			[]want{{"CVE-1", []string{"grype"}}, {"CVE-2", []string{"osv-scanner"}}}},
		{"MAL- entry only OSV knows → kept",
			[]report{o("MAL-2026-42", "pkg:npm/evil@1.0.0")},
			[]want{{"MAL-2026-42", []string{"osv-scanner"}}}},
	} {
		got := merge(c.in)
		if len(got) != len(c.want) {
			t.Errorf("%s: %d findings, want %d: %+v", c.name, len(got), len(c.want), got)
			continue
		}
		for i, w := range c.want {
			var srcs []string
			for _, s := range got[i].sources {
				srcs = append(srcs, s.scanner)
			}
			if got[i].vulnID != w.vulnID || !slices.Equal(srcs, w.sources) {
				t.Errorf("%s: finding %d = %s %v, want %s %v", c.name, i, got[i].vulnID, srcs, w.vulnID, w.sources)
			}
		}
	}
	// Merged fields: highest severity, shortest title, first file.
	f := merge([]report{g("GHSA-p6mc-m468-83gw", "pkg:npm/lodash@4.17.15", "CVE-2020-8203"), o("GHSA-p6mc-m468-83gw", "pkg:npm/lodash@4.17.15")})[0]
	if f.severity != "high" || f.title != "summary" || f.file != "package-lock.json" || f.pkg != "pkg:npm/lodash" || f.purl != "pkg:npm/lodash@4.17.15" {
		t.Errorf("merged fields: %+v", f)
	}
	// Report order must not change the canonical id (stable fingerprints).
	a := merge([]report{o("GHSA-b", "pkg:npm/x@1", "GHSA-a"), g("GHSA-a", "pkg:npm/x@1")})[0].vulnID
	b := merge([]report{g("GHSA-a", "pkg:npm/x@1"), o("GHSA-b", "pkg:npm/x@1", "GHSA-a")})[0].vulnID
	if a != "GHSA-a" || b != a {
		t.Errorf("order-dependent canonical id: %s vs %s", a, b)
	}
}

func TestVersionless(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:npm/lodash@4.17.15":                             "pkg:npm/lodash",
		"pkg:npm/lodash":                                     "pkg:npm/lodash",
		"pkg:npm/%40babel/core@7.0.0":                        "pkg:npm/@babel/core",
		"pkg:npm/@babel/core@7.0.0":                          "pkg:npm/@babel/core",
		"pkg:NPM/Lodash@1?vcs_url=x#sub/path":                "pkg:npm/lodash",
		"pkg:pypi/Django_REST.framework@3.0":                 "pkg:pypi/django-rest-framework",
		"pkg:maven/org.Apache.commons/Commons-Text@1.9":      "pkg:maven/org.Apache.commons/Commons-Text", // case-sensitive type
		"pkg:golang/github.com/Foo/bar@v1.2.3?type=module":   "pkg:golang/github.com/Foo/bar",
		"pkg:github/Actions/Checkout@v4":                     "pkg:github/actions/checkout",
		"pkg://npm/left-pad@1.0.0":                           "pkg:npm/left-pad",
		"pkg:composer/Laravel/Framework@10":                  "pkg:composer/laravel/framework",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64": "pkg:deb/debian/openssl",
		"not-a-purl@1":                                       "not-a-purl",
	} {
		if got := versionless(in); got != want {
			t.Errorf("versionless(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseReports(t *testing.T) {
	// Trimmed from real grype 0.121.0 / osv-scanner 2.7.0 output for lodash 4.17.15 (unknown keys must be skipped).
	grypeJSON := `{"matches":[{"vulnerability":{"id":"GHSA-p6mc-m468-83gw","severity":"High","description":"Prototype Pollution","urls":["x"],
		"cvss":[{"metrics":{"baseScore":7.4}}]},"relatedVulnerabilities":[{"id":"CVE-2020-8203","severity":"High"}],"matchDetails":[{"type":"exact"}],
		"artifact":{"name":"lodash","version":"4.17.15","type":"npm","purl":"pkg:npm/lodash@4.17.15","locations":[{"path":"/package-lock.json"}]}}],
		"source":{"type":"sbom"},"descriptor":{"name":"grype","version":"0.121.0"}}`
	osvJSON := `{"results":[{"source":{"path":"/in/sbom.cdx.json","type":"sbom"},"packages":[
		{"package":{"name":"lodash","version":"4.17.15","ecosystem":"npm","purl":"pkg:npm/lodash@4.17.15"},
		 "vulnerabilities":[{"id":"GHSA-p6mc-m468-83gw","aliases":["CVE-2020-8203"],"summary":"Prototype Pollution in lodash",
		   "affected":[{"ranges":[{"events":[{"introduced":"0"}]}]}],"database_specific":{"severity":"HIGH"}},
		   {"id":"GHSA-29mw-wpgm-hmr9","aliases":["CVE-2020-28500"],"summary":"ReDoS","database_specific":{"severity":"MODERATE","cwe_ids":[1]}}],
		 "groups":[{"ids":["GHSA-p6mc-m468-83gw"],"aliases":["CVE-2020-8203","GHSA-p6mc-m468-83gw"],"max_severity":"7.4"},
		   {"ids":["GHSA-29mw-wpgm-hmr9"],"max_severity":""}]},
		{"package":{"name":"evil","ecosystem":"npm","purl":"pkg:npm/evil@1.0.0"},"vulnerabilities":[{"id":"MAL-2026-1","database_specific":{"severity":7}}]}
		]}],"experimental_config":{"licenses":{"summary":false}}}`
	var rs []report
	add := func(r report) { rs = append(rs, r) }
	if _, err := parseGrype(strings.NewReader(grypeJSON), add); err != nil {
		t.Fatal(err)
	}
	if err := parseOSV(strings.NewReader(osvJSON), nil, add); err != nil {
		t.Fatal(err)
	}
	if len(rs) != 4 {
		t.Fatalf("%d reports: %+v", len(rs), rs)
	}
	if r := rs[0]; r.id != "GHSA-p6mc-m468-83gw" || !slices.Equal(r.aliases, []string{"CVE-2020-8203"}) || r.file != "package-lock.json" || r.severity != "high" {
		t.Errorf("grype: %+v", r)
	}
	if rs[1].severity != "high" || rs[2].severity != "medium" || rs[3].severity != "critical" || rs[3].id != "MAL-2026-1" {
		t.Errorf("osv severities: %s %s %s", rs[1].severity, rs[2].severity, rs[3].severity)
	}
	fs := merge(rs)
	if len(fs) != 3 || len(fs[0].sources) != 2 || fs[0].vulnID != "CVE-2020-8203" {
		t.Errorf("merged: %+v", fs)
	}
	// osv-scanner exit 128 (no packages) writes nothing; null arrays are empty.
	if err := parseOSV(strings.NewReader(""), nil, add); err != nil {
		t.Error("empty osv output:", err)
	}
	if _, err := parseGrype(strings.NewReader(`{"matches":null}`), add); err != nil || len(rs) != 4 {
		t.Error("null matches:", err)
	}
	if _, err := parseGrype(strings.NewReader(`{"matches":[{"vulnerability":`), add); err == nil {
		t.Error("truncated report accepted")
	}
}

// rustReports runs osvSBOM and parseOSV on a Cargo.lock SBOM and the real OSV-Scanner 2.7.1 report for it (atty
// 0.2.14: one unmaintained and one unsound RustSec notice; smallvec 1.6.0: a CVSS 9.8 RustSec advisory), plus extra (Grype) reports.
func rustReports(t *testing.T, extra ...report) []depFinding {
	t.Helper()
	comp := func(name, version string) string {
		return fmt.Sprintf(`{"name":"%s","version":"%s","purl":"pkg:cargo/%[1]s@%[2]s","properties":[{"name":"syft:location:0:path","value":"/rust/Cargo.lock"}]}`, name, version)
	}
	_, locs, _, err := osvSBOM(strings.NewReader(`{"components":[`+comp("atty", "0.2.14")+","+comp("smallvec", "1.6.0")+`]}`), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open("testdata/osv-rustsec.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rs := extra
	if err := parseOSV(f, locs, func(r report) { rs = append(rs, r) }); err != nil {
		t.Fatal(err)
	}
	return merge(rs)
}

func findingWith(fs []depFinding, id string) depFinding {
	for _, f := range fs {
		if slices.Contains(f.ids, id) {
			return f
		}
	}
	return depFinding{}
}

// TestOSVOnlyFindingFile: a finding only OSV-Scanner reports carries the lockfile the SBOM names (its report names
// only the SBOM), and merging with Grype's report of the same vuln keeps one finding with one file.
func TestOSVOnlyFindingFile(t *testing.T) {
	fs := rustReports(t, report{scanner: "grype", id: "GHSA-g98v-hv3f-hcfr", purl: "pkg:cargo/atty@0.2.14", severity: "low",
		title: "atty potential unaligned read", file: "rust/Cargo.lock", files: []string{"rust/Cargo.lock"}})
	if len(fs) != 3 {
		t.Fatalf("%d findings, want 3: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.file != "rust/Cargo.lock" || !slices.Equal(f.files, []string{"rust/Cargo.lock"}) {
			t.Errorf("%s: file %q files %v", f.vulnID, f.file, f.files)
		}
	}
	if f := findingWith(fs, "RUSTSEC-2021-0145"); len(f.sources) != 2 || f.vulnID != "GHSA-g98v-hv3f-hcfr" {
		t.Errorf("unsound notice not merged with grype's GHSA: %+v", f)
	}
}

// TestRustSecNoticeLow: RustSec's informational advisories (unmaintained, unsound) are low and say so in the
// title; a real CVSS score from any source still decides the severity.
func TestRustSecNoticeLow(t *testing.T) {
	fs := rustReports(t)
	for id, want := range map[string]string{
		"RUSTSEC-2024-0375": "Unmaintained crate (RustSec notice): `atty` is unmaintained",
		"RUSTSEC-2021-0145": "Unsound code (RustSec notice): Potential unaligned read",
	} {
		if f := findingWith(fs, id); f.severity != "low" || f.title != want {
			t.Errorf("%s: %s %q, want low %q", id, f.severity, f.title, want)
		}
	}
	if f := findingWith(fs, "RUSTSEC-2021-0003"); f.severity != "critical" || strings.Contains(f.title, "notice") {
		t.Errorf("CVSS-rated advisory: %s %q", f.severity, f.title)
	}
	fs = rustReports(t, report{scanner: "grype", id: "GHSA-g98v-hv3f-hcfr", purl: "pkg:cargo/atty@0.2.14", severity: "high"})
	if f := findingWith(fs, "RUSTSEC-2021-0145"); f.severity != "high" {
		t.Errorf("a rated source must win over the notice's low: %s", f.severity)
	}
}

// TestOSVSBOM: OSV-Scanner's copy of the SBOM keeps only the purl types it can match (no pkg:github, which panics
// v2.7.0, no OS or purl-less components) and no dependency graph; every other key is copied; the gaps list what it
// kept per file and ecosystem.
func TestOSVSBOM(t *testing.T) {
	loc := func(p ...string) string {
		var s []string
		for i, f := range p {
			s = append(s, fmt.Sprintf(`{"name":"syft:location:%d:path","value":"%s"}`, i, f))
		}
		return `"properties":[{"name":"syft:package:type","value":"x"},` + strings.Join(s, ",") + "]"
	}
	in := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"app","components":[{"purl":"pkg:github/a/b@v1"}]}},"components":[` +
		`{"name":"actions/download-artifact","version":"v3","purl":"pkg:github/actions/download-artifact@v3",` + loc("/.github/workflows/ci.yml") + `},` +
		`{"name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15",` + loc("/package-lock.json", "/web/package-lock.json", "/package-lock.json") + `},` +
		`{"name":"six","version":"1.17.0","purl":"pkg:pypi/six@1.17.0",` + loc("/requirements.txt") + `},` +
		`{"name":"busybox","purl":"pkg:apk/alpine/busybox@1.36"},{"name":"README.md","type":"file"},"junk",` +
		`{"name":"stdlib","purl":"pkg:golang/stdlib@1.27.3"},{"name":"x","purl":"npm/x@1"}],` +
		`"dependencies":[{"ref":"pkg:github/actions/download-artifact@v3"}],"x":[1,{"y":null}]}`
	var out strings.Builder
	gaps, _, _, err := osvSBOM(strings.NewReader(in), &out)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		BOMFormat  string `json:"bomFormat"`
		Metadata   json.RawMessage
		Components []struct{ Name string }
		Deps       []any `json:"dependencies"`
		X          []any `json:"x"`
	}
	if err := json.Unmarshal([]byte(out.String()), &got); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	var names []string
	for _, c := range got.Components {
		names = append(names, c.Name)
	}
	if !slices.Equal(names, []string{"lodash", "six", "stdlib"}) || got.BOMFormat != "CycloneDX" || got.Deps != nil || len(got.X) != 2 ||
		!strings.Contains(string(got.Metadata), "pkg:github/a/b") {
		t.Errorf("osv SBOM: %s", out.String())
	}
	want := []coverageGap{{File: ".", Ecosystem: "Go", Examples: []string{"stdlib"}}, {File: "package-lock.json", Ecosystem: "npm", Examples: []string{"lodash"}},
		{File: "requirements.txt", Ecosystem: "PyPI", Examples: []string{"six"}}, {File: "web/package-lock.json", Ecosystem: "npm", Examples: []string{"lodash"}}}
	if len(gaps) != len(want) {
		t.Fatalf("gaps %+v", gaps)
	}
	for i, g := range gaps {
		w := want[i]
		if g.File != w.File || g.Ecosystem != w.Ecosystem || g.Count != 1 || !slices.Equal(g.Examples, w.Examples) || g.Check != "vulnerabilities" || g.Reason != osvFailedReason {
			t.Errorf("gap %d: %+v, want %+v", i, g, w)
		}
	}
	// An empty SBOM stays valid; a truncated one is an error.
	out.Reset()
	if gaps, _, _, err := osvSBOM(strings.NewReader(`{"components":[]}`), &out); err != nil || len(gaps) != 0 || out.String() != `{"components":[]}` {
		t.Errorf("empty: %v %v %s", gaps, err, out.String())
	}
	if _, _, _, err := osvSBOM(strings.NewReader(`{"components":[{"purl":"pkg:npm/a@1"}`), io.Discard); err == nil {
		t.Error("truncated SBOM accepted")
	}
	// No locations (an SBOM import): no purl kept in memory for parseOSV, so a big SBOM costs the worker nothing here.
	if _, locs, _, err := osvSBOM(strings.NewReader(`{"components":[{"purl":"pkg:npm/a@1"},{"purl":"pkg:npm/b@1"}]}`), io.Discard); err != nil || len(locs) != 0 {
		t.Errorf("locations: %v %v, want none", locs, err)
	}
}

// genDeps reads as a Syft-like SBOM with one component and the dependency graph of n packages (each depends on five
// others); measure runs when the graph has been read in full, before its closing bracket.
type genDeps struct {
	n, i    int
	buf     []byte
	size    int
	measure func()
}

func (g *genDeps) Read(p []byte) (int, error) {
	for len(g.buf) == 0 {
		switch {
		case g.i == 0:
			g.buf = []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"a","purl":"pkg:npm/a@1"}],"dependencies":[`)
		case g.i <= g.n:
			ref := func(k int) string {
				return fmt.Sprintf(`"pkg:npm/package-%d@1.0.%d?package-id=%016x"`, k, k%7, k*2654435761)
			}
			deps := make([]string, 5)
			for j := range deps {
				deps[j] = ref((g.i + j + 1) % g.n)
			}
			g.buf = fmt.Appendf(nil, `{"ref":%s,"dependsOn":[%s]}`, ref(g.i), strings.Join(deps, ","))
			if g.i > 1 {
				g.buf = append([]byte{','}, g.buf...)
			}
			g.size += len(g.buf)
		case g.i == g.n+1:
			g.measure()
			g.buf = []byte(`]}`)
		default:
			return 0, io.EOF
		}
		g.i++
	}
	n := copy(p, g.buf)
	g.buf = g.buf[n:]
	return n, nil
}

// osvSBOM drops the dependency graph without holding it: a repo's graph is several times its component list, and
// the worker has 64 MiB.
func TestOSVSBOMDependencies(t *testing.T) {
	var ms runtime.MemStats
	live := func() uint64 { runtime.GC(); runtime.ReadMemStats(&ms); return ms.HeapAlloc }
	var before, at uint64
	g := &genDeps{n: 50_000, measure: func() { at = live() }}
	before = live()
	if _, _, _, err := osvSBOM(g, io.Discard); err != nil {
		t.Fatal(err)
	}
	grew := int64(at) - int64(before)
	t.Logf("dependency graph of %d packages: %d KiB; live heap at its end: %d KiB above the start", g.n, g.size>>10, grew>>10)
	if grew > 2<<20 {
		t.Errorf("the live heap grew %d KiB while reading a %d KiB dependency graph", grew>>10, g.size>>10)
	}
}

// Fix versions: Grype's fix.versions and OSV's "fixed" events of this package's ranges, filtered to versions
// above the installed one, merged per finding (deduped, sorted).
func TestFixVersions(t *testing.T) {
	grypeJSON := func(fix string) string {
		return `{"matches":[{"vulnerability":{"id":"GHSA-mh29-5h37-fv8m","fix":{"versions":[` + fix + `],"state":"fixed"}},
			"relatedVulnerabilities":[{"id":"CVE-2025-64718"}],"artifact":{"name":"js-yaml","version":"4.1.0","type":"npm","purl":"pkg:npm/js-yaml@4.1.0"}}]}`
	}
	osvJSON := func(ranges string) string {
		return `{"results":[{"packages":[{"package":{"name":"js-yaml","version":"4.1.0","ecosystem":"npm","purl":"pkg:npm/js-yaml@4.1.0"},
			"vulnerabilities":[{"id":"GHSA-mh29-5h37-fv8m","aliases":["CVE-2025-64718"],"affected":[
				{"package":{"name":"js-yaml","ecosystem":"npm"},"ranges":[` + ranges + `]},
				{"package":{"name":"other","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"9.9.9"}]}]}]}]}]}]}`
	}
	const both = `{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"3.14.2"}]},{"type":"SEMVER","events":[{"introduced":"4.0.0"},{"fixed":"4.1.1"}]}`
	for _, c := range []struct {
		name, grype, osv string
		want             []string
	}{
		{"Grype only", grypeJSON(`"4.1.1"`), osvJSON(`{"type":"SEMVER","events":[{"introduced":"0"}]}`), []string{"4.1.1"}},
		{"OSV only (older release line dropped, GIT range and other package ignored)", grypeJSON(``),
			osvJSON(both + `,{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc123"}]}`), []string{"4.1.1"}},
		{"both, deduped and sorted", grypeJSON(`"4.10.0","4.1.1"`), osvJSON(both), []string{"4.1.1", "4.10.0"}},
		{"none", grypeJSON(``), osvJSON(`{"type":"SEMVER","events":[{"introduced":"0"},{"last_affected":"4.1.0"}]}`), nil},
	} {
		var rs []report
		add := func(r report) { rs = append(rs, r) }
		if _, err := parseGrype(strings.NewReader(c.grype), add); err != nil {
			t.Fatal(c.name, err)
		}
		if err := parseOSV(strings.NewReader(c.osv), nil, add); err != nil {
			t.Fatal(c.name, err)
		}
		fs := merge(rs)
		if len(fs) != 1 || len(fs[0].sources) != 2 {
			t.Fatalf("%s: want 1 finding with 2 sources: %+v", c.name, fs)
		}
		if !slices.Equal(fs[0].fixedIn, c.want) {
			t.Errorf("%s: fixed_in %v, want %v", c.name, fs[0].fixedIn, c.want)
		}
	}
	// PyPI names compare by PEP 503 (OSV's record may spell it differently from the SBOM).
	var rs []report
	parseOSV(strings.NewReader(`{"results":[{"packages":[{"package":{"name":"PyYAML","version":"5.3","ecosystem":"PyPI"},
		"vulnerabilities":[{"id":"PYSEC-1","affected":[{"package":{"name":"pyyaml","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.4"}]}]}]}]}]}]}`), nil,
		func(r report) { rs = append(rs, r) })
	if len(rs) != 1 || !slices.Equal(rs[0].fixedIn, []string{"5.4"}) {
		t.Errorf("PyPI name match: %+v", rs)
	}
}

func TestCmpVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"4.2.1", "4.10.0", -1}, {"1.0.0", "1.0.0", 0}, {"v1.2.3", "1.2.3", 0}, {"go1.14.7", "1.14.6", 1},
		{"1.0.0-rc.1", "1.0.0", -1}, {"1.0.0a1", "1.0.0", -1}, {"1.0", "1.0.1", -1}, {"2.0.0", "10.0.0", -1},
		{"1.02", "1.2", 0}, {"1.0.0", "1.0.0-beta", 1}, {"1.0.0.post1", "1.0.0", 1},
		// pre-release letters and '~' before '.', an epoch of 0 ignored
		{"4.0rc1", "4.0.1", -1}, {"1.0a1", "1.0.0", -1}, {"1.0~rc1", "1.0.1", -1}, {"1.0~rc1", "1.0a1", -1},
		{"0:1.3.5-8.el8_6", "1.3.5-7.el8", 1}, {"0:1.3.5-8.el8_6", "1.3.5-8.el8_6", 0},
		{"7.61.1-22.el8_6.3", "7.61.1-22.el8", 1}, {"1.0+dfsg-1", "1.0-1", 1}, // Red Hat's update of the same release, Debian's repack
		// already right: the order must not change
		{"4.0rc1", "4.0", -1}, {"4.0rc1", "4.0rc2", -1}, {"1.0~rc1", "1.0", -1}, {"1.0.0-alpha", "1.0.0-beta", -1},
		{"1.0.0-rc.1", "1.0.0-rc.2", -1}, {"1.0.0-1", "1.0.0.1", -1}, {"1.3.5-8.el8", "1.3.5-10.el8", -1}, {"1:2.0", "1:1.9", 1},
		{"1.0_1", "1.0.1", 1}, {"1.0+build", "1.0.1", -1}, {"2.0.0-rc.1", "1.9.9", 1}, {"1.0a", "1.01", -1}, {"1.1.1n-0", "1.1.1-1", 1},
	} {
		if got := cmpVersion(c.a, c.b); got != c.want {
			t.Errorf("cmpVersion(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCheckVulnDB(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	class := func(err error) string {
		var ce *classErr
		if errors.As(err, &ce) {
			return ce.class
		}
		return "ok"
	}
	if got := class(CheckVulnDB(dir, 48*time.Hour, now)); got != "vulndb_missing" {
		t.Errorf("no stamp: %s", got)
	}
	stamp := filepath.Join(dir, "updated")
	os.WriteFile(stamp, []byte(now.Format(time.RFC3339)), 0o600)
	if got := class(CheckVulnDB(dir, 48*time.Hour, now)); got != "vulndb_missing" {
		t.Errorf("fresh stamp, no grype DB: %s", got)
	}
	os.MkdirAll(filepath.Join(dir, "grype", "6"), 0o700)
	os.WriteFile(filepath.Join(dir, "grype", "6", "vulnerability.db"), nil, 0o600)
	if got := class(CheckVulnDB(dir, 48*time.Hour, now)); got != "vulndb_missing" { // no silent fallback to built-in checks
		t.Errorf("fresh stamp, no trivy checks bundle: %s", got)
	}
	fakeBundle(t, dir, minRegoFiles, minRegoFiles)
	for _, c := range []struct{ content, want string }{
		{"garbage\n", "vulndb_missing"},
		{now.Add(-47*time.Hour).Format(time.RFC3339) + "\n", "ok"},
		{now.Add(-48 * time.Hour).Format(time.RFC3339), "ok"},
		{now.Add(-49*time.Hour).Format(time.RFC3339) + "\n", "vulndb_stale"},
		{now.Add(4 * time.Minute).Format(time.RFC3339), "ok"}, // small clock skew between dbupdate and worker
		{now.Add(time.Hour).Format(time.RFC3339), "vulndb_stale"},
	} {
		os.WriteFile(stamp, []byte(c.content), 0o600)
		if got := class(CheckVulnDB(dir, 48*time.Hour, now)); got != c.want {
			t.Errorf("stamp %q: %s, want %s", c.content, got, c.want)
		}
	}

	// The checks bundle must be complete, not just present (fresh stamp, Grype DB there).
	os.WriteFile(stamp, []byte(now.Format(time.RFC3339)), 0o600)
	policy := filepath.Join(dir, "trivy", "policy")
	for _, c := range []struct {
		name         string
		setup        func()
		class, cause string
	}{
		{"missing", func() { os.RemoveAll(filepath.Join(dir, "trivy")) }, "vulndb_missing", "missing"},
		{"empty content dir (QA's vdb-empty)", func() { fakeBundle(t, dir, 0, 580) }, "vulndb_missing", "incomplete: 0 of 580"},
		{"no metadata.json", func() { fakeBundle(t, dir, 580, 580); os.Remove(filepath.Join(policy, "metadata.json")) }, "vulndb_missing", "missing"},
		{"metadata.json without digest", func() {
			fakeBundle(t, dir, 580, 580)
			os.WriteFile(filepath.Join(policy, "metadata.json"), []byte(`{"RegoFiles":580}`), 0o644)
		}, "vulndb_missing", "no digest"},
		{"partial: fewer files than dbupdate counted", func() { fakeBundle(t, dir, 579, 580) }, "vulndb_missing", "incomplete: 579 of 580"},
		{"partial, older metadata without a count", func() { fakeBundle(t, dir, minRegoFiles-1, 0) }, "vulndb_missing", "no RegoFiles"},
		{"ok", func() { fakeBundle(t, dir, 580, 580) }, "ok", ""},
		// a bundle without a count fails even when its file count passes the 200 minimum
		{"579 files, older metadata without a count", func() { fakeBundle(t, dir, 579, 0) }, "vulndb_missing", "no RegoFiles"},
	} {
		c.setup()
		err := CheckVulnDB(dir, 48*time.Hour, now)
		if got := class(err); got != c.class || (err != nil && !strings.Contains(err.Error(), c.cause)) {
			t.Errorf("%s: %s %v, want %s %q", c.name, got, err, c.class, c.cause)
		}
	}
}

// TestStdlibFix: Syft's stdlib component loses its "go" prefix, and a GOEXPERIMENT suffix ("-X:nodwarf5", in the
// purl and bom-ref "-X%3Anodwarf5") is cut so matchers see the plain Go version; nothing else changes, at every
// split of the stream across writes.
func TestStdlibFix(t *testing.T) {
	pad := strings.Repeat(`{"name":"x","version":"go1"},`, 40) // longer than the held-back tail
	for _, c := range []struct{ in, want string }{
		{`"name":"stdlib","version":"go1.27.3","purl":"pkg:golang/stdlib@1.27.3"`, `"name":"stdlib","version":"1.27.3","purl":"pkg:golang/stdlib@1.27.3"`},
		{`{"bom-ref":"pkg:golang/stdlib@1.27.5-X%3Anodwarf5?package-id=1","name":"stdlib","version":"go1.27.5-X:nodwarf5",` +
			`"purl":"pkg:golang/stdlib@1.27.5-X%3Anodwarf5"}`,
			`{"bom-ref":"pkg:golang/stdlib@1.27.5?package-id=1","name":"stdlib","version":"1.27.5","purl":"pkg:golang/stdlib@1.27.5"}`},
		{`"name":"stdlib","version":"go1.28rc1"`, `"name":"stdlib","version":"1.28rc1"`},
		{`"version":"go1.26.0","name":"stdlib"`, `"version":"go1.26.0","name":"stdlib"`},                   // other key order: left as is
		{`"purl":"pkg:golang/example.com/x@1.0.0-X%3Aa"`, `"purl":"pkg:golang/example.com/x@1.0.0-X%3Aa"`}, // not stdlib
	} {
		in, want := pad+c.in+pad, pad+c.want+pad
		for _, size := range []int{1, 7, len(in)} {
			var b strings.Builder
			f := &stdlibFix{w: &b}
			for s := range slices.Chunk([]byte(in), size) {
				f.Write(s)
			}
			if f.flush(); b.String() != want {
				t.Errorf("%d-byte writes of %s:\n got %s", size, c.in, strings.TrimSuffix(strings.TrimPrefix(b.String(), pad), pad))
			}
		}
	}
}

// fakeBundle replaces dir/trivy with a checks bundle of n .rego files (plus a non-.rego file) whose metadata.json
// records count (0 = no RegoFiles, as older dbupdate versions wrote it).
func fakeBundle(t *testing.T, dir string, n, count int) {
	t.Helper()
	os.RemoveAll(filepath.Join(dir, "trivy"))
	content := filepath.Join(dir, "trivy", "policy", "content", "policies")
	if err := os.MkdirAll(content, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(content, "README.yaml"), nil, 0o644)
	for i := range n {
		os.WriteFile(filepath.Join(content, fmt.Sprintf("c%d.rego", i)), fmt.Appendf(nil, "package user.berite.fake%d\n", i), 0o644)
	}
	meta := `{"Digest":"sha256:` + strings.Repeat("0", 64) + `"`
	if count > 0 {
		meta += fmt.Sprintf(`,"RegoFiles":%d`, count)
	}
	if err := os.WriteFile(filepath.Join(dir, "trivy", "policy", "metadata.json"), []byte(meta+"}"), 0o644); err != nil {
		t.Fatal(err)
	}
}
