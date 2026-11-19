package scan

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestGrypeExploit (D72): Grype's knownExploited/epss/risk become a report's exploit data; a merged finding takes the
// max over its sources, and one only OSV-Scanner reported stays null. Fixture: real Grype 0.122.0 output for
// pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1 (matches 1 and 3, trimmed).
func TestGrypeExploit(t *testing.T) {
	f, err := os.Open("testdata/grype-log4j.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rs []report
	add := func(r report) { rs = append(rs, r) }
	if _, err := parseGrype(f, add); err != nil || len(rs) != 2 {
		t.Fatalf("%v, %d reports", err, len(rs))
	}
	l4s, other := rs[0].exploit, rs[1].exploit
	if l4s.kev == nil || !*l4s.kev || l4s.ransomware == nil || !*l4s.ransomware || l4s.added != "2021-12-10" ||
		l4s.epss == nil || *l4s.epss < 0.9 || l4s.pct == nil || l4s.risk == nil || *l4s.risk != 100 {
		t.Errorf("log4shell: %s", show(l4s))
	}
	if other.kev == nil || *other.kev || other.ransomware != nil || other.added != "" || other.epss == nil || other.risk == nil || *other.risk >= 100 {
		t.Errorf("not in KEV: %s", show(other))
	}
	// no EPSS: risk would be Grype's 0, so it stays null; kev is still rated (false)
	rs = nil
	parseGrype(strings.NewReader(`{"matches":[{"vulnerability":{"id":"CVE-1","knownExploited":[],"epss":[],"risk":0},
		"artifact":{"name":"a","purl":"pkg:npm/a@1"}}]}`), add)
	if e := rs[0].exploit; e.kev == nil || *e.kev || e.epss != nil || e.risk != nil {
		t.Errorf("no EPSS: %s", show(e))
	}
	// merged with OSV-Scanner's report of the same advisory: Grype's data, the max; OSV-only: all null
	osvSame := report{scanner: osv.name, id: "GHSA-jfh8-c2jp-5v3q", aliases: []string{"CVE-2021-44228"}, purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
	osvOnly := report{scanner: osv.name, id: "GHSA-only", purl: "pkg:npm/x@1"}
	lower := rs[0] // kev false, no EPSS, same package and id as l4s below: max must keep true and the higher numbers
	lower.id, lower.aliases, lower.purl = "CVE-2021-44228", nil, osvSame.purl
	fs := merge([]report{osvSame, {scanner: grype.name, id: "GHSA-jfh8-c2jp-5v3q", aliases: []string{"CVE-2021-44228"}, purl: osvSame.purl, exploit: l4s}, lower, osvOnly})
	if len(fs) != 2 || fs[0].vulnID != "CVE-2021-44228" || fs[0].exploit != l4s || fs[1].exploit != (exploit{}) {
		t.Errorf("merged: %d findings, %s / %s", len(fs), show(fs[0].exploit), show(fs[1].exploit))
	}
}

func show(e exploit) string {
	var v []any
	for _, p := range []*bool{e.kev, e.ransomware} {
		if v = append(v, nil); p != nil {
			v[len(v)-1] = *p
		}
	}
	v = append(v, e.added)
	for _, p := range []*float64{e.epss, e.pct, e.risk} {
		if v = append(v, nil); p != nil {
			v[len(v)-1] = *p
		}
	}
	return fmt.Sprint(v...)
}
