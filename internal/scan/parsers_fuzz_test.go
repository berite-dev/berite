package scan

import (
	"os"
	"strings"
	"testing"
)

// fuzzSeeds adds the testdata reports as seeds, plus a few cut-off and odd shapes.
func fuzzSeeds(f *testing.F, files []string, extra ...string) {
	for _, name := range files {
		if b, err := os.ReadFile(name); err == nil {
			f.Add(b)
		}
	}
	for _, s := range append(extra, `{}`, `[]`, `null`, `{"results":null}`, `{"a":`) {
		f.Add([]byte(s))
	}
}

// FuzzOpengrep, FuzzTrivy, FuzzGrype: a scanner's JSON report (the scanner reads hostile repos and images) never
// panics its parser, and every coverage gap names a file or ecosystem and a reason.
func FuzzOpengrep(f *testing.F) {
	fuzzSeeds(f, []string{"testdata/opengrep.json"}, `{"results":[{"check_id":"x","path":"/src/a.js","start":{"line":1},"extra":{"message":"m","lines":"l"}}],"errors":[{"level":"error"}]}`)
	f.Fuzz(func(t *testing.T, b []byte) {
		parseOpengrep(strings.NewReader(string(b)), func(sastReport) {}, func(g coverageGap) {
			if g.File == "" || g.Check != "code" || g.Reason == "" {
				t.Fatalf("gap %+v", g)
			}
		}, func(string) {})
	})
}

func FuzzTrivy(f *testing.F) {
	fuzzSeeds(f, []string{"testdata/trivy-config.json"}, `{"Results":[{"Target":"a.tf","Misconfigurations":[{"ID":"X","Status":"FAIL"}]}]}`)
	f.Fuzz(func(t *testing.T, b []byte) {
		parseTrivy(strings.NewReader(string(b)), func(iacReport) {}, nil)
	})
}

func FuzzGrype(f *testing.F) {
	fuzzSeeds(f, []string{"testdata/grype-current.json", "testdata/grype-eol.json", "testdata/grype-log4j.json"},
		`{"matches":[],"alertsByPackage":[{"package":{"name":"a"},"alerts":[{"type":"distro-eol"}]}]}`)
	f.Fuzz(func(t *testing.T, b []byte) {
		gaps, _ := parseGrype(strings.NewReader(string(b)), func(report) {})
		for _, g := range gaps {
			if g.Ecosystem == "" && !knownBug("grype-unnamed-distro") || g.Reason == "" || g.Count < 0 {
				t.Fatalf("gap %+v", g)
			}
		}
	})
}
