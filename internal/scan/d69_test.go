package scan

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// TestGrypeEOL: Grype's distro-eol alerts become one vulnerabilities gap per distro with its package count;
// a current distro's report gives none. Fixtures: real Grype 0.122.0 output on our Syft SBOM of ubuntu:18.04 and
// debian:13, trimmed to 3 matches and 7 alert entries.
func TestGrypeEOL(t *testing.T) {
	parse := func(name string) ([]report, []coverageGap) {
		t.Helper()
		f, err := os.Open("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var rs []report
		gaps, err := parseGrype(f, func(r report) { rs = append(rs, r) })
		if err != nil {
			t.Fatal(name, err)
		}
		return rs, gaps
	}
	rs, gaps := parse("grype-eol.json")
	want := coverageGap{File: ".", Check: "vulnerabilities", Ecosystem: "ubuntu 18.04", Count: 7,
		Examples: []string{"adduser", "apt", "base-files", "base-passwd", "bash"},
		Reason:   "ubuntu 18.04 is end-of-life, so vulnerability data for its 7 packages is incomplete"}
	if len(rs) != 3 || rs[0].id != "CVE-2024-2961" || len(gaps) != 1 || !gapEqual(gaps[0], want) {
		t.Errorf("eol: %d reports, gaps %+v", len(rs), gaps)
	}
	if rs, gaps := parse("grype-current.json"); len(rs) != 3 || gaps != nil {
		t.Errorf("current: %d reports, gaps %+v", len(rs), gaps)
	}
	// node:16.20.2-alpine3.18 (same Grype, trimmed to 2 matches and 4 apk + the node binary + 4 npm alert
	// entries, locations dropped): Grype alerts all 9, only the apks count, and Alpine is named by its minor branch.
	rs, gaps = parse("grype-eol-mixed.json")
	want = coverageGap{File: ".", Check: "vulnerabilities", Ecosystem: "alpine 3.18", Count: 4,
		Examples: []string{"alpine-baselayout-data", "alpine-baselayout", "alpine-keys", "apk-tools"},
		Reason:   "alpine 3.18 is end-of-life, so vulnerability data for its 4 packages is incomplete"}
	if len(rs) != 2 || len(gaps) != 1 || !gapEqual(gaps[0], want) {
		t.Errorf("mixed image: %d reports, gaps %+v", len(rs), gaps)
	}
	// key order doesn't matter; other alert types, non-OS packages, a second distro and an empty or null list are handled
	var n int
	gaps, err := parseGrype(strings.NewReader(`{"alertsByPackage":[
		{"package":{"name":"a","type":"deb"},"alerts":[{"type":"other"},{"type":"distro-eol","metadata":{"name":"debian","version":"10"}}]},
		{"package":{"name":"b","type":"deb"},"alerts":[{"type":"other"}]},
		{"package":{"name":"left-pad","type":"npm"},"alerts":[{"type":"distro-eol","metadata":{"name":"debian","version":"10"}}]},
		{"package":{"name":"c","type":"apk"},"alerts":[{"type":"distro-eol","metadata":{"name":"alpine","version":"3.12.0"}}]},
		{"package":{"name":"d","type":"apk"},"alerts":null}],
		"matches":[{"vulnerability":{"id":"CVE-1"},"artifact":{"name":"a"}}]}`), func(report) { n++ })
	if err != nil || n != 1 || len(gaps) != 2 || gaps[0].Ecosystem != "debian 10" || gaps[0].Count != 1 || gaps[1].Ecosystem != "alpine 3.12" {
		t.Errorf("mixed: %v, %d reports, %+v", err, n, gaps)
	}
	if gaps, err := parseGrype(strings.NewReader(`{"matches":[],"alertsByPackage":null}`), func(report) {}); err != nil || gaps != nil {
		t.Errorf("null alerts: %v %+v", err, gaps)
	}
	if _, err := parseGrype(strings.NewReader(`{"alertsByPackage":[{"package":`), func(report) {}); err == nil {
		t.Error("truncated alerts accepted")
	}
}

// TestGrypeEOLUnknownRelease: purls whose distro qualifier has no release (a hardened image's "distro=Debian" and
// "distro=debian", in an SBOM without an OS) get an EOL alert with an empty version for every package: Grype can't tell
// the release, so no gap claims it is end-of-life. Fixture: real Grype 0.122.0 output on Syft's SPDX 2.2 of such an
// image (a Debian 13), trimmed to 4 alert entries. Distro names that differ only by case are one gap.
func TestGrypeEOLUnknownRelease(t *testing.T) {
	f, err := os.Open("testdata/grype-eol-noversion.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if gaps, err := parseGrype(f, func(report) {}); err != nil || len(gaps) != 0 {
		t.Errorf("no release: %v, gaps %+v, want none", err, gaps)
	}
	gaps, err := parseGrype(strings.NewReader(`{"alertsByPackage":[
		{"package":{"name":"a","type":"deb"},"alerts":[{"type":"distro-eol","metadata":{"name":"Ubuntu","version":"18.04"}}]},
		{"package":{"name":"b","type":"deb"},"alerts":[{"type":"distro-eol","metadata":{"name":"ubuntu","version":"18.04"}}]}]}`), func(report) {})
	if err != nil || len(gaps) != 1 || gaps[0].Ecosystem != "ubuntu 18.04" || gaps[0].Count != 2 {
		t.Errorf("case: %v, gaps %+v, want one ubuntu 18.04 gap of 2", err, gaps)
	}
}

func gapEqual(a, b coverageGap) bool {
	return a.File == b.File && a.Check == b.Check && a.Ecosystem == b.Ecosystem && a.Count == b.Count &&
		slices.Equal(a.Examples, b.Examples) && a.Reason == b.Reason && a.Fix == b.Fix
}

// TestGrypeDistro: only a Debian point release is pinned to its major version for Grype; osvSBOM reports the
// SBOM's operating-system component.
func TestGrypeDistro(t *testing.T) {
	for in, want := range map[string]string{"debian:10.13": "debian:10", "debian:13.7": "debian:13", "debian:10": "",
		"ubuntu:18.04": "", "alpine:3.12.0": "", "": "", "debian:": "", "debian:.1": "", "debian:1x.2": "", "debian:-1.2": ""} {
		if got := grypeDistro(in); got != want {
			t.Errorf("grypeDistro(%q) = %q, want %q", in, got, want)
		}
	}
	_, _, distro, err := osvSBOM(strings.NewReader(`{"components":[{"name":"adduser","purl":"pkg:deb/debian/adduser@3.118"},`+
		`{"type":"operating-system","name":"debian","version":"10.13"},{"type":"operating-system","name":"x","version":"1"}]}`), &strings.Builder{})
	if err != nil || distro != "debian:10.13" {
		t.Errorf("osvSBOM distro %q, %v", distro, err)
	}
}
