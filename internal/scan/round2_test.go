package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// Recorded output of Trivy 0.76.1 (`config … --format json`, the worker's flags, checks bundle 2.3.0) on a fixture
// with an SSH-from-anywhere security group and a two-line Dockerfile.
func TestParseTrivy(t *testing.T) {
	f, err := os.Open("testdata/trivy-config.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var got []iacReport
	checks, err := parseTrivy(f, func(r iacReport) { got = append(got, r) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if checks != 98 { // MisconfSummary: 24+3 Dockerfile, 70 infra, 1 infra/main.tf
		t.Errorf("checks %d, want 98", checks)
	}
	// Trivy's report on an empty checks bundle: no results, 0 checks.
	if n, err := parseTrivy(strings.NewReader(`{"SchemaVersion":2,"Results":null}`), func(iacReport) { t.Error("report") }, nil); n != 0 || err != nil {
		t.Errorf("empty bundle: %d %v", n, err)
	}
	ids := []string{}
	for _, r := range got {
		ids = append(ids, r.file+" "+r.ruleID+" "+r.severity)
	}
	want := []string{"Dockerfile DS-0002 high", "Dockerfile DS-0025 high", "Dockerfile DS-0026 low", "infra/main.tf AWS-0107 high"}
	if !slices.Equal(ids, want) {
		t.Fatalf("reports %q, want %q", ids, want)
	}
	sg := got[3]
	if sg.resource != "aws_security_group.ssh" || sg.line != 9 || sg.resolution == "" || sg.message == "" ||
		!strings.Contains(sg.title, "SSH") || !slices.Contains(sg.refs, "https://avd.aquasec.com/misconfig/aws-0107") {
		t.Errorf("AWS-0107: %+v", sg)
	}
	if got[0].resource != "" || got[0].line != 0 || got[1].line != 2 { // Dockerfile checks have no resource; DS-0002 no line
		t.Errorf("Dockerfile: %+v %+v", got[0], got[1])
	}
}

// Two Maven packages with one artifact id and version in different groups are two packages, with their own purls
// and licence findings. Real Syft 1.57.2 + Grant 0.8.0 output on a pom.xml that declares com.a:utils:1.0 and
// org.b:utils:1.0.
func TestLicenseMavenGroups(t *testing.T) {
	sb, err := os.ReadFile("testdata/maven-groups.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	idx, err := readSBOM(bytes.NewReader(sb))
	if err != nil {
		t.Fatal(err)
	}
	g, err := os.Open("testdata/maven-groups-grant.json")
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	s := &Service{}
	got := map[string]up{}
	if err := parseGrant(g, func(l licReport) {
		got[l.group+":"+l.name] = s.licenseUp("/app", idx.purlOf(l), licHit{licReport: l, rule: "license-unknown"})
	}); err != nil {
		t.Fatal(err)
	}
	a, b := got["com.a:utils"], got["org.b:utils"]
	if a.purl != "pkg:maven/com.a/utils@1.0" || b.purl != "pkg:maven/org.b/utils@1.0" || a.key == b.key {
		t.Errorf("com.a:utils %s %s, org.b:utils %s %s: want each its own purl and finding key", a.purl, a.key, b.purl, b.key)
	}
}

// Grant names a Maven package's group by its purl's namespace and leaves out a group equal to the name (args4j:args4j),
// so both sides key it that way: an image's Syft SBOM, and the stored copy of an import, which has no group when the
// upload was SPDX. Real Syft 1.57.2 CycloneDX of penpotapp/backend:2.18.3 trimmed to 3 Maven packages, and Grant
// 0.8.0's output on it (the same names and groups as on the copies of its CycloneDX and SPDX imports).
func TestLicenseMavenKeys(t *testing.T) {
	sb, err := os.ReadFile("testdata/maven-same-group.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	idx, err := readSBOM(bytes.NewReader(sb))
	if err != nil {
		t.Fatal(err)
	}
	g, err := os.ReadFile("testdata/maven-same-group-grant.json")
	if err != nil {
		t.Fatal(err)
	}
	var reps []licReport
	if err := parseGrant(bytes.NewReader(g), func(l licReport) { reps = append(reps, l) }); err != nil || len(reps) != 3 {
		t.Fatal(err, len(reps))
	}
	want := map[string]string{"args4j": "pkg:maven/args4j/args4j@2.33", "clojurewerkz:scrypt": "pkg:maven/clojurewerkz/scrypt@1.2.0",
		"com.lambdaworks:scrypt": "pkg:maven/com.lambdaworks/scrypt@1.4.0"}
	name := func(l licReport) string { return strings.TrimPrefix(l.group+":"+l.name, ":") }
	for _, l := range reps {
		if got := idx.purlOf(l); got != want[name(l)] {
			t.Errorf("image scan: %s is %q, want %s", name(l), got, want[name(l)])
		}
	}
	// the stored copies of a CycloneDX and an SPDX import of the same image, keyed as runSBOM keys Grant's reports
	for format, comps := range map[string]string{
		"CycloneDX": `{"type":"library","group":"args4j","name":"args4j","version":"2.33","purl":"pkg:maven/args4j/args4j@2.33"},
			{"type":"library","group":"clojurewerkz","name":"scrypt","version":"1.2.0","purl":"pkg:maven/clojurewerkz/scrypt@1.2.0"},
			{"type":"library","group":"com.lambdaworks","name":"scrypt","version":"1.4.0","purl":"pkg:maven/com.lambdaworks/scrypt@1.4.0"}`,
		"SPDX": `{"type":"library","name":"args4j","version":"2.33","purl":"pkg:maven/args4j/args4j@2.33"},
			{"type":"library","name":"scrypt","version":"1.2.0","purl":"pkg:maven/clojurewerkz/scrypt@1.2.0"},
			{"type":"library","name":"scrypt","version":"1.4.0","purl":"pkg:maven/com.lambdaworks/scrypt@1.4.0"}`,
	} {
		purls := map[string]string{}
		if _, err := sbomInventory(strings.NewReader(cdx(comps)), func(k, p string) error { purls[k] = p; return nil }); err != nil {
			t.Fatal(err)
		}
		for _, l := range reps {
			if k := strings.TrimPrefix(l.group+"/"+l.name+"@"+l.version, "/"); purls[k] != want[name(l)] {
				t.Errorf("%s import: %s is %q, want %s (keys %v)", format, k, purls[k], want[name(l)], purls)
			}
		}
	}
}

// Recorded output of the pinned Grant 0.8.0 (`list … -o json`) on testdata/lic.cdx.json; policy table on what it
// listed. It names es by its purl's group, org.elasticsearch.
func TestParseGrantAndPolicy(t *testing.T) {
	f, err := os.Open("testdata/grant-list.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sb, err := os.Open("testdata/lic.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()
	idx, err := readSBOM(sb)
	if err != nil {
		t.Fatal(err)
	}
	deny := ParseDeny(DefaultLicenseDeny)
	flagged := map[string]string{} // purl license → rule
	var lines []string
	if err := parseGrant(f, func(l licReport) {
		lines = append(lines, l.name+":"+l.license)
		purl := idx.purlOf(l)
		if purl == "" {
			t.Errorf("%s:%s@%s not in the SBOM index", l.typ, l.name, l.version)
		}
		if rule, _, ok := licensePolicy(l.license, deny); ok {
			flagged[purl+" "+l.license] = rule
		}
	}); err != nil {
		t.Fatal(err)
	}
	if len(lines) != 10 || lines[0] != "left-pad:WTFPL" || lines[9] != "@scope/thing:" {
		t.Errorf("grant lines %q", lines)
	}
	want := map[string]string{
		"pkg:npm/%40scope/thing@2.0.0 ":                               "license-unknown",
		"pkg:pypi/mydb@1.0.0 BUSL-1.1":                                "license-denied",
		"pkg:npm/cc@1.0.0 Apache-2.0 WITH Commons-Clause":             "license-denied",
		"pkg:npm/cc2@1.0.0 Commons Clause":                            "license-denied",
		"pkg:maven/org.elasticsearch/elasticsearch@7.0.0 Elastic-2.0": "license-denied",
		"pkg:maven/org.elasticsearch/elasticsearch@7.0.0 SSPL-1.0":    "license-denied",
	}
	if len(flagged) != len(want) {
		t.Errorf("flagged %v, want %v", flagged, want)
	}
	for k, v := range want {
		if flagged[k] != v {
			t.Errorf("%s: %q, want %q", k, flagged[k], v)
		}
	}
}

// TestParseGrantLocations: one report per location, so Grant 0.7+'s merged entries keep 0.6.8's per-file results.
func TestParseGrantLocations(t *testing.T) {
	// Grant 0.8.0's shape: a package found in two files is listed once with both locations (0.6.8: twice).
	const out = `{"tool":"grant","run":{"targets":[{"evaluation":{"findings":{"packages":[
		{"name":"actions/checkout","type":"github-action","version":"v7","licenses":[],"locations":["/a.yml","/b.yml"]},
		{"name":"x","type":"npm","version":"1","licenses":[{"id":"MIT"},{"id":"BUSL-1.1"}],"locations":["/l.json","/m.json"]},
		{"name":"y","type":"npm","version":"2","licenses":[{"id":"MIT"}]}]}}}]}}`
	var got []string
	if err := parseGrant(strings.NewReader(out), func(l licReport) { got = append(got, l.name+"@"+l.file+":"+l.license) }); err != nil {
		t.Fatal(err)
	}
	want := []string{"actions/checkout@a.yml:", "actions/checkout@b.yml:", "x@l.json:MIT", "x@l.json:BUSL-1.1",
		"x@m.json:MIT", "x@m.json:BUSL-1.1", "y@:MIT"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Grant 0.8 merges pnpm-lock.yaml's copy of a package with a licensed package-lock.json copy; the SBOM
// (one component per location) still says pnpm-lock.yaml has no license data → a gap, no license-unknown findings.
func TestLicenseMergedLocations(t *testing.T) {
	const sbom = `{"components":[
		{"name":"a","version":"1","licenses":[{"license":{"id":"MIT"}}],"properties":[{"name":"syft:location:0:path","value":"/a/package-lock.json"}]},
		{"name":"a","version":"1","properties":[{"name":"syft:location:0:path","value":"/pnpm-lock.yaml"}]},
		{"name":"b","version":"2","properties":[{"name":"syft:location:0:path","value":"/pnpm-lock.yaml"}]},
		{"name":"c","version":"3","licenses":[{"expression":"MIT OR Apache-2.0"}],"properties":[{"name":"syft:location:0:path","value":"/c/package-lock.json"}]},
		{"name":"d","version":"4","licenses":[{"license":{"name":"UNKNOWN"}}],"properties":[{"name":"syft:location:0:path","value":"/d/package-lock.json"}]}]}`
	idx, err := readSBOM(strings.NewReader(sbom))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{"a/package-lock.json": true, "c/package-lock.json": true}; !maps.Equal(idx.licensed, want) {
		t.Errorf("licensed %v, want %v", idx.licensed, want)
	}
	const out = `{"run":{"targets":[{"evaluation":{"findings":{"packages":[
		{"name":"a","type":"npm","version":"1","licenses":[{"id":"MIT"}],"locations":["/pnpm-lock.yaml","/a/package-lock.json"]},
		{"name":"b","type":"npm","version":"2","licenses":[],"locations":["/pnpm-lock.yaml"]}]}}}]}}`
	var reps []licReport
	if err := parseGrant(strings.NewReader(out), func(l licReport) { reps = append(reps, l) }); err != nil {
		t.Fatal(err)
	}
	hits, gaps := licenseFindings(reps, idx.licensed, ParseDeny(DefaultLicenseDeny), nil)
	if len(hits) != 0 {
		t.Errorf("hits %+v", hits)
	}
	if len(gaps) != 1 || gaps[0].File != "pnpm-lock.yaml" || gaps[0].Count != 2 || !slices.Equal(gaps[0].Examples, []string{"a", "b"}) {
		t.Errorf("gaps %+v", gaps)
	}
}

// Policy table: per file, license data decides between findings and a "licenses" gap; own packages never count.
func TestLicenseFindings(t *testing.T) {
	r := func(file, typ, name, version, license string) licReport {
		return licReport{typ, name, version, license, file, ""}
	}
	reps := []licReport{
		// bun.lock: no license data at all → one gap, no findings; a package Grant lists twice counts once
		r("app/bun.lock", "npm", "vue", "3.4.0", ""),
		r("app/bun.lock", "npm", "vite", "5.0.0", ""),
		r("app/bun.lock", "npm", "vite", "5.0.0", ""),
		r("app/bun.lock", "npm", "vite", "4.0.0", ""), // a second version: its own package, same example name
		// package-lock v2+: has license data → deny hit medium, missing license low, open license nothing
		r("js/package-lock.json", "npm", "js", "1.0.0", ""),  // the lock root: own
		r("js/package-lock.json", "npm", "w", "UNKNOWN", ""), // a workspace link: own
		r("js/package-lock.json", "npm", "left-pad", "1.3.0", "WTFPL"),
		r("js/package-lock.json", "npm", "nolic", "1.0.0", ""),
		r("js/package-lock.json", "npm", "busl-pkg", "2.0.0", "BUSL-1.1"),
		r("js/package-lock.json", "npm", "dual", "1.0.0", "MIT"),
		r("js/package-lock.json", "npm", "dual", "1.0.0", "SSPL-1.0"), // Grant split "MIT OR SSPL-1.0"
		// Cargo.lock: workspace members and registry crates alike, no license data → gap
		r("Cargo.lock", "rust-crate", "a", "0.1.0", ""),
		r("Cargo.lock", "rust-crate", "itoa", "1.0.11", ""),
		r("go.mod", "go-module", "golang.org/x/net", "v0.30.0", "unknown"),
		r(".github/workflows/ci.yml", "github-action", "actions/checkout", "v4", "NOASSERTION"),
		// requirements.txt with one licensed package (an installed dist-info would do that) → findings, no gap
		r("requirements.txt", "python", "mydb", "1.0.0", "BUSL-1.1"),
	}
	own := map[string]bool{"js/package-lock.json\x00js": true, "js/package-lock.json\x00w": true}
	hasData := map[string]bool{"js/package-lock.json": true, "requirements.txt": true} // from the SBOM
	hits, gaps := licenseFindings(reps, hasData, ParseDeny(DefaultLicenseDeny), own)
	var got []string
	for _, h := range hits {
		got = append(got, h.file+" "+h.name+" "+h.license+" "+h.rule+"/"+h.severity)
	}
	want := []string{
		"js/package-lock.json busl-pkg BUSL-1.1 license-denied/medium",
		"js/package-lock.json dual SSPL-1.0 license-denied/medium",
		"js/package-lock.json nolic  license-unknown/low",
		"requirements.txt mydb BUSL-1.1 license-denied/medium",
	}
	if !slices.Equal(got, want) {
		t.Errorf("hits\n%q\nwant\n%q", got, want)
	}
	got = nil
	for _, g := range gaps {
		if g.Check != "licenses" || g.Reason != noLicenseDataReason || g.Fix != "" {
			t.Errorf("gap %+v", g)
		}
		got = append(got, fmt.Sprintf("%s %s %d %v", g.File, g.Ecosystem, g.Count, g.Examples))
	}
	want = []string{".github/workflows/ci.yml GitHub Actions 1 [actions/checkout]", "Cargo.lock crates.io 2 [a itoa]",
		"app/bun.lock npm 3 [vite vue]", "go.mod Go 1 [golang.org/x/net]"} // sorted by file, then name
	if !slices.Equal(got, want) {
		t.Errorf("gaps\n%q\nwant\n%q", got, want)
	}
	// own packages without license data: no gap entry for them either
	if _, gaps := licenseFindings([]licReport{r("package-lock.json", "npm", "js", "1.0.0", "")}, nil, nil,
		map[string]bool{"package-lock.json\x00js": true}); len(gaps) != 0 {
		t.Errorf("own package made a gap: %+v", gaps)
	}
}

// npmLocalNames: the root, workspace entries and their links; registry packages and the legacy tree are not read.
func TestNpmLocalNames(t *testing.T) {
	lock := `{"name":"js","version":"1.0.0","lockfileVersion":2,"requires":true,"packages":{
		"":{"name":"js","version":"1.0.0","workspaces":["packages/*"]},
		"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"},
		"node_modules/w":{"resolved":"packages/w","link":true},
		"node_modules/@s/x":{"resolved":"packages/x","link":true},
		"packages/w":{"name":"w","version":"0.1.0"},
		"packages/x":{"version":"0.1.0"},
		"packages/w/node_modules/dep":{"version":"1.0.0"}},
		"dependencies": not json at all`
	names, err := npmLocalNames(strings.NewReader(lock))
	if err != nil || !slices.Equal(names, []string{"js", "w", "@s/x", "x"}) {
		t.Errorf("%q %v", names, err)
	}
}

func TestLicensePolicy(t *testing.T) {
	deny := ParseDeny(" BUSL-1.1, SSPL-1.0 ,,Elastic-2.0,Commons-Clause")
	if !slices.Equal(deny, []string{"BUSL-1.1", "SSPL-1.0", "Elastic-2.0", "Commons-Clause"}) {
		t.Fatalf("ParseDeny: %q", deny)
	}
	for _, c := range []struct{ license, rule, sev string }{
		{"", "license-unknown", "low"},
		{"unknown", "license-unknown", "low"},
		{"NOASSERTION", "license-unknown", "low"},
		{"BUSL-1.1", "license-denied", "medium"},
		{"busl-1.1", "license-denied", "medium"}, // case-insensitive
		{"Commons Clause", "license-denied", "medium"},
		{"(Apache-2.0 WITH Commons-Clause)", "license-denied", "medium"},
		{"MIT", "", ""},
		{"GPL-3.0-only", "", ""}, // copyleft is no finding by default
		{"AGPL-3.0-or-later", "", ""},
		{"BUSL-1.1-ish", "", ""}, // no prefix matching
		{"Some Custom License", "", ""},
	} {
		rule, sev, ok := licensePolicy(c.license, deny)
		if rule != c.rule || sev != c.sev || ok != (c.rule != "") {
			t.Errorf("%q: %q %q %v, want %q %q", c.license, rule, sev, ok, c.rule, c.sev)
		}
	}
	if _, _, ok := licensePolicy("BUSL-1.1", nil); ok { // BERITE_LICENSE_DENY="" turns the deny list off
		t.Error("empty deny list still denies")
	}
}

// Trivy reports AWS-0038 once per missing log type on one resource; the finding keeps all 5 messages, sorted,
// whatever order Trivy used, so a rescan writes the same description. Other fingerprints stay apart.
func TestMergeIaC(t *testing.T) {
	logTypes := []string{"scheduler", "API", "controller manager", "audit", "authenticator"}
	eks := func(order []int) []iacReport {
		var reps []iacReport
		for _, i := range order {
			reps = append(reps, iacReport{ruleID: "AWS-0038", title: "EKS Clusters should have cluster control plane logging turned on",
				message: "Control plane " + logTypes[i] + " logging is not enabled.", file: "eks/main.tf", resource: "aws_eks_cluster.main", line: 131})
		}
		return reps
	}
	want := "Control plane API logging is not enabled.\nControl plane audit logging is not enabled.\n" +
		"Control plane authenticator logging is not enabled.\nControl plane controller manager logging is not enabled.\n" +
		"Control plane scheduler logging is not enabled."
	for _, order := range [][]int{{0, 1, 2, 3, 4}, {4, 3, 2, 1, 0}, {2, 0, 0, 4, 1, 3}} {
		reps := append(eks(order),
			iacReport{ruleID: "AWS-0038", message: "Control plane API logging is not enabled.", file: "eks/main.tf", resource: "aws_eks_cluster.other", line: 200},
			iacReport{ruleID: "DS-0002", title: "Image user should not be 'root'", message: "Specify at least 1 USER command", file: "Dockerfile"})
		got := mergeIaC(reps)
		if len(got) != 3 || got[0].message != want || got[0].line != 131 || got[0].resource != "aws_eks_cluster.main" ||
			got[1].message != "Control plane API logging is not enabled." || got[2].ruleID != "DS-0002" || got[2].line != 0 {
			t.Errorf("order %v: %+v", order, got)
		}
	}
	// the lowest line wins; a report without a line doesn't erase one
	got := mergeIaC([]iacReport{{ruleID: "X", message: "b", line: 9}, {ruleID: "X", message: "a"}, {ruleID: "X", message: "b", line: 4}})
	if len(got) != 1 || got[0].line != 4 || got[0].message != "a\nb" {
		t.Errorf("lines: %+v", got)
	}
}

// A title is at most 120 characters; a cut Title goes to the description, after the messages.
func TestIaCTitle(t *testing.T) {
	// AWS-0178's real Title (checks bundle 2, aws/ec2/require_vpc_flow_logs_for_all_vpcs.rego): 311 characters.
	aws0178 := `VPC Flow Logs is a feature that enables you to capture information about the IP traffic going to and from network interfaces in your VPC. After you've created a flow log, you can view and retrieve its data in Amazon CloudWatch Logs. It is recommended that VPC Flow Logs be enabled for packet "Rejects" for VPCs.`
	long2 := strings.Repeat("word ", 40) + "end." // 205 characters, no sentence end before 120
	for _, c := range []struct {
		name, title string
		msgs        []string
		short, long string
	}{
		{"short title kept", "EKS Clusters should have cluster control plane logging turned on", []string{"a.", "b."},
			"EKS Clusters should have cluster control plane logging turned on", ""},
		{"exactly 120", strings.Repeat("x", 120), nil, strings.Repeat("x", 120), ""},
		{"no title", "", nil, "AWS-0001", ""},
		{"AWS-0178: its message", aws0178, []string{"VPC does not have VPC Flow Logs enabled."}, "VPC does not have VPC Flow Logs enabled", aws0178},
		{"AWS-0178, two messages: first sentence too long, words cut", aws0178, []string{"a.", "b."},
			"VPC Flow Logs is a feature that enables you to capture information about the IP traffic going to and from network…", aws0178},
		{"first sentence", "The root account has unrestricted access to all resources in the AWS account. " + long2, nil,
			"The root account has unrestricted access to all resources in the AWS account", "The root account has unrestricted access to all resources in the AWS account. " + long2},
		{"newlines folded", "Line one\n  line two", nil, "Line one line two", ""},
	} {
		short, long := iacTitle(c.title, "AWS-0001", c.msgs)
		if short != c.short || long != c.long || utf8.RuneCountInString(short) > maxTitle {
			t.Errorf("%s: %q (%d) / %q, want %q / %q", c.name, short, utf8.RuneCountInString(short), long, c.short, c.long)
		}
	}
	got := mergeIaC([]iacReport{{ruleID: "AWS-0178", title: aws0178, message: "VPC does not have VPC Flow Logs enabled."}})
	if got[0].title != "VPC does not have VPC Flow Logs enabled" || got[0].message != "VPC does not have VPC Flow Logs enabled.\n\n"+aws0178 {
		t.Errorf("merged AWS-0178: %+v", got[0])
	}
}

// untar unpacks regular files world-readable, skips a pax global header (GitHub archives) and refuses anything that
// could escape, isn't a file or is over the limit.
func TestUntarChecks(t *testing.T) {
	archive := func(entries ...tar.Header) string {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, h := range entries {
			if h.Typeflag != tar.TypeXGlobalHeader {
				h.Mode = 0o600
			}
			body := "package x\n"
			if h.Typeflag == tar.TypeReg {
				h.Size = int64(len(body))
			}
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			if h.Typeflag == tar.TypeReg {
				tw.Write([]byte(body))
			}
		}
		tw.Close()
		gz.Close()
		p := filepath.Join(t.TempDir(), "b.tar.gz")
		os.WriteFile(p, buf.Bytes(), 0o600)
		return p
	}
	dst := t.TempDir()
	if err := untar(archive(tar.Header{Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "abc123"}},
		tar.Header{Name: "policies/docker/a.rego", Typeflag: tar.TypeReg},
		tar.Header{Name: "lib/", Typeflag: tar.TypeDir}), dst, maxChecks); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dst, "policies/docker/a.rego")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("file: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(dst, "policies/docker")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("dir: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(dst, "pax_global_header")); err == nil {
		t.Error("global header unpacked as a file")
	}
	for name, h := range map[string]tar.Header{
		"dot-dot":  {Name: "../evil.rego", Typeflag: tar.TypeReg},
		"absolute": {Name: "/etc/evil.rego", Typeflag: tar.TypeReg},
		"symlink":  {Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
	} {
		if err := untar(archive(h), t.TempDir(), maxChecks); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := untar(archive(), t.TempDir(), maxChecks); err == nil {
		t.Error("empty bundle accepted")
	}
	if err := untar(archive(tar.Header{Name: "a.rego", Typeflag: tar.TypeReg}), t.TempDir(), 4); err == nil {
		t.Error("bundle over the limit accepted")
	}
}
