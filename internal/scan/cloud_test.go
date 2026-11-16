package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// parseProwlerFile runs parseProwler on a testdata report and returns the FAIL reports, the counts and the check+region pairs.
func parseProwlerFile(t *testing.T, name string) ([]cloudReport, cloudCounts, map[string]bool) {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "prowler", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var reps []cloudReport
	seen := map[string]bool{}
	n, err := parseProwler(f, func(r cloudReport) error { reps = append(reps, r); return nil },
		func(check, region, account string) { seen[check+" "+region+" "+account] = true })
	if err != nil {
		t.Fatal(err)
	}
	return reps, n, seen
}

// TestParseProwler: the JSON-OCSF Prowler 5.47.0 wrote against Floci (testdata/prowler/aws-floci.ocsf.json, 11 of
// its results, unchanged): only FAIL results become reports, PASS and MANUAL are counted, every result marks its
// check as run in its region.
func TestParseProwler(t *testing.T) {
	reps, n, seen := parseProwlerFile(t, "aws-floci.ocsf.json")
	if n != (cloudCounts{Pass: 3, Fail: 7, Manual: 1}) || len(reps) != 7 {
		t.Fatalf("counts %+v, %d reports", n, len(reps))
	}
	i := slices.IndexFunc(reps, func(r cloudReport) bool { return r.check == "s3_bucket_public_access" })
	if i < 0 {
		t.Fatal("no s3_bucket_public_access report")
	}
	r := reps[i]
	var comp map[string][]string
	if r.resource != "arn:aws:s3:::d47-public" || r.account != "000000000000" || r.region != "us-east-1" || r.service != "s3" ||
		r.severity != "critical" || r.title == "" || !strings.Contains(r.status, "d47-public") || r.remediation == "" ||
		len(r.refs) == 0 || !strings.HasPrefix(r.refs[0], "https://") || json.Unmarshal([]byte(r.compliance), &comp) != nil || len(comp) == 0 {
		t.Errorf("report %+v", r)
	}
	for _, want := range []string{"s3_bucket_public_access us-east-1 000000000000", "s3_bucket_default_encryption us-east-1 000000000000",
		"account_maintain_current_contact_details us-east-1 000000000000"} {
		if !seen[want] {
			t.Errorf("not seen: %s (%v)", want, seen)
		}
	}
	// severities map to Berite's; Informational would be info
	for _, r := range reps {
		if !slices.Contains([]string{"critical", "high", "medium", "low", "info"}, r.severity) {
			t.Errorf("%s: severity %q", r.check, r.severity)
		}
	}

	// Azure and GCP: hand-made in Prowler's OCSF shape (Floci's emulators can't be scanned, decisions.md D47): the
	// account is the subscription / project, the resource its id, the region its location.
	for name, want := range map[string]cloudReport{
		"azure-shape.ocsf.json": {check: "storage_blob_public_access_level_is_disabled", account: "00000000-0000-0000-0000-000000000001", region: "westeurope",
			service: "storage", resource: "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/d47/providers/Microsoft.Storage/storageAccounts/d47public"},
		"gcp-shape.ocsf.json": {check: "cloudstorage_bucket_public_access", account: "d47-project", region: "us-central1", service: "cloudstorage", resource: "d47-public"},
	} {
		reps, n, _ := parseProwlerFile(t, name)
		if n != (cloudCounts{Pass: 1, Fail: 1}) || len(reps) != 1 || reps[0].check != want.check || reps[0].account != want.account ||
			reps[0].region != want.region || reps[0].service != want.service || reps[0].resource != want.resource {
			t.Errorf("%s: %+v %+v", name, n, reps)
		}
	}
}

// TestParseProwlerEdges: muted results are counted, never reported; long fields are cut; a report that is not an array
// or a FAIL without account fails the parse.
func TestParseProwlerEdges(t *testing.T) {
	long := strings.Repeat("é", 5000)
	in := `[{"status_code":"FAIL","status":"Suppressed","metadata":{"event_code":"s3_x"},"cloud":{"account":{"uid":"1"}}},
		{"status_code":"FAIL","status":"New","severity":"Informational","status_detail":"` + long + `","metadata":{"event_code":"iam_x"},
		 "cloud":{"account":{"uid":"1"},"region":"eu-west-1"},"resources":[{"uid":"arn:x","region":""}]}]`
	var reps []cloudReport
	n, err := parseProwler(strings.NewReader(in), func(r cloudReport) error { reps = append(reps, r); return nil }, func(_, _, _ string) {})
	if err != nil || n != (cloudCounts{Fail: 1, Muted: 1}) || len(reps) != 1 {
		t.Fatalf("%v %+v %d", err, n, len(reps))
	}
	if r := reps[0]; r.severity != "info" || r.region != "eu-west-1" || r.service != "iam" || len([]rune(r.status)) != 4000 || r.compliance != "" {
		t.Errorf("%+v", r)
	}
	for _, bad := range []string{`{"a":1}`, `[{"status_code":"FAIL","metadata":{"event_code":"x"}}]`, `[{"status_code":`} {
		if _, err := parseProwler(strings.NewReader(bad), func(cloudReport) error { return nil }, func(_, _, _ string) {}); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}

// TestParseProwlerLog: the ERROR lines Prowler logged against Floci (testdata/prowler/aws-floci.log) become one
// check:"cloud" gap per service and reason, with region + operation (error code) examples and nothing of the free
// text; the Shodan key line is ignored; access denied and unreachable endpoints (not seen on Floci) get their reasons.
func TestParseProwlerLog(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "prowler", "aws-floci.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lg := parseProwlerLog(f, "aws")
	if lg.blind != "" {
		t.Fatal(lg.blind)
	}
	got := map[string]coverageGap{}
	for _, g := range lg.gaps {
		if g.Check != "cloud" || g.Ecosystem != "AWS" || g.File != "" {
			t.Errorf("gap %+v", g)
		}
		got[g.Service] = g
	}
	want := map[string]struct {
		reason   string
		count    int
		examples []string
	}{
		"ec2":          {cloudUnsupported, 2, []string{"us-west-2: GetInstanceMetadataDefaults (UnsupportedOperation)", "eu-west-2: GetInstanceMetadataDefaults (UnsupportedOperation)"}},
		"s3":           {cloudUnreadable, 1, []string{"us-west-2: ListMultiRegionAccessPoints (error)"}},
		"kinesis":      {cloudUnreadable, 1, []string{"ap-northeast-2: KeyError"}},
		"iam":          {cloudCheckFailed, 1, []string{"iam_avoid_root_usage: ParserError"}},
		"ssmincidents": {cloudUnsupported, 1, []string{"ListResponsePlans (UnknownOperationException)"}},
		"sagemaker":    {cloudUnsupported, 1, []string{"ap-northeast-1: ListNotebookInstances (ValidationException)"}},
	}
	if len(got) != len(want) {
		t.Errorf("gaps %+v", lg.gaps)
	}
	for svc, w := range want {
		if g := got[svc]; g.Reason != w.reason || g.Count != w.count || !slices.Equal(g.Examples, w.examples) {
			t.Errorf("%s: %+v, want %+v", svc, g, w)
		}
	}
	if !slices.Equal(lg.checks, []string{"iam_avoid_root_usage"}) || !slices.Contains(lg.services, "ec2") || slices.Contains(lg.services, "iam") {
		t.Errorf("checks %v services %v", lg.checks, lg.services)
	}

	// synthetic records (real AWS shapes): access denied, an unreachable endpoint; free text with a name never shows
	const head = `{"timestamp": "2026-10-30 07:09:17,690", "filename": "x.py:1", "level": "%s", "module": "%s", "message": "`
	rec := func(level, module, msg string) string { return fmt.Sprintf(head, level, module) + msg + `"}` + "\n" }
	in := rec("ERROR", "guardduty_service", `eu-west-1 -- ClientError[52]: An error occurred (AccessDeniedException) when calling the ListDetectors operation: User: arn:aws:iam::123456789012:user/secret-name is not authorized`) +
		rec("ERROR", "rds_service", `ap-south-1 -- EndpointConnectionError[40]: Could not connect to the endpoint URL: "https://rds.ap-south-1.amazonaws.com/"`) +
		rec("WARNING", "rds_service", "ap-south-1 -- not an error")
	lg = parseProwlerLog(strings.NewReader(in), "aws")
	if lg.blind != "" || len(lg.gaps) != 2 || lg.gaps[0].Reason != cloudDenied || lg.gaps[0].Examples[0] != "eu-west-1: ListDetectors (AccessDeniedException)" ||
		lg.gaps[1].Reason != cloudUnreachable || lg.gaps[1].Examples[0] != "ap-south-1: EndpointConnectionError" {
		t.Errorf("%q %+v", lg.blind, lg.gaps)
	}
	if b, _ := json.Marshal(lg.gaps); strings.Contains(string(b), "secret-name") || strings.Contains(string(b), "amazonaws.com") {
		t.Errorf("free text in gaps: %s", b)
	}
}

// TestCloudFingerprint: provider + account + region + check + resource, each part counts; stable across scans; keyed.
func TestCloudFingerprint(t *testing.T) {
	s := &Service{FPKey: []byte("0123456789abcdef0123456789abcdef")}
	parts := []string{"aws", "000000000000", "us-east-1", "s3_bucket_public_access", "arn:aws:s3:::d47-public"}
	base := s.fingerprint(key(append([]string{"cloud"}, parts...)...))
	if !strings.HasPrefix(base, "h1:") || base != s.fingerprint(key(append([]string{"cloud"}, parts...)...)) {
		t.Fatalf("fingerprint %s", base)
	}
	for i := range parts {
		p := slices.Clone(parts)
		p[i] += "x"
		if s.fingerprint(key(append([]string{"cloud"}, p...)...)) == base {
			t.Errorf("part %d does not change the fingerprint", i)
		}
	}
}

// TestParseClouds: what turns each provider on, half-set configs fail, and credentials only ever land in Env.
func TestParseClouds(t *testing.T) {
	gcpKey := filepath.Join(t.TempDir(), "key.json")
	os.WriteFile(gcpKey, []byte(`{}`), 0o400)
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	const id, secret = "AKIAEXAMPLEKEYID0001", "s3cr3t/Example+Value"
	for _, c := range []struct {
		name string
		env  func(string) string
		on   []string
		bad  bool
	}{
		{"none", env(), nil, false},
		{"aws keys", env("BERITE_AWS_ACCESS_KEY_ID", id, "BERITE_AWS_SECRET_ACCESS_KEY", secret), []string{"aws"}, false},
		{"aws half", env("BERITE_AWS_ACCESS_KEY_ID", id), nil, true},
		{"aws role only", env("BERITE_AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/berite"), nil, true},
		{"aws bad role", env("BERITE_AWS_ACCESS_KEY_ID", id, "BERITE_AWS_SECRET_ACCESS_KEY", secret, "BERITE_AWS_ROLE_ARN", "berite"), nil, true},
		{"aws bad endpoint", env("BERITE_AWS_ACCESS_KEY_ID", id, "BERITE_AWS_SECRET_ACCESS_KEY", secret, "BERITE_AWS_ENDPOINT_URL", "http://u:p@floci:4566"), nil, true},
		{"azure", env("BERITE_AZURE_TENANT_ID", "t", "BERITE_AZURE_CLIENT_ID", "c", "BERITE_AZURE_CLIENT_SECRET", secret), []string{"azure"}, false},
		{"azure half", env("BERITE_AZURE_TENANT_ID", "t"), nil, true},
		{"gcp", env("BERITE_GCP_CREDENTIALS_FILE", gcpKey), []string{"gcp"}, false},
		{"gcp missing", env("BERITE_GCP_CREDENTIALS_FILE", gcpKey+".none"), nil, true},
	} {
		got, err := ParseClouds(c.env)
		if (err != nil) != c.bad {
			t.Errorf("%s: err %v", c.name, err)
			continue
		}
		var on []string
		for p, a := range got {
			on = append(on, p)
			if strings.Contains(strings.Join(slices.Concat(a.Args, a.Hosts), " "), secret) || strings.Contains(strings.Join(a.Args, " "), id) {
				t.Errorf("%s: a credential outside Env: %+v", c.name, a)
			}
		}
		if !slices.Equal(on, c.on) {
			t.Errorf("%s: on %v, want %v", c.name, on, c.on)
		}
	}
	got, _ := ParseClouds(env("BERITE_AWS_ACCESS_KEY_ID", id, "BERITE_AWS_SECRET_ACCESS_KEY", secret, "BERITE_AWS_SESSION_TOKEN", "tok3n-value",
		"BERITE_AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/berite-audit", "BERITE_AWS_ENDPOINT_URL", "http://floci:4566/"))
	a := got["aws"]
	if !slices.Contains(a.Args, "codepipeline_project_repo_private") || !slices.Contains(a.Args, "ec2_elastic_ip_shodan") { // D47-06
		t.Errorf("aws excluded checks %v", a.Args)
	}
	if !slices.Equal(a.Env, []string{"AWS_ACCESS_KEY_ID=" + id, "AWS_SECRET_ACCESS_KEY=" + secret, "AWS_SESSION_TOKEN=tok3n-value", "AWS_ENDPOINT_URL=http://floci:4566"}) ||
		!slices.Contains(a.Args, "arn:aws:iam::123456789012:role/berite-audit") || !slices.Equal(a.Hosts, []string{"floci:4566"}) {
		t.Errorf("aws %+v", a)
	}
	got, _ = ParseClouds(env("BERITE_GCP_CREDENTIALS_FILE", gcpKey))
	if m := got["gcp"].Mounts; len(m) != 1 || !m[0].ReadOnly || m[0].Source != gcpKey {
		t.Errorf("gcp mounts %+v", m)
	}
}

// TestSecretsOut: every credential value is replaced in a message, the endpoint is kept (it explains the failure).
func TestSecretsOut(t *testing.T) {
	c := &CloudAccount{Env: []string{"AWS_ACCESS_KEY_ID=AKIAEXAMPLEKEYID0001", "AWS_SECRET_ACCESS_KEY=s3cr3t/Example+Value", "AWS_ENDPOINT_URL=http://floci:4566"}}
	got := secretsOut("prowler exited 1: key AKIAEXAMPLEKEYID0001 secret s3cr3t/Example+Value at http://floci:4566", c)
	if strings.Contains(got, "AKIAEXAMPLE") || strings.Contains(got, "s3cr3t") || !strings.Contains(got, "http://floci:4566") {
		t.Errorf("%s", got)
	}
}

// TestOutbound (D50): the list follows the config in each on/off combination: dbupdate's hosts always, Git hosts only
// with a token, cloud hosts only for configured providers (from ParseClouds), DAST targets marked internal.
func TestOutbound(t *testing.T) {
	gh, gl, _ := NewGitHosts("https://gitlab.example.com")
	aws, _ := ParseClouds(func(k string) string {
		return map[string]string{"BERITE_AWS_ACCESS_KEY_ID": "a", "BERITE_AWS_SECRET_ACCESS_KEY": "b"}[k]
	})
	floci, _ := ParseClouds(func(k string) string {
		return map[string]string{"BERITE_AWS_ACCESS_KEY_ID": "a", "BERITE_AWS_SECRET_ACCESS_KEY": "b", "BERITE_AWS_ENDPOINT_URL": "http://floci:4566"}[k]
	})
	azure, _ := ParseClouds(func(k string) string {
		return map[string]string{"BERITE_AZURE_TENANT_ID": "t", "BERITE_AZURE_CLIENT_ID": "c", "BERITE_AZURE_CLIENT_SECRET": "s"}[k]
	})
	hosts := func(c map[string]*CloudAccount) map[string][]string { // what ReportClouds stores and Outbound reads back
		m := map[string][]string{}
		for p, a := range c {
			m[p] = a.Hosts
		}
		return m
	}
	pub := []string{"github.com", "gitlab.example.com"} // the clone hosts: public clones need no token (D47-03)
	for _, c := range []struct {
		name   string
		tokens map[string]bool
		clouds map[string][]string
		dast   []string
		want   []string // besides dbupdate's hosts; "!" prefix = internal
	}{
		{"all off", nil, nil, nil, pub},
		{"github token", map[string]bool{"github": true, "gitlab": false}, nil, nil, []string{"github.com", "api.github.com", "gitlab.example.com"}},
		{"gitlab token", map[string]bool{"gitlab": true}, nil, nil, pub},
		{"aws", nil, hosts(aws), nil, append(pub, "*.amazonaws.com")},
		{"aws via emulator", nil, hosts(floci), nil, append(pub, "floci:4566")},
		{"azure", nil, hosts(azure), nil, append(pub, "login.microsoftonline.com", "management.azure.com", "graph.microsoft.com", "api.loganalytics.io", "*.vault.azure.net")},
		{"dast", nil, nil, []string{"http://juice-shop:3000"}, append(pub, "!juice-shop:3000")},
		{"everything", map[string]bool{"github": true}, hosts(aws), []string{"https://app.internal"}, []string{"github.com", "api.github.com", "gitlab.example.com", "*.amazonaws.com", "!app.internal"}},
	} {
		got := outbound(c.tokens, []GitHost{gh, gl}, c.clouds, c.dast)
		var rest []string
		for i, d := range got {
			if i < len(vulnDBHosts) {
				if d.Host != vulnDBHosts[i] || d.Internal || !strings.Contains(d.Feature, "dbupdate") {
					t.Errorf("%s: %+v", c.name, d)
				}
				continue
			}
			if d.Feature == "" {
				t.Errorf("%s: %+v has no feature", c.name, d)
			}
			rest = append(rest, map[bool]string{true: "!"}[d.Internal]+d.Host)
		}
		if !slices.Equal(rest, c.want) {
			t.Errorf("%s: %v, want %v", c.name, rest, c.want)
		}
	}
}
