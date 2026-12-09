package scan

import (
	"cmp"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/berite-dev/berite/internal/docker"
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
		func(check, region, account string) { seen[check+" "+region+" "+account] = true }, nil)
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
	if r.resource != "arn:aws:s3:::demo-public" || r.account != "000000000000" || r.region != "us-east-1" || r.service != "s3" ||
		r.severity != "critical" || r.title == "" || !strings.Contains(r.status, "demo-public") || r.remediation == "" ||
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

	// Azure and GCP: Prowler 5.50.0 against Floci's emulators (a few results, unchanged): the account is the
	// subscription / project, the resource its id, the region its location.
	for name, want := range map[string]struct {
		n   cloudCounts
		rep cloudReport
	}{
		"azure-floci.ocsf.json": {cloudCounts{Pass: 1, Fail: 2, Manual: 1}, cloudReport{check: "network_ssh_internet_access_restricted",
			account: "00000000-0000-0000-0000-000000000001", region: "westeurope", service: "network",
			resource: "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/demo-rg/providers/Microsoft.Network/networkSecurityGroups/demo-nsg"}},
		"gcp-floci.ocsf.json": {cloudCounts{Pass: 1, Fail: 3}, cloudReport{check: "kms_key_rotation_enabled", account: "floci-local",
			region: "us-central1", service: "kms", resource: "projects/floci-local/locations/us-central1/keyRings/demo-ring/cryptoKeys/demo-key"}},
		// OCI: the tenancy is the account, a bucket's resource is namespace/name
		"oci-floci.ocsf.json": {cloudCounts{Pass: 1, Fail: 3, Manual: 1}, cloudReport{check: "objectstorage_bucket_not_publicly_accessible",
			account: ociTenancy, region: "us-ashburn-1", service: "objectstorage", resource: "floci-local/e2e-public"}},
	} {
		reps, n, _ := parseProwlerFile(t, name)
		i := slices.IndexFunc(reps, func(r cloudReport) bool { return r.check == want.rep.check })
		if n != want.n || len(reps) != n.Fail || i < 0 || reps[i].account != want.rep.account || reps[i].region != want.rep.region ||
			reps[i].service != want.rep.service || reps[i].resource != want.rep.resource || reps[i].title == "" || reps[i].remediation == "" {
			t.Errorf("%s: %+v %+v", name, n, reps)
		}
	}
	// a tenancy-wide OCI check runs in region "global"
	if _, _, seen := parseProwlerFile(t, "oci-floci.ocsf.json"); !seen["cloudguard_enabled global "+ociTenancy] {
		t.Errorf("oci seen %v", seen)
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
	n, err := parseProwler(strings.NewReader(in), func(r cloudReport) error { reps = append(reps, r); return nil }, func(_, _, _ string) {}, nil)
	if err != nil || n != (cloudCounts{Fail: 1, Muted: 1}) || len(reps) != 1 {
		t.Fatalf("%v %+v %d", err, n, len(reps))
	}
	if r := reps[0]; r.severity != "info" || r.region != "eu-west-1" || r.service != "iam" || len([]rune(r.status)) != 4000 || r.compliance != "" {
		t.Errorf("%+v", r)
	}
	// bidi and control characters from the cloud API never reach the API, the app or SARIF (a spoofed "exe.jpg")
	reps = nil
	in = `[{"status_code":"FAIL","metadata":{"event_code":"network_x"},"cloud":{"account":{"uid":"1"}},
		"resources":[{"uid":"demo\u202egpj.exe\u0007\u001b[31m","region":"west\u202eeurope"}]}]`
	if _, err := parseProwler(strings.NewReader(in), func(r cloudReport) error { reps = append(reps, r); return nil }, func(_, _, _ string) {}, nil); err != nil ||
		len(reps) != 1 || reps[0].resource != "demo gpj.exe  [31m" || reps[0].region != "west europe" {
		t.Errorf("%v %+v", err, reps)
	}
	for _, bad := range []string{`{"a":1}`, `[{"status_code":"FAIL","metadata":{"event_code":"x"}}]`, `[{"status_code":`} {
		if _, err := parseProwler(strings.NewReader(bad), func(cloudReport) error { return nil }, func(_, _, _ string) {}, nil); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
	// a PASS of a check or service that errored in this scan counts as to check by hand, not as passed
	in = `[{"status_code":"PASS","metadata":{"event_code":"iam_a"},"cloud":{"account":{"uid":"1"}}},
		{"status_code":"PASS","metadata":{"event_code":"s3_b"},"cloud":{"account":{"uid":"1"}}},
		{"status_code":"PASS","metadata":{"event_code":"ec2_c"},"cloud":{"account":{"uid":"1"}},"resources":[{"uid":"x","group":{"name":"vpc"}}]},
		{"status_code":"PASS","metadata":{"event_code":"kms_d"},"cloud":{"account":{"uid":"1"}}}]`
	if n, err := parseProwler(strings.NewReader(in), func(cloudReport) error { return nil }, func(_, _, _ string) {},
		map[string]bool{"iam": true, "s3_b": true, "vpc": true}); err != nil || n != (cloudCounts{Pass: 1, Manual: 3}) {
		t.Errorf("passes of errored checks: %v %+v", err, n)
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

// TestParseProwlerLogAzureGCP: the ERROR records Prowler 5.50.0 logged against Floci's Azure and GCP emulators
// (testdata/prowler/{azure,gcp}-floci.log, a few records per module, unchanged): every one is in a gap, the
// emulator's missing APIs and a GCP API that is disabled each get theirs, and no subscription, project or host
// from the free text shows. A GCP API error that names no API makes the log blind (any service may have skipped).
func TestParseProwlerLogAzureGCP(t *testing.T) {
	for p, want := range map[string]struct {
		records int
		gaps    map[string]coverageGap // by service
		leaks   []string
	}{
		"azure": {26, map[string]coverageGap{ // + the Shodan key line, ignored
			"storage":        {Reason: cloudUnreadable, Count: 1, Examples: []string{"TypeError"}},
			"keyvault":       {Reason: cloudUnreachable, Count: 1, Examples: []string{"ServiceRequestError"}},
			"azure_provider": {Reason: cloudUnreachable, Count: 1, Examples: []string{"ConnectError"}},
			"entra":          {Reason: cloudUnreadable, Count: 6, Examples: []string{"ODataError"}},
		}, []string{"00000000-0000-0000-0000-000000000001", "floci-az", "demo-vault"}},
		"gcp": {25, map[string]coverageGap{
			"cloudsql": {Reason: cloudDisabled, Count: 1, Examples: []string{"sqladmin API disabled"}},
			"gke":      {Reason: cloudDisabled, Count: 1, Examples: []string{"container API disabled"}},
			"vertexai": {Reason: cloudDisabled, Count: 1, Examples: []string{"notebooks API disabled"}},
			"compute":  {Reason: cloudUnreadable, Count: 6, Examples: []string{"HttpError"}},
		}, []string{"floci-local", "floci-gcp", "demo-key"}},
		// OCI: what floci-oci 0.8.0 doesn't serve is a 404 NotFound (not offered), never a pass
		"oci": {20, map[string]coverageGap{
			"analytics":    {Reason: cloudUnsupported, Count: 2, Examples: []string{"us-ashburn-1: list_analytics_instances (NotFound)"}},
			"audit":        {Reason: cloudUnsupported, Count: 1, Examples: []string{"get_configuration (NotFound)"}},
			"blockstorage": {Reason: cloudUnsupported, Count: 4, Examples: []string{"us-ashburn-1: list_volumes (NotFound)", "us-ashburn-1: list_boot_volumes (NotFound)"}},
			"identity": {Reason: cloudUnsupported, Count: 7, Examples: []string{"list_db_credentials (NotFound)", "us-ashburn-1: list_dynamic_groups (NotFound)",
				"us-ashburn-1: list_domains (NotFound)", "get_authentication_policy (NotFound)", "us-ashburn-1: search_resources (NotFound)"}},
		}, []string{"ocid1.user", "floci-oci", "opc-request-id", "The requested resource"}},
	} {
		f, err := os.Open(filepath.Join("testdata", "prowler", p+"-floci.log"))
		if err != nil {
			t.Fatal(err)
		}
		lg := parseProwlerLog(f, p)
		f.Close()
		n := 0
		for _, g := range lg.gaps {
			n += g.Count
			if w, ok := want.gaps[g.Service]; ok && g.Reason == w.Reason && (g.Count != w.Count || !slices.Equal(g.Examples, w.Examples)) {
				t.Errorf("%s %s: %+v, want %+v", p, g.Service, g, w)
			}
		}
		for svc, w := range want.gaps {
			if !slices.ContainsFunc(lg.gaps, func(g coverageGap) bool { return g.Service == svc && g.Reason == w.Reason }) || !slices.Contains(lg.services, svc) {
				t.Errorf("%s: no %s gap (%s): %+v", p, svc, w.Reason, lg.gaps)
			}
		}
		if lg.blind != "" || n != want.records {
			t.Errorf("%s: blind %q, %d errors in gaps, want %d", p, lg.blind, n, want.records)
		}
		b, _ := json.Marshal(lg.gaps)
		for _, s := range want.leaks {
			if strings.Contains(string(b), s) {
				t.Errorf("%s: free text %q in gaps: %s", p, s, b)
			}
		}
	}

	// A disabled API other checks depend on keeps their findings open too; an API error without the API's name
	// (state unknown, client not built) is blind on GCP; elsewhere the module is an ordinary service.
	const head = `{"timestamp": "2026-11-23 16:15:30,099", "filename": "service.py:78", "level": "ERROR", "module": "service", "message": "`
	lg := parseProwlerLog(strings.NewReader(head+`serviceusage API has not been used in project p-1 before or it is disabled."}`+"\n"), "gcp")
	if lg.blind != "" || len(lg.gaps) != 1 || lg.gaps[0].Service != "serviceusage" || !slices.Contains(lg.services, "iam") || !slices.Contains(lg.services, "gcr") {
		t.Errorf("serviceusage disabled: %+v", lg)
	}
	unknown := head + `HttpError[61]: <HttpError 403 when requesting https://serviceusage.googleapis.com/v1/x>"}` + "\n"
	if lg := parseProwlerLog(strings.NewReader(unknown), "gcp"); lg.blind == "" {
		t.Errorf("API state unknown, not blind: %+v", lg)
	}
	if lg := parseProwlerLog(strings.NewReader(unknown), "azure"); lg.blind != "" || len(lg.gaps) != 1 {
		t.Errorf("azure service module: %+v", lg)
	}

	// OCI: a failed service thread names its service; one without the name, or any provider warning (a compartment,
	// region or client Prowler could not set up, so it audits less) is blind; denied calls are 404 NotAuthorizedOrNotFound
	oci := func(level, module, msg string) cloudLog {
		return parseProwlerLog(strings.NewReader(`{"timestamp": "2026-12-08 13:22:16,477", "filename": "x.py:1", "level": "`+level+
			`", "module": "`+module+`", "message": "`+msg+`"}`+"\n"), "oci")
	}
	const denied = `us-ashburn-1 -- ServiceError[85]: {'target_service': 'compute', 'status': 404, 'code': 'NotAuthorizedOrNotFound', 'opc-request-id': 'X', 'message': 'Authorization failed or requested resource not found.', 'operation_name': 'list_instances'}`
	if lg := oci("ERROR", "service", "COMPUTE - Error in threaded execution: "+denied[len("us-ashburn-1 -- "):]); lg.blind != "" || len(lg.gaps) != 1 ||
		lg.gaps[0].Service != "compute" || lg.gaps[0].Reason != cloudDenied || !slices.Equal(lg.gaps[0].Examples, []string{"list_instances (NotAuthorizedOrNotFound)"}) ||
		!slices.Equal(lg.services, []string{"compute"}) {
		t.Errorf("oci thread: %+v", lg)
	}
	if lg := oci("ERROR", "compute_service", denied); len(lg.gaps) != 1 || lg.gaps[0].Reason != cloudDenied || lg.gaps[0].Examples[0] != "us-ashburn-1: list_instances (NotAuthorizedOrNotFound)" {
		t.Errorf("oci denied: %+v", lg)
	}
	// the server's request id and message can't pose as the operation: only the field after the message counts
	for _, fake := range []string{
		`'opc-request-id': 'X', 'message': "it's 'operation_name': 'faked'"`,
		`'opc-request-id': "x', 'operation_name': 'faked'", 'message': 'm \', \'operation_name\': \'faked\''`,
	} {
		msg := strings.Replace(denied, `'opc-request-id': 'X', 'message': 'Authorization failed or requested resource not found.'`, fake, 1)
		if lg := oci("ERROR", "compute_service", msg); len(lg.gaps) != 1 || lg.gaps[0].Examples[0] != "us-ashburn-1: list_instances (NotAuthorizedOrNotFound)" {
			t.Errorf("oci faked operation: %+v", lg)
		}
	}
	if lg := oci("ERROR", "network_service", `us-ashburn-1 -- RequestException[90]: ('Connection aborted.', RemoteDisconnected())`); len(lg.gaps) != 1 || lg.gaps[0].Reason != cloudUnreachable {
		t.Errorf("oci no answer: %+v", lg)
	}
	for _, c := range [][3]string{{"ERROR", "service", "Error in threaded execution"}, {"WARNING", "oraclecloud_provider",
		"Could not list compartments under ocid1.tenancy.oc1..x: boom"}, {"ERROR", "oraclecloud_provider", "Error creating compute client for region us-ashburn-1: boom"}} {
		if lg := oci(c[0], c[1], c[2]); lg.blind == "" {
			t.Errorf("not blind: %v %+v", c, lg)
		}
	}
	if lg := oci("WARNING", "identity_service", "a warning elsewhere"); lg.blind != "" || len(lg.gaps) != 0 {
		t.Errorf("oci service warning: %+v", lg)
	}
	// on GCP the provider's warnings mean nothing
	if lg := parseProwlerLog(strings.NewReader(`{"timestamp": "2026-12-08 13:22:16,477", "filename": "x.py:1", "level": "WARNING", "module": "oraclecloud_provider", "message": "x"}`+"\n"), "gcp"); lg.blind != "" {
		t.Errorf("gcp: %+v", lg)
	}
}

// TestCloudFingerprint: provider + account + region + check + resource, each part counts; stable across scans; keyed.
func TestCloudFingerprint(t *testing.T) {
	s := &Service{FPKey: []byte("0123456789abcdef0123456789abcdef")}
	parts := []string{"aws", "000000000000", "us-east-1", "s3_bucket_public_access", "arn:aws:s3:::demo-public"}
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

// gcpKeyFile writes a GCP key file with body and returns its path; ParseClouds reads only its type and token_uri.
func gcpKeyFile(t *testing.T, body string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "key.json")
	if err := os.WriteFile(f, []byte(body), 0o400); err != nil {
		t.Fatal(err)
	}
	return f
}

const (
	googleKey = `{"type":"service_account","token_uri":"https://oauth2.googleapis.com/token"}`
	flociKey  = `{"type":"service_account","token_uri":"http://floci-gcp:4588/token"}`
	// floci-oci's default tenancy
	ociTenancy = "ocid1.tenancy.oc1..flocilocaltenancy0000000000000000000000000000000000000000"
)

// caFiles writes a PEM CA file with a real self-signed certificate (ca) and one whose CERTIFICATE block holds no
// certificate (fake), and returns their paths.
func caFiles(t *testing.T) (ca, fake string) {
	t.Helper()
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, fake = filepath.Join(t.TempDir(), "ca.pem"), filepath.Join(t.TempDir(), "fake.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o444)
	os.WriteFile(fake, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a certificate")}), 0o444)
	return ca, fake
}

// ociKeyFile writes a new RSA API key (unencrypted PEM, PKCS#8) and returns its path and the key.
func ociKeyFile(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(pk)
	f := filepath.Join(t.TempDir(), "oci.pem")
	if err := os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o400); err != nil {
		t.Fatal(err)
	}
	return f, pk
}

// TestParseCloudsOCI: the four OCI settings turn it on together; OCIDs, region, key, endpoint and CA are checked
// before the worker starts; the key stays a read-only mount, its fingerprint is worked out from it.
func TestParseCloudsOCI(t *testing.T) {
	key, pk := ociKeyFile(t)
	pkcs1 := filepath.Join(t.TempDir(), "pkcs1.pem")
	os.WriteFile(pkcs1, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(pk)}), 0o400)
	ca, fakeCA := caFiles(t)
	const user = "ocid1.user.oc1..aaaaaaaaberitetestuser000000000000000000000000000000000000"
	oci := func(kv ...string) func(string) string { // the four settings, kv overrides or adds
		m := map[string]string{"BERITE_OCI_TENANCY_ID": ociTenancy, "BERITE_OCI_USER_ID": user, "BERITE_OCI_KEY_FILE": key, "BERITE_OCI_REGION": "us-ashburn-1"}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	emu := []string{"BERITE_OCI_ENDPOINT_URL", "https://floci-oci:4599/", "BERITE_OCI_CA_FILE", ca}
	mode := func(perm os.FileMode) string { // a copy of the key with perm (chmod: the umask may drop bits)
		b, _ := os.ReadFile(key)
		f := filepath.Join(t.TempDir(), "oci.pem")
		os.WriteFile(f, b, 0o600)
		os.Chmod(f, perm)
		return f
	}
	for _, c := range []struct {
		name string
		env  func(string) string
		bad  bool
	}{
		{"oci", oci(), false},
		{"oci PKCS#1 key", oci("BERITE_OCI_KEY_FILE", pkcs1), false},
		{"oci gov region", oci("BERITE_OCI_REGION", "us-gov-phoenix-1"), false},
		{"oci emulator", oci(emu...), false},
		{"oci half", oci("BERITE_OCI_USER_ID", ""), true},
		{"oci no region", oci("BERITE_OCI_REGION", ""), true},
		{"oci tenancy is a user", oci("BERITE_OCI_TENANCY_ID", user), true},
		{"oci tenancy not an OCID", oci("BERITE_OCI_TENANCY_ID", "floci-local"), true},
		{"oci tenancy with a newline", oci("BERITE_OCI_TENANCY_ID", ociTenancy+"\nkey_file=/etc/shadow"), true},
		{"oci user is a tenancy", oci("BERITE_OCI_USER_ID", ociTenancy), true},
		{"oci bad region", oci("BERITE_OCI_REGION", "Ashburn"), true},
		{"oci key missing", oci("BERITE_OCI_KEY_FILE", key+".none"), true},
		{"oci key relative", oci("BERITE_OCI_KEY_FILE", "oci.pem"), true},
		{"oci key is a certificate", oci("BERITE_OCI_KEY_FILE", ca), true},
		{"oci key a directory", oci("BERITE_OCI_KEY_FILE", filepath.Dir(key)), true},
		{"oci key world-readable", oci("BERITE_OCI_KEY_FILE", mode(0o644)), true},
		{"oci key other-writable", oci("BERITE_OCI_KEY_FILE", mode(0o602)), true},
		{"oci key group-readable", oci("BERITE_OCI_KEY_FILE", mode(0o440)), false},
		{"oci endpoint with a path", oci("BERITE_OCI_ENDPOINT_URL", "https://floci-oci:4599/20160918"), true},
		{"oci endpoint http", oci("BERITE_OCI_ENDPOINT_URL", "http://floci-oci:4599"), true},
		{"oci endpoint with a user", oci("BERITE_OCI_ENDPOINT_URL", "https://u@floci-oci:4599"), true},
		{"oci endpoint, no credentials", oci("BERITE_OCI_TENANCY_ID", "", "BERITE_OCI_USER_ID", "", "BERITE_OCI_KEY_FILE", "", "BERITE_OCI_REGION", "",
			"BERITE_OCI_ENDPOINT_URL", "https://floci-oci:4599"), true},
		{"oci CA, no endpoint", oci("BERITE_OCI_CA_FILE", ca), true},
		{"oci CA not PEM", oci("BERITE_OCI_ENDPOINT_URL", "https://floci-oci:4599", "BERITE_OCI_CA_FILE", key), true},
		{"oci CA header without a certificate", oci("BERITE_OCI_ENDPOINT_URL", "https://floci-oci:4599", "BERITE_OCI_CA_FILE", fakeCA), true},
	} {
		got, err := ParseClouds(c.env)
		if (err != nil) != c.bad || !c.bad && got["oci"] == nil {
			t.Errorf("%s: err %v, %v", c.name, err, got)
		}
	}

	// no endpoint: the real hosts through cloud-proxy; the config names the key's sandbox path and its fingerprint
	got, _ := ParseClouds(oci())
	a := got["oci"]
	der, _ := x509.MarshalPKIXPublicKey(&pk.PublicKey)
	sum := md5.Sum(der)
	fp := fmt.Sprintf("%x", sum[:1])
	for _, b := range sum[1:] {
		fp += fmt.Sprintf(":%02x", b)
	}
	if !slices.Equal(a.Args, []string{"--oci-config-file", "/out/oci.config", "--log-level", "WARNING"}) || len(a.Env) != 0 || a.Direct || a.Account != ociTenancy ||
		!slices.Equal(a.Hosts, []string{"*.oraclecloud.com"}) || len(a.Mounts) != 1 || a.Mounts[0] != (docker.Mount{Type: "bind", Source: key, Target: "/creds/oci.pem", ReadOnly: true}) ||
		a.Config != "[DEFAULT]\nuser="+user+"\nfingerprint="+fp+"\nkey_file=/creds/oci.pem\ntenancy="+ociTenancy+"\nregion=us-ashburn-1\n" {
		t.Errorf("oci %+v", a)
	}
	if got, _ := ParseClouds(oci("BERITE_OCI_KEY_FILE", pkcs1)); got["oci"].Config != a.Config {
		t.Errorf("PKCS#1 key, other fingerprint: %s", got["oci"].Config)
	}
	// the emulator: one host, no cloud-proxy, its CA mounted read-only and trusted only by this run
	got, _ = ParseClouds(oci(emu...))
	a = got["oci"]
	if !slices.Equal(a.Env, []string{"BERITE_OCI_ENDPOINT_URL=https://floci-oci:4599", "REQUESTS_CA_BUNDLE=/creds/oci-ca.pem", "SSL_CERT_FILE=/creds/oci-ca.pem"}) ||
		!slices.Equal(a.Hosts, []string{"floci-oci:4599"}) || !a.Direct || len(a.Mounts) != 2 ||
		a.Mounts[1] != (docker.Mount{Type: "bind", Source: ca, Target: "/creds/oci-ca.pem", ReadOnly: true}) {
		t.Errorf("oci emulator %+v", a)
	}
	// the private key itself is nowhere but the mount's file
	b, _ := os.ReadFile(key)
	body := strings.Split(string(b), "\n")[1]
	if strings.Contains(fmt.Sprint(a.Env, a.Args, a.Config, a.Hosts), body) {
		t.Error("the private key left its file")
	}
}

// TestParseClouds: what turns each provider on, half-set configs fail, and credentials only ever land in Env.
func TestParseClouds(t *testing.T) {
	gcpKey, emuKey := gcpKeyFile(t, googleKey), gcpKeyFile(t, flociKey)
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	gcp := func(key string, kv ...string) func(string) string { // a key file with body key, + kv
		return env(append([]string{"BERITE_GCP_CREDENTIALS_FILE", gcpKeyFile(t, key)}, kv...)...)
	}
	const id, secret = "AKIAEXAMPLEKEYID0001", "s3cr3t/Example+Value"
	ca, fakeCA := caFiles(t)
	notPEM := filepath.Join(t.TempDir(), "ca.der")
	os.WriteFile(notPEM, []byte("\x30\x82\x01\x0a"), 0o444)
	az := func(kv ...string) func(string) string { // a service principal made up now, + kv
		return env(append([]string{"BERITE_AZURE_TENANT_ID", randHex(8), "BERITE_AZURE_CLIENT_ID", randHex(8), "BERITE_AZURE_CLIENT_SECRET", secret}, kv...)...)
	}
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
		{"aws endpoint fragment", env("BERITE_AWS_ACCESS_KEY_ID", id, "BERITE_AWS_SECRET_ACCESS_KEY", secret, "BERITE_AWS_ENDPOINT_URL", "http://floci:4566#x"), nil, true},
		{"azure emulator", az("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:4577/", "BERITE_AZURE_CA_FILE", ca), []string{"azure"}, false},
		{"azure emulator, public CAs", az("BERITE_AZURE_ENDPOINT_URL", "https://azure.lab.example:8443"), []string{"azure"}, false},
		{"azure endpoint http", az("BERITE_AZURE_ENDPOINT_URL", "http://floci-az:4577"), nil, true},
		{"azure endpoint path", az("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:4577/arm"), nil, true},
		{"azure endpoint query", az("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:4577?x=1"), nil, true},
		{"azure endpoint, no credentials", env("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:4577"), nil, true},
		{"azure CA, no endpoint", az("BERITE_AZURE_CA_FILE", ca), nil, true},
		{"azure CA only", env("BERITE_AZURE_CA_FILE", ca), nil, true},
		{"azure CA missing", az("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:4577", "BERITE_AZURE_CA_FILE", ca+".none"), nil, true},
		{"azure CA relative", az("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:4577", "BERITE_AZURE_CA_FILE", "ca.pem"), nil, true},
		{"gcp emulator", env("BERITE_GCP_CREDENTIALS_FILE", emuKey, "BERITE_GCP_ENDPOINT_URL", "http://floci-gcp:4588"), []string{"gcp"}, false},
		{"gcp bad endpoint", env("BERITE_GCP_CREDENTIALS_FILE", emuKey, "BERITE_GCP_ENDPOINT_URL", "ftp://floci-gcp:4588"), nil, true},
		{"gcp endpoint path", env("BERITE_GCP_CREDENTIALS_FILE", emuKey, "BERITE_GCP_ENDPOINT_URL", "http://floci-gcp:4588/storage/v1"), nil, true},
		{"gcp endpoint, no key", env("BERITE_GCP_ENDPOINT_URL", "http://floci-gcp:4588"), nil, true},
		// the key file: a service account key whose token_uri is Google's, or the emulator's with its endpoint
		{"gcp accounts.google.com", gcp(`{"type":"service_account","token_uri":"https://accounts.google.com/o/oauth2/token"}`), []string{"gcp"}, false},
		{"gcp external_account key", gcp(`{"type":"external_account","token_url":"http://other-host:8082/token",
			"credential_source":{"file":"/proc/self/environ"}}`), nil, true},
		{"gcp Type vs type", gcp(`{"type":"external_account","Type":"service_account","token_uri":"https://oauth2.googleapis.com/token"}`), nil, true},
		{"gcp key not JSON", gcp(`type: service_account`), nil, true},
		{"gcp no token_uri", gcp(`{"type":"service_account"}`), nil, true},
		{"gcp emulator token_uri, no endpoint", gcp(flociKey), nil, true},
		{"gcp token_uri on another host", gcp(`{"type":"service_account","token_uri":"http://other-host:8082/token"}`,
			"BERITE_GCP_ENDPOINT_URL", "http://floci-gcp:4588"), nil, true},
		{"gcp token_uri host prefix", gcp(`{"type":"service_account","token_uri":"http://floci-gcp:45880/token"}`,
			"BERITE_GCP_ENDPOINT_URL", "http://floci-gcp:4588"), nil, true},
		{"gcp Google token_uri with endpoint", gcp(googleKey, "BERITE_GCP_ENDPOINT_URL", "http://floci-gcp:4588"), nil, true},
		// a CA that isn't PEM, and ports that can only fail at run time
		{"azure CA not PEM", az("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:4577", "BERITE_AZURE_CA_FILE", notPEM), nil, true},
		{"azure CA header without a certificate", az("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:4577", "BERITE_AZURE_CA_FILE", fakeCA), nil, true},
		{"azure endpoint empty port", az("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:"), nil, true},
		{"azure endpoint port 0", az("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:0"), nil, true},
		{"azure endpoint port 99999", az("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:99999"), nil, true},
		{"azure endpoint IPv6", az("BERITE_AZURE_ENDPOINT_URL", "https://[fd00::1]:4577"), []string{"azure"}, false},
		{"gcp endpoint empty port", gcp(`{"type":"service_account","token_uri":"http://floci-gcp:/token"}`, "BERITE_GCP_ENDPOINT_URL", "http://floci-gcp:"), nil, true},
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
	if !slices.Contains(a.Args, "codepipeline_project_repo_private") || !slices.Contains(a.Args, "ec2_elastic_ip_shodan") {
		t.Errorf("aws excluded checks %v", a.Args)
	}
	if !slices.Equal(a.Env, []string{"AWS_ACCESS_KEY_ID=" + id, "AWS_SECRET_ACCESS_KEY=" + secret, "AWS_SESSION_TOKEN=tok3n-value", "AWS_ENDPOINT_URL=http://floci:4566"}) ||
		!slices.Contains(a.Args, "arn:aws:iam::123456789012:role/berite-audit") || !slices.Equal(a.Hosts, []string{"floci:4566"}) {
		t.Errorf("aws %+v", a)
	}
	got, _ = ParseClouds(env("BERITE_GCP_CREDENTIALS_FILE", gcpKey))
	if m := got["gcp"].Mounts; len(m) != 1 || !m[0].ReadOnly || m[0].Source != gcpKey || got["gcp"].Direct {
		t.Errorf("gcp mounts %+v", m)
	}
	// Azure and GCP: their Shodan checks never run either (no key; shodan.io is not on any allow-list)
	if !slices.Contains(got["gcp"].Args, "compute_public_address_shodan") {
		t.Errorf("gcp excluded checks %v", got["gcp"].Args)
	}
	if got, _ := ParseClouds(az()); !slices.Contains(got["azure"].Args, "network_public_ip_shodan") {
		t.Errorf("azure excluded checks %v", got["azure"].Args)
	}
	// emulators: one host each, reached without cloud-proxy; Azure's CA only with its endpoint, mounted read-only
	got, _ = ParseClouds(env("BERITE_GCP_CREDENTIALS_FILE", emuKey, "BERITE_GCP_ENDPOINT_URL", "http://floci-gcp:4588/"))
	if g := got["gcp"]; !slices.Equal(g.Env, []string{"BERITE_GCP_ENDPOINT_URL=http://floci-gcp:4588"}) || !slices.Equal(g.Hosts, []string{"floci-gcp:4588"}) || !g.Direct {
		t.Errorf("gcp emulator %+v", g)
	}
	got, _ = ParseClouds(az("BERITE_AZURE_ENDPOINT_URL", "https://floci-az:4577/", "BERITE_AZURE_CA_FILE", ca))
	if a := got["azure"]; !slices.Equal(a.Env[3:], []string{"BERITE_AZURE_ENDPOINT_URL=https://floci-az:4577", "AZURE_AUTHORITY_HOST=https://floci-az:4577",
		"REQUESTS_CA_BUNDLE=/creds/azure-ca.pem", "SSL_CERT_FILE=/creds/azure-ca.pem"}) || !slices.Equal(a.Hosts, []string{"floci-az:4577"}) || !a.Direct ||
		len(a.Mounts) != 1 || a.Mounts[0].Source != ca || a.Mounts[0].Target != "/creds/azure-ca.pem" || !a.Mounts[0].ReadOnly {
		t.Errorf("azure emulator %+v", a)
	}
	got, _ = ParseClouds(az())
	if a := got["azure"]; len(a.Env) != 3 || len(a.Mounts) != 0 || a.Direct {
		t.Errorf("azure %+v", a)
	}
}

// TestSecretsOut: every credential value is replaced in a message, the endpoint is kept (it explains the failure).
func TestSecretsOut(t *testing.T) {
	c := &CloudAccount{Env: []string{"AWS_ACCESS_KEY_ID=AKIAEXAMPLEKEYID0001", "AWS_SECRET_ACCESS_KEY=s3cr3t/Example+Value", "AWS_ENDPOINT_URL=http://floci:4566"}}
	got := secretsOut("prowler exited 1: key AKIAEXAMPLEKEYID0001 secret s3cr3t/Example+Value at http://floci:4566", c)
	if strings.Contains(got, "AKIAEXAMPLE") || strings.Contains(got, "s3cr3t") || !strings.Contains(got, "http://floci:4566") {
		t.Errorf("%s", got)
	}
	// Azure via an emulator: the secret and ids go, the endpoint and the CA path stay
	secret := randHex(16)
	c = &CloudAccount{Env: []string{"AZURE_TENANT_ID=t-" + randHex(4), "AZURE_CLIENT_ID=c-" + randHex(4), "AZURE_CLIENT_SECRET=" + secret,
		"BERITE_AZURE_ENDPOINT_URL=https://floci-az:4577", "AZURE_AUTHORITY_HOST=https://floci-az:4577", "SSL_CERT_FILE=/creds/azure-ca.pem"}}
	msg := "ClientAuthenticationError: " + strings.Join(c.Env, " ")
	if got := secretsOut(msg, c); strings.Contains(got, secret) || strings.Contains(got, c.Env[0][len("AZURE_TENANT_ID="):]) ||
		strings.Count(got, "https://floci-az:4577") != 2 || !strings.Contains(got, "/creds/azure-ca.pem") {
		t.Errorf("%s", got)
	}
}

// TestOutbound: the list follows the config in each on/off combination: dbupdate's hosts always, Git hosts only
// with a token, cloud hosts only for configured providers (from ParseClouds), DAST targets marked internal.
func TestOutbound(t *testing.T) {
	gh, gl, _, _ := NewGitHosts(envOf("BERITE_GITLAB_URL", "https://gitlab.example.com"))
	aws, _ := ParseClouds(func(k string) string {
		return map[string]string{"BERITE_AWS_ACCESS_KEY_ID": "a", "BERITE_AWS_SECRET_ACCESS_KEY": "b"}[k]
	})
	floci, _ := ParseClouds(func(k string) string {
		return map[string]string{"BERITE_AWS_ACCESS_KEY_ID": "a", "BERITE_AWS_SECRET_ACCESS_KEY": "b", "BERITE_AWS_ENDPOINT_URL": "http://floci:4566"}[k]
	})
	azure, _ := ParseClouds(func(k string) string {
		return map[string]string{"BERITE_AZURE_TENANT_ID": "t", "BERITE_AZURE_CLIENT_ID": "c", "BERITE_AZURE_CLIENT_SECRET": "s"}[k]
	})
	flociAz, _ := ParseClouds(func(k string) string {
		return map[string]string{"BERITE_AZURE_TENANT_ID": "t", "BERITE_AZURE_CLIENT_ID": "c", "BERITE_AZURE_CLIENT_SECRET": "s",
			"BERITE_AZURE_ENDPOINT_URL": "https://floci-az:4577"}[k]
	})
	gcpKey := gcpKeyFile(t, flociKey)
	flociGCP, _ := ParseClouds(func(k string) string {
		return map[string]string{"BERITE_GCP_CREDENTIALS_FILE": gcpKey, "BERITE_GCP_ENDPOINT_URL": "http://floci-gcp:4588"}[k]
	})
	ociKey, _ := ociKeyFile(t)
	ociVars := map[string]string{"BERITE_OCI_TENANCY_ID": ociTenancy, "BERITE_OCI_USER_ID": "ocid1.user.oc1..a", "BERITE_OCI_KEY_FILE": ociKey, "BERITE_OCI_REGION": "us-ashburn-1"}
	oci, _ := ParseClouds(func(k string) string { return ociVars[k] })
	flociOCI, _ := ParseClouds(func(k string) string {
		return cmp.Or(ociVars[k], map[string]string{"BERITE_OCI_ENDPOINT_URL": "https://floci-oci:4599"}[k])
	})
	hosts := func(c map[string]*CloudAccount) map[string][]string { // what ReportClouds stores and Outbound reads back
		m := map[string][]string{}
		for p, a := range c {
			m[p] = a.Hosts
		}
		return m
	}
	pub := []string{"github.com", "gitlab.example.com"} // the clone hosts: public clones need no token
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
		{"azure via emulator", nil, hosts(flociAz), nil, append(pub, "floci-az:4577")},
		{"gcp via emulator", nil, hosts(flociGCP), nil, append(pub, "floci-gcp:4588")},
		{"oci", nil, hosts(oci), nil, append(pub, "*.oraclecloud.com")},
		{"oci via emulator", nil, hosts(flociOCI), nil, append(pub, "floci-oci:4599")},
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
