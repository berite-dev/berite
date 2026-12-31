package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// cloudDBService is a dbService for the cloud lifecycle tests: every cloud scan, finding, job and provider row is
// deleted before and after.
func cloudDBService(t *testing.T) (*Service, context.Context) {
	t.Helper()
	s, ctx := dbService(t, t.TempDir())
	clean := func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE kind = 'cloud'")
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE cloud IS NOT NULL)")
		s.Pool.Exec(c, "DELETE FROM scan WHERE cloud IS NOT NULL")
		s.Pool.Exec(c, "DELETE FROM cloud_provider")
	}
	clean()
	t.Cleanup(clean)
	return s, ctx
}

// prowlerResult is one JSON-OCSF result as Prowler 5.47.0 writes it (the fields parseProwler reads).
func prowlerResult(status, check, service, account, resource string) string {
	return fmt.Sprintf(`{"status_code":%q,"status":"New","severity":"High","status_detail":"%s fails %s","metadata":{"event_code":%q},
		"finding_info":{"title":"Ensure %s"},"resources":[{"uid":%q,"region":"r1","group":{"name":%q}}],"cloud":{"account":{"uid":%q},"region":"r1"}}`,
		status, resource, check, check, check, resource, service, account)
}

// cloudScan runs the part of a cloud scan after Prowler (cloudResults) on a report + log written here, as the worker
// would find them in scans/<id>/prowler, and returns the scan as GET /v1/scans/{id} shows it.
func cloudScan(t *testing.T, ctx context.Context, s *Service, provider string, results []string, log string) scanRow {
	t.Helper()
	id, err := cloudRun(t, ctx, s, provider, results, log)
	if err != nil {
		t.Fatalf("scan %d: %v", id, err)
	}
	var sc scanRow
	json.Unmarshal(call(t, s.Get, "/v1/scans/"+strconv.FormatInt(id, 10), "id", strconv.FormatInt(id, 10)).Body.Bytes(), &sc)
	return sc
}

// cloudRun is cloudScan's new scan and cloudResults call: its id and error.
func cloudRun(t *testing.T, ctx context.Context, s *Service, provider string, results []string, log string) (int64, error) {
	t.Helper()
	var id int64
	if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, cloud, status) VALUES ($1, 'prowler', $1, 'running') RETURNING id", provider).Scan(&id); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(id, 10), "prowler")
	os.MkdirAll(out, 0o700)
	os.WriteFile(filepath.Join(out, "prowler.ocsf.json"), []byte("["+strings.Join(results, ",")+"]"), 0o600)
	os.WriteFile(filepath.Join(out, "prowler.log"), []byte(log), 0o600)
	return id, s.cloudResults(ctx, id, provider, out)
}

// TestCloudLifecycle: per provider, a service whose Prowler errors carry quotes and
// newlines (AWS ResponseParserError, GCP HttpError, Azure HttpResponseError) keeps its findings
// open with a gap; a log that isn't whole records keeps every finding open with a blind gap per service; a clean log
// with the checks passing fixes them (the control). A scan of account B neither sees nor fixes account A's findings.
// SARIF: Prowler's failure text, the resource as logical location.
func TestCloudLifecycle(t *testing.T) {
	s, ctx := cloudDBService(t)
	malformed, err := os.ReadFile(filepath.Join("testdata", "prowler", "aws-malformed.log"))
	if err != nil {
		t.Fatal(err)
	}
	status := func(provider, account, check string) (st string, last int64) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, "SELECT status, last_seen_scan_id FROM finding WHERE asset = $1 AND account = $2 AND rule_id = $3",
			provider, account, check).Scan(&st, &last); err != nil {
			t.Fatalf("%s %s %s: %v", provider, account, check, err)
		}
		return st, last
	}
	gaps := func(sc scanRow) map[string]string { // service → reason
		var gs []coverageGap
		json.Unmarshal(sc.CoverageGaps, &gs)
		m := map[string]string{}
		for _, g := range gs {
			m[g.Service] = g.Reason
		}
		return m
	}
	results := func(sc scanRow) (n cloudCounts) {
		json.Unmarshal(sc.CloudResults, &n)
		return n
	}
	for _, c := range []struct {
		provider, x, xService, y, yService, errLog string
	}{
		{"aws", "ec2_securitygroup_not_used", "ec2", "s3_bucket_public_access", "s3", string(malformed)},
		{"gcp", "compute_firewall_rdp_access_from_the_internet_allowed", "compute", "iam_sa_no_administrative_privileges", "iam", gcpDenied},
		{"azure", "storage_blob_public_access_level_is_disabled", "storage", "keyvault_rbac_enabled", "keyvault", azureDenied},
	} {
		p := c.provider
		res := func(st, check, svc, account string) string {
			return prowlerResult(st, check, svc, account, "res-"+account+"-"+check)
		}
		sc1 := cloudScan(t, ctx, s, p, []string{res("FAIL", c.x, c.xService, "A"), res("FAIL", c.y, c.yService, "A")}, "")
		if sc1.Status != "done" || *sc1.NewFindings != 2 {
			t.Fatalf("%s scan 1: %+v", p, sc1)
		}
		if p == "aws" { // the SARIF result says what failed and where
			b, _ := os.ReadFile(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(sc1.ID, 10), "findings.sarif"))
			var log struct {
				Runs []struct {
					Results []struct {
						RuleID    string
						Message   struct{ Text string }
						Locations []struct {
							LogicalLocations []struct{ FullyQualifiedName, Kind string }
						}
					}
				}
			}
			json.Unmarshal(b, &log)
			r := log.Runs[0].Results
			if len(r) != 2 || r[0].Message.Text != "res-A-"+r[0].RuleID+" fails "+r[0].RuleID || len(r[0].Locations) != 1 ||
				r[0].Locations[0].LogicalLocations[0] != (struct{ FullyQualifiedName, Kind string }{"res-A-" + r[0].RuleID, "resource"}) {
				t.Errorf("sarif %s", b)
			}
		}

		// account B's scan touches only B
		scB := cloudScan(t, ctx, s, p, []string{res("FAIL", c.x, c.xService, "B")}, "")
		if *scB.FixedFindings != 0 || *scB.Findings != 1 {
			t.Errorf("%s account B: %+v", p, scB)
		}
		for _, check := range []string{c.x, c.y} {
			if st, last := status(p, "A", check); st != "open" || last != sc1.ID {
				t.Errorf("%s account B's scan: A %s %s last seen %d, want open, %d", p, check, st, last, sc1.ID)
			}
		}

		// x's service errored with quotes/newlines in the message and reported nothing: x stays open. Another check of
		// that service passed: it may rest on the failed call, so it counts as to check by hand, not as passed.
		sc2 := cloudScan(t, ctx, s, p, []string{res("FAIL", c.y, c.yService, "A"), res("PASS", c.xService+"_other_check", c.xService, "A")}, c.errLog)
		if st, _ := status(p, "A", c.x); *sc2.FixedFindings != 0 || st != "open" || gaps(sc2)[c.xService] == "" || gaps(sc2)[c.xService] == cloudBlind {
			t.Errorf("%s service error: fixed %d, %s %s, gaps %v", p, *sc2.FixedFindings, c.x, st, gaps(sc2))
		}
		if n := results(sc2); n != (cloudCounts{Fail: 1, Manual: 1}) {
			t.Errorf("%s service error: results %+v, want 1 failed, 1 to check by hand", p, n)
		}

		// a log that isn't whole records: blind, every service of the account stays open (y passes, still not fixed)
		sc3 := cloudScan(t, ctx, s, p, []string{res("PASS", c.y, c.yService, "A")}, "garbage\n"+c.errLog)
		g := gaps(sc3)
		if *sc3.FixedFindings != 0 || g[c.xService] != cloudBlind || g[c.yService] != cloudBlind || results(sc3) != (cloudCounts{Manual: 1}) {
			t.Errorf("%s blind log: fixed %d, gaps %v, results %+v", p, *sc3.FixedFindings, g, results(sc3))
		}
		for _, check := range []string{c.x, c.y} {
			if st, last := status(p, "A", check); st != "open" || last != sc3.ID {
				t.Errorf("%s blind log: %s %s last seen %d, want open, %d", p, check, st, last, sc3.ID)
			}
		}

		// control: a clean log and both checks passing fix both, and only A's
		sc4 := cloudScan(t, ctx, s, p, []string{res("PASS", c.x, c.xService, "A"), res("PASS", c.y, c.yService, "A")}, "")
		if st, _ := status(p, "B", c.x); *sc4.FixedFindings != 2 || st != "open" || results(sc4) != (cloudCounts{Pass: 2}) {
			t.Errorf("%s control: fixed %d, B's %s, results %+v", p, *sc4.FixedFindings, st, results(sc4))
		}
	}
}

// TestCloudErrorPerAccount: one Azure scan covers two subscriptions (the recorded floci report, its subscription's
// SSH result copied to the second one). When the second gets AuthorizationFailed on the network service while the
// first ran the same check in the same region, the second's open finding stays open and only the first's closes.
func TestCloudErrorPerAccount(t *testing.T) {
	s, ctx := cloudDBService(t)
	b, err := os.ReadFile(filepath.Join("testdata", "prowler", "azure-floci.ocsf.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recs []json.RawMessage
	if err := json.Unmarshal(b, &recs); err != nil {
		t.Fatal(err)
	}
	const sub1, sub2, check = "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002", "network_ssh_internet_access_restricted"
	entra, ssh := string(recs[0]), string(recs[3]) // entra: a MANUAL result of sub2; ssh: sub1's FAIL in westeurope
	if !strings.Contains(entra, sub2) || !strings.Contains(ssh, check) || !strings.Contains(ssh, `"status_code": "FAIL"`) {
		t.Fatal("fixture changed")
	}
	ssh2 := strings.ReplaceAll(ssh, sub1, sub2)
	sc1 := cloudScan(t, ctx, s, "azure", []string{ssh, ssh2}, "")
	if sc1.Status != "done" || *sc1.NewFindings != 2 {
		t.Fatalf("scan 1: %+v", sc1)
	}
	// sub1's NSG passes now; sub2's network service can't be read, so Prowler reports nothing for it
	denied := logRec("ERROR", "network_service", "Subscription ID: "+sub2+" -- HttpResponseError[45]: (AuthorizationFailed) The client 'abc' does not have authorization to perform action 'Microsoft.Network/networkSecurityGroups/read'.\\nCode: AuthorizationFailed")
	sc2 := cloudScan(t, ctx, s, "azure", []string{entra, strings.Replace(ssh, `"status_code": "FAIL"`, `"status_code": "PASS"`, 1)}, denied)
	for acct, want := range map[string]string{sub1: "fixed", sub2: "open"} {
		var st string
		if err := s.Pool.QueryRow(ctx, "SELECT status FROM finding WHERE asset = 'azure' AND account = $1 AND rule_id = $2", acct, check).Scan(&st); err != nil {
			t.Fatal(err)
		}
		if st != want {
			t.Errorf("account %s: %s, want %s (scan 2 fixed %d)", acct[len(acct)-1:], st, want, *sc2.FixedFindings)
		}
	}
}

// TestCloudOCICompartmentError: an OCI account is the whole tenancy, but a policy can deny one compartment. When
// compartment b's network calls answer 404 NotAuthorizedOrNotFound while the NSG check runs on compartment a in the
// same region, b's open finding stays open with a denied gap; the control (clean log, a passes, b gone) fixes both.
func TestCloudOCICompartmentError(t *testing.T) {
	s, ctx := cloudDBService(t)
	const check = "network_security_group_ingress_from_internet_to_ssh_port"
	res := func(st, nsg string) string { return prowlerResult(st, check, "network", ociTenancy, nsg) }
	status := func(nsg string) (st string) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, "SELECT status FROM finding WHERE asset = 'oci' AND resource = $1", nsg).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if sc := cloudScan(t, ctx, s, "oci", []string{res("FAIL", "nsg-a"), res("FAIL", "nsg-b")}, ""); *sc.NewFindings != 2 {
		t.Fatalf("scan 1: %+v", sc)
	}
	denied := logRec("ERROR", "network_service", "r1 -- ServiceError[180]: {'target_service': 'virtual_network', 'status': 404, 'code': 'NotAuthorizedOrNotFound', "+
		"'opc-request-id': 'x', 'message': 'Authorization failed or requested resource not found', 'operation_name': 'list_network_security_groups', "+
		"'timestamp': '2026-12-08T13:24:05.153771+00:00'}")
	sc2 := cloudScan(t, ctx, s, "oci", []string{res("FAIL", "nsg-a"), prowlerResult("PASS", "network_other_check", "network", ociTenancy, "x")}, denied)
	var gaps []coverageGap
	json.Unmarshal(sc2.CoverageGaps, &gaps)
	var n cloudCounts
	json.Unmarshal(sc2.CloudResults, &n)
	if st := status("nsg-b"); *sc2.FixedFindings != 0 || st != "open" || len(gaps) != 1 || gaps[0].Service != "network" || gaps[0].Reason != cloudDenied ||
		n != (cloudCounts{Fail: 1, Manual: 1}) {
		t.Errorf("compartment b denied: fixed %d, nsg-b %s, gaps %+v, results %+v", *sc2.FixedFindings, st, gaps, n)
	}
	if sc3 := cloudScan(t, ctx, s, "oci", []string{res("PASS", "nsg-a")}, ""); *sc3.FixedFindings != 2 {
		t.Errorf("control: %+v", sc3)
	}
}

// TestCloudOCICloudGuardError: when Cloud Guard's configuration can't be read, Prowler drops the events check's
// reporting-region filter, so a rule in another region PASSes it; the tenancy's open FAIL stays open.
func TestCloudOCICloudGuardError(t *testing.T) {
	s, ctx := cloudDBService(t)
	const check = "events_rule_cloudguard_problems"
	cloudScan(t, ctx, s, "oci", []string{prowlerResult("FAIL", check, "events", ociTenancy, ociTenancy)}, "")
	cgErr := logRec("ERROR", "cloudguard_service", "CloudGuard - Cloud Guard not configured: ServiceError[32]: {'target_service': 'cloud_guard', "+
		"'status': 404, 'code': 'NotAuthorizedOrNotFound', 'opc-request-id': 'x', 'message': 'Authorization failed or requested resource not found', "+
		"'operation_name': 'get_configuration'}")
	pass := strings.ReplaceAll(prowlerResult("PASS", check, "events", ociTenancy, "ocid1.eventrule.oc1.r2.x"), `"r1"`, `"r2"`)
	sc2 := cloudScan(t, ctx, s, "oci", []string{pass}, cgErr)
	var st string
	if err := s.Pool.QueryRow(ctx, "SELECT status FROM finding WHERE asset = 'oci' AND rule_id = $1 AND resource = $2", check, ociTenancy).Scan(&st); err != nil ||
		st != "open" || *sc2.FixedFindings != 0 {
		t.Errorf("tenancy FAIL %s, fixed %d: %v", st, *sc2.FixedFindings, err)
	}
}

// TestCloudOCIOtherTenancy: a report with a result (PASS or FAIL) of a tenancy other than the configured one fails the
// scan and writes nothing, so the other tenancy's open finding stays as it was.
func TestCloudOCIOtherTenancy(t *testing.T) {
	s, ctx := cloudDBService(t)
	const a, b, check = "ocid1.tenancy.oc1..aaaa", "ocid1.tenancy.oc1..bbbb", "objectstorage_bucket_not_publicly_accessible"
	res := func(st, tenancy string) string {
		return prowlerResult(st, check, "objectstorage", tenancy, "ns/"+tenancy)
	}
	s.Clouds = map[string]*CloudAccount{"oci": {Account: b}}
	sc1 := cloudScan(t, ctx, s, "oci", []string{res("FAIL", b)}, "")
	s.Clouds["oci"].Account = a
	for _, results := range [][]string{{res("FAIL", a), res("PASS", b)}, {res("PASS", a), res("FAIL", b)}} {
		id, err := cloudRun(t, ctx, s, "oci", results, "")
		if ce := (*classErr)(nil); !errors.As(err, &ce) || ce.class != "scanner_failed" || !strings.Contains(err.Error(), "another tenancy") {
			t.Errorf("scan %d: %v", id, err)
		}
	}
	var n int
	var st string
	var last int64
	s.Pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = 'oci' AND account = $1", a).Scan(&n)
	if err := s.Pool.QueryRow(ctx, "SELECT status, last_seen_scan_id FROM finding WHERE asset = 'oci' AND account = $1", b).Scan(&st, &last); err != nil ||
		st != "open" || last != sc1.ID || n != 0 {
		t.Errorf("B's finding %s last seen %d (want open, %d), %d findings of A: %v", st, last, sc1.ID, n, err)
	}
}

// TestCloudScanLimit: 10 concurrent POSTs queue one scan (the rest get its id); while it is queued or running
// every POST answers it; within BERITE_CLOUD_MIN_INTERVAL of a done scan → 429 + Retry-After; after it → a new scan.
func TestCloudScanLimit(t *testing.T) {
	s, ctx := cloudDBService(t)
	var err error
	if s.Clouds, err = ParseClouds(func(k string) string {
		return map[string]string{"BERITE_AWS_ACCESS_KEY_ID": "a", "BERITE_AWS_SECRET_ACCESS_KEY": "b"}[k]
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportClouds(ctx); err != nil {
		t.Fatal(err)
	}
	s.CloudMinInterval = time.Hour
	var wg sync.WaitGroup
	codes, ids := make([]int, 10), make([]int64, 10)
	for i := range 10 {
		wg.Go(func() { codes[i], ids[i] = create(t, s, `{"cloud": "aws"}`) })
	}
	wg.Wait()
	var queued int
	s.Pool.QueryRow(ctx, "SELECT count(*) FROM scan WHERE cloud = 'aws'").Scan(&queued)
	for i := range 10 {
		if codes[i] != http.StatusAccepted || ids[i] != ids[0] {
			t.Errorf("POST %d: %d id %d, want 202 id %d", i, codes[i], ids[i], ids[0])
		}
	}
	if queued != 1 {
		t.Fatalf("%d scans queued, want 1", queued)
	}
	s.Pool.Exec(ctx, "UPDATE scan SET status = 'running' WHERE id = $1", ids[0])
	if c, id := create(t, s, `{"cloud": "aws"}`); c != http.StatusAccepted || id != ids[0] {
		t.Errorf("while running: %d %d", c, id)
	}
	s.Pool.Exec(ctx, "UPDATE scan SET status = 'done', finished_at = now() WHERE id = $1", ids[0])
	r := asAdmin(httptest.NewRequest("POST", "/v1/scans", strings.NewReader(`{"cloud": "aws"}`)))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Create(w, r)
	if ra, _ := strconv.Atoi(w.Header().Get("Retry-After")); w.Code != http.StatusTooManyRequests || ra < 3500 || ra > 3601 ||
		!strings.Contains(w.Body.String(), `"an AWS scan finished less than 1h0m0s ago (BERITE_CLOUD_MIN_INTERVAL): try again in `) {
		t.Errorf("within the interval: %d Retry-After %q %s", w.Code, w.Header().Get("Retry-After"), w.Body)
	}
	// "a GCP scan": the article follows the name as read
	s.Clouds["gcp"] = &CloudAccount{Hosts: []string{"*.googleapis.com"}}
	if err := s.ReportClouds(ctx); err != nil {
		t.Fatal(err)
	}
	_, gid := create(t, s, `{"cloud": "gcp"}`)
	s.Pool.Exec(ctx, "UPDATE scan SET status = 'done', finished_at = now() WHERE id = $1", gid)
	w = httptest.NewRecorder()
	r = asAdmin(httptest.NewRequest("POST", "/v1/scans", strings.NewReader(`{"cloud": "gcp"}`)))
	r.Header.Set("Content-Type", "application/json")
	s.Create(w, r)
	if !strings.Contains(w.Body.String(), `"a GCP scan finished less than`) {
		t.Errorf("gcp within the interval: %d %s", w.Code, w.Body)
	}
	s.Pool.Exec(ctx, "UPDATE scan SET finished_at = now() - interval '61 minutes' WHERE id = $1", ids[0])
	if c, id := create(t, s, `{"cloud": "aws"}`); c != http.StatusAccepted || id == ids[0] {
		t.Errorf("after the interval: %d %d", c, id)
	}
}

// TestCloudErrorPerResource: three buckets of one account. When the s3 service can't read bucket a's ACL in its region
// (AccessDenied) and Prowler still passes a there (an unread ACL is an empty list), a's open finding stays open, and
// so does b's (no result). Bucket c in another region passes and is fixed. Without a region in the error, it covers
// every region. On OCI a check that errored still keeps every open finding open (TestCloudOCICompartmentError).
func TestCloudErrorPerResource(t *testing.T) {
	s, ctx := cloudDBService(t)
	const check = "s3_bucket_public_list_acl"
	res := func(st, bucket, region string) string {
		return strings.ReplaceAll(prowlerResult(st, check, "s3", "A", "arn:aws:s3:::"+bucket), `"r1"`, `"`+region+`"`)
	}
	status := func(bucket string) (st string) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, "SELECT status FROM finding WHERE asset = 'aws' AND resource = $1", "arn:aws:s3:::"+bucket).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	first := []string{res("FAIL", "bucket-a", "eu-west-1"), res("FAIL", "bucket-b", "eu-west-1"), res("FAIL", "bucket-c", "us-east-1")}
	if sc := cloudScan(t, ctx, s, "aws", first, ""); *sc.NewFindings != 3 {
		t.Fatalf("scan 1: %+v", sc)
	}
	denied := logRec("ERROR", "s3_service", "eu-west-1 -- ClientError[269]: An error occurred (AccessDenied) when calling the GetBucketAcl operation: Access Denied")
	sc2 := cloudScan(t, ctx, s, "aws", []string{res("PASS", "bucket-a", "eu-west-1"), res("PASS", "bucket-c", "us-east-1")}, denied)
	for bucket, want := range map[string]string{"bucket-a": "open", "bucket-b": "open", "bucket-c": "fixed"} {
		if st := status(bucket); st != want {
			t.Errorf("%s: %s, want %s (scan 2 fixed %d)", bucket, st, want, *sc2.FixedFindings)
		}
	}
	cloudScan(t, ctx, s, "aws", first, "")
	noRegion := logRec("ERROR", "s3_service", "ClientError[269]: An error occurred (AccessDenied) when calling the GetBucketAcl operation: Access Denied")
	cloudScan(t, ctx, s, "aws", []string{res("PASS", "bucket-c", "us-east-1")}, noRegion)
	if st := status("bucket-c"); st != "open" {
		t.Errorf("an error without a region: bucket-c %s, want open", st)
	}
}
