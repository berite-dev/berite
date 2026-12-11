package scan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Floci's Azure, GCP and OCI emulators (MIT, floci-io/floci-az, floci-gcp, floci-oci) the cloud E2E scans; pulled once by
// hand (`docker pull floci/floci-az@sha256:40f1…`, `…floci-gcp@sha256:a594…`, `…floci-oci@sha256:1f29…`), never by the test. The tests never
// talk to real Azure, GCP or OCI.
const (
	flociAzImage  = "floci/floci-az@sha256:40f1bbf1ef13569c6eacb47e565bf4cd28785ca833208dcc074910e13aec64ea"  // 0.17.0
	flociGCPImage = "floci/floci-gcp@sha256:a59403d43d524b1a08282d67d541a6d37bf7868cbd9d1311caa0d2983adf6f46" // 0.13.0
	flociOCIImage = "floci/floci-oci@sha256:1f2905df3e1ee41e7c629006ea3a44be4ca952e853d14e72e5c207423c341619" // 0.8.0
)

// emulator starts image as name on network under alias (removed afterwards) and returns its base URL from the
// host (the host sits on the bridge) once GET health answers 200.
func emulator(t *testing.T, ctx context.Context, network, name, image, alias, port, health string, env ...string) string {
	t.Helper()
	var ct struct{ Id string }
	dockerAPI(t, ctx, "POST", "/containers/create?name="+name, map[string]any{"Image": image, "Env": env, "Labels": map[string]string{"io.berite.test": "1"},
		"HostConfig":       map[string]any{"NetworkMode": network},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{network: map[string]any{"Aliases": []string{alias}}}}}, &ct)
	t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/containers/"+ct.Id+"?force=1&v=1", nil, nil) })
	dockerAPI(t, ctx, "POST", "/containers/"+ct.Id+"/start", nil, nil)
	var info struct {
		NetworkSettings struct {
			Networks map[string]struct{ IPAddress string }
		}
	}
	dockerAPI(t, ctx, "GET", "/containers/"+ct.Id+"/json", nil, &info)
	base := "http://" + info.NetworkSettings.Networks[network].IPAddress + ":" + port
	for start := time.Now(); ; time.Sleep(time.Second) {
		if resp, err := http.Get(base + health); err == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			return base
		} else if time.Since(start) > time.Minute {
			t.Fatalf("%s not ready: %v", image, err)
		}
	}
}

// emuCall is one seeding call to an emulator (they take unauthenticated calls); a non-2xx answer fails the test.
func emuCall(t *testing.T, ctx context.Context, method, url, body string) []byte {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("%s %s: %s %.300s", method, url, resp.Status, b)
	}
	return b
}

// cloudE2E is a cloud scan test's harness: s scans provider with clouds on network; logs gets the service's log.
type cloudE2E struct {
	t        *testing.T
	ctx      context.Context
	s        *Service
	provider string
	logs     bytes.Buffer
}

func newCloudE2E(t *testing.T, ctx context.Context, s *Service, provider string, clouds map[string]*CloudAccount, network string) *cloudE2E {
	c := &cloudE2E{t: t, ctx: ctx, s: s, provider: provider}
	// a proxy that can't exist: an endpoint override must reach the emulator directly, never through cloud-proxy
	s.Clouds, s.CloudNetwork, s.CloudProxy = clouds, network, "http://cloud-proxy.invalid:3128"
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&c.logs, nil)))
	t.Cleanup(func() {
		slog.SetDefault(old)
		bg := context.Background()
		s.Pool.Exec(bg, "DELETE FROM finding WHERE asset = $1", provider)
		s.Pool.Exec(bg, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE cloud IS NOT NULL)")
		s.Pool.Exec(bg, "DELETE FROM scan WHERE cloud IS NOT NULL")
		s.Pool.Exec(bg, "DELETE FROM cloud_provider")
	})
	s.Pool.Exec(ctx, "DELETE FROM cloud_provider")
	if err := s.ReportClouds(ctx); err != nil {
		t.Fatal(err)
	}
	return c
}

// scan runs one cloud scan through the API's create and the worker's RunJob and returns it as GET /v1/scans/{id}
// shows it, with its results and gaps.
func (c *cloudE2E) scan() (scanRow, cloudCounts, []coverageGap, error) {
	c.t.Helper()
	code, id := create(c.t, c.s, `{"cloud": "`+c.provider+`"}`)
	if code != http.StatusAccepted {
		c.t.Fatalf("create: %d", code)
	}
	c.s.Pool.Exec(c.ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(id, 10)) // run here, not by a worker
	start := time.Now()
	err := c.s.RunJob(c.ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id))
	if err != nil {
		c.logs.WriteString(err.Error()) // the queue logs it in production
	}
	var sc scanRow
	json.Unmarshal(call(c.t, c.s.Get, "/v1/scans/"+strconv.FormatInt(id, 10), "id", strconv.FormatInt(id, 10)).Body.Bytes(), &sc)
	var res cloudCounts
	json.Unmarshal(sc.CloudResults, &res)
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	c.t.Logf("%s scan %d: %s in %s, results %+v, %d gaps", c.provider, id, sc.Status, time.Since(start).Round(time.Millisecond), res, len(gaps))
	return sc, res, gaps, err
}

// findings lists the provider's cloud findings of every status.
func (c *cloudE2E) findings() []findingRow {
	var list struct{ Findings []findingRow }
	json.Unmarshal(call(c.t, c.s.Findings, "/v1/findings?limit=1000&kind=cloud&status=all").Body.Bytes(), &list)
	return slices.DeleteFunc(list.Findings, func(f findingRow) bool { return f.Asset != c.provider })
}

// find is the finding of check on resource, or nil.
func find(fs []findingRow, check, resource string) *findingRow {
	for i := range fs {
		if fs[i].RuleID == check && fs[i].Resource != nil && *fs[i].Resource == resource {
			return &fs[i]
		}
	}
	return nil
}

// openFPs are the fingerprints of the open findings, sorted.
func openFPs(fs []findingRow) []string {
	var out []string
	for _, f := range fs {
		if f.Status == "open" && f.FP != nil {
			out = append(out, *f.FP)
		}
	}
	slices.Sort(out)
	return out
}

// noLeak fails if any secret shows in the API answers, every DB row Berite wrote, scan's SARIF file or the log;
// want must show (proof the dump holds the scan).
func (c *cloudE2E) noLeak(scanID int64, want string, secrets ...string) {
	c.t.Helper()
	var dump strings.Builder
	for _, q := range []string{"SELECT row_to_json(x)::text FROM scan x", "SELECT row_to_json(x)::text FROM finding x",
		"SELECT row_to_json(x)::text FROM finding_source x", "SELECT row_to_json(x)::text FROM job x", "SELECT row_to_json(x)::text FROM cloud_provider x"} {
		rows, err := c.s.Pool.Query(c.ctx, q)
		if err != nil {
			c.t.Fatal(err)
		}
		for rows.Next() {
			var v string
			rows.Scan(&v)
			dump.WriteString(v + "\n")
		}
		rows.Close()
	}
	dump.WriteString(call(c.t, c.s.List, "/v1/scans").Body.String())
	dump.WriteString(call(c.t, c.s.Findings, "/v1/findings?limit=1000&status=all").Body.String())
	dump.WriteString(call(c.t, c.s.Outbound, "/v1/outbound").Body.String())
	sarif, _ := os.ReadFile(filepath.Join(c.s.BlobDir, "scans", strconv.FormatInt(scanID, 10), "findings.sarif"))
	dump.Write(sarif)
	dump.WriteString(c.logs.String())
	if len(sarif) == 0 || !strings.Contains(dump.String(), want) {
		c.t.Fatalf("nothing to search: %d bytes of SARIF", len(sarif))
	}
	for _, v := range secrets {
		if strings.Contains(dump.String(), v) {
			c.t.Errorf("credential %.6s… leaked", v)
		}
	}
	if _, err := os.Stat(filepath.Join(c.s.BlobDir, "scans", strconv.FormatInt(scanID, 10), "prowler")); err == nil {
		c.t.Error("Prowler's output dir left behind")
	}
}

// down points the Env keys at url, where nothing listens (a stopped emulator): the scan fails cloud_unreachable and
// no finding changes.
func (c *cloudE2E) down(url string, keys ...string) {
	c.t.Helper()
	before := openFPs(c.findings())
	a := c.s.Clouds[c.provider]
	for i, e := range a.Env {
		if k, _, _ := strings.Cut(e, "="); slices.Contains(keys, k) {
			a.Env[i] = k + "=" + url
		}
	}
	sc, _, _, err := c.scan()
	if err == nil || sc.Status != "failed" || sc.Error == nil || *sc.Error != "cloud_unreachable" {
		c.t.Errorf("emulator down: %v %+v", err, sc)
	}
	if after := openFPs(c.findings()); !slices.Equal(after, before) {
		c.t.Errorf("open after a failed scan: %v, want %v", after, before)
	}
}

// outbound is what GET /v1/outbound lists for the provider.
func (c *cloudE2E) outbound() []string {
	var out struct{ Destinations []destination }
	json.Unmarshal(call(c.t, c.s.Outbound, "/v1/outbound").Body.Bytes(), &out)
	var hosts []string
	for _, d := range out.Destinations {
		if strings.HasSuffix(d.Feature, "cloud scans (Prowler)") {
			hosts = append(hosts, d.Host)
		}
	}
	return hosts
}

// TestAzureScanE2E: Prowler (patched build) against a fresh floci-az with TLS on an internal network, through
// BERITE_AZURE_ENDPOINT_URL and BERITE_AZURE_CA_FILE (the emulator's own CA, trusted only by this run). The NSG
// seeded with SSH open to the internet is a network finding on the emulator's subscription (resource id, location);
// what floci-az can't answer is a gap (storage: an account Prowler can't read; the tenant's domains, which Prowler
// asks the endpoint override's Graph for); fixing the rule fixes that finding on the next scan and nothing else, fingerprints
// stay; a stopped emulator fails the scan cloud_unreachable; the service principal never shows. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker, the Prowler and floci-az images.
func TestAzureScanE2E(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	network, _ := dastNetwork(t, ctx)
	az := emulator(t, ctx, network, "demo-floci-az-"+randHex(4), flociAzImage, "floci-az", "4577", "/_floci/health",
		"FLOCI_AZ_TLS_ENABLED=true", "FLOCI_AZ_HOSTNAME=floci-az")
	ca := filepath.Join(t.TempDir(), "floci-az-ca.pem")
	if err := os.WriteFile(ca, emuCall(t, ctx, "GET", az+"/_floci/tls-cert", ""), 0o444); err != nil {
		t.Fatal(err)
	}
	const sub, rg = "00000000-0000-0000-0000-000000000001", "e2e-rg" // floci-az's subscription
	arm := az + "/subscriptions/" + sub + "/resourceGroups/" + rg
	nsg := arm + "/providers/Microsoft.Network/networkSecurityGroups/e2e-nsg?api-version=2023-09-01"
	nsgRule := func(source string) string {
		return `{"location":"westeurope","properties":{"securityRules":[{"name":"ssh","properties":{"priority":100,"direction":"Inbound",
			"access":"Allow","protocol":"Tcp","sourceAddressPrefix":"` + source + `","sourcePortRange":"*","destinationAddressPrefix":"*","destinationPortRange":"22"}}]}}`
	}
	emuCall(t, ctx, "PUT", arm+"?api-version=2021-04-01", `{"location":"westeurope"}`)
	emuCall(t, ctx, "PUT", nsg, nsgRule("*"))
	emuCall(t, ctx, "PUT", arm+"/providers/Microsoft.Storage/storageAccounts/e2eweak?api-version=2023-01-01",
		`{"location":"westeurope","kind":"StorageV2","sku":{"name":"Standard_LRS"},"properties":{"supportsHttpsTrafficOnly":false,"allowBlobPublicAccess":true}}`)

	// floci-az takes any service principal: made up now, so the test can look for it everywhere afterwards
	tenant, client, secret := randHex(16), randHex(16), randHex(20)
	vars := map[string]string{"BERITE_AZURE_TENANT_ID": tenant, "BERITE_AZURE_CLIENT_ID": client, "BERITE_AZURE_CLIENT_SECRET": secret,
		"BERITE_AZURE_ENDPOINT_URL": "https://floci-az:4577", "BERITE_AZURE_CA_FILE": ca}
	clouds, err := ParseClouds(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatal(err)
	}
	clouds["azure"].Args = append(clouds["azure"].Args, "--service", "network", "storage")
	c := newCloudE2E(t, ctx, s, "azure", clouds, network)
	if h := c.outbound(); !slices.Equal(h, []string{"floci-az:4577"}) {
		t.Errorf("outbound %v", h)
	}

	sc, res, gaps, err := c.scan()
	if err != nil || sc.Status != "done" || sc.Cloud == nil || *sc.Cloud != "azure" || !slices.Equal(sc.CloudAccounts, []string{sub}) ||
		*sc.Findings == 0 || *sc.NewFindings != *sc.Findings || res.Fail != *sc.Findings || res.Pass == 0 {
		t.Fatalf("first scan: %v %+v %+v", err, sc, res)
	}
	for svc, reason := range map[string]string{"storage": cloudUnreadable, "azure_provider": cloudUnreadable} {
		if !slices.ContainsFunc(gaps, func(g coverageGap) bool { return g.Service == svc && g.Reason == reason && g.Ecosystem == "Azure" }) {
			t.Errorf("no %s gap (%s): %+v", svc, reason, gaps)
		}
	}
	fs := c.findings()
	nsgID := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.Network/networkSecurityGroups/e2e-nsg"
	ssh := find(fs, "network_ssh_internet_access_restricted", nsgID)
	if ssh == nil || ssh.Status != "open" || ssh.Kind != "cloud" || *ssh.Account != sub || *ssh.Region != "westeurope" || *ssh.Service != "network" ||
		ssh.Resolution == nil || len(ssh.References) == 0 || ssh.FP == nil {
		t.Fatalf("ssh finding: %+v (of %d)", ssh, len(fs))
	}
	if find(fs, "network_rdp_internet_access_restricted", nsgID) != nil {
		t.Error("RDP is closed but has a finding")
	}

	// SSH only from 10.0.0.0/8: that finding is fixed, nothing else changes, every other fingerprint is the same
	emuCall(t, ctx, "PUT", nsg, nsgRule("10.0.0.0/8"))
	sc2, _, _, err := c.scan()
	if err != nil || sc2.Status != "done" || *sc2.FixedFindings != 1 || *sc2.NewFindings != 0 || *sc2.Reopened != 0 || *sc2.Findings != *sc.Findings-1 {
		t.Errorf("rescan: %v %+v", err, sc2)
	}
	fs2 := c.findings()
	if f := find(fs2, "network_ssh_internet_access_restricted", nsgID); f == nil || f.Status != "fixed" || f.FixedAt == nil {
		t.Errorf("after the fix: %+v", f)
	}
	if want := slices.DeleteFunc(openFPs(fs), func(fp string) bool { return fp == *ssh.FP }); !slices.Equal(openFPs(fs2), want) {
		t.Errorf("fingerprints moved: %v, want %v", openFPs(fs2), want)
	}
	c.down("https://floci-az:1", "BERITE_AZURE_ENDPOINT_URL", "AZURE_AUTHORITY_HOST")
	c.noLeak(sc.ID, "e2e-nsg", secret, client, tenant)
}

// TestGCPScanE2E: Prowler (patched build) against a fresh floci-gcp on an internal network, through
// BERITE_GCP_ENDPOINT_URL and a service account key made now whose token_uri is the emulator's. The public bucket and
// the KMS key without rotation are findings on the emulator's project (resource, location); the Cloud SQL API left
// disabled is a gap, not a pass; making the bucket private fixes that finding on the next scan and nothing else,
// fingerprints stay; a stopped emulator fails the scan cloud_unreachable; the key never shows. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker, the Prowler and floci-gcp images.
func TestGCPScanE2E(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	network, _ := dastNetwork(t, ctx)
	gcp := emulator(t, ctx, network, "demo-floci-gcp-"+randHex(4), flociGCPImage, "floci-gcp", "4588", "/health",
		"FLOCI_GCP_HOSTNAME=floci-gcp", "FLOCI_GCP_BASE_URL=http://floci-gcp:4588")
	const project = "floci-local"                                                                 // floci-gcp's default project
	for _, api := range []string{"cloudresourcemanager", "serviceusage", "storage", "cloudkms"} { // sqladmin stays off
		emuCall(t, ctx, "POST", gcp+"/v1/projects/"+project+"/services/"+api+".googleapis.com:enable", "{}")
	}
	emuCall(t, ctx, "POST", gcp+"/storage/v1/b?project="+project, `{"name":"e2e-public","location":"US","iamConfiguration":{"uniformBucketLevelAccess":{"enabled":false}}}`)
	bucketIAM := func(members string) {
		emuCall(t, ctx, "PUT", gcp+"/storage/v1/b/e2e-public/iam", `{"bindings":[{"role":"roles/storage.objectViewer","members":[`+members+`]}]}`)
	}
	bucketIAM(`"allUsers"`)
	ring := "/v1/projects/" + project + "/locations/us-central1/keyRings"
	emuCall(t, ctx, "POST", gcp+ring+"?keyRingId=e2e-ring", "{}")
	emuCall(t, ctx, "POST", gcp+ring+"/e2e-ring/cryptoKeys?cryptoKeyId=e2e-key", `{"purpose":"ENCRYPT_DECRYPT"}`)

	// a service account key made now (floci-gcp signs nothing, but google-auth signs the token request with it)
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(pk)
	keyPEM, keyID := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), randHex(20)
	key, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": project, "private_key_id": keyID, "private_key": keyPEM,
		"client_email": "berite-e2e@" + project + ".iam.gserviceaccount.com", "client_id": "1", "token_uri": "http://floci-gcp:4588/token"})
	keyFile := filepath.Join(t.TempDir(), "gcp.json")
	if err := os.WriteFile(keyFile, key, 0o400); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"BERITE_GCP_CREDENTIALS_FILE": keyFile, "BERITE_GCP_ENDPOINT_URL": "http://floci-gcp:4588"}
	clouds, err := ParseClouds(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatal(err)
	}
	clouds["gcp"].Args = append(clouds["gcp"].Args, "--service", "cloudstorage", "kms", "cloudsql")
	c := newCloudE2E(t, ctx, s, "gcp", clouds, network)
	if h := c.outbound(); !slices.Equal(h, []string{"floci-gcp:4588"}) {
		t.Errorf("outbound %v", h)
	}

	sc, res, gaps, err := c.scan()
	if err != nil || sc.Status != "done" || sc.Cloud == nil || *sc.Cloud != "gcp" || !slices.Equal(sc.CloudAccounts, []string{project}) ||
		*sc.Findings == 0 || *sc.NewFindings != *sc.Findings || res.Fail != *sc.Findings {
		t.Fatalf("first scan: %v %+v %+v", err, sc, res)
	}
	if !slices.ContainsFunc(gaps, func(g coverageGap) bool {
		return g.Service == "cloudsql" && g.Reason == cloudDisabled && slices.Equal(g.Examples, []string{"sqladmin API disabled"}) && g.Ecosystem == "GCP"
	}) {
		t.Errorf("no cloudsql gap: %+v", gaps)
	}
	fs := c.findings()
	public := find(fs, "cloudstorage_bucket_public_access", "e2e-public")
	if public == nil || public.Status != "open" || *public.Account != project || *public.Region != "us" || *public.Service != "cloudstorage" ||
		public.Resolution == nil || public.FP == nil {
		t.Fatalf("public bucket finding: %+v (of %d)", public, len(fs))
	}
	keyRes := "projects/" + project + "/locations/us-central1/keyRings/e2e-ring/cryptoKeys/e2e-key"
	if f := find(fs, "kms_key_rotation_enabled", keyRes); f == nil || *f.Region != "us-central1" || *f.Service != "kms" || *f.Account != project {
		t.Errorf("kms rotation finding: %+v", f)
	}

	// the bucket made private: that finding is fixed, nothing else changes, every other fingerprint is the same
	bucketIAM(`"projectViewer:` + project + `"`)
	sc2, _, _, err := c.scan()
	if err != nil || sc2.Status != "done" || *sc2.FixedFindings != 1 || *sc2.NewFindings != 0 || *sc2.Reopened != 0 || *sc2.Findings != *sc.Findings-1 {
		t.Errorf("rescan: %v %+v", err, sc2)
	}
	fs2 := c.findings()
	if f := find(fs2, "cloudstorage_bucket_public_access", "e2e-public"); f == nil || f.Status != "fixed" || f.FixedAt == nil {
		t.Errorf("after the fix: %+v", f)
	}
	if want := slices.DeleteFunc(openFPs(fs), func(fp string) bool { return fp == *public.FP }); !slices.Equal(openFPs(fs2), want) {
		t.Errorf("fingerprints moved: %v, want %v", openFPs(fs2), want)
	}
	pemBody := strings.Split(keyPEM, "\n")[2] // one base64 line of the key
	c.down("http://floci-gcp:1", "BERITE_GCP_ENDPOINT_URL")
	c.noLeak(sc.ID, "e2e-public", keyID, pemBody)
}

// TestOCIScanE2E: Prowler (patched build) against a fresh floci-oci with TLS and strict request signatures on an
// internal network, through BERITE_OCI_ENDPOINT_URL and BERITE_OCI_CA_FILE (the emulator's own CA, trusted only by
// this run), signing as a user whose API key was made now and uploaded. The public bucket and the security list with
// SSH open to the internet, both in a compartment under the tenancy, are findings on the tenancy (resource, region);
// what floci-oci doesn't serve (block volumes, audit configuration, …) is a gap, not a pass; making the bucket
// private fixes that finding on the next scan and nothing else, fingerprints stay; a key the emulator doesn't know
// fails the scan cloud_auth and a stopped emulator cloud_unreachable, changing nothing; the key never shows. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker, the Prowler and floci-oci images.
func TestOCIScanE2E(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	network, _ := dastNetwork(t, ctx)
	oci := emulator(t, ctx, network, "demo-floci-oci-"+randHex(4), flociOCIImage, "floci-oci", "4599", "/_floci/health",
		"FLOCI_OCI_TLS_ENABLED=true", "FLOCI_OCI_HOSTNAME=floci-oci", "FLOCI_OCI_AUTH_SIGNATURE_VERIFICATION=strict")
	ca := filepath.Join(t.TempDir(), "floci-oci-ca.pem")
	if err := os.WriteFile(ca, emuCall(t, ctx, "GET", oci+"/_floci/tls-cert", ""), 0o444); err != nil {
		t.Fatal(err)
	}
	id := func(b []byte) string {
		var v struct{ ID string }
		if json.Unmarshal(b, &v); v.ID == "" {
			t.Fatalf("no id in %.300s", b)
		}
		return v.ID
	}
	// unsigned seeding calls land in floci-oci's default tenancy
	comp := id(emuCall(t, ctx, "POST", oci+"/20160918/compartments", `{"compartmentId":"`+ociTenancy+`","name":"e2e","description":"e2e"}`))
	emuCall(t, ctx, "POST", oci+"/n/floci-local/b/", `{"name":"e2e-public","compartmentId":"`+comp+`","publicAccessType":"ObjectRead"}`)
	vcn := id(emuCall(t, ctx, "POST", oci+"/20160918/vcns", `{"cidrBlock":"10.0.0.0/16","compartmentId":"`+comp+`","displayName":"e2e-vcn"}`))
	sl := id(emuCall(t, ctx, "POST", oci+"/20160918/securityLists", `{"compartmentId":"`+comp+`","vcnId":"`+vcn+`","displayName":"e2e-ssh",
		"egressSecurityRules":[],"ingressSecurityRules":[{"protocol":"6","source":"0.0.0.0/0","tcpOptions":{"destinationPortRange":{"min":22,"max":22}}}]}`))
	user := id(emuCall(t, ctx, "POST", oci+"/20160918/users", `{"compartmentId":"`+ociTenancy+`","name":"berite-e2e","description":"scanner"}`))
	key, pk := ociKeyFile(t)
	der, _ := x509.MarshalPKIXPublicKey(&pk.PublicKey)
	pub, _ := json.Marshal(map[string]string{"key": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))})
	emuCall(t, ctx, "POST", oci+"/20160918/users/"+user+"/apiKeys", string(pub))

	vars := map[string]string{"BERITE_OCI_TENANCY_ID": ociTenancy, "BERITE_OCI_USER_ID": user, "BERITE_OCI_KEY_FILE": key, "BERITE_OCI_REGION": "us-ashburn-1",
		"BERITE_OCI_ENDPOINT_URL": "https://floci-oci:4599", "BERITE_OCI_CA_FILE": ca}
	clouds, err := ParseClouds(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatal(err)
	}
	c := newCloudE2E(t, ctx, s, "oci", clouds, network)
	if h := c.outbound(); !slices.Equal(h, []string{"floci-oci:4599"}) {
		t.Errorf("outbound %v", h)
	}

	sc, res, gaps, err := c.scan()
	// res.Fail can be more: Prowler reports the user's email check once per compartment on floci-oci, one finding
	if err != nil || sc.Status != "done" || sc.Cloud == nil || *sc.Cloud != "oci" || !slices.Equal(sc.CloudAccounts, []string{ociTenancy}) ||
		*sc.Findings == 0 || *sc.NewFindings != *sc.Findings || res.Fail < *sc.Findings || res.Pass == 0 {
		t.Fatalf("first scan: %v %+v %+v", err, sc, res)
	}
	for _, svc := range []string{"blockstorage", "audit", "compute"} {
		if !slices.ContainsFunc(gaps, func(g coverageGap) bool {
			return g.Service == svc && g.Reason == cloudUnsupported && g.Ecosystem == "OCI"
		}) {
			t.Errorf("no %s gap: %+v", svc, gaps)
		}
	}
	fs := c.findings()
	public := find(fs, "objectstorage_bucket_not_publicly_accessible", "floci-local/e2e-public")
	if public == nil || public.Status != "open" || public.Kind != "cloud" || *public.Account != ociTenancy || *public.Region != "us-ashburn-1" ||
		*public.Service != "objectstorage" || public.Resolution == nil || public.FP == nil {
		t.Fatalf("public bucket finding: %+v (of %d)", public, len(fs))
	}
	if f := find(fs, "network_security_list_ingress_from_internet_to_ssh_port", sl); f == nil || *f.Region != "us-ashburn-1" || *f.Service != "network" {
		t.Errorf("ssh finding: %+v", f)
	}
	if find(fs, "network_security_list_ingress_from_internet_to_rdp_port", sl) != nil {
		t.Error("RDP is closed but has a finding")
	}

	// the bucket made private: that finding is fixed, nothing else changes, every other fingerprint is the same
	emuCall(t, ctx, "POST", oci+"/n/floci-local/b/e2e-public", `{"publicAccessType":"NoPublicAccess"}`)
	sc2, _, _, err := c.scan()
	if err != nil || sc2.Status != "done" || *sc2.FixedFindings != 1 || *sc2.NewFindings != 0 || *sc2.Reopened != 0 || *sc2.Findings != *sc.Findings-1 {
		t.Errorf("rescan: %v %+v", err, sc2)
	}
	fs2 := c.findings()
	if f := find(fs2, "objectstorage_bucket_not_publicly_accessible", "floci-local/e2e-public"); f == nil || f.Status != "fixed" || f.FixedAt == nil {
		t.Errorf("after the fix: %+v", f)
	}
	if want := slices.DeleteFunc(openFPs(fs), func(fp string) bool { return fp == *public.FP }); !slices.Equal(openFPs(fs2), want) {
		t.Errorf("fingerprints moved: %v, want %v", openFPs(fs2), want)
	}

	// a key floci-oci doesn't know (strict signatures): cloud_auth, nothing changes
	other, _ := ociKeyFile(t)
	vars["BERITE_OCI_KEY_FILE"] = other
	wrong, _ := ParseClouds(func(k string) string { return vars[k] })
	right := s.Clouds["oci"]
	s.Clouds["oci"] = wrong["oci"]
	if sc3, _, _, err := c.scan(); err == nil || sc3.Status != "failed" || sc3.Error == nil || *sc3.Error != "cloud_auth" {
		t.Errorf("unknown key: %v %+v", err, sc3)
	}
	if !slices.Equal(openFPs(c.findings()), openFPs(fs2)) {
		t.Error("a failed scan changed findings")
	}
	s.Clouds["oci"] = right
	b, _ := os.ReadFile(key)
	keyLine := strings.Split(string(b), "\n")[1] // one base64 line of the private key
	c.down("https://floci-oci:1", "BERITE_OCI_ENDPOINT_URL")
	c.noLeak(sc.ID, "e2e-public", keyLine)
}

// TestOCIScanDeniedE2E: Prowler against floci-oci through a stand-in (testdata/prowler/oci-front.py) that answers
// chosen GETs 404 NotAuthorizedOrNotFound, as real OCI does for a call the policy doesn't allow. Two compartments, each
// with an NSG open to SSH. A denied compartment b, then unreadable NSG rules and Cloud Guard configuration, each keep
// every NSG finding open with a denied gap (fixed 0); the control (nothing denied, a's bucket made private) fixes
// only that bucket. Needs what TestOCIScanE2E needs.
func TestOCIScanDeniedE2E(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	network, _ := dastNetwork(t, ctx)
	oci := emulator(t, ctx, network, "demo-floci-oci-"+randHex(4), flociOCIImage, "floci-oci", "4599", "/_floci/health",
		"FLOCI_OCI_TLS_ENABLED=true", "FLOCI_OCI_HOSTNAME=floci-oci")
	w := t.TempDir()
	os.WriteFile(filepath.Join(w, "floci-ca.pem"), emuCall(t, ctx, "GET", oci+"/_floci/tls-cert", ""), 0o600)
	// the stand-in's certificate, its own CA: Prowler trusts only it (BERITE_OCI_CA_FILE)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "oci-front"}, DNSNames: []string{"oci-front"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	os.WriteFile(filepath.Join(w, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(filepath.Join(w, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	front, _ := filepath.Abs(filepath.Join("testdata", "prowler", "oci-front.py"))
	var ct struct{ Id string }
	dockerAPI(t, ctx, "POST", "/containers/create?name=demo-oci-front-"+randHex(4), map[string]any{"Image": prowler.image,
		"Entrypoint": []string{"python3", "/front.py"}, "User": fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "Labels": map[string]string{"io.berite.test": "1"},
		"HostConfig":       map[string]any{"NetworkMode": network, "ReadonlyRootfs": true, "Binds": []string{w + ":/w:ro", front + ":/front.py:ro"}},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{network: map[string]any{"Aliases": []string{"oci-front"}}}}}, &ct)
	t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/containers/"+ct.Id+"?force=1&v=1", nil, nil) })
	dockerAPI(t, ctx, "POST", "/containers/"+ct.Id+"/start", nil, nil)
	var info struct {
		NetworkSettings struct {
			Networks map[string]struct{ IPAddress string }
		}
	}
	dockerAPI(t, ctx, "GET", "/containers/"+ct.Id+"/json", nil, &info)
	ctl := "http://" + info.NetworkSettings.Networks[network].IPAddress + ":8080/"
	for start := time.Now(); ; time.Sleep(time.Second) {
		if resp, err := http.Get(ctl); err == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			break
		} else if time.Since(start) > time.Minute {
			t.Fatalf("stand-in not ready: %v", err)
		}
	}
	deny := func(re string) { emuCall(t, ctx, "GET", ctl+"?deny="+url.QueryEscape(re), "") }

	id := func(b []byte) string {
		var v struct{ ID string }
		if json.Unmarshal(b, &v); v.ID == "" {
			t.Fatalf("no id in %.300s", b)
		}
		return v.ID
	}
	nsgs, comps := map[string]string{}, map[string]string{}
	for _, x := range []string{"a", "b"} {
		comp := id(emuCall(t, ctx, "POST", oci+"/20160918/compartments", `{"compartmentId":"`+ociTenancy+`","name":"e2e-`+x+`","description":"e2e"}`))
		vcn := id(emuCall(t, ctx, "POST", oci+"/20160918/vcns", `{"cidrBlock":"10.0.0.0/16","compartmentId":"`+comp+`","displayName":"vcn-`+x+`"}`))
		nsgs[x] = id(emuCall(t, ctx, "POST", oci+"/20160918/networkSecurityGroups", `{"compartmentId":"`+comp+`","vcnId":"`+vcn+`","displayName":"nsg-`+x+`"}`))
		emuCall(t, ctx, "POST", oci+"/20160918/networkSecurityGroups/"+nsgs[x]+"/actions/addSecurityRules",
			`{"securityRules":[{"direction":"INGRESS","protocol":"6","source":"0.0.0.0/0","sourceType":"CIDR_BLOCK","tcpOptions":{"destinationPortRange":{"min":22,"max":22}}}]}`)
		comps[x] = comp
	}
	emuCall(t, ctx, "POST", oci+"/n/floci-local/b/", `{"name":"e2e-public","compartmentId":"`+comps["a"]+`","publicAccessType":"ObjectRead"}`)

	key, _ := ociKeyFile(t)
	vars := map[string]string{"BERITE_OCI_TENANCY_ID": ociTenancy, "BERITE_OCI_USER_ID": "ocid1.user.oc1..aaaaaaaae2e", "BERITE_OCI_KEY_FILE": key,
		"BERITE_OCI_REGION": "us-ashburn-1", "BERITE_OCI_ENDPOINT_URL": "https://oci-front:4599", "BERITE_OCI_CA_FILE": filepath.Join(w, "cert.pem")}
	clouds, err := ParseClouds(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatal(err)
	}
	c := newCloudE2E(t, ctx, s, "oci", clouds, network)
	const ssh = "network_security_group_ingress_from_internet_to_ssh_port"
	// scan runs one scan with deny and checks: done, fixed, both NSG findings open, a gap per service in denied
	scan := func(label, re string, fixed int, denied ...string) []findingRow {
		t.Helper()
		deny(re)
		sc, _, gaps, err := c.scan()
		fs := c.findings()
		if err != nil || sc.Status != "done" || *sc.FixedFindings != fixed {
			t.Errorf("%s: %v %+v", label, err, sc)
		}
		for _, x := range []string{"a", "b"} {
			if f := find(fs, ssh, nsgs[x]); f == nil || f.Status != "open" {
				t.Errorf("%s: NSG %s finding %+v", label, x, f)
			}
		}
		for _, svc := range denied {
			if !slices.ContainsFunc(gaps, func(g coverageGap) bool { return g.Service == svc && g.Reason == cloudDenied }) {
				t.Errorf("%s: no denied %s gap: %+v", label, svc, gaps)
			}
		}
		return fs
	}
	fs := scan("both readable", "", 0)
	if f := find(fs, "objectstorage_bucket_not_publicly_accessible", "floci-local/e2e-public"); f == nil || f.Status != "open" {
		t.Fatalf("public bucket: %+v", f)
	}
	scan("compartment b denied", "compartmentId="+comps["b"], 0, "network")
	scan("NSG rules and Cloud Guard config denied", "/networkSecurityGroups/[^/?]+/securityRules|/20200131/configuration", 0, "network", "cloudguard")
	emuCall(t, ctx, "POST", oci+"/n/floci-local/b/e2e-public", `{"publicAccessType":"NoPublicAccess"}`)
	fs = scan("control", "", 1)
	if f := find(fs, "objectstorage_bucket_not_publicly_accessible", "floci-local/e2e-public"); f == nil || f.Status != "fixed" {
		t.Errorf("control: bucket %+v", f)
	}
}
