package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// flociImage is the Floci AWS emulator (MIT, floci-io/floci) the cloud E2E scans; pulled once by hand
// (`docker pull floci/floci@sha256:e0b2…`), never by the test. The test never talks to real AWS.
const flociImage = "floci/floci@sha256:e0b292df4dc9559b7b1bf4f51bdda4bb8e269276236438cd03cae661260ea8a9"

// TestCloudScanE2E: Prowler 5.47.0 against a fresh Floci on an internal network. Off → 400; a scan reports the
// seeded misconfigurations as cloud findings (account, region, service, ARN), the emulator's unsupported calls as
// check:"cloud" gaps; fixing a bucket in Floci fixes its finding on the next scan and nothing else; a scan Prowler
// can't finish fails. The credentials never reach the API, the DB, the SARIF file or the log. Needs DATABASE_URL,
// BERITE_VULNDB_DIR, Docker, the Prowler and Floci images.
func TestCloudScanE2E(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	network, _ := dastNetwork(t, ctx)
	name := "berite-demo-floci-" + randHex(4)
	var ct struct{ Id string }
	dockerAPI(t, ctx, "POST", "/containers/create?name="+name, map[string]any{"Image": flociImage, "Labels": map[string]string{"io.berite.test": "1"},
		"HostConfig":       map[string]any{"NetworkMode": network},
		"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{network: map[string]any{"Aliases": []string{"floci", "000000000000.floci"}}}}}, &ct)
	t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/containers/"+ct.Id+"?force=1&v=1", nil, nil) })
	dockerAPI(t, ctx, "POST", "/containers/"+ct.Id+"/start", nil, nil)
	var info struct {
		NetworkSettings struct {
			Networks map[string]struct{ IPAddress string }
		}
	}
	dockerAPI(t, ctx, "GET", "/containers/"+ct.Id+"/json", nil, &info)
	floci := "http://" + info.NetworkSettings.Networks[network].IPAddress + ":4566" // the host sits on the bridge
	s3 := func(method, path, body string) {                                         // Floci takes unsigned S3 calls
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, method, floci+path, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode/100 != 2 {
			t.Fatalf("%s %s: %v %v", method, path, err, resp)
		}
		resp.Body.Close()
	}
	for start := time.Now(); ; time.Sleep(time.Second) {
		if resp, err := http.Get(floci + "/_floci/health"); err == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			break
		} else if time.Since(start) > time.Minute {
			t.Fatalf("floci not ready: %v", err)
		}
	}
	s3("PUT", "/e2e-plain", "")
	s3("PUT", "/e2e-versioned", "")
	const versioning = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`
	s3("PUT", "/e2e-versioned?versioning", versioning)

	// Floci accepts any key: these stand for real ones, so the test can look for them everywhere afterwards.
	// The key ID is split so secret scanners don't flag this fixture.
	const keyID, secret = "AKIA" + "E2EKEYD47NOTREAL", "demo+E2E/secret-NotReal-0123456789abcdef"
	vars := map[string]string{"BERITE_AWS_ACCESS_KEY_ID": keyID, "BERITE_AWS_SECRET_ACCESS_KEY": secret, "BERITE_AWS_ENDPOINT_URL": "http://floci:4566"}
	clouds, err := ParseClouds(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatal(err)
	}
	clouds["aws"].Args = append(clouds["aws"].Args, "--service", "s3", "ec2", "--region", "us-east-1") // ~15 s instead of ~50 s
	s.Clouds, s.CloudNetwork = clouds, network
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() {
		slog.SetDefault(old)
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset = 'aws'")
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE cloud IS NOT NULL)")
		s.Pool.Exec(c, "DELETE FROM scan WHERE cloud IS NOT NULL")
		s.Pool.Exec(c, "DELETE FROM cloud_provider")
	})

	s.Pool.Exec(ctx, "DELETE FROM cloud_provider") // no worker has reported yet
	if c, _ := create(t, s, `{"cloud": "aws"}`); c != http.StatusBadRequest {
		t.Errorf("before ReportClouds: %d, want 400", c)
	}
	if err := s.ReportClouds(ctx); err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]int{`{"cloud": "azure"}`: 400, `{"cloud": "gcp"}`: 400, `{"cloud": "oci"}`: 400, `{"cloud": "AWS"}`: 400, `{"cloud": "aws", "path": "x"}`: 400} {
		if c, _ := create(t, s, body); c != want {
			t.Errorf("%s: %d, want %d", body, c, want)
		}
	}
	scan := func() (scanRow, error) {
		t.Helper()
		c, id := create(t, s, `{"cloud": "aws"}`)
		if c != http.StatusAccepted {
			t.Fatalf("create: %d", c)
		}
		s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(id, 10)) // run here, not by a worker
		start := time.Now()
		err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id))
		if err != nil {
			logs.WriteString(err.Error()) // the queue logs it in production
		}
		t.Logf("cloud scan %d took %s", id, time.Since(start).Round(time.Millisecond))
		var sc scanRow
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+strconv.FormatInt(id, 10), "id", strconv.FormatInt(id, 10)).Body.Bytes(), &sc)
		return sc, err
	}
	findings := func() (out []findingRow) {
		var list struct{ Findings []findingRow }
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=cloud&status=all").Body.Bytes(), &list)
		return list.Findings
	}
	find := func(fs []findingRow, check, resource string) *findingRow {
		for i := range fs {
			if fs[i].RuleID == check && fs[i].Resource != nil && *fs[i].Resource == resource {
				return &fs[i]
			}
		}
		return nil
	}

	sc, err := scan()
	if err != nil || sc.Status != "done" || sc.Cloud == nil || *sc.Cloud != "aws" || sc.Path != nil || !slices.Equal(sc.CloudAccounts, []string{"000000000000"}) ||
		sc.Scanner != "prowler" || *sc.Findings == 0 || *sc.NewFindings != *sc.Findings {
		t.Fatalf("first scan: %v %+v", err, sc)
	}
	var res cloudCounts
	json.Unmarshal(sc.CloudResults, &res)
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	t.Logf("results %+v, %d findings, %d gaps", res, *sc.Findings, len(gaps))
	// s3 and ec2 both have a gap on Floci (calls it doesn't emulate), so their passes count as to check by hand
	if res.Fail != *sc.Findings || res.Pass+res.Manual == 0 {
		t.Errorf("results %+v vs findings %d", res, *sc.Findings)
	}
	// Floci emulates no EC2 instance-metadata defaults: an ec2 gap, never a silent pass
	if !slices.ContainsFunc(gaps, func(g coverageGap) bool {
		return g.Check == "cloud" && g.Service == "ec2" && g.Reason == cloudUnsupported && len(g.Examples) > 0
	}) {
		t.Errorf("no ec2 cloud gap: %+v", gaps)
	}
	fs := findings()
	plain := find(fs, "s3_bucket_object_versioning", "arn:aws:s3:::e2e-plain")
	if plain == nil || plain.Status != "open" || plain.Asset != "aws" || plain.Kind != "cloud" || *plain.Account != "000000000000" ||
		*plain.Region != "us-east-1" || *plain.Service != "s3" || plain.Severity != "medium" || plain.Resolution == nil || len(plain.References) == 0 ||
		len(plain.Compliance) < 3 || string(plain.Compliance) == "null" || plain.FP == nil {
		t.Fatalf("e2e-plain versioning finding: %+v", plain)
	}
	if find(fs, "s3_bucket_object_versioning", "arn:aws:s3:::e2e-versioned") != nil {
		t.Error("the versioned bucket has a versioning finding")
	}

	// fix e2e-plain in Floci: that finding is fixed, nothing else changes
	s3("PUT", "/e2e-plain?versioning", versioning)
	sc2, err := scan()
	if err != nil || sc2.Status != "done" || *sc2.FixedFindings != 1 || *sc2.NewFindings != 0 || *sc2.Reopened != 0 || *sc2.Findings != *sc.Findings-1 {
		t.Errorf("rescan: %v %+v", err, sc2)
	}
	if f := find(findings(), "s3_bucket_object_versioning", "arn:aws:s3:::e2e-plain"); f == nil || f.Status != "fixed" || f.FixedAt == nil {
		t.Errorf("after the fix: %+v", f)
	}

	// Prowler can't reach the API (nothing listens on floci:1): the scan fails cloud_unreachable, not
	// retried, nothing fixed
	clouds["aws"].Env[len(clouds["aws"].Env)-1] = "AWS_ENDPOINT_URL=http://floci:1"
	sc3, err := scan()
	if err == nil || sc3.Status != "failed" || sc3.Error == nil || *sc3.Error != "cloud_unreachable" {
		t.Errorf("unreachable API: %v %+v", err, sc3)
	} else {
		t.Logf("unreachable API: %s (%.300s)", *sc3.Error, err)
	}
	var open int
	s.Pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = 'aws' AND status = 'open'").Scan(&open)
	if open != *sc2.Findings {
		t.Errorf("open after a failed scan: %d, want %d", open, *sc2.Findings)
	}

	// the credentials appear nowhere: API answers, every DB row Berite wrote, the SARIF file, the log
	var dump strings.Builder
	for _, q := range []string{"SELECT row_to_json(x)::text FROM scan x", "SELECT row_to_json(x)::text FROM finding x",
		"SELECT row_to_json(x)::text FROM finding_source x", "SELECT row_to_json(x)::text FROM job x", "SELECT row_to_json(x)::text FROM cloud_provider x"} {
		rows, err := s.Pool.Query(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var v string
			rows.Scan(&v)
			dump.WriteString(v + "\n")
		}
		rows.Close()
	}
	dump.WriteString(call(t, s.List, "/v1/scans").Body.String())
	dump.WriteString(call(t, s.Findings, "/v1/findings?limit=1000&status=all").Body.String())
	dump.WriteString(call(t, s.Outbound, "/v1/outbound").Body.String())
	sarif, _ := os.ReadFile(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(sc.ID, 10), "findings.sarif"))
	dump.Write(sarif)
	dump.WriteString(logs.String())
	if len(sarif) == 0 || !strings.Contains(dump.String(), "e2e-plain") {
		t.Fatalf("nothing to search: %d bytes of SARIF", len(sarif))
	}
	for _, v := range []string{keyID, secret, "secret-NotReal"} {
		if strings.Contains(dump.String(), v) {
			t.Errorf("credential %q leaked", v)
		}
	}
	if _, err := os.Stat(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(sc.ID, 10), "prowler")); err == nil {
		t.Error("Prowler's output dir left behind")
	}
}
