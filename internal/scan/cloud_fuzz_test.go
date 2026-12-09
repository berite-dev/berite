package scan

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// FuzzProwlerLog: Prowler's log (written by a container that talks to the cloud API) never panics parseProwlerLog,
// and a log the parser can't fully read is blind, never a silent pass: text outside a record, a record head that
// doesn't parse, or a record that doesn't end must set blind; and a log that isn't blind accounts for every ERROR or
// CRITICAL record in its gaps.
func FuzzProwlerLog(f *testing.F) {
	for name, p := range map[string]uint8{"aws-floci.log": 0, "aws-malformed.log": 0, "azure-floci.log": 1, "gcp-floci.log": 2, "oci-floci.log": 3} { // p: provider below
		if b, err := os.ReadFile("testdata/prowler/" + name); err == nil {
			f.Add(string(b), p)
		}
	}
	head := `{"timestamp": "2026-10-30 07:09:17,690", "filename": "x.py:1", "level": "ERROR", "module": "`
	for _, s := range []string{
		head + `check", "message": "ec2_instance_public_ip -- ClientError[1]: An error occurred (AccessDenied) when calling the X operation"}` + "\n",
		head + `finding", "message": "Check s3_bucket_public_access has no resource_uid."}`,
		head + `finding", "message": "1 validation error CheckMetadata(Provider='aws', CheckID='iam_root_mfa_enabled')"}`,
		head + `gcp_provider", "message": "proj -- HttpError[1]: <HttpError 403 when requesting\n x \"}`,
		head + `ec2_service", "message": "us-east-1 -- EndpointConnectionError[2]: Could not connect"}` + "\nstray text\n",
		head + `iam_service", "message": "unterminated`,
		`{"timestamp": "broken`,
		head + `check", "message": "no check id here"}`,
		head + `oraclecloud_provider", "message": "Could not list compartments under x: boom"}` + "\n",
		head + `service", "message": "COMPUTE - Error in threaded execution: RequestException[1]: x"}` + "\n",
	} {
		f.Add(s, uint8(1))
	}
	recordHead := regexp.MustCompile(`^\{"timestamp": "[^"]*", "filename": "[^"]*", "level": "([A-Z]+)", "module": "[A-Za-z0-9_]*", "message": "`)
	f.Fuzz(func(t *testing.T, log string, p uint8) {
		provider := []string{"aws", "azure", "gcp", "oci", ""}[p%5]
		out := parseProwlerLog(strings.NewReader(log), provider)
		// an independent reading of the record format: what must make the log blind, and how many errors it holds
		why, errs, open, last, level, msg := "", 0, false, "", "", ""
		closeRec := func() {
			switch {
			case !open:
			case !strings.HasSuffix(last, `"}`):
				why = "a record that does not end"
			case (level == "ERROR" || level == "CRITICAL") && !strings.Contains(msg, "Shodan API Key"):
				errs++
			}
			open = false
		}
		lines := strings.Split(log, "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		for _, l := range lines {
			switch {
			case strings.HasPrefix(l, `{"timestamp": "`):
				closeRec()
				m := recordHead.FindStringSubmatch(l)
				if m == nil {
					why = "a record head that does not parse"
					continue
				}
				open, level, msg = true, m[1], l[len(m[0]):]
				last = msg
				continue
			case !open && l != "":
				why = "text outside a record"
			}
			if open {
				last, msg = l, msg+"\n"+l
			}
		}
		closeRec()
		if why != "" && out.blind == "" && !knownBug("prowler-log-silent") {
			t.Fatalf("%s, but the log is not blind: %+v", why, out)
		}
		if out.blind != "" {
			return
		}
		n := 0
		for _, g := range out.gaps {
			n += g.Count
			if g.Check != "cloud" || g.Service == "" || g.Reason == "" || len(g.Examples) > 5 {
				t.Fatalf("gap %+v", g)
			}
		}
		if n != errs && len(log) < maxProwlerLogMsg && !knownBug("prowler-log-count") {
			t.Fatalf("%d ERROR/CRITICAL records, %d counted in gaps (not blind): %+v", errs, n, out.gaps)
		}
	})
}

// FuzzProwler: Prowler's JSON-OCSF report never panics parseProwler, and a report it accepts is one whole JSON array
// (a cut-off or trailing-garbage report fails the scan, never reads as fewer results = a silent pass); every FAIL it
// counts reaches add with a check id and account.
func FuzzProwler(f *testing.F) {
	for _, name := range []string{"testdata/prowler/aws-floci.ocsf.json", "testdata/prowler/azure-floci.ocsf.json", "testdata/prowler/gcp-floci.ocsf.json", "testdata/prowler/oci-floci.ocsf.json"} {
		if b, err := os.ReadFile(name); err == nil {
			f.Add(b)
		}
	}
	for _, s := range []string{`[]`, `[{"status_code":"FAIL","metadata":{"event_code":"s3_x"},"cloud":{"account":{"uid":"1"}}}]`,
		`[{"status_code":"PASS","metadata":{"event_code":"s3_x"}},{"status":"Suppressed"}]`, `[{"status_code":"FAIL"}]`, `{}`, `[1]`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		adds := 0
		n, err := parseProwler(strings.NewReader(string(b)), func(r cloudReport) error {
			if adds++; r.check == "" || r.account == "" {
				t.Fatalf("FAIL report without check or account: %+v", r)
			}
			return nil
		}, func(_, _, _ string) {}, nil)
		if err != nil {
			return
		}
		if adds != n.Fail {
			t.Fatalf("%d FAIL counted, %d added", n.Fail, adds)
		}
		var v []json.RawMessage
		if json.Unmarshal(b, &v) != nil && !knownBug("prowler-partial") {
			t.Fatalf("accepted a report that is not one JSON array (%d bytes): %q", len(b), cutFuzz(b))
		}
	})
}

func cutFuzz(b []byte) []byte { return b[:min(len(b), 200)] }
