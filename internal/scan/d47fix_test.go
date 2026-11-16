package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// logRec is one record as Prowler's file formatter writes it (prowler/lib/logger.py: a printf template, the message
// pasted in raw).
func logRec(level, module, msg string) string {
	return fmt.Sprintf(`{"timestamp": "2026-10-30 10:01:31,473", "filename": "x.py:1", "level": "%s", "module": "%s", "message": "%s"}`+"\n",
		level, module, msg)
}

// GCP HttpError and Azure HttpResponseError as Prowler logs them (docs/security/d47/logdemo.py, the SDK classes'
// str()): quotes in GCP's, newlines in Azure's. The prefix is the project / subscription, not a region.
var (
	gcpDenied   = logRec("ERROR", "compute_service", `d47-project -- HttpError[118]: <HttpError 403 when requesting https://compute.googleapis.com/compute/v1/projects/d47-project/zones?alt=json returned "Compute Engine API has not been used in project 123 before or it is disabled.". Details: "[{'message': 'Compute Engine API has not been used', 'domain': 'usageLimits', 'reason': 'accessNotConfigured'}]">`)
	azureDenied = logRec("ERROR", "storage_service", "Subscription name: d47-sub -- HttpResponseError[45]: (AuthorizationFailed) The client 'abc' with object id 'abc' does not have authorization to perform action 'Microsoft.Storage/storageAccounts/read' over scope '/subscriptions/x' or the scope is invalid.\n"+
		"Code: AuthorizationFailed\nMessage: The client 'abc' with object id 'abc' does not have authorization to perform action 'Microsoft.Storage/storageAccounts/read' over scope '/subscriptions/x' or the scope is invalid.")
)

// TestParseProwlerLogRecords (D47-01): the log is read as records, not lines. The by-hand Prowler run against an
// endpoint answering HTML + NUL bytes (testdata/prowler/aws-malformed.log: 24 records on 46 lines, botocore's
// ResponseParserError) and GCP / Azure permission errors all become gaps of their service; anything that is not a
// whole record makes the log blind.
func TestParseProwlerLogRecords(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "prowler", "aws-malformed.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lg := parseProwlerLog(f, "aws")
	count := map[string]int{}
	for _, g := range lg.gaps {
		count[g.Service] += g.Count
	}
	if lg.blind != "" || !maps.Equal(count, map[string]int{"ec2": 15, "vpc": 6, "backup": 1, "ssm": 1, "aws_provider": 1}) ||
		!slices.Contains(lg.services, "ec2") || !slices.Contains(lg.services, "vpc") {
		t.Errorf("blind %q, gaps %v, services %v", lg.blind, count, lg.services)
	}
	if i := slices.IndexFunc(lg.gaps, func(g coverageGap) bool { return g.Service == "ec2" }); i < 0 || lg.gaps[i].Examples[0] != "us-east-1: ResponseParserError" {
		t.Errorf("ec2 gap %+v", lg.gaps)
	}

	for _, c := range []struct{ provider, log, service string }{{"gcp", gcpDenied, "compute"}, {"azure", azureDenied, "storage"}} {
		lg := parseProwlerLog(strings.NewReader(c.log+logRec("WARNING", "x_service", "fine")), c.provider)
		if lg.blind != "" || len(lg.gaps) != 1 || lg.gaps[0].Service != c.service || lg.gaps[0].Reason != cloudDenied ||
			!slices.Equal(lg.services, []string{c.service}) {
			t.Errorf("%s: %q %+v %v", c.provider, lg.blind, lg.gaps, lg.services)
		}
		if b, _ := json.Marshal(lg.gaps); strings.Contains(string(b), "d47-") || strings.Contains(string(b), "Microsoft.Storage") {
			t.Errorf("%s: free text in gaps: %s", c.provider, b)
		}
	}
	// a check's own module logs a failure inside that check: the check, not a service named after it
	if lg := parseProwlerLog(strings.NewReader(logRec("ERROR", "ec2_instance_imdsv2_enabled", "us-east-1 -- KeyError[12]: 'x'")), "aws"); lg.blind != "" ||
		!slices.Equal(lg.checks, []string{"ec2_instance_imdsv2_enabled"}) || len(lg.gaps) != 1 || lg.gaps[0].Service != "ec2" {
		t.Errorf("check module: %+v", lg)
	}

	for name, in := range map[string]io.Reader{
		"text outside a record": strings.NewReader("Traceback (most recent call last):\n" + gcpDenied),
		"head that won't parse": strings.NewReader(`{"timestamp": "t", "filename": "f", "level": "ERROR", "module": "a"b", "message": "x"}` + "\n"),
		"record not closed":     strings.NewReader(gcpDenied + strings.TrimSuffix(azureDenied, "\"}\n")),
		"check without its id":  strings.NewReader(logRec("ERROR", "check", "no id here")),
		"line over the cap":     strings.NewReader(logRec("ERROR", "ec2_service", strings.Repeat("a", maxProwlerLogLine))),
		"read error":            io.MultiReader(strings.NewReader(gcpDenied), iotest.ErrReader(errors.New("EIO"))),
	} {
		if lg := parseProwlerLog(in, "gcp"); lg.blind == "" {
			t.Errorf("%s: not blind (%+v)", name, lg.gaps)
		}
	}
}

// endless repeats pat forever and counts what was read.
type endless struct {
	pat string
	n   int
}

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = e.pat[(e.n+i)%len(e.pat)]
	}
	e.n += len(p)
	return len(p), nil
}

// TestParseProwlerCaps (D47-04): one endless string, or one endless result of small values, fails the parse as
// scanner_failed after at most about the cap plus one read buffer: the decoder never holds the value.
func TestParseProwlerCaps(t *testing.T) {
	for name, c := range map[string]struct {
		prefix string
		e      *endless
		limit  int
	}{
		"string": {`[{"status_detail":"`, &endless{pat: "a"}, maxProwlerField},
		"result": {`[{"x":[`, &endless{pat: "1,"}, maxProwlerResult},
	} {
		_, err := parseProwler(io.MultiReader(strings.NewReader(c.prefix), c.e), func(cloudReport) error { return nil }, func(_, _, _ string) {})
		var ce *classErr
		if !errors.As(err, &ce) || ce.class != "scanner_failed" || c.e.n > c.limit+1<<20 {
			t.Errorf("%s: %v after %d bytes", name, err, c.e.n)
		}
	}
}

// TestOutboundProxies (D47-03): GET /v1/outbound against what git-proxy really lets through. The real
// deploy/git-proxy/entrypoint.sh runs here (its /tmp moved to a test dir, tinyproxy a no-op) per role and config;
// every allow-list line must be covered by a listed host and every listed host must cover a line, so the list and
// the proxies can't drift apart.
func TestOutboundProxies(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "deploy", "git-proxy", "entrypoint.sh"))
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "tinyproxy"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	filter := func(env ...string) []string {
		t.Helper()
		dir := t.TempDir()
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(strings.ReplaceAll(string(script), "/tmp/", dir+"/"))
		cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin"}, env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("entrypoint %v: %v %s", env, err, out)
		}
		b, err := os.ReadFile(filepath.Join(dir, "filter"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Fields(string(b))
	}
	covers := func(host, line string) bool { // host: name[:port] or *.suffix; line: ^…:port$ (ERE)
		h, port, ok := strings.Cut(host, ":")
		if !ok {
			port = "443"
		}
		if suffix, ok := strings.CutPrefix(h, "*"); ok {
			return strings.HasSuffix(line, regexp.QuoteMeta(suffix)+":"+port+"$")
		}
		return line == "^"+regexp.QuoteMeta(h)+":"+port+"$"
	}
	same := func(name string, hosts, lines []string) {
		t.Helper()
		if len(hosts) == 0 || len(lines) == 0 {
			t.Errorf("%s: hosts %v, lines %v", name, hosts, lines)
		}
		for _, l := range lines {
			if !slices.ContainsFunc(hosts, func(h string) bool { return covers(h, l) }) {
				t.Errorf("%s: proxy allows %s, /v1/outbound %v doesn't list it", name, l, hosts)
			}
		}
		for _, h := range hosts {
			if !slices.ContainsFunc(lines, func(l string) bool { return covers(h, l) }) {
				t.Errorf("%s: /v1/outbound lists %s, the proxy doesn't allow it (%v)", name, h, lines)
			}
		}
	}
	listed := func(d []destination, feature string) (out []string) {
		for _, x := range d {
			if strings.HasPrefix(x.Feature, feature) && !slices.Contains(out, x.Host) {
				out = append(out, x.Host)
			}
		}
		return out
	}

	for _, gitlab := range []string{"", "https://gitlab.example.com:8443"} {
		gh, gl, err := NewGitHosts(gitlab)
		if err != nil {
			t.Fatal(err)
		}
		env := "BERITE_GITLAB_URL=" + gitlab
		clone, feedback := filter("BERITE_PROXY_ROLE=clone", env), filter("BERITE_PROXY_ROLE=feedback", env)
		// no tokens: public clones only
		d := outbound(nil, []GitHost{gh, gl}, nil, nil)
		same("clone "+gitlab, slices.Concat(listed(d, "GitHub"), listed(d, "GitLab")), clone)
		// both tokens: clones + API (feedback)
		d = outbound(map[string]bool{"github": true, "gitlab": true}, []GitHost{gh, gl}, nil, nil)
		same("clone+feedback "+gitlab, slices.Concat(listed(d, "GitHub"), listed(d, "GitLab")), slices.Compact(slices.Sorted(slices.Values(slices.Concat(clone, feedback)))))
	}

	key := filepath.Join(t.TempDir(), "key.json")
	os.WriteFile(key, []byte(`{}`), 0o400)
	vars := map[string]string{"BERITE_AWS_ACCESS_KEY_ID": "a", "BERITE_AWS_SECRET_ACCESS_KEY": "b", "BERITE_AZURE_TENANT_ID": "t",
		"BERITE_AZURE_CLIENT_ID": "c", "BERITE_AZURE_CLIENT_SECRET": "s", "BERITE_GCP_CREDENTIALS_FILE": key}
	clouds, err := ParseClouds(func(k string) string { return vars[k] })
	if err != nil || len(clouds) != 3 {
		t.Fatal(err, clouds)
	}
	for _, p := range cloudNames {
		d := outbound(nil, nil, map[string][]string{p: clouds[p].Hosts}, nil)
		same(p, listed(d, cloudEco[p]+" cloud"), filter("BERITE_PROXY_ROLE=cloud", "BERITE_CLOUD_PROVIDERS="+p))
	}
}
