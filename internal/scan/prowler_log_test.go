package scan

import (
	"cmp"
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
	"syscall"
	"testing"
	"testing/iotest"
	"time"
)

// logRec is one record as Prowler's file formatter writes it (prowler/lib/logger.py: a printf template, the message
// pasted in raw).
func logRec(level, module, msg string) string {
	return fmt.Sprintf(`{"timestamp": "2026-10-30 10:01:31,473", "filename": "x.py:1", "level": "%s", "module": "%s", "message": "%s"}`+"\n",
		level, module, msg)
}

// GCP HttpError and Azure HttpResponseError as Prowler logs them (the SDK classes' str()): quotes in GCP's,
// newlines in Azure's. The prefix is the project / subscription, not a region.
var (
	gcpDenied   = logRec("ERROR", "compute_service", `demo-project -- HttpError[118]: <HttpError 403 when requesting https://compute.googleapis.com/compute/v1/projects/demo-project/zones?alt=json returned "Compute Engine API has not been used in project 123 before or it is disabled.". Details: "[{'message': 'Compute Engine API has not been used', 'domain': 'usageLimits', 'reason': 'accessNotConfigured'}]">`)
	azureDenied = logRec("ERROR", "storage_service", "Subscription name: demo-sub -- HttpResponseError[45]: (AuthorizationFailed) The client 'abc' with object id 'abc' does not have authorization to perform action 'Microsoft.Storage/storageAccounts/read' over scope '/subscriptions/x' or the scope is invalid.\n"+
		"Code: AuthorizationFailed\nMessage: The client 'abc' with object id 'abc' does not have authorization to perform action 'Microsoft.Storage/storageAccounts/read' over scope '/subscriptions/x' or the scope is invalid.")
)

// TestParseProwlerLogRecords: the log is read as records, not lines. A real Prowler run against an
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
		if b, _ := json.Marshal(lg.gaps); strings.Contains(string(b), "demo-") || strings.Contains(string(b), "Microsoft.Storage") {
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

// TestParseProwlerCaps: one endless string, or one endless result of small values, fails the parse as
// scanner_failed after at most about the cap plus one read buffer: the decoder never holds the value.
func TestParseProwlerCaps(t *testing.T) {
	for name, c := range map[string]struct {
		prefix string
		e      *endless
		limit  int
	}{
		"string": {`[{"status_detail":"`, &endless{pat: "a"}, maxJSONString},
		"result": {`[{"x":[`, &endless{pat: "1,"}, maxJSONValue},
	} {
		_, err := parseProwler(io.MultiReader(strings.NewReader(c.prefix), c.e), func(cloudReport) error { return nil }, func(cloudReport) {}, nil)
		var ce *classErr
		if !errors.As(err, &ce) || ce.class != "scanner_failed" || c.e.n > c.limit+1<<20 {
			t.Errorf("%s: %v after %d bytes", name, err, c.e.n)
		}
	}
}

// TestOutboundProxies: GET /v1/outbound against what git-proxy really lets through. The real
// deploy/git-proxy/entrypoint.sh runs here (its folders moved to a test dir, tinyproxy a no-op) per role and list, with the
// worker's own list for git-api-proxy; every allow-list line must be covered by a listed host and every listed host must
// cover a line, so the list and the proxies can't drift apart.
func TestOutboundProxies(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "deploy", "git-proxy", "entrypoint.sh"))
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	// Tinyproxy only reads its names, which git-api-proxy gives it through a pipe; the script greps /proc/net/tcp for its port
	for f, text := range map[string]string{"tinyproxy": `cat "$(sed -n 's/^Filter "\(.*\)"$/\1/p' "$3")" >/dev/null`, "grep": "exit 0"} {
		if err := os.WriteFile(filepath.Join(bin, f), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// list gives a proxy the worker's list, and returns what it lets through then and its answer, ok or bad
	list := func(role string, lines ...string) ([]string, string) {
		t.Helper()
		dir := t.TempDir()
		text := fmt.Sprintf("1 %d\n", time.Now().Add(time.Minute).Unix())
		for _, l := range lines {
			text += l + "\n"
		}
		if err := errors.Join(os.Mkdir(dir+"/in", 0o700), os.Mkdir(dir+"/out", 0o700), os.WriteFile(dir+"/in/list", []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-s")
		cmd.Stdin = strings.NewReader(strings.NewReplacer("/tmp/", dir+"/", "/run/proxy/", dir+"/").Replace(string(script)))
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "BERITE_PROXY_ROLE=" + role}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cmd.Process.Signal(syscall.SIGTERM); cmd.Wait() }()
		for range 200 {
			if b, err := os.ReadFile(dir + "/out/taken"); err == nil {
				f, _ := os.ReadFile(dir + "/filter")
				return strings.Fields(string(f)), strings.TrimSpace(strings.TrimPrefix(string(b), "1 "))
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("%s %q: no answer within 10 s", role, lines)
		return nil, ""
	}
	// opened: the list's lines for these hosts, which the proxy must take
	opened := func(role string, hosts ...string) []string {
		t.Helper()
		var lines []string
		for _, h := range hosts {
			lines = append(lines, "host "+hostPort(h))
		}
		f, said := list(role, lines...)
		if said != "ok" {
			t.Errorf("%s %q: %s", role, lines, said)
		}
		return f
	}
	// api: what git-api-proxy lets through for a worker with a token for each Git server
	api := func(s *Service) []string {
		t.Helper()
		s.GitHub.Token, s.GitLab.Token, s.Gitea.Token = "made-up", "made-up", "made-up"
		lines := s.apiLines(s.envHosts(allGit))
		f, said := list("feedback", lines...)
		if said != "ok" {
			t.Errorf("feedback %q: %s", lines, said)
		}
		return f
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

	for _, c := range [][]string{{}, {"BERITE_GITLAB_URL=https://gitlab.example.com:8443"},
		{"BERITE_GITLAB_URL=https://gitlab.example.com:8443", "BERITE_GITEA_URL=https://gitea.example.com:3000"},
		{"BERITE_GITEA_URL=https://gitea.example.com"}} {
		gh, gl, gt, err := NewGitHosts(func(k string) string {
			for _, kv := range c {
				if v, ok := strings.CutPrefix(kv, k+"="); ok {
					return v
				}
			}
			return ""
		})
		if err != nil {
			t.Fatal(err)
		}
		name := strings.Join(c, " ")
		var clone []string // one clone from each
		for _, h := range []GitHost{gh, gl, gt} {
			if h.Host != "" {
				clone = append(clone, opened("clone", h.Host)...)
			}
		}
		feedback := api(&Service{GitHub: gh, GitLab: gl, Gitea: gt})
		all := func(d []destination) []string {
			return slices.Concat(listed(d, "GitHub"), listed(d, "GitLab"), listed(d, "Gitea"))
		}
		// no tokens: public clones only
		same("clone "+name, all(outbound(nil, []GitHost{gh, gl, gt}, nil, nil)), clone)
		// every token: clones + API (feedback)
		d := outbound(map[string]bool{"github": true, "gitlab": true, "gitea": true}, []GitHost{gh, gl, gt}, nil, nil)
		same("clone+feedback "+name, all(d), slices.Compact(slices.Sorted(slices.Values(slices.Concat(clone, feedback)))))
		// Gitea is in both lists exactly when it is configured
		if hasGitea := strings.Contains(name, "GITEA"); hasGitea != slices.ContainsFunc(clone, func(l string) bool { return strings.Contains(l, "gitea") }) ||
			hasGitea != slices.ContainsFunc(feedback, func(l string) bool { return strings.Contains(l, "gitea") }) || hasGitea != (len(listed(d, "Gitea")) == 1) {
			t.Errorf("%s: Gitea in clone %v, feedback %v, outbound %v", name, clone, feedback, listed(d, "Gitea"))
		}
	}

	// OpenProject: the feedback role (the worker's own calls) gets exactly BERITE_OPENPROJECT_URL's host:port;
	// /v1/outbound lists it once
	opURL := "BERITE_OPENPROJECT_URL=https://op.example.org:8443"
	op, err := NewOpenProject(envOf("BERITE_OPENPROJECT_URL", strings.TrimPrefix(opURL, "BERITE_OPENPROJECT_URL=")))
	gh, gl, gt, _ := NewGitHosts(envOf())
	if err != nil {
		t.Fatal(err)
	}
	clone, feedback := opened("clone", gh.Host, gl.Host), api(&Service{GitHub: gh, GitLab: gl, OpenProject: op})
	d := append(outbound(map[string]bool{"github": true, "gitlab": true}, []GitHost{gh, gl, gt}, nil, nil), op.outbound()...)
	same("openproject", slices.Concat(listed(d, "GitHub"), listed(d, "GitLab"), listed(d, "OpenProject")),
		slices.Compact(slices.Sorted(slices.Values(slices.Concat(clone, feedback)))))
	if len(listed(d, "OpenProject")) != 1 || !slices.Contains(feedback, `^op\.example\.org:8443$`) {
		t.Errorf("OpenProject: feedback %v, outbound %v", feedback, listed(d, "OpenProject"))
	}
	// Chat alerts: the same for BERITE_CHAT_URL, listed only while the worker has the alert token
	chatURL := "BERITE_CHAT_URL=https://chat.example.org:8065"
	chat, err := NewChat(envOf("BERITE_CHAT", "zulip", "BERITE_CHAT_URL", strings.TrimPrefix(chatURL, "BERITE_CHAT_URL=")))
	if err != nil {
		t.Fatal(err)
	}
	feedback = api(&Service{GitHub: gh, GitLab: gl, Chat: chat})
	d = append(outbound(map[string]bool{"github": true, "gitlab": true}, []GitHost{gh, gl, gt}, nil, nil), chat.outbound(true)...)
	same("chat", slices.Concat(listed(d, "GitHub"), listed(d, "GitLab"), listed(d, "Chat alerts (Zulip)")),
		slices.Compact(slices.Sorted(slices.Values(slices.Concat(clone, feedback)))))
	if len(listed(d, "Chat alerts")) != 1 || !slices.Contains(feedback, `^chat\.example\.org:8065$`) || len(chat.outbound(false)) != 0 {
		t.Errorf("chat: feedback %v, outbound %v", feedback, listed(d, "Chat alerts"))
	}
	// Taiga: the same, with OpenProject on too (both may be): the feedback role gets each URL's host:port once
	tgURL := "BERITE_TAIGA_URL=https://taiga.example.org:8443"
	tg, err := NewTaiga(envOf("BERITE_TAIGA_URL", strings.TrimPrefix(tgURL, "BERITE_TAIGA_URL=")))
	if err != nil {
		t.Fatal(err)
	}
	feedback = api(&Service{GitHub: gh, GitLab: gl, OpenProject: op, Taiga: tg})
	d = slices.Concat(outbound(map[string]bool{"github": true, "gitlab": true}, []GitHost{gh, gl, gt}, nil, nil), op.outbound(), tg.outbound())
	same("taiga", slices.Concat(listed(d, "GitHub"), listed(d, "GitLab"), listed(d, "OpenProject"), listed(d, "Taiga")),
		slices.Compact(slices.Sorted(slices.Values(slices.Concat(clone, feedback)))))
	if len(listed(d, "Taiga")) != 1 || !slices.Contains(feedback, `^taiga\.example\.org:8443$`) || d[len(d)-1].Feature != "Taiga issues (Send to Taiga)" {
		t.Errorf("Taiga: feedback %v, outbound %v", feedback, listed(d, "Taiga"))
	}

	// Registry images: exactly Harbor's host:port and its storage's, and nothing at all without BERITE_SCAN_REGISTRY_URL
	harbor, storage := "https://harbor.example.org:8443", "https://s3.example.org"
	for _, c := range []struct {
		harbor, storage string
		n               int
	}{{"", "", 0}, {"", storage, 0}, {harbor, "", 1}, {harbor, storage, 2}} {
		reg, err := NewRegistry(envOf("BERITE_SCAN_REGISTRY_URL", c.harbor, "BERITE_SCAN_REGISTRY_STORAGE_URL", c.storage))
		lines, hosts := opened("fetch", reg.Hosts...), listed(reg.outbound(), "Registry image downloads")
		if err != nil || len(lines) != c.n || len(hosts) != c.n {
			t.Errorf("fetch %+v: proxy %v, outbound %v, %v", c, lines, hosts, err)
		} else if c.n > 0 {
			same(fmt.Sprintf("fetch %+v", c), hosts, lines)
		}
	}
	// AWS ECR: its region's API and the one bucket with its layers too, worked out from the address
	const ecr, bucket = "000000000000.dkr.ecr.eu-central-1.amazonaws.com", "prod-eu-central-1-starport-layer-bucket.s3.eu-central-1.amazonaws.com"
	for _, c := range []struct {
		url, storage string
		more         []string
	}{
		{"https://" + ecr, "", []string{"api.ecr.eu-central-1.amazonaws.com", bucket}},
		{"https://" + strings.ToUpper(ecr) + ":443/", storage, []string{"api.ecr.eu-central-1.amazonaws.com", bucket, "s3.example.org"}},
		{"https://" + ecr, "https://" + bucket, []string{"api.ecr.eu-central-1.amazonaws.com", bucket}},
		{"https://123456789012.dkr.ecr.us-gov-west-1.amazonaws.com", "", []string{"api.ecr.us-gov-west-1.amazonaws.com", "prod-us-gov-west-1-starport-layer-bucket.s3.us-gov-west-1.amazonaws.com"}},
		{"https://" + ecr + ".example.org", "", nil},
		{"https://" + ecr + ".cn", "", nil},
		{"https://x.dkr.ecr.eu-central-1.amazonaws.com", "", nil},
		{"https://a." + ecr, "", nil},
		{"https://000000000000.dkr.ecr.evil.eu-central-1.amazonaws.com", "", nil},
		{"https://000000000000-dkr.ecr.eu-central-1.amazonaws.com", "", nil},
	} {
		reg, err := NewRegistry(envOf("BERITE_SCAN_REGISTRY_URL", c.url, "BERITE_SCAN_REGISTRY_STORAGE_URL", c.storage))
		if err != nil || !slices.Equal(reg.Hosts[1:], c.more) || len(listed(reg.outbound(), "Registry image downloads")) != len(c.more)+1 {
			t.Errorf("%s: outbound %q, %v, want it and %q", c.url, reg.Hosts, err, c.more)
		}
		lines := opened("fetch", reg.Hosts...)
		same("fetch "+c.url, reg.Hosts, lines)
		for _, h := range []string{"api.ecr.us-east-1.amazonaws.com:443", "prod-us-east-1-starport-layer-bucket.s3.us-east-1.amazonaws.com:443", "prod-eu-central-1-starport-layer-bucket.s3.us-east-1.amazonaws.com:443",
			"other-bucket.s3.eu-central-1.amazonaws.com:443", "s3.eu-central-1.amazonaws.com:443", "x-" + bucket + ":443", bucket + ":80", bucket + ".example.org:443", "sts.eu-central-1.amazonaws.com:443",
			"ecr.eu-central-1.amazonaws.com:443", "111111111111.dkr.ecr.eu-central-1.amazonaws.com:443", "apixecr.eu-central-1.amazonaws.com:443"} {
			if slices.ContainsFunc(lines, func(l string) bool { return regexp.MustCompile("(?i)" + l).MatchString(h) }) {
				t.Errorf("%s: the proxy lets %s through", c.url, h)
			}
		}
	}
	// a name DNS can't have: Tinyproxy would read its bucket's line as two, and the second half would let any host through
	if _, said := list("fetch", "host 000000000000.dkr.ecr.eu-"+strings.Repeat("a", 224)+"-1.amazonaws.com:443"); said != "bad" {
		t.Errorf("fetch-proxy took a host of 264 characters: %s", said)
	}
	if _, err := NewRegistry(envOf("BERITE_SCAN_REGISTRY_URL", harbor, "BERITE_SCAN_REGISTRY_STORAGE_URL", "http://s3.example.org")); err == nil {
		t.Error("BERITE_SCAN_REGISTRY_STORAGE_URL over plain http, which the proxy refuses, was accepted")
	}

	key := gcpKeyFile(t, googleKey)
	ociKey, _ := ociKeyFile(t)
	vars := map[string]string{"BERITE_AWS_ACCESS_KEY_ID": "a", "BERITE_AWS_SECRET_ACCESS_KEY": "b", "BERITE_AZURE_TENANT_ID": "t",
		"BERITE_AZURE_CLIENT_ID": "c", "BERITE_AZURE_CLIENT_SECRET": "s", "BERITE_GCP_CREDENTIALS_FILE": key, "BERITE_OCI_TENANCY_ID": ociTenancy,
		"BERITE_OCI_USER_ID": "ocid1.user.oc1..a", "BERITE_OCI_KEY_FILE": ociKey, "BERITE_OCI_REGION": "us-ashburn-1"}
	k8sEnv := kubeEnv(t, t.TempDir(), "made-up.token", nil)
	clouds, err := ParseClouds(func(k string) string { return cmp.Or(vars[k], k8sEnv(k)) })
	if err != nil || len(clouds) != 5 {
		t.Fatal(err, clouds)
	}
	for _, p := range cloudNames {
		d := outbound(nil, nil, map[string][]string{p: clouds[p].Hosts}, nil)
		feature := cloudEco[p] + " cl" // "AWS cloud scans …", "Kubernetes cluster scans …"
		line := "cloud " + p
		if p == k8s {
			line = "host " + hostPort(clouds[p].Hosts[0])
		}
		lines, said := list("cloud", line)
		if said != "ok" {
			t.Errorf("cloud %q: %s", line, said)
		}
		same(p, listed(d, feature), lines)
	}
	// OCI's lines (ERE, matched case-insensitively against CONNECT's host:port): the SDK's per-region service hosts,
	// a vault's management host and identity domains; no other name under oraclecloud.com
	lines, _ := list("cloud", "cloud oci")
	allowed := func(target string) bool {
		return slices.ContainsFunc(lines, func(l string) bool { return regexp.MustCompile("(?i)" + l).MatchString(target) })
	}
	for _, h := range []string{"identity.us-ashburn-1.oci.oraclecloud.com:443", "iaas.eu-frankfurt-1.oraclecloud.com:443", "objectstorage.us-gov-phoenix-1.oraclecloud.com:443",
		"bbo4kzkbaaeuk-management.kms.us-ashburn-1.oraclecloud.com:443", "idcs-0123456789abcdef0123456789abcdef.identity.oraclecloud.com:443",
		"analytics.ap-tokyo-1.ocp.oraclecloud.com:443", "telemetry.uk-london-1.oraclecloud.com:443", "query.us-ashburn-1.oci.oraclecloud.com:443"} {
		if !allowed(h) {
			t.Errorf("oci: %s refused", h)
		}
	}
	for _, h := range []string{"oraclecloud.com:443", "evil.oraclecloud.com:443", "evil.us-ashburn-1.oraclecloud.com:443", "identity.us-ashburn-1.oraclecloud.com:443",
		"iaas.us-ashburn-1.oraclecloud.com.evil.example:443", "iaas.us-ashburn-1.oraclecloud.com:80", "idcs-x.identity.oraclecloud.com:443",
		"management.kms.us-ashburn-1.oraclecloud.com:443"} {
		if allowed(h) {
			t.Errorf("oci: %s allowed", h)
		}
	}
}
