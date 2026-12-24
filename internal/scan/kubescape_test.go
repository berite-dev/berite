package scan

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// labReport is a Kubescape 4.0.23 report of a throwaway cluster with a made-up app: "shop-weak" (privileged, root, bound
// to cluster-admin) and its hardened twin "shop-good". Cut down to 10 controls; the Deployment's object at its end holds
// the planted text "planted-in-the-object".
func labReport(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "kubescape", "lab.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func classOf(err error) string {
	if ce := (*classErr)(nil); errors.As(err, &ce) {
		return ce.class
	}
	return ""
}

func TestParseKubescape(t *testing.T) {
	got := map[string]cloudReport{}
	rep, err := parseKubescape(strings.NewReader(labReport(t)), "lab", func(r cloudReport) error {
		got[r.check+" "+r.resource] = r
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	const admin = "ServiceAccount/shop has ClusterRole/cluster-admin through ClusterRoleBinding/berite-k8s-lab-shop-admin"
	r := got["C-0035 "+admin]
	if r.region != "berite-k8s-lab" || r.service != "Access control" || r.status != `ServiceAccount/shop fails "Administrative Roles"` || r.compliance != `{"MITRE":["C-0035"],"NSA":["C-0035"]}` {
		t.Errorf("cluster-admin: %+v", r)
	}
	r = got["C-0057 Deployment/shop-weak"]
	if r.severity != "high" || r.service != "Workload" || r.title != "Privileged container" || r.region != "berite-k8s-lab" ||
		!strings.HasPrefix(r.remediation, "* Remove `spec.template.spec.containers[0].securityContext.capabilities.add[0]`\n"+
			"* Remove `spec.template.spec.containers[0].securityContext.privileged`\n\nRemove privileged capabilities by setting") ||
		!strings.HasSuffix(r.remediation, " Ignore this finding if it is intended.") ||
		!slices.Equal(r.refs, []string{"https://kubescape.io/docs/controls/c-0057/"}) {
		t.Errorf("privileged: %+v", r)
	}
	if r = got["C-0013 Deployment/shop-weak"]; !strings.Contains(r.remediation, "* Set `spec.template.spec.containers[0].securityContext.runAsUser` to `1000`") {
		t.Errorf("root: %+v", r)
	}
	// the twin fails only the missing network policy; the exception of a part of Kubernetes is muted, not a finding
	for k := range got {
		if strings.HasSuffix(k, "/shop-good") && !strings.HasPrefix(k, "C-0260 ") || strings.Contains(k, "cronjob-controller") {
			t.Errorf("unexpected finding %s", k)
		}
	}
	// 6 permission findings, 4 of shop-weak, 1 of shop-good; manual = the 2 controls that did not run
	if want := (cloudCounts{Pass: 9, Fail: 11, Manual: 2, Muted: 1}); rep.counts != want || len(got) != 11 {
		t.Errorf("counts %+v, want %+v; %d findings", rep.counts, want, len(got))
	}
	gaps := rep.gaps()
	if len(gaps) != 2 || gaps[0].Reason != kubeManaged || gaps[0].Examples[0] != "Secret/etcd encryption enabled" ||
		gaps[1].Reason != kubeNodes || gaps[1].Service != "Control plane" || gaps[1].Ecosystem != "Kubernetes" || gaps[1].Count != 1 {
		t.Errorf("gaps: %+v", gaps)
	}
	if b, _ := json.Marshal([]any{rep.gaps()}); strings.Contains(string(b), "planted") {
		t.Error("the report's objects were read")
	}
}

// Every control of the frameworks in the image has a text that says what to do, and none names Kubescape's exceptions.
func TestKubeFixes(t *testing.T) {
	if len(kubeFixes) < 40 {
		t.Fatalf("%d texts", len(kubeFixes))
	}
	for id, s := range kubeFixes {
		if !kubeControl.MatchString(id) || len(s) < 20 || strings.Contains(s, "exception") {
			t.Errorf("%s: %q", id, s)
		}
	}
}

// Whatever is not a whole report of the configured cluster fails the scan: read as "nothing failed", it would close
// every open finding.
func TestParseKubescapeRefused(t *testing.T) {
	lab := labReport(t)
	swap := func(old, new string) string {
		if !strings.Contains(lab, old) {
			t.Fatalf("the report has no %q", old)
		}
		return strings.Replace(lab, old, new, 1)
	}
	var m map[string]json.RawMessage
	json.Unmarshal([]byte(lab), &m)
	object := func(keys ...string) string {
		var b []string
		for _, k := range keys {
			b = append(b, strconv.Quote(k)+":"+string(m[k]))
		}
		return "{" + strings.Join(b, ",") + "}"
	}
	for name, in := range map[string]string{
		"empty":                   "",
		"an array":                "[]",
		"an empty object":         "{}",
		"cut in the results":      lab[:strings.Index(lab, `"results"`)+400],
		"another cluster":         swap(`"contextName": "lab"`, `"contextName": "other"`),
		"no results":              object("summaryDetails", "metadata", "scanCoverage"),
		"objects, then results":   object("summaryDetails", "metadata", "scanCoverage", "resources", "results"),
		"results first":           object("results", "summaryDetails", "metadata", "scanCoverage"),
		"no coverage":             object("summaryDetails", "metadata", "results"),
		"summary twice":           object("summaryDetails", "summaryDetails", "metadata", "scanCoverage", "results"),
		"results null":            object("summaryDetails", "metadata", "scanCoverage")[:len(object("summaryDetails", "metadata", "scanCoverage"))-1] + `,"results":null}`,
		"a result of no control":  swap(`"controlID": "C-0012",`+"\n     \"name\"", `"controlID": "C-9999",`+"\n     \"name\""),
		"a control without an id": swap(`"C-0012": {`, `"x": {`),
		"exceptions not loaded":   swap(`"coverageScore": 86.8`, `"policyDegradations": [{"component": "exceptions", "reason": "x"}]`),
		"no control ran":          strings.NewReplacer(`"status": "failed"`, `"status": "skipped"`, `"status": "passed"`, `"status": "skipped"`).Replace(lab),
	} {
		if _, err := parseKubescape(strings.NewReader(in), "lab", func(cloudReport) error { return nil }); classOf(err) != "scanner_failed" {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the objects are never read: a report cut inside them, or with a value over the caps there, is whole for us
	i := strings.LastIndex(lab, `"resources": [`)
	for name, in := range map[string]string{"cut": lab[:i+30], "a huge value": lab[:i] + `"resources": ["` + strings.Repeat("x", maxJSONString+10) + `"]}`} {
		if _, err := parseKubescape(strings.NewReader(in), "lab", func(cloudReport) error { return nil }); err != nil {
			t.Errorf("objects: %s: %v", name, err)
		}
	}
}

func TestKubeResource(t *testing.T) {
	for id, want := range map[string][3]string{
		"apps/v1/shop/Deployment/web": {"shop", "Deployment/web", "Deployment/web"},
		"/v1//Namespace/shop":         {"", "Namespace/shop", "Namespace/shop"},
		"//Node/node-1":               {"", "Node/node-1", "Node/node-1"},
		"rbac.authorization.k8s.io//User/jane/rbac.authorization.k8s.io/v1/shop/Role/edit/rbac.authorization.k8s.io/v1/shop/RoleBinding/jane-edit":  {"shop", "User/jane", "User/jane has Role/edit through RoleBinding/jane-edit"},
		"rbac.authorization.k8s.io//Group/ops/rbac.authorization.k8s.io/v1//ClusterRole/admin/rbac.authorization.k8s.io/v1//ClusterRoleBinding/ops": {"", "Group/ops", "Group/ops has ClusterRole/admin through ClusterRoleBinding/ops"},
		"something/else": {"", "something/else", "something/else"},
	} {
		if ns, short, res := kubeResource(id); [3]string{ns, short, res} != want {
			t.Errorf("%s: %q %q %q", id, ns, short, res)
		}
	}
}

// The errors that ended real runs (Kubescape 4.0.23), each after warnings every run logs.
func TestKubeFailed(t *testing.T) {
	const warn = `{"level":"warn","ts":"x","msg":"failed to get CRD security exceptions","error":"securityexceptions.kubescape.io is forbidden: User \"u\" cannot list"}` + "\n" +
		`{"level":"warn","ts":"x","msg":"failed to pull","error":"dial tcp: i/o timeout"}` + "\n"
	const pull = "Error: failed to pull any Kubernetes resources: /v1/pods: failed to get resource: /v1, Resource=pods, labelSelector: , fieldSelector: , reason: "
	for msg, want := range map[string]string{
		pull + "Unauthorized; apps/v1/deployments: ":                                                                                          "cloud_auth",
		pull + `pods is forbidden: User "system:serviceaccount:a:b" cannot list resource "pods"`:                                              "cloud_auth",
		pull + `Get "https://h:6443/api/v1/pods?limit=500": dial tcp 192.0.2.1:6443: connect: connection refused`:                             "cloud_unreachable",
		pull + `Get "https://h:6443/api/v1/pods?limit=500": tls: failed to verify certificate: x509: certificate signed by unknown authority`: "cloud_unreachable",
		pull + `Get "https://h:6443/api/v1/pods?limit=500": Access violation; batch/v1/jobs: `:                                                "cloud_unreachable",
		pull + `Get "https://h/api/v1/pods?limit=500": Filtered`:                                                                              "cloud_unreachable",
		"Error: something else":       "",
		"panic: runtime error: index": "",
	} {
		if got := kubeFailed(warn + msg + "\n"); got != want {
			t.Errorf("%.120s: %q, want %q", msg, got, want)
		}
	}
	if got := kubeFailed(warn); got != "" { // killed before its error: the warnings alone say nothing
		t.Errorf("warnings only: %q", got)
	}
}

// kubeEnv is a full set of cluster settings in dir; over replaces or empties some.
func kubeEnv(t testing.TB, dir, token string, over map[string]string) func(string) string {
	t.Helper()
	ca, _ := caFiles(t.(*testing.T))
	f := filepath.Join(dir, "k8s-token")
	os.Remove(f)
	if err := os.WriteFile(f, []byte(token), 0o400); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{"BERITE_K8S_URL": "https://10.0.0.5:6443/", "BERITE_K8S_CLUSTER": "prod-1", "BERITE_K8S_TOKEN_FILE": f, "BERITE_K8S_CA_FILE": ca}
	for k, v := range over {
		m[k] = v
	}
	return func(k string) string { return m[k] }
}

func TestParseCloudsKubernetes(t *testing.T) {
	dir := t.TempDir()
	got, err := ParseClouds(kubeEnv(t, dir, "made-up.token\n", nil))
	if err != nil || len(got) != 1 {
		t.Fatal(err, got)
	}
	a := got[k8s]
	if !slices.Equal(a.Hosts, []string{"10.0.0.5:6443"}) || a.Account != "prod-1" || a.Direct || a.Env != nil || a.Args != nil {
		t.Errorf("%+v", a)
	}
	const want = `{"apiVersion":"v1","clusters":[{"cluster":{"certificate-authority":"/creds/k8s-ca.pem","server":"https://10.0.0.5:6443"},"name":"prod-1"}],` +
		`"contexts":[{"context":{"cluster":"prod-1","user":"berite"},"name":"prod-1"}],"current-context":"prod-1","kind":"Config","users":[{"name":"berite","user":{"tokenFile":"/creds/k8s-token"}}]}`
	if a.Config != want || a.ConfigFile != "kubeconfig" { // no token in it, no TLS switch, nothing to run
		t.Errorf("kubeconfig %s", a.Config)
	}
	for _, m := range a.Mounts {
		if !m.ReadOnly {
			t.Errorf("%s is writable", m.Target)
		}
	}
	open := filepath.Join(dir, "open")
	os.WriteFile(open, []byte("t"), 0o644)
	os.Chmod(open, 0o644)
	two := filepath.Join(dir, "two")
	os.WriteFile(two, []byte("a b"), 0o400)
	_, notCA := caFiles(t)
	for name, over := range map[string]map[string]string{
		"no url": {"BERITE_K8S_URL": ""}, "no name": {"BERITE_K8S_CLUSTER": ""}, "no token": {"BERITE_K8S_TOKEN_FILE": ""}, "no ca": {"BERITE_K8S_CA_FILE": ""},
		"http": {"BERITE_K8S_URL": "http://10.0.0.5:6443"}, "a path": {"BERITE_K8S_URL": "https://10.0.0.5/k8s"}, "a user": {"BERITE_K8S_URL": "https://a:b@10.0.0.5"},
		"IPv6": {"BERITE_K8S_URL": "https://[::1]:6443"}, "port 0": {"BERITE_K8S_URL": "https://h:0"}, "a name with a slash": {"BERITE_K8S_CLUSTER": "a/b"},
		"a name with a newline": {"BERITE_K8S_CLUSTER": "a\nb"}, "a readable token": {"BERITE_K8S_TOKEN_FILE": open}, "two words": {"BERITE_K8S_TOKEN_FILE": two},
		"a missing token": {"BERITE_K8S_TOKEN_FILE": filepath.Join(dir, "none")}, "a relative token": {"BERITE_K8S_TOKEN_FILE": "k8s-token"}, "a bad ca": {"BERITE_K8S_CA_FILE": notCA},
	} {
		if _, err := ParseClouds(kubeEnv(t, dir, "made-up.token", over)); err == nil || !strings.Contains(err.Error(), "BERITE_K8S_") || strings.Contains(err.Error(), "made-up") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseClouds(kubeEnv(t, dir, " \n", nil)); err == nil {
		t.Error("an empty token file passed")
	}
}

func FuzzParseKubescape(f *testing.F) {
	lab := labReport(f)
	f.Add(lab)
	f.Add(`{"summaryDetails":{},"metadata":{},"scanCoverage":{},"results":[]}`)
	f.Add(`{"generationTime":1,"attributes":[1],"results":[{"resourceID":"a"}]}`)
	f.Fuzz(func(t *testing.T, in string) {
		n := 0
		rep, err := parseKubescape(strings.NewReader(in), "lab", func(r cloudReport) error {
			if n++; !kubeControl.MatchString(r.check) || r.resource == "" || strings.ContainsAny(r.resource+r.status+r.region, "\x00\u202e") {
				t.Errorf("finding %+v", r)
			}
			return nil
		})
		if err != nil {
			if classOf(err) == "" {
				t.Errorf("no class: %v", err)
			}
			return
		}
		if n != rep.counts.Fail || len(rep.controls) == 0 || len(rep.controls) == len(rep.notRun) {
			t.Errorf("%d findings, %+v, %d controls, %d not run", n, rep.counts, len(rep.controls), len(rep.notRun))
		}
		rep.gaps()
	})
}

// kubeRun is one cluster scan after its sandbox: report as the file Kubescape left.
func kubeRun(t *testing.T, ctx context.Context, s *Service, report string) (scanRow, error) {
	t.Helper()
	var id int64
	if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, cloud, status) VALUES ('kubernetes', 'kubescape', 'kubernetes', 'running') RETURNING id").Scan(&id); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(id, 10), "kubescape")
	os.MkdirAll(out, 0o700)
	os.WriteFile(filepath.Join(out, "report.json"), []byte(report), 0o600)
	err := s.kubeResults(ctx, id, "lab", out)
	var sc scanRow
	json.Unmarshal(call(t, s.Get, "/v1/scans/"+strconv.FormatInt(id, 10), "id", strconv.FormatInt(id, 10)).Body.Bytes(), &sc)
	return sc, err
}

// TestKubeLifecycle: a cluster scan's findings open, stay open while their control can't run (a gap says why) or the
// report is refused, and close once the control passes. The planted text of an object reaches neither the database nor
// the SARIF file. Needs DATABASE_URL.
func TestKubeLifecycle(t *testing.T) {
	s, ctx := cloudDBService(t)
	s.CloudMinInterval = time.Hour
	lab := labReport(t)
	open := func(check string) (n int) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = 'kubernetes' AND account = 'lab' AND rule_id = $1 AND status = 'open'", check).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	sc, err := kubeRun(t, ctx, s, lab)
	if err != nil || sc.Status != "done" || *sc.NewFindings != 11 || !slices.Equal(sc.CloudAccounts, []string{"lab"}) || string(sc.CloudResults) == "" {
		t.Fatalf("first scan: %v %+v", err, sc)
	}
	var planted int
	s.Pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE finding::text LIKE '%planted%'").Scan(&planted)
	sarifFile, err := os.ReadFile(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(sc.ID, 10), "findings.sarif"))
	if err != nil || planted != 0 || strings.Contains(string(sarifFile), "planted") || !strings.Contains(string(sarifFile), "Deployment/shop-weak fails") {
		t.Errorf("SARIF %v, planted text in %d findings", err, planted)
	}

	// the privileged container is gone from the report, but its check could not list the pods: not fixed
	var rep map[string]any
	json.Unmarshal([]byte(lab), &rep)
	for _, r := range rep["results"].([]any) {
		for _, c := range r.(map[string]any)["controls"].([]any) {
			if c := c.(map[string]any); c["controlID"] == "C-0057" {
				c["status"] = map[string]any{"status": "passed"}
			}
		}
	}
	passed := rebuild(t, rep)
	cov := rep["scanCoverage"].(map[string]any)
	cov["partialGVRPulls"] = []any{map[string]any{"gvr": "/v1/pods", "error": `pods is forbidden: User "u" cannot list resource "pods"`, "controls": []any{"C-0057"}}}
	sc, err = kubeRun(t, ctx, s, rebuild(t, rep))
	if err != nil || *sc.FixedFindings != 0 || open("C-0057") != 1 || !strings.Contains(string(sc.CoverageGaps), "may not list what these checks read") {
		t.Errorf("a control that could not read pods: %v, %+v, gaps %s", err, sc, sc.CoverageGaps)
	}

	// part of the API did not answer: one object fails the control, so its summary says "failed", and the other's pass is
	// marked incomplete on the result alone
	json.Unmarshal([]byte(lab), &rep)
	incomplete := false
	for _, r := range rep["results"].([]any) {
		for _, c := range r.(map[string]any)["controls"].([]any) {
			if c := c.(map[string]any); c["controlID"] == "C-0035" && !incomplete && c["status"].(map[string]any)["status"] == "failed" && c["status"].(map[string]any)["subStatus"] != "w/exceptions" {
				c["status"], incomplete = map[string]any{"status": "passed", "subStatus": "incompleteCoverage"}, true
			}
		}
	}
	sc, err = kubeRun(t, ctx, s, rebuild(t, rep))
	if err != nil || !incomplete || *sc.FixedFindings != 0 || open("C-0035") != 2 || !strings.Contains(string(sc.CoverageGaps), "did not answer") {
		t.Errorf("an incomplete pass: %v, %d open, gaps %s", err, open("C-0035"), sc.CoverageGaps)
	}

	// a report without that control at all, a cut one and none: nothing closes
	delete(rep["summaryDetails"].(map[string]any)["controls"].(map[string]any), "C-0260")
	for _, r := range rep["results"].([]any) {
		r := r.(map[string]any)
		r["controls"] = slices.DeleteFunc(r["controls"].([]any), func(c any) bool { return c.(map[string]any)["controlID"] == "C-0260" })
	}
	if sc, err = kubeRun(t, ctx, s, rebuild(t, rep)); err != nil || open("C-0260") != 2 {
		t.Errorf("a control left out of the report: %v, %d open", err, open("C-0260"))
	}
	for _, bad := range []string{"", lab[:strings.Index(lab, `"results"`)+400]} {
		if _, err := kubeRun(t, ctx, s, bad); classOf(err) != "scanner_failed" {
			t.Errorf("a broken report: %v", err)
		}
	}
	if open("C-0057") != 1 || open("C-0035") != 2 {
		t.Error("a broken report closed findings")
	}

	// the control runs in full and passes: fixed, and nothing else
	if sc, err = kubeRun(t, ctx, s, passed); err != nil || *sc.FixedFindings != 1 || open("C-0057") != 0 || open("C-0035") != 2 {
		t.Errorf("fixed: %v %+v", err, sc)
	}

	// the API: off until the worker reports the cluster; then one at a time, with no pause after a done scan
	if c, _ := create(t, s, `{"cloud": "kubernetes"}`); c != http.StatusBadRequest {
		t.Errorf("not configured: %d", c)
	}
	s.Clouds, err = ParseClouds(kubeEnv(t, t.TempDir(), "made-up.token", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReportClouds(ctx); err != nil {
		t.Fatal(err)
	}
	c, id := create(t, s, `{"cloud": "kubernetes"}`)
	c2, id2 := create(t, s, `{"cloud": "kubernetes"}`)
	var scanner string
	s.Pool.QueryRow(ctx, "SELECT scanner FROM scan WHERE id = $1", id).Scan(&scanner)
	if c != http.StatusAccepted || c2 != http.StatusAccepted || id != id2 || scanner != "kubescape" {
		t.Errorf("create: %d scan %d, %d scan %d, scanner %q", c, id, c2, id2, scanner)
	}
}

// rebuild writes rep in the order Kubescape does: Go's maps would put "results" before "scanCoverage".
func rebuild(t *testing.T, rep map[string]any) string {
	t.Helper()
	var b []string
	for _, k := range []string{"summaryDetails", "metadata", "scanCoverage", "results", "resources"} {
		v, err := json.Marshal(rep[k])
		if err != nil {
			t.Fatal(err)
		}
		b = append(b, strconv.Quote(k)+":"+string(v))
	}
	return "{" + strings.Join(b, ",") + "}"
}
