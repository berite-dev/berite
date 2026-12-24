package scan

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/berite-dev/berite/internal/docker"
)

// k8s is the provider name of cluster scans: POST /v1/scans {"cloud": "kubernetes"}, their findings' asset.
const k8s = "kubernetes"

// kubescape is the scanner of a Kubernetes cluster's live state: Kubescape 4.0.23 (Apache-2.0), our own build with its
// rules inside (deploy/kubescape); BERITE_KUBESCAPE_IMAGE overrides it. It reads the cluster's API with the token
// file and writes one JSON report to /out (per scan, the only writable bind). Nothing leaves for Kubescape's own
// service: --keep-local, no host sensor, no download (KS_OFFLINE), and cloud-proxy lets only the cluster's API through.
// The frameworks: NSA/CISA hardening, MITRE ATT&CK, and Kubescape's cluster set. Not CIS: most of its checks need
// files on the nodes, and AllControls asks image registries.
var kubescape = scanner{
	name:  "kubescape",
	title: "Kubescape",
	image: "berite-kubescape:4.0.23-b1",
	cmd: []string{"scan", "framework", "nsa,mitre,clusterscan", "--kubeconfig", "/out/kubeconfig", "--use-artifacts-from", "/rules",
		"--keep-local", "--host-scan=false", "--format", "json", "--output", "/out/report.json", "--logger", "warning"},
	env:     []string{"HOME=/tmp", "TMPDIR=/tmp", "KS_CACHE_DIR=/tmp/kubescape", "KS_OFFLINE=true"},
	kind:    "cloud",
	version: "4.0.23",
	memory:  2 << 30,
	failed:  func(_ int, stderr string) string { return kubeFailed(stderr) },
}

// cloudScanner is the scanner of a provider's scans.
func cloudScanner(provider string) *scanner {
	if provider == k8s {
		return &kubescape
	}
	return &prowler
}

// kubeFixes is each control's remediation text by id, taken from the rules in the image (deploy/kubescape/Dockerfile
// says how): Kubescape's report has only the paths to change.
var kubeFixes = func() (m map[string]string) {
	if err := json.Unmarshal(kubeFixesJSON, &m); err != nil {
		panic(err)
	}
	for id, s := range m {
		m[id] = kubeException.ReplaceAllStringFunc(s, func(v string) string {
			if v[0] == 'U' {
				return "Ignore this finding if it is intended"
			}
			return "ignore this finding if it is intended"
		})
	}
	return m
}()

// kubeException is Kubescape's own way to silence a result; in Berite you ignore the finding.
var kubeException = regexp.MustCompile(`[Uu]se (the )?exception mechanism[^.]*|define appropriate exception`)

//go:embed kubescape_fixes.json
var kubeFixesJSON []byte

var (
	kubeCluster = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$`)
	kubeHost    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]+)?$`) // = what cloud-proxy takes
	kubeControl = regexp.MustCompile(`^C-[0-9]{4}$`)
)

// parseKube reads the cluster settings (ParseClouds): nil when none is set. Berite writes the kubeconfig itself from
// the four values and never takes one, because a kubeconfig can name a program to run or turn TLS checks off.
func parseKube(getenv func(string) string) (*CloudAccount, error) {
	server, cluster, token, ca := getenv("BERITE_K8S_URL"), getenv("BERITE_K8S_CLUSTER"), getenv("BERITE_K8S_TOKEN_FILE"), getenv("BERITE_K8S_CA_FILE")
	switch n := len(slices.DeleteFunc([]string{server, cluster, token, ca}, func(v string) bool { return v == "" })); {
	case n == 0:
		return nil, nil
	case n < 4:
		return nil, errors.New("BERITE_K8S_URL, BERITE_K8S_CLUSTER, BERITE_K8S_TOKEN_FILE, BERITE_K8S_CA_FILE: set all four or none")
	}
	host := endpointHost(server, "https")
	switch {
	case !kubeHost.MatchString(host):
		return nil, errors.New("BERITE_K8S_URL: want https://<host>[:port] of the cluster's API server (a name or an IPv4 address)")
	case !kubeCluster.MatchString(cluster):
		return nil, errors.New("BERITE_K8S_CLUSTER: want a name of 1 to 63 letters, digits, dots, dashes or underscores; findings are kept under it")
	case !pemCA(ca):
		return nil, errors.New("BERITE_K8S_CA_FILE: want the absolute path of the cluster's CA certificate (PEM) the worker can read")
	case !regularFile(token):
		return nil, errors.New("BERITE_K8S_TOKEN_FILE: want the absolute path of a file with a service account token the worker can read")
	}
	b, err := os.ReadFile(token)
	if t := strings.TrimSpace(string(b)); err != nil || t == "" || strings.ContainsFunc(t, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return nil, errors.New("BERITE_K8S_TOKEN_FILE: want a file that holds one service account token and nothing else, readable by the worker")
	}
	// group bits stay allowed, as for the OCI key: the sandbox user may read it through SCAN_GID
	if fi, err := os.Stat(token); err == nil && fi.Mode().Perm()&0o007 != 0 {
		return nil, errors.New("BERITE_K8S_TOKEN_FILE: the token is readable by other users (chmod 0400)")
	}
	type obj = map[string]any
	cfg, err := json.Marshal(obj{"apiVersion": "v1", "kind": "Config", "current-context": cluster,
		"clusters": []obj{{"name": cluster, "cluster": obj{"server": "https://" + host, "certificate-authority": "/creds/k8s-ca.pem"}}},
		"users":    []obj{{"name": "berite", "user": obj{"tokenFile": "/creds/k8s-token"}}},
		"contexts": []obj{{"name": cluster, "context": obj{"cluster": cluster, "user": "berite"}}}})
	if err != nil {
		return nil, err
	}
	return &CloudAccount{Hosts: []string{host}, Account: cluster, Config: string(cfg), ConfigFile: "kubeconfig",
		Mounts: []docker.Mount{{Type: "bind", Source: token, Target: "/creds/k8s-token", ReadOnly: true},
			{Type: "bind", Source: ca, Target: "/creds/k8s-ca.pem", ReadOnly: true}}}, nil
}

// kubeUnreach and kubeAuth class a failed Kubescape run on its stderr: no answer, or not the cluster the CA belongs to,
// before a token the cluster refused or that may not read anything.
var (
	kubeUnreach = regexp.MustCompile(`connection refused|no such host|no route to host|i/o timeout|deadline exceeded|connection reset|` +
		`TLS handshake|tls: |x509: |proxyconnect|Unable to connect|Bad Gateway|Service Unavailable|: Filtered|: Access violation|: EOF`) // the last three: cloud-proxy refused the host or the port, or hung up
	kubeAuth = regexp.MustCompile(`Unauthorized|asked for the client to provide credentials|is forbidden`)
)

// kubeFailed reads only what follows the last log line: the error that ended the run. The warnings before it name every
// optional thing the read-only role leaves out, on a good run too.
func kubeFailed(stderr string) string {
	if i := strings.LastIndex("\n"+stderr, "\n{\"level\":"); i >= 0 {
		_, stderr, _ = strings.Cut(stderr[i:], "\n")
	}
	switch {
	case kubeUnreach.MatchString(stderr):
		return "cloud_unreachable"
	case kubeAuth.MatchString(stderr):
		return "cloud_auth"
	}
	return ""
}

// Reasons of a cluster scan's coverage gaps, the one shown first when a control has several.
const (
	kubeDenied     = "access denied: the token may not list what these checks read (grant the read-only role in the docs, \"Kubernetes clusters\")"
	kubeUnread     = "Kubescape could not read what these checks need from the cluster"
	kubeNodes      = "these checks read the kubelet's settings on each node, which needs an agent in the cluster that Berite does not install"
	kubeManaged    = "these checks ask the cloud provider's API of a managed cluster (EKS, GKE, AKS), which a cluster scan does not use"
	kubePartly     = "part of the cluster's API did not answer, so these checks may have missed something (often a broken metrics-server: kubectl get apiservices)"
	kubeNotStarted = "Kubescape did not run these checks"
)

var kubeReasons = []string{kubeDenied, kubeUnread, kubeNodes, kubeManaged, kubePartly, kubeNotStarted}

// kubeReason is why a resource type (its group/version/resource) could not be read.
func kubeReason(gvr, msg string) string {
	switch group, _, _ := strings.Cut(gvr, "/"); {
	case group == "hostdata.kubescape.cloud":
		return kubeNodes
	case group == "container.googleapis.com" || group == "eks.amazonaws.com" || group == "management.azure.com":
		return kubeManaged
	case strings.Contains(msg, "is forbidden"):
		return kubeDenied
	}
	return kubeUnread
}

// kubeScan is what a report says besides its findings. controls: every control of the frameworks that ran; notRun: the
// ones that ran without all their data or not at all, with the reason: their open findings stay open.
type kubeScan struct {
	counts   cloudCounts
	controls map[string]kubeMeta
	notRun   map[string]string
}

type kubeMeta struct{ name, category, compliance string }

// parseKubescape streams a report (format v2) of cluster: each failed control of an object goes to add. A result that
// Kubescape's own exceptions cover (parts of Kubernetes that need what the rule forbids) counts as muted, a pass of a
// control in notRun as manual. It stops at "resources", the report's last member: that holds the cluster's objects
// whole, passwords in env values included, and nothing of it may reach the database or a log.
func parseKubescape(r io.Reader, cluster string, add func(cloudReport) error) (out kubeScan, err error) {
	out.controls, out.notRun = map[string]kubeMeta{}, map[string]string{}
	dec := json.NewDecoder(&jsonCaps{r: r, base: 2})
	bad := func(format string, a ...any) error {
		return &classErr{"scanner_failed", fmt.Errorf("kubescape report: "+format, a...)}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return out, bad("want a JSON object (%v)", err)
	}
	var summary struct {
		Controls map[string]struct {
			Name       string
			StatusInfo struct{ Status, SubStatus string }
			Category   struct{ Name string }
		}
		Frameworks []struct {
			Name     string
			Controls map[string]struct{}
		}
	}
	var meta struct {
		TargetMetadata struct{ ClusterContextMetadata struct{ ContextName string } }
	}
	type pull struct {
		GVR, Error string
		Controls   []string
	}
	var coverage struct {
		FailedGVRPulls, PartialGVRPulls []pull
		NotEvaluatedControls            []struct {
			ControlID   string
			MissingGVRs []string
		}
		PolicyDegradations []struct{ Component string }
	}
	got := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return out, bad("%w", err)
		}
		name, _ := t.(string)
		if got[name] {
			return out, bad("%q twice", name)
		}
		got[name] = true
		switch name {
		case "summaryDetails":
			err = dec.Decode(&summary)
		case "metadata":
			err = dec.Decode(&meta)
		case "scanCoverage":
			err = dec.Decode(&coverage)
		case "resources":
			return out, bad("no results before its resources")
		case "results":
			if !got["summaryDetails"] || !got["metadata"] || !got["scanCoverage"] {
				return out, bad("results before the summary, the metadata or the coverage")
			}
			if c := meta.TargetMetadata.ClusterContextMetadata.ContextName; c != cluster {
				return out, bad("it names another cluster than the configured one")
			}
			if len(coverage.PolicyDegradations) > 0 { // e.g. its exceptions did not load: results would differ from the last scan's
				return out, bad("its %s did not load from the image", Inert(coverage.PolicyDegradations[0].Component, 100))
			}
			frameworks := map[string]map[string][]string{} // control → {"NSA": ["C-0057"]}
			for _, f := range summary.Frameworks {
				for id := range f.Controls {
					if f.Name != "ClusterScan" { // Kubescape's own selection, no published framework
						if frameworks[id] == nil {
							frameworks[id] = map[string][]string{}
						}
						frameworks[id][f.Name] = []string{id}
					}
				}
			}
			why := func(id, reason string) {
				if old, ok := out.notRun[id]; !ok || slices.Index(kubeReasons, reason) < slices.Index(kubeReasons, old) {
					out.notRun[id] = reason
				}
			}
			ran := 0
			for id, c := range summary.Controls {
				if !kubeControl.MatchString(id) {
					return out, bad("a control without an id")
				}
				m := kubeMeta{name: cut(Inert(c.Name, 300), 300), category: cut(Inert(c.Category.Name, 100), 100)}
				if f := frameworks[id]; f != nil {
					b, _ := json.Marshal(f)
					m.compliance = string(b)
				}
				out.controls[id] = m
				switch c.StatusInfo.Status {
				case "passed", "failed":
					ran++
					if c.StatusInfo.SubStatus == "incompleteCoverage" {
						why(id, kubePartly)
					}
				default:
					why(id, kubeNotStarted)
					out.counts.Manual++
				}
			}
			if ran == 0 {
				return out, bad("no control ran")
			}
			for _, p := range slices.Concat(coverage.FailedGVRPulls, coverage.PartialGVRPulls) {
				for _, id := range p.Controls {
					why(id, kubeReason(p.GVR, p.Error))
				}
			}
			for _, c := range coverage.NotEvaluatedControls {
				why(c.ControlID, kubeReason(strings.Join(c.MissingGVRs, " "), ""))
			}
			if err := out.results(dec, add); err != nil {
				return out, err
			}
			return out, nil
		default:
			err = dec.Decode(&struct{}{})
			if ute := (*json.UnmarshalTypeError)(nil); errors.As(err, &ute) { // a string, number or list: skipped all the same
				err = nil
			}
		}
		if err != nil {
			if ce := (*classErr)(nil); errors.As(err, &ce) {
				return out, err
			}
			return out, bad("%s: %w", Inert(name, 50), err)
		}
	}
	return out, bad("no results")
}

// results reads the report's "results" array, from its [ to its ].
func (k *kubeScan) results(dec *json.Decoder, add func(cloudReport) error) error {
	fail := func(err error) error {
		if ce := (*classErr)(nil); errors.As(err, &ce) {
			return err
		}
		return &classErr{"scanner_failed", fmt.Errorf("kubescape report: results: %w", err)}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return fail(fmt.Errorf("want an array (%v)", err))
	}
	n := 0
	for dec.More() {
		var o struct {
			ResourceID string
			Controls   []struct {
				ControlID string
				Severity  string
				Status    struct{ Status, SubStatus string }
				Rules     []struct {
					Paths []struct {
						ReviewPath, DeletePath string
						FixPath                struct{ Path, Value string }
					}
				}
			}
		}
		if err := dec.Decode(&o); err != nil {
			return fail(err)
		}
		ns, short, resource := kubeResource(o.ResourceID)
		for _, c := range o.Controls {
			if n++; n > maxProwlerResults {
				return fail(fmt.Errorf("over %d results", maxProwlerResults))
			}
			m, ok := k.controls[c.ControlID]
			if !ok || o.ResourceID == "" {
				return fail(errors.New("a result without its control or resource"))
			}
			_, notRun := k.notRun[c.ControlID]
			switch {
			case c.Status.Status == "passed" && (notRun || c.Status.SubStatus == "incompleteCoverage"):
				if !notRun { // the control failed on another object, so its summary does not say it
					k.notRun[c.ControlID] = kubePartly
				}
				k.counts.Manual++
				continue
			case c.Status.Status == "passed":
				k.counts.Pass++
				continue
			case c.Status.Status != "failed":
				k.counts.Manual++
				continue
			case c.Status.SubStatus == "w/exceptions":
				k.counts.Muted++
				continue
			}
			k.counts.Fail++
			// what to change, by path: never a value from the cluster (Kubescape's "evidence" can quote a password)
			var steps []string
			step := func(verb, path, value string) {
				if path == "" {
					return
				}
				s := "* " + verb + " `" + path + "`"
				if value != "" && value != "YOUR_VALUE" {
					s += " to `" + value + "`"
				}
				if !slices.Contains(steps, s) {
					steps = append(steps, s)
				}
			}
			for _, r := range c.Rules {
				for _, p := range r.Paths {
					step("Set", p.FixPath.Path, p.FixPath.Value)
					step("Remove", p.DeletePath, "")
				}
			}
			more := ""
			if len(steps) > 10 {
				steps, more = steps[:10], fmt.Sprintf("\n* and %d more", len(steps)-10)
			}
			rep := cloudReport{check: c.ControlID, title: m.name, severity: wordSeverity(c.Severity), service: m.category, region: ns,
				resource: resource, status: fmt.Sprintf("%s fails %q", short, m.name), compliance: m.compliance,
				remediation: strings.TrimSpace(strings.Join(steps, "\n") + more + "\n\n" + kubeFixes[c.ControlID]),
				refs:        []string{"https://kubescape.io/docs/controls/" + strings.ToLower(c.ControlID) + "/"}}
			for _, p := range []*string{&rep.status, &rep.remediation, &rep.resource, &rep.region} {
				*p = cut(Inert(strings.ToValidUTF8(strings.ReplaceAll(*p, "\x00", ""), ""), 4000), 4000)
			}
			if err := add(rep); err != nil {
				return err
			}
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim(']') {
		return fail(fmt.Errorf("want the array's closing ] (%v)", err))
	}
	return nil
}

// kubeResource reads Kubescape's resource id: <group>/<version>/<namespace>/<kind>/<name> (no version for a node or an
// RBAC subject), and for a permission the subject, its role and the binding between them, one after the other. No part
// can hold a slash. resource names all of it, short the object the finding is about. An id of another shape stays whole.
func kubeResource(id string) (ns, short, resource string) {
	p := strings.Split(id, "/")
	n := len(p)
	if n == 14 || n == 15 { // subject + role + binding
		n -= 10
	}
	if n != 4 && n != 5 {
		return "", id, id
	}
	ns, short = p[n-3], p[n-2]+"/"+p[n-1]
	resource = short
	if len(p) > n {
		role, binding := p[n:n+5], p[n+5:]
		resource = fmt.Sprintf("%s has %s/%s through %s/%s", short, role[3], role[4], binding[3], binding[4])
		ns = cmp.Or(ns, binding[2]) // a user or group has none: a RoleBinding's is where the permission holds
	}
	return ns, short, resource
}

// kubeResults turns Kubescape's report in out (scans/<id>/kubescape) into findings, gaps, the fixed count and the scan's
// SARIF file next to out.
func (s *Service) kubeResults(ctx context.Context, scanID int64, cluster, out string) error {
	// Kubescape wrote it as the sandbox user: read through os.Root so a planted symlink can't point outside.
	root, err := os.OpenRoot(out)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.Open("report.json")
	if err != nil {
		return &classErr{"scanner_failed", fmt.Errorf("kubescape wrote no report: %w", err)}
	}
	defer f.Close()
	queueUpsert, flush := s.upserter(ctx, scanID, "", k8s)
	lr := &io.LimitedReader{R: f, N: maxProwlerOutput + 1}
	rep, err := parseKubescape(lr, cluster, func(r cloudReport) error {
		return queueUpsert(up{key: s.fingerprint(key("cloud", k8s, cluster, r.region, r.check, r.resource)), kind: "cloud",
			scanner: kubescape.name, ruleID: r.check, title: r.title, severity: r.severity, description: r.status, resource: r.resource,
			resolution: r.remediation, refs: r.refs, account: cluster, region: r.region, service: r.service, compliance: r.compliance})
	})
	if lr.N <= 0 {
		return &classErr{"scanner_failed", fmt.Errorf("kubescape report over %d bytes", maxProwlerOutput)}
	}
	if err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	// A control that did not (fully) run proves nothing fixed, nor does one this report doesn't have at all.
	var ran []string
	for id := range rep.controls {
		if _, ok := rep.notRun[id]; !ok {
			ran = append(ran, id)
		}
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE finding SET last_seen_scan_id = $1
		WHERE asset = $2 AND kind = 'cloud' AND status = 'open' AND last_seen_scan_id <> $1 AND account = $3 AND rule_id <> ALL($4)`,
		scanID, k8s, cluster, ran); err != nil {
		return err
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE scan SET cloud_accounts = $2, cloud_results = $3 WHERE id = $1`, scanID, []string{cluster}, rep.counts); err != nil {
		return err
	}
	if err := s.writeSARIF(ctx, scanID, filepath.Join(filepath.Dir(out), "findings.sarif")); err != nil {
		return err
	}
	return s.finish(ctx, scanID, k8s, rep.counts.Fail, nil, rep.gaps())
}

// gaps is one coverage gap per control category and reason, naming its controls.
func (k *kubeScan) gaps() []coverageGap {
	byKey := map[[2]string]*coverageGap{}
	ids := make([]string, 0, len(k.notRun))
	for id := range k.notRun {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var out []*coverageGap
	for _, id := range ids {
		m, ok := k.controls[id]
		if !ok { // the coverage lists only controls of the frameworks that ran
			continue
		}
		key := [2]string{cmp.Or(m.category, "Kubescape"), k.notRun[id]}
		g := byKey[key]
		if g == nil {
			g = &coverageGap{Check: "cloud", Service: key[0], Ecosystem: cloudEco[k8s], Examples: []string{}, Reason: key[1]}
			byKey[key] = g
			out = append(out, g)
		}
		if g.Count++; len(g.Examples) < 5 {
			g.Examples = append(g.Examples, m.name)
		}
	}
	gaps := make([]coverageGap, len(out))
	for i, g := range out {
		gaps[i] = *g
	}
	return gaps
}
