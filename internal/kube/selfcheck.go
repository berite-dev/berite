package kube

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

// negative is one policy self-check: a compliant sandbox with one rule broken, which Berite's own policy must deny
// with a message that contains phrase.
type negative struct {
	what, kind, phrase string // kind: pods or secrets
	edit               func(obj map[string]any)
}

func spec(o map[string]any) map[string]any { return o["spec"].(map[string]any) }
func ctr(o map[string]any) map[string]any  { return spec(o)["containers"].([]any)[0].(map[string]any) }
func sc(o map[string]any) map[string]any   { return ctr(o)["securityContext"].(map[string]any) }

// rename gives a pod or Secret the other client's name prefix (and keeps the pod's own-Secret reference in step).
func rename(o map[string]any) {
	m := o["metadata"].(map[string]any)
	name := strings.Replace(m["name"].(string), "berite-sbx-w-", "berite-sbx-d-", 1)
	m["name"] = name
	if o["kind"] == "Pod" {
		for _, e := range ctr(o)["env"].([]any) {
			e.(map[string]any)["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)["name"] = name
		}
	}
}

func annotate(o map[string]any) {
	o["metadata"].(map[string]any)["annotations"] = map[string]string{"x": "y"}
}

// negatives: one per rule of the chart's policies (the phrases are the contract with deploy/helm).
var negatives = []negative{
	{"name of the other client", "pods", "not a sandbox of this client", rename},
	{"an annotation", "pods", "no annotations", annotate},
	// the kubelet waits out the grace period after the deadline, and a tool as PID 1 ignores SIGTERM
	{"a grace period of an hour", "pods", "grace period of at most 30 s", func(o map[string]any) {
		spec(o)["terminationGracePeriodSeconds"] = 3600
	}},
	{"image by tag", "pods", "pinned Berite scanner image", func(o map[string]any) {
		img := ctr(o)["image"].(string)
		ctr(o)["image"] = img[:strings.LastIndexAny(img, "@:")] + ":x"
	}},
	{"a ServiceAccount token", "pods", "without token", func(o map[string]any) { spec(o)["automountServiceAccountToken"] = true }},
	{"cluster DNS", "pods", "no DNS", func(o map[string]any) { spec(o)["dnsPolicy"] = "ClusterFirst"; delete(spec(o), "dnsConfig") }},
	{"a writable root", "pods", "read-only root", func(o map[string]any) { sc(o)["readOnlyRootFilesystem"] = false }},
	{"8 GiB of memory", "pods", "memory <= 4Gi", func(o map[string]any) {
		r := ctr(o)["resources"].(map[string]any)
		r["limits"].(map[string]any)["memory"], r["requests"].(map[string]any)["memory"] = "8Gi", "8Gi"
	}},
	{"an env value", "pods", "env only from the sandbox's own Secret", func(o map[string]any) {
		ctr(o)["env"] = append(ctr(o)["env"].([]any), map[string]any{"name": "X", "value": "y"})
	}},
	{"env from another Secret", "pods", "env only from the sandbox's own Secret", func(o map[string]any) {
		ctr(o)["env"] = append(ctr(o)["env"].([]any), map[string]any{"name": "X", "valueFrom": map[string]any{
			"secretKeyRef": map[string]any{"name": "berite-env", "key": "BERITE_API_TOKEN"}}})
	}},
	{"envFrom", "pods", "env only from the sandbox's own Secret", func(o map[string]any) {
		ctr(o)["envFrom"] = []any{map[string]any{"secretRef": map[string]any{"name": "berite-env"}}}
	}},
	{"another Secret as a volume", "pods", "volumes:", func(o map[string]any) {
		spec(o)["volumes"] = append(spec(o)["volumes"].([]any), map[string]any{"name": "env", "secret": map[string]any{"secretName": "berite-env"}})
	}},
	{"a writable vulndb", "pods", "vulndb read-only", func(o map[string]any) {
		spec(o)["volumes"] = append(spec(o)["volumes"].([]any), pvc("vulndb", "berite-vulndb"))
		ctr(o)["volumeMounts"] = append(ctr(o)["volumeMounts"].([]any), vm("vulndb", "/db", "grype", false))
	}},
	{"a command", "pods", "no command", func(o map[string]any) { ctr(o)["command"] = []string{"sh"} }},
	{"log fallback", "pods", "terminationMessagePolicy File", func(o map[string]any) {
		ctr(o)["terminationMessagePolicy"] = "FallbackToLogsOnError"
	}},
	{"a Localhost seccomp profile", "pods", "seccomp RuntimeDefault", func(o map[string]any) {
		sc(o)["seccompProfile"] = map[string]any{"type": "Localhost", "localhostProfile": "x.json"}
	}},
	{"a toleration", "pods", "default tolerations only", func(o map[string]any) {
		spec(o)["tolerations"] = []any{map[string]any{"operator": "Exists"}}
	}},
	{"a nodeSelector", "pods", "the worker's node only", func(o map[string]any) {
		spec(o)["nodeSelector"] = map[string]string{"kubernetes.io/os": "linux"}
	}},
	{"a priority class", "pods", "no priority", func(o map[string]any) { spec(o)["priorityClassName"] = "system-node-critical" }},
	{"no out dir", "pods", "/run/out", func(o map[string]any) { ctr(o)["volumeMounts"] = ctr(o)["volumeMounts"].([]any)[1:] }},
	{"the out dir outside sandbox/<client>", "pods", "/run/out", func(o map[string]any) {
		ctr(o)["volumeMounts"].([]any)[0].(map[string]any)["subPath"] = "sandbox/" + o["metadata"].(map[string]any)["name"].(string)
	}},
	{"the whole claim", "pods", "subPath", func(o map[string]any) {
		ctr(o)["volumeMounts"] = append(ctr(o)["volumeMounts"].([]any), vm("blobs", "/all", "./", true))
	}},
	{"a proxy's list", "pods", "never a proxy's list", func(o map[string]any) {
		ctr(o)["volumeMounts"] = append(ctr(o)["volumeMounts"].([]any), vm("blobs", "/list", "proxy/git-proxy/in", true))
	}},
	{"a typed Secret", "secrets", "Opaque", func(o map[string]any) { o["type"] = "berite.dev/other" }},
	{"a Secret of the other client", "secrets", "not a sandbox of this client", rename},
	{"an annotated Secret", "secrets", "no annotations", annotate},
}

// netDNS is the negative for the canary's control network: a scanner image labelled net=dns.
func netDNS(scanner string) negative {
	return negative{"a scanner image on net=dns", "pods", "net=dns runs the git image only", func(o map[string]any) {
		o["metadata"].(map[string]any)["labels"].(map[string]any)["berite.dev/net"] = controlNet
		ctr(o)["image"] = scanner
	}}
}

// CheckPolicy proves Berite's admission policies are in force before any scan: a compliant sandbox pod and Secret
// (images[0]: the git image; images[1]: another scanner image) must be admitted, and each negative must be denied by
// Berite's own policy with its rule's message. Server-side dry runs: nothing is stored. A denial by anything else
// (another team's policy, a webhook) does not count, so a missing or unbound policy stops the worker.
func (c *Client) CheckPolicy(ctx context.Context, images []string) error {
	name := c.prefix() + "selfcheck"
	pod, secret, err := c.manifests(ctx, name, docker.Spec{Image: images[0], Cmd: []string{"true"}, User: "65532:65532", Mounts: []docker.Mount{docker.Tmp}})
	if err != nil {
		return err
	}
	if err := c.dryRun(ctx, "pods", pod); err != nil {
		return fmt.Errorf("policy self-check: a compliant sandbox pod was refused (policy values, or the namespace is not Pod Security restricted): %w", err)
	}
	if err := c.dryRun(ctx, "secrets", secret); err != nil {
		return fmt.Errorf("policy self-check: a compliant sandbox Secret was refused: %w", err)
	}
	for _, n := range append(slices.Clone(negatives), netDNS(images[1])) {
		obj := pod
		if n.kind == "secrets" {
			obj = secret
		}
		obj = clone(obj)
		n.edit(obj)
		err := c.dryRun(ctx, n.kind, obj)
		if err == nil {
			return fmt.Errorf("policy self-check: a sandbox with %s was admitted: Berite's admission policy is missing, unbound or changed", n.what)
		}
		p := fmt.Sprintf("berite-sandbox-%s.%s", n.kind, c.cfg.Namespace)
		// the API server's own words, e.g. pods "berite-sbx-w-…" is forbidden: ValidatingAdmissionPolicy '…'
		want := fmt.Sprintf("%s %q is forbidden: ValidatingAdmissionPolicy '%s' with binding '%s' denied request: ",
			n.kind, obj["metadata"].(map[string]any)["name"], p, p)
		var e *apiError
		if !errors.As(err, &e) || !strings.HasPrefix(e.msg, want) || !strings.Contains(e.msg[len(want):], n.phrase) {
			return fmt.Errorf("policy self-check: a sandbox with %s was denied, but not by %s's rule (%q): %w", n.what, p, n.phrase, err)
		}
	}
	return nil
}

func (c *Client) dryRun(ctx context.Context, kind string, obj map[string]any) error {
	return c.do(ctx, http.MethodPost, c.path(kind, "")+"?dryRun=All", obj, nil)
}

func clone(o map[string]any) map[string]any {
	b, _ := json.Marshal(o)
	var out map[string]any
	json.Unmarshal(b, &out)
	return out
}

// canaryScript runs in a fresh sandbox: the DNS query the worker just got answered, to the cluster DNS ($1) over UDP
// ($2) and TCP ($3), asked again about once a second until both got a reply or $5 seconds passed (a fresh pod may
// have no network for its first seconds), then the IPv6 link-local probe of the node ($4, port 10250). It prints the
// answer bytes and the seconds it asked for. Exit 0 only after the probes ran; a missing nc, base64 or date fails it.
const canaryScript = `command -v nc >/dev/null && command -v base64 >/dev/null && command -v date >/dev/null || exit 3
start=$(date +%s) u=0 t=0 s=0
while [ "$s" -lt "$5" ] && { [ "$u" -eq 0 ] || [ "$t" -eq 0 ]; }; do
	[ "$u" -eq 0 ] && u=$(echo "$2" | base64 -d | nc -u -w 1 "$1" 53 2>/dev/null | wc -c)
	[ "$t" -eq 0 ] && t=$(echo "$3" | base64 -d | nc -w 1 "$1" 53 2>/dev/null | wc -c)
	sleep 1
	s=$(($(date +%s) - start))
done
nc -z -w 2 "$4" 10250 2>/dev/null && v=open || v=closed
echo "udp=$u tcp=$t s=$s v6=$v"`

// calicoHost is the IPv6 link-local address Calico gives every pod's host side.
// shortcut: Calico only; other plugins need their own host-side address here.
const calicoHost = "fe80::ecee:eeff:feee:eeee%eth0"

// controlNet is the label of the canary's positive control: the chart's berite-sbx-dns allows it cluster DNS only.
// Not in nets, so Internal refuses it and no scan can run there.
const controlNet = "dns"

var dnsPort = "53" // tests serve DNS elsewhere

// controlWait bounds how long a fresh sandbox may take to be heard (MicroK8s: no network for its first 6 to 22 s);
// canaryWait is how long the net=none canary keeps asking: that bound plus a margin. Seconds; tests shorten them.
var controlWait, canaryWait = 30, 45

// Canary proves the network plugin enforces the sandboxes' egress default-deny before any scan (an unenforced
// policy would give every static scanner full network). Target: the cluster DNS in the worker's /etc/resolv.conf,
// whose ingress nothing in Berite restricts, so only the sandbox's egress can stop it. The worker's own UDP and TCP
// queries must be answered first (else the check proves nothing). Then two fresh sandboxes ask at once: the control,
// whose policy allows DNS, must be heard within controlWait (silence from a fresh pod proves nothing until one was
// heard), and the net=none canary must get no answer for canaryWait. An inconclusive pair runs once more; a reply to
// the canary never does. v6 reports whether the canary reached its node over IPv6 link-local (an accepted gap).
func (c *Client) Canary(ctx context.Context, image, resolvConf string) (v6 bool, err error) {
	dns, err := nameserver(resolvConf)
	if err != nil {
		return false, err
	}
	q := query("kubernetes.default.svc.cluster.local.")
	for _, proto := range []string{"udp", "tcp"} {
		if err := ask(ctx, proto, dns, q); err != nil {
			return false, fmt.Errorf("network canary inconclusive: the worker got no DNS answer from %s over %s itself: %w", dns, proto, err)
		}
	}
	tcp := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	type result struct {
		u, t, s int
		v6, out string
		err     error
	}
	probe := func(network string, secs int) (r result) {
		var out []byte
		exit, stderr, err := c.Run(ctx, docker.Spec{Image: image, User: "65532:65532", Network: network, Mounts: []docker.Mount{docker.Tmp},
			Cmd: []string{"sh", "-c", canaryScript, "sh", dns, base64.StdEncoding.EncodeToString(q),
				base64.StdEncoding.EncodeToString(append(tcp, q...)), calicoHost, strconv.Itoa(secs)}},
			func(r io.Reader) (rerr error) { out, rerr = io.ReadAll(io.LimitReader(r, 4096)); return rerr })
		if err != nil || exit != 0 {
			r.err = fmt.Errorf("network canary did not run (net=%s, exit %d, %v): %s", network, exit, err, stderr)
			return r
		}
		r.out = strings.TrimSpace(string(out))
		if n, _ := fmt.Sscanf(r.out, "udp=%d tcp=%d s=%d v6=%s", &r.u, &r.t, &r.s, &r.v6); n != 4 {
			r.u = -1 // unreadable: never a pass
		}
		return r
	}
	pair := func() (bool, error) {
		var control result
		done := make(chan struct{})
		go func() { defer close(done); control = probe(controlNet, controlWait) }()
		canary := probe("none", canaryWait)
		<-done
		switch {
		case canary.err != nil:
			return false, canary.err
		case canary.u != 0 || canary.t != 0:
			return false, fmt.Errorf("network policy not enforced: a net=none sandbox got DNS answers from %s (%s)", dns, canary.out)
		case canary.s < canaryWait:
			return false, fmt.Errorf("%w: the net=none sandbox stopped asking before %d s (%s)", errInconclusive, canaryWait, canary.out)
		case control.err != nil:
			return false, control.err
		case control.u <= 0 || control.t <= 0:
			return false, fmt.Errorf("%w: a fresh sandbox allowed DNS (policy berite-sbx-%s) got no answer from %s within %d s, so the canary's silence proves nothing (%s)", errInconclusive, controlNet, dns, controlWait, control.out)
		}
		return canary.v6 == "open", nil
	}
	v6, err = pair()
	if errors.Is(err, errInconclusive) { // a slow network plugin costs one more pair here, not a container restart
		slog.Warn("network canary inconclusive, running a second pair", "err", err)
		v6, err = pair()
	}
	return v6, err
}

var errInconclusive = errors.New("network canary inconclusive")

// nameserver is the first nameserver in resolv.conf: the cluster DNS Service.
func nameserver(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	for s := bufio.NewScanner(f); s.Scan(); {
		if f := strings.Fields(s.Text()); len(f) >= 2 && f[0] == "nameserver" && net.ParseIP(f[1]) != nil {
			return f[1], nil
		}
	}
	return "", fmt.Errorf("%s: no nameserver", path)
}

// query is a DNS query for name's A record (id 0x4245, recursion desired).
func query(name string) []byte {
	b := []byte{0x42, 0x45, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for l := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
		b = append(append(b, byte(len(l))), l...)
	}
	return append(b, 0, 0, 1, 0, 1)
}

// ask sends q to dns:53 over proto and wants a reply with the same id (any rcode: NXDOMAIN is an answer too).
func ask(ctx context.Context, proto, dns string, q []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, proto, net.JoinHostPort(dns, dnsPort))
	if err != nil {
		return err
	}
	defer conn.Close()
	d, _ := ctx.Deadline()
	conn.SetDeadline(d)
	msg := q
	if proto == "tcp" {
		msg = binary.BigEndian.AppendUint16(nil, uint16(len(q)))
		msg = append(msg, q...)
	}
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if proto == "tcp" && n >= 2 {
		buf, n = buf[2:], n-2
	}
	if n < 12 || buf[0] != q[0] || buf[1] != q[1] {
		return errors.New("not a reply to the query")
	}
	return nil
}
