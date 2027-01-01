// Package kube runs scanner sandboxes as bare Pods through the Kubernetes API (stdlib net/http, no client-go): the
// BERITE_SANDBOX=kubernetes counterpart of internal/docker. Each run is one Pod plus a Secret of the same name with
// its env and files. The tool's stdout and stderr come back as files in an out dir on the blobs claim, which the
// image's /berite-exec entrypoint opens (pod logs merge both streams and rotate at 10 MiB).
package kube

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

const (
	saDir    = "/var/run/secrets/kubernetes.io/serviceaccount"
	outMount = "/run/out" // where berite-exec writes stdout and stderr
	tailSize = 2048       // stderr bytes kept, as internal/docker does
	maxFile  = 1 << 20    // a CA or key file copied into a sandbox's Secret
)

// nets are the sandbox networks besides none; each is a NetworkPolicy berite-sbx-<net> in the chart.
var nets = []string{"dast", "git", "cloud"}

// failFast are container waiting reasons that never clear by themselves: the run fails at once.
var failFast = []string{"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError", "CreateContainerError"}

// Config is what the chart gives the worker or dbupdate (contract table in the Helm design).
type Config struct {
	Namespace string // BERITE_SANDBOX_NAMESPACE
	Node      string // BERITE_NODE_NAME: sandboxes run here, next to the claims
	Client    string // "worker" or "dbupdate"
	// The claims as this process mounts them; a bind under one becomes the claim + subPath in the sandbox.
	BlobDir, VulnDB string
	ScanRoot        string // "" = no path scans
	ScanRootClaim   string // its claim name
	Files           string // the CA and key files a sandbox may get; "" = /etc/berite/files
	UserNS          bool   // hostUsers: false
	// Tests only: the API server URL and the token + ca.crt dir ("" = in-cluster).
	Host, SADir string
}

// Client creates and deletes sandbox pods and their Secrets. Safe for concurrent use.
type Client struct {
	cfg                 Config
	base, token         string
	hc                  *http.Client
	poll, unschedulable time.Duration
	mu                  sync.Mutex
	active              map[string]bool // runs in flight: the sweep leaves them alone
}

func New(cfg Config) (*Client, error) {
	if cfg.Namespace == "" || cfg.Node == "" {
		return nil, errors.New("BERITE_SANDBOX_NAMESPACE and BERITE_NODE_NAME must be set (Downward API: metadata.namespace, spec.nodeName)")
	}
	if cfg.Client != "worker" && cfg.Client != "dbupdate" {
		return nil, fmt.Errorf("BERITE_SANDBOX_CLIENT %q: want worker or dbupdate", cfg.Client)
	}
	if cfg.BlobDir == "" {
		return nil, errors.New("BERITE_BLOB_DIR must be set: sandbox output goes through the blobs claim")
	}
	if cfg.Client == "worker" { // the api mounts only scans, dbupdate only sandbox/dbupdate: made here, owned by this uid
		for d, mode := range map[string]os.FileMode{"scans": 0o750, "sandbox/worker": 0o700, "sandbox/dbupdate": 0o700} {
			if err := os.MkdirAll(filepath.Join(cfg.BlobDir, d), mode); err != nil {
				return nil, err
			}
		}
		// The kubelet makes a missing scans for the api's mount, on some volumes as root: say so now, not in every scan.
		if scans := filepath.Join(cfg.BlobDir, "scans"); syscall.Access(scans, 2) != nil { // 2 = W_OK
			return nil, fmt.Errorf("%s is not writable: give this folder of the berite-blobs volume to %d:%d", scans, os.Getuid(), os.Getgid())
		}
	}
	cfg.Files = cmp.Or(cfg.Files, "/etc/berite/files")
	dir := cmp.Or(cfg.SADir, saDir)
	if cfg.Host == "" {
		h, p := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if h == "" || p == "" {
			return nil, errors.New("KUBERNETES_SERVICE_HOST and _PORT are not set: BERITE_SANDBOX=kubernetes runs only in a pod")
		}
		cfg.Host = "https://" + net.JoinHostPort(h, p)
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("%s: no PEM certificate", filepath.Join(dir, "ca.crt"))
	}
	tr := &http.Transport{
		Proxy:           nil, // the worker's HTTPS_PROXY is git-api-proxy, which would refuse the API server
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		MaxIdleConns:    2,
		IdleConnTimeout: 90 * time.Second,
	}
	return &Client{cfg: cfg, base: strings.TrimSuffix(cfg.Host, "/"), token: filepath.Join(dir, "token"),
		hc: &http.Client{Transport: tr, Timeout: 30 * time.Second}, poll: time.Second, unschedulable: time.Minute,
		active: map[string]bool{}}, nil
}

// prefix starts every pod, Secret and out dir name this client makes; the policy ties it to the requester.
func (c *Client) prefix() string { return "berite-sbx-" + c.cfg.Client[:1] + "-" }

// outDirs holds this client's out dirs only: dbupdate mounts its own, never the worker's clones and tokens.
func (c *Client) outDirs() string { return filepath.Join(c.cfg.BlobDir, "sandbox", c.cfg.Client) }

func (c *Client) outDir(name string) string { return filepath.Join(c.outDirs(), name) }

// Run creates the sandbox's out dir, Secret and Pod (in that order, so the sweep finds every leftover by its dir),
// waits for the tool to exit, hands its stdout file to stdout() and returns the exit code and the stderr tail.
// The pod, Secret and dir are always removed, also on timeout or error.
func (c *Client) Run(ctx context.Context, s docker.Spec, stdout func(io.Reader) error) (exit int, stderr string, err error) {
	name := c.prefix() + strings.ToLower(rand.Text())
	pod, secret, err := c.manifests(ctx, name, s)
	if err != nil {
		return 0, "", err
	}
	c.mu.Lock()
	c.active[name] = true
	c.mu.Unlock()
	ended := false // its container has exited
	defer func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if rerr := c.remove(rctx, name, ended); rerr != nil && err == nil {
			err = rerr
		}
		c.mu.Lock()
		delete(c.active, name)
		c.mu.Unlock()
	}()
	dir := c.outDir(name)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return 0, "", err
	}
	// 0777: the sandbox may run as another uid (65534); only this client and the kubelet see the parent dir.
	if err := os.Mkdir(dir, 0o777); err != nil {
		return 0, "", err
	}
	if err := os.Chmod(dir, 0o777); err != nil { // Mkdir applies the umask
		return 0, "", err
	}
	if err := c.create(ctx, "secrets", secret); err != nil {
		return 0, "", fmt.Errorf("create sandbox secret: %w", err)
	}
	if err := c.create(ctx, "pods", pod); err != nil {
		return 0, "", fmt.Errorf("create sandbox pod: %w", err)
	}
	exit, reason, err := c.wait(ctx, name)
	if err != nil {
		return 0, "", err
	}
	ended = true
	root, err := os.OpenRoot(dir) // the sandbox wrote this dir: never follow a link out of it
	if err != nil {
		return exit, "", err
	}
	defer root.Close()
	stderr = tail(root)
	if s.Stderr != nil {
		e, err := openOut(root, "stderr")
		if err == nil {
			_, err = io.Copy(s.Stderr, e)
			e.Close()
		}
		if err != nil {
			return exit, stderr, fmt.Errorf("read the sandbox's stderr file: %w", err)
		}
	}
	f, err := openOut(root, "stdout")
	if err != nil {
		return exit, stderr, fmt.Errorf("the sandbox left no stdout file (is /berite-exec the image's entrypoint?): %w", err)
	}
	defer f.Close()
	perr := stdout(f)
	if exit != 0 && reason == "OOMKilled" {
		return exit, stderr, docker.ErrOOMKilled
	}
	// only where the kubelet sets singleProcessOOMKill: by default one kill at the limit ends the whole container
	if reason == "OOMKilled" && s.OOMKilled != nil {
		*s.OOMKilled = true
	}
	return exit, stderr, perr
}

// openOut opens a file the sandbox wrote. O_NONBLOCK: a FIFO put there would block open() past any context.
func openOut(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	return f, nil
}

// tail is the last tailSize bytes of the stderr file ("" if there is none).
func tail(root *os.Root) string {
	f, err := openOut(root, "stderr")
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > tailSize {
		f.Seek(fi.Size()-tailSize, io.SeekStart)
	}
	b, _ := io.ReadAll(io.LimitReader(f, tailSize))
	return string(b)
}

// podState is the part of a pod's status Run reads. Never the termination message: the tool controls it, and it
// could copy its credentials there for anyone who can read pods.
type podState struct {
	Metadata struct{ Name string }
	Status   struct {
		Phase, Reason string
		Conditions    []struct{ Type, Status, Reason, Message string }
		// The scheduler's message is read for Unschedulable (it names the missing resource); the tool never ran.
		ContainerStatuses []struct {
			State struct {
				Waiting    *struct{ Reason string }
				Terminated *struct {
					ExitCode int
					Reason   string
				}
			}
		}
	}
}

// wait polls the pod until its container has exited and returns the exit code and the reason (OOMKilled…).
// shortcut: polls every second; switch to a watch if Berite ever runs more than one worker.
func (c *Client) wait(ctx context.Context, name string) (int, string, error) {
	start := time.Now()
	t := time.NewTicker(c.poll)
	defer t.Stop()
	for {
		var p podState
		if err := c.do(ctx, http.MethodGet, c.path("pods", name), nil, &p); err != nil {
			if ctx.Err() != nil {
				return 0, "", stopped(ctx)
			}
			// a 5xx, 429 or connection error can clear by the next tick; a 4xx (pod gone, access revoked) can't
			if e := (*apiError)(nil); errors.As(err, &e) && e.status/100 == 4 && e.status != http.StatusTooManyRequests {
				return 0, "", err
			}
			slog.Warn("sandbox poll failed, trying again", "pod", name, "err", err)
		}
		for _, cs := range p.Status.ContainerStatuses {
			if st := cs.State.Terminated; st != nil {
				return st.ExitCode, st.Reason, nil
			}
			if st := cs.State.Waiting; st != nil && slices.Contains(failFast, st.Reason) {
				return 0, "", fmt.Errorf("sandbox can't start: %s", st.Reason)
			}
		}
		if p.Status.Phase == "Failed" || p.Status.Phase == "Succeeded" {
			return 0, "", fmt.Errorf("sandbox pod ended without a container exit: %s", cmp.Or(p.Status.Reason, p.Status.Phase))
		}
		for _, cd := range p.Status.Conditions {
			if cd.Type == "PodScheduled" && cd.Status == "False" && cd.Reason == "Unschedulable" && time.Since(start) > c.unschedulable {
				return 0, "", fmt.Errorf("sandbox not schedulable for %s: %s", c.unschedulable, cd.Message)
			}
		}
		select {
		case <-ctx.Done():
			return 0, "", stopped(ctx)
		case <-t.C:
		}
	}
}

// stopped is Run's error for a context that ended while the sandbox ran (the deferred delete kills it).
func stopped(ctx context.Context) error {
	why, cause := "the scan was canceled", context.Cause(ctx)
	if errors.Is(cause, context.DeadlineExceeded) {
		why = "the scan ran out of time"
	}
	return fmt.Errorf("sandbox stopped, %s: %w", why, cause)
}

// manifests builds the sandbox's Pod and Secret. The Pod holds no env value and no file content: every one of them
// is in the Secret, which the worker can create and delete but never read back.
func (c *Client) manifests(ctx context.Context, name string, s docker.Spec) (pod, secret map[string]any, err error) {
	uid, gid, err := ids(s.User)
	if err != nil {
		return nil, nil, err
	}
	network := cmp.Or(s.Network, "none")
	if network != "none" && network != controlNet && !slices.Contains(nets, network) {
		return nil, nil, fmt.Errorf("sandbox network %q: on Kubernetes it must be one of %v", network, nets)
	}
	mem := strconv.FormatInt(cmp.Or(s.Memory, 1<<30), 10)
	data := map[string][]byte{}
	var env []any
	// one entry per key, never envFrom: that would also turn the file keys below into env vars (E2BIG over 128 KiB)
	for _, e := range append(slices.Clone(s.Env), "BERITE_STDOUT="+outMount+"/stdout", "BERITE_STDERR="+outMount+"/stderr") {
		k, v, ok := strings.Cut(e, "=")
		if !ok || k == "" {
			return nil, nil, fmt.Errorf("sandbox env entry without a name")
		}
		if _, dup := data[k]; !dup {
			env = append(env, map[string]any{"name": k, "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": name, "key": k}}})
		}
		data[k] = []byte(v)
	}
	vols := []any{pvc("blobs", "berite-blobs")}
	mounts := []any{vm("blobs", outMount, "sandbox/"+c.cfg.Client+"/"+name, false)}
	have := map[string]bool{"blobs": true, "run": false}
	for i, m := range s.Mounts {
		switch {
		case m.Type == "tmpfs":
			v := "tmp-" + strconv.Itoa(i) // counts toward the memory limit, like a container's tmpfs
			vols = append(vols, map[string]any{"name": v, "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": mem}})
			mounts = append(mounts, map[string]any{"name": v, "mountPath": m.Target})
		case m.Type != "bind":
			return nil, nil, fmt.Errorf("sandbox mount type %q", m.Type)
		case m.Source == "/dev/null": // a masked config file: an empty key
			key := "berite-mask-" + strconv.Itoa(i)
			data[key], have["run"] = []byte{}, true
			mounts = append(mounts, vm("run", m.Target, key, true))
		default:
			vol, claim, rel, ro, err := c.claim(m)
			if errors.Is(err, errNoClaim) {
				b, ferr := c.file(m.Source)
				if ferr != nil {
					return nil, nil, ferr
				}
				key := "berite-file-" + strconv.Itoa(i)
				data[key], have["run"] = b, true
				mounts = append(mounts, vm("run", m.Target, key, true))
				continue
			} else if err != nil {
				return nil, nil, err
			}
			if !have[vol] {
				vols, have[vol] = append(vols, pvc(vol, claim)), true
			}
			mounts = append(mounts, vm(vol, m.Target, rel, ro))
		}
	}
	if have["run"] {
		vols = append(vols, map[string]any{"name": "run", "secret": map[string]any{"secretName": name}})
	}
	ctr := map[string]any{
		"name":                     "sandbox",
		"image":                    s.Image,
		"env":                      env,
		"imagePullPolicy":          "IfNotPresent",
		"terminationMessagePolicy": "File",
		"securityContext": map[string]any{
			"runAsUser": uid, "runAsGroup": gid, "runAsNonRoot": true, "readOnlyRootFilesystem": true,
			"allowPrivilegeEscalation": false, "capabilities": map[string]any{"drop": []string{"ALL"}},
			"seccompProfile": map[string]any{"type": "RuntimeDefault"},
		},
		"resources": map[string]any{
			"limits":   map[string]any{"memory": mem, "cpu": "2"},
			"requests": map[string]any{"memory": mem, "cpu": "100m"},
		},
		"volumeMounts": mounts,
	}
	if len(s.Cmd) > 0 { // args, never command: the entrypoint is /berite-exec + the tool
		ctr["args"] = s.Cmd
	}
	spec := map[string]any{
		"restartPolicy":                 "Never",
		"activeDeadlineSeconds":         deadline(ctx),
		"serviceAccountName":            "berite-sandbox",
		"automountServiceAccountToken":  false,
		"enableServiceLinks":            false,
		"terminationGracePeriodSeconds": 5,
		"dnsPolicy":                     "None",
		"dnsConfig":                     map[string]any{"nameservers": []string{"127.0.0.1"}},
		"affinity": map[string]any{"nodeAffinity": map[string]any{"requiredDuringSchedulingIgnoredDuringExecution": map[string]any{
			"nodeSelectorTerms": []any{map[string]any{"matchFields": []any{map[string]any{
				"key": "metadata.name", "operator": "In", "values": []string{c.cfg.Node}}}}}}}},
		"containers": []any{ctr},
		"volumes":    vols,
	}
	if network != "none" && len(s.Hosts) > 0 {
		if spec["hostAliases"], err = aliases(ctx, s.Hosts); err != nil {
			return nil, nil, err
		}
	}
	if c.cfg.UserNS {
		spec["hostUsers"] = false
	}
	meta := map[string]any{"name": name, "labels": map[string]string{
		"berite.dev/sandbox": "1", "berite.dev/client": c.cfg.Client, "berite.dev/net": network}}
	return map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec},
		map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": meta, "data": data}, nil
}

func pvc(name, claim string) map[string]any {
	return map[string]any{"name": name, "persistentVolumeClaim": map[string]any{"claimName": claim}}
}

func vm(vol, path, sub string, ro bool) map[string]any {
	m := map[string]any{"name": vol, "mountPath": path, "readOnly": ro}
	if sub != "" { // "" = the whole volume (the scan root)
		m["subPath"] = sub
	}
	return m
}

// ids parses docker.Spec.User ("uid:gid", both > 0).
func ids(user string) (int, int, error) {
	u, g, _ := strings.Cut(user, ":")
	uid, err1 := strconv.Atoi(u)
	gid, err2 := strconv.Atoi(g)
	if err1 != nil || err2 != nil || uid <= 0 || gid <= 0 {
		return 0, 0, fmt.Errorf("sandbox user %q: want uid:gid, both > 0", user)
	}
	return uid, gid, nil
}

// deadline is activeDeadlineSeconds: the context's time left + 60 s, so the kubelet kills a sandbox a dead worker
// can no longer delete. Without a deadline (dbupdate's import) an hour.
func deadline(ctx context.Context) int64 {
	left := time.Hour
	if d, ok := ctx.Deadline(); ok {
		left = max(time.Until(d), time.Second)
	}
	return int64(left.Seconds()) + 60
}

// aliases resolves hosts with the worker's resolver into hostAliases: the sandbox itself has no DNS.
func aliases(ctx context.Context, hosts []string) ([]any, error) {
	byIP := map[string][]string{}
	var ips []string
	for _, h := range hosts {
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
		if _, err := netip.ParseAddr(h); err == nil || h == "" {
			continue // an address needs no name
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		if err != nil {
			return nil, fmt.Errorf("resolve %s for the sandbox: %w", h, err)
		}
		for _, a := range addrs {
			ip := a.Unmap().String()
			if byIP[ip] == nil {
				ips = append(ips, ip)
			}
			if !slices.Contains(byIP[ip], h) {
				byIP[ip] = append(byIP[ip], h)
			}
		}
	}
	var out []any
	for _, ip := range ips {
		out = append(out, map[string]any{"ip": ip, "hostnames": byIP[ip]})
	}
	return out, nil
}

var errNoClaim = errors.New("not under a claim")

// claim maps a bind under one of the claims to the claim and its subPath. Every path segment is checked with Lstat:
// a symlink the worker or a sandbox left there must not move the mount (the kubelet resolves subPath itself).
func (c *Client) claim(m docker.Mount) (vol, claim, rel string, ro bool, err error) {
	for _, r := range []struct {
		vol, claim, dir string
		ro              bool
	}{
		{"blobs", "berite-blobs", c.cfg.BlobDir, m.ReadOnly},
		// read-only, except dbupdate's Grype import into grype.new
		{"vulndb", "berite-vulndb", c.cfg.VulnDB, m.ReadOnly || c.cfg.Client != "dbupdate" || m.Source != filepath.Join(c.cfg.VulnDB, "grype.new")},
		{"scan-root", c.cfg.ScanRootClaim, c.cfg.ScanRoot, true},
	} {
		if r.dir == "" || r.claim == "" {
			continue
		}
		rel, err := filepath.Rel(r.dir, m.Source)
		if err != nil || !filepath.IsLocal(rel) {
			continue
		}
		if rel == "." { // only the scan root may be mounted whole: subPath "." is no plain path, and it is read-only
			if r.vol != "scan-root" {
				continue
			}
			rel = ""
		}
		p := r.dir
		for seg := range strings.SplitSeq(rel, string(filepath.Separator)) {
			if seg == "" {
				break
			}
			p = filepath.Join(p, seg)
			fi, err := os.Lstat(p)
			if err != nil {
				return "", "", "", false, err
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return "", "", "", false, fmt.Errorf("sandbox mount %s: %s is a symlink", m.Source, p)
			}
		}
		return r.vol, r.claim, filepath.ToSlash(rel), r.ro, nil
	}
	return "", "", "", false, errNoClaim
}

// file reads a CA or key file for the sandbox's Secret: only from the Files dir (the chart mounts berite-files
// there, whose entries are symlinks, so this follows links within it).
func (c *Client) file(src string) ([]byte, error) {
	rel, err := filepath.Rel(c.cfg.Files, src)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("sandbox mount %s: not under the blobs, vulndb or scan-root claim, nor in %s", src, c.cfg.Files)
	}
	f, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("sandbox mount %s: not a regular file", src)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = fmt.Errorf("sandbox mount %s: over %d bytes", src, maxFile)
	}
	return b, err
}

// Internal reports whether a sandbox network is shut: berite-default-deny and berite-sbx-<network> both exist. (On
// Docker it is the network's internal flag; the start-up canary checks the plugin enforces policies at all.)
func (c *Client) Internal(ctx context.Context, network string) (bool, error) {
	if !slices.Contains(nets, network) {
		return false, nil
	}
	for _, p := range []string{"berite-default-deny", "berite-sbx-" + network} {
		err := c.do(ctx, http.MethodGet, "/apis/networking.k8s.io/v1/namespaces/"+url.PathEscape(c.cfg.Namespace)+"/networkpolicies/"+p, nil, nil)
		if notFound(err) {
			return false, nil
		} else if err != nil {
			return false, err
		}
	}
	return true, nil
}

// Members is always empty: a DAST sandbox's policy reaches only the target pods the chart selects, so no stranger
// can share its network. Listing the pods behind each selector would need their specs, env values included.
func (c *Client) Members(context.Context, string) ([]docker.Member, error) { return nil, nil }

// RemoveLeftovers deletes the sandboxes of this client that no run of this process owns: at start, those a dead
// worker left; every 5 minutes, any whose cleanup failed. It walks the out dirs (each made before its Secret and
// Pod) and the client's pods, deletes pod and Secret by name (gone is fine), then the dir.
func (c *Client) RemoveLeftovers(ctx context.Context) (int, error) {
	names := map[string]bool{}
	ents, err := os.ReadDir(c.outDirs())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	for _, e := range ents {
		names[e.Name()] = true
	}
	var pods struct{ Items []podState }
	sel := url.QueryEscape("berite.dev/sandbox=1,berite.dev/client=" + c.cfg.Client)
	if err := c.do(ctx, http.MethodGet, c.path("pods", "")+"?labelSelector="+sel, nil, &pods); err != nil {
		return 0, err
	}
	for _, p := range pods.Items {
		names[p.Metadata.Name] = true
	}
	n := 0
	var errs []error
	for name := range names {
		c.mu.Lock()
		mine := c.active[name]
		c.mu.Unlock()
		if mine || !strings.HasPrefix(name, c.prefix()) {
			continue
		}
		if err := c.remove(ctx, name, false); err != nil {
			errs = append(errs, err) // one stuck name must not keep every later leftover's Secret
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

// remove deletes a sandbox's pod and Secret, then its out dir, which stays as the sweep's marker until both are gone.
// A dir the sandbox made undeletable is only logged: with pod and Secret gone it costs disk, not the run's result.
//
// Unless its container has ended, the pod gets a second to end first: then the API keeps it until the kubelet says that
// its container is dead. Deleted with 0, it is gone at once and its container about 2 s later, when the next scan's server
// may be open already. After every scanner, that wait would cost a repository scan about 20 s.
func (c *Client) remove(ctx context.Context, name string, ended bool) error {
	pod := c.path("pods", name)
	if !ended {
		err := c.do(ctx, http.MethodDelete, pod+"?gracePeriodSeconds=1", nil, nil)
		for end := time.Now().Add(10 * time.Second); err == nil && time.Now().Before(end); { // a dead kubelet never says so
			time.Sleep(c.poll / 10)
			err = c.do(ctx, http.MethodGet, pod, nil, nil)
		}
	}
	for _, p := range []string{pod + "?gracePeriodSeconds=0", c.path("secrets", name)} {
		if err := c.do(ctx, http.MethodDelete, p, nil, nil); err != nil && !notFound(err) {
			return fmt.Errorf("delete sandbox %s: %w", name, err)
		}
	}
	if err := os.RemoveAll(c.outDir(name)); err != nil {
		slog.Warn("sandbox out dir not removed", "dir", c.outDir(name), "err", err)
	}
	return nil
}

func (c *Client) path(kind, name string) string {
	p := "/api/v1/namespaces/" + url.PathEscape(c.cfg.Namespace) + "/" + kind
	if name != "" {
		p += "/" + url.PathEscape(name)
	}
	return p
}

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return fmt.Sprintf("kubernetes api %d: %s", e.status, e.msg) }

// Transient reports an API failure that can clear by itself: a 5xx, a 429 or a failed connection. A policy verdict
// (an admitted negative, a denial by the wrong rule) is never transient.
func Transient(err error) bool {
	var e *apiError
	if errors.As(err, &e) {
		return e.status >= 500 || e.status == http.StatusTooManyRequests
	}
	var ne net.Error
	return errors.As(err, &ne)
}

// ErrDenied is in the chain of Run's error when the cluster refused the sandbox itself (an admission policy, Pod
// Security, RBAC, an invalid spec): the same spec is refused again, so a retry can't help.
var ErrDenied = errors.New("the cluster refused the sandbox")

// denied adds ErrDenied to a create's 403 or 422; a quota refusal is left out (it clears when a sandbox ends).
func denied(err error) error {
	var e *apiError
	if errors.As(err, &e) && (e.status == http.StatusUnprocessableEntity || e.status == http.StatusForbidden && !strings.Contains(e.msg, "exceeded quota")) {
		return fmt.Errorf("%w: %w", ErrDenied, err)
	}
	return err
}

// create posts obj. Sandboxes that start at once all update the namespace's quota; the API server answers 409 to the one
// that loses that race, before it stores anything, so that create is sent again, up to 5 times in about 3 to 6 seconds.
// A name that exists is a 409 too, and final.
func (c *Client) create(ctx context.Context, kind string, obj any) error {
	for try := 0; ; try++ {
		err := c.do(ctx, http.MethodPost, c.path(kind, ""), obj, nil)
		var e *apiError
		if try == 5 || !errors.As(err, &e) || e.status != http.StatusConflict || !strings.Contains(e.msg, "resourcequotas") {
			return denied(err)
		}
		wait := c.poll / 10 << try
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait + mrand.N(wait)): // jitter, so the losers don't meet again
		}
	}
}

func notFound(err error) bool {
	var e *apiError
	return errors.As(err, &e) && e.status == http.StatusNotFound
}

// do sends one API request. The ServiceAccount token is read from its file on every request (the kubelet rotates the
// projected token); a 401 reads it once more and retries, in case it rotated between the read and the call.
func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var b []byte
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return err
		}
	}
	for retry := true; ; retry = false {
		tok, err := os.ReadFile(c.token)
		if err != nil {
			return err
		}
		r, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(b))
		if err != nil {
			return err
		}
		r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
		r.Header.Set("Accept", "application/json")
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.hc.Do(r)
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusUnauthorized && retry {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			var st struct{ Message string }
			json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&st)
			return &apiError{resp.StatusCode, st.Message}
		}
		if out != nil {
			return json.NewDecoder(resp.Body).Decode(out)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		return err
	}
}
