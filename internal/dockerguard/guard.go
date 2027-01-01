// Package dockerguard is the docker-guard role: the only process with the Docker socket. It serves
// the Docker Engine API on a unix socket each to the worker and dbupdate, but only the calls internal/docker makes.
// Every container-create body is checked against the allow-list A1–A13 (see check) and forwarded re-encoded from the
// checked struct. Container calls work only on containers the guard created (its label). Anything else gets 403.
// Files under the blobs and vulndb dirs (writable by worker or dbupdate) reach a sandbox only as a subpath of their
// named volume, never as a bind: Docker resolves a subpath at start without following symlinks out.
package dockerguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

const (
	api   = "/v1.45/"         // internal/docker's API version (1.45: VolumeOptions.Subpath); any other prefix is refused
	Label = "io.berite.guard" // set by the guard on every container it creates; only those can be used afterwards
	// A11 caps, sized for Prowler's sandbox (4 GiB, 1024 pids); the other sandboxes use 1 GiB / 256.
	maxMemory, maxPids, maxNanoCPUs = 4 << 30, 1024, 2_000_000_000
	maxBody                         = 128 << 10 // the largest real body (Prowler with cloud Env) is a few KiB
	maxCreates                      = 4         // bodies read at once: 4 × maxBody stays far below the guard's 32 MiB
)

var (
	userRe  = regexp.MustCompile(`^[1-9][0-9]{0,9}:[1-9][0-9]{0,9}$`) // A2: numeric, uid and gid never 0
	idRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	fullID  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	imageID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	refPart = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:@-]*$`) // one path segment of an image reference
)

// createBody is every field internal/docker sends to POST /containers/create, nothing more: decoding with
// DisallowUnknownFields refuses any other field (Privileged, CapAdd, Binds, Devices, PidMode, Runtime, …).
type createBody struct {
	Image           string
	Cmd             []string
	Env             []string // not checked (Prowler's cloud credentials travel here: never logged)
	User            string
	NetworkDisabled bool
	HostConfig      struct {
		NetworkMode    string
		ReadonlyRootfs bool
		CapDrop        []string
		SecurityOpt    []string
		Mounts         []mount
		Memory         int64
		MemorySwap     int64
		NanoCpus       int64
		PidsLimit      int64
		LogConfig      struct{ Type string }
	}
	Labels map[string]string
}

// mount is docker.Mount as the guard forwards it: a bind under a volume dir goes as that volume + subpath. A client
// may not send VolumeOptions itself.
type mount struct {
	docker.Mount
	VolumeOptions *volumeOptions `json:",omitempty"`
}

type volumeOptions struct {
	NoCopy  bool // never copy the image's files at Target into the volume
	Subpath string
}

// Only is an image that runs on one network and nowhere else, and that network, where no other image runs.
type Only struct{ Image, Network string }

// Vol is a named volume and the dir it is mounted at in the guard, the worker and dbupdate (the same path in all).
type Vol struct{ Dir, Name string }

type vol struct {
	root, name string
	rw         bool
}

// Guard holds the allow-lists. A bind source must resolve under a volume dir (blobs: any; vulndb: read-only, but for
// the exact paths, dbupdate's grype.new) or under one of ro (read-only bind mounts only).
type Guard struct {
	images, networks, ro, exact []string
	only                        Only
	vols                        []vol
	deny                        []int // the guard's supplementary groups (docker): never a sandbox's gid
	sem                         chan struct{}
	own                         string // this guard's Label value: a socket can use only the containers it created
	up                          *http.Client
	proxy                       *httputil.ReverseProxy
}

// New builds a guard that forwards to upstream (the real Docker socket). Roots are resolved here (Abs +
// EvalSymlinks); one that doesn't exist is left out, so mounts under it are refused. An exact path need not exist
// yet: only its parent is resolved, and a source matches it only if the path itself is no symlink. own is the Label
// value the guard sets and accepts: one per socket, so a client controls only the containers it created. only's image
// and network must be in images and networks too.
func New(upstream http.RoundTripper, images, networks []string, only Only, ro []string, blobs, vulndb Vol, exact []string, own string) *Guard {
	resolve := func(roots []string) (out []string) {
		for _, r := range roots {
			if r == "" {
				continue
			}
			p, err := filepath.Abs(r)
			if err == nil {
				p, err = filepath.EvalSymlinks(p)
			}
			if err != nil {
				slog.Warn("docker-guard: bind root left out", "root", r, "err", err)
				continue
			}
			out = append(out, p)
		}
		return out
	}
	g := &Guard{images: images, networks: networks, only: only, ro: resolve(ro), sem: make(chan struct{}, maxCreates), own: own, up: &http.Client{Transport: upstream}}
	for _, v := range []Vol{blobs, vulndb} {
		for _, r := range resolve([]string{v.Dir}) {
			g.vols = append(g.vols, vol{r, v.Name, v == blobs})
		}
	}
	groups, err := os.Getgroups()
	if err != nil {
		slog.Warn("docker-guard: supplementary groups unreadable", "err", err)
	}
	for _, gid := range groups {
		if gid != os.Getgid() {
			g.deny = append(g.deny, gid)
		}
	}
	for _, p := range exact {
		for _, d := range resolve([]string{filepath.Dir(p)}) {
			g.exact = append(g.exact, filepath.Join(d, filepath.Base(p)))
		}
	}
	g.proxy = &httputil.ReverseProxy{Transport: upstream, FlushInterval: -1, // logs?follow=1 streams
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.Host = "http", "docker", "docker"
			pr.Out.Header = http.Header{} // no client header reaches Docker (X-Registry-Auth, Upgrade, …)
			if pr.Out.ContentLength > 0 {
				pr.Out.Header.Set("Content-Type", "application/json")
			}
		}}
	return g
}

// OwnVolumes returns the named volume mounted at each dir in the guard's own container (found by its hostname). It
// fails if one is missing or not a named volume, so the guard never starts without them.
func OwnVolumes(ctx context.Context, upstream http.RoundTripper, dirs ...string) ([]Vol, error) {
	host, err := os.Hostname()
	if err != nil || !idRe.MatchString(host) {
		return nil, fmt.Errorf("hostname %q (%v)", host, err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+api+"containers/"+host+"/json", nil)
	resp, err := (&http.Client{Transport: upstream}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("inspect own container %q: %d (docker-guard runs only as a container)", host, resp.StatusCode)
	}
	var ct struct {
		Mounts []struct{ Type, Name, Destination string }
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&ct); err != nil {
		return nil, err
	}
	vols := make([]Vol, len(dirs))
	for i, d := range dirs {
		for _, m := range ct.Mounts {
			if m.Destination == d && m.Type == "volume" && m.Name != "" {
				vols[i] = Vol{d, m.Name}
			}
		}
		if vols[i].Name == "" {
			return nil, fmt.Errorf("%s must be a named volume mounted in docker-guard", d)
		}
	}
	return vols, nil
}

// Serve listens on the unix socket path (mode 0600: worker and dbupdate run as the same uid) until ctx ends.
func Serve(ctx context.Context, path string, g *Guard) error {
	os.Remove(path) // a socket left by the last run
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return err
	}
	srv := &http.Server{Handler: g, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	slog.Info("docker-guard listening", "socket", path, "images", len(g.images), "networks", g.networks, "ro", g.ro, "volumes", g.vols)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// get asks Docker for u while r's caller waits: a health check that gave up must not leave a request to a hung Docker.
func (g *Guard) get(r *http.Request, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	return g.up.Do(req)
}

func (g *Guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.RequestURI == "/healthz" { // `berite healthcheck`: up and Docker answers
		resp, err := g.get(r, "http://docker/_ping")
		if err == nil {
			resp.Body.Close()
		}
		if err != nil || resp.StatusCode != http.StatusOK {
			http.Error(w, "docker unreachable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok\n"))
		return
	}
	if err := g.serve(w, r); err != nil {
		var nf notFound
		code := http.StatusForbidden
		if errors.As(err, &nf) {
			code = http.StatusNotFound
		} else {
			slog.Warn("docker-guard: refused", "method", r.Method, "path", r.URL.Path, "why", err) // never the body (Env)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]string{"message": "docker-guard: " + err.Error()})
	}
}

type notFound struct{}

func (notFound) Error() string { return "no such container" }

// serve forwards an allowed request (or answers it) and returns nil, or returns why it is refused.
func (g *Guard) serve(w http.ResponseWriter, r *http.Request) error {
	// Docker's router unescapes and cleans paths; ours must have nothing to unescape or clean, so both see one path. A
	// query is matched exactly per endpoint, or parsed (the container list).
	if path, _, _ := strings.Cut(r.RequestURI, "?"); !strings.HasPrefix(path, api) || strings.ContainsAny(path, "%\\") || r.URL.RawPath != "" {
		return errors.New("path must start with " + api + " and have no escapes")
	}
	seg := strings.Split(strings.TrimPrefix(r.URL.Path, api), "/")
	for _, s := range seg {
		if s == "" || s == "." || s == ".." {
			return errors.New("empty or dot path segment")
		}
	}
	if r.Header.Get("Upgrade") != "" {
		return errors.New("no protocol upgrades (attach/exec)")
	}
	q, n := r.URL.RawQuery, len(seg)
	if r.Method == http.MethodPost && q == "" && n == 2 && seg[0] == "containers" && seg[1] == "create" {
		return g.create(w, r)
	}
	if r.ContentLength != 0 {
		return errors.New("no request body allowed here")
	}
	switch {
	case r.Method == http.MethodGet && q == "" && n == 2 && seg[0] == "networks":
		if !slices.Contains(g.networks, seg[1]) {
			return fmt.Errorf("network %q is not a Berite network", seg[1])
		}
	case r.Method == http.MethodGet && q == "" && n == 3 && seg[0] == "images" && seg[2] == "get":
		if !imageID.MatchString(seg[1]) {
			return errors.New("image export takes an image ID (sha256:<hex>)")
		}
	case r.Method == http.MethodGet && q == "" && n >= 3 && seg[0] == "images" && seg[n-1] == "json":
		for _, s := range seg[1 : n-1] {
			if !refPart.MatchString(s) {
				return errors.New("bad image reference")
			}
		}
	case r.Method == http.MethodGet && n == 2 && seg[0] == "containers" && seg[1] == "json":
		return g.list(w, r)
	case seg[0] == "containers" && (n == 2 || n == 3) && idRe.MatchString(seg[1]):
		op := r.Method + " " + strings.Join(seg[2:], "")
		want, ok := map[string]string{"GET json": "", "POST start": "", "POST wait": "",
			"GET logs": "follow=1&stdout=1&stderr=1", "DELETE ": "force=1"}[op]
		if !ok || q != want {
			return fmt.Errorf("%s /containers/{id}/%s?%s is not allowed", r.Method, strings.Join(seg[2:], ""), q)
		}
		rest := ""
		if n == 3 {
			rest = "/" + seg[2]
		}
		return g.container(w, r, seg[1], rest)
	default:
		return errors.New("endpoint not allowed")
	}
	g.proxy.ServeHTTP(w, r)
	return nil
}

// container serves a call on one container (rest: "", "/start", "/json", …): in full only if the guard created it.
// The one exception is inspect (GET json) of another container, which the worker needs for the DAST network check
// (Member): it gets only the name, the io.berite.sandbox/worker labels and the endpoints on Berite networks,
// never Env or mounts.
func (g *Guard) container(w http.ResponseWriter, r *http.Request, id, rest string) error {
	resp, err := g.get(r, "http://docker"+api+"containers/"+id+"/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return notFound{}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return fmt.Errorf("inspect: %d %v", resp.StatusCode, err)
	}
	var ct struct {
		Id              string
		Name            string
		Config          struct{ Labels map[string]string }
		NetworkSettings struct {
			Networks map[string]struct {
				Aliases, DNSNames            []string
				IPAddress, GlobalIPv6Address string
			}
		}
	}
	if err := json.Unmarshal(raw, &ct); err != nil || !fullID.MatchString(ct.Id) {
		return fmt.Errorf("inspect: bad reply (%v)", err)
	}
	own := ct.Config.Labels[Label] == g.own
	if rest == "/json" {
		if !own {
			for k := range ct.NetworkSettings.Networks {
				if !slices.Contains(g.networks, k) {
					delete(ct.NetworkSettings.Networks, k)
				}
			}
			labels := map[string]string{}
			for _, k := range []string{"io.berite.sandbox", "io.berite.worker"} {
				if v, ok := ct.Config.Labels[k]; ok {
					labels[k] = v
				}
			}
			ct.Config.Labels = labels
			raw, _ = json.Marshal(ct)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(raw)
		return nil
	}
	if !own {
		return errors.New("container was not created through this docker-guard socket")
	}
	r.URL.Path = api + "containers/" + ct.Id + rest // by full ID: a name or prefix can't switch targets
	g.proxy.ServeHTTP(w, r)
	return nil
}

// list serves the worker's sweep of sandboxes left by an earlier run of it: GET /containers/json?all=1 with
// filters {"label": ["io.berite.sandbox=1", "io.berite.worker=<id>"]} and nothing else. Docker gets that filter plus
// the guard's own label, and the client gets only the IDs (no mounts, commands or labels of any container). To them come
// all sandboxes of this guard on a network: a recreated worker (`up -d`) has a new id, and a sandbox that only the last
// one knew would reach the next scan's server, with the login of its own scan.
func (g *Guard) list(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	var f map[string][]string
	if len(q) != 2 || q.Get("all") != "1" || len(q["all"]) != 1 || len(q["filters"]) != 1 || json.Unmarshal([]byte(q.Get("filters")), &f) != nil ||
		len(f) != 1 || len(f["label"]) != 2 || f["label"][0] != "io.berite.sandbox=1" ||
		!strings.HasPrefix(f["label"][1], "io.berite.worker=") || !idRe.MatchString(strings.TrimPrefix(f["label"][1], "io.berite.worker=")) {
		return errors.New(`container list takes only all=1&filters={"label":["io.berite.sandbox=1","io.berite.worker=<id>"]}`)
	}
	own := Label + "=" + g.own
	out := []map[string]string{}
	for _, f := range []map[string][]string{{"label": append(f["label"], own)}, {"label": {"io.berite.sandbox=1", own}, "network": g.networks}} {
		fb, _ := json.Marshal(f)
		resp, err := g.get(r, "http://docker"+api+"containers/json?all=1&filters="+url.QueryEscape(string(fb)))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var cs []struct{ Id string }
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("list: %d", resp.StatusCode)
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&cs); err != nil { // ~2,000 summaries
			return fmt.Errorf("list: %w", err)
		}
		for _, c := range cs {
			if fullID.MatchString(c.Id) && !slices.ContainsFunc(out, func(o map[string]string) bool { return o["Id"] == c.Id }) {
				out = append(out, map[string]string{"Id": c.Id})
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(out)
}

func (g *Guard) create(w http.ResponseWriter, r *http.Request) error {
	select { // taken before the body is read, so parallel bodies can't OOM the guard
	case g.sem <- struct{}{}:
		defer func() { <-g.sem }()
	default:
		return errors.New("busy: too many container creates at once")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	var b createBody
	if err := dec.Decode(&b); err != nil {
		return fmt.Errorf("create body: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("create body: trailing data")
	}
	if err := g.check(r.Context(), &b); err != nil {
		return err
	}
	b.Labels[Label] = g.own
	body, err := json.Marshal(&b) // never the raw bytes: case-folded or duplicate keys can't reach Docker
	if err != nil {
		return err
	}
	r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
	g.proxy.ServeHTTP(w, r)
	return nil
}

// check applies the allow-list A1–A13 (the codes in its errors) to a decoded create body and replaces each bind source with its resolved path.
func (g *Guard) check(ctx context.Context, b *createBody) error {
	h := &b.HostConfig
	switch {
	case !slices.Contains(g.images, b.Image):
		return fmt.Errorf("A1: image %q is not a Berite scanner image", b.Image)
	case !g.user(b.User):
		return errors.New("A2: User must be a numeric uid:gid in 1..2147483647, the gid not one of the guard's supplementary groups")
	case !slices.Equal(h.CapDrop, []string{"ALL"}):
		return errors.New(`A4: CapDrop must be ["ALL"]`)
	case !slices.Equal(h.SecurityOpt, []string{"no-new-privileges"}):
		return errors.New(`A5: SecurityOpt must be ["no-new-privileges"]`)
	case !h.ReadonlyRootfs:
		return errors.New("A6: ReadonlyRootfs must be true")
	case h.Memory <= 0 || h.Memory > maxMemory || h.PidsLimit <= 0 || h.PidsLimit > maxPids || h.NanoCpus <= 0 || h.NanoCpus > maxNanoCPUs:
		return errors.New("A11: Memory, PidsLimit and NanoCpus must be set and within the caps")
	case h.MemorySwap != h.Memory:
		return errors.New("A11: MemorySwap must equal Memory (no swap)")
	case h.LogConfig.Type != "json-file":
		return errors.New("A12: LogConfig.Type must be json-file")
	case b.Labels["io.berite.sandbox"] != "1":
		return errors.New("A13: label io.berite.sandbox=1 missing")
	}
	for k := range b.Labels {
		if k != "io.berite.sandbox" && k != "io.berite.worker" {
			return fmt.Errorf("A13: label %q not allowed", k)
		}
	}
	if (b.Image == g.only.Image) != (h.NetworkMode == g.only.Network) {
		return fmt.Errorf("A7: image %q must not run on network %q", b.Image, h.NetworkMode)
	}
	if h.NetworkMode == "none" {
		if !b.NetworkDisabled {
			return errors.New("A7: NetworkMode none needs NetworkDisabled")
		}
	} else if b.NetworkDisabled || !slices.Contains(g.networks, h.NetworkMode) {
		return fmt.Errorf("A7: network %q is not none or a Berite network", h.NetworkMode)
	} else if internal, err := g.internal(ctx, h.NetworkMode); err != nil || !internal {
		return fmt.Errorf("A7: network %q must exist and be internal (%v)", h.NetworkMode, err)
	}
	for i := range h.Mounts {
		if err := g.mount(&h.Mounts[i]); err != nil {
			return fmt.Errorf("A9: mount %d: %w", i, err)
		}
	}
	return nil
}

// user is A2: a numeric uid:gid, both in 1..2^31-1 (runc's range), the gid not one of the guard's supplementary
// groups (DOCKER_GID in compose).
func (g *Guard) user(u string) bool {
	uid, gid, _ := strings.Cut(u, ":")
	_, err := strconv.ParseInt(uid, 10, 32)
	n, err2 := strconv.ParseInt(gid, 10, 32)
	return userRe.MatchString(u) && err == nil && err2 == nil && !slices.Contains(g.deny, int(n))
}

func (g *Guard) internal(ctx context.Context, network string) (bool, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+api+"networks/"+network, nil)
	resp, err := g.up.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var n struct{ Internal bool }
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("inspect: %d", resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&n)
	return n.Internal, err
}

// mount allows a tmpfs, or a bind whose source resolves under a root. Under a volume dir it is forwarded as that
// volume + subpath (read-only in vulndb, but for g.exact); under g.ro as a read-only bind of the resolved path.
func (g *Guard) mount(m *mount) error {
	if !filepath.IsAbs(m.Target) || filepath.Clean(m.Target) != m.Target {
		return errors.New("target must be a clean absolute path")
	}
	if m.VolumeOptions != nil {
		return errors.New("VolumeOptions not allowed")
	}
	switch m.Type {
	case "tmpfs":
		if m.Source != "" {
			return errors.New("tmpfs has no source")
		}
		return nil
	case "bind":
	default:
		return fmt.Errorf("type %q not allowed", m.Type)
	}
	if m.TmpfsOptions != nil || !filepath.IsAbs(m.Source) || filepath.Clean(m.Source) != m.Source {
		return errors.New("bind source must be a clean absolute path")
	}
	real, err := filepath.EvalSymlinks(m.Source)
	if err != nil {
		return errors.New("bind source does not resolve")
	}
	// The worker can write blobs (clones are in there) and dbupdate the vulndb, so either could swap a checked dir for
	// a symlink before start. Those go as a volume subpath, which Docker resolves at start without leaving
	// the volume. A bind stays only for roots no client can write.
	for _, v := range g.vols {
		rel, ok := under(v.root, real)
		switch {
		case !ok:
			continue
		case rel == ".":
			return errors.New("a volume dir itself can't be mounted")
		case !v.rw && !m.ReadOnly && !slices.Contains(g.exact, real):
			return errors.New("bind source in the vuln DB must be mounted read-only")
		}
		m.Type, m.Source, m.VolumeOptions = "volume", v.name, &volumeOptions{NoCopy: true, Subpath: rel}
		return nil
	}
	switch {
	case !slices.ContainsFunc(g.ro, func(r string) bool { _, ok := under(r, real); return ok }):
		return errors.New("bind source is outside the scan root, vuln-data and blob dirs")
	case !m.ReadOnly:
		return errors.New("bind source under a read-only root must be mounted read-only")
	}
	m.Source = real
	return nil
}

// under returns p relative to root, and whether p is root or under it (Rel: /scan-evil is not under /scan).
func under(root, p string) (string, bool) {
	rel, err := filepath.Rel(root, p)
	return rel, err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}
