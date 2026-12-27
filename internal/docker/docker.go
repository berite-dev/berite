// Package docker is a minimal Docker Engine API client over the unix socket (stdlib net/http, no SDK).
// It only does what a scan needs: create, start, stream logs, wait, remove. It never pulls: a scanner image
// must already be on the host (compose builds them).
package docker

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

const api = "http://docker/v1.45" // API 1.45 = Docker Engine 26+ (volume Subpath); host part is ignored for unix sockets

// Client talks to one Docker Engine. id labels every sandbox it starts (io.berite.worker), so the DAST member check
// exempts only this process's own sandboxes, not any container that carries io.berite.sandbox=1. In a
// container with Docker's default hostname (its short ID), id is that hostname: the same after a restart of that
// container, so RemoveLeftovers finds the sandboxes an earlier run of it left; elsewhere it is random.
type Client struct {
	hc *http.Client
	id string
}

var shortID = regexp.MustCompile(`^[0-9a-f]{12}$`)

func New(socket string) *Client {
	id := rand.Text()
	if h, err := os.Hostname(); err == nil && shortID.MatchString(h) {
		id = h
	}
	return &Client{id: id, hc: &http.Client{Transport: Transport(socket)}}
}

// RemoveLeftovers force-removes every sandbox labelled with this Client's id: at start, those are left by an earlier
// run of this worker that died mid-scan (OOM-killed), which Run never removed; before a scan, those Docker made after
// Run stopped waiting for them. Never during a Run: it takes that sandbox too. It returns how many it removed.
func (c *Client) RemoveLeftovers(ctx context.Context) (int, error) {
	f, _ := json.Marshal(map[string][]string{"label": {"io.berite.sandbox=1", "io.berite.worker=" + c.id}})
	var cs []struct{ Id string }
	if err := c.do(ctx, http.MethodGet, "/containers/json?all=1&filters="+url.QueryEscape(string(f)), nil, &cs); err != nil {
		return 0, err
	}
	for i, ct := range cs {
		if err := c.do(ctx, http.MethodDelete, "/containers/"+url.PathEscape(ct.Id)+"?force=1", nil, nil); err != nil {
			return i, err
		}
	}
	return len(cs), nil
}

// Transport sends every request to the Docker Engine on the unix socket (the URL's host is ignored).
func Transport(socket string) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
		MaxIdleConns:    2,
		IdleConnTimeout: 30 * time.Second, // don't keep sockets open between rare scans
	}
}

// Mount is a bind (or tmpfs) mount (HostConfig.Mounts); unlike Binds it has no "src:dst:ro" parsing, so paths
// may contain ':'. A tmpfs mount has no Source.
type Mount struct {
	Type         string
	Source       string `json:",omitempty"`
	Target       string
	ReadOnly     bool
	TmpfsOptions *Tmpfs `json:",omitempty"`
}

type Tmpfs struct{ Mode uint32 }

// Tmp is a scratch /tmp (sticky, world-writable like the --tmpfs default; the API default is not writable for a
// non-root user). It lives in the container's memory limit and is gone with the container.
var Tmp = Mount{Type: "tmpfs", Target: "/tmp", TmpfsOptions: &Tmpfs{Mode: 0o1777}}

// Spec is the sandbox for one scanner run (self-hosted single node).
type Spec struct {
	Image  string
	Cmd    []string
	Env    []string
	User   string // "uid:gid", never root
	Mounts []Mount
	// Network is the docker network a DAST scanner joins; "" = no network at all (every static scanner).
	Network string
	Memory  int64 // the sandbox's memory cap in bytes; 0 = 1 GiB
	Pids    int64 // the sandbox's process/thread cap; 0 = 256 (Prowler's thread pools need more)
	// Hosts are the names a networked sandbox must resolve (its proxy or DAST target). Docker's network DNS does
	// that; a Kubernetes sandbox has no DNS, so the worker resolves them into its /etc/hosts.
	Hosts []string
	// Stderr, if set, gets all of the tool's stderr; Run returns only its tail.
	Stderr io.Writer
	// OOMKilled, if set, becomes true when the kernel killed a child of the tool at the memory limit and the tool still
	// exited 0; any other such kill is ErrOOMKilled.
	OOMKilled *bool
}

// Internal reports whether the named network is `internal` (no route off its bridge), the precondition for
// giving a DAST sandbox a network.
func (c *Client) Internal(ctx context.Context, network string) (bool, error) {
	var n struct{ Internal bool }
	err := c.do(ctx, http.MethodGet, "/networks/"+url.PathEscape(network), nil, &n)
	return n.Internal, err
}

// Labels are the labels of every sandbox this Client starts.
func (c *Client) Labels() map[string]string {
	return map[string]string{"io.berite.sandbox": "1", "io.berite.worker": c.id}
}

// Member is a running container on a network: the names it answers to there (container name, aliases, DNS names,
// its IPv4 and global IPv6 address) and whether it is a sandbox this Client started (io.berite.worker = its id).
type Member struct {
	Names   []string
	Sandbox bool
}

// Members lists the running containers on network (the worker checks who a DAST scan could reach).
func (c *Client) Members(ctx context.Context, network string) ([]Member, error) {
	var n struct {
		Name       string
		Containers map[string]struct{}
	}
	if err := c.do(ctx, http.MethodGet, "/networks/"+url.PathEscape(network), nil, &n); err != nil {
		return nil, err
	}
	var out []Member
	for id := range n.Containers {
		var ct struct {
			Name            string
			Config          struct{ Labels map[string]string }
			NetworkSettings struct {
				Networks map[string]struct {
					Aliases, DNSNames            []string
					IPAddress, GlobalIPv6Address string
				}
			}
		}
		err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil, &ct)
		if e, ok := err.(*apiError); ok && e.status == http.StatusNotFound {
			continue // gone since the network listed it
		} else if err != nil {
			return nil, err
		}
		ep := ct.NetworkSettings.Networks[n.Name]
		v6 := "" // canonical, the form BERITE_DAST_TARGETS keeps; a zone stays on, so it never matches a target
		if a, err := netip.ParseAddr(ep.GlobalIPv6Address); err == nil {
			v6 = a.String()
		}
		out = append(out, Member{Names: slices.Concat([]string{strings.TrimPrefix(ct.Name, "/"), ep.IPAddress, v6}, ep.Aliases, ep.DNSNames),
			Sandbox: ct.Config.Labels["io.berite.sandbox"] == "1" && ct.Config.Labels["io.berite.worker"] == c.id})
	}
	return out, nil
}

// Run starts the container, streams its stdout into stdout() and returns the exit code.
// The container is always removed, also on timeout or error.
func (c *Client) Run(ctx context.Context, s Spec, stdout func(io.Reader) error) (exit int, stderr string, err error) {
	// Not tied to ctx: a create cut off after Docker made the container leaves no id to remove; start(ctx) stops it.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	id, err := c.create(cctx, s)
	cancel()
	if err != nil {
		return 0, "", err
	}
	defer func() {
		rctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if rerr := c.do(rctx, http.MethodDelete, "/containers/"+id+"?force=1", nil, nil); rerr != nil && err == nil {
			err = rerr
		}
	}()
	if err := c.do(ctx, http.MethodPost, "/containers/"+id+"/start", nil, nil); err != nil {
		return 0, "", err
	}
	// follow=1 streams until the container exits, so we parse while it runs.
	resp, err := c.req(ctx, http.MethodGet, "/containers/"+id+"/logs?follow=1&stdout=1&stderr=1", nil)
	if err != nil {
		return 0, "", err
	}
	dm := &demux{r: resp.Body, all: cmp.Or(s.Stderr, io.Discard)}
	perr := stdout(dm)
	if perr == nil {
		_, perr = io.Copy(io.Discard, dm) // drain trailing output so stderr is complete
	}
	resp.Body.Close()
	var w struct{ StatusCode int }
	if cause := context.Cause(ctx); perr != nil && cause != nil {
		// The HTTP client closed the stream for ctx; a parser that read on after the first error (json.Decoder.More
		// drops it) would report only the closed socket.
		why := "the scan was canceled"
		if errors.Is(cause, context.DeadlineExceeded) {
			why = "the scan ran out of time"
		}
		return 0, dm.stderr.String(), fmt.Errorf("output cut off, %s: %w", why, cause)
	}
	if perr != nil {
		// Output ended early, so the container has stopped: its exit code may explain the bad output.
		if errors.Is(perr, io.EOF) || errors.Is(perr, io.ErrUnexpectedEOF) {
			c.do(ctx, http.MethodPost, "/containers/"+id+"/wait", nil, &w)
		}
		return w.StatusCode, dm.stderr.String(), c.oom(ctx, id, w.StatusCode, s.OOMKilled, perr) // deferred force-remove kills it
	}
	if err := c.do(ctx, http.MethodPost, "/containers/"+id+"/wait", nil, &w); err != nil {
		return 0, dm.stderr.String(), err
	}
	return w.StatusCode, dm.stderr.String(), c.oom(ctx, id, w.StatusCode, s.OOMKilled, nil)
}

// ErrOOMKilled: the kernel killed the container at its memory limit.
var ErrOOMKilled = errors.New("killed at the container's memory limit")

// oom returns ErrOOMKilled if the stopped container failed because the kernel killed it (or a child, e.g. Opengrep's
// core: exit 2) at its memory limit, else err. A killed child the tool survived (exit 0) sets killed, if given.
func (c *Client) oom(ctx context.Context, id string, exit int, killed *bool, err error) error {
	var st struct{ State struct{ OOMKilled bool } }
	if exit == 0 && killed == nil || c.do(ctx, http.MethodGet, "/containers/"+id+"/json", nil, &st) != nil || !st.State.OOMKilled {
		return err
	}
	if exit != 0 {
		return ErrOOMKilled
	}
	*killed = true
	return err
}

// ErrNoImage: no image by that name or ID in the host's Docker (image scans never pull).
var ErrNoImage = errors.New("no such image")

// ImageID inspects a local image (GET /images/{ref}/json, read-only) and returns its ID (sha256:…). ref must be
// validated by the caller: it goes into the URL path as is (Docker routes /images/{name:.*}/json).
func (c *Client) ImageID(ctx context.Context, ref string) (string, error) {
	var img struct{ Id string }
	err := c.do(ctx, http.MethodGet, "/images/"+ref+"/json", nil, &img)
	if e, ok := err.(*apiError); ok && e.status == http.StatusNotFound {
		return "", ErrNoImage
	}
	return img.Id, err
}

// VolumeExists inspects a volume by name (GET /volumes/{name}, read-only): 200 true, 404 false, anything else an error.
func (c *Client) VolumeExists(ctx context.Context, name string) (bool, error) {
	err := c.do(ctx, http.MethodGet, "/volumes/"+url.PathEscape(name), nil, nil)
	if e, ok := err.(*apiError); ok {
		if e.status == http.StatusNotFound {
			return false, nil
		}
		return false, fmt.Errorf("docker api %d", e.status) // status only: migrate logs this error
	}
	return err == nil, err
}

// ExportImage streams `docker save` of one image (GET /images/{id}/get, read-only) into w, at most max bytes.
func (c *Client) ExportImage(ctx context.Context, id string, w io.Writer, max int64) error {
	resp, err := c.req(ctx, http.MethodGet, "/images/"+id+"/get", nil)
	if e, ok := err.(*apiError); ok && e.status == http.StatusNotFound {
		return ErrNoImage
	}
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if n, err := io.Copy(w, io.LimitReader(resp.Body, max+1)); err != nil {
		return err
	} else if n > max {
		return fmt.Errorf("image export over %d bytes", max)
	}
	return nil
}

func (c *Client) create(ctx context.Context, s Spec) (string, error) {
	network := cmp.Or(s.Network, "none")
	body := map[string]any{
		"Image":           s.Image,
		"Cmd":             s.Cmd,
		"Env":             s.Env,
		"User":            s.User,
		"NetworkDisabled": network == "none",
		"HostConfig": map[string]any{
			"NetworkMode":    network,
			"ReadonlyRootfs": true,
			"CapDrop":        []string{"ALL"},
			"SecurityOpt":    []string{"no-new-privileges"},
			"Mounts":         s.Mounts,
			"Memory":         cmp.Or(s.Memory, 1<<30),
			"MemorySwap":     cmp.Or(s.Memory, 1<<30), // = Memory: no swap, like a Kubernetes pod, so a limit means the same on every host
			"NanoCpus":       2_000_000_000,
			"PidsLimit":      cmp.Or(s.Pids, 256),
			"LogConfig":      map[string]any{"Type": "json-file"}, // logs API needs a readable driver
		},
		"Labels": c.Labels(),
	}
	var out struct{ Id string }
	err := c.do(ctx, http.MethodPost, "/containers/create", body, &out)
	// Never pull a missing image: a registry call is an unlisted outbound destination. A 404 can also
	// be a missing network, so the image is inspected before blaming it.
	if e, ok := err.(*apiError); ok && e.status == http.StatusNotFound {
		if _, ierr := c.ImageID(ctx, s.Image); errors.Is(ierr, ErrNoImage) {
			return "", fmt.Errorf("scanner image %s is missing; run docker compose up -d with its profile (cloud, artemis) in COMPOSE_PROFILES", s.Image)
		}
	}
	return out.Id, err
}

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return fmt.Sprintf("docker api %d: %s", e.status, e.msg) }

// req sends a request and returns the response if the status is 2xx.
func (c *Client) req(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, api+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(r)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		var m struct{ Message string }
		json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&m)
		return nil, &apiError{resp.StatusCode, m.Message}
	}
	return resp, nil
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	resp, err := c.req(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out != nil {
		// an image's author writes most of an inspect answer (labels, env): 4 MiB, like docker-guard's own reads
		lr := &io.LimitedReader{R: resp.Body, N: 4 << 20}
		err := json.NewDecoder(lr).Decode(out)
		if err != nil && lr.N == 0 {
			err = fmt.Errorf("%s %s: Docker's answer is over 4 MiB", method, path)
		}
		return err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

// demux reads Docker's multiplexed log stream (8-byte frame headers, no TTY) and yields only stdout.
// The last 2 KiB of stderr are kept: where a tool's error or final summary is. All of it goes to all.
type demux struct {
	r      io.Reader
	left   int // stdout bytes remaining in the current frame
	all    io.Writer
	stderr bytes.Buffer
	hdr    [8]byte
}

func (d *demux) Read(p []byte) (int, error) {
	for d.left == 0 {
		if _, err := io.ReadFull(d.r, d.hdr[:]); err != nil {
			if err == io.ErrUnexpectedEOF {
				err = io.EOF
			}
			return 0, err
		}
		n := int(binary.BigEndian.Uint32(d.hdr[4:]))
		if d.hdr[0] == 1 {
			d.left = n
			continue
		}
		for n > 0 { // in 2 KiB steps, so a huge frame never sits in memory
			k := min(n, 2048)
			if _, err := io.CopyN(io.MultiWriter(&d.stderr, d.all), d.r, int64(k)); err != nil {
				return 0, err
			}
			d.stderr.Next(max(0, d.stderr.Len()-2048))
			n -= k
		}
	}
	n, err := d.r.Read(p[:min(len(p), d.left)])
	d.left -= n
	if err == io.EOF && d.left > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}
