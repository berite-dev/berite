package dockerguard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

var (
	ownID   = strings.Repeat("a", 64)
	otherID = strings.Repeat("b", 64)
	sha     = strings.Repeat("c", 64)
)

// fakeDocker answers like the Engine API and records each request the guard forwards (not its own inspects).
type fakeDocker struct {
	method, path, body string
	lists              []string // the filters of each container list
}

func (f *fakeDocker) serve(w http.ResponseWriter, r *http.Request) {
	var b []byte
	if r.Body != nil {
		b, _ = io.ReadAll(r.Body)
	}
	if !strings.HasPrefix(r.URL.Path, "/v1.45/containers/") || !strings.HasSuffix(r.URL.Path, "/json") || r.URL.Path == "/v1.45/containers/json" { // not the guard's own inspects
		f.method, f.path, f.body = r.Method, r.URL.RequestURI(), string(b)
	}
	switch {
	case r.URL.Path == "/v1.45/containers/json":
		f.lists = append(f.lists, r.URL.Query().Get("filters"))
		last := "" // on a network: also a sandbox of the worker's last container
		if strings.Contains(f.lists[len(f.lists)-1], "network") {
			last = `{"Id":"` + otherID + `"},`
		}
		w.Write([]byte(`[` + last + `{"Id":"` + ownID + `","Names":["/s"],"Command":"bandit -r /src","Labels":{"io.berite.guard":"1"},"Mounts":[{"Source":"/home"}]},{"Id":"../x"}]`))
		return
	case r.URL.Path == "/v1.45/networks/berite_dast", r.URL.Path == "/v1.45/networks/berite_fetch":
		w.Write([]byte(`{"Name":"berite_dast","Internal":true}`))
		return
	case r.URL.Path == "/v1.45/networks/berite_open":
		w.Write([]byte(`{"Name":"berite_open","Internal":false}`))
		return
	case r.URL.Path == "/v1.45/containers/own/json", r.URL.Path == "/v1.45/containers/con/json":
		w.Write([]byte(`{"Id":"` + ownID + `","Name":"/s","Config":{"Env":["K=v"],"Labels":{"io.berite.guard":"1","io.berite.sandbox":"1"}}}`))
		return
	case r.URL.Path == "/v1.45/containers/other/json":
		w.Write([]byte(`{"Id":"` + otherID + `","Name":"/target","Config":{"Env":["PW=x"],"Labels":{"com.example":"y","io.berite.sandbox":"1"}},
			"HostConfig":{"Binds":["/:/host"]},"NetworkSettings":{"Networks":{"berite_dast":{"IPAddress":"10.0.0.2","GlobalIPv6Address":"fd00:b::2","LinkLocalIPv6Address":"fe80::2","Aliases":["t"]},"bridge":{"IPAddress":"172.17.0.2"}}}}`))
		return
	case strings.HasSuffix(r.URL.Path, "/json") && strings.HasPrefix(r.URL.Path, "/v1.45/containers/"):
		http.Error(w, `{"message":"no such container"}`, http.StatusNotFound)
		return
	}
	w.Write([]byte(`{}`))
}

func setup(t *testing.T) (*Guard, *fakeDocker, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	root, blob, vdb, out := filepath.Join(dir, "scan"), filepath.Join(dir, "blob"), filepath.Join(dir, "vdb"), filepath.Join(dir, "out")
	gomod := filepath.Join(dir, "gomod") // a Go module cache (BERITE_GO_MODCACHE)
	for _, d := range []string{root + "/repo", root + "-evil", blob + "/clones/1", vdb + "/grype.new", vdb + "/grype", out,
		gomod + "/cache/download", gomod + "/example.test/lib@v1.0.0"} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(blob+"/clones/1.token", nil, 0o600)
	os.Symlink(out, root+"/link")
	os.Symlink(root+"/repo", root+"/inlink")
	os.Symlink(out, vdb+"/evil.new")
	os.Symlink(out, gomod+"/example.test/evil@v1.0.0")
	f := &fakeDocker{}
	up := rt(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		f.serve(w, r)
		return w.Result(), nil
	})
	g := New(up, []string{"berite-gitleaks:8.30.1-b1", "berite-fetch:1"}, []string{"berite_dast", "berite_open", "berite_fetch"},
		Only{"berite-fetch:1", "berite_fetch"}, []string{root, gomod, "/dev/null"},
		Vol{blob, "p_blobs"}, Vol{vdb, "p_vulndb"}, []string{vdb + "/grype.new", vdb + "/evil.new"}, "1")
	g.deny = []int{975} // the guard's docker group in compose
	return g, f, root, blob, out
}

func do(g *Guard, method, target, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if body == "" {
		r = httptest.NewRequest(method, target, nil)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

// valid is the create body internal/docker sends for a static scanner (docker.go create()), as a mutable map.
func valid(root string) map[string]any {
	return map[string]any{
		"Image": "berite-gitleaks:8.30.1-b1", "Cmd": []string{"detect"}, "Env": []string{"A=b"}, "User": "1000:1000", "NetworkDisabled": true,
		"HostConfig": map[string]any{"NetworkMode": "none", "ReadonlyRootfs": true, "CapDrop": []string{"ALL"},
			"SecurityOpt": []string{"no-new-privileges"}, "Memory": 1 << 30, "MemorySwap": 1 << 30, "NanoCpus": 2_000_000_000, "PidsLimit": 256,
			"LogConfig": map[string]any{"Type": "json-file"},
			"Mounts": []map[string]any{{"Type": "bind", "Source": root + "/repo", "Target": "/src", "ReadOnly": true},
				{"Type": "bind", "Source": "/dev/null", "Target": "/src/.gitleaksignore", "ReadOnly": true},
				{"Type": "tmpfs", "Target": "/tmp", "TmpfsOptions": map[string]any{"Mode": 0o1777}}}},
		"Labels": map[string]string{"io.berite.sandbox": "1", "io.berite.worker": "w1"}}
}

func enc(m map[string]any) string { b, _ := json.Marshal(m); return string(b) }

func TestCreate(t *testing.T) {
	g, f, root, blob, out := setup(t)
	hc := func(k string, v any) func(m map[string]any) {
		return func(m map[string]any) { m["HostConfig"].(map[string]any)[k] = v }
	}
	top := func(k string, v any) func(m map[string]any) { return func(m map[string]any) { m[k] = v } }
	mount := func(src string, ro bool) func(m map[string]any) {
		return hc("Mounts", []map[string]any{{"Type": "bind", "Source": src, "Target": "/src", "ReadOnly": ro}})
	}
	both := func(a, b func(map[string]any)) func(map[string]any) { return func(m map[string]any) { a(m); b(m) } }
	on := func(network string) func(map[string]any) {
		return both(hc("NetworkMode", network), top("NetworkDisabled", false))
	}
	dast, download := on("berite_dast"), top("Image", "berite-fetch:1")
	vol := func(name, sub string, ro bool) string {
		b, _ := json.Marshal(struct {
			docker.Mount
			VolumeOptions volumeOptions
		}{docker.Mount{Type: "volume", Source: name, Target: "/src", ReadOnly: ro}, volumeOptions{true, sub}})
		return string(b)
	}
	realRoot, _ := filepath.EvalSymlinks(root)
	vdb, gomod := filepath.Dir(out)+"/vdb", filepath.Dir(out)+"/gomod"
	realGomod, _ := filepath.EvalSymlinks(gomod)
	os.MkdirAll(gomod+"-evil", 0o700)
	lists := filepath.Dir(out) + "/run/proxy/git-proxy/in" // what a sandbox's proxy may let through (BERITE_PROXY_DIR)
	os.MkdirAll(lists, 0o700)
	os.WriteFile(lists+"/list", nil, 0o600)
	os.Symlink(lists, blob+"/clones/lists")
	for _, c := range []struct {
		name string
		mod  func(map[string]any)
		raw  string // instead of mod: the body as is
		code int
		fwd  string // the first forwarded mount, if set
	}{
		{name: "static scanner", code: 200,
			fwd: `{"Type":"bind","Source":"` + realRoot + `/repo","Target":"/src","ReadOnly":true}`},
		{name: "dast on an internal Berite network", mod: dast, code: 200},
		{name: "download image on its network", mod: both(download, on("berite_fetch")), code: 200},
		{name: "download image on another Berite network", mod: both(download, dast), code: 403},
		{name: "download image without a network", mod: download, code: 403},
		{name: "another image on the download network", mod: on("berite_fetch"), code: 403},
		// anything a client can write goes as a volume subpath, never a bind
		{name: "rw clone dir under blobs", mod: mount(blob+"/clones/1", false), code: 200, fwd: vol("p_blobs", "clones/1", false)},
		{name: "ro file under blobs", mod: mount(blob+"/clones/1.token", true), code: 200, fwd: vol("p_blobs", "clones/1.token", true)},
		{name: "ro vuln DB subdir", mod: mount(vdb+"/grype", true), code: 200, fwd: vol("p_vulndb", "grype", true)},
		{name: "rw into dbupdate's grype.new", mod: mount(vdb+"/grype.new", false), code: 200, fwd: vol("p_vulndb", "grype.new", false)},
		{name: "blob dir itself", mod: mount(blob, false), code: 403},
		{name: "vuln DB dir itself", mod: mount(vdb, true), code: 403},
		{name: "client VolumeOptions", code: 403, mod: hc("Mounts", []map[string]any{{"Type": "bind", "Source": root + "/repo", "Target": "/src",
			"ReadOnly": true, "VolumeOptions": map[string]any{"Subpath": "../.."}}})},
		{name: "ro symlink staying inside the scan root", mod: mount(root+"/inlink", true), code: 200},
		{name: "rw into the vuln DB", mod: mount(vdb+"/grype", false), code: 403},
		{name: "rw exact path that is a symlink out", mod: mount(vdb+"/evil.new", false), code: 403},
		{name: "gid of the guard's docker group", mod: top("User", "1000:975"), code: 403},
		{name: "uid 2^32", mod: top("User", "4294967296:1"), code: 403},
		{name: "uid 2^31", mod: top("User", "2147483648:1"), code: 403},
		{name: "gid 2^31", mod: top("User", "1000:2147483648"), code: 403},
		{name: "nobody", mod: top("User", "65534:65534"), code: 200},
		{name: "uid 2^31-1", mod: top("User", "2147483647:1000"), code: 200},
		{name: "lookalike prefix of the scan root", mod: mount(root+"-evil", true), code: 403},
		// the Go module cache: read-only binds only, resolved, never a way out of it
		{name: "ro Go module cache", mod: mount(gomod, true), code: 200,
			fwd: `{"Type":"bind","Source":"` + realGomod + `","Target":"/src","ReadOnly":true}`},
		{name: "ro module dir under the Go module cache", mod: mount(gomod+"/example.test/lib@v1.0.0", true), code: 200},
		{name: "Go module cache writable", mod: mount(gomod, false), code: 403},
		{name: "module dir under the Go module cache writable", mod: mount(gomod+"/example.test/lib@v1.0.0", false), code: 403},
		{name: "symlink out of the Go module cache", mod: mount(gomod+"/example.test/evil@v1.0.0", true), code: 403},
		{name: "lookalike prefix of the Go module cache", mod: mount(gomod+"-evil", true), code: 403},
		{name: "privileged", mod: hc("Privileged", true), code: 403},
		{name: "CapAdd", mod: hc("CapAdd", []string{"SYS_ADMIN"}), code: 403},
		{name: "CapDrop missing", mod: hc("CapDrop", nil), code: 403},
		{name: "SecurityOpt seccomp=unconfined", mod: hc("SecurityOpt", []string{"no-new-privileges", "seccomp=unconfined"}), code: 403},
		{name: "ReadonlyRootfs false", mod: hc("ReadonlyRootfs", false), code: 403},
		{name: "bind /", mod: mount("/", true), code: 403},
		{name: "bind docker.sock", mod: mount("/var/run/docker.sock", true), code: 403},
		{name: "bind via ..", mod: mount(root+"/repo/../../out", true), code: 403},
		{name: "bind via a symlink pointing out", mod: mount(root+"/link", true), code: 403},
		{name: "bind a dir outside the roots", mod: mount(out, true), code: 403},
		{name: "scan root writable", mod: mount(root+"/repo", false), code: 403},
		{name: "volume mount", mod: hc("Mounts", []map[string]any{{"Type": "volume", "Source": "x", "Target": "/src"}}), code: 403},
		{name: "a proxy's list", mod: mount(lists+"/list", true), code: 403},
		{name: "the folder of a proxy's list", mod: mount(lists, true), code: 403},
		{name: "a proxy's list through a link in the blobs", mod: mount(blob+"/clones/lists/list", true), code: 403},
		{name: "the volume of a proxy's list", mod: hc("Mounts", []map[string]any{{"Type": "volume", "Source": "berite_git-proxy-in", "Target": "/src"}}), code: 403},
		{name: "Binds string", mod: hc("Binds", []string{"/:/host"}), code: 403},
		{name: "VolumesFrom", mod: hc("VolumesFrom", []string{"berite-worker-1"}), code: 403},
		{name: "host network", mod: hc("NetworkMode", "host"), code: 403},
		{name: "bridge network", mod: hc("NetworkMode", "bridge"), code: 403},
		{name: "container network", mod: both(hc("NetworkMode", "container:x"), top("NetworkDisabled", false)), code: 403},
		{name: "Berite network that is not internal", mod: both(hc("NetworkMode", "berite_open"), top("NetworkDisabled", false)), code: 403},
		{name: "none without NetworkDisabled", mod: top("NetworkDisabled", false), code: 403},
		{name: "PidMode host", mod: hc("PidMode", "host"), code: 403},
		{name: "IpcMode host", mod: hc("IpcMode", "host"), code: 403},
		{name: "UTSMode host", mod: hc("UTSMode", "host"), code: 403},
		{name: "UsernsMode host", mod: hc("UsernsMode", "host"), code: 403},
		{name: "CgroupnsMode host", mod: hc("CgroupnsMode", "host"), code: 403},
		{name: "Devices", mod: hc("Devices", []map[string]string{{"PathOnHost": "/dev/kvm"}}), code: 403},
		{name: "Sysctls", mod: hc("Sysctls", map[string]string{"net.ipv4.ip_forward": "1"}), code: 403},
		{name: "Runtime", mod: hc("Runtime", "nvidia"), code: 403},
		{name: "CgroupParent", mod: hc("CgroupParent", "/"), code: 403},
		{name: "OomKillDisable", mod: hc("OomKillDisable", true), code: 403},
		{name: "unknown image", mod: top("Image", "alpine:latest"), code: 403},
		{name: "user root", mod: top("User", "root"), code: 403},
		{name: "user 0", mod: top("User", "0"), code: 403},
		{name: "user 0:0", mod: top("User", "0:0"), code: 403},
		{name: "user empty", mod: top("User", ""), code: 403},
		{name: "gid 0", mod: top("User", "1000:0"), code: 403},
		{name: "Memory 0", mod: hc("Memory", 0), code: 403},
		{name: "Memory over the cap", mod: hc("Memory", 8<<30), code: 403},
		{name: "MemorySwap: swap on top", mod: hc("MemorySwap", 2<<30), code: 403},
		{name: "MemorySwap left out", mod: hc("MemorySwap", 0), code: 403},
		{name: "PidsLimit -1", mod: hc("PidsLimit", -1), code: 403},
		{name: "LogConfig none", mod: hc("LogConfig", map[string]any{"Type": "none"}), code: 403},
		{name: "sandbox label missing", mod: top("Labels", map[string]string{"io.berite.worker": "w"}), code: 403},
		{name: "guard label preset", mod: top("Labels", map[string]string{"io.berite.sandbox": "1", Label: "1"}), code: 403},
		{name: "unknown JSON field", mod: top("Healthcheck", map[string]any{"Test": []string{"CMD", "sh"}}), code: 403},
		{name: "privileged lower-case duplicate key", code: 403,
			raw: strings.Replace(enc(valid(root)), `"ReadonlyRootfs":true`, `"ReadonlyRootfs":true,"privileged":true`, 1)},
		{name: "user duplicate key, last (root) wins", code: 403,
			raw: strings.Replace(enc(valid(root)), `"User":"1000:1000"`, `"User":"1000:1000","user":"0:0"`, 1)},
		{name: "trailing data", raw: enc(valid(root)) + `{}`, code: 403},
		{name: "lower-case keys are re-encoded", raw: strings.Replace(enc(valid(root)), `"User":`, `"user":`, 1), code: 200},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.path = ""
			body := c.raw
			if body == "" {
				m := valid(root)
				if c.mod != nil {
					c.mod(m)
				}
				body = enc(m)
			}
			w := do(g, "POST", "/v1.45/containers/create", body)
			if w.Code != c.code {
				t.Fatalf("%d %s, want %d", w.Code, w.Body, c.code)
			}
			if c.code != 200 {
				if f.path == "/v1.45/containers/create" {
					t.Fatal("refused body reached Docker")
				}
				return
			}
			// forwarded = re-encoded from the checked struct: canonical keys, the guard's label, resolved sources
			var fw createBody
			if err := json.Unmarshal([]byte(f.body), &fw); err != nil || fw.Labels[Label] != "1" || fw.User == "" ||
				strings.Contains(f.body, `"user"`) || strings.Contains(f.body, "inlink") {
				t.Fatalf("forwarded %s (%v)", f.body, err)
			}
			if got, _ := json.Marshal(fw.HostConfig.Mounts[0]); c.fwd != "" && string(got) != c.fwd {
				t.Fatalf("forwarded mount %s, want %s", got, c.fwd)
			}
		})
	}
}

// TestBusy: with maxCreates bodies in flight, another create is refused before its body is read.
func TestBusy(t *testing.T) {
	g, f, root, _, _ := setup(t)
	for range maxCreates {
		g.sem <- struct{}{}
	}
	if w := do(g, "POST", "/v1.45/containers/create", enc(valid(root))); w.Code != 403 || !strings.Contains(w.Body.String(), "busy") || f.path != "" {
		t.Fatalf("full: %d %s", w.Code, w.Body)
	}
	<-g.sem
	if w := do(g, "POST", "/v1.45/containers/create", enc(valid(root))); w.Code != 200 {
		t.Fatalf("one free: %d %s", w.Code, w.Body)
	}
	big := valid(root)
	big["Env"] = []string{strings.Repeat("x", maxBody)}
	if w := do(g, "POST", "/v1.45/containers/create", enc(big)); w.Code != 403 {
		t.Fatalf("body over maxBody: %d", w.Code)
	}
}

// TestMissingRoot: a read-only root that doesn't exist when the guard starts (a Go module cache not created yet) is
// left out, so a bind under it is refused even once it exists.
func TestMissingRoot(t *testing.T) {
	gomod := filepath.Join(t.TempDir(), "gomod")
	g := New(nil, nil, nil, Only{}, []string{gomod}, Vol{}, Vol{}, nil, "1")
	os.MkdirAll(gomod+"/example.test/lib@v1.0.0", 0o700)
	m := mount{Mount: docker.Mount{Type: "bind", Source: gomod + "/example.test/lib@v1.0.0", Target: "/gomodcache", ReadOnly: true}}
	if err := g.mount(&m); len(g.ro) != 0 || err == nil {
		t.Fatalf("ro %v, mount err %v", g.ro, err)
	}
}

// TestDeny: the guard's supplementary groups, not its primary gid, are refused as a sandbox gid.
func TestDeny(t *testing.T) {
	g := New(nil, nil, nil, Only{}, nil, Vol{}, Vol{}, nil, "1")
	groups, _ := os.Getgroups()
	for _, gid := range groups {
		if slices.Contains(g.deny, gid) == (gid == os.Getgid()) {
			t.Fatalf("gid %d: deny %v (primary %d)", gid, g.deny, os.Getgid())
		}
	}
	if slices.Contains(g.deny, os.Getgid()) {
		t.Fatal("primary gid denied")
	}
}

func TestEndpoints(t *testing.T) {
	g, f, _, _, _ := setup(t)
	for _, c := range []struct {
		method, target, body, fwd string
		hdr                       []string
		code                      int
	}{
		// every call internal/docker makes
		{method: "GET", target: "/v1.45/networks/berite_dast", code: 200, fwd: "/v1.45/networks/berite_dast"},
		{method: "GET", target: "/v1.45/images/berite-gitleaks:8.30.1-b1/json", code: 200, fwd: "/v1.45/images/berite-gitleaks:8.30.1-b1/json"},
		{method: "GET", target: "/v1.45/images/ghcr.io/google/osv-scanner:v2.7.0@sha256:" + sha + "/json", code: 200},
		{method: "GET", target: "/v1.45/images/sha256:" + sha + "/get", code: 200},
		{method: "POST", target: "/v1.45/containers/own/start", code: 200, fwd: "/v1.45/containers/" + ownID + "/start"},
		{method: "POST", target: "/v1.45/containers/own/wait", code: 200, fwd: "/v1.45/containers/" + ownID + "/wait"},
		// an id that is a prefix of "containers" still rewrites only the id segment
		{method: "POST", target: "/v1.45/containers/con/start", code: 200, fwd: "/v1.45/containers/" + ownID + "/start"},
		{method: "GET", target: "/v1.44/containers/own/json", code: 403},
		{method: "GET", target: "/v1.45/containers/own/logs?follow=1&stdout=1&stderr=1", code: 200,
			fwd: "/v1.45/containers/" + ownID + "/logs?follow=1&stdout=1&stderr=1"},
		{method: "DELETE", target: "/v1.45/containers/own?force=1", code: 200, fwd: "/v1.45/containers/" + ownID + "?force=1"},
		{method: "GET", target: "/v1.45/containers/own/json", code: 200},
		{method: "GET", target: "/v1.45/containers/other/json", code: 200}, // trimmed, see TestInspectOther
		{method: "GET", target: "/v1.45/containers/gone/json", code: 404},
		{method: "GET", target: "/healthz", code: 200},
		// refused
		{method: "POST", target: "/v1.45/containers/other/start", code: 403},
		{method: "POST", target: "/v1.45/containers/other/wait", code: 403},
		{method: "GET", target: "/v1.45/containers/other/logs?follow=1&stdout=1&stderr=1", code: 403},
		{method: "DELETE", target: "/v1.45/containers/other?force=1", code: 403},
		{method: "POST", target: "/v1.45/containers/own/exec", body: `{"Cmd":["sh"]}`, code: 403},
		{method: "POST", target: "/v1.45/exec/x/start", code: 403},
		{method: "PUT", target: "/v1.45/containers/own/archive?path=/", code: 403},
		{method: "GET", target: "/v1.45/containers/own/archive?path=/", code: 403},
		{method: "POST", target: "/v1.45/containers/own/attach?stream=1&stdin=1", code: 403},
		{method: "POST", target: "/v1.45/build", code: 403},
		{method: "POST", target: "/v1.45/images/create?fromImage=alpine", code: 403},
		{method: "DELETE", target: "/v1.45/images/alpine", code: 403},
		{method: "GET", target: "/v1.45/volumes", code: 403},
		{method: "POST", target: "/v1.45/networks/create", body: `{"Name":"x"}`, code: 403},
		{method: "GET", target: "/v1.45/networks/bridge", code: 403},
		{method: "GET", target: "/v1.45/plugins", code: 403},
		{method: "GET", target: "/v1.45/swarm", code: 403},
		{method: "GET", target: "/v1.45/info", code: 403},
		{method: "GET", target: "/v1.45/containers/json", code: 403},
		{method: "POST", target: "/v1.45/containers/create?name=x", body: `{}`, code: 403},
		{method: "GET", target: "/v1.45/containers/own/logs?follow=1&stdout=1&stderr=1&tail=all", code: 403},
		{method: "DELETE", target: "/v1.45/containers/own?force=1&v=1", code: 403},
		{method: "POST", target: "/v1.45/containers/own/start", body: `{"Privileged":true}`, code: 403},
		{method: "POST", target: "/v1.45/containers/own/start", hdr: []string{"Upgrade", "tcp"}, code: 403},
		{method: "GET", target: "/v1.43/containers/own/json", code: 403},
		{method: "GET", target: "/containers/own/json", code: 403},
		{method: "POST", target: "/v1.45/containers/own/../../build", code: 403},
		{method: "POST", target: "/v1.45/containers/own/./start", code: 403},
		{method: "GET", target: "/v1.45//containers/own/json", code: 403},
		{method: "GET", target: "/v1.45/containers/own/json/", code: 403},
		{method: "GET", target: "/v1.45/images/a%2F..%2F..%2Fbuild/json", code: 403},
		{method: "POST", target: "/v1.45/containers/own%2Fexec", code: 403},
		{method: "GET", target: "/v1.45/images/sha256:abc/get", code: 403},
	} {
		t.Run(c.method+" "+c.target, func(t *testing.T) {
			f.path = ""
			w := do(g, c.method, c.target, c.body, c.hdr...)
			if w.Code != c.code {
				t.Fatalf("%d %s, want %d", w.Code, w.Body, c.code)
			}
			if c.code == 403 && f.path != "" {
				t.Fatalf("refused call reached Docker: %s %s", f.method, f.path)
			}
			if c.fwd != "" && f.path != c.fwd {
				t.Fatalf("forwarded %q, want %q", f.path, c.fwd)
			}
		})
	}
}

// TestCallerGone: once a caller gives up (`berite healthcheck` waits 3 seconds), the guard's own request to a Docker
// that hangs ends too, instead of piling up with every health check.
func TestCallerGone(t *testing.T) {
	g, _, _, _, _ := setup(t)
	g.up.Transport = rt(func(r *http.Request) (*http.Response, error) {
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(5 * time.Second):
			return nil, errors.New("still waiting for Docker")
		}
	})
	for _, target := range []string{"/healthz", "/v1.45/containers/other/json",
		"/v1.45/containers/json?all=1&filters=" + url.QueryEscape(`{"label":["io.berite.sandbox=1","io.berite.worker=0123456789ab"]}`)} {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		start := time.Now()
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil))
		cancel()
		if took := time.Since(start); took > 2*time.Second || w.Code < 400 {
			t.Errorf("%s: %d after %s, want an error as soon as the caller is gone", target, w.Code, took.Round(time.Millisecond))
		}
	}
}

// TestInspectOther: the DAST member check may inspect a container the guard didn't create, but sees only its name,
// the io.berite.sandbox/worker labels and its endpoints on Berite networks.
func TestInspectOther(t *testing.T) {
	g, _, _, _, _ := setup(t)
	w := do(g, "GET", "/v1.45/containers/other/json", "")
	var got map[string]any
	json.Unmarshal(w.Body.Bytes(), &got)
	s := w.Body.String()
	if strings.Contains(s, "PW=") || strings.Contains(s, "Binds") || strings.Contains(s, "bridge") || strings.Contains(s, "com.example") ||
		!strings.Contains(s, `"Aliases":["t"]`) || !strings.Contains(s, `"io.berite.sandbox":"1"`) || got["Name"] != "/target" ||
		!strings.Contains(s, `"GlobalIPv6Address":"fd00:b::2"`) || strings.Contains(s, "fe80") { // the DAST check matches IPv6 targets
		t.Fatalf("trimmed inspect: %s", s)
	}
	if own := do(g, "GET", "/v1.45/containers/own/json", "").Body.String(); !strings.Contains(own, "K=v") {
		t.Fatalf("own container's inspect is not passed through: %s", own)
	}
}

// TestList: the worker's leftover sweep may list sandboxes by its own worker label only; Docker gets that
// filter plus the guard's label, then the guard's label and networks (a sandbox that the worker's last container left
// would reach the next scan's server), and the reply carries only well-formed IDs, nothing else of any container.
func TestList(t *testing.T) {
	g, f, _, _, _ := setup(t)
	q := func(filters string) string { return "/v1.45/containers/json?all=1&filters=" + url.QueryEscape(filters) }
	ok := `{"label":["io.berite.sandbox=1","io.berite.worker=0123456789ab"]}`
	f.path = ""
	w := do(g, "GET", q(ok), "")
	want := []string{`{"label":["io.berite.sandbox=1","io.berite.worker=0123456789ab","io.berite.guard=1"]}`,
		`{"label":["io.berite.sandbox=1","io.berite.guard=1"],"network":["berite_dast","berite_open","berite_fetch"]}`}
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `[{"Id":"`+ownID+`"},{"Id":"`+otherID+`"}]` || !slices.Equal(f.lists, want) {
		t.Fatalf("list: %d %s; forwarded %q", w.Code, w.Body, f.lists)
	}
	for _, target := range []string{
		q(`{"label":["io.berite.sandbox=1"]}`),
		q(`{"label":["io.berite.sandbox=1","io.berite.worker=x","io.berite.guard=1"]}`),
		q(`{"label":["io.berite.sandbox=1","com.docker.compose.project=berite"]}`),
		q(`{"label":["io.berite.sandbox=1","io.berite.worker=../x"]}`),
		q(`{"label":["io.berite.sandbox=1","io.berite.worker=x"],"status":["running"]}`),
		q(ok) + "&size=1",
		q(ok) + "&all=1",
		"/v1.45/containers/json?filters=" + url.QueryEscape(ok),
		"/v1.45/containers/json?all=1",
		"/v1.45/containers/json?all=1&filters=%7B",
	} {
		f.path = ""
		if w := do(g, "GET", target, ""); w.Code != 403 || f.path != "" {
			t.Errorf("%s: %d %s, reached Docker: %q", target, w.Code, w.Body, f.path)
		}
	}
}
