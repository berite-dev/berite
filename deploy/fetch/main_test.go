package main

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/google/go-containerregistry/pkg/authn"
)

// The test binary is also the program: every test sees its real arguments, output and exit code.
func TestMain(m *testing.M) {
	if os.Getenv("FETCH_TEST_MAIN") != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const (
	host    = "harbor.test" // .test never resolves: only the test's own proxy knows where it is
	storage = "storage.test"

	ociImage  = "application/vnd.oci.image.manifest.v1+json"
	ociIndex  = "application/vnd.oci.image.index.v1+json"
	ociConfig = "application/vnd.oci.image.config.v1+json"
	ociLayer  = "application/vnd.oci.image.layer.v1.tar+gzip"
)

// harbor is a small registry with Harbor's login, artifact list and answers, or Gitea's, behind a proxy that lets through
// only the hosts in routes, as in production.
type harbor struct {
	t                 *testing.T
	user, pass, token string
	dir, ca, proxy    string
	addr              string // the server's own address
	public            bool   // its projects are public: a wrong login gets in, as nobody's does
	challenge         string // WWW-Authenticate; Harbor's if empty
	certs             []tls.Certificate

	mu        sync.Mutex
	routes    map[string]string // host:port the proxy lets through → the address it connects to
	reqs      []string          // "METHOD path" of every request but the login's
	manifests map[string]stored // "repository:tag" and "repository@digest"
	blobs     map[string][]byte
	artifacts map[string][]artifactJSON
	versions  map[string][]versionJSON                          // Gitea's list, by owner
	hook      func(w http.ResponseWriter, r *http.Request) bool // a test's own answers; true = answered
	other     func(w http.ResponseWriter, r *http.Request) bool // the same, before those of aws
}

type stored struct {
	mediaType string
	body      []byte
}

type tagJSON struct {
	Name     string `json:"name"`
	PushTime string `json:"push_time,omitempty"`
}

type artifactJSON struct {
	Type     string    `json:"type"`
	Digest   string    `json:"digest"`
	PushTime string    `json:"push_time"`
	Tags     []tagJSON `json:"tags"`
	Extra    string    `json:"extra_attrs,omitempty"` // Harbor puts the image's config here, labels included
}

// versionJSON is an entry of Gitea's list: a tag, or an image pushed without one.
type versionJSON struct {
	Type      string `json:"type"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	CreatedAt string `json:"created_at,omitempty"`
}

type desc struct {
	MediaType string         `json:"mediaType"`
	Digest    string         `json:"digest"`
	Size      int64          `json:"size"`
	Platform  map[string]any `json:"platform,omitempty"`
}

func random() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func digestOf(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func newHarbor(t *testing.T) *harbor {
	t.Parallel()
	h := &harbor{t: t, user: "robot$tools+" + random(), pass: random(), token: random(), dir: t.TempDir(),
		manifests: map[string]stored{}, blobs: map[string][]byte{}, artifacts: map[string][]artifactJSON{}}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, DNSNames: []string{host, storage, ecr, ecrAPI, ecrBucket},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	h.ca = h.file("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	srv := httptest.NewUnstartedServer(h)
	h.certs = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	srv.TLS, srv.EnableHTTP2 = &tls.Config{Certificates: h.certs}, strings.HasSuffix(t.Name(), "HTTP2")
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // refused certificates and cut connections are the point
	srv.StartTLS()
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	h.addr = srv.Listener.Addr().String()
	h.routes = map[string]string{host + ":443": h.addr}
	proxy := httptest.NewServer(http.HandlerFunc(h.connect))
	t.Cleanup(proxy.Close)
	h.proxy = proxy.URL
	return h
}

func (h *harbor) file(name string, b []byte) string {
	p := filepath.Join(h.dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		h.t.Fatal(err)
	}
	return p
}

// connect is the proxy: CONNECT to the hosts in routes, 403 for any other. A plain http request is always a mistake.
func (h *harbor) connect(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	addr := h.routes[r.Host]
	h.mu.Unlock()
	if r.Method != http.MethodConnect {
		h.t.Errorf("without TLS: %s %s", r.Method, r.URL)
	}
	if r.Method != http.MethodConnect || addr == "" {
		http.Error(w, "filtered", http.StatusForbidden)
		return
	}
	up, err := net.Dial("tcp", addr)
	if err != nil {
		http.Error(w, "no route", http.StatusBadGateway)
		return
	}
	defer up.Close()
	w.WriteHeader(http.StatusOK)
	c, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	go func() { io.Copy(up, buf); up.Close() }()
	io.Copy(c, up)
}

func (h *harbor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	if r.URL.Path != "/v2/" && !strings.HasSuffix(r.URL.Path, "/token") {
		h.reqs = append(h.reqs, r.Method+" "+r.URL.EscapedPath())
	}
	hook := h.hook
	h.mu.Unlock()
	if hook != nil && hook(w, r) {
		return
	}
	user, pass, basic := r.BasicAuth()
	loggedIn := user == h.user && pass == h.pass
	if basic && r.URL.Path == "/v2/" { // the one answer that doesn't depend on the project
		if !loggedIn {
			w.Header().Set("WWW-Authenticate", `Basic realm="harbor"`)
			http.Error(w, `{"errors":[{"code":"UNAUTHORIZED"}]}`, http.StatusUnauthorized)
		}
		return
	}
	gitea := strings.Contains(h.challenge, "/v2/token")
	if token := strings.HasSuffix(r.URL.Path, "/token"); token && !loggedIn && (gitea || !r.URL.Query().Has("scope")) {
		http.Error(w, `{"errors":[{"code":"UNAUTHORIZED"}]}`, http.StatusUnauthorized)
		return
	}
	loggedIn = loggedIn || h.public
	switch {
	case strings.HasSuffix(r.URL.Path, "/token"): // for an image Harbor answers 200 to a wrong password too: its token then opens only what is public
		tok := h.token
		if !loggedIn {
			tok = "nothing"
		}
		json.NewEncoder(w).Encode(map[string]string{"token": tok})
	case strings.HasPrefix(r.URL.Path, "/api/"):
		if !loggedIn {
			http.Error(w, `{"errors":[{"code":"UNAUTHORIZED"}]}`, http.StatusUnauthorized)
			return
		}
		if gitea {
			h.listGitea(w, r)
			return
		}
		h.list(w, r)
	case r.Header.Get("Authorization") != "Bearer "+h.token:
		w.Header().Set("WWW-Authenticate", cmp.Or(h.challenge, `Bearer realm="https://`+host+`/service/token",service="harbor-registry"`))
		http.Error(w, `{"errors":[{"code":"UNAUTHORIZED"}]}`, http.StatusUnauthorized)
	case r.URL.Path == "/v2/":
	case strings.Contains(r.URL.Path, "/manifests/"):
		repo, ref, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v2/"), "/manifests/")
		sep := ":"
		if strings.HasPrefix(ref, "sha256:") {
			sep = "@"
		}
		h.mu.Lock()
		m, ok := h.manifests[repo+sep+ref]
		h.mu.Unlock()
		if !ok {
			http.Error(w, `{"errors":[{"code":"NOT_FOUND"}]}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", m.mediaType)
		w.Header().Set("Docker-Content-Digest", digestOf(m.body))
		w.Header().Set("Content-Length", fmt.Sprint(len(m.body)))
		w.Write(m.body)
	case strings.Contains(r.URL.Path, "/blobs/"):
		h.mu.Lock()
		b, ok := h.blobs[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]]
		h.mu.Unlock()
		if !ok {
			http.Error(w, `{"errors":[{"code":"BLOB_UNKNOWN"}]}`, http.StatusNotFound)
			return
		}
		w.Write(b)
	default:
		http.NotFound(w, r)
	}
}

// list is Harbor's artifact list: the repository without its project, encoded twice, at most 100 per page.
func (h *harbor) list(w http.ResponseWriter, r *http.Request) {
	p := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/api/v2.0/projects/"), "/")
	if len(p) != 4 || p[1] != "repositories" || p[3] != "artifacts" {
		http.Error(w, "no such page", http.StatusNotFound)
		return
	}
	var page, size int
	fmt.Sscan(r.URL.Query().Get("page"), &page)
	fmt.Sscan(r.URL.Query().Get("page_size"), &size)
	if page < 1 || size < 1 || size > 100 {
		http.Error(w, "bad page", http.StatusUnprocessableEntity)
		return
	}
	h.mu.Lock()
	all, ok := h.artifacts[p[0]+"/"+strings.ReplaceAll(p[2], "%252F", "/")]
	h.mu.Unlock()
	if !ok {
		http.Error(w, `{"errors":[{"code":"NOT_FOUND"}]}`, http.StatusNotFound)
		return
	}
	from := min((page-1)*size, len(all))
	w.Header().Set("X-Total-Count", fmt.Sprint(len(all)))
	json.NewEncoder(w).Encode(all[from:min(from+size, len(all))])
}

// listGitea is the list of Gitea and Forgejo: an entry per tag of every package with q in its name, at most 50 per page.
func (h *harbor) listGitea(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	owner, ok := strings.CutPrefix(r.URL.Path, "/api/v1/packages/")
	if !ok || strings.Contains(owner, "/") || q.Get("type") != "container" {
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}
	var page, size int
	fmt.Sscan(q.Get("page"), &page)
	fmt.Sscan(q.Get("limit"), &size)
	all := []versionJSON{}
	h.mu.Lock()
	for _, v := range h.versions[owner] {
		if strings.Contains(v.Name, q.Get("q")) {
			all = append(all, v)
		}
	}
	h.mu.Unlock()
	size = min(size, 50)
	from := min((page-1)*size, len(all))
	json.NewEncoder(w).Encode(all[from:min(from+size, len(all))])
}

// layer is a gzip-compressed tar with one file.
func layer(content string) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "file", Mode: 0o644, Size: int64(len(content))})
	io.WriteString(tw, content)
	tw.Close()
	gz.Close()
	return b.Bytes()
}

func (h *harbor) blob(mediaType string, b []byte) desc {
	h.blobs[digestOf(b)] = b
	return desc{MediaType: mediaType, Digest: digestOf(b), Size: int64(len(b))}
}

func config(os, arch string) []byte {
	b, _ := json.Marshal(map[string]any{"os": os, "architecture": arch, "rootfs": map[string]any{"type": "layers", "diff_ids": []string{}}})
	return b
}

// push stores a manifest or an index under its digest, and under tag if there is one.
func (h *harbor) push(repo, tag, mediaType string, manifest any) desc {
	b, err := json.Marshal(manifest)
	if err != nil {
		h.t.Fatal(err)
	}
	h.manifests[repo+"@"+digestOf(b)] = stored{mediaType, b}
	if tag != "" {
		h.manifests[repo+":"+tag] = stored{mediaType, b}
	}
	return desc{MediaType: mediaType, Digest: digestOf(b), Size: int64(len(b))}
}

func manifest(config desc, layers ...desc) map[string]any {
	return map[string]any{"schemaVersion": 2, "mediaType": ociImage, "config": config, "layers": layers}
}

// image pushes an ordinary one-layer image.
func (h *harbor) image(repo, tag, os, arch string) desc {
	return h.push(repo, tag, ociImage, manifest(h.blob(ociConfig, config(os, arch)), h.blob(ociLayer, layer(repo+tag+os+arch))))
}

type answerJSON struct {
	Tag, Digest, Platform, Error, Message string
	Size                                  int64
	PushedAt                              string `json:"pushed_at"`
	Unchanged                             bool
}

func (h *harbor) out() string { return filepath.Join(h.dir, "out", "image.tar") }

// run starts the program for line and checks what holds for every run: one line of JSON within 64 KB, nothing on
// stderr, no login, token or address query anywhere, a short printable message, a digest only where the worker may keep
// it as known, and a tar only after a download that worked.
func (h *harbor) run(line string, more ...string) answerJSON {
	h.t.Helper()
	os.MkdirAll(filepath.Dir(h.out()), 0o700)
	b, _ := json.Marshal(map[string]string{"username": h.user, "password": h.pass})
	args := append([]string{"-url", "https://" + host, "-image", line, "-max-bytes", "1000000", "-login", h.file("login.json", b),
		"-ca", h.ca, "-timeout", "20s", "-out", h.out()}, more...)
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = []string{"FETCH_TEST_MAIN=1", "HTTPS_PROXY=" + h.proxy, "HTTP_PROXY=" + h.proxy}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.Run()
	var a answerJSON
	if err := json.Unmarshal(stdout.Bytes(), &a); err != nil || strings.Count(stdout.String(), "\n") != 1 || stdout.Len() > 64<<10 {
		h.t.Fatalf("stdout is not one short line of JSON: %v\n%.2000s\nstderr: %.2000s", err, &stdout, &stderr)
	}
	if stderr.Len() > 0 {
		h.t.Errorf("stderr: %.2000s", &stderr)
	}
	for _, secret := range []string{h.user, h.pass, h.token, base64.StdEncoding.EncodeToString([]byte(h.user + ":" + h.pass)), "?"} {
		if strings.Contains(stdout.String()+stderr.String(), secret) {
			h.t.Errorf("the output contains %q: %s", secret, &stdout)
		}
	}
	if code := cmd.ProcessState.ExitCode(); code != 0 && a.Error == "" || code != 1 && a.Error != "" || (a.Error == "") != (a.Message == "") {
		h.t.Errorf("exit code %d with %+v", code, a)
	}
	if len(a.Message) > 1000 || strings.ContainsFunc(a.Message, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar }) {
		h.t.Errorf("message of %d bytes: %.300q", len(a.Message), a.Message)
	}
	if final := a.Error == "" || a.Error == "image_unsupported" || a.Error == "image_too_large"; final != (a.Digest != "") {
		h.t.Errorf("a digest must come with a result or a refused image, and only then: %+v", a)
	}
	left, _ := filepath.Glob(filepath.Dir(h.out()) + "/*")
	if want := a.Error == "" && !a.Unchanged; want != slices.Equal(left, []string{h.out()}) || !want && len(left) > 0 {
		h.t.Errorf("%+v left %v", a, left)
	}
	return a
}

// count is how many requests start with prefix ("GET /v2/a/b/blobs/").
func (h *harbor) count(prefix string) (n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.reqs {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

func (h *harbor) want(a answerJSON, class string) {
	h.t.Helper()
	if a.Error != class {
		h.t.Errorf("error %q (%s), want %q", a.Error, a.Message, class)
	}
}

func TestFixedTag(t *testing.T) {
	h := newHarbor(t)
	cfg, l1, l2 := h.blob(ociConfig, config("linux", "amd64")), h.blob(ociLayer, layer("one")), h.blob(ociLayer, layer("two"))
	img := h.push("web/shop", "stable", ociImage, manifest(cfg, l1, l2))
	a := h.run("web/shop:stable")
	if want := (answerJSON{Tag: "stable", Digest: img.Digest, Platform: "linux/amd64", Size: l1.Size + l2.Size}); a != want {
		t.Fatalf("got %+v, want %+v", a, want)
	}
	if h.count("HEAD ") != 1 || h.count("GET /api/") != 0 || h.count("GET /v2/web/shop/manifests/"+img.Digest) != 1 || h.count("GET /v2/web/shop/manifests/") != 1 {
		t.Errorf("want one HEAD, no list and one GET by digest: %q", h.reqs)
	}

	// the tar is a docker-archive with the registry's own bytes
	f, err := os.Open(h.out())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	files := map[string][]byte{}
	for tr := tar.NewReader(f); ; {
		e, err := tr.Next()
		if err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		files[e.Name], _ = io.ReadAll(tr)
	}
	var m []struct {
		Config           string
		RepoTags, Layers []string
	}
	if err := json.Unmarshal(files["manifest.json"], &m); err != nil || len(m) != 1 || len(m[0].Layers) != 2 {
		t.Fatalf("manifest.json: %v %s", err, files["manifest.json"])
	}
	if !slices.Equal(m[0].RepoTags, []string{host + "/web/shop:stable"}) || digestOf(files[m[0].Config]) != cfg.Digest ||
		digestOf(files[m[0].Layers[0]]) != l1.Digest || digestOf(files[m[0].Layers[1]]) != l2.Digest {
		t.Errorf("the tar is not the image: %+v", m)
	}
}

// ago is a push time in Harbor's form, n minutes ago.
func ago(n int) string {
	return time.Now().Add(-time.Duration(n) * time.Minute).UTC().Format("2006-01-02T15:04:05.000Z")
}

func entry(d desc, pushed int, tags ...tagJSON) artifactJSON {
	return artifactJSON{Type: "IMAGE", Digest: d.Digest, PushTime: ago(pushed), Tags: tags}
}

func TestPattern(t *testing.T) {
	h := newHarbor(t)
	const repo = "tools/team/api/server" // more than one / in the repository
	fresh, moved := h.image(repo, "v2.2", "linux", "amd64"), h.image(repo, "v2.1", "linux", "amd64")
	h.artifacts[repo] = []artifactJSON{
		entry(fresh, 10, tagJSON{"v2.2", ago(10)}),
		entry(h.image(repo, "v21", "linux", "amd64"), 5, tagJSON{"v21", ago(5)}), // in a shell v2.* doesn't match it
	}
	for i := range 98 {
		h.artifacts[repo] = append(h.artifacts[repo], entry(desc{Digest: digestOf([]byte{byte(i)})}, 20+i)) // no tag
	}
	// the last page: the oldest image, whose tag moved last
	h.artifacts[repo] = append(h.artifacts[repo], entry(moved, 900, tagJSON{"v2.0", ago(900)}, tagJSON{"v2.1", ago(2)}))
	pushed := h.artifacts[repo][100].Tags[1].PushTime

	a := h.run(repo + ":v2.*")
	if a.Tag != "v2.1" || a.Digest != moved.Digest || a.Error != "" {
		t.Errorf("got %+v, want the tag pushed last, v2.1", a)
	}
	if got, err := time.Parse(time.RFC3339, a.PushedAt); err != nil || got.UTC().Format("2006-01-02T15:04:05.000Z") != pushed {
		t.Errorf("pushed_at %q, want %s", a.PushedAt, pushed)
	}
	if h.count("HEAD ") != 0 {
		t.Errorf("a pattern needs no HEAD: %q", h.reqs)
	}
	if a := h.run(repo + ":v?1"); a.Tag != "v21" {
		t.Errorf("v?1 gave %+v", a)
	}

	// a signature's tag is newer than its image's
	h.artifacts["web/shop"] = []artifactJSON{
		entry(h.image("web/shop", "1", "linux", "amd64"), 9, tagJSON{"1", ago(9)}),
		entry(desc{Digest: digestOf(nil)}, 1, tagJSON{strings.Replace(digestOf([]byte("x")), ":", "-", 1) + ".sig", ago(1)}),
	}
	if a := h.run("web/shop:*"); a.Tag != "1" {
		t.Errorf("* gave %+v, want the image", a)
	}
	h.want(h.run("web/shop:2*"), "image_missing")

	for i := range 5001 {
		h.artifacts["web/many"] = append(h.artifacts["web/many"], entry(desc{Digest: digestOf([]byte(fmt.Sprint(i)))}, i, tagJSON{fmt.Sprint("t", i), ago(i)}))
	}
	if a := h.run("web/many:*"); a.Error != "registry_not_configured" || !strings.Contains(a.Message, "name one tag") {
		t.Errorf("5,001 images gave %+v", a)
	}
}

func TestLine(t *testing.T) {
	h := newHarbor(t)
	if a := h.run("tools/app"); a.Error != "registry_not_configured" || !strings.Contains(a.Message, "names no tag") {
		t.Errorf("a bare repository gave %+v", a)
	}
	for _, line := range []string{"", "/app:1", "tools/app:", "tools/../app:1", "tools/app:v[12]", `tools/app:v\*`, "tools/app:a/b", "Tools/app:1",
		"tools/app@" + digestOf(nil), "tools/app:1 ", "tools//app:1", "tools/app:" + strings.Repeat("a", 129), strings.Repeat("é", 1000)} {
		if a := h.run(line); a.Error != "registry_not_configured" {
			t.Errorf("%q gave %+v", line, a)
		}
	}
	for _, addr := range []string{"", "http://" + host, "https://", host, "https://" + host + "/harbor", "https://" + h.user + ":" + h.pass + "@" + host,
		"https://" + host + "/?x=1", "https://" + h.pass + "\x7f"} {
		if a := h.run("tools/app:1", "-url", addr); a.Error != "registry_not_configured" {
			t.Errorf("%q gave %+v", addr, a)
		}
	}
	for name, content := range map[string]string{"empty": "", "text": h.user + ":" + h.pass, "no password": `{"username":"` + h.user + `"}`} {
		if a := h.run("tools/app:1", "-login", h.file("bad.json", []byte(content))); a.Error != "registry_not_configured" {
			t.Errorf("login file, %s: %+v", name, a)
		}
	}
	h.want(h.run("tools/app:1", "-login", h.dir+"/gone"), "registry_not_configured")
	h.want(h.run("tools/app:1", "-ca", h.dir+"/gone"), "registry_not_configured")
	h.want(h.run("tools/app:1", "-ca", h.file("bad.pem", []byte("no certificate"))), "registry_not_configured")
	if len(h.reqs) > 0 {
		t.Errorf("a refused setting must send nothing: %q", h.reqs)
	}
	h.image("app", "1", "linux", "amd64")
	h.want(h.run("app:1"), "") // Azure has images without a project
}

func TestKnownDigest(t *testing.T) {
	h := newHarbor(t)
	img := h.image("web/shop", "stable", "linux", "amd64")
	h.artifacts["web/shop"] = []artifactJSON{entry(img, 1, tagJSON{"stable", ago(1)})}
	for _, line := range []string{"web/shop:stable", "web/shop:s*"} {
		if a := h.run(line, "-known", img.Digest); !a.Unchanged || a.Digest != img.Digest || a.Tag != "stable" || a.Error != "" {
			t.Errorf("%s gave %+v", line, a)
		}
	}
	if h.count("GET /v2/") != 0 {
		t.Errorf("an unchanged image needs no manifest and no layer: %q", h.reqs)
	}
	if a := h.run("web/shop:stable", "-known", digestOf(nil)); a.Unchanged || a.Error != "" {
		t.Errorf("another digest gave %+v", a)
	}
}

const blobs = "GET /v2/tools/app/blobs/"

func TestNotAnImage(t *testing.T) {
	h := newHarbor(t)
	img := h.image("tools/app", "1", "linux", "amd64")
	cfg, l := h.blob(ociConfig, config("linux", "amd64")), h.blob(ociLayer, layer("x"))
	empty := h.blob("application/vnd.oci.empty.v1+json", []byte("{}"))
	bundle := manifest(empty, h.blob("application/vnd.dev.sigstore.bundle.v0.3+json", []byte("{}")))
	bundle["artifactType"], bundle["subject"] = "application/vnd.dev.sigstore.bundle.v0.3+json", img
	windows := h.blob(ociConfig, config("windows", "amd64"))
	for tag, m := range map[string]map[string]any{
		"chart": manifest(h.blob("application/vnd.cncf.helm.config.v1+json", []byte(`{"name":"app"}`)),
			h.blob("application/vnd.cncf.helm.chart.content.v1.tar+gzip", layer("chart"))),
		"new-signature": bundle,
		// the config says image, only the layer tells
		"old-signature": manifest(cfg, h.blob("application/vnd.dev.cosign.simplesigning.v1+json", []byte("{}"))),
		// the layer says image, only the config tells
		"files":     manifest(h.blob("application/vnd.example.files.v1+json", config("linux", "amd64")), l),
		"no-layers": manifest(cfg),
		"windows":   manifest(windows, l),
		"no-config": {"schemaVersion": 2},
	} {
		h.push("tools/app", tag, ociImage, m)
		a := h.run("tools/app:" + tag)
		if a.Error != "image_unsupported" || a.Tag != tag || a.Digest == "" { // the worker keeps a refused image's digest
			t.Errorf("%s gave %+v", tag, a)
		}
	}
	for _, d := range []desc{l, img} {
		if n := h.count(blobs + d.Digest); n > 0 {
			t.Errorf("%d requests for a layer of a refused image", n)
		}
	}
	h.push("tools/app", "v1-schema", "application/vnd.docker.distribution.manifest.v1+prettyjws", map[string]any{"schemaVersion": 1})
	h.want(h.run("tools/app:v1-schema"), "image_unsupported")
}

func TestRefusedBeforeDownload(t *testing.T) {
	h := newHarbor(t)
	cfg, small := h.blob(ociConfig, config("linux", "amd64")), h.blob(ociLayer, layer("small"))
	sized := func(d desc, n int64) desc { d.Size = n; return d }
	zstd := "application/vnd.oci.image.layer.v1.tar+zstd"
	for tag, c := range map[string]struct {
		manifest map[string]any
		class    string
	}{
		"big":        {manifest(cfg, small, sized(small, 1000000)), "image_too_large"},
		"overflow":   {manifest(cfg, small, sized(small, math.MaxInt64)), "image_too_large"},
		"endless":    {manifest(cfg, sized(small, -1)), "image_unsupported"}, // -1 would switch the library's size check off
		"zstd":       {manifest(cfg, small, h.blob(zstd, []byte("x"))), "image_unsupported"},
		"big-config": {manifest(sized(cfg, 5<<20), small), "image_unsupported"},
		"odd-config": {manifest(sized(cfg, -1), small), "image_unsupported"},
	} {
		h.push("tools/app", tag, ociImage, c.manifest)
		if a := h.run("tools/app:" + tag); a.Error != c.class || a.Digest == "" {
			t.Errorf("%s gave %+v, want %s", tag, a, c.class)
		} else if tag == "zstd" && !strings.Contains(a.Message, "zstd") {
			t.Errorf("zstd gave %+v", a)
		}
	}
	if n := h.count(blobs); n > 0 {
		t.Errorf("%d layer or config requests: %q", n, h.reqs)
	}
	h.push("tools/app", "fits", ociImage, manifest(cfg, small))
	h.want(h.run("tools/app:fits", "-max-bytes", fmt.Sprint(small.Size)), "")
	h.want(h.run("tools/app:fits", "-max-bytes", fmt.Sprint(small.Size-1)), "image_too_large")
}

func TestPlatform(t *testing.T) {
	h := newHarbor(t)
	index := func(tag string, entries ...desc) desc {
		return h.push("tools/app", tag, ociIndex, map[string]any{"schemaVersion": 2, "mediaType": ociIndex, "manifests": entries})
	}
	on := func(os, arch string) desc {
		d := h.image("tools/app", "", os, arch)
		d.Platform = map[string]any{"os": os, "architecture": arch}
		return d
	}
	attestation := h.push("tools/app", "", ociImage, manifest(h.blob(ociConfig, config("unknown", "unknown")), h.blob("application/vnd.in-toto+json", []byte("{}"))))
	attestation.Platform = map[string]any{"os": "unknown", "architecture": "unknown"}
	bare := h.image("tools/app", "", "linux", "amd64") // no platform in the index
	nested := index("", on("linux", "amd64"))
	nested.Platform = map[string]any{"os": "linux", "architecture": "amd64"}

	h.image("tools/app", "arm", "linux", "arm64")
	index("several", attestation, on("windows", "amd64"), on("linux", "arm64"), on("linux", "amd64"), on("linux", "s390x"))
	index("no-amd64", attestation, on("windows", "amd64"), on("linux", "s390x"), on("linux", "arm64"))
	index("attestations", attestation, bare)
	index("windows", on("windows", "amd64"))
	index("empty")
	index("nested", nested)
	for tag, want := range map[string]string{"arm": "linux/arm64", "several": "linux/amd64", "no-amd64": "linux/s390x",
		"attestations": "", "windows": "", "empty": "", "nested": ""} {
		a := h.run("tools/app:" + tag)
		if a.Platform != want || (a.Error == "image_unsupported") != (want == "") || a.Digest != digestOf(h.manifests["tools/app:"+tag].body) {
			t.Errorf("%s gave %+v, want platform %q", tag, a, want)
		}
	}
}

// on answers requests that start with prefix ("GET /v2/…/blobs/sha256:…") with f instead of the registry.
func (h *harbor) on(prefix string, f http.HandlerFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.Method+" "+r.URL.EscapedPath(), prefix) {
			return false
		}
		f(w, r)
		return true
	}
}

func TestBrokenLayer(t *testing.T) {
	t.Run("HTTP1", brokenLayer)
	t.Run("HTTP2", brokenLayer) // a cut connection is another error there
}

func brokenLayer(t *testing.T) {
	h := newHarbor(t)
	good, l := layer("good"), layer(strings.Repeat("damaged ", 100))
	h.push("tools/app", "1", ociImage, manifest(h.blob(ociConfig, config("linux", "amd64")), h.blob(ociLayer, good), h.blob(ociLayer, l)))
	flipped := slices.Clone(l)
	flipped[len(flipped)/2] ^= 1
	stream := func(b []byte) http.HandlerFunc { // no Content-Length, so only the bytes themselves tell
		return func(w http.ResponseWriter, _ *http.Request) { w.(http.Flusher).Flush(); w.Write(b) }
	}
	for name, c := range map[string]struct {
		answer http.HandlerFunc
		class  string
	}{
		"longer":          {stream(append(slices.Clone(l), "more"...)), ""}, // cut at the stated size, whose digest is right
		"longer, wrong":   {stream(append([]byte("more"), l...)), "registry_unreachable"},
		"longer, stated":  {func(w http.ResponseWriter, _ *http.Request) { w.Write(append(slices.Clone(l), "more"...)) }, "registry_unreachable"},
		"shorter":         {stream(l[:len(l)-1]), "registry_unreachable"},
		"wrong digest":    {func(w http.ResponseWriter, _ *http.Request) { w.Write(flipped) }, "registry_unreachable"},
		"dropped":         {drop(l[:len(l)/2], len(l)), "registry_unreachable"},
		"dropped, stream": {drop(l[:len(l)/2], 0), "registry_unreachable"},
		"gone":            {http.NotFound, "image_missing"},
	} {
		h.on(blobs+digestOf(l), c.answer)
		if a := h.run("tools/app:1"); a.Error != c.class { // run checks that no file is left
			t.Errorf("%s gave %+v, want %q", name, a, c.class)
		}
	}
	h.hook = nil
	os.RemoveAll(filepath.Dir(h.out()))
	// a file that can't be written is not the image's fault
	h.want(h.run("tools/app:1", "-out", filepath.Join(h.dir, "gone", "image.tar")), "sandbox_error")
}

// drop writes b and cuts the connection; size > 0 is the Content-Length it states.
func drop(b []byte, size int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if size > 0 {
			w.Header().Set("Content-Length", fmt.Sprint(size))
		}
		w.Write(b)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
}

// raw answers with exactly s.
func raw(s string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		io.WriteString(c, s)
		c.Close()
	}
}

func TestRedirect(t *testing.T) {
	h := newHarbor(t)
	l := layer("in the storage")
	h.push("tools/app", "1", ociImage, manifest(h.blob(ociConfig, config("linux", "amd64")), h.blob(ociLayer, l)))
	var got []string // the Authorization headers the storage saw
	bucket := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Authorization"))
		if strings.HasPrefix(r.URL.Path, "/expired") {
			http.Error(w, "<Error>"+r.URL.RawQuery+"</Error>", http.StatusForbidden)
			return
		}
		w.Write(l)
	}))
	bucket.TLS = &tls.Config{Certificates: h.certs}
	bucket.StartTLS()
	t.Cleanup(bucket.Close)

	to := func(address string) answerJSON {
		h.on(blobs+digestOf(l), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, address, http.StatusTemporaryRedirect)
		})
		return h.run("tools/app:1")
	}
	signed := "/bucket/layer?X-Amz-Signature=" + h.token + "&X-Amz-Credential=" + h.pass
	if a := to("https://" + h.user + ":" + h.pass + "@" + storage + signed); a.Error != "registry_unreachable" || !strings.Contains(a.Message, "login at "+storage) {
		t.Errorf("an address with a login in it gave %+v", a)
	}
	if a := to("https://" + storage + signed); a.Error != "registry_unreachable" || !strings.Contains(a.Message, "proxy did not connect to "+storage) {
		t.Errorf("a host the proxy blocks gave %+v, want one that names it", a)
	}
	h.want(to("https://"+storage+"%E2%80%AE%E2%80%A8<b>"+signed), "registry_unreachable") // run looks at the message
	h.want(to("https://10.0.0.5:9000"+signed), "registry_unreachable")
	h.want(to("https://"+storage+"/%zz"+signed), "registry_unreachable")
	h.want(to("http://"+storage+signed), "registry_unreachable") // the proxy complains if it is followed
	if len(got) > 0 {
		t.Errorf("a refused redirect was followed: %q", got)
	}
	h.routes[storage+":443"] = bucket.Listener.Addr().String()
	h.want(to("https://"+storage+signed), "")
	if !slices.Equal(got, []string{""}) {
		t.Errorf("the storage host must get no login: %q", got)
	}
	// the storage's refusal says nothing about Harbor's login
	if a := to("https://" + storage + "/expired" + signed); a.Error != "registry_unreachable" || !strings.Contains(a.Message, "403") {
		t.Errorf("an expired link gave %+v", a)
	}
}

// The registry says where to get a token. The login may go to its own address only, also when the proxy lets through more.
func TestLoginHost(t *testing.T) {
	h := newHarbor(t)
	h.image("tools/app", "1", "linux", "amd64")
	h.routes[storage+":443"] = h.addr
	var got []string
	realm := ""
	h.on("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.Host == storage {
			got = append(got, r.Header.Get("Authorization"))
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	for _, realm = range []string{"https://" + storage + "/token", "https://" + host + "@" + storage + "/token", "https://" + host + ":8443/token"} {
		if a := h.run("tools/app:1"); a.Error != "registry_unreachable" || !strings.Contains(a.Message, "asks for the login at") {
			t.Errorf("%q gave %+v", realm, a)
		}
	}
	realm = "http://" + host + "/token" // the proxy complains if it is followed
	h.want(h.run("tools/app:1"), "registry_unreachable")
	// no redirect is followed on the way to a token, not even without the login or to the same host
	var asked []string // what the registry was asked for
	for _, from := range []string{"/v2/", "/token"} {
		for _, to := range []string{"https://" + storage + "/token", "https://" + host + "/elsewhere"} {
			asked = nil
			h.on("GET /", func(w http.ResponseWriter, r *http.Request) {
				if r.Host == storage {
					got = append(got, r.URL.Path)
				}
				asked = append(asked, r.URL.Path)
				if r.URL.Path == from {
					http.Redirect(w, r, to, http.StatusTemporaryRedirect)
					return
				}
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+host+`/token",service="x"`)
				w.WriteHeader(http.StatusUnauthorized)
			})
			if a := h.run("tools/app:1"); a.Error != "registry_unreachable" || !strings.Contains(a.Message, host+" answered HTTP 307") || asked[len(asked)-1] != from {
				t.Errorf("a redirect from %s to %s gave %+v after %q", from, to, a, asked)
			}
		}
	}
	if len(got) > 0 {
		t.Errorf("the other host was asked: %q", got)
	}
	// the same address, written with its port
	h.hook = nil
	h.want(h.run("tools/app:1", "-url", "https://"+host+":443"), "")
}

// What the checks saw must be what is downloaded.
func TestLimitsHold(t *testing.T) {
	h := newHarbor(t)
	cfg, small := h.blob(ociConfig, config("linux", "amd64")), h.blob(ociLayer, layer("small"))
	amd64 := map[string]any{"os": "linux", "architecture": "amd64"}
	big := h.push("tools/app", "big", ociImage, manifest(cfg, h.blob(ociLayer, make([]byte, 2000000))))
	big.Platform = amd64
	both := manifest(cfg, small) // an index that also looks like a small image
	both["manifests"] = []desc{big}
	middle := h.push("tools/app", "", ociIndex, both)
	middle.Platform = amd64
	h.push("tools/app", "nested", ociIndex, map[string]any{"schemaVersion": 2, "manifests": []desc{middle}})
	h.push("tools/app", "layers", ociImage, manifest(cfg, slices.Repeat([]desc{small}, 501)...))
	for _, tag := range []string{"nested", "layers"} {
		h.want(h.run("tools/app:"+tag), "image_unsupported")
	}
	long := manifest(cfg, small)
	long["annotations"] = map[string]string{"a": strings.Repeat("a", 1<<20)}
	h.push("tools/app", "long", ociImage, long)
	h.want(h.run("tools/app:long"), "registry_unreachable")
	if n := h.count(blobs); n > 0 {
		t.Errorf("%d layer or config requests", n)
	}
	h.want(h.run("tools/app:big", "-max-bytes", "2000000"), "") // the limit of a manifest is not the layers'
}

// 100 images with as many labels as a buildpacks builder has.
func TestManyLabels(t *testing.T) {
	h := newHarbor(t)
	img := h.image("tools/app", "1", "linux", "amd64")
	for i := range 100 {
		a := entry(img, i, tagJSON{fmt.Sprint(i), ago(i)})
		a.Extra = strings.Repeat("x", 50<<10)
		h.artifacts["tools/app"] = append(h.artifacts["tools/app"], a)
	}
	if a := h.run("tools/app:*"); a.Error != "" || a.Tag != "0" {
		t.Errorf("got %+v", a)
	}
}

func TestLinkInOut(t *testing.T) {
	h := newHarbor(t)
	h.image("tools/app", "1", "linux", "amd64")
	victim := h.file("victim", []byte("precious"))
	os.MkdirAll(filepath.Dir(h.out()), 0o700)
	os.Symlink(victim, h.out()+".part")
	h.want(h.run("tools/app:1"), "")
	if b, _ := os.ReadFile(victim); string(b) != "precious" {
		t.Error("written through a link")
	}
	if f, err := os.Lstat(h.out()); err != nil || !f.Mode().IsRegular() {
		t.Errorf("not a regular file: %v %v", f, err)
	}
}

func TestAnswers(t *testing.T) {
	h := newHarbor(t)
	img := h.image("tools/app", "1", "linux", "amd64")
	h.artifacts["tools/app"] = []artifactJSON{entry(img, 1, tagJSON{"1", ago(1)})}
	list, head, get := "GET /api/", "HEAD /v2/", "GET /v2/tools/app/manifests/"
	text := func(code int, contentType, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			w.WriteHeader(code)
			io.WriteString(w, body)
		}
	}
	page := "<html>Sign in as " + h.user + " with " + h.pass + "</html>"
	// the text claims another reason than the status, and repeats the login: only the status may count
	lie := `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"` + h.user + ":" + h.pass + " " + h.token + ` https://x/?sig=1"}]}`
	for _, c := range []struct {
		name, prefix string
		answer       http.HandlerFunc
		class        string
	}{
		{"empty list", list, text(200, "application/json", "[]"), "image_missing"},
		{"null list", list, text(200, "application/json", "null"), "image_missing"},
		{"no body", list, text(200, "application/json", ""), "registry_unreachable"},
		{"not JSON", list, text(200, "application/json", `[{"digest":`), "registry_unreachable"},
		{"not a list", list, text(200, "application/json", lie), "registry_unreachable"},
		{"no push time", list, text(200, "application/json", `[{"digest":"`+img.Digest+`","tags":[{"name":"1"}]}]`), "registry_unreachable"},
		{"time JSON can't hold", list, text(200, "application/json", `[{"digest":"`+img.Digest+`","tags":[{"name":"1","push_time":"2026-01-01T00:00:00+24:00"}]}]`), "registry_unreachable"},
		{"long page", list, text(200, "application/json", "["+strings.Repeat(" ", 4<<20)+"]"), "registry_unreachable"},
		{"no digest", list, text(200, "application/json", `[{"tags":[{"name":"1","push_time":"`+ago(1)+`"}]}]`), "registry_unreachable"},
		{"odd digest", list, text(200, "application/json", `[{"digest":"`+h.token+`","tags":[{"name":"1","push_time":"`+ago(1)+`"}]}]`), "registry_unreachable"},
		{"odd tag", list, text(200, "application/json", `[{"digest":"`+img.Digest+`","tags":[{"name":"1\n`+h.pass+`","push_time":"`+ago(1)+`"}]}]`), "registry_unreachable"},
		{"page", list, text(200, "text/html", page), "registry_unreachable"},
		{"redirect", list, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login?next="+h.pass, 302) }, "registry_unreachable"},
		{"401", list, text(401, "application/json", lie), "registry_auth"},
		{"403", list, text(403, "application/json", lie), "registry_auth"},
		{"404", list, text(404, "application/json", lie), "image_missing"},
		{"500", list, text(500, "application/json", lie), "registry_unreachable"},
		{"403 with a long page", list, text(403, "text/html", strings.Repeat(page, 2000)), "registry_auth"},
		{"broken header", list, raw("HTTP/1.1 200 OK\r\nno-colon?sig=" + h.token + h.pass + "\r\n\r\n"), "registry_unreachable"},
		{"dropped", list, drop([]byte("[{"), 100), "registry_unreachable"},
		{"page", head, text(200, "text/html", page), "registry_unreachable"},
		{"401", head, text(401, "application/json", lie), "registry_auth"},
		{"403", head, text(403, "application/json", lie), "registry_auth"},
		{"404", head, text(404, "application/json", lie), "image_missing"},
		{"500", head, text(500, "application/json", lie), "registry_unreachable"},
		{"page", get, text(200, "text/html", page), "registry_unreachable"},
		{"long page", get, text(200, "text/html", strings.Repeat(page, 1<<20/len(page)+1)), "registry_unreachable"},
		{"page that claims the digest as an old manifest", get, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v1+prettyjws")
			w.Header().Set("Docker-Content-Digest", img.Digest)
			io.WriteString(w, page)
		}, "registry_unreachable"},
		{"404", get, text(404, "application/json", lie), "image_missing"},
		{"403", get, text(403, "application/json", lie), "registry_auth"},
		{"403 with a long page", get, text(403, "text/html", strings.Repeat(page, 2000)), "registry_auth"},
		{"page everywhere", "", text(200, "text/html", page), "registry_unreachable"},
		{"502 everywhere", "", text(502, "text/html", page), "registry_unreachable"},
		{"no registry there", "GET /v2/", text(404, "text/html", page), "registry_unreachable"}, // image_missing would mean the login works
		{"login check 403", "GET /v2/", text(403, "application/json", lie), "registry_auth"},
		{"no token there", "GET /service/token", text(404, "text/html", page), "registry_unreachable"}, // the same
		{"login check 500", "GET /v2/", text(500, "application/json", lie), "registry_unreachable"},
		{"token refused", "GET /service/token", text(401, "application/json", lie), "registry_auth"},
		{"token page", "GET /service/token", text(200, "text/html", page), "registry_unreachable"},
		{"no token", "GET /service/token", text(200, "application/json", `{"tokn":"`+h.token+`"}`), "registry_unreachable"},
	} {
		h.on(c.prefix, c.answer)
		line := "tools/app:1"
		if c.prefix == list {
			line = "tools/app:*"
		}
		if a := h.run(line); a.Error != c.class {
			t.Errorf("%s: %s gave %+v, want %s", c.prefix, c.name, a, c.class)
		}
	}
	h.hook = nil
	h.want(h.run("tools/app:2"), "image_missing")
	h.want(h.run("tools/gone:*"), "image_missing")
}

func TestWrongLogin(t *testing.T) {
	h := newHarbor(t)
	img := h.image("tools/app", "v2.1", "linux", "amd64")
	h.artifacts["tools/app"] = []artifactJSON{entry(img, 1, tagJSON{"v2.1", ago(1)})}
	wrong := h.file("wrong.json", []byte(`{"username":"`+h.user+`","password":"`+random()+`"}`))
	for _, h.public = range []bool{false, true} {
		for _, line := range []string{"tools/app:v2.1", "tools/app:v2.*"} {
			for _, known := range []string{"", img.Digest} {
				h.reqs = nil
				if a := h.run(line, "-login", wrong, "-known", known); a.Error != "registry_auth" || !strings.Contains(a.Message, "expired") {
					t.Errorf("public %t, %s, known %q gave %+v", h.public, line, known, a)
				}
				if len(h.reqs) > 0 {
					t.Errorf("public %t, %s: a refused login went on to %q", h.public, line, h.reqs)
				}
				if a := h.run(line, "-known", known); a.Error != "" || a.Unchanged != (known != "") {
					t.Errorf("public %t, %s, known %q, the right login gave %+v", h.public, line, known, a)
				}
			}
		}
	}
}

// The headers of Gitea, Forgejo and GitLab. GitLab's names the same service.
const (
	giteaChallenge  = `Bearer realm="https://` + host + `/v2/token",service="container_registry",scope="*"` // Forgejo's too
	gitlabChallenge = `Bearer realm="https://` + host + `/jwt/auth",service="container_registry"`
)

func TestGitea(t *testing.T) {
	h := newHarbor(t)
	h.challenge = giteaChallenge
	const repo = "tools/team/api"
	old, moved := h.image(repo, "v2.9", "linux", "amd64"), h.image(repo, "v2.0", "linux", "amd64")
	tag := func(name, version string, pushed int) versionJSON {
		return versionJSON{"container", name, version, ago(pushed)}
	}
	signature := strings.Replace(moved.Digest, ":", "-", 1)
	h.versions = map[string][]versionJSON{"tools": {
		tag("team/api", signature, 0), tag("team/api", signature+".sig", 0), tag("team/api", "sha256:"+strings.Repeat("a", 64), 0),
		tag("team/api-old", "v2.7", 1), tag("my/team/api", "v2.8", 1), // q finds these too
		tag("team/api", "v2.9", 10), tag("team/api", "v21", 5),
	}}
	for i := range 60 {
		h.versions["tools"] = append(h.versions["tools"], tag("team/api", fmt.Sprint("nightly-", i), 20+i))
	}
	h.versions["tools"] = append(h.versions["tools"], tag("team/api", "v2.0", 2)) // on the second page, moved last
	pushed := h.versions["tools"][len(h.versions["tools"])-1].CreatedAt

	for _, pattern := range []string{"v2.*", "V2.*"} { // both servers keep tags in lower case
		h.reqs = nil
		a := h.run(repo + ":" + pattern)
		if a.Tag != "v2.0" || a.Digest != moved.Digest || a.Error != "" {
			t.Errorf("%s gave %+v, want the tag pushed last, v2.0", pattern, a)
		}
		if got, err := time.Parse(time.RFC3339, a.PushedAt); err != nil || got.UTC().Format("2006-01-02T15:04:05.000Z") != pushed {
			t.Errorf("pushed_at %q, want %s", a.PushedAt, pushed)
		}
		if h.count("HEAD ") != 1 || h.count("GET /api/v1/") != 3 || h.count("GET /api/") != 3 {
			t.Errorf("want three pages of Gitea's list and one HEAD: %q", h.reqs)
		}
	}
	if a := h.run(repo + ":*"); a.Tag != "v2.0" { // the signatures and the image without a tag are newer
		t.Errorf("* gave %+v, want v2.0", a)
	}
	if a := h.run(repo+":v2.*", "-known", moved.Digest); !a.Unchanged || a.Tag != "v2.0" {
		t.Errorf("a known digest gave %+v", a)
	}
	if a := h.run(repo + ":v2.9"); a.Digest != old.Digest || a.PushedAt != "" {
		t.Errorf("a named tag gave %+v", a)
	}
	h.want(h.run(repo+":v3*"), "image_missing")
	h.want(h.run("tools/gone:*"), "image_missing")

	delete(h.manifests, repo+":v2.0") // deleted after the list was read
	h.want(h.run(repo+":v2.*"), "image_missing")

	for name, list := range map[string][]versionJSON{
		"no push time": {{"container", "app", "1", ""}}, "odd tag": {tag("app", "1\n"+h.pass, 1)},
		"time JSON can't hold": {{"container", "app", "1", "2026-01-01T00:00:00+24:00"}}} {
		h.versions["tools"] = list
		if a := h.run("tools/app:*"); a.Error != "registry_unreachable" {
			t.Errorf("%s gave %+v", name, a)
		}
	}
	h.versions["tools"] = slices.Repeat([]versionJSON{tag("app", "1", 1)}, 5001)
	if a := h.run("tools/app:*"); a.Error != "registry_not_configured" || !strings.Contains(a.Message, "name one tag") {
		t.Errorf("5,001 tags gave %+v", a)
	}
	// the limits hold for a server that never ends its list, sends too much, or nothing
	for name, c := range map[string]struct {
		answer    http.HandlerFunc
		class, in string
		asked     int
	}{
		"endless":   {func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "["+strings.Repeat("{},", 49)+"{}]") }, "registry_not_configured", "over 5000 tags", 101},
		"long page": {func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "["+strings.Repeat(" ", 4<<20)+"]") }, "registry_unreachable", "too big", 1},
		"hangs":     {func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, "registry_unreachable", "limit of 2s", 1},
		"redirect":  {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/user/login", http.StatusSeeOther) }, "registry_unreachable", "HTTP 303", 1},
	} {
		h.reqs = nil
		h.on("GET /api/v1/", c.answer)
		limit := "20s"
		if name == "hangs" {
			limit = "2s"
		}
		if a := h.run("tools/app:*", "-timeout", limit); a.Error != c.class || !strings.Contains(a.Message, c.in) || len(h.reqs) != c.asked {
			t.Errorf("%s gave %+v after %d requests, want %s after %d", name, a, len(h.reqs), c.class, c.asked)
		}
	}
	h.hook = nil

	h.versions["tools"] = []versionJSON{tag("team/api", "v2.9", 1)}
	wrong := h.file("wrong.json", []byte(`{"username":"`+h.user+`","password":"`+random()+`"}`))
	for _, h.public = range []bool{false, true} {
		for _, line := range []string{repo + ":v2.9", repo + ":v2.*"} {
			h.reqs = nil
			h.want(h.run(line, "-login", wrong), "registry_auth")
			if len(h.reqs) > 0 {
				t.Errorf("public %t, %s: a refused login went on to %q", h.public, line, h.reqs)
			}
		}
	}
	h.on("GET /api/v1/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }) // a token without read:package
	h.want(h.run(repo+":v2.*"), "registry_auth")
}

// Whose list a pattern is looked up in.
func TestKind(t *testing.T) {
	h := newHarbor(t)
	for _, c := range [][2]string{{"", "GET /api/v2.0/"}, {giteaChallenge, "GET /api/v1/packages/"},
		{strings.Replace(giteaChallenge, "/v2/token", "/git/v2/token", 1), "GET /api/v1/packages/"}} { // Forgejo's with a path in ROOT_URL
		h.challenge, h.reqs = c[0], nil
		h.want(h.run("tools/app:*"), "image_missing")
		if h.count("GET /api/") != 1 || h.count(c[1]) != 1 {
			t.Errorf("%q asked %q, want %s", c[0], h.reqs, c[1])
		}
	}
	// any other registry has no list Berite knows: the pattern is the reason, not the image or the login
	h.on("GET /jwt/auth", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"token":"`+h.token+`"}`) })
	for _, c := range []string{gitlabChallenge, strings.Replace(giteaChallenge, "container_registry", "other", 1)} {
		h.challenge, h.reqs = c, nil
		if a := h.run("tools/app:*"); a.Error != "registry_not_configured" || !strings.Contains(a.Message, "name one tag") || h.count("GET /api/") != 0 {
			t.Errorf("%q gave %+v and asked %q", c, a, h.reqs)
		}
	}
}

// A registry that takes the login itself, without tokens.
func TestBasicRegistry(t *testing.T) {
	h := newHarbor(t)
	h.image("tools/app", "1", "linux", "amd64")
	hits := 0
	h.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if user, pass, _ := r.BasicAuth(); user != h.user || pass != h.pass {
			w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		hits++
		r.Header.Set("Authorization", "Bearer "+h.token)
		return false
	}
	h.want(h.run("tools/app:1"), "")
	hits, h.reqs = 0, nil
	h.want(h.run("tools/app:1", "-login", h.file("wrong.json", []byte(`{"username":"a","password":"b"}`))), "registry_auth")
	if hits > 0 || len(h.reqs) > 0 {
		t.Errorf("a refused login went on to %q", h.reqs)
	}
}

// AWS ECR takes the login itself on every request and sends layers from S3: the storage must be asked, without the login.
func TestBasicRedirect(t *testing.T) {
	h := newHarbor(t)
	l := layer("in the storage")
	h.push("tools/app", "1", ociImage, manifest(h.blob(ociConfig, config("linux", "amd64")), h.blob(ociLayer, l)))
	var got []string // the Authorization headers the storage saw
	h.routes[storage+":443"] = h.addr
	h.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Host == storage {
			got = append(got, r.Header.Get("Authorization"))
			w.Write(l)
			return true
		}
		if user, pass, _ := r.BasicAuth(); user != h.user || pass != h.pass {
			w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		if strings.HasSuffix(r.URL.Path, digestOf(l)) {
			http.Redirect(w, r, "https://"+storage+"/bucket/layer?X-Amz-Signature=x", http.StatusTemporaryRedirect)
			return true
		}
		r.Header.Set("Authorization", "Bearer "+h.token)
		return false
	}
	h.want(h.run("tools/app:1"), "")
	if !slices.Equal(got, []string{""}) {
		t.Errorf("the storage host must be asked once, without a login: %q", got)
	}
}

// What AWS's names stand for in the tests. Only the test's own proxy is ever asked for them.
const (
	ecr       = "000000000000.dkr.ecr.eu-central-1.amazonaws.com"
	ecrAPI    = "api.ecr.eu-central-1.amazonaws.com"
	ecrBucket = "prod-eu-central-1-starport-layer-bucket.s3.eu-central-1.amazonaws.com"
)

// The signature the AWS SDK for Go (aws-sdk-go-v2 1.41.5, aws/signer/v4) makes of this request at this time with the
// example key in AWS's documentation.
func TestSignature(t *testing.T) {
	r, err := http.NewRequest("POST", "https://"+ecrAPI+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	key := authn.Basic{Username: "AKIA" + "IOSFODNN7EXAMPLE", Password: "wJalrXUtn" + "FEMI/K7MDENG" + "/bPxRfiCYEXAMPLEKEY"}
	signECR(r, "{}", "eu-central-1", key, time.Date(2026, 12, 30, 12, 8, 7, 0, time.FixedZone("", 3*3600)))
	want := "AWS4-HMAC-SHA256 Credential=" + key.Username + "/20261230/eu-central-1/ecr/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature=759ab08c80c0c8ee1a6f3aab8340976aa24218abf6589de5fa815d81097659f0"
	if got := r.Header.Get("Authorization"); got != want || r.Header.Get("X-Amz-Date") != "20261230T090807Z" {
		t.Errorf("got  %s at %s\nwant %s", got, r.Header.Get("X-Amz-Date"), want)
	}
}

// aws makes h an ECR registry with its API and its bucket, as AWS describes them: the API gives h.token for a request
// signed with h.user and h.pass, the registry takes only that password and sends every layer and config from the bucket.
// h.other answers first if it returns true. What each host got as a login is in the map it returns.
func (h *harbor) aws() map[string][]string {
	h.user, h.pass = "AKIA"+strings.ToUpper(random()[:16]), random()+"/+"+random()[:8]
	logins := map[string][]string{}
	for _, name := range []string{ecr, ecrAPI, ecrBucket, strings.ToUpper(ecr)} {
		h.routes[name+":443"] = h.addr
	}
	h.hook = func(w http.ResponseWriter, r *http.Request) bool {
		r.Host = strings.ToLower(strings.TrimSuffix(r.Host, ":443"))
		h.mu.Lock()
		login := r.Header.Get("Authorization")
		if !slices.Contains(logins[r.Host], login) {
			logins[r.Host] = append(logins[r.Host], login)
		}
		h.mu.Unlock()
		if h.other != nil && h.other(w, r) {
			return true
		}
		switch r.Host {
		case ecrAPI:
			body, _ := io.ReadAll(r.Body)
			at, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
			want, _ := http.NewRequest("POST", "https://"+ecrAPI+"/", nil)
			signECR(want, "{}", "eu-central-1", authn.Basic{Username: h.user, Password: h.pass}, at)
			id := strings.Contains(login, "Credential="+h.user+"/")
			if r.Method != "POST" || r.URL.Path != "/" || string(body) != "{}" || r.Header.Get("X-Amz-Target") != want.Header.Get("X-Amz-Target") {
				h.t.Errorf("not a GetAuthorizationToken: %s %s %s", r.Method, r.URL, body)
			}
			switch {
			case !id:
				awsError(w, 400, "UnrecognizedClientException")
			case login != want.Header.Get("Authorization") || time.Since(at).Abs() > time.Minute:
				awsError(w, 400, "InvalidSignatureException")
			default:
				fmt.Fprintf(w, `{"authorizationData":[{"authorizationToken":"%s","expiresAt":1.7986e9,"proxyEndpoint":"https://%s"}]}`,
					base64.StdEncoding.EncodeToString([]byte("AWS:"+h.token)), storage) // not where the password may go
			}
			return true
		case ecrBucket:
			if login != "" || !strings.HasPrefix(r.URL.Path, "/layers/") {
				http.Error(w, "Only one auth mechanism allowed", http.StatusBadRequest)
				return true
			}
			w.Write(h.blobs[strings.TrimPrefix(r.URL.Path, "/layers/")])
			return true
		}
		if user, pass, _ := r.BasicAuth(); user != "AWS" || pass != h.token {
			w.Header().Set("WWW-Authenticate", `Basic realm="https://`+ecr+`/",service="ecr.amazonaws.com"`)
			http.Error(w, `{"errors":[{"code":"DENIED","message":"Not Authorized"}]}`, http.StatusUnauthorized)
			return true
		}
		if _, digest, ok := strings.Cut(r.URL.Path, "/blobs/"); ok {
			http.Redirect(w, r, "https://"+ecrBucket+"/layers/"+digest+"?X-Amz-Signature="+h.token, http.StatusTemporaryRedirect)
			return true
		}
		r.Header.Set("Authorization", "Bearer "+h.token)
		return false
	}
	return logins
}

// awsError answers as AWS's JSON APIs do. The text must show up nowhere: AWS's can repeat the signed request.
func awsError(w http.ResponseWriter, code int, kind string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"__type":%q,"message":"FREE TEXT"}`, kind)
}

func TestECR(t *testing.T) {
	h := newHarbor(t)
	logins := h.aws()
	h.image("team/app", "1", "linux", "amd64")
	h.image("web", "1", "linux", "amd64")
	password := "Basic " + base64.StdEncoding.EncodeToString([]byte("AWS:"+h.token))
	for _, c := range [][2]string{{"team/app:1", "https://" + ecr}, {"web:1", "https://" + ecr}, {"web:1", "https://" + strings.ToUpper(ecr) + ":443"}} {
		clear(logins)
		h.reqs = nil
		h.want(h.run(c[0], "-url", c[1]), "")
		if h.count("POST /") != 1 || len(logins[ecrAPI]) != 1 || !slices.Equal(logins[ecrBucket], []string{""}) || !slices.Equal(logins[ecr], []string{"", password}) {
			t.Errorf("%v: the API must be asked once, only the registry gets the password, the bucket no login: %q", c, logins)
		}
	}
	known := h.manifests["web:1"].body
	if a := h.run("web:1", "-url", "https://"+ecr, "-known", digestOf(known)); !a.Unchanged {
		t.Errorf("a known digest gave %+v", a)
	}
	if a := h.run("web:*", "-url", "https://"+ecr); a.Error != "registry_not_configured" || !strings.Contains(a.Message, "name one tag instead of the pattern *") {
		t.Errorf("a pattern gave %+v", a)
	}
	h.want(h.run("web:2", "-url", "https://"+ecr), "image_missing")

	// what isn't the id of a lasting access key is sent nowhere: a swapped pair would show the secret
	clear(logins)
	for _, user := range []string{"AWS", h.pass, "ASIA" + h.user[4:], h.user + "\n", h.user + "/x"} {
		b, _ := json.Marshal(map[string]string{"username": user, "password": h.user})
		if a := h.run("web:1", "-url", "https://"+ecr, "-login", h.file("odd.json", b)); a.Error != "registry_not_configured" || !strings.Contains(a.Message, "access key") {
			t.Errorf("the user %q gave %+v", user, a)
		}
	}
	if len(logins) > 0 {
		t.Errorf("sent for an odd login: %q", logins)
	}

	// only ECR's own names make a login an access key: anywhere else, a look-alike or a mistyped name too, the secret would
	// be the password
	for _, other := range []string{host, ecr + ".example.org", ecr + ".cn", "0" + ecr, "x" + ecr[12:], strings.Replace(ecr, "eu-central-1", "eu.central-1", 1), strings.Replace(ecr, ".", "x", 1)} {
		h.reqs = nil
		if a := h.run("web:1", "-url", "https://"+other); a.Error != "registry_not_configured" || !strings.Contains(a.Message, "nothing was sent") || len(h.reqs) > 0 {
			t.Errorf("%s gave %+v, and nobody may be asked: %q", other, a, h.reqs)
		}
	}
	clear(logins)
	for _, l := range [][2]string{{h.pass, h.user}, {" " + h.user, h.pass}, {h.user + "\n", h.pass}, {`"` + h.user + `"`, h.pass}, {"ASIA" + h.user[4:], h.pass}} {
		b, _ := json.Marshal(map[string]string{"username": l[0], "password": l[1]})
		if a := h.run("web:1", "-login", h.file("odd.json", b)); a.Error != "registry_not_configured" || !strings.Contains(a.Message, "nothing was sent") || len(logins) > 0 {
			t.Errorf("the login %q gave %+v, and nobody may be asked: %q", l, a, logins)
		}
	}
}

func TestECRFailures(t *testing.T) {
	h := newHarbor(t)
	logins := h.aws()
	h.image("team/app", "1", "linux", "amd64")
	login := func(user, pass string) []string {
		b, _ := json.Marshal(map[string]string{"username": user, "password": pass})
		return []string{"-login", h.file(random(), b)}
	}
	at := func(host, path string, answer http.HandlerFunc) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			if r.Host != host || !strings.Contains(r.URL.Path, path) {
				return false
			}
			answer(w, r)
			return true
		}
	}
	says := func(code int, kind string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { awsError(w, code, kind) }
	}
	clock := func(off time.Duration) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Date", time.Now().Add(off).UTC().Format(http.TimeFormat))
			awsError(w, 400, "InvalidSignatureException")
		}
	}
	denied := func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"errors":[{"code":"DENIED","message":"FREE TEXT"}]}`, http.StatusForbidden)
	}
	text := func(s string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, s) }
	}
	for name, c := range map[string]struct {
		other     func(http.ResponseWriter, *http.Request) bool
		more      []string
		class, in string
	}{
		"unknown key":   {nil, login("AKIA"+strings.Repeat("0", 16), h.pass), "registry_auth", "refused the access key (HTTP 400, UnrecognizedClientException)"},
		"wrong secret":  {nil, login(h.user, random()), "registry_auth", "refused the access key (HTTP 400, InvalidSignatureException)"},
		"too late":      {at(ecrAPI, "/", says(400, "RequestExpired")), nil, "registry_auth", "refused the access key (HTTP 400, RequestExpired)"},
		"other 403":     {at(ecrAPI, "/", says(403, "<b>odd</b>")), nil, "registry_auth", "refused the access key (HTTP 403)"},
		"clock behind":  {at(ecrAPI, "/", clock(42*time.Minute)), nil, "registry_auth", "clock of this computer is wrong by 42m0s"},
		"clock ahead":   {at(ecrAPI, "/", clock(-3*time.Hour)), nil, "registry_auth", "clock of this computer is wrong by 3h0m0s"},
		"clock is fine": {at(ecrAPI, "/", clock(-4*time.Minute)), nil, "registry_auth", "refused the access key"},
		"may not log in": {at(ecrAPI, "/", says(400, "com.amazon.coral.service#AccessDeniedException")), nil, "registry_auth",
			"(HTTP 400, AccessDeniedException): allow it ecr:GetAuthorizationToken"},
		"may not pull":       {at(ecr, "/manifests/", denied), nil, "registry_auth", "ecr:BatchGetImage"},
		"ends in the middle": {at(ecr, "/blobs/", denied), nil, "registry_auth", "password ended"},
		"password refused": {at(ecr, "/v2/", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", "Basic")
			w.WriteHeader(401)
		}), nil, "registry_auth", "ECR refused"},
		"the link has ended":  {at(ecrBucket, "/", denied), nil, "registry_unreachable", ecrBucket + " answered HTTP 403"},
		"too many requests":   {at(ecrAPI, "/", says(400, "ThrottlingException")), nil, "registry_unreachable", ecrAPI + " answered HTTP 400, ThrottlingException"},
		"API broken":          {at(ecrAPI, "/", says(500, "ServerException")), nil, "registry_unreachable", ecrAPI + " answered HTTP 500, ServerException"},
		"API cut":             {at(ecrAPI, "/", drop([]byte("{"), 100)), nil, "registry_unreachable", "connection to " + ecrAPI},
		"no password":         {at(ecrAPI, "/", text(`{"authorizationData":[]}`)), nil, "registry_unreachable", ecrAPI + " gave no usable answer"},
		"half a password":     {at(ecrAPI, "/", text(`{"authorizationData":[{"authorizationToken":"QVdT"}]}`)), nil, "registry_unreachable", ecrAPI + " gave no usable answer"},
		"a page":              {at(ecrAPI, "/", text("<html>")), nil, "registry_unreachable", ecrAPI + " gave no usable answer"},
		"endless":             {at(ecrAPI, "/", text(strings.Repeat(" ", 1<<20+1))), nil, "registry_unreachable", "over 1 MiB"},
		"API sends elsewhere": {at(ecrAPI, "/", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "https://"+ecrBucket+"/x", 307) }), nil, "registry_unreachable", ecrAPI + " answered HTTP 307"},
	} {
		clear(logins)
		h.other = c.other
		a := h.run("team/app:1", append([]string{"-url", "https://" + ecr}, c.more...)...) // it checks that no file is left
		if a.Error != c.class || !strings.Contains(a.Message, c.in) || strings.Contains(a.Message, "FREE TEXT") || strings.Contains(a.Message, "odd") || len(a.Message) > 300 {
			t.Errorf("%s gave %+v, want %s with %q", name, a, c.class, c.in)
		}
		if slices.ContainsFunc(logins[ecrBucket], func(l string) bool { return l != "" }) || name == "API sends elsewhere" && len(logins[ecrBucket]) > 0 {
			t.Errorf("%s: the bucket got %q", name, logins[ecrBucket])
		}
		if strings.Contains(c.in, ecrAPI) && len(logins[ecr]) > 0 || c.more != nil && len(logins[ecr]) > 0 {
			t.Errorf("%s: went on to the registry: %q", name, logins[ecr])
		}
	}
	h.other = nil
	for why, addr := range map[string]string{"the proxy blocks it": "", "nobody is there": "127.0.0.1:1"} {
		h.routes[ecrAPI+":443"] = addr
		if a := h.run("team/app:1", "-url", "https://"+ecr); a.Error != "registry_unreachable" || !strings.Contains(a.Message, ecrAPI) {
			t.Errorf("the API, %s: %+v", why, a)
		}
	}
}

// Forgejo's refusal over HTTP/2 is longer than it states, so reading it fails.
func TestLongRefusalHTTP2(t *testing.T) {
	h := newHarbor(t)
	h.image("tools/app", "1", "linux", "amd64")
	h.on("GET /service/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "50")
		w.WriteHeader(http.StatusUnauthorized)
		if _, err := io.WriteString(w, strings.Repeat("x", 67)); err != nil || r.ProtoMajor != 2 {
			t.Errorf("not sent as Forgejo does: %s, %v", r.Proto, err)
		}
	})
	h.want(h.run("tools/app:1"), "registry_auth")
	h.want(h.run("tools/app:1", "-url", "https://"+host+":443"), "registry_auth") // the token's address has no port
}

func TestHang(t *testing.T) {
	h := newHarbor(t)
	l := layer(strings.Repeat("slow ", 1000))
	h.push("tools/app", "1", ociImage, manifest(h.blob(ociConfig, config("linux", "amd64")), h.blob(ociLayer, l)))
	h.on(blobs+digestOf(l), func(w http.ResponseWriter, r *http.Request) {
		w.Write(l[:len(l)/2])
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	start := time.Now()
	a := h.run("tools/app:1", "-timeout", "1s")
	if a.Error != "registry_unreachable" || !strings.Contains(a.Message, "1s") {
		t.Errorf("got %+v, want the time limit", a)
	}
	if took := time.Since(start); took < time.Second || took > 5*time.Second {
		t.Errorf("ended after %s, want about 1s", took)
	}
	if h.count(blobs+digestOf(l)) != 1 {
		t.Errorf("the layer was not asked for: %q", h.reqs)
	}
}

func TestConnection(t *testing.T) {
	h := newHarbor(t)
	h.image("tools/app", "1", "linux", "amd64")
	if a := h.run("tools/app:1", "-ca", ""); a.Error != "registry_cert" || !strings.Contains(a.Message, "unknown authority") {
		t.Errorf("a CA nobody trusts gave %+v", a)
	}
	h.routes["other.test:443"] = h.addr
	if a := h.run("tools/app:1", "-url", "https://other.test"); a.Error != "registry_cert" || strings.Contains(a.Message, storage) {
		t.Errorf("a certificate for other names gave %+v, want none of them repeated", a)
	}
	if a := h.run("tools/app:1", "-url", "https://blocked.test"); a.Error != "registry_unreachable" || !strings.Contains(a.Message, "blocked.test") {
		t.Errorf("a blocked host gave %+v", a)
	}
	if len(h.reqs) > 0 {
		t.Errorf("requests over a connection that isn't trusted: %q", h.reqs)
	}

	// The library tries plain http on a private address when https fails, and would send the login there.
	var got []string
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		if _, _, ok := r.BasicAuth(); !ok {
			w.Header().Set("WWW-Authenticate", "Basic")
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(plain.Close)
	h.want(h.run("tools/app:1", "-url", strings.Replace(plain.URL, "http:", "https:", 1)), "registry_unreachable")
	if len(got) > 0 {
		t.Errorf("sent without TLS: %q", got)
	}
	h.want(h.run("tools/app:1", "-url", "https://"+h.addr, "-ca", ""), "registry_cert") // and not what became of the try without TLS
	plain.Close()
	h.want(h.run("tools/app:1", "-url", strings.Replace(plain.URL, "http:", "https:", 1)), "registry_unreachable")
}
