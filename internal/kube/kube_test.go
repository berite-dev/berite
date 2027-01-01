package kube

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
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

	"github.com/berite-dev/berite/internal/docker"
)

// fakeAPI is a Kubernetes API server for one namespace: it stores pods and Secrets, answers a pod GET with
// status(name, n) on its n-th poll, and "runs" the container by writing out's files into its out dir.
type fakeAPI struct {
	t      *testing.T
	outs   string // the client's out dirs: <blobs>/sandbox/<client>
	mu     sync.Mutex
	objs   map[string][]byte // "pods/<name>", "secrets/<name>"
	calls  []string
	gets   map[string]int
	gone   map[string]bool // deleted with a grace period, the container still runs
	status func(name string, n int) string
	out    map[string]string // file → content, written when status reports terminated
	token  string            // the one accepted; others get 401
	on401  func()
	list   []string // extra pod names a label list returns
	dry    func(kind string, obj []byte) (int, string)
	dying  int                                 // how many more GETs find a pod that got a grace period
	dirAt  map[string]bool                     // whether the out dir existed when the Secret was created
	fail   func(r *http.Request) (int, string) // a status != 0 answers the request with it and the message
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		if f.on401 != nil {
			f.on401()
		}
		http.Error(w, `{"message":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if f.fail != nil {
		if code, msg := f.fail(r); code != 0 {
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(map[string]any{"message": msg})
			return
		}
	}
	const ns = "/api/v1/namespaces/berite/"
	rest, ok := strings.CutPrefix(r.URL.Path, ns)
	if !ok {
		if strings.HasPrefix(r.URL.Path, "/apis/networking.k8s.io/v1/namespaces/berite/networkpolicies/") {
			w.Write([]byte(`{}`))
			return
		}
		http.NotFound(w, r)
		return
	}
	kind, name, _ := strings.Cut(rest, "/")
	switch {
	case r.Method == http.MethodPost:
		b, _ := io.ReadAll(r.Body)
		if r.URL.Query().Get("dryRun") == "All" {
			code, msg := f.dry(kind, b)
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(map[string]any{"message": msg})
			return
		}
		var o struct{ Metadata struct{ Name string } }
		json.Unmarshal(b, &o)
		if kind == "secrets" {
			_, err := os.Stat(filepath.Join(f.outs, o.Metadata.Name))
			f.dirAt[o.Metadata.Name] = err == nil
		}
		f.objs[kind+"/"+o.Metadata.Name] = b
		w.WriteHeader(http.StatusCreated)
		w.Write(b)
	case r.Method == http.MethodGet && kind == "pods" && name == "":
		items := []any{}
		for _, n := range f.list {
			items = append(items, map[string]any{"metadata": map[string]any{"name": n}})
		}
		json.NewEncoder(w).Encode(map[string]any{"items": items})
	case r.Method == http.MethodGet && kind == "pods":
		if f.objs["pods/"+name] == nil {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		if f.gone[name] {
			if f.dying--; f.dying < 0 {
				delete(f.objs, "pods/"+name)
				http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
				return
			}
		}
		f.gets[name]++
		st := f.status(name, f.gets[name])
		if strings.Contains(st, `"terminated"`) {
			for file, s := range f.out {
				os.WriteFile(filepath.Join(f.outs, name, file), []byte(s), 0o644)
			}
		}
		fmt.Fprintf(w, `{"metadata":{"name":%q},"status":%s}`, name, st)
	case r.Method == http.MethodDelete:
		if f.objs[kind+"/"+name] == nil {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return
		}
		if f.dying > 0 && r.URL.Query().Get("gracePeriodSeconds") == "1" {
			f.gone = map[string]bool{name: true}
		} else {
			delete(f.objs, kind+"/"+name)
		}
		w.Write([]byte(`{}`))
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeAPI) called(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

func (f *fakeAPI) obj(key string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objs[key]
}

// setup starts a fake API server over TLS and a worker Client that trusts it, with a blobs, vulndb and files dir.
func setup(t *testing.T, client string) (*Client, *fakeAPI, Config) {
	t.Helper()
	tmp := t.TempDir()
	cfg := Config{Namespace: "berite", Node: "node-1", Client: client, BlobDir: filepath.Join(tmp, "blobs"),
		VulnDB: filepath.Join(tmp, "vulndb"), Files: filepath.Join(tmp, "files"), SADir: filepath.Join(tmp, "sa")}
	for _, d := range []string{cfg.BlobDir, cfg.VulnDB, cfg.Files, cfg.SADir} {
		os.MkdirAll(d, 0o755)
	}
	f := &fakeAPI{t: t, outs: filepath.Join(cfg.BlobDir, "sandbox", client), objs: map[string][]byte{}, gets: map[string]int{}, token: "tok", dirAt: map[string]bool{}}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	os.WriteFile(filepath.Join(cfg.SADir, "ca.crt"), ca, 0o644)
	os.WriteFile(filepath.Join(cfg.SADir, "token"), []byte("tok\n"), 0o600)
	cfg.Host = srv.URL
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.poll, c.unschedulable = 5*time.Millisecond, 50*time.Millisecond
	return c, f, cfg
}

const (
	pending    = `{"phase":"Pending","containerStatuses":[{"state":{"waiting":{"reason":"ContainerCreating"}}}]}`
	running    = `{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}`
	terminated = `{"phase":"Failed","containerStatuses":[{"state":{"terminated":{"exitCode":%d,"reason":%q,"message":"tool-written"}}}]}`
)

func discard(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }

// gone checks that a run left nothing: its pod and Secret deleted, its out dir removed.
func gone(t *testing.T, f *fakeAPI, cfg Config) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range f.objs {
		t.Errorf("left %s", k)
	}
	if ents, _ := os.ReadDir(f.outs); len(ents) > 0 {
		t.Errorf("left out dir %s", ents[0].Name())
	}
}

func TestRunSuccess(t *testing.T) {
	c, f, cfg := setup(t, "worker")
	os.MkdirAll(filepath.Join(cfg.BlobDir, "scans", "1", "src"), 0o755)
	os.MkdirAll(filepath.Join(cfg.VulnDB, "grype"), 0o755)
	os.WriteFile(filepath.Join(cfg.Files, "ca.pem"), []byte("fake-file-cred-456"), 0o600)
	f.status = func(_ string, n int) string {
		if n < 3 {
			return pending
		}
		return fmt.Sprintf(terminated, 3, "Error")
	}
	f.out = map[string]string{"stdout": "out-data\n", "stderr": strings.Repeat("x", 5000) + "TAIL"}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var got []byte
	var all bytes.Buffer
	exit, stderr, err := c.Run(ctx, docker.Spec{Image: "reg/berite-gitleaks@sha256:abc", Cmd: []string{"detect", "--x"}, Stderr: &all,
		Env: []string{"SECRET=fake-env-cred-123"}, User: "65534:65534", Network: "git", Hosts: []string{"localhost"},
		Mounts: []docker.Mount{
			{Type: "bind", Source: filepath.Join(cfg.BlobDir, "scans", "1", "src"), Target: "/src", ReadOnly: true},
			{Type: "bind", Source: "/dev/null", Target: "/src/.gitleaksignore", ReadOnly: true},
			docker.Tmp,
			{Type: "bind", Source: filepath.Join(cfg.Files, "ca.pem"), Target: "/run/berite/ca.pem", ReadOnly: true},
			{Type: "bind", Source: filepath.Join(cfg.VulnDB, "grype"), Target: "/db"},
		}}, func(r io.Reader) (err error) { got, err = io.ReadAll(r); return err })
	if err != nil || exit != 3 || string(got) != "out-data\n" || len(stderr) != tailSize || !strings.HasSuffix(stderr, "TAIL") || all.String() != f.out["stderr"] {
		t.Fatalf("Run = %d, %d bytes of stderr (Spec.Stderr got %d), %v; stdout %q", exit, len(stderr), all.Len(), err, got)
	}
	var name string
	for _, call := range f.calls {
		if after, ok := strings.CutPrefix(call, "DELETE /api/v1/namespaces/berite/pods/"); ok {
			name, _, _ = strings.Cut(after, "?")
		}
	}
	if !strings.HasPrefix(name, "berite-sbx-w-") || !f.dirAt[name] {
		t.Fatalf("pod %q, out dir there before the Secret: %v", name, f.dirAt[name])
	}
	if !f.called("DELETE /api/v1/namespaces/berite/pods/"+name+"?gracePeriodSeconds=0") || !f.called("DELETE /api/v1/namespaces/berite/secrets/"+name) {
		t.Errorf("not deleted: %q", f.calls)
	}
	gone(t, f, cfg)
}

// The created pod and Secret, as the API server got them: every credential is in the Secret only.
func TestManifests(t *testing.T) {
	c, _, cfg := setup(t, "worker")
	os.MkdirAll(filepath.Join(cfg.BlobDir, "scans", "1", "src"), 0o755)
	os.MkdirAll(filepath.Join(cfg.VulnDB, "grype.new"), 0o755)
	os.WriteFile(filepath.Join(cfg.Files, "key.pem"), []byte("fake-file-cred-456"), 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s := docker.Spec{Image: "reg/x@sha256:abc", Cmd: []string{"scan"}, Env: []string{"AWS_SECRET_ACCESS_KEY=fake-env-cred-123"},
		User: "65532:65533", Network: "cloud", Hosts: []string{"localhost:3128"}, Memory: 4 << 30,
		Mounts: []docker.Mount{
			{Type: "bind", Source: filepath.Join(cfg.BlobDir, "scans", "1", "src"), Target: "/src", ReadOnly: true},
			{Type: "bind", Source: "/dev/null", Target: "/src/.gitleaksignore", ReadOnly: true},
			{Type: "bind", Source: filepath.Join(cfg.Files, "key.pem"), Target: "/run/key.pem", ReadOnly: true},
			{Type: "bind", Source: filepath.Join(cfg.VulnDB, "grype.new"), Target: "/db"},
			docker.Tmp,
		}}
	pod, secret, err := c.manifests(ctx, "berite-sbx-w-t", s)
	if err != nil {
		t.Fatal(err)
	}
	pb, _ := json.Marshal(pod)
	sb, _ := json.Marshal(secret)
	for _, cred := range []string{"fake-env-cred-123", "fake-file-cred-456"} {
		b64 := base64.StdEncoding.EncodeToString([]byte(cred))
		if bytes.Contains(pb, []byte(cred)) || bytes.Contains(pb, []byte(b64)) {
			t.Errorf("credential %s in the pod: %s", cred, pb)
		}
		if !bytes.Contains(sb, []byte(b64)) {
			t.Errorf("credential %s not in the Secret", cred)
		}
	}
	for _, want := range []string{
		`"args":["scan"]`,
		// one entry per key, file keys never: the kubelet would make each envFrom key an env var, a 200 KiB CA too
		`"env":[{"name":"AWS_SECRET_ACCESS_KEY","valueFrom":{"secretKeyRef":{"key":"AWS_SECRET_ACCESS_KEY","name":"berite-sbx-w-t"}}},` +
			`{"name":"BERITE_STDOUT","valueFrom":{"secretKeyRef":{"key":"BERITE_STDOUT","name":"berite-sbx-w-t"}}},` +
			`{"name":"BERITE_STDERR","valueFrom":{"secretKeyRef":{"key":"BERITE_STDERR","name":"berite-sbx-w-t"}}}]`,
		`"labels":{"berite.dev/client":"worker","berite.dev/net":"cloud","berite.dev/sandbox":"1"}`,
		`{"mountPath":"/run/out","name":"blobs","readOnly":false,"subPath":"sandbox/worker/berite-sbx-w-t"}`,
		`{"mountPath":"/src","name":"blobs","readOnly":true,"subPath":"scans/1/src"}`,
		`{"mountPath":"/src/.gitleaksignore","name":"run","readOnly":true,"subPath":"berite-mask-1"}`,
		`{"mountPath":"/run/key.pem","name":"run","readOnly":true,"subPath":"berite-file-2"}`,
		`{"mountPath":"/db","name":"vulndb","readOnly":true,"subPath":"grype.new"}`, // the worker never writes vulndb
		`{"emptyDir":{"medium":"Memory","sizeLimit":"4294967296"},"name":"tmp-4"}`,
		`"limits":{"cpu":"2","memory":"4294967296"},"requests":{"cpu":"100m","memory":"4294967296"}`,
		`{"hostnames":["localhost"],"ip":"127.0.0.1"}`, `"dnsPolicy":"None"`, `"nameservers":["127.0.0.1"]`,
		`"runAsGroup":65533`, `"runAsUser":65532`, `"readOnlyRootFilesystem":true`, `"seccompProfile":{"type":"RuntimeDefault"}`,
		`"terminationMessagePolicy":"File"`, `"automountServiceAccountToken":false`, `"serviceAccountName":"berite-sandbox"`,
		`"terminationGracePeriodSeconds":5`, // the policy allows at most 30
		`"matchFields":[{"key":"metadata.name","operator":"In","values":["node-1"]}]`,
	} {
		if !bytes.Contains(pb, []byte(want)) {
			t.Errorf("pod lacks %s:\n%s", want, pb)
		}
	}
	for _, bad := range []string{`"command"`, `"envFrom"`, `"tolerations"`, `"hostUsers"`} {
		if bytes.Contains(pb, []byte(bad)) {
			t.Errorf("pod has %s", bad)
		}
	}
	if d := pod["spec"].(map[string]any)["activeDeadlineSeconds"].(int64); d < 115 || d > 120 {
		t.Errorf("activeDeadlineSeconds %d, want the context's minute + 60", d)
	}
	if !bytes.Contains(sb, []byte(`"BERITE_STDOUT":"`+base64.StdEncoding.EncodeToString([]byte("/run/out/stdout"))+`"`)) || !bytes.Contains(sb, []byte(`"type":"Opaque"`)) {
		t.Errorf("Secret: %s", sb)
	}

	// dbupdate may write grype.new, nothing else of vulndb
	d, _, _ := setup(t, "dbupdate")
	d.cfg.VulnDB = cfg.VulnDB
	pod, _, err = d.manifests(ctx, "berite-sbx-d-t", docker.Spec{Image: "i", User: "1:1", Mounts: []docker.Mount{
		{Type: "bind", Source: filepath.Join(cfg.VulnDB, "grype.new"), Target: "/db"}}})
	if pb, _ := json.Marshal(pod); err != nil || !bytes.Contains(pb, []byte(`{"mountPath":"/db","name":"vulndb","readOnly":false,"subPath":"grype.new"}`)) ||
		!bytes.Contains(pb, []byte(`{"mountPath":"/run/out","name":"blobs","readOnly":false,"subPath":"sandbox/dbupdate/berite-sbx-d-t"}`)) {
		t.Errorf("dbupdate's grype.new or out dir mount: %v %s", err, pb)
	}
}

func TestManifestRefusals(t *testing.T) {
	c, _, cfg := setup(t, "worker")
	os.MkdirAll(filepath.Join(cfg.BlobDir, "real"), 0o755)
	os.Symlink("real", filepath.Join(cfg.BlobDir, "link"))
	for _, tc := range []struct {
		name string
		s    docker.Spec
		want string
	}{
		{"root", docker.Spec{User: "0:0"}, "both > 0"},
		{"bridge", docker.Spec{User: "1:1", Network: "bridge"}, "must be one of"},
		{"host path", docker.Spec{User: "1:1", Mounts: []docker.Mount{{Type: "bind", Source: "/etc", Target: "/x"}}}, "not under the blobs"},
		{"whole claim", docker.Spec{User: "1:1", Mounts: []docker.Mount{{Type: "bind", Source: cfg.BlobDir, Target: "/x"}}}, "not under the blobs"},
		{"symlink", docker.Spec{User: "1:1", Mounts: []docker.Mount{{Type: "bind", Source: filepath.Join(cfg.BlobDir, "link"), Target: "/x"}}}, "is a symlink"},
		{"volume", docker.Spec{User: "1:1", Mounts: []docker.Mount{{Type: "volume", Source: "v", Target: "/x"}}}, "mount type"},
	} {
		if _, _, err := c.manifests(context.Background(), "berite-sbx-w-t", tc.s); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestRunOOM(t *testing.T) {
	c, f, cfg := setup(t, "worker")
	f.status = func(string, int) string { return fmt.Sprintf(terminated, 137, "OOMKilled") }
	f.out = map[string]string{"stdout": "", "stderr": "killed"}
	exit, _, err := c.Run(context.Background(), docker.Spec{Image: "i", User: "1:1"}, discard)
	if !errors.Is(err, docker.ErrOOMKilled) || exit != 137 {
		t.Fatalf("Run = %d, %v; want ErrOOMKilled", exit, err)
	}
	gone(t, f, cfg)
	// a killed child the tool survived: only Spec.OOMKilled says so
	for reason, want := range map[string]bool{"OOMKilled": true, "Completed": false} {
		f.status = func(string, int) string { return fmt.Sprintf(terminated, 0, reason) }
		var killed bool
		if exit, _, err := c.Run(context.Background(), docker.Spec{Image: "i", User: "1:1", OOMKilled: &killed}, discard); exit != 0 || err != nil || killed != want {
			t.Errorf("exit 0, %s: Run = %d, %v, OOMKilled %v", reason, exit, err, killed)
		}
	}
}

func TestRunUnschedulable(t *testing.T) {
	c, f, cfg := setup(t, "worker")
	f.status = func(string, int) string {
		return `{"phase":"Pending","conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable","message":"0/1 nodes are available: 1 Insufficient memory."}]}`
	}
	_, _, err := c.Run(context.Background(), docker.Spec{Image: "i", User: "1:1"}, discard)
	if err == nil || !strings.Contains(err.Error(), "Insufficient memory") {
		t.Fatalf("Run: %v", err)
	}
	gone(t, f, cfg)
}

func TestRunPullError(t *testing.T) {
	c, f, cfg := setup(t, "worker")
	f.status = func(string, int) string {
		return `{"phase":"Pending","containerStatuses":[{"state":{"waiting":{"reason":"ErrImagePull","message":"registry text"}}}]}`
	}
	start := time.Now()
	_, _, err := c.Run(context.Background(), docker.Spec{Image: "i", User: "1:1"}, discard)
	if err == nil || !strings.Contains(err.Error(), "ErrImagePull") || time.Since(start) > 5*time.Second {
		t.Fatalf("Run: %v after %s", err, time.Since(start))
	}
	gone(t, f, cfg)
}

// The context deadline stops the run: the pod is deleted at once (grace 0), and its activeDeadlineSeconds is the
// time left + 60 s, so the kubelet would kill it if the worker died instead.
func TestRunTimeout(t *testing.T) {
	c, f, cfg := setup(t, "worker")
	f.status = func(string, int) string { return running }
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, _, err := c.Run(ctx, docker.Spec{Image: "i", User: "1:1"}, discard)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "ran out of time") {
		t.Fatalf("Run: %v", err)
	}
	if !f.called("DELETE /api/v1/namespaces/berite/pods/berite-sbx-w-") {
		t.Errorf("pod not deleted: %q", f.calls)
	}
	var created string
	for _, call := range f.calls {
		if strings.HasPrefix(call, "POST /api/v1/namespaces/berite/pods") {
			created = call
		}
	}
	if created == "" {
		t.Fatal("no pod created")
	}
	gone(t, f, cfg)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	pod, _, _ := c.manifests(ctx2, "berite-sbx-w-t", docker.Spec{Image: "i", User: "1:1"})
	if d := pod["spec"].(map[string]any)["activeDeadlineSeconds"].(int64); d != 61 {
		t.Errorf("activeDeadlineSeconds %d, want 61", d)
	}
}

// An image without the berite-exec entrypoint writes no stdout file: that fails the run instead of passing as empty.
func TestRunNoShim(t *testing.T) {
	c, f, cfg := setup(t, "worker")
	f.status = func(string, int) string { return fmt.Sprintf(terminated, 0, "Completed") }
	_, _, err := c.Run(context.Background(), docker.Spec{Image: "i", User: "1:1"}, discard)
	if err == nil || !strings.Contains(err.Error(), "berite-exec") {
		t.Fatalf("Run: %v", err)
	}
	gone(t, f, cfg)
}

// A restarted worker's sweep: an out dir whose Secret was made but whose pod never was (the crash window), a pod
// whose dir is gone; dbupdate's dir and a run still in flight are left alone.
func TestSweep(t *testing.T) {
	c, f, cfg := setup(t, "worker")
	for _, d := range []string{"worker/berite-sbx-w-old1", "dbupdate/berite-sbx-d-other", "worker/berite-sbx-w-live"} {
		os.MkdirAll(filepath.Join(cfg.BlobDir, "sandbox", d), 0o777)
	}
	f.objs["secrets/berite-sbx-w-old1"] = []byte("{}")
	f.objs["pods/berite-sbx-w-old2"] = []byte("{}")
	f.objs["secrets/berite-sbx-w-old2"] = []byte("{}")
	f.objs["pods/berite-sbx-w-live"] = []byte("{}")
	f.list = []string{"berite-sbx-w-old2", "berite-sbx-w-live"}
	c.active["berite-sbx-w-live"] = true
	n, err := c.RemoveLeftovers(context.Background())
	if err != nil || n != 2 {
		t.Fatalf("RemoveLeftovers = %d, %v; want 2", n, err)
	}
	for _, k := range []string{"secrets/berite-sbx-w-old1", "pods/berite-sbx-w-old2", "secrets/berite-sbx-w-old2"} {
		if f.obj(k) != nil {
			t.Errorf("%s not deleted", k)
		}
	}
	if f.obj("pods/berite-sbx-w-live") == nil {
		t.Error("a live run's pod was deleted")
	}
	ents, _ := os.ReadDir(f.outs)
	var left []string
	for _, e := range ents {
		left = append(left, e.Name())
	}
	if _, err := os.Stat(filepath.Join(cfg.BlobDir, "sandbox", "dbupdate", "berite-sbx-d-other")); err != nil || !slices.Equal(left, []string{"berite-sbx-w-live"}) {
		t.Errorf("dirs left: %q, dbupdate's: %v", left, err)
	}
	if !f.called("GET /api/v1/namespaces/berite/pods?labelSelector=berite.dev%2Fsandbox%3D1%2Cberite.dev%2Fclient%3Dworker") {
		t.Errorf("no label list: %q", f.calls)
	}
}

// The kubelet rotates the projected token: the client reads it per request, and on a 401 once more.
func TestTokenReread(t *testing.T) {
	c, f, cfg := setup(t, "worker")
	tok := filepath.Join(cfg.SADir, "token")
	f.token = "new"
	os.WriteFile(tok, []byte("old"), 0o600)
	f.on401 = func() { os.WriteFile(tok, []byte("new"), 0o600) } // rotated just after the client read it
	ok, err := c.Internal(context.Background(), "git")
	if err != nil || !ok {
		t.Fatalf("Internal = %v, %v", ok, err)
	}
	if n := strings.Count(strings.Join(f.calls, "\n"), "networkpolicies/berite-default-deny"); n != 2 {
		t.Errorf("%d calls for the first policy, want 2 (401, then the re-read token)", n)
	}
	f.token = "newer" // and a token that is still wrong fails instead of looping
	f.on401 = nil
	if _, err := c.Internal(context.Background(), "git"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("Internal with a bad token: %v", err)
	}
}

// The worker's HTTPS_PROXY is git-api-proxy: the API client must never use it.
func TestNoProxy(t *testing.T) {
	c, _, _ := setup(t, "worker")
	if c.hc.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("the Kubernetes transport uses a proxy")
	}
}

func TestInternal(t *testing.T) {
	c, f, _ := setup(t, "worker")
	if ok, err := c.Internal(context.Background(), "dast"); !ok || err != nil {
		t.Errorf("dast: %v %v", ok, err)
	}
	if ok, _ := c.Internal(context.Background(), "berite_dast"); ok {
		t.Error("a network without a policy name is internal")
	}
	if ok, _ := c.Internal(context.Background(), controlNet); ok {
		t.Error("the canary's control network (cluster DNS) is internal: a scan could run there")
	}
	f.mu.Lock()
	f.token = "x" // every call fails: not internal, with the error
	f.mu.Unlock()
	if ok, err := c.Internal(context.Background(), "git"); ok || err == nil {
		t.Errorf("git with a failing API: %v %v", ok, err)
	}
}

// testImages is CheckPolicy's images: the git image, then another scanner image.
var testImages = []string{"reg/git@sha256:abc", "reg/gitleaks@sha256:def"}

// berite denies like the chart's two policies; ok lets the test model a missing or look-alike policy, lacks a policy
// without the rules of those negatives (an older chart).
func vapDeny(c *Client, policy string, lacks ...string) func(string, []byte) (int, string) {
	ctx := context.Background()
	pod, secret, _ := c.manifests(ctx, c.prefix()+"selfcheck", docker.Spec{Image: testImages[0], Cmd: []string{"true"}, User: "65532:65532", Mounts: []docker.Mount{docker.Tmp}})
	canon := func(o any) string {
		b, _ := json.Marshal(o)
		var m any
		json.Unmarshal(b, &m)
		b, _ = json.Marshal(m)
		return string(b)
	}
	phrase := map[string]string{}
	for _, n := range append(slices.Clone(negatives), netDNS(testImages[1])) {
		if slices.Contains(lacks, n.what) {
			continue
		}
		o := pod
		if n.kind == "secrets" {
			o = secret
		}
		o = clone(o)
		n.edit(o)
		phrase[canon(o)] = n.phrase
	}
	return func(kind string, b []byte) (int, string) {
		var o any
		json.Unmarshal(b, &o)
		p, ok := phrase[canon(o)]
		if !ok || policy == "" {
			return http.StatusCreated, ""
		}
		name := policy + "-" + kind + ".berite"
		var meta struct{ Metadata struct{ Name string } }
		json.Unmarshal(b, &meta)
		return http.StatusUnprocessableEntity, fmt.Sprintf("%s %q is forbidden: ValidatingAdmissionPolicy '%s' with binding '%s' denied request: %s (rule)",
			kind, meta.Metadata.Name, name, name, p)
	}
}

func TestCheckPolicy(t *testing.T) {
	c, f, _ := setup(t, "worker")
	f.dry = vapDeny(c, "berite-sandbox")
	if err := c.CheckPolicy(context.Background(), testImages); err != nil {
		t.Fatalf("with the policies: %v", err)
	}
	if n := strings.Count(strings.Join(f.calls, "\n"), "?dryRun=All"); n != len(negatives)+3 {
		t.Errorf("%d dry runs, want %d", n, len(negatives)+3)
	}
	f.dry = vapDeny(c, "") // no policy: every negative admitted
	if err := c.CheckPolicy(context.Background(), testImages); err == nil || !strings.Contains(err.Error(), "admitted") {
		t.Errorf("without the policies: %v", err)
	}
	f.dry = vapDeny(c, "other-hardening") // a look-alike policy denies: it must not count
	if err := c.CheckPolicy(context.Background(), testImages); err == nil || !strings.Contains(err.Error(), "but not by") {
		t.Errorf("with a look-alike policy: %v", err)
	}
	f.dry = func(string, []byte) (int, string) {
		return http.StatusForbidden, `violates PodSecurity "restricted:latest"`
	}
	if err := c.CheckPolicy(context.Background(), testImages); err == nil || !strings.Contains(err.Error(), "compliant sandbox pod was refused") {
		t.Errorf("everything refused: %v", err)
	}
	// a policy without one rule (an older chart): that rule's negative is admitted, so the check fails
	for _, what := range []string{"a grace period of an hour", "an annotated Secret", "the out dir outside sandbox/<client>", "a proxy's list", "a scanner image on net=dns"} {
		f.dry = vapDeny(c, "berite-sandbox", what)
		if err := c.CheckPolicy(context.Background(), testImages); err == nil || !strings.Contains(err.Error(), "with "+what+" was admitted") {
			t.Errorf("a policy without the rule for %s: %v", what, err)
		}
	}
}

// dnsServer answers every DNS query on 127.0.0.1 over UDP and TCP (same port), like the cluster DNS.
func dnsServer(t *testing.T) string {
	t.Helper()
	for range 20 {
		tl, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(tl.Addr().String())
		ul, err := net.ListenPacket("udp", "127.0.0.1:"+port)
		if err != nil {
			tl.Close()
			continue
		}
		t.Cleanup(func() { tl.Close(); ul.Close() })
		reply := func(q []byte) []byte { r := slices.Clone(q); r[2] |= 0x80; return r }
		go func() {
			buf := make([]byte, 512)
			for {
				n, addr, err := ul.ReadFrom(buf)
				if err != nil {
					return
				}
				ul.WriteTo(reply(buf[:n]), addr)
			}
		}()
		go func() {
			for {
				conn, err := tl.Accept()
				if err != nil {
					return
				}
				buf := make([]byte, 512)
				n, _ := io.ReadAtLeast(conn, buf, 14)
				conn.Write(append(buf[:2:2], reply(buf[2:n])...))
				conn.Close()
			}
		}()
		return port
	}
	t.Fatal("no free port for udp and tcp")
	return ""
}

func TestCanary(t *testing.T) {
	c, f, cfg := setup(t, "worker")
	resolv := filepath.Join(t.TempDir(), "resolv.conf")
	os.WriteFile(resolv, []byte("search berite.svc.cluster.local\nnameserver 127.0.0.1\noptions ndots:5\n"), 0o644)
	old := dnsPort
	defer func() { dnsPort = old }()
	dnsPort = "1" // nothing listens: the worker's own query fails, so the check proves nothing
	if _, err := c.Canary(context.Background(), "reg/git@sha256:abc", resolv); err == nil || !strings.Contains(err.Error(), "inconclusive") {
		t.Fatalf("without DNS: %v", err)
	}
	dnsPort = dnsServer(t)
	heard, quiet, silent := "udp=40 tcp=42 s=3 v6=closed\n", "udp=0 tcp=0 s=45 v6=closed\n", "udp=0 tcp=0 s=30 v6=closed\n"
	for _, tc := range []struct {
		control, then, canary, want string // then: the second pair's control output, if not control's
		v6                          bool
		pairs                       int
	}{
		{heard, "", quiet, "", false, 1},
		{heard, "", "udp=0 tcp=0 s=46 v6=open\n", "", true, 1},
		{heard, "", "udp=51 tcp=0 s=45 v6=closed\n", "not enforced", false, 1},
		{heard, "", "udp=0 tcp=53 s=45 v6=closed\n", "not enforced", false, 1},
		{heard, "", "udp=0 tcp=0 s=12 v6=closed\n", "stopped asking", false, 2},
		{heard, "", "", "not enforced", false, 1},
		// no fresh sandbox was heard: the canary's silence proves nothing, one more pair, then fail
		{silent, "", quiet, "inconclusive", false, 2},
		{"udp=40 tcp=0 s=30 v6=closed\n", "", quiet, "inconclusive", false, 2},
		{"", "", quiet, "inconclusive", false, 2},
		{silent, heard, quiet, "", false, 2}, // a slow network plugin: heard on the second pair
		// a reply to the canary fails at once, whatever the control did
		{silent, heard, "udp=51 tcp=53 s=45 v6=closed\n", "not enforced", false, 1},
	} {
		nets := map[string]int{}
		f.status = func(name string, _ int) string { // under f.mu: answer each pod by its net label
			var p struct {
				Metadata struct{ Labels map[string]string }
			}
			json.Unmarshal(f.objs["pods/"+name], &p)
			label := p.Metadata.Labels["berite.dev/net"]
			nets[label]++
			out := map[string]string{"dns": tc.control, "none": tc.canary}[label]
			if label == "dns" && nets[label] == 2 && tc.then != "" {
				out = tc.then
			}
			os.WriteFile(filepath.Join(f.outs, name, "stdout"), []byte(out), 0o644)
			return fmt.Sprintf(terminated, 0, "Completed")
		}
		v6, err := c.Canary(context.Background(), "reg/git@sha256:abc", resolv)
		if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) || v6 != tc.v6 {
			t.Errorf("%q, %q, %q: v6 %v, %v; want %q", tc.control, tc.then, tc.canary, v6, err, tc.want)
		}
		if nets["dns"] != tc.pairs || nets["none"] != tc.pairs {
			t.Errorf("%q, %q, %q: pods by net label %v, want %d control (dns) and canary (none) pairs", tc.control, tc.then, tc.canary, nets, tc.pairs)
		}
	}
	f.status = func(string, int) string { return fmt.Sprintf(terminated, 3, "Error") } // nc missing
	if _, err := c.Canary(context.Background(), "reg/git@sha256:abc", resolv); err == nil || !strings.Contains(err.Error(), "did not run") {
		t.Errorf("exit 3: %v", err)
	}
	gone(t, f, cfg)
	var pod string
	for k, v := range f.objs {
		pod += k + string(v)
	}
	if pod != "" {
		t.Errorf("left %s", pod)
	}
}

// fakeNC is nc for TestCanaryFreshPod: the pod's network answers from Unix second $UP on, never without UP.
const fakeNC = `#!/bin/sh
cat >/dev/null
[ "$1" = -z ] && exit 1
[ -n "${UP:-}" ] && [ "$(date +%s)" -ge "$UP" ] && printf reply
exit 0
`

// A fresh pod may have no network for its first seconds, allow rules included (MicroK8s): silence then proves
// nothing. The pods' script runs here, with an nc that answers once that pod's network is "up".
func TestCanaryFreshPod(t *testing.T) {
	for _, tool := range []string{"sh", "base64", "date", "wc", "sleep"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(err)
		}
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "nc"), []byte(fakeNC), 0o755); err != nil {
		t.Fatal(err)
	}
	oldC, oldW, oldP := controlWait, canaryWait, dnsPort
	controlWait, canaryWait, dnsPort = 3, 5, dnsServer(t)
	t.Cleanup(func() { controlWait, canaryWait, dnsPort = oldC, oldW, oldP }) // after the parallel subtests
	for _, tc := range []struct {
		name string
		up   map[string]int // net label → seconds after its start that the pod's network answers; none: never
		want string
	}{
		{"no policy, fresh pods heard after 2 s", map[string]int{"none": 2, "dns": 2}, "not enforced"},
		{"no policy, fresh pods heard at once", map[string]int{"none": 0, "dns": 0}, "not enforced"},
		{"policy in force", map[string]int{"dns": 2}, ""},
		{"no fresh pod is ever heard", map[string]int{}, "inconclusive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, f, cfg := setup(t, "worker")
			resolv := filepath.Join(t.TempDir(), "resolv.conf")
			os.WriteFile(resolv, []byte("nameserver 127.0.0.1\n"), 0o644)
			var mu sync.Mutex
			exits := map[string]int{}
			f.status = func(name string, n int) string { // under f.mu
				if n == 1 {
					var p struct {
						Metadata struct{ Labels map[string]string }
						Spec     struct{ Containers []struct{ Args []string } }
					}
					json.Unmarshal(f.objs["pods/"+name], &p)
					args := p.Spec.Containers[0].Args
					cmd := exec.Command(args[0], args[1:]...)
					cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
					if up, ok := tc.up[p.Metadata.Labels["berite.dev/net"]]; ok {
						cmd.Env = append(cmd.Env, fmt.Sprintf("UP=%d", time.Now().Unix()+int64(up)))
					}
					out := filepath.Join(f.outs, name, "stdout")
					go func() {
						b, err := cmd.Output()
						os.WriteFile(out, b, 0o644)
						mu.Lock()
						defer mu.Unlock()
						exits[name] = cmd.ProcessState.ExitCode()
						if err != nil {
							t.Logf("%s: %v", name, err)
						}
					}()
				}
				mu.Lock()
				defer mu.Unlock()
				if e, ok := exits[name]; ok {
					return fmt.Sprintf(terminated, e, "Completed")
				}
				return running
			}
			_, err := c.Canary(context.Background(), "reg/git@sha256:abc", resolv)
			if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%v; want %q", err, tc.want)
			}
			gone(t, f, cfg)
		})
	}
}

func TestCanaryPodShape(t *testing.T) {
	c, _, _ := setup(t, "worker")
	q := query("kubernetes.default.svc.cluster.local.")
	for _, nw := range []string{"", controlNet} {
		pod, _, err := c.manifests(context.Background(), "berite-sbx-w-t", docker.Spec{Image: "i", User: "65532:65532", Network: nw,
			Cmd: []string{"sh", "-c", canaryScript, "sh", "10.96.0.10", base64.StdEncoding.EncodeToString(q)}})
		pb, _ := json.Marshal(pod)
		if err != nil || !bytes.Contains(pb, []byte(`"berite.dev/net":"`+cmp.Or(nw, "none")+`"`)) || bytes.Contains(pb, []byte("hostAliases")) {
			t.Errorf("canary pod: %v %s", err, pb)
		}
	}
	if len(q) != 12+len("kubernetes.default.svc.cluster.local")+2+4 || q[len(q)-4] != 0 || q[len(q)-3] != 1 {
		t.Errorf("query % x", q)
	}
	// helm test's probe sends the same query (any reply counts there too)
	tpl, err := os.ReadFile("../../deploy/helm/berite/templates/tests-network.yaml")
	tq := append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	if err != nil || !bytes.Contains(tpl, []byte("uq="+base64.StdEncoding.EncodeToString(q)+"\n")) ||
		!bytes.Contains(tpl, []byte("tq="+base64.StdEncoding.EncodeToString(tq)+"\n")) {
		t.Errorf("tests-network.yaml does not send the canary's query: %v", err)
	}
}

// The worker's 5-minute policy check exits only on a verdict, not on an API hiccup (cmd/berite kubeTick).
func TestTransient(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{&apiError{500, "etcdserver: leader changed"}, true},
		{fmt.Errorf("policy self-check: a compliant sandbox pod was refused: %w", &apiError{429, "slow down"}), true},
		{&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, true},
		{&apiError{403, "forbidden"}, false},
		{&apiError{422, "denied request"}, false},
		{errors.New("policy self-check: a sandbox with envFrom was admitted"), false},
	} {
		if got := Transient(c.err); got != c.want {
			t.Errorf("Transient(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

// TestRunWaitsForTheEnd: a canceled Run returns only when the API no longer has the pod, so when its container is dead:
// after Run, the proxy may open the next scan's server.
func TestRunWaitsForTheEnd(t *testing.T) {
	c, f, _ := setup(t, "worker")
	f.status = func(string, int) string { return `{"phase":"Running"}` }
	f.dying = 5
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, _, err := c.Run(ctx, docker.Spec{Image: "x@sha256:1", User: "65532:65532", Network: "git"}, func(io.Reader) error { return nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run: %v, want the time limit", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	i := slices.IndexFunc(f.calls, func(s string) bool { return strings.HasSuffix(s, "?gracePeriodSeconds=1") })
	j := slices.IndexFunc(f.calls, func(s string) bool { return strings.HasSuffix(s, "?gracePeriodSeconds=0") })
	if f.dying >= 0 || i < 0 || j != i+7 { // 6 GETs in between: 5 find it, the last one doesn't
		t.Errorf("%d polls left, calls %q", f.dying, f.calls)
	}
}

// TestRunDoesNotWaitAfterTheEnd: a container that exited by itself reaches nothing any more, so its pod is deleted at once.
func TestRunDoesNotWaitAfterTheEnd(t *testing.T) {
	c, f, _ := setup(t, "worker")
	f.status = func(string, int) string {
		return `{"containerStatuses":[{"state":{"terminated":{"exitCode":0,"reason":"Completed"}}}]}`
	}
	f.out = map[string]string{"stdout": "", "stderr": ""}
	if _, _, err := c.Run(t.Context(), docker.Spec{Image: "x@sha256:1", User: "65532:65532", Network: "git"}, func(io.Reader) error { return nil }); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if slices.ContainsFunc(f.calls, func(s string) bool { return strings.HasSuffix(s, "?gracePeriodSeconds=1") }) {
		t.Errorf("waits for a container that has ended: %q", f.calls)
	}
}
