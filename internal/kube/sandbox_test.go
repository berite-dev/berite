package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

// dbupdate mounts only sandbox/dbupdate of the blobs claim, and the worker's clones and tokens must stay out of its
// reach: every path a client uses (the out dir, the sandbox's /run/out subPath, the sweep) is under sandbox/<client>.
func TestOutDirsPerClient(t *testing.T) {
	for client, other := range map[string]string{"worker": "dbupdate", "dbupdate": "worker"} {
		t.Run(client, func(t *testing.T) {
			c, f, cfg := setup(t, client)
			sbx := filepath.Join(cfg.BlobDir, "sandbox")
			// the worker makes dbupdate's dir before its first run (dbupdate can't: only that dir is mounted)
			fi, err := os.Stat(filepath.Join(sbx, "dbupdate"))
			if made := err == nil && fi.Mode().Perm() == 0o700; made != (client == "worker") {
				t.Errorf("sandbox/dbupdate made by New: %v (%v)", made, err)
			}
			// and scans for the api, which mounts only that and must start before the first scan
			fi, err = os.Stat(filepath.Join(cfg.BlobDir, "scans"))
			if made := err == nil && fi.Mode().Perm() == 0o750; made != (client == "worker") {
				t.Errorf("scans made by New: %v (%v)", made, err)
			}
			// another client's leftover and one in the shared parent: never this client's to sweep
			foreign := []string{filepath.Join(sbx, other, c.prefix()+"x"), filepath.Join(sbx, c.prefix()+"y")}
			for _, d := range foreign {
				os.MkdirAll(d, 0o777)
			}
			pod, _, err := c.manifests(context.Background(), c.prefix()+"t", docker.Spec{Image: "i", User: "1:1"})
			if err != nil {
				t.Fatal(err)
			}
			var mounts []string
			for _, m := range ctr(pod)["volumeMounts"].([]any) {
				m := m.(map[string]any)
				if sub, _ := m["subPath"].(string); m["name"] == "blobs" {
					mounts = append(mounts, m["mountPath"].(string)+"="+sub)
				}
			}
			if want := []string{"/run/out=sandbox/" + client + "/" + c.prefix() + "t"}; !slices.Equal(mounts, want) {
				t.Errorf("blobs mounts %q, want %q", mounts, want)
			}
			f.status = func(string, int) string { return fmt.Sprintf(terminated, 0, "Completed") }
			f.out = map[string]string{"stdout": "ok\n"}
			if _, _, err := c.Run(context.Background(), docker.Spec{Image: "i", User: "1:1"}, discard); err != nil {
				t.Fatal(err)
			}
			for name, there := range f.dirAt { // f.dirAt looks in sandbox/<client> only
				if !there {
					t.Errorf("%s: no out dir in sandbox/%s when its Secret was made", name, client)
				}
			}
			if n, err := c.RemoveLeftovers(context.Background()); n != 0 || err != nil {
				t.Errorf("sweep = %d, %v; want 0", n, err)
			}
			for _, d := range foreign {
				if _, err := os.Stat(d); err != nil {
					t.Errorf("the sweep took %s: %v", d, err)
				}
			}
			gone(t, f, cfg)
		})
	}
}

// A sandbox can swap its stdout or stderr file for a FIFO (mkfifo needs no capability): reading it must neither hang
// the worker nor leave the run's Secret behind.
func TestRunFIFO(t *testing.T) {
	for _, file := range []string{"stdout", "stderr"} {
		t.Run(file, func(t *testing.T) {
			c, f, cfg := setup(t, "worker")
			f.out = map[string]string{"stdout": "ok\n", "stderr": "e"}
			var fifo string
			f.status = func(name string, n int) string {
				fifo = filepath.Join(cfg.BlobDir, "sandbox", "worker", name, file)
				delete(f.out, file)
				if err := syscall.Mkfifo(fifo, 0o644); err != nil && !os.IsExist(err) {
					t.Errorf("mkfifo: %v", err)
				}
				return fmt.Sprintf(terminated, 0, "Completed")
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, _, err := c.Run(ctx, docker.Spec{Image: "i", User: "1:1"}, discard)
				done <- err
			}()
			var err error
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				if w, werr := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); werr == nil { // unblock the reader
					w.Close()
				}
				<-done
				t.Fatalf("Run blocked on a %s FIFO past its context", file)
			}
			// no stdout file is an error; a stderr FIFO only loses the tail
			if file == "stdout" && (err == nil || !strings.Contains(err.Error(), "not a regular file")) || file == "stderr" && err != nil {
				t.Errorf("Run: %v", err)
			}
			gone(t, f, cfg)
		})
	}
}

// One failed poll of a healthy sandbox (an API server restart, etcd leader change, throttling) is retried on the
// next tick; a 4xx other than 429 ends the run.
func TestRunTransientPoll(t *testing.T) {
	c, f, cfg := setup(t, "worker")
	f.out = map[string]string{"stdout": "ok\n"}
	f.status = func(_ string, n int) string {
		if n < 3 {
			return running
		}
		return fmt.Sprintf(terminated, 0, "Completed")
	}
	polls := 0
	f.fail = func(r *http.Request) (int, string) {
		if r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/pods/") {
			return 0, ""
		}
		switch polls++; polls {
		case 2:
			return http.StatusInternalServerError, "etcdserver: leader changed"
		case 3:
			return http.StatusTooManyRequests, "slow down"
		}
		return 0, ""
	}
	if _, _, err := c.Run(context.Background(), docker.Spec{Image: "i", User: "1:1"}, discard); err != nil {
		t.Fatalf("Run with a 500 and a 429 poll: %v", err)
	}
	gone(t, f, cfg)

	f.fail = func(r *http.Request) (int, string) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods/") {
			return http.StatusForbidden, "pods is forbidden: User cannot get resource"
		}
		return 0, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, _, err := c.Run(ctx, docker.Spec{Image: "i", User: "1:1"}, discard); err == nil || !strings.Contains(err.Error(), "403") || ctx.Err() != nil {
		t.Fatalf("Run with a 403 poll: %v (context: %v)", err, ctx.Err())
	}
	gone(t, f, cfg)
}

// An admission denial of the pod (Berite's policy, Pod Security) or an invalid pod is final: ErrDenied, so the scan
// is not retried; a quota refusal is not (a sandbox in flight frees it).
func TestRunDenied(t *testing.T) {
	for _, tc := range []struct {
		code   int
		msg    string
		denied bool
	}{
		{http.StatusForbidden, `pods "x" is forbidden: ValidatingAdmissionPolicy 'berite-sandbox-pods.berite' with binding 'b' denied request: data claims only by a plain relative subPath`, true},
		{http.StatusForbidden, `pods "x" is forbidden: violates PodSecurity "restricted:latest": runAsNonRoot != true`, true},
		{http.StatusUnprocessableEntity, `Pod "x" is invalid: spec.containers[0].volumeMounts[1].subPath: Invalid value`, true},
		{http.StatusForbidden, `pods "x" is forbidden: exceeded quota: berite, requested: limits.cpu=2, used: limits.cpu=7, limited: limits.cpu=8`, false},
		{http.StatusInternalServerError, `etcdserver: request timed out`, false},
	} {
		c, f, cfg := setup(t, "worker")
		f.fail = func(r *http.Request) (int, string) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pods") {
				return tc.code, tc.msg
			}
			return 0, ""
		}
		_, _, err := c.Run(context.Background(), docker.Spec{Image: "i", User: "1:1"}, discard)
		if err == nil || errors.Is(err, ErrDenied) != tc.denied || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%d %s: %v, want denied %v", tc.code, tc.msg, err, tc.denied)
		}
		gone(t, f, cfg)
	}
}

// Sandboxes that start at once race for the namespace's quota, and the API server answers the loser 409: only that create
// is sent again. A quota that never settles and a name that exists still fail.
func TestRunQuotaConflict(t *testing.T) {
	const quota = `Operation cannot be fulfilled on resourcequotas "berite": the object has been modified; please apply your changes to the latest version and try again`
	for _, tc := range []struct {
		name, msg     string
		refuse        int // how many creates of each kind get the 409
		secrets, pods int // creates sent
		ok            bool
	}{
		{"lost twice", quota, 2, 3, 3, true},
		{"never settles", quota, 1 << 30, 6, 0, false},
		{"name exists", `secrets "berite-sbx-w-x" already exists`, 1 << 30, 1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f, cfg := setup(t, "worker")
			f.out = map[string]string{"stdout": "ok\n"}
			f.status = func(string, int) string { return fmt.Sprintf(terminated, 0, "Completed") }
			sent := map[string]int{}
			f.fail = func(r *http.Request) (int, string) {
				if r.Method != http.MethodPost {
					return 0, ""
				}
				kind := path.Base(r.URL.Path)
				if sent[kind]++; sent[kind] <= tc.refuse {
					return http.StatusConflict, tc.msg
				}
				return 0, ""
			}
			_, _, err := c.Run(context.Background(), docker.Spec{Image: "i", User: "1:1"}, discard)
			if (err == nil) != tc.ok || !tc.ok && !strings.Contains(err.Error(), tc.msg) || errors.Is(err, ErrDenied) ||
				sent["secrets"] != tc.secrets || sent["pods"] != tc.pods {
				t.Errorf("Run: %v after %v creates, want ok %v after %d Secret and %d pod creates", err, sent, tc.ok, tc.secrets, tc.pods)
			}
			gone(t, f, cfg)
		})
	}

	c, f, cfg := setup(t, "worker") // a canceled scan doesn't wait for its next try
	c.poll = time.Hour
	f.fail = func(r *http.Request) (int, string) {
		if r.Method == http.MethodPost {
			return http.StatusConflict, quota
		}
		return 0, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, _, err := c.Run(ctx, docker.Spec{Image: "i", User: "1:1"}, discard); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("canceled while waiting: %v", err)
	}
	gone(t, f, cfg)
}

// A sandbox can leave a dir it made undeletable (mkdir x; touch x/y; chmod 000 x). Once its pod and Secret are gone
// that only costs disk: the run keeps its result, and the sweep goes on past a name it can't remove.
func TestRunUndeletableOutDir(t *testing.T) {
	c, f, cfg := setup(t, "worker")
	sandboxes := filepath.Join(cfg.BlobDir, "sandbox", "worker")
	t.Cleanup(func() {
		filepath.WalkDir(sandboxes, func(p string, d os.DirEntry, err error) error { os.Chmod(p, 0o755); return nil })
	})
	f.out = map[string]string{"stdout": "ok\n"}
	f.status = func(name string, n int) string {
		x := filepath.Join(sandboxes, name, "x")
		os.Mkdir(x, 0o755)
		os.WriteFile(filepath.Join(x, "y"), nil, 0o644)
		os.Chmod(x, 0)
		return fmt.Sprintf(terminated, 0, "Completed")
	}
	var got []byte
	exit, _, err := c.Run(context.Background(), docker.Spec{Image: "i", User: "1:1"}, func(r io.Reader) (err error) { got, err = io.ReadAll(r); return err })
	if err != nil || exit != 0 || string(got) != "ok\n" {
		t.Fatalf("Run = %d, %v, %q", exit, err, got)
	}
	f.mu.Lock()
	left := len(f.objs)
	f.mu.Unlock()
	if left != 0 {
		t.Errorf("%d objects left", left)
	}

	// the sweep: one name whose Secret delete fails, one real leftover behind it in any order
	for _, d := range []string{"berite-sbx-w-bad", "berite-sbx-w-dead"} {
		os.MkdirAll(filepath.Join(sandboxes, d), 0o777)
		f.mu.Lock()
		f.objs["secrets/"+d] = []byte("{}")
		f.mu.Unlock()
	}
	f.fail = func(r *http.Request) (int, string) {
		if r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/secrets/berite-sbx-w-bad") {
			return http.StatusInternalServerError, "etcd down"
		}
		return 0, ""
	}
	n, err := c.RemoveLeftovers(context.Background())
	if err == nil || !strings.Contains(err.Error(), "berite-sbx-w-bad") || f.obj("secrets/berite-sbx-w-dead") != nil || n < 1 {
		t.Errorf("RemoveLeftovers = %d, %v; dead run's Secret left: %v", n, err, f.obj("secrets/berite-sbx-w-dead") != nil)
	}
}

// The kubelet can make scans for the api's mount before the worker starts, as root: the worker must name the folder
// instead of failing every scan.
func TestScansNotWritable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may write anywhere")
	}
	_, _, cfg := setup(t, "worker")
	scans := filepath.Join(cfg.BlobDir, "scans")
	os.Chmod(scans, 0o500)
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), scans+" is not writable") {
		t.Errorf("New with a read-only scans folder: %v", err)
	}
}

// A 200 KiB CA file (a distro's bundle) in a clone sandbox: the env the kubelet builds from the pod must stay under
// the kernel's 128 KiB per string, so the file key must not become an env var.
func TestBigCAFile(t *testing.T) {
	c, _, cfg := setup(t, "worker")
	os.MkdirAll(filepath.Join(cfg.BlobDir, "clones", "1"), 0o755)
	ca := filepath.Join(cfg.Files, "ca.pem")
	os.WriteFile(ca, []byte(strings.Repeat("A", 200<<10)), 0o644)
	pod, secret, err := c.manifests(context.Background(), "berite-sbx-w-t", docker.Spec{Image: "i", User: "1:1", Env: []string{"GIT_TERMINAL_PROMPT=0"},
		Mounts: []docker.Mount{{Type: "bind", Source: filepath.Join(cfg.BlobDir, "clones", "1"), Target: "/out"},
			{Type: "bind", Source: ca, Target: "/run/berite/ca.pem", ReadOnly: true}}})
	if err != nil {
		t.Fatal(err)
	}
	// the kubelet's env: every key of an envFrom Secret, each env entry's value or Secret key
	var k8s struct {
		Spec struct {
			Containers []struct {
				EnvFrom []struct{ SecretRef struct{ Name string } }
				Env     []struct {
					Name, Value string
					ValueFrom   *struct{ SecretKeyRef struct{ Name, Key string } }
				}
			}
		}
	}
	b, _ := json.Marshal(pod)
	json.Unmarshal(b, &k8s)
	data := secret["data"].(map[string][]byte)
	var env []string
	for range k8s.Spec.Containers[0].EnvFrom { // only ever the pod's own Secret
		for k, v := range data {
			env = append(env, k+"="+string(v))
		}
	}
	for _, e := range k8s.Spec.Containers[0].Env {
		v := e.Value
		if e.ValueFrom != nil {
			v = string(data[e.ValueFrom.SecretKeyRef.Key])
		}
		env = append(env, e.Name+"="+v)
	}
	cmd := exec.Command("/bin/true")
	cmd.Env = env
	if err := cmd.Run(); err != nil {
		t.Errorf("exec with the sandbox's env (%d entries): %v", len(env), err)
	}
	if !slices.Contains(env, "BERITE_STDOUT=/run/out/stdout") || !slices.Contains(env, "GIT_TERMINAL_PROMPT=0") {
		t.Errorf("env: %q", env)
	}
}

// A path scan of the scan root itself mounts the scan-root claim read-only without subPath (subPath "." is not a
// plain relative path); a folder under it keeps its subPath; the other claims are never mounted whole.
func TestScanRootMount(t *testing.T) {
	c, _, cfg := setup(t, "worker")
	c.cfg.ScanRoot, c.cfg.ScanRootClaim = filepath.Join(filepath.Dir(cfg.BlobDir), "scan-root"), "my-code"
	os.MkdirAll(filepath.Join(c.cfg.ScanRoot, "sub"), 0o755)
	for src, want := range map[string]string{
		c.cfg.ScanRoot:                       `{"mountPath":"/src","name":"scan-root","readOnly":true}`,
		filepath.Join(c.cfg.ScanRoot, "sub"): `{"mountPath":"/src","name":"scan-root","readOnly":true,"subPath":"sub"}`,
	} {
		pod, _, err := c.manifests(context.Background(), "berite-sbx-w-t", docker.Spec{Image: "i", User: "1:1",
			Mounts: []docker.Mount{{Type: "bind", Source: src, Target: "/src"}, docker.Tmp}})
		pb, _ := json.Marshal(pod)
		if err != nil || !strings.Contains(string(pb), want) || !strings.Contains(string(pb), `{"name":"scan-root","persistentVolumeClaim":{"claimName":"my-code"}}`) {
			t.Errorf("%s: %v, want %s in\n%s", src, err, want, pb)
		}
	}
	if _, _, err := c.manifests(context.Background(), "berite-sbx-w-t", docker.Spec{Image: "i", User: "1:1",
		Mounts: []docker.Mount{{Type: "bind", Source: cfg.VulnDB, Target: "/db", ReadOnly: true}}}); err == nil {
		t.Error("the whole vulndb claim was mounted")
	}
}
