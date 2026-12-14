package scan

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/kube"
	"github.com/berite-dev/berite/internal/sarif"
)

// outRoot prints the root of the sandbox's /run/out mount within its filesystem (mountinfo field 4).
var outRoot = []string{"sh", "-c", `grep " /run/out " /proc/self/mountinfo | cut -d" " -f4`}

// TestKubeSmokeDBUpdate runs in a pod as dbupdate on a test cluster (BERITE_KUBE_SMOKE_DBUPDATE set, its
// ServiceAccount, only sandbox/dbupdate of the blobs claim mounted at BERITE_BLOB_DIR/sandbox/dbupdate): that dir
// exists and is writable with no chown, nothing else of the claim is visible, and a sandbox's output comes back
// through it. BERITE_GRYPE_IMAGE: the image the policy allows dbupdate (it needs sh).
func TestKubeSmokeDBUpdate(t *testing.T) {
	if os.Getenv("BERITE_KUBE_SMOKE_DBUPDATE") == "" {
		t.Skip("BERITE_KUBE_SMOKE_DBUPDATE not set: runs only in a pod on a test cluster")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	blobs := os.Getenv("BERITE_BLOB_DIR")
	own := filepath.Join(blobs, "sandbox", "dbupdate")
	fi, err := os.Stat(own)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	var seen []string
	filepath.WalkDir(blobs, func(p string, _ fs.DirEntry, _ error) error { seen = append(seen, p); return nil })
	t.Logf("%s: %v %d:%d; this process %d:%d; the claim as dbupdate sees it: %q", own, fi.Mode(), st.Uid, st.Gid, os.Getuid(), os.Getgid(), seen)
	kc, err := kube.New(kube.Config{Namespace: os.Getenv("BERITE_SANDBOX_NAMESPACE"), Node: os.Getenv("BERITE_NODE_NAME"),
		Client: "dbupdate", BlobDir: blobs})
	if err != nil {
		t.Fatal(err)
	}
	n, err := kc.RemoveLeftovers(ctx)
	t.Logf("sweep: removed %d leftover sandboxes, err %v", n, err)
	var out []byte
	exit, stderr, err := kc.Run(ctx, docker.Spec{Image: os.Getenv("BERITE_GRYPE_IMAGE"), User: "65532:65532", Mounts: []docker.Mount{docker.Tmp}, Cmd: outRoot},
		func(r io.Reader) (err error) { out, err = io.ReadAll(r); return err })
	t.Logf("sandbox: exit %d, err %v, stderr %q; its /run/out is %s", exit, err, stderr, strings.TrimSpace(string(out)))
	if err != nil || exit != 0 || !strings.Contains(string(out), "/sandbox/dbupdate/berite-sbx-d-") {
		t.Error("dbupdate's sandbox did not run in its own out dir")
	}
	if ents, _ := os.ReadDir(own); len(ents) != 0 {
		t.Errorf("out dirs left: %d", len(ents))
	}
}

// TestKubeSmoke runs in a pod on a real cluster (BERITE_KUBE_SMOKE_REPO set, the worker's ServiceAccount and the
// blobs claim at BERITE_BLOB_DIR): the worker's start-up self-checks, then a clone and a Gitleaks run through the
// Kubernetes runner, the way a repo scan calls them. Env: BERITE_SANDBOX_NAMESPACE, BERITE_NODE_NAME,
// BERITE_GIT_IMAGE, BERITE_GITLEAKS_IMAGE, BERITE_BETTERLEAKS_IMAGE, BERITE_KUBE_SMOKE_GIT (the git server base URL), BERITE_KUBE_SMOKE_REPO (<owner>/<name>, a made-up repo).
func TestKubeSmoke(t *testing.T) {
	repo := os.Getenv("BERITE_KUBE_SMOKE_REPO")
	if repo == "" {
		t.Skip("BERITE_KUBE_SMOKE_REPO not set: runs only in a pod on a test cluster")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	blobs := os.Getenv("BERITE_BLOB_DIR")
	kc, err := kube.New(kube.Config{Namespace: os.Getenv("BERITE_SANDBOX_NAMESPACE"), Node: os.Getenv("BERITE_NODE_NAME"),
		Client: "worker", BlobDir: blobs, VulnDB: os.Getenv("BERITE_VULNDB_DIR")})
	if err != nil {
		t.Fatal(err)
	}
	gitImg := os.Getenv("BERITE_GIT_IMAGE")
	for _, d := range []string{"worker", "dbupdate"} { // New made both: dbupdate mounts only its own
		if fi, err := os.Stat(filepath.Join(blobs, "sandbox", d)); err != nil {
			t.Fatal(err)
		} else {
			st := fi.Sys().(*syscall.Stat_t)
			t.Logf("sandbox/%s: %v %d:%d", d, fi.Mode(), st.Uid, st.Gid)
		}
	}
	n, err := kc.RemoveLeftovers(ctx)
	t.Logf("sweep: removed %d leftover sandboxes, err %v", n, err)
	start := time.Now()
	if err := kc.CheckPolicy(ctx, []string{gitImg, os.Getenv("BERITE_GITLEAKS_IMAGE"), os.Getenv("BERITE_BETTERLEAKS_IMAGE")}); err != nil {
		t.Fatal(err)
	}
	t.Logf("policy self-check passed: compliant pod and Secret admitted, every negative denied by Berite's policies (%s)", time.Since(start).Round(time.Millisecond))
	start = time.Now()
	v6, err := kc.Canary(ctx, gitImg, "/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("network canary passed: no DNS answer to a net=none sandbox; node over IPv6 link-local reachable: %v (%s)", v6, time.Since(start).Round(time.Millisecond))

	s := &Service{Sandbox: kc, BlobDir: blobs, GitNetwork: "git", CloneDir: filepath.Join(blobs, "clones"),
		RepoMaxBytes: 1 << 20, RepoMaxFiles: 1000, Images: map[string]string{"git": gitImg, "gitleaks": os.Getenv("BERITE_GITLEAKS_IMAGE"),
			"betterleaks": os.Getenv("BERITE_BETTERLEAKS_IMAGE")}}
	// BERITE_KUBE_SMOKE_CA: a CA bundle over 128 KiB, which must reach the clone sandbox as a file, never as env
	h := &GitHost{Name: "gitea", Web: os.Getenv("BERITE_KUBE_SMOKE_GIT"), CA: os.Getenv("BERITE_KUBE_SMOKE_CA")}
	if fi, err := os.Stat(h.CA); err == nil {
		t.Logf("clone with a CA file of %d bytes", fi.Size())
	}
	start = time.Now()
	dir, commit, isBase, _, err := s.clone(ctx, 1, h, "https://smoke.invalid/"+repo, "HEAD")
	defer os.RemoveAll(dir)
	if err != nil {
		t.Fatalf("clone: %v", err)
	}
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	t.Logf("clone: commit %s, default branch %v, files %q (%s)", commit, isBase, names, time.Since(start).Round(time.Millisecond))

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	spec, err := sandbox(&gitleaks, dir, "65532:65532", root)
	if err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(blobs, "scans", "1")
	os.MkdirAll(blob, 0o750)
	defer os.RemoveAll(blob)
	start = time.Now()
	var found []string
	byScanner := map[string]int{}
	gaps, err := s.runSecrets(ctx, blob, spec, root, nil, func(sc *scanner, r *sarif.Result) error {
		loc := ""
		if len(r.Locations) > 0 {
			loc = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
		}
		found = append(found, sc.name+": "+r.RuleID+" in "+loc)
		byScanner[sc.name]++
		return nil
	})
	if err != nil {
		t.Fatalf("secrets: %v", err)
	}
	t.Logf("secrets: %d findings %q, gaps %v, masked mounts %d (%s)", len(found), found, gaps, len(spec.Mounts)-1, time.Since(start).Round(time.Millisecond))
	if byScanner["gitleaks"] == 0 || len(gaps) != 0 {
		t.Error("gitleaks found nothing in the made-up repo, or a secrets scanner left a gap")
	}
	if ents, _ := os.ReadDir(filepath.Join(blobs, "sandbox", "worker")); len(ents) != 0 {
		t.Errorf("out dirs left: %d", len(ents))
	}

	// A path scan of the scan root itself ({"path": "."}): the scan-root claim mounted whole, read-only.
	if sr := os.Getenv("BERITE_SCAN_ROOT"); sr != "" {
		src := filepath.Join(sr, "config.py")
		if err := os.WriteFile(src, []byte("aws_access_key_id = \"AKIA"+rand.Text()[:16]+"\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		kr, err := kube.New(kube.Config{Namespace: os.Getenv("BERITE_SANDBOX_NAMESPACE"), Node: os.Getenv("BERITE_NODE_NAME"),
			Client: "worker", BlobDir: blobs, ScanRoot: sr, ScanRootClaim: os.Getenv("BERITE_SCAN_ROOT_CLAIM")})
		if err != nil {
			t.Fatal(err)
		}
		rr, err := os.OpenRoot(sr)
		if err != nil {
			t.Fatal(err)
		}
		defer rr.Close()
		spec, err := sandbox(&gitleaks, sr, "65532:65532", rr)
		if err != nil {
			t.Fatal(err)
		}
		s.Sandbox, found = kr, nil
		start = time.Now()
		// one fake key: one result from each scanner
		if gaps, err := s.runSecrets(ctx, blob, spec, rr, nil, func(sc *scanner, r *sarif.Result) error {
			found = append(found, sc.name+": "+r.RuleID+" in "+r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
			return nil
		}); err != nil || len(found) != 2 || len(gaps) != 0 {
			t.Fatalf("scan root: %q, %v", found, err)
		}
		t.Logf("scan of the scan root itself: %q (%s)", found, time.Since(start).Round(time.Millisecond))

		// a folder name the policy can't express (the api refuses it first): the cluster's denial is final
		os.MkdirAll(filepath.Join(sr, "my app"), 0o755)
		_, _, err = kr.Run(ctx, docker.Spec{Image: gitImg, User: "65532:65532", Cmd: []string{"true"},
			Mounts: []docker.Mount{{Type: "bind", Source: filepath.Join(sr, "my app"), Target: "/src", ReadOnly: true}}}, nil)
		t.Logf("sandbox mounting %q: ErrDenied %v: %v", "my app", errors.Is(err, kube.ErrDenied), err)
		if !errors.Is(err, kube.ErrDenied) {
			t.Error("the policy's denial is not ErrDenied")
		}
	}

	// A sandbox's out dir is under sandbox/worker: its /run/out mount's root, as the kernel shows it.
	var mi []byte
	if _, _, err := kc.Run(ctx, docker.Spec{Image: gitImg, User: "65532:65532", Mounts: []docker.Mount{docker.Tmp}, Cmd: outRoot},
		func(r io.Reader) (err error) { mi, err = io.ReadAll(r); return err }); err != nil || !strings.Contains(string(mi), "/sandbox/worker/berite-sbx-w-") {
		t.Errorf("out dir: %q, %v", mi, err)
	}
	t.Logf("a sandbox's /run/out is %s", strings.TrimSpace(string(mi)))

	// A sandbox that swaps its stdout, then its stderr, for a FIFO: Run returns well within the context, nothing left.
	for _, f := range []string{"stdout", "stderr"} {
		fctx, fcancel := context.WithTimeout(ctx, 2*time.Minute)
		start = time.Now()
		_, _, err := kc.Run(fctx, docker.Spec{Image: gitImg, User: "65532:65532", Mounts: []docker.Mount{docker.Tmp},
			Cmd: []string{"sh", "-c", "rm /run/out/" + f + " && mkfifo /run/out/" + f}}, func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err })
		late := fctx.Err()
		fcancel()
		n, serr := kc.RemoveLeftovers(ctx)
		ents, _ := os.ReadDir(filepath.Join(blobs, "sandbox", "worker"))
		t.Logf("%s FIFO: Run returned after %s: %v; then the sweep found %d (%v), out dirs %d", f, time.Since(start).Round(time.Millisecond), err, n, serr, len(ents))
		if late != nil || n != 0 || len(ents) != 0 || f == "stdout" && (err == nil || !strings.Contains(err.Error(), "not a regular file")) {
			t.Errorf("%s FIFO: run blocked or left something behind", f)
		}
	}
}
