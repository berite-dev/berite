package scan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/dockerguard"
)

// guardSock runs docker-guard in-process on a temp unix socket, the real daemon behind it. blobs and vulndb get
// throwaway named volumes bound to those dirs (like compose's), removed after the test; the dirs are left alone.
func guardSock(t *testing.T, ctx context.Context, images []string, root, blobs, vulndb string) string {
	t.Helper()
	real := &http.Client{Transport: docker.Transport("/var/run/docker.sock")}
	vol := func(dir string) dockerguard.Vol {
		b := make([]byte, 6)
		rand.Read(b)
		name := "berite-e2e-" + hex.EncodeToString(b)
		body, _ := json.Marshal(map[string]any{"Name": name, "Driver": "local",
			"DriverOpts": map[string]string{"type": "none", "o": "bind", "device": dir}})
		resp, err := real.Post("http://docker/v1.45/volumes/create", "application/json", strings.NewReader(string(body)))
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("volume create: %v %v", resp, err)
		}
		resp.Body.Close()
		t.Cleanup(func() { // a bind volume: only Docker's record goes, never the dir's files
			req, _ := http.NewRequest(http.MethodDelete, "http://docker/v1.45/volumes/"+name, nil)
			if resp, err := real.Do(req); err == nil {
				resp.Body.Close()
			}
		})
		return dockerguard.Vol{Dir: dir, Name: name}
	}
	sock := filepath.Join(t.TempDir(), "g.sock")
	g := dockerguard.New(docker.Transport("/var/run/docker.sock"), images, []string{"berite_dast"},
		[]string{root, "/dev/null"}, vol(blobs), vol(vulndb), []string{filepath.Join(vulndb, "grype.new")}, "1")
	gctx, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	go dockerguard.Serve(gctx, sock, g)
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return sock
}

// TestGuardScanE2E: a real scan whose every Docker call goes through docker-guard (in-process, on a temp unix
// socket, real daemon behind it) ends done with findings; a privileged create sent to the same socket is refused.
// Needs what TestDependencyScanE2E needs.
func TestGuardScanE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	sock := guardSock(t, ctx, SandboxImages(s.Images), root, s.BlobDir, s.VulnDB)
	s.Docker = docker.New(sock)

	repo := filepath.Join(root, "app")
	os.Mkdir(repo, 0o700)
	os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(`{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,
		"packages":{"":{"name":"fx","version":"1.0.0","dependencies":{"lodash":"4.17.15"}},
		"node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}}}`), 0o600)
	sc := runScan(t, ctx, s, repo, false)
	if sc.Status != "done" || sc.Findings == nil || *sc.Findings < 1 {
		t.Fatalf("scan through docker-guard: %+v", sc)
	}

	// A privileged container with the host's / mounted is refused and Docker never sees it.
	hc := &http.Client{Transport: docker.Transport(sock)}
	resp, err := hc.Post("http://docker/v1.45/containers/create", "application/json", strings.NewReader(
		`{"Image":"`+SandboxImages(s.Images)[1]+`","User":"1000:1000","Labels":{"io.berite.sandbox":"1"},"HostConfig":{"Privileged":true,"Binds":["/:/host"]}}`))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("privileged create with the host root: %v %v", resp, err)
	}
	resp.Body.Close()
}

// TestGuardSwapE2E (DG-01): a dir under blobs (or dbupdate's grype.new) that passes the create check and is then
// swapped for a symlink out of its volume must not be mounted at start. Needs only Docker and a local scanner image.
func TestGuardSwapE2E(t *testing.T) {
	if _, err := os.Stat("/var/run/docker.sock"); err != nil {
		t.Skip("no Docker")
	}
	real := &http.Client{Transport: docker.Transport("/var/run/docker.sock")}
	var image string
	for _, img := range SandboxImages(nil) {
		if resp, err := real.Get("http://docker/v1.45/images/" + img + "/json"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				image = img
				break
			}
		}
	}
	if image == "" {
		t.Skip("no Berite scanner image built locally")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	blobs, vulndb := t.TempDir(), t.TempDir()
	sock := guardSock(t, ctx, []string{image}, t.TempDir(), blobs, vulndb)
	hc := &http.Client{Transport: docker.Transport(sock)}
	call := func(method, path, body string) (int, string) {
		req, _ := http.NewRequestWithContext(ctx, method, "http://docker/v1.45/"+path, strings.NewReader(body))
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, c := range []struct{ src, link string }{
		{filepath.Join(blobs, "ok"), ""},             // control: no swap, the subpath mounts and the container starts
		{filepath.Join(blobs, "evil"), "/var/run"},   // worker: blobs/evil → the host Docker socket's dir
		{filepath.Join(vulndb, "grype.new"), "/etc"}, // dbupdate: grype.new → host /etc, rw
	} {
		os.Mkdir(c.src, 0o700)
		code, out := call("POST", "containers/create", `{"Image":"`+image+`","Cmd":["true"],"User":"1000:1000","NetworkDisabled":true,
			"HostConfig":{"NetworkMode":"none","ReadonlyRootfs":true,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges"],
			"Memory":268435456,"MemorySwap":268435456,"NanoCpus":1000000000,"PidsLimit":64,"LogConfig":{"Type":"json-file"},
			"Mounts":[{"Type":"bind","Source":"`+c.src+`","Target":"/x","ReadOnly":false}]},"Labels":{"io.berite.sandbox":"1"}}`)
		var ct struct{ Id string }
		if json.Unmarshal([]byte(out), &ct); code != http.StatusCreated || ct.Id == "" {
			t.Fatalf("%s: create %d %s", c.src, code, out)
		}
		defer call("DELETE", "containers/"+ct.Id+"?force=1", "")
		if c.link == "" {
			if code, out := call("POST", "containers/"+ct.Id+"/start", ""); code != http.StatusNoContent {
				t.Fatalf("control: start %d %s", code, out)
			}
			continue
		}
		if err := os.Remove(c.src); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(c.link, c.src); err != nil {
			t.Fatal(err)
		}
		if code, out := call("POST", "containers/"+ct.Id+"/start", ""); code < 300 || !strings.Contains(out, "escapes the base directory") {
			t.Fatalf("%s → %s: start %d %s, want Docker's subpath refusal", c.src, c.link, code, out)
		}
	}
}
