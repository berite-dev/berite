package scan

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// relay starts a container on network whose port 8443 leads to the unix socket sock, where the test listens: a host's
// firewall often drops what comes from a Docker network. It returns the container's address, and ends by itself if the
// test is killed.
func relay(t *testing.T, ctx context.Context, network string) (ip, sock string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cfg"), []byte("defaults\n mode tcp\n timeout connect 5s\n timeout client 1m\n timeout server 1m\n"+
		"listen relay\n bind :8443\n server test unix@/relay/s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var c struct {
		ID              string
		NetworkSettings struct {
			Networks map[string]struct{ IPAddress string }
		}
	}
	dockerAPI(t, ctx, "POST", "/containers/create?name=berite-registry-test-"+randHex(4), map[string]any{"Image": "berite-docker-proxy:3.4.10-b1",
		"Entrypoint": []string{"timeout", "1800", "haproxy", "-db", "-f", "/relay/cfg"}, "User": fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"HostConfig": map[string]any{"NetworkMode": network, "Binds": []string{dir + ":/relay"}, "Memory": 64 << 20}}, &c)
	t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/containers/"+c.ID+"?force=1", nil, nil) })
	dockerAPI(t, ctx, "POST", "/containers/"+c.ID+"/start", nil, nil)
	dockerAPI(t, ctx, "GET", "/containers/"+c.ID+"/json", nil, &c)
	return c.NetworkSettings.Networks[network].IPAddress, filepath.Join(dir, "s")
}

// TestRegistryE2E: the real download image, on an internal Docker network, fetches an image from a small registry with
// a private CA and a login, and the real scanners read the file. A scheduled scan of the same image downloads no layer
// and finds the same again in the stored package list, which has the crypto assets merged in; a refused login closes
// nothing.
func TestRegistryE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	network, _ := dastNetwork(t, ctx)
	ip, sock := relay(t, ctx, network)

	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "expired.test"}, NotBefore: time.Now().Add(-400 * 24 * time.Hour), NotAfter: time.Now().Add(-30 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	file, _ := imageTar(t, "x:1", map[string]any{"architecture": "amd64", "os": "linux", "config": map[string]any{"User": "root"},
		"history": []map[string]any{{"created_by": "COPY app /app # buildkit"}, {"created_by": "USER root", "empty_layer": true}}},
		[]tarEntry{{name: "app/", typ: tar.TypeDir}, {name: "app/node_modules/lodash/package.json", body: `{"name":"lodash","version":"4.17.15","license":"MIT"}`},
			{name: "app/deploy.env", body: "GITHUB_TOKEN=ghp_" + randHex(18) + "\n"},
			{name: "app/old.crt", body: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}})

	// the tarball's blobs and an OCI manifest over them, as a registry serves them
	blobs := map[string][]byte{}
	var list []struct {
		Config string
		Layers []string
	}
	for tr := tar.NewReader(bytes.NewReader(file)); ; {
		e, err := tr.Next()
		if err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		if blobs["sha256:"+filepath.Base(e.Name)] = b; e.Name == "manifest.json" {
			json.Unmarshal(b, &list)
		}
	}
	desc := func(name, media string) map[string]any {
		d := "sha256:" + filepath.Base(name)
		return map[string]any{"mediaType": media, "digest": d, "size": len(blobs[d])}
	}
	manifest, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": desc(list[0].Config, "application/vnd.oci.image.config.v1+json"),
		"layers": []any{desc(list[0].Layers[0], "application/vnd.oci.image.layer.v1.tar+gzip")}})
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(manifest))
	user, pass := "robot$"+randHex(4)+"+berite", randHex(16)
	var layers atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != user || p != pass {
			w.Header().Set("WWW-Authenticate", `Basic realm="harbor"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch _, name, _ := strings.Cut(r.URL.Path, "/tools/app/"); {
		case r.URL.Path == "/v2/":
		case name == "manifests/stable" || name == "manifests/"+digest:
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			w.Header().Set("Docker-Content-Digest", digest)
			w.Header().Set("Content-Length", fmt.Sprint(len(manifest)))
			w.Write(manifest)
		case blobs[strings.TrimPrefix(name, "blobs/")] != nil:
			layers.Add(1)
			w.Write(blobs[strings.TrimPrefix(name, "blobs/")])
		default:
			http.NotFound(w, r)
		}
	}))
	srv.Listener.Close()
	if srv.Listener, err = net.Listen("unix", sock); err != nil {
		t.Fatal(err)
	}
	caPEM, leaf := testCA(t, ip)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	srv.StartTLS()
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, caPEM, 0o644)

	host := net.JoinHostPort(ip, "8443")
	env := []string{"BERITE_SCAN_REGISTRY_URL", "https://" + host, "BERITE_SCAN_REGISTRY_IMAGES", "tools/app:stable", "BERITE_SCAN_REGISTRY_USER", user, "BERITE_SCAN_REGISTRY_PASSWORD", pass,
		"BERITE_SCAN_REGISTRY_CA_FILE", ca, "BERITE_FETCH_NETWORK", network}
	if s.Registry, err = NewRegistry(envOf(env...)); err != nil {
		t.Fatal(err)
	}
	if err := RegistryLogin(envOf(env...), &s.Registry); err != nil {
		t.Fatal(err)
	}
	s.CloneDir = filepath.Join(s.BlobDir, "clones")
	h := &harborTest{t: t, ctx: ctx, api: s, harborBox: &harborBox{t: t, s: s}}
	asset := host + "/tools/app:stable"
	t.Cleanup(func() {
		c := context.Background() // ctx may have run out
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset = $1", asset)
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)", asset)
		s.Pool.Exec(c, "DELETE FROM scan WHERE path = $1", asset)
	})
	open := func() (out []string) {
		rows, _ := s.Pool.Query(ctx, "SELECT kind || ' ' || rule_id || ' ' || file FROM finding WHERE asset = $1 AND status = 'open' ORDER BY 1", asset)
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	code, id := create(t, s, fmt.Sprintf(`{"image":%q}`, asset))
	if code != 202 {
		t.Fatalf("POST: %d", code)
	}
	run := func(id int64) (sc scanRow, err error) {
		for range 5 { // as the queue does: on a busy disk Docker can miss its own time limits
			if sc, err = h.run(id); deref(sc.Error) != "sandbox_error" {
				break
			}
			t.Log(err)
		}
		return sc, err
	}
	full, err := run(id)
	if err != nil {
		t.Fatalf("%v: %s", err, full.Registry)
	}
	first := open()
	t.Logf("%s\n%s\ngaps %s", full.Registry, strings.Join(first, "\n"), full.CoverageGaps)
	for _, kind := range []string{"crypto berite.crypto.cert-expired", "dependency ", "iac DS-0002", "secret github-pat"} {
		if !slices.ContainsFunc(first, func(f string) bool { return strings.HasPrefix(f, kind) }) {
			t.Errorf("no %q finding", kind)
		}
	}
	if r := registryOf(t, full); r.Digest != digest || r.Tag != "stable" || r.Platform != "linux/amd64" || r.Size == 0 {
		t.Errorf("registry: %s", full.Registry)
	}

	n := layers.Load()
	if id, err = s.enqueueLine(ctx, s.Pool, asset, true); err != nil {
		t.Fatal(err)
	}
	again, err := run(id)
	if err != nil || registryOf(t, again).SameAs != full.ID || layers.Load() != n || !slices.Equal(open(), first) || string(again.CoverageGaps) != string(full.CoverageGaps) {
		t.Errorf("the same image: %v %s, %d more blobs\n%s\ngaps %s", err, again.Registry, layers.Load()-n, strings.Join(open(), "\n"), again.CoverageGaps)
	}
	t.Logf("full %s, again %s", full.FinishedAt.Sub(*full.StartedAt), again.FinishedAt.Sub(*again.StartedAt))

	s.Registry.password = randHex(16)
	_, id = create(t, s, fmt.Sprintf(`{"image":%q}`, asset))
	if sc, err := run(id); err == nil || sc.Status != "failed" || *sc.Error != "registry_auth" || !slices.Equal(open(), first) || strings.Contains(err.Error(), user) {
		t.Errorf("a wrong password: %s %v %s", sc.Status, err, sc.Registry)
	}
}
