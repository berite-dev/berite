package scan

import (
	tarpkg "archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

// TestImageCryptoE2E: an image with an unencrypted private key, an expired certificate, one expiring in 10 days, an
// RSA-1024 key, a normal certificate, an expired root in the trust store, a key in a dependency's test folder and an
// SSH key without a .key name. Keys and certificates are made here (none in git). The scan stores the crypto findings
// (the trust store unchecked, the test key at confidence low), reports each private key once (the SSH key, which
// Trivy doesn't read, by Gitleaks), records the inventory, and appends the crypto assets to the CycloneDX export,
// with no key material anywhere. A rescan whose crypto run is blind keeps them open; a rebuild without them fixes
// them. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the scanner images; the image is loaded from a tarball.
func TestImageCryptoE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	ref := "berite-crypto-test/" + strings.ToLower(randHex(4)) + ":app"
	now := time.Now()
	rsaKey := func(bits int) *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	pkcs8 := func(k any) string {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	certKey := rsaKey(2048)
	cert := func(cn string, from, until time.Time) string {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: from, NotAfter: until}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &certKey.PublicKey, certKey)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	server, weak, ssh, rotA, rotB := rsaKey(2048), rsaKey(1024), rsaKey(2048), rsaKey(2048), rsaKey(3072)
	keys := []string{pkcs8(server), pkcs8(weak), pkcs8(ec),
		string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(ssh)})),
		string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rotA)})), pkcs8(rotB)}
	day := 24 * time.Hour
	dir := func(name string) tarEntry { return tarEntry{name: name, typ: tarpkg.TypeDir} }
	cfg := func() map[string]any {
		return map[string]any{"architecture": "amd64", "os": "linux", "config": map[string]any{"User": "65534"},
			"history": []map[string]any{{"created_by": "COPY app /app # buildkit"}, {"created_by": "COPY etc /etc # buildkit"},
				{"created_by": "COPY id_rsa /root/.ssh/id_rsa # buildkit"}, {"created_by": "USER 65534", "empty_layer": true}}}
	}
	planted, _ := imageTar(t, ref, cfg(),
		[]tarEntry{dir("app/"), {name: "app/server.key", body: keys[0]}, {name: "app/weak.key", body: keys[1]}, {name: "app/rotated.key", body: keys[4]},
			{name: "app/expired.crt", body: cert("expired.test", now.Add(-400*day), now.Add(-30*day))},
			{name: "app/soon.crt", body: cert("soon.test", now.Add(-day), now.Add(10*day))},
			{name: "app/normal.crt", body: cert("normal.test", now.Add(-day), now.Add(365*day))}},
		[]tarEntry{dir("etc/"), dir("etc/ssl/"), dir("etc/ssl/certs/"), {name: "etc/ssl/certs/old-root.pem", body: cert("old-root.test", now.Add(-900*day), now.Add(-500*day))},
			dir("app/"), dir("app/node_modules/"), dir("app/node_modules/x/"), dir("app/node_modules/x/test/"),
			{name: "app/node_modules/x/test/fixture.key", body: keys[2]}},
		[]tarEntry{dir("root/"), dir("root/.ssh/"), {name: "root/.ssh/id_rsa", body: keys[3]}, dir("app/"), {name: "app/rotated.key", body: keys[5]}})
	clean, _ := imageTar(t, ref, cfg(), []tarEntry{dir("app/"), {name: "app/README", body: "nothing here\n"}})
	var ids []string
	t.Cleanup(func() {
		bg := context.Background()
		for _, id := range ids {
			dockerAPI(t, bg, "DELETE", "/images/"+id+"?force=1", nil, nil)
		}
		s.Pool.Exec(bg, "DELETE FROM finding WHERE asset = $1", ref)
		s.Pool.Exec(bg, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)", ref)
		s.Pool.Exec(bg, "DELETE FROM scan WHERE path = $1", ref)
	})
	load := func(tarball []byte) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, "POST", "http://docker/v1.45/images/load?quiet=1", bytes.NewReader(tarball))
		req.Header.Set("Content-Type", "application/x-tar")
		resp, err := (&http.Client{Transport: docker.Transport("/var/run/docker.sock")}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || bytes.Contains(b, []byte("errorDetail")) {
			t.Fatalf("docker load: %s %s", resp.Status, b)
		}
		var img struct{ ID string }
		dockerAPI(t, ctx, "GET", "/images/"+ref+"/json", nil, &img)
		if !slices.Contains(ids, img.ID) {
			ids = append(ids, img.ID)
		}
	}
	type out struct {
		sc       scanRow
		fs       []findingRow
		exports  string // findings API, SARIF, CycloneDX and SPDX bodies
		cdx      []byte
		spdx     string
		cryptoFs []string // kind crypto: "rule file severity confidence status"
	}
	scan := func() (o out) {
		t.Helper()
		c, id := create(t, s, `{"image": "`+ref+`"}`)
		if c != http.StatusAccepted {
			t.Fatalf("create: %d", c)
		}
		sid := strconv.FormatInt(id, 10)
		s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", sid) // run here, not by a worker
		start := time.Now()
		if err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id)); err != nil {
			t.Fatalf("scan %d: %v", id, err)
		}
		t.Logf("image scan %d took %s", id, time.Since(start).Round(time.Millisecond))
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+sid, "id", sid).Body.Bytes(), &o.sc)
		body := call(t, s.Findings, "/v1/findings?limit=1000&status=all").Body.String()
		var all struct{ Findings []findingRow }
		json.Unmarshal([]byte(body), &all)
		for _, f := range all.Findings {
			if f.Asset != ref {
				continue
			}
			o.fs = append(o.fs, f)
			if f.Kind == "crypto" {
				conf := ""
				if f.Confidence != nil {
					conf = *f.Confidence
				}
				o.cryptoFs = append(o.cryptoFs, strings.Join([]string{f.RuleID, f.File, f.Severity, conf, f.Status}, " "))
			}
		}
		slices.Sort(o.cryptoFs)
		o.cdx = call(t, s.SBOM, "/v1/scans/"+sid+"/sbom", "id", sid).Body.Bytes()
		o.spdx = call(t, s.SPDX, "/v1/scans/"+sid+"/spdx", "id", sid).Body.String()
		o.exports = body + call(t, s.SARIF, "/v1/scans/"+sid+"/sarif", "id", sid).Body.String() + string(o.cdx) + o.spdx
		return o
	}
	cryptoGap := func(sc scanRow) (g coverageGap) {
		var gaps []coverageGap
		json.Unmarshal(sc.CoverageGaps, &gaps)
		for _, g = range gaps {
			if g.Check == "crypto" {
				return g
			}
		}
		return coverageGap{}
	}

	load(planted)
	o := scan()
	for _, f := range o.cryptoFs {
		t.Log(f)
	}
	want := []string{
		"berite.crypto.cert-expired /app/expired.crt medium  open",
		"berite.crypto.cert-expiring /app/soon.crt low  open",
		"berite.crypto.private-key /app/node_modules/x/test/fixture.key high low open",
		"berite.crypto.private-key /app/rotated.key high  open",
		"berite.crypto.private-key /app/server.key high  open",
		"berite.crypto.private-key /app/weak.key high  open",
		"berite.crypto.weak-key /app/weak.key high  open",
	}
	if o.sc.Status != "done" || !strings.Contains(o.sc.Scanner, "trivy-crypto") || !slices.Equal(o.cryptoFs, want) {
		t.Fatalf("scan %s %s, crypto findings:\n%s\nwant:\n%s", o.sc.Status, o.sc.Scanner, strings.Join(o.cryptoFs, "\n"), strings.Join(want, "\n"))
	}
	var inv cryptoInventory
	if json.Unmarshal(o.sc.Crypto, &inv); inv.Certificates != 3 || inv.TrustStore != 1 || inv.PrivateKeys != 4 || inv.TrivyVersion != trivy.version {
		t.Errorf("inventory %s", o.sc.Crypto)
	}
	if byKind := map[string]int{}; json.Unmarshal(o.sc.ByKind, &byKind) != nil || byKind["crypto"] != 7 {
		t.Errorf("findings_by_kind %s", o.sc.ByKind)
	}
	if g := cryptoGap(o.sc); g.Check != "" {
		t.Errorf("crypto gap %+v", g)
	}
	// each private key once: Gitleaks keeps the keys Trivy doesn't read, and the one a later layer overwrote
	var secretKeys []string
	for _, f := range o.fs {
		if f.Kind == "secret" && f.RuleID == "private-key" && f.Resource != nil {
			secretKeys = append(secretKeys, f.File+" "+*f.Resource)
		}
		if f.Kind == "crypto" && f.File == "/app/server.key" && (f.Resource == nil || !strings.HasPrefix(*f.Resource, "layer 1 of 3, sha256:")) {
			t.Errorf("server.key layer: %v", f.Resource)
		}
		if f.Kind == "crypto" && f.File == "/app/rotated.key" && (f.Resource == nil || !strings.HasPrefix(*f.Resource, "layer 3 of 3, sha256:")) {
			t.Errorf("rotated.key layer: %v", f.Resource)
		}
	}
	slices.Sort(secretKeys)
	if len(secretKeys) != 2 || !strings.HasPrefix(secretKeys[0], "/app/rotated.key layer 1 of 3, sha256:") || !strings.HasPrefix(secretKeys[1], "/root/.ssh/id_rsa layer 3 of 3, sha256:") {
		t.Errorf("secret private-key findings at %v, want /app/rotated.key (layer 1) and /root/.ssh/id_rsa", secretKeys)
	}
	var bom struct {
		SpecVersion string
		Components  []struct {
			Ref  string `json:"bom-ref"`
			Type string
		}
	}
	if err := json.Unmarshal(o.cdx, &bom); err != nil {
		t.Fatalf("export: %v", err)
	}
	crypto, other := 0, 0
	for _, c := range bom.Components {
		if c.Type == "cryptographic-asset" && strings.HasPrefix(c.Ref, "crypto:") {
			crypto++
		} else {
			other++
		}
	}
	if bom.SpecVersion != "1.7" || crypto < 9 || strings.Contains(o.spdx, "crypto:") {
		t.Errorf("export: spec %s, %d crypto + %d other components; SPDX has crypto assets: %v", bom.SpecVersion, crypto, other, strings.Contains(o.spdx, "crypto:"))
	}
	for i, k := range keys {
		if strings.Contains(o.exports, strings.Split(k, "\n")[1]) || strings.Contains(o.exports, "PRIVATE KEY-----") {
			t.Errorf("key %d's material is in the findings API, SARIF or an export", i)
		}
	}

	// Over the output cap: blind, a gap, the crypto findings stay open and the scan has no inventory.
	old := maxCryptoOutput
	maxCryptoOutput = 100
	o = scan()
	maxCryptoOutput = old
	if g := cryptoGap(o.sc); o.sc.Status != "done" || !strings.Contains(g.Reason, "did not finish (report was over 0 MB)") || string(o.sc.Crypto) != "null" ||
		!slices.Equal(o.cryptoFs, want) {
		t.Errorf("blind rescan: %s, gap %+v, crypto %s, findings %v", o.sc.Status, g, o.sc.Crypto, o.cryptoFs)
	}

	// Rebuilt without them: all fixed, the SSH key too.
	load(clean)
	o = scan()
	for _, f := range o.fs {
		if (f.Kind == "crypto" || f.Kind == "secret") && f.Status != "fixed" {
			t.Errorf("rebuilt image: %s %s %s is %s", f.Kind, f.RuleID, f.File, f.Status)
		}
	}
	if g := cryptoGap(o.sc); g.Check != "" || o.sc.FixedFindings == nil || *o.sc.FixedFindings < 7 {
		t.Errorf("rebuilt image scan: gap %+v, fixed %v", g, o.sc.FixedFindings)
	}
}

// TestImageCryptoUnreadE2E: golang:1.27.3-alpine has .pem/.key test fixtures Trivy gets no asset from, so each of its
// scans has the unread-files gap. That gap keeps open only findings at those files: an expired certificate added on
// top is fixed once the tag points back at the plain image. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker, the
// scanner images and golang:1.27.3-alpine (pulled once by hand; the test never pulls).
func TestImageCryptoUnreadE2E(t *testing.T) {
	const base = "golang:1.27.3-alpine"
	s, _ := e2eService(t, t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute) // two scans of a 380 MB image
	defer cancel()
	ref := "berite-crypto-test/" + strings.ToLower(randHex(4)) + ":go"
	repo, tag, _ := strings.Cut(ref, ":")
	t.Cleanup(func() {
		bg := context.Background()
		s.Pool.Exec(bg, "DELETE FROM finding WHERE asset = $1", ref)
		s.Pool.Exec(bg, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)", ref)
		s.Pool.Exec(bg, "DELETE FROM scan WHERE path = $1", ref)
	})
	// the base plus one layer with the certificate, committed from a container that never starts
	var c struct{ Id string }
	dockerAPI(t, ctx, "POST", "/containers/create?name=berite-crypto-test-"+randHex(4), map[string]any{"Image": base, "Cmd": []string{"true"}}, &c)
	t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/containers/"+c.Id, nil, nil) })
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "expired.test"},
		NotBefore: time.Now().Add(-400 * 24 * time.Hour), NotAfter: time.Now().Add(-30 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	layer := tarBytes(t, []tarEntry{{name: "app/", typ: tarpkg.TypeDir}, {name: "app/expired.crt", body: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}})
	req, _ := http.NewRequestWithContext(ctx, "PUT", "http://docker/v1.45/containers/"+c.Id+"/archive?path=/", bytes.NewReader(layer))
	req.Header.Set("Content-Type", "application/x-tar")
	resp, err := (&http.Client{Transport: docker.Transport("/var/run/docker.sock")}).Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("docker archive: %v %v", err, resp)
	}
	resp.Body.Close()
	var img struct{ Id string }
	dockerAPI(t, ctx, "POST", "/commit?container="+c.Id+"&repo="+repo+"&tag="+tag, map[string]any{}, &img)
	t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/images/"+img.Id+"?force=1", nil, nil) })
	t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/images/"+ref+"?noprune=1", nil, nil) }) // untag first: the base stays

	scan := func() (gap coverageGap, expired string) {
		t.Helper()
		code, id := create(t, s, `{"image": "`+ref+`"}`)
		if code != http.StatusAccepted {
			t.Fatalf("create: %d", code)
		}
		s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(id, 10)) // run here, not by a worker
		start := time.Now()
		if err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id)); err != nil {
			t.Fatalf("scan %d: %v", id, err)
		}
		var status string
		var gaps []coverageGap
		s.Pool.QueryRow(ctx, "SELECT status, coverage_gaps FROM scan WHERE id = $1", id).Scan(&status, &gaps)
		s.Pool.QueryRow(ctx, "SELECT status FROM finding WHERE asset = $1 AND rule_id = 'berite.crypto.cert-expired' AND file = '/app/expired.crt'", ref).Scan(&expired)
		t.Logf("image scan %d: %s in %s, expired.crt finding %q", id, status, time.Since(start).Round(time.Second), expired)
		for _, g := range gaps {
			if g.Check == "crypto" {
				t.Logf("crypto gap: %s %v", g.Reason, g.Examples)
				gap = g
			}
		}
		return gap, expired
	}
	if g, st := scan(); !strings.Contains(g.Reason, "gave no crypto asset") || st != "open" {
		t.Fatalf("with the certificate: gap %q, expired.crt %q", g.Reason, st)
	}
	dockerAPI(t, ctx, "POST", "/images/"+base+"/tag?repo="+repo+"&tag="+tag, nil, nil)
	if g, st := scan(); !strings.Contains(g.Reason, "gave no crypto asset") || st != "fixed" {
		t.Errorf("without it: gap %q, expired.crt %q (want fixed: Trivy read every other file)", g.Reason, st)
	}
}

// TestImageKeysNotHeld: the image checks queue each of Gitleaks' private keys as it reads it. Holding them until the
// crypto run decided which keys it reports itself took 61 of the worker's 64 MiB on an image with 20,000 keys. Here
// 5,000 keys under ~3 KB paths (Trivy reads none: .txt names) and one server.key Trivy reads: the live heap never
// grows by the held keys, and each key is still reported once. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the
// Gitleaks and Trivy images.
func TestImageKeysNotHeld(t *testing.T) {
	const n = 5000
	s, ctx := e2eService(t, t.TempDir())
	deep := strings.Repeat(strings.Repeat("k", 250)+"/", 11)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(rk)
	layer := []tarEntry{{name: "app/server.key", body: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}}
	for i := range n {
		layer = append(layer, tarEntry{name: fmt.Sprintf("app/%s%05d.txt", deep, i), body: fakePrivateKey()})
	}
	img, _ := imageTar(t, "berite-keys-test:app", map[string]any{"architecture": "amd64", "os": "linux"}, layer)
	blob := t.TempDir()
	tar := filepath.Join(blob, "image.tar")
	if err := os.WriteFile(tar, img, 0o600); err != nil {
		t.Fatal(err)
	}
	img, layer = nil, nil
	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	base, grew, calls := heap(), int64(0), 0
	count := map[string]int{}
	_, _, _, err := s.imageChecks(ctx, "berite-keys-test:app", blob, tar, fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), maxImageBytes, func(u up) error {
		if calls++; calls%500 == 0 {
			grew = max(grew, heap()-base)
		}
		count[u.scanner+" "+u.ruleID]++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("queued %v; live heap grew at most %.1f MiB", count, float64(grew)/(1<<20))
	if count["gitleaks private-key"] != n || count["trivy-crypto berite.crypto.private-key"] != 1 {
		t.Errorf("want each key once: %d by Gitleaks, 1 by the crypto rules; got %v", n, count)
	}
	if grew > 6<<20 {
		t.Errorf("live heap grew by %.1f MiB while queuing: the keys were held", float64(grew)/(1<<20))
	}
}

// TestImageCryptoJava: an image with a Java archive gets its crypto inventory. Trivy's Java analysers want a Java DB
// an offline run never has, so they are off for this run; with them on, Trivy fails, and the gap says how: its exit
// code and the end of its error. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the scanner images.
func TestImageCryptoJava(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	var jar bytes.Buffer
	zw := zip.NewWriter(&jar)
	for name, body := range map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "com/example/A.class": "\xca\xfe\xba\xbe"} {
		w, _ := zw.Create(name)
		io.WriteString(w, body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "expired.test"}, NotBefore: now.Add(-400 * 24 * time.Hour), NotAfter: now.Add(-30 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	img, _ := imageTar(t, "berite-java-test:app", map[string]any{"architecture": "amd64", "os": "linux"},
		[]tarEntry{{name: "app/lib.jar", body: jar.String()}, {name: "app/expired.crt", body: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}})
	blob := t.TempDir()
	tar := filepath.Join(blob, "image.tar")
	if err := os.WriteFile(tar, img, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func() (rules []string, gaps []coverageGap) {
		t.Helper()
		_, _, cr, err := s.imageChecks(ctx, "berite-java-test:app", blob, tar, fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), maxImageBytes, func(u up) error {
			if u.kind == "crypto" {
				rules = append(rules, u.ruleID+" "+u.file)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return rules, cr.gaps
	}
	if rules, gaps := run(); !slices.Contains(rules, "berite.crypto.cert-expired /app/expired.crt") || len(gaps) != 0 {
		t.Errorf("crypto findings %v, gaps %+v: want the expired certificate and no gap", rules, gaps)
	}
	old := trivyCrypto.cmd
	defer func() { trivyCrypto.cmd = old }()
	if i := slices.Index(old, "--pkg-types"); i >= 0 {
		trivyCrypto.cmd = slices.Delete(slices.Clone(old), i, i+2)
	}
	_, gaps := run()
	if len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "(Trivy exited 1: ") || !strings.Contains(gaps[0].Reason, "Java DB") {
		t.Errorf("Java analysers on: gaps %+v, want one naming Trivy's exit code and error", gaps)
	} else {
		t.Log(gaps[0].Reason)
	}
}
