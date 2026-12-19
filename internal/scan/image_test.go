package scan

import (
	tarpkg "archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/berite-dev/berite/internal/sarif"
)

// randFrom is n random characters from set, made at test time so no secret-looking string is committed.
func randFrom(set string, n int) string {
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = set[int(b[i])%len(set)]
	}
	return string(b)
}

const upperB32, alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// TestRootVersion: the product's version lands in the root package of Syft's SPDX export, whatever the chunks it is
// written in; other packages and an empty version leave it as Syft wrote it.
func TestRootVersion(t *testing.T) {
	syftOut := `{"name":"shop-api","packages":[{"name":"lodash","SPDXID":"SPDXRef-Package-npm-lodash-4f","versionInfo":"4.17.20"},` +
		`{"name":"shop-api","SPDXID":"SPDXRef-DocumentRoot-File-shop-api","supplier":"NOASSERTION"}],` +
		`"relationships":[{"spdxElementId":"SPDXRef-DocumentRoot-File-shop-api","relatedSpdxElement":"SPDXRef-Package-npm-lodash-4f"}]}`
	want := strings.Replace(syftOut, `"SPDXRef-DocumentRoot-File-shop-api",`, `"SPDXRef-DocumentRoot-File-shop-api","versionInfo":"1.4.0\"",`, 1)
	for _, c := range []struct{ version, want string }{{`1.4.0"`, want}, {"", syftOut}} {
		for _, chunk := range []int{1, 7, 64, len(syftOut)} {
			var b bytes.Buffer
			rv := &rootVersion{w: &b, version: c.version, done: c.version == ""}
			for s := syftOut; s != ""; s = s[min(chunk, len(s)):] {
				if n, err := rv.Write([]byte(s[:min(chunk, len(s))])); err != nil || n != min(chunk, len(s)) {
					t.Fatalf("write: %d %v", n, err)
				}
			}
			if b.String() != c.want {
				t.Errorf("version %q, chunks of %d:\n%s\nwant\n%s", c.version, chunk, &b, c.want)
			}
		}
	}
}

// TestSyncFS: sysSyncfs is syncfs(2) here, so layer unpacking writes back only its own filesystem: it succeeds on an
// open file and fails on a bad fd, which sync(2) never does.
func TestSyncFS(t *testing.T) {
	if runtime.GOOS != "linux" || sysSyncfs == 0 {
		t.Skip("no syncfs(2) number for this platform: sync(2)")
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "f"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, e := syscall.Syscall(sysSyncfs, f.Fd(), 0, 0); e != 0 {
		t.Errorf("syncfs on a file: %v", e)
	}
	if _, _, e := syscall.Syscall(sysSyncfs, ^uintptr(0), 0, 0); e != syscall.EBADF {
		t.Errorf("syncfs on a bad fd: %v, want EBADF", e)
	}
}

// fakePrivateKey is a fresh Ed25519 key in PEM, as `openssl genpkey` writes it.
func fakePrivateKey() string {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// tarEntry is one entry of a test tarball: a regular file unless typ is set.
type tarEntry struct {
	name, body string
	typ        byte
}

func tarBytes(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tarpkg.NewWriter(&buf)
	for _, e := range entries {
		h := &tarpkg.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: orType(e.typ, tarpkg.TypeReg)}
		if h.Typeflag == tarpkg.TypeDir {
			h.Mode = 0o755
		}
		if h.Typeflag != tarpkg.TypeReg {
			h.Size, h.Linkname = 0, "target"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(e.body))
	}
	tw.Close()
	return buf.Bytes()
}

func orType(b, def byte) byte {
	if b == 0 {
		return def
	}
	return b
}

// imageTar builds a docker-save tarball like a containerd export (blobs first, manifest.json last): one blob per
// layer (the first gzip-compressed; a layer equal to an earlier one shares its blob), the config made from cfg plus
// the layers' diff_ids, tagged ref. It returns the tarball and the diff_ids.
func imageTar(t *testing.T, ref string, cfg map[string]any, layers ...[]tarEntry) ([]byte, []string) {
	t.Helper()
	var outer []tarEntry
	var paths, diffIDs []string
	for i, l := range layers {
		raw := tarBytes(t, l)
		sum := sha256.Sum256(raw)
		diffIDs = append(diffIDs, "sha256:"+hex.EncodeToString(sum[:]))
		blob := raw
		if i == 0 {
			var z bytes.Buffer
			zw := gzip.NewWriter(&z)
			zw.Write(raw)
			zw.Close()
			blob = z.Bytes()
		}
		bsum := sha256.Sum256(blob)
		p := "blobs/sha256/" + hex.EncodeToString(bsum[:])
		if !slices.Contains(paths, p) {
			outer = append(outer, tarEntry{name: p, body: string(blob)})
		}
		paths = append(paths, p)
	}
	cfg["rootfs"] = map[string]any{"type": "layers", "diff_ids": diffIDs}
	c, _ := json.Marshal(cfg)
	csum := sha256.Sum256(c)
	cp := "blobs/sha256/" + hex.EncodeToString(csum[:])
	man, _ := json.Marshal([]map[string]any{{"Config": cp, "RepoTags": []string{ref}, "Layers": paths}})
	outer = append(outer, tarEntry{name: cp, body: string(c)}, tarEntry{name: "manifest.json", body: string(man)})
	return tarBytes(t, outer), diffIDs
}

// TestUnpackLayers: every layer lands in its own dir (so a file a later layer deletes is still there), the config as
// "image config"; links, devices and whiteouts are skipped, ".." stays inside, a shared blob is unpacked once, the
// labels carry the diff_ids; over the byte cap is image_too_large, a manifest with two images image_unsupported.
func TestUnpackLayers(t *testing.T) {
	l1 := []tarEntry{{name: "./app/"}, {name: "./app/.aws/credentials", body: "x"}, {name: "etc/link", typ: tarpkg.TypeSymlink},
		{name: "../../escape", body: "e"}, {name: "app/hard", typ: tarpkg.TypeLink}}
	l1[0].typ = tarpkg.TypeDir
	l2 := []tarEntry{{name: "root/.ssh/id", body: "key"}}
	l3 := []tarEntry{{name: "root/.ssh/.wh.id"}, {name: ".wh..wh..opq"}, {name: "dev/null", typ: tarpkg.TypeChar}}
	img, diffIDs := imageTar(t, "fx:1", map[string]any{"config": map[string]any{"User": "root"}}, l1, l2, l3, l2)
	dir := t.TempDir()
	file := filepath.Join(dir, "image.tar")
	os.WriteFile(file, img, 0o600)
	dst := filepath.Join(dir, "layers")
	labels, err := unpackLayers(file, dst, 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
		if fi, _ := d.Info(); err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dst, p)
			got = append(got, fmt.Sprintf("%s %v", rel, fi.Mode()))
		}
		return err
	})
	want := []string{"1/app/.aws/credentials -rw-------", "1/escape -rw-------", "2/root/.ssh/id -rw-------", "image config -rw-------"}
	if !slices.Equal(got, want) {
		t.Errorf("tree %q, want %q", got, want)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, imageConfig)); !bytes.Contains(b, []byte(`"User":"root"`)) {
		t.Errorf("image config %s", b)
	}
	if len(labels) != 4 || labels[0] != "layer 1 of 4, "+diffIDs[0][:19] || labels[3] != "layer 4 of 4, "+diffIDs[3][:19] {
		t.Errorf("labels %q", labels)
	}
	ce := (*classErr)(nil)
	if _, err := unpackLayers(file, filepath.Join(dir, "small"), 4, false); !errors.As(err, &ce) || ce.class != "image_too_large" {
		t.Errorf("over the cap: %v", err)
	}
	two := tarBytes(t, []tarEntry{{name: "manifest.json", body: `[{"Config":"c","Layers":[]},{"Config":"d","Layers":[]}]`}})
	os.WriteFile(file, two, 0o600)
	if _, err := unpackLayers(file, filepath.Join(dir, "two"), 1<<20, false); !errors.As(err, &ce) || ce.class != "image_unsupported" {
		t.Errorf("two images: %v", err)
	}
}

// gitleaksResult is one Gitleaks SARIF result at uri, columns as Gitleaks counts them (see spanCols).
func gitleaksResult(t *testing.T, rule, uri string, line, startCol, endCol int) *sarif.Result {
	t.Helper()
	var r sarif.Result
	err := json.Unmarshal(fmt.Appendf(nil, `{"ruleId":%q,"locations":[{"physicalLocation":{"artifactLocation":{"uri":%q},`+
		`"region":{"startLine":%d,"startColumn":%d,"endLine":%d,"endColumn":%d}}}]}`, rule, uri, line, startCol, line, endCol), &r)
	if err != nil {
		t.Fatal(err)
	}
	return &r
}

// TestImageSecretFingerprint: a secret in an image layer gets the fingerprint the same secret gets in a folder scan
// (path + SHA-256 of the secret, keyed), with the path as the image has it and the layer as the resource; the same
// secret in another layer is the same finding. Both copies of a token in the image config (ENV and history) are one
// finding at "image config" without a line. No field holds a secret.
func TestImageSecretFingerprint(t *testing.T) {
	s := &Service{FPKey: []byte("test key")}
	aws, tok := "AKIA"+randFrom(upperB32, 16), "ghp_"+randFrom(alnum, 36)
	img, dir := t.TempDir(), t.TempDir()
	creds := "[default]\naws_access_key_id = " + aws + "\n"
	for _, d := range []string{filepath.Join(img, "2", "app"), filepath.Join(img, "3", "app"), filepath.Join(dir, "app")} {
		os.MkdirAll(d, 0o700)
		os.WriteFile(filepath.Join(d, "creds"), []byte(creds), 0o600)
	}
	cfg := `{"config":{"Env":["PATH=/bin","GITHUB_TOKEN=` + tok + `"]},"history":[{"created_by":"ENV GITHUB_TOKEN=` + tok + `"}]}`
	os.WriteFile(filepath.Join(img, imageConfig), []byte(cfg), 0o600)
	root, _ := os.OpenRoot(img)
	defer root.Close()
	folder, _ := os.OpenRoot(dir)
	defer folder.Close()
	labels := []string{"layer 1 of 3, sha256:aaaaaaaaaaaa", "layer 2 of 3, sha256:bbbbbbbbbbbb", "layer 3 of 3, sha256:cccccccccccc"}
	const asset = "fx:1"
	// line 2 of creds: the key is bytes [20, 40); Gitleaks says columns 22 and 41 after line 1
	in2 := s.imageSecret(&gitleaks, asset, root, labels, gitleaksResult(t, "aws-access-token", "/src/2/app/creds", 2, 22, 41))
	in3 := s.imageSecret(&gitleaks, asset, root, labels, gitleaksResult(t, "aws-access-token", "/src/3/app/creds", 2, 22, 41))
	f := normalize(&gitleaks, asset, folder, gitleaksResult(t, "aws-access-token", "/src/app/creds", 2, 22, 41))
	if in2.key != s.fingerprint(f.key) || in3.key != in2.key || in2.key == s.fingerprint(key("secret", asset, "app/creds", "aws-access-token", "2")) {
		t.Errorf("keys: layer 2 %s, layer 3 %s, folder %s; want all equal and from the secret, not the line", in2.key, in3.key, s.fingerprint(f.key))
	}
	if in2.kind != "secret" || in2.scanner != "gitleaks" || in2.ruleID != "aws-access-token" || in2.file != "/app/creds" || in2.line != 2 ||
		in2.resource != labels[1] || in3.resource != labels[2] || in2.severity != "high" {
		t.Errorf("layer finding %+v", in2)
	}
	i, j := strings.Index(cfg, tok), strings.LastIndex(cfg, tok)
	env := s.imageSecret(&gitleaks, asset, root, labels, gitleaksResult(t, "github-pat", "/src/"+imageConfig, 1, i+1, i+len(tok)))
	hist := s.imageSecret(&gitleaks, asset, root, labels, gitleaksResult(t, "github-pat", "/src/"+imageConfig, 1, j+1, j+len(tok)))
	if env.key != hist.key || env.file != imageConfig || env.line != 0 || env.resource != "" || env.key == s.fingerprint(key("secret", asset, imageConfig, "github-pat", "1")) {
		t.Errorf("image config: %+v and %+v, want one finding at %q, no line, keyed on the token", env, hist, imageConfig)
	}
	for _, u := range []up{in2, in3, env, hist} {
		if v := fmt.Sprintf("%+v", u); strings.Contains(v, aws) || strings.Contains(v, tok) {
			t.Errorf("a secret in %s", v)
		}
	}
}

// TestImageIaC: Trivy's image config report becomes iac findings at "image config" with no line, keyed on check +
// file + resource like a file's, one per check with every message; checks counts passes and failures.
func TestImageIaC(t *testing.T) {
	s := &Service{FPKey: []byte("test key")}
	report := `{"Results":[{"Target":"/in/image.tar (alpine 3.20.3)","Class":"os-pkgs","Type":"alpine"},
	{"Target":"/in/image.tar","Class":"config","Type":"dockerfile","MisconfSummary":{"Successes":24,"Failures":3},"Misconfigurations":[
	{"ID":"DS-0002","Title":"Image user should not be 'root'","Message":"Last USER command in Dockerfile should not be 'root'","Severity":"HIGH",
	 "Status":"FAIL","Resolution":"Add 'USER <non root user name>' line to the Dockerfile","References":["https://avd.aquasec.com/misconfig/ds-0002"],
	 "CauseMetadata":{"StartLine":6,"EndLine":6}},
	{"ID":"DS-0031","Title":"Secrets passed via build-args or envs","Message":"Possible exposure of secret env \"GITHUB_TOKEN\" in ENV","Severity":"CRITICAL",
	 "Status":"FAIL","CauseMetadata":{"StartLine":2}},
	{"ID":"DS-0031","Title":"Secrets passed via build-args or envs","Message":"Possible exposure of secret env \"AWS_SECRET\" in ENV","Severity":"CRITICAL",
	 "Status":"FAIL","CauseMetadata":{"StartLine":3}}]}]}`
	ups, raw, checks, err := s.imageIaC(strings.NewReader(report), "fx:1")
	if err != nil || raw != 3 || checks != 27 || len(ups) != 2 {
		t.Fatalf("raw %d, checks %d, %d findings, %v", raw, checks, len(ups), err)
	}
	u := ups[0]
	if u.kind != "iac" || u.scanner != "trivy" || u.ruleID != "DS-0002" || u.file != imageConfig || u.line != 0 || u.severity != "high" ||
		u.key != s.fingerprint(key("iac", "fx:1", "DS-0002", imageConfig, "")) || u.resolution == "" || len(u.refs) != 1 {
		t.Errorf("DS-0002: %+v", u)
	}
	if u := ups[1]; u.ruleID != "DS-0031" || u.severity != "critical" || u.file != imageConfig ||
		u.description != "Possible exposure of secret env \"AWS_SECRET\" in ENV\nPossible exposure of secret env \"GITHUB_TOKEN\" in ENV" {
		t.Errorf("DS-0031: %+v", u)
	}
}
