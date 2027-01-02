package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// testCA makes a throwaway CA and a leaf for hosts (DNS names or IPs) signed by it: the CA's PEM and the leaf.
func testCA(t *testing.T, hosts ...string) (caPEM []byte, leaf tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Berite test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: hosts[0]}, NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			lt.IPAddresses = append(lt.IPAddresses, ip)
		} else {
			lt.DNSNames = append(lt.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, lt, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestGitCA: BERITE_GIT_CA_FILE is checked at worker start and trusted by BERITE_GITLAB_URL's and BERITE_GITEA_URL's
// hosts only, each only when its URL is set.
func TestGitCA(t *testing.T) {
	dir := t.TempDir()
	caPEM, leaf := testCA(t, "gitea.example")
	write := func(name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := write("ca.pem", caPEM, 0o644)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	noCert := write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o644)
	badCert := write("bad.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")}), 0o644)
	unreadable := write("unreadable.pem", caPEM, 0o000)
	ecDER, _ := x509.MarshalECPrivateKey(leaf.PrivateKey.(*ecdsa.PrivateKey))
	pkcs8, ec := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
	fileErr := "BERITE_GIT_CA_FILE: want the absolute path of a PEM CA file the worker can read"
	keyErr := "BERITE_GIT_CA_FILE: holds a private key; keep only the CA certificate(s)"
	gitea, gitlab := "https://gitea.example:3000", "https://gitlab.example"
	for _, c := range []struct {
		name, gitlab, gitea, ca, want string
	}{
		{"missing", "", gitea, filepath.Join(dir, "nope.pem"), fileErr},
		{"unreadable", "", gitea, unreadable, fileErr},
		{"a key, no certificate", "", gitea, noCert, keyErr},
		{"CA + PKCS8 key", "", gitea, write("ca-pkcs8.pem", append(slices.Clone(caPEM), pkcs8...), 0o644), keyErr},
		{"PKCS8 key + CA", gitlab, "", write("pkcs8-ca.pem", append(slices.Clone(pkcs8), caPEM...), 0o644), keyErr},
		{"CA + EC key", "", gitea, write("ca-ec.pem", append(slices.Clone(caPEM), ec...), 0o644), keyErr},
		{"EC key + CA", gitlab, gitea, write("ec-ca.pem", append(slices.Clone(ec), caPEM...), 0o644), keyErr},
		{"CA + another block", "", gitea, write("ca-other.pem", append(slices.Clone(caPEM), pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: []byte("x")})...), 0o644), fileErr},
		{"unclean path", "", gitea, dir + "/../" + filepath.Base(dir) + "/ca.pem", fileErr},
		{"a certificate that doesn't parse", gitlab, "", badCert, fileErr},
		{"a folder", "", gitea, dir, fileErr},
		{"relative", "", gitea, "ca.pem", fileErr},
		{"no git host", "", "", ca, "BERITE_GIT_CA_FILE needs BERITE_GITLAB_URL or BERITE_GITEA_URL: it is trusted only for those hosts. Servers saved in the app don't need it: empty this line"},
		{"GitLab on github.com", "https://github.com", "", ca, "BERITE_GIT_CA_FILE: BERITE_GITLAB_URL is github.com's, which never trusts a private CA"},
		{"GitLab on api.github.com:443", "https://api.github.com:443", gitea, ca, "BERITE_GIT_CA_FILE: BERITE_GITLAB_URL is github.com's, which never trusts a private CA"},
	} {
		if c.name == "unreadable" && os.Getuid() == 0 {
			continue // root reads a 0000 file
		}
		env := envOf("BERITE_GITLAB_URL", c.gitlab, "BERITE_GITEA_URL", c.gitea, "BERITE_GIT_CA_FILE", c.ca)
		_, gl, gt, err := NewGitHosts(env)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := GitCA(env, &gl, &gt); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	for _, c := range []struct {
		name, gitlab, gitea, ca string
		glTrusts, gtTrusts      bool
	}{
		{"unset", gitlab, gitea, "", false, false},
		{"Gitea only", "", gitea, ca, false, true}, // the default gitlab.com never trusts it
		{"GitLab only", gitlab, "", ca, true, false},
		{"both", gitlab, gitea, ca, true, true},
	} {
		env := envOf("BERITE_GITLAB_URL", c.gitlab, "BERITE_GITEA_URL", c.gitea, "BERITE_GIT_CA_FILE", c.ca)
		gh, gl, gt, err := NewGitHosts(env)
		if err == nil {
			err = GitCA(env, &gl, &gt)
		}
		trusts := func(h GitHost) bool { return h.CA == ca && h.client != nil }
		if err != nil || trusts(gl) != c.glTrusts || trusts(gt) != c.gtTrusts || !c.glTrusts && (gl.CA != "" || gl.client != nil) ||
			!c.gtTrusts && (gt.CA != "" || gt.client != nil) || gh.CA != "" || gh.client != nil {
			t.Errorf("%s: %v, gitlab %q %v, gitea %q %v, github %q %v", c.name, err, gl.CA, gl.client != nil, gt.CA, gt.client != nil, gh.CA, gh.client != nil)
		}
	}
}

// TestGitCAScope: the clone's git config points at the CA for the configured host's origin only, and the feedback
// client trusts it for GitLab and Gitea while GitHub's keeps the default store.
func TestGitCAScope(t *testing.T) {
	caPEM, leaf := testCA(t, "127.0.0.1")
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if gitBin, err := exec.LookPath("git"); err != nil {
		t.Log("git on the host missing, git config part skipped:", err)
	} else {
		k, v, _ := strings.Cut(caConfig(&GitHost{Name: "gitea", Web: "https://gitea.example:3000"}), "=")
		for _, c := range []struct {
			url  string
			want bool
		}{
			{"https://gitea.example:3000/o/app.git", true}, {"https://GITEA.example:3000/o/app.git", true},
			{"https://github.com/o/app.git", false}, {"https://api.github.com/user", false}, {"https://gitlab.com/g/p.git", false},
			{"https://gitea.example/o/app.git", false}, {"https://gitea.example:3001/o/app.git", false},
			{"http://gitea.example:3000/o/app.git", false}, {"https://evil.gitea.example:3000/o/app.git", false},
		} {
			cmd := exec.Command(gitBin, "config", "--get-urlmatch", "http.sslCAInfo", c.url)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
				"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=" + k, "GIT_CONFIG_VALUE_0=" + v}
			out, _ := cmd.Output()
			if got := strings.TrimSpace(string(out)) == "/tmp/ca.pem"; got != c.want {
				t.Errorf("%s: CA used = %v, want %v (%q)", c.url, got, c.want, out)
			}
		}
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"login":"bot"}`)) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	srv.StartTLS()
	defer srv.Close()
	env := envOf("BERITE_GITLAB_URL", "https://gitlab.example", "BERITE_GITEA_URL", "https://gitea.example", "BERITE_GIT_CA_FILE", ca)
	gh, gl, gt, err := NewGitHosts(env)
	plain := gt
	_, defGL, _, _ := NewGitHosts(envOf())                                                // gitlab.com: no setting can help
	_, plainGL, _, _ := NewGitHosts(envOf("BERITE_GITLAB_URL", "https://gitlab.example")) // custom, no CA
	if err == nil {
		err = GitCA(env, &gl, &gt)
	}
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{}
	for _, c := range []struct {
		h       GitHost
		trusted bool
		hint    bool
	}{{gl, true, false}, {gt, true, false}, {gh, false, false}, {plain, false, true}, {defGL, false, false}, {plainGL, false, true}} {
		c.h.API = srv.URL
		var me struct{ Login string }
		err := s.gitAPI(context.Background(), &c.h, http.MethodGet, "/user", nil, &me)
		if (err == nil) != c.trusted || c.trusted && me.Login != "bot" || err != nil && strings.Contains(err.Error(), untrustedCert) != c.hint {
			t.Errorf("%s (CA %q): login %q, err %v; want trusted %v, the fix named %v", c.h.Name, c.h.CA, me.Login, err, c.trusted, c.hint)
		}
	}
}
