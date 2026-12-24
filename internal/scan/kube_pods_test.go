package scan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/berite-dev/berite/internal/kube"
)

// The Kubernetes runner's pods for the call sites that carry credentials (every cloud provider's Prowler run, a cluster's Kubescape run, a
// clone with a token and a CA) hold none of them: env values and key files go only into the per-run Secret, which
// the worker can create and delete but never read back, and anyone with `get pods` can read a pod spec.
func TestKubePodsHoldNoCredentials(t *testing.T) {
	tmp := t.TempDir()
	blobs, files, sa := filepath.Join(tmp, "blobs"), filepath.Join(tmp, "files"), filepath.Join(tmp, "sa")
	for _, d := range []string{blobs, files, sa} {
		os.MkdirAll(d, 0o755)
	}
	fake := func(what string) string { return "fake-" + what + "-" + rand.Text() } // made at run time, never real
	awsKey, azSecret, gcpKey, gitToken, k8sToken := fake("aws"), fake("azure"), fake("gcp"), fake("git"), fake("k8s")
	gcpFile := filepath.Join(files, "gcp.json")
	os.WriteFile(gcpFile, []byte(`{"type":"service_account","token_uri":"https://oauth2.googleapis.com/token","private_key":"`+gcpKey+`"}`), 0o400)
	ociTmp, _ := ociKeyFile(t)
	ociPEM, _ := os.ReadFile(ociTmp)
	ociFile := filepath.Join(files, "oci.pem")
	os.WriteFile(ociFile, ociPEM, 0o400)
	ca, _ := caFiles(t)
	caPEM, _ := os.ReadFile(ca)
	gitCA := filepath.Join(files, "git-ca.pem")
	os.WriteFile(gitCA, caPEM, 0o444)
	k8sFile := filepath.Join(files, "k8s-token")
	os.WriteFile(k8sFile, []byte(k8sToken), 0o400)
	env := map[string]string{"BERITE_AWS_ACCESS_KEY_ID": "AKIAFAKEFAKEFAKEFAKE", "BERITE_AWS_SECRET_ACCESS_KEY": awsKey,
		"BERITE_AZURE_TENANT_ID": "t", "BERITE_AZURE_CLIENT_ID": "c", "BERITE_AZURE_CLIENT_SECRET": azSecret,
		"BERITE_GCP_CREDENTIALS_FILE": gcpFile, "BERITE_OCI_TENANCY_ID": ociTenancy,
		"BERITE_OCI_USER_ID":  "ocid1.user.oc1..fakeuser000000000000000000000000000000000000000000000000000000",
		"BERITE_OCI_KEY_FILE": ociFile, "BERITE_OCI_REGION": "us-ashburn-1",
		"BERITE_K8S_URL": "https://kubernetes.default.svc", "BERITE_K8S_CLUSTER": "lab", "BERITE_K8S_TOKEN_FILE": k8sFile, "BERITE_K8S_CA_FILE": gitCA}
	clouds, err := ParseClouds(func(k string) string { return env[k] })
	if err != nil || len(clouds) != 5 {
		t.Fatalf("ParseClouds: %d, %v", len(clouds), err)
	}

	// A fake API server that keeps every pod and Secret body and ends each pod at once with no output, so each run
	// stops right after its sandbox.
	var mu sync.Mutex
	var pods, secrets [][]byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pods"):
			b, _ := io.ReadAll(r.Body)
			pods = append(pods, b)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/secrets"):
			b, _ := io.ReadAll(r.Body)
			secrets = append(secrets, b)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods/"):
			w.Write([]byte(`{"status":{"phase":"Failed","containerStatuses":[{"state":{"terminated":{"exitCode":1}}}]}}`))
			return
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	os.WriteFile(filepath.Join(sa, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644)
	os.WriteFile(filepath.Join(sa, "token"), []byte("tok"), 0o600)
	kc, err := kube.New(kube.Config{Namespace: "berite", Node: "n", Client: "worker", BlobDir: blobs, Files: files, Host: srv.URL, SADir: sa})
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Sandbox: kc, BlobDir: blobs, Clouds: clouds, CloudNetwork: "cloud", CloudProxy: "http://localhost:3128",
		GitNetwork: "git", CloneDir: filepath.Join(blobs, "clones"), RepoMaxBytes: 1 << 20, RepoMaxFiles: 100}
	ctx := context.Background()
	for p := range clouds {
		if err := s.runCloud(ctx, 1, p); err == nil {
			t.Errorf("%s: no error from a sandbox without output", p)
		}
	}
	h := &GitHost{Name: "gitlab", Host: "localhost:3000", Web: "https://localhost:3000", Token: gitToken, CA: gitCA}
	if _, _, _, _, err := s.clone(ctx, 2, h, "https://localhost:3000/o/r", "HEAD"); err == nil {
		t.Error("clone: no error from a sandbox without output")
	}

	if len(pods) != 6 || len(secrets) != 6 {
		t.Fatalf("%d pods, %d Secrets; want 6 each", len(pods), len(secrets))
	}
	all := bytes.Join(secrets, nil)
	gcpBody, _ := os.ReadFile(gcpFile)
	for _, c := range []struct{ cred, secret string }{{awsKey, awsKey}, {azSecret, azSecret}, {gcpKey, string(gcpBody)},
		{string(ociPEM), string(ociPEM)}, {k8sToken, k8sToken}, {gitToken, ""}} {
		b64 := base64.StdEncoding.EncodeToString([]byte(c.cred))
		for _, p := range pods {
			if bytes.Contains(p, []byte(c.cred[:min(len(c.cred), 40)])) || bytes.Contains(p, []byte(b64)) {
				t.Errorf("a credential is in a pod spec: %s", p)
			}
		}
		if c.secret != "" && !bytes.Contains(all, []byte(base64.StdEncoding.EncodeToString([]byte(c.secret)))) {
			t.Errorf("credential %.12s… is in no Secret", c.cred)
		}
	}
	// the clone token is a 0400 file on the blobs claim, mounted by subPath: in neither object
	if bytes.Contains(all, []byte(base64.StdEncoding.EncodeToString([]byte(gitToken)))) {
		t.Error("the clone token is in the Secret")
	}
}
