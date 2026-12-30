package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/kube"
	"github.com/berite-dev/berite/internal/queue"
)

// On Kubernetes a hostPath-backed vulndb claim stays root's (fsGroup isn't applied): owner() gives this process's own
// uid:gid, which owns what dbupdate writes. On Docker a root-owned dir is still refused.
func TestOwnerKubernetes(t *testing.T) {
	t.Setenv("BERITE_SANDBOX", "docker")
	if u, err := owner("/"); err == nil {
		t.Errorf("docker: owner(/) = %s, want an error", u)
	}
	t.Setenv("BERITE_SANDBOX", "kubernetes")
	if u, err := owner("/"); err != nil || u != fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()) {
		t.Errorf("kubernetes: owner(/) = %s, %v", u, err)
	}
	if _, err := owner("/does-not-exist"); err == nil {
		t.Error("kubernetes: a missing dir passed")
	}
}

func postScan(s *Service, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := asAdmin(httptest.NewRequest(http.MethodPost, "/v1/scans", strings.NewReader(body)))
	r.Header.Set("Content-Type", "application/json")
	s.Create(w, r)
	return w
}

// A path Berite's admission policy can't mount (a space, a name starting with a dot) is refused at POST on
// Kubernetes, instead of failing three times in the queue with no reason.
func TestKubePathRefused(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"my app", ".hidden/app", "ok/-x"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
		w := postScan(&Service{Root: root, NoImages: true}, `{"path":"`+d+`"}`)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "can't be scanned with BERITE_SANDBOX=kubernetes") {
			t.Errorf("%q: %d %s", d, w.Code, w.Body)
		}
	}
}

// deny is a Sandbox whose cluster refuses every sandbox.
type deny struct{ runs int }

func (d *deny) Run(context.Context, docker.Spec, func(io.Reader) error) (int, string, error) {
	d.runs++
	return 0, "", fmt.Errorf("create sandbox pod: %w: kubernetes api 403: denied request", kube.ErrDenied)
}
func (d *deny) Internal(context.Context, string) (bool, error)           { return true, nil }
func (d *deny) Members(context.Context, string) ([]docker.Member, error) { return nil, nil }
func (d *deny) RemoveLeftovers(context.Context) (int, error)             { return 0, nil }

// With the database: the scan root itself and a plain folder are accepted on Kubernetes, and a scan whose sandbox
// the cluster refuses fails at once with sandbox_denied (the UI's text for it), not after three retries.
func TestKubeDeniedFinal(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	root, vdb := t.TempDir(), t.TempDir()
	t.Cleanup(func() {
		c := context.Background()
		pool.Exec(c, "DELETE FROM job WHERE kind = $1 AND (payload->>'scan_id')::bigint IN (SELECT id FROM scan WHERE path LIKE $2)", JobKind, root+"%")
		pool.Exec(c, "DELETE FROM scan WHERE path LIKE $1", root+"%")
	})
	os.MkdirAll(filepath.Join(root, "ok", "app_1"), 0o755)
	s := &Service{Pool: pool, Root: root, NoImages: true}
	for _, p := range []string{".", "ok/app_1"} {
		if w := postScan(s, `{"path":"`+p+`"}`); w.Code != http.StatusAccepted {
			t.Errorf("%q: %d %s", p, w.Code, w.Body)
		}
	}

	os.MkdirAll(filepath.Join(vdb, "grype", "6"), 0o700)
	os.WriteFile(filepath.Join(vdb, "grype", "6", "vulnerability.db"), nil, 0o600)
	os.WriteFile(filepath.Join(vdb, "updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600)
	fakeBundle(t, vdb, minRegoFiles, minRegoFiles)
	sb := &deny{}
	s = &Service{Pool: pool, Root: root, BlobDir: t.TempDir(), VulnDB: vdb, VulnDBMaxAge: time.Hour, Sandbox: sb}
	var id int64
	if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner) VALUES ($1, $2) RETURNING id", filepath.Join(root, "ok"), scanners).Scan(&id); err != nil {
		t.Fatal(err)
	}
	err = s.RunJob(ctx, []byte(`{"scan_id":`+strconv.FormatInt(id, 10)+`}`))
	var status, class string
	pool.QueryRow(ctx, "SELECT status, error FROM scan WHERE id = $1", id).Scan(&status, &class)
	if status != "failed" || class != "sandbox_denied" || !errors.Is(err, queue.ErrNoRetry) || sb.runs != 1 {
		t.Errorf("denied scan: %s %s, %d runs, err %v", status, class, sb.runs, err)
	}
}
