package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/internal/queue"
)

// A panic during a scan (here: no Docker client, as a parser bug would) fails that scan with internal_error, not
// retried, and still removes the attempt's tracked-files copy. Needs DATABASE_URL.
func TestRunJobPanic(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	repo, vdb := gitRepo(t, "2"), t.TempDir()
	os.MkdirAll(filepath.Join(vdb, "grype", "6"), 0o700)
	os.WriteFile(filepath.Join(vdb, "grype", "6", "vulnerability.db"), nil, 0o600)
	os.WriteFile(filepath.Join(vdb, "updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600)
	fakeBundle(t, vdb, minRegoFiles, minRegoFiles)
	s := &Service{Pool: pool, Root: repo, BlobDir: t.TempDir(), CloneDir: t.TempDir(), VulnDB: vdb, VulnDBMaxAge: time.Hour}
	var id int64
	if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, 'gitleaks', 'queued') RETURNING id", repo).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Exec(context.Background(), "DELETE FROM scan WHERE id = $1", id) })

	err = s.RunJob(ctx, []byte(`{"scan_id":`+strconv.FormatInt(id, 10)+`}`))
	if !errors.Is(err, queue.ErrNoRetry) || !strings.Contains(err.Error(), "panic: ") {
		t.Errorf("RunJob: %v, want a not-retried panic error", err)
	}
	var status, class string
	var finished *time.Time
	pool.QueryRow(ctx, "SELECT status, error, finished_at FROM scan WHERE id = $1", id).Scan(&status, &class, &finished)
	if status != "failed" || class != "internal_error" || finished == nil {
		t.Errorf("scan: %s %s finished=%v, want failed internal_error with finished_at", status, class, finished)
	}
	src := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(id, 10), "src")
	if _, err := os.Stat(src); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("tracked-files copy left behind: %v", err)
	}
}
