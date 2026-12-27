package scan

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A client that reads a big SBOM for longer than the server's WriteTimeout still gets all of it.
func TestSlowDownload(t *testing.T) {
	asset := "/slowdownload-" + randHex(4)
	s, ctx := vexDB(t, asset)
	s.BlobDir = t.TempDir()
	var id int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'syft', 'done') RETURNING id`, asset).Scan(&id); err != nil {
		t.Fatal(err)
	}
	const size = 64 << 20 // more than the sockets' buffers take in one go
	dir := filepath.Join(s.BlobDir, "scans", fmt.Sprint(id))
	os.MkdirAll(dir, 0o700)
	f, err := os.Create(filepath.Join(dir, "sbom.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.Truncate(size), f.Close()); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/scans/{id}/sbom", s.SBOM)
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.WriteTimeout = 200 * time.Millisecond
	srv.Start()
	defer srv.Close()
	resp, err := http.Get(fmt.Sprintf("%s/v1/scans/%d/sbom", srv.URL, id))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	time.Sleep(2 * srv.Config.WriteTimeout) // the slow line
	if n, err := io.Copy(io.Discard, resp.Body); n != size || err != nil {
		t.Errorf("got %d of %d bytes: %v", n, size, err)
	}
}
