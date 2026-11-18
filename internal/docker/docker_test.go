package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

func frame(stream byte, s string) []byte {
	h := make([]byte, 8)
	h[0] = stream
	binary.BigEndian.PutUint32(h[4:], uint32(len(s)))
	return append(h, s...)
}

func TestDemux(t *testing.T) {
	var in bytes.Buffer
	in.Write(frame(1, `{"runs":`))
	in.Write(frame(2, "WRN leaks found: 1\n"))
	in.Write(frame(1, `[]}`))
	d := &demux{r: &in}
	out, err := io.ReadAll(d)
	if err != nil || string(out) != `{"runs":[]}` || d.stderr.String() != "WRN leaks found: 1\n" {
		t.Fatalf("out=%q stderr=%q err=%v", out, d.stderr.String(), err)
	}
	// Truncated frame payload must surface as an error, not a silent short report.
	trunc := frame(1, "abcdef")[:10]
	if _, err := io.ReadAll(&demux{r: bytes.NewReader(trunc)}); err == nil {
		t.Fatal("want error on truncated frame")
	}
	// Only the last 2 KiB of stderr stay, also across one huge frame: Nuclei's final stats line is at the end.
	in.Reset()
	in.Write(frame(2, strings.Repeat("x", 5000)))
	in.Write(frame(1, "out"))
	in.Write(frame(2, "\n{\"percent\":\"100\"}\n"))
	d = &demux{r: &in}
	if out, err := io.ReadAll(d); err != nil || string(out) != "out" || d.stderr.Len() != 2048 || !strings.HasSuffix(d.stderr.String(), "x\n{\"percent\":\"100\"}\n") {
		t.Fatalf("tail: out=%q len=%d err=%v", out, d.stderr.Len(), err)
	}
}

// D47-12: a missing image is never pulled (no /images/create, so no registry call); the error names the image.
// The fake engine answers like dockerd: create and inspect 404 for a missing image.
func TestRunMissingImageNoPull(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var paths []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"No such image: berite-missing:0"}`))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	_, _, err = New(sock).Run(context.Background(), Spec{Image: "berite-missing:0"}, func(io.Reader) error { return nil })
	if err == nil || err.Error() != "scanner image berite-missing:0 not built; run docker compose build" {
		t.Fatalf("err = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"POST /v1.45/containers/create", "GET /v1.45/images/berite-missing:0/json"}; !slices.Equal(paths, want) {
		t.Fatalf("calls = %q, want %q (no pull)", paths, want)
	}
	// The real engine: create 404s on a missing image (the API itself never pulls), so the same error.
	_, _, err = New("/var/run/docker.sock").Run(context.Background(), Spec{Image: "berite-missing-d47-12:0"}, func(io.Reader) error { return nil })
	if err == nil || err.Error() != "scanner image berite-missing-d47-12:0 not built; run docker compose build" {
		t.Fatalf("real docker: err = %v", err)
	}
}

// D38-03: a sandbox killed at its 1 GiB limit is ErrOOMKilled (the scan is not retried); a plain exit 137 is not.
// Needs the Docker socket and the berite-zap image (for python3), like the DAST e2e test.
func TestRunOOM(t *testing.T) {
	c, drain := New("/var/run/docker.sock"), func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }
	if _, err := c.ImageID(context.Background(), "berite-zap:2.17.0"); err != nil {
		t.Skip("berite-zap:2.17.0 is not on this host (docker compose build makes it):", err)
	}
	run := func(cmd ...string) (int, error) {
		exit, _, err := c.Run(context.Background(), Spec{Image: "berite-zap:2.17.0", User: "1000:1000", Cmd: cmd}, drain)
		return exit, err
	}
	if exit, err := run("python3", "-c", "x = bytearray(3 << 30)"); !errors.Is(err, ErrOOMKilled) {
		t.Errorf("over the memory limit: exit %d, %v", exit, err)
	}
	if exit, err := run("sh", "-c", "exit 137"); exit != 137 || err != nil {
		t.Errorf("plain exit 137: exit %d, %v", exit, err)
	}
}

// TestRemoveLeftovers (D66-02): the sweep lists only this Client's sandboxes (all states) and force-removes each.
func TestRemoveLeftovers(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex // the race detector sees no happens-before through the socket
	var calls []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+"?"+r.URL.Query().Encode())
		mu.Unlock()
		if r.Method == http.MethodGet {
			w.Write([]byte(`[{"Id":"` + strings.Repeat("a", 64) + `"},{"Id":"` + strings.Repeat("b", 64) + `"}]`))
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	c := New(sock)
	c.id = "0123456789ab"
	n, err := c.RemoveLeftovers(context.Background())
	mu.Lock()
	defer mu.Unlock()
	want := []string{`GET /v1.45/containers/json?all=1&filters=%7B%22label%22%3A%5B%22io.berite.sandbox%3D1%22%2C%22io.berite.worker%3D0123456789ab%22%5D%7D`,
		"DELETE /v1.45/containers/" + strings.Repeat("a", 64) + "?force=1", "DELETE /v1.45/containers/" + strings.Repeat("b", 64) + "?force=1"}
	if n != 2 || err != nil || !slices.Equal(calls, want) {
		t.Fatalf("%d %v: %q", n, err, calls)
	}
}
