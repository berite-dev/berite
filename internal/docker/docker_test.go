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
	"time"
)

func frame(stream byte, s string) []byte {
	h := make([]byte, 8)
	h[0] = stream
	binary.BigEndian.PutUint32(h[4:], uint32(len(s)))
	return append(h, s...)
}

func TestDemux(t *testing.T) {
	var in, all bytes.Buffer
	in.Write(frame(1, `{"runs":`))
	in.Write(frame(2, "WRN leaks found: 1\n"))
	in.Write(frame(1, `[]}`))
	d := &demux{r: &in, all: &all}
	out, err := io.ReadAll(d)
	if err != nil || string(out) != `{"runs":[]}` || d.stderr.String() != "WRN leaks found: 1\n" || all.String() != d.stderr.String() {
		t.Fatalf("out=%q stderr=%q err=%v", out, d.stderr.String(), err)
	}
	// Truncated frame payload must surface as an error, not a silent short report.
	trunc := frame(1, "abcdef")[:10]
	if _, err := io.ReadAll(&demux{r: bytes.NewReader(trunc), all: io.Discard}); err == nil {
		t.Fatal("want error on truncated frame")
	}
	// Only the last 2 KiB of stderr stay, also across one huge frame: Nuclei's final stats line is at the end. all gets
	// the whole of it.
	in.Reset()
	all.Reset()
	in.Write(frame(2, strings.Repeat("x", 5000)))
	in.Write(frame(1, "out"))
	in.Write(frame(2, "\n{\"percent\":\"100\"}\n"))
	d = &demux{r: &in, all: &all}
	if out, err := io.ReadAll(d); err != nil || string(out) != "out" || d.stderr.Len() != 2048 || all.Len() != 5000+19 || !strings.HasSuffix(d.stderr.String(), "x\n{\"percent\":\"100\"}\n") {
		t.Fatalf("tail: out=%q len=%d err=%v", out, d.stderr.Len(), err)
	}
}

// A missing image is never pulled (no /images/create, so no registry call); the error names the image.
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
	if err == nil || err.Error() != "scanner image berite-missing:0 is missing; run docker compose up -d with its profile (cloud, artemis) in COMPOSE_PROFILES" {
		t.Fatalf("err = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"POST /v1.45/containers/create", "GET /v1.45/images/berite-missing:0/json"}; !slices.Equal(paths, want) {
		t.Fatalf("calls = %q, want %q (no pull)", paths, want)
	}
	// The real engine: create 404s on a missing image (the API itself never pulls), so the same error.
	_, _, err = New("/var/run/docker.sock").Run(context.Background(), Spec{Image: "berite-missing-demo-12:0"}, func(io.Reader) error { return nil })
	if err == nil || err.Error() != "scanner image berite-missing-demo-12:0 is missing; run docker compose up -d with its profile (cloud, artemis) in COMPOSE_PROFILES" {
		t.Fatalf("real docker: err = %v", err)
	}
}

// A sandbox killed at its 1 GiB limit is ErrOOMKilled (the scan is not retried); a plain exit 137 is not. A killed child
// its parent survives (exit 0) is no error but sets Spec.OOMKilled.
// Needs the Docker socket and the berite-zap image (for python3), like the DAST e2e test.
func TestRunOOM(t *testing.T) {
	c, drain := New("/var/run/docker.sock"), func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }
	if _, err := c.ImageID(context.Background(), "berite-zap:2.17.1-b2"); err != nil {
		t.Skip("berite-zap:2.17.1-b2 is not on this host (docker compose build makes it):", err)
	}
	var killed bool
	run := func(cmd ...string) (int, error) {
		killed = false
		exit, _, err := c.Run(context.Background(), Spec{Image: "berite-zap:2.17.1-b2", User: "1000:1000", Cmd: cmd, OOMKilled: &killed}, drain)
		return exit, err
	}
	if exit, err := run("python3", "-c", "x = bytearray(3 << 30)"); !errors.Is(err, ErrOOMKilled) {
		t.Errorf("over the memory limit: exit %d, %v", exit, err)
	}
	if exit, err := run("sh", "-c", "exit 137"); exit != 137 || err != nil {
		t.Errorf("plain exit 137: exit %d, %v", exit, err)
	}
	if exit, err := run("sh", "-c", "python3 -c 'x = bytearray(3 << 30)'; exit 0"); exit != 0 || err != nil || !killed {
		t.Errorf("a killed child: exit %d, %v, OOMKilled %v", exit, err, killed)
	}
	if exit, err := run("sh", "-c", "python3 -c 'x = bytearray(3 << 20)'; exit 0"); exit != 0 || err != nil || killed {
		t.Errorf("enough memory: exit %d, %v, OOMKilled %v", exit, err, killed)
	}
}

// TestMembers: a member answers to its global IPv6 address in canonical form, next to its IPv4 one; an empty field,
// a link-local address (Docker reports it apart) or a zoned address adds no name an allow-list could hold.
func TestMembers(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	eps := map[string]string{
		"both":  `"IPAddress":"172.20.0.2","GlobalIPv6Address":"fd00:000b:0:0:0:0:0:10","Aliases":["app"]`,
		"v4":    `"IPAddress":"172.20.0.3","GlobalIPv6Address":""`,
		"local": `"GlobalIPv6Address":"","LinkLocalIPv6Address":"fe80::5"`,
		"zone":  `"GlobalIPv6Address":"fe80::6%eth0"`,
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1.45/networks/dast" {
			w.Write([]byte(`{"Name":"dast","Containers":{"both":{},"v4":{},"local":{},"zone":{}}}`))
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1.45/containers/"), "/json")
		w.Write([]byte(`{"Name":"/` + id + `","NetworkSettings":{"Networks":{"dast":{` + eps[id] + `},"other":{"GlobalIPv6Address":"fd00:c::1"}}}}`))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	ms, err := New(sock).Members(context.Background(), "dast")
	if err != nil || len(ms) != 4 {
		t.Fatalf("%+v %v", ms, err)
	}
	want := map[string][]string{"both": {"both", "172.20.0.2", "fd00:b::10", "app"}, "v4": {"v4", "172.20.0.3", ""},
		"local": {"local", "", ""}, "zone": {"zone", "", "fe80::6%eth0"}}
	for _, m := range ms {
		if !slices.Equal(m.Names, want[m.Names[0]]) {
			t.Errorf("names %q, want %q", m.Names, want[m.Names[0]])
		}
	}
}

// TestRemoveLeftovers: the sweep lists only this Client's sandboxes (all states) and force-removes each.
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

// A scan canceled while Docker creates its sandbox still removes it, and never starts it.
func TestRunCanceledDuringCreate(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id := strings.Repeat("c", 64)
	var mu sync.Mutex
	var calls []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/v1.45/containers/create" {
			cancel() // the container exists now, its id is not sent yet
			time.Sleep(100 * time.Millisecond)
			w.Write([]byte(`{"Id":"` + id + `"}`))
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	_, _, err = New(sock).Run(ctx, Spec{Image: "berite-x:0"}, func(io.Reader) error { return nil })
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want canceled", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"POST /v1.45/containers/create", "DELETE /v1.45/containers/" + id}; !slices.Equal(calls, want) {
		t.Fatalf("calls = %q, want %q", calls, want)
	}
}

// TestImageIDCap: an image inspect answer is read up to 4 MiB: an image's author can make its labels any size.
func TestImageIDCap(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	label := ""
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"Id":"sha256:ab","Config":{"Labels":{"x":"`+label+`"}}}`)
	})}
	go srv.Serve(ln)
	defer srv.Close()
	if id, err := New(sock).ImageID(context.Background(), "app:1"); id != "sha256:ab" || err != nil {
		t.Errorf("small answer: %q %v", id, err)
	}
	label = strings.Repeat("x", 4<<20)
	if _, err := New(sock).ImageID(context.Background(), "app:1"); err == nil || err.Error() != "GET /images/app:1/json: Docker's answer is over 4 MiB" {
		t.Errorf("over 4 MiB: %v", err)
	}
}
