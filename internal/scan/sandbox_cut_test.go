package scan

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

// A scan that runs out of time or is canceled while a scanner still streams its report fails with the scanner and
// the reason, not the socket the HTTP client closed under the parser. The fake engine streams Grant's report forever.
func TestSandboxOutputCutOff(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	frame := func(s string) []byte {
		return append(binary.BigEndian.AppendUint32([]byte{1, 0, 0, 0}, uint32(len(s))), s...)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/create"):
			w.Write([]byte(`{"Id":"c1"}`))
		case strings.HasSuffix(r.URL.Path, "/logs"):
			w.Write(frame(`{"run":{"targets":[{"evaluation":{"findings":{"packages":[`))
			for r.Context().Err() == nil {
				w.Write(frame(`{"name":"p","version":"1","licenses":[{"id":"MIT"}]},`))
				w.(http.Flusher).Flush()
			}
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	s := &Service{Docker: docker.New(sock)}
	parse := func(r io.Reader) error { return parseGrant(r, func(licReport) {}) }
	for _, c := range []struct {
		cancel bool // else the deadline ends it
		want   string
	}{
		{false, "grant: output cut off, the scan ran out of time: context deadline exceeded"},
		{true, "grant: output cut off, the scan was canceled: scan canceled"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		ctx, stop := context.WithCancelCause(ctx)
		if c.cancel {
			time.AfterFunc(200*time.Millisecond, func() { stop(errCanceled) })
		}
		if err := s.sandboxed(ctx, &grant, docker.Spec{}, parse); err == nil || err.Error() != c.want {
			t.Errorf("err = %v, want %s", err, c.want)
		}
		stop(nil)
		cancel()
	}
}
