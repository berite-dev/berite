package scan

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/berite-dev/berite/internal/queue"
)

// With BERITE_SANDBOX=kubernetes there is no host Docker: the api refuses an image scan with a clear error, and a
// queued or rescanned image scan fails at once without a retry (it used to reach a nil Docker client).
func TestNoImagesOnKubernetes(t *testing.T) {
	s := &Service{NoImages: true}
	w := httptest.NewRecorder()
	r := asAdmin(httptest.NewRequest(http.MethodPost, "/v1/scans", strings.NewReader(`{"image":"alpine:3.20"}`)))
	r.Header.Set("Content-Type", "application/json")
	s.Create(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not available with BERITE_SANDBOX=kubernetes") {
		t.Errorf("POST image scan: %d %s", w.Code, w.Body)
	}
	err := s.runImage(context.Background(), 1, "alpine:3.20", "")
	if ce := (*classErr)(nil); !errors.As(err, &ce) || !errors.Is(err, queue.ErrNoRetry) || !strings.Contains(err.Error(), "kubernetes") {
		t.Errorf("runImage: %v", err)
	}
}
