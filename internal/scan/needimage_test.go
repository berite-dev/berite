package scan

import (
	"context"
	"testing"

	"github.com/berite-dev/berite/internal/docker"
)

// needImage skips a test that runs a scanner image when that image is not on this host, as in CI, where
// `docker compose build` has not run. Berite never pulls scanner images, so the test could only fail.
func needImage(t *testing.T, ref string) {
	t.Helper()
	if _, err := docker.New("/var/run/docker.sock").ImageID(context.Background(), ref); err != nil {
		t.Skipf("image %s is not on this host (docker compose build makes it): %v", ref, err)
	}
}
