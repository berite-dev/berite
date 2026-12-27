package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The worker's readiness on Kubernetes: `berite healthcheck ready` passes only once the self-checks passed, and a file
// left from a run before a container restart (the emptyDir keeps it) never counts.
func TestReady(t *testing.T) {
	old := readyFile
	defer func() { readyFile = old }()
	readyFile = filepath.Join(t.TempDir(), "ready")
	if ready() != 1 {
		t.Error("ready without the file")
	}
	os.WriteFile(readyFile, nil, 0o644) // the last run's
	checked := false
	if err := markReady(readyFile, func() error {
		checked = true
		if ready() != 1 {
			t.Error("ready while the checks run")
		}
		return errors.New("policy self-check failed")
	}); err == nil || !checked || ready() != 1 {
		t.Errorf("failed checks: %v, ready %d", err, ready())
	}
	if err := markReady(readyFile, func() error { return nil }); err != nil || ready() != 0 {
		t.Errorf("passed checks: %v, ready %d", err, ready())
	}
}

// The 5-minute tick reruns the policy self-check: a failure drops readiness and returns the error, which ends run,
// so a policy deleted under a ready worker restarts it into the failing start-up check.
func TestKubeTick(t *testing.T) {
	old := readyFile
	defer func() { readyFile = old }()
	readyFile = filepath.Join(t.TempDir(), "ready")
	os.WriteFile(readyFile, nil, 0o644)
	k := &fakeKube{}
	if err := kubeTick(context.Background(), k, []string{"img", "scanner"}); err != nil || ready() != 0 || k.swept != 1 || k.checked != "img" {
		t.Fatalf("passing tick: %v, ready %d, swept %d, checked %q", err, ready(), k.swept, k.checked)
	}
	k.err = &url.Error{Op: "Post", URL: "https://kubernetes.default.svc", Err: errors.New("connection refused")}
	if err := kubeTick(context.Background(), k, []string{"img", "scanner"}); err != nil || ready() != 0 {
		t.Fatalf("transient failure: %v, ready %d (want nil, still ready)", err, ready())
	}
	k.err = errors.New("policy self-check: a sandbox with a grace period of an hour was admitted")
	if err := kubeTick(context.Background(), k, []string{"img", "scanner"}); err == nil || ready() != 1 || k.swept != 3 {
		t.Errorf("failing tick: %v, ready %d, swept %d", err, ready(), k.swept)
	}
}

// Each scan starts after a sweep that has its own time limit, also when the last sweep failed.
func TestSweepFirst(t *testing.T) {
	var log []string
	sb := sweepFunc(func(ctx context.Context) (int, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("the sweep has no time limit")
		}
		log = append(log, "sweep")
		return 0, errors.New("docker is down")
	})
	failed := errors.New("scan failed")
	run := sweepFirst(sb, func(ctx context.Context, payload []byte) error {
		if ctx.Err() != nil {
			t.Error("the scan got the sweep's ended context")
		}
		log = append(log, string(payload))
		return failed
	})
	for _, p := range []string{"scan 1", "scan 2"} {
		if err := run(context.Background(), []byte(p)); err != failed {
			t.Errorf("%s: %v, want the scan's own error", p, err)
		}
	}
	if want := []string{"sweep", "scan 1", "sweep", "scan 2"}; !slices.Equal(log, want) {
		t.Errorf("ran %q, want %q", log, want)
	}
}

type sweepFunc func(context.Context) (int, error)

func (f sweepFunc) RemoveLeftovers(ctx context.Context) (int, error) { return f(ctx) }

type fakeKube struct {
	swept   int
	checked string
	err     error
}

func (f *fakeKube) RemoveLeftovers(context.Context) (int, error) { f.swept++; return 0, nil }

func (f *fakeKube) CheckPolicy(_ context.Context, images []string) error {
	f.checked = images[0]
	return f.err
}
