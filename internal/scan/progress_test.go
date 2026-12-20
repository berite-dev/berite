package scan

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

// recorder is a tracker's save func that hands every written progress to the test.
func recorder() (save func(context.Context, []byte) error, got chan Progress) {
	got = make(chan Progress, 100)
	return func(_ context.Context, b []byte) error {
		var p Progress
		if err := json.Unmarshal(b, &p); err != nil {
			return err
		}
		got <- p
		return nil
	}, got
}

func drain(got chan Progress) (all []Progress) {
	for {
		select {
		case p := <-got:
			all = append(all, p)
		default:
			return all
		}
	}
}

// TestProgressCounts: done never goes down and never passes total; a skipped check counts as done at once; a
// check ended twice counts once; running lists the checks started and not ended.
func TestProgressCounts(t *testing.T) {
	save, got := recorder()
	tr := newTracker(4, save, time.Now, nil)
	tr.start("Gitleaks")
	tr.end("Gitleaks")
	tr.end("Gitleaks") // counted once
	tr.skip("Bandit", "gosec")
	tr.start("Opengrep")
	mid := Progress{}
	tr.mu.Lock()
	mid.Total, mid.Done, mid.Running = tr.p.Total, tr.p.Done, slices.Clone(tr.p.Running)
	tr.mu.Unlock()
	if mid.Total != 4 || mid.Done != 3 || !slices.Equal(mid.Running, []string{"Opengrep"}) {
		t.Errorf("mid-scan %+v, want 3 of 4, running Opengrep", mid)
	}
	tr.end("Opengrep")
	tr.skip("Trivy") // more than planned: clamped
	tr.close()
	all := drain(got)
	if len(all) == 0 {
		t.Fatal("nothing written")
	}
	if first := all[0]; first.Total != 4 || first.Done != 0 || first.Running == nil || len(first.Running) != 0 || first.UpdatedAt.IsZero() {
		t.Errorf("first write %+v, want total 4, done 0, running [] and a time", first)
	}
	for i, p := range all {
		if p.Done > p.Total || i > 0 && p.Done < all[i-1].Done {
			t.Errorf("write %d: %+v after %+v", i, p, all[max(i-1, 0)])
		}
	}
	if last := all[len(all)-1]; last.Done != 4 || len(last.Running) != 0 {
		t.Errorf("last write %+v, want 4 of 4, nothing running", last)
	}
}

// TestProgressHeartbeat: each tick rewrites the progress with a fresh updated_at, also while one check runs and
// nothing else changes; close stops the loop (no goroutine left), and a failed write is only logged.
func TestProgressHeartbeat(t *testing.T) {
	save, got := recorder()
	clock := time.Date(2026, 11, 19, 9, 0, 0, 0, time.UTC)
	tick := make(chan time.Time)
	tr := newTracker(1, save, func() time.Time { return clock }, tick)
	if p := <-got; !p.UpdatedAt.Equal(clock) {
		t.Fatalf("start: %+v", p)
	}
	tr.start("Bandit")
	if p := <-got; !slices.Equal(p.Running, []string{"Bandit"}) {
		t.Fatalf("start Bandit: %+v", p)
	}
	for i := 1; i <= 3; i++ { // a long check: only the heartbeat writes
		clock = clock.Add(20 * time.Second)
		tick <- clock
		p := <-got
		if !p.UpdatedAt.Equal(clock) || p.Done != 0 || !slices.Equal(p.Running, []string{"Bandit"}) {
			t.Fatalf("tick %d: %+v, want updated_at %s", i, p, clock)
		}
	}
	tr.close()
	<-got // close's final write
	select {
	case tick <- clock: // nobody reads the ticker any more
		t.Fatal("heartbeat still running after close")
	case <-time.After(50 * time.Millisecond):
	}
	tr.close() // twice is fine

	fails := 0
	tr = newTracker(1, func(context.Context, []byte) error { fails++; return errors.New("db down") }, time.Now, nil)
	tr.start("Prowler")
	tr.end("Prowler")
	tr.close() // must not panic or block
	if fails == 0 {
		t.Error("save never called")
	}
	var nilT *tracker // scans run without a tracker (tests, old callers)
	nilT.start("x")
	nilT.end("x")
	nilT.skip("y")
	nilT.close()
}

// TestPlanned: the number of checks each scan type's attempt counts down from.
func TestPlanned(t *testing.T) {
	s := func(v string) *string { return &v }
	for _, c := range []struct {
		name                      string
		typ, names                string
		cloud, image, target, ref *string
		want                      int
	}{
		{"path", "scan", "", nil, nil, nil, nil, 11},
		{"repo", "scan", "", nil, nil, nil, s("main"), 12},
		{"image", "scan", "", nil, s("alpine:3.22"), nil, nil, 8},
		{"sbom", "sbom", "", nil, nil, nil, nil, 4},
		{"import", "import", "", nil, nil, nil, s("main"), 1},
		{"cloud", "scan", "", s("aws"), nil, nil, nil, 1},
		{"dast", "scan", "zap,nuclei", nil, nil, s("https://app.test"), nil, 2},
	} {
		if got := planned(c.typ, c.names, c.cloud, c.image, c.target, c.ref); got != c.want {
			t.Errorf("%s: planned %d, want %d", c.name, got, c.want)
		}
	}
}
