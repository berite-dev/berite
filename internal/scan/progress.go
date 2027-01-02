package scan

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
)

// Progress is a scan's progress: of total checks planned for the attempt, done have ended (or turned out not
// to apply); running are the ones in progress, by label (scanner.title). Stored in scan.progress.
type Progress struct {
	Total     int       `json:"total"`
	Done      int       `json:"done"`
	Running   []string  `json:"running"`
	UpdatedAt time.Time `json:"updated_at"`
}

// heartbeat is how often a running attempt rewrites its progress even when nothing changed (at most 30 s). Each
// write also reads the cancel flag (a cancel stops the scan within 15 s).
const heartbeat = 5 * time.Second

// errCanceled is the cause of an attempt's context once its scan is canceled.
var errCanceled = errors.New("scan canceled")

// saving marks the point where a scan has all its results and starts writing them: a cancel up to here ends the
// scan with nothing written; from here the api refuses a cancel (409), so a scan is never half saved.
func (s *Service) saving(ctx context.Context, scanID int64) error {
	if context.Cause(ctx) == errCanceled {
		return errCanceled
	}
	tag, err := s.Pool.Exec(ctx, `UPDATE scan SET saving_at = now() WHERE id = $1 AND cancel_requested_at IS NULL`, scanID)
	if err == nil && tag.RowsAffected() == 0 {
		err = errCanceled
	}
	return err
}

// Progress labels of the steps that are no scanner but take real time.
const (
	cloneStep     = "Clone"
	imageExport   = "Image export"
	imageDownload = "Image download"
	importStep    = "SARIF import"
)

// planned is the number of checks an attempt of each scan type runs: repo/PR = Clone +
// the path scan's 11 (Gitleaks, Betterleaks, Syft, govulncheck, Grype, OSV-Scanner, Trivy, Grant, Bandit, gosec, Opengrep).
// names is scan.scanner.
func planned(typ, names string, cloud, image, target, ref *string) int {
	switch {
	case typ == "import", cloud != nil:
		return 1 // SARIF import; Prowler or Kubescape
	case typ == "sbom":
		return 4 // Syft (the SPDX export), Grype, OSV-Scanner, Grant
	case typ == "vm":
		return strings.Count(names, ",") + 2 // Syft (the SPDX export), then Grype and OSV-Scanner, or Vuls
	case image != nil:
		return 8 // Image export or download, Syft, Gitleaks, Betterleaks, Trivy, Crypto inventory, Grype, OSV-Scanner
	case target != nil:
		return strings.Count(names, ",") + 1 // ZAP, Nuclei, then the Artemis and active Nuclei runs it has
	case ref != nil:
		return 12
	}
	return 11
}

// tracker records one attempt's progress. Changes are written by one goroutine, coalesced, so a scan step never
// waits on the DB; every tick rewrites updated_at. A nil tracker does nothing.
type tracker struct {
	mu     sync.Mutex
	p      Progress
	ended  map[string]bool
	save   func(context.Context, []byte) error
	now    func() time.Time
	dirty  chan struct{}
	stop   chan struct{}
	exited chan struct{}
	once   sync.Once
	warned bool // only the loop goroutine (and newTracker before it) touches it
}

// newTracker writes {total, 0, []} at once, then runs the writer until close.
func newTracker(total int, save func(context.Context, []byte) error, now func() time.Time, tick <-chan time.Time) *tracker {
	t := &tracker{p: Progress{Total: total, Running: []string{}}, ended: map[string]bool{}, save: save, now: now,
		dirty: make(chan struct{}, 1), stop: make(chan struct{}), exited: make(chan struct{})}
	t.write()
	go t.loop(tick)
	return t
}

func (t *tracker) loop(tick <-chan time.Time) {
	defer close(t.exited)
	for {
		select {
		case <-t.dirty:
			t.write()
		case <-tick:
			t.write()
		case <-t.stop:
			t.write()
			return
		}
	}
}

func (t *tracker) write() {
	t.mu.Lock()
	t.p.UpdatedAt = t.now().UTC()
	b, _ := json.Marshal(t.p)
	t.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := t.save(ctx, b); err != nil && !t.warned {
		t.warned = true // a lost progress write never fails the scan
		slog.Warn("scan progress not saved", "err", err)
	}
}

// change applies f under the lock and wakes the writer.
func (t *tracker) change(f func()) {
	if t == nil {
		return
	}
	t.mu.Lock()
	f()
	t.mu.Unlock()
	select {
	case t.dirty <- struct{}{}:
	default: // a write is pending already
	}
}

// start marks a check as running.
func (t *tracker) start(label string) {
	t.change(func() {
		if !slices.Contains(t.p.Running, label) {
			t.p.Running = append(t.p.Running, label)
		}
	})
}

// end marks a check as done (once per label; done never passes total).
func (t *tracker) end(label string) {
	t.change(func() {
		t.p.Running = slices.DeleteFunc(t.p.Running, func(l string) bool { return l == label })
		if !t.ended[label] {
			t.ended[label] = true
			t.p.Done = min(t.p.Done+1, t.p.Total)
		}
	})
}

// skip counts checks that don't apply to this scan as done.
func (t *tracker) skip(labels ...string) {
	for _, l := range labels {
		t.end(l)
	}
}

// close stops the heartbeat after one last write; safe to call twice.
func (t *tracker) close() {
	if t == nil {
		return
	}
	t.once.Do(func() { close(t.stop) })
	<-t.exited
}

type trackerKey struct{}

// steps is the attempt's tracker carried by ctx (nil: none).
func steps(ctx context.Context) *tracker {
	t, _ := ctx.Value(trackerKey{}).(*tracker)
	return t
}
