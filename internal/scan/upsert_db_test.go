package scan

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
	"github.com/jackc/pgx/v5/pgxpool"
)

// liveConn measures the live heap on every write to Postgres, when what a batch holds is all reachable.
type liveConn struct {
	net.Conn
	max *uint64
}

func (c liveConn) Write(b []byte) (int, error) {
	if len(b) > 64<<10 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		*c.max = max(*c.max, m.HeapAlloc)
	}
	return c.Conn.Write(b)
}

// TestUpsertManyLongPaths: 20,000 secret findings under ~3 KB paths (an image whose Gitleaks results filled the
// worker's 64 MiB while saving) are all stored, and neither queuing nor saving them holds more than 16 MiB of live
// heap at once, a third of the worker's 48 MiB GOMEMLIMIT. Needs DATABASE_URL.
func TestUpsertManyLongPaths(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	var peak uint64
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		return liveConn{c, &peak}, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	asset := "test-upsert-many-" + randHex(4) + ":1"
	t.Cleanup(func() {
		c := context.Background()
		pool.Exec(c, "DELETE FROM finding WHERE asset = $1", asset)
		pool.Exec(c, "DELETE FROM scan WHERE path = $1", asset)
	})
	var scanID int64
	if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, status) VALUES ($1, 'gitleaks', 'running') RETURNING id", asset).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	s := &Service{Pool: pool}
	deep := strings.Repeat(strings.Repeat("钥", 84)+"/", 11)
	var m runtime.MemStats
	live := func() uint64 { runtime.GC(); runtime.ReadMemStats(&m); return m.HeapAlloc }
	before := live()
	queue, flush := s.upserter(ctx, scanID, "", asset)
	const n = 20000
	for i := range n {
		file := fmt.Sprintf("/k/%s%05d-%s.txt", deep, i, strings.Repeat("钥", 70))
		if err := queue(up{key: s.fingerprint(key("secret", asset, file)), kind: "secret", scanner: gitleaks.name, ruleID: "github-pat",
			title: "github-pat", file: file, line: 1, severity: "high", resource: "layer 1"}); err != nil {
			t.Fatal(err)
		}
	}
	queued := live()
	// One finding with every typed field set, and one with them all nil: the spool keeps values, NULLs and types.
	yes, no, epss := true, false, 0.97
	full := up{key: "test-upsert-full-" + randHex(4), kind: "dependency", scanner: grype.name, ruleID: "CVE-1", title: "t", file: "/x", line: 7,
		severity: "high", purl: "pkg:npm/a@1", fixedIn: []string{"1.2", "2.0"}, reachable: &no, aliases: []string{"CVE-1", "GHSA-x"},
		exploit: exploit{kev: &yes, ransomware: &no, added: "2026-01-02", epss: &epss, pct: &epss, risk: &epss}}
	bare := up{key: "test-upsert-bare-" + randHex(4), kind: "dependency", scanner: grype.name, ruleID: "CVE-2", title: "t", severity: "low"}
	if err := queue(full); err != nil || queue(bare) != nil {
		t.Fatal(err)
	}
	if err := flush(); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := pool.QueryRow(ctx, `SELECT string_agg(concat_ws(' ', line, purl, fixed_in, reachable, aliases, kev, kev_ransomware, kev_added, epss,
		epss_percentile, risk, '|'), ' ' ORDER BY rule_id) FROM finding WHERE key IN ($1, $2)`, full.key, bare.key).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "7 pkg:npm/a@1 {1.2,2.0} f {CVE-1,GHSA-x} t f 2026-01-02 0.97 0.97 0.97 | {} {} |"; got != want {
		t.Errorf("stored %q, want %q", got, want)
	}
	var stored int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = $1 AND last_seen_scan_id = $2", asset, scanID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	grow := func(v uint64) float64 { return (float64(v) - float64(before)) / (1 << 20) }
	t.Logf("%d stored; live heap: queued %+.1f MiB, saving %+.1f MiB", stored, grow(queued), grow(peak))
	if stored != n+2 || grow(max(queued, peak)) > 16 {
		t.Errorf("%d of %d stored, queued %+.1f MiB, saving %+.1f MiB (bound 16 MiB)", stored, n+2, grow(queued), grow(peak))
	}
}
