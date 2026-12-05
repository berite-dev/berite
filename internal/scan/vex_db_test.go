package scan

import (
	"context"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
)

// A dependency finding stores every id and alias of its sources (VEX statements match on any of them), refreshed on
// each scan; other kinds store none.
func TestDependencyAliasesStored(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	asset := "/test-aliases-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() {
		pool.Exec(context.Background(), "DELETE FROM finding WHERE asset = $1", asset)
		pool.Exec(context.Background(), "DELETE FROM scan WHERE path = $1", asset)
	})
	s := &Service{Pool: pool}
	scan := func(reports []report, others ...up) {
		var id int64
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner) VALUES ($1, 'x') RETURNING id", asset).Scan(&id); err != nil {
			t.Fatal(err)
		}
		queue, flush := s.upserter(ctx, id, "", asset)
		if err := s.queueDeps(asset, merge(reports), queue, nil); err != nil {
			t.Fatal(err)
		}
		for _, u := range others {
			queue(u)
		}
		if err := flush(); err != nil {
			t.Fatal(err)
		}
	}
	aliases := func(kind string) []string {
		var a []string
		if err := pool.QueryRow(ctx, "SELECT aliases FROM finding WHERE asset = $1 AND kind = $2", asset, kind).Scan(&a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	scan([]report{
		{scanner: grype.name, id: "GHSA-aaaa-bbbb-cccc", aliases: []string{"CVE-2026-0001"}, purl: "pkg:golang/x@1.0.0", severity: "high"},
		{scanner: osv.name, id: "GO-2026-0001", aliases: []string{"GHSA-aaaa-bbbb-cccc", "CVE-2026-0001"}, purl: "pkg:golang/x@1.0.0", severity: "high"},
	}, up{key: "secret-" + asset, kind: "secret", scanner: "gitleaks", ruleID: "aws", title: "t", file: "a", severity: "high"})
	if got, want := aliases("dependency"), []string{"CVE-2026-0001", "GHSA-aaaa-bbbb-cccc", "GO-2026-0001"}; !slices.Equal(got, want) {
		t.Errorf("first scan: aliases %v, want %v (every id of both sources, sorted, once)", got, want)
	}
	if got := aliases("secret"); got == nil || len(got) != 0 {
		t.Errorf("secret: aliases %#v, want {}", got)
	}
	scan([]report{{scanner: grype.name, id: "GHSA-aaaa-bbbb-cccc", aliases: []string{"CVE-2026-0001"}, purl: "pkg:golang/x@1.0.0", severity: "high"}})
	if got, want := aliases("dependency"), []string{"CVE-2026-0001", "GHSA-aaaa-bbbb-cccc"}; !slices.Equal(got, want) {
		t.Errorf("rescan: aliases %v, want %v (the current sources' ids)", got, want)
	}
}
