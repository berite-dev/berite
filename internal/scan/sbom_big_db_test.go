package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestSBOMScanBig: the worker matches a ~45 MiB SBOM at every import cap (names and versions 8 MiB in total, 2 KiB
// purls, licences 4 MiB and 100,000 in total, every other component without one: a low finding each) under the
// worker's GOMEMLIMIT of 48 MiB, with its live heap growing at most 32 MiB. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker
// and the scanner images.
func TestSBOMScanBig(t *testing.T) {
	root := t.TempDir()
	s, _ := e2eService(t, root) // each scan gets its own deadline below
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(48 << 20))
	tag := "bbig-" + randHex(4)
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset LIKE $1", "sbom://"+tag+"%")
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1)", "sbom://"+tag+"%")
		s.Pool.Exec(c, "DELETE FROM scan WHERE path LIKE $1", "sbom://"+tag+"%")
	})
	pad := strings.Repeat("b", 1900)
	prof := os.Getenv("BERITE_TEST_HEAP_PROFILE") // a path: the heap profile at each new peak, per variant
	for _, v := range []struct {
		name string
		comp func(n int) string // "" = the SBOM is complete
	}{
		{"names", func(n int) string { // 16,000 × 512 bytes of name and version
			if n >= 16_000 {
				return ""
			}
			lic := ""
			if n%2 == 0 {
				lic = `{"license":{"id":"MIT"}}`
			}
			return fmt.Sprintf(`{"name":"n%06d%s","version":"%s","purl":"pkg:npm/p%06d%s@1","licenses":[%s]}`, n, strings.Repeat("a", 250),
				strings.Repeat("v", 255), n, pad, lic)
		}},
		{"licences", func(n int) string { // 240 × 32 licences of 490 characters, then 10 short ones on every other one, to 100,000
			if n >= 21_000 {
				return ""
			}
			var ls []string
			for i := range 32 {
				if n < 240 {
					ls = append(ls, `{"license":{"name":"`+strconv.Itoa(i)+strings.Repeat("x", 490)+`"}}`)
				} else if n%2 == 0 && i < 10 && (n-240)/2*10+i < 100_000-240*32 {
					ls = append(ls, `{"license":{"name":"L`+strconv.Itoa(i)+`"}}`)
				}
			}
			return fmt.Sprintf(`{"name":"p%06d","version":"1","purl":"pkg:npm/p%06d%s@1","licenses":[%s]}`, n, n, pad, strings.Join(ls, ","))
		}},
	} {
		t.Run(v.name, func(t *testing.T) {
			ctx := jobCtx(t)
			pr, pw := io.Pipe()
			size := 0
			go func() { // written as it is read: the test holds none of it
				pw.Write([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`))
				for n := 0; ; n++ {
					c := v.comp(n)
					if c == "" {
						break
					}
					if n > 0 {
						c = "," + c
					}
					size += len(c)
					pw.Write([]byte(c))
				}
				pw.Write([]byte("]}"))
				pw.Close()
			}()
			r := asAdmin(httptest.NewRequest("POST", "/v1/imports?name="+tag+"-"+v.name, pr))
			r.Header.Set("Content-Type", "application/vnd.cyclonedx+json")
			w := httptest.NewRecorder()
			s.Import(w, r)
			var out struct{ ID, Components int64 }
			if json.Unmarshal(w.Body.Bytes(), &out); w.Code != 202 {
				t.Fatalf("import: %d %s", w.Code, w.Body)
			}
			s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(out.ID, 10)) // run here, not by a worker
			runtime.GC()
			// live heap as of the last GC: under GOMEMLIMIT the heap in use also holds garbage the GC can still take
			sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
			metrics.Read(sample)
			base := sample[0].Value.Uint64()
			var peak, inuse atomic.Uint64
			done := make(chan struct{})
			go func() {
				sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
				var m runtime.MemStats
				for {
					metrics.Read(sample)
					if l := sample[0].Value.Uint64(); l > peak.Load()+2<<20 && prof != "" { // the heap at its new peak
						if f, err := os.Create(prof + "-" + v.name); err == nil {
							pprof.Lookup("heap").WriteTo(f, 0)
							f.Close()
						}
					}
					peak.Store(max(peak.Load(), sample[0].Value.Uint64()))
					runtime.ReadMemStats(&m)
					inuse.Store(max(inuse.Load(), m.HeapInuse))
					select {
					case <-done:
						return
					case <-time.After(5 * time.Millisecond):
					}
				}
			}()
			start := time.Now()
			err := s.RunJob(ctx, []byte(fmt.Sprintf(`{"scan_id":%d}`, out.ID)))
			close(done)
			grew := peak.Load() - min(base, peak.Load())
			var status string
			var findings int
			// Background: the status is shown also after the scan's deadline
			s.Pool.QueryRow(context.Background(), "SELECT status, (SELECT count(*) FROM finding WHERE asset = $2) FROM scan WHERE id = $1", out.ID, "sbom://"+tag+"-"+v.name).Scan(&status, &findings)
			t.Logf("%s: %d MiB, %d components: %s in %s, %d findings; live heap %d MiB before, at most %d MiB more; heap in use at most %d MiB",
				v.name, size>>20, out.Components, status, time.Since(start).Round(time.Millisecond), findings, base>>20, grew>>20, inuse.Load()>>20)
			if err != nil || status != "done" {
				t.Fatalf("scan %d: %s %v", out.ID, status, err)
			}
			if grew > 32<<20 {
				t.Errorf("the worker's live heap grew %d MiB", grew>>20)
			}
		})
	}
}

// TestSBOMScanKernels: 5 versions of an old Debian 11 kernel give Grype ~40,000 matches. The worker held every one
// until the merge and was OOM-killed at 64 MiB (the scan stuck running, retried per lease); now it merges them as they
// come, into ~8,300 findings, and the scan is done. The same 5 under 5 package names can't merge: the scan fails
// scanner_oom at the cap on what the merge holds, with no finding stored. The live heap grows at most 32 MiB under the
// worker's GOMEMLIMIT. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the scanner images.
func TestSBOMScanKernels(t *testing.T) {
	s, _ := e2eService(t, t.TempDir()) // each scan gets its own deadline below
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(48 << 20))
	tag := "bkern-" + randHex(4)
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset LIKE $1", "sbom://"+tag+"%")
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1)", "sbom://"+tag+"%")
		s.Pool.Exec(c, "DELETE FROM import_component WHERE scan_id IN (SELECT id FROM scan WHERE path LIKE $1)", "sbom://"+tag+"%")
		s.Pool.Exec(c, "DELETE FROM scan WHERE path LIKE $1", "sbom://"+tag+"%")
	})
	for _, v := range []struct {
		name string
		comp func(i int, ver string) string
		want string // status/error class
	}{
		{"versions", func(i int, ver string) string {
			return fmt.Sprintf(`{"name":"linux","version":"%s","purl":"pkg:deb/debian/linux@%s?distro=debian-11"}`, ver, ver)
		}, "done/"},
		{"names", func(i int, ver string) string {
			return fmt.Sprintf(`{"name":"linux-image-%d","version":"%s","purl":"pkg:deb/debian/linux-image-%d@%s?upstream=linux&distro=debian-11"}`, i, ver, i, ver)
		}, "failed/scanner_oom"},
	} {
		t.Run(v.name, func(t *testing.T) {
			ctx := jobCtx(t)
			comps := []string{`{"type":"operating-system","name":"debian","version":"11"}`}
			for i, ver := range []string{"5.10.46-4", "5.10.70-1", "5.10.84-1", "5.10.92-1", "5.10.103-1"} {
				comps = append(comps, v.comp(i, ver))
			}
			r := httptest.NewRequest("POST", "/v1/imports?name="+tag+"-"+v.name, strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`+
				strings.Join(comps, ",")+`]}`))
			r.Header.Set("Content-Type", "application/vnd.cyclonedx+json")
			w := httptest.NewRecorder()
			s.Import(w, asAdmin(r))
			var out struct{ ID int64 }
			if json.Unmarshal(w.Body.Bytes(), &out); w.Code != 202 {
				t.Fatalf("import: %d %s", w.Code, w.Body)
			}
			s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(out.ID, 10)) // run here, not by a worker
			runtime.GC()
			sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
			metrics.Read(sample)
			base := sample[0].Value.Uint64()
			var peak atomic.Uint64
			done := make(chan struct{})
			go func() {
				sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
				for {
					metrics.Read(sample)
					peak.Store(max(peak.Load(), sample[0].Value.Uint64()))
					select {
					case <-done:
						return
					case <-time.After(5 * time.Millisecond):
					}
				}
			}()
			start := time.Now()
			err := s.RunJob(ctx, []byte(fmt.Sprintf(`{"scan_id":%d}`, out.ID)))
			close(done)
			grew := peak.Load() - min(base, peak.Load())
			var status, class string
			var raw, findings int
			s.Pool.QueryRow(context.Background(), "SELECT status, coalesce(error, ''), coalesce(raw_findings, 0), (SELECT count(*) FROM finding WHERE asset = $2) FROM scan WHERE id = $1",
				out.ID, "sbom://"+tag+"-"+v.name).Scan(&status, &class, &raw, &findings)
			t.Logf("%s: %s/%s in %s (%v), %d matches, %d findings; live heap %d MiB before, at most %d MiB more", v.name, status, class,
				time.Since(start).Round(time.Second), err, raw, findings, base>>20, grew>>20)
			if status+"/"+class != v.want || v.want == "done/" && (raw < 30_000 || findings < 5_000 || findings > raw/3) || v.want != "done/" && findings != 0 {
				t.Errorf("scan %d: %s/%s, %d matches, %d findings; want %s", out.ID, status, class, raw, findings, v.want)
			}
			if grew > 32<<20 {
				t.Errorf("the worker's live heap grew %d MiB", grew>>20)
			}
		})
	}
}

// TestSBOMScanBatches: an SBOM scan sends its finding upserts in batches of at most 1,000, so the worker never holds
// (and encodes) one batch of every finding. One old Debian kernel package gives Grype over 4,000 matches. Needs
// DATABASE_URL, BERITE_VULNDB_DIR, Docker and the scanner images.
func TestSBOMScanBatches(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	sizes := &batchSizes{}
	cfg.ConnConfig.Tracer = sizes
	if s.Pool, err = pgxpool.NewWithConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Pool.Close) // after the cleanup below, which runs first
	tag := "bbatch-" + randHex(4)
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset = $1", "sbom://"+tag)
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)", "sbom://"+tag)
		s.Pool.Exec(c, "DELETE FROM scan WHERE path = $1", "sbom://"+tag)
	})
	r := httptest.NewRequest("POST", "/v1/imports?name="+tag, strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
		{"type":"operating-system","name":"debian","version":"11"},
		{"name":"linux","version":"5.10.237-1","purl":"pkg:deb/debian/linux@5.10.237-1?distro=debian-11"}]}`))
	r.Header.Set("Content-Type", "application/vnd.cyclonedx+json")
	w := httptest.NewRecorder()
	s.Import(w, asAdmin(r))
	var out struct{ ID int64 }
	if json.Unmarshal(w.Body.Bytes(), &out); w.Code != 202 {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(out.ID, 10)) // run here, not by a worker
	sizes.max.Store(0)
	err = s.RunJob(ctx, []byte(fmt.Sprintf(`{"scan_id":%d}`, out.ID)))
	var status string
	var findings int
	s.Pool.QueryRow(ctx, "SELECT status, (SELECT count(*) FROM finding WHERE asset = $2) FROM scan WHERE id = $1", out.ID, "sbom://"+tag).Scan(&status, &findings)
	t.Logf("scan %d: %s, %d findings, largest batch %d", out.ID, status, findings, sizes.max.Load())
	switch {
	case err != nil || status != "done":
		t.Fatalf("scan %d: %s %v", out.ID, status, err)
	case findings <= 1000:
		t.Fatalf("%d findings: too few to test the batches", findings)
	case sizes.max.Load() > 1000:
		t.Errorf("a batch of %d upserts, want at most 1,000", sizes.max.Load())
	}
}

// batchSizes is a pgx tracer that keeps the length of the largest batch sent.
type batchSizes struct{ max atomic.Int64 }

func (b *batchSizes) TraceBatchStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceBatchStartData) context.Context {
	for n := int64(d.Batch.Len()); ; {
		if m := b.max.Load(); n <= m || b.max.CompareAndSwap(m, n) {
			return ctx
		}
	}
}

func (b *batchSizes) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}
func (b *batchSizes) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData)     {}
func (b *batchSizes) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}
func (b *batchSizes) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData)     {}
