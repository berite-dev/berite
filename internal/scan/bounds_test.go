package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// trivyReport is a Trivy config report with one Result per target, each with n failed checks of message msg(i).
func trivyReport(targets []string, n int, msg func(int) string) string {
	type mc struct {
		ID, Title, Message, Status string
		References                 []string
	}
	var res []any
	for _, tg := range targets {
		var ms []mc
		for i := range n {
			ms = append(ms, mc{"DS-0013", "'RUN cd ...' to change directory", msg(i), "FAIL", []string{"https://avd.example/ds-0013/" + strings.Repeat("r", 2100)}})
		}
		res = append(res, map[string]any{"Target": trivyRepo + "/" + tg, "MisconfSummary": map[string]int{"Failures": n}, "Misconfigurations": ms})
	}
	b, _ := json.Marshal(map[string]any{"SchemaVersion": 2, "Results": res})
	return string(b)
}

// TestTrivyCaps: Trivy's report is read one check at a time, under a byte cap, a failed-check cap and jsonCaps' 4 MB
// per check; over any cap parseTrivy returns an *overCap. One file with thousands of checks (a big manifest) passes.
func TestTrivyCaps(t *testing.T) {
	big := trivyReport([]string{"k8s.yaml"}, 2000, func(i int) string { return fmt.Sprintf("check %d", i) })
	n := 0
	if checks, err := parseTrivy(strings.NewReader(big), func(iacReport) { n++ }, nil); err != nil || n != 2000 || checks != 2000 {
		t.Fatalf("one 4 MB+ Result: %d reports, %d checks, %v", n, checks, err)
	}
	// streamed: the first check is reported before its Result ends
	cut := `{"Results":[{"Target":"repo/Dockerfile","Misconfigurations":[{"ID":"ds-0013","Message":"m","Status":"FAIL"},{"ID":"ds-0`
	var got []iacReport
	if _, err := parseTrivy(strings.NewReader(cut), func(r iacReport) { got = append(got, r) }, nil); err == nil || len(got) != 1 || got[0].file != "Dockerfile" || got[0].ruleID != "DS-0013" {
		t.Errorf("cut report: %+v, %v", got, err)
	}
	var oc *overCap
	huge := trivyReport([]string{"main.tf"}, 1, func(int) string { return "m" })
	huge = strings.Replace(huge, `"References":[`, `"References":[`+strings.Repeat(`"`+strings.Repeat("r", 800<<10)+`",`, 6), 1)
	if _, err := parseTrivy(strings.NewReader(huge), func(iacReport) {}, nil); !errors.As(err, &oc) {
		t.Errorf("one check of 4.8 MB: %v", err)
	}
	defer func(o int64, r int) { maxTrivyOutput, maxTrivyReports = o, r }(maxTrivyOutput, maxTrivyReports)
	maxTrivyOutput = 1 << 20
	if _, err := parseTrivy(strings.NewReader(big), func(iacReport) {}, nil); !errors.As(err, &oc) || oc.what != "report was over 1 MB" {
		t.Errorf("report over 1 MB: %v", err)
	}
	maxTrivyOutput, maxTrivyReports = 32<<20, 10
	if _, err := parseTrivy(strings.NewReader(trivyReport([]string{"a.tf", "b.tf"}, 6, func(i int) string { return fmt.Sprint(i) })),
		func(iacReport) {}, nil); !errors.As(err, &oc) || oc.what != "report had over 10 findings" {
		t.Errorf("12 failed checks: %v", err)
	}
}

// heapCtx samples the live heap every 50th Err call: trivyIgnoreGaps calls it once per walk entry.
type heapCtx struct {
	context.Context
	n    int
	peak uint64
}

func (c *heapCtx) Err() error {
	if c.n++; c.n%50 == 0 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		c.peak = max(c.peak, m.HeapAlloc)
	}
	return nil
}

// TestTrivyIgnoreGapsHeld: 2,000 files with an inline ignore comment under ~3.8 KB paths hold no per-file gap past
// capGaps' budget during the walk (all of them took ~8 MiB over a tree without the comment), and every one is still
// counted in the "." gap.
func TestTrivyIgnoreGapsHeld(t *testing.T) {
	const files = 2000
	walk := func(body string) ([]coverageGap, int64) {
		root, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		deep := strings.TrimSuffix(strings.Repeat(strings.Repeat("d", 240)+"/", 15), "/")
		if err := root.MkdirAll(deep, 0o700); err != nil {
			t.Fatal(err)
		}
		for i := range files {
			if err := root.WriteFile(path.Join(deep, fmt.Sprintf("%06d-%s.tpl", i, strings.Repeat("x", 230))), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		ctx := &heapCtx{Context: context.Background(), n: 49}
		ctx.Err()
		base := ctx.peak
		gaps, err := trivyIgnoreGaps(ctx, root)
		if err != nil {
			t.Fatal(err)
		}
		return gaps, int64(ctx.peak) - int64(base)
	}
	_, control := walk("# a plain comment\n")
	gaps, held := walk("#trivy:ignore:aws-0086\n")
	sum, folds := 0, 0
	for _, g := range gaps {
		sum += g.Count
		if g.File == "." {
			folds++
			if want := fmt.Sprintf(moreGapsReason, files-len(gaps)+1); g.Reason != want {
				t.Errorf("fold reason %q, want %q", g.Reason, want)
			}
		}
	}
	t.Logf("%d gaps, walk held %+.2f MiB over the control", len(gaps), float64(held-control)/(1<<20))
	if sum != files || folds != 1 || held-control > 1<<20 {
		t.Errorf("%d gaps, count %d, %d folds, %d bytes held in the walk", len(gaps), sum, folds, held-control)
	}
}

// TestMergeIaCDescCap: a Dockerfile with 1,000 distinct RUN-line messages gives one finding whose description keeps
// the first messages up to maxIaCDesc and counts the rest.
func TestMergeIaCDescCap(t *testing.T) {
	var reps []iacReport
	for i := range 1000 {
		reps = append(reps, iacReport{ruleID: "DS-0013", title: "t", file: "Dockerfile", message: fmt.Sprintf("RUN cd /d%04d %s", i, strings.Repeat("x", 3900))})
	}
	m := mergeIaC(reps)
	if len(m) != 1 || len(m[0].message) > maxIaCDesc+100 || !strings.HasPrefix(m[0].message, "RUN cd /d0000 ") ||
		!strings.HasSuffix(m[0].message, "\nand 996 more messages like these") {
		t.Errorf("%d findings, description of %d bytes ending %q", len(m), len(m[0].message), m[0].message[max(0, len(m[0].message)-60):])
	}
}

// TestUntarEntryCap: zero-byte entries cost no bytes, so the entry count has its own cap.
func TestUntarEntryCap(t *testing.T) {
	archive := func(n int) string {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for i := range n {
			tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("pad/%d", i), Typeflag: tar.TypeReg, Mode: 0o600})
		}
		tw.Close()
		gz.Close()
		p := filepath.Join(t.TempDir(), "b.tar.gz")
		os.WriteFile(p, buf.Bytes(), 0o600)
		return p
	}
	defer func(n int) { maxBundleEntries = n }(maxBundleEntries)
	maxBundleEntries = 5
	if err := untar(archive(5), t.TempDir(), maxChecks); err != nil {
		t.Errorf("5 entries: %v", err)
	}
	if err := untar(archive(6), t.TempDir(), maxChecks); err == nil || err.Error() != "bundle over 5 entries" {
		t.Errorf("6 entries: %v", err)
	}
}

// TestCryptoExportCap: an export that grows past maxCryptoOutput is dropped with a crypto gap; the findings stay.
func TestCryptoExportCap(t *testing.T) {
	doc, err := parseCrypto(bytes.NewReader(goldenCrypto(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer func(n int64) { maxCryptoOutput = n }(maxCryptoOutput)
	maxCryptoOutput = 100
	r, err := (&Service{}).cryptoResult("fx:1", doc, nil, nil, false, goldenNow)
	if err != nil || r.comps != nil || len(r.ups) == 0 || len(r.gaps) != 1 || !strings.Contains(r.gaps[0].Reason, "not in the SBOM export") || len(r.open) != 0 {
		t.Errorf("%v: %d export bytes, %d findings, gaps %+v, open %v", err, len(r.comps), len(r.ups), r.gaps, r.open)
	}
}

// TestSASTTargetsCap: past maxTargetBytes of listed names sastTargets lists nothing and says so (Opengrep then skips
// the scan); Bandit and gosec still see the tree.
func TestSASTTargetsCap(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "app.py"), nil, 0o600)
	for i := range 100 {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("%03d-%s.rake", i, strings.Repeat("r", 60))), nil, 0o600)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, _, _, unparsed, _, _, _, over := sastTargets(root); over || len(unparsed) != 100 {
		t.Errorf("under the cap: %d listed, over %v", len(unparsed), over)
	}
	defer func(n int) { maxTargetBytes = n }(maxTargetBytes)
	maxTargetBytes = 4 << 10
	if py, _, _, unparsed, invalid, skip, scripts, over := sastTargets(root); !over || !py || unparsed != nil || invalid != nil || skip != nil || scripts != nil {
		t.Errorf("over the cap: over %v, py %v, %d %d %d %d listed", over, py, len(unparsed), len(invalid), len(skip), len(scripts))
	}
}

// TestCheckGoVulnDBIndexCap: a fresh {"modified": …} padded past 64 KiB is refused, and the read stays bounded.
func TestCheckGoVulnDBIndexCap(t *testing.T) {
	now := time.Now()
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "index"), 0o755)
	mods := "[" + strings.TrimSuffix(strings.Repeat(`{"path":"a"},`, minGoVulnModules), ",") + "]"
	os.WriteFile(filepath.Join(d, "index", "modules.json"), []byte(mods), 0o644)
	fresh := fmt.Sprintf(`{"modified":%q}`, now.UTC().Format(time.RFC3339))
	os.WriteFile(filepath.Join(d, "index", "db.json"), []byte(fresh), 0o644)
	if err := checkGoVulnDB(d, now); err != nil {
		t.Fatalf("good DB: %v", err)
	}
	os.WriteFile(filepath.Join(d, "index", "db.json"), []byte(fresh+strings.Repeat(" ", 8<<20)), 0o644)
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	before := m.TotalAlloc
	err := checkGoVulnDB(d, now)
	runtime.ReadMemStats(&m)
	if err == nil || m.TotalAlloc-before > 1<<20 {
		t.Errorf("8 MiB db.json: %v, %d bytes allocated", err, m.TotalAlloc-before)
	}
}
