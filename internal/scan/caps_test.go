package scan

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"
)

// peakHeap runs f and returns the most live heap it held over the heap before it, sampled after a GC.
func peakHeap(f func()) int64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	base, peak := int64(m.HeapAlloc), int64(0)
	done := make(chan struct{})
	go func() { f(); close(done) }()
	for {
		select {
		case <-done:
			return max(peak-base, 0)
		default:
			runtime.GC()
			runtime.ReadMemStats(&m)
			peak = max(peak, int64(m.HeapAlloc))
		}
	}
}

// ownPackages keeps only the local names Grant reported: 5,000 workspace keys in a lockfile under a long path
// added 5,000 path-prefixed keys for one reported package.
func TestOwnPackagesReported(t *testing.T) {
	dir := t.TempDir()
	deep := strings.Repeat("d", 200) + "/" + strings.Repeat("e", 200)
	if err := os.MkdirAll(filepath.Join(dir, deep), 0o700); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString(`{"name":"proj","lockfileVersion":3,"packages":{"":{"name":"proj"}`)
	for i := range 5000 {
		fmt.Fprintf(&b, `,"w%d":{}`, i)
	}
	b.WriteString(`,"node_modules/left-pad":{"version":"1.3.0"}}}`)
	lock := deep + "/package-lock.json"
	if err := os.WriteFile(filepath.Join(dir, lock), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	own := ownPackages(root, []licReport{{typ: "npm", name: "left-pad", version: "1.3.0", file: lock}, {typ: "npm", name: "proj", file: lock},
		{typ: "npm", name: "w7", file: lock}})
	if len(own) != 2 || !own[lock+"\x00proj"] || !own[lock+"\x00w7"] {
		t.Errorf("own has %d keys, want proj and w7 only", len(own))
	}
}

// heldGrant: one package listed at 100 locations with 100 licences is 10,000 reports from a few KB of Grant's output;
// past maxGrantHeld none are kept and the caller makes Grant blind. Under it the reports are parseGrant's.
func TestHeldGrant(t *testing.T) {
	f, err := os.ReadFile("testdata/grant-list.json")
	if err != nil {
		t.Fatal(err)
	}
	var want []licReport
	if err := parseGrant(bytes.NewReader(f), func(l licReport) { want = append(want, l) }); err != nil {
		t.Fatal(err)
	}
	got, over, err := heldGrant(bytes.NewReader(f))
	if err != nil || over || len(got) != len(want) || len(got) == 0 {
		t.Fatalf("testdata: %d reports, over %t, %v; want %d", len(got), over, err, len(want))
	}
	locs, lics := make([]string, 100), make([]map[string]string, 100)
	for i := range locs {
		locs[i], lics[i] = fmt.Sprintf("/l%d/package-lock.json", i), map[string]string{"id": fmt.Sprintf("LicenseRef-%d", i)}
	}
	pkg, _ := json.Marshal(map[string]any{"name": "p", "type": "npm", "version": "1.0.0", "licenses": lics, "locations": locs})
	out := `{"run":{"targets":[{"evaluation":{"findings":{"packages":[` + string(pkg) + `]}}}]}}`
	defer func(n int) { maxGrantHeld = n }(maxGrantHeld)
	maxGrantHeld = 1 << 20
	if reps, over, err := heldGrant(strings.NewReader(out)); err != nil || !over || reps != nil {
		t.Errorf("%d bytes of output: %d reports kept, over %t, %v", len(out), len(reps), over, err)
	}
}

// syftComp is a Syft-shaped CycloneDX component of package name at location path.
func syftComp(name, path string) string {
	return fmt.Sprintf(`{"type":"library","name":%q,"version":"1.0.0","purl":"pkg:npm/%s@1.0.0","properties":[`+
		`{"name":"syft:package:type","value":"npm"},{"name":"syft:location:0:path","value":%q}]}`, name, name, path)
}

// osvSBOM keeps one copy of a location shared by many components (each kept its own: ~1 KB per component at a deep
// path), refuses one component over jsonCaps' value cap, and fails past maxSBOMHeld, counting Syft's components
// only (an import's copy has no properties).
func TestOsvSBOMHeld(t *testing.T) {
	deep := "/" + strings.Repeat("d/", 500) + "package-lock.json"
	comps := make([]string, 2000)
	for i := range comps {
		comps[i] = syftComp(fmt.Sprintf("p%d", i), deep)
	}
	_, locs, _, err := osvSBOM(strings.NewReader(`{"components":[`+strings.Join(comps, ",")+`]}`), io.Discard)
	if err != nil || len(locs) != 2000 {
		t.Fatalf("%d purls, %v", len(locs), err)
	}
	first := unsafe.StringData(locs["pkg:npm/p0@1.0.0"][0])
	for p, fs := range locs {
		if unsafe.StringData(fs[0]) != first {
			t.Fatalf("%s holds its own copy of the location", p)
		}
	}
	props := make([]string, 5) // each string under jsonCaps' 1 MB, the component over its 4 MB
	for i := range props {
		props[i] = fmt.Sprintf(`{"name":"syft:location:%d:path","value":"/%s"}`, i, strings.Repeat("x", 900<<10))
	}
	big := `{"components":[{"name":"big","purl":"pkg:npm/big@1","properties":[` + strings.Join(props, ",") + `]}]}`
	var oc *overCap
	if _, _, _, err := osvSBOM(strings.NewReader(big), io.Discard); !errors.As(err, &oc) || !strings.Contains(oc.what, "value over") {
		t.Errorf("a 4.5 MB component: %v, want an over-cap error", err)
	}
	defer func(n int) { maxSBOMHeld = n }(maxSBOMHeld)
	maxSBOMHeld = 100 << 10
	if _, _, _, err := osvSBOM(strings.NewReader(`{"components":[`+strings.Join(comps[:100], ",")+`]}`), io.Discard); err != nil {
		t.Errorf("100 components: %v", err)
	}
	if _, _, _, err := osvSBOM(strings.NewReader(`{"components":[`+strings.Join(comps, ",")+`]}`), io.Discard); !errors.Is(err, errSBOMHeld) {
		t.Errorf("2,000 components past the cap: %v", err)
	}
	plain := make([]string, 5000) // as writeCDX re-encodes an import
	for i := range plain {
		plain[i] = fmt.Sprintf(`{"type":"library","name":"p%d","version":"1.0.0","purl":"pkg:npm/p%d@1.0.0"}`, i, i)
	}
	if _, _, _, err := osvSBOM(strings.NewReader(`{"components":[`+strings.Join(plain, ",")+`]}`), io.Discard); err != nil {
		t.Errorf("an import's 5,000 components: %v", err)
	}
}

// The inline-ignore check of an image config's history holds a few times the config, not 11-14x: a 2 MB created_by of
// " trivy:" tokens built a match list of ~11x it, and a history of 3-byte {} entries a string header or two per entry.
// Now one giant string holds about 4x, 5x with -race (the decoder's copy, the string, the joined text), many entries
// about 1x.
// Matching in chunks finds what one match over the whole text finds.
func TestImageHistoryHeld(t *testing.T) {
	for name, cfg := range map[string]string{
		"tokens":  `{"history":[{"created_by":"RUN x` + strings.Repeat(" trivy:", 2<<20/7) + `"}]}`,
		"entries": `{"history":[{"created_by":"RUN x #trivy:ignore:a"}` + strings.Repeat(",{}", 2<<20/3) + `]}`,
		"spaces":  `{"history":[{"created_by":"RUN x` + strings.Repeat("\u00a0trivy:", 2<<20/8) + `"}]}`, // Trivy trims Unicode spaces too
	} {
		var g coverageGap
		held := peakHeap(func() { g = ignoreGap(imageConfig, imageHistory(strings.NewReader(cfg))) })
		want := strings.Count(cfg, "trivy:")
		t.Logf("%s: %d bytes of config, held %.1f MiB", name, len(cfg), float64(held)/(1<<20))
		if g.Count != want || held > 10*int64(len(cfg)) { // old code: 14x and 18x; new: about 5x under -race, 1x without
			t.Errorf("%s: count %d (want %d), held %d bytes for %d of config", name, g.Count, want, held, len(cfg))
		}
	}
	if got := imageHistory(strings.NewReader(`{"history":[{"created_by":"a"},{"created_by":5},{},{"created_by":"b"}]}`)); string(got) != "a\n\n\nb\n" {
		t.Errorf("history %q", got)
	}
	for _, s := range []string{ // a chunk boundary must not change what matches
		strings.Repeat("y", 70<<10) + " trivy:a" + strings.Repeat(" #trivy:b", 9000) + "\n//tfsec:c",
		strings.Repeat("y", 70<<10) + "\u00a0trivy:a" + strings.Repeat("\u3000#trivy:b", 9000),
		strings.Repeat("y", 65530) + "trivy:" + strings.Repeat("a", 100) + "trivy:z " + strings.Repeat("q", 70<<10) + "\ttrivy:d",
		"trivy:" + strings.Repeat("a", 100) + "trivy:z",
	} {
		if got, want := ignoreGap("f", []byte(s)).Count, len(trivyIgnore.FindAllIndex([]byte(s), -1)); got != want {
			t.Errorf("chunked count %d, whole %d", got, want)
		}
	}
}

// imageSize counts the declared sizes down from the cap: two header-only entries declaring 1 and 2^63-1 bytes
// wrapped the sum negative and let the image through.
func TestImageSizeWrap(t *testing.T) {
	var layer bytes.Buffer
	w := tar.NewWriter(&layer)
	for i, size := range []int64{1, math.MaxInt64} {
		if err := w.WriteHeader(&tar.Header{Name: fmt.Sprintf("d%d/", i), Typeflag: tar.TypeDir, Mode: 0o755, Size: size, Format: tar.FormatPAX}); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	p := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(p, tarOf(t, [2]string{"blobs/sha256/a", layer.String()}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := imageSize(p, 1<<20, 100); errClass(context.Background(), err) != "image_too_large" {
		t.Errorf("declared 2^63 bytes: %v", err)
	}
}

// A vers range is capped (one of 1 MB parsed into ~60 MB per matching finding) and counted in what a document stores.
func TestVEXRangeCap(t *testing.T) {
	doc := func(rng string) string {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:r","vulnerabilities":[{"id":"CVE-1",` +
			`"analysis":{"state":"not_affected"},"affects":[{"ref":"pkg:npm/x","versions":[{"range":"` + rng + `"}]}]}]}`
	}
	ok := "vers:npm/" + strings.Repeat("<1|", (maxVEXRange-11)/3) + "<1"
	if d := mustVEX(t, doc(ok)); len(d.Statements) != 1 || d.stored < len(ok) {
		t.Errorf("%d-byte range: %d statements, %d bytes stored", len(ok), len(d.Statements), d.stored)
	}
	long := "vers:npm/" + strings.Repeat("<1|", maxVEXRange/3) + "<1"
	if d := mustVEX(t, doc(long)); len(d.Statements) != 0 || d.Unmatched != 1 {
		t.Errorf("%d-byte range: %d statements, %d unmatched", len(long), len(d.Statements), d.Unmatched)
	}
}

// dastReps: the reports of all of a scan's runs share one byte budget; 300 reports of 64 KB (each run under its
// own 16 MB stdout cap) were all kept.
func TestDASTRepsHeld(t *testing.T) {
	var d dastReps
	for range 300 {
		d.add(dastReport{scanner: "zap", url: "http://app/", evidence: strings.Repeat("e", 64<<10)})
	}
	var ce *classErr
	if err := d.err(); !errors.As(err, &ce) || ce.class != "scanner_failed" || len(d.list) > 260 {
		t.Errorf("19 MB of reports: %v, %d kept", err, len(d.list))
	}
	d = dastReps{}
	for range maxDASTReports {
		d.add(dastReport{scanner: "nuclei", url: "http://app/x"})
	}
	if err := d.err(); err != nil || len(d.list) != maxDASTReports {
		t.Errorf("at the count cap: %v, %d", err, len(d.list))
	}
	if d.add(dastReport{}); d.err() == nil {
		t.Error("one report over the count cap passed")
	}
}
