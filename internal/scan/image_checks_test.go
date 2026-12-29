package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/queue"
)

// tarOf returns a tar stream of name → content, in order.
func tarOf(t *testing.T, files ...[2]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range files {
		if err := w.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(f[1]))
	}
	w.Close()
	return b.Bytes()
}

// TestImageSize: the unpacked size and entry count of an image export's layers (plain and gzip tars, summed),
// JSON blobs skipped; over either cap → image_too_large, a zstd or corrupt layer → image_unsupported, both not retried.
func TestImageSize(t *testing.T) {
	plain := tarOf(t, [2]string{"etc/a", "0123456789"}, [2]string{"etc/b", "0123456789"})
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(tarOf(t, [2]string{"bin/x", strings.Repeat("x", 100)}, [2]string{"bin/y", ""}, [2]string{"bin/z", ""}))
	zw.Close()
	export := func(extra ...[2]string) string {
		p := filepath.Join(t.TempDir(), "image.tar")
		os.WriteFile(p, tarOf(t, append([][2]string{{"index.json", `{"manifests":[]}`}, {"manifest.json", `[{"Layers":["blobs/sha256/a"]}]`},
			{"blobs/sha256/a", string(plain)}, {"blobs/sha256/b", gz.String()}, {"blobs/sha256/c", `{"config":{}}`}}, extra...)...), 0o600)
		return p
	}
	ok := export()
	if err := imageSize(ok, 120, 5); err != nil { // 2×10 + 100 bytes, 5 entries: exactly at both caps
		t.Errorf("at the caps: %v", err)
	}
	class := func(err error) string {
		if !errors.Is(err, queue.ErrNoRetry) {
			return fmt.Sprintf("retryable %v", err)
		}
		return errClass(context.Background(), err)
	}
	for name, c := range map[string]struct {
		file           string
		maxBytes, maxN int64
		want           string
	}{
		"bytes":   {ok, 119, 5, "image_too_large"},
		"files":   {ok, 1 << 30, 4, "image_too_large"},
		"zstd":    {export([2]string{"blobs/sha256/d", "\x28\xb5\x2f\xfd rest"}), 1 << 30, 100, "image_unsupported"},
		"corrupt": {export([2]string{"blobs/sha256/e", "\x1f\x8b\x08\x00 not gzip"}), 1 << 30, 100, "image_unsupported"},
	} {
		if got := class(imageSize(c.file, c.maxBytes, c.maxN)); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// TestVerdict: a finding merged across Go modules is reachable if any module calls it, unknown if any module
// has no verdict and none calls it, and not reachable only if every module says so.
func TestVerdict(t *testing.T) {
	k := "gopkg.in/yaml.v2\x00CVE-2019-11254"
	byMod := map[string]map[string]bool{"a-uncalled": {k: false}, "b-called": {k: true}, "c-uncalled": {k: false}, "d-other": {}}
	str := func(b *bool) string {
		if b == nil {
			return "null"
		}
		return fmt.Sprint(*b)
	}
	for files, want := range map[string]string{
		"a-uncalled/go.mod b-called/go.mod": "true", "b-called/go.mod a-uncalled/go.mod": "true",
		"a-uncalled/go.mod c-uncalled/go.mod": "false", "a-uncalled/go.mod nodeps/go.mod": "null",
		"a-uncalled/go.mod d-other/go.mod": "null", "nodeps/go.mod b-called/go.mod": "true", "a-uncalled/go.sum": "null", "": "null",
	} {
		f := depFinding{purl: "pkg:golang/gopkg.in/yaml.v2@v2.2.7", ids: []string{"GHSA-wxc4-f4m6-wwqv", "CVE-2019-11254"}, files: strings.Fields(files)}
		if got := str(verdict(byMod, f)); got != want {
			t.Errorf("%q: %s, want %s", files, got, want)
		}
	}
	// merge keeps every location of its reports: one Grype match with two go.mod locations + OSV without a file
	got := merge([]report{{scanner: "grype", id: "GHSA-wxc4-f4m6-wwqv", aliases: []string{"CVE-2019-11254"}, purl: "pkg:golang/gopkg.in/yaml.v2@v2.2.7",
		file: "b-called/go.mod", files: []string{"b-called/go.mod", "a-uncalled/go.mod"}},
		{scanner: "osv-scanner", id: "GO-2020-0036", aliases: []string{"CVE-2019-11254"}, purl: "pkg:golang/gopkg.in/yaml.v2@v2.2.7"}})
	if len(got) != 1 || fmt.Sprint(got[0].files) != "[a-uncalled/go.mod b-called/go.mod]" || got[0].file != "b-called/go.mod" {
		t.Errorf("merge: %+v", got)
	}
}

// TestBundledMalware: a malware match on an npm package.json outside node_modules/<its name>/ (npm 6's
// bundled docs) is flagged for a low-confidence note; one installed under its name, from a lockfile, or a plain vuln
// is not.
func TestBundledMalware(t *testing.T) {
	f := func(pkg, title string, ids []string, files ...string) depFinding {
		return depFinding{pkg: pkg, title: title, ids: ids, files: files}
	}
	mal := []string{"MAL-2022-4933", "GHSA-mwpr-cgch-q8vc"}
	for name, c := range map[string]struct {
		f    depFinding
		want bool
	}{
		"npm docs":       {f("pkg:npm/npm-cli-docs", "Malware in npm-cli-docs", mal, "usr/local/lib/node_modules/npm/docs/package.json"), true},
		"ghsa only":      {f("pkg:npm/npm-cli-docs", "Malware in npm-cli-docs", []string{"GHSA-mwpr-cgch-q8vc"}, "usr/lib/node_modules/npm/docs/package.json"), true},
		"malicious code": {f("pkg:npm/npm-cli-docs", "Malicious code in npm-cli-docs (npm)", []string{"GHSA-mwpr-cgch-q8vc"}, "usr/lib/node_modules/npm/docs/package.json"), true},
		"installed":      {f("pkg:npm/npm-cli-docs", "Malware in npm-cli-docs", mal, "app/node_modules/npm-cli-docs/package.json"), false},
		"installed root": {f("pkg:npm/evil", "Malware in evil", mal, "node_modules/evil/package.json"), false},
		"scoped":         {f("pkg:npm/@evil/x", "Malware in @evil/x", mal, "node_modules/@evil/x/package.json"), false},
		"one installed":  {f("pkg:npm/evil", "Malware in evil", mal, "a/docs/package.json", "node_modules/evil/package.json"), false},
		"lockfile":       {f("pkg:npm/evil", "Malware in evil", mal, "package-lock.json"), false},
		"no file":        {f("pkg:npm/evil", "Malware in evil", mal), false},
		"not malware":    {f("pkg:npm/lodash", "Prototype pollution", []string{"CVE-2020-8203"}, "usr/lib/node_modules/npm/docs/package.json"), false},
		"not npm":        {f("pkg:pypi/evil", "Malware in evil", mal, "x/package.json"), false},
		"npm alias":      {f("pkg:npm/evil", "Malware in evil", mal, "node_modules/notevil/package.json"), false},
		"scoped alias":   {f("pkg:npm/evil", "Malware in evil", mal, "srv/node_modules/@a/b/package.json"), false},
		"nested bundle":  {f("pkg:npm/evil", "Malware in evil", mal, "node_modules/@a/b/lib/x/package.json"), true},
	} {
		if got := bundledMalware(c.f); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// TestOSVMalwareCWE: an OSV advisory with CWE-506 is malware even when neither its id nor its title says so, whichever
// scanner reports it first, and its finding is stored with that CWE. Other CWEs and odd shapes of the field are not.
func TestOSVMalwareCWE(t *testing.T) {
	for cwes, want := range map[string]bool{`["CWE-506"]`: true, `["CWE-20","CWE-506"]`: true, `["CWE-79"]`: false, `[]`: false, `null`: false,
		`"CWE-506"`: false, `{"a":1}`: false} {
		var m merger
		m.add(report{scanner: grype.name, id: "GHSA-33qr-m49q-rxfx", purl: "pkg:npm/xrpl@4.2.1", title: "Compromised"})
		if err := parseOSV(strings.NewReader(`{"results":[{"packages":[{"package":{"name":"xrpl","version":"4.2.1","ecosystem":"npm"},
			"vulnerabilities":[{"id":"GHSA-33qr-m49q-rxfx","summary":"Compromised xrpl.js versions","database_specific":{"cwe_ids":`+cwes+`}}]}]}]}`),
			nil, func(r report) { m.add(r) }); err != nil {
			t.Fatalf("%s: %v", cwes, err)
		}
		fs := m.findings()
		if len(fs) != 1 || fs[0].malware != want {
			t.Fatalf("%s: %+v, want malware %v", cwes, fs, want)
		}
		(&Service{}).queueDeps("/a", fs, func(u up) error {
			if slices.Contains(u.cwe, cweMalware) != want {
				t.Errorf("%s: stored cwe %v, want malware %v", cwes, u.cwe, want)
			}
			return nil
		}, nil)
	}
}

// TestReachExample: the gap example is govulncheck's first whole Go error line, without the sandbox's /src/,
// never starting or ending mid-word.
func TestReachExample(t *testing.T) {
	for in, want := range map[string]string{
		"govulncheck exited 1: led by GOPROXY=off\n/src/internal/sarif/sarif.go:12:2: could not import github.com/x/y (module lookup disabled)\n/src/a.go:1:1: z":                 "internal/sarif/sarif.go:12:2: could not import github.com/x/y (module lookup disabled)",
		"govulncheck: loading packages: \nThere are errors with the provided package patterns:\n\n/src/nodeps/main.go:3:8: no required module provides package golang.org/x/text": "nodeps/main.go:3:8: no required module provides package golang.org/x/text",
		"govulncheck exited 1: go: updates to go.mod needed":      "govulncheck exited 1: go: updates to go.mod needed",
		"govulncheck exited 1: tail of\nsecond whole line\nthird": "second whole line",
		"": "govulncheck failed",
	} {
		if got := reachExample(in); got != want {
			t.Errorf("%q:\n got %q\nwant %q", in, got, want)
		}
	}
	long := reachExample("x\n/src/a.go:1:2: " + strings.Repeat("word ", 40))
	if r := []rune(long); len(r) > maxTitle || !strings.HasSuffix(long, "word…") || strings.Contains(long, "/src/") {
		t.Errorf("long: %q", long)
	}
}

// TestCheckGoVulnDB: the Go vuln DB must have a readable db.json modified within goVulnDBMaxAge and at least
// minGoVulnModules modules; an empty one is refused instead of turning every verdict into null.
func TestCheckGoVulnDB(t *testing.T) {
	now := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	mods := "[" + strings.TrimSuffix(strings.Repeat(`{"path":"a","vulns":[]},`, minGoVulnModules), ",") + "]"
	mk := func(dbJSON, modules string) string {
		d := t.TempDir()
		os.MkdirAll(filepath.Join(d, "index"), 0o755)
		if dbJSON != "" {
			os.WriteFile(filepath.Join(d, "index", "db.json"), []byte(dbJSON), 0o644)
		}
		if modules != "" {
			os.WriteFile(filepath.Join(d, "index", "modules.json"), []byte(modules), 0o644)
		}
		return d
	}
	fresh := `{"modified":"2026-10-27T21:16:18Z"}`
	if err := checkGoVulnDB(mk(fresh, mods), now); err != nil {
		t.Errorf("good DB: %v", err)
	}
	for name, d := range map[string]string{
		"missing": t.TempDir(), "no db.json": mk("", mods), "bad db.json": mk("{", mods), "no modules": mk(fresh, ""),
		"empty": mk(fresh, "[]"), "few": mk(fresh, `[{"path":"a"}]`), "not json": mk(fresh, "[{"),
		"stale": mk(`{"modified":"2026-09-01T00:00:00Z"}`, mods), "future": mk(`{"modified":"2026-11-30T00:00:00Z"}`, mods),
	} {
		if err := checkGoVulnDB(d, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestReachWholeScanGap: a reachability gap for every module (no usable Go vuln DB) names the whole tree (.), not a
// go.mod the tree may not have.
func TestReachWholeScanGap(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "svc"), 0o700)
	os.WriteFile(filepath.Join(dir, "svc", "go.mod"), []byte("module example.com/svc\n"), 0o600)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	s := &Service{VulnDB: t.TempDir()}
	_, gaps, err := s.reachability(context.Background(), dir, root, "", func() error { return nil })
	if err != nil || len(gaps) != 1 || gaps[0].File != "." || gaps[0].Reason != reachDBGapReason || gaps[0].Count != 1 {
		t.Errorf("%v: %+v", err, gaps)
	}
}

// TestCleanupBlob: cleanup removes what a dead attempt left in the scan dir (image tarball, Syft's tmp,
// writeFile's .tmp-*, the unpacked layers), and keeps the scan's own files.
func TestCleanupBlob(t *testing.T) {
	s := &Service{BlobDir: t.TempDir()}
	dir := filepath.Join(s.BlobDir, "scans", "7")
	os.MkdirAll(filepath.Join(dir, "tmp", "layer"), 0o700)
	os.MkdirAll(filepath.Join(dir, "layers"), 0o700)
	for _, f := range []string{"image.tar", ".tmp-123", ".tmp-456", "sbom.cdx.json", "tmp/layer/x", "layers/x"} {
		os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600)
	}
	s.cleanup(7)
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != "sbom.cdx.json" {
		t.Errorf("left: %v", ents)
	}
}

// A full disk is not the image's fault: tried again, and never kept as a refused image.
func TestBadImageDiskFull(t *testing.T) {
	for err, want := range map[error]string{syscall.ENOSPC: "sandbox_error", syscall.EIO: "sandbox_error", syscall.ENAMETOOLONG: "image_unsupported"} {
		got := badImage("layer %d: %w", 1, &fs.PathError{Op: "write", Path: "x", Err: err})
		if c := errClass(t.Context(), got); c != want || errors.Is(got, queue.ErrNoRetry) != (want == "image_unsupported") {
			t.Errorf("%v: %s %v", err, c, got)
		}
	}
}
