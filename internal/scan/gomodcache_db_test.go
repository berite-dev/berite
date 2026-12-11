package scan

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// mitText is the MIT license, so Syft can name the license of the module in the fake cache.
const mitText = `MIT License

Copyright (c) 2026 Example

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`

// writeFiles writes path → body under dir.
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for f, body := range files {
		p := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestGoModCacheE2E: a module whose dependency is in BERITE_GO_MODCACHE is fully checked once the setting is on (no
// gosec, govulncheck or license gap, its license read from the cache); a module whose dependency is not in it stays
// a gap in all three, and the gaps' fix says what to do in either state. Needs DATABASE_URL, BERITE_VULNDB_DIR and
// the gosec, govulncheck and Syft images.
func TestGoModCacheE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["gosec"], s.Images["govulncheck"] = os.Getenv("BERITE_GOSEC_IMAGE"), os.Getenv("BERITE_GOVULNCHECK_IMAGE")
	for _, sc := range []*scanner{&gosec, &govulncheck, &syft} {
		needImage(t, cmp.Or(s.Images[sc.name], sc.image))
	}
	// A cache as `go mod download` leaves it: the extracted module plus its .mod and .ziphash, which the go command
	// checks against go.sum (h1 of a lone go.mod: sha256 over "<hex sha256>  go.mod\n").
	gomod := "module example.test/lib\n\ngo 1.22\n"
	sum := sha256.Sum256(fmt.Appendf(nil, "%x  go.mod\n", sha256.Sum256([]byte(gomod))))
	modHash := "h1:" + base64.StdEncoding.EncodeToString(sum[:])
	zip := sha256.Sum256([]byte("example.test/lib v1.0.0"))
	zipHash := "h1:" + base64.StdEncoding.EncodeToString(zip[:])
	cache := filepath.Join(t.TempDir(), "mod")
	writeFiles(t, cache, map[string]string{
		"cache/download/example.test/lib/@v/v1.0.0.mod":     gomod,
		"cache/download/example.test/lib/@v/v1.0.0.ziphash": zipHash,
		"cache/download/example.test/lib/@v/v1.0.0.info":    `{"Version":"v1.0.0"}`,
		"example.test/lib@v1.0.0/go.mod":                    gomod,
		"example.test/lib@v1.0.0/LICENSE":                   mitText,
		"example.test/lib@v1.0.0/lib.go":                    "package lib\n\n// Name returns s.\nfunc Name(s string) string { return s }\n",
	})
	app := filepath.Join(root, "app")
	writeFiles(t, app, map[string]string{
		"go.mod":  "module example.test/app\n\ngo 1.22\n\nrequire example.test/lib v1.0.0\n",
		"go.sum":  "example.test/lib v1.0.0 " + zipHash + "\nexample.test/lib v1.0.0/go.mod " + modHash + "\n",
		"main.go": "package main\n\nimport (\n\t\"fmt\"\n\n\t\"example.test/lib\"\n)\n\nfunc main() { fmt.Println(lib.Name(\"x\")) }\n",
		// a dependency missing from the cache
		"other/go.mod": "module example.test/other\n\ngo 1.22\n\nrequire example.test/gone v1.0.0\n",
		"other/x.go":   "package other\n\nimport \"example.test/gone\"\n\nvar X = gone.X\n",
	})
	// a vendored module: it keeps loading from vendor/ with the cache on
	if err := os.CopyFS(filepath.Join(app, "vend"), os.DirFS("testdata/reach/vend")); err != nil {
		t.Fatal(err)
	}
	gaps := func(sc scanRow) map[string]coverageGap { // check file → gap, Go only
		var all []coverageGap
		json.Unmarshal(sc.CoverageGaps, &all)
		m := map[string]coverageGap{}
		for _, g := range all {
			if g.Ecosystem == "Go" && g.Reason != goVendorGapReason { // vend/vendor is left out of Opengrep on purpose, not a cache gap
				m[g.Check+" "+g.File] = g
			}
		}
		return m
	}
	check := func(name string, got map[string]coverageGap, want map[string]string, fix string) {
		t.Helper()
		for k, reason := range want {
			if g, ok := got[k]; !ok || g.Reason != reason || g.Fix != fix {
				t.Errorf("%s: gap %q = %+v, want reason %q and fix %q", name, k, g, reason, fix)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: gaps %v, want only %v", name, got, want)
		}
	}
	off := runScan(t, ctx, s, app, true)
	check("unset", gaps(off), map[string]string{"code .": gosecTypesGap, "code other": gosecTypesGap,
		"reachability go.mod": reachGapReason, "reachability other/go.mod": reachGapReason,
		"licenses go.mod": noLicenseDataReason, "licenses other/go.mod": noLicenseDataReason, "licenses vend/go.mod": noLicenseDataReason}, goFixSetCache)
	s.GoModCache = cache
	on := runScan(t, ctx, s, app, true)
	check("set", gaps(on), map[string]string{"code other": gosecTypesGap, "reachability other/go.mod": reachGapReason,
		"licenses other/go.mod": goLicenseMissingReason, "licenses vend/go.mod": goLicenseMissingReason}, goFixDownload)
	if off.Status != "done" || on.Status != "done" {
		t.Errorf("status %s, %s", off.Status, on.Status)
	}
}
