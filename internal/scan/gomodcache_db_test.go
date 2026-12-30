package scan

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/docker"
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

// cachedModule puts the MIT-licensed module name at v1.0.0 into cache as `go mod download` leaves it: the extracted module
// plus its .mod and .ziphash, which the go command checks against go.sum (h1 of a lone go.mod: sha256 over
// "<hex sha256>  go.mod\n"). It returns the module's go.sum lines.
func cachedModule(t *testing.T, cache, name, src string) string {
	t.Helper()
	gomod := "module " + name + "\n\ngo 1.22\n"
	sum := sha256.Sum256(fmt.Appendf(nil, "%x  go.mod\n", sha256.Sum256([]byte(gomod))))
	zip := sha256.Sum256([]byte(name + " v1.0.0"))
	zipHash := "h1:" + base64.StdEncoding.EncodeToString(zip[:])
	writeFiles(t, cache, map[string]string{
		"cache/download/" + name + "/@v/v1.0.0.mod":     gomod,
		"cache/download/" + name + "/@v/v1.0.0.ziphash": zipHash,
		"cache/download/" + name + "/@v/v1.0.0.info":    `{"Version":"v1.0.0"}`,
		name + "@v1.0.0/go.mod":                         gomod,
		name + "@v1.0.0/LICENSE":                        mitText,
		name + "@v1.0.0/lib.go":                         src,
	})
	return name + " v1.0.0 " + zipHash + "\n" + name + " v1.0.0/go.mod h1:" + base64.StdEncoding.EncodeToString(sum[:]) + "\n"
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
	cache := filepath.Join(t.TempDir(), "mod")
	sum := cachedModule(t, cache, "example.test/lib", "package lib\n\n// Name returns s.\nfunc Name(s string) string { return s }\n")
	app := filepath.Join(root, "app")
	writeFiles(t, app, map[string]string{
		"go.mod":  "module example.test/app\n\ngo 1.22\n\nrequire example.test/lib v1.0.0\n",
		"go.sum":  sum,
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

// cannedService is a Service whose scanners print what out returns for their spec ("" = an empty report), with the least
// vulnerability data a scan starts with.
func cannedService(t *testing.T, out func(docker.Spec) string) (*Service, context.Context, string) {
	t.Helper()
	root, vdb := t.TempDir(), t.TempDir()
	s, ctx := dbService(t, root)
	writeFiles(t, vdb, map[string]string{"grype/6/vulnerability.db": "", "updated": time.Now().UTC().Format(time.RFC3339)})
	fakeBundle(t, vdb, minRegoFiles, minRegoFiles)
	s.VulnDB, s.VulnDBMaxAge, s.Images = vdb, time.Hour, nil
	s.Sandbox = funcBox(func(sp docker.Spec) string {
		if sp.Image == betterleaks.image {
			return `{"scan":{"state":"complete"}}`
		}
		return cmp.Or(out(sp), "{}")
	})
	return s, ctx, root
}

// gosecOut is a report and log of gosec 2.31.0 on dir: per package, what its step says ("rule file:line" lines, and in
// gap "own[:<module>,…]" for missing imports of its own or "via" for one in a package it imports, which only the log tells;
// "killed" is that log too, in a run that lost a compiler process at the memory limit).
func gosecOut(sp docker.Spec, dir string, pkgs map[string]map[string]string) string {
	issues, errs := []any{}, map[string]any{}
	var log strings.Builder
	for _, p := range slices.Sorted(maps.Keys(pkgs)) {
		abs := path.Join("/src", p)
		fmt.Fprintf(&log, "[gosec] 2026/12/25 17:34:39 Import directory: %s\n[gosec] 2026/12/25 17:34:39 Checking package: p\n", abs)
		for l := range strings.Lines(pkgs[p]["gosec"]) {
			rule, at, _ := strings.Cut(strings.TrimSpace(l), " ")
			file, line, _ := strings.Cut(at, ":")
			n, _ := strconv.Atoi(line)
			src, _ := os.ReadFile(filepath.Join(dir, p, file))
			issues = append(issues, map[string]any{"severity": "HIGH", "confidence": "HIGH", "rule_id": rule, "details": rule, "file": abs + "/" + file,
				"line": line, "code": line + ": " + strings.Split(string(src), "\n")[n-1] + "\n"})
		}
		gap, mods, _ := strings.Cut(pkgs[p]["gap"], ":")
		if gap == "own" {
			es := []any{}
			for m := range strings.SplitSeq(cmp.Or(mods, "lib"), ",") {
				es = append(es, map[string]any{"line": 3, "column": 8, "error": "could not import example.test/" + m + ` (invalid package name: "")`})
			}
			errs[abs+"/a.go"] = es
		}
		if gap == "killed" && sp.OOMKilled != nil {
			*sp.OOMKilled = true
		}
		if gap != "" {
			log.WriteString("[gosec] 2026/12/25 17:34:39 Error building the SSA representation of the package p: package p has type errors, skipping SSA analysis, no ssa result\n")
		}
	}
	if sp.Stderr != nil {
		io.WriteString(sp.Stderr, log.String())
	}
	b, _ := json.Marshal(map[string]any{"Golang errors": errs, "Issues": issues})
	return string(b)
}

// Earlier gosec findings stay open where the scan can't tell they are fixed because a Go module is missing: gosec then
// skips its SSA checks in the package and in all that import it, and its AST rules miss code that uses the module. An SSA
// check's stay open too where a process of gosec's was killed at the memory limit, which the report doesn't say and a gap
// must.
// All others are fixed as before. Whole scans with canned scanner reports, one folder to scan per case.
func TestUntypedGoKeepsOpen(t *testing.T) {
	const run, lib, open = "package p\n\nfunc F() { exec.Command(os.Args[1]).Run() }\n", "package p\n\nfunc F() {\n\tlib.Do()\n}\n", "package p\n\nfunc F(p string) {\n\tos.Open(p)\n}\n"
	pw := "package p\n\nvar pass" + "word = \"" + randHex(12) + "\"\n"
	type pkg = map[string]string                                            // file → content; "gosec": its findings, "gap": "own", "via" or "killed"
	type tree = map[string]pkg                                              // dir → package
	clean := strings.Replace(open, "	os", "	p = filepath.Clean(p)\n	os", 1) // fixes the finding on another line
	many := func(p pkg) tree {                                              // p in a repository with more Go gaps than a scan stores
		tr := tree{"zz": p}
		for i := range 120 {
			tr[fmt.Sprintf("internal/service%03d", i)] = pkg{"a.go": lib, "gap": "own:lib,otherlib,thirdlib"}
		}
		return tr
	}
	js := pkg{} // more gaps than a scan stores, none of them Go's
	for i := range 300 {
		js[fmt.Sprintf("%0100d.js", i)] = "\xff"
	}
	vendored := pkg{"go.mod": "module example.test/tools\n", "vendor/x/x.go": "package x\n"}
	cases := []struct {
		name  string
		scans []tree // the last one is scanned again if there are only two
		want  string // the finding's status after the second and the third scan
	}{
		{"SSA check, module missing", []tree{{"p": {"a.go": run, "gosec": "G702 a.go:3"}}, {"p": {"a.go": run, "gap": "own"}}}, "open open"},
		{"SSA check, module back and code fixed", []tree{{"p": {"a.go": run, "gosec": "G702 a.go:3"}}, {"p": {"a.go": run, "gap": "own"}}, {"p": {"a.go": lib}}}, "open fixed"},
		{"SSA check, code changed unseen", []tree{{"p": {"a.go": run, "gosec": "G702 a.go:3"}}, {"p": {"a.go": strings.Replace(run, "F()", "G()", 1), "gap": "own"}}}, "open open"},
		{"SSA check, module missing in an imported package", []tree{{"p": {"a.go": run, "gosec": "G702 a.go:3"}, "q": {"a.go": lib}},
			{"p": {"a.go": run, "gap": "via"}, "q": {"a.go": lib, "gap": "own"}}}, "open open"},
		{"SSA check in the root package", []tree{{".": {"a.go": run, "gosec": "G702 a.go:3"}}, {".": {"a.go": run, "gap": "own"}}}, "open open"},
		{"SSA check, file deleted", []tree{{"p": {"a.go": lib, "b.go": run, "gosec": "G702 b.go:3"}}, {"p": {"a.go": lib, "gap": "own"}}}, "fixed fixed"},
		{"SSA check, package deleted", []tree{{"p": {"a.go": run, "gosec": "G702 a.go:3"}, "q": {"a.go": lib}}, {"q": {"a.go": lib, "gap": "own"}}}, "fixed fixed"},
		{"SSA check, package moved and fixed", []tree{{"p": {"a.go": run, "gosec": "G702 a.go:3"}}, {"q": {"a.go": lib, "gap": "own"}}}, "fixed fixed"},
		{"SSA check, only the parent folder's package has the gap", []tree{{"p": {"a.go": lib}, "p/sub": {"a.go": run, "gosec": "G702 a.go:3"}},
			{"p": {"a.go": lib, "gap": "own"}, "p/sub": {"a.go": lib}}}, "fixed fixed"},
		{"AST rule, code removed as the module goes", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4"}}, {"p": {"a.go": lib, "gap": "own"}}}, "fixed fixed"},
		{"AST rule, seen without the module, then removed", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4"}}, {"p": {"a.go": open, "gosec": "G304 a.go:4", "gap": "own"}},
			{"p": {"a.go": lib, "gap": "own"}}}, "open fixed"},
		{"AST rule, credential removed", []tree{{"p": {"a.go": pw, "gosec": "G101 a.go:3"}}, {"p": {"a.go": lib, "gap": "own"}}}, "fixed fixed"},
		{"AST rule on the module's own code", []tree{{"p": {"a.go": lib, "gosec": "G104 a.go:4"}}, {"p": {"a.go": lib, "gap": "own"}}}, "open open"},
		{"AST rule on the module's own code, moved down, then removed", []tree{{"p": {"a.go": lib, "gosec": "G104 a.go:4"}},
			{"p": {"a.go": "package p\n\n// F does.\nfunc F() {\n\tif ok {\n\t\tlib.Do()\n\t}\n}\n", "gap": "own"}}, {"p": {"a.go": strings.Replace(lib, "lib.Do()", "err := lib.Do()", 1), "gap": "own"}}}, "open fixed"},
		{"AST rule on the module's own code, in a package that imports another", []tree{{"p": {"a.go": lib, "gosec": "G104 a.go:4"}, "q": {"a.go": lib}},
			{"p": {"a.go": lib, "gap": "via"}, "q": {"a.go": lib, "gap": "own"}}}, "open open"},
		{"AST rule, always without the module, fixed on another line", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4", "gap": "own"}},
			{"p": {"a.go": clean, "gap": "own"}}}, "fixed fixed"},
		{"AST rule, always without the module of an imported package, fixed on another line", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4", "gap": "via"}, "q": {"a.go": lib, "gap": "own"}},
			{"p": {"a.go": clean, "gap": "via"}, "q": {"a.go": lib, "gap": "own"}}}, "fixed fixed"},
		{"AST rule, the same as a new package without its module comes in", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4", "gap": "via"}, "q": {"a.go": lib, "gap": "own"}},
			{"p": {"a.go": clean, "gap": "via"}, "q": {"a.go": lib, "gap": "own"}, "new": {"a.go": lib, "gap": "own"}}}, "fixed fixed"},
		{"AST rule, the same as the imported package is renamed", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4", "gap": "via"}, "q": {"a.go": lib, "gap": "own"}},
			{"p": {"a.go": clean, "gap": "via"}, "q2": {"a.go": lib, "gap": "own"}}}, "fixed fixed"},
		{"AST rule, always without the module, fixed on another line, more gaps than a scan stores",
			[]tree{many(pkg{"a.go": open, "gosec": "G304 a.go:4", "gap": "own"}), many(pkg{"a.go": clean, "gap": "own"})}, "fixed fixed"},
		{"AST rule, always without the module, fixed on another line as a new file imports the module too", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4", "gap": "own"}},
			{"p": {"a.go": clean, "b.go": lib, "gap": "own:lib,lib"}}}, "fixed fixed"},
		{"AST rule on a module's own code, another was missing before", []tree{{"p": {"a.go": lib, "gosec": "G104 a.go:4", "gap": "own:liba"}},
			{"p": {"a.go": lib, "gap": "own:liba,lib"}}}, "open open"},
		{"AST rule on a module's own code, another was missing before and is back", []tree{{"p": {"a.go": lib, "gosec": "G104 a.go:4", "gap": "own:liba"}},
			{"p": {"a.go": lib, "gap": "own:lib"}}}, "open open"},
		{"AST rule on a module's own code, more were missing before than a gap has examples", []tree{{"p": {"a.go": lib, "gosec": "G104 a.go:4", "gap": "own:a,b,c,d,e"}},
			{"p": {"a.go": lib, "gap": "own:a,b,c,d,e,lib"}}}, "open open"},
		{"AST rule on the module's own code, a vendor folder elsewhere", []tree{{".": {"a.go": lib, "gosec": "G104 a.go:4"}, "tools": vendored},
			{".": {"a.go": lib, "gap": "own"}, "tools": vendored}}, "open open"},
		{"AST rule, module missing in an imported package, a vendor folder elsewhere", []tree{{"p": {"a.go": lib, "gosec": "G104 a.go:4"}, "q": {"a.go": lib}, "tools": vendored},
			{"p": {"a.go": lib, "gap": "via"}, "q": {"a.go": lib, "gap": "own"}, "tools": vendored}}, "open open"},
		{"AST rule on the module's own code, more gaps than a scan stores in other code", []tree{{"p": {"a.go": lib, "gosec": "G104 a.go:4"}, "js": js},
			{"p": {"a.go": lib, "gap": "own"}, "js": js}}, "open open"},
		{"SSA check, out of memory", []tree{{"p": {"a.go": run, "gosec": "G702 a.go:3"}}, {"p": {"a.go": run, "gap": "killed"}}}, "open open"},
		{"SSA check, out of memory, then enough and code fixed", []tree{{".": {"a.go": run, "gosec": "G702 a.go:3"}}, {".": {"a.go": lib, "gap": "killed"}}, {".": {"a.go": lib}}}, "open fixed"},
		{"AST rule, fixed on another line while out of memory, then enough", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4"}}, {"p": {"a.go": clean, "gap": "killed"}},
			{"p": {"a.go": clean}}}, "fixed fixed"},
		{"AST rule, out of memory in every scan, fixed on another line", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4", "gap": "killed"}},
			{"p": {"a.go": clean, "gap": "killed"}}}, "fixed fixed"},
		{"AST rule, code removed while out of memory", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4"}}, {"p": {"a.go": lib, "gap": "killed"}}}, "fixed fixed"},
		{"AST rule, out of memory once, always without the module of an imported package, fixed on another line", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4", "gap": "via"}, "q": {"a.go": lib, "gap": "own"}},
			{"p": {"a.go": clean, "gap": "killed"}, "q": {"a.go": lib, "gap": "own"}}, {"p": {"a.go": clean, "gap": "via"}, "q": {"a.go": lib, "gap": "own"}}}, "fixed fixed"},
		{"AST rule, always without its own module, fixed on another line as another package runs out of memory", []tree{{"p": {"a.go": open, "gosec": "G304 a.go:4", "gap": "own"}, "q": {"a.go": lib}},
			{"p": {"a.go": clean, "gap": "own"}, "q": {"a.go": lib, "gap": "killed"}}}, "fixed fixed"},
		{"AST rule on a module's own code, seen while out of memory, then the module is missing in an imported package", []tree{{"p": {"a.go": lib, "gosec": "G104 a.go:4", "gap": "killed"}, "q": {"a.go": lib}},
			{"p": {"a.go": lib, "gap": "via"}, "q": {"a.go": lib, "gap": "own"}}}, "open open"},
		{"AST rule, out of memory, more Go gaps than a scan stores before", []tree{many(pkg{"a.go": open, "gosec": "G304 a.go:4", "gap": "via"}),
			{"zz": {"a.go": clean, "gap": "killed"}}}, "fixed fixed"},
		// the known limits of sameGaps: these two are fixed too early
		{"limit: AST rule, module missing in an imported package, another package had a gap before", []tree{{"p": {"a.go": lib, "gosec": "G104 a.go:4"}, "q": {"a.go": lib}, "r": {"a.go": lib, "gap": "own"}},
			{"p": {"a.go": lib, "gap": "via"}, "q": {"a.go": lib, "gap": "own"}, "r": {"a.go": lib, "gap": "own"}}}, "fixed fixed"},
		{"limit: AST rule on the module's own code, more Go gaps than a scan stores before",
			[]tree{many(pkg{"a.go": lib, "gosec": "G104 a.go:4"}), many(pkg{"a.go": lib, "gap": "own"})}, "fixed fixed"},
	}
	var dir string
	var now tree
	s, ctx, root := cannedService(t, func(sp docker.Spec) string {
		if sp.Image == gosec.image {
			return gosecOut(sp, dir, now)
		}
		return ""
	})
	for i, c := range cases {
		dir = filepath.Join(root, fmt.Sprintf("c%02d", i))
		var got []string
		for n := range 3 {
			now = c.scans[min(n, len(c.scans)-1)]
			os.RemoveAll(dir)
			for p, files := range now {
				for f, body := range files {
					if f != "gosec" && f != "gap" {
						writeFiles(t, filepath.Join(dir, p), map[string]string{f: body})
					}
				}
			}
			sc := runScan(t, ctx, s, dir, true)
			if sc.Status != "done" {
				t.Fatalf("%s, scan %d: %+v", c.name, n+1, sc)
			}
			// a memory gap for each package only the log tells of, and none in a scan with enough memory
			var memory, wantMemory []string
			var gaps []coverageGap
			json.Unmarshal(sc.CoverageGaps, &gaps)
			for _, g := range gaps {
				if strings.Contains(g.Reason, "out of memory") {
					memory = append(memory, g.Check+" "+g.File)
				}
			}
			killed := func(p string) bool { return now[p]["gap"] == "killed" }
			dirs := slices.Sorted(maps.Keys(now))
			for _, p := range dirs {
				if slices.ContainsFunc(dirs, killed) && (killed(p) || now[p]["gap"] == "via") {
					wantMemory = append(wantMemory, "code "+p)
				}
			}
			if !slices.Equal(memory, wantMemory) {
				t.Errorf("%s, scan %d: memory gaps %q, want %q", c.name, n+1, memory, wantMemory)
			}
			var status string
			if err := s.Pool.QueryRow(ctx, "SELECT string_agg(status, '+') FROM finding WHERE asset = $1 AND scanner = 'gosec'", dir).Scan(&status); err != nil {
				t.Fatalf("%s, scan %d: %v", c.name, n+1, err)
			}
			got = append(got, status)
		}
		if strings.Join(got, " ") != "open "+c.want {
			t.Errorf("%s: %v, want %s", c.name, got[1:], c.want)
		}
	}
}

// licenseOut is Syft's or Grant's report on packages, "<file>[,<file>] <purl> [license]" per line. The license is in the
// last file; Grant lists it for all of them. File "-": an SBOM import, which has no files.
func licenseOut(image, packages string) string {
	comps, pkgs := []any{}, []any{}
	for l := range strings.Lines(packages) {
		f := strings.Fields(l)
		typ, rest, _ := strings.Cut(strings.TrimPrefix(f[1], "pkg:"), "/")
		name, version, _ := strings.Cut(rest, "@")
		typ = map[string]string{"golang": "go-module", "npm": "npm", "pypi": "python"}[typ]
		files, lics := strings.Split(f[0], ","), []any{}
		if len(f) > 2 {
			lics = []any{map[string]string{"id": f[2]}}
		}
		pkg := map[string]any{"name": name, "type": typ, "version": version, "licenses": lics}
		if f[0] != "-" {
			pkg["locations"] = files
		}
		pkgs = append(pkgs, pkg)
		for i, file := range files {
			comp := map[string]any{"type": "library", "name": name, "version": version, "purl": f[1], "properties": []any{
				map[string]string{"name": "syft:package:type", "value": typ}, map[string]string{"name": "syft:location:0:path", "value": "/" + file}}}
			if len(f) > 2 && i == len(files)-1 {
				comp["licenses"] = []any{map[string]any{"license": lics[0]}}
			}
			comps = append(comps, comp)
		}
	}
	var v any
	switch image {
	case syft.image:
		v = map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}
	case grant.image:
		v = map[string]any{"run": map[string]any{"targets": []any{map[string]any{"evaluation": map[string]any{"findings": map[string]any{"packages": pkgs}}}}}}
	default:
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// A license finding stays open while its package is still listed but no file tells its license any more, and is fixed
// once the package is gone or a file shows an allowed license. Whole scans with canned scanner reports.
func TestLostLicenseKeepsOpen(t *testing.T) {
	const denied, allowed = " BUSL-1.1", " MIT"
	lib, other := "go.mod pkg:golang/example.test/lib@v1.0.0", "\ngo.mod pkg:golang/example.test/other@v1.0.0"
	cases := []struct {
		name  string
		scans []string // what Syft and Grant list (licenseOut); the last is scanned again
		want  string   // lib's status after the second and the third scan
		gaps  string   // the files with a licenses gap in the last scan
	}{
		{"module cache unset", []string{lib + denied + other + allowed, lib + other}, "open open", "go.mod"},
		{"license back and allowed", []string{lib + denied, lib, lib + allowed}, "open fixed", ""},
		{"license back and still denied", []string{lib + denied, lib, lib + denied}, "open open", ""},
		{"only this module not in the cache", []string{lib + denied + other + allowed, lib + other + allowed}, "open open", "go.mod"},
		{"past a gap's 5 examples", []string{lib + denied, "go.mod pkg:golang/a@v1\ngo.mod pkg:golang/b@v1\ngo.mod pkg:golang/c@v1\ngo.mod pkg:golang/d@v1\ngo.mod pkg:golang/e@v1\n" + lib}, "open open", "go.mod"},
		{"another version, still without a license", []string{lib + denied, strings.Replace(lib, "v1.0.0", "v1.1.0", 1)}, "open open", "go.mod"},
		{"module removed, the others without a license", []string{lib + denied + other + allowed, strings.TrimSpace(other)}, "fixed fixed", "go.mod"},
		{"file deleted", []string{lib + denied, ""}, "fixed fixed", ""},
		{"file moved with the module", []string{lib + denied, "sub/" + lib}, "open open", "sub/go.mod"},
		{"file moved, module removed", []string{lib + denied + other + allowed, "sub/" + strings.TrimSpace(other)}, "fixed fixed", "sub/go.mod"},
		{"in two files, removed from one", []string{lib + denied + "\nsub/" + lib + denied, lib}, "open open", "go.mod"},
		{"npm lockfile replaced by one without license data", []string{"package-lock.json pkg:npm/lib@1.0.0" + denied, "bun.lock pkg:npm/lib@1.0.0"}, "open open", "bun.lock"},
		{"npm lockfile replaced, license allowed in the installed package", []string{"package-lock.json pkg:npm/lib@1.0.0" + denied,
			"bun.lock pkg:npm/lib@1.0.0\nnode_modules/lib/package.json pkg:npm/lib@1.0.0" + allowed}, "fixed fixed", "bun.lock"},
		{"npm lockfile without license data now, allowed in the installed package", []string{"package-lock.json pkg:npm/lib@1.0.0" + denied,
			"package-lock.json,node_modules/lib/package.json pkg:npm/lib@1.0.0" + allowed}, "fixed fixed", "package-lock.json"},
		{"never had license data", []string{"requirements.txt pkg:pypi/lib@1.0.0\nbun.lock pkg:npm/lib@1.0.0", "requirements.txt pkg:pypi/lib@1.0.0\nbun.lock pkg:npm/lib@1.0.0"}, " ", "bun.lock requirements.txt"},
	}
	var now string
	s, ctx, root := cannedService(t, func(sp docker.Spec) string { return licenseOut(sp.Image, now) })
	s.LicenseDeny = ParseDeny(DefaultLicenseDeny)
	for i, c := range cases {
		dir := filepath.Join(root, fmt.Sprintf("c%02d", i))
		writeFiles(t, dir, map[string]string{"README": ""})
		var got []string
		var sc scanRow
		for n := range 3 {
			now = c.scans[min(n, len(c.scans)-1)]
			if sc = runScan(t, ctx, s, dir, true); sc.Status != "done" {
				t.Fatalf("%s, scan %d: %+v", c.name, n+1, sc)
			}
			var status string
			if err := s.Pool.QueryRow(ctx, "SELECT coalesce(string_agg(status, '+'), '') FROM finding WHERE asset = $1 AND kind = 'license'", dir).Scan(&status); err != nil {
				t.Fatal(err)
			}
			got = append(got, status)
		}
		want := "open " + c.want
		if c.want == " " { // no findings at all
			want = "  "
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %q, want %q", c.name, got, want)
		}
		var gaps []coverageGap
		var files []string
		json.Unmarshal(sc.CoverageGaps, &gaps)
		for _, g := range gaps {
			if g.Check == "licenses" {
				files = append(files, g.File)
			}
		}
		if strings.Join(files, " ") != c.gaps {
			t.Errorf("%s: licenses gaps in %q, want %q", c.name, files, c.gaps)
		}
	}
}

// TestGoModCacheGoneE2E: findings that need a Go module stay open while the module is missing, and only those: gosec's
// SSA checks (G702) in the package that imports it and in one that imports that package, an AST rule on a call into the
// module (G104), its license. Needs what TestGoModCacheE2E needs.
func TestGoModCacheGoneE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["gosec"], s.Images["govulncheck"] = os.Getenv("BERITE_GOSEC_IMAGE"), os.Getenv("BERITE_GOVULNCHECK_IMAGE")
	for _, sc := range []*scanner{&gosec, &govulncheck, &syft} {
		needImage(t, cmp.Or(s.Images[sc.name], sc.image))
	}
	cache, app := filepath.Join(t.TempDir(), "mod"), filepath.Join(root, "app")
	sumA := cachedModule(t, cache, "example.test/liba", "package liba\n\n// Do does nothing.\nfunc Do() error { return nil }\n")
	sumB := cachedModule(t, cache, "example.test/libb", "package libb\n\n// Do does nothing.\nfunc Do() error { return nil }\n")
	src := func(pkg, imp, body string) string {
		return "package " + pkg + "\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n\n\t" + imp + "\n)\n\nfunc F() {\n\t_ = exec.Command(os.Args[1]).Run()\n" + body + "}\n"
	}
	const goMod = "module example.test/app\n\ngo 1.22\n\nrequire example.test/liba v1.0.0\n"
	leaf := src("leaf", "\"crypto/md5\"\n\t\"example.test/liba\"", "\tliba.Do()\n\tmd5.New()\n")
	writeFiles(t, app, map[string]string{
		"go.mod":         goMod + "require example.test/libb v1.0.0\n",
		"go.sum":         sumA + sumB,
		"leaf/leaf.go":   leaf,
		"mid/mid.go":     src("mid", `"example.test/app/leaf"`, "\tleaf.F()\n"),
		"std/std.go":     src("std", `"fmt"`, "\tfmt.Println()\n"),
		"two/keep.go":    "package two\n\nimport \"example.test/liba\"\n\nvar _ = liba.Do\n",
		"two/removed.go": src("two", `"fmt"`, "\tfmt.Println()\n"),
		"del/del.go":     src("del", `"example.test/libb"`, "\t_ = libb.Do()\n"),
	})
	check := func(what string, want string) {
		t.Helper()
		sc := runScan(t, ctx, s, app, true)
		rows, _ := s.Pool.Query(ctx, `SELECT DISTINCT f.status, CASE f.kind WHEN 'license' THEN split_part(f.purl, '@', 1) ELSE fs.rule_id || ' ' || f.file END
			FROM finding f JOIN finding_source fs ON fs.finding_id = f.id WHERE f.asset = $1 AND (f.kind = 'license'
			OR fs.scanner = 'gosec' AND (fs.rule_id IN ('G401', 'G702') OR fs.rule_id = 'G104' AND f.snippet LIKE '%liba.Do()%')) ORDER BY 1, 2`, app)
		var got strings.Builder
		var status, id, last string
		if _, err := pgx.ForEachRow(rows, []any{&status, &id}, func() error {
			if status != last {
				fmt.Fprintf(&got, "%s:", status)
			}
			last = status
			fmt.Fprintf(&got, " %s,", id)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if sc.Status != "done" || got.String() != want {
			t.Errorf("%s: scan %s\n got %s\nwant %s\ngaps %s", what, sc.Status, &got, want, sc.CoverageGaps)
		}
	}
	s.GoModCache, s.LicenseDeny = cache, []string{"MIT"}
	check("cache set", "open: G104 leaf/leaf.go, G401 leaf/leaf.go, G702 del/del.go, G702 leaf/leaf.go, G702 mid/mid.go, G702 std/std.go, G702 two/removed.go,"+
		" pkg:golang/example.test/liba, pkg:golang/example.test/libb,")
	s.GoModCache = ""
	writeFiles(t, app, map[string]string{"leaf/leaf.go": strings.NewReplacer("\tmd5.New()\n", "", "\"crypto/md5\"\n\t", "").Replace(leaf), "std/std.go": "package std\n"})
	check("cache unset, two findings really fixed", "fixed: G401 leaf/leaf.go, G702 std/std.go,open: G104 leaf/leaf.go, G702 del/del.go, G702 leaf/leaf.go, G702 mid/mid.go, G702 two/removed.go,"+
		" pkg:golang/example.test/liba, pkg:golang/example.test/libb,")
	os.Remove(filepath.Join(app, "two", "removed.go"))
	os.RemoveAll(filepath.Join(app, "del"))
	writeFiles(t, app, map[string]string{"go.mod": goMod, "go.sum": sumA})
	check("a file, a package and a module removed", "fixed: G401 leaf/leaf.go, G702 del/del.go, G702 std/std.go, G702 two/removed.go, pkg:golang/example.test/libb,"+
		"open: G104 leaf/leaf.go, G702 leaf/leaf.go, G702 mid/mid.go, pkg:golang/example.test/liba,")
	s.GoModCache, s.LicenseDeny = cache, nil
	writeFiles(t, app, map[string]string{"leaf/leaf.go": "package leaf\n\nimport \"example.test/liba\"\n\nfunc F() { _ = liba.Do() }\n"})
	check("cache set again, fixed", "fixed: G104 leaf/leaf.go, G401 leaf/leaf.go, G702 del/del.go, G702 leaf/leaf.go, G702 std/std.go, G702 two/removed.go,"+
		" pkg:golang/example.test/liba, pkg:golang/example.test/libb,open: G702 mid/mid.go,")
}

// The same for a product's next SBOM import: the license findings of what it still lists stay open when it has no
// license data any more, and are fixed once it lists a package no longer or with an allowed license.
func TestLostLicenseSBOM(t *testing.T) {
	var now string
	s, ctx, _ := cannedService(t, func(sp docker.Spec) string { return licenseOut(sp.Image, now) })
	s.LicenseDeny = ParseDeny(DefaultLicenseDeny)
	product := "lost-license-" + randHex(4)
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset = $1", "sbom://"+product)
		s.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)", "sbom://"+product)
		s.Pool.Exec(c, "DELETE FROM scan WHERE path = $1", "sbom://"+product)
	})
	const lib, gone, mod = "- pkg:npm/lib@1.0.0", "\n- pkg:npm/gone@1.0.0", "\n- pkg:golang/example.test/mod@v1.0.0"
	for i, c := range []struct{ packages, want string }{
		{lib + " BUSL-1.1" + gone + " BUSL-1.1" + mod + " BUSL-1.1", "npm/lib=open npm/gone=open golang/example.test/mod=open"},
		{strings.Replace(lib, "1.0.0", "1.1.0", 1) + mod, "npm/lib=open npm/gone=fixed golang/example.test/mod=open"},
		{lib + mod, "npm/lib=open npm/gone=fixed golang/example.test/mod=open"},
		{lib + " MIT" + mod, "npm/lib=fixed npm/gone=fixed golang/example.test/mod=open"}, // a Go module's license is never "none"
		{lib + " MIT" + mod + " MIT", "npm/lib=fixed npm/gone=fixed golang/example.test/mod=fixed"},
	} {
		now = c.packages
		r := asAdmin(httptest.NewRequest("POST", "/v1/imports?name="+product, strings.NewReader(licenseOut(syft.image, now))))
		r.Header.Set("Content-Type", "application/vnd.cyclonedx+json")
		w := httptest.NewRecorder()
		s.Import(w, r)
		var out struct{ ID int64 }
		if json.Unmarshal(w.Body.Bytes(), &out); w.Code != http.StatusAccepted {
			t.Fatalf("import %d: %d %s", i+1, w.Code, w.Body)
		}
		if err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, out.ID)); err != nil {
			t.Fatal(err)
		}
		got := depStatus(t, ctx, s, "sbom://"+product)
		for w := range strings.FieldsSeq(c.want) {
			if k, status, _ := strings.Cut(w, "="); got[k] != status {
				t.Errorf("import %d: %s is %q, want %q", i+1, k, got[k], status)
			}
		}
	}
}

// gosecBox runs gosec's image for real; the other scanners are funcBox's.
type gosecBox struct {
	funcBox
	docker *docker.Client
	image  string
}

func (b gosecBox) Run(ctx context.Context, sp docker.Spec, stdout func(io.Reader) error) (int, string, error) {
	if sp.Image == b.image {
		return b.docker.Run(ctx, sp, stdout)
	}
	return b.funcBox.Run(ctx, sp, stdout)
}

// TestGosecOutOfMemoryE2E: the real gosec with too little memory to compile a vendored module. It exits 0 and its report
// doesn't say so: the package that imports the module gets a gap and its findings stay open, until a scan with enough
// memory. gosec itself killed fails the scan as scanner_oom and closes nothing. Needs the gosec image.
func TestGosecOutOfMemoryE2E(t *testing.T) {
	image := cmp.Or(os.Getenv("BERITE_GOSEC_IMAGE"), gosec.image)
	needImage(t, image)
	s, ctx, root := cannedService(t, func(docker.Spec) string { return "" })
	s.Images = map[string]string{"gosec": image}
	s.Sandbox = gosecBox{s.Sandbox.(funcBox), docker.New("/var/run/docker.sock"), image}
	defer func(n int64) { gosec.memory = n }(gosec.memory)
	const lib, run = "package big\n\n// Do does nothing.\nfunc Do() error { return nil }\n", "\t_ = exec.Command(os.Args[1]).Run()\n"
	var big strings.Builder // compiling it takes about 900 MiB
	big.WriteString(lib)
	for i := range 60 {
		fmt.Fprintf(&big, "\nfunc f%d(m map[string]int, s []string) (x int) {\n", i)
		for j := range 400 {
			fmt.Fprintf(&big, "\tif m[s[%d]] > %d {\n\t\tx += m[s[x%%7]] * len(s[%d])\n\t}\n", j%50, j, (j+3)%50)
		}
		big.WriteString("\treturn x\n}\n")
	}
	app := filepath.Join(root, "app")
	user := "package user\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n\n\t\"example.test/big\"\n)\n\nfunc F() {\n" + run + "\tbig.Do()\n}\n"
	writeFiles(t, app, map[string]string{
		"go.mod":                         "module example.test/app\n\ngo 1.22\n\nrequire example.test/big v1.0.0\n",
		"vendor/modules.txt":             "# example.test/big v1.0.0\n## explicit; go 1.22\nexample.test/big\n",
		"vendor/example.test/big/big.go": lib,
		"user/user.go":                   user,
		"std/std.go":                     "package std\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n)\n\nfunc F() {\n" + run + "}\n",
	})
	check := func(what, wantStatus, wantGaps, want string) {
		t.Helper()
		var id int64
		if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, include_untracked) VALUES ($1, $2, true) RETURNING id", app, scanners).Scan(&id); err != nil {
			t.Fatal(err)
		}
		err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id))
		var status, gaps, got string
		if err := s.Pool.QueryRow(ctx, `SELECT concat_ws(' ', status, error), (SELECT coalesce(string_agg((g->>'file') || ': ' || (g->>'reason'), ', '), '')
			FROM jsonb_array_elements(coverage_gaps) g WHERE g->>'check' = 'code' AND g->>'reason' LIKE '%gosec%'),
			(SELECT string_agg(rule_id || ' ' || file || ' ' || status, ', ' ORDER BY file, rule_id) FROM finding
			WHERE asset = path AND scanner = 'gosec' AND rule_id IN ('G104', 'G702')) FROM scan WHERE id = $1`, id).Scan(&status, &gaps, &got); err != nil {
			t.Fatal(err)
		}
		if status != wantStatus || gaps != wantGaps || got != want {
			t.Errorf("%s: %s (%v)\n got %s\nwant %s\ngaps %q, want %q", what, status, err, got, want, gaps, wantGaps)
		}
	}
	const all = "G702 std/std.go open, G104 user/user.go open, G702 user/user.go open"
	check("enough memory", "done", "", all)
	gosec.memory = 400 << 20
	check("the lower limit, nothing big to compile", "done", "", all)
	writeFiles(t, app, map[string]string{"vendor/example.test/big/big.go": big.String()})
	check("a compiler process killed", "done", "user: "+gosecMemoryGap, all)
	gosec.memory = 60 << 20
	check("gosec killed", "failed scanner_oom", "", all)
	gosec.memory = 2 << 30
	writeFiles(t, app, map[string]string{"user/user.go": strings.Replace(user, run, "\t_, _ = os.Args, exec.ErrDot\n", 1)})
	check("enough memory again, one fixed", "done", "", strings.Replace(all, "G702 user/user.go open", "G702 user/user.go fixed", 1))
}

// Past maxHeldPaths of package folders gosec had no types for, every gosec finding stays open.
func TestUntypedGoBound(t *testing.T) {
	var dir string
	var now map[string]map[string]string
	s, ctx, root := cannedService(t, func(sp docker.Spec) string {
		if sp.Image == gosec.image {
			return gosecOut(sp, dir, now)
		}
		return ""
	})
	dir = filepath.Join(root, "app")
	fixed := func() (n int) {
		t.Helper()
		if sc := runScan(t, ctx, s, dir, true); sc.Status != "done" {
			t.Fatalf("%+v", sc)
		}
		if err := s.Pool.QueryRow(ctx, "SELECT count(*) FILTER (WHERE status = 'fixed') FROM finding WHERE asset = $1 AND scanner = 'gosec'", dir).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	writeFiles(t, dir, map[string]string{"p/a.go": "package p\n\nvar h = md5.New()\n", "q/a.go": "package q\n"})
	now = map[string]map[string]string{"p": {"gosec": "G401 a.go:3"}, "q": {}}
	fixed()
	writeFiles(t, dir, map[string]string{"p/a.go": "package p\n"})
	now = map[string]map[string]string{"p": {}, "q": {"gap": "via"}}
	defer func(n int) { maxHeldPaths = n }(maxHeldPaths)
	maxHeldPaths = 0
	if n := fixed(); n != 0 {
		t.Errorf("over the cap: %d fixed", n)
	}
	maxHeldPaths = 8 << 20
	if n := fixed(); n != 1 {
		t.Errorf("under the cap: %d fixed, want 1", n)
	}
}
