package scan

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/berite-dev/berite/internal/docker"
)

// TestGoModCacheSandbox: unset leaves gosec, govulncheck and Syft as they were; set adds one read-only mount and
// points each tool at it, without -mod=mod (a vendored module must still load from vendor/), and never changes the
// shared scanner values.
func TestGoModCacheSandbox(t *testing.T) {
	src := docker.Mount{Type: "bind", Source: "/scan/app", Target: "/src", ReadOnly: true}
	for sc, add := range map[*scanner][]string{
		&gosec:       {"GOMODCACHE=/gomodcache"},
		&govulncheck: {"GOMODCACHE=/gomodcache"},
		&syft:        {"SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true", "SYFT_GOLANG_LOCAL_MOD_CACHE_DIR=/gomodcache"},
	} {
		env := slices.Clone(sc.env)
		spec := docker.Spec{Mounts: []docker.Mount{src}}
		if got := (&Service{}).goModCache(*sc, &spec); !slices.Equal(got.env, env) || len(spec.Mounts) != 1 {
			t.Errorf("%s unset: env %v, mounts %v", sc.name, got.env, spec.Mounts)
		}
		got := (&Service{GoModCache: "/home/u/go/pkg/mod"}).goModCache(*sc, &spec)
		want := []docker.Mount{src, {Type: "bind", Source: "/home/u/go/pkg/mod", Target: "/gomodcache", ReadOnly: true}}
		if !slices.Equal(got.env, append(env, add...)) || !slices.Equal(spec.Mounts, want) || strings.Contains(strings.Join(got.env, " "), "-mod=") {
			t.Errorf("%s set: env %v, mounts %v", sc.name, got.env, spec.Mounts)
		}
		if !slices.Equal(sc.env, env) {
			t.Errorf("%s: shared env changed to %v", sc.name, sc.env)
		}
	}
	if (&Service{}).goFix() != goFixSetCache || (&Service{GoModCache: "/c"}).goFix() != goFixDownload {
		t.Error("goFix")
	}
}

// TestGoModuleLicenses: with license data from the module cache, a Go module without a license (not in the cache)
// is a licenses gap, never a "no license found" finding; an npm package without one still is.
func TestGoModuleLicenses(t *testing.T) {
	reps := []licReport{
		{typ: "go-module", name: "github.com/a/b", version: "v1.0.0", license: "MIT", file: "go.mod"},
		{typ: "go-module", name: "example.test/gone", version: "v1.0.0", file: "go.mod"},
		{typ: "npm", name: "left-pad", version: "1.0.0", file: "package-lock.json"},
	}
	hits, gaps := licenseFindings(reps, map[string]bool{"go.mod": true, "package-lock.json": true}, nil, nil)
	if len(hits) != 1 || hits[0].name != "left-pad" || hits[0].rule != "license-unknown" {
		t.Errorf("hits %+v", hits)
	}
	if len(gaps) != 1 || gaps[0].File != "go.mod" || gaps[0].Ecosystem != "Go" || gaps[0].Count != 1 ||
		!slices.Equal(gaps[0].Examples, []string{"example.test/gone"}) {
		t.Errorf("gaps %+v", gaps)
	}
}

// TestGosecChecks: gosec's own list of checks is gosecSSA and the AST rules below. A check an upgrade adds, renames or
// moves from one kind to the other belongs in the right list, or its findings turn fixed (or stay open) unchecked: the
// SSA ones are in gosec's analyzers/analyzerslist.go, the AST ones in rules/rulelist.go.
func TestGosecChecks(t *testing.T) {
	const listed = "2.31.0"
	if gosec.version != listed || !strings.Contains(gosec.image, ":"+listed) {
		t.Errorf("gosec %s (%s): compare gosecSSA and this test with that version's source, then update listed", gosec.version, gosec.image)
	}
	ast := strings.Fields("G101 G102 G103 G104 G106 G107 G108 G109 G110 G111 G112 G114 G116 G117 G125 G201 G202 G203 G204 " +
		"G301 G302 G303 G304 G305 G306 G307 G401 G402 G403 G404 G405 G406 G501 G502 G503 G504 G505 G506 G507 G601")
	image := cmp.Or(os.Getenv("BERITE_GOSEC_IMAGE"), gosec.image)
	needImage(t, image)
	var usage bytes.Buffer
	if _, _, err := docker.New("/var/run/docker.sock").Run(t.Context(), docker.Spec{Image: image, Cmd: []string{"-h"}, User: "65534:65534", Stderr: &usage},
		func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^\t(G\d+): `).FindAllStringSubmatch(usage.String(), -1) {
		got = append(got, m[1])
	}
	slices.Sort(got)
	if want := slices.Sorted(slices.Values(append(ast, gosecSSA...))); !slices.Equal(got, want) {
		t.Errorf("gosec lists %v\nwant %v", got, want)
	}
}

// TestGosecLog: the packages gosec 2.31.0's log says an SSA check did not run on, whatever the writes' cuts, and no more
// than fit maxHeldPaths.
func TestGosecLog(t *testing.T) {
	const at, ssa = "[gosec] 2026/12/25 17:34:39 ", "Error building the SSA representation of the package main: package main has type errors, skipping SSA analysis, no ssa result\n"
	log := at + "Including rules: default\n" + at + "Import directory: /src\n" + at + "Checking package: main\n" + at + "Checking file: /src/main.go\n" + at + ssa +
		at + "Import directory: /src/cmd/ok\n" + at + "Checking package: main\n" + at + "Checking file: /src/cmd/ok/main.go\n" +
		at + "Import directory: /src/cmd/a b\n" + at + "Checking package: main\n" + at + ssa +
		at + "Import directory: /src/unloaded\n" + at + "Import directory: /src/x\n" + at + "Error running analyzer G115: boom\n"
	for _, step := range []int{1, 7, len(log)} {
		l := &gosecLog{untyped: map[string]bool{}}
		for b := []byte(log); len(b) > 0; b = b[min(step, len(b)):] {
			l.Write(b[:min(step, len(b))])
		}
		if got := slices.Sorted(maps.Keys(l.untyped)); !slices.Equal(got, []string{".", "cmd/a b", "x"}) {
			t.Errorf("writes of %d bytes: %q", step, got)
		}
	}
	defer func(n int) { maxHeldPaths = n }(maxHeldPaths)
	maxHeldPaths = 100
	l := &gosecLog{untyped: map[string]bool{}}
	for i := range 9 {
		fmt.Fprintf(l, "%sImport directory: /src/p%d\n%s%s", at, i, at, ssa)
	}
	if len(l.untyped) != 2 || l.size <= maxHeldPaths {
		t.Errorf("%d packages held, size %d, want 2 and over the cap", len(l.untyped), l.size)
	}
}

// TestHasCode: a finding's flagged lines are found again where its fingerprint stays the same (moved, indented), also
// up to a redaction or cut, and not when they changed.
func TestHasCode(t *testing.T) {
	text := codeLines(inert("package p\r\n\r\nfunc F() {\r\n\t\tlib.Do()\r\n\tx :=  lib.T{\r\n\t\tA: 1,\r\n\t}\r\n\tk := \"abc\" // c\r\n\ty\u200b()\r\n}"))
	for snippet, want := range map[string]bool{
		"\tlib.Do()": true, "lib.Do": false, "Do()": false, "\terr := lib.Do()": false,
		"\tx := lib.T{\n\t\tA: 1,\n\t}": true, "\tx := lib.T{\n\t\tA: 2,\n\t}": false, "\tx := lib.T{\n\t}": false,
		"\tk := \"[redacted]\" // c": true, "\tk2 := \"[redacted]\"": false, "[redacted private key]": true,
		"\tx := lib.T{\n\t\tA…": true, "\tx := lib.T{\n\t\tB…": false, "\ty()": true, "}": true, "": true,
	} {
		if got := hasCode(text, snippet); got != want {
			t.Errorf("%q: %v, want %v", snippet, got, want)
		}
	}
}
