package scan

import (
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
