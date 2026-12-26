package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

// A lockfile Syft reads no package from (a merge conflict) is a gap and keeps its findings open; once it is repaired
// without the vulnerable package, they are fixed. Needs what TestDependencyScanE2E needs.
func TestBrokenLockfileE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	repo := filepath.Join(root, "app")
	os.Mkdir(repo, 0o700)
	write := func(name, s string) { os.WriteFile(filepath.Join(repo, name), []byte(s), 0o600) }
	lock := func(name, version string) string {
		return `{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"fx","version":"1.0.0","dependencies":{"` +
			name + `":"` + version + `"}},"node_modules/` + name + `":{"version":"` + version + `","resolved":"https://registry.npmjs.org/` +
			name + `/-/` + name + `-` + version + `.tgz"}}}`
	}
	write("package.json", `{"name":"fx","version":"1.0.0","dependencies":{"lodash":"4.17.15"}}`)
	write("package-lock.json", lock("lodash", "4.17.15"))
	count := func() (open, fixed int) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status = 'open'), count(*) FILTER (WHERE status = 'fixed')
			FROM finding WHERE asset = $1 AND kind IN ('dependency', 'license')`, repo).Scan(&open, &fixed); err != nil {
			t.Fatal(err)
		}
		return open, fixed
	}
	sc := runScan(t, ctx, s, repo, false)
	open, _ := count()
	if sc.Status != "done" || depCount(t, sc) < 1 {
		t.Fatalf("scan: %+v", sc)
	}

	write("package-lock.json", "<<<<<<< HEAD\n"+lock("lodash", "4.17.15")+"\n=======\n"+lock("lodash", "4.17.21")+"\n>>>>>>> fix\n")
	sc = runScan(t, ctx, s, repo, false)
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	gaps = slices.DeleteFunc(gaps, func(g coverageGap) bool { return g.Check != "vulnerabilities" }) // the lock has no license data
	if o, f := count(); sc.Status != "done" || o != open || f != 0 || *sc.FixedFindings != 0 || len(gaps) != 1 || gaps[0].File != "package-lock.json" ||
		gaps[0].Count != 1 || !strings.HasPrefix(gaps[0].Reason, "no package found in this lockfile") {
		t.Errorf("broken lockfile: %d open (want %d), %d fixed, gaps %s", o, open, f, sc.CoverageGaps)
	}

	// a release-bump merge conflicts on "version" in both files, before package.json's dependencies
	conflict := "{\n<<<<<<< HEAD\n  \"version\": \"1.0.1\",\n=======\n  \"version\": \"1.1.0\",\n>>>>>>> release\n"
	write("package.json", conflict+`"dependencies": {"lodash": "4.17.15"}}`)
	write("package-lock.json", conflict+`"lockfileVersion": 3, "packages": {}}`)
	sc = runScan(t, ctx, s, repo, false)
	json.Unmarshal(sc.CoverageGaps, &gaps)
	gaps = slices.DeleteFunc(gaps, func(g coverageGap) bool { return g.Check != "vulnerabilities" })
	if o, f := count(); sc.Status != "done" || o != open || f != 0 || len(gaps) != 1 || gaps[0].File != "package-lock.json" {
		t.Errorf("both files conflicted: %d open (want %d), %d fixed, gaps %s", o, open, f, sc.CoverageGaps)
	}

	write("package.json", `{"name":"fx","version":"1.0.0","dependencies":{"is-number":"7.0.0"}}`)
	write("package-lock.json", lock("is-number", "7.0.0"))
	sc = runScan(t, ctx, s, repo, false)
	if o, f := count(); sc.Status != "done" || o != 0 || f != open || strings.Contains(string(sc.CoverageGaps), "vulnerabilities") {
		t.Errorf("repaired lockfile: %d open, %d fixed (want %d), gaps %s", o, f, open, sc.CoverageGaps)
	}
}

// Workspaces with one lockfile at the top, whose own manifest declares nothing: healthy ones have no gap, a broken
// lockfile is one gap and keeps its findings open, a repaired one without the vulnerable package fixes them. Needs what
// TestDependencyScanE2E needs.
func TestBrokenWorkspaceLockE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	repo := filepath.Join(root, "app")
	write := func(name, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(repo, name)), 0o700)
		os.WriteFile(filepath.Join(repo, name), []byte(s), 0o600)
	}
	npm := func(name, version string) string {
		return `{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"fx","version":"1.0.0","workspaces":["packages/*"]},` +
			`"node_modules/a":{"resolved":"packages/a","link":true},"packages/a":{"version":"1.0.0","dependencies":{"` + name + `":"*"}},"node_modules/` + name +
			`":{"version":"` + version + `","resolved":"https://registry.npmjs.org/` + name + `/-/` + name + `-` + version + `.tgz"}}}`
	}
	cargo := func(name, version string) string {
		return "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\ndependencies = [\n \"" + name + "\",\n]\n\n[[package]]\nname = \"" + name + "\"\nversion = \"" +
			version + "\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	}
	uv := func(name, version string) string {
		return "version = 1\nrequires-python = \">=3.12\"\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\nsource = { editable = \"packages/a\" }\ndependencies = [{ name = \"" + name +
			"\" }]\n\n[[package]]\nname = \"" + name + "\"\nversion = \"" + version + "\"\nsource = { registry = \"https://pypi.org/simple\" }\n"
	}
	const top = `{"name":"fx","version":"1.0.0","private":true,"workspaces":["packages/*"]}`
	write("npm/package.json", top)
	write("npm/packages/a/package.json", `{"name":"a","version":"1.0.0","dependencies":{"lodash":"*"}}`)
	write("caf\xe9/package.json", top)
	write("caf\xe9/packages/a/package.json", `{"name":"a","version":"1.0.0","dependencies":{"minimist":"*"}}`)
	write("cargo/Cargo.toml", "[workspace]\nmembers = [\"crates/net/a\"]\n")
	write("cargo/crates/net/a/Cargo.toml", "[package]\nname = \"a\"\nversion = \"0.1.0\"\n\n[dependencies]\nregex = \"1\"\n")
	write("uv/pyproject.toml", "[project]\nname = \"fx\"\nversion = \"0.1.0\"\ndependencies = []\n\n[tool.uv.workspace]\nmembers = [\"packages/*\"]\n")
	write("uv/packages/a/pyproject.toml", "[project]\nname = \"a\"\nversion = \"0.1.0\"\ndependencies = [\"jinja2\"]\n")
	check := func(what, status string, wantGaps ...string) {
		t.Helper()
		sc := runScan(t, ctx, s, repo, false)
		var gaps []coverageGap
		json.Unmarshal(sc.CoverageGaps, &gaps)
		var files []string
		for _, g := range gaps {
			if g.Check == "vulnerabilities" {
				files = append(files, g.File)
			}
		}
		slices.Sort(files)
		got := depStatus(t, ctx, s, repo)
		t.Logf("%s: %v\ngaps %q", what, got, files)
		if sc.Status != "done" || !slices.Equal(files, wantGaps) {
			t.Errorf("%s: status %s, gaps %q, want %q", what, sc.Status, files, wantGaps)
		}
		for _, p := range []string{"npm/lodash", "npm/minimist", "cargo/regex", "pypi/jinja2"} {
			if got[p] != status {
				t.Errorf("%s: %s is %q, want %q", what, p, got[p], status)
			}
		}
	}
	locks := func(edit func(string) string, npm1, npm2, crate, py [2]string) {
		write("npm/package-lock.json", edit(npm(npm1[0], npm1[1])))
		write("caf\xe9/package-lock.json", edit(npm(npm2[0], npm2[1])))
		write("cargo/Cargo.lock", edit(cargo(crate[0], crate[1])))
		write("uv/uv.lock", edit(uv(py[0], py[1])))
	}
	same := func(s string) string { return s }
	conflict := func(s string) string { return "<<<<<<< HEAD\n" + s + "\n=======\n" + s + "\n>>>>>>> fix\n" }

	locks(same, [2]string{"lodash", "4.17.15"}, [2]string{"minimist", "0.0.8"}, [2]string{"regex", "1.5.4"}, [2]string{"jinja2", "2.10"})
	check("healthy, vulnerable", "open")
	locks(conflict, [2]string{"lodash", "4.17.15"}, [2]string{"minimist", "0.0.8"}, [2]string{"regex", "1.5.4"}, [2]string{"jinja2", "2.10"})
	check("broken", "open", "caf\uFFFD/package-lock.json", "cargo/Cargo.lock", "npm/package-lock.json", "uv/uv.lock")
	locks(same, [2]string{"is-number", "7.0.0"}, [2]string{"is-number", "7.0.0"}, [2]string{"itoa", "1.0.11"}, [2]string{"idna", "3.10"})
	check("repaired without the vulnerable package", "fixed")
}

// funcBox is a Sandbox whose scanners print what the func returns for their spec.
type funcBox func(docker.Spec) string

func (b funcBox) Run(_ context.Context, s docker.Spec, stdout func(io.Reader) error) (int, string, error) {
	return 0, "", stdout(strings.NewReader(b(s)))
}
func (funcBox) Internal(context.Context, string) (bool, error)           { return true, nil }
func (funcBox) Members(context.Context, string) ([]docker.Member, error) { return nil, nil }
func (funcBox) RemoveLeftovers(context.Context) (int, error)             { return 0, nil }

// depStatus is the statuses of asset's dependency and license findings per package: "open", "fixed" or "fixed open".
func depStatus(t *testing.T, ctx context.Context, s *Service, asset string) map[string]string {
	t.Helper()
	rows, err := s.Pool.Query(ctx, `SELECT purl, status FROM finding WHERE asset = $1 AND kind IN ('dependency', 'license') ORDER BY status`, asset)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var purl, status string
		if err := rows.Scan(&purl, &status); err != nil {
			t.Fatal(err)
		}
		if k := strings.TrimPrefix(versionless(purl), "pkg:"); !strings.HasSuffix(got[k], status) {
			got[k] = strings.TrimSpace(got[k] + " " + status)
		}
	}
	return got
}

// Earlier dependency and license findings stay open while their package is still declared but its version is unknown:
// a requirement or pom.xml dependency without an exact version, a deleted lockfile whose manifest still declares
// packages. They are fixed once the package is gone or has a safe version. Whole scans with canned scanner reports:
// each case has its own folder and packages, and every version 1.0 is vulnerable.
func TestUnknownVersionKeepsOpen(t *testing.T) {
	const npm, py = `{"dependencies":{"direct":"^1"}}`, "[project]\ndependencies = [\"df\"]\n"
	type tree map[string]string // file → content; "sbom": what Syft finds, "<file> <purl>" per line
	cases := []struct {
		name  string
		scans []tree   // the last one is scanned again if there are only two
		want  []string // after the second and the third scan: "<package>=<status>" …
	}{
		{"bare name, then a safe version", []tree{{"requirements.txt": "aa==1.0\n", "sbom": "requirements.txt pkg:pypi/aa@1.0"},
			{"requirements.txt": "aa\n"}, {"requirements.txt": "aa==2.0\n", "sbom": "requirements.txt pkg:pypi/aa@2.0"}},
			[]string{"pypi/aa=open", "pypi/aa=fixed"}},
		{"range, then removed", []tree{{"requirements.txt": "ab==1.0\n", "sbom": "requirements.txt pkg:pypi/ab@1.0"},
			{"requirements.txt": "ab>=1.0\n"}, {"requirements.txt": "# none\n"}}, []string{"pypi/ab=open", "pypi/ab=fixed"}},
		{"name @ url, spelled differently", []tree{{"requirements.txt": "Ac.X_y==1.0\n", "sbom": "requirements.txt pkg:pypi/ac-x-y@1.0"},
			{"requirements.txt": "ac_x.Y @ https://example.invalid/w.whl\n"}}, []string{"pypi/ac-x-y=open", "pypi/ac-x-y=open"}},
		{"-e url#egg", []tree{{"requirements.txt": "ad==1.0\n", "sbom": "requirements.txt pkg:pypi/ad@1.0"},
			{"requirements.txt": "-e git+https://example.invalid/other.git@v1#egg=ad[x]&subdirectory=p\n"}}, []string{"pypi/ad=open", "pypi/ad=open"}},
		{"urls named only by their last part", []tree{{"requirements.txt": "ae==1.0\naf-x==1.0\n", "sbom": "requirements.txt pkg:pypi/ae@1.0\nrequirements.txt pkg:pypi/af-x@1.0"},
			{"requirements.txt": "git+https://example.invalid/team/ae.git@v1\n./wheels/Af_x-1.0-py3-none-any.whl\n"}},
			[]string{"pypi/ae=open pypi/af-x=open", "pypi/ae=open pypi/af-x=open"}},
		{"the others in the file", []tree{{"requirements.txt": "ag==1.0\nah==1.0\nai==1.0\n", "sbom": "requirements.txt pkg:pypi/ag@1.0\nrequirements.txt pkg:pypi/ah@1.0\nrequirements.txt pkg:pypi/ai@1.0"},
			{"requirements.txt": "ag\nah==2.0\n", "sbom": "requirements.txt pkg:pypi/ah@2.0"}},
			[]string{"pypi/ag=open pypi/ah=fixed pypi/ai=fixed", "pypi/ag=open pypi/ah=fixed pypi/ai=fixed"}},
		{"past a gap's 5 examples", []tree{{"requirements.txt": "aj==1.0\n", "sbom": "requirements.txt pkg:pypi/aj@1.0"},
			{"requirements.txt": "z1\nz2\nz3\nz4\nz5\nz6\naj\n"}}, []string{"pypi/aj=open", "pypi/aj=open"}},
		{"pom.xml", []tree{{"pom.xml": "<project/>", "sbom": "pom.xml pkg:maven/org.x/ba@1.0\npom.xml pkg:maven/org.x/bb@1.0\npom.xml pkg:maven/org.x/bc@1.0"},
			{"pom.xml": "<project/>", "sbom": "pom.xml pkg:maven/org.x/ba\npom.xml pkg:maven/org.x/bb@2.0\npom.xml pkg:maven/org.y/bc"}, // another group's bc
			{"pom.xml": "<project/>", "sbom": "pom.xml pkg:maven/org.x/ba@2.0"}},
			[]string{"maven/org.x/ba=open maven/org.x/bb=fixed maven/org.x/bc=fixed", "maven/org.x/ba=fixed"}},
		{"in two files, the finding's own is gone", []tree{{"a/requirements.txt": "ca==1.0\n", "b/requirements.txt": "ca==1.0\n", "sbom": "a/requirements.txt pkg:pypi/ca@1.0\nb/requirements.txt pkg:pypi/ca@1.0"},
			{"b/requirements.txt": "ca\n"}}, []string{"pypi/ca=open", "pypi/ca=open"}},
		{"in two files, the finding's own is safe", []tree{{"a/requirements.txt": "cb==1.0\n", "docs/requirements.txt": "cb\n", "sbom": "a/requirements.txt pkg:pypi/cb@1.0"},
			{"a/requirements.txt": "cb==2.0\n", "docs/requirements.txt": "cb\n", "sbom": "a/requirements.txt pkg:pypi/cb@2.0"}}, []string{"pypi/cb=fixed", "pypi/cb=fixed"}},
		{"in two poms, the finding's own is safe", []tree{{"a/pom.xml": "<project/>", "b/pom.xml": "<project/>", "sbom": "a/pom.xml pkg:maven/org.x/cc@1.0\nb/pom.xml pkg:maven/org.x/cc"},
			{"a/pom.xml": "<project/>", "b/pom.xml": "<project/>", "sbom": "a/pom.xml pkg:maven/org.x/cc@2.0\nb/pom.xml pkg:maven/org.x/cc"}}, []string{"maven/org.x/cc=fixed", "maven/org.x/cc=fixed"}},
		{"lockfile deleted, then back", []tree{{"package.json": npm, "package-lock.json": "{}", "sbom": "package-lock.json pkg:npm/da@1.0\npackage-lock.json pkg:npm/%40s/da-transitive@1.0"},
			{"package.json": npm}, {"package.json": npm, "package-lock.json": "{}", "sbom": "package-lock.json pkg:npm/da@2.0"}},
			[]string{"npm/da=open npm/@s/da-transitive=open", "npm/da=fixed npm/@s/da-transitive=fixed"}},
		{"lockfile above a workspace deleted", []tree{{"package-lock.json": "{}", "packages/a/package.json": npm, "sbom": "package-lock.json pkg:npm/db@1.0"},
			{"packages/a/package.json": npm}, {"packages/a/package.json": "{}"}}, []string{"npm/db=open", "npm/db=fixed"}},
		{"another lockfile", []tree{{"package.json": npm, "package-lock.json": "{}", "sbom": "package-lock.json pkg:npm/dc@1.0"},
			{"package.json": npm, "pnpm-lock.yaml": "x: 1\n", "sbom": "pnpm-lock.yaml pkg:npm/dc@2.0"}}, []string{"npm/dc=fixed", "npm/dc=fixed"}},
		{"another lockfile above", []tree{{"p/package.json": npm, "p/package-lock.json": "{}", "sbom": "p/package-lock.json pkg:npm/dd@1.0"},
			{"p/package.json": npm, "yarn.lock": "x\n", "sbom": "yarn.lock pkg:npm/dd@2.0"}}, []string{"npm/dd=fixed", "npm/dd=fixed"}},
		{"another lockfile beside a broken one", []tree{{"package.json": npm, "package-lock.json": "{}", "sbom": "package-lock.json pkg:npm/dk@1.0"},
			{"package.json": npm, "yarn.lock": "<<<<<<< HEAD\n", "pnpm-lock.yaml": "x: 1\n", "sbom": "pnpm-lock.yaml pkg:npm/dk@2.0"}}, []string{"npm/dk=fixed", "npm/dk=fixed"}},
		{"another lockfile, not readable", []tree{{"package.json": npm, "package-lock.json": "{}", "sbom": "package-lock.json pkg:npm/de@1.0"},
			{"package.json": npm, "pnpm-lock.yaml": "<<<<<<< HEAD\n"}}, []string{"npm/de=open", "npm/de=open"}},
		{"another lockfile without versions", []tree{{"pyproject.toml": py, "poetry.lock": "x\n", "sbom": "poetry.lock pkg:pypi/df@1.0\npoetry.lock pkg:pypi/df-transitive@1.0"},
			{"pyproject.toml": py, "requirements.txt": "df\n"}}, []string{"pypi/df=open pypi/df-transitive=open", "pypi/df=open pypi/df-transitive=open"}},
		{"requirements.txt beside pyproject.toml, removed line", []tree{{"pyproject.toml": py, "requirements.txt": "dl==1.0\n", "sbom": "requirements.txt pkg:pypi/dl@1.0"},
			{"pyproject.toml": py, "requirements.txt": "# none\n"}}, []string{"pypi/dl=fixed", "pypi/dl=fixed"}},
		{"requirements.txt beside pyproject.toml, deleted", []tree{{"pyproject.toml": py, "requirements.txt": "dm==1.0\n", "sbom": "requirements.txt pkg:pypi/dm@1.0"},
			{"pyproject.toml": py}}, []string{"pypi/dm=open", "pypi/dm=open"}},
		{"lockfile and manifest deleted", []tree{{"package.json": npm, "package-lock.json": "{}", "sbom": "package-lock.json pkg:npm/dg@1.0"}, {}},
			[]string{"npm/dg=fixed", "npm/dg=fixed"}},
		{"lockfile deleted, nothing declared", []tree{{"package.json": npm, "package-lock.json": "{}", "sbom": "package-lock.json pkg:npm/dh@1.0"},
			{"package.json": `{"name":"x"}`}}, []string{"npm/dh=fixed", "npm/dh=fixed"}},
		{"only another kind of manifest left", []tree{{"package.json": npm, "package-lock.json": "{}", "sbom": "package-lock.json pkg:npm/di@1.0"},
			{"Gemfile": "gem \"x\"\n"}}, []string{"npm/di=fixed", "npm/di=fixed"}},
		{"a folder named in Latin-1", []tree{{"caf\xe9/package.json": npm, "caf\xe9/package-lock.json": "{}", "sbom": "caf\uFFFD/package-lock.json pkg:npm/dj@1.0"},
			{"caf\xe9/package.json": npm}}, []string{"npm/dj=open", "npm/dj=open"}},
		{"upgraded in a folder named in Latin-1", []tree{{"caf\xe9/package.json": npm, "caf\xe9/package-lock.json": "{}", "sbom": "caf\uFFFD/package-lock.json pkg:npm/dn@1.0"},
			{"caf\xe9/package.json": npm, "caf\xe9/package-lock.json": "{}", "sbom": "caf\uFFFD/package-lock.json pkg:npm/dn@2.0"}}, []string{"npm/dn=fixed", "npm/dn=fixed"}},
		{"broken lockfile in a folder named in GBK", []tree{{"\xc4\xe3/package.json": npm, "\xc4\xe3/package-lock.json": "{}", "sbom": "\uFFFD\uFFFD/package-lock.json pkg:npm/do@1.0"},
			{"\xc4\xe3/package.json": npm, "\xc4\xe3/package-lock.json": "<<<<<<< HEAD\n"}}, []string{"npm/do=open", "npm/do=open"}},
		// the package is also named without a version in a second file, or loses its version in one of two
		{"installed copy upgraded", []tree{{"requirements.txt": "ea\n", "sbom": "v/ea-1.0.dist-info/METADATA pkg:pypi/ea@1.0"},
			{"requirements.txt": "ea\n", "sbom": "v/ea-2.0.dist-info/METADATA pkg:pypi/ea@2.0"}}, []string{"pypi/ea=fixed", "pypi/ea=fixed"}},
		{"jar replaced", []tree{{"pom.xml": "<project/>", "sbom": "pom.xml pkg:maven/org.x/eb\nlib/eb-1.0.jar pkg:maven/org.x/eb@1.0"},
			{"pom.xml": "<project/>", "sbom": "pom.xml pkg:maven/org.x/eb\nlib/eb-2.0.jar pkg:maven/org.x/eb@2.0"}}, []string{"maven/org.x/eb=fixed", "maven/org.x/eb=fixed"}},
		{"another kind of lockfile", []tree{{"pyproject.toml": py, "poetry.lock": "x\n", "docs/requirements.txt": "ec\n", "sbom": "poetry.lock pkg:pypi/ec@1.0"},
			{"pyproject.toml": py, "uv.lock": "x\n", "docs/requirements.txt": "ec\n", "sbom": "uv.lock pkg:pypi/ec@2.0"}}, []string{"pypi/ec=fixed", "pypi/ec=fixed"}},
		{"requirements.txt moved, safe there", []tree{{"requirements.txt": "ed==1.0\n", "docs/requirements.txt": "ed\n", "sbom": "requirements.txt pkg:pypi/ed@1.0"},
			{"backend/requirements.txt": "ed==2.0\n", "docs/requirements.txt": "ed\n", "sbom": "backend/requirements.txt pkg:pypi/ed@2.0"}}, []string{"pypi/ed=fixed", "pypi/ed=fixed"}},
		{"line moved to another file, safe there", []tree{{"requirements.txt": "ee==1.0\n", "docs/requirements.txt": "ee\n", "sbom": "requirements.txt pkg:pypi/ee@1.0"},
			{"requirements.txt": "# none\n", "requirements-dev.txt": "ee==2.0\n", "docs/requirements.txt": "ee\n", "sbom": "requirements-dev.txt pkg:pypi/ee@2.0"}}, []string{"pypi/ee=fixed", "pypi/ee=fixed"}},
		{"installed copy gone, no version anywhere, then one", []tree{{"requirements.txt": "ef\n", "sbom": "v/ef-1.0.dist-info/METADATA pkg:pypi/ef@1.0"},
			{"requirements.txt": "ef\n"}, {"requirements.txt": "ef\n", "sbom": "v/ef-2.0.dist-info/METADATA pkg:pypi/ef@2.0"}}, []string{"pypi/ef=open", "pypi/ef=fixed"}},
		{"its own file lost the version, another has a safe one", []tree{{"a/requirements.txt": "eg==1.0\n", "b/requirements.txt": "eg==2.0\n", "sbom": "a/requirements.txt pkg:pypi/eg@1.0\nb/requirements.txt pkg:pypi/eg@2.0"},
			{"a/requirements.txt": "eg\n", "b/requirements.txt": "eg==2.0\n", "sbom": "b/requirements.txt pkg:pypi/eg@2.0"}}, []string{"pypi/eg=open", "pypi/eg=open"}},
		{"the same with poms", []tree{{"a/pom.xml": "<project/>", "b/pom.xml": "<project/>", "sbom": "a/pom.xml pkg:maven/org.x/eh@1.0\nb/pom.xml pkg:maven/org.x/eh@2.0"},
			{"a/pom.xml": "<project/>", "b/pom.xml": "<project/>", "sbom": "a/pom.xml pkg:maven/org.x/eh\nb/pom.xml pkg:maven/org.x/eh@2.0"}}, []string{"maven/org.x/eh=open", "maven/org.x/eh=open"}},
		{"the same in a folder named in Latin-1", []tree{{"caf\xe9/requirements.txt": "ei==1.0\n", "b/requirements.txt": "ei==2.0\n", "sbom": "caf\uFFFD/requirements.txt pkg:pypi/ei@1.0\nb/requirements.txt pkg:pypi/ei@2.0"},
			{"caf\xe9/requirements.txt": "ei\n", "b/requirements.txt": "ei==2.0\n", "sbom": "b/requirements.txt pkg:pypi/ei@2.0"}}, []string{"pypi/ei=open", "pypi/ei=open"}},
		// TestCoverageGapsWorkspace has the gaps of these
		{"broken lockfile above, then repaired", []tree{{"package.json": "{}", "package-lock.json": "{}", "packages/a/package.json": npm, "packages/b/package.json": npm, "sbom": "package-lock.json pkg:npm/fa@1.0\npackage-lock.json pkg:npm/fa-transitive@1.0"},
			{"package.json": "{}", "package-lock.json": "<<<<<<< HEAD\n", "packages/a/package.json": npm, "packages/b/package.json": npm},
			{"package.json": "{}", "package-lock.json": "{}", "packages/a/package.json": npm, "packages/b/package.json": npm, "sbom": "package-lock.json pkg:npm/other@2.0"}},
			[]string{"npm/fa=open npm/fa-transitive=open", "npm/fa=fixed npm/fa-transitive=fixed"}},
		{"broken lockfile, two folders up", []tree{{"Cargo.toml": "[workspace]\n", "Cargo.lock": "x\n", "crates/deep/a/Cargo.toml": "[dependencies]\nfb = \"1\"\n", "sbom": "Cargo.lock pkg:cargo/fb@1.0"},
			{"Cargo.toml": "[workspace]\n", "Cargo.lock": "<<<<<<< HEAD\n", "crates/deep/a/Cargo.toml": "[dependencies]\nfb = \"1\"\n"}}, []string{"cargo/fb=open", "cargo/fb=open"}},
		{"broken lockfile above, the top declares packages too", []tree{{"package.json": npm, "package-lock.json": "{}", "apps/a/package.json": npm, "sbom": "package-lock.json pkg:npm/fc@1.0"},
			{"package.json": npm, "package-lock.json": "<<<<<<< HEAD\n", "apps/a/package.json": npm}}, []string{"npm/fc=open", "npm/fc=open"}},
		{"broken lockfile above, another one read", []tree{{"package.json": "{}", "package-lock.json": "{}", "packages/a/package.json": npm, "sbom": "package-lock.json pkg:npm/fd@1.0"},
			{"package.json": "{}", "package-lock.json": "<<<<<<< HEAD\n", "packages/a/package.json": npm, "packages/a/yarn.lock": "x\n", "sbom": "packages/a/yarn.lock pkg:npm/fd@2.0"}}, []string{"npm/fd=fixed", "npm/fd=fixed"}},
		{"broken lockfile above, nothing declared", []tree{{"package.json": "{}", "package-lock.json": "{}", "packages/a/package.json": npm, "sbom": "package-lock.json pkg:npm/fe@1.0"},
			{"package.json": "{}", "package-lock.json": "<<<<<<< HEAD\n", "packages/a/package.json": "{}"}}, []string{"npm/fe=fixed", "npm/fe=fixed"}},
	}
	root, vdb := t.TempDir(), t.TempDir()
	s, ctx := dbService(t, root)
	os.MkdirAll(filepath.Join(vdb, "grype", "6"), 0o700)
	os.WriteFile(filepath.Join(vdb, "grype", "6", "vulnerability.db"), nil, 0o600)
	os.WriteFile(filepath.Join(vdb, "updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600)
	fakeBundle(t, vdb, minRegoFiles, minRegoFiles)
	var comps, matches []string // the SBOM's components and Grype's matches in this scan
	s.VulnDB, s.VulnDBMaxAge, s.Images = vdb, time.Hour, nil
	s.Sandbox = funcBox(func(sp docker.Spec) string {
		switch sp.Image {
		case betterleaks.image:
			return `{"scan":{"state":"complete"}}`
		case syft.image:
			return `{"components":[` + strings.Join(comps, ",") + `]}`
		case grype.image:
			return `{"matches":[` + strings.Join(matches, ",") + `]}`
		}
		return "{}"
	})
	repo := filepath.Join(root, "app")
	for n := range 3 {
		os.RemoveAll(repo)
		os.Mkdir(repo, 0o700)
		comps, matches = nil, nil
		for i, c := range cases {
			dir, step := fmt.Sprintf("c%02d", i), c.scans[min(n, len(c.scans)-1)]
			for f, body := range step {
				if f == "sbom" {
					continue
				}
				os.MkdirAll(filepath.Join(repo, dir, path.Dir(f)), 0o700)
				if err := os.WriteFile(filepath.Join(repo, dir, f), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for l := range strings.Lines(step["sbom"]) {
				f, purl, _ := strings.Cut(strings.TrimSpace(l), " ")
				name, version, _ := strings.Cut(purl, "@")
				name, loc := path.Base(name), "/"+dir+"/"+f
				comps = append(comps, fmt.Sprintf(`{"type":"library","name":%q,"version":%q,"purl":%q,"properties":[{"name":"syft:location:0:path","value":%q}]}`, name, version, purl, loc))
				if version == "1.0" {
					matches = append(matches, fmt.Sprintf(`{"vulnerability":{"id":"CVE-2020-0001","severity":"High"},"artifact":{"name":%q,"version":"1.0","purl":%q,"locations":[{"path":%q}]}}`, name, purl, loc))
				}
			}
		}
		if sc := runScan(t, ctx, s, repo, false); sc.Status != "done" {
			t.Fatalf("scan %d: %+v", n+1, sc)
		}
		if n == 0 { // Grant's findings on the same packages
			if _, err := s.Pool.Exec(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, purl, last_seen_scan_id)
				SELECT 'license ' || key, asset, 'license', 'grant', 'license-unknown', 't', file, 'low', purl, last_seen_scan_id FROM finding WHERE asset = $1`, repo); err != nil {
				t.Fatal(err)
			}
		}
		got := depStatus(t, ctx, s, repo)
		for _, c := range cases {
			for w := range strings.FieldsSeq(c.want[max(n-1, 0)]) {
				k, status, _ := strings.Cut(w, "=")
				if n == 0 {
					status = "open"
				}
				if got[k] != status {
					t.Errorf("%s, scan %d: %s is %q, want %q", c.name, n+1, k, got[k], status)
				}
			}
		}
		if n == 0 { // ignored by a .beriteignore the second scan no longer has, which reopens it
			if _, err := s.Pool.Exec(ctx, "UPDATE finding SET status = 'ignored', ignored_reason = 'ignore_file', ignored_at = now() WHERE asset = $1 AND purl = 'pkg:pypi/aa@1.0'", repo); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// The same with the real scanners. Needs what TestDependencyScanE2E needs.
func TestUnknownVersionE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	repo := filepath.Join(root, "app")
	write := func(name, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(repo, name)), 0o700)
		os.WriteFile(filepath.Join(repo, name), []byte(s), 0o600)
	}
	lock := func(pkgs ...string) string { // "name@version"; the first has a license, so the lockfile carries license data
		var b strings.Builder
		for i, p := range pkgs {
			name, version, _ := strings.Cut(p, "@")
			fmt.Fprintf(&b, `,"node_modules/%s":{"version":"%s","resolved":"https://registry.npmjs.org/%[1]s/-/%[1]s-%[2]s.tgz"`, name, version)
			if i == 0 {
				b.WriteString(`,"license":"MIT"`)
			}
			b.WriteString("}")
		}
		return `{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"fx","version":"1.0.0"}` + b.String() + "}}"
	}
	manifest := func(name string) string {
		return `{"name":"fx","version":"1.0.0","dependencies":{"` + name + `":"*"}}`
	}
	pom := func(log4j, text string) string {
		return `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId><artifactId>fx</artifactId><version>1</version><dependencies>` +
			`<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>` + log4j + `</dependency>` +
			`<dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>` + text + `</version></dependency></dependencies></project>`
	}
	check := func(what string, want map[string]string) {
		t.Helper()
		sc := runScan(t, ctx, s, repo, false)
		got := depStatus(t, ctx, s, repo)
		for k, status := range want {
			if got[k] != status {
				t.Errorf("%s: %s is %q, want %q", what, k, got[k], status)
			}
		}
		t.Logf("%s: %v\ngaps %s", what, got, sc.CoverageGaps)
		if sc.Status != "done" {
			t.Fatalf("%s: %+v", what, sc)
		}
	}

	write("req/requirements.txt", "flask==0.12\nJinja2==2.10\nrequests==2.19.0\ndjango==1.11.0\nPyYAML==5.3\nurllib3==1.24.1\n")
	write("pom/pom.xml", pom("<version>2.14.1</version>", "1.9"))
	write("npm/package.json", manifest("mkdirp"))
	write("npm/package-lock.json", lock("mkdirp@0.5.1", "minimist@0.0.8"))
	write("ws/package-lock.json", lock("lodash@4.17.15"))
	write("ws/packages/a/package.json", manifest("lodash"))
	write("swap/package.json", manifest("ini"))
	write("swap/package-lock.json", lock("ini@1.3.5"))
	write("gone/package.json", manifest("y18n"))
	write("gone/package-lock.json", lock("y18n@4.0.0"))
	write("none/package.json", manifest("ansi-regex"))
	write("none/package-lock.json", lock("ansi-regex@5.0.0"))
	installed := func(version string) { // a copy in a virtualenv, while requirements.txt never has a version
		d := "venv/.venv/lib/python3.12/site-packages/werkzeug-" + version + ".dist-info/"
		write(d+"METADATA", "Metadata-Version: 2.1\nName: Werkzeug\nVersion: "+version+"\nLicense: BSD-3-Clause\n")
		write(d+"RECORD", "werkzeug/__init__.py,,\n")
	}
	write("venv/requirements.txt", "werkzeug\n")
	installed("0.15.2")
	want := map[string]string{}
	for _, p := range []string{"pypi/flask", "pypi/jinja2", "pypi/requests", "pypi/django", "pypi/pyyaml", "pypi/urllib3", "pypi/werkzeug",
		"maven/org.apache.logging.log4j/log4j-core", "maven/org.apache.commons/commons-text",
		"npm/minimist", "npm/lodash", "npm/ini", "npm/y18n", "npm/ansi-regex"} {
		want[p] = "open"
	}
	check("vulnerable", want)

	write("req/requirements.txt", "flask\nJinja2>=2.10\nrequests @ https://example.invalid/requests.whl\n-e git+https://example.invalid/fork.git#egg=django\nPyYAML==6.0.3\n")
	write("pom/pom.xml", pom("", "1.15.0"))
	for _, d := range []string{"npm", "ws", "swap", "gone", "none"} {
		os.Remove(filepath.Join(repo, d, "package-lock.json"))
	}
	write("swap/pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      ini:\n        specifier: '*'\n        version: 1.3.8\n"+
		"packages:\n  ini@1.3.8:\n    resolution: {integrity: sha512-aaaa}\nsnapshots:\n  ini@1.3.8: {}\n")
	os.Remove(filepath.Join(repo, "gone", "package.json"))
	write("none/package.json", `{"name":"fx","version":"1.0.0"}`)
	os.RemoveAll(filepath.Join(repo, "venv", ".venv"))
	installed("99.0.0")
	for _, p := range []string{"pypi/pyyaml", "pypi/urllib3", "pypi/werkzeug", "maven/org.apache.commons/commons-text", "npm/ini", "npm/y18n", "npm/ansi-regex"} {
		want[p] = "fixed"
	}
	check("unknown versions", want)

	write("req/requirements.txt", "Jinja2==3.1.6\nrequests @ https://example.invalid/requests.whl\n-e git+https://example.invalid/fork.git#egg=django\nPyYAML==6.0.3\n")
	write("npm/package-lock.json", lock("mkdirp@0.5.6", "minimist@1.2.8"))
	want["pypi/flask"], want["pypi/jinja2"] = "fixed", "fixed"
	want["npm/minimist"] = "fixed open" // its vulnerabilities; its license is still unknown
	check("removed, pinned, lockfile back", want)
}
