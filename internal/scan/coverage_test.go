package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestUncheckedRequirements(t *testing.T) {
	// What Syft 1.55 put in the SBOM for these lines (checked on a fixture, 2026-10-27): plain == / === pins, with
	// extras, markers, spaces or hashes. It leaves out "==x,!=y", "(==x)", wildcards, ranges, names and URLs.
	sbom := map[string]bool{"flask": true, "pyyaml": true, "foo": true, "requests": true, "pywin32": true, "certifi": true,
		"zope-interface": true, "a": true, "g": true}
	skip := func(string) {}
	for _, c := range []struct {
		name, in    string
		count, urls int
		examples    []string
	}{
		{"pins in the SBOM", "flask==3.0.2\nPyYAML == 6.0.3\nfoo===1.0\nzope.interface==6.0\n", 0, 0, nil},
		{"pins Syft leaves out", "Django==4.2.7,!=4.2.6\nbar (==2.0)\n", 2, 0, []string{"Django", "bar"}},
		{"ranges and bare names", "Flask>=3.0.2,<4\nrequests~=2.31\npytz\nx!=1.0\ny<2\n", 3, 0, []string{"pytz", "x", "y"}},
		{"wildcard", "django==4.*\n", 1, 0, []string{"django"}},
		{"comments and blanks", "# all pinned\n\n  # indented\nflask==3.0.2  # inline comment\nidna>=2 # why\n", 1, 0, []string{"idna"}},
		{"options, -r, -c, hashes", "-r base.txt\n--requirement other.txt\n-c constraints.txt\n--index-url https://example.org/simple\n" +
			"certifi==2024.2.2 \\\n    --hash=sha256:abc \\\n    --hash=sha256:def\nidna \\\n  >=3\n", 1, 0, []string{"idna"}},
		{"editable URLs and paths count, the project itself does not",
			"-e .\n-e ./\n-e .[dev]\n--editable .\n-e git+https://github.com/example/z.git#egg=z\n-e https://example.org/z.zip\n-e ../other\n--editable=./libs/x\n",
			4, 4, []string{"git+https://github.com/example/z.git#egg=z", "https://example.org/z.zip", "../other", "./libs/x"}},
		{"extras", "requests[security,socks]==2.31.0\nuvicorn[standard]>=0.29\ncelery[redis]\n", 2, 0, []string{"uvicorn", "celery"}},
		{"markers", "pywin32==306; sys_platform == \"win32\"\ntomli>=1.1; python_version < \"3.11\"\ndataclasses ; python_version<\"3.7\"\n", 2, 0, []string{"tomli", "dataclasses"}},
		{"URLs and direct references", "pkg @ https://example.org/pkg-1.0.whl\ngit+https://example.org/x.git#egg=x\n./vendor/lib\n", 3, 3,
			[]string{"pkg", "git+https://example.org/x.git#egg=x", "./vendor/lib"}},
		{"a URL whose first token is a name in the SBOM still counts", "flask+https://example.org/x\n", 1, 1, []string{"flask+https://example.org/x"}},
		{"more than 5: count all, 5 examples", "a\nb\nc\nd\ne\nf\ng==1\n", 5, 0, []string{"b", "c", "d", "e", "f"}},
		{"CRLF", "a==1\r\nb>=2\r\n", 1, 0, []string{"b"}},
	} {
		n, urls, ex, err := uncheckedRequirements(strings.NewReader(c.in), sbom, skip)
		if err != nil || n != c.count || urls != c.urls || !slices.Equal(ex, c.examples) {
			t.Errorf("%s: %d %d %q %v, want %d %d %q", c.name, n, urls, ex, err, c.count, c.urls, c.examples)
		}
	}
	if n, _, _, _ := uncheckedRequirements(strings.NewReader("flask==3.0.2\n"), nil, skip); n != 1 { // no SBOM entry, no check
		t.Errorf("pin missing from the SBOM: %d, want 1", n)
	}
	if _, _, _, err := uncheckedRequirements(strings.NewReader(strings.Repeat("a \\\n", 30000)), nil, skip); err == nil {
		t.Error("endless continuation accepted")
	}
	// noVersion gets each unchecked line's package, past the 5 examples and not redacted.
	var names []string
	uncheckedRequirements(strings.NewReader("flask==3.0.2\nZope.Event>=5\nx[y] ; python_version < \"3\"\nMy_Pkg @ https://u:p@example.org/z.whl\n"+
		"-e git+ssh://git@example.org/t/repo.git@feature/x#subdirectory=s&egg=Egg_Name[a]\ngit+https://example.org/t/Some-Repo.git@feature/x\n"+
		"--editable=../libs/local.lib/\nhttps://example.org/a/ruamel.yaml-0.18.6.tar.gz?sig=1#sha256=0\n./w/typing_extensions-4.1-py3-none-any.whl\n-e ..\n"), sbom, func(n string) { names = append(names, n) })
	if want := []string{"zope-event", "x", "my-pkg", "egg-name", "some-repo", "local-lib", "ruamel-yaml", "typing-extensions", ""}; !slices.Equal(names, want) {
		t.Errorf("names without a version %q, want %q", names, want)
	}
	// The fix hint fits the lines: no "pin" advice when only URL / -e lines are unchecked.
	for _, c := range []struct{ in, fix, reason string }{
		{"requests>=2\n", "pin", uncheckedReason},
		{"-e git+https://example.org/z.git#egg=z\n", "", urlReason},
		{"requests>=2\n-e ../x\n", "pin", uncheckedReason + "; 1 of them are URL, path or -e installs, which have no version to pin"},
	} {
		if g, _ := requirementsGap(strings.NewReader(c.in), nil, skip); g.Fix != c.fix || g.Reason != c.reason {
			t.Errorf("%q: fix %q reason %q", c.in, g.Fix, g.Reason)
		}
	}
}

// readSBOM keeps versioned PyPI and Maven components per file (every syft:location), unresolved pom.xml dependencies and
// Grant's package id → purl.
func TestReadSBOM(t *testing.T) {
	sbom := `{"bomFormat":"CycloneDX","components":[
	  {"name":"zope-interface","version":"6.0","purl":"pkg:pypi/zope-interface@6.0","properties":[
	    {"name":"syft:package:foundBy","value":"python-package-cataloger"},{"name":"syft:location:0:path","value":"/server/requirements.txt"}]},
	  {"name":"flask","version":"3.0.2","purl":"pkg:pypi/flask@3.0.2","properties":[
	    {"name":"syft:location:0:path","value":"/server/requirements.txt"},{"name":"syft:location:1:path","value":"/requirements-dev.txt"}]},
	  {"name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15","properties":[{"name":"syft:package:type","value":"npm"},{"name":"syft:location:0:path","value":"/package-lock.json"}]},
	  {"name":"nover","purl":"pkg:pypi/nover","properties":[{"name":"syft:location:0:path","value":"/server/requirements.txt"}]},
	  {"name":"commons-lang3","version":"3.12.0","purl":"pkg:maven/org.apache.commons/commons-lang3@3.12.0","properties":[{"name":"syft:location:0:path","value":"/m/pom.xml"}]},
	  {"name":"junit","version":"[4.0,5.0)","purl":"pkg:maven/junit/junit@%5B4.0%2C5.0%29","properties":[{"name":"syft:location:0:path","value":"/m/pom.xml"}]},
	  {"name":"slf4j-api","version":"UNKNOWN","purl":"pkg:maven/org.slf4j/slf4j-api","properties":[{"name":"syft:location:0:path","value":"/m/pom.xml"}]},
	  {"name":"x","version":"${x.version}","purl":"pkg:maven/g/x@%24%7Bx.version%7D","properties":[{"name":"syft:location:0:path","value":"/m/pom.xml"}]},
	  {"name":"/src/server/requirements.txt","type":"file"}]}`
	idx, err := readSBOM(strings.NewReader(sbom))
	got := idx.versioned
	if err != nil || len(got) != 3 || len(got["server/requirements.txt"]) != 2 || !got["server/requirements.txt"]["zope-interface"] ||
		!got["server/requirements.txt"]["flask"] || len(got["requirements-dev.txt"]) != 1 || !got["requirements-dev.txt"]["flask"] ||
		len(got["m/pom.xml"]) != 1 || !got["m/pom.xml"]["org.apache.commons:commons-lang3"] {
		t.Errorf("versioned = %v, %v", got, err)
	}
	if !slices.Equal(idx.maven["m/pom.xml"], []string{"junit:junit", "org.slf4j:slf4j-api", "g:x"}) || len(idx.maven) != 1 {
		t.Errorf("maven = %v", idx.maven)
	}
	if idx.purls["npm:lodash@4.17.15"] != "pkg:npm/lodash@4.17.15" || len(idx.purls) != 1 {
		t.Errorf("purls = %v", idx.purls)
	}
	if !idx.located["package-lock.json"] || !idx.located["requirements-dev.txt"] || len(idx.located) != 4 {
		t.Errorf("located = %v", idx.located)
	}
	if _, err := readSBOM(strings.NewReader(`{"components":[{"purl":`)); err == nil {
		t.Error("truncated SBOM accepted")
	}
	if pep503("Zope.Interface__x--Y") != "zope-interface-x-y" {
		t.Error(pep503("Zope.Interface__x--Y"))
	}
}

// coverageGaps finds requirements files anywhere but in .git / node_modules, checks each against the SBOM entries
// of that file, reports lockfile-less manifests of other ecosystems and unresolved pom.xml dependencies, and
// only reports files with gaps.
func TestCoverageGaps(t *testing.T) {
	dir := t.TempDir()
	write := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o700)
		os.WriteFile(filepath.Join(dir, p), []byte(s), 0o600)
	}
	write("server/requirements.txt", "flask>=3\nPyYAML==6.0.3\nrequests\nDjango==4.2.7,!=4.2.6\n")
	write("server/requirements-dev.txt", "-r requirements.txt\npytest>=8,<9\nPyYAML==6.0.3\n") // PyYAML is in the SBOM only for the other file
	write("pinned/requirements.txt", "a==1\n-e .\n")
	write("node_modules/x/requirements.txt", "ignored\n")
	write("node_modules/x/package.json", `{"dependencies":{"y":"1"}}`)
	write("notes.txt", "flask\n")
	write("web/package.json", `{"name":"web","dependencies":{"vue":"^3"},"devDependencies":{"vite":"^5"}}`) // no lockfile: a gap
	write("ws/package-lock.json", "{}")
	write("ws/packages/a/package.json", `{"dependencies":{"x":"1"}}`) // workspace: the lockfile is above it
	write("tools/package.json", `{"name":"tools"}`)                   // nothing declared: no gap
	write("tools/package-lock.json", "")                              // nor for its empty lockfile
	write("m/pom.xml", "<project/>")
	write("rs/Cargo.toml", "[dependencies]\nserde = \"1\"\n")
	write("rs/Cargo.lock", "<<<<<<< HEAD\n") // Syft found no package in it: a blind gap
	write("py/pyproject.toml", "[project]\ndependencies = [\"requests\"]\n")
	write("py/setup.cfg", "[options]\ninstall_requires =\n    flask\n")
	write("py/poetry.lock", "") // one gap, though both manifests rely on it
	write("ok/package.json", `{"dependencies":{"vue":"^3"}}`)
	write("ok/yarn.lock", "") // Syft found packages in it
	write("sw/package.json", `{"dependencies":{"vue":"^3"}}`)
	write("sw/npm-shrinkwrap.json", "{}") // Syft does not read it: no lockfile
	conflict := "{\n<<<<<<< HEAD\n  \"version\": \"1.0.1\",\n=======\n  \"version\": \"1.1.0\",\n>>>>>>> release\n"
	write("x/package.json", conflict+`"dependencies": {"lodash": "4"}}`) // unreadable, so it may declare some
	write("x/package-lock.json", conflict+`"packages": {}}`)
	write("y/package.json", conflict+`"dependencies": {"lodash": "4"}}`) // the same with its lockfile deleted
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	got, _, _ := coverageGaps(context.Background(), root, sbomIndex{versioned: map[string]map[string]bool{"server/requirements.txt": {"pyyaml": true}, "pinned/requirements.txt": {"a": true}},
		maven: map[string][]string{"m/pom.xml": {"junit:junit"}}, located: map[string]bool{"ok/yarn.lock": true, "ws/package-lock.json": true}})
	files := []string{}
	for _, g := range got {
		files = append(files, g.File)
	}
	if !slices.Equal(files, []string{"m/pom.xml", "py/poetry.lock", "rs/Cargo.lock", "server/requirements-dev.txt", "server/requirements.txt", "sw/package.json", "web/package.json", "x/package-lock.json", "y/package.json"}) {
		t.Fatalf("gap files %q: %+v", files, got)
	}
	if got[3].Count != 2 || got[4].Count != 3 || !slices.Equal(got[4].Examples, []string{"flask", "requests", "Django"}) ||
		got[4].Ecosystem != "PyPI" || got[4].Reason != uncheckedReason || got[4].Fix != "pin" {
		t.Errorf("requirements gaps: %+v", got[3:5])
	}
	if m := got[0]; m.Ecosystem != "Maven" || m.Count != 1 || m.Reason != mavenReason || m.Fix != "pin" {
		t.Errorf("pom gap: %+v", m)
	}
	for _, l := range got[1:3] {
		if !l.blind || l.Fix != "" || l.Count != 1 || !strings.HasPrefix(l.Reason, "no package found in this lockfile") {
			t.Errorf("empty lockfile gap: %+v", l)
		}
	}
	if got[1].Examples[0] != "requests" || got[2].Ecosystem != "crates.io" || !slices.Equal(got[2].Examples, []string{"serde"}) {
		t.Errorf("empty lockfile gaps: %+v", got[1:3])
	}
	if w := got[6]; w.Ecosystem != "npm" || w.Count != 2 || !slices.Equal(w.Examples, []string{"vue", "vite"}) || w.Fix != "lockfile" || w.blind ||
		!strings.HasPrefix(w.Reason, "no lockfile (package-lock.json, yarn.lock, pnpm-lock.yaml, bun.lock)") {
		t.Errorf("package.json gap: %+v", w)
	}
	if x := got[7]; !x.blind || x.Count != 1 || !strings.Contains(x.Reason, "package.json may declare some") {
		t.Errorf("both files conflicted: %+v", x)
	}
	if y := capGaps(got)[8]; y.blind || y.Count != 1 || y.Ecosystem != "npm" || y.Fix != "lockfile" || y.Examples == nil {
		t.Errorf("conflicted manifest, no lockfile: %+v", y)
	}
	empty, _ := os.OpenRoot(t.TempDir())
	defer empty.Close()
	if g, _, _ := coverageGaps(context.Background(), empty, sbomIndex{}); g == nil || len(g) != 0 { // [] in the API, never null, for a done scan
		t.Errorf("no manifests: %#v", g)
	}
}

// A lockfile Syft found no package in is one blind gap when a manifest in a folder below it declares packages and none
// of the lockfiles covering that manifest was read; the reason names the manifest.
func TestCoverageGapsWorkspace(t *testing.T) {
	const npm, two, broken = `{"dependencies":{"x":"1"}}`, `{"dependencies":{"x":"1","y":"1"}}`, "<<<<<<< HEAD\n"
	const py = "[project]\ndependencies = [\"x\"]\n"
	type tree map[string]string
	for _, c := range []struct {
		name string
		tree tree
		read string   // the lockfile Syft found a package in
		want []string // "<file> <count> <what the reason says about the manifest>"
	}{
		{"one below declares", tree{"package.json": "{}", "package-lock.json": broken, "packages/a/package.json": npm}, "",
			[]string{"package-lock.json 1 packages/a/package.json declares some"}},
		{"two below declare", tree{"package.json": "{}", "package-lock.json": broken, "packages/a/package.json": npm, "packages/b/package.json": two}, "",
			[]string{"package-lock.json 1 packages/a/package.json declares some"}},
		{"two folders up", tree{"w/Cargo.toml": "[workspace]\n", "w/Cargo.lock": broken, "w/deep/a/Cargo.toml": "[dependencies]\nx = \"1\"\n"}, "",
			[]string{"w/Cargo.lock 1 w/deep/a/Cargo.toml declares some"}},
		{"one below not read to its end", tree{"package-lock.json": broken, "packages/a/package.json": broken}, "",
			[]string{"package-lock.json 1 packages/a/package.json may declare some"}},
		{"repaired", tree{"package.json": "{}", "package-lock.json": "{}", "packages/a/package.json": npm}, "package-lock.json", nil},
		{"another kind read beside it", tree{"package-lock.json": broken, "pnpm-lock.yaml": "x", "packages/a/package.json": npm}, "pnpm-lock.yaml", nil},
		{"another one read below it", tree{"package-lock.json": broken, "packages/a/yarn.lock": "x", "packages/a/package.json": npm}, "packages/a/yarn.lock", nil},
		{"another one read for one of two", tree{"package-lock.json": broken, "a/yarn.lock": "x", "a/package.json": npm, "b/package.json": two}, "a/yarn.lock",
			[]string{"package-lock.json 2 b/package.json declares some"}},
		{"nothing declared", tree{"package.json": "{}", "package-lock.json": broken, "packages/a/package.json": "{}"}, "", nil},
		// apps/a comes first in the walk
		{"the top declares too", tree{"package.json": two, "package-lock.json": broken, "apps/a/package.json": npm}, "",
			[]string{"package-lock.json 2 package.json declares some"}},
		{"broken in two folders", tree{"package-lock.json": broken, "a/yarn.lock": broken, "a/package.json": npm, "b/package.json": npm}, "",
			[]string{"a/yarn.lock 1 package.json declares some", "package-lock.json 1 a/package.json declares some"}},
		{"requirements.txt above", tree{"requirements.txt": "", "svc/pyproject.toml": py}, "", nil},
		{"and a broken poetry.lock, for two manifests", tree{"requirements.txt": "", "poetry.lock": broken, "svc/pyproject.toml": py, "svc/setup.cfg": "[options]\ninstall_requires =\n    x\n"}, "",
			[]string{"poetry.lock 1 svc/pyproject.toml declares some"}},
		{"another ecosystem below", tree{"Cargo.lock": broken, "web/package.json": npm, "web/yarn.lock": "x"}, "web/yarn.lock", nil},
		// Syft names each byte that is not UTF-8 as U+FFFD, and a symlink's target
		{"read in a folder named in GBK", tree{"\xc4\xe3/package-lock.json": "{}", "\xc4\xe3/packages/a/package.json": npm}, "\uFFFD\uFFFD/package-lock.json", nil},
		{"broken in a folder named in GBK", tree{"\xc4\xe3/package-lock.json": broken, "\xc4\xe3/packages/a/package.json": npm}, "",
			[]string{"\uFFFD\uFFFD/package-lock.json 1 \uFFFD\uFFFD/packages/a/package.json declares some"}},
		{"read through a symlink", tree{"w/yarn.lock": "-> ../locks/w.lock", "locks/w.lock": "x", "w/a/package.json": npm}, "locks/w.lock", nil},
		{"broken behind a symlink", tree{"w/yarn.lock": "-> ../locks/w.lock", "locks/w.lock": broken, "w/a/package.json": npm}, "",
			[]string{"w/yarn.lock 1 w/a/package.json declares some"}},
		{"only packages of the workspace declared", tree{"pnpm-lock.yaml": "x", "packages/a/package.json": `{"dependencies":{"b":"workspace:*"}}`}, "", nil},
	} {
		dir := t.TempDir()
		for f, body := range c.tree {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0o700)
			if target, ok := strings.CutPrefix(body, "-> "); ok {
				os.Symlink(target, filepath.Join(dir, f))
				continue
			}
			os.WriteFile(filepath.Join(dir, f), []byte(body), 0o600)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		gaps, _, err := coverageGaps(context.Background(), root, sbomIndex{located: map[string]bool{c.read: true}})
		root.Close()
		var got []string
		for _, g := range gaps {
			_, says, _ := strings.Cut(g.Reason, ") while ")
			says, _, _ = strings.Cut(says, " some")
			got = append(got, fmt.Sprintf("%s %d %s some", g.File, g.Count, says))
			if !g.blind || g.Fix != "" || g.Check != "vulnerabilities" || !strings.HasPrefix(g.Reason, "no package found in this lockfile") {
				t.Errorf("%s: %+v", c.name, g)
			}
		}
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, gaps %q, want %q", c.name, err, got, c.want)
		}
	}
}

// Declared dependencies per manifest format, on sample manifest files.
func TestManifestDeps(t *testing.T) {
	for _, c := range []struct {
		file, in string
		want     []string
	}{
		{"package.json", `{"name":"app","dependencies":{"lodash":"^4.17.0","express":"~4.18.0"},"devDependencies":{"jest":"^29.0.0"},` +
			`"optionalDependencies":{"lodash":"^4"},"scripts":{"test":"jest"}}`, []string{"lodash", "express", "jest"}},
		{"package.json", `{"dependencies":{"local":"workspace:^1","x":"1","odd":{"a":["workspace:"]}}}`, []string{"x", "odd"}},
		{"composer.json", `{"require":{"php":">=8.1","ext-json":"*","monolog/monolog":"^3.0"},"require-dev":{"phpunit/phpunit":"^10"}}`,
			[]string{"monolog/monolog", "phpunit/phpunit"}},
		{"Gemfile", "source \"https://rubygems.org\"\ngem \"rails\", \"~> 7.1\"\ngem 'puma'\n  gem(\"pg\")\n# gem \"x\"\ngemspec\n", []string{"rails", "puma", "pg"}},
		{"Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde = { version = \"1\", features = [\"derive\"] }\ntokio = \"1.35\"\n" +
			"[dev-dependencies]\nproptest = \"1\"\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n[dependencies.rand]\nversion = \"0.8\"\n",
			[]string{"serde", "tokio", "proptest", "libc", "rand"}},
		{"Pipfile", "[[source]]\nurl = \"https://pypi.org/simple\"\nname = \"pypi\"\n[packages]\nrequests = \"*\"\n[dev-packages]\npytest = \"==8.0.0\"\n",
			[]string{"requests", "pytest"}},
		{"pyproject.toml", "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n  \"requests>=2.31\",\n  \"flask[async]==3.0.0\", # web\n]\n" +
			"[project.optional-dependencies]\ndev = [\"pytest>=8\", \"ruff\"]\n[dependency-groups]\nlint = [\"mypy\"]\n[tool.ruff]\nline-length = 100\n",
			[]string{"requests", "flask", "pytest", "ruff", "mypy"}},
		// extras in brackets don't end the list
		{"pyproject.toml", "[project]\ndependencies = [\n  \"uvicorn[standard]>=0.30\",\n  'httpx[http2]',\n  \"fastapi\",\n]\n", []string{"uvicorn", "httpx", "fastapi"}},
		{"pyproject.toml", "[tool.poetry]\nname = \"app2\"\n[tool.poetry.dependencies]\npython = \"^3.11\"\ndjango = \"^4.2\"\n" +
			"[tool.poetry.group.dev.dependencies]\nblack = \"^24.0\"\n", []string{"django", "black"}},
		{"pyproject.toml", "[tool.ruff]\nline-length = 100\n", nil},
		{"setup.cfg", "[metadata]\nname = app2\n[options]\ninstall_requires =\n    click>=8\n    attrs==23.1.0\npython_requires = >=3.9\n" +
			"[options.extras_require]\ntest =\n    pytest\n[flake8]\nmax-line-length = 100\n", []string{"click", "attrs", "pytest"}},
		{"build.gradle", "plugins { id 'java' }\ndependencies {\n    implementation 'com.google.guava:guava:32.1.0-jre'\n" +
			"    testImplementation \"junit:junit:4.13.2\"\n    implementation project(':core')\n    implementation(libs.okhttp)\n" +
			"    api(\"org.slf4j:slf4j-api:2.0.9\")\n}\n", []string{"com.google.guava:guava", "junit:junit", "org.slf4j:slf4j-api"}},
		{".csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup>\n<PackageReference Include=\"Newtonsoft.Json\" Version=\"13.*\" />\n" +
			"<PackageReference Include=\"Serilog\"><Version>3.1.1</Version></PackageReference></ItemGroup></Project>", []string{"Newtonsoft.Json", "Serilog"}},
	} {
		got, err := lockManifests[c.file].deps(strings.NewReader(c.in))
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %q %v, want %q", c.file, got, err, c.want)
		}
	}
}

// foldOf checks gaps: want per-file gaps, then one "." fold counting the rest, blind as wanted.
func foldOf(t *testing.T, what string, gaps []coverageGap, want, count int, blind bool) {
	t.Helper()
	if len(gaps) != want+1 {
		t.Fatalf("%s: %d gaps, want %d and a fold", what, len(gaps), want)
	}
	if f := gaps[want]; f.File != "." || f.Count != count || f.blind != blind || f.Reason != fmt.Sprintf(moreGapsReason, count) {
		t.Errorf("%s: fold %+v, want count %d, blind %v", what, f, count, blind)
	}
}

// Past maxHeldGaps per-file gaps a manifest walk folds the rest into one "." gap, blind once an empty lockfile's is
// folded, so the dependency findings then all stay open.
func TestCoverageGapsHeld(t *testing.T) {
	defer func(n int) { maxHeldGaps = n }(maxHeldGaps)
	maxHeldGaps = 10
	dir := t.TempDir()
	for i := range 15 {
		d := filepath.Join(dir, fmt.Sprintf("a%02d", i))
		os.Mkdir(d, 0o700)
		os.WriteFile(filepath.Join(d, "Gemfile"), []byte("gem \"rails\"\n"), 0o600)
	}
	for i := range 3 { // an empty lockfile: a blind gap
		d := filepath.Join(dir, fmt.Sprintf("b%02d", i))
		os.Mkdir(d, 0o700)
		os.WriteFile(filepath.Join(d, "Gemfile"), []byte("gem \"rails\"\n"), 0o600)
		os.WriteFile(filepath.Join(d, "Gemfile.lock"), nil, 0o600)
	}
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	gaps, _, err := coverageGaps(context.Background(), root, sbomIndex{})
	if err != nil {
		t.Fatal(err)
	}
	foldOf(t, "18 manifests", gaps, 10, 8, true)
	if gaps[10].Check != "vulnerabilities" {
		t.Errorf("fold check %q", gaps[10].Check)
	}
}

// Past maxHeldPaths bytes of held manifest, lockfile and lookup paths the walk gives one blind "." gap, so every
// dependency finding stays open: many long folder names, one manifest at the bottom of a deep chain (its lockfile
// lookup holds a key per folder above it), many packages without a version in one file, the same few in many files, and
// a broken lockfile in every folder above a manifest.
func TestCoverageGapsHeldPaths(t *testing.T) {
	defer func(n int) { maxHeldPaths = n }(maxHeldPaths)
	wide, deep, names, files, locks := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	var reqs strings.Builder
	for i := range 200 {
		fmt.Fprintf(&reqs, "p%d\n", i)
	}
	os.WriteFile(filepath.Join(names, "requirements.txt"), []byte(reqs.String()), 0o600)
	for i := range 20 {
		os.WriteFile(filepath.Join(files, fmt.Sprintf("requirements%d.txt", i)), []byte("a\nb\nc\n"), 0o600)
	}
	d := locks
	for range 20 {
		d = filepath.Join(d, "d")
		os.Mkdir(d, 0o700)
		os.WriteFile(filepath.Join(d, "Gemfile.lock"), nil, 0o600)
	}
	os.Mkdir(filepath.Join(d, "d"), 0o700)
	os.WriteFile(filepath.Join(d, "d", "Gemfile"), []byte("gem \"rails\"\n"), 0o600)
	for i := range 20 {
		d := filepath.Join(wide, fmt.Sprintf("%s%02d", strings.Repeat("g", 200), i))
		os.Mkdir(d, 0o700)
		os.WriteFile(filepath.Join(d, "Gemfile"), []byte("gem \"rails\"\n"), 0o600)
	}
	d = deep
	for range 100 {
		d = filepath.Join(d, "dddddddddd")
	}
	os.MkdirAll(d, 0o700)
	os.WriteFile(filepath.Join(d, "Gemfile"), []byte("gem \"rails\"\n"), 0o600)
	for _, c := range []struct {
		dir string
		max int
	}{{wide, 1000}, {deep, 10_000}, {names, 10_000}, {files, 5000}, {locks, 8000}} {
		maxHeldPaths = c.max
		root, _ := os.OpenRoot(c.dir)
		gaps, _, err := coverageGaps(context.Background(), root, sbomIndex{versioned: map[string]map[string]bool{"x": {"a": true, "b": true, "c": true}}})
		root.Close()
		if err != nil || len(gaps) != 1 || gaps[0].File != "." || !gaps[0].blind || gaps[0].Check != "vulnerabilities" {
			t.Errorf("cap %d: %v %+v", c.max, err, gaps)
		}
	}
}
