package scan

import (
	"context"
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
		n, urls, ex, err := uncheckedRequirements(strings.NewReader(c.in), sbom)
		if err != nil || n != c.count || urls != c.urls || !slices.Equal(ex, c.examples) {
			t.Errorf("%s: %d %d %q %v, want %d %d %q", c.name, n, urls, ex, err, c.count, c.urls, c.examples)
		}
	}
	if n, _, _, _ := uncheckedRequirements(strings.NewReader("flask==3.0.2\n"), nil); n != 1 { // no SBOM entry, no check
		t.Errorf("pin missing from the SBOM: %d, want 1", n)
	}
	if _, _, _, err := uncheckedRequirements(strings.NewReader(strings.Repeat("a \\\n", 30000)), nil); err == nil {
		t.Error("endless continuation accepted")
	}
	// The fix hint fits the lines: no "pin" advice when only URL / -e lines are unchecked.
	for _, c := range []struct{ in, fix, reason string }{
		{"requests>=2\n", "pin", uncheckedReason},
		{"-e git+https://example.org/z.git#egg=z\n", "", urlReason},
		{"requests>=2\n-e ../x\n", "pin", uncheckedReason + "; 1 of them are URL, path or -e installs, which have no version to pin"},
	} {
		if g, _ := requirementsGap(strings.NewReader(c.in), nil); g.Fix != c.fix || g.Reason != c.reason {
			t.Errorf("%q: fix %q reason %q", c.in, g.Fix, g.Reason)
		}
	}
}

// readSBOM keeps versioned PyPI components per file (every syft:location), unresolved pom.xml dependencies and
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
	got := idx.pypi
	if err != nil || len(got) != 2 || len(got["server/requirements.txt"]) != 2 || !got["server/requirements.txt"]["zope-interface"] ||
		!got["server/requirements.txt"]["flask"] || len(got["requirements-dev.txt"]) != 1 || !got["requirements-dev.txt"]["flask"] {
		t.Errorf("pypi = %v, %v", got, err)
	}
	if !slices.Equal(idx.maven["m/pom.xml"], []string{"junit:junit", "org.slf4j:slf4j-api", "g:x"}) || len(idx.maven) != 1 {
		t.Errorf("maven = %v", idx.maven)
	}
	if idx.purls["npm:lodash@4.17.15"] != "pkg:npm/lodash@4.17.15" || len(idx.purls) != 1 {
		t.Errorf("purls = %v", idx.purls)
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
	write("m/pom.xml", "<project/>")
	write("rs/Cargo.toml", "[dependencies]\nserde = \"1\"\n")
	write("rs/Cargo.lock", "")
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	got, _ := coverageGaps(context.Background(), root, sbomIndex{pypi: map[string]map[string]bool{"server/requirements.txt": {"pyyaml": true}, "pinned/requirements.txt": {"a": true}},
		maven: map[string][]string{"m/pom.xml": {"junit:junit"}}})
	files := []string{}
	for _, g := range got {
		files = append(files, g.File)
	}
	if !slices.Equal(files, []string{"m/pom.xml", "server/requirements-dev.txt", "server/requirements.txt", "web/package.json"}) {
		t.Fatalf("gap files %q: %+v", files, got)
	}
	if got[1].Count != 2 || got[2].Count != 3 || !slices.Equal(got[2].Examples, []string{"flask", "requests", "Django"}) ||
		got[2].Ecosystem != "PyPI" || got[2].Reason != uncheckedReason || got[2].Fix != "pin" {
		t.Errorf("requirements gaps: %+v", got[1:3])
	}
	if m := got[0]; m.Ecosystem != "Maven" || m.Count != 1 || m.Reason != mavenReason || m.Fix != "pin" {
		t.Errorf("pom gap: %+v", m)
	}
	if w := got[3]; w.Ecosystem != "npm" || w.Count != 2 || !slices.Equal(w.Examples, []string{"vue", "vite"}) || w.Fix != "lockfile" ||
		!strings.HasPrefix(w.Reason, "no lockfile (package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock)") {
		t.Errorf("package.json gap: %+v", w)
	}
	empty, _ := os.OpenRoot(t.TempDir())
	defer empty.Close()
	if g, _ := coverageGaps(context.Background(), empty, sbomIndex{}); g == nil || len(g) != 0 { // [] in the API, never null, for a done scan
		t.Errorf("no manifests: %#v", g)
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
