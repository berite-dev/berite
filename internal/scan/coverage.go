package scan

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// coverageGap is one manifest whose declared dependencies the scan could not check, or one lockfile whose package
// licenses it could not check.
type coverageGap struct {
	File      string   `json:"file"`              // relative to the scanned dir; "" for cloud
	Check     string   `json:"check"`             // "vulnerabilities", "licenses", "code" (a file or package dir SAST could not fully check), "secrets" (a secrets scanner out of memory or unfinished), "dast" (a scanner did not check everything) or "cloud"
	Scanner   string   `json:"scanner,omitempty"` // secrets: the scanner (gitleaks, betterleaks) whose results are missing; dast: the one that did not check everything
	Service   string   `json:"service,omitempty"` // cloud: the provider's service (s3, ec2, …) whose checks could not read (all of) its data
	Ecosystem string   `json:"ecosystem"`         // cloud: AWS, Azure or GCP
	Count     int      `json:"count"`
	Examples  []string `json:"examples"` // first ≤ 5 names, file order
	Reason    string   `json:"reason"`
	Fix       string   `json:"fix"` // "pin": exact versions would fix it; "lockfile": a lockfile would; "": nothing to pin (URLs, -e); Go gaps a module cache would close: a sentence (goFix)
	blind     bool     // code: the scanner did not check File at all; vulnerabilities: a lockfile with no package. Its earlier findings stay open. iac: File's ignore reaches other files, so Trivy's stay open in all
}

const (
	uncheckedReason = "not in the SBOM with an exact version (a plain == pin), so it was not matched against the vulnerability data and its earlier findings stay open"
	urlReason       = "installed from a URL, a path or in editable mode (-e), so there is no version to match against the vulnerability data and its earlier findings stay open"
	mavenReason     = "no resolved version (missing, set by a parent POM or BOM, an undefined property or a range), so it was not matched against the vulnerability data and its earlier findings stay open"
	noLockReason    = "no lockfile (%s) in this folder or above it, so the installed versions are unknown and were not matched against the vulnerability data; earlier findings in a deleted lockfile stay open"
	emptyLockReason = "no package found in this lockfile (a merge conflict, a syntax error, or only development packages, which some lockfile readers skip) while %s, so they were not matched against the vulnerability data and earlier findings in it stay open"
)

// lockManifests are manifests that declare ranges and leave the resolved versions to a lockfile. Syft reads
// only the lockfile, so a manifest without one is not checked at all. A lockfile in the same dir or any dir above it
// (npm/Cargo workspaces) counts. shortcut: an unrelated lockfile higher up also counts; fine for one-project repos.
var lockManifests = map[string]struct {
	ecosystem string
	locks     []string
	deps      func(io.Reader) ([]string, error)
}{
	// Only lockfiles Syft reads: npm-shrinkwrap.json and pylock.toml give it no package, so they check nothing.
	"package.json":     {"npm", []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}, jsonDeps("dependencies", "devDependencies", "optionalDependencies")},
	"composer.json":    {"Packagist", []string{"composer.lock"}, jsonDeps("require", "require-dev")},
	"Gemfile":          {"RubyGems", []string{"Gemfile.lock"}, gemfileDeps},
	"Cargo.toml":       {"crates.io", []string{"Cargo.lock"}, tomlDeps},
	"Pipfile":          {"PyPI", []string{"Pipfile.lock"}, tomlDeps},
	"pyproject.toml":   {"PyPI", []string{"poetry.lock", "uv.lock", "pdm.lock", "requirements.txt"}, tomlDeps},
	"setup.cfg":        {"PyPI", []string{"poetry.lock", "uv.lock", "pdm.lock", "requirements.txt"}, setupCfgDeps},
	"build.gradle":     {"Maven", []string{"gradle.lockfile"}, gradleDeps},
	"build.gradle.kts": {"Maven", []string{"gradle.lockfile"}, gradleDeps},
	".csproj":          {"NuGet", []string{"packages.lock.json"}, nugetDeps}, // by extension, like .fsproj / .vbproj
}

// maxManifest caps how much of one manifest is read; a bigger one is checked up to there (logged).
const maxManifest = 4 << 20

// maxHeldPaths caps the bytes of manifest and lockfile paths (and lockfile lookups) and of unknownVersions coverageGaps
// holds: a hostile tree can hold a manifest in every one of many long-named folders. A var for the tests.
var maxHeldPaths = 8 << 20

// unknownVersions is what a tree declares without a version the scan could check: an earlier finding on it that is no
// longer reported may not be fixed.
type unknownVersions struct {
	// file → depNames of its requirements or pom.xml dependencies without an exact version, if some file has one; "" →
	// those no file has one of
	names map[string]map[string]bool
	dirs  map[string]bool            // lockManifests key \0 dir: at or below dir, one declares packages and no lockfile Syft read covers it
	locks map[string]bool            // the lockfiles still there
	known map[string]map[string]bool // sbomIndex.versioned
}

// covers reports whether an earlier finding on purl in file must stay open: its package is declared without a version in
// file, or anywhere while no file has one, or file is a deleted lockfile of a manifest that still declares packages.
// shortcut: a finding has one file, so a second one that had the package too and lost its version is not
// noticed once the first has a safe one; store every file of a finding if that matters.
func (u unknownVersions) covers(file, purl string) bool {
	if n := depName(purl); u.names[""][n] || u.names[file][n] && !u.known[file][n] {
		return true
	}
	if u.locks[file] {
		return false
	}
	for kind, m := range lockManifests {
		if slices.Contains(m.locks, path.Base(file)) && u.dirs[kind+"\x00"+path.Dir(file)] {
			return true
		}
	}
	return false
}

// coverageGaps walks the dir the scanners saw for manifests with dependencies they did not check: requirements
// files against the SBOM, lockfile-less manifests of other ecosystems, lockfiles next to them (or above them, if none
// that covers them was read) the SBOM has no package from (blind) and pom.xml dependencies Syft could not
// resolve. One entry per file, up to maxHeldGaps (heldGaps). A file that cannot be read is logged. Lockfiles are noted in the same walk, so a deep
// tree costs one pass and not a lookup per ancestor; it stops when ctx ends. Past maxHeldPaths it is one blind "."
// gap, so every dependency finding stays open; else unknown says which do. shortcut: os.Root opens each dir from the
// root, so a walk costs depth² opens (seconds at the deepest path Linux allows); walk with per-dir roots if that matters.
func coverageGaps(ctx context.Context, root *os.Root, idx sbomIndex) (gaps []coverageGap, unknown unknownVersions, err error) {
	var files []string         // manifests, in walk order
	locks := map[string]bool{} // every lockfile path
	size := 0                  // bytes of files, locks, memo, exact, above and unknown
	tooMany := []coverageGap{{File: ".", Check: "vulnerabilities", Count: 1, Examples: []string{}, blind: true,
		Reason: fmt.Sprintf("over %d MB of manifest and lockfile paths and package names without a version, so Berite did not check them: earlier findings stay open", maxHeldPaths>>20)}}
	err = walkRoot(root, ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			slog.Warn("coverage walk", "path", p, "err", err)
			return nil
		case size > maxHeldPaths:
			return fs.SkipAll
		case d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules"):
			return fs.SkipDir
		case lockNames[d.Name()]:
			f := reported(p)
			locks[f], size = true, size+len(f)
			if d.Type()&fs.ModeSymlink != 0 { // Syft names its target
				if t, err := root.Readlink(p); err == nil && idx.located[reported(path.Join(path.Dir(p), t))] {
					idx.located[f] = true
				}
			}
		}
		name, ext := d.Name(), path.Ext(d.Name())
		if _, ok := lockManifests[name]; d.Type().IsRegular() && (ok || name == "pom.xml" || ext == ".csproj" || ext == ".fsproj" ||
			ext == ".vbproj" || strings.Contains(name, "requirements") && ext == ".txt") {
			files, size = append(files, p), size+len(p)
		}
		return nil
	})
	if err != nil {
		return nil, unknown, err
	}
	held := heldGaps{list: []coverageGap{}} // a tree can hold a manifest in every folder
	memo := map[string]bool{}
	emptyGap := map[string]bool{} // lockfiles with a gap already (pyproject.toml and setup.cfg share theirs)
	var above []coverageGap       // on lockfiles in a folder above the manifest
	unknown = unknownVersions{names: map[string]map[string]bool{}, dirs: map[string]bool{}, locks: locks, known: idx.versioned}
	exact := map[string]bool{} // the depNames some file has an exact version of
	for _, names := range idx.versioned {
		for n := range names {
			exact[n] = true
		}
	}
	size += 64 * len(exact) // 64: a map entry, as names are short and many
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, unknown, err
		}
		if size > maxHeldPaths {
			break
		}
		p := reported(file)
		noVersion := func(name string) {
			f := ""
			if exact[name] {
				f = p
			}
			if name == "" || unknown.names[f][name] || size > maxHeldPaths {
				return
			}
			if unknown.names[f] == nil {
				unknown.names[f] = map[string]bool{}
				size += 256 + len(f) // 256: a small map
			}
			unknown.names[f][strings.Clone(name)] = true // name may be part of a long line
			size += 64 + len(name)
		}
		name := path.Base(p)
		switch ext := path.Ext(name); {
		case strings.Contains(name, "requirements") && ext == ".txt":
			if g, _ := readGap(root, file, func(r io.Reader) (coverageGap, error) { return requirementsGap(r, idx.versioned[p], noVersion) }); g.Count > 0 {
				held.add(g)
			}
		case name == "pom.xml":
			for _, n := range idx.maven[p] {
				noVersion(n)
			}
			if len(idx.maven[p]) > 0 {
				ex := idx.maven[p][:min(5, len(idx.maven[p]))]
				held.add(coverageGap{File: p, Ecosystem: "Maven", Count: len(idx.maven[p]), Examples: ex, Reason: mavenReason, Fix: "pin"})
			}
		default:
			if ext == ".fsproj" || ext == ".vbproj" || ext == ".csproj" {
				name = ".csproj"
			}
			m, ok := lockManifests[name]
			if !ok {
				continue
			}
			// A lockfile Syft found no package in (a merge conflict, a syntax error) checked nothing. A
			// requirements.txt is checked line by line above.
			emptyIn := func(dir string) (empty []string) {
				for _, l := range m.locks {
					if lp := path.Join(dir, l); locks[lp] && !idx.located[lp] && !emptyGap[lp] && l != "requirements.txt" {
						empty = append(empty, lp)
					}
				}
				return empty
			}
			empty := emptyIn(path.Dir(p))
			found := len(empty) == 0 && hasLock(locks, memo, &size, name, path.Dir(p), m.locks)
			// read: Syft has packages from one of them, so what a deleted one of another kind listed is really gone
			read := (found || len(empty) > 0) && hasLock(idx.located, memo, &size, "read "+name, path.Dir(p), m.locks)
			if found && read || size > maxHeldPaths { // past the cap neither answer counts
				continue
			}
			g, err := readGap(root, file, func(r io.Reader) (coverageGap, error) {
				names, err := m.deps(r)
				return coverageGap{Ecosystem: m.ecosystem, Count: len(names), Examples: slices.Clone(names[:min(5, len(names))])}, err // a copy, not all the names
			})
			// Nothing declared: an empty or missing lockfile is right. A manifest not read to its end (a merge conflict)
			// may declare some, so it stays a gap.
			if g.Count == 0 && err == nil {
				continue
			}
			declares := " declares some"
			if err != nil {
				g.Ecosystem, g.Count, declares = m.ecosystem, max(g.Count, 1), " may declare some (it could not be read to its end)"
			}
			emptyGapOn := func(lp, manifest string) coverageGap {
				return coverageGap{File: lp, Ecosystem: g.Ecosystem, Count: g.Count, Examples: g.Examples, Reason: fmt.Sprintf(emptyLockReason, manifest+declares), blind: true}
			}
			if !read {
				for d := path.Dir(p); size <= maxHeldPaths; d = path.Dir(d) {
					k := name + "\x00" + d
					if unknown.dirs[k] {
						break // and so the lockfiles from d up have their gaps
					}
					unknown.dirs[k], size = true, size+len(k)
					if d == path.Dir(p) {
						continue
					}
					for _, lp := range emptyIn(d) {
						above, size = append(above, emptyGapOn(lp, p)), size+512+len(p) // 512: a gap and its reason, which holds p
					}
				}
			}
			if !found && len(empty) == 0 {
				g.Fix, g.Reason = "lockfile", fmt.Sprintf(noLockReason, strings.Join(m.locks, ", "))
				held.add(g)
			}
			for _, lp := range empty {
				emptyGap[lp] = true
				held.add(emptyGapOn(lp, path.Base(p)))
			}
		}
	}
	for _, g := range above { // last, so a manifest beside the lockfile names its own packages
		if !emptyGap[g.File] {
			emptyGap[g.File] = true
			held.add(g)
		}
	}
	if size > maxHeldPaths {
		return tooMany, unknownVersions{}, nil
	}
	for i := range held.list {
		held.list[i].Check = "vulnerabilities"
	}
	return held.list, unknown, nil
}

// reported is p as Syft's JSON, and so a finding, names it: each byte that is not UTF-8 is one U+FFFD.
func reported(p string) string { return string([]rune(p)) }

// lockNames is every lockfile name in lockManifests.
var lockNames = func() map[string]bool {
	m := map[string]bool{}
	for _, v := range lockManifests {
		for _, l := range v.locks {
			m[l] = true
		}
	}
	return m
}()

// readGap opens p under root and runs read on its first maxManifest bytes; err = p was not read to its end.
func readGap(root *os.Root, p string, read func(io.Reader) (coverageGap, error)) (g coverageGap, err error) {
	f, err := root.Open(p)
	if err != nil {
		slog.Warn("coverage open", "path", p, "err", err)
		return coverageGap{File: p}, err
	}
	defer f.Close()
	g, err = read(io.LimitReader(f, maxManifest))
	if err != nil {
		slog.Warn("coverage read", "path", p, "err", err) // what was read up to the error is kept
	}
	g.File = p
	return g, err
}

// hasLock reports whether one of names is a lockfile (in locks) in dir or a dir above it, up to the scanned root.
// memo keeps the answer per manifest kind and dir, so each dir is looked at once; size counts its key bytes.
func hasLock(locks, memo map[string]bool, size *int, kind, dir string, names []string) bool {
	k := kind + "\x00" + dir
	if v, ok := memo[k]; ok {
		return v
	}
	if *size += len(k); *size > maxHeldPaths { // past the cap the caller gives up
		return false
	}
	v := slices.ContainsFunc(names, func(l string) bool { return locks[path.Join(dir, l)] }) ||
		dir != "." && hasLock(locks, memo, size, kind, path.Dir(dir), names)
	memo[k] = v
	return v
}

// maxGapsJSON caps a scan's stored coverage gaps, in JSON bytes: a hostile tree can give one gap per file, and the API
// reads the row whole.
const maxGapsJSON = 64 << 10

const moreGapsReason = "and %d more gaps like the ones listed: Berite does not list them all, to keep the scan small"

// capGaps keeps the whole-scan (".") gaps, then the per-file ones, in order while the JSON fits in maxGapsJSON (less
// room for the folds); the rest fold into one "." gap per check (iac: and ecosystem) whose count adds up theirs. A "."
// gap is sized by the input too (an SBOM's uploader), so it gets the budget first but not past it.
func capGaps(gaps []coverageGap) []coverageGap {
	for i := range gaps { // names from the tree: a NUL (\u0000) or invalid UTF-8 would make Postgres refuse the save
		gaps[i].File, gaps[i].Reason = inert(gaps[i].File), inert(gaps[i].Reason) // a reason can quote source (Opengrep)
		if gaps[i].Examples == nil {
			gaps[i].Examples = []string{} // [] in the API, never null: the app maps over it
		}
		for j, e := range gaps[i].Examples {
			gaps[i].Examples[j] = inert(e)
		}
	}
	size := 2 // []
	keep := make([]bool, len(gaps))
	for _, whole := range []bool{true, false} {
		for i, g := range gaps {
			if n := jsonLen(g) + 1; (g.File == ".") == whole && size+n <= maxGapsJSON-4<<10 {
				size, keep[i] = size+n, true
			}
		}
	}
	out := []coverageGap{}
	folds := map[[2]string]int{} // check, ecosystem → index in out
	files := map[int]int{}       // index in out → gaps folded into it
	for k, g := range gaps {
		if keep[k] {
			out = append(out, g)
			continue
		}
		by := [2]string{g.Check}
		if g.Check == "iac" { // one without an ecosystem is Trivy's and makes a PR/MR's status an error, Opengrep's must not
			by[1] = g.Ecosystem
		}
		i, ok := folds[by]
		if !ok {
			i, folds[by] = len(out), len(out)
			out = append(out, coverageGap{File: ".", Check: g.Check, Ecosystem: by[1], Examples: []string{}})
		}
		out[i].Count += g.Count
		files[i]++
	}
	for i, n := range files {
		out[i].Reason = fmt.Sprintf(moreGapsReason, n)
	}
	return out
}

// maxHeldGaps caps the per-file gaps one list holds while a scan collects them: a hostile tree can give one per file,
// and capGaps stores far fewer. A var for the tests.
var maxHeldGaps = 5000

// heldGaps collects a list of gaps, at most maxHeldGaps per-file ones: each one more folds into one "." gap of the
// first folded one's check, blind when a folded one is, so then its scanner's earlier findings all stay open.
type heldGaps struct {
	list      []coverageGap
	files, at int
}

func (h *heldGaps) add(g coverageGap) {
	if g.File != "." {
		h.files++
	}
	if g.File == "." || h.files <= maxHeldGaps {
		h.list = append(h.list, g)
		return
	}
	if h.files == maxHeldGaps+1 {
		h.at, h.list = len(h.list), append(h.list, coverageGap{File: ".", Check: g.Check, Examples: []string{}})
	}
	f := &h.list[h.at]
	f.Count, f.blind, f.Reason = f.Count+g.Count, f.blind || g.blind, fmt.Sprintf(moreGapsReason, h.files-maxHeldGaps)
}

func jsonLen(g coverageGap) int {
	b, _ := json.Marshal(g)
	return len(b)
}

// requirementsGap checks one pip requirements file against its SBOM entries; noVersion gets every unchecked name. The
// fix hint is "pin" unless every unchecked line is a URL, path or -e install (those have no version to pin).
func requirementsGap(r io.Reader, inSBOM map[string]bool, noVersion func(string)) (coverageGap, error) {
	n, urls, ex, err := uncheckedRequirements(r, inSBOM, noVersion)
	g := coverageGap{Ecosystem: "PyPI", Count: n, Examples: ex, Reason: uncheckedReason, Fix: "pin"}
	switch {
	case urls == n:
		g.Reason, g.Fix = urlReason, ""
	case urls > 0:
		g.Reason += fmt.Sprintf("; %d of them are URL, path or -e installs, which have no version to pin", urls)
	}
	return g, err
}

// sbomIndex is what coverage and the license adapter need from the scan's SBOM, read in one streamed pass.
type sbomIndex struct {
	versioned map[string]map[string]bool // file → depNames of the components recorded with a version
	maven     map[string][]string        // pom.xml → depNames of dependencies Syft could not resolve a version for
	purls     map[string]string          // pkgKey of a component → its purl
	// files where at least one component has a license; Syft keeps one component per location, Grant 0.7+
	// merges them, so only the SBOM tells pnpm-lock.yaml's own data from a package-lock.json's.
	licensed map[string]bool
	located  map[string]bool // files at least one component was found in
}

// purlOf is the purl of the component Grant reported as l, "" if the SBOM has none. Keyed with the group (a Maven
// groupId), as Grant names com.a:utils and org.b:utils both utils.
func (idx sbomIndex) purlOf(l licReport) string {
	return idx.purls[pkgKey(l.typ, l.group, l.name, l.version)]
}

func pkgKey(typ, group, name, version string) string {
	if group != "" {
		name = group + "/" + name
	}
	return typ + ":" + name + "@" + version
}

// grantGroup is the group Grant names a component's package by: for Maven, the purl's namespace when the SBOM gives no
// group (an SPDX upload has none), and none when it equals the name (Grant lists args4j:args4j as args4j).
func grantGroup(group, name, purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:maven/")
	if !ok {
		return group
	}
	if ns, _, ok := strings.Cut(rest, "/"); ok && group == "" {
		group, _ = url.PathUnescape(ns)
	}
	if group == name {
		return ""
	}
	return group
}

// readSBOM stream-reads a CycloneDX SBOM. Syft leaves out of the PyPI set what it cannot pin: ranges, bare
// names, URLs, "==1,!=2". For pom.xml it records unresolved versions as "", "${…}" or a range.
// shortcut: purls holds one entry per component (a few hundred bytes each); fine for repo SBOMs.
func readSBOM(r io.Reader) (sbomIndex, error) {
	idx := sbomIndex{versioned: map[string]map[string]bool{}, maven: map[string][]string{}, purls: map[string]string{},
		licensed: map[string]bool{}, located: map[string]bool{}}
	err := jsonstream.Each(r, func(dec *json.Decoder) error {
		var c struct {
			Name, Version, Group string
			PURL                 string `json:"purl"`
			Properties           []struct{ Name, Value string }
			Licenses             []struct {
				License    struct{ ID, Name string }
				Expression string
			}
		}
		if err := dec.Decode(&c); err != nil {
			return err
		}
		var files []string
		for _, p := range c.Properties {
			if strings.HasPrefix(p.Name, "syft:location:") && strings.HasSuffix(p.Name, ":path") {
				files = append(files, strings.TrimPrefix(p.Value, "/"))
				idx.located[files[len(files)-1]] = true
			} else if p.Name == "syft:package:type" && c.PURL != "" {
				idx.purls[pkgKey(p.Value, grantGroup(c.Group, c.Name, c.PURL), c.Name, c.Version)] = c.PURL
			}
		}
		for _, l := range c.Licenses {
			if !unknownLicense(strings.TrimSpace(cmp.Or(l.License.ID, l.License.Name, l.Expression))) {
				for _, f := range files {
					idx.licensed[f] = true
				}
			}
		}
		name := depName(c.PURL)
		if name == "" {
			return nil
		}
		// Syft writes an unresolved Maven version as "UNKNOWN" with a versionless purl, a range as the literal "[4.0,5.0)".
		_, version, _ := strings.Cut(c.PURL, "@")
		known := version != "" && !strings.Contains(c.Version, "${") && !strings.HasPrefix(c.Version, "[") && !strings.HasPrefix(c.Version, "(")
		for _, f := range files {
			if !known {
				if path.Base(f) == "pom.xml" {
					idx.maven[f] = append(idx.maven[f], name)
				}
				continue
			}
			if idx.versioned[f] == nil {
				idx.versioned[f] = map[string]bool{}
			}
			idx.versioned[f][name] = true
		}
		return nil
	}, "components")
	return idx, err
}

// depName is what a package is declared as: the PEP 503 name of a PyPI purl, "group:artifact" of a Maven one, "" for
// other types.
func depName(purl string) string {
	typ, name, _ := strings.Cut(strings.TrimPrefix(versionless(purl), "pkg:"), "/")
	switch typ {
	case "pypi":
		return name
	case "maven":
		return strings.Replace(name, "/", ":", 1)
	}
	return ""
}

// pep503 normalizes a Python package name: lower case, each run of "-", "_", "." becomes one "-".
func pep503(name string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(name), func(c rune) bool { return c == '-' || c == '_' || c == '.' }), "-")
}

// uncheckedRequirements stream-reads a pip requirements file and counts the requirements whose name is not in
// inSBOM (PEP 503 names), with the first 5 names; urls = how many of them are URLs, paths or editable installs
// (always counted, except "-e ." = the project itself). Comments, blank lines and the other option lines
// (-r, -c, --hash, --index-url …) are skipped; extras and environment markers are allowed. A trailing backslash
// continues the line. noVersion gets the PEP 503 name of each one counted, for a URL or path the likely one ("" if none).
// shortcut: a line over 64 KiB ends the file with bufio.ErrTooLong; no real requirements file has one.
func uncheckedRequirements(r io.Reader, inSBOM map[string]bool, noVersion func(string)) (count, urls int, examples []string, err error) {
	sc := bufio.NewScanner(r)
	var line string
	for sc.Scan() {
		line += sc.Text()
		if strings.HasSuffix(line, `\`) {
			if len(line) > bufio.MaxScanTokenSize { // endless continuation: same cap as one line
				return count, urls, examples, bufio.ErrTooLong
			}
			line = strings.TrimSuffix(line, `\`) + " "
			continue
		}
		req := strings.TrimSpace(cutComment(line))
		line = ""
		var name string
		if target, ok := editable(req); ok {
			if base, _, _ := strings.Cut(target, "["); target == "" || strings.TrimSuffix(base, "/") == "." {
				continue
			}
			name, _, _ = strings.Cut(target, " ")
			urls++
			noVersion(urlName(name))
		} else {
			if req == "" || req[0] == '-' {
				continue
			}
			req, _, _ = strings.Cut(req, ";") // environment marker
			i := strings.IndexFunc(req, func(c rune) bool {
				return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.')
			})
			if i < 0 {
				i = len(req)
			}
			var spec string
			name, spec = req[:i], strings.TrimSpace(req[i:])
			if strings.HasPrefix(spec, "[") { // extras
				if j := strings.IndexByte(spec, ']'); j >= 0 {
					spec = strings.TrimSpace(spec[j+1:])
				}
			}
			if name == "" || spec != "" && !strings.ContainsAny(spec[:1], "<>=!~@(") { // a URL or path, not a name
				name, _, _ = strings.Cut(req, " ")
				urls++
				noVersion(urlName(name))
			} else if strings.HasPrefix(spec, "@") { // name @ url
				urls++
				noVersion(pep503(name))
			} else if inSBOM[pep503(name)] {
				continue
			} else {
				noVersion(pep503(name))
			}
		}
		count++
		if len(examples) < 5 {
			// a URL install can carry credentials, in a token form scrub does not know
			name = scrub(urlUserinfo.ReplaceAllString(name, "${1}[redacted]@"))
			examples = append(examples, strings.ToValidUTF8(name[:min(len(name), 100)], ""))
		}
	}
	return count, urls, examples, sc.Err()
}

// urlName is the PEP 503 name of the package a URL or path install most likely gives: its #egg=, else the repo or file
// it ends in, without the version ("…/flask.git@v1", "./wheels/Flask-0.12-py3-none-any.whl").
func urlName(target string) string {
	target, fragment, _ := strings.Cut(target, "#")
	if _, egg, ok := strings.Cut("&"+fragment, "&egg="); ok {
		target = egg
	}
	target, _, _ = strings.Cut(target, ".git@")
	return pep503(distName.FindString(strings.TrimSuffix(path.Base(target), ".git")))
}

// distName is a Python package name up to its version: a part that starts with a digit.
var distName = regexp.MustCompile(`^[A-Za-z0-9]+([._-]+[A-Za-z][A-Za-z0-9]*)*`)

// urlUserinfo is the user[:password]@ of a URL.
var urlUserinfo = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@]+@`)

// editable returns the target of an "-e <target>" / "--editable[=]<target>" line; ok = it is one.
func editable(req string) (target string, ok bool) {
	t, ok := strings.CutPrefix(req, "--editable")
	if !ok {
		t, ok = strings.CutPrefix(req, "-e")
	}
	return strings.TrimSpace(strings.TrimLeft(t, " \t=")), ok
}

// cutComment drops a "#" comment: at the start of the line or after whitespace (pip's rule; "#egg=" in a URL stays).
func cutComment(s string) string {
	for j := 0; j < len(s); j++ {
		if s[j] == '#' && (j == 0 || s[j-1] == ' ' || s[j-1] == '\t') {
			return s[:j]
		}
	}
	return s
}

// addName appends name once. seen is the parse's set of names already added, so a huge manifest stays linear; nil
// searches names, for lists of a few examples.
func addName(names []string, seen map[string]bool, name string) []string {
	if name == "" || seen[name] || seen == nil && slices.Contains(names, name) {
		return names
	}
	if seen != nil {
		seen[name] = true
	}
	return append(names, name)
}

// jsonDeps lists the member names of the given top-level objects (package.json "dependencies" …, composer.json
// "require" …), in file order. Composer platform requirements (php, ext-json: no "/") and packages of the same tree
// ("workspace:*") are not listed. A listed key that holds no object is an error; the names read before it are kept.
func jsonDeps(keys ...string) func(io.Reader) ([]string, error) {
	return func(r io.Reader) ([]string, error) {
		var names []string
		seen := map[string]bool{}
		dec := json.NewDecoder(r)
		err := jsonstream.Object(dec, func(k string) error {
			if !slices.Contains(keys, k) {
				return jsonstream.Skip(dec)
			}
			return jsonstream.Object(dec, func(name string) error {
				var spec json.RawMessage
				err := dec.Decode(&spec)
				if !strings.HasPrefix(string(spec), `"workspace:`) && (keys[0] != "require" || strings.Contains(name, "/")) {
					names = addName(names, seen, name)
				}
				return err
			})
		})
		return names, err
	}
}

// tomlDeps lists dependencies of Cargo.toml, Pipfile and pyproject.toml with a line reader, no TOML parser:
// keys of tables named dependencies / dev-dependencies / build-dependencies / packages / dev-packages
// ([dependencies], [target.'cfg(unix)'.dependencies], [tool.poetry.group.dev.dependencies], Pipfile [packages]),
// [dependencies.<name>] tables, and the PEP 508 strings of [project] dependencies, [project.optional-dependencies]
// and [dependency-groups] arrays. "python" (Poetry's interpreter constraint) is not a package.
// shortcut: multi-line inline tables (TOML 1.1) and keys with dots are not read; add a TOML parser if real files need it.
func tomlDeps(r io.Reader) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	section, inArray := "", false
	for sc.Scan() {
		line := strings.TrimSpace(cutComment(sc.Text()))
		if strings.HasPrefix(line, "[") && !inArray {
			section = strings.Trim(line, "[] ")
			segs := strings.Split(section, ".")
			if len(segs) > 1 && depTable(segs[len(segs)-2]) { // [dependencies.rand]
				names = addName(names, seen, strings.Trim(segs[len(segs)-1], `"'`))
			}
			continue
		}
		key, val, isKV := strings.Cut(line, "=")
		key = strings.Trim(strings.TrimSpace(key), `"'`)
		segs := strings.Split(section, ".")
		arrays := section == "project.optional-dependencies" || section == "dependency-groups" || section == "project" && isKV && key == "dependencies"
		switch {
		case inArray || arrays && isKV && strings.HasPrefix(strings.TrimSpace(val), "["):
			if !inArray {
				line = val
			}
			inArray = !strings.Contains(line[strings.LastIndexAny(line, `"'`)+1:], "]") // "uvicorn[standard]" ends nothing
			for _, s := range quoted(line) {
				names = addName(names, seen, pep508Name(s))
			}
		case isKV && depTable(segs[len(segs)-1]) && key != "python" && !strings.ContainsAny(key, " ."):
			names = addName(names, seen, key)
		}
	}
	return names, sc.Err()
}

func depTable(s string) bool {
	return slices.Contains([]string{"dependencies", "dev-dependencies", "build-dependencies", "packages", "dev-packages"}, s)
}

// quoted returns the "…" / '…' strings on a line.
func quoted(line string) []string {
	var out []string
	for {
		i := strings.IndexAny(line, `"'`)
		if i < 0 {
			return out
		}
		j := strings.IndexByte(line[i+1:], line[i])
		if j < 0 {
			return out
		}
		out = append(out, line[i+1:i+1+j])
		line = line[i+2+j:]
	}
}

// pep508Name is the distribution name at the start of a PEP 508 requirement ("requests[socks]>=2" → requests).
func pep508Name(req string) string {
	req = strings.TrimSpace(req)
	i := strings.IndexFunc(req, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.')
	})
	if i < 0 {
		i = len(req)
	}
	return req[:i]
}

// setupCfgDeps lists [options] install_requires and [options.extras_require] requirements (one per indented line).
func setupCfgDeps(r io.Reader) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	section, inList := "", false
	for sc.Scan() {
		raw := sc.Text()
		line := strings.TrimSpace(cutComment(raw))
		indented := raw != "" && (raw[0] == ' ' || raw[0] == '\t')
		switch {
		case strings.HasPrefix(line, "["):
			section, inList = strings.Trim(line, "[] "), false
		case indented && inList:
			names = addName(names, seen, pep508Name(line))
		case !indented && line != "":
			key, val, _ := strings.Cut(line, "=")
			key = strings.TrimSpace(key)
			inList = section == "options" && key == "install_requires" || section == "options.extras_require"
			if inList {
				names = addName(names, seen, pep508Name(val)) // a value on the same line
			}
		}
	}
	return names, sc.Err()
}

// gemfileDeps lists `gem "name"` lines.
func gemfileDeps(r io.Reader) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if rest, ok := strings.CutPrefix(line, "gem"); ok && rest != "" && (rest[0] == ' ' || rest[0] == '(') {
			if q := quoted(rest); len(q) > 0 {
				names = addName(names, seen, q[0])
			}
		}
	}
	return names, sc.Err()
}

// gradleConfigs are the Gradle dependency configurations a build.gradle(.kts) declares packages in.
var gradleConfigs = []string{"implementation", "api", "compileOnly", "runtimeOnly", "testImplementation", "testRuntimeOnly",
	"testCompileOnly", "annotationProcessor", "kapt", "ksp", "compile", "runtime", "testCompile", "developmentOnly"}

// gradleDeps lists "group:artifact" of `implementation 'g:a:v'` style lines. Project dependencies (':core') and
// version-catalog references (libs.x, no quotes) are skipped.
func gradleDeps(r io.Reader) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		for _, c := range gradleConfigs {
			if rest, ok := strings.CutPrefix(line, c); ok && rest != "" && (rest[0] == ' ' || rest[0] == '(') {
				if q := quoted(rest); len(q) > 0 && strings.Count(q[0], ":") >= 1 && !strings.HasPrefix(q[0], ":") {
					g, a, _ := strings.Cut(q[0], ":")
					a, _, _ = strings.Cut(a, ":")
					names = addName(names, seen, g+":"+a)
				}
				break
			}
		}
	}
	return names, sc.Err()
}

// nugetDeps lists the PackageReference Include names of a .csproj (streamed XML tokens).
func nugetDeps(r io.Reader) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	dec := xml.NewDecoder(r)
	for {
		t, err := dec.Token()
		if err == io.EOF {
			return names, nil
		}
		if err != nil {
			return names, err
		}
		if se, ok := t.(xml.StartElement); ok && se.Name.Local == "PackageReference" {
			for _, a := range se.Attr {
				if a.Name.Local == "Include" {
					names = addName(names, seen, a.Value)
				}
			}
		}
	}
}
