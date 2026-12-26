package scan

import (
	"cmp"
	"encoding/json"
	"fmt"
	"hash/maphash"
	"io"
	"log/slog"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// Grant v0.8.1 (Apache-2.0, Anchore) lists the licenses of every package in the scan's own Syft SBOM (no
// second catalog). Grant's allow-list policy is not used: Berite applies its own deny-list policy (licensePolicy).
var grant = scanner{
	name:    "grant",
	title:   "Grant",
	image:   "docker.io/anchore/grant:v0.8.1@sha256:8d6f61ec8223d65864e5933f73ed46abbe88845463beed01c86f042ad4a9f174",
	cmd:     []string{"list", "/in/sbom.cdx.json", "-o", "json"}, // no -q: with it Grant prints only a count
	env:     []string{"TMPDIR=/tmp", "HOME=/tmp"},
	kind:    "license",
	version: "0.8.1",
}

// DefaultLicenseDeny is BERITE_LICENSE_DENY's default: source-available licenses, not open source.
const DefaultLicenseDeny = "BUSL-1.1,SSPL-1.0,Elastic-2.0,Commons-Clause"

// licReport is one package × one license Grant listed for it ("" = Grant found none).
type licReport struct {
	typ, name, version, license, file string
	group                             string // a Maven groupId; Grant puts an npm scope in name
}

// parseGrant streams `grant list -o json`: one report per package, location and license, one with license "" for a
// package without any. Grant splits SPDX expressions ("MIT OR Apache-2.0" → MIT, Apache-2.0) and lists a
// package once with every location; one report per location keeps the per-file findings and licenses gaps the same.
func parseGrant(r io.Reader, add func(licReport)) error {
	return jsonstream.Each(r, func(dec *json.Decoder) error {
		var p struct {
			Name, Type, Version, Group string
			Licenses                   []struct{ ID, Name string }
			Locations                  []string
		}
		if err := dec.Decode(&p); err != nil {
			return err
		}
		files := p.Locations
		if len(files) == 0 {
			files = []string{""}
		}
		for _, f := range files {
			rp := licReport{typ: p.Type, name: p.Name, version: p.Version, file: strings.TrimPrefix(f, "/"), group: p.Group}
			if len(p.Licenses) == 0 {
				add(rp)
			}
			for _, l := range p.Licenses {
				rp.license = strings.TrimSpace(l.ID)
				if rp.license == "" {
					rp.license = strings.TrimSpace(l.Name)
				}
				add(rp)
			}
		}
		return nil
	}, "run{}", "targets", "evaluation{}", "findings{}", "packages")
}

// maxGrantHeld caps the bytes of Grant's reports a repo scan holds, roughly: a package's locations × licences
// multiply, so Grant's output size does not bound them. A var for the test.
var maxGrantHeld = 16 << 20

// heldGrant is parseGrant's reports while they fit maxGrantHeld; past it none are kept and over is true.
func heldGrant(r io.Reader) (reps []licReport, over bool, err error) {
	held := 0
	err = parseGrant(r, func(l licReport) {
		if held += 96 + len(l.typ) + len(l.name) + len(l.version) + len(l.license) + len(l.file) + len(l.group); held <= maxGrantHeld {
			reps = append(reps, l)
		}
	})
	if held > maxGrantHeld {
		return nil, true, err
	}
	return reps, false, err
}

// licHit is one license finding the policy keeps.
type licHit struct {
	licReport
	rule, severity string
}

const noLicenseDataReason = "this file has no license data, so the licenses of its packages were not checked and their earlier license findings stay open"

// licEcosystems names Grant's (Syft's) package types like the other coverage gaps do (OSV names); others stay as is.
var licEcosystems = map[string]string{"npm": "npm", "python": "PyPI", "go-module": "Go", "rust-crate": "crates.io",
	"github-action": "GitHub Actions", "github-action-workflow": "GitHub Actions", "gem": "RubyGems",
	"php-composer": "Packagist", "java-archive": "Maven", "dotnet": "NuGet"}

// licenseFindings applies the license policy to Grant's reports, file by file. A file not in hasData (the
// SBOM's sbomIndex.licensed: no component of its own has a license) carries no license data (bun.lock,
// pnpm-lock.yaml, requirements.txt, go.mod, Cargo.lock, workflows …): no findings, one "licenses" coverage gap with
// its package count, even when Grant merged a package with another file's licensed copy. Elsewhere licensePolicy
// decides (deny list → medium, no license → low). own holds file + "\x00" + name of the project's own packages,
// never a finding or a gap entry.
func licenseFindings(reps []licReport, hasData map[string]bool, deny []string, own map[string]bool) (hits []licHit, gaps []coverageGap) {
	// Grant's order varies between runs; sorted, the gap order and examples stay the same across rescans.
	slices.SortStableFunc(reps, func(a, b licReport) int {
		return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.name, b.name), cmp.Compare(a.version, b.version))
	})
	gapAt, seen := map[string]int{}, map[string]bool{}
	for _, l := range reps {
		if own[l.file+"\x00"+l.name] {
			continue
		}
		// a Go module's license comes only from the module cache: none there means not checked, not unlicensed
		if hasData[l.file] && (l.typ != "go-module" || !unknownLicense(l.license)) {
			if rule, sev, ok := licensePolicy(l.license, deny); ok {
				hits = append(hits, licHit{l, rule, sev})
			}
			continue
		}
		id := l.file + "\x00" + l.typ + ":" + l.name + "@" + l.version
		if seen[id] {
			continue // Grant may list a package twice
		}
		seen[id] = true
		i, ok := gapAt[l.file]
		if !ok {
			i, gapAt[l.file] = len(gaps), len(gaps)
			gaps = append(gaps, coverageGap{File: l.file, Check: "licenses", Ecosystem: cmp.Or(licEcosystems[l.typ], l.typ),
				Examples: []string{}, Reason: noLicenseDataReason})
		}
		gaps[i].Count++
		if len(gaps[i].Examples) < 5 {
			gaps[i].Examples = addName(gaps[i].Examples, nil, l.name)
		}
	}
	return hits, gaps
}

// listedLicenses is what a scan lists: each package, per file and in any file, and whether its license is known there.
// The keys are hashed, as a path or a purl can be KBs.
type listedLicenses struct {
	seed maphash.Seed
	at   map[uint64]licenseSeen
}

type licenseSeen struct{ known, unknown bool }

func newListedLicenses() listedLicenses {
	return listedLicenses{maphash.MakeSeed(), map[uint64]licenseSeen{}}
}

func (ls listedLicenses) key(file, purl string) uint64 {
	return maphash.String(ls.seed, file+"\x00"+versionless(purl))
}

// add notes that file lists the package of l, whose purl is purl. Its license is known if Grant lists one (also from
// another file's copy) or if hasData says a missing one means it has none, which a Go module's never does.
func (ls listedLicenses) add(file, purl string, l licReport, hasData map[string]bool) {
	known := !unknownLicense(l.license) || hasData[l.file] && l.typ != "go-module"
	for _, k := range []uint64{ls.key(file, purl), ls.key("\x00", purl)} { // "\x00": in any file
		v := ls.at[k]
		ls.at[k] = licenseSeen{v.known || known, v.unknown || !known}
	}
}

// lost reports whether an earlier license finding on purl in file must stay open: file still lists the package and
// doesn't tell its license any more, or file doesn't list it (it was moved, replaced), another one does, and none tells.
func (ls listedLicenses) lost(file, purl string) bool {
	if v, ok := ls.at[ls.key(file, purl)]; ok {
		return v.unknown
	}
	v := ls.at[ls.key("\x00", purl)]
	return v.unknown && !v.known
}

// ownPackages reads the project's own packages from the npm lockfiles Grant reported on: the lock root,
// workspace members and their links, as file + "\x00" + name. Other lockfiles with license data (composer.lock)
// don't list the project; Cargo.lock and friends have no license data, so their members are only counted in a gap.
// Only names Grant reported are kept: a lockfile's local names are the tree author's, and not bounded by reps.
func ownPackages(root *os.Root, reps []licReport) map[string]bool {
	own, done, want := map[string]bool{}, map[string]bool{}, map[string]bool{}
	npm := func(f string) bool { b := path.Base(f); return b == "package-lock.json" || b == "npm-shrinkwrap.json" }
	for _, l := range reps {
		if npm(l.file) {
			want[l.file+"\x00"+l.name] = true
		}
	}
	for _, l := range reps {
		if done[l.file] || !npm(l.file) {
			continue
		}
		done[l.file] = true
		f, err := root.Open(l.file)
		if err != nil {
			slog.Warn("license: open npm lockfile", "path", l.file, "err", err)
			continue
		}
		names, err := npmLocalNames(io.LimitReader(f, maxManifest)) // a cut file is read up to there, like the manifests
		f.Close()
		if err != nil { // what was read is kept
			slog.Warn("license: read npm lockfile", "path", l.file, "err", err)
		}
		for _, n := range names {
			if k := l.file + "\x00" + n; want[k] {
				own[k] = true
			}
		}
	}
	return own
}

// npmLocalNames lists the packages of a package-lock.json that are not from a registry: the top-level "name", the
// "packages" entries outside node_modules ("" = the root, "packages/w" = a workspace) and node_modules links to
// them. It stops after "packages", so the legacy "dependencies" tree that follows is never read.
func npmLocalNames(r io.Reader) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("not a JSON object: %v", err)
	}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return names, err
		}
		switch k {
		case "name":
			var n string
			if err := dec.Decode(&n); err != nil {
				return names, err
			}
			names = addName(names, seen, n)
		case "packages":
			if t, err := dec.Token(); err != nil || t != json.Delim('{') {
				return names, fmt.Errorf("packages: not an object: %v", err)
			}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return names, err
				}
				var e struct {
					Name string
					Link bool
				}
				if err := dec.Decode(&e); err != nil {
					return names, err
				}
				key := k.(string)
				if i := strings.LastIndex(key, "node_modules/"); i < 0 {
					names = addName(names, seen, cmp.Or(e.Name, path.Base(key)))
				} else if e.Link {
					names = addName(names, seen, key[i+len("node_modules/"):])
				}
			}
			return names, nil
		default:
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return names, err
			}
		}
	}
	return names, nil
}

func unknownLicense(l string) bool {
	return l == "" || strings.EqualFold(l, "unknown") || strings.EqualFold(l, "NOASSERTION")
}

// licensePolicy decides one package license: none → "unknown", low; on the deny list → medium; anything
// else → no finding (ok = false). A deny entry matches the whole license or one word of an expression
// ("Apache-2.0 WITH Commons-Clause"), case-insensitively, with spaces read as "-" ("Commons Clause").
// shortcut: Grant splits "BUSL-1.1 OR MIT" into two licenses, so a dual license with an open option is still
// flagged for its denied half; fine while deny hits are rare, keep the expression if they turn out noisy.
func licensePolicy(license string, deny []string) (rule, severity string, ok bool) {
	if unknownLicense(license) {
		return "license-unknown", "low", true
	}
	norm := strings.ReplaceAll(strings.ToLower(license), " ", "-")
	words := strings.FieldsFunc(strings.ToLower(license), func(c rune) bool { return c == ' ' || c == '(' || c == ')' })
	for _, d := range deny {
		d = strings.ToLower(d)
		if d != "" && (norm == d || slices.Contains(words, d)) {
			return "license-denied", "medium", true
		}
	}
	return "", "", false
}

// ParseDeny reads BERITE_LICENSE_DENY: a comma list, blanks dropped.
func ParseDeny(s string) []string {
	var out []string
	for _, d := range strings.Split(s, ",") {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}
