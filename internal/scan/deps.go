package scan

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// report is one raw vulnerability match from one scanner: one package × one vulnerability id.
type report struct {
	scanner  string
	id       string // as the scanner reported it (GHSA-…, CVE-…, MAL-…, GO-…)
	aliases  []string
	purl     string   // with version, as reported
	file     string   // lockfile/manifest relative to the scanned dir; "" if the scanner gave none
	files    []string // every location the scanner gave (file is the first): a merged package can sit in several
	title    string
	severity string
	fixedIn  []string // fix versions above the reported version
	exploit  exploit  // Grype only; OSV-Scanner's stay null
	notice   string   // what an informational advisory is (rustsecNotices); "" = a vulnerability
	malware  bool     // OSV-Scanner only: the advisory has CWE-506 (cweMalware)
}

// rustsecNotices labels RustSec's informational advisories, which warn about a crate rather than report a flaw.
var rustsecNotices = map[string]string{"unmaintained": "Unmaintained crate (RustSec notice)", "unsound": "Unsound code (RustSec notice)"}

// exploit is a dependency finding's exploit data from Grype's DB: CISA KEV, FIRST EPSS and Grype's 0–100 risk.
// nil = not rated (only a scanner without this data reported it), never 0 or false.
type exploit struct {
	kev, ransomware *bool
	added           string // KEV dateAdded, YYYY-MM-DD; "" = none
	epss, pct, risk *float64
}

// max keeps, field by field, the higher of e and o (true over false over nil, the larger number, the first date).
func (e *exploit) max(o exploit) {
	anyTrue := func(a, b *bool) *bool {
		if a == nil || b != nil && *b {
			return b
		}
		return a
	}
	higher := func(a, b *float64) *float64 {
		if a == nil || b != nil && *b > *a {
			return b
		}
		return a
	}
	e.kev, e.ransomware, e.added = anyTrue(e.kev, o.kev), anyTrue(e.ransomware, o.ransomware), cmp.Or(e.added, o.added)
	e.epss, e.pct, e.risk = higher(e.epss, o.epss), higher(e.pct, o.pct), higher(e.risk, o.risk)
}

// depFinding is one deduped dependency finding: same versionless purl and overlapping vuln ids.
type depFinding struct {
	pkg, vulnID           string // versionless purl + canonical vuln id: the fingerprint parts
	purl                  string // first reported purl, with version (shown to users)
	title, file, severity string
	notice                string   // the first report's notice label: prefixes the title
	fixedIn               []string // union of the reports' fix versions, sorted by cmpVersion
	sources               []report // at most one per scanner
	ids                   []string // every id and alias of its reports, sorted, once (govulncheck and VEX match on them)
	files                 []string // every location of its reports, sorted (each Go module's verdict counts)
	versions              []string // every installed version it covers, as vexPURL decodes them: VEX must cover them all
	exploit               exploit  // the max over its reports
	malware               bool     // one of its reports is
}

// maxMatchHeld caps the bytes a merger holds (its estimate; 8,300 kernel findings with their long descriptions are
// ~15 MiB). Past it the worker would near its 64 MiB limit: the scan fails scanner_oom, like a matcher killed at its
// own limit, instead of the worker being OOM-killed and the scan retried.
const maxMatchHeld = 24 << 20

// errMatchHeld is merger.add's error past maxMatchHeld.
var errMatchHeld = &classErr{"scanner_oom", fmt.Errorf("the vulnerability matches were over %d MiB: split the SBOM or the image", maxMatchHeld>>20)}

// maxSBOMHeld caps what the worker holds per component of a Syft SBOM (osvSBOM's estimate): its locations, then
// readSBOM's index of the same file. Past it the scan fails like errMatchHeld; a var for the test.
var maxSBOMHeld = 24 << 20

var errSBOMHeld = &classErr{"scanner_oom", fmt.Errorf("the SBOM's packages were over %d MiB to hold: split the repo or the image", maxSBOMHeld>>20)}

// merger dedupes reports: two reports are the same finding when their versionless purls are equal and their
// id sets ({id} ∪ aliases) overlap, directly or through a third report (union-find). This is what turns the same
// vuln from Grype (GHSA id, CVE related) and OSV-Scanner (GHSA id, CVE alias) into one finding with two sources.
// It merges reports as they arrive, holding one depFinding per finding instead of every report: 40,000
// matches of 5 versions of one kernel package are ~8,300 findings. Past maxMatchHeld, add only counts.
type merger struct {
	out  []depFinding
	ids  [][]string     // out[n]'s ids and aliases, each once
	up   []int          // union-find over out: a finding joined into an earlier one points at it
	seen map[string]int // pkg \0 id → a finding carrying it
	raw  int            // reports added
	held int            // bytes held, roughly: the strings plus a fixed cost per finding and per key
}

func (m *merger) find(n int) int {
	for m.up[n] != n {
		m.up[n] = m.up[m.up[n]]
		n = m.up[n]
	}
	return n
}

func (m *merger) add(r report) error {
	if m.raw++; m.held > maxMatchHeld {
		return errMatchHeld
	}
	pkg := versionless(r.purl)
	ids := append([]string{r.id}, r.aliases...)
	n := -1
	for _, id := range ids {
		if j, ok := m.seen[pkg+"\x00"+id]; ok {
			if j = m.find(j); n < 0 {
				n = j
			} else if j != n {
				n = m.join(min(n, j), max(n, j))
			}
		}
	}
	if n < 0 {
		n = len(m.out)
		m.out = append(m.out, depFinding{pkg: pkg, purl: r.purl, severity: r.severity})
		m.ids, m.up = append(m.ids, nil), append(m.up, n)
		m.held += 512 + len(pkg) + len(r.purl)
	}
	if m.seen == nil {
		m.seen = map[string]int{}
	}
	for _, id := range ids {
		if k := pkg + "\x00" + id; !m.has(k) {
			m.seen[k] = n
			m.held += 64 + len(k)
		}
	}
	_, version := cutVersion(vexPURL(r.purl))
	m.fold(n, depFinding{severity: r.severity, title: r.title, file: r.file, notice: r.notice, files: r.files, fixedIn: r.fixedIn, versions: []string{version},
		exploit: r.exploit, malware: r.malware, sources: []report{{scanner: r.scanner, id: r.id}}}, ids) // a source is read for its scanner and id only
	return nil
}

func (m *merger) has(k string) bool { _, ok := m.seen[k]; return ok }

// join folds finding b into a (a < b: a's first report came first, so its purl stays) and returns a.
func (m *merger) join(a, b int) int {
	m.up[b] = a
	m.fold(a, m.out[b], m.ids[b])
	m.out[b], m.ids[b] = depFinding{}, nil
	return a
}

// fold adds o (a report as a finding, or a finding being joined) and its ids into out[n], each value once.
func (m *merger) fold(n int, o depFinding, ids []string) {
	f := &m.out[n]
	put := func(to *[]string, vs []string) {
		for _, v := range vs {
			if !slices.Contains(*to, v) {
				*to = append(*to, v)
				m.held += 16 + len(v)
			}
		}
	}
	put(&m.ids[n], ids)
	if rank(o.severity) > rank(f.severity) {
		f.severity = o.severity
	}
	if o.title != "" && (f.title == "" || len(o.title) < len(f.title)) { // shortest = the summary, not a paragraph
		m.held += len(o.title) - len(f.title)
		f.title = o.title
	}
	f.file, f.notice = cmp.Or(f.file, o.file), cmp.Or(f.notice, o.notice)
	put(&f.files, o.files)
	put(&f.fixedIn, o.fixedIn)
	put(&f.versions, o.versions)
	f.exploit.max(o.exploit)
	f.malware = f.malware || o.malware
	for _, s := range o.sources {
		if !slices.ContainsFunc(f.sources, func(x report) bool { return x.scanner == s.scanner }) {
			f.sources = append(f.sources, s)
		}
	}
}

// findings ends the merge: the findings in the order their first reports came.
func (m *merger) findings() []depFinding {
	out := m.out[:0]
	for n, f := range m.out {
		if m.up[n] != n {
			continue
		}
		f.vulnID = canonical(m.ids[n])
		slices.Sort(m.ids[n])
		f.ids = m.ids[n]
		slices.Sort(f.files)
		f.title = cmp.Or(f.title, f.vulnID)
		if f.notice != "" {
			f.title = f.notice + ": " + f.title
		}
		slices.SortFunc(f.fixedIn, cmpVersion)
		f.fixedIn = slices.CompactFunc(f.fixedIn, func(a, b string) bool { return cmpVersion(a, b) == 0 })
		out = append(out, f)
	}
	*m = merger{raw: m.raw} // the keys go before the findings are queued
	return out
}

// canonical picks the id a finding is keyed on: a CVE if any, else a GHSA, else any other OSV id; lowest
// first within a class, so the choice does not depend on report order.
// shortcut: if a CVE is assigned to a GHSA-only vuln later, its key changes and the finding reopens under the
// CVE; a vuln/vuln_alias table that remembers the first canonical id fixes that.
func canonical(ids []string) string {
	class := func(id string) int {
		switch {
		case strings.HasPrefix(id, "CVE-"):
			return 0
		case strings.HasPrefix(id, "GHSA-"):
			return 1
		}
		return 2
	}
	return slices.MinFunc(ids, func(a, b string) int { return cmp.Or(cmp.Compare(class(a), class(b)), strings.Compare(a, b)) })
}

// versionless normalises a purl for the fingerprint: no version, qualifiers or subpath, lowercase type,
// percent-decoded segments, and the purl spec's case/name rules for types where names are case-insensitive.
func versionless(purl string) string {
	p, _, _ := strings.Cut(purl, "#")
	p, _, _ = strings.Cut(p, "?")
	if i := strings.LastIndexByte(p, '@'); i > strings.LastIndexByte(p, '/') {
		p = p[:i]
	}
	scheme, rest, ok := strings.Cut(p, ":")
	if !ok || !strings.EqualFold(scheme, "pkg") {
		return p
	}
	typ, path, _ := strings.Cut(strings.TrimLeft(rest, "/"), "/")
	typ = strings.ToLower(typ)
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for i, s := range segs {
		if u, err := url.PathUnescape(s); err == nil {
			s = u
		}
		switch typ {
		case "npm", "composer", "github", "bitbucket", "hex":
			s = strings.ToLower(s)
		case "pypi":
			s = pep503(s)
		}
		segs[i] = s
	}
	return "pkg:" + typ + "/" + strings.Join(segs, "/")
}

var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

func rank(s string) int { return severityRank[s] }

// cvssSeverity maps a CVSS base score ("7.5") to the finding severity; "" if it is not a score.
func cvssSeverity(score string) string {
	f, err := strconv.ParseFloat(score, 64)
	switch {
	case err != nil || f <= 0:
		return ""
	case f >= 9:
		return "critical"
	case f >= 7:
		return "high"
	case f >= 4:
		return "medium"
	}
	return "low"
}

// wordSeverity maps scanner words (Grype "High", GHSA "MODERATE", "Negligible") to the finding severity.
// Unknown or missing is "medium": not knowing must not hide a vuln at the bottom of the list.
func wordSeverity(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "low", "negligible":
		return "low"
	}
	return "medium"
}

// eolReason is the reason of an EOL distro's vulnerabilities gap; "%s" = the distro, %d = its packages.
const eolReason = "%s is end-of-life, so vulnerability data for its %d packages is incomplete"

// maxEOLDistros caps the EOL gaps one report can add; one image or tree has one distro.
const maxEOLDistros = 8

// osPackageTypes are the Syft package types whose vulnerability data comes from the distro's feed.
var osPackageTypes = map[string]bool{"apk": true, "deb": true, "rpm": true, "alpm": true, "portage": true}

// eolRelease names the release an EOL gap is about: Alpine supports per minor branch, so "3.18.3" → "3.18";
// other distros' versions are already what Grype's EOL table keys on.
func eolRelease(distro, version string) string {
	if parts := strings.SplitN(version, ".", 3); distro == "alpine" && len(parts) == 3 {
		return parts[0] + "." + parts[1]
	}
	return version
}

// parseGrype streams Grype's JSON report (`-o json`) and returns one report per match, plus one vulnerabilities
// coverage gap per distro its distro-eol alerts name, with that distro's package count. Alerts are counted,
// never held: memory stays one alert entry plus ≤ maxEOLDistros gaps.
func parseGrype(r io.Reader, add func(report)) ([]coverageGap, error) {
	var gaps []coverageGap
	dec := json.NewDecoder(r)
	err := jsonstream.Object(dec, func(key string) error {
		switch key {
		case "matches":
			return jsonstream.Array(dec, func() error { return grypeMatch(dec, add) })
		case "alertsByPackage":
			return jsonstream.Array(dec, func() error {
				var p struct {
					Package struct{ Name, Type string }
					Alerts  []struct {
						Type     string
						Metadata struct{ Name, Version string }
					}
				}
				if err := dec.Decode(&p); err != nil {
					return err
				}
				// Grype alerts every package on an EOL distro; npm/PyPI/binary data comes from GHSA/OSV, not the distro.
				if !osPackageTypes[p.Package.Type] {
					return nil
				}
				for _, a := range p.Alerts {
					if a.Type != "distro-eol" || strings.TrimSpace(a.Metadata.Version) == "" { // no release: Grype can't tell it is EOL
						continue
					}
					name := strings.ToLower(a.Metadata.Name) // purls spell it either way: distro=Debian, distro=debian
					distro := cmp.Or(strings.TrimSpace(name+" "+eolRelease(name, a.Metadata.Version)), "unknown distro")
					i := slices.IndexFunc(gaps, func(g coverageGap) bool { return g.Ecosystem == distro })
					if i < 0 && len(gaps) < maxEOLDistros {
						gaps, i = append(gaps, coverageGap{File: ".", Check: "vulnerabilities", Ecosystem: distro, Examples: []string{}}), len(gaps)
					}
					if i >= 0 {
						if gaps[i].Count++; len(gaps[i].Examples) < 5 {
							gaps[i].Examples = append(gaps[i].Examples, p.Package.Name)
						}
					}
					break // one count per package
				}
				return nil
			})
		}
		return jsonstream.Skip(dec)
	})
	for i := range gaps {
		gaps[i].Reason = fmt.Sprintf(eolReason, gaps[i].Ecosystem, gaps[i].Count)
	}
	return gaps, err
}

// grypeMatch decodes one element of Grype's matches[] into a report.
func grypeMatch(dec *json.Decoder, add func(report)) error {
	var m struct {
		Vulnerability struct {
			ID          string `json:"id"`
			Severity    string `json:"severity"`
			Description string `json:"description"`
			Fix         struct {
				Versions []string `json:"versions"`
			} `json:"fix"`
			KnownExploited []struct { // CISA KEV entries; the other fields are skipped
				DateAdded  string `json:"dateAdded"`
				Ransomware string `json:"knownRansomwareCampaignUse"`
			} `json:"knownExploited"`
			EPSS []struct {
				EPSS       float64 `json:"epss"`
				Percentile float64 `json:"percentile"`
			} `json:"epss"`
			Risk *float64 `json:"risk"`
		} `json:"vulnerability"`
		Related []struct {
			ID string `json:"id"`
		} `json:"relatedVulnerabilities"`
		Artifact struct {
			Name      string `json:"name"`
			Version   string `json:"version"`
			Type      string `json:"type"`
			PURL      string `json:"purl"`
			Locations []struct {
				Path string `json:"path"`
			} `json:"locations"`
		} `json:"artifact"`
	}
	if err := dec.Decode(&m); err != nil {
		return err
	}
	rp := report{scanner: grype.name, id: m.Vulnerability.ID, title: m.Vulnerability.Description,
		severity: wordSeverity(m.Vulnerability.Severity), fixedIn: fixesAbove(m.Artifact.Version, m.Vulnerability.Fix.Versions),
		purl: cmp.Or(m.Artifact.PURL, "pkg:"+m.Artifact.Type+"/"+m.Artifact.Name)}
	for _, v := range m.Related {
		rp.aliases = append(rp.aliases, v.ID)
	}
	for _, l := range m.Artifact.Locations {
		rp.files = append(rp.files, strings.TrimPrefix(l.Path, "/"))
	}
	if len(rp.files) > 0 {
		rp.file = rp.files[0]
	}
	v := m.Vulnerability
	kev := len(v.KnownExploited) > 0 // Grype rated it: false = not in KEV, never null
	rp.exploit.kev = &kev
	if kev {
		ransom := false
		for _, k := range v.KnownExploited {
			ransom = ransom || strings.EqualFold(k.Ransomware, "known")
		}
		rp.exploit.ransomware = &ransom
		if _, err := time.Parse(time.DateOnly, v.KnownExploited[0].DateAdded); err == nil {
			rp.exploit.added = v.KnownExploited[0].DateAdded
		}
	}
	if len(v.EPSS) > 0 { // no EPSS: Grype's risk is 0, which reads as "low", so it stays null ("not rated") too
		rp.exploit.epss, rp.exploit.pct, rp.exploit.risk = &v.EPSS[0].EPSS, &v.EPSS[0].Percentile, v.Risk
	}
	add(rp)
	return nil
}

// parseOSV streams OSV-Scanner's JSON report (`--format json`) and returns one report per package × vuln, located
// by locs (purl → files, from osvSBOM: the report only names the SBOM). MAL- (malicious package) entries are kept
// and rated critical; a RustSec informational advisory (unmaintained, unsound) is low unless a CVSS rates it.
func parseOSV(r io.Reader, locs map[string][]string, add func(report)) error {
	br := bufio.NewReader(r)
	if _, err := br.Peek(1); err == io.EOF {
		return nil // exit 128 "no package sources found" writes nothing; the exit code is checked by the caller
	}
	return jsonstream.Each(br, func(dec *json.Decoder) error {
		var p struct {
			Package struct {
				osvPackage
				Version string `json:"version"`
				PURL    string `json:"purl"`
			} `json:"package"`
			Vulns []struct {
				ID       string   `json:"id"`
				Aliases  []string `json:"aliases"`
				Summary  string   `json:"summary"`
				Affected []struct {
					Package  osvPackage `json:"package"`
					Specific struct {
						Informational any `json:"informational"` // RustSec: "unmaintained", "unsound", "notice"
					} `json:"database_specific"`
					Ranges []struct {
						Type   string              `json:"type"`
						Events []map[string]string `json:"events"`
					} `json:"ranges"`
				} `json:"affected"`
				Specific struct {
					Severity any `json:"severity"` // a string in GHSA records; other sources vary
					CWEs     any `json:"cwe_ids"`  // likewise, a list of strings
				} `json:"database_specific"`
			} `json:"vulnerabilities"`
			Groups []struct {
				IDs         []string `json:"ids"`
				MaxSeverity string   `json:"max_severity"`
			} `json:"groups"`
		}
		if err := dec.Decode(&p); err != nil {
			return err
		}
		// shortcut: OSV-Scanner fills purl from the SBOM, which Syft always sets; the fallback is rough.
		purl := cmp.Or(p.Package.PURL, "pkg:"+strings.ToLower(p.Package.Ecosystem)+"/"+p.Package.Name)
		// shortcut: keyed on the SBOM's exact purl, which OSV-Scanner 2.7 echoes; match by name and version if one rewrites it.
		files, file := locs[p.Package.PURL], ""
		if len(files) > 0 {
			file = files[0]
		}
		for _, v := range p.Vulns {
			var fixes []string // the "fixed" events of this package's ranges; a GIT range fixes at a commit, not a version
			notice := ""
			for _, a := range v.Affected {
				if a.Package.key() != p.Package.key() {
					continue
				}
				if s, _ := a.Specific.Informational.(string); s != "" && strings.HasPrefix(v.ID, "RUSTSEC-") {
					notice = cmp.Or(rustsecNotices[s], "RustSec notice")
				}
				for _, rg := range a.Ranges {
					for _, e := range rg.Events {
						if e["fixed"] != "" && rg.Type != "GIT" {
							fixes = append(fixes, e["fixed"])
						}
					}
				}
			}
			sev := ""
			for _, g := range p.Groups {
				if slices.Contains(g.IDs, v.ID) {
					sev = cvssSeverity(g.MaxSeverity)
				}
			}
			switch {
			case strings.HasPrefix(v.ID, "MAL-"):
				sev = "critical"
			case sev == "" && notice != "":
				sev = "low"
			case sev == "":
				word, _ := v.Specific.Severity.(string)
				sev = wordSeverity(word)
			}
			cwes, _ := v.Specific.CWEs.([]any)
			add(report{scanner: osv.name, id: v.ID, aliases: v.Aliases, purl: purl, title: v.Summary, severity: sev,
				fixedIn: fixesAbove(p.Package.Version, fixes), notice: notice, files: files, file: file, malware: slices.Contains(cwes, any(cweMalware))})
		}
		return nil
	}, "results", "packages")
}

// osvTypes maps the purl types OSV-Scanner can match offline (an OSV DB from dbupdate and a version parser in its
// osv-scalibr semantic.Parse) to their OSV ecosystem. Nothing else goes into its SBOM: GitHub Actions (pkg:github, from
// workflow `uses:` lines) and opam have a DB but no parser, and v2.7.0 panics on the first advisory that matches one
// by name (google/osv-scanner#2831); OS packages have no DB. Grype still gets the full SBOM.
var osvTypes = map[string]string{"npm": "npm", "pypi": "PyPI", "golang": "Go", "maven": "Maven", "cargo": "crates.io",
	"gem": "RubyGems", "composer": "Packagist", "nuget": "NuGet", "pub": "Pub", "hex": "Hex", "hackage": "Hackage",
	"cran": "CRAN", "swift": "SwiftURL", "julia": "Julia"}

const osvFailedReason = "OSV-Scanner failed on this scan, so these packages were matched against Grype's vulnerability data only"

// grypeDistro is the --distro Grype gets for the SBOM's OS (osvSBOM's "name:version"), "" = none. Grype 0.122 looks up
// a distro's EOL date by its exact release while its DB keeps Debian by major version only, so Syft's "debian 10.13"
// never read as end-of-life; Grype matches Debian by major version anyway, so the matches stay the same.
func grypeDistro(osID string) string {
	name, ver, _ := strings.Cut(osID, ":")
	major, _, dotted := strings.Cut(ver, ".")
	if name != "debian" || !dotted || major == "" || strings.Trim(major, "0123456789") != "" {
		return ""
	}
	return "debian:" + major
}

// osvSBOM copies the CycloneDX SBOM r to w with only the components of osvTypes and without the dependency graph
// (it would name the dropped ones). It returns one vulnerabilities gap per file and ecosystem of what it kept: what
// is left unchecked by OSV-Scanner if it fails, each kept purl's locations (for parseOSV), and the first
// operating-system component as "name:version" ("" = none), for grypeDistro. It is the worker's first read of a
// Syft SBOM, so it also bounds the later ones (readSBOM, Grant's reports): one component or string over jsonCaps'
// caps, or over maxSBOMHeld of what is kept per component, fails it.
func osvSBOM(r io.Reader, w io.Writer) ([]coverageGap, map[string][]string, string, error) {
	dec := json.NewDecoder(&jsonCaps{r: r, base: 2})
	bw := bufio.NewWriter(w)
	gaps := map[[2]string]*coverageGap{}
	locs := map[string][]string{}
	paths, held := map[string]string{}, 0 // paths: one copy of each location, not one per component
	distro := ""
	if err := expect(dec, json.Delim('{')); err != nil {
		return nil, nil, "", err
	}
	bw.WriteByte('{')
	for n := 0; dec.More(); {
		t, err := dec.Token()
		if err != nil {
			return nil, nil, "", err
		}
		var v json.RawMessage
		if t == "dependencies" {
			if err := jsonstream.Skip(dec); err != nil { // token by token: a big repo's graph is tens of MiB
				return nil, nil, "", err
			}
			continue
		}
		if n++; n > 1 {
			bw.WriteByte(',')
		}
		k, _ := json.Marshal(t)
		bw.Write(k)
		bw.WriteByte(':')
		if t != "components" {
			if err := dec.Decode(&v); err != nil {
				return nil, nil, "", err
			}
			bw.Write(v)
			continue
		}
		if err := expect(dec, json.Delim('[')); err != nil {
			return nil, nil, "", err
		}
		bw.WriteByte('[')
		for kept := 0; dec.More(); {
			if err := dec.Decode(&v); err != nil {
				return nil, nil, "", err
			}
			var c struct {
				Type, Name, Version string
				PURL                string `json:"purl"`
				Properties          []struct{ Name, Value string }
			}
			json.Unmarshal(v, &c) // a component that isn't an object has no purl: dropped
			// Syft's: readSBOM indexes it, locs keys it (an import's copy has no properties, and its own caps)
			if c.PURL != "" && len(c.Properties) > 0 {
				if held += 64 + 2*len(c.PURL); held > maxSBOMHeld {
					return nil, nil, "", errSBOMHeld
				}
			}
			if c.Type == "operating-system" && distro == "" {
				distro = c.Name + ":" + c.Version
			}
			rest, _ := strings.CutPrefix(c.PURL, "pkg:")
			typ, _, _ := strings.Cut(rest, "/")
			eco, ok := osvTypes[typ]
			if !ok || rest == c.PURL {
				continue
			}
			if kept++; kept > 1 {
				bw.WriteByte(',')
			}
			bw.Write(v)
			files := []string{}
			for _, p := range c.Properties {
				if strings.HasPrefix(p.Name, "syft:location:") && strings.HasSuffix(p.Name, ":path") {
					f := cmp.Or(strings.TrimPrefix(p.Value, "/"), ".")
					if q, ok := paths[f]; ok {
						f = q
					} else {
						paths[f], held = f, held+len(f)+32
					}
					if held += 16; held > maxSBOMHeld {
						return nil, nil, "", errSBOMHeld
					}
					files = append(files, f)
				}
			}
			if len(files) > 0 { // a key per purl without one would hold every purl of a big SBOM import
				locs[c.PURL] = append(locs[c.PURL], files...)
			} else {
				files = append(files, ".")
			}
			slices.Sort(files)
			for _, f := range slices.Compact(files) {
				g := gaps[[2]string{f, eco}]
				if g == nil {
					g = &coverageGap{File: f, Check: "vulnerabilities", Ecosystem: eco, Examples: []string{}, Reason: osvFailedReason}
					gaps[[2]string{f, eco}] = g
				}
				if g.Count++; len(g.Examples) < 5 {
					g.Examples = append(g.Examples, c.Name)
				}
			}
		}
		if err := expect(dec, json.Delim(']')); err != nil {
			return nil, nil, "", err
		}
		bw.WriteByte(']')
	}
	if err := expect(dec, json.Delim('}')); err != nil {
		return nil, nil, "", err
	}
	bw.WriteByte('}')
	out := make([]coverageGap, 0, len(gaps))
	for _, g := range gaps {
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b coverageGap) int {
		return cmp.Or(strings.Compare(a.File, b.File), strings.Compare(a.Ecosystem, b.Ecosystem))
	})
	return out, locs, distro, bw.Flush()
}

func expect(dec *json.Decoder, d json.Delim) error {
	if t, err := dec.Token(); err != nil || t != d {
		return fmt.Errorf("sbom: want %v, got %v (%v)", d, t, err)
	}
	return nil
}

// osvPackage is a package as OSV names it; key compares two by the purl spec's name rules (PyPI case, - _ .).
type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

func (p osvPackage) key() string {
	return versionless("pkg:" + strings.ToLower(p.Ecosystem) + "/" + p.Name)
}

// fixesAbove keeps the fix versions newer than installed: a fix in an older release line (3.14.2 for a 4.1.0
// install) cannot fix this install. installed "" keeps them all.
func fixesAbove(installed string, fixes []string) []string {
	if installed == "" {
		return fixes
	}
	return slices.DeleteFunc(fixes, func(v string) bool { return cmpVersion(v, installed) <= 0 })
}

// cmpVersion orders version strings semver-style where it can: digit runs compare as numbers, letter runs as
// text, a leading "v" / "go" / "0:" (an RPM or Debian epoch of 0) is ignored, and a suffix that starts with '-',
// '~' or a letter is a pre-release (1.0.0-rc.1, 1.0.0a1 and 1.0~rc1 sort before 1.0.0, and 4.0rc1 before 4.0.1).
// shortcut: no full PEP 440 / Maven / RPM ordering (other epochs, qualifiers); add per-ecosystem rules if a
// real report sorts wrong.
func cmpVersion(a, b string) int {
	trim := func(s string) string {
		return strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(s, "0:"), "go"), "v")
	}
	// between non-digit tokens, '~' sorts first, then what starts a pre-release ('-' or a letter), then the rest
	rank := func(t string) int {
		switch {
		case t[0] == '~':
			return 0
		case t[0] == '-', t[0]|0x20 >= 'a' && t[0]|0x20 <= 'z':
			return 1
		}
		return 2
	}
	a, b = trim(a), trim(b)
	for a != "" && b != "" {
		var ta, tb string
		ta, a = versionToken(a)
		tb, b = versionToken(b)
		if isDigit(ta[0]) && isDigit(tb[0]) {
			ta, tb = strings.TrimLeft(ta, "0"), strings.TrimLeft(tb, "0")
			if c := cmp.Compare(len(ta), len(tb)); c != 0 {
				return c
			}
		} else if c := cmp.Compare(rank(ta), rank(tb)); c != 0 && !isDigit(ta[0]) && !isDigit(tb[0]) {
			return c
		}
		if c := strings.Compare(ta, tb); c != 0 {
			return c
		}
	}
	pre := func(rest string) bool { return rest != "" && rank(rest) < 2 } // not '_': el8_6 is an update of el8
	switch {
	case a == "" && b == "":
		return 0
	case a == "" && pre(b), b == "" && !pre(a): // b is a's pre-release, or a has a post/sub release
		return 1
	}
	return -1
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// versionToken splits off the leading run of digits, the leading run of letters, or one other byte (a separator).
func versionToken(s string) (tok, rest string) {
	letter := func(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }
	n := 1
	for n < len(s) && (isDigit(s[0]) && isDigit(s[n]) || letter(s[0]) && letter(s[n])) {
		n++
	}
	return s[:n], s[n:]
}
