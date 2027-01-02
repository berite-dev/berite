package scan

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/berite-dev/berite/internal/ai"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/sarif"
)

// scanner describes one sandboxed scanner adapter. Adding a scanner = one more value like gitleaks.
type scanner struct {
	name     string
	title    string // the tool as it names itself: gap reasons, progress labels
	image    string // default; Service.Image (BERITE_GITLEAKS_IMAGE) overrides it
	cmd      []string
	env      []string
	mask     []string                             // repo-root files hidden from the scanner (bound to /dev/null) if present
	kind     string                               // finding kind
	severity string                               // used when a SARIF result has no level
	version  string                               // of the default image; SARIF properties.sources[].version (an image override keeps this value)
	exits    []int                                // non-zero exit codes that still mean a complete scan
	done     func(stderr string) error            // if set, checks a successful run's stderr tail (Nuclei: all templates ran)
	failed   func(exit int, stderr string) string // if set, classes a failed run on its exit code and raw stderr tail ("" = scanner_failed)
	memory   int64                                // sandbox memory cap in bytes, 0 = docker's default (1 GiB); tests lower it
	spans    *spans                               // secrets: set by runSecrets for one report, so normalize's reads share it
}

// Dependency scanners: Syft builds the CycloneDX SBOM of the dir, Grype and OSV-Scanner match that SBOM against the
// read-only vuln DB from `berite dbupdate`. Upstream images pinned by digest, never pulled by Berite (`docker pull`
// them, or compose builds berite-*). None of them gets a network: update checks are switched off.
var (
	syft = scanner{
		name:    "syft",
		title:   "Syft",
		image:   "docker.io/anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03",
		cmd:     []string{"scan", "dir:/src", "-o", "cyclonedx-json", "-q"},
		env:     []string{"SYFT_CHECK_FOR_APP_UPDATE=false", "TMPDIR=/tmp"},
		version: "1.58.0",
	}
	// GRYPE_DB_VALIDATE_AGE=false: BERITE_VULNDB_MAX_AGE (vulndb_stale) is the only age rule; Grype's own 120h
	// build-age check would fail every scan, silently under -q, once an install raises it past 5 days.
	// GOMEMLIMIT keeps Grype's Go heap near 900 MiB also on the biggest SBOM the merge can hold (40,000 matches); under
	// a 1 GiB cap its peaks often got it killed there, so the cap is 2 GiB.
	grype = scanner{
		name:    "grype",
		title:   "Grype",
		image:   "docker.io/anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77",
		cmd:     []string{"sbom:/in/sbom.cdx.json", "-o", "json", "-q"},
		env:     []string{"GRYPE_DB_CACHE_DIR=/db", "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_VALIDATE_AGE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false", "TMPDIR=/tmp", "GOMEMLIMIT=900MiB"},
		memory:  2 << 30,
		kind:    "dependency",
		version: "0.124.0",
	}
	// Exit 1 = vulns found, 128 = no packages in the SBOM; both are successful scans.
	osv = scanner{
		name:    "osv-scanner",
		title:   "OSV-Scanner",
		image:   "ghcr.io/google/osv-scanner:v2.8.1@sha256:d643fe87a1690564aad3675d994a2b602b03ac8284f54ee832b2222d0c0c2612",
		cmd:     []string{"scan", "source", "--offline", "--verbosity", "error", "--format", "json", "-L", "/in/sbom.cdx.json"},
		env:     []string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db", "TMPDIR=/tmp"},
		kind:    "dependency",
		version: "2.8.1",
		exits:   []int{1, 128},
	}
)

// stdlibFix rewrites the Go stdlib component's CycloneDX version from Syft's "go1.27.3" to "1.27.3" (its purl's
// version) while the SBOM streams to disk. OSV-Scanner matches on the component version, and "go1.27.3" is no
// Go semver, so it would match every stdlib advisory; Grype and SBOM consumers get the purl form too.
// A toolchain built with a GOEXPERIMENT stamps "go1.27.5-X:nodwarf5" (purl "1.27.5-X%3Anodwarf5"): as a semver
// prerelease Grype matched no advisory and OSV-Scanner every one fixed in 1.27.5, so the suffix is cut everywhere.
// shortcut: a byte match on Syft's compact encoder output ("name" right before "version"; stdlib has no group);
// TestStdlibSBOM runs the pinned Syft to catch a format change. Upgrade to a token rewrite if Syft's output varies.
type stdlibFix struct {
	w    io.Writer
	tail []byte // the last stdlibHold bytes, which may start a match split across writes
}

// stdlibRe's matches are at most stdlibHold bytes long; ${1}${2}${3}${4} is the fixed text of either alternative.
var stdlibRe = regexp.MustCompile(`("name":"stdlib","version":")go([^"]{1,64}?)(?:-X:[^"]{1,64})?(")|` +
	`(pkg:golang/stdlib@[^"?@]{1,64}?)-X%3A[^"?&]{1,64}`)

const stdlibHold = 256

func (f *stdlibFix) Write(p []byte) (int, error) {
	buf := append(f.tail, p...)
	cut := len(buf) - stdlibHold // a match starting before cut is complete in buf
	out := make([]byte, 0, len(buf))
	pos := 0
	for _, m := range stdlibRe.FindAllSubmatchIndex(buf, -1) {
		if m[0] >= cut {
			break
		}
		out = stdlibRe.Expand(append(out, buf[pos:m[0]]...), []byte("${1}${2}${3}${4}"), buf, m)
		pos = m[1]
	}
	end := max(pos, cut)
	if _, err := f.w.Write(append(out, buf[pos:end]...)); err != nil {
		return 0, err
	}
	f.tail = append([]byte{}, buf[end:]...)
	return len(p), nil
}

// flush writes the held-back tail; call once after the last Write.
func (f *stdlibFix) flush() error {
	_, err := f.w.Write(stdlibRe.ReplaceAll(f.tail, []byte("${1}${2}${3}${4}")))
	return err
}

// sarifTools is every scanner that produces findings, in the order of a SARIF result's properties.sources.
var sarifTools = []*scanner{&gitleaks, &betterleaks, &grype, &osv, &trivy, &grant, &zap, &nuclei, &artemis, &artemisInject, &nucleiActive, &bandit, &gosec, &opengrep, &prowler, &kubescape, &vuls}

// fetchImage downloads one image from a registry as a file (deploy/fetch); BERITE_FETCH_IMAGE overrides it.
const fetchImage = "berite-fetch:0.22.1-b5"

// SandboxImages is every image a sandbox can run: per scanner name the override in images (BERITE_*_IMAGE, as the
// worker and dbupdate read them) or else the default. docker-guard creates containers from these only. New ones go
// last: the start check on Kubernetes takes the first two by place.
func SandboxImages(images map[string]string) []string {
	out := []string{cmp.Or(images["git"], gitImage)}
	for _, sc := range slices.Concat(sarifTools, []*scanner{&syft, &govulncheck}) {
		out = append(out, cmp.Or(images[sc.name], sc.image))
	}
	return append(out, FetchImage(images))
}

// FetchImage is the download image, with the override in images: docker-guard lets only this one on
// BERITE_FETCH_NETWORK.
func FetchImage(images map[string]string) string { return cmp.Or(images["fetch"], fetchImage) }

// Gitleaks v8.30.1 (MIT), our own build (deploy/gitleaks). No registry in the name on purpose; a missing image fails
// the scan, it is never pulled. --redact keeps secret values out of the report and the container log; --exit-code 0
// so any non-zero exit means the scan itself failed.
// The scanned repo must not be able to switch the scan off: --config (secretsConfig) beats (repo)/.gitleaks.toml, the
// ignore-file path points at /dev/null, a repo .gitleaksignore is masked, and inline gitleaks:allow comments are
// ignored.
// The report is SARIF from gitleaksTemplate, not --report-format sarif: that one is built whole in memory, about
// 40 KB per result, so about 24,000 results hit the 1 GiB sandbox limit; the template streams it.
var gitleaks = scanner{
	name:  "gitleaks",
	title: "Gitleaks",
	image: "berite-gitleaks:8.30.1-b1",
	cmd: []string{"dir", "/src", "--config", secretsConfig, "--no-banner", "--redact", "--exit-code", "0", "--log-level", "warn",
		"--report-format", "template", "--report-template", "/in/sarif.tmpl", "--report-path", "/dev/stdout",
		"--ignore-gitleaks-allow", "--gitleaks-ignore-path", "/dev/null"},
	mask:     []string{".gitleaksignore"},
	kind:     "secret",
	severity: "high",
	version:  "8.30.1",
}

// gitleaksTemplate is the part of Gitleaks' SARIF that Berite reads (no secret, no snippet), as a Go template over
// its findings.
const gitleaksTemplate = `{"runs":[{"results":[{{range $i, $f := .}}{{if $i}},{{end}}
{"ruleId":{{toJson $f.RuleID}},"locations":[{"physicalLocation":{"artifactLocation":{"uri":{{toJson $f.File}}},` +
	`"region":{"startLine":{{$f.StartLine}},"startColumn":{{$f.StartColumn}},"endLine":{{$f.EndLine}},"endColumn":{{$f.EndColumn}}}}}]}{{end}}]}]}
`

// secretsConfig is where each secrets scanner reads its config: its default at the pinned version with the global
// path filter cut (gen_secrets.go), so no file name the scanned tree picks (node_modules/, *-1.0.dist-info/,
// gitleaks.toml...) decides what is read; .beriteignore stays the only path filter. An [extend] of the default
// would add its path filter back.
const secretsConfig = "/in/config.toml"

//go:generate go run gen_secrets.go
var (
	//go:embed gitleaks.toml
	gitleaksConfig string
	//go:embed betterleaks.toml
	betterleaksConfig string
)

// inFile writes data into the scan's blob dir as name and mounts it read-only at target in spec; the caller removes
// the returned file after the run. Readable by all: a scanner may run as the scanned dir's owner.
func inFile(blob string, spec *docker.Spec, name, data, target string) (string, error) {
	p := filepath.Join(blob, name)
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		return p, err
	}
	spec.Mounts = append(spec.Mounts, docker.Mount{Type: "bind", Source: p, Target: target, ReadOnly: true})
	return p, os.Chmod(p, 0o644)
}

// Betterleaks v2.0.3 (MIT), our own build (deploy/betterleaks), the second secrets scanner on the same dir. Like
// Gitleaks: --redact, --exit-code 0, allow markers off, its config at secretsConfig, and the repo's .betterleaks.toml
// and .betterleaksignore are never loaded (only --config and its env vars load one). In v2 -v means --validate:
// validation and analysis would send found secrets to their providers, so both are off with =false
// (BETTERLEAKS_ANALYZE beats --validate=false alone). The report is JSONL, one line per finding and the scan's state
// last; exit 1 is an incomplete scan.
var betterleaks = scanner{
	name:  "betterleaks",
	title: "Betterleaks",
	image: "berite-betterleaks:2.0.3-b1",
	cmd: []string{"fs", "/src", "--config", secretsConfig, "--no-banner", "--no-color", "--redact", "--exit-code", "0", "--log-level", "warn",
		"--validate=false", "--analyze=false", "--no-allow-signatures", "--jsonl", "-o", "-"},
	kind:     "secret",
	severity: "low", // a confidence it doesn't name
	version:  "2.0.3",
	exits:    []int{1},
}

// betterleaksTimeout bounds one Betterleaks run (it opens nested archives with no size cap in fs mode, so a zip bomb
// would hold the worker until the lease ends); a var for the test.
var betterleaksTimeout = 5 * time.Minute

// betterleaksRun is betterleaks with a fresh --hmac-key, never stored: its report's match.fingerprint is then an HMAC
// under a key nobody keeps, not a plain SHA-256 of the secret left in the container's log.
func betterleaksRun() scanner {
	k := make([]byte, 32)
	rand.Read(k) // never fails: crypto/rand crashes the program instead
	sc := betterleaks
	sc.cmd = append(slices.Clip(sc.cmd), "--hmac-key", hex.EncodeToString(k))
	return sc
}

const secretsOOMReason = " ran out of memory, so it checked no file for secrets and its earlier secret findings stay open"

// runSecrets runs Gitleaks, then Betterleaks, with spec (its /src is root) and hands each result to each, with the
// scanner that reported it, once that run has ended. Each report goes to an unlinked file first: a scanner killed at its
// memory limit (one huge file of tokens; a rerun would die the same way) may have printed part of it, so nothing of
// that run counts. That, or a Betterleaks scan that says it is incomplete or was cut at betterleaksTimeout, leaves a
// secrets gap naming the scanner, and the scan goes on; the caller keeps that scanner's open findings open. check
// (nil: none) runs as each report starts.
func (s *Service) runSecrets(ctx context.Context, blob string, spec docker.Spec, root *os.Root, check func() error, each func(*scanner, *sarif.Result) error) ([]coverageGap, error) {
	var gaps []coverageGap
	for _, sc := range []scanner{gitleaks, betterleaksRun()} {
		spec := spec
		cfg := betterleaksConfig
		if sc.name == gitleaks.name {
			tmpl, err := inFile(blob, &spec, "gitleaks.tmpl", gitleaksTemplate, "/in/sarif.tmpl")
			defer os.Remove(tmpl)
			if err != nil {
				return nil, err
			}
			cfg = gitleaksConfig
		}
		p, err := inFile(blob, &spec, sc.name+".toml", cfg, secretsConfig)
		defer os.Remove(p)
		if err != nil {
			return nil, err
		}
		f, err := os.CreateTemp(blob, ".secrets-*")
		if err != nil {
			return nil, err
		}
		os.Remove(f.Name())
		defer f.Close()
		steps(ctx).start(sc.title)
		sctx, cancel := ctx, context.CancelFunc(func() {})
		if sc.name == betterleaks.name {
			sctx, cancel = context.WithTimeout(ctx, betterleaksTimeout)
		}
		err = s.sandboxed(sctx, &sc, spec, func(r io.Reader) error {
			if check != nil {
				if err := check(); err != nil {
					return err
				}
			}
			_, err := io.Copy(&syncWriter{f: f}, r)
			return err
		})
		cut := err != nil && sctx.Err() != nil && ctx.Err() == nil
		cancel()
		gap := coverageGap{File: ".", Check: "secrets", Scanner: sc.name, Count: 1, Examples: []string{"killed at its memory limit"},
			Reason: sc.title + secretsOOMReason}
		if errClass(ctx, err) == "scanner_oom" {
			steps(ctx).end(sc.title)
			gaps = append(gaps, gap)
			continue
		} else if err != nil && !cut {
			return nil, err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		sc.spans = newSpans(ctx)
		one := func(res *sarif.Result) error {
			if err := ctx.Err(); err != nil {
				return err // the replay runs after the sandbox: the scan's deadline and cancel still end it
			}
			if sc.spans.left <= 0 {
				return errSpanBudget
			}
			return each(&sc, res)
		}
		complete := !cut
		if cut {
			err = nil // cut at its deadline: its partial report counts for nothing
		} else if sc.name == gitleaks.name {
			err = sarif.Each(bufio.NewReader(f), one)
		} else {
			complete, err = eachBetterleaks(bufio.NewReader(f), root, sc.spans, one)
		}
		if errors.Is(err, errSpanBudget) {
			gap.Examples = []string{"report over its read budget"}
			gap.Reason = sc.title + spanBudgetReason
			gaps = append(gaps, gap)
			steps(ctx).end(sc.title)
			continue
		}
		if err != nil {
			if ce := (*classErr)(nil); !errors.As(err, &ce) {
				err = &classErr{"sandbox_error", fmt.Errorf("%s: %w", sc.name, err)}
			}
			return nil, err
		}
		if !complete {
			gap.Examples = []string{"scan incomplete"}
			gap.Reason = sc.title + " did not finish its scan, so it did not check every file for secrets and its earlier secret findings stay open"
			gaps = append(gaps, gap)
		}
		steps(ctx).end(sc.title)
	}
	return gaps, nil
}

// confidenceLevel is the SARIF level of a Betterleaks confidence, as severity() reads it back.
var confidenceLevel = map[string]string{"high": "error", "medium": "warning", "low": "note"}

// eachBetterleaks hands each finding of Betterleaks' JSONL report r to each as a SARIF result like Gitleaks': the rule
// id from its rule hash (--redact turns the secret into "REDACTED" wherever it appears, rule_id and path included),
// the path resolved against root (blPath), the columns counted as Gitleaks does (see spanCols) and the level from its
// confidence. No match field is read: they hold the (redacted) secret and an unkeyed SHA-256 of it. complete: the
// report ended with a scan that says it is complete.
func eachBetterleaks(r io.Reader, root *os.Root, sp *spans, each func(*sarif.Result) error) (complete bool, err error) {
	dec := json.NewDecoder(r)
	for {
		var line struct {
			Finding *struct {
				RuleID     string `json:"rule_id"`
				RuleHash   string `json:"rule_hash"`
				Confidence string `json:"confidence"`
				Location   struct {
					Path        string `json:"path"`
					StartLine   int    `json:"start_line"`
					EndLine     int    `json:"end_line"`
					StartColumn int    `json:"start_column"`
					EndColumn   int    `json:"end_column"`
				} `json:"location"`
			} `json:"finding"`
			Scan *struct {
				State string `json:"state"`
			} `json:"scan"`
		}
		if err := dec.Decode(&line); err == io.EOF {
			return complete, nil
		} else if err != nil {
			return false, err
		}
		if line.Scan != nil {
			complete = line.Scan.State == "complete"
		}
		if f := line.Finding; f != nil {
			l := f.Location
			reg := sarif.Region{StartLine: l.StartLine, StartColumn: l.StartColumn, EndLine: l.EndLine, EndColumn: l.EndColumn}
			if reg.StartLine > 1 {
				reg.StartColumn++
			}
			if reg.EndLine > 1 {
				reg.EndColumn++
			}
			file, member := blPath(sp, root, strings.TrimPrefix(l.Path, "/src/"), reg)
			if member != "" {
				reg = sarif.Region{StartLine: l.StartLine} // the member's line: no span to read in the archive
			}
			res := &sarif.Result{RuleID: cmp.Or(ai.BetterleaksRule(f.RuleHash), f.RuleID), Level: confidenceLevel[f.Confidence],
				Locations: make([]sarif.Location, 1)}
			res.Message.Text = member
			res.Locations[0].PhysicalLocation.ArtifactLocation.URI = "/src/" + file
			res.Locations[0].PhysicalLocation.Region = reg
			if err := each(res); err != nil {
				return false, err
			}
		}
	}
}

// blPath maps Betterleaks' path p (relative to root) to the file under root it names, and the archive member when p is
// "<archive>!<member>" (Betterleaks opens archives; the member's path is not a file). A p with "REDACTED" that is no
// file had the secret in it: it is the one file whose name fits p with one value v for every "REDACTED" and whose
// span reg (Gitleaks' columns) holds v. Unresolved: p itself, so the finding keeps its line key there; so is a p whose
// glob matches over maxGlobMatches files or runs out of sp's walk budget, or whose candidates outnumber sp's reads left.
func blPath(sp *spans, root *os.Root, p string, reg sarif.Region) (file, member string) {
	if _, err := root.Stat(p); err == nil {
		return p, ""
	}
	for i, c := range p {
		if c != '!' {
			continue
		}
		if fi, err := root.Stat(p[:i]); err == nil && fi.Mode().IsRegular() {
			return p[:i], p[i+1:]
		}
	}
	parts := strings.Split(p, "REDACTED")
	if len(parts) < 2 {
		return p, ""
	}
	pat := make([]string, len(parts))
	for i, s := range parts {
		pat[i] = globMeta.ReplaceAllString(s, `\$0`)
	}
	names, ok := sp.glob(root, strings.Join(pat, "*"), path.Dir(parts[0]+"x"))
	if !ok {
		return p, ""
	}
	fixed := len(strings.Join(parts, ""))
	found := ""
	for _, name := range names {
		n := (len(name) - fixed) / (len(parts) - 1)
		if n < 1 || len(name) < len(parts[0])+n {
			continue
		}
		v := name[len(parts[0]) : len(parts[0])+n]
		if strings.Join(parts, v) != name { // the cheap test first
			continue
		}
		if sp.reads--; sp.reads < 0 {
			return p, "" // the report's candidate reads are spent: no answer is sure
		}
		span := readSpan(sp, root, name, reg)
		ok := bytes.Contains(span, []byte(v))
		clear(span)
		if ok {
			if found != "" {
				return p, "" // two files fit: neither is sure
			}
			found = name
		}
	}
	return cmp.Or(found, p), ""
}

var globMeta = regexp.MustCompile(`[*?[\\]`)

// Bounds on one secrets report's span reads (spans).
const (
	spanOpen       = 4 << 10   // what one open counts, so many tiny files cost too
	spanStep       = 64 << 10  // bytes between a file's checkpoints
	maxSpanMarks   = 64 << 10  // checkpoints held (16 bytes each)
	maxGlobWalk    = 1_000_000 // folder entries blPath's globs visit
	maxGlobMatches = 1000      // files one redacted path may match
	maxSpanReads   = 10_000    // candidate files blPath reads
)

// maxSpanBytes caps the bytes readSpan reads for one report, plus spanOpen per file opened: past it the report stops
// with a gap. A var for the test.
var maxSpanBytes int64 = 8 << 30

var errSpanBudget = errors.New("secret spans over their read budget")

const spanBudgetReason = " reported more secrets than Berite reads back in one scan (8 GiB of files)" +
	", so its later findings are missing from this scan and its earlier secret findings stay open"

// spans is one secrets report's reading of the scanned files. readSpan starts at the last checkpoint at or before a
// span instead of line 1, so a file is read about once however many findings it holds; blPath walks one redacted
// path's glob once for all its findings in a row. The bytes read and the glob entries visited are capped, and the
// walks stop when ctx ends.
type spans struct {
	ctx      context.Context
	left     int64                 // bytes left to read
	walk     int                   // glob entries left to visit
	reads    int                   // candidate reads left
	marks    map[string][]spanMark // root name NUL file: checkpoints in line order
	nmarks   int
	pattern  string // the last glob and its matches
	matches  []string
	globOver bool
}

// spanMark is a checkpoint: line starts at byte off.
type spanMark struct {
	line int
	off  int64
}

func newSpans(ctx context.Context) *spans {
	return &spans{ctx: ctx, left: maxSpanBytes, walk: maxGlobWalk, reads: maxSpanReads, marks: map[string][]spanMark{}}
}

// mark adds a checkpoint for file k if it is spanStep past the last one.
func (c *spans) mark(k string, line int, off int64) {
	m := c.marks[k]
	if c.nmarks >= maxSpanMarks || off < spanStep || len(m) > 0 && (line <= m[len(m)-1].line || off < m[len(m)-1].off+spanStep) {
		return
	}
	c.marks[k] = append(m, spanMark{line, off})
	c.nmarks++
}

// glob lists the regular files under root that match pattern (fs.Glob's syntax), walking from start (the folder the
// pattern's fixed prefix names) only into folders the pattern can reach. ok false: over maxGlobMatches, the walk
// budget spent, or ctx ended. The last pattern's answer is kept: a file's findings come in a row.
func (c *spans) glob(root *os.Root, pattern, start string) (names []string, ok bool) {
	if c.pattern == pattern { // never "": a glob has a *
		return c.matches, !c.globOver
	}
	segs := strings.Split(pattern, "/")
	over := errors.New("over")
	err := walkRoot(root, start, func(p string, d fs.DirEntry, err error) error {
		if c.walk--; c.walk < 0 || c.ctx.Err() != nil {
			return over
		}
		if err != nil || p == "." {
			return nil
		}
		ps := strings.Split(p, "/")
		if m, _ := path.Match(strings.Join(segs[:min(len(ps), len(segs))], "/"), p); !m || len(ps) > len(segs) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		switch {
		case d.IsDir() && len(ps) == len(segs):
			return fs.SkipDir
		case d.Type().IsRegular() && len(ps) == len(segs):
			if len(names) == maxGlobMatches {
				return over
			}
			names = append(names, p)
		}
		return nil
	})
	c.pattern, c.matches, c.globOver = pattern, names, err != nil
	return names, err == nil
}

// sandbox is the container spec for one scan of path (root = path opened with os.OpenRoot). A masked file that is
// not a regular file fails the scan: the runtime would mount over a symlink's target and hide that file instead.
func sandbox(sc *scanner, path, user string, root *os.Root) (docker.Spec, error) {
	mounts := []docker.Mount{{Type: "bind", Source: path, Target: "/src", ReadOnly: true}}
	for _, name := range sc.mask {
		fi, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return docker.Spec{}, &classErr{"path_rejected", err}
		}
		if !fi.Mode().IsRegular() {
			return docker.Spec{}, &classErr{"path_rejected", fmt.Errorf("%s is a symlink or not a regular file", name)}
		}
		mounts = append(mounts, docker.Mount{Type: "bind", Source: "/dev/null", Target: "/src/" + name, ReadOnly: true})
	}
	return docker.Spec{Image: sc.image, Cmd: sc.cmd, Env: sc.env, User: user, Mounts: mounts}, nil
}

// finding is one normalized result, ready for the finding upsert.
type finding struct {
	key, ruleID, title, file, severity string
	line                               int
}

// normalize maps a SARIF result to a finding. root is the scanned directory opened with os.OpenRoot,
// so a hostile report cannot make us read outside it.
func normalize(sc *scanner, asset string, root *os.Root, r *sarif.Result) finding {
	uri, reg := r.Location()
	file := strings.TrimPrefix(uri, "/src/")
	f := finding{ruleID: r.RuleID, title: r.RuleID, file: file, line: reg.StartLine, severity: severity(r.Level, sc.severity)}
	if m := r.Message.Text; m != "" { // Betterleaks: archive member m of file, at the member's line (Gitleaks sets no message)
		f.title = r.RuleID + " in archive member " + m
		f.key = key(sc.kind, asset, file, r.RuleID, strconv.Itoa(reg.StartLine), m)
		return f
	}
	if sc.kind == "secret" {
		if span := readSpan(sc.spans, root, file, reg); span != nil {
			h := sha256.Sum256(span)
			clear(span) // don't leave the raw secret in memory longer than needed
			f.key = key(sc.kind, asset, file, hex.EncodeToString(h[:]))
			return f
		}
	}
	// shortcut: without a readable secret span (or for non-secret kinds) the key is rule+file+line, so moving
	// the finding reopens it; add per-kind fingerprints with the next adapter.
	f.key = key(sc.kind, asset, file, r.RuleID, strconv.Itoa(reg.StartLine))
	return f
}

// key is the fingerprint: SHA-256 over NUL-separated parts.
func key(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])
}

// fingerprint is the stored key: HMAC-SHA256 of the plain key under BERITE_FINGERPRINT_KEY, so neither the
// API nor a DB dump lets anyone confirm a guessed secret offline. "h1:" marks keyed values.
// shortcut: without the key the plain SHA-256 is stored (logged at start); make the key required once
// compose/.env provide it.
func (s *Service) fingerprint(plain string) string {
	if s.FPKey == nil {
		return plain
	}
	m := hmac.New(sha256.New, s.FPKey)
	m.Write([]byte(plain))
	return "h1:" + hex.EncodeToString(m.Sum(nil))
}

func severity(level, def string) string {
	switch level {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note":
		return "low"
	}
	return def
}

// readSpan returns the bytes gitleaks located (the secret), reading only lines up to reg.EndLine, from c's last
// checkpoint before them (c nil: from line 1). Returns nil if the file (a regular one: openRegular) or span cannot be
// read, or c's byte budget is spent.
func readSpan(c *spans, root *os.Root, file string, reg sarif.Region) []byte {
	if reg.StartLine < 1 || reg.EndLine < reg.StartLine || c != nil && c.left <= 0 {
		return nil
	}
	fh, err := openRegular(root, file)
	if err != nil {
		return nil
	}
	defer fh.Close()
	at, k := spanMark{line: 1}, root.Name()+"\x00"+file
	if c != nil {
		m := c.marks[k]
		i, ok := slices.BinarySearchFunc(m, reg.StartLine, func(m spanMark, l int) int { return cmp.Compare(m.line, l) })
		if ok {
			at = m[i]
		} else if i > 0 {
			at = m[i-1]
		}
		if _, err := fh.Seek(at.off, io.SeekStart); err != nil {
			return nil
		}
	}
	off := at.off
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20) // lines > 1 MiB (minified files) fall back to the line key
	sc.Split(func(data []byte, eof bool) (int, []byte, error) {
		n, tok, err := bufio.ScanLines(data, eof)
		off += int64(n) // the start of the next line once tok is returned
		return n, tok, err
	})
	var buf []byte
	var last int // length of the last line in buf
	for n := at.line; n <= reg.EndLine && sc.Scan(); n++ {
		if c != nil {
			c.mark(k, n+1, off)
		}
		if n < reg.StartLine {
			continue
		}
		if n > reg.StartLine {
			buf = append(buf, '\n')
		}
		buf = append(buf, sc.Bytes()...)
		last = len(sc.Bytes())
	}
	if c != nil {
		c.left -= off - at.off + spanOpen
	}
	start, _ := spanCols(reg.StartLine, reg.StartColumn, reg.EndColumn)
	_, end := spanCols(reg.EndLine, reg.StartColumn, reg.EndColumn)
	end += len(buf) - last
	if sc.Err() != nil || start < 0 || end > len(buf) || start >= end || len(buf) == 0 {
		clear(buf)
		return nil
	}
	span := bytes.Clone(buf[start:end])
	clear(buf)
	return span
}

// spanCols converts gitleaks SARIF columns to 0-based [start, end) byte offsets within a line.
// Gitleaks counts columns from the preceding '\n' byte, so after line 1 both are one too high
// (gitleaks detect/location.go); its endColumn is inclusive on line 1. Same in v8.28.0 and v8.30.1.
func spanCols(line, startCol, endCol int) (int, int) {
	if line > 1 {
		return startCol - 2, endCol - 1
	}
	return startCol - 1, endCol
}
