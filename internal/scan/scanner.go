package scan

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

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
	// GOMEMLIMIT: Grype's Go heap collects before the 1 GiB cap kills it, about 25 % more matches before scanner_oom.
	grype = scanner{
		name:    "grype",
		title:   "Grype",
		image:   "docker.io/anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77",
		cmd:     []string{"sbom:/in/sbom.cdx.json", "-o", "json", "-q"},
		env:     []string{"GRYPE_DB_CACHE_DIR=/db", "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_VALIDATE_AGE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false", "TMPDIR=/tmp", "GOMEMLIMIT=900MiB"},
		kind:    "dependency",
		version: "0.124.0",
	}
	// Exit 1 = vulns found, 128 = no packages in the SBOM; both are successful scans.
	osv = scanner{
		name:    "osv-scanner",
		title:   "OSV-Scanner",
		image:   "ghcr.io/google/osv-scanner:v2.8.0@sha256:ac5adadd5ad1bedcb2b09b68f7955084237754dbcc2cb77220fdb05d3d71cb7e",
		cmd:     []string{"scan", "source", "--offline", "--verbosity", "error", "--format", "json", "-L", "/in/sbom.cdx.json"},
		env:     []string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db", "TMPDIR=/tmp"},
		kind:    "dependency",
		version: "2.8.0",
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
var sarifTools = []*scanner{&gitleaks, &grype, &osv, &trivy, &grant, &zap, &nuclei, &artemis, &artemisInject, &bandit, &gosec, &opengrep, &prowler}

// SandboxImages is every image a sandbox can run: per scanner name the override in images (BERITE_*_IMAGE, as the
// worker and dbupdate read them) or else the default. docker-guard creates containers from these only.
func SandboxImages(images map[string]string) []string {
	out := []string{cmp.Or(images["git"], gitImage)}
	for _, sc := range slices.Concat(sarifTools, []*scanner{&syft, &govulncheck}) {
		out = append(out, cmp.Or(images[sc.name], sc.image))
	}
	return out
}

// Gitleaks v8.30.1 (MIT), our own build (deploy/gitleaks). No registry in the name on purpose; a missing image fails
// the scan, it is never pulled. --redact keeps secret values out of the report and the container log; --exit-code 0
// so any non-zero exit means the scan itself failed.
// The scanned repo must not be able to switch the scan off: GITLEAKS_CONFIG_TOML beats (repo)/.gitleaks.toml, the
// ignore-file path points at /dev/null, a repo .gitleaksignore is masked, and inline gitleaks:allow comments are
// ignored.
// The report is SARIF from gitleaksTemplate, not --report-format sarif: that one is built whole in memory, about
// 40 KB per result, so about 24,000 results hit the 1 GiB sandbox limit; the template streams it.
var gitleaks = scanner{
	name:  "gitleaks",
	title: "Gitleaks",
	image: "berite-gitleaks:8.30.1-b1",
	cmd: []string{"dir", "/src", "--no-banner", "--redact", "--exit-code", "0", "--log-level", "warn",
		"--report-format", "template", "--report-template", "/in/sarif.tmpl", "--report-path", "/dev/stdout",
		"--ignore-gitleaks-allow", "--gitleaks-ignore-path", "/dev/null"},
	env:      []string{"GITLEAKS_CONFIG_TOML=[extend]\nuseDefault = true\n"},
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

// gitleaksMount writes gitleaksTemplate into the scan's blob dir and mounts it into spec; the caller removes the
// returned file after the run. Readable by all: Gitleaks may run as the scanned dir's owner.
func gitleaksMount(blob string, spec *docker.Spec) (string, error) {
	p := filepath.Join(blob, "gitleaks.tmpl")
	if err := os.WriteFile(p, []byte(gitleaksTemplate), 0o644); err != nil {
		return p, err
	}
	spec.Mounts = append(spec.Mounts, docker.Mount{Type: "bind", Source: p, Target: "/in/sarif.tmpl", ReadOnly: true})
	return p, os.Chmod(p, 0o644)
}

const gitleaksOOMReason = "Gitleaks ran out of memory, so no file was checked for secrets and earlier secret findings stay open"

// runGitleaks runs Gitleaks with spec and hands each result to each once it has ended. Its report goes to an unlinked
// file first: killed at its memory limit (one huge file of tokens; a rerun would die the same way) it may have printed
// part of it, so nothing of that run counts and the scan goes on with a blind secrets gap; the caller keeps Gitleaks'
// open findings open. check (nil: none) runs as the report starts.
func (s *Service) runGitleaks(ctx context.Context, blob string, spec docker.Spec, check func() error, each func(*sarif.Result) error) ([]coverageGap, error) {
	sc := gitleaks
	tmpl, err := gitleaksMount(blob, &spec)
	defer os.Remove(tmpl)
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(blob, ".gitleaks-*")
	if err != nil {
		return nil, err
	}
	os.Remove(f.Name())
	defer f.Close()
	steps(ctx).start(sc.title)
	err = s.sandboxed(ctx, &sc, spec, func(r io.Reader) error {
		if check != nil {
			if err := check(); err != nil {
				return err
			}
		}
		_, err := io.Copy(&syncWriter{f: f}, r)
		return err
	})
	if errClass(ctx, err) == "scanner_oom" {
		steps(ctx).end(sc.title)
		return []coverageGap{{File: ".", Check: "secrets", Count: 1, Examples: []string{"killed at its memory limit"}, Reason: gitleaksOOMReason}}, nil
	} else if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if err := sarif.Each(bufio.NewReader(f), each); err != nil {
		if ce := (*classErr)(nil); !errors.As(err, &ce) {
			err = &classErr{"sandbox_error", fmt.Errorf("%s: %w", sc.name, err)}
		}
		return nil, err
	}
	steps(ctx).end(sc.title)
	return nil, nil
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
	if sc.kind == "secret" {
		if span := readSpan(root, file, reg); span != nil {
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

// readSpan returns the bytes gitleaks located (the secret), reading only lines up to reg.EndLine.
// Returns nil if the file or span cannot be read.
func readSpan(root *os.Root, file string, reg sarif.Region) []byte {
	if reg.StartLine < 1 || reg.EndLine < reg.StartLine {
		return nil
	}
	fh, err := root.Open(file)
	if err != nil {
		return nil
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20) // lines > 1 MiB (minified files) fall back to the line key
	var buf []byte
	var last int // length of the last line in buf
	for n := 1; n <= reg.EndLine && sc.Scan(); n++ {
		if n < reg.StartLine {
			continue
		}
		if n > reg.StartLine {
			buf = append(buf, '\n')
		}
		buf = append(buf, sc.Bytes()...)
		last = len(sc.Bytes())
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
