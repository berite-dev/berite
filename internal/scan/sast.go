package scan

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/jsonstream"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/sarif"
	"github.com/berite-dev/berite/internal/web"
)

// SAST: Bandit on Python files and gosec on Go files, the tools' default rule sets, nothing filtered. Images have
// no registry (like gitleaks): we build them (deploy/), they are never pulled.
// The repo can't switch a check off (as for gitleaks): Bandit reads no .bandit file (--ini /dev/null) and
// ignores `# nosec`; gosec ignores `#nosec` (-nosec) and reads a config only with -conf.
// --exclude replaces Bandit's default list, whose entries match as substrings (".git" skipped .github/, "CVS"
// CVSutil/); its other entries (.tox, .eggs, *.egg, VCS dirs) hold Python a venv would, and venvs are checked.
var (
	bandit = scanner{
		name:    "bandit",
		title:   "Bandit",
		image:   "berite-bandit:1.9.4-b2",
		cmd:     []string{"--recursive", "/src", "--format", "json", "--quiet", "--exit-zero", "--ini", "/dev/null", "--ignore-nosec", "--exclude", "*/.git/*"},
		env:     []string{"HOME=/tmp", "TMPDIR=/tmp", "PYTHONDONTWRITEBYTECODE=1"},
		kind:    "sast",
		version: "1.9.4",
	}
	// gosec needs the go command (go/packages) at run time. Offline: no module or toolchain download (GOPROXY=off,
	// GOTOOLCHAIN=local), so a module's dependencies are missing unless vendored and type-checking fails where they
	// are used; gosec still runs its AST rules there and reports the type errors ("Golang errors"), which become
	// coverage gaps (gosecGaps). -concurrency 1: its log then tells which package an error is about (gosecLog); on the
	// sandbox's 2 CPUs that is no slower, as the go command gosec waits for uses both.
	gosec = scanner{
		name:  "gosec",
		title: "gosec",
		image: "berite-gosec:2.31.0-b1",
		cmd:   []string{"-fmt", "json", "-no-fail", "-nosec", "-concurrency", "1", "/src/..."},
		env: []string{"HOME=/tmp", "TMPDIR=/tmp", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOTELEMETRY=off",
			"GOFLAGS=-buildvcs=false", "GOCACHE=/tmp/gocache", "GOPATH=/tmp/gopath", "GOENV=off"},
		kind:    "sast",
		version: "2.31.0",
	}
	// Opengrep (LGPL-2.1, run as a separate process) with Berite's own rule pack only: /rules in the image, or
	// BERITE_OPENGREP_RULES mounted there read-only. The repo can't switch a rule off: nosem comments and
	// .semgrepignore files are ignored, .gitignore too (the worker decides the scope). --taint-intrafile follows taint
	// through functions of the same file (not across files); --verbose lists the files it skipped (over 1 MB,
	// minified), which become code gaps. node_modules is third-party code. --max-memory 700 leaves the wrapper room in
	// the 1 GiB sandbox with two jobs (900 got the container OOM-killed).
	opengrep = scanner{
		name:  "opengrep",
		title: "Opengrep",
		image: "berite-opengrep:2.2.0-b1",
		cmd: []string{"scan", "--config", "/rules", "--json", "--verbose", "--no-rewrite-rule-ids",
			"--disable-nosem", "--x-ignore-semgrepignore-files", "--no-git-ignore", "--taint-intrafile",
			"--exclude", "node_modules", "--exclude", ".git", "--exclude-minified-files",
			"--jobs", "2", "--timeout", "10", "--max-memory", "700", "/src"},
		env:     []string{"HOME=/tmp", "TMPDIR=/tmp"},
		kind:    "sast",
		version: "2.2.0",
	}
)

// opengrepTimeout bounds one Opengrep run; a var for the test.
var opengrepTimeout = 10 * time.Minute

// sastScanners are the SAST scanners a scan runs; a scan fixes only sast findings of these (imports have their own).
var sastScanners = []string{"bandit", "gosec", "opengrep"}

// SASTSeverities are BERITE_SAST_MIN_SEVERITY's values.
var SASTSeverities = []string{"low", "medium", "high"}

// sastMin is the BERITE_SAST_MIN_SEVERITY threshold; "" (a Service built in code) = low.
func (s *Service) sastMin() string { return cmp.Or(s.SASTMinSeverity, "low") }

// sastBelow reports whether a Bandit/gosec severity is under the threshold min: not stored, only counted. At low
// everything is reported, info (Bandit's UNDEFINED) too.
func sastBelow(sev, min string) bool { return min != "low" && rank(sev) < rank(min) }

// sastNotReported is a scan's sast_not_reported: the Bandit/gosec/Opengrep reports under the threshold. A tool's
// by_tool entry is null when its results are missing from the scan (over a cap, or Opengrep unfinished; a blind code
// gap says why): not counted, never a 0.
type sastNotReported struct {
	Count  int             `json:"count"`
	ByTool map[string]*int `json:"by_tool"`
	Min    string          `json:"min_severity"`
}

// Caps between a SAST scanner and the worker: stdout bytes and reports per scanner. Over either, that scanner's results
// are dropped for this scan and it becomes a blind code gap. Vars for the tests.
var (
	maxSASTOutput  int64 = 32 << 20 // 20,000 reports keep up to about this much (TestSASTRetained); 64 MiB did not fit the worker
	maxSASTReports       = 20000
)

// overCap: a scanner's output went over a cap; what says which, e.g. "report was over 32 MB".
type overCap struct{ what string }

func (e *overCap) Error() string { return e.what }

// capRead runs parse on at most max bytes of r. Over that it stops reading (the sandbox then removes the container)
// and returns an *overCap, whatever parse returned. It also caps one string and one value at depth base (jsonCaps),
// so one long token can't make the decoder hold it whole.
func capRead(r io.Reader, max int64, base int, parse func(io.Reader) error) error {
	lr := &io.LimitedReader{R: r, N: max + 1}
	err := parse(&jsonCaps{r: lr, base: base})
	if lr.N <= 0 {
		return &overCap{fmt.Sprintf("report was over %d MB", max>>20)}
	}
	return err
}

const capGapReason = "%[1]s's %[2]s, so %[1]s's results are missing from this scan and its earlier findings stay open"

// sastReport is one Bandit/gosec issue or one imported SARIF result, normalised. trivy: the Trivy check ids an
// Opengrep rule says it duplicates (metadata.trivy), upper case.
type sastReport struct {
	ruleID, title, description, file, snippet, norm, severity, confidence string
	line                                                                  int
	cwe, refs, trivy                                                      []string
}

// toolSeverity maps a tool's HIGH/MEDIUM/LOW to a finding severity; anything else (Bandit's UNDEFINED) is info.
func toolSeverity(s string) string {
	return cmp.Or(map[string]string{"high": "high", "medium": "medium", "low": "low"}[strings.ToLower(s)], "info")
}

// confidence maps a tool's confidence/precision to high | medium | low; "" = not given or unknown.
func confidence(s string) string {
	return map[string]string{"high": "high", "very-high": "high", "medium": "medium", "low": "low"}[strings.ToLower(s)]
}

// excerpt returns the lines numbered from..to of a tool's code excerpt ("<n><sep><code>" per line), without the
// numbers: the flagged code, not the context around it.
func excerpt(code, sep string, from, to int) string {
	var out []string
	for l := range strings.Lines(code) {
		n, text, ok := strings.Cut(strings.TrimSuffix(l, "\n"), sep)
		if i, err := strconv.Atoi(n); ok && err == nil && i >= from && i <= max(to, from) {
			out = append(out, text)
		}
	}
	return strings.Join(out, "\n")
}

// newSAST fills snippet (redacted, ≤ 500 characters, invisible characters removed) and norm (the code with whitespace
// collapsed, the fingerprint part; the title when there is no code) from the raw flagged code. Title and description
// are scrubbed too: Bandit's B105 title quotes the password it found.
func newSAST(r sastReport, code string) sastReport {
	var norm strings.Builder // = strings.Join(strings.Fields(code), " ") without a slice of every word
	for w := range strings.FieldsSeq(code) {
		if norm.Len() > 0 {
			norm.WriteByte(' ')
		}
		norm.WriteString(w)
	}
	r.norm = cmp.Or(norm.String(), r.title)
	code = inert(capText(code))
	if credentialRule(r) { // the flagged literal is the secret, whatever key (if any) it hides behind
		code, r.title, r.description = blankLiterals(code), blankLiterals(r.title), blankLiterals(r.description)
	}
	r.snippet = redact(code)
	r.title, r.description = shortTitle(scrub(r.title)), scrub(r.description)
	return r
}

// capText cuts s to maxCode bytes for redaction (redact is slow on 1 MiB); the partial last word goes too, so no
// cut-off secret is left unredacted.
func capText(s string) string {
	if len(s) <= maxCode {
		return s
	}
	return strings.TrimRightFunc(s[:maxCode], func(c rune) bool { return !unicode.IsSpace(c) })
}

// credentialRule: a hard-coded credential finding, by rule (gosec G101, Bandit B105–B107, Berite's own rules that flag
// a secret value under another CWE) or by CWE (259, 321, 798; an import's CWEs come from its rule's and result's tags).
func credentialRule(r sastReport) bool {
	return slices.ContainsFunc([]string{"G101", "B105", "B106", "B107", "berite.dockerfile.secret-in-env-arg",
		"berite.swift.userdefaults-secret", "berite.dart.shared-preferences-secret", "berite.vue.token-in-web-storage",
		"berite.vue.secret-in-web-storage"}, func(id string) bool { return strings.EqualFold(id, r.ruleID) }) ||
		slices.ContainsFunc(r.cwe, credentialCWE)
}

func credentialCWE(c string) bool { return c == "CWE-259" || c == "CWE-321" || c == "CWE-798" }

func shortTitle(s string) string {
	return cut(strings.Join(strings.Fields(s), " "), maxTitle)
}

// parseBandit streams Bandit's JSON report: results become reports, errors (files it could not parse) gaps, and
// metrics._totals' SEVERITY.* counts go to total (severity as toolSeverity maps it). Those count every issue found, also
// the ones --severity-level keeps out of results (Bandit 1.9.4). The gaps (heldGaps) go to gap once the report is read.
func parseBandit(r io.Reader, add func(sastReport), gap func(coverageGap), total func(sev string, n int)) error {
	dec := json.NewDecoder(r)
	var held heldGaps
	defer func() {
		for _, g := range held.list {
			gap(g)
		}
	}()
	return jsonstream.Object(dec, func(k string) error {
		switch k {
		case "metrics":
			return jsonstream.Object(dec, func(k string) error {
				if k != "_totals" {
					return jsonstream.Skip(dec)
				}
				var t map[string]float64
				if err := dec.Decode(&t); err != nil {
					return err
				}
				for k, n := range t {
					if sev, ok := strings.CutPrefix(k, "SEVERITY."); ok {
						total(toolSeverity(sev), int(n))
					}
				}
				return nil
			})
		case "results":
			return jsonstream.Array(dec, func() error {
				var b struct {
					Code, Filename  string
					IssueConfidence string           `json:"issue_confidence"`
					IssueCWE        struct{ ID int } `json:"issue_cwe"`
					IssueSeverity   string           `json:"issue_severity"`
					IssueText       string           `json:"issue_text"`
					LineNumber      int              `json:"line_number"`
					LineRange       []int            `json:"line_range"`
					MoreInfo        string           `json:"more_info"`
					TestID          string           `json:"test_id"`
				}
				if err := dec.Decode(&b); err != nil {
					return err
				}
				from, to := b.LineNumber, b.LineNumber
				if len(b.LineRange) > 0 {
					from, to = slices.Min(b.LineRange), slices.Max(b.LineRange)
				}
				rep := sastReport{ruleID: b.TestID, title: b.IssueText, file: strings.TrimPrefix(b.Filename, "/src/"), line: b.LineNumber,
					severity: toolSeverity(b.IssueSeverity), confidence: confidence(b.IssueConfidence)}
				if b.IssueCWE.ID > 0 {
					rep.cwe = []string{"CWE-" + strconv.Itoa(b.IssueCWE.ID)}
				}
				if b.MoreInfo != "" {
					rep.refs = []string{b.MoreInfo}
				}
				add(newSAST(rep, excerpt(b.Code, " ", from, to)))
				return nil
			})
		case "errors":
			return jsonstream.Array(dec, func() error {
				var e struct{ Filename, Reason string }
				if err := dec.Decode(&e); err != nil {
					return err
				}
				held.add(coverageGap{File: strings.TrimPrefix(e.Filename, "/src/"), Check: "code", Ecosystem: "Python", Count: 1,
					Examples: []string{shortTitle(e.Reason)}, Reason: banditReason, blind: true})
				return nil
			})
		}
		return jsonstream.Skip(dec)
	})
}

const (
	banditReason    = "Bandit could not parse this file, so it was not checked"
	gosecLoadGap    = "gosec could not load this package (offline: a module or Go version it needs is not available), so none of its files was checked"
	gosecTreeGap    = "gosec could not load the Go code (an error without a package, e.g. its compiler was killed), so none of its files was checked"
	gosecTypesGap   = "gosec could not type-check this package offline (module dependencies are not downloaded): its AST rules ran, its SSA-based checks did not (nor in packages that import this one), and type-based rules may miss findings, so earlier findings they can't see stay open"
	gosecNoPackages = "gosec found no Go package it could load (no .go files outside vendor folders, or none for this platform), so no Go code was checked"
	maxGapExamples  = 5
	// not "gosec could not …": untypedFindings reads those as missing modules
	gosecMemoryGap = "gosec ran out of memory during this scan, which may be why it could not fully check this package (a missing Go module in something it imports looks the same): its AST rules ran, its SSA-based checks did not, so earlier findings of those checks stay open"
)

// parseGosec streams gosec's JSON report. Its "Golang errors" (file or package → errors) become one gap per package
// dir: a package that did not load at all is blind (its earlier findings stay open), a type-checking failure is not
// (gosec still ran its AST rules there).
func parseGosec(r io.Reader, add func(sastReport), gap func(coverageGap)) error {
	dec := json.NewDecoder(r)
	type goErr struct {
		Line  int
		Error string
	}
	byDir := map[string]*coverageGap{}
	var whole *coverageGap // the "" key (no package path), kept aside: blind "." if it holds any non-repeat error
	err := jsonstream.Object(dec, func(k string) error {
		switch k {
		case "Issues":
			return jsonstream.Array(dec, func() error {
				var g struct {
					Severity, Confidence, Details, File, Code, Line string
					RuleID                                          string `json:"rule_id"`
					CWE                                             struct{ ID, URL string }
				}
				if err := dec.Decode(&g); err != nil {
					return err
				}
				a, b, _ := strings.Cut(g.Line, "-") // "41" or "41-43"
				from, _ := strconv.Atoi(a)
				to, _ := strconv.Atoi(b)
				rep := sastReport{ruleID: g.RuleID, title: g.Details, file: strings.TrimPrefix(g.File, "/src/"), line: from,
					severity: toolSeverity(g.Severity), confidence: confidence(g.Confidence)}
				if g.CWE.ID != "" {
					rep.cwe = []string{"CWE-" + g.CWE.ID}
				}
				if g.CWE.URL != "" {
					rep.refs = []string{g.CWE.URL}
				}
				add(newSAST(rep, excerpt(g.Code, ": ", from, to)))
				return nil
			})
		case "Golang errors":
			// streamed one error at a time; a dir keeps its count and a few examples, never the errors
			return jsonstream.Object(dec, func(k string) error {
				p := strings.TrimPrefix(strings.TrimPrefix(k, "/src"), "/")
				dir, file := p, strings.HasSuffix(p, ".go")
				if file {
					dir = path.Dir(p)
				}
				if dir == "" {
					dir = "." // "" has no package path (e.g. gosec's compiler was killed): the whole tree
				}
				g := byDir[dir]
				if k == "" {
					g = whole
				}
				if g == nil {
					g = &coverageGap{File: dir, Check: "code", Ecosystem: "Go", Reason: gosecTypesGap}
					if k == "" {
						whole = g
					} else {
						byDir[dir] = g
					}
				}
				return jsonstream.Array(dec, func() error {
					var e goErr
					if err := dec.Decode(&e); err != nil {
						return err
					}
					if k == "" && strings.HasPrefix(e.Error, "# ") {
						return nil // "# command-line-arguments\n…" repeats a file error that has its own key
					}
					g.Count++
					if msg := shortTitle(strings.TrimSpace(e.Error)); len(g.Examples) < maxGapExamples && !slices.Contains(g.Examples, msg) {
						g.Examples = append(g.Examples, msg)
					}
					if !file && e.Line == 0 {
						g.Reason, g.blind = gosecLoadGap, true
					}
					return nil
				})
			})
		}
		return jsonstream.Skip(dec)
	})
	if whole != nil && whole.Count > 0 { // any non-repeat error under "" blinds the whole tree, whatever other keys came
		whole.Reason, whole.blind = gosecTreeGap, true
		if g := byDir["."]; g != nil { // a root-package types gap folds into it; blind wins
			whole.Count += g.Count
			for _, x := range g.Examples {
				if len(whole.Examples) < maxGapExamples && !slices.Contains(whole.Examples, x) {
					whole.Examples = append(whole.Examples, x)
				}
			}
		}
		byDir["."] = whole
	}
	for _, d := range slices.Sorted(maps.Keys(byDir)) {
		gap(*byDir[d])
	}
	return err
}

// gosecSSA are gosec's checks that work on a package's SSA form (analyzers/analyzerslist.go at v2.31.0), which gosec
// builds only if the package and all it imports type-check. TestGosecChecks fails when an upgrade changes the list.
var gosecSSA = strings.Fields("G113 G115 G118 G119 G120 G121 G122 G123 G124 G407 G408 G409 G602 " +
	"G701 G702 G703 G704 G705 G706 G707 G708 G709 G710")

// gosecLog reads gosec's log (stderr) for the packages an SSA check did not run on: the report names one with a type
// error of its own, but not those that import it, nor one that uses a module whose own dependency is missing.
type gosecLog struct {
	dir     string          // of the package gosec is at
	untyped map[string]bool // dirs, "." = the root
	size    int             // bytes in untyped; past maxHeldPaths the rest is left out
	line    []byte
}

var gosecLogLine = regexp.MustCompile(`^\[gosec\] \S+ \S+ (?:Import directory: /src/?(.*)|Error (?:building the SSA representation of the package|running analyzer) .*)$`)

func (l *gosecLog) Write(p []byte) (int, error) {
	return logLines(&l.line, p, func(line []byte) {
		if m := gosecLogLine.FindSubmatch(line); m != nil && m[1] != nil {
			l.dir = cmp.Or(string(m[1]), ".")
		} else if m != nil {
			l.add(l.dir)
		}
	})
}

func (l *gosecLog) add(dir string) {
	if !l.untyped[dir] && l.size <= maxHeldPaths {
		l.untyped[dir], l.size = true, l.size+64+len(dir) // 64: a map entry
	}
}

// sastTargets reports whether the tree has a .py file (Bandit runs), a go.mod or a .go file (gosec runs: it also loads
// folders outside any module, and leaves _test.go files out) and a code (codeEcosystem)
// or IaC (iacEcosystem) file outside node_modules (Opengrep runs), lists the files the rules can't read or read only
// in part (ERB, Blade, Razor, Web Forms, Visualforce and EEx/HEEx templates and Vue components: template or
// Vue rules only, runSAST copies the components' script blocks out for the JavaScript and TypeScript rules; .rake/.ru/Rakefile,
// HAML/Slim, non-executable ruby scripts, Scala .sc/.sbt, PHP in .inc/.php5-style files, C# scripts, .ashx/.asmx
// handlers, C++ in .H/.h++/.ino, Lua inside nginx configs: not read at all) and the code or IaC files that are not
// valid UTF-8 (Opengrep's regex-backed rules silently skip those). .git is skipped. skip lists the Rust build output,
// vendored crates, vendored Go modules and CocoaPods dirs Opengrep leaves out on purpose (rustSkipDir, goVendorDir,
// podsDir), each safe to pass
// as an --exclude pattern. scripts maps the executable extension-less Ruby, JavaScript, PHP, Python, Elixir, Lua, Hack and
// shell scripts to their ecosystem; Opengrep reads them only if it knows their #! line (unreadScripts). over: the
// listed names passed maxTargetBytes, so every list is nil and Opengrep must not run (a PR author picks the file
// count and path length).
func sastTargets(root *os.Root) (py, golang, og bool, unparsed, invalid, skip []string, scripts map[string]string, over bool) {
	scripts = map[string]string{}
	var others []string // entries named like a skip dir but not skipped: an --exclude pattern matching them would hide them
	held := 0
	add := func(l *[]string, p string) bool { // false once over: every list is dropped then
		held += len(p) + 32 // + the string header and slice slack
		over = over || held > maxTargetBytes
		if !over && l != nil {
			*l = append(*l, p)
		}
		return !over
	}
	walk := func(dir string, skipping bool) {
		walkRoot(root, dir, func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return nil
			case d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules"):
				return fs.SkipDir
			case skipping && p != dir && rustSkipNames[d.Name()]:
				if d.IsDir() && (rustSkipDir(root, p) || goVendorDir(root, p) || podsDir(root, p)) {
					add(&skip, p)
					return fs.SkipDir
				}
				add(&others, p)
			}
			switch {
			case !d.Type().IsRegular():
			case strings.HasSuffix(p, ".py"):
				py = true
			case d.Name() == "go.mod" || path.Ext(p) == ".go" && !strings.HasSuffix(p, "_test.go"):
				golang = true
			case unparsedCode(p) || phpInclude(root, p) || visualforce(root, p) || nginxLua(root, p):
				og = true
				add(&unparsed, p)
			case path.Ext(p) == "":
				eco := scriptEcosystem(root, p)
				// Opengrep reads such a script only when it is executable
				if fi, err := d.Info(); eco != "" && err == nil && fi.Mode()&0o111 != 0 {
					if og = true; add(nil, p) {
						scripts[p] = eco
					}
				} else if eco == "Ruby" {
					og = true
					add(&unparsed, p)
				}
			}
			if d.Type().IsRegular() && (codeEcosystem(p) != "" || iacEcosystem(p) != "") {
				og = true
				if strings.HasSuffix(p, ".blade.php") || slices.Contains(templateExts, path.Ext(p)) {
					add(&unparsed, p)
				}
				// shortcut: executable extension-less scripts (also read by Opengrep) are not checked for UTF-8
				if fi, err := d.Info(); err == nil && fi.Size() <= opengrepMaxBytes {
					if b, err := root.ReadFile(p); err == nil && !utf8.Valid(b) {
						add(&invalid, p)
					}
				}
			}
			return nil
		})
	}
	walk(".", true)
	// Opengrep's --exclude matches a pattern against the end of any path ("target" also hides a/target), so
	// a skip dir is left out only when its pattern hits nothing else; otherwise it is scanned like the rest.
	kept := skip[:0:0]
	for _, p := range skip {
		if len(kept) < maxRustSkips && !strings.ContainsAny(p, "*?[]{}!\\") &&
			!slices.ContainsFunc(others, func(q string) bool { return q == p || strings.HasSuffix(q, "/"+p) }) {
			kept = append(kept, p)
		} else {
			walk(p, false)
		}
	}
	if over {
		return py, golang, og, nil, nil, nil, nil, true
	}
	return py, golang, og, unparsed, invalid, kept, scripts, false
}

// maxTargetBytes bounds the names sastTargets lists (about 2x that live in runSAST): the worker has 64 MiB. A var for
// the test.
var maxTargetBytes = 8 << 20

// rustSkipNames are the directory names rustSkipDir, goVendorDir and podsDir may skip; maxRustSkips bounds the
// --exclude flags of one run.
var rustSkipNames = map[string]bool{"target": true, "vendor": true, ".cargo": true, "Pods": true}

const maxRustSkips = 200

// rustSkipDir: Cargo's build output (target/ next to a Cargo.toml: generated code, copies of dependencies),
// vendored crates (`cargo vendor` puts them in vendor/ next to Cargo.toml) and a CARGO_HOME inside the tree (.cargo:
// registry and git checkouts) are third-party or generated code, skipped on purpose like node_modules, not a gap.
func rustSkipDir(root *os.Root, p string) bool {
	if path.Base(p) == ".cargo" {
		return true
	}
	fi, err := root.Stat(path.Join(path.Dir(p), "Cargo.toml"))
	return err == nil && fi.Mode().IsRegular()
}

// goVendorDir: `go mod vendor` puts copies of the module's dependencies in vendor/ next to go.mod; third-party
// code, skipped on purpose like node_modules, not a gap.
func goVendorDir(root *os.Root, p string) bool {
	if path.Base(p) != "vendor" {
		return false
	}
	fi, err := root.Stat(path.Join(path.Dir(p), "go.mod"))
	return err == nil && fi.Mode().IsRegular()
}

// podsDir: CocoaPods puts the third-party pods in Pods/ next to the Podfile; skipped on purpose like vendor/, not a
// gap. Opengrep reads their Objective-C headers as C and fails on most of them.
func podsDir(root *os.Root, p string) bool {
	if path.Base(p) != "Pods" {
		return false
	}
	fi, err := root.Stat(path.Join(path.Dir(p), "Podfile"))
	return err == nil && fi.Mode().IsRegular()
}

// skipGaps: one non-blind code gap for the skipped Rust dirs, one for the vendored Go modules and one for the
// CocoaPods dirs (none for none).
func skipGaps(root *os.Root, skip []string) (gaps []coverageGap) {
	var rs, gs, ps []string
	for _, d := range skip {
		switch {
		case goVendorDir(root, d):
			gs = append(gs, d)
		case podsDir(root, d):
			ps = append(ps, d)
		default:
			rs = append(rs, d)
		}
	}
	for _, k := range []struct {
		eco, reason string
		dirs        []string
	}{{"Rust", rustSkipGapReason, rs}, {"Go", goVendorGapReason, gs}, {"CocoaPods", podsGapReason, ps}} {
		if len(k.dirs) > 0 {
			gaps = append(gaps, coverageGap{File: ".", Check: "code", Ecosystem: k.eco, Count: len(k.dirs),
				Examples: k.dirs[:min(len(k.dirs), maxGapExamples)], Reason: k.reason})
		}
	}
	return gaps
}

// opengrepMaxBytes is Opengrep's --max-target-bytes default: bigger files are skipped (a blind gap of their own).
const opengrepMaxBytes = 1_000_000

// scriptEcosystem is the ecosystem a file's #! line names: Ruby (any word containing ruby), PHP (any word containing
// php), Python (any word containing python), Elixir (any word containing elixir), JavaScript (node, nodejs, ts-node,
// bun or deno as a word, also after env -S), Bash (sh or bash as a word, which Opengrep reads as Bash; dash, zsh and
// ksh it doesn't), Lua (lua, luajit or OpenResty's resty as a word), Crystal, OCaml, R (Rscript), Julia, Clojure
// (clojure, clj, bb), Hack (hhvm as a word), "" for anything else.
func scriptEcosystem(root *os.Root, p string) string {
	f, err := root.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, 128)
	n, _ := io.ReadFull(f, b)
	line, _, _ := bytes.Cut(b[:n], []byte("\n"))
	line, ok := bytes.CutPrefix(line, []byte("#!"))
	if !ok {
		return ""
	}
	if bytes.Contains(line, []byte("ruby")) {
		return "Ruby"
	}
	if bytes.Contains(line, []byte("php")) {
		return "PHP"
	}
	if bytes.Contains(line, []byte("python")) {
		return "Python"
	}
	if bytes.Contains(line, []byte("elixir")) {
		return "Elixir"
	}
	eco := ""
	for _, w := range strings.Fields(string(line)) {
		switch path.Base(w) {
		case "node", "nodejs", "ts-node", "bun", "deno":
			return "JavaScript"
		case "sh", "bash":
			eco = "Bash"
		}
		if slices.Contains([]string{"lua", "luajit", "resty"}, path.Base(w)) {
			return "Lua"
		}
		if eco := map[string]string{"crystal": "Crystal", "ocaml": "OCaml", "Rscript": "R", "julia": "Julia",
			"clojure": "Clojure", "clj": "Clojure", "bb": "Clojure"}[path.Base(w)]; eco != "" {
			return eco
		}
		if path.Base(w) == "hhvm" {
			return "Hack"
		}
	}
	return eco
}

// codeEcosystem is a file's ecosystem for Opengrep by extension (JavaScript, TypeScript, Ruby, Rust, Java, Kotlin,
// Scala, PHP, C#, Visual Basic, Apex, Python, Go, C, C++, Swift, Dart, Elixir, Solidity, Lua, Clojure, Crystal, Julia,
// OCaml, R, Hack, Move, Circom, Bash, and .NET for Web Forms pages) or name (JSON: only package.json, the one JSON file Berite's rules
// read), "" for any other file. The extensions are the ones Opengrep's parsers take (2.x; it also reads .tpl as PHP,
// left out here as Smarty templates use it too, and Lisp and Scheme files, left out as Berite has no rules for them;
// it skips .pyw; Hack in a .php file is labelled PHP; .hh is a C++ header far more often than Hack, so the Hack
// rules skip it; Cairo is left out as Berite has no rules for it), plus the templates only Berite's template rules read (templateExts), the HTML and XML files its
// text rules read, and Vue components, which Berite's Vue rules read as text and the JavaScript and TypeScript rules
// through vueScripts (Opengrep 2.x lists vue as a language but its parser fails on every .vue file). None of those is
// an extension a language parser takes (Opengrep's JavaScript parser reads no .html, .ejs or .vue file), so the text
// rules never run on a file a language pack already checks.
func codeEcosystem(p string) string {
	if path.Base(p) == "package.json" {
		return "JSON"
	}
	switch path.Ext(p) {
	case ".js", ".jsx", ".mjs", ".cjs":
		return "JavaScript"
	case ".ts", ".tsx", ".mts", ".cts":
		return "TypeScript"
	case ".rb", ".erb":
		return "Ruby"
	case ".rs":
		return "Rust"
	case ".java":
		return "Java"
	case ".kt", ".kts", ".ktm":
		return "Kotlin"
	case ".scala":
		return "Scala"
	case ".php", ".phtml":
		return "PHP"
	case ".cs", ".cshtml", ".razor":
		return "C#"
	case ".vb", ".vbhtml":
		return "Visual Basic"
	// shortcut: a LaTeX class file (.cls) is parsed as Apex too and shows as a code gap; tell them apart by the
	// .cls-meta.xml Salesforce writes next to each class if that turns out noisy
	case ".cls", ".trigger":
		return "Apex"
	case ".aspx", ".ascx", ".master":
		return ".NET"
	case ".py", ".pyi":
		return "Python"
	case ".go":
		return "Go"
	case ".c", ".h":
		return "C"
	// .C (upper case) is C++ by convention, and Opengrep reads it
	case ".cc", ".cpp", ".cxx", ".c++", ".C", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".tpp":
		return "C++"
	case ".swift":
		return "Swift"
	case ".dart":
		return "Dart"
	case ".sh", ".bash":
		return "Bash"
	case ".ex", ".exs", ".eex", ".heex", ".leex":
		return "Elixir"
	case ".sol":
		return "Solidity"
	case ".lua":
		return "Lua"
	case ".clj", ".cljs", ".cljc", ".edn":
		return "Clojure"
	case ".cr":
		return "Crystal"
	case ".jl":
		return "Julia"
	case ".ml", ".mli":
		return "OCaml"
	case ".r", ".R":
		return "R"
	case ".html", ".htm", ".xhtml":
		return "HTML"
	case ".xml", ".xsl", ".xslt":
		return "XML"
	case ".vue":
		return "Vue"
	case ".hack", ".hck":
		return "Hack"
	case ".move":
		return "Move"
	case ".circom":
		return "Circom"
	}
	if slices.Contains(textTemplateExts, path.Ext(p)) {
		return "Templates"
	}
	return ""
}

// templateExts: templates Opengrep has no parser for, read only by Berite's regex rules (ERB; Razor; Web Forms pages,
// whose code may be C# or Visual Basic; EEx and HEEx; Jinja, Nunjucks, Twig, Liquid, Handlebars, Mustache, EJS and Go
// templates; Vue single-file components). Jinja, Django and Go templates named .html are read the same way but are not listed: nothing tells them
// from plain HTML.
var templateExts = append([]string{".erb", ".cshtml", ".razor", ".vbhtml", ".aspx", ".ascx", ".master", ".eex", ".heex", ".leex", ".vue"},
	textTemplateExts...)

// textTemplateExts: the template files the template pack reads (ecosystem Templates).
var textTemplateExts = []string{".jinja", ".jinja2", ".j2", ".njk", ".twig", ".liquid", ".hbs", ".handlebars", ".mustache",
	".ejs", ".tmpl", ".gohtml", ".gotmpl"}

// unparsedCode: Ruby code Opengrep never picks up, because its Ruby parser only takes .rb files (v1.33.1), HAML/Slim
// templates (no parser at all), Scala scripts and sbt builds (its Scala parser only takes .scala files, 2.0.0), PHP
// in the older or framework extensions its PHP parser skips (2.x), C# scripts and ASP.NET handlers (its C# parser
// only takes .cs files, 2.0.0), C++ in the extensions its C and C++ parsers skip (.H, .h++, Arduino .ino; 2.1.0).
func unparsedCode(p string) bool {
	return slices.Contains([]string{".rake", ".ru", ".thor", ".jbuilder", ".builder", ".rabl", ".gemspec", ".haml", ".slim",
		".sc", ".sbt", ".php3", ".php4", ".php5", ".php7", ".php8", ".phps", ".pht", ".phpt", ".ctp",
		".csx", ".cake", ".ashx", ".asmx", ".H", ".h++", ".ino"}, path.Ext(p)) ||
		slices.Contains([]string{"Rakefile", "Gemfile", "Capfile", "Guardfile", "Vagrantfile"}, path.Base(p))
}

// visualforce: a Visualforce page or component (.page, .component with the -meta.xml file Salesforce writes next to
// it; other tools use these extensions too). Only Berite's template rule reads it.
func visualforce(root *os.Root, p string) bool {
	if !slices.Contains([]string{".page", ".component"}, path.Ext(p)) {
		return false
	}
	fi, err := root.Stat(p + "-meta.xml")
	return err == nil && fi.Mode().IsRegular()
}

// phpInclude: a .inc, .module, .install or .theme file that starts with a PHP tag (PHP includes, Drupal modules).
// Other tools use these extensions too, so the content decides; Opengrep reads none of them.
func phpInclude(root *os.Root, p string) bool {
	if !slices.Contains([]string{".inc", ".module", ".install", ".theme"}, path.Ext(p)) {
		return false
	}
	f, err := root.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 256)
	n, _ := io.ReadFull(f, b)
	return bytes.Contains(b[:n], []byte("<?php"))
}

// nginxLua: an nginx config with inline OpenResty Lua (*_by_lua_block { } or *_by_lua '...'). Opengrep reads Lua only
// from .lua files; *_by_lua_file points at one, so it doesn't count.
func nginxLua(root *os.Root, p string) bool {
	if path.Ext(p) != ".conf" {
		return false
	}
	f, err := root.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, opengrepMaxBytes))
	for _, k := range []string{"_by_lua_block", "_by_lua "} {
		if bytes.Contains(b, []byte(k)) {
			return true
		}
	}
	return false
}

// unreadScripts: the executable scripts (path -> ecosystem) Opengrep did not list as scanned. Which #! lines it knows
// depends on its version (2.x skips `#!/bin/env ruby`, 1.33.1 `#!/usr/bin/env -S ruby …`; neither reads bun or
// deno), so its own list decides. One gap per directory and ecosystem; files are blind (an earlier version or #! line
// may have been read, so their findings stay open).
func unreadScripts(unread map[string]string) (gaps []coverageGap, files []string) {
	files = slices.Sorted(maps.Keys(unread))
	return dirGaps(files, func(f string) (string, string) { return unread[f], unreadScriptReason }), files
}

// unparsedGaps: one non-blind code gap per directory and kind (ERB, Blade, Razor, Web Forms, Visualforce and EEx/HEEx
// templates, HAML/Slim templates, other Ruby files, Scala scripts and sbt builds, PHP files, C# scripts, ASP.NET
// handlers, C++ in extensions Opengrep skips, nginx configs with inline Lua) for
// files the rules never read or read only with the template rules. Not blind: no other rule ever reports on them, and
// the template rules read a template whole (a non-UTF-8 one is a blind gap of its own), so nothing there can be wrongly
// fixed. Vue components are not in files: their scripts are read (vueScripts).
func unparsedGaps(files []string) []coverageGap {
	return dirGaps(files, func(f string) (string, string) {
		if strings.HasSuffix(f, ".blade.php") {
			return "PHP", bladeGapReason
		}
		switch path.Ext(f) {
		case ".erb":
			return "Ruby", erbGapReason
		case ".haml", ".slim":
			return "Ruby", templateGapReason
		case ".sc", ".sbt":
			return "Scala", scalaExtGapReason
		case ".php3", ".php4", ".php5", ".php7", ".php8", ".phps", ".pht", ".phpt", ".ctp", ".inc", ".module", ".install", ".theme":
			return "PHP", phpExtGapReason
		case ".cshtml", ".razor", ".vbhtml":
			return codeEcosystem(f), razorGapReason
		case ".aspx", ".ascx", ".master", ".ashx", ".asmx":
			return ".NET", webFormsGapReason
		case ".csx", ".cake":
			return "C#", csxGapReason
		case ".page", ".component":
			return "Apex", visualforceGapReason
		case ".H", ".h++", ".ino":
			return "C++", cppExtGapReason
		case ".eex", ".heex", ".leex":
			return "Elixir", eexGapReason
		case ".conf":
			return "Lua", nginxLuaGapReason
		}
		if slices.Contains(textTemplateExts, path.Ext(f)) {
			return "Templates", textTemplateGapReason
		}
		return "Ruby", rubyExtGapReason
	})
}

// objcHeaderGaps: Opengrep reads every .h as C, so an iOS or macOS app's Objective-C headers fail to parse one by
// one and their gaps would crowd out every other gap (capGaps). A .h gap in a folder with .m or .mm files becomes one
// Objective-C gap per folder; headers lists those files, which stay blind. Other gaps (a C project's .h) are kept.
func objcHeaderGaps(root *os.Root, ogGaps []coverageGap) (gaps []coverageGap, headers []string) {
	objc := map[string]bool{} // folder → has .m or .mm files
	for _, g := range ogGaps {
		d := path.Dir(g.File)
		if _, ok := objc[d]; !ok && path.Ext(g.File) == ".h" {
			objc[d] = false
			walkRoot(root, d, func(p string, e fs.DirEntry, err error) error { // in batches: a PR author fills the folder
				switch {
				case err != nil || p == d:
					return nil
				case e.IsDir():
					return fs.SkipDir
				case e.Type().IsRegular() && (path.Ext(p) == ".m" || path.Ext(p) == ".mm"):
					objc[d] = true
					return fs.SkipAll
				}
				return nil
			})
		}
		if path.Ext(g.File) == ".h" && objc[d] {
			headers = append(headers, g.File)
		} else {
			gaps = append(gaps, g)
		}
	}
	return append(gaps, dirGaps(headers, func(string) (string, string) { return "Objective-C", objcHeaderGapReason })...), headers
}

// dirGaps groups files into one code gap per directory and the ecosystem and reason what gives each, with the first
// maxGapExamples names, sorted by directory, ecosystem and reason; nil for no files.
func dirGaps(files []string, what func(f string) (ecosystem, reason string)) (gaps []coverageGap) {
	byDir := map[[3]string]*coverageGap{}
	for _, f := range files {
		eco, reason := what(f)
		k := [3]string{path.Dir(f), eco, reason}
		g := byDir[k]
		if g == nil {
			g = &coverageGap{File: k[0], Check: "code", Ecosystem: eco, Reason: reason}
			byDir[k] = g
		}
		g.Count++
		if len(g.Examples) < maxGapExamples {
			g.Examples = append(g.Examples, path.Base(f))
		}
	}
	for _, k := range slices.SortedFunc(maps.Keys(byDir), func(a, b [3]string) int { return slices.Compare(a[:], b[:]) }) {
		gaps = append(gaps, *byDir[k])
	}
	return gaps
}

const (
	opengrepBlind         = "Opengrep could not check this file (%s), so its earlier findings stay open"
	opengrepPartial       = "Opengrep checked this file only in part (%s): findings in the rest may be missing, so its earlier findings stay open"
	nodeModulesGapReason  = "Opengrep leaves node_modules folders out as third-party packages, so code committed in this one was not checked"
	opengrepUnfinished    = "Opengrep did not finish (%s), so no file was checked by it and earlier findings stay open"
	rustSkipGapReason     = "Rust build output and vendored crates (target/ or vendor/ next to a Cargo.toml, .cargo) are left out of the code check on purpose, so their earlier findings stay open"
	goVendorGapReason     = "Vendored Go modules (vendor/ next to a go.mod) are third-party code, left out of the Opengrep check on purpose, so their earlier findings stay open"
	podsGapReason         = "CocoaPods dependencies (Pods/ next to a Podfile) are third-party code, left out of the Opengrep check on purpose, so their earlier findings stay open"
	objcHeaderGapReason   = "Opengrep has no Objective-C parser and reads these headers (.h next to .m or .mm files) as C, so it checked them only in part or not at all, and their earlier findings stay open"
	unreadScriptReason    = "Opengrep did not check these extension-less scripts (a #! line it does not recognise, or not executable), so their earlier findings stay open"
	notUTF8GapReason      = "Not valid UTF-8: some rules can't run on this file, so its earlier findings stay open"
	erbGapReason          = "Opengrep has no ERB parser: only Berite's template rules (unescaped <%== output, raw, html_safe) ran on these files; the Ruby code inside <% %> was not checked"
	templateGapReason     = "Opengrep has no HAML or Slim parser: these templates (and the Ruby inside them) were not checked"
	rubyExtGapReason      = "Opengrep reads Ruby only from .rb files and executable scripts, so these Ruby files (.rake, .ru, .thor, .jbuilder, .builder, .rabl, .gemspec, Rakefile, Gemfile, Capfile, Guardfile, Vagrantfile, non-executable ruby scripts) were not checked"
	bladeGapReason        = "Opengrep reads a Blade template as HTML: only Berite's template rule (unescaped {!! !!} output) and the rules for plain <?php ?> blocks ran on these files; the PHP inside @php blocks and {{ }} was not checked"
	phpExtGapReason       = "Opengrep reads PHP only from .php and .phtml files and executable scripts, so these PHP files (.inc, .module, .install, .theme, .php5 and other numbered extensions, .phps, .pht, .phpt, .ctp) were not checked"
	scalaExtGapReason     = "Opengrep reads Scala only from .scala files, so these Scala scripts and sbt build files (.sc, .sbt) were not checked"
	razorGapReason        = "Opengrep has no Razor parser: only Berite's template rule (Html.Raw over request or view data) ran on these files; the C# or Visual Basic code inside @{ }, @code and @functions was not checked"
	webFormsGapReason     = "Opengrep has no Web Forms parser: only Berite's rule for turned-off request validation ran on .aspx, .ascx and .master files; the code inside <% %> and <script runat=\"server\">, and .ashx and .asmx handlers, were not checked"
	csxGapReason          = "Opengrep reads C# only from .cs files, so these C# scripts (.csx, .cake) were not checked"
	visualforceGapReason  = "Opengrep has no Visualforce parser: only Berite's template rule (escape=\"false\") ran on these pages and components; the expressions inside {! } and their scripts were not checked"
	cppExtGapReason       = "Opengrep reads C and C++ only from .c, .h, .cc, .cpp, .cxx, .c++, .C, .hh, .hpp, .hxx, .inl, .ipp and .tpp files, so these C++ files (.H, .h++, Arduino .ino) were not checked"
	eexGapReason          = "Opengrep has no EEx or HEEx parser: only Berite's template rule (raw/1) ran on these templates; the Elixir code inside <%= %> and { } was not checked"
	nginxLuaGapReason     = "Opengrep reads Lua only from .lua files, so the Lua inside these nginx configs (*_by_lua_block and *_by_lua directives) was not checked"
	textTemplateGapReason = "Opengrep has no parser for these templates (Jinja, Nunjucks, Twig, Liquid, Handlebars, Mustache, EJS, Go): only Berite's template and HTML rules ran on them, as text; the code inside {% %}, <% %> and {{ }} tags and inline scripts were not checked"
)

// opengrepSeverity maps a rule's severity (CRITICAL/HIGH/MEDIUM/LOW/INFO, or the older ERROR/WARNING) to a finding's.
func opengrepSeverity(s string) string {
	return cmp.Or(map[string]string{"critical": "critical", "high": "high", "error": "high", "medium": "medium", "warning": "medium",
		"low": "low"}[strings.ToLower(s)], "info")
}

// gapOf is the check and ecosystem of an Opengrep gap on file: iac and its IaC type for an IaC file, else code.
func gapOf(file string) (check, ecosystem string) {
	if e := iacEcosystem(file); e != "" {
		return "iac", e
	}
	return "code", codeEcosystem(file)
}

// ogPath is the tree's path of a path in Opengrep's report: /src/<p> is <p>, /vue/<p>.<ext> the script blocks of
// the component <p> (vueScripts), on the same lines.
func ogPath(p string) string {
	if v, ok := strings.CutPrefix(p, "/vue/"); ok {
		return strings.TrimSuffix(v, path.Ext(v))
	}
	return strings.TrimPrefix(p, "/src/")
}

// trivyIDs reads a rule's metadata.trivy (a list of Trivy check ids, or one), upper case as Trivy's reports are.
func trivyIDs(raw json.RawMessage) []string {
	var ids []string
	if json.Unmarshal(raw, &ids) != nil {
		var one string
		if json.Unmarshal(raw, &one) != nil || one == "" {
			return nil
		}
		ids = []string{one}
	}
	for i := range ids {
		ids[i] = strings.ToUpper(strings.TrimSpace(ids[i]))
	}
	return ids
}

// parseOpengrep streams Opengrep's JSON report (--json --verbose). results become reports: the rule message's first
// sentence is the title, message + fix hint the description, the matched lines the code. errors with a path (a file it
// could not parse, a rule timeout) and skipped files (over the size limit, minified, too many matches) become one code
// gap per file. Every such gap is blind: after a timeout Opengrep drops the file's remaining rules, and a
// partly parsed file may hide a finding in the unparsed span, so a gap never fixes that file's earlier findings. A
// node_modules folder our --exclude leaves out is one non-blind gap (no finding was ever there). An
// error without a path at level "error" (a broken rule) fails the scan. scanned (if not nil) gets each file Opengrep
// lists as scanned (paths.scanned, --verbose). Every path is the tree's (ogPath).
func parseOpengrep(r io.Reader, add func(sastReport), gap func(coverageGap), scanned func(string)) error {
	dec := json.NewDecoder(r)
	gaps := map[string]*coverageGap{}
	skipped := map[string]bool{} // not checked at all, else only in part
	addGap := func(file, what string, notChecked bool) *coverageGap {
		file = ogPath(file)
		g := gaps[file]
		if g == nil && len(gaps) >= maxHeldGaps { // past the cap, the rest share one "." gap (heldGaps)
			file, g = ".", gaps["."]
		}
		if g == nil {
			check, eco := gapOf(file)
			g = &coverageGap{File: file, Check: check, Ecosystem: cmp.Or(eco, "Code"), blind: true}
			gaps[file] = g
		}
		g.Count++
		if len(g.Examples) < maxGapExamples && !slices.Contains(g.Examples, what) {
			g.Examples = append(g.Examples, what)
		}
		skipped[file] = skipped[file] || notChecked
		g.Reason = fmt.Sprintf(map[bool]string{true: opengrepBlind, false: opengrepPartial}[skipped[file]], g.Examples[0])
		if file == "." {
			g.Reason = fmt.Sprintf(moreGapsReason, g.Count) // shortcut: counts errors, not files; keep the names if the exact number matters
		}
		return g
	}
	var ruleErr error
	err := jsonstream.Object(dec, func(k string) error {
		switch k {
		case "results":
			return jsonstream.Array(dec, func() error {
				var o struct {
					CheckID string `json:"check_id"`
					Path    string
					Start   struct{ Line int }
					Extra   struct {
						Message, Severity, Lines string
						Metadata                 struct {
							CWE        json.RawMessage // a list or one string
							Confidence string
							FixHint    string          `json:"fix_hint"`
							Trivy      json.RawMessage // a list or one string
						}
					}
				}
				if err := dec.Decode(&o); err != nil {
					return err
				}
				msg := strings.Join(strings.Fields(o.Extra.Message), " ")
				title, _, more := strings.Cut(msg, ". ")
				if more {
					title += "."
				}
				rep := sastReport{ruleID: o.CheckID, title: title, file: ogPath(o.Path), line: o.Start.Line,
					severity: opengrepSeverity(o.Extra.Severity), confidence: confidence(o.Extra.Metadata.Confidence),
					trivy: trivyIDs(o.Extra.Metadata.Trivy)}
				if h := strings.Join(strings.Fields(o.Extra.Metadata.FixHint), " "); h != "" {
					msg += "\n\nFix: " + h
				}
				for _, m := range cweTag.FindAllStringSubmatch(string(o.Extra.Metadata.CWE), -1) {
					if c := "CWE-" + m[1]; !slices.Contains(rep.cwe, c) {
						rep.cwe = append(rep.cwe, c)
						rep.refs = append(rep.refs, "https://cwe.mitre.org/data/definitions/"+m[1]+".html")
					}
				}
				rep = newSAST(rep, o.Extra.Lines)
				// the rule's own text, never the matched code (rule messages don't interpolate $X), so a credential
				// rule's literal blanking is not applied to it: it would eat the fix hint
				rep.title, rep.description = shortTitle(scrub(title)), scrub(msg)
				add(rep)
				return nil
			})
		case "errors":
			return jsonstream.Array(dec, func() error {
				var e struct {
					Level, Message, Path string
					Type                 json.RawMessage // "Timeout" or ["PartialParsing", [spans]]
				}
				if err := dec.Decode(&e); err != nil {
					return err
				}
				var typ string
				if json.Unmarshal(e.Type, &typ) != nil {
					var t []json.RawMessage
					if json.Unmarshal(e.Type, &t) == nil && len(t) > 0 {
						json.Unmarshal(t[0], &typ)
					}
				}
				switch {
				case e.Path != "":
					// the file's own path is shown, not scrubbed (the long-token rule ate long paths)
					parts := strings.Split(cmp.Or(typ, "error")+": "+strings.TrimPrefix(e.Message, "Syntax error at line "+e.Path+":"), e.Path)
					for i := range parts {
						parts[i] = scrub(parts[i])
					}
					addGap(e.Path, shortTitle(strings.Join(parts, ogPath(e.Path))),
						!slices.Contains([]string{"PartialParsing", "Timeout", "Fixpoint timeout"}, typ))
				case e.Level == "error" && strings.Contains(e.Message, "engine was killed"):
					// opengrep-core OOM-killed in the sandbox while the wrapper lived on (exit 2, no path): a blind "."
					// gap, not a broken rule
					ruleErr = &classErr{"scanner_oom", errors.New("opengrep: engine killed")}
				case e.Level == "error" && ruleErr == nil:
					ruleErr = &classErr{"scanner_failed", fmt.Errorf("opengrep: %s", shortTitle(scrub(cmp.Or(e.Message, typ))))}
				}
				return nil
			})
		case "paths":
			return jsonstream.Object(dec, func(k string) error {
				if k == "scanned" && scanned != nil {
					return jsonstream.Array(dec, func() error {
						var p string
						if err := dec.Decode(&p); err != nil {
							return err
						}
						scanned(ogPath(p))
						return nil
					})
				}
				if k != "skipped" {
					return jsonstream.Skip(dec)
				}
				return jsonstream.Array(dec, func() error {
					var s struct{ Path, Reason string }
					if err := dec.Decode(&s); err != nil {
						return err
					}
					// the ERB regex rule makes Opengrep look at every file (fonts, images, caches): only a file some
					// rule reads (a code or IaC file, or an extension-less script) is a gap
					if codeEcosystem(s.Path) == "" && iacEcosystem(s.Path) == "" && path.Ext(s.Path) != "" {
						return nil
					}
					switch s.Reason { // the rest are our own exclusions (.git) or files no rule targets
					case "exceeded_size_limit", "too_big", "insufficient_permissions", "minified", "always_skipped": // always_skipped: a *.min.js name, whatever its content
						addGap(s.Path, "skipped: "+s.Reason, true)
					case "too_many_matches":
						addGap(s.Path, "skipped: "+s.Reason, false)
					case "cli_exclude_flags_match": // .git is no code; node_modules is listed once per folder, not per package
						if path.Base(s.Path) != "node_modules" {
							break
						}
						if g := addGap(s.Path, "skipped: node_modules", true); g.File != "." {
							g.blind, g.Reason = false, nodeModulesGapReason // no finding was ever there to keep open
						}
					}
					return nil
				})
			})
		}
		return jsonstream.Skip(dec)
	})
	for _, f := range slices.Sorted(maps.Keys(gaps)) {
		gap(*gaps[f])
	}
	return cmp.Or(err, ruleErr)
}

// occ numbers reports that share a fingerprint base (tool + rule + file + code) in line order, so two identical
// lines in one file stay two findings: the first keeps the base, the n-th gets key(base, n). Reports must arrive
// sorted by (base, line); the same base on the same known line again is a duplicate (two hits of one rule on one line
// are one finding). Line 0 (an import whose location was dropped) is never a duplicate: those are only numbered.
type occ struct {
	base    string
	line, n int
}

func (o *occ) next(base string, line int) (k string, dup bool) {
	if base == o.base && line == o.line && line > 0 && o.n > 0 {
		return "", true
	}
	if base != o.base {
		o.base, o.n = base, 0
	}
	o.n, o.line = o.n+1, line
	if o.n == 1 {
		return base, false
	}
	return key(base, strconv.Itoa(o.n)), false
}

// sastBase is the plain fingerprint base: tool + rule + file + normalised code, not the line, so edits above a
// finding don't move it.
func sastBase(asset, tool string, r *sastReport) string {
	return key("sast", asset, tool, r.ruleID, r.file, r.norm)
}

// sameWeakness maps a CWE id to its class's id where scanners name one bug differently, so their findings on one
// line merge: command injection 77/78, XSS 79/80, code injection 94/95, weak hash 327/328 (Bandit 327, gosec 328),
// weak random 330/338 (Bandit 330, gosec 338), hard-coded credentials 259/321/798 (Bandit 259, gosec 798).
var sameWeakness = map[string]string{"CWE-77": "CWE-78", "CWE-80": "CWE-79", "CWE-95": "CWE-94", "CWE-328": "CWE-327",
	"CWE-338": "CWE-330", "CWE-259": "CWE-798", "CWE-321": "CWE-798"}

// weakness returns the classes of cwe (sameWeakness) and every CWE id in them, for the lookup in stored findings.
func weakness(cwe []string) (classes, ids []string) {
	for _, c := range cwe {
		if cl := cmp.Or(sameWeakness[c], c); !slices.Contains(classes, cl) {
			classes = append(classes, cl)
			ids = append(ids, cl)
			for id, to := range sameWeakness {
				if to == cl {
					ids = append(ids, id)
				}
			}
		}
	}
	return classes, ids
}

// sastSpot is a file (hashed: a path can be KBs), a line and a weakness class.
type sastSpot struct {
	file  uint64
	line  int
	class string
}

// sastMerger makes one finding of the reports of different scanners in one scan on the same weakness at the same file
// and line, as dependency findings merge. Existing findings keep their keys: a report joins the finding that already
// holds it (its own key, or its src_key in a merged one), else a finding another scanner reported at that spot (in
// this scan, else stored), else it makes its own. A finding gets at most one report per scanner. at holds the keys
// reported at each spot so far in this scan. An Opengrep report on an IaC file is an iac finding: its spot is a Trivy
// finding of this scan in that file (trivy) whose check the rule names and whose lines hold the report's line.
type sastMerger struct {
	seed  maphash.Seed
	at    map[sastSpot][]string
	trivy map[string][]iacSpan
}

// queue upserts one scanner's reports (deduped, numbered, norm = the report's own key, without suffix).
func (m *sastMerger) queue(ctx context.Context, s *Service, tool, asset, suffix string, reps []sastReport, upsert func(up) error) error {
	homes, nears, err := s.sastHomes(ctx, asset+suffix, suffix, tool, reps)
	if err != nil {
		return err
	}
	mine := map[string]bool{} // findings this scanner reported into in this scan
	// its own key first, then a src_key home, then the rest: a merge never takes a finding a later report owns
	pass := func(i int) int {
		switch homes[i] {
		case reps[i].norm:
			return 0
		case "":
			return 2
		}
		return 1
	}
	for p := range 3 {
		for i := range reps {
			if pass(i) != p {
				continue
			}
			r := &reps[i]
			kind := "sast"
			classes, _ := weakness(r.cwe)
			if iacEcosystem(r.file) != "" {
				kind, classes = "iac", nil // no code spot: CWE classes don't join Trivy's checks
			}
			fh := maphash.String(m.seed, r.file)
			k := homes[i]
			if k == "" || mine[k] {
				k = r.norm
				free := func(keys []string) bool {
					for _, c := range keys {
						if !mine[c] {
							k = c
							return true
						}
					}
					return false
				}
				for _, cl := range classes {
					if r.line > 0 && free(m.at[sastSpot{fh, r.line, cl}]) {
						break
					}
				}
				for _, sp := range m.trivy[r.file] {
					if kind == "iac" && r.line > 0 && sp.from <= r.line && r.line <= sp.to && slices.Contains(r.trivy, sp.check) &&
						free([]string{sp.key}) {
						break
					}
				}
				if k == r.norm {
					free(nears[i])
				}
			}
			mine[k] = true
			for _, cl := range classes {
				if sp := (sastSpot{fh, r.line, cl}); r.line > 0 && !slices.Contains(m.at[sp], k) {
					m.at[sp] = append(m.at[sp], k)
				}
			}
			if err := upsert(up{key: k, kind: kind, scanner: tool, ruleID: r.ruleID, title: r.title, file: r.file, line: r.line,
				severity: r.severity, description: r.description, refs: r.refs, cwe: r.cwe, snippet: r.snippet, confidence: r.confidence,
				srcKey: r.norm}); err != nil {
				return err
			}
		}
	}
	return nil
}

// sastHomes looks up each of tool's reports (norm = own key) on asset (suffix included): home is the finding holding
// it (keyed by its own key, or by tool's src_key in a merged one), "" for none; near lists, oldest first, the code
// findings at its file and line with a CWE of its classes that another of Berite's scanners reported. In chunks: a
// report's path can be KBs.
func (s *Service) sastHomes(ctx context.Context, asset, suffix, tool string, reps []sastReport) (homes []string, near [][]string, err error) {
	for c := range slices.Chunk(reps, 1000) {
		var keys, files, cwes []string
		var lines []int
		for _, r := range c {
			_, ids := weakness(r.cwe)
			if iacEcosystem(r.file) != "" {
				ids = nil // an iac report joins only Trivy's findings of this scan (sastMerger)
			}
			keys, files, lines, cwes = append(keys, r.norm+suffix), append(files, r.file), append(lines, r.line), append(cwes, strings.Join(ids, ","))
		}
		rows, err := s.Pool.Query(ctx, `SELECT coalesce(h.key, ''), CASE WHEN h.key IS NULL AND r.line > 0 AND r.cwes <> '' THEN ARRAY(
				SELECT f.key FROM finding f WHERE f.asset = $1 AND f.kind = 'sast' AND md5(f.file) = md5(r.file) AND f.line = r.line
				AND f.file = r.file AND f.cwe && string_to_array(r.cwes, ',') AND f.scanner = ANY($3)
				AND EXISTS (SELECT 1 FROM finding_source o WHERE o.finding_id = f.id AND o.scanner <> $2) ORDER BY f.id LIMIT 5) END
			FROM unnest($4::text[], $5::text[], $6::int[], $7::text[]) WITH ORDINALITY r(k, file, line, cwes, i)
			CROSS JOIN LATERAL (SELECT coalesce((SELECT f.key FROM finding f WHERE f.key = r.k),
				(SELECT f.key FROM finding_source fs JOIN finding f ON f.id = fs.finding_id WHERE fs.src_key = r.k AND fs.scanner = $2 LIMIT 1)) key) h
			ORDER BY r.i`, asset, tool, sastScanners, keys, files, lines, cwes)
		if err != nil {
			return nil, nil, err
		}
		var h string
		var n []string
		if _, err := pgx.ForEachRow(rows, []any{&h, &n}, func() error {
			for i := range n {
				n[i] = strings.TrimSuffix(n[i], suffix)
			}
			homes, near = append(homes, strings.TrimSuffix(h, suffix)), append(near, n)
			return nil
		}); err != nil {
			return nil, nil, err
		}
	}
	return homes, near, nil
}

// mergedFiles maps each scanner of asset's open merged code and IaC findings (two or more scanners) to their files,
// each false (not seen by it in this scan yet).
func (s *Service) mergedFiles(ctx context.Context, asset string) (map[string]map[string]bool, error) {
	rows, err := s.Pool.Query(ctx, `SELECT DISTINCT fs.scanner, f.file FROM finding f JOIN finding_source fs ON fs.finding_id = f.id
		WHERE f.asset = $1 AND f.kind IN ('sast', 'iac') AND f.status = 'open' AND f.file IS NOT NULL
		AND EXISTS (SELECT 1 FROM finding_source o WHERE o.finding_id = f.id AND o.scanner <> fs.scanner)`, asset)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]bool{}
	var sc, f string
	_, err = pgx.ForEachRow(rows, []any{&sc, &f}, func() error {
		if out[sc] == nil {
			out[sc] = map[string]bool{}
		}
		out[sc][f] = false
		return nil
	})
	return out, err
}

// runSAST runs Bandit, gosec and/or Opengrep on dir and queues their findings at or above the threshold; the rest
// are only counted (nr). blind maps a scanner to the files/package dirs it could not check at all; their open findings
// are kept (keepOpen), never fixed by this scan. The scan's findings live on asset+suffix (a PR head: "#pr/<n>").
// Reports of different scanners on one weakness at one line become one finding (sastMerger); Opengrep's reports on IaC
// files are iac findings, joined to this scan's Trivy findings in trivy (file → spans) and never under the threshold.
// untyped are the dirs of the Go packages gosec did not fully check (gosecLog).
func (s *Service) runSAST(ctx context.Context, asset, suffix, dir, vueDir, user string, droot *os.Root, checkDir func() error,
	trivy map[string][]iacSpan, upsert func(up) error) (raw int, gaps []coverageGap, blind map[string][]string, untyped map[string]bool, nr *sastNotReported, err error) {
	py, golang, og, unparsed, invalid, rustSkip, scripts, over := sastTargets(droot)
	var vues []string // Vue components: their script blocks go to vueDir for the JavaScript and TypeScript rules
	unparsed = slices.DeleteFunc(unparsed, func(p string) bool {
		if path.Ext(p) == ".vue" {
			vues = append(vues, p)
			return true
		}
		return false
	})
	unread := maps.Clone(scripts) // executable scripts until Opengrep lists them as scanned
	listed := map[string]bool{}
	// A merged finding is fixed only once every scanner of it ran on its file: a scanner that did not (not run,
	// or Opengrep not listing the file) keeps it open there, as if blind
	merged, err := s.mergedFiles(ctx, asset+suffix)
	if err != nil {
		return 0, nil, nil, nil, nil, err
	}
	unseen := func(tool string) {
		for f := range merged[tool] {
			if fi, err := droot.Stat(f); err == nil && fi.Mode().IsRegular() && !merged[tool][f] {
				blind[tool] = append(blind[tool], f)
			}
		}
	}
	scannedOG := opengrepScanned(listed, unread)
	parseOG := func(r io.Reader, add func(sastReport), gap func(coverageGap)) error {
		return parseOpengrep(r, add, gap, func(p string) {
			scannedOG(p)
			if _, ok := merged["opengrep"][p]; ok {
				merged["opengrep"][p] = true
			}
		})
	}
	m := sastMerger{seed: maphash.MakeSeed(), at: map[sastSpot][]string{}, trivy: trivy}
	goLog := &gosecLog{untyped: map[string]bool{}}
	blind = map[string][]string{}
	nr = &sastNotReported{ByTool: map[string]*int{"bandit": new(int), "gosec": new(int), "opengrep": new(int)}, Min: s.sastMin()}
	if over { // too many names to list: Opengrep skips this scan, as drop() does over a cap
		og = false
		what := fmt.Sprintf("file list was over %d MB", maxTargetBytes>>20)
		gaps = append(gaps, coverageGap{File: ".", Check: "code", Ecosystem: "Code", Count: 1, Examples: []string{what},
			Reason: fmt.Sprintf(capGapReason, opengrep.title, what), blind: true})
		blind["opengrep"] = []string{"."}
		nr.ByTool["opengrep"] = nil
	}
	// Rust build output, vendored crates, vendored Go modules and CocoaPods dirs are left out on purpose (rustSkipDir,
	// goVendorDir, podsDir): unseen, so their earlier findings stay open, and one non-blind gap per kind shows the skip.
	// "=" so a dir named -x is no option.
	ogs := opengrep
	for _, d := range rustSkip {
		ogs.cmd = append(slices.Clip(ogs.cmd), "--exclude="+d)
	}
	if len(rustSkip) > 0 {
		blind["opengrep"] = slices.Clone(rustSkip)
		gaps = append(gaps, skipGaps(droot, rustSkip)...)
	}
	// The scripts go in as extra files at /vue (read-only), mapped back to the components by parseOpengrep. The
	// caps are the clone's (main's defaults for a Service built in code).
	var vueGaps []coverageGap
	vueRead := false
	if len(vues) > 0 {
		n, g, err := vueScripts(droot, vues, vueDir, cmp.Or(s.RepoMaxBytes, 2<<30), cmp.Or(s.RepoMaxFiles, 300_000))
		if err != nil {
			return 0, nil, nil, nil, nil, err
		}
		if vueGaps, vueRead = g, n > 0; vueRead {
			ogs.cmd = append(slices.Clip(ogs.cmd), "/vue")
		}
	}
	// Above low, Bandit doesn't print the reports under the threshold (on a big repo nearly all are low); its
	// metrics still count them, so Bandit's share of nr comes from there
	bd := bandit
	if nr.Min != "low" {
		bd.cmd = append(slices.Clip(bandit.cmd), "--severity-level", nr.Min)
	}
	banditTotal := func(sev string, n int) {
		if sastBelow(sev, nr.Min) {
			nr.Count += n
			*nr.ByTool["bandit"] += n
		}
	}
	// Executable scripts Opengrep did not list, and any extension-less file it did not list (or no file made it
	// run) that still has open Opengrep findings. Blind, so those findings stay open.
	unreadGaps := func() error {
		if err := s.unlistedFindings(ctx, asset+suffix, droot, listed, unread); err != nil {
			return err
		}
		g, files := unreadScripts(unread)
		gaps = append(gaps, g...)
		if len(files) > 0 {
			blind["opengrep"] = append(blind["opengrep"], files...)
		}
		return nil
	}
	for _, t := range []struct {
		sc    *scanner
		on    bool
		eco   string // its gaps' ecosystem
		parse func(io.Reader, func(sastReport), func(coverageGap)) error
	}{{&bd, py, "Python", func(r io.Reader, add func(sastReport), gap func(coverageGap)) error {
		return parseBandit(r, add, gap, banditTotal)
	}}, {&gosec, golang, "Go", parseGosec}, {&ogs, og, "Code", parseOG}} {
		if !t.on {
			unseen(t.sc.name)
			if t.sc == &ogs {
				if err := unreadGaps(); err != nil {
					return 0, nil, nil, nil, nil, err
				}
			}
			steps(ctx).skip(t.sc.title)
			continue
		}
		steps(ctx).start(t.sc.title)
		var reps []sastReport
		add := func(r sastReport) {
			if sastBelow(r.severity, nr.Min) && iacEcosystem(r.file) == "" { // IaC findings are reported at every severity, as Trivy's
				nr.Count++
				*nr.ByTool[t.sc.name]++
			} else if len(reps) <= maxSASTReports { // one over marks the overflow
				r.norm = sastBase(asset, t.sc.name, &r) // only the 64-character base is kept, not the code
				reps = append(reps, r)
			}
		}
		addGap := func(g coverageGap) {
			gaps = append(gaps, g)
			if g.blind {
				blind[t.sc.name] = append(blind[t.sc.name], g.File)
			}
		}
		spec := docker.Spec{User: user, Mounts: []docker.Mount{{Type: "bind", Source: dir, Target: "/src", ReadOnly: true}, docker.Tmp}}
		sctx, cancel := ctx, context.CancelFunc(func() {})
		if t.sc == &ogs {
			if s.OpengrepRules != "" {
				spec.Mounts = append(spec.Mounts, docker.Mount{Type: "bind", Source: s.OpengrepRules, Target: "/rules", ReadOnly: true})
			}
			if vueRead {
				spec.Mounts = append(spec.Mounts, docker.Mount{Type: "bind", Source: vueDir, Target: "/vue", ReadOnly: true})
			}
			for _, g := range unparsedGaps(unparsed) {
				addGap(g)
			}
			for _, f := range invalid {
				check, eco := gapOf(f)
				addGap(coverageGap{File: f, Check: check, Ecosystem: eco, Count: 1, Examples: []string{"not valid UTF-8"},
					Reason: notUTF8GapReason, blind: true})
			}
			// Opengrep's --timeout bounds a rule on a file, not its parser; one crafted file can hang it
			sctx, cancel = context.WithTimeout(ctx, opengrepTimeout)
		}
		var ogGaps []coverageGap // opengrep's own, kept back until it finished
		parseGap := addGap
		var killed bool            // gosec lost a process at the memory limit and went on
		named := map[string]bool{} // the dirs gosec's report has an error for
		sc := t.sc
		switch t.sc {
		case &ogs:
			parseGap = func(g coverageGap) { ogGaps = append(ogGaps, g) }
		case &gosec:
			sc = s.goModCache(gosec, &spec)
			spec.Stderr, spec.OOMKilled = goLog, &killed
			mods := goModules(droot)
			parseGap = func(g coverageGap) {
				named[g.File] = true
				// a missing module: the cache would close it, but the go command reads the cache only inside a module
				if (g.Reason == gosecTypesGap || g.Reason == gosecLoadGap) &&
					slices.ContainsFunc(mods, func(m string) bool { return m == "." || m == g.File || strings.HasPrefix(g.File, m+"/") }) {
					g.Fix = s.goFix()
				}
				if g.Reason == gosecTypesGap {
					goLog.add(g.File)
				}
				addGap(g)
			}
		}
		err := s.sandboxed(sctx, sc, spec, func(r io.Reader) error {
			if err := checkDir(); err != nil {
				return err
			}
			// base 3: one field of one result (Opengrep's paths.scanned list, one value at depth 2, can be long)
			return capRead(r, maxSASTOutput, 3, func(r io.Reader) error { return t.parse(r, add, parseGap) })
		})
		if err == nil && len(reps) > maxSASTReports {
			err = &overCap{fmt.Sprintf("report had over %d findings", maxSASTReports)}
		}
		unfinished := ""
		if ce := (*classErr)(nil); t.sc == &ogs && ctx.Err() == nil {
			if sctx.Err() != nil {
				unfinished = fmt.Sprintf("still running after %s", opengrepTimeout)
			} else if errors.As(err, &ce) && ce.class == "scanner_oom" {
				unfinished = "killed at its memory limit"
			}
		}
		cancel()
		// One scanner must not fail the whole scan, and a rerun would end the same way: drop its results, keep every
		// open finding of it open (blind ".") and let the other scanners' results through.
		lose := func() {
			reps = nil
			nr.Count -= *nr.ByTool[t.sc.name]
			nr.ByTool[t.sc.name] = nil
		}
		drop := func(reason, example string) {
			lose()
			addGap(coverageGap{File: ".", Check: "code", Ecosystem: t.eco, Count: 1, Examples: []string{example}, Reason: reason, blind: true})
		}
		var oc *overCap
		switch {
		case unfinished != "":
			// shortcut: the gap can't name the file that hung, as Opengrep reports nothing before it ends; a per-file
			// run would.
			drop(fmt.Sprintf(opengrepUnfinished, unfinished), unfinished)
		case errors.As(err, &oc):
			drop(fmt.Sprintf(capGapReason, t.sc.title, oc.what), oc.what)
		case t.sc == &gosec && err != nil && strings.Contains(err.Error(), "No packages found"):
			// A tree without a Go package gosec can load (only a go.mod, or .go files only in vendor/) makes gosec
			// exit 1; nothing was checked, so say so instead of failing the scan
			reps = nil
			addGap(coverageGap{File: ".", Check: "code", Ecosystem: "Go", Count: 1, Examples: []string{"No packages found"}, Reason: gosecNoPackages})
		case err != nil:
			return 0, nil, nil, nil, nil, err
		case t.sc == &gosec && slices.Contains(blind["gosec"], "."):
			// gosec could not load the whole tree (its blind "." gap from the parse says why): its results are
			// missing, as with drop, so a PR/MR gets error
			lose()
		default:
			if killed { // gosec's report doesn't say so: the packages only its log names get the gap
				for _, d := range slices.Sorted(maps.Keys(goLog.untyped)) {
					if !named[d] {
						addGap(coverageGap{File: d, Check: "code", Ecosystem: t.eco, Count: 1, Examples: []string{"killed at its memory limit"}, Reason: gosecMemoryGap})
					}
				}
			}
			ogGaps, headers := objcHeaderGaps(droot, ogGaps)
			if len(headers) > 0 {
				blind[t.sc.name] = append(blind[t.sc.name], headers...)
			}
			for _, g := range ogGaps {
				addGap(g)
			}
			if t.sc == &ogs {
				for _, g := range vueGaps { // a component Opengrep skipped too (over 1 MB) has its gap already
					if !slices.ContainsFunc(ogGaps, func(o coverageGap) bool { return o.File == g.File }) {
						addGap(g)
					}
				}
				unseen(t.sc.name)
				if err := unreadGaps(); err != nil {
					return 0, nil, nil, nil, nil, err
				}
			}
		}
		steps(ctx).end(t.sc.title) // a gap or over-cap run is done too
		raw += len(reps)
		slices.SortFunc(reps, func(a, b sastReport) int { return cmp.Or(strings.Compare(a.norm, b.norm), a.line-b.line) }) // norm = base (add)
		var o occ
		n := 0
		for _, r := range reps { // deduped and numbered in place; norm becomes the report's own key
			if k, dup := o.next(r.norm, r.line); !dup {
				r.norm = s.fingerprint(k)
				reps[n] = r
				n++
			}
		}
		if err := m.queue(ctx, s, t.sc.name, asset, suffix, reps[:n], upsert); err != nil {
			return 0, nil, nil, nil, nil, err
		}
	}
	if goLog.size > maxHeldPaths {
		blind[gosec.name] = []string{"."}
	}
	return raw, gaps, blind, goLog.untyped, nr, nil
}

// unlistedFindings adds to unread every extension-less file of asset with open Opengrep code findings (a Dockerfile's
// are iac, not a script's) that still
// exists and that Opengrep did not list as scanned (not executable, or a #! line no version reads: tsx, zx), so its
// findings stay open whatever the engine or the #! form. Its ecosystem is the rules' language.
func (s *Service) unlistedFindings(ctx context.Context, asset string, root *os.Root, listed map[string]bool, unread map[string]string) error {
	rows, err := s.Pool.Query(ctx, `SELECT DISTINCT ON (file) file, rule_id FROM finding
		WHERE asset = $1 AND scanner = 'opengrep' AND kind = 'sast' AND status = 'open'`, asset)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var f, rule string
		if err := rows.Scan(&f, &rule); err != nil {
			return err
		}
		if path.Ext(f) != "" || listed[f] || unread[f] != "" {
			continue
		}
		if fi, err := root.Stat(f); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		lang := strings.Split(rule, ".") // berite.<lang>.<name>
		unread[f] = cmp.Or(map[string]string{"js": "JavaScript", "ruby": "Ruby", "rust": "Rust"}[lang[min(1, len(lang)-1)]], "Code")
	}
	return rows.Err()
}

// opengrepScanned takes a file Opengrep lists as scanned off unread and keeps it in listed only if unlistedFindings
// may look it up (no extension): at the file cap all of them would hold tens of MiB.
func opengrepScanned(listed map[string]bool, unread map[string]string) func(string) {
	return func(p string) {
		delete(unread, p)
		if path.Ext(p) == "" {
			listed[p] = true
		}
	}
}

// keepOpen marks the open findings of scanner in blind paths (files, or package dirs; "." = all) as seen by this
// scan, so a scan that could not check them does not fix them. A merged finding counts for each of its scanners. A
// dast finding another target saw last is left alone: marked as seen here, this target's next scan would fix it.
func (s *Service) keepOpen(ctx context.Context, scanID int64, asset string, blind map[string][]string) error {
	for sc, paths := range blind {
		for i, p := range paths { // a tree's raw name: Postgres refuses invalid UTF-8, a scanner's report has U+FFFD
			paths[i] = strings.ToValidUTF8(p, "\uFFFD")
		}
		if _, err := s.Pool.Exec(ctx, `UPDATE finding f SET last_seen_scan_id = $1
			WHERE asset = $2 AND status = 'open' AND last_seen_scan_id <> $1
			AND (scanner = $3 OR EXISTS (SELECT 1 FROM finding_source fs WHERE fs.finding_id = f.id AND fs.scanner = $3))
			AND EXISTS (SELECT 1 FROM unnest($4::text[]) p WHERE p IN ('.', file) OR starts_with(file, p || '/'))
			AND (kind <> 'dast' OR (SELECT target FROM scan WHERE id = f.last_seen_scan_id) = (SELECT target FROM scan WHERE id = $1))`,
			scanID, asset, sc, paths); err != nil {
			return err
		}
	}
	return nil
}

// untypedFindings lists gosec's open findings on asset that this scan did not report and can't call fixed, as gosec had
// no types for their package (untyped): an SSA check's while its file is there; an AST rule's while its flagged lines are
// there too, as it misses code that uses the missing module, unless the scan that last reported it had the same gaps:
// without a module cache they are always there, and no finding would ever close. gaps are this scan's code gaps.
func (s *Service) untypedFindings(ctx context.Context, scanID int64, asset string, root *os.Root, untyped map[string]bool, gaps []coverageGap) (ids []int64, err error) {
	if len(untyped) == 0 {
		return nil, nil
	}
	const unreported = `FROM finding f JOIN finding_source fs ON fs.finding_id = f.id AND fs.scanner = 'gosec'
		WHERE f.asset = $1 AND f.status = 'open' AND f.last_seen_scan_id <> $2`
	var id, last int64 // last: the scan that last reported the finding (keepOpen moves only the finding's own last_seen_scan_id)
	var file, rule, snippet string
	var g coverageGap
	had := map[int64]map[string]coverageGap{} // such a scan → dir → gosec's gap there; "" = it had more than it lists (capGaps)
	// The reason by its start, which older versions share. A fold (no ecosystem) comes last: it is about gosec only if
	// some gap of gosec is listed, as Opengrep's come after those.
	rows, _ := s.Pool.Query(ctx, `SELECT s.id, g - 'reason' FROM scan s, jsonb_array_elements(s.coverage_gaps) g
		WHERE s.id IN (SELECT fs.last_seen_scan_id `+unreported+`) AND g->>'check' = 'code'
		AND (g->>'reason' LIKE 'gosec could not %' OR g->>'ecosystem' = '') ORDER BY g->>'ecosystem' DESC`, asset, scanID)
	if _, err := pgx.ForEachRow(rows, []any{&last, &g}, func() error {
		switch {
		case g.Ecosystem != "" && had[last] == nil:
			had[last] = map[string]coverageGap{g.File: g}
		case g.Ecosystem != "":
			had[last][g.File] = g
		case had[last] != nil:
			had[last][""] = g
		}
		return nil
	}); err != nil {
		return nil, err
	}
	now := map[string]coverageGap{}
	// not the memory gap: gosec's AST rules lose nothing then, as it reads the source of what did not compile
	for _, g := range gaps {
		if g.Reason == gosecTypesGap || g.Reason == gosecLoadGap {
			now[inert(g.File)] = g // as the stored ones
		}
	}
	// sameGaps reports whether the scan that last reported a finding in dir missed the same modules there. Its two
	// shortcuts fix too early when code comes to depend on another missing module while a flagged line stays as it was.
	sameGaps := func(dir string) bool {
		then := had[last]
		g, own := now[dir]
		if !own {
			// shortcut: dir imports a package with a gap, which one is not known, so any gap then counts as the same (and no
			// gap now, a cached module without its own dependency); follow the imports if that fixes too much.
			return len(now) == 0 || len(then) > 0
		}
		h, listed := then[dir]
		if !listed {
			// shortcut: a gap that scan left out looks like none, so it counts as the same; store all of gosec's dirs if that
			// fixes too much.
			_, more := then[""]
			return more
		}
		if len(h.Examples) == maxGapExamples { // it may have had other errors too
			return h.Count >= g.Count
		}
		return !slices.ContainsFunc(g.Examples, func(e string) bool { return !slices.Contains(h.Examples, inert(e)) })
	}
	var read, text string // the file text is from
	var whole bool        // text is all of it, not cut or unreadable
	rows, _ = s.Pool.Query(ctx, "SELECT f.id, f.file, fs.rule_id, fs.last_seen_scan_id, coalesce(f.snippet, '') "+unreported+" ORDER BY f.file", asset, scanID)
	_, err = pgx.ForEachRow(rows, []any{&id, &file, &rule, &last, &snippet}, func() error {
		dir, ssa := path.Dir(file), slices.Contains(gosecSSA, rule)
		if !untyped[dir] || !ssa && sameGaps(dir) {
			return nil
		}
		if fi, err := root.Stat(file); err != nil || !fi.Mode().IsRegular() {
			return nil
		}
		if !ssa && file != read {
			read, whole = file, false
			if f, err := root.Open(file); err == nil {
				b, err := io.ReadAll(io.LimitReader(f, maxGoFile+1))
				f.Close()
				text, whole = codeLines(inert(string(b))), err == nil && len(b) <= maxGoFile
			}
		}
		if ssa || !whole || hasCode(text, snippet) {
			ids = append(ids, id)
		}
		return nil
	})
	return ids, err
}

// maxGoFile caps how much of a file untypedFindings reads; the code of a finding in a bigger one, or in one it can't
// read, counts as still there.
const maxGoFile = 1 << 20

// codeLines is code with each line's whitespace collapsed, as in a finding's fingerprint, between two line breaks.
func codeLines(code string) string {
	var b strings.Builder
	for l := range strings.SplitSeq(code, "\n") {
		b.WriteString("\n" + strings.Join(strings.Fields(l), " "))
	}
	return b.String() + "\n"
}

// hasCode reports whether text (codeLines of a file) has the lines of a finding's snippet, up to where that was cut or
// redacted; a finding without one can't be looked up and counts as there.
func hasCode(text, snippet string) bool {
	code, _, redacted := strings.Cut(snippet, "[redacted")
	code, cut := strings.CutSuffix(code, "…")
	lines := codeLines(code)
	if redacted || cut || snippet == "" {
		lines = strings.TrimSuffix(lines, "\n")
	}
	return strings.Contains(text, lines)
}

// SARIF import.
const (
	maxImportBody = 20 << 20
	maxDesc       = 2000 // characters of an imported message
	maxRuleID     = 200
	maxTool       = 100
	maxPath       = 1024 // bytes
	maxLine       = 10_000_000
	maxCode       = 4 << 10 // bytes of flagged code redacted for the snippet (redact is slow on 1 MiB)
)

var (
	importSlot        = make(chan struct{}, 1)
	importReadTimeout = 60 * time.Second // a var for the 408 test
)

// Import handles POST /v1/imports?path=<dir under BERITE_SCAN_ROOT> or ?repo_id=N[&ref=R] with a SARIF 2.1.0 body
// (≤ 20 MiB). The api validates and normalises every result into import_result and queues a scan of type import; the
// worker turns them into sast findings on that asset (runImport). 202 {"id", "status", "results"}; 400 invalid
// SARIF or parameters; 403 for a folder Berite doesn't know yet, except for Admins; 413 over 20 MiB. A CycloneDX JSON,
// SPDX JSON or CSV Content-Type is an SBOM import (importSBOM).
func (s *Service) Import(w http.ResponseWriter, r *http.Request) {
	switch ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct {
	case "application/vnd.cyclonedx+json":
		s.importSBOM(w, r, "CycloneDX")
		return
	case "application/spdx+json":
		s.importSBOM(w, r, "SPDX")
		return
	case "text/csv":
		s.importSBOM(w, r, "CSV")
		return
	case "application/json", "application/sarif+json": // application/json stays SARIF for existing clients
	default:
		web.JSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": cmp.Or(unsupportedSBOM[ct],
			"Content-Type must be application/sarif+json, application/json, application/vnd.cyclonedx+json, application/spdx+json or text/csv")})
		return
	}
	q := r.URL.Query()
	if q.Has("name") {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "name is for SBOM imports; a SARIF import takes path or repo_id (+ ref)"})
		return
	}
	var path, asset string
	var repoID *int64
	var ref *string
	switch {
	case q.Has("repo_id"):
		id, err := strconv.ParseInt(q.Get("repo_id"), 10, 64)
		rf := cmp.Or(q.Get("ref"), "HEAD")
		if q.Has("path") || err != nil {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "give either path or repo_id (+ ref); repo_id is an integer"})
			return
		}
		if !validRef(rf) {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "ref must be a branch name, a commit sha or HEAD"})
			return
		}
		err = s.Pool.QueryRow(r.Context(), "SELECT url FROM repo WHERE id = $1", id).Scan(&path)
		if errors.Is(err, pgx.ErrNoRows) {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "unknown repo_id"})
			return
		}
		if err != nil {
			slog.Error("import: repo", "err", err)
			web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		repoID, ref, asset = &id, &rf, importAsset(path, &rf)
	case q.Has("ref"):
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "ref needs repo_id"})
		return
	default:
		typed := s.typedPath(q.Get("path"))
		if s.refused(w, r, typed, false, auth.Admin) {
			return
		}
		var err error
		if path, err = Resolve(s.Root, q.Get("path")); err != nil {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if path != typed && s.refused(w, r, path, false, auth.Admin) { // as in Create
			return
		}
		asset = path
	}
	body := http.MaxBytesReader(w, r.Body, maxImportBody)
	// One import at a time; each holds a DB connection (of the api's 4) and its parse memory while the body arrives.
	select {
	case importSlot <- struct{}{}:
		defer func() { <-importSlot }()
	default:
		w.Header().Set("Retry-After", "10")
		web.JSON(w, http.StatusTooManyRequests, map[string]string{"error": "another import is running; retry later"})
		return
	}
	// The server's 10 s ReadTimeout would cut off a 20 MiB upload on a slow link (errors on unsupported writers,
	// e.g. httptest, are ignored).
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(importReadTimeout))
	rc.SetWriteDeadline(time.Now().Add(importReadTimeout + 30*time.Second))
	var id int64
	var tools []string
	n := 0
	err := auth.Change(r.Context(), s.Pool, func(tx pgx.Tx) (l auth.Line, err error) {
		// scanner is set by the worker from the job's tool list (the api has no UPDATE on scan)
		if err := tx.QueryRow(r.Context(), `INSERT INTO scan (path, scanner, type, repo_id, ref) VALUES ($1, 'import', 'import', $2, $3)
			RETURNING id`, path, repoID, ref).Scan(&id); err != nil {
			return l, err
		}
		var rows [][]any
		flush := func() error {
			_, err := tx.CopyFrom(r.Context(), pgx.Identifier{"import_result"}, []string{"scan_id", "tool", "rule_id", "title", "description",
				"file", "line", "snippet", "plain", "severity", "confidence", "cwe", "refs"}, pgx.CopyFromRows(rows))
			rows = rows[:0]
			return err
		}
		if err := sarif.Import(body, func(tool string) error {
			if t := importTool(tool); !slices.Contains(tools, t) {
				tools = append(tools, t)
			}
			return nil
		}, func(tool string, rule *sarif.Rule, f *sarif.Finding) error {
			tool = importTool(tool)
			rep := importReport(rule, f)
			n++
			rows = append(rows, []any{id, tool, rep.ruleID, rep.title, rep.description, rep.file, rep.line, rep.snippet,
				sastBase(asset, tool, &rep), rep.severity, rep.confidence, append([]string{}, rep.cwe...), append([]string{}, rep.refs...)})
			if len(rows) >= 1000 {
				return flush()
			}
			return nil
		}); err != nil {
			return l, err
		}
		if err := flush(); err != nil {
			return l, err
		}
		return auth.Line{Action: "import.add", Thing: s.thing(asset), Detail: map[string]any{"scan": id, "format": "SARIF", "results": n}},
			queue.Enqueue(r.Context(), tx, JobKind, map[string]any{"scan_id": id, "tools": tools})
	})
	var ie *sarif.InvalidError
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		web.JSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "SARIF body over 20 MiB"})
	case errors.Is(err, os.ErrDeadlineExceeded):
		web.JSON(w, http.StatusRequestTimeout, map[string]string{"error": "upload too slow: the body must arrive within 60 s"})
	case errors.As(err, &ie):
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case err != nil:
		slog.Error("import", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	default:
		w.Header().Set("Location", "/v1/scans/"+strconv.FormatInt(id, 10))
		web.JSON(w, http.StatusAccepted, map[string]any{"id": id, "status": "queued", "results": n})
	}
}

// importAsset is the asset of an import into a repo, as for a repo scan: the repo URL for HEAD (the default
// branch), else <url>@<ref>. shortcut: a scan learns the default branch's name from the clone, an import can't:
// import with ref omitted (HEAD) for the default branch.
func importAsset(path string, ref *string) string {
	if ref == nil || *ref == "HEAD" {
		return path
	}
	return path + "@" + *ref
}

// importTool is a SARIF tool.driver.name as a finding's scanner: text, no commas (scan.scanner is a comma list), ≤ 100
// characters. A Berite scanner's name gets " (import)" so an upload never fixes or merges with that scanner's findings.
func importTool(name string) string {
	name = clean(strings.ReplaceAll(name, ",", " "), maxTool)
	if slices.ContainsFunc(append(sarifTools, &syft), func(sc *scanner) bool { return strings.EqualFold(sc.name, name) }) {
		name += " (import)"
	}
	return name
}

// clean makes untrusted text storable and inert (see inert), whitespace trimmed, at most n characters.
func clean(s string, n int) string {
	return cut(strings.TrimSpace(inert(s)), n)
}

// inert makes text valid UTF-8 with control characters (incl. NUL and ESC) except newline/tab and U+2028/2029 as
// spaces, and the hidden runes removed: what is shown is what is stored. Removed, not spaced like Inert does: stored
// text feeds fingerprints, which must not change.
func inert(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case hidden(r):
			return -1
		case r != '\n' && r != '\t' && unicode.IsControl(r) || r == '\u2028' || r == '\u2029':
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
}

var cweTag = regexp.MustCompile(`(?i)\bcwe[-_/: ]?0*([1-9][0-9]{0,4})\b`)

// importReport normalises one imported result (untrusted): text fields cleaned and capped, the location kept only if
// its URI is a relative path that stays inside the asset, CWE ids from the rule's and result's tags, severity from
// security-severity, else level, else the rule's default level, else SARIF's default (warning).
func importReport(rule *sarif.Rule, f *sarif.Finding) sastReport {
	if rule == nil {
		rule = &sarif.Rule{}
	}
	rep := sastReport{ruleID: clean(f.RuleID, maxRuleID), description: clean(f.Message.Text, maxDesc),
		confidence: confidence(cmp.Or(f.Properties.Precision, f.Properties.Confidence, rule.Properties.Precision, rule.Properties.Confidence))}
	rep.title = clean(cmp.Or(rule.ShortDescription.Text, rule.Name, f.RuleID), maxDesc)
	code := ""
	if len(f.Locations) > 0 {
		l := f.Locations[0].PhysicalLocation
		if rep.file = importPath(l.ArtifactLocation.URI); rep.file != "" && l.Region.StartLine > 0 && l.Region.StartLine <= maxLine {
			rep.line = l.Region.StartLine
		}
		// the snippet is the log's own text, not a file read: kept (and in the key) even when the location is dropped
		code = strings.ReplaceAll(l.Region.Snippet.Text, "\x00", "")
	}
	sev, ok := f.Properties.Severity()
	if !ok {
		sev, ok = rule.Properties.Severity()
	}
	tags := slices.Concat(rule.Properties.Tags, f.Properties.Tags)
	// gosec writes its own severity as a tag (HIGH/MEDIUM/LOW) and level "error" for MEDIUM too
	tagSev := ""
	for _, t := range tags {
		if s := map[string]string{"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}[t]; s != "" {
			tagSev = s
		}
	}
	switch level := cmp.Or(f.Level, rule.DefaultConfiguration.Level, "warning"); {
	case ok && sev >= 9:
		rep.severity = "critical"
	case ok && sev >= 7:
		rep.severity = "high"
	case ok && sev >= 4:
		rep.severity = "medium"
	case ok && sev > 0:
		rep.severity = "low"
	case ok:
		rep.severity = "info"
	case tagSev != "":
		rep.severity = tagSev
	default:
		rep.severity = severity(level, "info")
	}
	for _, r := range rule.Relationships { // gosec: CWE as a relationship to the CWE taxonomy
		if strings.EqualFold(r.Target.ToolComponent.Name, "CWE") {
			tags = append(tags, "CWE-"+r.Target.ID)
		}
	}
	for _, t := range tags {
		for _, m := range cweTag.FindAllStringSubmatch(t, -1) {
			// a credential CWE passes the cap of 10: it decides the redaction
			if c := "CWE-" + m[1]; !slices.Contains(rep.cwe, c) && (len(rep.cwe) < 10 || credentialCWE(c)) {
				rep.cwe = append(rep.cwe, c)
			}
		}
	}
	slices.Sort(rep.cwe)
	if u, err := url.Parse(rule.HelpURI); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && len(rule.HelpURI) <= maxURL {
		rep.refs = []string{rule.HelpURI}
	}
	rep = newSAST(rep, code) // redact() makes the snippet valid UTF-8 without NUL
	if code == "" {          // no snippet (CodeQL): its line-content hash, else the message, keeps the key line-insensitive
		h, _, _ := strings.Cut(f.PartialFingerprints["primaryLocationLineHash"], ":")
		rep.norm = cmp.Or(clean(h, maxRuleID), strings.Join(strings.Fields(rep.description), " "), rep.norm)
	}
	return rep
}

// importPath turns a SARIF artifactLocation.uri into a file path relative to the asset, or "" (drop the location) if it
// is absolute, has a scheme or host, or leaves the asset. Nothing is ever read from it.
func importPath(uri string) string {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" || strings.ContainsAny(u.Path, "\\\x00") || len(u.Path) > maxPath ||
		!utf8.ValidString(u.Path) {
		return ""
	}
	u.Path = strings.Map(func(r rune) rune { // an RLO would show "src/\u202eyp.exe" as src/exe.py
		if hidden(r) || r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, u.Path)
	p := path.Clean(u.Path)
	if !utf8.ValidString(p) || strings.HasPrefix(u.Path, "/") || p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.ContainsFunc(p, unicode.IsControl) {
		return ""
	}
	return p
}

// runImport turns an import's staged results into sast findings on asset and closes the scan. It fixes only open sast
// findings of the same tools on that asset (finish). Staged rows are deleted after the scan is done; a retry before
// that redoes the import (upserts are idempotent).
// The read and the upserts share one transaction (one connection): a cursor read in pages of 500, each page's rows
// closed before its batch is sent. The worker pool has 2 connections and LISTEN holds one, so reading on one
// connection while upserting on another would deadlock.
func (s *Service) runImport(ctx context.Context, scanID int64, asset string, tools []string) error {
	for i, t := range tools { // the api cleaned them; the worker checks again (no comma may split the list)
		tools[i] = importTool(t)
	}
	raw := 0
	if err := s.saving(ctx, scanID); err != nil { // an import only writes: a cancel stops it before it starts
		return err
	}
	steps(ctx).start(importStep)
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE scan SET scanner = $2 WHERE id = $1", scanID, strings.Join(tools, ",")); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DECLARE staged NO SCROLL CURSOR FOR SELECT tool, rule_id, title, description, file, line, snippet,
			plain, severity, confidence, cwe, refs FROM import_result WHERE scan_id = $1 ORDER BY plain, line`, scanID); err != nil {
			return err
		}
		var o occ
		var u up
		var plain string
		for {
			rows, err := tx.Query(ctx, "FETCH 500 FROM staged")
			if err != nil {
				return err
			}
			batch := &pgx.Batch{}
			ct, err := pgx.ForEachRow(rows, []any{&u.scanner, &u.ruleID, &u.title, &u.description, &u.file, &u.line, &u.snippet, &plain,
				&u.severity, &u.confidence, &u.cwe, &u.refs}, func() error {
				k, dup := o.next(plain, u.line)
				if !dup {
					u.key, u.kind = s.fingerprint(k), "sast"
					batch.Queue(upsertFinding, upArgs(u, asset, scanID)...)
				}
				return nil
			})
			if err != nil {
				return err
			}
			if ct.RowsAffected() == 0 {
				return nil
			}
			raw += int(ct.RowsAffected())
			if err := tx.SendBatch(ctx, batch).Close(); err != nil {
				return err
			}
		}
	})
	if err != nil {
		return err
	}
	steps(ctx).end(importStep)
	blob := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(scanID, 10))
	if err := os.MkdirAll(blob, 0o750); err != nil {
		return err
	}
	if err := s.writeSARIF(ctx, scanID, filepath.Join(blob, "findings.sarif")); err != nil {
		return err
	}
	if err := s.finish(ctx, scanID, asset, raw, nil, nil); err != nil {
		return err
	}
	_, err = s.Pool.Exec(ctx, "DELETE FROM import_result WHERE scan_id = $1", scanID)
	return err
}
