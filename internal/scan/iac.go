package scan

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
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

	"github.com/berite-dev/berite/internal/jsonstream"
)

// Trivy v0.77.0 (Apache-2.0), config (misconfiguration) scanner only. Offline: the checks bundle comes from
// `berite dbupdate` (BERITE_VULNDB_DIR/trivy, mounted read-only as Trivy's cache dir) and --skip-check-update keeps
// Trivy from fetching it. Pinned by digest (the 2026 trivy release-tag incident is why a tag alone is not enough).
var trivy = scanner{
	name:  "trivy",
	title: "Trivy",
	image: "docker.io/aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36",
	cmd: []string{"config", "--skip-check-update", "--skip-version-check", "--disable-telemetry", "--cache-dir", "/cache",
		"--format", "json", "--exit-code", "0", "/src"}, // no --quiet: trivyLog reads the log
	env:     []string{"TMPDIR=/tmp", "HOME=/tmp"},
	kind:    "iac",
	version: "0.77.0",
}

// trivyRepo is the folder under Trivy's scan root /src the scanned dir is mounted at: Trivy always skips the dev,
// proc and sys folders at its root. parseTrivy cuts it off the paths Trivy reports.
const trivyRepo = "repo"

// iacReport is one failed Trivy check at one resource, at lines line..end (0: no location).
type iacReport struct {
	ruleID, title, message, resolution, severity, file, resource string
	line, end                                                    int
	refs                                                         []string
}

// iacSpan is a Trivy finding of this scan (key without suffix) at lines from..to of its file: an Opengrep report of a
// rule naming check that falls inside joins it.
type iacSpan struct {
	key, check string
	from, to   int
}

// Caps on Trivy's report, as on a SAST scanner's: stdout bytes and failed checks. Over either, Trivy is blind for the
// scan. Vars for the test.
var (
	maxTrivyOutput  int64 = 32 << 20
	maxTrivyReports       = 20000
)

// parseTrivy streams Trivy's JSON report (`config --format json`): one report per failed check, per file, decoded one
// check at a time (one file's Result can list thousands). checks is how many check evaluations (passed + failed)
// Trivy ran; 0 on a broken bundle. seen (if set) gets each Result's file. Over a cap (report bytes, reports, one
// check's bytes) it returns an *overCap.
func parseTrivy(r io.Reader, add func(iacReport), seen func(string)) (checks int, err error) {
	n := 0
	err = capRead(r, maxTrivyOutput, 4, func(r io.Reader) error { // base 4: one check of one Result
		return jsonstream.Each(r, func(dec *json.Decoder) error {
			target := "" // Trivy writes it before Misconfigurations
			return jsonstream.Object(dec, func(k string) error {
				switch k {
				case "Target":
					err := dec.Decode(&target)
					if target = strings.TrimPrefix(target, trivyRepo+"/"); err == nil && seen != nil {
						seen(target)
					}
					return err
				case "MisconfSummary":
					var s struct{ Successes, Failures int }
					err := dec.Decode(&s)
					checks += s.Successes + s.Failures
					return err
				case "Misconfigurations":
					return jsonstream.Array(dec, func() error {
						var m struct {
							ID, Title, Message, Resolution, Severity, Status string
							References                                       []string
							CauseMetadata                                    struct {
								Resource           string
								StartLine, EndLine int
							}
						}
						if err := dec.Decode(&m); err != nil {
							return err
						}
						if m.Status != "" && m.Status != "FAIL" { // only failures are reported without --include-non-failures
							return nil
						}
						if n++; n > maxTrivyReports {
							return &overCap{fmt.Sprintf("report had over %d findings", maxTrivyReports)}
						}
						// a Dockerfile check quotes its RUN line, which can hold a secret; a CloudFormation resource is its path
						add(iacReport{ruleID: strings.ToUpper(m.ID), title: scrub(capText(m.Title)), message: scrub(capText(m.Message)), resolution: m.Resolution,
							severity: wordSeverity(m.Severity), file: target, resource: strings.TrimPrefix(m.CauseMetadata.Resource, trivyRepo+"/"),
							line: m.CauseMetadata.StartLine, end: max(m.CauseMetadata.EndLine, m.CauseMetadata.StartLine), refs: m.References})
						return nil
					})
				}
				return jsonstream.Skip(dec)
			})
		}, "Results")
	})
	return checks, err
}

// trivyIgnore is an inline Trivy or tfsec ignore comment: Trivy has no flag to turn them off, and a PR author controls
// them. Trivy splits every line on spaces and trims # / * and Unicode spaces (unicode.IsSpace) from each word, so any
// word starting with the token counts, in a comment or not. The token is the gap example.
var trivyIgnore = regexp.MustCompile(`(?m)(?:^|[\s\v\x{85}\p{Z}])[#/*]*((?:trivy|tfsec):[\w:*.,/-]{0,100})`)

// trivyReach matches a file whose inline ignore also hides what Trivy reports in other files: one on the first line of
// a Terraform module call or the line above it covers the module's own files (in JSON any, as its lines say little),
// and Trivy renders one in a file with Helm helpers into the templates that include them.
var trivyReach = regexp.MustCompile(`(?:trivy|tfsec):.*(?:\n(?:.*\*/)?|\*/)[ \t]*module[\s"/]|` +
	`(?m:^)(?:\x{feff}|.*\*/)?[ \t]*module[\s"/].*(?:trivy|tfsec):|"module"\s*:|\{\{-?\s*define\b`)

const (
	trivyIgnoreReason = "has an inline Trivy ignore word, so Trivy may hide misconfigurations in it: its earlier findings stay open, and new ones may be missing"
	trivyReachReason  = "has an inline Trivy ignore word on a Terraform module call or in Helm helpers or values, so Trivy may hide misconfigurations in other files too: Trivy's earlier findings stay open in every file, and new ones may be missing"
	trivyBigReason    = "is over 4 MB, so Berite could not check it for inline Trivy ignore comments: its earlier findings stay open, and new ones may be missing"
	trivyUnreadReason = "is missing from Trivy's results, so Trivy could not read it (a syntax error?) or it holds no infrastructure code any more: its earlier findings stay open"
	trivyTFReason     = "is a Terraform file Trivy could not read (a syntax error?): earlier findings in its folder stay open"
)

// trivyUnread is the set of files under root with open Trivy findings on asset that Trivy's report lists whenever it
// reads them: Trivy drops a Dockerfile or manifest it can't parse without an error, which must not fix its findings.
// What the report lists is taken out; the rest are iac gaps. Terraform files are listed only with a failed check, so
// they are in tf (folder → files) instead, for trivyLog.
func (s *Service) trivyUnread(ctx context.Context, asset string, root *os.Root) (unread map[string]bool, tf map[string][]string, err error) {
	files, err := s.trivyFiles(ctx, asset)
	unread, tf = map[string]bool{}, map[string][]string{}
	for _, f := range files {
		if fi, err := root.Lstat(f); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if iacEcosystem(strings.TrimSuffix(f, ".json")) == "Terraform" {
			tf[path.Dir(f)] = append(tf[path.Dir(f)], f)
		} else {
			unread[f] = true
		}
	}
	return unread, tf, err
}

// trivyLog reads Trivy's log for the Terraform files it could not parse, which it names nowhere else. Trivy checks a
// folder as one module, so a broken file (a variable's default) can hide a finding in the file next to it: bad holds
// the broken files in the folders of tf, whose findings stay open. At most maxHeldGaps+1 of them: heldGaps folds the
// one over into a "." gap, which keeps every finding open.
// shortcut: a module's findings that hang on a value from a broken file in another folder still turn fixed.
type trivyLog struct {
	tf   map[string][]string
	bad  map[string]bool
	line []byte // the start of the current line; the path comes before the quoted source, which can be long
}

// The log quotes every value, so source text can't imitate a line or a field.
var trivyParseError = regexp.MustCompile(`^\S+	ERROR	\[terraform parser\] Error parsing file	.*?\bfile_path=("(?:[^"\\]|\\.)*")`)

func (l *trivyLog) Write(p []byte) (int, error) {
	return logLines(&l.line, p, func(line []byte) {
		if m := trivyParseError.FindSubmatch(line); m != nil {
			f, _ := strconv.Unquote(string(m[1]))
			if f = strings.TrimPrefix(f, trivyRepo+"/"); len(l.tf[path.Dir(f)]) > 0 && len(l.bad) <= maxHeldGaps {
				l.bad[f] = true
			}
		}
	})
}

// logLines is the Write of a log reader: it calls each with every line that p ends, up to its first 32 KB; line holds
// the start of the current one between calls.
func logLines(line *[]byte, p []byte, each func([]byte)) (int, error) {
	for rest, more := p, true; more; {
		var part []byte
		part, rest, more = bytes.Cut(rest, []byte("\n"))
		*line = append(*line, part[:min(len(part), 32<<10-len(*line))]...)
		if !more {
			break
		}
		each(*line)
		*line = (*line)[:0]
	}
	return len(p), nil
}

// trivyIgnoreGaps lists the files under root (.git skipped) that Trivy reads as IaC and that can hold comments, or
// Terraform JSON, with an inline Trivy ignore comment (one iac gap per file, count = its comments) or over
// maxManifest bytes (count 0, since Trivy reads all of it). Their files are blind for Trivy, so nothing in them turns
// fixed (every file, if the gap's ignore reaches others: blind); past capGaps' budget the rest fold into one "." gap,
// and then Trivy is blind for the whole scan. It stops when ctx ends.
func trivyIgnoreGaps(ctx context.Context, root *os.Root) ([]coverageGap, error) {
	var gaps []coverageGap
	size, folded, foldedCount := 2, 0, 0 // capGaps' budget, applied during the walk: past it a gap is only counted
	add := func(g coverageGap) {
		if n := jsonLen(g) + 1; size+n <= maxGapsJSON-4<<10 {
			size, gaps = size+n, append(gaps, g)
			return
		}
		folded, foldedCount = folded+1, foldedCount+g.Count
	}
	err := walkRoot(root, ".", func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil
		}
		name := strings.ToLower(d.Name())
		switch {
		case d.IsDir() && name == ".git":
			return fs.SkipDir
		case !d.Type().IsRegular():
			return nil
		case !trivyReads(name) && !strings.HasSuffix(name, ".tf.json") && !strings.HasSuffix(name, ".tofu.json"):
			return nil // docs, code and other JSON are not read for ignores; Trivy honours a trivy: word in a Terraform JSON string
		}
		f, err := root.Open(p)
		if err != nil {
			slog.Warn("trivy ignore walk", "path", p, "err", err)
			return nil
		}
		b, _ := io.ReadAll(io.LimitReader(f, maxManifest+1))
		f.Close()
		if len(b) > maxManifest {
			// shortcut: an ignore on a module call in such a file still closes the module's findings; make the gap blind if one turns up
			add(coverageGap{File: p, Check: "iac", Examples: []string{}, Reason: trivyBigReason})
			return nil
		}
		if !bytes.Contains(b, []byte("trivy:")) && !bytes.Contains(b, []byte("tfsec:")) { // the cheap test first
			return nil
		}
		if g := ignoreGap(p, b); g.Count > 0 {
			if name == "values.yaml" || trivyReach.Match(b) {
				g.Reason, g.blind = trivyReachReason, true
			}
			add(g)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := capGaps(gaps)
	if folded > 0 { // into capGaps' own "." fold if it made one (inert can grow a name)
		i := slices.IndexFunc(out, func(g coverageGap) bool { return g.File == "." })
		if i < 0 {
			out, i = append(out, coverageGap{File: ".", Check: "iac", Examples: []string{}}), len(out)
		}
		out[i].Count += foldedCount
		out[i].Reason = fmt.Sprintf(moreGapsReason, len(gaps)+folded-(len(out)-1))
	}
	return out, nil
}

// trivyReads: a file (lower-case name) Trivy's IaC side reads that can hold comments: Terraform/OpenTofu/HCL, YAML,
// Helm templates, Dockerfiles and Containerfiles.
func trivyReads(name string) bool {
	return slices.Contains([]string{".tf", ".tofu", ".tfvars", ".hcl", ".yaml", ".yml", ".tpl"}, path.Ext(name)) ||
		strings.Contains(name, "dockerfile") || strings.Contains(name, "containerfile")
}

// iacEcosystem is the IaC type of a file for Opengrep, "" if it is not IaC: the files trivyReads picks, less Helm's .tpl
// (Opengrep reads it as PHP), code files (dockerfile.js) and lockfiles (pnpm-lock.yaml is dependency data). An Opengrep
// finding or gap on such a file is kind iac, not code.
func iacEcosystem(p string) string {
	name := strings.ToLower(path.Base(p))
	if b := strings.TrimSuffix(name, path.Ext(name)); !trivyReads(name) || path.Ext(name) == ".tpl" || codeEcosystem(name) != "" ||
		strings.HasSuffix(b, "-lock") || strings.HasSuffix(b, ".lock") {
		return ""
	}
	switch path.Ext(name) {
	case ".tf", ".tofu", ".tfvars", ".hcl":
		return "Terraform"
	case ".yaml", ".yml":
		return "YAML"
	}
	return "Dockerfile"
}

// ignoreGap is file's iac gap for the inline Trivy ignore comments in b (Count 0: none).
func ignoreGap(file string, b []byte) coverageGap {
	g := coverageGap{File: file, Check: "iac", Examples: []string{}, Reason: trivyIgnoreReason}
	// Matched in chunks cut before a space: a match holds none past its first byte, and a match list per chunk
	// costs ~10x its bytes, not ~10x a 4 MB file of tokens.
	for len(b) > 0 {
		n := len(b)
		if i := bytes.IndexFunc(b[min(n, 64<<10):], unicode.IsSpace); i >= 0 {
			n = min(n, 64<<10) + i
		}
		for _, m := range trivyIgnore.FindAllSubmatch(b[:n], -1) {
			g.Count++
			if len(g.Examples) < maxGapExamples {
				g.Examples = addName(g.Examples, nil, scrub(string(m[1]))) // the token is the author's text
			}
		}
		b = b[n:]
	}
	return g
}

// mergeIaC folds Trivy's reports into one per fingerprint (check + file + resource). Every distinct message is kept,
// sorted and one per line, up to maxIaCDesc bytes, so the description is complete and stable across rescans (e.g.
// AWS-0038's 5 log types); line is the lowest one reported. The title is cut to maxTitle.
func mergeIaC(reps []iacReport) []iacReport {
	at := map[[3]string]int{}
	var out []iacReport
	var msgs [][]string
	for _, r := range reps {
		i, ok := at[[3]string{r.ruleID, r.file, r.resource}]
		if !ok {
			i = len(out)
			at[[3]string{r.ruleID, r.file, r.resource}] = i
			out, msgs = append(out, r), append(msgs, nil)
		} else if r.line != 0 && (out[i].line == 0 || r.line < out[i].line) {
			out[i].line = r.line
		}
		out[i].end = max(out[i].end, r.end)
		if r.message != "" && !slices.Contains(msgs[i], r.message) {
			msgs[i] = append(msgs[i], r.message)
		}
	}
	for i := range out {
		slices.Sort(msgs[i])
		var long string
		out[i].title, long = iacTitle(out[i].title, out[i].ruleID, msgs[i])
		kept, n := msgs[i], 0
		for j, m := range msgs[i] { // a PR's Dockerfile can give thousands of distinct RUN-line messages
			if n += len(m) + 1; n > maxIaCDesc {
				kept = append(msgs[i][:j:j], fmt.Sprintf("and %d more messages like these", len(msgs[i])-j))
				break
			}
		}
		out[i].message = strings.Join(kept, "\n")
		if long != "" {
			out[i].message = strings.TrimPrefix(out[i].message+"\n\n"+long, "\n\n")
		}
	}
	return out
}

const (
	maxTitle   = 120      // characters
	maxIaCDesc = 16 << 10 // bytes of a finding's joined messages: four at capText's cap
)

// iacTitle returns a title of at most maxTitle characters. Trivy's Title is short for nearly every check; a few carry
// a paragraph (AWS-0178, the CIS ones): then the finding's only message (what is wrong here), else the Title's first
// sentence, else its first words + "…". long is the full Title for the description when it was cut, "" otherwise.
// Dependency findings use it too (queueDeps).
func iacTitle(title, ruleID string, msgs []string) (short, long string) {
	title = strings.Join(strings.Fields(title), " ")
	if utf8.RuneCountInString(title) <= maxTitle {
		return cmp.Or(title, ruleID), ""
	}
	if len(msgs) == 1 && utf8.RuneCountInString(msgs[0]) <= maxTitle {
		return strings.TrimSuffix(msgs[0], "."), title
	}
	if s, _, ok := strings.Cut(title, ". "); ok && utf8.RuneCountInString(s) <= maxTitle {
		return s, title
	}
	r := []rune(title)[:maxTitle-1]
	if i := strings.LastIndexByte(string(r), ' '); i > 0 {
		return string(r)[:i] + "…", title
	}
	return string(r) + "…", title
}

// Trivy checks bundle: an OCI artifact with one tar.gz layer of Rego checks. dbupdate pulls it (anonymous token,
// manifest, blob checked against its sha256 digest) and unpacks it as Trivy's cache layout policy/content/.
const (
	checksRegistry = "https://ghcr.io"
	checksRepo     = "aquasecurity/trivy-checks"
	checksTag      = "2" // the bundle major version Trivy 0.76 reads (its default repository's tag)
	checksLayer    = "application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip"
	maxChecks      = 64 << 20 // the bundle is ~240 KB packed, ~3 MB unpacked
)

// maxBundleEntries caps untar's entries (the Nuclei templates have ~15,000 files). A var for the test.
var maxBundleEntries = 50_000

// updateChecks downloads the checks bundle into dir/trivy (swapped in like the Grype DB). Files are world-readable:
// Trivy runs as the scanned dir's owner, not the DB owner, and the checks are public data.
func updateChecks(ctx context.Context, hc *http.Client, dir string) error {
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	archive := filepath.Join(tmp, "checks.tar.gz")
	digest, err := downloadLayer(ctx, hc, checksRepo, checksTag, checksLayer, archive)
	if err != nil {
		return fmt.Errorf("trivy checks %w", err)
	}
	next := filepath.Join(dir, "trivy.new")
	os.RemoveAll(next)
	content := filepath.Join(next, "policy", "content")
	if err := os.MkdirAll(content, 0o755); err != nil {
		return err
	}
	for _, d := range []string{next, filepath.Join(next, "policy")} {
		if err := os.Chmod(d, 0o755); err != nil { // MkdirAll applies the umask
			return err
		}
	}
	if err := untar(archive, content, maxChecks); err != nil {
		return fmt.Errorf("trivy checks: %w", err)
	}
	n, err := regoFiles(content)
	if err == nil && n < minRegoFiles {
		err = fmt.Errorf("bundle has %d check files, want ≥ %d", n, minRegoFiles)
	}
	if err != nil {
		return fmt.Errorf("trivy checks: %w", err)
	}
	// RegoFiles is Berite's: CheckVulnDB refuses a bundle with fewer files than this. Trivy ignores it.
	meta, _ := json.Marshal(map[string]any{"Digest": digest, "DownloadedAt": time.Now().UTC(), "RegoFiles": n})
	if err := os.WriteFile(filepath.Join(next, "policy", "metadata.json"), meta, 0o644); err != nil {
		return err
	}
	return swapIn(dir, "trivy")
}

// downloadLayer writes the layer of type media of repo:tag on ghcr.io to dst, checked against its digest, which it returns.
func downloadLayer(ctx context.Context, hc *http.Client, repo, tag, media, dst string) (digest string, err error) {
	var tok struct{ Token string }
	if err := getJSON(ctx, hc, checksRegistry+"/token?service=ghcr.io&scope=repository:"+repo+":pull", nil, &tok); err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	auth := http.Header{"Authorization": {"Bearer " + tok.Token}, "Accept": {"application/vnd.oci.image.manifest.v1+json"}}
	var man struct {
		Layers []struct{ MediaType, Digest string }
	}
	if err := getJSON(ctx, hc, checksRegistry+"/v2/"+repo+"/manifests/"+tag, auth, &man); err != nil {
		return "", fmt.Errorf("manifest: %w", err)
	}
	for _, l := range man.Layers {
		if l.MediaType == media {
			digest = l.Digest
		}
	}
	sum, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(sum) != 64 {
		return "", fmt.Errorf("manifest: no %s layer", media)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksRegistry+"/v2/"+repo+"/blobs/"+digest, nil)
	if err != nil {
		return "", err
	}
	req.Header = auth.Clone() // Go drops Authorization on the redirect to the blob host (another domain)
	if err := downloadReq(hc, req, dst, sum); err != nil {
		return "", fmt.Errorf("layer: %w", err)
	}
	return digest, nil
}

// untar unpacks a .tar.gz bundle into dst: regular files and dirs only (a pax global header, as in GitHub's
// archives, is skipped), through os.Root so no entry escapes dst, at most limit bytes and maxBundleEntries entries in
// total (zero-byte entries cost no bytes, but the worker lists the tree).
func untar(archive, dst string, limit int64) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer root.Close()
	tr := tar.NewReader(gz)
	left := limit
	files := 0
	for entries := 1; ; entries++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if entries > maxBundleEntries {
			return fmt.Errorf("bundle over %d entries", maxBundleEntries)
		}
		name := path.Clean(h.Name)
		if name == "." || !filepath.IsLocal(name) {
			return fmt.Errorf("bundle entry %q outside the bundle", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
				return err
			}
			out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
			if err != nil {
				return err
			}
			n, err := io.Copy(out, io.LimitReader(tr, left+1))
			left -= n
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err == nil && left < 0 {
				err = fmt.Errorf("bundle over %d bytes", limit)
			}
			if err == nil {
				err = root.Chmod(name, 0o644) // OpenFile applies the umask
			}
			if err != nil {
				return err
			}
			files++
		case tar.TypeXGlobalHeader: // metadata only (the commit id in a GitHub archive)
		default: // symlinks, devices …: neither bundle has any
			return fmt.Errorf("bundle entry %q: type %c not allowed", h.Name, h.Typeflag)
		}
	}
	if files == 0 {
		return errors.New("empty bundle")
	}
	// MkdirAll applies the umask: make every dir world-readable once at the end.
	return fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			err = root.Chmod(p, 0o755)
		}
		return err
	})
}
