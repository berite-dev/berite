package scan

import (
	"archive/tar"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// Trivy v0.76.2 (Apache-2.0), config (misconfiguration) scanner only, D35. Offline: the checks bundle comes from
// `berite dbupdate` (BERITE_VULNDB_DIR/trivy, mounted read-only as Trivy's cache dir) and --skip-check-update keeps
// Trivy from fetching it. Pinned by digest (the 2026 trivy release-tag incident is why a tag alone is not enough).
var trivy = scanner{
	name:  "trivy",
	title: "Trivy",
	image: "docker.io/aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb",
	cmd: []string{"config", "--skip-check-update", "--skip-version-check", "--disable-telemetry", "--cache-dir", "/cache",
		"--format", "json", "--quiet", "--exit-code", "0", "/src"},
	env:     []string{"TMPDIR=/tmp", "HOME=/tmp"},
	kind:    "iac",
	version: "0.76.2",
}

// iacReport is one failed Trivy check at one resource.
type iacReport struct {
	ruleID, title, message, resolution, severity, file, resource string
	line                                                         int
	refs                                                         []string
}

// parseTrivy streams Trivy's JSON report (`config --format json`): one report per failed check, per file.
// checks is how many check evaluations (passed + failed) Trivy ran; 0 on a broken bundle (BUG-21).
func parseTrivy(r io.Reader, add func(iacReport)) (checks int, err error) {
	err = jsonstream.Each(r, func(dec *json.Decoder) error {
		var res struct {
			Target            string
			MisconfSummary    struct{ Successes, Failures int }
			Misconfigurations []struct {
				ID, Title, Description, Message, Resolution, Severity, Status string
				References                                                    []string
				CauseMetadata                                                 struct {
					Resource  string
					StartLine int
				}
			}
		}
		if err := dec.Decode(&res); err != nil {
			return err
		}
		checks += res.MisconfSummary.Successes + res.MisconfSummary.Failures
		for _, m := range res.Misconfigurations {
			if m.Status != "" && m.Status != "FAIL" { // only failures are reported without --include-non-failures
				continue
			}
			add(iacReport{ruleID: strings.ToUpper(m.ID), title: m.Title, message: m.Message, resolution: m.Resolution,
				severity: wordSeverity(m.Severity), file: strings.TrimPrefix(res.Target, "/src/"), resource: m.CauseMetadata.Resource,
				line: m.CauseMetadata.StartLine, refs: m.References})
		}
		return nil
	}, "Results")
	return checks, err
}

// mergeIaC folds Trivy's reports into one per fingerprint (check + file + resource, scanning.md §5). Every distinct
// message is kept, sorted and one per line, so the description is complete and stable across rescans (BUG-22,
// e.g. AWS-0038's 5 log types); line is the lowest one reported. The title is cut to maxTitle (BUG-23).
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
		if r.message != "" && !slices.Contains(msgs[i], r.message) {
			msgs[i] = append(msgs[i], r.message)
		}
	}
	for i := range out {
		slices.Sort(msgs[i])
		var long string
		out[i].title, long = iacTitle(out[i].title, out[i].ruleID, msgs[i])
		out[i].message = strings.Join(msgs[i], "\n")
		if long != "" {
			out[i].message = strings.TrimPrefix(out[i].message+"\n\n"+long, "\n\n")
		}
	}
	return out
}

const maxTitle = 120 // characters (BUG-23)

// iacTitle returns a title of at most maxTitle characters. Trivy's Title is short for nearly every check; a few carry
// a paragraph (AWS-0178, the CIS ones): then the finding's only message (what is wrong here), else the Title's first
// sentence, else its first words + "…". long is the full Title for the description when it was cut, "" otherwise.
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

// updateChecks downloads the checks bundle into dir/trivy (swapped in like the Grype DB). Files are world-readable:
// Trivy runs as the scanned dir's owner, not the DB owner, and the checks are public data.
func updateChecks(ctx context.Context, hc *http.Client, dir string) error {
	var tok struct{ Token string }
	if err := getJSON(ctx, hc, checksRegistry+"/token?service=ghcr.io&scope=repository:"+checksRepo+":pull", nil, &tok); err != nil {
		return fmt.Errorf("trivy checks token: %w", err)
	}
	auth := http.Header{"Authorization": {"Bearer " + tok.Token}, "Accept": {"application/vnd.oci.image.manifest.v1+json"}}
	var man struct {
		Layers []struct{ MediaType, Digest string }
	}
	if err := getJSON(ctx, hc, checksRegistry+"/v2/"+checksRepo+"/manifests/"+checksTag, auth, &man); err != nil {
		return fmt.Errorf("trivy checks manifest: %w", err)
	}
	digest := ""
	for _, l := range man.Layers {
		if l.MediaType == checksLayer {
			digest = l.Digest
		}
	}
	sum, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(sum) != 64 {
		return fmt.Errorf("trivy checks manifest: no %s layer", checksLayer)
	}
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	archive := filepath.Join(tmp, "checks.tar.gz")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksRegistry+"/v2/"+checksRepo+"/blobs/"+digest, nil)
	if err != nil {
		return err
	}
	req.Header = auth.Clone() // Go drops Authorization on the redirect to the blob host (another domain)
	if err := downloadReq(hc, req, archive, sum); err != nil {
		return fmt.Errorf("trivy checks: %w", err)
	}
	next, cur, old := filepath.Join(dir, "trivy.new"), filepath.Join(dir, "trivy"), filepath.Join(dir, "trivy.old")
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
	// RegoFiles is Berite's: CheckVulnDB refuses a bundle with fewer files than this (BUG-21). Trivy ignores it.
	meta, _ := json.Marshal(map[string]any{"Digest": digest, "DownloadedAt": time.Now().UTC(), "RegoFiles": n})
	if err := os.WriteFile(filepath.Join(next, "policy", "metadata.json"), meta, 0o644); err != nil {
		return err
	}
	os.RemoveAll(old)
	if err := os.Rename(cur, old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(next, cur); err != nil {
		return err
	}
	return os.RemoveAll(old)
}

// untar unpacks a .tar.gz bundle into dst: regular files and dirs only (a pax global header, as in GitHub's
// archives, is skipped), through os.Root so no entry escapes dst, at most limit bytes in total.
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
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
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
