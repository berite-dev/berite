package scan

import (
	"archive/zip"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

// Vulnerability DB layout under BERITE_VULNDB_DIR, written only by `berite dbupdate`, mounted read-only into scans:
//
//	grype/                               Grype's DB cache dir (GRYPE_DB_CACHE_DIR)
//	osv/osv-scalibr/<ecosystem>/all.zip  OSV-Scanner's offline DBs (OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=osv)
//	trivy/policy/content/                Trivy's checks bundle (its --cache-dir layout), world-readable
//	govulndb/                            the Go vuln DB for govulncheck (index/, ID/), world-readable
//	vuls/                                what Vuls reads for Windows, and its own updated; only with BERITE_VM_WINDOWS
//	updated                              RFC 3339 time of the last complete update (the age guard reads it)
const (
	grypeDBBase = "https://grype.anchore.io/databases/v6/"
	osvDBBase   = "https://osv-vulnerabilities.storage.googleapis.com/"
)

// vulnDBHosts are the only hosts dbupdate talks to, redirects included. ghcr.io serves the Trivy checks bundle and
// redirects its blob to pkg-containers.githubusercontent.com; github.com serves the DAST data through
// codeload.github.com (the templates tarball) and release-assets/objects.githubusercontent.com (the ZAP add-on);
// vuln.go.dev the Go vuln DB.
var vulnDBHosts = []string{"grype.anchore.io", "osv-vulnerabilities.storage.googleapis.com", "ghcr.io", "pkg-containers.githubusercontent.com",
	"github.com", "codeload.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "vuln.go.dev"}

// osvEcosystems are the OSV DBs downloaded: the language ecosystems Syft finds in a source dir (~310 MB).
// shortcut: no OS-distro DBs (Debian, Ubuntu, Alpine … are GBs), so OS packages stay out of OSV-Scanner's SBOM
// (osvTypes) and only Grype matches them. Add the DBs and their osvTypes with container scanning.
var osvEcosystems = []string{"npm", "PyPI", "Go", "Maven", "crates.io", "RubyGems", "Packagist", "NuGet", "Pub",
	"Hex", "Hackage", "CRAN", "SwiftURL", "GitHub Actions", "Julia", "opam"}

// CheckVulnDB fails unless a complete update exists in dir and is at most maxAge old, so a scan never passes
// silently without vulnerability data.
func CheckVulnDB(dir string, maxAge time.Duration, now time.Time) error {
	if err := checkStamp(dir, maxAge, now); err != nil {
		return err
	}
	// The stamp outlives a half-swapped or deleted Grype DB, which Grype only reports as empty output.
	if _, err := os.Stat(filepath.Join(dir, "grype", "6", "vulnerability.db")); err != nil { // 6 = grypeDBBase schema
		return &classErr{"vulndb_missing", fmt.Errorf("grype DB missing (run `berite dbupdate`): %w", err)}
	}
	// Without its bundle Trivy silently falls back to the checks built into the image, and with an empty one it runs
	// no check at all and every iac finding would turn fixed.
	if err := checkBundle(filepath.Join(dir, "trivy", "policy")); err != nil {
		return &classErr{"vulndb_missing", fmt.Errorf("trivy checks bundle %w (run `berite dbupdate`)", err)}
	}
	return nil
}

// readStamp is the time in dir/updated, which the last complete dbupdate wrote.
func readStamp(dir string, now time.Time) (t time.Time, err error) {
	b, err := os.ReadFile(filepath.Join(dir, "updated"))
	if err != nil {
		return t, &classErr{"vulndb_missing", fmt.Errorf("vulnerability DB missing (run `berite dbupdate`): %w", err)}
	}
	t, err = time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	if err != nil {
		return t, &classErr{"vulndb_missing", fmt.Errorf("vulnerability DB stamp unreadable (run `berite dbupdate`): %w", err)}
	}
	if now.Sub(t) < -5*time.Minute { // a future stamp would keep an old DB "fresh" for as long as the skew lasts
		return t, &classErr{"vulndb_stale", fmt.Errorf("vulnerability DB stamp %s is in the future (run `berite dbupdate`)", t.Format(time.RFC3339))}
	}
	return t, nil
}

// ReportVulnDB records the vulnerability data's date and limit for the api, which can't read the folder. A date no scan
// would accept (missing, unreadable, in the future) is stored as not known.
func (s *Service) ReportVulnDB(ctx context.Context) error {
	var at *time.Time
	if t, err := readStamp(s.VulnDB, time.Now()); err == nil {
		at = &t
	}
	_, err := s.Pool.Exec(ctx, `INSERT INTO vulndb_state (id, data_at, max_age_seconds) VALUES (1, $1, $2)
		ON CONFLICT (id) DO UPDATE SET data_at = EXCLUDED.data_at, max_age_seconds = EXCLUDED.max_age_seconds`, at, int64(s.VulnDBMaxAge.Seconds()))
	return err
}

// checkStamp fails unless dir/updated is at most maxAge old.
func checkStamp(dir string, maxAge time.Duration, now time.Time) error {
	t, err := readStamp(dir, now)
	if err != nil {
		return err
	}
	if age := now.Sub(t); age > maxAge {
		return &classErr{"vulndb_stale", fmt.Errorf("vulnerability DB is %s old, BERITE_VULNDB_MAX_AGE is %s (run `berite dbupdate`)",
			age.Round(time.Minute), maxAge)}
	}
	return nil
}

// minRegoFiles is the fewest .rego files a checks bundle may have: bundle 2.x has ~580, so far fewer is damage.
const minRegoFiles = 200

// checkBundle verifies the checks bundle dbupdate unpacked under policy: its metadata.json names a digest, and
// content/ holds at least as many .rego files as dbupdate counted (RegoFiles). A bundle from an older dbupdate has no
// count and fails (a partial one would pass the minimum and turn its missing checks' findings fixed).
func checkBundle(policy string) error {
	var meta struct {
		Digest    string
		RegoFiles int
	}
	b, err := os.ReadFile(filepath.Join(policy, "metadata.json"))
	if err == nil {
		err = json.Unmarshal(b, &meta)
	}
	if err == nil && meta.Digest == "" {
		err = errors.New("metadata.json has no digest")
	}
	if err == nil && meta.RegoFiles == 0 {
		err = errors.New("metadata.json has no RegoFiles count (written by an older dbupdate)")
	}
	if err != nil {
		return fmt.Errorf("missing: %w", err)
	}
	n, err := regoFiles(filepath.Join(policy, "content"))
	if err != nil {
		return fmt.Errorf("missing: %w", err)
	}
	if want := max(meta.RegoFiles, minRegoFiles); n < want {
		return fmt.Errorf("incomplete: %d of %d check files", n, want)
	}
	return nil
}

// regoFiles counts the .rego files under dir (~600 files: a few ms per scan).
func regoFiles(dir string) (int, error) {
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && strings.HasSuffix(p, ".rego") {
			n++
		}
		return err
	})
	return n, err
}

// owner returns "uid:gid" of dir. Grype writes its DB dirs 0700, so the DB is read and written as its owner;
// root is refused because no scanner may run as root. On Kubernetes it is this process's own: a hostPath-backed claim
// stays root's (fsGroup isn't applied), and the chart runs dbupdate and the worker as the uid that owns what dbupdate
// writes.
func owner(dir string) (string, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if os.Getenv("BERITE_SANDBOX") == "kubernetes" {
		return fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), nil
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return "", fmt.Errorf("%s must be owned by a non-root user", dir)
	}
	return runAs(st), nil
}

// runAs is the sandbox "uid:gid" for a dir owned by st. docker-guard refuses gid 0, so it becomes 65534: the scanner
// keeps the owner's access, since the kernel checks only the owner bits when the uid matches.
func runAs(st *syscall.Stat_t) string {
	gid := st.Gid
	if gid == 0 {
		gid = 65534
	}
	return fmt.Sprintf("%d:%d", st.Uid, gid)
}

// UpdateVulnDB downloads the Grype DB and the OSV offline DBs into dir (BERITE_VULNDB_DIR). It is the only step
// that uses the network, and only to vulnDBHosts. The Grype archive is checksum-verified, then imported by the
// pinned Grype image (grypeImage, "" = the default) in a sandbox without network; each OSV zip is checked to be
// a readable zip. Run it daily (BERITE_VULNDB_MAX_AGE defaults to 48 h).
func UpdateVulnDB(ctx context.Context, d Sandbox, dir, grypeImage string) error {
	user, err := owner(dir)
	if err != nil {
		return err
	}
	hc := vulnDBClient()

	// Grype: latest.json names one archive + its sha256.
	var latest struct{ Path, Checksum string }
	err = getJSON(ctx, hc, grypeDBBase+"latest.json", nil, &latest)
	sum, ok := strings.CutPrefix(latest.Checksum, "sha256:")
	if err != nil || !ok || latest.Path == "" || latest.Path != filepath.Base(latest.Path) || strings.HasPrefix(latest.Path, ".") {
		return fmt.Errorf("grype latest.json: unexpected content (%v)", err)
	}
	tmp := filepath.Join(dir, "tmp")
	os.RemoveAll(tmp)
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := download(ctx, hc, grypeDBBase+url.PathEscape(latest.Path), filepath.Join(tmp, latest.Path), sum); err != nil {
		return err
	}
	next := filepath.Join(dir, "grype.new")
	os.RemoveAll(next)
	if err := os.Mkdir(next, 0o700); err != nil {
		return err
	}
	spec := docker.Spec{Image: cmp.Or(grypeImage, grype.image), Cmd: []string{"db", "import", "/in/" + latest.Path}, User: user,
		Env: grype.env, Mounts: []docker.Mount{
			{Type: "bind", Source: tmp, Target: "/in", ReadOnly: true},
			{Type: "bind", Source: next, Target: "/db"}, // the only writable bind mount any Berite container gets
			docker.Tmp,
		}}
	exit, stderr, err := d.Run(ctx, spec, func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err })
	if err == nil && exit != 0 {
		err = fmt.Errorf("grype db import exited %d: %s", exit, stderr)
	}
	if err != nil {
		return err
	}
	if err := swapIn(dir, "grype"); err != nil {
		return err
	}
	slog.Info("grype DB updated", "archive", latest.Path)

	for _, eco := range osvEcosystems {
		dst := filepath.Join(dir, "osv", "osv-scalibr", eco, "all.zip")
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := download(ctx, hc, osvDBBase+url.PathEscape(eco)+"/all.zip", dst, ""); err != nil {
			return fmt.Errorf("osv %s: %w", eco, err)
		}
	}
	slog.Info("osv DBs updated", "ecosystems", len(osvEcosystems))
	if err := updateChecks(ctx, hc, dir); err != nil {
		return err
	}
	slog.Info("trivy checks bundle updated")
	if err := updateDAST(ctx, hc, dir); err != nil {
		return err
	}
	slog.Info("DAST data updated", "nuclei_templates", nucleiTemplatesRelease, "zap_addon", zapAddon)
	if err := updateGoVulnDB(ctx, hc, dir); err != nil {
		return err
	}
	slog.Info("Go vuln DB updated")
	return writeStamp(dir)
}

func vulnDBClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || !slices.Contains(vulnDBHosts, r.URL.Hostname()) || len(via) > 5 {
			return fmt.Errorf("redirect to %s not allowed", r.URL.Host)
		}
		return nil
	}}
}

// The data of the check of Windows: one file of about 325 MB that unpacks to over 16 GB, most of it about other systems.
const (
	vulsDBRepo  = "vulsio/vuls-nightly-db"
	vulsDBTag   = "0" // the layout Vuls 0.43 reads
	vulsDBLayer = "application/vnd.vulsio.vuls.db.layer.v1+zstd"
	vulsDBSpace = 20 << 30
)

// UpdateVuls downloads Vuls' database and has the Vuls image (image, "" = the default) cut it down to what Windows needs,
// into dir/vuls, in a sandbox without network. Only for BERITE_VM_WINDOWS.
func UpdateVuls(ctx context.Context, d Sandbox, dir, image string) error {
	user, err := owner(dir)
	if err != nil {
		return err
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return err
	}
	if free := fs.Bavail * uint64(fs.Bsize); free < vulsDBSpace { // a full disk would stop the database too
		return fmt.Errorf("vuls DB: unpacking it needs 20 GiB of free space in %s for a few minutes, and there are %d GiB", dir, free>>30)
	}
	tmp := filepath.Join(dir, "tmp")
	os.RemoveAll(tmp)
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	digest, err := downloadLayer(ctx, vulnDBClient(), vulsDBRepo, vulsDBTag, vulsDBLayer, filepath.Join(tmp, "vuls.db.zst"))
	if err != nil {
		return fmt.Errorf("vuls DB %w", err)
	}
	// Grype's folder again, which its own import has left: the one folder docker-guard and the cluster's policy let an
	// import write.
	next := filepath.Join(dir, "grype.new")
	os.RemoveAll(next)
	defer os.RemoveAll(next) // the 16 GB of an import that failed
	if err := os.Mkdir(next, 0o700); err != nil {
		return err
	}
	exit, stderr, err := d.Run(ctx, docker.Spec{Image: cmp.Or(image, vuls.image), Cmd: []string{"import"}, User: user, Mounts: []docker.Mount{
		{Type: "bind", Source: tmp, Target: "/in", ReadOnly: true}, {Type: "bind", Source: next, Target: "/db"}, docker.Tmp}},
		func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err })
	if err == nil && exit != 0 {
		err = fmt.Errorf("vuls DB import exited %d: %s", exit, stderr)
	}
	if err != nil {
		return err
	}
	if err := writeStamp(next); err != nil {
		return err
	}
	if err := os.Rename(next, filepath.Join(dir, "vuls.new")); err != nil {
		return err
	}
	if err := swapIn(dir, "vuls"); err != nil {
		return err
	}
	slog.Info("vuls DB updated", "digest", digest)
	return nil
}

// writeStamp dates dir's data, for checkStamp.
func writeStamp(dir string) error {
	return writeFile(filepath.Join(dir, "updated"), func(w io.Writer) error {
		_, err := io.WriteString(w, time.Now().UTC().Format(time.RFC3339)+"\n")
		return err
	})
}

func do(hc *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", req.URL.Redacted(), resp.Status)
	}
	return resp, nil
}

// getJSON decodes a small JSON document (≤ 1 MiB) from src, sent with header h.
func getJSON(ctx context.Context, hc *http.Client, src string, h http.Header, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return err
	}
	if h != nil {
		req.Header = h
	}
	resp, err := do(hc, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// swapIn puts the freshly made dir/<name>.new in the place of dir/<name>, which may be missing. A scan starting between
// the two renames fails as vulndb_missing (not retried): rerun it.
func swapIn(dir, name string) error {
	cur := filepath.Join(dir, name)
	old := cur + ".old"
	os.RemoveAll(old)
	if err := os.Rename(cur, old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(cur+".new", cur); err != nil {
		return err
	}
	return os.RemoveAll(old)
}

// download streams src to dst (via a temp file + rename), verifying sha256 when sum is set and that a .zip opens.
func download(ctx context.Context, hc *http.Client, src, dst, sum string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return err
	}
	return downloadReq(hc, req, dst, sum)
}

func downloadReq(hc *http.Client, req *http.Request, dst, sum string) error {
	resp, err := do(hc, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return writeFile(dst, func(w io.Writer) error {
		h := sha256.New()
		if _, err := io.Copy(io.MultiWriter(w, h), resp.Body); err != nil {
			return err
		}
		if got := hex.EncodeToString(h.Sum(nil)); sum != "" && got != sum {
			return fmt.Errorf("%s: sha256 %s, want %s", req.URL.Redacted(), got, sum)
		}
		return nil
	})
}

// syncWriter writes to f and flushes it to disk every 4 MiB: the worker's memory limit counts its dirty page cache
// too, and a big write (an image export) outruns the kernel's writeback until the cgroup is OOM-killed. all flushes
// f's whole filesystem (syncFS) instead, for writes spread over many small files.
type syncWriter struct {
	f   *os.File
	n   int
	all bool
}

func (w *syncWriter) Write(b []byte) (int, error) {
	n, err := w.f.Write(b)
	if w.n += n; err == nil && w.n >= 4<<20 {
		if w.n = 0; w.all {
			syncFS(w.f)
		} else {
			err = w.f.Sync()
		}
	}
	return n, err
}

// sysSyncfs is syncfs(2)'s number from the kernel's syscall tables (the syscall package has none for amd64); 0 = none.
var sysSyncfs = map[string]uintptr{"amd64": 306, "arm64": 267}[runtime.GOARCH]

// syncFS writes back the dirty pages of f's filesystem only, not every process's on the host like sync(2), which it
// falls back to where syncfs(2) is missing or refused.
func syncFS(f *os.File) {
	if runtime.GOOS == "linux" && sysSyncfs != 0 {
		if _, _, e := syscall.Syscall(sysSyncfs, f.Fd(), 0, 0); e == 0 {
			return
		}
	}
	syscall.Sync()
}

// writeFile writes dst atomically: a temp file in the same dir, checked and renamed over dst only on success.
func writeFile(dst string, fill func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op after the rename
	err = fill(&syncWriter{f: f})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && strings.HasSuffix(dst, ".zip") {
		var z *zip.ReadCloser
		if z, err = zip.OpenReader(f.Name()); err == nil {
			z.Close()
		}
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), dst)
}
