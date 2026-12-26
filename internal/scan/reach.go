package scan

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/jsonstream"
)

// Go reachability: govulncheck (official Go, BSD-3-Clause) in source mode on every Go module of the tree, in the
// sandbox, offline, against the Go vuln DB that `berite dbupdate` fetches (BERITE_VULNDB_DIR/govulndb, fresh as the
// rest: the same stamp). It must type-check the module, so the dependencies have to be on disk: vendored or none (std
// only). If it can't load a module, that module's Go findings stay reachable = null and the scan gets a
// "reachability" coverage gap: never a guess.
var govulncheck = scanner{
	name:  "govulncheck",
	title: "govulncheck",
	image: "berite-govulncheck:1.11.0",
	cmd:   []string{"-db", "file:///db", "-format", "json"}, // + -C /src/<module dir> ./...
	env: []string{"HOME=/tmp", "TMPDIR=/tmp", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOTELEMETRY=off",
		"GOFLAGS=-buildvcs=false", "GOCACHE=/tmp/gocache", "GOPATH=/tmp/gopath", "GOENV=off", "GOWORK=off"},
	version: "1.11.0",
}

// goModCacheDir is where gosec, govulncheck and Syft see BERITE_GO_MODCACHE, read-only.
const goModCacheDir = "/gomodcache"

// The fix of a gap a Go module cache would close: turn the cache on, or fill it on the host.
const (
	goFixSetCache = "Set BERITE_GO_MODCACHE (worker and docker-guard) to a Go module cache that holds this module's dependencies, for example the path `go env GOMODCACHE` prints, then scan again"
	goFixDownload = "Run `go mod download` in this module on the host whose module cache BERITE_GO_MODCACHE points at, then scan again"
	// a license gap of Go modules while the cache is on: Syft found no license file for them in it
	goLicenseMissingReason = "these Go modules are not in the Go module cache (or it holds no license file for them), so their licenses were not checked and their earlier license findings stay open"
)

func (s *Service) goFix() string {
	if s.GoModCache == "" {
		return goFixSetCache
	}
	return goFixDownload
}

// goModCache mounts BERITE_GO_MODCACHE read-only into spec and points the tool of sc at it (sc as is when unset).
// The go command keeps GOPROXY=off and its default -mod: it reads the cache, downloads nothing, and a module with a
// vendor dir still loads from there (-mod=mod would ignore vendor/ and turn it into a gap).
func (s *Service) goModCache(sc scanner, spec *docker.Spec) *scanner {
	if s.GoModCache == "" {
		return &sc
	}
	spec.Mounts = append(spec.Mounts, docker.Mount{Type: "bind", Source: s.GoModCache, Target: goModCacheDir, ReadOnly: true})
	add := []string{"GOMODCACHE=" + goModCacheDir}
	if sc.name == syft.name {
		add = []string{"SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true", "SYFT_GOLANG_LOCAL_MOD_CACHE_DIR=" + goModCacheDir}
	}
	sc.env = append(slices.Clip(sc.env), add...)
	return &sc
}

const (
	maxGoModules       = 20 // govulncheck runs per scan; the rest are one gap
	reachGapReason     = "govulncheck could not load this Go module offline (its dependencies are not vendored, or it needs a newer Go), so whether its vulnerable code is called is unknown"
	reachOverCapReason = "govulncheck's %s, so whether this module's vulnerable code is called is unknown"
	reachDBGapReason   = "The Go vulnerability DB is missing, empty or out of date (run `berite dbupdate`), so reachability was not checked"
	reachCapGapReason  = "More Go modules than Berite checks per scan (20): reachability was not checked for these"
	// A usable Go vuln DB: index/modules.json lists at least this many modules (~1,400 in 2026), and
	// index/db.json's modified is at most goVulnDBMaxAge old. dbupdate's stamp already says the copy was fetched
	// recently; this says upstream itself was not stuck or truncated. vuln.go.dev changes several times a week.
	minGoVulnModules = 1000
	goVulnDBMaxAge   = 30 * 24 * time.Hour
)

// maxGovulncheckBytes caps its JSON stream (the DB entries of every required module); over it, that module is a
// reachability gap. A var for the test.
var maxGovulncheckBytes int64 = 32 << 20 // 32, not 64: the worker has 64 MiB

// checkGoVulnDB fails, naming the problem, unless db is a non-empty Go vuln DB modified within goVulnDBMaxAge.
func checkGoVulnDB(db string, now time.Time) error {
	var meta struct{ Modified time.Time }
	ix, err := os.Open(filepath.Join(db, "index", "db.json"))
	if err == nil {
		defer ix.Close()
		var b []byte // upstream: one ~40-byte {"modified": …} object, and the worker has 64 MiB
		if b, err = io.ReadAll(io.LimitReader(ix, 64<<10+1)); err == nil && len(b) > 64<<10 {
			err = errors.New("over 64 KiB")
		} else if err == nil {
			err = json.Unmarshal(b, &meta)
		}
	}
	if err != nil {
		return errors.New("no readable Go vuln DB index (index/db.json)")
	}
	if age := now.Sub(meta.Modified); age > goVulnDBMaxAge || age < -24*time.Hour {
		return fmt.Errorf("Go vuln DB last modified %s", meta.Modified.UTC().Format(time.DateOnly))
	}
	f, err := os.Open(filepath.Join(db, "index", "modules.json"))
	if err != nil {
		return errors.New("no Go vuln DB module index (index/modules.json)")
	}
	defer f.Close()
	n, dec := 0, json.NewDecoder(io.LimitReader(f, maxGoVulnDB))
	err = jsonstream.Array(dec, func() error { n++; return jsonstream.Skip(dec) })
	if err != nil || n < minGoVulnModules {
		return fmt.Errorf("Go vuln DB lists %d modules, want at least %d", n, minGoVulnModules)
	}
	return nil
}

// goModules lists the dirs (relative, "." = root) that hold a go.mod, outside vendor, testdata, node_modules and .git.
func goModules(root *os.Root) []string {
	var dirs []string
	walkRoot(root, ".", func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
		case d.IsDir() && slices.Contains([]string{".git", "node_modules", "vendor", "testdata"}, d.Name()):
			return fs.SkipDir
		case d.Name() == "go.mod" && d.Type().IsRegular():
			dirs = append(dirs, path.Dir(p))
		}
		return nil
	})
	return dirs
}

// reachability runs govulncheck on each Go module of dir and returns the per-finding verdict (nil = unknown) and the
// gaps for modules it could not check. A govulncheck failure never fails the scan.
func (s *Service) reachability(ctx context.Context, dir string, droot *os.Root, user string, checkDir func() error) (func(depFinding) *bool, []coverageGap, error) {
	mods := goModules(droot)
	if len(mods) == 0 {
		steps(ctx).skip(govulncheck.title)
		return nil, nil, nil
	}
	steps(ctx).start(govulncheck.title) // one check, however many modules
	var gaps []coverageGap
	gap := func(file, example, reason string, n int) { // file: a module's go.mod, or . for every module
		gaps = append(gaps, coverageGap{File: file, Check: "reachability", Ecosystem: "Go", Count: n, Examples: []string{example}, Reason: reason})
	}
	db := filepath.Join(s.VulnDB, "govulndb")
	if err := checkGoVulnDB(db, time.Now()); err != nil { // an empty or stale DB is a gap, not silent nulls
		gap(".", err.Error(), reachDBGapReason, len(mods))
		steps(ctx).end(govulncheck.title)
		return nil, gaps, nil
	}
	if len(mods) > maxGoModules {
		gap(".", mods[maxGoModules], reachCapGapReason, len(mods)-maxGoModules)
		mods = mods[:maxGoModules]
	}
	byMod := map[string]map[string]bool{} // module dir → module path \0 vuln id/alias → reachable
	for _, m := range mods {
		gv := govulncheck
		gv.cmd = append(slices.Clip(govulncheck.cmd), "-C", path.Join("/src", m), "./...")
		spec := docker.Spec{User: user, Mounts: []docker.Mount{{Type: "bind", Source: dir, Target: "/src", ReadOnly: true},
			{Type: "bind", Source: db, Target: "/db", ReadOnly: true}, docker.Tmp}}
		var res map[string]bool
		sc := s.goModCache(gv, &spec)
		err := s.sandboxed(ctx, sc, spec, func(r io.Reader) error {
			if err := checkDir(); err != nil {
				return err
			}
			return capRead(r, maxGovulncheckBytes, 0, func(r io.Reader) (err error) { // base 0: one message
				res, err = parseGovulncheck(r)
				return err
			})
		})
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if ce := (*classErr)(nil); errors.As(err, &ce) && ce.class == "path_rejected" {
			return nil, nil, err
		}
		if oc := (*overCap)(nil); errors.As(err, &oc) { // a cut stream could end on a whole object and pass as complete
			gap(path.Join(m, "go.mod"), oc.what, fmt.Sprintf(reachOverCapReason, oc.what), 1)
			continue
		}
		if err != nil {
			gap(path.Join(m, "go.mod"), reachExample(err.Error()), reachGapReason, 1)
			gaps[len(gaps)-1].Fix = s.goFix()
			continue
		}
		byMod[m] = res
	}
	steps(ctx).end(govulncheck.title)
	return func(f depFinding) *bool { return verdict(byMod, f) }, gaps, nil
}

// verdict merges govulncheck's verdicts over every go.mod a (merged) finding came from: true if
// any module calls the vulnerable code, else nil if any module has no verdict, else false. A false never hides a true.
func verdict(byMod map[string]map[string]bool, f depFinding) *bool {
	mod := goModule(f.purl)
	if mod == "" || len(f.files) == 0 {
		return nil
	}
	unknown := false
	for _, file := range f.files {
		v, ok := false, false
		if res, checked := byMod[path.Dir(file)]; checked && path.Base(file) == "go.mod" {
			for _, id := range f.ids {
				if v, ok = res[mod+"\x00"+id]; ok {
					break
				}
			}
		}
		if ok && v {
			return &v
		}
		unknown = unknown || !ok // not checked, or govulncheck doesn't count this version as affected: no verdict
	}
	if unknown {
		return nil
	}
	no := false
	return &no
}

// goErrLine is a Go compiler/loader error line: file.go:line[:col]: message.
var goErrLine = regexp.MustCompile(`^\S+\.go:\d+(:\d+)?: `)

// reachExample is the gap example for a module govulncheck could not load. The error holds only the tail of
// stderr, so its first line can start mid-word: the example is the first Go error line after it, else the first whole
// line, with paths relative to the scanned dir instead of the sandbox's /src, cut at a word.
func reachExample(msg string) string {
	if _, after, ok := strings.Cut(msg, "loading packages:"); ok { // govulncheck's own reason, not the wrapper's
		msg = after
	}
	var lines []string
	for l := range strings.SplitSeq(strings.ReplaceAll(scrub(msg), "/src/", ""), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		return "govulncheck failed"
	}
	ex := lines[min(1, len(lines)-1)]
	for _, l := range lines[1:] {
		if goErrLine.MatchString(l) {
			ex = l
			break
		}
	}
	if r := []rune(ex); len(r) > maxTitle {
		ex = string(r[:maxTitle-1])
		if i := strings.LastIndexByte(ex, ' '); i > maxTitle/2 {
			ex = ex[:i]
		}
		ex += "…"
	}
	return ex
}

// goModule is the module path of a pkg:golang purl ("stdlib" for the standard library), "" for any other purl.
func goModule(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:golang/")
	if !ok {
		return ""
	}
	rest, _, _ = strings.Cut(rest, "@")
	rest, _, _ = strings.Cut(rest, "?")
	m, err := url.PathUnescape(rest)
	if err != nil {
		return ""
	}
	return m
}

// parseGovulncheck reads govulncheck's -format json stream. Each "finding" names a Go vuln (GO-…) at module, package
// or symbol level (trace[0].function set = a vulnerable function is reachable from the module's code); the "osv"
// entries give each GO id's CVE/GHSA aliases. Result: module path \0 id → true if any finding of that vuln on that
// module is at symbol level, false if only module/package level (required or imported, but not called). Every alias
// of the GO id maps to the same verdict.
func parseGovulncheck(r io.Reader) (map[string]bool, error) {
	dec := json.NewDecoder(r)
	aliases := map[string][]string{}
	verdict := map[[2]string]bool{} // module, GO id
	for {
		var m struct {
			OSV *struct {
				ID      string   `json:"id"`
				Aliases []string `json:"aliases"`
			} `json:"osv"`
			Finding *struct {
				OSV   string `json:"osv"`
				Trace []struct {
					Module   string  `json:"module"`
					Function *string `json:"function"`
				} `json:"trace"`
			} `json:"finding"`
		}
		if err := dec.Decode(&m); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		if m.OSV != nil {
			aliases[m.OSV.ID] = m.OSV.Aliases
		}
		if f := m.Finding; f != nil && len(f.Trace) > 0 {
			k := [2]string{f.Trace[0].Module, f.OSV}
			sym := f.Trace[0].Function != nil && *f.Trace[0].Function != ""
			verdict[k] = verdict[k] || sym
		}
	}
	out := map[string]bool{}
	for k, v := range verdict {
		for _, id := range append([]string{k[1]}, aliases[k[1]]...) {
			out[k[0]+"\x00"+id] = out[k[0]+"\x00"+id] || v
		}
	}
	return out, nil
}

// goVulnDB is the Go vuln DB as one zip (the v1 layout govulncheck reads with -db file://: index/*.json, ID/GO-*.json).
const (
	goVulnDB      = "https://vuln.go.dev/vulndb.zip"
	maxGoVulnDB   = 512 << 20 // unpacked bytes (~40 MB in 2026)
	goVulnDBEntry = `^(index/[a-z]+|ID/GO-[0-9]{4}-[0-9]{4,6})\.json$`
)

var goVulnDBName = regexp.MustCompile(goVulnDBEntry)

// updateGoVulnDB downloads the Go vuln DB zip and unpacks it world-readable into dir/govulndb (via govulndb.new and a
// swap, like the Trivy bundle): govulncheck runs as the scanned dir's owner. Only index/ and ID/GO-… JSON entries are
// accepted, written through os.Root, so a hostile zip can't write elsewhere or blow up the disk.
func updateGoVulnDB(ctx context.Context, hc *http.Client, dir string) error {
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	archive := filepath.Join(tmp, "govulndb.zip")
	if err := download(ctx, hc, goVulnDB, archive, ""); err != nil {
		return fmt.Errorf("go vuln DB: %w", err)
	}
	next, cur, old := filepath.Join(dir, "govulndb.new"), filepath.Join(dir, "govulndb"), filepath.Join(dir, "govulndb.old")
	os.RemoveAll(next)
	if err := os.Mkdir(next, 0o755); err != nil {
		return err
	}
	if err := unzipGoVulnDB(archive, next); err != nil {
		return fmt.Errorf("go vuln DB: %w", err)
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

func unzipGoVulnDB(archive, dst string) error {
	z, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer z.Close()
	root, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer root.Close()
	var total int64
	for _, f := range z.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if !goVulnDBName.MatchString(f.Name) {
			return fmt.Errorf("unexpected entry %q", f.Name)
		}
		if err := root.MkdirAll(path.Dir(f.Name), 0o755); err != nil {
			return err
		}
		n, err := copyEntry(root, f, maxGoVulnDB-total)
		if total += n; err != nil {
			return err
		}
	}
	if _, err := root.Stat("index/db.json"); err != nil {
		return fmt.Errorf("no index/db.json: %w", err)
	}
	return nil
}

// copyEntry writes one zip entry into root, at most left bytes.
func copyEntry(root *os.Root, f *zip.File, left int64) (int64, error) {
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	w, err := root.OpenFile(f.Name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(w, io.LimitReader(rc, left+1))
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > left {
		err = fmt.Errorf("unpacked over %d bytes", maxGoVulnDB)
	}
	return n, err
}
