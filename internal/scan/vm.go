package scan

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/web"
)

const (
	maxVMReport   = 4 << 20 // about 30,000 packages
	vmReadTimeout = 30 * time.Second
)

var vmName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// vmAsset is the asset of a VM's scans and findings.
func vmAsset(name string) string { return "vm://" + name }

// vmDistros are the os-release IDs Grype has data for. Any other would match nothing and look clean, so its report is refused.
var vmDistros = []string{"almalinux", "amzn", "azurelinux", "centos", "debian", "fedora", "mariner", "ol", "photon", "raspbian", "rhel", "rocky",
	"scientific", "sles", "ubuntu"}

// vmReport is what a VM said about itself, as scan.vm stores it.
type vmReport struct {
	OS            string `json:"os"`             // such as "debian 12"
	Kernel        string `json:"kernel"`         // the running one: uname -r
	Reboot        bool   `json:"reboot"`         // a newer kernel waits for a restart
	Packages      int    `json:"packages"`       // installed ones, the kernel's own counted once
	KernelPackage string `json:"kernel_package"` // the source package of the running kernel, "" = none of the installed ones

	Windows *vmWindows `json:"windows,omitempty"` // instead of a kernel's package: Kernel is 10.0.<build>.<revision>, Packages counts the updates

	comps []sbomComponent
}

// vmWindows is what the check of a Windows needs, as deploy/vuls reads it. An update counts as missing if it isn't in KBs
// or if the revision is too old for it, so both must be right.
type vmWindows struct {
	Build    int      `json:"build"`
	Revision int      `json:"revision"`
	Server   bool     `json:"server"`
	Arch     string   `json:"arch"`
	KBs      []string `json:"kbs"`
}

// windowsBuilds are the builds Vuls 0.43 knows and Microsoft still names new vulnerabilities for, by vmWindows.Server. Vuls
// takes a newer one for the last it knows, and for an older one the data ends: both would look clean, so their reports are
// refused. Look at it again with each Vuls update.
var windowsBuilds = map[bool][]int{
	true:  {14393, 17763, 20348, 26100},                             // Server 2016, 2019, 2022, 2025
	false: {14393, 17763, 19044, 19045, 22631, 26100, 26200, 28000}, // Windows 10 1607, 1809, 21H2, 22H2; 11 23H2 to 26H1
}

var (
	windowsArch = map[string]string{"AMD64": "x64", "ARM64": "ARM64"}
	windowsKB   = regexp.MustCompile(`^KB[0-9]{6,8}$`)
)

// vmError means the report can't be used; Error() is the message for the VM (a 400).
type vmError string

func (e vmError) Error() string { return "invalid report: " + string(e) }

// parseVM reads a report: lines of tab-separated fields, the first one saying what the line is.
//
//	os      <ID> <VERSION_ID>                                      of /etc/os-release
//	kernel  <uname -r>
//	reboot                                                         a newer kernel is installed than the running one
//	deb     <name> <status> <version> <arch> <source> <source version>
//	rpm     <name> <epoch> <version> <release> <arch> <source rpm> [<module>]
//	windows <name> <build> <revision> <installation type> <arch>   instead of os and kernel
//	kb      <installed update>
func parseVM(r io.Reader) (*vmReport, error) {
	v := &vmReport{}
	var id, release string
	var debs, rpms [][]string
	var kbs []string
	lines := bufio.NewScanner(r)
	for n := 1; lines.Scan(); n++ {
		line := lines.Text()
		if strings.ContainsFunc(line, func(c rune) bool { return c < ' ' && c != '\t' || c == utf8.RuneError }) {
			return nil, vmError(fmt.Sprintf("line %d is not plain text", n))
		}
		f := strings.Split(line, "\t")
		switch kind := f[0]; {
		case kind == "os" && len(f) == 3:
			id, release = f[1], f[2]
		case kind == "kernel" && len(f) == 2:
			v.Kernel = f[1]
		case kind == "reboot" && len(f) == 1:
			v.Reboot = true
		case kind == "deb" && len(f) == 7:
			if len(f[2]) > 1 && f[2][1] == 'i' { // else removed, with only its settings left
				debs = append(debs, f[1:])
			}
		case kind == "rpm" && (len(f) == 7 || len(f) == 8):
			if f[6] != "(none)" { // the keys rpm trusts
				rpms = append(rpms, f[1:])
			}
		case kind == "windows" && len(f) == 6:
			w := &vmWindows{Server: f[4] != "Client", Arch: windowsArch[f[5]]}
			var err1, err2 error
			w.Build, err1 = strconv.Atoi(f[2])
			w.Revision, err2 = strconv.Atoi(f[3])
			if f[1] == "" || err1 != nil || err2 != nil || w.Build < 1 || w.Revision < 0 || w.Arch == "" {
				return nil, vmError(fmt.Sprintf("line %d can't be read", n))
			}
			v.OS, v.Windows = cut(f[1], 200), w
		case kind == "kb" && len(f) == 2 && windowsKB.MatchString(f[1]):
			kbs = append(kbs, f[1])
		default:
			return nil, vmError(fmt.Sprintf("line %d can't be read", n))
		}
	}
	if err := lines.Err(); errors.Is(err, bufio.ErrTooLong) {
		return nil, vmError("a line is too long")
	} else if err != nil {
		return nil, err
	}
	if w := v.Windows; w != nil {
		if !slices.Contains(windowsBuilds[w.Server], w.Build) {
			return nil, vmError(fmt.Sprintf("there is no current vulnerability data for build %d of Windows", w.Build))
		}
		slices.Sort(kbs)
		w.KBs = append([]string{}, slices.Compact(kbs)...)
		v.Kernel, v.Packages = fmt.Sprintf("10.0.%d.%d", w.Build, w.Revision), len(w.KBs)
		v.comps = []sbomComponent{{typ: "operating-system", name: v.OS, version: v.Kernel}}
		return v, nil
	}
	switch {
	case id == "" || v.Kernel == "":
		return nil, vmError("the operating system or the kernel is missing")
	case !slices.Contains(vmDistros, id):
		return nil, vmError(fmt.Sprintf("there is no vulnerability data for %.64q", id))
	case release == "":
		return nil, vmError("the operating system gives no version, so it can't be checked")
	case len(debs)+len(rpms) == 0: // would mark every finding of the VM fixed
		return nil, vmError("it lists no packages")
	}
	v.OS = id + " " + release
	v.comps = append(v.comps, sbomComponent{typ: "operating-system", name: id, version: release})
	v.addDebs(debs, id, release)
	v.addRPMs(rpms, id, release)
	v.Packages = len(v.comps) - 1
	return v, nil
}

func (v *vmReport) add(typ, id, release, name, version string, q url.Values) {
	q.Set("distro", id+"-"+release)
	for k := range q {
		if q.Get(k) == "" {
			q.Del(k)
		}
	}
	v.comps = append(v.comps, sbomComponent{typ: "library", name: name, version: version,
		purl: "pkg:" + typ + "/" + id + "/" + url.PathEscape(name) + "@" + url.PathEscape(version) + "?" + q.Encode()})
}

// Of a kernel only the running one counts, as one package under its source's name: the others, its headers and its tools
// repeat its thousands of vulnerabilities, and a name with a version in it would make each update a new package.

// debKernel is the source package the security trackers know a signed kernel's source as: linux-signed-amd64 is linux,
// linux-signed-aws is linux-aws.
func debKernel(source string) string {
	s := strings.Replace(source, "linux-signed", "linux", 1)
	for _, arch := range []string{"-amd64", "-arm64", "-i386"} {
		s = strings.TrimSuffix(s, arch)
	}
	return s
}

func (v *vmReport) addDebs(debs [][]string, id, release string) {
	kernels := map[string]bool{"linux": true}
	for _, p := range debs {
		if strings.HasPrefix(p[0], "linux-image-") {
			kernels[debKernel(p[4])] = true
		}
	}
	for _, p := range debs {
		name, version, arch, source, sourceVersion := p[0], p[2], p[3], p[4], p[5]
		if src := debKernel(source); kernels[src] {
			if name == "linux-image-"+v.Kernel || name == "linux-image-unsigned-"+v.Kernel {
				v.KernelPackage = src
				v.add("deb", id, release, src, version, url.Values{"arch": {arch}})
			}
			continue
		}
		up := ""
		if source != name || sourceVersion != version {
			up = source + "@" + sourceVersion
		}
		v.add("deb", id, release, name, version, url.Values{"arch": {arch}, "upstream": {up}})
	}
}

func (v *vmReport) addRPMs(rpms [][]string, id, release string) {
	running, _, _ := strings.Cut(v.Kernel, "+") // +rt, +64k, +debug: variants of one kernel
	for _, p := range rpms {
		name, epoch, version, arch, source := p[0], p[1], p[2]+"-"+p[3], p[4], p[5]
		q := url.Values{"arch": {arch}, "upstream": {source}}
		if epoch != "0" && epoch != "(none)" {
			q.Set("epoch", epoch)
		}
		if len(p) == 7 && p[6] != "(none)" {
			q.Set("rpmmod", p[6])
		}
		src := source // without -<version>-<release>.src.rpm
		for range 2 {
			src = src[:max(strings.LastIndexByte(src, '-'), 0)]
		}
		if strings.HasPrefix(src, "kernel") && src != "kernel-srpm-macros" {
			// SUSE's kernel says 5.14.21-150500.55.19-default, its package 5.14.21-150500.55.19.1
			flavor := running[:max(strings.LastIndexByte(running, '-'), 0)]
			if v.KernelPackage == "" && (running == version+"."+arch || strings.Count(flavor, "-") == 1 && strings.HasPrefix(version, flavor+".")) {
				v.KernelPackage = src
				v.add("rpm", id, release, src, version, q)
			}
			continue
		}
		v.add("rpm", id, release, name, version, q)
	}
}

type vmRow struct {
	ID         int64           `json:"id"`
	Name       string          `json:"name"`
	CreatedAt  time.Time       `json:"created_at"`
	ReportedAt *time.Time      `json:"reported_at"` // null: no report yet
	Stale      bool            `json:"stale"`       // no report for two days: what Berite shows may be out of date
	ScanID     *int64          `json:"scan_id"`     // of its last report
	Status     *string         `json:"status"`      // that scan's
	Report     json.RawMessage `json:"report"`      // vmReport
	Findings   json.RawMessage `json:"findings"`    // open ones by severity, {"critical": n, …}; a severity without any is left out
}

// ListVMs handles GET /v1/vms: {"vms": [...], "windows": whether reports of Windows are taken}, by name.
func (s *Service) ListVMs(w http.ResponseWriter, r *http.Request) {
	rows, _ := s.Pool.Query(r.Context(), `SELECT v.id, v.name, v.created_at, v.reported_at, coalesce(v.reported_at, v.created_at) < now() - interval '48 hours', l.id, l.status, l.vm,
			(SELECT coalesce(jsonb_object_agg(severity, n), '{}') FROM (SELECT severity, count(*) AS n FROM finding WHERE asset = 'vm://' || v.name AND status = 'open' GROUP BY 1) f)
		FROM vm v LEFT JOIN LATERAL (SELECT id, status, vm FROM scan WHERE path = 'vm://' || v.name AND type = 'vm' AND status <> 'canceled' ORDER BY id DESC LIMIT 1) l ON true
		ORDER BY lower(v.name)`)
	vms, err := pgx.CollectRows(rows, pgx.RowToStructByPos[vmRow])
	if err != nil {
		slog.Error("list vms", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusOK, map[string]any{"vms": vms, "windows": s.VMWindows})
}

// CreateVM handles POST /v1/vms {"name"}. The answer is the only time the VM's token is shown.
func (s *Service) CreateVM(w http.ResponseWriter, r *http.Request) {
	if !web.IsJSON(r) { // same CORS reason as Create
		web.JSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
		return
	}
	var in struct{ Name string }
	if err := web.DecodeJSON(w, r, &in, 4<<10); err != nil {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": web.BadJSON(err)})
		return
	}
	if !vmName.MatchString(in.Name) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "name must be 1 to 63 letters, digits, dots, dashes or underscores, and start with a letter or digit"})
		return
	}
	token := auth.MakeToken()
	var id int64
	err := auth.Change(r.Context(), s.Pool, func(tx pgx.Tx) (auth.Line, error) {
		err := tx.QueryRow(r.Context(), `INSERT INTO vm (name, hash) VALUES ($1, $2) RETURNING id`, in.Name, auth.TokenHash(token)).Scan(&id)
		return auth.Line{Action: "vm.add", Thing: s.thing(vmAsset(in.Name))}, err
	})
	if pe, ok := errors.AsType[*pgconn.PgError](err); ok && pe.Code == "23505" {
		web.JSON(w, http.StatusConflict, map[string]string{"error": "there is a VM of this name"})
		return
	} else if err != nil {
		slog.Error("create vm", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusCreated, map[string]any{"id": id, "name": in.Name, "token": token})
}

// DeleteVM handles DELETE /v1/vms/{id}: its token stops working and its open findings are closed, as the server is gone.
func (s *Service) DeleteVM(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	ctx := r.Context()
	err = auth.Change(ctx, s.Pool, func(tx pgx.Tx) (l auth.Line, err error) {
		var name string
		if err := tx.QueryRow(ctx, `DELETE FROM vm WHERE id = $1 RETURNING name`, id).Scan(&name); err != nil {
			return l, err
		}
		if err := cancelVMScans(ctx, tx, vmAsset(name)); err != nil {
			return l, err
		}
		if _, err := tx.Exec(ctx, `UPDATE scan SET cancel_requested_at = now() WHERE path = $1 AND type = 'vm' AND status = 'running'`, vmAsset(name)); err != nil {
			return l, err
		}
		tag, err := tx.Exec(ctx, `UPDATE finding SET status = 'fixed', fixed_at = now() WHERE asset = $1 AND status = 'open'`, vmAsset(name))
		return auth.Line{Action: "vm.delete", Thing: s.thing(vmAsset(name)), Detail: map[string]any{"fixed": tag.RowsAffected()}}, err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	} else if err != nil {
		slog.Error("delete vm", "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// cancelVMScans ends the VM's waiting scans: a newer report, or none any more, replaces theirs.
func cancelVMScans(ctx context.Context, tx pgx.Tx, asset string) error {
	_, err := tx.Exec(ctx, `UPDATE scan SET status = 'canceled', error = 'canceled', finished_at = now() WHERE path = $1 AND type = 'vm' AND status = 'queued'`, asset)
	return err
}

var errVMWindows = errors.New("the check of Windows is off: an Admin sets BERITE_VM_WINDOWS=on")

var errVMSoon = errors.New("the last report is less than a minute old; try again later")

// ReportVM handles POST /v1/vms/report: a VM's report (parseVM), sent with the VM's own token.
func (s *Service) ReportVM(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	var vmID, scanID int64
	var name string
	err := s.Pool.QueryRow(ctx, `SELECT id, name FROM vm WHERE hash = $1`, auth.TokenHash(token)).Scan(&vmID, &name) // before the body is read
	if errors.Is(err, pgx.ErrNoRows) {
		web.JSON(w, http.StatusUnauthorized, map[string]string{"error": "this is not the token of a VM"})
		return
	}
	var v *vmReport
	if err == nil {
		http.NewResponseController(w).SetReadDeadline(time.Now().Add(vmReadTimeout)) // unsupported writers (tests) keep the server's
		v, err = parseVM(http.MaxBytesReader(w, r.Body, maxVMReport))
	}
	names := grype.name + "," + osv.name
	if err == nil && v.Windows != nil {
		if names = vuls.name; !s.VMWindows {
			err = errVMWindows
		}
	}
	if err == nil {
		err = auth.Change(ctx, s.Pool, func(tx pgx.Tx) (l auth.Line, err error) {
			// the row lock also puts two reports of one VM in order
			tag, err := tx.Exec(ctx, `UPDATE vm SET reported_at = now() WHERE id = $1 AND coalesce(reported_at < now() - interval '1 minute', true)`, vmID)
			if err != nil {
				return l, err
			} else if tag.RowsAffected() == 0 {
				return l, errVMSoon
			}
			if err := cancelVMScans(ctx, tx, vmAsset(name)); err != nil {
				return l, err
			}
			if err := tx.QueryRow(ctx, `INSERT INTO scan (path, scanner, type, vm) VALUES ($1, $2, 'vm', $3) RETURNING id`,
				vmAsset(name), names, v).Scan(&scanID); err != nil {
				return l, err
			}
			if _, err := tx.CopyFrom(ctx, pgx.Identifier{"import_component"}, []string{"scan_id", "type", "grp", "name", "version", "purl", "licenses"},
				pgx.CopyFromSlice(len(v.comps), func(i int) ([]any, error) {
					c := &v.comps[i]
					return []any{scanID, c.typ, "", c.name, c.version, orNull(c.purl), []string{}}, nil
				})); err != nil {
				return l, err
			}
			return auth.Line{Who: "VM " + name, Via: "VM", Action: "vm.report", Thing: s.thing(vmAsset(name)), Detail: map[string]any{"scan": scanID, "packages": v.Packages}},
				queue.Enqueue(ctx, tx, JobKind, map[string]int64{"scan_id": scanID})
		})
	}
	var bad vmError
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &bad):
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": bad.Error()})
	case errors.As(err, &tooBig):
		web.JSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "report over 4 MiB"})
	case errors.Is(err, os.ErrDeadlineExceeded):
		web.JSON(w, http.StatusRequestTimeout, map[string]string{"error": "the report took too long to arrive"})
	case errors.Is(err, errVMWindows):
		web.JSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, errVMSoon):
		w.Header().Set("Retry-After", "60")
		web.JSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
	case err != nil:
		slog.Error("vm report", "vm", vmID, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	default:
		web.JSON(w, http.StatusAccepted, map[string]any{"id": scanID, "status": "queued", "packages": v.Packages})
	}
}

const noKernelReason = "the running kernel is not one of the installed packages (built by hand, or a container that uses its host's), so it was not checked"

// runVM matches the packages a VM reported, offline, as runSBOM does for an SBOM. The report is the whole VM, so finish
// fixes what it no longer lists.
func (s *Service) runVM(ctx context.Context, scanID int64, asset string) error {
	var v vmReport
	if err := s.Pool.QueryRow(ctx, "SELECT vm FROM scan WHERE id = $1", scanID).Scan(&v); err != nil {
		return err
	}
	blob := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(scanID, 10))
	if err := os.MkdirAll(blob, 0o750); err != nil {
		return err
	}
	sbom := filepath.Join(blob, "sbom.cdx.json")
	if err := s.storeSBOM(ctx, scanID, 0, &sbomDoc{Product: strings.TrimPrefix(asset, vmAsset("")), Components: v.Packages}, sbom); err != nil {
		return err
	}
	steps(ctx).start(syft.title)
	if err := s.spdx(ctx, blob, ""); err != nil {
		return err
	}
	steps(ctx).end(syft.title)
	queueUpsert, flush := s.upserter(ctx, scanID, "", asset)
	check := s.checkPackages
	if v.Windows != nil {
		check = s.checkWindows
	}
	raw, gaps, osvGaps, eolGaps, err := check(ctx, asset, sbom, &v, queueUpsert)
	if err != nil {
		return err
	}
	if err := s.saving(ctx, scanID); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	vexGaps, err := s.scanVEX(ctx, scanID, asset, asset, nil)
	if err != nil {
		return err
	}
	if err := s.keepOSVOpen(ctx, scanID, asset, osvGaps); err != nil {
		return err
	}
	if err := s.writeSARIF(ctx, scanID, filepath.Join(blob, "findings.sarif"), eolGaps...); err != nil {
		return err
	}
	return s.finish(ctx, scanID, asset, raw, nil, slices.Concat(gaps, osvGaps, eolGaps, vexGaps))
}

// kernelText is how many characters a kernel's finding keeps of its text, mostly a whole commit message: an old kernel has
// over 12,000 of them, which alone come close to maxMatchHeld.
const kernelText = 300

// checkPackages queues the findings of a Linux VM's packages.
func (s *Service) checkPackages(ctx context.Context, asset, sbom string, v *vmReport, queueUpsert func(up) error) (raw int, gaps, osvGaps, eolGaps []coverageGap, err error) {
	if err := CheckVulnDB(s.VulnDB, s.VulnDBMaxAge, time.Now()); err != nil {
		return 0, nil, nil, nil, err
	}
	dbUser, err := owner(s.VulnDB)
	if err != nil {
		return 0, nil, nil, nil, &classErr{"vulndb_missing", err}
	}
	var m merger
	if osvGaps, eolGaps, err = s.match(ctx, sbom, dbUser, func(r report) error {
		if v.KernelPackage != "" && strings.Contains(r.purl, "/"+v.KernelPackage+"@") {
			r.title = cut(r.title, kernelText)
		}
		return m.add(r)
	}); err != nil {
		return 0, nil, nil, nil, err
	}
	if v.KernelPackage == "" {
		gaps = append(gaps, coverageGap{File: ".", Check: "vulnerabilities", Count: 1, Examples: []string{v.Kernel}, Reason: noKernelReason})
	}
	return m.raw, gaps, osvGaps, eolGaps, s.queueDeps(asset, m.findings(), func(u up) error {
		u.file = cmp.Or(u.file, ".") // a package has no file of its own here
		return queueUpsert(u)
	}, nil)
}

// vuls checks a Windows VM: Vuls and a program of Berite's that runs it (deploy/vuls). Opt-in (BERITE_VM_WINDOWS).
var vuls = scanner{
	name:    "vuls",
	title:   "Vuls",
	image:   "berite-vuls:0.43.0-b1",
	cmd:     []string{"scan"},
	kind:    "dependency",
	version: "0.43.0",
}

const windowsSettingNote = "No update fixes this: Microsoft names a setting or another step to take, and Berite can't see whether it was. " +
	"Once it is done, ignore this finding with a note."

// checkWindows queues the findings of a Windows VM. What an update fixes is one package, so all of it is one problem:
// installing the updates. What only a setting fixes is another.
func (s *Service) checkWindows(ctx context.Context, asset, sbom string, v *vmReport, queueUpsert func(up) error) (raw int, gaps, _, _ []coverageGap, err error) {
	db := filepath.Join(s.VulnDB, "vuls") // with a date of its own: dbupdate fetches it only for this check
	if err := checkStamp(db, s.VulnDBMaxAge, time.Now()); err != nil {
		return 0, nil, nil, nil, err
	}
	dbUser, err := owner(s.VulnDB)
	if err != nil {
		return 0, nil, nil, nil, &classErr{"vulndb_missing", err}
	}
	in := filepath.Join(filepath.Dir(sbom), "windows.json")
	defer os.Remove(in)
	if err := writeFile(in, func(w io.Writer) error { return json.NewEncoder(w).Encode(v.Windows) }); err != nil {
		return 0, nil, nil, nil, err
	}
	if err := os.Chmod(in, 0o644); err != nil {
		return 0, nil, nil, nil, err
	}
	var answer struct {
		Vulns []struct {
			ID, Title, Severity, URL string
			KBs                      []string
		}
	}
	spec := docker.Spec{User: dbUser, Mounts: []docker.Mount{{Type: "bind", Source: in, Target: "/in/report.json", ReadOnly: true},
		{Type: "bind", Source: db, Target: "/db", ReadOnly: true}, docker.Tmp}}
	steps(ctx).start(vuls.title)
	if err := s.sandboxed(ctx, &vuls, spec, func(r io.Reader) error { return json.NewDecoder(r).Decode(&answer) }); err != nil {
		return 0, nil, nil, nil, err
	}
	steps(ctx).end(vuls.title)
	if len(answer.Vulns) == 0 { // a Windows with every update still has a few that only a setting fixes; none would fix all findings
		return 0, nil, nil, nil, &classErr{"scanner_failed", fmt.Errorf("vuls found nothing at all for %s", v.Kernel)}
	}
	for _, f := range answer.Vulns {
		u := up{kind: "dependency", scanner: vuls.name, ruleID: f.ID, title: cmp.Or(clean(f.Title, 300), "Microsoft security advisory "+f.ID), file: ".",
			severity: f.Severity, sourceID: f.ID, fixedIn: f.KBs, aliases: []string{f.ID}, versions: []string{v.Kernel}, description: f.URL}
		pkg := "windows"
		if len(f.KBs) == 0 {
			pkg, u.description = "windows-settings", strings.TrimSpace(windowsSettingNote+"\n\n"+f.URL)
		}
		if _, ok := severityRank[f.Severity]; !ok { // Microsoft rated it by words only, or not at all
			u.severity = map[bool]string{true: "low", false: "medium"}[len(f.KBs) == 0]
		}
		u.purl = "pkg:generic/microsoft/" + pkg + "@" + v.Kernel
		u.key = s.fingerprint(key("dependency", asset, pkg, f.ID))
		if err := queueUpsert(u); err != nil {
			return 0, nil, nil, nil, err
		}
	}
	return len(answer.Vulns), nil, nil, nil, nil
}
