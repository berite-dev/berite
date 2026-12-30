package scan

import (
	tarpkg "archive/tar"
	"bufio"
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
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/jsonstream"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/sarif"
	"github.com/berite-dev/berite/internal/web"
)

// Container images: an image already in the host's Docker is exported (docker save, read-only API call), and the
// tarball goes through Syft → Grype + OSV-Scanner in the sandbox like a dir's SBOM, Gitleaks on every layer and the
// image config, Trivy on the image config and its crypto inventory. An image from a registry comes as such a tarball
// too (registry.go).
const imageScanners = "gitleaks,betterleaks,syft,grype,osv-scanner,trivy,trivy-crypto"

// imageConfig is the file and finding location of the image config (ENV, labels, history) in an image scan.
const imageConfig = "image config"

// Defaults of BERITE_IMAGE_MAX_BYTES / BERITE_IMAGE_MAX_FILES (0 on the Service = these): the cap on the export and on
// what Syft would unpack from its layers (the export holds compressed layers, so it alone is no cap).
const maxImageBytes, maxImageFiles = 8 << 30, 500000

// imageRef is a Docker image reference: [registry[:port]/]name[/name…][:tag][@sha256:digest] (lowercase path, the
// distribution grammar), or an image ID sha256:<64 hex>. Nothing else reaches the Docker API URL.
var imageRef = regexp.MustCompile(`^(?:(?:[a-zA-Z0-9-]+\.)*[a-zA-Z0-9-]+(?::[0-9]{1,5})?/)?[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*` +
	`(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*(?::[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$|^sha256:[0-9a-f]{64}$`)

// normImage validates ref and adds the implied :latest to an untagged name, so "alpine" and "alpine:latest" are one
// asset. shortcut: "docker.io/library/alpine" stays its own asset; normalise the registry part if users mix forms.
func normImage(ref string) (string, bool) {
	ref = strings.TrimSpace(ref)
	if len(ref) > 255 || !imageRef.MatchString(ref) {
		return "", false
	}
	last := ref[strings.LastIndex(ref, "/")+1:]
	if !strings.HasPrefix(ref, "sha256:") && !strings.Contains(last, ":") && !strings.Contains(last, "@") {
		ref += ":latest"
	}
	return ref, true
}

// createImage is POST /v1/scans {"image": ref}: 400 for a bad or unknown ref (looked up in the host's Docker, read-only
// inspect), 503 if the api can't reach Docker.
func (s *Service) createImage(w http.ResponseWriter, r *http.Request, raw string, other bool) {
	if other {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "give either path, target, image or repo_id (+ ref)"})
		return
	}
	if name := strings.TrimSpace(raw); slices.Contains(s.Registry.images(), name) { // before a local image of that name
		s.createLine(w, r, name)
		return
	}
	ref, ok := normImage(raw)
	if !ok {
		msg := "image must be an image reference (name[:tag][@sha256:…]) or an image ID (sha256:…)"
		if s.Registry.URL != "" {
			msg += ", or a line of BERITE_SCAN_REGISTRY_IMAGES (written " + s.Registry.name + "/<line>)"
		}
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": msg})
		return
	}
	if s.NoImages {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": errNoImages.Error()})
		return
	}
	var err error = errors.New("no Docker client")
	if s.Docker != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		_, err = s.Docker.ImageID(ctx, ref)
		cancel()
	}
	if errors.Is(err, docker.ErrNoImage) {
		msg := "no such image in this host's Docker; Berite scans local images only (docker pull it first)"
		if s.Registry.URL != "" {
			msg = "no such image in this host's Docker (docker pull it first), and no line of BERITE_SCAN_REGISTRY_IMAGES (written " + s.Registry.name + "/<line>)"
		}
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": msg})
		return
	}
	if err != nil {
		slog.Error("image lookup", "err", err)
		web.JSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the api cannot reach Docker to look up the image (BERITE_DOCKER_SOCKET)"})
		return
	}
	id, err := s.started(r.Context(), ref, "", func(tx pgx.Tx) (int64, error) {
		return s.enqueue(r.Context(), tx, ref, imageScanners, false, nil, nil, nil, nil, &ref, nil, "")
	})
	if err != nil {
		slog.Error("create image scan", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	w.Header().Set("Location", "/v1/scans/"+strconv.FormatInt(id, 10))
	web.JSON(w, http.StatusAccepted, map[string]any{"id": id, "status": "queued"})
}

// errNoImages: on Kubernetes there is no host Docker to export an image from (v1).
var errNoImages = errors.New("image scans are not available with BERITE_SANDBOX=kubernetes: Berite on Kubernetes has no host Docker to read images from")

// runImage scans the local image ref: exported by its ID (the digest stored on the scan, so the tarball is the image
// that was recorded), SBOM by Syft from the tarball, matched by Grype + OSV-Scanner. Asset = ref, so a rescan of a
// rebuilt image fixes and reopens like any asset. Secrets (Gitleaks), image config checks and the crypto inventory
// (Trivy) run on the tarball too; the crypto assets are appended to the CycloneDX export. No licence or code checks
// on images yet. file: the image as a tarball already here (registry.go), moved instead of exported; "" = ref is local.
func (s *Service) runImage(ctx context.Context, scanID int64, ref, file string) error {
	if s.NoImages { // a scan queued before the switch, or a rescan of an image asset
		return &classErr{"sandbox_error", fmt.Errorf("%w: %w", queue.ErrNoRetry, errNoImages)}
	}
	if err := CheckVulnDB(s.VulnDB, s.VulnDBMaxAge, time.Now()); err != nil {
		return err
	}
	dbUser, err := owner(s.VulnDB)
	if err != nil {
		return &classErr{"vulndb_missing", err}
	}
	step := imageDownload
	export := func(tar string, _ int64) error { return os.Rename(file, tar) }
	if file == "" {
		id, err := s.Docker.ImageID(ctx, ref)
		if errors.Is(err, docker.ErrNoImage) {
			return &classErr{"image_missing", fmt.Errorf("image %s: %w", ref, err)}
		} else if err != nil {
			return &classErr{"sandbox_error", err}
		}
		if _, err := s.Pool.Exec(ctx, "UPDATE scan SET image_digest = $2 WHERE id = $1", scanID, id); err != nil {
			return err
		}
		step = imageExport
		export = func(tar string, maxBytes int64) error {
			return writeFile(tar, func(w io.Writer) error { return s.Docker.ExportImage(ctx, id, w, maxBytes) })
		}
	}
	blob := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(scanID, 10))
	tar, tmp := filepath.Join(blob, "image.tar"), filepath.Join(blob, "tmp")
	if err := os.MkdirAll(blob, 0o750); err != nil { // the api reads the SBOMs through the group, like every scan dir
		return err
	}
	defer os.Remove(blob) // runs last: removes the dir only if a failure left it empty
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	defer os.Remove(tar)
	maxBytes, maxFiles := cmp.Or(s.ImageMaxBytes, maxImageBytes), cmp.Or(s.ImageMaxFiles, maxImageFiles)
	steps(ctx).start(step)
	if err := export(tar, maxBytes); err != nil {
		if strings.Contains(err.Error(), "image export over") {
			return &classErr{"image_too_large", err}
		}
		return &classErr{"sandbox_error", fmt.Errorf("export %s: %w", ref, err)}
	}
	if err := imageSize(tar, maxBytes, maxFiles); err != nil { // before Syft writes a single layer to disk
		return err
	}
	steps(ctx).end(step)
	// Syft runs as the worker (it owns the tarball, 0600) and unpacks the layers into tmp on disk: a tmpfs /tmp would
	// count against the sandbox's 1 GiB. A root worker runs it as nobody instead (never root).
	user := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	if os.Getuid() == 0 {
		user = "65534:65534"
		if err := os.Chmod(tar, 0o644); err != nil {
			return err
		}
		if err := os.Chown(tmp, 65534, 65534); err != nil {
			return err
		}
	}
	sbom := filepath.Join(blob, "sbom.cdx.json")
	sy := syft
	sy.cmd = []string{"scan", "docker-archive:/in/image.tar", "-o", "cyclonedx-json", "-q", "--source-name=" + ref}
	spec := docker.Spec{User: user, Mounts: []docker.Mount{{Type: "bind", Source: tar, Target: "/in/image.tar", ReadOnly: true},
		{Type: "bind", Source: tmp, Target: "/tmp"}}}
	steps(ctx).start(sy.title)
	if err := writeFile(sbom, func(w io.Writer) error {
		return s.sandboxed(ctx, &sy, spec, func(r io.Reader) error {
			fix := &stdlibFix{w: w}
			if n, err := io.Copy(fix, io.LimitReader(r, maxSBOM+1)); err != nil || n > maxSBOM {
				return &classErr{"scanner_failed", fmt.Errorf("syft: SBOM over %d bytes or unreadable: %v", maxSBOM, err)}
			}
			return fix.flush()
		})
	}); err != nil {
		return err
	}
	if err := os.Chmod(sbom, 0o644); err != nil {
		return err
	}
	if err := s.spdx(ctx, blob, ""); err != nil {
		return err
	}
	steps(ctx).end(sy.title)
	os.RemoveAll(tmp) // Syft's copy of the layers: the secrets step unpacks its own
	queueUpsert, flush := s.upserter(ctx, scanID, "", ref)
	n, imgGaps, cr, err := s.imageChecks(ctx, ref, blob, tar, user, maxBytes, queueUpsert)
	if err != nil {
		return err
	}
	os.Remove(tar)
	raw, osvGaps, eolGaps, err := s.matchDeps(ctx, sbom, dbUser, ref, queueUpsert, nil)
	if err != nil {
		return err
	}
	raw += n
	if err := mergeCrypto(sbom, cr.comps); err != nil { // after the match and the SPDX export: those read Syft's SBOM only
		return err
	}
	if err := s.saving(ctx, scanID); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	if _, err := s.Pool.Exec(ctx, "UPDATE scan SET crypto = $2 WHERE id = $1", scanID, cr.inv); err != nil {
		return err
	}
	vexGaps, err := s.scanVEX(ctx, scanID, ref, ref, nil) // uploads only: an image has no repo files
	if err != nil {
		return err
	}
	if err := s.keepOSVOpen(ctx, scanID, ref, osvGaps); err != nil {
		return err
	}
	blind := map[string][]string{}
	for _, g := range imgGaps {
		switch g.Check {
		case "iac":
			blind[trivy.name] = []string{imageConfig}
		case "secrets":
			blind[g.Scanner] = []string{"."}
		}
	}
	if len(cr.open) > 0 { // the crypto gaps' paths
		blind[trivyCrypto.name] = cr.open
	}
	if err := s.keepOpen(ctx, scanID, ref, blind); err != nil {
		return err
	}
	if err := s.writeSARIF(ctx, scanID, filepath.Join(blob, "findings.sarif"), eolGaps...); err != nil {
		return err
	}
	return s.finish(ctx, scanID, ref, raw, nil, slices.Concat(osvGaps, eolGaps, imgGaps, vexGaps))
}

// imageChecks runs the secret, image config and crypto checks on the exported image tarball tar and queues their
// findings on asset. Gitleaks reads each layer on its own (unpackLayers), so a secret a later layer deletes is still
// found; Trivy reads only the image config (the layers' files are Gitleaks'), offline on the checks bundle, and the
// crypto assets (cryptoRun). user runs them, like Syft. raw counts their reports. gaps: Gitleaks ran out of memory
// (check secrets), or Trivy could not fully check the image config (check iac) or the crypto assets (check crypto), so
// those findings stay open. A private key is reported once: by the crypto rules where Trivy read it, else by Gitleaks
// (a key file without a .pem/.key name, a file a later layer deleted or overwrote, a key type Trivy skips).
func (s *Service) imageChecks(ctx context.Context, asset, blob, tar, user string, maxBytes int64, queueUpsert func(up) error) (raw int, gaps []coverageGap, cr cryptoResult, err error) {
	dir := filepath.Join(blob, "layers")
	defer os.RemoveAll(dir)
	labels, err := unpackLayers(tar, dir, maxBytes, os.Getuid() == 0)
	if err != nil {
		return 0, nil, cr, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, nil, cr, err
	}
	defer root.Close()
	// The crypto run comes first, so Gitleaks' private keys are queued as they come instead of held for it.
	files, more := cryptoFiles(dir)
	if cr, err = s.cryptoRun(ctx, asset, tar, user, labels, files, more); err != nil {
		return 0, nil, cr, err
	}
	for _, u := range cr.ups {
		if err := queueUpsert(u); err != nil {
			return 0, nil, cr, err
		}
	}
	spec := docker.Spec{User: user, Mounts: []docker.Mount{{Type: "bind", Source: dir, Target: "/src", ReadOnly: true}}}
	if gaps, err = s.runSecrets(ctx, blob, spec, root, nil, func(sc *scanner, res *sarif.Result) error {
		raw++
		if u := s.imageSecret(sc, asset, root, labels, res); u.ruleID != "private-key" || !cr.keyFiles[u.file+"\n"+u.resource] {
			return queueUpsert(u)
		}
		return nil
	}); err != nil {
		return 0, nil, cr, err
	}
	f, err := root.Open(imageConfig)
	if err != nil {
		return 0, nil, cr, err
	}
	// Trivy rebuilds a Dockerfile from these lines and honours the image author's inline ignore comments in it.
	g := ignoreGap(imageConfig, imageHistory(f))
	f.Close()
	if g.Count > 0 {
		gaps = append(gaps, g)
	}
	os.RemoveAll(dir) // one unpacked copy of the image on disk at a time

	tv := trivy
	tv.cmd = []string{"image", "--input", "/in/image.tar", "--scanners", "", "--image-config-scanners", "misconfig",
		"--skip-check-update", "--skip-version-check", "--skip-db-update", "--offline-scan", "--disable-telemetry",
		"--cache-dir", "/cache", "--cache-backend", "memory", "--format", "json", "--exit-code", "0"}
	parseErr := false
	tv.done = func(stderr string) error { // Trivy only logs a history it can't rebuild (not with --quiet) and reports 0 checks
		// a history of comments only (debian:13) has nothing to check; the quote can't come from the image (escaped)
		parseErr = strings.Contains(stderr, "Failed to parse file") && !strings.Contains(stderr, `err="dockerfile parse error: file with no instructions"`)
		return nil
	}
	spec = docker.Spec{User: user, Mounts: []docker.Mount{{Type: "bind", Source: tar, Target: "/in/image.tar", ReadOnly: true},
		{Type: "bind", Source: filepath.Join(s.VulnDB, "trivy"), Target: "/cache", ReadOnly: true}, docker.Tmp}}
	var ups []up
	n, checks := 0, 0
	steps(ctx).start(tv.title)
	if err := s.sandboxed(ctx, &tv, spec, func(r io.Reader) error {
		var err error
		ups, n, checks, err = s.imageIaC(r, asset)
		return err
	}); err != nil {
		return 0, nil, cr, err
	}
	if parseErr {
		gaps = append(gaps, coverageGap{File: imageConfig, Check: "iac", Examples: []string{}, Reason: trivyParseReason})
	} else if checks == 0 {
		if err := s.iacBlind(ctx, asset, nil); err != nil {
			return 0, nil, cr, err
		}
	}
	steps(ctx).end(tv.title)
	for _, u := range ups {
		if err := queueUpsert(u); err != nil {
			return 0, nil, cr, err
		}
	}
	return raw + n + len(cr.ups), append(gaps, cr.gaps...), cr, nil
}

const trivyParseReason = "Trivy could not parse the image history, so image config checks did not run: their earlier findings stay open"

// imageSecret maps a secrets scanner's result on unpackLayers' tree (root) to its finding on asset, fingerprinted like a
// folder's secret (path + SHA-256 of the secret) on the path as the image has it, not its layer, so a rebuild that
// moves it to another layer keeps the finding. The layer goes to resource; the image config has no line (one JSON line).
func (s *Service) imageSecret(sc *scanner, asset string, root *os.Root, labels []string, res *sarif.Result) up {
	uri, _ := res.Location()
	n, file, _ := strings.Cut(strings.TrimPrefix(uri, "/src/"), "/")
	resource := ""
	if i, err := strconv.Atoi(n); err == nil && i >= 1 && i <= len(labels) && file != "" {
		if lr, err := root.OpenRoot(n); err == nil {
			defer lr.Close()
			root, resource = lr, labels[i-1]
			res.Locations[0].PhysicalLocation.ArtifactLocation.URI = "/src/" + file
		}
	}
	f := normalize(sc, asset, root, res)
	u := up{key: s.fingerprint(f.key), kind: sc.kind, scanner: sc.name, ruleID: f.ruleID, title: f.title, file: f.file,
		line: f.line, severity: f.severity, resource: resource}
	if resource != "" {
		u.file = "/" + f.file
	} else {
		u.line = 0
	}
	return u
}

// imageIaC maps Trivy's image config report to iac findings on asset, keyed like a file's (check + file + resource)
// with file "image config" and no line: Trivy's line points into a Dockerfile it rebuilt from the history. raw counts
// Trivy's reports, checks is parseTrivy's.
func (s *Service) imageIaC(r io.Reader, asset string) (ups []up, raw, checks int, err error) {
	var reps []iacReport
	checks, err = parseTrivy(r, func(m iacReport) {
		m.file, m.line = imageConfig, 0
		reps = append(reps, m)
	}, nil)
	for _, m := range mergeIaC(reps) {
		ups = append(ups, up{key: s.fingerprint(key("iac", asset, m.ruleID, m.file, m.resource)), kind: "iac", scanner: trivy.name,
			ruleID: m.ruleID, title: m.title, file: m.file, severity: m.severity, description: m.message, resource: m.resource,
			resolution: m.resolution, refs: m.refs})
	}
	return ups, len(reps), checks, err
}

// badImage is the error for an image Berite can't read. A full or broken disk says nothing about the image, so that is
// tried again: a registry line's refused image is not looked at again until its tag moves (lastImage).
func badImage(format string, a ...any) error {
	err := fmt.Errorf(format, a...)
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) || errors.Is(err, syscall.EIO) {
		return &classErr{"sandbox_error", err}
	}
	return &classErr{"image_unsupported", fmt.Errorf("%w: %w", queue.ErrNoRetry, err)}
}

// unpackLayers writes each layer of the image tarball file into dst/<n>/ (n = its place in the image, from 1) and the
// image config into dst/"image config", for Gitleaks. Regular files only, through os.Root, at most maxBytes in all
// (imageSize already checked the layers against it); whiteouts, links and devices are skipped. toNobody chowns the
// tree to 65534 for a root worker, which never runs a scanner as root. labels name the layers for findings.
func unpackLayers(file, dst string, maxBytes int64, toNobody bool) (labels []string, err error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var man []struct {
		Config string
		Layers []string
	}
	tr := tarpkg.NewReader(f)
	for { // manifest.json can come last (a containerd export): find it first, then read the blobs
		h, err := tr.Next()
		if err == io.EOF {
			break
		} else if err != nil {
			return nil, badImage("image tarball: %w", err)
		}
		if h.Name == "manifest.json" {
			if err := json.NewDecoder(io.LimitReader(tr, maxManifest)).Decode(&man); err != nil {
				return nil, badImage("manifest.json: %w", err)
			}
			break
		}
	}
	if len(man) != 1 {
		return nil, badImage("manifest.json lists %d images, want 1", len(man))
	}
	at := map[string]int{} // blob → its first place; a blob listed twice is unpacked once
	labels = make([]string, len(man[0].Layers))
	for i, l := range man[0].Layers {
		if _, ok := at[l]; !ok {
			at[l] = i + 1
		}
		labels[i] = fmt.Sprintf("layer %d of %d", i+1, len(labels))
	}
	if err := os.Mkdir(dst, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	sw := &syncWriter{all: true} // the byte count runs across files: a layer is mostly small ones
	write := func(name string, r io.Reader) error {
		if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
			return err
		}
		out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		sw.f = out
		_, err = io.Copy(sw, r)
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		return err
	}
	left := maxBytes
	tr = tarpkg.NewReader(f)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		} else if err != nil {
			return nil, badImage("image tarball: %w", err)
		}
		if h.Name == man[0].Config {
			b, _ := io.ReadAll(io.LimitReader(tr, maxManifest+1))
			if len(b) > maxManifest {
				return nil, badImage("image config over %d bytes", maxManifest)
			}
			var cfg struct {
				RootFS struct {
					DiffIDs []string `json:"diff_ids"`
				} `json:"rootfs"`
			}
			if json.Unmarshal(b, &cfg) == nil && len(cfg.RootFS.DiffIDs) == len(labels) {
				for i, d := range cfg.RootFS.DiffIDs {
					labels[i] += ", " + d[:min(len(d), len("sha256:")+12)]
				}
			}
			if err := write(imageConfig, bytes.NewReader(b)); err != nil {
				return nil, err
			}
			continue
		}
		n, ok := at[h.Name]
		if !ok {
			continue
		}
		br := bufio.NewReader(tr)
		var r io.Reader = br
		if magic, _ := br.Peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) { // imageSize already refused zstd
			if r, err = gzip.NewReader(br); err != nil {
				return nil, badImage("layer %d: %w", n, err)
			}
		}
		layer := tarpkg.NewReader(r)
		for {
			e, err := layer.Next()
			if err == io.EOF {
				break
			} else if err != nil {
				return nil, badImage("layer %d: %w", n, err)
			}
			name := path.Clean("/" + e.Name)[1:]
			if e.Typeflag != tarpkg.TypeReg || name == "" || strings.HasPrefix(path.Base(name), ".wh.") {
				continue
			}
			if left -= e.Size; left < 0 {
				return nil, &classErr{"image_too_large", fmt.Errorf("%w: image layers unpack to over BERITE_IMAGE_MAX_BYTES (%d)", queue.ErrNoRetry, maxBytes)}
			}
			if err := write(strconv.Itoa(n)+"/"+name, layer); err != nil {
				return nil, badImage("layer %d: %s: %w", n, name, err)
			}
		}
	}
	if toNobody {
		err = chownTree(root, 65534, 65534)
	}
	return labels, err
}

// chownTree chowns everything under root to uid:gid without following links, in batches: an image's author fills
// its folders.
func chownTree(root *os.Root, uid, gid int) error {
	return walkRoot(root, ".", func(p string, _ fs.DirEntry, err error) error {
		if err == nil {
			err = root.Lchown(p, uid, gid)
		}
		return err
	})
}

// imageHistory reads an image config's history as Trivy rebuilds a Dockerfile from it: each created_by, one per
// line. It streams the entries, so the step holds about the config's size, not a string header per entry.
func imageHistory(r io.Reader) []byte {
	var b bytes.Buffer
	jsonstream.Each(r, func(dec *json.Decoder) error { // a config Trivy can't read fails its run
		var h struct {
			CreatedBy string `json:"created_by"`
		}
		err := dec.Decode(&h)
		if te := (*json.UnmarshalTypeError)(nil); errors.As(err, &te) {
			err = nil // the entry is read whole: the next one is still checked, as json.Unmarshal would
		}
		if err == nil {
			b.WriteString(h.CreatedBy)
			b.WriteByte('\n')
		}
		return err
	}, "history")
	return b.Bytes()
}

// imageSize reads the exported image tarball and fails image_too_large if its layers would unpack to more than
// maxBytes or maxFiles entries (summed over layers: Syft unpacks each one into tmp), image_unsupported if a layer can't
// be read here. A layer is any blob that reads as a tar, plain or gzip; JSON blobs (manifest, config) are not tars.
// shortcut: a zstd layer fails closed (no zstd in the standard library); add a decoder if such images must be scanned.
func imageSize(file string, maxBytes, maxFiles int64) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	left, files := maxBytes, int64(0) // a budget counted down: a sum of declared sizes up to 2^63-1 would wrap
	outer := tarpkg.NewReader(f)
	for {
		h, err := outer.Next()
		if err == io.EOF {
			return nil
		} else if err != nil {
			return badImage("image tarball: %w", err)
		}
		if h.Typeflag != tarpkg.TypeReg {
			continue
		}
		br := bufio.NewReader(outer)
		magic, _ := br.Peek(4)
		var r io.Reader = br
		switch {
		case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
			if r, err = gzip.NewReader(br); err != nil {
				return badImage("layer %s: %w", h.Name, err)
			}
		case bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
			return badImage("layer %s is zstd-compressed: its unpacked size can't be checked", h.Name)
		}
		layer := tarpkg.NewReader(r)
		for n := 0; ; n++ {
			e, err := layer.Next()
			if err == io.EOF || err != nil && n == 0 && r == io.Reader(br) { // a plain blob that isn't a tar: JSON
				break
			} else if err != nil {
				return badImage("layer %s: %w", h.Name, err)
			}
			if left, files = left-max(e.Size, 0), files+1; left < 0 || files > maxFiles {
				return &classErr{"image_too_large", fmt.Errorf("%w: image layers unpack to over BERITE_IMAGE_MAX_BYTES (%d) or BERITE_IMAGE_MAX_FILES (%d)",
					queue.ErrNoRetry, maxBytes, maxFiles)}
			}
		}
	}
}

// spdx converts the scan's CycloneDX SBOM to SPDX 2.3 JSON (sbom.spdx.json) with the pinned Syft's own converter, in
// the sandbox: GET /v1/scans/{id}/spdx serves it like the CycloneDX file. version (an import's product version) is
// added to the root package.
func (s *Service) spdx(ctx context.Context, blob, version string) error {
	sy := syft
	sy.cmd = []string{"convert", "/in/sbom.cdx.json", "-o", "spdx-json@2.3", "-q"}
	spec := docker.Spec{User: "65534:65534", Mounts: []docker.Mount{
		{Type: "bind", Source: filepath.Join(blob, "sbom.cdx.json"), Target: "/in/sbom.cdx.json", ReadOnly: true}, docker.Tmp}}
	dst := filepath.Join(blob, "sbom.spdx.json")
	if err := writeFile(dst, func(w io.Writer) error {
		return s.sandboxed(ctx, &sy, spec, func(r io.Reader) error {
			if n, err := io.Copy(&rootVersion{w: w, done: version == "", version: version}, io.LimitReader(r, maxSBOM+1)); err != nil || n > maxSBOM {
				return &classErr{"scanner_failed", fmt.Errorf("syft convert: SPDX over %d bytes or unreadable: %v", maxSBOM, err)}
			}
			return nil
		})
	}); err != nil {
		return err
	}
	return os.Chmod(dst, 0o644)
}

// rootMark starts the root package's SPDXID in Syft's compact SPDX JSON. An unescaped quote only delimits a string,
// so the mark can't be inside one.
const rootMark = `"SPDXID":"SPDXRef-DocumentRoot-`

// rootVersion writes Syft's SPDX export with versionInfo added after the root package's SPDXID: Syft's convert drops
// the version of the product (a file subject).
type rootVersion struct {
	w       io.Writer
	version string
	done    bool
	i       int // bytes of rootMark matched so far
}

func (rv *rootVersion) Write(p []byte) (int, error) {
	if rv.done {
		return rv.w.Write(p)
	}
	for k, c := range p {
		switch {
		case rv.i == len(rootMark) && c == '"': // the end of the SPDXID, which has no quote or backslash
			rv.done = true
			v, _ := json.Marshal(rv.version)
			if _, err := fmt.Fprintf(rv.w, `%s,"versionInfo":%s`, p[:k+1], v); err != nil {
				return 0, err
			}
			n, err := rv.w.Write(p[k+1:])
			return k + 1 + n, err
		case rv.i < len(rootMark) && c == rootMark[rv.i]:
			rv.i++
		case rv.i < len(rootMark):
			rv.i = 0
			if c == rootMark[0] { // the mark has no other prefix that ends in a quote
				rv.i = 1
			}
		}
	}
	return rv.w.Write(p)
}

// SPDX handles GET /v1/scans/{id}/spdx: the scan's SBOM as SPDX 2.3 JSON. 404 like the CycloneDX file, and for
// older scans that have no SPDX file.
func (s *Service) SPDX(w http.ResponseWriter, r *http.Request) {
	s.serveBlob(w, r, "sbom.spdx.json", "application/spdx+json")
}
