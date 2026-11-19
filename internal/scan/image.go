package scan

import (
	tarpkg "archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/web"
)

// Container images (D48): an image already in the host's Docker is exported (docker save, read-only API call), and the
// tarball goes through Syft → Grype + OSV-Scanner in the sandbox like a dir's SBOM. Never pulled from a registry.
const imageScanners = "syft,grype,osv-scanner"

// Defaults of BERITE_IMAGE_MAX_BYTES / BERITE_IMAGE_MAX_FILES (0 on the Service = these): the cap on the export and on
// what Syft would unpack from its layers (D48-01: the export holds compressed layers, so it alone is no cap).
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
	ref, ok := normImage(raw)
	if !ok {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "image must be an image reference (name[:tag][@sha256:…]) or an image ID (sha256:…)"})
		return
	}
	var err error = errors.New("no Docker client")
	if s.Docker != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		_, err = s.Docker.ImageID(ctx, ref)
		cancel()
	}
	if errors.Is(err, docker.ErrNoImage) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "no such image in this host's Docker; Berite scans local images only (docker pull it first)"})
		return
	}
	if err != nil {
		slog.Error("image lookup", "err", err)
		web.JSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the api cannot reach Docker to look up the image (BERITE_DOCKER_SOCKET)"})
		return
	}
	id, err := s.enqueue(r.Context(), s.Pool, ref, imageScanners, false, nil, nil, nil, nil, &ref, nil, "")
	if err != nil {
		slog.Error("create image scan", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	w.Header().Set("Location", "/v1/scans/"+strconv.FormatInt(id, 10))
	web.JSON(w, http.StatusAccepted, map[string]any{"id": id, "status": "queued"})
}

// runImage scans the local image ref: exported by its ID (the digest stored on the scan, so the tarball is the image
// that was recorded), SBOM by Syft from the tarball, matched by Grype + OSV-Scanner. Asset = ref, so a rescan of a
// rebuilt image fixes and reopens like any asset. No secrets/IaC/licence/code checks on images yet.
func (s *Service) runImage(ctx context.Context, scanID int64, ref string) error {
	if err := CheckVulnDB(s.VulnDB, s.VulnDBMaxAge, time.Now()); err != nil {
		return err
	}
	dbUser, err := owner(s.VulnDB)
	if err != nil {
		return &classErr{"vulndb_missing", err}
	}
	id, err := s.Docker.ImageID(ctx, ref)
	if errors.Is(err, docker.ErrNoImage) {
		return &classErr{"image_missing", fmt.Errorf("image %s: %w", ref, err)}
	} else if err != nil {
		return &classErr{"sandbox_error", err}
	}
	if _, err := s.Pool.Exec(ctx, "UPDATE scan SET image_digest = $2 WHERE id = $1", scanID, id); err != nil {
		return err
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
	steps(ctx).start(imageExport)
	if err := writeFile(tar, func(w io.Writer) error { return s.Docker.ExportImage(ctx, id, w, maxBytes) }); err != nil {
		if strings.Contains(err.Error(), "image export over") {
			return &classErr{"image_too_large", err}
		}
		return &classErr{"sandbox_error", fmt.Errorf("export %s: %w", ref, err)}
	}
	if err := imageSize(tar, maxBytes, maxFiles); err != nil { // before Syft writes a single layer to disk
		return err
	}
	steps(ctx).end(imageExport)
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
	os.Remove(tar)
	if err := os.Chmod(sbom, 0o644); err != nil {
		return err
	}
	if err := s.spdx(ctx, blob); err != nil {
		return err
	}
	steps(ctx).end(sy.title)
	queueUpsert, flush := s.upserter(ctx, scanID, "", ref)
	raw, osvGaps, eolGaps, err := s.matchDeps(ctx, sbom, dbUser, ref, queueUpsert, nil)
	if err != nil {
		return err
	}
	if err := s.saving(ctx, scanID); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	if err := s.keepOSVOpen(ctx, scanID, ref, osvGaps); err != nil {
		return err
	}
	if err := s.writeSARIF(ctx, scanID, filepath.Join(blob, "findings.sarif"), eolGaps...); err != nil {
		return err
	}
	return s.finish(ctx, scanID, ref, raw, nil, slices.Concat(osvGaps, eolGaps))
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
	bad := func(format string, a ...any) error {
		return &classErr{"image_unsupported", fmt.Errorf("%w: "+format, append([]any{queue.ErrNoRetry}, a...)...)}
	}
	var size, files int64
	outer := tarpkg.NewReader(f)
	for {
		h, err := outer.Next()
		if err == io.EOF {
			return nil
		} else if err != nil {
			return bad("image tarball: %w", err)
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
				return bad("layer %s: %w", h.Name, err)
			}
		case bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
			return bad("layer %s is zstd-compressed: its unpacked size can't be checked", h.Name)
		}
		layer := tarpkg.NewReader(r)
		for n := 0; ; n++ {
			e, err := layer.Next()
			if err == io.EOF || err != nil && n == 0 && r == io.Reader(br) { // a plain blob that isn't a tar: JSON
				break
			} else if err != nil {
				return bad("layer %s: %w", h.Name, err)
			}
			if size, files = size+max(e.Size, 0), files+1; size > maxBytes || files > maxFiles {
				return &classErr{"image_too_large", fmt.Errorf("%w: image layers unpack to over BERITE_IMAGE_MAX_BYTES (%d) or BERITE_IMAGE_MAX_FILES (%d)",
					queue.ErrNoRetry, maxBytes, maxFiles)}
			}
		}
	}
}

// spdx converts the scan's CycloneDX SBOM to SPDX 2.3 JSON (sbom.spdx.json) with the pinned Syft's own converter, in
// the sandbox (D48): GET /v1/scans/{id}/spdx serves it like the CycloneDX file.
func (s *Service) spdx(ctx context.Context, blob string) error {
	sy := syft
	sy.cmd = []string{"convert", "/in/sbom.cdx.json", "-o", "spdx-json@2.3", "-q"}
	spec := docker.Spec{User: "65534:65534", Mounts: []docker.Mount{
		{Type: "bind", Source: filepath.Join(blob, "sbom.cdx.json"), Target: "/in/sbom.cdx.json", ReadOnly: true}, docker.Tmp}}
	dst := filepath.Join(blob, "sbom.spdx.json")
	if err := writeFile(dst, func(w io.Writer) error {
		return s.sandboxed(ctx, &sy, spec, func(r io.Reader) error {
			if n, err := io.Copy(w, io.LimitReader(r, maxSBOM+1)); err != nil || n > maxSBOM {
				return &classErr{"scanner_failed", fmt.Errorf("syft convert: SPDX over %d bytes or unreadable: %v", maxSBOM, err)}
			}
			return nil
		})
	}); err != nil {
		return err
	}
	return os.Chmod(dst, 0o644)
}

// SPDX handles GET /v1/scans/{id}/spdx: the scan's SBOM as SPDX 2.3 JSON (D48). 404 like the CycloneDX file, and for
// scans from before D48 (no SPDX file was written).
func (s *Service) SPDX(w http.ResponseWriter, r *http.Request) {
	s.serveBlob(w, r, "sbom.spdx.json", "application/spdx+json")
}
