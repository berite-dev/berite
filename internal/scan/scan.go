// Package scan implements the scan → findings slice: API handlers, the worker job and finding upserts.
package scan

import (
	"bufio"
	"cmp"
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/ai"
	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/connect"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/kube"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/sarif"
	"github.com/berite-dev/berite/internal/web"
)

const JobKind = "scan.run"

// scanners is stored in scan.scanner: every scan runs all of them on the asset (bandit/gosec only when the tree has
// Python files / Go code, opengrep only with JavaScript/TypeScript files, govulncheck only with a go.mod).
const scanners = "gitleaks,betterleaks,syft,grype,osv-scanner,trivy,grant,bandit,gosec,opengrep,govulncheck"

// Kinds are the finding kinds a scan produces, the values GET /v1/findings?kind= accepts.
var Kinds = []string{"secret", "dependency", "iac", "license", "dast", "sast", "cloud", "crypto"}

type Service struct {
	Pool    *pgxpool.Pool
	Root    string         // BERITE_SCAN_ROOT
	BlobDir string         // BERITE_BLOB_DIR (absolute): scans/<id>/sbom.cdx.json + findings.sarif
	Docker  *docker.Client // nil in the api role and on Kubernetes; image scans only
	// Sandbox runs the scanner sandboxes (worker); nil = Docker. NoImages: BERITE_SANDBOX=kubernetes, where there is
	// no host Docker to read images from, so image scans are refused (v1).
	Sandbox      Sandbox
	NoImages     bool
	FPKey        []byte            // BERITE_FINGERPRINT_KEY (worker); nil = legacy unkeyed fingerprints
	Images       map[string]string // scanner name → image (BERITE_<NAME>_IMAGE, worker); missing = the pinned default
	VulnDB       string            // BERITE_VULNDB_DIR (absolute, worker)
	VulnDBMaxAge time.Duration     // BERITE_VULNDB_MAX_AGE (worker)
	LicenseDeny  []string          // BERITE_LICENSE_DENY (worker): licenses that make a medium finding
	// BERITE_SAST_MIN_SEVERITY (worker): low | medium | high; Bandit/gosec/Opengrep reports under it are only counted. "" = low.
	SASTMinSeverity string
	// BERITE_OPENGREP_RULES (worker): a host dir mounted read-only over the image's /rules; "" = the image's rule pack.
	OpengrepRules string
	// BERITE_GO_MODCACHE (worker): a host Go module cache mounted read-only into gosec, govulncheck and Syft; "" = off.
	GoModCache string
	Tool       sarif.Tool // tool.driver of the SARIF export: Berite's name, version, source URL (as /v1/meta)
	// DAST. DASTTargets (api + worker): canonical origins from BERITE_DAST_TARGETS, empty = DAST off. DASTArtemis
	// (api + worker): BERITE_DAST_ARTEMIS, one of ArtemisModes ("" = off). DASTNuclei (api + worker):
	// BERITE_DAST_NUCLEI, one of NucleiModes ("" = detect). Worker only: the internal docker network
	// the scanners join, the requests per second and per scanner run of Nuclei and Artemis.
	DASTTargets               []string
	DASTArtemis, DASTNuclei   string
	DASTNetwork               string
	DASTRate, DASTMaxRequests int
	// Git providers (git.go). GitHub, GitLab, Gitea: both roles (Host checks repo URLs; Gitea's "" = off); tokens in the
	// worker only. Worker: the clone sandbox's network and optional proxy, the clone dir, the app link in PR/MR feedback.
	// Api: the webhook secrets ("" = that webhook answers 404).
	GitHub, GitLab, Gitea GitHost
	// Saved connections (connections.go). Worker: this process may open their locks, with Keys (BERITE_CONNECTION_KEY;
	// none = nothing is saved). The api reads the rows as they are and uses no login. APIProxy: the worker's HTTPS_PROXY.
	Worker                                  bool
	Keys                                    connect.Keys
	APIProxy                                string
	GitNetwork, GitProxy, CloneDir          string
	RepoMaxBytes                            int64 // BERITE_REPO_MAX_BYTES (worker): a clone's tree over this fails repo_too_large
	RepoMaxFiles                            int64 // BERITE_REPO_MAX_FILES (worker): a clone's tree with more entries, or a folder with more tracked files, fails repo_too_large
	ImageMaxBytes, ImageMaxFiles            int64 // BERITE_IMAGE_MAX_BYTES/_FILES (worker): an image whose layers unpack over either fails image_too_large; 0 = default
	PublicURL                               string
	GitHubSecret, GitLabSecret, GiteaSecret string
	// BERITE_RESCAN_INTERVAL (both roles): the worker rescans every asset whose last finished scan is older; 0 = off.
	RescanInterval time.Duration
	// Cloud posture (cloud.go), worker only: per provider the credentials (ParseClouds; absent = off), the internal
	// docker network the Prowler sandbox joins and the allow-list proxy on it ("" = none: an emulator on the network).
	Clouds                   map[string]*CloudAccount
	CloudNetwork, CloudProxy string
	// ProxyDir is BERITE_PROXY_DIR (worker): where the sandboxes' proxies read what they may let through (proxylist.go);
	// "" = no list, as outside Compose and the chart.
	ProxyDir string
	// BERITE_CLOUD_MIN_INTERVAL (api): no new cloud scan of a provider within this long after its last done one.
	CloudMinInterval time.Duration
	// AI assist (ai.go), both roles: the api answers 409 while it is off and records the model; the worker calls it.
	AI ai.Config
	// Send to OpenProject (openproject.go): the URL in both roles ("" = off), the token and CA in the worker only.
	OpenProject OpenProject
	// ChatOps (chat.go): the server and URL in both roles (BERITE_CHAT; "" = off), the alert token in the worker only
	// (finish queues alerts while it is set), the command token and allow-lists in the api only. ChatRoles (both roles):
	// what each chat command needs; one without a role doesn't run.
	Chat      Chat
	ChatRoles map[string]auth.Role
	// Send to Taiga (taiga.go): the URL in both roles ("" = off), the token and CA in the worker only.
	Taiga Taiga
	// Registry images (outbound.go): the hosts GET /v1/outbound lists; empty = off.
	Registry Registry
	// Started is when this process started (api): workerState gives a worker that starts with it time to report.
	Started time.Time
	// scraped is the last answer of Metrics and when its queries were done; only for who holds countsSlot.
	scraped struct {
		at   time.Time
		text []byte
	}
	// shown is the last answer of Dashboard, its time zone and when its queries began; only for who holds countsSlot.
	shown struct {
		at     time.Time
		tz     string
		answer *dashboard
	}
}

// Create handles POST /v1/scans {"path": "...", "include_untracked": false}, {"target": "http(s)://…"},
// {"repo_id": n, "ref": "…"} or {"image": "<ref>"} (one already in the host's Docker, or a line of
// BERITE_SCAN_REGISTRY_IMAGES, which the worker has downloaded in a sandbox). In a
// git work tree the scanners see only tracked files unless include_untracked is true. A target must have its origin
// in BERITE_DAST_TARGETS. Only an Admin may scan something Berite doesn't know yet: 403 for everybody else.
func (s *Service) Create(w http.ResponseWriter, r *http.Request) {
	// A non-JSON type is a CORS "simple" request any web page can send without a preflight.
	if !web.IsJSON(r) {
		web.JSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
		return
	}
	var in struct {
		Path             string  `json:"path"`
		IncludeUntracked bool    `json:"include_untracked"`
		Target           *string `json:"target"`
		RepoID           *int64  `json:"repo_id"`
		Ref              *string `json:"ref"`
		Image            *string `json:"image"`
		Cloud            *string `json:"cloud"`
	}
	if err := web.DecodeJSON(w, r, &in, 4<<10); err != nil {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": web.BadJSON(err)})
		return
	}
	path, names, target := "", scanners, (*string)(nil)
	asset := s.typedPath(in.Path)
	switch {
	case in.Cloud != nil:
		asset = *in.Cloud
	case in.Image != nil:
		asset = *in.Image
		if ref, ok := normImage(asset); ok {
			asset = ref
		}
	case in.Target != nil:
		asset = *in.Target
		if u, err := normTarget(asset); err == nil {
			asset = u.String()
		}
	}
	// a repo_id is a registered repository or none
	if in.RepoID == nil && s.refused(w, r, asset, in.Cloud == nil && in.Image == nil && in.Target != nil, auth.Admin) {
		return
	}
	var err error
	if in.Cloud != nil {
		s.createCloud(w, r, *in.Cloud, in.Path != "" || in.IncludeUntracked || in.Target != nil || in.RepoID != nil || in.Ref != nil || in.Image != nil)
		return
	}
	if in.Image != nil {
		s.createImage(w, r, *in.Image, in.Path != "" || in.IncludeUntracked || in.Target != nil || in.RepoID != nil || in.Ref != nil)
		return
	}
	if in.RepoID != nil || in.Ref != nil { // a registered repo at a branch, sha or HEAD (the default branch)
		ref := cmp.Or(in.Ref, new("HEAD"))
		if in.RepoID == nil || in.Path != "" || in.IncludeUntracked || in.Target != nil {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "give either path, target or repo_id (+ ref)"})
			return
		}
		if !validRef(*ref) {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "ref must be a branch name, a commit sha or HEAD"})
			return
		}
		if shortSHARe.MatchString(*ref) {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "ref looks like a short commit sha: use the full 40-character sha " +
				"(for a branch or tag with this name: refs/heads/<name> or refs/tags/<name>)"})
			return
		}
		err = s.Pool.QueryRow(r.Context(), "SELECT url FROM repo WHERE id = $1", *in.RepoID).Scan(&path)
		if errors.Is(err, pgx.ErrNoRows) {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "unknown repo_id"})
			return
		}
		if err == nil {
			var id int64
			if id, err = s.started(r.Context(), path, *ref, func(tx pgx.Tx) (int64, error) {
				return s.enqueue(r.Context(), tx, path, names, false, nil, in.RepoID, ref, nil, nil, nil, "")
			}); err == nil {
				w.Header().Set("Location", "/v1/scans/"+strconv.FormatInt(id, 10))
				web.JSON(w, http.StatusAccepted, map[string]any{"id": id, "status": "queued"})
				return
			}
		}
		slog.Error("create repo scan", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if in.Target != nil {
		if in.Path != "" || in.IncludeUntracked {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "give either path or target"})
			return
		}
		if path, err = CheckTarget(s.DASTTargets, *in.Target); err != nil {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		names, target = s.dastNames(), &path // the target is also the scan's asset (path)
	} else if path, err = Resolve(s.Root, in.Path); err != nil {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	} else if path != asset && s.refused(w, r, path, false, auth.Admin) { // a known folder that became a link to another one
		return
	} else if rel, _ := filepath.Rel(s.realRoot(), path); s.NoImages && rel != "." && !kubePath.MatchString(rel) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("path %q can't be scanned with BERITE_SANDBOX=kubernetes: "+
			"each folder name must start with a letter, digit or _ and hold only letters, digits, '.', '_' and '-'", rel)})
		return
	}
	id, err := s.started(r.Context(), path, "", func(tx pgx.Tx) (int64, error) {
		return s.enqueue(r.Context(), tx, path, names, in.IncludeUntracked, target, nil, nil, nil, nil, nil, "")
	})
	if err != nil {
		slog.Error("create scan", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	w.Header().Set("Location", "/v1/scans/"+strconv.FormatInt(id, 10))
	web.JSON(w, http.StatusAccepted, map[string]any{"id": id, "status": "queued"})
}

// started runs enqueue, which queues the scan of asset (at ref; "" = none) that the person in ctx asked for, and writes
// the log's line about it.
func (s *Service) started(ctx context.Context, asset, ref string, enqueue func(pgx.Tx) (int64, error)) (id int64, err error) {
	err = auth.Change(ctx, s.Pool, func(tx pgx.Tx) (_ auth.Line, err error) {
		id, err = enqueue(tx)
		return s.startLine(asset, ref, id), err
	})
	return id, err
}

func (s *Service) startLine(asset, ref string, id int64) auth.Line {
	l := auth.Line{Action: "scan.start", Thing: s.thing(asset), Detail: map[string]any{"scan": id}}
	if ref != "" {
		l.Detail["ref"] = ref
	}
	return l
}

// thing is the name of an asset in the log, as the app shows it: never the host's folders above BERITE_SCAN_ROOT.
func (s *Service) thing(asset string) string {
	if product, ok := strings.CutPrefix(asset, sbomAsset("")); ok {
		return product + " (SBOM)"
	}
	return cmp.Or(cloudEco[asset], relative(s.realRoot(), asset))
}

// relative is path relative to root if it lies in it, else path.
func relative(root, path string) string {
	if rel, err := filepath.Rel(root, path); root != "" && err == nil && within(root, path) {
		return rel
	}
	return path
}

// findingName is what the log calls finding id: its rule and asset, not the title, which can be any text of a tool's.
// pgx.ErrNoRows: no such finding.
func (s *Service) findingName(ctx context.Context, tx pgx.Tx, id int64) (string, error) {
	var rule, asset string
	err := tx.QueryRow(ctx, `SELECT rule_id, asset FROM finding WHERE id = $1`, id).Scan(&rule, &asset)
	return fmt.Sprintf("finding %d: %s in %s", id, rule, s.thing(asset)), err
}

// enqueue inserts a queued scan and its job in one transaction (db: the pool, or a tx to nest in). path is the asset
// (a dir, a dast target, a repo URL, an image ref, a cloud provider).
func (s *Service) enqueue(ctx context.Context, db interface {
	Begin(context.Context) (pgx.Tx, error)
}, path, names string, untracked bool, target *string, repoID *int64, ref *string, pr *int, image, cloud *string, base string) (id int64, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO scan (path, scanner, include_untracked, target, repo_id, ref, pr, image, cloud)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`, path, names, untracked, target, repoID, ref, pr, image, cloud).Scan(&id); err != nil {
			return err
		}
		if base != "" { // a PR/MR's target branch
			return queue.Enqueue(ctx, tx, JobKind, map[string]any{"scan_id": id, "base": base})
		}
		enq := queue.Enqueue
		if target != nil && slices.ContainsFunc(strings.Split(names, ","), func(n string) bool { return n == artemisInject.name || n == nucleiActive.name }) {
			enq = queue.EnqueueOnce // a retry, or a re-claim after a worker died, would send the attack payloads again
		}
		return enq(ctx, tx, JobKind, map[string]int64{"scan_id": id})
	})
	return id, err
}

// scanRow is a scan as the API returns it. Path is relative to BERITE_SCAN_ROOT ("." = the root itself); a dast scan
// has path null and target set.
type scanRow struct {
	ID          int64   `json:"id"`
	Path        *string `json:"path"`
	Target      *string `json:"target"` // dast: the scanned URL, canonical (scheme://host:port/path)
	Repo        *string `json:"repo"`   // repo scan: the repo URL, https://host/owner/repo; path and target are null
	RepoID      *int64  `json:"repo_id"`
	Ref         *string `json:"ref"`          // what was asked for: branch, sha or HEAD (the default branch)
	Commit      *string `json:"commit"`       // the commit sha the scan cloned; null until the clone is done
	PR          *int    `json:"pr"`           // PR/MR number of a webhook scan of a PR/MR head; feedback goes there
	Image       *string `json:"image"`        // image scan: the ref asked for (name:tag or an ID); path, target, repo are null
	ImageDigest *string `json:"image_digest"` // the image ID (sha256:…) the worker exported; null until it did
	// Cloud scan: the provider (aws | azure | gcp; path, target, repo, image are null), the accounts (AWS account
	// ids, Azure subscriptions, GCP projects) its results came from, Prowler's results by outcome {"pass", "fail",
	// "manual", "muted"} (only fail become findings). null until done / for other scans.
	Cloud         *string         `json:"cloud"`
	CloudAccounts []string        `json:"cloud_accounts"`
	CloudResults  json.RawMessage `json:"cloud_results"`
	Scanner       string          `json:"scanner"`
	Type          string          `json:"type"`              // scan | import (a SARIF upload; scanner = its tool names) | sbom (an SBOM upload) | registry (an image of BERITE_SCAN_REGISTRY_IMAGES)
	SBOM          json.RawMessage `json:"sbom"`              // sbom: {"format", "spec_version", "product", "version", "components", "without_purl", "previous_components" (the product's last SBOM's, null = its first), "warning" (over half fewer, or over half fewer that can be checked)}; null otherwise
	Untracked     bool            `json:"include_untracked"` // false: a git work tree was scanned as tracked files only
	Status        string          `json:"status"`
	Error         *string         `json:"error"`
	Findings      *int            `json:"findings"`               // deduped findings this scan reported that are open (ignored ones not counted)
	ByKind        json.RawMessage `json:"findings_by_kind"`       // findings split by kind, {"secret": n, "dependency": n, …}; null until done
	NewFindings   *int            `json:"new_findings"`           // of those, first seen in this scan
	FixedFindings *int            `json:"fixed_findings"`         // open findings this scan could see and no longer reported
	Reopened      *int            `json:"reopened_findings"`      // findings this scan reported that were fixed before it; not in new_findings
	RawFindings   *int            `json:"raw_findings"`           // scanner reports before dedupe
	DupRatio      *float64        `json:"dup_ratio"`              // raw_findings / findings reported (open + ignored; open only before 0013)
	Unchecked     *int            `json:"unchecked_dependencies"` // declared dependencies the scan could not check
	CoverageGaps  json.RawMessage `json:"coverage_gaps"`          // [coverageGap]; null until done
	NotReported   json.RawMessage `json:"sast_not_reported"`      // {"count", "by_tool": {"bandit", "gosec", "opengrep"} (a tool null: its results are missing), "min_severity"}; null: no Bandit/gosec run (dast, import)
	IgnoreFile    json.RawMessage `json:"ignore_file"`            // {"patterns", "ignored", "gaps"}: .beriteignore's applied patterns, findings it ignored, lines not applied; null: none
	VEX           json.RawMessage `json:"vex"`                    // vexSummary: what VEX did in this scan; null: the asset has no VEX at all
	Registry      json.RawMessage `json:"registry"`               // registry: registryImage without its limits, {"tag", "digest", "platform", "size", "pushed_at", "message" (why it failed), "same_as" (scan id)}, what is unknown left out; null: another type, or no answer yet
	Crypto        json.RawMessage `json:"crypto"`                 // image: cryptoInventory {certificates, keys, private_keys, algorithms, trust_store, trivy_version}; null: no image, or a blind crypto run (a crypto gap says why)
	Progress      json.RawMessage `json:"progress"`               // Progress of the last attempt, kept after it ends; null: no attempt yet, or before 0019
	CreatedAt     time.Time       `json:"created_at"`
	StartedAt     *time.Time      `json:"started_at"`
	FinishedAt    *time.Time      `json:"finished_at"`
	// When BERITE_RESCAN_INTERVAL is set, the time the worker rescans this scan's asset (its last finished scan
	// + the interval, picked up within a minute); null when off, when a newer scan of the asset exists, or when Rescan
	// skips it (a DAST target no longer allowed).
	NextRescanAt *time.Time `json:"next_rescan_at"`
}

const scanCols = `id, CASE WHEN target IS NULL AND ref IS NULL AND image IS NULL AND cloud IS NULL THEN path END, target, CASE WHEN ref IS NOT NULL THEN path END, repo_id, ref, commit_sha, pr,
	image, image_digest, cloud, cloud_accounts, cloud_results, scanner, type, sbom, include_untracked, status, error, findings, findings_by_kind, new_findings, fixed_findings, reopened_findings, raw_findings,
	round(raw_findings::numeric / NULLIF(COALESCE(reported_findings, findings), 0), 2)::float8, unchecked_dependencies, coverage_gaps, sast_not_reported, ignore_file, vex, registry - 'max_bytes' - 'max_files', crypto, progress, created_at, started_at, finished_at,
	CASE WHEN type = 'registry' THEN CASE WHEN status NOT IN ('queued', 'running') -- rescanLines' rule: any end counts
			AND NOT EXISTS (SELECT 1 FROM scan n WHERE n.path = scan.path AND n.type = 'registry' AND n.id > scan.id) THEN finished_at END
		WHEN type <> 'import' AND pr IS NULL AND (ref IS NULL OR repo_id IS NOT NULL) AND (status = 'done' OR status = 'failed' AND coalesce(error, '') NOT IN (` + permanentFailures + `))
		AND NOT EXISTS (SELECT 1 FROM scan n WHERE n.path = scan.path AND n.ref IS NOT DISTINCT FROM scan.ref AND n.type <> 'import' AND n.pr IS NULL AND n.id > scan.id AND n.status <> 'canceled'
			AND (n.type <> 'registry' OR n.saving_at IS NOT NULL)) -- a line's scan that saved nothing left the local image's findings alone
		-- Rescan's other units: a repo's HEAD and push shas are one asset, so are an image ID's names (see Rescan)
		AND NOT (repo_id IS NOT NULL AND ref ~ ` + headRef + ` AND EXISTS (SELECT 1 FROM scan n WHERE n.repo_id = scan.repo_id
			AND n.ref ~ ` + headRef + ` AND n.type <> 'import' AND n.pr IS NULL AND n.id > scan.id AND n.status <> 'canceled'))
		AND NOT (image IS NOT NULL AND EXISTS (SELECT 1 FROM scan n WHERE n.id > scan.id AND n.status <> 'canceled'
			AND n.image_digest = coalesce(scan.image_digest, (SELECT p.image_digest FROM scan p WHERE p.path = scan.path AND p.image_digest IS NOT NULL ORDER BY p.id DESC LIMIT 1))
			-- n's name still points at this image: its newest scan saw no other ID
			AND NOT EXISTS (SELECT 1 FROM scan m WHERE m.path = n.path AND m.id > n.id AND m.status <> 'canceled' AND m.image_digest <> n.image_digest))) THEN finished_at END`

// scan reads one row of scanCols; interval is BERITE_RESCAN_INTERVAL (0 = off), targets BERITE_DAST_TARGETS, lines the
// names of BERITE_SCAN_REGISTRY_IMAGES' lines.
func (sc *scanRow) scan(row pgx.Row, root string, interval time.Duration, targets, lines []string) error {
	var last *time.Time // finished_at of the asset's last scan, if this is it
	err := row.Scan(&sc.ID, &sc.Path, &sc.Target, &sc.Repo, &sc.RepoID, &sc.Ref, &sc.Commit, &sc.PR, &sc.Image, &sc.ImageDigest, &sc.Cloud, &sc.CloudAccounts, &sc.CloudResults, &sc.Scanner, &sc.Type, &sc.SBOM, &sc.Untracked, &sc.Status, &sc.Error,
		&sc.Findings, &sc.ByKind, &sc.NewFindings, &sc.FixedFindings,
		&sc.Reopened, &sc.RawFindings, &sc.DupRatio, &sc.Unchecked, &sc.CoverageGaps, &sc.NotReported, &sc.IgnoreFile, &sc.VEX, &sc.Registry, &sc.Crypto, &sc.Progress, &sc.CreatedAt, &sc.StartedAt, &sc.FinishedAt, &last)
	if sc.Target != nil && last != nil { // Rescan skips a target dropped from BERITE_DAST_TARGETS
		if _, cerr := CheckTarget(targets, *sc.Target); cerr != nil {
			last = nil
		}
	}
	if sc.Image != nil && (sc.Type == "registry") != slices.Contains(lines, *sc.Image) { // a line dropped from the settings, or a local image with a line's name
		last = nil
	}
	if sc.NextRescanAt = nil; last != nil && interval > 0 {
		sc.NextRescanAt = new(last.Add(interval))
	}
	if sc.Path == nil {
		return err
	}
	sc.Path = new(relative(root, *sc.Path)) // the UI never needs the host layout
	return err
}

// realRoot is BERITE_SCAN_ROOT as Resolve stores paths under it; "" if unset or unreadable.
func (s *Service) realRoot() string {
	if s.Root == "" {
		return ""
	}
	abs, _ := filepath.Abs(s.Root)
	real, _ := filepath.EvalSymlinks(abs)
	return real
}

// Get handles GET /v1/scans/{id}.
func (s *Service) Get(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	var sc scanRow
	err = sc.scan(s.Pool.QueryRow(r.Context(), `SELECT `+scanCols+` FROM scan WHERE id = $1`, id), s.realRoot(), s.RescanInterval, s.DASTTargets, s.Registry.images())
	if errors.Is(err, pgx.ErrNoRows) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		slog.Error("get scan", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusOK, sc)
}

// cancelScans cancels the scans picked by the condition appended to it (API cancel, webhook auto-cancel): a queued
// scan ends at once, a running one at its next progress write, and one that has started saving is never canceled.
const cancelScans = `UPDATE scan SET cancel_requested_at = now(),
	status = CASE WHEN status = 'queued' THEN 'canceled' ELSE status END,
	error = CASE WHEN status = 'queued' THEN 'canceled' ELSE error END,
	finished_at = CASE WHEN status = 'queued' THEN now() ELSE finished_at END
	WHERE status IN ('queued', 'running') AND saving_at IS NULL AND `

// Cancel handles POST /v1/scans/{id}/cancel: 202 + the scan for a queued scan (canceled at once; the worker
// drops its job) or a running one (cancel_requested_at: the worker stops it within its next progress write); 409 once
// it has ended or is saving its results; 404 unknown id. No body: the bearer token already forces a CORS preflight.
func (s *Service) Cancel(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	var sc scanRow
	err = auth.Change(r.Context(), s.Pool, func(tx pgx.Tx) (auth.Line, error) {
		if err := sc.scan(tx.QueryRow(r.Context(), cancelScans+`id = $1 RETURNING `+scanCols, id), s.realRoot(), s.RescanInterval, s.DASTTargets, s.Registry.images()); err != nil {
			return auth.Line{}, err
		}
		var asset string
		err := tx.QueryRow(r.Context(), `SELECT path FROM scan WHERE id = $1`, id).Scan(&asset)
		return auth.Line{Action: "scan.cancel", Thing: s.thing(asset), Detail: map[string]any{"scan": id}}, err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		var found bool
		if err = s.Pool.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM scan WHERE id = $1)`, id).Scan(&found); err == nil && !found {
			web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		} else if err == nil {
			web.JSON(w, http.StatusConflict, map[string]string{"error": "the scan has ended or is saving its results"})
			return
		}
	}
	if err != nil {
		slog.Error("cancel scan", "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusAccepted, sc)
}

// onlyParams refuses a parameter that is not in names (a misspelled filter would list everything): 400 already written,
// false.
func onlyParams(w http.ResponseWriter, r *http.Request, names ...string) bool {
	for name := range r.URL.Query() {
		if !slices.Contains(names, name) {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "unknown parameter " + strconv.Quote(cut(name, 60))})
			return false
		}
	}
	return true
}

// page reads limit (1-1000, default 100) and before (id ≥ 1); invalid, or a parameter that is neither one of these nor
// in others → 400 already written, ok = false.
func page(w http.ResponseWriter, r *http.Request, others ...string) (limit int, before int64, ok bool) {
	q := r.URL.Query()
	if !onlyParams(w, r, append(slices.Clip(others), "limit", "before")...) {
		return 0, 0, false
	}
	limit, before = 100, int64(1<<63-1) // defaults only when the param is absent
	var err error
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 || limit > 1000 {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be an integer 1-1000"})
			return 0, 0, false
		}
	}
	if v := q.Get("before"); v != "" {
		if before, err = strconv.ParseInt(v, 10, 64); err != nil || before < 1 {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": "before must be a positive integer id"})
			return 0, 0, false
		}
	}
	return limit, before, true
}

// stream writes {"<name>":[…]} encoding each row as it is read (keyset pagination, no OFFSET), so the response is
// never held in memory.
func stream(w http.ResponseWriter, rows pgx.Rows, name string, next func() (any, error)) {
	defer rows.Close()
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"`+name+`":[`)
	enc := json.NewEncoder(w)
	for n := 0; rows.Next(); n++ {
		v, err := next()
		if err != nil {
			slog.Error("list "+name, "err", err)
			return // status already sent: an unclosed body makes the client fail instead of taking a short list
		}
		if n > 0 {
			io.WriteString(w, ",")
		}
		enc.Encode(v)
	}
	if err := rows.Err(); err != nil {
		slog.Error("list "+name, "err", err)
		return // as above
	}
	io.WriteString(w, "]}\n")
}

// List handles GET /v1/scans?limit=100&before=<id>&status=queued|running|done|failed|canceled&type=scan|import|sbom|registry
// &newest=true, newest first. newest=true keeps the newest finished scan of each target, a failed one for 30 days (newestScan).
func (s *Service) List(w http.ResponseWriter, r *http.Request) {
	limit, before, ok := page(w, r, "status", "type", "newest")
	if !ok {
		return
	}
	status, typ, newest := r.URL.Query().Get("status"), r.URL.Query().Get("type"), r.URL.Query().Get("newest")
	if status != "" && !slices.Contains([]string{"queued", "running", "done", "failed", "canceled"}, status) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "status must be queued, running, done, failed or canceled"})
		return
	}
	if typ != "" && !slices.Contains([]string{"scan", "import", "sbom", "registry"}, typ) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "type must be scan, import, sbom or registry"})
		return
	}
	where := ""
	switch newest {
	case "":
	case "true":
		where = " AND " + newestScan
	default:
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "newest must be true"})
		return
	}
	rows, err := s.Pool.Query(r.Context(), `SELECT `+scanCols+` FROM scan WHERE id < $1 AND ($3 = '' OR status = $3) AND ($4 = '' OR type = $4)`+where+`
		ORDER BY id DESC LIMIT $2`, before, limit, status, typ)
	if err != nil {
		slog.Error("list scans", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	root := s.realRoot()
	var sc scanRow
	lines := s.Registry.images()
	stream(w, rows, "scans", func() (any, error) { return &sc, sc.scan(rows, root, s.RescanInterval, s.DASTTargets, lines) })
}

// findingRow is a finding as the API returns it (GET /v1/findings items, GET and PATCH /v1/findings/{id}).
// fingerprint is the value SARIF's partialFingerprints carries (fingerprintCol); omitted where SARIF omits it.
type findingRow struct {
	ID            int64           `json:"id"`
	Asset         string          `json:"asset"`
	Kind          string          `json:"kind"`
	Scanner       string          `json:"scanner"` // first scanner that reported it
	RuleID        string          `json:"rule_id"` // canonical vuln id for dependencies (CVE > GHSA > other)
	Title         string          `json:"title"`
	File          string          `json:"file"`
	Line          *int            `json:"line"`
	PURL          *string         `json:"purl"`
	Severity      string          `json:"severity"`
	Status        string          `json:"status"` // open | fixed | ignored
	FirstSeen     time.Time       `json:"first_seen"`
	LastSeen      time.Time       `json:"last_seen"`
	LastScanID    int64           `json:"last_seen_scan_id"`
	FixedAt       *time.Time      `json:"fixed_at"`
	ReopenedAt    *time.Time      `json:"reopened_at"`    // last time a scan found it again after it was fixed
	Reopens       int             `json:"reopen_count"`   // times it came back after being fixed
	FixedIn       []string        `json:"fixed_in"`       // versions that fix it, sorted; [] = no fix known
	IgnoredReason *string         `json:"ignored_reason"` // false_positive | accepted_risk while ignored; ignore_file: by .beriteignore; vex: by a VEX statement
	IgnoredNote   *string         `json:"ignored_note"`
	IgnoredAt     *time.Time      `json:"ignored_at"`
	FP            *string         `json:"fingerprint,omitempty"`
	Sources       json.RawMessage `json:"sources"` // [{"scanner","rule_id"}], one per scanner
	Aliases       []string        `json:"aliases"` // dependency: every id and alias of its sources, sorted; [] otherwise
	VEX           json.RawMessage `json:"vex"`     // vexView: the VEX statement that applies to it now, any status; null = none
	// iac (description … references) and license fields; null / [] for other kinds
	Description *string  `json:"description"` // iac: what is wrong at this resource
	Resource    *string  `json:"resource"`    // resource address, e.g. aws_instance.app[0]; null if the check has none
	Resolution  *string  `json:"resolution"`  // how to fix it
	References  []string `json:"references"`  // URLs; [] for other kinds
	License     *string  `json:"license"`     // license kind: the flagged license, "unknown" = none found; null otherwise
	// dast fields (null for other kinds); description, resolution and references are filled too.
	URL       *string `json:"url"`       // where it was seen: one URL of its path template
	Method    *string `json:"method"`    // HTTP method; null when the tool does not say
	Parameter *string `json:"parameter"` // query/form parameter or header name; null = the response as a whole
	Evidence  *string `json:"evidence"`  // redacted response excerpt, ≤ 500 characters
	// sast fields (cwe [] and the others null for other kinds); title, description, rule_id, file, line, references too.
	CWE        []string `json:"cwe"`        // "CWE-78", sorted; [] = none given; dependency: cweMalware or none
	Snippet    *string  `json:"snippet"`    // the flagged code, redacted, ≤ 500 characters; null = none (CodeQL)
	Confidence *string  `json:"confidence"` // high | medium | low; null = not given
	// A Go dependency finding's reachability from govulncheck (source mode): true = a vulnerable symbol is
	// called, false = the module/package is used but no vulnerable symbol is called, null = unknown or not Go.
	Reachable *bool `json:"reachable"`
	// cloud fields (null for other kinds); rule_id = Prowler check id, title, description (what Prowler says about
	// this resource), resource (ARN / Azure resource id / GCP resource name), resolution (remediation), references too.
	Account    *string         `json:"account"`    // AWS account id, Azure subscription, GCP project
	Region     *string         `json:"region"`     // the resource's region / location ("global" for global services)
	Service    *string         `json:"service"`    // the provider's service (s3, ec2, iam, …)
	Compliance json.RawMessage `json:"compliance"` // {"<framework>": ["<requirement id>", …]}, as Prowler maps the check; null = none
	// dependency fields from Grype's DB, refreshed every scan; null = not rated (only OSV-Scanner reported it, or
	// another kind), never 0 or false. kev_ransomware/kev_added are null unless kev; risk is null without an EPSS.
	KEV            *bool    `json:"kev"`             // in CISA's Known Exploited Vulnerabilities catalog
	KEVRansomware  *bool    `json:"kev_ransomware"`  // KEV: known to be used in ransomware campaigns
	KEVAdded       *string  `json:"kev_added"`       // KEV: date added, YYYY-MM-DD
	EPSS           *float64 `json:"epss"`            // FIRST EPSS probability of exploitation in 30 days, 0–1
	EPSSPercentile *float64 `json:"epss_percentile"` // 0–1
	Risk           *float64 `json:"risk"`            // Grype's 0–100 risk (EPSS × severity, KEV raises it)
}

// left() cuts rows stored before maxText and maxField: Postgres then reads only the start of a long text.
const findingCols = `f.id, f.asset, f.kind, f.scanner, f.rule_id, left(f.title, 32768), left(f.file, 8192), f.line, left(f.purl, 8192),
	f.severity, f.status, f.first_seen, f.last_seen, f.last_seen_scan_id, f.fixed_at, f.reopened_at, f.reopen_count, f.fixed_in,
	f.ignored_reason, f.ignored_note, f.ignored_at, ` + fingerprintCol + `,
	(SELECT coalesce(json_agg(json_build_object('scanner', s.scanner, 'rule_id', s.rule_id) ORDER BY s.scanner), '[]')
		FROM finding_source s WHERE s.finding_id = f.id), f.aliases, f.vex, left(f.description, 32768), left(f.resource, 8192), f.resolution,
	f.refs, left(f.license, 8192), f.url, f.method, left(f.parameter, 8192), f.evidence, f.cwe, f.snippet, f.confidence, f.reachable,
	f.account, f.region, f.service, f.compliance,
	f.kev, f.kev_ransomware, to_char(f.kev_added, 'YYYY-MM-DD'), f.epss, f.epss_percentile, f.risk`

func (f *findingRow) scan(row pgx.Row) error {
	return row.Scan(&f.ID, &f.Asset, &f.Kind, &f.Scanner, &f.RuleID, &f.Title, &f.File, &f.Line, &f.PURL, &f.Severity, &f.Status,
		&f.FirstSeen, &f.LastSeen, &f.LastScanID, &f.FixedAt, &f.ReopenedAt, &f.Reopens, &f.FixedIn,
		&f.IgnoredReason, &f.IgnoredNote, &f.IgnoredAt, &f.FP, &f.Sources, &f.Aliases, &f.VEX, &f.Description, &f.Resource, &f.Resolution, &f.References, &f.License,
		&f.URL, &f.Method, &f.Parameter, &f.Evidence, &f.CWE, &f.Snippet, &f.Confidence, &f.Reachable, &f.Account, &f.Region, &f.Service, &f.Compliance,
		&f.KEV, &f.KEVRansomware, &f.KEVAdded, &f.EPSS, &f.EPSSPercentile, &f.Risk)
}

// findingFilter is what GET /v1/findings, /v1/findings.csv and /v1/findings/groups select findings by. One function reads
// it for all, so a problem's number of places and the lists of them always agree.
type findingFilter struct {
	sort  string
	where string // SQL on finding f, status left out: " AND …"
	args  []any  // the caller's own, then status, then where's
	like  bool   // where keeps one problem's findings
	copy  string // SQL on finding f: it is no place of a problem (prCopy)
	added bool   // like, asset, account or via is set: with them there are 1,536 mixes of filters, without 64
}

// filterParams are the parameters readFilter reads.
var filterParams = []string{"status", "kind", "reachable", "kev", "sort", "scan", "like", "asset", "account", "via"}

// readSeverity checks the severity parameter GET /v1/findings doesn't have; a bad one → 400 already written, ok = false.
func readSeverity(w http.ResponseWriter, r *http.Request) (severity string, ok bool) {
	severity = r.URL.Query().Get("severity")
	if severity != "" && !slices.Contains(severities, severity) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "severity must be critical, high, medium, low or info"})
		return "", false
	}
	return severity, true
}

// readFilter checks the parameters all of them take; a bad one → 400 already written, ok = false. args are the caller's
// own SQL arguments ($1 …); status is the one after them.
func readFilter(w http.ResponseWriter, r *http.Request, args ...any) (f findingFilter, ok bool) {
	status, kind, reach := r.URL.Query().Get("status"), r.URL.Query().Get("kind"), r.URL.Query().Get("reachable")
	kev, sort := r.URL.Query().Get("kev"), r.URL.Query().Get("sort")
	if !slices.Contains([]string{"", "all", "open", "fixed", "ignored"}, status) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "status must be open, fixed, ignored or all"})
		return f, false
	}
	if kind != "" && kind != "all" && !slices.Contains(Kinds, kind) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "kind must be " + strings.Join(Kinds, ", ") + " or all"})
		return f, false
	}
	if !slices.Contains([]string{"", "true", "false", "unknown"}, reach) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "reachable must be true, false or unknown"})
		return f, false
	}
	if kev != "" && kev != "true" {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "kev must be true"})
		return f, false
	}
	if sort != "" && sort != "risk" {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "sort must be risk"})
		return f, false
	}
	var ids [2]int64
	for i, name := range []string{"scan", "like"} {
		if v := r.URL.Query().Get(name); v != "" {
			id, err := strconv.ParseInt(v, 10, 64)
			if err != nil || id < 1 {
				web.JSON(w, http.StatusBadRequest, map[string]string{"error": name + " must be a positive integer"})
				return f, false
			}
			ids[i] = id
		}
	}
	asset, account, via := r.URL.Query().Get("asset"), r.URL.Query().Get("account"), r.URL.Query().Get("via")
	if v := asset + " " + account; !utf8.ValidString(v) || strings.ContainsRune(v, 0) { // Postgres refuses either in text
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "asset and account must be UTF-8 text without NUL"})
		return f, false
	}
	if !slices.Contains([]string{"", "mcp", "vex"}, via) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "via must be mcp or vex"})
		return f, false
	}
	f = findingFilter{sort: sort, args: append(args, status), like: ids[1] > 0, copy: prCopy,
		added: ids[1] > 0 || asset+account+via != ""}
	and := func(cond string, arg any) { // cond ends where its argument goes
		f.args = append(f.args, arg)
		f.where += " AND " + cond + "$" + strconv.Itoa(len(f.args))
	}
	if kind != "" && kind != "all" { // a plain predicate, so even a generic plan walks finding_kind_id for one kind
		and("f.kind = ", kind)
	}
	switch reach { // unknown = no verdict: Go findings govulncheck couldn't decide and every non-Go finding
	case "true", "false":
		f.where += " AND f.reachable = " + reach
	case "unknown":
		f.where += " AND f.reachable IS NULL"
	}
	if kev == "true" {
		f.where += " AND f.kev"
	}
	if ids[0] > 0 { // what that scan saw last: the findings no later scan of the asset has seen since
		and("f.last_seen_scan_id = ", ids[0])
	}
	if f.like {
		and("(f.kind, "+problemKey+") = (SELECT f.kind, "+problemKey+" FROM finding f WHERE f.id = ", ids[1])
		f.where += ")"
	}
	if asset != "" { // asked for by name, a PR/MR shows all its findings
		and("f.asset = ", asset)
		f.copy = "false"
	}
	if account != "" {
		and("f.account = ", account)
	}
	switch via {
	case "mcp":
		f.where += " AND " + byMCP
	case "vex":
		f.where += " AND f.ignored_reason = 'vex'"
	}
	return f, true
}

// list is the query for a page of the findings the filter picks, in its order: $1 is the last page's last id (the highest
// bigint for the first page), $2 the limit, and risk the SQL of that row's risk, which sort=risk goes on after.
func (f *findingFilter) list(cols, risk string) string {
	q := `SELECT f.id, coalesce(f.risk, -1) AS by_risk FROM finding f WHERE ($3 IN ('', 'all') OR f.status = $3)`
	order := ` ORDER BY id DESC`
	if f.sort == "risk" { // nulls last via -1 (risk is 0–100); no risk (a cursor row that is gone) ends the list
		// shortcut: no index, so a seq scan + top-N sort (26 ms on 50k findings); index (coalesce(risk, -1) DESC, id DESC) past ~1M
		q += ` AND ($1::bigint = 9223372036854775807 OR (coalesce(f.risk, -1), f.id) < (` + risk + `, $1))`
		order = ` ORDER BY by_risk DESC, id DESC`
	} else {
		q += ` AND f.id < $1`
	}
	if f.like {
		q += " AND NOT (" + f.copy + ")"
	}
	// the ids of the page first: cols then reads (and cuts) this page's rows only, not every row the sort sees
	return `SELECT ` + cols + ` FROM (` + q + f.where + order + ` LIMIT $2) p JOIN finding f USING (id)` + order
}

// uncached are a query's arguments that keep it from staying prepared on the connection, where each mix of filters would
// take 0.3 MB of the database's 256 MB.
func uncached(args []any) []any { return append([]any{pgx.QueryExecModeDescribeExec}, args...) }

// Findings handles GET /v1/findings?limit=100&before=<id>&status=open|fixed|ignored|all&kind=secret|dependency|iac|license|dast|sast|cloud|crypto|all
// &reachable=true|false|unknown&kev=true&sort=risk, newest first, each with the scanners that reported it. No status/kind
// or "all" = every one; no reachable = every one, unreachable included (nothing is hidden by default).
// kev=true keeps findings in CISA KEV; sort=risk orders by risk (highest first, not rated last), then newest
// first, and before is then the last row's id (the cursor is that row's risk + id). like=<id> keeps the places of the
// problem that finding belongs to (Groups), asset= and account= those of one asset, via=mcp|vex what an agent or VEX triaged.
func (s *Service) Findings(w http.ResponseWriter, r *http.Request) {
	limit, before, ok := page(w, r, filterParams...)
	if !ok {
		return
	}
	filter, ok := readFilter(w, r, before, limit)
	if !ok {
		return
	}
	args := filter.args
	if filter.added { // the others stay prepared: planning an ordinary list every time makes it 0.3 ms slower
		args = uncached(args)
	}
	rows, err := s.Pool.Query(r.Context(), filter.list(findingCols, `(SELECT coalesce(b.risk, -1) FROM finding b WHERE b.id = $1)`), args...)
	if err != nil {
		slog.Error("list findings", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	var f findingRow
	stream(w, rows, "findings", func() (any, error) { return &f, f.scan(rows) })
}

// Finding handles GET /v1/findings/{id}: one finding, the same object as a GET /v1/findings item.
func (s *Service) Finding(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "id must be a positive integer"})
		return
	}
	var f findingRow
	err = f.scan(s.Pool.QueryRow(r.Context(), `SELECT `+findingCols+` FROM finding f WHERE f.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		slog.Error("get finding", "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusOK, &f)
}

// triage is the change PATCH /v1/findings/{id} and PATCH /v1/findings make.
type triage struct{ Status, Reason, Note string }

// bad says what is wrong with the change, "" = nothing.
func (in triage) bad() string {
	switch {
	case in.Status != "ignored" && in.Status != "open":
		return "status must be ignored or open"
	case in.Status == "open" && (in.Reason != "" || in.Note != ""):
		return "reason and note apply only when ignoring"
	case in.Status == "ignored" && in.Reason != "false_positive" && in.Reason != "accepted_risk":
		return "reason must be false_positive or accepted_risk"
	case utf8.RuneCountInString(in.Note) > 500:
		return "note must be at most 500 characters"
	case strings.ContainsRune(in.Note, 0): // Postgres text cannot hold NUL
		return "note must not contain NUL"
	}
	return ""
}

// setTriage (SQL; $2 status, $3 reason, $4 note) is that change on the findings the condition appended to it picks by $1.
const setTriage = `UPDATE finding f SET
	status = CASE WHEN $2 = 'ignored' THEN 'ignored'
		WHEN f.status = 'ignored' THEN CASE WHEN f.fixed_at IS NOT NULL THEN 'fixed' ELSE 'open' END ELSE f.status END,
	ignored_reason = NULLIF($3, ''), ignored_note = NULLIF($4, ''), ignored_at = CASE WHEN $2 = 'ignored' THEN now() END
	WHERE `

// line is the log's line about that change of the findings ids.
func (in triage) line(ctx context.Context, s *Service, tx pgx.Tx, ids []int64) (l auth.Line, err error) {
	l = auth.Line{Action: "finding.restore", Thing: fmt.Sprintf("%d findings", len(ids)), Detail: map[string]any{"findings": ids}}
	if in.Status == "ignored" {
		l.Action, l.Detail["reason"] = "finding.ignore", in.Reason
	}
	if len(ids) == 1 {
		l.Thing, err = s.findingName(ctx, tx, ids[0])
	}
	return l, err
}

// Triage handles PATCH /v1/findings/{id} {"status": "ignored"|"open", "reason": …, "note": …}. Ignoring needs a
// reason (false_positive | accepted_risk) and takes an optional note (≤ 500 characters); "open" restores an ignored
// finding to the status it had before (fixed_at set = it was fixed and no scan has seen it since, see upsertFinding)
// and clears the three fields; an open or fixed finding stays as it is. 200 + the finding.
func (s *Service) Triage(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if !web.IsJSON(r) { // same CORS reason as Create
		web.JSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
		return
	}
	var in triage
	// 8 KiB: 500 characters fit however they are escaped (500 emoji as \u surrogate pairs ≈ 6 KB)
	if err := web.DecodeJSON(w, r, &in, 8<<10); err != nil {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": web.BadJSON(err)})
		return
	}
	if bad := in.bad(); bad != "" {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": bad})
		return
	}
	var f findingRow
	ctx := r.Context()
	err = auth.Change(ctx, s.Pool, func(tx pgx.Tx) (auth.Line, error) {
		var marked bool // "open" changes only an ignored finding, or one with the note an agent's restore left
		if err := tx.QueryRow(ctx, `SELECT status = 'ignored' OR ignored_note IS NOT NULL FROM finding WHERE id = $1 FOR NO KEY UPDATE`, id).Scan(&marked); err != nil {
			return auth.Line{}, err
		}
		if err := f.scan(tx.QueryRow(ctx, setTriage+`f.id = $1 RETURNING `+findingCols, id, in.Status, in.Reason, in.Note)); err != nil || in.Status == "open" && !marked {
			return auth.Line{}, err
		}
		return in.line(ctx, s, tx, []int64{id})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		slog.Error("triage finding", "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusOK, &f)
}

// SBOM handles GET /v1/scans/{id}/sbom: the scan's CycloneDX JSON (Syft's, or for an SBOM import Berite's normalised copy).
func (s *Service) SBOM(w http.ResponseWriter, r *http.Request) {
	s.serveBlob(w, r, "sbom.cdx.json", "application/vnd.cyclonedx+json")
}

// SARIF handles GET /v1/scans/{id}/sarif: that scan's findings as SARIF 2.1.0, one Berite run.
func (s *Service) SARIF(w http.ResponseWriter, r *http.Request) {
	s.serveBlob(w, r, "findings.sarif", "application/sarif+json")
}

// blobWriteTimeout is a download's own limit: the server's 30 seconds cut a big SBOM on a slow line. The largest one
// (maxSBOM) needs 7 minutes at 10 Mbit/s.
const blobWriteTimeout = 10 * time.Minute

// openBlob opens a per-scan file written by the worker; nil = the error is answered: 404 until the scan is done.
func (s *Service) openBlob(w http.ResponseWriter, r *http.Request, name string) *os.File {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 { // an integer id is also what keeps the path inside BlobDir
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return nil
	}
	f, err := os.Open(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(id, 10), name))
	if errors.Is(err, fs.ErrNotExist) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return nil
	}
	if err != nil { // e.g. a permission bug, which a 404 would hide
		slog.Error("open "+name, "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return nil
	}
	// The worker writes the SBOM mid-scan and a retry rewrites it: only a done scan's files are its result.
	var done bool
	err = s.Pool.QueryRow(r.Context(), `SELECT status = 'done' FROM scan WHERE id = $1`, id).Scan(&done)
	if err == nil && done {
		return f
	}
	f.Close()
	if errors.Is(err, pgx.ErrNoRows) || err == nil {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return nil
	}
	slog.Error("serve "+name, "id", id, "err", err)
	web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	return nil
}

// serveBlob streams openBlob's file as it is.
func (s *Service) serveBlob(w http.ResponseWriter, r *http.Request, name, ctype string) {
	f := s.openBlob(w, r, name)
	if f == nil {
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", ctype)
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(blobWriteTimeout)) // unsupported writers (tests) keep the server's
	if _, err := io.Copy(w, f); errors.Is(err, os.ErrDeadlineExceeded) {
		slog.Warn("download cut off: the client was too slow", "file", f.Name(), "limit", blobWriteTimeout)
	}
}

// classErr tags a scan failure with the short class stored in scan.error; the detail only goes to the log
// and job.last_error, never to API clients.
type classErr struct {
	class string
	err   error
}

func (e *classErr) Error() string { return e.err.Error() }
func (e *classErr) Unwrap() error { return e.err }

func errClass(ctx context.Context, err error) string {
	var ce *classErr
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, kube.ErrDenied): // under any call site's classErr (clone_failed, sandbox_error)
		return "sandbox_denied"
	case errors.As(err, &ce):
		return ce.class
	}
	return "internal_error"
}

// RunJob is the queue handler for JobKind.
func (s *Service) RunJob(ctx context.Context, payload []byte) error {
	var p struct {
		ScanID int64    `json:"scan_id"`
		Tools  []string `json:"tools"` // import: the SARIF runs' tool names
		Base   string   `json:"base"`  // PR/MR: its target branch, whose .beriteignore applies; "" = the default branch
		From   int64    `json:"from"`  // sbom rescan: the scan whose stored SBOM is re-matched; 0 = an upload
		// registry: queued by Rescan, so an unchanged image is not downloaded again
		Scheduled bool `json:"scheduled"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return err
	}
	s.cleanup(p.ScanID) // a crashed or killed attempt leaves its clone and copy behind
	defer s.cleanup(p.ScanID)
	var path, typ, names string
	var target, ref, image, cloud *string
	var repoID *int64
	var pr *int
	var untracked bool
	// An upload (or a rescan of its stored copy) retried after a newer one finished would fix what that one found: it
	// ends canceled, like a PR/MR's scans of older commits. A SARIF import fixes only its own tools' findings.
	tag, err := s.Pool.Exec(ctx, `UPDATE scan SET status = 'canceled', error = 'canceled', finished_at = now()
		WHERE id = $1 AND status IN ('queued', 'running') AND type IN ('import', 'sbom') AND EXISTS (SELECT 1 FROM scan n
			WHERE n.path = scan.path AND n.id > scan.id AND n.ref IS NOT DISTINCT FROM scan.ref AND n.type = scan.type AND n.status = 'done'
			AND (n.type = 'sbom' OR string_to_array(n.scanner, ',') && $2::text[]))`, p.ScanID, p.Tools)
	if err != nil {
		return fmt.Errorf("scan %d: %w", p.ScanID, err)
	} else if tag.RowsAffected() > 0 {
		slog.Info("a newer import of the same asset finished first", "id", p.ScanID)
	}
	// saving_at stays set from an earlier attempt: no cancel request ends a scan that wrote anything
	err = s.Pool.QueryRow(ctx, `UPDATE scan SET status = 'running', started_at = now(), finished_at = NULL, error = NULL
		WHERE id = $1 AND status IN ('queued', 'running') RETURNING path, include_untracked, target, ref, repo_id, pr, type, image, cloud, scanner`, p.ScanID).Scan(&path, &untracked, &target, &ref, &repoID, &pr, &typ, &image, &cloud, &names)
	// canceled while queued, or a job delivered again after its scan ended: it ends here, never run
	if errors.Is(err, pgx.ErrNoRows) {
		var isPR bool
		if err = s.Pool.QueryRow(ctx, `SELECT pr IS NOT NULL FROM scan WHERE id = $1 AND status = 'canceled'`, p.ScanID).Scan(&isPR); errors.Is(err, pgx.ErrNoRows) {
			slog.Info("scan already ended", "id", p.ScanID)
			s.feedback(ctx, p.ScanID) // the worker may have died before it; a no-op for a scan of no PR/MR
			return nil
		} else if err == nil {
			slog.Info("scan canceled before it ran", "id", p.ScanID)
			// a retry pending after a failed attempt (worker restart) may have left files and staged rows
			os.RemoveAll(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(p.ScanID, 10)))
			s.dropStaged(p.ScanID)
			if isPR {
				s.feedback(ctx, p.ScanID)
			}
			return nil
		}
	}
	if err != nil {
		return fmt.Errorf("scan %d: %w", p.ScanID, err)
	}
	if pr != nil {
		s.startFeedback(ctx, p.ScanID)
	}
	// Every attempt starts its progress at 0 of the type's checks; the ticker is the heartbeat. Each write
	// also reads the cancel flag and stops the attempt (its sandbox is removed as docker.Run returns).
	actx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	tick := time.NewTicker(heartbeat)
	tr := newTracker(planned(typ, names, cloud, image, target, ref), func(c context.Context, b []byte) error {
		var cancel bool
		err := s.Pool.QueryRow(c, "UPDATE scan SET progress = $2 WHERE id = $1 RETURNING cancel_requested_at IS NOT NULL", p.ScanID, b).Scan(&cancel)
		if cancel {
			stop(errCanceled)
		}
		return err
	}, time.Now, tick.C)
	ctx = context.WithValue(actx, trackerKey{}, tr)
	job := context.WithoutCancel(ctx) // feedback and the final status after a cancel
	err = func() (err error) {
		defer queue.Recover(&err) // a bug (e.g. in a report parser) fails this scan below like any other error
		switch {
		case typ == "import":
			err = s.runImport(ctx, p.ScanID, importAsset(path, ref), p.Tools)
		case typ == "sbom":
			err = s.runSBOM(ctx, p.ScanID, path, p.From)
		case cloud != nil:
			err = s.runCloud(ctx, p.ScanID, *cloud)
		case typ == "registry":
			err = s.runRegistry(ctx, p.ScanID, path, p.Scheduled)
		case image != nil:
			err = s.runImage(ctx, p.ScanID, *image, "")
		case target != nil:
			err = s.runDAST(ctx, p.ScanID, *target, names)
		case ref != nil:
			err = s.runRepo(ctx, p.ScanID, path, repoID, *ref, pr, p.Base)
		default:
			// Re-check: the directory could have been swapped for a symlink since the API accepted it.
			if real, rerr := Resolve(s.Root, path); rerr != nil || real != path {
				err = &classErr{"path_rejected", fmt.Errorf("path rejected: %v", rerr)}
			} else {
				err = s.run(ctx, p.ScanID, path, path, untracked, "", nil, nil)
			}
		}
		return err
	}()
	tr.close()
	tick.Stop()
	if err != nil {
		// failed is final: while a retry is pending the scan is queued again, with error saying why.
		// The queue logs err.
		class := errClass(ctx, err)
		status := "queued"
		// a retry cannot fix these (or the error says so itself: deterministic clone failures)
		if errors.Is(err, queue.ErrNoRetry) {
			status = "failed"
		} else if strings.HasPrefix(class, "vulndb_") || slices.Contains([]string{"path_rejected", "target_rejected", "dast_network", "dast_artemis", "dast_nuclei", "request_cap",
			"scanner_oom", "scanner_incomplete", "scanner_failed", "repo_deleted", "repo_rejected", "git_network", "git_unsupported", "image_missing", "image_too_large", "image_unsupported", "sbom_missing",
			"cloud_not_configured", "cloud_network", "cloud_auth", "cloud_unreachable", "sandbox_denied"}, class) ||
			class == "timeout" && target != nil { // a dast retry repeats its requests (and active checks) and hits the same limit
			err = fmt.Errorf("%w: %w", queue.ErrNoRetry, err)
			status = "failed"
		} else if queue.LastAttempt(ctx) {
			status = "failed"
		}
		var final string
		// only a scan still in flight: a lease that ran out may have let another attempt finish it
		if uerr := s.Pool.QueryRow(context.Background(), `UPDATE scan SET
			status = CASE WHEN cancel_requested_at IS NOT NULL THEN 'canceled' ELSE $3 END,
			error = CASE WHEN cancel_requested_at IS NOT NULL THEN 'canceled' ELSE $2 END,
			finished_at = CASE WHEN cancel_requested_at IS NOT NULL OR $3 = 'failed' THEN now() END
			WHERE id = $1 AND status IN ('queued', 'running') RETURNING status`, p.ScanID, class, status).Scan(&final); errors.Is(uerr, pgx.ErrNoRows) {
			slog.Info("scan already ended", "id", p.ScanID, "err", err)
			return nil
		} else if uerr != nil {
			slog.Error("mark scan failed", "id", p.ScanID, "err", uerr) // FailStale fixes it on the next worker start
		}
		if final == "canceled" { // nothing was saved (saving refuses a cancel), its files go, no retry
			slog.Info("scan canceled", "id", p.ScanID, "err", err)
			os.RemoveAll(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(p.ScanID, 10)))
			status, err = "failed", nil
		}
		if status == "failed" && typ != "scan" {
			s.dropStaged(p.ScanID)
		}
		if status == "failed" && pr != nil {
			s.feedback(job, p.ScanID)
		}
		return err
	}
	slog.Info("scan done", "id", p.ScanID)
	if pr != nil {
		s.feedback(ctx, p.ScanID)
	}
	return nil
}

// FailStale marks scans as failed whose job is gone or dead-lettered and no longer leased, e.g. when the
// last attempt's "failed" update was lost or the worker died during its last attempt.
// A scan another worker is still running keeps a live lease, so this is safe with several workers.
func (s *Service) FailStale(ctx context.Context) (int64, error) {
	rows, err := s.Pool.Query(ctx, `UPDATE scan SET status = 'failed', error = 'interrupted', finished_at = now()
		WHERE status IN ('queued', 'running') AND NOT EXISTS (SELECT 1 FROM job
			WHERE kind = $1 AND payload->>'scan_id' = scan.id::text
			AND (attempts < max_attempts OR locked_until > now()))
		RETURNING id`, JobKind)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	for _, id := range ids {
		s.cleanup(id) // its last attempt died: nothing removed its clone or copy
		s.dropStaged(id)
		s.feedback(ctx, id) // a PR/MR's status would otherwise stay pending (no-op for other scans)
	}
	return int64(len(ids)), err
}

// dropStaged deletes a failed import's staged results and SBOM components: nothing reads them again, and plain is unkeyed.
func (s *Service) dropStaged(id int64) {
	for _, t := range []string{"import_result", "import_component"} {
		tag, err := s.Pool.Exec(context.Background(), "DELETE FROM "+t+" WHERE scan_id = $1", id)
		if err != nil {
			slog.Error("drop staged "+t, "id", id, "err", err)
		} else if t == "import_component" && tag.RowsAffected() > 0 && s.BlobDir != "" {
			// its copy was never written: a file there is a past scan's with the same id, which a rescan would re-match
			os.Remove(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(id, 10), "sbom.cdx.json"))
		}
	}
}

// RemoveTokens deletes the token files a killed worker left in CloneDir; their scans' own cleanup may come much later.
// Only before the first job: it can't tell a leftover from a running clone's file.
func (s *Service) RemoveTokens() {
	ents, err := os.ReadDir(s.CloneDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) { // the first clone makes it
		slog.Error("leftover token files not deleted", "err", err)
	}
	for _, e := range ents {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".token") {
			if err := os.Remove(filepath.Join(s.CloneDir, e.Name())); err != nil {
				slog.Error("leftover token file not deleted", "err", err)
			}
		}
	}
}

// cleanup removes what an attempt of scan id leaves on disk: the clone, its token file and the tracked-files copy.
func (s *Service) cleanup(id int64) {
	n := strconv.FormatInt(id, 10)
	if s.CloneDir != "" {
		os.RemoveAll(filepath.Join(s.CloneDir, n))
		os.Remove(filepath.Join(s.CloneDir, n+".token"))
		os.Remove(filepath.Join(s.CloneDir, n+".ca.token"))
	}
	if s.BlobDir != "" {
		os.RemoveAll(filepath.Join(s.BlobDir, "scans", n, "src"))
		os.Remove(filepath.Join(s.BlobDir, "scans", n, "image.tar"))
		os.RemoveAll(filepath.Join(s.BlobDir, "scans", n, "fetch"))
		os.RemoveAll(filepath.Join(s.BlobDir, "scans", n, "tmp"))
		os.RemoveAll(filepath.Join(s.BlobDir, "scans", n, "layers"))             // the unpacked image, secrets included
		os.RemoveAll(filepath.Join(s.BlobDir, "scans", n, "prowler"))            // Prowler's report and log
		os.RemoveAll(filepath.Join(s.BlobDir, "scans", n, "kubescape"))          // Kubescape's report: whole cluster objects, passwords in env values included
		os.RemoveAll(filepath.Join(s.BlobDir, "scans", n, "vue"))                // the script blocks of Vue components
		tmps, _ := filepath.Glob(filepath.Join(s.BlobDir, "scans", n, ".tmp-*")) // writeFile's, if an attempt died mid-write
		for _, t := range tmps {
			os.Remove(t)
		}
	}
}

// Rekey replaces legacy unkeyed fingerprints with keyed ones once FPKey is set. The keyed value is an
// HMAC of the legacy one, so no raw secret is needed. A legacy row whose keyed twin already exists (the key
// was unset for a while) is a duplicate of it and is deleted. Without FPKey it blanks stored exports' unkeyed
// values instead (blankUnkeyed).
func (s *Service) Rekey(ctx context.Context) (int, error) {
	if s.FPKey == nil {
		return 0, s.blankUnkeyed(ctx)
	}
	// Each scan's findings.sarif holds fingerprintCol's value from scan time: key its plain values (64 hex digits;
	// h1: ones stay) before the rows, so a start cut short redoes the files while rows are still unkeyed.
	var legacy bool
	if err := s.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM finding WHERE key NOT LIKE 'h1:%')`).Scan(&legacy); err != nil {
		return 0, err
	}
	if legacy && s.BlobDir != "" {
		if err := s.fixSARIFs(func(plain []string) (map[string]string, error) {
			to := make(map[string]string, len(plain))
			for _, v := range plain {
				to[v] = s.fingerprint(v[:64]) + v[64:]
			}
			return to, nil
		}); err != nil {
			return 0, err
		}
	}
	total := 0
	// the merged sources' own keys first (same form as a finding key; no uniqueness to keep)
	for {
		rows, err := s.Pool.Query(ctx, `SELECT DISTINCT src_key FROM finding_source WHERE src_key NOT LIKE 'h1:%' LIMIT 500`)
		if err != nil {
			return 0, err
		}
		old, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return 0, err
		}
		if len(old) == 0 {
			break
		}
		keyed := make([]string, len(old))
		for i, k := range old {
			n := min(len(k), 64)
			keyed[i] = s.fingerprint(k[:n]) + k[n:]
		}
		if _, err := s.Pool.Exec(ctx, `UPDATE finding_source fs SET src_key = r.key FROM unnest($1::text[], $2::text[]) r(old, key)
			WHERE fs.src_key = r.old`, old, keyed); err != nil {
			return 0, err
		}
	}
	for {
		rows, err := s.Pool.Query(ctx, `SELECT id, key FROM finding WHERE key NOT LIKE 'h1:%' ORDER BY id LIMIT 500`)
		if err != nil {
			return total, err
		}
		batch := &pgx.Batch{}
		var id int64
		var key string
		if _, err := pgx.ForEachRow(rows, []any{&id, &key}, func() error {
			n := min(len(key), 64) // a PR's or branch's key is the plain 64-hex key + "#pr/<n>" or "@<branch>": key only the plain part
			batch.Queue(`WITH dup AS (DELETE FROM finding WHERE id = $1 AND EXISTS (SELECT 1 FROM finding WHERE key = $2) RETURNING id)
				UPDATE finding SET key = $2 WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM dup)`, id, s.fingerprint(key[:n])+key[n:])
			return nil
		}); err != nil {
			return total, err
		}
		if batch.Len() == 0 {
			return total, nil
		}
		if err := s.Pool.SendBatch(ctx, batch).Close(); err != nil {
			return total, err
		}
		total += batch.Len()
	}
}

// blankUnkeyed: without FPKey, the findings.sarif files written before fingerprintCol hid unkeyed secret, sast and iac
// values still serve them, guessable offline. Blank those once (a marker in the scans folder says it is done), and
// any value no finding has any more; the other kinds' values stay.
func (s *Service) blankUnkeyed(ctx context.Context) error {
	done := filepath.Join(s.BlobDir, "scans", ".unkeyed-blanked")
	if _, err := os.Stat(done); s.BlobDir == "" || err == nil {
		return nil
	}
	if err := s.fixSARIFs(func(plain []string) (map[string]string, error) {
		rows, _ := s.Pool.Query(ctx, `SELECT key FROM finding WHERE key = ANY($1) AND kind NOT IN ('secret', 'sast', 'iac')`, plain)
		keep, err := pgx.CollectRows(rows, pgx.RowTo[string])
		to := make(map[string]string, len(keep))
		for _, k := range keep {
			to[k] = k
		}
		return to, err
	}); err != nil {
		return err
	}
	if err := os.WriteFile(done, nil, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) { // no scans folder: none to blank
		return err
	}
	return nil
}

// fixSARIFs rewrites the plain fingerprints (64 hex digits, then a PR's or branch's suffix) in each scan's
// findings.sarif: fix maps each batch of them to their new value; one it leaves out is blanked.
func (s *Service) fixSARIFs(fix func(plain []string) (map[string]string, error)) error {
	sarifs, _ := filepath.Glob(filepath.Join(s.BlobDir, "scans", "*", "findings.sarif"))
	const fpTag = `"` + sarif.FingerprintKey + `":"`
	plainFP := func(v string) (string, bool) { // v: the text after fpTag
		n := strings.IndexByte(v, '"')
		return v[:max(n, 0)], n >= 64 && strings.Trim(v[:64], "0123456789abcdef") == ""
	}
	for _, p := range sarifs {
		in, err := os.Open(p)
		if err == nil {
			err = writeFile(p, func(w io.Writer) error {
				br := bufio.NewReader(in)
				for eof := false; !eof; {
					var lines [][]string // each split at fpTag
					var plain []string
					for len(lines) < 500 && !eof {
						line, err := br.ReadString('\n') // sarif.Write puts one result per line
						if eof = err == io.EOF; err != nil && !eof {
							return err
						}
						parts := strings.Split(line, fpTag)
						for _, v := range parts[1:] {
							if fp, ok := plainFP(v); ok {
								plain = append(plain, fp)
							}
						}
						lines = append(lines, parts)
					}
					to, err := fix(plain)
					if err != nil {
						return err
					}
					for _, parts := range lines {
						for i, v := range parts[1:] {
							if fp, ok := plainFP(v); ok {
								parts[i+1] = to[fp] + v[len(fp):]
							}
						}
						if _, err := io.WriteString(w, strings.Join(parts, fpTag)); err != nil {
							return err
						}
					}
				}
				return nil
			})
			in.Close()
		}
		if err == nil {
			err = os.Chmod(p, 0o640) // as writeSARIF: the api reads it through the group bit
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) { // gone: the scan was deleted meanwhile
			return fmt.Errorf("fingerprints in %s: %w", p, err)
		}
	}
	return nil
}

// upsertFinding inserts or refreshes one finding and the source row of the scanner reporting it ($4), so a
// finding two scanners report gets two finding_source rows. 0 / "" / nil for line / purl / fixed_in store
// NULL / NULL / {}. An ignored finding stays ignored: only 'fixed' flips back to open. Seen again means not
// fixed, so fixed_at is cleared (for an ignored finding too: Triage's restore reads it). A code finding reported by a
// second scanner in the same scan (mergeSAST), or a secret both secrets scanners report, keeps the higher severity
// (code: and every CWE and reference); a source whose
// own key ($38) is not the finding's keeps it in src_key. Arguments: upArgs.
const upsertFinding = `WITH f AS (
	INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, line, severity, purl, first_seen_scan_id, last_seen_scan_id, fixed_in,
		description, resource, resolution, refs, license, url, method, parameter, evidence, cwe, snippet, confidence, reachable,
		account, region, service, compliance, kev, kev_ransomware, kev_added, epss, epss_percentile, risk, aliases, versions)
	VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8::int, 0), $9, NULLIF($10, ''), $11, $11, coalesce($13::text[], '{}'),
		NULLIF($14, ''), NULLIF($15, ''), NULLIF($16, ''), coalesce($17::text[], '{}'), NULLIF($18, ''),
		NULLIF($19, ''), NULLIF($20, ''), NULLIF($21, ''), NULLIF($22, ''), coalesce($23::text[], '{}'), NULLIF($24, ''), NULLIF($25, ''), $26::boolean,
		NULLIF($27, ''), NULLIF($28, ''), NULLIF($29, ''), NULLIF($30, '')::jsonb,
		$31::boolean, $32::boolean, NULLIF($33, '')::date, $34::float8, $35::float8, $36::float8, coalesce($37::text[], '{}'), $39::text[])
	ON CONFLICT (key) DO UPDATE SET last_seen = now(), last_seen_scan_id = EXCLUDED.last_seen_scan_id,
		-- an iac finding Opengrep joins in the scan Trivy reported it keeps Trivy's line and text, and gets
		-- Opengrep's code; it keeps its resource (part of Trivy's key) when only Opengrep reports it
		line = CASE WHEN finding.kind = 'iac' AND finding.last_seen_scan_id = EXCLUDED.last_seen_scan_id THEN finding.line ELSE EXCLUDED.line END,
		title = CASE WHEN finding.kind = 'iac' AND finding.last_seen_scan_id = EXCLUDED.last_seen_scan_id THEN finding.title ELSE EXCLUDED.title END,
		file = EXCLUDED.file, purl = EXCLUDED.purl,
		severity = CASE WHEN finding.kind IN ('sast', 'iac', 'secret') AND finding.last_seen_scan_id = EXCLUDED.last_seen_scan_id
			AND array_position(ARRAY['info', 'low', 'medium', 'high', 'critical'], finding.severity) >
				array_position(ARRAY['info', 'low', 'medium', 'high', 'critical'], EXCLUDED.severity)
			THEN finding.severity ELSE EXCLUDED.severity END,
		fixed_in = EXCLUDED.fixed_in,
		description = CASE WHEN finding.kind = 'iac' AND finding.last_seen_scan_id = EXCLUDED.last_seen_scan_id
			THEN coalesce(finding.description, EXCLUDED.description) ELSE EXCLUDED.description END,
		resource = CASE WHEN finding.kind = 'iac' THEN coalesce(EXCLUDED.resource, finding.resource) ELSE EXCLUDED.resource END,
		resolution = CASE WHEN finding.kind = 'iac' AND finding.last_seen_scan_id = EXCLUDED.last_seen_scan_id
			THEN coalesce(finding.resolution, EXCLUDED.resolution) ELSE EXCLUDED.resolution END,
		license = EXCLUDED.license,
		refs = CASE WHEN finding.kind IN ('sast', 'iac') AND finding.last_seen_scan_id = EXCLUDED.last_seen_scan_id
			THEN ARRAY(SELECT DISTINCT unnest(finding.refs || EXCLUDED.refs) ORDER BY 1) ELSE EXCLUDED.refs END,
		url = EXCLUDED.url, method = EXCLUDED.method, parameter = EXCLUDED.parameter, evidence = EXCLUDED.evidence,
		cwe = CASE WHEN finding.kind IN ('sast', 'iac') AND finding.last_seen_scan_id = EXCLUDED.last_seen_scan_id
			THEN ARRAY(SELECT DISTINCT unnest(finding.cwe || EXCLUDED.cwe) ORDER BY 1) ELSE EXCLUDED.cwe END,
		snippet = CASE WHEN finding.kind = 'iac' AND finding.last_seen_scan_id = EXCLUDED.last_seen_scan_id
			THEN coalesce(finding.snippet, EXCLUDED.snippet) ELSE EXCLUDED.snippet END,
		confidence = CASE WHEN finding.kind = 'iac' AND finding.last_seen_scan_id = EXCLUDED.last_seen_scan_id
			THEN coalesce(finding.confidence, EXCLUDED.confidence) ELSE EXCLUDED.confidence END,
		reachable = EXCLUDED.reachable,
		account = EXCLUDED.account, region = EXCLUDED.region, service = EXCLUDED.service, compliance = EXCLUDED.compliance,
		-- refreshed on every scan (EPSS changes daily)
		kev = EXCLUDED.kev, kev_ransomware = EXCLUDED.kev_ransomware, kev_added = EXCLUDED.kev_added,
		epss = EXCLUDED.epss, epss_percentile = EXCLUDED.epss_percentile, risk = EXCLUDED.risk, aliases = EXCLUDED.aliases,
		versions = EXCLUDED.versions,
		status = CASE WHEN finding.status = 'fixed' THEN 'open' ELSE finding.status END,
		fixed_at = NULL,
		-- a fixed finding that comes back is reopened, not silently open again
		reopened_at = CASE WHEN finding.status = 'fixed' THEN now() ELSE finding.reopened_at END,
		reopen_count = finding.reopen_count + (finding.status = 'fixed')::int,
		reopened_scan_id = CASE WHEN finding.status = 'fixed' THEN EXCLUDED.last_seen_scan_id ELSE finding.reopened_scan_id END
	RETURNING id)
INSERT INTO finding_source (finding_id, scanner, rule_id, last_seen_scan_id, src_key) SELECT id, $4, $12, $11, NULLIF(NULLIF($38, ''), $1) FROM f
ON CONFLICT (finding_id, scanner) DO UPDATE SET rule_id = EXCLUDED.rule_id, last_seen_scan_id = EXCLUDED.last_seen_scan_id,
	src_key = EXCLUDED.src_key`

// sameDir reports whether path (not following a final symlink) is still the directory opened as root.
func sameDir(root *os.Root, path string) bool {
	a, err := root.Stat(".")
	if err != nil {
		return false
	}
	b, err := os.Lstat(path)
	return err == nil && b.IsDir() && os.SameFile(a, b)
}

// maxSBOM caps the SBOM Syft may write for one scan; a repo crafted to blow up the SBOM fails the scan instead.
const maxSBOM = 512 << 20

const syftOOMReason = "The dependency catalog (Syft) ran out of memory, so no dependency or license was checked and earlier findings stay open"

// Sandbox runs one scanner sandbox at a time: *docker.Client (compose) and *kube.Client (BERITE_SANDBOX=kubernetes).
type Sandbox interface {
	Run(ctx context.Context, s docker.Spec, stdout func(io.Reader) error) (exit int, stderr string, err error)
	Internal(ctx context.Context, network string) (bool, error)
	Members(ctx context.Context, network string) ([]docker.Member, error)
	RemoveLeftovers(ctx context.Context) (int, error)
}

// sandbox is the Sandbox the worker runs scanners in: Docker unless one is set.
func (s *Service) sandbox() Sandbox {
	if s.Sandbox != nil {
		return s.Sandbox
	}
	return s.Docker
}

// hostOf is the host name of a proxy or target URL, for docker.Spec.Hosts; none for "" or an unparsable URL.
func hostOf(raw string) []string {
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		return []string{u.Hostname()}
	}
	return nil
}

// sandboxed runs one scanner image with spec, streams its stdout into parse and checks its exit code.
func (s *Service) sandboxed(ctx context.Context, sc *scanner, spec docker.Spec, parse func(io.Reader) error) error {
	spec.Image, spec.Cmd, spec.Env, spec.Memory = cmp.Or(s.Images[sc.name], sc.image), sc.cmd, sc.env, sc.memory
	exit, stderr, err := s.sandbox().Run(ctx, spec, parse)
	// stderr can quote the target's responses (cookies, tokens) into the worker log.
	msg := redact(stderr)
	if errors.Is(err, docker.ErrOOMKilled) { // the sandbox's memory cap: a retry would hit it again
		return &classErr{"scanner_oom", fmt.Errorf("%s killed at its memory limit: %s", sc.name, msg)}
	}
	if ce := (*classErr)(nil); errors.As(err, &ce) && ce.class == "scanner_oom" { // a child killed, said by the tool
		return err
	}
	// A failed exit explains a parse error (e.g. EOF on empty output) better than the parse error does.
	if exit != 0 && !slices.Contains(sc.exits, exit) {
		class := "scanner_failed"
		if sc.failed != nil { // on the raw tail: redact cuts msg to its head
			class = cmp.Or(sc.failed(exit, stderr), class)
		}
		return &classErr{class, fmt.Errorf("%s exited %d: %s", sc.name, exit, msg)}
	}
	if err != nil {
		var ce *classErr
		if !errors.As(err, &ce) {
			err = &classErr{"sandbox_error", fmt.Errorf("%s: %w", sc.name, err)}
		}
		return err
	}
	if sc.done != nil {
		return sc.done(stderr)
	}
	return nil
}

// run scans the directory src and stores its findings on asset (src itself, or a repo URL for a clone). A PR/MR
// scan (suffix "#pr/<n>") stores them on asset+suffix with key+suffix, so fork code never lands in the repo's own
// findings and feedback can still tell what the base has. baseIgnore (PR/MR scans): the target branch's
// .beriteignore (and the default branch's), each with its own tree, used instead of src's own, so a PR cannot hide
// its own findings; nil = src's. def (a scan of a repo ref other than the default branch): the default branch's
// .beriteignore, which src's own must equal to skip the 50 % check (ownIgnore); nil = src's skips it.
func (s *Service) run(ctx context.Context, scanID int64, asset, src string, untracked bool, suffix string, baseIgnore []ignoreSrc, def *ignoreSrc) error {
	// No vuln data, no scan: a dependency scan must never pass silently without it.
	if err := CheckVulnDB(s.VulnDB, s.VulnDBMaxAge, time.Now()); err != nil {
		return err
	}
	dbUser, err := owner(s.VulnDB)
	if err != nil {
		return &classErr{"vulndb_missing", err}
	}
	root, err := os.OpenRoot(src)
	if err != nil {
		return &classErr{"path_rejected", err}
	}
	defer root.Close()
	// Run the scanner as the owner of the scanned dir so it reads what the owner can (a fixed "nobody"
	// silently misses 0600 files); root-owned dirs fall back to nobody, never root.
	user := "65534:65534"
	if fi, err := root.Stat("."); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			user = runAs(st)
		}
	}
	blob := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(scanID, 10))
	if err := os.MkdirAll(blob, 0o750); err != nil {
		return err
	}
	// dir/droot is what the scanners see: src itself, or in a git work tree a copy of its tracked files.
	dir, droot := src, root
	var tracked []string // nil: the scanners see everything under src
	if !untracked {
		cp := filepath.Join(blob, "src")
		if tracked, err = copyTracked(root, cp, os.Getuid() == 0, cmp.Or(s.RepoMaxFiles, 300_000), cmp.Or(s.RepoMaxBytes, 2<<30)); err != nil {
			if ce := (*classErr)(nil); !errors.As(err, &ce) {
				err = &classErr{"git_copy_failed", err}
			}
			return err
		}
		if tracked != nil {
			if droot, err = os.OpenRoot(cp); err != nil {
				return err
			}
			defer droot.Close()
			dir, user = cp, "65534:65534"
			if uid := os.Getuid(); uid != 0 {
				user = fmt.Sprintf("%d:%d", uid, os.Getgid()) // the copy is 0600, owned by the worker
			}
		}
	}
	// A clone has no untracked files: the scan saw the whole repo at that commit. Dropped now, not after the scanners:
	// at the file cap the names take tens of MiB.
	if asset != src {
		tracked = nil
	}
	// The daemon resolves bind sources by path after our checks. If dir is no longer the one we
	// opened, the sandbox may hold another tree: store nothing. Residual race: documented.
	checkDir := func() error {
		if !sameDir(droot, dir) {
			return &classErr{"path_rejected", errors.New("scan dir changed after it was checked")}
		}
		return nil
	}

	raw := 0
	queueUpsert, flush := s.upserter(ctx, scanID, suffix, asset+suffix)

	// 1. Secrets: Gitleaks and Betterleaks on the dir; a secret both report has one key, so it is one finding.
	spec, err := sandbox(&gitleaks, dir, user, droot)
	if err != nil {
		return err
	}
	secretGaps, err := s.runSecrets(ctx, blob, spec, droot, checkDir, func(sc *scanner, res *sarif.Result) error {
		f := normalize(sc, asset, droot, res)
		raw++
		return queueUpsert(up{key: s.fingerprint(f.key), kind: sc.kind, scanner: sc.name, ruleID: f.ruleID, title: f.title,
			file: f.file, line: f.line, severity: f.severity})
	})
	if err != nil {
		return err
	}

	// 2. SBOM: Syft on the dir, streamed to the blob dir with the stdlib version fixed for the matchers.
	sbom := filepath.Join(blob, "sbom.cdx.json")
	tmpfs := docker.Tmp
	sy := syft
	steps(ctx).start(sy.title)
	sy.cmd = append(slices.Clip(syft.cmd), "--source-name="+filepath.Base(asset)) // the asset, not the /src mount; "=" so a dir named "-x" stays a value
	var depGaps []coverageGap
	depOOM := false // Syft ran out of memory
	if err := writeFile(sbom, func(w io.Writer) error {
		spec := docker.Spec{User: user, Mounts: []docker.Mount{{Type: "bind", Source: dir, Target: "/src", ReadOnly: true}, tmpfs}}
		sc := s.goModCache(sy, &spec)
		return s.sandboxed(ctx, sc, spec, func(r io.Reader) error {
			if err := checkDir(); err != nil {
				return err
			}
			fix := &stdlibFix{w: w}
			if n, err := io.Copy(fix, io.LimitReader(r, maxSBOM+1)); err != nil || n > maxSBOM {
				return &classErr{"scanner_failed", fmt.Errorf("syft: SBOM over %d bytes or unreadable: %v", maxSBOM, err)}
			}
			return fix.flush()
		})
	}); errClass(ctx, err) == "scanner_oom" {
		// One crafted file (a jar bomb, a 100k-package lockfile) must not fail the whole scan, and a rerun
		// would OOM the same way. No SBOM: skip the matchers and Grant, keep their findings open.
		depOOM = true
		steps(ctx).end(sy.title)
		steps(ctx).skip(govulncheck.title, grype.title, osv.title, grant.title)
		depGaps = []coverageGap{
			{File: ".", Check: "vulnerabilities", Count: 1, Examples: []string{"killed at its memory limit"}, Reason: syftOOMReason},
			{File: ".", Check: "licenses", Count: 1, Examples: []string{"killed at its memory limit"}, Reason: syftOOMReason}}
	} else if err != nil {
		return err
	}
	var reachGaps, osvGaps, eolGaps []coverageGap
	if !depOOM {
		// The matchers run as the DB owner, maybe not the worker's uid; the file alone is bind-mounted, the dir stays 0750.
		if err := os.Chmod(sbom, 0o644); err != nil {
			return err
		}
		if err := s.spdx(ctx, blob, ""); err != nil {
			return err
		}
		steps(ctx).end(sy.title)

		// 3. Vulnerabilities: Grype and OSV-Scanner (on the packages it can match) both match that SBOM, offline, against the
		// read-only DB. An OSV-Scanner failure leaves osvGaps. Go findings get govulncheck's reachability.
		reach, rg, err := s.reachability(ctx, dir, droot, user, checkDir)
		if err != nil {
			return err
		}
		depRaw, og, eg, err := s.matchDeps(ctx, sbom, dbUser, asset, queueUpsert, reach)
		if err != nil {
			return err
		}
		raw += depRaw
		reachGaps, osvGaps, eolGaps = rg, og, eg
	}

	// 4. IaC misconfigurations: Trivy config on the dir, offline, with the checks bundle from dbupdate.
	// Fingerprint: asset + check id + file + resource address; no line, so edits above don't reopen it.
	tv := trivy
	spec = docker.Spec{User: user, Mounts: []docker.Mount{{Type: "bind", Source: dir, Target: "/src/" + trivyRepo, ReadOnly: true},
		{Type: "bind", Source: filepath.Join(s.VulnDB, "trivy"), Target: "/cache", ReadOnly: true}, tmpfs}}
	var iacs []iacReport // held for the per-fingerprint merge; parseTrivy caps them
	checks := 0
	unread, tf, err := s.trivyUnread(ctx, asset+suffix, droot)
	if err != nil {
		return err
	}
	tvLog := &trivyLog{tf: tf, bad: map[string]bool{}}
	spec.Stderr = tvLog
	steps(ctx).start(tv.title)
	var tvOver *overCap // a cut report could end on a whole Result and pass as complete: Trivy is blind instead
	if err := s.sandboxed(ctx, &tv, spec, func(r io.Reader) error {
		if err := checkDir(); err != nil {
			return err
		}
		var err error
		checks, err = parseTrivy(r, func(m iacReport) { iacs = append(iacs, m) }, func(f string) { delete(unread, f) })
		return err
	}); errors.As(err, &tvOver) {
		iacs, checks = nil, -1
	} else if err != nil {
		return err
	}
	if checks == 0 {
		if err := s.iacBlind(ctx, asset+suffix, droot); err != nil {
			return err
		}
	}
	iacGaps, err := trivyIgnoreGaps(ctx, droot)
	if err != nil {
		return err
	}
	var tfOpen []string // Terraform files whose findings stay open because of a broken file in their folder
	if tvOver != nil {
		iacGaps = append(iacGaps, coverageGap{File: ".", Check: "iac", Count: 1, Examples: []string{tvOver.what}, Reason: fmt.Sprintf(capGapReason, tv.title, tvOver.what)})
	} else if checks > 0 { // with 0 checks, iacBlind has failed the scan for any of them
		held := heldGaps{list: iacGaps}
		for _, f := range slices.Sorted(maps.Keys(unread)) {
			held.add(coverageGap{File: f, Check: "iac", Examples: []string{}, Reason: trivyUnreadReason})
		}
		for _, f := range slices.Sorted(maps.Keys(tvLog.bad)) {
			held.add(coverageGap{File: f, Check: "iac", Examples: []string{}, Reason: trivyTFReason})
			tfOpen = append(tfOpen, tf[path.Dir(f)]...)
			delete(tf, path.Dir(f)) // once per folder
		}
		iacGaps = held.list
	}
	steps(ctx).end(tv.title)
	raw += len(iacs)
	spans := map[string][]iacSpan{} // file → this scan's Trivy findings, for Opengrep's IaC reports to join
	for _, m := range mergeIaC(iacs) {
		k := s.fingerprint(key("iac", asset, m.ruleID, m.file, m.resource))
		spans[m.file] = append(spans[m.file], iacSpan{key: k, check: m.ruleID, from: m.line, to: m.end})
		if err := queueUpsert(up{key: k, kind: "iac", scanner: tv.name,
			ruleID: m.ruleID, title: m.title, file: m.file, line: m.line, severity: m.severity,
			description: m.message, resource: m.resource, resolution: m.resolution, refs: m.refs}); err != nil {
			return err
		}
	}

	// 5. Licenses: Grant on the same SBOM (no second catalog), Berite's policy. Fingerprint: asset + versionless purl + license.
	var licGaps []coverageGap
	var unsure []int64 // earlier findings this scan can't call fixed
	grantOver := false // Grant's reports were over maxGrantHeld: Grant is blind for the scan
	if !depOOM {
		f, err := os.Open(sbom)
		if err != nil {
			return err
		}
		idx, err := readSBOM(f)
		f.Close()
		if err != nil { // what was read is kept; coverage counts the rest as unchecked
			slog.Warn("read SBOM", "id", scanID, "err", err)
		}
		gr := grant
		spec = docker.Spec{User: user, Mounts: []docker.Mount{{Type: "bind", Source: sbom, Target: "/in/sbom.cdx.json", ReadOnly: true}, tmpfs}}
		// shortcut: all reports are held until the per-file policy can decide; one small struct per package.
		var reps []licReport
		steps(ctx).start(gr.title)
		if err := s.sandboxed(ctx, &gr, spec, func(r io.Reader) (err error) {
			reps, grantOver, err = heldGrant(r)
			return err
		}); err != nil {
			return err
		}
		steps(ctx).end(gr.title)
		var hits []licHit
		hits, licGaps = licenseFindings(reps, idx.licensed, s.LicenseDeny, ownPackages(droot, reps))
		if len(licGaps) > 0 {
			listed := newListedLicenses()
			for _, l := range reps {
				listed.add(l.file, licensePURL(idx.purlOf(l), l), l, idx.licensed)
			}
			if unsure, err = s.unsureFindings(ctx, asset+suffix, []string{"license"}, listed.lost); err != nil {
				return err
			}
		}
		if grantOver {
			what := fmt.Sprintf("report was over %d MB to hold", maxGrantHeld>>20)
			licGaps = append(licGaps, coverageGap{File: ".", Check: "licenses", Count: 1, Examples: []string{what}, Reason: fmt.Sprintf(capGapReason, gr.title, what)})
		}
		for i, g := range licGaps {
			if g.Ecosystem == "Go" {
				licGaps[i].Fix = s.goFix()
				if s.GoModCache != "" {
					licGaps[i].Reason = goLicenseMissingReason
				}
			}
		}
		for _, l := range hits {
			raw++
			if err := queueUpsert(s.licenseUp(asset, idx.purlOf(l.licReport), l)); err != nil {
				return err
			}
		}
		var unknown unknownVersions
		if depGaps, unknown, err = coverageGaps(ctx, droot, idx); err != nil {
			return err
		}
		ids, err := s.unsureFindings(ctx, asset+suffix, []string{"dependency", "license"}, unknown.covers)
		if err != nil {
			return err
		}
		unsure = append(unsure, ids...)
	}
	// 6. SAST: Bandit on Python files, gosec on Go files; what they could not check at all stays open. Opengrep's
	// reports on IaC files join Trivy's findings (spans).
	sastRaw, codeGaps, blind, untyped, notReported, err := s.runSAST(ctx, asset, suffix, dir, filepath.Join(blob, "vue"), user, droot, checkDir, spans, queueUpsert)
	if err != nil {
		return err
	}
	if _, err := s.Pool.Exec(ctx, "UPDATE scan SET sast_not_reported = $2 WHERE id = $1", scanID, notReported); err != nil {
		return err
	}
	raw += sastRaw
	if err := s.saving(ctx, scanID); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	// VEX first, so a per-CVE statement wins over a .beriteignore path pattern. A PR/MR scan reads the VEX files of
	// the same branches as its .beriteignore, never its own.
	var vexTrees [][]vexFile
	for _, b := range baseIgnore {
		vexTrees = append(vexTrees, b.vex)
	}
	if baseIgnore == nil {
		own := readVEXFiles(droot)
		for _, name := range []string{vexFileName, vexDirName} { // copyTracked skips symlinks: one is still refused
			if fi, err := root.Lstat(name); droot != root && err == nil && fi.Mode()&fs.ModeSymlink != 0 {
				own = append(own, vexFile{name: name, err: errors.New("a symlink, not a regular file or folder")})
			}
		}
		vexTrees = [][]vexFile{own}
	}
	vexGaps, err := s.scanVEX(ctx, scanID, asset, asset+suffix, vexTrees)
	if err != nil {
		return err
	}
	// .beriteignore: a PR/MR scan's comes from its target branch (baseIgnore), never its own, and its share from that
	// branch's tree; else the tree's, as the scanners saw it (a tracked-only scan: the tracked copy).
	srcs := baseIgnore
	if srcs == nil {
		srcs = []ignoreSrc{ownIgnore(root, droot, def)}
	}
	ignoreGaps, err := s.applyIgnoreFile(ctx, scanID, asset+suffix, srcs...)
	if err != nil {
		return err
	}
	if depOOM {
		for _, sc := range []string{grype.name, osv.name, grant.name} {
			blind[sc] = []string{"."}
		}
	}
	if grantOver {
		blind[grant.name] = []string{"."}
	}
	for _, g := range depGaps {
		if g.blind {
			for _, sc := range []string{grype.name, osv.name, grant.name} {
				blind[sc] = append(blind[sc], g.File)
			}
		}
	}
	blind[tv.name] = append(blind[tv.name], tfOpen...)
	for _, g := range iacGaps {
		if g.blind { // its ignore hides findings in other files too
			g.File = "."
		}
		blind[tv.name] = append(blind[tv.name], g.File)
	}
	for _, g := range secretGaps {
		blind[g.Scanner] = []string{"."}
	}
	if err := s.keepOpen(ctx, scanID, asset+suffix, blind); err != nil {
		return err
	}
	if err := s.keepOSVOpen(ctx, scanID, asset+suffix, osvGaps); err != nil {
		return err
	}
	ids, err := s.untypedFindings(ctx, scanID, asset+suffix, droot, untyped, codeGaps)
	if err != nil {
		return err
	}
	if err := s.keepUnsure(ctx, scanID, append(unsure, ids...)); err != nil {
		return err
	}
	if err := s.writeSARIF(ctx, scanID, filepath.Join(blob, "findings.sarif"), eolGaps...); err != nil {
		return err
	}
	if tracked != nil { // a file git rm'd or git mv'd is in no index: its open findings join the check, the scan saw it gone
		if tracked, err = s.goneFiles(ctx, asset+suffix, root, tracked); err != nil {
			return err
		}
	}
	return s.finish(ctx, scanID, asset+suffix, raw, tracked, slices.Concat(secretGaps, depGaps, osvGaps, eolGaps, licGaps, codeGaps, reachGaps, vexGaps, ignoreGaps, iacGaps))
}

// licensePURL is purl, the SBOM's of the package Grant reported as l. shortcut: a package missing from the SBOM index gets
// a rough purl; Grant reads that same SBOM, so it is not expected.
func licensePURL(purl string, l licReport) string {
	return cmp.Or(purl, "pkg:"+l.typ+"/"+l.name+"@"+l.version)
}

// licenseUp is the license finding of policy hit l on asset; purl is the package's from the SBOM ("" = unknown).
func (s *Service) licenseUp(asset, purl string, l licHit) up {
	lic, title := cmp.Or(l.license, "unknown"), "No license found for "+l.name
	if l.rule == "license-denied" {
		title = l.license + " is on the license deny list (" + l.name + ")"
	}
	purl = licensePURL(purl, l.licReport)
	return up{key: s.fingerprint(key("license", asset, versionless(purl), lic)), kind: "license", scanner: grant.name,
		ruleID: l.rule, title: title, file: l.file, severity: l.severity, purl: purl, license: lic}
}

// upserter queues finding upserts of scan scanID on asset (keys get suffix); flush sends them, 1,000 or about 1 MiB per
// batch, in one transaction. Nothing is sent before flush, which runs after saving (so a canceled scan wrote no
// finding). The queue waits in an unlinked file under BlobDir, not in memory: 20,000 findings under ~3 KB paths alone
// are over the worker's 64 MiB.
func (s *Service) upserter(ctx context.Context, scanID int64, suffix, asset string) (queue func(up) error, flush func() error) {
	var f *os.File
	var w *bufio.Writer
	var enc *gob.Encoder
	n := 0
	flush = func() error {
		if n == 0 {
			return nil
		}
		defer func() { f.Close(); f, n = nil, 0 }()
		if err := w.Flush(); err != nil {
			return err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		dec := gob.NewDecoder(bufio.NewReader(f))
		// One transaction: a save that fails partway keeps none of the scan's findings, never half of them.
		// shortcut: VEX, .beriteignore and finish commit on their own after it; give the whole save one transaction to close that.
		return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			batch, size := &pgx.Batch{}, 0
			for i := range n {
				var args []any
				if err := dec.Decode(&args); err != nil {
					return err
				}
				batch.Queue(upsertFinding, args...)
				for _, a := range args {
					switch a := a.(type) {
					case string:
						size += len(a)
					case []string:
						for _, v := range a {
							size += len(v) + 16
						}
					}
				}
				if batch.Len() == 1000 || size >= 1<<20 || i == n-1 { // a batch is held whole, and once more while it is sent
					if err := tx.SendBatch(ctx, batch).Close(); err != nil {
						return err
					}
					batch, size = &pgx.Batch{}, 0
				}
			}
			return nil
		})
	}
	queue = func(u up) error {
		if f == nil {
			var err error
			if f, err = os.CreateTemp(s.BlobDir, ".upserts-*"); err != nil {
				return err
			}
			os.Remove(f.Name()) // unlinked: nothing left behind if the scan ends without a flush
			w = bufio.NewWriter(&syncWriter{f: f})
			enc = gob.NewEncoder(w)
		}
		u.key += suffix
		if u.srcKey != "" {
			u.srcKey += suffix
		}
		args := upArgs(u, asset, scanID)
		for i, a := range args {
			if v := reflect.ValueOf(a); v.Kind() == reflect.Pointer && v.IsNil() {
				args[i] = nil // gob can't encode a typed nil; both are NULL to Postgres
			}
		}
		n++
		return enc.Encode(args)
	}
	return queue, flush
}

// matchDeps matches the SBOM (Grype + OSV-Scanner, match) and queues one dependency finding per merged match on asset;
// reach (nil = none) gives a finding's Go reachability. osvGaps and eolGaps are match's.
func (s *Service) matchDeps(ctx context.Context, sbom, dbUser, asset string, queueUpsert func(up) error,
	reach func(depFinding) *bool) (raw int, osvGaps, eolGaps []coverageGap, err error) {
	var m merger
	osvGaps, eolGaps, err = s.match(ctx, sbom, dbUser, m.add)
	if err != nil {
		return 0, nil, nil, err
	}
	return m.raw, osvGaps, eolGaps, s.queueDeps(asset, m.findings(), queueUpsert, reach)
}

// queueDeps queues one dependency finding per merged finding on asset.
func (s *Service) queueDeps(asset string, findings []depFinding, queueUpsert func(up) error, reach func(depFinding) *bool) error {
	for _, f := range findings {
		k := s.fingerprint(key("dependency", asset, f.pkg, f.vulnID))
		var r *bool
		if reach != nil {
			r = reach(f)
		}
		title, desc := iacTitle(f.title, f.vulnID, nil) // an advisory only Grype knows has a paragraph as its title
		conf := ""
		if bundledMalware(f) {
			conf, desc = "low", strings.TrimSpace(bundledNote+"\n\n"+desc)
		}
		var cwe []string
		if f.malware {
			cwe = []string{cweMalware}
		}
		for _, src := range f.sources {
			if err := queueUpsert(up{key: k, kind: "dependency", scanner: src.scanner, ruleID: f.vulnID, title: title, file: f.file,
				severity: f.severity, purl: f.purl, sourceID: src.id, fixedIn: f.fixedIn, reachable: r, confidence: conf, description: desc,
				exploit: f.exploit, aliases: f.ids, versions: f.versions, cwe: cwe}); err != nil {
				return err
			}
		}
	}
	return nil
}

// bundledNote explains a low-confidence malware match on a package.json that was not installed from the registry.
const bundledNote = "This package.json sits inside another package's folder, not in a node_modules/ folder of its own, so it was most likely " +
	"shipped inside that package (e.g. npm's own docs/ folder), not installed from the registry under this name. The malware " +
	"advisory names the registry package. Check the folder; it is kept open and at its severity until you triage it."

// cweMalware (Embedded Malicious Code) marks an OSV advisory of a malicious package that neither a MAL- id nor its
// title (malwareTitle) gives away, e.g. "Compromised xrpl.js versions". Not read from Grype: it also has the CWEs of
// distribution packages (xz's backdoor), where a vendor's not_affected is about its own build.
const cweMalware = "CWE-506"

// malwareTitle: the titles GitHub gives malware advisories ("Malicious code in", "Embedded malware in", "Malicious
// Package in", ...), whose GHSA id often has no MAL- alias. Broad on purpose: a false match only keeps a VEX-covered
// finding open, or marks a bundled package.json match low confidence.
func malwareTitle(title string) bool {
	t := strings.ToLower(title)
	return strings.Contains(t, "malware") || strings.Contains(t, "malicious code") || strings.Contains(t, "malicious package") ||
		strings.Contains(t, "malicious version")
}

// bundledMalware reports a malware match (MAL- id, cweMalware, or a GHSA titled as malwareTitle says) on an npm package whose every location
// is a package.json that is not a node_modules/<folder>/ (or node_modules/@scope/<folder>/) of its own: a file inside
// another package's tree (e.g. npm 6 bundles docs/package.json, named npm-cli-docs, and the registry package of
// that name is malware). Such a finding gets confidence low and a note, never hidden. An install under an npm
// alias (node_modules/<alias>/) still counts as installed.
func bundledMalware(f depFinding) bool {
	if !strings.HasPrefix(f.pkg, "pkg:npm/") || len(f.files) == 0 || !slices.ContainsFunc(f.ids, func(id string) bool { return strings.HasPrefix(id, "MAL-") }) &&
		!f.malware && !malwareTitle(f.title) {
		return false
	}
	for _, file := range f.files {
		up := path.Dir(path.Dir(file)) // the folder holding the package's folder
		if path.Base(file) != "package.json" || path.Base(up) == "node_modules" ||
			strings.HasPrefix(path.Base(up), "@") && path.Base(path.Dir(up)) == "node_modules" {
			return false
		}
	}
	return true
}

// keepOSVOpen: if OSV-Scanner checked nothing (osvGaps), its open findings stay open (their file is Grype's, often none).
func (s *Service) keepOSVOpen(ctx context.Context, scanID int64, asset string, osvGaps []coverageGap) error {
	if len(osvGaps) == 0 {
		return nil
	}
	_, err := s.Pool.Exec(ctx, `UPDATE finding f SET last_seen_scan_id = $1
		WHERE f.asset = $2 AND f.kind = 'dependency' AND f.status = 'open' AND f.last_seen_scan_id <> $1
		AND EXISTS (SELECT 1 FROM finding_source fs WHERE fs.finding_id = f.id AND fs.scanner = $3)`, scanID, asset, osv.name)
	return err
}

// unsureFindings lists the earlier findings of kinds on asset that stay open while unreported, as covers says of their
// file and package. Read before the upserts, so what covers needs is not held through the code scan; an ignored one is
// listed too, as this scan's .beriteignore may still reopen it.
func (s *Service) unsureFindings(ctx context.Context, asset string, kinds []string, covers func(file, purl string) bool) (ids []int64, err error) {
	rows, _ := s.Pool.Query(ctx, `SELECT id, file, coalesce(purl, '') FROM finding
		WHERE asset = $1 AND kind = ANY($2) AND status <> 'fixed'`, asset, kinds)
	var id int64
	var file, purl string
	_, err = pgx.ForEachRow(rows, []any{&id, &file, &purl}, func() error {
		if covers(file, purl) {
			ids = append(ids, id)
		}
		return nil
	})
	return ids, err
}

// keepUnsure marks the open ones of the findings ids as seen by the scan, so it does not fix them.
func (s *Service) keepUnsure(ctx context.Context, scanID int64, ids []int64) error {
	_, err := s.Pool.Exec(ctx, "UPDATE finding SET last_seen_scan_id = $1 WHERE id = ANY($2) AND status = 'open' AND last_seen_scan_id <> $1", scanID, ids)
	return err
}

// up is one finding report for upsertFinding; "" / 0 / nil fields are stored as NULL / {} (sourceID "" = ruleID).
type up struct {
	key, kind, scanner, ruleID, title, file, severity, purl, sourceID string
	line                                                              int
	fixedIn, refs                                                     []string
	description, resource, resolution, license                        string
	url, method, parameter, evidence                                  string // dast
	cwe                                                               []string
	snippet, confidence                                               string   // sast
	reachable                                                         *bool    // Go dependency: govulncheck's verdict, nil = unknown
	account, region, service, compliance                              string   // cloud; compliance = JSON object
	exploit                                                           exploit  // dependency: Grype's KEV/EPSS/risk; zero = null
	aliases                                                           []string // dependency: every id and alias of its sources
	srcKey                                                            string   // sast: the scanner's own key when key is a merged finding's
	versions                                                          []string // dependency: every installed version merged in; nil = NULL
}

// The most a finding stores of each text: names, paths and messages come from the scanned content, and lists, scans
// and exports read the rows back. findingCols and applyVEX cut rows stored before these limits at the same length.
const (
	// characters of a path, package URL, name or license: Linux's longest path fits, and any package a VEX statement can
	// name (maxSBOMRef bytes, three times that percent-encoded), so a cut one is never a package VEX knows
	maxField = 8 << 10
	maxText  = 32 << 10 // characters of a title, description or fix: a joined iac message (maxIaCDesc and a long title) fits
	maxList  = 1 << 20  // bytes of a list's values: the ids of every Oracle Linux advisory together fit
)

// capList keeps the first values of list that fit in maxList.
func capList(list []string) []string {
	size := 0
	for i, v := range list {
		if size += len(v) + 1; size > maxList {
			return list[:i:i]
		}
	}
	return list
}

// upArgs are upsertFinding's arguments for u, reported on asset by scan scanID, each text within its limit. The keys
// stay as they are: they were made from the whole texts, so findings whose texts are cut alike stay apart.
func upArgs(u up, asset string, scanID int64) []any {
	versions := capList(u.versions)
	if len(versions) < len(u.versions) { // "" is a version no VEX version or range covers, so the ones left out aren't either
		versions = append(versions, "")
	}
	return []any{u.key, asset, u.kind, u.scanner, cut(u.ruleID, maxRuleID), cut(u.title, maxText), cut(u.file, maxField), u.line, u.severity,
		cut(u.purl, maxField), scanID, cut(cmp.Or(u.sourceID, u.ruleID), maxRuleID), capList(u.fixedIn), cut(u.description, maxText),
		cut(u.resource, maxField), cut(u.resolution, maxText), capList(u.refs), cut(u.license, maxField),
		cut(u.url, maxField), cut(u.method, maxField), cut(u.parameter, maxField), u.evidence, capList(u.cwe), u.snippet, u.confidence, u.reachable,
		cut(u.account, maxField), cut(u.region, maxField), cut(u.service, maxField), u.compliance,
		u.exploit.kev, u.exploit.ransomware, u.exploit.added, u.exploit.epss, u.exploit.pct, u.exploit.risk, capList(u.aliases), u.srcKey, versions}
}

// finish closes a successful scan of path. Anything open that the scan could have seen but no longer reports is
// fixed. tracked != nil (a tracked-only scan of a work tree) limits that to findings from the SBOM (dependency,
// license: the whole asset) and findings in tracked files, so a finding in an untracked file is never fixed by a scan
// blind to it. Ignored findings are never fixed or counted. gaps are the declared dependencies it could not check.
// Scope by scan type: an import fixes only sast findings of its own tools (scan.scanner), an sbom scan (its asset is
// one product, sbom://<product>, holding only dependency and license findings) what its SBOM no longer lists, any
// other scan never fixes
// an imported (non-Bandit, non-gosec) sast finding, nor a Bandit/gosec one under BERITE_SAST_MIN_SEVERITY (not
// reported, so left as it is). A dast scan fixes a finding only if every scanner that reported it ran (scan.scanner):
// the Artemis and active Nuclei runs are opt-in, so switching one off must not close its findings, and only if a scan
// of the same target saw it last: findings are per origin, but each target sees its own pages.
func (s *Service) finish(ctx context.Context, scanID int64, path string, raw int, tracked []string, gaps []coverageGap) error {
	below := []string{}
	for sev := range severityRank {
		if sastBelow(sev, s.sastMin()) {
			below = append(below, sev)
		}
	}
	unchecked := 0
	for _, g := range gaps {
		if g.Check == "vulnerabilities" { // license and code gaps are not unchecked dependencies
			unchecked += g.Count
		}
	}
	gaps = capGaps(gaps) // after the count: unchecked_dependencies stays exact
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE finding f SET status = 'fixed', fixed_at = now()
			WHERE f.asset = $1 AND f.status = 'open' AND f.last_seen_scan_id <> $2
			AND ($3::text[] IS NULL OR f.kind IN ('dependency', 'license') OR f.file IN (SELECT unnest($3::text[])))
			AND (SELECT CASE WHEN sc.type = 'import' THEN f.kind = 'sast' AND f.scanner = ANY(string_to_array(sc.scanner, ','))
				ELSE f.kind <> 'sast' OR f.scanner = ANY($4) AND f.severity <> ALL($5) END
				-- a cloud scan fixes only findings of the accounts its results came from
				AND (f.kind <> 'cloud' OR f.account = ANY(coalesce(sc.cloud_accounts, '{}')))
				-- dast: only by a scan that ran all its sources; never a sampled check's (it can't prove absence)
				AND (f.kind <> 'dast' OR NOT EXISTS (SELECT 1 FROM finding_source fs WHERE fs.finding_id = f.id
					AND (fs.scanner <> ALL(string_to_array(sc.scanner, ',')) OR fs.scanner = 'artemis-inject'
						OR starts_with(fs.rule_id, 'directory_index:')))
					-- one target can't see another's pages (a root scan never asks for /admin/.git/config, a path scan
					-- gets other headers): only a scan of the target that last saw a finding fixes it
					AND (SELECT p.target FROM scan p WHERE p.id = f.last_seen_scan_id) = sc.target) FROM scan sc WHERE sc.id = $2)`,
			path, scanID, tracked, sastScanners, below)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE scan SET status = 'done', finished_at = now(), raw_findings = $2, fixed_findings = $3,
			unchecked_dependencies = $4, coverage_gaps = $5,
			(findings, new_findings, reopened_findings, findings_by_kind, reported_findings) = (SELECT count(*) FILTER (WHERE status = 'open'),
				count(*) FILTER (WHERE status = 'open' AND first_seen_scan_id = $1), count(*) FILTER (WHERE status = 'open' AND reopened_scan_id = $1),
				jsonb_build_object('secret', count(*) FILTER (WHERE status = 'open' AND kind = 'secret'),
					'dependency', count(*) FILTER (WHERE status = 'open' AND kind = 'dependency'),
					'iac', count(*) FILTER (WHERE status = 'open' AND kind = 'iac'), 'license', count(*) FILTER (WHERE status = 'open' AND kind = 'license'),
					'dast', count(*) FILTER (WHERE status = 'open' AND kind = 'dast'), 'sast', count(*) FILTER (WHERE status = 'open' AND kind = 'sast'),
					'cloud', count(*) FILTER (WHERE status = 'open' AND kind = 'cloud'), 'crypto', count(*) FILTER (WHERE status = 'open' AND kind = 'crypto')),
				count(*) -- open + ignored: the dup_ratio divisor, so triage alone never looks like a merge
				FROM finding WHERE last_seen_scan_id = $1)
			WHERE id = $1`, scanID, raw, tag.RowsAffected(), unchecked, gaps)
		if err != nil || !s.Chat.alertsOn() {
			return err
		}
		// one chat alert per done scan with new critical or high findings, queued only if it ends done (an outbox); a
		// PR/MR's scans have its comment instead
		var alert bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 `+chatAlertSQL+`) AND (SELECT pr IS NULL FROM scan WHERE id = $1)`, scanID).Scan(&alert); err != nil || !alert {
			return err
		}
		return queue.Enqueue(ctx, tx, ChatAlertJob, map[string]int64{"scan_id": scanID})
	})
}

// iacBlind fails a scan in which Trivy ran no check at all while a file with open iac findings of Trivy is still there:
// that is a broken checks bundle, not a fix, so nothing may turn fixed. Not retried. Findings in deleted files
// still get fixed, and findings only Opengrep reports don't count (Trivy's bundle can't hide them).
// root nil (an image): its config is always there, so any open iac finding fails it.
func (s *Service) iacBlind(ctx context.Context, path string, root *os.Root) error {
	files, err := s.trivyFiles(ctx, path)
	if err != nil {
		return err
	}
	for _, f := range files {
		if root != nil {
			if _, err := root.Stat(f); err != nil {
				continue
			}
		}
		return &classErr{"vulndb_missing", fmt.Errorf("trivy ran 0 checks, but %s has open iac findings: checks bundle broken? (run `berite dbupdate`)", f)}
	}
	return nil
}

// trivyFiles lists the files with open iac findings of Trivy on asset path.
func (s *Service) trivyFiles(ctx context.Context, path string) ([]string, error) {
	rows, _ := s.Pool.Query(ctx, `SELECT DISTINCT file FROM finding f WHERE asset = $1 AND kind = 'iac' AND status = 'open'
		AND (scanner = 'trivy' OR EXISTS (SELECT 1 FROM finding_source fs WHERE fs.finding_id = f.id AND fs.scanner = 'trivy'))`, path)
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// match runs Grype on the SBOM file and OSV-Scanner on its osvSBOM copy, offline, against the read-only vuln DB, as
// dbUser, giving add each report as it is read (nothing held here; an add error, such as merger.add's past its
// cap, ends the match with it). If OSV-Scanner itself fails (exit code, memory cap), osvGaps lists what it could not
// check and the scan goes on: a retry would fail the same way, and what it reported before failing (whole packages)
// stays added. Any other error fails the scan. eolGaps: one per end-of-life distro Grype names.
func (s *Service) match(ctx context.Context, sbom, dbUser string, add func(report) error) (osvGaps, eolGaps []coverageGap, err error) {
	osvIn := filepath.Join(filepath.Dir(sbom), "osv.cdx.json")
	var distro string
	var locs map[string][]string
	if err := writeFile(osvIn, func(w io.Writer) error {
		f, err := os.Open(sbom)
		if err != nil {
			return err
		}
		defer f.Close()
		osvGaps, locs, distro, err = osvSBOM(f, w)
		return err
	}); err != nil {
		return nil, nil, &classErr{"scanner_failed", fmt.Errorf("osv-scanner SBOM: %w", err)}
	}
	defer os.Remove(osvIn)
	if err := os.Chmod(osvIn, 0o644); err != nil {
		return nil, nil, err
	}
	gr := grype
	if d := grypeDistro(distro); d != "" {
		gr.cmd = append(slices.Clip(grype.cmd), "--distro", d)
	}
	var addErr error // the report is read to its end either way: the sandbox's exit is what tells a matcher failed
	put := func(r report) {
		if addErr == nil {
			addErr = add(r)
		}
	}
	for _, m := range []struct {
		sc    *scanner
		db    string
		in    string
		parse func(io.Reader) error
	}{{&gr, "grype", sbom, func(r io.Reader) (err error) { eolGaps, err = parseGrype(r, put); return err }},
		{&osv, "osv", osvIn, func(r io.Reader) error { return parseOSV(r, locs, put) }}} {
		spec := docker.Spec{User: dbUser, Mounts: []docker.Mount{
			{Type: "bind", Source: m.in, Target: "/in/sbom.cdx.json", ReadOnly: true},
			{Type: "bind", Source: filepath.Join(s.VulnDB, m.db), Target: "/db", ReadOnly: true}, docker.Tmp}}
		steps(ctx).start(m.sc.title)
		err := s.sandboxed(ctx, m.sc, spec, m.parse)
		if addErr != nil {
			return nil, nil, addErr
		}
		if c := errClass(ctx, err); m.sc == &osv && (c == "scanner_failed" || c == "scanner_oom") {
			slog.Warn("osv-scanner failed, its packages are coverage gaps", "err", err)
			steps(ctx).end(m.sc.title)
			return osvGaps, eolGaps, nil
		}
		if err != nil {
			return nil, nil, err
		}
		steps(ctx).end(m.sc.title)
	}
	return nil, eolGaps, nil
}

// fingerprintCol is the fingerprint clients may see (SARIF partialFingerprints, /v1/findings): the stored key,
// except an unkeyed key (no BERITE_FINGERPRINT_KEY) over scanned content (secret: the span; sast, iac: the flagged
// code, a hard-coded credential included), which is guessable offline: NULL then.
const fingerprintCol = `CASE WHEN f.kind NOT IN ('secret', 'sast', 'iac') OR f.key LIKE 'h1:%' THEN f.key END`

// writeSARIF exports what this scan reported: one result per finding it touched, listing every scanner
// that reported it in this scan in properties.sources (sarifTools order). An ignored finding stays in, with a
// SARIF suppression. shortcut: the file is the scan's snapshot, so triage done after the scan shows only in
// the next scan's export; build it at request time if users export old scans after triaging them. eolGaps
// go to the run's properties.coverage_gaps; the scan's other gaps are not exported (yet).
func (s *Service) writeSARIF(ctx context.Context, scanID int64, dst string, eolGaps ...coverageGap) error {
	names := make([]string, len(sarifTools))
	versions := map[string]string{}
	for i, t := range sarifTools {
		names[i], versions[t.name] = t.name, t.version
	}
	var vex json.RawMessage // the scan's VEX summary for the run's properties, stored before this
	if err := s.Pool.QueryRow(ctx, `SELECT vex FROM scan WHERE id = $1`, scanID).Scan(&vex); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	rows, err := s.Pool.Query(ctx, `SELECT f.rule_id, f.title, CASE WHEN f.kind = 'dast' THEN f.url ELSE f.file END, coalesce(f.line, 0), f.severity, coalesce(f.purl, ''),
		coalesce(`+fingerprintCol+`, ''), f.fixed_in,
		CASE WHEN f.status <> 'ignored' THEN ''
			WHEN f.ignored_reason = 'vex' THEN 'vex: ' || coalesce(f.vex->>'status', '') || coalesce(' (' || nullif(f.vex->>'justification', '') || ')', '') ||
				coalesce(': ' || nullif(f.vex->>'statement', ''), '')
			ELSE f.ignored_reason || coalesce(': ' || f.ignored_note, '') END,
		f.ignored_reason = 'vex' AND f.vex->>'source' NOT IN ('upload', 'sbom'), -- a repo VEX file is in the source
		json_agg(json_build_object('scanner', fs.scanner, 'ruleId', fs.rule_id) ORDER BY array_position($2::text[], fs.scanner)),
		coalesce(f.resource, f.parameter, ''), f.kind, coalesce(f.description, ''),
		jsonb_strip_nulls(jsonb_build_object('kev', f.kev, 'kev_ransomware', f.kev_ransomware, 'kev_added', f.kev_added,
			'epss', f.epss, 'epss_percentile', f.epss_percentile, 'risk', f.risk,
			'vex', CASE WHEN f.vex->>'status' IN ('affected', 'under_investigation') THEN jsonb_build_object('status', f.vex->'status', 'action', f.vex->'action') END)) -- {} for other findings
		FROM finding_source fs JOIN finding f ON f.id = fs.finding_id
		WHERE fs.last_seen_scan_id = $1 GROUP BY f.id ORDER BY f.id`, scanID, names)
	if err != nil {
		return err
	}
	defer rows.Close()
	var serr error
	results := func(yield func(sarif.Out) bool) {
		for rows.Next() {
			var o sarif.Out
			var sev, resource, kind, desc string
			var inSource *bool
			if serr = rows.Scan(&o.RuleID, &o.Message, &o.URI, &o.Line, &sev, &o.Package, &o.Fingerprint, &o.FixedIn, &o.Suppressed, &inSource, &o.Sources, &resource, &kind, &desc, &o.Props); serr != nil {
				return
			}
			o.InSource, o.URL = inSource != nil && *inSource, kind == "dast"
			for i := range o.Sources {
				o.Sources[i].Version = versions[o.Sources[i].Scanner]
			}
			o.Level = level(sev)
			if o.Package != "" {
				o.Message += " (" + o.Package + ")"
			}
			if kind == "cloud" { // the title reads like a pass; Prowler's failure text + the resource say what failed
				o.Message, o.Resource = cmp.Or(desc, o.Message), resource
			} else if resource != "" { // iac: which resource the check failed on; dast: the parameter
				o.Message += " (" + resource + ")"
			}
			if !yield(o) {
				return
			}
		}
	}
	if err := writeFile(dst, func(w io.Writer) error {
		props := map[string]any{}
		if len(eolGaps) > 0 {
			props["coverage_gaps"] = eolGaps
		}
		if vex != nil {
			props["vex"] = vex
		}
		if len(props) == 0 {
			props = nil
		}
		return cmp.Or(sarif.Write(w, s.Tool, props, results), serr, rows.Err())
	}); err != nil {
		return err
	}
	// The api may run under another uid and read blobs through the group bit (compose group_add: SCAN_GID).
	return os.Chmod(dst, 0o640)
}

// level maps a finding severity to a SARIF result level.
func level(severity string) string {
	switch severity {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	}
	return "note"
}
