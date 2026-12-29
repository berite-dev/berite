package scan

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/queue"
)

// Scheduled rescans: with BERITE_RESCAN_INTERVAL set, the worker checks once a minute for assets (a dir, a repo
// at a ref, an image, a DAST target) whose last scan finished (done, or failed for a reason a rescan could fix) longer
// than the interval ago and has no queued/running scan, and enqueues a copy of that last scan. PR/MR scans and SARIF
// imports are never rescanned; an SBOM import's rescan re-matches its stored SBOM, with no new upload. A repo's commit
// shas (push webhooks) are rescanned as one HEAD scan, one image's aliases and one DAST origin's paths as one scan each.
// The lines of BERITE_SCAN_REGISTRY_IMAGES have their own rule (rescanLines).

// MinRescanInterval is the smallest BERITE_RESCAN_INTERVAL: below it the worker would do little but rescan.
const MinRescanInterval = time.Minute

// permanentFailures are the scan.error classes (an SQL list) of an asset that can't be scanned any more as it is (image
// removed, dir or repo gone, target no longer allowed, over a size cap, a git layout it can't read): it is not
// rescanned, and shows no next rescan, until a scan by hand ends otherwise. Any other failure (DB out of date, timeout,
// scanner error) is rescanned.
const permanentFailures = `'image_missing', 'image_too_large', 'image_unsupported', 'path_rejected', 'target_rejected', 'cloud_not_configured',
	'repo_deleted', 'repo_rejected', 'repo_too_large', 'git_unsupported', 'sbom_missing'`

// RunRescans enqueues due rescans every minute until ctx ends; nothing when RescanInterval is 0.
func (s *Service) RunRescans(ctx context.Context) {
	if s.RescanInterval <= 0 {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if n, err := s.Rescan(ctx, s.RescanInterval); err != nil && ctx.Err() == nil {
			slog.Error("scheduled rescans", "err", err)
		} else if n > 0 {
			slog.Info("scheduled rescans queued", "n", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Rescan enqueues one rescan per asset whose last finished scan is older than interval and that has no queued or
// running scan; returns how many. One transaction under an advisory lock, so two workers never both enqueue one.
func (s *Service) Rescan(ctx context.Context, interval time.Duration) (n int, err error) {
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(4848)"); err != nil {
			return err
		}
		// The newest scan per asset (path + ref), then per rescan unit: one per image ID (aliases of one image), per DAST
		// target (its findings are the origin's, but only a scan of the target that saw one can fix it), per repo's
		// default branch (push shas and HEAD; never each historical sha) and per other path +
		// ref. Due if that newest scan is done, or failed for a reason a rescan could fix, longer than the
		// interval ago.
		rows, err := tx.Query(ctx, `WITH last AS (
			SELECT DISTINCT ON (path, coalesce(ref, '')) id, path, scanner, include_untracked, target, repo_id, ref, image, image_digest, cloud, status, error, finished_at, type
			FROM scan WHERE type NOT IN ('import', 'registry') AND path <> ALL($2) AND pr IS NULL AND status <> 'canceled'
			-- a line's findings stay as they are when it leaves the settings: an older scan of a local image of that name would close them
			AND NOT EXISTS (SELECT 1 FROM scan n WHERE n.path = scan.path AND n.type = 'registry' AND n.saving_at IS NOT NULL AND n.id > scan.id)
			ORDER BY path, coalesce(ref, ''), id DESC -- a canceled scan is no last scan
		), cur AS (
			SELECT DISTINCT ON (unit) * FROM (SELECT *, CASE
				WHEN image IS NOT NULL THEN 'image ' || coalesce(image_digest, -- a queued or failed scan has no ID yet: the asset's last known one
					(SELECT p.image_digest FROM scan p WHERE p.path = last.path AND p.image_digest IS NOT NULL ORDER BY p.id DESC LIMIT 1), path)
				WHEN target IS NOT NULL THEN 'dast ' || target
				WHEN repo_id IS NOT NULL AND (ref = 'HEAD' OR ref ~ '^([0-9a-f]{40}|[0-9a-f]{64})$') THEN 'repo ' || repo_id
				ELSE 'path ' || path || ' ' || coalesce(ref, '') END AS unit FROM last) u
			ORDER BY unit, id DESC)
		-- an SBOM import re-matches the newest SBOM a scan finished on: one that failed (scanner_oom) would fail again
		SELECT path, scanner, include_untracked, target, repo_id, CASE WHEN unit LIKE 'repo %' THEN 'HEAD' ELSE ref END, image, cloud,
			CASE WHEN type = 'sbom' THEN coalesce((SELECT max(p.id) FROM scan p WHERE p.path = cur.path AND p.type = 'sbom' AND p.status = 'done'), id) END FROM cur
		WHERE (status = 'done' OR status = 'failed' AND coalesce(error, '') NOT IN (`+permanentFailures+`)) AND finished_at < now() - $1::interval AND (ref IS NULL OR repo_id IS NOT NULL)
		AND NOT EXISTS (SELECT 1 FROM scan q WHERE q.path = cur.path AND q.ref IS NOT DISTINCT FROM cur.ref AND q.status IN ('queued', 'running'))
		-- a repo with a queued scan gets no rescan, so rescans never fill its webhook queue (maxQueuedHooks)
		AND (repo_id IS NULL OR NOT EXISTS (SELECT 1 FROM scan q WHERE q.repo_id = cur.repo_id AND q.status IN ('queued', 'running')))
		ORDER BY unit`, interval, s.Registry.images())
		if err != nil {
			return err
		}
		type due struct {
			path, names             string
			untracked               bool
			target, ref, img, cloud *string
			repoID                  *int64
			sbom                    *int64 // an SBOM import: its last scan, whose stored SBOM is re-matched
		}
		var todo []due
		for rows.Next() {
			var d due
			if err := rows.Scan(&d.path, &d.names, &d.untracked, &d.target, &d.repoID, &d.ref, &d.img, &d.cloud, &d.sbom); err != nil {
				rows.Close()
				return err
			}
			todo = append(todo, d)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		repos := map[int64]bool{} // one rescan per repo per tick: its other refs wait for the next (webhook room)
		for _, d := range todo {
			if d.target != nil { // a target dropped from BERITE_DAST_TARGETS is no longer scanned
				if _, err := CheckTarget(s.DASTTargets, *d.target); err != nil {
					continue
				}
				// today's BERITE_DAST_ARTEMIS and _NUCLEI, not the last scan's: a run switched off since would be refused
				d.names = s.dastNames()
			}
			if d.repoID != nil {
				if repos[*d.repoID] {
					continue
				}
				repos[*d.repoID] = true
			}
			if d.sbom != nil { // no new upload: the copy re-matches the stored SBOM against today's data
				var id int64
				if err := tx.QueryRow(ctx, `INSERT INTO scan (path, scanner, type, sbom) SELECT path, scanner, type, sbom - 'previous_components' - 'warning'
					FROM scan WHERE id = $1 RETURNING id`, *d.sbom).Scan(&id); err != nil {
					return err
				}
				if err := queue.Enqueue(ctx, tx, JobKind, map[string]int64{"scan_id": id, "from": *d.sbom}); err != nil {
					return err
				}
				n++
				continue
			}
			if _, err := s.enqueue(ctx, tx, d.path, d.names, d.untracked, d.target, d.repoID, d.ref, nil, d.img, d.cloud, ""); err != nil {
				return err
			}
			n++
		}
		lines, err := s.rescanLines(ctx, tx, interval)
		n += lines
		return err
	})
	return n, err
}
