package scan

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
	_ "time/tzdata" // a browser may send an old name such as Asia/Calcutta, which Debian's own data no longer has

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/web"
)

// headRef (SQL): the refs that are a repository's default branch: HEAD, and the commits push webhooks name.
const headRef = `'^(HEAD|[0-9a-f]{40}|[0-9a-f]{64})$'`

// sameTarget (SQL): scans n and scan looked at one target. A target is what the next scan looks at again: a folder, an
// image's name, a web app's URL, an SBOM's product, a cloud account, a repository's default branch (one with its commits,
// as in Rescan) or another branch. Two names of one image are two, unlike in Rescan: each has findings of its own. Imports
// are apart from scans, each tool for itself. A pull request is no target, so scans with a pr count on neither side. An
// account or a tool that isn't known, as after a failure, tells no two apart. shortcut: the default branch asked for by its
// name is a target of its own, as in Rescan; store which branch a scan found to be the default if that bothers anyone.
const sameTarget = `n.path = scan.path AND n.pr IS NULL AND (n.type = 'import') = (scan.type = 'import')
	AND (n.ref IS NOT DISTINCT FROM scan.ref OR n.ref ~ ` + headRef + ` AND scan.ref ~ ` + headRef + `)
	AND (n.cloud_accounts && scan.cloud_accounts) IS NOT FALSE
	AND (n.type <> 'import' OR (string_to_array(nullif(n.scanner, 'import'), ',') && string_to_array(nullif(scan.scanner, 'import'), ',')) IS NOT FALSE)`

// newestScan (SQL): scan is the newest finished one of its target. A canceled scan is none, as in Rescan, and neither is
// one of a repository that was removed: nobody can scan that again. A failed one counts for 30 days: a branch or a folder that
// is gone never works again.
const newestScan = `(scan.status = 'done' OR scan.status = 'failed' AND scan.finished_at > now() - interval '30 days') AND scan.pr IS NULL AND (scan.ref IS NULL OR scan.repo_id IS NOT NULL)
	AND NOT EXISTS (SELECT 1 FROM scan n WHERE ` + sameTarget + ` AND n.status IN ('done', 'failed') AND n.id > scan.id)`

// targetType (SQL): what scan looked at.
const targetType = `CASE WHEN scan.ref IS NOT NULL THEN 'repo' WHEN scan.target IS NOT NULL THEN 'target' WHEN scan.image IS NOT NULL THEN 'image'
	WHEN scan.cloud IS NOT NULL THEN 'cloud' WHEN scan.type IN ('sbom', 'vm') THEN scan.type ELSE 'path' END`

// scanSums (SQL) is what the dashboard reads from the scans, one row. $1: the days, $2: when each begins.
const scanSums = `WITH s AS MATERIALIZED (
		SELECT id, width_bucket(finished_at, $2::timestamptz[]) AS n, new_findings, reopened_findings, fixed_findings
		FROM scan WHERE status = 'done' AND pr IS NULL AND finished_at >= ($2::timestamptz[])[1]
	), first AS MATERIALIZED (
		-- a target's first scan that worked, its new findings under the asset they are stored on. A cloud scan can cover
		-- several accounts and be the first of only one, so there the findings themselves say how many each has
		SELECT s.n, CASE WHEN scan.target IS NOT NULL THEN substring(scan.target FROM '^[a-z]+://[^/]+/')
				WHEN scan.ref <> 'HEAD' AND EXISTS (SELECT 1 FROM finding f WHERE f.asset = scan.path || '@' || scan.ref) THEN scan.path || '@' || scan.ref
				ELSE scan.path END AS asset, a.account, ` + targetType + ` AS type,
			CASE WHEN a.account IS NULL THEN s.new_findings ELSE (SELECT count(*) FROM finding f
				WHERE f.asset = scan.path AND f.kind = 'cloud' AND f.account = a.account AND f.first_seen_scan_id = scan.id) END AS new
		FROM s JOIN scan USING (id) LEFT JOIN LATERAL unnest(scan.cloud_accounts) a(account) ON true
		WHERE NOT EXISTS (SELECT 1 FROM scan n WHERE ` + sameTarget + ` AND n.status = 'done' AND n.id < scan.id
			AND (a.account IS NULL OR a.account = ANY(n.cloud_accounts)))
	) SELECT (SELECT max(finished_at) FROM scan WHERE status = 'done'),
		-- a sum with a scan from before the counters is not known: null
		(SELECT json_agg(json_build_object('day', d.day, 'scans', coalesce(s.scans, 0), 'new', CASE WHEN s.n IS NULL THEN 0 ELSE s.new END,
				'first', CASE WHEN f.n IS NULL THEN 0 ELSE f.new END, 'reopened', CASE WHEN s.n IS NULL THEN 0 ELSE s.reopened END,
				'fixed', CASE WHEN s.n IS NULL THEN 0 ELSE s.fixed END) ORDER BY d.n)
			FROM unnest($1::text[]) WITH ORDINALITY d(day, n)
			LEFT JOIN (SELECT n, count(*) AS scans, CASE WHEN count(new_findings + reopened_findings) = count(*) THEN sum(new_findings + reopened_findings) END AS new,
				CASE WHEN count(reopened_findings) = count(*) THEN sum(reopened_findings) END AS reopened,
				CASE WHEN count(fixed_findings) = count(*) THEN sum(fixed_findings) END AS fixed FROM s GROUP BY n) s ON s.n = d.n
			LEFT JOIN (SELECT n, CASE WHEN count(new) = count(*) THEN sum(new) END AS new FROM first GROUP BY n) f ON f.n = d.n),
		(SELECT coalesce(json_agg(f), '[]') FROM (SELECT asset, account, type, sum(new) AS new FROM first GROUP BY asset, account, type
			HAVING sum(new) > 0 ORDER BY sum(new) DESC, asset, account LIMIT 3) f)`

// dashboard is GET /v1/dashboard's answer; null = not known, never 0.
type dashboard struct {
	Sandbox string `json:"sandbox"` // docker | kubernetes: BERITE_SANDBOX
	Worker  struct {
		State  string     `json:"state"`   // workerState's
		SeenAt *time.Time `json:"seen_at"` // null: no worker yet
	} `json:"worker"`
	VulnDB struct {
		UpdatedAt     *time.Time `json:"updated_at"`
		MaxAgeSeconds *int64     `json:"max_age_seconds"`
	} `json:"vulndb"`
	Open struct {
		Total    int            `json:"total"`
		Severity map[string]int `json:"severity"` // every one, as in kinds
		Kinds    map[string]int `json:"kinds"`
	} `json:"open"`
	KEV struct {
		Total int          `json:"total"`
		Top   []kevProblem `json:"top"` // the first 3 of Groups' list
	} `json:"kev"`
	Failed struct {
		Total int       `json:"total"` // targets whose newest finished scan failed
		Stale int       `json:"stale"` // of them, those with vulndb_stale
		Scans []scanRow `json:"scans"` // the newest 3
	} `json:"failed"`
	Scans struct {
		Any        bool       `json:"any"`
		Running    int        `json:"running"`
		Queued     int        `json:"queued"`
		LastDoneAt *time.Time `json:"last_done_at"`
		Latest     []scanRow  `json:"latest"` // the running ones, then the newest finished ones, 4 in all
	} `json:"scans"`
	Trend struct {
		Days  json.RawMessage `json:"days"`  // 30, today last: {"day", "scans", "new", "first", "reopened", "fixed"}
		First json.RawMessage `json:"first"` // the 3 targets with the most in first: {"asset", "account", "type", "new"}
	} `json:"trend"`
	Worst json.RawMessage `json:"worst"` // 5 at most: {"asset", "account", "type", "critical", "high"}
}

type kevProblem struct {
	ID    int64  `json:"id"`
	Title string `json:"title"`
}

// Dashboard handles GET /v1/dashboard?tz=<time zone name>: everything the app's first page shows, in one answer. tz (UTC
// if not given) says where a day of the trend begins. It runs in the counts' slot, so it takes no further connection and
// no list waits for it. Pages that wait for it at the same time share one answer, read after they all asked.
func (s *Service) Dashboard(w http.ResponseWriter, r *http.Request) {
	asked := time.Now()
	if !onlyParams(w, r, "tz") {
		return
	}
	tz := r.URL.Query().Get("tz")
	loc, err := time.LoadLocation(tz)
	if err != nil || tz == "Local" { // Go's name for this server's own zone
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "tz must be the name of a time zone, for example Europe/Istanbul"})
		return
	}
	var d *dashboard
	if slowQuery(w, r, countsSlot, countsTimeout, "dashboard", "the database took too long to answer", func(ctx context.Context) (err error) {
		if s.shown.at.Before(asked) || s.shown.tz != tz {
			at := time.Now()
			if d, err = s.dashboard(ctx, loc); err != nil {
				return err
			}
			s.shown.at, s.shown.tz, s.shown.answer = at, tz, d
		}
		d = s.shown.answer
		return nil
	}) {
		web.JSON(w, http.StatusOK, d)
	}
}

func (s *Service) dashboard(ctx context.Context, loc *time.Location) (*dashboard, error) {
	d := &dashboard{Sandbox: "docker"}
	if s.NoImages {
		d.Sandbox = "kubernetes"
	}
	var err error
	if d.Worker.State, err = s.workerState(ctx); err != nil {
		return nil, err
	}
	worker, err := s.workerReport(ctx)
	if err != nil {
		return nil, err
	}
	d.Worker.SeenAt, d.VulnDB.UpdatedAt, d.VulnDB.MaxAgeSeconds = worker.seen, worker.vulnDB, worker.vulnDBMaxSeconds

	problems, err := s.openProblems(ctx)
	if err != nil {
		return nil, err
	}
	d.Open.Severity, d.Open.Kinds = map[string]int{}, map[string]int{}
	for _, severity := range severities {
		for _, kind := range Kinds {
			n := problems[problemGroup{kind, severity}]
			d.Open.Total += n
			d.Open.Severity[severity] += n
			d.Open.Kinds[kind] += n
		}
	}
	kev, err := s.problems(ctx, findingFilter{where: " AND f.kev", copy: prCopy, args: []any{3, "", "open"}})
	if err != nil {
		return nil, err
	}
	var total struct{ Groups int }
	if err := json.Unmarshal(kev.Total, &total); err != nil {
		return nil, err
	}
	d.KEV.Total, d.KEV.Top = total.Groups, []kevProblem{}
	for _, p := range kev.groups {
		d.KEV.Top = append(d.KEV.Top, kevProblem{p.ID, p.Title})
	}
	if d.Worst, err = s.worst(ctx); err != nil {
		return nil, err
	}

	scans, err := s.scansByStatus(ctx)
	if err != nil {
		return nil, err
	}
	d.Scans.Any, d.Scans.Running, d.Scans.Queued = len(scans) > 0, scans["running"], scans["queued"]
	if err := s.Pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE error = 'vulndb_stale') FROM scan WHERE status = 'failed' AND `+newestScan).
		Scan(&d.Failed.Total, &d.Failed.Stale); err != nil {
		return nil, err
	}
	if d.Failed.Scans, err = s.scanRows(ctx, `status = 'failed' AND `+newestScan+` ORDER BY id DESC LIMIT 3`); err != nil {
		return nil, err
	}
	// the ids first: scanCols is then worked out for these four only
	if d.Scans.Latest, err = s.scanRows(ctx, `id IN (SELECT id FROM scan WHERE status IN ('running', 'done', 'failed')
		ORDER BY status = 'running' DESC, finished_at DESC, id DESC LIMIT 4) ORDER BY status = 'running' DESC, finished_at DESC, id DESC`); err != nil {
		return nil, err
	}
	days, starts := lastDays(time.Now(), loc)
	err = s.Pool.QueryRow(ctx, scanSums, days, starts).Scan(&d.Scans.LastDoneAt, &d.Trend.Days, &d.Trend.First)
	return d, err
}

// worst are the 5 assets with the most critical, then high, open problems, counted as Groups counts them for that asset. A
// pull request has only what it brings.
func (s *Service) worst(ctx context.Context) (list json.RawMessage, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT coalesce(json_agg(w), '[]') FROM (SELECT a.asset, a.account, `+targetType+` AS type, a.critical, a.high FROM (
			SELECT asset, account, max(seen) AS seen, count(*) FILTER (WHERE sev = 5) AS critical, count(*) FILTER (WHERE sev = 4) AS high FROM (
				SELECT f.asset, f.account, max(f.last_seen_scan_id) AS seen, max(array_position(`+levels+`, f.severity)) AS sev
				FROM finding f WHERE `+openPlace+` AND f.severity IN ('critical', 'high') GROUP BY f.asset, f.account, f.kind, `+problemKey+`) p
			GROUP BY asset, account ORDER BY critical DESC, high DESC, asset, account LIMIT 5) a
		JOIN scan ON scan.id = a.seen ORDER BY a.critical DESC, a.high DESC, a.asset, a.account) w`).Scan(&list)
	return list, err
}

// scanRows are the scans that the SQL after WHERE picks, as GET /v1/scans returns them.
func (s *Service) scanRows(ctx context.Context, where string) ([]scanRow, error) {
	rows, _ := s.Pool.Query(ctx, `SELECT `+scanCols+` FROM scan WHERE `+where)
	root, lines := s.realRoot(), s.Registry.images()
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (sc scanRow, err error) {
		err = sc.scan(row, root, s.RescanInterval, s.DASTTargets, lines)
		return sc, err
	})
}

// lastDays are the last 30 days in loc, today last, and the moment each begins. It looks at every quarter of an hour: where
// the clocks change at midnight, a day begins at 01:00 or has midnight twice.
func lastDays(now time.Time, loc *time.Location) (days []string, starts []time.Time) {
	for t := now.Add(-31 * 24 * time.Hour).Truncate(15 * time.Minute); !t.After(now); t = t.Add(15 * time.Minute) {
		if day := t.In(loc).Format(time.DateOnly); len(days) == 0 || day > days[len(days)-1] {
			days, starts = append(days, day), append(starts, t)
		}
	}
	return days[len(days)-30:], starts[len(starts)-30:]
}
