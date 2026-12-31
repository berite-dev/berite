package scan

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/web"
)

// A problem is the findings one piece of work closes (upgrade a package, fix a rule everywhere); each is a place of it.
// It is worked out on every read and never stored, so a rule here can change without touching data.

// problemKey (SQL, finding f): findings of one kind with the same value are one problem. It must never leave the
// database: a secret's is its stored key, guessable offline without BERITE_FINGERPRINT_KEY. Nothing to group by (a
// secret, a private key, no purl): the finding's own key without its branch or PR/MR, so a row of its own. left()
// bounds the memory it takes to group by a package or license.
const problemKey = `coalesce(CASE f.kind
	WHEN 'dependency' THEN ` + purlKey + `
	WHEN 'license' THEN left(f.license, 4000) || ' ' || ` + purlKey + `
	WHEN 'cloud' THEN f.asset || ' ' || f.rule_id
	WHEN 'crypto' THEN CASE WHEN NOT starts_with(f.rule_id, 'berite.crypto.private-key') THEN f.rule_id || ' ' || f.title END
	WHEN 'secret' THEN NULL
	ELSE f.scanner || ' ' || f.rule_id END, split_part(split_part(f.key, '#', 1), '@', 1))`

// purlKey is finding f's package without its version. shortcut: simpler than versionless, so two spellings of one
// package (a_b and a-b on PyPI) are two problems; store versionless's value if that bothers anyone.
const purlKey = `lower(regexp_replace(split_part(split_part(left(f.purl, 4000), '#', 1), '?', 1), '@[^@/]*$', ''))`

// prCopy (SQL): finding f is a PR/MR's copy of one its repository has open or ignored, so it is no place of its own.
// notOnBase's rule as a lookup, because Postgres may answer its EXISTS with a hash of the whole table (8 MB each time).
const prCopy = `strpos(f.key, '#pr/') > 0 AND (SELECT b.status <> 'fixed' FROM finding b WHERE b.key = split_part(f.key, '#pr/', 1)) IS TRUE`

// byMCP (SQL): an agent ignored or restored finding f over MCP; the MCP server puts this mark on the note.
const byMCP = `starts_with(f.ignored_note, '[via MCP] ') AND coalesce(f.ignored_reason, '') NOT IN ('ignore_file', 'vex')`

// problemRow is one problem as GET /v1/findings/groups returns it. Its numbers cover the places that match the filters;
// open, ignored and fixed leave the status filter out.
type problemRow struct {
	ID           int64     `json:"id"` // its oldest finding, of any status; like= takes any of its findings
	Kind         string    `json:"kind"`
	Title        string    `json:"title"`    // dependency: the package's name; at most 300 characters
	Severity     string    `json:"severity"` // the highest
	Places       int       `json:"places"`
	Assets       int       `json:"assets"`  // a PR/MR counts as its repository
	Rules        int       `json:"rules"`   // rule ids; dependency: vulnerabilities
	Fixable      int       `json:"fixable"` // of rules, those with a fix version in some place
	Open         int       `json:"open"`
	Ignored      int       `json:"ignored"`
	Fixed        int       `json:"fixed"`
	Newest       time.Time `json:"newest"` // the latest first_seen
	KEV          *bool     `json:"kev"`    // of any place; null = none rated, as for epss and risk (the highest)
	EPSS         *float64  `json:"epss"`
	Risk         *float64  `json:"risk"`
	Reachable    int       `json:"reachable"`     // places
	NotReachable int       `json:"not_reachable"` // places; the others have no verdict
	FixedIn      []string  `json:"fixed_in"`      // the fix versions, if every place has the same ones; else []
	Place        struct {  // its oldest place that matches: where the problem is when places is 1; texts cut at 500 characters
		ID       int64   `json:"id"`
		Asset    string  `json:"asset"`
		Account  *string `json:"account"`
		RuleID   string  `json:"rule_id"`
		File     string  `json:"file"`
		Line     *int    `json:"line"`
		PURL     *string `json:"purl"`
		License  *string `json:"license"`
		URL      *string `json:"url"`
		Method   *string `json:"method"`
		Resource *string `json:"resource"`
	} `json:"place"`
}

// groupsSlot: one of these lists runs at a time, the next ones wait. Slow ones then never take all 4 of the api's
// database connections, and the database (1 CPU, 256 MB in compose.yaml) has to sort for one only.
var groupsSlot = make(chan struct{}, 1)

// groupsTimeout is under the server's 30 s write timeout: after that nobody gets the answer.
var groupsTimeout = 25 * time.Second

// Groups handles GET /v1/findings/groups?limit=100&severity=critical|high|medium|low|info and every filter of
// GET /v1/findings: one row per problem, by severity, known exploited, then newest place; sort=risk puts the highest risk
// first. severity keeps problems by their highest one and leaves total as it is; assets follows only status.
func (s *Service) Groups(w http.ResponseWriter, r *http.Request) {
	limit, _, ok := page(w, r, append(slices.Clip(filterParams), "severity")...)
	if !ok {
		return
	}
	severity, ok := readSeverity(w, r)
	if !ok {
		return
	}
	f, ok := readFilter(w, r, limit, severity)
	if !ok {
		return
	}
	var out problemList
	if !slowQuery(w, r, groupsSlot, groupsTimeout, "list problems", "the list took too long: filter by asset or kind", func(ctx context.Context) (err error) {
		out, err = s.problems(ctx, f)
		return err
	}) {
		return
	}
	// row by row: the whole answer in one piece would take the same memory once more
	head, _ := json.Marshal(out)
	w.Header().Set("Content-Type", "application/json")
	w.Write(head[:len(head)-1])
	io.WriteString(w, `,"groups":[`)
	enc := json.NewEncoder(w)
	for i, g := range out.groups {
		if i > 0 {
			io.WriteString(w, ",")
		}
		enc.Encode(g)
	}
	io.WriteString(w, "]}\n")
}

// problemList is Groups' answer; groups is written apart, row by row.
type problemList struct {
	Total    json.RawMessage `json:"total"`     // {"groups", "places"} and the problems by severity, "critical" to "info"
	PRCopies int             `json:"pr_copies"` // matching findings that are no place (prCopy)
	Assets   json.RawMessage `json:"assets"`    // [{"asset", "account", "places", "mcp_ignored"}]
	groups   []problemRow
}

// problems reads Groups' answer for f, whose first two arguments are the limit and the severity ("" = every one).
func (s *Service) problems(ctx context.Context, f findingFilter) (out problemList, err error) {
	order := ` ORDER BY g.sev DESC, g.kev IS TRUE DESC, g.newest DESC, g.id DESC`
	if f.sort == "risk" {
		order = strings.Replace(order, "BY ", "BY g.risk DESC NULLS LAST, ", 1)
	}
	const asked = `($3 IN ('', 'all') OR f.status = $3)`
	query := `WITH p AS (
		SELECT *, asked AND NOT copy AS hit FROM (SELECT f.id, f.kind, f.status, f.first_seen, f.reachable, f.kev, f.epss, f.risk, f.rule_id, f.fixed_in,
			CASE WHEN cardinality(f.fixed_in) > 0 THEN f.rule_id END AS fixable, array_position(` + levels + `, f.severity) AS sev,
			split_part(f.asset, '#pr/', 1) || ' ' || coalesce(f.account, '') AS asset, ` + asked + ` AS asked, ` + f.copy + ` AS copy, ` + problemKey + ` AS key
			FROM finding f WHERE true` + f.where + ` OFFSET 0) x -- OFFSET 0: copy is looked up once for a finding, not once for each number below
	), g AS MATERIALIZED (
		SELECT min(id) FILTER (WHERE NOT copy) AS id, min(id) FILTER (WHERE hit) AS oldest, max(sev) FILTER (WHERE hit) AS sev,
			count(*) FILTER (WHERE hit) AS places, count(DISTINCT asset) FILTER (WHERE hit) AS assets,
			count(DISTINCT rule_id) FILTER (WHERE hit) AS rules, count(DISTINCT fixable) FILTER (WHERE hit) AS fixable,
			count(*) FILTER (WHERE status = 'open' AND NOT copy) AS open, count(*) FILTER (WHERE status = 'ignored' AND NOT copy) AS ignored,
			count(*) FILTER (WHERE status = 'fixed' AND NOT copy) AS fixed, count(*) FILTER (WHERE asked AND copy) AS copies, max(first_seen) FILTER (WHERE hit) AS newest,
			bool_or(kev) FILTER (WHERE hit) AS kev, max(epss) FILTER (WHERE hit) AS epss, max(risk) FILTER (WHERE hit) AS risk,
			count(*) FILTER (WHERE hit AND reachable) AS reachable, count(*) FILTER (WHERE hit AND NOT reachable) AS not_reachable,
			min(fixed_in) FILTER (WHERE hit) AS fix, max(fixed_in) FILTER (WHERE hit) AS last_fix
		FROM p GROUP BY kind, key
	) SELECT
		(SELECT json_build_object('groups', count(*), 'places', coalesce(sum(places), 0), 'critical', count(*) FILTER (WHERE sev = 5),
			'high', count(*) FILTER (WHERE sev = 4), 'medium', count(*) FILTER (WHERE sev = 3), 'low', count(*) FILTER (WHERE sev = 2),
			'info', count(*) FILTER (WHERE sev = 1)) FROM g WHERE places > 0),
		(SELECT coalesce(sum(copies), 0)::bigint FROM g),
		(SELECT coalesce(json_agg(a), '[]') FROM (SELECT f.asset, f.account, count(*) FILTER (WHERE ` + asked + `) AS places,
			count(*) FILTER (WHERE f.status = 'ignored' AND ` + byMCP + `) AS mcp_ignored
			FROM finding f WHERE ` + asked + ` OR f.status = 'ignored' GROUP BY f.asset, f.account ORDER BY places DESC, f.asset, f.account) a),
		(SELECT coalesce(json_agg(r), '[]') FROM (SELECT g.*, f.kind, left(f.title, 300) AS title, (` + levels + `)[g.sev] AS severity,
			CASE WHEN g.fix = g.last_fix THEN g.fix ELSE '{}' END AS fixed_in,
			-- cut: enough to show where it is, and the api holds all rows at once
			json_build_object('id', f.id, 'asset', f.asset, 'account', f.account, 'rule_id', left(f.rule_id, 500), 'file', left(f.file, 500),
				'line', f.line, 'purl', left(f.purl, 500), 'license', left(f.license, 500), 'url', left(f.url, 500),
				'method', left(f.method, 500), 'resource', left(f.resource, 500)) AS place
			FROM (SELECT * FROM g WHERE places > 0 AND ($2 = '' OR sev = array_position(` + levels + `, $2))` + order + ` LIMIT $1) g
			JOIN finding f ON f.id = g.oldest` + order + `) r)`
	err = s.Pool.QueryRow(ctx, query, uncached(f.args)...).Scan(&out.Total, &out.PRCopies, &out.Assets, &out.groups)
	for i, g := range out.groups {
		if g.Kind == "dependency" && g.Place.PURL != nil {
			out.groups[i].Title = packageName(*g.Place.PURL)
		}
	}
	return out, err
}

// countsSlot is the counts' own slot: they never wait for a list, and no list waits for them.
var countsSlot = make(chan struct{}, 1)

// countsTimeout is short: numbers in a menu are not worth more of the database's one CPU, which the lists need too.
var countsTimeout = 5 * time.Second

// levels (SQL): the severities, lowest first, so a higher position is worse.
const levels = `ARRAY['info', 'low', 'medium', 'high', 'critical']`

// openPlace (SQL): finding f is a place of an open problem, as in Groups with status=open.
const openPlace = `f.status = 'open' AND NOT (` + prCopy + `)`

// problemGroup is what openProblems counts by; the severity is the problem's highest, as in Groups.
type problemGroup struct{ kind, severity string }

// openProblems counts the open problems as Groups counts them with status=open; a group that has none is missing. The
// one place for that number: the menu and the metrics both take it from here.
func (s *Service) openProblems(ctx context.Context) (map[problemGroup]int, error) {
	n := map[problemGroup]int{}
	rows, _ := s.Pool.Query(ctx, `SELECT kind, (`+levels+`)[sev], count(*)
		FROM (SELECT f.kind, `+problemKey+` AS key, max(array_position(`+levels+`, f.severity)) AS sev
			FROM finding f WHERE `+openPlace+` GROUP BY 1, 2) p GROUP BY kind, sev`)
	var g problemGroup
	var count int
	_, err := pgx.ForEachRow(rows, []any{&g.kind, &g.severity, &count}, func() error { n[g] = count; return nil })
	return n, err
}

// Counts handles GET /v1/findings/counts: {"open": n, "kinds": {"dependency": n, …}}, the open problems as Groups counts
// them with status=open, together and by kind; a kind that has none is left out.
func (s *Service) Counts(w http.ResponseWriter, r *http.Request) {
	if !onlyParams(w, r) {
		return
	}
	var out struct {
		Open  int            `json:"open"`
		Kinds map[string]int `json:"kinds"`
	}
	out.Kinds = map[string]int{}
	if slowQuery(w, r, countsSlot, countsTimeout, "count problems", "counting took too long", func(ctx context.Context) error {
		problems, err := s.openProblems(ctx)
		for g, n := range problems {
			out.Open += n
			out.Kinds[g.kind] += n
		}
		return err
	}) {
		web.JSON(w, http.StatusOK, out)
	}
}

// slowQuery runs a query that can take seconds: one at a time per slot, the next ones wait, each at most timeout in all.
// ok = false: the error is already written, or the page dropped the request.
func slowQuery(w http.ResponseWriter, r *http.Request, slot chan struct{}, timeout time.Duration, name, tooLong string, query func(context.Context) error) (ok bool) {
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	err := inSlot(ctx, slot, query)
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		slog.Warn(name+": too slow", "after", timeout)
		web.JSON(w, http.StatusServiceUnavailable, map[string]string{"error": tooLong})
		return false
	}
	if r.Context().Err() != nil { // the page dropped this request for a newer one: nobody to answer, nothing to log
		return false
	}
	if err != nil {
		slog.Error(name, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return false
	}
	return true
}

// inSlot runs query once slot is free, or gives up when ctx ends. The slot is free again before the caller writes its
// answer: a slow reader keeps nobody waiting.
func inSlot(ctx context.Context, slot chan struct{}, query func(context.Context) error) error {
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
	case <-ctx.Done():
		return ctx.Err()
	}
	return query(ctx)
}

// packageName is a purl's package as people name it: @scope/name, group/artifact, a module path; a Linux package goes
// without its distribution. Decoding it can bring back hidden characters and line breaks, so it is cleaned here.
func packageName(purl string) string {
	typ, name, _ := strings.Cut(strings.TrimPrefix(versionless(purl), "pkg:"), "/")
	if _, n, ok := strings.Cut(name, "/"); ok && slices.Contains([]string{"alpm", "apk", "deb", "rpm"}, typ) {
		name = n
	}
	return cmp.Or(clean(oneLine(name), 300), clean(purl, 300))
}

// TriageMany handles PATCH /v1/findings {"ids": [1 to 1,000], "status", "reason", "note"}: Triage's change on several
// findings, in one statement, so all or nothing. It takes ids, never a problem: a place found later must start open. It
// ignores open findings and restores those a person (or an agent over MCP) ignored; every other one stays as it is, its
// reason and note too. 200 {"changed": n}; an id given twice counts once, an unknown one is skipped like a fixed one.
func (s *Service) TriageMany(w http.ResponseWriter, r *http.Request) {
	if !web.IsJSON(r) { // same CORS reason as Create
		web.JSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
		return
	}
	var in struct {
		IDs []int64 `json:"ids"`
		triage
	}
	err := web.DecodeJSON(w, r, &in, 64<<10) // room for 1,000 of the longest ids, one a line, and Triage's 8 KiB
	bad, typ := in.bad(), (*json.UnmarshalTypeError)(nil)
	switch {
	case errors.As(err, new(*http.MaxBytesError)):
		bad = "the body must be at most 64 KiB"
	case errors.As(err, &typ) && strings.HasPrefix(typ.Field, "ids"), err == nil && (len(in.IDs) < 1 || len(in.IDs) > 1000 || slices.Min(in.IDs) < 1):
		bad = "ids must be a list of 1 to 1000 positive integers"
	case err != nil:
		bad = web.BadJSON(err)
	}
	if bad != "" {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": bad})
		return
	}
	var changed []int64
	for end := time.Now().Add(500 * time.Millisecond); ; time.Sleep(50 * time.Millisecond) {
		// NOWAIT, not lock_timeout: what never waits while it holds rows is never half of a deadlock, which a scan's save could lose
		err = auth.Change(r.Context(), s.Pool, func(tx pgx.Tx) (auth.Line, error) {
			rows, _ := tx.Query(r.Context(), setTriage+`f.id IN (SELECT l.id FROM finding l WHERE l.id = ANY($1) FOR NO KEY UPDATE NOWAIT)
				AND CASE WHEN $2 = 'ignored' THEN f.status = 'open' ELSE f.ignored_reason IN ('false_positive', 'accepted_risk') END RETURNING f.id`,
				in.IDs, in.Status, in.Reason, in.Note)
			var err error
			if changed, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil || len(changed) == 0 {
				return auth.Line{}, err
			}
			slices.Sort(changed)
			return in.line(r.Context(), s, tx, changed)
		})
		if pe := (*pgconn.PgError)(nil); !errors.As(err, &pe) || pe.Code != "55P03" {
			break
		}
		if time.Now().After(end) {
			web.JSON(w, http.StatusConflict, map[string]string{"error": "a scan is saving some of these findings and nothing was changed: try again"})
			return
		}
	}
	if err != nil {
		slog.Error("triage findings", "ids", len(in.IDs), "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusOK, map[string]int{"changed": len(changed)})
}
