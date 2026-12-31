package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/web"
)

// VEX applied: statements from uploads and imported SBOMs (vex_document) and from the scanned tree's .openvex.json and
// .vex/*.json. Like .beriteignore the result is derived, not sticky: every scan of an asset and every upload or delete
// recomputes reason vex from the statements valid then.
const (
	vexFileName = ".openvex.json"
	vexDirName  = ".vex"
	maxVEXFile  = 1 << 20
	maxVEXFiles = 32
	// shortcut: one cap for a tree's VEX files together, so a PR's target branch holds at most this in the worker;
	// raise it if a real repo ships more.
	maxVEXTree = 8 << 20
	// vexFileReason is the reason of a repo VEX file's gap.
	vexFileReason    = "This VEX file was not applied, so its statements ignore nothing"
	vexMalwareReason = "VEX can't ignore malware: a statement says not_affected or fixed for a malicious package, which stays open"
)

var errVEXName = errors.New("not read: its name has characters other than letters, digits, space and . _ / -")

// vexFile is one repo VEX file: its path in the tree and content, or why it was not read.
type vexFile struct {
	name, data string
	err        error
}

// readVEXFiles reads root's .openvex.json and the .json files right inside .vex/ (no recursion), as readTreeFile
// reads .beriteignore: a symlink, FIFO, nested folder or .vex that is no folder comes back as an error to report.
func readVEXFiles(root *os.Root) (files []vexFile) {
	total := 0
	add := func(name string) {
		if total > maxVEXTree { // parseVEXFiles already reports the file that went over; the rest are not read
			files = append(files, vexFile{name: name, err: fmt.Errorf("not read: the VEX files are over %d MiB together", maxVEXTree>>20)})
			return
		}
		if data, err := readTreeFile(root, name, maxVEXFile); data != nil || err != nil {
			f := vexFile{name: name, err: err}
			if data != nil {
				f.data = *data
				total += len(f.data)
			}
			files = append(files, f)
		}
	}
	add(vexFileName)
	fi, err := root.Lstat(vexDirName)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return files
	case err == nil && !fi.IsDir():
		err = errors.New("not a folder")
	}
	if err != nil {
		return append(files, vexFile{name: vexDirName, err: err})
	}
	walkRoot(root, vexDirName, func(name string, e fs.DirEntry, err error) error { // in batches: the tree's author fills it
		switch {
		case err != nil:
			files = append(files, vexFile{name: vexDirName, err: err})
		case name == vexDirName:
		case len(files) > maxVEXFiles: // parseVEXFiles reports the rest
			return fs.SkipAll
		case e.IsDir():
			files = append(files, vexFile{name: name, err: errors.New("a folder: only files right inside .vex/ are read")})
			return fs.SkipDir
		case strings.HasSuffix(e.Name(), ".json") && !vexName.MatchString(e.Name()): // as a clone refuses it
			files = append(files, vexFile{name: name, err: errVEXName})
		case strings.HasSuffix(e.Name(), ".json"):
			add(name)
		}
		return nil
	})
	return files
}

// parseVEXFiles parses one tree's VEX files (label: " (default branch)" for a PR's second tree) into statements whose
// source is the file. A file that is unreadable, over a cap or not OpenVEX/CycloneDX VEX is a gap, never applied in
// part. read counts the files applied, unmatched the packages they named in a way no finding can match (a CPE).
func parseVEXFiles(files []vexFile, label string, received time.Time) (stmts []vexStatement, read, unmatched int, gaps []coverageGap) {
	total := 0
	for i, f := range files {
		if i == maxVEXFiles {
			gaps = append(gaps, coverageGap{File: vexDirName + label, Check: "vex", Count: len(files) - i, Examples: []string{},
				Reason: fmt.Sprintf("More than %d VEX files: the rest were not read", maxVEXFiles)})
			break
		}
		err := f.err
		var d *vexDoc
		if err == nil {
			total += len(f.data)
			switch {
			case len(f.data) > maxVEXFile:
				err = fmt.Errorf("over %d MiB", maxVEXFile>>20)
			case total > maxVEXTree:
				err = fmt.Errorf("the VEX files are over %d MiB together", maxVEXTree>>20)
			case strings.Contains(f.data, `"csaf_version"`):
				err = errors.New("CSAF is not supported: use OpenVEX or CycloneDX VEX")
			default:
				d, err = parseVEX(strings.NewReader(strings.TrimPrefix(f.data, "\uFEFF")), received)
			}
		}
		if err == nil && len(stmts)+len(d.Statements) > maxVEXStatements {
			err = fmt.Errorf("more than %d statements in all VEX files together", maxVEXStatements)
		}
		if err != nil {
			q := strconv.QuoteToGraphic(f.name) // the name as read: bidi, ESC or a newline shown escaped, never acted on
			gaps = append(gaps, coverageGap{File: q[1:len(q)-1] + label, Check: "vex", Count: 1, Examples: []string{Inert(err.Error(), 200)}, Reason: vexFileReason})
			continue
		}
		read, unmatched = read+1, unmatched+d.Unmatched
		for _, st := range d.Statements {
			st.Source = f.name + label
			stmts = append(stmts, st)
		}
	}
	return stmts, read, unmatched, gaps
}

// vexSummary is scan.vex: what VEX did in a scan; null = the asset has no VEX at all.
type vexSummary struct {
	Files              int `json:"files"`     // repo VEX files applied
	Documents          int `json:"documents"` // uploaded and SBOM-embedded documents of the asset
	Statements         int `json:"statements"`
	Ignored            int `json:"ignored"` // findings ignored with reason vex
	Affected           int `json:"affected"`
	UnderInvestigation int `json:"under_investigation"`
	Unmatched          int `json:"unmatched"`   // statements that apply to no finding, plus packages no finding can match (a CPE)
	Versionless        int `json:"versionless"` // statements for every version of a package
}

// vexView is finding.vex: the statement that applies to the finding now.
type vexView struct {
	Status        string    `json:"status"`
	Justification string    `json:"justification"`
	Statement     string    `json:"statement"` // OpenVEX impact_statement/status_notes, CycloneDX detail
	Action        string    `json:"action"`    // OpenVEX action_statement, CycloneDX response
	Source        string    `json:"source"`    // upload | sbom | the repo file's path
	DocumentID    *int64    `json:"document_id"`
	Timestamp     time.Time `json:"timestamp"`
}

func vexIgnores(s *vexStatement) bool {
	return s != nil && (s.Status == "not_affected" || s.Status == "fixed")
}

// applyVEX applies the asset's VEX to its dependency findings in tx. base is the asset documents are stored on.
// The worker (scanID > 0) passes the scanned asset (base, or base#pr/<n>, base@<ref>) and sets: the statements of
// each tree's VEX files (a PR/MR into another branch: the target's, then the default branch's, and a statement from
// the files ignores only if every tree's does, the stricter of the two). The api (scanID 0, at upload and delete)
// covers base and its #pr/ and @ref assets; a repo file's statement is known there only as a finding's current vex.
// A not_affected or fixed statement ignores (reason vex) an open finding (the worker: one this scan reported) or one
// .beriteignore ignored; a vex finding whose statement is gone or no longer ignores is open again. A finding that
// merges several installed versions is ignored only if a statement ignores each of them. Hand-made ignores
// are never touched. It returns the summary (without files) and, per document, its statements that matched nothing.
func applyVEX(ctx context.Context, tx pgx.Tx, scanID int64, base, asset string, sets [][]vexStatement) (sum vexSummary, unmatched map[int64]int, gaps []coverageGap, err error) {
	// It reads the statements, then the findings: an upload committed in between would be undone.
	if err := vexLock(ctx, tx, base); err != nil {
		return sum, nil, nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM vex_document WHERE asset = $1`, base).Scan(&sum.Documents); err != nil {
		return sum, nil, nil, err
	}
	if scanID == 0 {
		asset = base
	}
	scope := `f.kind = 'dependency' AND (f.asset = $1 OR $2 AND (starts_with(f.asset, $1 || '#pr/') OR starts_with(f.asset, $1 || '@')))`
	wide := scanID == 0 && strings.HasPrefix(base, "https://")
	// The packages of the findings, and which of them a finding reports as malware (a MAL- id) on its asset.
	rows, _ := tx.Query(ctx, `SELECT DISTINCT f.asset, coalesce(left(f.purl, 8192), ''), EXISTS (SELECT FROM unnest(ARRAY[f.rule_id] || f.aliases ||
		ARRAY(SELECT s.rule_id FROM finding_source s WHERE s.finding_id = f.id)) id WHERE id ILIKE 'MAL-%') FROM finding f WHERE `+scope, asset, wide)
	pkgs, malPkg := map[string]bool{}, map[string]bool{}
	var fasset, fpurl string
	var mal bool
	if _, err := pgx.ForEachRow(rows, []any{&fasset, &fpurl, &mal}, func() error {
		b, _ := cutVersion(vexPURL(fpurl))
		pkgs[b], malPkg[fasset+" "+b] = true, malPkg[fasset+" "+b] || mal
		return nil
	}); err != nil {
		return sum, nil, nil, err
	}
	// Only statements about those packages are loaded (each row repeats its statement's ids and text); the rest are
	// counted, and unmatched, without their ids.
	unmatched = map[int64]int{}
	var all []vexStatement
	var row vexStatement
	var rel bool
	rows, _ = tx.Query(ctx, `SELECT x.rel, d.id, d.source, CASE WHEN x.rel THEN s.vulns ELSE '{}' END, s.purl, s.vers, s.status, s.justification, s.note, s.action, s.ts
		FROM vex_statement s JOIN vex_document d ON d.id = s.document_id, LATERAL (SELECT regexp_replace(s.purl, '@[^@/]*$', '') = ANY($2) AS rel) x
		WHERE d.asset = $1 ORDER BY d.id`, base, slices.AppendSeq([]string{}, maps.Keys(pkgs))) // {} not NULL: rel stays a bool
	if _, err := pgx.ForEachRow(rows, []any{&rel, &row.DocID, &row.Source, &row.Vulns, &row.PURL, &row.Range, &row.Status, &row.Justification, &row.Note, &row.Action, &row.TS}, func() error {
		sum.Statements++
		if row.versionless() {
			sum.Versionless++
		}
		if rel {
			all = append(all, row)
		} else {
			sum.Unmatched++
			unmatched[row.DocID]++
		}
		return nil
	}); err != nil {
		return sum, nil, nil, err
	}
	set := make([]int, len(all)) // -1: every tree; k: tree k's files only
	for i := range set {
		set[i] = -1
	}
	for k, ss := range sets {
		for _, s := range ss {
			all, set = append(all, s), append(set, k)
			if sum.Statements++; s.versionless() {
				sum.Versionless++
			}
		}
	}
	byBase := map[string][]int{}
	for i, s := range all {
		b, _ := cutVersion(s.PURL)
		byBase[b] = append(byBase[b], i)
	}
	hit := make([]bool, len(all))

	rows, _ = tx.Query(ctx, `SELECT f.id, f.asset, left(f.title, 32768) || coalesce(' ' || left(f.description, 32768), ''), coalesce(left(f.purl, 8192), ''), f.rule_id,
		f.aliases || coalesce((SELECT array_agg(s.rule_id) FROM finding_source s WHERE s.finding_id = f.id), '{}'),
		f.status, coalesce(f.ignored_reason, ''), $3 = 0 OR f.last_seen_scan_id = $3, f.vex, f.versions, $4 = ANY(f.cwe)
		FROM finding f WHERE `+scope, asset, wide, scanID, cweMalware)
	var ids, ign, reopen []int64
	var views, notes []string
	var id int64
	var title, purl, rule, status, reason string // title: with the description, where queueDeps puts a long one
	var fids, versions []string
	var seen bool
	var old []byte
	var malware []string
	nMal := 0
	if _, err := pgx.ForEachRow(rows, []any{&id, &fasset, &title, &purl, &rule, &fids, &status, &reason, &seen, &old, &versions, &mal}, func() error {
		fids = append(fids, rule)
		b, v := cutVersion(vexPURL(purl))
		if len(versions) == 0 { // a row stored before versions were kept knows only its purl's, until its next scan
			versions = []string{v}
		}
		var extra *vexStatement // the api's only view of a repo file's statement: the one the last scan applied
		var ov vexView
		if scanID == 0 && old != nil && json.Unmarshal(old, &ov) == nil && ov.DocumentID == nil {
			extra = &vexStatement{Status: ov.Status, Justification: ov.Justification, Note: ov.Statement, Action: ov.Action, TS: ov.Timestamp, Source: ov.Source}
		}
		// per tree and installed version the newest statement; the finding gets the first, or one that doesn't ignore
		var st *vexStatement
		for k := range max(1, len(sets)) {
			for j, v := range versions {
				best := extra
				for _, i := range byBase[b] {
					if s := &all[i]; (set[i] == -1 || set[i] == k) && s.matches(b, v, fids) {
						hit[i] = true
						if s.beats(best) {
							best = s
						}
					}
				}
				if k == 0 && j == 0 || vexIgnores(st) && !vexIgnores(best) {
					st = best
				}
			}
		}
		view := ""
		note, ignore := "", false
		if st != nil {
			vv := vexView{Status: st.Status, Justification: st.Justification, Statement: st.Note, Action: st.Action, Source: st.Source, Timestamp: st.TS}
			if st.DocID != 0 {
				vv.DocumentID = &st.DocID
			}
			bv, _ := json.Marshal(vv)
			view = string(bv)
			note, ignore = vexIgnore(st, fids)
			// malware under a GHSA id often has no MAL- alias: its CWE, its title, or a MAL- finding on the package, tells
			ignore = ignore && !mal && !malwareTitle(title) && !malPkg[fasset+" "+b]
			switch {
			case st.Status == "affected" || st.Status == "under_investigation":
				// the scan line says these stayed open: not a finding that is fixed or ignored by hand or by .beriteignore
				if seen && (status == "open" || reason == "vex") {
					if st.Status == "affected" {
						sum.Affected++
					} else {
						sum.UnderInvestigation++
					}
				}
			case !ignore: // vexIgnore refuses an ignoring status only for malware
				if nMal++; len(malware) < 5 {
					malware = append(malware, Inert(rule, 100))
				}
			}
		}
		ids, views = append(ids, id), append(views, view)
		switch {
		case ignore && (reason == "vex" || seen && (status == "open" || reason == "ignore_file")):
			ign, notes = append(ign, id), append(notes, note)
		case !ignore && reason == "vex":
			reopen = append(reopen, id)
		}
		return nil
	}); err != nil {
		return sum, nil, nil, err
	}
	for i, h := range hit {
		if !h {
			sum.Unmatched++
			unmatched[all[i].DocID]++
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE finding f SET vex = NULLIF(v.vex, '')::jsonb FROM unnest($1::bigint[], $2::text[]) v(id, vex)
		WHERE f.id = v.id AND f.vex IS DISTINCT FROM NULLIF(v.vex, '')::jsonb`, ids, views); err != nil {
		return sum, nil, nil, err
	}
	// The status guards keep a hand-made ignore set meanwhile through PATCH /v1/findings.
	tag, err := tx.Exec(ctx, `UPDATE finding f SET status = 'ignored', ignored_reason = 'vex', ignored_note = NULLIF(v.note, ''),
		ignored_at = coalesce(f.ignored_at, now()) FROM unnest($1::bigint[], $2::text[]) v(id, note)
		WHERE f.id = v.id AND (f.status = 'open' OR f.ignored_reason IN ('vex', 'ignore_file'))`, ign, notes)
	if err != nil {
		return sum, nil, nil, err
	}
	sum.Ignored = int(tag.RowsAffected())
	if _, err := tx.Exec(ctx, `UPDATE finding SET status = 'open', ignored_reason = NULL, ignored_note = NULL, ignored_at = NULL
		WHERE id = ANY($1) AND ignored_reason = 'vex'`, reopen); err != nil {
		return sum, nil, nil, err
	}
	if nMal > 0 {
		gaps = []coverageGap{{File: ".", Check: "vex", Count: nMal, Examples: malware, Reason: vexMalwareReason}}
	}
	return sum, unmatched, gaps, nil
}

// scanVEX is the worker's VEX step of scan scanID on asset (documents on base): trees are the repo VEX files of each
// tree applyVEX describes (nil: an image or SBOM, which have none). It stores scan.vex and returns the gaps.
func (s *Service) scanVEX(ctx context.Context, scanID int64, base, asset string, trees [][]vexFile) ([]coverageGap, error) {
	now := time.Now()
	sets := make([][]vexStatement, len(trees))
	var files, unmatched int
	var gaps []coverageGap
	for k, t := range trees {
		label := ""
		if k > 0 {
			label = " (default branch)"
		}
		var n, u int
		var g []coverageGap
		sets[k], n, u, g = parseVEXFiles(t, label, now)
		files, unmatched, gaps = files+n, unmatched+u, append(gaps, g...)
	}
	return gaps, pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		sum, _, g, err := applyVEX(ctx, tx, scanID, base, asset, sets)
		if err != nil {
			return err
		}
		gaps = append(gaps, g...)
		sum.Files, sum.Unmatched = files, sum.Unmatched+unmatched
		var summary []byte // NULL: no VEX at all
		if sum.Documents > 0 || sum.Files > 0 || len(gaps) > 0 {
			summary, _ = json.Marshal(sum)
		}
		_, err = tx.Exec(ctx, `UPDATE scan SET vex = $2 WHERE id = $1`, scanID, summary)
		return err
	})
}

// storeVEX saves document d on asset in tx; pgx.ErrNoRows if the asset has a document with its id already.
func storeVEX(ctx context.Context, tx pgx.Tx, asset, source string, scanID *int64, d *vexDoc) (id int64, err error) {
	var issued *time.Time
	if !d.Issued.IsZero() {
		issued = &d.Issued
	}
	if err := tx.QueryRow(ctx, `INSERT INTO vex_document (asset, source, scan_id, format, doc_id, version, author, issued_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (asset, doc_id) DO NOTHING RETURNING id`,
		asset, source, scanID, d.Format, d.DocID, d.Version, d.Author, issued).Scan(&id); err != nil {
		return 0, err
	}
	rows := make([][]any, len(d.Statements))
	for i, s := range d.Statements {
		rows[i] = []any{id, s.Vulns, s.PURL, s.Range, s.Status, s.Justification, s.Note, s.Action, s.TS}
	}
	_, err = tx.CopyFrom(ctx, pgx.Identifier{"vex_statement"}, []string{"document_id", "vulns", "purl", "vers", "status", "justification", "note", "action", "ts"},
		pgx.CopyFromRows(rows))
	return id, err
}

var errUnknownAsset = errors.New("unknown asset: give the asset of a scan (a scanned path, repo URL, image or sbom://<product>)")

var errVEXFull = fmt.Errorf("this asset's VEX documents together would be over %d documents, %d statements or %d MiB stored: delete or merge documents first",
	maxVEXDocs, maxVEXStatements, maxVEXStored>>20)

// vexLock holds the VEX documents of asset (a base) until tx ends; it can be taken again in the same tx.
func vexLock(ctx context.Context, tx pgx.Tx, asset string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(25, hashtext($1))`, asset)
	return err
}

// vexRoom is errVEXFull when d would take the asset past its limits. Applying loads the statements of all the
// asset's documents, so together they get one document's limits; listing them holds each document's id and author,
// so documents are counted and those bytes stored too. The lock: two uploads at once can't both take the last room.
func vexRoom(ctx context.Context, tx pgx.Tx, asset string, d *vexDoc) error {
	if err := vexLock(ctx, tx, asset); err != nil {
		return err
	}
	var docs, n, stored int
	if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(sum(octet_length(doc_id) + octet_length(author)), 0) FROM vex_document WHERE asset = $1`,
		asset).Scan(&docs, &stored); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT count(*), $2::bigint + coalesce(sum(octet_length(array_to_string(s.vulns, '')) + octet_length(s.justification) +
		octet_length(s.note) + octet_length(s.action) + octet_length(s.vers)), 0) FROM vex_statement s JOIN vex_document d ON d.id = s.document_id WHERE d.asset = $1`,
		asset, stored).Scan(&n, &stored); err != nil {
		return err
	}
	if docs+1 > maxVEXDocs || n+len(d.Statements) > maxVEXStatements || stored+d.stored+len(d.DocID)+len(d.Author) > maxVEXStored {
		return errVEXFull
	}
	return nil
}

// vexAsset is the stored asset raw names: as a scan stores it, or a path relative to BERITE_SCAN_ROOT as the API shows
// paths. errUnknownAsset when no scan has it.
func (s *Service) vexAsset(ctx context.Context, raw string) (string, error) {
	if !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) { // Postgres refuses either in text: no asset has one
		return "", errUnknownAsset
	}
	cands := []string{raw}
	if p, err := Resolve(s.Root, raw); err == nil {
		cands = append(cands, p)
	}
	var asset string
	err := s.Pool.QueryRow(ctx, `SELECT path FROM scan WHERE path = ANY($1) ORDER BY path = $2 DESC LIMIT 1`, cands, raw).Scan(&asset)
	if errors.Is(err, pgx.ErrNoRows) || raw == "" {
		return "", errUnknownAsset
	}
	return asset, err
}

// PostVEX handles POST /v1/vex?asset=<asset> with an OpenVEX or CycloneDX VEX document (≤ 5 MiB, ≤ 10,000
// statements), applied at once: 201 {"id", "statements", "matched", "ignored", "unmatched"}. A document id already
// on the asset is replaced by a higher version (409 for a lower or equal one); 400 bad VEX, an unknown asset, or an
// asset whose documents together would pass one document's limits; 429 + Retry-After while an import or upload runs.
func (s *Service) PostVEX(w http.ResponseWriter, r *http.Request) {
	switch ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct {
	case "application/json", "application/openvex+json", "application/vnd.cyclonedx+json":
	default:
		web.JSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json, application/openvex+json or application/vnd.cyclonedx+json"})
		return
	}
	// One upload at a time, shared with SARIF and SBOM imports: each parse holds up to ~20 MiB of the api's 64.
	select {
	case importSlot <- struct{}{}:
		defer func() { <-importSlot }()
	default:
		w.Header().Set("Retry-After", "10")
		web.JSON(w, http.StatusTooManyRequests, map[string]string{"error": "another import is running; retry later"})
		return
	}
	ctx := r.Context()
	asset, err := s.vexAsset(ctx, r.URL.Query().Get("asset"))
	if err != nil {
		vexFail(w, "upload vex", err)
		return
	}
	h := sha256.New() // the id of a document without one: re-uploading it is a 409, not a copy
	d, err := parseVEX(io.TeeReader(r.Body, h), time.Now())
	if ve := (*vexError)(nil); err != nil && !errors.As(err, &ve) {
		err = &vexError{"the body could not be read"}
	}
	if err != nil {
		vexFail(w, "upload vex", err)
		return
	}
	if d.DocID == "" {
		d.DocID = "sha256:" + hex.EncodeToString(h.Sum(nil))
	}
	var out struct {
		ID         int64 `json:"id"`
		Statements int   `json:"statements"`
		Matched    int   `json:"matched"`
		Ignored    int   `json:"ignored"`
		Unmatched  int   `json:"unmatched"`
	}
	err = auth.Change(ctx, s.Pool, func(tx pgx.Tx) (l auth.Line, err error) {
		var old int64
		var version int
		// no FOR UPDATE: the api may not update documents; a concurrent upload of the id meets the UNIQUE (a 409)
		err = tx.QueryRow(ctx, `SELECT id, version FROM vex_document WHERE asset = $1 AND doc_id = $2`, asset, d.DocID).Scan(&old, &version)
		switch {
		case err == nil && d.Version <= version:
			return l, &vexConflict{version}
		case err == nil:
			_, err = tx.Exec(ctx, `DELETE FROM vex_document WHERE id = $1`, old)
		case errors.Is(err, pgx.ErrNoRows):
			err = nil
		}
		if err != nil {
			return l, err
		}
		if err := vexRoom(ctx, tx, asset, d); err != nil {
			return l, err
		}
		if out.ID, err = storeVEX(ctx, tx, asset, "upload", nil, d); errors.Is(err, pgx.ErrNoRows) {
			return l, &vexConflict{d.Version} // a concurrent upload of the same document
		} else if err != nil {
			return l, err
		}
		_, unmatched, _, err := applyVEX(ctx, tx, 0, asset, "", nil)
		if err != nil {
			return l, err
		}
		out.Statements, out.Unmatched = len(d.Statements), unmatched[out.ID]+d.Unmatched
		err = tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE status = 'ignored' AND ignored_reason = 'vex') FROM finding
			WHERE kind = 'dependency' AND vex->'document_id' = to_jsonb($1::bigint)`, out.ID).Scan(&out.Matched, &out.Ignored)
		return auth.Line{Action: "vex.add", Thing: s.thing(asset), Detail: map[string]any{"document": out.ID, "statements": out.Statements, "ignored": out.Ignored}}, err
	})
	if err != nil {
		vexFail(w, "upload vex", err)
		return
	}
	w.Header().Set("Location", "/v1/vex/"+strconv.FormatInt(out.ID, 10))
	web.JSON(w, http.StatusCreated, out)
}

type vexConflict struct{ version int }

func (e *vexConflict) Error() string {
	return fmt.Sprintf("this asset has the document at version %d already; upload a higher version to replace it", e.version)
}

// vexFail writes the response for err: 400 bad VEX or asset, 409 a version conflict, else 500 (logged as what).
func vexFail(w http.ResponseWriter, what string, err error) {
	var ve *vexError
	var vc *vexConflict
	switch {
	case errors.As(err, &ve), errors.Is(err, errUnknownAsset), errors.Is(err, errVEXFull):
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.As(err, &vc):
		web.JSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	default:
		slog.Error(what, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	}
}

// ListVEX handles GET /v1/vex?asset=<asset>: {"documents": [...]}, newest first.
func (s *Service) ListVEX(w http.ResponseWriter, r *http.Request) {
	asset, err := s.vexAsset(r.Context(), r.URL.Query().Get("asset"))
	if err != nil {
		vexFail(w, "list vex", err)
		return
	}
	type doc struct {
		ID         int64      `json:"id"`
		Source     string     `json:"source"` // upload | sbom
		ScanID     *int64     `json:"scan_id"`
		Format     string     `json:"format"`
		DocID      string     `json:"doc_id"`
		Version    int        `json:"version"`
		Author     string     `json:"author"`
		Issued     *time.Time `json:"issued_at"`
		Uploaded   time.Time  `json:"uploaded_at"`
		Statements int        `json:"statements"`
		Matched    int        `json:"matched"` // findings whose statement comes from it
	}
	rows, err := s.Pool.Query(r.Context(), `SELECT d.id, d.source, d.scan_id, d.format, d.doc_id, d.version, d.author, d.issued_at, d.uploaded_at,
		(SELECT count(*) FROM vex_statement s WHERE s.document_id = d.id),
		(SELECT count(*) FROM finding f WHERE f.kind = 'dependency' AND f.vex->'document_id' = to_jsonb(d.id))
		FROM vex_document d WHERE d.asset = $1 ORDER BY d.id DESC`, asset)
	if err != nil {
		vexFail(w, "list vex", err)
		return
	}
	var d doc
	stream(w, rows, "documents", func() (any, error) {
		return &d, rows.Scan(&d.ID, &d.Source, &d.ScanID, &d.Format, &d.DocID, &d.Version, &d.Author, &d.Issued, &d.Uploaded, &d.Statements, &d.Matched)
	})
}

// DeleteVEX handles DELETE /v1/vex/{id}: 204, and the findings it ignored reopen at once; 404 unknown id.
func (s *Service) DeleteVEX(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	ctx := r.Context()
	err = auth.Change(ctx, s.Pool, func(tx pgx.Tx) (auth.Line, error) {
		var asset string
		if err := tx.QueryRow(ctx, `DELETE FROM vex_document WHERE id = $1 RETURNING asset`, id).Scan(&asset); err != nil {
			return auth.Line{}, err
		}
		_, _, _, err := applyVEX(ctx, tx, 0, asset, "", nil)
		return auth.Line{Action: "vex.delete", Thing: s.thing(asset), Detail: map[string]any{"document": id}}, err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		vexFail(w, "delete vex", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
