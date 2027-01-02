package scan

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/ai"
	"github.com/berite-dev/berite/internal/jsonstream"
	"github.com/berite-dev/berite/internal/queue"
)

// summaryMarker starts Berite's PR/MR comment, so the next scan of that PR/MR edits it instead of adding one.
const summaryMarker = "<!-- berite:scan-summary -->"

var severities = []string{"critical", "high", "medium", "low", "info"}

// gitHTTP calls the GitHub/GitLab REST APIs (stdlib: a status, a comment list and one edit). No redirects: a
// redirect to another host would carry PRIVATE-TOKEN along (Go drops only Authorization).
var gitHTTP = &http.Client{Timeout: 20 * time.Second, Transport: gitTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// gitTransport is Go's default one (it keeps HTTPS_PROXY, git-api-proxy) with less room for an answer's headers: Go's 10 MiB
// of very short ones take more memory than the worker has.
var gitTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxResponseHeaderBytes = 64 << 10
	return t
}()

// feedback posts a PR/MR scan's result if the provider's token is set: one commit status on the scanned commit and
// one summary comment on the PR/MR, edited by later scans of it. A failure is logged and never fails the scan.
func (s *Service) feedback(ctx context.Context, scanID int64) { s.sendFeedback(ctx, scanID, false) }

// startFeedback sets a starting PR/MR scan's commit status to pending, so the PR/MR shows the scan is on its way. A newer
// scan of the commit owns its status. Best effort: a failure is only logged, since the result's status follows.
func (s *Service) startFeedback(ctx context.Context, scanID int64) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var provider, repoURL, sha string
	var conn *int64
	var pr int
	err := s.Pool.QueryRow(ctx, `SELECT r.provider, r.url, r.connection_id, s.ref, s.pr FROM scan s JOIN repo r ON r.id = s.repo_id WHERE s.id = $1 AND s.pr IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM scan n WHERE n.repo_id = s.repo_id AND n.pr = s.pr AND n.id > s.id AND coalesce(n.commit_sha, n.ref) = s.ref)`,
		scanID).Scan(&provider, &repoURL, &conn, &sha, &pr)
	if errors.Is(err, pgx.ErrNoRows) {
		return
	}
	var hosts []GitHost
	if err == nil {
		hosts, err = s.apiHosts(ctx)
	}
	if err == nil {
		h, herr := hostOfRepo(hosts, provider, repoURL, conn)
		if herr != nil || h.Token == "" || !shaRe.MatchString(sha) {
			return
		}
		err = s.postStatus(ctx, h, fullName(repoURL), sha, pr, "pending", "Berite is scanning this commit", s.scanLink(scanID))
	}
	// a scan's second attempt: GitLab refuses to set running twice
	if err != nil && !strings.Contains(err.Error(), "Cannot transition status") {
		slog.Warn("PR/MR pending status not posted", "scan", scanID, "err", err)
	}
}

// FeedbackJob retries a failed PR/MR feedback on the integrations queue worker: {"scan_id": N, "hints": bool}.
const FeedbackJob = "pr.feedback"

// feedbackTries spreads the retries over 63 minutes: GitHub's hourly rate limit resets within 60.
const feedbackTries = 8

// sendFeedback is feedback; hints = only edit the comment, now that the scan's AI hints are in. A failure that a
// retry can fix is queued as a FeedbackJob, so the queue's backoff retries it.
func (s *Service) sendFeedback(ctx context.Context, scanID int64, hints bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if err := s.postFeedback(ctx, scanID, hints); err != nil {
		slog.Warn("PR/MR feedback not posted", "scan", scanID, "hints", hints, "err", err)
		if errors.Is(err, queue.ErrNoRetry) {
			return
		}
		if err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			return queue.EnqueueTries(ctx, tx, FeedbackJob, map[string]any{"scan_id": scanID, "hints": hints}, feedbackTries)
		}); err != nil {
			slog.Error("PR/MR feedback retry not queued", "scan", scanID, "err", err)
		}
	}
}

// RunFeedback is the queue handler for FeedbackJob.
func (s *Service) RunFeedback(ctx context.Context, payload []byte) error {
	var p struct {
		ScanID int64 `json:"scan_id"`
		Hints  bool  `json:"hints"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("%w: %v", queue.ErrNoRetry, err)
	}
	return s.postFeedback(ctx, p.ScanID, p.Hints)
}

// hintsIn edits the PR/MR comment once the triage requests of the scan behind AI request id are all answered. When
// a newer scan of the PR/MR saw the finding while the request was pending (that scan reused the pending request), the
// answer is for older code: that scan asks again.
func (s *Service) hintsIn(ctx context.Context, id int64) {
	var scanID int64
	var stale bool
	err := s.Pool.QueryRow(ctx, `SELECT s.id, r.scan_id <> s.id FROM ai_result r JOIN finding f ON f.id = r.finding_id JOIN scan s ON s.id = f.last_seen_scan_id
		WHERE r.id = $1 AND r.action = 'triage' AND s.pr IS NOT NULL AND s.status = 'done' AND f.status <> 'fixed'
		AND NOT EXISTS (SELECT 1 FROM scan n WHERE n.repo_id = s.repo_id AND n.pr = s.pr AND n.id > s.id)
		AND (r.scan_id <> s.id OR NOT EXISTS (SELECT 1 FROM ai_result p WHERE p.scan_id = s.id AND p.action = 'triage' AND p.status = 'pending'))`,
		id).Scan(&scanID, &stale)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		slog.Warn("PR/MR AI hints not posted", "ai", id, "err", err)
	case stale:
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if err := s.askHints(ctx, scanID); err != nil {
			slog.Warn("PR/MR AI hints not asked", "scan", scanID, "err", err)
		}
	default:
		s.sendFeedback(ctx, scanID, true)
	}
}

// postFeedback with hints set never posts a status, and drops the edit once the PR/MR has a newer scan: its comment
// is the newer one's.
func (s *Service) postFeedback(ctx context.Context, scanID int64, hints bool) error {
	var provider, repoURL, status string
	var errClass, sha *string
	var conn *int64
	var pr int
	var newer, sameNewer bool
	err := s.Pool.QueryRow(ctx, `SELECT r.provider, r.url, r.connection_id, s.status, s.error, coalesce(s.commit_sha, s.ref), s.pr,
		EXISTS (SELECT 1 FROM scan n WHERE n.repo_id = s.repo_id AND n.pr = s.pr AND n.id > s.id),
		EXISTS (SELECT 1 FROM scan n WHERE n.repo_id = s.repo_id AND n.pr = s.pr AND n.id > s.id AND coalesce(n.commit_sha, n.ref) = coalesce(s.commit_sha, s.ref))
		FROM scan s JOIN repo r ON r.id = s.repo_id WHERE s.id = $1 AND s.pr IS NOT NULL`, scanID).Scan(&provider, &repoURL, &conn, &status, &errClass, &sha, &pr, &newer, &sameNewer)
	if errors.Is(err, pgx.ErrNoRows) || sameNewer || hints && (newer || status != "done") { // not a PR/MR scan, the repo was deleted, or a newer scan of this commit owns its status
		return nil
	}
	if err != nil {
		return err
	}
	hosts, err := s.apiHosts(ctx)
	if err != nil {
		return err
	}
	h, err := hostOfRepo(hosts, provider, repoURL, conn)
	if err != nil || h.Token == "" {
		return nil // its server is gone, or has no login: nobody waits for an answer there
	}
	if sha == nil || !shaRe.MatchString(*sha) {
		return errors.New("no commit sha to post a status on")
	}
	link := s.scanLink(scanID)
	state, desc, body, err := s.summary(ctx, scanID, status, errClass, *sha, link)
	if err != nil {
		return err
	}

	repo, n := fullName(repoURL), strconv.Itoa(pr)
	// Paths are concatenated, not formatted: GitLab's project id is the path-escaped full name (g%2Fp). Gitea's API is
	// GitHub's shape under /api/v1.
	var listPath, editPath, editMethod, createPath string
	if provider != "gitlab" {
		createPath = "/repos/" + repo + "/issues/" + n + "/comments"
		listPath, editPath, editMethod = createPath+"?per_page=100", "/repos/"+repo+"/issues/comments/", http.MethodPatch
	} else {
		createPath = "/projects/" + url.PathEscape(repo) + "/merge_requests/" + n + "/notes"
		listPath, editPath, editMethod = createPath+"?per_page=100&sort=asc", createPath+"/", http.MethodPut
	}
	// A refused status still gets the comment; its error is returned last, so a retry still runs.
	var stErr error
	if !hints {
		stErr = s.postStatus(ctx, h, repo, *sha, pr, state, desc, link)
		if newer {
			return stErr // the comment belongs to the PR/MR's newest scan: an older one ending late must not overwrite it
		}
	}
	// Our comment = the token owner's comment that starts with the marker; anyone can paste the marker.
	var me struct{ Login, Username string }
	if err := s.gitAPI(ctx, h, http.MethodGet, "/user", nil, &me); err != nil {
		return err
	}
	who := cmp.Or(me.Login, me.Username)
	if who == "" {
		return errors.New("GET /user: no login")
	}
	var own int64
	for page := 1; page <= 20 && own == 0; page++ { // ≤ 2,000 comments
		// streamed, each comment under jsonstream's per-value caps: commenters write the bodies, and Gitea's list is unpaged
		n := 0
		each := func(dec *json.Decoder, g *jsonstream.Guard) error {
			return jsonstream.Array(dec, func() error {
				var it struct {
					ID     int64
					Body   string
					User   struct{ Login string }    // GitHub
					Author struct{ Username string } // GitLab
				}
				if err := g.Decode(dec, &it); err != nil {
					return err
				}
				if n++; own == 0 && cmp.Or(it.User.Login, it.Author.Username) == who && strings.HasPrefix(it.Body, summaryMarker) {
					own = it.ID
				}
				return nil
			})
		}
		if err := s.gitAPI(ctx, h, http.MethodGet, listPath+"&page="+strconv.Itoa(page), nil, each); err != nil && own == 0 {
			return err
		}
		if n < 100 || provider == "gitea" { // Gitea ignores page and returns every comment at once
			break
		}
	}
	msg := map[string]string{"body": body}
	if own != 0 {
		err = s.gitAPI(ctx, h, editMethod, editPath+strconv.FormatInt(own, 10), msg, nil)
	} else {
		err = s.gitAPI(ctx, h, http.MethodPost, createPath, msg, nil)
	}
	if err != nil || hints || !s.AI.PRNotes || status != "done" {
		return cmp.Or(err, stErr)
	}
	// asked only now, so a fast answer's edit can't come before the comment exists
	return cmp.Or(s.askHints(ctx, scanID), stErr)
}

// postStatus sets the commit status berite on a PR/MR's commit; state is GitHub's word for it.
func (s *Service) postStatus(ctx context.Context, h *GitHost, repo, sha string, pr int, state, desc, link string) error {
	st := map[string]string{"state": state, "description": desc}
	if link != "" {
		st["target_url"] = link
	}
	if h.Name != "gitlab" {
		st["context"] = "berite"
		return s.gitAPI(ctx, h, http.MethodPost, "/repos/"+repo+"/statuses/"+sha, st, nil)
	}
	p := "/projects/" + url.PathEscape(repo)
	st["name"], st["state"] = "berite", map[string]string{"pending": "running", "success": "success", "failure": "failed", "error": "failed"}[state]
	// GitLab files a status without a ref under a branch holding the commit, and refuses it when none does (a
	// fork's MR): an MR inside the project names its branch. A failed lookup only leaves GitLab to guess.
	var mr struct {
		ProjectID       int64  `json:"project_id"`
		SourceProjectID int64  `json:"source_project_id"`
		SourceBranch    string `json:"source_branch"`
	}
	fork := false
	if s.gitAPI(ctx, h, http.MethodGet, p+"/merge_requests/"+strconv.Itoa(pr), nil, &mr) == nil && mr.SourceBranch != "" {
		if fork = mr.SourceProjectID != mr.ProjectID; !fork {
			st["ref"] = mr.SourceBranch
		}
	}
	err := s.gitAPI(ctx, h, http.MethodPost, p+"/statuses/"+sha, st, nil)
	if err != nil && fork { // no retry: GitLab gives the same answer each time
		return fmt.Errorf("%w: a fork's commit: %w", queue.ErrNoRetry, err)
	}
	return err
}

// scanLink is the scan's page in the app; "" without BERITE_PUBLIC_URL.
func (s *Service) scanLink(scanID int64) string {
	if s.PublicURL == "" {
		return ""
	}
	return strings.TrimSuffix(s.PublicURL, "/") + "/app/#/scans/" + strconv.FormatInt(scanID, 10)
}

// findingTitle is a finding's title in a PR/MR comment or a chat alert. A dependency's starts with its advisory id: two
// advisories of one package can share a title.
func findingTitle(kind, ruleID, title, purl string) string {
	if kind == "dependency" && !strings.Contains(title, ruleID) {
		title = ruleID + ": " + title
	}
	if purl != "" {
		title += " (" + purl + ")"
	}
	return title
}

// askHints asks for a triage of each of the scan's top 5 new open findings (AIAsk's request: a stored answer is
// reused). When none was queued, no job will edit the comment, so it is edited now.
func (s *Service) askHints(ctx context.Context, scanID int64) error {
	rows, err := s.Pool.Query(ctx, `SELECT id FROM (`+topNew+`) t`, scanID, severities, "open")
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil || len(ids) == 0 {
		return err
	}
	queued := false
	for _, id := range ids {
		var rec aiRecord
		q, err := s.requestAI(ctx, id, "triage", false, &rec)
		if err != nil {
			return err
		}
		queued = queued || q
	}
	if !queued {
		return s.postFeedback(ctx, scanID, true)
	}
	return nil
}

// topNew (SQL; $1 scan, $2 severities, $3 status) is the scan's top 5 new findings of a status, open ones or those
// .beriteignore ignored, by severity.
const topNew = `SELECT f.id, severity, kind, title, CASE WHEN kind = 'dast' THEN coalesce(url, '') ELSE file END,
	coalesce(line, 0), coalesce(purl, ''), rule_id FROM finding f
	WHERE last_seen_scan_id = $1 AND status = $3 AND (status = 'open' OR ignored_reason = 'ignore_file') AND ` + notOnBase + `
	ORDER BY array_position($2::text[], severity), id LIMIT 5`

// verdicts are a triage verdict's words in a PR/MR comment.
var verdicts = map[string]string{"true_positive": "likely a real issue", "false_positive": "likely a false positive", "unsure": "unsure"}

// prHints are the AI hint cells of the findings ids, from their latest triage by this model of their last scan
// (pending ones have none yet), and the footer under them; "" when none is in.
func (s *Service) prHints(ctx context.Context, ids []int64) (map[int64]string, string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT DISTINCT ON (r.finding_id) r.finding_id, r.status, coalesce(r.output, ''), coalesce(r.error, '')
		FROM ai_result r JOIN finding f ON f.id = r.finding_id
		WHERE r.finding_id = ANY($1) AND r.action = 'triage' AND r.model = $2 AND r.scan_id = f.last_seen_scan_id AND r.status <> 'pending'
		ORDER BY r.finding_id, r.id DESC`, ids, s.AI.Model)
	if err != nil {
		return nil, "", err
	}
	out, paused, model := map[int64]string{}, false, mdSafe(s.AI.Model, 60)
	var id int64
	var status, output, class string
	if _, err := pgx.ForEachRow(rows, []any{&id, &status, &output, &class}, func() error {
		var t ai.Triage
		if json.Unmarshal([]byte(output), &t); status == "done" && verdicts[t.Verdict] != "" {
			out[id] = "AI (" + model + "): " + verdicts[t.Verdict] + ". " + mdSafe(t.Reason, 120)
		} else {
			out[id], paused = "AI hint unavailable", paused || class == "cap_reached"
		}
		return nil
	}); err != nil || len(out) == 0 {
		return nil, "", err
	}
	if paused {
		return out, "AI hints are paused this month: the AI token cap is reached. They don't change the check.", nil
	}
	return out, "AI hints are suggestions from " + model + "; they don't change the check.", nil
}

// summary is the status (success; failure when the PR/MR brings a new critical or high finding; error when the scan
// failed or a SAST tool's results are missing from it), its ≤ 140-character description and the comment: counts by
// severity and kind, the top 5 new findings (new = the base has no open or ignored finding with that key, see run's
// suffix) and the app link.
func (s *Service) summary(ctx context.Context, scanID int64, status string, errClass *string, sha, link string) (state, desc, body string, err error) {
	var b strings.Builder
	b.WriteString(summaryMarker + "\n")
	if status != "done" {
		class := cmp.Or(deref(errClass), status)
		fmt.Fprintf(&b, "**Berite** could not scan `%s`: %s.\n", sha[:12], mdText(class, 40))
		if link != "" {
			fmt.Fprintf(&b, "\n[Scan %d in Berite](%s)\n", scanID, link)
		}
		if status == "canceled" {
			return "error", "Berite scan canceled", b.String(), nil
		}
		return "error", "Berite scan failed: " + class, b.String(), nil
	}
	rows, err := s.Pool.Query(ctx, `SELECT severity, kind, count(*), count(*) FILTER (WHERE `+notOnBase+`)
		FROM finding f WHERE last_seen_scan_id = $1 AND status = 'open' GROUP BY 1, 2 ORDER BY 2`, scanID)
	if err != nil {
		return "", "", "", err
	}
	open, fresh := map[string]int{}, map[string]int{}
	var kinds []string
	var perKind []int
	var sev, kind string
	var nOpen, nNew int
	if _, err := pgx.ForEachRow(rows, []any{&sev, &kind, &nOpen, &nNew}, func() error {
		open[sev] += nOpen
		fresh[sev] += nNew
		open[""] += nOpen
		fresh[""] += nNew
		if len(kinds) == 0 || kinds[len(kinds)-1] != kind { // rows come sorted by kind
			kinds, perKind = append(kinds, kind), append(perKind, 0)
		}
		perKind[len(perKind)-1] += nOpen
		return nil
	}); err != nil {
		return "", "", "", err
	}
	state = "success"
	if fresh["critical"]+fresh["high"] > 0 {
		state = "failure"
	}
	// New findings the target branch's .beriteignore hid are named too, so code added under an ignored folder
	// is seen in review (they do not change the state: the file is the repo's own decision).
	var hidden, byVEX int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE ignored_reason = 'ignore_file'), count(*) FILTER (WHERE ignored_reason = 'vex')
		FROM finding f WHERE last_seen_scan_id = $1 AND status = 'ignored' AND `+notOnBase, scanID).Scan(&hidden, &byVEX); err != nil {
		return "", "", "", err
	}
	desc = fmt.Sprintf("%d new (%d critical/high), %d open", fresh[""], fresh["critical"]+fresh["high"], open[""])
	fmt.Fprintf(&b, "**Berite** scanned `%s`: **%d open findings, %d new.**", sha[:12], open[""], fresh[""])
	if hidden > 0 {
		desc += fmt.Sprintf(", %d ignored by .beriteignore", hidden)
		fmt.Fprintf(&b, " **%d new ignored by .beriteignore.**", hidden)
	}
	if byVEX > 0 { // the target branch's VEX files or an upload: visible in review like .beriteignore
		desc += fmt.Sprintf(", %d ignored by VEX", byVEX)
		fmt.Fprintf(&b, " **%d new ignored by VEX.**", byVEX)
	}
	// A SAST tool whose results are missing (by_tool null: over a cap, or Opengrep unfinished) can't vouch for
	// the PR/MR, so the status is error (as when the scan fails, it blocks a required check) and names the tool; its
	// blind "." gap (the last one of its ecosystem: drop adds it after the parse's own) says why.
	rows, err = s.Pool.Query(ctx, `SELECT t.k, coalesce(g.r, ''), coalesce(g.e, '') FROM scan s
		CROSS JOIN jsonb_each(s.sast_not_reported->'by_tool') t(k, v)
		LEFT JOIN LATERAL (SELECT x->>'reason' r, x->'examples'->>0 e FROM jsonb_array_elements(coalesce(s.coverage_gaps, '[]')) WITH ORDINALITY a(x, n)
			WHERE x->>'check' = 'code' AND x->>'file' = '.' AND x->>'ecosystem' = CASE t.k WHEN 'bandit' THEN 'Python' WHEN 'gosec' THEN 'Go' ELSE 'Code' END
			ORDER BY n DESC LIMIT 1) g ON true
		WHERE s.id = $1 AND t.v = 'null' ORDER BY t.k`, scanID)
	if err != nil {
		return "", "", "", err
	}
	var tool, reason, example string
	var blinded []string
	listed := []string{} // the gap reasons listed as errors, not named again below
	if _, err := pgx.ForEachRow(rows, []any{&tool, &reason, &example}, func() error {
		tool = cmp.Or(map[string]string{"bandit": "Bandit", "opengrep": "Opengrep"}[tool], tool)
		if len(blinded) == 0 {
			b.WriteString("\n\n**Not checked**, so this status is an error:")
		}
		blinded, listed = append(blinded, fmt.Sprintf("%s's results are missing (%s)", tool, cmp.Or(example, "over Berite's limit"))), append(listed, reason)
		fmt.Fprintf(&b, "\n- %s", cmp.Or(reason, blinded[len(blinded)-1]))
		return nil
	}); err != nil {
		return "", "", "", err
	}
	// A secrets gap (a secrets scanner out of memory or unfinished) means files it did not check for secrets: one huge
	// file must not let a PR/MR's new secret through, so it is an error too. A gap stored before Betterleaks has no
	// scanner: Gitleaks'.
	rows, err = s.Pool.Query(ctx, `SELECT coalesce(x->>'scanner', 'gitleaks'), x->>'reason', coalesce(x->'examples'->>0, '')
		FROM scan, jsonb_array_elements(coalesce(coverage_gaps, '[]')) x WHERE id = $1 AND x->>'check' = 'secrets'`, scanID)
	if err != nil {
		return "", "", "", err
	}
	if _, err := pgx.ForEachRow(rows, []any{&tool, &reason, &example}, func() error {
		if len(blinded) == 0 {
			b.WriteString("\n\n**Not checked**, so this status is an error:")
		}
		tool = map[string]string{"gitleaks": "Gitleaks'", "betterleaks": "Betterleaks'"}[tool]
		blinded = append(blinded, fmt.Sprintf("%s results are missing (%s)", tool, example))
		fmt.Fprintf(&b, "\n- %s", reason)
		return nil
	}); err != nil {
		return "", "", "", err
	}
	// An iac gap of Trivy's (an inline Trivy ignore, or a file too big to check for one) lets the author hide what Trivy
	// would report, so it is an error too, until the repo moves the ignore to .beriteignore. Opengrep's iac gaps (a file
	// it could not read, which names its type) are not, as its code gaps are not.
	rows, err = s.Pool.Query(ctx, `SELECT x->>'file', x->>'reason', count(*) OVER () FROM scan, jsonb_array_elements(coalesce(coverage_gaps, '[]')) x
		WHERE id = $1 AND x->>'check' = 'iac' AND coalesce(x->>'ecosystem', '') = '' LIMIT 5`, scanID)
	if err != nil {
		return "", "", "", err
	}
	var file string
	var nIaC int
	first := true
	if _, err := pgx.ForEachRow(rows, []any{&file, &reason, &nIaC}, func() error {
		if len(blinded) == 0 {
			b.WriteString("\n\n**Not checked**, so this status is an error:")
		}
		if file == "." {
			fmt.Fprintf(&b, "\n- %s", reason)
		} else {
			fmt.Fprintf(&b, "\n- %s %s", mdText(file, 80), reason)
		}
		if first {
			first, blinded = false, append(blinded, "Trivy may miss misconfigurations ("+strconv.Itoa(nIaC)+" IaC gaps, "+Inert(file, 60)+")")
		}
		return nil
	}); err != nil {
		return "", "", "", err
	}
	if nIaC > 5 {
		fmt.Fprintf(&b, "\n- and %d more IaC gaps, listed in the scan", nIaC-5)
	}
	if len(blinded) > 0 {
		state, desc = "error", strings.Join(blinded, "; ")+"; "+desc
		desc = cut(desc, 140) // GitHub's limit for a status description
	}
	// Code and dependency gaps leave the status as it is (a vendored jquery.min.js would turn every PR/MR red), but
	// those the default branch's latest scan lacks (same check and file) are named: a new *.min.js, a broken lockfile.
	rows, err = s.Pool.Query(ctx, `WITH base AS (SELECT coalesce((SELECT d.coverage_gaps FROM scan d WHERE d.repo_id = (SELECT repo_id FROM scan WHERE id = $1)
			AND d.pr IS NULL AND d.type <> 'import' AND d.status = 'done' AND (d.ref = 'HEAD' OR d.ref ~ '^([0-9a-f]{40}|[0-9a-f]{64})$')
			ORDER BY d.id DESC LIMIT 1), '[]') g)
		SELECT x->>'check', x->>'file', count(*) OVER () FROM base, scan p, jsonb_array_elements(coalesce(p.coverage_gaps, '[]')) WITH ORDINALITY a(x, n)
		WHERE p.id = $1 AND p.pr IS NOT NULL AND x->>'check' IN ('code', 'vulnerabilities') AND NOT coalesce(x->>'reason', '') = ANY($2)
			AND NOT base.g @> jsonb_build_array(jsonb_build_object('check', x->'check', 'file', x->'file'))
		ORDER BY n LIMIT 5`, scanID, listed)
	if err != nil {
		return "", "", "", err
	}
	var check string
	var nGaps, named int
	if _, err := pgx.ForEachRow(rows, []any{&check, &file, &nGaps}, func() error {
		if named++; named == 1 {
			b.WriteString("\n\n**Left unchecked by this change** (the default branch has no such gap; the scan says why):")
		}
		where := mdText(file, 80)
		if file == "." {
			where = "all files"
		}
		fmt.Fprintf(&b, "\n- %s: %s", map[string]string{"code": "code", "vulnerabilities": "dependencies"}[check], where)
		return nil
	}); err != nil {
		return "", "", "", err
	}
	if nGaps > 5 {
		fmt.Fprintf(&b, "\n- and %d more, listed in the scan", nGaps-5)
	}
	b.WriteString("\n\n| | Critical | High | Medium | Low | Info |\n|---|---|---|---|---|---|\n")
	for _, row := range []struct {
		name string
		m    map[string]int
	}{{"Open", open}, {"New", fresh}} {
		b.WriteString("| " + row.name)
		for _, sv := range severities {
			b.WriteString(" | " + strconv.Itoa(row.m[sv]))
		}
		b.WriteString(" |\n")
	}
	if len(kinds) > 0 {
		b.WriteString("\nBy kind:")
		for i, k := range kinds {
			fmt.Fprintf(&b, " %s %d", k, perKind[i])
			if i < len(kinds)-1 {
				b.WriteString(" ·")
			}
		}
		b.WriteString("\n")
	}
	// The top 5 new findings: open ones, then those .beriteignore ignored.
	for _, l := range []struct {
		status, heading string
		n               int
	}{{"open", "New findings", fresh[""]}, {"ignored", "New findings ignored by .beriteignore", hidden}} {
		if l.n == 0 {
			continue
		}
		rows, err := s.Pool.Query(ctx, topNew, scanID, severities, l.status)
		if err != nil {
			return "", "", "", err
		}
		type top struct {
			id                      int64
			sev, kind, title, where string
		}
		var list []top
		var t top
		var purl, ruleID string
		var line int
		if _, err := pgx.ForEachRow(rows, []any{&t.id, &t.sev, &t.kind, &t.title, &t.where, &line, &purl, &ruleID}, func() error {
			t.title = findingTitle(t.kind, ruleID, t.title, purl)
			if line > 0 {
				t.where += ":" + strconv.Itoa(line)
			}
			list = append(list, t)
			return nil
		}); err != nil {
			return "", "", "", err
		}
		var hints map[int64]string
		var footer string
		if l.status == "open" && s.AI.PRNotes {
			ids := make([]int64, len(list))
			for i, t := range list {
				ids[i] = t.id
			}
			if hints, footer, err = s.prHints(ctx, ids); err != nil {
				return "", "", "", err
			}
		}
		fmt.Fprintf(&b, "\n**%s** (top %d of %d)\n\n| Severity | Kind | Finding | Where |", l.heading, min(5, l.n), l.n)
		if hints != nil {
			b.WriteString(" AI hint |\n|---|---|---|---|---|\n")
		} else {
			b.WriteString("\n|---|---|---|---|\n")
		}
		for _, t := range list {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |", t.sev, t.kind, mdText(t.title, 140), mdText(t.where, 80))
			if hints != nil {
				b.WriteString(" " + hints[t.id] + " |")
			}
			b.WriteString("\n")
		}
		if footer != "" {
			b.WriteString("\n" + footer + "\n")
		}
	}
	if link != "" {
		fmt.Fprintf(&b, "\n[Scan %d in Berite](%s)\n", scanID, link)
	}
	return state, desc, b.String(), nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// notOnBase (SQL, finding f of a PR/MR scan): the repo's own findings have no open or ignored one with f's key
// minus its "#pr/<n>" suffix, so the PR/MR brings it.
const notOnBase = `NOT EXISTS (SELECT 1 FROM finding b WHERE b.key = split_part(f.key, '#pr/', 1) AND b.status <> 'fixed')`

// mdText makes repo-controlled text (titles, file names) inert in a Markdown table cell: a code span, so no links,
// HTML, @mentions or #references (GitHub and GitLab skip code); backticks become ', '|' stays escaped for the table,
// control and bidi characters become spaces (no spoofed names); at most n runes.
func mdText(s string, n int) string {
	if s == "" {
		return ""
	}
	return "`" + mdPipe.ReplaceAllStringFunc(mdEscape.Replace(Inert(s, n)), func(m string) string {
		return strings.Repeat(`\`, 2*len(m)-1) + "|" // k scanned backslashes: 2k+1, so the pipe's escape stays odd
	}) + "`"
}

var mdEscape = strings.NewReplacer("`", "'", "\n", " ", "\t", " ")

// mdPipe is a pipe and the backslashes before it: a table splitter that counts them would end the cell at an even
// run. Only these are doubled: a code span shows every other backslash as it is.
var mdPipe = regexp.MustCompile(`\\*\|`)

// mdSafe makes model text (an AI hint, which the scanned code can steer) plain text in the Markdown of GitHub, GitLab,
// Gitea and Forgejo: hidden characters go and control characters turn into spaces; links and images keep only their
// text; HTML tags, URLs, @mentions and the sigils of #12 and !12 references (and GitLab's &, %, $, ~, ^ ones) go;
// at most n runes; then every ASCII punctuation mark is backslash-escaped (CommonMark), so no formatting is left.
func mdSafe(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if hidden(r) {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	s = mdLink.ReplaceAllString(s, "$1")
	// sigils first, so removing one can't complete a www. link; no brackets, so no [[wiki]] link or image (Gitea, Forgejo)
	s = mdRef.ReplaceAllString(strings.NewReplacer("[", " ", "]", " ").Replace(s), "$1")
	for _, re := range []*regexp.Regexp{mdHTML, mdURL, mdMention} {
		s = re.ReplaceAllString(s, " ")
	}
	s = Inert(strings.Join(strings.Fields(s), " "), n)
	var b strings.Builder
	for _, r := range s {
		if r < 0x80 && (unicode.IsPunct(r) || unicode.IsSymbol(r)) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

var (
	mdLink    = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)?`)
	mdHTML    = regexp.MustCompile(`<[^<>]*>`)
	mdURL     = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://\S*|\bwww\.\S*`)
	mdMention = regexp.MustCompile(`@[\w.\-/]*`)
	mdRef     = regexp.MustCompile(`[#!&%$~^]+([\w"])`)
)

// Inert makes scanned text safe to hand on as data (PR comments via mdText, MCP results): control characters
// other than newline and tab, U+2028/2029 and the hidden runes become spaces (no spoofed names, no hidden text for an
// agent); at most n runes, then "…".
func Inert(s string, n int) string {
	var b strings.Builder
	for i, r := range []rune(s) {
		if i == n {
			b.WriteString("…")
			break
		}
		if (unicode.IsControl(r) && r != '\n' && r != '\t') || hidden(r) || r == '\u2028' || r == '\u2029' {
			r = ' '
		}
		b.WriteRune(r)
	}
	return b.String()
}

// hidden: format characters (Cf: bidi controls, tag chars, zero-width ones, BOM, soft hyphen) and the other
// default-ignorables (Hangul fillers, CGJ, variation selectors): invisible, and able to carry hidden text.
func hidden(r rune) bool {
	return unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// Two answers that say something about the token itself: the server knows it but it lacks the scope for that one call
// (GitLab, Gitea and Forgejo name the scope), or it is wrong or its user is blocked. A 403 from GitHub is neither: after
// some bad logins it refuses valid tokens too, for a while.
var errScope, errRefused = errors.New("the token lacks a scope"), errors.New("token refused")

// gitAPI sends one REST call with the provider's token (GitHub, Gitea: Bearer; GitLab: PRIVATE-TOKEN) and decodes a
// 2xx reply into out. Errors name the method, path and status, never the token.
func (s *Service) gitAPI(ctx context.Context, h *GitHost, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.API+path, body)
	if err != nil {
		return err
	}
	if h.Name == "gitlab" {
		req.Header.Set("PRIVATE-TOKEN", h.Token)
	} else {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	if h.Name == "github" {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	req.Header.Set("User-Agent", "berite")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cmp.Or(h.client, gitHTTP).Do(req)
	if err != nil {
		if h.custom && errors.As(err, new(*tls.CertificateVerificationError)) {
			return fmt.Errorf("%s %s: %s (%w)", method, path, h.certFix(), err)
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, int64(300+len(h.Token)))) // hidden before the cut, so no half of a token is left
		err := fmt.Errorf("%s %s: %s", method, path, redact(cut(hide(resp.Status+" "+string(msg), h.Token), 300)))
		// a bad or under-scoped token: a retry gets the same answer; GitHub's rate limits answer 403 too, with these headers
		limited := resp.Header.Get("Retry-After") != "" || resp.Header.Get("X-RateLimit-Remaining") == "0"
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden && !limited {
			err = fmt.Errorf("%w: %w", queue.ErrNoRetry, err)
		}
		// only the words of GitLab's or Gitea's and Forgejo's own answer: a web page says "itemscope", a rate limit "scope"
		scope := map[string]string{"gitlab": `"insufficient_`, "gitea": "required scope"}[h.Name]
		if resp.StatusCode == http.StatusForbidden && !limited && scope != "" && bytes.Contains(msg, []byte(scope)) {
			err = fmt.Errorf("%w: %w", errScope, err)
		} else if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden && !limited && h.Name != "github" {
			err = fmt.Errorf("%w: %w", errRefused, err)
		}
		return err
	}
	if out == nil {
		return nil
	}
	return apiAnswer(resp.Body, out)
}
