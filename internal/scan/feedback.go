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
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// summaryMarker starts Berite's PR/MR comment, so the next scan of that PR/MR edits it instead of adding one.
const summaryMarker = "<!-- berite:scan-summary -->"

var severities = []string{"critical", "high", "medium", "low", "info"}

// gitHTTP calls the GitHub/GitLab REST APIs (stdlib: a status, a comment list and one edit). No redirects: a
// redirect to another host would carry PRIVATE-TOKEN along (Go drops only Authorization).
var gitHTTP = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// feedback posts a PR/MR scan's result if the provider's token is set: one commit status on the scanned commit and
// one summary comment on the PR/MR, edited by later scans of it. A failure is logged and never fails the scan.
func (s *Service) feedback(ctx context.Context, scanID int64) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if err := s.postFeedback(ctx, scanID); err != nil {
		slog.Warn("PR/MR feedback not posted", "scan", scanID, "err", err)
	}
}

func (s *Service) postFeedback(ctx context.Context, scanID int64) error {
	var provider, repoURL, status string
	var errClass, sha *string
	var pr int
	var newer, sameNewer bool
	err := s.Pool.QueryRow(ctx, `SELECT r.provider, r.url, s.status, s.error, coalesce(s.commit_sha, s.ref), s.pr,
		EXISTS (SELECT 1 FROM scan n WHERE n.repo_id = s.repo_id AND n.pr = s.pr AND n.id > s.id),
		EXISTS (SELECT 1 FROM scan n WHERE n.repo_id = s.repo_id AND n.pr = s.pr AND n.id > s.id AND coalesce(n.commit_sha, n.ref) = coalesce(s.commit_sha, s.ref))
		FROM scan s JOIN repo r ON r.id = s.repo_id WHERE s.id = $1 AND s.pr IS NOT NULL`, scanID).Scan(&provider, &repoURL, &status, &errClass, &sha, &pr, &newer, &sameNewer)
	if errors.Is(err, pgx.ErrNoRows) || sameNewer { // not a PR/MR scan, the repo was deleted, or a newer scan of this commit owns its status
		return nil
	}
	if err != nil {
		return err
	}
	h := s.host(provider)
	if h.Token == "" {
		return nil
	}
	if sha == nil || !shaRe.MatchString(*sha) {
		return errors.New("no commit sha to post a status on")
	}
	link := ""
	if s.PublicURL != "" {
		link = strings.TrimSuffix(s.PublicURL, "/") + "/app/#/scans/" + strconv.FormatInt(scanID, 10)
	}
	state, desc, body, err := s.summary(ctx, scanID, status, errClass, *sha, link)
	if err != nil {
		return err
	}

	repo, n := fullName(repoURL), strconv.Itoa(pr)
	st := map[string]string{"state": state, "description": desc}
	if link != "" {
		st["target_url"] = link
	}
	// Paths are concatenated, not formatted: GitLab's project id is the path-escaped full name (g%2Fp). Gitea's API is
	// GitHub's shape under /api/v1.
	var statusPath, listPath, editPath, editMethod, createPath string
	if provider != "gitlab" {
		st["context"] = "berite"
		statusPath = "/repos/" + repo + "/statuses/" + *sha
		createPath = "/repos/" + repo + "/issues/" + n + "/comments"
		listPath, editPath, editMethod = createPath+"?per_page=100", "/repos/"+repo+"/issues/comments/", http.MethodPatch
	} else {
		p := "/projects/" + url.PathEscape(repo)
		st["name"], st["state"] = "berite", map[string]string{"success": "success", "failure": "failed", "error": "failed"}[state]
		statusPath = p + "/statuses/" + *sha
		createPath = p + "/merge_requests/" + n + "/notes"
		listPath, editPath, editMethod = createPath+"?per_page=100&sort=asc", createPath+"/", http.MethodPut
	}
	if err := s.gitAPI(ctx, h, http.MethodPost, statusPath, st, nil); err != nil || newer {
		return err // the comment belongs to the PR/MR's newest scan: an older one ending late must not overwrite it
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
		var items []struct {
			ID     int64
			Body   string
			User   struct{ Login string }    // GitHub
			Author struct{ Username string } // GitLab
		}
		if err := s.gitAPI(ctx, h, http.MethodGet, listPath+"&page="+strconv.Itoa(page), nil, &items); err != nil {
			return err
		}
		for _, it := range items {
			if cmp.Or(it.User.Login, it.Author.Username) == who && strings.HasPrefix(it.Body, summaryMarker) {
				own = it.ID
				break
			}
		}
		if len(items) < 100 || provider == "gitea" { // Gitea ignores page and returns every comment at once
			break
		}
	}
	msg := map[string]string{"body": body}
	if own != 0 {
		return s.gitAPI(ctx, h, editMethod, editPath+strconv.FormatInt(own, 10), msg, nil)
	}
	return s.gitAPI(ctx, h, http.MethodPost, createPath, msg, nil)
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
	if _, err := pgx.ForEachRow(rows, []any{&tool, &reason, &example}, func() error {
		tool = cmp.Or(map[string]string{"bandit": "Bandit", "opengrep": "Opengrep"}[tool], tool)
		if len(blinded) == 0 {
			b.WriteString("\n\n**Not checked**, so this status is an error:")
		}
		blinded = append(blinded, fmt.Sprintf("%s's results are missing (%s)", tool, cmp.Or(example, "over Berite's limit")))
		fmt.Fprintf(&b, "\n- %s", cmp.Or(reason, blinded[len(blinded)-1]))
		return nil
	}); err != nil {
		return "", "", "", err
	}
	// A secrets gap (Gitleaks ran out of memory) means no file was checked for secrets: one huge file must not let a
	// PR/MR's new secret through, so it is an error too.
	if err := s.Pool.QueryRow(ctx, `SELECT x->>'reason' FROM scan, jsonb_array_elements(coalesce(coverage_gaps, '[]')) x
		WHERE id = $1 AND x->>'check' = 'secrets' LIMIT 1`, scanID).Scan(&reason); err == nil {
		if len(blinded) == 0 {
			b.WriteString("\n\n**Not checked**, so this status is an error:")
		}
		blinded = append(blinded, "Gitleaks' results are missing (killed at its memory limit)")
		fmt.Fprintf(&b, "\n- %s", reason)
	} else if !errors.Is(err, pgx.ErrNoRows) {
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
		rows, err := s.Pool.Query(ctx, `SELECT severity, kind, title, CASE WHEN kind = 'dast' THEN coalesce(url, '') ELSE file END,
			coalesce(line, 0), coalesce(purl, '') FROM finding f
			WHERE last_seen_scan_id = $1 AND status = $3 AND (status = 'open' OR ignored_reason = 'ignore_file') AND `+notOnBase+`
			ORDER BY array_position($2::text[], severity), id LIMIT 5`, scanID, severities, l.status)
		if err != nil {
			return "", "", "", err
		}
		fmt.Fprintf(&b, "\n**%s** (top %d of %d)\n\n| Severity | Kind | Finding | Where |\n|---|---|---|---|\n", l.heading, min(5, l.n), l.n)
		var title, where, purl string
		var line int
		if _, err := pgx.ForEachRow(rows, []any{&sev, &kind, &title, &where, &line, &purl}, func() error {
			if purl != "" {
				title += " (" + purl + ")"
			}
			if line > 0 {
				where += ":" + strconv.Itoa(line)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", sev, kind, mdText(title, 120), mdText(where, 80))
			return nil
		}); err != nil {
			return "", "", "", err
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
	return "`" + mdEscape.Replace(Inert(s, n)) + "`"
}

var mdEscape = strings.NewReplacer("`", "'", "|", `\|`, "\n", " ", "\t", " ")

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
			return fmt.Errorf("%s %s: %s (%w)", method, path, untrustedCert, err)
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("%s %s: %s %s", method, path, resp.Status, redact(hide(string(msg), h.Token)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}
