package scan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/ai"
	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/web"
)

// AIJobKind is one AI assist call. The worker runs these on their own queue worker, one at a time, so they never wait
// behind a scan.
const AIJobKind = "ai.run"

// aiMessages are the plain words the API gives with each error class of a failed AI request.
var aiMessages = map[string]string{
	ai.ErrTimeout:     "The model didn't answer in time (BERITE_AI_TIMEOUT).",
	ai.ErrUnreachable: "Berite couldn't reach the AI endpoint.",
	ai.ErrEndpoint:    "The AI endpoint answered with an error.",
	ai.ErrRefused:     "The model declined to answer about this finding.",
	"invalid_answer":  "The model's answer wasn't valid.",
	"cap_reached":     "This month's AI token cap is reached (BERITE_AI_MONTHLY_TOKENS). It resets on the 1st (UTC).",
	"off":             "AI assist is off in the worker.",
	"interrupted":     "The worker stopped before the model answered.",
	"internal_error":  "Berite failed to send the request; the worker's log says why.",
}

// aiLimits are the most characters kept of an answer: about 1200 asked for explain, 2000 for fix.
var aiLimits = map[string]int{"explain": 1500, "fix": 3000}

// aiRecord is one AI request as GET and POST /v1/findings/{id}/ai return it.
type aiRecord struct {
	ID         int64      `json:"id"`
	FindingID  int64      `json:"finding_id"`
	Action     string     `json:"action"` // explain | fix | triage
	Status     string     `json:"status"` // pending | done | failed
	Model      string     `json:"model"`
	ScanID     int64      `json:"scan_id"` // the finding's last_seen_scan_id when asked: a later scan may have changed its code
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at"`
	DurationMS *int       `json:"duration_ms"`
	Tokens     *int64     `json:"tokens"` // prompt + completion
	Output     *string    `json:"output"` // plain text; for triage the JSON of triage
	Triage     *ai.Triage `json:"triage"` // done triage only
	Error      *string    `json:"error"`  // failed: a class from aiMessages
	Message    *string    `json:"message"`
}

const aiCols = `id, finding_id, action, status, model, scan_id, created_at, finished_at, duration_ms, prompt_tokens + completion_tokens, output, error`

func (a *aiRecord) scan(row pgx.Row) error {
	*a = aiRecord{}
	err := row.Scan(&a.ID, &a.FindingID, &a.Action, &a.Status, &a.Model, &a.ScanID, &a.CreatedAt, &a.FinishedAt, &a.DurationMS, &a.Tokens, &a.Output, &a.Error)
	if err == nil && a.Action == "triage" && a.Status == "done" && a.Output != nil {
		a.Triage = new(ai.Triage)
		err = json.Unmarshal([]byte(*a.Output), a.Triage)
	}
	if a.Error != nil {
		m := aiMessages[*a.Error]
		a.Message = &m
	}
	return err
}

const aiOff = "AI assist is off: set BERITE_AI_BASE_URL and BERITE_AI_MODEL to turn it on"

// AIAsk handles POST /v1/findings/{id}/ai/{action} (explain, fix, triage), no body. 202 + the pending request, or 200 +
// the stored answer when the latest one is done for the finding as last scanned and the same model (?again=1 asks
// again). A request already pending is returned as it is: one at a time per finding and action. 409 while AI is off.
func (s *Service) AIAsk(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "id must be a positive integer"})
		return
	}
	action := r.PathValue("action")
	if !slices.Contains(ai.Actions, action) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	again := r.URL.Query().Get("again")
	if again != "" && again != "1" {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "again must be 1"})
		return
	}
	if !s.AI.Enabled() {
		web.JSON(w, http.StatusConflict, map[string]string{"error": aiOff})
		return
	}
	ctx, code := r.Context(), http.StatusAccepted
	var rec aiRecord
	_, err = s.requestAI(ctx, id, action, again == "1", &rec)
	if err == nil && rec.Status == "done" {
		code = http.StatusOK
	}
	if errors.Is(err, pgx.ErrNoRows) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		slog.Error("ai ask", "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, code, &rec)
}

// requestAI is one request for action on finding id, as AIAsk answers it: the stored answer when the latest one is
// done for the finding as last scanned and the same model (again asks anew), the one already pending, or a new
// pending one with its job (queued true). pgx.ErrNoRows: no such finding. The hints in a PR/MR's comment are asked for by
// nobody and leave no line in the log.
func (s *Service) requestAI(ctx context.Context, id int64, action string, again bool, rec *aiRecord) (queued bool, err error) {
	err = auth.Change(ctx, s.Pool, func(tx pgx.Tx) (l auth.Line, err error) {
		var seen int64
		if err := tx.QueryRow(ctx, `SELECT last_seen_scan_id FROM finding WHERE id = $1`, id).Scan(&seen); err != nil {
			return l, err
		}
		err = rec.scan(tx.QueryRow(ctx, `SELECT `+aiCols+` FROM ai_result WHERE finding_id = $1 AND action = $2 ORDER BY id DESC LIMIT 1`, id, action))
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return l, err
		}
		if err == nil && (rec.Status == "pending" || rec.Status == "done" && !again && rec.Model == s.AI.Model && rec.ScanID == seen) {
			return l, nil
		}
		// a concurrent request for the same pair may have inserted its pending row first: that one is the answer
		err = rec.scan(tx.QueryRow(ctx, `INSERT INTO ai_result (finding_id, action, model, scan_id) VALUES ($1, $2, $3, $4)
			ON CONFLICT (finding_id, action) WHERE status = 'pending' DO NOTHING RETURNING `+aiCols, id, action, s.AI.Model, seen))
		if errors.Is(err, pgx.ErrNoRows) {
			return l, rec.scan(tx.QueryRow(ctx, `SELECT `+aiCols+` FROM ai_result WHERE finding_id = $1 AND action = $2 AND status = 'pending'`, id, action))
		}
		if err != nil {
			return l, err
		}
		queued = true
		if auth.From(ctx).Via != "" {
			l = auth.Line{Action: "ai.ask", Detail: map[string]any{"findings": []int64{id}, "question": action}}
			if l.Thing, err = s.findingName(ctx, tx, id); err != nil {
				return l, err
			}
		}
		return l, queue.EnqueueOnce(ctx, tx, AIJobKind, map[string]int64{"id": rec.ID}) // a retry would call the model twice
	})
	return queued && err == nil, err
}

// AIResults handles GET /v1/findings/{id}/ai: {"results": [...]}, the latest request per action (explain, fix,
// triage order), [] while AI is off.
func (s *Service) AIResults(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "id must be a positive integer"})
		return
	}
	out := []aiRecord{}
	var found bool
	err = s.Pool.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM finding WHERE id = $1)`, id).Scan(&found)
	if err == nil && found && s.AI.Enabled() {
		var rows pgx.Rows
		if rows, err = s.Pool.Query(r.Context(), `SELECT DISTINCT ON (action) `+aiCols+` FROM ai_result WHERE finding_id = $1 ORDER BY action, id DESC`, id); err == nil {
			for rows.Next() && err == nil {
				var rec aiRecord
				err = rec.scan(rows)
				out = append(out, rec)
			}
			rows.Close()
			if err == nil {
				err = rows.Err()
			}
		}
	}
	if err == nil && !found {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		slog.Error("ai results", "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusOK, map[string]any{"results": out})
}

// RunAI is the queue handler for AIJobKind: it asks the model and stores the answer or the failure. Every failure is
// stored and final (no retry: the user asks again); only a database error fails the job.
func (s *Service) RunAI(ctx context.Context, payload []byte) error {
	var p struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("%w: %v", queue.ErrNoRetry, err)
	}
	var action string
	var f findingRow
	err := s.Pool.QueryRow(ctx, `SELECT action FROM ai_result WHERE id = $1 AND status = 'pending'`, p.ID).Scan(&action)
	if err == nil {
		err = f.scan(s.Pool.QueryRow(ctx, `SELECT `+findingCols+` FROM finding f WHERE f.id = (SELECT finding_id FROM ai_result WHERE id = $1)`, p.ID))
	}
	if errors.Is(err, pgx.ErrNoRows) { // answered, swept, or its finding is gone (the row went with it)
		return nil
	}
	if err != nil {
		return err
	}
	start := time.Now()
	out, class, a, sum := s.askAI(ctx, p.ID, action, &f)
	ms := time.Since(start).Milliseconds()
	octx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second) // store it even at the lease's end
	defer cancel()
	_, err = s.Pool.Exec(octx, `UPDATE ai_result SET status = CASE WHEN $2 = '' THEN 'done' ELSE 'failed' END, error = NULLIF($2, ''),
		output = NULLIF($3, ''), prompt_tokens = $4, completion_tokens = $5, duration_ms = $6, prompt_sha256 = NULLIF($7, ''),
		model = coalesce(NULLIF($8, ''), model), finished_at = now() WHERE id = $1 AND status = 'pending'`,
		p.ID, class, out, a.PromptTokens, a.Completion, ms, sum, s.AI.Model)
	if err == nil && action == "triage" && s.AI.PRNotes {
		s.hintsIn(octx, p.ID)
	}
	return err
}

// askAI builds the prompt for f, masks it, calls the model and checks the answer. class "" = done.
func (s *Service) askAI(ctx context.Context, id int64, action string, f *findingRow) (out, class string, a ai.Answer, sum string) {
	if !s.AI.Enabled() {
		return "", "off", a, ""
	}
	var used int64
	if err := s.Pool.QueryRow(ctx, `SELECT coalesce(sum(greatest(prompt_tokens, 0) + greatest(completion_tokens, 0)), 0) FROM ai_result
		WHERE created_at >= date_trunc('month', now(), 'UTC')`).Scan(&used); err != nil {
		slog.Error("ai: token count", "id", id, "err", err)
		return "", "internal_error", a, ""
	}
	// shortcut: the call that crosses the cap still runs to its end; checking before each call is enough for one worker
	if used >= s.AI.MonthlyTokens {
		return "", "cap_reached", a, ""
	}
	// code read from the file: a secret found elsewhere on the asset can repeat in it without its key, so aiCode hides
	// those values in the same pass as its rules; when they can't be read, no code from the file is sent
	values, known := s.assetSecrets(ctx, f.Asset)
	facts := s.aiFacts(f, values)
	if facts.Code != "" && (f.Snippet == nil || facts.Code != *f.Snippet) && !known {
		facts.Code = ""
	}
	// only the stored snippet (no file to read: a repository or PR/MR scan): a secret on the asset, from any scan and in
	// any file or status, can repeat in it without its key, which no rule masks, so send no code then
	if f.Snippet != nil && facts.Code == *f.Snippet && facts.Code != "" {
		var secret bool
		if err := s.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM finding WHERE asset = $1 AND kind = 'secret')`,
			f.Asset).Scan(&secret); err != nil || secret {
			facts.Code = ""
		}
	}
	system, user := ai.Prompt(action, facts)
	user = ai.Mask(user) // last pass over everything that leaves: titles and descriptions quote scanned text too
	h := sha256.Sum256([]byte(system + "\x00" + user))
	sum = hex.EncodeToString(h[:])
	a, err := s.AI.Chat(ctx, system, user, ai.MaxTokens, action == "triage")
	if ce := (*ai.CallError)(nil); errors.As(err, &ce) {
		slog.Warn("ai: call failed", "id", id, "action", action, "class", ce.Class, "detail", ce.Detail)
		return "", ce.Class, a, sum
	}
	if out, err = ai.Output(action, a.Content); err != nil {
		slog.Warn("ai: answer not valid", "id", id, "action", action, "chars", len(a.Content))
		return "", "invalid_answer", a, sum
	}
	if action != "triage" {
		return Inert(out, aiLimits[action]), "", a, sum
	}
	// Inert the reason, never the JSON: cut or escaped control characters would leave JSON no read can decode
	var t ai.Triage
	json.Unmarshal([]byte(out), &t)
	t.Reason = Inert(t.Reason, 400)
	b, _ := json.Marshal(t)
	return string(b), "", a, sum
}

// aiFacts is what the prompt may say about f: its stored fields and, for code, IaC and secret findings, the lines
// around it (aiCode, which hides values too).
func (s *Service) aiFacts(f *findingRow, values []string) ai.Finding {
	str := func(p *string, n int) string {
		if p == nil {
			return ""
		}
		return Inert(*p, n)
	}
	out := ai.Finding{Kind: f.Kind, Title: Inert(f.Title, 300), Severity: f.Severity, Confidence: str(f.Confidence, 20),
		CWE: f.CWE, FixedIn: f.FixedIn, File: Inert(f.File, 500), PURL: str(f.PURL, 500), Resource: str(f.Resource, 500),
		URL: str(f.URL, 500), Description: str(f.Description, 2000), Hint: str(f.Resolution, 1000)}
	if f.Line != nil {
		out.Line = *f.Line
	}
	if d, h, ok := strings.Cut(out.Description, "\n\nFix: "); ok && out.Hint == "" { // Opengrep: message + "Fix: " + hint
		out.Description, out.Hint = d, h
	}
	var srcs []struct {
		Scanner string `json:"scanner"`
		RuleID  string `json:"rule_id"`
	}
	json.Unmarshal(f.Sources, &srcs)
	for _, x := range srcs {
		out.Sources = append(out.Sources, Inert(x.Scanner+" "+x.RuleID, 200))
	}
	out.Code = s.aiCode(f, values)
	return out
}

const (
	aiContext = 20  // lines above and below the finding's line sent to the model
	aiRegion  = 200 // lines above and below masked first, so a secret that starts outside the window is found whole
)

// aiCode is the finding's line and aiContext lines around it, numbered, masked, the line marked "> ", for a code, IaC or
// secret finding of a path scan whose file is still under the scan root. Otherwise a code finding's stored snippet
// (redacted when stored), or "". A secret finding gets no code unless its own secret is found there and masked.
// values (secrets known on the asset) are hidden in the same pass as the rules' secrets.
func (s *Service) aiCode(f *findingRow, values []string) string {
	snippet := ""
	if f.Snippet != nil && f.Kind == "sast" {
		snippet = *f.Snippet
	}
	if !slices.Contains([]string{"sast", "iac", "secret"}, f.Kind) || f.Line == nil || *f.Line < 1 || f.File == "" {
		return snippet
	}
	line := *f.Line
	lines, first := readLines(s.Root, f.Asset, f.File, line-aiRegion, line+aiRegion)
	if line-first >= len(lines) {
		return snippet
	}
	// the finding's line as byte offsets in the region's text
	from := 0
	for _, l := range lines[:line-first] {
		from += len(l) + 1
	}
	text := strings.Join(lines, "\n")
	if f.Kind == "secret" {
		var found bool
		if text, found = ai.MaskRule(text, f.RuleID, from, from+len(lines[line-first])+1, values...); !found {
			return "" // shortcut: no code beats a secret the rule can't locate (a custom rule, a changed file)
		}
		values = nil // hidden already
	}
	lines = strings.Split(ai.Mask(text, values...), "\n") // masking keeps line breaks, so the numbers stay right
	credential := f.Kind == "sast" && credentialRule(sastReport{ruleID: f.RuleID, cwe: f.CWE})
	base := path.Base(f.File)
	dotenv := base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env")
	var gone []string // what the line redactions took out, to hide where it appears again without its key
	var open byte     // the quote of a dotenv value that an earlier line opened and no line has closed yet
	for i, l := range lines {
		l = cut(l, 400)
		r := scrub(l)
		if dotenv && open != 0 { // a continuation line: all of it is the value, up to the closing quote
			if j := closing(l, open); j < 0 {
				r = ai.Redacted
			} else {
				r, open = ai.Redacted+l[j:], 0
			}
		} else if dotenv {
			if m := envValue.FindStringSubmatchIndex(l); m != nil && (l[m[3]] == '"' || l[m[3]] == '\'') && closing(l[m[3]+1:], l[m[3]]) < 0 {
				open = l[m[3]]
			}
			r = envValue.ReplaceAllString(r, "${1}"+ai.Redacted)
		}
		if first+i == line && credential { // the flagged literal is the password, whatever it looks like
			r = blankLiterals(r)
		}
		gone, lines[i] = append(gone, removed(l, r)...), r
	}
	var b strings.Builder
	for n := max(line-aiContext, first); n <= line+aiContext && n-first < len(lines); n++ {
		mark := "  "
		if n == line {
			mark = "> "
		}
		fmt.Fprintf(&b, "%s%5d | %s\n", mark, n, ai.Hide(lines[n-first], gone))
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// envValue is a dotenv KEY=value line, commented out or not: any value is a secret there, whatever its key's name.
var envValue = regexp.MustCompile(`^(\s*#?\s*(?:export\s+)?[\w.-]+\s*=\s*)\S.*`)

// closing is the index in s of the first q no backslash escapes, or -1.
func closing(s string, q byte) int {
	for j := 0; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case q:
			return j
		}
	}
	return -1
}

// maxAISecrets is how many secret findings of an asset assetSecrets reads back; past it no code is sent.
const maxAISecrets = 100

// assetSecrets are the values of the asset's secret findings that are not fixed, each read where its rule finds it on
// the finding's line (a multi-line one split into its lines). ok is false when one can't be located there (a changed
// or gone file, an archive member, a custom rule) or there are over maxAISecrets: then no code is sent.
func (s *Service) assetSecrets(ctx context.Context, asset string) (values []string, ok bool) {
	rows, _ := s.Pool.Query(ctx, `SELECT file, coalesce(line, 0), rule_id FROM finding
		WHERE asset = $1 AND kind = 'secret' AND status <> 'fixed' LIMIT $2`, asset, maxAISecrets+1)
	type sec struct {
		file, rule string
		line       int
	}
	secs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (x sec, err error) {
		return x, r.Scan(&x.file, &x.line, &x.rule)
	})
	if err != nil || len(secs) > maxAISecrets {
		return nil, false
	}
	for _, x := range secs {
		if x.line < 1 {
			return nil, false
		}
		lines, _ := readLines(s.Root, asset, x.file, x.line, x.line+aiRegion) // a secret can run over several lines
		if len(lines) == 0 {
			return nil, false
		}
		vs := ai.RuleValues(strings.Join(lines, "\n"), x.rule, 0, len(lines[0])+1)
		if len(vs) == 0 {
			return nil, false
		}
		for _, v := range vs {
			values = append(values, strings.Split(v, "\n")...)
		}
	}
	return values, true
}

// removed is what redaction took out of orig to make red (orig with parts replaced by ai.Redacted): the text between
// the parts red kept. When the kept parts don't line up with orig, all of orig counts as removed.
func removed(orig, red string) (out []string) {
	kept := strings.Split(red, ai.Redacted)
	if len(kept) == 1 {
		return nil
	}
	head, tail := kept[0], kept[len(kept)-1]
	if len(head)+len(tail) > len(orig) || !strings.HasPrefix(orig, head) || !strings.HasSuffix(orig, tail) {
		return []string{orig}
	}
	rest := orig[len(head) : len(orig)-len(tail)]
	for _, k := range kept[1 : len(kept)-1] {
		j := strings.Index(rest, k)
		if j < 0 {
			break
		}
		out, rest = append(out, rest[:j]), rest[j+len(k):]
	}
	return append(out, rest)
}

// readLines returns lines from..to (1-based, clamped) of file in the scanned dir asset and the number of the first,
// or nil when asset is not a dir under the scan root (repo, image and other scans keep no files) or file can't be
// read. os.Root keeps file inside asset.
func readLines(scanRoot, asset, file string, from, to int) (lines []string, first int) {
	dir, err := Resolve(scanRoot, asset)
	if err != nil || dir != asset {
		return nil, 0
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, 0
	}
	defer root.Close()
	fh, err := openRegular(root, file) // a FIFO there must not hang the AI worker
	if err != nil {
		return nil, 0
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	first = max(from, 1)
	size := 0
	for n := 1; n <= to && sc.Scan(); n++ {
		if n >= first {
			if size += len(sc.Bytes()); size > 256<<10 { // a region of huge lines (minified code): no code
				return nil, 0
			}
			lines = append(lines, strings.ToValidUTF8(sc.Text(), "\uFFFD"))
		}
	}
	if sc.Err() != nil {
		return nil, 0
	}
	return lines, first
}

// FailStaleAI fails the pending AI requests whose job can no longer run: an AI job gets one attempt, so a worker that
// died during the call leaves its request pending.
func (s *Service) FailStaleAI(ctx context.Context) (int64, error) {
	rows, _ := s.Pool.Query(ctx, `UPDATE ai_result r SET status = 'failed', error = 'interrupted', finished_at = now()
		WHERE r.status = 'pending' AND NOT EXISTS (SELECT 1 FROM job j WHERE j.kind = $1 AND j.payload->>'id' = r.id::text
			AND (j.attempts < j.max_attempts OR j.locked_until > now())) RETURNING r.id`, AIJobKind)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err == nil && s.AI.PRNotes {
		for _, id := range ids { // a swept triage may be the last one a PR/MR comment waits for
			s.hintsIn(ctx, id)
		}
	}
	return int64(len(ids)), err
}
