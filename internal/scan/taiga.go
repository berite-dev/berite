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
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/jsonstream"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/web"
)

// Send to Taiga: a user sends one finding as an issue to a project of a self-hosted Taiga. The api records a pending
// row and queues a job; only the worker has the application token and calls Taiga's API, through git-api-proxy
// (HTTPS_PROXY). A send first looks for the issue Berite already made for the finding (tag berite-<id>, owner = the
// token's user), so a retry or a lost answer never makes a second one. The shape is openproject.go's.
// shortcut: the handlers are copied from openproject.go; generalise them into one tracker type at the third tracker.

// Job kinds, both on the worker's integrations queue worker.
const (
	TaigaSendJob     = "taiga.send"     // {"finding_id": N}
	TaigaProjectsJob = "taiga.projects" // {}: refresh the project list
)

// Taiga is BERITE_TAIGA_URL (both roles; "" = off) and, in the worker, its token and CA.
type Taiga struct {
	URL    string       // https://<host>[:port], host lower case
	Host   string       // <host>[:port]
	Token  string       // worker only: BERITE_TAIGA_TOKEN, an application token
	client *http.Client // worker only: trusts the system roots plus BERITE_TAIGA_CA_FILE; nil = gitHTTP
}

const (
	tgOff       = "Taiga is off: set BERITE_TAIGA_URL and BERITE_TAIGA_TOKEN"
	tgUntrusted = "the Taiga server's certificate isn't trusted: set BERITE_TAIGA_CA_FILE"
)

// NewTaiga reads BERITE_TAIGA_URL: https://<host>[:port] only, as git-proxy allows it. The token and the CA file
// need it.
func NewTaiga(getenv func(string) string) (Taiga, error) {
	raw := getenv("BERITE_TAIGA_URL")
	if raw == "" {
		if getenv("BERITE_TAIGA_TOKEN") != "" || getenv("BERITE_TAIGA_CA_FILE") != "" {
			return Taiga{}, errors.New("BERITE_TAIGA_TOKEN and BERITE_TAIGA_CA_FILE need BERITE_TAIGA_URL: set it, or leave all three empty")
		}
		return Taiga{}, nil
	}
	// shortcut: Taiga under a sub-path (TAIGA_SUBPATH) is refused; allow a path when someone runs one
	h, err := forgeHost("taiga", "BERITE_TAIGA_URL", raw, "")
	if err != nil {
		return Taiga{}, err
	}
	return Taiga{URL: h.Web, Host: h.Host}, nil
}

// TaigaCA reads BERITE_TAIGA_CA_FILE (worker): trusted for Taiga's API only, never for Taiga's cloud (public
// certificates).
func TaigaCA(getenv func(string) string, tg *Taiga) error {
	f := getenv("BERITE_TAIGA_CA_FILE")
	if f == "" {
		return nil
	}
	host, _, _ := strings.Cut(tg.Host, ":")
	if tg.URL == "" {
		return errors.New("BERITE_TAIGA_CA_FILE needs BERITE_TAIGA_URL: it is trusted only for that host")
	}
	if host == "taiga.io" || strings.HasSuffix(host, ".taiga.io") {
		return errors.New("BERITE_TAIGA_CA_FILE: BERITE_TAIGA_URL is Taiga's cloud, which never needs a private CA")
	}
	c, err := caClient("BERITE_TAIGA_CA_FILE", f)
	if err != nil {
		return err
	}
	tg.client = c
	return nil
}

// outbound is GET /v1/outbound's line for it: git-api-proxy's feedback role allows exactly this host:port.
func (tg Taiga) outbound() []destination {
	if tg.URL == "" {
		return nil
	}
	return []destination{{Host: tg.Host, Feature: "Taiga issues (Send to Taiga)"}}
}

// tgTag is the tag of the issue Berite made for finding id: the lookup's marker, with owner = the token's user.
func tgTag(id int64) string { return "berite-" + strconv.FormatInt(id, 10) }

// tgSubject is "[Berite <id>] <severity>: <title>" on one line, ≤ 255 runes. taiga-front renders the subject as
// HTML, so '<' and '>' become '‹' and '›' (no tag can start); brackets become parentheses (no fake marker).
func tgSubject(f *findingRow) string {
	t := strings.NewReplacer("[", "(", "]", ")", "<", "‹", ">", "›").Replace(Inert(f.Title, 200))
	return cut(strings.Join(strings.Fields("[Berite "+strconv.FormatInt(f.ID, 10)+"] "+f.Severity+": "+t), " "), 255)
}

// tgValues are the severity, priority and type names per Berite severity (a fresh project's English names); a name
// the project lacks leaves Taiga's project default.
var tgValues = map[string][3]string{"critical": {"Critical", "High", "Bug"}, "high": {"Important", "High", "Bug"},
	"medium": {"Normal", "Normal", "Bug"}, "low": {"Minor", "Low", "Bug"}, "info": {"Wishlist", "Low", "Bug"}}

// tgError is a failed Taiga call: an error class and Taiga's own message (cut, token hidden).
type tgError struct{ class, msg string }

func (e *tgError) Error() string { return e.class + ": " + e.msg }

// tgMsg is a message for the API and the log: the token hidden (before any cut can split it), inert, ≤ 300 runes.
func (s *Service) tgMsg(m string) string {
	return cut(redact(Inert(hide(m, s.Taiga.Token), 2000)), 300)
}

// tgErrText is Taiga's message from an error body: _error_message, else detail, else "<field>: <first error>" (the
// first field by name), else "".
func tgErrText(b []byte) string {
	var e map[string]json.RawMessage
	json.Unmarshal(b, &e)
	str := func(raw json.RawMessage) string {
		var s string
		var l []string
		if json.Unmarshal(raw, &s) != nil && json.Unmarshal(raw, &l) == nil && len(l) > 0 {
			s = l[0]
		}
		return s
	}
	if m := cmp.Or(str(e["_error_message"]), str(e["detail"])); m != "" {
		return m
	}
	for _, k := range slices.Sorted(maps.Keys(e)) {
		if m := str(e[k]); m != "" && !strings.HasPrefix(k, "_") {
			return k + ": " + m
		}
	}
	return ""
}

// tgAPI sends one API call with the token (Authorization: Application <token>) and decodes a 2xx reply into out.
// Every error is a *tgError; code is the HTTP status (0 = no answer).
func (s *Service) tgAPI(ctx context.Context, method, path string, in, out any) (code int, err error) {
	tg := &s.Taiga
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, &tgError{"taiga_error", err.Error()}
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, tg.URL+"/api/v1"+path, body)
	if err != nil {
		return 0, &tgError{"taiga_error", s.tgMsg(err.Error())}
	}
	req.Header.Set("Authorization", "Application "+tg.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "berite")
	req.Header.Set("X-Disable-Pagination", "1") // lists come whole, not 30 at a time
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cmp.Or(tg.client, gitHTTP).Do(req)
	if err != nil {
		if errors.As(err, new(*tls.CertificateVerificationError)) {
			return 0, &tgError{"taiga_cert", tgUntrusted}
		}
		if ue := (*url.Error)(nil); errors.As(err, &ue) { // the cause, not the long query
			err = ue.Err
		}
		return 0, &tgError{"taiga_unreachable", s.tgMsg(method + " " + strings.SplitN(path, "?", 2)[0] + ": " + err.Error())} // DNS, connect, timeout, the proxy's 403
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		class := map[int]string{401: "taiga_auth", 403: "taiga_forbidden", 404: "taiga_forbidden", 400: "taiga_invalid"}[resp.StatusCode]
		return resp.StatusCode, &tgError{cmp.Or(class, "taiga_error"), s.tgMsg(cmp.Or(tgErrText(b), resp.Status))}
	}
	if out != nil {
		if err := apiAnswer(resp.Body, out); err != nil {
			return resp.StatusCode, &tgError{"taiga_error", "Taiga answered " + method + " with JSON Berite can't read"}
		}
	}
	return resp.StatusCode, nil
}

// tgClass is err's class and message ("" when nil).
func (s *Service) tgClass(err error) (class, msg string) {
	var te *tgError
	switch {
	case err == nil:
	case errors.As(err, &te):
		class, msg = te.class, te.msg
	default:
		class, msg = "taiga_error", s.tgMsg(err.Error())
	}
	return class, msg
}

// tgMe is the token user's id.
func (s *Service) tgMe(ctx context.Context) (int64, error) {
	var me struct{ ID int64 }
	if _, err := s.tgAPI(ctx, http.MethodGet, "/users/me", nil, &me); err != nil {
		return 0, err
	}
	if me.ID < 1 {
		return 0, &tgError{"taiga_error", "Taiga's answer has no user id"}
	}
	return me.ID, nil
}

type tgProject struct {
	ID   int64  `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type tgValue struct {
	ID   int64
	Name string
}

// tgProjectInfo is a project as GET /projects and /projects/<id> return it.
type tgProjectInfo struct {
	tgProject
	IssuesOn    bool      `json:"is_issues_activated"`
	Permissions []string  `json:"my_permissions"`
	BlockedCode *string   `json:"blocked_code"`
	IssueTypes  []tgValue `json:"issue_types"`
	Severities  []tgValue
	Priorities  []tgValue
}

// refusal is why the token's user can't add a visible issue there, or "". Taiga creates one even with the Issues
// module off, where nobody sees it.
func (p *tgProjectInfo) refusal() string {
	switch {
	case p.BlockedCode != nil:
		return "the Taiga project is blocked"
	case !p.IssuesOn:
		return "the Taiga project has its Issues module turned off"
	case !slices.Contains(p.Permissions, "add_issue"):
		return "Berite's Taiga user may not add issues in this project: give it the Berite role"
	}
	return ""
}

// tgProjects are the projects the token's user is a member of and may add issues to, by name.
// shortcut: 500 projects max; raise it if an install has more.
func (s *Service) tgProjects(ctx context.Context) ([]tgProject, error) {
	me, err := s.tgMe(ctx)
	if err != nil {
		return nil, err
	}
	out := []tgProject{}
	// streamed: the list comes unpaged, so only each project is under jsonstream's per-value caps, not the whole list
	each := func(dec *json.Decoder, g *jsonstream.Guard) error {
		return jsonstream.Array(dec, func() error {
			var p tgProjectInfo
			if err := g.Decode(dec, &p); err != nil {
				return err
			}
			if p.refusal() == "" && p.ID > 0 && len(out) < 500 {
				out = append(out, tgProject{p.ID, cut(Inert(p.Slug, 2000), 100), cut(Inert(p.Name, 2000), 100)})
			}
			return nil
		})
	}
	if _, err := s.tgAPI(ctx, http.MethodGet, "/projects?member="+strconv.FormatInt(me, 10), nil, each); err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b tgProject) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out, nil
}

// tgIssue is an issue as tgFind and tgSend read it.
type tgIssue struct {
	ID      int64   `json:"id"`
	Ref     int64   `json:"ref"`
	Project int64   `json:"project"`
	Owner   int64   `json:"owner"`
	Tags    [][]any `json:"tags"` // [["berite-7", null]]
	Extra   struct {
		Slug, Name string
	} `json:"project_extra_info"`
}

// tgFind is the issue Berite made for finding id, in whichever project, or nil: the token user's own issue with the
// tag (anyone can tag another one).
func (s *Service) tgFind(ctx context.Context, me, id int64) (*tgIssue, error) {
	var res []tgIssue
	if _, err := s.tgAPI(ctx, http.MethodGet, "/issues?owner="+strconv.FormatInt(me, 10)+"&tags="+url.QueryEscape(tgTag(id)), nil, &res); err != nil {
		return nil, err
	}
	slices.SortFunc(res, func(a, b tgIssue) int { return cmp.Compare(a.ID, b.ID) })
	for _, is := range res {
		// both filters again here: a Taiga that ignored one must not get another user's tagged issue linked
		if is.Owner == me && slices.ContainsFunc(is.Tags, func(t []any) bool { return len(t) > 0 && t[0] == tgTag(id) }) {
			return &is, nil
		}
	}
	return nil, nil
}

// tgCreate creates f's issue in project: type Bug, severity and priority by name, when the project has them.
func (s *Service) tgCreate(ctx context.Context, f *findingRow, project int64) (*tgIssue, error) {
	var p tgProjectInfo
	if _, err := s.tgAPI(ctx, http.MethodGet, "/projects/"+strconv.FormatInt(project, 10), nil, &p); err != nil {
		return nil, err
	}
	if r := p.refusal(); r != "" {
		return nil, &tgError{"taiga_forbidden", r}
	}
	in := map[string]any{"project": project, "subject": tgSubject(f), "description": s.findingTable(f, mdText), "tags": []string{tgTag(f.ID)}}
	names := tgValues[f.Severity]
	for i, k := range []string{"severity", "priority", "type"} {
		for _, v := range [][]tgValue{p.Severities, p.Priorities, p.IssueTypes}[i] {
			if strings.EqualFold(v.Name, names[i]) {
				in[k] = v.ID
				break
			}
		}
	}
	var is tgIssue
	if _, err := s.tgAPI(ctx, http.MethodPost, "/issues", in, &is); err != nil {
		return nil, err
	}
	return &is, nil
}

// tgSend returns f's issue: with again, the linked one (issue) while Taiga still has it; else the one Berite made
// before (tgFind), wherever it is; else a new one in project. A retry in another project never moves or copies it.
func (s *Service) tgSend(ctx context.Context, f *findingRow, project int64, again bool, issue *int64) (*tgIssue, error) {
	if s.Taiga.URL == "" || s.Taiga.Token == "" {
		return nil, &tgError{class: "taiga_off"}
	}
	me, err := s.tgMe(ctx)
	if err != nil {
		return nil, err
	}
	if again && issue != nil {
		var got tgIssue
		code, err := s.tgAPI(ctx, http.MethodGet, "/issues/"+strconv.FormatInt(*issue, 10), nil, &got)
		if err == nil {
			return &got, nil
		}
		if code != http.StatusNotFound { // 403 (the bot left the project) fails: never a second issue
			return nil, err
		}
	}
	found, err := s.tgFind(ctx, me, f.ID)
	if err != nil || found != nil {
		return found, err
	}
	return s.tgCreate(ctx, f, project)
}

// RunTaigaSend is the queue handler for TaigaSendJob: it sends the finding's pending row and stores the link or the
// failure. Every failure is stored and final (EnqueueOnce: the user's Try again is safe, as each send looks before it
// creates); only a database error fails the job.
func (s *Service) RunTaigaSend(ctx context.Context, payload []byte) error {
	var p struct {
		FindingID int64 `json:"finding_id"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("%w: %v", queue.ErrNoRetry, err)
	}
	var project int64
	var again bool
	var issue *int64
	var f findingRow
	err := s.Pool.QueryRow(ctx, `SELECT project_id, again, issue_id FROM taiga_send WHERE finding_id = $1 AND status = 'pending'`,
		p.FindingID).Scan(&project, &again, &issue)
	if err == nil {
		err = f.scan(s.Pool.QueryRow(ctx, `SELECT `+findingCols+` FROM finding f WHERE f.id = $1`, p.FindingID))
	}
	if errors.Is(err, pgx.ErrNoRows) { // sent, swept, or its finding is gone (the row went with it)
		return nil
	}
	if err != nil {
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	is, err := s.tgSend(sctx, &f, project, again, issue)
	cancel()
	if err == nil && (is.ID < 1 || is.Ref < 1 || is.Project < 1 || is.Extra.Slug == "") {
		err = &tgError{"taiga_error", "Taiga's answer has no issue id, ref or project"}
	}
	class, msg := s.tgClass(err)
	var id, ref, whereID *int64
	var link, whereName *string
	logged := int64(0)
	if class == "" { // the row says where the issue is, not where a retry asked
		l := s.Taiga.URL + "/project/" + url.PathEscape(is.Extra.Slug) + "/issue/" + strconv.FormatInt(is.Ref, 10)
		id, ref, link, whereID, logged = &is.ID, &is.Ref, &l, &is.Project, is.ID
		if is.Extra.Name != "" {
			n := cut(Inert(is.Extra.Name, 2000), 100)
			whereName = &n
		}
	}
	slog.Info("taiga send", "finding", p.FindingID, "project", project, "issue", logged, "outcome", cmp.Or(class, "sent"), "message", msg)
	octx, ocancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second) // store it even at the lease's end
	defer ocancel()
	// a kept or found-again issue keeps its first sent_at
	_, err = s.Pool.Exec(octx, `UPDATE taiga_send SET status = CASE WHEN $2 = '' THEN 'sent' ELSE 'failed' END, again = false,
		sent_at = CASE WHEN $2 <> '' OR issue_id = $3 AND sent_at IS NOT NULL THEN sent_at ELSE now() END,
		issue_id = coalesce($3, issue_id), issue_ref = coalesce($4, issue_ref), url = coalesce($5, url),
		project_id = coalesce($7, project_id), project_name = coalesce($8, project_name),
		error = NULLIF($2, ''), message = NULLIF($6, '') WHERE finding_id = $1 AND status = 'pending'`, p.FindingID, class, id, ref, link, msg,
		whereID, whereName)
	return err
}

// RunTaigaProjects is the queue handler for TaigaProjectsJob: it stores the project list, or the failure next to the
// last list.
func (s *Service) RunTaigaProjects(ctx context.Context, _ []byte) error {
	if s.Taiga.URL == "" {
		return nil
	}
	var list []byte
	err := error(&tgError{class: "taiga_off"})
	if s.Taiga.Token != "" {
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		var ps []tgProject
		if ps, err = s.tgProjects(rctx); err == nil {
			list, _ = json.Marshal(ps)
		}
		cancel()
	}
	class, msg := s.tgClass(err)
	if class != "" {
		slog.Warn("taiga projects not refreshed", "class", class, "message", msg)
	}
	_, err = s.Pool.Exec(ctx, `INSERT INTO taiga_state (id, token_set, projects, refreshed_at, error, message)
		VALUES (1, $1, coalesce($2::jsonb, '[]'), CASE WHEN $3 = '' THEN now() END, NULLIF($3, ''), NULLIF($4, ''))
		ON CONFLICT (id) DO UPDATE SET token_set = EXCLUDED.token_set, projects = coalesce($2::jsonb, taiga_state.projects),
		refreshed_at = coalesce(EXCLUDED.refreshed_at, taiga_state.refreshed_at), error = EXCLUDED.error, message = EXCLUDED.message,
		updated_at = now()`, s.Taiga.Token != "", list, class, msg)
	return err
}

// ReportTaiga records whether this worker has the token (the api never sees it) and queues a project refresh.
func (s *Service) ReportTaiga(ctx context.Context) error {
	if s.Taiga.URL == "" {
		return nil
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO taiga_state (id, token_set) VALUES (1, $1)
			ON CONFLICT (id) DO UPDATE SET token_set = EXCLUDED.token_set, updated_at = now()`, s.Taiga.Token != ""); err != nil {
			return err
		}
		return queue.EnqueueOnce(ctx, tx, TaigaProjectsJob, struct{}{})
	})
}

// FailStaleTaiga fails the sends a worker that died mid-send left pending: older than 3 minutes (a send's lease is
// 2) and with no job that can still run.
func (s *Service) FailStaleTaiga(ctx context.Context) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `UPDATE taiga_send o SET status = 'failed', error = 'interrupted', message = NULL, again = false
		WHERE o.status = 'pending' AND o.requested_at < now() - interval '3 minutes' AND NOT EXISTS (SELECT 1 FROM job j
			WHERE j.kind = $1 AND j.payload->>'finding_id' = o.finding_id::text AND (j.attempts < j.max_attempts OR j.locked_until > now()))`,
		TaigaSendJob)
	return tag.RowsAffected(), err
}

// TaigaInfo handles GET /v1/taiga: {"enabled": false} while BERITE_TAIGA_URL is unset; else its host, whether the
// worker has the token (null before a worker reported), the projects it may send to and the last refresh's time and
// failure (a class from the contract and Taiga's message), and the last send.
func (s *Service) TaigaInfo(w http.ResponseWriter, r *http.Request) {
	if s.Taiga.URL == "" {
		web.JSON(w, http.StatusOK, map[string]bool{"enabled": false})
		return
	}
	var tokenSet *bool
	projects := json.RawMessage("[]")
	var refreshed *time.Time
	var class, msg *string
	err := s.Pool.QueryRow(r.Context(), `SELECT token_set, projects, refreshed_at, error, message FROM taiga_state WHERE id = 1`).
		Scan(&tokenSet, &projects, &refreshed, &class, &msg)
	var last *lastSend
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		last, err = s.lastSend(r.Context(), "taiga_send")
	}
	if err != nil {
		slog.Error("taiga state", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusOK, map[string]any{"enabled": true, "host": s.Taiga.Host, "token_set": tokenSet, "projects": projects,
		"refreshed_at": refreshed, "error": class, "message": msg, "last_send": last})
}

// TaigaRefresh handles POST /v1/taiga/refresh: 202 {"status": "queued"}, 409 while off.
// shortcut: no dedup of queued refreshes (each is two GETs); the app disables the button while one runs.
func (s *Service) TaigaRefresh(w http.ResponseWriter, r *http.Request) {
	if s.Taiga.URL == "" {
		web.JSON(w, http.StatusConflict, map[string]string{"error": tgOff})
		return
	}
	if err := pgx.BeginFunc(r.Context(), s.Pool, func(tx pgx.Tx) error {
		return queue.EnqueueOnce(r.Context(), tx, TaigaProjectsJob, struct{}{})
	}); err != nil {
		slog.Error("taiga refresh", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusAccepted, map[string]string{"status": "queued"})
}

// tgRecord is a finding's send as GET and POST /v1/findings/{id}/taiga return it.
type tgRecord struct {
	Status      string     `json:"status"` // none | pending | sent | failed
	ProjectID   *int64     `json:"project_id"`
	ProjectName *string    `json:"project_name"`
	IssueID     *int64     `json:"issue_id"`
	IssueRef    *int64     `json:"issue_ref"` // the number Taiga shows (#ref)
	URL         *string    `json:"url"`
	Error       *string    `json:"error"`   // failed: a class (taiga_auth, …, interrupted)
	Message     *string    `json:"message"` // failed: Taiga's own message, if any
	RequestedAt *time.Time `json:"requested_at"`
	SentAt      *time.Time `json:"sent_at"`
	// the project of the newest send among findings of the same asset (a PR/MR's findings count as the repo's),
	// while it is still in the project list
	SuggestedProjectID *int64 `json:"suggested_project_id"`
}

// tgRecord reads finding id's send; pgx.ErrNoRows: no such finding.
func (s *Service) tgRecord(ctx context.Context, id int64) (rec tgRecord, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT coalesce(o.status, 'none'), o.project_id, o.project_name, o.issue_id, o.issue_ref, o.url, o.error,
		o.message, o.requested_at, o.sent_at, (SELECT n.p FROM (SELECT x.project_id p FROM taiga_send x JOIN finding g ON g.id = x.finding_id
			WHERE split_part(g.asset, '#pr/', 1) = split_part(f.asset, '#pr/', 1) ORDER BY x.requested_at DESC LIMIT 1) n
			WHERE (SELECT projects FROM taiga_state WHERE id = 1) @> jsonb_build_array(jsonb_build_object('id', n.p)))
		FROM finding f LEFT JOIN taiga_send o ON o.finding_id = f.id WHERE f.id = $1`, id).Scan(&rec.Status, &rec.ProjectID,
		&rec.ProjectName, &rec.IssueID, &rec.IssueRef, &rec.URL, &rec.Error, &rec.Message, &rec.RequestedAt, &rec.SentAt, &rec.SuggestedProjectID)
	return rec, err
}

// TaigaFinding handles GET /v1/findings/{id}/taiga: the finding's send (status none before the first).
func (s *Service) TaigaFinding(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "id must be a positive integer"})
		return
	}
	rec, err := s.tgRecord(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		slog.Error("taiga send state", "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusOK, rec)
}

var errTgNotListed = errors.New("project_id must be a project from GET /v1/taiga")

// TaigaSend handles POST /v1/findings/{id}/taiga {"project_id": N}: 202 + the send when it queued one (the first, or a
// failed one again); 200 + the send when it is pending or sent already (nothing queued). ?again=1 on a sent one
// queues a re-check: Taiga still has the issue = the link stays, 404 = a new one. 400 for a project not in the
// worker's last list, 404 unknown finding, 409 while off, 415 not JSON.
func (s *Service) TaigaSend(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "id must be a positive integer"})
		return
	}
	again := r.URL.Query().Get("again")
	if again != "" && again != "1" {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "again must be 1"})
		return
	}
	if s.Taiga.URL == "" {
		web.JSON(w, http.StatusConflict, map[string]string{"error": tgOff})
		return
	}
	if !web.IsJSON(r) { // same CORS reason as Create
		web.JSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
		return
	}
	var in struct {
		ProjectID int64 `json:"project_id"`
	}
	if err := web.DecodeJSON(w, r, &in, 4<<10); err != nil || in.ProjectID < 1 {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": `invalid JSON body: want {"project_id": N}`})
		return
	}
	ctx, queued := r.Context(), false
	err = auth.Change(ctx, s.Pool, func(tx pgx.Tx) (l auth.Line, err error) {
		thing, err := s.findingName(ctx, tx, id)
		if err != nil {
			return l, err
		}
		var name, status string
		err = tx.QueryRow(ctx, `SELECT p->>'name' FROM taiga_state, jsonb_array_elements(projects) p WHERE id = 1 AND p->'id' = to_jsonb($1::bigint)`,
			in.ProjectID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return l, errTgNotListed
		}
		if err != nil {
			return l, err
		}
		// a concurrent first send may have inserted the row first: then it is the one to answer with
		err = tx.QueryRow(ctx, `INSERT INTO taiga_send (finding_id, project_id, project_name) VALUES ($1, $2, $3)
			ON CONFLICT (finding_id) DO NOTHING RETURNING status`, id, in.ProjectID, name).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) {
			if err = tx.QueryRow(ctx, `SELECT status FROM taiga_send WHERE finding_id = $1 FOR UPDATE`, id).Scan(&status); err != nil {
				return l, err
			}
			if status == "pending" || status == "sent" && again == "" {
				return l, nil
			}
			_, err = tx.Exec(ctx, `UPDATE taiga_send SET status = 'pending', project_id = $2, project_name = $3, again = $4, error = NULL,
				message = NULL, requested_at = now() WHERE finding_id = $1`, id, in.ProjectID, name, status == "sent")
		}
		if err != nil {
			return l, err
		}
		queued = true
		l = auth.Line{Action: "ticket.send", Thing: thing, Detail: map[string]any{"findings": []int64{id}, "to": "Taiga", "project": name}}
		return l, queue.EnqueueOnce(ctx, tx, TaigaSendJob, map[string]int64{"finding_id": id})
	})
	var rec tgRecord
	if err == nil {
		rec, err = s.tgRecord(ctx, id)
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	case errors.Is(err, errTgNotListed):
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case err != nil:
		slog.Error("taiga send", "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	case queued:
		web.JSON(w, http.StatusAccepted, rec)
	default:
		web.JSON(w, http.StatusOK, rec)
	}
}
