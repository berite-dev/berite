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

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/jsonstream"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/web"
)

// Send to OpenProject: a user sends one finding as a work package to a project of a self-hosted OpenProject. The api
// records a pending row and queues a job; only the worker has the token and calls OpenProject's API v3, through
// git-api-proxy (HTTPS_PROXY). A send first looks for the work package Berite already made for the finding (the
// subject's marker, author = the token's user), so a retry or a lost answer never makes a second one.

// Job kinds, both on the worker's OpenProject queue worker.
const (
	OpenProjectSendJob     = "openproject.send"     // {"finding_id": N}
	OpenProjectProjectsJob = "openproject.projects" // {}: refresh the project list
)

// OpenProject is BERITE_OPENPROJECT_URL (both roles; "" = off) and, in the worker, its token and CA.
type OpenProject struct {
	URL    string       // https://<host>[:port], host lower case
	Host   string       // <host>[:port]
	Token  string       // worker only: BERITE_OPENPROJECT_TOKEN
	client *http.Client // worker only: trusts the system roots plus BERITE_OPENPROJECT_CA_FILE; nil = gitHTTP
}

const (
	opOff       = "OpenProject is off: set BERITE_OPENPROJECT_URL and BERITE_OPENPROJECT_TOKEN"
	opUntrusted = "the OpenProject server's certificate isn't trusted: set BERITE_OPENPROJECT_CA_FILE"
)

// NewOpenProject reads BERITE_OPENPROJECT_URL: https://<host>[:port] only, as git-proxy allows it (no http://, path,
// credentials, query or fragment). The token and the CA file need it.
func NewOpenProject(getenv func(string) string) (OpenProject, error) {
	raw := getenv("BERITE_OPENPROJECT_URL")
	if raw == "" {
		if getenv("BERITE_OPENPROJECT_TOKEN") != "" || getenv("BERITE_OPENPROJECT_CA_FILE") != "" {
			return OpenProject{}, errors.New("BERITE_OPENPROJECT_TOKEN and BERITE_OPENPROJECT_CA_FILE need BERITE_OPENPROJECT_URL: set it, or leave all three empty")
		}
		return OpenProject{}, nil
	}
	// shortcut: OpenProject under a sub-path is refused; allow a path when someone runs one
	h, err := forgeHost("openproject", "BERITE_OPENPROJECT_URL", raw, "")
	if err != nil {
		return OpenProject{}, err
	}
	return OpenProject{URL: h.Web, Host: h.Host}, nil
}

// OpenProjectCA reads BERITE_OPENPROJECT_CA_FILE (worker): trusted for OpenProject's API only, never for OpenProject's
// cloud (public certificates).
func OpenProjectCA(getenv func(string) string, op *OpenProject) error {
	f := getenv("BERITE_OPENPROJECT_CA_FILE")
	if f == "" {
		return nil
	}
	host, _, _ := strings.Cut(op.Host, ":")
	if op.URL == "" {
		return errors.New("BERITE_OPENPROJECT_CA_FILE needs BERITE_OPENPROJECT_URL: it is trusted only for that host")
	}
	if host == "openproject.com" || strings.HasSuffix(host, ".openproject.com") {
		return errors.New("BERITE_OPENPROJECT_CA_FILE: BERITE_OPENPROJECT_URL is OpenProject's cloud, which never needs a private CA")
	}
	c, err := caClient("BERITE_OPENPROJECT_CA_FILE", f)
	if err != nil {
		return err
	}
	op.client = c
	return nil
}

// outbound is GET /v1/outbound's line for it: git-api-proxy's feedback role allows exactly this host:port.
func (op OpenProject) outbound() []destination {
	if op.URL == "" {
		return nil
	}
	return []destination{{Host: op.Host, Feature: "OpenProject work packages (Send to OpenProject)"}}
}

// opMention is the start of OpenProject's user#N and group#N mentions (MENTION_PATTERN).
var opMention = regexp.MustCompile(`(?i)\b(user|group)#(\d)`)

// opBreak breaks OpenProject's mentions, which it reads in the raw subject and description, code spans included:
// user#6 and group#6 get a space before '#', and '"' becomes "'" (user:"login", data-id="6" … data-type="user").
func opBreak(s string) string {
	return opMention.ReplaceAllString(strings.ReplaceAll(s, `"`, "'"), "$1 #$2")
}

// opText is scanned text in a cell of the work package's table: inert, no mention, a code span, at most n runes.
func opText(s string, n int) string { return mdText(opBreak(Inert(s, n)), n) }

// opMarker starts the subject of the work package Berite made for finding id; the lookup matches it as a prefix.
func opMarker(id int64) string { return "[Berite " + strconv.FormatInt(id, 10) + "] " }

// opSubject is "[Berite <id>] <severity>: <title>" on one line, ≤ 255 runes (OpenProject's limit). Brackets in the
// title become parentheses, so a title can't fake another finding's marker.
func opSubject(f *findingRow) string {
	t := strings.NewReplacer("[", "(", "]", ")").Replace(Inert(f.Title, 200))
	return cut(strings.Join(strings.Fields(opBreak(opMarker(f.ID)+f.Severity+": "+t)), " "), 255)
}

// opDescription is the work package's description: findingTable with every scanned value through opText.
func (s *Service) opDescription(f *findingRow) string { return s.findingTable(f, opText) }

// findingTable is a tracker's description: a two-column table of what Berite knows, every scanned value through
// cell; never the snippet, evidence, description, resolution, references, notes or fingerprint.
func (s *Service) findingTable(f *findingRow, cell func(string, int) string) string {
	var b strings.Builder
	b.WriteString("| | |\n|---|---|\n")
	row := func(label, v string) {
		if v != "" {
			b.WriteString("| " + label + " | " + v + " |\n")
		}
	}
	row("Severity", f.Severity) // Berite's enums
	row("Kind", f.Kind)
	title := f.Title
	if f.PURL != nil && *f.PURL != "" {
		title += " (" + *f.PURL + ")"
	}
	row("Title", cell(title, 300))
	var srcs []struct {
		Scanner string `json:"scanner"`
		RuleID  string `json:"rule_id"`
	}
	json.Unmarshal(f.Sources, &srcs)
	rules := make([]string, len(srcs))
	for i, x := range srcs {
		rules[i] = x.Scanner + " " + x.RuleID
	}
	row("Rule", cell(strings.Join(rules, ", "), 300))
	row("Location", cell(opLocation(f), 300))
	row("Fixed in", cell(strings.Join(f.FixedIn, ", "), 300))
	row("Vulnerability ids", cell(strings.Join(f.Aliases[:min(len(f.Aliases), 10)], ", "), 300))
	row("CWE", cell(strings.Join(f.CWE, ", "), 300))
	row("Asset", cell(f.Asset, 300))
	link := "Finding " + strconv.FormatInt(f.ID, 10) + " in Berite"
	if page := s.findingPage(f.ID); page != "" { // the only link: the operator's own setting
		link = "[" + link + "](" + page + ")"
	}
	row("Berite", link)
	return b.String()
}

// findingPage is a finding's page in the app; "" without BERITE_PUBLIC_URL.
func (s *Service) findingPage(id int64) string {
	if s.PublicURL == "" {
		return ""
	}
	return s.PublicURL + "/app/#/findings?f=" + strconv.FormatInt(id, 10) + "&status=all"
}

// opLocation is where the finding is: file:line; DAST: method and URL without query or fragment, plus the
// parameter's name; cloud: the resource.
func opLocation(f *findingRow) string {
	switch {
	case f.Kind == "dast" && f.URL != nil:
		u, _, _ := strings.Cut(*f.URL, "#")
		u, _, _ = strings.Cut(u, "?")
		if f.Method != nil {
			u = *f.Method + " " + u
		}
		if f.Parameter != nil && *f.Parameter != "" {
			u += " (parameter " + *f.Parameter + ")"
		}
		return u
	case f.Kind == "cloud" && f.Resource != nil:
		return *f.Resource
	case f.Line != nil && *f.Line > 0:
		return f.File + ":" + strconv.Itoa(*f.Line)
	}
	return f.File
}

// opPriority is the priority name per severity (a fresh install's English names); a name the instance lacks leaves
// OpenProject's default priority.
var opPriority = map[string]string{"critical": "Immediate", "high": "High", "medium": "Normal", "low": "Low", "info": "Low"}

// opError is a failed OpenProject call: an error class and OpenProject's own message (cut, token hidden).
type opError struct{ class, msg string }

func (e *opError) Error() string { return e.class + ": " + e.msg }

// opMsg is a message for the API and the log: the token hidden (before any cut can split it), inert, ≤ 300 runes.
func (s *Service) opMsg(m string) string {
	return cut(redact(Inert(hide(m, s.OpenProject.Token), 2000)), 300)
}

// opAPI sends one API v3 call with the token (Basic apikey:<token>) and decodes a 2xx reply into out. Every error is
// an *opError; code is the HTTP status (0 = no answer).
func (s *Service) opAPI(ctx context.Context, method, path string, in, out any) (code int, err error) {
	op := &s.OpenProject
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, &opError{"openproject_error", err.Error()}
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, op.URL+"/api/v3"+path, body)
	if err != nil {
		return 0, &opError{"openproject_error", s.opMsg(err.Error())}
	}
	req.SetBasicAuth("apikey", op.Token)
	req.Header.Set("Accept", "application/hal+json")
	req.Header.Set("User-Agent", "berite")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cmp.Or(op.client, gitHTTP).Do(req)
	if err != nil {
		if errors.As(err, new(*tls.CertificateVerificationError)) {
			return 0, &opError{"openproject_cert", opUntrusted}
		}
		if ue := (*url.Error)(nil); errors.As(err, &ue) { // the cause, not the long query
			err = ue.Err
		}
		return 0, &opError{"openproject_unreachable", s.opMsg(method + " " + strings.SplitN(path, "?", 2)[0] + ": " + err.Error())} // DNS, connect, timeout, the proxy's 403
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		var e struct{ Message string }
		json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
		class := map[int]string{401: "openproject_auth", 403: "openproject_forbidden", 404: "openproject_forbidden", 422: "openproject_invalid"}[resp.StatusCode]
		return resp.StatusCode, &opError{cmp.Or(class, "openproject_error"), s.opMsg(cmp.Or(e.Message, resp.Status))}
	}
	if out != nil {
		if err := apiAnswer(resp.Body, out); err != nil {
			return resp.StatusCode, &opError{"openproject_error", "OpenProject answered " + method + " with JSON Berite can't read"}
		}
	}
	return resp.StatusCode, nil
}

// apiAnswer decodes an integration's 2xx answer into out under jsonstream's caps (2 MiB and 50,000 items per value,
// 1 MiB per string): the server isn't trusted with the 64 MiB worker, where a 3-byte {} item becomes a ~100-byte
// struct. An out of type func(*json.Decoder, *jsonstream.Guard) error walks an unpaged list itself, element by element.
func apiAnswer(body io.Reader, out any) (err error) {
	g := &jsonstream.Guard{R: io.LimitReader(body, 16<<20)}
	dec := json.NewDecoder(g)
	if walk, ok := out.(func(*json.Decoder, *jsonstream.Guard) error); ok {
		err = walk(dec, g)
	} else {
		err = g.Decode(dec, out)
	}
	if err != nil && g.Limit != nil {
		err = fmt.Errorf("%w: %w", queue.ErrNoRetry, err) // a retry reads the same answer over the same cap
	}
	return err
}

// opClass is err's class and message ("" when nil).
func (s *Service) opClass(err error) (class, msg string) {
	var oe *opError
	switch {
	case err == nil:
	case errors.As(err, &oe):
		class, msg = oe.class, oe.msg
	default:
		class, msg = "openproject_error", s.opMsg(err.Error())
	}
	return class, msg
}

type opProject struct {
	ID         int64  `json:"id"`
	Identifier string `json:"identifier"`
	Name       string `json:"name"`
}

// opProjects are the active projects the token's user may add work packages to, by name.
// shortcut: 500 projects max (5 pages); page further if an install has more.
func (s *Service) opProjects(ctx context.Context) ([]opProject, error) {
	q := "/projects?filters=" + url.QueryEscape(`[{"active":{"operator":"=","values":["t"]}},{"user_action":{"operator":"=","values":["work_packages/create"]}}]`) +
		"&pageSize=100&select=" + url.QueryEscape("total,elements/id,elements/identifier,elements/name,elements/_type") +
		"&sortBy=" + url.QueryEscape(`[["name","asc"]]`) + "&offset="
	out := []opProject{}
	for page := 1; page <= 5; page++ { // offset is the page number
		var res struct {
			Total    int
			Embedded struct {
				Elements []struct {
					Type             string `json:"_type"`
					ID               int64
					Identifier, Name string
				}
			} `json:"_embedded"`
		}
		if _, err := s.opAPI(ctx, http.MethodGet, q+strconv.Itoa(page), nil, &res); err != nil {
			return nil, err
		}
		for _, p := range res.Embedded.Elements[:min(len(res.Embedded.Elements), 100)] { // the page size asked for: 500 max holds
			if p.Type == "Project" { // shortcut: programs and portfolios are left out; add them if someone needs to send to one
				out = append(out, opProject{p.ID, cut(Inert(p.Identifier, 2000), 100), cut(Inert(p.Name, 2000), 100)})
			}
		}
		if page*100 >= res.Total || len(res.Embedded.Elements) == 0 {
			break
		}
	}
	return out, nil
}

// opWP is a work package as opFind and opSend read it.
type opWP struct {
	ID      int64
	Subject string
	Links   struct{ Project struct{ Href, Title string } } `json:"_links"`
}

// project is the project wp is in, as Berite stores it; nil when its link names none.
func (wp *opWP) project() *opProject {
	h := wp.Links.Project.Href
	id, err := strconv.ParseInt(h[strings.LastIndexByte(h, '/')+1:], 10, 64)
	if err != nil || id < 1 {
		return nil
	}
	return &opProject{ID: id, Name: cut(Inert(wp.Links.Project.Title, 2000), 100)}
}

// opFind is the work package Berite made for finding id, in whichever project, or nil: the token user's own work
// package whose subject starts with the marker (anyone can paste it into another one).
func (s *Service) opFind(ctx context.Context, id int64) (*opWP, error) {
	marker, _ := json.Marshal(strings.TrimSpace(opMarker(id)))
	filters := `[{"subject":{"operator":"~","values":[` + string(marker) +
		`]}},{"author":{"operator":"=","values":["me"]}},{"status":{"operator":"*","values":[]}}]`
	var res struct {
		Embedded struct{ Elements []opWP } `json:"_embedded"`
	}
	if _, err := s.opAPI(ctx, http.MethodGet, "/work_packages?filters="+url.QueryEscape(filters)+"&pageSize=100&sortBy="+
		url.QueryEscape(`[["id","asc"]]`), nil, &res); err != nil {
		return nil, err
	}
	for _, wp := range res.Embedded.Elements {
		if strings.HasPrefix(wp.Subject, opMarker(id)) {
			return &wp, nil
		}
	}
	return nil, nil
}

// opCreate creates f's work package in project: no type (the project's default), the priority for its severity.
func (s *Service) opCreate(ctx context.Context, f *findingRow, project int64) (int64, error) {
	var prios struct {
		Embedded struct {
			Elements []struct {
				ID   int64
				Name string
			}
		} `json:"_embedded"`
	}
	if _, err := s.opAPI(ctx, http.MethodGet, "/priorities", nil, &prios); err != nil {
		return 0, err
	}
	links := map[string]any{"project": map[string]string{"href": "/api/v3/projects/" + strconv.FormatInt(project, 10)}}
	for _, p := range prios.Embedded.Elements {
		if strings.EqualFold(p.Name, opPriority[f.Severity]) {
			links["priority"] = map[string]string{"href": "/api/v3/priorities/" + strconv.FormatInt(p.ID, 10)}
			break
		}
	}
	var wp struct{ ID int64 }
	if _, err := s.opAPI(ctx, http.MethodPost, "/work_packages", map[string]any{"subject": opSubject(f),
		"description": map[string]string{"format": "markdown", "raw": s.opDescription(f)}, "_links": links}, &wp); err != nil {
		return 0, err
	}
	if wp.ID < 1 {
		return 0, &opError{"openproject_error", "OpenProject's answer has no work package id"}
	}
	return wp.ID, nil
}

// opSend returns f's work package: with again, the linked one (wp) while OpenProject still has it; else the one Berite
// made before (opFind), wherever it is; else a new one in project. where is the project of a work package it found
// (nil for a new one): a retry in another project never moves or copies it.
func (s *Service) opSend(ctx context.Context, f *findingRow, project int64, again bool, wp *int64) (id int64, where *opProject, err error) {
	if s.OpenProject.URL == "" || s.OpenProject.Token == "" {
		return 0, nil, &opError{class: "openproject_off"}
	}
	if again && wp != nil {
		var got opWP
		code, err := s.opAPI(ctx, http.MethodGet, "/work_packages/"+strconv.FormatInt(*wp, 10), nil, &got)
		if err == nil {
			return *wp, got.project(), nil
		}
		if code != http.StatusNotFound {
			return 0, nil, err
		}
	}
	found, err := s.opFind(ctx, f.ID)
	if err != nil {
		return 0, nil, err
	}
	if found != nil {
		return found.ID, found.project(), nil
	}
	id, err = s.opCreate(ctx, f, project)
	return id, nil, err
}

// RunOpenProjectSend is the queue handler for OpenProjectSendJob: it sends the finding's pending row and stores the
// link or the failure. Every failure is stored and final (EnqueueOnce: the user's Try again is safe, as each send
// looks before it creates); only a database error fails the job.
func (s *Service) RunOpenProjectSend(ctx context.Context, payload []byte) error {
	var p struct {
		FindingID int64 `json:"finding_id"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("%w: %v", queue.ErrNoRetry, err)
	}
	var project int64
	var again bool
	var wp *int64
	var f findingRow
	err := s.Pool.QueryRow(ctx, `SELECT project_id, again, work_package_id FROM openproject_send WHERE finding_id = $1 AND status = 'pending'`,
		p.FindingID).Scan(&project, &again, &wp)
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
	id, where, err := s.opSend(sctx, &f, project, again, wp)
	cancel()
	class, msg := s.opClass(err)
	link := ""
	var whereID *int64
	var whereName *string
	if class == "" {
		link = s.OpenProject.URL + "/work_packages/" + strconv.FormatInt(id, 10)
	}
	if where != nil { // a found one stays in its project: the row says where it is, not where the retry asked
		project, whereID, whereName = where.ID, &where.ID, &where.Name
	}
	slog.Info("openproject send", "finding", p.FindingID, "project", project, "work_package", id, "outcome", cmp.Or(class, "sent"), "message", msg)
	octx, ocancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second) // store it even at the lease's end
	defer ocancel()
	// a kept or found-again work package keeps its first sent_at
	_, err = s.Pool.Exec(octx, `UPDATE openproject_send SET status = CASE WHEN $2 = '' THEN 'sent' ELSE 'failed' END, again = false,
		sent_at = CASE WHEN $2 <> '' OR work_package_id = $3 AND sent_at IS NOT NULL THEN sent_at ELSE now() END,
		work_package_id = CASE WHEN $2 = '' THEN $3 ELSE work_package_id END, url = CASE WHEN $2 = '' THEN $4 ELSE url END,
		project_id = coalesce($6, project_id), project_name = coalesce($7, project_name),
		error = NULLIF($2, ''), message = NULLIF($5, '') WHERE finding_id = $1 AND status = 'pending'`, p.FindingID, class, id, link, msg,
		whereID, whereName)
	return err
}

// RunOpenProjectProjects is the queue handler for OpenProjectProjectsJob: it stores the project list, or the failure
// next to the last list.
func (s *Service) RunOpenProjectProjects(ctx context.Context, _ []byte) error {
	if s.OpenProject.URL == "" {
		return nil
	}
	var list []byte
	err := error(&opError{class: "openproject_off"})
	if s.OpenProject.Token != "" {
		rctx, cancel := context.WithTimeout(ctx, time.Minute)
		var ps []opProject
		if ps, err = s.opProjects(rctx); err == nil {
			list, _ = json.Marshal(ps)
		}
		cancel()
	}
	class, msg := s.opClass(err)
	if class != "" {
		slog.Warn("openproject projects not refreshed", "class", class, "message", msg)
	}
	_, err = s.Pool.Exec(ctx, `INSERT INTO openproject_state (id, token_set, projects, refreshed_at, error, message)
		VALUES (1, $1, coalesce($2::jsonb, '[]'), CASE WHEN $3 = '' THEN now() END, NULLIF($3, ''), NULLIF($4, ''))
		ON CONFLICT (id) DO UPDATE SET token_set = EXCLUDED.token_set, projects = coalesce($2::jsonb, openproject_state.projects),
		refreshed_at = coalesce(EXCLUDED.refreshed_at, openproject_state.refreshed_at), error = EXCLUDED.error, message = EXCLUDED.message,
		updated_at = now()`, s.OpenProject.Token != "", list, class, msg)
	return err
}

// ReportOpenProject records whether this worker has the token (the api never sees it) and queues a project refresh.
func (s *Service) ReportOpenProject(ctx context.Context) error {
	if s.OpenProject.URL == "" {
		return nil
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO openproject_state (id, token_set) VALUES (1, $1)
			ON CONFLICT (id) DO UPDATE SET token_set = EXCLUDED.token_set, updated_at = now()`, s.OpenProject.Token != ""); err != nil {
			return err
		}
		return queue.EnqueueOnce(ctx, tx, OpenProjectProjectsJob, struct{}{})
	})
}

// FailStaleOpenProject fails the sends a worker that died mid-send left pending: older than 3 minutes (a send's
// lease is 2) and with no job that can still run.
func (s *Service) FailStaleOpenProject(ctx context.Context) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `UPDATE openproject_send o SET status = 'failed', error = 'interrupted', message = NULL, again = false
		WHERE o.status = 'pending' AND o.requested_at < now() - interval '3 minutes' AND NOT EXISTS (SELECT 1 FROM job j
			WHERE j.kind = $1 AND j.payload->>'finding_id' = o.finding_id::text AND (j.attempts < j.max_attempts OR j.locked_until > now()))`,
		OpenProjectSendJob)
	return tag.RowsAffected(), err
}

// OpenProjectInfo handles GET /v1/openproject: {"enabled": false} while BERITE_OPENPROJECT_URL is unset; else its
// host, whether the worker has the token (null before a worker reported), the projects it may send to and the
// last refresh's time and failure (a class from the contract and OpenProject's message), and the last send.
func (s *Service) OpenProjectInfo(w http.ResponseWriter, r *http.Request) {
	if s.OpenProject.URL == "" {
		web.JSON(w, http.StatusOK, map[string]bool{"enabled": false})
		return
	}
	var tokenSet *bool
	projects := json.RawMessage("[]")
	var refreshed *time.Time
	var class, msg *string
	err := s.Pool.QueryRow(r.Context(), `SELECT token_set, projects, refreshed_at, error, message FROM openproject_state WHERE id = 1`).
		Scan(&tokenSet, &projects, &refreshed, &class, &msg)
	var last *lastSend
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		last, err = s.lastSend(r.Context(), "openproject_send")
	}
	if err != nil {
		slog.Error("openproject state", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusOK, map[string]any{"enabled": true, "host": s.OpenProject.Host, "token_set": tokenSet, "projects": projects,
		"refreshed_at": refreshed, "error": class, "message": msg, "last_send": last})
}

// lastSend is the last_send of GET /v1/openproject and /v1/taiga. Never the message or the finding: the answer is about the
// connection.
type lastSend struct {
	Status string    `json:"status"` // sent | failed
	Error  *string   `json:"error"`  // failed: a class, as in opRecord
	At     time.Time `json:"at"`     // when it was asked for: a failed send stores no other time
}

// lastSend reads the newest send in table (openproject_send, taiga_send) that has ended; nil = none.
func (s *Service) lastSend(ctx context.Context, table string) (*lastSend, error) {
	var l lastSend
	err := s.Pool.QueryRow(ctx, `SELECT status, error, requested_at FROM `+table+` WHERE status <> 'pending' ORDER BY requested_at DESC LIMIT 1`).
		Scan(&l.Status, &l.Error, &l.At)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &l, err
}

// OpenProjectRefresh handles POST /v1/openproject/refresh: 202 {"status": "queued"}, 409 while off.
// shortcut: no dedup of queued refreshes (each is one to five GETs); the app disables the button while one runs.
func (s *Service) OpenProjectRefresh(w http.ResponseWriter, r *http.Request) {
	if s.OpenProject.URL == "" {
		web.JSON(w, http.StatusConflict, map[string]string{"error": opOff})
		return
	}
	if err := pgx.BeginFunc(r.Context(), s.Pool, func(tx pgx.Tx) error {
		return queue.EnqueueOnce(r.Context(), tx, OpenProjectProjectsJob, struct{}{})
	}); err != nil {
		slog.Error("openproject refresh", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusAccepted, map[string]string{"status": "queued"})
}

// opRecord is a finding's send as GET and POST /v1/findings/{id}/openproject return it.
type opRecord struct {
	Status        string     `json:"status"` // none | pending | sent | failed
	ProjectID     *int64     `json:"project_id"`
	ProjectName   *string    `json:"project_name"`
	WorkPackageID *int64     `json:"work_package_id"`
	URL           *string    `json:"url"`
	Error         *string    `json:"error"`   // failed: a class (openproject_auth, …, interrupted)
	Message       *string    `json:"message"` // failed: OpenProject's own message, if any
	RequestedAt   *time.Time `json:"requested_at"`
	SentAt        *time.Time `json:"sent_at"`
	// the project of the newest send among findings of the same asset (a PR/MR's findings count as the repo's),
	// while it is still in the project list
	SuggestedProjectID *int64 `json:"suggested_project_id"`
}

// opRecord reads finding id's send; pgx.ErrNoRows: no such finding.
func (s *Service) opRecord(ctx context.Context, id int64) (rec opRecord, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT coalesce(o.status, 'none'), o.project_id, o.project_name, o.work_package_id, o.url, o.error, o.message,
		o.requested_at, o.sent_at, (SELECT n.p FROM (SELECT x.project_id p FROM openproject_send x JOIN finding g ON g.id = x.finding_id
			WHERE split_part(g.asset, '#pr/', 1) = split_part(f.asset, '#pr/', 1) ORDER BY x.requested_at DESC LIMIT 1) n
			WHERE (SELECT projects FROM openproject_state WHERE id = 1) @> jsonb_build_array(jsonb_build_object('id', n.p)))
		FROM finding f LEFT JOIN openproject_send o ON o.finding_id = f.id WHERE f.id = $1`, id).Scan(&rec.Status, &rec.ProjectID,
		&rec.ProjectName, &rec.WorkPackageID, &rec.URL, &rec.Error, &rec.Message, &rec.RequestedAt, &rec.SentAt, &rec.SuggestedProjectID)
	return rec, err
}

// OpenProjectFinding handles GET /v1/findings/{id}/openproject: the finding's send (status none before the first).
func (s *Service) OpenProjectFinding(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "id must be a positive integer"})
		return
	}
	rec, err := s.opRecord(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		slog.Error("openproject send state", "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusOK, rec)
}

var errNotListed = errors.New("project_id must be a project from GET /v1/openproject")

// OpenProjectSend handles POST /v1/findings/{id}/openproject {"project_id": N}: 202 + the send when it queued one (the
// first, or a failed one again); 200 + the send when it is pending or sent already (nothing queued). ?again=1 on a
// sent one queues a re-check: OpenProject still has the work package = the link stays, 404 = a new one. 400 for a
// project not in the worker's last list, 404 unknown finding, 409 while off, 415 not JSON.
func (s *Service) OpenProjectSend(w http.ResponseWriter, r *http.Request) {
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
	if s.OpenProject.URL == "" {
		web.JSON(w, http.StatusConflict, map[string]string{"error": opOff})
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
		err = tx.QueryRow(ctx, `SELECT p->>'name' FROM openproject_state, jsonb_array_elements(projects) p WHERE id = 1 AND p->'id' = to_jsonb($1::bigint)`,
			in.ProjectID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return l, errNotListed
		}
		if err != nil {
			return l, err
		}
		// a concurrent first send may have inserted the row first: then it is the one to answer with
		err = tx.QueryRow(ctx, `INSERT INTO openproject_send (finding_id, project_id, project_name) VALUES ($1, $2, $3)
			ON CONFLICT (finding_id) DO NOTHING RETURNING status`, id, in.ProjectID, name).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) {
			if err = tx.QueryRow(ctx, `SELECT status FROM openproject_send WHERE finding_id = $1 FOR UPDATE`, id).Scan(&status); err != nil {
				return l, err
			}
			if status == "pending" || status == "sent" && again == "" {
				return l, nil
			}
			_, err = tx.Exec(ctx, `UPDATE openproject_send SET status = 'pending', project_id = $2, project_name = $3, again = $4, error = NULL,
				message = NULL, requested_at = now() WHERE finding_id = $1`, id, in.ProjectID, name, status == "sent")
		}
		if err != nil {
			return l, err
		}
		queued = true
		l = auth.Line{Action: "ticket.send", Thing: thing, Detail: map[string]any{"findings": []int64{id}, "to": "OpenProject", "project": name}}
		return l, queue.EnqueueOnce(ctx, tx, OpenProjectSendJob, map[string]int64{"finding_id": id})
	})
	var rec opRecord
	if err == nil {
		rec, err = s.opRecord(ctx, id)
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	case errors.Is(err, errNotListed):
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case err != nil:
		slog.Error("openproject send", "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	case queued:
		web.JSON(w, http.StatusAccepted, rec)
	default:
		web.JSON(w, http.StatusOK, rec)
	}
}
