package scan

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/connect"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/web"
)

// GitHub, GitLab and Gitea with tokens from .env (shortcut: a PoC stand-in for a GitHub App / GitLab OAuth). A
// registered repo is cloned per scan in a sandbox and then scanned like a path; PR/MR scans post feedback.

// GitHost is one git provider.
type GitHost struct {
	Name  string // github | gitlab | gitea
	Host  string // host[:port] repo URLs must have: github.com, or BERITE_GITLAB_URL's / BERITE_GITEA_URL's (lower case); "" = off
	Web   string // clone base: https://github.com, BERITE_GITLAB_URL, BERITE_GITEA_URL; tests point it at a local git server
	API   string // REST base: https://api.github.com, BERITE_GITLAB_URL + /api/v4, BERITE_GITEA_URL + /api/v1
	Token string // worker only, from .env; "" = public clones only and no feedback
	CA    string // worker only: BERITE_GIT_CA_FILE when this host's URL is set ("" = the default trust store)
	// client trusts the system roots plus CA, for this host's API only; nil = gitHTTP
	client *http.Client
	conn   *connect.Saved // the saved connection this is; nil = from .env
	ca     string         // its CA certificates, as text
	// custom: the user set this host's URL (BERITE_GITLAB_URL, BERITE_GITEA_URL), the only hosts a cert error can
	// mean a missing BERITE_GIT_CA_FILE (git_cert + the hint); github.com and the default gitlab.com never trust it
	custom bool
}

// untrustedCert is the fix a certificate error on a custom GitLab or Gitea host names.
const untrustedCert = "the git host's certificate isn't trusted: set BERITE_GIT_CA_FILE"

// GitCA reads BERITE_GIT_CA_FILE (worker): a PEM file with the CA(s) of BERITE_GITLAB_URL's and BERITE_GITEA_URL's
// hosts. Only those two hosts trust it, and only when their URL is set: never github.com or the default gitlab.com.
func GitCA(getenv func(string) string, gl, gt *GitHost) error {
	f := getenv("BERITE_GIT_CA_FILE")
	if f == "" {
		return nil
	}
	set := map[*GitHost]bool{gl: gl.custom, gt: gt.custom}
	if !set[gl] && !set[gt] {
		return errors.New("BERITE_GIT_CA_FILE needs BERITE_GITLAB_URL or BERITE_GITEA_URL: it is trusted only for those hosts. Servers saved in the app don't need it: empty this line")
	}
	if set[gl] && slices.Contains([]string{"github.com:443", "api.github.com:443"}, hostPort(gl.Host)) {
		return errors.New("BERITE_GIT_CA_FILE: BERITE_GITLAB_URL is github.com's, which never trusts a private CA")
	}
	c, err := caClient("BERITE_GIT_CA_FILE", f)
	if err != nil {
		return err
	}
	for h, on := range set {
		if on {
			h.CA, h.client = f, c
		}
	}
	return nil
}

// caClient is gitHTTP trusting the system roots plus the PEM CA file f (setting names it in errors): a clean absolute
// path to a regular file of certificates only, never a key.
func caClient(setting, f string) (*http.Client, error) {
	bad := errors.New(setting + ": want the absolute path of a PEM CA file the worker can read")
	var b []byte
	// never reads a FIFO or device; docker-guard binds only a clean path
	if regularFile(f) && filepath.Clean(f) == f {
		b, _ = os.ReadFile(f)
	}
	// BERITE_GIT_CA_FILE is mounted into every GitLab/Gitea clone: certificates only, never a key (no block is printed)
	for blk, rest := pem.Decode(b); blk != nil; blk, rest = pem.Decode(rest) {
		if strings.Contains(blk.Type, "PRIVATE KEY") {
			return nil, errors.New(setting + ": holds a private key; keep only the CA certificate(s)")
		}
		if blk.Type != "CERTIFICATE" {
			return nil, bad
		}
	}
	cl := trusting(b)
	if cl == nil {
		return nil, bad
	}
	return cl, nil
}

// trusting is gitHTTP with the system roots plus the certificates in pemText; nil if there is none.
func trusting(pemText []byte) *http.Client {
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(pemText) {
		return nil
	}
	t := gitTransport.Clone()
	t.TLSClientConfig = &tls.Config{RootCAs: roots}
	t.IdleConnTimeout = time.Second // a saved connection gets a new client for each use, and git-api-proxy has 32 places
	return &http.Client{Timeout: gitHTTP.Timeout, CheckRedirect: gitHTTP.CheckRedirect, Transport: t}
}

// caConfig points git at the system roots plus the CA file (cloneScript's /tmp/ca.pem) for h's origin (h.Web) only.
func caConfig(h *GitHost) string { return "http." + h.Web + ".sslCAInfo=/tmp/ca.pem" }

// hostPort is host:port with https's default, so github.com:443 is github.com.
func hostPort(h string) string {
	if !strings.Contains(h, ":") {
		return h + ":443"
	}
	return h
}

// NewGitHosts returns the providers from BERITE_GITLAB_URL ("" = https://gitlab.com) and BERITE_GITEA_URL ("" = no
// Gitea, and then BERITE_GITEA_TOKEN must be empty too; the webhook's secret stays when the address is saved as a
// connection): https, a host, nothing else.
func NewGitHosts(getenv func(string) string) (gh, gl, gt GitHost, err error) {
	gh = GitHost{Name: "github", Host: "github.com", Web: "https://github.com", API: "https://api.github.com"}
	if gl, err = forgeHost("gitlab", "BERITE_GITLAB_URL", cmp.Or(getenv("BERITE_GITLAB_URL"), "https://gitlab.com"), "/api/v4"); err != nil {
		return
	}
	gl.custom = getenv("BERITE_GITLAB_URL") != ""
	if getenv("BERITE_GITEA_URL") == "" {
		if getenv("BERITE_GITEA_TOKEN") != "" {
			err = errors.New("BERITE_GITEA_TOKEN needs BERITE_GITEA_URL: set it, or leave both empty")
		}
		return gh, gl, GitHost{Name: "gitea"}, err
	}
	// api.github.com would get the Gitea token too
	if gt, err = forgeHost("gitea", "BERITE_GITEA_URL", getenv("BERITE_GITEA_URL"), "/api/v1"); err == nil &&
		slices.Contains([]string{hostPort(gl.Host), hostPort(gh.Host), "api.github.com:443"}, hostPort(gt.Host)) {
		err = errors.New("BERITE_GITEA_URL: want a host other than github.com and BERITE_GITLAB_URL's")
	}
	gt.custom = true
	return
}

// forgeHostRe is git-proxy's host rule: letters, digits, '.' and '-', no '.' at either end.
var forgeHostRe = regexp.MustCompile(`^[A-Za-z0-9-]([A-Za-z0-9.-]*[A-Za-z0-9-])?$`)

// forgeHost is a self-hosted provider at raw: https://<host>[:port], no path, credentials, query or fragment. It
// refuses whatever git-proxy refuses (same host rule, a port 1–65535), so api and worker never start with a value
// the proxy can't allow.
func forgeHost(name, setting, raw, api string) (GitHost, error) {
	u, err := url.Parse(raw)
	host, port, hasPort := "", "", false
	if err == nil {
		host, port, hasPort = strings.Cut(u.Host, ":")
	}
	p, perr := strconv.Atoi(port)
	if err != nil || !strings.HasPrefix(raw, "https://") || u.User != nil || u.Path != "" && u.Path != "/" || strings.ContainsAny(raw, "?#") ||
		!forgeHostRe.MatchString(host) || hasPort && (perr != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port) {
		return GitHost{}, errors.New(setting + ": want https://<host>[:port] (no path, no credentials)")
	}
	base := "https://" + strings.ToLower(u.Host)
	return GitHost{Name: name, Host: strings.ToLower(u.Host), Web: base, API: base + api}, nil
}

// repoSeg is one owner/group/repo path segment as GitHub and GitLab allow them (no leading '.' or '-').
var repoSeg = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)

// parseRepo checks a repo URL: https, on one of hosts, compared whole (GitHub, Gitea: exactly owner/repo, GitLab:
// group[/subgroup…]/project), no credentials, query, fragment or escapes. It returns the host and the
// canonical URL (the host as in hosts, no trailing / or .git).
func parseRepo(hosts []GitHost, raw string) (*GitHost, string, error) {
	var forms, names []string
	for _, h := range hosts {
		form, name := "https://"+h.Host+"/<owner>/<repo>", h.Host
		if h.Name == "gitlab" {
			form = "https://" + h.Host + "/<group>/<project>"
		}
		if h.conn == nil && h.Name != "github" {
			name += " (BERITE_" + strings.ToUpper(h.Name) + "_URL)"
		}
		forms, names = append(forms, form), append(names, name)
	}
	bad := errors.New("url must be " + strings.Join(forms, " or ") + ", without credentials, query or fragment")
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || strings.ContainsAny(raw, "#?@\\ \t\r\n") {
		return nil, "", bad
	}
	var h *GitHost
	for i := range hosts {
		if strings.EqualFold(u.Host, hosts[i].Host) {
			h = &hosts[i]
			break
		}
	}
	if h == nil && len(hosts) == 0 {
		return nil, "", errors.New("no Git server is connected")
	} else if h == nil {
		return nil, "", errors.New("host must be " + strings.Join(names, " or "))
	}
	p := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), "/"), ".git")
	segs := strings.Split(p, "/")
	if len(segs) < 2 || len(segs) > 20 || h.Name != "gitlab" && len(segs) != 2 || h.Name == "gitlab" && gitlabReserved[strings.ToLower(segs[0])] {
		return nil, "", bad
	}
	for _, seg := range segs {
		if !repoSeg.MatchString(seg) || strings.HasSuffix(seg, ".git") || strings.HasSuffix(seg, ".atom") {
			return nil, "", bad
		}
	}
	return h, "https://" + h.Host + "/" + p, nil
}

// fullName is the repo's path on its host: owner/repo, group/subgroup/project.
func fullName(repoURL string) string {
	_, p, _ := strings.Cut(strings.TrimPrefix(repoURL, "https://"), "/")
	return p
}

// gitlabReserved are GitLab top-level routes, never a group (the common ones from GitLab's path_regex.rb).
var gitlabReserved = map[string]bool{"admin": true, "api": true, "assets": true, "dashboard": true, "explore": true, "groups": true,
	"help": true, "ide": true, "import": true, "jwt": true, "login": true, "oauth": true, "profile": true, "projects": true, "public": true,
	"s": true, "search": true, "snippets": true, "uploads": true, "users": true, "v2": true}

var (
	refRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}$`)
	shaRe = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	// git fetches a commit only by its full sha; resolving a short one would need the repo's whole history.
	shortSHARe = regexp.MustCompile(`^[0-9a-f]{7,39}$`)
)

// validRef accepts what `git fetch <url> <ref>` should get: a branch or tag name, a full commit sha, HEAD. No
// leading '-' (an option), ':' or '+' (a refspec), "..", "//", or a trailing "/", "." or ".lock".
func validRef(ref string) bool {
	return refRe.MatchString(ref) && !strings.Contains(ref, "..") && !strings.Contains(ref, "//") &&
		!strings.HasSuffix(ref, "/") && !strings.HasSuffix(ref, ".") && !strings.HasSuffix(ref, ".lock")
}

type repoRow struct {
	ID         int64     `json:"id"`
	Provider   string    `json:"provider"`   // github | gitlab
	URL        string    `json:"url"`        // canonical https://host/owner/repo
	FullName   string    `json:"full_name"`  // owner/repo (GitLab: group/…/project)
	Connection *int64    `json:"connection"` // its connection, which may be deleted; null = the server in .env
	CreatedAt  time.Time `json:"created_at"`
}

const repoCols = `id, provider, url, connection_id, created_at`

func scanRepo(row pgx.Row) (x repoRow, err error) {
	err = row.Scan(&x.ID, &x.Provider, &x.URL, &x.Connection, &x.CreatedAt)
	x.FullName = fullName(x.URL)
	return x, err
}

// CreateRepo handles POST /v1/repos {"url": "https://github.com/o/r", "connection": 4}: 201 + the repo, 200 + the existing
// one when the URL is registered already (idempotent), 400 for a URL parseRepo refuses. connection is for a server with
// several logins; without it the first of gitHosts counts. One that is registered moves to the connection given here, or
// to the first one if its own is gone: its address, and so its findings, stay.
func (s *Service) CreateRepo(w http.ResponseWriter, r *http.Request) {
	if !web.IsJSON(r) { // same CORS reason as Create
		web.JSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
		return
	}
	var in struct {
		URL        string
		Connection *int64
	}
	if err := web.DecodeJSON(w, r, &in, 4<<10); err != nil {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": web.BadJSON(err)})
		return
	}
	hosts, err := s.gitHosts(r.Context())
	if err != nil {
		slog.Error("create repo", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	h, canon, err := parseAnyPort(hosts, in.URL)
	if in.Connection != nil && err == nil {
		if own := only(hosts, in.Connection); len(own) == 0 {
			err = errors.New("unknown connection")
		} else if h, canon, err = parseAnyPort(own, in.URL); err != nil {
			err = fmt.Errorf("connection %d has another address", *in.Connection)
		}
	}
	if err != nil {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var conn *int64
	if h.conn != nil {
		conn = &h.conn.ID
	}
	var row repoRow
	created := false
	err = auth.Change(r.Context(), s.Pool, func(tx pgx.Tx) (l auth.Line, err error) {
		names := spellings(h, canon)
		row, err = scanRepo(tx.QueryRow(r.Context(), `INSERT INTO repo (provider, url, connection_id) SELECT $1, $2, $3
			WHERE NOT EXISTS (SELECT 1 FROM repo WHERE lower(url) = ANY($4)) ON CONFLICT (lower(url)) DO NOTHING RETURNING `+repoCols, h.Name, canon, conn, names))
		if created = err == nil; created || !errors.Is(err, pgx.ErrNoRows) {
			return auth.Line{Action: "repo.add", Thing: row.URL, Detail: map[string]any{"repo": row.ID}}, err
		}
		row, err = scanRepo(tx.QueryRow(r.Context(), `SELECT `+repoCols+` FROM repo WHERE lower(url) = ANY($1)`, names))
		if err != nil || h.is(row.Connection) || h.Name != row.Provider {
			return l, err
		}
		if _, err := hostOfRepo(hosts, row.Provider, row.URL, row.Connection); err == nil && in.Connection == nil {
			return l, nil // it has its own, and nobody asked for another one
		}
		row.Connection = conn
		_, err = tx.Exec(r.Context(), `UPDATE repo SET connection_id = $2 WHERE id = $1`, row.ID, conn)
		return auth.Line{Action: "repo.change", Thing: row.URL, Detail: map[string]any{"repo": row.ID, "connection": conn}}, err
	})
	if err != nil {
		slog.Error("create repo", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		w.Header().Set("Location", "/v1/repos/"+strconv.FormatInt(row.ID, 10))
	}
	web.JSON(w, status, row)
}

// ListRepos handles GET /v1/repos: {"repos": [...], "providers": [...], "worker": "…"}, newest first. providers are the
// Git servers a repository may be on, a saved connection's with its number (connection, null = from .env). Each says
// whether the worker has a token (token_set), since when the settings in .env count (since: its last start, the only time
// it reads them, chat's and the clouds' too), both null = no worker reported yet, what the last check of the token since
// then found (checked_at, check_error: checkToken), and whether a webhook of it gets in (webhook). worker is
// workerState's. shortcut: no pagination; a PoC registers a handful of repos.
func (s *Service) ListRepos(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Pool.Query(r.Context(), `SELECT `+repoCols+` FROM repo ORDER BY id DESC`)
	if err != nil {
		slog.Error("list repos", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	repos, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (repoRow, error) { return scanRepo(row) })
	type provider struct {
		Name       string     `json:"name"`
		Host       string     `json:"host"`
		TokenSet   *bool      `json:"token_set"`
		Webhook    bool       `json:"webhook"`
		Since      *time.Time `json:"since"`
		CheckedAt  *time.Time `json:"checked_at"`
		CheckError *string    `json:"check_error"`
		Connection *int64     `json:"connection"`
		Title      *string    `json:"title"`    // the connection's name
		SavedAt    *time.Time `json:"saved_at"` // its login; null = none was ever saved, or it is .env's
	}
	var hosts []GitHost
	if err == nil {
		hosts, err = s.gitHosts(r.Context())
	}
	secrets := map[string]string{"env:github": s.GitHubSecret, "env:gitlab": s.GitLabSecret, "env:gitea": s.GiteaSecret}
	hooked := map[int64]bool{} // the connections with a webhook address of their own, and those an old one speaks for
	if err == nil {
		var id int64
		var from string
		rows, _ := s.Pool.Query(r.Context(), `SELECT connection_id, '' FROM connection_hook
			UNION ALL SELECT e.connection_id, e.name FROM env_takeover e JOIN connection c ON c.id = e.connection_id WHERE c.settings->>'address' = e.address`)
		_, err = pgx.ForEachRow(rows, []any{&id, &from}, func() error { hooked[id] = hooked[id] || from == "" || secrets[from] != ""; return nil })
	}
	ps := []provider{}
	for _, h := range hosts {
		p := provider{Name: h.Name, Host: h.Host, Webhook: secrets["env:"+h.Name] != ""}
		if err == nil {
			err = s.Pool.QueryRow(r.Context(), `SELECT token_set, updated_at, checked_at, check_error FROM git_provider WHERE name = $1`, h.Name).
				Scan(&p.TokenSet, &p.Since, &p.CheckedAt, &p.CheckError)
			if errors.Is(err, pgx.ErrNoRows) {
				err = nil
			}
		}
		if c := h.conn; c != nil {
			p.Connection, p.Title, p.SavedAt, p.Webhook, p.CheckedAt, p.CheckError = &c.ID, &c.Name, c.SavedAt, hooked[c.ID], c.CheckedAt, nil
			if p.TokenSet != nil {
				p.TokenSet = &c.LoginSet
			}
			if c.State != "" && c.State != "works" {
				p.CheckError = &c.State
			}
		}
		ps = append(ps, p)
	}
	worker := ""
	if err == nil {
		worker, err = s.workerState(r.Context())
	}
	if err != nil {
		slog.Error("list repos", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if repos == nil {
		repos = []repoRow{}
	}
	web.JSON(w, http.StatusOK, map[string]any{"repos": repos, "providers": ps, "worker": worker})
}

// workerGrace is how long a worker may take to start, and how old its last sign of life may be.
const workerGrace = 2 * time.Minute

// workerState says whether a worker runs with today's settings: running; starting, while this api has just started and no
// worker has reported since (a sign of life may still be the old one's, on its way out); or stopped, for one that can't
// start or died. After workerGrace a sign of life is enough: then the api restarted alone. The database's clock only.
func (s *Service) workerState(ctx context.Context) (string, error) {
	up := time.Since(s.Started)
	var reported, seen *bool
	if err := s.Pool.QueryRow(ctx, `SELECT max(updated_at) > now() - make_interval(secs => $1), max(seen_at) > now() - make_interval(secs => $2) FROM git_provider`,
		up.Seconds(), workerGrace.Seconds()).Scan(&reported, &seen); err != nil {
		return "", err
	}
	switch {
	case up < workerGrace && (reported == nil || !*reported):
		return "starting", nil
	case seen != nil && *seen:
		return "running", nil
	}
	return "stopped", nil
}

// workerBeat is how often a worker writes its sign of life; well under workerGrace.
var workerBeat = 30 * time.Second

// RunBeat writes the worker's sign of life for workerState until ctx ends, and the vulnerability data's date, which each
// dbupdate changes. since (updated_at) stays the start.
func (s *Service) RunBeat(ctx context.Context) {
	t := time.NewTicker(workerBeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Pool.Exec(ctx, `UPDATE git_provider SET seen_at = now()`); err != nil && ctx.Err() == nil {
				slog.Error("worker's sign of life not stored", "err", err)
			}
			if err := s.ReportVulnDB(ctx); err != nil && ctx.Err() == nil {
				slog.Error("vulnerability data's date not stored", "err", err)
			}
		}
	}
}

// DeleteRepo handles DELETE /v1/repos/{id}: 204, 404 if unknown. Its scans and findings stay (the asset is the URL);
// a queued scan of it fails with repo_deleted.
func (s *Service) DeleteRepo(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	err = auth.Change(r.Context(), s.Pool, func(tx pgx.Tx) (auth.Line, error) {
		var url string
		err := tx.QueryRow(r.Context(), `DELETE FROM repo WHERE id = $1 RETURNING url`, id).Scan(&url)
		return auth.Line{Action: "repo.delete", Thing: url, Detail: map[string]any{"repo": id}}, err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err != nil {
		slog.Error("delete repo", "id", id, "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ReportProviders records whether this worker uses a token from .env for each provider, for GET /v1/repos (the api never
// sees them). It writes every provider's row and runs at the worker's start only: updated_at is the start GET /v1/repos
// gives as since, and what an earlier start's check found says nothing about this one's token.
func (s *Service) ReportProviders(ctx context.Context) error {
	used, err := connect.EnvUsed(ctx, s.Pool)
	if err != nil {
		return err
	}
	for _, h := range []GitHost{s.GitHub, s.GitLab, s.Gitea} {
		if _, err := s.Pool.Exec(ctx, `INSERT INTO git_provider (name, token_set, seen_at) VALUES ($1, $2, now())
			ON CONFLICT (name) DO UPDATE SET token_set = EXCLUDED.token_set, updated_at = now(), seen_at = now(), checked_at = NULL, check_error = NULL`,
			h.Name, used[h.Name] && h.Token != ""); err != nil {
			return err
		}
	}
	return nil
}

// gitCheckTimeout bounds one token check, so a server that never answers ends as unreachable. gitCheckAgain is when the
// start asks once more after no clear answer: the proxy may start later than the worker.
var gitCheckTimeout, gitCheckAgain = 10 * time.Second, time.Minute

// gitChecking holds the logins whose check is under way: a provider's in .env, or a connection's number.
var gitChecking sync.Map

// CheckTokens starts a check of each token in .env and returns at once: the worker's start waits for no git server. What
// was found about a saved login stays in the database.
func (s *Service) CheckTokens(ctx context.Context) {
	used, err := connect.EnvUsed(ctx, s.Pool)
	if err != nil {
		slog.Error("git tokens not checked", "err", err)
	}
	for _, h := range s.envHosts(used) {
		go func() {
			// Without BERITE_GITLAB_URL the host is gitlab.com. A token for one's own GitLab must not go there because that
			// line was forgotten, so the start asks only once a repository there is registered.
			if h.Name == "gitlab" && !h.custom {
				var used bool
				if err := s.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM repo WHERE starts_with(url, $1))`, h.Web+"/").Scan(&used); err != nil || !used {
					return
				}
			}
			if s.checkToken(ctx, h) != "unreachable" {
				return
			}
			select {
			case <-ctx.Done():
			case <-time.After(gitCheckAgain):
				s.checkToken(ctx, h)
			}
		}()
	}
}

// checkToken asks h whether it knows its token (none: no request), and stores the time and returns a class: "" = it does,
// refused, unreachable = no clear answer (a timeout, a rate limit, a redirect, a page that isn't the API), or for a saved
// login untrusted = the certificate isn't (.env: unreachable, connection_state has a word for it). It doesn't
// prove that the token may read every repository. The server's answer goes nowhere, not even to the log: Forgejo's
// repeats the token. GitHub's /rate_limit needs no permission; GitLab and Gitea answer a token that may only clone with
// a 403 that names the scope it lacks, and a blocked user's, which can't clone either, with one that doesn't.
func (s *Service) checkToken(ctx context.Context, h GitHost) (class string) {
	if h.Token == "" {
		return ""
	}
	// many scans can end at once: one check is enough, and git-api-proxy has 32 places for all its users
	id := any(h.Name)
	if h.conn != nil {
		id = h.conn.ID
	}
	if _, busy := gitChecking.LoadOrStore(id, true); busy {
		return ""
	}
	defer gitChecking.Delete(id)
	_, perr := s.apiHosts(ctx) // opens git-api-proxy
	cctx, cancel := context.WithTimeout(ctx, gitCheckTimeout)
	defer cancel()
	path := map[string]string{"github": "/rate_limit", "gitlab": "/personal_access_tokens/self", "gitea": "/user"}[h.Name]
	// what only the API answers to a token it knows: a sign-in or maintenance page in front of it is a 200 too, also as JSON
	var own struct {
		Resources json.RawMessage // GitHub
		Active    bool            // GitLab
		Login     string          // Gitea, Forgejo
	}
	err := perr
	if err == nil {
		err = s.gitAPI(cctx, &h, http.MethodGet, path, nil, &own)
	}
	if err == nil && own.Resources == nil && !own.Active && own.Login == "" {
		err = errors.New("not the API's answer")
	}
	if ctx.Err() != nil { // the worker stops
		return ""
	}
	if errors.Is(err, errRefused) {
		class = "refused"
	} else if h.conn != nil && errors.As(err, new(*tls.CertificateVerificationError)) {
		class = "untrusted"
	} else if err != nil && !errors.Is(err, errScope) {
		class = "unreachable"
	}
	if perr != nil {
		slog.Warn("git token not checked", "provider", h.Name, "err", perr)
	}
	if h.conn != nil {
		slog.Info("git token check", "connection", h.conn.ID, "provider", h.Name, "outcome", cmp.Or(class, "accepted"))
		if err := connect.SetState(ctx, s.Pool, h.conn.ID, h.conn.SavedAt, cmp.Or(class, "works")); err != nil {
			slog.Error("git token check not stored", "connection", h.conn.ID, "err", err)
		}
		return class
	}
	slog.Info("git token check", "provider", h.Name, "outcome", cmp.Or(class, "accepted"))
	if _, err := s.Pool.Exec(ctx, `UPDATE git_provider SET checked_at = now(), check_error = NULLIF($2, '') WHERE name = $1`, h.Name, class); err != nil {
		slog.Error("git token check not stored", "provider", h.Name, "err", err)
	}
	return class
}

// gitImage is the clone sandbox: git + a POSIX sh, non-root (BERITE_GIT_IMAGE overrides it; built from deploy/git).
const gitImage = "berite-git:2.56.1"

// cloneScript fetches one ref at depth 1 into /out and prints the commit sha, then the remote's HEAD (`ls-remote
// --symref`: the default branch name and sha; nothing if that fails). `git fetch <url> <ref>` stores no remote
// and takes a branch, tag, sha or HEAD alike; a short name prefers refs/tags/<name> over refs/heads/<name>, so with
// $7 = a branch-or-tag name it fetches refs/heads/$7 when the remote has that branch. Before checkout it sums the
// tree's blob sizes and counts its entries and exits 3 over $3 bytes or $4 files: a few KiB of pack can expand to
// GiBs or millions of empty files. Then .git goes, so /out holds exactly the commit's files and the worker never
// reads or copies git data.
// $5 (a PR/MR scan: its target branch, then the default branch, HEAD; any other scan: HEAD): for each, it fetches that branch's commit
// without blobs (--filter=blob:none: trees only, so a fork PR with unrelated history does not pull a whole second
// tree; a name as refs/heads/<name> only, so a tag can't stand in) and prints a section: baseMarker, the commit, its
// regular files as treeFiles samples them (a count, then one path per line, git-quoted; the over-broad share's tree),
// the mode of its root .beriteignore ("" = none) and, for a regular file only (not a symlink), its size and first $6
// bytes (the one blob git then fetches lazily). shortcut: the blob
// itself is not size-checked before that fetch; it comes from the target branch, which the PR author cannot write.
// Then its VEX files: the count of `<mode> <path>` lines for .openvex.json, .vex and (≤ maxVEXFiles+1) .json files and
// folders right inside .vex/, and after each line its size and first maxVEXFile+1 bytes, or "-" for a folder, a
// symlink, a name git quotes, or once the section has sent over maxVEXTree bytes.
// $1 = clone URL, $2 = ref, $3 = max bytes, $4 = max files, $5 = branches or "", $6 = max .beriteignore bytes + 1,
// $7 = $2 if it may name a branch, else "", $8 non-empty: a branch that cannot be fetched ends the sections instead
// of failing the clone (a branch scan only compares its own file with the default branch's).
// With BERITE_GIT_CA_FILE it first writes /tmp/ca.pem = the image's CA bundle + that file: git's sslCAInfo for the
// host (caConfig) replaces the default store, and a host with a public certificate must keep working.
var cloneScript = `set -e
[ ! -f /run/berite/ca.pem ] || cat /etc/ssl/certs/ca-certificates.crt /run/berite/ca.pem >/tmp/ca.pem
cd /out
git init -q --template= .
r="$2"
if [ -n "$7" ]; then
  git ls-remote -- "$1" "refs/heads/$7" >/tmp/heads
  if awk -v r="refs/heads/$7" '$2 == r {f = 1} END {exit !f}' /tmp/heads; then r="refs/heads/$7"; fi
fi
git fetch -q --depth 1 --no-tags -- "$1" "$r"
git ls-tree -r --format='%(objectsize)' FETCH_HEAD >/tmp/sizes
awk -v m="$3" -v n="$4" '{s += $1} END {exit (s > m+0 || NR > n+0) ? 3 : 0}' /tmp/sizes
git checkout -q --detach FETCH_HEAD
git rev-parse HEAD
git ls-remote --symref -- "$1" HEAD || true
for b in $5; do
  case "$b" in HEAD) ;; *) b="refs/heads/$b" ;; esac
  git fetch -q --depth 1 --filter=blob:none --no-tags -- "$1" "$b" || { [ -n "$8" ] && break; exit 1; }
  echo '` + baseMarker + `'
  git rev-parse FETCH_HEAD
  git -c core.quotePath=false ls-tree -r --format='%(objectmode) %(path)' FETCH_HEAD >/tmp/tree
  awk -v max=` + strconv.Itoa(maxShareFiles) + ` -v plen=` + strconv.Itoa(maxSharePath) + ` '$1 ~ /^100/ {p = substr($0, 8); if (length(p) <= plen && p !~ /(^|\/)node_modules\//) a[n++] = p}
    END {k = n < max ? n : max; print k; for (i = 0; i < k; i++) print a[int(i * n / k)]}' /tmp/tree
  m=$(git ls-tree --format='%(objectmode)' FETCH_HEAD -- .beriteignore)
  echo "$m"
  : >/tmp/ign
  case "$m" in 100644|100755) git cat-file blob FETCH_HEAD:.beriteignore | head -c "$6" >/tmp/ign ;; esac
  wc -c </tmp/ign
  cat /tmp/ign
  git -c core.quotePath=false ls-tree --format='%(objectmode) %(path)' FETCH_HEAD -- ` + vexFileName + ` ` + vexDirName + ` >/tmp/vex
  if grep -qx '040000 ` + vexDirName + `' /tmp/vex; then
    git -c core.quotePath=false ls-tree --format='%(objectmode) %(path)' FETCH_HEAD -- ` + vexDirName + `/ | awk '$1 == "040000" || /\.json$/' | head -n ` + strconv.Itoa(maxVEXFiles+1) + ` >>/tmp/vex
  fi
  wc -l </tmp/vex
  t=0
  while IFS= read -r l; do
    printf '%s\n' "$l"
    n=-
    case "$l" in
    *[!A-Za-z0-9._/\ -]*) ;;
    "100644 "*|"100755 "*)
      if [ "$t" -le ` + strconv.Itoa(maxVEXTree) + ` ]; then
        git cat-file blob "FETCH_HEAD:${l#* }" | head -c ` + strconv.Itoa(maxVEXFile+1) + ` >/tmp/v
        n=$(wc -c </tmp/v)
        t=$((t + n))
      fi ;;
    esac
    printf '%s\n' $n
    [ "$n" = - ] || cat /tmp/v
  done </tmp/vex
done
rm -rf .git`

const baseMarker = "--- base .beriteignore"

// vexName is a VEX file name cloneScript reads (its case pattern); others, and any name git quotes, are a gap.
var vexName = regexp.MustCompile(`^[A-Za-z0-9._/ -]+$`)

// baseTree is one cloneScript section: a branch's commit, its sampled files, its root .beriteignore and VEX files.
type baseTree struct {
	commit, mode, data string
	files              []string
	vex                []vexFile
}

// parseBases reads cloneScript's sections (out starts at the first baseMarker line); an error if one is cut short.
func parseBases(out string) ([]baseTree, error) {
	var bases []baseTree
	bad := errors.New("git printed a malformed base .beriteignore section")
	line := func() (string, bool) {
		l, rest, ok := strings.Cut(out, "\n")
		out = rest
		return l, ok
	}
	for out != "" {
		var b baseTree
		marker, _ := line()
		commit, _ := line()
		count, _ := line()
		n, err := strconv.Atoi(count)
		if marker != baseMarker || !shaRe.MatchString(commit) || err != nil || n < 0 || n > maxShareFiles {
			return nil, bad
		}
		b.commit = commit
		for range n {
			p, ok := line()
			if !ok {
				return nil, bad
			}
			if u, err := strconv.Unquote(p); err == nil && strings.HasPrefix(p, `"`) { // git's C quoting: \t, \", \ooo
				p = u
			}
			b.files = append(b.files, p)
		}
		b.mode, _ = line()
		size, ok := line()
		n, err = strconv.Atoi(strings.TrimSpace(size)) // wc may pad
		if !ok || err != nil || n < 0 || n > len(out) {
			return nil, bad
		}
		b.data, out = out[:n], out[n:]
		count, _ = line()
		n, err = strconv.Atoi(strings.TrimSpace(count))
		if err != nil || n < 0 || n > maxVEXFiles+3 { // .openvex.json, .vex, its entries
			return nil, bad
		}
		for range n {
			l, _ := line()
			size, ok := line()
			mode, p, _ := strings.Cut(l, " ")
			f := vexFile{name: p}
			switch k, err := strconv.Atoi(strings.TrimSpace(size)); {
			case !ok || size != "-" && (err != nil || k < 0 || k > len(out)):
				return nil, bad
			case mode == "040000" && p == vexDirName: // the folder itself
				continue
			case p == vexDirName:
				f.err = errors.New("not a folder")
			case mode == "040000":
				f.err = errors.New("a folder: only files right inside .vex/ are read")
			case mode != "100644" && mode != "100755":
				f.err = fmt.Errorf("not a regular file (git mode %s)", mode)
			case size == "-" && !vexName.MatchString(p):
				f.err = errVEXName
			case size == "-":
				f.err = fmt.Errorf("not read: the branch's VEX files are over %d MiB together", maxVEXTree>>20)
			default:
				f.data = out[:k]
			}
			if size != "-" {
				k, _ := strconv.Atoi(strings.TrimSpace(size))
				out = out[k:]
			}
			b.vex = append(b.vex, f)
		}
		bases = append(bases, b)
	}
	return bases, nil
}

// cloneConfig is the clone's fixed git config (plus protocol.<scheme>.allow, a credential helper, a proxy). No auto
// maintenance: `git fetch` would start a detached `git maintenance run --auto` that writes into .git while
// `rm -rf .git` walks it ("rm: can't remove").
var cloneConfig = []string{"protocol.allow=never", "http.followRedirects=false",
	"core.hooksPath=/dev/null", "core.symlinks=false", "transfer.fsckObjects=true", "submodule.recurse=false",
	"http.lowSpeedLimit=1000", "http.lowSpeedTime=60", "maintenance.auto=false", "gc.auto=0"}

// credHelper is the clone's credential helper: it prints the token file (cat), and only for h's origin (h.Web, the
// clone URL's scheme://host[:port]), so git never offers the token to another host a redirect names.
func credHelper(h *GitHost) string {
	user := map[string]string{"github": "x-access-token", "gitlab": "oauth2", "gitea": "oauth2"}[h.Name] // Gitea takes any name with a token
	return `credential.` + h.Web + `.helper=!f() { test "$1" = get || return 0; echo username=` + user + `; printf password=; cat /run/berite/token; echo; }; f`
}

// cloneTimeout bounds one clone; http.lowSpeedLimit/Time end a trickling remote sooner.
// shortcut: fixed 5 min (~2 GiB at 7 MB/s); make it a setting if a real repo needs longer.
const cloneTimeout = 5 * time.Minute

// cloneFinal matches git errors a retry cannot fix: the remote's answer (refused auth, a missing ref, a redirect or
// 4xx but 408 and 429, which are temporary: a timeout and a rate limit), an ERR packet, or objects fsck refused.
var cloneFinal = regexp.MustCompile(`remote error|fsck|Authentication failed|could not read Username|couldn't find remote ref|not our ref|` +
	`[Rr]epository not found|(returned error:|HTTP) (3[0-9][0-9]|4(0[0-79]|1[0-9]|2[0-8]|[3-9][0-9]))`)

// certBad matches git's (curl's) certificate verification errors: "SSL certificate problem: …" or, newer, "SSL
// certificate OpenSSL verify result: …".
var certBad = regexp.MustCompile(`SSL certificate (problem|OpenSSL verify result)|server certificate verification failed`)

// hide replaces tok in s: a hostile remote can echo the token back, and redact misses short ones.
func hide(s, tok string) string {
	if tok == "" {
		return s
	}
	return strings.ReplaceAll(s, tok, "[redacted]")
}

// runRepo clones repo repoID at ref and scans the clone on asset (the repo URL, scan.path). Only a scan of the default
// branch uses the repo's own findings; a PR/MR scan stores them under asset#pr/<n>, a scan of any other ref under
// asset@<ref>, so no ref fixes or reopens another's findings. RunJob removes the clone. base: a PR/MR's target
// branch, whose .beriteignore applies ("" = the default branch's).
func (s *Service) runRepo(ctx context.Context, scanID int64, asset string, repoID *int64, ref string, pr *int, base string) error {
	var provider, repoURL string
	var conn *int64
	err := pgx.ErrNoRows
	if repoID != nil {
		err = s.Pool.QueryRow(ctx, `SELECT provider, url, connection_id FROM repo WHERE id = $1`, *repoID).Scan(&provider, &repoURL, &conn)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return &classErr{"repo_deleted", errors.New("the repo was deleted")}
	}
	if err != nil {
		return err
	}
	hosts, err := s.gitHosts(ctx)
	if err != nil {
		return err
	}
	// Re-check against the servers as they are now: one may be gone, or have another address, since the repo was registered.
	h, err := hostOfRepo(hosts, provider, repoURL, conn)
	if err != nil {
		return s.noServer(ctx, hosts, conn, fmt.Errorf("repo %s rejected by the worker: %w", repoURL, err))
	}
	if !validRef(ref) || base != "" && !validRef(base) {
		return &classErr{"repo_rejected", fmt.Errorf("repo %s: ref %q or target branch %q rejected by the worker", repoURL, ref, base)}
	}
	// the token may have expired since the worker's start; the scan doesn't wait for the answer
	defer func() { go s.checkToken(context.WithoutCancel(ctx), *h) }()
	var ignoreRefs []string // none: clone reads the default branch's file, which a branch scan's own must equal
	if pr != nil {
		// The stricter of the target branch's file and the default branch's, so no choice of target can make a
		// PR greener than the default branch's own rules (a retarget, one head in two PRs).
		ignoreRefs = []string{cmp.Or(base, "HEAD"), "HEAD"}
	}
	steps(ctx).start(cloneStep)
	dir, commit, isBase, ignore, err := s.clone(ctx, scanID, h, repoURL, ref, ignoreRefs...)
	if err != nil {
		return err
	}
	steps(ctx).end(cloneStep)
	if _, err := s.Pool.Exec(ctx, `UPDATE scan SET commit_sha = $2 WHERE id = $1`, scanID, commit); err != nil {
		return err
	}
	var def *ignoreSrc // nil: a PR/MR scan (ignore), or the default branch's own scan, whose file has no 50 % check
	if pr == nil {
		if !isBase {
			def = &ignore[0]
		}
		ignore = nil // a branch scan reads its own tree's file
	}
	suffix := ""
	switch {
	case pr != nil:
		suffix = "#pr/" + strconv.Itoa(*pr)
	case !isBase:
		suffix = "@" + ref
	}
	return s.run(ctx, scanID, asset, dir, false, suffix, ignore, def)
}

// clone fetches repoURL at ref into BERITE_CLONE_DIR/<scan id> in the git sandbox and returns that dir (the caller
// removes it, also on error), the commit sha and whether it is the default branch (ref HEAD or its name, or the
// commit is HEAD's); a tree over BERITE_REPO_MAX_BYTES or BERITE_REPO_MAX_FILES fails repo_too_large. The sandbox
// joins BERITE_GIT_NETWORK, which must be internal: it reaches the repo host only through BERITE_GIT_PROXY, open for
// this host and until clone returns (or, in tests, a git server on that network). The token is a
// 0400 file next to the clone dir, bind-mounted read-only and removed when git exits; git reads it through a
// credential helper (cat), so it is never in a URL, argv, env, log, .git/config or the DB. ignoreRefs (a PR/MR scan:
// branch names or HEAD, the default branch last): ignore holds each one's .beriteignore with its tree (baseIgnores).
// None (a scan of a branch or other ref): ignore holds only HEAD's, the default branch's file, or an error if HEAD
// could not be fetched, for its own file to be compared with.
func (s *Service) clone(ctx context.Context, scanID int64, h *GitHost, repoURL, ref string, ignoreRefs ...string) (dir, commit string, base bool, ignore []ignoreSrc, err error) {
	soft := "" // cloneScript's $8
	if len(ignoreRefs) == 0 {
		ignoreRefs, soft = []string{"HEAD"}, "1"
	}
	dir = filepath.Join(s.CloneDir, strconv.FormatInt(scanID, 10))
	if internal, err := s.sandbox().Internal(ctx, s.GitNetwork); err != nil || !internal {
		return dir, "", false, nil, &classErr{"git_network", fmt.Errorf("BERITE_GIT_NETWORK %q must exist and be internal (%v)", s.GitNetwork, err)}
	}
	tok := dir + ".token"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return dir, "", false, nil, err
	}
	// git runs as the worker's uid (so the worker can read and delete the clone), never root.
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid, gid = 65534, 65534
		os.Lchown(dir, uid, gid)
	}
	cloneURL, _ := url.JoinPath(h.Web, fullName(repoURL)+".git")
	cfg := append([]string{"protocol." + strings.SplitN(cloneURL, ":", 2)[0] + ".allow=always"}, cloneConfig...)
	mounts := []docker.Mount{{Type: "bind", Source: dir, Target: "/out"}, docker.Tmp}
	if h.Token != "" {
		if err := os.WriteFile(tok, []byte(h.Token), 0o400); err != nil {
			return dir, "", false, nil, err
		}
		defer os.Remove(tok)
		if os.Getuid() == 0 {
			os.Lchown(tok, uid, gid)
		}
		cfg = append(cfg, credHelper(h))
		mounts = append(mounts, docker.Mount{Type: "bind", Source: tok, Target: "/run/berite/token", ReadOnly: true})
	}
	ca := h.CA
	if h.ca != "" {
		ca = dir + ".ca.token" // the ending: RemoveTokens deletes what a worker that died left
		if err := os.WriteFile(ca, []byte(h.ca), 0o400); err != nil {
			return dir, "", false, nil, err
		}
		defer os.Remove(ca)
		if os.Getuid() == 0 {
			os.Lchown(ca, uid, gid)
		}
	}
	if ca != "" {
		cfg = append(cfg, caConfig(h))
		mounts = append(mounts, docker.Mount{Type: "bind", Source: ca, Target: "/run/berite/ca.pem", ReadOnly: true})
	}
	if s.GitProxy != "" {
		cfg = append(cfg, "http.proxy="+s.GitProxy)
	}
	// Config through GIT_CONFIG_* applies to every git command and is never written to .git/config.
	env := []string{"HOME=/tmp", "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_COUNT=" + strconv.Itoa(len(cfg))}
	for i, c := range cfg {
		k, v, _ := strings.Cut(c, "=")
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, k), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, v))
	}
	name := "" // a ref that may name a branch: refs/heads/<name> wins over a tag
	if ref != "HEAD" && !shaRe.MatchString(ref) && !strings.HasPrefix(ref, "refs/") {
		name = ref
	}
	var out []byte
	cctx, cancel := context.WithTimeout(ctx, cloneTimeout)
	defer cancel()
	closeProxy, err := s.openProxy(cctx, s.GitProxy, "host "+hostPort(h.Host))
	if err != nil {
		return dir, "", false, nil, err
	}
	defer closeProxy()
	exit, stderr, err := s.sandbox().Run(cctx, docker.Spec{Image: cmp.Or(s.Images["git"], gitImage),
		Cmd: []string{"sh", "-c", cloneScript, "sh", cloneURL, ref, strconv.FormatInt(s.RepoMaxBytes, 10), strconv.FormatInt(s.RepoMaxFiles, 10),
			strings.Join(ignoreRefs, " "), strconv.Itoa(maxIgnoreBytes + 1), name, soft},
		Env: env, User: fmt.Sprintf("%d:%d", uid, gid), Network: s.GitNetwork, Mounts: mounts, Hosts: hostOf(cmp.Or(s.GitProxy, cloneURL))}, func(r io.Reader) error {
		var err error
		// the head's lines, then per branch: its section's lines, ≤ maxShareFiles quoted paths, ≤ maxIgnoreBytes+1 bytes,
		// its VEX lines (a git path is ≤ 4096 bytes) and ≤ maxVEXTree plus one file's bytes
		out, err = io.ReadAll(io.LimitReader(r, int64(4096+len(ignoreRefs)*(256+maxShareFiles*(4*maxSharePath+3)+maxIgnoreBytes+1+
			(maxVEXFiles+3)*(4*4096+32)+maxVEXTree+maxVEXFile+1))))
		return err
	})
	msg := redact(hide(stderr, h.Token))
	switch {
	case err != nil && ctx.Err() == nil && cctx.Err() != nil:
		return dir, "", false, nil, &classErr{"clone_timeout", fmt.Errorf("%w: clone of %s @ %q took over %s", queue.ErrNoRetry, repoURL, ref, cloneTimeout)} // a retry repeats its disk load
	case err != nil:
		return dir, "", false, nil, &classErr{"clone_failed", err}
	case exit == 3:
		return dir, "", false, nil, &classErr{"repo_too_large", fmt.Errorf("%w: %s @ %q: tree over BERITE_REPO_MAX_BYTES (%d) or BERITE_REPO_MAX_FILES (%d)", queue.ErrNoRetry, repoURL, ref, s.RepoMaxBytes, s.RepoMaxFiles)}
	case exit != 0 && h.custom && certBad.MatchString(msg): // github.com, the default gitlab.com: no setting can help
		return dir, "", false, nil, &classErr{"git_cert", fmt.Errorf("%w: %s (git exited %d: %s)", queue.ErrNoRetry, h.certFix(), exit, msg)}
	case exit != 0 && cloneFinal.MatchString(msg):
		return dir, "", false, nil, &classErr{"clone_failed", fmt.Errorf("%w: git exited %d: %s", queue.ErrNoRetry, exit, msg)}
	case exit != 0:
		return dir, "", false, nil, &classErr{"clone_failed", fmt.Errorf("git exited %d: %s", exit, msg)}
	}
	head, sections, found := strings.Cut(string(out), "\n"+baseMarker+"\n")
	lines := strings.Split(strings.TrimSpace(head), "\n")
	if commit = lines[0]; !shaRe.MatchString(commit) {
		return dir, "", false, nil, &classErr{"clone_failed", fmt.Errorf("git printed %q, not a commit sha", hide(commit, h.Token))}
	}
	headSHA, base := remoteHead(lines[1:], ref, commit)
	switch {
	case !found && soft != "":
		ignore = []ignoreSrc{{err: errors.New("the default branch's .beriteignore could not be fetched")}}
	case !found: // set -e: a failed base fetch has failed the clone already
		return dir, "", false, nil, &classErr{"clone_failed", errors.New("git printed no base .beriteignore section")}
	default:
		bases, err := parseBases(baseMarker + "\n" + sections)
		if err != nil || len(bases) != len(ignoreRefs) {
			return dir, "", false, nil, &classErr{"clone_failed", fmt.Errorf("%d of %d base .beriteignore sections: %v", len(bases), len(ignoreRefs), err)}
		}
		ignore = baseIgnores(bases, ignoreRefs, headSHA)
	}
	return dir, commit, base, ignore, nil
}

// remoteHead reads cloneScript's `ls-remote --symref HEAD` lines: the default branch's sha, and whether ref at commit
// is the default branch. An unborn HEAD prints no lines, and then `git fetch <url> HEAD` may resolve a branch or tag
// named HEAD that anyone who can push may create, so nothing is the default branch.
func remoteHead(lines []string, ref, commit string) (sha string, base bool) {
	for _, l := range lines { // "ref: refs/heads/<default>\tHEAD", "<sha>\tHEAD"
		v, name, _ := strings.Cut(l, "\t")
		if b, ok := strings.CutPrefix(v, "ref: refs/heads/"); ok && name == "HEAD" {
			base = base || ref == b || ref == "refs/heads/"+b
		} else if name == "HEAD" && shaRe.MatchString(v) {
			sha, base = v, base || v == commit
		}
	}
	return sha, base
}

// baseIgnores turns cloneScript's sections for refs into .beriteignore sources: none on a branch = no data, not a
// regular file = an error; a branch at the same commit as the one before it is left out. When refs ends with HEAD,
// a file byte-identical to HEAD's (the default branch's, so HEAD's own too) is the owner's: no 50 % check. That
// section counts as the default branch's only when its commit is headSHA, the sha ls-remote printed for HEAD; else it
// is an error source, so nothing is trusted and a branch scan's own file gets the 50 % check.
func baseIgnores(bases []baseTree, refs []string, headSHA string) (ignore []ignoreSrc) {
	for i, b := range bases {
		if i > 0 && b.commit == bases[i-1].commit { // the target is the default branch: one file
			continue
		}
		src := ignoreSrc{files: b.files, vex: b.vex}
		switch b.mode {
		case "": // none on that branch: 0 patterns
			src.data = new("")
		case "100644", "100755":
			src.data = &b.data
		default: // 120000 a symlink, 040000 a folder, 160000 a submodule
			src.err = fmt.Errorf("not a regular file on %s (git mode %s)", refs[i], b.mode)
		}
		if i > 0 {
			src.label = ignoreName + " (default branch)"
		}
		ignore = append(ignore, src)
	}
	if n := len(ignore); n > 0 && refs[len(refs)-1] == "HEAD" {
		if bases[len(bases)-1].commit != headSHA { // unborn HEAD: the section is a pushed branch or tag named HEAD
			ignore[n-1] = ignoreSrc{err: errors.New("the default branch could not be read"), label: ignore[n-1].label}
			return ignore
		}
		def := ignore[n-1]
		for i := range ignore {
			if ignore[i].owners(def) {
				ignore[i].files = nil
			}
		}
	}
	return ignore
}
