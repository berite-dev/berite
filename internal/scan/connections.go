package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/berite-dev/berite/internal/connect"
	"github.com/berite-dev/berite/internal/queue"
)

// The Git servers a scan may use: saved connections, and .env for each kind that still works from there. Nothing is kept
// between two uses, so a login that is saved, changed or deleted in the browser counts at once.

// gitAPIPath is what follows the address of a self-hosted server; GitHub's API has a name of its own.
var gitAPIPath = map[string]string{"github": "", "gitlab": "/api/v4", "gitea": "/api/v1"}

// envHosts are the Git servers of .env, for the kinds in used.
func (s *Service) envHosts(used map[string]bool) (out []GitHost) {
	for _, h := range []GitHost{s.GitHub, s.GitLab, s.Gitea} {
		if h.Host != "" && used[h.Name] {
			out = append(out, h)
		}
	}
	return out
}

// gitHosts are the Git servers as of now. A new repository gets the first one with its address. In the worker, what it
// returns of a connection comes from inside its lock. In the api it has no login.
func (s *Service) gitHosts(ctx context.Context) ([]GitHost, error) {
	used, err := connect.EnvUsed(ctx, s.Pool)
	if err != nil {
		return nil, err
	}
	var all []connect.Saved
	if s.Worker {
		all, err = s.Keys.Load(ctx, s.Pool)
	} else {
		all, err = connect.Shown(ctx, s.Pool)
	}
	var saved, public []GitHost
	for _, c := range all {
		if _, git := gitAPIPath[c.Kind]; !git {
			continue
		} else if c.SavedAt != nil {
			saved = append(saved, savedHost(c))
		} else if !used[c.Kind] { // github.com and gitlab.com as Berite comes: a kind that .env sets has only those servers
			public = append(public, savedHost(c))
		}
	}
	return slices.Concat(saved, s.envHosts(used), public), err
}

func savedHost(c connect.Saved) GitHost {
	web, _ := c.Settings["address"].(string)
	token, _ := c.Login["token"].(string)
	ca, _ := c.Settings["ca"].(string) // GitHub has none
	h := GitHost{Name: c.Kind, Host: strings.TrimPrefix(web, "https://"), Web: web, API: web + gitAPIPath[c.Kind], Token: token, conn: &c, ca: ca}
	if c.Kind == "github" {
		h.API = "https://api.github.com"
	}
	h.custom = c.Kind != "github" && web != "https://gitlab.com"
	if ca != "" {
		h.client = trusting([]byte(ca)) // Check has read these certificates
	}
	return h
}

// is reports whether h is the connection conn; nil = the server in .env.
func (h *GitHost) is(conn *int64) bool {
	if h.conn == nil || conn == nil {
		return h.conn == nil && conn == nil
	}
	return h.conn.ID == *conn
}

// only is hosts without all but the connection conn, or the servers in .env.
func only(hosts []GitHost, conn *int64) []GitHost {
	return slices.DeleteFunc(slices.Clone(hosts), func(h GitHost) bool { return !h.is(conn) })
}

// hostOfRepo is the one of hosts that repoURL, a registered repository of this provider, belongs to: its connection conn,
// or without one the server in .env. Its address must be that server's all the same, compared whole.
func hostOfRepo(hosts []GitHost, provider, repoURL string, conn *int64) (*GitHost, error) {
	h, canon, err := parseAnyPort(only(hosts, conn), repoURL)
	if err == nil && (h.Name != provider || canon != repoURL && canon != strings.Replace(repoURL, ":443/", "/", 1)) {
		err = errors.New("another kind of server, or another spelling")
	}
	if err != nil {
		return nil, err
	}
	return h, nil
}

// parseAnyPort is parseRepo, also for an address with https's port :443: .env may give it, a saved address never has it.
func parseAnyPort(hosts []GitHost, raw string) (*GitHost, string, error) {
	h, canon, err := parseRepo(hosts, raw)
	if short := strings.Replace(raw, ":443/", "/", 1); err != nil && short != raw {
		return parseRepo(hosts, short)
	}
	return h, canon, err
}

// spellings are the addresses that canon, a repository on h, can be registered under, in lower case.
func spellings(h *GitHost, canon string) []string {
	return []string{strings.ToLower(canon), strings.ToLower("https://" + hostPort(h.Host) + strings.TrimPrefix(canon, h.Web))}
}

// noServer is the failure of a scan whose repository hostOfRepo finds no server for (why). Its class says what is missing.
func (s *Service) noServer(ctx context.Context, hosts []GitHost, conn *int64, why error) error {
	if conn == nil {
		return &classErr{"repo_rejected", why}
	}
	if len(only(hosts, conn)) > 0 {
		return &classErr{"connection_address", fmt.Errorf("%w: its connection %d has another address now: %w", queue.ErrNoRetry, *conn, why)}
	}
	var deleted bool
	if err := s.Pool.QueryRow(ctx, `SELECT deleted_at IS NOT NULL FROM connection WHERE id = $1`, *conn).Scan(&deleted); err != nil {
		return err
	}
	if deleted {
		return &classErr{"connection_deleted", fmt.Errorf("%w: its connection %d was deleted: save one with the same address", queue.ErrNoRetry, *conn)}
	}
	return &classErr{"connection_unusable", fmt.Errorf("%w: its connection %d was changed outside Berite, or its key is lost: save it again", queue.ErrNoRetry, *conn)}
}

// apiHost is the host and port of h's API.
func (h *GitHost) apiHost() string {
	u, err := url.Parse(h.API)
	if err != nil {
		return ""
	}
	return u.Host
}

// certFix is what helps when h's certificate isn't trusted.
func (h *GitHost) certFix() string {
	if h.conn != nil {
		return "the git host's certificate isn't trusted: add its CA certificate to the connection"
	}
	return untrustedCert
}

// EnvLogins are the .env lines of the Git servers, with their tokens and CA, for connect's TakeOver.
func (s *Service) EnvLogins(getenv func(string) string) ([]connect.Env, error) {
	var out []connect.Env
	for _, h := range []GitHost{s.GitHub, s.GitLab, s.Gitea} {
		name := "BERITE_" + strings.ToUpper(h.Name)
		e := connect.Env{Kind: h.Name, Lines: map[string]string{}, Settings: connect.Values{"address": h.Web}, Login: connect.Values{"token": h.Token}}
		for _, k := range []string{name + "_URL", name + "_TOKEN"} {
			if v := getenv(k); v != "" {
				e.Lines[k] = v
			}
		}
		if h.Name != "github" {
			e.Settings["ca"] = ""
		}
		if h.CA != "" {
			b, err := os.ReadFile(h.CA)
			if err != nil {
				return nil, err
			}
			e.Settings["ca"], e.Lines["BERITE_GIT_CA_FILE"] = string(b), string(b) // another file there is a change too
		}
		out = append(out, e)
	}
	return out, nil
}

// ReportEnv tells the log about the addresses that the server's owner or Berite itself chose: those in .env, github.com
// and gitlab.com. So the chat hears only of those that came through the browser.
func (s *Service) ReportEnv(ctx context.Context) error {
	lines := []string{"host github.com:443", "host api.github.com:443", "host gitlab.com:443"}
	add := func(hosts ...string) {
		for _, h := range hosts {
			if h != "" {
				lines = append(lines, "host "+hostPort(h))
			}
		}
	}
	for _, h := range []GitHost{s.GitHub, s.GitLab, s.Gitea} {
		add(h.Host, h.apiHost())
	}
	add(s.OpenProject.Host, s.Taiga.Host, s.Chat.Host)
	add(s.Registry.Hosts...)
	for _, name := range cloudNames {
		if c := s.Clouds[name]; c != nil && name == k8s {
			add(c.Hosts[0])
		} else if c != nil {
			lines = append(lines, "cloud "+name)
		}
	}
	return s.report(ctx, false, lines...)
}

// FollowConnections is the worker's look at the saved connections, at its start and every five minutes. Nobody else tells
// it about one that was put straight into the database.
func (s *Service) FollowConnections(ctx context.Context) {
	err := s.Keys.Relock(ctx, s.Pool)
	var hosts []GitHost
	if err == nil {
		hosts, err = s.gitHosts(ctx)
	}
	var lines []string
	for _, h := range hosts {
		lines = append(lines, "host "+hostPort(h.Host), "host "+hostPort(h.apiHost()))
	}
	if err == nil {
		err = s.report(ctx, true, lines...)
	}
	if err == nil {
		_, err = s.apiHosts(ctx)
	}
	if err != nil && ctx.Err() == nil {
		slog.Error("saved connections not followed, trying again", "err", err)
	}
	s.tellChat(ctx)
}

// RunConnectionTest is the queue handler for connect.TestJob. The answer is one of Berite's own words.
func (s *Service) RunConnectionTest(ctx context.Context, payload []byte) error {
	var p struct{ Connection int64 }
	if err := json.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("%w: %v", queue.ErrNoRetry, err)
	}
	hosts, err := s.gitHosts(ctx)
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if h.conn != nil && h.conn.ID == p.Connection {
			s.checkToken(ctx, h)
			return nil
		}
	}
	// deleted, or not what was locked, which Load has stored: say that it was looked at again
	_, err = s.Pool.Exec(ctx, `UPDATE connection_state SET checked_at = now() WHERE connection_id = $1 AND answer = 'changed'`, p.Connection)
	return err
}
