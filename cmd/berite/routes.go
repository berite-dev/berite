package main

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"time"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/connect"
	"github.com/berite-dev/berite/internal/scan"
	"github.com/berite-dev/berite/internal/web"
)

// Who may do what is in this file only: a line per route, MCP tool and chat command, with the least role it needs. The
// api doesn't start with a line that has none. Whether somebody may add something new is a question inside the handlers.

// toolRoles are the MCP tools'. A token that may only read gets the reading ones.
var toolRoles = map[string]auth.Role{
	"list_repos":         auth.Viewer,
	"list_scans":         auth.Viewer,
	"get_scan":           auth.Viewer,
	"list_findings":      auth.Viewer,
	"get_finding":        auth.Viewer,
	"get_fix_context":    auth.Viewer,
	"start_scan":         auth.Member,
	"cancel_scan":        auth.Member,
	"set_finding_status": auth.Member,
}

// chatRoles are the chat commands'. The chat has a Member's rights and its own lists of channels and users.
var chatRoles = map[string]auth.Role{
	"help":   auth.Viewer,
	"status": auth.Viewer,
	"scan":   auth.Member,
}

// site is what everybody gets without signing in: the app's files and what GET /v1/meta says.
type site struct {
	files http.Handler
	meta  map[string]any
}

// routes is the list. mcp is nil while BERITE_MCP is off.
func routes(svc *scan.Service, a *auth.Service, s site, mcp http.HandlerFunc) []auth.Route {
	conns := connect.Service{Auth: a, OldHooks: map[string]bool{"github": svc.GitHubSecret != "", "gitlab": svc.GitLabSecret != "", "gitea": svc.GiteaSecret != ""},
		Own: map[string]string{"BERITE_API_TOKEN": a.SharedToken, "BERITE_METRICS_TOKEN": a.MetricsToken, "BERITE_GITHUB_WEBHOOK_SECRET": svc.GitHubSecret, "BERITE_GITLAB_WEBHOOK_SECRET": svc.GitLabSecret,
			"BERITE_GITEA_WEBHOOK_SECRET": svc.GiteaSecret, "BERITE_CHAT_COMMAND_TOKEN": svc.Chat.CommandToken}}
	list := []auth.Route{
		{Pattern: "GET /", Role: auth.Open, AnyHost: true, Do: s.files.ServeHTTP},
		{Pattern: "GET /healthz", Role: auth.Open, AnyHost: true, Do: func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) }},
		{Pattern: "GET /readyz", Role: auth.Open, AnyHost: true, Do: func(w http.ResponseWriter, r *http.Request) {
			c, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if err := a.Pool.Ping(c); err != nil {
				http.Error(w, "db unreachable", http.StatusServiceUnavailable)
				return
			}
			w.Write([]byte("ok\n"))
		}},
		{Pattern: "GET /v1/meta", Role: auth.Open, AnyHost: true, Do: func(w http.ResponseWriter, r *http.Request) {
			m := maps.Clone(s.meta)
			m["accounts"] = a.HasAccounts(r.Context()) // false: the app shows how to make the first Admin
			web.JSON(w, http.StatusOK, m)
		}},

		{Pattern: "POST /v1/session", Role: auth.Open, Do: a.SignIn},
		{Pattern: "POST /v1/link", Role: auth.Open, Do: a.UseLink},
		{Pattern: "GET /v1/me", Role: auth.Viewer, Do: a.Me},
		{Pattern: "DELETE /v1/session", Role: auth.Viewer, BrowserOnly: true, Do: a.SignOut},
		{Pattern: "DELETE /v1/sessions", Role: auth.Viewer, BrowserOnly: true, Do: a.SignOutAll},
		{Pattern: "PUT /v1/me/password", Role: auth.Viewer, BrowserOnly: true, Do: a.SetPassword},
		{Pattern: "GET /v1/tokens", Role: auth.Viewer, BrowserOnly: true, Do: a.Tokens},
		{Pattern: "POST /v1/tokens", Role: auth.Viewer, BrowserOnly: true, Do: a.NewToken},
		{Pattern: "DELETE /v1/tokens/{id}", Role: auth.Viewer, BrowserOnly: true, Do: a.DeleteToken},
		{Pattern: "GET /v1/accounts", Role: auth.Admin, BrowserOnly: true, Do: a.Accounts},
		{Pattern: "POST /v1/accounts", Role: auth.Admin, BrowserOnly: true, Do: a.NewAccount},
		{Pattern: "PATCH /v1/accounts/{id}", Role: auth.Admin, BrowserOnly: true, Do: a.ChangeAccount},
		{Pattern: "POST /v1/accounts/{id}/link", Role: auth.Admin, BrowserOnly: true, Do: a.NewLink},
		{Pattern: "PUT /v1/shared-token", Role: auth.Admin, BrowserOnly: true, Do: a.SetSharedToken},
		{Pattern: "GET /v1/audit", Role: auth.Admin, BrowserOnly: true, Do: a.Audit},

		// a new address or login needs the Admin's password again
		{Pattern: "GET /v1/connections", Role: auth.Admin, BrowserOnly: true, Do: conns.List},
		{Pattern: "POST /v1/connections", Role: auth.Admin, BrowserOnly: true, Do: conns.Add},
		{Pattern: "PUT /v1/connections/{id}", Role: auth.Admin, BrowserOnly: true, Do: conns.Change},
		{Pattern: "PATCH /v1/connections/{id}", Role: auth.Admin, BrowserOnly: true, Do: conns.Rename},
		{Pattern: "DELETE /v1/connections/{id}", Role: auth.Admin, BrowserOnly: true, Do: conns.Delete},
		{Pattern: "POST /v1/connections/{id}/test", Role: auth.Admin, BrowserOnly: true, Do: conns.Test},
		{Pattern: "POST /v1/connections/{id}/hook", Role: auth.Admin, BrowserOnly: true, Do: conns.NewHook},

		{Pattern: "GET /v1/dashboard", Role: auth.Viewer, Do: svc.Dashboard},
		{Pattern: "POST /v1/scans", Role: auth.Member, Do: svc.Create}, // something new: Admin
		{Pattern: "GET /v1/scans", Role: auth.Viewer, Do: svc.List},
		{Pattern: "GET /v1/scans/{id}", Role: auth.Viewer, Do: svc.Get},
		{Pattern: "POST /v1/scans/{id}/cancel", Role: auth.Member, Do: svc.Cancel},
		{Pattern: "GET /v1/scans/{id}/sbom", Role: auth.Viewer, Do: svc.SBOM},
		{Pattern: "GET /v1/scans/{id}/sbom.csv", Role: auth.Viewer, Do: svc.SBOMCSV},
		{Pattern: "GET /v1/scans/{id}/spdx", Role: auth.Viewer, Do: svc.SPDX},
		{Pattern: "GET /v1/scans/{id}/sarif", Role: auth.Viewer, Do: svc.SARIF},
		{Pattern: "GET /v1/findings", Role: auth.Viewer, Do: svc.Findings},
		{Pattern: "GET /v1/findings.csv", Role: auth.Viewer, Do: svc.FindingsCSV},
		{Pattern: "PATCH /v1/findings", Role: auth.Member, Do: svc.TriageMany},
		{Pattern: "GET /v1/findings/groups", Role: auth.Viewer, Do: svc.Groups},
		{Pattern: "GET /v1/findings/counts", Role: auth.Viewer, Do: svc.Counts},
		{Pattern: "GET /v1/findings/{id}", Role: auth.Viewer, Do: svc.Finding},
		{Pattern: "PATCH /v1/findings/{id}", Role: auth.Member, Do: svc.Triage},
		{Pattern: "GET /v1/findings/{id}/ai", Role: auth.Viewer, Do: svc.AIResults},
		{Pattern: "POST /v1/findings/{id}/ai/{action}", Role: auth.Member, Do: svc.AIAsk},
		{Pattern: "GET /v1/findings/{id}/openproject", Role: auth.Viewer, Do: svc.OpenProjectFinding},
		{Pattern: "POST /v1/findings/{id}/openproject", Role: auth.Member, Do: svc.OpenProjectSend},
		{Pattern: "GET /v1/findings/{id}/taiga", Role: auth.Viewer, Do: svc.TaigaFinding},
		{Pattern: "POST /v1/findings/{id}/taiga", Role: auth.Member, Do: svc.TaigaSend},
		{Pattern: "GET /v1/openproject", Role: auth.Member, Do: svc.OpenProjectInfo},
		{Pattern: "POST /v1/openproject/refresh", Role: auth.Lead, Do: svc.OpenProjectRefresh},
		{Pattern: "GET /v1/taiga", Role: auth.Member, Do: svc.TaigaInfo},
		{Pattern: "POST /v1/taiga/refresh", Role: auth.Lead, Do: svc.TaigaRefresh},
		{Pattern: "GET /v1/registry", Role: auth.Member, Do: svc.RegistryInfo},
		{Pattern: "GET /v1/chat", Role: auth.Admin, Do: svc.ChatInfo},
		{Pattern: "GET /v1/outbound", Role: auth.Admin, Do: svc.Outbound},
		{Pattern: "POST /v1/imports", Role: auth.Member, Do: svc.Import}, // a new product: Team lead, a new folder: Admin
		{Pattern: "GET /v1/repos", Role: auth.Viewer, Do: svc.ListRepos},
		{Pattern: "POST /v1/repos", Role: auth.Admin, Do: svc.CreateRepo},
		{Pattern: "DELETE /v1/repos/{id}", Role: auth.Lead, Do: svc.DeleteRepo},
		{Pattern: "GET /v1/vex", Role: auth.Viewer, Do: svc.ListVEX},
		{Pattern: "POST /v1/vex", Role: auth.Member, Do: svc.PostVEX},
		{Pattern: "DELETE /v1/vex/{id}", Role: auth.Member, Do: svc.DeleteVEX},

		// each checks its own secret and then acts as a Member
		{Pattern: "POST /v1/hooks/c/{id}", Role: auth.Open, Do: svc.ConnectionHook},
		{Pattern: "POST /v1/hooks/github", Role: auth.Open, Do: svc.GitHubHook}, // this one and the next two: for what came from .env
		{Pattern: "POST /v1/hooks/gitlab", Role: auth.Open, Do: svc.GitLabHook},
		{Pattern: "POST /v1/hooks/gitea", Role: auth.Open, Do: svc.GiteaHook},
		{Pattern: "POST /v1/hooks/mattermost", Role: auth.Open, Do: svc.MattermostHook},
		{Pattern: "POST /v1/hooks/zulip", Role: auth.Open, Do: svc.ZulipHook},
	}
	if a.MetricsToken != "" {
		// no Host check: Prometheus on Kubernetes asks by pod address, which nobody can list, and no browser has this token
		list = append(list, auth.Route{Pattern: "GET /metrics", Role: auth.Metrics, AnyHost: true, Do: svc.Metrics})
	}
	// off: 404 before any check, as if there were no endpoint
	rt := auth.Route{Role: auth.Open, AnyHost: true, Do: func(w http.ResponseWriter, r *http.Request) {
		web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}}
	if mcp != nil {
		rt = auth.Route{Role: auth.Viewer, TokenOnly: true, Do: mcp} // toolRoles has each tool's
	}
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} { // a bare "/mcp" would clash with "GET /"
		rt.Pattern = m + " /mcp"
		list = append(list, rt)
	}
	return list
}

// chatRolesSet is an error if a chat command has no role.
func chatRolesSet() error {
	for cmd, role := range chatRoles {
		if role < auth.Viewer {
			return fmt.Errorf("the chat command %s has no role", cmd)
		}
	}
	return nil
}
