package scan

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/web"
)

// destination is one host this install can reach, with the feature that needs it. internal = a host on the
// operator's own network (DAST targets), not the internet.
type destination struct {
	Host     string `json:"host"`
	Feature  string `json:"feature"`
	Internal bool   `json:"internal"`
}

// outbound lists every destination for this config: dbupdate's hosts (always: it is how the vuln data arrives;
// air-gapped installs copy the DB dir in instead), each Git provider's clone host (always: git-proxy's clone role lets
// public clones through without a token; the api can't see COMPOSE_PROFILES), its API host when the worker has
// its token (feedback role), the API hosts of each configured cloud provider and the DAST targets.
// Built from the same values the proxies are configured from, never a hand-kept list: vulnDBHosts is dbupdate's
// redirect allow-list, Git hosts are BERITE_GITLAB_URL's and BERITE_GITEA_URL's, cloud hosts come from ParseClouds
// via the worker; TestOutboundProxies checks them against deploy/git-proxy/entrypoint.sh.
func outbound(gitTokens map[string]bool, gitHosts []GitHost, clouds map[string][]string, dast []string) []destination {
	out := []destination{}
	for _, h := range vulnDBHosts {
		out = append(out, destination{Host: h, Feature: "vulnerability data update (berite dbupdate)"})
	}
	for _, g := range gitHosts {
		if g.Host == "" { // Gitea without BERITE_GITEA_URL
			continue
		}
		name := map[string]string{"github": "GitHub", "gitlab": "GitLab", "gitea": "Gitea"}[g.Name]
		if !gitTokens[g.Name] {
			out = append(out, destination{Host: g.Host, Feature: name + " repo scans (public clones, when COMPOSE_PROFILES has git)"})
			continue
		}
		out = append(out, destination{Host: g.Host, Feature: name + " repo scans (clone, API, PR/MR feedback)"})
		if u, err := url.Parse(g.API); err == nil && u.Host != g.Host {
			out = append(out, destination{Host: u.Host, Feature: name + " repo scans (clone, API, PR/MR feedback)"})
		}
	}
	for _, p := range cloudNames {
		for _, h := range clouds[p] {
			feature := cloudEco[p] + " cloud scans (Prowler)"
			if p == k8s {
				feature = "Kubernetes cluster scans (Kubescape)"
			}
			out = append(out, destination{Host: h, Feature: feature})
		}
	}
	for _, t := range dast {
		if u, err := url.Parse(t); err == nil {
			out = append(out, destination{Host: u.Host, Feature: "DAST scans", Internal: true})
		}
	}
	return out
}

// Registry is the Harbor that registry images are downloaded from: its host, then its storage's; empty = off.
type Registry struct{ Hosts []string }

// NewRegistry reads BERITE_HARBOR_URL and BERITE_HARBOR_STORAGE_URL: https://<host>[:port] only, as fetch-proxy allows
// them.
func NewRegistry(getenv func(string) string) (Registry, error) {
	var r Registry
	for _, k := range []string{"BERITE_HARBOR_URL", "BERITE_HARBOR_STORAGE_URL"} {
		if getenv(k) == "" {
			break // without Harbor the proxy denies the storage host too
		}
		h, err := forgeHost("harbor", k, getenv(k), "")
		if err != nil {
			return Registry{}, err
		}
		r.Hosts = append(r.Hosts, h.Host)
	}
	return r, nil
}

// outbound is GET /v1/outbound's lines for it: fetch-proxy allows exactly these hosts.
func (r Registry) outbound() (out []destination) {
	for _, h := range r.Hosts {
		out = append(out, destination{Host: h, Feature: "Harbor image downloads (when COMPOSE_PROFILES has registry)"})
	}
	return out
}

// Outbound handles GET /v1/outbound: {"destinations": [{"host", "feature", "internal"}]}, what this install can
// reach right now. Git and cloud state is what the worker reported at its start (the api has no tokens or keys).
func (s *Service) Outbound(w http.ResponseWriter, r *http.Request) {
	tokens, clouds := map[string]bool{}, map[string][]string{}
	var name string
	var on bool
	rows, _ := s.Pool.Query(r.Context(), "SELECT name, token_set FROM git_provider")
	_, err := pgx.ForEachRow(rows, []any{&name, &on}, func() error { tokens[name] = on; return nil })
	if err == nil {
		var hosts []string
		rows, _ = s.Pool.Query(r.Context(), "SELECT name, hosts FROM cloud_provider WHERE configured")
		_, err = pgx.ForEachRow(rows, []any{&name, &hosts}, func() error { clouds[name] = slices.Clone(hosts); return nil })
	}
	if err != nil {
		slog.Error("outbound", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	dests := outbound(tokens, []GitHost{s.GitHub, s.GitLab, s.Gitea}, clouds, s.DASTTargets)
	if u, err := url.Parse(s.AI.BaseURL); err == nil && s.AI.Enabled() {
		dests = append(dests, destination{Host: u.Host, Feature: "AI assist (BERITE_AI_BASE_URL)"})
	}
	dests = append(dests, s.OpenProject.outbound()...)
	if s.Chat.URL != "" { // alerts only: the worker reports whether it has their token
		var on bool
		if err := s.Pool.QueryRow(r.Context(), "SELECT token_set FROM chat_state WHERE id = 1").Scan(&on); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			slog.Error("outbound", "err", err)
			web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		dests = append(dests, s.Chat.outbound(on)...)
	}
	dests = append(dests, s.Taiga.outbound()...)
	dests = append(dests, s.Registry.outbound()...)
	web.JSON(w, http.StatusOK, map[string]any{"destinations": dests})
}
