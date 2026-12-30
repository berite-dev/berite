package auth

import (
	"context"
	"fmt"
	"net/http"

	"github.com/berite-dev/berite/internal/web"
)

// Role is the least that a route, an MCP tool or a chat command needs. The zero value is none: such a line stops the api.
type Role int

const (
	Open    Role = iota + 1 // everybody, also without signing in
	Metrics                 // the exporter's token only: it is no person and opens nothing else
	Viewer
	Member
	Lead
	Admin
)

var ranks = map[string]Role{"viewer": Viewer, "member": Member, "lead": Lead}

// May reports whether p has at least the role need. Nobody has none, so he may nothing.
func (p Person) May(need Role) bool {
	have := ranks[p.Role]
	if p.Admin {
		have = Admin
	}
	return need >= Viewer && have >= need
}

// Refused says why p can't do what needs the role need and, with changes, does more than read. "" = he can.
func (p Person) Refused(need Role, changes bool) string {
	switch {
	case !p.May(need):
		return errRole.text
	case changes && p.ReadOnly:
		return "this token may only read"
	}
	return ""
}

// How a Person got in, Person.Via.
const (
	ViaSession = "session"
	ViaToken   = "token"
	ViaShared  = "shared"
	ViaMCP     = "MCP" // a token on /mcp, once a tool runs
)

// Route is a line of the list of routes.
type Route struct {
	Pattern     string // method and path, as http.ServeMux reads them
	Role        Role
	BrowserOnly bool // somebody who signed in with a browser: a token gets 403
	TokenOnly   bool // the cookie counts as none
	AnyHost     bool // also for a Host that isn't Berite's
	Do          http.HandlerFunc
}

// Mux makes the server's mux from the list of routes and puts each one behind its check. Nothing else registers any.
func (s *Service) Mux(hosts []string, routes []Route) (*http.ServeMux, error) {
	mux := http.NewServeMux()
	for _, rt := range routes {
		if rt.Role < Open || rt.Role > Admin || rt.Do == nil {
			return nil, fmt.Errorf("the route %s has no role or no handler", rt.Pattern)
		}
		h := rt.Do
		switch rt.Role {
		case Open:
		case Metrics:
			h = web.RequireToken(s.MetricsToken, h)
		default:
			h = s.need(rt)
		}
		if !rt.AnyHost {
			h = web.RequireHost(hosts, h)
		}
		mux.Handle(rt.Pattern, h)
	}
	return mux, nil
}

// need runs rt only for somebody who may. The handler finds him with From.
func (s *Service) need(rt Route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.person(r)
		if err == nil && rt.TokenOnly && p.Via == ViaSession {
			err = errNobody
		}
		if err == nil && rt.BrowserOnly && p.Via != ViaSession {
			err = errRole
		}
		if err == nil {
			// /mcp is one POST for every tool: it asks per tool
			if text := p.Refused(rt.Role, !rt.TokenOnly && r.Method != http.MethodGet && r.Method != http.MethodHead); text != "" {
				err = refusal{http.StatusForbidden, text}
			}
		}
		if err != nil {
			fail(w, err)
			return
		}
		rt.Do(w, r.WithContext(With(r.Context(), p)))
	}
}

type personKey struct{}

// With is ctx for what p does.
func With(ctx context.Context, p Person) context.Context {
	return context.WithValue(ctx, personKey{}, p)
}

// From is who does this. Without anybody, the zero Person, who may nothing.
func From(ctx context.Context) Person {
	p, _ := ctx.Value(personKey{}).(Person)
	return p
}
