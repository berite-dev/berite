// Package auth holds Berite's accounts: signing in, the cookies, API tokens, one-time links, which role each route needs,
// the `berite admin` command and the log of who did what.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/web"
)

// DefaultAddress is where people open Berite while BERITE_PUBLIC_URL is unset. Not 127.0.0.1: every other app there
// receives Berite's cookie too.
const DefaultAddress = "http://berite.localhost:8080"

// everyone is the id of the built-in team, which every account is in, for use in SQL.
const everyone = `1`

type Service struct {
	Pool    *pgxpool.Pool
	Address string // for links; without a / at the end
	// BERITE_API_TOKEN, which has every right on the old routes while its switch is on, and BERITE_METRICS_TOKEN. "" = none
	SharedToken, MetricsToken string

	known, others *place      // where passwords are checked: browsers that signed in before and people who are; everybody else
	exist         atomic.Bool // accounts

	mu    sync.Mutex
	fails map[int64]*fails // wrong passwords the log has no line about yet, by account
}

func New(pool *pgxpool.Pool, address string) *Service {
	return &Service{Pool: pool, Address: address, known: newPlace(), others: newPlace(), fails: map[int64]*fails{}}
}

// Person is who sent a request.
type Person struct {
	ID    int64
	Name  string
	Admin bool
	Role  string // in the team everyone is in: lead, member or viewer
	Via   string // ViaSession, ViaToken, ViaShared, ViaMCP; chat or webhook for somebody Berite doesn't know

	Token    string // the name of his token, "" without one
	ReadOnly bool   // the token's

	session []byte // its hash
}

// live is the rule for a session s that still counts.
const live = `(s.created_at > now() - interval '7 days' AND s.used_at > now() - interval '12 hours')`

// person finds who sent r: an Authorization header counts more than the cookie, also a wrong one.
func (s *Service) person(r *http.Request) (p Person, err error) {
	// a Basic login is the one of a proxy in front of Berite: browsers send it along with every request
	if h := r.Header.Values("Authorization"); len(h) > 0 && (len(h[0]) < 6 || !strings.EqualFold(h[0][:6], "Basic ")) {
		token, ok := strings.CutPrefix(h[0], "Bearer ")
		if !ok || token == "" {
			return p, errNobody
		}
		return s.bearer(r.Context(), token)
	}
	v, err := readCookie(r, sessionCookie)
	if err != nil {
		return p, err
	}
	if v == "" {
		return p, errNobody
	}
	p, err = s.find(r.Context(), "session", "false, ''", live, digest(v))
	p.Via, p.session = ViaSession, digest(v)
	return p, err
}

// find looks up whose row s of table has the hash, if the SQL rule still holds, with today's rights. It writes the last
// use, at most once a minute. token (SQL) is whether it may only read and its name.
func (s *Service) find(ctx context.Context, table, token, rule string, hash []byte) (p Person, err error) {
	var stale bool
	err = s.Pool.QueryRow(ctx, `SELECT a.id, a.name, a.admin, coalesce(m.role, ''), `+token+`, coalesce(s.used_at < now() - interval '1 minute', true)
		FROM `+table+` s JOIN account a ON a.id = s.account_id LEFT JOIN membership m ON m.account_id = a.id AND m.team_id = `+everyone+`
		WHERE s.hash = $1 AND a.active AND `+rule, hash).Scan(&p.ID, &p.Name, &p.Admin, &p.Role, &p.ReadOnly, &p.Token, &stale)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, errNobody
	}
	if err == nil && stale {
		_, err = s.Pool.Exec(ctx, `UPDATE `+table+` SET used_at = now() WHERE hash = $1`, hash)
	}
	return p, err
}

// HasAccounts is false as long as nobody has an account. A database that doesn't answer counts as true: the app must
// not ask people to set Berite up then.
func (s *Service) HasAccounts(ctx context.Context) bool {
	if s.exist.Load() { // accounts are never deleted
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var found bool
	if err := s.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM account)`).Scan(&found); err != nil {
		return true
	}
	s.exist.Store(found)
	return found
}

// refusal is an answer that isn't a server error.
type refusal struct {
	code int
	text string
}

func (e refusal) Error() string { return e.text }

// Refuse is an error that Fail answers with code and text.
func Refuse(code int, text string) error { return refusal{code, text} }

var (
	errNobody   = refusal{http.StatusUnauthorized, "not signed in"}
	errTwice    = refusal{http.StatusUnauthorized, "another app on this address uses the same cookie"}
	errRole     = refusal{http.StatusForbidden, "your role can't do this"}
	errNotFound = refusal{http.StatusNotFound, "account not found"}
)

// later is a refusal for now. used: the wrong passwords for this name are used up; else too many people wait.
type later struct {
	after time.Duration
	used  bool
}

func (e later) Error() string { return "too many tries: try again later" }

// Fail answers with what err says to people, or logs it and says "internal error".
func Fail(w http.ResponseWriter, err error) {
	if e, ok := errors.AsType[refusal](err); ok {
		web.JSON(w, e.code, map[string]string{"error": e.text})
	} else if e, ok := errors.AsType[later](err); ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(e.after/time.Second)+1))
		web.JSON(w, http.StatusTooManyRequests, map[string]string{"error": e.Error()})
	} else {
		if !errors.Is(err, context.Canceled) {
			slog.Error("request failed", "err", err)
		}
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	}
}

func read(w http.ResponseWriter, r *http.Request, v any) bool { return Read(w, r, v, 8<<10) }

// Read decodes a JSON request body of at most max bytes, or answers and returns false.
func Read(w http.ResponseWriter, r *http.Request, v any, max int64) bool {
	if !web.IsJSON(r) { // a text/plain POST needs no permission from the browser, so any page could send it
		web.JSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
		return false
	}
	if err := web.DecodeJSON(w, r, v, max); err != nil {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": web.BadJSON(err)})
		return false
	}
	return true
}

// secret is a new random value for a cookie, a token or a link. Only its digest is stored.
func secret() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func digest(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}
