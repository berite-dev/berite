package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/web"
)

func (s *Service) me(w http.ResponseWriter, r *http.Request, p Person) {
	out := map[string]any{"id": p.ID, "name": p.Name, "admin": p.Admin, "role": p.Role, "via": p.Via, "read_only": p.ReadOnly}
	if p.Admin {
		t, err := s.shared(r.Context())
		if err != nil {
			Fail(w, err)
			return
		}
		out["shared_token"] = t
	}
	web.JSON(w, http.StatusOK, out)
}

// Me serves GET /v1/me.
func (s *Service) Me(w http.ResponseWriter, r *http.Request) { s.me(w, r, From(r.Context())) }

// claim is an account somebody says is theirs; without one, everything but the times is empty.
type claim struct {
	Person
	hash          string // the password's
	active        bool
	now, unlocked time.Time
}

// proves checks c's password at place p. Wrong ones count under key, and the log gets their number.
func (s *Service) proves(ctx context.Context, p *place, key string, c claim, password string) (bool, error) {
	if p == s.known {
		if !p.enter(c.ID) {
			return false, later{after: time.Second}
		}
		defer p.leave(c.ID)
	}
	ok, err := p.check(ctx, key, c.now, c.unlocked, func() bool { return rightPassword(c.hash, password) && c.active })
	if e, _ := errors.AsType[later](err); err == nil && !ok || e.used {
		s.failed(c.ID, c.Name)
	}
	return ok, err
}

const rememberBrowser = `INSERT INTO known_browser (hash, account_id, expires_at) VALUES ($1, $2, now() + interval '1 year')
	ON CONFLICT (hash) DO UPDATE SET expires_at = EXCLUDED.expires_at`

var errWrong = refusal{http.StatusUnauthorized, "name or password is wrong"}

// SignIn serves POST /v1/session.
func (s *Service) SignIn(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name, Password string }
	if !read(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if !ValidName(name) {
		name = "" // no account has it, and the database refuses some characters
	}
	browser, _ := readCookie(r, knownCookie) // twice: as if there were none
	var c claim
	var folded string // the name as the database compares it: by any other rule, "Efe" and "eFe" would count apart
	var known bool
	err := s.Pool.QueryRow(r.Context(), `SELECT k.folded, coalesce(a.id, 0), coalesce(a.name, ''), coalesce(a.admin, false), coalesce(m.role, ''),
			coalesce(a.password, ''), coalesce(a.active, false), now(), coalesce(a.unlocked_at, '0001-01-01Z'),
			EXISTS (SELECT 1 FROM known_browser b WHERE b.hash = $2 AND b.account_id = a.id AND b.expires_at > now())
		FROM (SELECT lower($1 COLLATE pg_c_utf8) AS folded) k LEFT JOIN account a ON lower(a.name COLLATE pg_c_utf8) = k.folded
			LEFT JOIN membership m ON m.account_id = a.id AND m.team_id = `+everyone, name, digest(browser)).
		Scan(&folded, &c.ID, &c.Name, &c.Admin, &c.Role, &c.hash, &c.active, &c.now, &c.unlocked, &known)
	if err != nil {
		Fail(w, err)
		return
	}
	place, key := s.others, folded
	if known {
		place, key = s.known, "browser "+browser
	}
	ok, err := s.proves(r.Context(), place, key, c, req.Password)
	if err == nil && !ok {
		err = errWrong
	}
	if err != nil {
		Fail(w, err)
		return
	}
	session := secret()
	if !known {
		browser = secret()
	}
	ctx := r.Context()
	err = Change(ctx, s.Pool, func(tx pgx.Tx) (Line, error) {
		// Only with the password that was checked. A new one, or switching the account off, updates this row before it
		// ends the sessions, so none can slip in.
		tag, err := tx.Exec(ctx, `UPDATE account SET last_sign_in = now() WHERE id = $1 AND active AND password = $2`, c.ID, c.hash)
		if err == nil && tag.RowsAffected() == 0 {
			err = errWrong
		}
		if err != nil {
			return Line{}, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM session s WHERE NOT `+live); err != nil {
			return Line{}, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM known_browser WHERE expires_at <= now()`); err != nil {
			return Line{}, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO session (hash, account_id) VALUES ($1, $2)`, digest(session), c.ID); err != nil {
			return Line{}, err
		}
		_, err = tx.Exec(ctx, rememberBrowser, digest(browser), c.ID)
		return Line{Account: c.ID, Who: c.Name, Via: "session", Action: "session.start", Thing: c.Name}, err
	})
	if err != nil {
		Fail(w, err)
		return
	}
	setCookie(w, r, sessionCookie, session, sessionAge)
	setCookie(w, r, knownCookie, browser, knownAge)
	c.Via = ViaSession
	s.me(w, r, c.Person)
}

// SignOut serves DELETE /v1/session: this browser.
func (s *Service) SignOut(w http.ResponseWriter, r *http.Request) {
	s.end(w, r, `DELETE FROM session WHERE account_id = $1 AND hash = $2`, nil, From(r.Context()).session)
}

// SignOutAll serves DELETE /v1/sessions: every browser of this person.
func (s *Service) SignOutAll(w http.ResponseWriter, r *http.Request) {
	s.end(w, r, `DELETE FROM session WHERE account_id = $1`, map[string]any{"all": true})
}

func (s *Service) end(w http.ResponseWriter, r *http.Request, sql string, detail map[string]any, args ...any) {
	p := From(r.Context())
	err := Change(r.Context(), s.Pool, func(tx pgx.Tx) (Line, error) {
		_, err := tx.Exec(r.Context(), sql, append([]any{p.ID}, args...)...)
		return Line{Action: "session.end", Thing: p.Name, Detail: detail}, err
	})
	if err != nil {
		Fail(w, err)
		return
	}
	setCookie(w, r, sessionCookie, "", 0)
	w.WriteHeader(http.StatusNoContent)
}

// Confirm checks the password that somebody who is signed in typed again, and returns its hash.
func (s *Service) Confirm(r *http.Request, password string) (hash string, err error) {
	if password == "" {
		return "", errConfirm
	}
	c := claim{Person: From(r.Context()), active: true}
	if err := s.Pool.QueryRow(r.Context(), `SELECT coalesce(password, ''), now(), coalesce(unlocked_at, '0001-01-01Z') FROM account WHERE id = $1`, c.ID).
		Scan(&c.hash, &c.now, &c.unlocked); err != nil {
		return "", err
	}
	ok, err := s.proves(r.Context(), s.known, fmt.Sprint("account ", c.ID), c, password)
	if err == nil && !ok {
		err = errPassword
	}
	return c.hash, err
}

// 403, not 401: that would mean signed out.
var (
	errConfirm  = refusal{http.StatusForbidden, "this needs your own password again"}
	errPassword = refusal{http.StatusForbidden, "your password is wrong"}
)

// SetPassword serves PUT /v1/me/password. It ends this person's other sessions.
func (s *Service) SetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ Old, Password string }
	if !read(w, r, &req) {
		return
	}
	err := checkNewPassword(req.Password)
	var old, hash string
	if err == nil {
		old, err = s.Confirm(r, req.Old)
	}
	if err == nil {
		hash, err = hashPassword(req.Password)
	}
	if err != nil {
		Fail(w, err)
		return
	}
	p := From(r.Context())
	err = Change(r.Context(), s.Pool, func(tx pgx.Tx) (Line, error) {
		tag, err := tx.Exec(r.Context(), `UPDATE account SET password = $1 WHERE id = $2 AND password = $3`, hash, p.ID, old)
		if err == nil && tag.RowsAffected() == 0 {
			err = errPassword // a one-time link was faster
		}
		if err != nil {
			return Line{}, err
		}
		_, err = tx.Exec(r.Context(), `DELETE FROM session WHERE account_id = $1 AND hash <> $2`, p.ID, p.session)
		return Line{Action: "password.set", Thing: p.Name}, err
	})
	if err != nil {
		Fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
