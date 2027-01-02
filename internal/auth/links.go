package auth

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/web"
)

// newLink makes the one-time link of an account and ends its old one. The secret stands after the #, which browsers
// never send: no server log and no chat preview sees it.
func (s *Service) newLink(ctx context.Context, tx pgx.Tx, account int64) (link string, expires time.Time, err error) {
	v := secret()
	err = tx.QueryRow(ctx, `INSERT INTO link (account_id, hash, expires_at) VALUES ($1, $2, now() + interval '24 hours')
		ON CONFLICT (account_id) DO UPDATE SET hash = EXCLUDED.hash, expires_at = EXCLUDED.expires_at RETURNING expires_at`, account, digest(v)).Scan(&expires)
	return s.Address + "/app/#/link/" + v, expires, err
}

// UseLink serves POST /v1/link: it uses the link up, sets the account's password and ends its sessions. The browser counts
// as known from here on, so that wrong passwords of strangers can't keep the account's owner out.
func (s *Service) UseLink(w http.ResponseWriter, r *http.Request) {
	var req struct{ Secret, Password string }
	if !read(w, r, &req) {
		return
	}
	if err := checkNewPassword(req.Password); err != nil {
		Fail(w, err)
		return
	}
	ctx, browser := r.Context(), secret()
	err := Change(ctx, s.Pool, func(tx pgx.Tx) (Line, error) {
		var id int64
		// first: a second request with this link waits here and finds nothing, and a made-up one costs no hashing
		err := tx.QueryRow(ctx, `DELETE FROM link WHERE hash = $1 AND expires_at > now() RETURNING account_id`, digest(req.Secret)).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			err = refusal{http.StatusGone, "this link was used or is too old"}
		}
		if err != nil {
			return Line{}, err
		}
		hash, err := hashPassword(req.Password)
		if err != nil {
			return Line{}, err
		}
		var name string
		// unlocked_at: whoever forgot his password has typed ten wrong ones, and could not sign in with the new one yet
		if err := tx.QueryRow(ctx, `UPDATE account SET password = $1, unlocked_at = now() WHERE id = $2 RETURNING name`, hash, id).Scan(&name); err != nil {
			return Line{}, err
		}
		if _, err := tx.Exec(ctx, rememberBrowser, digest(browser), id); err != nil {
			return Line{}, err
		}
		_, err = tx.Exec(ctx, `DELETE FROM session WHERE account_id = $1`, id)
		return Line{Account: id, Who: name, Via: "link", Action: "password.set", Thing: name}, err
	})
	if err != nil {
		Fail(w, err)
		return
	}
	setCookie(w, r, knownCookie, browser, knownAge)
	w.WriteHeader(http.StatusNoContent)
}

// NewLink serves POST /v1/accounts/{id}/link.
func (s *Service) NewLink(w http.ResponseWriter, r *http.Request) {
	var req struct{ Confirm string }
	if !read(w, r, &req) {
		return
	}
	if _, err := s.Confirm(r, req.Confirm); err != nil {
		Fail(w, err)
		return
	}
	var link string
	var expires time.Time
	err := s.AdminChange(r, func(ctx context.Context, tx pgx.Tx) (Line, error) {
		a, err := getAccount(ctx, tx, r.PathValue("id"))
		if err == nil && a.CI {
			err = refusal{http.StatusConflict, "an account for CI has no password"}
		} else if err == nil && !a.Active {
			err = errOff
		}
		if err != nil {
			return Line{}, err
		}
		link, expires, err = s.newLink(ctx, tx, a.ID)
		return Line{Action: "link.new", Thing: a.Name}, err
	})
	if err != nil {
		Fail(w, err)
		return
	}
	web.JSON(w, http.StatusCreated, map[string]any{"link": link, "expires_at": expires})
}
