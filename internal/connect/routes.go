package connect

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/web"
)

// TestJob is the job behind "Test": {"connection": N}. The worker tries the login and writes connection_state.
const TestJob = "connection.test"

// Service serves /v1/connections, for Admins in a browser. No answer, error or line of the log holds a login.
type Service struct {
	Auth *auth.Service
	// OldHooks are the kinds whose webhook secret is in .env: /v1/hooks/<kind> works for the connection saved from there
	OldHooks map[string]bool
	// Own are the api's own secrets, by setting. None may be BERITE_CONNECTION_KEY: then the api could open every lock.
	Own map[string]string
}

// connection is one connection as the api shows it. There is no login in it: the api's database role can't read one.
type connection struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	Name      string          `json:"name"`
	Settings  json.RawMessage `json:"settings"`
	LoginSet  bool            `json:"login_set"`
	SavedAt   *time.Time      `json:"saved_at"` // null: github.com and gitlab.com as they come with Berite
	State     *string         `json:"state"`    // connection_state.answer; null = this login wasn't tested yet
	CheckedAt *time.Time      `json:"checked_at"`
	Testing   bool            `json:"testing"` // somebody asked for a test within the last minute, and no answer came yet
	CreatedAt time.Time       `json:"created_at"`
	Webhook   bool            `json:"webhook"`  // it has a secret for /v1/hooks/c/{id}
	OldHook   bool            `json:"old_hook"` // /v1/hooks/<kind> speaks for it too
	Repos     int             `json:"repos"`    // how many repositories use it
}

const connectionSQL = `SELECT c.id, c.kind, c.name, c.settings, coalesce(l.login_set, false), l.saved_at, s.answer, s.checked_at,
	coalesce(c.test_asked_at > greatest(s.checked_at, now() - interval '1 minute'), false), c.created_at,
	EXISTS (SELECT 1 FROM connection_hook h WHERE h.connection_id = c.id), EXISTS (SELECT 1 FROM env_takeover e WHERE e.connection_id = c.id AND e.address = c.settings->>'address'),
	(SELECT count(*) FROM repo r WHERE r.connection_id = c.id)
	FROM connection c LEFT JOIN connection_login l ON l.connection_id = c.id
	LEFT JOIN connection_state s ON s.connection_id = c.id AND s.saved_at IS NOT DISTINCT FROM l.saved_at WHERE c.deleted_at IS NULL`

// shown is c as an answer shows it.
func (s *Service) shown(c connection) connection {
	c.OldHook = c.OldHook && s.OldHooks[c.Kind]
	return c
}

var (
	errNotFound = auth.Refuse(http.StatusNotFound, "connection not found")
	errNoKey    = auth.Refuse(http.StatusConflict, "a login can't be saved yet: set BERITE_CONNECTION_KEY (openssl rand -hex 32) and restart Berite")
	errNoLogin  = auth.Refuse(http.StatusConflict, "this connection has no login to test")
)

// maxBody leaves room for the certificates of a company's CA.
const maxBody = 128 << 10

func get(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, id string) (c connection, err error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return c, errNotFound
	}
	rows, _ := db.Query(ctx, connectionSQL+` AND c.id = $1`, n)
	if c, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[connection]); errors.Is(err, pgx.ErrNoRows) {
		err = errNotFound
	}
	return c, err
}

// publicKey is the worker's newest one. It is read for every login: the worker may have got a new key meanwhile.
func publicKey(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (name string, public []byte, err error) {
	err = db.QueryRow(ctx, `SELECT name, public FROM connection_key ORDER BY id DESC LIMIT 1`).Scan(&name, &public)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && public == nil {
		err = errNoKey
	}
	return name, public, err
}

// save locks c and stores it in place of what was there. The repositories on its server that have no other connection go
// on with it.
func (s *Service) save(ctx context.Context, tx pgx.Tx, c Content) error {
	name, public, err := publicKey(ctx, tx)
	if err != nil {
		return err
	}
	for setting, secret := range s.Own {
		if k, err := NewKey(strings.TrimSpace(secret)); err == nil && bytes.Equal(k.Public(), public) {
			return auth.Refuse(http.StatusConflict, "BERITE_CONNECTION_KEY must not be "+setting+": set it to <new key>,<old key> (openssl rand -hex 32) and restart Berite")
		}
	}
	sealed, err := c.Seal(public)
	if err != nil {
		return err
	}
	// not ON CONFLICT: that reads what it replaces, which the api's role can't
	tag, err := tx.Exec(ctx, `UPDATE connection_login SET sealed = $2, key_name = $3, login_set = $4, saved_at = now() WHERE connection_id = $1`, c.ID, sealed, name, c.HasLogin())
	if err == nil && tag.RowsAffected() == 0 {
		_, err = tx.Exec(ctx, `INSERT INTO connection_login (connection_id, sealed, key_name, login_set) VALUES ($1, $2, $3, $4)`, c.ID, sealed, name, c.HasLogin())
	}
	if err == nil {
		err = adopt(ctx, tx, c.ID)
	}
	return err
}

// line is a line of the log about c.
func (c connection) line(action string, detail map[string]any) auth.Line {
	detail["connection"], detail["kind"] = c.ID, c.Kind
	return auth.Line{Action: action, Thing: c.Name, Detail: detail}
}

// taken makes a second connection of one name what it is.
func taken(err error) error {
	if e, ok := errors.AsType[*pgconn.PgError](err); ok && e.Code == "23505" { // unique_violation
		return auth.ErrUsed
	}
	return err
}

// answer ends a request that changes a connection.
func (s *Service) answer(w http.ResponseWriter, status int, c connection, err error) {
	if err != nil {
		auth.Fail(w, err)
		return
	}
	web.JSON(w, status, s.shown(c))
}

// env is what the worker does with the .env lines of a kind (env_state).
type env struct {
	Kind     string   `json:"kind"`
	State    string   `json:"state"`
	Reason   *string  `json:"reason"`
	Settings []string `json:"settings"`
}

// List serves GET /v1/connections. key_set: the worker has a key, so logins can be saved. old_key: how many logins are
// still locked with another key than the newest. env: the kinds that .env has lines for.
func (s *Service) List(w http.ResponseWriter, r *http.Request) {
	rows, _ := s.Auth.Pool.Query(r.Context(), connectionSQL+` ORDER BY lower(c.name COLLATE pg_c_utf8)`)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[connection])
	envs, old := []env{}, 0
	if err == nil {
		rows, _ = s.Auth.Pool.Query(r.Context(), `SELECT kind, state, reason, settings FROM env_state WHERE state IS NOT NULL ORDER BY kind`)
		envs, err = pgx.CollectRows(rows, pgx.RowToStructByPos[env])
	}
	if err == nil {
		err = s.Auth.Pool.QueryRow(r.Context(), `SELECT count(*) FROM connection_login WHERE key_name <> (SELECT name FROM connection_key ORDER BY id DESC LIMIT 1)`).Scan(&old)
	}
	if err == nil {
		_, _, err = publicKey(r.Context(), s.Auth.Pool)
	}
	if err != nil && err != errNoKey {
		auth.Fail(w, err)
		return
	}
	for i := range all {
		all[i] = s.shown(all[i])
	}
	web.JSON(w, http.StatusOK, map[string]any{"connections": all, "key_set": err == nil, "old_key": old, "env": envs})
}

// Print is the connections' part of `berite admin --list`: for somebody who thinks that one isn't his.
func Print(ctx context.Context, pool *pgxpool.Pool, out io.Writer) error {
	rows, _ := pool.Query(ctx, connectionSQL+` ORDER BY c.id`)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[connection])
	if err != nil {
		return err
	}
	clock := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return t.UTC().Format("2006-01-02 15:04 UTC")
	}
	t := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, "\nCONNECTION\tKIND\tADDRESS\tLOGIN\tSAVED\tTEST\tCREATED")
	for _, c := range all {
		var settings struct{ Address string }
		json.Unmarshal(c.Settings, &settings)
		state := "-"
		if c.State != nil {
			state = *c.State
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", plain(c.Name), plain(c.Kind), plain(settings.Address), map[bool]string{true: "yes", false: "no"}[c.LoginSet], clock(c.SavedAt), state, clock(&c.CreatedAt))
	}
	return t.Flush()
}

// plain is s without signs that a terminal obeys: whoever can write the database can put them there.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// Add serves POST /v1/connections.
func (s *Service) Add(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind, Name, Confirm string
		Settings, Login     Values
	}
	if !auth.Read(w, r, &req, maxBody) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	in, err := Check(req.Kind, req.Settings, req.Login)
	if err != nil {
		err = auth.Refuse(http.StatusBadRequest, err.Error())
	} else if !auth.ValidName(req.Name) {
		err = auth.ErrName
	} else {
		_, err = s.Auth.Confirm(r, req.Confirm)
	}
	var c connection
	if err == nil {
		err = s.Auth.AdminChange(r, func(ctx context.Context, tx pgx.Tx) (auth.Line, error) {
			err := tx.QueryRow(ctx, `INSERT INTO connection (kind, name, settings) VALUES ($1, $2, $3) RETURNING id`, in.Kind, req.Name, in.Settings).Scan(&in.ID)
			if err == nil {
				err = s.save(ctx, tx, in)
			}
			if err == nil {
				c, err = get(ctx, tx, strconv.FormatInt(in.ID, 10))
			}
			return c.line("connection.add", map[string]any{"address": in.Settings["address"], "login": in.HasLogin()}), taken(err)
		})
	}
	s.answer(w, http.StatusCreated, c, err)
}

// Change serves PUT /v1/connections/{id}: new settings and a new login. Both always come together, because the api can't
// put the old login into a new lock.
func (s *Service) Change(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm         string
		Settings, Login Values
	}
	if !auth.Read(w, r, &req, maxBody) {
		return
	}
	c, err := get(r.Context(), s.Auth.Pool, r.PathValue("id"))
	if err != nil {
		auth.Fail(w, err)
		return
	}
	in, err := Check(c.Kind, req.Settings, req.Login)
	if err != nil {
		err = auth.Refuse(http.StatusBadRequest, err.Error())
	} else {
		_, err = s.Auth.Confirm(r, req.Confirm)
	}
	if err == nil {
		in.ID = c.ID
		err = s.Auth.AdminChange(r, func(ctx context.Context, tx pgx.Tx) (auth.Line, error) {
			// another address is another server, and the one before knows the webhook's secret
			_, err := tx.Exec(ctx, `DELETE FROM connection_hook h USING connection c WHERE h.connection_id = $1 AND c.id = $1 AND c.settings->>'address' <> $2`, in.ID, in.Settings["address"])
			if err == nil {
				// a test that was asked for was about the old login: the new one may be tested at once
				var tag pgconn.CommandTag
				tag, err = tx.Exec(ctx, `UPDATE connection SET settings = $2, test_asked_at = NULL WHERE id = $1 AND deleted_at IS NULL`, in.ID, in.Settings)
				if err == nil && tag.RowsAffected() == 0 {
					err = errNotFound
				}
			}
			if err == nil {
				err = s.save(ctx, tx, in)
			}
			if err == nil {
				c, err = get(ctx, tx, r.PathValue("id"))
			}
			return c.line("connection.change", map[string]any{"address": in.Settings["address"], "login": in.HasLogin()}), err
		})
	}
	s.answer(w, http.StatusOK, c, err)
}

// Rename serves PATCH /v1/connections/{id}. The name isn't in the lock.
func (s *Service) Rename(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name string }
	if !auth.Read(w, r, &req, 8<<10) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !auth.ValidName(req.Name) {
		auth.Fail(w, auth.ErrName)
		return
	}
	var c connection
	err := s.Auth.AdminChange(r, func(ctx context.Context, tx pgx.Tx) (l auth.Line, err error) {
		if c, err = get(ctx, tx, r.PathValue("id")); err != nil || c.Name == req.Name {
			return l, err
		}
		l = c.line("connection.rename", map[string]any{"name": req.Name})
		c.Name = req.Name
		_, err = tx.Exec(ctx, `UPDATE connection SET name = $2 WHERE id = $1`, c.ID, c.Name)
		return l, taken(err)
	})
	s.answer(w, http.StatusOK, c, err)
}

// Delete serves DELETE /v1/connections/{id}. The login is gone for good, the row stays for the log.
func (s *Service) Delete(w http.ResponseWriter, r *http.Request) {
	err := s.Auth.AdminChange(r, func(ctx context.Context, tx pgx.Tx) (auth.Line, error) {
		c, err := get(ctx, tx, r.PathValue("id"))
		for _, sql := range []string{`DELETE FROM connection_login WHERE connection_id = $1`, `DELETE FROM connection_hook WHERE connection_id = $1`,
			`UPDATE connection SET deleted_at = now() WHERE id = $1`} {
			if err == nil {
				_, err = tx.Exec(ctx, sql, c.ID)
			}
		}
		return c.line("connection.delete", map[string]any{}), err
	})
	if err != nil {
		auth.Fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// NewHook serves POST /v1/connections/{id}/hook: a new secret for the connection's webhook address, in this answer only.
// It needs the password again, like a token: the secret goes on working after its maker is signed out.
func (s *Service) NewHook(w http.ResponseWriter, r *http.Request) {
	var req struct{ Confirm string }
	if !auth.Read(w, r, &req, 8<<10) {
		return
	}
	_, err := s.Auth.Confirm(r, req.Confirm)
	var c connection
	secret := rand.Text()
	if err == nil {
		err = s.Auth.AdminChange(r, func(ctx context.Context, tx pgx.Tx) (l auth.Line, err error) {
			if c, err = get(ctx, tx, r.PathValue("id")); err != nil {
				return l, err
			}
			c.Webhook = true
			hash, signs := []byte(nil), &secret
			if c.Kind == "gitlab" { // it sends the secret itself, so nobody needs to read it again
				sum := sha256.Sum256([]byte(secret))
				hash, signs = sum[:], nil
			}
			_, err = tx.Exec(ctx, `INSERT INTO connection_hook (connection_id, hash, secret) VALUES ($1, $2, $3)
				ON CONFLICT (connection_id) DO UPDATE SET hash = EXCLUDED.hash, secret = EXCLUDED.secret`, c.ID, hash, signs)
			return c.line("connection.hook", map[string]any{}), err
		})
	}
	if err != nil {
		auth.Fail(w, err)
		return
	}
	web.JSON(w, http.StatusCreated, map[string]any{"secret": secret, "connection": s.shown(c)})
}

// Test serves POST /v1/connections/{id}/test: it only asks the worker. While an answer is on its way, it asks no second
// time.
func (s *Service) Test(w http.ResponseWriter, r *http.Request) {
	var c connection
	err := s.Auth.AdminChange(r, func(ctx context.Context, tx pgx.Tx) (l auth.Line, err error) {
		if c, err = get(ctx, tx, r.PathValue("id")); err != nil || c.Testing {
			return l, err
		}
		if !c.LoginSet {
			return l, errNoLogin
		}
		if _, err = tx.Exec(ctx, `UPDATE connection SET test_asked_at = now() WHERE id = $1`, c.ID); err == nil {
			err = queue.EnqueueOnce(ctx, tx, TestJob, map[string]int64{"connection": c.ID})
		}
		c.Testing = true
		return c.line("connection.test", map[string]any{}), err
	})
	s.answer(w, http.StatusAccepted, c, err)
}
