package auth

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/berite-dev/berite/internal/web"
)

// account is one account as the api shows it.
type account struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Admin       bool       `json:"admin"`
	Role        string     `json:"role"`
	Active      bool       `json:"active"`
	CI          bool       `json:"ci"`
	HasPassword bool       `json:"has_password"`
	LastSignIn  *time.Time `json:"last_sign_in"`
	Tokens      int64      `json:"tokens"`
	CreatedAt   time.Time  `json:"created_at"`
}

const accountSQL = `SELECT a.id, a.name, a.admin, coalesce(m.role, ''), a.active, a.ci, a.password IS NOT NULL, a.last_sign_in,
	(SELECT count(*) FROM token t WHERE t.account_id = a.id), a.created_at
	FROM account a LEFT JOIN membership m ON m.account_id = a.id AND m.team_id = ` + everyone

func getAccount(ctx context.Context, tx pgx.Tx, id string) (a account, err error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return a, errNotFound
	}
	rows, _ := tx.Query(ctx, accountSQL+` WHERE a.id = $1`, n)
	if a, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[account]); errors.Is(err, pgx.ErrNoRows) {
		err = errNotFound
	}
	return a, err
}

// validName: 1 to 64 printable characters, so nothing in the log or on a terminal hides or moves text. A name with a -
// in front would be an option of `berite admin`.
func validName(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= 64 && name == strings.TrimSpace(name) && name[0] != '-' &&
		!strings.ContainsFunc(name, func(c rune) bool { return !unicode.IsPrint(c) || c == utf8.RuneError })
}

var (
	errName  = refusal{http.StatusBadRequest, "name must be 1 to 64 printable characters, without a - in front"}
	errUsed  = refusal{http.StatusConflict, "this name is taken"}
	errCI    = refusal{http.StatusBadRequest, "an account for CI can't be an Admin"}
	errLast  = refusal{http.StatusConflict, "this is the last Admin who can sign in"}
	errRoles = refusal{http.StatusBadRequest, "role must be lead, member or viewer"}
)

// lockAccounts makes changes of accounts wait for each other until the transaction ends.
func lockAccounts(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, 0x5742414f) // arbitrary, constant
	return err
}

// adminChange is Change for what an Admin does to accounts: one at a time, and only if he is still an Admin by then.
func (s *Service) adminChange(r *http.Request, fn func(context.Context, pgx.Tx) (Line, error)) error {
	return s.accountChange(r, true, fn)
}

// accountChange is adminChange, with admin false for what everybody may do to his own account. His session must still be
// there: `berite admin --signout` holds the same lock, so nothing a request made meanwhile is left behind.
func (s *Service) accountChange(r *http.Request, admin bool, fn func(context.Context, pgx.Tx) (Line, error)) error {
	ctx, p := r.Context(), From(r.Context())
	return Change(ctx, s.Pool, func(tx pgx.Tx) (Line, error) {
		if err := lockAccounts(ctx, tx); err != nil {
			return Line{}, err
		}
		var ok bool
		err := tx.QueryRow(ctx, `SELECT a.active AND (a.admin OR NOT $2) FROM account a JOIN session s ON s.account_id = a.id WHERE a.id = $1 AND s.hash = $3`,
			p.ID, admin, p.session).Scan(&ok)
		if errors.Is(err, pgx.ErrNoRows) {
			err = errNobody
		}
		if err != nil {
			return Line{}, err
		}
		if !ok {
			return Line{}, errRole
		}
		return fn(ctx, tx)
	})
}

// addAccount inserts an account and its role in the team everyone is in.
func addAccount(ctx context.Context, tx pgx.Tx, name, role string, admin, ci bool) (id int64, err error) {
	err = tx.QueryRow(ctx, `INSERT INTO account (name, admin, ci) VALUES ($1, $2, $3) RETURNING id`, name, admin, ci).Scan(&id)
	if e, ok := errors.AsType[*pgconn.PgError](err); ok && e.Code == "23505" { // unique_violation
		return 0, errUsed
	}
	if err == nil {
		_, err = tx.Exec(ctx, `INSERT INTO membership (account_id, team_id, role) VALUES ($1, `+everyone+`, $2)`, id, role)
	}
	return id, err
}

// Accounts serves GET /v1/accounts.
func (s *Service) Accounts(w http.ResponseWriter, r *http.Request) {
	rows, _ := s.Pool.Query(r.Context(), accountSQL+` ORDER BY lower(a.name COLLATE pg_c_utf8)`)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[account])
	if err != nil {
		fail(w, err)
		return
	}
	web.JSON(w, http.StatusOK, map[string]any{"accounts": all})
}

// NewAccount serves POST /v1/accounts.
func (s *Service) NewAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name, Role, Confirm string
		Admin, CI           bool
	}
	if !read(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Admin {
		req.Role = cmp.Or(req.Role, "viewer") // counts once he is no Admin any more: then the least
	}
	var err error
	if !validName(req.Name) {
		err = errName
	} else if ranks[req.Role] == 0 {
		err = errRoles
	} else if req.CI && req.Admin {
		err = errCI
	} else {
		_, err = s.confirm(r, req.Confirm)
	}
	if err != nil {
		fail(w, err)
		return
	}
	out := map[string]any{}
	err = s.adminChange(r, func(ctx context.Context, tx pgx.Tx) (Line, error) {
		id, err := addAccount(ctx, tx, req.Name, req.Role, req.Admin, req.CI)
		if err != nil {
			return Line{}, err
		}
		if !req.CI {
			if out["link"], out["expires_at"], err = s.newLink(ctx, tx, id); err != nil {
				return Line{}, err
			}
		}
		out["account"], err = getAccount(ctx, tx, strconv.FormatInt(id, 10))
		return Line{Action: "account.new", Thing: req.Name, Detail: map[string]any{"role": req.Role, "admin": req.Admin, "ci": req.CI}}, err
	})
	if err != nil {
		fail(w, err)
		return
	}
	web.JSON(w, http.StatusCreated, out)
}

// ChangeAccount serves PATCH /v1/accounts/{id}.
func (s *Service) ChangeAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Role          *string
		Admin, Active *bool
		Confirm       string
	}
	if !read(w, r, &req) {
		return
	}
	if req.Role != nil && ranks[*req.Role] == 0 {
		fail(w, errRoles)
		return
	}
	if req.Confirm != "" { // checked before the transaction, which holds the lock
		if _, err := s.confirm(r, req.Confirm); err != nil {
			fail(w, err)
			return
		}
	}
	var a account
	err := s.adminChange(r, func(ctx context.Context, tx pgx.Tx) (l Line, err error) {
		if a, err = getAccount(ctx, tx, r.PathValue("id")); err != nil {
			return l, err
		}
		was, l := a, Line{Action: "account.change", Thing: a.Name, Detail: map[string]any{}}
		if req.Role != nil && *req.Role != a.Role {
			a.Role, l.Detail["role"] = *req.Role, *req.Role
		}
		if req.Admin != nil && *req.Admin != a.Admin {
			a.Admin, l.Detail["admin"] = *req.Admin, *req.Admin
		}
		if req.Active != nil && *req.Active != a.Active {
			a.Active, l.Detail["active"] = *req.Active, *req.Active
		}
		if a == was {
			return Line{}, nil
		}
		if a.CI && a.Admin {
			return l, errCI
		}
		if a.Admin && a.Active && !(was.Admin && was.Active) && req.Confirm == "" {
			return l, errConfirm
		}
		if !a.Active {
			a.Tokens = 0
		}
		return l, saveAccount(ctx, tx, a)
	})
	if err != nil {
		fail(w, err)
		return
	}
	web.JSON(w, http.StatusOK, a)
}

// saveAccount stores a's role, Admin and active. Switching off ends the account's sessions, tokens and link. An Admin who
// can sign in must be left; lockAccounts comes first, or two requests could each remove one of the last two.
func saveAccount(ctx context.Context, tx pgx.Tx, a account) error {
	// link, account, session: the order of UseLink, or the two could wait for each other
	if _, err := tx.Exec(ctx, `DELETE FROM link WHERE account_id = $1 AND NOT $2`, a.ID, a.Active); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE account SET admin = $1, active = $2 WHERE id = $3`, a.Admin, a.Active, a.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO membership (account_id, team_id, role) VALUES ($1, `+everyone+`, $2)
		ON CONFLICT (account_id, team_id) DO UPDATE SET role = EXCLUDED.role`, a.ID, a.Role); err != nil {
		return err
	}
	for _, table := range []string{"session", "token"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE account_id = $1 AND NOT $2`, a.ID, a.Active); err != nil {
			return err
		}
	}
	var left bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM account WHERE admin AND active AND password IS NOT NULL)`).Scan(&left); err != nil {
		return err
	}
	if !left {
		return errLast
	}
	return nil
}
