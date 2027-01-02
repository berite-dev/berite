package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/web"
)

// tokenPrefix lets secret scanners find a leaked token.
const tokenPrefix = "brt_"

// MakeToken makes a token for what has no account, such as a VM. Its owner keeps only TokenHash of it.
func MakeToken() string { return tokenPrefix + secret() }

// TokenHash is what the database stores of a token.
func TokenHash(token string) []byte { return digest(token) }

// bearer finds who a token belongs to. An empty one belongs to nobody, whatever the settings say.
func (s *Service) bearer(ctx context.Context, token string) (p Person, err error) {
	if strings.HasPrefix(token, tokenPrefix) {
		p, err = s.find(ctx, "token", "s.read_only, s.name", "s.expires_at > now()", digest(token))
		p.Via = ViaToken
		return p, err
	}
	if s.SharedToken == "" || subtle.ConstantTimeCompare(digest(token), digest(s.SharedToken)) != 1 {
		return p, errNobody
	}
	var on, stale bool
	err = s.Pool.QueryRow(ctx, `SELECT active, coalesce(used_at < now() - interval '1 minute', true) FROM shared_token`).Scan(&on, &stale)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !on {
		return p, errNobody
	}
	if err == nil && stale {
		_, err = s.Pool.Exec(ctx, `UPDATE shared_token SET used_at = now()`)
	}
	return Person{Name: "shared token", Admin: true, Role: "lead", Via: ViaShared}, err
}

type sharedToken struct {
	On       bool       `json:"on"`
	LastUsed *time.Time `json:"last_used"`
}

func (s *Service) shared(ctx context.Context) (t sharedToken, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT active, used_at FROM shared_token`).Scan(&t.On, &t.LastUsed)
	t.On = t.On && s.SharedToken != ""
	return t, err
}

// token is a token as the api shows it.
type token struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	ReadOnly  bool       `json:"read_only"`
	ExpiresAt time.Time  `json:"expires_at"`
	LastUsed  *time.Time `json:"last_used"`
	CreatedAt time.Time  `json:"created_at"`
}

const tokenCols = `id, name, read_only, expires_at, used_at, created_at`

// Tokens serves GET /v1/tokens: a person's own, for Admins with ?account= those of another account.
func (s *Service) Tokens(w http.ResponseWriter, r *http.Request) {
	p := From(r.Context())
	id := p.ID
	if v := r.URL.Query().Get("account"); v != "" {
		var err error
		if id, err = strconv.ParseInt(v, 10, 64); err != nil {
			fail(w, errNotFound)
			return
		}
	}
	if id != p.ID && !p.Admin {
		fail(w, errRole)
		return
	}
	rows, _ := s.Pool.Query(r.Context(), `SELECT `+tokenCols+` FROM token WHERE account_id = $1 ORDER BY id DESC`, id)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[token])
	if err != nil {
		fail(w, err)
		return
	}
	web.JSON(w, http.StatusOK, map[string]any{"tokens": all})
}

var (
	errDays   = refusal{http.StatusBadRequest, "days must be 1 to 365"}
	errOnlyCI = refusal{http.StatusConflict, "you can make a token for yourself or for an account for CI only"}
	errOff    = refusal{http.StatusConflict, "this account is switched off"}
)

// NewToken serves POST /v1/tokens. The answer is the only time the token is shown. It needs the password again: a token
// lives on after its maker is signed out everywhere, so a stolen session must not make one.
func (s *Service) NewToken(w http.ResponseWriter, r *http.Request) {
	req := struct {
		Name      string
		Days      int
		ReadOnly  bool  `json:"read_only"`
		AccountID int64 `json:"account_id"`
		Confirm   string
	}{Days: 90, AccountID: From(r.Context()).ID}
	if !read(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	var err error
	if !validName(req.Name) {
		err = errName
	} else if req.Days < 1 || req.Days > 365 {
		err = errDays
	} else {
		_, err = s.confirm(r, req.Confirm)
	}
	if err != nil {
		fail(w, err)
		return
	}
	var out struct {
		token
		Token string `json:"token"`
	}
	out.Token = tokenPrefix + secret()
	own := req.AccountID == From(r.Context()).ID
	err = s.accountChange(r, !own, func(ctx context.Context, tx pgx.Tx) (Line, error) {
		a, err := getAccount(ctx, tx, strconv.FormatInt(req.AccountID, 10))
		if err == nil && !own && !a.CI {
			err = errOnlyCI
		} else if err == nil && !a.Active {
			err = errOff
		}
		if err != nil {
			return Line{}, err
		}
		rows, _ := tx.Query(ctx, `INSERT INTO token (account_id, name, hash, read_only, expires_at) VALUES ($1, $2, $3, $4, now() + make_interval(days => $5))
			RETURNING `+tokenCols, a.ID, req.Name, digest(out.Token), req.ReadOnly, req.Days)
		out.token, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[token])
		return Line{Action: "token.new", Thing: req.Name, Detail: map[string]any{"account": a.Name, "days": req.Days, "read_only": req.ReadOnly}}, err
	})
	if err != nil {
		fail(w, err)
		return
	}
	web.JSON(w, http.StatusCreated, out)
}

// DeleteToken serves DELETE /v1/tokens/{id}: one's own, for Admins any.
func (s *Service) DeleteToken(w http.ResponseWriter, r *http.Request) {
	missing := refusal{http.StatusNotFound, "token not found"}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, missing)
		return
	}
	err = s.accountChange(r, false, func(ctx context.Context, tx pgx.Tx) (Line, error) {
		var name, account string
		err := tx.QueryRow(ctx, `DELETE FROM token t USING account a WHERE t.id = $1 AND a.id = t.account_id
			AND (a.id = $2 OR (SELECT admin FROM account WHERE id = $2)) RETURNING t.name, a.name`, id, From(ctx).ID).Scan(&name, &account)
		if errors.Is(err, pgx.ErrNoRows) {
			err = missing
		}
		return Line{Action: "token.delete", Thing: name, Detail: map[string]any{"account": account}}, err
	})
	if err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SetSharedToken serves PUT /v1/shared-token. It counts at the next request.
func (s *Service) SetSharedToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		On      *bool
		Confirm string
	}
	if !read(w, r, &req) {
		return
	}
	var err error
	if req.On == nil {
		err = refusal{http.StatusBadRequest, "on must be true or false"}
	} else if *req.On && s.SharedToken == "" {
		err = refusal{http.StatusConflict, "there is no shared token: BERITE_API_TOKEN isn't set"}
	} else if *req.On {
		_, err = s.confirm(r, req.Confirm)
	}
	if err == nil {
		err = s.accountChange(r, true, func(ctx context.Context, tx pgx.Tx) (Line, error) {
			tag, err := tx.Exec(ctx, `UPDATE shared_token SET active = $1 WHERE active <> $1`, *req.On)
			if err != nil || tag.RowsAffected() == 0 {
				return Line{}, err
			}
			return Line{Action: map[bool]string{true: "shared_token.on", false: "shared_token.off"}[*req.On], Thing: "shared token"}, nil
		})
	}
	if err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
