package auth

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/web"
)

// Line is one line of the log. No password, token, link, note or content of a file belongs in it.
type Line struct {
	// who did it and how he got in. Without Via, Change takes all three from the context
	Account int64 // 0 = nobody with an account
	Who     string
	Via     string // session, token <name>, shared token, MCP, chat, webhook, link or server

	Action string // such as account.new
	Thing  string // what the app shows
	Detail map[string]any
}

// by makes l what p did.
func (l *Line) by(p Person) {
	l.Account, l.Who, l.Via = p.ID, p.Name, p.Via
	switch {
	case p.Via == ViaShared:
		l.Via = "shared token"
	case p.Via == ViaToken:
		l.Via = "token " + p.Token
	case p.Token != "": // MCP: which token to delete if this wasn't him
		if l.Detail == nil {
			l.Detail = map[string]any{}
		}
		l.Detail["token"] = p.Token
	}
}

// Change runs fn and writes the line it returns in the same transaction: no change without its line. The line also goes
// to the process's output, which nobody can change through Berite. fn returns a line without Action if nothing changed.
func Change(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) (Line, error)) error {
	return Changes(ctx, pool, func(tx pgx.Tx) ([]Line, error) {
		l, err := fn(tx)
		if l.Action == "" {
			return nil, err
		}
		return []Line{l}, err
	})
}

// Changes is Change for more than one line.
func Changes(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) ([]Line, error)) error {
	var lines []Line
	var details [][]byte
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) (err error) {
		if lines, err = fn(tx); err != nil {
			return err
		}
		for i := range lines {
			l, detail := &lines[i], []byte("{}")
			if l.Via == "" {
				l.by(From(ctx))
			}
			if l.Detail != nil {
				if detail, err = json.Marshal(l.Detail); err != nil {
					return err
				}
			}
			if _, err = tx.Exec(ctx, `INSERT INTO audit (account_id, who, via, action, thing, detail) VALUES (nullif($1, 0::bigint), $2, $3, $4, $5, $6)`,
				l.Account, l.Who, l.Via, l.Action, l.Thing, detail); err != nil {
				return err
			}
			details = append(details, detail)
		}
		return nil
	})
	if err == nil {
		for i, l := range lines {
			slog.Info("audit", "who", l.Who, "via", l.Via, "action", l.Action, "thing", l.Thing, "detail", string(details[i]))
		}
	}
	return err
}

// Prune removes the lines that are over a year old. Only the worker may.
func Prune(ctx context.Context, pool *pgxpool.Pool) {
	var n int64
	if err := pool.QueryRow(ctx, `SELECT audit_prune()`).Scan(&n); err != nil && ctx.Err() == nil {
		slog.Error("old lines of the log not removed", "err", err)
	} else if n > 0 {
		slog.Info("lines of the log over a year old removed", "n", n)
	}
}

// Audit serves GET /v1/audit?before=&limit=&account=&action=, newest first. account is who did it.
func (s *Service) Audit(w http.ResponseWriter, r *http.Request) {
	limit, where, args := 100, "true", []any{}
	and := func(cond string, v any) {
		args = append(args, v)
		where += " AND " + cond + strconv.Itoa(len(args))
	}
	for name, v := range r.URL.Query() {
		var bad string
		n, err := strconv.ParseInt(v[0], 10, 64)
		switch name {
		case "limit": // a line about 1,000 findings has 8 KB
			if limit = int(n); err != nil || n < 1 || n > 100 {
				bad = "limit must be an integer 1-100"
			}
		case "before", "account":
			if err != nil || n < 1 {
				bad = name + " must be a positive integer id"
			}
			if name == "before" {
				and("id < $", n)
			} else {
				and("account_id = $", n)
			}
		case "action":
			if !ValidName(v[0]) { // the database refuses some characters
				bad = "action must be one of the log's, such as scan.start"
			}
			and("action = $", v[0])
		default:
			bad = "unknown parameter"
		}
		if bad != "" {
			Fail(w, refusal{http.StatusBadRequest, bad})
			return
		}
	}
	type line struct {
		ID     int64           `json:"id"`
		At     time.Time       `json:"at"`
		Who    string          `json:"who"`
		Via    string          `json:"via"`
		Action string          `json:"action"`
		Thing  string          `json:"thing"`
		Detail json.RawMessage `json:"detail"`
	}
	rows, _ := s.Pool.Query(r.Context(), `SELECT id, at, who, via, action, thing, detail FROM audit WHERE `+where+` ORDER BY id DESC LIMIT `+strconv.Itoa(limit), args...)
	lines, err := pgx.CollectRows(rows, pgx.RowToStructByPos[line])
	if err != nil {
		Fail(w, err)
		return
	}
	web.JSON(w, http.StatusOK, map[string]any{"lines": lines})
}

// fails are the wrong passwords for one account since the first one.
type fails struct {
	name  string
	first time.Time
	n     int
}

// failed remembers a wrong password for the log. Account 0 is all unknown names together: the name is left out, because
// people type their password there by mistake.
func (s *Service) failed(account int64, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fails[account]
	if f == nil {
		f = &fails{name: name, first: time.Now()}
		s.fails[account] = f
	}
	f.n++
}

// takeFails removes and returns those whose first wrong password is at least age old.
func (s *Service) takeFails(age time.Duration) map[int64]*fails {
	s.mu.Lock()
	defer s.mu.Unlock()
	due := map[int64]*fails{}
	for id, f := range s.fails {
		if time.Since(f.first) >= age {
			due[id] = f
			delete(s.fails, id)
		}
	}
	return due
}

// logFails writes one line per account for those takeFails returns, with the number of tries.
func (s *Service) logFails(ctx context.Context, age time.Duration) {
	for id, f := range s.takeFails(age) {
		thing := f.name
		if id == 0 {
			thing = "unknown names"
		}
		if err := Change(ctx, s.Pool, func(pgx.Tx) (Line, error) {
			return Line{Via: "session", Action: "session.fail", Thing: thing, Detail: map[string]any{"tries": f.n, "since": f.first.UTC().Format(time.RFC3339)}}, nil
		}); err != nil {
			slog.Error("wrong passwords not in the log", "account", thing, "tries", f.n, "err", err)
		}
	}
}

// Run writes the lines about wrong passwords until ctx ends, then those that are still open.
func (s *Service) Run(ctx context.Context) {
	for t := time.NewTicker(time.Minute); ; {
		select {
		case <-ctx.Done():
			t.Stop()
			end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			s.logFails(end, 0)
			return
		case <-t.C:
			s.logFails(ctx, tryWindow)
		}
	}
}
