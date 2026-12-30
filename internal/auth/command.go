package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"
)

var errUsage = errors.New(`usage: berite admin <name>      make <name> an Admin and print a link to choose a password
       berite admin --list      all accounts, Admins first, and all tokens
       berite admin --signout   sign everybody out, end all tokens and open links, switch the shared token off`)

// Command is `berite admin`: for whoever has a shell on the server, without signing in. The link goes to out only.
func (s *Service) Command(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 1 {
		return errUsage
	}
	switch name := args[0]; {
	case name == "--list":
		return s.list(ctx, out)
	case name == "--signout":
		return s.signOutEverybody(ctx, out)
	case strings.HasPrefix(name, "-"):
		return errUsage
	case !validName(name):
		return errName
	default:
		return s.makeAdmin(ctx, name, out)
	}
}

func (s *Service) makeAdmin(ctx context.Context, name string, out io.Writer) error {
	var link string
	var expires time.Time
	err := Change(ctx, s.Pool, func(tx pgx.Tx) (Line, error) {
		if err := lockAccounts(ctx, tx); err != nil {
			return Line{}, err
		}
		var id int64
		action := "account.change"
		// unlocked_at ends a waiting time after wrong passwords: the counters are in the running api, which reads this
		err := tx.QueryRow(ctx, `UPDATE account SET admin = true, active = true, unlocked_at = now()
			WHERE lower(name COLLATE pg_c_utf8) = lower($1 COLLATE pg_c_utf8) AND NOT ci RETURNING id, name`, name).Scan(&id, &name)
		if errors.Is(err, pgx.ErrNoRows) {
			action = "account.new"
			id, err = addAccount(ctx, tx, name, "viewer", true, false)
		}
		if err == nil {
			link, expires, err = s.newLink(ctx, tx, id)
		}
		return Line{Who: "server", Via: "server", Action: action, Thing: name, Detail: map[string]any{"admin": true, "active": true, "link": true}}, err
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s is an Admin. Open this link to choose a password. It works once, until %s:\n\n%s\n", name, clock(&expires), link)
	return nil
}

func clock(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func (s *Service) list(ctx context.Context, out io.Writer) error {
	rows, _ := s.Pool.Query(ctx, accountSQL+` ORDER BY a.admin DESC, lower(a.name COLLATE pg_c_utf8)`)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[account])
	if err != nil {
		return err
	}
	t := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, "NAME\tROLE\tSTATE\tLAST SIGN-IN\tCREATED")
	for _, a := range all {
		role, state := a.Role, "on"
		if a.Admin {
			role = "Admin"
		}
		switch {
		case !a.Active:
			state = "switched off"
		case a.CI:
			state = "for CI"
		case !a.HasPassword:
			state = "no password yet"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", a.Name, role, state, clock(a.LastSignIn), clock(&a.CreatedAt))
	}
	fmt.Fprintln(t, "\nTOKEN\tACCOUNT\tMAY\tLAST USE\tENDS")
	rows, _ = s.Pool.Query(ctx, `SELECT t.name, a.name, t.read_only, t.used_at, t.expires_at FROM token t JOIN account a ON a.id = t.account_id
		ORDER BY lower(a.name COLLATE pg_c_utf8), t.id`)
	var name, account string
	var readOnly bool
	var used, ends *time.Time
	if _, err := pgx.ForEachRow(rows, []any{&name, &account, &readOnly, &used, &ends}, func() error {
		_, err := fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", name, account, map[bool]string{true: "read", false: "all its account may"}[readOnly], clock(used), clock(ends))
		return err
	}); err != nil {
		return err
	}
	shared, err := s.shared(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(t, "\nThe shared token (BERITE_API_TOKEN) is %s. Last use: %s\n", map[bool]string{true: "on", false: "off"}[shared.On], clock(shared.LastUsed))
	return t.Flush()
}

func (s *Service) signOutEverybody(ctx context.Context, out io.Writer) error {
	ended := map[string]any{}
	err := Change(ctx, s.Pool, func(tx pgx.Tx) (Line, error) {
		if err := lockAccounts(ctx, tx); err != nil {
			return Line{}, err
		}
		for _, table := range []string{"link", "session", "known_browser", "token"} {
			tag, err := tx.Exec(ctx, `DELETE FROM `+table)
			if err != nil {
				return Line{}, err
			}
			ended[table] = tag.RowsAffected()
		}
		tag, err := tx.Exec(ctx, `UPDATE shared_token SET active = false WHERE active`)
		if err != nil {
			return Line{}, err
		}
		ended["shared_token"] = tag.RowsAffected() > 0
		return Line{Who: "server", Via: "server", Action: "session.end", Thing: "everybody", Detail: ended}, nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Ended: %d sessions, %d tokens and %d open links. %d browsers count as new ones. The shared token is off.\n",
		ended["session"], ended["token"], ended["link"], ended["known_browser"])
	return nil
}
