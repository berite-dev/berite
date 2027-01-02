package db

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Needs a throwaway Postgres with the berite_api/berite_worker roles (docs/contribute).
// Pins the runtime roles' grants: a migration that widens or narrows them must update this test.
func TestRuntimeGrants(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, pool); err != nil {
		t.Fatal(err)
	}
	rows, _ := pool.Query(ctx, `SELECT grantee || ' ' || table_name || ' ' || privilege_type FROM information_schema.role_table_grants
		WHERE grantee IN ('berite_api', 'berite_worker') ORDER BY 1`)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"berite_api account INSERT", "berite_api account SELECT", "berite_api account UPDATE", "berite_api ai_result SELECT", "berite_api audit SELECT",
		"berite_api chat_state SELECT", "berite_api cloud_provider SELECT",
		"berite_api connection INSERT", "berite_api connection SELECT", "berite_api connection_hook DELETE", "berite_api connection_hook INSERT", "berite_api connection_hook SELECT", "berite_api connection_hook UPDATE",
		"berite_api connection_key SELECT", "berite_api connection_login DELETE", "berite_api connection_login INSERT", "berite_api connection_state SELECT", "berite_api env_state SELECT", "berite_api env_takeover SELECT",
		"berite_api finding SELECT", "berite_api finding_source SELECT", "berite_api git_provider SELECT",
		"berite_api hook_delivery DELETE", "berite_api hook_delivery INSERT", "berite_api hook_delivery SELECT", "berite_api import_component INSERT", "berite_api import_result INSERT",
		"berite_api known_address SELECT", "berite_api known_browser DELETE", "berite_api known_browser INSERT", "berite_api known_browser SELECT", "berite_api known_browser UPDATE",
		"berite_api link DELETE", "berite_api link INSERT", "berite_api link SELECT", "berite_api link UPDATE",
		"berite_api membership DELETE", "berite_api membership INSERT", "berite_api membership SELECT", "berite_api membership UPDATE",
		"berite_api openproject_send SELECT", "berite_api openproject_state SELECT", "berite_api registry_state SELECT",
		"berite_api repo DELETE", "berite_api repo INSERT", "berite_api repo SELECT", "berite_api scan INSERT", "berite_api scan SELECT",
		"berite_api schema_migrations SELECT", "berite_api session DELETE", "berite_api session INSERT", "berite_api session SELECT", "berite_api session UPDATE", "berite_api shared_token SELECT",
		"berite_api taiga_send SELECT", "berite_api taiga_state SELECT",
		"berite_api team DELETE", "berite_api team INSERT", "berite_api team SELECT", "berite_api team UPDATE", "berite_api token DELETE", "berite_api token INSERT", "berite_api token SELECT",
		"berite_api vex_document DELETE", "berite_api vex_document INSERT", "berite_api vex_document SELECT",
		"berite_api vex_statement DELETE", "berite_api vex_statement INSERT", "berite_api vex_statement SELECT", "berite_api vulndb_state SELECT",
		"berite_worker ai_result INSERT", "berite_worker ai_result SELECT", "berite_worker ai_result UPDATE",
		"berite_worker chat_state INSERT", "berite_worker chat_state SELECT", "berite_worker chat_state UPDATE",
		"berite_worker cloud_provider INSERT", "berite_worker cloud_provider SELECT", "berite_worker cloud_provider UPDATE",
		"berite_worker connection INSERT", "berite_worker connection SELECT", "berite_worker connection_hook INSERT", "berite_worker connection_key INSERT", "berite_worker connection_key SELECT",
		"berite_worker connection_login DELETE", "berite_worker connection_login INSERT", "berite_worker connection_login SELECT", "berite_worker connection_login UPDATE",
		"berite_worker connection_state DELETE", "berite_worker connection_state INSERT", "berite_worker connection_state SELECT", "berite_worker connection_state UPDATE", "berite_worker env_state INSERT", "berite_worker env_state SELECT", "berite_worker env_state UPDATE", "berite_worker env_takeover INSERT", "berite_worker env_takeover SELECT",
		"berite_worker finding DELETE", "berite_worker finding INSERT", "berite_worker finding SELECT", "berite_worker finding UPDATE",
		"berite_worker finding_source INSERT", "berite_worker finding_source SELECT", "berite_worker finding_source UPDATE",
		"berite_worker git_provider INSERT", "berite_worker git_provider SELECT", "berite_worker git_provider UPDATE",
		"berite_worker hook_delivery DELETE", "berite_worker hook_delivery INSERT", "berite_worker hook_delivery SELECT",
		"berite_worker import_component DELETE", "berite_worker import_component SELECT", "berite_worker import_result DELETE", "berite_worker import_result SELECT",
		"berite_worker job DELETE", "berite_worker job INSERT", "berite_worker job SELECT", "berite_worker job UPDATE",
		"berite_worker known_address INSERT", "berite_worker known_address SELECT", "berite_worker membership SELECT",
		"berite_worker openproject_send SELECT", "berite_worker openproject_send UPDATE", "berite_worker openproject_state INSERT",
		"berite_worker openproject_state SELECT", "berite_worker openproject_state UPDATE",
		"berite_worker registry_state INSERT", "berite_worker registry_state SELECT", "berite_worker registry_state UPDATE", "berite_worker repo SELECT",
		"berite_worker scan INSERT", "berite_worker scan SELECT", "berite_worker scan UPDATE", "berite_worker schema_migrations SELECT",
		"berite_worker taiga_send SELECT", "berite_worker taiga_send UPDATE", "berite_worker taiga_state INSERT",
		"berite_worker taiga_state SELECT", "berite_worker taiga_state UPDATE", "berite_worker team SELECT",
		"berite_worker vex_document SELECT", "berite_worker vex_statement SELECT",
		"berite_worker vulndb_state INSERT", "berite_worker vulndb_state SELECT", "berite_worker vulndb_state UPDATE",
	}
	if !slices.Equal(got, want) {
		t.Errorf("grants:\n got %s\nwant %s", strings.Join(got, ", "), strings.Join(want, ", "))
	}
	// Rekey deletes duplicate findings as the worker: their finding_source rows cascade without a DELETE grant.
	rollback := errors.New("rollback")
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var sid, fid int64
		if err := tx.QueryRow(ctx, "INSERT INTO scan (path, scanner) VALUES ('/grants-test', 'x') RETURNING id").Scan(&sid); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id)
			VALUES ($2, '/grants-test', 'secret', 'x', 'r', 't', 'f', 'high', $1) RETURNING id`, sid, fmt.Sprint("grants-test-", sid)).Scan(&fid); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO finding_source (finding_id, scanner, rule_id, last_seen_scan_id) VALUES ($1, 'x', 'r', $2)", fid, sid); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE berite_worker"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM finding WHERE id = $1", fid); err != nil {
			return err
		}
		return rollback
	})
	if err != rollback {
		t.Errorf("worker deleting a finding with a source row: %v", err)
	}
	// The api enqueues with kind, payload and max_attempts only, and no row can hold a negative attempt count.
	rows, _ = pool.Query(ctx, `SELECT column_name FROM information_schema.column_privileges
		WHERE grantee = 'berite_api' AND table_name = 'job' AND privilege_type = 'INSERT' ORDER BY 1`)
	if cols, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || !slices.Equal(cols, []string{"kind", "max_attempts", "payload"}) {
		t.Errorf("api INSERT columns on job: %v %v", cols, err)
	}
	// The api asks the model through the worker: it never writes the tokens or the time the monthly AI cap sums.
	rows, _ = pool.Query(ctx, `SELECT column_name FROM information_schema.column_privileges
		WHERE grantee = 'berite_api' AND table_name = 'ai_result' AND privilege_type = 'INSERT' ORDER BY 1`)
	if cols, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || !slices.Equal(cols, []string{"action", "finding_id", "model", "scan_id"}) {
		t.Errorf("api INSERT columns on ai_result: %v %v", cols, err)
	}
	// and no role's row can lower that sum: a CHECK, checked before the foreign key
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE berite_worker"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO ai_result (finding_id, action, model, scan_id, prompt_tokens, completion_tokens) VALUES (-1, 'explain', 'm', -1, -9, 0)")
		return err
	})
	if pe := (*pgconn.PgError)(nil); !errors.As(err, &pe) || pe.Code != "23514" {
		t.Errorf("worker inserting negative ai_result tokens: %v, want a check violation", err)
	}
	// The api sends and retries: it never writes the worker's result (status sent, work package or issue, link, sent_at).
	for _, table := range []string{"openproject_send", "taiga_send"} {
		rows, _ = pool.Query(ctx, `SELECT column_name FROM information_schema.column_privileges
			WHERE grantee = 'berite_api' AND table_name = $1 AND privilege_type = 'INSERT' ORDER BY 1`, table)
		if cols, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || !slices.Equal(cols, []string{"finding_id", "project_id", "project_name"}) {
			t.Errorf("api INSERT columns on %s: %v %v", table, cols, err)
		}
		rows, _ = pool.Query(ctx, `SELECT column_name FROM information_schema.column_privileges
			WHERE grantee = 'berite_api' AND table_name = $1 AND privilege_type = 'UPDATE' ORDER BY 1`, table)
		if cols, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil ||
			!slices.Equal(cols, []string{"again", "error", "message", "project_id", "project_name", "requested_at", "status"}) {
			t.Errorf("api UPDATE columns on %s: %v %v", table, cols, err)
		}
	}
	for sql, want := range map[string]string{
		"INSERT INTO job (kind, payload, max_attempts) VALUES ('grants-test', '{}', 1)":  "",
		"INSERT INTO job (kind, payload, attempts) VALUES ('grants-test', '{}', -1)":     "42501", // permission denied
		"INSERT INTO job (kind, payload, max_attempts) VALUES ('grants-test', '{}', 0)":  "23514", // check violation
		"INSERT INTO job (kind, payload, max_attempts) VALUES ('grants-test', '{}', 11)": "23514",

		// the api can't insert a send as sent with a link
		"INSERT INTO openproject_send (finding_id, status, url) VALUES (1, 'sent', 'https://x.test/7')": "42501",
		"INSERT INTO taiga_send (finding_id, status, url) VALUES (1, 'sent', 'https://x.test/7')":       "42501",

		// the api can't write the AI cap's count: negative tokens, or a row dated in the future
		"INSERT INTO ai_result (finding_id, action, model, scan_id, status, prompt_tokens, completion_tokens) VALUES (1, 'explain', 'm', 1, 'failed', -9000000000000000000, 0)": "42501",
		"INSERT INTO ai_result (finding_id, action, model, scan_id, created_at) VALUES (1, 'explain', 'm', 1, '9999-01-01Z')":                                                   "42501",
	} {
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SET LOCAL ROLE berite_api"); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, sql); err != nil {
				return err
			}
			return rollback
		})
		code, pe := "", (*pgconn.PgError)(nil)
		if errors.As(err, &pe) {
			code = pe.Code
		} else if err != rollback {
			code = err.Error()
		}
		if code != want {
			t.Errorf("as berite_api: %s: %v, want code %q", sql, err, want)
		}
	}
}

// The log: both roles add lines with the database's time, and neither can change, delete, empty or back-date it. Only the
// worker removes lines, and only those over a year old. The worker never reads a password's hash.
func TestAuditGrants(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	const add, denied = "INSERT INTO audit (who, via, action, thing) VALUES ('w', 'v', 'grants-test', 't')", "42501"
	for _, c := range []struct{ role, sql, code string }{
		{"berite_api", add, ""}, {"berite_worker", add, ""}, {"berite_api", "SELECT * FROM audit", ""}, {"berite_worker", "SELECT * FROM audit", denied},
		{"", "UPDATE audit SET who = 'x'", denied}, {"", "DELETE FROM audit", denied}, {"", "TRUNCATE audit", denied},
		{"", "INSERT INTO audit (at, who, via, action, thing) VALUES ('2020-01-01Z', 'w', 'v', 'grants-test', 't')", denied},
		{"", "INSERT INTO audit (id, who, via, action, thing) OVERRIDING SYSTEM VALUE VALUES (1, 'w', 'v', 'grants-test', 't')", denied},
		{"berite_api", "SELECT audit_prune()", denied}, {"berite_worker", "SELECT audit_prune()", ""},
		{"berite_worker", "SELECT password FROM account", denied}, {"berite_worker", "SELECT * FROM account", denied}, {"berite_worker", "SELECT id, name, admin, active, ci FROM account", ""},
		{"berite_worker", "SELECT * FROM session", denied}, {"berite_worker", "SELECT * FROM link", denied}, {"berite_worker", "SELECT * FROM known_browser", denied},
		{"berite_worker", "SELECT * FROM token", denied}, {"berite_worker", "SELECT * FROM shared_token", denied},
		{"berite_api", "UPDATE token SET used_at = now()", ""}, {"berite_api", "UPDATE token SET expires_at = now()", denied}, {"berite_api", "UPDATE token SET read_only = false", denied},
		{"berite_api", "UPDATE shared_token SET active = false, used_at = now()", ""}, {"berite_api", "DELETE FROM shared_token", denied},
		{"berite_worker", "UPDATE account SET admin = true", denied}, {"berite_api", "DELETE FROM account", denied},
	} {
		roles := []string{c.role}
		if c.role == "" {
			roles = []string{"berite_api", "berite_worker"}
		}
		for _, role := range roles {
			rollback := errors.New("rollback")
			err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+role); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, c.sql); err != nil {
					return err
				}
				return rollback
			})
			code := ""
			if pe, ok := errors.AsType[*pgconn.PgError](err); ok {
				code = pe.Code
			} else if err != rollback {
				code = err.Error()
			}
			if code != c.code {
				t.Errorf("as %s: %s: %v, want code %q", role, c.sql, err, c.code)
			}
		}
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO audit (at, who, via, action, thing) SELECT now() - make_interval(days => d), 'w', 'v', 'grants-test', d::text
			FROM unnest(ARRAY[400, 366, 364, 10]) d; SET LOCAL ROLE berite_worker; SELECT audit_prune(); RESET ROLE`); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, "SELECT thing FROM audit WHERE action = 'grants-test' ORDER BY id")
		if left, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || !slices.Equal(left, []string{"364", "10"}) {
			t.Errorf("after audit_prune: %v %v", left, err)
		}
		return pgx.ErrTxClosed // roll back
	})
	if err != pgx.ErrTxClosed {
		t.Error(err)
	}
}

// The .beriteignore and VEX steps read an asset's findings of one kind whatever their status, and VEX uploads and
// SBOM scans look scans up by path: each has an index, or it reads every finding of the kind or every scan.
func TestAssetIndexes(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	rows, _ := pool.Query(ctx, `SELECT tablename || ' ' || substring(indexdef from 'USING .*$') FROM pg_indexes
		WHERE indexname IN ('finding_asset_kind', 'repo_asset_owner', 'scan_asset_owner', 'scan_path_id') ORDER BY indexname`)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if want := []string{"finding USING btree (asset, kind)", "repo USING btree (asset_owner(url, false))", "scan USING btree (asset_owner(path, (target IS NOT NULL)))", "scan USING btree (path, id)"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("indexes %q %v, want %q", got, err, want)
	}
}

// asset_owner gives two spellings of one thing the same name, and two things never.
func TestAssetOwner(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		asset string
		web   bool
		want  string // "" = NULL
	}{
		{"/code/App", false, "/code/App"}, {"/code/a@b:c", false, "/code/a@b:c"}, {"sbom://Shop 1.0", false, "sbom://Shop 1.0"},
		{"app", false, "cloud:app"}, {"aws", false, "cloud:aws"}, {"app:1.2", false, "image:app"}, {"App:latest", false, "image:app"}, {"docker.io/library/app:1", false, "image:app"},
		{"library/app:1", false, "image:app"}, {"docker.io/team/app:1", false, "image:team/app"}, {"team/app:1", false, "image:team/app"}, {"other/library/app:1", false, "image:other/library/app"},
		{"localhost:5000/app:1", false, "image:localhost:5000/app"}, {"localhost:5000/app@sha256:aa", false, "image:localhost:5000/app"}, {"app:1@sha256:aa", false, "image:app"},
		{"harbor.example.org/tools/api:v2.*", false, "image:harbor.example.org/tools/api"}, {"sha256:aa", false, ""},
		{"https://GitHub.com/Team/App", false, "https://github.com/team/app"}, {"https://github.com/team/app.git", false, "https://github.com/team/app"}, {"https://github.com/team/app/", false, "https://github.com/team/app"},
		{"https://github.com/team/app@feature/x#1", false, "https://github.com/team/app"}, {"https://github.com/team/app#pr/7", false, "https://github.com/team/app"},
		{"https://github.com/team/app2", false, "https://github.com/team/app2"},
		{"http://Shop.example.org:3000/cart?x=1", true, "http://shop.example.org:3000"}, {"https://shop.example.org", true, "https://shop.example.org"}, {"shop", true, ""},
	} {
		var got *string
		if err := pool.QueryRow(ctx, "SELECT asset_owner($1, $2)", c.asset, c.web).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got == nil && c.want != "" || got != nil && *got != c.want {
			t.Errorf("asset_owner(%q, %v) = %v, want %q", c.asset, c.web, got, c.want)
		}
	}
}

// Saved logins: the api's role puts a lock in and never gets one out, not in a result, not through what another statement
// does with it, and not in an error. It can't write what the worker tells it either.
func TestConnectionGrants(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	// try runs sql as role on three connections with the numbers -1 to -3, all with the same lock, and rolls back. out is
	// everything the role gets to see: each value and every part of the error.
	const marker = "this-stands-for-a-locked-login-of-sixty-or-more-bytes-in-the-table"
	try := func(role, sql string) (code, out string) {
		t.Helper()
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO connection (id, kind, name, settings) OVERRIDING SYSTEM VALUE SELECT -n, 'gitlab', 'grants-test-' || n, '{}' FROM generate_series(1, 3) n;
				INSERT INTO connection_login (connection_id, sealed, key_name, login_set) SELECT -n, '`+marker+`', 'k', true FROM generate_series(1, 3) n;
				INSERT INTO connection (id, kind, name, settings) OVERRIDING SYSTEM VALUE VALUES (-4, 'gitlab', 'grants-test-4', '{}');
				INSERT INTO connection_key (name, public) VALUES ('grants-test', decode(repeat('07', 32), 'hex')); INSERT INTO known_address VALUES ('grants-test');
				INSERT INTO env_takeover (name, connection_id, address, lines, key_name) VALUES ('grants-test', -1, 'a', '{}', 'k'); INSERT INTO connection_state (connection_id, saved_at, answer) VALUES (-1, now(), 'works');
				INSERT INTO env_state (kind, used, settings) VALUES ('grants-test', true, '{}');
				INSERT INTO connection_hook (connection_id, secret) VALUES (-1, 'made-up'); ANALYZE connection_login; SET LOCAL ROLE `+role); err != nil {
				t.Fatal(err)
			}
			rows, err := tx.Query(ctx, sql, pgx.QueryExecModeSimpleProtocol)
			for err == nil && rows.Next() {
				for _, v := range rows.RawValues() {
					out += string(v) + "|"
				}
			}
			if err == nil {
				err = rows.Err()
			}
			if err == nil {
				err = pgx.ErrTxClosed // roll back
			}
			return err
		})
		if e, ok := errors.AsType[*pgconn.PgError](err); ok {
			return e.Code, out + fmt.Sprintf("%+v", *e)
		} else if err != pgx.ErrTxClosed {
			t.Errorf("as %s: %s: %v", role, sql, err)
		}
		return "", out
	}
	shows := func(out string) bool {
		return strings.Contains(out, marker[:12]) || strings.Contains(out, fmt.Sprintf("%x", marker[:12]))
	}
	const stats, denied = `SELECT most_common_vals::text FROM pg_stats WHERE tablename = 'connection_login' AND attname = 'sealed'`, "42501"
	for _, sql := range []string{`SELECT sealed FROM connection_login`, stats} {
		if _, out := try("berite_worker", sql); !shows(out) {
			t.Errorf("the worker must read the lock, or this test finds nothing: %s: %s", sql, out)
		}
	}

	const one, insert = ` WHERE connection_id = -1`, `INSERT INTO connection_login (connection_id, sealed, key_name, login_set) VALUES (-1, 'new', 'k', true) `
	for _, c := range []struct{ role, sql, code string }{
		// what it needs
		{"berite_api", `UPDATE connection_login SET sealed = 'new', key_name = 'k', login_set = false, saved_at = now()` + one, ""},
		{"berite_api", strings.Replace(insert, "-1", "-4", 1), ""}, {"berite_api", `DELETE FROM connection_login` + one, ""},
		{"berite_api", `SELECT connection_id, key_name, login_set, saved_at FROM connection_login`, ""}, {"berite_api", stats, ""},
		// reading it
		{"berite_api", `SELECT sealed FROM connection_login`, denied}, {"berite_api", `SELECT * FROM connection_login`, denied}, {"berite_api", `SELECT l::text FROM connection_login l`, denied},
		{"berite_api", `SELECT to_jsonb(l) FROM connection_login l`, denied}, {"berite_api", `SELECT octet_length(sealed) FROM connection_login`, denied},
		{"berite_api", `SELECT connection_id FROM connection_login WHERE sealed > 't'`, denied}, {"berite_api", `SELECT connection_id FROM connection_login ORDER BY sealed`, denied},
		{"berite_api", `SELECT c.id FROM connection c JOIN connection_login l ON l.sealed = 'x'`, denied}, {"berite_api", `COPY connection_login TO STDOUT`, denied}, {"berite_api", `COPY connection_login (sealed) TO STDOUT`, denied},
		{"berite_api", `CREATE TEMP TABLE x AS SELECT sealed FROM connection_login`, denied}, {"berite_api", `SELECT stavalues1::text FROM pg_statistic`, denied},
		// through a change
		{"berite_api", `UPDATE connection_login SET key_name = 'k'` + one + ` RETURNING sealed`, denied}, {"berite_api", `UPDATE connection_login SET sealed = 'new'` + one + ` RETURNING old.sealed`, denied},
		{"berite_api", `UPDATE connection_login SET sealed = 'new'` + one + ` RETURNING *`, denied}, {"berite_api", `DELETE FROM connection_login` + one + ` RETURNING sealed`, denied},
		{"berite_api", `UPDATE connection_login SET key_name = encode(sealed, 'escape')`, denied}, {"berite_api", `UPDATE connection_login SET sealed = sealed || 'x'`, denied},
		{"berite_api", `UPDATE connection SET name = encode(l.sealed, 'escape') FROM connection_login l WHERE l.connection_id = id`, denied}, {"berite_api", `DELETE FROM connection_login WHERE sealed = 'x'`, denied},
		{"berite_api", insert + `ON CONFLICT (connection_id) DO UPDATE SET sealed = EXCLUDED.sealed`, denied}, {"berite_api", insert + `ON CONFLICT (connection_id) DO UPDATE SET key_name = 'x' RETURNING sealed`, denied},
		{"berite_api", insert + `ON CONFLICT (connection_id) DO UPDATE SET key_name = encode(connection_login.sealed, 'escape')`, denied}, {"berite_api", insert + `ON CONFLICT (connection_id) DO SELECT RETURNING sealed`, denied},
		{"berite_api", `MERGE INTO connection_login l USING connection c ON l.connection_id = c.id WHEN MATCHED THEN UPDATE SET key_name = encode(l.sealed, 'escape')`, denied},
		{"berite_api", `MERGE INTO connection_login l USING connection c ON l.connection_id = c.id WHEN MATCHED THEN DELETE RETURNING l.sealed`, denied},
		// through an error's text: each of these fails on a row that holds the lock
		{"berite_api", insert, "23505"}, {"berite_api", `UPDATE connection_login SET key_name = NULL`, "23502"}, {"berite_api", `UPDATE connection_login SET saved_at = NULL`, "23502"},
		{"berite_api", `UPDATE connection_login SET sealed = NULL`, "23502"}, {"berite_api", `UPDATE connection_login SET sealed = decode(repeat('00', 262145), 'hex')`, "23514"},
		{"berite_api", `UPDATE connection_login SET key_name = (1 / (connection_id + 1))::text`, "22012"},
		// giving itself the right, or the lock to another connection
		{"berite_api", `ALTER TABLE connection_login OWNER TO berite_api`, denied},
		{"berite_api", `CREATE TRIGGER x AFTER UPDATE ON connection_login FOR EACH ROW EXECUTE FUNCTION suppress_redundant_updates_trigger()`, denied},
		{"berite_api", `UPDATE connection_login SET connection_id = -4` + one, denied},

		// the api: what only the worker says
		{"berite_api", `INSERT INTO connection_key (name, public) VALUES ('x', sha256('x'))`, denied}, {"berite_api", `UPDATE connection_key SET public = sha256('x')`, denied}, {"berite_api", `DELETE FROM connection_key`, denied},
		{"berite_api", `INSERT INTO known_address VALUES ('x')`, denied}, {"berite_api", `UPDATE known_address SET address = 'x'`, denied}, {"berite_api", `DELETE FROM known_address`, denied},
		{"berite_api", `INSERT INTO env_takeover (name, connection_id, address, lines, key_name) VALUES ('x', -1, 'a', '{}', 'k')`, denied}, {"berite_api", `UPDATE env_takeover SET lines = '{}'`, denied}, {"berite_api", `DELETE FROM env_takeover`, denied},
		{"berite_api", `INSERT INTO env_state (kind, used, settings) VALUES ('x', true, '{}')`, denied}, {"berite_api", `UPDATE env_state SET used = true`, denied}, {"berite_api", `DELETE FROM env_state`, denied}, {"berite_api", `UPDATE known_address SET told_at = now()`, denied},
		{"berite_api", `INSERT INTO connection_state (connection_id, saved_at, answer) VALUES (-2, now(), 'works')`, denied}, {"berite_api", `UPDATE connection_state SET answer = 'works'`, denied}, {"berite_api", `DELETE FROM connection_state`, denied},
		{"berite_api", `TRUNCATE connection_key`, denied}, {"berite_api", `TRUNCATE known_address`, denied}, {"berite_api", `TRUNCATE env_takeover`, denied}, {"berite_api", `SELECT setval('connection_key_id_seq', 1)`, denied},
		{"berite_api", `SELECT k.public, a.address, e.name, s.answer, v.state FROM connection_key k, known_address a, env_takeover e, connection_state s, env_state v`, ""},
		// a repository's connection, never its address: that is its findings' asset
		{"berite_api", `UPDATE repo SET connection_id = -1`, ""}, {"berite_api", `UPDATE repo SET url = 'x'`, denied}, {"berite_worker", `UPDATE repo SET connection_id = -1`, ""}, {"berite_worker", `UPDATE repo SET url = 'x'`, denied}, {"berite_worker", `DELETE FROM repo`, denied},
		// the row stays what it is
		{"berite_api", `UPDATE connection SET kind = 'gitea'`, denied}, {"berite_api", `DELETE FROM connection`, denied}, {"berite_api", `UPDATE connection SET settings = '[]'`, "23514"},

		// the worker
		{"berite_worker", `UPDATE connection_login SET sealed = 'new', key_name = 'k2'`, ""}, {"berite_worker", strings.Replace(insert, "-1", "-4", 1), ""}, {"berite_worker", `DELETE FROM connection_login`, ""},
		{"berite_worker", `INSERT INTO connection (kind, name, settings) VALUES ('gitlab', 'grants-test', '{}') RETURNING id`, ""}, {"berite_worker", `UPDATE connection SET settings = '{}'`, denied}, {"berite_worker", `DELETE FROM connection`, denied},
		{"berite_worker", `INSERT INTO connection_hook (connection_id, secret) VALUES (-2, 'x')`, ""}, {"berite_worker", `SELECT * FROM connection_hook`, denied},
		{"berite_worker", `INSERT INTO connection_state (connection_id, saved_at, answer) VALUES (-1, now(), 'refused') ON CONFLICT (connection_id) DO UPDATE SET saved_at = EXCLUDED.saved_at, checked_at = now(), answer = EXCLUDED.answer`, ""},
		{"berite_worker", `INSERT INTO connection_state (connection_id, saved_at, answer) VALUES (-2, now(), 'text of a server')`, "23514"},
		{"berite_worker", `INSERT INTO connection_key (name, public) VALUES ('x', sha256('x')), ('', NULL)`, ""}, {"berite_worker", `UPDATE connection_key SET name = 'x'`, denied}, {"berite_worker", `DELETE FROM connection_key`, denied},
		{"berite_worker", `INSERT INTO known_address VALUES ('x') ON CONFLICT DO NOTHING RETURNING address`, ""}, {"berite_worker", `DELETE FROM known_address`, denied},
		{"berite_worker", `UPDATE known_address SET told_at = now()`, ""}, {"berite_worker", `UPDATE known_address SET address = 'x'`, denied},
		{"berite_worker", `INSERT INTO env_takeover (name, connection_id, address, lines, key_name) VALUES ('x', -1, 'a', '{}', 'k')`, ""}, {"berite_worker", `DELETE FROM env_takeover`, denied},
		{"berite_worker", `UPDATE env_takeover SET lines = '{}', key_name = 'k2'`, ""}, {"berite_worker", `UPDATE env_takeover SET connection_id = -2`, denied}, {"berite_worker", `UPDATE env_takeover SET name = 'x'`, denied},
		{"berite_worker", `INSERT INTO env_state (kind, used, settings) VALUES ('grants-test', false, '{}') ON CONFLICT (kind) DO UPDATE SET used = EXCLUDED.used`, ""}, {"berite_worker", `DELETE FROM connection_state`, ""},
	} {
		code, out := try(c.role, c.sql)
		if code != c.code {
			t.Errorf("as %s: %s: %q, want code %q", c.role, c.sql, code, c.code)
		}
		if c.role == "berite_api" && shows(out) {
			t.Errorf("as %s: %s shows the lock", c.role, c.sql)
		}
	}
}
