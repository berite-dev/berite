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
		"berite_api ai_result SELECT",
		"berite_api chat_state SELECT", "berite_api cloud_provider SELECT", "berite_api finding SELECT", "berite_api finding_source SELECT", "berite_api git_provider SELECT",
		"berite_api hook_delivery DELETE", "berite_api hook_delivery INSERT", "berite_api hook_delivery SELECT", "berite_api import_component INSERT", "berite_api import_result INSERT",
		"berite_api openproject_send SELECT", "berite_api openproject_state SELECT", "berite_api registry_state SELECT",
		"berite_api repo DELETE", "berite_api repo INSERT", "berite_api repo SELECT", "berite_api scan INSERT", "berite_api scan SELECT",
		"berite_api schema_migrations SELECT", "berite_api taiga_send SELECT", "berite_api taiga_state SELECT",
		"berite_api vex_document DELETE", "berite_api vex_document INSERT", "berite_api vex_document SELECT",
		"berite_api vex_statement DELETE", "berite_api vex_statement INSERT", "berite_api vex_statement SELECT", "berite_api vulndb_state SELECT",
		"berite_worker ai_result INSERT", "berite_worker ai_result SELECT", "berite_worker ai_result UPDATE",
		"berite_worker chat_state INSERT", "berite_worker chat_state SELECT", "berite_worker chat_state UPDATE",
		"berite_worker cloud_provider INSERT", "berite_worker cloud_provider SELECT", "berite_worker cloud_provider UPDATE",
		"berite_worker finding DELETE", "berite_worker finding INSERT", "berite_worker finding SELECT", "berite_worker finding UPDATE",
		"berite_worker finding_source INSERT", "berite_worker finding_source SELECT", "berite_worker finding_source UPDATE",
		"berite_worker git_provider INSERT", "berite_worker git_provider SELECT", "berite_worker git_provider UPDATE",
		"berite_worker hook_delivery DELETE", "berite_worker hook_delivery INSERT", "berite_worker hook_delivery SELECT",
		"berite_worker import_component DELETE", "berite_worker import_component SELECT", "berite_worker import_result DELETE", "berite_worker import_result SELECT",
		"berite_worker job DELETE", "berite_worker job INSERT", "berite_worker job SELECT", "berite_worker job UPDATE",
		"berite_worker openproject_send SELECT", "berite_worker openproject_send UPDATE", "berite_worker openproject_state INSERT",
		"berite_worker openproject_state SELECT", "berite_worker openproject_state UPDATE",
		"berite_worker registry_state INSERT", "berite_worker registry_state SELECT", "berite_worker registry_state UPDATE", "berite_worker repo SELECT",
		"berite_worker scan INSERT", "berite_worker scan SELECT", "berite_worker scan UPDATE", "berite_worker schema_migrations SELECT",
		"berite_worker taiga_send SELECT", "berite_worker taiga_send UPDATE", "berite_worker taiga_state INSERT",
		"berite_worker taiga_state SELECT", "berite_worker taiga_state UPDATE",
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
		WHERE indexname IN ('finding_asset_kind', 'scan_path_id') ORDER BY indexname`)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if want := []string{"finding USING btree (asset, kind)", "scan USING btree (path, id)"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("indexes %q %v, want %q", got, err, want)
	}
}
