// Package db opens the Postgres pool, applies the embedded migrations (`berite migrate`, owner role only)
// and checks at api/worker start that they are applied (runtime roles have DML grants, no DDL).
package db

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/migrations"
)

// Open connects to Postgres. It does not migrate: see Migrate and Check.
func Open(ctx context.Context, url string) (*pgxpool.Pool, error) {
	if url == "" {
		return nil, fmt.Errorf("DATABASE_URL is not set")
	}
	return pgxpool.New(ctx, url)
}

// Check fails unless the newest embedded migration is applied, so api/worker never run on an older schema.
// A newer schema (binary rolled back) is allowed: migrations only add.
func Check(ctx context.Context, pool *pgxpool.Pool) error {
	names, err := fs.Glob(migrations.FS, "*.up.sql")
	if err != nil || len(names) == 0 {
		return fmt.Errorf("no embedded migrations: %v", err)
	}
	want := strings.TrimSuffix(names[len(names)-1], ".up.sql")
	var have string
	if err := pool.QueryRow(ctx, "SELECT coalesce(max(version), '') FROM schema_migrations").Scan(&have); err != nil {
		return fmt.Errorf("read schema_migrations (run `berite migrate` as the owner role first): %w", err)
	}
	if have < want {
		return fmt.Errorf("schema is at %q, this binary needs %q: run `berite migrate` as the owner role", have, want)
	}
	return nil
}

// Wait returns once Check passes, retrying every `every` until ctx ends: on Kubernetes the api and worker can start
// before PostgreSQL is up or the migrate init container is done. Compose orders them, so there it passes at once.
func Wait(ctx context.Context, pool *pgxpool.Pool, every time.Duration) error {
	var logged time.Time
	for {
		err := Check(ctx, pool)
		if err == nil || ctx.Err() != nil {
			return err
		}
		if time.Since(logged) >= time.Minute {
			slog.Warn("waiting for the database schema", "err", err)
			logged = time.Now()
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (last: %w)", ctx.Err(), err)
		case <-time.After(every):
		}
	}
}

// Migrate applies every migrations/*.up.sql not yet in schema_migrations, one transaction per file.
// An advisory lock serialises concurrent api/worker starts.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	const lockID = 0x5742414e // arbitrary, constant
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", lockID); err != nil {
		return err
	}
	defer conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", lockID)

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	names, err := fs.Glob(migrations.FS, "*.up.sql") // sorted by name
	if err != nil {
		return err
	}
	var applied []string
	for _, name := range names {
		version := strings.TrimSuffix(name, ".up.sql")
		var done bool
		if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)", version).Scan(&done); err != nil {
			return err
		}
		if done {
			continue
		}
		sql, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			return err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			tx.Rollback(ctx)
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", version); err != nil {
			tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		applied = append(applied, version)
	}
	// one line either way: on Kubernetes it is the only sign in `kubectl logs` that migrate ran
	if len(applied) == 0 {
		slog.Info("migrations: nothing to apply", "schema", strings.TrimSuffix(names[len(names)-1], ".up.sql"))
	} else {
		slog.Info("migrations applied", "versions", strings.Join(applied, ","))
	}
	return nil
}
