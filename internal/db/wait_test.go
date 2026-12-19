package db

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

// Wait keeps retrying while the database is unreachable (an api or worker pod starting before PostgreSQL) instead of
// failing at the first error, and stops with ctx.
func TestWaitRetries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	pool, err := Open(ctx, "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	start := time.Now()
	err = Wait(ctx, pool, 20*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "last:") || time.Since(start) < 300*time.Millisecond {
		t.Fatalf("Wait = %v after %s, want the deadline after retrying", err, time.Since(start))
	}
}

// A deadline that lands during a check still reports the last error: the ARM64 runner hit it in TestWaitRetries.
func TestWaitEndedMidCheck(t *testing.T) {
	pool, err := Open(context.Background(), "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Wait(ctx, pool, time.Hour); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "last:") {
		t.Fatalf("Wait = %v, want the cancel and the last error", err)
	}
}

// On a migrated database Wait returns at once, as compose's api and worker expect.
func TestWaitMigrated(t *testing.T) {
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
	if err := Wait(ctx, pool, time.Hour); err != nil {
		t.Fatal(err)
	}
}

// migrate logs one line even when there is nothing to apply: on Kubernetes its log is the only sign it ran.
func TestMigrateLogs(t *testing.T) {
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
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(buf.String()), "\n"); len(lines) != 1 || !strings.Contains(lines[0], "nothing to apply") {
		t.Errorf("migrate log: %q", buf.String())
	}
}
