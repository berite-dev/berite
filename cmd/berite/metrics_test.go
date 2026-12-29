package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/internal/scan"
)

// GET /metrics: without BERITE_METRICS_TOKEN it is a path like any other unknown one; with it only that token opens it,
// from any host name, and that token opens nothing else.
func TestMetricsRoute(t *testing.T) {
	web := t.TempDir()
	os.WriteFile(filepath.Join(web, "404.html"), []byte("not here"), 0o644)
	pool, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none") // nothing listens there: past the token it's a 503
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for _, token := range []string{"", " ", "metrics-tok", "metrics-tok\n"} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		l.Close()
		for k, v := range map[string]string{"BERITE_HTTP_ADDR": addr, "BERITE_WEB_DIR": web, "BERITE_API_TOKEN": "tok", "BERITE_METRICS_TOKEN": token,
			"BERITE_SITE": "", "BERITE_ALLOWED_HOSTS": "berite.test", "BERITE_MCP": "on"} {
			t.Setenv(k, v)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- serve(ctx, pool, &scan.Service{Pool: pool}) }()
		for range 50 {
			if c, err := net.Dial("tcp", addr); err == nil {
				c.Close()
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		// ask returns the status and the rest of the answer
		ask := func(method, host, path, auth string) (int, string) {
			t.Helper()
			r, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader(""))
			r.Host = host
			r.Header.Set("Content-Type", "application/json")
			if auth != "" {
				r.Header.Set("Authorization", auth)
			}
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(res.Body)
			res.Header.Del("Date")
			var h strings.Builder
			res.Header.Write(&h)
			return res.StatusCode, h.String() + string(b)
		}
		if strings.TrimSpace(token) == "" {
			for _, method := range []string{"GET", "HEAD", "POST"} {
				for _, auth := range []string{"", "Bearer ", "Bearer tok"} {
					code, body := ask(method, "berite.test", "/metrics", auth)
					if c, b := ask(method, "berite.test", "/unknown", auth); code != c || body != b || method == "GET" && code != 404 {
						t.Errorf("off, %s with %q: %d %s\nan unknown path: %d %s", method, auth, code, body, c, b)
					}
				}
			}
		} else {
			for _, c := range []struct {
				method, host, path, auth string
				code                     int
			}{
				{"GET", "berite.test", "/metrics", "", 401}, {"GET", "berite.test", "/metrics", "Bearer wrong", 401}, {"GET", "berite.test", "/metrics", "metrics-tok", 401},
				{"GET", "berite.test", "/metrics", "Bearer tok", 401}, {"GET", "berite.test", "/metrics", "Bearer metrics-tok", 503},
				{"GET", "192.0.2.7:8080", "/metrics", "Bearer metrics-tok", 503}, {"GET", "192.0.2.7:8080", "/metrics", "", 401}, // no Host check
				{"POST", "berite.test", "/metrics", "Bearer metrics-tok", 405},
				{"GET", "berite.test", "/v1/scans", "Bearer metrics-tok", 401}, {"POST", "berite.test", "/v1/scans", "Bearer metrics-tok", 401},
				{"GET", "berite.test", "/v1/findings/counts", "Bearer metrics-tok", 401}, {"POST", "berite.test", "/mcp", "Bearer metrics-tok", 401},
			} {
				if code, body := ask(c.method, c.host, c.path, c.auth); code != c.code {
					t.Errorf("%+v: %d %s", c, code, body)
				}
			}
		}
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	for _, name := range []string{"BERITE_API_TOKEN", "BERITE_GITHUB_WEBHOOK_SECRET", "BERITE_GITLAB_WEBHOOK_SECRET", "BERITE_GITEA_WEBHOOK_SECRET", "BERITE_CHAT_COMMAND_TOKEN"} {
		for _, token := range []string{"tok-" + name, "tok-" + name + "\n"} {
			t.Setenv(name, "tok-"+name)
			t.Setenv("BERITE_METRICS_TOKEN", token)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := serve(ctx, pool, &scan.Service{})
			cancel()
			if err == nil || !strings.Contains(err.Error(), "BERITE_METRICS_TOKEN must not be "+name) || strings.Contains(err.Error(), "tok-") {
				t.Errorf("%q is %s too: %v", token, name, err)
			}
		}
	}
}

// The worker's start writes the vulnerability data's date and limit for the api. Needs a throwaway Postgres (DATABASE_URL).
func TestWorkerStartReportsVulnDB(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := run(ctx, "migrate"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "updated"), []byte("2026-01-02T03:04:05Z\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BERITE_VULNDB_DIR", dir)
	t.Setenv("BERITE_VULNDB_MAX_AGE", "36h")
	t.Setenv("BERITE_CLONE_DIR", t.TempDir())
	// a pair the worker refuses: this start takes no job and needs no Docker
	t.Setenv("BERITE_SANDBOX", "kubernetes")
	t.Setenv("BERITE_OPENGREP_RULES", dir)
	if err := run(ctx, "worker"); err == nil || !strings.Contains(err.Error(), "BERITE_OPENGREP_RULES are host dirs") {
		t.Fatalf("worker start: %v", err)
	}
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	defer pool.Exec(context.Background(), "DELETE FROM vulndb_state")
	var at time.Time
	var limit int
	if err := pool.QueryRow(ctx, "SELECT data_at, max_age_seconds FROM vulndb_state").Scan(&at, &limit); err != nil || at.UTC().Format(time.RFC3339) != "2026-01-02T03:04:05Z" || limit != 129600 {
		t.Errorf("%v %d %v", at, limit, err)
	}
}
