package scan

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// metricLine is every line Metrics may write: names and labels from fixed lists, whole numbers.
var metricLine = regexp.MustCompile(`^(# (HELP|TYPE) berite_[a-z_]+ .+|(berite_[a-z_]+(?:\{[a-z]+="[a-z0-9.]*"(?:,[a-z]+="[a-z]+")?\})?) ([0-9]+))$`)

// metricsOf are the numbers GET /metrics gives, by name and labels as written.
func metricsOf(t *testing.T, s *Service) map[string]int {
	t.Helper()
	w := call(t, s.Metrics, "/metrics")
	if ct := w.Header().Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Errorf("Content-Type %q", ct)
	}
	text, out := w.Body.String(), map[string]int{}
	if strings.Contains(text, "secret-name") {
		t.Errorf("a repository's name in the answer:\n%s", text)
	}
	if !strings.HasSuffix(text, "\n") {
		t.Error("the last line doesn't end")
	}
	for l := range strings.Lines(text) {
		m := metricLine.FindStringSubmatch(strings.TrimSuffix(l, "\n"))
		if m == nil {
			t.Errorf("line %q", l)
		} else if m[3] != "" {
			if _, twice := out[m[3]]; twice {
				t.Errorf("%s is there twice", m[3])
			}
			out[m[3]], _ = strconv.Atoi(m[4])
		}
	}
	return out
}

func problemMetric(kind, severity string) string {
	return `berite_open_problems{kind="` + kind + `",severity="` + severity + `"}`
}

// TestMetricsProblems: the open problems add up to the menu's numbers by kind and to the Findings list's by severity,
// and no name of what was scanned gets into the answer.
func TestMetricsProblems(t *testing.T) {
	const prefix = "/groups-metrics/secret-name/"
	s, put, set := groupsDB(t, prefix)
	s.Tool.Version = "1.2.3"
	check := func() map[string]int {
		t.Helper()
		got := metricsOf(t, s)
		var counts countsAnswer
		if err := json.Unmarshal(call(t, s.Counts, "/v1/findings/counts").Body.Bytes(), &counts); err != nil {
			t.Fatal(err)
		}
		bySeverity := map[string]int{}
		for _, kind := range Kinds {
			sum := 0
			for _, severity := range severities {
				n, ok := got[problemMetric(kind, severity)]
				if !ok {
					t.Errorf("%s %s is missing", kind, severity)
				}
				sum += n
				bySeverity[severity] += n
			}
			if sum != counts.Kinds[kind] {
				t.Errorf("%s: %d, /v1/findings/counts has %d", kind, sum, counts.Kinds[kind])
			}
		}
		total := groupsOf(t, s, "status=open").Total
		want := map[string]int{"critical": total.Critical, "high": total.High, "medium": total.Medium, "low": total.Low, "info": total.Info}
		for severity, n := range want {
			if bySeverity[severity] != n {
				t.Errorf("%s: %d, /v1/findings/groups has %d", severity, bySeverity[severity], n)
			}
		}
		if got[`berite_build_info{version="1.2.3"}`] != 1 {
			t.Errorf("no version in %v", got)
		}
		return got
	}
	before := check() // other tests' rows may share the DB

	groupsFixture(t, prefix, put, set) // with ignored and fixed findings and copies in a pull request
	find := func(rule, severity string) up {
		return up{kind: "iac", scanner: "x", ruleID: rule, title: "secret-name", file: "secret-name.tf", severity: severity}
	}
	put(prefix+"repo", "", find("M1", "low"))
	set(put(prefix+"repo2", "", find("M1", "critical")), wasFixed) // a closed place doesn't raise the problem's severity
	put(prefix+"repo", "#pr/5", find("M1", "critical"))            // neither does a copy
	put(prefix+"repo", "", find("M2", "info"))
	put(prefix+"repo2", "", find("M2", "high")) // one problem, as high as its worst place
	set(put(prefix+"repo", "", find("M3", "high")), ignored("accepted_risk", ""))
	put(prefix+"repo", "#pr/5", find("M3", "high"))
	after := check()
	for severity, want := range map[string]int{"critical": 0, "high": 1, "medium": 0, "low": 1, "info": 0} {
		if n := after[problemMetric("iac", severity)] - before[problemMetric("iac", severity)]; n != want {
			t.Errorf("iac %s: %d more, want %d", severity, n, want)
		}
	}
}

// TestMetricsScans: scans by every status the database knows, 0 for one that has none.
func TestMetricsScans(t *testing.T) {
	const prefix = "/groups-metrics-scans/secret-name/"
	s, _, _ := groupsDB(t, prefix)
	owner, ctx := vexDB(t, prefix)
	var def string
	if err := owner.Pool.QueryRow(ctx, "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'scan_status_check'").Scan(&def); err != nil {
		t.Fatal(err)
	}
	var known []string
	for _, m := range regexp.MustCompile(`'([a-z]+)'`).FindAllStringSubmatch(def, -1) {
		known = append(known, m[1])
	}
	if !slices.Equal(known, scanStatuses) {
		t.Errorf("scan.status can be %q, the metrics list %q", known, scanStatuses)
	}
	before := metricsOf(t, s)
	want := map[string]int{"queued": 3, "running": 1, "done": 2, "failed": 1}
	for status, n := range want {
		if _, err := owner.Pool.Exec(ctx, "INSERT INTO scan (path, scanner, status) SELECT $1, 'x', $2 FROM generate_series(1, $3::int)", prefix, status, n); err != nil {
			t.Fatal(err)
		}
	}
	after := metricsOf(t, s)
	for _, status := range scanStatuses {
		name := `berite_scans{status="` + status + `"}`
		if n, ok := after[name]; !ok || n-before[name] != want[status] {
			t.Errorf("%s: %d after %d (there: %t), want %d more", status, n, before[name], ok, want[status])
		}
	}
}

// TestMetricsWorker: what the worker reports reaches the api at its start and with each sign of life; what isn't known is
// left out, never 0.
func TestMetricsWorker(t *testing.T) {
	worker, api, ctx, _, _ := gitCheckService(t)
	owner, _ := vexDB(t, "/metrics-worker/")
	clean := func() { owner.Pool.Exec(context.Background(), "DELETE FROM vulndb_state") }
	clean()
	t.Cleanup(clean)
	const seen, date, limit = "berite_worker_last_seen_timestamp_seconds", "berite_vulndb_updated_timestamp_seconds", "berite_vulndb_max_age_seconds"
	is := func(what string, want map[string]int) {
		t.Helper()
		got := metricsOf(t, api)
		for _, name := range []string{seen, date, limit} {
			n, ok := got[name]
			if w, known := want[name]; ok != known || name != seen && n != w || name == seen && ok && time.Since(time.Unix(int64(n), 0)).Abs() > time.Minute {
				t.Errorf("%s: %s %d (there: %t), want %d (there: %t)", what, name, n, ok, w, known)
			}
		}
	}
	is("no worker yet", nil)

	dir := t.TempDir()
	worker.VulnDB, worker.VulnDBMaxAge = dir, 36*time.Hour
	stamp := func(text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "updated"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report := func() {
		t.Helper()
		if err := worker.ReportVulnDB(ctx); err != nil {
			t.Fatal(err)
		}
	}
	report()
	is("no data yet", map[string]int{limit: 129600})
	if err := worker.ReportProviders(ctx); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-50 * time.Hour) // older than the limit is still known
	stamp(at.UTC().Format(time.RFC3339) + "\n")
	report()
	is("with data", map[string]int{seen: 1, date: int(at.Unix()), limit: 129600})
	for what, text := range map[string]string{"an empty file": "", "no date": "yesterday", "a date in the future": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)} {
		stamp(text)
		report()
		is(what, map[string]int{seen: 1, limit: 129600})
	}

	old := workerBeat
	workerBeat = 10 * time.Millisecond
	bctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { worker.RunBeat(bctx); close(done) }()
	defer func() { stop(); <-done; workerBeat = old }()
	at = time.Now().Add(-time.Hour)
	stamp(at.UTC().Format(time.RFC3339) + "\n") // a dbupdate while the worker runs
	for deadline := time.Now().Add(10 * time.Second); metricsOf(t, api)[date] != int(at.Unix()); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a running worker didn't report the new date")
		}
	}
}

// problemQueries counts a pool's queries for the open problems.
type problemQueries struct{ n atomic.Int32 }

func (q *problemQueries) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.Contains(d.SQL, "FROM finding f") {
		q.n.Add(1)
	}
	return ctx
}

func (*problemQueries) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// TestMetricsLoad: scrapes at the same time cost one query, a later one gets new numbers. A database that is gone or too
// slow at any of the queries is a 503 without a single number.
func TestMetricsLoad(t *testing.T) {
	const prefix = "/groups-metrics-load/"
	_, put, _ := groupsDB(t, prefix)
	owner, ctx := vexDB(t, prefix)
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	var queries problemQueries
	cfg.ConnConfig.RuntimeParams["role"], cfg.ConnConfig.Tracer = "berite_api", &queries
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := &Service{Pool: pool}
	lock := func(table string) (unlock func()) {
		t.Helper()
		tx, err := owner.Pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, "LOCK TABLE "+table+" IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		return func() { tx.Rollback(ctx) }
	}

	unlock := lock("finding")
	var wg sync.WaitGroup
	answers := make([]*httptest.ResponseRecorder, 5)
	for i := range answers {
		answers[i] = httptest.NewRecorder()
		wg.Go(func() { s.Metrics(answers[i], httptest.NewRequest("GET", "/metrics", nil)) })
	}
	time.Sleep(300 * time.Millisecond) // one waits for the table, the others for that one
	unlock()
	wg.Wait()
	for _, w := range answers {
		if w.Code != 200 || w.Body.String() != answers[0].Body.String() {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	}
	if n := queries.n.Load(); n != 1 {
		t.Errorf("5 scrapes at once: %d queries, want 1", n)
	}
	name := problemMetric("dast", "info")
	before := metricsOf(t, s)[name]
	put(prefix+"site", "", up{kind: "dast", scanner: "x", ruleID: "load", title: "t", file: "/a", severity: "info"})
	if n := metricsOf(t, s)[name]; n != before+1 {
		t.Errorf("a scrape after a new finding: %d, want %d", n, before+1)
	}

	defer func(d time.Duration) { countsTimeout = d }(countsTimeout)
	countsTimeout = 300 * time.Millisecond
	gone := func(what string) {
		t.Helper()
		start := time.Now()
		code, b := req(s.Metrics, "GET", "/metrics", "", nil)
		if took := time.Since(start); code != 503 || strings.TrimSpace(string(b)) != `{"error":"the database didn't answer"}` || took > 3*time.Second {
			t.Errorf("%s: %d %s after %s", what, code, b, took)
		}
	}
	for _, table := range []string{"finding", "scan", "vulndb_state"} {
		unlock := lock(table)
		gone(table + " is locked")
		unlock()
	}
	countsTimeout = 5 * time.Second
	metricsOf(t, s) // it answers again
	pool.Close()
	gone("no database")
}
