package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/db"
)

// TestLastDays: 30 days without a gap, today last, each from its first moment on, also where the clocks change at
// midnight, twice a year or in between.
func TestLastDays(t *testing.T) {
	for _, c := range []struct{ zone, now string }{
		{"UTC", "2026-12-30T00:00:00Z"}, {"UTC", "2026-12-29T23:59:59Z"}, {"Europe/Istanbul", "2026-12-29T21:00:00Z"}, {"Asia/Kathmandu", "2026-12-29T18:14:59Z"},
		{"America/New_York", "2026-03-20T12:00:00Z"}, {"America/New_York", "2026-11-20T12:00:00Z"}, // 23 and 25 hours
		{"Africa/Cairo", "2026-05-10T12:00:00Z"}, {"Africa/Cairo", "2026-11-10T12:00:00Z"}, // no midnight; the last hour twice
		{"America/Havana", "2026-03-20T12:00:00Z"}, {"America/Havana", "2026-11-20T12:00:00Z"}, // no midnight; midnight twice
		{"America/Havana", "2026-11-01T05:30:00Z"}, {"Pacific/Kiritimati", "2026-12-29T10:00:00Z"}, {"Pacific/Pago_Pago", "2026-12-29T10:59:00Z"},
	} {
		loc, err := time.LoadLocation(c.zone)
		if err != nil {
			t.Fatal(err)
		}
		now, _ := time.Parse(time.RFC3339, c.now)
		days, starts := lastDays(now, loc)
		if len(days) != 30 || len(starts) != 30 || days[29] != now.In(loc).Format(time.DateOnly) {
			t.Errorf("%s %s: %d days, %d starts, %v", c.zone, c.now, len(days), len(starts), days)
			continue
		}
		for i, day := range days {
			noon, _ := time.Parse(time.DateOnly, days[29])
			if want := noon.AddDate(0, 0, i-29).Format(time.DateOnly); day != want {
				t.Errorf("%s %s: day %d is %s, want %s", c.zone, c.now, i, day, want)
			}
			if at, before := starts[i].In(loc), starts[i].Add(-time.Second).In(loc).Format(time.DateOnly); at.Format(time.DateOnly) != day || before >= day {
				t.Errorf("%s %s: %s starts at %s", c.zone, c.now, day, at)
			}
		}
	}
}

type dayRow struct {
	Day                         string
	Scans                       int
	New, First, Reopened, Fixed *int
}

// String is "scans: new (first, reopened) fixed", ? = null.
func (d dayRow) String() string {
	n := func(p *int) string {
		if p == nil {
			return "?"
		}
		return fmt.Sprint(*p)
	}
	return fmt.Sprintf("%d: %s (%s, %s) %s", d.Scans, n(d.New), n(d.First), n(d.Reopened), n(d.Fixed))
}

type dashboardAnswer struct {
	Sandbox string
	Worker  struct {
		State  string
		SeenAt *time.Time `json:"seen_at"`
	}
	VulnDB struct {
		UpdatedAt     *time.Time `json:"updated_at"`
		MaxAgeSeconds *int       `json:"max_age_seconds"`
	}
	Open struct {
		Total           int
		Severity, Kinds map[string]int
	}
	KEV struct {
		Total int
		Top   []kevProblem
	}
	Failed struct {
		Total, Stale int
		Scans        []json.RawMessage
	}
	Scans struct {
		Any             bool
		Running, Queued int
		LastDoneAt      *time.Time `json:"last_done_at"`
		Latest          []json.RawMessage
	}
	Trend struct {
		Days  []dayRow
		First []struct {
			Asset, Type string
			Account     *string
			New         int
		}
	}
	Worst []struct {
		Asset, Type    string
		Account        *string
		Critical, High int
	}
}

func dashboardOf(t *testing.T, s *Service, query string) (a dashboardAnswer) {
	t.Helper()
	if err := json.Unmarshal(call(t, s.Dashboard, "/v1/dashboard"+query).Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	if len(a.Trend.Days) != 30 {
		t.Fatalf("%d days", len(a.Trend.Days))
	}
	return a
}

// idOf are the ids of rows of scans.
func idOf(t *testing.T, rows []json.RawMessage) []int64 {
	t.Helper()
	ids := []int64{}
	for _, row := range rows {
		var sc struct{ ID int64 }
		if err := json.Unmarshal(row, &sc); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sc.ID)
	}
	return ids
}

// scansOf are the rows of GET /v1/scans for query, over all pages of 2.
func scansOf(t *testing.T, s *Service, query string) (rows []json.RawMessage) {
	t.Helper()
	for before := ""; ; {
		var a struct{ Scans []json.RawMessage }
		if err := json.Unmarshal(call(t, s.List, "/v1/scans?limit=2&"+query+before).Body.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
		if rows = append(rows, a.Scans...); len(a.Scans) < 2 {
			return rows
		}
		before = fmt.Sprint("&before=", idOf(t, a.Scans)[1])
	}
}

// a testScan is a row of scan; what is left out is null.
type testScan struct {
	path, status, ref, typ, scanner, err, target, image, digest, cloud string
	accounts                                                           []string
	repo                                                               int64
	pr                                                                 int
	at                                                                 time.Time // finished_at
	counts                                                             []int     // new, reopened, fixed
}

// dashboardDB is an empty database of its own (a schema), as other tests' scans would be in every number: owner writes
// as the worker does, api answers as berite_api, add stores a scan.
func dashboardDB(t *testing.T) (owner, api *Service, ctx context.Context, add func(testScan) int64) {
	t.Helper()
	admin, ctx := vexDB(t, "/no-such-prefix/")
	schema := "dashboard_" + strings.ToLower(randHex(4))
	if _, err := admin.Pool.Exec(ctx, "CREATE SCHEMA "+schema+"; GRANT USAGE ON SCHEMA "+schema+" TO berite_api"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Pool.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	open := func(role string) *Service {
		cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
		if err != nil {
			t.Fatal(err)
		}
		cfg.MaxConns = 4 // compose.yaml's
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		if role != "" {
			cfg.ConnConfig.RuntimeParams["role"] = role
		}
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return &Service{Pool: pool, BlobDir: t.TempDir()}
	}
	owner = open("")
	if err := db.Migrate(ctx, owner.Pool); err != nil {
		t.Fatal(err)
	}
	return owner, open("berite_api"), ctx, func(sc testScan) (id int64) {
		t.Helper()
		if sc.at.IsZero() {
			sc.at = time.Now()
		}
		if sc.typ == "" {
			sc.typ = "scan"
		}
		if sc.scanner == "" {
			sc.scanner = "x"
		}
		counts := make([]*int, 3)
		for i := range sc.counts {
			counts[i] = &sc.counts[i]
		}
		if err := owner.Pool.QueryRow(ctx, `INSERT INTO scan (path, status, type, scanner, ref, error, target, image, image_digest, cloud, cloud_accounts, repo_id, pr,
				finished_at, new_findings, reopened_findings, fixed_findings)
			VALUES ($1, $2, $3, $4, nullif($5, ''), nullif($6, ''), nullif($7, ''), nullif($8, ''), nullif($9, ''), nullif($10, ''), $11, nullif($12, 0), nullif($13, 0),
				CASE WHEN $2 NOT IN ('queued', 'running') THEN $14::timestamptz END, $15, $16, $17) RETURNING id`,
			sc.path, sc.status, sc.typ, sc.scanner, sc.ref, sc.err, sc.target, sc.image, sc.digest, sc.cloud, sc.accounts, sc.repo, sc.pr, sc.at, counts[0], counts[1], counts[2]).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
}

func addRepo(t *testing.T, s *Service, ctx context.Context, url string) (id int64) {
	t.Helper()
	if err := s.Pool.QueryRow(ctx, "INSERT INTO repo (provider, url) VALUES ('github', $1) RETURNING id", url).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestDashboardNew: an install nobody has scanned with. Nothing is missing, what isn't known is null, and what is
// counted is 0. Then what the worker reports, and both sandboxes.
func TestDashboardNew(t *testing.T) {
	owner, api, ctx, _ := dashboardDB(t)
	var got map[string]any
	if err := json.Unmarshal(call(t, api.Dashboard, "/v1/dashboard").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for i, d := range got["trend"].(map[string]any)["days"].([]any) {
		day := d.(map[string]any)["day"]
		if want := map[string]any{"day": day, "scans": 0.0, "new": 0.0, "first": 0.0, "reopened": 0.0, "fixed": 0.0}; !reflect.DeepEqual(d, want) {
			t.Errorf("day %d: %v", i, d)
		}
	}
	delete(got["trend"].(map[string]any), "days")
	var want map[string]any
	if err := json.Unmarshal([]byte(`{"sandbox": "docker", "worker": {"state": "stopped", "seen_at": null}, "vulndb": {"updated_at": null, "max_age_seconds": null},
		"open": {"total": 0, "severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
			"kinds": {"secret": 0, "dependency": 0, "iac": 0, "license": 0, "dast": 0, "sast": 0, "cloud": 0, "crypto": 0}},
		"kev": {"total": 0, "top": []}, "failed": {"total": 0, "stale": 0, "scans": []},
		"scans": {"any": false, "running": 0, "queued": 0, "last_done_at": null, "latest": []}, "trend": {"first": []}, "worst": []}`), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("a new install:\n got %v\nwant %v", got, want)
	}

	api.Started = time.Now()
	if a := dashboardOf(t, api, ""); a.Worker.State != "starting" {
		t.Errorf("just started: %+v", a.Worker)
	}
	seen, data := time.Now().Add(-10*time.Second).Truncate(time.Second), time.Now().Add(-90*time.Hour).Truncate(time.Second)
	if _, err := owner.Pool.Exec(ctx, "INSERT INTO git_provider (name, token_set, seen_at) VALUES ('github', false, $1)", seen); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Pool.Exec(ctx, "INSERT INTO vulndb_state VALUES (1, $1, 172800)", data); err != nil {
		t.Fatal(err)
	}
	api.NoImages = true // BERITE_SANDBOX=kubernetes
	a := dashboardOf(t, api, "")
	if a.Sandbox != "kubernetes" || a.Worker.State != "running" || !a.Worker.SeenAt.Equal(seen) || !a.VulnDB.UpdatedAt.Equal(data) || *a.VulnDB.MaxAgeSeconds != 172800 {
		t.Errorf("with a worker: %s %+v %+v", a.Sandbox, a.Worker, a.VulnDB)
	}
}

// TestDashboardAgrees: the open problems, the known exploited ones and the worst assets are the numbers the menu and the
// Findings page show for them, with ignored and fixed findings and copies in pull requests around.
func TestDashboardAgrees(t *testing.T) {
	owner, api, ctx, add := dashboardDB(t)
	kev := func(purl, vuln, severity string) up {
		return up{kind: "dependency", scanner: "grype", ruleID: vuln, title: vuln, severity: severity, purl: purl, exploit: exploit{kev: new(true)}}
	}
	check := func() dashboardAnswer {
		t.Helper()
		a := dashboardOf(t, api, "")
		var counts countsAnswer
		if err := json.Unmarshal(call(t, api.Counts, "/v1/findings/counts").Body.Bytes(), &counts); err != nil {
			t.Fatal(err)
		}
		if a.Open.Total != counts.Open || len(a.Open.Kinds) != len(Kinds) {
			t.Errorf("open %+v, the menu has %+v", a.Open, counts)
		}
		for kind, n := range a.Open.Kinds {
			if n != counts.Kinds[kind] {
				t.Errorf("%s: %d, the menu has %d", kind, n, counts.Kinds[kind])
			}
		}
		total := groupsOf(t, api, "status=open").Total
		if want := map[string]int{"critical": total.Critical, "high": total.High, "medium": total.Medium, "low": total.Low, "info": total.Info}; !reflect.DeepEqual(a.Open.Severity, want) {
			t.Errorf("severity %v, the Findings page has %v", a.Open.Severity, want)
		}
		list, top := groupsOf(t, api, "status=open&kev=true"), []kevProblem{}
		for _, g := range list.Groups[:min(3, len(list.Groups))] {
			top = append(top, kevProblem{g.ID, g.Title})
		}
		if a.KEV.Total != list.Total.Groups || !slices.Equal(a.KEV.Top, top) {
			t.Errorf("known exploited %+v, the Findings page has %d, first %+v", a.KEV, list.Total.Groups, top)
		}
		for _, w := range a.Worst {
			q := "status=open&asset=" + strings.ReplaceAll(w.Asset, "#", "%23")
			if w.Account != nil {
				q += "&account=" + *w.Account
			}
			if n := groupsOf(t, api, q).Total; !strings.Contains(w.Asset, "#pr/") && (n.Critical != w.Critical || n.High != w.High) {
				t.Errorf("worst %+v, the Findings page has %+v", w, n)
			}
		}
		return a
	}
	const repo = "https://github.com/example-org/shop"
	put, set := findingsOf(t, owner, ctx, add(testScan{path: repo, ref: "HEAD", status: "done"}))
	groupsFixture(t, "/fixture/", put, set)
	set(put(repo, "", kev("pkg:npm/closed@1", "CVE-10", "critical")), wasFixed)
	set(put(repo, "", kev("pkg:npm/accepted@1", "CVE-11", "critical")), ignored("accepted_risk", ""))
	put(repo, "#pr/5", kev("pkg:npm/accepted@1", "CVE-11", "critical")) // a copy of an ignored one is no problem
	put(repo, "", kev("pkg:npm/%40scope/a@1", "CVE-12", "high"))
	put(repo, "#pr/5", kev("pkg:npm/%40scope/a@1", "CVE-12", "high")) // a copy
	put(repo, "", kev("pkg:npm/b@1", "CVE-13", "medium"))
	put(repo, "", kev("pkg:npm/c@1", "CVE-14", "critical"))
	if a := check(); a.KEV.Total != 4 || a.KEV.Top[0].Title != "c" || a.KEV.Top[1].Title != "@scope/a" {
		t.Errorf("known exploited %+v", a.KEV)
	}

	// what is worst: by critical, then high; one row for each account; a problem counts once, as high as its highest place
	iac := func(rule, file, severity string) up {
		return up{kind: "iac", scanner: "x", ruleID: rule, title: "t", file: file, severity: severity}
	}
	many := func(asset string, critical, high int, as ...string) {
		for i := range critical + high {
			u := up{kind: "sast", scanner: "x", ruleID: fmt.Sprint(asset, i), title: "t", severity: map[bool]string{true: "critical", false: "high"}[i < critical]}
			if as != nil {
				u.kind, u.account = "cloud", as[0]
			}
			put(asset, "", u)
		}
	}
	image := add(testScan{path: "shop:1", image: "shop:1", status: "done"})
	put, _ = findingsOf(t, owner, ctx, image)
	many("shop:1", 4, 2)
	put("shop:1", "", iac("R", "a", "low"))
	put("shop:1", "", iac("R", "b", "high")) // 1 more high
	put, _ = findingsOf(t, owner, ctx, add(testScan{path: "aws", cloud: "aws", accounts: []string{"111", "222"}, status: "done"}))
	many("aws", 4, 1, "222")
	many("aws", 3, 9, "111")
	put, _ = findingsOf(t, owner, ctx, add(testScan{path: "sbom://shop", typ: "sbom", status: "done"}))
	many("sbom://shop", 3, 8)
	put, _ = findingsOf(t, owner, ctx, add(testScan{path: "http://shop.test:80/", target: "http://shop.test:80/", status: "done"}))
	many("http://shop.test:80/", 3, 7)
	put, _ = findingsOf(t, owner, ctx, add(testScan{path: "/code/shop", status: "done"}))
	many("/code/shop", 2, 9) // the sixth
	got := ""
	for _, w := range check().Worst {
		account := "-"
		if w.Account != nil {
			account = *w.Account
		}
		got += fmt.Sprintf("%s %s %s %d %d\n", w.Asset, account, w.Type, w.Critical, w.High)
	}
	if want := "shop:1 - image 4 3\naws 222 cloud 4 1\naws 111 cloud 3 9\nsbom://shop - sbom 3 8\nhttp://shop.test:80/ - target 3 7\n"; got != want {
		t.Errorf("worst:\n%swant:\n%s", got, want)
	}
}

// TestDashboardPullRequest: a repository Berite knows from a pull request only. Its problems are open and it is where it
// is worst, but it is no target: no trend, and a failure is the pull request's own business.
func TestDashboardPullRequest(t *testing.T) {
	owner, api, ctx, add := dashboardDB(t)
	const url = "https://github.com/example-org/pr-only"
	repo, sha := addRepo(t, owner, ctx, url), strings.Repeat("a", 40)
	id := add(testScan{path: url, repo: repo, ref: sha, pr: 5, status: "done", counts: []int{3, 0, 1}})
	put, _ := findingsOf(t, owner, ctx, id)
	put(url, "#pr/5", up{kind: "secret", scanner: "x", ruleID: "r", title: "t", severity: "critical"})
	bad := add(testScan{path: url, repo: repo, ref: sha, pr: 6, status: "failed", err: "vulndb_stale"})
	a := dashboardOf(t, api, "")
	if a.Open.Total != 1 || a.Open.Kinds["secret"] != 1 || a.Failed.Total != 0 || len(a.Failed.Scans) != 0 || len(a.Trend.First) != 0 || len(scansOf(t, api, "newest=true")) != 0 {
		t.Errorf("%+v", a)
	}
	if len(a.Worst) != 1 || a.Worst[0].Asset != url+"#pr/5" || a.Worst[0].Type != "repo" || a.Worst[0].Critical != 1 {
		t.Errorf("worst %+v", a.Worst)
	}
	if !a.Scans.Any || a.Scans.LastDoneAt == nil || !slices.Equal(idOf(t, a.Scans.Latest), []int64{bad, id}) {
		t.Errorf("scans %+v", a.Scans)
	}
	for _, d := range a.Trend.Days {
		if d.Scans != 0 || *d.New != 0 || *d.Fixed != 0 {
			t.Errorf("%s: %s", d.Day, d)
		}
	}
	// the repository's own first scan is a first one all the same
	add(testScan{path: url, repo: repo, ref: "HEAD", status: "done", counts: []int{7, 0, 0}})
	if a = dashboardOf(t, api, ""); a.Trend.Days[29].String() != "1: 7 (7, 0) 0" || len(a.Trend.First) != 1 || a.Trend.First[0].Asset != url || a.Trend.First[0].New != 7 {
		t.Errorf("after a scan of the repository: %s, %+v", a.Trend.Days[29], a.Trend.First)
	}
}

// TestDashboardTargets: which scan is the newest of its target. The failed ones on the dashboard are the rows that
// GET /v1/scans?status=failed&newest=true gives, and that list pages like every other.
func TestDashboardTargets(t *testing.T) {
	owner, api, ctx, add := dashboardDB(t)
	sha := func(c string) string { return strings.Repeat(c, 40) }
	const app, lib = "https://github.com/example-org/app", "https://github.com/example-org/lib"
	appID, libID := addRepo(t, owner, ctx, app), addRepo(t, owner, ctx, lib)
	var newest, failed []int64
	for _, c := range []struct {
		what string
		sc   testScan
		is   string // "" = a newer one replaces it, or it is none
	}{
		{"a folder that worked later", testScan{path: "/a", status: "failed", err: "timeout"}, ""},
		{"its newest scan", testScan{path: "/a", status: "done"}, "newest"},
		{"a folder that worked before", testScan{path: "/b", status: "done"}, ""},
		{"its newest scan failed", testScan{path: "/b", status: "failed", err: "vulndb_stale"}, "failed"},
		{"a canceled scan is no result", testScan{path: "/b", status: "canceled"}, ""},
		{"nor is one that runs", testScan{path: "/b", status: "running"}, ""},
		{"or waits", testScan{path: "/b", status: "queued"}, ""},
		{"the default branch", testScan{path: app, repo: appID, ref: "HEAD", status: "failed"}, ""},
		{"a commit of it", testScan{path: app, repo: appID, ref: sha("a"), status: "failed"}, ""},
		{"a later commit", testScan{path: app, repo: appID, ref: sha("b"), status: "done"}, "newest"},
		{"another branch", testScan{path: app, repo: appID, ref: "develop", status: "failed"}, "failed"},
		{"a branch of another repository", testScan{path: lib, repo: libID, ref: "develop", status: "done"}, "newest"},
		{"the default branch before a pull request", testScan{path: lib, repo: libID, ref: "HEAD", status: "failed", err: "vulndb_stale"}, "failed"},
		{"a pull request", testScan{path: lib, repo: libID, ref: sha("c"), pr: 1, status: "done"}, ""},
		{"a pull request that failed", testScan{path: lib, repo: libID, ref: sha("d"), pr: 2, status: "failed"}, ""},
		{"an import of a tool", testScan{path: app, repo: appID, ref: "HEAD", typ: "import", scanner: "CodeQL", status: "done"}, ""},
		{"an import that failed names no tool", testScan{path: app, repo: appID, ref: "HEAD", typ: "import", scanner: "import", status: "failed"}, ""},
		{"the tool's next import", testScan{path: app, repo: appID, ref: "HEAD", typ: "import", scanner: "CodeQL", status: "done"}, "newest"},
		{"another tool's", testScan{path: app, repo: appID, ref: "HEAD", typ: "import", scanner: "Semgrep", status: "done"}, "newest"},
		{"an account", testScan{path: "aws", cloud: "aws", accounts: []string{"1"}, status: "done"}, ""},
		{"a login that failed says no account", testScan{path: "aws", cloud: "aws", status: "failed"}, ""},
		{"it works again", testScan{path: "aws", cloud: "aws", accounts: []string{"1", "2"}, status: "done"}, "newest"},
		{"another account", testScan{path: "aws", cloud: "aws", accounts: []string{"3"}, status: "done"}, "newest"},
		{"another provider", testScan{path: "gcp", cloud: "gcp", status: "failed"}, "failed"},
		{"an image's name", testScan{path: "shop:1", image: "shop:1", digest: "sha256:1", status: "failed"}, "failed"},
		{"another name of that image", testScan{path: "shop:latest", image: "shop:latest", digest: "sha256:1", status: "done"}, "newest"},
		{"an image of a registry", testScan{path: "r.test/shop:1", image: "r.test/shop:1", typ: "registry", status: "failed"}, ""},
		{"its next scan", testScan{path: "r.test/shop:1", image: "r.test/shop:1", typ: "registry", status: "done"}, "newest"},
		{"a page of a web app", testScan{path: "http://shop.test:80/", target: "http://shop.test:80/", status: "failed"}, "failed"},
		{"another page of it", testScan{path: "http://shop.test:80/a", target: "http://shop.test:80/a", status: "done"}, "newest"},
		{"an SBOM", testScan{path: "sbom://shop", typ: "sbom", status: "done"}, "newest"},
		{"a repository that was removed", testScan{path: "https://github.com/example-org/gone", ref: "HEAD", status: "failed"}, ""},
		{"a folder that failed 29 days ago", testScan{path: "/c", status: "failed", at: time.Now().AddDate(0, 0, -29)}, "failed"},
		{"a folder that failed 31 days ago", testScan{path: "/d", status: "failed", at: time.Now().AddDate(0, 0, -31)}, ""},
		{"a folder that worked 31 days ago", testScan{path: "/e", status: "done", at: time.Now().AddDate(0, 0, -31)}, "newest"},
	} {
		id := add(c.sc)
		t.Logf("%d: %s", id, c.what)
		switch c.is {
		case "failed":
			failed = append([]int64{id}, failed...)
			fallthrough
		case "newest":
			newest = append([]int64{id}, newest...)
		}
	}
	if got := idOf(t, scansOf(t, api, "newest=true")); !slices.Equal(got, newest) {
		t.Errorf("newest: %v, want %v", got, newest)
	}
	rows := scansOf(t, api, "status=failed&newest=true")
	if got := idOf(t, rows); !slices.Equal(got, failed) {
		t.Errorf("failed: %v, want %v", got, failed)
	}
	if n := len(scansOf(t, api, "status=running&newest=true")); n != 0 { // it hasn't finished
		t.Errorf("%d running scans are the newest finished ones", n)
	}
	a := dashboardOf(t, api, "")
	if a.Failed.Total != len(rows) || a.Failed.Stale != 2 || !reflect.DeepEqual(a.Failed.Scans, rows[:3]) {
		t.Errorf("failed %d (%d stale) %s\nthe list has %s", a.Failed.Total, a.Failed.Stale, a.Failed.Scans, rows)
	}
	if a.Scans.Running != 1 || a.Scans.Queued != 1 || !a.Scans.Any {
		t.Errorf("scans %+v", a.Scans)
	}
	for _, status := range scanStatuses {
		for _, row := range scansOf(t, api, "status="+status) {
			var sc struct{ Status string }
			if json.Unmarshal(row, &sc); sc.Status != status {
				t.Errorf("status=%s lists %s", status, row)
			}
		}
	}
	for q, want := range map[string]string{"newest=false": "newest must be true", "newest=1": "newest must be true", "status=stopped": "status must be queued, running, done, failed or canceled"} {
		if c, b := req(api.List, "GET", "/v1/scans?"+q, "", nil); c != 400 || strings.TrimSpace(string(b)) != `{"error":"`+want+`"}` {
			t.Errorf("%s: %d %s", q, c, b)
		}
	}
}

// TestDashboardScans: the running scan first, then those that ended last, whatever their number; the last one that worked.
func TestDashboardScans(t *testing.T) {
	_, api, _, add := dashboardDB(t)
	ago := func(minutes int) time.Time {
		return time.Now().Add(-time.Duration(minutes) * time.Minute).Truncate(time.Second)
	}
	add(testScan{path: "/a", status: "done", at: ago(90)})
	b := add(testScan{path: "/b", status: "failed", err: "timeout", at: ago(5)})
	c := add(testScan{path: "/c", status: "running"})
	worked := ago(30)
	d := add(testScan{path: "/d", status: "done", at: worked})
	e := add(testScan{path: "/e", status: "done", at: ago(60)})
	add(testScan{path: "/f", status: "canceled", at: ago(1)})
	add(testScan{path: "/g", status: "queued"})
	a := dashboardOf(t, api, "")
	if got, want := idOf(t, a.Scans.Latest), []int64{c, b, d, e}; !slices.Equal(got, want) {
		t.Errorf("latest %v, want %v", got, want)
	}
	if !a.Scans.LastDoneAt.Equal(worked) {
		t.Errorf("last done %v, want %v", a.Scans.LastDoneAt, worked)
	}
	list := map[int64]string{}
	for _, row := range scansOf(t, api, "") {
		list[idOf(t, []json.RawMessage{row})[0]] = string(row)
	}
	for i, id := range idOf(t, a.Scans.Latest) {
		if string(a.Scans.Latest[i]) != list[id] {
			t.Errorf("a row differs from GET /v1/scans:\n%s\n%s", a.Scans.Latest[i], list[id])
		}
	}
}

// TestDashboardTrend: the sums of 30 days, from scans that ended as the worker ends them.
func TestDashboardTrend(t *testing.T) {
	owner, api, ctx, add := dashboardDB(t)
	noon := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	ago := func(days int) time.Time { return noon.AddDate(0, 0, -days) }
	// run is a scan that reports findings with these rules and ends days ago
	run := func(sc testScan, days int, asset string, account string, rules ...string) int64 {
		t.Helper()
		sc.status = "running"
		id := add(sc)
		for _, r := range rules {
			u := up{key: key(asset, account, r), kind: "iac", scanner: "x", ruleID: r, title: "t", severity: "high"}
			if account != "" {
				u.kind, u.account = "cloud", account
			}
			if _, err := owner.Pool.Exec(ctx, upsertFinding, upArgs(u, asset, id)...); err != nil {
				t.Fatal(err)
			}
		}
		if days < 0 { // more accounts to come
			return id
		}
		if err := owner.finish(ctx, id, asset, len(rules), nil, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Pool.Exec(ctx, "UPDATE scan SET finished_at = $2 WHERE id = $1", id, ago(days)); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const app = "https://github.com/example-org/app"
	repo := addRepo(t, owner, ctx, app)
	head, dev, old := testScan{path: app, repo: repo, ref: "HEAD"}, testScan{path: app, repo: repo, ref: "develop"}, testScan{path: app, repo: repo, ref: strings.Repeat("e", 40)}
	want := map[int]string{}

	add(testScan{path: app, repo: repo, ref: "HEAD", status: "failed", at: ago(28)}) // no result: day 28 stays empty, and the next is the first
	run(head, 27, app, "", "a", "b", "c")
	want[27] = "1: 3 (3, 0) 0"
	run(head, 26, app, "", "a", "d") // b and c are fixed, d is new
	want[26] = "1: 1 (0, 0) 2"
	run(old, 25, app, "", "a", "b", "d") // b came back; a commit is the same target
	want[25] = "1: 1 (0, 1) 0"
	run(head, 24, app, "", "a", "d") // and is fixed again
	want[24] = "1: 0 (0, 0) 1"
	run(dev, 23, app+"@develop", "", "a", "x") // a branch has findings of its own, so everything in its first scan is new
	run(head, 23, app, "", "a", "d", "e")
	want[23] = "2: 3 (2, 0) 0"
	run(dev, 22, app+"@develop", "", "a")
	want[22] = "1: 0 (0, 0) 1"
	run(testScan{path: app, repo: repo, ref: strings.Repeat("f", 40), pr: 3}, 21, app+"#pr/3", "", "a", "d", "y") // a pull request
	add(testScan{path: "/before", status: "done", at: ago(20)})                                                   // from before the counters, and a first scan
	add(testScan{path: "/x", status: "done", at: ago(40), counts: []int{9, 9, 9}})                                // too old to be shown, so the next isn't the first
	add(testScan{path: "/x", status: "done", at: ago(20), counts: []int{4, 1, 2}})
	want[20] = "2: ? (?, ?) ?"
	add(testScan{path: "/before", status: "done", at: ago(19)})
	want[19] = "1: ? (0, ?) ?" // not the first, so that part is known
	add(testScan{path: "/x", status: "done", at: ago(29), counts: []int{0, 0, 6}})
	want[29] = "1: 0 (0, 0) 6"

	// a login for another account, then one for both: only what is new to Berite is a first scan
	run(testScan{path: "aws", cloud: "aws", accounts: []string{"1"}}, 10, "aws", "1", "a", "b")
	want[10] = "1: 2 (2, 0) 0"
	run(testScan{path: "aws", cloud: "aws", accounts: []string{"2"}}, 9, "aws", "2", "a", "b", "c", "d", "e", "f")
	want[9] = "1: 6 (6, 0) 0"
	both := run(testScan{path: "aws", cloud: "aws", accounts: []string{"2", "3"}}, -1, "aws", "2", "a", "b", "c", "d", "e", "f", "g")
	for _, r := range []string{"a", "b", "c", "d"} {
		if _, err := owner.Pool.Exec(ctx, upsertFinding, upArgs(up{key: key("aws", "3", r), kind: "cloud", scanner: "x", ruleID: r, title: "t", severity: "high", account: "3"}, "aws", both)...); err != nil {
			t.Fatal(err)
		}
	}
	if err := owner.finish(ctx, both, "aws", 11, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Pool.Exec(ctx, "UPDATE scan SET finished_at = $2 WHERE id = $1", both, ago(8)); err != nil {
		t.Fatal(err)
	}
	want[8] = "1: 5 (4, 0) 0"

	run(testScan{path: "http://shop.test:80/a", target: "http://shop.test:80/a"}, 5, "http://shop.test:80/", "", "a", "b", "c", "d", "e")
	run(testScan{path: app, repo: repo, ref: "HEAD", typ: "import", scanner: "CodeQL"}, 5, app, "", "s1") // a tool's first import; the repository was scanned long ago
	want[5] = "2: 6 (6, 0) 0"
	run(head, 0, app, "", "a", "d", "e", "s1")
	want[0] = "1: 0 (0, 0) 0"

	a := dashboardOf(t, api, "?tz=UTC")
	for i, d := range a.Trend.Days {
		ago := 29 - i
		w := want[ago]
		if w == "" {
			w = "0: 0 (0, 0) 0"
		}
		if d.String() != w || d.Day != time.Now().UTC().AddDate(0, 0, -ago).Format(time.DateOnly) {
			t.Errorf("%d days ago, %s: %s, want %s", ago, d.Day, d, w)
		}
	}
	got := ""
	for _, f := range a.Trend.First {
		account := "-"
		if f.Account != nil {
			account = *f.Account
		}
		got += fmt.Sprintf("%s %s %s %d\n", f.Asset, account, f.Type, f.New)
	}
	// the default branch's 3 and its first import's 1 are one row
	if want := "aws 2 cloud 6\nhttp://shop.test:80/ - target 5\naws 3 cloud 4\n"; got != want {
		t.Errorf("first scans:\n%swant:\n%s", got, want)
	}
	if _, err := owner.Pool.Exec(ctx, "UPDATE scan SET pr = 1 WHERE path IN ('aws', 'http://shop.test:80/a')"); err != nil {
		t.Fatal(err)
	}
	if f := dashboardOf(t, api, "?tz=UTC").Trend.First; len(f) != 2 || f[0].Asset != app || f[0].New != 4 || f[0].Type != "repo" || f[1].Asset != app+"@develop" || f[1].New != 2 {
		t.Errorf("first scans of a repository and of its branch: %+v", f)
	}
}

// TestDashboardZone: a day begins at midnight where the reader is. An unknown zone is refused before the database is asked.
func TestDashboardZone(t *testing.T) {
	_, api, _, add := dashboardDB(t)
	const day = 24 * time.Hour
	midnight := time.Now().UTC().Truncate(day).Add(-5 * day) // in UTC, five days ago
	add(testScan{path: "/a", status: "done", at: midnight.Add(-time.Second), counts: []int{1, 0, 0}})
	add(testScan{path: "/a", status: "done", at: midnight, counts: []int{10, 0, 0}})
	add(testScan{path: "/a", status: "done", at: midnight.Add(6*time.Hour + 30*time.Minute), counts: []int{100, 0, 0}})
	add(testScan{path: "/a", status: "done", at: midnight.Add(18*time.Hour + 30*time.Minute), counts: []int{1000, 0, 0}})
	for zone, want := range map[string][3]int{ // new on the day before, that day and the day after
		"": {1, 1110, 0}, "UTC": {1, 1110, 0}, "Asia/Calcutta": {0, 111, 1000}, "Asia/Kolkata": {0, 111, 1000}, "Etc/GMT%2B7": {111, 1000, 0},
	} {
		a, got := dashboardOf(t, api, "?tz="+zone), [3]int{}
		for i := range got {
			for _, d := range a.Trend.Days {
				if d.Day == midnight.AddDate(0, 0, i-1).Format(time.DateOnly) {
					got[i] = *d.New
				}
			}
		}
		if got != want {
			t.Errorf("%q: %v, want %v", zone, got, want)
		}
	}
	none := &Service{} // no database
	for _, q := range []string{"tz=Nowhere/City", "tz=Local", "tz=%2B03", "tz=../zoneinfo/UTC", "tz=/etc/localtime", "tz=Europe", "tz=UTC%00"} {
		if c, b := req(none.Dashboard, "GET", "/v1/dashboard?"+q, "", nil); c != 400 || strings.TrimSpace(string(b)) != `{"error":"tz must be the name of a time zone, for example Europe/Istanbul"}` {
			t.Errorf("%s: %d %s", q, c, b)
		}
	}
	if c, b := req(none.Dashboard, "GET", "/v1/dashboard?zone=UTC", "", nil); c != 400 || !strings.Contains(string(b), "unknown parameter") {
		t.Errorf("another parameter: %d %s", c, b)
	}
}

// holdQuery counts a pool's queries that contain sql and holds the first one until free is closed.
type holdQuery struct {
	sql        string
	n          atomic.Int32
	held, free chan struct{}
}

func (h *holdQuery) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.Contains(d.SQL, h.sql) && h.n.Add(1) == 1 {
		close(h.held)
		<-h.free
	}
	return ctx
}

func (*holdQuery) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// TestDashboardLoad: it takes the counts' slot and one connection, no list waits for it, pages that ask while one is being
// answered share the next answer, and a database that doesn't answer in time is a 503 without a number.
func TestDashboardLoad(t *testing.T) {
	owner, api, ctx, add := dashboardDB(t)
	add(testScan{path: "/a", status: "done", counts: []int{1, 0, 0}})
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
	// the first page's answer stands still at its last query, when everything else is read
	hold := &holdQuery{sql: "width_bucket", held: make(chan struct{}), free: make(chan struct{})}
	cfg := api.Pool.Config()
	cfg.ConnConfig.Tracer = hold
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	api.Pool = pool
	const here, there = "Etc/GMT+12", "Pacific/Kiritimati" // never the same date
	today := func(zone string) string {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Fatal(err)
		}
		return time.Now().In(loc).Format(time.DateOnly)
	}
	var wg sync.WaitGroup
	ask := func(zone string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		wg.Go(func() { api.Dashboard(w, httptest.NewRequest("GET", "/v1/dashboard?tz="+url.QueryEscape(zone), nil)) })
		return w
	}
	first := ask(here)
	<-hold.held
	add(testScan{path: "/a", status: "running"})
	pages := []*httptest.ResponseRecorder{}
	for range 6 {
		pages = append(pages, ask(here))
	}
	other := ask(there)
	time.Sleep(200 * time.Millisecond) // the others would have their connections by now
	if n := pool.Stat().AcquiredConns(); n != 1 {
		t.Errorf("8 dashboards take %d connections", n)
	}
	if c, b := req(api.Groups, "GET", "/v1/findings/groups", "", nil); c != 200 {
		t.Errorf("a list while the dashboard waits: %d %s", c, b)
	}
	close(hold.free)
	wg.Wait()
	for i, w := range append(pages, first, other) {
		var a dashboardAnswer
		if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil || w.Code != 200 {
			t.Fatalf("page %d: %d %s", i, w.Code, w.Body)
		}
		if want := map[bool]string{true: today(there), false: today(here)}[w == other]; a.Trend.Days[29].Day != want {
			t.Errorf("page %d: today is %s, want %s", i, a.Trend.Days[29].Day, want)
		}
		if w != first && a.Scans.Running != 1 { // else it would show the time before the scan until the next one
			t.Errorf("page %d asked after the scan started: %+v", i, a.Scans)
		}
	}
	if n := hold.n.Load(); n > 4 { // the first page, the six together, and the other zone, which can come between two of them
		t.Errorf("8 pages at once are read %d times", n)
	}
	add(testScan{path: "/b", status: "queued"})
	if a := dashboardOf(t, api, ""); a.Scans.Queued != 1 {
		t.Errorf("a later page gets an old answer: %+v", a.Scans)
	}

	defer func(d time.Duration) { countsTimeout = d }(countsTimeout)
	countsTimeout = 300 * time.Millisecond
	slow := func(what string) {
		t.Helper()
		start := time.Now()
		c, b := req(api.Dashboard, "GET", "/v1/dashboard", "", nil)
		if took := time.Since(start); c != 503 || strings.TrimSpace(string(b)) != `{"error":"the database took too long to answer"}` || took > 3*time.Second {
			t.Errorf("%s: %d %s after %s", what, c, b, took)
		}
	}
	for _, table := range []string{"finding", "scan", "vulndb_state", "git_provider"} {
		unlock := lock(table)
		slow(table + " is locked")
		unlock()
	}
	countsSlot <- struct{}{}
	slow("a count runs")
	<-countsSlot
	countsTimeout = 5 * time.Second
	dashboardOf(t, api, "") // it answers again
}
