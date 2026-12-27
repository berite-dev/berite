package scan

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/migrations"
)

// TestDASTScanE2E runs the real ZAP baseline and Nuclei images (pinned data from `berite dbupdate`) against a small
// HTTP fixture this test serves on the gateway address of a fresh internal docker network: no security headers,
// a form without a CSRF token. Then: findings + API fields, an unchanged rescan, the headers added (fixed), and the
// worker-side refusals (target off the list, network not internal, DAST data missing) that leave findings alone.
// Needs DATABASE_URL, BERITE_VULNDB_DIR with dast/ from dbupdate, and the Docker socket. Sends no request off this host.
func TestDASTScanE2E(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	network, gateway := dastNetwork(t, ctx)
	var headers atomic.Bool
	ln, err := net.Listen("tcp", net.JoinHostPort(gateway, "0"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if headers.Load() {
			for k, v := range map[string]string{"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'",
				"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Permissions-Policy": "camera=()",
				"Cross-Origin-Embedder-Policy": "require-corp", "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
				"Cache-Control": "no-store"} {
				w.Header().Set(k, v)
			}
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><head><title>fixture</title></head><body><a href="/item/42">item</a>`+
			`<form action="/login" method="post"><input name="user"><input type="password" name="pw"></form></body></html>`)
	})}}
	srv.Start()
	t.Cleanup(srv.Close)
	target := "http://" + ln.Addr().String() + "/"
	t.Cleanup(func() { // e2eService cleans up assets under its root; a dast asset is the target origin's root
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset = $1", target)
		s.Pool.Exec(c, "DELETE FROM scan WHERE path = $1", target)
	})
	if s.DASTTargets, err = ParseTargets("http://" + ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	s.DASTNetwork, s.DASTRate, s.DASTMaxRequests = network, 150, 150*600
	s.Root = "" // a dast scan has no path

	sc := runDASTScan(t, ctx, s, target)
	var by map[string]int
	json.Unmarshal(sc.ByKind, &by)
	if sc.Status != "done" || sc.Path != nil || sc.Target == nil || *sc.Target != target || sc.Scanner != dastScanners || by["dast"] < 5 {
		t.Fatalf("scan: %+v by kind %s", sc, sc.ByKind)
	}
	var list struct {
		Findings []struct {
			ID                                            int64
			Asset, Kind, Title, Severity, Status, RuleID  string
			URL, Method, Parameter, Evidence, Description *string
			References                                    []string
			Sources                                       []struct{ Scanner, RuleID string }
		}
	}
	json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=dast").Body.Bytes(), &list)
	csp, csrf := -1, -1
	for i, f := range list.Findings {
		if f.Asset != target {
			continue
		}
		if f.Kind != "dast" || f.URL == nil || !strings.HasPrefix(*f.URL, target) {
			t.Errorf("finding %d: %+v", f.ID, f)
		}
		if f.Parameter != nil && *f.Parameter == "content-security-policy" && *f.URL == target {
			csp = i
		}
		if strings.Contains(f.Title, "Anti-CSRF") {
			csrf = i
		}
	}
	if csp < 0 || csrf < 0 {
		t.Fatalf("no CSP or CSRF finding on %s: %+v", target, list.Findings)
	}
	if f := list.Findings[csp]; len(f.Sources) != 2 || f.Sources[0].Scanner != "nuclei" || f.Sources[1].Scanner != "zap" || // json_agg ORDER BY scanner
		f.Severity != "medium" || f.Method == nil || *f.Method != "GET" || len(f.References) == 0 || f.Status != "open" {
		t.Errorf("CSP: ZAP and Nuclei should be one finding: %+v", f)
	}
	if f := list.Findings[csrf]; f.Evidence == nil || !strings.Contains(*f.Evidence, `<form action="/login"`) || f.Description == nil {
		t.Errorf("CSRF evidence: %+v", f)
	}
	t.Logf("scan %d: %d dast findings, raw %d, dup ratio %.2f", sc.ID, *sc.Findings, *sc.RawFindings, *sc.DupRatio)

	// GET /v1/scans shows the target; SARIF's location is the URL.
	var scans struct{ Scans []scanRow }
	json.Unmarshal(call(t, s.List, "/v1/scans?limit=1").Body.Bytes(), &scans)
	if len(scans.Scans) != 1 || scans.Scans[0].Path != nil || scans.Scans[0].Target == nil || *scans.Scans[0].Target != target {
		t.Errorf("list: %+v", scans.Scans)
	}
	id := strconv.FormatInt(sc.ID, 10)
	if w := call(t, s.SARIF, "/v1/scans/"+id+"/sarif", "id", id); !bytes.Contains(w.Body.Bytes(), []byte(`"uri":"`+target+`"`)) ||
		!bytes.Contains(w.Body.Bytes(), []byte(`"ruleId":"missing-header:content-security-policy"`)) {
		t.Errorf("sarif: no result located at %s", target)
	}

	// Unchanged rescan: same fingerprints, nothing new or fixed.
	sc2 := runDASTScan(t, ctx, s, target)
	if *sc2.NewFindings != 0 || *sc2.FixedFindings != 0 || *sc2.Findings != *sc.Findings {
		t.Errorf("unchanged rescan: %+v", sc2)
	}

	// Worker-side refusals and a timeout: not retried (a dast retry repeats every request), no finding changes status.
	for _, c := range []struct {
		name, class string
		mod         func() func()
		limit       time.Duration // the job's BERITE_SCAN_TIMEOUT
	}{
		{"target dropped from the list", "target_rejected", func() func() {
			old := s.DASTTargets
			s.DASTTargets = []string{"http://other.test:80"}
			return func() { s.DASTTargets = old }
		}, 0},
		{"network not internal", "dast_network", func() func() {
			old := s.DASTNetwork
			s.DASTNetwork = "bridge"
			return func() { s.DASTNetwork = old }
		}, 0},
		{"DAST data missing", "vulndb_missing", func() func() {
			old, vdb := s.VulnDB, t.TempDir()
			stamp, _ := os.ReadFile(old + "/updated")
			os.WriteFile(vdb+"/updated", stamp, 0o600)
			s.VulnDB = vdb
			return func() { s.VulnDB = old }
		}, 0},
		{"over BERITE_SCAN_TIMEOUT", "timeout", func() func() { return func() {} }, 5 * time.Second},
	} {
		undo := c.mod()
		var sid int64
		s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, $2, $1) RETURNING id", target, dastScanners).Scan(&sid)
		jctx, cancel := context.WithTimeout(ctx, cmp.Or(c.limit, time.Hour))
		err := s.RunJob(jctx, fmt.Appendf(nil, `{"scan_id":%d}`, sid))
		cancel()
		undo()
		var st, class string
		s.Pool.QueryRow(ctx, "SELECT status, error FROM scan WHERE id = $1", sid).Scan(&st, &class)
		var open int
		s.Pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = $1 AND status = 'open'", target).Scan(&open)
		if !errors.Is(err, queue.ErrNoRetry) || st != "failed" || class != c.class || open != *sc.Findings {
			t.Errorf("%s: err %v, scan %s %s, %d open (want failed %s, %d open)", c.name, err, st, class, open, c.class, *sc.Findings)
		}
	}

	// The fixture sends the headers now: their findings on / are fixed, the CSRF one stays open.
	headers.Store(true)
	sc3 := runDASTScan(t, ctx, s, target)
	var st string
	s.Pool.QueryRow(ctx, "SELECT status FROM finding WHERE id = $1", list.Findings[csp].ID).Scan(&st)
	var csrfSt string
	s.Pool.QueryRow(ctx, "SELECT status FROM finding WHERE id = $1", list.Findings[csrf].ID).Scan(&csrfSt)
	if sc3.Status != "done" || *sc3.FixedFindings < 1 || st != "fixed" || csrfSt != "open" {
		t.Errorf("after adding headers: %+v, CSP %s, CSRF %s", sc3, st, csrfSt)
	}
}

// runDASTScan runs one dast scan of target like the worker does and returns it as GET /v1/scans/{id} shows it.
func runDASTScan(t *testing.T, ctx context.Context, s *Service, target string) (sc scanRow) {
	t.Helper()
	var id int64
	if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, $2, $1) RETURNING id", target, s.dastNames()).Scan(&id); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id)); err != nil {
		t.Fatalf("scan %d: %v", id, err)
	}
	t.Logf("dast scan %d took %s", id, time.Since(start).Round(time.Millisecond))
	json.Unmarshal(call(t, s.Get, "/v1/scans/"+strconv.FormatInt(id, 10), "id", strconv.FormatInt(id, 10)).Body.Bytes(), &sc)
	return sc
}

// dastNetwork creates an internal docker network for this test (removed afterwards) and returns its name and the
// host's address on it, where the fixture listens: the only place the scanners can reach.
func dastNetwork(t *testing.T, ctx context.Context) (name, gateway string) {
	t.Helper()
	name = fmt.Sprintf("berite-dast-e2e-%d", os.Getpid())
	body := map[string]any{"Name": name, "Internal": true, "Labels": map[string]string{"io.berite.test": "1"}}
	if sn := os.Getenv("BERITE_TEST_SUBNET"); sn != "" { // a busy host can have Docker's default address pools full
		body["IPAM"] = map[string]any{"Config": []map[string]string{{"Subnet": sn}}}
	}
	dockerAPI(t, ctx, "POST", "/networks/create", body, nil)
	t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/networks/"+name, nil, nil) })
	var n struct {
		IPAM struct{ Config []struct{ Gateway string } }
	}
	dockerAPI(t, ctx, "GET", "/networks/"+name, nil, &n)
	if len(n.IPAM.Config) == 0 || n.IPAM.Config[0].Gateway == "" {
		t.Fatalf("network %s has no gateway: %+v", name, n)
	}
	return name, n.IPAM.Config[0].Gateway
}

// dockerAPI is one Docker Engine API call over the socket for test set-up; a non-2xx answer fails the test.
func dockerAPI(t *testing.T, ctx context.Context, method, path string, body, out any) {
	t.Helper()
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
	}}}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, method, "http://docker/v1.45"+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("docker %s %s: %s", method, path, resp.Status)
	}
	if raw, ok := out.(*[]byte); ok {
		*raw, _ = io.ReadAll(resp.Body)
	} else if out != nil {
		json.NewDecoder(resp.Body).Decode(out)
	}
}

// svnDB builds, in the Artemis image's own Python, an SVN wc.db whose REPOSITORY is a view that runs an FTS5 prefix
// query on the file's own data and returns root: what a hostile target can serve at /.svn/wc.db.
func svnDB(t *testing.T, ctx context.Context, root string) []byte {
	t.Helper()
	py := `import sqlite3, sys
d = sqlite3.connect("/tmp/wc.db")
d.execute("create virtual table f using fts5(root, detail=none)")
d.execute("insert into f(rowid, root) values (-7919, 'aa ab'), (104729, 'ac')")
d.execute("create view REPOSITORY as select ? as root from f where f match 'a*' limit 1".replace("?", repr(sys.argv[1])))
d.commit()
assert d.execute("select root from REPOSITORY").fetchone() == (sys.argv[1],)`
	var c struct{ Id string }
	dockerAPI(t, ctx, "POST", "/containers/create", map[string]any{"Image": artemis.image, "Entrypoint": []string{"python3", "-c", py, root},
		"User": artemisUser, "NetworkDisabled": true, "Labels": map[string]string{"io.berite.test": "1"},
		"HostConfig": map[string]any{"NetworkMode": "none", "CapDrop": []string{"ALL"}}}, &c)
	t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/containers/"+c.Id+"?force=true", nil, nil) })
	dockerAPI(t, ctx, "POST", "/containers/"+c.Id+"/start", nil, nil)
	var exit struct{ StatusCode int }
	if dockerAPI(t, ctx, "POST", "/containers/"+c.Id+"/wait", nil, &exit); exit.StatusCode != 0 {
		t.Fatalf("building wc.db exited %d", exit.StatusCode)
	}
	var archive []byte
	dockerAPI(t, ctx, "GET", "/containers/"+c.Id+"/archive?path=/tmp/wc.db", nil, &archive)
	tr := tar.NewReader(bytes.NewReader(archive))
	if _, err := tr.Next(); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(tr)
	if err != nil || !bytes.HasPrefix(b, []byte("SQLite format 3")) {
		t.Fatalf("wc.db: %d bytes, %v", len(b), err)
	}
	return b
}

// TestDASTNetworkMembers: a container on the DAST network that is not an allow-listed host fails the scan
// (dast_network, not retried) before any scanner runs; the target container itself, by alias, and Berite's own
// sandboxes are fine. Needs DATABASE_URL, BERITE_VULNDB_DIR and the Docker socket (image berite-git:2.56.1).
func TestDASTNetworkMembers(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	network, _ := dastNetwork(t, ctx)
	app := fmt.Sprintf("app-%d", os.Getpid())
	start := func(name string, labels map[string]string) {
		var c struct{ Id string }
		dockerAPI(t, ctx, "POST", "/containers/create?name="+name, map[string]any{"Image": "berite-git:2.56.1", "Cmd": []string{"sleep", "300"},
			"Labels": labels, "HostConfig": map[string]any{"NetworkMode": network},
			"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{network: map[string]any{"Aliases": []string{app}}}}}, &c)
		t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/containers/"+c.Id+"?force=true", nil, nil) })
		dockerAPI(t, ctx, "POST", "/containers/"+c.Id+"/start", nil, nil)
	}
	start(fmt.Sprintf("berite-dast-target-%d", os.Getpid()), nil)                // the target, by alias
	start(fmt.Sprintf("berite-dast-sandbox-%d", os.Getpid()), s.Docker.Labels()) // this worker's sandbox (also aliased)
	target := "http://" + app + ":8080/"
	s.DASTNetwork, s.DASTTargets = network, []string{"http://" + app + ":8080"}
	members, err := s.Docker.Members(ctx, network)
	if err != nil || len(members) != 2 || stranger(members, s.DASTTargets) != "" {
		t.Fatalf("members %+v (%v): want 2, no stranger", members, err)
	}
	// A container that only carries the sandbox label (another worker's, or anyone's) is not exempt
	fake := fmt.Sprintf("berite-dast-fake-%d", os.Getpid())
	var fc struct{ Id string }
	dockerAPI(t, ctx, "POST", "/containers/create?name="+fake, map[string]any{"Image": "berite-git:2.56.1", "Cmd": []string{"sleep", "300"},
		"Labels": map[string]string{"io.berite.sandbox": "1", "io.berite.worker": "other"}, "HostConfig": map[string]any{"NetworkMode": network}}, &fc)
	dockerAPI(t, ctx, "POST", "/containers/"+fc.Id+"/start", nil, nil)
	members, err = s.Docker.Members(ctx, network)
	dockerAPI(t, context.Background(), "DELETE", "/containers/"+fc.Id+"?force=true", nil, nil)
	if err != nil || stranger(members, s.DASTTargets) != fake {
		t.Fatalf("label-only sandbox: %+v (%v), want stranger %s", members, err, fake)
	}
	// A third container with no allow-listed name: refused before ZAP starts.
	stray := fmt.Sprintf("berite-dast-stray-%d", os.Getpid())
	var c struct{ Id string }
	dockerAPI(t, ctx, "POST", "/containers/create?name="+stray, map[string]any{"Image": "berite-git:2.56.1", "Cmd": []string{"sleep", "300"},
		"HostConfig": map[string]any{"NetworkMode": network}}, &c)
	t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/containers/"+c.Id+"?force=true", nil, nil) })
	dockerAPI(t, ctx, "POST", "/containers/"+c.Id+"/start", nil, nil)
	var sid int64
	s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, $2, $1) RETURNING id", target, dastScanners).Scan(&sid)
	t.Cleanup(func() { s.Pool.Exec(context.Background(), "DELETE FROM scan WHERE id = $1", sid) })
	began := time.Now()
	err = s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, sid))
	var st, class string
	s.Pool.QueryRow(ctx, "SELECT status, error FROM scan WHERE id = $1", sid).Scan(&st, &class)
	if !errors.Is(err, queue.ErrNoRetry) || !strings.Contains(err.Error(), stray) || st != "failed" || class != "dast_network" || time.Since(began) > 20*time.Second {
		t.Errorf("stray container: err %v, scan %s %s after %s", err, st, class, time.Since(began))
	}
}

func TestStranger(t *testing.T) {
	allowed, err := ParseTargets("http://juice-shop:3000, https://10.0.0.5:8443, http://[fd00:000b:0:0:0:0:0:10]:3000, http://[fe80::6]:3000")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		m    docker.Member
		want string
	}{
		{docker.Member{Names: []string{"berite-js-1", "172.20.0.3", "juice-shop"}}, ""}, // alias
		{docker.Member{Names: []string{"Juice-Shop", ""}}, ""},                          // container name, any case
		{docker.Member{Names: []string{"db", "10.0.0.5"}}, ""},                          // allow-listed IP
		{docker.Member{Names: []string{"zap-x", "172.20.0.9"}, Sandbox: true}, ""},
		{docker.Member{Names: []string{"canary", "172.20.0.4", "juice-shop-2"}}, "canary"},
		{docker.Member{Names: []string{"other", ""}}, "other"},
		{docker.Member{Names: []string{"web", "172.20.0.6", "fd00:b::10"}}, ""},      // both families, the IPv6 one listed
		{docker.Member{Names: []string{"web2", "172.20.0.7", "fd00:b::11"}}, "web2"}, // the next IPv6 address
		{docker.Member{Names: []string{"ll", "", "fe80::6%eth0"}}, "ll"},             // a zone never matches the zone-less fe80::6
		{docker.Member{Names: []string{"v4only", "172.20.0.8", ""}}, "v4only"},       // no IPv6 address: "" matches nothing
	} {
		if got := stranger([]docker.Member{c.m}, allowed); got != c.want {
			t.Errorf("%+v: %q, want %q", c.m, got, c.want)
		}
	}
}

// A dast scan fixes a finding only when every scanner that reported it ran in that scan (scan.scanner): the Artemis and
// active Nuclei runs are opt-in, so a scan with them switched off must leave their findings open. Needs a throwaway
// Postgres.
func TestDASTFixScope(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close) // registered first, so it runs after the deletes below
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	asset := "http://fix-scope-" + randHex(6) + ":80/"
	t.Cleanup(func() {
		pool.Exec(context.Background(), "DELETE FROM finding WHERE asset = $1", asset)
		pool.Exec(context.Background(), "DELETE FROM scan WHERE path = $1", asset)
	})
	s := &Service{Pool: pool}
	scanWith := func(names string) (id int64) {
		t.Helper()
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, $2, $1) RETURNING id", asset, names).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	report := func(scanID int64, finding string, scanners ...string) {
		t.Helper()
		for _, sc := range scanners {
			u := up{key: key("dast", asset, finding), kind: "dast", scanner: sc, ruleID: finding, title: finding, severity: "high", url: asset}
			if _, err := pool.Exec(ctx, upsertFinding, upArgs(u, asset, scanID)...); err != nil {
				t.Fatal(err)
			}
		}
	}
	status := func(finding string) (st string) {
		t.Helper()
		if err := pool.QueryRow(ctx, "SELECT status FROM finding WHERE key = $1", key("dast", asset, finding)).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}

	first := scanWith("zap,nuclei,artemis,artemis-inject,nuclei-active")
	report(first, "active-only", "nuclei-active")
	report(first, "artemis-only", "artemis")
	report(first, "inject-only", "artemis-inject")
	report(first, "zap-and-artemis", "zap", "artemis")
	report(first, "zap-only", "zap")
	if err := s.finish(ctx, first, asset, 6, nil, nil); err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct {
		names string
		want  map[string]string
	}{
		// Artemis off: only what ZAP and Nuclei alone reported can be fixed
		{"zap,nuclei", map[string]string{"artemis-only": "open", "inject-only": "open", "zap-and-artemis": "open", "zap-only": "fixed"}},
		// injection checks off
		{"zap,nuclei,artemis", map[string]string{"artemis-only": "fixed", "inject-only": "open", "zap-and-artemis": "fixed"}},
		// a sampled check can't prove absence: its findings stay open until ignored
		{"zap,nuclei,artemis,artemis-inject", map[string]string{"inject-only": "open", "active-only": "open"}},
		{"zap,nuclei,nuclei-active", map[string]string{"active-only": "fixed"}},
	} {
		if err := s.finish(ctx, scanWith(c.names), asset, 0, nil, nil); err != nil {
			t.Fatal(err)
		}
		for f, want := range c.want {
			if got := status(f); got != want {
				t.Errorf("scan %d (%s): %s is %s, want %s", i, c.names, f, got, want)
			}
		}
	}
}

// Injection checks test a random sample of URLs and stop at the first hit, reporting a batch probe (parameter "") or
// the minimised parameter: two identical scans of an unchanged target report different things. Neither may turn
// a finding fixed or split one finding in two. Needs a throwaway Postgres.
func TestDASTSampledNeverFixed(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	origin := "http://sampled-" + randHex(6) + ":80"
	target := origin + "/"
	t.Cleanup(func() {
		pool.Exec(context.Background(), "DELETE FROM finding WHERE asset = $1", target)
		pool.Exec(context.Background(), "DELETE FROM scan WHERE path = $1", target)
	})
	s := &Service{Pool: pool}
	sqli, idx := "sql_injection_detector:sql_injection:core", "directory_index:directory_index"
	for i, reps := range [][]dastReport{
		{{scanner: "artemis-inject", ruleID: sqli, url: origin + `/item?id='"&a='"&act='"`, severity: "high"},
			{scanner: "artemis", ruleID: idx, url: origin + "/files/", severity: "medium"}},
		{{scanner: "artemis-inject", ruleID: sqli, url: origin + `/item?id='"`, param: "id", severity: "high"},
			{scanner: "artemis-inject", ruleID: sqli, url: origin + `/product?pid='"`, param: "pid", severity: "high"}},
	} {
		var id int64
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, 'zap,nuclei,artemis,artemis-inject', $1) RETURNING id",
			target).Scan(&id); err != nil {
			t.Fatal(err)
		}
		found, raw := mergeDAST(origin, reps)
		if err := pool.SendBatch(ctx, s.dastBatch(id, origin, found)).Close(); err != nil {
			t.Fatal(err)
		}
		if err := s.finish(ctx, id, target, raw, nil, nil); err != nil {
			t.Fatal(err)
		}
		var fixed, open, items int
		if err := pool.QueryRow(ctx, `SELECT (SELECT fixed_findings FROM scan WHERE id = $2), count(*) FILTER (WHERE status = 'open'),
			count(*) FILTER (WHERE url LIKE '%/item?%') FROM finding WHERE asset = $1`, target, id).Scan(&fixed, &open, &items); err != nil {
			t.Fatal(err)
		}
		if want := 2 + i; fixed != 0 || open != want || items != 1 {
			t.Errorf("scan %d: fixed %d, open %d, /item findings %d; want 0, %d, 1", i+1, fixed, open, items, want)
		}
	}
}

// A finding is one per origin, so it is stored on the origin's root. Each target sees only its own pages and
// headers, so a scan fixes only what a scan of the same target saw last: a root scan never fixes a finding only
// /admin/ can reach, a scan of /admin/ (which sends every header) never fixes the root's missing header. Each target
// keeps its own rescans. Needs a throwaway Postgres.
func TestDASTOriginAsset(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	origin := "http://paths-" + randHex(6) + ":80"
	t.Cleanup(func() {
		pool.Exec(context.Background(), "DELETE FROM finding WHERE starts_with(asset, $1)", origin)
		pool.Exec(context.Background(), "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE starts_with(path, $1))", origin)
		pool.Exec(context.Background(), "DELETE FROM scan WHERE starts_with(path, $1)", origin)
	})
	s := &Service{Pool: pool, BlobDir: t.TempDir(), DASTTargets: []string{origin}}
	header := dastReport{scanner: "nuclei", ruleID: "http-missing-security-headers:x-frame-options", url: origin + "/", severity: "info"}
	root := dastReport{scanner: "nuclei", ruleID: "tech-detect:nginx", url: origin + "/", severity: "info"}
	admin := dastReport{scanner: "nuclei", ruleID: "git-config", url: origin + "/admin/.git/config", severity: "medium"}
	for i, c := range []struct {
		path string
		reps []dastReport
		want string // statuses of header, root, admin
	}{
		{"/", []dastReport{header, root}, "open open"},
		{"/admin/", []dastReport{admin}, "open open open"},  // every header there: the root's header stays open
		{"/", []dastReport{header, root}, "open open open"}, // the root never asks for /admin/.git/config
		{"/admin/", nil, "open open fixed"},
		{"/", nil, "fixed fixed fixed"},
	} {
		var id int64
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, 'zap,nuclei', $1) RETURNING id", origin+c.path).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if err := s.saveDAST(ctx, id, origin, c.reps, nil); err != nil {
			t.Fatal(err)
		}
		var assets []string
		var status string
		if err := pool.QueryRow(ctx, `SELECT array_agg(DISTINCT asset), string_agg(status, ' ' ORDER BY CASE rule_id
			WHEN 'missing-header:x-frame-options' THEN 1 WHEN 'tech-detect:nginx' THEN 2 ELSE 3 END) FROM finding WHERE starts_with(asset, $1)`,
			origin).Scan(&assets, &status); err != nil {
			t.Fatal(err)
		}
		if status != c.want || !slices.Equal(assets, []string{origin + "/"}) {
			t.Errorf("scan %d of %s: header, root page, admin page %s on %q, want %s on %s/", i+1, c.path, status, assets, c.want, origin)
		}
	}

	// a finding an older version stored under a path moves to the origin's root; a scan of that path fixes it
	old := origin + "/shop/"
	var id int64
	if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, 'zap,nuclei', $1) RETURNING id", old).Scan(&id); err != nil {
		t.Fatal(err)
	}
	u := up{key: key("dast", old, "x"), kind: "dast", scanner: "zap", ruleID: "zap:1", title: "x", severity: "low", url: old}
	if _, err := pool.Exec(ctx, upsertFinding, upArgs(u, old, id)...); err != nil {
		t.Fatal(err)
	}
	sql, err := fs.ReadFile(migrations.FS, "0028_dast_origin_asset.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(sql)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ path, want string }{{"/", "open"}, {"/shop/", "fixed"}} {
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, 'zap,nuclei', $1) RETURNING id", origin+c.path).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if err := s.saveDAST(ctx, id, origin, nil, nil); err != nil {
			t.Fatal(err)
		}
		var asset, status string
		if err := pool.QueryRow(ctx, "SELECT asset, status FROM finding WHERE key = $1", u.key).Scan(&asset, &status); err != nil || asset != origin+"/" || status != c.want {
			t.Errorf("old path finding after the migration and a scan of %s: %q %s %v, want %s/ %s", c.path, asset, status, err, origin, c.want)
		}
	}

	// every target is rescanned, not only the origin's newest one
	if _, err := pool.Exec(ctx, "UPDATE scan SET status = 'done', finished_at = now() - interval '2 hours' WHERE starts_with(path, $1)", origin); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rescan(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	var queued []string
	if err := pool.QueryRow(ctx, "SELECT array_agg(path ORDER BY path) FROM scan WHERE starts_with(path, $1) AND status = 'queued'", origin).Scan(&queued); err != nil ||
		!slices.Equal(queued, []string{origin + "/", origin + "/admin/", origin + "/shop/"}) {
		t.Errorf("rescans queued for %q (%v), want /, /admin/ and /shop/", queued, err)
	}
}

// A scan whose ZAP crawl was cut short leaves what ZAP reported earlier open, alone or with Nuclei, with a dast gap, and
// still fixes Nuclei's own findings. It does not take over what ZAP saw from another target of the origin: the next
// whole scan of / fixes its own findings, never /admin/'s. Needs a throwaway Postgres.
func TestDASTCrawlCut(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	origin := "http://cut-" + randHex(6) + ":80"
	t.Cleanup(func() {
		pool.Exec(context.Background(), "DELETE FROM finding WHERE starts_with(asset, $1)", origin)
		pool.Exec(context.Background(), "DELETE FROM scan WHERE starts_with(path, $1)", origin)
	})
	s := &Service{Pool: pool, BlobDir: t.TempDir(), DASTTargets: []string{origin}}
	admin := dastReport{scanner: "zap", ruleID: "10011", url: origin + "/admin/", severity: "low"}
	root := []dastReport{{scanner: "zap", ruleID: "10010", url: origin + "/last", severity: "low"},
		{scanner: "zap", ruleID: "10038-1", url: origin + "/", severity: "medium"},
		{scanner: "nuclei", ruleID: "http-missing-security-headers:content-security-policy", url: origin + "/", severity: "info"},
		{scanner: "nuclei", ruleID: "tech-detect:nginx", url: origin + "/", severity: "info"}}
	for i, c := range []struct {
		path string
		reps []dastReport
		cut  bool
		want string // statuses of ZAP's root and admin findings, the merged header, Nuclei's
	}{
		{"/admin/", []dastReport{admin}, false, "open"},
		{"/", root, false, "open open open open"},
		{"/", nil, true, "open open open fixed"},
		{"/", nil, false, "fixed open fixed fixed"},
		{"/admin/", nil, false, "fixed fixed fixed fixed"},
	} {
		var id int64
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, 'zap,nuclei', $1) RETURNING id", origin+c.path).Scan(&id); err != nil {
			t.Fatal(err)
		}
		var cut []coverageGap
		if c.cut {
			cut = []coverageGap{dastGap(zap.name, zapCutReason, []string{})}
		}
		if err := s.saveDAST(ctx, id, origin, c.reps, cut); err != nil {
			t.Fatal(err)
		}
		var status string
		var gaps []coverageGap
		if err := pool.QueryRow(ctx, `SELECT (SELECT string_agg(status, ' ' ORDER BY rule_id) FROM finding WHERE asset = $1),
			(SELECT coverage_gaps FROM scan WHERE id = $2)`, origin+"/", id).Scan(&status, &gaps); err != nil {
			t.Fatal(err)
		}
		if gap := len(gaps) == 1 && gaps[0].Check == "dast" && gaps[0].Reason == zapCutReason; status != c.want || gap != c.cut || !c.cut && len(gaps) > 0 {
			t.Errorf("scan %d of %s (cut %t): %s, gaps %+v; want %s", i+1, c.path, c.cut, status, gaps, c.want)
		}
	}
}

// dastBox is a Sandbox whose scanners print the stdout and stderr set for their image.
type dastBox struct {
	funcBox
	out map[string][2]string
}

func (b dastBox) Run(_ context.Context, s docker.Spec, stdout func(io.Reader) error) (int, string, error) {
	return 0, b.out[s.Image][1], stdout(strings.NewReader(b.out[s.Image][0]))
}

// One crashed Artemis check must not cost the results of the whole scan: they are saved, what Artemis reported earlier
// stays open, a gap names the check, and the next whole scan fixes what is gone. A target that stopped answering still
// fails the scan. Needs a throwaway Postgres.
func TestDASTArtemisCrash(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	origin := "http://crash-" + randHex(6) + ":80"
	target := origin + "/"
	t.Cleanup(func() {
		pool.Exec(context.Background(), "DELETE FROM finding WHERE asset = $1", target)
		pool.Exec(context.Background(), "DELETE FROM scan WHERE path = $1", target)
	})
	vulnDB := t.TempDir()
	os.WriteFile(filepath.Join(vulnDB, "updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600)
	fakeDAST(t, vulnDB, minTemplates, minTemplates, nucleiTemplatesRelease, true)
	box := dastBox{out: map[string][2]string{zap.image: {`{"site":[]}`, zapCrawled}}}
	s := &Service{Pool: pool, BlobDir: t.TempDir(), VulnDB: vulnDB, VulnDBMaxAge: time.Hour, Sandbox: box,
		DASTTargets: []string{origin}, DASTArtemis: "detect", DASTRate: 1, DASTMaxRequests: 600}
	hit := func(module, path string) string {
		return fmt.Sprintf(`{"module":%q,"type":"exposed","severity":"high","url":%q}`+"\n", module, origin+path)
	}
	tech := fmt.Sprintf(`{"template-id":"tech-detect","info":{"name":"nginx","severity":"info"},"matched-at":%q}`+"\n", target)
	stats := func(crashed, errors, unreached int) string {
		return fmt.Sprintf(`{"tasks": 6, "crashed": %d, "errors": %d, "reports": 1, "requests": 100, "refused": 0, "unreached": %d}`, crashed, errors, unreached)
	}
	crash := `{"error": {"module": "vcs", "reason": ""}}` + "\n"
	for _, c := range []struct {
		name, nuclei, artemis, stderr, class string
		want, checks                         string // statuses of the backup, nginx and .git findings; the gap's checks
	}{
		{"whole", tech, hit("bruter", "/a.sql") + hit("vcs", "/.git/"), stats(0, 0, 0), "", "open open open", ""},
		{"target gone", "", "", crash + stats(1, 1, 11), "scanner_incomplete", "open open open", ""},
		{"one check crashed", "", hit("bruter", "/a.sql"), crash + stats(1, 1, 0), "", "open fixed open", "vcs"},
		{"whole again", "", hit("bruter", "/a.sql"), stats(0, 0, 0), "", "open fixed fixed", ""},
	} {
		box.out[nuclei.image] = [2]string{c.nuclei, `{"percent":"100","requests":"10","total":"10","errors":"0","templates":"1"}`}
		box.out[artemis.image] = [2]string{c.artemis, c.stderr}
		var id int64
		if err := pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target, status) VALUES ($1, 'zap,nuclei,artemis', $1, 'running') RETURNING id", target).Scan(&id); err != nil {
			t.Fatal(err)
		}
		err := s.runDAST(ctx, id, target, "zap,nuclei,artemis")
		class := ""
		if ce := (*classErr)(nil); errors.As(err, &ce) {
			class = ce.class
		}
		if class != c.class || class == "" && err != nil {
			t.Fatalf("%s: %v, want %q", c.name, err, c.class)
		}
		var status string
		var gaps []coverageGap
		if err := pool.QueryRow(ctx, `SELECT (SELECT string_agg(status, ' ' ORDER BY rule_id) FROM finding WHERE asset = $1),
			(SELECT coalesce(coverage_gaps, '[]') FROM scan WHERE id = $2)`, target, id).Scan(&status, &gaps); err != nil {
			t.Fatal(err)
		}
		checks := ""
		for _, g := range gaps {
			checks += g.Check + " " + g.Scanner + " " + strings.Join(g.Examples, ",")
		}
		if want := map[bool]string{true: "dast artemis " + c.checks}[c.checks != ""]; checks != want {
			t.Errorf("%s: gaps %+v, want %q", c.name, gaps, want)
		}
		if status != c.want {
			t.Errorf("%s: %s, want %s", c.name, status, c.want)
		}
	}
}

// Attack payloads run once: a dast scan with Artemis' injection checks or Nuclei's active run gets one attempt, so
// neither a retry nor a re-claim after the worker died sends them again; the next worker start marks it failed. Needs a
// throwaway Postgres.
func TestDASTInjectOneAttempt(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	target := "http://once-" + randHex(6) + ":80/"
	t.Cleanup(func() {
		pool.Exec(context.Background(), "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)", target)
		pool.Exec(context.Background(), "DELETE FROM scan WHERE path = $1", target)
	})
	s, api := &Service{Pool: pool}, rolePool(t, ctx, "berite_api") // enqueue with the shipped grants: api may only INSERT into job
	for names, want := range map[string]string{"zap,nuclei,artemis,artemis-inject": "failed", "zap,nuclei,nuclei-active": "failed",
		"zap,nuclei,artemis": "queued"} {
		id, err := s.enqueue(ctx, api, target, names, false, &target, nil, nil, nil, nil, nil, "")
		if err != nil {
			t.Fatal(names, err)
		}
		wantMax := 3 // the column default
		if want == "failed" {
			wantMax = 1 // it sends attack payloads: one attempt
		}
		var max int
		if err := pool.QueryRow(ctx, "SELECT max_attempts FROM job WHERE kind = $1 AND payload->>'scan_id' = $2", JobKind, strconv.FormatInt(id, 10)).Scan(&max); err != nil || max != wantMax {
			t.Errorf("%s: max_attempts %d (%v), want %d", names, max, err, wantMax)
		}
		// what a worker killed during its first attempt leaves: the attempt counted, the lease expired
		if _, err := pool.Exec(ctx, `UPDATE job SET attempts = attempts + 1, locked_until = now() - interval '1 second'
			WHERE kind = $1 AND payload->>'scan_id' = $2`, JobKind, strconv.FormatInt(id, 10)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.FailStale(ctx); err != nil {
			t.Fatal(err)
		}
		var status string
		if err := pool.QueryRow(ctx, "SELECT status FROM scan WHERE id = $1", id).Scan(&status); err != nil || status != want {
			t.Errorf("%s after a killed attempt: %s (%v), want %s", names, status, err, want)
		}
	}
}

// A rescan of a dast target runs what the worker's BERITE_DAST_ARTEMIS and BERITE_DAST_NUCLEI allow today, not the last
// scan's list: with that list, a run switched off since would be refused again. Needs a throwaway Postgres.
func TestDASTRescanNames(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	origin := "http://rescan-" + randHex(6) + ":8080"
	target := origin + "/"
	t.Cleanup(func() { pool.Exec(context.Background(), "DELETE FROM scan WHERE path = $1", target) })
	s := &Service{Pool: pool, DASTTargets: []string{origin}}
	for _, c := range []struct{ mode, nuclei, last, status, want string }{
		{"off", "detect", "zap,nuclei,artemis,artemis-inject,nuclei-active", "done", "zap,nuclei"},
		{"inject", "active", "zap,nuclei", "done", "zap,nuclei,artemis,artemis-inject,nuclei-active"},
		// a scan the worker refused for asking for more than its setting allows is still due, with today's list
		{"detect", "detect", "zap,nuclei,artemis,artemis-inject", "failed", "zap,nuclei,artemis"},
		{"off", "detect", "zap,nuclei,nuclei-active", "failed", "zap,nuclei"},
	} {
		if _, err := pool.Exec(ctx, "UPDATE scan SET status = 'done', finished_at = now() - interval '2 hours' WHERE path = $1", target); err != nil {
			t.Fatal(err)
		}
		var class *string // the worker's own refusal of the last scan's list, as RunJob records it
		var ce *classErr
		if c.status == "failed" && errors.As((&Service{DASTTargets: s.DASTTargets, DASTArtemis: c.mode, DASTNuclei: c.nuclei}).runDAST(ctx, 0, target, c.last), &ce) {
			class = &ce.class
		}
		if _, err := pool.Exec(ctx, `INSERT INTO scan (path, scanner, target, status, error, finished_at)
			VALUES ($1, $2, $1, $3, $4, now() - interval '2 hours')`, target, c.last, c.status, class); err != nil {
			t.Fatal(err)
		}
		s.DASTArtemis, s.DASTNuclei = c.mode, c.nuclei
		if _, err := s.Rescan(ctx, time.Hour); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := pool.QueryRow(ctx, "SELECT scanner FROM scan WHERE path = $1 AND status = 'queued'", target).Scan(&got); err != nil || got != c.want {
			t.Errorf("BERITE_DAST_ARTEMIS=%s BERITE_DAST_NUCLEI=%s after a %s %s scan: rescan runs %q (%v), want %q", c.mode, c.nuclei, c.status,
				c.last, got, err, c.want)
		}
	}
}

// nucleiApp serves TestNucleiActiveE2E's target on 8080 from the ZAP image's Python: one path answers like a path
// traversal (it reads no file) unless PATCHED=1. It links and redirects to the canary, ports 8081 and 9091 of the same
// host, which some upstream templates ask for. It prints a line per request the canary gets and per one that is no read.
const nucleiApp = `import http.server as s, os, threading, urllib.parse as up
canary = 'http://%s:8081/' % os.environ['APP']
class R(s.BaseHTTPRequestHandler):
    timeout = 5  # an attack may announce a body it does not send
    def log_message(self, *a): pass
    def answer(self):
        if self.server.server_port != 8080:
            print('canary', self.server.server_port, self.command, self.path, flush=True)
        elif self.command not in ('GET', 'HEAD', 'OPTIONS'):
            print('write', flush=True)
        try:
            self.rfile.read(int(self.headers.get('Content-Length') or 0))
        except (ValueError, OSError):
            pass
        path, _, query = self.path.partition('?')
        code, body = 404, 'not found'
        if path == '/':
            code, body = 200, '<html><head><title>app</title></head><body><a href="/away">away</a> <a href="%s">canary</a></body></html>' % canary
        elif path == '/away':
            code, body = 302, ''
        elif path == '/index.php' and up.unquote(query).endswith('=../../etc/passwd') and os.environ.get('PATCHED') != '1':
            code, body = 200, 'root:x:0:0:root:/root:/bin/sh\n'
        self.send_response(code)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        if code == 302:
            self.send_header('Location', canary)
        self.end_headers()
        self.wfile.write(body.encode())
    do_GET = do_HEAD = do_OPTIONS = do_POST = do_PUT = do_PATCH = do_DELETE = answer
for port in (8081, 9091):
    threading.Thread(target=s.ThreadingHTTPServer(('', port), R).serve_forever, daemon=True).start()
s.ThreadingHTTPServer(('', 8080), R).serve_forever()`

// TestNucleiActiveE2E runs an active, a detect and an active scan with the real images against nucleiApp, patched before
// the last: the finding opens, survives the detect scan and is fixed. Only the active scans send anything but reads, and
// no scan reaches the canary. Needs DATABASE_URL, BERITE_VULNDB_DIR with dast/ from dbupdate and the Docker socket.
// About 7 minutes: run it alone, with go test -run TestNucleiActiveE2E -timeout 30m.
func TestNucleiActiveE2E(t *testing.T) {
	s, _ := e2eService(t, t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // e2eService's 8 minutes fit one scan
	defer cancel()
	network, _ := dastNetwork(t, ctx)
	app := fmt.Sprintf("berite-dast-active-%d", os.Getpid())
	remove := func() { dockerAPI(t, context.Background(), "DELETE", "/containers/"+app+"?force=true", nil, nil) }
	target := "http://" + app + ":8080/"
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset = $1", target)
		s.Pool.Exec(c, "DELETE FROM scan WHERE path = $1", target)
	})
	s.DASTTargets, s.DASTNetwork, s.DASTRate, s.DASTMaxRequests = []string{"http://" + app + ":8080"}, network, 150, 150*600
	s.Root = ""

	for _, c := range []struct{ mode, names, patched, want string }{
		{"active", "zap,nuclei,nuclei-active", "0", "open"},
		{"detect", "zap,nuclei", "0", "open"},
		{"active", "zap,nuclei,nuclei-active", "1", "fixed"},
	} {
		func() {
			dockerAPI(t, ctx, "POST", "/containers/create?name="+app, map[string]any{"Image": zap.image, "Entrypoint": []string{"python3", "-c", nucleiApp},
				"Env": []string{"APP=" + app, "PATCHED=" + c.patched}, "Labels": map[string]string{"io.berite.test": "1"},
				"HostConfig": map[string]any{"NetworkMode": network}}, nil)
			defer remove()
			dockerAPI(t, ctx, "POST", "/containers/"+app+"/start", nil, nil)
			s.DASTNuclei = c.mode
			sc := runDASTScan(t, ctx, s, target)
			if sc.Status != "done" || sc.Scanner != c.names {
				t.Fatalf("%s scan: %+v (error %v)", c.mode, sc, sc.Error)
			}
			var status, severity string
			if err := s.Pool.QueryRow(ctx, `SELECT f.status, f.severity FROM finding f JOIN finding_source fs ON fs.finding_id = f.id
				WHERE f.asset = $1 AND fs.scanner = 'nuclei-active' AND fs.rule_id = 'generic-linux-lfi'`, target).Scan(&status, &severity); err != nil ||
				status != c.want || severity != "high" {
				t.Errorf("%s scan (patched %s): generic-linux-lfi is %s %s (%v), want high %s", c.mode, c.patched, severity, status, err, c.want)
			}
			var logs []byte
			dockerAPI(t, ctx, "GET", "/containers/"+app+"/logs?stdout=1", nil, &logs)
			if n := bytes.Count(logs, []byte("write\n")); (n > 0) != (c.mode == "active") {
				t.Errorf("%s scan sent %d requests other than GET, HEAD and OPTIONS", c.mode, n)
			}
			if bytes.Contains(logs, []byte("canary ")) {
				t.Errorf("%s scan reached the canary on another port:\n%s", c.mode, logs)
			}
		}()
	}
}

// TestArtemisScanE2E runs an inject, then a detect scan with the real images against a fixture whose endpoints answer
// like injectable code (nothing in it is), plus a canary on another port of the same host that the fixture links and
// redirects to, which must never get a request. Needs DATABASE_URL, BERITE_VULNDB_DIR with dast/ from dbupdate, the
// Docker socket and the berite-artemis image (COMPOSE_PROFILES=artemis docker compose build artemis). About 7
// minutes: run it alone, with go test -run TestArtemisScanE2E -timeout 30m.
func TestArtemisScanE2E(t *testing.T) {
	needImage(t, artemis.image)
	s, _ := e2eService(t, t.TempDir())
	logs := captureLogs(t) // artemisDone logs each run's refused requests

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // e2eService's 8 minutes fit one scan
	defer cancel()
	network, gateway := dastNetwork(t, ctx)
	var canary atomic.Int32
	cln, err := net.Listen("tcp", net.JoinHostPort(gateway, "0"))
	if err != nil {
		t.Fatal(err)
	}
	csrv := &httptest.Server{Listener: cln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canary.Add(1)
		t.Logf("canary got %s %s (%s)", r.Method, r.URL, r.UserAgent())
	})}}
	csrv.Start()
	t.Cleanup(csrv.Close)
	elsewhere := "http://" + cln.Addr().String() + "/canary"
	// The reporter must never open it: SQLite with FTS5 in the process that runs the proxy. Opened, it gives the
	// ..._with_credentials report.
	wcDB := svnDB(t, ctx, "http://u:"+randHex(4)+"@x/")
	shell := regexp.MustCompile(`echo ([0-9a-f]+)\$\(\((\d+)\*(\d+)\)\)([0-9a-f]+)`)
	ln, err := net.Listen("tcp", net.JoinHostPort(gateway, "0"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, `<html><head><title>fixture</title><link rel="stylesheet" href="/static/css/site.css"></head><body>`+
				`<a href="/item?id=1">item</a> <a href="/file?name=intro.txt">file</a> <a href="/ping?host=localhost">ping</a> `+
				`<a href="/go-away">away</a> <a href="%s">canary</a> <img src="https://bucket-x.s3.amazonaws.com/a/b.png"></body></html>`, elsewhere)
		case "/static/", "/static/css/":
			fmt.Fprint(w, `<html><head><title>Index of /static/</title></head><body><h1>Index of /static/</h1><a href="css/">css/</a></body></html>`)
		case "/static/css/site.css":
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, "body{}")
		case "/.git/HEAD":
			fmt.Fprint(w, "ref: refs/heads/main\n")
		case "/.git/config":
			fmt.Fprint(w, "[core]\n\trepositoryformatversion = 0\n")
		case "/.svn/wc.db":
			w.Write(wcDB)
		case "/backup.sql":
			fmt.Fprint(w, "CREATE TABLE users (id int, name text);\nINSERT INTO users VALUES (1, 'a');\n")
		case "/.htpasswd":
			fmt.Fprint(w, "admin:$apr1$abc$defdefdefdef\n")
		case "/go-away":
			http.Redirect(w, r, elsewhere, http.StatusFound)
		case "/0.php": // on the bruter's list, like /123.php: redirects into the sandbox's own Valkey and bucket stub
			http.Redirect(w, r, "http://127.0.0.1:6379/", http.StatusFound)
		case "/123.php":
			http.Redirect(w, r, "http://127.0.0.1:9000/karton", http.StatusFound)
		case "/item":
			if strings.ContainsAny(q.Get("id"), `'"`) {
				fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
				return
			}
			fmt.Fprint(w, "item 1")
		case "/file":
			if strings.Contains(q.Get("name"), "passwd") {
				fmt.Fprint(w, "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n")
				return
			}
			fmt.Fprint(w, "intro")
		case "/ping": // the shell's arithmetic for an injected echo
			raw, _ := url.QueryUnescape(r.URL.RawQuery)
			if m := shell.FindStringSubmatch(raw); m != nil {
				a, _ := strconv.Atoi(m[2])
				b, _ := strconv.Atoi(m[3])
				fmt.Fprintf(w, "PING ok %s%d%s", m[1], a*b, m[4])
				return
			}
			fmt.Fprint(w, "PING ok")
		default:
			http.NotFound(w, r)
		}
	})}}
	srv.Start()
	t.Cleanup(srv.Close)
	target := "http://" + ln.Addr().String() + "/"
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset = $1", target)
		s.Pool.Exec(c, "DELETE FROM scan WHERE path = $1", target)
	})
	if s.DASTTargets, err = ParseTargets("http://" + ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	s.DASTNetwork, s.DASTRate, s.DASTMaxRequests = network, 150, 150*600
	s.Root = ""

	type finding struct {
		Status    string
		RuleID    string `json:"rule_id"`
		URL       string
		Parameter *string
		Sources   []struct {
			Scanner string
			RuleID  string `json:"rule_id"`
		}
	}
	// byRule is every Artemis rule id with its finding, from the scanner named by.
	byRule := func(by string) map[string]finding {
		var list struct{ Findings []finding }
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=dast&status=all").Body.Bytes(), &list)
		out := map[string]finding{}
		for _, f := range list.Findings {
			for _, src := range f.Sources {
				if src.Scanner == by {
					out[src.RuleID] = f
				}
			}
		}
		return out
	}

	s.DASTArtemis = "inject"
	sc := runDASTScan(t, ctx, s, target)
	if sc.Status != "done" || sc.Scanner != "zap,nuclei,artemis,artemis-inject" {
		t.Fatalf("inject scan: %+v (error %v)", sc, sc.Error)
	}
	art, inj := byRule("artemis"), byRule("artemis-inject")
	if f, ok := art["vcs:exposed_version_control_folder_with_credentials"]; ok {
		t.Errorf("the target's wc.db was opened: %+v", f)
	}
	var list struct{ Findings []finding }
	json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=dast&status=all").Body.Bytes(), &list)
	if !slices.ContainsFunc(list.Findings, func(f finding) bool {
		return f.URL == target+".svn/wc.db" && f.RuleID == "vcs:exposed_version_control_folder" && f.Status == "open"
	}) {
		t.Errorf("no open vcs finding at %s.svn/wc.db", target)
	}
	for _, r := range []string{"vcs:exposed_version_control_folder", "bruter:exposed_password_file", "bruter:exposed_sql_dump",
		"directory_index:directory_index"} {
		if f, ok := art[r]; !ok || f.Status != "open" {
			t.Errorf("no open artemis finding %s: %+v", r, art)
		}
	}
	// A run names the parameter, or none for a batch probe of many parameters at once.
	for r, param := range map[string]string{"sql_injection_detector:sql_injection:core": "id", "lfi_detector:lfi_vulnerability": "name",
		"command_injection_detector:command_injection": ""} {
		f, ok := inj[r]
		if !ok || f.Status != "open" || f.Parameter != nil && *f.Parameter != param {
			t.Errorf("artemis-inject %s: %+v (want parameter %q)", r, f, param)
		}
	}
	if n := canary.Load(); n != 0 {
		t.Errorf("the canary on another port got %d requests", n)
	}

	// Injection checks off: the detect findings are seen again, the injection ones stay open, nothing turns fixed.
	s.DASTArtemis = "detect"
	sc = runDASTScan(t, ctx, s, target)
	if sc.Status != "done" || sc.Scanner != "zap,nuclei,artemis" {
		t.Fatalf("detect scan: %+v (error %v)", sc, sc.Error)
	}
	for r, f := range byRule("artemis-inject") {
		if f.Status != "open" {
			t.Errorf("artemis-inject %s is %s after a scan without the injection checks", r, f.Status)
		}
	}
	newFindings := -1 // none reported
	if sc.NewFindings != nil {
		newFindings = *sc.NewFindings
	}
	if n := len(byRule("artemis")); n < 4 || newFindings != 0 {
		t.Errorf("detect rescan: %d artemis findings, %d new, want ≥ 4 and 0", n, newFindings)
	}
	if n := canary.Load(); n != 0 {
		t.Errorf("the canary on another port got %d requests", n)
	}
	// The detect run's refusals: the two S3 bucket folders directory_index tries, and the bruter's two redirects to
	// loopback, which must go through the proxy too.
	m := regexp.MustCompile(`msg="artemis done" .*refused=(\d+)`).FindAllStringSubmatch(logs.String(), -1)
	for _, l := range m {
		t.Log(l[0])
	}
	refused := -1 // no stats line
	if len(m) > 0 {
		refused, _ = strconv.Atoi(m[len(m)-1][1])
	}
	if refused < 4 {
		t.Errorf("detect run refused %d requests, want ≥ 4 (the loopback redirects bypassed the proxy?)", refused)
	}
}

// dastApp serves the down/stop test's target from the ZAP image's Python: a page linking a 404, a 500, a 503, 60
// items, a page that stops answering for 45 s and one that resets the connection, with the security headers when
// HEADERS=1. DOWN=1: every page is 503, as a reverse proxy answers while the app behind it is down; DOWN=pages: all but
// the start page. TLS: a PEM certificate and key, to serve https.
const dastApp = `import http.server as s, os, socket, ssl, struct, time
items = ''.join('<a href="/item/%d">item</a> ' % i for i in range(60))
pages = {'/': (200, '<html><head><title>app</title></head><body><a href="/missing">gone</a> <a href="/boom">boom</a> ' + items +
         '<a href="/busy">busy</a> <a href="/slow">slow</a> <a href="/reset">reset</a></body></html>'), '/boom': (500, 'boom'),
         '/busy': (503, 'busy'), '/slow': (200, '</html>')}
heads = {'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; form-action 'self'", 'X-Frame-Options': 'DENY',
         'X-Content-Type-Options': 'nosniff', 'Permissions-Policy': 'camera=()', 'Cross-Origin-Embedder-Policy': 'require-corp',
         'Cross-Origin-Opener-Policy': 'same-origin', 'Cross-Origin-Resource-Policy': 'same-origin', 'Cache-Control': 'no-store'}
class R(s.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path in ('/reset', '/slow'):
            print(self.path, flush=True)
        if self.path == '/reset':  # RST, not FIN: close here, before the server's shutdown(SHUT_WR)
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            self.connection.close()
            self.close_connection = True
            return
        code, body = pages.get(self.path, (200, '<html><body>item</body></html>') if self.path.startswith('/item/') else (404, 'not found'))
        if os.environ.get('DOWN') == '1' or os.environ.get('DOWN') == 'pages' and self.path != '/':
            code, body = 503, '<html><head><title>503 Service Unavailable</title></head><body>503</body></html>'
        self.send_response(code)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        for k, v in heads.items() if os.environ.get('HEADERS') == '1' else ():
            self.send_header(k, v)
        self.end_headers()
        if self.path == '/slow':
            self.wfile.write(b'<html>')
            time.sleep(45)
        self.wfile.write(body.encode())
srv = s.ThreadingHTTPServer(('', 8080), R)
if os.environ.get('TLS'):
    with open('/tmp/tls.pem', 'w') as f:
        f.write(os.environ['TLS'])
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain('/tmp/tls.pem')
    srv.socket = c.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()`

// TestDASTTargetDownE2E: the target is a container on the test's own DAST network, allow-listed by name, with a 404,
// a 500, a 503, a slow and a resetting page. A first scan passes over them and finds the missing headers. Then the
// target down before a scan (ZAP fails it), stopped while Nuclei runs (its error count or request_cap fails it) and down
// behind its own proxy (every page 503, ZAP's proxy counts them as unreached): each scan fails scanner_incomplete and
// leaves every finding open. Then the target back with the headers: the scan passes and fixes what is gone. Last, the
// same app over https, up and down behind its proxy. Needs DATABASE_URL, BERITE_VULNDB_DIR with dast/ from dbupdate
// and the Docker socket; about 7 minutes.
func TestDASTTargetDownE2E(t *testing.T) {
	s, _ := e2eService(t, t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // e2eService's 8 minutes fit two scans
	defer cancel()
	network, _ := dastNetwork(t, ctx)
	app := fmt.Sprintf("berite-dast-down-%d", os.Getpid())
	start := func(env ...string) {
		dockerAPI(t, ctx, "POST", "/containers/create?name="+app, map[string]any{"Image": zap.image, "Entrypoint": []string{"python3", "-c", dastApp},
			"Env": env, "Labels": map[string]string{"io.berite.test": "1"}, "HostConfig": map[string]any{"NetworkMode": network}}, nil)
		dockerAPI(t, ctx, "POST", "/containers/"+app+"/start", nil, nil)
	}
	stop := func() { dockerAPI(t, context.Background(), "POST", "/containers/"+app+"/stop?t=0", nil, nil) }
	t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/containers/"+app+"?force=true", nil, nil) })
	start("HEADERS=0")
	target := "http://" + app + ":8080/"
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset LIKE '%' || $1 || '%'", app)
		s.Pool.Exec(c, "DELETE FROM scan WHERE path LIKE '%' || $1 || '%'", app)
	})
	// 120 s: a healthy Nuclei run takes under a minute here, and one stuck on a gone name ends there (request_cap)
	// instead of after 10 minutes; the cases below want ZAP or Nuclei to catch the outage first
	s.DASTTargets, s.DASTNetwork, s.DASTRate, s.DASTMaxRequests = []string{"http://" + app + ":8080", "https://" + app + ":8080"}, network, 500, 500*120
	s.Root = ""
	open := func() (n int) {
		s.Pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = $1 AND status = 'open'", target).Scan(&n)
		return n
	}
	sc := runDASTScan(t, ctx, s, target)
	n := open()
	if sc.Status != "done" || n < 3 {
		t.Fatalf("first scan: %+v, %d open", sc, n)
	}
	var logs []byte
	dockerAPI(t, ctx, "GET", "/containers/"+app+"/logs?stdout=1", nil, &logs)
	if !bytes.Contains(logs, []byte("/reset")) || !bytes.Contains(logs, []byte("/slow")) {
		t.Errorf("the first scan did not request /reset and /slow: %q", logs)
	}
	failed := func(what string, during func(context.Context), classes ...string) {
		t.Helper()
		var sid int64
		s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, $2, $1) RETURNING id", target, dastScanners).Scan(&sid)
		dctx, done := context.WithCancel(ctx)
		go during(dctx)
		err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, sid))
		done()
		msg := fmt.Sprint(err)
		t.Logf("%s: …%s", what, msg[max(0, len(msg)-300):])
		var st, class string
		s.Pool.QueryRow(ctx, "SELECT status, error FROM scan WHERE id = $1", sid).Scan(&st, &class)
		if !errors.Is(err, queue.ErrNoRetry) || st != "failed" || !slices.Contains(append(classes, "scanner_incomplete"), class) || open() != n {
			t.Errorf("%s: err %v, scan %s %s, %d open (want failed scanner_incomplete, %d open)", what, err, st, class, open(), n)
		}
	}
	stop()
	failed("target down before the scan", func(context.Context) {})
	dockerAPI(t, ctx, "POST", "/containers/"+app+"/start", nil, nil)
	failed("target stopped while Nuclei runs", func(ctx context.Context) {
		// not dockerAPI: this goroutine must not t.Fatal, and ctx ends with the scan
		hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
		}}}
		do := func(method, path string) *http.Response {
			req, _ := http.NewRequestWithContext(ctx, method, "http://docker/v1.45"+path, nil)
			resp, err := hc.Do(req)
			if err != nil {
				return nil
			}
			return resp
		}
		f := url.QueryEscape(fmt.Sprintf(`{"ancestor":[%q],"network":[%q]}`, nuclei.image, network))
		for ctx.Err() == nil {
			var cs []struct{ Id string }
			if resp := do("GET", "/containers/json?filters="+f); resp != nil {
				json.NewDecoder(resp.Body).Decode(&cs)
				resp.Body.Close()
			}
			if len(cs) > 0 {
				time.Sleep(3 * time.Second)
				if resp := do("POST", "/containers/"+app+"/stop?t=0"); resp != nil {
					resp.Body.Close()
				}
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
	}, "request_cap") // Nuclei either ends with its errors counted or hangs on the gone name until the window closes
	dockerAPI(t, ctx, "DELETE", "/containers/"+app+"?force=true", nil, nil)
	start("HEADERS=0", "DOWN=1")
	failed("app down behind its own proxy (every page 503)", func(context.Context) {})
	dockerAPI(t, ctx, "DELETE", "/containers/"+app+"?force=true", nil, nil)
	start("HEADERS=1")
	sc = runDASTScan(t, ctx, s, target)
	var csp string
	s.Pool.QueryRow(ctx, "SELECT status FROM finding WHERE asset = $1 AND rule_id = 'missing-header:content-security-policy'", target).Scan(&csp)
	if sc.Status != "done" || *sc.FixedFindings < 1 || csp != "fixed" {
		t.Errorf("target back with the headers: %+v, CSP finding %q", sc, csp)
	}
	// the same over https, where ZAP's proxy sees only a tunnel: up, the scan passes; every page but the first 503, it fails
	tc := httptest.NewTLSServer(nil)
	defer tc.Close()
	k, err := x509.MarshalPKCS8PrivateKey(tc.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsEnv := "TLS=" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tc.TLS.Certificates[0].Certificate[0]}))
	target = "https://" + app + ":8080/"
	dockerAPI(t, ctx, "DELETE", "/containers/"+app+"?force=true", nil, nil)
	start("HEADERS=0", tlsEnv)
	sc = runDASTScan(t, ctx, s, target)
	if n = open(); sc.Status != "done" || n < 3 {
		t.Fatalf("https scan: %+v, %d open", sc, n)
	}
	dockerAPI(t, ctx, "DELETE", "/containers/"+app+"?force=true", nil, nil)
	start("HEADERS=0", "DOWN=pages", tlsEnv)
	failed("https app down behind its own proxy (every page but the first 503)", func(context.Context) {})
}

// crawlApp serves the crawl test's target from the ZAP image's Python: / links /last, which sets a cookie without
// HttpOnly unless COOKIE=0. BIG=1: / links ten pages instead, each answers after 2 s and links ten more, and only pages
// far past what ZAP reaches in its minute link /last.
const crawlApp = `import http.server as s, os, re, time
class R(s.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        big, page = os.environ['BIG'] == '1', re.fullmatch('/p/([0-9]+)', self.path)
        n = int(page[1]) if page else 0
        if page:
            time.sleep(2)
        links = ['/p/%d' % i for i in range(10 * n + 1, 10 * n + 11)] if big else []
        links += ['/last'] if not big or n > 1000 else []
        self.send_response(200 if page or self.path in ('/', '/last') else 404)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        if self.path == '/last' and os.environ['COOKIE'] == '1':
            self.send_header('Set-Cookie', 'seen=1; SameSite=Lax')
        self.end_headers()
        if page or self.path == '/':
            self.wfile.write(('<html><body>' + ' '.join('<a href="%s">x</a>' % l for l in links) + '</body></html>').encode())
s.ThreadingHTTPServer(('', 8080), R).serve_forever()`

// TestDASTCrawlCutE2E: ZAP finds a cookie without HttpOnly on a small site. The site grows past ZAP's one-minute crawl
// and the page with the cookie is not reached: the finding stays open and the scan has a dast gap. Then the site is
// small again without the cookie: the crawl finishes, the finding is fixed and there is no gap. Needs DATABASE_URL,
// BERITE_VULNDB_DIR with dast/ from dbupdate and the Docker socket; about 4 minutes.
func TestDASTCrawlCutE2E(t *testing.T) {
	s, _ := e2eService(t, t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute) // e2eService's 8 minutes fit two scans
	defer cancel()
	network, _ := dastNetwork(t, ctx)
	app := fmt.Sprintf("berite-dast-crawl-%d", os.Getpid())
	target := "http://" + app + ":8080/"
	t.Cleanup(func() {
		s.Pool.Exec(context.Background(), "DELETE FROM finding WHERE asset = $1", target)
		s.Pool.Exec(context.Background(), "DELETE FROM scan WHERE path = $1", target)
	})
	s.DASTTargets, s.DASTNetwork, s.DASTRate, s.DASTMaxRequests = []string{"http://" + app + ":8080"}, network, 500, 500*120
	s.Root = ""
	for _, c := range []struct {
		name, big, cookie, status string
		cut                       bool
	}{
		{"small site", "0", "1", "open", false},
		{"crawl cut before the page", "1", "1", "open", true},
		{"small site, cookie gone", "0", "0", "fixed", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dockerAPI(t, ctx, "POST", "/containers/create?name="+app, map[string]any{"Image": zap.image, "Entrypoint": []string{"python3", "-c", crawlApp},
				"Env": []string{"BIG=" + c.big, "COOKIE=" + c.cookie}, "Labels": map[string]string{"io.berite.test": "1"},
				"HostConfig": map[string]any{"NetworkMode": network}}, nil)
			t.Cleanup(func() { dockerAPI(t, context.Background(), "DELETE", "/containers/"+app+"?force=true", nil, nil) })
			dockerAPI(t, ctx, "POST", "/containers/"+app+"/start", nil, nil)
			sc := runDASTScan(t, ctx, s, target)
			var status string
			s.Pool.QueryRow(ctx, "SELECT status FROM finding WHERE asset = $1 AND rule_id = '10010'", target).Scan(&status)
			if cut := strings.Contains(string(sc.CoverageGaps), "did not finish its one-minute crawl"); sc.Status != "done" || status != c.status || cut != c.cut {
				t.Errorf("scan %s, cookie finding %q, gaps %s; want done, %q, crawl gap %t", sc.Status, status, sc.CoverageGaps, c.status, c.cut)
			}
		})
	}
}
