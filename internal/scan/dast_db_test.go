package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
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
	t.Cleanup(func() { // e2eService cleans up assets under its root; a dast asset is the target URL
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

	// Worker-side refusals: not retried, no finding changes status.
	for _, c := range []struct {
		name, class string
		mod         func() func()
	}{
		{"target dropped from the list", "target_rejected", func() func() {
			old := s.DASTTargets
			s.DASTTargets = []string{"http://other.test:80"}
			return func() { s.DASTTargets = old }
		}},
		{"network not internal", "dast_network", func() func() {
			old := s.DASTNetwork
			s.DASTNetwork = "bridge"
			return func() { s.DASTNetwork = old }
		}},
		{"DAST data missing", "vulndb_missing", func() func() {
			old, vdb := s.VulnDB, t.TempDir()
			stamp, _ := os.ReadFile(old + "/updated")
			os.WriteFile(vdb+"/updated", stamp, 0o600)
			s.VulnDB = vdb
			return func() { s.VulnDB = old }
		}},
	} {
		undo := c.mod()
		var sid int64
		s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, $2, $1) RETURNING id", target, dastScanners).Scan(&sid)
		err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, sid))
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
	if err := s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, $2, $1) RETURNING id", target, dastScanners).Scan(&id); err != nil {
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
	if out != nil {
		json.NewDecoder(resp.Body).Decode(out)
	}
}

// TestDASTNetworkMembers (D38-05): a container on the DAST network that is not an allow-listed host fails the scan
// (dast_network, not retried) before any scanner runs; the target container itself, by alias, and Berite's own
// sandboxes are fine. Needs DATABASE_URL, BERITE_VULNDB_DIR and the Docker socket (image berite-git:2.54.0).
func TestDASTNetworkMembers(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	network, _ := dastNetwork(t, ctx)
	app := fmt.Sprintf("app-%d", os.Getpid())
	start := func(name string, labels map[string]string) {
		var c struct{ Id string }
		dockerAPI(t, ctx, "POST", "/containers/create?name="+name, map[string]any{"Image": "berite-git:2.54.0", "Cmd": []string{"sleep", "300"},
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
	// D44-02: a container that only carries the sandbox label (another worker's, or anyone's) is not exempt
	fake := fmt.Sprintf("berite-dast-fake-%d", os.Getpid())
	var fc struct{ Id string }
	dockerAPI(t, ctx, "POST", "/containers/create?name="+fake, map[string]any{"Image": "berite-git:2.54.0", "Cmd": []string{"sleep", "300"},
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
	dockerAPI(t, ctx, "POST", "/containers/create?name="+stray, map[string]any{"Image": "berite-git:2.54.0", "Cmd": []string{"sleep", "300"},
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
	allowed := []string{"http://juice-shop:3000", "https://10.0.0.5:8443"}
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
	} {
		if got := stranger([]docker.Member{c.m}, allowed); got != c.want {
			t.Errorf("%+v: %q, want %q", c.m, got, c.want)
		}
	}
}
