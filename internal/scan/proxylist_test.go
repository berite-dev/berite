package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
)

// playProxy runs the real deploy/git-proxy/entrypoint.sh as the proxy called name of a worker with ProxyDir dir. Its
// Tinyproxy only sleeps, and it looks for a list every 50 ms. open returns what it lets through, nil = nothing listens.
func playProxy(t *testing.T, dir, name, role string) (open func() []string) {
	t.Helper()
	script, err := os.ReadFile(filepath.Join("..", "..", "deploy", "git-proxy", "entrypoint.sh"))
	if err != nil {
		t.Fatal(err)
	}
	own, bin, tmp, names := proxyFolders(t, dir, name), t.TempDir(), t.TempDir(), "/filter"
	tinyproxy := "echo $$ >" + tmp + "/new && mv " + tmp + "/new " + tmp + "/pid && exec sleep 300"
	if role == "feedback" { // it reads its names from a pipe, at the start and after each signal
		names = "/has"
		tinyproxy = strings.ReplaceAll("read_names() { cat T/pipe >T/has; }\ntrap read_names USR1\necho $$ >T/new && mv T/new T/pid\nread_names\nwhile :; do sleep 0.02; done", "T/", tmp+"/")
	}
	for f, text := range map[string]string{"tinyproxy": tinyproxy,
		"grep": "kill -0 $(cat " + tmp + "/pid)"} { // the script greps /proc/net/tcp for Tinyproxy's port
		if err := os.WriteFile(filepath.Join(bin, f), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(strings.NewReplacer("/tmp/", tmp+"/", "/run/proxy/", own+"/", "sleep 1 &", "sleep 0.05 &").Replace(string(script)))
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "BERITE_PROXY_ROLE=" + role}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Signal(syscall.SIGTERM); cmd.Wait() })
	return func() []string {
		b, _ := os.ReadFile(tmp + "/pid")
		if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid == 0 || syscall.Kill(pid, 0) != nil {
			return nil
		}
		f, _ := os.ReadFile(tmp + names)
		return strings.Fields(string(f))
	}
}

// proxyFolders makes the folders of the proxy called name.
func proxyFolders(t *testing.T, dir, name string) string {
	t.Helper()
	own := filepath.Join(dir, name)
	if err := errors.Join(os.MkdirAll(own+"/in", 0o700), os.MkdirAll(own+"/out", 0o700)); err != nil {
		t.Fatal(err)
	}
	return own
}

func listOf(dir, name string) string {
	b, _ := os.ReadFile(filepath.Join(dir, name, "in", "list"))
	return string(b)
}

var emptyRe = regexp.MustCompile(`^[0-9]+ 0\n$`)

// runBox is a Sandbox that runs every container as the func does.
type runBox func(context.Context, docker.Spec, func(io.Reader) error) (int, string, error)

func (b runBox) Run(ctx context.Context, s docker.Spec, stdout func(io.Reader) error) (int, string, error) {
	return b(ctx, s, stdout)
}
func (runBox) Internal(context.Context, string) (bool, error)           { return true, nil }
func (runBox) Members(context.Context, string) ([]docker.Member, error) { return nil, nil }
func (runBox) RemoveLeftovers(context.Context) (int, error)             { return 0, nil }

// proxied is every kind of scan that goes through a proxy.
type proxied struct {
	what, proxy, role string
	lines             []string // of the list
	open              []string // what the proxy makes of them; nil: only that it is something
	limit             time.Duration
	set               func(*Service)
	run               func(context.Context, *Service) error
}

func proxiedScans(t *testing.T) []proxied {
	clone := func(name string) func(context.Context, *Service) error {
		return func(ctx context.Context, s *Service) error {
			h := s.host(name)
			_, _, _, _, err := s.clone(ctx, 1, h, h.Web+"/o/r", "HEAD")
			return err
		}
	}
	registry := func(url, storage string) func(*Service) {
		env := envOf("BERITE_SCAN_REGISTRY_URL", url, "BERITE_SCAN_REGISTRY_STORAGE_URL", storage, "BERITE_SCAN_REGISTRY_USER", "u",
			"BERITE_SCAN_REGISTRY_PASSWORD", "p", "BERITE_FETCH_PROXY", "http://fetch-proxy:3128")
		return func(s *Service) {
			r, err := NewRegistry(env)
			if err = errors.Join(err, RegistryLogin(env, &r)); err != nil {
				t.Fatal(err)
			}
			s.Registry = r
		}
	}
	fetch := func(ctx context.Context, s *Service) error {
		out := filepath.Join(s.BlobDir, "fetch")
		os.RemoveAll(out)
		a, err := s.fetch(ctx, 1, "team/app:1", "", 1<<20, out)
		if a.Error != "" {
			return &classErr{a.Error, errors.Join(errors.New(a.Message), err)}
		}
		return nil
	}
	cloud := func(p string) func(context.Context, *Service) error {
		return func(ctx context.Context, s *Service) error { return s.runCloud(ctx, 1, p) }
	}
	accounts := func(s *Service) {
		s.Clouds = map[string]*CloudAccount{"aws": {Hosts: []string{"*.amazonaws.com"}}, k8s: {Hosts: []string{"10.0.0.5:6443"}, Account: "lab"}}
	}
	return []proxied{
		{"clone from GitHub", "git-proxy", "clone", []string{"host github.com:443"}, []string{`^github\.com:443$`}, cloneTimeout, nil, clone("github")},
		{"clone from GitLab", "git-proxy", "clone", []string{"host gitlab.example.org:8443"}, []string{`^gitlab\.example\.org:8443$`}, cloneTimeout, nil, clone("gitlab")},
		{"registry", "fetch-proxy", "fetch", []string{"host harbor.example.org:443"}, []string{`^harbor\.example\.org:443$`}, fetchTimeout + fetchKill,
			registry("https://harbor.example.org", ""), fetch},
		{"registry with storage", "fetch-proxy", "fetch", []string{"host harbor.example.org:8443", "host s3.example.org:443"},
			[]string{`^harbor\.example\.org:8443$`, `^s3\.example\.org:443$`}, fetchTimeout + fetchKill, registry("https://harbor.example.org:8443", "https://s3.example.org"), fetch},
		{"AWS ECR", "fetch-proxy", "fetch", []string{"host 000000000000.dkr.ecr.eu-west-1.amazonaws.com:443", "host api.ecr.eu-west-1.amazonaws.com:443",
			"host prod-eu-west-1-starport-layer-bucket.s3.eu-west-1.amazonaws.com:443"},
			[]string{`^000000000000\.dkr\.ecr\.eu-west-1\.amazonaws\.com:443$`, `^api\.ecr\.eu-west-1\.amazonaws\.com:443$`, `^prod-eu-west-1-starport-layer-bucket\.s3\.eu-west-1\.amazonaws\.com:443$`},
			fetchTimeout + fetchKill, registry("https://000000000000.dkr.ecr.eu-west-1.amazonaws.com", ""), fetch},
		{"cloud", "cloud-proxy", "cloud", []string{"cloud aws"}, nil, time.Hour, accounts, cloud("aws")},
		{"cluster", "cloud-proxy", "cloud", []string{"host 10.0.0.5:6443"}, []string{`^10\.0\.0\.5:6443$`}, time.Hour, accounts, cloud(k8s)},
	}
}

// proxyService is a worker with every proxy, whose sandboxes run as box does.
func proxyService(t *testing.T, box Sandbox) *Service {
	t.Helper()
	old := reportFirst // it needs a database
	reportFirst = func(*Service, context.Context, bool, ...string) error { return nil }
	t.Cleanup(func() { reportFirst = old })
	tmp := t.TempDir()
	gh, gl, gt, err := NewGitHosts(envOf("BERITE_GITLAB_URL", "https://gitlab.example.org:8443", "BERITE_GITEA_URL", "https://gitea.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Sandbox: box, BlobDir: tmp, CloneDir: filepath.Join(tmp, "clones"), ProxyDir: filepath.Join(tmp, "proxy"), GitHub: gh, GitLab: gl, Gitea: gt,
		GitProxy: "http://git-proxy:3128", CloudProxy: "http://cloud-proxy:3128", RepoMaxBytes: 1 << 20, RepoMaxFiles: 100}
}

// While a scan's sandbox runs, its proxy lets through that scan's server and nothing else, with an end time a minute after
// the sandbox's own limit. However the sandbox ends, nothing is open afterwards, and not only once its files are read.
func TestProxyOpenOnlyForItsScan(t *testing.T) {
	for _, c := range proxiedScans(t) {
		t.Run(c.what, func(t *testing.T) {
			var act func(ctx context.Context, cancel func(), s docker.Spec, stdout func(io.Reader) error) (int, string, error)
			var cancel func()
			var open func() []string
			var limit time.Duration
			var s *Service
			runs := 0
			s = proxyService(t, runBox(func(ctx context.Context, sp docker.Spec, stdout func(io.Reader) error) (int, string, error) {
				runs++
				got := open()
				if c.open == nil && len(got) == 0 || c.open != nil && !slices.Equal(got, c.open) {
					t.Errorf("open while the sandbox runs: %q, want %q", got, c.open)
				}
				first, rest, _ := strings.Cut(listOf(s.ProxyDir, c.proxy), "\n")
				if want := strings.Join(c.lines, "\n") + "\n"; rest != want {
					t.Errorf("list %q, want %q", rest, want)
				}
				_, end, _ := strings.Cut(first, " ")
				unix, _ := strconv.ParseInt(end, 10, 64)
				if d := time.Until(time.Unix(unix, 0)) - limit - time.Minute; d < -15*time.Second || d > time.Second {
					t.Errorf("the list ends %s off a minute after the sandbox's limit of %s", d, limit)
				}
				return act(ctx, cancel, sp, stdout)
			}))
			if c.set != nil {
				c.set(s)
			}
			open = playProxy(t, s.ProxyDir, c.proxy, c.role)
			// what a scan does after its sandbox needs the database: it isn't there, and asked for only with nothing open
			cfg, _ := pgxpool.ParseConfig("postgres://x@127.0.0.1:1/x")
			asked := false
			cfg.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
				asked = true
				if l := listOf(s.ProxyDir, c.proxy); !emptyRe.MatchString(l) {
					t.Errorf("the results are read while the proxy is open: %q", l)
				}
				return errors.New("no database")
			}
			var err error
			if s.Pool, err = pgxpool.NewWithConfig(context.Background(), cfg); err != nil {
				t.Fatal(err)
			}
			defer s.Pool.Close()
			for _, way := range []struct {
				how   string
				limit time.Duration
				act   func(ctx context.Context, cancel func(), s docker.Spec, stdout func(io.Reader) error) (int, string, error)
			}{
				{"success", 0, func(_ context.Context, _ func(), sp docker.Spec, stdout func(io.Reader) error) (int, string, error) {
					answer := strings.Repeat("a", 40) + "\n"
					if c.proxy == "fetch-proxy" {
						os.WriteFile(filepath.Join(mountOf(sp, "/out"), "image.tar"), nil, 0o600)
						answer = `{"tag":"1","digest":"sha256:` + strings.Repeat("a", 64) + `"}`
					}
					return 0, "", stdout(strings.NewReader(answer))
				}},
				{"error", 0, func(context.Context, func(), docker.Spec, func(io.Reader) error) (int, string, error) {
					return 1, "broken", nil
				}},
				{"no container", 0, func(context.Context, func(), docker.Spec, func(io.Reader) error) (int, string, error) {
					return 0, "", errors.New("no such image")
				}},
				{"cancel", 0, func(ctx context.Context, cancel func(), _ docker.Spec, _ func(io.Reader) error) (int, string, error) {
					cancel()
					<-ctx.Done()
					return 0, "", ctx.Err()
				}},
				{"time limit", 1500 * time.Millisecond, func(ctx context.Context, _ func(), _ docker.Spec, _ func(io.Reader) error) (int, string, error) {
					<-ctx.Done()
					return 0, "", ctx.Err()
				}},
				{"panic", 0, func(context.Context, func(), docker.Spec, func(io.Reader) error) (int, string, error) { panic("a bug") }},
			} {
				timeout := cmp.Or(way.limit, time.Hour)
				limit = min(c.limit, timeout)
				var ctx context.Context
				ctx, cancel = context.WithTimeout(context.Background(), timeout)
				act, runs, asked = way.act, 0, false
				err := func() (err error) {
					defer func() {
						if r := recover(); r != nil {
							err = fmt.Errorf("panic: %v", r)
						}
					}()
					return c.run(ctx, s)
				}()
				left := listOf(s.ProxyDir, c.proxy)
				cancel()
				if runs != 1 || (err == nil) != (way.how == "success" && c.role != "cloud") || asked != (way.how == "success" && c.role == "cloud") {
					t.Errorf("%s: %d sandboxes, asked for the database %v: %v", way.how, runs, asked, err)
				}
				if !emptyRe.MatchString(left) {
					t.Errorf("%s: the list left is %q", way.how, left)
				}
				for i := 0; open() != nil; i++ {
					if i > 60 {
						t.Fatalf("%s: still open: %q", way.how, open())
					}
					time.Sleep(50 * time.Millisecond)
				}
			}
		})
	}
}

// A proxy that gives no answer to this list, or refuses it, fails the scan with proxy_not_ready before its sandbox
// starts. The queue tries it again, and the proxy finds no list to open later. What a broken-into proxy leaves as its
// answer holds up nothing.
func TestProxyNotReady(t *testing.T) {
	defer func(d time.Duration) { listWait = d }(listWait)
	listWait = 300 * time.Millisecond
	taken := func(own string) string { return filepath.Join(own, "out", "taken") }
	number := func(own string) string { // of the list that is there, "" = none yet
		b, _ := os.ReadFile(filepath.Join(own, "in", "list"))
		n, end, _ := strings.Cut(strings.SplitN(string(b), "\n", 2)[0], " ")
		if end == "0" {
			return ""
		}
		return n
	}
	for i, c := range []struct {
		what string
		says func(own string) // called all the time
		msg  string
	}{
		{"nothing", func(string) {}, "no answer within 300ms"},
		{"ok to an older list", func(own string) { os.WriteFile(taken(own), []byte("17 ok\n"), 0o600) }, "no answer within 300ms"},
		{"the number alone", func(own string) { os.WriteFile(taken(own), []byte(number(own)+"\n"), 0o600) }, "no answer within 300ms"},
		{"bad", func(own string) { os.WriteFile(taken(own), []byte(number(own)+" bad\n"), 0o600) }, "ports 80, 3128 and 10250 are never allowed"},
		{"a pipe", func(own string) { syscall.Mkfifo(taken(own), 0o600) }, "no answer within 300ms"},
		{"a pipe that never says anything", func(own string) {
			if syscall.Mkfifo(taken(own), 0o600) == nil {
				f, _ := os.OpenFile(taken(own), os.O_RDWR|syscall.O_NONBLOCK, 0)
				t.Cleanup(func() { f.Close() })
			}
		}, "no answer within 300ms"},
		{"a link to the answer", func(own string) {
			os.WriteFile(filepath.Join(own, "elsewhere"), []byte(number(own)+" ok\n"), 0o600)
			os.Symlink(filepath.Join(own, "elsewhere"), taken(own))
		}, "no answer within 300ms"},
	} {
		scans := proxiedScans(t)
		if i > 0 { // the answers are read in one place
			scans = scans[:1]
		}
		for _, p := range scans {
			s := proxyService(t, runBox(func(context.Context, docker.Spec, func(io.Reader) error) (int, string, error) {
				t.Errorf("%s, %s: the sandbox ran", p.what, c.what)
				return 1, "", nil
			}))
			if p.set != nil {
				p.set(s)
			}
			own := proxyFolders(t, s.ProxyDir, p.proxy)
			stop, stopped := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(stopped)
				for {
					select {
					case <-stop:
						return
					case <-time.After(5 * time.Millisecond):
						c.says(own)
					}
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			done := make(chan error, 1)
			go func() { done <- p.run(ctx, s) }()
			var err error
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s, %s: the worker hangs", p.what, c.what)
			}
			if errClass(ctx, err) != "proxy_not_ready" || errors.Is(err, queue.ErrNoRetry) || !strings.Contains(fmt.Sprint(err), c.msg) ||
				!strings.Contains(fmt.Sprint(err), p.proxy+" didn't open") || !strings.Contains(fmt.Sprint(err), "restart the proxies") {
				t.Errorf("%s, %s: %s %v, want %q", p.what, c.what, errClass(ctx, err), err, c.msg)
			}
			if l := listOf(s.ProxyDir, p.proxy); !emptyRe.MatchString(l) {
				t.Errorf("%s, %s: the list left is %q", p.what, c.what, l)
			}
			cancel()
			close(stop)
			<-stopped
		}
	}
}

// The wait ends with the scan, a list always has an end, and a missing folder (a proxy that never started) is an error.
func TestProxyWaitEnds(t *testing.T) {
	s := proxyService(t, nil)
	proxyFolders(t, s.ProxyDir, "git-proxy")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	if _, err := s.openProxy(ctx, s.GitProxy, "host github.com:443"); !errors.Is(err, context.Canceled) || time.Since(start) > 3*time.Second {
		t.Errorf("a canceled scan waited %s: %v", time.Since(start), err)
	}
	open := playProxy(t, s.ProxyDir, "cloud-proxy", "cloud")
	if _, err := s.openProxy(context.Background(), s.CloudProxy, "cloud aws"); errClass(context.Background(), err) != "proxy_not_ready" || open() != nil {
		t.Errorf("a list without an end: %v, open %q", err, open())
	}
	ctx, cancel = context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	start = time.Now()
	if _, err := s.openProxy(ctx, "http://fetch-proxy:3128", "host harbor.example.org:443"); errClass(ctx, err) != "proxy_not_ready" || time.Since(start) > 3*time.Second {
		t.Errorf("no folder: %s after %s: %v", errClass(ctx, err), time.Since(start), err)
	}
}

// Without a proxy, with one of somebody's own, and outside Compose and the chart: no list, no wait, and the sandbox runs.
func TestNoListWithoutBeritesProxy(t *testing.T) {
	for what, set := range map[string]func(*Service){
		"no proxy": func(s *Service) { s.GitProxy, s.CloudProxy, s.Registry.proxy = "", "", "" },
		"another proxy": func(s *Service) {
			s.GitProxy, s.CloudProxy, s.Registry.proxy = "http://p:1", "http://p:1", "http://p:1"
		},
		"no list folder": func(s *Service) { s.ProxyDir = "" },
	} {
		for _, p := range proxiedScans(t) {
			ran := false
			s := proxyService(t, runBox(func(context.Context, docker.Spec, func(io.Reader) error) (int, string, error) {
				ran = true
				return 1, "", nil
			}))
			if p.set != nil {
				p.set(s)
			}
			dir := s.ProxyDir
			proxyFolders(t, dir, p.proxy)
			set(s)
			start := time.Now()
			p.run(context.Background(), s)
			if l := listOf(dir, p.proxy); !ran || l != "" || time.Since(start) > 2*time.Second {
				t.Errorf("%s, %s: ran %v after %s, list %q", p.what, what, ran, time.Since(start), l)
			}
		}
	}
	// an emulator on the cloud network is reached without cloud-proxy
	ran := false
	s := proxyService(t, runBox(func(_ context.Context, sp docker.Spec, _ func(io.Reader) error) (int, string, error) {
		ran = !slices.ContainsFunc(sp.Env, func(e string) bool { return strings.Contains(e, "cloud-proxy") }) && slices.Equal(sp.Hosts, []string{"floci:4566"})
		return 1, "", nil
	}))
	s.Clouds = map[string]*CloudAccount{"aws": {Hosts: []string{"floci:4566"}, Direct: true}}
	proxyFolders(t, s.ProxyDir, "cloud-proxy")
	s.runCloud(context.Background(), 1, "aws")
	if l := listOf(s.ProxyDir, "cloud-proxy"); !ran || l != "" {
		t.Errorf("emulator: ran without the proxy %v, list %q", ran, l)
	}
}

// The proxy of a Compose install is neither the worker's user nor in its group, so it must be able to read the list
// whatever the umask. Every list has a number of its own. A list that can't be replaced, as on a full disk, is deleted.
func TestWriteList(t *testing.T) {
	dir := filepath.Dir(proxyFolders(t, t.TempDir(), "git-proxy"))
	own, list := filepath.Join(dir, "git-proxy"), filepath.Join(dir, "git-proxy", "in", "list")
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	seen := map[string]bool{}
	for range 1000 {
		n, err := writeList(own, time.Unix(1798480000, 0), "host a.example.org:443")
		if err != nil || seen[n] || listOf(dir, "git-proxy") != n+" 1798480000\nhost a.example.org:443\n" {
			t.Fatalf("number %s again %v, %v: %q", n, seen[n], err, listOf(dir, "git-proxy"))
		}
		seen[n] = true
	}
	if fi, err := os.Stat(list); err != nil || fi.Mode() != 0o644 {
		t.Errorf("the list's mode: %v, %v", fi.Mode(), err)
	}
	// a proxy that is reading the old list never sees half of the new one
	f, err := os.Open(list)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	before := listOf(dir, "git-proxy")
	writeList(own, time.Unix(1798480000, 0), "host b.example.org:443")
	if b, _ := io.ReadAll(f); string(b) != before {
		t.Errorf("the old list changed to %q", b)
	}
	if err := os.Mkdir(filepath.Join(own, "in", "new"), 0o700); err != nil { // no new file can be written
		t.Fatal(err)
	}
	(&Service{ProxyDir: dir}).EmptyLists()
	if _, err := os.Stat(list); !os.IsNotExist(err) {
		t.Errorf("a list that can't be emptied is still there: %v", err)
	}
}

// A scan whose proxy isn't ready is queued again, not failed for good.
func TestProxyNotReadyIsTriedAgain(t *testing.T) {
	defer func(d time.Duration) { listWait = d }(listWait)
	listWait = 100 * time.Millisecond
	db, ctx, owner := gitDBService(t)
	s := proxyService(t, runBox(func(context.Context, docker.Spec, func(io.Reader) error) (int, string, error) {
		t.Error("the sandbox ran")
		return 1, "", nil
	}))
	s.Pool, s.Clouds = db.Pool, map[string]*CloudAccount{k8s: {Hosts: []string{"10.0.0.5:6443"}, Account: "lab"}}
	proxyFolders(t, s.ProxyDir, "git-proxy")
	proxyFolders(t, s.ProxyDir, "cloud-proxy")
	var clone, cluster int64
	url := "https://github.com/" + owner + "/app"
	if err := s.Pool.QueryRow(ctx, `WITH r AS (INSERT INTO repo (provider, url) VALUES ('github', $1) RETURNING id)
		INSERT INTO scan (path, scanner, repo_id, ref) SELECT $1, $2, id, 'HEAD' FROM r RETURNING id`, url, scanners).Scan(&clone); err != nil {
		t.Fatal(err)
	}
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, cloud) VALUES ('kubernetes', 'kubescape', 'kubernetes') RETURNING id`).Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	defer s.Pool.Exec(context.Background(), "DELETE FROM scan WHERE id = $1", cluster)
	for _, id := range []int64{clone, cluster} {
		err := s.RunJob(ctx, []byte(`{"scan_id":`+strconv.FormatInt(id, 10)+`}`))
		var state string
		s.Pool.QueryRow(ctx, "SELECT status || ' ' || error FROM scan WHERE id = $1", id).Scan(&state)
		if state != "queued proxy_not_ready" || err == nil || errors.Is(err, queue.ErrNoRetry) {
			t.Errorf("scan %d: %s, %v", id, state, err)
		}
	}
}
