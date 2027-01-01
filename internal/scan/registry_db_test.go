package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	tarpkg "archive/tar"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
)

// harborImage is one image as the tests' registry holds it. Its scanners report what it says: the packages, a secret at
// app/key.txt, a config finding (root) and an expired certificate at app/old.crt.
type harborImage struct {
	tag, digest  string
	pkgs         []string
	secret       string
	root, cert   bool
	size         int64
	tar          []byte
	configBroken bool // Trivy can't parse its history: a coverage gap
}

// harborBox is a Sandbox: its download program answers from images as deploy/fetch does (login, limit, known digest), and
// its scanners report on the image they are given, so a test sees which one was scanned.
type harborBox struct {
	t          *testing.T
	s          *Service
	user, pass string                  // what the registry accepts
	images     map[string]*harborImage // line → what it finds now; nil = nothing
	down       bool
	vulnerable map[string]bool // the packages Grype knows a vulnerability of
	program    func(ctx context.Context, sp docker.Spec, out string) (int, string, error)
	noNetwork  error
	downloads  []docker.Spec // one per start of the download program
	files      int           // how many wrote an image
	scans      []string      // the scanners started
	scannerErr string        // the scanner that fails
}

func mountOf(sp docker.Spec, target string) string {
	for _, m := range sp.Mounts {
		if m.Target == target {
			return m.Source
		}
	}
	return ""
}

func argOf(sp docker.Spec, name string) string {
	for _, a := range sp.Cmd {
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
	}
	return ""
}

func (b *harborBox) Run(ctx context.Context, sp docker.Spec, stdout func(io.Reader) error) (int, string, error) {
	exit, out := 0, "{}"
	var img harborImage
	if f := mountOf(sp, "/in/image.tar"); f != "" {
		got, err := os.ReadFile(f)
		if err != nil {
			b.t.Error(err)
		}
		for _, i := range b.images {
			if i != nil && string(i.tar) == string(got) {
				img = *i
			}
		}
	}
	name := sp.Image
	switch {
	case name == fetchImage:
		b.downloads = append(b.downloads, sp)
		if b.program != nil {
			var err error
			if exit, out, err = b.program(ctx, sp, mountOf(sp, "/out")); err != nil {
				return exit, "", err
			}
		} else {
			exit, out = b.download(sp)
		}
	case name == gitleaks.image:
		p := filepath.Join(mountOf(sp, "/src"), "1", "app", "key.txt")
		if secret, err := os.ReadFile(p); err == nil {
			out = fmt.Sprintf(`{"runs":[{"results":[{"ruleId":"generic-api-key","locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/1/app/key.txt"},`+
				`"region":{"startLine":1,"startColumn":1,"endLine":1,"endColumn":%d}}}]}]}]}`, len(secret))
		}
	case name == betterleaks.image:
		out = `{"scan":{"state":"complete"}}`
	case name == syft.image && sp.Cmd[0] == "convert":
		out = `{"spdxVersion":"SPDX-2.3"}`
	case name == syft.image:
		var comps []string
		for _, p := range img.pkgs {
			comps = append(comps, fmt.Sprintf(`{"type":"library","name":%q,"version":"1.0","purl":"pkg:npm/%s@1.0"}`, p, p))
		}
		out = `{"bomFormat":"CycloneDX","components":[` + strings.Join(comps, ",") + `]}`
	case name == grype.image:
		name = "grype"
		var doc struct {
			Components []struct{ Name, PURL string }
		}
		f, _ := os.ReadFile(mountOf(sp, "/in/sbom.cdx.json"))
		if err := json.Unmarshal(f, &doc); err != nil {
			b.t.Error(err)
		}
		var matches []string
		for _, c := range doc.Components {
			if b.vulnerable[c.Name] {
				matches = append(matches, fmt.Sprintf(`{"vulnerability":{"id":"CVE-2020-0001","severity":"High"},"artifact":{"name":%q,"version":"1.0","purl":%q}}`, c.Name, c.PURL))
			}
		}
		out = `{"matches":[` + strings.Join(matches, ",") + `]}`
	case name == trivy.image && slices.Contains(sp.Cmd, "crypto"):
		comp := ""
		if img.cert {
			comp = `{"type":"cryptographic-asset","bom-ref":"crypto:certificate:sha256:ab","name":"old.example","evidence":{"occurrences":[{"location":"app/old.crt"}]},` +
				`"cryptoProperties":{"assetType":"certificate","certificateProperties":{"notValidAfter":"2020-01-01T00:00:00Z"}}}`
		}
		out = `{"bomFormat":"CycloneDX","specVersion":"1.7","components":[` + comp + `]}`
	case name == trivy.image:
		fail := ""
		if img.root {
			fail = `{"ID":"DS-0002","Title":"Image user should not be 'root'","Message":"m","Severity":"HIGH","Status":"FAIL"}`
		}
		out = `{"Results":[{"Target":"/in/image.tar","MisconfSummary":{"Successes":24},"Misconfigurations":[` + fail + `]}]}`
	}
	stderr := ""
	if name == trivy.image && img.configBroken {
		stderr = "Failed to parse file"
	}
	if name != fetchImage {
		b.scans = append(b.scans, name)
	}
	if b.scannerErr != "" && name == b.scannerErr {
		return 1, "broken", nil
	}
	return exit, stderr, stdout(strings.NewReader(out))
}

func (b *harborBox) Internal(context.Context, string) (bool, error) {
	return b.noNetwork == nil, b.noNetwork
}
func (*harborBox) Members(context.Context, string) ([]docker.Member, error) { return nil, nil }
func (*harborBox) RemoveLeftovers(context.Context) (int, error)             { return 0, nil }

// download is deploy/fetch's behaviour, seen from outside.
func (b *harborBox) download(sp docker.Spec) (int, string) {
	fail := func(class, msg, digest string) (int, string) {
		ans := map[string]string{"error": class, "message": msg}
		if digest != "" {
			ans["digest"], ans["tag"] = digest, b.images[argOf(sp, "-image")].tag
		}
		j, _ := json.Marshal(ans)
		return 1, string(j) + "\n"
	}
	var login struct{ Username, Password string }
	f, err := os.ReadFile(mountOf(sp, "/run/berite/login.json"))
	if err != nil || json.Unmarshal(f, &login) != nil {
		return fail("registry_not_configured", "the login file must be readable JSON with a username and a password", "")
	}
	img := b.images[argOf(sp, "-image")]
	limit, _ := strconv.ParseInt(argOf(sp, "-max-bytes"), 10, 64)
	switch {
	case b.down:
		return fail("registry_unreachable", "no connection to harbor.example.com: connection refused", "")
	case login.Username != b.user || login.Password != b.pass:
		return fail("registry_auth", "the registry refused the login (HTTP 401): it has expired", "")
	case img == nil:
		return fail("image_missing", "not in the registry", "")
	}
	res := map[string]any{"tag": img.tag, "digest": img.digest}
	if img.digest == argOf(sp, "-known") {
		res["unchanged"] = true
	} else if img.size > limit {
		return fail("image_too_large", fmt.Sprintf("its compressed layers are over the limit of %d bytes", limit), img.digest)
	} else {
		res["platform"], res["size"], res["pushed_at"] = "linux/amd64", img.size, "2026-12-01T10:00:00Z"
		if err := os.WriteFile(filepath.Join(mountOf(sp, "/out"), "image.tar"), img.tar, 0o600); err != nil {
			b.t.Error(err)
		}
		b.files++
	}
	j, _ := json.Marshal(res)
	return 0, string(j) + "\n"
}

// image builds img's file and digest; tag is the tag it is found under.
func (b *harborBox) image(tag string, img harborImage) *harborImage {
	files := []tarEntry{{name: "app/", typ: tarpkg.TypeDir}, {name: "app/id", body: randHex(8)}}
	if img.secret != "" {
		files = append(files, tarEntry{name: "app/key.txt", body: img.secret})
	}
	if img.cert {
		files = append(files, tarEntry{name: "app/old.crt", body: "x"})
	}
	img.tar, _ = imageTar(b.t, "x:1", map[string]any{"architecture": "amd64", "os": "linux"}, files)
	img.tag, img.digest, img.size = tag, fmt.Sprintf("sha256:%x", sha256.Sum256(img.tar)), max(img.size, 1000)
	return &img
}

// harborTest is a worker and an api on the same database with the lines of project given, each in its own role, and the
// registry both see. No Docker.
type harborTest struct {
	*harborBox
	t       *testing.T
	ctx     context.Context
	api     *Service
	project string
}

func newHarborTest(t *testing.T, lines ...string) *harborTest {
	t.Helper()
	root, vdb := t.TempDir(), t.TempDir()
	owner, ctx := dbService(t, root)
	os.MkdirAll(filepath.Join(vdb, "grype", "6"), 0o700)
	os.WriteFile(filepath.Join(vdb, "grype", "6", "vulnerability.db"), nil, 0o600)
	os.WriteFile(filepath.Join(vdb, "updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600)
	fakeBundle(t, vdb, minRegoFiles, minRegoFiles)
	ctx = context.WithoutCancel(ctx) // dbService's 8 minutes would hide the download's own limit
	h := &harborTest{t: t, ctx: ctx, project: "t" + strings.ToLower(randHex(4)), harborBox: &harborBox{t: t,
		user: "robot$" + randHex(6) + "+berite", pass: randHex(16), images: map[string]*harborImage{}, vulnerable: map[string]bool{}}}
	for i, l := range lines {
		lines[i] = h.project + "/" + l
	}
	env := []string{"BERITE_SCAN_REGISTRY_URL", "https://harbor.example.com", "BERITE_SCAN_REGISTRY_IMAGES", strings.Join(lines, ",")}
	reg, err := NewRegistry(envOf(env...))
	if err != nil {
		t.Fatal(err)
	}
	h.api = &Service{Pool: rolePool(t, ctx, "berite_api"), Root: root, BlobDir: owner.BlobDir, Registry: reg}
	if err := RegistryLogin(envOf(append(env, "BERITE_SCAN_REGISTRY_USER", h.user, "BERITE_SCAN_REGISTRY_PASSWORD", h.pass, "BERITE_FETCH_PROXY", "http://fetch-proxy:3128")...), &reg); err != nil {
		t.Fatal(err)
	}
	h.s = &Service{Pool: rolePool(t, ctx, "berite_worker"), Root: root, BlobDir: owner.BlobDir, CloneDir: filepath.Join(owner.BlobDir, "clones"),
		FPKey: owner.FPKey, VulnDB: vdb, VulnDBMaxAge: time.Hour, Registry: reg, Sandbox: h.harborBox}
	t.Cleanup(func() {
		c, like := context.Background(), "harbor.example.com/"+h.project+"/%"
		owner.Pool.Exec(c, "DELETE FROM finding WHERE asset LIKE $1", like)
		owner.Pool.Exec(c, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path LIKE $1)", like)
		owner.Pool.Exec(c, "DELETE FROM scan WHERE path LIKE $1", like)
	})
	return h
}

// name is the asset of line, written out here on purpose: see TestRegistryAssetName.
func (h *harborTest) name(line string) string {
	return "harbor.example.com/" + h.project + "/" + line
}

func (h *harborTest) set(line string, img *harborImage) { h.images[h.project+"/"+line] = img }

// scan starts a scan of line through the api, as by hand, and runs its job as the worker does.
func (h *harborTest) scan(line string) scanRow {
	h.t.Helper()
	code, id := create(h.t, h.api, fmt.Sprintf(`{"image":%q}`, h.name(line)))
	if code != 202 {
		h.t.Fatalf("POST %s: %d", line, code)
	}
	sc, _ := h.run(id)
	return sc
}

// rescan runs what Rescan queues for line, made due first.
func (h *harborTest) rescan(line string) scanRow {
	h.t.Helper()
	ids := h.due(line)
	if len(ids) != 1 {
		h.t.Fatalf("%d rescans of %s, want 1", len(ids), line)
	}
	sc, _ := h.run(ids[0])
	return sc
}

// due makes every scan of the test an hour older, queues what is due after half an hour, and returns the new scans of line.
func (h *harborTest) due(line string) []int64 {
	h.t.Helper()
	if _, err := h.s.Pool.Exec(h.ctx, "UPDATE scan SET finished_at = finished_at - interval '1 hour' WHERE path LIKE 'harbor.example.com/' || $1 || '/%'", h.project); err != nil {
		h.t.Fatal(err)
	}
	var last int64
	h.s.Pool.QueryRow(h.ctx, "SELECT coalesce(max(id), 0) FROM scan").Scan(&last)
	if _, err := h.s.Rescan(h.ctx, 30*time.Minute); err != nil {
		h.t.Fatal(err)
	}
	rows, _ := h.s.Pool.Query(h.ctx, "SELECT id FROM scan WHERE path = $1 AND id > $2", h.name(line), last)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		h.t.Fatal(err)
	}
	return ids
}

// run runs scan id's queued job once and returns the scan as the api shows it, and the job's error.
func (h *harborTest) run(id int64) (scanRow, error) {
	h.t.Helper()
	var payload []byte
	if err := h.s.Pool.QueryRow(h.ctx, "SELECT payload FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(id, 10)).Scan(&payload); err != nil {
		h.t.Fatal(err)
	}
	err := h.s.RunJob(h.ctx, payload)
	return h.get(id), err
}

func (h *harborTest) get(id int64) (sc scanRow) {
	h.t.Helper()
	n := strconv.FormatInt(id, 10)
	json.Unmarshal(call(h.t, h.api.Get, "/v1/scans/"+n, "id", n).Body.Bytes(), &sc)
	return sc
}

// findings are the findings of line's asset, "<kind> <status>" each, sorted.
func (h *harborTest) findings(line string) string {
	h.t.Helper()
	rows, err := h.s.Pool.Query(h.ctx, "SELECT kind || ' ' || status FROM finding WHERE asset = $1 ORDER BY 1", h.name(line))
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		rows.Scan(&v)
		out = append(out, v)
	}
	return strings.Join(out, ", ")
}

const allOpen = "crypto open, dependency open, iac open, secret open"

// registryOf decodes a scan's registry field.
func registryOf(t *testing.T, sc scanRow) (r registryImage) {
	t.Helper()
	if err := json.Unmarshal(sc.Registry, &r); err != nil {
		t.Fatalf("scan %d: registry %q: %v", sc.ID, sc.Registry, err)
	}
	return r
}

// A scan of a configured line downloads its image in a locked-down sandbox and runs the whole image scan on it. Its
// findings belong to the line, written here as text: a changed name would close and reopen every finding.
func TestRegistryScan(t *testing.T) {
	h := newHarborTest(t, "api:v2.*", "app:stable")
	h.vulnerable["left-pad"] = true
	img := h.image("v2.7", harborImage{pkgs: []string{"left-pad", "ok"}, secret: "tok_" + randHex(12), root: true, cert: true})
	h.set("api:v2.*", img)
	var mode os.FileMode
	h.program = func(ctx context.Context, sp docker.Spec, out string) (int, string, error) {
		if fi, err := os.Stat(mountOf(sp, "/run/berite/login.json")); err == nil {
			mode = fi.Mode()
		}
		d, ok := ctx.Deadline()
		limit, err := time.ParseDuration(argOf(sp, "-timeout"))
		if left := time.Until(d); !ok || err != nil || limit != 10*time.Minute || left > limit+30*time.Second || left < limit+25*time.Second {
			t.Errorf("the container is stopped after %s, the program's own limit is %s", left, limit)
		}
		exit, answer := h.download(sp)
		return exit, answer, nil
	}
	sc := h.scan("api:v2.*")
	asset := "harbor.example.com/" + h.project + "/api:v2.*"
	if sc.Status != "done" || sc.Type != "registry" || sc.Image == nil || *sc.Image != asset || sc.Path != nil || sc.ImageDigest != nil || *sc.Findings != 4 {
		t.Fatalf("scan: %+v", sc)
	}
	if got := h.findings("api:v2.*"); got != allOpen {
		t.Errorf("findings of %s: %s", asset, got)
	}
	if r := registryOf(t, sc); r.Tag != "v2.7" || r.Digest != img.digest || r.Platform != "linux/amd64" || r.Size != img.size || r.PushedAt == nil || r.SameAs != 0 || r.Message != "" {
		t.Errorf("registry: %s", sc.Registry)
	}
	var p Progress
	if json.Unmarshal(sc.Progress, &p); p.Total != 8 || p.Done != 8 || len(p.Running) != 0 {
		t.Errorf("progress: %s", sc.Progress)
	}

	// the sandbox: its own network, the login only in a 0400 file, nothing else writable than /out
	sp := h.downloads[0]
	if mode.Perm() != 0o400 { // download read the login from it
		t.Errorf("login file %v", mode)
	}
	if sp.Network != "berite_fetch" || sp.Memory != 512<<20 || !slices.Equal(sp.Hosts, []string{"fetch-proxy"}) || !slices.Equal(sp.Env, []string{"HTTPS_PROXY=http://fetch-proxy:3128"}) {
		t.Errorf("sandbox: network %q, memory %d, hosts %q, env %q", sp.Network, sp.Memory, sp.Hosts, sp.Env)
	}
	if argOf(sp, "-url") != "https://harbor.example.com" || argOf(sp, "-image") != h.project+"/api:v2.*" || argOf(sp, "-known") != "" || argOf(sp, "-max-bytes") != strconv.Itoa(maxImageBytes) {
		t.Errorf("arguments: %q", sp.Cmd)
	}
	for _, m := range sp.Mounts {
		if !m.ReadOnly && m.Target != "/out" {
			t.Errorf("writable: %+v", m)
		}
	}
	if s := fmt.Sprint(sp.Cmd, sp.Env); strings.Contains(s, h.user) || strings.Contains(s, h.pass) {
		t.Errorf("the login is in the arguments or the environment: %s", s)
	}
	// afterwards: no login file, no image, no output folder; the exports stay
	left, _ := filepath.Glob(filepath.Join(h.s.CloneDir, "*"))
	files, _ := filepath.Glob(filepath.Join(h.s.BlobDir, "scans", strconv.FormatInt(sc.ID, 10), "*"))
	for i := range files {
		files[i] = filepath.Base(files[i])
	}
	if len(left) != 0 || !slices.Equal(files, []string{"findings.sarif", "sbom.cdx.json", "sbom.spdx.json"}) {
		t.Errorf("left behind: %q, %q", left, files)
	}
}

// post is POST /v1/scans {"image": image}: the status and the body.
func (h *harborTest) post(image string) (int, string) {
	r := asAdmin(httptest.NewRequest(http.MethodPost, "/v1/scans", strings.NewReader(fmt.Sprintf(`{"image":%q}`, image))))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.api.Create(w, r)
	return w.Code, w.Body.String()
}

// noImages is a Docker that has no image at all.
func noImages(t *testing.T) *docker.Client {
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.NotFoundHandler()}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return docker.New(sock)
}

// Only configured lines can be scanned: anything else is a 400 that queues nothing and starts no container.
func TestRegistryOnlyConfiguredLines(t *testing.T) {
	h := newHarborTest(t, "api:v2.*")
	h.api.Docker = noImages(t)
	for _, image := range []string{h.name("api:v2.1"), h.name("api:*"), h.name("api"), h.name("other:v2.*"), h.project + "/api:v2.*",
		"https://" + h.name("api:v2.*"), "other.example.com/" + h.project + "/api:v2.*", strings.ToUpper(h.name("api:v2.*"))} {
		if code, body := h.post(image); code != 400 || !strings.Contains(body, "BERITE_SCAN_REGISTRY_IMAGES") {
			t.Errorf("%s: %d %s, want 400 and the setting", image, code, body)
		}
	}
	var n int
	if err := h.s.Pool.QueryRow(h.ctx, "SELECT count(*) FROM scan WHERE path LIKE '%' || $1 || '%'", h.project).Scan(&n); err != nil || n != 0 || len(h.downloads) != 0 {
		t.Errorf("%d scans, %d downloads, %v", n, len(h.downloads), err)
	}
	// a line taken out of the settings while its scan was queued: the worker refuses it too
	_, id := create(t, h.api, fmt.Sprintf(`{"image":%q}`, h.name("api:v2.*")))
	h.s.Registry.lines = nil
	if sc, err := h.run(id); sc.Status != "failed" || *sc.Error != "registry_not_configured" || err == nil || len(h.downloads) != 0 {
		t.Errorf("a line no longer configured: %s %v, %d downloads", sc.Status, err, len(h.downloads))
	}
}

// A try that fails for whatever reason ends failed or queued again with its class, and closes no finding. The program's
// odd answers are errors too, never an empty result. The login is in no error, log, scan or job.
func TestRegistryFailuresKeepFindings(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)
	h := newHarborTest(t, "app:stable")
	h.vulnerable["left-pad"] = true
	good := h.image("stable", harborImage{pkgs: []string{"left-pad"}, secret: "tok_" + randHex(12), root: true, cert: true})
	h.set("app:stable", good)
	if sc := h.scan("app:stable"); sc.Status != "done" || h.findings("app:stable") != allOpen {
		t.Fatalf("first scan: %+v, %s", sc, h.findings("app:stable"))
	}
	pass, user := h.pass, h.user
	empty := h.image("stable", harborImage{}) // scanned, it would close all four
	ok := fmt.Sprintf(`{"tag":"stable","digest":%q,"platform":"linux/amd64","size":9}`, empty.digest)
	// answer is a program that writes empty's file and says out
	answer := func(exit int, out string) func(context.Context, docker.Spec, string) (int, string, error) {
		return func(_ context.Context, _ docker.Spec, dir string) (int, string, error) {
			os.WriteFile(filepath.Join(dir, "image.tar"), empty.tar, 0o600)
			return exit, out, nil
		}
	}
	lists := t.TempDir()
	proxyFolders(t, lists, "fetch-proxy")
	for _, c := range []struct {
		name  string
		set   func()
		class string
		retry bool
		msg   string
	}{
		{"refused login", func() { h.pass = randHex(16) }, "registry_auth", false, "the registry refused the login (HTTP 401): it has expired"},
		{"stopped registry", func() { h.down = true }, "registry_unreachable", true, "connection refused"},
		{"deleted tag", func() { h.set("app:stable", nil) }, "image_missing", false, "not in the registry"},
		{"no network", func() { h.noNetwork = errors.New("404 no such network") }, "registry_not_configured", false, "add registry to COMPOSE_PROFILES"},
		{"the proxy doesn't open", func() { h.s.ProxyDir, listWait = lists, 50*time.Millisecond }, "proxy_not_ready", true,
			"fetch-proxy didn't open for this scan: no answer within 50ms. Check that it runs, and restart the proxies"},
		{"no login", func() { h.s.Registry.password = "" }, "registry_not_configured", false, "BERITE_SCAN_REGISTRY_USER and BERITE_SCAN_REGISTRY_PASSWORD are not set"},
		// sandbox_error: the message is fixed, and what is wanted here is the detail in the job's error
		{"no line", func() { h.program = answer(0, "") }, "sandbox_error", true, "unexpected end of JSON input"},
		{"broken JSON", func() { h.program = answer(0, ok[:len(ok)-1]) }, "sandbox_error", true, "unexpected end of JSON input"},
		{"two lines", func() { h.program = answer(0, ok+"\n"+ok+"\n") }, "sandbox_error", true, "after top-level value"},
		{"null", func() { h.program = answer(0, "null") }, "sandbox_error", true, "a tag the line doesn't name"},
		{"64 KB", func() { h.program = answer(0, ok+strings.Repeat(" ", 64<<10)) }, "sandbox_error", true, "over 65536 bytes"},
		{"exit 1 without an error", func() { h.program = answer(1, ok) }, "sandbox_error", true, "exit 1 "},
		{"exit 0 with an error", func() { h.program = answer(0, `{"error":"image_missing","message":"m"}`) }, "sandbox_error", true, "exit 0 "},
		{"an unknown class", func() { h.program = answer(1, `{"error":"done","message":"m"}`) }, "sandbox_error", true, `unknown error class "done"`},
		{"another tag", func() { h.program = answer(0, strings.Replace(ok, "stable", "nightly", 1)) }, "sandbox_error", true, "a tag the line doesn't name"},
		{"no digest", func() { h.program = answer(0, `{"tag":"stable","digest":"latest"}`) }, "sandbox_error", true, "no digest"},
		{"unchanged unasked", func() { h.program = answer(0, strings.Replace(ok, "{", `{"unchanged":true,`, 1)) }, "sandbox_error", true, "unchanged doesn't fit"},
		{"killed", func() {
			h.program = func(context.Context, docker.Spec, string) (int, string, error) { return 0, "", docker.ErrOOMKilled }
		}, "sandbox_error", true, docker.ErrOOMKilled.Error()},
		{"no file", func() {
			h.program = func(context.Context, docker.Spec, string) (int, string, error) { return 0, ok, nil }
		}, "sandbox_error", true, "left no image file"},
		{"a link as the file", func() {
			h.program = func(_ context.Context, _ docker.Spec, dir string) (int, string, error) {
				f := filepath.Join(t.TempDir(), "elsewhere.tar")
				os.WriteFile(f, empty.tar, 0o600)
				return 0, ok, os.Symlink(f, filepath.Join(dir, "image.tar"))
			}
		}, "sandbox_error", true, "left no image file"},
		{"a layer Berite can't read", func() {
			h.program = func(_ context.Context, _ docker.Spec, dir string) (int, string, error) {
				return 0, ok, os.WriteFile(filepath.Join(dir, "image.tar"), tarOf(t, [2]string{"blobs/sha256/a", "\x28\xb5\x2f\xfd"}), 0o600)
			}
		}, "image_unsupported", false, "layer blobs/sha256/a is zstd-compressed"},
		{"too slow", func() {
			fetchTimeout, fetchKill = 20*time.Millisecond, 20*time.Millisecond
			h.program = func(ctx context.Context, _ docker.Spec, _ string) (int, string, error) {
				<-ctx.Done()
				return 0, "", ctx.Err()
			}
		}, "registry_unreachable", true, "took over"},
		{"a scanner fails", func() { h.set("app:stable", empty); h.scannerErr = syft.image }, "scanner_failed", false, ""},
		{"a message with the login and a link", func() {
			j, _ := json.Marshal("<b>no</b> " + pass + " " + pass[:3] + "\u200b" + pass[3:] + " " + user + " at\nHTTPS://evil.example/x?sig=s3cr3t end" + strings.Repeat(" x", 400))
			h.program = answer(1, `{"error":"registry_auth","message":`+string(j)+`}`)
		}, "registry_auth", false, "<b>no</b> [redacted] [redacted] [redacted] at evil.example/x end x x"},
	} {
		h.set("app:stable", good)
		h.pass, h.down, h.noNetwork, h.program, h.scannerErr, h.s.Registry.password = pass, false, nil, nil, "", pass
		c.set()
		_, id := create(t, h.api, fmt.Sprintf(`{"image":%q}`, h.name("app:stable")))
		sc, err := h.run(id)
		fetchTimeout, fetchKill, listWait, h.s.ProxyDir = 10*time.Minute, 30*time.Second, 10*time.Second, ""
		status := map[bool]string{false: "failed", true: "queued"}[c.retry]
		if err == nil || sc.Status != status || sc.Error == nil || *sc.Error != c.class || errors.Is(err, queue.ErrNoRetry) == c.retry {
			t.Errorf("%s: %s %q %v, want %s %s", c.name, sc.Status, deref(sc.Error), err, status, c.class)
		}
		if got := h.findings("app:stable"); got != allOpen {
			t.Errorf("%s: %s", c.name, got)
		}
		r := registryOf(t, sc)
		if c.class == "sandbox_error" {
			if !strings.Contains(fmt.Sprint(err), c.msg) {
				t.Errorf("%s: %v, want %q", c.name, err, c.msg)
			}
			c.msg = "the download "
			if strings.ContainsAny(r.Message, "(:") {
				t.Errorf("%s: the message has the worker's own error: %q", c.name, r.Message)
			}
		}
		if c.msg != "" && !strings.Contains(r.Message, c.msg) || len(r.Message) > 310 || strings.ContainsAny(r.Message, "?\n") || strings.Contains(r.Message, "://") {
			t.Errorf("%s: message %q, want %q", c.name, r.Message, c.msg)
		}
		if left, _ := filepath.Glob(filepath.Join(h.s.CloneDir, "*")); len(left) != 0 {
			t.Errorf("%s: left %q", c.name, left)
		}
		if _, err := os.Stat(filepath.Join(h.s.BlobDir, "scans", strconv.FormatInt(id, 10), "fetch")); err == nil {
			t.Errorf("%s: the output folder is left", c.name)
		}
		if err != nil {
			slog.Error("job failed", "err", err) // as the queue logs it
		}
		h.s.Pool.Exec(h.ctx, "UPDATE scan SET status = 'failed' WHERE id = $1", id)
	}
	var n int
	if err := h.s.Pool.QueryRow(h.ctx, `SELECT count(*) FROM (SELECT x::text t FROM scan x UNION ALL SELECT x::text FROM job x) a WHERE strpos(t, $1) > 0 OR strpos(t, $2) > 0`,
		pass, user).Scan(&n); err != nil || n != 0 {
		t.Errorf("the login is in %d rows, %v", n, err)
	}
	if s := logs.String(); !strings.Contains(s, "[redacted]") || strings.Contains(s, pass) || strings.Contains(s, user) {
		t.Error("the login is in the log")
	}
}

// A worker that died during a download leaves its folder, half a file and the login: the next try starts clean.
func TestRegistrySecondTry(t *testing.T) {
	h := newHarborTest(t, "app:stable")
	h.set("app:stable", h.image("stable", harborImage{root: true}))
	_, id := create(t, h.api, fmt.Sprintf(`{"image":%q}`, h.name("app:stable")))
	h.s.Pool.Exec(h.ctx, "UPDATE scan SET status = 'running' WHERE id = $1", id)
	n := strconv.FormatInt(id, 10)
	login, out := filepath.Join(h.s.CloneDir, n+".token"), filepath.Join(h.s.BlobDir, "scans", n, "fetch")
	if err := errors.Join(os.MkdirAll(out, 0o700), os.MkdirAll(h.s.CloneDir, 0o700), os.WriteFile(login, []byte("old"), 0o400),
		os.WriteFile(filepath.Join(out, "image.tar"), []byte("old"), 0o600), os.WriteFile(filepath.Join(out, "image.tar.part"), []byte("half"), 0o600)); err != nil {
		t.Fatal(err)
	}
	h.program = func(ctx context.Context, sp docker.Spec, out string) (int, string, error) {
		if left, _ := os.ReadDir(out); len(left) != 0 {
			t.Errorf("the second try finds %v", left)
		}
		exit, answer := h.download(sp)
		return exit, answer, nil
	}
	if sc, err := h.run(id); err != nil || sc.Status != "done" || h.findings("app:stable") != "iac open" {
		t.Errorf("second try: %s %v, %s", sc.Status, err, h.findings("app:stable"))
	}
	if _, err := os.Stat(login); err == nil {
		t.Error("the login file is left")
	}
}

// Tests B 2: on a scheduled rescan of the same image nothing is downloaded. Its package list is checked against today's
// data, and what came from its files stays as the full scan left it: findings, gaps, crypto inventory, exports.
func TestRegistrySameImage(t *testing.T) {
	h := newHarborTest(t, "app:stable")
	img := h.image("stable", harborImage{pkgs: []string{"left-pad", "other"}, secret: "tok_" + randHex(12), root: true, cert: true})
	h.set("app:stable", img)
	full := h.scan("app:stable")
	if got := h.findings("app:stable"); full.Status != "done" || got != "crypto open, iac open, secret open" {
		t.Fatalf("full scan: %+v, %s", full, got)
	}
	h.vulnerable["left-pad"] = true // a new entry in the vulnerability data
	h.scans = nil
	sc := h.rescan("app:stable")
	if sc.Status != "done" || h.files != 1 || h.findings("app:stable") != allOpen || *sc.NewFindings != 1 || *sc.FixedFindings != 0 || *sc.Findings != 4 {
		t.Errorf("same image: %+v, %d files, %s", sc, h.files, h.findings("app:stable"))
	}
	if !slices.Equal(h.scans, []string{"grype", osv.image}) {
		t.Errorf("scanners run on an unchanged image: %q", h.scans)
	}
	if r := registryOf(t, sc); r.SameAs != full.ID || r.Digest != img.digest || r.Tag != "stable" || r.Platform != "linux/amd64" || r.Size != img.size {
		t.Errorf("registry: %s", sc.Registry)
	}
	if string(sc.Crypto) != string(full.Crypto) || len(sc.Crypto) < 10 {
		t.Errorf("crypto inventory %s, was %s", sc.Crypto, full.Crypto)
	}
	var p Progress
	if json.Unmarshal(sc.Progress, &p); p.Done != p.Total || len(p.Running) != 0 {
		t.Errorf("progress: %s", sc.Progress)
	}
	for _, f := range []string{"sbom.cdx.json", "sbom.spdx.json"} {
		a, _ := os.ReadFile(filepath.Join(h.s.BlobDir, "scans", strconv.FormatInt(full.ID, 10), f))
		if b, err := os.ReadFile(filepath.Join(h.s.BlobDir, "scans", strconv.FormatInt(sc.ID, 10), f)); err != nil || !bytes.Equal(a, b) || len(a) == 0 {
			t.Errorf("%s: %v, %d bytes, was %d", f, err, len(b), len(a))
		}
	}
	if b, err := os.ReadFile(filepath.Join(h.s.BlobDir, "scans", strconv.FormatInt(sc.ID, 10), "findings.sarif")); err != nil || !strings.Contains(string(b), "CVE-2020-0001") || !strings.Contains(string(b), "DS-0002") {
		t.Errorf("SARIF: %v %s", err, b)
	}

	// the same again names the full scan, not the re-check; a fixed package's finding closes
	h.vulnerable["left-pad"] = false
	third := h.rescan("app:stable")
	if registryOf(t, third).SameAs != full.ID || h.files != 1 || h.findings("app:stable") != "crypto open, dependency fixed, iac open, secret open" {
		t.Errorf("third scan: %s, %d files, %s", third.Registry, h.files, h.findings("app:stable"))
	}
	if b, _ := os.ReadFile(filepath.Join(h.s.BlobDir, "scans", strconv.FormatInt(third.ID, 10), "findings.sarif")); strings.Count(string(b), `"ruleId":"DS-0002"`) == 0 {
		t.Errorf("SARIF of the third scan: %s", b)
	}
	// by hand: always a full scan
	if sc := h.scan("app:stable"); h.files != 2 || registryOf(t, sc).SameAs != 0 {
		t.Errorf("by hand: %d files, %s", h.files, sc.Registry)
	}
	// a new image: a full scan, and what is gone closes
	h.set("app:stable", h.image("stable", harborImage{pkgs: []string{"other"}}))
	if sc := h.rescan("app:stable"); h.files != 3 || registryOf(t, sc).SameAs != 0 || strings.Contains(h.findings("app:stable"), "open") {
		t.Errorf("a new image: %d files, %s, %s", h.files, sc.Registry, h.findings("app:stable"))
	}
}

// What a re-check must not do without a good full scan behind it: each case downloads the image again.
func TestRegistrySameImageDownloadedAgain(t *testing.T) {
	h := newHarborTest(t, "app:stable")
	img := h.image("stable", harborImage{root: true})
	h.set("app:stable", img)
	for _, c := range []struct {
		name string
		set  func(id int64)
	}{
		{"over 7 days old", func(id int64) {
			h.s.Pool.Exec(h.ctx, "UPDATE scan SET finished_at = now() - interval '7 days 1 minute' WHERE id = $1", id)
		}},
		{"no stored package list", func(id int64) {
			os.Remove(filepath.Join(h.s.BlobDir, "scans", strconv.FormatInt(id, 10), "sbom.cdx.json"))
		}},
		{"another image's scan failed while saving", func(int64) {
			h.set("app:stable", h.image("stable", harborImage{}))
			_, id := create(t, h.api, fmt.Sprintf(`{"image":%q}`, h.name("app:stable")))
			h.run(id)
			h.s.Pool.Exec(h.ctx, "UPDATE scan SET status = 'failed', error = 'internal_error' WHERE id = $1", id)
			h.set("app:stable", img)
		}},
		{"the same, and its last try was refused", func(int64) {
			_, id := create(t, h.api, fmt.Sprintf(`{"image":%q}`, h.name("app:stable")))
			h.run(id)
			h.s.Pool.Exec(h.ctx, `UPDATE scan SET status = 'failed', error = 'registry_auth', registry = '{"message": "refused"}' WHERE id = $1`, id)
		}},
	} {
		sc := h.scan("app:stable")
		c.set(sc.ID)
		before := h.files
		if sc := h.rescan("app:stable"); sc.Status != "done" || h.files != before+1 || registryOf(t, sc).SameAs != 0 {
			t.Errorf("%s: %s, %d downloads, %s", c.name, sc.Status, h.files-before, sc.Registry)
		}
	}
}

// A gap of the full scan (Trivy could not read the image's history) is still there after a re-check, and so are the
// findings it kept open.
func TestRegistrySameImageKeepsGaps(t *testing.T) {
	h := newHarborTest(t, "app:stable")
	h.set("app:stable", h.image("stable", harborImage{root: true}))
	h.scan("app:stable")
	h.set("app:stable", h.image("stable", harborImage{configBroken: true}))
	full := h.scan("app:stable")
	sc := h.rescan("app:stable")
	if h.files != 2 || string(sc.CoverageGaps) != string(full.CoverageGaps) || !strings.Contains(string(sc.CoverageGaps), trivyParseReason) || h.findings("app:stable") != "iac open" {
		t.Errorf("%d files, gaps %s, were %s, %s", h.files, sc.CoverageGaps, full.CoverageGaps, h.findings("app:stable"))
	}
}

// An image Berite refused fails again with the same reason and without a download, until the tag moves or the limit is
// raised.
func TestRegistryRefusedImage(t *testing.T) {
	h := newHarborTest(t, "app:stable")
	h.s.ImageMaxBytes = 5000
	h.set("app:stable", h.image("stable", harborImage{size: 6000, root: true}))
	first := h.scan("app:stable")
	if first.Status != "failed" || *first.Error != "image_too_large" || !strings.Contains(registryOf(t, first).Message, "over the limit of 5000 bytes") {
		t.Fatalf("too large: %+v %s", first, first.Registry)
	}
	for range 2 {
		sc := h.rescan("app:stable")
		if sp := h.downloads[len(h.downloads)-1]; sc.Status != "failed" || *sc.Error != "image_too_large" || string(sc.Registry) != string(first.Registry) || argOf(sp, "-known") == "" {
			t.Errorf("the same image: %s %s %s, known %q", sc.Status, deref(sc.Error), sc.Registry, argOf(sp, "-known"))
		}
	}
	h.s.ImageMaxBytes = 7000
	if sc := h.rescan("app:stable"); sc.Status != "done" || h.findings("app:stable") != "iac open" {
		t.Errorf("after the limit was raised: %s %s", sc.Status, deref(sc.Error))
	}
	// refused after the download, by its unpacked size
	h.s.ImageMaxFiles = 2
	h.set("app:stable", h.image("stable", harborImage{secret: "x", cert: true}))
	first = h.scan("app:stable")
	sc := h.rescan("app:stable")
	if deref(first.Error) != "image_too_large" || deref(sc.Error) != "image_too_large" || h.files != 2 || h.findings("app:stable") != "iac open" {
		t.Errorf("too many files: %s, then %s, %d files", deref(first.Error), deref(sc.Error), h.files)
	}
	// the scan page shows the message as the reason, also when the refusal is repeated
	if a, b := registryOf(t, first).Message, registryOf(t, sc).Message; a != "image layers unpack to over BERITE_IMAGE_MAX_BYTES (7000) or BERITE_IMAGE_MAX_FILES (2)" || b != a {
		t.Errorf("too many files: reason %q, then %q", a, b)
	}
	h.s.ImageMaxFiles = 0
	if sc := h.rescan("app:stable"); sc.Status != "done" || h.files != 3 {
		t.Errorf("after the file limit was raised: %s %s, %d files", sc.Status, deref(sc.Error), h.files)
	}
}

// Tests B 3: a line that was never scanned is queued by itself, once. Two lines on one image are two assets: both are
// rescanned, also after one of the tags has moved.
func TestRegistryLinesAreScheduled(t *testing.T) {
	h := newHarborTest(t, "app:stable", "app:v2.*")
	v2 := h.image("v2.0", harborImage{root: true, secret: "tok_" + randHex(12)})
	stable := *v2
	stable.tag = "stable"
	h.set("app:stable", &stable)
	h.set("app:v2.*", v2)
	both := func(what, a, b string) {
		t.Helper()
		x, y := h.due("app:stable"), h.due("app:v2.*") // the second call finds the lines of the first queued
		if len(y) == 0 {
			h.s.Pool.QueryRow(h.ctx, "SELECT array_agg(id) FROM scan WHERE path = $1 AND status = 'queued'", h.name("app:v2.*")).Scan(&y)
		}
		if len(x) != 1 || len(y) != 1 {
			t.Fatalf("%s: %d and %d scans queued, want one each", what, len(x), len(y))
		}
		s1, _ := h.run(x[0])
		s2, _ := h.run(y[0])
		if s1.Status != "done" || s2.Status != "done" || h.findings("app:stable") != a || h.findings("app:v2.*") != b {
			t.Errorf("%s: %s %s, %s | %s", what, s1.Status, s2.Status, h.findings("app:stable"), h.findings("app:v2.*"))
		}
	}
	both("never scanned", "iac open, secret open", "iac open, secret open")
	both("the same image", "iac open, secret open", "iac open, secret open")
	h.set("app:v2.*", h.image("v2.1", harborImage{root: true}))
	both("one tag moved", "iac open, secret open", "iac open, secret fixed")

	var marked, last int64 // the queue runs the marked jobs after all others
	if h.s.Pool.QueryRow(h.ctx, `SELECT count(*) FROM job JOIN scan ON scan.id::text = payload->>'scan_id' WHERE path LIKE '%/' || $1 || '/%' AND payload->>'scheduled' = 'true'`, h.project).Scan(&marked); marked != 6 {
		t.Errorf("%d jobs marked as scheduled, want 6", marked)
	}
	h.s.Pool.QueryRow(h.ctx, "SELECT max(id) FROM scan").Scan(&last)
	if _, err := h.s.Rescan(h.ctx, 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	var n int
	if h.s.Pool.QueryRow(h.ctx, "SELECT count(*) FROM scan WHERE id > $1 AND path LIKE '%/' || $2 || '/%'", last, h.project).Scan(&n); n != 0 {
		t.Errorf("%d scans queued before they are due", n)
	}
}

// Tests B 4: a line is rescanned after every failure, and the scan says when; a canceled scan waits the interval too. A
// line taken out of the settings is not scanned again and keeps its findings.
func TestRegistryRescannedAfterFailure(t *testing.T) {
	h := newHarborTest(t, "app:stable")
	h.api.RescanInterval = time.Hour
	next := func(id int64) bool { return h.get(id).NextRescanAt != nil }
	h.s.ImageMaxBytes = 5000
	h.set("app:stable", h.image("stable", harborImage{size: 6000, root: true}))
	if sc := h.scan("app:stable"); *sc.Error != "image_too_large" || !next(sc.ID) {
		t.Errorf("too large: %s, next rescan %v", *sc.Error, sc.NextRescanAt)
	}
	h.set("app:stable", h.image("stable", harborImage{root: true})) // a smaller push
	sc := h.rescan("app:stable")
	if sc.Status != "done" || h.findings("app:stable") != "iac open" {
		t.Errorf("a smaller push: %s %s", sc.Status, deref(sc.Error))
	}
	for _, class := range []string{"image_missing", "image_unsupported", "registry_auth", "registry_cert", "registry_unreachable", "registry_not_configured", "canceled"} {
		h.s.Pool.Exec(h.ctx, "UPDATE scan SET status = CASE WHEN $2 = 'canceled' THEN $2 ELSE 'failed' END, error = $2, registry = NULL WHERE id = $1", sc.ID, class)
		if !next(sc.ID) {
			t.Errorf("%s: no next rescan shown", class)
		}
		old := sc.ID
		if sc = h.rescan("app:stable"); sc.Status != "done" || next(old) {
			t.Errorf("%s: rescan %s %s %s, the old scan still shows a next one: %v", class, sc.Status, deref(sc.Error), sc.Registry, next(old))
		}
	}
	// a local image of the same name is not rescanned beside it
	local := sc.ID
	h.s.Pool.Exec(h.ctx, "UPDATE scan SET type = 'scan', image_digest = 'sha256:local' WHERE id = $1", local)
	if sc = h.rescan("app:stable"); sc.Type != "registry" {
		t.Errorf("rescanned as %s", sc.Type)
	}
	h.s.Pool.Exec(h.ctx, "UPDATE scan SET type = 'registry', image_digest = NULL WHERE id = $1", local)
	h.s.Registry.lines, h.api.Registry.lines = nil, nil
	if ids := h.due("app:stable"); len(ids) != 0 || next(sc.ID) || h.findings("app:stable") != "iac open" {
		t.Errorf("a line no longer in the settings: %d rescans, next %v, %s", len(ids), next(sc.ID), h.findings("app:stable"))
	}
}

// GET /v1/scans?type=registry lists the scans of lines and no others.
func TestRegistryScansListed(t *testing.T) {
	h := newHarborTest(t, "app:stable")
	h.set("app:stable", h.image("stable", harborImage{}))
	id, other := h.scan("app:stable").ID, h.scan("app:stable").ID
	h.s.Pool.Exec(h.ctx, "UPDATE scan SET type = 'scan' WHERE id = $1", other)
	var list struct{ Scans []scanRow }
	json.Unmarshal(call(t, h.api.List, "/v1/scans?type=registry&limit=1000").Body.Bytes(), &list)
	if !slices.ContainsFunc(list.Scans, func(sc scanRow) bool { return sc.ID == id }) || slices.ContainsFunc(list.Scans, func(sc scanRow) bool { return sc.Type != "registry" }) {
		t.Errorf("%d scans listed, want scan %d and no other type", len(list.Scans), id)
	}
}

// GET /v1/registry: what the settings say, whether the worker has the login (never the login), and each line's last
// ended scan with its error.
func TestRegistryInfo(t *testing.T) {
	h := newHarborTest(t, "app:stable", "api:v2.*")
	h.s.Pool.Exec(h.ctx, "UPDATE registry_state SET login_set = false")
	type line struct {
		Image      string
		ScanID     *int64 `json:"scan_id"`
		Status     *string
		Error      *string
		Message    *string
		FinishedAt *time.Time `json:"finished_at"`
	}
	get := func() (body string, out struct {
		Host     *string
		LoginSet *bool `json:"login_set"`
		Lines    []line
	}) {
		body = call(t, h.api.RegistryInfo, "/v1/registry", "", "").Body.String()
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		return body, out
	}
	if err := h.s.ReportRegistry(h.ctx); err != nil {
		t.Fatal(err)
	}
	h.set("app:stable", h.image("stable", harborImage{}))
	done, missing := h.scan("app:stable"), h.scan("api:v2.*")
	create(t, h.api, fmt.Sprintf(`{"image":%q}`, h.name("api:v2.*"))) // queued: the last error still shows
	body, got := get()
	if deref(got.Host) != "harbor.example.com" || got.LoginSet == nil || !*got.LoginSet || len(got.Lines) != 2 {
		t.Fatalf("%s", body)
	}
	if l := got.Lines[0]; l.Image != h.name("app:stable") || *l.ScanID != done.ID || *l.Status != "done" || l.Error != nil || l.Message != nil || l.FinishedAt == nil {
		t.Errorf("a good line: %s", body)
	}
	if l := got.Lines[1]; l.Image != h.name("api:v2.*") || *l.ScanID != missing.ID || *l.Status != "failed" || *l.Error != "image_missing" || *l.Message != "not in the registry" {
		t.Errorf("a failed line: %s", body)
	}
	if strings.Contains(body, h.user) || strings.Contains(body, h.pass) {
		t.Error("the login is in the answer")
	}
	h.s.Registry.password = ""
	h.s.ReportRegistry(h.ctx)
	if body, got := get(); got.LoginSet == nil || *got.LoginSet {
		t.Errorf("without a login: %s", body)
	}
	h.api.Registry = Registry{}
	if body, _ := get(); strings.TrimSpace(body) != `{"host":null,"lines":[],"login_set":null}` {
		t.Errorf("off: %s", body)
	}
	h.s.Registry = Registry{}
	if err := h.s.ReportRegistry(h.ctx); err != nil {
		t.Error(err)
	}
}

// On Kubernetes a line is refused with a message of its own, and none is scheduled.
func TestRegistryNotOnKubernetes(t *testing.T) {
	h := newHarborTest(t, "app:stable")
	_, id := create(t, h.api, fmt.Sprintf(`{"image":%q}`, h.name("app:stable")))
	h.s.NoImages, h.api.NoImages = true, true
	if sc, err := h.run(id); sc.Status != "failed" || *sc.Error != "registry_not_configured" || !errors.Is(err, queue.ErrNoRetry) || registryOf(t, sc).Message != errNoRegistry || len(h.downloads) != 0 {
		t.Errorf("queued before: %+v %v", sc, err)
	}
	if code, body := h.post(h.name("app:stable")); code != 400 || !strings.Contains(body, "BERITE_SANDBOX=kubernetes yet") {
		t.Errorf("POST: %d %s", code, body)
	}
	if ids := h.due("app:stable"); len(ids) != 0 {
		t.Errorf("%d scans scheduled", len(ids))
	}
	if body := call(t, h.api.RegistryInfo, "/v1/registry", "", "").Body.String(); !strings.Contains(body, `"lines":[]`) {
		t.Errorf("lines offered: %s", body)
	}
}

// A local image that has a line's name, scanned before the line was set up: once the line leaves the settings Berite does
// not start scanning that image again, which would close the line's findings. Scanned by hand it does, and then the line,
// back in the settings, gets a whole scan and not a re-check.
func TestRegistryLocalImageOfThatName(t *testing.T) {
	h := newHarborTest(t, "app:stable")
	h.vulnerable["left-pad"] = true
	local := h.image("stable", harborImage{})
	h.images["local"] = local
	id, sock := "sha256:"+strings.Repeat("ab", 32), filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/get") {
			w.Write(local.tar)
			return
		}
		fmt.Fprintf(w, `{"Id":%q}`, id)
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	h.api.Docker, h.s.Docker = docker.New(sock), docker.New(sock)
	lines := h.s.Registry.lines
	set := func(l []string) { h.api.Registry.lines, h.s.Registry.lines = l, l }
	h.api.RescanInterval = time.Hour
	next := func(id int64) bool { return h.get(id).NextRescanAt != nil }
	set(nil)
	sc := h.scan("app:stable")
	if sc.Status != "done" || sc.Type != "scan" || !next(sc.ID) || h.findings("app:stable") != "" {
		t.Fatalf("local image: %+v", sc)
	}
	// a line that never got as far as its image has no findings to protect: without it the local image is rescanned again
	set(lines)
	h.pass += "x"
	if failed := h.scan("app:stable"); deref(failed.Error) != "registry_auth" || next(sc.ID) {
		t.Errorf("a wrong login: %s, the local scan shows a next one beside the line: %v", deref(failed.Error), next(sc.ID))
	}
	h.pass = strings.TrimSuffix(h.pass, "x")
	set(nil)
	if shown, ids := next(sc.ID), h.due("app:stable"); !shown || len(ids) != 1 {
		t.Errorf("the line is gone again: next rescan shown %v, %d scans queued", shown, len(ids))
	} else {
		h.run(ids[0])
	}
	set(lines)
	h.set("app:stable", h.image("stable", harborImage{pkgs: []string{"left-pad"}, secret: "tok_" + randHex(12), root: true, cert: true}))
	if sc := h.scan("app:stable"); sc.Status != "done" || h.findings("app:stable") != allOpen {
		t.Fatalf("the line: %+v, %s", sc, h.findings("app:stable"))
	}
	set(nil)
	if ids := h.due("app:stable"); len(ids) != 0 || h.findings("app:stable") != allOpen {
		t.Errorf("the line left the settings: %d scans of the local image, %s", len(ids), h.findings("app:stable"))
	}
	set(lines)
	if sc := h.rescan("app:stable"); registryOf(t, sc).SameAs == 0 || h.findings("app:stable") != allOpen {
		t.Errorf("the line is back, nothing ran in between: %s, %s", sc.Registry, h.findings("app:stable"))
	}
	set(nil)
	if sc := h.scan("app:stable"); sc.Type != "scan" || strings.Contains(h.findings("app:stable"), "open") {
		t.Fatalf("local image by hand: %+v, %s", sc, h.findings("app:stable"))
	}
	set(lines)
	if sc := h.rescan("app:stable"); registryOf(t, sc).SameAs != 0 || h.findings("app:stable") != allOpen {
		t.Errorf("the line is back: %s, %s", sc.Registry, h.findings("app:stable"))
	}
}

// openNetwork is a download network with a way out.
type openNetwork struct{ *harborBox }

func (openNetwork) Internal(context.Context, string) (bool, error) { return false, nil }

// The download program, which has the login, starts only on an internal network.
func TestRegistryNetworkMustBeInternal(t *testing.T) {
	h := newHarborTest(t, "app:stable")
	h.set("app:stable", h.image("stable", harborImage{}))
	h.s.Sandbox = openNetwork{h.harborBox}
	if sc := h.scan("app:stable"); deref(sc.Error) != "registry_not_configured" || len(h.downloads) != 0 {
		t.Errorf("%s %s, %d downloads", sc.Status, deref(sc.Error), len(h.downloads))
	}
}

// A scheduled scan that waited while a newer one, started by hand, scanned another image: the tag is back on the first
// image, whose findings the newer scan has closed, so it is scanned whole.
func TestRegistryScheduledAfterNewer(t *testing.T) {
	h := newHarborTest(t, "app:stable")
	first := h.image("stable", harborImage{root: true})
	h.set("app:stable", first)
	h.scan("app:stable")
	ids := h.due("app:stable")
	h.set("app:stable", h.image("stable", harborImage{}))
	if h.scan("app:stable"); h.findings("app:stable") != "iac fixed" || len(ids) != 1 {
		t.Fatal(ids, h.findings("app:stable"))
	}
	h.set("app:stable", first)
	if sc, err := h.run(ids[0]); err != nil || registryOf(t, sc).SameAs != 0 || h.findings("app:stable") != "iac open" {
		t.Errorf("%v %s, %s", err, sc.Registry, h.findings("app:stable"))
	}
}
