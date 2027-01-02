package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/db"
)

// Of a kernel only the running one is listed, once, under its source's name; removed packages and rpm's keys are left out.
func TestParseVM(t *testing.T) {
	deb := func(name, status, version, source, sourceVersion string) string {
		return strings.Join([]string{"deb", name, status, version, "amd64", source, sourceVersion}, "\t")
	}
	rpm := func(name, epoch, version, release, source string) string {
		return strings.Join([]string{"rpm", name, epoch, version, release, "x86_64", source, "(none)"}, "\t")
	}
	for _, c := range []struct {
		name   string
		lines  []string
		kernel string // the kernel's package
		want   []string
	}{
		{"debian", []string{"os\tdebian\t12", "kernel\t6.1.0-18-amd64", "reboot",
			deb("linux-image-6.1.0-18-amd64", "ii ", "6.1.76-1", "linux-signed-amd64", "6.1.76+1"),
			deb("linux-image-6.1.0-31-amd64", "ii ", "6.1.128-1", "linux-signed-amd64", "6.1.128+1"),
			deb("linux-libc-dev", "ii ", "6.1.128-1", "linux", "6.1.128-1"),
			deb("linux-base", "ii ", "4.9", "linux-base", "4.9"),
			deb("libstdc++6", "ii ", "12.2.0-14", "gcc-12", "12.2.0-14"),
			deb("telnet", "rc ", "0.17-1", "telnet", "0.17-1")}, "linux",
			[]string{"pkg:deb/debian/linux@6.1.76-1?arch=amd64&distro=debian-12", "pkg:deb/debian/linux-base@4.9?arch=amd64&distro=debian-12",
				"pkg:deb/debian/libstdc++6@12.2.0-14?arch=amd64&distro=debian-12&upstream=gcc-12%4012.2.0-14"}},
		{"ubuntu on a cloud", []string{"os\tubuntu\t22.04", "kernel\t6.5.0-1014-aws",
			deb("linux-image-6.5.0-1014-aws", "ii ", "6.5.0-1014.14~22.04.1", "linux-signed-aws-6.5", "6.5.0-1014.14~22.04.1"),
			deb("linux-image-aws", "ii ", "6.5.0.1014.14", "linux-meta-aws-6.5", "6.5.0.1014.14"),
			deb("linux-libc-dev", "ii ", "5.15.0-92.102", "linux", "5.15.0-92.102")}, "linux-aws-6.5",
			[]string{"pkg:deb/ubuntu/linux-aws-6.5@6.5.0-1014.14~22.04.1?arch=amd64&distro=ubuntu-22.04"}},
		{"rocky", []string{"os\trocky\t9.3", "kernel\t5.14.0-362.8.1.el9_3.x86_64",
			rpm("kernel-core", "0", "5.14.0", "362.24.1.el9_3", "kernel-5.14.0-362.24.1.el9_3.src.rpm"),
			rpm("kernel-core", "0", "5.14.0", "362.8.1.el9_3", "kernel-5.14.0-362.8.1.el9_3.src.rpm"),
			rpm("kernel-modules", "0", "5.14.0", "362.8.1.el9_3", "kernel-5.14.0-362.8.1.el9_3.src.rpm"),
			rpm("openssl-libs", "1", "3.0.7", "24.el9", "openssl-3.0.7-24.el9.src.rpm"),
			rpm("gpg-pubkey", "(none)", "350d275d", "6279464b", "(none)")}, "kernel",
			[]string{"pkg:rpm/rocky/kernel@5.14.0-362.8.1.el9_3?arch=x86_64&distro=rocky-9.3&upstream=kernel-5.14.0-362.8.1.el9_3.src.rpm",
				"pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rocky-9.3&epoch=1&upstream=openssl-3.0.7-24.el9.src.rpm"}},
		{"sles", []string{"os\tsles\t15.5", "kernel\t5.14.21-150500.55.19-default",
			rpm("kernel-default", "0", "5.14.21", "150500.55.7.1", "kernel-default-5.14.21-150500.55.7.1.nosrc.rpm"),
			rpm("kernel-default", "0", "5.14.21", "150500.55.19.1", "kernel-default-5.14.21-150500.55.19.1.nosrc.rpm")}, "kernel-default",
			[]string{"pkg:rpm/sles/kernel-default@5.14.21-150500.55.19.1?arch=x86_64&distro=sles-15.5&upstream=kernel-default-5.14.21-150500.55.19.1.nosrc.rpm"}},
		{"a container", []string{"os\tdebian\t12", "kernel\t7.4.0-6-other", deb("bash", "ii ", "5.2", "bash", "5.2")}, "",
			[]string{"pkg:deb/debian/bash@5.2?arch=amd64&distro=debian-12"}},
	} {
		v, err := parseVM(strings.NewReader(strings.Join(c.lines, "\n") + "\n"))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var got []string
		for _, p := range v.comps[1:] { // after the operating system
			got = append(got, p.purl)
		}
		if !slices.Equal(got, c.want) || v.KernelPackage != c.kernel || v.Packages != len(c.want) || v.Reboot != slices.Contains(c.lines, "reboot") {
			t.Errorf("%s: %+v\n got %q\nwant %q", c.name, v, got, c.want)
		}
	}
	win := "windows\tMicrosoft Windows Server 2022 Standard\t20348\t587\tServer\tAMD64\n"
	v, err := parseVM(strings.NewReader(win + "kb\tKB5010523\nkb\tKB5008882\nkb\tKB5010523\nreboot\n"))
	if err != nil || v.Kernel != "10.0.20348.587" || v.Packages != 2 || !v.Reboot || !v.Windows.Server || v.Windows.Arch != "x64" ||
		!slices.Equal(v.Windows.KBs, []string{"KB5008882", "KB5010523"}) {
		t.Errorf("windows: %+v %+v %v", v, v.Windows, err)
	}
	const ok = "os\tdebian\t12\nkernel\t6.1\ndeb\tbash\tii \t5.2\tamd64\tbash\t5.2\n"
	for in, want := range map[string]string{
		"":                                        "the kernel is missing",
		"os\tdebian\t12\nkernel\t6.1\n":           "no packages",
		strings.Replace(ok, "12", "", 1):          "no version",
		strings.Replace(ok, "debian", "x", 1):     `no vulnerability data for "x"`,
		win + "kb\tFile 1\n":                      "line 2 can't be read",
		strings.Replace(win, "587", "", 1):        "line 1 can't be read",
		strings.Replace(win, "20348", "99999", 1): "no current vulnerability data for build 99999",
		strings.Replace(win, "20348", "19045", 1): "no current vulnerability data for build 19045", // a client's
		ok + "deb\tbash\n":                        "line 4 can't be read",
		ok + "kernel\t\x00\n":                     "line 4 is not plain text",
		ok + strings.Repeat("a", 70_000):          "too long",
	} {
		if _, err := parseVM(strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40q: %v, want %q", in, err, want)
		}
	}
}

// A VM's token may send its report and nothing else, once a minute; a newer report replaces a waiting one, and removing
// the VM closes its findings. As berite_api.
func TestVMReport(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	owner, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := db.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	name := "bt" + randHex(4)
	t.Cleanup(func() {
		c := context.Background()
		owner.Exec(c, `DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)`, vmAsset(name))
		owner.Exec(c, `DELETE FROM finding WHERE asset = $1`, vmAsset(name))
		owner.Exec(c, `DELETE FROM scan WHERE path = $1`, vmAsset(name))
		owner.Exec(c, `DELETE FROM vm WHERE name = $1`, name)
	})
	s := &Service{Pool: rolePool(t, ctx, "berite_api")}
	do := func(h http.HandlerFunc, body, token string, id int64) (int, map[string]any) {
		t.Helper()
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		if token == "" {
			r = asAdmin(r)
			r.Header.Set("Content-Type", "application/json")
		} else {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		r.SetPathValue("id", strconv.FormatInt(id, 10))
		w := httptest.NewRecorder()
		h(w, r)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	code, out := do(s.CreateVM, `{"name":"`+name+`"}`, "", 0)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	token, id := out["token"].(string), int64(out["id"].(float64))
	if code, out := do(s.CreateVM, `{"name":"`+strings.ToUpper(name)+`"}`, "", 0); code != 409 {
		t.Errorf("the same name again: %d %v", code, out)
	}
	if code, out := do(s.CreateVM, `{"name":"a/b"}`, "", 0); code != 400 {
		t.Errorf("a name with a slash: %d %v", code, out)
	}

	const report = "os\tdebian\t12\nkernel\t6.1.0-18-amd64\nreboot\ndeb\tbash\tii \t5.2\tamd64\tbash\t5.2\n"
	if code, out := do(s.ReportVM, report, token+"x", 0); code != 401 {
		t.Errorf("another token: %d %v", code, out)
	}
	if code, out := do(s.ReportVM, "os\tdebian\t12\nkernel\t6.1\n", token, 0); code != 400 {
		t.Errorf("no packages: %d %v", code, out)
	}
	if code, out := do(s.ReportVM, "windows\tWindows\t20348\t587\tServer\tAMD64\n", token, 0); code != 409 {
		t.Errorf("a Windows while its check is off: %d %v", code, out)
	}
	code, out = do(s.ReportVM, report, token, 0)
	if code != 202 || out["packages"] != 1.0 {
		t.Fatalf("report: %d %v", code, out)
	}
	first := int64(out["id"].(float64))
	if code, out := do(s.ReportVM, report, token, 0); code != 429 {
		t.Errorf("a second report at once: %d %v", code, out)
	}
	vms := func() (v vmRow) {
		var list struct{ VMs []vmRow }
		json.Unmarshal(call(t, s.ListVMs, "/v1/vms").Body.Bytes(), &list)
		for _, v := range list.VMs {
			if v.Name == name {
				return v
			}
		}
		return v
	}
	if v := vms(); v.Stale || v.ScanID == nil || *v.ScanID != first || !strings.Contains(string(v.Report), `"reboot":true`) {
		t.Errorf("after the report: %+v %s", v, v.Report)
	}

	owner.Exec(ctx, `UPDATE vm SET reported_at = now() - interval '3 days' WHERE id = $1`, id)
	if !vms().Stale {
		t.Error("three days without a report are not stale")
	}
	if code, out = do(s.ReportVM, report, token, 0); code != 202 {
		t.Fatalf("the next report: %d %v", code, out)
	}
	var status string
	owner.QueryRow(ctx, `SELECT status FROM scan WHERE id = $1`, first).Scan(&status)
	if status != "canceled" {
		t.Errorf("the waiting scan a newer report replaced is %s", status)
	}

	if _, err := owner.Exec(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id)
		VALUES ($1, $2, 'dependency', 'grype', 'CVE-1', 't', '.', 'high', $3)`, name, vmAsset(name), first); err != nil {
		t.Fatal(err)
	}
	if v := vms(); !strings.Contains(string(v.Findings), `"high":1`) {
		t.Errorf("findings: %s", v.Findings)
	}
	if code, out := do(s.DeleteVM, "", "", id); code != 204 {
		t.Fatalf("delete: %d %v", code, out)
	}
	owner.QueryRow(ctx, `SELECT status FROM finding WHERE key = $1`, name).Scan(&status)
	if status != "fixed" {
		t.Errorf("a removed VM's finding is %s", status)
	}
	if code, out := do(s.ReportVM, report, token, 0); code != 401 {
		t.Errorf("a removed VM's token: %d %v", code, out)
	}
}

// TestVMScan runs reports of a Debian VM through the real scanners: only the running kernel counts, as one package, and
// its vulnerabilities are fixed once the newer one runs, not once it is installed. Needs DATABASE_URL, BERITE_VULNDB_DIR,
// Docker and the images.
func TestVMScan(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	name := "bt" + randHex(4)
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, `DELETE FROM finding WHERE asset = $1`, vmAsset(name))
		s.Pool.Exec(c, `DELETE FROM scan WHERE path = $1`, vmAsset(name))
		s.Pool.Exec(c, `DELETE FROM vm WHERE name = $1`, name)
	})
	token := auth.MakeToken()
	if _, err := s.Pool.Exec(ctx, `INSERT INTO vm (name, hash) VALUES ($1, $2)`, name, auth.TokenHash(token)); err != nil {
		t.Fatal(err)
	}
	scan := func(kernel string, lines ...string) scanRow {
		t.Helper()
		s.Pool.Exec(ctx, `UPDATE vm SET reported_at = NULL WHERE name = $1`, name)
		body := "os\tdebian\t12\nkernel\t" + kernel + "\n" + strings.Join(lines, "\n") + "\n"
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ReportVM(w, r)
		var out struct{ ID int64 }
		json.Unmarshal(w.Body.Bytes(), &out)
		if w.Code != 202 {
			t.Fatalf("report: %d %s", w.Code, w.Body)
		}
		if err := s.RunJob(jobCtx(t), fmt.Appendf(nil, `{"scan_id":%d}`, out.ID)); err != nil {
			t.Fatal(err)
		}
		id := strconv.FormatInt(out.ID, 10)
		var sc scanRow
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+id, "id", id).Body.Bytes(), &sc)
		if sc.Status != "done" {
			t.Fatalf("scan %s is %s: %v", id, sc.Status, sc.Error)
		}
		return sc
	}
	// open counts the open findings of a package, and how many have a fix
	open := func(pkg string) (n, fixable int) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE cardinality(fixed_in) > 0) FROM finding WHERE asset = $1 AND status = 'open' AND purl LIKE $2`,
			vmAsset(name), "pkg:deb/debian/"+pkg+"@%").Scan(&n, &fixable); err != nil {
			t.Fatal(err)
		}
		return n, fixable
	}
	old := "deb\tlinux-image-6.1.0-9-amd64\tii \t6.1.27-1\tamd64\tlinux-signed-amd64\t6.1.27+1" // with its whole texts, over maxMatchHeld
	newer := "deb\tlinux-image-6.1.0-31-amd64\tii \t6.1.128-1\tamd64\tlinux-signed-amd64\t6.1.128+1"
	headers := "deb\tlinux-libc-dev\tii \t6.1.128-1\tamd64\tlinux\t6.1.128-1"
	ssl := "deb\tlibssl3\tii \t3.0.11-1~deb12u2\tamd64\topenssl\t3.0.11-1~deb12u2"

	first := scan("6.1.0-9-amd64", old, newer, headers, ssl, "reboot")
	n, fixable := open("linux")
	t.Logf("old kernel running: %d findings, %d with a fix; %s", n, fixable, first.ByKind)
	if n < 1000 || fixable < 500 {
		t.Errorf("the running old kernel: %d findings, %d with a fix", n, fixable)
	}
	if h, _ := open("linux-libc-dev"); h != 0 {
		t.Errorf("the kernel's headers have %d findings of their own", h)
	}
	if _, f := open("libssl3"); f == 0 {
		t.Error("an old openssl has no finding with a fix")
	}
	var problems int
	s.Pool.QueryRow(ctx, `SELECT count(DISTINCT `+problemKey+`) FROM finding f WHERE asset = $1 AND status = 'open'`, vmAsset(name)).Scan(&problems)
	if problems != 2 {
		t.Errorf("%d problems, want the kernel and openssl", problems)
	}

	second := scan("6.1.0-31-amd64", old, newer, headers, ssl)
	after, fixableAfter := open("linux")
	t.Logf("newer kernel running, the old one still installed: %d findings, %d with a fix, %d fixed", after, fixableAfter, *second.FixedFindings)
	if after >= n || *second.FixedFindings < 200 {
		t.Errorf("after the restart: %d findings, %d fixed", after, *second.FixedFindings)
	}
	if !strings.Contains(string(scan("7.0-custom", ssl).CoverageGaps), noKernelReason) {
		t.Error("a kernel that is no package leaves no gap")
	}
	if n, _ := open("linux"); n != 0 {
		t.Errorf("%d findings of a kernel that is gone", n)
	}
}

// TestWindowsScan checks a real Windows Server 2022 as its evaluation image installs, and one with every update. Needs DATABASE_URL, Docker, the berite-vuls image and a BERITE_VULNDB_DIR updated with
// BERITE_VM_WINDOWS=on.
func TestWindowsScan(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	if _, err := os.Stat(filepath.Join(s.VulnDB, "vuls", "vuls.db")); err != nil {
		t.Skip("no data for Windows")
	}
	s.VMWindows = true
	name := "bt" + randHex(4)
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, `DELETE FROM finding WHERE asset = $1`, vmAsset(name))
		s.Pool.Exec(c, `DELETE FROM scan WHERE path = $1`, vmAsset(name))
		s.Pool.Exec(c, `DELETE FROM vm WHERE name = $1`, name)
	})
	token := auth.MakeToken()
	if _, err := s.Pool.Exec(ctx, `INSERT INTO vm (name, hash) VALUES ($1, $2)`, name, auth.TokenHash(token)); err != nil {
		t.Fatal(err)
	}
	scan := func(build, revision string, kbs ...string) (sc scanRow, updates, settings int) {
		t.Helper()
		s.Pool.Exec(ctx, `UPDATE vm SET reported_at = NULL WHERE name = $1`, name)
		body := "windows\tMicrosoft Windows Server 2022 Standard Evaluation\t" + build + "\t" + revision + "\tServer\tAMD64\n"
		for _, kb := range kbs {
			body += "kb\t" + kb + "\n"
		}
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ReportVM(w, r)
		var out struct{ ID int64 }
		json.Unmarshal(w.Body.Bytes(), &out)
		if w.Code != 202 {
			t.Fatalf("report: %d %s", w.Code, w.Body)
		}
		if err := s.RunJob(jobCtx(t), fmt.Appendf(nil, `{"scan_id":%d}`, out.ID)); err != nil {
			t.Fatal(err)
		}
		id := strconv.FormatInt(out.ID, 10)
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+id, "id", id).Body.Bytes(), &sc)
		if err := s.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE purl LIKE 'pkg:generic/microsoft/windows@%' AND fixed_in[1] LIKE 'KB%'),
			count(*) FILTER (WHERE purl LIKE 'pkg:generic/microsoft/windows-settings@%' AND cardinality(fixed_in) = 0) FROM finding WHERE asset = $1 AND status = 'open'`,
			vmAsset(name)).Scan(&updates, &settings); err != nil {
			t.Fatal(err)
		}
		if sc.Status != "done" || sc.Findings == nil || *sc.Findings != updates+settings {
			t.Fatalf("scan %s: %s, %v findings, %d + %d in the database", id, sc.Status, sc.Findings, updates, settings)
		}
		return sc, updates, settings
	}
	_, updates, settings := scan("20348", "587", "KB5008882", "KB5010523", "KB5011497")
	t.Logf("as installed: %d findings an update fixes, %d a setting does", updates, settings)
	if updates < 5000 || settings < 1 || settings > 50 {
		t.Errorf("as installed: %d and %d", updates, settings)
	}
	sc, updates, settings := scan("20348", "99999", "KB5133464", "KB5143584")
	t.Logf("with every update: %d findings an update fixes, %d a setting does, %d fixed", updates, settings, *sc.FixedFindings)
	if updates > 50 || settings < 1 || *sc.FixedFindings < 5000 {
		t.Errorf("with every update: %d and %d, %d fixed", updates, settings, *sc.FixedFindings)
	}
}
