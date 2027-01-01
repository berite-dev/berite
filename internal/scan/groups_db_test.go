package scan

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// groupsDB is an api Service under the shipped grants (every request below runs as berite_api), put, which stores a
// finding on asset+suffix as a scan does and returns its id, and set, an UPDATE by the owner. Assets start with prefix.
func groupsDB(t *testing.T, prefix string) (api *Service, put func(asset, suffix string, u up) int64, set func(id int64, sql string)) {
	t.Helper()
	s, ctx := vexDB(t, prefix)
	api = &Service{Pool: rolePool(t, ctx, "berite_api")}
	var role string
	if err := api.Pool.QueryRow(ctx, "SELECT current_user").Scan(&role); err != nil || role != "berite_api" {
		t.Fatalf("role %q: %v", role, err)
	}
	var scan int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'x', 'done') RETURNING id`, prefix).Scan(&scan); err != nil {
		t.Fatal(err)
	}
	put, set = findingsOf(t, s, ctx, scan)
	return api, put, set
}

// findingsOf writes findings as scan reported them; set changes one with SQL.
func findingsOf(t *testing.T, s *Service, ctx context.Context, scan int64) (put func(asset, suffix string, u up) int64, set func(id int64, sql string)) {
	put = func(asset, suffix string, u up) (id int64) {
		t.Helper()
		u.key = key(u.kind, asset, u.scanner, u.ruleID, u.purl, u.title, u.file, u.account, u.resource) + suffix
		u.severity = cmp.Or(u.severity, "medium")
		if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(u, asset+suffix, scan)...); err != nil {
			t.Fatal(err)
		}
		if err := s.Pool.QueryRow(ctx, "SELECT id FROM finding WHERE key = $1", u.key).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	set = func(id int64, sql string) {
		t.Helper()
		if tag, err := s.Pool.Exec(ctx, "UPDATE finding SET "+sql+" WHERE id = $1", id); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	return put, set
}

// ignored is set's SQL for a finding ignored with a reason and a note.
func ignored(reason, note string) string {
	return "status = 'ignored', ignored_reason = '" + reason + "', ignored_note = '" + note + "', ignored_at = '2026-01-02T03:04:05Z'"
}

const wasFixed = "status = 'fixed', fixed_at = now()"

type groupsAnswer struct {
	Total    struct{ Groups, Places, Critical, High, Medium, Low, Info int }
	PRCopies int `json:"pr_copies"`
	Assets   []struct {
		Asset      string
		Account    *string
		Places     int
		MCPIgnored int `json:"mcp_ignored"`
	}
	Groups []problemRow
}

func groupsOf(t *testing.T, s *Service, query string) (a groupsAnswer) {
	t.Helper()
	if err := json.Unmarshal(call(t, s.Groups, "/v1/findings/groups?limit=1000&"+query).Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// idsOf are the ids GET /v1/findings lists for query, over all its pages, ascending.
func idsOf(t *testing.T, s *Service, query string) (ids []int64) {
	t.Helper()
	for before := ""; ; {
		var out struct{ Findings []struct{ ID int64 } }
		if err := json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&"+query+before).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		for _, f := range out.Findings {
			ids = append(ids, f.ID)
		}
		if len(out.Findings) < 1000 {
			slices.Sort(ids)
			return ids
		}
		before = "&before=" + strconv.FormatInt(ids[len(ids)-1], 10)
	}
}

func like(id int64) string { return "like=" + strconv.FormatInt(id, 10) }

// TestProblemKeys: what is one problem and what is two, for every kind.
func TestProblemKeys(t *testing.T) {
	const prefix = "/groups-keys/"
	s, put, _ := groupsDB(t, prefix)
	dep := func(vuln, purl string) up {
		return up{kind: "dependency", scanner: "grype", ruleID: vuln, title: vuln, purl: purl}
	}
	lic := func(license, purl string) up {
		return up{kind: "license", scanner: "grant", ruleID: "license-unknown", title: "No license found", purl: purl, license: license}
	}
	f := func(kind, scanner, rule, title, file string) up {
		return up{kind: kind, scanner: scanner, ruleID: rule, title: title, file: file}
	}
	cloud := func(check, account, resource string) up {
		return up{kind: "cloud", scanner: "prowler", ruleID: check, title: check, account: account, resource: resource}
	}
	places := map[int64]int{} // by the problem's id
	for i, c := range []struct {
		what     string
		same     bool
		a, b     up
		onA, onB string // asset, "|", the key's suffix; "" = an asset of its own
	}{
		{"two CVEs of one package in two images", true, dep("CVE-1", "pkg:deb/debian/k1@3.0.11"), dep("CVE-2", "pkg:deb/debian/k1@3.0.15"), "", ""},
		{"a package of Debian and of Alpine", false, dep("CVE-1", "pkg:deb/debian/k2@3.0.11"), dep("CVE-1", "pkg:apk/alpine/k2@3.0.11"), "", ""},
		{"qualifiers", true, dep("CVE-1", "pkg:deb/debian/k3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12"), dep("CVE-1", "pkg:deb/debian/k3@1.1?upstream=k%2Fk@1/2"), "", ""},
		{"a subpath", true, dep("CVE-1", "pkg:golang/k.test/k4@v1.0.0#sub/dir"), dep("CVE-1", "pkg:golang/k.test/k4@v1.2.0"), "", ""},
		{"a scoped npm package", true, dep("CVE-1", "pkg:npm/%40scope/k5@1.0.0"), dep("CVE-1", "pkg:npm/%40scope/k5@2.0.0"), "", ""},
		{"two packages of one npm scope", false, dep("CVE-1", "pkg:npm/%40scope/k6@1.0.0"), dep("CVE-1", "pkg:npm/%40scope/k6b@1.0.0"), "", ""},
		{"an npm package with a scope and one without", false, dep("CVE-1", "pkg:npm/%40scope/k7@1.0.0"), dep("CVE-1", "pkg:npm/k7@1.0.0"), "", ""},
		{"a scope written as @, with and without a version", true, dep("CVE-1", "pkg:npm/@scope/k8"), dep("CVE-1", "pkg:npm/@scope/k8@1.0.0"), "", ""},
		{"a Go module's /v2", true, dep("CVE-1", "pkg:golang/k.test/k9/v2@v2.0.1"), dep("CVE-1", "pkg:golang/k.test/k9/v2@v2.3.0"), "", ""},
		{"a Go module's /v2 and its v1", false, dep("CVE-1", "pkg:golang/k.test/k10/v2@v2.0.1"), dep("CVE-1", "pkg:golang/k.test/k10@v1.0.0"), "", ""},
		{"no purl", false, dep("CVE-1", ""), dep("CVE-2", ""), "k11|", "k11|"},
		{"no purl, on two branches", true, dep("CVE-1", ""), dep("CVE-1", ""), "k12|", "k12|@release"},
		{"one secret on two branches", true, f("secret", "gitleaks", "github-pat", "t", "a.py"), f("secret", "gitleaks", "github-pat", "t", "a.py"), "k13|", "k13|@release"},
		{"two secrets of one rule", false, f("secret", "gitleaks", "github-pat", "t", "a.py"), f("secret", "gitleaks", "github-pat", "t", "b.py"), "k14|", "k14|"},
		{"a code rule in two files", true, f("sast", "bandit", "K15", "shell", "a.py"), f("sast", "bandit", "K15", "shell call", "b.py"), "", ""},
		{"two code rules", false, f("sast", "bandit", "K16", "t", "a.py"), f("sast", "bandit", "K16b", "t", "a.py"), "", ""},
		{"one rule id of two tools", false, f("sast", "bandit", "K17", "t", "a.py"), f("sast", "other", "K17", "t", "a.py"), "", ""},
		{"an infrastructure check in two files", true, f("iac", "trivy", "K18", "t", "Dockerfile"), f("iac", "trivy", "K18", "t", "b/Dockerfile"), "", ""},
		{"two infrastructure checks", false, f("iac", "trivy", "K19", "t", "Dockerfile"), f("iac", "trivy", "K19b", "t", "Dockerfile"), "", ""},
		{"one rule id of two kinds", false, f("iac", "opengrep", "K20", "t", "a.tf"), f("sast", "opengrep", "K20", "t", "a.tf"), "", ""},
		{"a package without a license in two repositories", true, lic("unknown", "pkg:npm/k21@1.0.0"), lic("unknown", "pkg:npm/k21@1.1.0"), "", ""},
		{"two packages without a license", false, lic("unknown", "pkg:npm/k22@1.0.0"), lic("unknown", "pkg:npm/k22b@1.0.0"), "", ""},
		{"package names that differ after 4,000 characters", true, dep("CVE-1", "pkg:npm/k33"+strings.Repeat("a", 4000)+"b@1.0.0"), dep("CVE-1", "pkg:npm/k33"+strings.Repeat("a", 4000)+"c@1.0.0"), "", ""},
		{"licenses that differ after 4,000 characters", true, lic("BUSL-1.1 "+strings.Repeat("a", 4000)+"b", "pkg:npm/k34@1.0.0"), lic("BUSL-1.1 "+strings.Repeat("a", 4000)+"c", "pkg:npm/k34@1.0.0"), "", ""},
		{"two licenses of one package", false, lic("SSPL-1.0", "pkg:npm/k23@1.0.0"), lic("BUSL-1.1", "pkg:npm/k23@2.0.0"), "", ""},
		{"a missing header on two pages", true, f("dast", "zap", "k24-1", "t", "/a"), f("dast", "zap", "k24-1", "t", "/b"), "", ""},
		{"two missing headers", false, f("dast", "zap", "k25-1", "t", "/a"), f("dast", "zap", "k25-2", "t", "/a"), "", ""},
		{"a cloud check in two accounts", true, cloud("k26", "1", "bucket"), cloud("k26", "2", "bucket"), "k26aws|", "k26aws|"},
		{"a check id of two providers", false, cloud("k27", "1", "bucket"), cloud("k27", "1", "bucket"), "k27aws|", "k27azure|"},
		{"two cluster checks", false, cloud("C-0013", "demo", "pod"), cloud("C-0057", "demo", "pod"), "k28kubernetes|", "k28kubernetes|"},
		{"an expired certificate in two images", true, f("crypto", "trivy", "berite.crypto.cert-expired", "k29", "/a"), f("crypto", "trivy", "berite.crypto.cert-expired", "k29", "/b"), "", ""},
		{"two expired certificates", false, f("crypto", "trivy", "berite.crypto.cert-expired", "k30", "/a"), f("crypto", "trivy", "berite.crypto.cert-expired", "k30b", "/a"), "", ""},
		{"two private keys with one title", false, f("crypto", "trivy", "berite.crypto.private-key", "k31", "/a"), f("crypto", "trivy", "berite.crypto.private-key", "k31", "/b"), "", ""},
		{"two encrypted private keys", false, f("crypto", "trivy", "berite.crypto.private-key-encrypted", "k32", "/a"), f("crypto", "trivy", "berite.crypto.private-key-encrypted", "k32", "/b"), "", ""},
	} {
		at := func(on, own string) (string, string) {
			if on == "" {
				on = fmt.Sprint(own, i, "|")
			}
			asset, suffix, _ := strings.Cut(on, "|")
			return prefix + asset, suffix
		}
		asset, suffix := at(c.onA, "a")
		a := put(asset, suffix, c.a)
		asset, suffix = at(c.onB, "b")
		b := put(asset, suffix, c.b)
		want := []int64{a}
		if c.same {
			want = append(want, b)
		}
		if got := idsOf(t, s, like(a)); a == b || !slices.Equal(got, want) {
			t.Errorf("%s: %d is like %v, want %v (and %d)", c.what, a, got, want, b)
		}
		if g := groupsOf(t, s, like(b)).Groups; len(g) != 1 || g[0].Places != len(want) || (g[0].ID == a) != c.same {
			t.Errorf("%s: problem of %d: %+v, want %d places", c.what, b, g, len(want))
		}
		places[a] = len(want)
		if !c.same {
			places[b] = 1
		}
	}
	for _, g := range groupsOf(t, s, "").Groups { // the whole list too: only there can two kinds meet
		if n, ok := places[g.ID]; ok && g.Places == n {
			delete(places, g.ID)
		}
	}
	if len(places) > 0 {
		t.Errorf("the whole list has other places for %v", places)
	}
}

func TestPackageName(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:deb/debian/openssl@3.0.11?arch=amd64": "openssl", "pkg:rpm/openssl@1": "openssl", "pkg:npm/%40scope/name@1.0.0": "@scope/name",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1": "org.apache.logging.log4j/log4j-core", "pkg:golang/x.test/a/v2@v2.0.1": "x.test/a/v2",
		"pkg:pypi/Django@3.0": "django", "odd": "odd",
		"pkg:npm/%00%E2%80%AEa%0ab%0a@1": "a b", "pkg:npm/%E2%80%AE@1": "pkg:npm/%E2%80%AE@1", // nothing visible: the purl
		"pkg:npm/" + strings.Repeat("a", 3500) + "@1": strings.Repeat("a", 299) + "…",
	} {
		if got := packageName(purl); got != want {
			t.Errorf("%s: %q, want %q", purl, got, want)
		}
	}
}

// groupsFixture is a bit of everything the filters look at; it returns the ids by name.
func groupsFixture(t *testing.T, prefix string, put func(asset, suffix string, u up) int64, set func(id int64, sql string)) map[string]int64 {
	t.Helper()
	no, yes, risk := new(false), new(true), func(kev bool, epss, risk float64) exploit { return exploit{kev: &kev, epss: &epss, risk: &risk} }
	ssl := func(vuln, sev string, e exploit, fix ...string) up {
		return up{kind: "dependency", scanner: "grype", ruleID: vuln, title: vuln, severity: sev, purl: "pkg:deb/debian/openssl@3", exploit: e, fixedIn: fix}
	}
	mod := func(vuln string, reach *bool) up {
		return up{kind: "dependency", scanner: "grype", ruleID: vuln, title: vuln, severity: "high", purl: "pkg:golang/x.test/m/v2@v2.0.0", reachable: reach, fixedIn: []string{"2.1.0"}}
	}
	code := func(file string) up {
		return up{kind: "sast", scanner: "bandit", ruleID: "B602", title: "shell", file: file, line: 7, severity: "low"}
	}
	s3 := func(account string) up {
		return up{kind: "cloud", scanner: "prowler", ruleID: "s3_public", title: "Bucket is public", severity: "critical", account: account, resource: "arn:b"}
	}
	img1, img2, repo, aws := prefix+"img:1", prefix+"img:2", prefix+"repo", prefix+"aws"
	ids := map[string]int64{
		"ssl1": put(img1, "", ssl("CVE-1", "high", risk(false, 0.1, 80), "3.1")), "ssl2": put(img2, "", ssl("CVE-1", "medium", risk(true, 0.9, 12), "3.1", "3.2")),
		"ssl3": put(img2, "", ssl("CVE-2", "low", exploit{})), "ssl4": put(img2, "", ssl("CVE-3", "critical", risk(false, 0.2, 5))),
		"mod1": put(repo, "", mod("CVE-4", yes)), "mod2": put(repo, "@release", mod("CVE-4", no)), "mod3": put(repo, "", mod("CVE-5", nil)),
		"code1": put(repo, "", code("a.py")), "code2": put(repo, "", code("b.py")), "code3": put(repo, "", code("c.py")),
		"copy1": put(repo, "#pr/5", code("a.py")), "copy2": put(repo, "#pr/5", code("b.py")), "pr3": put(repo, "#pr/5", code("c.py")), "pr4": put(repo, "#pr/5", code("d.py")),
		"key": put(repo, "", up{kind: "secret", scanner: "gitleaks", ruleID: "github-pat", title: "GitHub token", file: "s.py", severity: "high"}),
		"s31": put(aws, "", s3("1")), "s32": put(aws, "", s3("2")), "s33": put(aws, "", s3("3")),
	}
	set(ids["ssl4"], ignored("vex", "[via MCP] a statement can say this too"))
	set(ids["ssl3"], ignored("accepted_risk", "[via MCP] why"))
	set(ids["mod3"], "ignored_note = '[via MCP] restored (was ignored as accepted_risk)'")
	set(ids["code2"], ignored("false_positive", "a person"))
	set(ids["code3"], wasFixed)
	set(ids["s33"], ignored("ignore_file", "[via MCP] a pattern"))
	return ids
}

func pick(ids map[string]int64, names string) (out []int64) {
	for n := range strings.FieldsSeq(names) {
		if ids[n] == 0 {
			panic(n)
		}
		out = append(out, ids[n])
	}
	slices.Sort(out)
	return out
}

// TestGroupsAgreeWithFindings: under every filter, a problem has the places like= lists, the problems' places and the PR
// copies left out are the findings GET /v1/findings lists, and the severity cards add up to the problems.
func TestGroupsAgreeWithFindings(t *testing.T) {
	const prefix = "/groups-agree/"
	s, put, set := groupsDB(t, prefix)
	ids := groupsFixture(t, prefix, put, set)
	var scan int64
	if err := s.Pool.QueryRow(t.Context(), "SELECT last_seen_scan_id FROM finding WHERE id = $1", ids["key"]).Scan(&scan); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"", "kind=all", "kind=dependency", "kind=sast", "kind=cloud", "reachable=true", "reachable=false", "reachable=unknown",
		"kev=true", "sort=risk", "via=mcp", "via=vex", fmt.Sprint("scan=", scan), "asset=" + prefix + "repo", "asset=" + prefix + "repo%23pr/5",
		"asset=" + prefix + "aws&account=1", "account=2", "kind=sast&asset=" + prefix + "repo&reachable=unknown", "asset=nothing"} {
		for _, status := range []string{"", "&status=all", "&status=open", "&status=ignored", "&status=fixed"} {
			a := groupsOf(t, s, q+status)
			all, seen := idsOf(t, s, q+status), []int64{}
			for _, g := range a.Groups {
				places := idsOf(t, s, q+status+"&"+like(g.ID))
				seen = append(seen, places...)
				if len(places) != g.Places || !slices.Contains(places, g.Place.ID) || !slices.Equal(places, idsOf(t, s, q+status+"&"+like(g.Place.ID))) {
					t.Errorf("%s%s: problem %d (%s) has %d places, like= lists %v", q, status, g.ID, g.Title, g.Places, places)
				}
				if one := groupsOf(t, s, q+status+"&"+like(g.ID)); len(one.Groups) != 1 || one.Groups[0].Places != g.Places || one.Total.Places != g.Places {
					t.Errorf("%s%s: problem %d alone: %+v", q, status, g.ID, one)
				}
				for st, n := range map[string]int{"open": g.Open, "ignored": g.Ignored, "fixed": g.Fixed} {
					if got := len(idsOf(t, s, q+"&status="+st+"&"+like(g.ID))); got != n {
						t.Errorf("%s%s: problem %d says %d %s, like= lists %d", q, status, g.ID, n, st, got)
					}
				}
			}
			slices.Sort(seen)
			if c := a.Total; len(seen) != c.Places || c.Places+a.PRCopies != len(all) || len(slices.Compact(seen)) != c.Places || c.Groups != len(a.Groups) ||
				c.Critical+c.High+c.Medium+c.Low+c.Info != c.Groups {
				t.Errorf("%s%s: total %+v, %d copies, %d rows with places %v; GET /v1/findings lists %d", q, status, a.Total, a.PRCopies, len(a.Groups), seen, len(all))
			}
		}
	}
	// the new filters of GET /v1/findings, by id
	mine := func(got []int64) []int64 { // other tests' rows may share the DB
		return slices.DeleteFunc(got, func(id int64) bool { return !slices.Contains(slices.Collect(maps.Values(ids)), id) })
	}
	for q, want := range map[string]string{
		"asset=" + prefix + "repo":           "mod1 mod3 code1 code2 code3 key",
		"asset=" + prefix + "repo%23pr/5":    "copy1 copy2 pr3 pr4",
		"asset=" + prefix + "aws":            "s31 s32 s33",
		"asset=" + prefix + "aws&account=1":  "s31",
		"account=2":                          "s32",
		"asset=" + prefix + "repo&account=2": "",
		"asset=" + prefix + "rep":            "",
		"via=mcp":                            "ssl3 mod3",
		"via=mcp&status=ignored":             "ssl3",
		"via=vex":                            "ssl4",
		"like=999999999999":                  "",
		like(ids["ssl2"]):                    "ssl1 ssl2 ssl3 ssl4",
		like(ids["ssl2"]) + "&status=open":   "ssl1 ssl2",
		like(ids["ssl2"]) + "&limit=1":       "ssl4", // paging as ever: newest first
	} {
		if got := mine(idsOf1(t, s, q)); !slices.Equal(got, pick(ids, want)) {
			t.Errorf("%s: %v, want %s %v", q, got, want, pick(ids, want))
		}
	}
	for q, want := range map[string]string{
		"like=0": "like must be a positive integer", "like=x": "like must be a positive integer", "like=1.5": "like must be a positive integer",
		"via=me": "via must be mcp or vex", "asset=%00": "asset and account must be UTF-8 text without NUL", "account=%ff": "asset and account must be UTF-8 text without NUL",
		"asset=%c3&account=%a9": "asset and account must be UTF-8 text without NUL", "status=x": "status must be open, fixed, ignored or all",
		"reachable=x": "reachable must be true, false or unknown", "kev=1": "kev must be true", "sort=x": "sort must be risk",
		"scan=0": "scan must be a positive integer", "limit=0": "limit must be an integer 1-1000", "limit=1001": "limit must be an integer 1-1000",
	} {
		c1, b1 := req(s.Findings, "GET", "/v1/findings?"+q, "", nil)
		c2, b2 := req(s.Groups, "GET", "/v1/findings/groups?"+q, "", nil)
		if c1 != 400 || c2 != 400 || !strings.Contains(string(b1), `"`+want+`"`) || string(b1) != string(b2) {
			t.Errorf("%s: %d %s, groups %d %s, want 400 %q", q, c1, b1, c2, b2, want)
		}
	}
	if c, b := req(s.Groups, "GET", "/v1/findings/groups?severity=High", "", nil); c != 400 || !strings.Contains(string(b), "severity must be critical, high, medium, low or info") {
		t.Errorf("severity=High: %d %s", c, b)
	}
}

// idsOf1 is one page of GET /v1/findings, ascending.
func idsOf1(t *testing.T, s *Service, query string) (ids []int64) {
	t.Helper()
	var out struct{ Findings []struct{ ID int64 } }
	if err := json.Unmarshal(call(t, s.Findings, "/v1/findings?"+query).Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	for _, f := range out.Findings {
		ids = append(ids, f.ID)
	}
	slices.Sort(ids)
	return ids
}

// TestGroupsPRCopies: a PR/MR's copy of a finding its repository has open or ignored is no place; one the repository
// doesn't have, or has fixed, is. Asked for by asset, the PR/MR shows all of them.
func TestGroupsPRCopies(t *testing.T) {
	const prefix = "/groups-pr/"
	s, put, set := groupsDB(t, prefix)
	ids := groupsFixture(t, prefix, put, set)
	places := func(q string) []int64 { return idsOf(t, s, q+"&"+like(ids["code1"])) }
	for q, want := range map[string]string{
		"status=open": "code1 pr3 pr4", "status=all": "code1 code2 code3 pr3 pr4", "asset=" + prefix + "repo%23pr/5": "copy1 copy2 pr3 pr4",
	} {
		if got := places(q); !slices.Equal(got, pick(ids, want)) {
			t.Errorf("%s: %v, want %s", q, got, want)
		}
	}
	if got := idsOf(t, s, "status=open&"+like(ids["copy2"])); !slices.Equal(got, pick(ids, "code1 pr3 pr4")) { // a copy's id names the problem too
		t.Errorf("like a copy: %v", got)
	}
	a := groupsOf(t, s, "status=open&"+like(ids["code1"]))
	if g := a.Groups[0]; a.PRCopies != 2 || g.Places != 3 || g.Assets != 1 || g.Ignored != 1 || g.Fixed != 1 {
		t.Errorf("problem: %d copies, %+v", a.PRCopies, g)
	}
	if a := groupsOf(t, s, "status=open&asset="+prefix+"repo%23pr/5"); a.PRCopies != 0 || a.Total.Places != 4 {
		t.Errorf("the PR alone: %+v", a.Total)
	}
	set(ids["code1"], wasFixed) // the repository fixed it: the PR brings it back
	if got := places("status=open"); !slices.Equal(got, pick(ids, "copy1 pr3 pr4")) {
		t.Errorf("after the fix: %v", got)
	}
}

// TestGroupsRow: a row's numbers, title and place, the order, severity= and the asset list.
func TestGroupsRow(t *testing.T) {
	const prefix = "/groups-row/"
	s, put, set := groupsDB(t, prefix)
	ids := groupsFixture(t, prefix, put, set)
	set(ids["ssl2"], "first_seen = '2999-01-01T00:00:00Z'")
	row := func(name, q string) problemRow {
		t.Helper()
		a := groupsOf(t, s, q+"&"+like(ids[name]))
		if len(a.Groups) != 1 {
			t.Fatalf("%s %s: %+v", name, q, a)
		}
		return a.Groups[0]
	}
	g := row("ssl2", "status=open")
	if g.ID != ids["ssl1"] || g.Kind != "dependency" || g.Title != "openssl" || g.Severity != "high" || g.Places != 2 || g.Assets != 2 || g.Rules != 1 || g.Fixable != 1 ||
		g.Open != 2 || g.Ignored != 2 || g.Fixed != 0 || !g.Newest.Equal(time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC)) || !*g.KEV || *g.EPSS != 0.9 || *g.Risk != 80 ||
		len(g.FixedIn) != 0 || g.Place.ID != ids["ssl1"] || g.Place.Asset != prefix+"img:1" || *g.Place.PURL != "pkg:deb/debian/openssl@3" || g.Place.RuleID != "CVE-1" {
		t.Errorf("openssl, open: %+v", g)
	}
	// a fixed or ignored place names no severity, place or number of the open list
	if g = row("ssl2", "status=ignored"); g.ID != ids["ssl1"] || g.Place.ID != min(ids["ssl3"], ids["ssl4"]) || g.Severity != "critical" || *g.KEV || g.Rules != 2 || g.Fixable != 0 || g.Open != 2 {
		t.Errorf("openssl, ignored: %+v", g)
	}
	if g = row("mod1", ""); g.Title != "x.test/m/v2" || g.Reachable != 1 || g.NotReachable != 1 || g.Places != 3 || g.Assets != 2 || g.Rules != 2 || g.Fixable != 2 ||
		!slices.Equal(g.FixedIn, []string{"2.1.0"}) || g.KEV != nil || g.EPSS != nil || g.Risk != nil {
		t.Errorf("module: %+v", g)
	}
	if g = row("s31", ""); g.Title != "Bucket is public" || g.Places != 3 || g.Assets != 3 || *g.Place.Account != "1" || *g.Place.Resource != "arn:b" { // one name, three accounts
		t.Errorf("cloud: %+v", g)
	}
	if g = row("code1", "status=open"); g.Title != "shell" || g.Place.File != "a.py" || *g.Place.Line != 7 || g.Rules != 1 {
		t.Errorf("code: %+v", g)
	}
	// the order, among this test's rows
	order := func(q string) (names []string) {
		for _, g := range groupsOf(t, s, q).Groups {
			for _, n := range []string{"ssl1", "mod1", "code1", "key", "s31"} {
				if g.ID == ids[n] {
					names = append(names, n)
				}
			}
		}
		return names
	}
	set(ids["key"], "first_seen = '2026-06-01T00:00:00Z'")
	set(ids["mod1"], "kev = false, first_seen = '2026-05-01T00:00:00Z'")
	set(ids["mod2"], "first_seen = '2026-05-01T00:00:00Z'")
	set(ids["mod3"], "first_seen = '2026-05-01T00:00:00Z'")
	for q, want := range map[string]string{
		"status=open":               "[s31 ssl1 key mod1 code1]", // severity, known exploited, newest place
		"status=open&sort=risk":     "[ssl1 s31 key mod1 code1]", // the highest risk, not rated last
		"status=open&severity=high": "[ssl1 key mod1]", "status=open&severity=medium": "[]", "status=open&severity=info": "[]",
	} {
		if got := fmt.Sprint(order(q)); got != want {
			t.Errorf("%s: %s, want %s", q, got, want)
		}
	}
	all, high := groupsOf(t, s, "status=open"), groupsOf(t, s, "status=open&severity=high")
	if high.Total != all.Total || len(high.Groups) != all.Total.High {
		t.Errorf("severity=high: %d rows, total %+v; without it %+v", len(high.Groups), high.Total, all.Total)
	}
	var two groupsAnswer
	json.Unmarshal(call(t, s.Groups, "/v1/findings/groups?status=open&limit=2").Body.Bytes(), &two)
	if len(two.Groups) != 2 || two.Total != all.Total || two.Groups[0].ID != all.Groups[0].ID || two.Groups[1].ID != all.Groups[1].ID {
		t.Errorf("limit=2: %+v", two)
	}
	// the asset list follows the status only, keeps accounts apart and always counts what an agent ignored
	assets := map[string]string{}
	for _, a := range groupsOf(t, s, "status=open&kind=license&asset=x").Assets {
		if strings.HasPrefix(a.Asset, prefix) {
			assets[strings.TrimPrefix(a.Asset, prefix)+" "+deref(a.Account)] = fmt.Sprint(a.Places, a.MCPIgnored)
		}
	}
	if want := map[string]string{"img:1 ": "1 0", "img:2 ": "1 1", "repo ": "4 0", "repo@release ": "1 0", "repo#pr/5 ": "4 0", "aws 1": "1 0", "aws 2": "1 0", "aws 3": "0 0"}; !maps.Equal(assets, want) {
		t.Errorf("assets %v, want %v", assets, want)
	}
	if none := groupsOf(t, s, "asset=nothing"); none.Groups == nil || len(none.Groups) != 0 || none.Total.Groups != 0 || none.Total.Places != 0 {
		t.Errorf("no match: %+v", none)
	}
}

// TestGroupsNoKey: without BERITE_FINGERPRINT_KEY a secret's stored key can be guessed: no answer and no log line of the
// new calls holds it.
func TestGroupsNoKey(t *testing.T) {
	const prefix = "/groups-key/"
	s, put, set := groupsDB(t, prefix)
	ids := groupsFixture(t, prefix, put, set)
	var stored string
	if err := s.Pool.QueryRow(t.Context(), "SELECT key FROM finding WHERE id = $1", ids["key"]).Scan(&stored); err != nil || len(stored) != 64 {
		t.Fatalf("key %q: %v", stored, err)
	}
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(old)
	closed, err := pgxpool.NewWithConfig(t.Context(), s.Pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	body := fmt.Sprintf(`{"ids":[%d],"status":"ignored","reason":"false_positive"}`, ids["key"])
	for _, pool := range []*pgxpool.Pool{s.Pool, closed} { // closed: the database call fails and is logged
		s.Pool = pool
		for _, q := range []string{"/v1/findings/groups?limit=1000", "/v1/findings/groups?" + like(ids["key"]), "/v1/findings?" + like(ids["key"])} {
			w, h := httptest.NewRecorder(), s.Groups
			if strings.HasPrefix(q, "/v1/findings?") {
				h = s.Findings
			}
			h(w, httptest.NewRequest("GET", q, nil))
			if strings.Contains(w.Body.String(), stored) || w.Code != map[bool]int{true: 200, false: 500}[pool != closed] {
				t.Errorf("%s: %d %s", q, w.Code, w.Body)
			}
		}
		w, r := httptest.NewRecorder(), httptest.NewRequest("PATCH", "/v1/findings", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		s.TriageMany(w, r)
		if strings.Contains(w.Body.String(), stored) {
			t.Errorf("PATCH: %s", w.Body)
		}
	}
	if n := strings.Count(log.String(), "level=ERROR"); n != 4 || strings.Contains(log.String(), stored) {
		t.Errorf("%d error lines, want 4 and no key:\n%s", n, &log)
	}
}

// TestGroupsSlots: lists that hang leave the api connections for its other calls, end before the server's write timeout,
// and give their connection back.
func TestGroupsSlots(t *testing.T) {
	const prefix = "/groups-slots/"
	s, put, _ := groupsDB(t, prefix)
	put(prefix+"a", "", up{kind: "sast", scanner: "bandit", ruleID: "B1", title: "t"})
	owner, ctx := vexDB(t, prefix)
	cfg := s.Pool.Config()
	if cfg.MaxConns = 4; groupsTimeout >= 30*time.Second { // compose.yaml's pool, main.go's WriteTimeout
		t.Errorf("groupsTimeout %v", groupsTimeout)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	s.Pool = pool
	defer func(d time.Duration) { groupsTimeout = d }(groupsTimeout)
	groupsTimeout = 3 * time.Second
	tx, err := owner.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "LOCK TABLE finding IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var wg sync.WaitGroup
	codes := make([]string, 8)
	for i := range codes {
		wg.Go(func() {
			c, b := req(s.Groups, "GET", "/v1/findings/groups", "", nil)
			codes[i] = fmt.Sprint(c, " ", strings.TrimSpace(string(b)))
		})
	}
	for pool.Stat().AcquiredConns() < 1 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond) // the other seven would have their connections by now
	dropped, drop := context.WithCancel(ctx)
	drop()
	w := httptest.NewRecorder()
	if s.Groups(w, httptest.NewRequestWithContext(dropped, "GET", "/v1/findings/groups", nil)); w.Body.Len() > 0 {
		t.Errorf("a request the page dropped is answered as an error: %s", w.Body)
	}
	c, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := pool.Ping(c); err != nil {
		t.Errorf("another call while 8 lists hang: %v (%d connections taken)", err, pool.Stat().AcquiredConns())
	}
	wg.Wait()
	if d := time.Since(start); d > groupsTimeout+5*time.Second {
		t.Errorf("the lists took %v to give up", d)
	}
	for _, got := range codes {
		if got != `503 {"error":"the list took too long: filter by asset or kind"}` {
			t.Errorf("a list that hangs: %s", got)
		}
	}
	tx.Rollback(ctx)
	if c, b := req(s.Groups, "GET", "/v1/findings/groups", "", nil); c != 200 {
		t.Errorf("afterwards: %d %s", c, b)
	}
}

// TestTriageMany: PATCH /v1/findings changes only open findings (ignore) and those a person or an agent ignored
// (restore), says how many, and never a place that turns up later.
func TestTriageMany(t *testing.T) {
	const prefix = "/groups-triage/"
	s, put, set := groupsDB(t, prefix)
	code := func(file string) up {
		return up{kind: "sast", scanner: "bandit", ruleID: "B602", title: "shell", file: file}
	}
	ids := map[string]int64{}
	for _, n := range []string{"a", "b", "person", "agent", "vex", "file", "fixed", "fixedthen", "trace"} {
		ids[n] = put(prefix+"repo", "", code(n))
	}
	set(ids["person"], ignored("accepted_risk", "until Q1"))
	set(ids["agent"], ignored("false_positive", "[via MCP] fixture"))
	set(ids["vex"], ignored("vex", "not affected"))
	set(ids["file"], ignored("ignore_file", "a/ (line 1)"))
	set(ids["fixed"], wasFixed)
	set(ids["fixedthen"], "fixed_at = now(), "+ignored("false_positive", "after the fix"))
	set(ids["trace"], "ignored_note = '[via MCP] restored (was ignored as vex)'")
	state := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for n, id := range ids {
			var st string
			if err := s.Pool.QueryRow(t.Context(), `SELECT concat_ws('|', status, ignored_reason, ignored_note, CASE WHEN ignored_at > '2026-01-03' THEN 'now' ELSE ignored_at::date::text END)
				FROM finding WHERE id = $1`, id).Scan(&st); err != nil {
				t.Fatal(err)
			}
			out[n] = st
		}
		return out
	}
	patch := func(body string) string {
		c, b := req(s.TriageMany, "PATCH", "/v1/findings", body, nil)
		return fmt.Sprint(c, " ", strings.TrimSpace(string(b)))
	}
	list := func(extra ...int64) string {
		b, _ := json.Marshal(append(pick(ids, "a b person agent vex file fixed fixedthen"), extra...))
		return string(b)
	}
	want := state()
	check := func(what string) {
		t.Helper()
		if got := state(); !maps.Equal(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", what, got, want)
		}
	}

	// every refusal says why and changes nothing
	id := strconv.FormatInt(ids["a"], 10)
	const badIDs = `400 {"error":"ids must be a list of 1 to 1000 positive integers"}`
	for body, answer := range map[string]string{
		`{"ids":[],"status":"ignored","reason":"false_positive"}`:                                                        badIDs,
		`{"status":"ignored","reason":"false_positive"}`:                                                                 badIDs,
		`{"ids":null,"status":"ignored","reason":"false_positive"}`:                                                      badIDs,
		`{"ids":[` + id + strings.Repeat(","+id, 1000) + `],"status":"ignored","reason":"false_positive"}`:               badIDs,
		`{"ids":[` + id + `,0],"status":"ignored","reason":"false_positive"}`:                                            badIDs,
		`{"ids":[` + id + `,-1],"status":"ignored","reason":"false_positive"}`:                                           badIDs,
		`{"ids":[` + id + `,1.5],"status":"ignored","reason":"false_positive"}`:                                          badIDs,
		`{"ids":[` + id + `,"7"],"status":"ignored","reason":"false_positive"}`:                                          badIDs,
		`{"ids":[` + id + `,null],"status":"ignored","reason":"false_positive"}`:                                         badIDs,
		`{"ids":[` + id + `,99999999999999999999],"status":"ignored","reason":"false_positive"}`:                         badIDs,
		`{"ids":` + id + `,"status":"ignored","reason":"false_positive"}`:                                                badIDs,
		`{"ids":[` + id + `],"status":"fixed"}`:                                                                          `400 {"error":"status must be ignored or open"}`,
		`{"ids":[` + id + `]}`:                                                                                           `400 {"error":"status must be ignored or open"}`,
		`{"ids":[` + id + `],"status":"ignored"}`:                                                                        `400 {"error":"reason must be false_positive or accepted_risk"}`,
		`{"ids":[` + id + `],"status":"ignored","reason":"vex"}`:                                                         `400 {"error":"reason must be false_positive or accepted_risk"}`,
		`{"ids":[` + id + `],"status":"open","reason":"false_positive"}`:                                                 `400 {"error":"reason and note apply only when ignoring"}`,
		`{"ids":[` + id + `],"status":"ignored","reason":"false_positive","note":"a\u0000b"}`:                            `400 {"error":"note must not contain NUL"}`,
		`{"ids":[` + id + `],"status":"ignored","reason":"false_positive","note":"` + strings.Repeat("é", 501) + `"}`:    `400 {"error":"note must be at most 500 characters"}`,
		`{"ids":[` + id + `],"status":"ignored","reason":"false_positive","note":"` + strings.Repeat("x", 64<<10) + `"}`: `400 {"error":"the body must be at most 64 KiB"}`,
		`{"ids":[` + id + `],"status":"ignored","reason":"false_positive"} {}`:                                           `400 {"error":"invalid JSON body"}`,
		`{"ids":[` + id + `],"status":1}`:                                                                                `400 {"error":"invalid JSON body"}`,
		`{"ids":[` + id:                                                                                                  `400 {"error":"invalid JSON body"}`,
	} {
		if got := patch(body); got != answer {
			t.Errorf("%.90s: %s, want %s", body, got, answer)
		}
	}
	if c, b := req(s.TriageMany, "PATCH", "/v1/findings", `{"ids":[`+id+`],"status":"ignored","reason":"false_positive"}`, map[string]string{"Content-Type": "text/plain"}); c != 415 {
		t.Errorf("text/plain: %d %s", c, b)
	}
	check("after the refusals")

	// all or nothing: a scan's save holds b
	owner, ctx := vexDB(t, prefix+"none")
	save, err := owner.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer save.Rollback(ctx)
	if _, err := save.Exec(ctx, "UPDATE finding SET last_seen = now() WHERE id = $1", ids["b"]); err != nil {
		t.Fatal(err)
	}
	defer time.AfterFunc(3*time.Second, func() { save.Rollback(ctx) }).Stop() // ends a PATCH that would wait for it
	if got := patch(`{"ids":` + list() + `,"status":"ignored","reason":"false_positive"}`); got != `409 {"error":"a scan is saving some of these findings and nothing was changed: try again"}` {
		t.Errorf("a PATCH in the way of a scan: %s", got)
	}
	if err := save.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	check("after a PATCH that was given up")

	// ignore: only the two open ones, though a is given twice and one id is unknown
	if got := patch(`{"ids":` + list(ids["a"], 999999999999) + `,"status":"ignored","reason":"false_positive","note":"tests only"}`); got != `200 {"changed":2}` {
		t.Errorf("ignore: %s", got)
	}
	want["a"], want["b"] = "ignored|false_positive|tests only|now", "ignored|false_positive|tests only|now"
	check("after ignoring")
	if got := patch(`{"ids":` + list() + `,"status":"ignored","reason":"accepted_risk"}`); got != `200 {"changed":0}` {
		t.Errorf("ignore again: %s", got)
	}
	check("after ignoring again")

	// a scan sees the ignored ones again and finds a new place: that one is open, and the problem is back beside them
	set(ids["trace"], wasFixed+", ignored_note = NULL")
	if a := groupsOf(t, s, "status=open&"+like(ids["a"])); len(a.Groups) != 0 {
		t.Errorf("all ignored or fixed, still listed: %+v", a.Groups)
	}
	put(prefix+"repo", "", code("a"))
	later := put(prefix+"repo2", "", code("a"))
	if a := groupsOf(t, s, "status=open&"+like(ids["a"])); len(a.Groups) != 1 || a.Groups[0].Places != 1 || a.Groups[0].Place.ID != later || a.Groups[0].Ignored != 7 || a.Groups[0].Fixed != 2 {
		t.Errorf("a new place: %+v", a.Groups)
	}
	set(ids["trace"], "status = 'open', fixed_at = NULL, ignored_note = '[via MCP] restored (was ignored as vex)'")
	check("after the next scan")

	// restore: what a person or an agent ignored; .beriteignore's, VEX's and the trace on an open finding stay
	if got := patch(`{"ids":` + list(ids["trace"]) + `,"status":"open"}`); got != `200 {"changed":5}` {
		t.Errorf("restore: %s", got)
	}
	want["a"], want["b"], want["person"], want["agent"], want["fixedthen"] = "open", "open", "open", "open", "fixed"
	check("after restoring")

	// 1,000 of the longest ids, one a line, with the longest note, fit
	long := strings.Repeat("9223372036854775807,\n        ", 999) + "9223372036854775807"
	if got := patch(`{"ids":[` + long + `],"status":"ignored","reason":"false_positive","note":"` + strings.Repeat(`\ud83d\ude00`, 500) + `"}`); got != `200 {"changed":0}` {
		t.Errorf("1000 ids: %s", got)
	}
	check("after 1000 unknown ids")
}

// TestTriageManyAgainstScans: PATCH /v1/findings never waits for a scan while it holds rows itself. So a save never ends
// up in a deadlock with it, which the save could lose, and it leaves the api its connections.
func TestTriageManyAgainstScans(t *testing.T) {
	const prefix = "/groups-scans/"
	s, put, _ := groupsDB(t, prefix)
	owner, ctx := vexDB(t, prefix)
	cfg := s.Pool.Config()
	cfg.MaxConns = 4 // compose.yaml's
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	s.Pool = pool
	var ids []int64
	for _, f := range []string{"a", "b", "c", "d"} {
		ids = append(ids, put(prefix+"repo", "", up{kind: "sast", scanner: "bandit", ruleID: "B602", title: "shell", file: f}))
	}
	seen := func(tx pgx.Tx, i int) error {
		_, err := tx.Exec(ctx, "UPDATE finding SET last_seen = now() WHERE id = $1", ids[i])
		return err
	}
	hold := func(i int) pgx.Tx { // a scan that is saving this finding
		t.Helper()
		tx, err := owner.Pool.Begin(ctx)
		if err == nil {
			err = seen(tx, i)
		}
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	list, _ := json.Marshal(ids)
	var wg sync.WaitGroup
	patch := func() {
		wg.Go(func() {
			if c, b := req(s.TriageMany, "PATCH", "/v1/findings", `{"ids":`+string(list)+`,"status":"ignored","reason":"false_positive"}`, nil); c != 409 {
				t.Errorf("PATCH: %d %s", c, b)
			}
		})
	}

	// the save has d and wants a; the PATCH gets to d late, after two other scans that end one after the other
	save, second, third := hold(3), hold(1), hold(2)
	defer save.Rollback(ctx)
	patch()
	time.Sleep(100 * time.Millisecond)
	time.AfterFunc(300*time.Millisecond, func() { second.Rollback(ctx) })
	time.AfterFunc(700*time.Millisecond, func() { third.Rollback(ctx) })
	if err := seen(save, 0); err != nil {
		t.Errorf("the save lost: %v", err)
	}
	wg.Wait()
	save.Rollback(ctx)

	// as many PATCHes as the api has connections, all in the way of one save
	save = hold(1)
	for range cfg.MaxConns {
		patch()
	}
	time.Sleep(100 * time.Millisecond)
	c, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if err := pool.Ping(c); err != nil {
		t.Errorf("another call meanwhile: %v", err)
	}
	time.AfterFunc(time.Second, func() { save.Rollback(ctx) }) // also ends a PATCH that would wait for it
	wg.Wait()
	var open int
	if err := owner.Pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE id = ANY($1) AND status = 'open'", ids).Scan(&open); err != nil || open != 4 {
		t.Errorf("%d of 4 still open: %v", open, err)
	}
}

// TestGroupsLongNames: texts are cut, and the answer is written row by row.
func TestGroupsLongNames(t *testing.T) {
	const prefix = "/groups-long/"
	s, put, _ := groupsDB(t, prefix)
	long, cut := strings.Repeat("é", 600), strings.Repeat("é", 500)
	id := put(prefix+"repo", "", up{kind: "iac", scanner: "trivy", ruleID: long, title: long, file: long, purl: long, license: long, url: long, method: long, resource: long})
	g := groupsOf(t, s, like(id)).Groups[0]
	for name, got := range map[string]string{"file": g.Place.File, "purl": deref(g.Place.PURL), "license": deref(g.Place.License),
		"url": deref(g.Place.URL), "method": deref(g.Place.Method), "resource": deref(g.Place.Resource)} {
		if got != cut {
			t.Errorf("%s has %d bytes, want 500 characters", name, len(got))
		}
	}
	if g.Title != cut[:600] {
		t.Errorf("title has %d bytes, want 300 characters", len(g.Title))
	}
	id = put(prefix+"repo", "", up{kind: "dependency", scanner: "grype", ruleID: "CVE-1", title: "t", purl: "pkg:npm/%00%E2%80%AE%0a" + strings.Repeat("a", 3500) + "@1"})
	if g := groupsOf(t, s, like(id)).Groups[0]; g.Title != strings.Repeat("a", 299)+"…" {
		t.Errorf("a package's title: %q", g.Title)
	}
	for i := range 4 { // the answer must not be built in one piece
		put(prefix+"html", "", up{kind: "iac", scanner: "trivy", ruleID: strconv.Itoa(i), title: "t", file: strings.Repeat("<", 600), resource: strings.Repeat("<", 600)})
	}
	w := &biggest{ResponseRecorder: httptest.NewRecorder()}
	s.Groups(w, httptest.NewRequest("GET", "/v1/findings/groups?asset="+prefix+"html", nil))
	if row := 2 * 500 * len(`\u003c`); w.Body.Len() < 4*row || w.write > 2*row {
		t.Errorf("an answer of %d bytes with one write of %d, want one a row", w.Body.Len(), w.write)
	}
}

// biggest records the size of the biggest write.
type biggest struct {
	*httptest.ResponseRecorder
	write int
}

func (w *biggest) Write(b []byte) (int, error) {
	w.write = max(w.write, len(b))
	return w.ResponseRecorder.Write(b)
}

// sqlLog is a pgx tracer that keeps the statements it sees.
type sqlLog []pgx.TraceQueryStartData

func (l *sqlLog) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	*l = append(*l, d)
	return ctx
}
func (l *sqlLog) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// TestGroupsMemory: what the lists may take of the database's 256 MB. The default sort memory, no hash of the whole table
// to find the PR/MR copies, and no statement kept for each mix of filters; the ordinary list's one stays, it is faster.
func TestGroupsMemory(t *testing.T) {
	const prefix = "/groups-memory/"
	s, put, set := groupsDB(t, prefix)
	ids, ctx := groupsFixture(t, prefix, put, set), t.Context()
	cfg, seen := s.Pool.Config(), sqlLog{}
	cfg.MaxConns, cfg.ConnConfig.Tracer = 1, &seen
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s.Pool = pool
	for _, q := range []string{"status=open", "status=ignored", "status=open&asset=x", "account=1", "via=mcp", "via=vex&kind=sast", like(ids["code1"])} {
		groupsOf(t, s, q)
		idsOf1(t, s, q)
	}
	kept, err := pool.Query(ctx, "SELECT statement FROM pg_prepared_statements WHERE strpos(statement, 'finding f') > 0", pgx.QueryExecModeExec)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := pgx.CollectRows(kept, pgx.RowTo[string]); err != nil || len(got) != 1 || strings.Contains(got[0], "WITH p AS") {
		t.Errorf("%d statements stay prepared, want the ordinary list's (%v):\n%s", len(got), err, strings.Join(got, "\n\n"))
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for _, scan := range []string{"indexscan", "indexonlyscan", "bitmapscan"} { // so that a hash is the cheapest way wherever there can be one
		if _, err := tx.Exec(ctx, "SET LOCAL enable_"+scan+" = off"); err != nil {
			t.Fatal(err)
		}
	}
	plans := 0
	for _, q := range slices.Clone(seen) {
		if strings.Contains(q.SQL, "work_mem") {
			t.Errorf("sort memory is set: %s", q.SQL)
		}
		if !strings.HasPrefix(q.SQL, "WITH p AS") {
			continue
		}
		plans++
		rows, err := tx.Query(ctx, "EXPLAIN "+q.SQL, q.Args...)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if plan := strings.Join(lines, "\n"); err != nil || strings.Contains(plan, "hashed SubPlan") {
			t.Errorf("a hash of the table (%v):\n%s", err, plan)
		}
	}
	if plans != 7 {
		t.Errorf("%d plans, want 7", plans)
	}
}

// stuck is a reader that takes nothing of its answer until read is closed.
type stuck struct {
	*httptest.ResponseRecorder
	writing, read chan struct{}
}

func (w stuck) Write(b []byte) (int, error) {
	select {
	case w.writing <- struct{}{}:
	case <-w.read:
	}
	<-w.read
	return len(b), nil
}

// TestGroupsSlowReader: somebody who doesn't read the list keeps nobody else from theirs.
func TestGroupsSlowReader(t *testing.T) {
	const prefix = "/groups-reader/"
	s, put, _ := groupsDB(t, prefix)
	put(prefix+"a", "", up{kind: "sast", scanner: "bandit", ruleID: "B1", title: "t"})
	defer func(d time.Duration) { groupsTimeout = d }(groupsTimeout)
	groupsTimeout = 3 * time.Second
	w := stuck{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	var wg sync.WaitGroup
	wg.Go(func() { s.Groups(w, httptest.NewRequest("GET", "/v1/findings/groups", nil)) })
	<-w.writing
	if c, b := req(s.Groups, "GET", "/v1/findings/groups", "", nil); c != 200 {
		t.Errorf("another reader: %d %s", c, b)
	}
	close(w.read)
	wg.Wait()
}

type countsAnswer struct {
	Open  int
	Kinds map[string]int
}

// TestCounts: GET /v1/findings/counts has the numbers GET /v1/findings/groups gives for all kinds and for each one.
func TestCounts(t *testing.T) {
	const prefix = "/groups-counts/"
	s, put, set := groupsDB(t, prefix)
	counts := func() (a countsAnswer) {
		t.Helper()
		if err := json.Unmarshal(call(t, s.Counts, "/v1/findings/counts").Body.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
		if want := groupsOf(t, s, "status=open").Total.Groups; a.Open != want {
			t.Errorf("open: %d, the groups list has %d", a.Open, want)
		}
		for _, kind := range Kinds {
			want := groupsOf(t, s, "status=open&kind="+kind).Total.Groups
			if got, listed := a.Kinds[kind]; got != want || listed != (want > 0) {
				t.Errorf("%s: %d (listed: %t), the groups list has %d", kind, got, listed, want)
			}
		}
		return a
	}
	before := counts() // other tests' rows may share the DB
	added := func(what string, want map[string]int) {
		t.Helper()
		got, sum := counts(), 0
		for _, kind := range Kinds {
			sum += want[kind]
			if n := got.Kinds[kind] - before.Kinds[kind]; n != want[kind] {
				t.Errorf("%s: %d more %s problems, want %d", what, n, kind, want[kind])
			}
		}
		if n := got.Open - before.Open; n != sum {
			t.Errorf("%s: %d more problems, want %d", what, n, sum)
		}
	}
	find := func(kind, rule, file string) up {
		return up{kind: kind, scanner: "x", ruleID: rule, title: "t", file: file}
	}
	repo, repo2 := prefix+"repo", prefix+"repo2"

	groupsFixture(t, prefix, put, set) // dependency 2; sast, secret and cloud 1 each
	put(repo, "", find("iac", "K1", "a.tf"))
	put(repo2, "", find("iac", "K1", "b.tf")) // the same problem in another repository
	put(repo, "", find("sast", "K1", "a.tf")) // a rule of that name of another kind
	set(put(repo, "", find("iac", "K2", "a.tf")), ignored("accepted_risk", ""))
	put(repo, "#pr/5", find("iac", "K2", "a.tf")) // only a copy of an ignored one is open: no problem
	set(put(repo, "", find("iac", "K3", "a.tf")), wasFixed)
	put(repo, "#pr/5", find("iac", "K3", "a.tf")) // the pull request brings it back
	put(repo, "#pr/5", find("iac", "K4", "a.tf")) // only the pull request has it
	put(repo, "", find("crypto", "berite.crypto.private-key", "/a"))
	put(repo, "", find("crypto", "berite.crypto.private-key", "/b")) // each key is a problem
	license := put(repo, "", up{kind: "license", scanner: "grant", ruleID: "denied", title: "t", purl: "pkg:npm/a@1", license: "SSPL-1.0"})
	dast := put(prefix+"site", "", find("dast", "1", "/a"))
	want := map[string]int{"dependency": 2, "sast": 2, "secret": 1, "cloud": 1, "iac": 3, "crypto": 2, "license": 1, "dast": 1}
	added("all kinds", want)

	set(license, ignored("false_positive", "")) // a kind with nothing open is left out
	set(dast, wasFixed)
	delete(want, "license")
	delete(want, "dast")
	added("two kinds closed", want)
}

// TestCountsSlots: the counts and the groups list never wait for each other, one count runs at a time, and one that
// takes too long is a 503.
func TestCountsSlots(t *testing.T) {
	const prefix = "/groups-counts-slots/"
	s, _, _ := groupsDB(t, prefix)
	owner, ctx := vexDB(t, prefix)
	if countsTimeout >= 30*time.Second { // main.go's WriteTimeout
		t.Errorf("countsTimeout %v", countsTimeout)
	}
	defer func(g, c time.Duration) { groupsTimeout, countsTimeout = g, c }(groupsTimeout, countsTimeout)
	groupsTimeout, countsTimeout = time.Second, time.Second
	answer := func(what string, h http.HandlerFunc, want int) {
		t.Helper()
		c, b := req(h, "GET", "/v1/findings/x", "", nil)
		if c != want || c == 503 && strings.TrimSpace(string(b)) != `{"error":"counting took too long"}` {
			t.Errorf("%s: %d %s, want %d", what, c, b, want)
		}
	}
	groupsSlot <- struct{}{}
	answer("counts while a list runs", s.Counts, 200)
	<-groupsSlot
	countsSlot <- struct{}{}
	answer("a list while a count runs", s.Groups, 200)
	answer("a second count", s.Counts, 503)
	<-countsSlot
	tx, err := owner.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "LOCK TABLE finding IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	answer("a count that hangs", s.Counts, 503)
	tx.Rollback(ctx)
	answer("afterwards", s.Counts, 200)
}
