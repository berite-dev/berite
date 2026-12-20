package scan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// TestTaigaSettings: the api and the worker refuse to start on a BERITE_TAIGA_* value Taiga or git-api-proxy can't
// use safely, each message naming the setting; good values parse.
func TestTaigaSettings(t *testing.T) {
	urlErr := "BERITE_TAIGA_URL: want https://<host>[:port] (no path, no credentials)"
	needURL := "BERITE_TAIGA_TOKEN and BERITE_TAIGA_CA_FILE need BERITE_TAIGA_URL: set it, or leave all three empty"
	for _, c := range []struct{ url, token, ca, want string }{
		{"http://taiga.example.org", "", "", urlErr},
		{"http://taiga.example.org:9000", "t", "", urlErr},
		{"https://example.org/taiga", "", "", urlErr}, // TAIGA_SUBPATH
		{"https://bot:pw@taiga.example.org", "", "", urlErr},
		{"https://taiga.example.org?x=1", "", "", urlErr},
		{"https://taiga.example.org:0", "", "", urlErr},
		{"taiga.example.org", "", "", urlErr},
		{"", "x:y:z", "", needURL},
		{"", "", "/etc/ca.pem", needURL},
	} {
		_, err := NewTaiga(envOf("BERITE_TAIGA_URL", c.url, "BERITE_TAIGA_TOKEN", c.token, "BERITE_TAIGA_CA_FILE", c.ca))
		if err == nil || err.Error() != c.want {
			t.Errorf("%q %q %q: %v, want %q", c.url, c.token, c.ca, err, c.want)
		}
	}
	for raw, want := range map[string]Taiga{"": {}, "https://Taiga.example.org/": {URL: "https://taiga.example.org", Host: "taiga.example.org"},
		"https://taiga.example.org:8443": {URL: "https://taiga.example.org:8443", Host: "taiga.example.org:8443"}} {
		if tg, err := NewTaiga(envOf("BERITE_TAIGA_URL", raw)); err != nil || tg != want {
			t.Errorf("%q: %+v %v, want %+v", raw, tg, err, want)
		}
	}
	caPEM, _ := testCA(t, "taiga.example.org")
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	cloud := "BERITE_TAIGA_CA_FILE: BERITE_TAIGA_URL is Taiga's cloud, which never needs a private CA"
	for _, c := range []struct{ url, ca, want string }{
		{"https://tree.taiga.io", ca, cloud},
		{"https://Taiga.io:443", ca, cloud},
		{"https://taiga.example.org", "ca.pem", "BERITE_TAIGA_CA_FILE: want the absolute path of a PEM CA file the worker can read"},
	} {
		env := envOf("BERITE_TAIGA_URL", c.url, "BERITE_TAIGA_CA_FILE", c.ca)
		tg, err := NewTaiga(env)
		if err == nil {
			err = TaigaCA(env, &tg)
		}
		if err == nil || err.Error() != c.want {
			t.Errorf("%s %s: %v, want %q", c.url, c.ca, err, c.want)
		}
	}
	env := envOf("BERITE_TAIGA_URL", "https://taiga.example.org:8443", "BERITE_TAIGA_CA_FILE", ca)
	tg, err := NewTaiga(env)
	if err == nil {
		err = TaigaCA(env, &tg)
	}
	if err != nil || tg.CA != ca || tg.client == nil {
		t.Errorf("good CA: %v, CA %q, client %v", err, tg.CA, tg.client != nil)
	}
}

// TestTgSubject: one line, the marker first, '<' '>' turned into '‹' '›' (taiga-front renders the subject as HTML)
// and brackets into parentheses (no fake marker), at most 255 runes.
func TestTgSubject(t *testing.T) {
	for title, want := range map[string]string{
		"Command injection in exec()":                        "[Berite 7] high: Command injection in exec()",
		`<img src="https://evil.test/p.png"> [Berite 8] x`:   `[Berite 7] high: ‹img src="https://evil.test/p.png"› (Berite 8) x`,
		"a\nb\t c\u202ed\u200be &lt;b&gt; @alice #1 :smile:": "[Berite 7] high: a b c d e &lt;b&gt; @alice #1 :smile:",
		"": "[Berite 7] high:",
	} {
		if got := tgSubject(&findingRow{ID: 7, Severity: "high", Title: title}); got != want {
			t.Errorf("tgSubject(%q) = %q, want %q", title, got, want)
		}
	}
	long := tgSubject(&findingRow{ID: 7, Severity: "critical", Title: strings.Repeat("<x>", 5000)})
	if n := utf8.RuneCountInString(long); n > 255 || !strings.HasPrefix(long, "[Berite 7] critical: ‹x›") || strings.ContainsAny(long, "<>\n") {
		t.Errorf("long title: %d runes, %.40q", n, long)
	}
}

// TestTgDescription: Taiga's description is OpenProject's table with each scanned value in one code span (Taiga's
// mentions, emoji, links and #refs never run inside one), and none of the free-text fields; a hostile 5,000-character
// title keeps it under 8 KiB.
func TestTgDescription(t *testing.T) {
	line := 3
	desc, snippet := "DESC-TEXT", "SNIPPET-TEXT"
	hostile := strings.Repeat("@alice #1 [[home]] &#64;carol <img src=\"http://evil.test/p.png\"> ![p](http://evil.test/m.png) [c](javascript:alert(1)) "+
		"www.evil.test a@evil.test :smile: <script>x</script> ` @alice ` | x | \u202e\u200b {{7*7}} ${7*7} [Berite 1]\n", 40)[:5000]
	f := findingRow{ID: 7, Asset: hostile, Kind: "code", Title: hostile, File: hostile, Line: &line, Severity: "high",
		Sources: json.RawMessage(`[{"scanner":"opengrep","rule_id":"r1"}]`), Description: &desc, Snippet: &snippet}
	s := &Service{PublicURL: "https://berite.example.org"}
	got := s.findingTable(&f, mdText)
	if len(got) > 8<<10 || strings.Count(got, "\n") != 9 {
		t.Fatalf("hostile description: %d bytes, %d lines:\n%s", len(got), strings.Count(got, "\n"), got)
	}
	for _, l := range strings.Split(strings.TrimSuffix(got, "\n"), "\n")[2:] {
		label, cell, _ := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(l, "| "), " |"), " | ")
		switch label {
		case "Severity", "Kind": // Berite's own enums
		case "Berite":
			if cell != "[Finding 7 in Berite](https://berite.example.org/app/#/findings?f=7&status=all)" {
				t.Errorf("Berite link: %q", cell)
			}
		default: // one code span: a backtick at each end, none inside, no raw '|' or newline
			in := strings.TrimSuffix(strings.TrimPrefix(cell, "`"), "`")
			if len(in) != len(cell)-2 || strings.Contains(in, "`") || strings.Contains(strings.ReplaceAll(in, `\|`, ""), "|") {
				t.Errorf("%s: not one code span: %q", label, cell)
			}
		}
	}
	for _, bad := range []string{"\u202e", "\u200b", desc, snippet} {
		if strings.Contains(got, bad) {
			t.Errorf("description has %q", bad)
		}
	}
	// OpenProject's description is the same table through opText (TestOpDescription has its exact text)
	if s.opDescription(&f) != s.findingTable(&f, opText) {
		t.Error("opDescription is not findingTable with opText")
	}
}

// TestTgAPI: the token goes as "Application <token>", lists unpaged; Taiga's three error shapes and each status map
// to the contract's classes with Taiga's message (token hidden), and a 2xx body Berite can't read is taiga_error.
func TestTgAPI(t *testing.T) {
	tok := randHex(16) + ":" + randHex(16) + ":" + randHex(8)
	var seen http.Header
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		code, body, _ := strings.Cut(r.URL.Query().Get("answer"), " ")
		switch code {
		case "401":
			w.WriteHeader(401)
		case "403":
			w.WriteHeader(403)
		case "404":
			w.WriteHeader(404)
		case "400":
			w.WriteHeader(400)
		case "500":
			w.WriteHeader(500)
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	s := &Service{Taiga: Taiga{URL: srv.URL, Token: tok, client: srv.Client()}}
	for _, c := range []struct{ answer, class, msg string }{
		{`401 {"_error_message":"Invalid token","_error_type":"taiga.base.exceptions.NotAuthenticated"}`, "taiga_auth", "Invalid token"},
		{`401 {"detail":"Given token not valid for any token type","code":"token_not_valid"}`, "taiga_auth", "Given token not valid for any token type"},
		{`403 {"_error_message":"You do not have permission to perform this action."}`, "taiga_forbidden", "You do not have permission to perform this action."},
		{`404 {"_error_message":"No Issue matches the given query."}`, "taiga_forbidden", "No Issue matches the given query."},
		{`400 {"subject":["This field is required."],"project":["Invalid pk '999' - object does not exist."]}`, "taiga_invalid", "project: Invalid pk '999' - object does not exist."},
		{`400 {"_error_message":"leaked ` + tok + `"}`, "taiga_invalid", "leaked [redacted]"},
		{`500 <html>oops</html>`, "taiga_error", "500 Internal Server Error"},
		{`200 not json`, "taiga_error", "Taiga answered GET with JSON Berite can't read"},
	} {
		var out struct{ ID int64 }
		_, err := s.tgAPI(context.Background(), http.MethodGet, "/x?answer="+url.QueryEscape(c.answer), nil, &out)
		if class, msg := s.tgClass(err); class != c.class || msg != c.msg {
			t.Errorf("%s: %s %q, want %s %q", c.answer, class, msg, c.class, c.msg)
		}
	}
	if seen.Get("Authorization") != "Application "+tok || seen.Get("X-Disable-Pagination") != "1" || seen.Get("User-Agent") != "berite" {
		t.Errorf("request headers: %v", seen)
	}
	s.Taiga.client = nil // gitHTTP doesn't trust the test server's certificate
	if _, err := s.tgAPI(context.Background(), http.MethodGet, "/users/me", nil, nil); func() bool { c, m := s.tgClass(err); return c != "taiga_cert" || m != tgUntrusted }() {
		t.Errorf("untrusted: %v", err)
	}
	s.Taiga.URL = "https://127.0.0.1:1"
	if _, err := s.tgAPI(context.Background(), http.MethodGet, "/users/me", nil, nil); func() bool { c, _ := s.tgClass(err); return c != "taiga_unreachable" }() {
		t.Errorf("unreachable: %v", err)
	}
	if _, err := (&Service{}).tgSend(context.Background(), &findingRow{}, 1, false, nil); func() bool { c, _ := s.tgClass(err); return c != "taiga_off" }() {
		t.Errorf("no token: %v", err)
	}
}

// TestTgProjects: the list keeps the projects the token's user may add a visible issue to (Issues on, add_issue, not
// blocked), sorted by name, names inert and cut; the project check before a create refuses the others the same way.
func TestTgProjects(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/users/me":
			w.Write([]byte(`{"id":7}`))
		case r.URL.Path == "/api/v1/projects" && r.URL.Query().Get("member") == "7":
			w.Write([]byte(`[{"id":1,"slug":"z","name":"Zeta","is_issues_activated":true,"my_permissions":["view_project","add_issue"],"blocked_code":null},
				{"id":2,"slug":"off","name":"Issues off","is_issues_activated":false,"my_permissions":["add_issue"],"blocked_code":null},
				{"id":3,"slug":"ro","name":"Read only","is_issues_activated":true,"my_permissions":["view_issues"],"blocked_code":null},
				{"id":4,"slug":"b","name":"Blocked","is_issues_activated":true,"my_permissions":["add_issue"],"blocked_code":"blocked-by-staff"},
				{"id":5,"slug":"a","name":"alpha\u202e` + strings.Repeat("x", 200) + `","is_issues_activated":true,"my_permissions":["add_issue"]}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	s := &Service{Taiga: Taiga{URL: srv.URL, Token: "t", client: srv.Client()}}
	ps, err := s.tgProjects(context.Background())
	if err != nil || len(ps) != 2 || ps[0].ID != 5 || ps[1] != (tgProject{1, "z", "Zeta"}) || utf8.RuneCountInString(ps[0].Name) != 100 ||
		!strings.HasPrefix(ps[0].Name, "alpha x") {
		t.Errorf("projects: %+v %v", ps, err)
	}
	for _, p := range []tgProjectInfo{{IssuesOn: false, Permissions: []string{"add_issue"}}, {IssuesOn: true, Permissions: []string{"view_issues"}},
		{IssuesOn: true, Permissions: []string{"add_issue"}, BlockedCode: new(string)}} {
		if p.refusal() == "" {
			t.Errorf("%+v: no refusal", p)
		}
	}
}

// TestTgFindOwner: a Taiga that ignores the owner filter still never gets another user's issue with Berite's tag
// linked (security I-1): tgFind skips it and finds the token user's own.
func TestTgFindOwner(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"id":5,"ref":1,"project":3,"owner":9,"tags":[["berite-12",null]]},
			{"id":8,"ref":2,"project":3,"owner":7,"tags":[["berite-12",null]]}]`))
	}))
	t.Cleanup(srv.Close)
	s := &Service{Taiga: Taiga{URL: srv.URL, Token: "t", client: srv.Client()}}
	if is, err := s.tgFind(context.Background(), 7, 12); err != nil || is == nil || is.ID != 8 {
		t.Errorf("found %+v, %v; want issue 8 (owner 7)", is, err)
	}
	if is, err := s.tgFind(context.Background(), 4, 12); err != nil || is != nil {
		t.Errorf("found %+v, %v; want none for owner 4", is, err)
	}
}

// TestTgAnswerCaps: an answer over jsonstream's per-value item cap is refused as taiga_error, in a whole answer and in
// one project of the streamed project list; a list larger than one value's caps, of projects within them, is read.
func TestTgAnswerCaps(t *testing.T) {
	var projects string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/users/me":
			w.Write([]byte(`{"id":7}`))
		case "/api/v1/projects":
			w.Write([]byte(projects))
		default:
			w.Write([]byte(`[` + strings.TrimSuffix(strings.Repeat("{},", 2*jsonstream.MaxItems), ",") + `]`))
		}
	}))
	t.Cleanup(srv.Close)
	s := &Service{Taiga: Taiga{URL: srv.URL, Token: "t", client: srv.Client()}}
	if is, err := s.tgFind(context.Background(), 7, 12); func() bool { c, _ := s.tgClass(err); return is != nil || c != "taiga_error" }() {
		t.Errorf("%d issues: %+v %v", 2*jsonstream.MaxItems, is, err)
	}
	p := `{"id":1,"slug":"p","name":"P","is_issues_activated":true,"my_permissions":["add_issue"` + strings.Repeat(`,"view_project"`, 100) + `]}`
	projects = "[" + strings.TrimSuffix(strings.Repeat(p+",", 600), ",") + "]" // 60,600 items in all, 101 a project
	if ps, err := s.tgProjects(context.Background()); err != nil || len(ps) != 500 {
		t.Errorf("600 projects of 101 permissions: %d %v", len(ps), err)
	}
	projects = `[{"id":1,"my_permissions":["add_issue"` + strings.Repeat(`,""`, 2*jsonstream.MaxItems) + `]}]`
	if ps, err := s.tgProjects(context.Background()); func() bool { c, _ := s.tgClass(err); return ps != nil || c != "taiga_error" }() {
		t.Errorf("a project of %d permissions: %d %v", 2*jsonstream.MaxItems, len(ps), err)
	}
}
