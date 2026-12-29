package scan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/berite-dev/berite/internal/queue"
)

// chatCleanup removes the singleton state, the alert jobs and the chat deliveries a test left.
func chatCleanup(t *testing.T, s *Service) {
	s.Pool.Exec(context.Background(), `DELETE FROM chat_state`)
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, `DELETE FROM job WHERE kind = $1`, ChatAlertJob)
		s.Pool.Exec(c, `DELETE FROM chat_state`)
		s.Pool.Exec(c, `DELETE FROM hook_delivery WHERE provider IN ('mattermost', 'zulip', 'matrix')`)
	})
	chatLimit.users = map[string]*chatUse{}
}

// chatScan inserts a running scan of asset (pr: a PR/MR's) and returns its id.
func chatScan(t *testing.T, ctx context.Context, s *Service, asset string, pr *int) int64 {
	t.Helper()
	var id int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status, pr) VALUES ($1, 'test', 'running', $2) RETURNING id`, asset, pr).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// chatFinding inserts an open finding the scan saw, first seen in first, reopened in reopened (0 = never).
func chatFinding(t *testing.T, ctx context.Context, s *Service, scan, first, reopened int64, asset, severity, title, file string, line int, purl string) {
	t.Helper()
	_, err := s.Pool.Exec(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, line, purl, severity, last_seen_scan_id, first_seen_scan_id, reopened_scan_id)
		VALUES ($1, $2, 'dependency', 'test', 'rule-1', $3, $4, NULLIF($5, 0), NULLIF($6, ''), $7, $8, $9, NULLIF($10, 0))`,
		asset+"|"+randHex(8), asset, title, file, line, purl, severity, scan, first, reopened)
	if err != nil {
		t.Fatal(err)
	}
}

// alertJobs is how many chat.alert jobs are queued for scan.
func alertJobs(t *testing.T, ctx context.Context, s *Service, scan int64) int {
	t.Helper()
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM job WHERE kind = $1 AND payload->>'scan_id' = $2`, ChatAlertJob, strconv.FormatInt(scan, 10)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// chatHostile is every §3 payload of both servers in one string, plus bidi, zero-width, a pipe and a backtick.
const chatHostile = "@channel @all @here @alice @**all** @**everyone** @**channel** @**stream** @**topic** @**alice** @*role:members* " +
	"http://evil.test/raw-link ![p](http://evil.test/i.png) [x](http://evil.test/md) <b>bold</b> #**ops** :smile: $$x^2$$ " +
	"`code` | pipe \u202ebidi\u202c \u200bzero\nnewline\ttab ＠channel"

// TestChatAlert: finish queues one chat.alert job, in its transaction, only for a done scan of no PR/MR with new
// (first seen or back) open critical or high findings, and only while the worker has the alert token; the alert is
// code spans only, ≤ 4 KiB with five 5,000-character hostile titles; RunChatAlert posts it to each server's API and
// stores the outcome, each refusal its class, the key never.
func TestChatAlert(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	chatCleanup(t, s)
	tok := mmIDs(1)[0]
	s.Chat = Chat{Server: "mattermost", URL: "https://chat.example.org", Host: "chat.example.org", AlertToken: tok}
	s.PublicURL = "https://berite.example.org"
	worker := *s
	worker.Pool = rolePool(t, ctx, "berite_worker")

	// the alerting scan: 7 critical/high new or back, a medium new, an old high
	asset := root + "/app"
	old := chatScan(t, ctx, s, asset, nil)
	sc := chatScan(t, ctx, s, asset, nil)
	long := strings.Repeat(chatHostile, 40)[:5000]
	for i := range 4 {
		chatFinding(t, ctx, s, sc, sc, 0, asset, "critical", long, "src/"+long, 10+i, "pkg:npm/@all/x@1")
	}
	chatFinding(t, ctx, s, sc, old, sc, asset, "high", long, "b.js", 2, "") // back, and the 5th row
	chatFinding(t, ctx, s, sc, sc, 0, asset, "high", "new high", "a.js", 1, "")
	chatFinding(t, ctx, s, sc, sc, 0, asset, "high", "extra high", "e.js", 1, "")
	chatFinding(t, ctx, s, sc, sc, 0, asset, "medium", "new medium", "c.js", 3, "")
	chatFinding(t, ctx, s, sc, old, 0, asset, "high", "old high", "d.js", 4, "")
	if err := worker.finish(ctx, sc, asset, 9, nil, nil); err != nil {
		t.Fatal(err)
	}
	if n := alertJobs(t, ctx, s, sc); n != 1 {
		t.Fatalf("%d alert jobs, want 1", n)
	}
	// no alert: a PR scan, a scan with only a new medium, an unchanged rescan, a worker without the token
	pr := 3
	for name, c := range map[string]struct {
		sev      string
		pr       *int
		first    bool
		noToken  bool
		fixedOld bool
	}{"PR scan": {"critical", &pr, true, false, false}, "medium only": {"medium", nil, true, false, false},
		"unchanged rescan": {"high", nil, false, false, false}, "no token": {"critical", nil, true, true, false}} {
		a := root + "/" + strings.ReplaceAll(name, " ", "-")
		prev := chatScan(t, ctx, s, a, nil)
		id := chatScan(t, ctx, s, a, c.pr)
		first := prev
		if c.first {
			first = id
		}
		chatFinding(t, ctx, s, id, first, 0, a, c.sev, "t", "f.js", 1, "")
		w := worker
		if c.noToken {
			w.Chat.AlertToken = ""
		}
		if err := w.finish(ctx, id, a, 1, nil, nil); err != nil {
			t.Fatal(err)
		}
		if n := alertJobs(t, ctx, s, id); n != 0 {
			t.Errorf("%s: %d alert jobs", name, n)
		}
	}

	// the alert's text
	text, err := worker.chatAlert(ctx, sc)
	if err != nil {
		t.Fatal(err)
	}
	head := "[Berite scan " + strconv.FormatInt(sc, 10) + "] **7 new critical or high findings** in `app`\n\n| Severity | Finding | Where |\n|---|---|---|\n| critical | `rule-1: @channel"
	if !strings.HasPrefix(text, head) || !strings.Contains(text, "|\n| high (back) | `rule-1: @channel") || strings.Count(text, "| critical | `rule-1: @channel") != 4 ||
		!strings.HasSuffix(text, "` | `b.js:2` |\n\nand 2 more.\n\n[Open scan "+strconv.FormatInt(sc, 10)+" in Berite](https://berite.example.org/app/#/scans/"+strconv.FormatInt(sc, 10)+")") {
		t.Errorf("alert:\n%s", text)
	}
	if len(text) > 4096 || strings.ContainsAny(text, "\u202e\u202c\u200b\t") {
		t.Errorf("alert: %d bytes, or a hidden or control rune:\n%q", len(text), text)
	}
	outside := regexp.MustCompile("`[^`\n]*`").ReplaceAllString(text, "")
	outside = strings.Replace(outside, "(https://berite.example.org/app/#/scans/"+strconv.FormatInt(sc, 10)+")", "", 1)
	if strings.ContainsAny(outside, "@<>!:$＠") || strings.Contains(outside, "http") {
		t.Errorf("scanned text outside a code span:\n%s", outside)
	}
	for _, l := range strings.Split(text, "\n") {
		if (strings.HasPrefix(l, "| critical") || strings.HasPrefix(l, "| high")) && strings.Count(l, "`") != 4 {
			t.Errorf("row with other than two code spans: %q", l)
		}
	}
	plain := worker
	plain.PublicURL = ""
	if text, _ := plain.chatAlert(ctx, sc); !strings.HasSuffix(text, "\nScan "+strconv.FormatInt(sc, 10)+" in Berite") {
		t.Errorf("no BERITE_PUBLIC_URL: %q", text[len(text)-60:])
	}

	// RunChatAlert against a fake of each server's API (TLS, as the real ones)
	type got struct {
		path, auth, ctype string
		body              []byte
	}
	var last got
	answer, answerBody := 200, "ok"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		last = got{r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), b}
		w.WriteHeader(answer)
		io.WriteString(w, answerBody)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	worker.Chat.URL, worker.Chat.Host, worker.Chat.client = srv.URL, u.Host, srv.Client()
	payload := []byte(`{"scan_id":` + strconv.FormatInt(sc, 10) + `}`)
	state := func() (status, class, msg *string, scan *int64) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, `SELECT last_status, last_error, last_message, last_scan_id FROM chat_state WHERE id = 1`).Scan(&status, &class, &msg, &scan); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := worker.RunChatAlert(ctx, payload); err != nil {
		t.Fatal(err)
	}
	var mm map[string]any
	if json.Unmarshal(last.body, &mm); last.path != "/hooks/"+tok || last.ctype != "application/json" || len(mm) != 1 || mm["text"] != text {
		t.Errorf("mattermost request: %s %s %s", last.path, last.ctype, last.body)
	}
	if st, class, _, scan := state(); *st != "sent" || class != nil || *scan != sc {
		t.Errorf("state after sent: %v %v %v", *st, class, *scan)
	}
	if _, b := req(worker.ChatInfo, "GET", "/v1/chat", "", nil); !strings.Contains(string(b), `"status":"sent"`) {
		t.Errorf("GET /v1/chat after sent: %s", b)
	}
	// a sent alert whose outcome can't be stored (here: the api role may not write chat_state) is not retried
	sentOnly := worker
	sentOnly.Pool = rolePool(t, ctx, "berite_api")
	last = got{}
	if err := sentOnly.RunChatAlert(ctx, payload); err != nil || last.path != "/hooks/"+tok {
		t.Errorf("sent, outcome not stored: %v (request %q), want nil: a retry would post it twice", err, last.path)
	}
	zu := worker
	zkey := "Zz" + randHex(15)
	zu.Chat = Chat{Server: "zulip", URL: srv.URL, Host: u.Host, AlertToken: zkey, AlertBot: "berite-alerts-bot@zulip.example.org", AlertChannel: "security alerts", client: srv.Client()}
	answerBody = `{"result":"success","msg":"","id":42}`
	if err := zu.RunChatAlert(ctx, payload); err != nil {
		t.Fatal(err)
	}
	form, _ := url.ParseQuery(string(last.body))
	req := &http.Request{Header: http.Header{"Authorization": {last.auth}}}
	user, pass, _ := req.BasicAuth()
	if last.path != "/api/v1/messages" || user != "berite-alerts-bot@zulip.example.org" || pass != zkey || len(form) != 4 || form.Get("type") != "stream" ||
		form.Get("to") != "security alerts" || form.Get("topic") != "Berite alerts" || form.Get("content") != text {
		t.Errorf("zulip request: %s %s %v", last.path, user, form)
	}
	// refusals: the class, the server's words with the key hidden, retried or not
	for _, c := range []struct {
		name  string
		w     *Service
		code  int
		body  string
		class string
		msg   string
		retry bool
	}{
		{"unknown webhook", &worker, 400, `{"id":"web.incoming_webhook.parse.app_error","message":"Failed to handle the payload of webhook ` + tok + `."}`, "chat_rejected",
			"Failed to handle the payload of webhook [redacted].", false},
		{"wrong key", &zu, 401, `{"result":"error","msg":"Invalid API key","code":"INVALID_API_KEY"}`, "chat_auth", "Invalid API key", false},
		{"unknown stream", &zu, 400, `{"result":"error","msg":"Channel 'nope' does not exist","code":"STREAM_DOES_NOT_EXIST"}`, "chat_rejected", "Channel 'nope' does not exist", false},
		{"locked channel", &worker, 403, `{"message":"forbidden"}`, "chat_auth", "forbidden", false},
		{"server error", &zu, 502, `bad gateway`, "chat_error", "502 Bad Gateway", true},
	} {
		answer, answerBody = c.code, c.body
		err := c.w.RunChatAlert(ctx, payload)
		if err == nil || errors.Is(err, queue.ErrNoRetry) == c.retry || strings.Contains(err.Error(), tok) {
			t.Errorf("%s: %v", c.name, err)
		}
		if st, class, msg, _ := state(); *st != "failed" || *class != c.class || *msg != c.msg {
			t.Errorf("%s: %v %v %v", c.name, *st, *class, *msg)
		}
	}
	noCA := worker
	noCA.Chat.client = nil
	if err := noCA.RunChatAlert(ctx, payload); !errors.Is(err, queue.ErrNoRetry) {
		t.Errorf("untrusted certificate: %v", err)
	}
	if _, class, msg, _ := state(); *class != "chat_cert" || *msg != "the chat server's certificate isn't trusted: set BERITE_CHAT_CA_FILE" {
		t.Errorf("untrusted certificate: %v %v", *class, *msg)
	}
	srv.Close()
	if err := worker.RunChatAlert(ctx, payload); err == nil || errors.Is(err, queue.ErrNoRetry) {
		t.Errorf("unreachable: %v", err)
	}
	if _, class, msg, _ := state(); *class != "chat_unreachable" || strings.Contains(*msg, tok) {
		t.Errorf("unreachable: %v %v", *class, *msg)
	}
	var n int
	s.Pool.QueryRow(ctx, `SELECT count(*) FROM chat_state x WHERE strpos(x::text, $1) > 0`, tok).Scan(&n)
	if n != 0 {
		t.Error("the key in chat_state")
	}
	// a scan that has nothing new any more, or none: no call, no error
	s.Pool.Exec(ctx, `UPDATE finding SET status = 'fixed' WHERE asset = $1`, asset)
	if text, err := worker.chatAlert(ctx, sc); text != "" || err != nil {
		t.Errorf("all fixed: %q %v", text, err)
	}
	if err := worker.RunChatAlert(ctx, []byte(`{"scan_id":0}`)); err != nil {
		t.Errorf("no such scan: %v", err)
	}
}
