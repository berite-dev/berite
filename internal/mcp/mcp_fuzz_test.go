package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/scan"
)

// FuzzMCP: any POST /mcp body and MCP headers never panic the handler; every answer is 202 with no body, or a
// documented HTTP status with one JSON-RPC 2.0 response object; no answer carries a stack trace, the database
// address or password, or the API token (unless the request itself sent that text).
// The Service is the api role's, with a database that refuses connections and no Docker socket, so tool calls run the
// REST handlers to their first DB access and fail there as "internal error".
func FuzzMCP(f *testing.F) {
	rnd := func() string { b := make([]byte, 12); rand.Read(b); return hex.EncodeToString(b) }
	token, dbPass := "tok"+rnd(), "pw"+rnd()
	pool, err := pgxpool.New(context.Background(), "postgres://berite_fuzz:"+dbPass+"@127.0.0.1:1/berite_fuzz?connect_timeout=1")
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(pool.Close)
	gh, gl, _, _ := scan.NewGitHosts(func(string) string { return "" })
	svc := &scan.Service{Pool: pool, Root: f.TempDir(), BlobDir: f.TempDir(), Docker: docker.New(f.TempDir() + "/docker.sock"), GitHub: gh, GitLab: gl}
	s := New(svc, "on", "fuzz", token)
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	call := func(name, args string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{` + meta + `,"name":"` + name + `","arguments":` + args + `}}`
	}
	for _, c := range [][4]string{
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, "", "", ""},
		{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, "2025-11-25", "", ""},
		{`{"jsonrpc":"2.0","id":"a","method":"ping"}`, "2025-11-25", "", ""},
		{`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`, "2025-06-18", "", ""},
		{`{"jsonrpc":"2.0","id":3,"method":"server/discover","params":{` + meta + `}}`, "2026-07-28", "server/discover", ""},
		{`{"jsonrpc":"2.0","id":3,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1999-01-01","io.modelcontextprotocol/clientCapabilities":{}}}}`, "1999-01-01", "server/discover", ""},
		{call("list_findings", `{"status":"open","sort":"risk","limit":5}`), "2026-07-28", "tools/call", "list_findings"},
		{call("list_findings", `{"cursor":"eyJ4IjoxfQ.AAAA"}`), "2026-07-28", "tools/call", "=?base64?bGlzdF9maW5kaW5ncw==?="},
		{call("get_fix_context", `{"id":9007199254740991}`), "2026-07-28", "tools/call", "get_fix_context"},
		{call("start_scan", `{"path":"../etc"}`), "2026-07-28", "tools/call", "start_scan"},
		{call("set_finding_status", `{"id":1,"status":"ignored","reason":"false_positive","note":"\u202e"}`), "2026-07-28", "tools/call", "set_finding_status"},
		{call("cancel_scan", `{"id":1}`), "2026-07-28", "tools/call", "cancel_scan"},
		{call("drop_tables", `{}`), "2026-07-28", "tools/call", "drop_tables"},
		{`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, "", "", ""},
		{`{"jsonrpc":"2.0","id":null,"method":"ping"}`, "", "", ""},
		{`{"jsonrpc":"2.0","id":1,"method":"ping"} {}`, "", "", ""},
		{strings.Repeat("[", 40), "", "", ""},
	} {
		f.Add([]byte(c[0]), c[1], c[2], c[3])
	}
	stack := regexp.MustCompile(`goroutine [0-9]+ \[|\.go:[0-9]+|runtime/debug|panic\(`)
	f.Fuzz(func(t *testing.T, body []byte, version, method, name string) {
		s.limit.mu.Lock()
		s.limit.at = nil // each input gets its own act-call minute, so act tools stay reachable
		s.limit.mu.Unlock()
		r := httptest.NewRequest("POST", "/mcp", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		for k, v := range map[string]string{"MCP-Protocol-Version": version, "Mcp-Method": method, "Mcp-Name": name} {
			if v != "" && !strings.ContainsAny(v, "\r\n\x00") {
				r.Header.Set(k, v)
			}
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		out := w.Body.String()
		sent := string(body) + version + method + name
		for _, secret := range []string{token, dbPass, "127.0.0.1:1", "berite_fuzz", "postgres://"} {
			if strings.Contains(out, secret) && !strings.Contains(sent, secret) {
				t.Fatalf("answer leaks %q: %s", secret, out)
			}
		}
		if m := stack.FindString(out); m != "" && !strings.Contains(sent, m) {
			t.Fatalf("answer has a stack trace (%q): %s", m, out)
		}
		if w.Code == http.StatusAccepted {
			if out != "" {
				t.Fatalf("202 with a body: %s", out)
			}
			return
		}
		if !slices.Contains([]int{200, 400, 404, 413, 503}, w.Code) {
			t.Fatalf("undocumented status %d: %s", w.Code, out)
		}
		if ct := w.Header().Get("Content-Type"); ct != "application/json" {
			t.Fatalf("status %d, Content-Type %q", w.Code, ct)
		}
		var resp map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("not one JSON object (%v): %s", err, out)
		}
		if string(resp["jsonrpc"]) != `"2.0"` {
			t.Fatalf("jsonrpc %s", resp["jsonrpc"])
		}
		for k := range resp {
			if k != "jsonrpc" && k != "id" && k != "result" && k != "error" {
				t.Fatalf("extra member %q: %s", k, out)
			}
		}
		if id, ok := resp["id"]; ok && len(id) > 0 && id[0] != '"' && id[0] != '-' && (id[0] < '0' || id[0] > '9') {
			t.Fatalf("id %s is not a string or number", id)
		}
		_, hasRes := resp["result"]
		e, hasErr := resp["error"]
		switch {
		case hasRes == hasErr:
			t.Fatalf("want exactly one of result and error: %s", out)
		case hasErr:
			var re struct {
				Code    *int    `json:"code"`
				Message *string `json:"message"`
			}
			if json.Unmarshal(e, &re) != nil || re.Code == nil || re.Message == nil || *re.Message == "" {
				t.Fatalf("error object %s", e)
			}
			if w.Code == http.StatusOK && *re.Code != -32601 && *re.Code != -32602 && *re.Code != -31429 {
				t.Fatalf("200 with error code %d", *re.Code)
			}
			if (*re.Code == -31429 || w.Code == 503) && w.Header().Get("Retry-After") == "" {
				t.Fatalf("code %d / %d without Retry-After", *re.Code, w.Code)
			}
		default:
			if w.Code != http.StatusOK || resp["result"][0] != '{' {
				t.Fatalf("status %d with result %.100s", w.Code, resp["result"])
			}
		}
	})
}
