package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/scan"
)

type rpcErr struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

type rpcResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcErr         `json:"error"`
}

// do POSTs body as application/json with hdr and decodes the JSON-RPC reply (zero if the body is not one).
func do(t *testing.T, h http.Handler, body string, hdr ...string) (*httptest.ResponseRecorder, rpcResp) {
	t.Helper()
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, asAdmin(r))
	var resp rpcResp
	json.Unmarshal(w.Body.Bytes(), &resp)
	return w, resp
}

const metaJSON = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"}}`

// modern sends a 2026-07-28 request: params get the per-request _meta, the headers mirror method and name.
func modern(t *testing.T, h http.Handler, method, params string) (*httptest.ResponseRecorder, rpcResp) {
	t.Helper()
	p := "{" + metaJSON
	if params != "" {
		p += "," + params
	}
	hdr := []string{"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", method}
	var name struct{ Name string }
	if json.Unmarshal([]byte(p+"}"), &name); name.Name != "" {
		hdr = append(hdr, "Mcp-Name", name.Name)
	}
	return do(t, h, `{"jsonrpc":"2.0","id":7,"method":"`+method+`","params":`+p+`}}`, hdr...)
}

// legacy sends a 2025-11-25 request (after initialize: the version header, no _meta).
func legacy(t *testing.T, h http.Handler, method, params string) (*httptest.ResponseRecorder, rpcResp) {
	t.Helper()
	return do(t, h, `{"jsonrpc":"2.0","id":"a","method":"`+method+`","params":{`+params+`}}`, "MCP-Protocol-Version", "2025-11-25")
}

func newServer(mode string) *Server { return server(&scan.Service{}, mode) }

// server lets everybody use every tool: which tool needs which role is in cmd/berite.
func server(svc *scan.Service, mode string) *Server {
	roles := map[string]auth.Role{}
	for _, t := range tools {
		roles[t.name] = auth.Viewer
	}
	s, err := New(svc, mode, "test", roles)
	if err != nil {
		panic(err)
	}
	return s
}

// asAdmin is r from somebody who may do everything.
func asAdmin(r *http.Request) *http.Request {
	return r.WithContext(auth.With(r.Context(), auth.Person{Admin: true}))
}

// TestMain keeps the per-request log lines out of the test output (TestLogLine reads them itself).
func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}

// TestFixContextKinds: how_to_fix and the package name per kind, from the row alone; every answer fits get_fix_context's
// outputSchema.
func TestFixContextKinds(t *testing.T) {
	doc, _ := jsonschema.UnmarshalJSON(strings.NewReader(fixOut))
	c := jsonschema.NewCompiler()
	c.AddResource("mem://fix", doc)
	fixSchema, err := c.Compile("mem://fix")
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string][2]string{"pkg:npm/%40babel/core@7.0.0?x=1#a": {"@babel/core", "7.0.0"},
		"pkg:golang/github.com/x/y@v1.2.3": {"github.com/x/y", "v1.2.3"}, "pkg:pypi/django": {"django", ""}, "nonsense": {"", ""},
		"pkg:maven/a/b@2.1-%F3%A0%81%A9%E2%80%AE%1B%5B2J": {"a/b", "2.1-   [2J"}} { // a tag char, RLO and ESC, hidden in percent-encoding
		if n, v := purlParts(p); n != want[0] || v != want[1] {
			t.Errorf("purlParts(%s) = %q %q", p, n, v)
		}
	}
	for want, row := range map[string]map[string]any{
		"No fixed version of django is known for CVE-1: remove or replace django@1.0 (requirements.txt), or ignore the finding as accepted_risk.": {
			"kind": "dependency", "purl": "pkg:pypi/django@1.0", "rule_id": "CVE-1", "file": "requirements.txt", "fixed_in": []any{}},
		"left-pad has a licence the policy flags (BUSL-1.1): replace the package, or get approval and ignore the finding as accepted_risk.": {
			"kind": "license", "purl": "pkg:npm/left-pad@1.0.0", "license": "BUSL-1.1"},
		"Set the bucket to private. (at arn:aws:s3:::b)": {"kind": "cloud", "resolution": "Set the bucket to private.", "resource": "arn:aws:s3:::b"},
		"No fix hint is stored for B602: fix the code at a.py:3.": {
			"kind": "sast", "rule_id": "B602", "file": "a.py", "line": json.Number("3")},
		// gosec rows carry a CWE but no description or references
		"No fix hint is stored for G204 (CWE-78): look up CWE-78, then fix the code at cmd/run.go:9.": {
			"kind": "sast", "rule_id": "G204", "file": "cmd/run.go", "line": json.Number("9"), "cwe": []any{"CWE-78"}, "references": []any{}},
		"No fix hint is stored for R1 (CWE-79): read description and references, then fix the code at x.js.": {
			"kind": "sast", "rule_id": "R1", "file": "x.js", "cwe": []any{"CWE-79"}, "description": "XSS."},
		// a distro package in an image: rebuild the image, never the copyright file
		"Rebuild nginx:1.25 on a base image with openssl 3.0.15-1 or later (or upgrade openssl with the distro's package manager in the Dockerfile), then rescan the image.": {
			"kind": "dependency", "asset": "nginx:1.25", "purl": "pkg:deb/debian/openssl@3.0.11-1", "rule_id": "CVE-2", "fixed_in": []any{"3.0.15-1"},
			"file": "usr/share/doc/openssl/copyright"},
		"No fixed version of busybox is known for CVE-3: rebuild alpine:3.18 on a newer base image, remove busybox, or ignore the finding as accepted_risk.": {
			"kind": "dependency", "asset": "alpine:3.18", "purl": "pkg:apk/alpine/busybox@1.36.1-r2", "rule_id": "CVE-3", "fixed_in": []any{},
			"file": "lib/apk/db/installed"},
	} {
		// the fields every REST finding row has
		full := map[string]any{"id": json.Number("1"), "rule_id": "r", "file": "", "title": "t", "severity": "high", "status": "open", "cwe": []any{}, "references": []any{}}
		maps.Copy(full, row)
		fc := fixContext(full)
		if got := fc["how_to_fix"]; got != want {
			t.Errorf("how_to_fix = %q, want %q", got, want)
		}
		js, _ := json.Marshal(fc)
		inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(js))
		if err := fixSchema.Validate(inst); err != nil {
			t.Errorf("%s: outputSchema: %v", js, err)
		}
		if strings.HasPrefix(fmt.Sprint(row["purl"]), "pkg:deb") && field(fc, "dependency", "manifest") != nil {
			t.Errorf("image package manifest: %v", field(fc, "dependency", "manifest"))
		}
	}
}

// TestTransport: the HTTP rules before any JSON-RPC method runs.
func TestTransport(t *testing.T) {
	s := newServer("on")
	for _, m := range []string{"GET", "DELETE", "PUT", "OPTIONS"} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(m, "/mcp", nil))
		if w.Code != 405 || w.Header().Get("Allow") != "POST" || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: %d Allow=%q", m, w.Code, w.Header().Get("Allow"))
		}
	}
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	r.Header.Set("Content-Type", "text/plain") // a CORS simple request
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 415 {
		t.Errorf("text/plain: %d", w.Code)
	}
	deep := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_scan","arguments":{"x":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `}}}`
	for name, c := range map[string]struct {
		body string
		code int
		rpc  int
	}{
		"batch":        {`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, 400, -32600},
		"parse":        {`{"jsonrpc":"2.0",`, 400, -32700},
		"too big":      {`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"` + strings.Repeat("a", 70<<10) + `"}}`, 413, -32600},
		"depth":        {deep, 400, -32600},
		"bad version":  {`{"jsonrpc":"1.0","id":1,"method":"ping"}`, 400, -32600},
		"null id":      {`{"jsonrpc":"2.0","id":null,"method":"ping"}`, 400, -32600},
		"object id":    {`{"jsonrpc":"2.0","id":{},"method":"ping"}`, 400, -32600},
		"a response":   {`{"jsonrpc":"2.0","id":1,"result":{}}`, 400, -32600},
		"params array": {`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[]}`, 400, -32602},
		"trailing":     {`{"jsonrpc":"2.0","id":1,"method":"ping"} {}`, 400, -32700},
	} {
		w, resp := do(t, s, c.body)
		if w.Code != c.code || resp.Error == nil || resp.Error.Code != c.rpc {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// notifications: accepted, nothing back (legacy notifications/initialized, a cancel, anything)
	for _, n := range []string{"notifications/initialized", "notifications/cancelled", "notifications/whatever"} {
		w, _ := do(t, s, `{"jsonrpc":"2.0","method":"`+n+`"}`)
		if w.Code != 202 || w.Body.Len() != 0 {
			t.Errorf("%s: %d %q", n, w.Code, w.Body)
		}
	}
	// stateless: no session id, ever; JSON only
	w, _ = do(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		"Mcp-Session-Id", "abc")
	if w.Header().Get("Mcp-Session-Id") != "" || w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("headers: %v", w.Header())
	}
}

// TestLegacy: 2025-11-25 / 2025-06-18 clients start with initialize; any other version gets our latest legacy one.
func TestLegacy(t *testing.T) {
	s := newServer("on")
	for asked, want := range map[string]string{"2025-11-25": "2025-11-25", "2025-06-18": "2025-06-18", "2024-11-05": "2025-11-25",
		"2026-07-28": "2025-11-25", "garbage": "2025-11-25"} {
		w, resp := do(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+asked+`","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
		var res struct {
			ProtocolVersion string
			Capabilities    struct{ Tools *struct{} }
			ServerInfo      struct{ Name, Version string }
			Instructions    string
		}
		json.Unmarshal(resp.Result, &res)
		if w.Code != 200 || string(resp.ID) != "1" || res.ProtocolVersion != want || res.Capabilities.Tools == nil ||
			res.ServerInfo.Name != "berite" || res.ServerInfo.Version != "test" || !strings.Contains(res.Instructions, "untrusted") {
			t.Errorf("initialize %s: %d %s", asked, w.Code, w.Body)
		}
		if len(res.Instructions) > 512 { // Codex reads the first 512 characters
			t.Errorf("instructions: %d bytes", len(res.Instructions))
		}
	}
	if w, resp := legacy(t, s, "ping", ""); w.Code != 200 || string(resp.Result) != "{}" || string(resp.ID) != `"a"` {
		t.Errorf("ping: %d %s", w.Code, w.Body)
	}
	if w, resp := legacy(t, s, "resources/list", ""); w.Code != 200 || resp.Error == nil || resp.Error.Code != -32601 {
		t.Errorf("unknown method: %d %s", w.Code, w.Body)
	}
	w, _ := do(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, "MCP-Protocol-Version", "1999-01-01")
	if w.Code != 400 {
		t.Errorf("unsupported version header: %d", w.Code)
	}
	w, resp := do(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`) // a 2025-03-26-style client sends no header
	if w.Code != 200 || resp.Error != nil || bytes.Contains(resp.Result, []byte("resultType")) {
		t.Errorf("tools/list without header: %d %s", w.Code, w.Body)
	}
}

// TestModern: 2026-07-28 requests carry their version in _meta and mirror it in headers.
func TestModern(t *testing.T) {
	s := newServer("on")
	w, resp := modern(t, s, "server/discover", "")
	var d struct {
		ResultType        string
		SupportedVersions []string
		Capabilities      struct{ Tools *struct{} }
		Meta              map[string]struct{ Name, Version string } `json:"_meta"`
		Instructions      string
		TTLMs             *int `json:"ttlMs"`
		CacheScope        string
	}
	json.Unmarshal(resp.Result, &d)
	if w.Code != 200 || d.ResultType != "complete" || !slices.Equal(d.SupportedVersions, []string{"2026-07-28", "2025-11-25", "2025-06-18"}) ||
		d.Capabilities.Tools == nil || d.Meta["io.modelcontextprotocol/serverInfo"].Name != "berite" || d.Instructions == "" ||
		d.TTLMs == nil || d.CacheScope != "private" {
		t.Errorf("discover: %d %s", w.Code, w.Body)
	}
	body := func(v string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + v + `","io.modelcontextprotocol/clientCapabilities":{}}}}`
	}
	w, resp = do(t, s, body("1900-01-01"), "MCP-Protocol-Version", "1900-01-01", "Mcp-Method", "tools/list")
	if w.Code != 400 || resp.Error == nil || resp.Error.Code != -32022 || !strings.Contains(string(resp.Error.Data), `"supported":["2026-07-28","2025-11-25","2025-06-18"]`) ||
		!strings.Contains(string(resp.Error.Data), `"requested":"1900-01-01"`) {
		t.Errorf("unsupported: %d %s", w.Code, w.Body)
	}
	w, resp = do(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
		"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", "tools/list")
	if w.Code != 400 || resp.Error == nil || resp.Error.Code != -32602 {
		t.Errorf("no clientCapabilities: %d %s", w.Code, w.Body)
	}
	for name, hdr := range map[string][]string{
		"no version header":  {"Mcp-Method", "tools/list"},
		"other version":      {"MCP-Protocol-Version", "2025-11-25", "Mcp-Method", "tools/list"},
		"no method header":   {"MCP-Protocol-Version", "2026-07-28"},
		"other method":       {"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", "tools/call"},
		"method wrong case":  {"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", "Tools/List"},
		"newline in version": {"MCP-Protocol-Version", "2026-07-28 ", "Mcp-Method", "tools/list"},
	} {
		w, resp := do(t, s, body("2026-07-28"), hdr...)
		if w.Code != 400 || resp.Error == nil || resp.Error.Code != -32020 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_findings","arguments":{"limit":0},` + metaJSON + `}}`
	for name, c := range map[string]struct {
		mcpName string
		code    int
	}{
		"no Mcp-Name": {"", 400}, "other Mcp-Name": {"list_scans", 400},
		"plain": {"list_findings", 200}, "base64": {"=?base64?" + base64.StdEncoding.EncodeToString([]byte("list_findings")) + "?=", 200},
		"bad base64": {"=?base64?***?=", 400},
	} {
		hdr := []string{"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", "tools/call"}
		if c.mcpName != "" {
			hdr = append(hdr, "Mcp-Name", c.mcpName)
		}
		w, resp := do(t, s, call, hdr...)
		if w.Code != c.code || (c.code == 400 && (resp.Error == nil || resp.Error.Code != -32020)) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	for _, m := range []string{"ping", "initialize", "resources/list"} { // gone in 2026-07-28 or never offered
		if w, resp := modern(t, s, m, ""); w.Code != 404 || resp.Error == nil || resp.Error.Code != -32601 {
			t.Errorf("%s: %d %s", m, w.Code, w.Body)
		}
	}
	// a legacy version in _meta is served (it is in supported), so a client following data.supported never loops
	w, resp = do(t, s, body("2025-11-25"), "MCP-Protocol-Version", "2025-11-25", "Mcp-Method", "tools/list")
	if w.Code != 200 || resp.Error != nil {
		t.Errorf("legacy version in _meta: %d %s", w.Code, w.Body)
	}
}

type toolDef struct {
	Name, Title, Description  string
	InputSchema, OutputSchema json.RawMessage
	Annotations               map[string]any
}

func listTools(t *testing.T, s *Server) (out []toolDef) {
	t.Helper()
	w, resp := modern(t, s, "tools/list", "")
	var res struct {
		ResultType string
		Tools      []toolDef
		TTLMs      *int `json:"ttlMs"`
		CacheScope string
	}
	if json.Unmarshal(resp.Result, &res); w.Code != 200 || res.ResultType != "complete" || res.TTLMs == nil || res.CacheScope != "private" {
		t.Fatalf("tools/list: %d %s", w.Code, w.Body)
	}
	return res.Tools
}

var readTools = []string{"list_repos", "list_scans", "get_scan", "list_findings", "get_finding", "get_fix_context"}
var actTools = []string{"start_scan", "set_finding_status", "cancel_scan"}

// TestToolsList: read lists the read tools, on adds the act tools; schemas compile as JSON Schema 2020-12; read tools
// are read-only, only cancel_scan is destructive; descriptions warn that scanned text is untrusted.
func TestToolsList(t *testing.T) {
	names := func(ts []toolDef) (n []string) {
		for _, x := range ts {
			n = append(n, x.Name)
		}
		return n
	}
	if got := names(listTools(t, newServer("read"))); !slices.Equal(got, readTools) {
		t.Errorf("read: %v", got)
	}
	tools := listTools(t, newServer("on"))
	if got := names(tools); !slices.Equal(got, append(slices.Clone(readTools), actTools...)) {
		t.Errorf("on: %v", got)
	}
	c := jsonschema.NewCompiler()
	for _, x := range tools {
		for i, sch := range []json.RawMessage{x.InputSchema, x.OutputSchema} {
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(sch))
			url := "mem://" + x.Name + string(rune('0'+i))
			if err == nil {
				err = c.AddResource(url, doc)
			}
			if err == nil {
				_, err = c.Compile(url)
			}
			var typ struct{ Type string }
			if json.Unmarshal(sch, &typ); err != nil || typ.Type != "object" {
				t.Errorf("%s schema %d: %v %s", x.Name, i, err, typ.Type)
			}
		}
		read := slices.Contains(readTools, x.Name)
		a := x.Annotations
		if a["readOnlyHint"] != read || (!read && (a["destructiveHint"] != (x.Name == "cancel_scan") || a["idempotentHint"] != (x.Name != "start_scan"))) {
			t.Errorf("%s annotations: %v", x.Name, a)
		}
		if x.Title == "" || len(x.Description) < 80 {
			t.Errorf("%s: title %q, description %d chars", x.Name, x.Title, len(x.Description))
		}
		if x.Name != "start_scan" && !strings.Contains(x.Description, "untrusted") {
			t.Errorf("%s: description does not warn about untrusted text", x.Name)
		}
	}
	// legacy clients get the same list, without the 2026-07-28 fields
	_, resp := legacy(t, newServer("on"), "tools/list", "")
	if bytes.Contains(resp.Result, []byte("ttlMs")) || !bytes.Contains(resp.Result, []byte(`"outputSchema"`)) {
		t.Errorf("legacy tools/list: %s", resp.Result)
	}
}

type toolResult struct {
	Content []struct {
		Type, Text string
	}
	StructuredContent json.RawMessage
	IsError           bool
	ResultType        string
}

func callTool(t *testing.T, s *Server, name, args string) (*httptest.ResponseRecorder, rpcResp, toolResult) {
	t.Helper()
	w, resp := modern(t, s, "tools/call", `"name":"`+name+`","arguments":`+args)
	var res toolResult
	json.Unmarshal(resp.Result, &res)
	return w, resp, res
}

// TestToolCallErrors: protocol errors (-32602) for a malformed call or a tool that isn't there; tool execution errors
// (isError) for arguments the model can fix (SEP-1303). None of these reach the DB.
func TestToolCallErrors(t *testing.T) {
	s := newServer("on")
	for name, params := range map[string]string{
		"unknown tool":      `"name":"drop_tables","arguments":{}`,
		"no name":           `"arguments":{}`,
		"name not a string": `"name":7,"arguments":{}`,
		"args not object":   `"name":"get_scan","arguments":[1]`,
	} {
		w, resp := modern(t, s, "tools/call", params)
		if w.Code != 200 && w.Code != 400 || resp.Error == nil || resp.Error.Code != -32602 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	for _, name := range actTools { // read mode: not listed, and a call is a protocol error
		w, resp, _ := callTool(t, newServer("read"), name, `{}`)
		if resp.Error == nil || resp.Error.Code != -32602 || !strings.Contains(resp.Error.Message, "BERITE_MCP=read") {
			t.Errorf("read mode %s: %d %s", name, w.Code, w.Body)
		}
	}
	for name, c := range map[string]struct{ tool, args, msg string }{
		"limit type":        {"list_findings", `{"limit":"x"}`, "invalid arguments"},
		"limit range":       {"list_findings", `{"limit":201}`, "limit must be"},
		"unknown argument":  {"list_scans", `{"before":3}`, "invalid arguments"},
		"bad cursor":        {"list_findings", `{"cursor":"eyJ4Ijox.fake"}`, "invalid cursor"},
		"bad cursor 2":      {"list_scans", `{"cursor":"%%%"}`, "invalid cursor"},
		"id zero":           {"get_scan", `{"id":0}`, "id must be"},
		"scan zero":         {"list_findings", `{"scan":0}`, "scan must be a positive integer"}, // as REST's scan=0, not every finding
		"id float":          {"get_finding", `{"id":1.5}`, "invalid arguments"},
		"id too big":        {"get_fix_context", `{"id":9007199254740993}`, "id must be"},
		"ignore no note":    {"set_finding_status", `{"id":1,"status":"ignored","reason":"false_positive"}`, "note is required"},
		"ignore blank note": {"set_finding_status", `{"id":1,"status":"ignored","reason":"accepted_risk","note":"  "}`, "note is required"},
		// only invisible characters (ZWSP, WJ, soft hyphen, BOM, a tag char, U+2028, controls) are no note
		"ignore invisible note": {"set_finding_status", `{"id":1,"status":"ignored","reason":"accepted_risk","note":"\u200b\u2060\u00ad\ufeff\udb40\udc41\u2028\r\b\u0301"}`, "note is required"},
		"scan outside root":     {"start_scan", `{"path":"../etc"}`, "BERITE_SCAN_ROOT"}, // REST's own message (root unset here)
		// an unknown key (a typo) is refused, as additionalProperties:false says; known keys reach REST
		"scan unknown key": {"start_scan", `{"path":"app","include_untraked":true}`, "invalid arguments: unknown field"},
		"scan known keys":  {"start_scan", `{"path":"app","include_untracked":true}`, "BERITE_SCAN_ROOT"},
	} {
		w, resp, res := callTool(t, s, c.tool, c.args)
		if w.Code != 200 || resp.Error != nil || !res.IsError || len(res.Content) != 1 || !strings.Contains(res.Content[0].Text, c.msg) ||
			res.StructuredContent != nil || res.ResultType != "complete" {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// a cursor made for one tool is refused by another; one made for other filters too
	cur := s.cursor("list_scans", map[string][]string{"before": {"5"}})
	if _, _, res := callTool(t, s, "list_findings", `{"cursor":"`+cur+`"}`); !res.IsError {
		t.Error("list_scans cursor accepted by list_findings")
	}
	cur = s.cursor("list_scans", map[string][]string{"before": {"5"}, "status": {"done"}})
	if _, _, res := callTool(t, s, "list_scans", `{"cursor":"`+cur+`","status":"failed"}`); !res.IsError || !strings.Contains(res.Content[0].Text, "other filters") {
		t.Errorf("cursor with other filters: %+v", res)
	}
	other := newServer("on")
	if _, _, res := callTool(t, other, "list_scans", `{"cursor":"`+cur+`"}`); !res.IsError || !strings.Contains(res.Content[0].Text, "invalid cursor") {
		t.Errorf("cursor from before a restart: %+v", res)
	}
}

// TestRateLimit: act tools share 30 calls per minute; the 31st is a JSON-RPC error with a retry hint. Read tools are
// not counted.
func TestRateLimit(t *testing.T) {
	s := newServer("on")
	for i := 0; i < 30; i++ {
		if _, resp, res := callTool(t, s, "start_scan", `{"path":"x"}`); resp.Error != nil || !res.IsError {
			t.Fatalf("call %d: %+v", i, resp.Error)
		}
	}
	w, resp, _ := callTool(t, s, "set_finding_status", `{"id":1,"status":"open"}`)
	var data struct {
		RetryAfterSeconds int `json:"retry_after_seconds"`
	}
	if resp.Error != nil {
		json.Unmarshal(resp.Error.Data, &data)
	}
	if resp.Error == nil || resp.Error.Code != -31429 || data.RetryAfterSeconds < 1 || data.RetryAfterSeconds > 60 || w.Header().Get("Retry-After") == "" {
		t.Errorf("31st act call: %d %s", w.Code, w.Body)
	}
	if _, resp, _ := callTool(t, s, "list_findings", `{"limit":0}`); resp.Error != nil {
		t.Errorf("read tool limited: %+v", resp.Error)
	}
}

// TestBounded (api mem_limit 64m): at most maxCalls tool calls run at once, and a REST body over maxREST is a tool
// error asking for less, not a buffer that grows with the page.
func TestBounded(t *testing.T) {
	block, running, peak := make(chan struct{}), make(chan int, 100), 0
	var mu sync.Mutex
	n := 0
	tools = append(tools, &tool{name: "slow_test", in: noArgs, out: noArgs, run: func(*Server, context.Context, json.RawMessage) (any, error) {
		mu.Lock()
		n++
		peak = max(peak, n)
		mu.Unlock()
		running <- 1
		<-block
		mu.Lock()
		n--
		mu.Unlock()
		return map[string]any{}, nil
	}})
	defer func() { tools = tools[:len(tools)-1] }()
	s := newServer("on")
	var wg sync.WaitGroup
	for range 3 * maxCalls {
		wg.Go(func() { callTool(t, s, "slow_test", `{}`) })
	}
	for range maxCalls {
		<-running
	}
	time.Sleep(50 * time.Millisecond) // the others are waiting for a slot, not running
	close(block)
	wg.Wait()
	if peak != maxCalls {
		t.Errorf("peak concurrent tool calls %d, want %d", peak, maxCalls)
	}

	// at most maxWait calls wait; the next one is told busy at once, and a waiter is told busy after busyWait
	defer func(d time.Duration) { busyWait = d }(busyWait)
	busyWait = 300 * time.Millisecond
	block = make(chan struct{})
	for len(running) > 0 { // the first round's
		<-running
	}
	var held sync.WaitGroup
	for range maxCalls {
		held.Go(func() { callTool(t, s, "slow_test", `{}`) })
	}
	for range maxCalls {
		<-running
	}
	codes := make(chan int, maxWait)
	for range maxWait {
		wg.Go(func() { w, _, _ := callTool(t, s, "slow_test", `{}`); codes <- w.Code })
	}
	for s.waiting.Load() < maxWait {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	w, resp, _ := callTool(t, s, "slow_test", `{}`)
	if d := time.Since(start); w.Code != 503 || resp.Error == nil || resp.Error.Code != -32603 || w.Header().Get("Retry-After") != "2" || d > busyWait/2 {
		t.Errorf("call %d past maxWait: %d %s after %v", maxWait+1, w.Code, w.Body, d)
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 503 {
			t.Errorf("waiter with every slot held: %d, want 503 after busyWait", c)
		}
	}
	close(block)
	held.Wait()
	if s.waiting.Load() != 0 || len(s.slots) != 0 {
		t.Errorf("after: %d waiting, %d slots held", s.waiting.Load(), len(s.slots))
	}

	big := func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"findings":[`))
		for i := 0; i < maxREST/1000+1; i++ {
			w.Write([]byte(`"` + strings.Repeat("a", 998) + `",`))
		}
		w.Write([]byte(`""]}`))
	}
	if _, err := rest(context.Background(), big, "GET", "/v1/findings", nil); err == nil || !strings.Contains(err.Error(), "smaller limit") {
		t.Errorf("over maxREST: %v", err)
	} else if _, ok := err.(toolError); !ok {
		t.Errorf("over maxREST: %T, want a tool error", err)
	}
}

// rowsHandler is a streamed REST list like scan.stream: {"findings":[row,…]}, one write per row; failed counts the
// rows the recorder refused.
func rowsHandler(n int, row func(i int) map[string]any, failed *int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"findings":[`)
		enc := json.NewEncoder(w)
		for i := range n {
			if i > 0 {
				io.WriteString(w, ",")
			}
			if enc.Encode(row(i)) != nil && failed != nil {
				*failed++
			}
		}
		io.WriteString(w, "]}\n")
	}
}

// TestListPage: at every size around the 256 KB edge a page is fewer rows plus next_cursor, never "over
// 256 KB"; a list body past maxREST keeps the rows that fit (with a cursor) and reads no further.
func TestListPage(t *testing.T) {
	s, ctx := newServer("on"), context.Background()
	list := func(h http.HandlerFunc, limit int) (rows []any, cursor any, js []byte, err error) {
		v, err := s.list(ctx, "list_findings", "findings", h, "/v1/findings", url.Values{}, "", limit)
		js, _ = json.Marshal(v)
		res, _ := v.(map[string]any)
		rows, _ = res["findings"].([]any)
		return rows, res["next_cursor"], js, err
	}
	f := strings.Repeat("a", maxField)
	for pad := 380; pad < 560; pad++ { // 4 rows of ~32 KB: the result crosses 256 KB near pad 470
		rows, cur, js, err := list(rowsHandler(4, func(i int) map[string]any {
			m := map[string]any{"id": 100 - i, "p": strings.Repeat("b", pad)}
			for k := range 16 {
				m[fmt.Sprint("t", k)] = f
			}
			return m
		}, nil), 4)
		if err != nil || size(js) > maxResult || cur == nil || len(rows) < 3 {
			t.Fatalf("pad %d: %v, %d rows, size %d, cursor %v", pad, err, len(rows), size(js), cur)
		}
	}
	failed := 0
	rows, cur, js, err := list(rowsHandler(200, func(i int) map[string]any { return map[string]any{"id": 1000 - i, "t": f + f} }, &failed), 200)
	if err != nil || failed == 0 || len(rows) == 0 || cur == nil || size(js) > maxResult || field(rows, "0", "id") != json.Number("1000") {
		t.Errorf("past maxREST: %v, %d rows refused, %d rows, cursor %v", err, failed, len(rows), cur)
	}
	if _, _, _, err := list(rowsHandler(1, func(i int) map[string]any {
		m := map[string]any{"id": 1}
		for k := range maxREST / maxField {
			m[fmt.Sprint("t", k)] = f
		}
		return m
	}, nil), 50); err != errTooLarge {
		t.Errorf("one row past maxREST: %v", err)
	}
	// scan.stream leaves the body unclosed when a row fails: an error, never a short last page
	cutBody := func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"findings":[{"id":2}`+"\n,") }
	if rows, cur, _, err := list(cutBody, 50); err == nil {
		t.Errorf("cut body: %d rows, cursor %v, want an error", len(rows), cur)
	}
}

// TestLogLine: one line per request with method, tool, status and duration; never arguments or headers.
func TestLogLine(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	s := newServer("on")
	callTool(t, s, "start_scan", `{"path":"canary-arg-7f3a"}`)
	modern(t, s, "tools/call", `"name":"canary-tool-9b1c","arguments":{}`)
	do(t, s, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	log := buf.String()
	if !strings.Contains(log, "method=tools/call") || !strings.Contains(log, "tool=start_scan") || !strings.Contains(log, "ms=") ||
		!strings.Contains(log, "method=notifications/initialized") ||
		!strings.Contains(log, "tool=unknown") || strings.Contains(log, "canary") || strings.Contains(log, "2026-07-28") {
		t.Errorf("log: %s", log)
	}
}
