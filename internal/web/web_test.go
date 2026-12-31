package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStatic(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("home"), 0o600)
	os.WriteFile(filepath.Join(dir, "404.html"), []byte("custom 404"), 0o600)
	os.Mkdir(filepath.Join(dir, "nolist"), 0o700)
	os.WriteFile(filepath.Join(dir, "nolist", "x.txt"), []byte("x"), 0o600)
	os.Symlink("/etc/hostname", filepath.Join(dir, "leak"))
	// dotfiles that end up in the web dir by mistake.
	os.WriteFile(filepath.Join(dir, ".env"), []byte("SECRET"), 0o600)
	os.MkdirAll(filepath.Join(dir, ".git"), 0o700)
	os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("SECRET"), 0o600)
	os.WriteFile(filepath.Join(dir, "nolist", ".x.swp"), []byte("SECRET"), 0o600)
	os.MkdirAll(filepath.Join(dir, ".well-known"), 0o700)
	os.WriteFile(filepath.Join(dir, ".well-known", "security.txt"), []byte("contact"), 0o600)
	h, err := Static(dir)
	if err != nil {
		t.Fatal(err)
	}
	h = Headers(h)
	for path, want := range map[string]struct {
		code int
		body string
	}{
		"/": {200, "home"}, "/nolist/x.txt": {200, "x"},
		"/missing": {404, "custom 404"}, "/nolist/": {404, "custom 404"}, "/../etc/passwd": {404, "custom 404"},
		"/leak": {404, "custom 404"},
		"/.env": {404, "custom 404"}, "/.git/config": {404, "custom 404"}, "/nolist/.x.swp": {404, "custom 404"},
		"/%2e%65nv": {404, "custom 404"}, "/.well-known/security.txt": {200, "contact"},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want.code || w.Body.String() != want.body {
			t.Errorf("%s: %d %q", path, w.Code, w.Body.String())
		}
		hd := w.Header()
		for _, k := range []string{"X-Content-Type-Options", "Content-Security-Policy", "Permissions-Policy",
			"Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy"} {
			if hd.Get(k) == "" {
				t.Errorf("%s: %s missing", path, k)
			}
		}
		if hd.Get("Cache-Control") == "no-store" {
			t.Errorf("%s: static files must stay cacheable", path)
		}
	}
	w := httptest.NewRecorder()
	Headers(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest("GET", "/v1/findings", nil))
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("/v1/*: Cache-Control no-store missing")
	}
}

func TestDecodeJSON(t *testing.T) {
	for body, ok := range map[string]bool{
		`{"path":"a"}`:              true,
		"{\"path\":\"a\"}\n \t":     true,
		`{"path":"a"} {"path":"b"}`: false,
		`{"path":"a"}x`:             false,
		`{"path":"a"`:               false,
		``:                          false,
		`{"path":"` + strings.Repeat("a", 5000) + `"}`: false, // > 4 KiB
		`{"path":"a","pth":"b"}`:                       false,
	} {
		var v struct{ Path string }
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		if err := DecodeJSON(httptest.NewRecorder(), r, &v, 4<<10); (err == nil) != ok {
			t.Errorf("DecodeJSON(%.40q) err = %v, want ok=%v", body, err, ok)
		}
	}
}

func TestBadJSON(t *testing.T) {
	for body, want := range map[string]string{
		`{"path":"a","pth":"b"}`:                 `unknown field "pth"`,
		`{"<b>\u0000\n":1}`:                      `unknown field "<b>\x00\n"`,
		`{"` + strings.Repeat("p", 200) + `":1}`: "invalid JSON body",
		`{"path":1}`:                             "invalid JSON body",
		`{"path"`:                                "invalid JSON body",
	} {
		var v struct{ Path string }
		err := DecodeJSON(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(body)), &v, 4<<10)
		if err == nil {
			t.Fatalf("%q: no error", body)
		}
		if got := BadJSON(err); got != want {
			t.Errorf("%q: %s, want %s", body, got, want)
		}
	}
}

// A browser page on another origin (DNS rebinding, a plain cross-site fetch) is refused before anything else;
// no Origin (CLI agents, curl) passes.
func TestRequireOrigin(t *testing.T) {
	h := RequireOrigin([]string{"localhost", "127.0.0.1", " ::1"}, func(w http.ResponseWriter, r *http.Request) {})
	for origin, want := range map[string]int{
		"": 200, "http://127.0.0.1:8080": 200, "http://LOCALHOST:5173": 200, "https://[::1]:8443": 200,
		"http://evil.example": 403, "http://127.0.0.1.nip.io:8080": 403, "null": 403, "file://": 403, "not a url": 403,
		"http://user@evil.example": 403,
	} {
		r := httptest.NewRequest("POST", "/mcp", nil)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != want || (want == 403 && w.Header().Get("Access-Control-Allow-Origin") != "") {
			t.Errorf("Origin %q: %d, want %d", origin, w.Code, want)
		}
	}
	w := httptest.NewRecorder()
	Headers(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest("POST", "/mcp", nil))
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("/mcp: Cache-Control no-store missing")
	}
}

func TestRequireHost(t *testing.T) {
	h := RequireHost([]string{"localhost", "127.0.0.1", " ::1"}, func(w http.ResponseWriter, r *http.Request) {})
	for host, want := range map[string]int{
		"127.0.0.1:8080": 200, "localhost": 200, "LOCALHOST:9": 200, "[::1]:8080": 200, "[::1]": 200,
		"rebind.attacker.example": 421, "rebind.attacker.example:8080": 421, "127.0.0.1.nip.io:8080": 421, "": 421,
	} {
		r := httptest.NewRequest("GET", "/v1/findings", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != want {
			t.Errorf("Host %q: %d, want %d", host, w.Code, want)
		}
	}
}

func TestAppOnly(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"index.html", "privacy.html", "favicon.svg", "mono.woff2", "app/index.html",
		"app/assets/x.js", "blog/index.html", "docs/index.html", ".well-known/security.txt"} {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(f)), 0o700)
		os.WriteFile(filepath.Join(dir, f), []byte(f), 0o600)
	}
	static, err := Static(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := AppOnly(static)
	for path, want := range map[string]struct {
		code int
		got  string // body for 200, Location for 302
	}{
		"/": {302, "/app/"}, "/index.html": {404, ""},
		"/docs/": {302, "https://docs.berite.dev"}, "/docs": {302, "https://docs.berite.dev"},
		"/docs/run/configuration/": {302, "https://docs.berite.dev/run/configuration/"}, "/docs/@evil.example": {302, "https://docs.berite.dev/@evil.example"},
		"/docs/../app/": {200, "app/index.html"}, "/app/": {200, "app/index.html"}, "/app/assets/x.js": {200, "app/assets/x.js"},
		"/favicon.svg": {200, "favicon.svg"}, "/mono.woff2": {200, "mono.woff2"},
		"/privacy.html": {404, ""}, "/blog/": {404, ""}, "/.well-known/security.txt": {404, ""},
		"/application": {404, ""}, "/docsx": {404, ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		got := w.Body.String()
		if w.Code == 302 {
			got = w.Header().Get("Location")
		}
		if w.Code != want.code || (want.got != "" && got != want.got) {
			t.Errorf("%s: %d %q, want %d %q", path, w.Code, got, want.code, want.got)
		}
	}
}

// Without a token there is nothing to guess: no header gets in, also not the one that would match an empty token.
func TestRequireToken(t *testing.T) {
	for _, c := range []struct {
		token, header string
		code          int
	}{{"tok", "Bearer tok", 200}, {"tok", "Bearer tok2", 401}, {"tok", "tok", 401}, {"tok", "", 401}, {"", "Bearer ", 401}, {"", "Bearer", 401}, {"", "", 401}} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", c.header)
		w := httptest.NewRecorder()
		RequireToken(c.token, func(w http.ResponseWriter, r *http.Request) {})(w, r)
		if w.Code != c.code {
			t.Errorf("token %q, Authorization %q: %d, want %d", c.token, c.header, w.Code, c.code)
		}
	}
}
