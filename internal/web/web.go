// Package web holds the HTTP plumbing shared by all handlers: JSON replies, security headers, static files.
package web

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
)

func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// IsJSON reports whether the request body is declared as application/json.
func IsJSON(r *http.Request) bool {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return ct == "application/json"
}

// DecodeJSON reads exactly one JSON value from a body capped at max bytes; trailing data and a field v doesn't have (a
// typo that would otherwise change what the request does) are errors.
func DecodeJSON(w http.ResponseWriter, r *http.Request, v any, max int64) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, max))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

// BadJSON is what a 400 says about DecodeJSON's error: the unknown field's name (quoted, so inert), else only that the
// body is wrong.
func BadJSON(err error) string {
	if name, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok && len(name) <= 100 {
		return "unknown field " + name
	}
	return "invalid JSON body"
}

// RequireHost rejects a Host header whose hostname (port ignored) is not in allowed, so a DNS-rebinding
// page cannot talk to the API through its own domain name.
func RequireHost(allowed []string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !hostAllowed(allowed, Hostname(r.Host)) {
			JSON(w, http.StatusMisdirectedRequest, map[string]string{"error": "host not allowed"})
			return
		}
		h(w, r)
	}
}

// Hostname is a Host header without its port and an IPv6 address's brackets.
func Hostname(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		hostport = h
	}
	return strings.Trim(hostport, "[]")
}

func hostAllowed(allowed []string, host string) bool {
	return slices.ContainsFunc(allowed, func(a string) bool { return strings.EqualFold(strings.TrimSpace(a), host) })
}

// RequireOrigin answers 403 when an Origin header is present and its host is not in allowed (MCP Streamable HTTP's
// DNS-rebinding rule). No Origin passes: CLI agents send none. No CORS headers are ever set.
func RequireOrigin(allowed []string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Values("Origin"); len(o) > 0 {
			u, err := url.Parse(o[0])
			if len(o) > 1 || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || !hostAllowed(allowed, u.Hostname()) {
				JSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
				return
			}
		}
		h(w, r)
	}
}

// Headers sets the security headers on every response.
func Headers(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Frame-Options", "DENY") // for browsers without CSP frame-ancestors
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/v1/") || r.URL.Path == "/mcp" {
			hd.Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}

// RequireToken guards h with "Authorization: Bearer <token>". With an empty token nobody gets in.
func RequireToken(token string, h http.HandlerFunc) http.HandlerFunc {
	want := []byte("Bearer " + token)
	return func(w http.ResponseWriter, r *http.Request) {
		if token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			JSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		h(w, r)
	}
}

// Static serves dir at /. Unknown paths and directories without index.html get 404.html (if present)
// with status 404; no directory listings. os.Root keeps symlinks from escaping dir.
func Static(dir string) (http.Handler, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	fsys := root.FS()
	files := http.FileServerFS(fsys)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = "."
		}
		// Never serve dotfiles/dirs (.env, .git/, editor state) that land in the web dir by mistake.
		if slices.ContainsFunc(strings.Split(name, "/"), func(s string) bool {
			return strings.HasPrefix(s, ".") && s != "." && s != ".well-known"
		}) {
			notFound(w, fsys)
			return
		}
		fi, err := fs.Stat(fsys, name)
		if err == nil && fi.IsDir() {
			_, err = fs.Stat(fsys, path.Join(name, "index.html"))
		}
		if err != nil {
			notFound(w, fsys)
			return
		}
		files.ServeHTTP(w, r)
	}), nil
}

// appFiles are the root files the app loads besides /app/ (its icons and font).
var appFiles = map[string]bool{"/favicon.ico": true, "/favicon.svg": true, "/apple-touch-icon.png": true, "/mono.woff2": true}

// AppOnly serves the app without the public site (landing page, blog, docs; BERITE_SITE=off): / goes to /app/,
// /docs/... to the same page of the public docs, and only /app/ and appFiles reach static. The rest is 404.
func AppOnly(static http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := path.Clean("/" + r.URL.Path)
		switch {
		case p == "/":
			http.Redirect(w, r, "/app/", http.StatusFound)
		case p == "/docs" || strings.HasPrefix(p, "/docs/"):
			rest := strings.TrimPrefix(p, "/docs")
			if strings.HasSuffix(r.URL.Path, "/") && rest != "" {
				rest += "/" // Clean drops it; the docs' pages are folders
			}
			http.Redirect(w, r, "https://docs.berite.dev"+rest, http.StatusFound)
		case p == "/app" || strings.HasPrefix(p, "/app/") || appFiles[p]:
			static.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

func notFound(w http.ResponseWriter, fsys fs.FS) {
	b, err := fs.ReadFile(fsys, "404.html")
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	w.Write(b)
}
