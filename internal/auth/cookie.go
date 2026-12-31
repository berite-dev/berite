package auth

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/berite-dev/berite/internal/web"
)

const (
	sessionCookie = "berite_session"
	knownCookie   = "berite_known"
	// browsers take a name with this prefix only from this one host, so no app on a sister name can set it. One on another
	// port of the same host can, over HTTPS and on this computer: cookies don't know ports
	hostPrefix = "__Host-"

	sessionAge = 7 * 24 * 3600
	knownAge   = 365 * 24 * 3600
)

// localHost reports whether a Host header or a URL's host is this computer's own name for itself.
func localHost(hostport string) bool {
	h := strings.ToLower(web.Hostname(hostport))
	return h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "127.0.0.1" || h == "::1"
}

// localOrigin reports whether the browser itself says that it is on plain HTTP on this computer. Only there does the
// cookie go without Secure. Never ask Host instead: a proxy may change it.
func localOrigin(r *http.Request) bool {
	o := r.Header.Values("Origin")
	if len(o) != 1 {
		return false
	}
	u, err := url.Parse(o[0])
	return err == nil && u.Scheme == "http" && u.User == nil && localHost(u.Host)
}

// setCookie sets the cookie under the name for the browser's address and deletes the one with the other name. An empty
// value deletes both. Every cookie goes through here.
func setCookie(w http.ResponseWriter, r *http.Request, name, value string, age int) {
	plain := http.Cookie{Name: name, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1}
	host := plain
	host.Name, host.Secure = hostPrefix+name, true // also to delete it: without Secure browsers ignore the header
	if value != "" {
		c := &host
		if localOrigin(r) {
			c = &plain
		}
		c.Value, c.MaxAge = value, age
	}
	http.SetCookie(w, &plain)
	http.SetCookie(w, &host)
}

// readCookie returns the cookie that counts, "" for none. A __Host- cookie always wins, also a dead one: an app on a
// sister name can plant the plain one. That one counts only on this computer, and never if it comes twice.
func readCookie(r *http.Request, name string) (string, error) {
	if c := r.CookiesNamed(hostPrefix + name); len(c) > 0 {
		return c[0].Value, nil
	}
	if !localHost(r.Host) || len(r.Header.Values("Origin")) > 0 && !localOrigin(r) {
		return "", nil
	}
	switch c := r.CookiesNamed(name); len(c) {
	case 0:
		return "", nil
	case 1:
		return c[0].Value, nil
	}
	return "", errTwice
}
