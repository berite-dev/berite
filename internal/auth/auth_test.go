package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// The browser's own address decides about a cookie's name and Secure, never the Host header, which a proxy may change.
func TestCookieName(t *testing.T) {
	for origin, local := range map[string]bool{
		"https://berite.example.org": false, "https://berite.localhost": false, "http://berite.example.org": false, "": false, "null": false,
		"https://127.0.0.1:8443": false, "http://evil-localhost": false, "http://localhost.example.org": false, "http://127.0.0.1.example.org": false,
		"http://localhost@example.org": false, "http://[::1": false, "localhost": false,
		"http://berite.localhost:8080": true, "http://127.0.0.1:8080": true, "http://[::1]:8080": true, "http://localhost": true, "http://localhost:5173": true,
	} {
		for _, host := range []string{"127.0.0.1:8080", "berite.localhost:8080", "berite.example.org", "10.1.2.3"} {
			for _, name := range []string{sessionCookie, knownCookie} {
				r := httptest.NewRequest("POST", "/v1/session", nil)
				r.Host = host
				if origin != "" {
					r.Header.Set("Origin", origin)
				}
				w := httptest.NewRecorder()
				setCookie(w, r, name, "v", 60)
				got := w.Result().Cookies()
				if len(got) != 2 || got[0].Name != name || got[1].Name != "__Host-"+name {
					t.Fatalf("%q: %v", origin, got)
				}
				set, gone := got[1], got[0]
				if local {
					set, gone = got[0], got[1]
				}
				if set.Value != "v" || set.MaxAge != 60 || set.Secure == local || gone.Value != "" || gone.MaxAge != -1 {
					t.Errorf("origin %q, host %s: %v", origin, host, got)
				}
				for _, c := range got { // the browser deletes a __Host- cookie only with Secure and Path=/
					if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" || c.Secure != strings.HasPrefix(c.Name, "__Host-") {
						t.Errorf("origin %q: %v", origin, c)
					}
				}
			}
		}
	}
	w := httptest.NewRecorder()
	setCookie(w, httptest.NewRequest("DELETE", "/v1/session", nil), sessionCookie, "", 0)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge != -1 {
			t.Errorf("signing out: %v", c)
		}
	}
	two := httptest.NewRequest("POST", "/", nil)
	two.Header["Origin"] = []string{"http://localhost", "https://berite.example.org"}
	if localOrigin(two) {
		t.Error("two Origin headers count as local")
	}
}

func TestReadCookie(t *testing.T) {
	const host, plain = "__Host-berite_session=h", "berite_session=p"
	for _, c := range []struct {
		cookies, host, origin string
		want                  string
		err                   error
	}{
		{"", "127.0.0.1:8080", "", "", nil},
		{plain, "127.0.0.1:8080", "", "p", nil},
		{plain, "berite.localhost:8080", "http://berite.localhost:8080", "p", nil},
		{plain, "LOCALHOST", "", "p", nil},
		{plain, "[::1]:8080", "http://[::1]:8080", "p", nil},
		{plain, "[::1]", "", "p", nil},
		// both: only the __Host- one, on any address, also an empty one
		{host + "; " + plain, "127.0.0.1:8080", "", "h", nil},
		{plain + "; " + host, "berite.example.org", "https://berite.example.org", "h", nil},
		{plain + "; " + plain + "; " + host, "127.0.0.1:8080", "", "h", nil},
		{"__Host-berite_session=; " + plain, "127.0.0.1:8080", "", "", nil},
		{host, "berite.example.org", "", "h", nil},
		// the plain one from anywhere else is as good as none
		{plain, "berite.example.org", "", "", nil},
		{plain, "berite.example.org", "https://berite.example.org", "", nil},
		{plain, "127.0.0.1:8080", "https://berite.example.org", "", nil}, // a proxy that doesn't pass Host on
		{plain, "127.0.0.1:8080", "https://127.0.0.1", "", nil},
		{plain, "127.0.0.1:8080", "null", "", nil},
		{plain, "127.0.0.1:8080", " ", "", nil},
		{plain, "evil-localhost", "", "", nil},
		{plain, "localhost.example.org", "", "", nil},
		{plain + "; " + plain, "berite.example.org", "", "", nil},
		// twice on a local address: never pick one
		{plain + "; berite_session=q", "127.0.0.1:8080", "", "", errTwice},
		{plain + "; " + plain, "berite.localhost", "http://berite.localhost", "", errTwice},
	} {
		r := httptest.NewRequest("GET", "/v1/me", nil)
		r.Host = c.host
		if c.cookies != "" {
			r.Header.Set("Cookie", c.cookies)
		}
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if got, err := readCookie(r, sessionCookie); got != c.want || err != c.err {
			t.Errorf("%+v: %q %v", c, got, err)
		}
		r.Header.Set("Cookie", strings.ReplaceAll(c.cookies, sessionCookie, knownCookie)) // the same rules
		if got, err := readCookie(r, knownCookie); got != c.want || err != c.err {
			t.Errorf("known browser, %+v: %q %v", c, got, err)
		}
	}
}

func TestPassword(t *testing.T) {
	a, err := hashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := hashPassword("correct horse battery")
	if a == b || !strings.HasPrefix(a, "pbkdf2-sha256$600000$") || strings.Count(a, "$") != 3 {
		t.Errorf("stored as %.21s…, twice the same: %v", a, a == b)
	}
	if !rightPassword(a, "correct horse battery") || rightPassword(a, "correct horse batterY") || rightPassword(a, "") {
		t.Error("a password is taken for another")
	}
	parts := strings.Split(a, "$")
	for _, bad := range []string{"", nobody, "x", "$$$", "md5$1$" + parts[2] + "$" + parts[3], "pbkdf2-sha256$0$" + parts[2] + "$" + parts[3], "pbkdf2-sha256$1$" + parts[2] + "$"} {
		if rightPassword(bad, "correct horse battery") || rightPassword(bad, "") {
			t.Errorf("%.21q lets somebody in", bad)
		}
	}
	// characters, not bytes; no other rule
	for p, ok := range map[string]bool{strings.Repeat("a", 14): false, strings.Repeat("a", 15): true, strings.Repeat("ş", 14): false,
		strings.Repeat("ş", 200): true, strings.Repeat("a", 200): true, strings.Repeat("a", 201): false, "": false} {
		if err := checkNewPassword(p); (err == nil) != ok {
			t.Errorf("%d bytes: %v", len(p), err)
		}
	}
}

func TestValidName(t *testing.T) {
	for name, ok := range map[string]bool{"efe": true, "Ayşe Yılmaz": true, "ci-bot@example.org": true, strings.Repeat("ş", 64): true,
		"": false, strings.Repeat("a", 65): false, " efe": false, "efe ": false, "-x": false, "--list": false, "a\nb": false, "a\x00b": false,
		"a\x1b[31mb": false, "a\u202eb": false, "a\u200bb": false, "a\xffb": false, "a\u00a0b": false} {
		if ValidName(name) != ok {
			t.Errorf("%q: want %v", name, ok)
		}
	}
}

// Ten wrong passwords in 15 minutes, then the name waits; other names, the next 15 minutes and an unlock don't.
func TestTries(t *testing.T) {
	p, ctx, now := newPlace(), context.Background(), time.Now()
	try := func(key string, at, unlocked time.Time, right bool) (bool, error) {
		return p.check(ctx, key, at, unlocked, func() bool { return right })
	}
	for i := range maxTries {
		if ok, err := try("efe", now.Add(time.Duration(i)*time.Minute), time.Time{}, false); ok || err != nil {
			t.Fatalf("try %d: %v %v", i, ok, err)
		}
	}
	at := now.Add(10 * time.Minute)
	ok, err := try("efe", at, time.Time{}, true)
	if e, _ := errors.AsType[later](err); ok || !e.used || e.after != 5*time.Minute {
		t.Errorf("the 11th try: %v %v %+v", ok, err, e)
	}
	if ok, err := try("ayse", at, time.Time{}, true); !ok || err != nil {
		t.Errorf("another name: %v %v", ok, err)
	}
	if ok, err := try("efe", at, now.Add(-time.Minute), true); ok || err == nil {
		t.Errorf("an unlock from before the tries: %v %v", ok, err)
	}
	if ok, err := try("efe", at, at, true); !ok || err != nil {
		t.Errorf("unlocked: %v %v", ok, err)
	}
	for range maxTries {
		try("efe", at, time.Time{}, false)
	}
	if ok, err := try("efe", at.Add(tryWindow-time.Second), time.Time{}, true); ok || err == nil {
		t.Errorf("a second too early: %v %v", ok, err)
	}
	if ok, err := try("efe", at.Add(tryWindow), time.Time{}, true); !ok || err != nil {
		t.Errorf("15 minutes later: %v %v", ok, err)
	}
}

// The log's line about wrong passwords waits until 15 minutes after the first one, then counts anew.
func TestFails(t *testing.T) {
	s := New(nil, "")
	for range 3 {
		s.failed(7, "efe")
	}
	s.failed(0, "")
	if due := s.takeFails(tryWindow); len(due) != 0 {
		t.Errorf("too early: %v", due)
	}
	s.fails[7].first = time.Now().Add(-tryWindow)
	if due := s.takeFails(tryWindow); len(due) != 1 || due[7].n != 3 || due[7].name != "efe" {
		t.Errorf("after 15 minutes: %v", due)
	}
	s.failed(7, "efe")
	if s.fails[7].n != 1 || s.fails[0].n != 1 {
		t.Errorf("the next one: %+v", s.fails)
	}
}

// A database that hangs doesn't hold GET /v1/meta up, and doesn't look like a new install.
func TestHasAccountsHangs(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0") // takes connections and never answers
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	pool, err := pgxpool.New(context.Background(), "postgres://x@"+l.Addr().String()+"/x?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	start := time.Now()
	if any := New(pool, "").HasAccounts(context.Background()); !any || time.Since(start) > 5*time.Second {
		t.Errorf("%v after %s", any, time.Since(start))
	}
}

// One check at a time, at most 10 wait, the rest is refused at once. Those who wait can't get past the ten tries.
func TestQueue(t *testing.T) {
	p, now := newPlace(), time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	started, release := make(chan struct{}, 40), make(chan struct{})
	checked := 0 // no lock: the race detector sees two checks at once
	results := make(chan error, 40)
	wrong := func() bool { checked++; started <- struct{}{}; <-release; return false }
	ask := func() {
		_, err := p.check(ctx, "efe", now, time.Time{}, wrong)
		results <- err
	}
	go ask()
	<-started
	for range maxQueue {
		go ask()
	}
	for p.inside.Load() != 1+maxQueue {
		time.Sleep(time.Millisecond)
	}
	for range 5 {
		at, stop := context.WithTimeout(ctx, time.Second)
		if _, err := p.check(at, "ayse", now, time.Time{}, func() bool { return true }); err != (later{after: 5 * time.Second}) {
			t.Errorf("the 12th: %v", err)
		}
		stop()
	}
	close(release) // ten checks, then the last one in the queue finds the tries used up
	used := 0
	for range 1 + maxQueue {
		if e, _ := errors.AsType[later](<-results); e.used {
			used++
		}
	}
	gone, leave := context.WithCancel(ctx)
	leave()
	if checked != maxTries || used != 1 || p.inside.Load() != 0 {
		t.Errorf("%d checked, %d refused, %d inside", checked, used, p.inside.Load())
	}
	p.turn <- struct{}{} // somebody who leaves while waiting frees his seat
	if _, err := p.check(gone, "ayse", now, time.Time{}, func() bool { return true }); !errors.Is(err, context.Canceled) || p.inside.Load() != 0 {
		t.Errorf("gone: %v, %d inside", err, p.inside.Load())
	}
}

// Somebody who signs in without a pause takes two of the seats where people Berite knows are checked, never all.
func TestSeats(t *testing.T) {
	s := New(nil, "")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ask := func(id int64) error {
		_, err := s.proves(ctx, s.known, fmt.Sprint("account ", id), claim{Person: Person{ID: id}, now: time.Now()}, "x")
		return err
	}
	s.known.turn <- struct{}{} // a check is under way
	results := make(chan error, 5)
	for _, id := range []int64{1, 1, 2} {
		go func() { results <- ask(id) }()
	}
	for s.known.inside.Load() != 3 {
		time.Sleep(time.Millisecond)
	}
	if err := ask(1); err != (later{after: time.Second}) {
		t.Errorf("the third of one account: %v", err)
	}
	<-s.known.turn
	for range 3 {
		if err := <-results; err != nil {
			t.Errorf("waited: %v", err)
		}
	}
	if err := ask(1); err != nil || len(s.known.seats) != 0 {
		t.Errorf("afterwards: %v, seats %v", err, s.known.seats)
	}
}

// An empty token is nobody's, also with no BERITE_API_TOKEN. There is no database here to say so.
func TestEmptyToken(t *testing.T) {
	s := New(nil, DefaultAddress)
	for _, h := range [][]string{{"Bearer "}, {"Bearer"}, {""}, {"", "Bearer x"}, {"Bearer x"}, {"Basic x"}} {
		r := httptest.NewRequest("GET", "/v1/scans", nil)
		r.Header["Authorization"] = h
		if p, err := s.person(r); err != errNobody || p.May(Viewer) {
			t.Errorf("Authorization %q: %+v %v", h, p, err)
		}
	}
	if (Person{}).May(Viewer) || (Person{Admin: true}).May(0) || (Person{Admin: true}).May(Metrics) {
		t.Error("nobody may something, or an Admin may what has no role")
	}
}
