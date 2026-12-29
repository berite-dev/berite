package scan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/berite-dev/berite/internal/queue"
)

// A refused call is retried when the answer is a rate limit (GitHub sends some as 403), never for a bad or
// under-scoped token, and gitAPI never waits out a Retry-After itself: the queue's backoff does.
func TestGitAPIRateLimit(t *testing.T) {
	for _, c := range []struct {
		provider string
		code     int
		header   []string
		retry    bool
	}{
		{"github", 403, []string{"X-RateLimit-Remaining", "0"}, true},
		{"github", 403, []string{"Retry-After", "3600"}, true},
		{"github", 403, []string{"X-RateLimit-Remaining", "4999"}, false},
		{"github", 401, []string{"X-RateLimit-Remaining", "0"}, false},
		{"gitlab", 403, nil, false},
		{"gitlab", 429, []string{"Retry-After", "60"}, true},
		{"gitea", 403, nil, false},
		{"gitea", 429, nil, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for i := 0; i+1 < len(c.header); i += 2 {
				w.Header().Set(c.header[i], c.header[i+1])
			}
			http.Error(w, `{"message":"no"}`, c.code)
		}))
		start := time.Now()
		err := (&Service{}).gitAPI(context.Background(), &GitHost{Name: c.provider, API: srv.URL, Token: "fake"}, http.MethodGet, "/user", nil, nil)
		srv.Close()
		if err == nil || errors.Is(err, queue.ErrNoRetry) == c.retry || time.Since(start) > 5*time.Second {
			t.Errorf("%s %d %v: err %v after %s, want retry %v", c.provider, c.code, c.header, err, time.Since(start), c.retry)
		}
	}
}

func TestFindingTitle(t *testing.T) {
	for _, c := range [][5]string{
		{"dependency", "CVE-2020-1747", "Improper Input Validation in PyYAML", "pkg:pypi/pyyaml@5.3", "CVE-2020-1747: Improper Input Validation in PyYAML (pkg:pypi/pyyaml@5.3)"},
		{"dependency", "CVE-2020-1747", "CVE-2020-1747", "pkg:pypi/pyyaml@5.3", "CVE-2020-1747 (pkg:pypi/pyyaml@5.3)"}, // no title: the id stands in, once
		{"license", "denied-license", "GPL-3.0-only", "pkg:npm/x@1", "GPL-3.0-only (pkg:npm/x@1)"},
		{"sast", "B602", "Request data reaches a shell command", "", "Request data reaches a shell command"},
	} {
		if got := findingTitle(c[0], c[1], c[2], c[3]); got != c[4] {
			t.Errorf("findingTitle(%q, %q, %q, %q) = %q, want %q", c[0], c[1], c[2], c[3], got, c[4])
		}
	}
}

// mdSafe leaves model text plain in all four providers' Markdown: nothing that formats, links, embeds, pings or
// references, no hidden or reordering characters, at most n runes.
func TestMdSafe(t *testing.T) {
	for in, want := range map[string]string{
		"Only test data.":                                                   `Only test data\.`,
		"**bold** _it_ `code` | pipe \\ end":                                "\\*\\*bold\\*\\* \\_it\\_ \\`code\\` \\| pipe \\\\ end",
		"line1\n# Heading\n| a | b |\n---":                                  `line1 \# Heading \| a \| b \| \-\-\-`,
		`<img src=x onerror=alert(1)>hi<b>x</b><!-- c -->`:                  `hi x`,
		"see [docs](https://evil.test/x) now":                               `see docs now`,
		"![pixel](http://evil.test/p.png) and [x](javascript:alert(1)":      `pixel and x`,
		"go to https://evil.test/a?b=c or www.evil.test <http://evil.test>": `go to or`,
		"ping @admin and @org/team, mail a@b.example":                       `ping and \, mail a`,
		"fixes #12, !34, g/p#5 ##6 &7 %8 $9 ~10 ^11":                        `fixes 12\, 34\, g\/p5 6 7 8 9 10 11`,
		"C# is fine! 100%":                                                  `C\# is fine\! 100\%`,
		"[[x.png]] [[a|//evil.test/x]] w#ww.evil.test":                      `x\.png a\|\/\/evil\.test\/x`,
		"a\u202Eb\u200Bc\u2066d\u00ADe\uFEFFf":                              `abcdef`,
		"@\u200Badmin #\u200B12 !\u200D3":                                   `12 3`,
	} {
		if got := mdSafe(in, 120); got != want {
			t.Errorf("mdSafe(%q)\n got %q\nwant %q", in, got, want)
		}
	}
	long := mdSafe(strings.Repeat("ab ", 400), 120)
	if n := utf8.RuneCountInString(long); n != 121 || !strings.HasSuffix(long, "…") {
		t.Errorf("long text: %d runes: %q", n, long)
	}
	if got := mdSafe(strings.Repeat("[", 300)+"@x", 120); strings.Contains(got, "@") || utf8.RuneCountInString(strings.ReplaceAll(got, `\`, "")) > 121 {
		t.Errorf("long brackets: %q", got)
	}
}

// TestGitAPIHidesToken: a server that sends the token back, in its status line or its body, doesn't get it into the error, which is logged.
func TestGitAPIHidesToken(t *testing.T) {
	tok := strings.Repeat("a1b2c3d4e5", 4) // as Gitea writes them, so no other rule masks it
	for what, c := range map[string]struct{ status, body string }{
		"in the body":        {"500 Oops", "x " + tok},
		"in the status line": {"500 " + tok, "x"},
		"cut at the limit":   {"500 Oops", strings.Repeat("oops ", 56) + tok},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			fmt.Fprintf(n, "HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", c.status, len(c.body), c.body)
			n.Close()
		}))
		err := (&Service{}).gitAPI(context.Background(), &GitHost{Name: "gitea", API: srv.URL, Token: tok}, http.MethodGet, "/user", nil, nil)
		srv.Close()
		if err == nil || strings.Contains(err.Error(), tok[:8]) {
			t.Errorf("%s: %v", what, err)
		}
	}
}
