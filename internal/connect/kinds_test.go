package connect

import (
	"strings"
	"testing"
)

func TestAddress(t *testing.T) {
	for raw, want := range map[string]string{
		"https://gitlab.example.org": "https://gitlab.example.org", "https://GitLab.Example.org/": "https://gitlab.example.org", "HTTPS://gitlab.example.org:443": "https://gitlab.example.org",
		"https://gitlab.example.org:8443": "https://gitlab.example.org:8443", "https://gitlab.example.org:": "https://gitlab.example.org", "https://git": "https://git",
		// private addresses are where a company's own server lives
		"https://10.0.0.5": "https://10.0.0.5", "https://192.168.1.10:3000": "https://192.168.1.10:3000", "https://172.16.0.1": "https://172.16.0.1", "https://100.64.0.1": "https://100.64.0.1",
		// a taken-over api finds another name for the same address, so these only would get in the way
		"https://gitea.berite.svc.cluster.local": "https://gitea.berite.svc.cluster.local", "https://kubernetes.default.svc": "https://kubernetes.default.svc",
		"https://localhost.example.org": "https://localhost.example.org", "https://127.example.org": "https://127.example.org", "https://1.0x7fgit": "https://1.0x7fgit",
	} {
		if got, err := gitAddress(raw); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", raw, got, err, want)
		}
		if got, err := gitAddress(want); err != nil || got != want {
			t.Errorf("%s, what was saved, is refused or changes: %q %v", want, got, err)
		}
	}
	for text, all := range map[string][]string{
		"the machine Berite runs on": {"localhost", "LocalHost", "a.localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "127.0.0.1", "127.255.255.254", "0.0.0.0", "0.0.0.1", "0.1.2.3",
			"169.254.169.254", "169.254.0.1", "localhost:8443", "127.0.0.1:8443"},
		"four plain numbers": {"127.1", "127.0.1", "0x7f.1", "0x7f.0.0.1", "0X7F.0.0.1", "0x7f000001", "2130706433", "017700000001", "0177.0.0.1", "0177.1", "127.0.0.01", "127.0.0.0x1", "0", "0x0", "0x", "00", "0.0",
			"0xa9fea9fe", "2852039166", "169.254.43518", "0251.0376.0251.0376", "256.0.0.1", "1.2.3.4.5", "10.5", "x.1"},
		"IPv6 doesn't work":       {"[::1]", "[::]", "[::1]:8443", "[0:0:0:0:0:0:0:1]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::127.0.0.1]", "[fe80::1]", "[fe80::1%25eth0]", "[::ffff:169.254.169.254]", "[64:ff9b::7f00:1]", "[2001:db8::1]"},
		"port 80, 3128 or 10250":  {"gitlab.example.org:80", "gitlab.example.org:3128", "gitlab.example.org:10250", "gitlab.example.org:080", "10.0.0.5:10250"},
		"the port must be":        {"gitlab.example.org:0", "gitlab.example.org:65536", "gitlab.example.org:99999999999999999999"},
		"letters, digits, . and ": {"localhost.", "127.0.0.1.", ".example.org", "１２７.0.0.1", "127。0。0。1", "gitlab_1.example.org", strings.Repeat("a.", 126) + "org", "", "a,b", "a*b"},
		"address must be https":   {"gitlab.example.org/group", "gitlab.example.org/%2e", "gitlab.example.org?", "gitlab.example.org#", "gitlab.example.org/?x=1", "user@gitlab.example.org", "user:made-up@gitlab.example.org", "a b", "a\n", "a:b", "%31"},
		"GitHub's":                {"github.com", "GitHub.com/", "api.github.com:443"},
	} {
		for _, host := range all {
			if got, err := gitAddress("https://" + host); err == nil || got != "" && text != "GitHub's" || !strings.Contains(err.Error(), text) {
				t.Errorf("https://%s: %q %v, want %q", host, got, err, text)
			} else if strings.Contains(err.Error(), "made-up") {
				t.Errorf("https://%s: the text repeats what was typed", host)
			}
		}
	}
	for _, raw := range []string{"", "gitlab.example.org", "http://gitlab.example.org", "//gitlab.example.org", "https:gitlab.example.org", "https:///gitlab.example.org/", "ssh://gitlab.example.org", " https://gitlab.example.org", "https://::1", "https://gitlab.example.org\\@evil.example"} {
		if got, err := gitAddress(raw); err == nil {
			t.Errorf("%q: %q", raw, got)
		}
	}
	for raw, ok := range map[string]bool{"https://github.com": true, "https://GitHub.com/": true, "https://github.com:443": true, "https://github.com:8443": false, "https://api.github.com": false, "https://github.com.evil.example": false, "https://127.0.0.1": false} {
		if got, err := githubAddress(raw); (err == nil) != ok || ok && got != "https://github.com" {
			t.Errorf("%s as GitHub's: %q %v", raw, got, err)
		}
	}
}

func TestCertificates(t *testing.T) {
	ca := testCA(t)
	key := strings.ReplaceAll("-----BEGIN X-----\nAAAA\n-----END X-----\n", "X", "PRIVATE"+" KEY") // made up, and not in the file
	for what, c := range map[string][2]string{
		"none": {"", ""}, "one": {ca, ca}, "two": {ca + ca, ca + ca}, "with Windows line ends": {strings.ReplaceAll(ca, "\n", "\r\n"), ca},
		"with comments": {"# our CA\n" + ca + "# end\x00\n", ca}, "without the last line end": {strings.TrimSpace(ca), ca}, "only spaces": {" \n", ""},
	} {
		if got, err := certificates(c[0]); err != nil || got != c[1] {
			t.Errorf("%s: %v\n%s", what, err, got)
		}
	}
	for what, c := range map[string][2]string{
		"a text": {"made-up", "ca must be"}, "a key": {key, "private key"}, "a certificate and a key": {ca + key, "private key"}, "a broken key": {ca + key[:30], "private key"}, "cut off": {ca + ca[:200], "ca must be"},
		"damaged, then a good one": {strings.Replace(ca, "MIIB", "MII", 1) + ca, "ca must be"}, "no certificate inside": {"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "ca must be"},
		"something else": {strings.ReplaceAll(ca, "CERTIFICATE", "CERTIFICATE REQUEST"), "ca must be"},
	} {
		if got, err := certificates(c[0]); err == nil || got != "" || !strings.Contains(err.Error(), c[1]) || strings.Contains(err.Error(), "made-up") {
			t.Errorf("%s: %q %v", what, got, err)
		}
	}
}

func TestCheck(t *testing.T) {
	good, login := Values{"address": "https://gitlab.example.org", "ca": ""}, Values{"token": testToken}
	for what, c := range map[string]struct {
		kind            string
		settings, login Values
		text            string
	}{
		"fine":                   {"gitlab", good, login, ""},
		"no login":               {"gitea", good, Values{"token": ""}, ""},
		"an unknown kind":        {"bitbucket", good, login, "kind must be one of: gitea, github, gitlab"},
		"no kind":                {"", good, login, "kind must be"},
		"no settings":            {"gitlab", nil, login, "settings must have these fields and no other, also the empty ones: address, ca"},
		"no ca":                  {"gitlab", Values{"address": "https://gitlab.example.org"}, login, "settings must have these fields"},
		"a ca for github.com":    {"github", Values{"address": "https://github.com", "ca": ""}, login, "settings must have these fields and no other, also the empty ones: address"},
		"no login field":         {"gitlab", good, nil, "login must have these fields and no other, also the empty ones: token"},
		"the login as a field":   {"gitlab", good, Values{"token": "", testToken: ""}, "login must have these fields"},
		"null":                   {"gitlab", good, Values{"token": nil}, "must be a text"},
		"a number":               {"gitlab", good, Values{"token": 1.0}, "must be a text"},
		"a line break":           {"gitlab", good, Values{"token": testToken + "\n"}, "token must be"},
		"a space":                {"gitlab", good, Values{"token": "a b"}, "token must be"},
		"a letter outside ASCII": {"gitlab", good, Values{"token": "tökén"}, "token must be"},
		"a long one":             {"gitlab", good, Values{"token": strings.Repeat("a", 4097)}, "token must be"},
		"the login as address":   {"gitlab", Values{"address": testToken, "ca": ""}, login, "address must be https://"},
	} {
		got, err := Check(c.kind, c.settings, c.login)
		if (err == nil) != (c.text == "") || err != nil && !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: %v, want %q", what, err, c.text)
		}
		if err != nil && strings.Contains(err.Error(), testToken[:12]) {
			t.Errorf("%s: the text repeats the login", what)
		}
		if err == nil && (got.Kind != c.kind || got.Settings["address"] != "https://gitlab.example.org" || got.Login["token"] != c.login["token"]) {
			t.Errorf("%s: %+v", what, got)
		}
	}
}
