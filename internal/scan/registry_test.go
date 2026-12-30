package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The BERITE_SCAN_REGISTRY_* settings: what a line may look like, and that a bad value stops the start with a message
// that names the setting and never repeats the value.
func TestRegistrySettings(t *testing.T) {
	const url = "https://Harbor.Example.com"
	r, err := NewRegistry(envOf("BERITE_SCAN_REGISTRY_URL", url+":443/", "BERITE_SCAN_REGISTRY_IMAGES", " tools/app:stable, tools/api:v2.*,\n team/a/b_c:1.?-rc,tools/app:stable,"))
	want := []string{"harbor.example.com/tools/app:stable", "harbor.example.com/tools/api:v2.*", "harbor.example.com/team/a/b_c:1.?-rc"}
	if err != nil || !slices.Equal(r.images(), want) || r.URL != "https://harbor.example.com:443" {
		t.Errorf("%v %q %q, want %q", err, r.URL, r.images(), want)
	}
	if r, err := NewRegistry(envOf()); err != nil || r.URL != "" || len(r.images()) != 0 {
		t.Errorf("nothing set: %+v %v", r, err)
	}
	line := func(n int) string { return fmt.Sprintf("tools/app%d:stable", n) }
	var many []string
	for i := range 101 {
		many = append(many, line(i))
	}
	if r, err := NewRegistry(envOf("BERITE_SCAN_REGISTRY_URL", url, "BERITE_SCAN_REGISTRY_IMAGES", strings.Join(many[:100], ","))); err != nil || len(r.images()) != 100 {
		t.Errorf("100 lines: %d %v", len(r.images()), err)
	}
	if r, err := NewRegistry(envOf("BERITE_SCAN_REGISTRY_URL", url, "BERITE_SCAN_REGISTRY_IMAGES", "web:v1")); err != nil || !slices.Equal(r.images(), []string{"harbor.example.com/web:v1"}) {
		t.Errorf("an image without a project: %q %v", r.images(), err)
	}
	for name, c := range map[string]struct{ url, images, want string }{
		"101 lines":            {url, strings.Join(many, ","), "BERITE_SCAN_REGISTRY_IMAGES: at most 100"},
		"no tag":               {url, "tools/ok:1,secret/app", "BERITE_SCAN_REGISTRY_IMAGES: line 2 names no tag"},
		"no image":             {url, "/secret:1", "BERITE_SCAN_REGISTRY_IMAGES: line 1"},
		"upper case":           {url, "tools/Secret:1", "BERITE_SCAN_REGISTRY_IMAGES: line 1"},
		"an address":           {url, "https://harbor.example.com/tools/secret:1", "BERITE_SCAN_REGISTRY_IMAGES: line 1"},
		"Harbor's name":        {url, "harbor.example.com/tools/secret:1", "BERITE_SCAN_REGISTRY_IMAGES: line 1"},
		"a digest":             {url, "tools/secret@sha256:" + strings.Repeat("0", 64), "BERITE_SCAN_REGISTRY_IMAGES: line 1"},
		"an option":            {url, "-secret/app:1", "BERITE_SCAN_REGISTRY_IMAGES: line 1"},
		"a class in a pattern": {url, "tools/secret:v[0-9]", "BERITE_SCAN_REGISTRY_IMAGES: line 1"},
		"too long":             {url, "tools/secret" + strings.Repeat("a", 250) + ":1", "BERITE_SCAN_REGISTRY_IMAGES: line 1"},
		"images only":          {"", "tools/secret:1", "BERITE_SCAN_REGISTRY_IMAGES needs BERITE_SCAN_REGISTRY_URL"},
		"http":                 {"http://secret.example.com", "tools/app:1", "BERITE_SCAN_REGISTRY_URL"},
		"login in the address": {"https://secret:secret@harbor.example.com", "tools/app:1", "BERITE_SCAN_REGISTRY_URL"},
	} {
		_, err := NewRegistry(envOf("BERITE_SCAN_REGISTRY_URL", c.url, "BERITE_SCAN_REGISTRY_IMAGES", c.images))
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(strings.ToLower(err.Error()), "secret") {
			t.Errorf("%s: %v, want %q and not the value", name, err, c.want)
		}
	}

	ca := filepath.Join(t.TempDir(), "ca.pem") // no certificate in it
	os.WriteFile(ca, []byte("secret"), 0o600)
	for name, c := range map[string]struct {
		env  []string
		want string // "" = accepted
	}{
		"nothing":     {nil, ""},
		"whole login": {[]string{"BERITE_SCAN_REGISTRY_URL", url, "BERITE_SCAN_REGISTRY_USER", "robot$secret", "BERITE_SCAN_REGISTRY_PASSWORD", "secret1"}, ""},
		"no password": {[]string{"BERITE_SCAN_REGISTRY_URL", url, "BERITE_SCAN_REGISTRY_USER", "robot$secret"}, "BERITE_SCAN_REGISTRY_USER and BERITE_SCAN_REGISTRY_PASSWORD"},
		"no user":     {[]string{"BERITE_SCAN_REGISTRY_URL", url, "BERITE_SCAN_REGISTRY_PASSWORD", "secret1"}, "BERITE_SCAN_REGISTRY_USER and BERITE_SCAN_REGISTRY_PASSWORD"},
		"no address":  {[]string{"BERITE_SCAN_REGISTRY_USER", "robot$secret", "BERITE_SCAN_REGISTRY_PASSWORD", "secret1"}, "need BERITE_SCAN_REGISTRY_URL"},
		"CA alone":    {[]string{"BERITE_SCAN_REGISTRY_CA_FILE", ca}, "need BERITE_SCAN_REGISTRY_URL"},
		"bad CA":      {[]string{"BERITE_SCAN_REGISTRY_URL", url, "BERITE_SCAN_REGISTRY_CA_FILE", ca}, "BERITE_SCAN_REGISTRY_CA_FILE"},
		"bad proxy":   {[]string{"BERITE_SCAN_REGISTRY_URL", url, "BERITE_FETCH_PROXY", "https://secret:3128/x"}, "BERITE_FETCH_PROXY"},
	} {
		r, err := NewRegistry(envOf(c.env...))
		if err != nil {
			t.Fatal(err)
		}
		err = RegistryLogin(envOf(c.env...), &r)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "secret")) {
			t.Errorf("%s: %v, want %q and not the value", name, err, c.want)
		}
		if name == "whole login" && (r.user != "robot$secret" || r.password != "secret1") {
			t.Error("the login is not kept as written")
		}
	}
}

// The program's answer for a good image: both digest kinds Harbor can list are taken, anything else is an error.
func TestParseFetch(t *testing.T) {
	sha256, sha512 := "sha256:"+strings.Repeat("a", 64), "sha512:"+strings.Repeat("b", 128)
	for _, c := range []struct {
		digest, known, more string
		ok                  bool
	}{
		{sha256, "", "", true},
		{sha512, "", "", true},
		{sha512, sha512, `,"unchanged":true`, true},
		{sha512, sha512, "", false}, // downloaded although it is the known one
		{sha256, sha512, `,"unchanged":true`, false},
		{"sha512:" + strings.Repeat("b", 64), "", "", false},
		{"md5:" + strings.Repeat("b", 32), "", "", false},
		{strings.ToUpper(sha256), "", "", false},
		{sha256, "", `,"size":-1`, false},
		{sha256, "", `,"size":"9"`, false},
		{sha256, "", `,"pushed_at":"yesterday"`, false},
	} {
		a, err := parseFetch([]byte(`{"tag":"v2.7","digest":"`+c.digest+`"`+c.more+"}\n"), "tools/api:v2.*", c.known)
		if (err == nil) != c.ok || c.ok && a.Digest != c.digest {
			t.Errorf("%s, known %q%s: %+v %v", c.digest, c.known, c.more, a, err)
		}
	}
	// Gitea and Forgejo keep tags in lower case, whatever the line says; any other tag is still an odd answer
	for _, c := range []struct {
		line, tag string
		ok        bool
	}{{"tools/api:V2.*", "v2.7", true}, {"tools/api:V2.*", "V2.7", true}, {"tools/api:v2.*", "V2.7", false}, {"tools/api:V2.*", "v3.0", false}} {
		if _, err := parseFetch([]byte(`{"tag":"`+c.tag+`","digest":"`+sha256+`"}`), c.line, ""); (err == nil) != c.ok {
			t.Errorf("%s, tag %s: %v", c.line, c.tag, err)
		}
	}
}

// A password with two spaces or a hidden character in it is hidden too: the text is cleaned before it is searched.
func TestRegistrySaySpaces(t *testing.T) {
	r := &Registry{user: "robot$a", password: "two  spaces	here\u200b!"}
	if got := r.say("no: " + r.password); got != "no: [redacted]" {
		t.Error(got)
	}
	// `aws ecr get-login-password` goes with the user AWS, so many will try it: the message about it must stay whole
	aws := &Registry{user: "AWS", password: "made-up"}
	if got := aws.say("AWS ECR needs an access key, not made-up"); got != "AWS ECR needs an access key, not [redacted]" {
		t.Error(got)
	}
}
