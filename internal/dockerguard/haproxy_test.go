package dockerguard

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestHAProxyAPIRule: the api's socket filter (deploy/docker-proxy/haproxy.cfg) passes only a GET image inspect.
func TestHAProxyAPIRule(t *testing.T) {
	b, err := os.ReadFile("../../deploy/docker-proxy/haproxy.cfg")
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(b)
	if !strings.Contains(cfg, "\n    http-request deny deny_status 403 unless get inspect !dotseg\n") {
		t.Fatal("the api frontend's deny rule changed: update the cases below with it")
	}
	acl := func(name string) *regexp.Regexp {
		m := regexp.MustCompile(`\n    acl ` + name + ` path -m reg (\S+)\n`).FindStringSubmatch(cfg)
		if m == nil {
			t.Fatalf("acl %s not found", name)
		}
		return regexp.MustCompile(m[1])
	}
	inspect, dotseg := acl("inspect"), acl("dotseg")
	for path, want := range map[string]bool{
		"/v1.45/images/alpine:3.20/json":                                          true,
		"/v1.45/images/berite-gitleaks:8.30.1-b1/json":                            true,
		"/v1.45/images/ghcr.io/google/osv-scanner:v2.7.0@sha256:" + sha + "/json": true,
		"/v1.45/images/a/../../build/json":                                        false,
		"/v1.45/images/a/./json":                                                  false,
		"/v1.45/images/a/../json":                                                 false,
		"/v1.45/images/a%2F..%2F..%2Fbuild/json":                                  false,
		"/V1.45/images/alpine/json":                                               false,
		"/v1.44/images/alpine/json":                                               false,
		"/images/alpine/json":                                                     false,
		"/v1.45//images/alpine/json":                                              false,
		"/v1.45/images//alpine/json":                                              false,
		"/v1.45/images/alpine/json/":                                              false,
		"/v1.45/images/sha256:" + sha + "/get":                                    false,
		"/v1.45/images/alpine/get":                                                false,
		"/v1.45/images/json":                                                      false,
		"/v1.45/containers/x/json":                                                false,
	} {
		if got := inspect.MatchString(path) && !dotseg.MatchString(path); got != want {
			t.Errorf("%s: passes %v, want %v", path, got, want)
		}
	}
}
