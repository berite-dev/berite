package scan

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// TestNormImage: image refs that reach the Docker API URL are the distribution grammar or an image ID; an
// untagged name gets :latest; anything with a path trick, a query or upper case in the name is refused.
func TestNormImage(t *testing.T) {
	id := "sha256:" + fmt.Sprintf("%064x", 1)
	for in, want := range map[string]string{
		"alpine": "alpine:latest", "alpine:3.20.3": "alpine:3.20.3", "node:14.15.0-alpine3.12": "node:14.15.0-alpine3.12",
		"library/alpine": "library/alpine:latest", "ghcr.io/owner/app:v1": "ghcr.io/owner/app:v1",
		"localhost:5000/team/app": "localhost:5000/team/app:latest", "registry.example.com:5000/a/b:1": "registry.example.com:5000/a/b:1",
		"alpine@" + id: "alpine@" + id, "alpine:3@" + id: "alpine:3@" + id, id: id, " alpine:3 ": "alpine:3",
	} {
		if got, ok := normImage(in); !ok || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "Alpine", "../alpine", "alpine/../x", "alpine?x=1", "alpine#x", "alpine:tag/x", "/alpine", "alpine//x",
		"alpine:", "-alpine", "alpine:" + string(make([]byte, 200)), "a b", "alpine%2F..", "alpine@sha256:abc"} {
		if got, ok := normImage(in); ok {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

// TestParseGovulncheck: a real govulncheck v1.9.0 -format json stream (a tree vendoring x/text v0.3.5): the
// vuln whose function is called is true under its GO id and both aliases; one only imported (package level) is false;
// one govulncheck lists in the DB but not as a finding has no verdict.
func TestParseGovulncheck(t *testing.T) {
	f, err := os.Open("testdata/govulncheck.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := parseGovulncheck(f)
	if err != nil {
		t.Fatal(err)
	}
	x := "golang.org/x/text\x00"
	for k, want := range map[string]bool{x + "GO-2021-0113": true, x + "CVE-2021-38561": true, x + "GHSA-ppp9-7jff-5vj2": true,
		x + "GO-2022-1059": false, x + "CVE-2022-32149": false, x + "GO-2026-5970": false} {
		if v, ok := got[k]; !ok || v != want {
			t.Errorf("%q: %v %v, want %v", k, v, ok, want)
		}
	}
	if _, ok := got[x+"GO-2020-0015"]; ok {
		t.Error("GO-2020-0015 (in the DB output, no finding) must have no verdict")
	}
	if _, ok := got["example.com/vend\x00GO-2021-0113"]; ok {
		t.Error("the verdict belongs to the vulnerable module, not the caller")
	}
	if goModule("pkg:golang/golang.org/x/text@v0.3.5") != "golang.org/x/text" || goModule("pkg:golang/stdlib@1.22.0") != "stdlib" ||
		goModule("pkg:golang/github.com/a/b%2Fc@v1?type=module") != "github.com/a/b/c" || goModule("pkg:npm/x@1") != "" {
		t.Error("goModule")
	}
}

// swapIn replaces the data, also the first time and after a run that stopped with a .old left; without new data the old stays.
func TestSwapIn(t *testing.T) {
	dir := t.TempDir()
	put := func(name, data string) {
		os.MkdirAll(filepath.Join(dir, name, "sub"), 0o700)
		os.WriteFile(filepath.Join(dir, name, "sub", "f"), []byte(data), 0o600)
	}
	for i, prepare := range []func(){func() {}, func() {}, func() { put("db.old", "stale") }} {
		want := strconv.Itoa(i)
		put("db.new", want)
		prepare()
		if err := swapIn(dir, "db"); err != nil {
			t.Fatal(err)
		}
		ents, _ := os.ReadDir(dir)
		if b, _ := os.ReadFile(filepath.Join(dir, "db", "sub", "f")); string(b) != want || len(ents) != 1 {
			t.Errorf("swap %d: %q and %v, want %q alone", i, b, ents, want)
		}
	}
}

// TestUnzipGoVulnDB: only index/ and ID/GO-… JSON entries are unpacked; a path trick or any other file fails.
func TestUnzipGoVulnDB(t *testing.T) {
	mk := func(names ...string) string {
		p := filepath.Join(t.TempDir(), "db.zip")
		f, _ := os.Create(p)
		z := zip.NewWriter(f)
		for _, n := range names {
			w, _ := z.Create(n)
			w.Write([]byte("{}"))
		}
		z.Close()
		f.Close()
		return p
	}
	ok := mk("index/db.json", "index/modules.json", "ID/GO-2021-0113.json", "ID/")
	dst := t.TempDir()
	if err := unzipGoVulnDB(ok, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "ID", "GO-2021-0113.json")); err != nil {
		t.Error(err)
	}
	for _, bad := range [][]string{{"index/db.json", "../x.json"}, {"index/db.json", "ID/../../x.json"}, {"index/db.json", "ID/x.sh"},
		{"/etc/x.json"}, {"ID/GO-2021-0113.json"}} {
		if err := unzipGoVulnDB(mk(bad...), t.TempDir()); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
