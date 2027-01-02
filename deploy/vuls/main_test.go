package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// A trimmed database has Microsoft's part and every entry its vulnerabilities name, also through another system's root;
// what only other systems need stays out. A database of another layout is an error, never an empty copy.
func TestTrim(t *testing.T) {
	dir := t.TempDir()
	make := func(name string, entries ...string) string {
		db, err := bolt.Open(filepath.Join(dir, name), 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		c := copier{dst: db}
		for _, e := range entries {
			p := strings.SplitN(e, " ", 2)
			path := strings.Split(p[0], "/")
			if err := c.put([]byte(path[len(path)-1]), []byte(p[1]), path[:len(path)-1]...); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return db.Path()
	}
	tables := []string{"metadata/db {}", "datasource/a {}", "cwe/CWE-1 {}", "capec/1 {}", "attack/T1 {}"}
	data := append(tables, "microsoft/detection/CVE-1 {}", "microsoft/kb/5000001 {}", "debian:12/detection/CVE-9 {}",
		`vulnerability/root/CVE-1 {"advisories":["ADV-1"],"vulnerabilities":["CVE-1"]}`,
		`vulnerability/root/DSA-1 {"advisories":["DSA-1"],"vulnerabilities":["CVE-1"]}`,
		`vulnerability/root/CVE-9 {"vulnerabilities":["CVE-9"]}`,
		`vulnerability/vulnerability/CVE-1 {"nvd":{"CVE-1":[]},"debian":{"DSA-1":[]}}`, `vulnerability/vulnerability/CVE-9 {}`,
		"vulnerability/advisory/ADV-1 {}", "vulnerability/advisory/DSA-1 {}", "vulnerability/advisory/DSA-9 {}")
	to := filepath.Join(dir, "small.db")
	n, err := trim(make("full.db", data...), to)
	if err != nil || n != 1 {
		t.Fatalf("%d, %v", n, err)
	}
	db, err := bolt.Open(to, 0o400, &bolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got []string
	var walk func(b *bolt.Bucket, path string) error
	walk = func(b *bolt.Bucket, path string) error {
		return b.ForEach(func(k, v []byte) error {
			if v == nil {
				return walk(b.Bucket(k), path+string(k)+"/")
			}
			got = append(got, path+string(k)+" "+string(v))
			return nil
		})
	}
	db.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(k []byte, b *bolt.Bucket) error { return walk(b, string(k)+"/") })
	})
	want := slices.DeleteFunc(slices.Clone(data), func(e string) bool { return strings.Contains(e, "-9 ") })
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	for i, entries := range [][]string{tables, append(slices.Clone(tables), "microsoft/detection/CVE-1 {}"), data[1:]} {
		if _, err := trim(make(fmt.Sprintf("bad%d.db", i), entries...), filepath.Join(dir, fmt.Sprintf("out%d.db", i))); err == nil {
			t.Errorf("layout %d was taken", i)
		}
	}
}

func TestRead(t *testing.T) {
	a, err := read(strings.NewReader(`[{"release":"Windows Server 2022","errors":null,"scannedCves":{
		"CVE-2":{"windowsKBFixedIns":["KB2","KB1"],"cveContents":{"microsoft":[{"title":"T","cvss3Severity":"HIGH","sourceLink":"https://x"}]}},
		"ADV1":{"windowsKBFixedIns":null,"cveContents":{}}}}]`))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := fmt.Sprintf("%+v", *a), "{Release:Windows Server 2022 Vulns:[{ID:ADV1 Title: Severity: URL: KBs:[]} {ID:CVE-2 Title:T Severity:high URL:https://x KBs:[KB1 KB2]}]}"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	for _, bad := range []string{`[]`, `{}`, `[{"errors":["x"]}]`} {
		if _, err := read(strings.NewReader(bad)); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
}
