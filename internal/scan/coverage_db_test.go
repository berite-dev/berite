package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A lockfile Syft reads no package from (a merge conflict) is a gap and keeps its findings open; once it is repaired
// without the vulnerable package, they are fixed. Needs what TestDependencyScanE2E needs.
func TestBrokenLockfileE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	repo := filepath.Join(root, "app")
	os.Mkdir(repo, 0o700)
	write := func(name, s string) { os.WriteFile(filepath.Join(repo, name), []byte(s), 0o600) }
	lock := func(name, version string) string {
		return `{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"fx","version":"1.0.0","dependencies":{"` +
			name + `":"` + version + `"}},"node_modules/` + name + `":{"version":"` + version + `","resolved":"https://registry.npmjs.org/` +
			name + `/-/` + name + `-` + version + `.tgz"}}}`
	}
	write("package.json", `{"name":"fx","version":"1.0.0","dependencies":{"lodash":"4.17.15"}}`)
	write("package-lock.json", lock("lodash", "4.17.15"))
	count := func() (open, fixed int) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status = 'open'), count(*) FILTER (WHERE status = 'fixed')
			FROM finding WHERE asset = $1 AND kind IN ('dependency', 'license')`, repo).Scan(&open, &fixed); err != nil {
			t.Fatal(err)
		}
		return open, fixed
	}
	sc := runScan(t, ctx, s, repo, false)
	open, _ := count()
	if sc.Status != "done" || depCount(t, sc) < 1 {
		t.Fatalf("scan: %+v", sc)
	}

	write("package-lock.json", "<<<<<<< HEAD\n"+lock("lodash", "4.17.15")+"\n=======\n"+lock("lodash", "4.17.21")+"\n>>>>>>> fix\n")
	sc = runScan(t, ctx, s, repo, false)
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	gaps = slices.DeleteFunc(gaps, func(g coverageGap) bool { return g.Check != "vulnerabilities" }) // the lock has no license data
	if o, f := count(); sc.Status != "done" || o != open || f != 0 || *sc.FixedFindings != 0 || len(gaps) != 1 || gaps[0].File != "package-lock.json" ||
		gaps[0].Count != 1 || !strings.HasPrefix(gaps[0].Reason, "no package found in this lockfile") {
		t.Errorf("broken lockfile: %d open (want %d), %d fixed, gaps %s", o, open, f, sc.CoverageGaps)
	}

	// a release-bump merge conflicts on "version" in both files, before package.json's dependencies
	conflict := "{\n<<<<<<< HEAD\n  \"version\": \"1.0.1\",\n=======\n  \"version\": \"1.1.0\",\n>>>>>>> release\n"
	write("package.json", conflict+`"dependencies": {"lodash": "4.17.15"}}`)
	write("package-lock.json", conflict+`"lockfileVersion": 3, "packages": {}}`)
	sc = runScan(t, ctx, s, repo, false)
	json.Unmarshal(sc.CoverageGaps, &gaps)
	gaps = slices.DeleteFunc(gaps, func(g coverageGap) bool { return g.Check != "vulnerabilities" })
	if o, f := count(); sc.Status != "done" || o != open || f != 0 || len(gaps) != 1 || gaps[0].File != "package-lock.json" {
		t.Errorf("both files conflicted: %d open (want %d), %d fixed, gaps %s", o, open, f, sc.CoverageGaps)
	}

	write("package.json", `{"name":"fx","version":"1.0.0","dependencies":{"is-number":"7.0.0"}}`)
	write("package-lock.json", lock("is-number", "7.0.0"))
	sc = runScan(t, ctx, s, repo, false)
	if o, f := count(); sc.Status != "done" || o != 0 || f != open || strings.Contains(string(sc.CoverageGaps), "vulnerabilities") {
		t.Errorf("repaired lockfile: %d open, %d fixed (want %d), gaps %s", o, f, open, sc.CoverageGaps)
	}
}
