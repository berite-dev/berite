package scan

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestSyftOOMScanE2E (SEC-FA-04): a jar whose MANIFEST.MF inflates to 2 GiB (the audit's jar bomb) gets Syft killed at
// its memory limit. The scan still ends done: the secret, SAST and IaC results are kept, dependencies and licenses
// are one blind "." gap each, and the earlier lodash findings stay open (nothing fixed). Needs DATABASE_URL,
// BERITE_VULNDB_DIR, Docker and the scanner images.
func TestSyftOOMScanE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	app := filepath.Join(root, "app")
	os.Mkdir(app, 0o700)
	tok := make([]byte, 18)
	rand.Read(tok)
	for f, b := range map[string]string{
		"package.json": `{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}}`,
		"package-lock.json": `{"name":"fx","version":"1.0.0","lockfileVersion":3,"requires":true,
			"packages":{"":{"name":"fx","version":"1.0.0","license":"MIT","dependencies":{"lodash":"4.17.15"}},
			"node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}}}`,
		"config.env": fmt.Sprintf("GITHUB_TOKEN=ghp_%x\n", tok),
		"app.py":     "import subprocess\nsubprocess.call(input(), shell=True)\n",
		"Dockerfile": "FROM alpine:3.22\nRUN echo hi\n",
	} {
		os.WriteFile(filepath.Join(app, f), []byte(b), 0o600)
	}
	byKind := func(sc scanRow) map[string]int {
		var by map[string]int
		json.Unmarshal(sc.ByKind, &by)
		return by
	}
	sc := runScan(t, ctx, s, app, true)
	before := byKind(sc)
	if sc.Status != "done" || before["dependency"] == 0 || before["license"] == 0 || before["secret"] != 1 || before["sast"] == 0 || before["iac"] == 0 {
		t.Fatalf("first scan: %+v %s", sc, sc.ByKind)
	}

	f, err := os.Create(filepath.Join(app, "bomb.jar"))
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(f)
	w, _ := z.Create("META-INF/MANIFEST.MF")
	chunk := bytes.Repeat([]byte("X-Junk: "+string(bytes.Repeat([]byte("A"), 120))+"\r\n"), 8<<20/130)
	for range (2 << 30) / len(chunk) {
		w.Write(chunk)
	}
	if err := z.Close(); err != nil || f.Close() != nil {
		t.Fatal(err)
	}

	sc2 := runScan(t, ctx, s, app, true)
	var gaps []coverageGap
	json.Unmarshal(sc2.CoverageGaps, &gaps)
	blind := map[string]bool{}
	for _, g := range gaps {
		if g.File == "." && g.Reason == syftOOMReason {
			blind[g.Check] = true
		}
	}
	after := byKind(sc2)
	if sc2.Status != "done" || *sc2.FixedFindings != 0 || !blind["vulnerabilities"] || !blind["licenses"] ||
		fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("jar bomb: %+v gaps %s, by kind %v, before %v", sc2, sc2.CoverageGaps, after, before)
	}
}
