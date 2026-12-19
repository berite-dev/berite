package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestSyftOOMScanE2E: a jar whose MANIFEST.MF inflates to 2 GiB (a jar bomb) gets Syft killed at
// its memory limit. The scan still ends done: the secret, SAST and IaC results are kept, dependencies and licenses
// are one blind "." gap each, and the earlier lodash findings stay open (nothing fixed). Needs DATABASE_URL,
// BERITE_VULNDB_DIR, Docker and the scanner images.
func TestSyftOOMScanE2E(t *testing.T) {
	s, ctx, app, sc := oomApp(t)
	before := scanByKind(sc)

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
	after := scanByKind(sc2)
	if sc2.Status != "done" || *sc2.FixedFindings != 0 || !blind["vulnerabilities"] || !blind["licenses"] ||
		fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("jar bomb: %+v gaps %s, by kind %v, before %v", sc2, sc2.CoverageGaps, after, before)
	}
}

// oomApp scans a folder with a dependency, a secret, a code and an IaC finding once and returns it and that scan.
func oomApp(t *testing.T) (*Service, context.Context, string, scanRow) {
	t.Helper()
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
	sc := runScan(t, ctx, s, app, true)
	if by := scanByKind(sc); sc.Status != "done" || by["dependency"] == 0 || by["license"] == 0 || by["secret"] != 1 || by["sast"] == 0 || by["iac"] == 0 {
		t.Fatalf("first scan: %+v %s", sc, sc.ByKind)
	}
	return s, ctx, app, sc
}

func scanByKind(sc scanRow) map[string]int {
	var by map[string]int
	json.Unmarshal(sc.ByKind, &by)
	return by
}

// TestGitleaksOOMScanE2E: a file of 50,000 tokens under a ~2.7 KB path gets Gitleaks killed at its (lowered) memory
// limit. The scan still ends done with the other scanners' results, Gitleaks' are left out with one blind secrets
// gap, and the secret in the file deleted meanwhile stays open (nothing fixed). Needs DATABASE_URL,
// BERITE_VULNDB_DIR, Docker and the scanner images.
func TestGitleaksOOMScanE2E(t *testing.T) {
	s, ctx, app, sc := oomApp(t)
	before := scanByKind(sc)
	os.Remove(filepath.Join(app, "config.env"))
	deep := filepath.Join(app, strings.Repeat(strings.Repeat("d", 250)+"/", 11))
	os.MkdirAll(deep, 0o700)
	var b strings.Builder
	for range 50_000 {
		b.WriteString("token = ghp_" + randFrom(alnum, 36) + "\n")
	}
	os.WriteFile(filepath.Join(deep, "many.txt"), []byte(b.String()), 0o600)
	defer func(m int64) { gitleaks.memory = m }(gitleaks.memory)
	gitleaks.memory = 64 << 20

	sc2 := runScan(t, ctx, s, app, true)
	var gaps []coverageGap
	json.Unmarshal(sc2.CoverageGaps, &gaps)
	blind := slices.ContainsFunc(gaps, func(g coverageGap) bool {
		return g.File == "." && g.Check == "secrets" && g.Reason == "Gitleaks"+secretsOOMReason
	})
	after := scanByKind(sc2)
	var open int
	s.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status = 'open') FROM finding WHERE asset = $1 AND kind = 'secret'`, app).Scan(&open)
	if sc2.Status != "done" || sc2.FixedFindings == nil || *sc2.FixedFindings != 0 || !blind || open != 1 || fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("token file: %+v gaps %s, by kind %v, before %v, open secrets %d", sc2, sc2.CoverageGaps, after, before, open)
	}
}
