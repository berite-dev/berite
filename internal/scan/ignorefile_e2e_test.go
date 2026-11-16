package scan

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestIgnoreFileE2E (D60): a path scan with the real scanners and a .beriteignore at its root. Bandit's findings under
// fixtures/ are ignored with reason ignore_file and note "fixtures/ (line 2)", the same issue in src/ stays open, the
// secret under fixtures/ stays open (never ignored by the file), "**" is a coverage gap and not applied. Without the
// file the next scan reopens them. Needs what TestSASTScanE2E needs.
func TestIgnoreFileE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["bandit"], s.Images["gosec"] = os.Getenv("BERITE_BANDIT_IMAGE"), os.Getenv("BERITE_GOSEC_IMAGE")
	app := filepath.Join(root, "app")
	key := make([]byte, 16)
	rand.Read(key)
	for i := range key {
		key[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[key[i]%32]
	}
	// Bandit fixture (B602, shell=True on purpose), only ever written into the test's temp dir.
	code := []byte("import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n")
	for name, body := range map[string][]byte{
		"fixtures/vuln.py":   code,
		"fixtures/config.py": []byte("aws_access_key_id = \"AKIA" + string(key) + "\"\n"), // fake, made at run time
		"src/app.py":         code,
		"src/util.py":        []byte("X = 1\n"), // D60-03: fixtures/ must stay under half of the tree's files
		"src/lib.py":         []byte("Y = 2\n"),
		"README.md":          []byte("# app\n"),
		ignoreName:           []byte("# test fixtures\nfixtures/\n**\n"),
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(app, name)), 0o700)
		os.WriteFile(filepath.Join(app, name), body, 0o600)
	}
	type item struct {
		Asset, Kind, File, Status string
		Reason                    *string `json:"ignored_reason"`
		Note                      *string `json:"ignored_note"`
	}
	findings := func() (out []item) {
		var list struct{ Findings []item }
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&status=all").Body.Bytes(), &list)
		for _, f := range list.Findings {
			if f.Asset == app {
				out = append(out, f)
			}
		}
		return out
	}

	sc := runScan(t, ctx, s, app, false)
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	var ig []coverageGap
	for _, g := range gaps {
		if g.Check == "ignore_file" {
			ig = append(ig, g)
		}
	}
	var ignored, secretOpen, srcOpen int
	for _, f := range findings() {
		switch {
		case f.Kind == "secret" && f.File == "fixtures/config.py" && f.Status == "open":
			secretOpen++
		case f.Kind == "sast" && strings.HasPrefix(f.File, "fixtures/") && f.Status == "ignored" && *f.Reason == "ignore_file" && *f.Note == "fixtures/ (line 2)":
			ignored++
		case f.Kind == "sast" && f.File == "src/app.py" && f.Status == "open":
			srcOpen++
		case strings.HasPrefix(f.File, "fixtures/") && f.Status != "ignored":
			t.Errorf("not ignored: %+v", f)
		}
	}
	var sum struct{ Patterns, Ignored, Gaps int }
	json.Unmarshal(sc.IgnoreFile, &sum)
	if sc.Status != "done" || ignored == 0 || secretOpen != 1 || srcOpen != ignored || sum.Patterns != 1 || sum.Ignored != ignored || sum.Gaps != 1 ||
		len(ig) != 1 || ig[0].Examples[0] != "line 3: ** (100 % of files)" || *sc.Findings != srcOpen+1 {
		t.Fatalf("scan 1: %s, %d ignored, %d secret open, %d src open, ignore_file %s, gaps %s, %d open",
			sc.Status, ignored, secretOpen, srcOpen, sc.IgnoreFile, sc.CoverageGaps, *sc.Findings)
	}
	t.Logf("scan 1: %d open, %d ignored by .beriteignore, ignore_file %s", *sc.Findings, ignored, sc.IgnoreFile)

	// No file: the next scan reopens them (not new); ignore_file is null.
	os.Remove(filepath.Join(app, ignoreName))
	sc2 := runScan(t, ctx, s, app, false)
	open := 0
	for _, f := range findings() {
		if f.Status == "ignored" {
			t.Errorf("still ignored: %+v", f)
		}
		if f.Status == "open" {
			open++
		}
	}
	if sc2.Status != "done" || *sc2.Findings != open || *sc2.Findings != *sc.Findings+ignored || *sc2.NewFindings != 0 || string(sc2.IgnoreFile) != "null" {
		t.Errorf("scan 2: %+v %s, %d open", sc2, sc2.IgnoreFile, open)
	}

	// D60-06: in a git work tree a tracked-only scan reads the tracked copy, so an untracked .beriteignore does nothing;
	// once committed it applies.
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git on the host:", err)
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command(gitBin, args...)
		cmd.Dir, cmd.Env = app, []string{"HOME=" + root, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t",
			"GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-q", "-m", "app")
	os.WriteFile(filepath.Join(app, ignoreName), []byte("fixtures/\n"), 0o600)
	if sc3 := runScan(t, ctx, s, app, false); sc3.Status != "done" || string(sc3.IgnoreFile) != "null" || *sc3.Findings != open {
		t.Errorf("scan 3 (untracked .beriteignore): %s %s, %d open, want null and %d", sc3.Status, sc3.IgnoreFile, *sc3.Findings, open)
	}
	git("add", ignoreName)
	git("commit", "-q", "-m", "ignore")
	if sc4 := runScan(t, ctx, s, app, false); sc4.Status != "done" || string(sc4.IgnoreFile) != fmt.Sprintf(`{"gaps":0,"ignored":%d,"patterns":1}`, ignored) {
		t.Errorf("scan 4 (tracked .beriteignore): %s %s", sc4.Status, sc4.IgnoreFile)
	}
}
