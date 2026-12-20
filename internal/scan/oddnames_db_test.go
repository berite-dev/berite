package scan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A tracked file named in Latin-1 (caf\xe9.py) and a package.json key with a NUL byte reach the scan's last save as
// a tracked path, a blind path and a gap example: Postgres refuses invalid UTF-8 in text and \u0000 in jsonb, so
// every scan of such a repo failed. Through the worker role, as the worker saves them.
func TestOddNamesSave(t *testing.T) {
	prefix := "/oddnames-" + randHex(4)
	owner, ctx := vexDB(t, prefix)
	s := &Service{Pool: rolePool(t, ctx, "berite_worker")}
	asset := prefix + "/app"
	var old, id int64
	for _, p := range []*int64{&old, &id} {
		if err := owner.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'gitleaks', 'running') RETURNING id`, asset).Scan(p); err != nil {
			t.Fatal(err)
		}
	}
	// as a scanner reports that file (JSON can't carry the byte: U+FFFD), last seen by an earlier scan
	for _, f := range []string{"caf\uFFFD.py", "gone.py"} {
		if _, err := owner.Pool.Exec(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, severity, last_seen_scan_id)
			VALUES ($1, $2, 'secret', 'gitleaks', 'r', 'r', $3, 'high', $4)`, prefix+randHex(4), asset, f, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.keepOpen(ctx, id, asset, map[string][]string{"gitleaks": {"caf\xe9.py"}}); err != nil {
		t.Errorf("keepOpen: %v", err)
	}
	gaps := []coverageGap{{File: "w\xe9b/package.json", Check: "vulnerabilities", Ecosystem: "npm", Count: 1, Examples: []string{"a\x00b"}, Reason: uncheckedReason}}
	src := t.TempDir()
	for _, f := range []string{"caf\xe9.py", "gone.py"} {
		os.WriteFile(filepath.Join(src, f), []byte("x"), 0o600)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}} {
		git := exec.Command("git", args...)
		git.Dir, git.Env = src, append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := git.CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
	}
	root, _ := os.OpenRoot(src)
	defer root.Close()
	tracked, err := copyTracked(root, filepath.Join(t.TempDir(), "src"), false, 300_000, 2<<30)
	if err != nil || len(tracked) != 2 {
		t.Fatal(tracked, err)
	}
	if err := s.finish(ctx, id, asset, 0, tracked, gaps); err != nil {
		t.Fatalf("finish: %v", err)
	}
	var status, stored string
	owner.Pool.QueryRow(ctx, `SELECT status, coverage_gaps::text FROM scan WHERE id = $1`, id).Scan(&status, &stored)
	var states []string
	rows, _ := owner.Pool.Query(ctx, `SELECT file || '=' || status FROM finding WHERE asset = $1 ORDER BY file`, asset)
	for rows.Next() {
		var x string
		rows.Scan(&x)
		states = append(states, x)
	}
	if status != "done" || !strings.Contains(stored, `"w\ufffdb/package.json"`) && !strings.Contains(stored, "w\uFFFDb/package.json") ||
		!strings.Contains(stored, `"a b"`) || strings.Join(states, " ") != "caf\uFFFD.py=open gone.py=fixed" {
		t.Errorf("scan %s, gaps %s, findings %v", status, stored, states)
	}
}
