package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestOpengrepRustScanE2E: a Rust-only tree runs Opengrep with the Rust pack. The handler's SQL injection is
// found by the taint rule and its search twin; a file the pinned parser reads only in part (unstable `builtin #`
// syntax; async closures parse since 2.1.0) is a blind Rust code gap; target/ and vendor/ next to Cargo.toml are left
// out on purpose: no finding, no gap. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the image.
func TestOpengrepRustScanE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["opengrep"] = os.Getenv("BERITE_OPENGREP_IMAGE")
	s.OpengrepRules, _ = filepath.Abs("../../rules")
	s.SASTMinSeverity = "low"
	app := filepath.Join(root, "app")
	vuln := "async fn users(Query(p): Query<Search>, State(pool): State<PgPool>) -> String {\n" +
		"    let q = format!(\"SELECT * FROM users WHERE name = '{}'\", p.name);\n" +
		"    sqlx::query(&q).fetch_all(&pool).await.unwrap();\n    String::new()\n}\n"
	for p, body := range map[string]string{
		"Cargo.toml":                "[package]\nname = \"app\"\n",
		"src/main.rs":               vuln,
		"src/tx.rs":                 "fn off() -> usize {\n    builtin # offset_of(S, a)\n}\n",
		"target/debug/build/gen.rs": vuln,
		"vendor/dep/src/lib.rs":     vuln,
		"-x/Cargo.toml":             "[package]\nname = \"x\"\n", // --exclude=-x/target, not an option
		"-x/target/gen.rs":          vuln,
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(app, p)), 0o700)
		os.WriteFile(filepath.Join(app, p), []byte(body), 0o600)
	}
	sc := runScan(t, ctx, s, app, true)
	var out struct {
		Findings []struct {
			Asset, Scanner, File string
			RuleID               string `json:"rule_id"`
		}
	}
	json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=sast&status=all").Body.Bytes(), &out)
	got := []string{}
	for _, f := range out.Findings {
		if f.Asset == app && f.Scanner == "opengrep" {
			got = append(got, f.RuleID+" "+f.File)
		}
	}
	slices.Sort(got)
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	var code []string
	for _, g := range gaps {
		if g.Check == "code" {
			code = append(code, fmt.Sprintf("%s %s %v %v", g.File, g.Ecosystem, strings.HasSuffix(g.Reason, "stay open"), g.Examples))
		}
	}
	if sc.Status != "done" || fmt.Sprint(got) != "[berite.rust.sql-injection src/main.rs berite.rust.sql-string-built src/main.rs]" ||
		fmt.Sprint(code) != "[. Rust true [-x/target target vendor] src/tx.rs Rust true [PartialParsing: 2: `builtin #` was unexpected]]" {
		t.Fatalf("scan %+v: findings %v, code gaps %v (%s)", sc, got, code, sc.CoverageGaps)
	}
}

// TestRustSkipKeepsOpenE2E: findings in target/ and vendor/ (JavaScript too) stay open when a later scan
// skips those dirs because a Cargo.toml appeared next to them: that scan never looked there. Needs DATABASE_URL,
// BERITE_VULNDB_DIR, Docker and the image.
func TestRustSkipKeepsOpenE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["opengrep"] = os.Getenv("BERITE_OPENGREP_IMAGE")
	s.OpengrepRules, _ = filepath.Abs("../../rules")
	s.SASTMinSeverity = "low"
	app := filepath.Join(root, "app")
	put := func(p, body string) {
		os.MkdirAll(filepath.Dir(filepath.Join(app, p)), 0o700)
		os.WriteFile(filepath.Join(app, p), []byte(body), 0o600)
	}
	put("target/g.rs", "async fn users(Query(p): Query<Search>, State(pool): State<PgPool>) -> String {\n"+
		"    let q = format!(\"SELECT * FROM users WHERE name = '{}'\", p.name);\n"+
		"    sqlx::query(&q).fetch_all(&pool).await.unwrap();\n    String::new()\n}\n")
	put("vendor/lib/legacy.js", "function run(expr) {\n  return eval(expr)\n}\n")
	open := func() []string {
		var out struct {
			Findings []struct{ Asset, Scanner, File, Status string }
		}
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=sast&status=all").Body.Bytes(), &out)
		var got []string
		for _, f := range out.Findings {
			if f.Asset == app && f.Scanner == "opengrep" {
				got = append(got, f.File+" "+f.Status)
			}
		}
		slices.Sort(got)
		return got
	}
	want := "[target/g.rs open target/g.rs open vendor/lib/legacy.js open]" // sql-injection + sql-string-built, eval-dynamic
	if sc := runScan(t, ctx, s, app, true); sc.Status != "done" || fmt.Sprint(open()) != want {
		t.Fatalf("first scan %+v: %v", sc, open())
	}
	put("Cargo.toml", "[package]\nname = \"app\"\n")
	sc := runScan(t, ctx, s, app, true)
	if sc.Status != "done" || *sc.FixedFindings != 0 || fmt.Sprint(open()) != want ||
		!strings.Contains(string(sc.CoverageGaps), `"examples":["target","vendor"]`) {
		t.Fatalf("after Cargo.toml %+v: %v (%s)", sc, open(), sc.CoverageGaps)
	}
}
