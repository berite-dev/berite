package scan

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
)

// TestOpengrepRules: every rule in rules/ passes its own ruleid:/ok: tests (`opengrep scan --test --strict`)
// in the Opengrep image (BERITE_OPENGREP_IMAGE or the default), sandboxed like a scan; up to 30 rules per language
// pack, at least 20 for a main one (fewer for Kotlin, Scala, Visual Basic, Apex, Swift, Dart, Elixir, Solidity, Lua, Clojure, Crystal,
// Julia, OCaml, R, Dockerfile, Terraform, YAML, Bash, JSON, Vue, Hack, Move, Circom and the
// template, HTML and XML packs), one test file each. Needs the Docker socket.
func TestOpengrepRules(t *testing.T) {
	rules, _ := filepath.Abs("../../rules")
	packs := map[string]string{"js": ".*[jt]s*", "ruby": ".*[br]*", "rust": ".rs", "java": ".java", "kotlin": ".kt", "scala": ".scala", "php": ".[bpt]*[pg]",
		"csharp": ".c*", "vb": ".vb*", "apex": ".[cp]*", "python": ".[ph]*[ly]", "go": ".go", "c": ".c*", "swift": ".swift", "dart": ".dart",
		"elixir": ".*ex*", "solidity": ".sol", "lua": ".lua",
		"clojure": ".clj", "crystal": ".cr", "julia": ".jl", "ocaml": ".ml", "r": ".R",
		"dockerfile": ".dockerfile", "terraform": ".tf", "yaml": ".test.yaml", "bash": ".sh", "json": ".json",
		"templates": ".[^y]*", "html": ".html", "xml": ".xml", "vue": ".vue",
		"hack": ".[hp]*", "move": ".move", "circom": ".circom"} // test file glob after the rule name (.php, .blade.php, .twig; .cs, .cshtml, .config; .vb, .vbhtml; .cls, .page; .py, .html; .c, .cpp; .ex, .heex; templates: any but .yaml; .hack, .php)
	least := map[string]int{"kotlin": 15, "scala": 5, "vb": 15, "apex": 5, "swift": 10, "dart": 10, "elixir": 10, "solidity": 5, "lua": 5, "clojure": 5, "crystal": 5, "julia": 5, "ocaml": 5, "r": 5, "dockerfile": 5, "terraform": 5, "yaml": 10, "bash": 5, "json": 1, "templates": 5, "html": 5, "xml": 5, "vue": 10, "hack": 5, "move": 5, "circom": 5}
	var yamls []string
	for p := range packs {
		y, _ := filepath.Glob(filepath.Join(rules, p, "*.yaml"))
		// a YAML rule's test file is <name>.test.yaml, which Opengrep doesn't load as a rule
		y = slices.DeleteFunc(y, func(f string) bool { return strings.HasSuffix(f, ".test.yaml") })
		if len(y) < cmp.Or(least[p], 20) || len(y) > 30 {
			t.Errorf("%s: %d rules", p, len(y))
		}
		yamls = append(yamls, y...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	s := &Service{Docker: docker.New("/var/run/docker.sock"), Images: map[string]string{"opengrep": os.Getenv("BERITE_OPENGREP_IMAGE")}}
	sc := opengrep
	if img := s.Images["opengrep"]; img != "" {
		needImage(t, img)
	} else {
		needImage(t, sc.image)
	}
	sc.cmd = []string{"scan", "--test", "--strict", "/rules"}
	var out []byte
	err := s.sandboxed(ctx, &sc, docker.Spec{User: fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), Mounts: []docker.Mount{
		{Type: "bind", Source: rules, Target: "/rules", ReadOnly: true}, docker.Tmp}}, func(r io.Reader) (err error) {
		out, err = io.ReadAll(io.LimitReader(r, 1<<20))
		return err
	})
	m := regexp.MustCompile(`(\d+)/(\d+): ✓ All tests passed`).FindSubmatch(out)
	if err != nil || m == nil || string(m[1]) != string(m[2]) || string(m[1]) != fmt.Sprint(len(yamls)) {
		t.Fatalf("%d rule files, opengrep --test: %v\n%s", len(yamls), err, out)
	}
	for _, y := range yamls { // each rule: id berite.<pack>.<file name>, the fields the adapter reads, a test file, the licence header
		b, _ := os.ReadFile(y)
		name, pack := strings.TrimSuffix(filepath.Base(y), ".yaml"), filepath.Base(filepath.Dir(y))
		tests, _ := filepath.Glob(strings.TrimSuffix(y, ".yaml") + packs[pack])
		for _, want := range []string{"id: berite." + pack + "." + name + "\n", "message:", "severity:", "cwe:", "confidence:", "fix_hint:", "Licensed AGPL-3.0"} {
			if !strings.Contains(string(b), want) || len(tests) != 1 {
				t.Errorf("%s: %q missing or test files %v", name, want, tests)
			}
		}
		// The redactor leaves message and fix hint alone (a 32-character name like
		// danger_accept_invalid_certs/hostnames reads as a token)
		key := -1 // indent of the message:/fix_hint: key whose folded text this is
		for _, l := range strings.Split(string(b), "\n") {
			in := len(l) - len(strings.TrimLeft(l, " "))
			switch k := strings.TrimSpace(l); {
			case k == "message: >-" || k == "fix_hint: >-":
				key = in
			case key >= 0 && in > key:
				if got := scrub(l); got != l {
					t.Errorf("%s: rule text redacted: %q", name, got)
				}
			default:
				key = -1
			}
		}
	}
}

// TestOpengrepRubyScanE2E: a tree with only Ruby files runs Opengrep with the Ruby pack: the .rb file is parsed
// (command injection found); the ERB template gets only the template rule and is one non-blind Ruby code gap for its
// directory, never a silent skip. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the image.
func TestOpengrepRubyScanE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["opengrep"] = os.Getenv("BERITE_OPENGREP_IMAGE")
	s.OpengrepRules, _ = filepath.Abs("../../rules")
	s.SASTMinSeverity = "low"
	app := filepath.Join(root, "app")
	os.MkdirAll(filepath.Join(app, "views"), 0o700)
	os.WriteFile(filepath.Join(app, "tools.rb"), []byte("class Tools < ApplicationController\n  def ping\n    system(\"ping -c 1 #{params[:host]}\")\n  end\nend\n"), 0o600)
	os.WriteFile(filepath.Join(app, "views", "show.html.erb"), []byte("<% x = params[:x] %>\n<p><%== params[:q] %></p>\n"), 0o600)
	// An executable ruby script whose #! line neither Opengrep 1.33.1 nor 2.x recognises: a blind gap
	os.MkdirAll(filepath.Join(app, "bin"), 0o700)
	os.WriteFile(filepath.Join(app, "bin", "setup"), []byte("#!/usr/bin/env ruby -w\nsystem(\"ls #{ARGV[0]}\")\n"), 0o700)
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
			code = append(code, fmt.Sprintf("%s %s %d %v %v", g.File, g.Ecosystem, g.Count, g.Reason == erbGapReason, strings.HasSuffix(g.Reason, "stay open")))
		}
	}
	if sc.Status != "done" || fmt.Sprint(got) != "[berite.ruby.command-injection tools.rb berite.ruby.erb-unescaped-output views/show.html.erb]" ||
		fmt.Sprint(code) != "[views Ruby 1 true false bin Ruby 1 false true]" {
		t.Fatalf("scan %+v: findings %v, code gaps %v (%s)", sc, got, code, sc.CoverageGaps)
	}
	blindGaps := func(sc scanRow) []string {
		var gaps []coverageGap
		json.Unmarshal(sc.CoverageGaps, &gaps)
		var b []string
		for _, g := range gaps {
			if g.Check == "code" && strings.HasSuffix(g.Reason, "stay open") {
				b = append(b, g.File)
			}
		}
		return b
	}
	// A Latin-1 byte in each file silences the regex-backed rules there (the ERB rule, shell-command-built):
	// a blind gap per file, so both findings stay open
	for _, f := range []string{"tools.rb", "views/show.html.erb"} {
		b, _ := os.ReadFile(filepath.Join(app, f))
		os.WriteFile(filepath.Join(app, f), append(b, "# caf\xe9\n"...), 0o600) // a Ruby comment, plain text in ERB
	}
	sc2 := runScan(t, ctx, s, app, true)
	if sc2.Status != "done" || *sc2.FixedFindings != 0 || fmt.Sprint(blindGaps(sc2)) != "[tools.rb views/show.html.erb bin]" {
		t.Errorf("latin-1: %+v gaps %s", sc2, sc2.CoverageGaps)
	}
	// A heavy taint file. Whether 700 MiB per file or the 1 GiB sandbox trips first depends on the host, so each path
	// is forced on its own: Opengrep's per-file limit (100 MiB here) is a blind gap for that file only; opengrep-core
	// killed (sandbox capped at 256 MiB, per-file limit off) is one blind "." gap. Either way: done, nothing fixed.
	lines := []string{"class HeavyController < ApplicationController", "  def run", "    v0 = params[:a]"}
	for i := 1; i < 1500; i++ {
		lines = append(lines, fmt.Sprintf("    v%d = (v%d + params[:a%d]).to_s if v%d.size > %d", i, i-1, i%7, (i*7)%i, i%13),
			fmt.Sprintf("    system(\"echo #{v%d} #{v%d}\")", i, (i*3)%i))
	}
	os.WriteFile(filepath.Join(app, "taint.rb"), []byte(strings.Join(append(lines, "  end", "end"), "\n")+"\n"), 0o600)
	defer func(c []string) { opengrep.cmd, opengrep.memory = c, 0 }(opengrep.cmd)
	opengrep.cmd = slices.Clone(opengrep.cmd)
	maxMem := slices.Index(opengrep.cmd, "--max-memory") + 1
	opengrep.cmd[maxMem] = "100"
	sc3 := runScan(t, ctx, s, app, true)
	if b := blindGaps(sc3); sc3.Status != "done" || *sc3.FixedFindings != 0 || !slices.Contains(b, "taint.rb") || slices.Contains(b, ".") ||
		!strings.Contains(string(sc3.CoverageGaps), "Out of memory") {
		t.Errorf("heavy file, per-file limit: %+v gaps %s", sc3, sc3.CoverageGaps)
	}
	opengrep.cmd[maxMem], opengrep.memory = "0", 256<<20
	sc4 := runScan(t, ctx, s, app, true)
	if sc4.Status != "done" || *sc4.FixedFindings != 0 || !slices.Contains(blindGaps(sc4), ".") || !strings.Contains(string(sc4.CoverageGaps), "killed at its memory limit") {
		t.Errorf("heavy file, engine killed: %+v gaps %s", sc4, sc4.CoverageGaps)
	}
}

// TestOpengrepScanE2E: the real pipeline on testdata/opengrep with the repo's rules (BERITE_OPENGREP_RULES
// style mount): 9 opengrep sast findings, the hard-coded session secret redacted, the partly parsed file a non-blind
// code gap and a file over 1 MB a blind one (its findings stay open); a rescan is 0 new / 0 fixed; every finding moved
// 10 lines down keeps its id (fingerprint stability); a removed line fixes exactly its finding; at high the medium
// ones are only counted. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the image.
func TestOpengrepScanE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["opengrep"] = os.Getenv("BERITE_OPENGREP_IMAGE")
	s.OpengrepRules, _ = filepath.Abs("../../rules")
	app := filepath.Join(root, "app")
	if err := os.CopyFS(app, os.DirFS("testdata/opengrep")); err != nil {
		t.Fatal(err)
	}
	type item struct {
		ID                int64
		Asset, Scanner    string
		File, Status      string
		RuleID            string `json:"rule_id"`
		Line              *int
		Snippet, Severity *string
	}
	og := func() map[string]item {
		var out struct{ Findings []item }
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=sast&status=all").Body.Bytes(), &out)
		m := map[string]item{}
		for _, f := range out.Findings {
			if f.Asset == app && f.Scanner == "opengrep" {
				m[strings.TrimPrefix(f.RuleID, "berite.js.")+" "+f.File] = f
			}
		}
		return m
	}
	gaps := func(sc scanRow) map[string]bool { // code gap file → blind (reason says so)
		var gs []coverageGap
		json.Unmarshal(sc.CoverageGaps, &gs)
		m := map[string]bool{}
		for _, g := range gs {
			if g.Check == "code" {
				m[g.File] = strings.HasSuffix(g.Reason, "stay open")
			}
		}
		return m
	}
	s.SASTMinSeverity = "low"
	sc := runScan(t, ctx, s, app, true)
	first := og()
	if sc.Status != "done" || len(first) != 9 || !strings.Contains(string(sc.ByKind), `"sast":9`) || first["sql-injection app.js"].ID == 0 ||
		*first["hardcoded-session-secret app.js"].Snippet != `app.use(session({ secret: '[redacted]' + '[redacted]', resave: [redacted]` ||
		fmt.Sprint(gaps(sc)) != "map[broken.js:true]" {
		t.Fatalf("scan: %+v %s gaps %v, findings %v", sc, sc.ByKind, gaps(sc), first)
	}
	if sc2 := runScan(t, ctx, s, app, true); *sc2.NewFindings != 0 || *sc2.FixedFindings != 0 {
		t.Errorf("rescan: %+v", sc2)
	}
	for _, f := range []string{"app.js", "lib/token.ts"} {
		b, _ := os.ReadFile(filepath.Join(app, f))
		os.WriteFile(filepath.Join(app, f), append([]byte(strings.Repeat("//\n", 10)), b...), 0o600)
	}
	// and a 1.1 MB file: skipped by Opengrep, so a blind gap
	os.WriteFile(filepath.Join(app, "bundle.js"), []byte("var x = '"+strings.Repeat("a", 1_100_000)+"'\n"), 0o600)
	sc3 := runScan(t, ctx, s, app, true)
	moved := og()
	for k, f := range first {
		if moved[k].ID != f.ID || (k != "sql-injection broken.js" && k != "eval-dynamic broken.js" && *moved[k].Line != *f.Line+10) {
			t.Errorf("%s: %d line %d → %d line %v", k, f.ID, *f.Line, moved[k].ID, moved[k].Line)
		}
	}
	if *sc3.NewFindings != 0 || *sc3.FixedFindings != 0 || fmt.Sprint(gaps(sc3)) != "map[broken.js:true bundle.js:true]" {
		t.Errorf("moved: %+v gaps %v", sc3, gaps(sc3))
	}
	// the redirect removed: exactly that finding is fixed
	b, _ := os.ReadFile(filepath.Join(app, "app.js"))
	os.WriteFile(filepath.Join(app, "app.js"), []byte(strings.Replace(string(b), "res.redirect(req.query.to)", "res.redirect('/')", 1)), 0o600)
	if sc4 := runScan(t, ctx, s, app, true); *sc4.FixedFindings != 1 || og()["open-redirect app.js"].Status != "fixed" || og()["sql-injection app.js"].Status != "open" {
		t.Errorf("redirect removed: %+v", sc4)
	}
	// At high the 5 medium opengrep reports left (session secret, weak hash, random, decode, eval) are only counted;
	// gitleaks has no hit on the split fixture secret
	s.SASTMinSeverity = "high"
	sc5 := runScan(t, ctx, s, app, true)
	var nr nrCounts
	json.Unmarshal(sc5.NotReported, &nr)
	open := 0
	for _, f := range og() {
		if f.Status == "open" {
			open++
		}
	}
	// 4 = the 3 high ones + broken.js's medium eval, kept open (and counted) as broken.js is blind
	if nr.ByTool["opengrep"] != 5 || *sc5.FixedFindings != 0 || open != 8 || *sc5.Findings != 4 {
		t.Errorf("high: %+v %+v, %d open", sc5, nr, open)
	}
	// The eval line removed from the partly parsed file: blind, so its finding stays open. lib/token.ts
	// turned into one minified line without its 2 findings: skipped as minified, a blind gap, both stay open.
	s.SASTMinSeverity = "low"
	b, _ = os.ReadFile(filepath.Join(app, "broken.js"))
	os.WriteFile(filepath.Join(app, "broken.js"), []byte(strings.Replace(string(b), "eval(a)\n", "", 1)), 0o600)
	os.WriteFile(filepath.Join(app, "lib/token.ts"), []byte(strings.Repeat("var a=1,b=2;function f(c){return c+a+b};", 500)+"\n"), 0o600)
	sc6 := runScan(t, ctx, s, app, true)
	if *sc6.FixedFindings != 0 || fmt.Sprint(gaps(sc6)) != "map[broken.js:true bundle.js:true lib/token.ts:true]" ||
		og()["eval-dynamic broken.js"].Status != "open" || og()["insecure-random lib/token.ts"].Status != "open" ||
		og()["jwt-decode-unverified lib/token.ts"].Status != "open" {
		t.Errorf("minified/partial: %+v gaps %v %v", sc6, gaps(sc6), og())
	}
	// Opengrep still running at its deadline: one blind "." gap, the scan ends done, nothing fixed
	defer func(d time.Duration) { opengrepTimeout = d }(opengrepTimeout)
	opengrepTimeout = 100 * time.Millisecond // 2.0.0 finishes this tree in under 2 s
	sc7 := runScan(t, ctx, s, app, true)
	if sc7.Status != "done" || *sc7.FixedFindings != 0 || fmt.Sprint(gaps(sc7)) != "map[.:true]" || !strings.Contains(string(sc7.NotReported), `"opengrep":null`) {
		t.Errorf("deadline: %+v gaps %v", sc7, gaps(sc7))
	}
}

// TestOpengrepJSScriptE2E: an executable node script read by the pinned Opengrep gets its findings; once
// its #! line is one Opengrep does not read (`#!/bin/env node`: 2.x, bun: no version), it is one blind JavaScript
// gap for its directory and its findings stay open (fixed 0). Back on a read #! line: no gap, nothing new or fixed.
// The same for a #! line no version reads (tsx, zx) and for a non-executable script, with or without other
// code next to it; a removed script still fixes its findings.
// Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the image.
func TestOpengrepJSScriptE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["opengrep"] = os.Getenv("BERITE_OPENGREP_IMAGE")
	s.OpengrepRules, _ = filepath.Abs("../../rules")
	s.SASTMinSeverity = "low"
	app := filepath.Join(root, "app")
	os.MkdirAll(filepath.Join(app, "bin"), 0o700)
	body, _ := os.ReadFile("../../rules/js/eval-dynamic.js")
	open := func(sheb string, mode ...os.FileMode) (sc scanRow, n int, gaps []string) {
		p := filepath.Join(app, "bin", "tool")
		if sheb != "" {
			os.WriteFile(p, append([]byte(sheb+"\n"), body...), 0o700)
			os.Chmod(p, append(mode, 0o700)[0])
		}
		sc = runScan(t, ctx, s, app, true)
		var out struct {
			Findings []struct{ Asset, Scanner, File, Status string }
		}
		json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=sast&status=all").Body.Bytes(), &out)
		for _, f := range out.Findings {
			if f.Asset == app && f.Scanner == "opengrep" && f.File == "bin/tool" && f.Status == "open" {
				n++
			}
		}
		var gs []coverageGap
		json.Unmarshal(sc.CoverageGaps, &gs)
		for _, g := range gs {
			if g.Check == "code" {
				gaps = append(gaps, fmt.Sprintf("%s %s %d %v", g.File, g.Ecosystem, g.Count, g.Reason == unreadScriptReason))
			}
		}
		return sc, n, gaps
	}
	sc, n, gaps := open("#!/usr/bin/env node")
	if sc.Status != "done" || n == 0 || gaps != nil {
		t.Fatalf("read: %+v open %d gaps %v", sc, n, gaps)
	}
	for _, sheb := range []string{"#!/bin/env node", "#!/usr/bin/env bun"} {
		if sc2, n2, gaps := open(sheb); sc2.Status != "done" || *sc2.FixedFindings != 0 || n2 != n || fmt.Sprint(gaps) != "[bin JavaScript 1 true]" {
			t.Errorf("%s: %+v open %d of %d gaps %v", sheb, sc2, n2, n, gaps)
		}
	}
	// A #! line no version reads (tsx, zx) or a script that is not executable: Opengrep skips it and no #! rule
	// tracks it, but the open findings of an extension-less file it didn't list keep it a blind gap
	for _, c := range []struct {
		sheb string
		mode os.FileMode
	}{{"#!/usr/bin/env tsx", 0o700}, {"#!/usr/bin/env -S npx tsx", 0o700}, {"#!/usr/bin/env zx", 0o700}, {"#!/usr/bin/env node", 0o600}} {
		if sc2, n2, gaps := open(c.sheb, c.mode); sc2.Status != "done" || *sc2.FixedFindings != 0 || n2 != n || fmt.Sprint(gaps) != "[bin JavaScript 1 true]" {
			t.Errorf("%s %o: %+v open %d of %d gaps %v", c.sheb, c.mode, sc2, n2, n, gaps)
		}
	}
	// the same while Opengrep runs on another file and doesn't list bin/tool
	os.WriteFile(filepath.Join(app, "lib.js"), []byte("module.exports = 1\n"), 0o600)
	if sc2, n2, gaps := open("#!/usr/bin/env tsx"); *sc2.FixedFindings != 0 || n2 != n || fmt.Sprint(gaps) != "[bin JavaScript 1 true]" {
		t.Errorf("tsx next to lib.js: %+v open %d of %d gaps %v", sc2, n2, n, gaps)
	}
	if sc4, n4, gaps := open("#!/usr/bin/env node"); *sc4.NewFindings != 0 || *sc4.FixedFindings != 0 || n4 != n || gaps != nil {
		t.Errorf("read again: %+v open %d gaps %v", sc4, n4, gaps)
	}
	// a file that is really gone still closes its findings
	os.Remove(filepath.Join(app, "bin", "tool"))
	if sc5, n5, gaps := open(""); *sc5.FixedFindings != n || n5 != 0 || gaps != nil {
		t.Errorf("removed: %+v open %d gaps %v", sc5, n5, gaps)
	}
}

// TestObjCHeadersE2E: an iOS app next to a C library. Opengrep reads the app's Objective-C headers as C and fails on
// them: one Objective-C gap for their folder. Pods/ next to the Podfile is left out (one CocoaPods gap, no finding
// there), and the C library's header is still checked (its finding). Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker
// and the image.
func TestObjCHeadersE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["opengrep"] = os.Getenv("BERITE_OPENGREP_IMAGE")
	s.OpengrepRules, _ = filepath.Abs("../../rules")
	app := filepath.Join(root, "app")
	copyName := "#include <string.h>\nstatic inline void set_name(const char *name) {\n  char buf[64];\n  strcpy(buf, name);\n}\n"
	objc := "#import <UIKit/UIKit.h>\n@interface %s : UIViewController\n@property (nonatomic, strong) NSString *name;\n- (void)load:(NSString *)name;\n@end\n"
	for p, body := range map[string]string{
		"ios/Podfile":              "platform :ios, '12.0'\n",
		"ios/Pods/Lib/Lib.h":       copyName + fmt.Sprintf(objc, "Lib"),
		"ios/App/ViewController.m": "#import \"ViewController.h\"\n@implementation ViewController\n@end\n",
		"ios/App/ViewController.h": fmt.Sprintf(objc, "ViewController"),
		"ios/App/Login.h":          fmt.Sprintf(objc, "Login"),
		"lib/name.h":               copyName,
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
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	var code []string
	for _, g := range gaps {
		if g.Check == "code" {
			code = append(code, fmt.Sprintf("%s %s %d %v", g.File, g.Ecosystem, g.Count, g.Examples))
		}
	}
	if sc.Status != "done" || fmt.Sprint(got) != "[berite.c.unbounded-copy lib/name.h]" ||
		fmt.Sprint(code) != "[. CocoaPods 1 [ios/Pods] ios/App Objective-C 2 [Login.h ViewController.h]]" {
		t.Fatalf("scan %+v: findings %v, code gaps %v (%s)", sc, got, code, sc.CoverageGaps)
	}
}

// TestOpengrepMinJSE2E: Opengrep skips every *.min.js by name. Code renamed to lib.min.js is a blind gap of its own,
// as is a vendored jquery.min.js, and neither makes a PR status an error. Needs DATABASE_URL, BERITE_VULNDB_DIR,
// Docker and the image.
func TestOpengrepMinJSE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["opengrep"] = os.Getenv("BERITE_OPENGREP_IMAGE")
	s.OpengrepRules, _ = filepath.Abs("../../rules")
	app := filepath.Join(root, "app")
	os.MkdirAll(filepath.Join(app, "vendor"), 0o700)
	body, _ := os.ReadFile("../../rules/js/eval-dynamic.js")
	os.WriteFile(filepath.Join(app, "lib.js"), body, 0o600)
	min := "!function(e,t){"
	for i := range 2000 {
		min += fmt.Sprintf("var a%d=function(n){return n+%d};", i, i)
	}
	os.WriteFile(filepath.Join(app, "vendor", "jquery.min.js"), []byte(min+"}(window);\n"), 0o600)
	scan := func() (sc scanRow, gaps []string) {
		sc = runScan(t, ctx, s, app, true)
		var gs []coverageGap
		json.Unmarshal(sc.CoverageGaps, &gs)
		for _, g := range gs {
			if g.Check == "code" {
				gaps = append(gaps, g.File+" "+g.Reason)
			}
		}
		return sc, gaps
	}
	skipped := fmt.Sprintf(opengrepBlind, "skipped: always_skipped")
	sc, gaps := scan()
	if sc.Status != "done" || *sc.Findings == 0 || !slices.Equal(gaps, []string{"vendor/jquery.min.js " + skipped}) {
		t.Fatalf("lib.js: %+v gaps %q", sc, gaps)
	}
	os.Rename(filepath.Join(app, "lib.js"), filepath.Join(app, "lib.min.js"))
	sc, gaps = scan()
	if !slices.Equal(gaps, []string{"lib.min.js " + skipped, "vendor/jquery.min.js " + skipped}) {
		t.Errorf("lib.min.js: %+v gaps %q", sc, gaps)
	}
	if state, _, body, err := s.summary(ctx, sc.ID, "done", nil, strings.Repeat("a", 40), ""); err != nil || state == "error" || strings.Contains(body, "Not checked") {
		t.Errorf("PR status %s, err %v:\n%s", state, err, body)
	}
}
