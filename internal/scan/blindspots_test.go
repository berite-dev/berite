package scan

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/sarif"
)

// TestTrivyLog: the broken Terraform files in Trivy 0.77.0's log lines, whatever the writes' cuts; only those in a
// folder with open findings, never one that source text or a file name imitates, and at most one over the cap.
func TestTrivyLog(t *testing.T) {
	line := func(file, cause string) string {
		return fmt.Sprintf("2026-12-22T18:02:51Z\tERROR\t[terraform parser] Error parsing file\tmodule=\"root\" file_path=%q cause=%q err=\"x\"\n", "repo/"+file, cause)
	}
	log := "2026-12-22T18:02:51Z\tINFO\t[terraform scanner] Scanning root module\tfile_path=\"repo/db\"\n" +
		line("db/variables.tf", strings.Repeat("x", 100<<10)) + line("db/variables.tf", "") + line("main.tf", "") + line("other/a.tf", "") +
		line("db/a \"b\".tf", "\n2026-12-22T18:02:51Z\tERROR\t[terraform parser] Error parsing file\tmodule=\"root\" file_path=\"repo/db/fake.tf\"\n")
	for _, step := range []int{1, 7, 2048, len(log)} {
		l := &trivyLog{tf: map[string][]string{"db": {"db/main.tf"}, ".": {"s3.tf"}}, bad: map[string]bool{}}
		for b := []byte(log); len(b) > 0; b = b[min(step, len(b)):] {
			l.Write(b[:min(step, len(b))])
		}
		if got := slices.Sorted(maps.Keys(l.bad)); !slices.Equal(got, []string{"db/a \"b\".tf", "db/variables.tf", "main.tf"}) {
			t.Errorf("writes of %d bytes: %q", step, got)
		}
	}
	defer func(n int) { maxHeldGaps = n }(maxHeldGaps)
	maxHeldGaps = 2
	l := &trivyLog{tf: map[string][]string{".": {"s3.tf"}}, bad: map[string]bool{}}
	for i := range 9 {
		l.Write([]byte(line(fmt.Sprintf("%d.tf", i), "")))
	}
	if len(l.bad) != 3 {
		t.Errorf("%d files held, want 3 (the third makes heldGaps fold)", len(l.bad))
	}
}

// TestSecretsPathFilters: a secret in a file whose name the scanners' default global path filters skip is found by
// both scanners; the scanned tree's file names never decide what they read. Needs Docker and both images.
func TestSecretsPathFilters(t *testing.T) {
	needImage(t, gitleaks.image)
	needImage(t, betterleaks.image)
	dir := t.TempDir()
	tok := "ghp_" + randFrom(alnum, 36)
	names := []string{"app/config.env", "deploy/tool-1.0.dist-info/prod.env", "internal/auth/gitleaks.toml.go",
		"ops/env/lib/deploy.env", "vendor/github.com/acme/cfg/creds.go", "node_modules/x/creds.js", "package-lock.json",
		".gitleaks.toml"}
	for _, n := range names {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(n)), 0o755)
		if err := os.WriteFile(filepath.Join(dir, n), []byte("token = \""+tok+"\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	spec, err := sandbox(&gitleaks, dir, fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), root)
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Docker: docker.New("/var/run/docker.sock")}
	got := map[string][]string{}
	gaps, err := s.runSecrets(t.Context(), t.TempDir(), spec, root, nil, func(sc *scanner, r *sarif.Result) error {
		f := normalize(sc, dir, root, r)
		got[f.file] = append(got[f.file], sc.name)
		return nil
	})
	if err != nil || gaps != nil {
		t.Fatalf("gaps %v, err %v", gaps, err)
	}
	for _, n := range names {
		slices.Sort(got[n])
		if !slices.Equal(slices.Compact(got[n]), []string{"betterleaks", "gitleaks"}) {
			t.Errorf("%s: found by %v, want both scanners", n, got[n])
		}
	}
}

// TestSecretsPublicKeysAllowed: the configs hold no literal Google API key (each allow-list entry has an empty group
// after AIza), and both scanners still allow those public keys while finding a new one. Needs Docker and both images.
func TestSecretsPublicKeysAllowed(t *testing.T) {
	listed := regexp.MustCompile(`AIza\(\?:\)[\w-]{35}`)
	for name, cfg := range map[string]string{"gitleaks": gitleaksConfig, "betterleaks": betterleaksConfig} {
		if regexp.MustCompile(`AIza[\w-]{35}`).MatchString(cfg) || len(listed.FindAllString(cfg, -1)) != 16 {
			t.Fatalf("%s config: a literal key, or not the 16 listed ones", name)
		}
	}
	needImage(t, gitleaks.image)
	needImage(t, betterleaks.image)
	dir := t.TempDir()
	public := strings.Replace(listed.FindString(gitleaksConfig), "(?:)", "", 1)
	files := map[string]string{"public.js": public, "new.js": "AIza" + randFrom(alnum, 35)}
	for n, k := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("const key = \""+k+"\";\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	spec, err := sandbox(&gitleaks, dir, fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), root)
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Docker: docker.New("/var/run/docker.sock")}
	got := map[string][]string{}
	if _, err := s.runSecrets(t.Context(), t.TempDir(), spec, root, nil, func(sc *scanner, r *sarif.Result) error {
		f := normalize(sc, dir, root, r)
		got[f.file] = append(got[f.file], sc.name)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got["new.js"])
	if len(got["public.js"]) != 0 || !slices.Equal(slices.Compact(got["new.js"]), []string{"betterleaks", "gitleaks"}) {
		t.Errorf("found %v, want new.js by both scanners and public.js by none", got)
	}
}

// TestTrivyIgnoreGapsTerraformJSON: a trivy: word inside a Terraform JSON string is an inline ignore to Trivy, so it
// is an iac gap; other JSON is not read for ignores.
func TestTrivyIgnoreGapsTerraformJSON(t *testing.T) {
	dir := t.TempDir()
	body := []byte(`{"resource": {"aws_s3_bucket": {"b": {"bucket": "x trivy:ignore:* y"}}}}`)
	for _, n := range []string{"main.tf.json", "infra/net.tofu.json", "package.json"} {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(n)), 0o755)
		os.WriteFile(filepath.Join(dir, n), body, 0o600)
	}
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	gaps, err := trivyIgnoreGaps(t.Context(), root)
	var files []string
	for _, g := range gaps {
		files = append(files, g.File)
	}
	if err != nil || !slices.Equal(files, []string{"infra/net.tofu.json", "main.tf.json"}) {
		t.Errorf("gaps %+v, err %v", gaps, err)
	}
}

// TestTrivyIgnoreReach: where an inline ignore also hides what Trivy reports in other files, as Trivy 0.77.0 applies it:
// on the first line of a Terraform module call or the line above, in a file with Helm helpers and in a chart's values.
// Such a gap keeps every file's findings open; an ignore anywhere else only its own file's.
func TestTrivyIgnoreReach(t *testing.T) {
	const ig, call = "# trivy:ignore:*\n", "module \"m\" {\n  source = \"./m\"\n}\n"
	for _, c := range []struct {
		name, file, body string
		reach            bool
	}{
		{"above", "main.tf", ig + call, true},
		{"above, tfsec", "main.tofu", "#tfsec:ignore:*\n\t" + call, true},
		{"above, CRLF", "main.tf", strings.ReplaceAll(ig+call, "\n", "\r\n"), true},
		{"above, bare label", "main.tf", ig + strings.Replace(call, `"m"`, "m", 1), true},
		{"above, comments around", "main.tf", "/* why\ntrivy:ignore:*\n*/ " + strings.Replace(call, " ", "/* c */", 1), true},
		{"after code on the line above", "main.tf", "locals {\n} # trivy:ignore:*\n" + call, true},
		{"on its line", "main.tf", strings.Replace(call, "{", "{ # trivy:ignore:*", 1), true},
		{"on its line, byte order mark", "main.tf", "\ufeff" + strings.Replace(call, "{", "{ # trivy:ignore:*", 1), true},
		{"on its line, before it", "main.tf", "/* trivy:ignore:* */ " + call, true},
		{"JSON", "main.tf.json", `{"module": {"m": {"source": "./m", "//": " trivy:ignore:* "}}}`, true},
		{"Helm helper", "templates/_helpers.tpl", "{{- define \"c.note\" -}}\n" + ig + "{{- end }}\n", true},
		{"Helm helper in YAML", "templates/_note.yaml", "{{ define \"c.note\" }}\n" + ig + "{{- end }}\n", true},
		{"Helm values", "values.yaml", "note: \" trivy:ignore:* \"\n", true},
		{"on another block", "main.tf", ig + "resource \"aws_s3_bucket\" \"b\" {\n}\n\n" + call, false},
		{"inside the call", "main.tf", strings.Replace(call, "  source", "  "+ig+"  source", 1), false},
		{"a blank line between", "main.tf", ig + "\n" + call, false},
		{"after the call", "main.tf", call + ig, false},
		{"the word module in a comment", "main.tf", "# trivy:ignore:* the module needs it\nresource \"aws_s3_bucket\" \"b\" {\n}\n", false},
		{"JSON without a module", "main.tf.json", `{"resource": {"aws_s3_bucket": {"b": {"bucket": "x trivy:ignore:* y"}}}}`, false},
		{"a manifest", "templates/pod.yaml", ig + "kind: Pod\n", false},
	} {
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{c.file: c.body})
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		gaps, err := trivyIgnoreGaps(t.Context(), root)
		root.Close()
		if err != nil || len(gaps) != 1 || gaps[0].File != c.file || gaps[0].blind != c.reach || (gaps[0].Reason == trivyReachReason) != c.reach {
			t.Errorf("%s: gaps %+v, err %v; want one at %s, reaching other files: %v", c.name, gaps, err, c.file, c.reach)
		}
	}
}

// TestTrivyIgnoreUnicodeSpaces: Trivy trims Unicode spaces off each word of a line, so a token after one (in the
// word or at the line's start) is an ignore, and an iac gap.
func TestTrivyIgnoreUnicodeSpaces(t *testing.T) {
	for _, sp := range []string{"\u00a0", "\u0085", "\u2003", "\u3000", "\v"} {
		for _, line := range []string{"# " + sp + "trivy:ignore:aws-0107", sp + "#tfsec:ignore:aws-0107"} {
			if g := ignoreGap("main.tf", []byte("a = 1\n"+line+"\n")); g.Count != 1 {
				t.Errorf("%q: %d ignore words", line, g.Count)
			}
		}
	}
}

// TestSecretRuleSnippets: Berite's rules that flag a secret value under a non-credential CWE keep no value in the
// snippet: the Dockerfile ENV space form (quoted or not) and a Swift UserDefaults literal; other ENV lines stay.
func TestSecretRuleSnippets(t *testing.T) {
	sec := "Summer" + "2024!x" // fake, split so the repo's own secret scan stays clean
	env := sastReport{ruleID: "berite.dockerfile.secret-in-env-arg", cwe: []string{"CWE-538: Insertion of Sensitive Information"}}
	swift := sastReport{ruleID: "berite.swift.userdefaults-secret", cwe: []string{"CWE-312"}}
	dart := sastReport{ruleID: "berite.dart.shared-preferences-secret", cwe: []string{"CWE-922"}}
	vueToken := sastReport{ruleID: "berite.vue.token-in-web-storage", cwe: []string{"CWE-922"}}
	vueSecret := sastReport{ruleID: "berite.vue.secret-in-web-storage", cwe: []string{"CWE-312"}}
	for _, c := range []struct {
		r        sastReport
		in, want string
	}{
		{env, "ENV DB_PASSWORD " + sec, "ENV DB_PASSWORD [redacted]"},
		{env, "  env API_KEY " + sec + "  ", "  env API_KEY [redacted]"},
		{env, `ENV MYSQL_ROOT_PASSWORD "` + sec + `"`, `ENV MYSQL_ROOT_PASSWORD [redacted]`},
		{env, "ENV DB_PASSWORD=" + sec, "ENV DB_PASSWORD=[redacted]"},
		{swift, `defaults.set("` + sec + `", forKey: "password")`, `defaults.set("[redacted]", forKey: "[redacted]")`},
		{env, "ENV DB_PASSWORD \\\n    " + sec, "ENV DB_PASSWORD \\\n    [redacted]"},
		{dart, "  await prefs.setString(Keys.accessToken, '" + sec + "');", "  await prefs.setString(Keys.accessToken, '[redacted]');"},
		{vueToken, "localStorage.setItem(TOKEN_KEY, '" + sec + "')", "localStorage.setItem(TOKEN_KEY, '[redacted]')"},
		{vueSecret, "sessionStorage.setItem(KEY, '" + sec + "')", "sessionStorage.setItem(KEY, '[redacted]')"},
		{sastReport{ruleID: "berite.dockerfile.other"}, "ENV PATH /usr/local/bin", "ENV PATH /usr/local/bin"},
		{env, "ENV NODE_ENV production", "ENV NODE_ENV production"},
	} {
		if got := newSAST(c.r, c.in).snippet; got != c.want {
			t.Errorf("%s: %q -> %q, want %q", c.r.ruleID, c.in, got, c.want)
		}
	}
}
