package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/sarif"
)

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
