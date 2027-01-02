package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every scanner image embeds this file as its berite-exec and starts its entrypoint with it.
func TestDockerfiles(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	scanners := []string{"artemis", "bandit", "betterleaks", "fetch", "git", "gitleaks", "gosec", "govulncheck", "grant", "grype",
		"kubescape", "nuclei", "opengrep", "osv-scanner", "prowler", "syft", "trivy", "vuls", "zap"}
	ep := regexp.MustCompile(`(?m)^ENTRYPOINT \["/berite-exec"[],]`)
	for _, n := range scanners {
		b, err := os.ReadFile(filepath.Join("..", "..", "deploy", n, "Dockerfile"))
		if err != nil {
			t.Fatal(err)
		}
		d := string(b)
		if !strings.Contains(d, "COPY <<'EOF' /src/main.go\n"+string(src)+"EOF\n") {
			t.Errorf("%s: its berite-exec source differs from cmd/berite-exec/main.go", n)
		}
		if !strings.Contains(d, "\nCOPY --from=berite-exec /berite-exec /berite-exec\n") || len(ep.FindAllString(d, -1)) != 1 {
			t.Errorf("%s: berite-exec not copied, or not the entrypoint's first word", n)
		}
	}
}

func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "berite-exec")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func TestShim(t *testing.T) {
	bin := build(t)
	dir := t.TempDir()
	out, errf := filepath.Join(dir, "stdout"), filepath.Join(dir, "stderr")
	run := func(env []string, args ...string) (int, string) {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), env...)
		b, _ := cmd.CombinedOutput()
		return cmd.ProcessState.ExitCode(), string(b)
	}

	// Without the env: a plain exec, output where it always went (Docker).
	if code, got := run(nil, "sh", "-c", "echo plain; exit 4"); code != 4 || got != "plain\n" {
		t.Errorf("plain: %d %q", code, got)
	}
	// With it: stdout and stderr in their own files, the exit code kept, the two variables gone from the tool's env.
	env := []string{"BERITE_STDOUT=" + out, "BERITE_STDERR=" + errf}
	code, got := run(env, "sh", "-c", `echo "out ${BERITE_STDOUT-unset}"; echo err >&2; exit 7`)
	o, _ := os.ReadFile(out)
	e, _ := os.ReadFile(errf)
	fi, _ := os.Stat(out)
	if code != 7 || got != "" || string(o) != "out unset\n" || string(e) != "err\n" || fi.Mode().Perm() != 0o644 {
		t.Errorf("files: exit %d, terminal %q, stdout %q, stderr %q, mode %v", code, got, o, e, fi.Mode())
	}
	// Only new files: an existing one (or a planted link) is refused, nothing runs.
	if code, got := run(env, "sh", "-c", "echo ran"); code != 127 || !strings.Contains(got, "file exists") {
		t.Errorf("existing file: %d %q", code, got)
	}
	os.Remove(out)
	os.Remove(errf)
	os.Symlink(filepath.Join(dir, "elsewhere"), out)
	if code, got := run(env, "sh", "-c", "echo ran"); code != 127 || strings.Contains(got, "ran") {
		t.Errorf("symlink: %d %q", code, got)
	}
	if _, err := os.Stat(filepath.Join(dir, "elsewhere")); err == nil {
		t.Error("followed the link")
	}
	if code, _ := run(nil, "no-such-tool"); code != 127 {
		t.Errorf("missing tool: %d", code)
	}
}
