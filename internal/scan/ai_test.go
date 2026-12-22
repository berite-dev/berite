package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRemoved(t *testing.T) {
	for _, tc := range []struct {
		orig, red string
		want      []string
	}{
		{`x = "abcd" + "efgh"`, `x = "[redacted]" + "[redacted]"`, []string{"abcd", "efgh"}},
		{"ADMIN_PIN=4711", "ADMIN_PIN=[redacted]", []string{"4711"}},
		{"[redacted] tail", "[redacted] tail", []string{"[redacted]"}}, // already redacted: replacing it changes nothing
		{"no secret", "no secret", nil},
		{"cat <<EOF", "cat <<EOF [redacted]", []string{"cat <<EOF"}}, // the kept text changed: all of it
	} {
		if got := removed(tc.orig, tc.red); !slices.Equal(got, tc.want) {
			t.Errorf("removed(%q, %q) = %q, want %q", tc.orig, tc.red, got, tc.want)
		}
	}
}

// A quoted .env value over several lines is masked on every line, also when the quote never closes.
func TestAICodeDotenvMultiline(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	asset := filepath.Join(root, "proj")
	blob := []string{randText("abcdefghijklmnopqrstuvwxyz0123456789", 24), randText("abcdefghijklmnopqrstuvwxyz0123456789", 24)}
	os.MkdirAll(asset, 0o755)
	os.WriteFile(filepath.Join(asset, ".env.production"), []byte("LICENSE_BLOB=\"first line\n"+blob[0]+"\n"+blob[1]+"\n\"\nDEBUG=1\n"), 0o644)
	os.WriteFile(filepath.Join(asset, "tail.env"), []byte("A=1\nB='"+blob[0]+"\n"+blob[1]), 0o644)
	s := &Service{Root: root}
	for _, tc := range []struct{ file, want string }{
		{".env.production", "      1 | LICENSE_BLOB=[redacted]\n>     2 | [redacted]\n      3 | [redacted]\n      4 | [redacted]\"\n      5 | DEBUG=[redacted]"},
		{"tail.env", "      1 | A=[redacted]\n>     2 | B=[redacted]\n      3 | [redacted]"},
	} {
		line := 2
		got := s.aiCode(&findingRow{Asset: asset, Kind: "sast", File: tc.file, Line: &line}, nil)
		if strings.Contains(got, "first line") || strings.Contains(got, blob[0]) || strings.Contains(got, blob[1]) || !strings.Contains(got, tc.want) {
			t.Errorf("%s: sent\n%s\nwant\n%s", tc.file, got, tc.want)
		}
	}
}

// A secret known on the asset whose start a rule also matches is hidden whole: the rules and the known values are one
// pass, so the rest of the value can't stay behind.
func TestAICodeKnownValues(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	asset := filepath.Join(root, "proj")
	os.MkdirAll(asset, 0o755)
	value := "ghp_" + randText("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 36) + "-tail" + randText("abcdefghij", 8)
	os.WriteFile(filepath.Join(asset, "deploy.yml"), []byte("steps:\n  - run: git clone "+value+"\n"), 0o644)
	line := 2
	got := (&Service{Root: root}).aiCode(&findingRow{Asset: asset, Kind: "sast", File: "deploy.yml", Line: &line}, []string{value})
	if strings.Contains(got, value[40:]) || !strings.Contains(got, "git clone [redacted]") { // value[40:]: past the token a rule finds
		t.Errorf("sent\n%s", got)
	}
}
