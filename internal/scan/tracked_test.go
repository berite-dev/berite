package scan

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/queue"
	"github.com/jackc/pgx/v5"
)

// gitRepo makes a work tree with tracked, ignored, untracked, symlinked and deleted files, staged in an index of
// the given version (2 or 4; an intent-to-add entry makes git write 3). Host git config is ignored.
func gitRepo(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	for name, body := range map[string]string{".gitignore": ".env\nbin/\n", "a.txt": "a", "sub/dir/b.txt": "b",
		"sub/dir/c.txt": "c", "gone.txt": "g", "ita.txt": "i", ".env": "secret", "bin/x": "x", "new.txt": "n"} {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o700)
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
	}
	os.Symlink("a.txt", filepath.Join(dir, "link"))
	os.Chmod(filepath.Join(dir, "sub/dir/c.txt"), 0o750) // tracked as 100755
	git("init", "-q")
	git("add", ".gitignore", "a.txt", "sub", "gone.txt", "link")
	if version == "3" {
		git("add", "-N", "ita.txt")
	}
	git("update-index", "--index-version", version)
	os.Remove(filepath.Join(dir, "gone.txt"))
	return dir
}

func TestCopyTracked(t *testing.T) {
	for _, v := range []string{"2", "3", "4"} {
		src := gitRepo(t, v)
		root, _ := os.OpenRoot(src)
		dst := filepath.Join(t.TempDir(), "src")
		tracked, err := copyTracked(root, dst, false, 300_000, 2<<30)
		root.Close()
		if err != nil {
			t.Fatalf("v%s: %v", v, err)
		}
		var got []string
		filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
			if fi, _ := d.Info(); err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(dst, p)
				got = append(got, rel)
				if want := map[bool]fs.FileMode{false: 0o600, true: 0o700}[rel == "sub/dir/c.txt"]; fi.Mode() != want {
					t.Errorf("v%s %s: mode %v, want %v (executable kept for shebang scripts)", v, rel, fi.Mode(), want)
				}
			}
			return nil
		})
		want := []string{".gitignore", "a.txt", "sub/dir/b.txt", "sub/dir/c.txt"}
		if v == "3" {
			want = append(want, "ita.txt")
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("v%s copied %v, want %v (no .env, bin/, untracked, symlink or deleted file)", v, got, want)
		}
		want = append(want, "gone.txt") // the tracked set: deleted from the work tree, still in the index
		slices.Sort(want)
		slices.Sort(tracked)
		if !slices.Equal(tracked, want) {
			t.Errorf("v%s tracked %v, want %v", v, tracked, want)
		}
		if b, _ := os.ReadFile(filepath.Join(dst, "sub/dir/c.txt")); string(b) != "c" {
			t.Errorf("v%s: content %q", v, b)
		}
	}

	// Not a work tree: scanned as is. A .git file (linked worktree): refused with a class.
	plain := t.TempDir()
	root, _ := os.OpenRoot(plain)
	defer root.Close()
	if tracked, err := copyTracked(root, filepath.Join(t.TempDir(), "src"), false, 300_000, 2<<30); tracked != nil || err != nil {
		t.Errorf("plain dir: %v %v", tracked, err)
	}
	os.Mkdir(filepath.Join(plain, ".git"), 0o700) // fresh repo, no index: a work tree with nothing tracked
	if tracked, err := copyTracked(root, filepath.Join(t.TempDir(), "src"), false, 300_000, 2<<30); tracked == nil || len(tracked) != 0 || err != nil {
		t.Errorf("fresh repo: %#v %v, want non-nil empty", tracked, err)
	}
	os.Remove(filepath.Join(plain, ".git"))
	os.WriteFile(filepath.Join(plain, ".git"), []byte("gitdir: /elsewhere\n"), 0o600)
	var ce *classErr
	if _, err := copyTracked(root, filepath.Join(t.TempDir(), "src"), false, 300_000, 2<<30); !errors.As(err, &ce) || ce.class != "git_unsupported" {
		t.Errorf(".git file: %v", err)
	}
}

// A work tree with more tracked files than BERITE_REPO_MAX_FILES fails repo_too_large, no retry, like a clone.
func TestCopyTrackedMaxFiles(t *testing.T) {
	root, _ := os.OpenRoot(gitRepo(t, "2")) // five tracked files
	defer root.Close()
	var ce *classErr
	if _, err := copyTracked(root, filepath.Join(t.TempDir(), "src"), false, 4, 2<<30); !errors.As(err, &ce) || ce.class != "repo_too_large" ||
		!errors.Is(err, queue.ErrNoRetry) || !strings.Contains(err.Error(), "BERITE_REPO_MAX_FILES (4") {
		t.Errorf("5 files, cap 4: %v, want repo_too_large naming BERITE_REPO_MAX_FILES", err)
	}
	if tracked, err := copyTracked(root, filepath.Join(t.TempDir(), "src"), false, 5, 2<<30); err != nil || len(tracked) != 5 {
		t.Errorf("5 files, cap 5: %v %v", tracked, err)
	}
}

// A FIFO at .git/index fails the scan at once instead of blocking the worker on the open.
func TestCopyTrackedFIFOIndex(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, ".git"), 0o700)
	if err := syscall.Mkfifo(filepath.Join(dir, ".git", "index"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	done := make(chan error, 1)
	go func() {
		_, err := copyTracked(root, filepath.Join(t.TempDir(), "src"), false, 300_000, 2<<30)
		done <- err
	}()
	select {
	case err := <-done:
		if ce := (*classErr)(nil); !errors.As(err, &ce) || ce.class != "git_unsupported" {
			t.Errorf("FIFO index: %v, want git_unsupported", err)
		}
	case <-time.After(time.Second):
		w, _ := os.OpenFile(filepath.Join(dir, ".git", "index"), os.O_WRONLY|syscall.O_NONBLOCK, 0) // let the goroutine go
		w.Close()
		t.Fatal("copyTracked blocked on a FIFO .git/index")
	}
}

// The copy flushes its filesystem at each 4 MiB copied, counted across files: three 3 MiB files and one of 9 MiB give
// 4 flushes or more (none per file for the small ones), and the big one is copied whole.
func TestCopyTrackedSync(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, 9<<20+5)
	for i := range big {
		big[i] = byte(i * 7)
	}
	for _, f := range []string{"a", "b", "c"} {
		os.WriteFile(filepath.Join(dir, f), big[:3<<20], 0o600)
	}
	os.WriteFile(filepath.Join(dir, "big"), big, 0o600)
	cmd := exec.Command("sh", "-c", "git init -q && git add a b c big")
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git: %v %s", err, out)
	}
	syncs := 0
	defer func(f func(*os.File)) { trackedSync = f }(trackedSync)
	trackedSync = func(*os.File) { syncs++ }
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	dst := filepath.Join(t.TempDir(), "src")
	if _, err := copyTracked(root, dst, false, 300_000, 2<<30); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "big")); syncs < 4 || !bytes.Equal(b, big) {
		t.Errorf("18 MiB copied: %d flushes, want 4 or more; big file intact: %v", syncs, bytes.Equal(b, big))
	}
}

// TestTrackedScanE2E: a tracked file and a gitignored .env each hold a fake secret. By default only the tracked
// one is reported; include_untracked reports both. Needs what TestDependencyScanE2E needs, plus git.
func TestTrackedScanE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	repo := filepath.Join(root, "repo")
	os.Mkdir(repo, 0o700)
	for _, args := range [][]string{{"init", "-q"}, {"add", ".gitignore", "config.txt"}} {
		if args[0] == "add" {
			os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(".env\n"), 0o600)
			os.WriteFile(filepath.Join(repo, "config.txt"), []byte("aws_access_key_id = "+fakeAWSKey()+"\n"), 0o600)
			os.WriteFile(filepath.Join(repo, ".env"), []byte("AWS_ACCESS_KEY_ID="+fakeAWSKey()+"\n"), 0o600)
		}
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = repo, append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	for _, c := range []struct {
		untracked bool
		want      int
	}{{false, 1}, {true, 2}, {false, 1}} {
		sc := runScan(t, ctx, s, repo, c.untracked)
		if sc.Status != "done" || sc.Findings == nil || *sc.Findings != c.want || sc.Untracked != c.untracked {
			t.Errorf("include_untracked=%v: %+v, want %d findings", c.untracked, sc, c.want)
		}
		if _, err := os.Stat(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(sc.ID, 10), "src")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("tracked-file copy left behind: %v", err)
		}
	}
}

// TestTrackedRemovedE2E: a file git rm'd or git mv'd is in no index, but a tracked-only rescan fixes its finding; the
// moved file's finding is open under its new name. Needs what TestTrackedScanE2E needs.
func TestTrackedRemovedE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	repo := filepath.Join(root, "repo")
	os.Mkdir(repo, 0o700)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = repo, append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	for _, f := range []string{"a.txt", "b.txt"} {
		os.WriteFile(filepath.Join(repo, f), []byte("aws_access_key_id = "+fakeAWSKey()+"\n"), 0o600)
	}
	git("init", "-q")
	git("add", "a.txt", "b.txt")
	status := func() []string {
		t.Helper()
		rows, _ := s.Pool.Query(ctx, "SELECT file || ' ' || status FROM finding WHERE asset = $1 ORDER BY file", repo)
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if sc := runScan(t, ctx, s, repo, false); sc.Status != "done" || !slices.Equal(status(), []string{"a.txt open", "b.txt open"}) {
		t.Fatalf("first scan: %s %q", sc.Status, status())
	}
	git("rm", "-qf", "a.txt")
	git("mv", "b.txt", "c.txt")
	if sc := runScan(t, ctx, s, repo, false); sc.Status != "done" || !slices.Equal(status(), []string{"a.txt fixed", "b.txt fixed", "c.txt open"}) {
		t.Errorf("after git rm and git mv: %s %q", sc.Status, status())
	}
}
