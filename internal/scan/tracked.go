package scan

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/berite-dev/berite/internal/queue"
)

// copyTracked copies the regular files that src's .git/index lists into dst (created 0700, files 0600, or 0700 when
// git tracks them as executable), so the scanners see what git tracks and not gitignored or untracked files (a
// local .env, build output, node_modules).
// It reads the index itself, so no git binary runs on a hostile repo (core.fsmonitor and friends).
// tracked lists every regular file the index holds (also those deleted from the work tree): the paths a
// tracked-only scan can see. It is nil when src has no .git (not a work tree: the caller scans src as
// is) and non-nil, maybe empty, for a work tree.
// Skipped: symlinks and submodules (gitlinks; their files live in another index), entries missing from the work
// tree. chown hands the copy to 65534 when the worker runs as root (scanners never run as root).
// More than maxFiles tracked files fails repo_too_large before the next name is kept: the list lives in a 64 MiB worker.
// shortcut: a .git file (linked worktree, submodule checkout), a split index or a SHA-256 repo fails the scan
// with git_unsupported (include_untracked scans everything); support them when a user needs it.
func copyTracked(src *os.Root, dst string, chown bool, maxFiles int64) (tracked []string, err error) {
	fi, err := src.Lstat(".git")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	tracked = []string{} // non-nil: a work tree, even with nothing tracked
	bad := func(format string, a ...any) error {
		return &classErr{"git_unsupported", fmt.Errorf(format, a...)}
	}
	if !fi.IsDir() {
		return nil, bad(".git is not a directory (linked worktree or submodule)")
	}
	if err := os.Mkdir(dst, 0o700); err != nil {
		return nil, err
	}
	if chown {
		os.Lchown(dst, 65534, 65534)
	}
	// O_NONBLOCK: a FIFO there must not hang the worker; only a regular file is read.
	idx, err := src.OpenFile(".git/index", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return tracked, nil // fresh repo, nothing tracked yet
	}
	if err != nil {
		return nil, err
	}
	defer idx.Close()
	if fi, err = idx.Stat(); err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, bad(".git/index is not a regular file")
	}
	out, err := os.OpenRoot(dst)
	if err != nil {
		return nil, err
	}
	defer out.Close()
	r := bufio.NewReader(idx)
	var e [64]byte // header (12), then per entry: stat data (40) + SHA-1 (20) + flags (2) [+ extended flags (2)]
	if _, err := io.ReadFull(r, e[:12]); err != nil || string(e[:4]) != "DIRC" {
		return nil, bad(".git/index: not an index (%v)", err)
	}
	version, count := binary.BigEndian.Uint32(e[4:]), binary.BigEndian.Uint32(e[8:])
	if version < 2 || version > 4 {
		return nil, bad(".git/index: version %d", version)
	}
	var path []byte
	for range count {
		if _, err := io.ReadFull(r, e[:62]); err != nil {
			return nil, bad(".git/index: %v", err)
		}
		mode, flags := binary.BigEndian.Uint32(e[24:]), binary.BigEndian.Uint16(e[60:])
		n := 62
		if version >= 3 && flags&0x4000 != 0 {
			if _, err := io.ReadFull(r, e[62:64]); err != nil {
				return nil, bad(".git/index: %v", err)
			}
			n = 64
		}
		keep := 0
		if version == 4 { // prefix compression: keep the previous path minus k trailing bytes
			k, err := offsetVarint(r)
			if err != nil || k > len(path) {
				return nil, bad(".git/index: bad path prefix")
			}
			keep = len(path) - k
		}
		path = path[:keep]
		suffix, err := r.ReadBytes(0)
		if err != nil {
			return nil, bad(".git/index: %v", err)
		}
		path = append(path, suffix[:len(suffix)-1]...)
		if version < 4 { // NUL padding to a multiple of 8
			if _, err := r.Discard((n+len(path)+8)&^7 - (n + len(path) + 1)); err != nil {
				return nil, bad(".git/index: %v", err)
			}
		}
		// A wrong hash size (SHA-256 repo) or a corrupt entry shows up as a name length mismatch.
		if l := int(flags & 0xfff); l != min(len(path), 0xfff) {
			return nil, bad(".git/index: entry %q: name length %d", path, l)
		}
		if mode>>12 != 0o10 || flags>>12&3 > 1 { // regular files only; one stage of a merge conflict
			continue
		}
		if int64(len(tracked)) >= maxFiles {
			return nil, &classErr{"repo_too_large", fmt.Errorf("%w: work tree over BERITE_REPO_MAX_FILES (%d tracked files)", queue.ErrNoRetry, maxFiles)}
		}
		name := string(path)
		tracked = append(tracked, strings.ToValidUTF8(name, "\uFFFD")) // as a scanner's JSON report names it; Postgres refuses invalid UTF-8
		if err := copyFile(src, out, name, mode&0o111 != 0, chown); err != nil {
			return nil, err
		}
	}
	// Extensions until the trailing SHA-1. A split index keeps most entries in another file: refuse it.
	for {
		pos, err := idx.Seek(0, io.SeekCurrent)
		if err != nil {
			return nil, err
		}
		if fi.Size()-(pos-int64(r.Buffered())) <= 20 {
			return tracked, nil
		}
		if _, err := io.ReadFull(r, e[:8]); err != nil {
			return nil, bad(".git/index: %v", err)
		}
		if string(e[:4]) == "link" {
			return nil, bad(".git/index: split index")
		}
		if _, err := r.Discard(int(binary.BigEndian.Uint32(e[4:8]))); err != nil {
			return nil, bad(".git/index: %v", err)
		}
	}
}

// copyFile copies one tracked file; a file deleted (or replaced by a non-file) in the work tree is skipped. exec
// (index mode 100755) keeps the owner's execute bit: Opengrep reads an extension-less script (bin/foo) as Ruby,
// Python or JS only when it is executable and has a shebang.
func copyFile(src, dst *os.Root, name string, exec, chown bool) error {
	// O_NONBLOCK: a FIFO where a file was tracked must not hang the worker.
	in, err := src.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil
	}
	if err != nil {
		return err
	}
	defer in.Close()
	if fi, err := in.Stat(); err != nil || !fi.Mode().IsRegular() {
		return err
	}
	if dir := filepath.Dir(name); dir != "." {
		if err := dst.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		for d := dir; chown && d != "."; d = filepath.Dir(d) {
			dst.Lchown(d, 65534, 65534)
		}
	}
	out, err := dst.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, map[bool]os.FileMode{false: 0o600, true: 0o700}[exec])
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in) // copy_file_range on Linux: a reflink where the filesystem has them
	if chown && err == nil {
		err = out.Chown(65534, 65534)
	}
	return errors.Join(err, out.Close())
}

// offsetVarint reads git's index-v4 offset encoding (varint.c: each continuation adds one before shifting).
func offsetVarint(r *bufio.Reader) (int, error) {
	b, err := r.ReadByte()
	v := int(b & 0x7f)
	for err == nil && b&0x80 != 0 && v < 1<<24 {
		if b, err = r.ReadByte(); err == nil {
			v = (v+1)<<7 | int(b&0x7f)
		}
	}
	return v, err
}
