package scan

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/berite-dev/berite/internal/queue"
	"github.com/jackc/pgx/v5"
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
// More than maxFiles tracked files, maxTrackedNames bytes of their names or maxBytes of copied files fails
// repo_too_large before the next name is kept: the list lives in a 64 MiB worker. A name of maxIndexName bytes or more
// fails git_unsupported: the index must not make the worker read or hold a name of any length.
// shortcut: a .git file (linked worktree, submodule checkout), a split index or a SHA-256 repo fails the scan
// with git_unsupported (include_untracked scans everything); support them when a user needs it.
func copyTracked(src *os.Root, dst string, chown bool, maxFiles, maxBytes int64) (tracked []string, err error) {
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
	r := bufio.NewReaderSize(idx, maxIndexName) // ReadSlice below reads no name past it
	var e [64]byte                              // header (12), then per entry: stat data (40) + SHA-1 (20) + flags (2) [+ extended flags (2)]
	if _, err := io.ReadFull(r, e[:12]); err != nil || string(e[:4]) != "DIRC" {
		return nil, bad(".git/index: not an index (%v)", err)
	}
	version, count := binary.BigEndian.Uint32(e[4:]), binary.BigEndian.Uint32(e[8:])
	if version < 2 || version > 4 {
		return nil, bad(".git/index: version %d", version)
	}
	var path []byte
	names, left := 0, maxBytes // bytes of the names kept in tracked; bytes left to copy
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
		suffix, err := r.ReadSlice(0) // bufio.ErrBufferFull: a name over maxIndexName
		if err != nil {
			return nil, bad(".git/index: %v", err)
		}
		path = append(path, suffix[:len(suffix)-1]...)
		if len(path) >= maxIndexName { // v4 prefix compression can grow a name past one read
			return nil, bad(".git/index: a name of %d bytes or more", maxIndexName)
		}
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
		name := string(path)
		kept := strings.ToValidUTF8(name, "\uFFFD") // as a scanner's JSON report names it; Postgres refuses invalid UTF-8
		if names += len(kept); int64(len(tracked)) >= maxFiles || names > maxTrackedNames {
			return nil, &classErr{"repo_too_large", fmt.Errorf("%w: work tree over BERITE_REPO_MAX_FILES (%d tracked files) or %d MiB of tracked paths",
				queue.ErrNoRetry, maxFiles, maxTrackedNames>>20)}
		}
		tracked = append(tracked, kept)
		if err := copyFile(src, out, name, mode&0o111 != 0, chown, &left); err != nil {
			return nil, err
		}
		if left < 0 {
			return nil, &classErr{"repo_too_large", fmt.Errorf("%w: work tree over BERITE_REPO_MAX_BYTES (%d bytes of tracked files)", queue.ErrNoRetry, maxBytes)}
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

// Bounds on what a work tree's index makes copyTracked hold: the names' bytes (a path scan keeps them until finish,
// 16 MiB is a 56-byte average path at the default file cap) and one name (real paths stay under PATH_MAX).
const (
	maxTrackedNames = 16 << 20
	maxIndexName    = 64 << 10
)

// goneFiles adds to tracked the files of asset's open findings that src no longer has, so finish can fix them: a file
// removed from the index is not in tracked. A name with U+FFFD may stand for invalid UTF-8 on disk, so it is left out.
func (s *Service) goneFiles(ctx context.Context, asset string, src *os.Root, tracked []string) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT DISTINCT file FROM finding
		WHERE asset = $1 AND status = 'open' AND kind NOT IN ('dependency', 'license') AND file <> ''`, asset)
	if err != nil {
		return nil, err
	}
	var file string
	_, err = pgx.ForEachRow(rows, []any{&file}, func() error {
		if _, err := src.Lstat(file); !strings.ContainsRune(file, utf8.RuneError) &&
			(errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)) {
			tracked = append(tracked, file)
		}
		return nil
	})
	return tracked, err
}

// copyFile copies one tracked file; a file deleted (or replaced by a non-file or a symlink: openRegular) in the work
// tree is skipped. exec (index mode 100755) keeps the owner's execute bit: Opengrep reads an extension-less script
// (bin/foo) as Ruby, Python or JS only when it is executable and has a shebang. It copies at most *left+1 bytes and
// counts them down from *left.
func copyFile(src, dst *os.Root, name string, exec, chown bool, left *int64) error {
	in, err := openRegular(src, name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, errNotRegular) || errors.Is(err, errSymlink) {
		return nil
	}
	if err != nil {
		return err
	}
	defer in.Close()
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
	// 4 MiB at a time, each copy_file_range on Linux (a reflink where the filesystem has them): the worker's memory
	// limit counts the copy's dirty page cache, so dst's filesystem is flushed at each 4 MiB of *left, across files.
	for err == nil {
		chunk, before := min(*left+1, 4<<20), *left
		var n int64
		n, err = io.Copy(out, io.LimitReader(in, chunk))
		if *left -= n; *left>>22 != before>>22 {
			trackedSync(out)
		}
		if n < chunk || *left < 0 {
			break
		}
	}
	if chown && err == nil {
		err = out.Chown(65534, 65534)
	}
	return errors.Join(err, out.Close())
}

var trackedSync = syncFS // a var for the tests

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
