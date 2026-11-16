package scan

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var errOutside = errors.New("path is outside BERITE_SCAN_ROOT")

// Resolve turns p (absolute, or relative to root) into a symlink-free absolute directory path that is root
// or lies inside it. Traversal ("..") and symlinks pointing outside root are rejected.
func Resolve(root, p string) (string, error) {
	if root == "" {
		return "", errors.New("scanning disabled: BERITE_SCAN_ROOT is not set")
	}
	if p == "" || strings.ContainsRune(p, 0) {
		return "", errors.New("path is required")
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", errors.New("BERITE_SCAN_ROOT is not accessible")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(rootReal, p)
	}
	// Containment of the cleaned input comes first, so a path outside the root never reveals
	// whether it exists (SEC-07).
	if p = filepath.Clean(p); !within(rootReal, p) && !within(rootAbs, p) {
		return "", errOutside
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", errors.New("path does not exist")
	}
	if !within(rootReal, real) {
		return "", errOutside
	}
	if fi, err := os.Stat(real); err != nil || !fi.IsDir() {
		return "", errors.New("path is not a directory")
	}
	return real, nil
}

// within reports whether p is base or lies below it (lexically).
func within(base, p string) bool {
	rel, err := filepath.Rel(base, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
