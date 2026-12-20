package scan

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var errOutside = errors.New("path is outside BERITE_SCAN_ROOT")

// kubePath is a scan-root subPath Berite's admission policy admits on Kubernetes (the chart's admission-policy.yaml
// has the same regex); the scan root itself is mounted whole.
var kubePath = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$`)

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
	// whether it exists.
	if p = filepath.Clean(p); !within(rootReal, p) && !within(rootAbs, p) {
		return "", errOutside
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		// the deepest ancestor that resolves decides, so a missing path behind a symlink that leaves the root reads
		// as outside too and the answer never depends on what exists outside the root
		for q := filepath.Dir(p); q != filepath.Dir(q); q = filepath.Dir(q) {
			if r, err := filepath.EvalSymlinks(q); err == nil {
				if !within(rootReal, r) {
					return "", errOutside
				}
				break
			}
		}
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
