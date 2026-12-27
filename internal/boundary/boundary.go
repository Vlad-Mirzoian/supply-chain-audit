// Package boundary says which files of the disk belong to a scanned project. The
// project is not trusted: it can name any file (`-r ../../secret`) or hold a
// symbolic link to one, and what ssca reads can end up in a report that other
// people see.
package boundary

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ErrOutside is the error of Check.
var ErrOutside = errors.New("outside of the repository, so it was not read")

// Root returns the folder whose files belong to the project in dir: the git
// repository around it or, without one, dir itself. Files of a repository
// outside of dir are common: `-r ../base.txt`, a lockfile that is a link to
// the one of the workspace.
func Root(dir string) string {
	dir = resolve(dir)
	for p := dir; ; p = filepath.Dir(p) {
		if _, err := os.Lstat(filepath.Join(p, ".git")); err == nil {
			return p
		}
		if p == filepath.Dir(p) {
			return dir
		}
	}
}

// Check returns ErrOutside if file, or what it links to, is not below root or
// is part of the data of git, which can hold credentials. A file that does not
// exist is left to the caller, who tries to read it.
func Check(root, file string) error {
	rel, err := filepath.Rel(resolve(root), resolve(file))
	if err != nil || !filepath.IsLocal(rel) {
		return ErrOutside
	}
	if slices.ContainsFunc(strings.Split(filepath.ToSlash(rel), "/"), func(s string) bool { return strings.EqualFold(s, ".git") }) {
		return ErrOutside
	}
	return nil
}

// resolve is the absolute path without symbolic links. Of a file that does not
// exist only the links of the folders that do exist are followed.
func resolve(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		p = a
	}
	for d, rest := p, ""; ; d, rest = filepath.Dir(d), filepath.Join(filepath.Base(d), rest) {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			return filepath.Join(r, rest)
		}
		if d == filepath.Dir(d) {
			return p
		}
	}
}
