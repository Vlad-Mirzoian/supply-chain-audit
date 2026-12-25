// Package common defines the ecosystem plugin interface: everything
// that differs between npm, PyPI and Maven is hidden behind it.
package common

import (
	"context"
	"os"
	"path/filepath"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// Options control graph construction.
type Options struct {
	Net        *netx.Client
	IncludeDev bool
	// MaxRounds bounds the PyPI re-selection loop of the resolver.
	MaxRounds int
	// ForceResolve ignores lockfiles and resolves from manifests.
	ForceResolve bool
	// Root is the folder whose files belong to the project (boundary.Root); empty:
	// that of the project folder.
	Root string
}

// Plugin is implemented by every ecosystem.
type Plugin interface {
	Name() string
	// Detect returns the manifests and lockfiles of this ecosystem in dir.
	Detect(dir string) []string
	// Load builds the dependency graph of the project in dir.
	Load(ctx context.Context, dir string, opt Options) (*model.Graph, error)
}

// Exists reports whether dir/name is a regular file.
func Exists(dir, name string) bool {
	st, err := os.Stat(filepath.Join(dir, name))
	return err == nil && !st.IsDir()
}

// DirName returns the name of the project directory, used as the root name
// when the manifest does not declare one ("." becomes the working directory's
// name instead of ".").
func DirName(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return filepath.Base(dir)
}

// WalkRoot returns the directory to walk for dir: filepath.WalkDir does not
// enter a symbolic link, so a project that is given as one would look empty.
func WalkRoot(dir string) string {
	if p, err := filepath.EvalSymlinks(dir); err == nil {
		return p
	}
	return dir
}

// SkipDir reports whether a walk over the source tree of a project leaves a
// directory of this name out: installed dependencies, generated output and the
// data of git are not source files of the project.
func SkipDir(name string) bool {
	switch name {
	case "node_modules", ".git", "dist", "build", "coverage", ".venv", "venv", "site-packages", "__pycache__", "vendor", "target":
		return true
	}
	return false
}
