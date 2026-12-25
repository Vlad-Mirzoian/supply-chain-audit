package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
)

// A lockfile that is a link is read if it leads to a file of the repository,
// as in a workspace. Any other one is not: messages of the parsers quote parts
// of the file.
func TestLinkedLockfile(t *testing.T) {
	top := tree(t, map[string]string{"private.json": npmLock("app", ""), "repo/.git/HEAD": "x", "repo/lock.json": npmLock("app", ""),
		"repo/in/package.json": npmManifest("app", ""), "repo/out/package.json": npmManifest("app", "")})
	for at, to := range map[string]string{"in": "../lock.json", "out": "../../private.json"} {
		if err := os.Symlink(filepath.FromSlash(to), filepath.Join(top, "repo", at, "package-lock.json")); err != nil {
			t.Skip("no symbolic links here:", err)
		}
	}
	if _, _, err := BuildGraph(context.Background(), filepath.Join(top, "repo", "in"), "", common.Options{}); err != nil {
		t.Errorf("link inside of the repository: %v", err)
	}
	_, _, err := BuildGraph(context.Background(), filepath.Join(top, "repo", "out"), "", common.Options{})
	if !errors.Is(err, boundary.ErrOutside) || !strings.HasPrefix(err.Error(), "npm: package-lock.json: ") {
		t.Errorf("link to another file: %v", err)
	}
	ov, err := scanAll(t, filepath.Join(top, "repo"), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := byPath(t, ov, "out").Report.Incomplete; ov.Verdict != "INCOMPLETE" || !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "package-lock.json: outside of the repository") }) {
		t.Errorf("recursive: verdict %s, incomplete %q", ov.Verdict, got)
	}
}

// With --recursive every project may use the files of the scanned folder, also
// if that is not a git repository.
func TestRecursiveRoot(t *testing.T) {
	dir := tree(t, map[string]string{"requirements/base.in": "", "base.txt": "", "api/requirements.txt": "-r ../base.txt\n-r ../../x.txt\n"})
	ov, err := scanAll(t, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	inc := byPath(t, ov, "api").Report.Incomplete
	if len(inc) != 1 || !strings.Contains(inc[0], "-r ../../x.txt (outside of the repository") {
		t.Errorf("incomplete %q", inc)
	}
}
