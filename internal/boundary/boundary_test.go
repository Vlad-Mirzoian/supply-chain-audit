package boundary

import (
	"os"
	"path/filepath"
	"testing"
)

// A project may use every file of its repository, except the data of git, and
// without a repository only those of its own folder. A link counts as the file
// that it leads to.
func TestCheck(t *testing.T) {
	top := t.TempDir()
	for _, f := range []string{"secret.txt", "repo/.git/config", "repo/base.txt", "repo/app/a.txt", "plain/app/a.txt", "plain/base.txt"} {
		p := filepath.Join(top, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	links := true
	for at, to := range map[string]string{"repo/app/out": "../../secret.txt", "repo/app/in": "../base.txt", "repo/app/git": "../.git", "repo/app/up": "../.."} {
		if err := os.Symlink(filepath.FromSlash(to), filepath.Join(top, filepath.FromSlash(at))); err != nil {
			links = false
		}
	}
	for _, c := range []struct {
		dir, file string
		ok, link  bool
	}{
		{"repo/app", "a.txt", true, false},
		{"repo/app", "../base.txt", true, false},
		{"repo/app", "none.txt", true, false}, // reading it gives the error
		{"repo/app", "none/none/x.txt", true, false},
		{"repo/app", "../../secret.txt", false, false},
		{"repo/app", "../../none/none/x.txt", false, false},
		{"repo/app", "../../none.txt", false, false},
		{"repo/app", "../.git/config", false, false},
		{"repo/app", "../.GIT/config", false, false},
		{"repo/app", "in", true, true},
		{"repo/app", "out", false, true},
		{"repo/app", "up/secret.txt", false, true},
		{"repo/app", "up/none.txt", false, true},
		{"repo/app", "up/none/none/x.txt", false, true},
		{"repo/app", "git/config", false, true},
		{"plain/app", "a.txt", true, false},
		{"plain/app", "../base.txt", false, false},
		{"plain", "app/../base.txt", true, false},
	} {
		if c.link && !links {
			continue
		}
		dir := filepath.Join(top, filepath.FromSlash(c.dir))
		if err := Check(Root(dir), filepath.Join(dir, filepath.FromSlash(c.file))); (err == nil) != c.ok {
			t.Errorf("%s in %s: %v", c.file, c.dir, err)
		}
	}
	// the project itself is reached through a link, as the temporary folder of macOS
	if at := filepath.Join(top, "link"); os.Symlink("repo", at) == nil {
		for f, ok := range map[string]bool{"app/a.txt": true, "none.txt": true, "none/none/x.txt": true, "../secret.txt": false, "app/up/none/x.txt": false} {
			if err := Check(Root(at), at+string(filepath.Separator)+filepath.FromSlash(f)); (err == nil) != ok {
				t.Errorf("%s in a linked project: %v", f, err)
			}
		}
	}
	// a file with an absolute path, as "-r /etc/passwd" is not
	if err := Check(Root(filepath.Join(top, "repo")), filepath.Join(top, "secret.txt")); err != ErrOutside {
		t.Errorf("absolute path: %v", err)
	}
}
