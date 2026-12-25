package reach

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// A file of the application that was not read may use a package: its
// reachability is unknown. Before, files over 2 MB and files without read
// permission were skipped, the package was "not reachable", and a critical
// vulnerability in it passed the policy.
func TestUnreadSourceIsUnknown(t *testing.T) {
	const use = "const _ = require('lodash')\n"
	outside := t.TempDir()
	write(t, outside, "x.js", use)
	link := func(t *testing.T, to, at string) {
		if err := os.Symlink(to, at); err != nil {
			t.Skip("no symbolic links here:", err)
		}
	}
	lock := func(t *testing.T, p string) {
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(p, 0o755) })
		if f, err := os.Open(p); err == nil {
			f.Close()
			t.Skip("this user can read everything")
		}
	}
	for _, c := range []struct {
		name   string
		make   func(t *testing.T, dir string)
		want   string
		unread []string
	}{
		{"all read", func(t *testing.T, dir string) {}, No, nil},
		{"3 MB", func(t *testing.T, dir string) { write(t, dir, "src/big.js", use+strings.Repeat("//\n", 1<<20)) }, Yes, nil},
		{"too large", func(t *testing.T, dir string) {
			write(t, dir, "src/big.js", "")
			if err := os.Truncate(filepath.Join(dir, "src/big.js"), MaxArchive+1); err != nil {
				t.Fatal(err)
			}
		}, Unknown, []string{"src/big.js"}},
		{"file without permission", func(t *testing.T, dir string) {
			write(t, dir, "src/a.js", use)
			lock(t, filepath.Join(dir, "src/a.js"))
		}, Unknown, []string{"src/a.js"}},
		{"folder without permission", func(t *testing.T, dir string) {
			write(t, dir, "src/a.js", use)
			lock(t, filepath.Join(dir, "src"))
		}, Unknown, []string{"src"}},
		{"link to a folder outside", func(t *testing.T, dir string) { link(t, outside, filepath.Join(dir, "shared")) }, Unknown, []string{"shared"}},
		{"link to a folder inside", func(t *testing.T, dir string) {
			write(t, dir, "src/b.js", "")
			link(t, "src", filepath.Join(dir, "lib"))
		}, No, nil},
		{"link to a file outside", func(t *testing.T, dir string) { link(t, filepath.Join(outside, "x.js"), filepath.Join(dir, "x.js")) }, Yes, nil},
		{"link that points nowhere", func(t *testing.T, dir string) { link(t, "none.js", filepath.Join(dir, "y.js")) }, No, nil},
		// neither a test nor an installed package nor data says what the application uses
		{"not the application", func(t *testing.T, dir string) {
			link(t, outside, filepath.Join(dir, "node_modules"))
			write(t, dir, "data.json", `["lodash"]`+strings.Repeat(" ", maxConfig))
			write(t, dir, "tests/a.js", use)
			lock(t, filepath.Join(dir, "tests"))
		}, No, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, "index.js", "require('left-pad')\n")
			c.make(t, dir)
			a := &Analyzer{Net: netx.New("", true), Dir: dir}
			lodash := &model.Component{PURL: "pkg:npm/lodash@4.17.20", Name: "lodash", Version: "4.17.20", Ecosystem: model.NPM, Scope: model.ScopeRuntime}
			if got := a.Run(context.Background(), graph(lodash))[lodash.PURL]; got != c.want {
				t.Errorf("reachable = %q, want %q", got, c.want)
			}
			if got := a.Unread[model.NPM]; !reflect.DeepEqual(got, c.unread) {
				t.Errorf("unread = %v, want %v", got, c.unread)
			}
			if len(a.NoSource) > 0 {
				t.Errorf("no source: %v", a.NoSource)
			}
		})
	}
}
