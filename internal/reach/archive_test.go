package reach

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/npm"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/pypi"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

func tarball(t *testing.T, files ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for i := 0; i < len(files); i += 2 {
		if err := tw.WriteHeader(&tar.Header{Name: files[i], Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[i+1]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(files[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func wheel(t *testing.T, files ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for i := 0; i < len(files); i += 2 {
		method := zip.Store
		if len(files[i+1]) > 1<<20 {
			method = zip.Deflate
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: files[i], Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(files[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// A damaged archive may hide the import of a child, so every child counts as
// used. Before, the readable part was taken for the whole package, the child
// came out as unreachable, and its vulnerabilities could be reported as
// not affected.
func TestDamagedArchive(t *testing.T) {
	js := tarball(t, "package/a.js", "require('used')\n", "package/b.js", "require('child')\n")
	// the header of the second file (512 bytes of header and 512 of data
	// precede it) has a wrong checksum
	badHeader := bytes.Clone(js)
	badHeader[1024] ^= 0xff
	py := wheel(t, "parent/__init__.py", "import used\n", "parent/b.py", "import child\n")
	badCRC := bytes.Replace(py, []byte("import child"), []byte("import chilX"), 1)
	if bytes.Equal(py, badCRC) {
		t.Fatal("wheel was not changed")
	}
	// a parent whose second file has n more bytes
	padded := func(n int) (npm, pypi []byte) {
		pad := strings.Repeat(" ", n)
		return gz(t, tarball(t, "package/a.js", "require('used')\n", "package/b.js", "require('child')\n"+pad)),
			wheel(t, "parent/__init__.py", "import used\n", "parent/b.py", "import child\n"+pad)
	}
	largeJS, largePy := padded(5 << 20)
	hugeJS, hugePy := padded(MaxArchive)
	for name, c := range map[string]struct {
		npm, pypi    []byte
		child, other string
	}{
		// before, files over 4 MB were skipped without a word
		"large file":     {largeJS, largePy, Yes, No},
		"file too large": {hugeJS, hugePy, Yes, Yes},
		"whole":          {gz(t, js), py, Yes, No},
		"damaged":        {gz(t, badHeader), badCRC, Yes, Yes},
		"truncated":      {gz(t, js[:1024+512+4]), py[:len(py)-10], Yes, Yes},
	} {
		t.Run(name, func(t *testing.T) {
			mux := http.NewServeMux()
			srv := httptest.NewServer(mux)
			defer srv.Close()
			mux.HandleFunc("/npm/", func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/npm/parent.tgz":
					w.Write(c.npm)
				case "/npm/parent/1.0.0":
					json.NewEncoder(w).Encode(map[string]any{"name": "parent", "version": "1.0.0", "dist": map[string]string{"tarball": srv.URL + "/npm/parent.tgz"}})
				default:
					http.NotFound(w, r)
				}
			})
			mux.HandleFunc("/simple/parent/", func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(map[string]any{"name": "parent", "files": []map[string]string{{"filename": "parent-1.0.0-py3-none-any.whl", "url": srv.URL + "/wheel"}}})
			})
			mux.HandleFunc("/wheel", func(w http.ResponseWriter, r *http.Request) { w.Write(c.pypi) })
			npm.Registry, pypi.Index = srv.URL+"/npm", srv.URL

			dir := t.TempDir()
			for f, s := range map[string]string{"index.js": "require('parent')\n", "app.py": "import parent\n"} {
				if err := os.WriteFile(filepath.Join(dir, f), []byte(s), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			g := model.NewGraph(model.NewComponent(model.NPM, "", "app", "1.0.0"))
			for _, eco := range []string{model.NPM, model.PyPI} {
				p := model.NewComponent(eco, "", "parent", "1.0.0")
				g.AddNode(p)
				g.AddEdge(model.Edge{From: g.Root, To: p.PURL})
				for _, n := range []string{"child", "other"} {
					k := model.NewComponent(eco, "", n, "1.0.0")
					g.AddNode(k)
					g.AddEdge(model.Edge{From: p.PURL, To: k.PURL})
				}
			}
			a := &Analyzer{Net: netx.New("", false), Dir: dir}
			res := a.Run(context.Background(), g)
			for _, eco := range []string{"npm", "pypi"} {
				for n, want := range map[string]string{"parent": Yes, "child": c.child, "other": c.other} {
					if got := res["pkg:"+eco+"/"+n+"@1.0.0"]; got != want {
						t.Errorf("%s %s: %q, want %q", eco, n, got, want)
					}
				}
			}
		})
	}
}
