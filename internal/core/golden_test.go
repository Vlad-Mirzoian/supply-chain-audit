package core

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

var update = flag.Bool("update", false, "rewrite the expected graphs in testdata/golden")

// dump writes everything that a lockfile parser produces. Edges and cycles
// are sorted: their order follows the maps of the lockfile.
func dump(g *model.Graph) ([]byte, error) {
	edges := []model.Edge{}
	for _, es := range g.Out {
		edges = append(edges, es...)
	}
	slices.SortFunc(edges, func(a, b model.Edge) int {
		return cmp.Or(strings.Compare(a.From, b.From), strings.Compare(a.To, b.To))
	})
	slices.SortFunc(g.Cycles, slices.Compare)
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	err := enc.Encode(map[string]any{"root": g.Nodes[g.Root], "components": g.Components(), "edges": edges,
		"conflicts": g.Conflicts, "cycles": g.Cycles, "incomplete": g.Incomplete, "notes": g.Notes,
		"inputs": g.Inputs, "repositories": g.Repositories})
	return b.Bytes(), err
}

// The complete graph of every lockfile in testdata, with and without
// development dependencies, must stay as it is in testdata/golden. After an
// intended change run "go test ./internal/core -run TestGoldenGraphs -update"
// and review the difference. Every lockfile is read several times, because
// the parsers range over maps: the result must not depend on their order.
func TestGoldenGraphs(t *testing.T) {
	root := filepath.Join("..", "..", "testdata")
	dirs := []string{"mixed", "npm-dev", "npm-v1", "npm-v3", "pnpm9", "poetry", "uv", "yarn"}
	cases, err := os.ReadDir(filepath.Join(root, "lockfiles"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range cases {
		dirs = append(dirs, "lockfiles/"+d.Name())
	}
	for _, d := range dirs {
		for _, dev := range []bool{true, false} {
			name := strings.TrimPrefix(d, "lockfiles/")
			if name != d {
				name = "lock-" + name
			}
			if !dev {
				name += ".runtime"
			}
			t.Run(name, func(t *testing.T) {
				file := filepath.Join(root, "golden", name+".json")
				for i := range 20 {
					g, _, err := BuildGraph(context.Background(), filepath.Join(root, filepath.FromSlash(d)), "", common.Options{IncludeDev: dev})
					if err != nil {
						t.Fatal(err)
					}
					got, err := dump(g)
					if err != nil {
						t.Fatal(err)
					}
					if *update && i == 0 {
						if err := os.WriteFile(file, got, 0o644); err != nil {
							t.Fatal(err)
						}
					}
					want, err := os.ReadFile(file)
					if err != nil {
						t.Fatal(err)
					}
					if line, g, w := firstDifference(got, want); line > 0 {
						t.Fatalf("read %d: line %d of %s: got %s, want %s", i+1, line, file, g, w)
					}
				}
			})
		}
	}
}

func firstDifference(got, want []byte) (int, []byte, []byte) {
	// the file may be checked out with CRLF line ends
	g, w := bytes.Split(got, []byte("\n")), bytes.Split(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), []byte("\n"))
	for i := range max(len(g), len(w)) {
		var a, b []byte
		if i < len(g) {
			a = g[i]
		}
		if i < len(w) {
			b = w[i]
		}
		if !bytes.Equal(a, b) || i >= len(g) || i >= len(w) {
			return i + 1, bytes.TrimSpace(a), bytes.TrimSpace(b)
		}
	}
	return 0, nil, nil
}
