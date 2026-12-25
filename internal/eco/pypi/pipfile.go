// Pipfile.lock

package pypi

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

func loadPipfile(ctx context.Context, dir string, root *model.Component, opt common.Options) (*model.Graph, error) {
	b, err := os.ReadFile(filepath.Join(dir, "Pipfile.lock"))
	if err != nil {
		return nil, err
	}
	var lf struct {
		Default map[string]struct {
			Version string   `json:"version"`
			Hashes  []string `json:"hashes"`
			Markers string   `json:"markers"`
			Extras  []string `json:"extras"`
		} `json:"default"`
		Develop map[string]struct {
			Version string   `json:"version"`
			Hashes  []string `json:"hashes"`
			Extras  []string `json:"extras"`
		} `json:"develop"`
	}
	if err := json.Unmarshal(b, &lf); err != nil {
		return nil, fmt.Errorf("Pipfile.lock: %w", err)
	}
	g := model.NewGraph(root)
	g.Inputs = []string{"Pipfile.lock"}
	ids := map[string]string{}
	active := map[string]map[string]bool{} // extras requested for each entry
	activate := func(n string, extras []string) bool {
		k, grew := Normalise(n), false
		if active[k] == nil {
			active[k] = map[string]bool{}
		}
		for _, x := range extras {
			if x = Normalise(x); !active[k][x] {
				active[k][x], grew = true, true
			}
		}
		return grew
	}
	// entries without a version come from git, a path or a URL (pipenv
	// installs every entry of the section)
	unversioned := func(section, n string) {
		g.Incomplete = append(g.Incomplete, fmt.Sprintf("Pipfile.lock: %s (%s) has no index version and was not analysed", n, section))
	}
	for _, n := range sortedKeys(lf.Default) {
		e := lf.Default[n]
		activate(n, e.Extras)
		if e.Version == "" {
			unversioned("default", n)
			continue
		}
		c := comp(n, strings.TrimPrefix(e.Version, "=="))
		c.Integrity, c.Source = e.Hashes, "Pipfile.lock"
		ids[Normalise(n)] = g.AddNode(c).PURL
	}
	if opt.IncludeDev {
		for _, n := range sortedKeys(lf.Develop) {
			e := lf.Develop[n]
			activate(n, e.Extras)
			if _, ok := ids[Normalise(n)]; ok {
				continue
			}
			if e.Version == "" {
				unversioned("develop", n)
				continue
			}
			c := comp(n, strings.TrimPrefix(e.Version, "=="))
			c.Integrity, c.Source, c.Scope = e.Hashes, "Pipfile.lock", model.ScopeDev
			ids[Normalise(n)] = g.AddNode(c).PURL
		}
	}
	// Pipfile.lock is flat: edges are restored from registry metadata. The
	// file is valid for several environments (its entries have markers), so
	// a requirement counts if its target is locked, whatever the Python
	// version or platform of this analysis. An edge to "pkg[extra]" activates
	// the extra, whose requirements are then read again.
	if opt.Net != nil {
		src := newSource(opt.Net)
		queue, failed := sortedKeys(ids), map[string]bool{}
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			if failed[n] {
				continue
			}
			id := ids[n]
			deps, err := src.depsAnyEnv(ctx, n, g.Nodes[id].Version, sortedKeys(active[n]))
			if err != nil {
				failed[n] = true
				g.Incomplete = append(g.Incomplete, "edges of "+n+" unavailable")
				continue
			}
			for _, d := range deps {
				k := Normalise(d.Name)
				to, ok := ids[k]
				if !ok {
					continue
				}
				if to != id {
					g.AddEdge(model.Edge{From: id, To: to, Range: d.Range})
				}
				if activate(k, d.Extras) {
					queue = append(queue, k)
				}
			}
		}
	}
	direct, dev := pipfileDirect(dir)
	// the Pipfile must agree with the lockfile: its packages must be locked
	// in the default section, its development packages in either section
	inSection := func(sections ...map[string]bool) func(string) bool {
		return func(n string) bool {
			for _, s := range sections {
				if s[n] {
					return true
				}
			}
			return false
		}
	}
	lockedDefault, lockedDevelop := map[string]bool{}, map[string]bool{}
	for n := range lf.Default {
		lockedDefault[Normalise(n)] = true
	}
	for n := range lf.Develop {
		lockedDevelop[Normalise(n)] = true
	}
	reportUnlocked(g, "Pipfile.lock", "Pipfile", declaredNames(dir, direct, nil, nil, false), inSection(lockedDefault))
	if opt.IncludeDev {
		var devOnly []string
		for _, n := range declaredNames(dir, nil, dev, nil, true) {
			if !direct[n] {
				devOnly = append(devOnly, n)
			}
		}
		reportUnlocked(g, "Pipfile.lock", "Pipfile [dev-packages]", devOnly, inSection(lockedDefault, lockedDevelop))
	}
	if len(direct) == 0 && len(dev) == 0 {
		// no Pipfile: the entries that nothing depends on are direct, those of
		// the develop section development dependencies
		hasParent := map[string]bool{}
		for _, es := range g.Out {
			for _, e := range es {
				hasParent[e.To] = true
			}
		}
		for n, id := range ids {
			switch {
			case hasParent[id]:
			case g.Nodes[id].Scope == model.ScopeDev:
				dev[n] = true
			default:
				direct[n] = true
			}
		}
	}
	ix := lockIndex{}
	for n, id := range ids {
		ix.add(n, g.Nodes[id].Version, id, "")
	}
	linkDirect(g, ix, direct, dev, nil, opt.IncludeDev)
	return g, nil
}

func pipfileDirect(dir string) (map[string]bool, map[string]bool) {
	direct, dev := map[string]bool{}, map[string]bool{}
	var pf struct {
		Packages    map[string]any `toml:"packages"`
		DevPackages map[string]any `toml:"dev-packages"`
	}
	if _, err := toml.DecodeFile(filepath.Join(dir, "Pipfile"), &pf); err == nil {
		for n := range pf.Packages {
			direct[Normalise(n)] = true
		}
		for n := range pf.DevPackages {
			dev[Normalise(n)] = true
		}
	}
	return direct, dev
}
