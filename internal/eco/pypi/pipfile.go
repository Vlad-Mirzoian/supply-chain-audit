// Pipfile.lock

package pypi

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

type pipfileEntry struct {
	Version string   `json:"version"`
	Hashes  []string `json:"hashes"`
	Extras  []string `json:"extras"`
	Index   string   `json:"index"` // name of the source, "" for the first one
	// a package that does not come from an index
	File string `json:"file"`
	Path string `json:"path"`
	Git  string `json:"git"`
	Hg   string `json:"hg"`
	SVN  string `json:"svn"`
	Bzr  string `json:"bzr"`
}

type pipfileSource struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// userInfo matches the credentials in the address of a private index.
var userInfo = regexp.MustCompile(`://[^/]*@`)

// index returns the address of the index that an entry is installed from:
// pipenv takes the first source for an entry that names none.
func (e pipfileEntry) index(sources []pipfileSource) string {
	for _, s := range sources {
		if e.Index == "" || e.Index == s.Name {
			return userInfo.ReplaceAllString(s.URL, "://")
		}
	}
	return e.Index
}

// pipfileGraph is the graph of a Pipfile.lock while it is built.
type pipfileGraph struct {
	g       *model.Graph
	sources []pipfileSource
	ix      lockIndex
	ids     map[string]string          // normalised name -> component
	active  map[string]map[string]bool // extras requested for each entry
}

func loadPipfile(ctx context.Context, pr *project, root *model.Component, opt common.Options) (*model.Graph, error) {
	b, err := os.ReadFile(filepath.Join(pr.dir, "Pipfile.lock"))
	if err != nil {
		return nil, err
	}
	var lf struct {
		Meta struct {
			Sources []pipfileSource `json:"sources"`
		} `json:"_meta"`
		Default map[string]pipfileEntry `json:"default"`
		Develop map[string]pipfileEntry `json:"develop"`
	}
	odd, err := common.DecodeJSON(b, &lf)
	if err != nil {
		return nil, fmt.Errorf("Pipfile.lock: %w", err)
	}
	g := model.NewGraph(root)
	g.Inputs = []string{"Pipfile.lock"}
	if len(odd) > 0 {
		g.Notes = append(g.Notes, common.KeyNote("Pipfile.lock", odd))
	}
	p := &pipfileGraph{g: g, sources: lf.Meta.Sources, ix: lockIndex{}, ids: map[string]string{}, active: map[string]map[string]bool{}}
	p.addSection("default", lf.Default, "")
	if opt.IncludeDev {
		p.addSection("develop", lf.Develop, model.ScopeDev)
	}
	if opt.Net != nil {
		p.addEdges(ctx, newSource(opt.Net))
	}
	direct, dev := pipfileDirect(pr.dir)
	checkPipfile(g, pr, direct, dev, lf.Default, lf.Develop, opt.IncludeDev)
	if len(direct) == 0 && len(dev) == 0 {
		// no Pipfile: the entries that nothing depends on are direct, those of
		// the develop section development dependencies
		required := requiredByOthers(g)
		for n, id := range p.ids {
			switch {
			case required[id]:
			case g.Nodes[id].Scope == model.ScopeDev:
				dev[n] = true
			default:
				direct[n] = true
			}
		}
	}
	linkDirect(g, p.ix, direct, dev, nil, opt.IncludeDev)
	return g, nil
}

// addSection adds the entries of a section; a package that the default section
// has too stays a runtime package.
func (p *pipfileGraph) addSection(section string, entries map[string]pipfileEntry, scope model.Scope) {
	for _, n := range sortedKeys(entries) {
		e := entries[n]
		p.activate(n, e.Extras)
		if _, ok := p.ids[Normalise(n)]; ok && scope == model.ScopeDev {
			continue
		}
		if from := cmp.Or(e.File, e.Path, e.Git, e.Hg, e.SVN, e.Bzr); e.Version == "" || from != "" {
			// pipenv installs every entry of the section
			why := "has no index version"
			if from != "" {
				why = "is not from a package index (" + userInfo.ReplaceAllString(from, "://") + ")"
			}
			p.g.Incomplete = append(p.g.Incomplete, fmt.Sprintf("Pipfile.lock: %s (%s) %s and was not analysed", n, section, why))
			continue
		}
		c := lockNode(p.g, p.ix, nil, "Pipfile.lock", n, strings.TrimPrefix(e.Version, "=="), "", e.index(p.sources))
		c.Integrity = e.Hashes
		if scope != "" {
			c.Scope = scope
		}
		p.ids[Normalise(n)] = c.PURL
	}
}

// activate requests extras of an entry and reports whether one of them is new.
func (p *pipfileGraph) activate(n string, extras []string) bool {
	k, grew := Normalise(n), false
	if p.active[k] == nil {
		p.active[k] = map[string]bool{}
	}
	for _, x := range extras {
		if x = Normalise(x); !p.active[k][x] {
			p.active[k][x], grew = true, true
		}
	}
	return grew
}

// addEdges restores the edges from registry metadata: Pipfile.lock is flat.
// The file is valid for several environments (its entries have markers), so
// a requirement counts if its target is locked, whatever the Python
// version or platform of this analysis. An edge to "pkg[extra]" activates
// the extra, whose requirements are then read again.
func (p *pipfileGraph) addEdges(ctx context.Context, src *source) {
	queue, failed := sortedKeys(p.ids), map[string]bool{}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if failed[n] {
			continue
		}
		deps, err := src.depsAnyEnv(ctx, n, p.g.Nodes[p.ids[n]].Version, sortedKeys(p.active[n]))
		if err != nil {
			failed[n] = true
			p.g.Incomplete = append(p.g.Incomplete, "edges of "+n+" unavailable")
			continue
		}
		for _, d := range deps {
			k := Normalise(d.Name)
			to, ok := p.ids[k]
			if !ok {
				continue
			}
			if to != p.ids[n] {
				p.g.AddEdge(model.Edge{From: p.ids[n], To: to, Range: d.Range})
			}
			if p.activate(k, d.Extras) {
				queue = append(queue, k)
			}
		}
	}
}

// checkPipfile compares the Pipfile with the lockfile: its packages must be
// locked in the default section, its development packages in either section.
func checkPipfile(g *model.Graph, pr *project, direct, dev map[string]bool, def, develop map[string]pipfileEntry, includeDev bool) {
	locked := map[string]bool{}
	add := func(entries map[string]pipfileEntry) {
		for n := range entries {
			locked[Normalise(n)] = true
		}
	}
	isLocked := func(n string) bool { return locked[n] }
	add(def)
	reportUnlocked(g, "Pipfile.lock", "Pipfile", pr.declaredNames(direct, nil, nil, false), isLocked)
	if !includeDev {
		return
	}
	add(develop)
	devOnly := slices.DeleteFunc(pr.declaredNames(nil, dev, nil, true), func(n string) bool { return direct[n] })
	reportUnlocked(g, "Pipfile.lock", "Pipfile [dev-packages]", devOnly, isLocked)
}

func pipfileDirect(dir string) (map[string]bool, map[string]bool) {
	direct, dev := map[string]bool{}, map[string]bool{}
	var pf struct {
		Packages    map[string]any `toml:"packages"`
		DevPackages map[string]any `toml:"dev-packages"`
	}
	if _, err := common.DecodeTOML(filepath.Join(dir, "Pipfile"), &pf); err == nil {
		for n := range pf.Packages {
			direct[Normalise(n)] = true
		}
		for n := range pf.DevPackages {
			dev[Normalise(n)] = true
		}
	}
	return direct, dev
}
