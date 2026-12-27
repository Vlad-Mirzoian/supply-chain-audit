// uv.lock

package pypi

import (
	"cmp"
	"fmt"
	"path/filepath"
	"sort"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

type uvDep struct {
	Name    string         `toml:"name"`
	Version string         `toml:"version"`
	Source  map[string]any `toml:"source"`
	Extra   []string       `toml:"extra"`
}

type uvPackage struct {
	Name                 string             `toml:"name"`
	Version              string             `toml:"version"`
	Source               map[string]any     `toml:"source"`
	Dependencies         []uvDep            `toml:"dependencies"`
	OptionalDependencies map[string][]uvDep `toml:"optional-dependencies"`
	DevDependencies      map[string][]uvDep `toml:"dev-dependencies"`
	Sdist                *uvFile            `toml:"sdist"`
	Wheels               []uvFile           `toml:"wheels"`
	// the requirements of a project as uv read them from pyproject.toml when
	// it wrote the lockfile; uv compares them to decide whether the lockfile
	// is up to date
	Metadata *struct {
		RequiresDist []uvDep            `toml:"requires-dist"`
		RequiresDev  map[string][]uvDep `toml:"requires-dev"`
	} `toml:"metadata"`
}

type uvFile struct {
	URL  string `toml:"url"`
	Hash string `toml:"hash"`
}

// uvSource describes a non-index source of uv.lock ("git https://...",
// "url https://...whl", "path ../x"); a registry source gives "".
func uvSource(src map[string]any) string {
	if len(src) == 0 {
		return ""
	}
	if _, ok := src["registry"]; ok {
		return ""
	}
	keys := make([]string, 0, len(src))
	for k := range src {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return fmt.Sprintf("%s %v", keys[0], src[keys[0]])
}

// uvGraph builds the graph of a uv.lock.
type uvGraph struct {
	g        *model.Graph
	pkgs     []uvPackage
	ids      []string // purl of every package, "" for the project and workspace members
	byID     map[string]int
	ix       lockIndex
	external map[string]string // packages that are not from an index
	members  map[string]bool   // names of the project and the workspace members
	recorded map[string]bool   // requirements of the project recorded by uv, nil without a record
}

func loadUV(p *project, root *model.Component, opt common.Options) (*model.Graph, error) {
	var lf struct {
		Package  []uvPackage `toml:"package"`
		Manifest struct {
			Requirements []uvDep            `toml:"requirements"`
			Groups       map[string][]uvDep `toml:"dependency-groups"`
		} `toml:"manifest"`
	}
	odd, err := common.DecodeTOML(filepath.Join(p.dir, "uv.lock"), &lf)
	if err != nil {
		return nil, fmt.Errorf("uv.lock: %w", err)
	}
	u := &uvGraph{g: model.NewGraph(root), pkgs: lf.Package, ids: make([]string, len(lf.Package)), byID: map[string]int{},
		ix: lockIndex{}, external: map[string]string{}, members: map[string]bool{}}
	u.g.Inputs = []string{"uv.lock"}
	if len(odd) > 0 {
		u.g.Notes = append(u.g.Notes, common.KeyNote("uv.lock", odd))
	}
	if m := lf.Manifest; len(m.Requirements)+len(m.Groups) > 0 {
		// a workspace whose root is no package: the lockfile has its groups here
		u.pkgs = append(u.pkgs, uvPackage{Source: map[string]any{"virtual": "."}, Dependencies: m.Requirements, DevDependencies: m.Groups})
		u.ids = append(u.ids, "")
	}
	for i, pkg := range u.pkgs {
		if pkg.isProject() {
			u.addProject(pkg)
		} else {
			u.addPackage(i, pkg)
		}
	}
	u.addEdges()
	u.addExtras(opt.IncludeDev)
	u.checkManifest(p, opt.IncludeDev)
	direct, dev, extras := u.directNames()
	optional := map[string][]string{}
	for i, pkg := range u.pkgs {
		for _, d := range groups(pkg.OptionalDependencies) {
			optional[u.ids[i]] = append(optional[u.ids[i]], u.targets(d)...)
		}
	}
	linkDirect(u.g, u.ix, direct, dev, extras, opt.IncludeDev, optional)
	spliceExternal(u.g, u.external, "uv.lock")
	return u.g, nil
}

// isProject reports whether a package is the project itself or a member of
// its workspace.
func (p uvPackage) isProject() bool {
	_, editable := p.Source["editable"]
	_, virtual := p.Source["virtual"]
	return editable || virtual
}

func (u *uvGraph) addProject(p uvPackage) {
	u.members[Normalise(p.Name)] = true
	for _, k := range []string{"editable", "virtual"} {
		if dir, _ := p.Source[k].(string); dir != "" && dir != "." {
			u.g.Covers = append(u.g.Covers, dir)
		}
	}
	if p.Metadata != nil && (p.Source["editable"] == "." || p.Source["virtual"] == ".") {
		u.recorded = map[string]bool{}
		addNames(u.recorded, p.Metadata.RequiresDist)
		addNames(u.recorded, groups(p.Metadata.RequiresDev))
	}
}

func (u *uvGraph) addPackage(i int, p uvPackage) {
	index, _ := p.Source["registry"].(string)
	var files []lockFile
	if p.Sdist != nil {
		files = append(files, lockFile{p.Sdist.URL, p.Sdist.Hash})
	}
	for _, w := range p.Wheels {
		files = append(files, lockFile{w.URL, w.Hash})
	}
	c := lockNode(u.g, u.ix, u.external, "uv.lock", p.Name, p.Version, uvSource(p.Source), index, files)
	u.ids[i], u.byID[c.PURL] = c.PURL, i
}

func addNames(names map[string]bool, deps []uvDep) {
	for _, d := range deps {
		names[Normalise(d.Name)] = true
	}
}

// groups joins the dependencies of all extras or dependency groups.
func groups(m map[string][]uvDep) []uvDep {
	var out []uvDep
	for _, k := range sortedKeys(m) {
		out = append(out, m[k]...)
	}
	return out
}

func (u *uvGraph) targets(d uvDep) []string {
	return u.ix.find(d.Name, d.Version, uvSource(d.Source))
}

func (u *uvGraph) addEdges() {
	for i, p := range u.pkgs {
		if u.ids[i] == "" {
			continue
		}
		for _, d := range p.Dependencies {
			for _, to := range u.targets(d) {
				u.g.AddEdge(model.Edge{From: u.ids[i], To: to})
			}
		}
	}
}

// directNames returns the dependencies of the project and the workspace
// members.
func (u *uvGraph) directNames() (direct, dev, extras map[string]bool) {
	direct, dev, extras = map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, p := range u.pkgs {
		if u.ids[i] == "" {
			addNames(direct, p.Dependencies)
			addNames(dev, groups(p.DevDependencies))
			addNames(extras, groups(p.OptionalDependencies))
		}
	}
	return direct, dev, extras
}

// addExtras adds the packages of the requested extras. With includeDev the
// extras and dependency groups of the project count as requests too.
func (u *uvGraph) addExtras(includeDev bool) {
	seen := map[string]bool{}
	for i, p := range u.pkgs {
		for _, d := range p.Dependencies {
			u.expand(u.ids[i], d, seen)
		}
		if u.ids[i] == "" && includeDev {
			for _, d := range append(groups(p.OptionalDependencies), groups(p.DevDependencies)...) {
				u.expand("", d, seen)
			}
		}
	}
}

// expand adds the packages of the extras of one dependency ("httpx[http2]").
// They are needed by the package that made the request, so the edges start
// there: urllib3[socks] requested only by a development tool must not make
// PySocks a runtime package because urllib3 itself is one. Extras requested by
// the project ("") are linked from the requested package (the project's scope
// is set by linkDirect).
func (u *uvGraph) expand(requester string, d uvDep, seen map[string]bool) {
	for _, target := range u.targets(d) {
		from := cmp.Or(requester, target)
		for _, e := range d.Extra {
			key := from + ">" + target + "[" + e + "]"
			if seen[key] {
				continue
			}
			seen[key] = true
			for _, x := range u.pkgs[u.byID[target]].OptionalDependencies[e] {
				for _, to := range u.targets(x) {
					if to != from {
						u.g.AddEdge(model.Edge{From: from, To: to})
					}
				}
				u.expand(from, x, seen)
			}
		}
	}
}

// checkManifest compares pyproject.toml with the lockfile: with the
// requirements that uv recorded for the project, or else with the locked
// packages.
func (u *uvGraph) checkManifest(p *project, includeDev bool) {
	direct, dev, extras := p.py.direct()
	reportUnlocked(u.g, "uv.lock", "pyproject.toml", p.declaredNames(direct, dev, extras, includeDev), func(n string) bool {
		if u.recorded != nil {
			return u.recorded[n] || u.members[n]
		}
		return len(u.ix[n]) > 0 || u.members[n]
	})
}
