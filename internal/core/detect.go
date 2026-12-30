// Package core is the orchestrator: it detects the project type, builds the
// graph (M0) and runs the analysis modules in the order of the pipeline.
package core

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/maven"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/npm"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/pypi"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/graph"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// ErrNoProject: the directory has no project file of a supported ecosystem
// (or none of the ecosystem named with --ecosystem).
var ErrNoProject = errors.New("no supported project files")

// Plugins lists the registered ecosystem plugins.
var Plugins = []common.Plugin{npm.Plugin{}, pypi.Plugin{}, maven.Plugin{}}

// BuildGraph runs M0 for every ecosystem detected in dir (or only for the one
// named by eco) and finds cycles with Tarjan's algorithm. It returns the names
// of the ecosystems that were read. A directory with several ecosystems (an
// npm front end next to a Python back end) gives one graph: the direct
// dependencies of every ecosystem hang from the root of the first one, so that
// no part of the project is silently left out of the audit. The root of such a
// graph is the project itself, not the package of one ecosystem: a generic
// component named after the directory (pkg:generic/NAME), with the version that
// all manifests state, if they agree.
func BuildGraph(ctx context.Context, dir, eco string, opt common.Options) (*model.Graph, []string, error) {
	var parts []part
	for _, p := range Plugins {
		if eco != "" && p.Name() != eco {
			continue
		}
		if eco == "" && len(p.Detect(dir)) == 0 {
			continue
		}
		pg, err := loadPlugin(ctx, p, dir, opt)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", p.Name(), err)
		}
		parts = append(parts, part{p.Name(), pg})
	}
	if len(parts) == 0 {
		return nil, nil, fmt.Errorf("%w in %s", ErrNoProject, dir)
	}
	g, ecos := combine(dir, parts)
	return g, ecos, nil
}

// loadPlugin builds the graph of one ecosystem, unless a file of the project in dir
// is a link to a file that is not part of the repository.
func loadPlugin(ctx context.Context, p common.Plugin, dir string, opt common.Options) (*model.Graph, error) {
	opt.Root = boundary.Root(cmp.Or(opt.Root, dir))
	for _, f := range p.Detect(dir) {
		if err := boundary.Check(opt.Root, filepath.Join(dir, f)); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
	}
	g, err := p.Load(ctx, dir, opt)
	if err != nil {
		return nil, model.HiddenError{Err: err} // it can quote a line of a lockfile
	}
	return g, nil
}

// part is the graph of one ecosystem in a directory.
type part struct {
	eco string
	g   *model.Graph
}

// combine makes one graph of the ecosystems of a directory; without any it is
// the empty graph of the directory itself.
func combine(dir string, parts []part) (*model.Graph, []string) {
	if len(parts) == 0 {
		return model.NewGraph(projectRoot(dir, nil)), nil
	}
	g := parts[0].g
	var ecos []string
	var roots []*model.Component
	for i, p := range parts {
		ecos = append(ecos, p.eco)
		roots = append(roots, p.g.Nodes[p.g.Root])
		if i > 0 {
			Merge(g, p.g)
		}
	}
	if len(ecos) > 1 {
		reroot(g, projectRoot(dir, roots))
		g.ComputeDepths()
	}
	sccs := graph.Tarjan(g)
	g.Cycles = graph.Cycles(g, sccs)
	g.HideUsers()
	return g, ecos
}

// Merge adds the graph of another ecosystem to g: its components, its edges
// (those of its root are moved to the root of g) and its diagnostics.
func Merge(g, other *model.Graph) {
	for id, c := range other.Nodes {
		if id != other.Root {
			g.AddNode(c)
		}
	}
	from := []string{other.Root}
	for _, c := range other.Components() {
		from = append(from, c.PURL)
	}
	for _, id := range from {
		for _, e := range other.Out[id] {
			if id == other.Root {
				e.From = g.Root
			}
			g.AddEdge(e)
		}
	}
	g.Conflicts = append(g.Conflicts, other.Conflicts...)
	g.Incomplete = append(g.Incomplete, other.Incomplete...)
	g.Notes = append(g.Notes, other.Notes...)
	g.Inputs = append(g.Inputs, other.Inputs...)
	g.Repositories = append(g.Repositories, other.Repositories...)
	g.Unread = append(g.Unread, other.Unread...)
	g.NotApplicable = cmp.Or(g.NotApplicable, other.NotApplicable) // only PyPI has it
}

// projectRoot is the root component of a project with several ecosystems.
func projectRoot(dir string, roots []*model.Component) *model.Component {
	name := filepath.Base(dir)
	if abs, err := filepath.Abs(dir); err == nil {
		name = filepath.Base(abs)
	}
	version := ""
	for i, r := range roots {
		if i > 0 && r.Version != version {
			version = ""
			break
		}
		version = r.Version
	}
	c := model.NewComponent("generic", "", name, version)
	c.PURL = model.MakePURL("generic", "", url.PathEscape(name), version)
	return c
}

// reroot makes root the root of g in place of the root of its first
// ecosystem: the edges of the old root start at the new one.
func reroot(g *model.Graph, root *model.Component) {
	old := g.Root
	if old == root.PURL {
		return
	}
	if o := g.Nodes[old]; o != nil {
		root.Scope, root.Depth = o.Scope, o.Depth
	}
	delete(g.Nodes, old)
	g.Nodes[root.PURL] = root
	for _, e := range g.Out[old] {
		e.From = root.PURL
		g.Out[root.PURL] = append(g.Out[root.PURL], e)
	}
	delete(g.Out, old)
	for from, es := range g.Out {
		for i := range es {
			if es[i].To == old {
				g.Out[from][i].To = root.PURL
			}
		}
	}
	g.Root = root.PURL
}
