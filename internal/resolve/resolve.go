// Package resolve implements the resolution mode of the graph builder: a
// breadth-first traversal of registry metadata in which version selection is
// delegated to the rules of each ecosystem.
package resolve

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// Rule is the version-selection semantics of an ecosystem.
type Rule int

const (
	// NPMDedupe reuses a version already chosen for the name if it satisfies
	// the range, otherwise adds the highest matching version as a new node.
	NPMDedupe Rule = iota
	// PyPISingle keeps one version per name that satisfies all constraints.
	PyPISingle
	// MavenNearest fixes the version found closest to the root.
	MavenNearest
)

// Dep is one declared dependency.
type Dep struct {
	Name       string
	As         string // npm alias: the name under which Name is installed
	Range      string
	Scope      model.Scope
	Optional   bool
	Marker     string   // PEP 508 environment marker
	Extras     []string // PyPI extras requested for this dependency
	Exclusions []string // Maven "group:artifact" patterns
	// Variant tells apart the artifacts of one Maven project that differ in
	// type or classifier ("" for the plain jar): Maven chooses the version of
	// each of them on its own.
	Variant string
	// Closed: the archive brings its dependencies along (Maven war, ear and
	// rar), so they are not resolved.
	Closed bool
}

// Source supplies registry metadata to the resolver.
type Source interface {
	Rule() Rule
	// Versions returns all published versions in ascending order.
	Versions(ctx context.Context, name string) ([]string, error)
	// Deps returns the dependencies of a concrete version.
	Deps(ctx context.Context, name, version string, extras []string) ([]Dep, error)
	Satisfies(version, rng string) bool
	// Pinned returns the version if rng names exactly one version.
	Pinned(rng string) (string, bool)
	MarkerApplies(d Dep) bool
	Component(name, version string) *model.Component
	// Transitive merges scopes along a path; ok=false drops the dependency.
	Transitive(parent model.Scope, d Dep, depth int) (model.Scope, bool)
	// Managed returns a root-level override (Maven dependencyManagement).
	Managed(name, variant string) (version string, scope model.Scope, ok bool)
	Normalise(name string) string
}

// A preferrer is a Source in which the best version that satisfies the ranges
// is not always the highest: Prefer returns the versions with the best one last.
type preferrer interface {
	Prefer(name string, versions, ranges []string) []string
}

type item struct {
	parent string
	dep    Dep
	depth  int
	scope  model.Scope
	excl   []string
}

type installed struct{ name, version string }

// Resolve builds the graph from root dependencies. maxRounds bounds the
// re-selection loop; when it is exhausted the graph is marked incomplete.
func Resolve(ctx context.Context, src Source, root *model.Component, deps []Dep, maxRounds int) (*model.Graph, error) {
	if maxRounds <= 0 {
		maxRounds = 3
	}
	constraints := map[string][]string{}
	pf := newPrefetcher(ctx, src)
	defer pf.wg.Wait()
	for n := 1; ; n++ {
		r := newRound(src, pf, constraints, root, deps)
		for len(r.queue) > 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			it := r.queue[0]
			r.queue = r.queue[1:]
			r.visit(ctx, it)
		}
		markEvicted(r.g, src, r.evicted)
		if r.changed && n < maxRounds {
			continue
		}
		if r.changed {
			r.g.Incomplete = append(r.g.Incomplete, fmt.Sprintf("version re-selection did not settle after %d rounds", maxRounds))
		}
		r.g.ComputeDepths()
		return r.g, nil
	}
}

// round is one pass over the dependencies. PyPI needs another one when a range
// found late excludes a version that was selected before (changed).
type round struct {
	src         Source
	pf          *prefetcher
	constraints map[string][]string // PyPI: all ranges seen for a name, in all rounds
	g           *model.Graph
	queue       []item
	changed     bool
	selected    map[string][]string // name (and variant) -> chosen versions
	// scope in which a node was last expanded: a node reached again in a
	// stronger scope (a test dependency that a runtime dependency also
	// needs) is expanded again, so that its subtree takes that scope too
	expanded map[string]model.Scope
	evicted  map[string][]string  // PURL of a selected version -> versions that lost mediation
	renamed  map[string]installed // alias of a direct dependency -> package
}

func newRound(src Source, pf *prefetcher, constraints map[string][]string, root *model.Component, deps []Dep) *round {
	r := &round{src: src, pf: pf, constraints: constraints, g: model.NewGraph(root), selected: map[string][]string{},
		expanded: map[string]model.Scope{}, evicted: map[string][]string{}, renamed: map[string]installed{}}
	for _, d := range deps {
		r.queue = append(r.queue, item{parent: root.PURL, dep: d, depth: 1, scope: d.Scope})
	}
	return r
}

// visit selects a version for one dependency, adds it to the graph and puts
// its own dependencies into the queue.
func (r *round) visit(ctx context.Context, it item) {
	name := r.src.Normalise(it.dep.Name)
	if !r.src.MarkerApplies(it.dep) || excluded(it.excl, name) {
		return
	}
	d, scope := applyManaged(r.src, it, name)
	var v string
	var err error
	if in, ok := r.renamed[name]; ok && it.depth > 1 && d.As == "" && r.src.Satisfies(in.version, d.Range) {
		// npm looks a package up by the name of its folder, so the
		// package that the project installs under this name is used
		name, v = in.name, in.version
	} else {
		v, err = selectVersion(ctx, r.src, r.pf, name, d.Range, r.selected[name+d.Variant], r.constraints[name])
	}
	if err != nil || v == "" {
		recordUnresolved(r.g, it, name, d.Range, err)
		return
	}
	v = r.mediate(name, v, d)
	r.selected[name+d.Variant] = appendUnique(r.selected[name+d.Variant], v)
	if it.depth == 1 && d.As != "" {
		r.renamed[d.As] = installed{name, v}
	}
	c := r.src.Component(name, v)
	c.Declared = d.Range
	node := addResolved(r.g, c, scope)
	r.g.AddEdge(model.Edge{From: it.parent, To: node.PURL, Range: d.Range, Scope: scope})
	key := node.PURL + d.Variant + "[" + strings.Join(d.Extras, ",") + "]"
	if es, ok := r.expanded[key]; ok && scopeRank(scope) >= scopeRank(es) {
		return
	}
	r.expanded[key] = scope
	r.expand(node.PURL, name, v, d, it, scope)
}

// mediate applies the rule of the ecosystem when another version of the package
// is selected already: one version in Maven and PyPI, several in npm.
func (r *round) mediate(name, v string, d Dep) string {
	prev := r.selected[name+d.Variant]
	switch r.src.Rule() {
	case MavenNearest:
		if len(prev) > 0 && prev[0] != v {
			// a farther declaration lost mediation
			winner := r.src.Component(name, prev[0]).PURL
			r.evicted[winner] = appendUnique(r.evicted[winner], v)
			return prev[0]
		}
	case PyPISingle:
		r.constraints[name] = appendUnique(r.constraints[name], d.Range)
		if len(prev) > 0 && prev[0] != v {
			r.changed = true
			return prev[0] // keep this round consistent; re-select next round
		}
	}
	return v
}

// expand puts the dependencies of a selected version into the queue.
func (r *round) expand(purl, name, v string, d Dep, it item, scope model.Scope) {
	children, err := r.pf.deps(name, v, d.Extras)
	if err != nil {
		r.g.Incomplete = append(r.g.Incomplete, fmt.Sprintf("metadata for %s@%s unavailable: %v", name, v, err))
		return
	}
	if d.Closed {
		if len(children) > 0 {
			r.g.Notes = append(r.g.Notes, fmt.Sprintf("%s@%s brings its dependencies along in its archive; they are not analysed", name, v))
		}
		return
	}
	excl := append(append([]string{}, it.excl...), d.Exclusions...)
	for _, ch := range children {
		s, ok := r.src.Transitive(scope, ch, it.depth+1)
		if !ok {
			continue
		}
		r.queue = append(r.queue, item{parent: purl, dep: ch, depth: it.depth + 1, scope: s, excl: excl})
		r.pf.hint(r.src.Normalise(ch.Name), ch.Range)
	}
}

// applyManaged returns a dependency with the version and the scope that the
// root sets for it (Maven dependencyManagement). They replace the declared
// ones below the direct dependencies.
func applyManaged(src Source, it item, name string) (Dep, model.Scope) {
	d, scope := it.dep, it.scope
	if v, s, ok := src.Managed(name, it.dep.Variant); ok && it.depth > 1 {
		d.Range, scope = cmp.Or(v, d.Range), cmp.Or(s, scope)
	}
	return d, scope
}

// recordUnresolved records a dependency without a selected version. Known
// versions of which none satisfies the range are a conflict; missing data
// (err: offline, registry unreachable, unknown package) is only a hole. The
// dependency and its subtree are missing from the graph; only an npm optional
// dependency may be left out (npm skips it; a Maven <optional> dependency is
// still installed for the project that declares it).
func recordUnresolved(g *model.Graph, it item, name, rng string, err error) {
	note := "no version satisfies range"
	if err != nil {
		note = err.Error()
	} else {
		g.Conflicts = append(g.Conflicts, model.Conflict{Name: name, Range: rng, Parent: it.parent, Note: note})
	}
	msg := fmt.Sprintf("%s %q (required by %s) not resolved: %s", name, rng, it.parent, note)
	if it.dep.Scope != model.ScopeOptional {
		g.Incomplete = append(g.Incomplete, msg)
	} else if err != nil {
		g.Notes = append(g.Notes, "optional dependency "+msg)
	}
}

// addResolved adds a selected version; a node that is already there takes the
// stronger scope.
func addResolved(g *model.Graph, c *model.Component, scope model.Scope) *model.Component {
	c.Scope = scope
	c.Source = "resolver"
	node := g.AddNode(c)
	if scopeRank(scope) < scopeRank(node.Scope) {
		node.Scope = scope
	}
	return node
}

// markEvicted records the versions that lost the Maven mediation on the
// component of the selected version, except those that another variant brings
// in.
func markEvicted(g *model.Graph, src Source, evicted map[string][]string) {
	for id, vs := range evicted {
		c := g.Nodes[id]
		for _, v := range vs {
			if g.Nodes[src.Component(c.FullName(), v).PURL] == nil {
				c.Evicted = append(c.Evicted, v)
			}
		}
		sort.Strings(c.Evicted)
	}
}

func selectVersion(ctx context.Context, src Source, pf *prefetcher, name, rng string, selected, constraints []string) (string, error) {
	switch src.Rule() {
	case NPMDedupe:
		for _, v := range selected {
			if src.Satisfies(v, rng) {
				return v, nil
			}
		}
	case MavenNearest:
		if len(selected) > 0 {
			// the first selection wins; report the requested version so the
			// caller can record it as evicted
			if p, ok := src.Pinned(rng); ok {
				return p, nil
			}
			return selected[0], nil
		}
		if p, ok := src.Pinned(rng); ok {
			return p, nil
		}
	case PyPISingle:
		if len(selected) > 0 && src.Satisfies(selected[0], rng) {
			return selected[0], nil
		}
	}
	vs, err := pf.versions(name)
	if err != nil {
		return "", err
	}
	if v := best(src, name, vs, append([]string{rng}, constraints...)); v != "" {
		return v, nil
	}
	// fall back to the current range alone (constraint set is unsatisfiable)
	return best(src, name, vs, []string{rng}), nil
}

// best returns the best version that satisfies all ranges, "" if there is none.
func best(src Source, name string, vs, ranges []string) string {
	if p, ok := src.(preferrer); ok {
		vs = p.Prefer(name, vs, slices.Clone(ranges))
	}
	for _, v := range slices.Backward(vs) {
		if !slices.ContainsFunc(ranges, func(r string) bool { return !src.Satisfies(v, r) }) {
			return v
		}
	}
	return ""
}

func excluded(excl []string, name string) bool {
	for _, e := range excl {
		if e == name || e == "*:*" || e == "*" {
			return true
		}
		if g, a, ok := strings.Cut(e, ":"); ok {
			ng, na, _ := strings.Cut(name, ":")
			if (g == "*" || g == ng) && (a == "*" || a == na) {
				return true
			}
		}
	}
	return false
}

func scopeRank(s model.Scope) int {
	switch s {
	case model.ScopeRuntime:
		return 0
	case model.ScopeOptional:
		return 1
	case model.ScopeProvided:
		return 2
	case model.ScopeExtra:
		return 3
	case model.ScopeDev:
		return 4
	case model.ScopeTest:
		return 5
	}
	return 6
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func appendUnique(xs []string, x string) []string {
	if contains(xs, x) {
		return xs
	}
	return append(xs, x)
}

// prefetcher issues metadata requests ahead of the traversal so that the
// network latency of the N registry requests overlaps. Resolve waits for all of
// them, also for those that it did not need: a request that is still running
// writes to the cache and belongs to the data snapshot of the run.
type prefetcher struct {
	ctx context.Context
	src Source
	mu  sync.Mutex
	vs  map[string]*vres
	sem chan struct{}
	wg  sync.WaitGroup
}

type vres struct {
	once sync.Once
	v    []string
	err  error
}

func newPrefetcher(ctx context.Context, src Source) *prefetcher {
	return &prefetcher{ctx: ctx, src: src, vs: map[string]*vres{}, sem: make(chan struct{}, 16)}
}

func (p *prefetcher) get(name string) *vres {
	p.mu.Lock()
	defer p.mu.Unlock()
	r, ok := p.vs[name]
	if !ok {
		r = &vres{}
		p.vs[name] = r
	}
	return r
}

func (p *prefetcher) versions(name string) ([]string, error) {
	r := p.get(name)
	r.once.Do(func() { r.v, r.err = p.src.Versions(p.ctx, name) })
	return r.v, r.err
}

func (p *prefetcher) hint(name, rng string) {
	if _, ok := p.src.Pinned(rng); ok && p.src.Rule() == MavenNearest {
		return
	}
	p.wg.Go(func() {
		p.sem <- struct{}{}
		defer func() { <-p.sem }()
		_, _ = p.versions(name)
	})
}

func (p *prefetcher) deps(name, v string, extras []string) ([]Dep, error) {
	return p.src.Deps(p.ctx, name, v, extras)
}
