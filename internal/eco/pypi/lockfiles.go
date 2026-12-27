// what the parsers of poetry.lock, uv.lock and Pipfile.lock share

package pypi

import (
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// lockIndex maps a normalised name to its lockfile entries. uv and Poetry
// lockfiles may hold several versions of one package, chosen by environment
// markers (torch 2.14.0 on macOS, 2.14.0+cpu on Linux); all of them are kept,
// as for other lockfile markers, because any of them may be installed.
type lockIndex map[string][]lockEntry

type lockEntry struct {
	id      string
	version string
	source  string // "" for a package index; otherwise a description such as "git https://..."
}

func (ix lockIndex) add(name, version, id, source string) {
	n := Normalise(name)
	for _, e := range ix[n] {
		if e.id == id {
			return
		}
	}
	ix[n] = append(ix[n], lockEntry{id: id, version: version, source: source})
}

// find returns the entries of name that match version and source when these
// are given (uv names them when a package has several entries).
func (ix lockIndex) find(name, version, source string) []string {
	var out []string
	for _, e := range ix[Normalise(name)] {
		if (version == "" || e.version == version) && (source == "" || e.source == source) {
			out = append(out, e.id)
		}
	}
	return out
}

// lockNode adds a lockfile package to the graph. A package that does not
// come from a package index (git, URL, local path) gets an identifier of its
// own and is marked in external, so that it is never confused with the index
// release of the same name and version.
func lockNode(g *model.Graph, ix lockIndex, external map[string]string, input, name, version, source, index string) *model.Component {
	c := comp(name, version)
	c.Source = input
	if index != "" && !IsPyPIIndex(index) {
		// another package index (download.pytorch.org): its files differ
		// from the PyPI files of the same version
		c.Resolved = index
		g.Notes = append(g.Notes, fmt.Sprintf("%s: %s %s is installed from %s; its hashes are not compared with PyPI", input, name, version, index))
	}
	if source != "" {
		c.PURL += "?source=" + url.QueryEscape(source)
		external[c.PURL] = source
	}
	c = g.AddNode(c)
	ix.add(name, version, c.PURL, source)
	return c
}

// IsPyPIIndex reports whether an index URL from a lockfile is PyPI itself.
func IsPyPIIndex(u string) bool {
	u = strings.TrimSuffix(strings.TrimSpace(u), "/")
	switch u {
	case "", "https://pypi.org/simple", "https://pypi.org/pypi", "https://pypi.python.org/simple", strings.TrimSuffix(Index, "/") + "/simple":
		return true
	}
	return false
}

// foreignFile reports whether a lockfile downloads a file of a package from a
// server that is neither that of its index nor PyPI. The installer follows the
// address and does not ask the index again.
func foreignFile(index, file string) bool {
	u, err := url.Parse(file)
	if err != nil {
		return true
	}
	if file == "" || u.Scheme == "https" && (u.Host == "files.pythonhosted.org" || u.Host == "pypi.org") {
		return false
	}
	ix, err := url.Parse(index)
	return err != nil || ix.Host == "" || u.Scheme != ix.Scheme || u.Host != ix.Host
}

// spliceExternal removes the packages of non-index sources that are part of
// the selected graph and links their dependencies to their parents. Such a
// package cannot be checked against registry metadata, advisories or
// provenance, so the analysis is marked incomplete, as for a VCS or URL line
// of a requirements file.
func spliceExternal(g *model.Graph, external map[string]string, input string) {
	ids := make([]string, 0, len(external))
	for id := range external {
		if g.Nodes[id] != nil {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, x := range ids {
		c := g.Nodes[x]
		g.Incomplete = append(g.Incomplete, fmt.Sprintf("%s: %s %s (%s) is not from a package index and was not analysed", input, c.Name, c.Version, external[x]))
		children := g.Out[x]
		for from, es := range g.Out {
			kept := es[:0]
			var parents []model.Edge
			for _, e := range es {
				if e.To == x {
					parents = append(parents, e)
				} else {
					kept = append(kept, e)
				}
			}
			g.Out[from] = kept
			for _, p := range parents {
				for _, ch := range children {
					if ch.To != x && ch.To != from {
						g.AddEdge(model.Edge{From: from, To: ch.To, Range: ch.Range, Scope: p.Scope})
					}
				}
			}
		}
		delete(g.Nodes, x)
		delete(g.Out, x)
	}
	g.ComputeDepths()
}

// reportUnlocked records declared dependencies that the lockfile does not
// lock. The locked install modes of uv, Poetry and pipenv refuse such a
// lockfile or lock it again, so ssca cannot know what would be installed:
// the analysis is incomplete, as for an npm lockfile out of sync with
// package.json.
func reportUnlocked(g *model.Graph, lockfile, manifest string, declared []string, locked func(string) bool) {
	var missing []string
	for _, n := range declared {
		if !locked(n) {
			missing = append(missing, n)
		}
	}
	if len(missing) == 0 {
		return
	}
	what := fmt.Sprintf("%d declared dependencies have", len(missing))
	if len(missing) == 1 {
		what = "1 declared dependency has"
	}
	more := ""
	if len(missing) > 5 {
		more = fmt.Sprintf(", … %d more", len(missing)-5)
		missing = missing[:5]
	}
	g.Incomplete = append(g.Incomplete, fmt.Sprintf("%s is out of sync with %s: %s no lockfile entry: %s%s",
		lockfile, manifest, what, strings.Join(missing, ", "), more))
}

// linkDirect links the direct dependencies to the root and sets the scopes.
// With includeDev the development dependencies (scope dev) and the optional
// dependencies of the project's extras (scope extra: installed only on
// request, so not part of the production view) are linked as well;
// without it they and everything only they need are left out.
func linkDirect(g *model.Graph, ix lockIndex, direct, dev, extras map[string]bool, includeDev bool) {
	if len(direct) == 0 && len(dev) == 0 {
		// no manifest: every package that nothing depends on is direct
		required := requiredByOthers(g)
		for n, es := range ix {
			if slices.ContainsFunc(es, func(e lockEntry) bool { return !required[e.id] }) {
				direct[n] = true
			}
		}
	}
	link := func(names map[string]bool, scope model.Scope, stronger ...map[string]bool) {
		for n := range names {
			if slices.ContainsFunc(stronger, func(m map[string]bool) bool { return m[n] }) {
				continue
			}
			for _, id := range ix.find(n, "", "") {
				g.AddEdge(model.Edge{From: g.Root, To: id, Scope: scope})
			}
		}
	}
	link(direct, model.ScopeRuntime)
	if includeDev {
		link(extras, model.ScopeExtra, direct)
		link(dev, model.ScopeDev, direct, extras)
	}
	// scope: runtime if reachable from a runtime direct dependency
	g.PropagateScopes()
	g.ComputeDepths()
	dropUnreachable(g)
}

// requiredByOthers returns the packages that another package depends on.
func requiredByOthers(g *model.Graph) map[string]bool {
	required := map[string]bool{}
	for _, es := range g.Out {
		for _, e := range es {
			required[e.To] = true
		}
	}
	return required
}

// dropUnreachable removes the lockfile entries that the selected direct
// dependencies do not need.
func dropUnreachable(g *model.Graph) {
	var drop []string
	for id, c := range g.Nodes {
		if id != g.Root && c.Depth <= 0 {
			drop = append(drop, id)
		}
	}
	for _, id := range drop {
		delete(g.Nodes, id)
		delete(g.Out, id)
	}
	if len(drop) > 0 {
		g.Notes = append(g.Notes, fmt.Sprintf("%d lockfile entries are not reachable from the selected dependency groups", len(drop)))
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
