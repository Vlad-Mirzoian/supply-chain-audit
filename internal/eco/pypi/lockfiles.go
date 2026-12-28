// what the parsers of poetry.lock, uv.lock and Pipfile.lock share

package pypi

import (
	"cmp"
	"fmt"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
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

// lockFile is a file of a package in a lockfile; only uv.lock has the address.
type lockFile struct{ url, hash string }

// lockNode adds a lockfile package to the graph. A package that does not
// come from a package index (git, URL, local path) gets an identifier of its
// own and is marked in external, so that it is never confused with the index
// release of the same name and version.
//
// A lockfile can have the same version from several indexes, for different
// platforms. All of them are recorded (Sources). If PyPI is one of them, the
// component has the hashes of its files, because they are the ones that can be
// compared.
func lockNode(g *model.Graph, ix lockIndex, external map[string]string, input, name, version, source, index string, files []lockFile) *model.Component {
	c := comp(name, version)
	c.Source = input
	if source != "" {
		c.PURL += "?source=" + url.QueryEscape(source)
		external[c.PURL] = source
	}
	c = g.AddNode(c)
	ix.add(name, version, c.PURL, source)
	var hashes []string
	for _, f := range files {
		hashes = append(hashes, f.hash)
		if source == "" && foreignFile(index, f.url) {
			c.Downloads = append(c.Downloads, withoutUser(f.url))
		}
	}
	index = withoutUser(index)
	c.Copies = append(c.Copies, model.Copy{From: index, Integrity: hashes})
	fromPyPI := slices.Contains(c.Sources, pypiSimple)
	switch {
	case source != "":
		c.Integrity = append(c.Integrity, hashes...)
	case !IsPyPIIndex(index):
		// another package index (download.pytorch.org): its files differ
		// from the PyPI files of the same version (indexNotes)
		c.Sources = append(c.Sources, index)
		if !fromPyPI {
			c.Resolved = cmp.Or(c.Resolved, index)
			c.Integrity = append(c.Integrity, hashes...)
		}
	default:
		if !fromPyPI {
			c.Resolved, c.Integrity = "", nil
			c.Sources = append(c.Sources, pypiSimple)
		}
		c.Integrity = append(c.Integrity, hashes...)
	}
	return c
}

// indexNotes names the packages of a lockfile that come from another index than
// PyPI.
func indexNotes(g *model.Graph) []string {
	from := map[[2]string][]string{}
	for _, c := range g.Components() {
		for _, s := range c.Sources {
			if s != pypiSimple {
				k := [2]string{c.Source, s}
				from[k] = append(from[k], c.Name+" "+c.Version)
			}
		}
	}
	var out []string
	for k, names := range from {
		out = append(out, fmt.Sprintf("%s: packages from %s, not from PyPI: %s", k[0], k[1], common.List(names)))
	}
	slices.Sort(out)
	return out
}

// pypiSimple is the address of PyPI in Component.Sources.
const pypiSimple = "https://pypi.org/simple"

// withoutUser returns an address as the report can show it, with a mark if the user
// can lead to another server.
func withoutUser(u string) string { return model.SourceURL(u, publicServer) }

// publicServer reports whether everybody can read a package source: PyPI and PyTorch.
func publicServer(address string) bool {
	u, err := url.Parse(strings.TrimSpace(address))
	return err != nil || slices.Contains([]string{"pypi.org", "pypi.python.org", "files.pythonhosted.org", "download.pytorch.org", "download-r2.pytorch.org"}, strings.ToLower(u.Hostname()))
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

// foreignFile reports whether a lockfile downloads a file of a package from
// elsewhere than its index and PyPI. The installer follows the address and does
// not ask the index again. The files of an index are below the folder in which
// its "simple" page is; the same server can also host packages of others.
func foreignFile(index, file string) bool {
	if file == "" {
		return false
	}
	u, err := url.Parse(file)
	if err != nil || path.Clean(u.Path) != u.Path || strings.Contains(u.Path, `\`) {
		return true
	}
	if strings.Contains(withoutUser(file), model.HiddenUser) {
		return true
	}
	if u.Scheme == "https" && (u.Host == "files.pythonhosted.org" || u.Host == "pypi.org") {
		return false
	}
	home := strings.TrimSuffix(strings.TrimSuffix(withoutUser(index), "/"), "/simple") + "/"
	return !strings.Contains(home, "://") || !strings.HasPrefix(withoutUser(file), home)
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
//
// An entry of the lockfile that none of them leads to makes the analysis
// incomplete. more has further dependencies of a package that can be installed.
func linkDirect(g *model.Graph, ix lockIndex, direct, dev, extras map[string]bool, includeDev bool, more map[string][]string) {
	if len(direct) == 0 && len(dev) == 0 {
		// no manifest: every package that nothing depends on is direct
		required := requiredByOthers(g)
		for n, es := range ix {
			if slices.ContainsFunc(es, func(e lockEntry) bool { return !required[e.id] }) {
				direct[n] = true
			}
		}
	}
	left := leftOver(g, ix, more, direct, dev, extras)
	if len(left) > 0 {
		names := make([]string, len(left))
		for i, id := range left {
			names[i] = g.Nodes[id].Name + " " + g.Nodes[id].Version
		}
		slices.Sort(names)
		g.Incomplete = append(g.Incomplete, common.LeftOver(g.Inputs[0], names))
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
	dropUnreachable(g, left)
}

// leftOver returns the entries of the lockfile that no dependency of the project
// leads to.
func leftOver(g *model.Graph, ix lockIndex, more map[string][]string, names ...map[string]bool) []string {
	reached := map[string]bool{}
	var q []string
	visit := func(ids []string) {
		for _, id := range ids {
			if !reached[id] {
				reached[id] = true
				q = append(q, id)
			}
		}
	}
	for _, m := range names {
		for n := range m {
			visit(ix.find(n, "", ""))
		}
	}
	for ; len(q) > 0; q = q[1:] {
		visit(more[q[0]])
		for _, e := range g.Out[q[0]] {
			visit([]string{e.To})
		}
	}
	var left []string
	for id := range g.Nodes {
		if id != g.Root && !reached[id] {
			left = append(left, id)
		}
	}
	return left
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
// dependencies do not need. Those of left are named already.
func dropUnreachable(g *model.Graph, left []string) {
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
	if n := len(drop) - len(left); n > 0 {
		g.Notes = append(g.Notes, fmt.Sprintf("%d lockfile entries are not reachable from the selected dependency groups", n))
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
