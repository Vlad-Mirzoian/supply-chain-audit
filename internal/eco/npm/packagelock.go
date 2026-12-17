package npm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

type lockPkg struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Resolved             string            `json:"resolved"`
	Integrity            string            `json:"integrity"`
	Dev                  bool              `json:"dev"`
	Optional             bool              `json:"optional"`
	DevOptional          bool              `json:"devOptional"`
	Peer                 bool              `json:"peer"`
	Link                 bool              `json:"link"`
	License              any               `json:"license"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	HasInstallScript     bool              `json:"hasInstallScript"`
}

type lockV1Dep struct {
	Version      string               `json:"version"`
	Resolved     string               `json:"resolved"`
	Integrity    string               `json:"integrity"`
	Dev          bool                 `json:"dev"`
	Optional     bool                 `json:"optional"`
	Requires     map[string]string    `json:"requires"`
	Dependencies map[string]lockV1Dep `json:"dependencies"`
}

type packageLock struct {
	LockfileVersion int                  `json:"lockfileVersion"`
	Packages        map[string]lockPkg   `json:"packages"`
	Dependencies    map[string]lockV1Dep `json:"dependencies"`
}

// scopeOf maps the flags of a lockfile entry to a scope. "devOptional" marks
// a package that is a development dependency and also an optional dependency
// of a production package: npm installs it in production (unless optional
// packages are omitted), so it is optional, not dev.
func scopeOf(p lockPkg) model.Scope {
	switch {
	case p.Dev:
		return model.ScopeDev
	case p.Optional || p.DevOptional:
		return model.ScopeOptional
	}
	return model.ScopeRuntime
}

// nameFromPath returns the package name of "node_modules/a/node_modules/@s/b".
func nameFromPath(p string) string {
	i := strings.LastIndex(p, "node_modules/")
	if i < 0 {
		return ""
	}
	return p[i+len("node_modules/"):]
}

// parsePackageLock reads lockfileVersion 2/3 (packages map) or 1 (nested).
func parsePackageLock(file string, m *manifest, includeDev bool) (*model.Graph, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var lf packageLock
	if err := json.Unmarshal(b, &lf); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(file), err)
	}
	g := model.NewGraph(rootComponent(m))
	g.Inputs = []string{filepath.Base(file)}
	md := newMissing(filepath.Base(file))
	if len(lf.Packages) > 0 {
		parseLockV2(g, lf.Packages, m, includeDev, md)
	} else {
		parseLockV1(g, lf.Dependencies, m, includeDev, md)
	}
	md.report(g)
	g.ComputeDepths()
	pruneUnreachable(g)
	return g, nil
}

// prodScopes derives which packages of a lockfile are production packages,
// the way npm sets the flags it writes: a package is runtime if a chain of
// dependencies leads to it from a start node, optional if every such chain
// contains an optional dependency, and a development package if no chain
// without devDependencies reaches it. edges(u) lists the dependencies of
// node u with their scope (runtime or optional); development edges are not
// listed. Peer dependencies are not followed: npm versions differ in whether
// a peer of a production package is flagged "dev" (vscode in corpus (a)
// declares tslib as a peer of a runtime package, and npm marked it "dev"),
// so only regular and optional dependencies count as evidence. The result
// maps a node to its scope and to the node from which it was reached.
func prodScopes(starts []string, edges func(u string) []scopedEdge) map[string]reached {
	best := map[string]reached{}
	var q []string
	for _, s := range starts {
		best[s] = reached{scope: model.ScopeRuntime}
		q = append(q, s)
	}
	for len(q) > 0 {
		u := q[0]
		q = q[1:]
		for _, e := range edges(u) {
			s := best[u].scope
			if e.scope == model.ScopeOptional {
				s = model.ScopeOptional
			}
			if old, ok := best[e.to]; !ok || model.ScopeRank(s) < model.ScopeRank(old.scope) {
				best[e.to] = reached{scope: s, via: u}
				q = append(q, e.to)
			}
		}
	}
	return best
}

type scopedEdge struct {
	to    string
	scope model.Scope
}

type reached struct {
	scope model.Scope
	via   string
}

// checkScope compares the scope written in the lockfile with the derived one.
// A package that the lockfile marks as a development dependency although a
// production package needs it takes the derived scope, and the difference is
// recorded for M3: such a lockfile hides a shipped package from the
// production view (by hand-editing or a broken tool).
func checkScope(c *model.Component, flag model.Scope, r reached, ok bool, viaName func(string) string) {
	c.Scope = flag
	if flag.Production() || !ok {
		return
	}
	c.Scope, c.LockScope, c.ScopeVia = r.scope, flag, viaName(r.via)
}

func parseLockV2(g *model.Graph, pk map[string]lockPkg, m *manifest, includeDev bool, md *missingDeps) {
	projectFromManifest(g, pk, m)
	// links: node_modules/x -> workspace folder
	links := map[string]string{}
	for p, e := range pk {
		if e.Link && e.Resolved != "" {
			links[p] = e.Resolved
		}
	}
	// resolve finds the lockfile path that a dependency of the package at
	// path from resolves to (Node.js module resolution: from/node_modules/name,
	// then the parent folders); a link resolves to its workspace folder.
	// The folders are walked up one by one, so that a nested workspace
	// such as apps/a/native finds apps/a/node_modules; inside node_modules the
	// extra candidates (".../node_modules/@s/node_modules/x") never exist.
	resolve := func(from, name string) (string, bool) {
		dir := from
		for {
			cand := "node_modules/" + name
			if dir != "" {
				cand = dir + "/" + cand
			}
			if _, ok := pk[cand]; ok {
				if t, ok := links[cand]; ok {
					return t, true
				}
				return cand, true
			}
			if dir == "" {
				return "", false
			}
			if i := strings.LastIndex(dir, "/"); i >= 0 {
				dir = dir[:i]
			} else {
				dir = ""
			}
		}
	}
	isProject := func(p string) bool {
		e := pk[p]
		return p == "" || !strings.Contains(p, "node_modules/") && !e.Link
	}
	// scopes derived from the dependency lists; the project and the
	// workspace members are the start nodes
	starts := []string{""}
	for p := range pk {
		if p != "" && isProject(p) {
			starts = append(starts, p)
		}
	}
	sort.Strings(starts)
	derived := prodScopes(starts, func(u string) []scopedEdge {
		e := pk[u]
		var out []scopedEdge
		add := func(m map[string]string, s model.Scope) {
			names := make([]string, 0, len(m))
			for n := range m {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				if to, ok := resolve(u, n); ok {
					out = append(out, scopedEdge{to, s})
				}
			}
		}
		add(e.Dependencies, model.ScopeRuntime)
		add(e.OptionalDependencies, model.ScopeOptional)
		return out
	})
	viaName := func(p string) string {
		if isProject(p) {
			return "the project"
		}
		e := pk[p]
		name := nameFromPath(p)
		if e.Name != "" {
			name = e.Name
		}
		return name + "@" + e.Version
	}
	// entries that nothing requires, whatever the selected scopes: npm ci
	// installs them anyway, so they are analysed and reported (extraneous)
	required := map[string]bool{}
	for q := append([]string{}, starts...); len(q) > 0; {
		u := q[0]
		q = q[1:]
		e := pk[u]
		lists := []map[string]string{e.Dependencies, e.OptionalDependencies, e.PeerDependencies}
		if isProject(u) {
			lists = append(lists, e.DevDependencies)
		}
		for _, l := range lists {
			for n := range l {
				if to, ok := resolve(u, n); ok && !required[to] {
					required[to] = true
					q = append(q, to)
				}
			}
		}
	}
	// package.json must agree with the lockfile: a dependency it declares
	// that the lockfile does not resolve is not analysed
	for _, l := range []map[string]string{m.Dependencies, devIf(m.DevDependencies, includeDev)} {
		for _, n := range sortedKeys(l) {
			if _, ok := m.OptionalDependencies[n]; ok {
				continue
			}
			if _, ok := resolve("", n); !ok {
				md.add(n, l[n], "package.json")
			}
		}
	}
	// every direct dependency must be locked inside the range of package.json
	for _, l := range []map[string]string{m.Dependencies, m.OptionalDependencies, devIf(m.DevDependencies, includeDev)} {
		for _, n := range sortedKeys(l) {
			p, ok := resolve("", n)
			if e, entry := pk[p]; ok && entry && !e.Link && strings.Contains(p, "node_modules/") && e.Version != "" {
				md.checkRange(n, l[n], e.Version)
			}
		}
	}
	// a link entry must point to a folder entry of the same lockfile (a
	// workspace or a local package) of the same name; otherwise the
	// dependency is satisfied by code that the lockfile does not describe
	for _, p := range sortedKeys2(pk) {
		e := pk[p]
		if !e.Link {
			continue
		}
		t, ok := pk[e.Resolved]
		switch {
		case e.Resolved == "" || !ok:
			md.badLink(p, e.Resolved, "")
		case t.Name != "" && t.Name != nameFromPath(p):
			md.badLink(p, e.Resolved, t.Name)
		}
	}
	idOf := map[string]string{} // lock path -> purl
	var noVersion []string
	for p, e := range pk {
		if p == "" || e.Link || !strings.Contains(p, "node_modules/") {
			continue
		}
		name := nameFromPath(p)
		if e.Name != "" { // npm alias "npm:real@1.0.0"
			name = e.Name
		}
		if e.Version == "" {
			if r, ok := derived[p]; includeDev || scopeOf(e).Production() || ok && r.scope.Production() {
				noVersion = append(noVersion, p)
			}
			continue
		}
		c := npmComponent(name, e.Version)
		r, ok := derived[p]
		checkScope(c, scopeOf(e), r, ok, viaName)
		if !includeDev && !c.Scope.Production() {
			continue
		}
		c.Extraneous = !required[p]
		c.Resolved = e.Resolved
		if e.Integrity != "" {
			c.Integrity = []string{e.Integrity}
		}
		c.Source = "package-lock.json"
		c.Licenses = licenseList(e.License)
		node := addNode(g, c)
		if model.ScopeRank(c.Scope) < model.ScopeRank(node.Scope) {
			node.Scope = c.Scope
		}
		idOf[p] = node.PURL
	}
	reportNoVersion(g, md.file, noVersion)
	addEdges := func(fromPath, fromID string, e lockPkg, isProject bool) {
		type dl struct {
			m        map[string]string
			s        model.Scope
			required bool // must have a lockfile entry
		}
		lists := []dl{{e.Dependencies, model.ScopeRuntime, true}, {e.OptionalDependencies, model.ScopeOptional, false}, {e.PeerDependencies, model.ScopeRuntime, false}}
		if isProject && includeDev {
			lists = append(lists, dl{e.DevDependencies, model.ScopeDev, true})
		}
		for _, l := range lists {
			for name, rng := range l.m {
				p, ok := resolve(fromPath, name)
				if !ok {
					// the project's own list is package.json, checked above
					if _, opt := e.OptionalDependencies[name]; l.required && !opt && fromPath != "" {
						md.add(name, rng, viaName(fromPath))
					}
					continue
				}
				to, ok := idOf[p]
				if !ok || g.Nodes[to] == nil {
					continue
				}
				g.AddEdge(model.Edge{From: fromID, To: to, Range: rng, Scope: l.s})
			}
		}
	}
	for p, e := range pk {
		switch {
		case p == "":
			addEdges("", g.Root, e, true)
		case !strings.Contains(p, "node_modules/") && !e.Link:
			// workspace member: its dependencies count as direct dependencies
			addEdges(p, g.Root, e, true)
		default:
			if id, ok := idOf[p]; ok {
				addEdges(p, id, e, false)
			}
		}
	}
	attachExtraneous(g)
}

// reportNoVersion names the lockfile entries that cannot be identified: npm
// writes a version for every installed package, so an entry without one is
// damaged or edited.
func reportNoVersion(g *model.Graph, file string, paths []string) {
	if len(paths) == 0 {
		return
	}
	sort.Strings(paths)
	what := fmt.Sprintf("%d entries without a version were", len(paths))
	if len(paths) == 1 {
		what = "1 entry without a version was"
	}
	g.Incomplete = append(g.Incomplete, fmt.Sprintf("%s: %s not analysed: %s", file, what, strings.Join(paths, ", ")))
}

// attachExtraneous links the extraneous lockfile entries that no other entry
// requires to the project, with the scope of their lockfile flag: npm ci
// installs them as if the project depended on them. Their own dependencies
// stay below them.
func attachExtraneous(g *model.Graph) {
	hasParent := map[string]bool{}
	for from, es := range g.Out {
		for _, e := range es {
			if from != e.To {
				hasParent[e.To] = true
			}
		}
	}
	var ext []*model.Component
	for _, c := range g.Components() {
		if c.Extraneous {
			ext = append(ext, c)
		}
	}
	for _, c := range ext {
		if !hasParent[c.PURL] {
			g.AddEdge(model.Edge{From: g.Root, To: c.PURL, Scope: c.Scope})
		}
	}
	// extraneous packages that only require each other (a cycle)
	g.ComputeDepths()
	for _, c := range ext {
		if c.Depth < 0 {
			g.AddEdge(model.Edge{From: g.Root, To: c.PURL, Scope: c.Scope})
			g.ComputeDepths()
		}
	}
	if len(ext) > 0 {
		g.Notes = append(g.Notes, fmt.Sprintf("lockfile contains %d entries that no dependency requires; npm ci installs them, so they are analysed and reported (SSCA-LOCKFILE-EXTRANEOUS)", len(ext)))
	}
}

func parseLockV1(g *model.Graph, deps map[string]lockV1Dep, m *manifest, includeDev bool, md *missingDeps) {
	// the nested "dependencies" objects form a tree of package instances;
	// an instance is named by its path ("a/b" = b nested inside a,
	// "a/@s/c" = @s/c nested inside a); since scoped names contain a slash
	// themselves, every instance records the path of its parent
	type scopeNode struct {
		deps   map[string]lockV1Dep
		parent *scopeNode
		paths  map[string]string // name -> instance path
	}
	type instance struct {
		name   string
		d      lockV1Dep
		parent string // "" for the top level
	}
	inst := map[string]instance{}
	reqs := map[string][]scopedEdge{}   // instance -> instances it requires
	unresolved := map[string][]string{} // instance -> required names without an entry
	var build func(sn *scopeNode, parent string)
	build = func(sn *scopeNode, parent string) {
		for name, d := range sn.deps {
			p := name
			if parent != "" {
				p = parent + "/" + name
			}
			sn.paths[name] = p
			inst[p] = instance{name, d, parent}
		}
		for name, d := range sn.deps {
			p := sn.paths[name]
			child := &scopeNode{deps: d.Dependencies, parent: sn, paths: map[string]string{}}
			build(child, p)
			reqNames := make([]string, 0, len(d.Requires))
			for req := range d.Requires {
				reqNames = append(reqNames, req)
			}
			sort.Strings(reqNames)
			for _, req := range reqNames {
				found := false
				for s := child; s != nil; s = s.parent {
					if to, ok := s.paths[req]; ok {
						reqs[p] = append(reqs[p], scopedEdge{to, model.ScopeRuntime})
						found = true
						break
					}
				}
				if !found {
					unresolved[p] = append(unresolved[p], req)
				}
			}
		}
	}
	root := &scopeNode{deps: deps, paths: map[string]string{}}
	build(root, "")
	// scopes derived from the manifest: "" is the project
	derived := prodScopes([]string{""}, func(u string) []scopedEdge {
		if u != "" {
			return reqs[u]
		}
		var out []scopedEdge
		for _, l := range []struct {
			m map[string]string
			s model.Scope
		}{{m.Dependencies, model.ScopeRuntime}, {m.OptionalDependencies, model.ScopeOptional}} {
			names := make([]string, 0, len(l.m))
			for n := range l.m {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				if p, ok := root.paths[n]; ok {
					out = append(out, scopedEdge{p, l.s})
				}
			}
		}
		return out
	})
	viaName := func(p string) string {
		if p == "" {
			return "the project"
		}
		return inst[p].name + "@" + inst[p].d.Version
	}
	// instances that nothing requires (extraneous), whatever the selected
	// scopes; npm ci installs them anyway
	required := map[string]bool{}
	{
		var q []string
		for _, l := range []map[string]string{m.Dependencies, m.OptionalDependencies, m.DevDependencies} {
			for n := range l {
				if p, ok := root.paths[n]; ok && !required[p] {
					required[p] = true
					q = append(q, p)
				}
			}
		}
		for len(q) > 0 {
			u := q[0]
			q = q[1:]
			for _, e := range reqs[u] {
				if !required[e.to] {
					required[e.to] = true
					q = append(q, e.to)
				}
			}
		}
	}
	ids := map[string]string{}   // instance path -> purl
	skipped := map[string]bool{} // instances outside the selected scopes
	var noVersion []string
	paths := make([]string, 0, len(inst))
	for p := range inst {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		name, d := inst[p].name, inst[p].d
		version := d.Version
		if real, ok := strings.CutPrefix(version, "npm:"); ok { // alias
			name, version = real, ""
			if at := strings.LastIndex(real, "@"); at > 0 {
				name, version = real[:at], real[at+1:]
			}
		}
		c := npmComponent(name, version)
		flag := model.ScopeRuntime
		if d.Dev {
			flag = model.ScopeDev
		} else if d.Optional {
			flag = model.ScopeOptional
		}
		r, ok := derived[p]
		checkScope(c, flag, r, ok, viaName)
		// the instances inside a skipped development package are skipped too
		// (paths sort before the paths nested in them, so the parent is done)
		if !includeDev && !c.Scope.Production() || skipped[inst[p].parent] {
			skipped[p] = true
			continue
		}
		if version == "" {
			noVersion = append(noVersion, p)
			continue
		}
		c.Extraneous = !required[p] && len(m.Dependencies)+len(m.OptionalDependencies)+len(m.DevDependencies) > 0
		c.Resolved, c.Source = d.Resolved, "package-lock.json"
		if c.Resolved == "" && sourceSpec(d.Version) {
			c.Resolved = d.Version
		}
		if d.Integrity != "" {
			c.Integrity = []string{d.Integrity}
		}
		node := addNode(g, c)
		if model.ScopeRank(c.Scope) < model.ScopeRank(node.Scope) {
			node.Scope = c.Scope
		}
		ids[p] = node.PURL
	}
	reportNoVersion(g, md.file, noVersion)
	for _, p := range paths {
		from, ok := ids[p]
		if !ok {
			continue
		}
		// v1 "requires" does not tell optional dependencies apart; npm 6
		// writes them for every platform (flagged "optional"), so a required
		// name without an entry means that the lockfile is out of sync
		for _, req := range unresolved[p] {
			md.add(req, inst[p].d.Requires[req], viaName(p))
		}
		for _, e := range reqs[p] {
			if to, ok := ids[e.to]; ok {
				g.AddEdge(model.Edge{From: from, To: to, Range: inst[p].d.Requires[inst[e.to].name]})
			}
		}
	}
	link := func(deps map[string]string, s model.Scope) {
		for name, rng := range deps {
			if p, ok := root.paths[name]; ok {
				if id, ok := ids[p]; ok {
					g.AddEdge(model.Edge{From: g.Root, To: id, Range: rng, Scope: s})
				}
			}
		}
	}
	link(m.Dependencies, model.ScopeRuntime)
	link(m.OptionalDependencies, model.ScopeOptional)
	if includeDev {
		link(m.DevDependencies, model.ScopeDev)
	}
	attachExtraneous(g)
	for _, l := range []map[string]string{m.Dependencies, devIf(m.DevDependencies, includeDev)} {
		for _, n := range sortedKeys(l) {
			if _, opt := m.OptionalDependencies[n]; opt {
				continue
			}
			if _, ok := root.paths[n]; !ok {
				md.add(n, l[n], "package.json")
			}
		}
	}
	for _, l := range []map[string]string{m.Dependencies, m.OptionalDependencies, devIf(m.DevDependencies, includeDev)} {
		for _, n := range sortedKeys(l) {
			if d, ok := deps[n]; ok && d.Version != "" {
				md.checkRange(n, l[n], d.Version)
			}
		}
	}
}

// projectFromManifest makes the root entry ("") of a package-lock.json
// version 2 or 3 carry the dependency lists of package.json. npm builds the
// project node from package.json and only compares it with the root entry of
// the lockfile (a difference makes it recompute the dev and optional flags);
// a root entry that is missing or lists other dependencies must therefore not
// hide a dependency of package.json or add one that npm does not install.
func projectFromManifest(g *model.Graph, pk map[string]lockPkg, m *manifest) {
	if m == nil {
		return
	}
	old, had := pk[""]
	root := old
	root.Dependencies, root.DevDependencies = m.Dependencies, m.DevDependencies
	root.OptionalDependencies, root.PeerDependencies = m.OptionalDependencies, m.PeerDependencies
	pk[""] = root
	if !had {
		g.Notes = append(g.Notes, "package-lock.json has no entry for the project; the dependencies of package.json were used")
		return
	}
	var diff []string
	for _, l := range [][2]map[string]string{{old.Dependencies, root.Dependencies}, {old.DevDependencies, root.DevDependencies},
		{old.OptionalDependencies, root.OptionalDependencies}, {old.PeerDependencies, root.PeerDependencies}} {
		for _, n := range sortedKeys(l[1]) {
			if _, ok := l[0][n]; !ok {
				diff = append(diff, "+"+n)
			}
		}
		for _, n := range sortedKeys(l[0]) {
			if _, ok := l[1][n]; !ok {
				diff = append(diff, "-"+n)
			}
		}
	}
	if len(diff) > 0 {
		g.Notes = append(g.Notes, "the root entry of package-lock.json lists other dependencies than package.json, which was used (as by npm): "+strings.Join(diff, " "))
	}
}

// sortedKeys2 returns the paths of a package-lock packages map in order.
func sortedKeys2(m map[string]lockPkg) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func licenseList(v any) []string {
	switch x := v.(type) {
	case string:
		if x != "" {
			return []string{x}
		}
	case map[string]any:
		if t, ok := x["type"].(string); ok {
			return []string{t}
		}
	}
	return nil
}
