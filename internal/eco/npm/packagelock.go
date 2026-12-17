package npm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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

// requiredFrom returns every entry that a chain of dependencies reaches from
// the start entries. npm ci installs the other entries too; they are analysed
// and reported as extraneous.
func requiredFrom(starts []string, next func(u string) []string) map[string]bool {
	required := map[string]bool{}
	for q := slices.Clone(starts); len(q) > 0; q = q[1:] {
		for _, to := range next(q[0]) {
			if !required[to] {
				required[to] = true
				q = append(q, to)
			}
		}
	}
	return required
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

// lockV2 reads the "packages" map of a package-lock.json version 2 or 3. An
// entry is named by its path: "" is the project, a path without node_modules
// is a workspace member or a local package, and "node_modules/a" is an
// installed package or a link to such a folder.
type lockV2 struct {
	g          *model.Graph
	pk         map[string]lockPkg
	includeDev bool
	md         *missingDeps
	derived    map[string]reached // path -> scope derived from the dependency lists
	required   map[string]bool    // paths that some dependency list requires
	ids        map[string]string  // path -> purl
}

func parseLockV2(g *model.Graph, pk map[string]lockPkg, m *manifest, includeDev bool, md *missingDeps) {
	projectFromManifest(g, pk, m)
	l := &lockV2{g: g, pk: pk, includeDev: includeDev, md: md, ids: map[string]string{}}
	// the project and the workspace members are the start entries
	starts := slices.DeleteFunc(sortedKeys(pk), func(p string) bool { return !l.isProject(p) })
	l.derived = prodScopes(starts, l.prodEdges)
	l.required = requiredFrom(starts, l.requires)
	md.checkManifest(m, includeDev, l.locked)
	l.checkLinks()
	l.addNodes()
	for _, p := range sortedKeys(pk) {
		if l.isProject(p) { // the dependencies of a workspace member count as direct
			l.addEdges(p, g.Root)
		} else if id, ok := l.ids[p]; ok {
			l.addEdges(p, id)
		}
	}
	attachExtraneous(g)
}

func (l *lockV2) isProject(p string) bool {
	return p == "" || !strings.Contains(p, "node_modules/") && !l.pk[p].Link
}

// name is the package name of an entry: the folder name or, for an alias
// ("npm:real@1.0.0"), the recorded name of the real package.
func (l *lockV2) name(p string) string {
	if n := l.pk[p].Name; n != "" {
		return n
	}
	return nameFromPath(p)
}

// label names an entry in a message.
func (l *lockV2) label(p string) string {
	if l.isProject(p) {
		return "the project"
	}
	return l.name(p) + "@" + l.pk[p].Version
}

// resolve finds the entry that a dependency of the package at path from
// resolves to (Node.js module resolution: from/node_modules/name, then the
// parent folders); a link resolves to its folder. The folders are walked up
// one by one, so that a nested workspace such as apps/a/native finds
// apps/a/node_modules; inside node_modules the extra candidates
// (".../node_modules/@s/node_modules/x") never exist.
func (l *lockV2) resolve(from, name string) (string, bool) {
	for dir := from; ; {
		p := "node_modules/" + name
		if dir != "" {
			p = dir + "/" + p
		}
		if e, ok := l.pk[p]; ok {
			if e.Link && e.Resolved != "" {
				p = e.Resolved
			}
			return p, true
		}
		if dir == "" {
			return "", false
		}
		dir = dir[:max(strings.LastIndex(dir, "/"), 0)]
	}
}

// prodEdges lists the dependencies that decide the scope of an entry.
func (l *lockV2) prodEdges(p string) []scopedEdge {
	var out []scopedEdge
	add := func(deps map[string]string, s model.Scope) {
		for _, n := range sortedKeys(deps) {
			if to, ok := l.resolve(p, n); ok {
				out = append(out, scopedEdge{to, s})
			}
		}
	}
	add(l.pk[p].Dependencies, model.ScopeRuntime)
	add(l.pk[p].OptionalDependencies, model.ScopeOptional)
	return out
}

// requires lists the entries that an entry needs in any scope.
func (l *lockV2) requires(p string) []string {
	e := l.pk[p]
	lists := []map[string]string{e.Dependencies, e.OptionalDependencies, e.PeerDependencies}
	if l.isProject(p) {
		lists = append(lists, e.DevDependencies)
	}
	var out []string
	for _, deps := range lists {
		for n := range deps {
			if to, ok := l.resolve(p, n); ok {
				out = append(out, to)
			}
		}
	}
	return out
}

// locked returns the version of a direct dependency of the project.
func (l *lockV2) locked(name string) (string, bool) {
	p, ok := l.resolve("", name)
	if e := l.pk[p]; !e.Link && strings.Contains(p, "node_modules/") {
		return e.Version, ok
	}
	return "", ok
}

// checkLinks checks that a link points to a folder entry of the same lockfile
// (a workspace or a local package) of the same name; otherwise the dependency
// is satisfied by code that the lockfile does not describe.
func (l *lockV2) checkLinks() {
	for p, e := range l.pk {
		if !e.Link {
			continue
		}
		t, ok := l.pk[e.Resolved]
		switch {
		case e.Resolved == "" || !ok:
			l.md.badLink(p, e.Resolved, "")
		case t.Name != "" && t.Name != nameFromPath(p):
			l.md.badLink(p, e.Resolved, t.Name)
		}
	}
}

// addNodes adds the installed packages of the selected scopes.
func (l *lockV2) addNodes() {
	var noVersion []string
	for _, p := range sortedKeys(l.pk) {
		e := l.pk[p]
		if e.Link || !strings.Contains(p, "node_modules/") {
			continue
		}
		r, ok := l.derived[p]
		if e.Version == "" {
			if l.includeDev || scopeOf(e).Production() || ok && r.scope.Production() {
				noVersion = append(noVersion, p)
			}
			continue
		}
		c := npmComponent(l.name(p), e.Version)
		checkScope(c, scopeOf(e), r, ok, l.label)
		if !l.includeDev && !c.Scope.Production() {
			continue
		}
		c.Extraneous = !l.required[p]
		c.Resolved, c.Source = e.Resolved, "package-lock.json"
		if e.Integrity != "" {
			c.Integrity = []string{e.Integrity}
		}
		c.Licenses = licenseList(e.License)
		l.ids[p] = addScoped(l.g, c).PURL
	}
	reportNoVersion(l.g, l.md.file, noVersion)
}

// addEdges adds the dependencies of the entry at path p to the node id. Its
// regular dependencies must have an entry; those of the project itself are
// the list of package.json, which checkManifest compares.
func (l *lockV2) addEdges(p, id string) {
	e := l.pk[p]
	add := func(deps map[string]string, s model.Scope, mustExist bool) {
		for _, n := range sortedKeys(deps) {
			to, ok := l.resolve(p, n)
			if !ok {
				if _, optional := e.OptionalDependencies[n]; mustExist && !optional && p != "" {
					l.md.add(n, deps[n], l.label(p))
				}
				continue
			}
			if to, ok := l.ids[to]; ok {
				l.g.AddEdge(model.Edge{From: id, To: to, Range: deps[n], Scope: s})
			}
		}
	}
	add(e.Dependencies, model.ScopeRuntime, true)
	add(e.OptionalDependencies, model.ScopeOptional, false)
	add(e.PeerDependencies, model.ScopeRuntime, false)
	if l.includeDev && l.isProject(p) {
		add(e.DevDependencies, model.ScopeDev, true)
	}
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
