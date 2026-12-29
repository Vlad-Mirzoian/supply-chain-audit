package npm

import (
	"cmp"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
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
	BundleDependencies   any               `json:"bundleDependencies"` // a list of names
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
	return flagScope(p.Dev, p.Optional || p.DevOptional)
}

func flagScope(dev, optional bool) model.Scope {
	switch {
	case dev:
		return model.ScopeDev
	case optional:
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
	odd, err := common.DecodeJSON(b, &lf)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(file), err)
	}
	g := model.NewGraph(rootComponent(m))
	if len(odd) > 0 {
		g.Notes = append(g.Notes, common.KeyNote(filepath.Base(file), odd))
	}
	g.Inputs = []string{filepath.Base(file)}
	md := newMissing(filepath.Base(file))
	if len(lf.Packages) > 0 {
		parseLockV2(g, lf.Packages, m, m.folders(filepath.Dir(file), lf.Packages), includeDev, md)
	} else {
		parseLockV1(g, lf.Dependencies, m, includeDev, md)
	}
	md.report(g)
	g.Incomplete = append(g.Incomplete, m.unread...)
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
	compared   map[string]bool    // projects whose package.json checkManifest compares
}

func parseLockV2(g *model.Graph, pk map[string]lockPkg, m *manifest, folders []*manifest, includeDev bool, md *missingDeps) {
	projectFromManifest(g, pk, m)
	foldersFromManifests(g, pk, folders, md)
	l := &lockV2{g: g, pk: pk, includeDev: includeDev, md: md, ids: map[string]string{}, compared: map[string]bool{"": true}}
	for _, f := range folders {
		l.compared[f.dir] = true
	}
	// the project and the workspace members are the start entries
	starts := slices.DeleteFunc(sortedKeys(pk), func(p string) bool { return !l.isProject(p) })
	for _, p := range starts {
		if p != "" {
			g.Covers = append(g.Covers, p)
		}
	}
	l.derived = prodScopes(starts, l.prodEdges)
	l.required = requiredFrom(starts, l.requires)
	for _, f := range append([]*manifest{m}, folders...) {
		md.checkManifest(f, includeDev, func(name string) (string, bool) { return l.locked(f.dir, name) })
	}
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

// locked returns the version of a direct dependency of the project ("") or of
// one of its folders.
func (l *lockV2) locked(folder, name string) (string, bool) {
	p, ok := l.resolve(folder, name)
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
	bundled := l.bundled()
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
		n := addScoped(l.g, c)
		n.Copies[len(n.Copies)-1].Bundled = bundled[p]
		l.ids[p] = n.PURL
	}
	reportNoVersion(l.g, l.md.file, noVersion)
}

// bundled returns the paths of the packages that are in the file of another package,
// so that npm does not download them. Like npm it follows the bundleDependencies of
// that package; the mark inBundle of an entry has no effect on npm.
func (l *lockV2) bundled() map[string]bool {
	out := map[string]bool{}
	paths := sortedKeys(l.pk)
	for _, by := range paths {
		names, _ := l.pk[by].BundleDependencies.([]any)
		if l.isProject(by) || len(names) == 0 {
			continue
		}
		folder := by + "/node_modules/"
		var todo []string
		for _, n := range names {
			if s, ok := n.(string); ok {
				todo = append(todo, folder+s)
			}
		}
		for len(todo) > 0 {
			p := todo[0]
			todo = todo[1:]
			if _, ok := l.pk[p]; ok && !out[p] {
				out[p] = true
				todo = append(todo, l.bundledWith(p, folder, paths)...)
			}
		}
	}
	return out
}

// bundledWith returns the packages that are bundled if the one at path p is: those
// inside it, and those beside it in the folder that it needs.
func (l *lockV2) bundledWith(p, folder string, paths []string) []string {
	var out []string
	inside := p + "/node_modules/"
	for i := sort.SearchStrings(paths, inside); i < len(paths) && strings.HasPrefix(paths[i], inside); i++ {
		out = append(out, paths[i])
	}
	e := l.pk[p]
	for _, deps := range []map[string]string{e.Dependencies, e.OptionalDependencies, e.PeerDependencies} {
		for _, n := range sortedKeys(deps) {
			if to, ok := l.resolve(p, n); ok && strings.HasPrefix(to, folder) {
				out = append(out, to)
			}
		}
	}
	return out
}

// addEdges adds the dependencies of the entry at path p to the node id. Its
// regular dependencies must have an entry; those of the project and its folders
// are the lists of package.json, which checkManifest compares.
func (l *lockV2) addEdges(p, id string) {
	e := l.pk[p]
	add := func(deps map[string]string, s model.Scope, mustExist bool) {
		for _, n := range sortedKeys(deps) {
			to, ok := l.resolve(p, n)
			if !ok {
				if _, optional := e.OptionalDependencies[n]; mustExist && !optional && !l.compared[p] {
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

// lockV1 reads the nested "dependencies" objects of a package-lock.json
// version 1. They form a tree of package instances; an instance is named by
// its path ("a/b" is b nested inside a, "a/@s/c" is @s/c nested inside a).
// Scoped names contain a slash themselves, so every instance records the path
// of its parent.
type lockV1 struct {
	g          *model.Graph
	projects   map[string]*manifest // "" is the project, the others are the workspace members by name
	includeDev bool
	md         *missingDeps
	inst       map[string]instance
	derived    map[string]reached // path -> scope derived from package.json
	required   map[string]bool    // paths that some dependency list requires
	ids        map[string]string  // path -> purl
}

type instance struct {
	lockV1Dep
	name   string
	parent string // "" for the top level
}

func parseLockV1(g *model.Graph, deps map[string]lockV1Dep, m *manifest, includeDev bool, md *missingDeps) {
	l := &lockV1{g: g, projects: map[string]*manifest{"": m}, includeDev: includeDev, md: md, inst: map[string]instance{}, ids: map[string]string{}}
	l.addInstances(deps, "")
	for _, wm := range m.members {
		if !l.isMember(wm.Name, wm) {
			md.add(cmp.Or(wm.Name, wm.dir), cmp.Or(wm.Version, "*"), "the workspaces of package.json")
		} else if wm.dir != "." {
			g.Covers = append(g.Covers, wm.dir)
		}
		if wm.Name != "" && wm.dir != "." {
			l.projects[wm.Name] = wm
		}
	}
	starts := sortedKeys(l.projects)
	l.derived = prodScopes(starts, l.prodEdges)
	l.required = requiredFrom(starts, l.requires)
	l.addNodes()
	l.addEdges()
	attachExtraneous(g)
	for _, p := range starts {
		md.checkManifest(l.projects[p], includeDev, func(name string) (string, bool) {
			to, ok := l.resolve(p, name)
			return l.inst[to].Version, ok
		})
	}
}

// isMember reports whether the entry p is the folder of a workspace member. Another
// entry with the name of a member is a package that npm installs.
func (l *lockV1) isMember(p string, m *manifest) bool {
	d, ok := l.inst[p]
	folder, local := strings.CutPrefix(d.Version, "file:")
	return ok && p != "" && local && path.Clean(folder) == m.dir && d.Resolved == ""
}

func (l *lockV1) addInstances(deps map[string]lockV1Dep, parent string) {
	for name, d := range deps {
		p := joinPath(parent, name)
		l.inst[p] = instance{d, name, parent}
		l.addInstances(d.Dependencies, p)
	}
}

func joinPath(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "/" + name
}

// resolve finds the instance that a dependency of the instance from resolves
// to: one nested inside it, else one next to it or to one of its parents. The
// project ("") has the top level.
func (l *lockV1) resolve(from, name string) (string, bool) {
	for {
		p := joinPath(from, name)
		if _, ok := l.inst[p]; ok || from == "" {
			return p, ok
		}
		from = l.inst[from].parent
	}
}

// prodEdges lists the dependencies that decide the scope of an instance; those
// of the project and its members are the lists of package.json.
func (l *lockV1) prodEdges(p string) []scopedEdge {
	var out []scopedEdge
	add := func(deps map[string]string, s model.Scope) {
		for _, n := range sortedKeys(deps) {
			if to, ok := l.resolve(p, n); ok {
				out = append(out, scopedEdge{to, s})
			}
		}
	}
	if m := l.projects[p]; m != nil {
		add(m.Dependencies, model.ScopeRuntime)
		add(m.OptionalDependencies, model.ScopeOptional)
	} else {
		add(l.inst[p].Requires, model.ScopeRuntime)
	}
	return out
}

// requires lists the instances that an instance needs in any scope.
func (l *lockV1) requires(p string) []string {
	lists := []map[string]string{l.inst[p].Requires}
	if m := l.projects[p]; m != nil {
		lists = []map[string]string{m.Dependencies, m.OptionalDependencies, m.DevDependencies}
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

// label names an instance in a message.
func (l *lockV1) label(p string) string {
	if p == "" {
		return "the project"
	}
	return l.inst[p].name + "@" + l.inst[p].Version
}

// identity is the name and version of an instance; an alias ("npm:real@1.0.0")
// is the real package.
func (i instance) identity() (name, version string) {
	real, alias := strings.CutPrefix(i.Version, "npm:")
	if !alias {
		return i.name, i.Version
	}
	if at := strings.LastIndex(real, "@"); at > 0 {
		return real[:at], real[at+1:]
	}
	return real, ""
}

// addNodes adds the instances of the selected scopes.
func (l *lockV1) addNodes() {
	hasDeps := false
	for _, m := range l.projects {
		hasDeps = hasDeps || len(m.Dependencies)+len(m.OptionalDependencies)+len(m.DevDependencies) > 0
	}
	skipped := map[string]bool{} // instances outside the selected scopes
	var noVersion []string
	for _, p := range sortedKeys(l.inst) {
		if m := l.projects[p]; m != nil && l.isMember(p, m) {
			continue
		}
		d := l.inst[p]
		name, version := d.identity()
		c := npmComponent(name, version)
		r, ok := l.derived[p]
		checkScope(c, flagScope(d.Dev, d.Optional), r, ok, l.label)
		// the instances inside a skipped development package are skipped too
		// (paths sort before the paths nested in them, so the parent is done)
		if !l.includeDev && !c.Scope.Production() || skipped[d.parent] {
			skipped[p] = true
			continue
		}
		if version == "" {
			noVersion = append(noVersion, p)
			continue
		}
		c.Extraneous = hasDeps && !l.required[p]
		c.Resolved, c.Source = d.Resolved, "package-lock.json"
		if c.Resolved == "" && sourceSpec(d.Version) {
			c.Resolved = d.Version
		}
		if d.Integrity != "" {
			c.Integrity = []string{d.Integrity}
		}
		l.ids[p] = addScoped(l.g, c).PURL
	}
	reportNoVersion(l.g, l.md.file, noVersion)
}

// addEdges adds the dependencies of the instances and of the project. Version
// 1 does not tell optional dependencies apart in "requires"; npm 6 writes them
// for every platform (flagged "optional"), so a required name without an entry
// means that the lockfile is out of sync.
func (l *lockV1) addEdges() {
	for _, p := range sortedKeys(l.ids) {
		deps := l.inst[p].Requires
		for _, n := range sortedKeys(deps) {
			if _, ok := l.resolve(p, n); !ok {
				l.md.add(n, deps[n], l.label(p))
			}
		}
		l.link(p, l.ids[p], deps, "")
	}
	for _, p := range sortedKeys(l.projects) {
		m := l.projects[p]
		l.link(p, l.g.Root, m.Dependencies, model.ScopeRuntime)
		l.link(p, l.g.Root, m.OptionalDependencies, model.ScopeOptional)
		if l.includeDev {
			l.link(p, l.g.Root, m.DevDependencies, model.ScopeDev)
		}
	}
}

// link adds the edges from the node id, the instance at path p, to the
// instances that its dependencies resolve to.
func (l *lockV1) link(p, id string, deps map[string]string, s model.Scope) {
	for _, n := range sortedKeys(deps) {
		to, _ := l.resolve(p, n)
		if to, ok := l.ids[to]; ok {
			l.g.AddEdge(model.Edge{From: id, To: to, Range: deps[n], Scope: s})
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
	switch diff, had := entryFromManifest(pk, "", m); {
	case !had:
		g.Notes = append(g.Notes, "package-lock.json has no entry for the project; the dependencies of package.json were used")
	case len(diff) > 0:
		g.Notes = append(g.Notes, "the root entry of package-lock.json lists other dependencies than package.json, which was used (as by npm): "+strings.Join(diff, " "))
	}
}

// folders returns the package.json files of the folders that the lockfile or
// package.json names: the workspace members and the folders of file:
// dependencies. npm reads them all and does not trust their entries. A folder
// outside the project is an exception: npm ci neither compares it nor installs
// its dependencies, so its entry is used.
func (m *manifest) folders(dir string, pk map[string]lockPkg) []*manifest {
	out, have := []*manifest{}, map[string]bool{"": true, ".": true}
	for _, wm := range m.members {
		if strings.Contains(wm.dir+"/", "node_modules/") { // its entry is the one of an installed package
			m.unread = append(m.unread, wm.file()+": a workspace member in node_modules cannot be compared with the lockfile")
		} else if !have[wm.dir] {
			out, have[wm.dir] = append(out, wm), true
		}
	}
	root := boundary.Root(dir)
	for _, p := range sortedKeys(pk) {
		if have[p] || strings.Contains(p, "node_modules/") || pk[p].Link || outside(dir, p) {
			continue
		}
		if f := m.readFolder(root, dir, filepath.Join(dir, filepath.FromSlash(p))); f != nil {
			f.dir = p
			out = append(out, f)
		}
	}
	return out
}

// outside reports whether a folder is outside the project by its path and by its
// real place: "../app/lib" and a link can lead back into the project, and a link in
// the project that leads out of it is read like any other folder.
func outside(dir, folder string) bool {
	if !strings.HasPrefix(path.Clean(folder)+"/", "../") {
		return false
	}
	project, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	real, err := filepath.EvalSymlinks(filepath.Join(project, filepath.FromSlash(folder)))
	if err != nil { // there is no such folder
		return false
	}
	if project, err = filepath.EvalSymlinks(project); err != nil {
		return false
	}
	rel, err := filepath.Rel(project, real)
	return err != nil || !filepath.IsLocal(rel)
}

// foldersFromManifests does the same as projectFromManifest for the folders of
// the project. npm ci refuses a lockfile without an entry for a member.
func foldersFromManifests(g *model.Graph, pk map[string]lockPkg, folders []*manifest, md *missingDeps) {
	var other []string
	for _, f := range folders {
		diff, had := entryFromManifest(pk, f.dir, f)
		if !had {
			md.add(cmp.Or(f.Name, f.dir), cmp.Or(f.Version, "*"), "the workspaces of package.json")
		} else if len(diff) > 0 {
			other = append(other, f.dir+" ("+strings.Join(diff, " ")+")")
		}
	}
	if len(other) > 0 {
		g.Notes = append(g.Notes, "entries of package-lock.json list other dependencies than the package.json of their folder, which was used (as by npm): "+common.List(other))
	}
}

// entryFromManifest puts the dependency lists of a package.json into the entry p.
// It returns the names that were added or removed, and whether there was an entry.
func entryFromManifest(pk map[string]lockPkg, p string, m *manifest) (diff []string, had bool) {
	old, had := pk[p]
	e := old
	e.Link, e.Resolved = false, "" // a folder is no link, whatever the entry says
	e.Dependencies, e.DevDependencies = m.Dependencies, m.DevDependencies
	e.OptionalDependencies, e.PeerDependencies = m.OptionalDependencies, m.PeerDependencies
	pk[p] = e
	for _, l := range [][2]map[string]string{{old.Dependencies, e.Dependencies}, {old.DevDependencies, e.DevDependencies},
		{old.OptionalDependencies, e.OptionalDependencies}, {old.PeerDependencies, e.PeerDependencies}} {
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
	return diff, had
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
