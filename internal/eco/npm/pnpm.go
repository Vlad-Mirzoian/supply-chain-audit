package npm

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

type pnpmDepRef struct {
	Specifier string `yaml:"specifier"`
	Version   string `yaml:"version"`
}

type pnpmImporter struct {
	Dependencies         map[string]yaml.Node `yaml:"dependencies"`
	DevDependencies      map[string]yaml.Node `yaml:"devDependencies"`
	OptionalDependencies map[string]yaml.Node `yaml:"optionalDependencies"`
}

type pnpmPkg struct {
	Resolution struct {
		Integrity string     `yaml:"integrity"`
		Tarball   string     `yaml:"tarball"`
		Repo      string     `yaml:"repo"`      // type: git
		Commit    string     `yaml:"commit"`    // type: git
		Directory string     `yaml:"directory"` // type: directory
		Type      string     `yaml:"type"`
		URL       string     `yaml:"url"` // type: binary
		Variants  []struct { // type: variations, one binary for each platform
			Resolution struct {
				URL string `yaml:"url"`
			} `yaml:"resolution"`
		} `yaml:"variants"`
	} `yaml:"resolution"`
	Name                 string            `yaml:"name"`
	Version              string            `yaml:"version"`
	Dev                  *bool             `yaml:"dev"`
	Optional             bool              `yaml:"optional"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

// folder reports whether the entry with the key k is a folder of the project,
// which is no package. Another entry with a folder is a package from there.
func (e pnpmPkg) folder(k string) bool {
	r := e.Resolution
	return r.Type == "directory" && r.Directory != "" && r.Tarball+r.Repo+r.Integrity == "" &&
		(strings.HasPrefix(k, "file:") || strings.Contains(k, "@file:"))
}

// source returns the address of a package ("" for the registry). The type decides,
// as in pnpm: an entry of the type git is cloned, even if it has a tarball too.
func (e pnpmPkg) source() string {
	r := e.Resolution
	switch {
	case r.Type == "git", r.Type == "" && r.Repo != "":
		return "git+" + r.Repo + "#" + r.Commit
	case r.Type == "directory", r.Type == "" && r.Directory != "":
		return "file:" + r.Directory
	case r.Type == "":
		return r.Tarball
	}
	// "node@runtime:24.0.0" is Node.js itself, which pnpm takes from nodejs.org
	urls := []string{r.URL}
	for _, v := range r.Variants {
		urls = append(urls, v.Resolution.URL)
	}
	urls = slices.DeleteFunc(urls, func(u string) bool { return u == "" })
	if len(urls) == 0 || r.Type != "binary" && r.Type != "variations" {
		return "a source of the type " + strconv.Quote(r.Type)
	}
	if i := slices.IndexFunc(urls, func(u string) bool { return !strings.HasPrefix(u, "https://nodejs.org/") }); i >= 0 {
		return urls[i]
	}
	return ""
}

type pnpmLock struct {
	LockfileVersion any                     `yaml:"lockfileVersion"`
	Overrides       map[string]string       `yaml:"overrides"`
	Importers       map[string]pnpmImporter `yaml:"importers"`
	pnpmImporter    `yaml:",inline"`
	Packages        map[string]pnpmPkg `yaml:"packages"`
	Snapshots       map[string]pnpmPkg `yaml:"snapshots"`

	own map[string]bool // package keys of the first of two documents: pnpm itself
}

func depVersion(n yaml.Node) string {
	if n.Kind == yaml.ScalarNode {
		return n.Value
	}
	var r pnpmDepRef
	_ = n.Decode(&r)
	return r.Version
}

// overrideTarget returns the package that a pnpm override selector names:
// "a", "@s/a", "a@<2", "parent>a", "parent@1>@s/a@^3" -> the last name.
func overrideTarget(sel string) string {
	// a ">" that separates parent and child is followed by a name, one in a
	// version range (">=1", "> 2") by "=", a digit or a space
	for i := len(sel) - 2; i >= 0; i-- {
		if c := sel[i+1]; sel[i] == '>' && c != '=' && c != ' ' && (c < '0' || c > '9') {
			sel = sel[i+1:]
			break
		}
	}
	if i := strings.Index(sel[min(1, len(sel)):], "@"); i >= 0 {
		sel = sel[:i+min(1, len(sel))]
	}
	return strings.TrimSpace(sel)
}

// depSpecifier returns the specifier that pnpm recorded for a dependency of
// an importer (lockfile 6 and later; older lockfiles keep it elsewhere and
// give "").
func depSpecifier(n yaml.Node) string {
	if n.Kind != yaml.MappingNode {
		return ""
	}
	var r pnpmDepRef
	_ = n.Decode(&r)
	return r.Specifier
}

// stripPeers turns "1.2.3(react@18.2.0)" into "1.2.3".
func stripPeers(v string) string {
	if i := strings.Index(v, "("); i >= 0 {
		return v[:i]
	}
	return v
}

// readPnpmLock reads the lockfile. pnpm 10+ writes two YAML documents: the
// lockfile of pnpm itself and the project lockfile. All documents are merged;
// the last one wins.
func readPnpmLock(file string) (*pnpmLock, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	lf := &pnpmLock{Importers: map[string]pnpmImporter{}, Overrides: map[string]string{}, Packages: map[string]pnpmPkg{}, Snapshots: map[string]pnpmPkg{}}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for n := 0; ; n++ {
		var doc pnpmLock
		if err := dec.Decode(&doc); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("pnpm-lock.yaml: %w", err)
		}
		if n == 1 {
			lf.own = map[string]bool{}
			for _, m := range []map[string]pnpmPkg{lf.Packages, lf.Snapshots} {
				for k := range m {
					lf.own[k] = true
				}
			}
		}
		if doc.LockfileVersion != nil {
			lf.LockfileVersion = doc.LockfileVersion
		}
		maps.Copy(lf.Importers, doc.Importers)
		maps.Copy(lf.Overrides, doc.Overrides)
		maps.Copy(lf.Packages, doc.Packages)
		maps.Copy(lf.Snapshots, doc.Snapshots)
		if len(doc.Dependencies)+len(doc.DevDependencies)+len(doc.OptionalDependencies) > 0 {
			lf.pnpmImporter = doc.pnpmImporter
		}
	}
	if len(lf.Importers) == 0 { // a project without a workspace, before version 9
		lf.Importers["."] = lf.pnpmImporter
	}
	return lf, nil
}

// pnpmKeys builds and reads the package keys of one lockfile version:
// "/a/1.0.0_peer@1.0.0" (5), "/a@1.0.0(peer@1.0.0)" (6) and
// "a@1.0.0(peer@1.0.0)" (9).
type pnpmKeys struct{ major int }

func (lf *pnpmLock) keys() pnpmKeys {
	major := 5
	fmt.Sscanf(strings.Trim(fmt.Sprint(lf.LockfileVersion), "'"), "%d", &major)
	return pnpmKeys{major}
}

// key returns the package key of a dependency reference, "" for a link to a
// folder.
func (v pnpmKeys) key(name, ver string) string {
	switch {
	case strings.HasPrefix(ver, "link:"):
		return ""
	case strings.HasPrefix(ver, "file:") && v.major >= 9:
		return name + "@" + ver
	case v.major < 9 && (strings.HasPrefix(ver, "file:") || strings.Contains(stripPeers(ver), "/")):
		// already a key in version 5 and 6: file:, an alias (/real/1.0.0), git
		// (github.com/x/y/abc) or an address (@host/x.tgz)
		return ver
	case v.major >= 9 && strings.LastIndex(stripPeers(ver), "@") > 0: // alias "real@1.0.0"
		return ver
	case v.major >= 9:
		return name + "@" + ver
	case v.major == 6:
		return "/" + name + "@" + ver
	}
	return "/" + name + "/" + ver
}

// parse returns the name and version of a package key without its peers.
func (v pnpmKeys) parse(k string) (name, ver string) {
	k = stripPeers(strings.TrimPrefix(k, "/"))
	if i := strings.Index(k, "@file:"); i > 0 && v.major >= 9 {
		return k[:i], k[i+1:]
	}
	if strings.HasPrefix(k, "file:") { // the entry has the name and version
		return k, ""
	}
	i := -1
	if v.major >= 6 {
		i = strings.LastIndex(k, "@")
	}
	if i <= 0 {
		i = strings.LastIndex(k, "/")
	}
	if i <= 0 {
		return k, ""
	}
	return k[:i], k[i+1:]
}

// pnpmGraph builds the graph from the importers of the lockfile (the project
// and its workspace members) downwards.
type pnpmGraph struct {
	g    *model.Graph
	lf   *pnpmLock
	keys pnpmKeys
	md   *missingDeps
	ids  map[string]string // package key -> purl
	q    []string          // package keys whose dependencies are not read yet
	// node and folder (file:) whose dependencies it has
	folders map[string]bool
}

func parsePnpmLock(file string, m *manifest, includeDev bool) (*model.Graph, error) {
	lf, err := readPnpmLock(file)
	if err != nil {
		return nil, err
	}
	p := &pnpmGraph{g: model.NewGraph(rootComponent(m)), lf: lf, keys: lf.keys(), md: newMissing("pnpm-lock.yaml"), ids: map[string]string{}, folders: map[string]bool{}}
	p.g.Inputs = []string{filepath.Base(file)}
	p.checkImporter(m, includeDev)
	for _, name := range sortedKeys(lf.Importers) {
		imp := lf.Importers[name]
		if name != "." {
			p.g.Covers = append(p.g.Covers, name)
		}
		p.addDirect(imp.Dependencies, model.ScopeRuntime)
		p.addDirect(imp.OptionalDependencies, model.ScopeOptional)
		if includeDev {
			p.addDirect(imp.DevDependencies, model.ScopeDev)
		}
	}
	p.walk()
	p.nameLeftOver()
	p.md.report(p.g)
	p.g.PropagateScopes()
	p.g.ComputeDepths()
	return p.g, nil
}

// refs returns the references of a dependency in the lists of an importer.
func (i pnpmImporter) refs(name string) []yaml.Node {
	var out []yaml.Node
	for _, l := range []map[string]yaml.Node{i.Dependencies, i.DevDependencies, i.OptionalDependencies} {
		if r, ok := l[name]; ok {
			out = append(out, r)
		}
	}
	return out
}

// checkImporter compares package.json with the importer of the project. pnpm
// writes the specifier of an override ("overrides" of package.json or
// pnpm-workspace.yaml) and records the overrides in the lockfile, which keeps
// it in sync.
func (p *pnpmGraph) checkImporter(m *manifest, includeDev bool) {
	root, ok := p.lf.Importers["."]
	if !ok {
		return
	}
	overridden := map[string]bool{}
	for k := range p.lf.Overrides {
		overridden[overrideTarget(k)] = true
	}
	for _, l := range []map[string]string{m.Dependencies, devIf(m.DevDependencies, includeDev)} {
		for _, n := range sortedKeys(l) {
			refs := root.refs(n)
			if _, optional := m.OptionalDependencies[n]; len(refs) == 0 && !optional {
				p.md.add(n, l[n], "package.json")
			}
			if overridden[n] {
				continue
			}
			for _, r := range refs {
				p.md.checkSpecifier(n, l[n], depSpecifier(r))
			}
		}
	}
}

// addDirect adds the dependencies of an importer.
func (p *pnpmGraph) addDirect(deps map[string]yaml.Node, s model.Scope) {
	for _, name := range sortedKeys(deps) {
		p.follow(p.g.Root, name, depVersion(deps[name]), "package.json", s, s == model.ScopeOptional)
	}
}

// walk adds the dependencies of the packages that were reached.
func (p *pnpmGraph) walk() {
	seen := map[string]bool{}
	for ; len(p.q) > 0; p.q = p.q[1:] {
		k := p.q[0]
		if seen[k] {
			continue
		}
		seen[k] = true
		from, s := p.node(k), p.snapshot(k)
		for i, deps := range []map[string]string{s.Dependencies, s.OptionalDependencies} {
			for _, name := range sortedKeys(deps) {
				p.follow(from, name, deps[name], strings.TrimPrefix(from, "pkg:npm/"), "", i == 1)
			}
		}
	}
}

// follow adds the edge from a node to a dependency of the package by and queues
// it. A dependency without an entry is reported unless it is optional. A folder
// of the project (file:) is no package; what it needs belongs to the node.
func (p *pnpmGraph) follow(from, name, ver, by string, s model.Scope, optional bool) {
	k := p.keys.key(name, ver)
	switch {
	case k == "":
	case !p.known(k):
		if !optional {
			p.md.add(name, ver, by)
		}
	case p.pkg(k).folder(k):
		if p.folders[from+" "+k] {
			return
		}
		p.folders[from+" "+k] = true
		for i, deps := range []map[string]string{p.snapshot(k).Dependencies, p.snapshot(k).OptionalDependencies} {
			for _, n := range sortedKeys(deps) {
				p.follow(from, n, deps[n], name, s, optional || i == 1)
			}
		}
	default:
		p.q = append(p.q, k)
		id := p.node(k)
		if s != "" {
			n := p.g.Nodes[id]
			n.Scope = minScope(n.Scope, s)
		}
		p.g.AddEdge(model.Edge{From: from, To: id, Scope: s})
	}
}

// nameLeftOver reports the packages of the lockfile that no dependency of the
// project leads to, development dependencies included. pnpm does not install
// them, unless ssca did not understand what needs them.
func (p *pnpmGraph) nameLeftOver() {
	reached := map[string]bool{}
	var q []string
	visit := func(name, ver string) {
		if k := p.keys.key(name, ver); k != "" && !reached[k] && p.known(k) {
			reached[k] = true
			q = append(q, k)
		}
	}
	for _, imp := range p.lf.Importers {
		for _, deps := range []map[string]yaml.Node{imp.Dependencies, imp.DevDependencies, imp.OptionalDependencies} {
			for n, ref := range deps {
				visit(n, depVersion(ref))
			}
		}
	}
	for ; len(q) > 0; q = q[1:] {
		reached[stripPeers(q[0])] = true
		s := p.snapshot(q[0])
		for _, deps := range []map[string]string{s.Dependencies, s.OptionalDependencies} {
			for n, ver := range deps {
				visit(n, ver)
			}
		}
	}
	left, own := map[string]bool{}, map[string]bool{}
	for _, m := range []map[string]pnpmPkg{p.lf.Packages, p.lf.Snapshots} {
		for k := range m {
			switch id := stripPeers(strings.TrimPrefix(k, "/")); {
			case reached[k] || reached[stripPeers(k)]:
			case p.lf.own[k]:
				own[id] = true
			default:
				left[id] = true
			}
		}
	}
	if len(left) > 0 {
		p.g.Incomplete = append(p.g.Incomplete, common.LeftOver("pnpm-lock.yaml", sortedKeys(left)))
	}
	if len(own) > 0 {
		p.g.Notes = append(p.g.Notes, fmt.Sprintf("pnpm-lock.yaml: %d packages of pnpm itself (packageManager, configDependencies) are not analysed: %s", len(own), common.List(sortedKeys(own))))
	}
}

func (p *pnpmGraph) known(k string) bool {
	_, snapshot := p.lf.Snapshots[k]
	_, pkg := p.lf.Packages[k]
	_, base := p.lf.Packages[stripPeers(k)]
	return snapshot || pkg || base
}

// pkg returns the entry with the source of a package.
func (p *pnpmGraph) pkg(k string) pnpmPkg {
	if e, ok := p.lf.Packages[k]; ok {
		return e
	}
	return p.lf.Packages[stripPeers(k)]
}

// snapshot returns the entry that lists the dependencies of a package: the
// one in "snapshots" (version 9) or in "packages".
func (p *pnpmGraph) snapshot(k string) pnpmPkg {
	if s, ok := p.lf.Snapshots[k]; ok {
		return s
	}
	return p.lf.Packages[k]
}

// node returns the purl of a package key and adds its component.
func (p *pnpmGraph) node(k string) string {
	if id, ok := p.ids[k]; ok {
		return id
	}
	base := k
	if p.keys.major >= 9 {
		base = stripPeers(k)
	}
	pkg := p.lf.Packages[base]
	name, ver := p.keys.parse(k)
	c := npmComponent(cmp.Or(pkg.Name, name), cmp.Or(pkg.Version, ver))
	c.Source = "pnpm-lock.yaml"
	c.Resolved = pkg.source()
	if pkg.Resolution.Integrity != "" {
		c.Integrity = []string{pkg.Resolution.Integrity}
	}
	if pkg.Dev != nil && *pkg.Dev {
		c.Scope = model.ScopeDev
	}
	p.ids[k] = addNode(p.g, c).PURL
	return p.ids[k]
}
