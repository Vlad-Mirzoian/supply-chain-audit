package npm

import (
	"bufio"
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// yarnSHA1 turns the "#<sha1>" fragment of a yarn v1 "resolved" URL into an
// integrity value; yarn v1 lockfiles before 1.10 record no other hash.
func yarnSHA1(resolved string) string {
	_, frag, ok := strings.Cut(resolved, "#")
	b, err := hex.DecodeString(frag)
	if !ok || err != nil || len(b) != 20 {
		return ""
	}
	return "sha1-" + base64.StdEncoding.EncodeToString(b)
}

// berrySource returns the download source of a yarn berry resolution
// ("qs@npm:6.13.0", "x@https://host/x.tgz", "y@git+ssh://..."): "" for the
// registry, including a registry package with a local patch.
func berrySource(resolution string) string {
	i := strings.Index(resolution[min(1, len(resolution)):], "@") + 1 // skip the "@" of a scope
	if i <= 0 {
		return ""
	}
	src := resolution[i+1:]
	if strings.HasPrefix(src, "patch:") { // patch:qs@npm%3A6.13.0#./.yarn/patches/...
		inner, _, _ := strings.Cut(strings.TrimPrefix(src, "patch:"), "#")
		if u, err := url.PathUnescape(inner); err == nil {
			inner = u
		}
		return berrySource(inner)
	}
	if strings.HasPrefix(src, "npm:") {
		return ""
	}
	return src
}

type yarnEntry struct {
	specs     []string
	version   string
	resolved  string
	integrity string
	deps      map[string]string
	optional  map[string]bool // deps that are optional dependencies
	local     bool            // a folder (portal:) that is no package but has dependencies
}

// name returns the name of the package; an alias ("x@npm:real@^1") is the real
// package.
func (e *yarnEntry) name() string {
	name := yarnName(e.specs[0])
	if real, ok := strings.CutPrefix(e.specs[0], name+"@npm:"); ok {
		if at := strings.LastIndex(real, "@"); at >= 0 {
			name = real[:at]
		}
	}
	return name
}

// address returns the address in the keys of the entry, "" if they name only
// versions of the registry: "a@git+https://...", "a@user/project", "a@file:x",
// "a@https://.../a.tgz". Of several, one that is no file on a web server counts.
func (e *yarnEntry) address() (from string) {
	for _, s := range e.specs {
		r := keyRange(s)
		if !strings.ContainsAny(r, ":/") || strings.HasPrefix(r, "npm:") {
			continue
		}
		if !IsTarball(r) {
			return r
		}
		from = cmp.Or(from, r)
	}
	return from
}

// keyRange returns what follows the name in a key: "^1" in "@a/b@^1".
func keyRange(spec string) string {
	if at := nameEnd(spec); at > 0 {
		return spec[at+1:]
	}
	return ""
}

// source returns the address from which yarn 1 takes the package ("" for the
// registry). The key decides how: yarn clones a git repository from the address
// under "resolved" and does not compare its hash, whatever the address looks like.
// Without "resolved" it takes the address of the key.
func (e *yarnEntry) source() string {
	from := e.address()
	if from == "" || e.resolved != "" && (IsTarball(from) || !OnRegistry(e.resolved) && !IsTarball(e.resolved)) {
		return e.resolved
	}
	return from
}

// folder reports whether an entry of yarn 1 is a folder of the project, which is
// no package: every key names a folder, and it has neither an address nor a hash.
func (e *yarnEntry) folder() bool {
	return e.resolved+e.integrity == "" && len(e.specs) > 0 && !slices.ContainsFunc(e.specs, func(s string) bool {
		r := keyRange(s)
		archive := strings.HasSuffix(r, ".tgz") || strings.HasSuffix(r, ".tar.gz") || strings.HasSuffix(r, ".tar")
		return archive || !strings.HasPrefix(r, "file:") && !strings.HasPrefix(r, "link:") && !strings.HasPrefix(r, "./") && !strings.HasPrefix(r, "../")
	})
}

// yarnName returns the package name of a key: an alias
// ("codemirror5@npm:codemirror@^5.65") is named by its alias, a patched
// package ("x@patch:x@npm%3A1.0.0#./p.patch") by the package. The address after
// the name can have an "@" too ("x@git+ssh://git@github.com/x/x.git").
func yarnName(spec string) string {
	if at := nameEnd(spec); at > 0 {
		return spec[:at]
	}
	return spec
}

// nameEnd returns the place of the "@" after the name in "@a/b@^1", -1 if there is
// none.
func nameEnd(spec string) int {
	if at := strings.Index(spec[min(1, len(spec)):], "@"); at >= 0 {
		return at + 1
	}
	return -1
}

// yarnLock is a yarn.lock with the parts of the project that decide which
// entry a dependency takes.
type yarnLock struct {
	g        *model.Graph
	m        *manifest
	md       *missingDeps
	members  map[string]bool              // names of the workspace members
	soft     map[string]bool              // specs of workspaces and links (no package to analyse)
	catalogs map[string]map[string]string // yarn 4 catalogs
	bySpec   map[string]*yarnEntry
	byName   map[string][]*yarnEntry
	ids      map[*yarnEntry]string
	q        []*yarnEntry        // entries whose dependencies are not read yet
	done     map[*yarnEntry]bool // those that were read
	folders  map[string]bool     // node and folder (portal:) whose dependencies it has
	berry    bool                // yarn 2 or later
}

// parseYarnLock reads yarn v1 lockfiles and yarn berry (v2+) YAML lockfiles.
func parseYarnLock(file string, m *manifest, includeDev bool) (*model.Graph, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	l := &yarnLock{g: model.NewGraph(rootComponent(m)), m: m, md: newMissing("yarn.lock"), members: map[string]bool{}, soft: map[string]bool{},
		catalogs: yarnCatalogs(filepath.Dir(file)), bySpec: map[string]*yarnEntry{}, byName: map[string][]*yarnEntry{}, ids: map[*yarnEntry]string{},
		done: map[*yarnEntry]bool{}, folders: map[string]bool{}}
	var entries []*yarnEntry
	l.berry = strings.Contains(string(b), "__metadata:")
	if l.berry {
		entries, err = parseYarnBerry(b, l.soft)
	} else {
		entries, err = parseYarnV1(string(b))
	}
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		e.local = e.local || !l.berry && e.folder()
	}
	l.g.Inputs = []string{filepath.Base(file)}
	l.index(entries)
	for _, wm := range m.members {
		l.members[wm.Name] = true
		if wm.dir != "" && wm.dir != "." {
			l.g.Covers = append(l.g.Covers, wm.dir)
		}
	}
	for _, wm := range append([]*manifest{m}, m.members...) {
		l.addDirect(wm.Name, wm.Dependencies, model.ScopeRuntime)
		l.addDirect(wm.Name, wm.OptionalDependencies, model.ScopeOptional)
		if includeDev {
			l.addDirect(wm.Name, wm.DevDependencies, model.ScopeDev)
		}
	}
	l.walk()
	l.addLeftOver(l.leftOver(entries), l.berry)
	l.md.report(l.g)
	l.g.Incomplete = append(l.g.Incomplete, m.unread...)
	// yarn.lock records no scopes: a package is runtime if a runtime
	// dependency of the project needs it, otherwise optional or dev
	l.g.PropagateScopes()
	l.g.ComputeDepths()
	pruneUnreachable(l.g)
	return l.g, nil
}

func (l *yarnLock) index(entries []*yarnEntry) {
	for _, e := range entries {
		for _, s := range e.specs {
			l.bySpec[s] = e
		}
		n := yarnName(e.specs[0])
		l.byName[n] = append(l.byName[n], e)
	}
	// the key of a patched package names the workspace that declared the
	// patch ("x@patch:x@npm%3A1.0.0#./p.patch::locator=root%40workspace%3A."),
	// while the resolutions field and package.json write the descriptor
	// without it
	for _, e := range entries {
		for _, s := range e.specs {
			if i := strings.Index(s, "::locator="); i > 0 && l.bySpec[s[:i]] == nil {
				l.bySpec[s[:i]] = e
			}
		}
	}
}

// addDirect adds the dependencies of the project or of a workspace member.
func (l *yarnLock) addDirect(parent string, deps map[string]string, s model.Scope) {
	for _, name := range sortedKeys(deps) {
		l.follow(l.g.Root, "package.json", yarnParent{name: parent}, name, deps[name], s, s == model.ScopeOptional)
	}
}

// walk adds the dependencies of the entries that were reached.
func (l *yarnLock) walk() {
	for ; len(l.q) > 0; l.q = l.q[1:] {
		e := l.q[0]
		if l.done[e] {
			continue
		}
		l.done[e] = true
		from := l.node(e)
		c := l.g.Nodes[from]
		parent := yarnParent{c.FullName(), e.version}
		for _, name := range sortedKeys(e.deps) {
			l.follow(from, strings.TrimPrefix(from, "pkg:npm/"), parent, name, e.deps[name], "", e.optional[name])
		}
	}
}

// follow adds the edge from a node to the entry that a dependency takes and
// queues the entry. A dependency without one is reported with the name by of
// the package that declares it, unless it is optional or local.
func (l *yarnLock) follow(from, by string, parent yarnParent, name, rng string, s model.Scope, optional bool) {
	if e := l.find(parent, name, rng); e != nil && e.local {
		if k := from + " " + e.specs[0]; !l.folders[k] {
			l.folders[k] = true
			for _, n := range sortedKeys(e.deps) {
				l.follow(from, name, yarnParent{name, e.version}, n, e.deps[n], s, optional || e.optional[n])
			}
		}
	} else if e != nil {
		l.g.AddEdge(model.Edge{From: from, To: l.node(e), Range: rng, Scope: s})
		l.q = append(l.q, e)
	} else if !optional && !l.local(name, rng) {
		l.md.add(name, rng, by)
	}
}

// node returns the purl of an entry and adds its component; an alias
// ("x@npm:real@^1") is the real package.
func (l *yarnLock) node(e *yarnEntry) string {
	if id, ok := l.ids[e]; ok {
		return id
	}
	c := npmComponent(e.name(), e.version)
	c.Resolved, c.Source = e.resolved, "yarn.lock"
	if !l.berry {
		c.Resolved = e.source()
	}
	if h := cmp.Or(e.integrity, yarnSHA1(e.resolved)); h != "" {
		c.Integrity = []string{h}
	}
	l.ids[e] = addNode(l.g, c).PURL
	return l.ids[e]
}

// leftOver returns the entries that no dependency of the project or of a member
// leads to, development dependencies included. An entry with a package that
// another one has is not among them (yarn 4 keeps the original of a patch).
func (l *yarnLock) leftOver(entries []*yarnEntry) []*yarnEntry {
	reached, packages := map[*yarnEntry]bool{}, map[string]bool{}
	var q []*yarnEntry
	visit := func(parent yarnParent, deps map[string]string) {
		for name, rng := range deps {
			if e := l.find(parent, name, rng); e != nil && !reached[e] {
				reached[e] = true
				q = append(q, e)
			}
		}
	}
	for _, m := range append([]*manifest{l.m}, l.m.members...) {
		for _, deps := range []map[string]string{m.Dependencies, m.OptionalDependencies, m.DevDependencies} {
			visit(yarnParent{name: m.Name}, deps)
		}
	}
	for ; len(q) > 0; q = q[1:] {
		packages[q[0].name()+"@"+q[0].version] = true
		visit(yarnParent{q[0].name(), q[0].version}, q[0].deps)
	}
	return slices.DeleteFunc(slices.Clone(entries), func(e *yarnEntry) bool {
		return reached[e] || packages[e.name()+"@"+e.version]
	})
}

// addLeftOver analyses the entries of leftOver if yarn installs them: yarn 4
// adds dependencies to some packages itself and installs the whole lockfile.
// yarn 1 leaves such entries out, unless ssca did not understand what needs them.
func (l *yarnLock) addLeftOver(left []*yarnEntry, berry bool) {
	if len(left) == 0 {
		return
	}
	names, needed := make([]string, len(left)), map[*yarnEntry]bool{}
	for i, e := range left {
		names[i] = e.name() + "@" + e.version
		for n, rng := range e.deps {
			if to := l.find(yarnParent{e.name(), e.version}, n, rng); to != e {
				needed[to] = true
			}
		}
	}
	if !berry {
		l.g.Incomplete = append(l.g.Incomplete, common.LeftOver("yarn.lock", names))
		return
	}
	l.g.Notes = append(l.g.Notes, fmt.Sprintf("yarn.lock: no dependency leads to %d of the entries; yarn installs them, so they are analysed as dependencies of the project: %s", len(left), common.List(names)))
	for _, all := range []bool{false, true} { // first those that no other one needs
		for _, e := range left {
			if !l.done[e] && !e.local && (all || !needed[e]) {
				l.g.AddEdge(model.Edge{From: l.g.Root, To: l.node(e), Scope: model.ScopeRuntime})
				l.q = append(l.q, e)
				l.walk()
			}
		}
	}
}

// yarnParent is the package that declares a dependency.
type yarnParent struct{ name, version string }

// find returns the entry that a dependency of a parent takes: the one that the
// "resolutions" field of package.json sets for this parent, the one of its
// range, of its catalog or of the other resolutions.
func (l *yarnLock) find(parent yarnParent, name, rng string) *yarnEntry {
	if r, ok := l.m.replacementBelow(parent, name); ok {
		if e := l.lookup(name, r); e != nil {
			return e
		}
	}
	if e := l.lookup(name, rng); e != nil {
		return e
	}
	// yarn 4 catalogs: "catalog:" and "catalog:<name>" take the range from
	// .yarnrc.yml; without it, the only entry of that name is used
	if c, ok := strings.CutPrefix(rng, "catalog:"); ok {
		if r, ok := l.catalogs[c][name]; ok {
			return l.lookup(name, r)
		}
		if es := l.byName[name]; len(es) == 1 {
			return es[0]
		}
		return nil
	}
	for _, r := range l.m.replacements(name, rng) {
		if e := l.lookup(name, r); e != nil {
			return e
		}
	}
	return nil
}

func (l *yarnLock) lookup(name, rng string) *yarnEntry {
	// the keys are trimmed, a range may keep a trailing space ("npm:^3.1.0 ")
	rng = strings.TrimSpace(rng)
	if e, ok := l.bySpec[name+"@"+rng]; ok {
		return e
	}
	return l.bySpec[name+"@npm:"+rng]
}

// local reports whether a dependency is a workspace member or a link, which
// has no package entry. The resolutions field may replace a dependency by a
// local package too ("parent/x": "link:./empty").
func (l *yarnLock) local(name, rng string) bool {
	return localSpec(rng) || l.members[name] || l.soft[name+"@"+rng] ||
		slices.ContainsFunc(l.m.replacements(name, rng), localSpec)
}

func localSpec(rng string) bool {
	return strings.HasPrefix(rng, "workspace:") || strings.HasPrefix(rng, "link:") || strings.HasPrefix(rng, "portal:")
}

// replacements returns the ranges that the "resolutions" field of
// package.json puts in the place of the range of a dependency; the lockfile
// records the replacement. A key for the package itself ("x", "x@^1",
// "**/x") decides alone, otherwise every key for it below a parent
// ("parent/x") may apply.
func (m *manifest) replacements(name, rng string) []string {
	for _, k := range resolutionKeys(name, rng) {
		if r, ok := m.Resolutions[k]; ok {
			return []string{r}
		}
	}
	var out []string
	for _, k := range sortedKeys(m.Resolutions) {
		if strings.HasSuffix(k, "/"+name) {
			out = append(out, m.Resolutions[k])
		}
	}
	return out
}

// replacementBelow returns the range that a key of the "resolutions" field
// for one parent ("parent/x", "**/parent/x", "parent@1.0.0/x") puts in the
// place of the range of the dependency x of this parent. The lockfile can also
// have an entry of the original range, for the other packages that need x. A
// key with a longer path does not name the parent alone and is left to
// replacements.
func (m *manifest) replacementBelow(parent yarnParent, name string) (string, bool) {
	for _, k := range sortedKeys(m.Resolutions) {
		p, ok := strings.CutSuffix(strings.TrimPrefix(k, "**/"), "/"+name)
		if !ok || parent.name == "" {
			continue
		}
		if at := strings.LastIndex(p, "@"); at > 0 {
			if strings.TrimPrefix(p[at+1:], "npm:") != parent.version {
				continue
			}
			p = p[:at]
		}
		if p == parent.name {
			return m.Resolutions[k], true
		}
	}
	return "", false
}

// resolutionKeys lists the keys of the "resolutions" field that apply to a
// dependency, most specific first; yarn 4 also writes the protocol
// ("x@npm:^1.0.0").
func resolutionKeys(name, rng string) []string {
	bare := strings.TrimPrefix(strings.TrimSpace(rng), "npm:")
	return []string{name + "@" + bare, name + "@npm:" + bare, name + "@" + rng, name, "**/" + name}
}

// yarnCatalogs reads the dependency catalogs of yarn 4 from .yarnrc.yml:
// "catalog" is the default one (key ""), "catalogs" the named ones.
func yarnCatalogs(dir string) map[string]map[string]string {
	out := map[string]map[string]string{}
	b, err := os.ReadFile(filepath.Join(dir, ".yarnrc.yml"))
	if err != nil {
		return out
	}
	var rc struct {
		Catalog  map[string]string            `yaml:"catalog"`
		Catalogs map[string]map[string]string `yaml:"catalogs"`
	}
	if yaml.Unmarshal(b, &rc) != nil {
		return out
	}
	for k, v := range rc.Catalogs {
		out[k] = v
	}
	if rc.Catalog != nil {
		out[""] = rc.Catalog
	}
	return out
}

// parseYarnV1 reads the lockfile format of yarn 1, which looks like YAML and is
// not: an entry is a line with the specs it resolves (a@^1, "b@~2":), its
// properties are indented by two spaces ("version" "1.0.0") and the members of
// a block such as dependencies: by four. Any text can be quoted. A line that
// yarn would refuse is an error, and a property that yarn does not know is left
// out.
func parseYarnV1(src string) ([]*yarnEntry, error) {
	p := &yarnV1{}
	sc := bufio.NewScanner(strings.NewReader(src))
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if t := strings.TrimSpace(line); t == "" || t[0] == '#' {
			continue
		}
		if err := p.line(line); err != nil {
			return nil, fmt.Errorf("yarn.lock: line %d: %w: %.60q", n, err, model.HideUser(strings.TrimSpace(line))) // before it is cut
		}
	}
	if err := p.end(); err != nil {
		return nil, err
	}
	return p.entries, sc.Err()
}

type yarnV1 struct {
	entries []*yarnEntry
	cur     *yarnEntry
	block   string // the property that has the members, "" outside a block
}

func (p *yarnV1) line(line string) error {
	t := strings.TrimLeft(line, " ")
	indent := len(line) - len(t)
	if t = strings.TrimSpace(t); indent == 0 {
		specs, err := yarnSpecs(t)
		if err != nil {
			return err
		}
		if err := p.end(); err != nil {
			return err
		}
		p.cur, p.block = &yarnEntry{specs: specs, deps: map[string]string{}, optional: map[string]bool{}}, ""
		p.entries = append(p.entries, p.cur)
		return nil
	}
	name, value, block, err := yarnProperty(t)
	switch {
	case err != nil:
		return err
	case p.cur == nil:
		return errNoYarnEntry
	case indent == 2 && block:
		p.block = name
	case indent == 2:
		p.property(name, value)
	case indent == 4 && !block && p.block != "":
		if p.block == "dependencies" || p.block == "optionalDependencies" {
			p.cur.deps[name] = value
			p.cur.optional[name] = p.block == "optionalDependencies"
		}
	default:
		return errNoYarnEntry
	}
	return nil
}

func (p *yarnV1) property(name, value string) {
	p.block = ""
	switch name {
	case "version":
		p.cur.version = value
	case "resolved":
		p.cur.resolved = value
	case "integrity":
		p.cur.integrity = value
	}
}

// end checks the entry that the next one or the end of the file closes.
func (p *yarnV1) end() error {
	if p.cur != nil && p.cur.version == "" {
		return fmt.Errorf("yarn.lock: entry %s has no version", strings.Join(p.cur.specs, ", "))
	}
	return nil
}

var errNoYarnEntry = errors.New("not a yarn lockfile entry")

// yarnSpecs reads the line that starts an entry: a@^1, "b@~2":
func yarnSpecs(t string) ([]string, error) {
	var specs []string
	for {
		w, rest, err := yarnWord(t)
		if err != nil {
			return nil, err
		}
		specs = append(specs, w)
		if rest == ":" {
			return specs, nil
		}
		next, ok := strings.CutPrefix(rest, ",")
		if !ok {
			return nil, errNoYarnEntry
		}
		t = strings.TrimSpace(next)
	}
}

// yarnProperty reads an indented line: name "value", with or without a colon,
// or the name of a block and a colon.
func yarnProperty(t string) (name, value string, block bool, err error) {
	name, rest, err := yarnWord(t)
	if err != nil || rest == ":" {
		return name, "", true, err
	}
	value, rest, err = yarnWord(strings.TrimSpace(strings.TrimPrefix(rest, ":")))
	if err == nil && rest != "" {
		err = errNoYarnEntry
	}
	return name, value, false, err
}

// yarnWord cuts the first word from a line; a quoted one is a JSON string.
func yarnWord(t string) (w, rest string, err error) {
	end := strings.IndexAny(t+" ", " ,")
	if strings.HasPrefix(t, `"`) {
		for end = 1; end < len(t) && t[end] != '"'; end++ {
			if t[end] == '\\' {
				end++
			}
		}
		if end++; end > len(t) || json.Unmarshal([]byte(t[:end]), &w) != nil {
			return "", "", errNoYarnEntry
		}
	} else {
		w = strings.TrimSuffix(t[:end], ":")
		end = len(w)
		if w == "" || strings.ContainsAny(w, "{}[]\"\t") {
			return "", "", errNoYarnEntry
		}
	}
	return w, strings.TrimSpace(t[end:]), nil
}

func parseYarnBerry(b []byte, soft map[string]bool) ([]*yarnEntry, error) {
	var raw map[string]struct {
		Version          string            `yaml:"version"`
		Resolution       string            `yaml:"resolution"`
		Dependencies     map[string]string `yaml:"dependencies"`
		DependenciesMeta map[string]struct {
			Optional bool `yaml:"optional"`
		} `yaml:"dependenciesMeta"`
		LinkType string `yaml:"linkType"`
	}
	if err := yaml.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("yarn.lock: %w", err)
	}
	var out []*yarnEntry
	for _, k := range sortedKeys(raw) {
		v := raw[k]
		if k == "__metadata" {
			continue
		}
		// only a folder of the project is no package, whatever linkType says
		source := berrySource(v.Resolution)
		folder := v.LinkType == "soft" && localSpec(source)
		portal := folder && strings.HasPrefix(source, "portal:")
		if folder && !portal {
			for _, s := range strings.Split(k, ",") {
				soft[strings.TrimSpace(s)] = true
			}
			continue
		}
		e := &yarnEntry{version: v.Version, resolved: source, deps: map[string]string{}, optional: map[string]bool{}, local: portal}
		for _, s := range strings.Split(k, ",") {
			e.specs = append(e.specs, strings.TrimSpace(s))
		}
		for n, r := range v.Dependencies {
			e.deps[n] = r
			e.optional[n] = v.DependenciesMeta[n].Optional
		}
		out = append(out, e)
	}
	return out, nil
}
