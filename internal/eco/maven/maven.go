package maven

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	mvnversion "github.com/masahiro331/go-mvn-version"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/resolve"
)

// Plugin implements common.Plugin for Maven.
type Plugin struct{}

func (Plugin) Name() string { return model.Maven }

func (Plugin) Detect(dir string) []string {
	if common.Exists(dir, "pom.xml") {
		return []string{"pom.xml"}
	}
	return nil
}

// Compare orders versions with Maven's ComparableVersion rules.
func Compare(a, b string) int {
	va, ea := mvnversion.NewVersion(a)
	vb, eb := mvnversion.NewVersion(b)
	if ea != nil || eb != nil {
		return strings.Compare(a, b)
	}
	return va.Compare(vb)
}

// Satisfies checks v against a Maven version or range specification such as
// "[1.0,2.0)", "(,1.5]" or "[1.2]". A plain version is a soft requirement and
// is satisfied only by itself.
func Satisfies(v, spec string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return true
	}
	if !strings.ContainsAny(spec, "[(") {
		return Compare(v, spec) == 0
	}
	for _, r := range splitRanges(spec) {
		if inRange(v, r) {
			return true
		}
	}
	return false
}

func splitRanges(spec string) []string {
	var out []string
	depth, start := 0, 0
	for i, ch := range spec {
		switch ch {
		case '[', '(':
			if depth == 0 {
				start = i
			}
			depth++
		case ']', ')':
			depth--
			if depth == 0 {
				out = append(out, spec[start:i+1])
			}
		}
	}
	return out
}

func inRange(v, r string) bool {
	if len(r) < 2 {
		return false
	}
	lo, hi := r[0], r[len(r)-1]
	body := r[1 : len(r)-1]
	if !strings.Contains(body, ",") {
		return Compare(v, strings.TrimSpace(body)) == 0
	}
	a, b, _ := strings.Cut(body, ",")
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a != "" {
		c := Compare(v, a)
		if c < 0 || c == 0 && lo == '(' {
			return false
		}
	}
	if b != "" {
		c := Compare(v, b)
		if c > 0 || c == 0 && hi == ')' {
			return false
		}
	}
	return true
}

func split(name string) (string, string) {
	g, a, _ := strings.Cut(name, ":")
	return g, a
}

// Load resolves the Maven project in dir. A multi-module project is resolved
// module by module, as Maven does, and the graphs are merged.
func (Plugin) Load(ctx context.Context, dir string, opt common.Options) (*model.Graph, error) {
	if opt.Net == nil {
		return nil, fmt.Errorf("Maven resolution needs network access (no lockfile format exists)")
	}
	rootPOM, err := ReadLocal(filepath.Join(dir, "pom.xml"))
	if err != nil {
		return nil, err
	}
	p := &loader{dir: dir, repo: NewRepo(opt.Net), reactor: map[string]bool{}, read: map[string]bool{}}
	p.repo.root = boundary.Root(dir)
	var skipped []string
	p.repo.options, skipped = readOptions(p.repo.root, dir)
	p.unread = append(p.unread, skipped...)
	p.collect(rootPOM, filepath.Join(dir, "pom.xml"))
	if err := p.buildModels(ctx); err != nil {
		return nil, err
	}
	p.startGraph()
	for _, m := range p.modules {
		if err := p.resolveModule(ctx, m, opt); err != nil {
			return nil, err
		}
	}
	p.explainProfiles()
	p.dropSnapshotRepositories()
	setSources(p.merged, p.repo)
	p.merged.ComputeDepths()
	return p.merged, nil
}

// loader builds the graph of a Maven project.
type loader struct {
	dir     string
	repo    *Repo
	modules []*module       // the reactor, the POM of the project first
	read    map[string]bool // files of these POMs
	unread  []string        // modules whose POM could not be read
	reactor map[string]bool
	merged  *model.Graph
}

type module struct {
	pom *POM
	eff *Effective
}

// collect adds a module and the modules below it; one that cannot be read
// leaves its dependencies out of the graph, so the analysis is incomplete.
// Every file is read once, also if modules name each other.
func (p *loader) collect(pom *POM, file string) {
	if real, err := filepath.EvalSymlinks(file); err == nil {
		file = real
	}
	if p.read[file] {
		return
	}
	p.read[file] = true
	p.modules = append(p.modules, &module{pom: pom})
	names := append([]string{}, pom.Modules...)
	active, _ := p.repo.environment(pom, false).choose(pom)
	for _, pr := range active {
		names = append(names, pr.Modules...)
	}
	for _, name := range names {
		path := filepath.Join(pom.dir, name)
		if !strings.HasSuffix(path, ".xml") {
			path = filepath.Join(path, "pom.xml")
		}
		sub, err := ReadLocal(path)
		if err != nil {
			// the report names the file relative to the project
			why := err.Error()
			if rel, e := filepath.Rel(p.dir, path); e == nil {
				why = strings.ReplaceAll(why, path, rel)
			}
			p.unread = append(p.unread, fmt.Sprintf("module %s: its POM could not be read, so its dependencies are not analysed: %s", name, why))
			continue
		}
		p.collect(sub, path)
	}
}

// buildModels builds the effective POMs of the modules. All modules are known
// before the first one is built: a parent POM may import a BOM that is itself
// a module (Maven takes it from the project as well).
func (p *loader) buildModels(ctx context.Context) error {
	for _, m := range p.modules {
		if err := p.repo.addLocal(ctx, m.pom); err != nil {
			return err
		}
	}
	for _, m := range p.modules {
		e, err := p.repo.EffectiveLocal(ctx, m.pom)
		if err != nil {
			return err
		}
		m.eff = e
		p.reactor[e.GroupID+":"+e.ArtifactID] = true
	}
	// the declared repositories are searched after Maven Central (Maven
	// itself searches them first: M3 reports them); plain HTTP is not used
	for _, u := range p.modules[0].eff.Repos {
		if u != "" && !strings.Contains(u, "${") && strings.HasPrefix(strings.ToLower(u), "https://") {
			p.repo.URLs = append(p.repo.URLs, strings.TrimSuffix(u, "/"))
		}
	}
	return nil
}

// startGraph makes the graph of the project, still without dependencies.
func (p *loader) startGraph() {
	top := p.modules[0].eff
	root := model.NewComponent(model.Maven, top.GroupID, top.ArtifactID, top.Version)
	root.Source = "pom.xml"
	p.merged = model.NewGraph(root)
	p.merged.Inputs = []string{"pom.xml"}
	p.merged.Incomplete = append(p.merged.Incomplete, p.unread...)
	seen := map[model.Repository]bool{}
	for _, m := range p.modules {
		for _, d := range m.eff.RepoDecls {
			if d.URL != "" && !seen[d] {
				seen[d] = true
				p.merged.Repositories = append(p.merged.Repositories, d)
			}
		}
	}
	for _, m := range p.modules[1:] {
		if rel, err := filepath.Rel(p.dir, m.pom.dir); err == nil {
			p.merged.Covers = append(p.merged.Covers, filepath.ToSlash(rel))
		}
	}
}

// explainProfiles says which profiles the graph depends on: those that ssca cannot
// decide about make the analysis incomplete, those that it chose for the assumed
// build or that need an option are notes.
func (p *loader) explainProfiles() {
	seen := map[string]bool{}
	list := func(kind func(*Effective) []choice, text func(choice) string) (out []string) {
		for _, m := range p.modules {
			for _, c := range kind(m.eff) {
				if t := text(c); !seen[t] {
					seen[t] = true
					out = append(out, t)
				}
			}
		}
		return out
	}
	p.merged.Incomplete = append(p.merged.Incomplete, list(func(e *Effective) []choice { return e.open }, choice.undecidedText)...)
	if chosen := list(func(e *Effective) []choice { return e.assumed }, func(c choice) string {
		if c.active {
			return c.String() + " is used"
		}
		return c.String() + " is not used"
	}); len(chosen) > 0 {
		p.merged.Notes = append(p.merged.Notes, "profiles decided for "+assumedBuild+": "+common.List(chosen))
	}
	if off := list(func(e *Effective) []choice { return e.inactive }, choice.String); len(off) > 0 {
		p.merged.Notes = append(p.merged.Notes, "profiles that change the dependencies but are not used by a build without options, so they are not analysed: "+common.List(off))
	}
}

// dropSnapshotRepositories removes the repositories that serve only SNAPSHOT
// versions if the project is known to use none: Maven does not ask them for
// anything else.
func (p *loader) dropSnapshotRepositories() {
	if len(p.merged.Incomplete) > 0 || slices.ContainsFunc(p.modules, func(m *module) bool { return m.eff.snapshots || len(m.eff.Problems) > 0 }) {
		return
	}
	for id, c := range p.merged.Nodes {
		if id != p.merged.Root && (isSnapshot(c.Version) || Floating(c.Declared)) {
			return
		}
	}
	p.merged.Repositories = slices.DeleteFunc(p.merged.Repositories, func(r model.Repository) bool { return r.SnapshotsOnly })
}

func isSnapshot(version string) bool { return strings.HasSuffix(strings.ToUpper(version), "-SNAPSHOT") }

// resolveModule adds the dependencies of a module to the graph.
func (p *loader) resolveModule(ctx context.Context, m *module, opt common.Options) error {
	e := m.eff
	if e.Packaging == "pom" && len(e.Deps) == 0 {
		return nil
	}
	src := &source{repo: p.repo, managed: map[string]pomDep{}, reactor: p.reactor}
	for _, d := range e.Managed {
		k := d.GroupID + ":" + d.ArtifactID + d.variant()
		if _, ok := src.managed[k]; !ok {
			src.managed[k] = d
		}
	}
	root := p.merged.Nodes[p.merged.Root]
	g, err := resolve.Resolve(ctx, src, root, p.directDeps(m, opt.IncludeDev), 1)
	if err != nil {
		return err
	}
	if n := src.undefinedNote(); n != "" {
		g.Notes = append(g.Notes, fmt.Sprintf("module %s: %s", m.pom.ArtifactID, n))
	}
	if n := src.unsetNote(g); n != "" && !slices.Contains(p.merged.Notes, n) {
		p.merged.Notes = append(p.merged.Notes, n)
	}
	for _, x := range src.incomplete(g) {
		if !slices.Contains(p.merged.Incomplete, x) { // the same dependency in several modules
			p.merged.Incomplete = append(p.merged.Incomplete, x)
		}
	}
	for _, x := range e.Problems {
		p.incomplete(m, x)
	}
	collapseReactor(g, p.reactor)
	mergeGraph(p.merged, g)
	return nil
}

func (p *loader) incomplete(m *module, why string) {
	p.merged.Incomplete = append(p.merged.Incomplete, "module "+m.pom.ArtifactID+": "+why)
}

// directDeps returns the dependencies that a module declares. A sibling
// module is resolved like any dependency, from its local POM, because the
// versions it brings in take part in the nearest-wins mediation of this
// module, as in Maven's reactor; collapseReactor then removes it from the
// graph.
func (p *loader) directDeps(m *module, includeDev bool) []resolve.Dep {
	var deps []resolve.Dep
	for _, d := range m.eff.Deps {
		s, ok := scopeOf(d.Scope)
		if !ok || (s == model.ScopeTest && !includeDev) {
			continue
		}
		if why := d.unusable(); why != "" {
			// When a parent POM or BOM could not be read, what is missing is
			// probably defined there, and that problem (reported by
			// resolveModule) is the reason.
			if len(m.eff.Problems) == 0 {
				p.incomplete(m, why)
			}
			continue
		}
		deps = append(deps, depOf(d, s))
	}
	return deps
}

// unusable says why Maven would reject the POM that declares the dependency
// ("" if it would not).
func (d pomDep) unusable() string {
	if d.GroupID == "" || d.ArtifactID == "" || strings.TrimSpace(d.Version) == "" {
		// resolving it would pick an arbitrary version
		return fmt.Sprintf("dependency %s:%s has no groupId, artifactId or version", d.GroupID, d.ArtifactID)
	}
	if strings.Contains(d.GroupID+d.ArtifactID+d.Version, "${") {
		// a property that no POM defines: Maven stops ("must be a valid
		// version"), so nothing can be said about what it would build
		return fmt.Sprintf("dependency %s:%s:%s uses an undefined property", d.GroupID, d.ArtifactID, d.Version)
	}
	return ""
}

// setSources records where Maven looks for each component: in the
// repositories that the POMs of the project declare and then, for a POM that
// none of them is known to have, in the one it was read from.
func setSources(g *model.Graph, repo *Repo) {
	for id, c := range g.Nodes {
		var declared []string
		for _, r := range g.Repositories {
			if !r.Plugin && (!r.SnapshotsOnly || isSnapshot(c.Version)) {
				declared = append(declared, r.URL)
			}
		}
		if from := repo.Origin(c.Namespace, c.Name, c.Version); from != "" && id != g.Root {
			c.Sources = append(declared, from)
		}
	}
}

// collapseReactor removes the reactor modules that a module reached through
// its sibling dependencies: they belong to the project and are not
// third-party components. Their dependencies become dependencies of the
// project, in the weaker of the module's scope and the edge's scope, as when
// the sibling is analysed on its own.
func collapseReactor(g *model.Graph, reactor map[string]bool) {
	isModule := func(id string) bool {
		c := g.Nodes[id]
		return id != g.Root && c != nil && reactor[c.Namespace+":"+c.Name]
	}
	var mods []string
	for id := range g.Nodes {
		if isModule(id) {
			mods = append(mods, id)
		}
	}
	sort.Strings(mods)
	for _, id := range mods {
		for _, e := range g.Out[id] {
			if isModule(e.To) {
				continue
			}
			e.From = g.Root
			if model.ScopeRank(g.Nodes[id].Scope) > model.ScopeRank(e.Scope) {
				e.Scope = g.Nodes[id].Scope
			}
			g.AddEdge(e)
		}
	}
	for _, id := range mods {
		delete(g.Out, id)
		delete(g.Nodes, id)
	}
	for from, es := range g.Out {
		kept := es[:0]
		for _, e := range es {
			if g.Nodes[e.To] != nil {
				kept = append(kept, e)
			}
		}
		g.Out[from] = kept
	}
}

func mergeGraph(dst, src *model.Graph) {
	for id, c := range src.Nodes {
		if id == src.Root {
			continue
		}
		if old, ok := dst.Nodes[id]; ok {
			if rank(c.Scope) < rank(old.Scope) {
				old.Scope = c.Scope
			}
			if Floating(c.Declared) {
				old.Declared = c.Declared // one module fixes the version, another does not
			}
			for _, ev := range c.Evicted {
				if !contains(old.Evicted, ev) {
					old.Evicted = append(old.Evicted, ev)
				}
			}
			continue
		}
		dst.Nodes[id] = c
	}
	for _, es := range src.Out {
		for _, e := range es {
			if e.From == src.Root {
				e.From = dst.Root
			}
			dst.AddEdge(e)
		}
	}
	dst.Conflicts = append(dst.Conflicts, src.Conflicts...)
	dst.Incomplete = append(dst.Incomplete, src.Incomplete...)
	dst.Notes = append(dst.Notes, src.Notes...)
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if x == y {
			return true
		}
	}
	return false
}

func rank(s model.Scope) int {
	switch s {
	case model.ScopeRuntime:
		return 0
	case model.ScopeProvided:
		return 1
	}
	return 2
}

func scopeOf(s string) (model.Scope, bool) {
	switch s {
	case "", "compile", "runtime":
		return model.ScopeRuntime, true
	case "provided":
		return model.ScopeProvided, true
	case "test":
		return model.ScopeTest, true
	}
	return "", false // system, import
}

// transitiveScope returns the scope of a dependency that a package passes on
// to the project that uses it; test, provided and optional dependencies are
// not passed on.
func transitiveScope(d pomDep) (model.Scope, bool) {
	s, ok := scopeOf(d.Scope)
	if !ok || s == model.ScopeTest || s == model.ScopeProvided || strings.TrimSpace(d.Optional) == "true" {
		return "", false
	}
	return s, true
}

func depOf(d pomDep, s model.Scope) resolve.Dep {
	var ex []string
	for _, x := range d.Exclusions {
		ex = append(ex, x.GroupID+":"+x.ArtifactID)
	}
	return resolve.Dep{
		Name: d.GroupID + ":" + d.ArtifactID, Range: d.Version, Scope: s,
		Optional: strings.TrimSpace(d.Optional) == "true", Exclusions: ex, Variant: d.variant(),
		Closed: d.Type == "war" || d.Type == "ear" || d.Type == "rar",
	}
}

// ---------------------------------------------------------------- resolver source

type source struct {
	repo    *Repo
	managed map[string]pomDep // by "group:artifact" and variant
	reactor map[string]bool
	mu      sync.Mutex
	// dependencies of dependency POMs whose coordinates use a property that
	// no POM defines; Maven only warns about such a POM ("is invalid,
	// transitive dependencies (if any) will not be available"), so they are
	// left out as Maven does and listed in a note
	undefined map[string]bool
	// problems holds, by g:a:v, what could not be read for a dependency: a
	// parent POM or a BOM. The versions and further dependencies that it
	// defines are then missing from the graph. Maven leaves out all
	// dependencies of such an artifact with a warning.
	problems map[string][]string
	unset    map[string][]choice // by component: profiles decided by variables that count as not set
}

func (s *source) noteProblems(gav string, ps []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.problems == nil {
		s.problems = map[string][]string{}
	}
	s.problems[gav] = ps
}

// incomplete names the components of g whose POM is only partly known. The
// modules of the project are left out: their problems are reported by module.
func (s *source) incomplete(g *model.Graph) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, c := range g.Components() {
		ga := c.Namespace + ":" + c.Name
		if s.reactor[ga] {
			continue
		}
		for _, p := range s.problems[ga+":"+c.Version] {
			out = append(out, fmt.Sprintf("dependencies of %s:%s may be missing: %s", ga, c.Version, p))
		}
	}
	return out
}

func (s *source) noteUnset(gav string, cs []choice) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unset == nil {
		s.unset = map[string][]choice{}
	}
	s.unset[gav] = cs
}

// unsetNote names the profiles in the POMs of the components of g that need an
// unusual variable of the environment.
func (s *source) unsetNote(g *model.Graph) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []string
	for _, c := range g.Components() {
		for _, x := range s.unset[c.Namespace+":"+c.Name+":"+c.Version] {
			if t := x.unsetText(); !slices.Contains(list, t) {
				list = append(list, t)
			}
		}
	}
	if len(list) == 0 {
		return ""
	}
	sort.Strings(list)
	return "profiles in POMs of dependencies change the dependencies and are decided as if these variables of the environment were not set: " + common.List(list)
}

func (s *source) noteUndefined(owner string, d pomDep) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.undefined == nil {
		s.undefined = map[string]bool{}
	}
	s.undefined[fmt.Sprintf("%s declares %s:%s:%s", owner, d.GroupID, d.ArtifactID, d.Version)] = true
}

func (s *source) undefinedNote() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.undefined) == 0 {
		return ""
	}
	list := make([]string, 0, len(s.undefined))
	for k := range s.undefined {
		list = append(list, k)
	}
	sort.Strings(list)
	more := ""
	if len(list) > 5 {
		more = fmt.Sprintf(", … %d more", len(list)-5)
		list = list[:5]
	}
	return fmt.Sprintf("%d dependencies of dependency POMs use undefined properties and are left out, as Maven does: %s%s", len(s.undefined), strings.Join(list, "; "), more)
}

func (s *source) Rule() resolve.Rule        { return resolve.MavenNearest }
func (s *source) Normalise(n string) string { return n }

func (s *source) Versions(ctx context.Context, name string) ([]string, error) {
	g, a := split(name)
	vs, err := s.repo.Versions(ctx, g, a)
	if err != nil {
		return nil, err
	}
	sort.Slice(vs, func(i, j int) bool { return Compare(vs[i], vs[j]) < 0 })
	return vs, nil
}

func (s *source) Deps(ctx context.Context, name, version string, _ []string) ([]resolve.Dep, error) {
	g, a := split(name)
	e, err := s.repo.Effective(ctx, g, a, version)
	if err != nil {
		return nil, err
	}
	problems := slices.Clone(e.Problems)
	for _, c := range e.open {
		problems = append(problems, c.undecidedText())
	}
	if len(e.unset) > 0 {
		s.noteUnset(name+":"+version, e.unset)
	}
	if len(problems) > 0 {
		s.noteProblems(name+":"+version, problems)
	}
	var out []resolve.Dep
	for _, d := range e.Deps {
		sc, ok := transitiveScope(d)
		if !ok {
			continue
		}
		if strings.Contains(d.GroupID+d.ArtifactID+d.Version, "${") {
			s.noteUndefined(name+":"+version, d)
			continue
		}
		out = append(out, depOf(d, sc))
	}
	return out, nil
}

func (s *source) Satisfies(v, r string) bool { return Satisfies(v, r) }

// Floating reports whether a declared version does not fix what a build gets:
// a range, LATEST, RELEASE or a SNAPSHOT (a new build can replace it).
func Floating(declared string) bool {
	if strings.TrimSpace(declared) == "" {
		return false
	}
	v, ok := pinned(declared)
	return !ok || v == "LATEST" || v == "RELEASE" || isSnapshot(v)
}

func (s *source) Pinned(r string) (string, bool) { return pinned(r) }

func pinned(r string) (string, bool) {
	r = strings.TrimSpace(r)
	if r != "" && !strings.ContainsAny(r, "[(,") {
		return r, true
	}
	if strings.HasPrefix(r, "[") && strings.HasSuffix(r, "]") && !strings.Contains(r, ",") {
		return strings.Trim(r, "[]"), true
	}
	return "", false
}

func (s *source) MarkerApplies(d resolve.Dep) bool {
	return d.Range != "" && !strings.Contains(d.Range, "${")
}

func (s *source) Component(name, version string) *model.Component {
	g, a := split(name)
	return model.NewComponent(model.Maven, g, a, version)
}

func (s *source) Transitive(parent model.Scope, d resolve.Dep, depth int) (model.Scope, bool) {
	switch parent {
	case model.ScopeProvided, model.ScopeTest:
		return parent, true
	}
	return model.ScopeRuntime, true
}

func (s *source) Managed(name, variant string) (string, model.Scope, bool) {
	m, ok := s.managed[name+variant]
	if !ok {
		return "", "", false
	}
	sc, _ := scopeOf(m.Scope)
	if m.Scope == "" {
		sc = ""
	}
	return m.Version, sc, true
}
