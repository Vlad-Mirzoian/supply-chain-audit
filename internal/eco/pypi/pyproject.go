// pyproject.toml: the project and its declared dependencies (PEP 621, PEP 735,
// Poetry, uv)

package pypi

import (
	"cmp"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	pep440 "github.com/aquasecurity/go-pep440-version"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// pyproject is what ssca reads from pyproject.toml.
type pyproject struct {
	BuildSystem struct {
		Backend string `toml:"build-backend"`
	} `toml:"build-system"`
	Project struct {
		Name                 string              `toml:"name"`
		Version              string              `toml:"version"`
		Dependencies         []string            `toml:"dependencies"`
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
		Dynamic              []string            `toml:"dynamic"`
		RequiresPython       string              `toml:"requires-python"`
	} `toml:"project"`
	DependencyGroups map[string][]any `toml:"dependency-groups"`
	Tool             struct {
		Poetry struct {
			Name            string         `toml:"name"`
			Version         string         `toml:"version"`
			Dependencies    map[string]any `toml:"dependencies"`
			DevDependencies map[string]any `toml:"dev-dependencies"`
			Group           map[string]struct {
				Dependencies map[string]any `toml:"dependencies"`
			} `toml:"group"`
			Source []struct {
				URL      string `toml:"url"` // none for "PyPI"
				Priority string `toml:"priority"`
			} `toml:"source"`
		} `toml:"poetry"`
		UV struct {
			uvIndexes
			DevDependencies []string       `toml:"dev-dependencies"`
			Sources         map[string]any `toml:"sources"`
		} `toml:"uv"`
		Setuptools struct {
			Dynamic struct {
				Dependencies any `toml:"dependencies"` // {file = "requirements.txt"} or a list of files
			} `toml:"dynamic"`
		} `toml:"setuptools"`
	} `toml:"tool"`
}

// dynamic reports whether the build backend computes the dependencies.
func (pp *pyproject) dynamic() bool { return slices.Contains(pp.Project.Dynamic, "dependencies") }

// static reports whether pyproject.toml itself decides which dependencies the
// project has, also if it lists none.
func (pp *pyproject) static() bool {
	if pp.Tool.Poetry.Name != "" || pp.Tool.Poetry.Dependencies != nil {
		return true
	}
	return !pp.dynamic() && (pp.Project.Name != "" || pp.Project.Dependencies != nil)
}

// dynamicFiles returns the requirements files from which setuptools takes the
// dependencies.
func (pp *pyproject) dynamicFiles() []string {
	m, _ := pp.Tool.Setuptools.Dynamic.Dependencies.(map[string]any)
	if m == nil || !pp.dynamic() {
		return nil
	}
	switch f := m["file"].(type) {
	case string:
		return []string{f}
	case []any:
		var out []string
		for _, x := range f {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// uvIndexes are the package sources in the settings of uv.
type uvIndexes struct {
	Index []struct {
		URL      string `toml:"url"`
		Default  bool   `toml:"default"`
		Explicit bool   `toml:"explicit"`
	} `toml:"index"`
	IndexURL      string   `toml:"index-url"`
	ExtraIndexURL []string `toml:"extra-index-url"`
	FindLinks     []string `toml:"find-links"`
}

// repos returns the package sources in the settings of uv and Poetry. ssca
// resolves the dependencies against PyPI, the installer would use these.
func (p *project) repos() []model.Repository {
	var out []model.Repository
	file := "pyproject.toml"
	add := func(kind string, urls ...string) {
		for _, u := range urls {
			if u != "" {
				out = append(out, model.Repository{URL: withoutUser(u), DeclaredIn: file, Kind: kind})
			}
		}
	}
	for _, s := range p.py.Tool.Poetry.Source {
		switch s.Priority {
		case "explicit":
			add("explicit", s.URL)
		case "supplemental", "secondary":
			add("extra-index-url", s.URL)
		default: // primary: PyPI is asked only if it is listed too
			add("index-url", s.URL)
		}
	}
	uv := p.py.Tool.UV.uvIndexes
	if f := filepath.Join(p.dir, "uv.toml"); common.Exists(p.dir, "uv.toml") { // replaces the settings in pyproject.toml
		uv, file = uvIndexes{}, "uv.toml"
		err := boundary.Check(p.root, f)
		if err == nil {
			_, err = common.DecodeTOML(f, &uv)
		}
		if err != nil {
			p.err = cmp.Or(p.err, fmt.Errorf("uv.toml: %w", err))
		}
	}
	for _, ix := range uv.Index {
		switch {
		case ix.Explicit:
			add("explicit", ix.URL)
		case ix.Default:
			add("index-url", ix.URL)
		default:
			add("extra-index-url", ix.URL)
		}
	}
	add("index-url", uv.IndexURL)
	add("extra-index-url", uv.ExtraIndexURL...)
	add("find-links", uv.FindLinks...)
	return out
}

// uvElsewhere reports whether [tool.uv.sources] takes a package from another
// place than an index: git, a URL, a folder or the workspace. An entry can be
// a list of sources for different platforms.
func (pp *pyproject) uvElsewhere(name string) bool {
	for n, v := range pp.Tool.UV.Sources {
		if Normalise(n) != name {
			continue
		}
		var list []any
		switch v := v.(type) {
		case []any:
			list = v
		case []map[string]any:
			for _, m := range v {
				list = append(list, m)
			}
		default:
			list = []any{v}
		}
		for _, x := range list {
			if m, ok := x.(map[string]any); ok && m["index"] == nil {
				return true
			}
		}
	}
	return false
}

// project is a Python project folder with what its pyproject.toml says.
type project struct {
	root  string // the folder whose files belong to the project (boundary.Root)
	dir   string
	env   Environment
	py    pyproject // empty without a pyproject.toml or if err is set
	err   error     // why pyproject.toml could not be read
	notes []string
	// what the graph was built from: requirements files with their includes, and
	// whether the declaration of the project itself was used
	seen map[string]bool
	used bool
}

func openProject(root, dir string) *project {
	p := &project{root: cmp.Or(root, boundary.Root(dir)), dir: dir, seen: map[string]bool{}}
	defer func() { p.env = environmentFor(p.pythons()) }()
	if !common.Exists(dir, "pyproject.toml") {
		return p
	}
	var py pyproject
	odd, err := common.DecodeTOML(filepath.Join(dir, "pyproject.toml"), &py)
	if err != nil {
		p.err = fmt.Errorf("pyproject.toml: %w", err)
		return p
	}
	if p.py = py; len(odd) > 0 {
		p.notes = append(p.notes, common.KeyNote("pyproject.toml", odd))
	}
	return p
}

var cfgPython = regexp.MustCompile(`(?m)^python[_-]requires\s*[=:]\s*(\S.*)$`)

// pythons returns the specifiers of the versions of Python that the project supports.
func (p *project) pythons() (specs []string) {
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" {
			specs = append(specs, s)
		}
	}
	add(p.py.Project.RequiresPython)
	poetry, _ := p.py.Tool.Poetry.Dependencies["python"].(string)
	add(poetry)
	if len(specs) == 0 {
		cfg, _ := p.read("setup.cfg") // an error is named where its dependencies are read
		if m := cfgPython.FindStringSubmatch(cfg); m != nil {
			add(m[1])
		}
	}
	return specs
}

// identity returns the name and version declared in pyproject.toml ([project]
// or [tool.poetry]); without them the directory name and 0.0.0.
func (p *project) identity() (name, version string) {
	return cmp.Or(p.py.Project.Name, p.py.Tool.Poetry.Name, common.DirName(p.dir)),
		cmp.Or(p.py.Project.Version, p.py.Tool.Poetry.Version, "0.0.0")
}

// deps returns the runtime dependencies that pyproject.toml declares.
func (pp *pyproject) deps(env Environment) ([]reqLine, []string) {
	var out []reqLine
	var skipped []string
	for _, d := range pp.Project.Dependencies {
		r, ok := env.parse(d)
		if ok && r.elsewhere && (r.URL || validSpec(r.Spec)) {
			out = append(out, reqLine{Requirement: r, text: d})
			continue
		}
		if !ok || r.URL || !validSpec(r.Spec) {
			skipped = append(skipped, d) // direct reference ("x @ git+https://...") or malformed
			continue
		}
		if pp.uvElsewhere(r.Name) {
			skipped = append(skipped, r.Name+" (tool.uv.sources)")
			continue
		}
		out = append(out, reqLine{Requirement: r})
	}
	names := make([]string, 0, len(pp.Tool.Poetry.Dependencies))
	for n := range pp.Tool.Poetry.Dependencies {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if strings.EqualFold(n, "python") {
			continue
		}
		lines, ok := poetryLines(n, pp.Tool.Poetry.Dependencies[n], env)
		if !ok {
			skipped = append(skipped, n+" (tool.poetry.dependencies)")
			continue
		}
		out = append(out, lines...)
	}
	return out, skipped
}

// poetryLines returns a dependency of [tool.poetry.dependencies]. It is a
// constraint, a table or, for several environments, a list of tables. It returns
// false for a dependency without a version of an index (git, path, url).
func poetryLines(name string, v any, env Environment) ([]reqLine, bool) {
	var tables []map[string]any
	switch v := v.(type) {
	case string:
		tables = append(tables, map[string]any{"version": v})
	case map[string]any:
		tables = append(tables, v)
	case []map[string]any:
		tables = v
	case []any:
		for _, x := range v {
			t, _ := x.(map[string]any)
			tables = append(tables, t)
		}
	}
	var out []reqLine
	for _, t := range tables {
		ver, ok := t["version"].(string)
		spec := poetrySpec(ver)
		if !ok || !validSpec(spec) {
			return nil, false
		}
		holds, extra := env.poetryHolds(t)
		l := reqLine{Requirement: Requirement{Name: Normalise(name), Spec: spec, elsewhere: !holds}}
		if !holds {
			l.text = name + " " + ver + poetryCondition(t)
			out = append(out, l)
			continue
		}
		l.optional, _ = t["optional"].(bool)
		l.optional = l.optional || extra
		extras, _ := t["extras"].([]any)
		for _, x := range extras {
			if s, ok := x.(string); ok {
				l.Extras = append(l.Extras, Normalise(s))
			}
		}
		out = append(out, l)
	}
	return out, len(tables) > 0
}

// poetryHolds evaluates the conditions of a dependency table. A condition that
// is not understood holds, so that no dependency is lost. For Poetry
// python = "3.12" and "<=3.12" include every 3.12.x. A condition on an extra
// makes the dependency optional.
func (e Environment) poetryHolds(t map[string]any) (holds, optional bool) {
	if python, _ := t["python"].(string); python != "" {
		if !slices.ContainsFunc(strings.Split(python, "||"), func(s string) bool {
			spec := poetrySpec(s)
			return !validSpec(spec) || Satisfies(e.version, spec) || Satisfies(e.full, spec)
		}) {
			return false, false
		}
	}
	if platform, _ := t["platform"].(string); platform != "" && !strings.ContainsAny(platform, "|!=<>, ") && platform != sysPlatform {
		return false, false
	}
	markers, _ := t["markers"].(string)
	holds, optional = e.EvalMarker(markers, nil), strings.Contains(markers, "extra")
	return holds || optional, optional && !holds
}

// poetryCondition is the text of the conditions of a dependency table.
func poetryCondition(t map[string]any) string {
	var out []string
	for _, k := range []string{"python", "platform", "markers"} {
		if s, _ := t[k].(string); s != "" {
			out = append(out, k+": "+s)
		}
	}
	return " (" + strings.Join(out, "; ") + ")"
}

// poetrySpec converts caret/tilde constraints to PEP 440.
func poetrySpec(s string) string {
	s = strings.TrimSpace(s)
	if s == "*" || s == "" {
		return ""
	}
	if strings.HasPrefix(s, "^") {
		v := strings.TrimPrefix(s, "^")
		parts := strings.Split(v, ".")
		upper := ""
		for i, p := range parts {
			if p != "0" || i == len(parts)-1 {
				var n int
				fmt.Sscanf(p, "%d", &n)
				up := append(append([]string{}, parts[:i]...), fmt.Sprint(n+1))
				upper = strings.Join(up, ".")
				break
			}
		}
		return ">=" + v + ",<" + upper
	}
	if strings.HasPrefix(s, "~") && !strings.HasPrefix(s, "~=") {
		v := strings.TrimPrefix(s, "~")
		parts := strings.Split(v, ".")
		if len(parts) >= 2 {
			var n int
			fmt.Sscanf(parts[1], "%d", &n)
			return ">=" + v + ",<" + parts[0] + "." + fmt.Sprint(n+1)
		}
	}
	if _, err := pep440.Parse(strings.TrimSuffix(s, ".*")); err == nil {
		return "==" + s
	}
	return strings.ReplaceAll(s, " ", "")
}

// direct returns the names of the direct runtime dependencies, of the
// development dependencies (poetry groups, uv dev-dependencies, PEP 735
// dependency groups) and of the optional dependencies of the project's extras.
func (pp *pyproject) direct() (direct, dev, extras map[string]bool) {
	direct, dev, extras = map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, reqs := range pp.Project.OptionalDependencies {
		for _, d := range reqs {
			if r, ok := ParseRequirement(d); ok {
				extras[r.Name] = true
			}
		}
	}
	for _, d := range pp.Project.Dependencies {
		if r, ok := ParseRequirement(d); ok {
			direct[r.Name] = true
		}
	}
	for n := range pp.Tool.Poetry.Dependencies {
		direct[Normalise(n)] = true
	}
	for n := range pp.Tool.Poetry.DevDependencies {
		dev[Normalise(n)] = true
	}
	for _, grp := range pp.Tool.Poetry.Group {
		for n := range grp.Dependencies {
			dev[Normalise(n)] = true
		}
	}
	for _, d := range pp.Tool.UV.DevDependencies {
		if r, ok := ParseRequirement(d); ok {
			dev[r.Name] = true
		}
	}
	for _, grp := range pp.DependencyGroups {
		for _, x := range grp {
			if s, ok := x.(string); ok {
				if r, ok := ParseRequirement(s); ok {
					dev[r.Name] = true
				}
			}
		}
	}
	delete(direct, "python")
	return direct, dev, extras
}

// declaredNames returns the declared dependencies that a lockfile must lock:
// the runtime ones and, when development dependencies are analysed, the
// development groups and the project's extras. The project itself (a group
// that installs "project[test]") is not a dependency.
func (p *project) declaredNames(direct, dev, extras map[string]bool, includeDev bool) []string {
	self, _ := p.identity()
	self = Normalise(self)
	seen := map[string]bool{}
	add := func(m map[string]bool) {
		for n := range m {
			if n = Normalise(n); n != self && n != "python" {
				seen[n] = true
			}
		}
	}
	add(direct)
	if includeDev {
		add(dev)
		add(extras)
	}
	return sortedKeys(seen)
}
