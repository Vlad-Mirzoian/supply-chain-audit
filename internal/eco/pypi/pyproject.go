// pyproject.toml: the project and its declared dependencies (PEP 621, PEP 735,
// Poetry, uv)

package pypi

import (
	"cmp"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	pep440 "github.com/aquasecurity/go-pep440-version"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
)

// pyproject is what ssca reads from pyproject.toml.
type pyproject struct {
	Project struct {
		Name                 string              `toml:"name"`
		Version              string              `toml:"version"`
		Dependencies         []string            `toml:"dependencies"`
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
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
		} `toml:"poetry"`
		UV struct {
			DevDependencies []string `toml:"dev-dependencies"`
		} `toml:"uv"`
	} `toml:"tool"`
}

// project is a Python project folder with what its pyproject.toml says.
type project struct {
	dir   string
	py    pyproject // empty without a pyproject.toml or if err is set
	err   error     // why pyproject.toml could not be read
	notes []string
}

func openProject(dir string) *project {
	p := &project{dir: dir}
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

// identity returns the name and version declared in pyproject.toml ([project]
// or [tool.poetry]); without them the directory name and 0.0.0.
func (p *project) identity() (name, version string) {
	return cmp.Or(p.py.Project.Name, p.py.Tool.Poetry.Name, common.DirName(p.dir)),
		cmp.Or(p.py.Project.Version, p.py.Tool.Poetry.Version, "0.0.0")
}

// deps returns the runtime dependencies that pyproject.toml declares.
func (pp *pyproject) deps() ([]reqLine, []string) {
	var out []reqLine
	var skipped []string
	for _, d := range pp.Project.Dependencies {
		r, ok := ParseRequirement(d)
		if !ok || r.URL || !validSpec(r.Spec) {
			skipped = append(skipped, d) // direct reference ("x @ git+https://...") or malformed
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
		spec, ok := "", false
		switch v := pp.Tool.Poetry.Dependencies[n].(type) {
		case string:
			spec, ok = poetrySpec(v), true
		case map[string]any:
			// {version = "^1.2", extras = [...]}; git, path and url
			// dependencies have no registry version
			if ver, isStr := v["version"].(string); isStr {
				spec, ok = poetrySpec(ver), true
			}
		}
		// a list of constraints selected by markers is not analysed either
		if !ok || !validSpec(spec) {
			skipped = append(skipped, n+" (tool.poetry.dependencies)")
			continue
		}
		out = append(out, reqLine{Requirement: Requirement{Name: Normalise(n), Spec: spec}})
	}
	return out, skipped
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
	if _, err := pep440.Parse(s); err == nil {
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
