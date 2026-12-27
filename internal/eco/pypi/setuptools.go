// setup.cfg and setup.py: the dependencies of a project that pyproject.toml
// does not declare itself

package pypi

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// read returns a file of the project, "" if there is none or if it is a link
// to a file outside of the repository.
func (p *project) read(name string) string {
	f := filepath.Join(p.dir, name)
	if boundary.Check(p.root, f) != nil {
		return ""
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return ""
	}
	return string(b)
}

var cfgKey = regexp.MustCompile(`^install[_-]requires\s*[=:]\s*(.*)$`)

// setupCfg returns install_requires of setup.cfg: the requirements, or the
// files that "file:" names, and whether the key is there.
func (p *project) setupCfg() (reqs, files []string, ok bool) {
	section := ""
	for _, line := range strings.Split(p.read("setup.cfg"), "\n") {
		t := strings.TrimSpace(line)
		indented := t != "" && (line[0] == ' ' || line[0] == '\t')
		switch {
		case t == "" || t[0] == '#' || t[0] == ';':
		case ok && indented:
			reqs = append(reqs, t)
		case ok: // the next key or section
			return cfgRequires(reqs)
		case t[0] == '[':
			section = t
		case section == "[options]":
			if m := cfgKey.FindStringSubmatch(t); m != nil {
				if ok = true; m[1] != "" {
					reqs = []string{m[1]}
				}
			}
		}
	}
	if !ok {
		return nil, nil, false
	}
	return cfgRequires(reqs)
}

// cfgRequires splits the value of install_requires.
func cfgRequires(lines []string) (reqs, files []string, ok bool) {
	if len(lines) == 0 {
		return nil, nil, true
	}
	if first, found := strings.CutPrefix(lines[0], "file:"); found {
		for _, f := range strings.FieldsFunc(strings.Join(append([]string{first}, lines[1:]...), ","), func(r rune) bool { return r == ',' }) {
			if f = strings.TrimSpace(f); f != "" {
				files = append(files, f)
			}
		}
		return nil, files, true
	}
	if len(lines) == 1 {
		lines = strings.Split(lines[0], ";") // "a; b" on one line
	}
	return lines, nil, true
}

// setupPyDeps matches a setup.py that passes dependencies to setup(), and
// setupPyNone the empty list.
var (
	setupPyDeps = regexp.MustCompile(`(?m)^[^#\n]*(\binstall_requires\b['"]?\s*[=:]|\bsetup\(\s*\*\*)`)
	setupPyNone = regexp.MustCompile(`\binstall_requires\s*=\s*(\[\s*\]|None\b)`)
)

// setupPy reports whether setup.py declares dependencies. It is a program, and
// ssca does not run code of the project.
func (p *project) setupPy() bool {
	return setupPyDeps.MatchString(setupPyNone.ReplaceAllString(p.read("setup.py"), ""))
}

// declared adds the runtime dependencies that the project declares for itself:
// in pyproject.toml or, for setuptools, in the files that it names, in setup.cfg
// or in setup.py. What cannot be read is recorded as skipped. It reports
// whether there is a declaration.
func (rq *requirements) declared(p *project) bool {
	py := &p.py
	if lines, skipped := py.deps(); py.static() {
		rq.add("pyproject.toml", model.ScopeRuntime, lines)
		for _, s := range skipped {
			rq.skip("pyproject.toml", s)
		}
		return true
	}
	if py.dynamic() {
		rq.inputs = append(rq.inputs, "pyproject.toml")
	}
	files, found := py.dynamicFiles(), false
	if len(files) == 0 {
		var reqs []string
		if reqs, files, found = p.setupCfg(); found {
			rq.addRequires("setup.cfg", reqs)
		}
	}
	for _, f := range files {
		found = true
		lines, skipped, err := readRequirements(p.root, filepath.Join(p.dir, f), rq.seen, &rq.repos)
		if err != nil {
			rq.skipped = append(rq.skipped, "the dependencies are declared in "+f+", which cannot be read")
			continue
		}
		rq.add(f, model.ScopeRuntime, lines)
		for _, s := range skipped {
			rq.skip(f, s)
		}
	}
	backend := py.BuildSystem.Backend
	switch {
	case len(py.dynamicFiles()) == 0 && p.setupPy():
		rq.inputs = append(rq.inputs, "setup.py")
		rq.skipped = append(rq.skipped, "setup.py: the project declares its dependencies in code, which ssca does not run, so they are not analysed")
		return true
	case found:
	case py.dynamic():
		rq.skipped = append(rq.skipped, "pyproject.toml: the build computes the dependencies (dynamic), so they are not analysed")
		return true
	case backend != "" && !strings.HasPrefix(backend, "setuptools"):
		rq.inputs = append(rq.inputs, "pyproject.toml")
		rq.skipped = append(rq.skipped, "pyproject.toml: no [project] table; the dependencies are declared for "+backend+" and are not analysed")
		return true
	}
	return found
}

// addRequires adds the requirements of install_requires.
func (rq *requirements) addRequires(file string, reqs []string) {
	var lines []reqLine
	for _, s := range reqs {
		s, _, _ = strings.Cut(s, " #")
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if r, ok := ParseRequirement(s); ok && !r.URL && validSpec(r.Spec) {
			lines = append(lines, reqLine{Requirement: r})
		} else {
			rq.skip(file, s)
		}
	}
	rq.add(file, model.ScopeRuntime, lines)
}
