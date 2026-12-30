// setup.cfg and setup.py: the dependencies of a project that pyproject.toml
// does not declare itself

package pypi

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// read returns a file of the project, "" if there is none. A link to a file
// outside of the repository is an error.
func (p *project) read(name string) (string, error) {
	f := filepath.Join(p.dir, name)
	if _, err := os.Lstat(f); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err := boundary.Check(p.root, f); err != nil {
		return "", err
	}
	b, err := os.ReadFile(f)
	return string(b), err
}

var cfgKey = regexp.MustCompile(`^install[_-]requires\s*[=:]\s*(.*)$`)

// setupCfg returns install_requires of setup.cfg: the requirements, or the
// files that "file:" names, and whether the key is there.
func setupCfg(text string) (reqs, files []string, ok bool) {
	section, oneLine := "", false
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		indented := t != "" && (line[0] == ' ' || line[0] == '\t')
		switch {
		case t == "" || t[0] == '#' || t[0] == ';':
		case ok && indented:
			reqs, oneLine = append(reqs, t), false
		case ok: // the next key or section
			return cfgRequires(reqs, oneLine)
		case t[0] == '[':
			section = t
		case section == "[options]":
			if m := cfgKey.FindStringSubmatch(t); m != nil {
				if ok = true; m[1] != "" {
					reqs, oneLine = []string{m[1]}, true
				}
			}
		}
	}
	if !ok {
		return nil, nil, false
	}
	return cfgRequires(reqs, oneLine)
}

// cfgRequires splits the value of install_requires. Only one that is on the line of
// its key can have several requirements ("a; b"); on a line of its own a ";" begins
// the condition of the requirement.
func cfgRequires(lines []string, oneLine bool) (reqs, files []string, ok bool) {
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
	if oneLine {
		lines = strings.Split(lines[0], ";")
	}
	return lines, nil, true
}

// In setup.py: a mention of install_requires, an argument that says that there
// are none, a call of setup() and a name for setup() that hides the call.
var (
	setupPyDeps  = regexp.MustCompile(`\binstall_requires\b`)
	setupPyNone  = regexp.MustCompile(`\binstall_requires\s*=\s*(\[\s*\]|\(\s*\)|None)\s*([,)])`)
	setupPyCall  = regexp.MustCompile(`(\bdef\s+)?\bsetup\s*\(`)
	setupPyAlias = regexp.MustCompile(`\bsetup\s+as\s|=\s*(setuptools\s*\.\s*)?setup\s*(\n|;|$)`)
)

// setupPy reports whether setup.py can declare dependencies. It is a program,
// and ssca does not run code of the project, so everything counts except for a
// setup() without install_requires and without arguments from elsewhere (**).
func setupPy(text string) bool {
	code := pythonCode(text)
	if setupPyDeps.MatchString(setupPyNone.ReplaceAllString(code, "$2")) || setupPyAlias.MatchString(code) {
		return true
	}
	for _, m := range setupPyCall.FindAllStringSubmatchIndex(code, -1) {
		if m[2] < 0 && unpacks(code[m[1]:]) {
			return true
		}
	}
	return false
}

// unpacks reports whether the arguments of a call, which begin with args, have a
// "**" of their own (not one of a call or dictionary inside of them).
func unpacks(args string) bool {
	depth := 0
	for i := 0; i < len(args); i++ {
		switch c := args[i]; {
		case c == '"' || c == '\'':
			i += stringEnd(args[i:]) - 1
		case strings.IndexByte("([{", c) >= 0:
			depth++
		case strings.IndexByte(")]}", c) >= 0:
			if depth--; depth < 0 {
				return false
			}
		case depth == 0 && strings.HasPrefix(args[i:], "**"):
			return true
		}
	}
	return false
}

// pythonCode removes the comments from a Python program.
func pythonCode(text string) string {
	var b strings.Builder
	for i := 0; i < len(text); {
		n := 1
		switch text[i] {
		case '"', '\'':
			n = stringEnd(text[i:])
		case '#':
			if n = strings.IndexByte(text[i:], '\n'); n < 0 {
				return b.String()
			}
			i, n = i+n, 1
		}
		b.WriteString(text[i : i+n])
		i += n
	}
	return b.String()
}

// stringEnd returns the length of the string literal at the beginning of s. One
// that is not closed ends with its line or, with three quotes, with the file.
func stringEnd(s string) int {
	quote := s[:1]
	if strings.HasPrefix(s, strings.Repeat(quote, 3)) {
		quote = s[:3]
	}
	for i := len(quote); i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case strings.HasPrefix(s[i:], quote):
			return i + len(quote)
		case s[i] == '\n' && len(quote) == 1:
			return i
		}
	}
	return len(s)
}

// setupFiles are the files of setuptools that can declare the dependencies.
type setupFiles struct {
	reqs, files []string // of setup.cfg
	cfg, py     bool     // whether they declare dependencies
	unread      []model.Unread
}

func (p *project) setupFiles() (s setupFiles) {
	cfg, err := p.read("setup.cfg")
	if err != nil {
		s.unread = append(s.unread, model.Unread{File: "setup.cfg", Reason: reason(err)})
	}
	py, err := p.read("setup.py")
	if err != nil {
		s.unread = append(s.unread, model.Unread{File: "setup.py", Reason: reason(err)})
	}
	s.reqs, s.files, s.cfg = setupCfg(cfg)
	s.py = setupPy(py)
	return s
}

// reason is the error without the path of the file on this computer.
func reason(err error) string {
	if errors.Is(err, boundary.ErrOutside) {
		return err.Error()
	}
	return "it cannot be read"
}

// declared adds the runtime dependencies that the project declares for itself:
// in pyproject.toml or, for setuptools, in the files that it names, in setup.cfg
// or in setup.py. What cannot be read is recorded as skipped. It reports
// whether there is a declaration.
func (rq *requirements) declared(p *project) bool {
	py := &p.py
	if lines, skipped := py.deps(p.env); py.static() {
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
	var setup setupFiles
	if len(files) == 0 {
		setup = p.setupFiles()
		if files, found = setup.files, setup.cfg; found {
			rq.addRequires("setup.cfg", setup.reqs, p.env)
		}
	}
	for _, u := range setup.unread {
		found = true
		rq.inputs = append(rq.inputs, u.File)
		rq.skipped = append(rq.skipped, u.File+": "+u.Reason+"; dependencies that it declares are not known")
	}
	for _, f := range files {
		found = true
		lines, skipped, err := p.readRequirements(filepath.Join(p.dir, f), rq.seen, &rq.repos)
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
	case setup.py:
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
func (rq *requirements) addRequires(file string, reqs []string, env Environment) {
	var lines []reqLine
	for _, s := range reqs {
		s, _, _ = strings.Cut(s, " #")
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if r, ok := env.parse(s); ok && (!r.URL || r.elsewhere) && validSpec(r.Spec) {
			lines = append(lines, reqLine{Requirement: r, text: s})
		} else {
			rq.skip(file, s)
		}
	}
	rq.add(file, model.ScopeRuntime, lines)
}
