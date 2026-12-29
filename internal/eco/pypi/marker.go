package pypi

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	pep440 "github.com/aquasecurity/go-pep440-version"
)

// Environment is the version of CPython for which PEP 508 markers are evaluated. The
// platform is always that of a usual CI runner, Linux on x86-64.
type Environment struct {
	version string // python_version, "3.12"
	full    string // python_full_version, "3.12.3"
}

// standard is the environment of a project that does not say which Python it needs.
var standard = Environment{"3.12", "3.12.3"}

func (e Environment) String() string { return "Linux x86-64 with Python " + e.version }

const sysPlatform = "linux"

// value returns the value of a marker variable and whether there is such a variable.
func (e Environment) value(name string) (string, bool) {
	switch name {
	case "python_version":
		return e.version, true
	case "python_full_version", "implementation_version":
		return e.full, true
	}
	v, ok := map[string]string{
		"os_name":                        "posix",
		"sys_platform":                   sysPlatform,
		"platform_system":                "Linux",
		"platform_machine":               "x86_64",
		"platform_python_implementation": "CPython",
		"implementation_name":            "cpython",
	}[name]
	return v, ok
}

// environmentFor returns the environment for a project that supports the versions of
// Python in all of the specifiers: the standard one if they allow it, else the nearest
// newer version, else the nearest older one. If none fits it is the standard one; a
// specifier that is not valid does not count.
func environmentFor(specs []string) Environment {
	fits := func(version string) bool {
		return !slices.ContainsFunc(specs, func(alternatives string) bool {
			return !slices.ContainsFunc(strings.Split(alternatives, "||"), func(s string) bool {
				spec := poetrySpec(s)
				return !validSpec(spec) || Satisfies(version, spec)
			})
		})
	}
	if len(specs) == 0 || fits(standard.full) {
		return standard
	}
	var minors []string
	for n := 12; n <= 30; n++ {
		minors = append(minors, fmt.Sprintf("3.%d", n))
	}
	for n := 11; n >= 0; n-- {
		minors = append(minors, fmt.Sprintf("3.%d", n))
	}
	for _, minor := range append(minors, "2.7") {
		// the last release of the version, which can be one that ssca does not know;
		// the others only if the project does not allow it ("==3.13.2")
		for patch := 99; patch >= 0; patch-- {
			if full := fmt.Sprintf("%s.%d", minor, patch); fits(full) {
				return Environment{minor, full}
			}
		}
	}
	return standard
}

// oldNames are the names of variables before PEP 508, which pip still reads.
var oldNames = map[string]string{
	"os.name":                        "os_name",
	"sys.platform":                   "sys_platform",
	"platform.version":               "platform_version",
	"platform.machine":               "platform_machine",
	"platform.python_implementation": "platform_python_implementation",
	"python_implementation":          "platform_python_implementation",
}

// EvalMarker evaluates a PEP 508 marker for the given extras. A marker that is
// not valid and a condition on a variable without a known value
// (platform_release, platform_version) count as met, so that dependencies are
// not silently lost. As in pip, it is enough that the marker holds for one of
// the extras.
func (e Environment) EvalMarker(marker string, extras []string) bool {
	if len(extras) == 0 {
		extras = []string{""}
	}
	return slices.ContainsFunc(extras, func(x string) bool { return evalMarker(marker, []string{x}, &e) })
}

// EvalMarker evaluates a marker in the standard environment.
func EvalMarker(marker string, extras []string) bool { return standard.EvalMarker(marker, extras) }

// evalMarker evaluates a marker in an environment, or in any one (nil).
func evalMarker(marker string, extras []string, env *Environment) bool {
	if strings.TrimSpace(marker) == "" {
		return true
	}
	toks, ok := tokenize(marker)
	p := &mparser{toks: toks, extras: extras, env: env}
	if !ok {
		return true
	}
	v, ok := p.or()
	return v || !ok || p.invalid || p.i < len(p.toks)
}

// EvalMarkerAnyEnv says whether a marker can hold in some environment for the
// given extras: only the conditions on extras are evaluated, those on the
// Python version or the platform count as met. A lockfile that names the
// target of a requirement shows that the requirement applies somewhere, also
// when it does not in the environment of this analysis.
func EvalMarkerAnyEnv(marker string, extras []string) bool { return evalMarker(marker, extras, nil) }

var tokRe = regexp.MustCompile(`^\s*("[^"]*"|'[^']*'|\(|\)|===|==|!=|<=|>=|~=|<|>|not\s+in\b|[A-Za-z_][A-Za-z0-9_.]*)`)

// tokenize reports false if a part of s is no token.
func tokenize(s string) ([]string, bool) {
	var out []string
	for strings.TrimSpace(s) != "" {
		m := tokRe.FindStringSubmatch(s)
		if m == nil {
			return nil, false
		}
		t := m[1]
		if strings.HasPrefix(t, "not") && strings.HasSuffix(t, "in") && len(strings.Fields(t)) == 2 {
			t = "not in"
		}
		out, s = append(out, t), s[len(m[0]):]
	}
	return out, true
}

type mparser struct {
	toks   []string
	i      int
	extras []string
	env    *Environment // nil: see EvalMarkerAnyEnv

	invalid bool // a variable does not exist
}

func (p *mparser) peek() string {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return ""
}

func (p *mparser) or() (bool, bool) {
	l, ok := p.and()
	for ok && p.peek() == "or" {
		p.i++
		r, ok2 := p.and()
		l, ok = l || r, ok2
	}
	return l, ok
}

func (p *mparser) and() (bool, bool) {
	l, ok := p.atom()
	for ok && p.peek() == "and" {
		p.i++
		r, ok2 := p.atom()
		l, ok = l && r, ok2
	}
	return l, ok
}

func (p *mparser) atom() (bool, bool) {
	if p.peek() == "(" {
		p.i++
		v, ok := p.or()
		if p.peek() != ")" {
			return v, false
		}
		p.i++
		return v, ok
	}
	if p.i+2 >= len(p.toks) {
		return true, false
	}
	l, op, r := p.toks[p.i], p.toks[p.i+1], p.toks[p.i+2]
	p.i += 3
	return p.compare(l, op, r), true
}

// value returns the value of a token and, if it is a variable, its name.
func (p *mparser) value(t string) (value, variable string) {
	if strings.HasPrefix(t, `"`) || strings.HasPrefix(t, `'`) {
		return t[1 : len(t)-1], ""
	}
	if n, ok := oldNames[t]; ok {
		t = n
	}
	v, ok := cmp.Or(p.env, &standard).value(t)
	p.invalid = p.invalid || !ok && !slices.Contains([]string{"extra", "platform_release", "platform_version"}, t)
	return v, t
}

// compareExtra decides a condition on the extras; right says that "extra" is on
// the right side. The versions of pip differ in whether they normalise the names
// ("b_c", "b-c"): the condition counts as met if it is met in one of the two ways.
// So does a comparison that pip does not know.
func (p *mparser) compareExtra(l, op, r string, right bool) bool {
	other := r
	if right {
		other = l
	}
	check := func(f func(extra, other string) bool) (one, both bool) {
		asIs := slices.ContainsFunc(p.extras, func(e string) bool { return f(e, other) })
		normal := slices.ContainsFunc(p.extras, func(e string) bool { return f(Normalise(e), Normalise(other)) })
		return asIs || normal, asIs && normal
	}
	equal, bothEqual := check(func(e, o string) bool { return e == o })
	in, bothIn := check(func(e, o string) bool {
		if right {
			return strings.Contains(e, o)
		}
		return strings.Contains(o, e)
	})
	switch op {
	case "==", "===":
		return equal
	case "!=":
		return !bothEqual
	case "in":
		return in
	case "not in":
		return !bothIn
	}
	return true
}

func (p *mparser) compare(l, op, r string) bool {
	lv, lvar := p.value(l)
	rv, rvar := p.value(r)
	if lvar == "extra" || rvar == "extra" {
		return p.compareExtra(lv, op, rv, rvar == "extra")
	}
	if p.env == nil || lvar != "" && lv == "" || rvar != "" && rv == "" {
		return true
	}
	switch op {
	case "in":
		return strings.Contains(rv, lv)
	case "not in":
		return !strings.Contains(rv, lv)
	}
	// version comparison when both sides parse as versions
	if a, err := pep440.Parse(lv); err == nil {
		if b, err := pep440.Parse(rv); err == nil {
			c := a.Compare(b)
			switch op {
			case "==", "===":
				return c == 0
			case "!=":
				return c != 0
			case "<":
				return c < 0
			case "<=":
				return c <= 0
			case ">":
				return c > 0
			case ">=":
				return c >= 0
			case "~=":
				ss, err := pep440.NewSpecifiers("~=" + rv)
				return err == nil && ss.Check(a)
			}
		}
	}
	if strings.HasSuffix(rv, ".*") && strings.HasSuffix(lvar, "_version") && (op == "==" || op == "!=") && validSpec(op+rv) {
		return Satisfies(lv, op+rv)
	}
	switch op {
	case "==", "===":
		return lv == rv
	case "!=":
		return lv != rv
	}
	return true
}
