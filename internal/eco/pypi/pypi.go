// Package pypi is the PyPI ecosystem plugin: requirements files, poetry.lock,
// uv.lock and Pipfile.lock parsers, PEP 440/508 semantics, the PyPI JSON and
// Simple APIs and resolution with bounded re-selection.
package pypi

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	pep440 "github.com/aquasecurity/go-pep440-version"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// Plugin implements common.Plugin for PyPI.
type Plugin struct{}

func (Plugin) Name() string { return model.PyPI }

func (Plugin) Detect(dir string) []string {
	var out []string
	for _, f := range append([]string{"poetry.lock", "uv.lock", "Pipfile.lock", "pyproject.toml"}, reqFiles...) {
		if common.Exists(dir, f) {
			out = append(out, f)
		}
	}
	if len(out) > 0 {
		return out
	}
	// an older project that has only the files of setuptools
	s := openProject("", dir).setupFiles()
	for f, ok := range map[string]bool{"setup.cfg": s.cfg, "setup.py": s.py} {
		if ok || slices.ContainsFunc(s.unread, func(u model.Unread) bool { return u.File == f }) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

var normRe = regexp.MustCompile(`[-_.]+`)

// Normalise applies the PEP 503 name normalisation.
func Normalise(n string) string {
	return strings.ToLower(normRe.ReplaceAllString(strings.TrimSpace(n), "-"))
}

// Compare orders PEP 440 versions.
func Compare(a, b string) int {
	va, ea := pep440.Parse(a)
	vb, eb := pep440.Parse(b)
	if ea != nil || eb != nil {
		return strings.Compare(a, b)
	}
	return va.Compare(vb)
}

// clauseRe splits a clause of a specifier set (">= 1.0.0.beta2", "==1.*").
var clauseRe = regexp.MustCompile(`^\s*(===|==|~=|!=|<=|>=|<|>|=)?\s*([^\s]+?)(\.\*)?\s*$`)

// specSet is a parsed PEP 440 specifier set.
type specSet struct {
	set pep440.Specifiers
	any bool // empty: every version is in it
	pre bool // names a pre-release, which allows pre-releases
}

var specCache sync.Map // string -> *specSet, nil for a malformed one

// parseSpec parses a specifier set; nil if it is malformed. The versions are
// brought to the normal form first, because the library reads only the
// beginning of others ("1.0.0.beta2" as 1.0.0b0).
func parseSpec(spec string) *specSet {
	if x, ok := specCache.Load(spec); ok {
		return x.(*specSet)
	}
	s := &specSet{any: strings.Trim(spec, " *") == ""}
	if !s.any {
		clauses := strings.Split(spec, ",")
		for i, c := range clauses {
			m := clauseRe.FindStringSubmatch(c)
			if m == nil {
				continue // a trailing comma, or what the library refuses
			}
			if v, err := pep440.Parse(m[2]); err == nil {
				clauses[i] = m[1] + v.String() + m[3]
				s.pre = s.pre || m[1] != "!=" && v.IsPreRelease()
				if m[1] == "~=" && v.IsPreRelease() {
					// ~=1.4.0a1 is >=1.4.0a1,==1.4.*, not ==1.4.0.*
					if dot := strings.LastIndex(v.BaseVersion(), "."); dot > 0 {
						clauses[i] = ">=" + v.String() + ",==" + v.BaseVersion()[:dot] + ".*"
					}
				}
			}
		}
		var err error
		if s.set, err = pep440.NewSpecifiers(strings.Join(clauses, ",")); err != nil {
			s = nil
		}
	}
	specCache.Store(spec, s)
	return s
}

// Satisfies checks a version against a PEP 440 specifier set. A pre-release
// satisfies it like any other version; whether it may be selected is decided by
// source.Prefer.
func Satisfies(v, spec string) bool {
	s := parseSpec(spec)
	if s == nil {
		return false
	}
	pv, err := pep440.Parse(v)
	return err == nil && (s.any || s.set.Check(pv))
}

func comp(name, version string) *model.Component {
	return model.NewComponent(model.PyPI, "", Normalise(name), normalVersion(version))
}

// normalVersion returns a version in the normal form of PEP 440 ("1.0.0.beta2"
// is 1.0.0b2), which PyPI uses for its files; an old version that PEP 440 does
// not know stays as it is.
func normalVersion(v string) string {
	if pv, err := pep440.Parse(v); err == nil {
		return pv.String()
	}
	return v
}

// Requirement is a parsed PEP 508 requirement.
type Requirement struct {
	Name   string
	Extras []string
	Spec   string
	Marker string
	Hashes []string
	URL    bool

	elsewhere bool // the condition does not hold in the environment of the analysis
}

var reqRe = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(\(?[^;@]*\)?)?\s*(@[^;]*)?\s*(;.*)?$`)

// ParseRequirement parses "name[extra]>=1.0; marker".
func ParseRequirement(s string) (Requirement, bool) { return standard.parse(s) }

// parse is ParseRequirement for the project of an environment.
func (e Environment) parse(s string) (Requirement, bool) {
	m := reqRe.FindStringSubmatch(s)
	if m == nil {
		return Requirement{}, false
	}
	r := Requirement{Name: Normalise(m[1])}
	if m[2] != "" {
		for _, x := range strings.Split(strings.Trim(m[2], "[]"), ",") {
			if x = strings.TrimSpace(x); x != "" {
				r.Extras = append(r.Extras, x)
			}
		}
	}
	r.Spec = strings.ReplaceAll(strings.Trim(strings.TrimSpace(m[3]), "()"), " ", "")
	r.URL = m[4] != ""
	if m[5] != "" {
		r.Marker = strings.TrimSpace(m[5][1:])
	}
	// a ";" belongs to an address unless a space is before it
	r.elsewhere = (!r.URL || strings.TrimRight(m[4], " \t") != m[4]) && !e.EvalMarker(r.Marker, nil)
	return r, true
}

// validSpec reports whether spec is empty or a PEP 440 specifier set. A
// malformed requirement ("foo ===== 1", "pkg[extra" without "]") must not be
// read as some other requirement or dropped without a message.
func validSpec(spec string) bool {
	return parseSpec(spec) != nil
}

func (p Plugin) Load(ctx context.Context, dir string, opt common.Options) (*model.Graph, error) {
	pr := openProject(opt.Root, dir)
	name, version := pr.identity()
	root := model.NewComponent(model.PyPI, "", Normalise(name), version)
	root.Source = "project"
	g, err := load(ctx, pr, root, opt)
	if err != nil {
		return nil, err
	}
	g.Notes = append(append(g.Notes, pr.notes...), indexNotes(g)...)
	g.Unread = pr.unread(g, opt.IncludeDev)
	if pr.err != nil {
		g.Incomplete = append(g.Incomplete, fmt.Sprintf("%v; what it declares is not known", pr.err))
	}
	return g, nil
}

func load(ctx context.Context, pr *project, root *model.Component, opt common.Options) (*model.Graph, error) {
	locked := func(file string) bool { return !opt.ForceResolve && common.Exists(pr.dir, file) }
	switch {
	case locked("poetry.lock"):
		return loadPoetry(pr, root, opt)
	case locked("uv.lock"):
		return loadUV(pr, root, opt)
	case locked("Pipfile.lock"):
		return loadPipfile(ctx, pr, root, opt)
	}
	return loadRequirements(ctx, pr, root, opt)
}
