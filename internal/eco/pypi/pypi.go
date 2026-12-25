// Package pypi is the PyPI ecosystem plugin: requirements files, poetry.lock,
// uv.lock and Pipfile.lock parsers, PEP 440/508 semantics, the PyPI JSON and
// Simple APIs and resolution with bounded re-selection.
package pypi

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	pep440 "github.com/aquasecurity/go-pep440-version"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/resolve"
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

// Satisfies checks a version against a PEP 440 specifier set.
func Satisfies(v, spec string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "*" {
		pv, err := pep440.Parse(v)
		return err == nil && !pv.IsPreRelease()
	}
	ss, err := pep440.NewSpecifiers(spec)
	if err != nil {
		return false
	}
	pv, err := pep440.Parse(v)
	if err != nil {
		return false
	}
	return ss.Check(pv)
}

func comp(name, version string) *model.Component {
	return model.NewComponent(model.PyPI, "", Normalise(name), version)
}

// Requirement is a parsed PEP 508 requirement.
type Requirement struct {
	Name   string
	Extras []string
	Spec   string
	Marker string
	Hashes []string
	URL    bool
}

var reqRe = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(\(?[^;@]*\)?)?\s*(@[^;]*)?\s*(;.*)?$`)

// ParseRequirement parses "name[extra]>=1.0; marker".
func ParseRequirement(s string) (Requirement, bool) {
	m := reqRe.FindStringSubmatch(s)
	if m == nil {
		return Requirement{}, false
	}
	r := Requirement{Name: Normalise(m[1])}
	if m[2] != "" {
		for _, e := range strings.Split(strings.Trim(m[2], "[]"), ",") {
			if e = strings.TrimSpace(e); e != "" {
				r.Extras = append(r.Extras, e)
			}
		}
	}
	r.Spec = strings.ReplaceAll(strings.Trim(strings.TrimSpace(m[3]), "()"), " ", "")
	r.URL = m[4] != ""
	if m[5] != "" {
		r.Marker = strings.TrimSpace(m[5][1:])
	}
	return r, true
}

// validSpec reports whether spec is empty or a PEP 440 specifier set. A
// malformed requirement ("foo ===== 1", "pkg[extra" without "]") must not be
// read as some other requirement or dropped without a message.
func validSpec(spec string) bool {
	if spec == "" || spec == "*" {
		return true
	}
	_, err := pep440.NewSpecifiers(spec)
	return err == nil
}

func (p Plugin) Load(ctx context.Context, dir string, opt common.Options) (*model.Graph, error) {
	name, version := projectIdentity(dir)
	root := model.NewComponent(model.PyPI, "", Normalise(name), version)
	root.Source = "project"
	if !opt.ForceResolve {
		switch {
		case common.Exists(dir, "poetry.lock"):
			return loadPoetry(dir, root, opt)
		case common.Exists(dir, "uv.lock"):
			return loadUV(dir, root, opt)
		case common.Exists(dir, "Pipfile.lock"):
			return loadPipfile(ctx, dir, root, opt)
		}
	}
	var lines, constraints []reqLine
	var skipped []string
	var input string
	runtimeSeen := map[string]bool{} // runtime files, also when a dev file includes them
	var repos []model.Repository
	for _, f := range reqFiles {
		if common.Exists(dir, f) {
			l, skip, err := readRequirements(filepath.Join(dir, f), runtimeSeen, &repos)
			if err != nil {
				return nil, err
			}
			for _, x := range l {
				if x.constraint {
					constraints = append(constraints, x)
				} else {
					lines = append(lines, x)
				}
			}
			skipped, input = skip, f
			break
		}
	}
	if input == "" && common.Exists(dir, "pyproject.toml") {
		l, skip, err := pyprojectDeps(filepath.Join(dir, "pyproject.toml"))
		if err != nil {
			return nil, err
		}
		lines, skipped, input = l, skip, "pyproject.toml"
	}
	if input == "" {
		return nil, fmt.Errorf("no supported Python project file")
	}
	if opt.Net == nil {
		return nil, fmt.Errorf("Python graph resolution needs network access")
	}
	src := newSource(opt.Net)
	src.locked = map[string]string{}
	src.constraints = map[string][]string{}
	for _, c := range constraints {
		if c.Spec != "" {
			src.constraints[c.Name] = append(src.constraints[c.Name], c.Spec)
		}
	}
	// A fully pinned file (pip freeze / pip-compile) fixes the versions:
	// only the edges are taken from registry metadata.
	allPinned := len(lines) > 0
	for _, l := range lines {
		v, ok := pinned(l.Spec)
		if !ok {
			allPinned = false
		}
		src.locked[l.Name] = v
	}
	var deps []resolve.Dep
	viaKnown := false
	for _, l := range lines {
		if len(l.via) > 0 {
			viaKnown = true
		}
	}
	for _, l := range lines {
		if viaKnown && !isDirectVia(l.via) {
			continue
		}
		deps = append(deps, resolve.Dep{Name: l.Name, Range: l.Spec, Marker: l.Marker, Extras: l.Extras, Scope: model.ScopeRuntime})
	}
	src.closed = allPinned
	g, err := resolve.Resolve(ctx, src, root, deps, opt.MaxRounds)
	if err != nil {
		return nil, err
	}
	g.Inputs = []string{input}
	g.Repositories = append(g.Repositories, repos...)
	for _, s := range skipped {
		g.Incomplete = append(g.Incomplete, input+": requirement not analysed: "+s)
	}
	hashes := map[string][]string{}
	for _, l := range lines {
		hashes[l.Name] = l.Hashes
	}
	for _, c := range g.Components() {
		if h := hashes[c.Name]; len(h) > 0 {
			c.Integrity = h
		}
		c.Source = input
		if src.closed {
			if _, ok := src.locked[c.Name]; !ok {
				c.Source = "resolver"
			}
		}
	}
	if opt.IncludeDev {
		if err := addDevRequirements(ctx, dir, g, root, src.constraints, runtimeSeen, opt); err != nil {
			return nil, err
		}
	}
	return g, nil
}
