// Package pypi is the PyPI ecosystem plugin: requirements files, poetry.lock,
// uv.lock and Pipfile.lock parsers, PEP 440/508 semantics, the PyPI JSON and
// Simple APIs and resolution with bounded re-selection.
package pypi

import (
	"context"
	"fmt"
	"regexp"
	"strings"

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
	pr := openProject(dir)
	name, version := pr.identity()
	root := model.NewComponent(model.PyPI, "", Normalise(name), version)
	root.Source = "project"
	g, err := load(ctx, pr, root, opt)
	if err != nil {
		return nil, err
	}
	g.Notes = append(g.Notes, pr.notes...)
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
