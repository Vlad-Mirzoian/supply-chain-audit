// the package index: its client and the source of the resolver

package pypi

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	pep440 "github.com/aquasecurity/go-pep440-version"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/resolve"
)

// Index is the base URL of the package index.
var Index = "https://pypi.org"

// SimpleFile is one file entry of the PEP 691 JSON Simple API.
type SimpleFile struct {
	Filename   string            `json:"filename"`
	URL        string            `json:"url"`
	Hashes     map[string]string `json:"hashes"`
	UploadTime string            `json:"upload-time"`
	Yanked     any               `json:"yanked"`
	Provenance *string           `json:"provenance"`
}

// SimpleProject is the PEP 691 project page.
type SimpleProject struct {
	Name     string       `json:"name"`
	Versions []string     `json:"versions"`
	Files    []SimpleFile `json:"files"`
}

// Client accesses the PyPI JSON and Simple APIs.
type Client struct{ Net *netx.Client }

// Simple returns the project page of the JSON Simple API.
func (c *Client) Simple(ctx context.Context, name string) (*SimpleProject, error) {
	b, err := c.Net.Get(ctx, Index+"/simple/"+Normalise(name)+"/", "application/vnd.pypi.simple.v1+json")
	if err != nil {
		return nil, err
	}
	var p SimpleProject
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("simple %s: %w", name, err)
	}
	if p.Files == nil { // a project without files has an empty list
		return nil, fmt.Errorf("simple %s: the answer has no list of files", name)
	}
	return &p, nil
}

// VersionInfo is the JSON API document of one release.
type VersionInfo struct {
	Info struct {
		Name         string            `json:"name"`
		Version      string            `json:"version"`
		RequiresDist []string          `json:"requires_dist"`
		License      string            `json:"license"`
		LicenseExpr  string            `json:"license_expression"`
		Author       string            `json:"author"`
		AuthorEmail  string            `json:"author_email"`
		Maintainer   string            `json:"maintainer"`
		MaintEmail   string            `json:"maintainer_email"`
		ProjectURLs  map[string]string `json:"project_urls"`
		HomePage     string            `json:"home_page"`
		Classifiers  []string          `json:"classifiers"`
	} `json:"info"`
	URLs []struct {
		Filename    string            `json:"filename"`
		PackageType string            `json:"packagetype"`
		Digests     map[string]string `json:"digests"`
		UploadTime  string            `json:"upload_time_iso_8601"`
		URL         string            `json:"url"`
	} `json:"urls"`
}

// Version returns the JSON API document of a release.
func (c *Client) Version(ctx context.Context, name, version string) (*VersionInfo, error) {
	var v VersionInfo
	if err := c.Net.GetJSON(ctx, Index+"/pypi/"+Normalise(name)+"/"+version+"/json", &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// ReleaseTimes returns the first upload time of each version.
func (p *SimpleProject) ReleaseTimes() map[string]time.Time {
	out := map[string]time.Time{}
	for _, f := range p.Files {
		v := VersionFromFilename(p.Name, f.Filename)
		t, err := time.Parse(time.RFC3339, f.UploadTime)
		if v == "" || err != nil {
			continue
		}
		if old, ok := out[v]; !ok || t.Before(old) {
			out[v] = t
		}
	}
	return out
}

// VersionFromFilename extracts the version from a wheel or sdist name, in its
// normal form.
func VersionFromFilename(project, fn string) string {
	return normalVersion(fileVersion(project, fn))
}

func fileVersion(project, fn string) string {
	base := fn
	for _, ext := range []string{".tar.gz", ".zip", ".tar.bz2", ".whl", ".egg", ".exe", ".msi", ".rpm", ".dmg"} {
		base = strings.TrimSuffix(base, ext)
	}
	if strings.HasSuffix(fn, ".whl") || strings.HasSuffix(fn, ".egg") {
		parts := strings.Split(base, "-")
		if len(parts) >= 2 {
			return parts[1]
		}
		return ""
	}
	n := len(project)
	if len(base) > n+1 && Normalise(base[:n]) == Normalise(project) {
		return base[n+1:]
	}
	if i := strings.LastIndex(base, "-"); i > 0 {
		return base[i+1:]
	}
	return ""
}

type source struct {
	cl          *Client
	env         Environment
	locked      map[string]string   // fully pinned input: name -> version
	constraints map[string][]string // constraints files: name -> specifiers
	closed      bool
}

func newSource(n *netx.Client, env Environment) *source {
	return &source{cl: &Client{Net: n}, env: env}
}

func (s *source) Rule() resolve.Rule { return resolve.PyPISingle }

func (s *source) Normalise(n string) string { return Normalise(n) }

func (s *source) Versions(ctx context.Context, name string) ([]string, error) {
	if v, ok := s.locked[name]; ok && v != "" {
		return []string{v}, nil
	}
	p, err := s.cl.Simple(ctx, name)
	if err != nil {
		return nil, err
	}
	yanked := map[string]bool{}
	has := map[string]bool{}
	for _, f := range p.Files {
		v := VersionFromFilename(p.Name, f.Filename)
		if y, ok := f.Yanked.(bool); ok && y {
			yanked[v] = true
		} else if _, ok := f.Yanked.(string); ok {
			yanked[v] = true
		} else {
			has[v] = true
		}
	}
	var vs []string
	for _, v := range p.Versions {
		if _, err := pep440.Parse(v); err == nil && has[normalVersion(v)] {
			vs = append(vs, v)
		}
	}
	sort.Slice(vs, func(i, j int) bool { return Compare(vs[i], vs[j]) < 0 })
	return s.constrain(name, vs), nil
}

// Prefer orders the versions for the selection, the best one last: by PEP 440 a
// pre-release is selected only if a range names one or if no other version is
// left.
func (s *source) Prefer(name string, versions, ranges []string) []string {
	for _, r := range append(ranges, s.constraints[name]...) {
		if spec := parseSpec(r); spec != nil && spec.pre {
			return versions
		}
	}
	var pre, final []string
	for _, v := range versions {
		if pv, err := pep440.Parse(v); err == nil && pv.IsPreRelease() {
			pre = append(pre, v)
		} else {
			final = append(final, v)
		}
	}
	return append(pre, final...)
}

// constrain keeps the versions allowed by the constraints files.
func (s *source) constrain(name string, vs []string) []string {
	cs := s.constraints[name]
	if len(cs) == 0 {
		return vs
	}
	var kept []string
	for _, v := range vs {
		ok := true
		for _, c := range cs {
			ok = ok && Satisfies(v, c)
		}
		if ok {
			kept = append(kept, v)
		}
	}
	return kept
}

func (s *source) Deps(ctx context.Context, name, version string, extras []string) ([]resolve.Dep, error) {
	return s.deps(ctx, name, version, func(m string) bool { return s.env.EvalMarker(m, extras) })
}

// depsAnyEnv is Deps for requirements that hold in any environment (EvalMarkerAnyEnv).
func (s *source) depsAnyEnv(ctx context.Context, name, version string, extras []string) ([]resolve.Dep, error) {
	return s.deps(ctx, name, version, func(m string) bool { return EvalMarkerAnyEnv(m, extras) })
}

func (s *source) deps(ctx context.Context, name, version string, keep func(marker string) bool) ([]resolve.Dep, error) {
	vi, err := s.cl.Version(ctx, name, version)
	if err != nil {
		return nil, err
	}
	var out []resolve.Dep
	for _, rd := range vi.Info.RequiresDist {
		r, ok := ParseRequirement(rd)
		if !ok || r.URL {
			continue
		}
		if !keep(r.Marker) {
			continue
		}
		out = append(out, resolve.Dep{Name: r.Name, Range: r.Spec, Extras: r.Extras, Scope: model.ScopeRuntime})
	}
	return out, nil
}

func (s *source) Satisfies(v, r string) bool { return Satisfies(v, r) }

func (s *source) Pinned(r string) (string, bool) { return pinned(r) }

func (s *source) MarkerApplies(d resolve.Dep) bool {
	return s.env.EvalMarker(d.Marker, nil)
}

func (s *source) Component(name, version string) *model.Component { return comp(name, version) }

func (s *source) Transitive(parent model.Scope, d resolve.Dep, depth int) (model.Scope, bool) {
	return parent, true
}

func (s *source) Managed(name, _ string) (string, model.Scope, bool) {
	if v, ok := s.locked[name]; ok && v != "" {
		return "==" + v, "", true
	}
	return "", "", false
}
