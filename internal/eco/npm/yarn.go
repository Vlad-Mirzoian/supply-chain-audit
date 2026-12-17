package npm

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// yarnSHA1 turns the "#<sha1>" fragment of a yarn v1 "resolved" URL into an
// integrity value; yarn v1 lockfiles before 1.10 record no other hash.
func yarnSHA1(resolved string) string {
	_, frag, ok := strings.Cut(resolved, "#")
	b, err := hex.DecodeString(frag)
	if !ok || err != nil || len(b) != 20 {
		return ""
	}
	return "sha1-" + base64.StdEncoding.EncodeToString(b)
}

// berrySource returns the download source of a yarn berry resolution
// ("qs@npm:6.13.0", "x@https://host/x.tgz", "y@git+ssh://..."): "" for the
// registry, including a registry package with a local patch.
func berrySource(resolution string) string {
	i := strings.Index(resolution[min(1, len(resolution)):], "@") + 1 // skip the "@" of a scope
	if i <= 0 {
		return ""
	}
	src := resolution[i+1:]
	if strings.HasPrefix(src, "patch:") { // patch:qs@npm%3A6.13.0#./.yarn/patches/...
		inner, _, _ := strings.Cut(strings.TrimPrefix(src, "patch:"), "#")
		if u, err := url.PathUnescape(inner); err == nil {
			inner = u
		}
		return berrySource(inner)
	}
	if strings.HasPrefix(src, "npm:") {
		return ""
	}
	return src
}

type yarnEntry struct {
	specs     []string
	version   string
	resolved  string
	integrity string
	deps      map[string]string
	optional  map[string]bool // deps that are optional dependencies
}

// parseYarnLock reads yarn v1 lockfiles and yarn berry (v2+) YAML lockfiles.
func parseYarnLock(file string, m *manifest, includeDev bool) (*model.Graph, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var entries []*yarnEntry
	soft := map[string]bool{} // specs of workspaces and links (no package to analyse)
	if strings.Contains(string(b), "__metadata:") {
		entries, err = parseYarnBerry(b, soft)
	} else {
		entries, err = parseYarnV1(string(b))
	}
	if err != nil {
		return nil, err
	}
	members := map[string]bool{}
	for _, wm := range m.members {
		members[wm.Name] = true
	}
	// a dependency on a workspace member or a link has no package entry
	localProto := func(rng string) bool {
		for _, proto := range []string{"workspace:", "link:", "portal:"} {
			if strings.HasPrefix(rng, proto) {
				return true
			}
		}
		return false
	}
	local := func(name, rng string) bool {
		if localProto(rng) || members[name] || soft[name+"@"+rng] {
			return true
		}
		// the resolutions field may replace the dependency by a local
		// package ("parent/x": "link:./empty")
		for _, k := range resolutionKeys(name, rng) {
			if r, ok := m.Resolutions[k]; ok {
				return localProto(r)
			}
		}
		for k, r := range m.Resolutions {
			if strings.HasSuffix(k, "/"+name) && localProto(r) {
				return true
			}
		}
		return false
	}
	md := newMissing("yarn.lock")
	bySpec := map[string]*yarnEntry{}
	for _, e := range entries {
		for _, s := range e.specs {
			bySpec[s] = e
		}
	}
	// the key of a patched package names the workspace that declared the
	// patch ("x@patch:x@npm%3A1.0.0#./p.patch::locator=root%40workspace%3A."),
	// while the resolutions field and package.json write the descriptor
	// without it
	for _, e := range entries {
		for _, s := range e.specs {
			if i := strings.Index(s, "::locator="); i > 0 && bySpec[s[:i]] == nil {
				bySpec[s[:i]] = e
			}
		}
	}
	g := model.NewGraph(rootComponent(m))
	g.Inputs = []string{filepath.Base(file)}
	ids := map[*yarnEntry]string{}
	nameOf := func(spec string) string {
		// alias "codemirror5@npm:codemirror@^5.65": the key name is the alias;
		// a patched package "x@patch:x@npm%3A1.0.0#./p.patch" is named x
		for _, proto := range []string{"@npm:", "@patch:"} {
			if j := strings.Index(spec, proto); j > 0 {
				return spec[:j]
			}
		}
		i := strings.LastIndex(spec, "@")
		if i <= 0 {
			return spec
		}
		return spec[:i]
	}
	node := func(e *yarnEntry) string {
		if id, ok := ids[e]; ok {
			return id
		}
		name := nameOf(e.specs[0])
		if r := e.specs[0][len(name)+1:]; strings.HasPrefix(r, "npm:") && strings.Contains(r[4:], "@") {
			real := r[4:]
			name = real[:strings.LastIndex(real, "@")]
		}
		c := npmComponent(name, e.version)
		c.Resolved, c.Source = e.resolved, "yarn.lock"
		if e.integrity != "" {
			c.Integrity = []string{e.integrity}
		} else if h := yarnSHA1(e.resolved); h != "" {
			c.Integrity = []string{h}
		}
		id := addNode(g, c).PURL
		ids[e] = id
		return id
	}
	lookup := func(name, rng string) *yarnEntry {
		// the keys are trimmed, a range may keep a trailing space ("npm:^3.1.0 ")
		rng = strings.TrimSpace(rng)
		for _, s := range []string{name + "@" + rng, name + "@npm:" + rng} {
			if e, ok := bySpec[s]; ok {
				return e
			}
		}
		return nil
	}
	// the "resolutions" field of package.json replaces the range of a
	// dependency ("x", "x@^1", "**/x", "parent/x"); the lockfile then records
	// the replacement
	catalogs := yarnCatalogs(filepath.Dir(file))
	byName := map[string][]*yarnEntry{}
	for _, e := range entries {
		n := nameOf(e.specs[0])
		if !slices.Contains(byName[n], e) {
			byName[n] = append(byName[n], e)
		}
	}
	find := func(name, rng string) *yarnEntry {
		if e := lookup(name, rng); e != nil {
			return e
		}
		// yarn 4 catalogs: "catalog:" and "catalog:<name>" take the range
		// from .yarnrc.yml; without it, the only entry of that name is used
		if c, ok := strings.CutPrefix(rng, "catalog:"); ok {
			if r, ok := catalogs[c][name]; ok {
				return lookup(name, r)
			}
			if es := byName[name]; len(es) == 1 {
				return es[0]
			}
			return nil
		}
		for _, k := range resolutionKeys(name, rng) {
			if r, ok := m.Resolutions[k]; ok {
				return lookup(name, r)
			}
		}
		for k, r := range m.Resolutions {
			if strings.HasSuffix(k, "/"+name) {
				if e := lookup(name, r); e != nil {
					return e
				}
			}
		}
		return nil
	}
	var q []*yarnEntry
	addRoot := func(deps map[string]string, s model.Scope) {
		for name, rng := range deps {
			if e := find(name, rng); e != nil {
				g.AddEdge(model.Edge{From: g.Root, To: node(e), Range: rng, Scope: s})
				q = append(q, e)
			} else if s != model.ScopeOptional && !local(name, rng) {
				md.add(name, rng, "package.json")
			}
		}
	}
	for _, wm := range append([]*manifest{m}, m.members...) {
		addRoot(wm.Dependencies, model.ScopeRuntime)
		addRoot(wm.OptionalDependencies, model.ScopeOptional)
		if includeDev {
			addRoot(wm.DevDependencies, model.ScopeDev)
		}
	}
	seen := map[*yarnEntry]bool{}
	for len(q) > 0 {
		e := q[0]
		q = q[1:]
		if seen[e] {
			continue
		}
		seen[e] = true
		from := node(e)
		for name, rng := range e.deps {
			if ch := find(name, rng); ch != nil {
				g.AddEdge(model.Edge{From: from, To: node(ch), Range: rng})
				q = append(q, ch)
			} else if !e.optional[name] && !local(name, rng) {
				md.add(name, rng, strings.TrimPrefix(from, "pkg:npm/"))
			}
		}
	}
	md.report(g)
	// yarn.lock records no scopes: a package is runtime if a runtime
	// dependency of the project needs it, otherwise optional or dev
	g.PropagateScopes()
	g.ComputeDepths()
	pruneUnreachable(g)
	return g, nil
}

// resolutionKeys lists the keys of the "resolutions" field that apply to a
// dependency, most specific first; yarn 4 also writes the protocol
// ("x@npm:^1.0.0").
func resolutionKeys(name, rng string) []string {
	bare := strings.TrimPrefix(strings.TrimSpace(rng), "npm:")
	return []string{name + "@" + bare, name + "@npm:" + bare, name + "@" + rng, name, "**/" + name}
}

// yarnCatalogs reads the dependency catalogs of yarn 4 from .yarnrc.yml:
// "catalog" is the default one (key ""), "catalogs" the named ones.
func yarnCatalogs(dir string) map[string]map[string]string {
	out := map[string]map[string]string{}
	b, err := os.ReadFile(filepath.Join(dir, ".yarnrc.yml"))
	if err != nil {
		return out
	}
	var rc struct {
		Catalog  map[string]string            `yaml:"catalog"`
		Catalogs map[string]map[string]string `yaml:"catalogs"`
	}
	if yaml.Unmarshal(b, &rc) != nil {
		return out
	}
	for k, v := range rc.Catalogs {
		out[k] = v
	}
	if rc.Catalog != nil {
		out[""] = rc.Catalog
	}
	return out
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ":")
	return strings.Trim(s, `"`)
}

func parseYarnV1(src string) ([]*yarnEntry, error) {
	var out []*yarnEntry
	var cur *yarnEntry
	inDeps, inOpt := false, false
	sc := bufio.NewScanner(strings.NewReader(src))
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		t := strings.TrimSpace(line)
		switch {
		case indent == 0:
			// an entry header lists the specs it resolves: a@^1, "b@~2":
			if !strings.HasSuffix(t, ":") || strings.ContainsAny(t, "{}[]") {
				return nil, fmt.Errorf("yarn.lock: line %d: not a yarn lockfile entry: %.60q", n, t)
			}
			if cur != nil && cur.version == "" {
				return nil, fmt.Errorf("yarn.lock: entry %s has no version", strings.Join(cur.specs, ", "))
			}
			cur = &yarnEntry{deps: map[string]string{}, optional: map[string]bool{}}
			for _, s := range strings.Split(strings.TrimSuffix(t, ":"), ",") {
				cur.specs = append(cur.specs, unquote(s))
			}
			out = append(out, cur)
			inDeps = false
		case indent == 2 && cur != nil:
			inDeps, inOpt = false, false
			k, v, _ := strings.Cut(t, " ")
			v = unquote(v)
			switch k {
			case "version":
				cur.version = v
			case "resolved":
				cur.resolved = v
			case "integrity":
				cur.integrity = v
			case "dependencies:", "optionalDependencies:":
				inDeps, inOpt = true, k == "optionalDependencies:"
			}
		case indent >= 4 && cur != nil && inDeps:
			k, v, _ := strings.Cut(t, " ")
			cur.deps[unquote(k)] = unquote(v)
			if inOpt {
				cur.optional[unquote(k)] = true
			}
		case cur == nil:
			return nil, fmt.Errorf("yarn.lock: line %d: indented text before the first entry", n)
		}
	}
	if cur != nil && cur.version == "" {
		return nil, fmt.Errorf("yarn.lock: entry %s has no version", strings.Join(cur.specs, ", "))
	}
	return out, sc.Err()
}

func parseYarnBerry(b []byte, soft map[string]bool) ([]*yarnEntry, error) {
	var raw map[string]struct {
		Version          string            `yaml:"version"`
		Resolution       string            `yaml:"resolution"`
		Dependencies     map[string]string `yaml:"dependencies"`
		DependenciesMeta map[string]struct {
			Optional bool `yaml:"optional"`
		} `yaml:"dependenciesMeta"`
		LinkType string `yaml:"linkType"`
	}
	if err := yaml.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("yarn.lock: %w", err)
	}
	var out []*yarnEntry
	for k, v := range raw {
		if k == "__metadata" {
			continue
		}
		if v.LinkType == "soft" {
			for _, s := range strings.Split(k, ",") {
				soft[strings.TrimSpace(s)] = true
			}
			continue
		}
		e := &yarnEntry{version: v.Version, resolved: berrySource(v.Resolution), deps: map[string]string{}, optional: map[string]bool{}}
		for _, s := range strings.Split(k, ",") {
			e.specs = append(e.specs, strings.TrimSpace(s))
		}
		for n, r := range v.Dependencies {
			e.deps[n] = r
			e.optional[n] = v.DependenciesMeta[n].Optional
		}
		out = append(out, e)
	}
	return out, nil
}
