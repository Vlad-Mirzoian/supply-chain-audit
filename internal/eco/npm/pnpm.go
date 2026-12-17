package npm

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

type pnpmDepRef struct {
	Specifier string `yaml:"specifier"`
	Version   string `yaml:"version"`
}

type pnpmImporter struct {
	Dependencies         map[string]yaml.Node `yaml:"dependencies"`
	DevDependencies      map[string]yaml.Node `yaml:"devDependencies"`
	OptionalDependencies map[string]yaml.Node `yaml:"optionalDependencies"`
}

type pnpmPkg struct {
	Resolution struct {
		Integrity string `yaml:"integrity"`
		Tarball   string `yaml:"tarball"`
		Repo      string `yaml:"repo"`      // type: git
		Commit    string `yaml:"commit"`    // type: git
		Directory string `yaml:"directory"` // type: directory
	} `yaml:"resolution"`
	Name                 string            `yaml:"name"`
	Version              string            `yaml:"version"`
	Dev                  *bool             `yaml:"dev"`
	Optional             bool              `yaml:"optional"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

type pnpmLock struct {
	LockfileVersion any                     `yaml:"lockfileVersion"`
	Overrides       map[string]string       `yaml:"overrides"`
	Importers       map[string]pnpmImporter `yaml:"importers"`
	pnpmImporter    `yaml:",inline"`
	Packages        map[string]pnpmPkg `yaml:"packages"`
	Snapshots       map[string]pnpmPkg `yaml:"snapshots"`
}

func depVersion(n yaml.Node) string {
	if n.Kind == yaml.ScalarNode {
		return n.Value
	}
	var r pnpmDepRef
	_ = n.Decode(&r)
	return r.Version
}

// overrideTarget returns the package that a pnpm override selector names:
// "a", "@s/a", "a@<2", "parent>a", "parent@1>@s/a@^3" -> the last name.
func overrideTarget(sel string) string {
	// a ">" that separates parent and child is followed by a name, one in a
	// version range (">=1", "> 2") by "=", a digit or a space
	for i := len(sel) - 2; i >= 0; i-- {
		if c := sel[i+1]; sel[i] == '>' && c != '=' && c != ' ' && (c < '0' || c > '9') {
			sel = sel[i+1:]
			break
		}
	}
	if i := strings.Index(sel[min(1, len(sel)):], "@"); i >= 0 {
		sel = sel[:i+min(1, len(sel))]
	}
	return strings.TrimSpace(sel)
}

// depSpecifier returns the specifier that pnpm recorded for a dependency of
// an importer (lockfile 6 and later; older lockfiles keep it elsewhere and
// give "").
func depSpecifier(n yaml.Node) string {
	if n.Kind != yaml.MappingNode {
		return ""
	}
	var r pnpmDepRef
	_ = n.Decode(&r)
	return r.Specifier
}

// stripPeers turns "1.2.3(react@18.2.0)" into "1.2.3".
func stripPeers(v string) string {
	if i := strings.Index(v, "("); i >= 0 {
		return v[:i]
	}
	return v
}

func parsePnpmLock(file string, m *manifest, includeDev bool) (*model.Graph, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	// pnpm 10+ writes two YAML documents: the lockfile of pnpm itself and the
	// project lockfile. All documents are merged; the last one wins.
	lf := pnpmLock{Importers: map[string]pnpmImporter{}, Packages: map[string]pnpmPkg{}, Snapshots: map[string]pnpmPkg{}}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var doc pnpmLock
		if err := dec.Decode(&doc); err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("pnpm-lock.yaml: %w", err)
		}
		if doc.LockfileVersion != nil {
			lf.LockfileVersion = doc.LockfileVersion
		}
		for k, v := range doc.Importers {
			lf.Importers[k] = v
		}
		for k, v := range doc.Overrides {
			if lf.Overrides == nil {
				lf.Overrides = map[string]string{}
			}
			lf.Overrides[k] = v
		}
		for k, v := range doc.Packages {
			lf.Packages[k] = v
		}
		for k, v := range doc.Snapshots {
			lf.Snapshots[k] = v
		}
		if len(doc.Dependencies)+len(doc.DevDependencies)+len(doc.OptionalDependencies) > 0 {
			lf.pnpmImporter = doc.pnpmImporter
		}
	}
	major := 5
	if s := fmt.Sprint(lf.LockfileVersion); s != "" {
		fmt.Sscanf(strings.Trim(s, "'"), "%d", &major)
	}
	g := model.NewGraph(rootComponent(m))
	g.Inputs = []string{filepath.Base(file)}

	// key for a dependency reference
	keyOf := func(name, ver string) string {
		if strings.HasPrefix(ver, "link:") || strings.HasPrefix(ver, "file:") {
			return ""
		}
		if strings.HasPrefix(ver, "/") { // already a key (v5/v6 alias)
			return ver
		}
		switch {
		case major >= 9:
			if strings.LastIndex(stripPeers(ver), "@") > 0 { // alias "real@1.0.0"
				return ver
			}
			return name + "@" + ver
		case major == 6:
			return "/" + name + "@" + ver
		default:
			return "/" + name + "/" + ver
		}
	}
	parseKey := func(k string) (string, string) {
		k = strings.TrimPrefix(k, "/")
		k = stripPeers(k)
		if major >= 6 {
			i := strings.LastIndex(k, "@")
			if i > 0 {
				return k[:i], k[i+1:]
			}
		}
		i := strings.LastIndex(k, "/")
		if i > 0 {
			return k[:i], k[i+1:]
		}
		return k, ""
	}
	pkgInfo := func(k string) (pnpmPkg, pnpmPkg) {
		base := k
		if major >= 9 {
			base = stripPeers(k)
		}
		p := lf.Packages[base]
		s, ok := lf.Snapshots[k]
		if !ok {
			s = lf.Packages[k]
		}
		return p, s
	}
	ids := map[string]string{}
	node := func(k string) string {
		if id, ok := ids[k]; ok {
			return id
		}
		p, _ := pkgInfo(k)
		name, ver := parseKey(k)
		if p.Name != "" {
			name = p.Name
		}
		if p.Version != "" {
			ver = p.Version
		}
		c := npmComponent(name, ver)
		c.Source = "pnpm-lock.yaml"
		switch r := p.Resolution; {
		case r.Tarball != "":
			c.Resolved = r.Tarball
		case r.Repo != "":
			c.Resolved = "git+" + r.Repo + "#" + r.Commit
		case r.Directory != "":
			c.Resolved = "file:" + r.Directory
		}
		if p.Resolution.Integrity != "" {
			c.Integrity = []string{p.Resolution.Integrity}
		}
		if p.Dev != nil && *p.Dev {
			c.Scope = model.ScopeDev
		}
		id := addNode(g, c).PURL
		ids[k] = id
		return id
	}
	var q []string
	importers := lf.Importers
	if len(importers) == 0 {
		importers = map[string]pnpmImporter{".": lf.pnpmImporter}
	}
	md := newMissing("pnpm-lock.yaml")
	overridden := map[string]bool{}
	for k := range lf.Overrides {
		overridden[overrideTarget(k)] = true
	}
	// package.json must agree with the project's importer
	if root, ok := importers["."]; ok {
		for _, l := range []map[string]string{m.Dependencies, devIf(m.DevDependencies, includeDev)} {
			for _, n := range sortedKeys(l) {
				ra, a := root.Dependencies[n]
				rb, b := root.DevDependencies[n]
				rc, c := root.OptionalDependencies[n]
				_, opt := m.OptionalDependencies[n]
				if !a && !b && !c && !opt {
					md.add(n, l[n], "package.json")
				}
				for _, x := range []struct {
					n  yaml.Node
					ok bool
				}{{ra, a}, {rb, b}, {rc, c}} {
					// pnpm writes the specifier of an override ("overrides"
					// of package.json or pnpm-workspace.yaml) and records the
					// overrides in the lockfile, which keeps it in sync
					if x.ok && !overridden[n] {
						md.checkSpecifier(n, l[n], depSpecifier(x.n))
					}
				}
			}
		}
	}
	for _, imp := range importers {
		lists := []struct {
			m map[string]yaml.Node
			s model.Scope
		}{{imp.Dependencies, model.ScopeRuntime}, {imp.OptionalDependencies, model.ScopeOptional}}
		if includeDev {
			lists = append(lists, struct {
				m map[string]yaml.Node
				s model.Scope
			}{imp.DevDependencies, model.ScopeDev})
		}
		for _, l := range lists {
			for name, ref := range l.m {
				k := keyOf(name, depVersion(ref))
				if k == "" {
					continue
				}
				if !pnpmKnown(lf, k) {
					if l.s != model.ScopeOptional {
						md.add(name, depVersion(ref), "package.json")
					}
					continue
				}
				id := node(k)
				g.Nodes[id].Scope = minScope(g.Nodes[id].Scope, l.s)
				g.AddEdge(model.Edge{From: g.Root, To: id, Scope: l.s})
				q = append(q, k)
			}
		}
	}
	seen := map[string]bool{}
	for len(q) > 0 {
		k := q[0]
		q = q[1:]
		if seen[k] {
			continue
		}
		seen[k] = true
		_, s := pkgInfo(k)
		for i, deps := range []map[string]string{s.Dependencies, s.OptionalDependencies} {
			for name, ver := range deps {
				ck := keyOf(name, ver)
				if ck == "" {
					continue
				}
				if !pnpmKnown(lf, ck) {
					if i == 0 {
						md.add(name, ver, strings.TrimPrefix(node(k), "pkg:npm/"))
					}
					continue
				}
				g.AddEdge(model.Edge{From: node(k), To: node(ck)})
				q = append(q, ck)
			}
		}
	}
	md.report(g)
	g.PropagateScopes()
	g.ComputeDepths()
	return g, nil
}

func pnpmKnown(lf pnpmLock, k string) bool {
	if _, ok := lf.Snapshots[k]; ok {
		return true
	}
	if _, ok := lf.Packages[k]; ok {
		return true
	}
	_, ok := lf.Packages[stripPeers(k)]
	return ok
}
