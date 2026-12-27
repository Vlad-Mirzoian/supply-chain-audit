// Package npm is the npm ecosystem plugin: lockfile parsers, SemVer
// semantics, registry client and resolution without a lockfile.
package npm

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/Masterminds/semver/v3"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// manifest is the subset of package.json used by the suite.
type manifest struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Scripts              map[string]string `json:"scripts"`
	Workspaces           json.RawMessage   `json:"workspaces"`
	Resolutions          map[string]string `json:"resolutions"` // yarn
	members              []*manifest
	dir                  string   // of a workspace member, relative to the project
	notes                []string // for the graph
}

func readManifest(dir string) (*manifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return nil, err
	}
	var m manifest
	odd, err := common.DecodeJSON(b, &m)
	if err != nil {
		return nil, fmt.Errorf("package.json: %w", err)
	}
	if len(odd) > 0 {
		m.notes = append(m.notes, common.KeyNote("package.json", odd))
	}
	if m.Name == "" {
		m.Name = common.DirName(dir)
	}
	if m.Version == "" {
		m.Version = "0.0.0"
	}
	// workspace members (yarn and npm "workspaces" field)
	var pats []string
	if json.Unmarshal(m.Workspaces, &pats) != nil {
		var obj struct {
			Packages []string `json:"packages"`
		}
		if _, err := common.DecodeJSON(m.Workspaces, &obj); err == nil {
			pats = obj.Packages
		}
	}
	for _, pat := range pats {
		dirs, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, d := range dirs {
			if b, err := os.ReadFile(filepath.Join(d, "package.json")); err == nil {
				var wm manifest
				if _, err := common.DecodeJSON(b, &wm); err == nil {
					if rel, err := filepath.Rel(dir, d); err == nil {
						wm.dir = filepath.ToSlash(rel)
					}
					m.members = append(m.members, &wm)
				}
			}
		}
	}
	return &m, nil
}

func rootComponent(m *manifest) *model.Component {
	ns, n := model.SplitNPMName(m.Name)
	c := model.NewComponent(model.NPM, ns, n, m.Version)
	c.Source = "package.json"
	return c
}

func npmComponent(name, version string) *model.Component {
	ns, n := model.SplitNPMName(name)
	return model.NewComponent(model.NPM, ns, n, version)
}

// addNode adds a lockfile entry to the graph. The same name and version can
// appear at several paths of a lockfile (nested copies, bundled copies
// without hash or URL); the copies are merged independently of the order in
// which the lockfile is read: all hashes are kept, a download location
// outside the registry wins over the registry, so that M3 checks it, the
// license is chosen by text order, and one required copy makes the component
// a required one.
func addNode(g *model.Graph, c *model.Component) *model.Component {
	n := g.AddNode(c)
	if n == c {
		return n
	}
	for _, h := range c.Integrity {
		if !slices.Contains(n.Integrity, h) {
			n.Integrity = append(n.Integrity, h)
		}
	}
	slices.Sort(n.Integrity)
	if betterSource(c.Resolved, n.Resolved) {
		n.Resolved = c.Resolved
	}
	n.Extraneous = n.Extraneous && c.Extraneous
	// a copy with a wrong lockfile scope marks the merged node
	if c.LockScope != "" && (n.LockScope == "" || c.ScopeVia < n.ScopeVia) {
		n.LockScope, n.ScopeVia = c.LockScope, c.ScopeVia
	}
	// copies may spell the license differently ("MIT/X11", "MIT OR X11")
	if a, b := strings.Join(n.Licenses, "\n"), strings.Join(c.Licenses, "\n"); b != "" && (a == "" || b < a) {
		n.Licenses = c.Licenses
	}
	return n
}

// addScoped adds a lockfile entry whose scope is known; the strongest scope of
// the copies is the scope of the component.
func addScoped(g *model.Graph, c *model.Component) *model.Component {
	n := addNode(g, c)
	n.Scope = minScope(n.Scope, c.Scope)
	return n
}

// betterSource orders the download locations of merged copies: a recorded
// location beats none, one outside the registry beats the registry, and the
// text order decides between equals.
func betterSource(a, b string) bool {
	switch {
	case a == "" || a == b:
		return false
	case b == "":
		return true
	case OnRegistry(a) != OnRegistry(b):
		return !OnRegistry(a)
	}
	return a < b
}

// OnRegistry reports whether a lockfile URL points to the public registry.
func OnRegistry(u string) bool {
	for _, b := range []string{Registry + "/", "https://registry.npmjs.org/", "https://registry.yarnpkg.com/"} {
		if strings.HasPrefix(u, b) {
			return true
		}
	}
	return false
}

// sourceSpec reports whether a lockfile version field names a download
// source instead of a version (npm v1 "git+https://...#sha", "file:../x").
func sourceSpec(v string) bool {
	return strings.Contains(v, ":") && !strings.HasPrefix(v, "npm:")
}

func devIf(m map[string]string, include bool) map[string]string {
	if include {
		return m
	}
	return nil
}

// pruneUnreachable keeps only nodes reachable from the root. In
// package-lock.json the extraneous entries are attached to the root before
// (attachExtraneous), so what is pruned here are the entries outside the
// selected scopes (development dependencies with --runtime-only) and, in
// yarn.lock, entries that yarn does not install because nothing resolves to
// them.
func pruneUnreachable(g *model.Graph) {
	var stale []string
	for id, c := range g.Nodes {
		if c.Depth < 0 {
			stale = append(stale, id)
		}
	}
	if len(stale) == 0 {
		return
	}
	sort.Strings(stale)
	for _, id := range stale {
		delete(g.Nodes, id)
		delete(g.Out, id)
	}
	g.Notes = append(g.Notes, fmt.Sprintf("lockfile contains %d entries not reachable from the selected dependencies (outside the selected scopes or not installed)", len(stale)))
}

// missingDeps collects dependencies that a lockfile should lock but has no
// entry for. npm ci, yarn --frozen-lockfile and pnpm --frozen-lockfile refuse
// such a lockfile; ssca cannot see what would be installed instead, so the
// analysis is incomplete. Optional dependencies may be missing (lockfiles
// written on one platform can leave out the packages of another one), and
// peer dependencies are not checked.
//
// The same holds for a direct dependency that the lockfile locks outside the
// range of package.json (npm ci: "package.json and package-lock.json are not
// in sync"; pnpm --frozen-lockfile compares the specifiers) and for a link
// entry that points to nothing the lockfile describes.
type missingDeps struct {
	file  string
	seen  map[string]bool
	wrong map[string]bool
	links map[string]bool
}

func newMissing(file string) *missingDeps {
	return &missingDeps{file: file, seen: map[string]bool{}, wrong: map[string]bool{}, links: map[string]bool{}}
}

func (md *missingDeps) add(name, rng, from string) {
	md.seen[name+"@"+rng+" (required by "+from+")"] = true
}

// checkManifest compares package.json with the lockfile: every dependency that
// it declares must be locked, optional ones excepted, and inside the declared
// range. locked returns the version that the lockfile gives the project for a
// name; an empty version (a link, a folder) is not compared.
func (md *missingDeps) checkManifest(m *manifest, includeDev bool, locked func(name string) (version string, ok bool)) {
	dev := devIf(m.DevDependencies, includeDev)
	for _, l := range []map[string]string{m.Dependencies, dev} {
		for _, n := range sortedKeys(l) {
			_, optional := m.OptionalDependencies[n]
			if _, ok := locked(n); !ok && !optional {
				md.add(n, l[n], "package.json")
			}
		}
	}
	for _, l := range []map[string]string{m.Dependencies, m.OptionalDependencies, dev} {
		for _, n := range sortedKeys(l) {
			if v, ok := locked(n); ok && v != "" {
				md.checkRange(n, l[n], v)
			}
		}
	}
}

// checkRange records a direct dependency whose locked version is outside the
// SemVer range of package.json. Tags, aliases, git, file, link and workspace
// references, URLs and GitHub shorthands are not ranges and are not checked.
func (md *missingDeps) checkRange(name, rng, locked string) {
	r := strings.TrimSpace(rng)
	if r == "" || r == "*" || strings.EqualFold(r, "x") || strings.ContainsAny(r, ":/#") {
		return
	}
	if _, err := semver.NewConstraint(r); err != nil {
		return
	}
	if !Satisfies(locked, r) {
		md.wrong[fmt.Sprintf("%s@%s (package.json: %s)", name, locked, r)] = true
	}
}

// checkSpecifier records a direct dependency whose specifier in the pnpm
// lockfile differs from package.json.
func (md *missingDeps) checkSpecifier(name, spec, locked string) {
	if locked != "" && strings.TrimSpace(spec) != strings.TrimSpace(locked) {
		md.wrong[fmt.Sprintf("%s (lockfile: %s, package.json: %s)", name, locked, spec)] = true
	}
}

func (md *missingDeps) badLink(path, target, name string) {
	k := path + " -> " + target
	switch {
	case target == "":
		k = path + " (no target)"
	case name != "":
		k += " (package " + name + ")"
	}
	md.links[k] = true
}

func (md *missingDeps) report(g *model.Graph) {
	list := func(m map[string]bool) string {
		l := make([]string, 0, len(m))
		for k := range m {
			l = append(l, k)
		}
		sort.Strings(l)
		more := ""
		if len(l) > 5 {
			more = fmt.Sprintf(", … %d more", len(l)-5)
			l = l[:5]
		}
		return strings.Join(l, ", ") + more
	}
	count := func(n int, one, many string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", n, many)
	}
	if len(md.seen) > 0 {
		g.Incomplete = append(g.Incomplete, fmt.Sprintf("%s is out of sync: %s no lockfile entry: %s",
			md.file, count(len(md.seen), "required dependency has", "required dependencies have"), list(md.seen)))
	}
	if len(md.wrong) > 0 {
		g.Incomplete = append(g.Incomplete, fmt.Sprintf("%s is out of sync: %s not locked as package.json requires: %s",
			md.file, count(len(md.wrong), "direct dependency is", "direct dependencies are"), list(md.wrong)))
	}
	if len(md.links) > 0 {
		g.Incomplete = append(g.Incomplete, fmt.Sprintf("%s: %s to a folder that the lockfile does not describe, so the linked code is not analysed: %s",
			md.file, count(len(md.links), "link entry points", "link entries point"), list(md.links)))
	}
}

// sortedKeys returns the keys of a map in order. The parsers read the maps of
// a lockfile in this order, so that every run gives the same graph.
func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

func minScope(a, b model.Scope) model.Scope {
	if model.ScopeRank(b) < model.ScopeRank(a) {
		return b
	}
	return a
}
