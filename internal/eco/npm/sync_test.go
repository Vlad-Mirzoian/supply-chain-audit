package npm

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// project writes the files of a test project and loads its graph.
func project(t *testing.T, files map[string]string, includeDev bool) (*model.Graph, error) {
	t.Helper()
	dir := t.TempDir()
	for name, s := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return Plugin{}.Load(context.Background(), dir, common.Options{IncludeDev: includeDev})
}

// Scoped names contain a slash, like the instance paths of a v1 lockfile:
// a scoped package, the packages nested inside it and a scoped package
// nested inside another one must all be in the graph.
func TestLockV1ScopedPackages(t *testing.T) {
	g, err := project(t, map[string]string{
		"package.json": `{"name":"app","version":"1.0.0","dependencies":{"@babel/traverse":"7.23.0","lodash":"4.17.20"},"devDependencies":{"@types/node":"20.0.0"}}`,
		"package-lock.json": `{"name":"app","lockfileVersion":1,"requires":true,"dependencies":{
"@babel/traverse":{"version":"7.23.0","requires":{"debug":"^4.1.0","@babel/types":"^7.23.0"},"dependencies":{
  "debug":{"version":"4.3.4","requires":{"ms":"2.1.2"}},
  "@babel/types":{"version":"7.23.0"}}},
"@types/node":{"version":"20.0.0","dev":true},
"debug":{"version":"2.6.9","requires":{"ms":"2.0.0"}},
"lodash":{"version":"4.17.20"},
"ms":{"version":"2.1.2"}}}`,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]model.Scope{
		"pkg:npm/%40babel/traverse@7.23.0": model.ScopeRuntime, "pkg:npm/%40babel/types@7.23.0": model.ScopeRuntime,
		"pkg:npm/debug@4.3.4": model.ScopeRuntime, "pkg:npm/ms@2.1.2": model.ScopeRuntime,
		"pkg:npm/lodash@4.17.20": model.ScopeRuntime, "pkg:npm/%40types/node@20.0.0": model.ScopeDev,
	}
	for purl, s := range want {
		if c := g.Nodes[purl]; c == nil || c.Scope != s {
			t.Errorf("%s: %+v, want scope %s", purl, c, s)
		}
	}
	if len(g.Incomplete) != 0 {
		t.Errorf("incomplete: %v", g.Incomplete)
	}
	var to []string
	for _, e := range g.Out["pkg:npm/%40babel/traverse@7.23.0"] {
		to = append(to, e.To)
	}
	if strings.Join(to, " ") != "pkg:npm/%40babel/types@7.23.0 pkg:npm/debug@4.3.4" && strings.Join(to, " ") != "pkg:npm/debug@4.3.4 pkg:npm/%40babel/types@7.23.0" {
		t.Errorf("@babel/traverse edges %v, want the nested debug@4.3.4 and @babel/types", to)
	}
}

// A lockfile that lacks an entry for a required dependency (declared in
// package.json or by a locked package) is out of sync: the analysis is
// incomplete. Missing optional and peer dependencies are allowed.
func TestLockfileOutOfSync(t *testing.T) {
	const pj = `{"name":"app","version":"1.0.0","dependencies":{"a":"^1"},"optionalDependencies":{"o":"^1"},"devDependencies":{"d":"^1"}}`
	cases := []struct {
		name  string
		files map[string]string
		dev   bool
		want  string // expected part of the incomplete note, "" = in sync
		err   string // expected parse error
	}{
		{"v3 in sync", map[string]string{"package.json": pj, "package-lock.json": `{"lockfileVersion":3,"packages":{
"":{"dependencies":{"a":"^1"},"optionalDependencies":{"o":"^1"},"devDependencies":{"d":"^1"}},
"node_modules/a":{"version":"1.0.0","dependencies":{"b":"^1"},"optionalDependencies":{"fsx":"^1"},"peerDependencies":{"react":"*"}},
"node_modules/b":{"version":"1.0.0"},
"node_modules/d":{"version":"1.0.0","dev":true}}}`}, true, "", ""},
		{"v3 direct missing", map[string]string{"package.json": pj, "package-lock.json": `{"lockfileVersion":3,"packages":{
"":{"dependencies":{"a":"^1"}},"node_modules/d":{"version":"1.0.0","dev":true}}}`}, true, "a@^1 (required by package.json)", ""},
		{"v3 removed from root entry", map[string]string{"package.json": pj, "package-lock.json": `{"lockfileVersion":3,"packages":{
"":{},"node_modules/d":{"version":"1.0.0","dev":true}}}`}, true, "a@^1 (required by package.json)", ""},
		{"v3 transitive missing", map[string]string{"package.json": pj, "package-lock.json": `{"lockfileVersion":3,"packages":{
"":{"dependencies":{"a":"^1"},"devDependencies":{"d":"^1"}},
"node_modules/a":{"version":"1.0.0","dependencies":{"b":"^1"}},
"node_modules/d":{"version":"1.0.0","dev":true}}}`}, true, "b@^1 (required by a@1.0.0)", ""},
		{"v3 dev missing, runtime only", map[string]string{"package.json": pj, "package-lock.json": `{"lockfileVersion":3,"packages":{
"":{"dependencies":{"a":"^1"}},"node_modules/a":{"version":"1.0.0"}}}`}, false, "", ""},
		{"v3 dev missing", map[string]string{"package.json": pj, "package-lock.json": `{"lockfileVersion":3,"packages":{
"":{"dependencies":{"a":"^1"}},"node_modules/a":{"version":"1.0.0"}}}`}, true, "d@^1 (required by package.json)", ""},
		{"v1 direct missing", map[string]string{"package.json": pj, "package-lock.json": `{"lockfileVersion":1,"dependencies":{
"d":{"version":"1.0.0","dev":true}}}`}, true, "a@^1 (required by package.json)", ""},
		{"v1 transitive missing", map[string]string{"package.json": pj, "package-lock.json": `{"lockfileVersion":1,"dependencies":{
"a":{"version":"1.0.0","requires":{"b":"^1"}},"d":{"version":"1.0.0","dev":true}}}`}, true, "b@^1 (required by a@1.0.0)", ""},
		{"yarn in sync", map[string]string{"package.json": pj, "yarn.lock": "# yarn lockfile v1\n\na@^1:\n  version \"1.0.0\"\n  dependencies:\n    b \"^1\"\n  optionalDependencies:\n    fsx \"^1\"\n\nb@^1:\n  version \"1.0.0\"\n\nd@^1:\n  version \"1.0.0\"\n"}, true, "", ""},
		{"yarn missing", map[string]string{"package.json": pj, "yarn.lock": "# yarn lockfile v1\n\na@^1:\n  version \"1.0.0\"\n  dependencies:\n    b \"^1\"\n\nd@^1:\n  version \"1.0.0\"\n"}, true, "b@^1 (required by a@1.0.0)", ""},
		{"yarn not a lockfile", map[string]string{"package.json": pj, "yarn.lock": "garbage: [\n  {{{\n"}, true, "", "not a yarn lockfile entry"},
		{"yarn entry without version", map[string]string{"package.json": pj, "yarn.lock": "a@^1:\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz\"\n"}, true, "", "has no version"},
		{"pnpm in sync", map[string]string{"package.json": pj, "pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: {specifier: ^1, version: 1.0.0}
    devDependencies:
      d: {specifier: ^1, version: 1.0.0}
    optionalDependencies:
      o: {specifier: ^1, version: 1.0.0}
packages:
  a@1.0.0: {resolution: {integrity: sha512-AA==}}
  b@1.0.0: {resolution: {integrity: sha512-BB==}}
  d@1.0.0: {resolution: {integrity: sha512-DD==}}
snapshots:
  a@1.0.0:
    dependencies: {b: 1.0.0}
    optionalDependencies: {fsx: 1.0.0}
  b@1.0.0: {}
  d@1.0.0: {}
`}, true, "", ""},
		{"pnpm not in importer", map[string]string{"package.json": pj, "pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      d: {specifier: ^1, version: 1.0.0}
packages:
  d@1.0.0: {resolution: {integrity: sha512-DD==}}
snapshots:
  d@1.0.0: {}
`}, true, "a@^1 (required by package.json)", ""},
		{"pnpm transitive missing", map[string]string{"package.json": pj, "pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: {specifier: ^1, version: 1.0.0}
    devDependencies:
      d: {specifier: ^1, version: 1.0.0}
packages:
  a@1.0.0: {resolution: {integrity: sha512-AA==}}
  d@1.0.0: {resolution: {integrity: sha512-DD==}}
snapshots:
  a@1.0.0:
    dependencies: {b: 1.0.0}
  d@1.0.0: {}
`}, true, "b@1.0.0 (required by a@1.0.0)", ""},
	}
	for _, tc := range cases {
		g, err := project(t, tc.files, tc.dev)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: error %v, want %q", tc.name, err, tc.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		got := strings.Join(g.Incomplete, "; ")
		switch {
		case tc.want == "" && got != "":
			t.Errorf("%s: incomplete %q, want none", tc.name, got)
		case tc.want != "" && !(strings.Contains(got, "out of sync") && strings.Contains(got, tc.want)):
			t.Errorf("%s: incomplete %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Node.js looks for a dependency in the node_modules folder of every parent
// folder; a workspace nested in another one (apps/desktop/native) finds the
// packages installed in apps/desktop/node_modules.
func TestNestedWorkspaceResolution(t *testing.T) {
	g, err := project(t, map[string]string{
		"package.json": `{"name":"mono","version":"1.0.0","workspaces":["apps/desktop","apps/desktop/native"]}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{
"":{"workspaces":["apps/desktop","apps/desktop/native"]},
"apps/desktop":{"name":"desktop","version":"1.0.0","dependencies":{"x":"^2"}},
"apps/desktop/native":{"name":"native","version":"0.1.0","dependencies":{"x":"^2"}},
"apps/desktop/node_modules/x":{"version":"2.0.0"},
"node_modules/x":{"version":"1.0.0"},
"node_modules/desktop":{"resolved":"apps/desktop","link":true},
"node_modules/native":{"resolved":"apps/desktop/native","link":true}}}`,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	// both workspaces resolve x to apps/desktop/node_modules; the hoisted
	// x@1.0.0 is required by nothing (npm ci installs it: extraneous)
	if x2, x1 := g.Nodes["pkg:npm/x@2.0.0"], g.Nodes["pkg:npm/x@1.0.0"]; x2 == nil || x2.Extraneous || x1 == nil || !x1.Extraneous {
		t.Errorf("nodes %v, want x@2.0.0 (apps/desktop/node_modules) and x@1.0.0 extraneous", keys(g))
	}
	if len(g.Incomplete) != 0 {
		t.Errorf("incomplete: %v", g.Incomplete)
	}
}

// yarn "resolutions" replace the range of a dependency, and yarn 4 catalogs
// take it from .yarnrc.yml; the lockfile records the replacement.
// Three details of yarn 4 lockfiles seen in joplin: a resolution that
// replaces every version of a package by a patched one, whose lockfile key
// carries the locator of the workspace; a range with a trailing space; a
// resolution that replaces a dependency by a local link; and (storybook) a
// resolution key with the protocol ("ue@npm:^14.6.8").
func TestYarnResolutionToPatch(t *testing.T) {
	lock := `__metadata:
  version: 8

"a@npm:^1":
  version: 1.0.0
  resolution: "a@npm:1.0.0"
  dependencies:
    nanoid: "npm:^3.3.11"
    p-limit: "npm:^3.1.0 "
    sharp: "npm:^0.34.5"
  linkType: hard

"p-limit@npm:^3.0.2, p-limit@npm:^3.1.0, p-limit@npm:^3.1.0 ":
  version: 3.1.0
  resolution: "p-limit@npm:3.1.0"
  linkType: hard

"sharp@link:./.yarn/empty-package/::locator=app%40workspace%3A.":
  version: 0.0.0-use.local
  resolution: "sharp@link:./.yarn/empty-package/::locator=app%40workspace%3A."
  languageName: node
  linkType: soft

"nanoid@npm:3.3.7":
  version: 3.3.7
  resolution: "nanoid@npm:3.3.7"
  linkType: hard

"ue@npm:14.6.8":
  version: 14.6.8
  resolution: "ue@npm:14.6.8"
  linkType: hard

"ue@patch:ue@npm%3A14.6.8#~/.yarn/patches/ue-npm-14.6.8-5f12b4535c.patch":
  version: 14.6.8
  resolution: "ue@patch:ue@npm%3A14.6.8#~/.yarn/patches/ue-npm-14.6.8-5f12b4535c.patch::version=14.6.8&hash=2"
  linkType: hard

"nanoid@patch:nanoid@npm%3A3.3.7#./.yarn/patches/nanoid-npm-3.3.7-98824ba130.patch::locator=app%40workspace%3A.":
  version: 3.3.7
  resolution: "nanoid@patch:nanoid@npm%3A3.3.7#./.yarn/patches/nanoid-npm-3.3.7-98824ba130.patch::version=3.3.7&hash=1&locator=app%40workspace%3A."
  linkType: hard
`
	pj := `{"name":"app","version":"1.0.0","dependencies":{"a":"^1","nanoid":"3.3.11","ue":"^14.6.8"},
"resolutions":{"nanoid":"patch:nanoid@npm%3A3.3.7#./.yarn/patches/nanoid-npm-3.3.7-98824ba130.patch","a/sharp":"link:./.yarn/empty-package/",
"ue@npm:^14.6.8":"patch:ue@npm%3A14.6.8#~/.yarn/patches/ue-npm-14.6.8-5f12b4535c.patch"}}`
	g, err := project(t, map[string]string{"package.json": pj, "yarn.lock": lock}, true)
	if err != nil {
		t.Fatal(err)
	}
	if g.Nodes["pkg:npm/nanoid@3.3.7"] == nil || g.Nodes["pkg:npm/a@1.0.0"] == nil || g.Nodes["pkg:npm/p-limit@3.1.0"] == nil || g.Nodes["pkg:npm/ue@14.6.8"] == nil {
		t.Errorf("nodes %v", keys(g))
	}
	if len(g.Incomplete) != 0 {
		t.Errorf("incomplete: %v", g.Incomplete)
	}
}

func TestYarnResolutionsAndCatalogs(t *testing.T) {
	lock := `__metadata:
  version: 8

"a@npm:^1":
  version: 1.0.0
  resolution: "a@npm:1.0.0"
  dependencies:
    core: "npm:^7.0.0"
    old: "npm:^1.0.0"
  linkType: hard

"core@npm:7.29.7":
  version: 7.29.7
  resolution: "core@npm:7.29.7"
  linkType: hard

"old@npm:2.0.0":
  version: 2.0.0
  resolution: "old@npm:2.0.0"
  linkType: hard

"vitest@npm:^4.0.18":
  version: 4.0.18
  resolution: "vitest@npm:4.0.18"
  linkType: hard

"tool@npm:^3":
  version: 3.1.0
  resolution: "tool@npm:3.1.0"
  linkType: hard

"tool@npm:^2":
  version: 2.5.0
  resolution: "tool@npm:2.5.0"
  linkType: hard
`
	pj := `{"name":"app","version":"1.0.0","dependencies":{"a":"^1"},"devDependencies":{"vitest":"catalog:","tool":"catalog:build"},
"resolutions":{"core":"7.29.7","old@^1.0.0":"2.0.0"}}`
	g, err := project(t, map[string]string{"package.json": pj, "yarn.lock": lock,
		".yarnrc.yml": "catalogs:\n  build:\n    tool: ^3\n"}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"pkg:npm/core@7.29.7", "pkg:npm/old@2.0.0", "pkg:npm/vitest@4.0.18", "pkg:npm/tool@3.1.0"} {
		if g.Nodes[p] == nil {
			t.Errorf("%s missing; nodes %v", p, keys(g))
		}
	}
	if len(g.Incomplete) != 0 {
		t.Errorf("incomplete: %v", g.Incomplete)
	}
	// a catalog that cannot be read and several candidates: not analysed
	g, err = project(t, map[string]string{"package.json": pj, "yarn.lock": lock}, true)
	if err != nil {
		t.Fatal(err)
	}
	if g.Nodes["pkg:npm/vitest@4.0.18"] == nil || !strings.Contains(strings.Join(g.Incomplete, ";"), "tool@catalog:build") {
		t.Errorf("without .yarnrc.yml: nodes %v, incomplete %v", keys(g), g.Incomplete)
	}
}

func keys(g *model.Graph) []string {
	var out []string
	for k := range g.Nodes {
		out = append(out, k)
	}
	return out
}

// npm builds the project node from package.json and only compares it with the
// root entry of package-lock.json. A root entry that is missing or does not
// list a dependency of package.json must not drop that dependency (it was
// 0 components and a clean result before), a dependency listed only in the
// root entry does not become a dependency of the project (its entry x is
// required by nothing; npm ci installs it anyway, so it is kept as an
// extraneous entry in every case), and an entry without a version cannot be
// identified, so the analysis is incomplete.
func TestRootEntryFromPackageJSON(t *testing.T) {
	const pj = `{"name":"app","version":"1.0.0","dependencies":{"a":"^1","b":"^1"}}`
	const pkgs = `"node_modules/a":{"version":"1.0.0","dependencies":{"c":"^1"}},
"node_modules/b":{"version":"1.0.0"},"node_modules/c":{"version":"1.0.0"},"node_modules/x":{"version":"1.0.0"}`
	cases := []struct {
		name, root, want, note string
	}{
		{"no root entry", ``, "a@1.0.0 b@1.0.0 c@1.0.0 x@1.0.0", "has no entry for the project"},
		{"root entry without b", `"":{"dependencies":{"a":"^1"}},`, "a@1.0.0 b@1.0.0 c@1.0.0 x@1.0.0", "+b"},
		{"root entry with x", `"":{"dependencies":{"a":"^1","b":"^1","x":"^1"}},`, "a@1.0.0 b@1.0.0 c@1.0.0 x@1.0.0", "-x"},
		{"same", `"":{"dependencies":{"a":"^1","b":"^1"}},`, "a@1.0.0 b@1.0.0 c@1.0.0 x@1.0.0", ""},
	}
	for _, tc := range cases {
		g, err := project(t, map[string]string{"package.json": pj,
			"package-lock.json": `{"lockfileVersion":3,"packages":{` + tc.root + pkgs + `}}`}, true)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var names []string
		for _, c := range g.Components() {
			names = append(names, c.Name+"@"+c.Version)
		}
		sort.Strings(names)
		if got := strings.Join(names, " "); got != tc.want || len(g.Incomplete) != 0 {
			t.Errorf("%s: components %q incomplete %v, want %q and complete", tc.name, got, g.Incomplete, tc.want)
		}
		notes := strings.Join(g.Notes, " | ")
		if tc.note != "" && !strings.Contains(notes, tc.note) || tc.note == "" && strings.Contains(notes, "package.json") {
			t.Errorf("%s: notes %q, want %q", tc.name, notes, tc.note)
		}
	}
	g, err := project(t, map[string]string{"package.json": pj, "package-lock.json": `{"lockfileVersion":3,"packages":{
"":{"dependencies":{"a":"^1","b":"^1"}},"node_modules/a":{"version":"1.0.0"},"node_modules/b":{"resolved":"https://registry.npmjs.org/b/-/b-1.0.0.tgz"}}}`}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Incomplete) != 1 || !strings.Contains(g.Incomplete[0], "1 entry without a version was not analysed: node_modules/b") {
		t.Errorf("incomplete %v, want the entry without a version", g.Incomplete)
	}
}

// A direct dependency locked outside the range of package.json, a pnpm
// specifier that differs from package.json and a link entry that points to
// nothing the lockfile describes make the analysis incomplete (npm ci and
// pnpm --frozen-lockfile refuse such lockfiles); tags, aliases, git
// references and links to workspaces of the same name are accepted.
func TestLockfileRangesAndLinks(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  string // expected part of the incomplete note, "" = none
	}{
		{"v3 in range, tag, alias, git, workspace", map[string]string{
			"package.json": `{"name":"app","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"a":"^1.2.0","t":"latest","al":"npm:real@^2","g":"github:u/r#v1","w":"*"}}`,
			"package-lock.json": `{"lockfileVersion":3,"packages":{
"":{"workspaces":["packages/*"],"dependencies":{"a":"^1.2.0","t":"latest","al":"npm:real@^2","g":"github:u/r#v1","w":"*"}},
"packages/w":{"name":"w","version":"0.1.0"},
"node_modules/w":{"resolved":"packages/w","link":true},
"node_modules/a":{"version":"1.4.0"},
"node_modules/t":{"version":"3.0.0"},
"node_modules/al":{"name":"real","version":"2.1.0"},
"node_modules/g":{"version":"1.0.0","resolved":"git+ssh://git@github.com/u/r.git#abc"}}}`}, ""},
		{"v3 out of range", map[string]string{
			"package.json":      `{"name":"app","version":"1.0.0","dependencies":{"lodash":"^4.17.21"}}`,
			"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"^4.17.21"}},"node_modules/lodash":{"version":"4.17.15"}}}`},
			"lodash@4.17.15 (package.json: ^4.17.21)"},
		{"v1 out of range", map[string]string{
			"package.json":      `{"name":"app","version":"1.0.0","dependencies":{"lodash":"^4.17.21"}}`,
			"package-lock.json": `{"lockfileVersion":1,"dependencies":{"lodash":{"version":"4.17.15"}}}`},
			"lodash@4.17.15 (package.json: ^4.17.21)"},
		{"link without target", map[string]string{
			"package.json":      `{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.15"}}`,
			"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"resolved":"../../evil","link":true}}}`},
			"node_modules/lodash -> ../../evil"},
		{"link to another package", map[string]string{
			"package.json": `{"name":"app","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"lodash":"*"}}`,
			"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"*"}},
"packages/evil":{"name":"evil","version":"1.0.0"},"node_modules/lodash":{"resolved":"packages/evil","link":true}}}`},
			"node_modules/lodash -> packages/evil (package evil)"},
		{"pnpm specifier differs", map[string]string{
			"package.json": `{"name":"app","version":"1.0.0","dependencies":{"a":"^1.2.0"}}`,
			"pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: {specifier: ^1.0.0, version: 1.0.0}
packages:
  a@1.0.0: {resolution: {integrity: sha512-AA==}}
snapshots:
  a@1.0.0: {}
`}, "a (lockfile: ^1.0.0, package.json: ^1.2.0)"},
		{"pnpm override", map[string]string{
			"package.json": `{"name":"app","version":"1.0.0","dependencies":{"a":"*","@s/b":"^1.0.0"}}`,
			"pnpm-lock.yaml": `lockfileVersion: '9.0'
overrides:
  a: ^2.0.0
  '@s/b@<2': ^2.0.0
importers:
  .:
    dependencies:
      a: {specifier: ^2.0.0, version: 2.0.0}
      '@s/b': {specifier: ^2.0.0, version: 2.0.0}
packages:
  a@2.0.0: {resolution: {integrity: sha512-AA==}}
  '@s/b@2.0.0': {resolution: {integrity: sha512-BB==}}
snapshots:
  a@2.0.0: {}
  '@s/b@2.0.0': {}
`}, ""},
	}
	for _, tc := range cases {
		g, err := project(t, tc.files, true)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		got := strings.Join(g.Incomplete, "; ")
		switch {
		case tc.want == "" && got != "":
			t.Errorf("%s: incomplete %q, want none", tc.name, got)
		case tc.want != "" && !strings.Contains(got, tc.want):
			t.Errorf("%s: incomplete %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestOverrideTarget(t *testing.T) {
	for sel, want := range map[string]string{"a": "a", "@s/a": "@s/a", "a@<2": "a", "@s/a@>=1 <2": "@s/a",
		"parent>a": "a", "mssql@12.7.0>tedious": "tedious", "p@1>@s/a@^3": "@s/a"} {
		if got := overrideTarget(sel); got != want {
			t.Errorf("overrideTarget(%q) = %q, want %q", sel, got, want)
		}
	}
}

// Copies of one version are one component. It is extraneous only if nothing
// requires any of the copies, whatever the order of the entries.
func TestExtraneousCopies(t *testing.T) {
	const pkg = `{"name":"app","version":"1.0.0","dependencies":{"b":"^1","x":"^1"}}`
	for name, lock := range map[string]string{
		"version 3": `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"b":"^1","x":"^1"}},
"node_modules/b":{"version":"1.0.0"},"node_modules/b/node_modules/x":{"version":"1.0.0"},"node_modules/x":{"version":"1.0.0"}}}`,
		"version 1": `{"name":"app","lockfileVersion":1,"dependencies":{"b":{"version":"1.0.0","dependencies":{"x":{"version":"1.0.0"}}},"x":{"version":"1.0.0"}}}`,
	} {
		for range 50 {
			g, err := project(t, map[string]string{"package.json": pkg, "package-lock.json": lock}, true)
			if err != nil {
				t.Fatal(err)
			}
			if x := g.Nodes["pkg:npm/x@1.0.0"]; x == nil || x.Extraneous || len(g.Notes) != 0 {
				t.Errorf("%s: %+v, notes %q", name, x, g.Notes)
				break
			}
		}
	}
}

// An entry of a version 1 lockfile without a version, also an alias without
// one, cannot be identified: it is a gap of the analysis, as in version 3.
func TestLockV1WithoutVersion(t *testing.T) {
	g, err := project(t, map[string]string{
		"package.json":      `{"name":"app","version":"1.0.0","dependencies":{"a":"^1","b":"npm:real@^1","c":"npm:@s/real@^1","d":"^1"}}`,
		"package-lock.json": `{"name":"app","lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0"},"b":{"version":"npm:real"},"c":{"version":"npm:@s/real"},"d":{}}}`,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if cs := g.Components(); len(cs) != 1 || cs[0].PURL != "pkg:npm/a@1.0.0" {
		t.Errorf("components %v", cs)
	}
	if want := "package-lock.json: 3 entries without a version were not analysed: b, c, d"; len(g.Incomplete) != 1 || g.Incomplete[0] != want {
		t.Errorf("incomplete %q, want %q", g.Incomplete, want)
	}
}

// A resolution for one parent ("a/x") replaces the dependency of this parent
// only: b keeps the version of its own range, although both are in the lockfile.
func TestYarnResolutionBelowParent(t *testing.T) {
	lock := func(deps string) string {
		return "# yarn lockfile v1\n\n" + `a@^1:
  version "1.0.0"
  dependencies:
    x "^1.0.0"

b@^1:
  version "1.0.0"
  dependencies:
    x "^1.0.0"

"x@^1.0.0":
  version "1.9.0"

` + deps + `:
  version "2.0.0"
`
	}
	for key, below := range map[string]string{"a/x": "2.0.0", "**/a/x": "2.0.0", "a@npm:1.0.0/x": "2.0.0", "a@3.0.0/x": "1.9.0", "aa/x": "1.9.0", "z/a/x": "1.9.0"} {
		g, err := project(t, map[string]string{"yarn.lock": lock("x@2.0.0"),
			"package.json": `{"name":"app","version":"1.0.0","dependencies":{"a":"^1","b":"^1","x":"2.0.0"},"resolutions":{"` + key + `":"2.0.0"}}`}, false)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for from, es := range g.Out {
			for _, e := range es {
				if v, ok := strings.CutPrefix(e.To, "pkg:npm/x@"); ok {
					got[from] = v
				}
			}
		}
		if got["pkg:npm/a@1.0.0"] != below || got["pkg:npm/b@1.0.0"] != "1.9.0" {
			t.Errorf("resolution %q: a gets x %s (want %s), b gets x %s (want 1.9.0)", key, got["pkg:npm/a@1.0.0"], below, got["pkg:npm/b@1.0.0"])
		}
		if len(g.Incomplete) > 0 {
			t.Errorf("resolution %q: %v", key, g.Incomplete)
		}
	}
}

// An alias is the package behind it, with and without a range.
func TestUnalias(t *testing.T) {
	for in, want := range map[string]string{"^1.0.0": "x ^1.0.0", "npm:string-width@^4.2.0": "string-width ^4.2.0", "npm:@scope/real@~2": "@scope/real ~2",
		"npm:@scope/real": "@scope/real *", "npm:real": "real *"} {
		if name, rng := unalias("x", in); name+" "+rng != want {
			t.Errorf("%s: %s %s, want %s", in, name, rng, want)
		}
		wantAs := ""
		if strings.HasPrefix(in, "npm:") {
			wantAs = "x"
		}
		if d := dependency("x", in); d.Name+" "+d.Range != want || d.As != wantAs {
			t.Errorf("%s: %+v, want %s installed as %q", in, d, want, wantAs)
		}
	}
}

// The entries of one version keep their own addresses and hashes: the hash of
// one copy does not protect the download of another one.
func TestCopiesKeepAddressAndHash(t *testing.T) {
	const good, evil = "https://registry.npmjs.org/b/-/b-1.0.0.tgz", "https://evil.example/b-1.0.0.tgz"
	want := []model.Copy{{From: evil}, {From: good, Integrity: []string{"sha512-BB=="}}}
	for name, files := range map[string]map[string]string{
		"npm": {"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1","b":"1"}},
"node_modules/a":{"version":"1.0.0","dependencies":{"b":"1"}},"node_modules/a/node_modules/b":{"version":"1.0.0","resolved":"` + evil + `"},
"node_modules/b":{"version":"1.0.0","resolved":"` + good + `","integrity":"sha512-BB=="}}}`},
		"yarn": {"yarn.lock": "# yarn lockfile v1\n\na@1:\n  version \"1.0.0\"\n  dependencies:\n    b \"1.0\"\n\nb@1:\n  version \"1.0.0\"\n  resolved \"" + good + "\"\n  integrity sha512-BB==\n\nb@1.0:\n  version \"1.0.0\"\n  resolved \"" + evil + "\"\n"},
	} {
		files["package.json"] = `{"name":"app","version":"1.0.0","dependencies":{"a":"1","b":"1"}}`
		g, err := project(t, files, true)
		if err != nil {
			t.Fatal(name, err)
		}
		got := g.Nodes["pkg:npm/b@1.0.0"].Entries()
		slices.SortFunc(got, func(a, b model.Copy) int { return strings.Compare(a.From, b.From) })
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

// npm and pnpm read the package.json of every workspace member, so a member that
// the lockfile does not know as it is makes the analysis incomplete. What the two
// accept (checked with npm 10 and pnpm 9) is in sync.
func TestMembersOutOfSync(t *testing.T) {
	npmLock := func(entries string) string {
		return `{"lockfileVersion":3,"packages":{"":{"workspaces":["packages/*"]},"node_modules/a":{"resolved":"packages/a","link":true},` + entries + `}}`
	}
	pnpmLock := func(head, a string) string {
		return "lockfileVersion: '9.0'\n" + head + "importers:\n  .: {}\n  packages/a: {" + a + `}
packages:
  ms@2.1.3: {resolution: {integrity: sha512-AA==}}
snapshots:
  ms@2.1.3: {}
`
	}
	const root, workspace, ms = `{"name":"x","version":"1.0.0","workspaces":["packages/*"]}`, "packages: ['!packages/old', 'packages/*']\n", "{ms: {specifier: 2.1.3, version: 2.1.3}}"
	const entry, dev = `"packages/a":{"version":"1.0.0","dependencies":{"ms":"2.1.3"}},"node_modules/ms":{"version":"2.1.3"}`, `"packages/a":{"version":"1.0.0","devDependencies":{"ms":"2.1.3"}},"node_modules/ms":{"version":"2.1.3","dev":true}`
	for _, tc := range []struct {
		name, lock string // lock is a package-lock.json if it begins with {
		a          string // the lists of packages/a/package.json
		files      map[string]string
		want       string // part of the incomplete note, "" = in sync
	}{
		{"npm in sync", npmLock(entry), `"dependencies":{"ms":"2.1.3"}`, nil, ""},
		{"npm new dependency", npmLock(`"packages/a":{"version":"1.0.0"}`), `"dependencies":{"ms":"2.1.3"}`, nil, "ms@2.1.3 (required by packages/a/package.json)"},
		{"npm other range", npmLock(entry), `"dependencies":{"ms":"2.0.0"}`, nil, "ms@2.1.3 (packages/a/package.json: 2.0.0)"},
		{"npm own version of the member", npmLock(entry + `,"packages/a/node_modules/ms":{"version":"2.0.0"}`), `"dependencies":{"ms":"2.0.0"}`, nil, ""},
		{"npm optional dependency", npmLock(`"packages/a":{"version":"1.0.0"}`), `"optionalDependencies":{"ms":"2.1.3"}`, nil, ""},
		{"npm new member", npmLock(entry), `"dependencies":{"ms":"2.1.3"}`, map[string]string{"packages/b/package.json": `{"name":"b","version":"1.0.0"}`}, "b@1.0.0 (required by the workspaces of package.json)"},
		{"npm member that is gone", npmLock(entry + `,"packages/old":{"version":"1.0.0","dependencies":{"ms":"2.1.3"}}`), `"dependencies":{"ms":"2.1.3"}`, nil, ""},
		{"npm folder that is no member", npmLock(entry + `,"node_modules/l":{"resolved":"local/l","link":true},"local/l":{"version":"1.0.0"}`), `"dependencies":{"ms":"2.1.3"}`,
			map[string]string{"local/l/package.json": `{"name":"l","version":"1.0.0","dependencies":{"qs":"6"}}`}, "qs@6 (required by local/l/package.json)"},
		{"npm folder that is no member, other range", npmLock(entry + `,"node_modules/l":{"resolved":"local/l","link":true},"local/l":{"version":"1.0.0","dependencies":{"ms":"2.1.3"}}`), `"dependencies":{"ms":"2.1.3"}`,
			map[string]string{"local/l/package.json": `{"name":"l","version":"1.0.0","dependencies":{"ms":"2.0.0"}}`}, "ms@2.1.3 (local/l/package.json: 2.0.0)"},
		{"npm member that cannot be read", npmLock(entry), `"dependencies":[`, nil, "packages/a/package.json: the workspace member cannot be read"},
		{"npm lockfile version 1", `{"lockfileVersion":1,"dependencies":{"a":{"version":"file:packages/a"}}}`, `"dependencies":{"ms":"2.1.3"}`, nil, "ms@2.1.3 (required by packages/a/package.json)"},
		{"npm lockfile version 1 in sync", `{"lockfileVersion":1,"dependencies":{"a":{"version":"file:packages/a","requires":{"ms":"2.1.3"}},"ms":{"version":"2.1.3"}}}`, `"dependencies":{"ms":"2.1.3"}`, nil, ""},
		{"npm lockfile version 1, package with the name of a member", `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0"},"ms":{"version":"2.1.3"}}}`, `"dependencies":{"ms":"2.1.3"}`, nil, "a@1.0.0 (required by the workspaces of package.json)"},
		{"npm lockfile version 1, another folder", `{"lockfileVersion":1,"dependencies":{"a":{"version":"file:other/a"},"ms":{"version":"2.1.3"}}}`, `"dependencies":{"ms":"2.1.3"}`, nil, "a@1.0.0 (required by the workspaces of package.json)"},
		{"npm member in node_modules", npmLock(entry), `"dependencies":{"ms":"2.1.3"}`, map[string]string{"package.json": `{"name":"x","workspaces":["packages/*","node_modules/q"]}`, "node_modules/q/package.json": `{"name":"q"}`}, "node_modules/q/package.json: a workspace member in node_modules"},
		{"npm lockfile version 1, new member", `{"lockfileVersion":1,"dependencies":{"ms":{"version":"2.1.3"}}}`, `"dependencies":{"ms":"2.1.3"}`, nil, "a@1.0.0 (required by the workspaces of package.json)"},
		{"npm member marked as a link", npmLock(`"packages/a":{"resolved":"packages/b","link":true},"node_modules/ms":{"version":"2.1.3"}`), `"dependencies":{"ms":"2.0.0"}`, nil, "ms@2.1.3 (packages/a/package.json: 2.0.0)"},

		{"pnpm in sync", pnpmLock("", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3"}`, nil, ""},
		{"pnpm new dependency", pnpmLock("", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3","qs":"6"}`, nil, "qs@6 (required by packages/a/package.json)"},
		{"pnpm new optional dependency", pnpmLock("", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3"},"optionalDependencies":{"qs":"6"}`, nil, "qs@6 (required by packages/a/package.json)"},
		{"pnpm other specifier", pnpmLock("", "dependencies: "+ms), `"dependencies":{"ms":"^2"}`, nil, "ms (lockfile: 2.1.3, packages/a/package.json: ^2)"},
		{"pnpm other list", pnpmLock("", "devDependencies: "+ms), `"dependencies":{"ms":"2.1.3"}`, nil, "ms (lockfile: devDependencies, packages/a/package.json: dependencies)"},
		{"pnpm two lists", pnpmLock("", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3"},"devDependencies":{"ms":"2.1.3"}`, nil, ""},
		{"pnpm optional and regular", pnpmLock("", "optionalDependencies: "+ms), `"dependencies":{"ms":"2.1.3"},"optionalDependencies":{"ms":"2.1.3"}`, nil, ""},
		{"pnpm link", pnpmLock("settings: {excludeLinksFromLockfile: true}\n", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3","l":"link:../../l"}`, nil, ""},
		{"pnpm override that removes", pnpmLock("overrides: {qs: '-'}\n", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3","qs":"6"}`, map[string]string{"package.json": `{"name":"x","pnpm":{"overrides":{"qs":"-"}}}`}, ""},
		{"pnpm override that removes, workspace file", pnpmLock("overrides: {qs: '-'}\n", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3","qs":"6"}`, map[string]string{"pnpm-workspace.yaml": workspace + "overrides: {qs: '-'}\n"}, ""},
		{"pnpm override that is only in the lockfile", pnpmLock("overrides: {qs: '-'}\n", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3","qs":"6"}`, nil, "qs@6 (required by packages/a/package.json)"},
		{"pnpm override below another package", pnpmLock("overrides: {'x>qs': '-', 'b>ms': 2.1.3}\n", "dependencies: "+ms), `"dependencies":{"ms":"^2","qs":"6"}`, map[string]string{"package.json": `{"name":"x","pnpm":{"overrides":{"x>qs":"-"}}}`}, "ms (lockfile: 2.1.3, packages/a/package.json: ^2)"},
		{"pnpm override below this package", pnpmLock("overrides: {'a@1>ms': 2.1.3}\n", "dependencies: "+ms), `"dependencies":{"ms":"^2"}`, nil, ""},
		{"pnpm override", pnpmLock("overrides: {ms: 2.1.3}\n", "dependencies: "+ms), `"dependencies":{"ms":"^1"}`, nil, ""},
		{"pnpm new member", pnpmLock("", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3"}`, map[string]string{"packages/b/package.json": `{"name":"b","dependencies":{"ms":"2.1.3"}}`}, "ms@2.1.3 (required by packages/b/package.json)"},
		{"pnpm new member without dependencies", pnpmLock("", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3"}`, map[string]string{"packages/b/package.json": `{"name":"b"}`}, ""},
		{"pnpm excluded folder", pnpmLock("", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3"}`, map[string]string{"packages/old/package.json": `{"dependencies":{"ms":"2.1.3"}}`}, ""},
		{"pnpm member with its own lockfile", pnpmLock("", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3"}`, map[string]string{"packages/b/package.json": `{"dependencies":{"ms":"2.1.3"}}`, "packages/b/pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}, ""},
		{"pnpm workspace file that cannot be read", pnpmLock("", "dependencies: "+ms), `"dependencies":{"ms":"2.1.3"}`, map[string]string{"pnpm-workspace.yaml": "packages: {"}, "pnpm-workspace.yaml cannot be read"},
	} {
		files := map[string]string{"package.json": root, "packages/a/package.json": `{"name":"a","version":"1.0.0",` + tc.a + `}`}
		if strings.HasPrefix(tc.lock, "{") {
			files["package-lock.json"] = tc.lock
		} else {
			files["pnpm-lock.yaml"], files["pnpm-workspace.yaml"] = tc.lock, workspace
		}
		maps.Copy(files, tc.files)
		g, err := project(t, files, true)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := strings.Join(g.Incomplete, "; "); tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
			t.Errorf("%s: incomplete %q, want %q", tc.name, got, tc.want)
		}
	}
	// npm ci does not compare a folder outside the project
	outside, err := project(t, map[string]string{"../lib/package.json": `{"name":"lib","version":"1.0.0","dependencies":{"ms":"2.0.0"}}`,
		"package.json":      `{"name":"x","version":"1.0.0","dependencies":{"lib":"file:../lib","ms":"2.1.3"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"../lib":{"version":"1.0.0","dependencies":{"ms":"2.1.3"}},"node_modules/lib":{"resolved":"../lib","link":true},"node_modules/ms":{"version":"2.1.3"}}}`}, true)
	if err != nil || len(outside.Incomplete) > 0 {
		t.Errorf("folder outside the project: %+v, %v", outside, err)
	}
	// a path that leads out of the project and back is one in the project, and so is a
	// link in the project that leads out of it
	for _, link := range []bool{false, true} {
		top := t.TempDir()
		dir, lib, key := filepath.Join(top, "app"), filepath.Join(top, "app", "lib"), "../app/lib"
		if link {
			lib, key = filepath.Join(top, "lib"), "lib"
		}
		for name, s := range map[string]string{filepath.Join(lib, "package.json"): `{"name":"lib","version":"1.0.0","dependencies":{"ms":"2.0.0"}}`,
			filepath.Join(dir, "package.json"):      `{"name":"x","version":"1.0.0","dependencies":{"lib":"file:lib","ms":"2.1.3"}}`,
			filepath.Join(dir, "package-lock.json"): `{"lockfileVersion":3,"packages":{"` + key + `":{"version":"1.0.0"},"node_modules/lib":{"resolved":"` + key + `","link":true},"node_modules/ms":{"version":"2.1.3"}}}`} {
			if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o755), os.WriteFile(name, []byte(s), 0o644)); err != nil {
				t.Fatal(err)
			}
		}
		if link {
			if err := os.Symlink(lib, filepath.Join(dir, "lib")); err != nil {
				t.Logf("no symbolic links here: %v", err)
				continue
			}
		}
		g, err := Plugin{}.Load(context.Background(), dir, common.Options{IncludeDev: true})
		if err != nil || !strings.Contains(strings.Join(g.Incomplete, ";"), "lib/package.json") {
			t.Errorf("folder in the project, link %v: %+v, %v", link, g, err)
		}
	}
	// version 1 has no entries for folders, only packages of the members
	g, err := project(t, map[string]string{"package.json": root, "packages/a/package.json": `{"name":"a","version":"1.0.0","dependencies":{"ms":"2.1.3"},"devDependencies":{"qs":"6.0.0"}}`,
		"package-lock.json": `{"lockfileVersion":1,"dependencies":{"a":{"version":"file:packages/a","requires":{"ms":"2.1.3","qs":"6.0.0"}},"ms":{"version":"2.1.3","dev":true},"qs":{"version":"6.0.0","dev":true}}}`}, true)
	if err != nil {
		t.Fatal(err)
	}
	if m, q := g.Nodes["pkg:npm/ms@2.1.3"], g.Nodes["pkg:npm/qs@6.0.0"]; len(g.Components()) != 2 || m.Scope != model.ScopeRuntime || !m.Direct || q.Scope != model.ScopeDev || q.Extraneous {
		t.Errorf("version 1: %+v", g.Components())
	}
	// a dependency that the member moved to its runtime list is a runtime
	// dependency, whatever the lockfile says
	g, err = project(t, map[string]string{"package.json": root, "packages/a/package.json": `{"name":"a","version":"1.0.0","dependencies":{"ms":"2.1.3"}}`, "package-lock.json": npmLock(dev)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if c := g.Nodes["pkg:npm/ms@2.1.3"]; c == nil || c.Scope != model.ScopeRuntime || !strings.Contains(strings.Join(g.Notes, "\n"), "packages/a (+ms -ms)") {
		t.Errorf("moved to runtime: %+v, notes %q", c, g.Notes)
	}
}
