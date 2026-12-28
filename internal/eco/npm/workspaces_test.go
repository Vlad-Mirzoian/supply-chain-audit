package npm

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMemberDirs(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"packages/a", "packages/b/c", "packages/b/test/x", "packages/node_modules/n", "packages/.hidden", "apps/a", "apps/web", ".config/tool"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(d)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "packages", "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	loop := os.Symlink("..", filepath.Join(dir, "packages", "b", "loop")) == nil
	for patterns, want := range map[string]string{
		"packages/*":                    "packages/a packages/b",
		"./packages/*/":                 "packages/a packages/b",
		"packages/a|apps/none":          "packages/a",
		"packages/**":                   "packages packages/a packages/b packages/b/c packages/b/test packages/b/test/x",
		"**/a":                          "apps/a packages/a",
		"packages/**/x":                 "packages/b/test/x",
		"{packages,apps}/a":             "packages/a apps/a",
		"{packages/{a,b},apps/w*}":      "packages/a packages/b apps/web",
		"apps/{a}|apps/{a":              "apps/a",
		"apps/[a-b]|apps/we?":           "apps/a apps/web",
		"packages/**|!**/test/**":       "packages packages/a packages/b packages/b/c",
		"packages/*|!packages/a|apps/a": "packages/b apps/a",
		".config/*":                     ".config/tool",
		"packages/file":                 "",
		"":                              ".",
	} {
		var got []string
		dirs, unread := memberDirs(dir, dir, "package.json: the field workspaces", strings.Split(patterns, "|"))
		if len(unread) > 0 {
			t.Errorf("%s: %q", patterns, unread)
		}
		for _, d := range dirs {
			rel, err := filepath.Rel(dir, d)
			if err != nil {
				t.Fatal(err)
			}
			if rel = filepath.ToSlash(rel); !loop || rel != "packages/b/loop" {
				got = append(got, rel)
			}
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s: %q, want %q", patterns, s, want)
		}
	}
	many := strings.Repeat("{a,b}", 40)
	for patterns, want := range map[string]string{many: "too many folders", "../*": "..: the workspace member cannot be read", strings.Repeat("**/", 50) + "a": ""} {
		if _, unread := memberDirs(dir, dir, "package.json: the field workspaces", []string{patterns}); strings.Join(unread, "") != want && (want == "" || !strings.Contains(strings.Join(unread, ""), want)) {
			t.Errorf("%.20s: %q", patterns, unread)
		}
	}
}

const yarnA = "# yarn lockfile v1\n\n\na@^1:\n  version \"1.0.0\"\n  dependencies:\n    b \"^1\"\n\nb@^1:\n  version \"1.0.0\"\n"

// A workspace member that ssca cannot read may need anything.
func TestUnreadableMember(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "package.json"), []byte(`{"name":"out","dependencies":{"a":"^1"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, workspaces string
		member           string
		reasons          []string
	}{
		{"good", `["m"]`, `{"name":"m","dependencies":{"a":"^1"}}`, nil},
		{"list in an object", `{"packages":["m"]}`, `{"name":"m","dependencies":{"a":"^1"}}`, nil},
		{"broken", `["m"]`, `{`, []string{"m/package.json: the workspace member cannot be read"}},
		{"wrong type", `["m"]`, `{"dependencies":["a"]}`, []string{"m/package.json: the workspace member cannot be read"}},
		{"broken list", `"m"`, `{"name":"m","dependencies":{"a":"^1"}}`, []string{"the field workspaces cannot be read"}},
		{"outside", `["../` + filepath.Base(outside) + `"]`, `{}`, []string{"outside of the repository, so it was not read"}},
	} {
		g, err := project(t, map[string]string{"package.json": `{"name":"app","workspaces":` + c.workspaces + `}`, "m/package.json": c.member, "yarn.lock": yarnA}, true)
		if err != nil {
			t.Fatal(err)
		}
		var reasons []string
		for _, r := range g.Incomplete {
			if !strings.Contains(r, "2 entries that no dependency leads to are not analysed: a@1.0.0, b@1.0.0") {
				reasons = append(reasons, r)
			}
		}
		ok := len(reasons) == len(c.reasons)
		for i := range min(len(reasons), len(c.reasons)) {
			ok = ok && strings.Contains(reasons[i], c.reasons[i])
		}
		if all := len(g.Components()) == 2; !ok || all == (len(g.Incomplete) > 0) {
			t.Errorf("%s: %d components, incomplete %q", c.name, len(g.Components()), g.Incomplete)
		}
	}
	g, err := project(t, map[string]string{"package.json": `{"name":"app","workspaces":["m"]}`, "m/package.json": `{"name":"m","dependencies":{"a":"^1"},"DevDependencies":{"c":"1"}}`, "yarn.lock": yarnA}, true)
	if err != nil || len(g.Notes) != 1 || !strings.Contains(g.Notes[0], "DevDependencies") {
		t.Errorf("a key of a member in another case: %v, notes %q", err, g.Notes)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "repo", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "repo", "m")); err != nil {
		t.Skip("no symbolic links:", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "repo", "package.json"), []byte(`{"name":"app","workspaces":["m"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := readManifest(filepath.Join(dir, "repo"))
	if err != nil || len(m.members) > 0 || len(m.unread) != 1 || !strings.Contains(m.unread[0], "outside of the repository") {
		t.Errorf("a link to the outside: %v, %+v", err, m)
	}
	// the folder is inside, its package.json is a link
	if err := os.Mkdir(filepath.Join(dir, "repo", "n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "package.json"), filepath.Join(dir, "repo", "n", "package.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "repo", "package.json"), []byte(`{"name":"app","workspaces":["n"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err = readManifest(filepath.Join(dir, "repo"))
	if err != nil || len(m.members) > 0 || len(m.unread) != 1 || !strings.Contains(m.unread[0], "n/package.json") || !strings.Contains(m.unread[0], "outside of the repository") {
		t.Errorf("package.json is a link to the outside: %v, %+v", err, m)
	}
}

// Every entry of a lockfile is in the graph or named: yarn 1 and pnpm do not
// install one that nothing needs, yarn 4 does.
func TestLeftOverEntries(t *testing.T) {
	const berry = "__metadata:\n  version: 8\n\n"
	entry := func(name, dep string) string {
		s := "\"" + name + "@npm:^1\":\n  version: 1.0.0\n  resolution: \"" + name + "@npm:1.0.0\"\n"
		if dep != "" {
			s += "  dependencies:\n    " + dep + ": \"npm:^1\"\n"
		}
		return s + "\n"
	}
	const pnpm = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: ^1\n        version: 1.0.0(p@1.0.0)\n    devDependencies:\n      d:\n        specifier: ^1\n        version: 1.0.0\n" +
		"packages:\n  a@1.0.0: {resolution: {integrity: x}}\n  d@1.0.0: {resolution: {integrity: x}}\n  p@1.0.0: {resolution: {integrity: x}}\n%spackages2: {}\nsnapshots:\n  a@1.0.0(p@1.0.0): {dependencies: {p: 1.0.0}}\n  d@1.0.0: {}\n  p@1.0.0: {}\n%s"
	pnpmLock := func(pkg, snap string) string {
		return strings.Replace(strings.Replace(strings.Replace(pnpm, "%s", pkg, 1), "%s", snap, 1), "packages2: {}\n", "", 1)
	}
	const manifest = `{"name":"app","dependencies":{"a":"^1"},"devDependencies":{"d":"^1"}}`
	for _, c := range []struct {
		name, lock, text string
		want             string // components without development dependencies
		reason, note     string
	}{
		{"yarn 1", "yarn.lock", yarnA + "\nd@^1:\n  version \"1.0.0\"\n", "a@1.0.0 b@1.0.0", "", ""},
		{"yarn 1, more", "yarn.lock", yarnA + "\nd@^1:\n  version \"1.0.0\"\n\nx@^1:\n  version \"1.0.0\"\n\nb@^1.0:\n  version \"1.0.0\"\n", "a@1.0.0 b@1.0.0", "yarn.lock: 1 entry that no dependency leads to is not analysed: x@1.0.0", ""},
		{"yarn 4", "yarn.lock", berry + entry("a", "") + entry("d", ""), "a@1.0.0", "", ""},
		{"yarn 4, more", "yarn.lock", berry + entry("a", "") + entry("d", "") + entry("x", "y") + entry("y", "") + entry("z", "zz") + entry("zz", "z") +
			"\"a@patch:a@npm%3A^1#~builtin<x>\":\n  version: 1.0.0\n  resolution: \"a@patch:a@npm%3A1.0.0#~builtin<x>\"\n", "a@1.0.0 x@1.0.0 y@1.0.0 z@1.0.0 zz@1.0.0", "", "no dependency leads to 4 of the entries"},
		{"pnpm", "pnpm-lock.yaml", pnpmLock("", ""), "a@1.0.0 p@1.0.0", "", ""},
		{"pnpm, more", "pnpm-lock.yaml", pnpmLock("  x@1.0.0: {resolution: {integrity: x}}\n", "  x@1.0.0(p@1.0.0): {}\n"), "a@1.0.0 p@1.0.0", "pnpm-lock.yaml: 1 entry that no dependency leads to is not analysed: x@1.0.0", ""},
		{"pnpm, a package from a folder", "pnpm-lock.yaml", strings.Replace(pnpmLock("", ""), "a@1.0.0: {resolution: {integrity: x}}", "a@1.0.0: {resolution: {type: directory, directory: x}}", 1), "a@1.0.0 p@1.0.0", "", ""},
		{"yarn 4, a package called local", "yarn.lock", berry + strings.Replace(entry("a", ""), "@npm:1.0.0\"\n", "@npm:1.0.0::x=@portal:.\"\n  linkType: soft\n", 1) + entry("d", ""), "a@1.0.0", "", ""},
		{"pnpm itself", "pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    packageManagerDependencies:\n      pnpm: {specifier: 11.0.0, version: 11.0.0}\npackages:\n  pnpm@11.0.0: {resolution: {integrity: x}}\nsnapshots:\n  pnpm@11.0.0: {}\n---\n" + pnpmLock("", ""),
			"a@1.0.0 p@1.0.0", "", "1 packages of pnpm itself (packageManager, configDependencies) are not analysed: pnpm@11.0.0"},
	} {
		g, err := project(t, map[string]string{"package.json": manifest, c.lock: c.text}, false)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var got []string
		for _, n := range g.Components() {
			got = append(got, n.Name+"@"+n.Version)
		}
		if c.name == "yarn 4, more" && slices.Contains(g.BroughtInBy("pkg:npm/y@1.0.0"), "pkg:npm/y@1.0.0") {
			t.Errorf("%s: y is needed by x, not by the project", c.name)
		}
		slices.Sort(got)
		inc, notes := strings.Join(g.Incomplete, "\n"), strings.Join(g.Notes, "\n")
		if strings.Join(got, " ") != c.want || !strings.Contains(inc, c.reason) || (inc == "") != (c.reason == "") || !strings.Contains(notes, c.note) || (notes == "") != (c.note == "") {
			t.Errorf("%s: %q\nincomplete %q\nnotes %q", c.name, got, inc, notes)
		}
		for _, n := range g.Components() {
			if n.Depth < 0 {
				t.Errorf("%s: %s is not reachable", c.name, n.Name)
			}
		}
	}
}

// A folder of the project that a lockfile describes is no package, but what it
// needs is installed: portal: of yarn, file: of pnpm.
func TestLocalFolders(t *testing.T) {
	const manifest = `{"name":"app","dependencies":{"loc":"%s"},"devDependencies":{"a":"^1"}}`
	for _, c := range []struct{ name, spec, lock, text, want string }{
		{"portal", "portal:./loc", "yarn.lock", "__metadata:\n  version: 8\n\n\"loc@portal:./loc::locator=app%40workspace%3A.\":\n  version: 0.0.0-use.local\n  resolution: \"loc@portal:./loc::locator=app%40workspace%3A.\"\n  dependencies:\n    a: \"npm:^1\"\n    loc: \"portal:./loc\"\n  languageName: node\n  linkType: soft\n\n" +
			"\"a@npm:^1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n", "a@1.0.0 runtime"},
		{"pnpm 9, folder", "file:loc", "pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      loc: {specifier: 'file:loc', version: 'file:loc(p@1.0.0)'}\n    devDependencies:\n      a: {specifier: ^1, version: 1.0.0}\n" +
			"packages:\n  loc@file:loc: {resolution: {directory: loc, type: directory}}\n  a@1.0.0: {resolution: {integrity: x}}\nsnapshots:\n  loc@file:loc(p@1.0.0):\n    dependencies: {a: 1.0.0}\n  a@1.0.0:\n    dependencies: {loc: 'file:loc(p@1.0.0)'}\n", "a@1.0.0 runtime"},
		{"pnpm 9, folders that need each other", "file:loc", "pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      loc: {specifier: 'file:loc', version: 'file:loc'}\n    devDependencies:\n      a: {specifier: ^1, version: 1.0.0}\n" +
			"packages:\n  loc@file:loc: {resolution: {directory: loc, type: directory}}\n  two@file:two: {resolution: {directory: two, type: directory}}\n  a@1.0.0: {resolution: {integrity: x}}\nsnapshots:\n  loc@file:loc:\n    dependencies: {two: 'file:two'}\n    optionalDependencies: {gone: 1.0.0}\n  two@file:two:\n    dependencies: {loc: 'file:loc', a: 1.0.0}\n    optionalDependencies: {gone: 1.0.0}\n  a@1.0.0: {}\n", "a@1.0.0 runtime"},
		{"pnpm 6, folder", "file:loc", "pnpm-lock.yaml", "lockfileVersion: '6.0'\ndependencies:\n  loc: {specifier: 'file:loc', version: 'file:loc'}\ndevDependencies:\n  a: {specifier: ^1, version: 1.0.0}\n" +
			"packages:\n  file:loc:\n    resolution: {directory: loc, type: directory}\n    name: loc\n    dependencies: {a: 1.0.0}\n  /a@1.0.0: {resolution: {integrity: x}}\n", "a@1.0.0 runtime"},
		{"pnpm 9, archive", "file:loc.tgz", "pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      loc: {specifier: 'file:loc.tgz', version: 'file:loc.tgz'}\n    devDependencies:\n      a: {specifier: ^1, version: 1.0.0}\n" +
			"packages:\n  loc@file:loc.tgz: {resolution: {integrity: x, tarball: 'file:loc.tgz'}, version: 2.0.0}\n  a@1.0.0: {resolution: {integrity: x}}\nsnapshots:\n  loc@file:loc.tgz: {}\n  a@1.0.0: {}\n", "a@1.0.0 dev, loc@2.0.0 runtime from file:loc.tgz"},
		{"pnpm 6, archive", "file:loc.tgz", "pnpm-lock.yaml", "lockfileVersion: '6.0'\ndependencies:\n  loc: {specifier: 'file:loc.tgz', version: 'file:loc.tgz'}\ndevDependencies:\n  a: {specifier: ^1, version: 1.0.0}\n" +
			"packages:\n  file:loc.tgz: {resolution: {integrity: x, tarball: 'file:loc.tgz'}, name: loc, version: 2.0.0}\n  /a@1.0.0: {resolution: {integrity: x}}\n", "a@1.0.0 dev, loc@2.0.0 runtime from file:loc.tgz"},
	} {
		g, err := project(t, map[string]string{"package.json": strings.Replace(manifest, "%s", c.spec, 1), c.lock: c.text}, true)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var got []string
		for _, n := range g.Components() {
			s := n.Name + "@" + n.Version + " " + string(n.Scope)
			if n.Resolved != "" {
				s += " from " + n.Resolved
			}
			got = append(got, s)
		}
		slices.Sort(got)
		if s := strings.Join(got, ", "); s != c.want || len(g.Incomplete)+len(g.Notes) > 0 {
			t.Errorf("%s: %s, want %s; incomplete %q, notes %q", c.name, s, c.want, g.Incomplete, g.Notes)
		}
	}
}
