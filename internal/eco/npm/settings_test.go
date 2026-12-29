package npm

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// The lockfiles have the packages a and @s/b, once as the tool writes them and once
// without the addresses of the registry.
const (
	settingsManifest = `{"name":"p","version":"1.0.0","dependencies":{"a":"1.0.0","@s/b":"1.0.0"}}`
	settingsNPM      = `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1.0.0","@s/b":"1.0.0"}},` +
		`"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"},` +
		`"node_modules/@s/b":{"version":"1.0.0","resolved":"https://registry.npmjs.org/@s/b/-/b-1.0.0.tgz"}}}`
	settingsPnpm = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n" +
		"      a:\n        specifier: 1.0.0\n        version: 1.0.0\n      '@s/b':\n        specifier: 1.0.0\n        version: 1.0.0\n" +
		"packages:\n  a@1.0.0:\n    resolution: {integrity: sha512-AAAA}\n  '@s/b@1.0.0':\n    resolution: {integrity: sha512-AAAA}\n" +
		"snapshots:\n  a@1.0.0: {}\n  '@s/b@1.0.0': {}\n"
	settingsYarn1 = "# yarn lockfile v1\n\n" +
		"a@1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz\"\n\n" +
		"\"@s/b@1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/@s/b/-/b-1.0.0.tgz\"\n"
	settingsYarn4 = "__metadata:\n  version: 8\n\n" +
		"\"a@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n  checksum: 10c0/aa\n\n" +
		"\"@s/b@npm:1.0.0\":\n  version: 1.0.0\n  resolution: \"@s/b@npm:1.0.0\"\n  checksum: 10c0/aa\n"
)

func withoutLines(s, prefix string) string {
	lines := strings.Split(s, "\n")
	return strings.Join(slices.DeleteFunc(lines, func(l string) bool { return strings.HasPrefix(l, prefix) }), "\n")
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The expected values were measured with npm 10, yarn 1 and 4, pnpm 10 and 12 and a
// local registry. F is that registry; "a b" says for which packages it was asked.
func TestRegistriesOfTheSettings(t *testing.T) {
	npmNone := strings.NewReplacer(`,"resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"`, "", `,"resolved":"https://registry.npmjs.org/@s/b/-/b-1.0.0.tgz"`, "").Replace(settingsNPM)
	npmOther := strings.ReplaceAll(settingsNPM, "registry.npmjs.org", "npm.other.example")
	yarn1None := withoutLines(settingsYarn1, "  resolved")
	for _, tc := range []struct{ name, lock, text, file, setting, want string }{
		{"npm", "package-lock.json", settingsNPM, ".npmrc", "registry=F", "a b"},
		{"npm shrinkwrap", "npm-shrinkwrap.json", settingsNPM, ".npmrc", "registry=F", "a b"},
		{"npm, no address", "package-lock.json", npmNone, ".npmrc", "registry=F", "a b"},
		{"npm, address in capitals", "package-lock.json", strings.ReplaceAll(settingsNPM, "https://registry.npmjs", "HTTPS://Registry.npmjs"), ".npmrc", "registry=F", "a b"},
		{"npm, address of yarn", "package-lock.json", strings.ReplaceAll(settingsNPM, "npmjs.org", "yarnpkg.com"), ".npmrc", "registry=F", ""},
		{"npm, scope", "package-lock.json", settingsNPM, ".npmrc", "@s:registry=F", ""},
		{"npm, scope, no address", "package-lock.json", npmNone, ".npmrc", "@s:registry=F", "b"},
		{"npm, only the scope is public", "package-lock.json", settingsNPM, ".npmrc", "registry=F\n@s:registry=https://registry.npmjs.org/", "a b"},
		{"npm, only the scope is public, no address", "package-lock.json", npmNone, ".npmrc", "registry=F\n@s:registry=https://registry.npmjs.org/", "a b"},
		{"npm, never", "package-lock.json", settingsNPM, ".npmrc", "registry=F\nreplace-registry-host=never", ""},
		{"npm, never, no address", "package-lock.json", npmNone, ".npmrc", "registry=F\nreplace-registry-host=never", "a b"},
		{"npm, always", "package-lock.json", npmOther, ".npmrc", "registry=F\nreplace-registry-host=always", "a b"},
		{"npm, another host", "package-lock.json", npmOther, ".npmrc", "replace-registry-host=npm.other.example\nregistry=F", "a b"},
		{"npm, a host that is not in the lockfile", "package-lock.json", npmOther, ".npmrc", "registry=F", ""},
		{"npm, host from a variable", "package-lock.json", npmOther, ".npmrc", "registry=F\nreplace-registry-host=${HOST}", "a b"},
		{"npm, spaces and quotes", "package-lock.json", settingsNPM, ".npmrc", "  registry = \"F\"  ", "a b"},
		{"npm, quoted name", "package-lock.json", settingsNPM, ".npmrc", "\"registry\"='F'", "a b"},
		{"npm, comment behind", "package-lock.json", settingsNPM, ".npmrc", "registry=F ; ours", "a b"},
		{"npm, byte order mark and CRLF", "package-lock.json", settingsNPM, ".npmrc", "\ufeffregistry=F\r\n", "a b"},
		{"npm, only a comment", "package-lock.json", settingsNPM, ".npmrc", "#registry=F\n;registry=F", ""},
		{"npm, in a section", "package-lock.json", settingsNPM, ".npmrc", "[x]\nregistry=F", ""},
		{"npm, the last one counts", "package-lock.json", settingsNPM, ".npmrc", "registry=F\nregistry=https://registry.npmjs.org", ""},
		{"npm, name in capitals", "package-lock.json", settingsNPM, ".npmrc", "Registry=F", ""},
		{"npm, .npmrc of the folder above", "package-lock.json", settingsNPM, "../.npmrc", "registry=F", ""},
		{"npm, settings of yarn", "package-lock.json", settingsNPM, ".yarnrc.yml", `npmRegistryServer: "F"`, ""},
		{"pnpm", "pnpm-lock.yaml", settingsPnpm, ".npmrc", "registry=F", "a b"},
		{"pnpm, scope", "pnpm-lock.yaml", settingsPnpm, ".npmrc", "@s:registry=F", "b"},
		{"pnpm, .npmrc of the folder above", "pnpm-lock.yaml", settingsPnpm, "../.npmrc", "registry=F", ""},
		{"pnpm workspace", "pnpm-lock.yaml", settingsPnpm, "pnpm-workspace.yaml", "registries:\n  default: F", "a b"},
		{"pnpm workspace, scope", "pnpm-lock.yaml", settingsPnpm, "pnpm-workspace.yaml", "registries:\n  '@s': F", "b"},
		{"pnpm 12 workspace, registry", "pnpm-lock.yaml", settingsPnpm, "pnpm-workspace.yaml", "registry: F", "a b"},
		{"yarn 1", "yarn.lock", settingsYarn1, ".npmrc", "registry=F", ""},
		{"yarn 1, .yarnrc", "yarn.lock", settingsYarn1, ".yarnrc", `registry "F"`, ""},
		{"yarn 1, no address", "yarn.lock", yarn1None, ".npmrc", "registry=F", "a b"},
		{"yarn 1, no address, scope", "yarn.lock", yarn1None, ".npmrc", "@s:registry=F", "b"},
		{"yarn 1, no address, .yarnrc", "yarn.lock", yarn1None, ".yarnrc", "# ours\nregistry \"F\"", "a b"},
		{"yarn 1, no address, .yarnrc with a colon", "yarn.lock", yarn1None, ".yarnrc", `registry: "F"`, "a b"},
		{"yarn 1, no address, .yarnrc, scope", "yarn.lock", yarn1None, ".yarnrc", `"@s:registry" "F"`, "b"},
		{"yarn 1, no address, .yarnrc, option", "yarn.lock", yarn1None, ".yarnrc", `--install.registry "F"`, "a b"},
		{"yarn 1, no address, folder above", "yarn.lock", yarn1None, "../.yarnrc", `registry "F"`, "a b"},
		{"yarn 4", "yarn.lock", settingsYarn4, ".yarnrc.yml", `npmRegistryServer: "F"`, "a b"},
		{"yarn 4, scope", "yarn.lock", settingsYarn4, ".yarnrc.yml", "npmScopes:\n  s:\n    npmRegistryServer: \"F\"", "b"},
		{"yarn 4, folder above", "yarn.lock", settingsYarn4, "../.yarnrc.yml", `npmRegistryServer: "F"`, "a b"},
		{"yarn 4, .npmrc", "yarn.lock", settingsYarn4, ".npmrc", "registry=F", ""},
		{"yarn 4, server to publish to", "yarn.lock", settingsYarn4, ".yarnrc.yml", `npmPublishRegistry: "F"`, ""},
	} {
		const foreign = "https://npm.foreign.example"
		top := t.TempDir()
		dir := filepath.Join(top, "p")
		writeFiles(t, dir, map[string]string{"../.git/HEAD": "", "package.json": settingsManifest, tc.lock: tc.text, tc.file: strings.ReplaceAll(tc.setting, "F", foreign+"/")})
		g, err := Plugin{}.Load(context.Background(), dir, common.Options{})
		if err != nil || len(g.Incomplete) > 0 || len(g.Nodes) != 3 {
			t.Errorf("%s: %v, incomplete %q", tc.name, err, g.Incomplete)
			continue
		}
		var got []string
		for _, id := range []string{"pkg:npm/a@1.0.0", "pkg:npm/%40s/b@1.0.0"} {
			c := g.Nodes[id]
			if slices.Contains(c.Copies[0].Registries, model.Registry{URL: foreign, SetIn: filepath.Base(tc.file)}) {
				got = append(got, c.Name)
			}
		}
		if s := strings.Join(got, " "); s != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, s, tc.want)
		}
	}
}

// Settings that cannot be followed make the analysis incomplete.
func TestUnknownRegistries(t *testing.T) {
	const why = "; the registry of the packages is not known"
	for _, tc := range []struct{ lock, text, file, setting, want string }{
		{"package-lock.json", settingsNPM, ".npmrc", "userconfig=./x.rc", ".npmrc names other settings (userconfig), which ssca does not follow" + why},
		{"package-lock.json", settingsNPM, ".npmrc", "prefix=./x\nregistry=https://registry.npmjs.org", ""},
		{"package-lock.json", settingsNPM, ".npmrc", "${K}=https://x.example", ".npmrc has a setting whose name depends on a variable" + why},
		{"package-lock.json", settingsNPM, ".npmrc", "//${HOST}/:_authToken=${TOKEN}", ""},
		{"pnpm-lock.yaml", settingsPnpm, ".npmrc", "userconfig=./x.rc", ""},
		{"pnpm-lock.yaml", settingsPnpm, "pnpm-workspace.yaml", "registries: [x]", "pnpm-workspace.yaml is not valid" + why},
		{"yarn.lock", settingsYarn4, ".yarnrc.yml", "npmRegistryServer: [", ".yarnrc.yml is not valid" + why},
	} {
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{"package.json": settingsManifest, tc.lock: tc.text, tc.file: tc.setting})
		g, err := Plugin{}.Load(context.Background(), dir, common.Options{})
		if err != nil || strings.Join(g.Incomplete, "|") != tc.want {
			t.Errorf("%s: %v, %q, want %q", tc.setting, err, g.Incomplete, tc.want)
		}
	}

	// a link that leads out of the repository is not read
	top := t.TempDir()
	dir := filepath.Join(top, "repo")
	writeFiles(t, dir, map[string]string{".git/HEAD": "", "package.json": settingsManifest, "package-lock.json": settingsNPM, "../secret": "registry=https://x.example"})
	if err := os.Symlink(filepath.Join(top, "secret"), filepath.Join(dir, ".npmrc")); err != nil {
		t.Skip(err)
	}
	g, err := Plugin{}.Load(context.Background(), dir, common.Options{})
	if want := ".npmrc cannot be read (outside of the repository, so it was not read)" + why; err != nil || strings.Join(g.Incomplete, "|") != want {
		t.Errorf("%v, %q, want %q", err, g.Incomplete, want)
	}
	for _, c := range g.Nodes {
		if len(c.Entries()) > 0 && len(c.Entries()[0].Registries) > 0 {
			t.Errorf("%s: %+v", c.PURL, c.Entries())
		}
	}
}

// No password of a settings file gets into the graph, and an address that a user
// name can change is not taken for the public registry.
func TestRegistryWithoutCredentials(t *testing.T) {
	for setting, want := range map[string]string{
		"registry=https://me:secret@npm.acme.example/\n//npm.acme.example/:_authToken=secret": "https://npm.acme.example",
		"registry=https://me:secret@registry.npmjs.org/":                                      "https://registry.npmjs.org",
		"registry=https://${X}@registry.npmjs.org/":                                           "https://***@registry.npmjs.org",
		"registry=https://${HOST}/npm/":                                                       "https://${HOST}/npm",
	} {
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{"package.json": settingsManifest, "package-lock.json": settingsNPM, ".npmrc": setting})
		g, err := Plugin{}.Load(context.Background(), dir, common.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if r := g.Nodes["pkg:npm/a@1.0.0"].Copies[0].Registries; len(r) != 1 || r[0].URL != want {
			t.Errorf("%s: %+v, want %s", setting, r, want)
		}
	}
}

// A package in the file of another one is not downloaded, whatever the registry is. The
// mark inBundle alone does not prove it: npm ignores the mark.
func TestBundledPackagesHaveNoRegistry(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"package.json": `{"name":"p","version":"1.0.0","dependencies":{"a":"1.0.0"}}`,
		".npmrc":       "registry=https://npm.foreign.example",
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1.0.0"}},
			"node_modules/a":{"version":"1.0.0","dependencies":{"b":"1","e":"1"},"bundleDependencies":["b"]},
			"node_modules/a/node_modules/b":{"version":"1.0.0","inBundle":true,"dependencies":{"c":"1"}},
			"node_modules/a/node_modules/b/node_modules/d":{"version":"1.0.0","inBundle":true},
			"node_modules/a/node_modules/c":{"version":"1.0.0","inBundle":true,"dependencies":{"d":"1"}},
			"node_modules/a/node_modules/e":{"version":"1.0.0","inBundle":true}}}`,
	})
	g, err := Plugin{}.Load(context.Background(), dir, common.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for name, bundled := range map[string]bool{"a": false, "b": true, "c": true, "d": true, "e": false} {
		c := g.Nodes["pkg:npm/"+name+"@1.0.0"]
		if c == nil || len(c.Copies) != 1 || c.Copies[0].Bundled != bundled || len(c.Copies[0].Registries) == 0 != bundled {
			t.Errorf("%s: %+v", name, c)
		}
	}
}
