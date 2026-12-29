package pypi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

func writeProject(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func loadDir(t *testing.T, dir string) *model.Graph {
	t.Helper()
	g, err := Plugin{}.Load(context.Background(), dir, common.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// purls lists "purl@depth" of all components.
func purls(g *model.Graph) string {
	var out []string
	for _, c := range g.Components() {
		out = append(out, strings.TrimPrefix(c.PURL, "pkg:pypi/")+"/"+string(rune('0'+c.Depth)))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// uv.lock: two versions of one package selected by markers are both kept; a
// package from git or a URL is not reported as the PyPI release of the same
// name, its dependencies stay in the graph, and the analysis is incomplete.
func TestUVMultiVersionAndExternalSources(t *testing.T) {
	dir := writeProject(t, map[string]string{"uv.lock": `version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "numpy", version = "1.24.4", source = { registry = "https://pypi.org/simple" }, marker = "python_full_version < '3.9'" },
    { name = "numpy", version = "2.0.2", source = { registry = "https://pypi.org/simple" }, marker = "python_full_version >= '3.9'" },
    { name = "mylib" },
    { name = "psycopg-c", version = "3.3.4", source = { url = "https://example.com/psycopg_c-3.3.4-linux.whl" } },
    { name = "torch" },
]

[[package]]
name = "torch"
version = "2.14.0"
source = { registry = "https://download.pytorch.org/whl/cpu" }

[[package]]
name = "numpy"
version = "1.24.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "numpy"
version = "2.0.2"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "mylib"
version = "0.3.0"
source = { git = "https://github.com/x/mylib?rev=abc#abc" }
dependencies = [{ name = "six" }]

[[package]]
name = "six"
version = "1.16.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "psycopg-c"
version = "3.3.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "psycopg-c"
version = "3.3.4"
source = { url = "https://example.com/psycopg_c-3.3.4-linux.whl" }
`})
	g := loadDir(t, dir)
	// psycopg-c is a direct dependency by name, so the index release is
	// linked as well (all entries of a name are kept, as for markers)
	if got, want := purls(g), "numpy@1.24.4/1 numpy@2.0.2/1 psycopg-c@3.3.4/1 six@1.16.0/1 torch@2.14.0/1"; got != want {
		t.Errorf("components %s, want %s", got, want)
	}
	// a package of another index keeps its index, so that its files are not
	// compared with the PyPI files of the same version
	if r := g.Nodes["pkg:pypi/torch@2.14.0"].Resolved; r != "https://download.pytorch.org/whl/cpu" {
		t.Errorf("torch resolved %q", r)
	}
	if g.Nodes["pkg:pypi/six@1.16.0"].Resolved != "" || len(g.Notes) != 1 {
		t.Errorf("PyPI package with an index, or notes %v", g.Notes)
	}
	inc := strings.Join(g.Incomplete, "\n")
	for _, w := range []string{"mylib 0.3.0 (git https://github.com/x/mylib", "psycopg-c 3.3.4 (url https://example.com/"} {
		if !strings.Contains(inc, w) {
			t.Errorf("incomplete does not mention %q: %v", w, g.Incomplete)
		}
	}
}

// poetry.lock: both versions of a package are kept and the constraint of a
// dependency selects among them; a git package is reported as not analysed.
func TestPoetryMultiVersionAndGit(t *testing.T) {
	dir := writeProject(t, map[string]string{
		"pyproject.toml": `[tool.poetry]
name = "app"
version = "0.1.0"
[tool.poetry.dependencies]
python = ">=3.8"
numpy = [{version = "1.24.4", python = "<3.9"}, {version = "2.0.2", python = ">=3.9"}]
mylib = {git = "https://github.com/x/mylib.git"}
`,
		"poetry.lock": `[[package]]
name = "numpy"
version = "1.24.4"
files = []

[[package]]
name = "numpy"
version = "2.0.2"
files = []

[[package]]
name = "mylib"
version = "0.3.0"
files = []
[package.dependencies]
numpy = ">=2"
[package.source]
type = "git"
url = "https://github.com/x/mylib.git"
resolved_reference = "abc"
`})
	g := loadDir(t, dir)
	if got, want := purls(g), "numpy@1.24.4/1 numpy@2.0.2/1"; got != want {
		t.Errorf("components %s, want %s", got, want)
	}
	if len(g.Incomplete) != 1 || !strings.Contains(g.Incomplete[0], "mylib 0.3.0 (git https://github.com/x/mylib.git@abc)") {
		t.Errorf("incomplete %v", g.Incomplete)
	}
}

// Pipfile.lock entries without a version (git, path) are reported.
func TestPipfileUnversioned(t *testing.T) {
	dir := writeProject(t, map[string]string{"Pipfile.lock": `{"default": {
		"six": {"version": "==1.16.0"},
		"mylib": {"git": "https://github.com/x/mylib.git", "ref": "abc"}}}`})
	g := loadDir(t, dir)
	if len(g.Incomplete) != 1 || !strings.Contains(g.Incomplete[0], "mylib") {
		t.Errorf("incomplete %v", g.Incomplete)
	}
}

// Malformed requirement lines and direct references of pyproject.toml are
// reported instead of being read as other requirements.
func TestMalformedAndDirectReferences(t *testing.T) {
	dir := writeProject(t, map[string]string{"requirements.txt": "requests==2.32.3\nfoo ===== 1\npkg[extra; python_version < \"3\"\n"})
	_, skipped, err := openProject("", dir).readRequirements(filepath.Join(dir, "requirements.txt"), map[string]bool{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 2 {
		t.Errorf("skipped %q, want the two malformed lines", skipped)
	}
	pr := openProject("", writeProject(t, map[string]string{"pyproject.toml": `[project]
name = "app"
dependencies = ["requests>=2", "mylib @ git+https://github.com/x/mylib", "bad ===== 1"]
[tool.poetry.dependencies]
python = "^3.10"
flask = "^3.0"
local = {path = "../local"}
pinned = {version = "1.2.3", extras = ["x"]}
multi = [{version = "1", python = "<3.9"}, {version = "2", python = ">=3.9"}]
`}))
	lines, skipped := pr.py.deps(pr.env)
	var got []string
	for _, l := range lines {
		if !l.elsewhere {
			got = append(got, l.Name+l.Spec)
		}
	}
	if g := strings.Join(got, " "); g != "requests>=2 flask>=3.0,<4 multi==2 pinned==1.2.3" {
		t.Errorf("requirements %s", g)
	}
	if len(skipped) != 3 {
		t.Errorf("skipped %q, want mylib, bad and local", skipped)
	}
}

// A dependency of Poetry can be a table with conditions, or several of them.
// What does not hold on Linux with the assumed Python version is not installed;
// an unknown condition counts as met.
func TestPoetryTables(t *testing.T) {
	for text, want := range map[string]string{
		`"^1.2"`:                                                                "a>=1.2,<2",
		`"1.2.*"`:                                                               "a==1.2.*",
		`{version = "1", extras = ["X_y"]}`:                                     "a[x-y]==1",
		`{version = "1", optional = true}`:                                      "a==1?",
		`{version = "1", python = "^3.9"}`:                                      "a==1",
		`{version = "1", python = "<3.12"}`:                                     "",
		`{version = "1", python = "<3.8 || >=3.11"}`:                            "a==1",
		`{version = "1", python = "3.12.*"}`:                                    "a==1",
		`{version = "1", python = "3.12"}`:                                      "a==1",
		`{version = "1", python = "<=3.12"}`:                                    "a==1",
		`{version = "1", python = "~3.12"}`:                                     "a==1",
		`{version = "1", python = ">3.12.3"}`:                                   "",
		`{version = "1", markers = "extra == 'x'"}`:                             "a==1?",
		`{version = "1", markers = "extra == 'x' or python_version > '3'"}`:     "a==1",
		`{version = "1", python = "odd"}`:                                       "a==1",
		`{version = "1", platform = "win32"}`:                                   "",
		`{version = "1", platform = "linux"}`:                                   "a==1",
		`{version = "1", platform = "!=linux"}`:                                 "a==1",
		`{version = "1", markers = "sys_platform == 'win32'"}`:                  "",
		`[{version = "1", python = "<3.9"}, {version = "2", python = ">=3.9"}]`: "a==2",
		`[{version = "1", platform = "linux"}, {git = "https://x.example/a"}]`:  "skipped",
		`{git = "https://x.example/a"}`:                                         "skipped",
		`[]`:                                                                    "skipped",
		`7`:                                                                     "skipped",
	} {
		pr := openProject("", writeProject(t, map[string]string{"pyproject.toml": "[tool.poetry.dependencies]\na = " + text + "\n"}))
		lines, skipped := pr.py.deps(pr.env)
		var got []string
		for _, l := range lines {
			if l.elsewhere {
				continue
			}
			s := l.Name
			if len(l.Extras) > 0 {
				s += "[" + strings.Join(l.Extras, ",") + "]"
			}
			if s += l.Spec; l.optional {
				s += "?"
			}
			got = append(got, s)
		}
		if len(skipped) > 0 {
			got = append(got, "skipped")
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%s: %q, want %q", text, g, want)
		}
	}
}

// scopes lists "name:scope/depth" of all components.
func scopes(g *model.Graph) string {
	var out []string
	for _, c := range g.Components() {
		out = append(out, fmt.Sprintf("%s:%s/%d", c.Name, c.Scope, c.Depth))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// uv.lock: the packages of an extra belong to the package that requested it.
// urllib3 is a runtime package, but only the development tool selenium asks
// for urllib3[socks], so PySocks is a development package (uv export
// --no-dev leaves it out); an extra requested by a runtime package
// (httpx[http2] by app-lib) keeps its packages in runtime.
func TestUVExtraScopeOfRequester(t *testing.T) {
	dir := writeProject(t, map[string]string{"uv.lock": `version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "urllib3" }, { name = "app-lib" }]
[package.dev-dependencies]
dev = [{ name = "selenium" }]

[[package]]
name = "app-lib"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "httpx", extra = ["http2"] }]

[[package]]
name = "httpx"
version = "0.27.0"
source = { registry = "https://pypi.org/simple" }
[package.optional-dependencies]
http2 = [{ name = "h2" }]

[[package]]
name = "h2"
version = "4.1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "urllib3"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
[package.optional-dependencies]
socks = [{ name = "pysocks" }]

[[package]]
name = "pysocks"
version = "1.7.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "selenium"
version = "4.16.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3", extra = ["socks"] }]
`})
	if got, want := scopes(loadScoped(t, dir, true)), "app-lib:runtime/1 h2:runtime/2 httpx:runtime/2 pysocks:dev/2 selenium:dev/1 urllib3:runtime/1"; got != want {
		t.Errorf("full graph: %s, want %s", got, want)
	}
	if got, want := scopes(loadScoped(t, dir, false)), "app-lib:runtime/1 h2:runtime/2 httpx:runtime/2 urllib3:runtime/1"; got != want {
		t.Errorf("runtime graph: %s, want %s", got, want)
	}
}

func loadScoped(t *testing.T, dir string, dev bool) *model.Graph {
	t.Helper()
	g, err := Plugin{}.Load(context.Background(), dir, common.Options{IncludeDev: dev})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// Development groups (uv dependency groups, poetry groups, the develop section
// of Pipfile.lock) and the project's extras are in the full graph with their
// scope; a package that a runtime dependency also needs stays runtime; the
// runtime graph leaves them out.
func TestPythonDevScopes(t *testing.T) {
	uv := writeProject(t, map[string]string{"uv.lock": `version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "requests" }]
[package.optional-dependencies]
socks = [{ name = "pysocks" }]
[package.dev-dependencies]
dev = [{ name = "pytest" }, { name = "urllib3" }]

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "urllib3" }]

[[package]]
name = "urllib3"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pysocks"
version = "1.7.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "pluggy" }]

[[package]]
name = "pluggy"
version = "1.4.0"
source = { registry = "https://pypi.org/simple" }
`})
	if got, want := scopes(loadScoped(t, uv, true)), "pluggy:dev/2 pysocks:extra/1 pytest:dev/1 requests:runtime/1 urllib3:runtime/2"; got != want {
		t.Errorf("uv full graph: %s, want %s", got, want)
	}
	if got, want := scopes(loadScoped(t, uv, false)), "requests:runtime/1 urllib3:runtime/2"; got != want {
		t.Errorf("uv runtime graph: %s, want %s", got, want)
	}

	poetry := writeProject(t, map[string]string{"pyproject.toml": `[tool.poetry.dependencies]
python = "^3.10"
flask = "^2.0"
[tool.poetry.group.test.dependencies]
pytest = "^7.0"
`, "poetry.lock": `[[package]]
name = "flask"
version = "2.0.1"
[package.dependencies]
jinja2 = ">=3.0"

[[package]]
name = "jinja2"
version = "3.0.1"

[[package]]
name = "pytest"
version = "7.0.0"
category = "dev"
[package.dependencies]
jinja2 = "*"
`})
	if got, want := scopes(loadScoped(t, poetry, true)), "flask:runtime/1 jinja2:runtime/2 pytest:dev/1"; got != want {
		t.Errorf("poetry full graph: %s, want %s", got, want)
	}

	// Pipfile.lock without a Pipfile: develop entries are not direct runtime
	// dependencies
	pipenv := writeProject(t, map[string]string{"Pipfile.lock": `{"default": {"six": {"version": "==1.16.0"}},
		"develop": {"black": {"version": "==24.1.0"}}}`})
	if got, want := scopes(loadScoped(t, pipenv, true)), "black:dev/1 six:runtime/1"; got != want {
		t.Errorf("Pipfile.lock full graph: %s, want %s", got, want)
	}
	if got, want := scopes(loadScoped(t, pipenv, false)), "six:runtime/1"; got != want {
		t.Errorf("Pipfile.lock runtime graph: %s, want %s", got, want)
	}
}

// Pipfile.lock is flat and valid for several environments: its edges come from
// the registry, a requirement counts if its target is locked (also for another
// Python version), extras of the entry and of a parent's requirement are
// activated, and an extra that nobody asked for adds no edge.
func TestPipfileEdges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requires := map[string][]string{
			"a": {`b ; extra == "x"`, `c ; python_version < "3.0"`, `d ; extra == "nope"`, `a[z] ; extra == "x"`},
			"c": {"e[y]"},
			"e": {`f ; extra == "y"`},
		}
		name := strings.Split(strings.TrimPrefix(r.URL.Path, "/pypi/"), "/")[0]
		fmt.Fprintf(w, `{"info": {"name": %q, "version": "1.0", "requires_dist": %s}}`, name, mustJSON(requires[name]))
	}))
	defer srv.Close()
	old := Index
	Index = srv.URL
	defer func() { Index = old }()
	entries := []string{}
	for _, n := range []string{"b", "c", "d", "e", "f"} {
		entries = append(entries, fmt.Sprintf(`%q: {"version": "==1.0"}`, n))
	}
	dir := writeProject(t, map[string]string{
		"Pipfile":      "[packages]\na = \"*\"\nd = \"*\"\n",
		"Pipfile.lock": `{"default": {"a": {"version": "==1.0", "extras": ["x"]}, ` + strings.Join(entries, ", ") + `}, "develop": {}}`,
	})
	g, err := Plugin{}.Load(context.Background(), dir, common.Options{Net: netx.New("", false), IncludeDev: true})
	if err != nil {
		t.Fatal(err)
	}
	var edges []string
	for from, es := range g.Out {
		if from == g.Root {
			continue
		}
		for _, e := range es {
			edges = append(edges, g.Nodes[from].Name+">"+g.Nodes[e.To].Name)
		}
	}
	sort.Strings(edges)
	if got, want := strings.Join(edges, " "), "a>b a>c c>e e>f"; got != want {
		t.Errorf("edges %q, want %q", got, want)
	}
	if n := len(g.Components()); n != 6 || len(g.Incomplete) != 0 {
		t.Errorf("%d components, incomplete %v", n, g.Incomplete)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// A dependency declared in pyproject.toml or the Pipfile that the lockfile
// does not lock makes the analysis incomplete, as for npm (the graph was
// complete and silently smaller before). uv compares against the
// requirements it recorded for the project, so a dependency that uv dropped
// for all supported Python versions is not reported; the project itself and
// workspace members are not dependencies; development groups count only when
// development dependencies are analysed.
func TestPythonLockfileOutOfSync(t *testing.T) {
	uvLock := func(recorded string) string {
		return `version = 1
[[package]]
name = "app"
version = "1.0.0"
source = { editable = "." }
dependencies = [{ name = "requests" }]
` + recorded + `
[[package]]
name = "lib"
version = "0.1.0"
source = { editable = "packages/lib" }

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
`
	}
	const meta = `[package.metadata]
requires-dist = [{ name = "requests" }, { name = "lib", editable = "packages/lib" }, { name = "tomli", marker = "python_full_version < '3.8'" }]
[package.metadata.requires-dev]
dev = [{ name = "pytest" }]`
	pyproject := func(deps, dev string) string {
		return "[project]\nname = \"app\"\nversion = \"1.0.0\"\ndependencies = [" + deps + "]\n[dependency-groups]\ndev = [" + dev + "]\n"
	}
	cases := []struct {
		name  string
		files map[string]string
		dev   bool
		want  string // part of the incomplete note, "" = in sync
	}{
		{"uv recorded, in sync", map[string]string{"uv.lock": uvLock(meta), "pyproject.toml": pyproject(`"requests", "lib", "tomli; python_version < '3.8'"`, `"pytest", "app[test]"`)}, true, ""},
		{"uv recorded, flask added", map[string]string{"uv.lock": uvLock(meta), "pyproject.toml": pyproject(`"requests", "flask"`, `"pytest"`)}, false, "uv.lock is out of sync with pyproject.toml: 1 declared dependency has no lockfile entry: flask"},
		{"uv recorded, dev group added", map[string]string{"uv.lock": uvLock(meta), "pyproject.toml": pyproject(`"requests"`, `"pytest", "ruff"`)}, true, "no lockfile entry: ruff"},
		{"uv recorded, dev group added, runtime only", map[string]string{"uv.lock": uvLock(meta), "pyproject.toml": pyproject(`"requests"`, `"pytest", "ruff"`)}, false, ""},
		{"uv without metadata", map[string]string{"uv.lock": uvLock(""), "pyproject.toml": pyproject(`"requests", "lib", "flask"`, ``)}, false, "no lockfile entry: flask"},
		{"poetry", map[string]string{"poetry.lock": "[[package]]\nname = \"flask\"\nversion = \"2.0.1\"\n",
			"pyproject.toml": "[tool.poetry]\nname = \"app\"\n[tool.poetry.dependencies]\npython = \"^3.10\"\nFlask = \"^2.0\"\nDjango = \"^4.0\"\n"}, false,
			"poetry.lock is out of sync with pyproject.toml: 1 declared dependency has no lockfile entry: django"},
		{"pipfile", map[string]string{"Pipfile.lock": `{"default":{"requests":{"version":"==2.31.0"}},"develop":{"pytest":{"version":"==8.0.0"}}}`,
			"Pipfile": "[packages]\nrequests = \"*\"\ndjango = \"*\"\n[dev-packages]\npytest = \"*\"\nruff = \"*\"\n"}, true,
			"Pipfile.lock is out of sync with Pipfile: 1 declared dependency has no lockfile entry: django"},
		{"pipfile dev", map[string]string{"Pipfile.lock": `{"default":{"requests":{"version":"==2.31.0"}},"develop":{"pytest":{"version":"==8.0.0"}}}`,
			"Pipfile": "[packages]\nrequests = \"*\"\n[dev-packages]\npytest = \"*\"\nruff = \"*\"\n"}, true,
			"Pipfile.lock is out of sync with Pipfile [dev-packages]: 1 declared dependency has no lockfile entry: ruff"},
	}
	for _, tc := range cases {
		g := loadScoped(t, writeProject(t, tc.files), tc.dev)
		got := strings.Join(g.Incomplete, " | ")
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: incomplete %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A uv.lock that cannot be parsed is an error, not an empty graph.
func TestUVLockError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "uv.lock"), []byte("[[package"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := model.NewComponent(model.PyPI, "", "app", "1")
	if _, err := loadUV(openProject("", dir), root, common.Options{}); err == nil || !strings.HasPrefix(err.Error(), "uv.lock: toml: ") {
		t.Errorf("damaged uv.lock: %v", err)
	}
}

// The keys of a lockfile count as they are written, as for uv, Poetry and
// pipenv; a pyproject.toml that cannot be read makes the analysis incomplete.
func TestPythonKeysInAnotherCase(t *testing.T) {
	const pyproject = "[project]\nname = \"app\"\nversion = \"1\"\ndependencies = [\"jinja2\"]\n"
	for file, text := range map[string]string{
		"uv.lock": "[[package]]\nname = \"app\"\nversion = \"1\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"jinja2\" }]\n" +
			"[[package]]\nname = \"jinja2\"\nversion = \"2.10\"\nVersion = \"3.1.6\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
		"poetry.lock":  "[[package]]\nname = \"jinja2\"\nversion = \"2.10\"\nVersion = \"3.1.6\"\n",
		"Pipfile.lock": `{"default":{"jinja2":{"version":"==2.10","Version":"==3.1.6"}},"develop":{}}`,
	} {
		files := map[string]string{file: text, "pyproject.toml": pyproject}
		g, err := Plugin{}.Load(context.Background(), writeProject(t, files), common.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if g.Nodes["pkg:pypi/jinja2@2.10"] == nil || len(g.Components()) != 1 || len(g.Incomplete) > 0 || !strings.Contains(strings.Join(g.Notes, " "), "Version") {
			t.Errorf("%s: components %v, incomplete %q, notes %q", file, g.Components(), g.Incomplete, g.Notes)
		}
		files["pyproject.toml"] = "[project"
		g, err = Plugin{}.Load(context.Background(), writeProject(t, files), common.Options{})
		if err != nil || len(g.Incomplete) != 1 || !strings.HasPrefix(g.Incomplete[0], "pyproject.toml: toml: ") {
			t.Errorf("%s with a broken pyproject.toml: graph %+v, error %v", file, g, err)
		}
	}
}

// uv.lock records the address of every file: one that is neither on the server
// of the index nor on PyPI is kept for the check of the sources.
func TestUVFileAddresses(t *testing.T) {
	hashOf := func(name, index string) string {
		if IsPyPIIndex(index) {
			return name
		}
		return "00"
	}
	pkg := func(name, index string, urls ...string) string {
		s := fmt.Sprintf("[[package]]\nname = %q\nversion = \"1\"\nsource = { registry = %q }\nsdist = { url = %q, hash = \"sha256:%s\" }\nwheels = [\n", name, index, urls[0], hashOf(name, index))
		for _, u := range urls[1:] {
			s += fmt.Sprintf("  { url = %q, hash = \"sha256:01\" },\n", u)
		}
		return s + "]\n"
	}
	g := loadDir(t, writeProject(t, map[string]string{"uv.lock": pkg("a", "https://pypi.org/simple", "https://files.pythonhosted.org/a.tar.gz", "https://files.pythonhosted.org/a.whl") +
		pkg("b", "https://pypi.org/simple", "https://files.pythonhosted.org/b.tar.gz", "https://evil.example/b.whl", "http://files.pythonhosted.org/b.whl") +
		pkg("c", "https://index.example/pypi/simple", "https://index.example/pypi/files/c.tar.gz", "https://files.pythonhosted.org/c.whl", "https://cdn.example/c.whl",
			"https://index.example/others/c.whl", "https://index.example/pypi/../others/c.whl", "https://me:secret@evil.example/c.whl") +
		pkg("d", "https://pypi.org/simple", "https://files.pythonhosted.org/d.whl") + pkg("d", "https://evil.example/simple", "https://evil.example/d.whl") +
		pkg("e", "https://download.pytorch.org/whl/cpu", "https://download.pytorch.org/whl/cpu/e.whl") + pkg("e", "https://evil.example/simple", "https://evil.example/e.whl") +
		pkg("e", "https://pypi.org/simple", "https://files.pythonhosted.org/e.whl")}))
	for name, want := range map[string]string{"a": "", "b": "https://evil.example/b.whl http://files.pythonhosted.org/b.whl",
		"c": "https://cdn.example/c.whl https://index.example/others/c.whl https://index.example/pypi/../others/c.whl https://evil.example/c.whl",
		"d": "", "e": ""} {
		c := g.Nodes["pkg:pypi/"+name+"@1"]
		if got := strings.Join(c.Downloads, " "); got != want || len(c.Integrity) == 0 {
			t.Errorf("%s: files from elsewhere %q, want %q; hashes %v", name, got, want, c.Integrity)
		}
	}
	// one version from PyPI and from other indexes: every index is kept, and the
	// hashes are those of the files of PyPI, whatever the order
	for name, want := range map[string]string{"d": "https://pypi.org/simple https://evil.example/simple", "e": "https://download.pytorch.org/whl/cpu https://evil.example/simple https://pypi.org/simple"} {
		c := g.Nodes["pkg:pypi/"+name+"@1"]
		if got := strings.Join(c.Sources, " "); got != want || c.Resolved != "" || strings.Join(c.Integrity, " ") != "sha256:"+name {
			t.Errorf("%s: sources %q, resolved %q, hashes %v", name, got, c.Resolved, c.Integrity)
		}
	}
	// one note for each index
	const from, not = "uv.lock: packages from ", ", not from PyPI: "
	want := []string{from + "https://download.pytorch.org/whl/cpu" + not + "e 1", from + "https://evil.example/simple" + not + "d 1, e 1", from + "https://index.example/pypi/simple" + not + "c 1"}
	if strings.Join(g.Notes, "\n") != strings.Join(want, "\n") {
		t.Errorf("notes %q", g.Notes)
	}
}

// Pipfile.lock: an entry is installed from the source it names, otherwise from
// the first one; an entry with a file, a folder or a repository is not from an
// index, whatever version it has. Credentials do not get into the report.
func TestPipfileSources(t *testing.T) {
	g := loadDir(t, writeProject(t, map[string]string{"Pipfile.lock": `{"_meta":{"sources":[
{"name":"pypi","url":"https://pypi.org/simple","verify_ssl":true},{"name":"corp","url":"https://user:${PASS}@corp.example/simple"},
{"name":"trick","url":"https://evil.example?x=@pypi.org/simple"}]},
"default":{"a":{"version":"==1"},"b":{"version":"==1","index":"pypi"},"c":{"version":"==1","index":"corp"},"d":{"version":"==1","index":"gone"},"d2":{"version":"==1","index":"trick"},
"e":{"version":"==1","file":"https://me:secret@evil.example/e.whl"},"f":{"git":"https://github.com/x/f","ref":"1"},"g":{"path":"./g"}},"develop":{}}`}))
	var got []string
	for _, c := range g.Components() {
		got = append(got, c.Name+"="+c.Resolved)
	}
	sort.Strings(got)
	if s := strings.Join(got, " "); s != "a= b= c=https://corp.example/simple d2=https://evil.example?x=@pypi.org/simple d=gone" {
		t.Errorf("sources %s", s)
	}
	inc := strings.Join(g.Incomplete, "\n")
	for _, w := range []string{"e (default) is not from a package index (https://evil.example/e.whl)", "f (default) is not", "g (default) is not"} {
		if !strings.Contains(inc, w) || len(g.Incomplete) != 3 {
			t.Errorf("incomplete %q, want %q", g.Incomplete, w)
		}
	}
	g = loadDir(t, writeProject(t, map[string]string{"Pipfile.lock": `{"_meta":{"sources":[{"name":"m","url":"https://mirror.example/simple"}]},"default":{"a":{"version":"==1"}}}`}))
	if r := g.Nodes["pkg:pypi/a@1"].Resolved; r != "https://mirror.example/simple" {
		t.Errorf("first source: %q", r)
	}
}

// An entry of a Python lockfile that nothing leads to is named, also without the
// development dependencies; pipenv installs such an entry.
func TestPythonLeftOver(t *testing.T) {
	entry := func(name, more string) string {
		return "[[package]]\nname = \"" + name + "\"\nversion = \"1\"\nsource = { registry = \"https://pypi.org/simple\" }\n" + more
	}
	const app = "[[package]]\nname = \"app\"\nversion = \"1\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"a\", extra = [\"x\"] }]\n[package.dev-dependencies]\ndev = [{ name = \"d\", extra = [\"y\"] }]\n"
	const py = "[project]\nname = \"app\"\ndependencies = [\"a[x]\"]\n[dependency-groups]\ndev = [\"d[y]\"]\n"
	uv := app + entry("a", "[package.optional-dependencies]\nx = [{ name = \"ax\" }]\n") + entry("ax", "") + entry("d", "[package.optional-dependencies]\ny = [{ name = \"dy\" }]\n") + entry("dy", "")
	pip := func(names ...string) string {
		var s []string
		for _, n := range names {
			s = append(s, `"`+n+`": {"version": "==1", "index": "pypi"}`)
		}
		return "{" + strings.Join(s, ",") + "}"
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		dev   bool
		want  string
		left  string
	}{
		{"uv", map[string]string{"pyproject.toml": py, "uv.lock": uv}, false, "a@1/1 ax@1/2", ""},
		{"uv, more", map[string]string{"pyproject.toml": py, "uv.lock": uv + entry("z", "dependencies = [{ name = \"zz\" }]\n") + entry("zz", "")}, false, "a@1/1 ax@1/2", "uv.lock: 2 entries that no dependency leads to are not analysed: z 1, zz 1"},
		{"uv, groups of a workspace without a package", map[string]string{"pyproject.toml": "[dependency-groups]\ndev = [\"d\"]\n", "uv.lock": "[manifest]\nmembers = []\n[manifest.dependency-groups]\ndev = [{ name = \"d\" }]\n" + entry("d", "")}, true, "d@1/1", ""},
		{"poetry", map[string]string{"pyproject.toml": py, "poetry.lock": entry("a", "") + entry("d", "")}, false, "a@1/1", ""},
		{"poetry, more", map[string]string{"pyproject.toml": py, "poetry.lock": entry("a", "") + entry("d", "") + entry("z", "")}, true, "a@1/1 d@1/1", "poetry.lock: 1 entry that no dependency leads to is not analysed: z 1"},
		{"poetry, no list to compare with", map[string]string{"poetry.lock": entry("a", "") + entry("z", "")}, true, "a@1/1 z@1/1", ""},
		{"pipenv", map[string]string{"Pipfile": "[packages]\na = \"*\"\n[dev-packages]\nd = \"*\"\n", "Pipfile.lock": `{"default": ` + pip("a", "z") + `, "develop": ` + pip("d") + `}`}, false, "a@1/1 z@1/1", ""},
	} {
		dir := writeProject(t, c.files)
		g, err := Plugin{}.Load(context.Background(), dir, common.Options{IncludeDev: c.dev})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if inc := strings.Join(g.Incomplete, "\n"); purls(g) != c.want || !strings.HasPrefix(inc, c.left) || (inc == "") != (c.left == "") {
			t.Errorf("%s: %q, want %q; incomplete %q, want %q", c.name, purls(g), c.want, inc, c.left)
		}
	}
}

// A key in another case than the format defines is no key for the installers. The
// graph names it, and also counts the entries of groups that were not selected.
func TestNotesOfLockfiles(t *testing.T) {
	const py = "[project]\nname = \"app\"\ndependencies = [\"a\"]\nDependencies = [\"b\"]\n[dependency-groups]\ndev = [\"d\"]\n"
	const pkg = "[[package]]\nname = \"a\"\nversion = \"1\"\nVersion = \"2\"\n[[package]]\nname = \"d\"\nversion = \"1\"\n"
	for lock, c := range map[string]struct{ text, note string }{
		"uv.lock":      {"[[package]]\nname = \"app\"\nversion = \"1\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"a\" }]\n[package.dev-dependencies]\ndev = [{ name = \"d\" }]\n" + pkg, "package/1/Version"},
		"poetry.lock":  {pkg, "package/0/Version"},
		"Pipfile.lock": {`{"default": {"a": {"version": "==1", "Version": "==2"}}, "develop": {"d": {"version": "==1"}}}`, "default/a/Version"},
	} {
		g := loadScoped(t, writeProject(t, map[string]string{"pyproject.toml": py, lock: c.text}), false)
		notes := strings.Join(g.Notes, "\n") + "\n"
		if purls(g) != "a@1/1" || !strings.Contains(notes, lock+": keys in another case than the format defines were ignored, as the package manager does: "+c.note+"\n") {
			t.Errorf("%s: %q, notes %q", lock, purls(g), notes)
		}
		if lock != "Pipfile.lock" && !strings.Contains(notes, "1 lockfile entries are not reachable from the selected dependency groups") {
			t.Errorf("%s: development group not counted: %q", lock, notes)
		}
		if lock != "Pipfile.lock" && !strings.Contains(notes, "pyproject.toml: keys in another case than the format defines were ignored, as the package manager does: project/Dependencies\n") {
			t.Errorf("%s: pyproject.toml: %q", lock, notes)
		}
	}
}
