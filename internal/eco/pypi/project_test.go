package pypi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// fakeIndex serves packages as name -> version -> requires_dist.
func fakeIndex(t *testing.T, pkgs map[string]map[string][]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		vs := pkgs[parts[1]]
		if len(parts) == 2 && vs != nil {
			p := SimpleProject{Name: parts[1], Versions: sortedKeys(vs)}
			for _, v := range p.Versions {
				p.Files = append(p.Files, SimpleFile{Filename: strings.ReplaceAll(parts[1], "-", "_") + "-" + v + "-py3-none-any.whl"})
			}
			json.NewEncoder(w).Encode(p)
			return
		}
		if len(parts) == 4 {
			if req, ok := vs[parts[2]]; ok {
				var vi VersionInfo
				vi.Info.Name, vi.Info.Version, vi.Info.RequiresDist = parts[1], parts[2], req
				json.NewEncoder(w).Encode(vi)
				return
			}
		}
		http.NotFound(w, r)
	}))
	old := Index
	Index = srv.URL
	t.Cleanup(func() { srv.Close(); Index = old })
}

func loadOnline(t *testing.T, files map[string]string, dev bool) *model.Graph {
	t.Helper()
	g, err := Plugin{}.Load(context.Background(), writeProject(t, files), common.Options{Net: netx.New("", false), IncludeDev: dev})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// graphText lists the components with version, scope and source, then the
// edges.
func graphText(g *model.Graph) string {
	var nodes, edges []string
	name := func(id string) string {
		if id == g.Root {
			return "app"
		}
		return g.Nodes[id].Name
	}
	for _, c := range g.Components() {
		nodes = append(nodes, c.Name+"=="+c.Version+" "+string(c.Scope)+" "+c.Source)
	}
	for from, es := range g.Out {
		for _, e := range es {
			edges = append(edges, name(from)+">"+name(e.To))
		}
	}
	sort.Strings(nodes)
	sort.Strings(edges)
	return strings.Join(nodes, ", ") + " | " + strings.Join(edges, " ")
}

func checkGraph(t *testing.T, g *model.Graph, want, incomplete string) {
	t.Helper()
	if got := graphText(g); got != want {
		t.Errorf("graph\n got %s\nwant %s", got, want)
	}
	if got := strings.Join(g.Incomplete, "|"); got != incomplete {
		t.Errorf("incomplete\n got %s\nwant %s", got, incomplete)
	}
}

// Without a lockfile the requirements of pyproject.toml are resolved, and one
// that is not from the index makes the graph incomplete.
func TestPyprojectWithoutLockfile(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{"a": {"1.0": nil, "2.0": {"b"}}, "b": {"1.0": nil}})
	files := map[string]string{"pyproject.toml": "[project]\nname = \"app\"\nversion = \"0.1\"\ndependencies = [\"a>=1\", \"x @ https://h.example/x.whl\"]\n"}
	g := loadOnline(t, files, true)
	checkGraph(t, g, "a==2.0 runtime pyproject.toml, b==1.0 runtime pyproject.toml | a>b app>a",
		"pyproject.toml: requirement not analysed: x @ https://h.example/x.whl")
	if strings.Join(g.Inputs, " ") != "pyproject.toml" {
		t.Errorf("inputs %v", g.Inputs)
	}
}

// Projects that cannot be read are errors, never empty graphs.
func TestLoadErrors(t *testing.T) {
	for _, c := range []struct {
		name, want string
		files      map[string]string
		online     bool
	}{
		{"no project file", "no supported Python project file", map[string]string{"setup.py": ""}, true},
		{"no network", "Python graph resolution needs network access", map[string]string{"requirements.txt": "a\n"}, false},
		{"broken pyproject.toml", "toml: line 1", map[string]string{"pyproject.toml": "[project"}, true},
		{"broken Pipfile.lock", "Pipfile.lock: ", map[string]string{"Pipfile.lock": "{"}, true},
		{"broken poetry.lock", "poetry.lock: ", map[string]string{"poetry.lock": "[["}, true},
	} {
		opt := common.Options{}
		if c.online {
			opt.Net = netx.New("", false)
		}
		if g, err := (Plugin{}).Load(context.Background(), writeProject(t, c.files), opt); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: graph %v, error %v", c.name, g, err)
		}
	}
}

// A constraints file (-c) limits the versions of the packages that something
// requires, and adds none itself, also in the development files; the
// constraints of the runtime files hold for them too.
func TestConstraintFiles(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{
		"a": {"1.0": {"b"}}, "b": {"1.0": nil, "2.0": nil, "3.0": nil}, "c": {"1.0": nil, "2.0": nil}, "tool": {"1.0": {"c", "d"}}, "d": {"1.0": nil, "2.0": nil},
	})
	files := map[string]string{
		"requirements.txt": "a\n-c limits.txt\n", "limits.txt": "b<3\nd<2\nunused==1.0\nfree\n",
		"requirements-dev.txt": "tool\n-c limits-dev.txt\n", "limits-dev.txt": "c<2\nfree\n",
	}
	checkGraph(t, loadOnline(t, files, true),
		"a==1.0 runtime requirements.txt, b==2.0 runtime requirements.txt, c==1.0 dev resolver, d==1.0 dev resolver, tool==1.0 dev requirements-dev.txt | a>b app>a app>tool tool>c tool>d", "")
}

// The "# via" comments of pip-compile say which packages the project itself
// requires; the others are transitive. A package that the pinned file does not
// name was chosen by the resolver.
func TestViaAnnotations(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{"a": {"1.0": {"b", "missing-pin"}}, "b": {"1.0": nil}, "c": {"1.0": nil}, "missing-pin": {"4.0": nil}, "t": {"1.0": {"u"}}, "u": {"1.0": nil}})
	files := map[string]string{
		"requirements.txt":     "a==1.0 \\\n    --hash=sha256:aa\n    # via -r requirements.in\nb==1.0\n    # via a\nc==1.0\n    # via\n    #   -r requirements.in\n    #   a\n",
		"requirements-dev.txt": "t==1.0 --hash=sha256:bb\n    # via -r dev.in\nu==1.0\n    # via t\n",
	}
	g := loadOnline(t, files, true)
	checkGraph(t, g, "a==1.0 runtime requirements.txt, b==1.0 runtime requirements.txt, c==1.0 runtime requirements.txt, missing-pin==4.0 runtime resolver, t==1.0 dev requirements-dev.txt, u==1.0 dev requirements-dev.txt"+
		" | a>b a>missing-pin app>a app>c app>t t>u", "")
	hashes := map[string]string{}
	for _, c := range g.Components() {
		hashes[c.Name] = strings.Join(c.Integrity, " ")
	}
	if hashes["a"] != "sha256:aa" || hashes["t"] != "sha256:bb" || hashes["b"] != "" {
		t.Errorf("hashes %v", hashes)
	}
}

// A requirement with an address counts only where its marker holds. A ";" without
// a space before it is a part of the address.
func TestDirectRequirementsForOtherSystems(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{"a": {"1.0": nil}})
	const x, y = `x @ git+https://h.example/x ; sys_platform == 'android'`, `y @ https://h.example/y.whl;sys_platform=='android'`
	for file, text := range map[string]string{
		"requirements.txt": "a==1.0\n" + x + "\n" + y + "\n",
		"pyproject.toml":   "[project]\nname = \"app\"\ndependencies = [\"a==1.0\", \"" + x + "\", \"" + y + "\", \"z; sys_platform == 'android'\"]\n[tool.uv.sources]\nz = {git = \"https://h.example/z\"}\n",
	} {
		g := loadOnline(t, map[string]string{file: text}, true)
		checkGraph(t, g, "a==1.0 runtime "+file+" | app>a", file+": requirement not analysed: "+y)
	}
}

// Development files that add nothing but a skipped line.
func TestDevRequirementsWithoutPackages(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{"a": {"1.0": nil}})
	g := loadOnline(t, map[string]string{"requirements.txt": "a==1.0\n", "requirements-dev.txt": "-r requirements.txt\n-e .\ngit+https://h.example/x\n"}, true)
	checkGraph(t, g, "a==1.0 runtime requirements.txt | app>a", "requirements-dev.txt: requirement not analysed: git+https://h.example/x")
	if strings.Join(g.Inputs, " ") != "requirements.txt requirements-dev.txt" {
		t.Errorf("inputs %v", g.Inputs)
	}
}

// Pipfile.lock without a Pipfile: the entries that nothing depends on are the
// direct dependencies, those of the develop section development dependencies.
// An entry of both sections is a runtime one, an entry without a version and a
// package whose metadata cannot be read are named.
func TestPipfileLockAlone(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{"a": {"1.0": {"b", "not-locked", "a"}}, "b": {"1.0": nil}, "t": {"1.0": {"u"}}, "u": {"1.0": nil}})
	files := map[string]string{"Pipfile.lock": `{"default": {"a": {"version": "==1.0"}, "b": {"version": "==1.0"}, "gone": {"version": "==1.0"}},
		"develop": {"b": {"version": "==1.0"}, "t": {"version": "==1.0"}, "u": {"version": "==1.0"}, "local": {}}}`}
	checkGraph(t, loadOnline(t, files, true),
		"a==1.0 runtime Pipfile.lock, b==1.0 runtime Pipfile.lock, gone==1.0 runtime Pipfile.lock, t==1.0 dev Pipfile.lock, u==1.0 dev Pipfile.lock | a>b app>a app>gone app>t t>u",
		"Pipfile.lock: local (develop) has no index version and was not analysed|edges of gone unavailable")
	checkGraph(t, loadOnline(t, files, false),
		"a==1.0 runtime Pipfile.lock, b==1.0 runtime Pipfile.lock, gone==1.0 runtime Pipfile.lock | a>b app>a app>gone",
		"edges of gone unavailable")
}

// poetry.lock without pyproject.toml, with a package from another index, and
// one that is a runtime dependency, an extra and a development dependency at
// the same time.
func TestPoetryDirectDependencies(t *testing.T) {
	lock := `[[package]]
name = "a"
version = "1.0"
[package.dependencies]
b = "*"
[[package]]
name = "b"
version = "1.0"
[package.source]
type = "legacy"
url = "https://pkgs.example/simple"
reference = "corp"
[[package]]
name = "c"
version = "1.0"
`
	g := loadScoped(t, writeProject(t, map[string]string{"poetry.lock": lock}), true)
	if got := scopes(g); got != "a:runtime/1 b:runtime/2 c:runtime/1" {
		t.Errorf("without a manifest: %s", got)
	}
	for _, c := range g.Components() {
		if c.Name == "b" && c.Resolved != "https://pkgs.example/simple" {
			t.Errorf("index of b: %q", c.Resolved)
		}
	}
	g = loadScoped(t, writeProject(t, map[string]string{"poetry.lock": lock,
		"pyproject.toml": "[project]\nname = \"app\"\ndependencies = [\"a\"]\n[project.optional-dependencies]\nx = [\"a\", \"c\"]\n[dependency-groups]\ndev = [\"a\", \"c\"]\n"}), true)
	if got := scopes(g); got != "a:runtime/1 b:runtime/2 c:extra/1" {
		t.Errorf("with a manifest: %s", got)
	}
}

// Without a lockfile the package sources in the settings of uv and Poetry are
// checked like the pip options of a requirements file, and a dependency that
// [tool.uv.sources] takes from elsewhere is not analysed as its PyPI namesake.
func TestSettingsWithoutLockfile(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{"a": {"1": nil}, "b": {"1": nil}, "c": {"1": nil}, "d": {"1": nil}})
	files := map[string]string{"pyproject.toml": `[project]
name = "app"
dependencies = ["a", "b", "c", "d"]
[[tool.poetry.source]]
name = "PyPI"
[[tool.poetry.source]]
name = "p1"
url = "https://p1.example"
[[tool.poetry.source]]
name = "p2"
url = "https://p2.example"
priority = "supplemental"
[[tool.poetry.source]]
name = "p3"
url = "https://p3.example"
priority = "explicit"
[tool.uv]
index-url = "https://u1.example"
extra-index-url = ["https://u2.example"]
find-links = ["https://u3.example"]
[[tool.uv.index]]
url = "https://u4.example"
default = true
[[tool.uv.index]]
url = "https://u5.example"
explicit = true
[[tool.uv.index]]
url = "https://u6.example"
[tool.uv.sources]
b = { git = "https://github.com/x/b" }
c = [{ index = "u5", marker = "sys_platform == 'linux'" }, { url = "https://x.example/c.whl", marker = "sys_platform != 'linux'" }]
d = { index = "u5" }
`}
	repos := func(g *model.Graph) string {
		var out []string
		for _, r := range g.Repositories {
			out = append(out, r.Kind+" "+strings.TrimSuffix(strings.TrimPrefix(r.URL, "https://"), ".example")+" "+r.DeclaredIn)
		}
		return strings.Join(out, ", ")
	}
	g := loadOnline(t, files, false)
	const poetry = "index-url p1 pyproject.toml, extra-index-url p2 pyproject.toml, explicit p3 pyproject.toml"
	if got := repos(g); got != poetry+", index-url u4 pyproject.toml, explicit u5 pyproject.toml, extra-index-url u6 pyproject.toml, "+
		"index-url u1 pyproject.toml, extra-index-url u2 pyproject.toml, find-links u3 pyproject.toml" {
		t.Errorf("sources %s", got)
	}
	if got, inc := purls(g), strings.Join(g.Incomplete, "\n"); got != "a@1/1 d@1/1" || len(g.Incomplete) != 2 || !strings.Contains(inc, "b (tool.uv.sources)") || !strings.Contains(inc, "c (tool.uv.sources)") {
		t.Errorf("components %s, incomplete %q", got, g.Incomplete)
	}
	files["uv.toml"] = "[[index]]\nurl = \"https://u7.example\"\n"
	if got := repos(loadOnline(t, files, false)); got != poetry+", extra-index-url u7 uv.toml" {
		t.Errorf("sources with uv.toml: %s", got)
	}
}

// The dependencies of a project without a lockfile can be declared outside of
// the [project] table: in the files that setuptools reads, in setup.cfg or in
// setup.py. What ssca cannot read makes the analysis incomplete.
func TestDeclaredForSetuptools(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{"a": {"1": nil}, "b": {"1": nil}, "c": {"1": nil}})
	const dynamic = "[build-system]\nbuild-backend = \"setuptools.build_meta\"\n[project]\nname = \"app\"\ndynamic = [\"version\", \"dependencies\"]\n"
	const cfg = "[metadata]\ninstall_requires = b\n[options]\npackages = find:\ninstall_requires =\n    # why a\n    a>=1  # and why 1\n    c; python_version < \"3\"\n\n    b @ https://x.example/b.whl\npython_requires = >=3\n"
	for _, c := range []struct {
		name            string
		files           map[string]string
		want, inputs    string
		incomplete      string // part of the only reason, "" for none
		notAProjectFile bool
	}{
		{"file of pyproject.toml", map[string]string{"pyproject.toml": dynamic + "[tool.setuptools.dynamic]\ndependencies = {file = \"deps.txt\"}\n", "deps.txt": "a\n-r more.txt\n", "more.txt": "b\n"},
			"a@1/1 b@1/1", "pyproject.toml deps.txt", "", false},
		{"several files", map[string]string{"pyproject.toml": dynamic + "[tool.setuptools]\ndynamic.dependencies.file = [\"x.txt\", \"y.txt\"]\n", "x.txt": "a\n", "y.txt": "b\n"},
			"a@1/1 b@1/1", "pyproject.toml x.txt y.txt", "", false},
		{"a file that is missing", map[string]string{"pyproject.toml": dynamic + "[tool.setuptools.dynamic]\ndependencies = {file = \"deps.txt\"}\n"},
			"", "pyproject.toml", "deps.txt, which cannot be read", false},
		{"dynamic, nothing known", map[string]string{"pyproject.toml": dynamic}, "", "pyproject.toml", "the build computes the dependencies", false},
		{"dynamic, setup.cfg", map[string]string{"pyproject.toml": dynamic, "setup.cfg": "[options]\ninstall_requires = a; b\n"}, "a@1/1 b@1/1", "pyproject.toml setup.cfg", "", false},
		{"dynamic, setup.py", map[string]string{"pyproject.toml": dynamic, "setup.py": "setup(\n  install_requires=read(),\n)\n"}, "", "pyproject.toml setup.py", "setup.py: the project declares its dependencies in code", false},
		{"dynamic only for Poetry", map[string]string{"pyproject.toml": dynamic + "[tool.poetry.dependencies]\na = \"*\"\n"}, "a@1/1", "pyproject.toml", "", false},
		{"dynamic version only", map[string]string{"pyproject.toml": "[project]\nname = \"app\"\ndynamic = [\"version\"]\n", "setup.py": "setup(install_requires=['a'])"}, "", "pyproject.toml", "", false},
		{"no [project], setup.cfg", map[string]string{"pyproject.toml": "[tool.black]\nline-length = 100\n", "setup.cfg": cfg}, "a@1/1", "setup.cfg", "setup.cfg: requirement not analysed: b @", false},
		{"no [project], another backend", map[string]string{"pyproject.toml": "[build-system]\nbuild-backend = \"flit_core.buildapi\"\n"}, "", "pyproject.toml", "declared for flit_core.buildapi", false},
		{"tool settings only", map[string]string{"pyproject.toml": "[tool.black]\nline-length = 100\n", "setup.py": "# setup(install_requires=['a'])\nsetup(install_requires=[])\n"}, "", "pyproject.toml", "", false},
		{"setup.cfg only", map[string]string{"setup.cfg": "[options]\ninstall_requires = file: x.txt, y.txt\n", "x.txt": "a\n", "y.txt": "b\n"}, "a@1/1 b@1/1", "setup.cfg x.txt y.txt", "", false},
		{"setup.py that declares nothing", map[string]string{"pyproject.toml": "[tool.black]\n", "setup.py": "setup(name='a**b', x={**y}, z=f(**y))\nz = 'open\nsetup(\"it's # one\")\n"}, "", "pyproject.toml", "", false},
		{"setup.py only", map[string]string{"setup.py": "args = {'install_requires': ['a']}\n"}, "", "setup.py", "setup.py: the project", false},
		{"setup.py with arguments from elsewhere", map[string]string{"setup.py": "setup(**load())\n"}, "", "setup.py", "setup.py: the project", false},
		{"setup.py with arguments after others", map[string]string{"setup.py": "setup(\n  name='app', packages=find(**{'x': 1}),\n  **load())\n"}, "", "setup.py", "setup.py: the project", false},
		{"setup.py, a list that only begins empty", map[string]string{"setup.py": "setup(install_requires=[] + ['a'])\n"}, "", "setup.py", "setup.py: the project", false},
		{"setup.py, a # in a string", map[string]string{"setup.py": "setup(name='#1', install_requires=['a'])\n"}, "", "setup.py", "setup.py: the project", false},
		{"setup.py, another name for setup", map[string]string{"setup.py": "from setuptools import setup as s\ns(**load())\n"}, "", "setup.py", "setup.py: the project", false},
		{"no dependencies in setup.py", map[string]string{"pyproject.toml": "", "setup.py": "\"\"\"Setup's # script\"\"\"\nimport setuptools # not **x\nsetuptools.setup(name='a\\'b', install_requires=None, x=dict(**y))\n"}, "", "pyproject.toml", "", false},
		{"a module named setup.py", map[string]string{"setup.py": "def setup(graph):\n    return graph\n", "setup.cfg": "[flake8]\nmax-line-length = 100\n"}, "", "", "", true},
	} {
		dir := writeProject(t, c.files)
		if (len(Plugin{}.Detect(dir)) == 0) != c.notAProjectFile {
			t.Errorf("%s: found %q", c.name, Plugin{}.Detect(dir))
		}
		if c.notAProjectFile {
			continue
		}
		g := loadOnline(t, c.files, false)
		if purls(g) != c.want || strings.Join(g.Inputs, " ") != c.inputs {
			t.Errorf("%s: components %q from %q, want %q from %q", c.name, purls(g), g.Inputs, c.want, c.inputs)
		}
		if inc := strings.Join(g.Incomplete, "\n"); !strings.Contains(inc, c.incomplete) || (inc == "") != (c.incomplete == "") || len(g.Incomplete) > 1 {
			t.Errorf("%s: incomplete %q, want %q", c.name, g.Incomplete, c.incomplete)
		}
	}
}

// The graph comes from one list of dependencies. The others are named unless
// the graph has everything that they install.
func TestUnreadDependencyFiles(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{"a": {"1": nil, "2": nil}, "b": {"1": nil}, "c": {"1": nil}})
	const lock = "[[package]]\nname = \"a\"\nversion = \"1\"\n[[package]]\nname = \"b\"\nversion = \"1\"\n"
	const own = "[project]\nname = \"app\"\ndependencies = [\"a\", \"b\"]\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		dev   bool
		want  string // files and the requirements that are not met
	}{
		{"production next to base", map[string]string{"requirements/base.txt": "a==1\n", "requirements/production.txt": "-r base.txt\nb==1\n"}, false, "requirements/production.txt: 1 of the 2: b==1"},
		{"an export of the lockfile", map[string]string{"poetry.lock": lock, "pyproject.toml": own, "requirements.txt": "a==1 --hash=sha256:00\nb==1\nc==1; sys_platform == \"win32\"\napp\n-e .\n"}, true, ""},
		{"another version", map[string]string{"poetry.lock": lock, "pyproject.toml": own, "requirements.txt": "a==2\nb\ngit+https://x.example/c\n"}, true, "requirements.txt: 2 of the 3: a==2, git+https://x.example/c"},
		{"a file that a later one includes", map[string]string{"requirements.txt": "a==1\n", "requirements/x.txt": "c\n", "requirements/y.txt": "-r x.txt\n"}, false, "requirements/y.txt: 1 of the 1: c"},
		{"files that include each other", map[string]string{"requirements.txt": "a==1\n", "requirements/x.txt": "-r y.txt\nb\n", "requirements/y.txt": "-r x.txt\nc\n"}, false, "requirements/x.txt: 2 of the 2: c, b"},
		{"a constraints file that is installed as well", map[string]string{"requirements.txt": "a==1\n", "requirements/x.txt": "-c y.txt\na\n", "requirements/y.txt": "c==1\n"}, false, "requirements/y.txt: 1 of the 1: c==1"},
		{"a constraints file that includes requirements", map[string]string{"requirements.txt": "a==1\n", "requirements/x.txt": "-c z-constraints.txt\n", "requirements/z-constraints.txt": "-r y.txt\n", "requirements/y.txt": "c==1\n"}, false, "requirements/x.txt: 1 of the 1: c==1"},
		{"an address with a password", map[string]string{"requirements.txt": "a==1\n", "requirements-x.txt": "x @ git+https://me:secret@x.example/x\n"}, false, "requirements-x.txt: 1 of the 1: x @ git+https://x.example/x"},
		{"included files", map[string]string{"poetry.lock": lock, "pyproject.toml": own, "requirements.txt": "-r requirements/x.txt\n-c requirements/pins.txt\n", "requirements/x.txt": "c\n", "requirements/pins.txt": "b==7\n"}, true, "requirements.txt: 1 of the 1: c | requirements/pins.txt: 1 of the 1: b==7"},
		{"constraints", map[string]string{"poetry.lock": lock, "pyproject.toml": own, "requirements/constraints.txt": "c==1\n"}, true, ""},
		{"development files, all read", map[string]string{"requirements.txt": "a==1\n", "requirements-dev.txt": "-r extra-requirements.txt\n", "extra-requirements.txt": "c\n"}, true, ""},
		{"development files, not wanted", map[string]string{"requirements.txt": "a==1\n", "requirements-dev.txt": "c\n", "requirements-ci.txt": "c\n"}, false, "requirements-ci.txt: 1 of the 1: c"},
		{"pyproject.toml next to requirements.txt", map[string]string{"requirements.txt": "a==1\n", "pyproject.toml": own}, false, "pyproject.toml: 1 of the 2: b"},
		{"an address for another system", map[string]string{"poetry.lock": lock, "pyproject.toml": "[project]\nname = \"app\"\ndependencies = [\"a\", \"c @ git+https://x.example/c ; sys_platform == 'win32'\"]\n"}, true, ""},
		{"optional packages of Poetry", map[string]string{"requirements.txt": "a==1\n", "pyproject.toml": "[tool.poetry.dependencies]\na = \"^1\"\nb = {version = \"1\", optional = true}\n"}, false, ""},
		{"pyproject.toml that reads it", map[string]string{"requirements.txt": "a==1\n", "pyproject.toml": "[project]\nname = \"app\"\ndynamic = [\"dependencies\"]\n[tool.setuptools.dynamic]\ndependencies = {file = \"requirements.txt\"}\n"}, false, ""},
		{"Pipfile without a lockfile", map[string]string{"requirements.txt": "a==1\n", "Pipfile": "[packages]\na = \"*\"\nb = {version = \"==1\"}\nc = {git = \"https://x.example/c\"}\n"}, false, "Pipfile: 2 of the 3: b==1, c"},
	} {
		g := loadOnline(t, c.files, c.dev)
		var got []string
		for _, u := range g.Unread {
			_, s, _ := strings.Cut(u.Reason, "; ")
			got = append(got, u.File+": "+strings.Replace(s, " requirements in this file are not met by its packages", "", 1))
		}
		if s := strings.Join(got, " | "); s != c.want {
			t.Errorf("%s: %q, want %q", c.name, s, c.want)
		}
	}
	g := loadOnline(t, map[string]string{"requirements.txt": "a==1\n", "setup.py": "setup(install_requires=['b'])\n"}, false)
	if len(g.Unread) > 0 || !strings.Contains(strings.Join(g.Notes, "\n"), "setup.py declares dependencies in code, which was not compared with requirements.txt") {
		t.Errorf("setup.py: unread %v, notes %q", g.Unread, g.Notes)
	}
	g = loadOnline(t, map[string]string{"requirements.txt": "a==1\n", "Pipfile": "[packages\n"}, false)
	if len(g.Unread) != 1 || g.Unread[0].File != "Pipfile" || !strings.Contains(g.Unread[0].Reason, "toml") {
		t.Errorf("broken Pipfile: unread %v", g.Unread)
	}
}

// The name of the project folder is no pattern.
func TestUnreadFilesInFolderWithBrackets(t *testing.T) {
	dir := filepath.Join(writeProject(t, map[string]string{"a[b]/requirements.txt": "a==1\n", "a[b]/requirements-extra.txt": "b==1\n",
		"a[b]/requirements/x.txt": "c==1\n", "a[b]/requirements/constraints.txt": "d==1\n", "a[b]/notes.txt": "e==1\n"}), "a[b]")
	pr := openProject("", dir)
	pr.seen[filepath.Join(dir, "requirements.txt")] = true
	if got := strings.Join(pr.requirementFiles(true), " "); got != "requirements-extra.txt requirements/x.txt" {
		t.Errorf("files %q", got)
	}
}

// Direct dependencies for another version of Python or another platform are named.
// Before, a project for Python 3.13 passed without its packages, because the
// conditions were always evaluated for 3.12.
func TestConditionsOfTheProject(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{"a": {"1.0": {"b; python_version >= '3.13'"}, "2.0": {}}, "b": {"1.0": {}}, "c": {"1.0": {}}})
	const linux = "Linux x86-64 with Python "
	for _, tc := range []struct {
		name        string
		files       map[string]string
		want        string // name==version of the components
		environment string
		left        string
	}{
		{"requires-python", map[string]string{"pyproject.toml": "[project]\nname = 'app'\nrequires-python = '>=3.13'\ndependencies = [\"a==1.0 ; python_version >= '3.13'\"]\n"}, "a==1.0 b==1.0", "", ""},
		{"requires-python, requirements.txt", map[string]string{"pyproject.toml": "[project]\nname = 'app'\nrequires-python = '>=3.13'\n", "requirements.txt": "a==1.0 ; python_version >= '3.13'\n"}, "a==1.0 b==1.0", "", ""},
		{"python of Poetry", map[string]string{"pyproject.toml": "[tool.poetry]\nname = 'app'\n[tool.poetry.dependencies]\npython = '^3.13'\na = {version = '1.0', python = '>=3.13'}\n"}, "a==1.0 b==1.0", "", ""},
		{"setup.cfg", map[string]string{"pyproject.toml": "[build-system]\nbuild-backend = 'setuptools.build_meta'\n", "setup.cfg": "[options]\npython_requires = >=3.13\ninstall_requires =\n  a==1.0; python_version >= '3.13'\n"}, "a==1.0 b==1.0", "", ""},
		{"no version named", map[string]string{"requirements.txt": "a==1.0\nb ; python_version >= '3.13'\nc @ https://me:secret@x.example/c.whl ; sys_platform == 'win32'\n"}, "a==1.0", "3.12",
			"requirements.txt: b ; python_version >= '3.13'|requirements.txt: c @ https://x.example/c.whl ; sys_platform == 'win32'"},
		{"one of two versions", map[string]string{"requirements.txt": "a==2.0 ; python_version >= '3.8'\na==1.0 ; python_version < '3.8'\n"}, "a==2.0", "3.12", "requirements.txt: a==1.0 ; python_version < '3.8'"},
		{"list of Poetry", map[string]string{"pyproject.toml": "[tool.poetry]\nname = 'app'\n[tool.poetry.dependencies]\npython = '<3.12'\na = [{version = '1.0', python = '<3.9'}, {version = '2.0', python = '>=3.9'}]\nb = {version = '^1.0', platform = 'win32'}\n"}, "a==2.0", "3.11",
			"pyproject.toml: a 1.0 (python: <3.9)|pyproject.toml: b ^1.0 (platform: win32)"},
		{"pyproject.toml", map[string]string{"pyproject.toml": "[project]\nname = 'app'\ndependencies = [\"a==2.0\", \"b>=1 ; sys_platform == 'win32'\"]\n"}, "a==2.0", "3.12", "pyproject.toml: b>=1 ; sys_platform == 'win32'"},
		{"a file of pip-compile", map[string]string{"requirements.txt": "a==2.0\n    # via -r requirements.in\nb==1.0 ; sys_platform == 'win32'\n    # via a\nc==1.0 ; sys_platform == 'win32'\n    # via -r requirements.in\n"}, "a==2.0", "3.12", "requirements.txt: c==1.0 ; sys_platform == 'win32'"},
		{"development", map[string]string{"requirements.txt": "a==2.0\n", "requirements-dev.txt": "c ; sys_platform == 'win32'\n"}, "a==2.0", "3.12", "requirements-dev.txt: c ; sys_platform == 'win32'"},
		{"a constraint adds nothing", map[string]string{"requirements.txt": "a\n-c constraints.txt\n", "constraints.txt": "a<2 ; sys_platform == 'win32'\nc==1.0 ; sys_platform == 'win32'\n"}, "a==2.0", "", ""},
	} {
		g := loadOnline(t, tc.files, true)
		var got []string
		for _, c := range g.Components() {
			got = append(got, c.Name+"=="+c.Version)
		}
		sort.Strings(got)
		env, left := "", ""
		if g.NotApplicable != nil {
			env, left = strings.TrimPrefix(g.NotApplicable.Environment, linux), strings.Join(g.NotApplicable.Requirements, "|")
		}
		if strings.Join(got, " ") != tc.want || env != tc.environment || left != tc.left || len(g.Incomplete) > 0 {
			t.Errorf("%s: %q, %s, %q, incomplete %q", tc.name, got, env, left, g.Incomplete)
		}
	}
}

// As pip reads them: the last line of a file can end with a backslash, and a comment
// ends a line that a backslash continues.
func TestContinuedLines(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{"a": {"1.0": {}}, "b": {"1.0": {}}, "c": {"1.0": {}}})
	for text, want := range map[string]string{
		"a==1.0\nb==1.0 \\":                            "a b",
		"a==1.0\nb==1.0 \\\n":                          "a b",
		"a==1.0 \\\n# comment\nb==1.0":                 "a b",
		"a==1.0 \\\n  # comment \\\nb==1.0":            "a b",
		"a==1.0 \\\n\nb==1.0":                          "a b",
		"a==1.0 \\\n  --hash=sha256:aa \\\n":           "a",
		"a==1.0 \\\n  --hash=sha256:aa # x\nb\\\n":     "a b",
		"a==1.0 # comment \\\nb==1.0\nc==1.0":          "a c",
		"\\\n\\\n":                                     "",
		"a==1.0 \\\n    # via c\nc==1.0 # via -r x.in": "c",
	} {
		g := loadOnline(t, map[string]string{"requirements.txt": text}, false)
		var got []string
		for _, c := range g.Components() {
			got = append(got, c.Name)
		}
		if sort.Strings(got); strings.Join(got, " ") != want || len(g.Incomplete) > 0 {
			t.Errorf("%q: %q, want %q; incomplete %q", text, got, want, g.Incomplete)
		}
	}
}
