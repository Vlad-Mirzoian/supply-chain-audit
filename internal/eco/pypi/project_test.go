package pypi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
