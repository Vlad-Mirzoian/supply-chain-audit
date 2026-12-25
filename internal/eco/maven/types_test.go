package maven

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// serve is a repository with the POMs of "artifact version" in org.example.
func serve(t *testing.T, poms map[string]string) {
	t.Helper()
	files := map[string]string{}
	for av, p := range poms {
		a, v, _ := strings.Cut(av, " ")
		files["/org/example/"+a+"/"+v+"/"+a+"-"+v+".pom"] = p
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := files[r.URL.Path]; ok {
			w.Write([]byte(p))
			return
		}
		http.NotFound(w, r)
	}))
	old := Central
	Central = srv.URL
	t.Cleanup(func() { Central = old; srv.Close() })
}

func ids(g *model.Graph) string {
	var out []string
	for _, c := range g.Components() {
		out = append(out, c.Name+" "+c.Version)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// Maven resolves a dependency of any type and its dependencies, except those
// of a war, ear or rar (checked with Maven 3.9.11 and dependency:tree). Before,
// only the types jar and bundle were read: a project that uses Groovy through
// <type>pom</type> had no dependencies at all and passed.
func TestDependencyTypes(t *testing.T) {
	types := []string{"pom", "jar", "bundle", "ejb", "ejb-client", "test-jar", "maven-plugin", "java-source", "javadoc", "par", "zip", "aar", "tar.gz", "so", "war", "ear", "rar"}
	poms := map[string]string{"leaf 1.0": pom("org.example", "leaf", "1.0", "")}
	for _, typ := range types {
		poms["direct 1.0"] = pom("org.example", "direct", "1.0", deps(dep("org.example", "leaf", "1.0", "")))
		poms["via 1.0"] = pom("org.example", "via", "1.0", deps(dep("org.example", "direct", "1.0", "<type>"+typ+"</type>")))
		closed := typ == "war" || typ == "ear" || typ == "rar"
		for name, c := range map[string]struct{ dep, want string }{
			"direct":     {dep("org.example", "direct", "1.0", "<type>"+typ+"</type>"), "direct 1.0"},
			"transitive": {dep("org.example", "via", "1.0", ""), "direct 1.0, via 1.0"},
		} {
			t.Run(typ+" "+name, func(t *testing.T) {
				serve(t, poms)
				dir := t.TempDir()
				writeFile(t, filepath.Join(dir, "pom.xml"), pom("org.example", "app", "1.0", deps(c.dep)))
				g := load(t, dir, false)
				want := c.want
				if !closed {
					want = strings.Replace(want, "direct 1.0", "direct 1.0, leaf 1.0", 1)
				}
				if got := ids(g); got != want {
					t.Errorf("components %q, want %q", got, want)
				}
				if len(g.Incomplete) > 0 {
					t.Errorf("incomplete: %v", g.Incomplete)
				}
				note := slices.Contains(g.Notes, "org.example:direct@1.0 brings its dependencies along in its archive; they are not analysed")
				if note != closed {
					t.Errorf("notes: %v", g.Notes)
				}
			})
		}
	}
}

// Maven chooses the version of every artifact of a project on its own: a test
// jar or a classifier does not decide about the plain jar. Before, "linux" in
// version 1.0 hid the jar in version 2.0 (checked with Maven 3.9.11).
func TestVersionByVariant(t *testing.T) {
	two := func(v, extra string) string { return dep("org.example", "two", v, extra) }
	typ := func(s string) string { return "<type>" + s + "</type>" }
	const linux, tests = "<classifier>linux</classifier>", "<classifier>tests</classifier>"
	for name, c := range map[string]struct{ deps, lib, managed, want string }{
		"test jar, then jar":            {deps: two("1.0", typ("test-jar")+"<scope>test</scope>"), lib: two("2.0", ""), want: "child 1.0, lib 1.0, two 1.0, two 2.0"},
		"classifier, then jar":          {deps: two("1.0", linux), lib: two("2.0", ""), want: "child 1.0, lib 1.0, two 1.0, two 2.0"},
		"ejb is a jar":                  {deps: two("1.0", typ("ejb")), lib: two("2.0", ""), want: "child 1.0, lib 1.0, two 1.0"},
		"bundle, then jar":              {deps: two("1.0", typ("bundle")), lib: two("2.0", ""), want: "child 1.0, lib 1.0, two 1.0, two 2.0"},
		"war, then jar":                 {deps: two("1.0", typ("war")), lib: two("2.0", ""), want: "child 2.0, lib 1.0, two 1.0, two 2.0"},
		"war and jar of one version":    {deps: two("1.0", typ("war")) + two("1.0", ""), lib: "", want: "child 1.0, lib 1.0, two 1.0"},
		"test jar is a classifier":      {deps: two("1.0", typ("test-jar")), lib: two("2.0", tests), want: "child 1.0, lib 1.0, two 1.0"},
		"managed pom is not the jar":    {lib: two("2.0", ""), managed: two("3.0", typ("pom")), want: "child 2.0, lib 1.0, two 2.0"},
		"managed jar has no classifier": {lib: two("2.0", linux), managed: two("3.0", ""), want: "child 2.0, lib 1.0, two 2.0"},
		"managed classifier":            {lib: two("2.0", linux), managed: two("3.0", linux), want: "child 3.0, lib 1.0, two 3.0"},
	} {
		t.Run(name, func(t *testing.T) {
			poms := map[string]string{"lib 1.0": pom("org.example", "lib", "1.0", deps(c.lib))}
			for _, v := range []string{"1.0", "2.0", "3.0"} {
				poms["two "+v] = pom("org.example", "two", v, deps(dep("org.example", "child", v, "")))
				poms["child "+v] = pom("org.example", "child", v, "")
			}
			serve(t, poms)
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "pom.xml"), pom("org.example", "app", "1.0",
				"<dependencyManagement>"+deps(c.managed)+"</dependencyManagement>"+deps(c.deps, dep("org.example", "lib", "1.0", ""))))
			g := load(t, dir, true)
			if got := ids(g); got != c.want {
				t.Errorf("components %q, want %q", got, c.want)
			}
			for _, x := range g.Components() {
				for _, v := range x.Evicted {
					if g.Nodes["pkg:maven/org.example/"+x.Name+"@"+v] != nil {
						t.Errorf("%s %s: version %s is in the graph and counts as evicted", x.Name, x.Version, v)
					}
				}
			}
		})
	}
}

// A version that the POM or its parent declares wins over an imported BOM,
// wherever the import stands; of two BOMs the first one wins (checked with
// Maven 3.9.11). Before, a BOM in front of the declaration won, so the
// analysis looked at versions that the project does not use.
func TestOwnVersionBeforeBOM(t *testing.T) {
	bom := func(name string) string {
		return dep("org.example", name, "1", "<type>pom</type><scope>import</scope>")
	}
	managed := func(ds ...string) string {
		return "<dependencyManagement>" + deps(ds...) + "</dependencyManagement>"
	}
	own, use := dep("org.example", "leaf", "2.0", ""), deps("<dependency><groupId>org.example</groupId><artifactId>leaf</artifactId></dependency>")
	parent := "<parent><groupId>org.example</groupId><artifactId>app</artifactId><version>1.0</version></parent>"
	for name, c := range map[string]struct{ parent, child, want string }{
		"BOM first":              {"", managed(bom("bom-a"), own), "leaf 2.0"},
		"BOM last":               {"", managed(own, bom("bom-a")), "leaf 2.0"},
		"two BOMs":               {"", managed(bom("bom-b"), bom("bom-a")), "leaf 1.5"},
		"declared in the parent": {managed(own), managed(bom("bom-a")), "leaf 2.0"},
		"BOM in the parent":      {managed(bom("bom-a")), managed(own), "leaf 2.0"},
		"BOM in both":            {managed(bom("bom-a")), managed(bom("bom-b")), "leaf 1.5"},
	} {
		t.Run(name, func(t *testing.T) {
			serve(t, map[string]string{
				"leaf 1.0": pom("org.example", "leaf", "1.0", ""), "leaf 1.5": pom("org.example", "leaf", "1.5", ""), "leaf 2.0": pom("org.example", "leaf", "2.0", ""),
				"bom-a 1": pom("org.example", "bom-a", "1", "<packaging>pom</packaging>"+managed(dep("org.example", "leaf", "1.0", ""))),
				"bom-b 1": pom("org.example", "bom-b", "1", "<packaging>pom</packaging>"+managed(dep("org.example", "leaf", "1.5", ""))),
			})
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "pom.xml"), pom("org.example", "app", "1.0", "<packaging>pom</packaging><modules><module>m</module></modules>"+c.parent))
			writeFile(t, filepath.Join(dir, "m", "pom.xml"), strings.Replace(pom("org.example", "m", "1.0", c.child+use), "<groupId>", parent+"<groupId>", 1))
			g := load(t, dir, false)
			if got := ids(g); got != c.want || len(g.Incomplete) > 0 {
				t.Errorf("components %q, want %q; incomplete %v", got, c.want, g.Incomplete)
			}
		})
	}
}
