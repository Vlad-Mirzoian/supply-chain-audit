package maven

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// The expected answers for the known conditions are those of Maven 3.9.11 with
// Java 25 on Linux x86-64.
func TestProfileConditions(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	property := func(name, value string) string {
		return "<property><name>" + name + "</name><value>" + value + "</value></property>"
	}
	for _, c := range []struct {
		activation string
		want       answer
	}{
		{"", no}, {"<activeByDefault>true</activeByDefault>", no},
		{property("x", ""), no}, {property("!x", ""), yes}, {property("x", "1"), no}, {property("x", "!1"), yes}, {property("!x", "1"), no},
		{property("set", ""), yes}, {property("!set", ""), no}, {property("set", "1"), yes}, {property("set", "!1"), no}, {property("own", ""), no},
		{property("${own}", ""), yes}, {property("os.arch", "${arch}"), yes}, {property("", ""), no}, {property("!", ""), no},
		{property("os.name", "Linux"), yes}, {property("packaging", "jar"), yes}, {property("java.home", ""), yes}, {property("!java.home", ""), no},
		{property("java.home", "/x"), unknown}, {property("java.home", "!/x"), unknown}, {property("env.CI", ""), unknown}, {property("!env.CI", ""), unknown},
		{property("env.CI", "true"), unknown}, {property("${env.X}", ""), unknown}, {property("os.name", "${user.name}"), unknown},
		{"<jdk>25</jdk>", yes}, {"<jdk>2</jdk>", yes}, {"<jdk>1.8</jdk>", no}, {"<jdk>!1.8</jdk>", yes}, {"<jdk>!25</jdk>", no}, {"<jdk></jdk>", yes},
		{"<jdk>[17,)</jdk>", yes}, {"<jdk>[17, 99)</jdk>", yes}, {"<jdk>(,17]</jdk>", no}, {"<jdk>(,25]</jdk>", no}, {"<jdk>[25,26)</jdk>", yes}, {"<jdk>[17]</jdk>", no},
		{"<jdk>(25.0.1,)</jdk>", no}, {"<jdk>[25.0.1,)</jdk>", yes}, {"<jdk>[17,25.0.1)</jdk>", no}, {"<jdk>[17,25.0.1]</jdk>", yes}, {"<jdk>(25,)</jdk>", yes},
		{"<jdk>[1.8.0_20,)</jdk>", yes}, {"<jdk>[25.0_1,)</jdk>", no}, {"<jdk>[17,x)</jdk>", no}, {"<jdk>[26,)</jdk>", no}, {"<jdk>[17,</jdk>", yes}, {"<jdk>(</jdk>", yes}, {"<jdk>${env.J}</jdk>", unknown},
		{"<os><family>unix</family></os>", yes}, {"<os><family>Linux</family></os>", yes}, {"<os><family>windows</family></os>", no}, {"<os><family>!windows</family></os>", yes}, {"<os><family>mac</family></os>", no},
		{"<os><name>linux</name><arch>amd64</arch></os>", yes}, {"<os><arch>aarch64</arch></os>", no}, {"<os></os>", no}, {"<os><version>6.1</version></os>", unknown}, {"<os><family>windows</family><version>10</version></os>", no},
		{"<file><exists>pom.xml</exists></file>", yes}, {"<file><exists>${basedir}/pom.xml</exists></file>", yes}, {"<file><missing>${project.basedir}/pom.xml</missing></file>", no}, {"<file><exists>none</exists></file>", no},
		{"<file><missing>${undefined}/pom.xml</missing></file>", yes}, {"<file></file>", no}, {"<file><exists>/etc/alpine-release</exists></file>", unknown}, {"<file><exists>../pom.xml</exists></file>", unknown}, {"<file><exists>${env.HOME}/x</exists></file>", unknown},
		{"<file><exists>${java.home}/../lib/tools.jar</exists></file>", no}, {"<file><missing>${java.home}/lib/tools.jar</missing></file>", yes}, {"<file><exists>${java.home}/bin/java</exists></file>", unknown},
		{"<jdk>[17,)</jdk>" + property("x", ""), no}, {"<jdk>[17,)</jdk>" + property("!x", ""), yes}, {property("env.CI", "") + "<file><exists>none</exists></file>", no}, {property("env.CI", "") + "<file><exists>pom.xml</exists></file>", unknown},
	} {
		p, err := parsePOM([]byte("<project><properties><own>!x</own><arch>amd64</arch></properties><profiles><profile><activation>" + c.activation + "</activation></profile></profiles></project>"))
		if err != nil {
			t.Fatal(err)
		}
		r := &Repo{root: dir, options: options{props: map[string]string{"set": "1"}}}
		p.dir = dir
		if got, why := r.environment(p, false).holds(&p.Profiles[0].Activation, p.Properties); got != c.want || (why != "") != (got == unknown) && got == unknown {
			t.Errorf("%s: %d (%q), want %d", c.activation, got, why, c.want)
		}
	}
	// in the POM of a dependency
	for activation, want := range map[string]answer{
		"<file><missing>none</missing></file>": no, "<file><missing>${basedir}/none</missing></file>": no, "<file><missing>/etc/none</missing></file>": unknown,
		property("set", ""): yes, "<file><exists>${java.home}/lib/tools.jar</exists></file>": no,
	} {
		p, err := parsePOM([]byte("<project><profiles><profile><activation>" + activation + "</activation></profile></profiles></project>"))
		if err != nil {
			t.Fatal(err)
		}
		r := &Repo{root: dir, options: options{props: map[string]string{"set": "1"}}}
		if got, _ := r.environment(p, false).holds(&p.Profiles[0].Activation, nil); got != want {
			t.Errorf("dependency, %s: %d, want %d", activation, got, want)
		}
	}
}

func TestMavenConfig(t *testing.T) {
	for text, want := range map[string]options{
		"":                                 {},
		"-Pa\n-P\n b , -c,!d,+e\n-T\n1C\n": {on: []string{"a", "b", "e"}, off: []string{"c", "d"}},
		"# -Px\n--activate-profiles=a\r\n-P=b\n--activate-profiles c\n": {on: []string{"a", "b", "c"}},
		"-Pa -Dx=1 -Dy -B\n":                {on: []string{"a"}, props: map[string]string{"x": "1", "y": "true"}},
		"-P -a\n--define\nx=a b\n-Dz = 1\n": {off: []string{"a"}, props: map[string]string{"x": "a b", "z": " 1"}},
		"-P a -Dx=1\n":                      {on: []string{"a"}, props: map[string]string{"x": "1"}},
		"-s .mvn/settings.xml\n-gs=a.xml\n--sett\nb.xml\n-fc.xml\n-fae\n--fail-fast\n-sd.xml\n--file=e.xml": {files: []string{".mvn/settings.xml", "a.xml", "b.xml", "c.xml", "d.xml", "e.xml"}},
		"--define=x --activate a\n":                        {on: []string{"a"}, props: map[string]string{"x": "true"}},
		"-pl\nx\n--projects=y\n":                           {},
		"\"-Pa\"\n'-Dx=a b'\n-P\"b,c\"\n-define y=\"1\"\n": {on: []string{"a", "b", "c"}, props: map[string]string{"x": "a b", "y": "\"1\""}},
		"--color\nalways\n-ntp\n-T1C\n--no-tr -itr\n-Pa":   {on: []string{"a"}},
		"-Pa\n-P":     {on: []string{"a"}, unknown: []string{`"-P"`}},
		"-P\n-c\n-Pa": {on: []string{"a"}, unknown: []string{`"-P"`}},
		"-Pa\nb\n-BPc\n-B=x\n--pro=x\n-gsx\n\"-Px\n-y=secret\n--": {on: []string{"a"}, unknown: []string{`"b"`, `"-BPc"`, `"-B"`, `"--pro"`, `"-gsx"`, `"\"-Px"`, `"-y"`, `"--"`}},
	} {
		got := parseOptions(text, "true")
		if !slices.Equal(got.on, want.on) || !slices.Equal(got.off, want.off) || len(got.props) != len(want.props) || !slices.Equal(got.files, want.files) || !slices.Equal(got.unknown, want.unknown) {
			t.Errorf("%q: %+v, want %+v", text, got, want)
		}
		for k, v := range want.props {
			if got.props[k] != v {
				t.Errorf("%q: %s = %q, want %q", text, k, got.props[k], v)
			}
		}
	}
	top := t.TempDir()
	dir := filepath.Join(top, "repo", "sub")
	for _, d := range []string{dir, filepath.Join(top, "repo", ".git"), filepath.Join(top, "repo", ".mvn"), filepath.Join(top, ".mvn")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outside, config := filepath.Join(top, ".mvn", "maven.config"), filepath.Join(top, "repo", ".mvn", "maven.config")
	if err := os.WriteFile(outside, []byte("-Pevil"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(top, "repo")
	if o, skipped := readOptions(root, dir); len(skipped) != 0 || len(o.on) != 0 {
		t.Errorf("without a file: %+v, %q", o, skipped)
	}
	if err := os.WriteFile(config, []byte("-Pok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if o, skipped := readOptions(root, dir); len(skipped) != 0 || !slices.Equal(o.on, []string{"ok"}) {
		t.Errorf("of the folder above: %+v, %q", o, skipped)
	}
	if err := os.WriteFile(config, []byte("-Pok\nclean"), 0o644); err != nil {
		t.Fatal(err)
	}
	if o, skipped := readOptions(root, dir); len(skipped) != 1 || !strings.Contains(skipped[0], `does not know "clean"`) || !slices.Equal(o.on, []string{"ok"}) {
		t.Errorf("no option: %+v, %q", o, skipped)
	}
	for _, c := range []struct {
		settings string
		want     int
	}{{"<settings><servers/></settings>", 0}, {"<settings><mirrors><mirror><url>x</url></mirror></mirrors></settings>", 1}, {"<settings><servers/><s:proxies xmlns:s='x'/></settings>", 1}, {"<project/>", 1}, {"<settings>", 1}, {"", 1}} {
		if err := os.WriteFile(filepath.Join(root, ".mvn", "s.xml"), []byte(c.settings), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(config, []byte("-s\n.mvn/s.xml\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, skipped := readOptions(root, dir); len(skipped) != c.want {
			t.Errorf("settings %q: %q", c.settings, skipped)
		}
	}
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, config); err != nil {
		t.Skip("no symbolic links:", err)
	}
	if o, skipped := readOptions(root, dir); len(skipped) != 1 || len(o.on) != 0 {
		t.Errorf("a link to the outside was read: %+v, %q", o, skipped)
	}
}

// loadPOMs resolves a project; the repository has the POMs of repo by g:a:v.
func loadPOMs(t *testing.T, files, repo map[string]string) *model.Graph {
	t.Helper()
	dir := t.TempDir()
	files[".git/HEAD"] = ""
	for f, s := range files {
		p := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	servePOMs(t, repo)
	g, err := Plugin{}.Load(context.Background(), dir, common.Options{Net: netx.New(t.TempDir(), false), IncludeDev: true})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// servePOMs is a repository with the given POMs instead of Maven Central.
func servePOMs(t *testing.T, poms map[string]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for id, s := range poms {
			if f := strings.Split(id, ":"); r.URL.Path == "/"+strings.Join(f, "/")+"/"+f[1]+"-"+f[2]+".pom" {
				_, _ = w.Write([]byte(s))
				return
			}
		}
		http.NotFound(w, r)
	}))
	old := Central
	Central = srv.URL
	t.Cleanup(func() { Central = old; srv.Close() })
}

func xmlDep(a, v string) string {
	return "<dependency><groupId>g</groupId><artifactId>" + a + "</artifactId><version>" + v + "</version></dependency>"
}

func xmlPOM(a, body string) string {
	return "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>" + a + "</artifactId><version>1</version>" + body + "</project>"
}

func xmlProfile(id, activation, body string) string {
	return "<profile><id>" + id + "</id><activation>" + activation + "</activation>" + body + "</profile>"
}

func TestProfilesOfProject(t *testing.T) {
	const notX, x = "<property><name>!x</name></property>", "<property><name>x</name></property>"
	const byDefault, ci = "<activeByDefault>true</activeByDefault>", "<property><name>env.CI</name></property>"
	deps := func(s ...string) string { return "<dependencies>" + strings.Join(s, "") + "</dependencies>" }
	managed := func(s ...string) string { return "<dependencyManagement>" + deps(s...) + "</dependencyManagement>" }
	profiles := func(s ...string) string { return "<profiles>" + strings.Join(s, "") + "</profiles>" }
	a1, a2, b := deps(xmlDep("a", "1")), deps(xmlDep("a", "2")), deps(xmlDep("b", "1"))
	const noVersion = "<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId></dependency></dependencies>"
	const pom = "<packaging>pom</packaging>"
	parent := func(body string) string {
		return strings.Replace(xmlPOM("app", body), "<artifactId>app", "<parent><groupId>g</groupId><artifactId>top</artifactId><version>1</version></parent><artifactId>app", 1)
	}
	repo := map[string]string{
		"g:a:1": xmlPOM("a", ""), "g:a:2": strings.Replace(xmlPOM("a", ""), "<version>1", "<version>2", 1), "g:b:1": xmlPOM("b", ""),
		"g:lib:1":   xmlPOM("lib", profiles(xmlProfile("j", "<jdk>[17,)</jdk>", a1), xmlProfile("ci", ci, b))),
		"g:quiet:1": xmlPOM("quiet", profiles(xmlProfile("log", "<property><name>!env.QUIET_LOG</name></property>", a1), xmlProfile("more", "<property><name>env.QUIET_LOG</name></property>", b))),
		"g:spark:1": xmlPOM("spark", profiles(xmlProfile("d", byDefault, a1), xmlProfile("log", "<property><name>env.QUIET_LOG</name></property>", ""))),
		"g:loud:1":  xmlPOM("loud", profiles(xmlProfile("d", byDefault, a1), xmlProfile("log", "<property><name>!env.QUIET_LOG</name></property>", ""))),
		"g:top:1":   xmlPOM("top", pom+"<properties><v>1</v></properties>"+profiles(xmlProfile("up", "<file><exists>here</exists></file>", "<properties><v>2</v></properties>"))),
		"g:bom:1":   xmlPOM("bom", pom+"<properties><v>1</v></properties>"+managed(xmlDep("a", "${v}"))),
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
		// parts of the only note and the only reason for an incomplete analysis
		note, incomplete string
	}{
		{"by default", map[string]string{"pom.xml": xmlPOM("app", profiles(xmlProfile("d", byDefault, a1)))}, "a@1", "", ""},
		{"another one instead of the default", map[string]string{"pom.xml": xmlPOM("app", profiles(xmlProfile("d", byDefault, a1), xmlProfile("p", notX, b)))}, "b@1", `not analysed: "d" of g:app:1`, ""},
		{"unusual variable in the POM of a dependency", map[string]string{"pom.xml": xmlPOM("app", deps(xmlDep("quiet", "1")))}, "a@1 quiet@1", `not set: "log" of g:quiet:1 (env.QUIET_LOG), "more" of g:quiet:1 (env.QUIET_LOG)`, ""},
		{"unusual variable that would switch off the default", map[string]string{"pom.xml": xmlPOM("app", deps(xmlDep("spark", "1")))}, "a@1 spark@1", `not set: "log" of g:spark:1`, ""},
		{"unusual variable that switches off the default", map[string]string{"pom.xml": xmlPOM("app", deps(xmlDep("loud", "1")))}, "loud@1", `not set: "log" of g:loud:1`, ""},
		{"unusual variable in the project", map[string]string{"pom.xml": xmlPOM("app", a1+profiles(xmlProfile("p", "<property><name>env.QUIET_LOG</name></property>", b)))}, "a@1", "", "(property env.QUIET_LOG)"},
		{"needs an option", map[string]string{"pom.xml": xmlPOM("app", a1+profiles(xmlProfile("p", x, b)))}, "a@1", `not analysed: "p" of g:app:1`, ""},
		{"needs an option, changes a used property", map[string]string{"pom.xml": xmlPOM("app", "<properties><v>${w}</v><w>1</w></properties>"+deps(xmlDep("a", "${v}"))+profiles(xmlProfile("p", x, "<properties><w>2</w></properties>")))}, "a@1", `not analysed: "p"`, ""},
		{"needs an option, changes nothing", map[string]string{"pom.xml": xmlPOM("app", a1+profiles(xmlProfile("p", x, "<properties><w>2</w></properties>"), xmlProfile("q", ci, "")))}, "a@1", "", ""},
		{"chosen by Java", map[string]string{"pom.xml": xmlPOM("app", profiles(xmlProfile("new", "<jdk>[17,)</jdk>", a1), xmlProfile("old", "<jdk>1.8</jdk>", b)))}, "a@1", `profiles decided for Linux x86-64 and Java 25: "new" of g:app:1 is used, "old" of g:app:1 is not used`, ""},
		{"unknown", map[string]string{"pom.xml": xmlPOM("app", a1+profiles(xmlProfile("p", ci, b)))}, "a@1", "", `profile "p" of g:app:1 changes the dependencies, and whether a build uses it depends on the computer (property env.CI)`},
		{"unknown, instead of the default", map[string]string{"pom.xml": xmlPOM("app", profiles(xmlProfile("p", ci, ""), xmlProfile("d", byDefault, a1)))}, "a@1", "", `profile "p"`},
		{"-P", map[string]string{"pom.xml": xmlPOM("app", profiles(xmlProfile("p", ci, b), xmlProfile("d", byDefault, a1))), ".mvn/maven.config": "-Pp"}, "b@1", `not analysed: "d"`, ""},
		{"-P !", map[string]string{"pom.xml": xmlPOM("app", a1+profiles(xmlProfile("p", ci, b))), ".mvn/maven.config": "-P!p"}, "a@1", "", ""},
		{"-D", map[string]string{"pom.xml": xmlPOM("app", "<properties><v>1</v></properties>"+deps(xmlDep("a", "${v}"))), ".mvn/maven.config": "-Dv=2"}, "a@2", "", ""},
		{"-D of Java", map[string]string{"pom.xml": xmlPOM("app", "<properties><v>1</v></properties>"+deps(xmlDep("a", "${v}"))+profiles(xmlProfile("p", x, b))), ".mvn/jvm.config": "-Xmx1g -Dv=2 -Dx=1"}, "a@1 b@1", "", ""},
		{"-D for a BOM", map[string]string{"pom.xml": xmlPOM("app", managed(strings.Replace(xmlDep("bom", "1"), "</version>", "</version><type>pom</type><scope>import</scope>", 1))+noVersion), ".mvn/maven.config": "-Dv=2"}, "a@2", "", ""},
		{"managed version", map[string]string{"pom.xml": xmlPOM("app", managed(xmlDep("a", "1"))+noVersion+profiles(xmlProfile("p", notX, managed(xmlDep("a", "2")))))}, "a@2", "", ""},
		{"managed name with a property", map[string]string{"pom.xml": xmlPOM("app", "<properties><n>a</n></properties>"+managed(xmlDep("${n}", "1"))+noVersion+profiles(xmlProfile("p", notX, managed(xmlDep("a", "2")))))}, "a@2", "", ""},
		{"managed POM that is no import", map[string]string{"pom.xml": xmlPOM("app", managed(strings.Replace(xmlDep("bom", "1"), "</version>", "</version><type>pom</type>", 1))+noVersion)}, "", "", "g:a"},
		{"dependency", map[string]string{"pom.xml": xmlPOM("app", a1+profiles(xmlProfile("p", notX, a2)))}, "a@2", "", ""},
		{"modules", map[string]string{"pom.xml": xmlPOM("app", pom+profiles(xmlProfile("p", notX, "<modules><module>m</module></modules>"))), "m/pom.xml": xmlPOM("m", b)}, "b@1", "", ""},
		{"modules of an unknown profile", map[string]string{"pom.xml": xmlPOM("app", pom+a1+profiles(xmlProfile("p", ci, "<modules><module>m</module></modules>"))), "m/pom.xml": xmlPOM("m", b)}, "a@1", "", `profile "p"`},
		{"parent, file of the module", map[string]string{"pom.xml": parent(deps(xmlDep("a", "${v}"))), "here": ""}, "a@2", "", ""},
		{"parent, no such file", map[string]string{"pom.xml": parent(deps(xmlDep("a", "${v}")))}, "a@1", `not analysed: "up" of g:top:1`, ""},
		{"dependency with profiles", map[string]string{"pom.xml": xmlPOM("app", deps(xmlDep("lib", "1")))}, "a@1 lib@1", "", `dependencies of g:lib:1 may be missing: profile "ci" of g:lib:1`},
	} {
		g := loadPOMs(t, c.files, repo)
		var got []string
		for _, n := range g.Components() {
			got = append(got, n.Name+"@"+n.Version)
		}
		slices.Sort(got)
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s: %s, want %s", c.name, s, c.want)
		}
		for what, x := range map[string]struct {
			got  []string
			want string
		}{"notes": {g.Notes, c.note}, "incomplete": {g.Incomplete, c.incomplete}} {
			if len(x.got) > 1 || (len(x.got) == 1) != (x.want != "") || x.want != "" && !strings.Contains(x.got[0], x.want) {
				t.Errorf("%s: %s %q, want %q", c.name, what, x.got, x.want)
			}
		}
	}
}

// The scope of a managed dependency counts if the dependency has none.
func TestManagedScope(t *testing.T) {
	a := strings.Replace(xmlDep("a", "1"), "</version>", "</version><scope>test</scope>", 1)
	g := loadPOMs(t, map[string]string{"pom.xml": xmlPOM("app", "<dependencyManagement><dependencies>"+a+"</dependencies></dependencyManagement><dependencies>"+strings.Replace(xmlDep("a", ""), "<version></version>", "", 1)+"</dependencies>")},
		map[string]string{"g:a:1": xmlPOM("a", "")})
	if c := g.Nodes["pkg:maven/g/a@1"]; c == nil || c.Scope != model.ScopeTest {
		t.Errorf("component %+v", c)
	}
}

// A repository with releases switched off matters only to SNAPSHOT versions.
func TestSnapshotRepositories(t *testing.T) {
	const repos = "<repositories><repository><url>https://all.example/</url></repository>" +
		"<repository><url>https://snap.example/</url><releases><enabled>false</enabled></releases></repository></repositories>" +
		"<pluginRepositories><pluginRepository><url>https://plug.example/</url><releases><enabled>${off}</enabled></releases></pluginRepository></pluginRepositories>" +
		"<properties><off>false</off></properties>"
	const bom = "<dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>bom</artifactId><version>1-SNAPSHOT</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>"
	repo := map[string]string{"g:bom:1-SNAPSHOT": xmlPOM("bom", ""), "g:top:1": xmlPOM("top", "<packaging>pom</packaging>"+repos),
		"g:top:2-SNAPSHOT": strings.Replace(xmlPOM("top", "<packaging>pom</packaging>"+repos), "<version>1", "<version>2-SNAPSHOT", 1), "g:a:1": xmlPOM("a", ""), "g:a:2-SNAPSHOT": strings.Replace(xmlPOM("a", ""), "<version>1", "<version>2-SNAPSHOT", 1)}
	plugin := func(v string) string {
		return "<build><plugins><plugin><artifactId>p</artifactId><version>" + v + "</version></plugin></plugins></build>"
	}
	const all = "https://all.example/ https://snap.example/ https://plug.example/"
	for _, c := range []struct{ body, want string }{
		{"<dependencies>" + xmlDep("a", "1") + "</dependencies>" + plugin("1"), "https://all.example/"},
		{"<dependencies>" + xmlDep("a", "2-SNAPSHOT") + "</dependencies>", all},
		{"<dependencies>" + xmlDep("a", "1") + "</dependencies>" + plugin("2-SNAPSHOT"), all},
		{"<dependencies>" + xmlDep("a", "1") + "</dependencies>" + plugin("1</version><dependencies>"+xmlDep("x", "2-SNAPSHOT")+"</dependencies><version>1"), all},
		{bom, all}, {"<dependencies>" + xmlDep("a", "1") + "</dependencies>" + plugin("${one}") + "<properties><off>false</off><one>1</one></properties>", "https://all.example/"},
		{"<name>snapshot parent</name>", all},
		{"<dependencies>" + xmlDep("a", "1") + "</dependencies>" + plugin("[1,)"), all}, {"<dependencies>" + xmlDep("a", "1") + "</dependencies>" + plugin("${none}"), all},
		{"<profiles>" + xmlProfile("p", "<property><name>env.CI</name></property>", "<dependencies>"+xmlDep("a", "1")+"</dependencies>") + "</profiles>", all},
		{"<name>child</name>", "https://all.example/ https://plug.example/"},
	} {
		body := repos + c.body
		if strings.Contains(body, "<name>child") { // a property of the module replaces the one of its parent
			body = "<parent><groupId>g</groupId><artifactId>top</artifactId><version>1</version></parent><properties><off>true</off></properties>"
		}
		if strings.Contains(body, "<name>snapshot") {
			body = "<parent><groupId>g</groupId><artifactId>top</artifactId><version>2-SNAPSHOT</version></parent>"
		}
		if strings.Contains(body, "<one>") {
			body = strings.Replace(body, "<properties><off>false</off></properties>", "", 1)
		}
		g := loadPOMs(t, map[string]string{"pom.xml": xmlPOM("app", body)}, repo)
		var got []string
		for _, r := range g.Repositories {
			got = append(got, r.URL)
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s: %s, want %s", c.body, s, c.want)
		}
		for _, n := range g.Components() {
			if slices.Contains(n.Sources, "https://snap.example/") != isSnapshot(n.Version) {
				t.Errorf("%s: sources %q", n.PURL, n.Sources)
			}
		}
	}
}
