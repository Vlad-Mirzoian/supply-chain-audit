package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/maven"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/risk"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/vuln"
)

// mavenWorld is a fake Maven Central with deps.dev and empty vulnerability
// databases. poms maps g:a:v to the body of its POM, released the release
// dates of g:a by version; failing lists paths that answer with HTTP 403.
type mavenWorld struct {
	poms     map[string]string
	released map[string]map[string]string
	failing  []string
}

func (w mavenWorld) start(t *testing.T) {
	t.Helper()
	mux := http.NewServeMux()
	answer := func(path string, v any) {
		mux.HandleFunc(path, func(rw http.ResponseWriter, _ *http.Request) { json.NewEncoder(rw).Encode(v) })
	}
	answer("/epss", map[string]any{"data": []any{}})
	answer("/kev", map[string]any{"vulnerabilities": []any{}})
	mux.HandleFunc("/osv/querybatch", func(rw http.ResponseWriter, r *http.Request) {
		var req struct{ Queries []any }
		json.NewDecoder(r.Body).Decode(&req)
		res := make([]map[string]any, len(req.Queries))
		for i := range res {
			res[i] = map[string]any{"vulns": []any{}}
		}
		json.NewEncoder(rw).Encode(map[string]any{"results": res})
	})
	for name, versions := range w.released {
		var vs []map[string]any
		for v, d := range versions {
			vs = append(vs, map[string]any{"versionKey": map[string]string{"version": v}, "publishedAt": d + "T00:00:00Z"})
		}
		answer("/depsdev/systems/maven/packages/"+name, map[string]any{"versions": vs})
	}
	list := map[string][]string{}
	for gav, body := range w.poms {
		f := strings.Split(gav, ":")
		dir := "/central/" + strings.ReplaceAll(f[0], ".", "/") + "/" + f[1]
		list[dir] = append(list[dir], "<version>"+f[2]+"</version>")
		pom := fmt.Sprintf("<project><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version>%s</project>", f[0], f[1], f[2], body)
		mux.HandleFunc(dir+"/"+f[2]+"/"+f[1]+"-"+f[2]+".pom", func(rw http.ResponseWriter, _ *http.Request) { fmt.Fprint(rw, pom) })
	}
	for dir, vs := range list {
		mux.HandleFunc(dir+"/maven-metadata.xml", func(rw http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(rw, "<metadata><versioning><versions>"+strings.Join(vs, "")+"</versions></versioning></metadata>")
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		for _, p := range w.failing {
			if strings.Contains(r.URL.Path, p) {
				http.Error(rw, "forbidden", http.StatusForbidden)
				return
			}
		}
		mux.ServeHTTP(rw, r)
	}))
	old := []string{maven.Central, risk.DepsDev, vuln.API, vuln.EPSSURL, vuln.KEVURL}
	maven.Central, risk.DepsDev, vuln.API, vuln.EPSSURL, vuln.KEVURL = srv.URL+"/central", srv.URL+"/depsdev", srv.URL+"/osv", srv.URL+"/epss", srv.URL+"/kev"
	t.Cleanup(func() {
		srv.Close()
		maven.Central, risk.DepsDev, vuln.API, vuln.EPSSURL, vuln.KEVURL = old[0], old[1], old[2], old[3], old[4]
	})
}

func mvnDeps(gavs ...string) string {
	var b strings.Builder
	for _, gav := range gavs {
		f := strings.Split(gav, ":")
		fmt.Fprintf(&b, "<dependency><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></dependency>", f[0], f[1], f[2])
	}
	return "<dependencies>" + b.String() + "</dependencies>"
}

// scanMaven scans a project whose pom.xml has the given body on 1 December
// 2026 with the built-in policy, extended by pol.
func scanMaven(t *testing.T, body, pol string) *report.Report {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{"pom.xml": "<project><groupId>com.acme</groupId><artifactId>app</artifactId><version>1.0-SNAPSHOT</version>" + body + "</project>",
		"policy.yaml": "extends: builtin\n" + pol}
	for name, s := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := policy.Load(filepath.Join(dir, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rep, _, err := Scan(context.Background(), Options{Dir: dir, Net: netx.New("", false), Policy: p,
		Now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func component(t *testing.T, rep *report.Report, name string) *model.Component {
	t.Helper()
	for _, c := range rep.Components {
		if c.FullName() == name {
			return c
		}
	}
	t.Fatalf("no component %s", name)
	return nil
}

// An internal artifact that Maven Central has blocks the build, unless the
// POM declares the organisation's repository.
func TestScanMavenDependencyConfusion(t *testing.T) {
	mavenWorld{poms: map[string]string{"com.acme.core:billing:1.0": "", "org.x:lib:1.0": ""}}.start(t)
	const pol = "internal:\n  scopes: [com.acme]\n  registry: https://nexus.acme.example/maven/\n"
	body := mvnDeps("com.acme.core:billing:1.0", "org.x:lib:1.0")
	rep := scanMaven(t, body, pol)
	if len(rep.Findings) != 1 || rep.Findings[0].ID != "SSCA-DEP-CONFUSION" || rep.Findings[0].Component != "pkg:maven/com.acme.core/billing@1.0" || rep.Decision.ExitCode != 1 {
		t.Errorf("exit %d, findings %+v", rep.Decision.ExitCode, rep.Findings)
	}
	const repo = "<repositories><repository><url>https://nexus.acme.example/maven</url></repository></repositories>"
	if rep := scanMaven(t, repo+body, pol); len(rep.Findings) != 0 || rep.Decision.ExitCode != 0 {
		t.Errorf("internal repository declared: exit %d, findings %+v", rep.Decision.ExitCode, rep.Findings)
	}
	if rep := scanMaven(t, body, ""); len(rep.Findings) != 0 {
		t.Errorf("no internal packages in the policy: %+v", rep.Findings)
	}
}

// Versions that the POMs do not fix: the policy can make them an incomplete
// analysis. The project's own SNAPSHOT version is not one of them.
func TestScanMavenFloatingVersions(t *testing.T) {
	mavenWorld{poms: map[string]string{"org.x:lib:1.0": mvnDeps("org.x:deep:[1.0,2.0)"), "org.x:deep:1.0": "", "org.x:deep:1.4": "",
		"org.x:snap:2.0-SNAPSHOT": "", "org.x:exact:1.0": ""}}.start(t)
	const fail = "thresholds:\n  unpinned_dependencies: fail\n"
	body := mvnDeps("org.x:lib:1.0", "org.x:snap:2.0-SNAPSHOT", "org.x:exact:[1.0]")
	rep := scanMaven(t, body, "")
	if len(rep.Incomplete) != 0 || rep.Decision.ExitCode != 0 {
		t.Errorf("default (warn): exit %d, incomplete %v", rep.Decision.ExitCode, rep.Incomplete)
	}
	if got, want := FloatingText(Floating(rep.Components)), "2 Maven dependency versions are not fixed in the POMs (org.x:deep [1.0,2.0), org.x:snap 2.0-SNAPSHOT)"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if v := component(t, rep, "org.x:deep").Version; v != "1.4" {
		t.Errorf("deep %s", v)
	}
	rep = scanMaven(t, body, fail)
	if rep.Decision.ExitCode != 2 || len(rep.Incomplete) != 1 || !strings.Contains(rep.Incomplete[0], "org.x:deep [1.0,2.0)") || !strings.Contains(rep.Incomplete[0], "unpinned_dependencies: fail") {
		t.Errorf("fail: exit %d, incomplete %v", rep.Decision.ExitCode, rep.Incomplete)
	}
	if rep := scanMaven(t, mvnDeps("org.x:exact:1.0"), fail); rep.Decision.ExitCode != 0 || len(rep.Incomplete) != 0 {
		t.Errorf("exact versions: exit %d, incomplete %v", rep.Decision.ExitCode, rep.Incomplete)
	}
}

// signal returns the reason of a malicious-package signal of a component, or
// "" when it has none.
func signal(rep *report.Report, purl, name string) string {
	for _, s := range rep.Scores {
		if s.PURL == purl {
			for _, sg := range s.Signals {
				if sg.Name == name {
					return sg.Reason
				}
			}
		}
	}
	return ""
}

// An artifact whose POM relocates it is an old name that gets no further
// releases: a weak signal, like a deprecated npm package.
func TestScanMavenRelocation(t *testing.T) {
	reloc := func(s string) string {
		return "<distributionManagement><relocation>" + s + "</relocation></distributionManagement>"
	}
	mavenWorld{poms: map[string]string{
		"org.x:old:1.0":   reloc("<groupId>org.y</groupId><message>Moved to\n  org.y</message>") + mvnDeps("org.x:dep:1.0"),
		"org.y:old:1.0":   "",
		"org.x:dep:1.0":   "",
		"org.x:self:1.0":  reloc("<artifactId>self</artifactId>"),
		"org.x:named:1.0": reloc("<artifactId>renamed</artifactId><version>2.0</version>"), "org.x:renamed:2.0": "",
	}}.start(t)
	rep := scanMaven(t, mvnDeps("org.x:old:1.0", "org.x:self:1.0", "org.x:named:1.0"), "")
	for name, want := range map[string]string{
		"old": "deprecated: relocated to org.y:old:1.0: Moved to org.y", "named": "deprecated: relocated to org.x:renamed:2.0", "self": "",
	} {
		if got := signal(rep, "pkg:maven/org.x/"+name+"@1.0", "deprecated"); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if rep.Decision.ExitCode != 0 || len(rep.Incomplete) != 0 {
		t.Errorf("exit %d, incomplete %v", rep.Decision.ExitCode, rep.Incomplete)
	}
}

// A dependency that the previous release did not have and that was first
// published days before the release is a signal. One that has existed for
// years, a new module of the same project and dependencies that a project
// does not get are none.
func TestScanMavenNewDependency(t *testing.T) {
	const lib = "pkg:maven/org.x/lib@1.1.0"
	const parent = "<parent><groupId>org.x</groupId><artifactId>parent</artifactId><version>1</version></parent>"
	scope := func(name, s string) string {
		return strings.Replace(mvnDeps(name), "</version>", "</version>"+s, 1)
	}
	inner := func(s string) string {
		return strings.TrimSuffix(strings.TrimPrefix(s, "<dependencies>"), "</dependencies>")
	}
	world := func(added string) mavenWorld {
		w := mavenWorld{poms: map[string]string{"org.x:parent:1": mvnDeps("org.kept:base:1.0"),
			"org.x:lib:1.0.0": parent,
			"org.x:lib:1.1.0": "<dependencies>" + inner(mvnDeps("org.kept:base:1.0")) + added + "</dependencies>"},
			released: map[string]map[string]string{"org.x:lib": {"1.0.0": "2024-05-01", "1.1.0": "2026-11-10"},
				"com.evil:payload": {"1.0": "2026-11-08"}, "org.old:util": {"0.9": "2015-01-01", "1.0": "2026-11-09"}, "org.x:module": {"1.0": "2026-11-10"}}}
		for _, n := range []string{"org.kept:base", "com.evil:payload", "org.old:util", "org.x:module"} {
			w.poms[n+":1.0"] = ""
		}
		return w
	}
	evil := inner(mvnDeps("com.evil:payload:1.0"))
	run := func(w mavenWorld) (*report.Report, string) {
		w.start(t)
		rep := scanMaven(t, mvnDeps("org.x:lib:1.1.0"), "")
		return rep, signal(rep, lib, "young_new_dependency")
	}
	rep, got := run(world(evil + inner(mvnDeps("org.old:util:1.0", "org.x:module:1.0"))))
	if want := "new dependency com.evil:payload, org.old:util was 2.0 days old when the release was published"; got != want || len(rep.Incomplete) != 0 {
		t.Errorf("young dependency: %q, want %q; incomplete %v", got, want, rep.Incomplete)
	}
	if d := component(t, rep, "org.x:lib").Meta.NewDependencies; strings.Join(d, " ") != "com.evil:payload org.old:util" {
		t.Errorf("new dependencies %v", d)
	}
	for name, added := range map[string]string{
		"exists for years":   inner(mvnDeps("org.old:util:1.0")),
		"module of the same": inner(mvnDeps("org.x:module:1.0")),
		"test scope":         inner(scope("com.evil:payload:1.0", "<scope>test</scope>")),
		"optional":           inner(scope("com.evil:payload:1.0", "<optional>true</optional>")),
		"not in deps.dev":    inner(mvnDeps("org.kept:other:1.0")),
	} {
		w := world(added)
		w.poms["org.kept:other:1.0"] = ""
		if rep, got := run(w); got != "" || len(rep.Incomplete) != 0 {
			t.Errorf("%s: signal %q, incomplete %v", name, got, rep.Incomplete)
		}
	}

	// the parent POM of the previous release declares a part of its
	// dependencies: without it nothing can be compared
	w := world(evil)
	delete(w.poms, "org.x:parent:1")
	if rep, got := run(w); got != "" || len(rep.Incomplete) != 0 {
		t.Errorf("no repository has the parent: signal %q, incomplete %v", got, rep.Incomplete)
	}
	w = world(evil)
	w.failing = []string{"lib-1.0.0.pom"}
	if rep, got := run(w); got != "" || len(rep.Incomplete) != 1 || !strings.Contains(rep.Incomplete[0], "Maven Central") || rep.Decision.ExitCode != 2 {
		t.Errorf("previous release cannot be read: signal %q, exit %d, incomplete %v", got, rep.Decision.ExitCode, rep.Incomplete)
	}
	const boms = `<dependencyManagement><dependencies>
<dependency><groupId>org.x</groupId><artifactId>gone-bom</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency>
<dependency><groupId>org.x</groupId><artifactId>bom</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency>
</dependencies></dependencyManagement>`
	for failing, body := range map[string]string{
		"parent-1.pom": parent, "grand-1.pom": parent, "bom-1.pom": boms, // after a BOM that does not exist
	} {
		w = world(evil)
		w.poms["org.x:parent:1"] = "<parent><groupId>org.x</groupId><artifactId>grand</artifactId><version>1</version></parent>"
		w.poms["org.x:grand:1"], w.poms["org.x:bom:1"], w.poms["org.x:lib:1.0.0"] = "", "", body
		w.failing = []string{"/" + failing}
		if rep, got := run(w); got != "" || len(rep.Incomplete) != 1 || !strings.Contains(rep.Incomplete[0], "Maven Central") {
			t.Errorf("%s of the previous release cannot be read: signal %q, incomplete %v", failing, got, rep.Incomplete)
		}
	}
}

// A dependency whose parent POM (or BOM) cannot be read may bring in more than
// the graph shows, so the verdict is INCOMPLETE. Its own dependencies stay.
func TestScanMavenUnreadableParent(t *testing.T) {
	const parent = "<parent><groupId>org.x</groupId><artifactId>%s</artifactId><version>1</version></parent>"
	const bom = "<dependencyManagement><dependencies><dependency><groupId>org.x</groupId><artifactId>gone-bom</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>"
	w := mavenWorld{poms: map[string]string{
		"org.x:good-parent:1": "", "org.x:closed-parent:1": "", "org.x:base:1.0": "",
		"org.x:good:1.0":   fmt.Sprintf(parent, "good-parent"),
		"org.x:lost:1.0":   fmt.Sprintf(parent, "gone-parent") + mvnDeps("org.x:base:1.0"),
		"org.x:closed:1.0": fmt.Sprintf(parent, "closed-parent"),
		"org.x:bom:1.0":    bom,
	}, released: map[string]map[string]string{}, failing: []string{"closed-parent"}}
	w.start(t)
	for _, c := range []struct {
		dep, reason string
	}{
		{"good", ""},
		{"lost", "dependencies of org.x:lost:1.0 may be missing: parent: "},
		{"closed", "dependencies of org.x:closed:1.0 may be missing: parent: "},
		{"bom", "dependencies of org.x:bom:1.0 may be missing: BOM org.x:gone-bom: "},
	} {
		rep := scanMaven(t, mvnDeps("org.x:"+c.dep+":1.0"), "")
		text := strings.Join(rep.Incomplete, "\n")
		if c.reason == "" {
			if strings.Contains(text, "may be missing") {
				t.Errorf("%s: incomplete %q", c.dep, rep.Incomplete)
			}
			continue
		}
		if rep.Decision.Verdict != "INCOMPLETE" || strings.Count(text, c.reason) != 1 {
			t.Errorf("%s: %s %q, want %q", c.dep, rep.Decision.Verdict, rep.Incomplete, c.reason)
		}
		if c.dep == "lost" {
			component(t, rep, "org.x:base")
		}
	}
}
