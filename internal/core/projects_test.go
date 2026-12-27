package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/npm"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/pypi"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/risk"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/vuln"
)

// npmLock is the package-lock.json of a project with one dependency, or with
// none if dep is empty.
func npmLock(name, dep string) string {
	if dep == "" {
		return fmt.Sprintf(`{"name":%q,"version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":%q,"version":"1.0.0"}}}`, name, name)
	}
	n, v, _ := strings.Cut(dep, "@")
	return fmt.Sprintf(`{"name":%q,"version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":%q,"version":"1.0.0","dependencies":{%q:%q}},
"node_modules/%s":{"version":%q,"resolved":"https://registry.npmjs.org/%s/-/%s-%s.tgz","integrity":"sha512-AAAA"}}}`, name, name, n, v, n, v, n, n, v)
}

func npmManifest(name, dep string) string {
	if dep == "" {
		return fmt.Sprintf(`{"name":%q,"version":"1.0.0"}`, name)
	}
	n, v, _ := strings.Cut(dep, "@")
	return fmt.Sprintf(`{"name":%q,"version":"1.0.0","dependencies":{%q:%q}}`, name, n, v)
}

// scanAll runs ScanAll against the mock of the registries.
func scanAll(t *testing.T, dir, pol string) (*report.Overview, error) {
	t.Helper()
	srv := mock(t)
	t.Cleanup(srv.Close)
	vuln.API, vuln.EPSSURL, vuln.KEVURL = srv.URL+"/osv", srv.URL+"/epss", srv.URL+"/kev"
	risk.DepsDev, npm.Registry, npm.DownloadsAPI, pypi.Index = srv.URL+"/depsdev", srv.URL+"/npm", srv.URL+"/dl/", srv.URL+"/pypi"
	p, err := policy.Load("")
	if pol != "" {
		f := filepath.Join(t.TempDir(), "policy.yaml")
		if err := os.WriteFile(f, []byte(pol), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err = policy.Load(f)
	}
	if err != nil {
		t.Fatal(err)
	}
	ov, docs, err := ScanAll(context.Background(), Options{Dir: dir, Net: netx.New(t.TempDir(), false), Policy: p,
		Now: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC), Version: "test"}, func(string, string) {})
	if err == nil && len(docs) != len(ov.Projects) {
		t.Fatalf("%d SBOMs for %d projects", len(docs), len(ov.Projects))
	}
	return ov, err
}

func paths(ov *report.Overview) string {
	var out []string
	for _, p := range ov.Projects {
		out = append(out, p.Path)
	}
	return strings.Join(out, " ")
}

func byPath(t *testing.T, ov *report.Overview, path string) *report.ProjectReport {
	t.Helper()
	for _, p := range ov.Projects {
		if p.Path == path {
			return p
		}
	}
	t.Fatalf("no project %s in %s", path, paths(ov))
	return nil
}

// Every folder with a project of its own is scanned; the verdict is the worst
// one, and the root has the CI findings and no uncovered lockfile.
func TestScanAll(t *testing.T) {
	dir := tree(t, map[string]string{
		"package.json": npmManifest("app", ""), "package-lock.json": npmLock("app", ""),
		"web/package.json": npmManifest("web", "evil@1.0.0"), "web/package-lock.json": npmLock("web", "evil@1.0.0"),
		"tools/package.json":          npmManifest("tools", ""), // configures tools only
		"node_modules/x/package.json": npmManifest("x", "evil@1.0.0"),
		".github/workflows/ci.yml":    "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: some/action@v1\n",
		"web/.github/workflows/x.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: other/action@v1\n",
	})
	ov, err := scanAll(t, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := paths(ov); got != ". web" {
		t.Fatalf("projects %q", got)
	}
	if ov.Verdict != "FAIL" || ov.ExitCode != 1 || byPath(t, ov, "web").Verdict != "FAIL" {
		t.Errorf("verdict %s (%d), web %+v", ov.Verdict, ov.ExitCode, byPath(t, ov, "web"))
	}
	if !slices.Equal(ov.Empty, []string{"tools"}) {
		t.Errorf("without dependencies: %v", ov.Empty)
	}
	root, web := ov.Projects[0].Report, byPath(t, ov, "web").Report
	if len(root.Project.Uncovered) != 0 {
		t.Errorf("uncovered %+v", root.Project.Uncovered)
	}
	if len(root.Project.CIFiles) != 1 || len(web.Project.CIFiles) != 0 {
		t.Errorf("CI files: root %v, web %v", root.Project.CIFiles, web.Project.CIFiles)
	}

	// one SARIF run with paths relative to the repository
	b, err := ov.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Runs) != 1 {
		t.Fatalf("SARIF: %v, %d runs", err, len(doc.Runs))
	}
	uris := map[string]bool{}
	for _, r := range doc.Runs[0].Results {
		uris[r.Locations[0].PhysicalLocation.ArtifactLocation.URI] = true
	}
	if !uris["web/package-lock.json"] || !uris[".github/workflows/ci.yml"] || uris["package-lock.json"] {
		t.Errorf("SARIF paths %v", uris)
	}
}

// Workspace members belong to the project whose lockfile holds them; a member
// with a lockfile of its own is a project as well.
func TestScanAllWorkspaces(t *testing.T) {
	dir := tree(t, map[string]string{
		"package.json": `{"name":"app","version":"1.0.0","workspaces":["packages/*"]}`,
		"package-lock.json": `{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","workspaces":["packages/*"]},
"packages/a":{"name":"a","version":"1.0.0"},"packages/b":{"name":"b","version":"1.0.0"},"node_modules/a":{"resolved":"packages/a","link":true},"node_modules/b":{"resolved":"packages/b","link":true}}}`,
		"packages/a/package.json": npmManifest("a", ""),
		"packages/b/package.json": npmManifest("b", "evil@1.0.0"), "packages/b/package-lock.json": npmLock("b", "evil@1.0.0"),
		"py/pyproject.toml": "[project]\nname='py'\nversion='1'\n[tool.uv.workspace]\nmembers=['m']\n",
		"py/uv.lock": "version = 1\n[[package]]\nname = \"py\"\nversion = \"1\"\nsource = { virtual = \".\" }\n" +
			"[[package]]\nname = \"m\"\nversion = \"1\"\nsource = { editable = \"m\" }\n",
		"py/m/pyproject.toml": "[project]\nname='m'\nversion='1'\ndependencies=['requests']\n",
	})
	ov, err := scanAll(t, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := paths(ov); got != ". packages/b" {
		t.Errorf("projects %q", got)
	}
	if !slices.Equal(ov.Empty, []string{"py"}) {
		t.Errorf("without dependencies: %v (packages/a and py/m are covered)", ov.Empty)
	}
}

// A project that cannot be loaded, or a lockfile without its manifest, never
// gives PASS and does not stop the scan of the others.
func TestScanAllIncomplete(t *testing.T) {
	dir := tree(t, map[string]string{
		"ok/package.json": npmManifest("ok", ""), "ok/package-lock.json": npmLock("ok", ""), "ok/yarn.lock": "",
		"broken/package.json": "{", "broken/package-lock.json": "{",
		"lone/package-lock.json": npmLock("lone", "a@1.2.0"),
	})
	ov, err := scanAll(t, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if ov.Verdict != "INCOMPLETE" || ov.ExitCode != 2 {
		t.Errorf("verdict %s (%d)", ov.Verdict, ov.ExitCode)
	}
	if b := byPath(t, ov, "broken"); b.Verdict != "INCOMPLETE" || !strings.Contains(strings.Join(b.Report.Incomplete, "\n"), "npm: the project could not be loaded") {
		t.Errorf("broken: %s %v", b.Verdict, b.Report.Incomplete)
	}
	un := ov.Projects[0].Report.Project.Uncovered
	if got := files(un); got != "lone/package-lock.json ok/yarn.lock" {
		t.Fatalf("uncovered %q", got)
	}
	for i, want := range []string{"no package.json next to it", "which read ok/package-lock.json"} {
		if !strings.Contains(un[i].Reason, want) {
			t.Errorf("%s: %q, want %q", un[i].File, un[i].Reason, want)
		}
	}
	md := ov.Markdown()
	for _, want := range []string{"⚠️ ssca supply-chain audit: INCOMPLETE", "| `broken` | npm | 0 |", "lone/package-lock.json", "### Why the analysis is incomplete"} {
		if !strings.Contains(md, want) {
			t.Errorf("summary without %q:\n%s", want, md)
		}
	}
	if _, err := scanAll(t, t.TempDir(), ""); !errors.Is(err, ErrNoProject) {
		t.Errorf("empty directory: %v", err)
	}
}

// coverage_ignore leaves projects out, and the overview says so.
func TestScanAllLeftOut(t *testing.T) {
	dir := tree(t, map[string]string{
		"package.json": npmManifest("app", ""), "package-lock.json": npmLock("app", ""),
		"examples/a/package.json": npmManifest("a", "evil@1.0.0"), "examples/a/package-lock.json": npmLock("a", "evil@1.0.0"),
		"examples/b/package.json": npmManifest("b", "evil@1.0.0"),
	})
	ov, err := scanAll(t, dir, "extends: builtin\ncoverage_ignore: [\"examples/**\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if ov.Verdict != "PASS" || paths(ov) != "." || len(ov.LeftOut) != 2 {
		t.Errorf("verdict %s, projects %q, left out %+v", ov.Verdict, paths(ov), ov.LeftOut)
	}
	if md := ov.Markdown(); !strings.Contains(md, "Left out by the policy (coverage_ignore: examples/**): 2 projects") {
		t.Errorf("summary:\n%s", md)
	}
}

// A Maven module may be next to its parent, so the walk finds it first.
func TestScanAllMavenModules(t *testing.T) {
	mavenWorld{poms: map[string]string{"org.x:lib:1.0": ""}, released: map[string]map[string]string{}}.start(t)
	const head = "<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId><version>1</version><artifactId>"
	dir := tree(t, map[string]string{
		"core/pom.xml":      head + "core</artifactId>" + mvnDeps("org.x:lib:1.0") + "</project>",
		"parent/pom.xml":    head + "parent</artifactId><packaging>pom</packaging><modules><module>../core</module><module>in</module></modules></project>",
		"parent/in/pom.xml": head + "in</artifactId></project>",
		"other/pom.xml":     head + "other</artifactId>" + mvnDeps("org.x:lib:1.0") + "</project>",
	})
	p, err := policy.Load("")
	if err != nil {
		t.Fatal(err)
	}
	ov, _, err := ScanAll(context.Background(), Options{Dir: dir, Net: netx.New("", false), Policy: p, Version: "test"}, func(string, string) {})
	if err != nil {
		t.Fatal(err)
	}
	if got := paths(ov); got != ". other parent" {
		t.Errorf("projects %q", got)
	}
	if n := byPath(t, ov, "parent").Components; n != 2 && n != 1 {
		t.Errorf("parent: %d components", n)
	}
	component(t, byPath(t, ov, "parent").Report, "org.x:lib")
}
