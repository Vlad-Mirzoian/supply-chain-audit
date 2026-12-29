package core

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/vuln"
)

// tree writes files with the given content into a new directory.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, s := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func files(un []report.Uncovered) string {
	var out []string
	for _, u := range un {
		out = append(out, u.File)
	}
	return strings.Join(out, " ")
}

func TestUncovered(t *testing.T) {
	dir := tree(t, map[string]string{
		"package.json": "{}", "package-lock.json": "{}", "yarn.lock": "", "Cargo.lock": "", "api/uv.lock": "",
		".github/scripts/package.json": "{}", ".github/scripts/package-lock.json": "{}",
		"node_modules/a/package-lock.json": "{}", "api/.venv/x/poetry.lock": "", ".cargo/registry/src/y/Cargo.lock": "", "docs/notes.lock": "",
	})
	un := Uncovered(dir, []string{"package-lock.json"}, "", false, false)
	if got, want := files(un), ".github/scripts/package-lock.json Cargo.lock api/uv.lock yarn.lock"; got != want {
		t.Fatalf("uncovered %q, want %q", got, want)
	}
	for i, want := range []string{"ssca scan " + filepath.ToSlash(dir) + "/.github/scripts", "does not read this format", "ssca scan " + filepath.ToSlash(dir) + "/api", "which read package-lock.json"} {
		if !strings.Contains(un[i].Reason, want) {
			t.Errorf("%s: reason %q, want %q", un[i].File, un[i].Reason, want)
		}
	}
	// --ecosystem limits the scan on purpose
	if got := files(Uncovered(dir, []string{"uv.lock"}, model.PyPI, false, false)); got != "api/uv.lock" {
		t.Errorf("--ecosystem pypi: %q", got)
	}
	// --resolve replaces the lockfiles of the directory itself, nothing else
	if got := files(Uncovered(dir, []string{"package.json"}, model.NPM, true, false)); got != ".github/scripts/package-lock.json" {
		t.Errorf("--resolve: %q", got)
	}
}

func TestUncoveredUnreadableFolder(t *testing.T) {
	dir := tree(t, map[string]string{"package-lock.json": "{}", "secret/uv.lock": ""})
	secret := filepath.Join(dir, "secret")
	if err := os.Chmod(secret, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(secret, 0o755)
	if _, err := os.ReadDir(secret); err == nil {
		t.Skip("this user can read every folder") // root, or Windows
	}
	un := Uncovered(dir, []string{"package-lock.json"}, "", false, false)
	if len(un) != 1 || un[0].File != "secret" || !strings.Contains(un[0].Reason, "cannot be read") {
		t.Errorf("uncovered %+v", un)
	}
}

// A directory that is given as a symbolic link is searched like any other.
func TestUncoveredSymlink(t *testing.T) {
	dir := tree(t, map[string]string{"package.json": "{}", "package-lock.json": "{}", "api/uv.lock": ""})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip(err)
	}
	if got := files(Uncovered(link, []string{"package-lock.json"}, "", false, false)); got != "api/uv.lock" {
		t.Errorf("uncovered %q", got)
	}
	ov, err := scanAll(t, link, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := paths(ov); got != "." || len(ov.Empty) != 1 {
		t.Errorf("projects %q, without dependencies %v", got, ov.Empty)
	}
}

// A lockfile that the scan does not read makes the verdict INCOMPLETE, never
// PASS; the reports name the file.
func TestScanUncoveredLockfiles(t *testing.T) {
	srv := mock(t)
	defer srv.Close()
	vuln.API, vuln.EPSSURL, vuln.KEVURL = srv.URL+"/osv", srv.URL+"/epss", srv.URL+"/kev"
	dir := tree(t, map[string]string{
		"package.json":      `{"name":"app","version":"1.0.0"}`,
		"package-lock.json": `{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"}}}`,
		"api/uv.lock":       "", "examples/a/yarn.lock": "",
	})
	pol, err := policy.Load("")
	if err != nil {
		t.Fatal(err)
	}
	r, _, err := Scan(context.Background(), Options{Dir: dir, Net: netx.New("", false), Policy: pol, NoMetadata: true,
		Now: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Decision.Verdict != "INCOMPLETE" || r.Decision.ExitCode != 2 || len(r.Incomplete) != 1 ||
		!strings.HasPrefix(r.Incomplete[0], "2 lockfiles of the project are not covered by this scan: api/uv.lock, examples/a/yarn.lock (") {
		t.Errorf("%s %q", r.Decision.Verdict, r.Incomplete)
	}
	html, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"summary.md": r.Markdown(), "report.html": string(html)} {
		for _, want := range []string{"Not covered by this scan (2)", "api/uv.lock", "examples/a/yarn.lock"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s does not contain %q", name, want)
			}
		}
	}
}

// The policy accepts gaps by path or altogether; the reports still say that
// they exist.
func TestCoveragePolicy(t *testing.T) {
	gaps := []string{"api/uv.lock", "examples/a/yarn.lock"}
	var many []string
	for i := range 20 {
		many = append(many, fmt.Sprintf("s%02d/go.sum", i))
	}
	const section = "Not covered by this scan"
	for _, c := range []struct {
		name, pol        string
		gaps             []string
		verdict          string
		incomplete       string // text of the only reason, "" for none
		summary, notThis string
	}{
		{"no gap", "", nil, "PASS", "", "", section},
		{"one ignored", "coverage_ignore: [examples]\n", gaps, "INCOMPLETE", "1 lockfile of the project is not covered by this scan: api/uv.lock (scan every project with: ssca scan --recursive ",
			"1 file is not covered and ignored by the policy (coverage_ignore: examples).", "yarn.lock"},
		{"all ignored", "coverage_ignore: [examples, api]\n", gaps, "PASS", "", "2 files are not covered and ignored by the policy (coverage_ignore: api, examples).", section},
		{"warn", "thresholds:\n  uncovered_lockfiles: warn\n", gaps, "PASS", "", section + " (2)", "ignored by the policy"},
		{"many", "", many, "INCOMPLETE", "s04/go.sum, and 15 more (coverage_ignore or ", "| … 5 more |", "s15/go.sum"},
	} {
		all := map[string]string{"policy.yaml": "extends: builtin\n" + c.pol, "package-lock.json": "{}"}
		for _, f := range c.gaps {
			all[f] = ""
		}
		dir := tree(t, all)
		p, err := policy.Load(filepath.Join(dir, "policy.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		g := model.NewGraph(model.NewComponent(model.NPM, "", "app", "1.0.0"))
		g.Inputs = []string{"package-lock.json"}
		s := &scan{Options: Options{Dir: dir, Policy: p}, r: &report.Report{}, g: g}
		s.checkCoverage()
		s.r.Decision = p.Evaluate(policy.Subject{Graph: g, Incomplete: s.incomplete})
		if s.r.Decision.Verdict != c.verdict || len(s.r.Project.Uncovered) != len(c.gaps) {
			t.Errorf("%s: %s, %d gaps, want %s, %d", c.name, s.r.Decision.Verdict, len(s.r.Project.Uncovered), c.verdict, len(c.gaps))
		}
		if got := strings.Join(s.incomplete, "\n"); !strings.Contains(got, c.incomplete) || (got == "") != (c.incomplete == "") {
			t.Errorf("%s: incomplete %q, want %q", c.name, got, c.incomplete)
		}
		if md := s.r.Markdown(); !strings.Contains(md, c.summary) || strings.Contains(md, c.notThis) {
			t.Errorf("%s: summary\n%s", c.name, md)
		}
	}
}

// A requirements file that the graph does not come from is listed like a
// lockfile, and the policy accepts it in the same way.
func TestCoverageOfRequirements(t *testing.T) {
	const lock = "[[package]]\nname = \"a\"\nversion = \"1\"\n"
	dir := tree(t, map[string]string{"package.json": `{"name":"app"}`, "package-lock.json": "{}", "poetry.lock": lock, "requirements.txt": "a==1\n",
		"api/poetry.lock": lock, "api/requirements.txt": "a==2\n", "api/yarn.lock": ""})
	for pol, want := range map[string]struct{ verdict, reason string }{
		"": {"INCOMPLETE", "2 dependency files of the project are not covered by this scan: api/requirements.txt, api/yarn.lock ("},
		"extends: builtin\ncoverage_ignore: [api/yarn.lock]\n":                       {"INCOMPLETE", "1 dependency file of the project is not covered by this scan: api/requirements.txt ("},
		"extends: builtin\ncoverage_ignore: ['**/requirements.txt']\n":               {"INCOMPLETE", "1 lockfile of the project is not covered by this scan: api/yarn.lock ("},
		"extends: builtin\nthresholds: {uncovered_lockfiles: warn}\n":                {"PASS", ""},
		"extends: builtin\ncoverage_ignore: [api/yarn.lock, api/requirements.txt]\n": {"PASS", ""},
	} {
		ov, err := scanAll(t, dir, pol)
		if err != nil {
			t.Fatal(err)
		}
		root := ov.Projects[0].Report
		coverage := ""
		for _, s := range root.Incomplete {
			if strings.Contains(s, "not covered") {
				coverage += s
			}
		}
		if got := files(root.Project.Uncovered); got != "api/requirements.txt api/yarn.lock" || !strings.HasPrefix(coverage, want.reason) || (coverage == "") != (want.reason == "") {
			t.Errorf("%q: uncovered %q, incomplete %q", pol, got, root.Incomplete)
		}
	}
}
