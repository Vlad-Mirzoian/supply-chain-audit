package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/npm"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/risk"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/vuln"
)

// advisories serves OSV with critical vulnerabilities: names of packages by ID. One
// whose ID ends with "-low" is not critical, one with "-likely" has a high EPSS value. The
// packages exist on no registry, so the scans of the tests ask for no metadata.
func advisories(t *testing.T, byID map[string]string, exploited ...string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/osv/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct{ Name string } `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var res []map[string]any
		for _, q := range req.Queries {
			vs := []map[string]string{}
			for id, name := range byID {
				if name == q.Package.Name {
					vs = append(vs, map[string]string{"id": id})
				}
			}
			res = append(res, map[string]any{"vulns": vs})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
	})
	mux.HandleFunc("/osv/vulns/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/osv/vulns/")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "summary": "about " + id + "\n  - injected: true", "aliases": []string{"CVE-" + id},
			"severity": []map[string]string{{"type": "CVSS_V3", "score": map[bool]string{false: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", true: "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}[strings.HasSuffix(id, "-low")]}},
			"affected": []map[string]any{{"package": map[string]string{"ecosystem": "npm", "name": byID[id]},
				"ranges": []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "2.0.0"}}}}}}})
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) {
		data := []map[string]string{}
		for _, cve := range strings.Split(r.URL.Query().Get("cve"), ",") {
			if strings.HasSuffix(cve, "-likely") {
				data = append(data, map[string]string{"cve": cve, "epss": "0.97"})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	})
	mux.HandleFunc("/kev", func(w http.ResponseWriter, _ *http.Request) {
		vs := []map[string]string{}
		for _, id := range exploited {
			vs = append(vs, map[string]string{"cveID": "CVE-" + id})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": vs})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	old := []string{vuln.API, vuln.EPSSURL, vuln.KEVURL, risk.DepsDev, npm.Registry}
	vuln.API, vuln.EPSSURL, vuln.KEVURL, risk.DepsDev, npm.Registry = srv.URL+"/osv", srv.URL+"/epss", srv.URL+"/kev", srv.URL+"/depsdev", srv.URL+"/npm"
	t.Cleanup(func() {
		vuln.API, vuln.EPSSURL, vuln.KEVURL, risk.DepsDev, npm.Registry = old[0], old[1], old[2], old[3], old[4]
	})
}

// npmProject has the packages in version 1.0.0, all of them direct dependencies.
func npmProject(names ...string) map[string]string {
	deps, pkgs := []string{}, ""
	for _, n := range names {
		deps = append(deps, fmt.Sprintf("%q:%q", n, "1.0.0"))
		pkgs += fmt.Sprintf(",%q:{%q:%q}", "node_modules/"+n, "version", "1.0.0")
	}
	head := `"name":"app","version":"1.0.0","dependencies":{` + strings.Join(deps, ",") + `}`
	return map[string]string{"package.json": "{" + head + "}", "package-lock.json": `{"lockfileVersion":3,"packages":{"":{` + head + "}" + pkgs + "}}"}
}

// acceptTest runs scan and accept on a project; the policy file of a project permits
// what the servers of the test do not have.
type acceptTest struct {
	*testing.T
	dir, out string
}

func (a acceptTest) scan(args ...string) (int, string) {
	a.Helper()
	return stdout(a.T, append(append([]string{"scan", "--no-metadata", "--provenance=false", "--cache", a.TempDir(), "--out", a.out}, args...), a.dir)...)
}

func (a acceptTest) accept(args ...string) (code int, out, errs string) {
	a.Helper()
	errs = stderrDuring(a.T, func() { code, out = stdout(a.T, append(append([]string{"accept", "--out", a.out}, args...), a.dir)...) })
	return code, out, errs
}

func (a acceptTest) policy() string {
	b, _ := os.ReadFile(filepath.Join(a.dir, ".ssca", "policy.yaml"))
	return string(b)
}

// After accept a scan passes until another vulnerability becomes known.
func TestAccept(t *testing.T) {
	t.Setenv("CI", "")
	a := acceptTest{t, t.TempDir(), t.TempDir()}
	write(t, a.dir, npmProject("a", "@s/b", "clean"))
	advisories(t, map[string]string{"GHSA-1": "a", "GHSA-2": "@s/b"})
	code, text := a.scan()
	if code != exitViolation || !strings.Contains(text, "Known vulnerabilities can wait for an update: ssca accept --out "+a.out+" "+a.dir+"\n") {
		t.Fatalf("exit %d:\n%s", code, text)
	}
	t.Setenv("CI", "true")
	if _, text := a.scan(); !strings.Contains(text, "an update: run ssca scan and ssca accept in your copy of the project\n") {
		t.Errorf("in CI:\n%s", text)
	}
	code, text, errs := a.accept("--days", "10", "--reason", "ticket: 7")
	until := time.Now().UTC().AddDate(0, 0, 10).Format("2006-01-02")
	if errs != "" || !strings.HasPrefix(text, "Until "+until+", the known vulnerabilities of 2 packages can wait\n") || !strings.Contains(text, "  a 1.0.0: 1 critical") ||
		!strings.Contains(text, " with 2 exceptions. ") {
		t.Fatalf("exit %d: %s\n%s", code, errs, text)
	}
	pol, err := policy.Load(filepath.Join(a.dir, ".ssca", "policy.yaml"))
	if err != nil {
		t.Fatalf("%v:\n%s", err, a.policy())
	}
	want := []policy.Exception{
		{Component: "pkg:npm/%40s/b@1.0.0", Finding: "GHSA-2", Rule: "critical-reachable-cve", Reason: "ticket: 7", Expires: until},
		{Component: "pkg:npm/a@1.0.0", Finding: "GHSA-1", Rule: "critical-reachable-cve", Reason: "ticket: 7", Expires: until},
	}
	if !reflect.DeepEqual(pol.Exceptions, want) || pol.Extends != policy.Builtin {
		t.Errorf("exceptions %+v", pol.Exceptions)
	}
	next, text := a.scan()
	if next != code || strings.Contains(text, "Stops the build") || strings.Contains(text, "ssca accept") {
		t.Errorf("accept announced exit code %d, the scan has %d:\n%s", code, next, text)
	}
	// the same report again: the policy is another one now, and nothing is left to accept
	if code, text, errs := a.accept(); code != next || errs != "" || !strings.Contains(text, "No exception was written: the last scan found nothing") {
		t.Errorf("exit %d: %s\n%s", code, errs, text)
	}

	advisories(t, map[string]string{"GHSA-1": "a", "GHSA-2": "@s/b", "GHSA-3": "a"})
	if code, text := a.scan(); code != exitViolation || !strings.Contains(text, "GHSA-3") || strings.Contains(text, "critical vulnerability GHSA-1") {
		t.Errorf("a new vulnerability: exit %d:\n%s", code, text)
	}
	// the file exists now: it is not changed, and only the entries are on stdout
	before := a.policy()
	code, text, errs = a.accept()
	if !strings.HasPrefix(text, "  # about GHSA-3") || !strings.Contains(errs, "exists and is not changed") || a.policy() != before {
		t.Fatalf("exit %d: %s\n%s", code, errs, text)
	}
	write(t, a.dir, map[string]string{".ssca/policy.yaml": before + text})
	if again, text := a.scan(); again != code || strings.Contains(text, "Stops the build") {
		t.Errorf("exit %d after %d:\n%s", again, code, text)
	}
}

// The exception for a risk score names what the score came from, so it does not cover
// a vulnerability that becomes known later, also a small one.
func TestAcceptScore(t *testing.T) {
	a := acceptTest{t, t.TempDir(), t.TempDir()}
	write(t, a.dir, npmProject("a"))
	known := map[string]string{"GHSA-1-likely": "a", "GHSA-2": "a"}
	advisories(t, known)
	if code, text := a.scan(); code != exitViolation || !strings.Contains(text, "risk score") {
		t.Fatalf("exit %d:\n%s", code, text)
	}
	code, text, errs := a.accept()
	if errs != "" || !strings.Contains(a.policy(), "    rule: band-critical\n    known: [GHSA-1-likely, GHSA-2]\n") {
		t.Fatalf("exit %d: %s\n%s\n%s", code, errs, text, a.policy())
	}
	if next, text := a.scan(); next != code || strings.Contains(text, "Stops the build") {
		t.Errorf("exit %d after %d:\n%s", next, code, text)
	}
	known["GHSA-3-low"] = "a"
	advisories(t, known)
	if code, text := a.scan(); code != exitViolation || !strings.Contains(text, "Stops the build (1 package)\n  a 1.0.0 (direct)\n    3 vulnerabilities, the worst is critical\n    risk score ") {
		t.Errorf("exit %d:\n%s", code, text)
	}
}

// What is no ordinary vulnerability is left to a person, together with the other
// vulnerabilities and the risk score of such a package.
func TestAcceptLeaves(t *testing.T) {
	a := acceptTest{t, t.TempDir(), t.TempDir()}
	files := npmProject("a", "bad", "used")
	files[".github/workflows/w.yml"] = "on: pull_request_target\npermissions: {}\njobs:\n  a:\n    steps:\n      - run: gh pr checkout 1\n"
	write(t, a.dir, files)
	advisories(t, map[string]string{"GHSA-1": "a", "MAL-1": "bad", "GHSA-4": "bad", "GHSA-2": "used", "GHSA-3": "used"}, "GHSA-2")
	if code, text := a.scan(); code != exitViolation {
		t.Fatalf("exit %d:\n%s", code, text)
	}
	code, text, errs := a.accept()
	if code != exitViolation || errs != "" || !strings.Contains(text, "can wait\n  a 1.0.0: 1 critical") || !strings.Contains(text, "Not accepted, decide yourself (2 packages, 1 file)\n") {
		t.Errorf("exit %d: %s\n%s", code, errs, text)
	}
	if p := a.policy(); !strings.Contains(p, "GHSA-1") || strings.Contains(p, "bad@") || strings.Contains(p, "used@") || strings.Contains(p, "file:") {
		t.Errorf("policy:\n%s", p)
	}
	if code, _ := a.scan(); code != exitViolation {
		t.Errorf("exit %d after accept", code)
	}
}

func TestAcceptRecursive(t *testing.T) {
	a := acceptTest{t, t.TempDir(), t.TempDir()}
	write(t, a.dir, npmProject("a"))
	for name, s := range npmProject("a", "b") {
		write(t, a.dir, map[string]string{"api/" + name: s})
	}
	advisories(t, map[string]string{"GHSA-1": "a", "GHSA-2": "b"})
	if code, text := a.scan("--recursive"); code != exitViolation || !strings.Contains(text, "ssca accept") {
		t.Fatalf("exit %d:\n%s", code, text)
	}
	code, text, errs := a.accept()
	if errs != "" || strings.Count(a.policy(), "- component:") != 2 {
		t.Fatalf("exit %d: %s\n%s\n%s", code, errs, text, a.policy())
	}
	if next, text := a.scan("--recursive"); next != code || strings.Contains(text, "Stops the build") {
		t.Errorf("exit %d after %d:\n%s", next, code, text)
	}
}

// A report that is not about the present project, policy and program is refused, and
// the policy file is never written to another place or over something.
func TestAcceptRefuses(t *testing.T) {
	outside, scanned := t.TempDir(), acceptTest{t, t.TempDir(), t.TempDir()}
	write(t, scanned.dir, npmProject("a"))
	advisories(t, map[string]string{"GHSA-1": "a"})
	scanned.scan()
	for name, tc := range map[string]struct {
		change func(a acceptTest)
		args   []string
		want   string
	}{
		"no report":        {func(a acceptTest) { _ = os.RemoveAll(a.out) }, nil, "run ssca scan first"},
		"lockfile changed": {func(a acceptTest) { write(a.T, a.dir, npmProject("a", "c")) }, nil, "package-lock.json is not the file that was scanned: run ssca scan again"},
		"another policy":   {func(a acceptTest) { write(a.T, a.dir, map[string]string{".ssca/policy.yaml": "extends: builtin\n"}) }, nil, "another policy"},
		"another version":  {func(a acceptTest) { Version += "x" }, nil, "was written by ssca"},
		"report changed":   {func(a acceptTest) { write(a.T, a.out, map[string]string{"report.json": "{}"}) }, nil, "is not the file that the scan has written"},
		"days":             {nil, []string{"--days", "0"}, "--days"},
		"too many days":    {nil, []string{"--days", "3650"}, "--days"},
		"no reason":        {nil, []string{"--reason", " "}, "--reason"},
		"folder is a link": {func(a acceptTest) { link(a.T, outside, filepath.Join(a.dir, ".ssca")) }, nil, "outside"},
		"file is a link": {func(a acceptTest) {
			link(a.T, filepath.Join(outside, "x"), filepath.Join(a.dir, ".ssca", "policy.yaml"))
		}, nil, "exists"},
		"link to a new file": {func(a acceptTest) { link(a.T, filepath.Join(a.dir, "x"), filepath.Join(a.dir, ".ssca", "policy.yaml")) }, nil, "exists"},
	} {
		t.Run(name, func(t *testing.T) {
			old := Version
			defer func() { Version = old }()
			a := acceptTest{t, t.TempDir(), t.TempDir()}
			if err := errors.Join(os.CopyFS(a.dir, os.DirFS(scanned.dir)), os.CopyFS(a.out, os.DirFS(scanned.out))); err != nil {
				t.Fatal(err)
			}
			if tc.change != nil {
				tc.change(a)
			}
			before := a.policy()
			code, text, errs := a.accept(tc.args...)
			if code != exitUsage || text != "" || !strings.Contains(errs, tc.want) {
				t.Errorf("exit %d, want %q: %s\n%s", code, tc.want, errs, text)
			}
			if a.policy() != before {
				t.Errorf("the policy was written:\n%s", a.policy())
			}
		})
	}
	if es, err := os.ReadDir(outside); err != nil || len(es) > 0 {
		t.Errorf("written outside: %v %v", es, err)
	}
}

func link(t *testing.T, to, from string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(from), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(to, from); err != nil {
		t.Skip(err)
	}
}

func TestAcceptCommand(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{".ssca/policy.yaml": "extends: builtin\n"})
	for _, tc := range []struct{ dir, out, policy, want string }{
		{".", defaultOut, "", "ssca accept"},
		{".", defaultOut, policy.Builtin, "ssca accept"},
		{dir, defaultOut, policy.Builtin, ""},
		{"my app", "/tmp/o", "ci/p.yaml", "ssca accept --policy ci/p.yaml --out /tmp/o 'my app'"},
		{"it's;x", defaultOut, "", `ssca accept 'it'\''s;x'`},
	} {
		if got := acceptCommand(tc.dir, tc.out, tc.policy); got != tc.want {
			t.Errorf("%+v: %q", tc, got)
		}
	}
}
