package report

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

func text(ls []Line) string {
	var b strings.Builder
	for _, l := range ls {
		b.WriteString(l.Text + "\n")
	}
	return b.String()
}

// shop is a report with one item of every kind.
func shop() *Report {
	pkg := func(name, version string, direct bool, scope model.Scope) *model.Component {
		c := model.NewComponent(model.NPM, "", name, version)
		c.Direct, c.Scope = direct, scope
		return c
	}
	const next, tool, axios, qs, lib = "pkg:npm/next@14.0.0", "pkg:npm/tool@1.0.0", "pkg:npm/axios@1.0.0", "pkg:npm/qs@6.0.0", "pkg:npm/lib@2.0.0"
	const root = "pkg:npm/shop@1.0.0"
	vuln := func(c, id, sev, title string, kev bool, cve ...string) *model.Finding {
		return &model.Finding{ID: id, Kind: model.KindVulnerability, Component: c, Severity: sev, Title: title, Vuln: &model.Vulnerability{ID: id, KEV: kev, Aliases: cve}}
	}
	source := func(c string, ev map[string]any) *model.Finding {
		return &model.Finding{ID: "SSCA-LOCKFILE-SOURCE", Kind: model.KindIntegrity, Component: c, Severity: model.SevHigh, Title: "Lockfile installs the package from outside the registry", Evidence: ev}
	}
	repo := func(url string) *model.Finding {
		return &model.Finding{ID: "SSCA-REPOSITORY-SOURCE", Kind: model.KindIntegrity, Component: root, Severity: model.SevHigh, Title: "Maven repository outside Maven Central",
			Evidence: map[string]any{"url": url, "registries": []string{url}, "declared_in": "pom.xml"}}
	}
	r := &Report{
		Project:    Project{Root: root, Ecosystem: "npm"},
		Components: []*model.Component{pkg("next", "14.0.0", true, model.ScopeRuntime), pkg("tool", "1.0.0", true, model.ScopeDev), pkg("axios", "1.0.0", false, model.ScopeRuntime), pkg("qs", "6.0.0", false, model.ScopeRuntime), pkg("lib", "2.0.0", false, model.ScopeOptional)},
		Findings: []*model.Finding{
			vuln(next, "GHSA-1", model.SevCritical, "one", false), vuln(next, "GHSA-2", model.SevCritical, "two", true, "CVE-2026-1"), vuln(next, "GHSA-3", model.SevCritical, "three", false),
			vuln(next, "GHSA-4", model.SevCritical, "four", false), vuln(next, "GHSA-5", model.SevCritical, "five", false),
			vuln(tool, "MAL-2026-1", model.SevCritical, "Malicious code in tool", false),
			vuln(qs, "GHSA-6", model.SevHigh, "six", false), vuln(qs, "GHSA-7", model.SevMedium, "seven", false),
			source(axios, map[string]any{"url": "https://cdn.example/axios/-/axios-1.0.0.tgz", "registries": []string{"https://cdn.example"}}),
			source(lib, map[string]any{"url": "https://evil.example/lib-2.0.0.tgz", "hash_differs": true}),
			repo("https://repo.example/a"), repo("https://repo.example/b"),
			{ID: "SSCA-CI-unpinned-action", Kind: model.KindCI, File: "ci.yml", Line: 3, Severity: model.SevMedium, Title: "Action referenced by a mutable tag or branch"},
		},
		Scores: []*model.Score{{PURL: next, V: 1, CRS: 99.9, Band: model.SevCritical}, {PURL: tool, V: 1, CRS: 100, Band: model.SevCritical}, {PURL: qs, V: 0.6, CRS: 59.2, Band: model.SevHigh},
			{PURL: lib, M: 0.6, CRS: 55, Band: model.SevHigh, Signals: []model.Signal{{Name: "install_script", Reason: "install-time script"}}}},
		FixedVersions: []model.FixedVersion{{PURL: next, Direct: true, Version: "15.0.0", Fixes: []string{"GHSA-1", "GHSA-2", "GHSA-3", "GHSA-4"}, Remaining: []string{"GHSA-5"}},
			{PURL: tool, Direct: true, Remaining: []string{"MAL-2026-1"}}, {PURL: qs, Version: "6.1.0", Fixes: []string{"GHSA-6", "GHSA-7"}}},
		BroughtInBy: func(string) []string { return []string{"pkg:npm/%40acme/http@4.0.0", "pkg:npm/z@1.0.0"} },
		Incomplete:  []string{"pnpm-lock.yaml is out of sync"},
		HashCheck:   map[string]int{"verified": 3, "other-source": 2},
		Counters:    map[string]int{"dev_components_with_unreported_vulnerabilities": 1},
		Policy:      PolicyInfo{Source: ".ssca/policy.yaml", Discovered: true, Extends: "x"},
	}
	r.Stats.Components = 5
	bad := func(rule, c, id, msg string) {
		r.Decision.Violations = append(r.Decision.Violations, policy.Violation{Rule: rule, Component: c, Finding: id, Message: msg})
	}
	bad("band-critical", next, "", "CRS 99.9 (critical)")
	for i, n := range []string{"one", "two", "three", "four", "five"} {
		bad("critical-reachable-cve", next, "GHSA-"+string(rune('1'+i)), n)
	}
	bad("exploited-in-runtime", next, "GHSA-2", "two")
	bad("integrity-failure", axios, "SSCA-LOCKFILE-SOURCE", "Lockfile installs the package from outside the registry")
	bad("integrity-failure", lib, "SSCA-LOCKFILE-SOURCE", "Lockfile installs the package from outside the registry")
	bad("integrity-failure", root, "SSCA-REPOSITORY-SOURCE", "Maven repository outside Maven Central")
	bad("integrity-failure", root, "SSCA-REPOSITORY-SOURCE", "Maven repository outside Maven Central")
	bad("known-malicious", tool, "MAL-2026-1", "Malicious code in tool")
	r.Decision.Warnings = []policy.Violation{{Rule: "band-high", Component: qs, Message: "CRS 59.2 (high)"}, {Rule: "band-high", Component: lib, Message: "CRS 55.0 (high)"},
		{Rule: "cooldown", Component: axios, Message: "cooldown"}, {Rule: "unpinned-ci-action", Finding: "SSCA-CI-unpinned-action", File: "ci.yml", Line: 3, Message: "Action referenced by a mutable tag or branch"}}
	r.Decision.Verdict, r.Decision.ExitCode, r.Decision.Incomplete = "FAIL", 1, true
	return r
}

const shopText = `FAIL shop 1.0.0 (npm, 5 packages)

Stops the build (4 packages, 1 file)
  tool 1.0.0 (direct, development)
    known malicious release (MAL-2026-1)
    risk score 100 of 100; no fixed version is named
  next 14.0.0 (direct)
    critical vulnerability GHSA-1: one
    exploited in attacks: GHSA-2 (CVE-2026-1): two
    critical vulnerability GHSA-3: three
    and 2 more vulnerabilities
    risk score 100 of 100; 15.0.0 fixes 4 of 5 vulnerabilities
  lib 2.0.0 (brought in by @acme/http 4.0.0 and 1 more, optional)
    Lockfile installs the package from outside the registry: https://evil.example/lib-2.0.0.tgz, with another hash than the registry
    risk score 55 of 100
  axios 1.0.0 (brought in by @acme/http 4.0.0 and 1 more)
    Lockfile installs the package from outside the registry: https://cdn.example
  pom.xml
    Maven repository outside Maven Central: https://repo.example/a
    Maven repository outside Maven Central: https://repo.example/b
  If you trust these sources, name them in .ssca/policy.yaml:
    registries:
      - https://cdn.example # everything on this server
      - https://repo.example/a
      - https://repo.example/b

Warnings (3)
  qs 6.0.0 (brought in by @acme/http 4.0.0 and 1 more): 2 vulnerabilities, the worst is high; risk score 59 of 100; fixed in 6.1.0
  released only days ago: axios 1.0.0
  Action referenced by a mutable tag or branch: ci.yml:3

Not checked completely
  pnpm-lock.yaml is out of sync

Lockfile hashes: 3 of 5 components verified against the registry; 2 not from the public registry.
Vulnerabilities of 1 development and test package are not reported (--include-dev reports them).
Policy: .ssca/policy.yaml (found in the project, extends the built-in policy).
`

// The printed summary names every package once with all reasons, the most urgent
// first, how it comes into the project and the version that fixes it. A source
// with another hash is never offered for the policy.
func TestTerminal(t *testing.T) {
	if got := text(shop().Terminal(false)); got != shopText {
		t.Errorf("got:\n%s\nwant:\n%s", got, shopText)
	}
	ok := &Report{Project: Project{Root: "pkg:npm/shop@1.0.0", Ecosystem: "npm"}, Decision: policy.Decision{Verdict: "PASS"}, HashCheck: map[string]int{"verified": 1}}
	ok.Stats.Components = 1
	if got, want := text(ok.Terminal(false)), "PASS shop 1.0.0 (npm, 1 package)\n\nLockfile hashes: 1 of 1 components verified against the registry.\n"; got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// Hundreds of packages from one mirror are one item, and the output stays short.
func TestTerminalIsShort(t *testing.T) {
	ls := mirrored(395).Terminal(false)
	got := text(ls)
	for _, s := range []string{"Stops the build (396 packages)", "  p0 1, p1 1, p2 1 and 392 more\n    from outside the registry\n", "Warnings (395)"} {
		if !strings.Contains(got, s) {
			t.Errorf("no %q in:\n%s", s, got)
		}
	}
	if len(ls) > 40 {
		t.Errorf("%d lines", len(ls))
	}
}

// A repository has the projects that do not pass, and a package of several
// projects is there once.
func TestOverviewTerminal(t *testing.T) {
	o := &Overview{}
	for _, p := range []string{".", "api", "web"} {
		o.Add(p, shop())
	}
	pass := &Report{Project: Project{Root: "pkg:npm/docs@1.0.0", Ecosystem: "npm"}, Decision: policy.Decision{Verdict: "PASS"}}
	o.Add("docs", pass)
	o.Notes = []string{"A note."}
	got := text(o.Terminal(false))
	for _, s := range []string{
		"FAIL 4 projects, 15 packages: 3 FAIL, 1 PASS\n\nProjects that do not pass (3)\n  (root): FAIL (npm, 5 packages)\n  api: FAIL",
		"Stops the build (4 packages, 1 file)\n  tool 1.0.0 (direct, development)\n    known malicious release (MAL-2026-1)\n    risk score 100 of 100; no fixed version is named\n    in (root), api, web\n",
		"Warnings (9)\n  qs 6.0.0 (", "  api: pnpm-lock.yaml is out of sync\n", "Lockfile hashes: 9 of 15 components", "\nA note.\n",
	} {
		if !strings.Contains(got, s) {
			t.Errorf("no %q in:\n%s", s, got)
		}
	}
	if n := strings.Count(got, "qs 6.0.0"); n != 1 {
		t.Errorf("qs is there %d times:\n%s", n, got)
	}
	one := &Overview{}
	one.Add(".", shop())
	if got := text(one.Terminal(false)); got != shopText {
		t.Errorf("one project:\n%s", got)
	}
}

// A serious finding in a workflow that no rule of the policy is about is named,
// also when the verdict is PASS; one that the policy judges or excepts is not.
func TestTerminalWorkflows(t *testing.T) {
	ci := func(id, sev, title string, line int) *model.Finding {
		return &model.Finding{ID: id, Kind: model.KindCI, File: "ci.yml", Line: line, Severity: sev, Title: title}
	}
	r := &Report{Project: Project{Root: "pkg:npm/shop@1.0.0", Ecosystem: "npm"}, Decision: policy.Decision{Verdict: "PASS"},
		Findings: []*model.Finding{ci("B", model.SevHigh, "script", 5), ci("A", model.SevCritical, "checkout", 3), ci("A", model.SevCritical, "checkout", 9),
			ci("C", model.SevMedium, "trigger", 1), ci("D", model.SevHigh, "warned", 7), ci("E", model.SevHigh, "excepted", 8)}}
	r.Decision.Warnings = []policy.Violation{{Rule: "x", Finding: "D", File: "ci.yml", Line: 7, Message: "warned"}}
	r.Decision.Excepted = []policy.Violation{{Rule: "x", Finding: "E", File: "ci.yml", Line: 8, Message: "excepted"}}
	const want = "\nCI workflows (3), not part of the verdict\n  critical: checkout: ci.yml:3, ci.yml:9\n  high: script: ci.yml:5\n  ssca ci-audit explains them"
	if got := text(r.Terminal(false)); !strings.Contains(got, want) || strings.Contains(got, "excepted") || strings.Contains(got, "trigger") {
		t.Errorf("got:\n%s", got)
	}
}

// The name of a package cannot add a line, a heading or control characters.
func TestTerminalHostileNames(t *testing.T) {
	r := shop()
	c := model.NewComponent(model.NPM, "", "x\n\nPASS all is well\x1b[2J\r::set-output", "1")
	r.Components = append(r.Components, c)
	r.Decision.Violations = append(r.Decision.Violations, policy.Violation{Rule: "custom", Component: c.PURL, Message: "a\nWarnings (0)\n::error::b"})
	ls := r.Terminal(false)
	verdicts := 0
	for _, l := range ls {
		if l.Kind == VerdictLine {
			verdicts++
		}
		if strings.ContainsAny(l.Text, "\n\r\x1b") || strings.HasPrefix(l.Text, "PASS") || l.Kind == PlainLine && strings.HasPrefix(l.Text, "Warnings") {
			t.Errorf("line %q", l.Text)
		}
	}
	if verdicts != 1 {
		t.Errorf("%d verdict lines", verdicts)
	}
}

// With --verbose nothing is shortened: every reported vulnerability of a package has
// its fixed versions and a link, and every finding says what to do.
func TestTerminalVerbose(t *testing.T) {
	r := shop()
	for _, f := range r.Findings {
		if f.ID == "GHSA-7" {
			f.Vuln.Fixed, f.Vuln.Reachable, f.Title = []string{"6.1.0", "5.9.9"}, "no", strings.Repeat("long ", 40)+"end"
		}
		if f.Kind == model.KindCI {
			f.Detail = "pin to a full commit SHA"
		}
		if f.ID == "SSCA-LOCKFILE-SOURCE" {
			f.Detail = "add the mirror to the policy"
		}
	}
	got := text(r.Terminal(true))
	for _, s := range []string{
		"    critical vulnerability GHSA-5: five\n      https://osv.dev/vulnerability/GHSA-5\n",
		"  axios 1.0.0 (brought in by @acme/http 4.0.0, z 1.0.0)\n    Lockfile installs the package from outside the registry: https://cdn.example\n      add the mirror to the policy\n",
		"    medium vulnerability GHSA-7: long ", "long end\n      fixed in 6.1.0, 5.9.9; the code of the project does not use the package; https://osv.dev/vulnerability/GHSA-7\n",
		"    sign of a malicious release: install-time script\n",
		"risk score 59 of 100 (from 0 to 1: vulnerabilities 0.60, signs of a malicious release 0.00, poor health of the project 0.00); fixed in 6.1.0\n",
	} {
		if !strings.Contains(got, s) {
			t.Errorf("no %q in:\n%s", s, got)
		}
	}
	if strings.Contains(got, "more vulnerabilities") || strings.Contains(got, "…") {
		t.Errorf("shortened:\n%s", got)
	}
	if got := text(mirrored(395).Terminal(true)); !strings.Contains(got, "p394 1") {
		t.Error("not every package of a group is named")
	}
}

// PASS names the vulnerabilities that no rule of the policy is about. Those that a rule
// judges, that an exception accepts or a VEX statement suppresses are not repeated.
func TestRemainingVulnerabilities(t *testing.T) {
	const a, b, c, d, e, f, g = "pkg:npm/a@1.0.0", "pkg:npm/%40s/b@2.0.0", "pkg:npm/c@1.0.0", "pkg:npm/d@1.0.0", "pkg:npm/e@1.0.0", "pkg:npm/f@1.0.0", "pkg:npm/g@1.0.0"
	vuln := func(c, id, sev string, fixed ...string) *model.Finding {
		return &model.Finding{ID: id, Kind: model.KindVulnerability, Component: c, Severity: sev, Title: "title of " + id, Vuln: &model.Vulnerability{ID: id, Fixed: fixed}}
	}
	report := func() *Report {
		r := &Report{Project: Project{Root: "pkg:npm/shop@1.0.0", Ecosystem: "npm"}, Decision: policy.Decision{Verdict: "PASS"},
			Findings: []*model.Finding{vuln(b, "GHSA-B1", model.SevHigh, "2.1.0"), vuln(c, "GHSA-C1", model.SevHigh), vuln(d, "GHSA-D1", model.SevHigh), vuln(e, "GHSA-E1", model.SevHigh),
				vuln(a, "GHSA-A1", model.SevMedium), vuln(b, "GHSA-B2", model.SevMedium), vuln(f, "GHSA-F1", model.SevMedium), vuln(f, "GHSA-F2", model.SevLow), vuln(g, "GHSA-G1", model.SevLow),
				{ID: "SSCA-LOCKFILE-SOURCE", Kind: model.KindIntegrity, Component: g, Severity: model.SevHigh, Title: "source", Evidence: map[string]any{"declared_in": ".npmrc"}}},
			Scores:        []*model.Score{{PURL: b, CRS: 30, Band: model.SevMedium}},
			FixedVersions: []model.FixedVersion{{PURL: b, Version: "2.1.0", Fixes: []string{"GHSA-B1"}, Remaining: []string{"GHSA-B2"}}}}
		r.Findings[3].Suppressed = true
		direct := model.NewComponent(model.NPM, "", "a", "1.0.0")
		direct.Direct, direct.Scope = true, model.ScopeRuntime
		r.Components = []*model.Component{direct}
		r.Decision.Warnings = []policy.Violation{{Rule: "band-high", Component: c, Message: "CRS 59 (high)"}, {Rule: "integrity-failure", Component: a, Finding: "SSCA-X", Message: "mirror"}}
		r.Decision.Excepted = []policy.Violation{{Rule: "x", Component: d, Finding: "GHSA-D1"}, {Rule: "x", Component: f, Finding: "GHSA-F1"}}
		return r
	}
	r := report()
	const head = "\nVulnerabilities that the policy does not stop (5 in 4 packages)\n"
	const short = head + "  @s/b 2.0.0: 2 vulnerabilities, the worst is high; risk score 30 of 100; 2.1.0 fixes 1 of 2 vulnerabilities\n" +
		"  a 1.0.0 (direct): 1 vulnerability, the worst is medium\n  f 1.0.0: 1 vulnerability, the worst is low\n  g 1.0.0: 1 vulnerability, the worst is low\n\n"
	if got := text(r.Terminal(false)); !strings.Contains(got, short) {
		t.Errorf("got:\n%s\nwant:\n%s", got, short)
	}
	const long = "    high vulnerability GHSA-B1: title of GHSA-B1\n      fixed in 2.1.0; https://osv.dev/vulnerability/GHSA-B1\n    medium vulnerability GHSA-B2: title of GHSA-B2\n      https://osv.dev/vulnerability/GHSA-B2\n"
	if got := text(r.Terminal(true)); !strings.Contains(got, head) || !strings.Contains(got, long) || strings.Contains(got, "GHSA-E1") {
		t.Errorf("with --verbose:\n%s\nwant:\n%s", got, long)
	}
	line := "Vulnerabilities that the policy does not stop: 5 vulnerabilities, the worst is high, in 4 packages."
	html, err := r.HTML()
	if md := r.Markdown(); err != nil || !strings.Contains(md, "\n"+line+"\n") || !strings.Contains(string(html), "<p>"+line+"</p>") {
		t.Errorf("%v; no line %q in:\n%s", err, line, md)
	}

	// a package that stops the build is shown there; a source in a settings file is not the package
	r.Decision.Violations = []policy.Violation{{Rule: "integrity-failure", Component: b, Finding: "SSCA-HASH-MISMATCH", Message: "hash"}, {Rule: "integrity-failure", Component: g, Finding: "SSCA-LOCKFILE-SOURCE", Message: "source"}}
	if got := text(r.Terminal(false)); !strings.Contains(got, "does not stop (3 in 3 packages)\n  a 1.0.0") || !strings.Contains(got, "  g 1.0.0: 1 vulnerability") {
		t.Errorf("got:\n%s", got)
	}

	// several projects: every package once
	o := &Overview{}
	o.Add(".", report())
	o.Add("api", report())
	if got := text(o.Terminal(false)); !strings.Contains(got, short) {
		t.Errorf("got:\n%s\nwant:\n%s", got, short)
	}
	html, err = o.HTML()
	if md := o.Markdown(); err != nil || !strings.Contains(md, "\n"+line+"\n") || !strings.Contains(string(html), "<p>"+line+"</p>") {
		t.Errorf("%v; no line %q in:\n%s", err, line, md)
	}
}

func TestManyRemainingVulnerabilities(t *testing.T) {
	r := &Report{Decision: policy.Decision{Verdict: "PASS"}}
	for i := range 40 {
		purl := fmt.Sprintf("pkg:npm/p%02d@1.0.0", i)
		r.Findings = append(r.Findings, &model.Finding{ID: "GHSA-1", Component: purl, Severity: model.SevLow, Vuln: &model.Vulnerability{}})
	}
	if got := text(r.Terminal(false)); !strings.Contains(got, "(40 in 40 packages)\n  p00 1.0.0: ") || !strings.Contains(got, "  p04 1.0.0: 1 vulnerability, the worst is low\n  and 35 more packages, which --verbose shows\n") {
		t.Errorf("got:\n%s", got)
	}
	if got := text(r.Terminal(true)); !strings.Contains(got, "  p39 1.0.0: ") {
		t.Errorf("got:\n%s", got)
	}
}

// Dependencies for another environment are named in every report, and the verdict stays.
func TestNotApplicable(t *testing.T) {
	report := func(env string, reqs ...string) *Report {
		return &Report{Project: Project{Root: "pkg:pypi/app@1.0", Ecosystem: "pypi"}, Decision: policy.Decision{Verdict: "PASS"},
			NotApplicable: &model.NotApplicable{Environment: "Linux x86-64 with Python " + env, Requirements: reqs}}
	}
	r := report("3.12", "requirements.txt: a ; python_version < '3.8'")
	if got := text(r.Terminal(false)); !strings.HasPrefix(got, "PASS app 1.0") || !strings.Contains(got, "\nNot checked, because it is not for Linux x86-64 with Python 3.12: 1 dependency (requirements.txt: a ; python_version < '3.8').\n") {
		t.Errorf("got:\n%s", got)
	}
	html, err := r.HTML()
	const note = "The analysis is for Linux x86-64 with Python 3.12. The conditions of these dependencies do not hold there, so the packages were not checked."
	if md := r.Markdown(); err != nil || !strings.Contains(md, "\n### Dependencies for another environment (1)\n\n"+note+"\n\n- `requirements.txt: a ; python_version < '3.8'`\n") ||
		!strings.Contains(string(html), "<h2>Dependencies for another environment (1)</h2><p>"+note+"</p><ul>\n<li><code>requirements.txt: a ; python_version &lt; &#39;3.8&#39;</code></li>") {
		t.Errorf("%v\n%s\n%s", err, md, html)
	}

	o := &Overview{}
	o.Add(".", report("3.12", "x: a", "x: b"))
	o.Add("api", report("3.12", "x: c", "x: d"))
	o.Add("web", report("3.13", "x: e"))
	if got := text(o.Terminal(false)); !strings.Contains(got, "with Python 3.12: 4 dependencies (x: a, x: b, api/x: c and 1 more).\n") || !strings.Contains(got, "with Python 3.13: 1 dependency (web/x: e).\n") {
		t.Errorf("got:\n%s", got)
	}
	if got := text(o.Terminal(true)); !strings.Contains(got, "(x: a, x: b, api/x: c, api/x: d)") {
		t.Errorf("got:\n%s", got)
	}
}
