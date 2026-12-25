package report

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

// mirrored is a report with n packages from another registry and n unpinned
// actions, of which two are in the same file.
func mirrored(n int) *Report {
	r := &Report{Decision: policy.Decision{Verdict: "FAIL"}, Project: Project{Root: "pkg:npm/app@1.0.0"}}
	r.Decision.Violations = append(r.Decision.Violations, policy.Violation{Rule: "band-critical", Component: "pkg:npm/next@14", Message: "CRS 100.0 (critical)"})
	for i := range n {
		p, file, line := fmt.Sprintf("pkg:npm/p%d@1", i), fmt.Sprintf(".github/workflows/w%d.yml", i/2), 10+i
		r.Decision.Violations = append(r.Decision.Violations, policy.Violation{Rule: "integrity-failure", Component: p, Finding: "SSCA-SRC", Message: "from outside the registry"})
		r.Decision.Warnings = append(r.Decision.Warnings, policy.Violation{Rule: "band-high", Component: p, Message: fmt.Sprintf("CRS %d (high)", i)})
		r.Findings = append(r.Findings, &model.Finding{ID: "SSCA-SRC", Kind: model.KindIntegrity, Component: p, Severity: model.SevHigh, Title: "from outside the registry"},
			&model.Finding{ID: "SSCA-CI", Rule: "unpinned-action", Kind: model.KindCI, File: file, Line: line, Severity: model.SevHigh, Title: "mutable tag", Detail: "a/b@v1"})
	}
	for i := range n {
		f := r.Findings[2*i+1]
		r.Decision.Warnings = append(r.Decision.Warnings, policy.Violation{Rule: "unpinned-ci-action", Finding: f.ID, File: f.File, Line: f.Line, Message: f.Title})
	}
	return r
}

// Violations that differ only in the component are one row: the summary names
// three of them and the number of the others, the page has all of them.
func TestIdenticalRowsAreGrouped(t *testing.T) {
	r := mirrored(395)
	md := r.Markdown()
	for _, s := range []string{
		"| band-critical | `pkg:npm/next@14` |  | CRS 100.0 (critical) |",
		"| integrity-failure | `pkg:npm/p0@1`, `pkg:npm/p1@1`, `pkg:npm/p2@1` and 392 more | SSCA-SRC | from outside the registry |",
		"### Warnings (790)",
		"- **band-high** `pkg:npm/p4@1`: CRS 4 (high)\n- **band-high** … 390 more\n",
		"- **unpinned-ci-action** `.github/workflows/w0.yml:10`, `.github/workflows/w0.yml:11`, `.github/workflows/w1.yml:12` and 392 more: mutable tag\n",
	} {
		if !strings.Contains(md, s) {
			t.Errorf("summary.md lacks %q", s)
		}
	}
	if n := strings.Count(md, "\n"); n > 40 {
		t.Errorf("summary.md has %d lines", n)
	}
	b, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	page := html.UnescapeString(string(b))
	// violations, warnings and findings name every place
	for s, want := range map[string]int{"pkg:npm/p394@1": 3, ".github/workflows/w197.yml:404": 2, "<summary>and 392 more</summary>": 4} {
		if n := strings.Count(page, s); n != want {
			t.Errorf("report.html has %q %d times, want %d", s, n, want)
		}
	}
	if n := strings.Count(page, "<td>integrity-failure</td>"); n != 1 {
		t.Errorf("%d rows of integrity-failure", n)
	}
}

// Rows that differ in what they say stay apart, and a short list is complete.
func TestDifferentRowsStayApart(t *testing.T) {
	vs := []policy.Violation{
		{Rule: "cve", Component: "a", Finding: "G-1", Message: "x"}, {Rule: "cve", Component: "a", Finding: "G-2", Message: "x"},
		{Rule: "cve", Component: "a", Finding: "G-1", Message: "y"}, {Rule: "cve", Component: "b", Finding: "G-1", Message: "x", Baseline: true},
		{Rule: "cve", Component: "c", Finding: "G-1", Message: "x"}, {Rule: "cve", Component: "c", Finding: "G-1", Message: "x"},
	}
	var got []string
	for _, g := range rows(vs) {
		got = append(got, ruleName(g.Violation)+" "+g.Finding+g.Message+" "+strings.Join(g.Places, ","))
	}
	if s := strings.Join(got, "; "); s != "cve G-1x a,c; cve G-2x a; cve G-1y a; cve (baseline) G-1x b" {
		t.Errorf("rows: %s", s)
	}
	r := mirrored(15)
	r.Decision.Warnings = r.Decision.Warnings[:15]
	if md := r.Markdown(); strings.Count(md, "- **band-high** `") != 15 || strings.Contains(md, "- **band-high** …") {
		t.Errorf("15 warnings are not listed in full:\n%s", md)
	}
	expired := warningLines([]policy.Violation{{Rule: "exception-expired", Message: "exception for all rules expired"}})
	if len(expired) != 1 || expired[0] != "**exception-expired** exception for all rules expired" {
		t.Errorf("warning without a component: %q", expired)
	}
}

// In the overview the packages are one row only if they occur in the same
// projects, so that the row says where each of them is.
func TestOverviewGroupsByProjects(t *testing.T) {
	v := func(c string) policy.Violation {
		return policy.Violation{Rule: "integrity-failure", Component: c, Finding: "S", Message: "m"}
	}
	o := &Overview{}
	for folder, vs := range map[string][]policy.Violation{"a": {v("x"), v("y"), v("z")}, "b": {v("x"), v("y")}} {
		o.Add(folder, &Report{Decision: policy.Decision{Verdict: "FAIL", ExitCode: 1, Violations: vs}})
	}
	if o.Projects[0].Path != "a" {
		o.Projects[0], o.Projects[1] = o.Projects[1], o.Projects[0]
	}
	md := o.Markdown()
	for _, s := range []string{"| integrity-failure | `x`, `y` | S | m | a, b |", "| integrity-failure | `z` | S | m | a |"} {
		if !strings.Contains(md, s) {
			t.Errorf("overview lacks %q:\n%s", s, md)
		}
	}
	if b, err := o.HTML(); err != nil || !strings.Contains(string(b), "<td>x<br>y</td><td>S</td><td>m</td><td>a, b</td>") {
		t.Errorf("page of the overview (%v): %s", err, b)
	}
}

// Every result has its own fingerprint, also the same action used twice in one
// file; the first one keeps the fingerprint of earlier versions.
func TestRepeatedFindingsHaveFingerprints(t *testing.T) {
	b, err := mirrored(4).SARIF()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, x := range doc.Runs[0].Results {
		seen[x.PartialFingerprints["ssca/v1"]] = true
	}
	if len(seen) != 8 || len(doc.Runs[0].Results) != 8 {
		t.Errorf("%d fingerprints of %d results", len(seen), len(doc.Runs[0].Results))
	}
	if !seen[fingerprint("ssca/unpinned-action", "", ".github/workflows/w0.yml", "mutable tag", "a/b@v1")] {
		t.Error("the first result has another fingerprint than before")
	}
}
