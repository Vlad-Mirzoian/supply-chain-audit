package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/integrity"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

// The evidence bundle must cover every file in the output directory: files of
// an earlier run are removed, the HTML report is hashed like the others, and
// the manifest records the evaluation time of reproducible runs.
func TestEvidenceRemovesStaleFiles(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, "reachability.openvex.json")
	if err := os.WriteFile(stale, []byte(`{"statements":["old"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "notes.txt") // not an ssca output: must be kept
	if err := os.WriteFile(other, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Report{Tool: "ssca", Version: "test"}
	created := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	if err := r.Evidence(dir, map[string][]byte{"sbom.cdx.json": []byte("{}")}, created); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale VEX document of an earlier run was kept")
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("unrelated file was removed: %v", err)
	}
	var m struct {
		Created string            `json:"created"`
		Files   map[string]string `json:"files"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m.Created != "2026-10-28T12:00:00Z" {
		t.Errorf("created %q", m.Created)
	}
	entries, _ := os.ReadDir(dir)
	var outputs []string
	for _, e := range entries {
		if n := e.Name(); n != "manifest.json" && n != "notes.txt" {
			outputs = append(outputs, n)
		}
	}
	var hashed []string
	for n := range m.Files {
		hashed = append(hashed, n)
	}
	sort.Strings(hashed)
	if strings.Join(outputs, ",") != strings.Join(hashed, ",") {
		t.Errorf("manifest covers %v, directory holds %v", hashed, outputs)
	}
	for n, h := range m.Files {
		data, _ := os.ReadFile(filepath.Join(dir, n))
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != h {
			t.Errorf("hash of %s does not match", n)
		}
	}
}

// SARIF results of components point at the package's entry in the lockfile
// of its own ecosystem, not at line 1 of the first input.
func TestSARIFLocations(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"package-lock.json": `{
  "packages": {
    "": {
      "dependencies": {"ejs": "3.1.6"}
    },
    "node_modules/ejs": {
      "version": "3.1.6"
    },
    "node_modules/@acme/core": {
      "version": "1.0.0"
    }
  }
}`,
		"poetry.lock": `[[package]]
name = "flask"
version = "2.0.0"

[[package]]
name = "typing-extensions"
version = "4.0.0"
`,
	}
	for n, body := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ejs := model.NewComponent(model.NPM, "", "ejs", "3.1.6")
	core := model.NewComponent(model.NPM, "@acme", "core", "1.0.0")
	flask := model.NewComponent(model.PyPI, "", "flask", "2.0.0")
	te := model.NewComponent(model.PyPI, "", "typing_extensions", "4.0.0")
	missing := model.NewComponent(model.PyPI, "", "absent", "1.0")
	r := &Report{
		Project:    Project{Dir: dir, Inputs: []string{"package-lock.json", "poetry.lock"}},
		Components: []*model.Component{ejs, core, flask, te, missing},
	}
	// a run without findings has empty arrays, not null (SARIF 2.1.0 schema)
	if empty, err := r.SARIF(); err != nil || !strings.Contains(string(empty), `"results": []`) || !strings.Contains(string(empty), `"rules": []`) {
		t.Errorf("SARIF without findings: %v\n%s", err, empty)
	}
	for _, c := range r.Components {
		r.Findings = append(r.Findings, &model.Finding{ID: "X-" + c.Name, Kind: model.KindVulnerability,
			Component: c.PURL, Severity: model.SevHigh, Title: "t"})
	}
	b, err := r.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					Physical struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"X-ejs": "package-lock.json:6", "X-core": "package-lock.json:9",
		"X-flask": "poetry.lock:2", "X-typing_extensions": "poetry.lock:6", "X-absent": "poetry.lock:1"}
	for _, res := range doc.Runs[0].Results {
		loc := res.Locations[0].Physical
		got := loc.Artifact.URI + ":" + strconv.Itoa(loc.Region.StartLine)
		if got != want[res.RuleID] {
			t.Errorf("%s located at %s, want %s", res.RuleID, got, want[res.RuleID])
		}
	}
}

// The summary must say how many lockfile hashes were compared with the
// registry and why the others were not, so that a project whose packages all
// come from another index does not look verified.
func TestHashSummary(t *testing.T) {
	r := &Report{HashCheck: map[string]int{"verified": 2, "other-source": 168, "no-lockfile-hash": 1}}
	want := "Lockfile hashes: 2 of 171 components verified against the registry; 168 not from the public registry, 1 no hash in the lockfile."
	if got := r.HashSummary(); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if !strings.Contains(r.Markdown(), want) {
		t.Error("summary.md does not contain the hash summary")
	}
	if h, err := r.HTML(); err != nil || !strings.Contains(string(h), "2 of 171 components verified") {
		t.Errorf("report.html does not contain the hash summary (%v)", err)
	}
}

// A saved trusted root is named with its age in the readable reports and only
// when one was used.
func TestTrustedRootCopyInReports(t *testing.T) {
	r := &Report{}
	if strings.Contains(r.Markdown(), "trusted root") {
		t.Error("online report names a saved trusted root")
	}
	r.TrustedRootCopy = &integrity.RootCopy{Fetched: time.Date(2026, 11, 6, 2, 22, 0, 0, time.UTC), AgeDays: 3}
	const want = "saved copy fetched 2026-11-06, 3 days old"
	if md := r.Markdown(); !strings.Contains(md, want) {
		t.Errorf("Markdown: %s", md)
	}
	h, err := r.HTML()
	if err != nil || !strings.Contains(string(h), want) {
		t.Errorf("HTML (%v): %s", err, h)
	}
}

// Text from packages and advisories cannot break the tables of summary.md or
// insert HTML into a CI job summary: pipes and line breaks are escaped, angle
// brackets become entities, and backticks cannot end a code span.
func TestMarkdownEscaping(t *testing.T) {
	r := &Report{Project: Project{Root: "pkg:npm/app@1.0.0"}}
	r.Decision.Violations = []policy.Violation{{Rule: "band-critical", Component: "pkg:npm/a%7Cb@1.0.0|x`y",
		Finding: "GHSA-1|2", Message: "<img src=x onerror=alert(1)> line\nbreak | pipe"}}
	md := r.Markdown()
	if strings.Contains(md, "<img") || !strings.Contains(md, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("HTML not escaped:\n%s", md)
	}
	var row string
	for _, l := range strings.Split(md, "\n") {
		if strings.HasPrefix(l, "| band-critical") {
			row = l
		}
	}
	// the row keeps its 4 cells: every pipe of the text is escaped
	if n := strings.Count(row, "|") - strings.Count(row, `\|`); n != 5 {
		t.Errorf("row has %d unescaped pipes, want 5: %s", n, row)
	}
	if !strings.Contains(row, "`pkg:npm/a%7Cb@1.0.0\\|xy`") || strings.Contains(md, "line\nbreak") {
		t.Errorf("code span or line break: %s", row)
	}
}

// fullReport fills every section of the reports.
func fullReport() *Report {
	c := model.NewComponent(model.NPM, "", "body-parser", "1.20.3")
	dev := model.NewComponent(model.NPM, "", "lint", "1.0.0")
	dev.Scope = model.ScopeDev
	score := &model.Score{PURL: c.PURL, Scope: c.Scope, C: 0.8, V: 0.31, CRS: 62.1, Band: model.SevHigh, Subtree: 62.1, WorstPath: []string{"pkg:npm/express@4.21.2", c.PURL}}
	r := &Report{Tool: "ssca", Version: "test", Project: Project{Root: "pkg:npm/app@1.0.0", Ecosystem: "npm"}, Snapshot: "sha256:00",
		Stats:           Stats{Components: 2, Direct: 1, MaxDepth: 3, ByBand: map[string]int{"high": 1, "low": 1}},
		HashCheck:       map[string]int{"verified": 2},
		TrustedRootCopy: &integrity.RootCopy{Fetched: time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC), AgeDays: 3},
		Components:      []*model.Component{c, dev}, Scores: []*model.Score{score}, TopDirect: []*model.Score{score},
		Findings:      []*model.Finding{{ID: "GHSA-1", Kind: model.KindVulnerability, Component: c.PURL, Severity: model.SevHigh, Title: "flaw", Vuln: &model.Vulnerability{ID: "GHSA-1", Reachable: "yes"}}},
		FixedVersions: []model.FixedVersion{{PURL: c.PURL, BroughtInBy: []string{"pkg:npm/express@4.21.2"}, Version: "1.20.9", Fixes: []string{"GHSA-1"}}},
		CRA:           []CRACandidate{{Component: c.PURL, Vuln: "GHSA-1", CVEs: "CVE-2026-1", Reachable: "yes"}},
		Incomplete:    []string{"vulnerability data: reason of the gap"}, Notes: []string{"a note"}}
	r.Decision = policy.Decision{Verdict: "FAIL",
		Violations: []policy.Violation{{Rule: "critical-reachable-cve", Component: c.PURL, Finding: "GHSA-1", Message: "flaw"}},
		Warnings:   []policy.Violation{{Rule: "band-high", Component: c.PURL, Message: "CRS 62.1 (high)"}},
		Excepted:   []policy.Violation{{Rule: "cooldown", Component: dev.PURL, Excepted: "accepted until upgrade (SEC-1)"}}}
	return r
}

// report.html has every section of summary.md, under the same heading and in
// the same order, so that the two do not drift apart again.
func TestHTMLHasSectionsOfSummary(t *testing.T) {
	r := fullReport()
	b, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	md, page := r.Markdown(), html.UnescapeString(string(b))
	var heads []string
	for _, l := range strings.Split(md, "\n") {
		if h, ok := strings.CutPrefix(l, "### "); ok {
			heads = append(heads, h)
		}
	}
	want := []string{"Policy violations (build blocked)", "Warnings (1)", "Accepted by exceptions of the policy (1)",
		"Fixed versions of vulnerable components", "Direct dependencies with the highest subtree risk",
		"Development and test dependencies", "CRA Article 14 candidates (actively exploited)"}
	if !slices.Equal(heads, want) {
		t.Errorf("sections of summary.md: %q\nwant %q", heads, want)
	}
	pos := 0
	for _, h := range append(heads, "Highest composite risk scores", "Findings", "Notes") {
		i := strings.Index(page[pos:], "<h2>"+h+"</h2>")
		if i < 0 {
			t.Fatalf("report.html: section %q is missing or out of order", h)
		}
		pos += i
	}
	// the texts outside the sections, and the content of the shared ones
	for _, s := range []string{"ssca supply-chain audit: FAIL", "(npm), 2 components (1 direct, max depth 3), scanned in",
		"saved copy fetched 2026-11-06", "Policy: built-in default policy", "2 of 2 components verified", "CRS 62.1 (high)",
		"accepted until upgrade (SEC-1)", "1.20.9", "1 of 1", "Compatibility with the project is not checked.", "pkg:npm/express@4.21.2 → pkg:npm/body-parser@1.20.3",
		"(CVE-2026-1), reachable: yes", "incomplete: vulnerability data: reason of the gap", "No findings and no component above the low band."} {
		if !strings.Contains(md, s) {
			t.Errorf("summary.md lacks %q", s)
		}
		if !strings.Contains(page, s) {
			t.Errorf("report.html lacks %q", s)
		}
	}
	for _, band := range bands {
		row := fmt.Sprintf("<td class=\"%s\">%s</td><td>%d</td>", band, band, r.Stats.ByBand[band])
		if !strings.Contains(page, row) {
			t.Errorf("report.html lacks the band row %q", row)
		}
	}
	if !strings.Contains(md, "| `body-parser@1.20.3` | `express@4.21.2` | 1.20.9 | 1 of 1 |  |") ||
		!strings.Contains(page, "<td>body-parser@1.20.3</td><td>express@4.21.2</td><td>1.20.9</td><td>1 of 1</td><td></td>") {
		t.Error("row of the fixed version differs")
	}
	// the component table names the fixed version as well
	if scores := page[strings.Index(page, "Highest composite risk scores"):]; !strings.Contains(scores[:strings.Index(scores, "</table>")], "<td>1.20.9</td>") {
		t.Error("no fixed version in the table of component scores")
	}
}

// Sections without content are left out of both reports.
func TestEmptySectionsLeftOut(t *testing.T) {
	r := &Report{Decision: policy.Decision{Verdict: "PASS"}}
	b, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Policy violations", "Warnings", "Accepted by exceptions", "Fixed versions", "Direct dependencies", "CRA Article", "incomplete:", "Notes", "more in report.json"} {
		if strings.Contains(r.Markdown(), s) || strings.Contains(string(b), s) {
			t.Errorf("section %q in an empty report", s)
		}
	}
}

// The new tables escape text like the others; a component without a named fix
// says so, long lists of advisories are cut, and so are long tables.
func TestFixedVersionsAndExceptionsRendering(t *testing.T) {
	r := &Report{FixedVersions: []model.FixedVersion{
		{PURL: "pkg:npm/a@1|x", Direct: true, Remaining: []string{"G-1", "G-2", "G-3", "<b>", "G-5"}},
		{PURL: "pkg:maven/org.x/lib@2.0", BroughtInBy: []string{"pkg:npm/%40acme/core@1|0", "pkg:npm/c@1", "pkg:npm/d@1"}, Version: "2.1", Fixes: []string{"G-1"}}}}
	r.Decision.Excepted = []policy.Violation{{Rule: "r", Component: "pkg:npm/a@1", Excepted: "<img src=x> line\nbreak | pipe"}}
	md := r.Markdown()
	for _, s := range []string{"| `a@1\\|x` | direct | none named | 0 of 5 | G-1, G-2, G-3 and 2 more |",
		"| `org.x:lib@2.0` | `@acme/core@1\\|0` and 2 more | 2.1 | 1 of 1 |  |", "&lt;img src=x&gt; line break \\| pipe |"} {
		if !strings.Contains(md, s) {
			t.Errorf("summary.md lacks %q:\n%s", s, md)
		}
	}
	b, err := r.HTML()
	if err != nil || strings.Contains(string(b), "<img") || !strings.Contains(string(b), "<td>@acme/core@1|0 and 2 more</td>") {
		t.Errorf("HTML (%v): %s", err, b)
	}
	for i := range 45 {
		p := fmt.Sprintf("pkg:npm/p%d@1", i)
		r.FixedVersions = append(r.FixedVersions, model.FixedVersion{PURL: p, BroughtInBy: []string{"pkg:npm/top@1"}, Version: "2"})
		r.Scores = append(r.Scores, &model.Score{PURL: p})
	}
	if md := r.Markdown(); strings.Count(md, "| `top@1` | 2 |") != 8 || !strings.Contains(md, "| … 37 more |") {
		t.Errorf("table of fixed versions not cut:\n%s", md)
	}
	if b, err := r.HTML(); err != nil || strings.Count(string(b), "<td>top@1</td>") != 45 || !strings.Contains(string(b), "… 5 more in report.json") {
		t.Errorf("HTML (%v): not all fixed versions, or the cut of the scores is not named", err)
	}
}
