// Package report is the output part of module M6: the JSON report, SARIF
// 2.1.0 for code-scanning dashboards, Markdown for pull requests, HTML, and
// the evidence bundle with hashes of all inputs and outputs.
package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/integrity"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

// Report is the complete result of one scan.
type Report struct {
	Tool    string    `json:"tool"`
	Version string    `json:"version"`
	Started time.Time `json:"started"`
	// EvaluatedAt is the evaluation time: the time against which release
	// ages, VEX statements and policy exceptions are judged (--now in a
	// reproducible run, else the start of the run).
	EvaluatedAt time.Time          `json:"evaluated_at"`
	DurationSec float64            `json:"duration_seconds"`
	Stages      map[string]float64 `json:"stage_seconds"`
	Project     Project            `json:"project"`
	Scope       ScopeInfo          `json:"scope"`
	Snapshot    string             `json:"data_snapshot"`
	// SnapshotSeal is the ID of the sealed snapshot an offline run used.
	SnapshotSeal string `json:"data_snapshot_seal,omitempty"`
	// TrustedRootCopy is set when --offline verified signatures against the
	// saved Sigstore trusted root, whose date and age a reader should see.
	TrustedRootCopy *integrity.RootCopy `json:"trusted_root_copy,omitempty"`
	Policy          PolicyInfo          `json:"policy"`
	Network         map[string]int64    `json:"network"`
	Stats           Stats               `json:"stats"`
	Findings        []*model.Finding    `json:"findings"`
	Scores          []*model.Score      `json:"scores"`
	TopDirect       []*model.Score      `json:"top_direct_dependencies"`
	// FixedVersions names for the components with reported advisories the
	// version that fixes them, the highest score first.
	FixedVersions []model.FixedVersion `json:"fixed_versions,omitempty"`
	// BroughtInBy returns the direct dependencies through which a transitive
	// component comes into the project.
	BroughtInBy func(purl string) []string `json:"-"`

	Incomplete []string `json:"incomplete,omitempty"`
	// NotApplicable are dependencies of the project for another version of Python or
	// another platform, which were not analysed.
	NotApplicable *model.NotApplicable `json:"not_applicable,omitempty"`

	Notes    []string        `json:"notes,omitempty"`
	Decision policy.Decision `json:"decision"`
	CRA      []CRACandidate  `json:"cra_article14_candidates"`
	Counters map[string]int  `json:"counters"`
	// HashCheck counts the components by outcome of the lockfile hash check
	// (integrity.Hash* values), so that unchecked components are visible.
	HashCheck  map[string]int     `json:"hash_check"`
	Components []*model.Component `json:"components"`
	// Reachability is the package-level verdict for every component (yes/no).
	Reachability map[string]string `json:"reachability,omitempty"`
}

// PolicyInfo names the policy that a scan applied, so that a report shows
// whether the project's own rules were used.
type PolicyInfo struct {
	// Source is "built-in" or the policy file (relative to the project
	// directory when Discovered).
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
	// Discovered: the file was found in the project (.ssca/policy.yaml)
	// rather than given with --policy.
	Discovered bool `json:"discovered,omitempty"`
	// Forced: --policy builtin, the project's policy file (if any) was
	// deliberately not used.
	Forced bool `json:"forced,omitempty"`
	// Extends names the policy that the file changes (extends: builtin):
	// "built-in sha256:<hash>", so that a report shows which version of the
	// built-in rules took part in the decision.
	Extends string `json:"extends,omitempty"`
}

// Describe is the one-line description used in the summaries.
func (p PolicyInfo) Describe() string {
	switch {
	case p.Forced:
		return "built-in default policy (--policy builtin)"
	case p.Source == "" || p.Source == "built-in":
		return "built-in default policy (the project has no .ssca/policy.yaml)"
	case p.Discovered:
		return p.Source + " (found in the project" + p.extendsNote() + ")"
	}
	return p.Source + " (--policy" + p.extendsNote() + ")"
}

func (p PolicyInfo) extendsNote() string {
	if p.Extends == "" {
		return ""
	}
	return ", extends the built-in policy"
}

// Project describes the audited project and its inputs.
type Project struct {
	Dir         string            `json:"dir"`
	Root        string            `json:"root"`
	Ecosystem   string            `json:"ecosystem"`
	Inputs      []string          `json:"inputs"`
	InputHashes map[string]string `json:"input_sha256"`
	CIFiles     []string          `json:"ci_files,omitempty"`
	// Uncovered lists the lockfiles in the project directory that the scan
	// did not read, so that a report never passes for the audit of the whole
	// project when it is not.
	Uncovered []Uncovered `json:"uncovered_lockfiles,omitempty"`
}

// Uncovered is a lockfile, another file with dependencies or an unreadable folder whose packages
// are not part of the scan.
type Uncovered struct {
	File string `json:"file"`
	// Tool is the package manager that writes the file.
	Tool string `json:"tool,omitempty"`
	// Reason says why the file was not read and, if ssca can read it, how to
	// scan it.
	Reason string `json:"reason"`
	// Ignored is the pattern of coverage_ignore that accepts the gap.
	Ignored string `json:"ignored_by,omitempty"`
}

// ScopeInfo records which dependency scopes were analysed and how.
type ScopeInfo struct {
	// Graph is "all" (development and test dependencies included) or
	// "runtime" (--runtime-only).
	Graph string `json:"graph"`
	// Vulnerabilities is "runtime" (the default: vulnerabilities of
	// development and test dependencies are not reported) or "all"
	// (--include-dev).
	Vulnerabilities string `json:"vulnerabilities"`
	// DevHeuristics says whether metadata and malicious-package indicators
	// were computed for development and test dependencies.
	DevHeuristics bool `json:"dev_heuristics"`
}

// Stats summarises the graph.
type Stats struct {
	Components int            `json:"components"`
	Direct     int            `json:"direct"`
	Edges      int            `json:"edges"`
	MaxDepth   int            `json:"max_depth"`
	ByDepth    map[int]int    `json:"by_depth"`
	Cycles     int            `json:"cycles"`
	Conflicts  int            `json:"conflicts"`
	ByBand     map[string]int `json:"by_band"`
	ByScope    map[string]int `json:"by_scope"`
}

// CRACandidate is an actively exploited vulnerability in a shipped component
// (Cyber Resilience Act, Article 14).
type CRACandidate struct {
	Component string `json:"component"`
	Vuln      string `json:"vulnerability"`
	CVEs      string `json:"cves"`
	Reachable string `json:"reachable"`
}

// HashFile returns the SHA-256 of a file.
func HashFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return hashOf(b)
}

func hashOf(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ---------------------------------------------------------------- SARIF

func level(sev string) string {
	switch sev {
	case model.SevCritical, model.SevHigh:
		return "error"
	case model.SevMedium:
		return "warning"
	}
	return "note"
}

// SARIF renders findings as SARIF 2.1.0.
func (r *Report) SARIF() ([]byte, error) {
	l := newSARIF()
	l.add(r, ".")
	return l.render(r.Version)
}

// sarifRule describes a rule in the run of a SARIF file.
type sarifRule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Desc struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
	Props map[string]any `json:"properties"`
}

// sarifRun collects the findings of one or more reports in one run: GitHub
// code scanning does not combine several runs of a tool.
type sarifRun struct {
	rules   map[string]*sarifRule
	results []map[string]any
	seen    map[string]int // fingerprint -> results that have it
}

func newSARIF() *sarifRun {
	// SARIF 2.1.0 requires arrays: a run without findings has "results": []
	return &sarifRun{rules: map[string]*sarifRule{}, results: []map[string]any{}, seen: map[string]int{}}
}

// add adds the findings of the project in a folder of the repository ("." for
// the scanned directory itself, whose fingerprints do not name the folder).
func (l *sarifRun) add(r *Report, folder string) {
	lockfile := "package.json"
	if len(r.Project.Inputs) > 0 {
		lockfile = r.Project.Inputs[0]
	}
	loc := newLocator(r.Project.Dir, r.Project.Inputs)
	comps := map[string]*model.Component{}
	for _, c := range r.Components {
		comps[c.PURL] = c
	}
	for _, f := range r.Findings {
		if f.Suppressed {
			continue
		}
		rid := f.ID
		if f.Rule != "" && f.Kind != model.KindVulnerability {
			rid = "ssca/" + f.Rule
		}
		if _, ok := l.rules[rid]; !ok {
			x := &sarifRule{ID: rid, Name: string(f.Kind)}
			x.Desc.Text = f.Title
			x.Props = map[string]any{"tags": []string{"supply-chain", string(f.Kind)}}
			if f.Vuln != nil {
				x.Props["security-severity"] = fmt.Sprintf("%.1f", f.Vuln.CVSS)
			}
			l.rules[rid] = x
		}
		uri, line := f.File, f.Line
		if uri == "" {
			uri, line = loc.find(comps[f.Component])
		}
		if uri == "" {
			uri = lockfile
		}
		if line < 1 {
			line = 1
		}
		msg := f.Title
		if f.Component != "" {
			msg = f.Component + ": " + msg
		}
		if f.Detail != "" {
			msg += " — " + f.Detail
		}
		fp := []string{rid, f.Component, f.File}
		if f.Kind == model.KindCI {
			// several findings of one CI rule in one file (two unpinned
			// actions) differ only in what they name; the line is left out
			// so that the fingerprint survives edits above the finding
			fp = append(fp, f.Title, f.Detail)
		}
		if folder != "." {
			fp = append(fp, folder)
		}
		id := fingerprint(fp...)
		if l.seen[id]++; l.seen[id] > 1 {
			// the same action twice in one file: code scanning would show
			// results with equal fingerprints as one
			id = fingerprint(append(fp, fmt.Sprint(l.seen[id]))...)
		}
		res := map[string]any{
			"ruleId": rid, "level": level(f.Severity), "message": map[string]string{"text": msg},
			"locations": []map[string]any{{"physicalLocation": map[string]any{
				"artifactLocation": map[string]string{"uri": path.Join(folder, filepath.ToSlash(uri))},
				"region":           map[string]int{"startLine": line}}}},
			"partialFingerprints": map[string]string{"ssca/v1": id},
		}
		l.results = append(l.results, res)
	}
}

func (l *sarifRun) render(version string) ([]byte, error) {
	ids := make([]string, 0, len(l.rules))
	for id := range l.rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rl := []*sarifRule{}
	for _, id := range ids {
		rl = append(rl, l.rules[id])
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []map[string]any{{
			"tool":    map[string]any{"driver": map[string]any{"name": "ssca", "version": version, "informationUri": model.HomeURL, "rules": rl}},
			"results": l.results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func fingerprint(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h[:12])
}

// ------------------------------------------- parts of summary.md and HTML

// Headings of the sections that summary.md and report.html share. The HTML
// report has every section of the summary, in the same order, and adds the
// tables of scores and findings and the notes.
const (
	headUncovered  = "Not covered by this scan (%d)"
	headViolations = "Policy violations (build blocked)"
	headWarnings   = "Warnings (%d)"
	headExcepted   = "Accepted by exceptions of the policy (%d)"
	headFixed      = "Fixed versions of vulnerable components"
	headDirect     = "Direct dependencies with the highest subtree risk"
	headCRA        = "CRA Article 14 candidates (actively exploited)"
	headOther      = "Dependencies for another environment (%d)"
)

// uncoveredNote introduces the files that were not read.
const uncoveredNote = "The packages of these files were not checked, so the verdict says nothing about them."

// otherNote introduces the dependencies that were left out because of their condition.
func (r *Report) otherNote() string {
	return "The analysis is for " + r.NotApplicable.Environment + ". The conditions of these dependencies do not hold there, so the packages were not checked."
}

// fixedNote says how far the table of fixed versions can be relied on: it
// repeats the advisories and is no instruction to install the version.
const fixedNote = "The lowest version that fixes the most reported vulnerabilities, according to the advisories. " +
	"Compatibility with the project is not checked. For a transitive component, first look for a newer version of the dependency " +
	"that brings it in; override its version only if there is none. Update modules of one product together. " +
	"Test the project and scan it again afterwards."

// uncovered returns the lockfiles that were not read and that the policy does
// not ignore, and a sentence about the ignored ones.
func (r *Report) uncovered() (open []Uncovered, ignored string) {
	n, by := 0, []string{}
	for _, u := range r.Project.Uncovered {
		if u.Ignored == "" {
			open = append(open, u)
			continue
		}
		n++
		if !slices.Contains(by, u.Ignored) {
			by = append(by, u.Ignored)
		}
	}
	if n > 0 {
		ignored = fmt.Sprintf("%d %s not covered and ignored by the policy (coverage_ignore: %s).", n, plural(n, "file is", "files are"), strings.Join(by, ", "))
	}
	return open, ignored
}

var bands = []string{model.SevCritical, model.SevHigh, model.SevMedium, model.SevLow}

// highDirect returns the direct dependencies that the reports list: at most
// five, with a subtree risk of the medium band or higher.
func (r *Report) highDirect() []*model.Score {
	for i, s := range r.TopDirect {
		if i == 5 || s.Subtree < 25 {
			return r.TopDirect[:i]
		}
	}
	return r.TopDirect
}

// fixedRow is one row of the table of fixed versions.
type fixedRow struct{ Component, BroughtInBy, Version, Fixes, Remaining string }

// fixedRows builds the rows; format sets a package name (name@version) for
// the report at hand.
func (r *Report) fixedRows(format func(string) string) []fixedRow {
	var rows []fixedRow
	for _, f := range r.FixedVersions {
		row := fixedRow{Component: format(purlName(f.PURL)), BroughtInBy: "direct", Version: f.Version, Remaining: firstOf(f.Remaining, 3),
			Fixes: fmt.Sprintf("%d of %d", len(f.Fixes), len(f.Fixes)+len(f.Remaining))}
		if !f.Direct {
			var names []string
			for _, p := range f.BroughtInBy {
				names = append(names, format(purlName(p)))
			}
			row.BroughtInBy = firstOf(names, 1)
		}
		if f.Version == "" {
			row.Version = "none named"
		}
		rows = append(rows, row)
	}
	return rows
}

// firstOf joins the first n items and says how many follow.
func firstOf(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:n], ", "), len(items)-n)
}

// ---------------------------------------------------------------- Markdown

// Markdown renders a short summary for pull requests and CI job summaries.
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "## %s ssca supply-chain audit: %s\n\n", icons[r.Decision.Verdict], r.Decision.Verdict)
	fmt.Fprintf(&b, "Project %s (%s), %d components (%d direct, max depth %d), scanned in %.1f s. Data snapshot `%s`.\n\n",
		code(r.Project.Root), r.Project.Ecosystem, r.Stats.Components, r.Stats.Direct, r.Stats.MaxDepth, r.DurationSec, r.Snapshot)
	if r.TrustedRootCopy != nil {
		fmt.Fprintf(&b, "Sigstore trusted root: %s (--offline, not refreshed through TUF).\n\n", r.TrustedRootCopy)
	}
	fmt.Fprintf(&b, "Policy: %s.\n\n", r.Policy.Describe())
	fmt.Fprintf(&b, "| Band | Components |\n|---|---|\n")
	for _, band := range bands {
		fmt.Fprintf(&b, "| %s | %d |\n", band, r.Stats.ByBand[band])
	}
	if h := r.HashSummary(); h != "" {
		b.WriteString("\n" + h + "\n")
	}
	b.WriteString(uncoveredMarkdown(r.uncovered()))
	b.WriteString(r.otherMarkdown())
	if len(r.Decision.Violations) > 0 {
		b.WriteString("\n### " + headViolations + "\n\n| Rule | Component / file | Finding | Message |\n|---|---|---|---|\n")
		for _, g := range rows(r.Decision.Violations) {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", esc(ruleName(g.Violation)), g.Places.markdown(), esc(g.Finding), esc(g.Message))
		}
	}
	if len(r.Decision.Warnings) > 0 {
		fmt.Fprintf(&b, "\n### "+headWarnings+"\n\n", len(r.Decision.Warnings))
		for _, l := range warningLines(r.Decision.Warnings) {
			b.WriteString("- " + l + "\n")
		}
	}
	if s := remainingLine(r); s != "" {
		b.WriteString("\n" + s + "\n")
	}
	if len(r.Decision.Excepted) > 0 {
		fmt.Fprintf(&b, "\n### "+headExcepted+"\n\n| Rule | Component / file | Finding | Reason |\n|---|---|---|---|\n", len(r.Decision.Excepted))
		gs := rows(r.Decision.Excepted)
		for i, g := range gs {
			if i == listRows {
				fmt.Fprintf(&b, "| … %d more | | | |\n", len(gs)-listRows)
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", esc(ruleName(g.Violation)), g.Places.markdown(), esc(g.Finding), esc(g.Excepted))
		}
	}
	if rows := r.fixedRows(code); len(rows) > 0 {
		b.WriteString("\n### " + headFixed + "\n\n" + fixedNote + "\n\n| Component | Brought in by | Fixed in | Fixes | Still open |\n|---|---|---|---|---|\n")
		for i, u := range rows {
			if i == 10 {
				fmt.Fprintf(&b, "| … %d more | | | | |\n", len(rows)-10)
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", u.Component, u.BroughtInBy, esc(u.Version), u.Fixes, esc(u.Remaining))
		}
	}
	if len(r.TopDirect) > 0 {
		b.WriteString("\n### " + headDirect + "\n\n| Direct dependency | Subtree risk | Worst path |\n|---|---|---|\n")
		for _, s := range r.highDirect() {
			fmt.Fprintf(&b, "| %s | %.1f | %s |\n", code(s.PURL), s.Subtree, esc(strings.Join(s.WorstPath, " → ")))
		}
	}
	b.WriteString(r.devMarkdown())
	if len(r.CRA) > 0 {
		b.WriteString("\n### " + headCRA + "\n\n")
		for _, c := range r.CRA {
			fmt.Fprintf(&b, "- %s %s (%s), reachable: %s\n", code(c.Component), esc(c.Vuln), esc(c.CVEs), esc(c.Reachable))
		}
	}
	for _, s := range CompactIncomplete(r.Incomplete, 5) {
		fmt.Fprintf(&b, "\n> incomplete: %s", esc(s))
	}
	b.WriteString("\n")
	return Printable(b.String())
}

// icons mark the verdicts in the summaries.
var icons = map[string]string{"PASS": "✅", "FAIL": "❌", "INCOMPLETE": "⚠️"}

// otherMarkdown is the section about the dependencies for other environments.
func (r *Report) otherMarkdown() string {
	if r.NotApplicable == nil {
		return ""
	}
	s := fmt.Sprintf("\n### "+headOther+"\n\n%s\n\n", len(r.NotApplicable.Requirements), r.otherNote())
	for _, q := range r.NotApplicable.Requirements {
		s += "- " + code(q) + "\n"
	}
	return s
}

// uncoveredMarkdown is the section about the lockfiles that were not read.
func uncoveredMarkdown(open []Uncovered, ignored string) string {
	var b strings.Builder
	if len(open) > 0 {
		fmt.Fprintf(&b, "\n### "+headUncovered+"\n\n"+uncoveredNote+"\n\n| File | Package manager | Why |\n|---|---|---|\n", len(open))
		for i, u := range open {
			if i == 15 {
				fmt.Fprintf(&b, "| … %d more | | |\n", len(open)-15)
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", code(u.File), esc(u.Tool), esc(u.Reason))
		}
		if ignored != "" {
			b.WriteString("\n" + ignored + "\n")
		}
	} else if ignored != "" {
		b.WriteString("\n" + ignored + "\n")
	}
	return b.String()
}

// DevSection is what the reports say about development and test
// dependencies: how many there are, what was checked for them and the
// findings and scores that concern them.
type DevSection struct {
	Dev, Test, Extra int
	Heading          string
	Note             string
	Findings         []*model.Finding
	Scores           []*model.Score // medium band or higher
}

// Dev returns the development and test section, or nil when the graph has
// no such dependencies.
func (r *Report) Dev() *DevSection {
	d := &DevSection{}
	nonProd := map[string]bool{}
	for _, c := range r.Components {
		switch c.Scope {
		case model.ScopeDev:
			d.Dev++
		case model.ScopeTest:
			d.Test++
		case model.ScopeExtra:
			d.Extra++
		default:
			continue
		}
		nonProd[c.PURL] = true
	}
	if d.Dev+d.Test+d.Extra == 0 {
		return nil
	}
	d.Heading = "Development and test dependencies"
	if d.Extra > 0 {
		d.Heading = "Development, test and extra dependencies"
	}
	checks := "known-malicious versions, lockfile integrity and malicious-package indicators"
	if !r.Scope.DevHeuristics {
		checks = "known-malicious versions and lockfile integrity (malicious-package indicators disabled by the policy)"
	}
	d.Note = fmt.Sprintf("%d development and %d test dependencies are not shipped with the application but run on developer machines and in CI. Checked for them: %s", d.Dev, d.Test, checks)
	if d.Extra > 0 {
		d.Note = fmt.Sprintf("%d development and %d test dependencies are not shipped with the application but run on developer machines and in CI; %d packages are needed only by extras of the project, which are installed on request. Checked for them: %s", d.Dev, d.Test, d.Extra, checks)
	}
	if r.Scope.Vulnerabilities == "all" {
		d.Note += " and vulnerabilities (--include-dev)."
	} else {
		d.Note += "; vulnerabilities are not reported for them (--include-dev reports them"
		if n := r.Counters["dev_components_with_unreported_vulnerabilities"]; n > 0 {
			d.Note += fmt.Sprintf("; advisories exist for %d of them", n)
		}
		d.Note += ")."
	}
	for _, f := range r.Findings {
		if nonProd[f.Component] && !f.Suppressed {
			d.Findings = append(d.Findings, f)
		}
	}
	for _, s := range r.Scores {
		if nonProd[s.PURL] && model.SeverityRank(s.Band) >= model.SeverityRank(model.SevMedium) {
			d.Scores = append(d.Scores, s)
		}
	}
	return d
}

func (r *Report) devMarkdown() string {
	d := r.Dev()
	if d == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n### " + d.Heading + "\n\n" + d.Note + "\n")
	if len(d.Findings) > 0 {
		b.WriteString("\n| Severity | Finding | Component | Title |\n|---|---|---|---|\n")
		for i, f := range d.Findings {
			if i == 15 {
				fmt.Fprintf(&b, "| | … %d more | | |\n", len(d.Findings)-15)
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", f.Severity, esc(f.ID), code(f.Component), esc(f.Title))
		}
	}
	if len(d.Scores) > 0 {
		b.WriteString("\n| Component | Scope | CRS | Band | Signals |\n|---|---|---|---|---|\n")
		for i, s := range d.Scores {
			if i == 10 {
				fmt.Fprintf(&b, "| … %d more | | | | |\n", len(d.Scores)-10)
				break
			}
			var sig []string
			for _, x := range s.Signals {
				sig = append(sig, x.Name)
			}
			if s.Override != "" {
				sig = append(sig, s.Override)
			}
			fmt.Fprintf(&b, "| %s | %s | %.1f | %s | %s |\n", code(s.PURL), s.Scope, s.CRS, s.Band, esc(strings.Join(sig, ", ")))
		}
	}
	if len(d.Findings) == 0 && len(d.Scores) == 0 {
		b.WriteString("\nNo findings and no component above the low band.\n")
	}
	return b.String()
}

// hashLabels describe the outcomes of the lockfile hash check, in the order
// in which the summary lists them.
var hashLabels = []struct{ status, label string }{
	{integrity.HashMismatch, "differ from the registry"},
	{integrity.HashPartly, "with some hashes that PyPI does not list"},
	{integrity.HashUnavailable, "registry data unavailable"},
	{integrity.HashOtherSource, "not from the public registry"},
	{integrity.HashNoLockfile, "no hash in the lockfile"},
	{integrity.HashNoReference, "no registry hash of the same algorithm"},
	{integrity.HashNotFound, "version not on the registry"},
}

// HashSummary says for how many components the lockfile hash was compared
// with the registry, and why the others were not.
func (r *Report) HashSummary() string { return hashSummary(r.HashCheck) }

func hashSummary(count map[string]int) string {
	if len(count) == 0 {
		return ""
	}
	total := 0
	for _, n := range count {
		total += n
	}
	s := fmt.Sprintf("Lockfile hashes: %d of %d components verified against the registry", count[integrity.HashVerified], total)
	var rest []string
	for _, l := range hashLabels {
		if n := count[l.status]; n > 0 {
			rest = append(rest, fmt.Sprintf("%d %s", n, l.label))
		}
	}
	if len(rest) > 0 {
		s += "; " + strings.Join(rest, ", ")
	}
	return s + "."
}

// esc makes text safe for a cell of a Markdown table and for a list item of
// the summary: a pipe would end the cell, a line break the row, and angle
// brackets would let a package name or an advisory title insert HTML into the
// job summary of the CI system.
func esc(s string) string {
	return mdText.Replace(s)
}

var mdText = strings.NewReplacer("|", "\\|", "\r\n", " ", "\n", " ", "\r", " ", "<", "&lt;", ">", "&gt;")

// code is a value shown as inline code (purls, identifiers): inside a code
// span HTML is not interpreted, but a pipe still ends a table cell and a
// backtick would end the span, so the backticks are dropped.
func code(s string) string {
	return "`" + mdCode.Replace(s) + "`"
}

var mdCode = strings.NewReplacer("|", "\\|", "`", "", "\r\n", " ", "\n", " ", "\r", " ")

// ---------------------------------------------------------------- HTML

// scoreRows is the number of component scores that the HTML report lists.
const scoreRows = 40

const pageStyle = `<style>body{font:14px system-ui,sans-serif;margin:24px;color:#222}table{border-collapse:collapse;margin:8px 0 20px}td,th{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#f3f3f3}.critical{color:#b00020;font-weight:600}.high{color:#c75300}.medium{color:#8a6d00}.low{color:#555}.incomplete{border-left:4px solid #c75300;padding-left:8px}</style>`

var page = template.Must(template.New("r").Funcs(template.FuncMap{
	"join": strings.Join, "f1": func(x float64) string { return fmt.Sprintf("%.1f", x) },
	"rule": func(g *row) string { return ruleName(g.Violation) }, "rows": rows, "findings": findingRows,
	"count": func(format string, v []policy.Violation) string { return fmt.Sprintf(format, len(v)) },
}).Parse(placesHTML + `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>ssca report: {{.Decision.Verdict}}</title>
` + pageStyle + `</head><body>
<h1>ssca supply-chain audit: {{.Decision.Verdict}}</h1>
<p>Project <code>{{.Project.Root}}</code> ({{.Project.Ecosystem}}), {{.Stats.Components}} components ({{.Stats.Direct}} direct, max depth {{.Stats.MaxDepth}}), scanned in {{f1 .DurationSec}} s. Data snapshot <code>{{.Snapshot}}</code>.</p>
{{with .TrustedRootCopy}}<p>Sigstore trusted root: {{.}} (--offline, not refreshed through TUF).</p>{{end}}
<p>Policy: {{.Policy.Describe}}.</p>
<table><tr><th>Band</th><th>Components</th></tr>
{{range .Bands}}<tr><td class="{{.}}">{{.}}</td><td>{{index $.Stats.ByBand .}}</td></tr>
{{end}}</table>
{{with .HashSummary}}<p>{{.}}</p>{{end}}
{{with .NotCovered}}<h2>{{printf $.Head.Uncovered (len .)}}</h2><p>{{$.Head.UncoveredNote}}</p><table><tr><th>File</th><th>Package manager</th><th>Why</th></tr>
{{range .}}<tr><td>{{.File}}</td><td>{{.Tool}}</td><td>{{.Reason}}</td></tr>
{{end}}</table>{{end}}
{{with .IgnoredNote}}<p>{{.}}</p>{{end}}
{{with .NotApplicable}}<h2>{{printf $.Head.Other (len .Requirements)}}</h2><p>{{$.Head.OtherNote}}</p><ul>
{{range .Requirements}}<li><code>{{.}}</code></li>
{{end}}</ul>{{end}}
{{with .Decision.Violations}}<h2>{{$.Head.Violations}}</h2><table><tr><th>Rule</th><th>Component / file</th><th>Finding</th><th>Message</th></tr>
{{range rows .}}<tr><td>{{rule .}}</td><td>{{template "places" .Places}}</td><td>{{.Finding}}</td><td>{{.Message}}</td></tr>
{{end}}</table>{{end}}
{{with .Decision.Warnings}}<h2>{{count $.Head.Warnings .}}</h2><table><tr><th>Rule</th><th>Component / file</th><th>Finding</th><th>Message</th></tr>
{{range rows .}}<tr><td>{{.Rule}}</td><td>{{template "places" .Places}}</td><td>{{.Finding}}</td><td>{{.Message}}</td></tr>
{{end}}</table>{{end}}
{{with .RemainingLine}}<p>{{.}}</p>{{end}}
{{with .Decision.Excepted}}<h2>{{count $.Head.Excepted .}}</h2><table><tr><th>Rule</th><th>Component / file</th><th>Finding</th><th>Reason</th></tr>
{{range rows .}}<tr><td>{{rule .}}</td><td>{{template "places" .Places}}</td><td>{{.Finding}}</td><td>{{.Excepted}}</td></tr>
{{end}}</table>{{end}}
{{with .FixedRows}}<h2>{{$.Head.Fixed}}</h2><p>{{$.Head.FixedNote}}</p><table><tr><th>Component</th><th>Brought in by</th><th>Fixed in</th><th>Fixes</th><th>Still open</th></tr>
{{range .}}<tr><td>{{.Component}}</td><td>{{.BroughtInBy}}</td><td>{{.Version}}</td><td>{{.Fixes}}</td><td>{{.Remaining}}</td></tr>
{{end}}</table>{{end}}
{{if .TopDirect}}<h2>{{.Head.Direct}}</h2><table><tr><th>Direct dependency</th><th>Subtree risk</th><th>Worst path</th></tr>
{{range .HighDirect}}<tr><td>{{.PURL}}</td><td>{{f1 .Subtree}}</td><td>{{join .WorstPath " → "}}</td></tr>
{{end}}</table>{{end}}
{{with .Dev}}<h2>{{.Heading}}</h2><p>{{.Note}}</p>
{{if .Findings}}<table><tr><th>Severity</th><th>Finding</th><th>Component</th><th>Title</th></tr>
{{range .Findings}}<tr><td class="{{.Severity}}">{{.Severity}}</td><td>{{.ID}}</td><td>{{.Component}}</td><td>{{.Title}}</td></tr>
{{end}}</table>{{end}}
{{if .Scores}}<table><tr><th>Component</th><th>Scope</th><th>CRS</th><th>Band</th><th>Signals</th></tr>
{{range .Scores}}<tr><td>{{.PURL}}</td><td>{{.Scope}}</td><td class="{{.Band}}">{{f1 .CRS}}</td><td>{{.Band}}</td><td>{{range .Signals}}{{.Reason}}<br>{{end}}{{.Override}}</td></tr>
{{end}}</table>{{end}}
{{if not (or .Findings .Scores)}}<p>No findings and no component above the low band.</p>{{end}}{{end}}
{{with .CRA}}<h2>{{$.Head.CRA}}</h2><ul>
{{range .}}<li>{{.Component}} {{.Vuln}} ({{.CVEs}}), reachable: {{.Reachable}}</li>
{{end}}</ul>{{end}}
{{range .IncompleteLines}}<p class="incomplete">incomplete: {{.}}</p>
{{end}}
<h2>Highest composite risk scores</h2><table><tr><th>Component</th><th>Scope</th><th>CRS</th><th>c</th><th>V</th><th>H</th><th>M</th><th>Signals</th><th>Fixed in</th></tr>
{{range .TopScores}}<tr><td>{{.PURL}}</td><td>{{.Scope}}</td><td class="{{.Band}}">{{f1 .CRS}}</td><td>{{f1 .C}}</td><td>{{printf "%.2f" .V}}</td><td>{{printf "%.2f" .H}}</td><td>{{printf "%.2f" .M}}</td>
<td>{{range .Signals}}{{.Reason}}<br>{{end}}{{range .Expired}}<span class="low">{{.Reason}} (old release, not counted)</span><br>{{end}}{{.Override}}</td><td>{{index $.FixedIn .PURL}}</td></tr>
{{end}}</table>
{{with .MoreScores}}<p>… {{.}} more in report.json</p>{{end}}
<h2>Findings</h2><table><tr><th>Severity</th><th>ID</th><th>Component / file</th><th>Title</th><th>Status</th></tr>
{{range findings .Findings}}<tr><td class="{{.Severity}}">{{.Severity}}</td><td>{{.ID}}</td><td>{{template "places" .Places}}</td><td>{{.Title}}</td><td>{{if .Suppressed}}suppressed: {{.Reason}}{{end}}{{if .Vuln}} reachable: {{.Vuln.Reachable}}{{end}}</td></tr>
{{end}}</table>
{{with .Notes}}<h2>Notes</h2><ul>
{{range .}}<li>{{.}}</li>
{{end}}</ul>{{end}}
</body></html>`))

// htmlView gives the template the parts that Markdown computes itself.
type htmlView struct {
	*Report
	Head                   headings
	Bands, IncompleteLines []string
	FixedRows              []fixedRow
	HighDirect, TopScores  []*model.Score
	MoreScores             int
	FixedIn                map[string]string
	NotCovered             []Uncovered
	IgnoredNote            string
	RemainingLine          string
}

type headings struct{ Uncovered, UncoveredNote, Other, OtherNote, Violations, Warnings, Excepted, Fixed, FixedNote, Direct, CRA string }

// HTML renders a static HTML report.
func (r *Report) HTML() ([]byte, error) {
	n := min(len(r.Scores), scoreRows)
	v := htmlView{Report: r, Bands: bands, FixedRows: r.fixedRows(func(s string) string { return s }), HighDirect: r.highDirect(),
		TopScores: r.Scores[:n], MoreScores: len(r.Scores) - n, FixedIn: map[string]string{},
		IncompleteLines: CompactIncomplete(r.Incomplete, 5),
		Head: headings{Uncovered: headUncovered, UncoveredNote: uncoveredNote, Violations: headViolations, Warnings: headWarnings, Excepted: headExcepted,
			Fixed: headFixed, FixedNote: fixedNote, Direct: headDirect, CRA: headCRA}}
	v.NotCovered, v.IgnoredNote = r.uncovered()
	v.RemainingLine = remainingLine(r)
	if v.Head.Other = headOther; r.NotApplicable != nil {
		v.Head.OtherNote = r.otherNote()
	}
	for _, f := range r.FixedVersions {
		v.FixedIn[f.PURL] = f.Version
	}
	var b bytes.Buffer
	err := page.Execute(&b, v)
	return []byte(Printable(b.String())), err
}

// ---------------------------------------------------------------- evidence

// EvidenceFiles are the names of all files that a scan may write to the
// output directory. Files left from an earlier run are removed first, so that
// the directory never holds outputs that the manifest does not cover.
var EvidenceFiles = []string{"report.json", overviewJSON, "findings.sarif", "summary.md", "report.html",
	"sbom.cdx.json", "sbom.spdx.json", "reachability.openvex.json", "manifest.json"}

// Evidence writes the evidence bundle: all outputs plus a manifest with the
// SHA-256 of every file, the input hashes and the data snapshot id. created
// is the time recorded in the manifest (the --now time in reproducible runs).
func (r *Report) Evidence(dir string, extra map[string][]byte, created time.Time) error {
	files := map[string][]byte{}
	for k, v := range extra {
		files[k] = v
	}
	var err error
	if files["report.json"], err = json.MarshalIndent(r, "", "  "); err != nil {
		return fmt.Errorf("report.json: %w", err)
	}
	if files["findings.sarif"], err = r.SARIF(); err != nil {
		return fmt.Errorf("findings.sarif: %w", err)
	}
	if files["report.html"], err = r.HTML(); err != nil {
		return fmt.Errorf("report.html: %w", err)
	}
	files["summary.md"] = []byte(r.Markdown())
	manifest := map[string]any{
		"tool": r.Tool, "version": r.Version, "created": created.UTC().Format(time.RFC3339),
		"data_snapshot": r.Snapshot, "inputs": r.Project.InputHashes, "verdict": r.Decision.Verdict,
		"policy": r.Policy,
	}
	if r.SnapshotSeal != "" {
		manifest["data_snapshot_seal"] = r.SnapshotSeal
	}
	return writeEvidence(dir, files, manifest, nil)
}

// writeEvidence writes files and the manifest with their SHA-256 values to dir
// in place of the outputs of an earlier run. The manifest also lists hashes,
// those of files that were written before.
func writeEvidence(dir string, files map[string][]byte, manifest map[string]any, hashes map[string]string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, name := range EvidenceFiles {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if hashes == nil {
		hashes = map[string]string{}
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			return err
		}
		hashes[name] = hashOf(b)
	}
	manifest["files"] = hashes
	mb, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "manifest.json"), mb, 0o644)
}

// ruleName names the rule of a violation; a baseline rule, which applies
// whatever the policy file says, is marked as such.
func ruleName(v policy.Violation) string {
	if v.Baseline {
		return v.Rule + " (baseline)"
	}
	return v.Rule
}
