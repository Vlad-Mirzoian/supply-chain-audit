package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

// groupPlaces is the number of components or files that a row names before it
// says how many follow; ruleRows is the number of rows per rule in a list of
// warnings that is longer than listRows.
const (
	groupPlaces = 3
	listRows    = 15
	ruleRows    = 5
)

// Places are the components or files that one row of a table is about.
type Places []string

// First returns the places that the row names.
func (p Places) First() []string { return p[:min(len(p), groupPlaces)] }

// More returns the number of the others.
func (p Places) More() int { return max(len(p)-groupPlaces, 0) }

// markdown lists the first places as code and says how many follow.
func (p Places) markdown() string {
	names := make([]string, 0, groupPlaces)
	for _, s := range p.First() {
		names = append(names, code(s))
	}
	s := strings.Join(names, ", ")
	if n := p.More(); n > 0 {
		s += fmt.Sprintf(" and %d more", n)
	}
	return s
}

// place names what a finding is about: a component, or a file with its line.
func place(component, file string, line int) string {
	switch {
	case component != "" || file == "":
		return component
	case line > 0:
		return fmt.Sprintf("%s:%d", file, line)
	}
	return file
}

// row is one row of a table of violations, warnings or exceptions: the
// violations that differ only in the component or file.
type row struct {
	policy.Violation
	Places   Places
	Projects string // only in the overview of a repository
	count    int
}

// rows groups violations. A row stands where its first violation stood.
func rows(vs []policy.Violation) []*row {
	type key struct{ rule, finding, message, excepted string }
	var out []*row
	at := map[key]*row{}
	for _, v := range vs {
		k := key{ruleName(v), v.Finding, v.Message, v.Excepted}
		g := at[k]
		if g == nil {
			g = &row{Violation: v}
			at[k] = g
			out = append(out, g)
		}
		g.add(place(v.Component, v.File, v.Line))
	}
	return out
}

func (g *row) add(where string) {
	g.count++
	if where != "" && !slices.Contains(g.Places, where) {
		g.Places = append(g.Places, where)
	}
}

// warningLines are the warnings as a list. In a long one every rule keeps its
// first rows, so that hundreds of warnings of one rule do not hide the others.
func warningLines(vs []policy.Violation) []string {
	gs := rows(vs)
	long := len(gs) > listRows
	shown, left := map[string]int{}, map[string]int{}
	if long {
		for _, g := range gs {
			left[g.Rule] += g.count
		}
	}
	var out []string
	for i, g := range gs {
		if !long || shown[g.Rule] < ruleRows {
			s := "**" + esc(g.Rule) + "**"
			if len(g.Places) > 0 {
				s += " " + g.Places.markdown() + ":"
			}
			out = append(out, strings.TrimSpace(s+" "+esc(g.Message)))
			shown[g.Rule]++
			left[g.Rule] -= g.count
		}
		if last := i == len(gs)-1 || gs[i+1].Rule != g.Rule; long && last && left[g.Rule] > 0 {
			out = append(out, fmt.Sprintf("**%s** … %d more", esc(g.Rule), left[g.Rule]))
		}
	}
	return out
}

// findingRow is one row of the table of findings.
type findingRow struct {
	*model.Finding
	Places Places
}

// findingRows groups the findings that differ only in the component or file.
func findingRows(fs []*model.Finding) []*findingRow {
	type key struct {
		severity, id, title, reason, reachable string
		suppressed                             bool
	}
	var out []*findingRow
	at := map[key]*findingRow{}
	for _, f := range fs {
		k := key{severity: f.Severity, id: f.ID, title: f.Title, reason: f.Reason, suppressed: f.Suppressed}
		if f.Vuln != nil {
			k.reachable = f.Vuln.Reachable
		}
		g := at[k]
		if g == nil {
			g = &findingRow{Finding: f}
			at[k] = g
			out = append(out, g)
		}
		if p := place(f.Component, f.File, f.Line); p != "" && !slices.Contains(g.Places, p) {
			g.Places = append(g.Places, p)
		}
	}
	return out
}

// placesHTML is the cell with the places; the ones that the row does not name
// are there as well, folded.
const placesHTML = `{{define "places"}}{{range $i, $p := .First}}{{if $i}}<br>{{end}}{{$p}}{{end}}` +
	`{{with .More}}<details><summary>and {{.}} more</summary>{{range $.Rest}}{{.}}<br>{{end}}</details>{{end}}{{end}}`

// Rest returns the places that First leaves out.
func (p Places) Rest() []string { return p[len(p.First()):] }
