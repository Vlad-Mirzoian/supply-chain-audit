package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

// headRemaining is about the vulnerabilities of remaining.
const headRemaining = "Vulnerabilities that the policy does not stop"

// remaining returns the vulnerabilities that no violation, warning or exception is
// about. They do not change the verdict, but PASS must not hide them. A package that
// stops the build or has a warning about its score is shown there.
func (r *Report) remaining() []*model.Finding {
	judged, find := map[string]bool{}, r.finder()
	for _, vs := range [][]policy.Violation{r.Decision.Violations, r.Decision.Warnings, r.Decision.Excepted} {
		for _, v := range vs {
			judged[v.Component+"\n"+v.Finding] = true
			if strings.HasPrefix(v.Rule, "band-") {
				judged[v.Component] = true
			}
		}
	}
	for _, v := range r.Decision.Violations {
		if _, file := r.subject(v, find(v)); !file {
			judged[v.Component] = true
		}
	}
	var out []*model.Finding
	for _, f := range r.Findings {
		if f.Vuln != nil && !f.Suppressed && !judged[f.Component] && !judged[f.Component+"\n"+f.ID] {
			out = append(out, f)
		}
	}
	return out
}

// countOf says how many vulnerabilities the findings of a package are.
func countOf(fs []*model.Finding) string {
	worst := ""
	for _, f := range fs {
		if model.SeverityRank(f.Severity) > model.SeverityRank(worst) {
			worst = f.Severity
		}
	}
	return fmt.Sprintf("%d %s, the worst is %s", len(fs), plural(len(fs), "vulnerability", "vulnerabilities"), worst)
}

// remaining shows the packages with these vulnerabilities, the worst first.
func (t *terminal) remaining() {
	var found []*item
	at, seen := map[string]*item{}, map[string]bool{}
	for _, p := range t.parts {
		byPackage := map[string][]*model.Finding{}
		var order []string
		for _, f := range p.Report.remaining() {
			if byPackage[f.Component] == nil {
				order = append(order, f.Component)
			}
			byPackage[f.Component] = append(byPackage[f.Component], f)
			seen[f.Component+"\n"+f.ID] = true
		}
		for _, purl := range order {
			fs, where := byPackage[purl], p.where(purl)
			if i := at[purl]; i != nil { // several projects have it
				if i.where != where {
					i.where = ""
				}
				continue
			}
			i := &item{names: []string{spaced(purlName(purl))}, where: where, why: countOf(fs), risk: p.risk(purl), score: p.score(purl).CRS}
			for _, f := range fs {
				i.rank = min(i.rank, -model.SeverityRank(f.Severity))
				if p.verbose() {
					i.reasons = append(append(i.reasons, vulnerability(f)), p.explain(f)...)
				}
			}
			at[purl] = i
			found = append(found, i)
		}
	}
	if len(found) == 0 {
		return
	}
	slices.SortStableFunc(found, func(a, b *item) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(b.score, a.score), cmp.Compare(a.names[0], b.names[0]))
	})
	t.heading("%s (%d in %d %s)", headRemaining, len(seen), len(found), plural(len(found), "package", "packages"))
	for n, i := range found {
		if n == t.risks {
			t.add(PlainLine, "  and %d more %s, which --verbose shows", len(found)-n, plural(len(found)-n, "package", "packages"))
			break
		}
		t.scored(i)
	}
}

// remainingLine is the same in one line for the reports, empty if there are none.
func remainingLine(reports ...*Report) string {
	var all []*model.Finding
	seen, packages := map[string]bool{}, map[string]bool{}
	for _, r := range reports {
		for _, f := range r.remaining() {
			if k := f.Component + "\n" + f.ID; !seen[k] {
				seen[k], packages[f.Component] = true, true
				all = append(all, f)
			}
		}
	}
	if len(all) == 0 {
		return ""
	}
	return fmt.Sprintf("%s: %s, in %d %s.", headRemaining, countOf(all), len(packages), plural(len(packages), "package", "packages"))
}
