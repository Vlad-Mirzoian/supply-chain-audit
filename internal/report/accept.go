package report

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

// Acceptance is what "ssca accept" makes of the violations of a scan: exceptions for
// the known vulnerabilities, so that a build can pass while they are being fixed, and
// the rest, about which a person has to decide.
type Acceptance struct {
	Items []AcceptedItem
	left  int  // violations that are not accepted
	open  bool // a project was not checked completely
	parts []part
}

// AcceptedItem is one exception.
type AcceptedItem struct {
	Component, Finding, Rule string
	known                    []string // for a score: what it comes from
	note                     string   // the vulnerability and the version that fixes it
}

// Add sorts the violations of a report; path is the folder of the project in a
// repository, "" if there is only one.
func (a *Acceptance) Add(path string, r *Report) {
	accepted, left := r.acceptable()
	for _, x := range accepted {
		i := slices.IndexFunc(a.Items, func(y AcceptedItem) bool {
			return x.Component == y.Component && x.Finding == y.Finding && x.Rule == y.Rule
		})
		if i < 0 {
			a.Items = append(a.Items, x)
		} else {
			a.Items[i].known = sorted(append(a.Items[i].known, x.known...))
		}
	}
	rest := *r
	rest.Decision.Violations, rest.Decision.Warnings = left, nil
	a.parts = append(a.parts, part{path, short, &rest})
	a.left += len(left)
	a.open = a.open || r.Decision.Incomplete
}

// ExitCode is what the next scan can be expected to return with the exceptions;
// gapsFail: the policy does not permit an incomplete analysis.
func (a *Acceptance) ExitCode(gapsFail bool) int {
	switch {
	case a.left > 0:
		return 1
	case a.open && gapsFail:
		return 2
	}
	return 0
}

// CanWait reports whether "ssca accept" would write an exception for the project.
func (r *Report) CanWait() bool {
	items, _ := r.acceptable()
	return len(items) > 0
}

// CanWait reports whether "ssca accept" would write an exception for a project.
func (o *Overview) CanWait() bool {
	return slices.ContainsFunc(o.Projects, func(p *ProjectReport) bool { return p.Report.CanWait() })
}

// acceptable splits the violations. Only known vulnerabilities are accepted: a
// critical one, or a score that comes from vulnerabilities. Not accepted are one that
// attackers use (KEV), and everything about a package with such a violation or with
// any other: a malicious release, a wrong hash or source, dependency confusion.
func (r *Report) acceptable() (items []AcceptedItem, left []policy.Violation) {
	find := r.finder()
	doubt := map[string]bool{}
	for _, f := range r.Findings {
		if f.Vuln != nil && !f.Suppressed && !knownVulnerability(f) {
			doubt[f.Component] = true
		}
	}
	found := make([]*model.Finding, len(r.Decision.Violations))
	for i, v := range r.Decision.Violations {
		found[i] = find(v)
		if !byScore(v) && !(v.Rule == "critical-reachable-cve" && knownVulnerability(found[i])) {
			doubt[v.Component] = true
		}
	}
	for i, v := range r.Decision.Violations {
		s := r.score(v.Component)
		switch {
		case !hasVersion(v.Component) || doubt[v.Component] || byScore(v) && !vulnerable(s):
			left = append(left, v)
		case byScore(v):
			items = append(items, AcceptedItem{v.Component, "", v.Rule, r.known(v.Component), r.fixNote(v.Component, fmt.Sprintf("risk score %.0f of 100", s.CRS))})
		default:
			items = append(items, AcceptedItem{v.Component, v.Finding, v.Rule, nil, r.fixNote(v.Component, found[i].Title)})
		}
	}
	return items, left
}

// byScore reports whether the risk score of the package is what violates the policy.
func byScore(v policy.Violation) bool { return strings.HasPrefix(v.Rule, "band-") }

// hasVersion: an exception for a component without a version would hold for every
// version.
func hasVersion(purl string) bool {
	return strings.LastIndex(purl, "@") > strings.LastIndex(purl, "/")
}

// knownVulnerability reports whether a finding is an ordinary vulnerability: not a
// malicious release and not known to be exploited.
func knownVulnerability(f *model.Finding) bool {
	malicious := func(id string) bool { return strings.HasPrefix(id, "MAL-") }
	return f != nil && f.Vuln != nil && !f.Vuln.KEV && !malicious(f.ID) && !slices.ContainsFunc(f.Vuln.Aliases, malicious)
}

// vulnerable reports whether a score comes from vulnerabilities. A deprecated package
// and one that has always had an install script are no signs of a malicious release.
func vulnerable(s *model.Score) bool {
	return s.V > 0 && s.Override == "" && !slices.ContainsFunc(s.Signals, func(x model.Signal) bool {
		return x.Name != "deprecated" && x.Name != "install_script"
	})
}

// known names the vulnerabilities and signals that a score comes from.
func (r *Report) known(purl string) []string {
	var ids []string
	for _, f := range r.Findings {
		if f.Component == purl && f.Vuln != nil && !f.Suppressed {
			ids = append(ids, f.ID)
		}
	}
	for _, s := range r.score(purl).Signals {
		ids = append(ids, s.Name)
	}
	return sorted(ids)
}

func sorted(names []string) []string {
	slices.Sort(names)
	return slices.Compact(names)
}

// fixNote is the comment of an exception.
func (r *Report) fixNote(purl, title string) string {
	s := cut(title, short.title)
	i := slices.IndexFunc(r.FixedVersions, func(f model.FixedVersion) bool { return f.PURL == purl })
	if i >= 0 && r.FixedVersions[i].Version != "" {
		return s + "; update to " + r.FixedVersions[i].Version
	}
	return s + "; no fixed version is named"
}

// YAML returns the exceptions as entries of the policy, sorted by package. The names
// come from the project, so the values are written by a YAML encoder and the
// comments are one line each.
func (a *Acceptance) YAML(reason string, expires time.Time) (string, error) {
	items := slices.Clone(a.Items)
	slices.SortStableFunc(items, func(x, y AcceptedItem) int {
		return cmp.Or(cmp.Compare(x.Component, y.Component), cmp.Compare(x.Finding, y.Finding), cmp.Compare(x.Rule, y.Rule))
	})
	type entry struct {
		Component string   `yaml:"component"`
		Finding   string   `yaml:"finding,omitempty"`
		Rule      string   `yaml:"rule"`
		Known     []string `yaml:"known,flow,omitempty"`
		Reason    string   `yaml:"reason"`
		Expires   string   `yaml:"expires"`
	}
	var b strings.Builder
	for _, x := range items {
		out, err := yaml.Marshal([]entry{{x.Component, x.Finding, x.Rule, x.known, reason, expires.Format("2006-01-02")}})
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "  # %s\n", Printable(strings.Join(strings.Fields(x.note), " ")))
		for _, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
			b.WriteString("  " + l + "\n")
		}
	}
	return b.String(), nil
}

// Lines shows what was accepted and what a person has to decide.
func (a *Acceptance) Lines(expires time.Time) []Line {
	t := &terminal{limits: short, parts: a.parts}
	byPackage := map[string]int{} // critical vulnerabilities
	for _, x := range a.Items {
		n := 0
		if x.Finding != "" {
			n = 1
		}
		byPackage[x.Component] += n
	}
	if len(byPackage) > 0 {
		t.add(VerdictLine, "Until %s, the known vulnerabilities of %d %s can wait", expires.Format("2006-01-02"), len(byPackage), plural(len(byPackage), "package", "packages"))
		names := slices.Sorted(maps.Keys(byPackage))
		for n, p := range names {
			if n == t.limits.items {
				t.add(PlainLine, "  and %d more", len(names)-n)
				break
			}
			s := spaced(purlName(p))
			if byPackage[p] > 0 {
				s += fmt.Sprintf(": %d critical", byPackage[p])
			}
			for _, x := range a.parts {
				if risk := x.risk(p); risk != "" {
					s += "; " + risk
					break
				}
			}
			t.add(PlainLine, "  %s", s)
		}
	}
	if len(t.stops("Not accepted, decide yourself")) > 0 || a.left > 0 {
		t.add(PlainLine, "  To accept one after a check, write an exception for it yourself; the report names the rule.")
	}
	t.sources(func(r *Report) []policy.Violation { return r.Decision.Violations })
	for _, p := range a.parts {
		for _, s := range CompactIncomplete(p.Incomplete, 3) {
			if p.path != "" {
				s = p.path + ": " + s
			}
			t.gap(s)
		}
	}
	return t.lines
}
