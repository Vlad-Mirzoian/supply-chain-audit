package report

import (
	"cmp"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

// Line is one line of the summary that ssca prints. It has no formatting of its
// own, because the text can hold names from the scanned project.
type Line struct {
	Text string
	Kind LineKind
}

// LineKind says what a line is, so that a terminal can show it in colour.
type LineKind int

// Kinds of lines. The text of a verdict line begins with the verdict.
const (
	PlainLine LineKind = iota
	VerdictLine
	HeadingLine
)

// Limits of the printed summary; the reports have everything.
type limits struct {
	items    int // packages that stop the build
	reasons  int // vulnerabilities of one package
	names    int // packages, files or projects with the same reason
	parents  int // packages that bring a package in
	risks    int // packages with a warning about their score
	warnings int // other warnings
	gaps     int // reasons of incompleteness
	projects int // projects of a repository
	title    int // characters of the title of a vulnerability
}

var (
	short = limits{items: 20, reasons: 3, names: 3, parents: 1, risks: 5, warnings: 12, gaps: 8, projects: 20, title: 110}
	full  = limits{all, all, all, all, all, all, all, all, all}
)

const all = math.MaxInt32

// verbose reports whether everything is shown, with explanations and links.
func (l limits) verbose() bool { return l == full }

func limitsOf(verbose bool) limits {
	if verbose {
		return full
	}
	return short
}

// part is one project of the summary; its path is empty if there is only one.
type part struct {
	path string
	limits
	*Report
}

// terminal builds the printed summary.
type terminal struct {
	limits
	parts []part
	lines []Line
}

func (t *terminal) add(kind LineKind, format string, a ...any) {
	s := fmt.Sprintf(format, a...)
	t.lines = append(t.lines, Line{Text: Printable(strings.Join(strings.Fields(s), " ")), Kind: kind})
	if n := len(s) - len(strings.TrimLeft(s, " ")); n > 0 { // the indent, which Fields removed
		t.lines[len(t.lines)-1].Text = s[:n] + t.lines[len(t.lines)-1].Text
	}
}

func (t *terminal) heading(format string, a ...any) {
	t.lines = append(t.lines, Line{})
	t.add(HeadingLine, format, a...)
}

// Terminal is the summary that ssca prints after the scan of one project: what
// stops the build, by package, the warnings and what could not be checked.
func (r *Report) Terminal(verbose bool) []Line {
	l := limitsOf(verbose)
	t := &terminal{limits: l, parts: []part{{"", l, r}}}
	t.add(VerdictLine, "%s %s (%s, %d %s)", r.Decision.Verdict, spaced(purlName(r.Project.Root)), r.Project.Ecosystem,
		r.Stats.Components, plural(r.Stats.Components, "package", "packages"))
	t.body()
	gaps := r.Incomplete
	if !verbose {
		gaps = CompactIncomplete(gaps, 3)
	}
	for _, s := range gaps {
		t.gap(s)
	}
	t.end(nil)
	return t.lines
}

// Terminal is the summary of a repository. A repository with one project has the
// summary of that project.
func (o *Overview) Terminal(verbose bool) []Line {
	if len(o.Projects) == 1 {
		t := &terminal{lines: o.Projects[0].Report.Terminal(verbose)}
		for _, s := range o.remarks() {
			t.add(PlainLine, "%s", s)
		}
		return t.lines
	}
	t := &terminal{limits: limitsOf(verbose)}
	n, verdicts := 0, map[string]int{}
	for _, p := range o.Projects {
		t.parts = append(t.parts, part{folder(p.Path), t.limits, p.Report})
		n += p.Components
		verdicts[p.Verdict]++
	}
	var count []string
	for _, v := range []string{"FAIL", "INCOMPLETE", "PASS"} {
		if verdicts[v] > 0 {
			count = append(count, fmt.Sprintf("%d %s", verdicts[v], v))
		}
	}
	t.add(VerdictLine, "%s %d projects, %d %s: %s", o.Verdict, len(o.Projects), n, plural(n, "package", "packages"), strings.Join(count, ", "))
	t.projects(o.Projects, len(o.Projects)-verdicts["PASS"])
	t.body()
	for _, g := range o.gaps() {
		t.gap(folder(g.Project) + ": " + g.Reason)
	}
	t.end(o.remarks())
	return t.lines
}

func (t *terminal) projects(ps []*ProjectReport, open int) {
	if open == 0 {
		return
	}
	t.heading("Projects that do not pass (%d)", open)
	shown := 0
	for _, p := range ps {
		if p.Verdict == "PASS" {
			continue
		}
		if shown++; shown > t.limits.projects {
			t.add(PlainLine, "  and %d more", open-t.limits.projects)
			return
		}
		t.add(PlainLine, "  %s: %s (%s, %d %s)", folder(p.Path), p.Verdict, p.Ecosystem, p.Components, plural(p.Components, "package", "packages"))
	}
}

func (t *terminal) body() {
	blocked := t.stops("Stops the build")
	t.sources(func(r *Report) []policy.Violation { return r.Decision.Violations })
	t.warnings(blocked)
	t.remaining()
	t.workflows()
}

// workflows names the serious findings in CI files that no rule of the policy is
// about. They do not change the verdict, but PASS must not hide them.
func (t *terminal) workflows() {
	type place struct {
		id, file string
		line     int
	}
	var found []*item
	at, count := map[string]*item{}, 0
	for _, p := range t.parts {
		judged := map[place]bool{}
		for _, vs := range [][]policy.Violation{p.Decision.Violations, p.Decision.Warnings, p.Decision.Excepted} {
			for _, v := range vs {
				judged[place{v.Finding, v.File, v.Line}] = true
			}
		}
		for _, f := range p.Findings {
			if f.Kind != model.KindCI || f.Suppressed || model.SeverityRank(f.Severity) < model.SeverityRank(model.SevHigh) || judged[place{f.ID, f.File, f.Line}] {
				continue
			}
			before := len(at)
			found = warn(found, at, f.Severity+": "+f.Title, fmt.Sprintf("%s:%d", f.File, f.Line))
			if len(at) > before {
				found[len(found)-1].score = float64(model.SeverityRank(f.Severity))
			}
		}
	}
	for _, i := range found {
		count += len(i.names)
	}
	if count == 0 {
		return
	}
	slices.SortStableFunc(found, func(a, b *item) int { return cmp.Compare(b.score, a.score) })
	t.heading("CI workflows (%d), not part of the verdict", count)
	for _, i := range found {
		t.add(PlainLine, "  %s: %s", i.why, firstOf(i.names, t.names))
	}
	t.add(PlainLine, "  ssca ci-audit explains them and ends with exit code 1.")
}

// gap adds a reason why the analysis is incomplete.
func (t *terminal) gap(reason string) {
	const head = "Not checked completely"
	n := 0
	if i := slices.IndexFunc(t.lines, func(l Line) bool { return l.Kind == HeadingLine && l.Text == head }); i < 0 {
		t.heading(head)
	} else {
		n = len(t.lines) - i - 1
	}
	switch {
	case n < t.gaps:
		t.add(PlainLine, "  %s", reason)
	case n == t.gaps:
		t.add(PlainLine, "  and more, which the report lists")
	}
}

// end adds what the verdict rests on.
func (t *terminal) end(remarks []string) {
	hashes, excepted, dev := map[string]int{}, 0, 0
	for _, p := range t.parts {
		for k, n := range p.HashCheck {
			hashes[k] += n
		}
		excepted += len(p.Decision.Excepted)
		dev += p.Counters["dev_components_with_unreported_vulnerabilities"]
	}
	t.lines = append(t.lines, Line{})
	if s := hashSummary(hashes); s != "" {
		t.add(PlainLine, "%s", s)
	}
	if dev > 0 {
		t.add(PlainLine, "Vulnerabilities of %d development and test %s are not reported (--include-dev reports them).", dev, plural(dev, "package", "packages"))
	}
	t.notApplicable()
	if excepted > 0 {
		t.add(PlainLine, "Accepted by exceptions of the policy: %d.", excepted)
	}
	if open, ignored := t.parts[0].uncovered(); ignored != "" {
		t.add(PlainLine, "%s", ignored)
	} else if len(open) > 0 && len(t.parts[0].Incomplete) == 0 { // the policy accepts the gap
		t.add(PlainLine, "Not covered by this scan: %d %s, which the report lists.", len(open), plural(len(open), "file", "files"))
	}
	for _, s := range remarks {
		t.add(PlainLine, "%s", s)
	}
	if p := t.parts[0].Policy; p.Source != "" && p.Source != "built-in" || p.Forced {
		t.add(PlainLine, "Policy: %s.", p.Describe())
	}
}

// notApplicable names the dependencies that were left out because of their condition.
func (t *terminal) notApplicable() {
	var order []string
	left := map[string][]string{}
	for _, p := range t.parts {
		if p.NotApplicable == nil {
			continue
		}
		env := p.NotApplicable.Environment
		if left[env] == nil {
			order = append(order, env)
		}
		for _, s := range p.NotApplicable.Requirements {
			if p.path != "" && p.path != folder(".") {
				s = p.path + "/" + s
			}
			left[env] = append(left[env], s)
		}
	}
	for _, env := range order {
		n := len(left[env])
		t.add(PlainLine, "Not checked, because %s not for %s: %d %s (%s).", plural(n, "it is", "they are"), env, n, plural(n, "dependency", "dependencies"), firstOf(left[env], t.names))
	}
}

// ---------------------------------------------------- what stops the build

// item is a package, a file or a source with everything that the policy holds
// against it.
type item struct {
	purl     string
	names    []string // more than one if the reasons are the same
	where    string   // how the package comes into the project
	projects []string
	reasons  []string
	vulns    int    // reasons that are vulnerabilities and are not listed
	why      string // what the score comes from
	risk     string
	rank     int // the most urgent items come first
	score    float64
	file     bool
}

// stops shows the violations under a heading and returns the names of the packages.
func (t *terminal) stops(title string) (blocked map[string]bool) {
	items, blocked, files := t.blocked()
	if len(items) == 0 {
		return blocked
	}
	var count []string
	if n := len(blocked); n > 0 {
		count = append(count, fmt.Sprintf("%d %s", n, plural(n, "package", "packages")))
	}
	if files > 0 {
		count = append(count, fmt.Sprintf("%d %s", files, plural(files, "file", "files")))
	}
	t.heading("%s (%s)", title, strings.Join(count, ", "))
	for n, i := range items {
		if n == t.limits.items {
			t.add(PlainLine, "  and %d more, which the report lists", len(items)-t.limits.items)
			break
		}
		t.item(i)
	}
	return blocked
}

// blocked returns the items of all projects, the most urgent first. Packages with
// the same reasons are one item, and so is a package that several projects have.
func (t *terminal) blocked() (items []*item, names map[string]bool, files int) {
	names = map[string]bool{}
	at := map[string]*item{}
	for _, p := range t.parts {
		for _, i := range p.items(p.Decision.Violations) {
			if !i.file {
				names[i.names[0]] = true
			}
			k := strings.Join(append(i.reasons, i.risk, fmt.Sprint(i.vulns)), "\n")
			if at[k] == nil {
				at[k] = i
				items = append(items, i)
			}
			at[k].merge(i, p.path)
		}
	}
	slices.SortStableFunc(items, func(a, b *item) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(b.score, a.score), cmp.Compare(a.names[0], b.names[0]))
	})
	for _, i := range items {
		if i.file {
			files += len(i.names)
		}
	}
	return items, names, files
}

// merge adds an item with the same reasons, which can be the item itself, and the
// project that has it.
func (i *item) merge(other *item, project string) {
	if !slices.Contains(i.names, other.names[0]) {
		i.names = append(i.names, other.names[0])
	}
	if i.where != other.where {
		i.where = ""
	}
	i.score = max(i.score, other.score)
	if project != "" && !slices.Contains(i.projects, project) {
		i.projects = append(i.projects, project)
	}
}

func (t *terminal) item(i *item) {
	s := firstOf(i.names, t.names)
	if i.where != "" {
		s += " (" + i.where + ")"
	}
	t.add(PlainLine, "  %s", s)
	for _, r := range i.reasons {
		t.add(PlainLine, "    %s", r)
	}
	if i.vulns > 0 {
		t.add(PlainLine, "    and %d more %s", i.vulns, plural(i.vulns, "vulnerability", "vulnerabilities"))
	}
	if i.risk != "" {
		t.add(PlainLine, "    %s", i.risk)
	}
	if len(i.projects) > 0 {
		t.add(PlainLine, "    in %s", firstOf(i.projects, t.names))
	}
}

// items collects the violations by package or file.
func (r part) items(vs []policy.Violation) []*item {
	find := r.finder()
	var out []*item
	at := map[string]*item{}
	for _, v := range vs {
		f := find(v)
		name, file := r.subject(v, f)
		i := at[name]
		if i == nil {
			i = &item{names: []string{name}, file: file, rank: 9}
			at[name] = i
			out = append(out, i)
			if !file {
				i.where, i.why, i.risk, i.score = r.where(v.Component), r.why(v.Component), r.risk(v.Component), r.score(v.Component).CRS
			}
		}
		reason, rank := r.reason(v, f)
		i.rank = min(i.rank, rank)
		switch {
		case reason == "" || slices.Contains(i.reasons, reason):
		case f != nil && f.Vuln != nil && len(i.reasons) >= r.reasons:
			i.vulns++
		default:
			i.reasons = append(i.reasons, reason)
			i.reasons = append(i.reasons, r.explain(f)...)
		}
		i.purl = v.Component
	}
	for _, i := range out {
		if len(i.reasons) == 0 { // only the score
			i.reasons = append(i.reasons, i.why)
		}
		if !i.file {
			i.reasons = append(i.reasons, r.others(i.purl, i.reasons)...)
		}
	}
	return out
}

// explain returns what the full summary adds to a reason: where to read more, and
// what to do.
func (r part) explain(f *model.Finding) []string {
	switch {
	case !r.verbose() || f == nil:
		return nil
	case f.Vuln == nil:
		if f.Detail == "" {
			return nil
		}
		return []string{"  " + f.Detail}
	}
	var out []string
	if len(f.Vuln.Fixed) > 0 {
		out = append(out, "fixed in "+strings.Join(f.Vuln.Fixed, ", "))
	}
	if f.Vuln.Reachable == "no" {
		out = append(out, "the code of the project does not use the package")
	}
	out = append(out, "https://osv.dev/vulnerability/"+url.PathEscape(f.ID))
	return []string{"  " + strings.Join(out, "; ")}
}

// others returns, for the full summary, the vulnerabilities of a package that are
// not among the reasons, and the signs of a malicious release.
func (r part) others(purl string, reasons []string) []string {
	if !r.verbose() {
		return nil
	}
	var out []string
	for _, f := range r.Findings {
		if f.Component != purl || f.Vuln == nil || f.Suppressed {
			continue
		}
		if slices.ContainsFunc(reasons, func(s string) bool { return strings.Contains(s, f.ID) }) {
			continue
		}
		out = append(out, vulnerability(f))
		out = append(out, r.explain(f)...)
	}
	for _, x := range r.score(purl).Signals {
		out = append(out, "sign of a malicious release: "+x.Reason)
	}
	return out
}

func vulnerability(f *model.Finding) string {
	return fmt.Sprintf("%s vulnerability %s: %s", f.Severity, f.ID, f.Title)
}

// finder returns a function that gives the finding of a violation, which has the
// details. Several findings can have the same name (two repositories of one
// project), so each rule takes them in turn.
func (r *Report) finder() func(v policy.Violation) *model.Finding {
	type key struct {
		component, id, file string
		line                int
	}
	all, taken := map[key][]*model.Finding{}, map[string]int{}
	for _, f := range r.Findings {
		k := key{f.Component, f.ID, "", 0}
		if f.Component == "" {
			k.file, k.line = f.File, f.Line
		}
		all[k] = append(all[k], f)
	}
	return func(v policy.Violation) *model.Finding {
		k := key{v.Component, v.Finding, v.File, v.Line}
		fs := all[k]
		if v.Finding == "" || len(fs) == 0 {
			return nil
		}
		turn := fmt.Sprint(v.Rule, k)
		n := min(taken[turn], len(fs)-1)
		taken[turn]++
		return fs[n]
	}
}

// subject names the package or the file of a violation.
func (r *Report) subject(v policy.Violation, f *model.Finding) (name string, file bool) {
	if f != nil {
		if in, ok := f.Evidence["declared_in"].(string); ok && in != "" {
			return in, true
		}
	}
	if v.Component == "" {
		return cmp.Or(place("", v.File, v.Line), "the project"), true
	}
	return spaced(purlName(v.Component)), false
}

// where says how a package comes into the project.
func (r part) where(purl string) string {
	i := slices.IndexFunc(r.Components, func(c *model.Component) bool { return c.PURL == purl })
	if i < 0 {
		return ""
	}
	c := r.Components[i]
	s := "direct"
	if !c.Direct {
		s = "transitive"
		if r.BroughtInBy != nil {
			var names []string
			for _, p := range r.BroughtInBy(purl) {
				names = append(names, spaced(purlName(p)))
			}
			if len(names) > 0 {
				s = "brought in by " + firstOf(names, r.parents)
			}
		}
	}
	switch c.Scope {
	case model.ScopeDev:
		s += ", development"
	case model.ScopeTest, model.ScopeExtra, model.ScopeOptional:
		s += ", " + string(c.Scope)
	}
	return s
}

func (r *Report) score(purl string) *model.Score {
	if i := slices.IndexFunc(r.Scores, func(s *model.Score) bool { return s.PURL == purl }); i >= 0 {
		return r.Scores[i]
	}
	return &model.Score{}
}

// risk is the score of a package and the version that fixes its vulnerabilities.
func (r part) risk(purl string) string {
	var out []string
	if s := r.score(purl); model.SeverityRank(s.Band) >= model.SeverityRank(model.SevMedium) {
		text := fmt.Sprintf("risk score %.0f of 100", s.CRS)
		if r.verbose() {
			if s.Override != "" {
				text += " (" + s.Override + ")"
			} else {
				text += fmt.Sprintf(" (from 0 to 1: vulnerabilities %.2f, signs of a malicious release %.2f, poor health of the project %.2f)", s.V, s.M, s.H)
			}
		}
		out = append(out, text)
	}
	for _, f := range r.FixedVersions {
		if f.PURL != purl {
			continue
		}
		switch {
		case f.Version == "":
			out = append(out, "no fixed version is named")
		case len(f.Remaining) == 0:
			out = append(out, "fixed in "+f.Version)
		default:
			out = append(out, fmt.Sprintf("%s fixes %d of %d vulnerabilities", f.Version, len(f.Fixes), len(f.Fixes)+len(f.Remaining)))
		}
	}
	return strings.Join(out, "; ")
}

// reason says in words why the policy stops a package, and how urgent it is.
func (r part) reason(v policy.Violation, f *model.Finding) (text string, rank int) {
	title := cut(v.Message, r.title)
	switch {
	case strings.HasPrefix(v.Rule, "band-"):
		return "", 4 // the line with the score says it
	case v.Message == "cooldown":
		text, rank = "released only days ago", 5
	case v.Message == v.Rule:
		text, rank = "rule "+v.Rule+" of the policy", 5
	case f == nil:
		text, rank = title, 2
	case strings.HasPrefix(f.ID, "MAL-"):
		text, rank = "known malicious release ("+f.ID+")", 0
	case f.Vuln != nil && f.Vuln.KEV:
		id := f.ID
		if cves := f.Vuln.CVEs(); len(cves) > 0 && cves[0] != id {
			id += " (" + strings.Join(cves, ", ") + ")"
		}
		text, rank = fmt.Sprintf("exploited in attacks: %s: %s", id, title), 1
	case f.Vuln != nil:
		text, rank = fmt.Sprintf("%s vulnerability %s: %s", f.Severity, f.ID, title), 3
	default:
		text, rank = title+address(f), 2
	}
	if v.Baseline {
		text += " (a baseline rule, which a policy file cannot switch off)"
	}
	return text, rank
}

// registries returns the sources that a finding offers for the policy; in a report
// that was read from a file they have another type.
func registries(f *model.Finding) []string {
	switch v := f.Evidence["registries"].(type) {
	case []string:
		return v
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// address is the source that a finding is about. Packages of one registry have
// the same text, so that hundreds of them are one item.
func address(f *model.Finding) string {
	u, _ := f.Evidence["url"].(string)
	if regs := registries(f); len(regs) > 0 {
		u = regs[0]
	}
	if u == "" {
		return ""
	}
	if f.Evidence["hash_differs"] == true {
		u += ", with another hash than the registry"
	}
	return ": " + u
}

// ----------------------------------------------------------------- warnings

func (t *terminal) warnings(blocked map[string]bool) {
	total := 0
	var risks, others []*item
	at := map[string]*item{}
	for _, p := range t.parts {
		find := p.finder()
		for _, v := range p.Decision.Warnings {
			f := find(v)
			name, _ := p.subject(v, f)
			if strings.HasPrefix(v.Rule, "band-") && blocked[name] {
				continue // the package is shown above, with its score
			}
			total++
			if !strings.HasPrefix(v.Rule, "band-") {
				others = warn(others, at, p.reasonOfWarning(v, f), name)
			} else if where, s := p.where(v.Component), p.score(v.Component).CRS; at[name] == nil {
				at[name] = &item{names: []string{name}, where: where, why: p.why(v.Component), risk: p.risk(v.Component), score: s,
					reasons: p.others(v.Component, nil)}
				risks = append(risks, at[name])
			} else if i := at[name]; i != nil && i.where != where {
				i.where = "" // several projects have it
			}
		}
	}
	if total == 0 {
		return
	}
	t.heading("Warnings (%d)", total)
	slices.SortStableFunc(risks, func(a, b *item) int { return cmp.Compare(b.score, a.score) })
	for n, i := range risks {
		if n == t.risks {
			t.add(PlainLine, "  and %d more with a high risk score", len(risks)-t.risks)
			break
		}
		t.scored(i)
	}
	for n, i := range others {
		if n == t.limits.warnings {
			t.add(PlainLine, "  and %d more kinds of warnings, which the report lists", len(others)-t.limits.warnings)
			break
		}
		t.add(PlainLine, "  %s: %s", i.why, firstOf(i.names, t.names))
	}
	t.sources(func(r *Report) []policy.Violation { return r.Decision.Warnings })
}

// scored shows a package with its vulnerabilities and its score.
func (t *terminal) scored(i *item) {
	s := i.names[0]
	if i.where != "" {
		s += " (" + i.where + ")"
	}
	t.add(PlainLine, "  %s: %s", s, strings.Join(slices.DeleteFunc([]string{i.why, i.risk}, func(s string) bool { return s == "" }), "; "))
	for _, more := range i.reasons {
		t.add(PlainLine, "    %s", more)
	}
}

// warn adds a package or file to the warnings with the same reason.
func warn(all []*item, at map[string]*item, reason, name string) []*item {
	k := "\n" + reason // not the name of a package
	i := at[k]
	if i == nil {
		i = &item{why: reason}
		at[k] = i
		all = append(all, i)
	}
	if !slices.Contains(i.names, name) {
		i.names = append(i.names, name)
	}
	return all
}

func (r part) reasonOfWarning(v policy.Violation, f *model.Finding) string {
	if v.Rule == "exception-expired" {
		return v.Message
	}
	s, _ := r.reason(v, f)
	return s
}

// why says what the score of a package comes from: its vulnerabilities, else the
// signs of a malicious release.
func (r part) why(purl string) string {
	var known []*model.Finding
	for _, f := range r.Findings {
		if f.Component == purl && f.Vuln != nil && !f.Suppressed {
			known = append(known, f)
		}
	}
	if len(known) > 0 {
		return countOf(known)
	}
	var out []string
	for _, x := range r.score(purl).Signals {
		out = append(out, cut(x.Reason, r.title))
	}
	return firstOf(out, r.names)
}

// sources shows the lines of the policy that accept the sources of the violations
// or warnings, if a person decides that they are intended.
func (t *terminal) sources(list func(*Report) []policy.Violation) {
	var urls []string
	for _, p := range t.parts {
		find := p.finder()
		for _, v := range list(p.Report) {
			if f := find(v); f != nil {
				for _, u := range registries(f) {
					if !slices.Contains(urls, u) {
						urls = append(urls, u)
					}
				}
			}
		}
	}
	all := slices.Clone(urls)
	urls = slices.DeleteFunc(urls, func(u string) bool { // a folder of another one
		return slices.ContainsFunc(all, func(v string) bool { return strings.HasPrefix(u, strings.TrimSuffix(v, "/")+"/") })
	})
	if len(urls) == 0 {
		return
	}
	t.add(PlainLine, "  If you trust %s, name %s in .ssca/policy.yaml:", plural(len(urls), "this source", "these sources"), plural(len(urls), "it", "them"))
	t.add(PlainLine, "    registries:")
	for i, u := range urls {
		if i == t.limits.warnings {
			t.add(PlainLine, "      # and %d more", len(urls)-t.limits.warnings)
			break
		}
		if s, err := url.Parse(u); err == nil && strings.Trim(s.Path, "/") == "" {
			u += " # everything on this server"
		}
		t.add(PlainLine, "      - %s", u)
	}
}

// folder names a project of the repository.
func folder(path string) string {
	if path == "." {
		return "(root)"
	}
	return path
}

// spaced writes name@version as "name version".
func spaced(s string) string {
	if at := strings.Index(s[min(1, len(s)):], "@"); at >= 0 { // the version can be an address with an "@"
		return s[:at+1] + " " + s[at+2:]
	}
	return s
}

// cut shortens a text to n characters.
func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return strings.TrimSpace(string(r[:n-1])) + "…"
	}
	return s
}
