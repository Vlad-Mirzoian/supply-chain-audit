package risk

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/graph"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// Weights are the policy parameters of the composite risk score (CRS).
type Weights struct {
	HealthFactor    float64 `yaml:"health_factor"`
	TyposquatFactor float64 `yaml:"typosquat_factor"`
	CooldownDays    float64 `yaml:"cooldown_days"`
	// SignalMaxAgeDays is the age of a release after which the indicators of
	// a takeover at its publication no longer count (see expires).
	SignalMaxAgeDays float64            `yaml:"signal_max_age_days"`
	Signals          map[string]float64 `yaml:"signals"`
	Health           map[string]float64 `yaml:"health"`
}

// DefaultWeights returns the expert estimates of the weights with the health
// factor calibrated on corpus (a) (0.4 instead of 0.5: poor health alone
// gives at most CRS 40, the Medium band).
func DefaultWeights() Weights {
	return Weights{
		HealthFactor: 0.4, TyposquatFactor: 0.7, CooldownDays: 7, SignalMaxAgeDays: 90,
		Signals: map[string]float64{
			"install_script": 0.4, "install_script_added": 0.5, "publisher_changed": 0.4,
			"provenance_regression": 0.4, "young_new_dependency": 0.5, "version_jump": 0.5,
			"cooldown": 0.2, "dependency_confusion": 0.9, "deprecated": 0.1,
		},
		Health: map[string]float64{"scorecard": 0.40, "recency": 0.25, "maintainers": 0.15, "provenance": 0.20},
	}
}

// expires lists the signals about the circumstances of one publication: who
// published the release, what it newly depends on and which number it got.
// They warn of a hijacked release that nobody has examined yet. A release that
// has been public for months without an advisory has been examined, and in an
// old project nearly every hit of these signals is an ordinary change of
// maintainers of years ago. The other signals describe the release as it is
// (an install script, a similar name, a missing provenance) and do not expire.
var expires = map[string]bool{"publisher_changed": true, "young_new_dependency": true, "version_jump": true}

func (w Weights) sig(name string) float64 {
	if v, ok := w.Signals[name]; ok {
		return v
	}
	return DefaultWeights().Signals[name]
}

// Internal describes the organisation's private packages (dependency
// confusion check).
type Internal struct {
	Scopes   []string `yaml:"scopes"`
	Names    []string `yaml:"names"`
	Registry string   `yaml:"registry"`
}

// IsInternal reports whether a package name belongs to the organisation: an
// npm scope ("@acme" covers @acme/billing) or a Maven groupId with the groups
// below it ("com.acme" covers com.acme:billing and com.acme.core:api, but not
// com.acmeother:x), or a full name.
func (in Internal) IsInternal(name string) bool {
	group, _, maven := strings.Cut(name, ":")
	for _, s := range in.Scopes {
		s = strings.TrimSuffix(s, "/")
		if strings.HasPrefix(name, s+"/") || maven && (group == s || strings.HasPrefix(group, s+".")) {
			return true
		}
	}
	for _, n := range in.Names {
		if n == name {
			return true
		}
	}
	return false
}

// confusion returns the reason why an internal package does not come from the
// organisation's registry, or "". The lockfiles of npm and Python name the
// sources of a package. Maven has none: it asks the repositories that the POMs declare
// before Maven Central, so an internal artifact that Central (or another
// repository) has is a confusion when no POM declares the internal one.
func (in Internal) confusion(c *model.Component) string {
	if in.Registry == "" || !in.IsInternal(c.FullName()) {
		return ""
	}
	if c.Resolved != "" && !within(c.Resolved, in.Registry) {
		return fmt.Sprintf("internal package resolved from %s instead of %s", host(c.Resolved), host(in.Registry))
	}
	if i := slices.IndexFunc(c.Sources, func(u string) bool { return !within(u, in.Registry) }); c.Ecosystem == model.PyPI && i >= 0 {
		return fmt.Sprintf("internal package locked from %s instead of %s", host(c.Sources[i]), host(in.Registry))
	}
	if n := len(c.Sources); c.Ecosystem == model.Maven && n > 0 && !slices.ContainsFunc(c.Sources, func(u string) bool { return within(u, in.Registry) }) {
		return fmt.Sprintf("internal package found in %s, and no POM of the project declares the repository %s", host(c.Sources[n-1]), host(in.Registry))
	}
	return ""
}

// within reports whether the URL u is base or a resource below it. The scheme
// counts: Maven does not use a plain-HTTP repository (blocked since 3.8.1).
func within(u, base string) bool {
	u, base = strings.ToLower(u), strings.TrimRight(strings.ToLower(base), "/")
	return u == base || strings.HasPrefix(u, base+"/")
}

// Signals computes the malicious-indicator signals m_j of one component. The
// signals of expires are marked as expired when the release is older than
// SignalMaxAgeDays; without a known release date they count.
func Signals(c *model.Component, ix *Index, w Weights, in Internal, now time.Time) ([]model.Signal, []Squat) {
	s := &signals{w: w, old: c.Meta != nil && !c.Meta.PublishedAt.IsZero() && now.Sub(c.Meta.PublishedAt).Hours()/24 > w.SignalMaxAgeDays}
	var squats []Squat
	if ix != nil && !in.IsInternal(c.FullName()) {
		squats = s.typosquat(c, ix)
	}
	if why := in.confusion(c); why != "" {
		s.add("dependency_confusion", why)
	}
	if c.Meta != nil {
		s.installScript(c.Meta)
		s.changes(c.Version, c.Meta)
		s.state(c.Meta, now)
	}
	return s.out, squats
}

// signals collects the signals of one component.
type signals struct {
	w   Weights
	old bool // the release is older than SignalMaxAgeDays
	out []model.Signal
}

// add adds a signal with the value that the weights give it.
func (s *signals) add(name, reason string) { s.addValue(name, s.w.sig(name), reason) }

func (s *signals) addValue(name string, v float64, reason string) {
	if v > 0 {
		s.out = append(s.out, model.Signal{Name: name, Value: math.Min(v, 1), Reason: reason, Expired: s.old && expires[name]})
	}
}

func (s *signals) typosquat(c *model.Component, ix *Index) []Squat {
	dl := int64(-1)
	if c.Meta != nil && c.Meta.Downloads > 0 {
		dl = c.Meta.Downloads
	}
	squats := ix.Check(c.FullName(), dl)
	if len(squats) > 0 {
		q := squats[0]
		s.addValue("typosquat", s.w.TyposquatFactor*q.Similarity,
			fmt.Sprintf("name similar to popular package %q (%s, similarity %.2f)", q.Target, q.Class, q.Similarity))
	}
	return squats
}

func (s *signals) installScript(m *model.PackageMeta) {
	switch {
	case len(m.InstallScripts) == 0:
	case m.PreviousVersion != "" && len(m.PrevInstallScripts) == 0:
		s.add("install_script_added", "install-time script added in this release: "+m.InstallScripts[0])
	default:
		s.add("install_script", "install-time script: "+m.InstallScripts[0])
	}
}

// changes compares the release with the previous version.
func (s *signals) changes(version string, m *model.PackageMeta) {
	// a change of publisher is suspicious only if the new account was not a
	// maintainer before and the release is not published from CI with
	// provenance (moving to trusted publishing is the opposite of an attack)
	if m.Publisher != "" && m.PreviousPublisher != "" && m.Publisher != m.PreviousPublisher &&
		!anyIn(strings.Split(m.Publisher, ", "), m.PrevMaintainers) && !m.HasProvenance {
		s.add("publisher_changed", fmt.Sprintf("published by %q, previous version by %q", m.Publisher, m.PreviousPublisher))
	}
	if m.PrevHasProvenance && !m.HasProvenance {
		s.add("provenance_regression", "provenance missing although version "+m.PreviousVersion+" had it")
	}
	if len(m.NewDependencies) > 0 && m.NewDepMinAgeDays >= 0 && m.NewDepMinAgeDays < s.w.CooldownDays {
		s.add("young_new_dependency", fmt.Sprintf("new dependency %s was %.1f days old when the release was published", strings.Join(m.NewDependencies, ", "), m.NewDepMinAgeDays))
	}
	if jump(version, m.PreviousVersion) {
		s.add("version_jump", "anomalous version jump from "+m.PreviousVersion+" to "+version)
	} else if m.PreviousVersion == "" && major(version) >= 90 {
		s.add("version_jump", "first published version is "+version)
	}
}

// state looks at the release alone: its age and whether it is deprecated.
func (s *signals) state(m *model.PackageMeta, now time.Time) {
	if !m.PublishedAt.IsZero() {
		age := now.Sub(m.PublishedAt).Hours() / 24
		if age >= 0 && age < s.w.CooldownDays {
			s.add("cooldown", fmt.Sprintf("release is %.1f days old (cooldown %.0f days)", age, s.w.CooldownDays))
		}
	}
	if m.Deprecated != "" {
		s.add("deprecated", "deprecated: "+m.Deprecated)
	}
}

func host(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if i := strings.Index(u, "/"); i > 0 {
		return u[:i]
	}
	return u
}

func major(v string) int {
	v = strings.TrimPrefix(v, "v")
	f := strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' })
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(f[0])
	return n
}

func jump(cur, prev string) bool {
	if prev == "" {
		return false
	}
	a, b := major(prev), major(cur)
	return b-a >= 10 || (a < 50 && b >= 90)
}

// Health computes the health deficit H with rescaled weights.
func Health(c *model.Component, w Weights, now time.Time) (float64, []model.Signal) {
	m := c.Meta
	if m == nil {
		return 0, nil
	}
	var ind []model.Signal
	if m.Scorecard >= 0 {
		ind = append(ind, model.Signal{Name: "scorecard", Value: 1 - m.Scorecard/10, Reason: fmt.Sprintf("Scorecard %.1f", m.Scorecard)})
	}
	if !m.LatestReleaseAt.IsZero() {
		months := now.Sub(m.LatestReleaseAt).Hours() / 24 / 30.44
		ind = append(ind, model.Signal{Name: "recency", Value: math.Min(math.Max(months, 0)/24, 1), Reason: fmt.Sprintf("last release %.0f months ago", months)})
	}
	if m.Maintainers > 0 {
		v := 0.0
		switch m.Maintainers {
		case 1:
			v = 1
		case 2:
			v = 0.5
		}
		ind = append(ind, model.Signal{Name: "maintainers", Value: v, Reason: fmt.Sprintf("%d maintainer(s)", m.Maintainers)})
	}
	if c.Ecosystem != model.Maven {
		v := 1.0
		if m.AnyProvenance {
			v = 0
		}
		ind = append(ind, model.Signal{Name: "provenance", Value: v, Reason: fmt.Sprintf("publishes provenance: %v", m.AnyProvenance)})
	}
	var num, den float64
	for _, s := range ind {
		wt := w.Health[s.Name]
		num += wt * s.Value
		den += wt
	}
	if den == 0 {
		return 0, ind
	}
	return num / den, ind
}

// Exposure is the exposure factor c of the CRS.
func Exposure(c *model.Component, unreachable bool) float64 {
	var x float64
	// optional (npm) and provided (Maven) dependencies run in production
	// like runtime ones: npm installs optional packages by default, and the
	// container supplies provided ones at run time
	switch {
	case c.Scope.Production():
		x = 0.8
		if c.Direct {
			x = 1.0
		}
	case c.Scope == model.ScopeTest:
		x = 0.3
	default: // dev
		x = 0.6
	}
	if unreachable {
		x /= 2
	}
	return x
}

// NoisyOr combines probability-like values.
func NoisyOr(xs []float64) float64 {
	p := 1.0
	for _, x := range xs {
		p *= 1 - math.Min(math.Max(x, 0), 1)
	}
	return 1 - p
}

// VulnProb is the probability p of one vulnerability from CVSS and EPSS.
func VulnProb(cvss, epss float64, kev bool) float64 {
	e := epss
	if kev {
		e = 1
	}
	return cvss / 10 * (0.3 + 0.7*e)
}

// vulnLimit is the highest V that advisories of the severity of v can give
// together: the upper bound of the CVSS range of that severity. The noisy-OR
// of thirty low advisories is close to 1, although none of them, and nothing
// that is known about their combination, is worse than low. An exploited
// vulnerability, one without a rating and the severities from high upwards
// have no limit.
func vulnLimit(v *model.Vulnerability) float64 {
	switch {
	case v.KEV || v.Unrated():
		return 1
	case v.CVSS < 4:
		return 0.39
	case v.CVSS < 7:
		return 0.69
	}
	return 1
}

// Input bundles the per-component evidence for ScoreGraph.
type Input struct {
	Findings map[string][]*model.Finding
	Signals  map[string][]model.Signal
}

// ScoreGraph computes the CRS of every node and the subtree risk with the
// worst path for every node.
func ScoreGraph(g *model.Graph, in Input, w Weights, now time.Time) map[string]*model.Score {
	scores := map[string]*model.Score{}
	for _, c := range g.Components() {
		scores[c.PURL] = scoreOne(c, in.Findings[c.PURL], in.Signals[c.PURL], w, now)
	}
	p := propagate(g, scores)
	for id, s := range scores {
		s.Subtree = p.risk[p.comp[id]]
		s.WorstPath = p.worstPath(id, scores)
	}
	return scores
}

// scoreOne computes the CRS of one component from its own evidence.
func scoreOne(c *model.Component, findings []*model.Finding, signals []model.Signal, w Weights, now time.Time) *model.Score {
	s := &model.Score{PURL: c.PURL, Scope: c.Scope}
	var probs []float64
	limit := 0.0
	unreachable, anyVuln := true, false
	for _, f := range findings {
		if f.Kind == model.KindMalicious && !f.Suppressed {
			s.Override = "known malicious (" + f.ID + ")"
		}
		if f.Kind != model.KindVulnerability || f.Suppressed || f.Vuln == nil {
			continue
		}
		anyVuln = true
		if f.Vuln.Reachable != "no" {
			unreachable = false
		}
		probs = append(probs, VulnProb(f.Vuln.CVSS, f.Vuln.EPSS, f.Vuln.KEV))
		limit = math.Max(limit, vulnLimit(f.Vuln))
	}
	s.V = math.Min(NoisyOr(probs), limit)
	s.C = Exposure(c, anyVuln && unreachable)
	s.H, s.Health = Health(c, w, now)
	var ms []float64
	for _, sg := range signals {
		if sg.Expired {
			s.Expired = append(s.Expired, sg)
			continue
		}
		s.Signals = append(s.Signals, sg)
		ms = append(ms, sg.Value)
	}
	s.M = NoisyOr(ms)
	s.CRS = 100 * (1 - (1-s.C*s.V)*(1-w.HealthFactor*s.H)*(1-s.M))
	if s.Override != "" {
		s.CRS = 100
	}
	s.CRS = math.Round(s.CRS*10) / 10
	s.Band = model.BandOf(s.CRS)
	return s
}

// propagation is the subtree risk over the condensation of the graph (lines
// 10-14): one entry for each strongly connected component (SCC).
type propagation struct {
	comp map[string]int // package -> its SCC
	risk []float64
	best []string // the package with the highest CRS in the SCC
	next []string // where the worst path leaves the SCC ("": the risk is its own)
	plen []int    // length of the worst path below the SCC
}

func propagate(g *model.Graph, scores map[string]*model.Score) *propagation {
	sccs := graph.Tarjan(g)
	p := &propagation{comp: graph.Condensation(sccs), risk: make([]float64, len(sccs)), best: make([]string, len(sccs)),
		next: make([]string, len(sccs)), plen: make([]int, len(sccs))}
	for i, members := range sccs { // sinks first = reverse topological order
		for _, v := range members {
			if s := scores[v]; s != nil && (p.best[i] == "" || s.CRS > p.risk[i] || s.CRS == p.risk[i] && v < p.best[i]) {
				p.risk[i], p.best[i] = s.CRS, v
			}
		}
		for _, v := range members {
			for _, e := range g.Out[v] {
				p.follow(i, e.To)
			}
		}
	}
	return p
}

// follow takes the risk of the dependency to over to the SCC i if it is higher.
// Ties are broken by the shorter path and then by the PURL, so that the worst
// path does not depend on the order of the lockfile entries.
func (p *propagation) follow(i int, to string) {
	j := p.comp[to]
	if j == i || p.risk[j] < p.risk[i] || p.risk[j] == p.risk[i] && p.next[i] == "" {
		return
	}
	n := p.plen[j] + 1
	if p.risk[j] > p.risk[i] || n < p.plen[i] || n == p.plen[i] && to < p.next[i] {
		p.risk[i], p.next[i], p.plen[i] = p.risk[j], to, n
	}
}

// worstPath returns the path from the package id to the package that gives it
// its subtree risk.
func (p *propagation) worstPath(id string, scores map[string]*model.Score) []string {
	path := []string{id}
	for next := p.next[p.comp[id]]; next != "" && len(path) <= 64; next = p.next[p.comp[next]] {
		path = append(path, next)
	}
	if last := path[len(path)-1]; scores[last] != nil && scores[last].CRS < p.risk[p.comp[id]] {
		// the maximum sits inside the SCC of the last node
		path = append(path, p.best[p.comp[last]])
	}
	return path
}

// TopDirect returns the direct dependencies ordered by subtree risk; equal
// subtree risks are ordered by the dependency's own CRS and then by PURL, so
// that the order does not depend on the order of the edges.
func TopDirect(g *model.Graph, scores map[string]*model.Score) []*model.Score {
	var out []*model.Score
	for _, e := range g.Out[g.Root] {
		if s := scores[e.To]; s != nil {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Subtree != b.Subtree {
			return a.Subtree > b.Subtree
		}
		if a.CRS != b.CRS {
			return a.CRS > b.CRS
		}
		return a.PURL < b.PURL
	})
	return out
}

// anyIn reports whether one of xs occurs in ys (case-insensitive).
func anyIn(xs, ys []string) bool {
	for _, x := range xs {
		for _, y := range ys {
			if strings.EqualFold(y, x) {
				return true
			}
		}
	}
	return false
}
