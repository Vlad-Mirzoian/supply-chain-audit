package risk

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// The worked example of the thesis must be reproduced by the implementation.
func TestWorkedExampleTable34(t *testing.T) {
	crs := func(c, v, h, m float64) float64 { return 100 * (1 - (1-c*v)*(1-0.5*h)*(1-m)) }
	cases := []struct {
		c, v, h, m, want float64
	}{
		{0.8, VulnProb(7.5, 0.02, false), 0.14, 0, 24.7},
		{0.8, VulnProb(9.8, 0.94, false), 0.25, 0, 78.2},
		{0.6, 0, 0.90, 0, 45.0},
		{0.8, 0, 0.09, NoisyOr([]float64{0.4, 0.4, 0.5}), 82.8},
		{1.0, 0, 0.58, NoisyOr([]float64{0.7 * 0.92, 0.4}), 84.8},
	}
	for i, c := range cases {
		got := crs(c.c, c.v, c.h, c.m)
		if math.Abs(got-c.want) > 0.25 {
			t.Errorf("component %d: CRS %.1f, want %.1f", i+1, got, c.want)
		}
	}
}

func TestPropagationThroughCycle(t *testing.T) {
	g := model.NewGraph(model.NewComponent("npm", "", "app", "1.0.0"))
	mk := func(n string) *model.Component {
		c := model.NewComponent("npm", "", n, "1.0.0")
		g.AddNode(c)
		return c
	}
	a, d, e, c := mk("a"), mk("d"), mk("e"), mk("c")
	g.AddEdge(model.Edge{From: g.Root, To: a.PURL})
	g.AddEdge(model.Edge{From: a.PURL, To: d.PURL})
	g.AddEdge(model.Edge{From: d.PURL, To: e.PURL})
	g.AddEdge(model.Edge{From: e.PURL, To: d.PURL})
	g.AddEdge(model.Edge{From: e.PURL, To: c.PURL})
	g.ComputeDepths()
	in := Input{Findings: map[string][]*model.Finding{
		c.PURL: {{Kind: model.KindMalicious, ID: "MAL-1"}},
	}}
	s := ScoreGraph(g, in, DefaultWeights(), time.Now())
	if s[c.PURL].CRS != 100 || s[a.PURL].Subtree != 100 || s[d.PURL].Subtree != 100 {
		t.Fatalf("propagation failed: a=%v d=%v c=%v", s[a.PURL].Subtree, s[d.PURL].Subtree, s[c.PURL].CRS)
	}
	if p := s[a.PURL].WorstPath; p[len(p)-1] != c.PURL {
		t.Fatalf("worst path does not end at the malicious node: %v", p)
	}
}

// With several equally risky subtrees the worst path must not depend on the
// order of the edges (that is, on the lockfile order): the shortest path wins,
// then the smallest PURL.
func TestWorstPathTieBreak(t *testing.T) {
	build := func(reverse bool) map[string]*model.Score {
		g := model.NewGraph(model.NewComponent("npm", "", "app", "1.0.0"))
		purl := func(n string) string { return model.MakePURL("npm", "", n, "1.0.0") }
		for _, n := range []string{"x", "p", "q", "m1", "m2", "m3", "deep", "m4"} {
			g.AddNode(model.NewComponent("npm", "", n, "1.0.0"))
		}
		edges := [][2]string{{"app", "x"}, {"x", "q"}, {"x", "p"}, {"x", "deep"}, {"q", "m2"}, {"p", "m1"},
			{"deep", "m4"}, {"m4", "m3"}, {"app", "deep"}}
		if reverse {
			for i, j := 0, len(edges)-1; i < j; i, j = i+1, j-1 {
				edges[i], edges[j] = edges[j], edges[i]
			}
		}
		for _, e := range edges {
			g.AddEdge(model.Edge{From: purl(e[0]), To: purl(e[1])})
		}
		g.ComputeDepths()
		mal := map[string][]*model.Finding{}
		for _, n := range []string{"m1", "m2", "m3"} {
			mal[purl(n)] = []*model.Finding{{Kind: model.KindMalicious, ID: "MAL-" + n}}
		}
		return ScoreGraph(g, Input{Findings: mal}, DefaultWeights(), time.Now())
	}
	want := []string{"pkg:npm/x@1.0.0", "pkg:npm/p@1.0.0", "pkg:npm/m1@1.0.0"}
	for _, reverse := range []bool{false, true} {
		s := build(reverse)
		got := s["pkg:npm/x@1.0.0"].WorstPath
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("reverse=%v: worst path %v, want %v", reverse, got, want)
		}
		// x -> deep -> m4 -> m3 is longer than x -> p -> m1
		if p := s["pkg:npm/deep@1.0.0"].WorstPath; len(p) != 3 {
			t.Errorf("reverse=%v: worst path of deep %v", reverse, p)
		}
	}
}

// Direct dependencies with equal subtree risk are ordered by their own CRS
// and then by PURL, whatever the order of the root's edges.
func TestTopDirectTieOrder(t *testing.T) {
	root := model.NewComponent(model.NPM, "", "app", "1.0.0")
	scores := map[string]*model.Score{}
	for _, perm := range [][]string{{"c", "a", "b"}, {"b", "c", "a"}, {"a", "b", "c"}} {
		g := model.NewGraph(root)
		for _, n := range perm {
			c := g.AddNode(model.NewComponent(model.NPM, "", n, "1.0.0"))
			g.AddEdge(model.Edge{From: root.PURL, To: c.PURL})
			crs := map[string]float64{"a": 10, "b": 30, "c": 10}[n]
			scores[c.PURL] = &model.Score{PURL: c.PURL, CRS: crs, Subtree: 50}
		}
		var got []string
		for _, s := range TopDirect(g, scores) {
			got = append(got, s.PURL)
		}
		if strings.Join(got, " ") != "pkg:npm/b@1.0.0 pkg:npm/a@1.0.0 pkg:npm/c@1.0.0" {
			t.Errorf("order %v", got)
		}
	}
}

// The calibrated health factor: a package with the worst
// possible health and no other risk gets CRS 40, the Medium band, so poor
// health alone no longer produces a High warning.
func TestHealthAloneIsMedium(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	g := model.NewGraph(model.NewComponent("npm", "", "app", "1.0.0"))
	lib := model.NewComponent("npm", "", "abandoned", "0.1.0")
	lib.Meta = &model.PackageMeta{Scorecard: 0, LatestReleaseAt: now.AddDate(-5, 0, 0), Maintainers: 1}
	g.AddNode(lib)
	g.AddEdge(model.Edge{From: g.Root, To: lib.PURL})
	g.ComputeDepths()
	w := DefaultWeights()
	if w.HealthFactor != 0.4 {
		t.Fatalf("health factor %.2f, want 0.4", w.HealthFactor)
	}
	s := ScoreGraph(g, Input{}, w, now)[lib.PURL]
	if s.H != 1 || s.CRS != 40 || s.Band != "medium" {
		t.Errorf("H %.2f CRS %.1f band %s, want 1, 40, medium", s.H, s.CRS, s.Band)
	}
}

// internal.scopes holds npm scopes and Maven groupIds. A groupId covers the
// groups below it, but not a group that only starts with the same letters.
func TestIsInternal(t *testing.T) {
	in := Internal{Scopes: []string{"@acme", "com.acme", "org.tools/"}, Names: []string{"acme-utils", "net.other:lib"}}
	for name, want := range map[string]bool{
		"@acme/billing": true, "@acme-evil/billing": false, "acme-utils": true, "acme": false,
		"com.acme:billing": true, "com.acme.core:api": true, "com.acmeother:x": false, "com:acme": false,
		"org.tools:cli": true, "net.other:lib": true, "net.other:lib2": false,
	} {
		if got := in.IsInternal(name); got != want {
			t.Errorf("%s: internal = %v, want %v", name, got, want)
		}
	}
}

// Where an internal package may come from: npm from the URL in the lockfile,
// Maven from the repositories that its POMs declare, before Maven Central.
func TestDependencyConfusion(t *testing.T) {
	const central, nexus = "https://repo1.maven.org/maven2", "https://nexus.acme.example/maven"
	in := Internal{Scopes: []string{"@acme", "com.acme"}, Registry: nexus + "/"}
	mvn := func(group string, sources ...string) *model.Component {
		c := model.NewComponent(model.Maven, group, "billing", "1.0")
		c.Sources = sources
		return c
	}
	npmFrom := func(url string) *model.Component {
		c := model.NewComponent(model.NPM, "@acme", "billing", "1.0.0")
		c.Resolved = url
		return c
	}
	python := func(sources ...string) *model.Component {
		c := model.NewComponent(model.PyPI, "", "billing", "1.0")
		c.Sources = sources
		return c
	}
	pin := Internal{Names: []string{"billing"}, Registry: nexus}
	for _, tc := range []struct {
		name, want string // want: part of the reason, or "" for no signal
		c          *model.Component
		in         Internal
	}{
		{"on Central, not declared", "found in repo1.maven.org, and no POM of the project declares the repository nexus.acme.example", mvn("com.acme", central), in},
		{"another repository declared", "found in repo1.maven.org", mvn("com.acme.core", "https://jitpack.io", central), in},
		{"found in another repository", "found in jitpack.io", mvn("com.acme", "https://jitpack.io", "https://jitpack.io"), in},
		{"a host that starts alike", "found in repo1.maven.org", mvn("com.acme", "https://nexus.acme.example.evil.example/maven", central), in},
		{"declared over plain HTTP", "found in repo1.maven.org", mvn("com.acme", "http://nexus.acme.example/maven", central), in},
		{"internal repository declared", "", mvn("com.acme", nexus, central), in},
		{"a repository below it", "", mvn("com.acme", "https://Nexus.acme.example/maven/releases", central), in},
		{"not found anywhere", "", mvn("com.acme"), in},
		{"not internal", "", mvn("org.slf4j", central), in},
		{"no registry in the policy", "", mvn("com.acme", central), Internal{Scopes: in.Scopes}},
		{"npm, public registry", "resolved from registry.npmjs.org instead of nexus.acme.example", npmFrom("https://registry.npmjs.org/@acme/billing/-/billing-1.0.0.tgz"), in},
		{"npm, a host that starts alike", "resolved from nexus.acme.example.evil.example", npmFrom("https://nexus.acme.example.evil.example/billing-1.0.0.tgz"), Internal{Scopes: in.Scopes, Registry: "https://nexus.acme.example"}},
		{"Python, locked from PyPI", "locked from pypi.org instead of nexus.acme.example", python("https://pypi.org/simple"), pin},
		{"Python, one of two indexes", "locked from pypi.org", python(nexus+"/simple", "https://pypi.org/simple"), pin},
		{"Python, internal index", "", python(nexus + "/simple"), pin},
		{"Python, no lockfile", "", python(), pin},
		{"Python, not internal", "", python("https://pypi.org/simple"), in},
		{"npm, internal registry", "", npmFrom(nexus + "/@acme/billing/-/billing-1.0.0.tgz"), in},
	} {
		sigs, _ := Signals(tc.c, nil, DefaultWeights(), tc.in, time.Now())
		got := ""
		for _, s := range sigs {
			if s.Name == "dependency_confusion" {
				got = s.Reason
			}
		}
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: reason %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The signals about the publication of a release count for 90 days; then they
// are kept for information only. Without a release date they count.
func TestSignalsExpire(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	w := DefaultWeights()
	comp := func(published time.Time) *model.Component {
		c := model.NewComponent(model.NPM, "", "lib", "99.0.0")
		c.Scope = model.ScopeRuntime
		c.Meta = &model.PackageMeta{PublishedAt: published, Publisher: "new", PreviousPublisher: "old", PreviousVersion: "1.0.0", PrevMaintainers: []string{"old"},
			NewDependencies: []string{"x"}, NewDepMinAgeDays: 0.1, PrevHasProvenance: true, InstallScripts: []string{"postinstall"}, Scorecard: -1}
		return c
	}
	names := func(sigs []model.Signal) string {
		var out []string
		for _, s := range sigs {
			out = append(out, s.Name)
		}
		return strings.Join(out, " ")
	}
	const all, lasting = "install_script_added publisher_changed provenance_regression young_new_dependency version_jump", "install_script_added provenance_regression"
	for _, x := range []struct {
		name            string
		published       time.Time
		maxAge          float64
		active, expired string
	}{
		{"89 days", now.AddDate(0, 0, -89), 90, all, ""},
		{"90 days", now.AddDate(0, 0, -90), 90, all, ""},
		{"91 days", now.AddDate(0, 0, -91), 90, lasting, "publisher_changed young_new_dependency version_jump"},
		{"no date", time.Time{}, 90, all, ""},
		{"91 days, limit 365", now.AddDate(0, 0, -91), 365, all, ""},
	} {
		c := comp(x.published)
		w.SignalMaxAgeDays = x.maxAge
		sigs, _ := Signals(c, nil, w, Internal{}, now)
		g := model.NewGraph(model.NewComponent(model.NPM, "", "app", "1.0.0"))
		g.AddNode(c)
		g.AddEdge(model.Edge{From: g.Root, To: c.PURL, Scope: model.ScopeRuntime})
		s := ScoreGraph(g, Input{Signals: map[string][]model.Signal{c.PURL: sigs}}, w, now)[c.PURL]
		if names(s.Signals) != x.active || names(s.Expired) != x.expired {
			t.Errorf("%s: active %q, expired %q", x.name, names(s.Signals), names(s.Expired))
		}
		var ms []float64
		for _, sg := range s.Signals {
			ms = append(ms, sg.Value)
		}
		if math.Abs(s.M-NoisyOr(ms)) > 1e-9 {
			t.Errorf("%s: M %.3f counts expired signals", x.name, s.M)
		}
	}
}

// Many advisories of a low severity do not add up to a higher one.
func TestVulnerabilitiesAreLimitedBySeverity(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	v := func(cvss float64, vector string, kev bool) *model.Vulnerability {
		return &model.Vulnerability{CVSS: cvss, CVSSVector: vector, KEV: kev}
	}
	times := func(n int, x *model.Vulnerability) []*model.Vulnerability {
		var out []*model.Vulnerability
		for range n {
			out = append(out, x)
		}
		return out
	}
	const vec = "CVSS:4.0/x"
	for _, x := range []struct {
		name     string
		vulns    []*model.Vulnerability
		min, max float64
	}{
		{"none", nil, 0, 0},
		{"one low", times(1, v(3.1, vec, false)), 0.09, 0.10},
		{"thirty low", times(30, v(3.1, vec, false)), 0.39, 0.39},
		{"low and medium", append(times(25, v(2, vec, false)), times(5, v(5.3, vec, false))...), 0.69, 0.69},
		{"twenty medium", times(20, v(6.9, vec, false)), 0.69, 0.69},
		{"twenty high", times(20, v(7, vec, false)), 0.98, 1},
		{"medium and one high", append(times(20, v(6.9, vec, false)), v(7, vec, false)), 0.98, 1},
		{"medium, one exploited", append(times(20, v(6.9, vec, false)), v(5.3, vec, true)), 0.98, 1},
		{"without a rating", times(30, v(model.UnratedCVSS, "", false)), 0.98, 1},
		{"rated 5.0", times(30, v(5, vec, false)), 0.69, 0.69},
	} {
		c := model.NewComponent(model.PyPI, "", "lib", "1.0")
		c.Scope = model.ScopeRuntime
		g := model.NewGraph(model.NewComponent(model.PyPI, "", "app", "1.0"))
		g.AddNode(c)
		var fs []*model.Finding
		for _, vu := range x.vulns {
			fs = append(fs, &model.Finding{Kind: model.KindVulnerability, Component: c.PURL, Vuln: vu})
		}
		s := ScoreGraph(g, Input{Findings: map[string][]*model.Finding{c.PURL: fs}}, DefaultWeights(), now)[c.PURL]
		if s.V < x.min-1e-9 || s.V > x.max+1e-9 {
			t.Errorf("%s: V %.3f, want %.2f to %.2f", x.name, s.V, x.min, x.max)
		}
	}
}
