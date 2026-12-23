package model

import (
	"slices"
	"testing"
)

// BroughtInBy names the direct dependencies above a component, through
// cycles and shared packages; the production view leaves out the
// development dependencies that need it too.
func TestBroughtInBy(t *testing.T) {
	c := func(name string) *Component { return NewComponent(NPM, "", name, "1") }
	root := c("app")
	g := NewGraph(root)
	p := map[string]string{"app": root.PURL}
	for _, n := range []string{"web", "api", "lint", "body", "qs", "alone"} {
		p[n] = g.AddNode(c(n)).PURL
	}
	g.Nodes[p["lint"]].Scope = ScopeDev
	for _, e := range [][2]string{{"app", "web"}, {"app", "api"}, {"web", "body"}, {"body", "qs"}, {"qs", "body"}, {"api", "qs"}, {"lint", "qs"}} {
		g.AddEdge(Edge{From: p[e[0]], To: p[e[1]]})
	}
	g.AddEdge(Edge{From: p["app"], To: p["lint"], Scope: ScopeDev})
	for _, tc := range []struct {
		g    *Graph
		of   string
		want []string
	}{
		{g, "qs", []string{p["api"], p["lint"], p["web"]}},
		{g.ProductionView(), "qs", []string{p["api"], p["web"]}},
		{g, "web", []string{p["web"]}},
		{g, "alone", nil},
	} {
		if got := tc.g.BroughtInBy(p[tc.of]); !slices.Equal(got, tc.want) {
			t.Errorf("%s brought in by %v, want %v", tc.of, got, tc.want)
		}
	}
}
