// Package graph contains the graph algorithms of the suite: Tarjan's
// strongly connected components and the condensation used for risk propagation.
package graph

import (
	"maps"
	"slices"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// Tarjan returns the strongly connected components of g in reverse
// topological order (a component appears after every component it reaches...
// precisely: Tarjan emits sinks first). The implementation is iterative so
// that deep npm graphs cannot overflow the goroutine stack.
func Tarjan(g *model.Graph) [][]string {
	t := &tarjan{g: g, index: map[string]int{}, low: map[string]int{}, onStack: map[string]bool{}}
	for _, s := range slices.Sorted(maps.Keys(g.Nodes)) {
		if _, seen := t.index[s]; seen {
			continue
		}
		t.enter(s)
		for len(t.call) > 0 {
			t.step()
		}
	}
	return t.out
}

type tarjan struct {
	g          *model.Graph
	index, low map[string]int
	stack      []string
	onStack    map[string]bool
	call       []frame // in place of the recursion
	out        [][]string
}

type frame struct {
	v string
	i int // next edge to visit
}

func (t *tarjan) enter(v string) {
	n := len(t.index)
	t.index[v], t.low[v] = n, n
	t.stack = append(t.stack, v)
	t.onStack[v] = true
	t.call = append(t.call, frame{v: v})
}

// step follows the next edge of the current node or leaves the node.
func (t *tarjan) step() {
	f := &t.call[len(t.call)-1]
	edges := t.g.Out[f.v]
	if f.i == len(edges) {
		t.leave(f.v)
		return
	}
	w := edges[f.i].To
	f.i++
	if _, ok := t.g.Nodes[w]; !ok {
		return
	}
	if _, seen := t.index[w]; !seen {
		t.enter(w)
	} else if t.onStack[w] {
		t.low[f.v] = min(t.low[f.v], t.index[w])
	}
}

// leave returns to the node before v and takes the component off the stack if
// v is the first node of one.
func (t *tarjan) leave(v string) {
	t.call = t.call[:len(t.call)-1]
	if len(t.call) > 0 {
		p := t.call[len(t.call)-1].v
		t.low[p] = min(t.low[p], t.low[v])
	}
	if t.low[v] != t.index[v] {
		return
	}
	i := len(t.stack) - 1
	for t.stack[i] != v {
		i--
	}
	comp := slices.Clone(t.stack[i:])
	t.stack = t.stack[:i]
	for _, w := range comp {
		t.onStack[w] = false
	}
	slices.Sort(comp)
	t.out = append(t.out, comp)
}

// Cycles returns the SCCs with more than one node (and self-loops).
func Cycles(g *model.Graph, sccs [][]string) [][]string {
	var out [][]string
	for _, c := range sccs {
		if len(c) > 1 {
			out = append(out, c)
			continue
		}
		for _, e := range g.Out[c[0]] {
			if e.To == c[0] {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

// Condensation maps each node to its SCC index. Because Tarjan emits SCCs
// sinks-first, iterating SCC indices in increasing order is a valid reverse
// topological order of the condensed DAG.
func Condensation(sccs [][]string) map[string]int {
	m := make(map[string]int)
	for i, c := range sccs {
		for _, v := range c {
			m[v] = i
		}
	}
	return m
}
