// the files with dependencies that a scan does not use

package pypi

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// A project can have several lists of dependencies: a requirements.txt next to
// poetry.lock, requirements/production.txt next to requirements/base.txt. The
// graph is built from one of them. unread names the others, so that what only
// they install is not missing without a word. A list that the graph covers (every
// package is in it, in a version that the list allows) is not named: often it is an
// export of the lockfile.
func (p *project) unread(g *model.Graph, includeDev bool) []model.Unread {
	versions := map[string][]string{}
	for _, c := range g.Components() {
		versions[c.Name] = append(versions[c.Name], c.Version)
	}
	self, _ := p.identity()
	var out []model.Unread
	check := func(file string, rq *requirements) {
		if missing, n := rq.missing(versions, Normalise(self)); len(missing) > 0 {
			out = append(out, model.Unread{File: file, Reason: fmt.Sprintf("the scan used %s; %d of the %d requirements in this file are not met by its packages: %s",
				strings.Join(g.Inputs, ", "), len(missing), n, listSome(missing))})
		}
	}
	files := p.requirementFiles(includeDev)
	lists, included := map[string]*requirements{}, map[string]bool{}
	for _, f := range files {
		rq := &requirements{constraints: map[string][]string{}, seen: map[string]bool{}}
		full := filepath.Join(p.dir, f)
		lines, skipped, err := readRequirements(p.root, full, rq.seen, &rq.repos)
		if err != nil {
			out = append(out, model.Unread{File: f, Reason: fmt.Sprintf("it cannot be read: %v", err)})
			continue
		}
		rq.add(f, model.ScopeRuntime, lines)
		rq.skipped = skipped
		lists[f] = rq
		for other := range rq.seen {
			included[other] = included[other] || other != full
		}
	}
	// a file that another one includes is checked with it; files that include
	// each other are checked once
	checked := map[string]bool{}
	for _, again := range []bool{false, true} {
		for _, f := range files {
			if full := filepath.Join(p.dir, f); lists[f] != nil && !checked[full] && (again || !included[full]) {
				check(f, lists[f])
				maps.Copy(checked, lists[f].seen)
			}
		}
	}
	if own := (&requirements{constraints: map[string][]string{}, seen: map[string]bool{}}); !p.used && p.err == nil && own.declared(p) {
		if s := p.setupFiles(); !p.py.static() && s.py && len(s.unread) == 0 {
			g.Notes = append(g.Notes, "setup.py declares dependencies in code, which was not compared with "+strings.Join(g.Inputs, ", "))
		} else if len(own.inputs) > 0 {
			check(own.inputs[0], own)
		}
	}
	if common.Exists(p.dir, "Pipfile") && !common.Exists(p.dir, "Pipfile.lock") {
		check("Pipfile", p.pipfile())
	}
	return out
}

// requirementFiles lists the requirements files of the project folder that the
// graph does not come from. Without development dependencies those with a usual
// name for them (devReqFiles) are left out.
func (p *project) requirementFiles(includeDev bool) []string {
	var out []string
	for _, pattern := range []string{"*requirements*.txt", "requirements/*.txt"} {
		found, _ := filepath.Glob(filepath.Join(globEscape.Replace(p.dir), filepath.FromSlash(pattern)))
		for _, f := range found {
			rel, err := filepath.Rel(p.dir, f)
			if err != nil || p.seen[f] || strings.Contains(filepath.Base(f), "constraint") || !common.Exists(p.dir, rel) {
				continue
			}
			rel = filepath.ToSlash(rel)
			if !includeDev && slices.ContainsFunc(devReqFiles, func(d devReqFile) bool { return d.file == rel }) {
				continue
			}
			out = append(out, rel)
		}
	}
	return out
}

var globEscape = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`)

// missing returns the requirements that no component meets, and the number of
// all that hold in the environment of the analysis.
func (rq *requirements) missing(versions map[string][]string, self string) (missing []string, n int) {
	seen := map[string]bool{}
	for _, l := range rq.lines {
		if l.Name == self || !EvalMarker(l.Marker, nil) {
			continue
		}
		n++
		if s := l.Name + l.Spec; !slices.ContainsFunc(versions[l.Name], func(v string) bool { return Satisfies(v, l.Spec) }) && !seen[s] {
			seen[s] = true
			missing = append(missing, s)
		}
	}
	for _, s := range rq.skipped {
		if !selfReference(s) {
			missing = append(missing, withoutUser(s))
			n++
		}
	}
	return missing, n
}

// pipfile returns the packages of a Pipfile without a lockfile.
func (p *project) pipfile() *requirements {
	rq := &requirements{}
	var pf struct {
		Packages map[string]any `toml:"packages"`
	}
	if _, err := common.DecodeTOML(filepath.Join(p.dir, "Pipfile"), &pf); err != nil {
		rq.skipped = []string{err.Error()}
	}
	for _, n := range sortedKeys(pf.Packages) {
		spec, ok := pf.Packages[n].(string)
		if m, isMap := pf.Packages[n].(map[string]any); isMap {
			spec, ok = m["version"].(string)
		}
		if ok && validSpec(spec) {
			rq.lines = append(rq.lines, reqLine{Requirement: Requirement{Name: Normalise(n), Spec: strings.TrimPrefix(spec, "*")}})
		} else {
			rq.skipped = append(rq.skipped, n)
		}
	}
	return rq
}

// listSome joins the first five names and says how many follow.
func listSome(names []string) string {
	if n := len(names) - 5; n > 0 {
		names = append(names[:5:5], fmt.Sprintf("… %d more", n))
	}
	return strings.Join(names, ", ")
}
