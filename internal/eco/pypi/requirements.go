// requirements files of pip and pip-compile

package pypi

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/resolve"
)

var reqFiles = []string{"requirements.txt", "requirements/base.txt", "requirements/prod.txt", "requirements/production.txt", "requirements/common.txt"}

// devReqFiles are the usual names of requirement files for development and
// test environments; they are read next to the runtime requirements, and
// their packages take the development or test scope unless runtime code
// needs them too.
var devReqFiles = []struct {
	file  string
	scope model.Scope
}{
	{"requirements-dev.txt", model.ScopeDev}, {"requirements_dev.txt", model.ScopeDev}, {"dev-requirements.txt", model.ScopeDev},
	{"requirements/dev.txt", model.ScopeDev}, {"requirements/development.txt", model.ScopeDev}, {"requirements/local.txt", model.ScopeDev},
	{"requirements-docs.txt", model.ScopeDev}, {"requirements/docs.txt", model.ScopeDev}, {"docs/requirements.txt", model.ScopeDev},
	{"requirements-test.txt", model.ScopeTest}, {"requirements_test.txt", model.ScopeTest}, {"test-requirements.txt", model.ScopeTest},
	{"requirements-tests.txt", model.ScopeTest}, {"requirements/test.txt", model.ScopeTest}, {"requirements/tests.txt", model.ScopeTest},
	{"requirements/testing.txt", model.ScopeTest},
}

type reqLine struct {
	Requirement
	via        []string
	constraint bool // from a constraints file (-c): limits versions, adds nothing
}

// readRequirements parses a requirements file and the files it includes.
// skipped lists the requirements that cannot be analysed (editable
// installs, VCS and URL requirements, local paths, unreadable includes).
//
// The options that change where pip downloads from (--index-url,
// --extra-index-url, --find-links) are added to idx for M3: ssca resolves the
// requirements against PyPI, pip would use these sources.
func readRequirements(file string, seen map[string]bool, idx *[]model.Repository) (out []reqLine, skipped []string, err error) {
	if seen[file] {
		return nil, nil, nil
	}
	seen[file] = true
	f, err := os.Open(file)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	var cur *reqLine
	inVia := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	var cont string
	for sc.Scan() {
		raw := sc.Text()
		t := strings.TrimSpace(raw)
		// pip-compile "# via" annotations give the parents of a requirement
		if strings.HasPrefix(t, "#") {
			c := strings.TrimSpace(strings.TrimPrefix(t, "#"))
			if cur != nil && strings.HasPrefix(c, "via") {
				inVia = true
				c = strings.TrimSpace(strings.TrimPrefix(c, "via"))
			}
			if cur != nil && inVia && c != "" {
				cur.via = append(cur.via, c)
			}
			continue
		}
		inVia = false
		if strings.HasSuffix(t, "\\") {
			cont += strings.TrimSuffix(t, "\\") + " "
			continue
		}
		t = cont + t
		cont = ""
		if i := strings.Index(t, " #"); i >= 0 {
			t = strings.TrimSpace(t[:i])
		}
		if t == "" {
			continue
		}
		if inc, constraint, ok := includeOf(t); ok {
			sub, skip, err := readRequirements(filepath.Join(filepath.Dir(file), inc), seen, idx)
			if err != nil {
				skipped = append(skipped, t+" (cannot be read)")
				continue
			}
			for _, l := range sub {
				l.constraint = l.constraint || constraint
				out = append(out, l)
			}
			skipped = append(skipped, skip...)
			continue
		}
		if strings.HasPrefix(t, "-e") || strings.HasPrefix(t, "--editable") {
			skipped = append(skipped, t)
			continue
		}
		if strings.HasPrefix(t, "-") {
			if kind, u, ok := indexOption(t); ok && idx != nil {
				*idx = append(*idx, model.Repository{URL: u, DeclaredIn: filepath.Base(file), Kind: kind})
			}
			continue // index and install options
		}
		var hashes []string
		parts := strings.Fields(t)
		var keep []string
		for _, p := range parts {
			if strings.HasPrefix(p, "--hash=") {
				hashes = append(hashes, strings.TrimPrefix(p, "--hash="))
			} else if !strings.HasPrefix(p, "--") {
				keep = append(keep, p)
			}
		}
		line := strings.Join(keep, " ")
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		name, _, _ := strings.Cut(line, ";")
		r, ok := ParseRequirement(line)
		if !ok || r.URL || strings.Contains(line, "://") || strings.ContainsAny(name, `/\`) || !validSpec(r.Spec) {
			skipped = append(skipped, line) // VCS or URL requirement, local path, malformed line
			continue
		}
		r.Hashes = hashes
		out = append(out, reqLine{Requirement: r})
		cur = &out[len(out)-1]
	}
	return out, skipped, sc.Err()
}

// indexOption recognises "--index-url URL", "-i URL", "--extra-index-url URL"
// and "--find-links URL" / "-f URL" (also with "=" or, for the short forms,
// attached).
func indexOption(t string) (kind, u string, ok bool) {
	for _, o := range []struct{ opt, kind string }{
		{"--index-url", "index-url"}, {"--extra-index-url", "extra-index-url"}, {"--find-links", "find-links"},
		{"-i", "index-url"}, {"-f", "find-links"},
	} {
		rest, found := strings.CutPrefix(t, o.opt)
		if !found || strings.HasPrefix(o.opt, "--") && rest != "" && rest[0] != ' ' && rest[0] != '\t' && rest[0] != '=' {
			continue
		}
		if f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(rest), "=")); len(f) > 0 {
			return o.kind, f[0], true
		}
	}
	return "", "", false
}

// includeOf recognises "-r file", "--requirement=file", "-c file" and
// "--constraint file".
func includeOf(t string) (file string, constraint bool, ok bool) {
	for _, p := range []struct {
		opt        string
		constraint bool
	}{{"--requirement", false}, {"--constraint", true}, {"-r", false}, {"-c", true}} {
		if rest, found := strings.CutPrefix(t, p.opt); found && (rest == "" || rest[0] == ' ' || rest[0] == '=' || p.opt[1] != '-') {
			rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest), "="))
			if rest != "" {
				return rest, p.constraint, true
			}
		}
	}
	return "", false, false
}

func pinned(spec string) (string, bool) {
	if strings.HasPrefix(spec, "==") && !strings.ContainsAny(spec, ",*") {
		return strings.TrimPrefix(strings.TrimPrefix(spec, "=="), "="), true
	}
	return "", false
}

// addDevRequirements resolves the development and test requirement files
// (devReqFiles) and adds their packages to the runtime graph g. They are
// resolved separately, with the versions of the runtime graph fixed, so that
// the production part of the graph is the same as without them (as in a
// production install of the runtime requirements only) and a package shared
// with runtime code keeps its runtime version and scope. Runtime files that
// a dev file includes ("-r requirements.txt") are not read again, and an
// editable install of the project itself ("-e .") is not a dependency.
func addDevRequirements(ctx context.Context, dir string, g *model.Graph, root *model.Component, constraints map[string][]string, runtimeSeen map[string]bool, opt common.Options) error {
	type devLine struct {
		reqLine
		scope model.Scope
		file  string
	}
	var lines []devLine
	var skipped, inputs []string
	cons := map[string][]string{}
	for n, c := range constraints {
		cons[n] = append([]string(nil), c...)
	}
	for _, df := range devReqFiles {
		if !common.Exists(dir, df.file) {
			continue
		}
		seen := map[string]bool{}
		for f := range runtimeSeen {
			seen[f] = true
		}
		l, skip, err := readRequirements(filepath.Join(dir, df.file), seen, &g.Repositories)
		if err != nil {
			return err
		}
		inputs = append(inputs, df.file)
		for _, x := range l {
			if x.constraint {
				if x.Spec != "" {
					cons[x.Name] = append(cons[x.Name], x.Spec)
				}
				continue
			}
			lines = append(lines, devLine{x, df.scope, df.file})
		}
		for _, sk := range skip {
			if !selfReference(sk) {
				skipped = append(skipped, df.file+": requirement not analysed: "+sk)
			}
		}
	}
	if len(inputs) == 0 {
		return nil
	}
	g.Inputs = append(g.Inputs, inputs...)
	g.Incomplete = append(g.Incomplete, skipped...)
	if len(lines) == 0 {
		return nil
	}
	src := newSource(opt.Net)
	src.locked, src.constraints = map[string]string{}, cons
	runtime := map[string]bool{}
	for _, c := range g.Components() {
		src.locked[c.Name] = c.Version
		runtime[c.Name] = true
	}
	allPinned, viaKnown := true, false
	for _, l := range lines {
		v, ok := pinned(l.Spec)
		if !ok {
			allPinned = false
		}
		if !runtime[l.Name] {
			src.locked[l.Name] = v
		}
		viaKnown = viaKnown || len(l.via) > 0
	}
	var deps []resolve.Dep
	hashes, files := map[string][]string{}, map[string]string{}
	for _, l := range lines {
		if len(l.Hashes) > 0 {
			hashes[l.Name] = l.Hashes
		}
		if _, ok := files[l.Name]; !ok {
			files[l.Name] = l.file
		}
		if viaKnown && !isDirectVia(l.via) {
			continue
		}
		deps = append(deps, resolve.Dep{Name: l.Name, Range: l.Spec, Marker: l.Marker, Extras: l.Extras, Scope: l.scope})
	}
	src.closed = allPinned
	devRoot := model.NewComponent(model.PyPI, "", root.Name, root.Version)
	dg, err := resolve.Resolve(ctx, src, devRoot, deps, opt.MaxRounds)
	if err != nil {
		return err
	}
	for id, c := range dg.Nodes {
		if id == dg.Root || g.Nodes[id] != nil {
			continue
		}
		if h := hashes[c.Name]; len(h) > 0 {
			c.Integrity = h
		}
		c.Source = files[c.Name]
		if c.Source == "" || src.closed && !runtime[c.Name] && src.locked[c.Name] == "" {
			c.Source = "resolver"
		}
		g.Nodes[id] = c
	}
	for from, es := range dg.Out {
		for _, e := range es {
			if from == dg.Root {
				e.From = g.Root
			}
			g.AddEdge(e)
		}
	}
	g.Conflicts = append(g.Conflicts, dg.Conflicts...)
	g.Incomplete = append(g.Incomplete, dg.Incomplete...)
	g.Notes = append(g.Notes, dg.Notes...)
	g.ComputeDepths()
	return nil
}

// selfReference reports whether a skipped requirement installs the project
// itself ("-e .", "-e .[test]", "."), which is not a dependency.
func selfReference(req string) bool {
	r := strings.TrimSpace(req)
	for _, p := range []string{"--editable", "-e"} {
		if rest, ok := strings.CutPrefix(r, p); ok {
			r = strings.TrimSpace(strings.TrimPrefix(rest, "="))
			break
		}
	}
	r = strings.TrimPrefix(r, "file:")
	if i := strings.IndexByte(r, '['); i >= 0 {
		r = r[:i]
	}
	return r == "." || r == "./"
}

func isDirectVia(via []string) bool {
	if len(via) == 0 {
		return true
	}
	for _, v := range via {
		if strings.HasPrefix(v, "-r ") || strings.HasPrefix(v, "-c ") || strings.HasSuffix(v, ".in") || strings.Contains(v, "pyproject.toml") || strings.Contains(v, "setup.") {
			return true
		}
	}
	return false
}
