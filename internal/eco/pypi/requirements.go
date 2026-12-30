// requirements files of pip and pip-compile

package pypi

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/resolve"
)

var reqFiles = []string{"requirements.txt", "requirements/base.txt", "requirements/prod.txt", "requirements/production.txt", "requirements/common.txt"}

// devReqFiles are the usual names of requirement files for development and
// test environments; they are read next to the runtime requirements, and
// their packages take the development or test scope unless runtime code
// needs them too.
var devReqFiles = []devReqFile{
	{"requirements-dev.txt", model.ScopeDev}, {"requirements_dev.txt", model.ScopeDev}, {"dev-requirements.txt", model.ScopeDev},
	{"requirements/dev.txt", model.ScopeDev}, {"requirements/development.txt", model.ScopeDev}, {"requirements/local.txt", model.ScopeDev},
	{"requirements-docs.txt", model.ScopeDev}, {"requirements/docs.txt", model.ScopeDev}, {"docs/requirements.txt", model.ScopeDev},
	{"requirements-test.txt", model.ScopeTest}, {"requirements_test.txt", model.ScopeTest}, {"test-requirements.txt", model.ScopeTest},
	{"requirements-tests.txt", model.ScopeTest}, {"requirements/test.txt", model.ScopeTest}, {"requirements/tests.txt", model.ScopeTest},
	{"requirements/testing.txt", model.ScopeTest},
}

type devReqFile struct {
	file  string
	scope model.Scope
}

type reqLine struct {
	Requirement
	via        []string
	constraint bool   // from a constraints file (-c): limits versions, adds nothing
	optional   bool   // only installed with an extra of the project
	text       string // as written, for a line whose condition does not hold
	// the file of the project that has the line or includes it, and its scope
	file  string
	scope model.Scope
}

// readRequirements parses a requirements file and the files it includes.
// skipped lists the requirements that cannot be analysed (editable
// installs, VCS and URL requirements, local paths, unreadable includes).
// Files that are not below root (boundary.Root) are not read.
//
// The options that change where pip downloads from (--index-url,
// --extra-index-url, --find-links) are added to idx for M3: ssca resolves the
// requirements against PyPI, pip would use these sources.
//
// seen gets the files that were read; a file that was only read as a constraints
// file has the prefix "-c ".
func (p *project) readRequirements(file string, seen map[string]bool, idx *[]model.Repository) (out []reqLine, skipped []string, err error) {
	r := &reqReader{root: p.root, env: p.env, file: file, seen: seen, idx: idx}
	return r.read()
}

func (r *reqReader) read() (out []reqLine, skipped []string, err error) {
	key := r.file
	if r.constraint {
		key = "-c " + r.file
	}
	if r.seen[key] {
		return nil, nil, nil
	}
	r.seen[key] = true
	if err := boundary.Check(r.root, r.file); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", filepath.Base(r.file), err)
	}
	f, err := os.Open(r.file)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	for sc.Scan() {
		r.no++
		r.next(strings.TrimSpace(sc.Text()))
	}
	r.endLine() // the last line of the file can end with a backslash
	for i, s := range r.skipped {
		r.skipped[i] = withoutUser(s)
	}
	return r.out, r.skipped, sc.Err()
}

// reqReader is the state of readRequirements for one file.
type reqReader struct {
	root       string
	env        Environment
	file       string
	constraint bool // it is read as a constraints file
	no         int  // number of the line, and that of the first one of joined lines
	first      int
	seen       map[string]bool
	idx        *[]model.Repository
	out        []reqLine
	skipped    []string
	cur        *reqLine // the last requirement of this file, which "# via" comments follow
	inVia      bool     // the last line was a part of such a comment
	cont       string   // the beginning of a line that goes on after a backslash
}

// next reads a line of the file. Lines are joined after a backslash; as in pip, a
// comment ends such a line.
func (r *reqReader) next(t string) {
	if strings.HasPrefix(t, "#") {
		r.endLine()
		r.comment(t)
		return
	}
	r.inVia = false
	if r.cont == "" {
		r.first = r.no
	}
	if strings.HasSuffix(t, "\\") {
		r.cont += strings.TrimSuffix(t, "\\") + " "
		return
	}
	r.cont += t
	r.endLine()
}

// endLine reads the joined line without its comment.
func (r *reqReader) endLine() {
	t, _, _ := strings.Cut(r.cont, " #")
	r.cont = ""
	if t = strings.TrimSpace(t); t != "" {
		r.line(t)
	}
}

// comment reads the "# via" annotations of pip-compile, which give the parents
// of a requirement.
func (r *reqReader) comment(t string) {
	if r.cur == nil {
		return
	}
	c := strings.TrimSpace(strings.TrimPrefix(t, "#"))
	if strings.HasPrefix(c, "via") {
		r.inVia = true
		c = strings.TrimSpace(strings.TrimPrefix(c, "via"))
	}
	if r.inVia && c != "" {
		r.cur.via = append(r.cur.via, c)
	}
}

func (r *reqReader) line(t string) {
	if inc, constraint, ok := includeOf(t); ok {
		r.include(t, inc, constraint)
		return
	}
	switch {
	case strings.HasPrefix(t, "-e") || strings.HasPrefix(t, "--editable"):
		r.skipped = append(r.skipped, t)
	case strings.HasPrefix(t, "-"): // index and install options
		if kind, u, ok := indexOption(t); ok && r.idx != nil {
			*r.idx = append(*r.idx, model.Repository{URL: withoutUser(u), DeclaredIn: filepath.Base(r.file), Kind: kind})
		}
	default:
		r.requirement(t)
	}
}

func (r *reqReader) include(t, inc string, constraint bool) {
	// as in pip, a file that a constraints file includes with -r is no
	// constraints file
	other := &reqReader{root: r.root, env: r.env, file: filepath.Join(filepath.Dir(r.file), inc), constraint: constraint, seen: r.seen, idx: r.idx}
	sub, skip, err := other.read()
	if errors.Is(err, boundary.ErrOutside) {
		r.skipped = append(r.skipped, t+" ("+boundary.ErrOutside.Error()+")")
		return
	}
	if err != nil {
		r.skipped = append(r.skipped, t+" (cannot be read)")
		return
	}
	r.out = append(r.out, sub...)
	r.skipped = append(r.skipped, skip...)
}

func (r *reqReader) requirement(t string) {
	var hashes, keep []string
	for _, p := range strings.Fields(t) {
		if h, ok := strings.CutPrefix(p, "--hash="); ok {
			hashes = append(hashes, h)
		} else if !strings.HasPrefix(p, "--") {
			keep = append(keep, p)
		}
	}
	line, _, _ := strings.Cut(strings.Join(keep, " "), " #")
	name, _, _ := strings.Cut(line, ";")
	q, ok := r.env.parse(line)
	if ok && q.elsewhere && (q.URL || validSpec(q.Spec)) {
		r.out = append(r.out, reqLine{Requirement: q, constraint: r.constraint, text: line})
		r.cur = &r.out[len(r.out)-1]
		return
	}
	if !ok || q.URL || strings.Contains(line, "://") || strings.ContainsAny(name, `/\`) || !validSpec(q.Spec) {
		r.skipped = append(r.skipped, r.describe(line)) // VCS or URL requirement, local path, malformed line
		return
	}
	q.Hashes = hashes
	r.out = append(r.out, reqLine{Requirement: q, constraint: r.constraint})
	r.cur = &r.out[len(r.out)-1]
}

// describe names a line that is not analysed. It quotes only what installs a
// package from another place than PyPI. Any other line may be no requirement at
// all, for example a password if the project includes the .env file of the CI
// job, so its position has to do.
func (r *reqReader) describe(line string) string {
	if otherSource.MatchString(line) {
		return line
	}
	return fmt.Sprintf("line %d of %s is not a valid requirement", r.first, filepath.Base(r.file))
}

// otherSource matches "git+https://...", "https://...", "name @ https://...", "../dir",
// "dir/" and "name-1.0-py3-none-any.whl".
var otherSource = regexp.MustCompile(`(?i)^([\w.-]+(\[[^\]]*\])?\s*@\s*)?((git|hg|svn|bzr)\+\w+|https?|file|ssh)://|^\.{0,2}[/\\]|^[\w.-]+[/\\]$|\.(whl|zip|tar\.gz)(\s*;.*)?$`)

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
		return normalVersion(strings.TrimPrefix(strings.TrimPrefix(spec, "=="), "=")), true
	}
	return "", false
}

// requirements are the requirements of a project without a lockfile: those of
// the runtime files or those of the development files.
type requirements struct {
	inputs      []string // the files that the project has
	lines       []reqLine
	elsewhere   []reqLine // those whose condition does not hold in the environment of the analysis
	constraints map[string][]string
	skipped     []string           // what is not analysed, as the report names it
	repos       []model.Repository // package sources that the files name
	seen        map[string]bool    // files read, also as an include of another file
}

func (rq *requirements) add(file string, scope model.Scope, lines []reqLine) {
	rq.inputs = append(rq.inputs, file)
	for _, l := range lines {
		l.file, l.scope = file, scope
		switch {
		case l.elsewhere && !l.constraint:
			rq.elsewhere = append(rq.elsewhere, l)
		case l.elsewhere:
		case !l.constraint:
			rq.lines = append(rq.lines, l)
		case l.Spec != "":
			rq.constraints[l.Name] = append(rq.constraints[l.Name], l.Spec)
		}
	}
}

func (rq *requirements) skip(file, line string) {
	rq.skipped = append(rq.skipped, file+": requirement not analysed: "+withoutUser(line))
}

// pins returns the versions that the lines fix ("" for a line without an exact
// version) and whether every line fixes one.
func (rq *requirements) pins() (map[string]string, bool) {
	versions, all := map[string]string{}, len(rq.lines) > 0
	for _, l := range rq.lines {
		v, ok := pinned(l.Spec)
		versions[l.Name] = v
		all = all && ok
	}
	return versions, all
}

// direct returns the dependencies of the project itself: every line, or, in a
// file of pip-compile, those that the "# via" comments give no other parent.
func (rq *requirements) direct() []resolve.Dep {
	var deps []resolve.Dep
	for _, l := range rq.ofProject(rq.lines) {
		deps = append(deps, resolve.Dep{Name: l.Name, Range: l.Spec, Marker: l.Marker, Extras: l.Extras, Scope: l.scope})
	}
	return deps
}

func (rq *requirements) ofProject(lines []reqLine) []reqLine {
	via := func(l reqLine) bool { return len(l.via) > 0 }
	if !slices.ContainsFunc(rq.lines, via) && !slices.ContainsFunc(rq.elsewhere, via) {
		return lines
	}
	return slices.DeleteFunc(slices.Clone(lines), func(l reqLine) bool { return !isDirectVia(l.via) })
}

// notApplicable names the direct dependencies that are not analysed because their
// condition does not hold.
func (rq *requirements) notApplicable(g *model.Graph, env Environment) {
	for _, l := range rq.ofProject(rq.elsewhere) {
		if g.NotApplicable == nil {
			g.NotApplicable = &model.NotApplicable{Environment: env.String()}
		}
		g.NotApplicable.Requirements = append(g.NotApplicable.Requirements, l.file+": "+withoutUser(l.text))
	}
}

// runtimeRequirements reads the first runtime requirements file that the
// project has, or the dependencies that the project declares for itself.
func runtimeRequirements(pr *project) (*requirements, error) {
	rq := &requirements{constraints: map[string][]string{}, seen: pr.seen}
	if i := slices.IndexFunc(reqFiles, func(f string) bool { return common.Exists(pr.dir, f) }); i >= 0 {
		lines, skipped, err := pr.readRequirements(filepath.Join(pr.dir, reqFiles[i]), rq.seen, &rq.repos)
		if err != nil {
			return nil, err
		}
		rq.add(reqFiles[i], model.ScopeRuntime, lines)
		for _, s := range skipped {
			rq.skip(reqFiles[i], s)
		}
		return rq, nil
	}
	if pr.err != nil {
		return nil, pr.err
	}
	pr.used, rq.repos = true, pr.repos()
	if !rq.declared(pr) && !common.Exists(pr.dir, "pyproject.toml") {
		return nil, fmt.Errorf("no supported Python project file")
	}
	if len(rq.inputs) == 0 { // a pyproject.toml that only configures tools, or what is skipped
		rq.inputs = slices.DeleteFunc([]string{"pyproject.toml", "setup.cfg", "setup.py"}, func(f string) bool { return !common.Exists(pr.dir, f) })[:1]
	}
	return rq, nil
}

// loadRequirements resolves the requirements of a project without a lockfile.
func loadRequirements(ctx context.Context, pr *project, root *model.Component, opt common.Options) (*model.Graph, error) {
	rq, err := runtimeRequirements(pr)
	if err != nil {
		return nil, err
	}
	if opt.Net == nil {
		return nil, fmt.Errorf("Python graph resolution needs network access")
	}
	src := newSource(opt.Net, pr.env)
	src.constraints = rq.constraints
	// A fully pinned file (pip freeze / pip-compile) fixes the versions:
	// only the edges are taken from registry metadata.
	src.locked, src.closed = rq.pins()
	g, err := resolve.Resolve(ctx, src, root, rq.direct(), opt.MaxRounds)
	if err != nil {
		return nil, err
	}
	g.Inputs = rq.inputs
	g.Repositories = append(g.Repositories, rq.repos...)
	g.Incomplete = append(g.Incomplete, rq.skipped...)
	rq.notApplicable(g, pr.env)
	hashes := map[string][]string{}
	for _, l := range rq.lines {
		hashes[l.Name] = l.Hashes
	}
	for _, c := range g.Components() {
		if h := hashes[c.Name]; len(h) > 0 {
			c.Integrity = h
		}
		c.Source = rq.inputs[0]
		if _, ok := src.locked[c.Name]; src.closed && !ok {
			c.Source = "resolver"
		}
	}
	if opt.IncludeDev {
		if err := addDevRequirements(ctx, pr, g, root, rq, opt); err != nil {
			return nil, err
		}
	}
	return g, nil
}

// devRequirements reads the development and test requirement files
// (devReqFiles). The constraints of the runtime files hold for them too;
// runtime files that they include ("-r requirements.txt") are not read again,
// and an editable install of the project itself ("-e .") is not a dependency.
func devRequirements(pr *project, runtime *requirements) (*requirements, error) {
	rq := &requirements{constraints: map[string][]string{}}
	for n, c := range runtime.constraints {
		rq.constraints[n] = slices.Clone(c)
	}
	for _, df := range devReqFiles {
		if !common.Exists(pr.dir, df.file) {
			continue
		}
		seen := maps.Clone(runtime.seen)
		lines, skipped, err := pr.readRequirements(filepath.Join(pr.dir, df.file), seen, &rq.repos)
		if err != nil {
			return nil, err
		}
		defer maps.Copy(pr.seen, seen)
		rq.add(df.file, df.scope, lines)
		for _, s := range skipped {
			if !selfReference(s) {
				rq.skip(df.file, s)
			}
		}
	}
	return rq, nil
}

// addDevRequirements resolves the development and test requirements and adds
// their packages to the runtime graph g. They are resolved separately, with
// the versions of the runtime graph fixed, so that the production part of the
// graph is the same as without them (as in a production install of the runtime
// requirements only) and a package shared with runtime code keeps its runtime
// version and scope.
func addDevRequirements(ctx context.Context, pr *project, g *model.Graph, root *model.Component, rt *requirements, opt common.Options) error {
	rq, err := devRequirements(pr, rt)
	if err != nil {
		return err
	}
	g.Inputs = append(g.Inputs, rq.inputs...)
	g.Repositories = append(g.Repositories, rq.repos...)
	g.Incomplete = append(g.Incomplete, rq.skipped...)
	rq.notApplicable(g, pr.env)
	if len(rq.lines) == 0 {
		return nil
	}
	src := newSource(opt.Net, pr.env)
	src.constraints = rq.constraints
	src.locked, src.closed = rq.pins()
	runtime := map[string]bool{}
	for _, c := range g.Components() {
		src.locked[c.Name] = c.Version
		runtime[c.Name] = true
	}
	devRoot := model.NewComponent(model.PyPI, "", root.Name, root.Version)
	dg, err := resolve.Resolve(ctx, src, devRoot, rq.direct(), opt.MaxRounds)
	if err != nil {
		return err
	}
	hashes, files := map[string][]string{}, map[string]string{}
	for _, l := range rq.lines {
		if len(l.Hashes) > 0 {
			hashes[l.Name] = l.Hashes
		}
		if _, ok := files[l.Name]; !ok {
			files[l.Name] = l.file
		}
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
	}
	mergeDev(g, dg)
	return nil
}

// mergeDev adds the packages and edges of the development graph dg to g. A
// package that g has already stays as it is.
func mergeDev(g, dg *model.Graph) {
	for id, c := range dg.Nodes {
		if id != dg.Root && g.Nodes[id] == nil {
			g.Nodes[id] = c
		}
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
