package core

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/risk"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/sbom"
)

// manifests are the files that a parent project covers together with its own:
// the lockfile of a workspace holds the dependencies of the package.json or
// pyproject.toml of every member, a multi-module build those of the pom.xml of
// every module. Any other project file in such a folder is not covered.
var manifests = []string{"package.json", "pyproject.toml", "pom.xml"}

// project is a folder of a repository whose dependencies are scanned on their
// own (ssca scan --recursive).
type project struct {
	path   string // relative to the repository, "." for its root
	parts  []*projectPart
	net    *netx.Client // of this project, so that its snapshot ID covers its data only
	loaded time.Duration

	g    *model.Graph
	ecos []string
	// of all projects together, relative to the repository (root only)
	files  []string // that were read
	unread []model.Unread

	indexes map[string]*risk.Index // typosquat indexes, built once for all projects
}

// projectPart is one ecosystem of a project.
type projectPart struct {
	eco     string
	files   []string // project files found, relative to the repository
	covered bool     // its folder holds nothing but the manifest of a possible member
	g       *model.Graph
	err     error
}

// inputs are the files that need no other scan: those that were read or, if
// the project could not be loaded, all of them, since its own report says so.
func (p *projectPart) inputs(dir string) []string {
	if p.err != nil {
		return p.files
	}
	return under(dir, p.g.Inputs)
}

// under turns paths relative to a folder of the repository into paths
// relative to the repository.
func under(folder string, paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = path.Join(folder, p)
	}
	return out
}

// ScanAll scans every project in o.Dir and its folders like Scan does and
// returns an overview with the reports, whose verdict is the worst one, and
// the SBOMs in the same order. A folder that the graph of another project
// covers (a workspace member, a Maven module) is no project of its own. One
// policy applies to all projects; its coverage_ignore leaves projects out. The
// first project is always the repository itself, even without dependencies: the
// CI configuration and the lockfiles that no project reads belong to it.
// progress is called before each project is loaded or scanned.
func ScanAll(ctx context.Context, o Options, progress func(step, folder string)) (*report.Overview, []*sbom.Doc, error) {
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	}
	start := time.Now()
	ov := &report.Overview{Tool: "ssca", Version: o.Version, Started: start.UTC(), EvaluatedAt: o.Now.UTC(), Dir: o.Dir}
	projects, err := findProjects(ctx, o, ov, progress)
	if err != nil {
		return nil, nil, err
	}
	var docs []*sbom.Doc
	indexes := map[string]*risk.Index{}
	for i, p := range projects {
		p.indexes = indexes
		progress(fmt.Sprintf("scanning project %d of %d", i+1, len(projects)), p.path)
		po := o
		po.Dir, po.Net = filepath.Join(o.Dir, filepath.FromSlash(p.path)), p.net
		r, doc, err := run(ctx, po, p)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", p.path, err)
		}
		ov.Add(p.path, r)
		docs = append(docs, doc)
	}
	ov.DurationSec = time.Since(start).Seconds()
	return ov, docs, nil
}

// findProjects finds and loads the projects of the repository, a folder
// before the folders in it. It records in ov what it leaves out.
func findProjects(ctx context.Context, o Options, ov *report.Overview, progress func(step, folder string)) ([]*project, error) {
	root := &project{path: ".", net: o.Net.Fork()}
	s := &search{o: o, ov: ov, progress: progress, projects: []*project{root}, read: map[string]bool{}, covered: map[string]bool{}}
	top := common.WalkRoot(o.Dir)
	err := filepath.WalkDir(top, func(dir string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil // Uncovered reports a folder that cannot be read
		}
		rel, err := filepath.Rel(top, dir)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			s.folder(ctx, dir, root)
			return ctx.Err()
		}
		if skipFolder(d.Name()) {
			return fs.SkipDir
		}
		p := &project{path: rel, net: o.Net.Fork()}
		s.folder(ctx, dir, p)
		if len(p.parts) > 0 {
			s.projects = append(s.projects, p)
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	if !s.found {
		return nil, fmt.Errorf("graph construction: %w in %s or its folders", ErrNoProject, o.Dir)
	}
	return s.keep(root), nil
}

// search is the state of findProjects.
type search struct {
	o        Options
	ov       *report.Overview
	progress func(step, folder string)
	projects []*project
	found    bool            // a project file of any kind
	read     map[string]bool // files read by the projects so far
	covered  map[string]bool // "ecosystem folder"
}

// folder loads the project p of one folder, each of its ecosystems that no
// project found before covers.
func (s *search) folder(ctx context.Context, dir string, p *project) {
	for _, pl := range Plugins {
		if s.o.Ecosystem != "" && pl.Name() != s.o.Ecosystem {
			continue
		}
		files := under(p.path, pl.Detect(dir))
		if len(files) == 0 {
			continue
		}
		s.found = true
		part := &projectPart{eco: pl.Name(), files: files, covered: onlyManifest(files)}
		if part.covered && s.covered[part.eco+" "+p.path] || !slices.ContainsFunc(files, func(f string) bool { return !s.read[f] }) {
			continue
		}
		if g := leftOut(s.o, p.path, files); g != "" {
			s.ov.LeftOut = append(s.ov.LeftOut, report.LeftOut{Path: p.path, Ecosystem: part.eco, Pattern: g})
			continue
		}
		s.progress("reading the dependencies", p.path)
		start := time.Now()
		part.g, part.err = loadPlugin(ctx, pl, dir, common.Options{Net: p.net, IncludeDev: !s.o.RuntimeOnly, MaxRounds: 3, ForceResolve: s.o.ForceResolve, Root: s.o.Dir})
		p.loaded += time.Since(start)
		s.note(p.path, part)
		p.parts = append(p.parts, part)
	}
}

// note remembers what a loaded part read and which folders it covers.
func (s *search) note(folder string, part *projectPart) {
	for _, f := range part.inputs(folder) {
		s.read[f] = true
	}
	if part.err == nil {
		for _, c := range under(folder, part.g.Covers) {
			s.covered[part.eco+" "+c] = true
		}
	}
}

// keep returns the projects to scan: without those that another project covers
// after all and without the empty ones, which it records.
func (s *search) keep(root *project) []*project {
	var out []*project
	for _, p := range s.projects {
		// a Maven module next to its parent is found before the parent
		p.parts = slices.DeleteFunc(p.parts, func(x *projectPart) bool { return p != root && x.covered && s.covered[x.eco+" "+p.path] })
		for _, x := range p.parts {
			root.files = append(root.files, x.inputs(p.path)...)
			if x.err == nil {
				for _, u := range x.g.Unread {
					root.unread = append(root.unread, model.Unread{File: path.Join(p.path, u.File), Reason: u.Reason})
				}
			}
		}
		if p != root && len(p.parts) > 0 && !slices.ContainsFunc(p.parts, func(x *projectPart) bool { return !x.empty() }) {
			s.ov.Empty = append(s.ov.Empty, p.path)
			continue
		}
		if p == root || len(p.parts) > 0 {
			p.build(filepath.Join(s.o.Dir, filepath.FromSlash(p.path)))
			out = append(out, p)
		}
	}
	return out
}

// empty reports whether there is nothing to scan: a manifest that only
// configures tools.
func (p *projectPart) empty() bool {
	return p.err == nil && len(p.g.Nodes) == 1 && len(p.g.Incomplete) == 0 && len(p.g.Repositories) == 0
}

// build joins the ecosystems of a project. One that could not be loaded makes
// the analysis incomplete, but does not keep the others from being scanned.
func (p *project) build(dir string) {
	var parts []part
	var failed []string
	for _, x := range p.parts {
		if x.err != nil {
			failed = append(failed, fmt.Sprintf("%s: the project could not be loaded, so its dependencies are not analysed: %v", x.eco, x.err))
			continue
		}
		parts = append(parts, part{x.eco, x.g})
	}
	p.g, _ = combine(dir, parts)
	p.g.Incomplete = append(p.g.Incomplete, failed...)
	for _, x := range p.parts {
		p.ecos = append(p.ecos, x.eco)
	}
}

// onlyManifest reports whether a folder has no project file but the manifest.
func onlyManifest(files []string) bool {
	return len(files) == 1 && slices.Contains(manifests, path.Base(files[0]))
}

// leftOut returns the pattern of coverage_ignore that leaves a project out, or
// "": the one of its lockfile or, without a lockfile, the one of its manifest.
// The project in the root of the repository cannot be left out.
func leftOut(o Options, folder string, files []string) string {
	if folder == "." || o.Policy == nil {
		return ""
	}
	if !onlyManifest(files) {
		files = slices.DeleteFunc(slices.Clone(files), func(f string) bool { return slices.Contains(manifests, path.Base(f)) })
	}
	pattern := ""
	for _, f := range files {
		if pattern = o.Policy.Ignored(f); pattern == "" {
			return ""
		}
	}
	return pattern
}

// skipFolder reports whether the search for projects and lockfiles leaves a
// folder of this name out.
func skipFolder(name string) bool {
	return common.SkipDir(name) || toolCaches[name]
}
