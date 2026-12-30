package core

import (
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
)

// lockfile describes a file that pins the dependencies of a project: the
// package manager that writes it and, for the three ecosystems of ssca, the
// ecosystem of its packages. read says whether ssca can read the format.
type lockfile struct {
	tool, eco string
	read      bool
}

// knownLockfiles are the lockfiles that the coverage check looks for. Those
// that ssca cannot read are listed as well: a project with a Cargo.lock has
// dependencies that no scan of ssca covers.
var knownLockfiles = map[string]lockfile{
	"package-lock.json":   {"npm", model.NPM, true},
	"npm-shrinkwrap.json": {"npm", model.NPM, true},
	"yarn.lock":           {"yarn", model.NPM, true},
	"pnpm-lock.yaml":      {"pnpm", model.NPM, true},
	"bun.lock":            {"Bun", model.NPM, false},
	"bun.lockb":           {"Bun", model.NPM, false},
	"deno.lock":           {"Deno", model.NPM, false},
	"uv.lock":             {"uv", model.PyPI, true},
	"poetry.lock":         {"Poetry", model.PyPI, true},
	"Pipfile.lock":        {"Pipenv", model.PyPI, true},
	"pdm.lock":            {"PDM", model.PyPI, false},
	"pylock.toml":         {"pip (PEP 751)", model.PyPI, false},
	"pixi.lock":           {"pixi", model.PyPI, false},
	"gradle.lockfile":     {"Gradle", model.Maven, false},
	"Cargo.lock":          {"Cargo (Rust)", "", false},
	"composer.lock":       {"Composer (PHP)", "", false},
	"go.sum":              {"Go modules", "", false},
	"Gemfile.lock":        {"Bundler (Ruby)", "", false},
	"packages.lock.json":  {"NuGet (.NET)", "", false},
	"pubspec.lock":        {"pub (Dart)", "", false},
	"mix.lock":            {"Mix (Elixir)", "", false},
	"Package.resolved":    {"SwiftPM", "", false},
	"Podfile.lock":        {"CocoaPods", "", false},
}

// toolCaches are folders in which package managers keep downloaded packages
// when a CI job puts their caches into the project directory; the lockfiles
// in them belong to the packages, not to the project.
var toolCaches = map[string]bool{".tox": true, ".nox": true, ".cargo": true, ".npm": true, ".yarn": true, ".pnpm-store": true,
	".gradle": true, ".m2": true, ".cache": true, ".ssca-cache": true, "bower_components": true, "Pods": true}

// anotherFolder begins the reason about a lockfile that --recursive would read.
const anotherFolder = "another folder; scan it with: "

// Uncovered lists the lockfiles in dir and its folders that are not among the
// inputs of the graph, in the order of their paths. With eco only those of
// this ecosystem count, because the user has asked for no other. resolved says
// that --resolve has replaced the lockfiles of dir by a fresh resolution. A
// folder that cannot be read is listed too, since it may hold lockfiles. With
// recursive the inputs are those of all projects in dir and its folders.
func Uncovered(dir string, inputs []string, eco string, resolved, recursive bool) []report.Uncovered {
	var out []report.Uncovered
	root := common.WalkRoot(dir)
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			out = append(out, report.Uncovered{File: rel, Reason: "the folder cannot be read"})
			return fs.SkipDir
		}
		if d.IsDir() {
			if rel != "." && skipFolder(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		lf, ok := knownLockfiles[d.Name()]
		if !ok || !d.Type().IsRegular() || eco != "" && lf.eco != eco || slices.Contains(inputs, rel) {
			return nil
		}
		u := report.Uncovered{File: rel, Tool: lf.tool}
		sub := path.Dir(rel)
		used := inputs
		if recursive {
			used = inFolder(inputs, sub)
		}
		switch {
		case !lf.read:
			u.Reason = "ssca does not read this format"
		case lf.eco == model.NPM && !common.Exists(filepath.Dir(p), "package.json"):
			u.Reason = "there is no package.json next to it"
		case recursive && len(used) == 0:
			u.Reason = "its project was not scanned"
		case !recursive && sub != ".":
			u.Reason = anotherFolder + "ssca scan " + filepath.ToSlash(filepath.Join(dir, sub)) + " (or everything with --recursive)"
		case resolved:
			return nil
		default:
			u.Reason = "not used by this scan, which read " + strings.Join(used, ", ")
		}
		out = append(out, u)
		return nil
	})
	return out
}

// inFolder returns the files that are directly in a folder.
func inFolder(files []string, folder string) []string {
	var out []string
	for _, f := range files {
		if path.Dir(f) == folder {
			out = append(out, f)
		}
	}
	return out
}

// checkCoverage records the lockfiles, and the other files with dependencies,
// that the scan does not read. Unless the policy accepts them, they make the analysis incomplete: a verdict about a
// part of the project must not look like one about the whole.
func (s *scan) checkCoverage() {
	if s.nested() {
		return // the scan of the repository itself lists them
	}
	inputs, unread := s.g.Inputs, s.g.Unread
	if s.project != nil {
		inputs, unread = s.project.files, s.project.unread
	}
	un := Uncovered(s.Dir, inputs, s.Ecosystem, s.ForceResolve, s.project != nil)
	if len(unread) > 0 {
		for _, u := range unread {
			un = append(un, report.Uncovered{File: u.File, Reason: u.Reason})
		}
		slices.SortStableFunc(un, func(a, b report.Uncovered) int { return strings.Compare(a.File, b.File) })
	}
	kind := "lockfile"
	var open []string
	for i := range un {
		if un[i].Ignored = s.Policy.Ignored(un[i].File); un[i].Ignored == "" {
			open = append(open, un[i].File)
			if slices.ContainsFunc(unread, func(u model.Unread) bool { return u.File == un[i].File }) {
				kind = "dependency file"
			}
		}
	}
	s.r.Project.Uncovered = un
	if len(open) == 0 || s.Policy.Thresholds.UncoveredLockfiles != "fail" {
		return
	}
	what := kind + " of the project is"
	if len(open) > 1 {
		what = kind + "s of the project are"
	}
	hint := "coverage_ignore or thresholds.uncovered_lockfiles: warn of the policy accepts this"
	if slices.ContainsFunc(un, func(u report.Uncovered) bool { return u.Ignored == "" && strings.HasPrefix(u.Reason, anotherFolder) }) {
		hint = "scan every project with: ssca scan --recursive " + filepath.ToSlash(s.Dir) + "; or accept the gap in the policy with coverage_ignore or thresholds.uncovered_lockfiles: warn"
	}
	s.incomplete = append(s.incomplete, fmt.Sprintf("%d %s not covered by this scan: %s (%s)", len(open), what, listSome(open), hint))
}

// listSome joins the first five names and says how many follow.
func listSome(names []string) string {
	const show = 5
	if len(names) > show {
		names = append(names[:show:show], fmt.Sprintf("and %d more", len(names)-show))
	}
	return strings.Join(names, ", ")
}
