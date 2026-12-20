package core

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/maven"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// Lockfiles are the files that pin the versions and hashes of an ecosystem.
// Maven has no lockfile: see Floating.
var Lockfiles = map[string][]string{
	model.NPM:  {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"},
	model.PyPI: {"uv.lock", "poetry.lock", "Pipfile.lock"},
}

// Unlocked counts, per ecosystem, the package versions that come from
// manifests without a lockfile (or were resolved with --resolve), given the
// input files and the components of a graph: their hashes are not pinned by
// the project, and the versions that the manifests do not pin exactly are
// resolved at the time of the run, so they can differ from those that an
// installation gets. A requirements file that pins every package with
// --hash counts as locked.
func Unlocked(inputs []string, comps []*model.Component) map[string]int {
	locked := map[string]bool{}
	for _, in := range inputs {
		for eco, names := range Lockfiles {
			if slices.Contains(names, filepath.Base(in)) {
				locked[eco] = true
			}
		}
	}
	out := map[string]int{}
	for _, c := range comps {
		if _, ok := Lockfiles[c.Ecosystem]; ok && len(c.Integrity) == 0 && !locked[c.Ecosystem] {
			out[c.Ecosystem]++
		}
	}
	return out
}

// Floating lists the Maven components whose version the POMs do not fix: a
// version range, LATEST, RELEASE or a SNAPSHOT. Maven chooses these versions
// at each build, so another build can get other code than the one analysed.
// An exact version in a POM always gives the same artifact (Maven Central
// does not replace a release), and the modules of the project itself are not
// components, so neither is listed.
func Floating(comps []*model.Component) []*model.Component {
	var out []*model.Component
	for _, c := range comps {
		if c.Ecosystem == model.Maven && maven.Floating(c.Declared) {
			out = append(out, c)
		}
	}
	return out
}

// FloatingText names the components of Floating with their declared versions,
// at most five of them: "2 Maven dependency versions are not fixed in the
// POMs (org.x:a [1.0,2.0), org.x:b LATEST)".
func FloatingText(comps []*model.Component) string {
	const show = 5
	var names []string
	for i, c := range comps {
		if i == show {
			names = append(names, fmt.Sprintf("and %d more", len(comps)-show))
			break
		}
		names = append(names, c.FullName()+" "+strings.TrimSpace(c.Declared))
	}
	what := "versions are"
	if len(comps) == 1 {
		what = "version is"
	}
	return fmt.Sprintf("%d Maven dependency %s not fixed in the POMs (%s)", len(comps), what, strings.Join(names, ", "))
}
