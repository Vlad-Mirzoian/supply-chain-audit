// poetry.lock

package pypi

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

type poetryLock struct {
	Package  []poetryPackage `toml:"package"`
	Metadata struct {
		Files map[string][]poetryFile `toml:"files"`
	} `toml:"metadata"`
}

type poetryPackage struct {
	Name         string         `toml:"name"`
	Version      string         `toml:"version"`
	Category     string         `toml:"category"`
	Optional     bool           `toml:"optional"`
	Dependencies map[string]any `toml:"dependencies"`
	Source       struct {
		Type      string `toml:"type"`
		URL       string `toml:"url"`
		Reference string `toml:"resolved_reference"`
	} `toml:"source"`
	Files []poetryFile `toml:"files"`
}

type poetryFile struct {
	File string `toml:"file"`
	Hash string `toml:"hash"`
}

// poetrySource describes a non-index source; "legacy" is a private package
// index and counts as an index.
func poetrySource(typ, u, ref string) string {
	switch typ {
	case "", "legacy":
		return ""
	}
	s := strings.TrimSpace(typ + " " + u)
	if ref != "" {
		s += "@" + ref
	}
	return s
}

// poetryConstraint returns the PEP 440 form of a dependency entry of
// poetry.lock: "^1.2", {version = "^1.2", markers = ...} or a list of them.
func poetryConstraint(v any) string {
	switch x := v.(type) {
	case string:
		return poetrySpec(x)
	case map[string]any:
		if s, ok := x["version"].(string); ok {
			return poetrySpec(s)
		}
	}
	return ""
}

func loadPoetry(p *project, root *model.Component, opt common.Options) (*model.Graph, error) {
	var lf poetryLock
	odd, err := common.DecodeTOML(filepath.Join(p.dir, "poetry.lock"), &lf)
	if err != nil {
		return nil, fmt.Errorf("poetry.lock: %w", err)
	}
	g := model.NewGraph(root)
	g.Inputs = []string{"poetry.lock"}
	if len(odd) > 0 {
		g.Notes = append(g.Notes, common.KeyNote("poetry.lock", odd))
	}
	ix, external := lockIndex{}, map[string]string{}
	ids := make([]string, len(lf.Package))
	for i, pkg := range lf.Package {
		ids[i] = pkg.addTo(g, ix, external, lf.Metadata.Files[pkg.Name])
	}
	for i, pkg := range lf.Package {
		for n, v := range pkg.Dependencies {
			for _, to := range allowedEntries(g, ix.find(n, "", ""), poetryConstraint(v)) {
				g.AddEdge(model.Edge{From: ids[i], To: to})
			}
		}
	}
	direct, devDirect, extras := p.py.direct()
	reportUnlocked(g, "poetry.lock", "pyproject.toml", p.declaredNames(direct, devDirect, extras, opt.IncludeDev),
		func(n string) bool { return len(ix[n]) > 0 })
	linkDirect(g, ix, direct, devDirect, extras, opt.IncludeDev, nil)
	spliceExternal(g, external, "poetry.lock")
	return g, nil
}

// addTo adds the package to the graph and returns its identifier. files are the
// hashes in the metadata section, where older lockfiles have them.
func (p poetryPackage) addTo(g *model.Graph, ix lockIndex, external map[string]string, files []poetryFile) string {
	index := ""
	if p.Source.Type == "legacy" {
		index = p.Source.URL
	}
	if len(p.Files) > 0 {
		files = p.Files
	}
	var hashes []lockFile
	for _, f := range files {
		hashes = append(hashes, lockFile{hash: f.Hash})
	}
	c := lockNode(g, ix, external, "poetry.lock", p.Name, p.Version, poetrySource(p.Source.Type, p.Source.URL, p.Source.Reference), index, hashes)
	if p.Category == "dev" {
		c.Scope = model.ScopeDev
	}
	return c.PURL
}

// allowedEntries returns those of several locked versions of a package that the
// constraint allows, or all of them if it cannot be evaluated.
func allowedEntries(g *model.Graph, ids []string, spec string) []string {
	var match []string
	for _, id := range ids {
		if spec != "" && Satisfies(g.Nodes[id].Version, spec) {
			match = append(match, id)
		}
	}
	if len(match) == 0 {
		return ids
	}
	return match
}
