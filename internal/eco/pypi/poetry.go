// poetry.lock

package pypi

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

type poetryLock struct {
	Package []struct {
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
		Files []struct {
			File string `toml:"file"`
			Hash string `toml:"hash"`
		} `toml:"files"`
	} `toml:"package"`
	Metadata struct {
		Files map[string][]struct {
			File string `toml:"file"`
			Hash string `toml:"hash"`
		} `toml:"files"`
	} `toml:"metadata"`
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

func loadPoetry(dir string, root *model.Component, opt common.Options) (*model.Graph, error) {
	var lf poetryLock
	if _, err := toml.DecodeFile(filepath.Join(dir, "poetry.lock"), &lf); err != nil {
		return nil, fmt.Errorf("poetry.lock: %w", err)
	}
	g := model.NewGraph(root)
	g.Inputs = []string{"poetry.lock"}
	ix, external := lockIndex{}, map[string]string{}
	ids := make([]string, len(lf.Package))
	for i, p := range lf.Package {
		index := ""
		if p.Source.Type == "legacy" {
			index = p.Source.URL
		}
		c := lockNode(g, ix, external, "poetry.lock", p.Name, p.Version, poetrySource(p.Source.Type, p.Source.URL, p.Source.Reference), index)
		files := p.Files
		if len(files) == 0 {
			files = lf.Metadata.Files[p.Name]
		}
		for _, f := range files {
			c.Integrity = append(c.Integrity, f.Hash)
		}
		if p.Category == "dev" {
			c.Scope = model.ScopeDev
		}
		ids[i] = c.PURL
	}
	for i, p := range lf.Package {
		for n, v := range p.Dependencies {
			// with several versions of n, link those the constraint allows
			// (all of them if it cannot be evaluated)
			all := ix.find(n, "", "")
			var match []string
			if spec := poetryConstraint(v); spec != "" {
				for _, id := range all {
					if Satisfies(g.Nodes[id].Version, spec) {
						match = append(match, id)
					}
				}
			}
			if len(match) == 0 {
				match = all
			}
			for _, to := range match {
				g.AddEdge(model.Edge{From: ids[i], To: to})
			}
		}
	}
	direct, devDirect, extras := pyprojectDirect(dir)
	reportUnlocked(g, "poetry.lock", "pyproject.toml", declaredNames(dir, direct, devDirect, extras, opt.IncludeDev),
		func(n string) bool { return len(ix[n]) > 0 })
	linkDirect(g, ix, direct, devDirect, extras, opt.IncludeDev)
	spliceExternal(g, external, "poetry.lock")
	return g, nil
}
