package vuln

import (
	"slices"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// FixedVersions names for every component with reported advisories the version
// that fixes them. The candidates are the later versions that the advisories name
// as fixed; the one that the fewest advisories still cover is taken, and of
// several the lowest. The advisories are compared with each other because the
// fix of one can be covered by another (fixed in 1.9 and 2.4, the other one
// only in 2.3). Suppressed findings do not count. The records come from
// Match; nothing is fetched. The result is in the order of comps.
func (m *Matcher) FixedVersions(comps []*model.Component, findings []*model.Finding) []model.FixedVersion {
	reported := map[string][]*model.Finding{}
	for _, f := range findings {
		if f.Vuln != nil && !f.Suppressed {
			reported[f.Component] = append(reported[f.Component], f)
		}
	}
	var out []model.FixedVersion
	for _, c := range comps {
		if fs := reported[c.PURL]; len(fs) > 0 {
			out = append(out, m.fixedVersion(c, fs))
		}
	}
	return out
}

func (m *Matcher) fixedVersion(c *model.Component, fs []*model.Finding) model.FixedVersion {
	var candidates []string
	for _, f := range fs {
		for _, v := range f.Vuln.Fixed {
			if Compare(c.Ecosystem, v, c.Version) > 0 && !slices.Contains(candidates, v) {
				candidates = append(candidates, v)
			}
		}
	}
	slices.SortStableFunc(candidates, func(a, b string) int { return Compare(c.Ecosystem, a, b) })
	// at is the result for version v; the version in use fixes nothing
	at := func(v string) model.FixedVersion {
		u := model.FixedVersion{PURL: c.PURL, Direct: c.Direct, Version: v}
		for _, f := range fs {
			if r := m.cache[f.ID]; v == "" || r == nil || r.covers(c, v) {
				u.Remaining = append(u.Remaining, f.ID)
			} else {
				u.Fixes = append(u.Fixes, f.ID)
			}
		}
		return u
	}
	best := at("")
	for _, v := range candidates {
		if u := at(v); len(u.Remaining) < len(best.Remaining) {
			best = u
		}
	}
	return best
}
