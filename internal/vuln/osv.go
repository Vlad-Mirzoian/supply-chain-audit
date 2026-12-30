// Package vuln is module M2: vulnerability matching through the OSV.dev
// batch API, local re-checking of version ranges, enrichment with CVSS, EPSS
// and CISA KEV, and VEX filtering.
package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"

	cvss31 "github.com/pandatix/go-cvss/31"
	cvss40 "github.com/pandatix/go-cvss/40"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/maven"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/npm"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/pypi"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// API is the OSV.dev endpoint.
var API = "https://api.osv.dev/v1"

// Event is one entry of an OSV range.
type Event struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

// OSV is the subset of the OSV schema used by the suite.
type OSV struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected         []Affected     `json:"affected"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

// Affected is the part of an advisory that concerns one package. An advisory
// can name several packages (a library and the products that bundle it).
type Affected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Type   string  `json:"type"`
		Events []Event `json:"events"`
	} `json:"ranges"`
	Versions          []string       `json:"versions"`
	DatabaseSpecific  map[string]any `json:"database_specific"`
	EcosystemSpecific map[string]any `json:"ecosystem_specific"`
}

func osvEcosystem(eco string) string {
	switch eco {
	case model.NPM:
		return "npm"
	case model.PyPI:
		return "PyPI"
	case model.Maven:
		return "Maven"
	}
	return eco
}

// Compare dispatches to the ecosystem version comparator.
func Compare(eco, a, b string) int {
	switch eco {
	case model.NPM:
		return npm.Compare(a, b)
	case model.PyPI:
		return pypi.Compare(a, b)
	case model.Maven:
		return maven.Compare(a, b)
	}
	return strings.Compare(a, b)
}

// Matcher queries OSV and enriches the results.
type Matcher struct {
	Net   *netx.Client
	EPSS  *EPSS
	KEV   *KEV
	mu    sync.Mutex
	cache map[string]*OSV
	// Rejected names the advisories returned by OSV that the local range check did
	// not confirm: "name@version (id)". Either OSV and ssca read the versions in
	// different ways, or the records have a form that ssca does not know.
	Rejected []string
	// VulnScope selects the components whose vulnerabilities are reported
	// (nil: all). Known-malicious versions (MAL- records) are reported for
	// every component; for the others the vulnerability records are not even
	// fetched, and Omitted counts the components that had any.
	VulnScope func(*model.Component) bool
	Omitted   int
}

// NewMatcher creates a matcher.
func NewMatcher(n *netx.Client) *Matcher {
	return &Matcher{Net: n, EPSS: &EPSS{Net: n}, KEV: &KEV{Net: n}, cache: map[string]*OSV{}}
}

type query struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

// Match returns vulnerability and malicious-package findings for comps.
func (m *Matcher) Match(ctx context.Context, comps []*model.Component) ([]*model.Finding, error) {
	ids, err := m.advisoryIDs(ctx, comps)
	if err != nil {
		return nil, err
	}
	m.limitToScope(comps, ids)
	// fetch full records in parallel
	all := map[string]bool{}
	for _, l := range ids {
		for _, id := range l {
			all[id] = true
		}
	}
	if err := m.fetchAll(ctx, all); err != nil {
		return nil, err
	}
	out := m.findings(comps, ids)
	return out, m.enrich(ctx, out)
}

// advisoryIDs asks OSV which records name the version of each component.
func (m *Matcher) advisoryIDs(ctx context.Context, comps []*model.Component) ([][]string, error) {
	ids := make([][]string, len(comps))
	const batch = 1000
	for start := 0; start < len(comps); start += batch {
		var qs []query
		for _, c := range comps[start:min(start+batch, len(comps))] {
			var q query
			q.Package.Name, q.Package.Ecosystem, q.Version = c.FullName(), osvEcosystem(c.Ecosystem), c.Version
			qs = append(qs, q)
		}
		// an answer in several pages: the next pages are asked for together
		for len(qs) > 0 {
			results, err := m.queryBatch(ctx, qs)
			if err != nil {
				return nil, err
			}
			var next []query
			for i, r := range results {
				idx := start + i
				if qs[i].PageToken != "" {
					idx = indexOf(comps, qs[i])
				}
				for _, v := range r.Vulns {
					ids[idx] = append(ids[idx], v.ID)
				}
				if r.NextPageToken != "" {
					q := qs[i]
					q.PageToken = r.NextPageToken
					next = append(next, q)
				}
			}
			qs = next
		}
	}
	return ids, nil
}

type queryResult struct {
	Vulns []struct {
		ID string `json:"id"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token"`
}

// UnmarshalJSON returns an error for a result that has data, but not in "vulns". OSV
// answers {} for a package without vulnerabilities, so with a field of another name
// they would be lost without a message.
func (r *queryResult) UnmarshalJSON(b []byte) error {
	type plain queryResult
	if err := json.Unmarshal(b, (*plain)(r)); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	if fields == nil {
		return errors.New("a result is null")
	}
	if _, ok := fields["vulns"]; ok {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if empty := []string{"null", `""`, "[]", "{}", "0", "false"}; name != "next_page_token" && !slices.Contains(empty, string(fields[name])) {
			return fmt.Errorf("a result has %q and no vulns", name)
		}
	}
	return nil
}

func (m *Matcher) queryBatch(ctx context.Context, qs []query) ([]queryResult, error) {
	var resp struct {
		Results []queryResult `json:"results"`
	}
	if err := m.Net.PostJSON(ctx, API+"/querybatch", map[string]any{"queries": qs}, &resp); err != nil {
		return nil, fmt.Errorf("OSV querybatch: %w", err)
	}
	// one result for each query, in the same order: without it nothing is
	// known about the component, which is not "no vulnerabilities"
	if len(resp.Results) != len(qs) {
		return nil, fmt.Errorf("OSV querybatch: %d results for %d queries", len(resp.Results), len(qs))
	}
	return resp.Results, nil
}

// limitToScope keeps only the known-malicious records of the components
// outside VulnScope.
func (m *Matcher) limitToScope(comps []*model.Component, ids [][]string) {
	for i, c := range comps {
		if m.VulnScope == nil || m.VulnScope(c) || len(ids[i]) == 0 {
			continue
		}
		var mal []string
		for _, id := range ids[i] {
			if strings.HasPrefix(id, "MAL-") {
				mal = append(mal, id)
			}
		}
		if len(mal) < len(ids[i]) {
			m.Omitted++
		}
		ids[i] = mal
	}
}

// findings makes a finding of every record that covers its component.
func (m *Matcher) findings(comps []*model.Component, ids [][]string) []*model.Finding {
	var out []*model.Finding
	for i, c := range comps {
		for _, r := range m.dedupe(ids[i]) {
			if r.Withdrawn != "" {
				continue
			}
			if !r.covers(c, c.Version) { // re-check of the answer of OSV
				m.Rejected = append(m.Rejected, fmt.Sprintf("%s@%s (%s)", c.FullName(), c.Version, r.ID))
				continue
			}
			out = append(out, m.finding(c, r))
		}
	}
	return out
}

// enrich adds the EPSS scores and the KEV mark. The error names a source that
// could not be read; the other one still counts.
func (m *Matcher) enrich(ctx context.Context, findings []*model.Finding) error {
	var cves []string
	for _, f := range findings {
		if f.Vuln != nil {
			cves = append(cves, f.Vuln.CVEs()...)
		}
	}
	scores, err := m.EPSS.Scores(ctx, cves)
	if err != nil {
		scores = nil
	}
	kev, kerr := m.KEV.Set(ctx)
	if kerr != nil {
		kev = nil
	}
	for _, f := range findings {
		if f.Vuln == nil {
			continue
		}
		for _, cve := range f.Vuln.CVEs() {
			f.Vuln.EPSS = max(f.Vuln.EPSS, scores[cve])
			f.Vuln.KEV = f.Vuln.KEV || kev[cve]
		}
	}
	var gaps []string
	if err != nil {
		gaps = append(gaps, "EPSS: "+err.Error())
	}
	if kerr != nil {
		gaps = append(gaps, "KEV: "+kerr.Error())
	}
	if len(gaps) > 0 {
		return errors.New("enrichment incomplete: " + strings.Join(gaps, "; "))
	}
	return nil
}

func indexOf(comps []*model.Component, q query) int {
	for i, c := range comps {
		if c.FullName() == q.Package.Name && c.Version == q.Version && osvEcosystem(c.Ecosystem) == q.Package.Ecosystem {
			return i
		}
	}
	return 0
}

func (m *Matcher) fetchAll(ctx context.Context, ids map[string]bool) error {
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	var firstErr error
	var emu sync.Mutex
	for id := range ids {
		m.mu.Lock()
		_, ok := m.cache[id]
		m.mu.Unlock()
		if ok {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var r OSV
			err := m.Net.GetJSON(ctx, API+"/vulns/"+id, &r)
			if err == nil && r.ID == "" {
				err = fmt.Errorf("OSV: the answer for %s is no advisory", id)
			}
			if err != nil {
				emu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				emu.Unlock()
				return
			}
			m.mu.Lock()
			m.cache[id] = &r
			m.mu.Unlock()
		}(id)
	}
	wg.Wait()
	return firstErr
}

// dedupe merges records that are aliases of each other, preferring GHSA and
// MAL identifiers, so that one flaw is counted once.
func (m *Matcher) dedupe(ids []string) []*OSV {
	m.mu.Lock()
	defer m.mu.Unlock()
	sort.Slice(ids, func(i, j int) bool {
		return prefRank(ids[i]) < prefRank(ids[j]) || prefRank(ids[i]) == prefRank(ids[j]) && ids[i] < ids[j]
	})
	seen := map[string]bool{}
	var out []*OSV
	for _, id := range ids {
		r := m.cache[id]
		if r == nil || seen[id] {
			continue
		}
		dup := false
		for _, a := range r.Aliases {
			if seen[a] {
				dup = true
			}
		}
		seen[id] = true
		for _, a := range r.Aliases {
			seen[a] = true
		}
		if !dup {
			out = append(out, r)
		}
	}
	return out
}

func prefRank(id string) int {
	switch {
	case strings.HasPrefix(id, "MAL-"):
		return 0
	case strings.HasPrefix(id, "GHSA-"):
		return 1
	case strings.HasPrefix(id, "CVE-"):
		return 3
	}
	return 2
}

// covers reports whether the advisory applies to a version of the package of
// c, by the affected ranges and the comparator of the ecosystem. The version
// need not be the one in use.
func (r *OSV) covers(c *model.Component, version string) bool {
	own := r.of(c)
	for _, a := range own {
		if slices.Contains(a.Versions, version) {
			return true
		}
		for _, rg := range a.Ranges {
			if rg.Type != "GIT" && AffectedBy(c.Ecosystem, version, rg.Events) {
				return true
			}
		}
		if len(a.Ranges) == 0 && len(a.Versions) == 0 {
			return true // whole package affected (typical for MAL- records)
		}
	}
	return len(own) == 0 && strings.HasPrefix(r.ID, "MAL-")
}

// of returns the parts of the advisory that concern the package of c.
func (r *OSV) of(c *model.Component) []Affected {
	eco, name := osvEcosystem(c.Ecosystem), c.FullName()
	if c.Ecosystem == model.PyPI {
		name = pypi.Normalise(name)
	}
	var own []Affected
	for _, a := range r.Affected {
		an := a.Package.Name
		if c.Ecosystem == model.PyPI {
			an = pypi.Normalise(an)
		}
		if a.Package.Ecosystem == eco && an == name {
			own = append(own, a)
		}
	}
	return own
}

// fixedVersions lists the versions of the package of c that the advisory
// names as fixed. The entries of other packages and the commits of GIT ranges
// are left out: they are no versions to which c could be updated.
func (r *OSV) fixedVersions(c *model.Component) []string {
	var out []string
	for _, a := range r.of(c) {
		for _, rg := range a.Ranges {
			for _, e := range rg.Events {
				if rg.Type != "GIT" && e.Fixed != "" && !slices.Contains(out, e.Fixed) {
					out = append(out, e.Fixed)
				}
			}
		}
	}
	return out
}

// AffectedBy evaluates an OSV event list for one version.
func AffectedBy(eco, v string, events []Event) bool {
	// events are sorted by version; walk them and track the state
	type ev struct {
		kind, ver string
	}
	var evs []ev
	for _, e := range events {
		switch {
		case e.Introduced != "":
			evs = append(evs, ev{"i", e.Introduced})
		case e.Fixed != "":
			evs = append(evs, ev{"f", e.Fixed})
		case e.LastAffected != "":
			evs = append(evs, ev{"l", e.LastAffected})
		}
	}
	sort.SliceStable(evs, func(i, j int) bool {
		if evs[i].ver == "0" {
			return evs[j].ver != "0"
		}
		if evs[j].ver == "0" {
			return false
		}
		return Compare(eco, evs[i].ver, evs[j].ver) < 0
	})
	affected := false
	for _, e := range evs {
		var c int
		if e.ver == "0" {
			c = 1
		} else {
			c = Compare(eco, v, e.ver)
		}
		switch e.kind {
		case "i":
			if c >= 0 {
				affected = true
			}
		case "f":
			if c >= 0 {
				affected = false
			}
		case "l":
			if c > 0 {
				affected = false
			}
		}
	}
	return affected
}

func (m *Matcher) finding(c *model.Component, r *OSV) *model.Finding {
	v := &model.Vulnerability{ID: r.ID, Aliases: r.Aliases, Summary: r.Summary, Reachable: "unknown", LocallyConfirmed: true,
		Fixed: r.fixedVersions(c)}
	v.CVSS, v.CVSSVector = baseScore(r)
	f := &model.Finding{
		ID: r.ID, Kind: model.KindVulnerability, Component: c.PURL, Vuln: v,
		Title: r.Summary, Module: "M2",
	}
	if strings.HasPrefix(r.ID, "MAL-") {
		f.Kind = model.KindMalicious
		f.Severity = model.SevCritical
		v.CVSS = 10
		if f.Title == "" {
			f.Title = "Known malicious package version"
		}
		return f
	}
	f.Severity = sevOf(v.CVSS, r)
	if f.Title == "" {
		f.Title = r.ID
	}
	return f
}

func baseScore(r *OSV) (float64, string) {
	var v3, v4 string
	for _, s := range r.Severity {
		switch s.Type {
		case "CVSS_V4":
			v4 = s.Score
		case "CVSS_V3":
			v3 = s.Score
		}
	}
	if v4 != "" {
		if c, err := cvss40.ParseVector(v4); err == nil {
			return c.Score(), v4
		}
	}
	if v3 != "" {
		vec := strings.Replace(v3, "CVSS:3.0/", "CVSS:3.1/", 1)
		if c, err := cvss31.ParseVector(vec); err == nil {
			return c.BaseScore(), v3
		}
	}
	// fall back to the GHSA qualitative rating
	if s, ok := r.DatabaseSpecific["severity"].(string); ok {
		switch strings.ToUpper(s) {
		case "CRITICAL":
			return 9.5, ""
		case "HIGH":
			return 7.5, ""
		case "MODERATE", "MEDIUM":
			return 5.5, ""
		case "LOW":
			return 2.5, ""
		}
	}
	return model.UnratedCVSS, "" // neutral value
}

func sevOf(score float64, r *OSV) string {
	switch {
	case score >= 9:
		return model.SevCritical
	case score >= 7:
		return model.SevHigh
	case score >= 4:
		return model.SevMedium
	case score > 0:
		return model.SevLow
	}
	return model.SevInfo
}
