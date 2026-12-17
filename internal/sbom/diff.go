package sbom

import (
	"maps"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// Mode selects the use case of the SBOM comparison.
type Mode string

const (
	DeclaredVsObserved Mode = "declared-vs-observed"
	ReleaseVsRelease   Mode = "release-vs-release"
	VendorVsGenerated  Mode = "vendor-vs-generated"
)

// Change is one element of Δ.
type Change struct {
	Class    string `json:"class"`
	Key      string `json:"key"`
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
	Severity string `json:"severity"`
	Detail   string `json:"detail,omitempty"`
}

// DiffResult is the result of Diff.
type DiffResult struct {
	Mode    Mode     `json:"mode"`
	Changes []Change `json:"changes"`
	Jaccard float64  `json:"jaccard"`
	OnlyA   int      `json:"only_a"`
	OnlyB   int      `json:"only_b"`
	Both    int      `json:"both"`
}

var pypiSep = regexp.MustCompile(`[-_.]+`)

// Key normalises a purl to "type/namespace/name" without version or
// qualifiers (PEP 503 normalisation for PyPI, lower case for npm).
func Key(purl string) string {
	p := strings.TrimPrefix(purl, "pkg:")
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if i := strings.LastIndex(p, "@"); i > strings.LastIndex(p, "/") {
		p = p[:i]
	}
	p, _ = url.PathUnescape(p)
	typ, rest, _ := strings.Cut(p, "/")
	typ = strings.ToLower(typ)
	switch typ {
	case "pypi":
		rest = pypiSep.ReplaceAllString(strings.ToLower(rest), "-")
	case "npm":
		rest = strings.ToLower(rest)
	}
	return typ + "/" + rest
}

func versionOf(purl string) string {
	p := purl
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if i := strings.LastIndex(p, "@"); i > strings.LastIndex(p, "/") {
		v, _ := url.PathUnescape(p[i+1:])
		return v
	}
	return ""
}

// Diff compares two SBOMs. cmp orders versions (may be nil); young reports
// whether a newly added package is younger than the cooldown period.
func Diff(a, b *Doc, mode Mode, cmp func(eco, x, y string) int, young func(key string) bool) DiffResult {
	ma, mb := index(a), index(b)
	keys := map[string]bool{}
	for k := range ma {
		keys[k] = true
	}
	for k := range mb {
		keys[k] = true
	}
	sorted := sortedKeys(keys)
	res := DiffResult{Mode: mode}
	add := func(c Change) {
		c.Severity = severity(c, mode)
		res.Changes = append(res.Changes, c)
	}
	for _, k := range sorted {
		xa, xb := ma[k], mb[k]
		switch {
		case len(xa) == 0:
			res.OnlyB++
			cls := "ADDED"
			if mode == DeclaredVsObserved {
				cls = "PHANTOM"
			}
			c := Change{Class: cls, Key: k, To: versionsOf(xb)}
			if mode == ReleaseVsRelease && young != nil && young(k) {
				c.Detail = "young"
			}
			add(c)
		case len(xb) == 0:
			res.OnlyA++
			add(Change{Class: mode.removed(), Key: k, From: versionsOf(xa)})
		default:
			res.Both++
			for _, c := range diffShared(k, xa, xb, mode, cmp) {
				add(c)
			}
		}
	}
	for _, c := range diffEdges(a, b, ma, mb, mode) {
		add(c)
	}
	union := res.Both + res.OnlyA + res.OnlyB
	if union > 0 {
		res.Jaccard = float64(res.Both) / float64(union)
	}
	return res
}

// diffShared compares the versions of a package that both SBOMs contain.
func diffShared(key string, xa, xb []Comp, mode Mode, cmp func(eco, x, y string) int) []Change {
	byVer := map[string]Comp{}
	for _, x := range xa {
		byVer[x.Version] = x
	}
	var out []Change
	matched := map[string]bool{}
	for _, y := range xb {
		if x, ok := byVer[y.Version]; ok {
			matched[y.Version] = true
			out = append(out, diffAttributes(key, x, y)...)
		}
	}
	unmatched := func(cs []Comp) []string {
		var vs []string
		for _, c := range cs {
			if !matched[c.Version] {
				vs = append(vs, c.Version)
			}
		}
		return vs
	}
	va, vb := unmatched(xa), unmatched(xb)
	if len(va) == 0 && len(vb) == 0 {
		return out
	}
	c := Change{Key: key, From: strings.Join(va, ","), To: strings.Join(vb, ",")}
	switch {
	// several versions of one package: a version that only disappears or
	// only appears is a removal or an addition
	case len(matched) > 0 && len(vb) == 0:
		c.Class = mode.removed()
	case len(matched) > 0 && len(va) == 0:
		c.Class = mode.added()
	default:
		c.Class = "VERSION_CHANGED"
		if len(va) == 1 && len(vb) == 1 && cmp != nil {
			c.Detail = direction(key, va[0], vb[0], cmp)
		}
	}
	return append(out, c)
}

func (m Mode) added() string {
	if m == DeclaredVsObserved {
		return "PHANTOM"
	}
	return "ADDED"
}

func (m Mode) removed() string {
	if m == DeclaredVsObserved {
		return "MISSING"
	}
	return "REMOVED"
}

// direction says whether a version change is an upgrade or a downgrade.
func direction(key, from, to string, cmp func(eco, x, y string) int) string {
	eco, _, _ := strings.Cut(key, "/")
	if cmp(eco, from, to) > 0 {
		return "downgrade"
	}
	return "upgrade " + size(from, to)
}

// diffAttributes compares two records of the same version.
func diffAttributes(key string, x, y Comp) []Change {
	var out []Change
	for _, alg := range sortedKeys(x.Hashes) {
		// sets of files: one common value is the same release
		if h, ok := y.Hashes[alg]; ok && !slices.ContainsFunc(x.Hashes[alg], func(v string) bool { return slices.Contains(h, v) }) {
			out = append(out, Change{Class: "HASH_MISMATCH", Key: key, From: x.Version, To: y.Version, Detail: alg})
			break
		}
	}
	// a value that one SBOM does not record is not a change
	changed := func(class, from, to string, recorded bool) {
		if recorded && from != to {
			out = append(out, Change{Class: class, Key: key, From: from, To: to})
		}
	}
	changed("SUPPLIER_CHANGED", x.Supplier, y.Supplier, x.Supplier != "" && y.Supplier != "" && !strings.EqualFold(x.Supplier, y.Supplier))
	changed("LICENSE_CHANGED", strings.Join(x.Licenses, ","), strings.Join(y.Licenses, ","), len(x.Licenses) > 0 && len(y.Licenses) > 0)
	changed("PROVENANCE_CHANGED", x.Provenance, y.Provenance, x.Provenance != "" && y.Provenance != "")
	return out
}

// diffEdges compares the edges on version-less keys. ma and mb are the
// components of a and b by key: an edge of a package that only one SBOM
// contains is reported only as an addition between two releases.
func diffEdges(a, b *Doc, ma, mb map[string][]Comp, mode Mode) []Change {
	var out []Change
	// only lists the edges of x that y does not have
	only := func(class string, x, y map[string]bool, known map[string][]Comp, all bool) {
		for _, e := range sortedKeys(x) {
			from, to, _ := strings.Cut(e, " -> ")
			if !y[e] && (all || len(known[from]) > 0 && len(known[to]) > 0) {
				out = append(out, Change{Class: class, Key: to, From: from, To: to})
			}
		}
	}
	ea, eb := edgeSet(a), edgeSet(b)
	only("EDGE_ADDED", eb, ea, ma, mode == ReleaseVsRelease)
	only("EDGE_REMOVED", ea, eb, mb, false)
	return out
}

// sortedKeys gives the changes the same order in every run.
func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

func index(d *Doc) map[string][]Comp {
	m := map[string][]Comp{}
	for _, c := range d.Components {
		k := Key(c.PURL)
		if c.Version == "" {
			c.Version = versionOf(c.PURL)
		}
		m[k] = append(m[k], c)
	}
	return m
}

func edgeSet(d *Doc) map[string]bool {
	m := map[string]bool{}
	for _, e := range d.Edges {
		m[Key(e[0])+" -> "+Key(e[1])] = true
	}
	return m
}

func versionsOf(cs []Comp) string {
	var v []string
	for _, c := range cs {
		v = append(v, c.Version)
	}
	sort.Strings(v)
	return strings.Join(v, ",")
}

func size(a, b string) string {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	switch {
	case len(pa) > 0 && len(pb) > 0 && pa[0] != pb[0]:
		return "major"
	case len(pa) > 1 && len(pb) > 1 && pa[1] != pb[1]:
		return "minor"
	}
	return "patch"
}

// severity assigns the default severity of a change.
func severity(c Change, mode Mode) string {
	switch c.Class {
	case "PHANTOM", "PROVENANCE_CHANGED":
		return model.SevHigh
	case "HASH_MISMATCH":
		return model.SevCritical
	case "MISSING", "LICENSE_CHANGED":
		return model.SevLow
	case "REMOVED", "EDGE_REMOVED":
		return model.SevInfo
	case "ADDED":
		if c.Detail == "young" {
			return model.SevHigh
		}
		return model.SevMedium
	case "VERSION_CHANGED":
		if c.Detail == "downgrade" {
			return model.SevMedium
		}
		return model.SevLow
	case "SUPPLIER_CHANGED", "EDGE_ADDED":
		return model.SevMedium
	}
	return model.SevInfo
}
