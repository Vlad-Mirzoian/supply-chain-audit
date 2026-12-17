package sbom

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func doc(comps ...Comp) *Doc { return &Doc{Components: comps} }

func TestKeyNormalisation(t *testing.T) {
	cases := map[string]string{
		"pkg:pypi/Django_REST.framework@3.0":     "pypi/django-rest-framework",
		"pkg:npm/%40babel/core@7.0.0?foo=bar":    "npm/@babel/core",
		"pkg:maven/org.apache/log4j-core@2.14.1": "maven/org.apache/log4j-core",
	}
	for in, want := range cases {
		if got := Key(in); got != want {
			t.Errorf("Key(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestDiffClasses(t *testing.T) {
	a := doc(
		Comp{PURL: "pkg:npm/axios@1.14.0", Version: "1.14.0", Supplier: "github.com/axios/axios"},
		Comp{PURL: "pkg:npm/lodash@4.17.21", Version: "4.17.21", Hashes: map[string][]string{"SHA-512": {"aa"}}},
		Comp{PURL: "pkg:npm/left-pad@1.0.0", Version: "1.0.0"},
	)
	b := doc(
		Comp{PURL: "pkg:npm/axios@1.14.1", Version: "1.14.1"},
		Comp{PURL: "pkg:npm/lodash@4.17.21", Version: "4.17.21", Hashes: map[string][]string{"SHA-512": {"bb"}}},
		Comp{PURL: "pkg:npm/plain-crypto-js@4.2.1", Version: "4.2.1"},
	)
	b.Edges = [][2]string{{"pkg:npm/axios@1.14.1", "pkg:npm/plain-crypto-js@4.2.1"}}
	young := func(k string) bool { return k == "npm/plain-crypto-js" }
	r := Diff(a, b, ReleaseVsRelease, nil, young)
	got := map[string]string{}
	for _, c := range r.Changes {
		got[c.Class] = c.Severity
	}
	want := map[string]string{"ADDED": "high", "REMOVED": "info", "HASH_MISMATCH": "critical", "VERSION_CHANGED": "low", "EDGE_ADDED": "medium"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got severity %q, want %q (all %v)", k, got[k], v, got)
		}
	}
	if r.Jaccard != 0.5 { // axios, lodash shared; left-pad, plain-crypto-js not
		t.Errorf("Jaccard = %v", r.Jaccard)
	}
	m1 := Diff(a, b, DeclaredVsObserved, nil, nil)
	if m1.Changes[0].Class != "MISSING" && m1.Changes[0].Class != "PHANTOM" && m1.Changes[0].Class != "VERSION_CHANGED" {
		t.Errorf("mode 1 classes not renamed: %v", m1.Changes)
	}
}

// The CycloneDX and SPDX documents of one scan describe the same inventory:
// the application itself is the subject of both (metadata.component and the
// DESCRIBES relationship), not a component that one of them adds.
func TestDiffCycloneDXvsSPDX(t *testing.T) {
	d := &Doc{Root: "pkg:npm/app@1.0.0", Tool: "ssca", Timestamp: "2026-10-28T00:00:00Z",
		Components: []Comp{{PURL: "pkg:npm/lodash@4.17.21", Name: "lodash", Version: "4.17.21"}},
		Edges:      [][2]string{{"pkg:npm/app@1.0.0", "pkg:npm/lodash@4.17.21"}}}
	cdx, err := d.CycloneDX("app", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	spdx, err := d.SPDX("app")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.cdx.json"), cdx, 0o644)
	os.WriteFile(filepath.Join(dir, "a.spdx.json"), spdx, 0o644)
	a, err := Read(filepath.Join(dir, "a.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Read(filepath.Join(dir, "a.spdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	if b.Root != d.Root || len(b.Components) != 1 {
		t.Fatalf("SPDX root %q, %d components", b.Root, len(b.Components))
	}
	if r := Diff(a, b, VendorVsGenerated, nil, nil); len(r.Changes) != 0 || r.Jaccard != 1 {
		t.Errorf("same inventory differs: %v (J=%v)", r.Changes, r.Jaccard)
	}
}

// With two versions of one package, a version that only disappears is a
// removal, and one that only appears is an addition, not a version change.
func TestDiffMultiVersion(t *testing.T) {
	a := doc(Comp{PURL: "pkg:npm/debug@2.6.9", Version: "2.6.9"}, Comp{PURL: "pkg:npm/debug@4.4.3", Version: "4.4.3"})
	b := doc(Comp{PURL: "pkg:npm/debug@2.6.9", Version: "2.6.9"})
	if r := Diff(a, b, DeclaredVsObserved, nil, nil); len(r.Changes) != 1 || r.Changes[0].Class != "MISSING" || r.Changes[0].From != "4.4.3" {
		t.Errorf("removed version: %v", r.Changes)
	}
	if r := Diff(b, a, ReleaseVsRelease, nil, nil); len(r.Changes) != 1 || r.Changes[0].Class != "ADDED" || r.Changes[0].To != "4.4.3" {
		t.Errorf("added version: %v", r.Changes)
	}
}

func hashDoc(values ...string) *Doc {
	return &Doc{Components: []Comp{{PURL: "pkg:pypi/a@1", Version: "1", Hashes: map[string][]string{"SHA-256": values}}}}
}

func TestHashMismatchComparesSets(t *testing.T) {
	mismatch := func(x, y *Doc) bool {
		for _, c := range Diff(x, y, ReleaseVsRelease, func(_, a, b string) int { return strings.Compare(a, b) }, nil).Changes {
			if c.Class == "HASH_MISMATCH" {
				return true
			}
		}
		return false
	}
	if mismatch(hashDoc("aa", "bb"), hashDoc("bb", "cc")) {
		t.Error("a shared file reported as a mismatch")
	}
	if !mismatch(hashDoc("aa", "bb"), hashDoc("cc")) {
		t.Error("disjoint hashes not reported")
	}
}

// Every change of a package that both SBOMs contain, and the edges, in both
// directions. An edge is compared only between packages of both SBOMs,
// except an added one between two releases.
func TestDiffAllChanges(t *testing.T) {
	comp := func(name, version string) Comp {
		return Comp{PURL: "pkg:npm/" + name + "@" + version, Version: version}
	}
	same := func(c Comp, supplier, provenance, hash string, licenses ...string) Comp {
		c.Supplier, c.Provenance, c.Licenses = supplier, provenance, licenses
		c.Hashes = map[string][]string{"SHA-512": {hash}}
		return c
	}
	a := doc(same(comp("a", "1.0.0"), "Ann", "github.com/x/a", "aa", "MIT"), comp("b", "1.0.0"), comp("c", "2.0.0"), comp("d", "1.0.0"),
		comp("gone", "1.0.0"), comp("multi", "1.0.0"), comp("multi", "2.0.0"), comp("multi", "3.0.0"))
	b := doc(same(comp("a", "1.0.0"), "Bob", "github.com/y/a", "bb", "MIT", "ISC"), comp("b", "1.1.0"), comp("c", "1.0.0"), comp("d", "1.0.0"),
		comp("new", "1.0.0"), comp("multi", "1.0.0"), comp("multi", "4.0.0"))
	a.Edges = [][2]string{{"pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"}, {"pkg:npm/a@1.0.0", "pkg:npm/gone@1.0.0"}, {"pkg:npm/b@1.0.0", "pkg:npm/d@1.0.0"}}
	b.Edges = [][2]string{{"pkg:npm/a@1.0.0", "pkg:npm/c@1.0.0"}, {"pkg:npm/b@1.1.0", "pkg:npm/d@1.0.0"}, {"pkg:npm/b@1.1.0", "pkg:npm/new@1.0.0"}}
	cmp := func(_, x, y string) int { return strings.Compare(x, y) }
	both := []string{
		"HASH_MISMATCH npm/a 1.0.0>1.0.0 SHA-512", "LICENSE_CHANGED npm/a MIT>MIT,ISC ", "PROVENANCE_CHANGED npm/a github.com/x/a>github.com/y/a ",
		"SUPPLIER_CHANGED npm/a Ann>Bob ", "VERSION_CHANGED npm/b 1.0.0>1.1.0 upgrade minor", "VERSION_CHANGED npm/c 2.0.0>1.0.0 downgrade",
		"VERSION_CHANGED npm/multi 2.0.0,3.0.0>4.0.0 ", "EDGE_ADDED npm/c npm/a>npm/c ", "EDGE_REMOVED npm/b npm/a>npm/b "}
	for mode, more := range map[Mode][]string{
		DeclaredVsObserved: {"PHANTOM npm/new >1.0.0 ", "MISSING npm/gone 1.0.0> "},
		ReleaseVsRelease:   {"ADDED npm/new >1.0.0 young", "REMOVED npm/gone 1.0.0> ", "EDGE_ADDED npm/new npm/b>npm/new "},
		VendorVsGenerated:  {"ADDED npm/new >1.0.0 ", "REMOVED npm/gone 1.0.0> "},
	} {
		r := Diff(a, b, mode, cmp, func(string) bool { return true })
		var got []string
		for _, c := range r.Changes {
			got = append(got, c.Class+" "+c.Key+" "+c.From+">"+c.To+" "+c.Detail)
			if c.Severity == "" {
				t.Errorf("%s: no severity: %+v", mode, c)
			}
		}
		want := append(slices.Clone(both), more...)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s:\ngot  %q\nwant %q", mode, got, want)
		}
		if r.Both != 5 || r.OnlyA != 1 || r.OnlyB != 1 || r.Jaccard != 5.0/7 {
			t.Errorf("%s: both %d, only a %d, only b %d, Jaccard %v", mode, r.Both, r.OnlyA, r.OnlyB, r.Jaccard)
		}
	}
	// several versions of one package: only an addition or only a removal
	if r := Diff(doc(comp("m", "1.0.0")), doc(comp("m", "1.0.0"), comp("m", "2.0.0")), DeclaredVsObserved, cmp, nil); len(r.Changes) != 1 || r.Changes[0].Class != "PHANTOM" {
		t.Errorf("observed second version: %v", r.Changes)
	}
}

// The same two SBOMs give the same list of changes in every run, also when
// several hash algorithms differ.
func TestDiffOrder(t *testing.T) {
	a, b := doc(), doc()
	for _, n := range []string{"e", "d", "c", "b", "a"} {
		for d, v := range map[*Doc]string{a: "1", b: "2"} {
			d.Components = append(d.Components, Comp{PURL: "pkg:npm/" + n + "@1.0.0", Version: "1.0.0",
				Hashes: map[string][]string{"SHA-512": {v}, "SHA-256": {v}, "SHA-1": {v}}})
		}
		a.Edges = append(a.Edges, [2]string{"pkg:npm/" + n + "@1.0.0", "pkg:npm/a@1.0.0"})
		b.Edges = append(b.Edges, [2]string{"pkg:npm/a@1.0.0", "pkg:npm/" + n + "@1.0.0"})
	}
	var got []string
	for _, c := range Diff(a, b, ReleaseVsRelease, nil, nil).Changes {
		got = append(got, c.Class+" "+c.From+" "+c.To+" "+c.Key+" "+c.Detail)
	}
	var want []string
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		want = append(want, "HASH_MISMATCH 1.0.0 1.0.0 npm/"+n+" SHA-1")
	}
	for _, n := range []string{"b", "c", "d", "e"} {
		want = append(want, "EDGE_ADDED npm/a npm/"+n+" npm/"+n+" ")
	}
	for _, n := range []string{"b", "c", "d", "e"} {
		want = append(want, "EDGE_REMOVED npm/"+n+" npm/a npm/a ")
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
