package sbom

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

func readText(t *testing.T, s string) (*Doc, error) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "bom.json")
	if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return Read(f)
}

func componentText(d *Doc) string {
	var out []string
	for _, c := range d.Components {
		out = append(out, fmt.Sprintf("%s@%s supplier=%s licenses=%s", c.Name, c.Version, c.Supplier, strings.Join(c.Licenses, "+")))
	}
	return strings.Join(out, "|")
}

// SBOMs of other tools: a publisher stands in for a missing supplier, a
// licence can be an ID, a name or an expression, a declared composition other
// than "complete" makes the document incomplete, and a dependency of something
// that is not listed keeps the reference.
func TestReadForeignCycloneDX(t *testing.T) {
	d, err := readText(t, `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"bom-ref":"app","name":"app"}},
"components":[{"bom-ref":"app","name":"app","version":"1"},
 {"bom-ref":"a","name":"a","version":"1","purl":"pkg:npm/a@1","publisher":"Ann","licenses":[{"license":{"id":"MIT"}},{"license":{"name":"Own"}},{"expression":"MIT OR ISC"},{}]}],
"dependencies":[{"ref":"app","dependsOn":["a","unlisted"]},{"ref":"unlisted","dependsOn":["a"]}],
"compositions":[{"aggregate":"incomplete","assemblies":["app"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := componentText(d); !strings.Contains(got, "a@1 supplier=Ann licenses=MIT+Own+MIT OR ISC") {
		t.Errorf("components %s", got)
	}
	if got := strings.Join(d.Incomplete, "|"); got != "the SBOM declares its composition incomplete" {
		t.Errorf("incomplete %q", got)
	}
	if got := fmt.Sprint(d.Edges); got != "[[app pkg:npm/a@1] [unlisted pkg:npm/a@1]]" {
		t.Errorf("edges %s", got)
	}
}

// SPDX: NOASSERTION is no supplier and no licence, and the described package is
// the project, not a component.
func TestReadForeignSPDX(t *testing.T) {
	d, err := readText(t, `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[
{"SPDXID":"root","externalRefs":[{"referenceType":"cpe23Type","referenceLocator":"x"},{"referenceType":"purl","referenceLocator":"pkg:npm/app@1"}],"name":"app","versionInfo":"1"},
{"SPDXID":"a","externalRefs":[{"referenceType":"cpe23Type","referenceLocator":"x"},{"referenceType":"purl","referenceLocator":"pkg:npm/a@1"}],"name":"a","versionInfo":"1","supplier":"NOASSERTION","licenseDeclared":"NOASSERTION"},
{"SPDXID":"b","externalRefs":[{"referenceType":"cpe23Type","referenceLocator":"x"},{"referenceType":"purl","referenceLocator":"pkg:npm/b@2"}],"name":"b","versionInfo":"2","supplier":"Organization: Bee","licenseDeclared":"MIT"}],
"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relatedSpdxElement":"root","relationshipType":"DESCRIBES"},{"spdxElementId":"root","relatedSpdxElement":"a","relationshipType":"DEPENDS_ON"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := componentText(d), "a@1 supplier= licenses=|b@2 supplier=Bee licenses=MIT"; got != want {
		t.Errorf("components %s\nwant       %s", got, want)
	}
}

func TestReadDamagedSBOM(t *testing.T) {
	for _, s := range []string{`{"bomFormat":"CycloneDX","components":{}}`, `{"spdxVersion":"SPDX-2.3","packages":{}}`} {
		if d, err := readText(t, s); err == nil {
			t.Errorf("%s: read as %+v", s, d)
		}
	}
}

// The licences and the git source of a component in both formats.
func TestWriteLicencesAndGitSource(t *testing.T) {
	g := model.NewGraph(model.NewComponent(model.NPM, "", "app", "1.0.0"))
	c := model.NewComponent(model.NPM, "", "a", "1.0.0")
	c.Licenses, c.Resolved = []string{"MIT OR ISC"}, "git+https://h.example/a.git#0a1b"
	b := model.NewComponent(model.NPM, "", "b", "1.0.0")
	b.Licenses = []string{"MIT"}
	g.AddNode(c)
	g.AddNode(b)
	d := FromGraph(g, "test", time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	cdx, err := d.CycloneDX("app", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	spdx, err := d.SPDX("app")
	if err != nil {
		t.Fatal(err)
	}
	flat := func(b []byte) string { return strings.Join(strings.Fields(string(b)), "") }
	for doc, wants := range map[string][]string{
		flat(cdx):  {`"licenses":[{"expression":"MITORISC"}]`, `"licenses":[{"license":{"id":"MIT"}}]`, `"type":"vcs"`},
		flat(spdx): {`"licenseDeclared":"MIT"`, `"downloadLocation":"git+https://h.example/a.git#0a1b"`},
	} {
		for _, w := range wants {
			if !strings.Contains(doc, w) {
				t.Errorf("no %s in %s", w, doc)
			}
		}
	}
}
