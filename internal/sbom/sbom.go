// Package sbom is module M1: CycloneDX and SPDX generation, SBOM reading and
// validation against the CISA minimum elements, and SBOM diff.
package sbom

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// Doc is the internal, format-neutral SBOM representation.
type Doc struct {
	Format     string
	Tool       string
	Author     string
	Timestamp  string
	Context    string // "pre-build" (lockfile) or "post-build"
	Components []Comp
	// NoPURL holds the packages of a document that was read which have no
	// purl: they count in the assessment, but cannot be compared.
	NoPURL []Comp
	Edges  [][2]string // parent key -> child key (purl without version)
	Root   string
	// RootName and RootVersion name the root component as its ecosystem
	// does (npm "@scope/name", Maven "group:artifact"); FromGraph sets them.
	RootName, RootVersion string
	// Incomplete holds the reasons why the inventory may lack components
	// (model.Graph.Incomplete). CycloneDX records them as an "incomplete"
	// composition of the root and as properties, SPDX in the creation
	// comment, so that a consumer of the SBOM does not take it for complete.
	Incomplete []string
}

// Comp is one SBOM component.
type Comp struct {
	PURL    string
	Name    string // full native name (npm "@scope/name", Maven "group:artifact")
	Group   string // npm scope or Maven groupId; "" when there is none
	Short   string // Name without Group
	Version string
	// Supplier is a producer declared in the package metadata, never a
	// value derived from the package name or its repository.
	Supplier    string
	SupplierOrg bool
	Download    string // download URL or VCS location, "" if not known
	// Hashes lists the known hashes by algorithm: a Python release has one
	// file per platform, and every one of them is a valid form of the component.
	Hashes     map[string][]string
	Licenses   []string
	Ref        string
	Provenance string // builder or source repository, if known
	// Scope is the dependency scope; development and test dependencies are
	// marked in both formats (CycloneDX scope "excluded", SPDX
	// DEV_DEPENDENCY_OF / TEST_DEPENDENCY_OF), packages of the project's own
	// extras as CycloneDX scope "optional" and SPDX OPTIONAL_DEPENDENCY_OF.
	Scope model.Scope
	Eco   string
}

// addHash records a hash once; the values of an algorithm stay sorted.
func (c *Comp) addHash(alg, v string) {
	if !slices.Contains(c.Hashes[alg], v) {
		c.Hashes[alg] = append(c.Hashes[alg], v)
		slices.Sort(c.Hashes[alg])
	}
}

// FromGraph converts the component graph to a Doc.
func FromGraph(g *model.Graph, tool string, now time.Time) *Doc {
	d := &Doc{Format: "internal", Tool: tool, Author: "ssca", Timestamp: now.UTC().Format(time.RFC3339), Context: "pre-build", Root: g.Root}
	if r := g.Nodes[g.Root]; r != nil {
		d.RootName, d.RootVersion = r.FullName(), r.Version
	}
	seen := map[string]bool{}
	for _, r := range g.Incomplete {
		if !seen[r] {
			seen[r] = true
			d.Incomplete = append(d.Incomplete, r)
		}
	}
	for _, c := range g.Components() {
		cp := Comp{PURL: c.PURL, Name: c.FullName(), Group: c.Namespace, Short: c.Name, Version: c.Version, Licenses: c.Licenses, Ref: c.PURL, Hashes: map[string][]string{},
			Scope: c.Scope, Eco: c.Ecosystem, Download: downloadLocation(c)}
		for _, h := range c.Integrity {
			// an SRI value may list several hashes ("sha1-… sha512-…")
			for _, f := range strings.Fields(h) {
				if alg, hx := decodeHash(f); alg != "" {
					cp.addHash(alg, hx)
				}
			}
		}
		if c.Meta != nil {
			cp.Supplier, cp.SupplierOrg = c.Meta.Supplier, c.Meta.SupplierOrg
			// hashes published by the registry, when the lockfile records none
			if len(cp.Hashes) == 0 {
				if c.Meta.RepoSHA1 != "" {
					cp.addHash("SHA-1", c.Meta.RepoSHA1)
				}
				for _, h := range c.Meta.RepoSHA256 {
					cp.addHash("SHA-256", h)
				}
			}
		}
		d.Components = append(d.Components, cp)
	}
	for from, es := range g.Out {
		for _, e := range es {
			d.Edges = append(d.Edges, [2]string{from, e.To})
		}
	}
	sort.Slice(d.Edges, func(i, j int) bool { return d.Edges[i][0]+d.Edges[i][1] < d.Edges[j][0]+d.Edges[j][1] })
	return d
}

// downloadLocation returns the location of an npm package recorded in the
// lockfile, if it is a URL that an SBOM may carry: not a local path, and
// without credentials. (PyPI and Maven components record an index or nothing
// there, not the location of the package.)
func downloadLocation(c *model.Component) string {
	if c.Ecosystem != model.NPM {
		return ""
	}
	u, err := url.Parse(c.Resolved)
	if err != nil || u.Host == "" || u.User != nil {
		return ""
	}
	switch u.Scheme {
	case "http", "https", "git+http", "git+https":
		return c.Resolved
	}
	return ""
}

// decodeHash converts "sha512-<b64>" or "sha256:<hex>" to (alg, hex).
func decodeHash(h string) (string, string) {
	if alg, b64, ok := strings.Cut(h, "-"); ok && (alg == "sha512" || alg == "sha384" || alg == "sha256" || alg == "sha1") {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
			return strings.ToUpper(strings.Replace(alg, "sha", "SHA-", 1)), hex.EncodeToString(raw)
		}
	}
	if alg, hx, ok := strings.Cut(h, ":"); ok {
		return strings.ToUpper(strings.Replace(alg, "sha", "SHA-", 1)), strings.ToLower(hx)
	}
	return "", ""
}

// licenseID matches what has the form of an SPDX license identifier.
var licenseID = regexp.MustCompile(`^[A-Za-z0-9.+-]+$`)

// isExpression reports whether s has the form of an SPDX license expression
// ("MIT OR (ISC AND Zlib)"), which both formats allow. Registries also have
// free text there ("SEE LICENSE IN LICENSE.md").
func isExpression(s string) bool {
	s = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s)
	open, operand := 0, false // operand: the last token was an identifier or ")"
	for _, t := range strings.Fields(s) {
		operator := t == "AND" || t == "OR" || t == "WITH"
		switch {
		case (operator || t == ")") != operand: // two identifiers or two operators in a row
			return false
		case t == "(":
			open++
		case t == ")":
			if open--; open < 0 {
				return false
			}
		case !licenseID.MatchString(t):
			return false
		default:
			operand = !operator
		}
	}
	return operand && open == 0
}

// ---------------------------------------------------------------- CycloneDX

type (
	cdxHash struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	}
	cdxLicenseID struct {
		ID   string `json:"id,omitempty"`
		Name string `json:"name,omitempty"`
	}
	cdxLicense struct {
		License    *cdxLicenseID `json:"license,omitempty"`
		Expression string        `json:"expression,omitempty"`
	}
	cdxProp struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	cdxExtRef struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	}
	cdxSupplier struct {
		Name string `json:"name"`
	}
	cdxComponent struct {
		Type       string       `json:"type"`
		BOMRef     string       `json:"bom-ref"`
		Group      string       `json:"group,omitempty"`
		Name       string       `json:"name"`
		Version    string       `json:"version"`
		PURL       string       `json:"purl"`
		Supplier   *cdxSupplier `json:"supplier,omitempty"`
		Hashes     []cdxHash    `json:"hashes,omitempty"`
		Licenses   []cdxLicense `json:"licenses,omitempty"`
		Scope      string       `json:"scope,omitempty"`
		ExtRefs    []cdxExtRef  `json:"externalReferences,omitempty"`
		Properties []cdxProp    `json:"properties,omitempty"`
	}
	cdxDependency struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	}
)

// CycloneDX renders the document as CycloneDX 1.6 JSON.
func (d *Doc) CycloneDX(rootName, rootVersion string) ([]byte, error) {
	out := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"serialNumber": "urn:uuid:" + uuidFrom(d.Root+d.Timestamp),
	}
	meta := map[string]any{
		"timestamp":  d.Timestamp,
		"lifecycles": []map[string]string{{"phase": map[string]string{"pre-build": "pre-build", "post-build": "post-build"}[d.Context]}},
		"tools":      map[string]any{"components": []map[string]string{{"type": "application", "name": "ssca", "version": d.Tool}}},
		"authors":    []map[string]string{{"name": d.Author}},
		"component":  map[string]string{"type": "application", "bom-ref": d.Root, "name": rootName, "version": rootVersion, "purl": d.Root},
	}
	if len(d.Incomplete) > 0 {
		// CycloneDX 1.6 compositions: the components and dependencies of the
		// root are known to be incomplete; the reasons are kept as properties
		var props []cdxProp
		for _, r := range d.Incomplete {
			props = append(props, cdxProp{"ssca:incomplete", r})
		}
		meta["properties"] = props
		out["compositions"] = []map[string]any{{"aggregate": "incomplete", "assemblies": []string{d.Root}, "dependencies": []string{d.Root}}}
	}
	out["metadata"] = meta
	var comps []cdxComponent
	for _, c := range d.Components {
		comps = append(comps, c.cycloneDX())
	}
	out["components"] = comps
	deps := map[string][]string{}
	for _, e := range d.Edges {
		deps[e[0]] = append(deps[e[0]], e[1])
	}
	var dl []cdxDependency
	for _, k := range slices.Sorted(maps.Keys(deps)) {
		dl = append(dl, cdxDependency{k, deps[k]})
	}
	out["dependencies"] = dl
	return json.MarshalIndent(out, "", "  ")
}

func (c *Comp) cycloneDX() cdxComponent {
	x := cdxComponent{Type: "library", BOMRef: c.Ref, Name: c.Name, Version: c.Version, PURL: c.PURL}
	if c.Group != "" {
		x.Group, x.Name = c.Group, c.Short
	}
	if c.Download != "" {
		t := "distribution"
		if strings.HasPrefix(c.Download, "git+") {
			t = "vcs"
		}
		x.ExtRefs = []cdxExtRef{{t, c.Download}}
	}
	if c.Scope == model.ScopeExtra {
		// needed only by an extra of the project, which is installed on
		// request: CycloneDX scope "optional" (not installed by default)
		x.Scope = "optional"
		x.Properties = append(x.Properties, cdxProp{"ssca:scope", string(c.Scope)})
	} else if c.Scope != "" && !c.Scope.Production() {
		// not part of the shipped application (CycloneDX 1.6 component scope)
		x.Scope = "excluded"
		if c.Eco == model.NPM {
			x.Properties = append(x.Properties, cdxProp{"cdx:npm:package:development", "true"})
		}
		x.Properties = append(x.Properties, cdxProp{"ssca:scope", string(c.Scope)})
	}
	if c.Supplier != "" {
		x.Supplier = &cdxSupplier{c.Supplier}
	}
	for _, a := range slices.Sorted(maps.Keys(c.Hashes)) {
		for _, v := range c.Hashes[a] {
			x.Hashes = append(x.Hashes, cdxHash{a, v})
		}
	}
	for _, l := range c.Licenses {
		switch {
		case l == "": // a POM may declare a license without a name
		case licenseID.MatchString(l):
			x.Licenses = append(x.Licenses, cdxLicense{License: &cdxLicenseID{ID: l}})
		case len(c.Licenses) == 1 && isExpression(l): // CycloneDX allows one, and nothing next to it
			x.Licenses = append(x.Licenses, cdxLicense{Expression: l})
		default:
			x.Licenses = append(x.Licenses, cdxLicense{License: &cdxLicenseID{Name: l}})
		}
	}
	return x
}

// ---------------------------------------------------------------- SPDX

type (
	spdxExtRef struct {
		Category string `json:"referenceCategory"`
		Type     string `json:"referenceType"`
		Locator  string `json:"referenceLocator"`
	}
	spdxChecksum struct {
		Algorithm string `json:"algorithm"`
		Value     string `json:"checksumValue"`
	}
	spdxPackage struct {
		SPDXID           string         `json:"SPDXID"`
		Name             string         `json:"name"`
		Version          string         `json:"versionInfo"`
		Supplier         string         `json:"supplier,omitempty"`
		Download         string         `json:"downloadLocation"`
		FilesAnalyzed    bool           `json:"filesAnalyzed"`
		LicenseDeclared  string         `json:"licenseDeclared"`
		LicenseConcluded string         `json:"licenseConcluded"`
		Copyright        string         `json:"copyrightText"`
		Checksums        []spdxChecksum `json:"checksums,omitempty"`
		Refs             []spdxExtRef   `json:"externalRefs"`
		Comment          string         `json:"comment,omitempty"`
	}
	spdxRelation struct {
		A    string `json:"spdxElementId"`
		Type string `json:"relationshipType"`
		B    string `json:"relatedSpdxElement"`
	}
)

func spdxID(purl string) string {
	h := sha256.Sum256([]byte(purl))
	return "SPDXRef-Package-" + hex.EncodeToString(h[:6])
}

func newSPDXPackage(purl, name, version string) spdxPackage {
	return spdxPackage{SPDXID: spdxID(purl), Name: name, Version: version, Download: "NOASSERTION",
		LicenseDeclared: "NOASSERTION", LicenseConcluded: "NOASSERTION", Copyright: "NOASSERTION",
		Refs: []spdxExtRef{{"PACKAGE-MANAGER", "purl", purl}}}
}

// SPDX renders the document as SPDX 2.3 JSON.
func (d *Doc) SPDX(rootName string) ([]byte, error) {
	pkgs := []spdxPackage{newSPDXPackage(d.Root, rootName, "")}
	for _, c := range d.Components {
		pkgs = append(pkgs, c.spdx())
	}
	ci := map[string]any{"created": d.Timestamp, "creators": []string{"Tool: ssca-" + d.Tool, "Organization: " + d.Author}}
	// SPDX 2.3 has no field for the generation context (CycloneDX
	// lifecycles) or for completeness; the creation comment is the place for
	// information about how the document was made
	var comment []string
	if d.Context != "" {
		comment = append(comment, spdxContext+d.Context+".")
	}
	if len(d.Incomplete) > 0 {
		comment = append(comment, spdxIncomplete+strings.Join(d.Incomplete, "; "))
	}
	if len(comment) > 0 {
		ci["comment"] = strings.Join(comment, " ")
	}
	out := map[string]any{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
		"name": rootName, "documentNamespace": "https://ssca.local/spdx/" + uuidFrom(d.Root+d.Timestamp),
		"creationInfo": ci,
		"packages":     pkgs, "relationships": d.spdxRelations(),
	}
	return json.MarshalIndent(out, "", "  ")
}

func (c *Comp) spdx() spdxPackage {
	p := newSPDXPackage(c.PURL, c.Name, c.Version)
	if c.Download != "" {
		p.Download = c.Download
	}
	if len(c.Licenses) == 1 && (licenseID.MatchString(c.Licenses[0]) || isExpression(c.Licenses[0])) {
		p.LicenseDeclared = c.Licenses[0]
	}
	if c.Supplier != "" {
		p.Supplier = "Person: " + c.Supplier
		if c.SupplierOrg {
			p.Supplier = "Organization: " + c.Supplier
		}
	}
	if c.Scope == model.ScopeExtra {
		p.Comment = "scope: extra (needed only by an optional feature of the project, installed on request)"
	} else if c.Scope != "" && !c.Scope.Production() {
		p.Comment = "scope: " + string(c.Scope) + " (not part of the shipped application)"
	}
	for a, vs := range c.Hashes {
		for _, v := range vs {
			p.Checksums = append(p.Checksums, spdxChecksum{strings.ReplaceAll(a, "-", ""), v})
		}
	}
	sort.Slice(p.Checksums, func(i, j int) bool {
		a, b := p.Checksums[i], p.Checksums[j]
		return a.Algorithm < b.Algorithm || a.Algorithm == b.Algorithm && a.Value < b.Value
	})
	return p
}

// spdxRelations returns the edges. Every edge to a development or test package
// is DEV_DEPENDENCY_OF or TEST_DEPENDENCY_OF instead of DEPENDS_ON, also below
// the root, so that the scope of a transitive package can be read from the
// relationships (its parent stays the real one: the graph is unchanged on
// reading).
func (d *Doc) spdxRelations() []spdxRelation {
	devRel := map[string]string{}
	for _, c := range d.Components {
		switch c.Scope {
		case model.ScopeDev:
			devRel[c.PURL] = "DEV_DEPENDENCY_OF"
		case model.ScopeTest:
			devRel[c.PURL] = "TEST_DEPENDENCY_OF"
		case model.ScopeExtra:
			devRel[c.PURL] = "OPTIONAL_DEPENDENCY_OF"
		}
	}
	rels := []spdxRelation{{"SPDXRef-DOCUMENT", "DESCRIBES", spdxID(d.Root)}}
	for _, e := range d.Edges {
		if t := devRel[e[1]]; t != "" {
			rels = append(rels, spdxRelation{spdxID(e[1]), t, spdxID(e[0])})
		} else {
			rels = append(rels, spdxRelation{spdxID(e[0]), "DEPENDS_ON", spdxID(e[1])})
		}
	}
	return rels
}

// spdxIncomplete starts the part of the creation comment of an SPDX document
// that was made from an incomplete analysis; Read recognises it. It is the
// last part of the comment, so the reasons run to its end.
const spdxIncomplete = "Incomplete analysis, components may be missing: "

// spdxContext starts the generation context in the creation comment of an
// SPDX document ("Generation context: pre-build."), the lifecycle phase of
// CycloneDX: pre-build for an SBOM made from lockfiles and manifests.
const spdxContext = "Generation context: "

// spdxContextRe reads the generation context of a creation comment.
var spdxContextRe = regexp.MustCompile(`Generation context: ([a-z-]+)`)

func uuidFrom(s string) string {
	h := sha256.Sum256([]byte(s))
	x := hex.EncodeToString(h[:16])
	return x[0:8] + "-" + x[8:12] + "-4" + x[13:16] + "-a" + x[17:20] + "-" + x[20:32]
}

// ---------------------------------------------------------------- reading

// Read parses a CycloneDX or SPDX JSON SBOM (also Syft and Trivy output).
func Read(path string) (*Doc, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(b, &probe); err != nil {
		return nil, fmt.Errorf("%s: not JSON: %w", path, err)
	}
	switch {
	case probe["bomFormat"] != nil:
		return readCDX(b)
	case probe["spdxVersion"] != nil:
		return readSPDX(b)
	}
	return nil, fmt.Errorf("%s: unknown SBOM format", path)
}

// cdxDoc is what readCDX reads of a CycloneDX document.
type cdxDoc struct {
	SpecVersion string `json:"specVersion"`
	Metadata    struct {
		Timestamp  string `json:"timestamp"`
		Authors    []any  `json:"authors"`
		Tools      any    `json:"tools"`
		Lifecycles []struct {
			Phase string `json:"phase"`
		} `json:"lifecycles"`
		Component struct {
			BOMRef string `json:"bom-ref"`
			PURL   string `json:"purl"`
		} `json:"component"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"metadata"`
	Components   []cdxComp `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
	Compositions []struct {
		Aggregate  string   `json:"aggregate"`
		Assemblies []string `json:"assemblies"`
	} `json:"compositions"`
}

func readCDX(b []byte) (*Doc, error) {
	var x cdxDoc
	if err := json.Unmarshal(b, &x); err != nil {
		return nil, err
	}
	d := &Doc{Format: "CycloneDX " + x.SpecVersion, Timestamp: x.Metadata.Timestamp, Root: x.Metadata.Component.BOMRef}
	if len(x.Metadata.Authors) > 0 {
		d.Author = "present"
	}
	if x.Metadata.Tools != nil {
		d.Tool = "present"
	}
	if len(x.Metadata.Lifecycles) > 0 {
		d.Context = x.Metadata.Lifecycles[0].Phase
	}
	d.Incomplete = x.incomplete()
	refToPurl := map[string]string{}
	var walk func([]cdxComp)
	walk = func(cs []cdxComp) {
		for _, c := range cs {
			if c.PURL != "" {
				refToPurl[c.BOMRef] = c.PURL
				d.Components = append(d.Components, c.comp())
			} else if (c.Type == "library" || c.Type == "framework") && c.BOMRef != d.Root { // no file, operating system or lockfile
				d.NoPURL = append(d.NoPURL, c.comp())
			}
			walk(c.Components)
		}
	}
	walk(x.Components)
	refToPurl[x.Metadata.Component.BOMRef] = x.Metadata.Component.PURL
	for _, dep := range x.Dependencies {
		for _, t := range dep.DependsOn {
			a, b := refToPurl[dep.Ref], refToPurl[t]
			if a == "" {
				a = dep.Ref
			}
			if b != "" {
				d.Edges = append(d.Edges, [2]string{a, b})
			}
		}
	}
	return d, nil
}

// incomplete returns the reasons why the document says that it lacks
// components.
func (x *cdxDoc) incomplete() []string {
	var out []string
	for _, p := range x.Metadata.Properties {
		if p.Name == "ssca:incomplete" {
			out = append(out, p.Value)
		}
	}
	for _, c := range x.Compositions {
		if strings.HasPrefix(c.Aggregate, "incomplete") && slices.Contains(c.Assemblies, x.Metadata.Component.BOMRef) && len(out) == 0 {
			out = []string{"the SBOM declares its composition " + c.Aggregate}
		}
	}
	return out
}

type cdxComp struct {
	Type      string `json:"type"`
	BOMRef    string `json:"bom-ref"`
	Name      string `json:"name"`
	Group     string `json:"group"`
	Version   string `json:"version"`
	PURL      string `json:"purl"`
	Publisher string `json:"publisher"`
	Supplier  *struct {
		Name string `json:"name"`
	} `json:"supplier"`
	Hashes []struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	} `json:"hashes"`
	Licenses []struct {
		License struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"license"`
		Expression string `json:"expression"`
	} `json:"licenses"`
	Scope      string    `json:"scope"`
	Components []cdxComp `json:"components"`
}

func (c *cdxComp) comp() Comp {
	cp := Comp{PURL: c.PURL, Name: c.Name, Group: c.Group, Short: c.Name, Version: c.Version, Ref: c.BOMRef, Hashes: map[string][]string{}}
	if c.Group != "" {
		sep := "/"
		if strings.HasPrefix(c.PURL, "pkg:maven/") {
			sep = ":"
		}
		cp.Name = c.Group + sep + c.Name
	}
	switch c.Scope {
	case "excluded":
		cp.Scope = model.ScopeDev
	case "optional":
		cp.Scope = model.ScopeExtra
	}
	if c.Supplier != nil {
		cp.Supplier = c.Supplier.Name
	}
	cp.Supplier = cmp.Or(cp.Supplier, c.Publisher)
	for _, h := range c.Hashes {
		cp.addHash(h.Alg, strings.ToLower(h.Content))
	}
	for _, l := range c.Licenses {
		if v := cmp.Or(l.Expression, l.License.ID, l.License.Name); v != "" {
			cp.Licenses = append(cp.Licenses, v)
		}
	}
	return cp
}

// spdxDoc is what readSPDX reads of an SPDX document.
type spdxDoc struct {
	SPDXVersion  string `json:"spdxVersion"`
	CreationInfo struct {
		Created  string   `json:"created"`
		Creators []string `json:"creators"`
		Comment  string   `json:"comment"`
	} `json:"creationInfo"`
	Packages      []spdxPkg      `json:"packages"`
	Relationships []spdxRelation `json:"relationships"`
	Describes     []string       `json:"documentDescribes"`
}

type spdxPkg struct {
	SPDXID    string         `json:"SPDXID"`
	Name      string         `json:"name"`
	Version   string         `json:"versionInfo"`
	Supplier  string         `json:"supplier"`
	License   string         `json:"licenseDeclared"`
	Purpose   string         `json:"primaryPackagePurpose"`
	Checksums []spdxChecksum `json:"checksums"`
	Refs      []struct {
		Type    string `json:"referenceType"`
		Locator string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

func readSPDX(b []byte) (*Doc, error) {
	var x spdxDoc
	if err := json.Unmarshal(b, &x); err != nil {
		return nil, err
	}
	d := &Doc{Format: x.SPDXVersion, Timestamp: x.CreationInfo.Created}
	if i := strings.Index(x.CreationInfo.Comment, spdxIncomplete); i >= 0 {
		d.Incomplete = strings.Split(x.CreationInfo.Comment[i+len(spdxIncomplete):], "; ")
	}
	if m := spdxContextRe.FindStringSubmatch(x.CreationInfo.Comment); m != nil {
		d.Context = m[1]
	}
	for _, c := range x.CreationInfo.Creators {
		if strings.HasPrefix(c, "Tool:") {
			d.Tool = c
		}
		if strings.HasPrefix(c, "Organization:") || strings.HasPrefix(c, "Person:") {
			d.Author = c
		}
	}
	idToPurl := map[string]string{}
	for _, p := range x.Packages {
		if purl := p.purl(); purl != "" {
			idToPurl[p.SPDXID] = purl
			d.Components = append(d.Components, p.comp(purl))
		} else if p.Purpose == "" || p.Purpose == "LIBRARY" || p.Purpose == "FRAMEWORK" {
			d.NoPURL = append(d.NoPURL, p.comp(""))
		}
	}
	d.addRelations(x.Relationships, idToPurl)
	d.dropSubject(&x, idToPurl)
	return d, nil
}

func (p *spdxPkg) purl() string {
	purl := ""
	for _, r := range p.Refs {
		if r.Type == "purl" {
			purl = r.Locator
		}
	}
	return purl
}

func (p *spdxPkg) comp(purl string) Comp {
	cp := Comp{PURL: purl, Name: p.Name, Version: p.Version, Supplier: strings.TrimPrefix(strings.TrimPrefix(p.Supplier, "Organization: "), "Person: "), Ref: p.SPDXID, Hashes: map[string][]string{}}
	if cp.Supplier == "NOASSERTION" {
		cp.Supplier = ""
	}
	if p.License != "" && p.License != "NOASSERTION" {
		cp.Licenses = []string{p.License}
	}
	for _, c := range p.Checksums {
		cp.addHash(c.Algorithm, strings.ToLower(c.Value))
	}
	return cp
}

// addRelations adds the edges and sets the scopes that the relationships
// state.
func (d *Doc) addRelations(rels []spdxRelation, idToPurl map[string]string) {
	scopes := map[string]model.Scope{}
	for _, r := range rels {
		a, b := idToPurl[r.A], idToPurl[r.B]
		if a == "" || b == "" {
			continue
		}
		if r.Type == "DEPENDS_ON" {
			d.Edges = append(d.Edges, [2]string{a, b})
			continue
		}
		// "A DEV_DEPENDENCY_OF B": B depends on A during development
		scope, ok := map[string]model.Scope{"DEV_DEPENDENCY_OF": model.ScopeDev, "TEST_DEPENDENCY_OF": model.ScopeTest,
			"OPTIONAL_DEPENDENCY_OF": model.ScopeExtra}[r.Type]
		if ok {
			d.Edges = append(d.Edges, [2]string{b, a})
			scopes[a] = scope
		}
	}
	for i := range d.Components {
		d.Components[i].Scope = scopes[d.Components[i].PURL]
	}
}

// dropSubject removes the package that the document describes: it is the
// subject of the SBOM (metadata.component in CycloneDX), not one of its
// components. A document that describes several packages keeps them all.
func (d *Doc) dropSubject(x *spdxDoc, idToPurl map[string]string) {
	described := x.Describes
	for _, r := range x.Relationships {
		if r.Type == "DESCRIBES" && r.A == "SPDXRef-DOCUMENT" {
			described = append(described, r.B)
		}
	}
	// a document may name the package in both ways
	slices.Sort(described)
	described = slices.Compact(described)
	if len(described) == 1 {
		d.Root = cmp.Or(idToPurl[described[0]], described[0])
		subject := func(c Comp) bool { return c.Ref == described[0] }
		d.Components, d.NoPURL = slices.DeleteFunc(d.Components, subject), slices.DeleteFunc(d.NoPURL, subject)
	}
}

// ---------------------------------------------------------------- completeness

// Completeness scores an SBOM against the CISA minimum elements.
type Completeness struct {
	Score    float64            `json:"score"`
	Elements map[string]float64 `json:"elements"`
}

// Assess computes the share of components (or the document) that carry each
// minimum element; the score is the mean over all elements. An SBOM that
// states that it is incomplete does not meet the dependency relationships
// element: the number of missing components is unknown, so the shares of the
// per-component elements cannot be corrected for them.
func (d *Doc) Assess() Completeness {
	comps := slices.Concat(d.Components, d.NoPURL)
	n := float64(len(comps))
	el := map[string]float64{}
	doc := func(ok bool) float64 {
		if ok {
			return 1
		}
		return 0
	}
	el["sbom_author"] = doc(d.Author != "")
	el["tool"] = doc(d.Tool != "")
	el["timestamp"] = doc(d.Timestamp != "")
	el["generation_context"] = doc(d.Context != "")
	if n > 0 {
		var name, ver, id, sup, hash, lic float64
		for _, c := range comps {
			name += doc(c.Name != "")
			ver += doc(c.Version != "")
			id += doc(c.PURL != "")
			sup += doc(c.Supplier != "")
			hash += doc(len(c.Hashes) > 0)
			lic += doc(len(c.Licenses) > 0)
		}
		el["component_name"], el["version"], el["identifier"] = name/n, ver/n, id/n
		el["producer"], el["hash"], el["license"] = sup/n, hash/n, lic/n
	}
	withEdges := map[string]bool{}
	for _, e := range d.Edges {
		withEdges[e[0]] = true
	}
	el["dependency_relationships"] = doc(len(d.Edges) > 0 && len(d.Incomplete) == 0)
	var s float64
	for _, k := range slices.Sorted(maps.Keys(el)) { // the last digit of a sum depends on the order
		s += el[k]
	}
	return Completeness{Score: s / float64(len(el)), Elements: el}
}
