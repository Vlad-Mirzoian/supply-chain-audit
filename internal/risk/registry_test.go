package risk

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/npm"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/pypi"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// serve answers the paths of docs with their JSON; everything else is not
// found.
func serve(t *testing.T, docs map[string]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := docs[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, s)
	}))
	old := []string{DepsDev, npm.Registry, npm.DownloadsAPI, pypi.Index}
	DepsDev, npm.Registry, npm.DownloadsAPI, pypi.Index = srv.URL+"/dd", srv.URL+"/npm", srv.URL+"/downloads/", srv.URL
	t.Cleanup(func() {
		srv.Close()
		DepsDev, npm.Registry, npm.DownloadsAPI, pypi.Index = old[0], old[1], old[2], old[3]
	})
}

// What the npm registry says about a release: an implicit install script, a
// deprecation, the maintainers of the previous version, the age of a new
// dependency from deps.dev and the downloads.
func TestNPMRegistryFields(t *testing.T) {
	serve(t, map[string]string{
		"/dd/systems/npm/packages/x":       `{"versions":[{"versionKey":{"version":"1.0.0"},"publishedAt":"2026-01-01T00:00:00Z"},{"versionKey":{"version":"1.1.0"},"publishedAt":"2026-06-11T00:00:00Z"}]}`,
		"/dd/systems/npm/packages/new-dep": `{"versions":[{"versionKey":{"version":"0.1.0"}},{"versionKey":{"version":"0.2.0"},"publishedAt":"2026-06-01T00:00:00Z"}]}`,
		"/npm/x/1.0.0":                     `{"name":"x","version":"1.0.0","maintainers":[{"name":"ann"},{"name":"bob"}]}`,
		"/npm/x/1.1.0":                     `{"name":"x","version":"1.1.0","hasInstallScript":true,"gypfile":true,"deprecated":"use y","maintainers":[{"name":"ann"}],"dependencies":{"new-dep":"1"}}`,
		"/downloads/x":                     `{"downloads":1234}`,
	})
	c := model.NewComponent(model.NPM, "", "x", "1.1.0")
	col := NewCollector(netx.New("", false), time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	col.Downloads = true
	m := col.collectOne(context.Background(), c)
	if got := strings.Join(m.InstallScripts, "|"); got != "install: node-gyp rebuild (implicit, binding.gyp)" {
		t.Errorf("install scripts %q", got)
	}
	if m.Deprecated != "use y" || strings.Join(m.PrevMaintainers, " ") != "ann bob" || m.Maintainers != 1 || m.Downloads != 1234 {
		t.Errorf("metadata %+v", m)
	}
	if m.NewDepMinAgeDays != 10 {
		t.Errorf("age of the new dependency %v days, want 10", m.NewDepMinAgeDays)
	}
}

// An npm release without provenance after one that had it, as when somebody
// publishes with a stolen token, is a signal: from the answers of the registry
// to the score.
func TestNPMProvenanceRegression(t *testing.T) {
	const attested = `,"dist":{"attestations":{"url":"https://registry.npmjs.org/-/npm/v1/attestations/x","provenance":{"predicateType":"https://slsa.dev/provenance/v1"}}}`
	for _, c := range []struct {
		before, now string
		want        bool
	}{{attested, "", true}, {attested, attested, false}, {"", "", false}, {"", attested, false}} {
		serve(t, map[string]string{
			"/dd/systems/npm/packages/x": `{"versions":[{"versionKey":{"version":"1.0.0"},"publishedAt":"2026-01-01T00:00:00Z"},{"versionKey":{"version":"1.1.0"},"publishedAt":"2026-06-11T00:00:00Z"}]}`,
			"/npm/x/1.0.0":               `{"name":"x","version":"1.0.0"` + c.before + `}`,
			"/npm/x/1.1.0":               `{"name":"x","version":"1.1.0"` + c.now + `}`,
		})
		now := time.Date(2026, 6, 20, 0, 0, 0, 0, time.UTC)
		x := model.NewComponent(model.NPM, "", "x", "1.1.0")
		x.Meta = NewCollector(netx.New("", false), now).collectOne(context.Background(), x)
		if x.Meta.PrevHasProvenance != (c.before != "") || x.Meta.HasProvenance != (c.now != "") {
			t.Errorf("before %q, now %q: %+v", c.before, c.now, x.Meta)
		}
		sigs, _ := Signals(x, NewIndex("npm", nil, nil), DefaultWeights(), Internal{}, now)
		if got := slices.ContainsFunc(sigs, func(s model.Signal) bool { return s.Name == "provenance_regression" }); got != c.want {
			t.Errorf("before %q, now %q: signals %+v", c.before, c.now, sigs)
		}
	}
}

// What PyPI says about a release that deps.dev does not date: the upload time,
// attestations of this and the previous release, and the source repository.
func TestPyPIRegistryFields(t *testing.T) {
	file := func(name, day, provenance string) string {
		return fmt.Sprintf(`{"filename":%q,"upload-time":"2026-%sT00:00:00Z","provenance":%s}`, name, day, provenance)
	}
	serve(t, map[string]string{
		"/dd/systems/pypi/packages/x": `{"versions":[{"versionKey":{"version":"1.0"},"publishedAt":"2026-01-01T00:00:00Z"},{"versionKey":{"version":"1.1"}}]}`,
		"/simple/x/": `{"name":"x","files":[` + file("x-1.0-py3-none-any.whl", "01-01", `"https://pypi.example/integrity/x"`) + "," +
			file("x-1.1.tar.gz", "02-01", "null") + `]}`,
		"/pypi/x/1.0/json": `{"info":{"name":"x","version":"1.0"}}`,
		"/pypi/x/1.1/json": `{"info":{"name":"x","version":"1.1","project_urls":{"Docs":"https://github.com/o/docs","Source Code":"https://github.com/o/x"}}}`,
	})
	m := NewCollector(netx.New("", false), time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)).collectOne(context.Background(), model.NewComponent(model.PyPI, "", "x", "1.1"))
	if want := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC); !m.PublishedAt.Equal(want) {
		t.Errorf("published %v, want %v", m.PublishedAt, want)
	}
	if m.PreviousVersion != "1.0" || m.HasProvenance || !m.PrevHasProvenance || !m.AnyProvenance {
		t.Errorf("previous version %q, provenance %v, before %v, any %v", m.PreviousVersion, m.HasProvenance, m.PrevHasProvenance, m.AnyProvenance)
	}
	if m.Repository != "github.com/o/x" || len(m.InstallScripts) != 1 || len(m.PrevInstallScripts) != 0 {
		t.Errorf("repository %q, install scripts %v, before %v", m.Repository, m.InstallScripts, m.PrevInstallScripts)
	}
	// neither release has an attestation
	serve(t, map[string]string{
		"/dd/systems/pypi/packages/y": `{"versions":[{"versionKey":{"version":"1.0"},"publishedAt":"2026-01-01T00:00:00Z"},{"versionKey":{"version":"1.1"}}]}`,
		"/simple/y/":                  `{"name":"y","files":[` + file("y-1.0-py3-none-any.whl", "01-01", "null") + "," + file("y-1.1.tar.gz", "02-01", "null") + `]}`,
		"/pypi/y/1.0/json":            `{"info":{"name":"y","version":"1.0"}}`,
		"/pypi/y/1.1/json":            `{"info":{"name":"y","version":"1.1"}}`,
	})
	if m := NewCollector(netx.New("", false), time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)).collectOne(context.Background(), model.NewComponent(model.PyPI, "", "y", "1.1")); m.PreviousVersion != "1.0" || m.PrevHasProvenance {
		t.Errorf("without attestations: previous version %q, before %v", m.PreviousVersion, m.PrevHasProvenance)
	}
	// of several links every run takes the same one, a link to the code before
	// the homepage (it was a random one)
	vi := &pypi.VersionInfo{}
	vi.Info.ProjectURLs = map[string]string{"Homepage": "https://github.com/o/site", "homepage": "https://github.com/o/site2", "Code": "https://github.com/o/code",
		"Repository": "https://github.com/o/repo", "Source": "https://github.com/o/source", "Bugs": "https://github.com/o/bugs"}
	for range 30 {
		m := &model.PackageMeta{}
		NewCollector(netx.New("", true), time.Now()).pypiInfo(context.Background(), m, vi)
		if m.Repository != "github.com/o/code" {
			t.Fatalf("repository %q", m.Repository)
		}
	}
}

// A first release numbered 90 or higher is an anomalous version; a package with
// many downloads is not a squat of a similar name.
func TestFirstVersionAndDownloads(t *testing.T) {
	c := model.NewComponent(model.NPM, "", "loadsh", "99.0.0")
	c.Meta = &model.PackageMeta{}
	ix := NewIndex("npm", []Popular{{Name: "lodash", Downloads: 50_000_000}, {Name: "zzz-rare", Downloads: 1000}}, nil)
	names := func() string {
		var out []string
		sig, _ := Signals(c, ix, DefaultWeights(), Internal{}, time.Now())
		for _, s := range sig {
			out = append(out, s.Name)
		}
		return strings.Join(out, " ")
	}
	if got := names(); got != "typosquat version_jump" {
		t.Errorf("signals %q", got)
	}
	c.Meta.Downloads = 5_000_000
	if got := names(); got != "version_jump" {
		t.Errorf("signals of a popular package %q", got)
	}
}

// The worst path of a very deep graph is cut, so that a report stays readable.
func TestWorstPathOfDeepGraph(t *testing.T) {
	g := model.NewGraph(model.NewComponent(model.NPM, "", "app", "1.0.0"))
	from := g.Root
	for i := range 100 {
		c := g.AddNode(model.NewComponent(model.NPM, "", fmt.Sprintf("p%d", i), "1.0.0"))
		g.AddEdge(model.Edge{From: from, To: c.PURL})
		from = c.PURL
	}
	g.ComputeDepths()
	in := Input{Findings: map[string][]*model.Finding{from: {{ID: "GHSA-1", Kind: model.KindVulnerability, Vuln: &model.Vulnerability{CVSS: 9.8}}}}}
	longest := 0
	for _, s := range ScoreGraph(g, in, DefaultWeights(), time.Now()) {
		longest = max(longest, len(s.WorstPath))
	}
	if longest != 66 {
		t.Errorf("longest path has %d packages", longest)
	}
}
