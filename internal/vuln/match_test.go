package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// fakeOSV serves advisories for npm packages: package -> IDs, one per page.
// A record whose ID ends in W is withdrawn, one that ends in V is for another
// version.
func fakeOSV(t *testing.T, byName map[string][]string) (pages *int) {
	t.Helper()
	pages = new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := strings.CutPrefix(r.URL.Path, "/osv/vulns/"); ok {
			if strings.HasPrefix(id, "GHSA-refused") {
				http.Error(w, "no", http.StatusForbidden)
				return
			}
			rec := map[string]any{"id": id, "affected": []any{}}
			version := "1.0.0"
			if strings.HasSuffix(id, "W") {
				rec["withdrawn"] = "2026-01-01T00:00:00Z"
			}
			if strings.HasSuffix(id, "V") {
				version = "2.0.0"
			}
			for name := range byName {
				rec["affected"] = append(rec["affected"].([]any), map[string]any{"package": map[string]string{"ecosystem": "npm", "name": name}, "versions": []string{version}})
			}
			json.NewEncoder(w).Encode(rec)
			return
		}
		if r.URL.Path != "/osv/querybatch" {
			fmt.Fprint(w, `{"vulnerabilities":[],"data":[]}`)
			return
		}
		*pages++
		var in struct{ Queries []query }
		json.NewDecoder(r.Body).Decode(&in)
		var out []map[string]any
		for _, q := range in.Queries {
			at, ids, res := 0, byName[q.Package.Name], map[string]any{}
			fmt.Sscan(q.PageToken, &at)
			if at < len(ids) {
				res["vulns"] = []map[string]string{{"id": ids[at]}}
			}
			if at+1 < len(ids) {
				res["next_page_token"] = fmt.Sprint(at + 1)
			}
			out = append(out, res)
		}
		json.NewEncoder(w).Encode(map[string]any{"results": out})
	}))
	old := []string{API, EPSSURL, KEVURL}
	API, EPSSURL, KEVURL = srv.URL+"/osv", srv.URL+"/epss", srv.URL+"/kev"
	t.Cleanup(func() { srv.Close(); API, EPSSURL, KEVURL = old[0], old[1], old[2] })
	return pages
}

func npmComponents(names ...string) (out []*model.Component) {
	for _, n := range names {
		out = append(out, model.NewComponent(model.NPM, "", n, "1.0.0"))
	}
	return out
}

func findingList(fs []*model.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Component[len("pkg:npm/"):]+" "+f.ID)
	}
	return strings.Join(out, ", ")
}

// OSV may cut the answer to a query into pages: the next pages are asked for
// together and belong to the component of their first page. Withdrawn records
// and records for other versions are left out.
func TestMatchPages(t *testing.T) {
	pages := fakeOSV(t, map[string][]string{"a": {"GHSA-1"}, "b": {"GHSA-2", "GHSA-3W", "GHSA-4V", "GHSA-5"}, "c": nil, "d": {"GHSA-6", "GHSA-7"}})
	m := NewMatcher(netx.New("", false))
	fs, err := m.Match(context.Background(), npmComponents("c", "a", "b", "d"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := findingList(fs), "a@1.0.0 GHSA-1, b@1.0.0 GHSA-2, b@1.0.0 GHSA-5, d@1.0.0 GHSA-6, d@1.0.0 GHSA-7"; got != want {
		t.Errorf("findings %s\nwant     %s", got, want)
	}
	if *pages != 4 || !slices.Equal(m.Rejected, []string{"b@1.0.0 (GHSA-4V)"}) {
		t.Errorf("%d requests, records rejected: %q", *pages, m.Rejected)
	}
}

// Outside VulnScope only the records of malicious packages count, and the
// report says how many components had others.
func TestMatchOutsideVulnScope(t *testing.T) {
	fakeOSV(t, map[string][]string{"a": {"GHSA-1", "MAL-1"}, "b": {"GHSA-2"}, "c": {"MAL-2"}, "d": {"GHSA-3"}})
	m := NewMatcher(netx.New("", false))
	m.VulnScope = func(c *model.Component) bool { return c.Name == "d" }
	fs, err := m.Match(context.Background(), npmComponents("a", "b", "c", "d"))
	if got, want := findingList(fs), "a@1.0.0 MAL-1, c@1.0.0 MAL-2, d@1.0.0 GHSA-3"; err != nil || got != want {
		t.Errorf("findings %s, want %s (%v)", got, want, err)
	}
	if m.Omitted != 2 {
		t.Errorf("%d components with omitted records, want 2", m.Omitted)
	}
}

// A record that cannot be fetched is an error, not a missing vulnerability.
func TestMatchRecordUnavailable(t *testing.T) {
	fakeOSV(t, map[string][]string{"a": {"GHSA-refused"}})
	if fs, err := NewMatcher(netx.New("", false)).Match(context.Background(), npmComponents("a")); err == nil || fs != nil {
		t.Errorf("findings %v, error %v", fs, err)
	}
}

// An answer without the data that was asked for is an error, not "no
// vulnerabilities". Before, a project with vulnerable packages passed when OSV
// answered {}.
func TestMatchUnusableAnswers(t *testing.T) {
	good := map[string]string{
		"/osv/querybatch":   `{"results":[{"vulns":[{"id":"GHSA-1"}]},{}]}`,
		"/osv/vulns/GHSA-1": `{"id":"GHSA-1","aliases":["CVE-2026-1"],"affected":[{"package":{"ecosystem":"npm","name":"a"},"versions":["1.0.0"]}]}`,
		"/epss":             `{"data":[]}`,
		"/kev":              `{"vulnerabilities":[]}`,
	}
	for _, c := range []struct{ path, answer, want string }{
		{"", "", ""},
		{"/osv/querybatch", `{}`, "OSV querybatch: 0 results for 2 queries"},
		{"/osv/querybatch", `{"results":[{}]}`, "OSV querybatch: 1 results for 2 queries"},
		{"/osv/querybatch", `{"results":[{},{},{"vulns":[{"id":"GHSA-1"}]}]}`, "OSV querybatch: 3 results for 2 queries"},
		{"/osv/querybatch", `{"results":[{"next_page_token":"","vulns":null},{"total":0,"notes":[]}]}`, ""},
		{"/osv/querybatch", `{"results":[{"advisories":[{"id":"GHSA-1"}]},{}]}`, `a result has "advisories" and no vulns`},
		{"/osv/querybatch", `{"results":[{"Vulns":[{"id":"GHSA-1"}]},{}]}`, `a result has "Vulns" and no vulns`},
		{"/osv/querybatch", `{"results":[null,{}]}`, "a result is null"},
		{"/osv/vulns/GHSA-1", `{}`, "the answer for GHSA-1 is no advisory"},
		{"/epss", `{}`, "EPSS: the answer has no list of scores"},
		{"/kev", `{}`, "KEV: the answer has no list of vulnerabilities"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == c.path {
				fmt.Fprint(w, c.answer)
				return
			}
			fmt.Fprint(w, good[r.URL.Path])
		}))
		old := []string{API, EPSSURL, KEVURL}
		API, EPSSURL, KEVURL = srv.URL+"/osv", srv.URL+"/epss", srv.URL+"/kev"
		_, err := NewMatcher(netx.New("", false)).Match(context.Background(), npmComponents("a", "b"))
		if got := fmt.Sprint(err); err == nil && c.want != "" || err != nil && (c.want == "" || !strings.Contains(got, c.want)) {
			t.Errorf("%s answers %s: error %v, want %q", c.path, c.answer, err, c.want)
		}
		srv.Close()
		API, EPSSURL, KEVURL = old[0], old[1], old[2]
	}
}
