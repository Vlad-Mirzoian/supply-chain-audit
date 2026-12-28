package report

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

// Names and titles come from the project and from advisories: none of them may add a
// line to the policy, and every exception names exactly its package.
func TestAcceptedNamesInYAML(t *testing.T) {
	texts := []string{"pkg:npm/a@1", "x\n  - rule: known-malicious", "x\u2028- rule: x", "x\u0085- rule: x", "x\r- rule: x", "a: b", "a #b", "'", `"`, "*a", "&a", "!!int 1", "- x", "{a: b}",
		"true", "null", "1.0", "2027-01-01", "\x1b[31m", "%40s", "|", ">-", "", " x ", "\\n", "ż\u202e", "=", "~", "@a", "`"}
	for _, x := range texts {
		a := &Acceptance{Items: []AcceptedItem{{"pkg:npm/" + x + "@1", "GHSA-" + x, "critical-reachable-cve", []string{x, "y"}, x}}}
		reason := "because " + x
		y, err := a.YAML(reason, time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Errorf("%q: %v", x, err)
			continue
		}
		file := filepath.Join(t.TempDir(), "p.yaml")
		if err := os.WriteFile(file, []byte("extends: builtin\nexceptions:\n"+y), 0o600); err != nil {
			t.Fatal(err)
		}
		pol, err := policy.Load(file)
		want := []policy.Exception{{Component: "pkg:npm/" + x + "@1", Finding: "GHSA-" + x, Rule: "critical-reachable-cve", Known: []string{x, "y"}, Reason: reason, Expires: "2027-03-01"}}
		if err != nil || !reflect.DeepEqual(pol.Exceptions, want) {
			t.Errorf("%q: %v %+v\n%s", x, err, pol, y)
		}
	}
}

func TestAcceptable(t *testing.T) {
	const p = "pkg:npm/a@1.0.0"
	critical := func(id string, kev bool, aliases ...string) *model.Finding {
		return &model.Finding{ID: id, Kind: model.KindVulnerability, Component: p, Title: id, Severity: model.SevCritical,
			Vuln: &model.Vulnerability{ID: id, KEV: kev, Aliases: aliases}}
	}
	broken := &model.Finding{ID: "SSCA-HASH-MISMATCH", Kind: model.KindIntegrity, Component: p}
	signal := func(names ...string) *model.Score {
		s := &model.Score{PURL: p, CRS: 80, V: 0.9, M: 0.1}
		for _, n := range names {
			s.Signals = append(s.Signals, model.Signal{Name: n, Value: 0.4})
		}
		return s
	}
	const cve, band = "critical-reachable-cve", "band-critical"
	for name, tc := range map[string]struct {
		purl     string
		findings []*model.Finding
		score    *model.Score
		rules    []string // of the violations: "rule finding"
		want     string   // accepted rules
	}{
		"a vulnerability":               {p, []*model.Finding{critical("G-1", false)}, signal(), []string{cve + " G-1"}, cve},
		"with a high score":             {p, []*model.Finding{critical("G-1", false)}, signal(), []string{band, cve + " G-1"}, band + " " + cve},
		"high score alone":              {p, nil, signal("deprecated", "install_script"), []string{band}, band},
		"signs of a malicious release":  {p, nil, signal("publisher_changed"), []string{band}, ""},
		"no vulnerability in the score": {p, nil, &model.Score{PURL: p, M: 0.9}, []string{band}, ""},
		"score of a malicious release":  {p, nil, &model.Score{PURL: p, V: 0.9, Override: "known malicious (MAL-1)"}, []string{band}, ""},
		"exploited":                     {p, []*model.Finding{critical("G-1", true), critical("G-2", false)}, signal(), []string{band, "exploited-in-runtime G-1", cve + " G-1", cve + " G-2"}, ""},
		"exploited, no rule":            {p, []*model.Finding{critical("G-1", true), critical("G-2", false)}, signal(), []string{cve + " G-2"}, ""},
		"malicious by an alias":         {p, []*model.Finding{critical("G-1", false, "MAL-1")}, signal(), []string{cve + " G-1"}, ""},
		"another hash":                  {p, []*model.Finding{critical("G-1", false), broken}, signal(), []string{cve + " G-1", "integrity-failure SSCA-HASH-MISMATCH"}, ""},
		"no version":                    {"pkg:npm/%40s/a", nil, signal(), []string{band}, ""},
		"finding is not in the report":  {p, nil, signal(), []string{cve + " G-1"}, ""},
		"rule of the project":           {p, []*model.Finding{critical("G-1", false)}, signal(), []string{"my-rule G-1"}, ""},
	} {
		r := &Report{Findings: tc.findings, Scores: []*model.Score{tc.score}}
		for _, x := range tc.rules {
			rule, id, _ := strings.Cut(x, " ")
			r.Decision.Violations = append(r.Decision.Violations, policy.Violation{Rule: rule, Component: tc.purl, Finding: id})
		}
		items, left := r.acceptable()
		var got []string
		for _, i := range items {
			got = append(got, i.Rule)
		}
		if strings.Join(got, " ") != tc.want || len(items)+len(left) != len(tc.rules) {
			t.Errorf("%s: accepted %q, want %q, %d left of %d", name, got, tc.want, len(left), len(tc.rules))
		}
	}
}
