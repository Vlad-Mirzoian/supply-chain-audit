package vuln

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// ---------------------------------------------------------------- VEX

// Statement is one normalised VEX statement.
type Statement struct {
	Vulnerability string
	// Aliases are further identifiers of the vulnerability (OpenVEX
	// vulnerability.aliases); the statement matches a finding through any of
	// them.
	Aliases  []string
	Products []string // purls (or CycloneDX bom-refs)
	// Subcomponents are the components of a product that the statement is
	// about (OpenVEX); when present, they are matched instead of Products.
	Subcomponents []string
	Status        string // not_affected, affected, fixed, under_investigation
	Justification string
	Source        string
	// Time is when the statement was made (statement timestamp, else the
	// document timestamp; zero when the document gives none). Seq is the
	// position among all loaded statements. The latest statement about a
	// vulnerability in a component decides its status.
	Time time.Time
	Seq  int
	// InProject marks a document that the project itself names, in the policy
	// that the scan found in it.
	InProject bool
}

// suppresses reports whether the statement takes a finding out of the verdict.
func (s Statement) suppresses() bool { return s.Status == "not_affected" || s.Status == "fixed" }

// VEX status values (OpenVEX) and the justification labels of the two
// formats. A not_affected statement must give a justification or an impact
// statement (OpenVEX 0.2.0) or, in CycloneDX, a justification or detail.
var (
	vexStatuses = map[string]bool{"not_affected": true, "affected": true, "fixed": true, "under_investigation": true}

	openVEXJustifications = map[string]bool{
		"component_not_present": true, "vulnerable_code_not_present": true,
		"vulnerable_code_not_in_execute_path":               true,
		"vulnerable_code_cannot_be_controlled_by_adversary": true,
		"inline_mitigations_already_exist":                  true,
	}

	cdxStates = map[string]string{
		"not_affected": "not_affected", "false_positive": "not_affected",
		"resolved": "fixed", "resolved_with_pedigree": "fixed",
		"exploitable": "affected", "in_triage": "under_investigation",
	}
	cdxJustifications = map[string]bool{
		"code_not_present": true, "code_not_reachable": true, "requires_configuration": true,
		"requires_dependency": true, "requires_environment": true, "protected_by_compiler": true,
		"protected_at_runtime": true, "protected_at_perimeter": true, "protected_by_mitigating_control": true,
	}
)

// parseVEXTime reads an optional RFC 3339 timestamp.
func parseVEXTime(s, what string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: invalid timestamp %q", what, s)
	}
	return t, nil
}

// LoadVEX reads OpenVEX or CycloneDX VEX documents: those that the person names
// and those that the project names. A document is rejected
// (the caller treats this as a usage error) when a statement names no
// product, since applying it to every component would suppress the
// vulnerability everywhere; when a status is missing or unknown; when a
// not_affected statement gives no reason or an unknown justification label;
// and when a timestamp cannot be read.
func LoadVEX(paths, project []string) ([]Statement, error) {
	var out []Statement
	for i, p := range slices.Concat(paths, project) {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var probe map[string]any
		if err := json.Unmarshal(b, &probe); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		load := loadCycloneDXVEX
		if _, ok := probe["statements"]; ok {
			load = loadOpenVEX
		}
		sts, err := load(b, p)
		if err != nil {
			return nil, err
		}
		for _, st := range sts {
			st.Seq, st.InProject = len(out), i >= len(paths)
			out = append(out, st)
		}
	}
	return out, nil
}

type openVEXDoc struct {
	Timestamp  string             `json:"timestamp"`
	Statements []openVEXStatement `json:"statements"`
}

type openVEXStatement struct {
	Vulnerability struct {
		Name    string   `json:"name"`
		ID      string   `json:"@id"`
		Aliases []string `json:"aliases"`
	} `json:"vulnerability"`
	Products []struct {
		openVEXProduct
		Subcomponents []openVEXProduct `json:"subcomponents"`
	} `json:"products"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
	Impact        string `json:"impact_statement"`
	Timestamp     string `json:"timestamp"`
}

type openVEXProduct struct {
	ID          string `json:"@id"`
	Identifiers struct {
		PURL string `json:"purl"`
	} `json:"identifiers"`
}

func (p openVEXProduct) ref() string {
	return cmp.Or(p.Identifiers.PURL, p.ID)
}

func loadOpenVEX(b []byte, file string) ([]Statement, error) {
	var doc openVEXDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	docTime, err := parseVEXTime(doc.Timestamp, file)
	if err != nil {
		return nil, err
	}
	var out []Statement
	for i, s := range doc.Statements {
		st := Statement{Vulnerability: cmp.Or(s.Vulnerability.Name, s.Vulnerability.ID), Aliases: s.Vulnerability.Aliases,
			Status: s.Status, Justification: cmp.Or(s.Justification, s.Impact), Source: file, Time: docTime}
		where := fmt.Sprintf("%s: statement %d (%s)", file, i+1, st.Vulnerability)
		if st.Vulnerability == "" && len(st.Aliases) == 0 {
			return nil, fmt.Errorf("%s names no vulnerability", where)
		}
		if st.Time, err = latestTime(docTime, where, s.Timestamp); err != nil {
			return nil, err
		}
		if err := s.checkStatus(where); err != nil {
			return nil, err
		}
		for _, p := range s.Products {
			st.Products = append(st.Products, p.ref())
			for _, sc := range p.Subcomponents {
				st.Subcomponents = append(st.Subcomponents, sc.ref())
			}
		}
		if len(st.Products) == 0 {
			return nil, fmt.Errorf("%s names no product", where)
		}
		out = append(out, st)
	}
	return out, nil
}

// checkStatus checks the status and the reason of a not_affected statement.
func (s openVEXStatement) checkStatus(where string) error {
	switch {
	case s.Status == "":
		return fmt.Errorf("%s has no status", where)
	case !vexStatuses[s.Status]:
		return fmt.Errorf("%s has unknown status %q (want not_affected, affected, fixed or under_investigation)", where, s.Status)
	case s.Status != "not_affected":
		return nil
	case s.Justification == "" && strings.TrimSpace(s.Impact) == "":
		return fmt.Errorf("%s: not_affected needs a justification or an impact_statement", where)
	case s.Justification != "" && !openVEXJustifications[s.Justification]:
		return fmt.Errorf("%s has unknown justification %q", where, s.Justification)
	}
	return nil
}

// latestTime returns the time of a statement: the last of the given times
// that is set, else the time of the document.
func latestTime(doc time.Time, where string, times ...string) (time.Time, error) {
	for _, s := range times {
		if s == "" {
			continue
		}
		t, err := parseVEXTime(s, where)
		if err != nil {
			return t, err
		}
		doc = t
	}
	return doc, nil
}

type cdxVEXDoc struct {
	Metadata struct {
		Timestamp string `json:"timestamp"`
	} `json:"metadata"`
	Vulnerabilities []struct {
		ID       string       `json:"id"`
		Updated  string       `json:"updated"`
		Analysis *cdxAnalysis `json:"analysis"`
		Affects  []struct {
			Ref string `json:"ref"`
		} `json:"affects"`
	} `json:"vulnerabilities"`
}

type cdxAnalysis struct {
	State         string `json:"state"`
	Justification string `json:"justification"`
	Detail        string `json:"detail"`
	LastUpdated   string `json:"lastUpdated"`
}

func loadCycloneDXVEX(b []byte, file string) ([]Statement, error) {
	var doc cdxVEXDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	docTime, err := parseVEXTime(doc.Metadata.Timestamp, file)
	if err != nil {
		return nil, err
	}
	var out []Statement
	for _, v := range doc.Vulnerabilities {
		// a vulnerability without an analysis (as listed by a scanner in a
		// BOM) states nothing about exploitability
		if v.Analysis == nil {
			continue
		}
		where := fmt.Sprintf("%s: vulnerability %s", file, v.ID)
		st := Statement{Vulnerability: v.ID, Source: file}
		if st.Status, st.Justification, err = v.Analysis.status(where); err != nil {
			return nil, err
		}
		if st.Time, err = latestTime(docTime, where, v.Updated, v.Analysis.LastUpdated); err != nil {
			return nil, err
		}
		for _, a := range v.Affects {
			st.Products = append(st.Products, a.Ref)
		}
		if len(st.Products) == 0 {
			return nil, fmt.Errorf("%s has no affects", where)
		}
		out = append(out, st)
	}
	return out, nil
}

// status translates the analysis state into an OpenVEX status and returns the
// reason with it.
func (a cdxAnalysis) status(where string) (status, justification string, err error) {
	status, ok := cdxStates[a.State]
	switch {
	case a.State == "":
		return "", "", fmt.Errorf("%s: analysis has no state", where)
	case !ok:
		return "", "", fmt.Errorf("%s has unknown analysis state %q", where, a.State)
	case a.Justification != "" && !cdxJustifications[a.Justification]:
		return "", "", fmt.Errorf("%s has unknown justification %q", where, a.Justification)
	case a.Justification != "":
		return status, a.Justification, nil
	case a.State == "false_positive":
		return status, "false_positive", nil
	case a.State == "not_affected" && strings.TrimSpace(a.Detail) == "":
		return "", "", fmt.Errorf("%s: not_affected needs a justification or a detail", where)
	case a.State == "not_affected":
		return status, a.Detail, nil
	}
	return status, "", nil
}

func stripQualifiers(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		return p[:i]
	}
	return p
}

// purlMatches reports whether a purl (or bom-ref) of a VEX statement denotes
// the component. A purl without a version covers every version.
func purlMatches(ref, comp string) bool {
	norm := func(s string) string { return strings.ReplaceAll(stripQualifiers(s), "%40", "@") }
	r, c := norm(ref), norm(comp)
	if r == c || strings.HasSuffix(r, "/"+strings.TrimPrefix(c, "pkg:")) {
		return true
	}
	if strings.HasPrefix(r, "pkg:") && !strings.Contains(r[strings.LastIndex(r, "/")+1:], "@") {
		return strings.HasPrefix(c, r+"@")
	}
	return false
}

// matches reports whether the statement is about this vulnerability (any of
// its identifiers) in this component.
func (s Statement) matches(ids []string, comp string) bool {
	hitID := containsStr(ids, s.Vulnerability)
	for _, a := range s.Aliases {
		hitID = hitID || containsStr(ids, a)
	}
	if !hitID {
		return false
	}
	targets := s.Products
	if len(s.Subcomponents) > 0 {
		targets = s.Subcomponents
	}
	for _, p := range targets {
		if purlMatches(p, comp) {
			return true
		}
	}
	return false
}

// later reports whether s was made after t: by time, and in document order
// (files in the order given, statements in the order written) when the times
// are equal or missing.
func (s Statement) later(t Statement) bool {
	if !s.Time.Equal(t.Time) {
		return s.Time.After(t.Time)
	}
	return s.Seq > t.Seq
}

// ApplyVEX gives every vulnerability finding the status of the latest VEX
// statement about it, so that a later affected or under_investigation
// statement revokes an earlier not_affected one. Findings whose latest status
// is not_affected or fixed are suppressed; they stay in the report with their
// justification. It returns the number of suppressed findings.
//
// A document that the project itself names cannot suppress a vulnerability of
// the CISA KEV list, because a pull request could bring the dependency and the
// statement together. notes names what was not applied for this reason.
func ApplyVEX(findings []*model.Finding, stmts []Statement) (n int, notes []string) {
	for _, f := range findings {
		if f.Vuln == nil || f.Kind != model.KindVulnerability {
			continue
		}
		ids := append([]string{f.Vuln.ID}, f.Vuln.Aliases...)
		var best, refused *Statement
		for i := range stmts {
			to := &best
			if f.Vuln.KEV && stmts[i].InProject && stmts[i].suppresses() {
				to = &refused
			}
			if stmts[i].matches(ids, f.Component) && (*to == nil || stmts[i].later(**to)) {
				*to = &stmts[i]
			}
		}
		if best != nil {
			f.Vuln.VEXStatus = best.Status
		}
		if best == nil || !best.suppresses() {
			if refused != nil && (best == nil || refused.later(*best)) {
				f.Reason = fmt.Sprintf("VEX %s from %s is not applied: the vulnerability is used in attacks (CISA KEV) and the project itself names the document", refused.Status, refused.Source)
				notes = append(notes, fmt.Sprintf("%s in %s: %s; --vex, --policy or an exception with a date can accept it", f.ID, f.Component, f.Reason))
			}
			continue
		}
		f.Suppressed = true
		f.Vuln.VEXJustification = best.Justification
		f.Reason = "VEX " + best.Status + " (" + best.Justification + ") from " + best.Source
		n++
	}
	return n, notes
}
