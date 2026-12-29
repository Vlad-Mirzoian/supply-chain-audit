package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

// Overview is the result of a scan of all projects in a repository (ssca scan
// --recursive). Its verdict is the worst one of the projects.
type Overview struct {
	Tool        string           `json:"tool"`
	Version     string           `json:"version"`
	Started     time.Time        `json:"started"`
	EvaluatedAt time.Time        `json:"evaluated_at"`
	DurationSec float64          `json:"duration_seconds"`
	Dir         string           `json:"dir"`
	Policy      PolicyInfo       `json:"policy"`
	Verdict     string           `json:"verdict"`
	ExitCode    int              `json:"exit_code"`
	Projects    []*ProjectReport `json:"projects"`
	// LeftOut lists the projects that coverage_ignore of the policy leaves out.
	LeftOut []LeftOut `json:"left_out,omitempty"`
	// Empty lists the folders with a manifest that names no dependencies.
	Empty []string `json:"no_dependencies,omitempty"`
	Notes []string `json:"notes,omitempty"`
}

// ProjectReport is the result of one project in the overview.
type ProjectReport struct {
	Path       string `json:"path"` // folder in the repository, "." for its root
	Root       string `json:"root"`
	Ecosystem  string `json:"ecosystem,omitempty"`
	Verdict    string `json:"verdict"`
	ExitCode   int    `json:"exit_code"`
	Components int    `json:"components"`
	Violations int    `json:"violations"`
	Warnings   int    `json:"warnings"`
	// Reports is the folder with the full reports of the project, relative to
	// the overview.
	Reports string  `json:"reports"`
	Report  *Report `json:"-"`
}

// LeftOut is a project that was not scanned because the policy says so.
type LeftOut struct {
	Path      string `json:"path"`
	Ecosystem string `json:"ecosystem"`
	Pattern   string `json:"ignored_by"`
}

const (
	overviewJSON = "repository.json"
	// ProjectsDir is the folder of the output directory that holds the reports
	// of the single projects, laid out like the repository.
	ProjectsDir = "projects"
)

// Add adds the report of the project in a folder of the repository.
func (o *Overview) Add(folder string, r *Report) {
	o.Projects = append(o.Projects, &ProjectReport{Path: folder, Root: r.Project.Root, Ecosystem: r.Project.Ecosystem,
		Verdict: r.Decision.Verdict, ExitCode: r.Decision.ExitCode, Components: r.Stats.Components,
		Violations: len(r.Decision.Violations), Warnings: len(r.Decision.Warnings), Reports: path.Join(ProjectsDir, folder), Report: r})
	// a violation (1) is worse than an incomplete analysis (2), as in the scan
	// of a single project
	if o.Verdict == "" || o.ExitCode == 0 || r.Decision.ExitCode == 1 {
		o.Verdict, o.ExitCode = r.Decision.Verdict, r.Decision.ExitCode
	}
}

// violations returns the violations of all projects as rows. Violations that
// differ only in the component are one row if they occur in the same projects.
func (o *Overview) violations() []*row {
	type key struct{ rule, place, finding, message string }
	var order []key
	first, in := map[key]policy.Violation{}, map[key][]string{}
	for _, p := range o.Projects {
		for _, v := range p.Report.Decision.Violations {
			k := key{ruleName(v), place(v.Component, v.File, v.Line), v.Finding, v.Message}
			if _, ok := first[k]; !ok {
				first[k] = v
				order = append(order, k)
			}
			if !slices.Contains(in[k], p.Path) {
				in[k] = append(in[k], p.Path)
			}
		}
	}
	var out []*row
	at := map[key]*row{}
	for _, k := range order {
		same := key{k.rule, strings.Join(in[k], "\n"), k.finding, k.message}
		g := at[same]
		if g == nil {
			g = &row{Violation: first[k], Projects: firstOf(in[k], 3)}
			at[same] = g
			out = append(out, g)
		}
		g.add(k.place)
	}
	return out
}

// gap is what is missing in the analysis of a project.
type gap struct{ Project, Reason string }

func (o *Overview) gaps() []gap {
	var out []gap
	for _, p := range o.Projects {
		for _, s := range CompactIncomplete(p.Report.Incomplete, 3) {
			out = append(out, gap{p.Path, s})
		}
	}
	return out
}

// uncovered returns the lockfiles that no project reads; the scan of the
// repository itself, the first project, lists them.
func (o *Overview) uncovered() ([]Uncovered, string) {
	if len(o.Projects) == 0 {
		return nil, ""
	}
	return o.Projects[0].Report.uncovered()
}

func (o *Overview) remainingLine() string {
	var all []*Report
	for _, p := range o.Projects {
		all = append(all, p.Report)
	}
	return remainingLine(all...)
}

// intro says what was scanned.
func (o *Overview) intro() string {
	n := 0
	for _, p := range o.Projects {
		n += p.Components
	}
	s := fmt.Sprintf("%d %s with %d %s, scanned in %.1f s.", len(o.Projects), plural(len(o.Projects), "project", "projects"),
		n, plural(n, "component", "components"), o.DurationSec)
	if len(o.Projects) > 1 {
		s += " The verdict is the worst one of the projects."
	}
	return s
}

// remarks are the sentences about what was not scanned and the notes.
func (o *Overview) remarks() []string {
	var out []string
	if len(o.LeftOut) > 0 {
		var where, by []string
		for _, l := range o.LeftOut {
			if !slices.Contains(where, l.Path) {
				where = append(where, l.Path)
			}
			if !slices.Contains(by, l.Pattern) {
				by = append(by, l.Pattern)
			}
		}
		out = append(out, fmt.Sprintf("Left out by the policy (coverage_ignore: %s): %d %s (%s).", strings.Join(by, ", "),
			len(where), plural(len(where), "project", "projects"), firstOf(where, 5)))
	}
	if n := len(o.Empty); n > 0 {
		out = append(out, fmt.Sprintf("%d %s without dependencies: %s.", n, plural(n, "manifest", "manifests"), firstOf(o.Empty, 5)))
	}
	return append(out, o.Notes...)
}

const (
	headProjects = "Projects"
	headGaps     = "Why the analysis is incomplete"
	// violationRows and gapRows limit the tables of summary.md, which GitHub
	// shows in the summary of a job.
	violationRows, gapRows = 50, 30
)

// Markdown renders the summary of the repository. If there is only one project,
// it is the summary of that project, which says more.
func (o *Overview) Markdown() string {
	var b strings.Builder
	if len(o.Projects) == 1 {
		b.WriteString(o.Projects[0].Report.Markdown())
		for _, s := range o.remarks() {
			b.WriteString("\n" + esc(s) + "\n")
		}
		return Printable(b.String())
	}
	fmt.Fprintf(&b, "## %s ssca supply-chain audit: %s\n\n%s\n\nPolicy: %s.\n", icons[o.Verdict], o.Verdict, o.intro(), o.Policy.Describe())
	b.WriteString("\n### " + headProjects + "\n\n| Folder | Ecosystem | Components | Verdict | Violations | Warnings |\n|---|---|---|---|---|---|\n")
	for _, p := range o.Projects {
		fmt.Fprintf(&b, "| %s | %s | %d | %s %s | %d | %d |\n", code(p.Path), esc(p.Ecosystem), p.Components, icons[p.Verdict], p.Verdict, p.Violations, p.Warnings)
	}
	b.WriteString("\nThe full reports of a project are in the folder " + code(ProjectsDir+"/FOLDER") + " of the output directory.\n")
	if vs := o.violations(); len(vs) > 0 {
		b.WriteString("\n### " + headViolations + "\n\n| Rule | Component / file | Finding | Message | Projects |\n|---|---|---|---|---|\n")
		for i, v := range vs {
			if i == violationRows {
				fmt.Fprintf(&b, "| … %d more | | | | |\n", len(vs)-violationRows)
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", esc(ruleName(v.Violation)), v.Places.markdown(), esc(v.Finding), esc(v.Message), esc(v.Projects))
		}
	}
	if s := o.remainingLine(); s != "" {
		b.WriteString("\n" + s + "\n")
	}
	open, ignored := o.uncovered()
	b.WriteString(uncoveredMarkdown(open, ignored))
	if gs := o.gaps(); len(gs) > 0 {
		b.WriteString("\n### " + headGaps + "\n\n| Project | Reason |\n|---|---|\n")
		for i, g := range gs {
			if i == gapRows {
				fmt.Fprintf(&b, "| … %d more | |\n", len(gs)-gapRows)
				break
			}
			fmt.Fprintf(&b, "| %s | %s |\n", code(g.Project), esc(g.Reason))
		}
	}
	for _, s := range o.remarks() {
		b.WriteString("\n" + esc(s) + "\n")
	}
	return Printable(b.String())
}

var overviewPage = template.Must(template.New("o").Funcs(template.FuncMap{"rule": func(v *row) string { return ruleName(v.Violation) }}).
	Parse(placesHTML + `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>ssca report: {{.Verdict}}</title>
` + pageStyle + `</head><body>
<h1>ssca supply-chain audit: {{.Verdict}}</h1>
<p>{{.Intro}}</p>
<p>Policy: {{.Policy.Describe}}.</p>
<h2>{{.HeadProjects}}</h2><table><tr><th>Folder</th><th>Ecosystem</th><th>Components</th><th>Verdict</th><th>Violations</th><th>Warnings</th></tr>
{{range .Projects}}<tr><td><a href="{{.Reports}}/report.html">{{.Path}}</a></td><td>{{.Ecosystem}}</td><td>{{.Components}}</td><td>{{.Verdict}}</td><td>{{.Violations}}</td><td>{{.Warnings}}</td></tr>
{{end}}</table>
{{with .AllViolations}}<h2>{{$.HeadViolations}}</h2><table><tr><th>Rule</th><th>Component / file</th><th>Finding</th><th>Message</th><th>Projects</th></tr>
{{range .}}<tr><td>{{rule .}}</td><td>{{template "places" .Places}}</td><td>{{.Finding}}</td><td>{{.Message}}</td><td>{{.Projects}}</td></tr>
{{end}}</table>{{end}}
{{with .RemainingLine}}<p>{{.}}</p>{{end}}
{{with .NotCovered}}<h2>{{printf $.HeadUncovered (len .)}}</h2><p>{{$.UncoveredNote}}</p><table><tr><th>File</th><th>Package manager</th><th>Why</th></tr>
{{range .}}<tr><td>{{.File}}</td><td>{{.Tool}}</td><td>{{.Reason}}</td></tr>
{{end}}</table>{{end}}
{{with .IgnoredNote}}<p>{{.}}</p>{{end}}
{{with .Gaps}}<h2>{{$.HeadGaps}}</h2><table><tr><th>Project</th><th>Reason</th></tr>
{{range .}}<tr><td>{{.Project}}</td><td>{{.Reason}}</td></tr>
{{end}}</table>{{end}}
{{range .Remarks}}<p>{{.}}</p>
{{end}}</body></html>`))

// HTML renders the summary as a page that links to the reports of the
// projects.
func (o *Overview) HTML() ([]byte, error) {
	open, ignored := o.uncovered()
	var b bytes.Buffer
	err := overviewPage.Execute(&b, struct {
		*Overview
		Intro, HeadProjects, HeadViolations, HeadUncovered, UncoveredNote, HeadGaps, IgnoredNote string
		AllViolations                                                                            []*row
		NotCovered                                                                               []Uncovered
		Gaps                                                                                     []gap
		Remarks                                                                                  []string
		RemainingLine                                                                            string
	}{o, o.intro(), headProjects, headViolations, headUncovered, uncoveredNote, headGaps, ignored, o.violations(), open, o.gaps(), o.remarks(), o.remainingLine()})
	return []byte(Printable(b.String())), err
}

// SARIF renders the findings of all projects in one run, with paths relative
// to the repository.
func (o *Overview) SARIF() ([]byte, error) {
	l := newSARIF()
	for _, p := range o.Projects {
		l.add(p.Report, p.Path)
	}
	return l.render(o.Version)
}

// Evidence writes the overview to dir after the reports of the projects have
// been written to its folder ProjectsDir; the manifest covers theirs.
func (o *Overview) Evidence(dir string, created time.Time) error {
	files := map[string][]byte{"summary.md": []byte(o.Markdown())}
	var err error
	if files[overviewJSON], err = json.MarshalIndent(o, "", "  "); err != nil {
		return fmt.Errorf("%s: %w", overviewJSON, err)
	}
	if files["findings.sarif"], err = o.SARIF(); err != nil {
		return fmt.Errorf("findings.sarif: %w", err)
	}
	if files["report.html"], err = o.HTML(); err != nil {
		return fmt.Errorf("report.html: %w", err)
	}
	hashes := map[string]string{}
	for _, p := range o.Projects {
		m := path.Join(p.Reports, "manifest.json")
		hashes[m] = HashFile(filepath.Join(dir, filepath.FromSlash(m)))
	}
	return writeEvidence(dir, files, map[string]any{"tool": o.Tool, "version": o.Version, "created": created.UTC().Format(time.RFC3339),
		"verdict": o.Verdict, "policy": o.Policy}, hashes)
}

// ClearProjects removes the project reports that an earlier run with
// --recursive left in dir: the files that ssca writes and the folders that are
// empty without them, nothing else.
func ClearProjects(dir string) error {
	top := filepath.Join(dir, ProjectsDir)
	var folders []string
	err := filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			folders = append(folders, p)
		case slices.Contains(EvidenceFiles, d.Name()):
			return os.Remove(p)
		}
		return nil
	})
	if os.IsNotExist(err) {
		return nil
	}
	for _, f := range slices.Backward(folders) {
		_ = os.Remove(f) // fails if something else is in it
	}
	return err
}
