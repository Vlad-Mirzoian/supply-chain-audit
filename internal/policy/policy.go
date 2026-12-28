// Package policy evaluates the declarative policy file:
// band thresholds, rules written as boolean expressions over findings and
// components, and time-limited exceptions that must carry a reason.
package policy

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/types"
	"github.com/expr-lang/expr/vm"
	"gopkg.in/yaml.v3"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/risk"
)

// Rule is one policy rule.
type Rule struct {
	ID     string `yaml:"id"`
	When   string `yaml:"when"`
	Action string `yaml:"action"` // fail, warn, info
	prog   *vm.Program
	roots  map[string]bool
}

// Exception suppresses a rule result for one component or file until it expires.
type Exception struct {
	Component string `yaml:"component"`
	Finding   string `yaml:"finding"`
	Rule      string `yaml:"rule"`
	File      string `yaml:"file"` // of a CI finding: path of the workflow in the repository
	// Known limits an exception to what was known about the component: it holds
	// while the component has no other vulnerabilities and signs of a malicious
	// release than these (IDs and names of signals). The score alone does not say
	// what it comes from.
	Known   []string `yaml:"known"`
	Reason  string   `yaml:"reason"`
	Expires string   `yaml:"expires"`
}

// Policy is the parsed policy file.
type Policy struct {
	Version int `yaml:"version"`
	// Extends: "builtin" makes the file a change of the built-in policy
	// instead of its replacement: the built-in rules apply except those in
	// Disable, a rule of the file replaces the built-in rule of the same id,
	// and thresholds the file does not set keep their built-in values.
	Extends    string   `yaml:"extends"`
	Disable    []string `yaml:"disable"`
	Ecosystems []string `yaml:"ecosystems"`
	// DataSnapshot requires a sealed data snapshot: "sealed" (any seal) or
	// "sha256:<seal id>" (this one); the run must then be offline on it, and
	// every file it reads is checked against the seal (exit code 4 if not).
	DataSnapshot string `yaml:"data_snapshot"`
	Thresholds   struct {
		FailOnBand         string `yaml:"fail_on_band"`
		WarnOnBand         string `yaml:"warn_on_band"`
		IncompleteAnalysis string `yaml:"incomplete_analysis"`
		// UnpinnedDependencies decides about PyPI dependencies that come
		// from manifests without a lockfile (versions resolved at the run,
		// no hashes pinned by the project): "warn" (default) only warns,
		// "fail" makes the analysis incomplete, as npm without a lockfile.
		UnpinnedDependencies string `yaml:"unpinned_dependencies"`
		// UncoveredLockfiles decides about lockfiles in the project
		// directory that the scan does not read (another folder, an
		// unsupported package manager): "fail" (default) makes the analysis
		// incomplete, "warn" only lists them.
		UncoveredLockfiles string `yaml:"uncovered_lockfiles"`
	} `yaml:"thresholds"`
	// CoverageIgnore names the files and folders whose lockfiles need no scan
	// (examples, test data): paths from the project directory, in which "*"
	// matches within one folder name and "**" any number of folders.
	CoverageIgnore    []string          `yaml:"coverage_ignore"`
	Rules             []*Rule           `yaml:"rules"`
	Exceptions        []Exception       `yaml:"exceptions"`
	Weights           risk.Weights      `yaml:"weights"`
	Internal          risk.Internal     `yaml:"internal"`
	RequireProvenance map[string]string `yaml:"require_provenance"`
	// TrustedBuilders are the SLSA builder IDs whose provenance is accepted
	// (an entry ending in "/" is a prefix); empty means the GitHub-hosted
	// and GitLab.com runners.
	TrustedBuilders []string `yaml:"trusted_builders"`
	// Registries are npm registry mirrors (URL prefixes) that serve the
	// packages of the public registry; lockfile entries downloaded from them
	// are not reported as coming from outside the registry.
	Registries   []string `yaml:"registries"`
	VEX          []string `yaml:"vex"`
	Reachability bool     `yaml:"reachability"`
	Provenance   *bool    `yaml:"verify_provenance"`
	// DevHeuristics (default true) collects registry metadata and computes
	// the malicious-package indicators for development and test dependencies
	// too; false limits them to the production scopes. Known-malicious
	// versions and lockfile integrity are checked in every scope regardless.
	DevHeuristics *bool `yaml:"dev_heuristics"`
	baseline      []*Rule
}

// Baseline holds the rules that every policy applies, whatever its file
// says. The policy file is part of the project, so the pull request that adds
// a known-malicious or tampered package can also remove the rule that would
// stop it. A policy can still accept one result with an exception, which
// needs a reason and an expiry date and is listed in the report. A baseline
// rule adds a violation only for a finding that no rule of the policy failed
// or excepted, so a policy that keeps these rules (the built-in one does) is
// evaluated as before.
const Baseline = `- id: known-malicious
  when: vuln.id startswith 'MAL-'
  action: fail
- id: integrity-failure
  when: finding.kind == 'integrity' or finding.rule == 'provenance-invalid'
  action: fail
- id: exploited-in-runtime
  when: vuln.kev == true and component.production and not vuln.suppressed
  action: fail
`

// Default is used when no policy file is given. It contains the rules of
// the example policy of the thesis (thresholds, known-malicious,
// exploited-in-runtime, provenance-regression, provenance-missing, cooldown,
// unpinned-ci-action) and nine more: critical-reachable-cve,
// integrity-failure, unsigned-artifact, dependency-confusion, critical-ci-finding
// (fail), lockfile-notes, untrusted-builder, provenance-unavailable and
// serious-ci-finding (warn).
const Default = `thresholds:
  fail_on_band: critical
  warn_on_band: high
  incomplete_analysis: fail
  uncovered_lockfiles: fail
rules:
  - id: known-malicious
    when: vuln.id startswith 'MAL-'
    action: fail
  - id: exploited-in-runtime
    when: vuln.kev == true and component.production and not vuln.suppressed
    action: fail
  - id: critical-reachable-cve
    when: vuln.severity == 'critical' and vuln.reachable != 'no' and component.production and not vuln.suppressed
    action: fail
  - id: integrity-failure
    when: finding.kind == 'integrity' or finding.rule == 'provenance-invalid'
    action: fail
  - id: lockfile-notes
    when: finding.rule == 'lockfile-mirror' or finding.rule == 'version-not-found' or finding.rule == 'unknown-hash'
    action: warn
  - id: unsigned-artifact
    when: finding.rule == 'unsigned-artifact' or finding.rule == 'unexpected-source'
    action: fail
  - id: untrusted-builder
    when: finding.rule == 'untrusted-builder'
    action: warn
  - id: provenance-unavailable
    when: finding.rule == 'provenance-unavailable'
    action: warn
  - id: dependency-confusion
    when: signals.dependency_confusion == true
    action: fail
  - id: provenance-regression
    when: signals.provenance_regression == true and (signals.publisher_changed == true or signals.install_script_added == true or signals.young_new_dependency == true)
    action: fail
  - id: provenance-missing
    when: signals.provenance_regression == true and signals.publisher_changed != true and signals.install_script_added != true and signals.young_new_dependency != true
    action: warn
  - id: cooldown
    when: component.release_age_days < 7
    action: warn
  - id: unpinned-ci-action
    when: ci.action_ref_type != 'sha'
    action: warn
  - id: critical-ci-finding
    when: finding.kind == 'ci' and finding.severity == 'critical'
    action: fail
  - id: serious-ci-finding
    when: finding.kind == 'ci' and finding.severity == 'high' and not (finding.rule startswith 'unpinned-')
    action: warn
`

var (
	rootRe = regexp.MustCompile(`\b(vuln|component|signals|signal_values|ci|finding)\b`)
	// refRe marks rules about references: they apply only to the CI findings
	// that concern an action, image, included file or component reference
	// (unpinned-action; unpinned-image and unpinned-include on GitLab)
	refRe = regexp.MustCompile(`\bci\.action_ref_type\b`)
	// string literals of a condition; a root name inside one ("... contains
	// 'vuln'") does not make the rule depend on that context
	literalRe = regexp.MustCompile(`'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"`)
)

// rootsOf returns the contexts a condition reads.
func rootsOf(cond string) map[string]bool {
	code := literalRe.ReplaceAllString(cond, "''")
	roots := map[string]bool{}
	for _, m := range rootRe.FindAllString(code, -1) {
		roots[m] = true
	}
	if refRe.MatchString(code) {
		roots[actionRef] = true
	}
	return roots
}

// actionRef is the pseudo-context of the findings that carry an action
// reference type.
const actionRef = "ci.action_ref_type"

// Schema lists every field a rule condition may reference, with its type. It
// must be kept in step with the environments built in Evaluate. Conditions are
// type-checked against it, so that a misspelt field is a load error instead of
// a rule that silently never fires.
func Schema() types.Map {
	sig, val := types.Map{"typosquat": types.Bool}, types.Map{"typosquat": types.Float64}
	for name := range risk.DefaultWeights().Signals {
		sig[name], val[name] = types.Bool, types.Float64
	}
	return types.Map{
		"finding": types.Map{"id": types.String, "kind": types.String, "rule": types.String,
			"severity": types.String, "title": types.String, "suppressed": types.Bool},
		"component": types.Map{"purl": types.String, "name": types.String, "ecosystem": types.String,
			"version": types.String, "scope": types.String, "production": types.Bool, "direct": types.Bool, "depth": types.Int,
			"release_age_days": types.Float64, "crs": types.Float64, "band": types.String, "subtree_risk": types.Float64,
			"hash_check": types.String},
		"vuln": types.Map{"id": types.String, "aliases": types.Array(types.String), "cvss": types.Float64,
			"epss": types.Float64, "kev": types.Bool, "severity": types.String, "reachable": types.String,
			"suppressed": types.Bool, "fixed": types.Bool},
		"ci":            types.Map{"rule": types.String, "action_ref_type": types.String, "file": types.String},
		"signals":       sig,
		"signal_values": val,
	}
}

// Load reads a policy file; an empty path loads the default policy.
func Load(path string) (*Policy, error) {
	src := []byte(Default)
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		src = b
	}
	p, err := decode(src)
	if err != nil {
		return nil, err
	}
	if p.Extends != "" || len(p.Disable) > 0 {
		if err := p.inherit(); err != nil {
			return nil, err
		}
	}
	for _, check := range []func() error{p.checkThresholds, p.checkSources, p.checkWeights} {
		if err := check(); err != nil {
			return nil, err
		}
	}
	p.setDefaults()
	if err := compileRules(p.Rules); err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal([]byte(Baseline), &p.baseline); err != nil {
		return nil, fmt.Errorf("baseline policy: %w", err)
	}
	if err := compileRules(p.baseline); err != nil {
		return nil, fmt.Errorf("baseline %w", err)
	}
	if err := p.checkExceptions(); err != nil {
		return nil, err
	}
	// VEX documents named by a policy file are resolved relative to that
	// file, so that the policy works whatever the working directory is
	// (a discovered .ssca/policy.yaml names .ssca/vex/x.json as vex/x.json)
	if path != "" {
		for i, v := range p.VEX {
			if !filepath.IsAbs(v) {
				p.VEX[i] = filepath.Join(filepath.Dir(path), v)
			}
		}
	}
	return p, nil
}

func (p *Policy) checkThresholds() error {
	t := &p.Thresholds
	for _, x := range []struct {
		key  string
		band *string
	}{{"fail_on_band", &t.FailOnBand}, {"warn_on_band", &t.WarnOnBand}} {
		// "none" switches the band rule off, also against an inherited value
		if *x.band == "none" {
			*x.band = ""
		}
		if *x.band != "" && model.SeverityRank(*x.band) == 0 {
			return fmt.Errorf("policy: thresholds.%s: unknown band %q (critical, high, medium, low or none)", x.key, *x.band)
		}
	}
	if d := p.DataSnapshot; d != "" && d != "sealed" && !(strings.HasPrefix(d, "sha256:") && len(d) > len("sha256:")) {
		return fmt.Errorf("policy: data_snapshot: unknown value %q (sealed or sha256:<seal id>)", d)
	}
	for _, x := range []struct{ key, value string }{
		{"incomplete_analysis", t.IncompleteAnalysis},
		{"unpinned_dependencies", t.UnpinnedDependencies},
		{"uncovered_lockfiles", t.UncoveredLockfiles},
	} {
		if x.value != "" && x.value != "fail" && x.value != "warn" {
			return fmt.Errorf("policy: thresholds.%s: unknown value %q (fail or warn)", x.key, x.value)
		}
	}
	return nil
}

// checkSources checks the folders that are left out and the mirrors.
func (p *Policy) checkSources() error {
	for _, g := range p.CoverageIgnore {
		if err := checkGlob(g); err != nil {
			return fmt.Errorf("policy: coverage_ignore: %q: %w", g, err)
		}
	}
	for _, r := range p.Registries {
		if u, err := url.Parse(r); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("policy: registries: %q is not an http(s) URL", r)
		}
	}
	return nil
}

func (p *Policy) checkWeights() error {
	def := risk.DefaultWeights()
	for name := range p.Weights.Signals {
		if _, ok := def.Signals[name]; !ok {
			return fmt.Errorf("policy: weights.signals: unknown signal %q", name)
		}
	}
	for name := range p.Weights.Health {
		if _, ok := def.Health[name]; !ok {
			return fmt.Errorf("policy: weights.health: unknown indicator %q", name)
		}
	}
	if p.Weights.SignalMaxAgeDays < 0 {
		return fmt.Errorf("policy: weights.signal_max_age_days: %v is negative", p.Weights.SignalMaxAgeDays)
	}
	return nil
}

// setDefaults fills the values that neither the file nor the policy it
// extends sets.
func (p *Policy) setDefaults() {
	w, def := &p.Weights, risk.DefaultWeights()
	w.HealthFactor = cmp.Or(w.HealthFactor, def.HealthFactor)
	w.TyposquatFactor = cmp.Or(w.TyposquatFactor, def.TyposquatFactor)
	w.CooldownDays = cmp.Or(w.CooldownDays, def.CooldownDays)
	w.SignalMaxAgeDays = cmp.Or(w.SignalMaxAgeDays, def.SignalMaxAgeDays)
	if w.Signals == nil {
		w.Signals = def.Signals
	}
	if w.Health == nil {
		w.Health = def.Health
	}
	t := &p.Thresholds
	t.IncompleteAnalysis = cmp.Or(t.IncompleteAnalysis, "fail")
	t.UnpinnedDependencies = cmp.Or(t.UnpinnedDependencies, "warn")
	t.UncoveredLockfiles = cmp.Or(t.UncoveredLockfiles, "fail")
}

func (p *Policy) checkExceptions() error {
	for _, e := range p.Exceptions {
		if e.File != "" && e.Component != "" {
			return fmt.Errorf("policy: an exception names a component or a file, not both (%s, %s)", e.Component, e.File)
		}
		if len(e.Known) > 0 && e.Component == "" {
			return fmt.Errorf("policy: an exception with known must name a component (reason %q)", e.Reason)
		}
		if strings.TrimSpace(e.Component+e.Finding+e.Rule+e.File) == "" {
			// it would suppress every violation of every rule
			return fmt.Errorf("policy: an exception must name a component, a file, a finding or a rule (reason %q)", e.Reason)
		}
		if strings.TrimSpace(e.Reason) == "" {
			return fmt.Errorf("policy: exception for %s has no reason", e.Component+e.File)
		}
		if _, err := time.Parse("2006-01-02", e.Expires); err != nil {
			return fmt.Errorf("policy: exception for %s needs an expiry date (YYYY-MM-DD)", e.Component+e.File)
		}
	}
	return nil
}

// decode parses a policy document; a misspelt key (e.g. "treshholds") is an
// error, not ignored.
func decode(src []byte) (*Policy, error) {
	p := &Policy{}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true)
	if err := dec.Decode(p); err != nil {
		if errors.Is(err, io.EOF) {
			err = errors.New("empty policy file")
		}
		return nil, fmt.Errorf("policy: %w", err)
	}
	for i, r := range p.Rules {
		if r == nil { // "-" without anything after it
			return nil, fmt.Errorf("policy: rules: entry %d is empty", i+1)
		}
	}
	return p, nil
}

// baselineIDs are the ids of the Baseline rules.
var baselineIDs = []string{"known-malicious", "integrity-failure", "exploited-in-runtime"}

// inherit applies extends: builtin and disable. The rules are those of the
// built-in policy without the disabled ones, with a rule of the file in
// place of the built-in rule of the same id, followed by the other rules of
// the file; a threshold the file does not set keeps its built-in value. The
// built-in policy sets nothing else, so every other key is the file's.
func (p *Policy) inherit() error {
	switch p.Extends {
	case Builtin:
	case "":
		return errors.New("policy: disable needs extends: builtin (a policy file without it replaces the built-in policy, so it lists the rules that apply)")
	default:
		return fmt.Errorf("policy: extends: unknown value %q (builtin)", p.Extends)
	}
	base, err := decode([]byte(Default))
	if err != nil {
		return fmt.Errorf("built-in %w", err)
	}
	own, builtin := map[string]*Rule{}, map[string]bool{}
	for _, r := range p.Rules {
		if own[r.ID] != nil {
			return fmt.Errorf("policy: rule %s is defined twice", r.ID)
		}
		own[r.ID] = r
	}
	var ids []string
	for _, r := range base.Rules {
		builtin[r.ID] = true
		ids = append(ids, r.ID)
	}
	off := map[string]bool{}
	for _, id := range p.Disable {
		switch {
		case slices.Contains(baselineIDs, id):
			return fmt.Errorf("policy: disable: %s is a baseline rule, which every policy applies", id)
		case own[id] != nil:
			return fmt.Errorf("policy: disable: %s is a rule of this file", id)
		case !builtin[id]:
			return fmt.Errorf("policy: disable: %q is not a rule of the built-in policy (%s)", id, strings.Join(ids, ", "))
		}
		off[id] = true
	}
	var rules []*Rule
	for _, r := range base.Rules {
		switch {
		case off[r.ID]:
		case own[r.ID] != nil:
			rules = append(rules, own[r.ID])
		default:
			rules = append(rules, r)
		}
	}
	for _, r := range p.Rules {
		if !builtin[r.ID] {
			rules = append(rules, r)
		}
	}
	p.Rules = rules
	t, bt := &p.Thresholds, base.Thresholds
	for _, x := range []struct{ v, def *string }{
		{&t.FailOnBand, &bt.FailOnBand}, {&t.WarnOnBand, &bt.WarnOnBand},
		{&t.IncompleteAnalysis, &bt.IncompleteAnalysis}, {&t.UnpinnedDependencies, &bt.UnpinnedDependencies},
		{&t.UncoveredLockfiles, &bt.UncoveredLockfiles},
	} {
		if *x.v == "" {
			*x.v = *x.def
		}
	}
	return nil
}

// compileRules checks the rules and compiles their conditions.
func compileRules(rules []*Rule) error {
	env := Schema()
	for _, r := range rules {
		if r.ID == "" || r.When == "" {
			return fmt.Errorf("policy: rule without id or condition")
		}
		switch r.Action {
		case "fail", "warn", "info":
		default:
			return fmt.Errorf("policy: rule %s: unknown action %q", r.ID, r.Action)
		}
		cond := strings.ReplaceAll(r.When, " startswith ", " startsWith ")
		prog, err := expr.Compile(cond, expr.Env(env), expr.AsBool())
		if err != nil {
			return fmt.Errorf("policy: rule %s: %w", r.ID, err)
		}
		r.prog = prog
		r.roots = rootsOf(r.When)
	}
	return nil
}

// ProjectFiles are the policy files that a scan uses when no policy is given
// on the command line, relative to the project directory, in this order.
var ProjectFiles = []string{".ssca/policy.yaml", ".ssca/policy.yml"}

// Builtin is the --policy value that selects the built-in policy even when
// the project has a policy file.
const Builtin = "builtin"

// Find selects the policy file of a scan: an explicit path (flag), the
// built-in policy (flag == Builtin, result ""), or else the first of
// ProjectFiles that exists in dir ("" if none: the built-in policy).
// discovered reports that the file was found in the project.
func Find(dir, flag string) (path string, discovered bool) {
	switch flag {
	case Builtin:
		return "", false
	case "":
		for _, f := range ProjectFiles {
			p := filepath.Join(dir, f)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p, true
			}
		}
		return "", false
	}
	return flag, false
}

// Violation is one triggered rule.
type Violation struct {
	Rule      string `json:"rule"`
	Action    string `json:"action"`
	Component string `json:"component,omitempty"`
	Finding   string `json:"finding,omitempty"`
	File      string `json:"file,omitempty"` // of a finding in a file, not in a component
	Line      int    `json:"line,omitempty"`
	Message   string `json:"message"`
	Excepted  string `json:"excepted,omitempty"`
	// Baseline marks a violation of a baseline rule that the policy file
	// left out or weakened.
	Baseline bool `json:"baseline,omitempty"`
}

// Decision is the result of policy evaluation.
type Decision struct {
	Violations []Violation `json:"violations"`
	Warnings   []Violation `json:"warnings"`
	Excepted   []Violation `json:"excepted,omitempty"`
	Incomplete bool        `json:"incomplete"`
	// Errors lists rule conditions that could not be evaluated; they make the
	// decision incomplete instead of counting as "not violated".
	Errors   []string `json:"errors,omitempty"`
	ExitCode int      `json:"exit_code"`
	Verdict  string   `json:"verdict"`
}

// Subject is everything the policy can see.
type Subject struct {
	Graph      *model.Graph
	Findings   []*model.Finding
	Scores     map[string]*model.Score
	Incomplete []string
	Now        time.Time
}

func componentEnv(c *model.Component, s *model.Score, now time.Time) map[string]any {
	m := map[string]any{
		"purl": c.PURL, "name": c.FullName(), "ecosystem": c.Ecosystem, "version": c.Version,
		"scope": string(c.Scope), "production": c.Scope.Production(), "direct": c.Direct, "depth": c.Depth, "release_age_days": 1e9,
		"hash_check": c.HashCheck,
	}
	if c.Meta != nil && !c.Meta.PublishedAt.IsZero() {
		m["release_age_days"] = now.Sub(c.Meta.PublishedAt).Hours() / 24
	}
	if s != nil {
		m["crs"], m["band"], m["subtree_risk"] = s.CRS, s.Band, s.Subtree
	}
	return m
}

func signalEnv(s *model.Score) (map[string]any, map[string]any) {
	b, v := map[string]any{}, map[string]any{}
	if s == nil {
		return b, v
	}
	for _, sg := range s.Signals {
		b[sg.Name] = true
		v[sg.Name] = sg.Value
	}
	return b, v
}

// Evaluate applies the policy.
func (p *Policy) Evaluate(sub Subject) Decision {
	// empty lists rather than null in report.json
	e := &evaluation{p: p, sub: sub, d: Decision{Violations: []Violation{}, Warnings: []Violation{}}}
	for _, f := range sub.Findings {
		e.finding(f)
	}
	for _, c := range sub.Graph.Components() {
		e.component(c)
	}
	e.expiredExceptions()
	d := e.d
	sortViolations(d.Violations)
	sortViolations(d.Warnings)
	sortViolations(d.Excepted)
	sort.Strings(d.Errors)
	d.Incomplete = len(sub.Incomplete) > 0 || len(d.Errors) > 0
	switch {
	case len(d.Violations) > 0:
		d.ExitCode, d.Verdict = 1, "FAIL"
	case d.Incomplete && p.Thresholds.IncompleteAnalysis == "fail":
		d.ExitCode, d.Verdict = 2, "INCOMPLETE"
	default:
		d.ExitCode, d.Verdict = 0, "PASS"
	}
	return d
}

func sortViolations(v []Violation) {
	slices.SortStableFunc(v, func(a, b Violation) int {
		return cmp.Or(cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Component+a.Finding, b.Component+b.Finding),
			cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
	})
}

// evaluation is one run of Evaluate.
type evaluation struct {
	p   *Policy
	sub Subject
	d   Decision
}

// holds reports whether the condition of a rule holds.
func (e *evaluation) holds(r *Rule, env map[string]any, subject string) bool {
	out, err := expr.Run(r.prog, env)
	if err != nil {
		e.d.Errors = append(e.d.Errors, fmt.Sprintf("rule %s on %s: %v", r.ID, subject, err))
		return false
	}
	return out == true
}

// record files a triggered rule; it reports whether the result is
// settled (a violation or an exception).
func (e *evaluation) record(r *Rule, v Violation) bool {
	v.Rule, v.Action = r.ID, r.Action
	if ex := e.exception(v, r.ID); ex != "" {
		v.Excepted = ex
		e.d.Excepted = append(e.d.Excepted, v)
		return true
	}
	switch r.Action {
	case "fail":
		e.d.Violations = append(e.d.Violations, v)
		return true
	case "warn":
		e.d.Warnings = append(e.d.Warnings, v)
	}
	return false
}

// findingEnv returns what the rules see of a finding, and which of the names in
// it exist: a rule that uses another one is not applied.
func (e *evaluation) findingEnv(f *model.Finding) (env map[string]any, has map[string]bool) {
	env = map[string]any{"finding": map[string]any{"id": f.ID, "kind": string(f.Kind), "rule": f.Rule, "severity": f.Severity, "title": f.Title, "suppressed": f.Suppressed}}
	has = map[string]bool{"finding": true}
	if c := e.sub.Graph.Nodes[f.Component]; f.Component != "" && c != nil {
		env["component"] = componentEnv(c, e.sub.Scores[c.PURL], e.sub.Now)
		env["signals"], env["signal_values"] = signalEnv(e.sub.Scores[c.PURL])
		has["component"], has["signals"], has["signal_values"] = true, true, true
	}
	if v := f.Vuln; v != nil {
		env["vuln"] = map[string]any{"id": v.ID, "aliases": v.Aliases, "cvss": v.CVSS, "epss": v.EPSS, "kev": v.KEV,
			"severity": f.Severity, "reachable": v.Reachable, "suppressed": f.Suppressed, "fixed": len(v.Fixed) > 0}
		has["vuln"] = true
	}
	if f.Kind == model.KindCI {
		// action_ref_type exists only for findings about an action
		// reference; rules that read it are not applied to the others
		ref, _ := f.Evidence["action_ref_type"].(string)
		env["ci"] = map[string]any{"rule": f.Rule, "action_ref_type": ref, "file": f.File}
		has["ci"], has[actionRef] = true, ref != ""
	}
	return env, has
}

// finding applies the rules to a finding, and the baseline rules if no rule of
// the policy settles it.
func (e *evaluation) finding(f *model.Finding) {
	env, has := e.findingEnv(f)
	v := Violation{Component: f.Component, Finding: f.ID, Message: f.Title}
	if f.Reason != "" && !f.Suppressed { // a VEX statement that is not applied
		v.Message += "; " + f.Reason
	}
	if f.Component == "" {
		v.File, v.Line = f.File, f.Line
	}
	settled := false
	for _, r := range e.p.Rules {
		if covers(r.roots, has) && !onlyComponent(r.roots) && e.holds(r, env, f.ID) && e.record(r, v) {
			settled = true
		}
	}
	v.Baseline = true
	for _, r := range e.p.baseline {
		if !settled && covers(r.roots, has) && e.holds(r, env, f.ID) {
			settled = e.record(r, v)
		}
	}
}

// component applies the rules that look only at components and signals, and the
// band thresholds.
func (e *evaluation) component(c *model.Component) {
	s := e.sub.Scores[c.PURL]
	env := map[string]any{"component": componentEnv(c, s, e.sub.Now)}
	env["signals"], env["signal_values"] = signalEnv(s)
	for _, r := range e.p.Rules {
		if onlyComponent(r.roots) && e.holds(r, env, c.PURL) {
			e.record(r, Violation{Component: c.PURL, Message: signalMessage(r, s)})
		}
	}
	if s == nil {
		return
	}
	reaches := func(band string) bool { return band != "" && model.SeverityRank(s.Band) >= model.SeverityRank(band) }
	v := Violation{Component: c.PURL, Message: fmt.Sprintf("CRS %.1f (%s)", s.CRS, s.Band)}
	if t := e.p.Thresholds; reaches(t.FailOnBand) {
		e.record(&Rule{ID: "band-" + t.FailOnBand, Action: "fail"}, v)
	} else if reaches(t.WarnOnBand) {
		e.record(&Rule{ID: "band-" + t.WarnOnBand, Action: "warn"}, v)
	}
}

// expiredExceptions lists the exceptions that no longer apply as warnings, so
// that the owner renews or removes them (they do not make the analysis
// incomplete: the results they covered are evaluated as usual).
func (e *evaluation) expiredExceptions() {
	for _, x := range e.p.Expired(e.sub.Now) {
		what := "all rules"
		if x.Rule != "" {
			what = "rule " + x.Rule
		}
		e.d.Warnings = append(e.d.Warnings, Violation{Rule: "exception-expired", Action: "warn", Component: x.Component, Finding: x.Finding, File: x.File,
			Message: fmt.Sprintf("exception for %s expired on %s (%s)", what, x.Expires, x.Reason)})
	}
}

func covers(roots, has map[string]bool) bool {
	for r := range roots {
		if !has[r] {
			return false
		}
	}
	return true
}

func onlyComponent(roots map[string]bool) bool {
	for r := range roots {
		if r != "component" && r != "signals" && r != "signal_values" {
			return false
		}
	}
	return len(roots) > 0
}

func (e *evaluation) exception(v Violation, rule string) string {
	comp, finding := v.Component, v.Finding
	for _, x := range e.p.Exceptions {
		exp, _ := time.Parse("2006-01-02", x.Expires)
		if e.sub.Now.After(exp.Add(24 * time.Hour)) {
			continue // expired exceptions no longer apply
		}
		if x.Component != "" && !(comp == x.Component || strings.HasPrefix(comp, x.Component+"@")) {
			continue
		}
		if x.File != "" && path.Clean(x.File) != v.File {
			continue
		}
		if x.Finding != "" && x.Finding != finding {
			continue
		}
		if x.Rule != "" && x.Rule != rule {
			continue
		}
		if len(x.Known) > 0 && !e.nothingBut(comp, x.Known) {
			continue
		}
		return x.Reason + " (until " + x.Expires + ")"
	}
	return ""
}

// nothingBut reports whether the score of a component comes from known
// vulnerabilities and signals only.
func (e *evaluation) nothingBut(purl string, known []string) bool {
	for _, f := range e.sub.Findings {
		if f.Component == purl && f.Vuln != nil && !f.Suppressed && !slices.Contains(known, f.ID) &&
			!slices.ContainsFunc(f.Vuln.Aliases, func(id string) bool { return slices.Contains(known, id) }) {
			return false
		}
	}
	s := e.sub.Scores[purl]
	return s == nil || !slices.ContainsFunc(s.Signals, func(x model.Signal) bool { return !slices.Contains(known, x.Name) })
}

// Expired lists exceptions whose expiry date has passed.
func (p *Policy) Expired(now time.Time) []Exception {
	var out []Exception
	for _, e := range p.Exceptions {
		exp, _ := time.Parse("2006-01-02", e.Expires)
		if now.After(exp.Add(24 * time.Hour)) {
			out = append(out, e)
		}
	}
	return out
}

// signalMessage explains a component rule by the reasons of the signals that
// its condition names and that the component raised (a rule that combines
// several signals lists all of them); without such a signal the message is
// the rule id.
func signalMessage(r *Rule, s *model.Score) string {
	if s == nil || !r.roots["signals"] {
		return r.ID
	}
	var reasons []string
	for _, sg := range s.Signals {
		if regexp.MustCompile(`\bsignals\.` + regexp.QuoteMeta(sg.Name) + `\b`).MatchString(r.When) {
			reasons = append(reasons, sg.Reason)
		}
	}
	if len(reasons) == 0 {
		return r.ID
	}
	return strings.Join(reasons, "; ")
}
