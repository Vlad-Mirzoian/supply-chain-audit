package core

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/ciaudit"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/data"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/npm"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/integrity"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/reach"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/risk"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/sbom"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/vuln"
)

// Options configure a scan.
type Options struct {
	Dir       string
	Ecosystem string
	// The graph holds the development and test dependencies unless
	// RuntimeOnly is set. Known-malicious versions, lockfile integrity and the
	// malicious-package indicators are checked in every scope; vulnerabilities
	// of development and test dependencies are reported only with IncludeDev.
	IncludeDev   bool
	RuntimeOnly  bool
	ForceResolve bool
	Net          *netx.Client
	CacheDir     string
	Offline      bool
	Policy       *policy.Policy
	VEX          []string
	ProjectVEX   []string // named by the policy that was found in the project
	Reachability bool
	Provenance   bool
	NoMetadata   bool // skip M4 registry metadata (faster, fewer signals)
	Now          time.Time
	Version      string
	// Progress is called at the beginning of every long step (may be nil).
	Progress func(step string)
}

func (o Options) progress(format string, a ...any) {
	if o.Progress != nil {
		o.Progress(fmt.Sprintf(format, a...))
	}
}

// SelfCheckError signals exit code 4.
type SelfCheckError struct{ Err error }

func (e SelfCheckError) Error() string { return "self-check failed: " + e.Err.Error() }

// snapshotCheck enforces the policy key data_snapshot and checks the saved
// Sigstore trusted root of a sealed snapshot before the scan starts (the
// responses are checked as they are read).
func snapshotCheck(o Options) error {
	if o.Net == nil {
		return nil
	}
	if err := o.Net.SealError(); err != nil {
		return err
	}
	req := ""
	if o.Policy != nil {
		req = o.Policy.DataSnapshot
	}
	if req != "" && (!o.Net.Offline || o.Net.Seal == nil) {
		return fmt.Errorf("the policy requires a sealed data snapshot (data_snapshot: %s), but the run is not offline on a sealed snapshot", req)
	}
	if strings.HasPrefix(req, "sha256:") && req != o.Net.Seal.ID {
		return fmt.Errorf("the policy requires the data snapshot %s, the cache is sealed as %s", req, o.Net.Seal.ID)
	}
	if o.Net.Offline && o.Net.Seal != nil {
		for _, f := range integrity.RootCopyFiles {
			if err := o.Net.Seal.CheckFile(o.Net.CacheDir, f); err != nil {
				return err
			}
		}
	}
	return nil
}

// Scan runs the full pipeline M0–M6 and returns the report and the
// generated SBOM document.
func Scan(ctx context.Context, o Options) (*report.Report, *sbom.Doc, error) {
	return run(ctx, o, nil)
}

// run is Scan for a directory or, with p, for one of the projects that
// ScanAll has found and loaded.
func run(ctx context.Context, o Options, p *project) (*report.Report, *sbom.Doc, error) {
	if err := data.SelfCheck(); err != nil {
		return nil, nil, SelfCheckError{err}
	}
	if err := snapshotCheck(o); err != nil {
		return nil, nil, SelfCheckError{err}
	}
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	}
	start := time.Now()
	s := &scan{Options: o, project: p, r: &report.Report{Tool: "ssca", Version: o.Version, Started: start.UTC(), EvaluatedAt: o.Now.UTC(),
		Stages: map[string]float64{}, Counters: map[string]int{}}}
	s.progress("reading the dependencies")
	if err := s.buildGraph(ctx); err != nil {
		return nil, nil, fmt.Errorf("graph construction: %w", err)
	}
	s.describeInput()
	s.progress("%d packages: vulnerabilities and release data", len(s.comps))
	vulnFs, ciFs := s.collect(ctx)
	s.progress("%d packages: hashes and signatures", len(s.comps))
	intFs := s.checkIntegrity(ctx)
	s.progress("%d packages: signs of malicious releases", len(s.comps))
	sigFs := s.checkSignals(ctx)
	s.findings = append(append(append(append([]*model.Finding{}, vulnFs...), intFs...), ciFs...), sigFs...)
	if o.Reachability {
		s.progress("which vulnerable packages the code uses")
		s.analyseReachability(ctx)
	}
	if err := s.applyVEX(); err != nil {
		return nil, nil, fmt.Errorf("VEX: %w", err)
	}
	s.decide()
	if err := o.Net.SealError(); err != nil {
		return nil, nil, SelfCheckError{err}
	}
	s.r.Snapshot = o.Net.SnapshotID()
	if o.Net.Offline && o.Net.Seal != nil {
		s.r.SnapshotSeal = o.Net.Seal.ID
	}
	s.r.Network = map[string]int64{"requests": o.Net.Requests.Load(), "cache_hits": o.Net.CacheHits.Load()}
	s.r.DurationSec = time.Since(start).Seconds()
	if p != nil {
		s.r.DurationSec += p.loaded.Seconds()
	}
	return s.r, sbom.FromGraph(s.g, o.Version, o.Now), nil
}

// scan is the state of one run. The methods are the steps of the pipeline in
// the order in which Scan calls them.
type scan struct {
	Options
	project *project // with --recursive, else nil

	r     *report.Report
	lapMu sync.Mutex // guards r.Stages: M2, M4 and M5 finish concurrently

	g         *model.Graph
	ecos      []string
	comps     []*model.Component
	heurComps []*model.Component // components that get registry metadata and malicious-package signals

	matcher    *vuln.Matcher // keeps the advisories of the run
	findings   []*model.Finding
	signals    map[string][]model.Signal // by purl
	incomplete []string                  // reasons, in the order of the steps
	dismissed  []string                  // typosquat matches dismissed for established packages
	reachNotes []string
	vexNotes   []string
}

// nested reports whether the scan is about a project in a folder of the
// repository that is scanned.
func (s *scan) nested() bool { return s.project != nil && s.project.path != "." }

// lap starts the clock of a stage and returns the function that stops it.
func (s *scan) lap(stage string) (stop func()) {
	t := time.Now()
	return func() {
		d := time.Since(t).Seconds()
		s.lapMu.Lock()
		defer s.lapMu.Unlock()
		s.r.Stages[stage] = d
	}
}

// buildGraph is M0.
func (s *scan) buildGraph(ctx context.Context) (err error) {
	if s.project != nil {
		s.g, s.ecos, s.r.Stages["m0_graph"] = s.project.g, s.project.ecos, s.project.loaded.Seconds()
		return nil
	}
	defer s.lap("m0_graph")()
	s.g, s.ecos, err = BuildGraph(ctx, s.Dir, s.Ecosystem, common.Options{Net: s.Net, IncludeDev: !s.RuntimeOnly, MaxRounds: 3, ForceResolve: s.ForceResolve})
	return err
}

// describeInput records the scope and the inputs of the run and the gaps of
// the graph.
func (s *scan) describeInput() {
	s.comps = s.g.Components()
	devHeuristics := s.Policy.DevHeuristics == nil || *s.Policy.DevHeuristics
	s.r.Scope = report.ScopeInfo{Graph: "all", Vulnerabilities: "runtime", DevHeuristics: devHeuristics}
	if s.RuntimeOnly {
		s.r.Scope.Graph = "runtime"
	}
	if s.IncludeDev {
		s.r.Scope.Vulnerabilities = "all"
	}
	for _, c := range s.comps {
		if devHeuristics || c.Scope.Production() {
			s.heurComps = append(s.heurComps, c)
		}
	}
	s.r.Project = report.Project{Dir: s.Dir, Root: s.g.Root, Ecosystem: strings.Join(s.ecos, "+"), Inputs: s.g.Inputs, InputHashes: map[string]string{}}
	for _, in := range s.g.Inputs {
		s.r.Project.InputHashes[in] = report.HashFile(filepath.Join(s.Dir, in))
	}
	s.incomplete = append(s.incomplete, s.g.Incomplete...)
	s.checkCoverage()
	// PyPI dependencies without a lockfile are a valid input, but their
	// versions are resolved at this run and their hashes are not pinned; the
	// policy can make that an incomplete analysis (npm without a lockfile
	// always is one). The same holds for Maven versions that the POMs leave
	// open.
	if s.Policy.Thresholds.UnpinnedDependencies != "fail" {
		return
	}
	if f := Floating(s.comps); len(f) > 0 {
		s.incomplete = append(s.incomplete, FloatingText(f)+" and chosen again at each build (thresholds.unpinned_dependencies: fail)")
	}
	if n := Unlocked(s.g.Inputs, s.comps)[model.PyPI]; n > 0 {
		verb := "versions are"
		if n == 1 {
			verb = "version is"
		}
		s.incomplete = append(s.incomplete, fmt.Sprintf("no lockfile for the PyPI dependencies: %d package %s not pinned with a hash "+
			"and resolved at this run (thresholds.unpinned_dependencies: fail)", n, verb))
	}
}

// collect runs M2, the metadata of M4 and M5 concurrently; M3 and the signals
// need the metadata.
func (s *scan) collect(ctx context.Context) (vulnFs, ciFs []*model.Finding) {
	matcher := vuln.NewMatcher(s.Net)
	s.matcher = matcher
	if !s.IncludeDev {
		matcher.VulnScope = func(c *model.Component) bool { return c.Scope.Production() }
	}
	var (
		wg      sync.WaitGroup
		vulnErr error
		ciErrs  []string
	)
	wg.Go(func() {
		defer s.lap("m2_vulnerabilities")()
		vulnFs, vulnErr = matcher.Match(ctx, s.comps)
	})
	wg.Go(func() {
		defer s.lap("m4_metadata")()
		if !s.NoMetadata {
			risk.NewCollector(s.Net, s.Now).Collect(ctx, s.heurComps)
		}
	})
	wg.Go(func() {
		if s.nested() {
			return // the CI configuration belongs to the repository
		}
		defer s.lap("m5_ci")()
		ciFs, s.r.Project.CIFiles, ciErrs = ciaudit.Audit(s.Dir)
	})
	wg.Wait()
	if vulnErr != nil {
		s.incomplete = append(s.incomplete, "vulnerability data: "+vulnErr.Error())
	}
	if len(matcher.Rejected) > 0 {
		s.incomplete = append(s.incomplete, "vulnerability data: OSV returned records whose version ranges do not name the version in use, so they were not judged: "+common.List(matcher.Rejected))
	}
	for _, e := range ciErrs {
		s.incomplete = append(s.incomplete, "CI configuration "+e)
	}
	s.incomplete = append(s.incomplete, metadataUnavailable(s.heurComps)...)
	s.r.Counters["osv_rejected_by_local_check"] = len(matcher.Rejected)
	if matcher.Omitted > 0 {
		s.r.Counters["dev_components_with_unreported_vulnerabilities"] = matcher.Omitted
	}
	return vulnFs, ciFs
}

// checkIntegrity is M3.
func (s *scan) checkIntegrity(ctx context.Context) []*model.Finding {
	stop := s.lap("m3_integrity")
	trust := &integrity.Trust{CacheDir: s.CacheDir, Offline: s.Offline}
	ver := &integrity.Verifier{Net: s.Net, Trust: trust,
		Provenance: s.Provenance, Expect: s.Policy.RequireProvenance,
		Registries: s.Policy.Registries, Internal: s.Policy.Internal.Registry, IsInternal: s.Policy.Internal.IsInternal,
		TrustedBuilders: s.Policy.TrustedBuilders}
	fs, provenance, hashUnavailable := ver.Check(ctx, s.comps)
	fs = append(fs, ver.Repositories(s.g.Root, s.g.Repositories)...)
	stop()
	s.r.HashCheck = map[string]int{}
	for _, c := range s.comps {
		s.r.HashCheck[c.HashCheck]++
	}
	var missing []string
	for purl, e := range hashUnavailable {
		missing = append(missing, "lockfile hash of "+purl+" could not be checked: "+e)
	}
	sort.Strings(missing)
	s.incomplete = append(s.incomplete, missing...)
	s.countProvenance(provenance)
	s.r.TrustedRootCopy = trust.SavedCopy(s.Now)
	return fs
}

func (s *scan) countProvenance(results map[string]integrity.Result) {
	verified, notServed := 0, 0
	var unavailable []string
	for purl, pr := range results {
		if pr.Verified {
			verified++
		}
		if pr.Unavailable {
			unavailable = append(unavailable, "provenance of "+purl+" could not be checked: "+pr.Error)
		}
		if pr.NotServed {
			notServed++ // announced but not served by the registry: a warning, not an incomplete analysis
		}
	}
	sort.Strings(unavailable)
	s.incomplete = append(s.incomplete, unavailable...)
	s.r.Counters["provenance_verified"] = verified
	s.r.Counters["provenance_checked"] = len(results) - len(unavailable) - notServed
	s.r.Counters["provenance_unchecked"] = len(unavailable)
	s.r.Counters["provenance_not_served"] = notServed
}

var nameIndexes sync.Map // *risk.Index by ecosystem and internal names

// nameIndex returns the index of popular and internal names, nil if there is no
// dictionary for the ecosystem. It takes a second to build, so the projects of a
// recursive scan share it.
func nameIndex(eco string, internal []string) *risk.Index {
	key := strings.Join(append([]string{eco}, internal...), "\n")
	if ix, ok := nameIndexes.Load(key); ok {
		return ix.(*risk.Index)
	}
	var ix *risk.Index
	if corpus, _, err := data.Corpus(eco, 0); err == nil && len(corpus) > 0 {
		ix = risk.NewIndex(eco, corpus, internal)
	}
	nameIndexes.Store(key, ix)
	return ix
}

// checkSignals computes the malicious-package signals of M4.
func (s *scan) checkSignals(ctx context.Context) []*model.Finding {
	defer s.lap("m4_signals")()
	s.signals = map[string][]model.Signal{}
	var fs []*model.Finding
	for _, c := range s.heurComps {
		sigs, squats := risk.Signals(c, nameIndex(c.Ecosystem, s.Policy.Internal.Names), s.Policy.Weights, s.Policy.Internal, s.Now)
		if len(squats) > 0 && s.dismissSquat(ctx, c, squats[0]) {
			sigs, squats = withoutTyposquat(sigs), nil
		}
		s.signals[c.PURL] = sigs
		for _, sg := range sigs {
			if f := signalFinding(c, sg, squats); f != nil {
				fs = append(fs, f)
			}
		}
		if c.Meta != nil && len(c.Meta.Incomplete) > 0 {
			s.r.Counters["metadata_incomplete"]++
		}
		if c.Meta != nil && len(c.Meta.Unavailable) > 0 {
			s.r.Counters["metadata_unavailable"]++
		}
	}
	sort.Strings(s.dismissed)
	return fs
}

// dismissSquat checks a name match with data that the corpus does not hold:
// the release history (all ecosystems), and for npm the candidate's real
// popularity (gap filter) and ownership. It reports whether the match is
// dismissed.
func (s *scan) dismissSquat(ctx context.Context, c *model.Component, sq risk.Squat) bool {
	if ok, why := risk.Established(c.Meta, s.Now); ok {
		s.dismissed = append(s.dismissed, fmt.Sprintf("%s: %s (name similar to %s)", c.PURL, why, sq.Target))
	} else if c.Ecosystem != model.NPM || s.NoMetadata || confirmSquat(ctx, s.Options, c, sq) {
		return false
	}
	s.r.Counters["typosquat_dismissed"]++
	return true
}

func withoutTyposquat(sigs []model.Signal) []model.Signal {
	var rest []model.Signal
	for _, sg := range sigs {
		if sg.Name != "typosquat" {
			rest = append(rest, sg)
		}
	}
	return rest
}

// signalFinding returns the finding of a signal that is reported on its own;
// the other signals only count in the risk score.
func signalFinding(c *model.Component, sg model.Signal, squats []risk.Squat) *model.Finding {
	f := &model.Finding{Component: c.PURL, Detail: sg.Reason, Module: "M4"}
	switch sg.Name {
	case "typosquat":
		sq := squats[0]
		f.ID, f.Kind, f.Rule, f.Severity = "SSCA-TYPOSQUAT", model.KindSignal, "typosquat", model.SevHigh
		f.Title = "Possible typosquat of " + sq.Target
		f.Evidence = map[string]any{"target": sq.Target, "class": sq.Class, "similarity": sq.Similarity}
	case "dependency_confusion":
		f.ID, f.Kind, f.Rule, f.Severity = "SSCA-DEP-CONFUSION", model.KindConfusion, "dependency-confusion", model.SevCritical
		f.Title = "Internal package resolved from a public registry"
	case "provenance_regression":
		f.ID, f.Kind, f.Rule, f.Severity = "SSCA-PROV-REGRESSION", model.KindProvenance, "provenance-regression", model.SevHigh
		f.Title = "Provenance regression"
	default:
		return nil
	}
	return f
}

// analyseReachability marks the vulnerabilities that the application can
// reach. Only shipped code is analysed: development and test packages are not
// imported by the application at run time.
func (s *scan) analyseReachability(ctx context.Context) {
	defer s.lap("reachability")()
	an := &reach.Analyzer{Net: s.Net, Dir: s.Dir}
	res := an.Run(ctx, s.g.ProductionView())
	for _, f := range s.findings {
		if status, ok := res[f.Component]; ok && f.Vuln != nil {
			f.Vuln.Reachable = status
		}
	}
	s.r.Reachability = res
	s.r.Counters["reach_archives_read"] = an.Analysed
	s.r.Counters["reach_archives_failed"] = an.Failed
	s.r.Counters["reach_no_source"] = len(an.NoSource)
	for _, eco := range an.NoSource {
		s.reachNotes = append(s.reachNotes, fmt.Sprintf("reachability: no %s source files of the application under %s; reachability of %s packages is unknown", eco, s.Dir, eco))
	}
	for _, eco := range slices.Sorted(maps.Keys(an.Unread)) {
		s.reachNotes = append(s.reachNotes, fmt.Sprintf("reachability: source files or folders of the application could not be read (%s); reachability of the %s packages that the other files do not use is unknown",
			listSome(an.Unread[eco]), eco))
	}
}

func (s *scan) applyVEX() error {
	if len(s.VEX)+len(s.ProjectVEX) == 0 {
		return nil
	}
	stmts, err := vuln.LoadVEX(s.VEX, s.ProjectVEX)
	if err != nil {
		return err
	}
	s.r.Counters["vex_suppressed"], s.vexNotes = vuln.ApplyVEX(s.findings, stmts)
	return nil
}

// score computes the composite risk score of M4.
func (s *scan) score() map[string]*model.Score {
	defer s.lap("m4_scoring")()
	byComp := map[string][]*model.Finding{}
	for _, f := range s.findings {
		if f.Component != "" {
			byComp[f.Component] = append(byComp[f.Component], f)
		}
	}
	return risk.ScoreGraph(s.g, risk.Input{Findings: byComp, Signals: s.signals}, s.Policy.Weights, s.Now)
}

// decide is M6: it evaluates the policy and fills the report.
func (s *scan) decide() {
	scores := s.score()
	defer s.lap("m6_policy_report")()
	s.r.Decision = s.Policy.Evaluate(policy.Subject{Graph: s.g, Findings: s.findings, Scores: scores, Incomplete: s.incomplete, Now: s.Now})
	for _, e := range s.r.Decision.Errors {
		s.incomplete = append(s.incomplete, "policy: "+e)
	}
	sort.SliceStable(s.findings, func(i, j int) bool {
		fi, fj := s.findings[i], s.findings[j]
		if a, b := model.SeverityRank(fi.Severity), model.SeverityRank(fj.Severity); a != b {
			return a > b
		}
		return fi.Component+fi.ID < fj.Component+fj.ID
	})
	s.r.Findings, s.r.Components, s.r.Incomplete = s.findings, s.comps, s.incomplete
	for _, sc := range scores {
		s.r.Scores = append(s.r.Scores, sc)
	}
	sort.Slice(s.r.Scores, func(i, j int) bool {
		a, b := s.r.Scores[i], s.r.Scores[j]
		if a.CRS != b.CRS {
			return a.CRS > b.CRS
		}
		return a.PURL < b.PURL
	})
	s.r.BroughtInBy = s.broughtInBy()
	// after the VEX statements and in the order of the scores
	s.r.FixedVersions = s.fixedVersions(scores)
	s.r.TopDirect = risk.TopDirect(s.g, scores)
	s.r.NotApplicable = s.g.NotApplicable
	s.r.Notes = slices.Concat(s.g.Notes, s.reachNotes, s.vexNotes)
	for _, d := range s.dismissed {
		s.r.Notes = append(s.r.Notes, "typosquat dismissed: "+d)
	}
	s.r.Stats = stats(s.g, s.comps, scores)
	s.countFindings()
}

// broughtInBy returns a function that names the direct dependencies through which
// a component comes into the project. A shipped component is traced to the direct
// dependencies of the shipped application only.
func (s *scan) broughtInBy() func(purl string) []string {
	prod := s.g.ProductionView()
	return func(purl string) []string {
		switch c := s.g.Nodes[purl]; {
		case c == nil:
			return nil
		case c.Scope.Production():
			return prod.BroughtInBy(purl)
		}
		return s.g.BroughtInBy(purl)
	}
}

// fixedVersions names the fixed version of every component with reported
// advisories, the highest score first.
func (s *scan) fixedVersions(scores map[string]*model.Score) []model.FixedVersion {
	fixed := s.matcher.FixedVersions(s.comps, s.findings)
	sort.SliceStable(fixed, func(i, j int) bool { return scores[fixed[i].PURL].CRS > scores[fixed[j].PURL].CRS })
	for i, f := range fixed {
		if !f.Direct {
			fixed[i].BroughtInBy = s.r.BroughtInBy(f.PURL)
		}
	}
	return fixed
}

func stats(g *model.Graph, comps []*model.Component, scores map[string]*model.Score) report.Stats {
	st := report.Stats{Components: len(comps), ByDepth: map[int]int{}, ByBand: map[string]int{}, ByScope: map[string]int{},
		Edges: g.EdgeCount(), Cycles: len(g.Cycles), Conflicts: len(g.Conflicts)}
	for _, c := range comps {
		st.ByScope[string(c.Scope)]++
		if c.Direct {
			st.Direct++
		}
		st.ByDepth[c.Depth]++
		st.MaxDepth = max(st.MaxDepth, c.Depth)
	}
	for _, sc := range scores {
		st.ByBand[sc.Band]++
	}
	return st
}

// countFindings counts the findings by kind and lists the actively exploited
// vulnerabilities of shipped components (CRA Article 14).
func (s *scan) countFindings() {
	for _, f := range s.findings {
		s.r.Counters["findings_"+string(f.Kind)]++
		if f.Suppressed {
			s.r.Counters["suppressed"]++
			continue
		}
		if f.Vuln == nil || !f.Vuln.KEV {
			continue
		}
		if c := s.g.Nodes[f.Component]; c != nil && c.Scope.Production() {
			s.r.CRA = append(s.r.CRA, report.CRACandidate{Component: f.Component, Vuln: f.ID, CVEs: strings.Join(f.Vuln.CVEs(), ","), Reachable: f.Vuln.Reachable})
		}
	}
}

// confirmSquat re-checks a suspected npm typosquat with the downloads API
// and the maintainers (risk.ConfirmNPMSquat); it records the downloads of
// the candidate in its metadata.
func confirmSquat(ctx context.Context, o Options, c *model.Component, s risk.Squat) bool {
	ok, d, _ := risk.ConfirmNPMSquat(ctx, npm.NewRegistry(o.Net), c.FullName(), c.Version, s.Target)
	if d >= 0 && c.Meta != nil {
		c.Meta.Downloads = d
	}
	return ok
}

// metadataUnavailable returns one incomplete reason per metadata source that
// could not be read for some components (model.PackageMeta.Unavailable). The
// malicious-package and health indicators of these components rest on less
// data than the scan claims, so the analysis is incomplete; a source that
// does not know a package ("not found") is not a failure.
func metadataUnavailable(comps []*model.Component) []string {
	count, example := map[string]int{}, map[string]string{}
	for _, c := range comps {
		if c.Meta == nil {
			continue
		}
		for _, u := range c.Meta.Unavailable {
			src, msg, _ := strings.Cut(u, ": ")
			count[src]++
			if example[src] == "" {
				example[src] = msg
			}
		}
	}
	srcs := make([]string, 0, len(count))
	for s := range count {
		srcs = append(srcs, s)
	}
	sort.Strings(srcs)
	var out []string
	for _, s := range srcs {
		out = append(out, fmt.Sprintf("package metadata from %s unavailable for %d of %d components (%s)", s, count[s], len(comps), example[s]))
	}
	return out
}
