// scan: the full audit with policy evaluation (M0-M6).

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/core"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/sbom"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/vuln"
)

// listFlag is a repeatable string flag (--vex).
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	g := addGlobal(fs)
	g.addIncludeDev(fs)
	policyPath := fs.String("policy", "", "policy file (default: .ssca/policy.yaml of the project if present,\nelse the built-in policy; \"builtin\" forces the built-in policy)")
	recursive := fs.Bool("recursive", false, "scan every project in the directory and its folders, each on its own;\nthe verdict is the worst one, and one policy applies to all")
	out := fs.String("out", defaultOut, "output directory for reports and the evidence bundle")
	var vex listFlag
	fs.Var(&vex, "vex", "VEX document (OpenVEX or CycloneDX), repeatable")
	reachFlag := fs.Bool("reachability", false, "enable package-level reachability analysis (downloads archives)")
	prov := fs.Bool("provenance", true, "verify npm provenance and PEP 740 attestations with Sigstore")
	noMeta := fs.Bool("no-metadata", false, "skip registry metadata (health and malice signals)")
	quiet := fs.Bool("quiet", false, "do not print the summary")
	verbose := fs.Bool("verbose", false, "print everything that the summary shortens, with explanations and links")
	nowFlag := fs.String("now", "", "evaluation time (RFC 3339), for reproducible runs")
	if code, ok := parseArgs(fs, args); !ok {
		return code
	}
	if *quiet && *verbose {
		fmt.Fprintln(stderr, "error: --quiet and --verbose exclude each other")
		return exitUsage
	}
	dir, ok := projectDir(fs)
	if !ok || !g.checkTarget(dir) {
		return exitUsage
	}
	polFile, discovered := policy.Find(dir, *policyPath)
	pol, err := loadPolicy(dir, polFile, discovered)
	if err != nil {
		if polFile != "" {
			fmt.Fprintf(stderr, "error: %s: %v\n", polFile, err)
		} else {
			fmt.Fprintln(stderr, "error:", err)
		}
		return exitUsage
	}
	polInfo, err := policyInfo(dir, polFile, discovered, pol)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}
	polInfo.Forced = *policyPath == policy.Builtin
	var projectVEX []string
	if discovered {
		projectVEX = pol.VEX
	} else {
		vex = append(vex, pol.VEX...)
	}
	// a faulty VEX document is a usage error like a faulty policy, and it is
	// reported before any network access
	if _, err := vuln.LoadVEX(vex, projectVEX); err != nil {
		fmt.Fprintln(stderr, "error: VEX:", err)
		return exitUsage
	}
	if pol.Provenance != nil {
		// the policy decides, also against the command line: a pull request
		// cannot switch the verification off with a flag in the workflow
		set := false
		fs.Visit(func(f *flag.Flag) { set = set || f.Name == "provenance" })
		if set && *prov != *pol.Provenance {
			fmt.Fprintf(stderr, "warning: --provenance=%t is overridden by verify_provenance: %t of the policy\n", *prov, *pol.Provenance)
		}
		*prov = *pol.Provenance
	}
	now, ok := parseNow(*nowFlag)
	if !ok {
		return exitUsage
	}
	opts := core.Options{
		Dir: dir, Ecosystem: g.eco, IncludeDev: g.dev, RuntimeOnly: g.runtime, ForceResolve: g.resolve, Net: g.client(),
		CacheDir: g.cacheDir, Offline: g.offline, Policy: pol, VEX: vex, ProjectVEX: projectVEX,
		Reachability: *reachFlag || pol.Reachability, Provenance: *prov, NoMetadata: *noMeta,
		Now: now, Version: Version,
	}
	created := nowOr(now)
	wait := newProgress(*quiet)
	defer wait.stop()
	opts.Progress = wait.step
	if err := report.ClearProjects(*out); err != nil {
		fmt.Fprintln(stderr, "error writing evidence:", err)
		return exitIncomplete
	}
	if *recursive {
		return scanAll(opts, polInfo, summary{*out, *quiet, *verbose, acceptCommand(dir, *out, *policyPath)}, created, wait)
	}
	rep, doc, err := core.Scan(context.Background(), opts)
	wait.stop()
	if err != nil {
		return scanFailed(err)
	}
	rep.Policy = polInfo
	if err := writeReports(rep, doc, *out, created); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitIncomplete
	}
	summary{*out, *quiet, *verbose, acceptCommand(dir, *out, *policyPath)}.print(rep, rep.Decision.ExitCode)
	for _, w := range unlockedWarnings(rep.Project.Inputs, rep.Components, "") {
		fmt.Fprintln(stderr, "warning:", w)
	}
	return rep.Decision.ExitCode
}

// scanAll is scan --recursive: the reports of every project go to a folder of
// out/projects, the overview to out.
func scanAll(opts core.Options, pol report.PolicyInfo, sum summary, created time.Time, wait *progress) int {
	ov, docs, err := core.ScanAll(context.Background(), opts, func(step, folder string) {
		if !sum.quiet {
			wait.clear()
			fmt.Fprintf(stderr, "%s: %s\n", step, folder)
		}
	})
	wait.stop()
	if err != nil {
		return scanFailed(err)
	}
	ov.Policy = pol
	for i, p := range ov.Projects {
		p.Report.Policy = pol
		if own, _ := policy.Find(p.Report.Project.Dir, ""); p.Path != "." && own != "" {
			ov.Notes = append(ov.Notes, fmt.Sprintf("The policy file in %s was not applied: one policy applies to all projects of a recursive scan.", p.Path))
		}
		if err := writeReports(p.Report, docs[i], filepath.Join(sum.out, filepath.FromSlash(p.Reports)), created); err != nil {
			fmt.Fprintf(stderr, "error: %s: %v\n", p.Path, err)
			return exitIncomplete
		}
	}
	if err := ov.Evidence(sum.out, created); err != nil {
		fmt.Fprintln(stderr, "error writing evidence:", err)
		return exitIncomplete
	}
	sum.print(ov, ov.ExitCode)
	for _, p := range ov.Projects {
		for _, w := range unlockedWarnings(p.Report.Project.Inputs, p.Report.Components, "") {
			fmt.Fprintf(stderr, "warning: %s: %s\n", p.Path, w)
		}
	}
	return ov.ExitCode
}

// scanFailed reports a scan that gave no result and returns its exit code.
func scanFailed(err error) int {
	fmt.Fprintln(stderr, "error:", err)
	var sc core.SelfCheckError
	if errors.As(err, &sc) {
		return exitSelfCheck
	}
	return buildExit(err)
}

// writeReports writes the evidence bundle of one project with its SBOMs.
func writeReports(rep *report.Report, doc *sbom.Doc, out string, created time.Time) error {
	// the root is named as by the sbom command (npm "@scope/name", Maven
	// "group:artifact"), not by the last segment of its purl
	cdx, err := doc.CycloneDX(doc.RootName, doc.RootVersion)
	if err != nil {
		return fmt.Errorf("CycloneDX SBOM: %w", err)
	}
	spdx, err := doc.SPDX(doc.RootName)
	if err != nil {
		return fmt.Errorf("SPDX SBOM: %w", err)
	}
	extra := map[string][]byte{"sbom.cdx.json": cdx, "sbom.spdx.json": spdx}
	if v := autoVEX(rep, created); v != nil {
		extra["reachability.openvex.json"] = v
	}
	if err := rep.Evidence(out, extra, created); err != nil {
		return fmt.Errorf("writing evidence: %w", err)
	}
	return nil
}

// result is the report of a project or the overview of a repository.
type result interface {
	Markdown() string
	Terminal(verbose bool) []report.Line
	CanWait() bool
}

// summary says how to print the summary of a scan.
type summary struct {
	out            string // folder of the reports
	quiet, verbose bool
	accept         string // command that accepts the known vulnerabilities, "" for none
}

// print prints the summary for a person and appends the one in Markdown to the job
// summary of GitHub Actions.
func (s summary) print(r result, code int) {
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" {
		if err := appendFile(p, r.Markdown()); err != nil {
			// the reports are written and the decision stands; only the job
			// summary of GitHub Actions is missing
			fmt.Fprintln(stderr, "warning: GITHUB_STEP_SUMMARY:", err)
		}
	}
	if s.quiet {
		return
	}
	console.lines(r.Terminal(s.verbose))
	if s.accept != "" && r.CanWait() {
		how := s.accept
		if os.Getenv("CI") != "" { // the reports and the files of the job are gone after it
			how = "run ssca scan and ssca accept in your copy of the project"
		}
		fmt.Fprintf(console, "Known vulnerabilities can wait for an update: %s\n", how)
	}
	fmt.Fprintf(console, "Full report: %s (exit code %d)\n", filepath.Join(s.out, "report.html"), code)
}

// appendFile appends text to the file at path, creating it if needed.
func appendFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// buildExit is the exit code of a dependency graph that could not be built:
// a directory without any supported project file is a usage error (a wrong
// directory, as one that does not exist), anything else exit code 2.
func buildExit(err error) int {
	if errors.Is(err, core.ErrNoProject) {
		return exitUsage
	}
	return exitIncomplete
}

// loadPolicy reads the policy file. One that was found in the project has to be
// a file of the repository.
func loadPolicy(dir, file string, discovered bool) (*policy.Policy, error) {
	if discovered {
		if err := boundary.Check(boundary.Root(dir), file); err != nil {
			return nil, err
		}
	}
	return policy.Load(file)
}

// policyInfo records which policy a scan applied: the file (relative to the
// project directory when it was found there) and its SHA-256, or the
// built-in policy; a file that extends the built-in policy also names the
// SHA-256 of the built-in policy.
func policyInfo(dir, file string, discovered bool, pol *policy.Policy) (report.PolicyInfo, error) {
	builtin := sha256.Sum256([]byte(policy.Default))
	if file == "" {
		return report.PolicyInfo{Source: "built-in", SHA256: hex.EncodeToString(builtin[:])}, nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return report.PolicyInfo{}, err
	}
	h := sha256.Sum256(b)
	src := file
	if discovered {
		if rel, err := filepath.Rel(dir, file); err == nil {
			src = filepath.ToSlash(rel)
		}
	}
	info := report.PolicyInfo{Source: src, SHA256: hex.EncodeToString(h[:]), Discovered: discovered}
	if pol != nil && pol.Extends == policy.Builtin {
		info.Extends = "built-in sha256:" + hex.EncodeToString(builtin[:])
	}
	return info, nil
}

// autoVEX turns "not reachable" results into an OpenVEX document so that the
// analysis can be reviewed and reused (justification
// vulnerable_code_not_in_execute_path).
func autoVEX(r *report.Report, created time.Time) []byte {
	var stmts []map[string]any
	for _, f := range r.Findings {
		if f.Vuln == nil || f.Kind != model.KindVulnerability || f.Vuln.Reachable != "no" {
			continue
		}
		stmts = append(stmts, map[string]any{
			"vulnerability": map[string]any{"name": f.ID, "aliases": f.Vuln.Aliases},
			"products":      []map[string]string{{"@id": f.Component}},
			"status":        "not_affected", "justification": "vulnerable_code_not_in_execute_path",
			"impact_statement": "package is not imported by the application or by any reachable dependency (ssca package-level reachability)",
		})
	}
	if len(stmts) == 0 {
		return nil
	}
	b, _ := json.MarshalIndent(map[string]any{
		"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://ssca.local/vex/" + r.Snapshot,
		"author": "ssca " + r.Version + " (automated, requires review)", "timestamp": created.UTC().Format(time.RFC3339),
		"version": 1, "statements": stmts,
	}, "", "  ")
	return b
}
