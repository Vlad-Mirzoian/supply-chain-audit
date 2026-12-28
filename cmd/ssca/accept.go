package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
)

const newPolicy = `# Policy of ssca for this project. The rules are those of the built-in policy.
extends: builtin

# Known vulnerabilities that do not stop the build until the date. Each exception is
# for one version of a package; a new vulnerability stops the build again.
exceptions:
`

// cmdAccept writes exceptions for the known vulnerabilities that the last scan has
// found, so that a project can use the scan in CI from the first day.
func cmdAccept(args []string) int {
	fs := flag.NewFlagSet("accept", flag.ContinueOnError)
	out := fs.String("out", defaultOut, "output directory of the last scan")
	policyPath := fs.String("policy", "", "policy file, if the scan was run with one")
	days := fs.Int("days", 90, "how long the exceptions hold (1 to 365 days)")
	reason := fs.String("reason", "known vulnerability, the update is planned", "reason written to the exceptions")
	if code, ok := parseArgs(fs, args); !ok {
		return code
	}
	dir, ok := projectDir(fs)
	if !ok || !(&global{}).checkTarget(dir) {
		return exitUsage
	}
	a := acceptance{dir: dir, out: *out, reason: strings.TrimSpace(*reason), expires: time.Now().UTC().AddDate(0, 0, *days)}
	if *days < 1 || *days > 365 {
		fmt.Fprintln(stderr, "error: --days: 1 to 365 expected")
		return exitUsage
	}
	if a.reason == "" {
		fmt.Fprintln(stderr, "error: --reason is empty")
		return exitUsage
	}
	code, err := a.run(*policyPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}
	return code
}

// acceptCommand returns the command that accepts what a scan has found. There is none
// if the scan did not use the policy file of the project: the exceptions belong there.
func acceptCommand(dir, out, policyPath string) string {
	if policyPath == policy.Builtin {
		if file, _ := policy.Find(dir, ""); file != "" {
			return ""
		}
		policyPath = ""
	}
	cmd := "ssca accept"
	for _, f := range []struct{ name, value, usual string }{{"--policy ", policyPath, ""}, {"--out ", out, defaultOut}, {"", dir, "."}} {
		if f.value != f.usual {
			cmd += " " + f.name + quoted(f.value)
		}
	}
	return cmd
}

var plainWord = regexp.MustCompile(`^[\w./:@%+,~\\-]+$`)

// quoted writes a word of a command for a shell.
func quoted(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type acceptance struct {
	dir, out, reason string
	expires          time.Time
}

func (a acceptance) run(policyPath string) (int, error) {
	saved, err := report.Read(a.out)
	if errors.Is(err, report.ErrNoReport) {
		return 0, fmt.Errorf("%w: run ssca scan first", err)
	}
	if err != nil {
		return 0, err
	}
	file, discovered := policy.Find(a.dir, policyPath)
	pol, err := loadPolicy(a.dir, file, discovered)
	if err != nil {
		return 0, err
	}
	info, err := policyInfo(a.dir, file, discovered, pol)
	if err != nil {
		return 0, err
	}
	var acc report.Acceptance
	for _, s := range saved {
		if err := a.current(s, info); err != nil {
			return 0, fmt.Errorf("%w: run ssca scan again", err)
		}
		path := ""
		if len(saved) > 1 {
			path = s.Path
		}
		acc.Add(path, s.Report)
	}
	code := acc.ExitCode(pol.Thresholds.IncompleteAnalysis == "fail")
	if len(acc.Items) == 0 {
		if code == exitViolation {
			fmt.Fprintln(console, "No exception was written: nothing that stops the build is a known vulnerability that can wait for an update.")
		} else {
			fmt.Fprintln(console, "No exception was written: the last scan found nothing that violates the policy.")
		}
		console.lines(acc.Lines(a.expires))
		return code, nil
	}
	entries, err := acc.YAML(a.reason, a.expires)
	if err != nil {
		return 0, err
	}
	if file != "" {
		// only the entries go to the standard output, so that they can be redirected
		stderr.lines(acc.Lines(a.expires))
		fmt.Fprintf(stderr, "\n%s exists and is not changed. Add these entries to it:\n\n", file)
		if len(pol.Exceptions) == 0 {
			entries = "exceptions:\n" + entries
		}
		fmt.Fprint(console, entries)
		return code, nil
	}
	file, err = a.create(newPolicy + entries)
	if err != nil {
		return 0, err
	}
	console.lines(acc.Lines(a.expires))
	fmt.Fprintf(console, "\nCreated %s with %d %s. Look through it, commit it and update the packages before %s.\n",
		file, len(acc.Items), map[bool]string{true: "exception", false: "exceptions"}[len(acc.Items) == 1], a.expires.Format("2006-01-02"))
	return code, nil
}

// current returns an error if the report is not about the project as it is now.
func (a acceptance) current(s report.Saved, now report.PolicyInfo) error {
	switch p := s.Policy; {
	case s.Version != Version:
		return fmt.Errorf("the report was written by ssca %s, and this is ssca %s", s.Version, Version)
	case p.SHA256 != now.SHA256 || p.Extends != now.Extends:
		return fmt.Errorf("the scan used another policy (%s) than the present one (%s)", p.Describe(), now.Describe())
	}
	for _, in := range s.Project.Inputs {
		file := filepath.Join(a.dir, filepath.FromSlash(s.Path), filepath.FromSlash(in))
		if report.HashFile(file) != s.Project.InputHashes[in] {
			return fmt.Errorf("%s is not the file that was scanned", file)
		}
	}
	return nil
}

// create writes the policy file of the project, which must not exist, also not as a
// link, and must not be written to another place through a link.
func (a acceptance) create(text string) (string, error) {
	file := filepath.Join(a.dir, filepath.FromSlash(policy.ProjectFiles[0]))
	if err := boundary.Check(boundary.Root(a.dir), file); err != nil {
		return "", fmt.Errorf("%s: %w", file, err)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return "", err
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(text)
	return file, errors.Join(err, f.Close())
}
