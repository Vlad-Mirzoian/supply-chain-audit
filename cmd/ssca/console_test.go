package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
)

// A result that cannot be written is not "passed": exit code 0 becomes 2, a
// violation and an error keep their codes. Before, `ssca graph --json` ended
// with 0 on a full disk and left an empty or truncated file.
func TestOutputNotWritten(t *testing.T) {
	const (
		proj  = "../../testdata/npm-v3"
		signd = "../../testdata/sigstore/acme-orders-api-1.4.0.tgz"
	)
	empty, bad := t.TempDir(), t.TempDir()
	wf := filepath.Join(bad, ".github", "workflows")
	if err := os.MkdirAll(wf, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wf, "a.yml"), []byte("on: push\npermissions: write-all\njobs: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	cache := t.TempDir()
	if code := run([]string{"sbom", "--offline", "--cache", cache, "--out", out, proj}); code != exitOK {
		t.Fatalf("sbom: exit code %d", code)
	}
	sbom := filepath.Join(out, "sbom.cdx.json")
	for _, c := range []struct {
		want int // exit code when the output is written
		args []string
	}{
		{exitOK, []string{"version"}},
		{exitOK, []string{"graph", "--offline", "--cache", cache, proj}},
		{exitOK, []string{"graph", "--offline", "--cache", cache, "--json", proj}},
		{exitOK, []string{"sbom", "--offline", "--cache", cache, "--out", t.TempDir(), proj}},
		{exitOK, []string{"sbom", "--min-score", "0", "--validate", sbom}},
		{exitOK, []string{"sbom", "--min-score", "0", "--json", "--validate", sbom}},
		{exitOK, []string{"diff", sbom, sbom}},
		{exitOK, []string{"diff", "--json", sbom, sbom}},
		{exitOK, []string{"typosquat", "--names-only", "react"}},
		{exitOK, []string{"ci-audit", empty}},
		{exitOK, []string{"ci-audit", "--json", empty}},
		{exitOK, []string{"ci-audit", "--sarif", empty}},
		{exitViolation, []string{"ci-audit", "--json", bad}},
		{exitViolation, []string{"typosquat", "--names-only", "lodahs"}},
		{exitViolation, []string{"verify-artifact", "--bundle", filepath.Join(empty, "none"), signd}},
		{exitUsage, []string{"graph", filepath.Join(empty, "none")}},
	} {
		if code, _ := stdout(t, c.args...); code != c.want {
			t.Errorf("%v: exit code %d, want %d", c.args, code, c.want)
		}
		readOnly, err := os.Open(os.DevNull) // every write to it fails
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdout
		os.Stdout = readOnly
		code := run(c.args)
		os.Stdout = old
		readOnly.Close()
		want := c.want
		if want == exitOK {
			want = exitIncomplete
		}
		if code != want {
			t.Errorf("%v without output: exit code %d, want %d", c.args, code, want)
		}
	}
	// the error of one command does not count for the next
	if code, _ := stdout(t, "version"); code != exitOK {
		t.Errorf("after an error: exit code %d", code)
	}
}

// Only the verdict and the headings are in colour, and only the codes of ssca.
func TestPaint(t *testing.T) {
	for _, tc := range []struct {
		text   string
		kind   report.LineKind
		colour bool
		want   string
	}{
		{"FAIL shop 1.0.0", report.VerdictLine, true, "\x1b[1;31mFAIL\x1b[0m shop 1.0.0"},
		{"PASS shop 1.0.0", report.VerdictLine, true, "\x1b[1;32mPASS\x1b[0m shop 1.0.0"},
		{"Warnings (1)", report.HeadingLine, true, "\x1b[1mWarnings (1)\x1b[0m"},
		{"  qs 6.0.0", report.PlainLine, true, "  qs 6.0.0"},
		{"FAIL shop 1.0.0", report.VerdictLine, false, "FAIL shop 1.0.0"},
		{"Warnings (1)", report.HeadingLine, false, "Warnings (1)"},
	} {
		if got := paint(tc.text, tc.kind, tc.colour); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.text, got, tc.want)
		}
	}
	if s := paint(clean("  a\x1b[31mb"), report.PlainLine, true); strings.Contains(s, "\x1b") {
		t.Errorf("a name brought its own colour: %q", s)
	}
	if s := clean("  ::error::x"); strings.Contains(s, "::error") {
		t.Errorf("a name brought a command of GitHub Actions: %q", s)
	}
}

// A file is no terminal: no colours, and nothing about the progress.
func TestFileIsNoTerminal(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	t.Setenv("TERM", "xterm")
	t.Setenv("WT_SESSION", "1")
	if isTerminal(f) || coloured(f) {
		t.Error("a file counts as a terminal")
	}
}

// The display of the progress can be stopped more than once, and nothing is shown
// after that or with --quiet.
func TestProgress(t *testing.T) {
	old := os.Stderr
	defer func() { os.Stderr = old }()
	name := filepath.Join(t.TempDir(), "err")
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	os.Stderr = f
	p := &progress{on: true, redraw: true}
	p.step("one")
	p.clear()
	p.step("two")
	p.stop()
	p.stop()
	p.step("three")
	q := newProgress(true)
	q.step("four")
	q.stop()
	b, _ := os.ReadFile(name)
	if s := string(b); !strings.Contains(s, "ssca: one") || !strings.Contains(s, "ssca: two") || strings.Contains(s, "three") || strings.Contains(s, "four") || !strings.HasSuffix(s, clearLine) {
		t.Errorf("%q", s)
	}
}
