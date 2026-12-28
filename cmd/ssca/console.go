package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
)

// console is the standard output of every command. It keeps the first error, so
// that a result that was not written (a full disk) does not end in exit code 0.
var console = &output{}

type output struct{ err error }

func (o *output) Write(b []byte) (int, error) {
	err := show(os.Stdout, b)
	if o.err == nil {
		o.err = err
	}
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// stderr is the standard error of every command.
var stderr messages

type messages struct{}

func (messages) Write(b []byte) (int, error) { return len(b), show(os.Stderr, b) }

func (messages) lines(ls []report.Line) { _ = showLines(os.Stderr, ls) }

// GitHub Actions takes "::" at the beginning of a line in the log of a job, and
// "##[" anywhere, for a command. ssca itself writes neither, but the name of a
// package can hold a line break and such a text.
var command = regexp.MustCompile(`(?m)^([ \t]*):{2}`)

// show writes text that can hold names of the scanned project.
func show(f *os.File, b []byte) error {
	_, err := f.WriteString(clean(string(b)))
	return err
}

func clean(s string) string {
	return strings.ReplaceAll(command.ReplaceAllString(report.Printable(s), "$1: :"), "##[", "## [")
}

// Colours of the verdicts; headings are bold.
var verdictColour = map[string]string{"PASS": "\x1b[1;32m", "FAIL": "\x1b[1;31m", "INCOMPLETE": "\x1b[1;33m"}

const bold, normal = "\x1b[1m", "\x1b[0m"

// lines prints a summary, in colour if a person looks at it. The colours are added
// to the cleaned text, so the name of a package cannot bring its own.
func (o *output) lines(ls []report.Line) {
	if err := showLines(os.Stdout, ls); err != nil && o.err == nil {
		o.err = err
	}
}

func showLines(f *os.File, ls []report.Line) error {
	colour := coloured(f)
	var b strings.Builder
	for _, l := range ls {
		b.WriteString(paint(clean(l.Text), l.Kind, colour) + "\n")
	}
	_, err := f.WriteString(b.String())
	return err
}

func paint(s string, kind report.LineKind, colour bool) string {
	switch {
	case !colour:
	case kind == report.HeadingLine:
		return bold + s + normal
	case kind == report.VerdictLine:
		verdict, rest, _ := strings.Cut(s, " ")
		return verdictColour[verdict] + verdict + normal + " " + rest
	}
	return s
}

// isTerminal reports whether a person sees what is written to f.
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// coloured reports whether f is a terminal that understands colours: not with
// NO_COLOR (no-color.org), and on Windows only in the Windows Terminal, because
// the old console shows the codes as text.
func coloured(f *os.File) bool {
	if !isTerminal(f) || os.Getenv("NO_COLOR") != "" {
		return false
	}
	if runtime.GOOS == "windows" {
		return os.Getenv("WT_SESSION") != ""
	}
	return os.Getenv("TERM") != "" && os.Getenv("TERM") != "dumb"
}

func printJSON(v any) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		console.err = err
		return
	}
	fmt.Fprintln(console, string(out))
}
