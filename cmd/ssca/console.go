package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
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

// GitHub Actions takes "::" at the beginning of a line in the log of a job, and
// "##[" anywhere, for a command. ssca itself writes neither, but the name of a
// package can hold a line break and such a text.
var command = regexp.MustCompile(`(?m)^([ \t]*):{2}`)

// show writes text that can hold names of the scanned project.
func show(f *os.File, b []byte) error {
	s := command.ReplaceAllString(report.Printable(string(b)), "$1: :")
	_, err := f.WriteString(strings.ReplaceAll(s, "##[", "## ["))
	return err
}

func printJSON(v any) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		console.err = err
		return
	}
	fmt.Fprintln(console, string(out))
}
