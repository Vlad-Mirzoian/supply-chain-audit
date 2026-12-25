package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// console is the standard output of every command. It keeps the first error, so
// that a result that was not written (a full disk) does not end in exit code 0.
var console = &output{}

type output struct{ err error }

func (o *output) Write(b []byte) (int, error) {
	n, err := os.Stdout.Write(b)
	if o.err == nil {
		o.err = err
	}
	return n, err
}

func printJSON(v any) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		console.err = err
		return
	}
	fmt.Fprintln(console, string(out))
}
