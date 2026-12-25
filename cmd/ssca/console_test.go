package main

import (
	"os"
	"path/filepath"
	"testing"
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
