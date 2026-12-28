package core

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

// A critical finding in a workflow stops the build, a serious one is a warning, and
// an exception for one workflow does not cover another.
func TestWorkflowsCount(t *testing.T) {
	const bad = "on: pull_request_target\npermissions: {}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with: {ref: '${{ github.event.pull_request.head.sha }}'}\n"
	const serious = "on: pull_request\npermissions: write-all\njobs: {}\n"
	const except = "extends: builtin\nexceptions:\n  - {rule: critical-ci-finding, file: .github/workflows/a.yml, reason: reviewed, expires: '2099-01-01'}\n"
	for name, tc := range map[string]struct {
		files    map[string]string
		policy   string
		violated string // places of the violations
		warned   string
	}{
		"critical":            {map[string]string{"a": bad}, "", "critical-ci-finding .github/workflows/a.yml:7", ""},
		"serious":             {map[string]string{"a": serious}, "", "", "serious-ci-finding .github/workflows/a.yml:2"},
		"unpinned once":       {map[string]string{"a": "on: push\npermissions: {}\njobs:\n  a:\n    steps:\n      - uses: x/y@v1\n"}, "", "", "unpinned-ci-action .github/workflows/a.yml:6"},
		"exception":           {map[string]string{"a": bad}, except, "", ""},
		"exception, new file": {map[string]string{"a": bad, "b": bad}, except, "critical-ci-finding .github/workflows/b.yml:7", ""},
		"switched off":        {map[string]string{"a": bad}, "extends: builtin\ndisable: [critical-ci-finding]\n", "", ""},
	} {
		dir := t.TempDir()
		write := func(p, s string) {
			t.Helper()
			p = filepath.Join(dir, p)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write("package.json", `{"name":"x","version":"1.0.0"}`)
		write("package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"x","version":"1.0.0"}}}`)
		for f, s := range tc.files {
			write(".github/workflows/"+f+".yml", s)
		}
		p := ""
		if tc.policy != "" {
			write("policy.yaml", tc.policy)
			p = filepath.Join(dir, "policy.yaml")
		}
		pol, err := policy.Load(p)
		if err != nil {
			t.Fatal(name, err)
		}
		r, _, err := Scan(context.Background(), Options{Dir: dir, Net: netx.New(t.TempDir(), true), Policy: pol, Now: time.Now()})
		if err != nil {
			t.Fatal(name, err)
		}
		places := func(vs []policy.Violation) string {
			var out []string
			for _, v := range vs {
				if v.File != "" {
					out = append(out, v.Rule+" "+v.File+":"+strconv.Itoa(v.Line))
				}
			}
			return strings.Join(out, ", ")
		}
		if v, w := places(r.Decision.Violations), places(r.Decision.Warnings); v != tc.violated || w != tc.warned {
			t.Errorf("%s: violations %q, warnings %q; want %q, %q", name, v, w, tc.violated, tc.warned)
		}
		if fail := r.Decision.Verdict == "FAIL"; fail != (tc.violated != "") {
			t.Errorf("%s: verdict %s", name, r.Decision.Verdict)
		}
	}
}
