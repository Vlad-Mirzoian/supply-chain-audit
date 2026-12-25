package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoverageIgnore(t *testing.T) {
	p := &Policy{CoverageIgnore: []string{"examples", "docs/", "test/**/fixtures/**", "tools/*/yarn.lock", "**/Cargo.lock", "./legacy/**"}}
	for file, want := range map[string]string{
		"examples/a/b/poetry.lock":       "examples",
		"examples2/poetry.lock":          "",
		"sub/examples/poetry.lock":       "", // anchored at the project directory
		"docs/package-lock.json":         "docs/",
		"test/fixtures/x/yarn.lock":      "test/**/fixtures/**",
		"test/a/b/fixtures/yarn.lock":    "test/**/fixtures/**",
		"test/a/yarn.lock":               "",
		"tools/gen/yarn.lock":            "tools/*/yarn.lock",
		"tools/gen/deep/yarn.lock":       "",
		"Cargo.lock":                     "**/Cargo.lock",
		"apps/worker/Cargo.lock":         "**/Cargo.lock",
		"legacy/uv.lock":                 "./legacy/**",
		"api/uv.lock":                    "",
		"package-lock.json":              "",
		"tools/package-lock.json/x.lock": "",
	} {
		if got := p.Ignored(file); got != want {
			t.Errorf("%s: ignored by %q, want %q", file, got, want)
		}
	}
}

func TestCoveragePolicyKeys(t *testing.T) {
	load := func(s string) (*Policy, error) {
		f := filepath.Join(t.TempDir(), "policy.yaml")
		if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return Load(f)
	}
	for _, s := range []string{"extends: builtin\n", "version: 1\n"} {
		if p, err := load(s); err != nil || p.Thresholds.UncoveredLockfiles != "fail" {
			t.Errorf("%q: default %+v, %v", s, p, err)
		}
	}
	if p, err := load("extends: builtin\nthresholds:\n  uncovered_lockfiles: warn\ncoverage_ignore: [examples/**]\n"); err != nil ||
		p.Thresholds.UncoveredLockfiles != "warn" || p.Thresholds.IncompleteAnalysis != "fail" || p.Ignored("examples/uv.lock") == "" {
		t.Errorf("warn: %+v, %v", p, err)
	}
	for s, want := range map[string]string{
		"thresholds:\n  uncovered_lockfiles: ignore\n": `unknown value "ignore"`,
		"coverage_ignore: ['']\n":                      "empty pattern",
		"coverage_ignore: ['/']\n":                     "empty pattern",
		"coverage_ignore: [/etc]\n":                    "not a path from the project directory",
		"coverage_ignore: [../other]\n":                "not a path from the project directory",
		"coverage_ignore: ['a[']\n":                    "syntax error in pattern",
	} {
		if _, err := load(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %v, want %q", s, err, want)
		}
	}
}
