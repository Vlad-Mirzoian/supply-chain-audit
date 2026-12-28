package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
)

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, s := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// scan --recursive writes the overview to the output directory and a full
// report of every project below it; the next run leaves nothing old behind.
func TestScanRecursiveOutput(t *testing.T) {
	const lock = `{"lockfileVersion":3,"packages":{"":{"name":"x","version":"1.0.0"}}}`
	dir, out := t.TempDir(), t.TempDir()
	write(t, dir, map[string]string{
		"package.json": `{"name":"x","version":"1.0.0"}`, "package-lock.json": lock,
		"api/package.json": `{"name":"api","version":"1.0.0","dependencies":{"a":"1.0.0"}}`, "api/package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"api","version":"1.0.0","dependencies":{"a":"1.0.0"}},"node_modules/a":{"version":"1.0.0"}}}`,
		"api/.ssca/policy.yaml": "extends: builtin\n",
	})
	write(t, out, map[string]string{"projects/gone/report.json": "{}", "projects/gone/manifest.json": "{}", "projects/kept/notes.txt": "mine", "report.json": "{}", "sbom.cdx.json": "{}"})
	summary := filepath.Join(t.TempDir(), "summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	// offline without a cache: api has a package without any data
	code, text := stdout(t, "scan", "--recursive", "--offline", "--cache", t.TempDir(), "--out", out, dir)
	if code != exitIncomplete || !strings.Contains(text, "INCOMPLETE") || !strings.Contains(text, "  api: INCOMPLETE (npm, 1 package)\n") {
		t.Fatalf("exit %d:\n%s", code, text)
	}
	if !strings.Contains(text, "The policy file in api was not applied") {
		t.Errorf("nothing about the policy of api:\n%s", text)
	}
	if b, _ := os.ReadFile(summary); !strings.Contains(string(b), "| `api` | npm | 1 |") {
		t.Errorf("job summary %q", b)
	}
	for _, f := range []string{"summary.md", "report.html", "findings.sarif", "repository.json", "manifest.json",
		"projects/report.json", "projects/api/report.json", "projects/api/sbom.cdx.json", "projects/api/report.html", "projects/kept/notes.txt"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Error(err)
		}
	}
	for _, f := range []string{"report.json", "sbom.cdx.json", "projects/gone"} {
		if _, err := os.Stat(filepath.Join(out, f)); !os.IsNotExist(err) {
			t.Errorf("%s of an earlier run is still there", f)
		}
	}
	var m struct{ Files map[string]string }
	b, _ := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"findings.sarif", "projects/manifest.json", "projects/api/manifest.json"} {
		if m.Files[f] == "" || m.Files[f] != report.HashFile(filepath.Join(out, f)) {
			t.Errorf("manifest: %s has hash %q", f, m.Files[f])
		}
	}
	// a scan of one project removes the reports of the recursive one
	if code := run([]string{"scan", "--quiet", "--offline", "--cache", t.TempDir(), "--ecosystem", "npm", "--out", out, dir}); code != exitIncomplete {
		t.Errorf("single scan: exit %d (api/package-lock.json is not covered)", code)
	}
	for _, f := range []string{"repository.json", "projects/api"} {
		if _, err := os.Stat(filepath.Join(out, f)); !os.IsNotExist(err) {
			t.Errorf("%s of the recursive run is still there", f)
		}
	}
	if code := run([]string{"scan", "--recursive", "--quiet", "--offline", "--out", out, t.TempDir()}); code != exitUsage {
		t.Errorf("no project: exit %d", code)
	}
}
