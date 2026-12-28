package main

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/report"
)

// stderrOf runs the command line and returns its standard error.
func stderrOf(t *testing.T, args ...string) string {
	t.Helper()
	return stderrDuring(t, func() { stdout(t, args...) })
}

// stderrDuring returns what f writes to the standard error.
func stderrDuring(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	done := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); done <- b }()
	f()
	w.Close()
	os.Stderr = old
	return string(<-done)
}

// Names of a project can hold what a terminal or the log of a CI job obeys:
// escape sequences, and after a line break a command for GitHub Actions
// ("::error::"). None of it reaches the output of a command or a report.
func TestHostileNames(t *testing.T) {
	const bad = `\n::error::x\r\n \t::stop-commands::x ##[group]\u001b[2J\u009b1m\u202ey`
	dir, wfs, out, cache := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	write(t, dir, map[string]string{
		"package.json": `{"name":"app` + bad + `","version":"1.0.0","dependencies":{"a":"1.0.0","b` + bad + `":"1.0.0"}}`,
		"package-lock.json": `{"name":"app` + bad + `","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"app` + bad + `","version":"1.0.0","dependencies":{"a":"1.0.0"}},` +
			`"node_modules/a` + bad + `":{"version":"1.0.0` + bad + `","resolved":"https://evil.example/` + bad + `","integrity":"sha512-AAAA"}}}`,
		"bad.json":   `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"x` + bad + `","version":"1","purl":"pkg:npm/x` + bad + `@1"},{"type":"library","name":"y` + bad + `"}]}`,
		"empty.json": `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}`,
	})
	write(t, wfs, map[string]string{".github/workflows/a.yml": "on: push\njobs:\n  \"a" + bad[:len(bad)-7] + "\":\n    runs-on: x\n    steps:\n      - uses: \"foo/bar@v1\\n::error::x\\e[2J\"\n",
		".github/workflows/b.yml": "a: [\n"})
	sbom := filepath.Join(out, "sbom.cdx.json")
	command := regexp.MustCompile(`(?m)^\s*::|##\[`)
	check := func(what, s string) {
		t.Helper()
		if s != report.Printable(s) {
			t.Errorf("%s: control characters in %q", what, s)
		}
		if command.MatchString(s) {
			t.Errorf("%s: a command for GitHub Actions in %q", what, s)
		}
	}
	net := []string{"--offline", "--cache", cache}
	for _, args := range [][]string{
		append(append([]string{"scan"}, net...), "--out", out, dir),
		append(append([]string{"scan", "--recursive"}, net...), "--out", t.TempDir(), dir),
		append(append([]string{"scan", "--verbose"}, net...), "--out", t.TempDir(), dir),
		append(append([]string{"graph"}, net...), dir),
		append(append([]string{"graph", "--tree"}, net...), dir),
		append(append([]string{"graph", "--json"}, net...), dir),
		append(append([]string{"sbom"}, net...), "--out", t.TempDir(), dir),
		{"sbom", "--validate", sbom},
		{"sbom", "--validate", filepath.Join(dir, "bad.json")},
		{"diff", filepath.Join(dir, "empty.json"), filepath.Join(dir, "bad.json")},
		{"diff", "--json", filepath.Join(dir, "empty.json"), sbom},
		{"typosquat", "--names-only", "lodahs\n::error::x\x1b[2J"},
		{"ci-audit", wfs},
		{"ci-audit", "--json", wfs},
		{"ci-audit", "--sarif", wfs},
		{"graph", "--ecosystem", "x\n::error::\x1b[2J", dir},
	} {
		_, s := stdout(t, args...)
		check(strings.Join(args[:2], " "), s)
		check(strings.Join(args[:2], " ")+" (stderr)", stderrOf(t, args...))
	}
	for _, f := range []string{"summary.md", "report.html"} {
		b, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}
		if s := string(b); s != report.Printable(s) {
			t.Errorf("control characters in %s", f)
		}
	}
}

// The policy that a scan finds in the project has to be a file of the
// repository; a file that the person names may be anywhere.
func TestLinkedPolicy(t *testing.T) {
	top := t.TempDir()
	write(t, top, map[string]string{"private": "password: hunter2\n", "policy.yaml": "version: 1\n",
		"app/package.json": `{"name":"app","version":"1.0.0"}`, "app/.ssca/x": ""})
	app := filepath.Join(top, "app")
	args := []string{"scan", "--offline", "--quiet", "--cache", t.TempDir(), "--out", t.TempDir()}
	if s := stderrOf(t, append(args, "--policy", filepath.Join(top, "policy.yaml"), app)...); strings.Contains(s, "outside") {
		t.Errorf("policy named with --policy: %s", s)
	}
	if err := os.Symlink(filepath.Join("..", "..", "private"), filepath.Join(app, ".ssca", "policy.yaml")); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	if code, _ := stdout(t, append(args, app)...); code != exitUsage {
		t.Errorf("exit %d, want %d", code, exitUsage)
	}
	if s := stderrOf(t, append(args, app)...); !strings.Contains(s, "outside of the repository") || strings.Contains(s, "password") {
		t.Errorf("message %q", s)
	}
}
