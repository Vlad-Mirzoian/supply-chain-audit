package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/integrity"
)

// An artifact without a bundle is unsigned (exit code 1), one that cannot be
// checked is not (2); --json gives the same decision with its reason.
func TestVerifyArtifactUnsigned(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"app.tgz": "x", "bad.json": "{}"})
	app, root := filepath.Join(dir, "app.tgz"), filepath.Join("..", "..", "testdata", "sigstore", "trusted_root-2026-11-06.json")
	cache := t.TempDir()
	b, err := os.ReadFile(root)
	if err != nil {
		t.Fatal(err)
	}
	write(t, cache, map[string]string{"sigstore-trusted_root.json": string(b)})
	for _, c := range []struct {
		name        string
		args        []string
		code        int
		text, error string
		unavailable bool
	}{
		{"no bundle", []string{"--cache", cache, app}, exitViolation, "app.tgz.sigstore.json not found (--bundle gives another path)", "unsigned artifact: no Sigstore bundle: ", false},
		{"bundle that cannot be read", []string{"--cache", cache, "--bundle", dir, app}, exitViolation, "read " + dir + ": ", "unsigned artifact: no Sigstore bundle: ", false},
		{"no trusted root", []string{"--cache", t.TempDir(), "--bundle", filepath.Join(dir, "bad.json"), app}, exitIncomplete, "INCOMPLETE signature not checked:", "trusted root: ", true},
		{"no valid bundle", []string{"--cache", cache, "--bundle", filepath.Join(dir, "bad.json"), app}, exitViolation, "the bundle is not a valid Sigstore bundle", "bundle: ", false},
	} {
		args := append([]string{"verify-artifact", "--offline"}, c.args...)
		if code, out := stdout(t, args...); code != c.code || !strings.Contains(out, c.text) {
			t.Errorf("%s: exit %d, want %d with %q:\n%s", c.name, code, c.code, c.text, out)
		}
		code, out := stdout(t, append([]string{"verify-artifact", "--json", "--offline"}, c.args...)...)
		var r integrity.Result
		if err := json.Unmarshal([]byte(out), &r); err != nil || code != c.code || r.Verified || !strings.HasPrefix(r.Error, c.error) || r.Unavailable != c.unavailable {
			t.Errorf("%s: --json: exit %d, %+v, %v", c.name, code, r, err)
		}
	}
	for _, args := range [][]string{{"verify-artifact"}, {"verify-artifact", app, app}, {"verify-artifact", dir}} {
		if code, _ := stdout(t, args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, exitUsage)
		}
	}
}

// An SBOM that cannot be written or read is never a success.
func TestSBOMNotWritten(t *testing.T) {
	registryMock(t)
	dir := t.TempDir()
	write(t, dir, map[string]string{"package.json": `{"name":"x","version":"1.0.0"}`, "file": ""})
	if code, _ := stdout(t, "sbom", "--no-enrich", "--offline", "--cache", t.TempDir(), "--out", filepath.Join(dir, "file"), dir); code != exitIncomplete {
		t.Errorf("output folder is a file: exit %d, want %d", code, exitIncomplete)
	}
	if code, _ := stdout(t, "sbom", "--validate", filepath.Join(dir, "none.json")); code != exitUsage {
		t.Errorf("no such SBOM: exit %d, want %d", code, exitUsage)
	}
}
