package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/pypi"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/vuln"
)

// A Python lockfile with the hash of another file, or with another place to
// download from, fails the build: from the text of the lockfile to the verdict.
func TestPythonLockfileHashes(t *testing.T) {
	good, bad := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	const files = "https://files.pythonhosted.org/packages/"
	mux := http.NewServeMux()
	answer := func(path string, v any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(v) })
	}
	answer("/epss", map[string]any{"data": []any{}})
	answer("/kev", map[string]any{"vulnerabilities": []any{}})
	answer("/osv/querybatch", map[string]any{"results": []any{map[string]any{}}})
	answer("/pypi/simple/demo/", map[string]any{"name": "demo", "files": []any{
		map[string]any{"filename": "demo-1.0-py3-none-any.whl", "hashes": map[string]string{"sha256": good}, "url": files + "demo-1.0-py3-none-any.whl"}}})
	answer("/pypi/pypi/demo/1.0/json", map[string]any{"info": map[string]any{"name": "demo", "version": "1.0"}})
	srv := httptest.NewServer(mux)
	old := []string{vuln.API, vuln.EPSSURL, vuln.KEVURL, pypi.Index}
	vuln.API, vuln.EPSSURL, vuln.KEVURL, pypi.Index = srv.URL+"/osv", srv.URL+"/epss", srv.URL+"/kev", srv.URL+"/pypi"
	t.Cleanup(func() {
		srv.Close()
		vuln.API, vuln.EPSSURL, vuln.KEVURL, pypi.Index = old[0], old[1], old[2], old[3]
	})
	pol, err := policy.Load("")
	if err != nil {
		t.Fatal(err)
	}
	const py = "[project]\nname = \"app\"\nversion = \"1\"\ndependencies = [\"demo\"]\n"
	// more is another entry of the same version: its index and hash ("" for no file)
	uv := func(index, url, hash string, more ...string) map[string]string {
		second := ""
		if len(more) > 0 {
			second = "\n[[package]]\nname = \"demo\"\nversion = \"1.0\"\nsource = { registry = \"" + more[0] + "\" }\n"
			if more[1] != "" {
				second += "wheels = [{ url = \"" + files + "demo-1.0-py3-none-any.whl\", hash = \"sha256:" + more[1] + "\" }]\n"
			}
		}
		return map[string]string{"pyproject.toml": py, "uv.lock": "version = 1\n[[package]]\nname = \"app\"\nversion = \"1\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"demo\" }]\n\n" +
			"[[package]]\nname = \"demo\"\nversion = \"1.0\"\nsource = { registry = \"" + index + "\" }\nwheels = [{ url = \"" + url + "demo-1.0-py3-none-any.whl\", hash = \"sha256:" + hash + "\" }]\n" + second}
	}
	poetry := func(source, hash string) map[string]string {
		return map[string]string{"pyproject.toml": py, "poetry.lock": "[[package]]\nname = \"demo\"\nversion = \"1.0\"\ngroups = [\"main\"]\nfiles = [{ file = \"demo-1.0-py3-none-any.whl\", hash = \"sha256:" + hash + "\" }]\n" + source}
	}
	pipenv := func(index, hash string) map[string]string {
		return map[string]string{"Pipfile": "[packages]\ndemo = \"*\"\n", "Pipfile.lock": `{"_meta":{"sources":[{"name":"x","url":"` + index + `"}]},"default":{"demo":{"version":"==1.0","index":"x","hashes":["sha256:` + hash + `"]}},"develop":{}}`}
	}
	const simple, evil, mirror = "https://pypi.org/simple", "https://evil.example/simple", "SSCA-LOCKFILE-MIRROR"
	for name, c := range map[string]struct {
		files map[string]string
		id    string
	}{
		"uv":               {uv(simple, files, good), ""},
		"uv, hash":         {uv(simple, files, bad), "SSCA-HASH-MISMATCH"},
		"uv, index":        {uv(evil, files, bad), "SSCA-LOCKFILE-SOURCE"},
		"uv, mirror":       {uv(evil, "https://evil.example/", good), mirror},
		"uv, file address": {uv(simple, "https://evil.example/", good), mirror},
		"uv, two indexes":  {uv(simple, files, good, evil, bad), "SSCA-LOCKFILE-SOURCE"},
		"uv, no files":     {uv(evil, files, good, "https://other.example/simple", ""), "SSCA-LOCKFILE-SOURCE"},
		"uv, both":         {uv(simple, "https://evil.example/", bad), "SSCA-HASH-MISMATCH SSCA-LOCKFILE-SOURCE"},
		"poetry":           {poetry("", good), ""},
		"poetry, hash":     {poetry("", bad), "SSCA-HASH-MISMATCH"},
		"poetry, index":    {poetry("[package.source]\ntype = \"legacy\"\nurl = \""+evil+"\"\nreference = \"x\"\n", bad), "SSCA-LOCKFILE-SOURCE"},
		"pipenv":           {pipenv(simple, good), ""},
		"pipenv, hash":     {pipenv(simple, bad), "SSCA-HASH-MISMATCH"},
		"pipenv, index":    {pipenv(evil, bad), "SSCA-LOCKFILE-SOURCE"},
		"pipenv, mirror":   {pipenv(evil, good), mirror},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel() // a scan builds the index of popular names, which takes a second
			dir := t.TempDir()
			for f, text := range c.files {
				if err := os.WriteFile(filepath.Join(dir, f), []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			r, _, err := Scan(context.Background(), Options{Dir: dir, Net: netx.New(t.TempDir(), false), Policy: pol, NoMetadata: true, Now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Version: "test"})
			if err != nil {
				t.Fatalf("%v", err)
			}
			var ids []string
			for _, f := range r.Findings {
				ids = append(ids, f.ID)
			}
			want, code := []string(nil), 0
			if c.id != "" {
				want, code = strings.Fields(c.id), 1
			}
			if c.id == mirror { // the file of PyPI from another address: a warning
				if code = 0; len(r.Decision.Warnings) != 1 || r.Decision.Warnings[0].Rule != "lockfile-notes" {
					t.Errorf("warnings %+v", r.Decision.Warnings)
				}
			}
			slices.Sort(ids)
			if !slices.Equal(ids, want) || r.Decision.ExitCode != code || len(r.Incomplete) > 0 {
				t.Errorf("findings %q, exit code %d, incomplete %q", ids, r.Decision.ExitCode, r.Incomplete)
			}
			if code == 1 && (len(r.Decision.Violations) != len(want) || r.Decision.Violations[0].Rule != "integrity-failure") {
				t.Errorf("violations %+v", r.Decision.Violations)
			}
		})
	}
}
