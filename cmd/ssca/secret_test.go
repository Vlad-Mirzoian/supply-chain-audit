package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lockfiles, manifests and POMs can hold the credentials of a private registry.
// None of the reports, SBOMs and printed texts repeats them: they are read by more
// people than the project.
func TestNoCredentialsInOutput(t *testing.T) {
	const secret = "s3cr3tt0ken"
	const git, tgz = "git+https://" + secret + "@github.com/x/g.git", "https://bob:" + secret + "@npm.example/t/-/t-1.0.0.tgz"
	const deps = `"dependencies":{"g":"` + git + `","t":"` + tgz + `","gone":"` + git + `"}`
	manifest := `{"name":"app","version":"1.0.0",` + deps + `}`
	projects := map[string]map[string]string{
		"npm": {"package.json": manifest, "package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0",` + deps + `},
			"node_modules/g":{"version":"1.0.0","resolved":"` + git + `#0123456789012345678901234567890123456789"},"node_modules/t":{"version":"1.0.0","resolved":"` + tgz + `","integrity":"sha512-AAAA"}}}`},
		"npm without a lockfile": {"package.json": manifest},
		"npm 1": {"package.json": manifest, "package-lock.json": `{"lockfileVersion":1,"dependencies":{"g":{"version":"` + git + `#0123456789012345678901234567890123456789","from":"` + git + `"},
			"t":{"version":"` + tgz + `","integrity":"sha512-AAAA"}}}`},
		"yarn": {"package.json": manifest, "yarn.lock": "# yarn lockfile v1\n\n\"g@" + git + "\":\n  version \"1.0.0\"\n  resolved \"" + git + "#01234567\"\n\n\"t@" + tgz + "\":\n  version \"1.0.0\"\n  resolved \"" + tgz + "\"\n"},
		"yarn 4": {"package.json": manifest, "yarn.lock": "__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n  languageName: unknown\n  linkType: soft\n\n" +
			"\"g@" + git + "\":\n  version: 1.0.0\n  resolution: \"g@" + git + "#commit=01234567\"\n  languageName: node\n  linkType: hard\n"},
		"pnpm": {"package.json": manifest, "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      g:\n        specifier: " + git + "\n        version: " + git + "#01234567\n      t:\n        specifier: " + tgz + "\n        version: " + tgz + "\n" +
			"packages:\n  g@" + git + "#01234567:\n    resolution: {commit: '01234567', repo: '" + git + "', type: git}\n    version: 1.0.0\n  t@" + tgz + ":\n    resolution: {tarball: '" + tgz + "'}\n    version: 1.0.0\n" +
			"snapshots:\n  g@" + git + "#01234567: {}\n  t@" + tgz + ": {}\n"},
		"yarn that cannot be read":   {"package.json": manifest, "yarn.lock": "__metadata:\n  version: 8\n\n\"t@" + tgz + "\": [" + tgz + "\n"},
		"yarn 1 that cannot be read": {"package.json": manifest, "yarn.lock": "# yarn lockfile v1\n\nt@" + tgz + "\n"},
		"yarn 1 with a long token":   {"package.json": manifest, "yarn.lock": "# yarn lockfile v1\n\nt@https://" + secret + strings.Repeat("x", 80) + "@npm.example/t.tgz\n"},
		"yarn 1 without a version":   {"package.json": manifest, "yarn.lock": "# yarn lockfile v1\n\n\"t@" + tgz + "\":\n  resolved \"" + tgz + "\"\n"},
		"pnpm that cannot be read":   {"package.json": manifest, "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages: " + tgz + "\n"},
		"uv that cannot be read":     {"pyproject.toml": "[project]\nname = \"app\"\n", "uv.lock": "version = 1\nx = " + tgz + "\n"},
		"poetry that cannot be read": {"pyproject.toml": "[tool.poetry]\nname = \"app\"\n", "poetry.lock": "[[package]]\nurl = " + tgz + "\n"},
		"maven": {"pom.xml": `<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>a</artifactId><version>1</version>
			<repositories><repository><id>r</id><url>https://bob:` + secret + `@repo.example/maven</url></repository></repositories>
			<dependencies><dependency><groupId>x</groupId><artifactId>y</artifactId><version>1</version></dependency></dependencies></project>`},
		"requirements": {"requirements.txt": "--index-url https://bob:" + secret + "@pip.example/simple\na==1.0.0\ng @ " + git + "\nt @ https://bob:" + secret + "@pip.example/t-1.0.0.tar.gz\n"},
		"uv": {"pyproject.toml": "[project]\nname = \"app\"\nversion = \"1.0.0\"\ndependencies = [\"a\", \"g\"]\n[[tool.uv.index]]\nurl = \"https://bob:" + secret + "@pip.example/simple\"\ndefault = true\n[tool.uv.sources]\ng = { git = \"https://" + secret + "@github.com/x/g\" }\n",
			"uv.lock": "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"1.0.0\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"a\" }, { name = \"g\" }]\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = { registry = \"https://bob:" + secret + "@pip.example/simple\" }\nsdist = { url = \"https://bob:" + secret + "@files.example/p/a-1.0.0.tar.gz\", hash = \"sha256:aa\" }\n\n" +
				"[[package]]\nname = \"g\"\nversion = \"1.0.0\"\nsource = { git = \"https://" + secret + "@github.com/x/g#01234567\" }\n"},
		"poetry": {"pyproject.toml": "[tool.poetry]\nname = \"app\"\nversion = \"1.0.0\"\n[tool.poetry.dependencies]\na = \"*\"\ng = { git = \"https://" + secret + "@github.com/x/g\" }\n[[tool.poetry.source]]\nname = \"p\"\nurl = \"https://bob:" + secret + "@pip.example/simple\"\n",
			"poetry.lock": "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nfiles = [{file = \"a-1.0.0.tar.gz\", hash = \"sha256:aa\"}]\n[package.source]\ntype = \"legacy\"\nurl = \"https://bob:" + secret + "@pip.example/simple\"\nreference = \"p\"\n\n" +
				"[[package]]\nname = \"g\"\nversion = \"1.0.0\"\nfiles = []\n[package.source]\ntype = \"git\"\nurl = \"https://" + secret + "@github.com/x/g\"\nreference = \"main\"\nresolved_reference = \"01234567\"\n\n[metadata]\nlock-version = \"2.1\"\npython-versions = \"*\"\ncontent-hash = \"x\"\n"},
		"pipenv": {"Pipfile.lock": `{"_meta":{"hash":{"sha256":"x"},"pipfile-spec":6,"sources":[{"name":"p","url":"https://bob:` + secret + `@pip.example/simple","verify_ssl":true}]},"default":{"a":{"version":"==1.0.0","index":"p","hashes":["sha256:aa"]},"g":{"git":"https://` + secret + `@github.com/x/g","ref":"01234567"}},"develop":{}}`},
	}
	repo, out, cache := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("GITHUB_STEP_SUMMARY", filepath.Join(out, "step.md"))
	check := func(args ...string) {
		t.Helper()
		var code int
		var s string
		errs := stderrDuring(t, func() { code, s = stdout(t, args...) })
		if code == exitUsage {
			t.Errorf("%v: exit code %d: %s", args, code, errs)
		}
		if s += errs; strings.Contains(s, secret) {
			t.Errorf("%v prints the credentials:\n%s", args, around(s, secret))
		}
	}
	net := []string{"--offline", "--cache", cache}
	for name, files := range projects {
		dir := filepath.Join(repo, strings.ReplaceAll(name, " ", ""))
		write(t, dir, files)
		check(append(append([]string{"graph"}, net...), "--json", dir)...)
	}
	check(append(append([]string{"scan", "--recursive", "--verbose"}, net...), "--out", out, repo)...)
	err := filepath.WalkDir(filepath.Dir(cache), func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || strings.HasPrefix(p, repo) {
			return err
		}
		b, err := os.ReadFile(p)
		if strings.Contains(string(b), secret) {
			t.Errorf("%s has the credentials: %s", p, around(string(b), secret))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := filepath.Glob(filepath.Join(out, "projects", "*", "report.json")); err != nil || len(got) != len(projects) {
		t.Errorf("%d reports for %d projects (%v)", len(got), len(projects), err)
	}
}

// around returns the first place of what in s.
func around(s, what string) string {
	i := strings.Index(s, what)
	return s[max(0, i-120):min(len(s), i+80)]
}
