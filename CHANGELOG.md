# Changelog

What changes for users of `ssca`, newest version first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/2.0.0/), the version numbers
follow [Semantic Versioning](https://semver.org/). Dates are those of the release.

## [Unreleased]

## [1.7.1] - 2026-12-30

A `PASS` was possible without a word for a project that `ssca` had not checked completely or that installs packages from another registry. This version
closes the cases that are known, and `PASS` names the vulnerabilities that are left. A project that passed before can fail or be incomplete.

### Security

- npm, yarn, pnpm: the registry that the settings of the project name is checked like an address in the lockfile (`.npmrc`, `.yarnrc`, `.yarnrc.yml`,
  `pnpm-workspace.yaml`). A package manager downloads from there although the lockfile names the public registry or no address. `PASS` → `FAIL`
  if the lockfile has no SHA-512 value of the registry for the package, `PASS` → warning if it has one. Settings that `ssca` cannot follow make the
  result incomplete. If the registry is yours, name it in the policy (`registries` or `internal.registry`). Projects with pnpm can need this entry
  for the first time, because a pnpm-lock.yaml does not name the registry.
- `PASS` → `INCOMPLETE`: an answer of OSV in a form that `ssca` does not know, and an advisory whose versions do not include the version it was
  returned for. Before, such advisories were left out and only counted in `report.json`.
- Python without a lockfile: the conditions of the dependencies are evaluated for a version of Python that the project supports (`requires-python`,
  `python` of Poetry, `python_requires` of `setup.cfg`). Before, it was always 3.12, and a project for 3.13 could pass without its packages.
- Requirements files: a last line that ends with a backslash is read, and a comment after a backslash ends the line, as in pip. Before, such
  packages were left out.
- Version 1.7.0 is retracted in `go.mod` like the versions before it.

### Changed: the verdict

- `FAIL` → warning: `git fetch` of a pull request in a workflow with a privileged trigger, if no step of the job puts the fetched code into the work
  tree (`git checkout`, `git merge` and similar) or runs a local action. `gh pr checkout` and `actions/checkout` are judged as before.

### Added

- `scan` names the vulnerabilities that the policy neither stops nor warns about, by package and with the fixed version, also if the verdict is
  `PASS`. `--verbose` lists each of them; `summary.md` and `report.html` have their number.
- Python without a lockfile: direct dependencies whose condition does not hold (`; sys_platform == "win32"`) are named in the summary and the
  reports (`not_applicable` in `report.json`). They are not checked, and the verdict does not change.
- If lockfiles in other folders make the result incomplete, the message says how to scan all projects: `ssca scan --recursive`.

### Fixed

- Python without a lockfile: of two pins of a package with conditions the one that holds is used, not the last one. A `;` in `install_requires` of
  `setup.cfg` begins a condition, unless the list is on one line.

## [1.7.0] - 2026-12-28

This version makes the first scan of an existing project easier: the printed summary says what to do, `ssca accept` lets known vulnerabilities
wait, and a mirror with the same files no longer stops the build. Some checks are stricter, so a project that passed before can fail.

### Added

- `ssca accept` writes exceptions for the known vulnerabilities of the last scan, each for one version of a package and for 90 days. It creates
  `.ssca/policy.yaml` or prints the entries for an existing file. Malicious releases, exploited vulnerabilities, hashes, sources, dependency
  confusion and CI findings are never accepted, only listed.
- `scan --verbose` prints the summary without shortening: every vulnerability with its fixed versions and a link.
- In a terminal `scan` shows what it is doing and prints the verdict and the headings in colour (not with `NO_COLOR`).
- Policy: `file` in an exception names the CI file it is for, `known` limits an exception for a component to the vulnerabilities and signals that
  were known when it was written.

### Changed: the verdict

- `PASS` → `FAIL`: a critical finding in a CI workflow stops the build, for example a `pull_request_target` job that gets the code of the
  pull request with `gh pr checkout`. Before, only `ci-audit` failed. The rule is `critical-ci-finding`; a high finding is a warning (`serious-ci-finding`).
- `PASS` → `FAIL`: an npm lockfile entry with several hashes, of which one is not the hash of the registry. npm accepts a file with any of them.
- `PASS` → `INCOMPLETE`: the lockfile of a workspace that is out of sync with the `package.json` of a member (npm, pnpm).
- The packages of workspace members in a package-lock.json of version 1 are analysed. Before, they were left out without a message.
- `FAIL` → warning: a package from a mirror whose SHA-512 value (npm) or hashes (Python) in the lockfile are those of the registry
  (`lockfile-notes`). Another hash, SHA-1 only, git and folders still fail.
- `PASS` → `INCOMPLETE`: an answer of npm without the hash of a package or an answer of PyPI without the list of files. Such an answer is damaged.
- New warning: a version that the public registry does not have.
- `ci-audit`: a checkout under a privileged trigger is no longer critical if `actions/checkout` refuses the code of a fork (v7, and the last releases
  of v2 to v6) or if its condition admits only code of the same repository.

### Changed: the printed text

- The printed summary is written for a person: what stops the build by package, the most urgent first, with the reasons, the way into the project
  and the version that fixes it. For a package from another source it shows the lines for the policy. `summary.md`, the job summary of GitHub
  Actions and all other reports keep their form. Scripts should use the exit code and `report.json`.

### Fixed

- yarn 1 and pnpm: packages from git, a folder or an address without `resolved` are read as the package manager reads them, also if the address
  has an `@`. A pnpm override counts only for the `package.json` it applies to.

### Security

- A user, password or token in the address of a package or repository was copied into the reports, the SBOMs and error messages. Now it is written
  as `***`. If the addresses in your project have credentials, look at the reports that you have shared, and replace the credentials.
- An index address whose user comes from a variable (`https://${X}@pypi.org/simple`) is not trusted: the value can name another server.
- Versions 1.0.0 to 1.6.0 are retracted in `go.mod`, because they do not have the security fixes. They can still be installed by their number.

## [1.6.0] - 2026-12-27

This version reads projects more exactly. Rule for all formats: an entry of a lockfile is analysed or named. A project that passed before can now be
`INCOMPLETE` or `FAIL`, because `ssca` sees packages that it did not see before.

### Security

In all of these cases a project could pass although a part of its packages was not checked.

- Lockfiles and manifests: field names are compared exactly, as npm, uv, Poetry and Pipenv do it. Before, `"Version"` next to `"version"` could
  show `ssca` another version than the one that is installed. Quoted keys of yarn 1 lockfiles are read.
- PyPI: an index or a file address outside of PyPI in uv.lock, poetry.lock or Pipfile.lock is a violation (`SSCA-LOCKFILE-SOURCE`), as for npm.
  Accepted are the mirrors of the policy (`registries`), `internal.registry` and `https://download.pytorch.org/whl`. Without a lockfile the
  package sources of uv and Poetry in `pyproject.toml` are checked.
- PyPI: dependencies that `pyproject.toml` leaves to setuptools are read (requirements files, `setup.cfg`); a `setup.py` that declares
  dependencies makes the result incomplete.
- Maven: profiles are activated as Maven does it (property, JDK, operating system, file), also by the options in `.mvn/maven.config`. A
  condition that cannot be decided makes the result incomplete.
- Lockfile entries that no dependency leads to are analysed (yarn 4, Pipenv) or make the result incomplete (yarn 1, pnpm, uv, Poetry). Workspace
  patterns with `**`, `{a,b}` and `!`, folders with `portal:` and `file:`, and packages from git in lockfiles of pnpm 5 and 6 are read.
- A VEX document that the policy of the scanned project names cannot suppress a vulnerability of the CISA KEV list. An exception with a date,
  `--vex` and `--policy` can.

### Changed

- A Python requirements file that the scan does not use is listed under "Not covered by this scan" if it needs packages that the graph does not
  have, and makes the result incomplete, as a lockfile does. `coverage_ignore` or `uncovered_lockfiles: warn` in the policy accepts it.
- PyPI without a lockfile: a pre-release is chosen only if the requirement names one or if there is no other version, as pip does it.
- A Maven repository for snapshots only is no finding if the build uses no SNAPSHOT version.

### Fixed

- PyPI: a package that has only pre-releases was "not found", and versions such as `1.0.0.beta2` were not understood.
- PyPI: a requirement with a condition such as `sys.platform == "linux"` (the name before PEP 508) or `python_version == "3.*"` was left out. The
  conditions now have the results of pip; one that is not valid or not known counts as met.
- PyPI: dependencies of Poetry with several constraints (`python = "<3.9"`) and with extras are read.
- An empty entry in the `rules` of a policy crashed the program; it is an error of the policy now (exit code 3).

## [1.5.3] - 2026-12-25

### Changed

- Within 1.x the commands, flags, exit codes, the policy format and the fields of `report.json` stay compatible. The README no longer calls
  `ssca` a research prototype whose interfaces may change.
- `--reachability`: for a package that the lockfile takes from another place than the npm registry (a mirror, git), the archive of the registry
  is analysed only if the lockfile has its hash. Otherwise all dependencies of the package count as used.

### Security

These three matter if you scan projects that you do not trust.

- Files outside of the git repository of the project (without one: outside of the scanned folder) and the files in `.git` are not read as
  requirements, lockfiles, CI files or policy. Before, `-r ../../file` in a requirements file or a symbolic link could bring lines of any
  readable file into the report. Such an entry makes the result incomplete, and a line that is no valid requirement is no longer quoted.
- `--reachability` requested the download address that `package-lock.json` or `yarn.lock` names, whatever the host was, also one of the internal
  network. Now only the npm registry is asked.
- Control characters in names of packages and files reached the terminal and the reports, and after a line break a name could give commands to
  GitHub Actions (`::error::`). They are replaced now.

## [1.5.2] - 2026-12-25

### Fixed

- `--reachability`: source files of the project over 2 MB and files or folders that could not be read were skipped without a word, and the
  packages that only they use counted as not reachable: their vulnerabilities did not block the build, and the VEX document called them
  "not affected". Now files up to 40 MB are read; if a file cannot be read, these packages are `unknown`, and the report names the file.
- `--reachability`: source files over 4 MB inside a package were skipped too, so a package that only they use counted as not reachable. Now
  files up to 40 MB are read, and a package with a larger one may use all its dependencies.
- Maven: dependencies of another type than `jar` and `bundle` were left out without a word, for example Groovy as `<type>pom</type>`, `ejb` or
  `test-jar`; a project with only such dependencies passed. Now every type counts, as in Maven.
- Maven: an artifact with a classifier no longer hides the version of the plain jar. Maven chooses the version of each on its own.
- Maven: a version or scope in the `dependencyManagement` of a POM or its parent wins over an imported BOM, also if the import stands first.
  Before, that of the BOM was used, for example the version of Spring Boot instead of the one that the project declares: vulnerabilities could
  be missed, and test dependencies of a library could be listed.
- Maven: modules are read at any depth. Before, those below the eighth level were left out without a word.
- An answer of OSV.dev, EPSS or CISA KEV without the data that was asked for (`{}`) counted as "no vulnerabilities". Now the result is
  incomplete (exit code 2).
- A result that could not be written to the standard output (`ssca graph --json > file` on a full disk) ended with exit code 0. Now it is 2,
  with the reason; a violation or another error keeps its code.
- SBOMs of other tools: `ssca sbom --validate` and `ssca diff` skipped packages without a purl, so an SBOM with four such packages out of
  five could reach 100 %. Now they count in the assessment, and `diff` names them and ends with exit code 2.
- SPDX SBOM: a licence expression ("MIT OR ISC") is written as the declared licence, not as `NOASSERTION`. CycloneDX SBOM: licence text that
  is no SPDX expression is written as a name; as an expression it made the document invalid.
- Two scans of the same data give the same report: the order of the accepted findings and, for PyPI packages with several GitHub links, the
  source repository could change from run to run.
- An answer "gone" (410) of a registry was read from the cache as an empty document.
- npm without a lockfile: a package that the project installs under another name (`"vite": "npm:rolldown-vite@7.3.1"`) is used for every
  dependency on that name if the version fits, as npm does it. Before, the graph had an additional package that npm does not install.

## [1.5.1] - 2026-12-25

### Fixed

- `go install` of 1.5.0 gave a program that called itself 1.4.0, also in reports and SBOMs. The programs of the release and the GitHub
  action were not affected.

## [1.5.0] - 2026-12-25

### Added

- `ssca scan --recursive` audits every project of a repository in one run. Every project has its own report, the worst verdict counts.
- The repository is a GitHub action. It downloads the program of its version and compares it with a checksum that is part of the action.
- PyPI: lockfile hashes that belong to no file on PyPI are reported (`SSCA-HASH-UNKNOWN`), also if another hash of the entry matches. They
  do not block a build.

### Changed

- Reports: violations, warnings and findings that differ only in the component or file are one row. Warnings about CI workflows name the
  file and the line.
- A prerelease is compared with the version published before it and no longer with the last stable one. This removes false signals, for
  example for `chromium-bidi`, which comes with puppeteer.

### Fixed

- Maven: two BOMs that import each other made the scan hang for ever.
- Maven: a BOM that is a module of the project is read from the project; the gaps of an imported BOM are reported.
- CI audit: `uses: $/path`, a reference to the same repository, was reported as an action without a version.
- yarn: a resolution for one parent (`a/x`) applies to that parent only.
- npm without a lockfile: aliases (`npm:real@^1`) are resolved.
- The message about missing EPSS or KEV data names the source that failed.

### Security

- Built with Go 1.27.5. It fixes seven vulnerabilities of the Go standard library: CVE-2026-97044, CVE-2026-97047, CVE-2026-97048,
  CVE-2026-97049, CVE-2026-97050, CVE-2026-97053 and CVE-2026-97054. Whether they can be exploited through `ssca` was not examined.

## [1.4.0] - 2026-12-25

A project that passed with 1.3.1 can end with `INCOMPLETE` (exit code 2) in this version, see the first entry.

### Changed

- Lockfiles that a scan does not read, also those of unsupported package managers, are named and make the analysis incomplete. The policy
  can exclude them with `coverage_ignore` or allow them with `uncovered_lockfiles: warn`.
- The signals of a changed publisher, a young new dependency and a version jump expire 90 days after the release.
- Several advisories of low or medium severity no longer add up to a critical risk score, unless one of them is in CISA KEV
  or has no severity rating.

### Fixed

- Maven: a parent POM or BOM of a dependency that cannot be read makes the analysis incomplete. Before, nothing was said about it.

## [1.3.1] - 2026-12-23

### Added

- Reports list the lowest version that fixes the most advisories of a component, and the dependency that brings the component in.

### Changed

- `report.html` has the same sections as `summary.md`.

### Fixed

- `vuln.fixed` names only fixed versions of the package itself, not those of other packages of the same advisory.

## [1.3.0] - 2026-12-23

### Added

- Maven: dependency confusion is checked for the groupIds in `internal.scopes`.
- Maven: versions that the POMs do not fix (ranges, `LATEST`, `RELEASE`, snapshots) are named.
- Maven: a relocated artifact is reported as deprecated.
- Maven: a very young dependency that a release adds is a signal, as for npm and PyPI.

## [1.2.2] - 2026-12-15

### Added

- CI audit of `.gitlab-ci.yml`: service images, includes and components without a pinned commit, evaluated untrusted variables.
- `verify-artifact --repo gitlab.com/group/project` and provenance of npm and PyPI packages that are built on GitLab.com.

### Fixed

- Packages built on GitLab.com runners were reported as built by an untrusted builder.

### Security

- The trusted prefix `gitlab-org/gitlab-runner/` is removed, because nothing verified it.

## [1.2.1] - 2026-12-10

### Added

- `SECURITY.md` with a private way to report vulnerabilities.
- The provenance bundle is attached to the release as `ssca.intoto.jsonl`, for verification without the GitHub API.

### Security

- `golang.org/x/crypto` 0.61.0, because of GO-2026-5932 (the unmaintained package `openpgp`).

## [1.2.0] - 2026-11-27

### Changed

- Typosquatting for npm uses the names with at least 50,000 downloads and also checks a mistyped popular name with a common prefix or
  suffix.

## [1.1.1] - 2026-11-27

### Fixed

- `graph`, `sbom`, `verify-artifact` and `typosquat` check a sealed data snapshot as `scan` does.
- `diff` and `sbom --validate` reject flags that they ignored before.

## [1.1.0] - 2026-11-26

### Added

- Policy: `extends: builtin` with `disable`, and `thresholds.unpinned_dependencies`.
- `diff --mode release-vs-release` rates an added package with less than 7 days of release history as high.
- `typosquat` confirms a match with the release history; `--names-only` works without network.
- `ci-audit --json` and `--sarif`, `sbom --now`, `ssca --version`.

## [1.0.7] - 2026-11-26

### Security

- `require_provenance` accepted a repository whose name only contains the expected one (`evil-axios/axios` for `axios/axios`). The
  repository must now be exactly the expected one.

## [1.0.6] - 2026-11-26

### Changed

- A flag after the directory, flags that have no effect together and a directory without project files are usage errors (exit code 3).
  Before, such flags were ignored.

## [1.0.5] - 2026-11-25

### Changed

- Provenance that the registry announces but does not serve is a warning. Before, it was reported as a failed verification.

## [1.0.4] - 2026-11-24

### Fixed

- `require_provenance` without registry data makes the analysis incomplete. Before, the package was reported as unsigned.

## [1.0.3] - 2026-11-22

### Changed

- `sbom` adds suppliers, licenses and hashes from the registries by default; `--no-enrich` writes the data of the lockfile only.

## [1.0.2] - 2026-11-20

### Added

- The inputs and expected results of the thesis experiments, see [REPRODUCE.md](REPRODUCE.md).

## [1.0.1] - 2026-11-20

### Fixed

- `verify-artifact` rejected GitHub artifact attestations from GitHub-hosted runners.

## [1.0.0] - 2026-11-20

First public version: dependency graph, SBOMs, vulnerabilities, integrity and provenance, package risk, CI audit, policy and reports for
npm, PyPI and Maven.

[Unreleased]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.7.1...main
[1.7.1]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.5.3...v1.6.0
[1.5.3]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.5.2...v1.5.3
[1.5.2]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.5.1...v1.5.2
[1.5.1]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.0.7...v1.1.0
[1.0.7]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.0.6...v1.0.7
[1.0.6]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.0.5...v1.0.6
[1.0.5]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/Vlad-Mirzoian/supply-chain-audit/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Vlad-Mirzoian/supply-chain-audit/releases/tag/v1.0.0
