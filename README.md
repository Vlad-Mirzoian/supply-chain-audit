# ssca: supply-chain audit for npm, Python and Maven

[![ci](https://github.com/Vlad-Mirzoian/supply-chain-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Vlad-Mirzoian/supply-chain-audit/actions/workflows/ci.yml)

`ssca` checks the dependencies and the CI workflows of a project in one run and
ends with a verdict for the build:

- **`FAIL`**: something breaks the policy, for example a package known to be
  malicious, a hash or a download address that does not match the registry, signs
  of dependency confusion, a critical or actively exploited vulnerability in
  production code, or a CI workflow that lets a pull request run code with the
  secrets of the repository.
- **`INCOMPLETE`**: something could not be checked, for example a lockfile that
  was not read or a data source that did not answer. It is not reported as a pass.
- **`PASS`**: nothing breaks the policy and the analysis has no known gap.
  Warnings are listed.

It is one program without an account or a server. It reads lockfiles and
manifests, does not install or run the packages, and does not upload your code:
the public services it asks (OSV.dev, deps.dev, the package registries, EPSS,
CISA KEV) get package names, versions and vulnerability IDs.

## Try it

This example project uses `eslint-config-prettier` 10.1.7, a release of a popular
npm package that was published by an attacker in July 2025:

    go install github.com/Vlad-Mirzoian/supply-chain-audit/cmd/ssca@latest
    git clone -b s4-compromised-dev-tool https://github.com/Vlad-Mirzoian/supply-chain-audit-demo-npm
    ssca scan supply-chain-audit-demo-npm

Without Go, take a ready-made program for Linux, macOS or Windows, see
[Installation](#installation). The scan takes about five seconds:

![Recording of the two commands: ssca ends with FAIL, because eslint-config-prettier 10.1.7 is a known malicious release](docs/demo.gif)

<details>
<summary>The output as text</summary>

```
FAIL acme-orders-api 1.4.0 (npm, 103 packages)

Stops the build (1 package)
  eslint-config-prettier 10.1.7 (direct, development)
    known malicious release (MAL-2025-6022)
    risk score 100 of 100; no fixed version is named

Warnings (2)
  qs 6.13.0 (brought in by express 4.21.2): 5 vulnerabilities, the worst is medium; risk score 59 of 100; fixed in 6.16.1
  Version is not on the public registry: eslint-config-prettier 10.1.7

Vulnerabilities that the policy does not stop (4 in 3 packages)
  body-parser 1.20.3 (brought in by express 4.21.2): 2 vulnerabilities, the worst is high; risk score 37 of 100; fixed in 1.20.9
  path-to-regexp 0.1.12 (brought in by express 4.21.2): 1 vulnerability, the worst is high; risk score 30 of 100; fixed in 0.1.13
  axios 1.21.0 (direct): 1 vulnerability, the worst is medium; risk score 26 of 100; fixed in 1.22.0

Lockfile hashes: 102 of 103 components verified against the registry; 1 version not on the registry.
Vulnerabilities of 1 development and test package are not reported (--include-dev reports them).
Policy: .ssca/policy.yaml (found in the project, extends the built-in policy).
Full report: ssca-out/report.html (exit code 1)
```

</details>

Do not run `npm install` in that branch. The full reports (HTML, Markdown, JSON,
SARIF) and the SBOMs are in `ssca-out/`; `--verbose` prints every vulnerability
with a link.

## Audit your project

    ssca scan .                # one project: the directory with its lockfile
    ssca scan --recursive .    # every project of a repository, the worst verdict counts
    ssca ci-audit .            # only the CI workflows; exits with 1 if it finds something

On GitHub the repository is an action, one step in a workflow:

```yaml
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Vlad-Mirzoian/supply-chain-audit@d8a17cf286fd34151fe468f394cb335d468c8599 # v1.7.1
```

The complete workflow and the GitLab template are in [Use in CI](#use-in-ci),
what blocks a build is set in the [policy](#policy).

## First scan of an existing project

Most projects have known vulnerabilities, so the first scan often ends with
`FAIL`. To use it in CI from the first day:

1. `ssca scan .` shows what stops the build, the most urgent first, and the version
   that fixes it. In a repository with several projects, `ssca scan --recursive .`
   shows it for all of them. Add `ssca-out/` to `.gitignore`.
2. Update what is easy to update, and scan again.
3. `ssca accept .` writes an exception for each known vulnerability that is left to
   `.ssca/policy.yaml`. It holds for this version of the package and for 90 days.
4. Look through the file, commit it and add the scan to [CI](#use-in-ci). A new
   vulnerability, or one that is still there after 90 days, stops the build.

`ssca accept` does not accept what is more than a known vulnerability: malicious
releases, vulnerabilities that attackers use already, packages with another hash
or from another source than expected, dependency confusion and dangerous
workflows. It lists them, and you decide.

## Features

| Part | What it does |
|---|---|
| Dependency graph | Full transitive graph from lockfiles or manifests, with the scope of every component (runtime, optional, provided, extra, development, test); detects lockfiles that are out of sync with their manifests |
| SBOM | CycloneDX 1.6 and SPDX 2.3 with the CISA minimum elements; scores SBOMs of other tools; SBOM diff |
| Vulnerabilities | OSV.dev advisories re-checked locally, aliases merged, CVSS, EPSS and CISA KEV; OpenVEX / CycloneDX VEX; optional package-level reachability |
| Integrity and provenance | Lockfile hashes compared with the registry, unexpected package sources and repositories, npm provenance and PEP 740 attestations verified with Sigstore, trusted SLSA builders |
| Package risk | Malicious-package indicators (publisher change, new install script, provenance regression, young new dependency, dependency confusion, …), typosquatting, a composite risk score with bands |
| CI audit | GitHub Actions: unpinned actions and images, privileged triggers with untrusted checkout or artifacts, token permissions, script injection, `curl \| sh`; GitLab CI: unpinned images, remote includes, files and components of other projects without a pinned commit, evaluated untrusted variables, `curl \| sh` |
| Policy and reports | YAML policy with type-checked rules, exceptions with expiry and non-removable baseline rules; JSON, SARIF, Markdown and HTML reports and an evidence manifest |

**Supported inputs**

- **npm:** package-lock.json (v1–v3), yarn.lock (v1 and berry), pnpm-lock.yaml, workspaces
- **PyPI:** uv.lock, poetry.lock, Pipfile.lock, requirements files, pyproject.toml
- **Maven:** pom.xml with parents, BOM imports and multi-module projects

## Installation

Requires Go 1.27 or later.

    go install github.com/Vlad-Mirzoian/supply-chain-audit/cmd/ssca@latest

or from a clone of the repository:

    go build -o ssca ./cmd/ssca

Prebuilt binaries for Linux, macOS and Windows are attached to the
[releases](https://github.com/Vlad-Mirzoian/supply-chain-audit/releases),
together with `SHA256SUMS` and SBOMs (SPDX, CycloneDX). Every binary has a
SLSA build provenance and an SBOM attestation signed with Sigstore; verify a
download with the GitHub CLI:

    sha256sum -c SHA256SUMS --ignore-missing
    gh attestation verify ssca_1.7.1_linux_amd64 --repo Vlad-Mirzoian/supply-chain-audit

Without access to the GitHub API, add `--bundle ssca.intoto.jsonl`; the file is
attached to the release.

## Commands

| Command | Purpose |
|---|---|
| `scan [dir]` | full audit with a verdict |
| `accept [dir]` | write policy exceptions for the known vulnerabilities of the last scan |
| `graph [dir]` | dependency graph summary, `--tree`, `--json` |
| `sbom [dir]` | write SBOMs with suppliers, licenses and hashes from the registries (`--no-enrich`: lockfile data only, no network); `--validate FILE` scores an SBOM against the CISA minimum elements |
| `diff A B` | compare two SBOMs; `release-vs-release` rates a newly added package with less than 7 days of release history as high |
| `typosquat NAME…` | check package names against popular packages, confirmed with the release history as in `scan` (`--names-only`: dictionary only, offline) |
| `ci-audit [dir]` | audit CI workflows and local actions (`--json`, `--sarif`) |
| `verify-artifact FILE` | verify a file against a Sigstore bundle |
| `cache` / `cache seal` | inspect or freeze the data snapshot |
| `version` | print the version (also `--version`) |

Examples:

    ssca graph --tree --depth 2 .          # dependency graph and tree
    ssca sbom --out sbom/ .                # CycloneDX and SPDX SBOMs
    ssca sbom --validate other-tool.cdx.json
    ssca diff --mode release-vs-release old.cdx.json new.cdx.json
    ssca typosquat loadsh crossenv         # -> lodash, cross-env

Main `scan` flags: `--recursive`, `--verbose`, `--out`, `--policy`, `--vex`, `--offline`,
`--now`, `--include-dev`, `--runtime-only`, `--reachability`. Every command prints its
flags with `-h` (or `ssca help COMMAND`); all details are in
[docs/USAGE.md](docs/USAGE.md).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | passed |
| 1 | policy violation: the build is blocked |
| 2 | analysis incomplete: something could not be checked, the report lists the reasons |
| 3 | usage error, for example a flag after the directory or an invalid policy |
| 4 | self-check failure: a sealed data snapshot was modified |

## Policy

Without `--policy`, `scan` uses `.ssca/policy.yaml` of the project if it exists
and the built-in policy otherwise. A policy that keeps the built-in rules and
adds what is specific to the project:

```yaml
extends: builtin          # the built-in rules and thresholds apply
disable: [cooldown]       # ... except these
internal:
  scopes: ["@acme"]
  registry: https://npm.acme.internal/
thresholds:
  unpinned_dependencies: fail   # PyPI without a lockfile: incomplete analysis
coverage_ignore: [examples]     # lockfiles in this folder need no scan
```

Lockfiles that a scan does not read (Cargo, Composer, Go, …) make the verdict
`INCOMPLETE` until the policy names them in `coverage_ignore` or sets
`uncovered_lockfiles: warn`.

Three rules always apply, whatever the policy says: known malicious packages,
integrity failures and exploited vulnerabilities in production code. How to write
own rules, exceptions and VEX documents is described in
[docs/USAGE.md](docs/USAGE.md#policy).

## Use in CI

On GitHub the repository is an action. This workflow audits every project of the
repository, shows the summary in the job, keeps the reports as an artifact and
fails if the policy is violated or the analysis is incomplete:

```yaml
name: supply-chain
on: [push, pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Vlad-Mirzoian/supply-chain-audit@d8a17cf286fd34151fe468f394cb335d468c8599 # v1.7.1
```

The commit is that of release 1.7.1 and pins the program that the action
downloads as well. To try the audit without blocking anything, add
`continue-on-error: true` to the step. All inputs, among them the upload to code
scanning, are in [docs/USAGE.md](docs/USAGE.md#github-action).

For GitLab CI, and for GitHub without the action, there are templates in
[docs/ci](docs/ci).

## Offline and reproducible runs

All responses of the data sources (OSV.dev, deps.dev, the registries, EPSS,
KEV, the Sigstore trusted root) are cached in `$SSCA_CACHE` (default
`~/.cache/ssca`). With `--offline` a scan uses only this snapshot, and with
`--now` it fixes the evaluation time, so the same snapshot gives the same
findings, scores and decision. `ssca cache seal` freezes a snapshot with a
SHA-256 manifest; a changed file then stops an offline run with exit code 4.

## Limitations

- Ecosystems: npm, PyPI and Maven only.
- Without `--recursive` a scan covers one directory. It names the lockfiles in
  the folders below, but not projects without a lockfile.
- ssca does not run the project: dependencies that `setup.py` computes are not
  analysed, and the report says so.
- Maven profiles, and the conditions of Python requirements without a lockfile, are
  evaluated for one system: Linux x86-64 with Java 25 and Python 3.12, or another
  version of Python if the project does not support 3.12.
- Settings outside of the project (`~/.npmrc`, `settings.xml` of the user) are
  not read.
- Reachability is package-level (import statements), not function-level.
- The malicious-package signals and typosquatting rely on registry metadata
  and deps.dev; they flag suspicious releases for review and are not a proof
  of malice.
- GitLab: GitLab.com only; files that `.gitlab-ci.yml` includes are not audited.
- Online runs depend on public services (OSV.dev, deps.dev, the registries).
  When one of them cannot be reached the result is incomplete (exit code 2),
  not a pass.
- Versions follow [Semantic Versioning](https://semver.org/): within 1.x the
  commands, flags, exit codes, the policy format and the fields of
  `report.json` stay compatible. A new version can still judge a project
  differently, because checks are added and fixed: pin the version in CI.

## Background

`ssca` was developed for the master's thesis *A Study of Security and
Transparency Issues in Software Supply Chains*. How to repeat the experiments of
the thesis offline is described in [REPRODUCE.md](REPRODUCE.md). The demo
repository [supply-chain-audit-demo-npm](https://github.com/Vlad-Mirzoian/supply-chain-audit-demo-npm)
shows the CI gate with one pull request per attack.

## Contributing

A false alarm, a missed problem or a project that `ssca` cannot read is worth an
[issue](https://github.com/Vlad-Mirzoian/supply-chain-audit/issues/new/choose).
How to send a change is described in [CONTRIBUTING.md](CONTRIBUTING.md), how
`ssca` works inside in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). The history
of the versions is in [CHANGELOG.md](CHANGELOG.md).

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). What `ssca` protects
against and what it does not is listed in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#security).

## License

MIT, see [LICENSE](LICENSE).
