# Architecture and security

How `ssca` works inside: for people who want to change it, and for those who
want to judge how far they can rely on it. Its use is described in the
[README](../README.md) and in [USAGE.md](USAGE.md).

- [How a scan works](#how-a-scan-works)
- [Rules that every change keeps](#rules-that-every-change-keeps)
- [Services it asks](#services-it-asks)
- [Security](#security)
- [Dependencies](#dependencies)

## How a scan works

`cmd/ssca` reads the command line and prints the results. `internal/core` runs
the steps of a scan:

| Step | Package | What happens |
|---|---|---|
| 1 | `eco/npm`, `eco/pypi`, `eco/maven` | read the lockfiles and manifests and build one graph of components (`model`); without a lockfile, `resolve` chooses the versions from the registry data, as the package manager does |
| 2 | `vuln`, `risk`, `ciaudit` | at the same time: look up vulnerabilities, collect registry metadata, check the CI workflows |
| 3 | `integrity` | compare the hashes and download addresses of the lockfile with the registry, verify provenance (Sigstore) |
| 4 | `risk` | look for signs of malicious packages and for names that imitate popular ones (`data` holds the lists) |
| 5 | `reach`, `vuln` | with `--reachability`: find out which packages the code imports; apply VEX documents |
| 6 | `risk`, `policy` | compute the risk scores and evaluate the policy |
| 7 | `report`, `sbom` | write the reports and the SBOMs |

`ssca accept` only reads the reports of a scan again (`report`) and writes the policy
file; the rest of `ssca` never writes into the project, except for the output directory.

With `--recursive`, `core` first finds the projects of the repository and runs
these steps for each of them.

## Rules that every change keeps

- **Missing data is never a pass.** Whatever could not be read or fetched is
  added to the `Incomplete` list of the graph or the report, and the scan ends
  with exit code 2.
- **All requests to the data services go through `netx`**, which caches the
  answers. That is what makes `--offline` and sealed snapshots work. The one
  exception is the Sigstore trusted root, which `sigstore-go` downloads.
- **Nothing of a scanned project or of a package is run.** `ssca` starts no
  other programs, package managers included.
- **The same data gives the same report**, also in the order of its entries.
- **Differences between npm, PyPI and Maven stay in `eco`.** A new ecosystem
  implements `common.Plugin`.

## Services it asks

| Service | For | Gets |
|---|---|---|
| OSV.dev | vulnerabilities and malicious packages | names and versions |
| deps.dev | publication dates, source repository and OpenSSF Scorecard of a package | names and versions |
| npm registry, PyPI, Maven Central | versions, hashes, metadata, provenance | names and versions |
| EPSS (first.org) | probability that a vulnerability is exploited | CVE numbers |
| CISA KEV | vulnerabilities that are exploited | nothing |
| Sigstore | the trusted root for signatures | nothing |

The names of private packages are sent too. Other addresses for the registries
and services are set with [environment variables](USAGE.md#environment-variables).

## Security

**Trusted** are the person who runs `ssca`, a policy given with `--policy`, and
the answers of the services above. **Not trusted** are the scanned project with
all its files, and the packages it depends on.

| Threat | Protection | What remains |
|---|---|---|
| A crafted lockfile or manifest crashes `ssca` | parsers in Go, fuzz tests for some of them; a crash ends with an exit code other than 0 | the build stops without a report |
| A huge file or answer exhausts the memory | an answer of a service is limited to 256 MB, a source file to 40 MB | lockfiles have no limit |
| A project or package runs code during the scan | packages are not installed, no other program is started | |
| A pull request changes the policy so that it passes | three baseline rules cannot be removed: known malware, failed integrity, exploited vulnerabilities; the report names the policy file and its hash | other rules can be relaxed: review changes of the policy, or give it with `--policy` from outside the pull request |
| A pull request brings a vulnerable package and a VEX document that calls it harmless | a document named by the policy of the project cannot suppress an exploited vulnerability (CISA KEV) | other vulnerabilities can be suppressed this way: review changes of the VEX documents, or name them with `--vex` |
| A lockfile or manifest is written so that `ssca` reads less than the package manager installs | the formats are read as the package managers read them; an entry that is not analysed is named, and the result is incomplete | a difference that nobody knows of |
| A lockfile takes a package from another server | a violation for npm and PyPI, unless the policy names the server or the lockfile has the complete hash of the registry, so that an installer accepts no other file; for Maven the repositories of the POMs are checked | `settings.xml` and other settings outside of the project are not seen |
| A service does not answer or sends an empty answer | the result is incomplete, not a pass | a wrong answer gives a wrong result |
| Someone changes the stored answers | `ssca cache seal`: a changed file stops an offline run with exit code 4 | an unsealed cache is not protected |
| A project names a file of the computer, for example `-r ../../secret`, or holds a link to one, so that its content appears in the report | lockfiles, requirements, CI files and the policy are read only if they belong to the git repository (without one: to the scanned folder), and `.git` is left out (`boundary`); lines of a requirements file that are no requirements are not quoted | parent POMs, Maven modules and VEX documents that the policy names are read outside of it too; the report can then list their packages |
| An address in the project has a password or token, which then appears in a report that others see | it is replaced by `***` in reports, SBOMs and messages | the files of the project itself are not checked for secrets |
| The lockfile names an address of the internal network | archives come from the package registry only; other addresses are compared, not requested | |
| A package name or an advisory text inserts HTML into a report, controls the terminal or gives a command to GitHub Actions | the reports escape such text; control characters and command prefixes are replaced in every output | `report.json` and SARIF keep the names as they are, escaped as JSON |
| A forged release of `ssca` | checksums, signed build provenance, a build that can be repeated; the GitHub action checks the checksum of the program | whoever takes over the repository can publish a release |

Scan projects of other people in a job without secrets and without access to
internal systems, as for every tool that reads their files.

What counts as a vulnerability of `ssca` and how to report one is described in
[SECURITY.md](../SECURITY.md).

## Dependencies

The direct dependencies cover formats and rules that are easy to get wrong:
version rules of npm (`semver`), Python (`go-pep440-version`) and Maven
(`go-mvn-version`), TOML and YAML, CVSS scores, Sigstore signatures, and the
expressions of the policy (`expr`). The rest is the Go standard library. A new
dependency needs a reason of this kind in its pull request.

- Versions and hashes are fixed in `go.mod` and `go.sum`, GitHub actions by
  commit hash. Dependabot proposes updates every week.
- `govulncheck` looks for known vulnerabilities in every pull request and once
  a week. If one affects `ssca`, the fix comes as a new patch version.
- Every release has an SBOM of the program.
