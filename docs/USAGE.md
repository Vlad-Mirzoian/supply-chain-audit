# ssca usage reference

Detailed behaviour of the `ssca` commands. For installation and a quick start
see the [README](../README.md). Every command prints its flags with `-h` (or
`ssca help COMMAND`).

- [Exit codes and incomplete results](#exit-codes-and-incomplete-results)
- [Commands](#commands)
- [Dependency scopes](#dependency-scopes)
- [Ecosystems and lockfiles](#ecosystems-and-lockfiles)
- [Integrity and provenance](#integrity-and-provenance)
- [Vulnerabilities and VEX](#vulnerabilities-and-vex)
- [Malicious-package signals and typosquatting](#malicious-package-signals-and-typosquatting)
- [CI audit](#ci-audit)
- [Policy](#policy)
- [Data cache and offline snapshots](#data-cache-and-offline-snapshots)
- [Output files and reproducibility](#output-files-and-reproducibility)
- [Environment variables](#environment-variables)

## Exit codes and incomplete results

| Code | Meaning |
|---|---|
| 0 | no policy violation (or `-h`) |
| 1 | policy violation: the build is blocked |
| 2 | the analysis is incomplete and nothing was violated, or the result could not be written |
| 3 | usage error: bad flag, flag after the arguments, missing directory or one without project files, unknown `--ecosystem`, invalid policy or VEX document |
| 4 | self-check failure: a file of a sealed data snapshot was changed |

The subcommands print text for people and give scripts these exit codes;
`graph`, `diff`, `sbom --validate`, `ci-audit`, `verify-artifact` and `cache`
also have `--json`.
Flags go before the arguments (`ssca scan --offline .`, not `ssca scan .
--offline`): a flag after them is a usage error, because it would otherwise be
ignored.

An incomplete result is not reported as a pass, unless the policy of `scan`
sets `thresholds.incomplete_analysis: warn` (then a run without violations
passes and the report still lists the reasons). It says so at the end of the
first line ("— INCOMPLETE (n reasons, see below)") and ends with exit code 2;
this includes `sbom`, whose documents then carry the reasons (a CycloneDX
composition `incomplete` of the root plus `ssca:incomplete` properties, the
SPDX creation comment). The printed summary and `summary.md` list the reasons
in a compact form: duplicates (one per Maven module) are dropped and data
missing from the offline snapshot is folded into one line that names the first
packages; `report.html` has the same lines, and `scan --verbose`, `report.json`
and `graph --json` keep every reason.

Causes of an incomplete analysis include: registry or metadata sources that
could not be read (one reason per source with the number of components), a
lockfile or Python requirements file in the project directory that the scan does not cover (see
[Coverage](#coverage)), a dependency that cannot be resolved, a parent POM or BOM
of a Maven dependency that cannot be read, a lockfile that is out of sync with its
manifest or has entries that nothing leads to, requirements that cannot be
analysed, a condition of a Maven profile that cannot be decided, a CI workflow that cannot be
parsed, a local action without `action.yml`, and a policy condition that fails
at run time. The answer "not found" from a registry is not a failure.

Lockfiles, requirements files, CI files and the policy of the project are read
only if they belong to its git repository or, without one, to the scanned
folder. So `-r ../base.txt` works within a repository; in a copy without `.git`,
scan the folder that holds both files with `--recursive`. Files in `.git` and
links that lead out of the repository are not read either.

## Commands

### scan

    ssca scan [flags] [dir]

Full audit: dependency graph, SBOMs, vulnerabilities, integrity and
provenance, malicious-package signals, CI audit, risk scores and the policy
decision. Writes its reports to `--out` (default `ssca-out`).

| Flag | Meaning |
|---|---|
| `--recursive` | scan every project in the directory and its folders, see [Several projects](#several-projects-in-one-repository) |
| `--out DIR` | output directory for reports and the evidence bundle |
| `--policy FILE` | policy file; `builtin` forces the built-in policy |
| `--vex FILE` | VEX document (OpenVEX or CycloneDX), repeatable |
| `--offline` | use only the cached data snapshot, no network |
| `--cache DIR` | cache / data snapshot directory |
| `--now TIME` | evaluation time (RFC 3339), for reproducible runs |
| `--include-dev` | also report vulnerabilities of development and test dependencies |
| `--runtime-only` | leave development and test dependencies out entirely |
| `--ecosystem E` | audit only `npm`, `pypi` or `maven` |
| `--resolve` | ignore lockfiles and resolve from manifests |
| `--reachability` | package-level reachability analysis (downloads archives) |
| `--provenance=false` | skip Sigstore verification of npm provenance and PEP 740 attestations |
| `--no-metadata` | skip registry metadata (health and malice signals) |
| `--verbose` | print the summary without shortening: every package and vulnerability, with explanations and links |
| `--quiet` | do not print the summary |

The printed summary is for a person: the verdict; what stops the build, by
package, the most urgent first, with the reasons, the way into the project (a
direct dependency, or the one that brings it in) and the version that fixes it;
the warnings; the vulnerabilities that the policy does not stop; what could not be
checked; and where the full report is. For a package from another source it shows the lines for `registries` of the policy, if
nothing else is wrong with it. In a terminal the verdict and the headings are in
colour (not with `NO_COLOR`), and a line on standard error says what the scan is
doing. Do not parse this text in a script: use the exit code and `report.json`.

### accept

    ssca accept [flags] [dir]

Writes exceptions for the known vulnerabilities that stop the build, so that a
project can use `scan` in CI while they are being fixed. It reads the reports of
the last scan and needs no network.

| Flag | Meaning |
|---|---|
| `--out DIR` | output directory of the last scan (default `ssca-out`); after `scan --recursive` the exceptions are for all projects |
| `--policy FILE` | policy file, if the scan was run with one |
| `--days N` | how long the exceptions hold, 1 to 365 days (default 90) |
| `--reason TEXT` | reason that is written to every exception |

- **What is accepted.** Violations of `critical-reachable-cve` and of the risk
  band, if the score comes from vulnerabilities. An exception is for one version of
  a package and for one finding or, for the score, for the vulnerabilities and
  signals that were known (`known`). Another version, another critical
  vulnerability or a score with something new in it stops the build again.
- **What is not.** Everything else that stops the build is listed for you to decide:
  malicious releases, vulnerabilities of the CISA KEV list, hashes and sources,
  dependency confusion, signatures, CI findings and rules of your own. If a package
  has such a violation, its other vulnerabilities are not accepted either. Reasons
  of an incomplete analysis are listed too; an exception does not change them.
- **Where to.** Without a policy file the command creates `.ssca/policy.yaml` with
  `extends: builtin`. An existing file is not changed: the entries go to standard
  output and everything else to standard error. If `exceptions` is the last key of
  the file or not in it yet, `ssca accept >> .ssca/policy.yaml` adds them.
- **Old reports.** A report of another version of ssca, of another policy or of a
  lockfile that has changed since the scan is refused with exit code 3.

The exit code is the one that the next scan can be expected to have: 0, 1 if
something is left that stops the build, 2 if only an incomplete analysis is.

### graph

    ssca graph [--tree] [--depth N] [--json] [dir]

Prints the dependency graph summary (components, edges, cycles, conflicts,
depth and scope distribution). `--tree [--depth N]` prints the dependency tree
with repeated subtrees shown once (not with `--json`, which lists every
component with its depth and scope). `graph` ends with exit code 2 when the graph
is incomplete (also with `--json`) and marks the first line of its summary with
`INCOMPLETE`. A conflict is a dependency whose versions are known but none
satisfies the range; a dependency whose data could not be fetched is only a
reason of incompleteness (an unresolved npm optional dependency is a note).
Without a lockfile the text output warns as `sbom` does (see below).

### sbom

    ssca sbom [--out DIR] [--no-enrich] [--now T] [dir]
    ssca sbom --validate FILE [--min-score N] [--json]

Writes CycloneDX 1.6 and SPDX 2.3 documents with the CISA minimum elements. By
default the SBOM is enriched from the registries, with the same metadata as a
`scan`: suppliers, licenses, the SHA-1 that Maven Central publishes next to a
jar and, for PyPI packages without a lockfile hash, the SHA-256 of every file
of the release as the PyPI Simple API lists it (with `--offline` from the data
snapshot; what is not there stays empty). `--no-enrich` writes only what the
lockfiles and manifests record and needs no network: fast, but without
suppliers and licenses, and without hashes for projects that have no lockfile,
so that `--validate` rejects most such SBOMs. The supplier is written only when the package metadata
declares one. All hashes recorded by the lockfile are kept; hashes from the
registry are used only when the lockfile records none, and only in the SBOM:
the integrity check compares the lockfile with the registry.

When the npm or PyPI dependencies come without a lockfile (`requirements.txt`,
`pyproject.toml`, `package.json` alone, or `--resolve`), `sbom`, `graph` and
`scan` (on standard error) warn: their hashes are not pinned by the project,
and every version that the manifests do not pin exactly, transitive ones
included, is resolved at the time of the run and can differ from what an
installation gets. For npm such a graph is also incomplete (exit code 2); for
PyPI the warning is the only sign, unless the policy of `scan` sets
`thresholds.unpinned_dependencies: fail`, which makes it an incomplete analysis
as well. A lockfile pins both (`uv lock`, `poetry lock`,
`pip-compile --generate-hashes`, `npm install --package-lock-only`); a
requirements file that pins every package with `--hash` counts as locked.

Maven has no lockfile, but an exact version in a POM always gives the same
artifact. The same commands name the Maven dependencies, transitive ones
included, whose version the POMs leave open: a range (`[1.0,2.0)`), `LATEST`,
`RELEASE` or a `-SNAPSHOT`. `unpinned_dependencies: fail` makes them an
incomplete analysis too. The modules of the project itself do not count.

`--now T` (RFC 3339) is the creation time of the SBOMs instead of the time of
the run. The serial number of the CycloneDX document and the namespace of the
SPDX document derive from the root and that time, so the same project and the
same data snapshot (`--offline`) give byte-identical SBOMs.

In SPDX 2.3, which has no field for it, the generation context (the CycloneDX
lifecycle phase, `pre-build` for an SBOM made from lockfiles and manifests) is
stated in the creation comment ("Generation context: pre-build."), next to the
reasons of an incomplete analysis.

`--validate` scores an existing SBOM (of any tool) against the 11 CISA minimum
elements and decides: exit code 2 if the SBOM states that it is incomplete (the
dependency relationships element then counts as not met), 1 if it has no
components or the score is below `--min-score` (default 80 %, at most two
elements missing), otherwise 0. `--min-score` and `--json` apply only to
`--validate`, and the flags of SBOM generation (`--out`, `--ecosystem`,
`--runtime-only`, `--resolve`, `--no-enrich`, `--now`), the data-source flags
(`--offline`, `--cache`: the reasons of an incomplete SBOM come from the file)
and a project directory are usage errors with it.

### diff

    ssca diff [--mode M] [--json] [--offline] [--now T] A.json B.json

Compares two SBOMs with purl normalisation (PEP 503 for Python names) and
reports added, removed and changed components and the Jaccard similarity.
Modes: `declared-vs-observed` (default), `release-vs-release`,
`vendor-vs-generated`.

In `release-vs-release` a package that only the second SBOM has is *young*,
and high instead of medium, when its first release is less than 7 days (the
`cooldown_days` of the built-in policy) before the creation time of the second
SBOM, or before `--now`. The release history comes from deps.dev or, for a
package that deps.dev has not indexed yet, from the npm registry or the PyPI
Simple API, through the cache (`--cache`, `--offline`); it is read only for
added packages and only in this mode (`--now`, `--offline` and `--cache` are
usage errors in the other modes). A package that no source knows is not
young. An age that cannot be judged is unknown, not old: a history without
release dates, or a first release later than the time it is judged against (a
wrong `--now` or SBOM timestamp, or a name that was deleted and registered
again).

Exit code 1 if a change is high or critical (a phantom component, changed
provenance, a hash mismatch of the same version, a young added package);
otherwise 2 if one of the SBOMs states that it is incomplete (its missing
packages may be no real change; `--json` lists the reasons under
`incomplete`), one has packages without a purl, which cannot be compared
(`no_purl`), or the age of an added package is unknown (`unknown_age`),
else 0.

### typosquat

    ssca typosquat [--ecosystem npm|pypi] [--top N] [--names-only] [--offline] [--now T] NAME...

Checks package names against the built-in dictionary of popular packages,
scoring them as `scan` does, and confirms a match as `scan` does: a name with
an established release history (see
[Malicious-package signals](#malicious-package-signals-and-typosquatting)) is
`ok` with the reason, and an npm name with downloads comparable to its target
or a maintainer in common with it is a companion package. A match whose release
history cannot be read stays suspect with the reason; a name that is not in the
registry is suspect as well. The registry data is read through the cache
(`--cache`, `--offline`); `--now` fixes the time against which the history is
judged. `--names-only` compares the names with the dictionary only and needs
no network. Exit code 1 if a name looks like a popular package.

The built-in dictionaries hold 15 000 PyPI projects and 16 831 npm packages with
at least 50 000 downloads a month (October 2026). A name is compared by
weighted edit distance, known affixes (`-js`, `-utils`, `node-`, …), reordered
tokens and, for npm, a look-alike scope and a known affix around a mistyped name
(`typecript-cli` → `typescript`, at most 0.85). A match needs a target with at
least 100 times the downloads of the name; for a name of unknown popularity the
smallest count of the dictionary is assumed.

### ci-audit

    ssca ci-audit [--json | --sarif] [dir]

Audits GitHub Actions workflows and GitLab CI files; see [CI audit](#ci-audit).
`--json` prints the audited files, the findings and the reasons of an
incomplete audit (`incomplete`); `--sarif` prints the findings as SARIF 2.1.0
for code scanning, with the reasons of an incomplete audit as tool execution
notifications of an unsuccessful invocation. The exit code is that of the text
output.

### verify-artifact

    ssca verify-artifact [--bundle FILE] [--repo REPO] [--builder IDS] [--sha512 HEX] [--json] ARTIFACT

Verifies a file against a Sigstore bundle (default `<artifact>.sigstore.json`).
`--repo` names the expected repository of the signing CI job: a GitHub
repository (`owner/name`, `github.com/owner/name` or its URL), whose workflows
GitHub Actions signs for, or a GitLab.com project (`gitlab.com/group/project`,
also in subgroups, or its URL), whose pipelines GitLab.com signs for (the
certificate names `https://gitlab.com/group/project//.gitlab-ci.yml@REF`); case
does not matter;
`--builder` replaces the list of trusted builders, separated by commas (see
[Integrity and provenance](#integrity-and-provenance)).

### cache

    ssca cache [--cache DIR] [--json]
    ssca cache seal [--cache DIR]

See [Data cache and offline snapshots](#data-cache-and-offline-snapshots).

`-h` prints the usage of any command and exits with 0, as does `ssca help
COMMAND`.

## Dependency scopes

Every component carries the scope in which it is used: `runtime`, `optional`,
`provided`, `extra`, `development` or `test`.

The graph always holds development and test dependencies (npm
`devDependencies`, uv/PEP 735 dependency groups, poetry groups, the `develop`
section of Pipfile.lock, Maven `test` scope, Python development and test
requirement files such as `requirements-dev.txt`, `requirements-test.txt`,
`requirements/dev.txt` or `docs/requirements.txt`) next to the runtime,
optional and provided ones, and the packages that only an extra of the Python
project itself needs (scope `extra`: pip, uv and Poetry install extras only on
request, so they are treated like development dependencies). A package that a
runtime dependency also needs is runtime.

- **Checked in every scope:** known-malicious versions (OSV `MAL-` records),
  lockfile hashes and sources, and the malicious-package indicators, because
  the install scripts of development tools run on developer machines and in CI,
  where tokens with publishing rights are available.
- **Vulnerabilities** of development and test dependencies are reported only
  with `--include-dev`, with the exposure factor c = 0.6 (development) or 0.3
  (test). Optional and provided components count as production code (c = 1.0
  direct, 0.8 transitive).
- **`--runtime-only`** leaves development and test dependencies out of the
  graph, the SBOM and every check (the runtime view that other scanners report).
- **`dev_heuristics: false`** in the policy limits registry metadata and
  indicators to the production scopes.
- **Reachability analysis** covers production packages only. A package is
  `unknown`, not unreachable, if the project has no source files or if some of
  them could not be read (over 40 MB, no permission, a link to a folder outside
  the project); the report names them.

Development requirement files are resolved with the runtime versions fixed, so
the production part of the graph does not change; `-e .` is ignored there, and
a pin that conflicts with the runtime requirements makes the analysis
incomplete.

The `dev`/`optional` flags of package-lock.json are checked against its
`dependencies`/`optionalDependencies` chains: a package marked `dev` that a
production package needs keeps the derived scope (also with `--runtime-only`)
and is reported as `SSCA-LOCKFILE-SCOPE`; peer dependencies are not used for
this check. An entry of package-lock.json that no dependency requires is
installed by `npm ci` anyway: it is kept, attached to the project, and reported
as `SSCA-LOCKFILE-EXTRANEOUS`.

In the SBOMs, development and test components carry the CycloneDX scope
`excluded` (npm packages also `cdx:npm:package:development`), and SPDX relates
them with `DEV_DEPENDENCY_OF` or `TEST_DEPENDENCY_OF` instead of `DEPENDS_ON`.
Policy rules can test `component.production` (runtime, optional or provided).

## Ecosystems and lockfiles

| Ecosystem | Inputs |
|---|---|
| npm | package-lock.json (v1–v3), yarn.lock (v1 and berry), pnpm-lock.yaml; workspaces |
| PyPI | uv.lock, poetry.lock, Pipfile.lock, requirements files (with `-c` constraints), pyproject.toml, setup.cfg |
| Maven | pom.xml with parents, BOM imports, properties, profiles and multi-module projects |

A directory with several ecosystems (e.g. package.json next to pyproject.toml)
is audited as one project; `--ecosystem` restricts the audit to one of them.
The root of such a project is the project itself, a generic component named
after the directory (`pkg:generic/NAME`, with the version that all manifests
state if they agree), not the package of one of its ecosystems.
`--resolve` ignores lockfiles and resolves versions from the manifests. A
pre-release (`2.0rc1`) of a PyPI package is chosen only if the requirement names
one or if there is no other version, as pip does it.

Every package of a Python lockfile is analysed, also one that only another system
needs. Without a lockfile the conditions of the requirements
(`; sys_platform == "win32"`) are evaluated for Linux x86-64 with CPython 3.12. If
`requires-python` (or `python` of Poetry, `python_requires` of `setup.cfg`) does not
allow 3.12, it is the next newer version that is allowed, or else the next older one.
A package that only another system or Python version needs is not analysed then. The
summary and the reports name the direct dependencies that were left out for this
reason; the verdict does not change.

The names of fields are read as the package manager reads them: npm, uv, Poetry
and Pipenv do not know `"Version"` in place of `"version"`. ssca ignores such a
field too, and a note names it.

**setuptools.** If `pyproject.toml` leaves the dependencies to setuptools
(`dynamic = ["dependencies"]`), ssca reads the files that it names, and
`install_requires` of `setup.cfg`. A `setup.py` is a program, which ssca does not
run: if it declares dependencies, the analysis is incomplete.

### Maven profiles

ssca activates the profiles of the POMs as `mvn` without options would do it on
Linux x86-64 with Java 25: `property`, `jdk`, `os`, `file` and
`activeByDefault`. The options that every build of the project gets count too:
`-P` and `-D` in `.mvn/maven.config` and `-D` in `.mvn/jvm.config`.

- A note names the profiles that were chosen for this Java version or system,
  and those that change the dependencies but are not active.
- A condition that ssca cannot decide, for example on a variable of the
  environment, makes the analysis incomplete if the profile changes
  dependencies, modules or repositories. So does an option in
  `.mvn/maven.config` that ssca does not know, or another settings file (`-s`)
  that can change what is installed.
- In the POM of a dependency only the variables that computers and CI systems
  usually set (`env.CI`, `env.JAVA_HOME`) cannot be decided. Others count as not
  set, and a note names the profiles that depend on them.
- `settings.xml` of the user and options on the command line of the real build
  are not part of the project, and ssca does not see them.

### Several projects in one repository

`ssca scan --recursive DIR` scans every project in the directory and its folders
on its own, as `ssca scan FOLDER` would, and ends with the worst verdict: `FAIL`
if one project has a violation, else `INCOMPLETE` if one could not be analysed
completely, else `PASS`.

- **What is a project.** A folder with one of the project files in the table
  above. A workspace member (npm, yarn, pnpm, uv) or a Maven module whose
  dependencies are already in the graph of another project is not scanned again,
  unless it has a lockfile or a `requirements.txt` of its own. Folders with
  a manifest without dependencies are counted, not scanned.
- **The repository itself** is always the first project (`.`), even without
  dependencies: the CI configuration is audited there, once, and there the
  report lists the lockfiles that no project reads (see [Coverage](#coverage)).
- **Policy.** One policy applies to all projects: `--policy` or
  `.ssca/policy.yaml` of `DIR`. A policy file in a folder below it is not
  applied, and the summary says so. Projects whose lockfile (without one, whose
  manifest) `coverage_ignore` names are not scanned; the summary counts them.
- A project that cannot be loaded makes the verdict `INCOMPLETE` and does not
  stop the scan of the others.
- A `package.json` without a lockfile is resolved from the registry and is always
  an incomplete analysis. Examples and test data are best left out:
  `coverage_ignore: [examples, tests]`.

The output is described under
[Output files](#output-files-and-reproducibility). `graph` and `sbom` read one
directory.

### Coverage

A scan reads the project files of one directory or, with `--recursive`, of all
projects below it. It also looks through the
folders below it for lockfiles that it does not read: those of other projects in
the repository (`api/uv.lock` next to a front end) and those of package managers
that ssca does not support (Bun, Deno, PDM, pixi, Gradle, Cargo, Composer, Go,
Bundler, NuGet, pub, Mix, SwiftPM, CocoaPods). The reports list them under "Not
covered by this scan" with the reason and, where ssca can read the file, the
command that scans it (`project.uncovered_lockfiles` in `report.json`). With the
default policy they make the analysis incomplete, because a pass would look like
one for the whole repository.

A Python project can have several lists of dependencies: `requirements.txt` next
to `poetry.lock`, `requirements/production.txt` next to `requirements/base.txt`.
The graph comes from one of them. Another one in the folder of the project is
listed in the same way if it has a requirement that no package of the graph
meets; an export of the lockfile is not listed.

- `coverage_ignore` in the policy names files and folders that need no scan here,
  for example test data or a folder that a job of its own scans:
  `coverage_ignore: [examples, "test/**/fixtures", api/uv.lock]`. The paths start
  at the project directory; `*` matches within one name, `**` any number of
  folders. The report still counts the ignored files.
- `thresholds.uncovered_lockfiles: warn` only lists them.
- `--ecosystem E` limits the check to the lockfiles of that ecosystem.

Folders with installed packages, build output and caches are not searched
(`node_modules`, `vendor`, `dist`, `build`, `target`, `coverage`, `.venv`,
`.tox`, `.cache` and similar). In other folders only lockfiles are looked for: without
`--recursive` a `requirements.txt` or a `pom.xml` in another folder is not
reported. `graph` and `sbom` do not make this check.

### Lockfiles that are out of sync

A lockfile must lock every dependency it is meant to lock; otherwise it is out
of sync and the analysis is incomplete:

- **npm.** A dependency declared in package.json, or required by a locked
  package, that has no entry in package-lock.json, yarn.lock or pnpm-lock.yaml
  (optional and peer dependencies may be missing; the yarn `resolutions` field
  and yarn 4 catalogs from `.yarnrc.yml` are applied). The same holds for a
  direct dependency that package-lock.json locks outside the SemVer range of
  package.json (`npm ci` refuses such a file; tags, aliases, git, file, link
  and workspace references are not ranges), for a pnpm-lock.yaml specifier that
  differs from package.json (overrides recorded in the lockfile are accepted)
  and for a `link` entry that points to a folder the lockfile does not
  describe. A package-lock.json entry without a version makes the analysis
  incomplete. In a workspace the package.json of every member is compared in the
  same way, as `npm ci` and `pnpm install --frozen-lockfile` do it. For npm this
  also holds for the folder of a `file:` dependency, if it is in the project.
  The project's own dependencies come from package.json; a missing
  or different root entry of package-lock.json is a note. A yarn.lock that is
  not a lockfile is an error.
- **Python.** A dependency declared in pyproject.toml (also dependency groups
  and extras unless `--runtime-only`) or in the Pipfile that uv.lock,
  poetry.lock or Pipfile.lock does not lock (for uv.lock the requirements that
  uv recorded for the project are compared). Requirements that cannot be
  analysed (editable, VCS, URL or local-path lines) and a lockfile package that
  comes from git, a URL or a local path also make the analysis incomplete.
- **Maven.** A dependency of the project whose coordinates use a property that
  no POM defines makes the analysis incomplete (Maven stops); in the POM of a
  dependency such an entry is left out with a note, as Maven does.
  Dependencies of every type count, and like Maven ssca chooses the version of
  each type and classifier on its own. A `war`, `ear` or `rar` contains its
  dependencies; they are not analysed, and a note names the archive.

Every entry of a lockfile is either analysed or named. An entry that no
dependency of the project leads to is left over from an earlier state, or it
belongs to something that ssca does not read:

- yarn 4 and Pipenv install every entry, so ssca analyses it as a dependency of
  the project; for yarn 4 a note names such entries.
- yarn 1, pnpm, uv and Poetry do not install it. The analysis is incomplete and
  names the entries. Writing the lockfile again removes them (`yarn install`,
  `pnpm install`, `uv lock`, `poetry lock`).

The same rule holds for workspaces: the patterns may use `*`, `**`, `{a,b}` and
`!`, and a `package.json` of a member that cannot be read makes the analysis
incomplete. The packages that a folder in the project needs (`portal:` of yarn,
`file:` of pnpm) are analysed as well.

A dependency that cannot be resolved (no version in range, registry
unreachable, missing pom version) makes the analysis incomplete; only npm
optional dependencies may be missing.

## Integrity and provenance

**Lockfile hashes.** Every lockfile hash is compared with the registry for each
algorithm both record (npm: sha512 with `dist.integrity`, sha1 with
`dist.shasum`; PyPI: sha256). Each component records the outcome in
`hash_check` (`verified`, `partly-verified`, `mismatch`, `no-lockfile-hash`, `other-source`,
`no-registry-hash`, `not-on-registry`, `unavailable`), which rules can read as
`component.hash_check`; `report.json` counts the outcomes and the summary
states how many hashes were verified. Registry data that cannot be fetched
makes the analysis incomplete.

A PyPI lockfile entry has the hashes of several files, and an installer accepts
a file with any of them. If some match and others belong to no file on PyPI, the
finding `SSCA-HASH-UNKNOWN` (medium) names the component. It blocks nothing,
because maintainers delete broken files of a release and lockfiles keep their
hashes; compare the entry with a freshly written lockfile.

An npm entry can have several hashes as well, and npm accepts a file that matches
one of the strongest algorithm. So each of them has to be the hash of the registry;
one that is not is `SSCA-HASH-MISMATCH`.

A version that the public registry does not have (it was removed there, or never
published) is the finding `SSCA-VERSION-NOT-FOUND` (medium). It blocks nothing;
packages that the policy names as internal are not meant.

**Package sources.** An npm package that the lockfile downloads from anywhere
but the public registry (another host, git, a local path) is an integrity
finding (`SSCA-LOCKFILE-SOURCE`), as is a registry URL that names another
package or version. For a Python lockfile the same holds for an index or a file
address outside of PyPI; `https://download.pytorch.org/whl` is accepted.
Mirrors are listed in the policy (`registries: [https://...]`, an entry covers the
addresses below it), the organisation's registry in `internal.registry`. Without a lockfile the package
sources in `pyproject.toml` and `uv.toml` are checked
(`SSCA-REPOSITORY-SOURCE`). The hashes of a package from another accepted source
are not compared.

**Registry in the settings of the project.** npm, Yarn and pnpm can replace the
address of the public registry in a lockfile by the one of their settings. ssca reads
the registries, also those of single scopes, from `.npmrc`, `.yarnrc`, `.yarnrc.yml`
and `pnpm-workspace.yaml` of the project. A registry that is neither public nor in the
policy (`registries`, `internal.registry`) is treated like such an address in the
lockfile, and the finding names the file. If the settings cannot be decided, for
example because they name another settings file, the analysis is incomplete. The
settings of the user (`~/.npmrc`) and of the CI system are not part of the project, and
ssca does not see them.

**Mirrors.** A package from another address is no violation if the lockfile itself
proves that it is the same: an npm entry with the SHA-512 value of the registry, or a
Python entry that has only hashes of files of this version on PyPI. An installer
accepts no other file, whatever the server sends. The finding is
`SSCA-LOCKFILE-MIRROR` (medium) and blocks nothing. It stays a violation if a hash
differs, if there is only SHA-1 or none, for git and folders, whose content is not
compared with a hash, and if the registry did not answer.

**Credentials in addresses.** A user, password or token in the address of a package
or repository is not repeated in reports, SBOMs and messages: `https://***@host/...`.

Maven searches the repositories that a POM declares
(`<repositories>`, `<pluginRepositories>`, also in parents) before Maven
Central, so each one outside Central is an integrity finding of the project
(`SSCA-REPOSITORY-SOURCE`, high) unless the policy names it as a mirror or as
the internal registry; one over plain HTTP is critical in every case, and ssca
itself does not download from it. A repository for snapshots only
(`<releases><enabled>false</enabled></releases>`) is no finding if the build uses
no SNAPSHOT version.

**Internal packages (dependency confusion).** The policy names the packages of
the organisation and the registry that they must come from:

    internal:
      scopes: ["@acme", com.acme]        # npm scope, Maven groupId
      names: [acme-utils, "net.other:lib"]
      registry: https://nexus.acme.example/

A Maven groupId covers the groups below it (`com.acme.core:billing`), but not
`com.acmeother`. A package that comes from elsewhere is
`SSCA-DEP-CONFUSION` (critical). For npm the address in the lockfile counts. For
Maven the finding means that a repository known to ssca, usually Maven Central, has
an artifact with the internal name, and that no POM of the project declares
`internal.registry`: Maven asks the declared repositories first, so with the
declaration the artifact comes from there. Repositories and mirrors of
`settings.xml` are not part of the project and ssca does not see them;
if the organisation sets its repository only there, declare it in the POM as
well or add an exception.

**Sigstore.** npm provenance and PEP 740 attestations are verified against the
Sigstore trusted root. An online run gets the root through TUF and saves a copy
in the data snapshot. If TUF is unavailable the copy is not used: signatures
stay "not checked", the analysis is incomplete and the exit code is 2. Only an
explicit `--offline` uses the copy; `scan` reports then state its date and age
(`trusted_root_copy` in report.json, `summary.md`, the HTML report), and so
does `verify-artifact`.

**Signer.** The certificate must belong to a CI job of the expected repository:
for npm the repository of the package metadata when it is on GitHub or
GitLab.com (a release whose certificate names another repository, as after a
move, is verified without this check), for PyPI the trusted publisher (GitHub
or GitLab). Releases of other hosts are verified without identity.

**Announced but not served.** When the registry metadata announces an
attestation but the registry does not serve it (the attestation URL answers
404, or with a response that is not an attestation document, or with a
document without the announced SLSA statement; npm does this for some
trusted-publishing releases), nothing can be verified, and it is no evidence of
tampering: `scan` reports `SSCA-PROV-UNAVAILABLE` and the built-in policy warns
(`provenance-unavailable`). An attestation that is served and does not verify is
`SSCA-PROV-INVALID` and fails the build (`integrity-failure`); a package named
in `require_provenance` whose attestation is not served stays unsigned
(`unsigned-artifact`). report.json counts these packages in
`counters.provenance_not_served`.

**Trusted builders.** A verified SLSA statement must name a trusted builder
(policy `trusted_builders`; an entry ending in `/` or `@` is a prefix). Default:
the GitHub-hosted runners, the builder IDs of npm's SLSA v0.2 statements and
the GitLab.com runners, never a runner that the Fulcio certificate calls
self-hosted. GitHub artifact attestations (`actions/attest-build-provenance`)
name the building workflow as builder; by default they are trusted when the
certificate states a GitHub-hosted runner and the builder is the workflow that
signed the statement. A build on GitLab.com names the runner of its project
(`https://gitlab.com/GROUP/PROJECT/-/runners/ID`, as npm writes it); by
default it is trusted when the certificate of GitLab.com states a
GitLab-hosted runner. Otherwise `scan` warns (`untrusted-builder`) and
`verify-artifact` fails (`--builder` replaces the list, e.g.
`--builder https://github.com/OWNER/REPO/.github/workflows/release.yml@` to
trust only one workflow).

## Vulnerabilities and VEX

Components are matched with OSV.dev; every advisory is checked again locally
with the version comparator of the ecosystem, aliases (e.g. GHSA and PYSEC
records of the same flaw) are merged, and findings are enriched with the CVSS
base score, the EPSS probability and the CISA KEV flag.

VEX documents (OpenVEX or CycloneDX, `--vex` or the policy key `vex:`) are
applied statement by statement: the latest statement about a vulnerability in a
component decides its status (statement `timestamp`, else the document
`timestamp`; CycloneDX `analysis.lastUpdated` or `updated`; equal or missing
times in the order of the files and statements), so a later `affected` or
`under_investigation` revokes an earlier `not_affected`. Only `not_affected`
and `fixed` suppress a finding; a suppressed finding stays in the report with
its justification, and every matched finding records `vex_status`. OpenVEX
vulnerability aliases are matched.

A document that the policy found in the project names (`.ssca/policy.yaml`)
cannot suppress a vulnerability of the CISA KEV list: a pull request could bring
the dependency and the statement together. The report says that the statement was
not applied. To accept such a vulnerability, use an exception with a date, or name
the document with `--vex` or the policy with `--policy`.

A statement without a product or vulnerability, with a missing or unknown
status, a `not_affected` without justification or impact statement (CycloneDX:
justification or detail), an unknown justification label or an unreadable
timestamp makes the document invalid (exit code 3), because a faulty document
could otherwise hide vulnerabilities silently.

## Malicious-package signals and typosquatting

Registry metadata (deps.dev, the npm registry and download counts, PyPI) gives
the release history, publishers, maintainers, install scripts, attestations
and new dependencies of each component; for Maven the POMs on Maven Central
give the dependencies and a relocation. From these ssca computes
malicious-package indicators (e.g. publisher changed, install script added,
provenance regression, young new dependency, dependency confusion) that enter
the composite risk score. Metadata that could not be read for some components
makes the analysis incomplete, with one reason per source, and
`meta.unavailable` per component. Without the release history of deps.dev, the
history and the previous version come from the npm registry or the PyPI Simple
API.

The *previous version* is the highest lower version that was published before the
release. A stable release is compared with stable ones only. A prerelease, or
a version with another suffix (`157.0.8090-0`, `33.0.0-jre`), is compared with
versions of any kind, because some packages publish nothing else.

A *young new dependency* is one that the previous version of the package did not
have and that was first published less than `cooldown_days` (default 7) before the
release that adds it. For Maven the compile and runtime dependencies that are not
optional are compared, parent POMs and BOMs included; dependencies with the same
groupId are skipped, because projects publish a new module together with the
release that needs it. If a POM of the previous version cannot be read, the
analysis is incomplete. *Deprecated* is the notice of the npm registry or, for
Maven, a POM that relocates the artifact to other coordinates: the old name gets no
further releases.

Three signals are about the circumstances of one publication: *publisher
changed*, *young new dependency* and *version jump*. They warn of a hijacked
release that nobody has examined yet, and stop counting when the release is more
than 90 days old (`weights.signal_max_age_days`). An expired signal
stays in `report.json` (`expired_signals`) and, marked as not counted, in
`report.html`; neither the risk score nor a policy rule uses it. Without a known
release date the signals count. The signals that describe the release itself
(install script, similar name, missing provenance, deprecation) do not expire.

Maven Central has no install scripts, no publisher in its API and no provenance,
so these indicators do not exist for Maven, and ssca has no dictionary of popular
Maven names for the typosquatting check. PGP signatures are not verified.

**Risk score.** The composite risk score combines the exposure c, the
vulnerabilities V, the health deficit H and the signals M:
CRS = 100 · (1 − (1 − c·V)(1 − 0.4·H)(1 − M)). V joins the advisories of a
component by a noisy-OR of CVSS/10 · (0.3 + 0.7·EPSS). It is limited by the most
severe advisory: at most 0.39 if all are low and 0.69 if the worst is medium. A
vulnerability that is known to be exploited (CISA KEV) and an advisory without a
severity rating lift the limit.

A typosquat match is dismissed for an established package: first release at
least two years before the evaluation time, at least five releases, spread over
at least one year (release history from deps.dev, else from the registry; for
npm the downloads and maintainer checks follow). The dismissal is counted
(`typosquat_dismissed`) and named in the report notes; the components record
`first_release_at` and `releases`.

## CI audit

`ci-audit` (and `scan`) audits the workflows of `.github/workflows`, the local
actions they use (`uses: ./path` or `uses: $/path`, also through another local action; composite
steps get the same checks as workflow steps, in the context of the workflows
that use them; container actions get the image check), the other `action.yml`
files of `.github` and of the repository root, and `.gitlab-ci.yml`. Every
finding carries a line number for SARIF. Steps shared through YAML anchors are
reported once, at their definition.

Checks of GitHub Actions:

- actions and container images referenced by a tag or branch instead of a full
  commit hash or digest, including job `container:` and `services:` images
  (`ci.action_ref_type` = `image`);
- privileged triggers (`pull_request_target`, `workflow_run`, `issue_comment`)
  that fetch pull-request code (`untrusted-checkout`: actions/checkout of a head
  reference or `refs/pull/`, `gh pr checkout`, git commands with `pull/N/head`
  or a head reference). It is critical, with three exceptions, see
  [below](#checkouts-that-are-not-critical);
- under `workflow_run`, a download of an artifact of the triggering run
  (`untrusted-artifact`: `actions/download-artifact` with `run-id`,
  `dawidd6/action-download-artifact`, `gh run download`, `downloadArtifact` in
  github-script), high when later commands run, medium otherwise;
- missing or `write-all` token permissions;
- package installation without `--ignore-scripts`;
- untrusted input interpolated into shell commands or into the JavaScript of
  `actions/github-script` (recognised anywhere inside an expression);
- remote scripts piped into a shell.

#### Checkouts that are not critical

- **actions/checkout refuses it** (medium). Under `pull_request_target` and
  `workflow_run`, actions/checkout takes no code of a fork since v7.0.0, and since
  v6.1.0, v5.1.0, v4.4.0, v3.7.0 and v2.8.0 of the versions before: the step fails.
  ssca knows these releases by their tags and commits. For the commit of a newer
  release it has only the comment behind it (`# v7.1.0`), so the finding is high. It
  stays critical with `allow-unsafe-pr-checkout`, with an older release, and if
  another event that outsiders can start, for example `issue_comment`, starts the
  workflow too: actions/checkout checks nothing then.
- **A condition admits only code of the same repository** (medium), and
  actions/checkout takes exactly this code:
  `if: github.event.pull_request.head.repo.full_name == github.repository`, or for
  `workflow_run` the same comparison with `github.event.workflow_run.head_repository.full_name`
  or `github.event.workflow_run.event == 'push'`.
- **The job only fetches the code** (high): `git fetch` in a job without a git command
  that puts code into the work tree (`checkout`, `switch`, `reset`, `merge`, `pull` and
  similar) and without a local action. Make sure that the job does not run the code in
  another way, for example after `git archive`. `gh pr checkout` is always critical.

Checks of GitLab CI (`.gitlab-ci.yml`; files that it includes are not read):

- `image` and `services` images without a digest (`unpinned-image`,
  `ci.action_ref_type` = `image`; an image named through a variable is not
  judged);
- remote configuration (`include: remote:` or an `include` URL);
- files of another project without `ref` or with a `ref` that is not a full
  commit hash, and CI/CD components whose version is not a full commit hash
  (`unpinned-include`, `ci.action_ref_type` = `none` or `tag`; components of
  `gitlab.com/components` are medium, others high);
- package installation without `--ignore-scripts`, remote scripts piped into a
  shell, `pip install` without a lockfile or hashes;
- `eval`, `sh -c` or `bash -c` of a CI variable that the author of a commit or
  merge request chooses (`CI_COMMIT_MESSAGE`, `CI_COMMIT_REF_NAME`,
  `CI_MERGE_REQUEST_TITLE` and similar): GitLab passes variables to the shell
  as data, so only a command that evaluates them again runs their value.

A local action without `action.yml` in the repository and a workflow file that
cannot be read or parsed make the analysis incomplete.

`ci-audit` ends with exit code 1 if it finds something critical or high. In `scan` the policy decides: with the built-in one a critical finding stops the
build (`critical-ci-finding`), a high one is a warning (`serious-ci-finding`), and so
is an unpinned action or image (`unpinned-ci-action`).

### GitHub action

    - uses: Vlad-Mirzoian/supply-chain-audit@d8a17cf286fd34151fe468f394cb335d468c8599 # v1.7.1

runs `ssca scan --recursive` on the checked-out repository, writes the summary to
the job and ends with the exit code of the scan. It runs on Linux (x64, arm64),
macOS and Windows (x64) and needs only `permissions: contents: read`.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | directory to audit |
| `recursive` | `true` | `false`: the directory alone, without the projects below it |
| `policy` | | policy file or `builtin`; without it `.ssca/policy.yaml` applies if it exists |
| `args` | | more flags of `ssca scan`, separated by spaces: `--include-dev --reachability` |
| `upload-sarif` | `false` | show the findings in code scanning; the job needs `security-events: write`, and `path` has to be the root of the repository, because the paths of the findings are relative to it |
| `artifact` | `ssca-report` | name of the artifact with the reports and SBOMs, empty for none; two uses in one workflow need two names |
| `cache` | `true` | keep the downloaded registry and advisory data between the runs; ssca refreshes it after a day |
| `binary` | | an ssca program to use instead of the release, for runners without access to github.com releases |

The outputs are `verdict` (`PASS`, `FAIL`, `INCOMPLETE` or `ERROR`), `exit-code` and
`report`, the directory with the reports. Later steps of the job can call `ssca`.

The version of the action decides the version of ssca. The action downloads the
program from the release and compares it with the SHA-256 in `action/SHA256SUMS`,
a file of the action and not of the release: a workflow that pins the action to a
full commit hash runs exactly one program, whatever happens to the release. The
commit of a release is printed by

    git ls-remote https://github.com/Vlad-Mirzoian/supply-chain-audit 'v1.7.1^{}'

### Templates

The templates in [`docs/ci`](ci) (GitHub Actions and GitLab CI) follow these
rules: every action and image is pinned, the ssca binary is checked against its
hash and the data snapshot is kept in the CI cache; `ssca ci-audit` finds
nothing in them. A complete GitLab pipeline with audit, keyless signing
(`cosign sign-blob` with the GitLab ID token) and `ssca verify-artifact` as
release gate is the
[`.gitlab-ci.yml` of the demo project](https://github.com/Vlad-Mirzoian/supply-chain-audit-demo-npm/blob/main/.gitlab-ci.yml).

## Policy

Without `--policy`, `scan` uses `.ssca/policy.yaml` (or `.ssca/policy.yml`) of
the project directory when it exists and the built-in policy otherwise;
`--policy FILE` names another file and `--policy builtin` forces the built-in
policy. The summary, `report.json` (`policy`: source, SHA-256, discovered,
extends) and `manifest.json` state which policy was applied.

**Inheritance.** A policy file with `extends: builtin` changes the built-in
policy: its rules apply except those listed in `disable`, a rule of the file
replaces the built-in rule with the same id (for example `cooldown` with
`action: fail`), the other rules of the file are added, and a threshold that
the file does not set keeps its built-in value (`fail_on_band: none` switches
the band rule off). `report.json` then also records the SHA-256 of the
built-in policy (`policy.extends`), because a new version of ssca may change
its rules. A rule id in `disable` that the built-in policy does not have, a
baseline rule, a rule of the file itself, and `disable` without `extends` are
errors. A policy file without `extends` replaces the built-in policy as a
whole: its thresholds and rules are all that apply, apart from the baseline
rules below. An example of such a file:

```yaml
thresholds:
  fail_on_band: critical
  warn_on_band: high
internal:
  scopes: ["@acme"]
  registry: https://npm.acme.internal/
rules:
  - id: critical-cve
    when: vuln.severity == 'critical' and component.production and not vuln.suppressed
    action: fail
  - id: cooldown
    when: component.release_age_days < 7
    action: warn
exceptions:
  - component: pkg:npm/lodash
    rule: critical-cve
    reason: 'accepted until upgrade (SEC-1)'
    expires: 2027-06-30
vex:
  - vex/not-affected.openvex.json
```

The built-in policy fails on the critical risk band, warns on high, fails an
incomplete analysis and contains these rules: `known-malicious`,
`exploited-in-runtime`, `critical-reachable-cve`, `integrity-failure`,
`unsigned-artifact`, `dependency-confusion`, `provenance-regression`,
`critical-ci-finding` (fail) and
`untrusted-builder`, `provenance-unavailable`, `provenance-missing`, `cooldown`,
`unpinned-ci-action`, `serious-ci-finding`, `lockfile-notes` (warn; a mirror, a hash
or a version that the registry does not know). Their conditions are in
[`internal/policy/policy.go`](../internal/policy/policy.go).

**Baseline rules.** Every policy also applies three rules that a policy file
cannot remove or weaken: `known-malicious`, `integrity-failure` and
`exploited-in-runtime` fail the build for a finding that no rule of the policy
failed or excepted. The policy file is part of the project, so the pull request
that adds a malicious or tampered package could otherwise also delete the rule
that stops it. Such violations are marked `baseline` in report.json and
"(baseline)" in the summary.

**Exceptions** accept one result: an exception must name a component, a
file, a finding or a rule and has a reason and an expiry date; it is listed in the
report. A component without a version means all versions. `file` is for findings in
CI files, with the path in the repository. `known` limits an exception for a
component: it holds only while the component has no other vulnerabilities and signals
than the named ones, which is useful for the risk score.

```yaml
exceptions:
  - component: pkg:npm/lodash@4.17.20
    rule: critical-reachable-cve
    reason: 'the function is not used (SEC-2)'
    expires: 2027-06-30
  - component: pkg:npm/lodash@4.17.20
    rule: band-critical
    known: [GHSA-35jh-r3h4-6jhm, GHSA-29mw-wpgm-hmr9]
    reason: 'the update is planned (SEC-2)'
    expires: 2027-06-30
  - file: .github/workflows/preview.yml
    rule: critical-ci-finding
    reason: 'runs only after an approval (SEC-3)'
    expires: 2027-06-30
```

An expired exception no longer applies and is listed as the warning
`exception-expired`, which does not change the exit code. `ssca accept` writes the
exceptions for known vulnerabilities, see [accept](#accept).

**Type checking.** Policy conditions are type-checked: a misspelt field or key
stops the scan with exit code 3. Rules can use these fields:

| Group | Fields |
|---|---|
| `component` | `purl`, `name`, `ecosystem`, `version`, `scope`, `production`, `direct`, `depth`, `release_age_days`, `crs`, `band`, `subtree_risk`, `hash_check` |
| `vuln` | `id`, `aliases`, `cvss`, `epss`, `kev`, `severity`, `reachable`, `suppressed`, `fixed` |
| `finding` | `id`, `kind`, `rule`, `severity`, `title`, `suppressed` |
| `ci` | `rule`, `action_ref_type`, `file` |
| `signals` (true or false), `signal_values` (numbers) | `install_script`, `install_script_added`, `publisher_changed`, `provenance_regression`, `young_new_dependency`, `version_jump`, `cooldown`, `dependency_confusion`, `deprecated`, `typosquat` |

A CI rule on `ci.action_ref_type` applies only to the findings about a
reference (`unpinned-action` on GitHub, `unpinned-image` and `unpinned-include`
on GitLab). A condition that fails at run time makes the decision incomplete.

`require_provenance` maps package names to the repository their releases must
be built from (`axios: github.com/axios/axios`): a release without a valid
attestation is `unsigned-artifact`, one built from another repository
`unexpected-source` (the repository of the certificate or of the signing
workflow must be exactly that one). `reachability: true` turns on
`--reachability`; `verify_provenance: false` or `true` decides whether
attestations are verified, also against `--provenance` on the command line
(`scan` warns when it overrides the flag).

`thresholds.unpinned_dependencies` decides about PyPI dependencies that come
from manifests without a lockfile (versions resolved at the run, no hashes
pinned by the project; see [sbom](#sbom)): `warn` (default) only warns on
standard error, `fail` makes the analysis incomplete (exit code 2 under
`incomplete_analysis: fail`), as npm without a lockfile always is. It also
decides about Maven versions that the POMs do not fix (ranges, `LATEST`,
`RELEASE`, snapshots).

`thresholds.uncovered_lockfiles` (`fail`, the default, or `warn`) and
`coverage_ignore` decide about lockfiles that the scan does not read, see
[Coverage](#coverage).

Other keys: risk weights and thresholds, `registries` (mirrors),
`internal.registry`, `trusted_builders`, `dev_heuristics`, `vex:` (relative
paths are resolved against the directory of the policy file) and
`data_snapshot` (see below).

## Data cache and offline snapshots

Every response of a data source is cached on disk (default `$SSCA_CACHE`, else
the user cache directory, e.g. `~/.cache/ssca`). An online run reuses cached
responses younger than 24 h (`SSCA_CACHE_TTL`, a Go duration, changes this);
`--offline` uses only the cache and never goes to the network, so a run can be
repeated exactly from the same data snapshot. A request that a server rejects
with HTTP 429 or 5xx is retried up to three times; when the server says how
long to wait (`Retry-After`, seconds or a date), ssca waits that long, at most
60 s.

`ssca cache [--cache DIR] [--json]` shows the state of a cache directory: the
responses per data source, how many an online run would reuse, their dates and
sizes, and the saved trusted root. It only reads; the directory must be named
by `SSCA_CACHE` or `--cache`. Exit code 2 if some entries are damaged, 4 if its
`ssca-seal.json` is.

`ssca cache seal` freezes a snapshot: it writes `ssca-seal.json` with the
SHA-256 hash of every file and prints the seal ID. Offline runs on a sealed
cache (`scan`, `graph`, `sbom`, `diff`, `typosquat`, `verify-artifact`) check
every file they read against it; a changed or added file, or a damaged
`ssca-seal.json`, stops the run with exit code 4 before any result is printed
or written. A policy can require a sealed snapshot
(`data_snapshot: sealed`, or `data_snapshot: sha256:<seal id>` for one seal);
online runs refresh the cache and ignore the seal.

## Output files and reproducibility

`scan --out DIR` writes:

| File | Content |
|---|---|
| `summary.md` | the summary in Markdown, as in the job summary of GitHub Actions: decision, bands, lockfiles that are not covered, violations, warnings, accepted exceptions, fixed versions of vulnerable components, direct dependencies with the highest subtree risk, development dependencies, CRA candidates, reasons of incompleteness; entries that differ only in the component or file are one row, which names three of them, and long tables are cut |
| `report.json` | full machine-readable report: components, findings, scores, fixed versions, decision |
| `report.html` | standalone HTML page: the sections of the summary in the same order without the cuts (the components or files that a row does not name unfold in it), then the 40 highest scores with their parts, all findings and the notes |
| `findings.sarif` | findings for GitHub code scanning |
| `sbom.cdx.json`, `sbom.spdx.json` | CycloneDX 1.6 and SPDX 2.3 SBOMs |
| `manifest.json` | evidence bundle: SHA-256 of every output, tool version, policy, data snapshot ID |

`scan --recursive --out DIR` writes the overview of the repository to `DIR` and
the files above for every project to `DIR/projects/FOLDER`, laid out like the
repository (`DIR/projects` itself holds those of the root):

| File | Content |
|---|---|
| `summary.md`, `report.html` | the overall verdict, a table of the projects, the violations of all projects, lockfiles that are not covered, reasons of incompleteness |
| `repository.json` | the same as data: verdict, exit code and the projects with their verdicts and the folders of their reports |
| `findings.sarif` | the findings of all projects in one run, with paths relative to the repository |
| `manifest.json` | SHA-256 of the files above and of the `manifest.json` of every project |

**Fixed versions.** For every component with reported advisories the reports
name the version in which they are fixed and the direct dependency that brings
the component in (`fixed_versions` in `report.json`: `fixed_in`,
`brought_in_by`, `fixes`, `remaining`). The candidates are the later versions
of the package that the advisories name as fixed; the one that fixes the most
of the reported advisories is taken, and of several the lowest. Findings
suppressed by VEX do not count.

The table repeats what the advisories say and is no instruction to install the
version. The scan does not check whether it is compatible with the project,
and it can have advisories and risk signals of its own, so a lower CRS is not
promised. A transitive component is best updated through a newer version of
the dependency that brings it in. If there is none, its version can be
overridden (Maven `dependencyManagement`, npm `overrides`, Yarn `resolutions`,
uv `override-dependencies`) at the risk that the dependency does not work with
it. Every component is looked at on its own, so modules of one product can
have different versions in the table; update them together. In `vuln.fixed` a
finding lists all fixed versions of the package, one per release line.

Each scan removes the outputs of an earlier run from `--out` (and from its folder
`projects`) before writing the new ones, so `manifest.json` covers every ssca file in the directory. With
`--now` the manifest, the generated VEX document and `report.json`
(`evaluated_at`) carry that time, and two
runs over the same data snapshot give the same findings, scores, worst paths
and decision (only timings and the network cache counters may differ).

## Environment variables

| Variable | Default |
|---|---|
| `SSCA_CACHE` | cache directory (user cache dir + `/ssca`) |
| `SSCA_CACHE_TTL` | reuse time of cached responses in online runs (`24h`) |
| `SSCA_NPM_REGISTRY` | `https://registry.npmjs.org` |
| `SSCA_NPM_DOWNLOADS` | `https://api.npmjs.org/downloads/point/last-month/` |
| `SSCA_PYPI_INDEX` | `https://pypi.org` |
| `SSCA_MAVEN_REPO` | `https://repo1.maven.org/maven2` |
| `SSCA_DEPSDEV` | `https://api.deps.dev/v3` |
| `SSCA_OSV_API` | `https://api.osv.dev/v1` |
| `SSCA_EPSS` | `https://api.first.org/data/v1/epss` |
| `SSCA_KEV` | CISA KEV catalogue |

The registry and API variables point ssca at mirrors or test servers.
