# Reproducing the experiments of the thesis

The evaluation of ssca in the master's thesis *A Study of Security and Transparency Issues in Software Supply
Chains* (Section 4) is based on 84 stored ssca runs. All data they use (advisories, registry metadata, POMs, EPSS,
KEV, the Sigstore trusted root) was collected on one day, 25 November 2026, into one *data snapshot*, which was
then sealed. Each run can be repeated **offline** on that snapshot and gives the same result as in the thesis.
The thesis used ssca 1.0.5 to 1.2.0; a later version may change a run on purpose, and `expected.json` then
lists the change under `known_differences` of that run:

- since ssca 1.2.2, in `c3/npm` a release built on a GitLab.com runner is no longer reported as built by an untrusted
  builder;
- since ssca 1.3.0, the 19 runs of Maven projects also read the previous versions of the packages, which the snapshot
  does not contain. They need a [supplement](#the-supplements-for-later-versions); their results are the same, only the
  ID of the data snapshot differs;
- since ssca 1.5.0, a prerelease is compared with the version before it of any kind instead of the last stable one. 28 runs
  need a second supplement. In 27 of them only the ID of the data snapshot differs; in `a-prime/freeCodeCamp` the
  provenance regression of chromium-bidi, which the thesis calls probably benign, is no longer reported.
- since ssca 1.5.0, `a/paperless-ngx` has one finding more: a lockfile hash of zensical that belongs to no file on PyPI.

Since ssca 1.4.0 the risk score of some components is lower (signals about the publication of old releases expire, and
advisories of low and medium severity do not add up to a critical score, see
[docs/USAGE.md](docs/USAGE.md#malicious-package-signals-and-typosquatting)). No verdict and no other compared field of
the runs changes, so `expected.json` lists no difference; 10 packages are no longer above the critical threshold in
one or more of the 84 runs, and one provenance regression of an old release is a warning instead of a violation.

This folder contains what is needed to repeat them:

| File | Content |
|---|---|
| [`reproduce/corpus.json`](reproduce/corpus.json) | the 49 input projects: GitHub repository and pinned commit, the files that were scanned, SHA-256 of every file |
| [`reproduce/fetch_corpus.py`](reproduce/fetch_corpus.py) | downloads the inputs at the pinned commits and checks their hashes |
| [`reproduce/inputs/`](reproduce/inputs) | constructed inputs that are not on GitHub (Log4Shell Maven cases, lockfiles with known malicious versions, fresh releases) |
| [`reproduce/vex/`](reproduce/vex) | the VEX documents used by the reachability runs |
| [`reproduce/expected.json`](reproduce/expected.json) | every run: command, working directory, data snapshot and the expected result |
| [`reproduce/replay.py`](reproduce/replay.py) | repeats the runs offline and compares them with `expected.json` |
| [`reproduce/check.py`](reproduce/check.py) | compares one `report.json` with its expected result |

## What is reproduced

The runs, and the folders below `corpus/` and `reproduce/inputs/`, have the names that the corpora have in the
thesis (Section 4.3):

| Thesis result | Runs (`expected.json`) |
|---|---|
| Corpus (a): RQ1 inventory and transitive coverage, comparison with Trivy, Grype, OSV-Scanner; default mode, scan time (RQ6), calibration of the risk score | `a/*` (16) |
| Corpus (a): RQ1 and RQ6 with `--runtime-only` | `a_runtime_only/*` (16) |
| Corpus (a′): hold-out projects | `a-prime/*` (10) |
| Corpus (b): RQ2 precision and recall, Log4Shell cases | `b/*` (15) |
| RQ3 scope, reachability and VEX filtering | `reach/*` (12) |
| Corpus (c1): RQ4 known malicious versions, as runtime and as development dependencies | `c1/*` (4) |
| Corpus (c3): RQ4 fresh legitimate releases (sample of 25 November 2026) | `c3/*` (2) |
| RQ6: scan time of two projects of about 5 000 components (performance requirement) | `timing/*` (2) |
| Case study (CI/CD pipeline, Section 4.5) | `casestudy/*` (5) |
| Additional check of the Pipfile.lock format (not a corpus of the thesis) | `pipfile/*` (2) |

Corpora (c2) and (c4) have no runs here (see [below](#other-tools-and-analysis)).

All runs use `--now=2026-11-25T00:00:00Z`.

The releases up to 1.2.2 contain this package with other names: `a2` is now `a-prime`, `c` and `c2/mal-npm-dev`
are `c1`, `c/zeroday` is `c2/zeroday`, `fresh` is `c3`, `nfr01` is `timing` and `d` is `pipfile`. The inputs and the
expected results are the same.

The case study is also published as a live demo:
[supply-chain-audit-demo-npm](https://github.com/Vlad-Mirzoian/supply-chain-audit-demo-npm), where every attack
scenario is a pull request that ssca blocks. The stored runs are the scans of `main`, s2, s3, s4 and s6. Scenario
s5 (an unsafe workflow) is stopped before the scan, by the CI audit, which needs no data snapshot: in a checkout of
the branch `s5-unsafe-ci-workflow`, `ssca ci-audit .` reports one critical finding and exits with code 1.

Compared are the decision and exit code, the number of components and findings, the vulnerability findings per
severity, the violated rules, the reasons of an incomplete analysis and the data snapshot ID. The stored results
are those of ssca 1.0.5, except the five case-study runs, which were repeated with ssca 1.2.0 in December 2026 (same
snapshot and `--now`): the policy of the demo now extends the built-in policy (`extends: builtin`, ssca 1.1.0 or
newer), and scenario s6 (a tampered lockfile) replaced s1 (a release without provenance). Use the
`reproduce/` directory of the branch `main`: the one in the releases up to 1.2.2 still lists s1, whose branch no
longer exists.

## Steps

**1. ssca.** Use a [release](https://github.com/Vlad-Mirzoian/supply-chain-audit/releases) (verify it as described
in the README) or build it: `go build -o ssca ./cmd/ssca`.

**2. Inputs.** Python 3.9 or later and git:

    python3 reproduce/fetch_corpus.py --dest work --sources

`--sources` also checks out the full source trees of the seven projects of the reachability runs. Every file is
checked against the SHA-256 in `corpus.json`.

**3. Data snapshot.** The snapshot is not in the repository because it holds registry metadata of third-party
packages, including the names and e-mail addresses of their maintainers. It is **available on request**: open an
issue in this repository. Its SHA-256, which `replay.py` checks:

| Archive | Size | SHA-256 |
|---|---|---|
| ssca-snapshot-2026-11-25.tar.gz | 402 MB | `cb643ef42ed3ca03407ab7aa86060342a6243a1548ab2ff968aa1ac5f25978e9` |

The snapshot is sealed (`ssca cache seal`, seal `sha256:186cb252091b7c7047a4acb21ec9007e`): an offline run on it
stops with exit code 4 if any file was changed.

**4. Replay.** Put the archive (for later versions of ssca also the supplements) into a directory and run:

    python3 reproduce/replay.py --ssca ./ssca --snapshots snapshots/ --work work/

Each run prints `same` or the fields that differ; `--only a/` restricts the replay to some runs. A single run can
also be repeated by hand with the command, working directory and snapshot given in `expected.json`, for example:

    SSCA_CACHE=snapshots/ssca-snapshot-2026-11-25 ssca scan --offline --now=2026-11-25T00:00:00Z --out out corpus/a/NodeGoat
    python3 reproduce/check.py a/NodeGoat out/report.json

### The supplements for later versions

**ssca 1.3.0.** Since 1.3.0 ssca compares the dependencies of a Maven release with those of its previous version. The thesis used
earlier versions, and the snapshot of 25 November 2026 has no POMs of previous versions. They were downloaded later:

| Archive | Downloaded | Content | SHA-256 |
|---|---|---|---|
| ssca-snapshot-2026-11-25-maven.tar.gz (3.7 MB) | 20 December 2026 | 1 409 POMs of Maven Central, 1 answer of deps.dev | `91121d7aecca078368fec0d3f0dcf424fa1ace54362660ad3ffcd9c132001d4c` |

Maven Central does not change a published POM: by their `Last-Modified` dates all 1 409 files were there before the
snapshot (the newest is of 18 October 2026). Of the deps.dev answer only the date of the first release is used. The
archive is available on request, like the snapshot, and is never mixed with it: `replay.py` joins the two in a third
directory, `ssca-snapshot-2026-11-25+maven` (hard links, seal `sha256:e3a2ceb3a0dc74ec38a7cdfb43978b8e`), and uses it only for
the Maven runs with ssca 1.3.0 or later.

**ssca 1.5.0.** Since 1.5.0 a prerelease such as `157.0.8090-0` is compared with the version published before it, also if
that is a prerelease. The snapshot has the records of the last stable versions only, so the others were downloaded later:

| Archive | Downloaded | Content | SHA-256 |
|---|---|---|---|
| ssca-snapshot-2026-11-25-prerelease.tar.gz (0.5 MB) | 25 December 2026 | records of single versions: 202 of npm, 3 of PyPI; 39 POMs of Maven Central | `a11ae210b82e85dbd258ebe452edc118d58f09149210520e8104c26117ef9a6d` |

All of these versions were published before the versions in the runs. `replay.py` joins this archive with the snapshot (and
the first supplement) in the same way. To repeat the results of the thesis with the version that it used, the
supplements are not needed.

## Other tools and analysis

The comparison runs of 25 November 2026 used Trivy 0.76.1, Grype 0.121.0 with Syft 1.55.0 and OSV-Scanner 2.7.0
with their default options and databases downloaded that day: the Trivy database UpdatedAt 2026-11-24 19:04:37 UTC,
the Grype database v6.1.10 built 2026-11-24 (archive checksum
`sha256:fdf0cdec0b112f6769c3fd38cd5f992a3bb6162a4ab2fe30d639d14ae41ea8a9`), and the OSV exports of npm and PyPI of
24 November and Maven of 23 November (the latest at the download), which OSV-Scanner read with
`--offline-vulnerabilities`. The ground truth was taken from the package managers of the projects
(`mvn dependency:list`, `pip install --dry-run --report` with `--uploaded-prior-to 2026-11-25T01:04:28Z`, `npm ls`,
`uv export`, Poetry, pnpm, yarn) and, for the advisories, from the OSV.dev query API on 25 November 2026. These databases, the raw outputs of the other tools, the ground truth and
the analysis scripts that compute the tables of Section 4 are available on request as well.

Not reproducible offline from the published material:

- OSV-Scanner resolves manifests without a lockfile (`pom.xml`, `requirements.txt`) through the online service
  deps.dev, so its inventory of such projects can change over time.
- The zero-day scenarios of RQ4, corpus (c2), need a mock registry that serves the constructed package metadata; it
  is not published (the project itself is in `reproduce/inputs/corpus/c2/zeroday`).
- Scan times depend on the machine (measured on 8 virtual cores and 8 GB of memory).
- The typosquatting evaluation (RQ5) uses corpus (c4), a labelled data set of 23 134 package names that is not part
  of this repository.
