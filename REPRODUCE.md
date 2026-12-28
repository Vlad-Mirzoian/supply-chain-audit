# Reproducing the experiments of the thesis

The evaluation of ssca in the master's thesis *A Study of Security and Transparency Issues in Software Supply
Chains* (Section 4) is based on 84 stored ssca runs. All data they use (advisories, registry metadata, POMs, EPSS,
KEV, the Sigstore trusted root) was collected on one day, 25 November 2026, into one *data snapshot*, which was
then sealed. Each run can be repeated **offline** on that snapshot and gives the same result as in the thesis.
The thesis used ssca 1.0.5 to 1.2.0; what later versions change is listed [at the end](#later-versions-of-ssca).

What is needed to repeat them:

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

The case study is also published as a live demo:
[supply-chain-audit-demo-npm](https://github.com/Vlad-Mirzoian/supply-chain-audit-demo-npm). The stored runs are the
scans of `main`, s2, s3, s4 and s6. Scenario s5 (an unsafe workflow) needs no data snapshot: in a checkout of the
branch `s5-unsafe-ci-workflow`, `ssca ci-audit .` reports one critical finding and exits with code 1.

Compared are the decision and exit code, the number of components and findings, the vulnerability findings per
severity, the violated rules, the reasons of an incomplete analysis and the data snapshot ID. The stored results
are those of ssca 1.0.5, for the case study those of ssca 1.2.0. All runs use `--now=2026-11-25T00:00:00Z`.

## Steps

Use the `reproduce/` directory of the branch `main`, also with an older version of ssca.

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

**4. Replay.** Put the archive into a directory (for ssca 1.3.0 or later also the
[supplements](#later-versions-of-ssca)) and run:

    python3 reproduce/replay.py --ssca ./ssca --snapshots snapshots/ --work work/

Each run prints `same`, `known` (a change that a later version makes on purpose) or the fields that differ;
`--only a/` restricts the replay to some runs. A single run can also be repeated by hand with the command, working directory and snapshot given in `expected.json`, for example:

    SSCA_CACHE=snapshots/ssca-snapshot-2026-11-25 ssca scan --offline --now=2026-11-25T00:00:00Z --out out corpus/a/NodeGoat
    python3 reproduce/check.py a/NodeGoat out/report.json

## Other tools and analysis

The comparison runs of 25 November 2026 used the default options of the tools and databases downloaded that day:

| Tool | Database |
|---|---|
| Trivy 0.76.1 | UpdatedAt 2026-11-24 19:04:37 UTC |
| Grype 0.121.0 with Syft 1.55.0 | v6.1.10 built 2026-11-24, archive checksum `sha256:fdf0cdec0b112f6769c3fd38cd5f992a3bb6162a4ab2fe30d639d14ae41ea8a9` |
| OSV-Scanner 2.7.0 with `--offline-vulnerabilities` | OSV exports of npm and PyPI of 24 November, of Maven of 23 November (the latest at the download) |

The ground truth was taken from the package managers of the projects (`mvn dependency:list`, `pip install --dry-run
--report` with `--uploaded-prior-to 2026-11-25T01:04:28Z`, `npm ls`, `uv export`, Poetry, pnpm, yarn) and, for the
advisories, from the OSV.dev query API on the same day. The databases, the raw outputs, the ground truth and the
analysis scripts that compute the tables of Section 4 are available on request.

Not reproducible offline from the published material:

- OSV-Scanner resolves manifests without a lockfile (`pom.xml`, `requirements.txt`) through the online service
  deps.dev, so its inventory of such projects can change over time.
- The zero-day scenarios of RQ4, corpus (c2), need a mock registry that serves the constructed package metadata; it
  is not published (the project itself is in `reproduce/inputs/corpus/c2/zeroday`).
- Scan times depend on the machine (measured on 8 virtual cores and 8 GB of memory).
- The typosquatting evaluation (RQ5) uses corpus (c4), a labelled data set of 23 134 package names that is not part
  of this repository.

## Later versions of ssca

A later version may change a run on purpose. `expected.json` lists such a change under `known_differences` of the run:

| Since | Runs | Change |
|---|---|---|
| 1.2.2 | `c3/npm` | a release built on a GitLab.com runner is no longer reported as built by an untrusted builder |
| 1.3.0 | 19 runs of Maven projects | need the first supplement; only the ID of the data snapshot differs |
| 1.4.0 | – | the risk score of some components is lower; no compared field changes, so `expected.json` lists nothing |
| 1.5.0 | 28 runs with prereleases | need the second supplement; only the ID differs, except in `a-prime/freeCodeCamp`, where the provenance regression of chromium-bidi is no longer reported |
| 1.5.0 | `a/paperless-ngx` | one finding more: a lockfile hash of zensical that belongs to no file on PyPI |
| 1.5.2 | `a-prime/java-design-patterns` | needs the third supplement; one package less: junit-jupiter-engine 5.11.0, which Maven does not install either |
| 1.6.0 | `strapi` (2 runs), `a-prime/storybook`, `timing/joplin` | need the fourth supplement; more packages, because yarn 4 installs every entry of its lockfile; the findings are the same |
| 1.6.0 | `a-prime/ComfyUI`, `c1/mal-pypi`, `netbox` (2 runs) | the first two need the fourth supplement; a final release is preferred to a prerelease; only the ID differs |
| 1.6.0 | `sentry` (2 runs) | `FAIL`: the packages of its uv.lock come from an index of the project, which its policy would have to name |
| 1.6.0 | `excalidraw` (2 runs) | one reason of incompleteness: 21 lockfile entries belong to an example that the corpus does not contain |
| 1.7.0 | `a-prime/storybook`, `c1/mal-npm`, `c1/mal-npm-dev`, `c1/mal-pypi`, `s4-compromised-dev-tool` | one finding more for each version that the registry does not have; most of the malicious releases were removed there |
| 1.7.0 | `sentry` (2 runs) | the packages of the index have the hashes of PyPI, so they are warnings; their provenance is checked, and 31 and 22 attestations are not in the snapshot. The verdict stays `FAIL`: 23 and 18 packages of the index have hashes that PyPI does not have |

The supplements hold data that the thesis versions did not read: 1.3.0 also compares a Maven release with its previous
version, and 1.5.0 compares a prerelease with the version before it of any kind. This data was downloaded after the
thesis runs, but every version in it was published before 25 November 2026. The third supplement was not downloaded: it
is the stored answer of OSV.dev for the project without the result of the package that is gone. In the fourth one the
answers of OSV.dev are made from the stored ones as well; only the results of the 31 new packages are of 27 December 2026,
without the advisories published after the thesis runs. The supplements are available on request,
like the snapshot. `replay.py` joins them with the snapshot in a separate directory and leaves the snapshot unchanged.

| Archive | Downloaded | Content | SHA-256 |
|---|---|---|---|
| ssca-snapshot-2026-11-25-maven.tar.gz (3.7 MB) | 20 December 2026 | 1 409 POMs of Maven Central, 1 answer of deps.dev | `91121d7aecca078368fec0d3f0dcf424fa1ace54362660ad3ffcd9c132001d4c` |
| ssca-snapshot-2026-11-25-prerelease.tar.gz (0.5 MB) | 25 December 2026 | records of single versions: 202 of npm, 3 of PyPI; 39 POMs of Maven Central | `a11ae210b82e85dbd258ebe452edc118d58f09149210520e8104c26117ef9a6d` |
| ssca-snapshot-2026-11-25-bom.tar.gz (6 KB) | – | 1 answer of OSV.dev | `31d66b635881cee9b98fab90b453168b4839cb7dfe2aac3f85f9546017a45baa` |
| ssca-snapshot-2026-11-25-entries.tar.gz (0.1 MB) | 27 December 2026 | records of packages: 19 of npm, 4 of PyPI, 22 answers of deps.dev; 16 answers of OSV.dev | `5c261a37b06adf5827b743c18ba13b323156be65617960882adff0e4fef2d7aa` |
