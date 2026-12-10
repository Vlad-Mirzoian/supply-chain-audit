# Security policy

## Supported versions

Only the latest release receives security fixes. Fixes are released as a new
patch version; older releases are not updated.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: on the repository's
**Security** tab choose **Report a vulnerability**
(<https://github.com/Vlad-Mirzoian/supply-chain-audit/security/advisories/new>).
Do not open a public issue for a vulnerability that is not yet fixed.

A report should name the affected version, describe the problem and, if
possible, include a minimal project, policy or lockfile that reproduces it.
You will get a reply within 7 days. Once a fix is released, the advisory is
published with credit to the reporter unless you ask otherwise.

In scope are flaws in ssca itself, for example a crafted lockfile, manifest,
policy or registry response that makes ssca crash, run code, write outside its
output directory, or report a pass for a project that should fail.

## Test data with known-vulnerable packages

The lockfiles under `testdata/` and `reproduce/inputs/` describe projects that
depend on packages with known vulnerabilities or on packages that were
reported as malicious. They are test fixtures and inputs of the published
experiments: ssca is expected to find these problems, nothing in them is
installed or run, and they are not part of the built binary. Dependency
scanners that read every lockfile in the repository report them; such reports
are not vulnerabilities of ssca.
