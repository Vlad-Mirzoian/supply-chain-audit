Test data copied from sigstore-go v1.3.0 (Apache-2.0), pkg/testing/data:
the npm provenance bundle of sigstore@2.0.0 (SLSA v1, built on a GitHub-hosted
runner) and the public-good trusted root it verifies against.

`acme-orders-api-1.4.0.tgz` and its bundle: a GitHub artifact attestation
(actions/attest-build-provenance, SLSA v1, build type
`https://actions.github.io/buildtypes/workflow/v1`) made on a GitHub-hosted
runner by the case-study workflow of supply-chain-audit-demo on 2026-11-20;
`trusted_root-2026-11-06.json` is the Sigstore public-good trusted root as
fetched through TUF on 2026-11-06, which it verifies against.

`libphonenumber-js@1.13.17-provenance.sigstore.json`: the npm provenance
bundle (SLSA v0.2, build type `https://github.com/npm/cli/gitlab/v0alpha1`) of
libphonenumber-js 1.13.17, published from a GitLab.com pipeline on a
GitLab-hosted runner on 2026-11-19, as the npm registry served it on
2026-11-25 (`/-/npm/v1/attestations/libphonenumber-js@1.13.17`); it verifies
against `trusted_root-2026-11-06.json`. The SHA-512 of the package is in the
tests.

`acme-orders-api-gitlab.tgz` and its bundle: the package of the GitLab.com
copy of the case study, signed keyless in its pipeline 3202466102 on a
GitLab-hosted runner on 2026-12-15 (`cosign sign-blob` 3.1.6 with the GitLab
ID token). The bundle holds a plain signature, not a SLSA statement, so it
names no builder; it verifies against `trusted_root-2026-11-06.json`.
