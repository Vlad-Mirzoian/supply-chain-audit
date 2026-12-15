package integrity

import (
	"encoding/hex"
	"os"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
)

// A real npm provenance bundle (sigstore@2.0.0) verifies offline against the
// public-good trusted root; the builder ID of the SLSA statement is read and
// judged against the trusted builders: the GitHub-hosted runner is
// trusted by default, a self-hosted runner is not, and a policy list
// replaces the default.
func TestTrustedBuilder(t *testing.T) {
	tr, err := root.NewTrustedRootFromPath("../../testdata/sigstore/public-good.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../testdata/sigstore/sigstore.js@2.0.0-provenance.sigstore.json")
	if err != nil {
		t.Fatal(err)
	}
	d, _ := hex.DecodeString("46d4e2f74c4877316640000a6fdf8a8b59f1e0847667973e9859f774dd31b8f1e0937813b777fb66a2ac67d50540fe34640966eee9fc2ccca387082b4c85cd3c")
	id := RepoIdentity("sigstore/sigstore-js")
	res := VerifyBundle(tr, raw, "sha512", d, nil, &id)
	if !res.Verified || res.BuilderID != "https://github.com/actions/runner/github-hosted" {
		t.Fatalf("verified %v builder %q error %q", res.Verified, res.BuilderID, res.Error)
	}
	if !Trusted(res, nil) {
		t.Errorf("GitHub-hosted runner not trusted by default")
	}
	// a certificate that states a self-hosted runner is not trusted by
	// default, whatever the statement names as builder
	self := res
	self.BuilderID, self.RunnerEnvironment = "https://github.com/npm/cli@9.5.1", "self-hosted"
	if Trusted(self, nil) || !Trusted(self, []string{"https://github.com/npm/cli@"}) {
		t.Errorf("self-hosted runner: default %v, explicit list %v", Trusted(self, nil), Trusted(self, []string{"https://github.com/npm/cli@"}))
	}
	for _, c := range []struct {
		id   string
		list []string
		want bool
	}{
		{"https://github.com/actions/runner/self-hosted", nil, false},
		{"https://github.com/actions/runner", nil, true}, // SLSA v0.2 statements of npm
		// a GitLab.com runner is trusted only through its certificate (TestTrustedGitLabRunner)
		{"https://gitlab.com/gitlab-org/gitlab-runner/-/glob/v17.0.0/abc", nil, false},
		{"https://gitlab.com/group/project/-/runners/1", nil, false},
		{"https://github.com/actions/runner/github-hosted", []string{"https://builder.example/"}, false},
		{"https://builder.example/ci/1", []string{"https://builder.example/"}, true},
		{"", nil, true}, // PEP 740 publish attestations name no builder
		{"https://github.com/npm/cli@9.5.1", nil, true}, // first SLSA v0.2 statements of npm
		{"https://github.com/npm/clix", nil, false},
	} {
		if got := TrustedBuilder(c.id, c.list); got != c.want {
			t.Errorf("TrustedBuilder(%q, %v) = %v", c.id, c.list, got)
		}
	}
}

// A real GitHub artifact attestation (actions/attest-build-provenance, built
// on a GitHub-hosted runner) names the workflow as its builder. It is trusted
// by default because the certificate states a GitHub-hosted runner and the
// builder is the signing workflow; a self-hosted runner, another builder than
// the signer or a policy list without the workflow are not trusted.
func TestTrustedGitHubArtifactAttestation(t *testing.T) {
	tr, err := root.NewTrustedRootFromPath("../../testdata/sigstore/trusted_root-2026-11-06.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../testdata/sigstore/acme-orders-api-1.4.0.tgz.sigstore.json")
	if err != nil {
		t.Fatal(err)
	}
	art, err := os.ReadFile("../../testdata/sigstore/acme-orders-api-1.4.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	id := RepoIdentity("Vlad-Mirzoian/supply-chain-audit-demo")
	res := VerifyBundle(tr, raw, "", nil, art, &id)
	const wf = "https://github.com/Vlad-Mirzoian/supply-chain-audit-demo/.github/workflows/supply-chain.yml@refs/heads/main"
	if !res.Verified || res.BuildType != GitHubWorkflowBuildType || res.BuilderID != wf || res.SignerSAN != wf || res.RunnerEnvironment != "github-hosted" {
		t.Fatalf("verified %v build type %q builder %q signer %q runner %q error %q", res.Verified, res.BuildType, res.BuilderID, res.SignerSAN, res.RunnerEnvironment, res.Error)
	}
	if !Trusted(res, nil) {
		t.Errorf("GitHub artifact attestation from a GitHub-hosted runner not trusted by default")
	}
	self := res
	self.RunnerEnvironment = "self-hosted"
	other := res
	other.BuilderID = "https://github.com/evil/fork/.github/workflows/build.yml@refs/heads/main"
	npmType := res
	npmType.BuildType = "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1"
	if Trusted(self, nil) || Trusted(other, nil) || Trusted(npmType, nil) {
		t.Errorf("self-hosted %v, other builder %v, other build type %v: want all untrusted", Trusted(self, nil), Trusted(other, nil), Trusted(npmType, nil))
	}
	// a policy list replaces the default: only the listed workflow is trusted
	if Trusted(res, []string{"https://builder.example/"}) || !Trusted(res, []string{"https://github.com/Vlad-Mirzoian/supply-chain-audit-demo/.github/workflows/supply-chain.yml@"}) {
		t.Errorf("explicit builder list not applied")
	}
	// another repository is a different identity: the signature check fails
	evil := RepoIdentity("evil/fork")
	if r := VerifyBundle(tr, raw, "", nil, art, &evil); r.Verified {
		t.Errorf("verified against another repository")
	}
}

// A real npm provenance statement built on GitLab.com (libphonenumber-js
// 1.13.17, 2026-11-19) names the runner of the project as builder
// (https://gitlab.com/GROUP/PROJECT/-/runners/ID). It is trusted by default
// because the Fulcio certificate of GitLab.com states a GitLab-hosted runner;
// a self-hosted runner, another issuer or a builder outside GitLab.com are
// not trusted, and a policy list replaces the default.
func TestTrustedGitLabRunner(t *testing.T) {
	tr, err := root.NewTrustedRootFromPath("../../testdata/sigstore/trusted_root-2026-11-06.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../testdata/sigstore/libphonenumber-js@1.13.17-provenance.sigstore.json")
	if err != nil {
		t.Fatal(err)
	}
	d, _ := hex.DecodeString("57dd9dc511e1613b0717907a22347caed296eaa2fbc4ab8444f145a99b7b5d097c03e36291bc04ce38711a933e47a2675a368beffc2891649d4c6fdec9802c71")
	id := RepoIdentity("gitlab.com/catamphetamine/libphonenumber-js")
	res := VerifyBundle(tr, raw, "sha512", d, nil, &id)
	const builder = "https://gitlab.com/catamphetamine/libphonenumber-js/-/runners/54907241"
	if !res.Verified || res.Issuer != GitLabCom || res.RunnerEnvironment != "gitlab-hosted" || res.BuilderID != builder ||
		res.SourceRepo != "https://gitlab.com/catamphetamine/libphonenumber-js" ||
		res.SignerSAN != "https://gitlab.com/catamphetamine/libphonenumber-js//.gitlab-ci.yml@refs/heads/master" {
		t.Fatalf("verified %v issuer %q runner %q builder %q source %q signer %q error %q",
			res.Verified, res.Issuer, res.RunnerEnvironment, res.BuilderID, res.SourceRepo, res.SignerSAN, res.Error)
	}
	if !Trusted(res, nil) {
		t.Errorf("GitLab-hosted runner not trusted by default")
	}
	self := res
	self.RunnerEnvironment = "self-hosted"
	github := res
	github.Issuer = GitHubActions
	elsewhere := res
	elsewhere.BuilderID = "https://builder.example/group/project/-/runners/1"
	noRunner := res
	noRunner.BuilderID = "https://gitlab.com/catamphetamine/libphonenumber-js"
	for name, r := range map[string]Result{"self-hosted": self, "other issuer": github, "builder outside GitLab.com": elsewhere, "not a runner": noRunner} {
		if Trusted(r, nil) {
			t.Errorf("%s: trusted by default", name)
		}
	}
	if Trusted(res, []string{"https://builder.example/"}) || !Trusted(res, []string{"https://gitlab.com/catamphetamine/"}) {
		t.Errorf("explicit builder list not applied")
	}
	// the project is the signer: another project, or the group alone, is a
	// different identity and the signature check fails
	for _, other := range []string{"gitlab.com/catamphetamine/other", "gitlab.com/catamphetamine", "catamphetamine/libphonenumber-js"} {
		x := RepoIdentity(other)
		if r := VerifyBundle(tr, raw, "sha512", d, nil, &x); r.Verified {
			t.Errorf("verified against %s", other)
		}
	}
	if !FromRepo(res, "https://gitlab.com/catamphetamine/libphonenumber-js") || FromRepo(res, "gitlab.com/catamphetamine") {
		t.Errorf("FromRepo: project not accepted, or group accepted")
	}
}
