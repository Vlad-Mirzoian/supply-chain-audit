package integrity

import (
	"os"
	"regexp"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
)

// The expected repository of require_provenance and verify-artifact --repo
// is compared by whole path segments: a repository whose owner or name only
// contains the expected one must not pass (it did with a substring test).
func TestFromRepo(t *testing.T) {
	res := func(repo, san string) Result { return Result{Verified: true, SourceRepo: repo, SignerSAN: san} }
	axios := res("https://github.com/axios/axios", "https://github.com/axios/axios/.github/workflows/publish.yml@refs/tags/v1.21.0")
	for _, exp := range []string{"github.com/axios/axios", "axios/axios", "https://github.com/Axios/Axios", "axios/axios/", "github.com/axios/axios.git"} {
		if !FromRepo(axios, exp) {
			t.Errorf("%q: axios/axios not accepted", exp)
		}
	}
	// a reusable workflow of another repository signs, the certificate names the source
	gen := res("https://github.com/axios/axios", "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator.yml@refs/tags/v2.0.0")
	if !FromRepo(gen, "github.com/axios/axios") {
		t.Error("source repository of a reusable-workflow signature not accepted")
	}
	for name, r := range map[string]Result{
		"owner ends with the expected owner": res("https://github.com/evil-axios/axios", "https://github.com/evil-axios/axios/.github/workflows/p.yml@refs/heads/main"),
		"name starts with the expected name": res("https://github.com/axios/axios-fork", "https://github.com/axios/axios-fork/.github/workflows/p.yml@refs/heads/main"),
		"other host":                         res("https://gitlab.com/axios/axios", "https://gitlab.com/axios/axios//.gitlab-ci.yml@refs/heads/main"),
	} {
		if FromRepo(r, "github.com/axios/axios") {
			t.Errorf("%s: accepted as axios/axios", name)
		}
	}
	if !FromRepo(res("", "https://gitlab.com/group/project//.gitlab-ci.yml@refs/heads/main"), "gitlab.com/group/project") {
		t.Error("GitLab signing identity not accepted")
	}
}

func TestRepoIdentity(t *testing.T) {
	san := "https://github.com/Vlad-Mirzoian/supply-chain-audit/.github/workflows/release.yml@refs/tags/v1.0.6"
	for _, repo := range []string{"Vlad-Mirzoian/supply-chain-audit", "vlad-mirzoian/supply-chain-audit", "github.com/Vlad-Mirzoian/supply-chain-audit",
		"https://github.com/Vlad-Mirzoian/supply-chain-audit", "Vlad-Mirzoian/supply-chain-audit/"} {
		if !regexp.MustCompile(RepoIdentity(repo).SANRegexp).MatchString(san) {
			t.Errorf("%q does not match the signer %s", repo, san)
		}
	}
	if regexp.MustCompile(RepoIdentity("Vlad-Mirzoian/supply-chain").SANRegexp).MatchString(san) {
		t.Error("a repository name prefix matched")
	}
}

// A GitLab.com project is signed by GitLab.com, with the project path and
// the CI configuration file separated by "//": a group or another project
// of a subgroup does not match.
func TestRepoIdentityGitLab(t *testing.T) {
	san := "https://gitlab.com/acme/platform/orders-api//.gitlab-ci.yml@refs/heads/main"
	for _, repo := range []string{"gitlab.com/acme/platform/orders-api", "https://gitlab.com/Acme/Platform/orders-api.git", "gitlab.com/acme/platform/orders-api/"} {
		id := RepoIdentity(repo)
		if id.Issuer != GitLabCom || !regexp.MustCompile(id.SANRegexp).MatchString(san) {
			t.Errorf("%q: issuer %q, does not match the signer %s", repo, id.Issuer, san)
		}
	}
	for _, repo := range []string{"gitlab.com/acme/platform", "gitlab.com/acme/platform/orders", "acme/platform/orders-api"} {
		if regexp.MustCompile(RepoIdentity(repo).SANRegexp).MatchString(san) {
			t.Errorf("%q matched the signer %s", repo, san)
		}
	}
	if !FromRepo(Result{SignerSAN: san}, "gitlab.com/acme/platform/orders-api") || FromRepo(Result{SignerSAN: san}, "gitlab.com/acme/platform") {
		t.Error("FromRepo: project not accepted, or its group accepted")
	}
	for repo, want := range map[string]bool{
		"owner/name": true, "github.com/owner/name": true, "https://github.com/owner/name.git": true,
		"gitlab.com/group/project": true, "gitlab.com/group/sub/project": true, "https://gitlab.com/group/project": true,
		"axios": false, "github.com/owner/name/extra": false, "gitlab.com/group": false, "gitlab.com//project": false,
		"bitbucket.org/owner/name": false, "gitlab.example.com/group/project": false,
	} {
		if got := SigningRepo(repo); got != want {
			t.Errorf("SigningRepo(%q) = %v, want %v", repo, got, want)
		}
	}
}

// A real keyless signature of a GitLab.com pipeline (cosign sign-blob, a
// plain signature without SLSA statement) verifies for the project that
// signed it, and not for another project, the same path on GitHub or a
// changed file. It names no builder; the certificate states the runner, and
// a self-hosted one is not trusted by default.
func TestGitLabKeylessSignature(t *testing.T) {
	tr, err := root.NewTrustedRootFromPath("../../testdata/sigstore/trusted_root-2026-11-06.json")
	if err != nil {
		t.Fatal(err)
	}
	art, err := os.ReadFile("../../testdata/sigstore/acme-orders-api-gitlab.tgz")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../testdata/sigstore/acme-orders-api-gitlab.tgz.sigstore.json")
	if err != nil {
		t.Fatal(err)
	}
	const project = "gitlab.com/Vlad-Mirzoian/supply-chain-audit-demo"
	id := RepoIdentity(project)
	res := VerifyBundle(tr, raw, "", nil, art, &id)
	if !res.Verified || res.Issuer != GitLabCom || res.SignerSAN != "https://"+project+"//.gitlab-ci.yml@refs/heads/main" ||
		res.SourceRepo != "https://"+project || res.RunnerEnvironment != "gitlab-hosted" || res.BuilderID != "" {
		t.Fatalf("result %+v", res)
	}
	if !Trusted(res, nil) || !FromRepo(res, project) {
		t.Errorf("trusted %v, from the project %v; want both", Trusted(res, nil), FromRepo(res, project))
	}
	self := res
	self.RunnerEnvironment = "self-hosted"
	if Trusted(self, nil) {
		t.Error("self-hosted runner trusted by default")
	}
	for _, other := range []string{"gitlab.com/Vlad-Mirzoian/other", "Vlad-Mirzoian/supply-chain-audit-demo"} {
		x := RepoIdentity(other)
		if r := VerifyBundle(tr, raw, "", nil, art, &x); r.Verified {
			t.Errorf("verified against %s", other)
		}
	}
	changed := append([]byte(nil), art...)
	changed[len(changed)/2] ^= 1
	if r := VerifyBundle(tr, raw, "", nil, changed, &id); r.Verified {
		t.Error("a changed file verified")
	}
}
