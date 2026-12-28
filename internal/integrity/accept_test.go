package integrity

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// The lines offered for the policy accept the address, and never a whole server
// on which other people can have files.
func TestOfferedRegistries(t *testing.T) {
	for _, tc := range []struct {
		name, from string
		want       []string
	}{
		{"ms", "https://npm.example/ms/-/ms-2.0.0.tgz", []string{"https://npm.example"}},
		{"@a/b", "https://npm.example/repo/@a/b/-/b-2.0.0.tgz", []string{"https://npm.example/repo"}},
		{"ms", "https://cdn.example/packages/ms/2.0.0/ms-2.0.0.tgz", []string{"https://cdn.example/packages"}},
		{"ms", "https://storage.example/evil/ms/ms/-/ms-2.0.0.tgz", []string{"https://storage.example/evil/ms"}},
		{"ms", "https://storage.example/ms/2.0.0/ms.tgz", []string{"https://storage.example/ms/2.0.0"}},
		{"xlsx", "https://cdn.example/xlsx-0.20.3/xlsx-0.20.3.tgz", []string{"https://cdn.example/xlsx-0.20.3"}},
		{"ms", "https://ms/ms.tgz", nil},
		{"ms", "https://u:p@npm.example/ms/-/ms-2.0.0.tgz", nil},
		{"ms", "git+https://x.example/ms.git", nil},
	} {
		got := npmRegistries(tc.name, tc.from, true)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.from, got, tc.want)
		}
		if v := (&Verifier{Registries: got}); got != nil && v.npmOrigin(tc.from) == originForeign {
			t.Errorf("%s is not accepted by %q", tc.from, got)
		}
	}
	if got := npmRegistries("ms", "https://npm.example/ms/-/ms-2.0.0.tgz", false); !slices.Equal(got, []string{"https://npm.example/ms/-"}) {
		t.Errorf("without a hash: %q", got)
	}
	for _, tc := range []struct {
		index string
		files []string
		want  []string
	}{
		{"https://pip.example/simple", nil, []string{"https://pip.example/simple"}},
		{"https://pip.example/simple", []string{"https://pip.example/packages/ab/x.whl", "https://pip.example/packages/cd/y.whl"}, []string{"https://pip.example/simple", "https://pip.example/packages"}},
		{"https://art.example/pypi/team/simple", []string{"https://art.example/pypi/team/packages/x.whl"}, []string{"https://art.example/pypi/team/simple", "https://art.example/pypi/team/packages"}},
		{"https://pip.example/simple", []string{"https://storage.example/bucket/x.whl"}, []string{"https://pip.example/simple", "https://storage.example/bucket"}},
		{"https://pip.example/simple", []string{"https://storage.example/pypi/evil/x.whl"}, []string{"https://pip.example/simple", "https://storage.example/pypi/evil"}},
		{"https://pip.example/simple", []string{"https://files.example/a/x.whl", "https://files.example/b/x.whl"}, nil},
		{"https://pip.example/simple", []string{"https://files.example/x.whl"}, nil},
		{"https://pip.example/simple", []string{"http://files.example/a/x.whl"}, nil},
	} {
		c := model.NewComponent(model.PyPI, "", "x", "1")
		c.Resolved, c.Downloads = tc.index, tc.files
		got := pypiRegistries(c, tc.index)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s %v: %q, want %q", tc.index, tc.files, got, tc.want)
		}
		if got == nil {
			continue
		}
		if from, ok := (&Verifier{Registries: got}).pypiSource(c); !ok {
			t.Errorf("%s is not accepted by %q", from, got)
		}
	}
	c := model.NewComponent(model.PyPI, "", "x", "1") // PyPI is the index, a file is elsewhere
	c.Downloads = []string{"https://storage.example/bucket/x.whl"}
	if got := pypiRegistries(c, c.Downloads[0]); !slices.Equal(got, []string{"https://storage.example/bucket"}) {
		t.Errorf("file outside PyPI: %q", got)
	}
}

// An address whose user was removed is not trusted, even if the policy names it like
// that, and it is not offered for the policy.
func TestHiddenUserIsNotTrusted(t *testing.T) {
	const repo = "https://***@repo.example/maven"
	v := &Verifier{Registries: []string{repo, "https://***@npm.example"}}
	fs := v.Repositories("pkg:maven/a/b@1", []model.Repository{{URL: repo, DeclaredIn: "a:b:1"}})
	if len(fs) != 1 || fs[0].Evidence["registries"] != nil {
		t.Errorf("repository: %+v", fs)
	}
	if o := v.npmOrigin("https://***@npm.example/ms/-/ms-2.0.0.tgz"); o != originForeign {
		t.Errorf("npm: origin %d", o)
	}
}

// Only a hash that npm would check counts as one.
func TestOfferNeedsHash(t *testing.T) {
	c := model.NewComponent(model.NPM, "", "ms", "2.0.0")
	sum := "sha512-" + strings.Repeat("A", 86) + "=="
	for integrity, want := range map[string]string{sum: "https://npm.example", "": "https://npm.example/ms/-", "x": "https://npm.example/ms/-", "sha512-x": "https://npm.example/ms/-", "sha512-" + sum[7:66]: "https://npm.example/ms/-", sum + " " + sum: "https://npm.example", "SHA512-" + sum[7:]: "https://npm.example/ms/-"} {
		e := model.Copy{From: "https://npm.example/ms/-/ms-2.0.0.tgz", Integrity: strings.Fields(integrity)}
		if got := npmRegistries(c.FullName(), e.From, hashed(e.Integrity)); len(got) != 1 || got[0] != want {
			t.Errorf("%q: %q, want %q", integrity, got, want)
		}
	}
}
