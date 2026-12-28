package integrity

import (
	"slices"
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
