package pypi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// Constraints files limit versions without adding requirements; editable,
// VCS, URL and local requirements cannot be analysed and are reported; a
// comment containing a URL does not hide its requirement.
func TestReadRequirements(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("requirements.txt", `requests==2.32.3 \
    --hash=sha256:aa
idna  # see https://example.com/idna
-c constraints.txt
--requirement=extra.txt
-r missing.txt
-e git+https://github.com/foo/bar.git#egg=bar
-e .
./local-pkg
https://example.com/pkg-1.0.tar.gz
bar @ git+https://github.com/foo/bar.git
--index-url https://pypi.org/simple
--extra-index-url=https://pkgs.acme.internal/simple
-f ./wheels
`)
	write("constraints.txt", "idna==3.10\nflask<3\n")
	write("extra.txt", "urllib3>=2 ; python_version >= \"3.8\"\n-i http://mirror.example/simple\n")
	var idx []model.Repository
	lines, skipped, err := openProject("", dir).readRequirements(filepath.Join(dir, "requirements.txt"), map[string]bool{}, &idx)
	if err != nil {
		t.Fatal(err)
	}
	var reqs, cons []string
	for _, l := range lines {
		if l.constraint {
			cons = append(cons, l.Name+l.Spec)
		} else {
			reqs = append(reqs, l.Name+l.Spec)
		}
	}
	if got := strings.Join(reqs, " "); got != "requests==2.32.3 idna urllib3>=2" {
		t.Errorf("requirements: %s", got)
	}
	if got := strings.Join(cons, " "); got != "idna==3.10 flask<3" {
		t.Errorf("constraints: %s", got)
	}
	if len(skipped) != 6 {
		t.Errorf("skipped %d lines: %q", len(skipped), skipped)
	}
	var srcs []string
	for _, r := range idx {
		srcs = append(srcs, r.Kind+" "+r.URL+" "+r.DeclaredIn)
	}
	if got := strings.Join(srcs, "|"); got != "index-url http://mirror.example/simple extra.txt|index-url https://pypi.org/simple requirements.txt|extra-index-url https://pkgs.acme.internal/simple requirements.txt|find-links ./wheels requirements.txt" {
		t.Errorf("package sources: %s", got)
	}
	if lines[0].Hashes[0] != "sha256:aa" {
		t.Errorf("hash of a continued line lost: %v", lines[0].Hashes)
	}
}

func TestSourceConstraints(t *testing.T) {
	s := &source{constraints: map[string][]string{"idna": {">=3.7", "<3.11"}}}
	if got := s.constrain("idna", []string{"3.6", "3.7", "3.10", "3.11"}); strings.Join(got, " ") != "3.7 3.10" {
		t.Errorf("constraints keep %v", got)
	}
	if got := s.constrain("requests", []string{"2.0", "2.1"}); len(got) != 2 {
		t.Errorf("unconstrained package filtered: %v", got)
	}
}

// PEP 440: the spelling of a version does not matter, and a specifier set
// contains pre-releases; selecting them is another question.
func TestSatisfies(t *testing.T) {
	for _, c := range []struct {
		version, spec string
		want          bool
	}{
		{"2.0rc1", "", true}, {"2.0rc1", "*", true}, {"2.0rc1", ">=1.17", true}, {"2.0rc1", "<2.0", false}, {"2.0rc1", ">=2.0", false},
		{"1.0.0b2", ">=1.0.0.beta2", true}, {"1.0.0b1", ">=1.0.0.beta2", false}, {"1.0.0b2", "==1.0.0-beta.2", true}, {"1.0.0", ">=1.0.0.beta2", true},
		{"1.0.0rc3", "==1.0.0.RC3", true}, {"1.4.2", "~=1.4.0.alpha1", true}, {"1.5", "~=1.4.0.alpha1", false}, {"1.0.post3", ">=1.0-2", true}, {"1.0.post1", ">=1.0-2", false},
		{"1.2.3", " >= 1.2 , != 1.2.4 , ", true}, {"1.2.4", ">=1.2,!=1.2.4", false}, {"1.2.9", "==1.2.*", true}, {"1.3", "==1.2.*", false}, {"1.3", "v1.3", true},
		{"1.0", "=>1", false}, {"1.0", ">=1.0.gamma", false}, {"nonsense", "", false}, {"nonsense", ">=1", false},
	} {
		if got := Satisfies(c.version, c.spec); got != c.want {
			t.Errorf("Satisfies(%q, %q) = %v", c.version, c.spec, got)
		}
	}
	for spec, want := range map[string]bool{"": true, "*": true, ">=1.0.0.beta2": true, "==1.*": true, "=>1": false, "=====1": false, "x": false} {
		if validSpec(spec) != want {
			t.Errorf("validSpec(%q) = %v", spec, !want)
		}
	}
}

// A pre-release is selected if a range names one or if nothing else is left,
// as by pip; the ranges of all packages and the constraints count.
func TestPrereleaseSelection(t *testing.T) {
	fakeIndex(t, map[string]map[string][]string{
		"a":    {"1.0": nil, "2.0rc1": nil, "1.1.dev3": nil},
		"only": {"1.0.0b1": nil, "1.0.0b2": nil},
		"p":    {"1": {"a>=1.0"}},
		"q":    {"1": {"a>=1.0b1"}},
		"new":  {"1": {"b<2", "b>=0.1b1"}},
		"b":    {"1": nil, "2": nil, "3rc1": nil},
	})
	for _, c := range []struct{ reqs, want string }{
		{"a", "a@1.0/1"},
		{"a>=1.0", "a@1.0/1"},
		{"a>1.0", "a@2.0rc1/1"},
		{"a>=1.0b1", "a@2.0rc1/1"},
		{"a!=1.0b1", "a@1.0/1"},
		{"a==2.0.rc1", "a@2.0rc1/1"},
		{"a==01.0", "a@1.0/1"},
		{"only", "only@1.0.0b2/1"},
		{"only>=0.5", "only@1.0.0b2/1"},
		{"only==1.0.0.beta1", "only@1.0.0b1/1"},
		{"p", "a@1.0/2 p@1/1"},
		{"q", "a@2.0rc1/2 q@1/1"},
	} {
		g := loadOnline(t, map[string]string{"requirements.txt": c.reqs + "\n"}, false)
		if got := purls(g); got != c.want || len(g.Incomplete) > 0 {
			t.Errorf("%s: %s, want %s; incomplete %q", c.reqs, got, c.want, g.Incomplete)
		}
	}
	// packages that contradict each other: the choice for one of them is a final
	// release, also if the other names a pre-release
	conflict := loadOnline(t, map[string]string{"requirements.txt": "b>=2\nnew\n"}, false)
	if got := purls(conflict); got != "b@2/1 new@1/1" {
		t.Errorf("contradicting packages: %s, incomplete %q", got, conflict.Incomplete)
	}
	g := loadOnline(t, map[string]string{"requirements.txt": "a\n-c c.txt\n", "c.txt": "a>=1.0a1\n"}, false)
	if got := purls(g); got != "a@2.0rc1/1" {
		t.Errorf("constraint with a pre-release: %s", got)
	}
}
