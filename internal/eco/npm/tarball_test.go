package npm

import "testing"

// Only an address that every installer downloads as one file can be a mirror:
// npm does not compare the hash of a git repository.
func TestIsTarball(t *testing.T) {
	for u, want := range map[string]bool{
		"https://cdn.mirror.example/packages/qs/1.0.0/qs-1.0.0.tgz":       true,
		"http://npm.mirror.example:8080/qs/-/qs-1.0.0.tgz?cache=0#abcdef": true,
		"https://cdn.mirror.example/qs-1.0.0.tar.gz":                      true,
		"https://foo.github.io/qs-1.0.0.tgz":                              true,
		"https://github.com/x/qs.git#abc":                                 false,
		"https://github.com/x/qs.tgz":                                     false,
		"https://WWW.GitHub.com./x/qs.tgz":                                false,
		"https://gitlab.com/x/qs.tgz":                                     false,
		"https://git.example/x/qs.git":                                    false,
		"https://git.example/qs.tgz?a=.git#abc":                           false,
		"https://user:secret@cdn.mirror.example/qs-1.0.0.tgz":             false,
		"https://github.com\\@cdn.mirror.example/qs-1.0.0.tgz":            false,
		"https:///github.com/x/qs.tgz":                                    false,
		"https://\uff47ithub.com/x/qs.tgz":                                false,
		"https://cdn.mirror.example/qs":                                   false,
		"git+https://cdn.mirror.example/qs-1.0.0.tgz":                     false,
		"file:qs-1.0.0.tgz":                                               false,
	} {
		if got := IsTarball(u); got != want {
			t.Errorf("IsTarball(%q) = %v", u, got)
		}
	}
}
