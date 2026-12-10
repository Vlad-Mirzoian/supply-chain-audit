package pypi

import "testing"

// Native Go fuzz targets. "go test" runs only the seed corpus; run a target
// with e.g. "go test -fuzz=FuzzParseRequirement ./internal/eco/pypi".

func FuzzParseRequirement(f *testing.F) {
	f.Add("requests[security,socks]>=2.31,<3; python_version >= \"3.8\"")
	f.Add("pkg @ https://example.org/pkg-1.0.tar.gz")
	f.Add("Django (>=4.2)")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		r, ok := ParseRequirement(s)
		if ok && r.Name == "" {
			t.Fatalf("ParseRequirement(%q) accepted a requirement without a name", s)
		}
	})
}

func FuzzMarker(f *testing.F) {
	f.Add("python_version >= \"3.8\" and sys_platform != \"win32\"", "socks")
	f.Add("extra == \"dev\" or (platform_machine == 'x86_64')", "dev")
	f.Add("((", "")
	f.Fuzz(func(t *testing.T, marker, extra string) {
		_ = EvalMarker(marker, []string{extra})
		_ = EvalMarkerAnyEnv(marker, []string{extra})
	})
}

func FuzzVersionSpec(f *testing.F) {
	f.Add("1.0.0", "1.0.0rc1", ">=1.0,!=1.0.1,<2")
	f.Add("2!1.0.post1.dev3", "1.0+local.7", "~=1.0")
	f.Add("x", "", "===x")
	f.Fuzz(func(t *testing.T, a, b, spec string) {
		_ = Satisfies(a, spec)
		if Compare(a, a) != 0 {
			t.Fatalf("Compare(%q, %q) != 0", a, a)
		}
		if sign(Compare(a, b)) != -sign(Compare(b, a)) {
			t.Fatalf("Compare is not antisymmetric for %q and %q", a, b)
		}
	})
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
