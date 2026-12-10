package npm

import "testing"

// Native Go fuzz targets. "go test" runs only the seed corpus; run a target
// with e.g. "go test -fuzz=FuzzYarnV1 ./internal/eco/npm".

func FuzzYarnV1(f *testing.F) {
	f.Add("# yarn lockfile v1\n\nlodash@^4.17.0:\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz\"\n  integrity sha512-abc\n")
	f.Add("\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.1.2\"\n  dependencies:\n    debug \"^4.1.0\"\n  optionalDependencies:\n    fsevents \"^2.0.0\"\n")
	f.Add("a@1:\n")
	f.Fuzz(func(t *testing.T, src string) {
		entries, err := parseYarnV1(src)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e == nil {
				t.Fatal("nil entry without an error")
			}
		}
	})
}

func FuzzYarnBerry(f *testing.F) {
	f.Add([]byte("__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.0\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n  checksum: abc\n"))
	f.Add([]byte("\"a@npm:1\":\n  version: 1.0.0\n  dependencies:\n    b: ^2.0.0\n  dependenciesMeta:\n    b:\n      optional: true\n"))
	f.Add([]byte("{]"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseYarnBerry(b, map[string]bool{})
	})
}

func FuzzVersionRange(f *testing.F) {
	f.Add("1.2.3", "1.3.0", "^1.2.0")
	f.Add("2.0.0-beta.1", "2.0.0", ">=1.0.0 <2.0.0 || ~2.0.0-0")
	f.Add("v1", "not-a-version", "npm:other@^1")
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, a, b, r string) {
		_ = Satisfies(a, r)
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
