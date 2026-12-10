package maven

import "testing"

// Native Go fuzz targets. "go test" runs only the seed corpus; run a target
// with e.g. "go test -fuzz=FuzzParsePOM ./internal/eco/maven".

func FuzzParsePOM(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0"?><project><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version>` +
		`<dependencies><dependency><groupId>x</groupId><artifactId>y</artifactId><version>[1.0,2.0)</version></dependency></dependencies></project>`))
	f.Add([]byte(`<project><parent><groupId>p</groupId><artifactId>q</artifactId><version>${rev}</version></parent></project>`))
	f.Add([]byte(`<project`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parsePOM(b)
	})
}

func FuzzVersionRange(f *testing.F) {
	f.Add("1.0", "1.0.0", "[1.0,2.0)")
	f.Add("1.0-SNAPSHOT", "1.0-alpha-1", "(,1.5],[2.0,)")
	f.Add("x", "", "[1.2]")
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
