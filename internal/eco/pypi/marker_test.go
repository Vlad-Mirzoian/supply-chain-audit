package pypi

import (
	"strings"
	"testing"
)

// The results are those of packaging, the library of pip. A marker that pip
// refuses and a condition on a value that is not known count as met.
func TestEvalMarker(t *testing.T) {
	for _, c := range []struct {
		marker string
		extras []string
		want   bool
	}{
		{"", nil, true}, {`sys_platform == "win32"`, nil, false}, {`"win32" == sys_platform`, nil, false}, {`sys_platform == 'linux' and os_name != 'nt'`, nil, true},
		{`python_version < "3.9"`, nil, false}, {`"3.9" <= python_version`, nil, true}, {`python_full_version >= '3.12.4'`, nil, false},
		{`python_version == "3.*"`, nil, true}, {`python_version != "3.*"`, nil, false}, {`python_version ~= "3.9"`, nil, true}, {`python_version ~= "3.9.1"`, nil, false},
		{`python_version in "2.7 3.12"`, nil, true}, {`python_version not  in "2.7 3.12"`, nil, false},
		{`os_name == "nt" or (os_name == "posix" and python_version > "3")`, nil, true}, {`(os_name == "nt" or os_name == "posix") and python_version < "3"`, nil, false},
		// the names before PEP 508
		{`os.name == "posix" and sys.platform == "linux"`, nil, true}, {`sys.platform == "win32"`, nil, false}, {`platform.machine == "aarch64"`, nil, false},
		{`platform.python_implementation == "CPython" and python_implementation == "CPython"`, nil, true}, {`python_implementation == "PyPy"`, nil, false},
		// not known
		{`platform_release >= "20"`, nil, true}, {`"Ubuntu" in platform_version`, nil, true}, {`"Ubuntu" in platform.version`, nil, true}, {`platform_release == "1" and os_name == "nt"`, nil, false},
		// not valid
		{`foo == "1" and os_name == "nt"`, nil, true}, {`os_name == "nt" x`, nil, true}, {`os_name == "nt" or`, nil, true}, {`(os_name == "nt"`, nil, true}, {`os_name == "nt`, nil, true}, {`os_name`, nil, true},
		// extras
		{`extra == "a"`, nil, false}, {`extra == "A_b"`, []string{"x", "a-b"}, true}, {`extra != "a"`, []string{"a"}, false}, {`extra != "b_c"`, []string{"b-c"}, true}, {`extra != "a"`, []string{"a", "b"}, true},
		{`extra == "a" and os_name == "nt"`, []string{"a"}, false}, {`extra == ""`, nil, true}, {`extra != ""`, nil, false}, {`"x" not in extra`, nil, true}, {`"x" in extra`, []string{"xy"}, true},
		{`extra in "ab c"`, []string{"c"}, true}, {`extra not in "ab c"`, []string{"d"}, true}, {`extra not in "ab c"`, []string{"c"}, false}, {`extra < "a"`, nil, true},
		{`python_version != "x.*"`, nil, true}, {`python_version == "x.*"`, nil, false},
	} {
		if got := EvalMarker(c.marker, c.extras); got != c.want {
			t.Errorf("%s with %v: %v", c.marker, c.extras, got)
		}
	}
	for marker, want := range map[string]bool{`sys_platform == "win32"`: true, `sys_platform == "win32" and extra == "a"`: true, `extra == "a" and extra != "b"`: false, `extra == "c"`: false} {
		if got := EvalMarkerAnyEnv(marker, []string{"a", "b"}); got != want {
			t.Errorf("any environment: %s: %v", marker, got)
		}
	}
}

// The conditions are evaluated for a version of Python that the project supports.
func TestEnvironmentFor(t *testing.T) {
	for specs, want := range map[string]string{
		"": "3.12 3.12.3", ">=3.9": "3.12 3.12.3", ">=3.8,<4": "3.12 3.12.3", "*": "3.12 3.12.3", "^3.10": "3.12 3.12.3", ">3.12": "3.12 3.12.3",
		">=3.12.4": "3.12 3.12.99", ">=3.13": "3.13 3.13.99", "^3.14": "3.14 3.14.99", ">= 3.13, != 3.13.5": "3.13 3.13.99", "~=3.13.2": "3.13 3.13.99", "==3.13.*": "3.13 3.13.99",
		"==3.13.2": "3.13 3.13.2", "3.13": "3.13 3.13.0", "<3.12": "3.11 3.11.99", ">=3.8,<3.11": "3.10 3.10.99", "~3.10": "3.10 3.10.99", "3.9.*||3.11.*": "3.11 3.11.99", "<3": "2.7 2.7.99",
		">=3.9;<3.12": "3.11 3.11.99", ">=3.13;^3.11": "3.13 3.13.99", ">=3.13;<3.10": "3.12 3.12.3", "three": "3.12 3.12.3", ">=3.13;three": "3.13 3.13.99", ">=4": "3.12 3.12.3",
	} {
		var list []string
		if specs != "" {
			list = strings.Split(specs, ";")
		}
		if e := environmentFor(list); e.version+" "+e.full != want {
			t.Errorf("%s: %+v, want %s", specs, e, want)
		}
	}
}
