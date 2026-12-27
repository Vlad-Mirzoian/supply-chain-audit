package common

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/BurntSushi/toml"
)

type entry struct {
	Version string            `json:"version" toml:"version"`
	Deps    map[string]string `json:"dependencies" toml:"dependencies"`
	Any     any               `json:"license" toml:"license"`
	Nested  *entry            `json:"nested" toml:"nested"`
	List    []entry           `json:"list" toml:"list"`
	ByName  map[string]entry  `json:"packages" toml:"packages"`
}

// A key counts only in the case that the format defines, at every depth; the
// names of a map (packages) and what has no type are not keys of the format.
func TestDecodeExactKeys(t *testing.T) {
	want := entry{Version: "1", Deps: map[string]string{"Version": "x"}, Any: map[string]any{"Type": "MIT"},
		Nested: &entry{}, List: []entry{{Version: "2"}}, ByName: map[string]entry{"Version": {Version: "3"}}}
	keys := []string{"Version", "list/0/VERSION", "nested/Version", "packages/Version/Version"}

	var j entry
	odd, err := DecodeJSON([]byte(`{"version":"1","Version":"9","dependencies":{"Version":"x"},"license":{"Type":"MIT"},"other":{"a":[1]},
"nested":{"Version":"9"},"list":[{"version":"2","VERSION":"9"}],"packages":{"Version":{"Version":"9","version":"3"}}}`), &j)
	if err != nil || !reflect.DeepEqual(j, want) {
		t.Errorf("JSON: %+v, error %v", j, err)
	}
	if slices.Sort(odd); !reflect.DeepEqual(odd, keys) {
		t.Errorf("JSON: ignored keys %q, want %q", odd, keys)
	}

	var x entry
	odd, err = DecodeTOML(tomlFile(t, "version = \"1\"\nVersion = 9\ndependencies = {Version = \"x\"}\nlicense = {Type = \"MIT\"}\n"+
		"[nested]\nVersion = \"9\"\n[[list]]\nversion = \"2\"\nVERSION = \"9\"\n[packages.Version]\nversion = \"3\"\nVersion = \"9\"\n"), &x)
	if err != nil || !reflect.DeepEqual(x, want) {
		t.Errorf("TOML: %+v, error %v", x, err)
	}
	if !reflect.DeepEqual(odd, keys) {
		t.Errorf("TOML: ignored keys %q, want %q", odd, keys)
	}
}

func tomlFile(t *testing.T, text string) string {
	f := filepath.Join(t.TempDir(), "x.toml")
	if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

// Apart from the case of the keys the decoders are those of the libraries: the
// same values and the same errors.
func TestDecodeLikeTheLibraries(t *testing.T) {
	for _, s := range []string{`{}`, `null`, `[]`, `{`, ``, `{"version":1}`, `{"version":null}`, `{"version":"1","version":"2"}`, `{"version":"1"} x`,
		`{"list":[{"version":"1"},{}]}`, `{"list":{}}`, `{"nested":{"nested":{"version":"1"}}}`, "{\"version\":\"\xff\"}", `{"version":"\ud800"}`,
		`{"packages":{"a":{"version":"1"}},"packages":{"b":{"version":"2"}}}`, `{"version":"1",}`, `{"a":[1,{"b":2}],"version":"1"}`} {
		var a, b entry
		errA := json.Unmarshal([]byte(s), &a)
		odd, errB := DecodeJSON([]byte(s), &b)
		if (errA == nil) != (errB == nil) || errA == nil && !reflect.DeepEqual(a, b) || len(odd) > 0 {
			t.Errorf("%s: %+v (%v), encoding/json %+v (%v), ignored %q", s, b, errB, a, errA, odd)
		}
	}
	for _, s := range []string{"", "version = \"1\"", "version = 1", "version =", "[[list]]\nversion = \"1\"\n[[list]]", "list = [{version = \"1\"}]",
		"x = 1979-05-27T07:32:00Z\nversion = \"1\"", "[nested.nested]\nversion = \"1\""} {
		var a, b entry
		_, errA := toml.Decode(s, &a)
		odd, errB := DecodeTOML(tomlFile(t, s), &b)
		if (errA == nil) != (errB == nil) || errA == nil && !reflect.DeepEqual(a, b) || len(odd) > 0 {
			t.Errorf("%s: %+v (%v), library %+v (%v), ignored %q", s, b, errB, a, errA, odd)
		}
	}
}
