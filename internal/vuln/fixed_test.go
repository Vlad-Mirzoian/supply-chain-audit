package vuln

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

func advisory(t *testing.T, s string) *OSV {
	t.Helper()
	r := &OSV{}
	if err := json.Unmarshal([]byte(s), r); err != nil {
		t.Fatal(err)
	}
	return r
}

// The advisory of Log4Shell also names pax-logging, which bundles log4j-core
// and has version numbers of its own; GIT ranges name commits. Neither is a
// version of log4j-core.
const log4shell = `{"id":"GHSA-jfh8-c2jp-5v3q","affected":[
{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.13.0"},{"fixed":"2.15.0"}]}]},
{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.4"},{"fixed":"2.12.2"}]},
 {"type":"ECOSYSTEM","events":[{"introduced":"2.4"},{"fixed":"2.12.2"}]},
 {"type":"GIT","events":[{"introduced":"0"},{"fixed":"c77b3cb39312b83b053d23a2158b99ac7de44dd3"}]}]},
{"package":{"ecosystem":"Maven","name":"org.ops4j.pax.logging:pax-logging-log4j2"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.8.0"},{"fixed":"1.9.2"}]}]},
{"package":{"ecosystem":"npm","name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"9.9.9"}]}]}]}`

func TestFixedVersionsOfOwnPackage(t *testing.T) {
	r := advisory(t, log4shell)
	core := model.NewComponent(model.Maven, "org.apache.logging.log4j", "log4j-core", "2.14.1")
	m := NewMatcher(nil)
	if !r.covers(core, core.Version) {
		t.Fatal("log4j-core 2.14.1 not confirmed as affected")
	}
	if got, want := m.finding(core, r).Vuln.Fixed, []string{"2.15.0", "2.12.2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("fixed %v, want %v", got, want)
	}
	pax := model.NewComponent(model.Maven, "org.ops4j.pax.logging", "pax-logging-log4j2", "1.8.3")
	if got, want := m.finding(pax, r).Vuln.Fixed, []string{"1.9.2"}; !r.covers(pax, pax.Version) || !reflect.DeepEqual(got, want) {
		t.Errorf("fixed %v, want %v", got, want)
	}
	// PyPI names are compared in their normalised form
	py := advisory(t, `{"id":"PYSEC-1","affected":[{"package":{"ecosystem":"PyPI","name":"Typing_Extensions"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4.1"}]}]}]}`)
	te := model.NewComponent(model.PyPI, "", "typing-extensions", "4.0.0")
	if got := m.finding(te, py).Vuln.Fixed; !py.covers(te, te.Version) || !reflect.DeepEqual(got, []string{"4.1"}) {
		t.Errorf("fixed %v, want [4.1]", got)
	}
}

// A record without an entry for the package counts only when it is a
// malicious-package record; one entry without versions covers all of them.
func TestCoversWithoutEntry(t *testing.T) {
	c := model.NewComponent(model.NPM, "", "a", "1.0.0")
	other := `"affected":[{"package":{"ecosystem":"npm","name":"b"}}]}`
	for s, want := range map[string]bool{
		`{"id":"MAL-1",` + other:  true,
		`{"id":"GHSA-1",` + other: false,
		`{"id":"GHSA-2","affected":[{"package":{"ecosystem":"npm","name":"a"}}]}`:                                                         true,
		`{"id":"GHSA-3","affected":[{"package":{"ecosystem":"npm","name":"a"},"versions":["1.0.0"]}]}`:                                    true,
		`{"id":"MAL-2","affected":[{"package":{"ecosystem":"npm","name":"a"},"versions":["1.0.1"]}]}`:                                     false,
		`{"id":"GHSA-4","affected":[{"package":{"ecosystem":"npm","name":"a"},"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}]}`: false,
	} {
		if got := advisory(t, s).covers(c, c.Version); got != want {
			t.Errorf("%s: confirmed %v, want %v", s, got, want)
		}
	}
}

func TestFixedVersions(t *testing.T) {
	npm := func(id, events string) string {
		return `{"id":"` + id + `","affected":[{"package":{"ecosystem":"npm","name":"a"},"ranges":[` + events + `]}]}`
	}
	rng := func(introduced, end, version string) string {
		return `{"type":"SEMVER","events":[{"introduced":"` + introduced + `"},{"` + end + `":"` + version + `"}]}`
	}
	// fixed in 1.20.9 and 2.4.0
	branches := npm("GHSA-branches", rng("0", "fixed", "1.20.9")+","+rng("2.0.0", "fixed", "2.4.0"))
	for _, tc := range []struct {
		name     string
		records  []string
		suppress string
		want     model.FixedVersion
	}{
		{"lowest fix of the own release line", []string{branches}, "",
			model.FixedVersion{Version: "1.20.9", Fixes: []string{"GHSA-branches"}}},
		{"one version fixes both", []string{npm("GHSA-1", rng("0", "fixed", "1.10.0")), npm("GHSA-2", rng("0", "fixed", "1.9.0"))}, "",
			model.FixedVersion{Version: "1.10.0", Fixes: []string{"GHSA-1", "GHSA-2"}}},
		// 2.3.0, the highest of the lowest fixes, is still covered by GHSA-branches
		{"a fix covered by another advisory", []string{branches, npm("GHSA-2", rng("0", "fixed", "2.3.0"))}, "",
			model.FixedVersion{Version: "2.4.0", Fixes: []string{"GHSA-branches", "GHSA-2"}}},
		{"no fix for one of two", []string{npm("GHSA-1", rng("0", "fixed", "1.9.0")), npm("GHSA-open", `{"type":"SEMVER","events":[{"introduced":"0"}]}`)}, "",
			model.FixedVersion{Version: "1.9.0", Fixes: []string{"GHSA-1"}, Remaining: []string{"GHSA-open"}}},
		{"last affected version only", []string{npm("GHSA-last", rng("0", "last_affected", "1.6.0"))}, "",
			model.FixedVersion{Remaining: []string{"GHSA-last"}}},
		// 1.9.0 is no fix of GHSA-last, but it is later than the last affected version
		{"last affected version and a fix", []string{npm("GHSA-last", rng("0", "last_affected", "1.6.0")), npm("GHSA-1", rng("0", "fixed", "1.9.0"))}, "",
			model.FixedVersion{Version: "1.9.0", Fixes: []string{"GHSA-last", "GHSA-1"}}},
		// 1.4.0 is a fix of the 1.4 line, lower than the version in use
		{"only an earlier fix", []string{npm("GHSA-1", rng("1.3.0", "fixed", "1.4.0")+`,{"type":"SEMVER","events":[{"introduced":"1.5.0"}]}`)}, "",
			model.FixedVersion{Remaining: []string{"GHSA-1"}}},
		{"suppressed finding", []string{npm("GHSA-1", rng("0", "fixed", "1.9.0")), npm("GHSA-vex", rng("0", "fixed", "3.0.0"))}, "GHSA-vex",
			model.FixedVersion{Version: "1.9.0", Fixes: []string{"GHSA-1"}}},
	} {
		m := NewMatcher(nil)
		c := model.NewComponent(model.NPM, "", "a", "1.5.0")
		c.Direct = true
		var fs []*model.Finding
		for _, s := range tc.records {
			r := advisory(t, s)
			if !r.covers(c, c.Version) {
				t.Fatalf("%s: %s does not cover 1.5.0", tc.name, r.ID)
			}
			m.cache[r.ID] = r
			f := m.finding(c, r)
			f.Suppressed = r.ID == tc.suppress
			fs = append(fs, f)
		}
		tc.want.PURL, tc.want.Direct = c.PURL, true
		got := m.FixedVersions([]*model.Component{model.NewComponent(model.NPM, "", "b", "1.0.0"), c}, fs)
		if !reflect.DeepEqual(got, []model.FixedVersion{tc.want}) {
			t.Errorf("%s:\ngot  %+v\nwant %+v", tc.name, got, tc.want)
		}
	}
	m := NewMatcher(nil)
	c := model.NewComponent(model.NPM, "", "a", "1.5.0")
	r := advisory(t, branches)
	m.cache[r.ID] = r
	f := m.finding(c, r)
	f.Suppressed = true
	if got := m.FixedVersions([]*model.Component{c}, []*model.Finding{f}); got != nil {
		t.Errorf("all findings suppressed: %+v", got)
	}
}
