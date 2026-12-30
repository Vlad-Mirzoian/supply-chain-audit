package integrity

import (
	"cmp"
	"context"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/npm"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/pypi"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// trustedRoot copies the Sigstore trusted root of the test data into dir (it
// used to read the data snapshot outside the repository, so that the tests
// were skipped wherever the snapshot was missing, CI included).
func trustedRoot(t *testing.T, dir string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sigstore", "trusted_root-2026-11-06.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sigstore-trusted_root.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// The PEP 740 check must always pick the same file (the first wheel of the
// index), and an attestation that cannot be downloaded must make the analysis
// incomplete instead of being reported as a failed verification. Before, the
// file was chosen in map order, so offline runs reported "provenance does not
// verify" for a random subset of packages.
func TestPyPIProvenanceDeterministicAndUnavailable(t *testing.T) {
	missing := map[string]bool{}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/simple/demo/" {
			files := []map[string]any{}
			for _, f := range []string{"demo-1.0.tar.gz", "demo-1.0-py3-none-any.whl", "demo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl", "demo-0.9-py3-none-any.whl"} {
				files = append(files, map[string]any{"filename": f, "hashes": map[string]string{"sha256": f}, "provenance": srv.URL + "/prov/" + f})
			}
			json.NewEncoder(w).Encode(map[string]any{"name": "demo", "files": files})
			return
		}
		if missing[r.URL.Path] {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "unexpected request "+r.URL.Path, http.StatusTeapot)
	}))
	defer srv.Close()
	old := pypi.Index
	pypi.Index = srv.URL
	defer func() { pypi.Index = old }()

	cache := t.TempDir()
	trustedRoot(t, cache)
	if _, err := (&pypi.Client{Net: netx.New(cache, false)}).Simple(context.Background(), "demo"); err != nil {
		t.Fatal(err)
	}
	c := model.NewComponent(model.PyPI, "", "demo", "1.0")
	c.Meta = &model.PackageMeta{HasProvenance: true}

	// offline: the index is in the snapshot, the attestation is not
	for i := 0; i < 10; i++ {
		v := &Verifier{Net: netx.New(cache, true), Trust: &Trust{CacheDir: cache, Offline: true}, Provenance: true}
		fs, r, _ := v.checkOne(context.Background(), c)
		if r == nil || !r.Unavailable || !strings.Contains(r.Error, "demo-1.0-py3-none-any.whl") {
			t.Fatalf("run %d: result %+v, want the first wheel and unavailable", i, r)
		}
		if len(fs) != 0 {
			t.Fatalf("run %d: missing data reported as findings: %+v", i, fs[0])
		}
	}
	// online: the registry says the announced attestation does not exist
	// (not served: a warning, not a failed verification)
	missing["/prov/demo-1.0-py3-none-any.whl"] = true
	v := &Verifier{Net: netx.New(t.TempDir(), false), Trust: &Trust{CacheDir: cache, Offline: true}, Provenance: true}
	fs, r, _ := v.checkOne(context.Background(), c)
	if r == nil || r.Unavailable || !r.NotServed || len(fs) != 1 || fs[0].Rule != "provenance-unavailable" {
		t.Fatalf("missing attestation not reported: %+v %+v", r, fs)
	}
}

// An attestation that the npm metadata announces but the registry does not
// serve (seen on 25 November 2026 for trusted-publishing releases: HTTP 404, or
// HTTP 200 with the body "OK") cannot be verified, but it is no evidence of
// tampering: a warning (provenance-unavailable), not provenance-invalid, which
// fails the build. A bundle that is served and does not verify still fails, and
// a required attestation that is not served is still unsigned.
func TestNPMProvenanceNotServed(t *testing.T) {
	cache := t.TempDir()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sigstore", "trusted_root-2026-11-06.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "sigstore-trusted_root.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/-/npm/v1/attestations/pkg@1.0.0":
			http.NotFound(w, r)
		case "/-/npm/v1/attestations/pkg@2.0.0":
			w.Write([]byte("OK\r\n"))
		case "/-/npm/v1/attestations/pkg@3.0.0": // only a publish attestation, no SLSA provenance
			w.Write([]byte(`{"attestations":[{"predicateType":"https://github.com/npm/attestation/tree/main/specs/publish/v0.1","bundle":{}}]}`))
		case "/-/npm/v1/attestations/pkg@4.0.0": // a provenance bundle that does not verify
			w.Write([]byte(`{"attestations":[{"predicateType":"https://slsa.dev/provenance/v1","bundle":{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}}]}`))
		default:
			http.Error(w, "unexpected request "+r.URL.Path, http.StatusTeapot)
		}
	}))
	defer srv.Close()
	old := npm.Registry
	npm.Registry = srv.URL
	defer func() { npm.Registry = old }()

	sum := sha512.Sum512([]byte("pkg"))
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	check := func(version string, expect map[string]string) ([]string, *Result) {
		v := &Verifier{Net: netx.New(t.TempDir(), false), Trust: &Trust{CacheDir: cache, Offline: true}, Provenance: true, Expect: expect}
		c := model.NewComponent(model.NPM, "", "pkg", version)
		c.Integrity, c.Meta = []string{sri}, &model.PackageMeta{HasProvenance: true}
		fs, r, _ := v.checkOne(context.Background(), c)
		var rules []string
		for _, f := range fs {
			if f.Kind == model.KindProvenance {
				rules = append(rules, f.Rule)
			}
		}
		return rules, r
	}
	for _, version := range []string{"1.0.0", "2.0.0", "3.0.0"} {
		rules, r := check(version, nil)
		if r == nil || r.Unavailable || !r.NotServed || len(rules) != 1 || rules[0] != "provenance-unavailable" {
			t.Errorf("%s: rules %v, result %+v; want provenance-unavailable", version, rules, r)
		}
	}
	if rules, r := check("4.0.0", nil); r == nil || r.NotServed || len(rules) != 1 || rules[0] != "provenance-invalid" {
		t.Errorf("bundle that does not verify: rules %v, result %+v; want provenance-invalid", rules, r)
	}
	if rules, _ := check("1.0.0", map[string]string{"pkg": "github.com/x/pkg"}); strings.Join(rules, ",") != "unsigned-artifact,provenance-unavailable" {
		t.Errorf("required attestation not served: rules %v; want unsigned-artifact and provenance-unavailable", rules)
	}
}

// The npm hash check must compare every algorithm both sides record (a
// lockfile with only a sha1 value was not checked at all), report a download
// from outside the registry or a registry URL of another package, and say for
// every component whether the check was done and why not.
func TestNPMHashAndSource(t *testing.T) {
	tgz := []byte("qs-1.0.0 tarball")
	s512, s1 := sha512.Sum512(tgz), sha1.Sum(tgz)
	sri512 := "sha512-" + base64.StdEncoding.EncodeToString(s512[:])
	sri1 := "sha1-" + base64.StdEncoding.EncodeToString(s1[:])
	x512 := sha512.Sum512([]byte("another file"))
	other512 := "sha512-" + base64.StdEncoding.EncodeToString(x512[:])
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/qs/7.0.0" { // damaged
			fmt.Fprint(w, `{"name":"qs","version":"7.0.0"}`)
			return
		}
		if r.URL.Path != "/qs/1.0.0" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"name": "qs", "version": "1.0.0", "dist": map[string]string{
			"integrity": sri512, "shasum": hex.EncodeToString(s1[:]), "tarball": srv.URL + "/qs/-/qs-1.0.0.tgz"}})
	}))
	defer srv.Close()
	old := npm.Registry
	npm.Registry = srv.URL
	defer func() { npm.Registry = old }()

	cache := t.TempDir()
	cases := []struct {
		name, version, resolved string
		integrity               []string
		status, finding         string
	}{
		{"sha512", "1.0.0", "", []string{sri512}, HashVerified, ""},
		{"sha1 only", "1.0.0", srv.URL + "/qs/-/qs-1.0.0.tgz", []string{sri1}, HashVerified, ""},
		{"both in one value", "1.0.0", "", []string{sri512 + " " + sri1}, HashVerified, ""},
		{"wrong sha1", "1.0.0", "", []string{"sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="}, HashMismatch, "SSCA-HASH-MISMATCH"},
		{"no hash", "1.0.0", "", nil, HashNoLockfile, ""},
		{"no comparable hash", "1.0.0", "", []string{"sha256-AAAA"}, HashNoReference, ""},
		{"malformed hash", "1.0.0", "", []string{"sha512-not*base64"}, HashMismatch, "SSCA-HASH-MISMATCH"},
		{"yarn registry", "1.0.0", "https://registry.yarnpkg.com/qs/-/qs-1.0.0.tgz#" + hex.EncodeToString(s1[:]), []string{sri1}, HashVerified, ""},
		{"mirror", "1.0.0", "https://npm.mirror.example/api/npm/qs/-/qs-1.0.0.tgz", []string{sri512}, HashVerified, ""},
		{"internal registry", "1.0.0", "https://npm.acme.internal/qs/-/qs-1.0.0.tgz", []string{sri512}, HashOtherSource, ""},
		{"other host", "1.0.0", "https://evil.example/qs-1.0.0.tgz", []string{sri1}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"look-alike host", "1.0.0", "https://registry.npmjs.org.evil.example/qs/-/qs-1.0.0.tgz", []string{other512}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other host, same file", "1.0.0", "https://cdn.mirror.example/packages/qs-1.0.0.tgz", []string{sri512}, HashVerified, "SSCA-LOCKFILE-MIRROR"},
		{"other host, same file, sha1 too", "1.0.0", "http://cdn.mirror.example/qs-1.0.0.tgz", []string{sri1 + " " + sri512}, HashVerified, "SSCA-LOCKFILE-MIRROR"},
		{"other host, wrong sha1", "1.0.0", "https://cdn.mirror.example/qs-1.0.0.tgz", []string{sri512, "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other host, no hash", "1.0.0", "https://cdn.mirror.example/qs-1.0.0.tgz", nil, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other host, second hash", "1.0.0", "https://cdn.mirror.example/qs-1.0.0.tgz", []string{other512 + " " + sri512}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other host, unknown version", "9.9.9", "https://cdn.mirror.example/qs-9.9.9.tgz", []string{sri512}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"git with the hash", "1.0.0", "git+https://github.com/x/qs.git#0123456", []string{sri512}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other host, algorithm in capitals", "1.0.0", "https://cdn.mirror.example/qs-1.0.0.tgz", []string{strings.Replace(sri512, "sha", "SHA", 1)}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other host, one more value that npm ignores", "1.0.0", "https://cdn.mirror.example/qs-1.0.0.tgz", []string{sri512 + " md5-AAAA"}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other host, separator that npm does not know", "1.0.0", "https://cdn.mirror.example/qs-1.0.0.tgz", []string{"x\u0085" + sri512}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"second hash first", "1.0.0", "", []string{other512 + " " + sri512}, HashMismatch, "SSCA-HASH-MISMATCH"},
		{"second hash last", "1.0.0", "", []string{sri512, other512}, HashMismatch, "SSCA-HASH-MISMATCH"},
		{"same hash twice", "1.0.0", "", []string{sri512 + " " + sri512}, HashVerified, ""},
		{"git", "1.0.0", "git+ssh://git@github.com/x/qs.git#0123456", nil, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"local path", "1.0.0", "file:vendor/qs", nil, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"registry URL of another package", "1.0.0", srv.URL + "/evil/-/evil-1.0.0.tgz", nil, HashNoLockfile, "SSCA-LOCKFILE-SOURCE"},
		{"unknown version", "9.9.9", "", []string{sri512}, HashNotFound, "SSCA-VERSION-NOT-FOUND"},
		{"answer without a hash", "7.0.0", "", []string{other512 + " " + sri512}, HashUnavailable, ""},
	}
	for _, tc := range cases {
		v := &Verifier{Net: netx.New(cache, false), Registries: []string{"https://npm.mirror.example/api/npm"}, Internal: "https://npm.acme.internal/"}
		c := model.NewComponent(model.NPM, "", "qs", tc.version)
		c.Resolved, c.Integrity = tc.resolved, tc.integrity
		fs, _, h := v.checkOne(context.Background(), c)
		var ids []string
		for _, f := range fs {
			ids = append(ids, f.ID)
		}
		if h.Status != tc.status || strings.Join(ids, ",") != tc.finding {
			t.Errorf("%s: status %s, findings %v; want %s, %q", tc.name, h.Status, ids, tc.status, tc.finding)
		}
	}
	settings := func(urls ...string) (out []model.Registry) {
		for _, u := range urls {
			out = append(out, model.Registry{URL: u, SetIn: ".npmrc"})
		}
		return out
	}
	// every entry of the package is judged by its own address and hashes
	const reg, cdn = "https://registry.npmjs.org/qs/-/qs-1.0.0.tgz", "https://cdn.mirror.example/qs-1.0.0.tgz"
	for _, tc := range []struct {
		name    string
		copies  []model.Copy
		finding string
	}{
		{"registry and mirror", []model.Copy{{From: reg, Integrity: []string{sri512}}, {From: cdn, Integrity: []string{sri512}}}, "SSCA-LOCKFILE-MIRROR"},
		{"other host without a hash", []model.Copy{{From: reg, Integrity: []string{sri512}}, {From: cdn}}, "SSCA-LOCKFILE-SOURCE"},
		{"other host with sha1 only", []model.Copy{{From: cdn, Integrity: []string{sri1}}, {From: reg, Integrity: []string{sri512}}}, "SSCA-LOCKFILE-SOURCE"},
		{"two mirrors, one without a hash", []model.Copy{{From: cdn, Integrity: []string{sri512}}, {From: "https://z.example/qs-1.0.0.tgz"}}, "SSCA-LOCKFILE-SOURCE"},
		{"other host next to an accepted mirror", []model.Copy{{From: "https://npm.mirror.example/api/npm/qs/-/qs-1.0.0.tgz", Integrity: []string{sri512}}, {From: "https://z.example/qs-1.0.0.tgz"}}, "SSCA-LOCKFILE-SOURCE"},
		{"other host next to the internal registry", []model.Copy{{From: "https://npm.acme.internal/qs/-/qs-1.0.0.tgz"}, {From: "https://z.example/qs-1.0.0.tgz"}}, "SSCA-LOCKFILE-SOURCE"},
		{"internal registry next to the registry URL of another package", []model.Copy{{From: "https://npm.acme.internal/qs/-/qs-1.0.0.tgz"}, {From: "https://registry.npmjs.org/z/-/z-1.0.0.tgz"}}, "SSCA-LOCKFILE-SOURCE"},
		{"internal registry next to another hash", []model.Copy{{From: "https://npm.acme.internal/qs/-/qs-1.0.0.tgz"}, {From: reg, Integrity: []string{"sha1-AAAA"}}}, "SSCA-HASH-MISMATCH"},
		{"registry URL of another package", []model.Copy{{From: reg, Integrity: []string{sri512}}, {From: "https://registry.npmjs.org/z/-/z-1.0.0.tgz"}}, "SSCA-LOCKFILE-SOURCE"},
		// the settings of the project name another registry than the lockfile
		{"settings with a mirror", []model.Copy{{From: reg, Integrity: []string{sri512}, Registries: settings("https://z.example/npm")}}, "SSCA-LOCKFILE-MIRROR"},
		{"settings with a mirror, no address", []model.Copy{{Integrity: []string{sri512}, Registries: settings("https://z.example/npm")}}, "SSCA-LOCKFILE-MIRROR"},
		{"settings with another registry, no hash", []model.Copy{{From: reg, Registries: settings("https://z.example/npm")}}, "SSCA-LOCKFILE-SOURCE"},
		{"settings with another registry, other hash", []model.Copy{{From: reg, Integrity: []string{other512}, Registries: settings("https://z.example/npm")}}, "SSCA-LOCKFILE-SOURCE"},
		{"settings with another registry, sha1 only", []model.Copy{{From: reg, Integrity: []string{sri1}, Registries: settings("https://z.example/npm")}}, "SSCA-LOCKFILE-SOURCE"},
		{"settings with a variable, no hash", []model.Copy{{From: reg, Registries: settings("${REGISTRY}")}}, "SSCA-LOCKFILE-SOURCE"},
		{"settings with a doubtful user", []model.Copy{{From: reg, Registries: settings("https://***@registry.npmjs.org")}}, "SSCA-LOCKFILE-SOURCE"},
		{"settings with the registry and another one", []model.Copy{{Registries: settings("https://registry.npmjs.org", "https://z.example/npm")}}, "SSCA-LOCKFILE-SOURCE"},
		{"settings with an accepted mirror, other hash", []model.Copy{{From: reg, Integrity: []string{other512}, Registries: settings("https://npm.mirror.example/api/npm")}}, "SSCA-HASH-MISMATCH"},
		{"settings with the internal registry, other hash", []model.Copy{{From: reg, Integrity: []string{other512}, Registries: settings("https://npm.acme.internal")}}, "SSCA-HASH-MISMATCH"},
	} {
		v := &Verifier{Net: netx.New(cache, false), Registries: []string{"https://npm.mirror.example/api/npm"}, Internal: "https://npm.acme.internal/"}
		c := model.NewComponent(model.NPM, "", "qs", "1.0.0")
		c.Copies, c.Resolved, c.Integrity = tc.copies, tc.copies[0].From, []string{sri512}
		if fs, _, _ := v.checkOne(context.Background(), c); len(fs) != 1 || fs[0].ID != tc.finding {
			t.Errorf("%s: findings %+v, want %s", tc.name, fs, tc.finding)
		}
	}
	// the finding names the settings file and offers the registry for the policy
	set := model.NewComponent(model.NPM, "", "qs", "1.0.0")
	for reg, offered := range map[string]any{"https://z.example/npm": []string{"https://z.example/npm"}, "https://z.example": []string{"https://z.example"}, "https://${H}/npm": nil, "http://z.example": nil, "https://***@z.example": nil} {
		set.Copies = []model.Copy{{Registries: settings(reg)}}
		fs, _, _ := (&Verifier{Net: netx.New(cache, false)}).checkOne(context.Background(), set)
		if len(fs) != 1 || !strings.Contains(fs[0].Detail, "qs is downloaded from "+reg+" (the registry in .npmrc), not from the npm registry") ||
			fs[0].Evidence["url"] != reg || fs[0].Evidence["declared_in"] != ".npmrc" || !reflect.DeepEqual(fs[0].Evidence["registries"], offered) {
			t.Errorf("%s: %+v", reg, fs)
		}
	}
	// a version that the registry does not have, with the file of another package
	gone := model.NewComponent(model.NPM, "", "qs", "9.9.9")
	gone.Resolved = "https://registry.npmjs.org/z/-/z-1.0.0.tgz"
	if fs, _, _ := (&Verifier{Net: netx.New(cache, false)}).checkOne(context.Background(), gone); len(fs) != 2 || fs[0].ID != "SSCA-LOCKFILE-SOURCE" || fs[1].ID != "SSCA-VERSION-NOT-FOUND" {
		t.Errorf("unknown version with the file of another package: %+v", fs)
	}
	// a package of the organisation is not expected on the public registry
	in := model.NewComponent(model.NPM, "@acme", "billing", "1.0.0")
	named := &Verifier{Net: netx.New(cache, false), IsInternal: func(name string) bool { return name == "@acme/billing" }}
	if fs, _, h := named.checkOne(context.Background(), in); len(fs) != 0 || h.Status != HashNotFound {
		t.Errorf("internal package: findings %v, status %s", fs, h.Status)
	}
	// without an answer of the registry a mirror stays a violation
	c := model.NewComponent(model.NPM, "", "qs", "1.0.0")
	c.Resolved, c.Integrity = "https://cdn.mirror.example/qs-1.0.0.tgz", []string{sri512}
	if fs, _, _ := (&Verifier{Net: netx.New(t.TempDir(), true)}).checkOne(context.Background(), c); len(fs) != 1 || fs[0].ID != "SSCA-LOCKFILE-SOURCE" || !strings.Contains(fs[0].Detail, "could not be compared") {
		t.Errorf("mirror without registry data: %+v", fs)
	}
	// registry data missing from the offline snapshot: not checked, reported
	v := &Verifier{Net: netx.New(t.TempDir(), true)}
	c.Resolved = ""
	fs, _, unavailable := v.Check(context.Background(), []*model.Component{c})
	if len(fs) != 0 || c.HashCheck != HashUnavailable || unavailable[c.PURL] == "" {
		t.Errorf("offline without data: findings %v, status %s, unavailable %v", fs, c.HashCheck, unavailable)
	}
}

// The PyPI hash check must say why a component was not checked: another
// index (all 168 sentry packages were skipped without a word), no lockfile
// hash, a package unknown to PyPI, or index data that could not be fetched.
func TestPyPIHashOutcomes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/simple/demo/" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"name": "demo", "files": []map[string]any{
			{"filename": "demo-1.0-py3-none-any.whl", "hashes": map[string]string{"sha256": "aa11"}}}})
	}))
	defer srv.Close()
	old := pypi.Index
	pypi.Index = srv.URL
	defer func() { pypi.Index = old }()

	cache := t.TempDir()
	const mirror = "https://mirror.example/simple"
	cases := []struct {
		name, pkg, version, resolved string
		integrity                    []string
		status, finding              string
	}{
		{"match", "demo", "1.0", "", []string{"sha256:AA11"}, HashVerified, ""},
		{"mismatch", "demo", "1.0", "", []string{"sha256:bb22"}, HashMismatch, "SSCA-HASH-MISMATCH"},
		{"no hash", "demo", "1.0", "", nil, HashNoLockfile, ""},
		{"no file that names the version", "demo", "2.0", "", []string{"sha256:aa11"}, HashNoReference, ""},
		{"no file of the version", "demo", "2.0", "", []string{"sha256:bb22"}, HashNoReference, "SSCA-VERSION-NOT-FOUND"},
		{"hash of another kind", "demo", "1.0", "", []string{"md5:aa11"}, HashNoReference, ""},
		{"not on PyPI", "private", "1.0", "", []string{"sha256:aa11"}, HashNotFound, "SSCA-VERSION-NOT-FOUND"},
		{"mirror", "demo", "1.0", mirror, []string{"sha256:AA11"}, HashVerified, "SSCA-LOCKFILE-MIRROR"},
		{"other index, other file", "demo", "1.0", mirror, []string{"sha256:bb22"}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other index, one file more", "demo", "1.0", mirror, []string{"sha256:aa11", "sha256:bb22"}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other index, another version", "demo", "2.0", mirror, []string{"sha256:aa11"}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other index, hash of another kind", "demo", "1.0", mirror, []string{"sha256:aa11", "md5:aa11"}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other index, no hash", "demo", "1.0", mirror, nil, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"other index, not on PyPI", "private", "1.0", mirror, []string{"sha256:aa11"}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
		{"folder", "demo", "1.0", "../wheels", []string{"sha256:aa11"}, HashOtherSource, "SSCA-LOCKFILE-SOURCE"},
	}
	for _, tc := range cases {
		v := &Verifier{Net: netx.New(cache, false)}
		c := model.NewComponent(model.PyPI, "", tc.pkg, tc.version)
		c.Resolved, c.Integrity = tc.resolved, tc.integrity
		fs, _, h := v.checkOne(context.Background(), c)
		id := ""
		for _, f := range fs {
			id += f.ID
		}
		if h.Status != tc.status || id != tc.finding {
			t.Errorf("%s: status %s, findings %q, want %s, %q", tc.name, h.Status, id, tc.status, tc.finding)
		}
		// the policy is offered the index, but not one that has other files of
		// a release than PyPI
		if tc.resolved == mirror {
			other := map[string]bool{"other index, other file": true, "other index, one file more": true, "other index, another version": true, "other index, hash of another kind": true}[tc.name]
			if ev := fs[0].Evidence; (ev["hash_differs"] == true) != other || (ev["registries"] == nil) != other {
				t.Errorf("%s: evidence %v", tc.name, ev)
			}
		}
	}
	v := &Verifier{Net: netx.New(t.TempDir(), true)}
	c := model.NewComponent(model.PyPI, "", "demo", "1.0")
	c.Integrity = []string{"sha256:aa11"}
	c.Resolved = mirror
	if fs, _, _ := v.checkOne(context.Background(), c); len(fs) != 1 || fs[0].Evidence["registries"] != nil || !strings.Contains(fs[0].Detail, "could not be compared") {
		t.Errorf("mirror, offline without data: %+v", fs)
	}
	c.Resolved = ""
	if _, _, h := v.checkOne(context.Background(), c); h.Status != HashUnavailable || h.Error == "" {
		t.Errorf("offline without data: %+v", h)
	}
}

// A Python lockfile may take a package from PyPI, a mirror of the policy, the
// organisation's index and PyTorch. Any other index or file address is a
// violation, also a file address next to an accepted index.
func TestPyPILockfileSource(t *testing.T) {
	const evil = "https://evil.example/demo-1.0-py3-none-any.whl"
	v := &Verifier{Net: netx.New(t.TempDir(), true), Registries: []string{"https://mirror.example/pypi"}, Internal: "https://nexus.acme.internal/simple/"}
	for _, c := range []struct {
		index    string
		files    []string
		from, id string
	}{
		{"", nil, "", ""},
		{"https://pypi.org/simple", nil, "", ""},
		{"https://pypi.org/simple", []string{evil}, evil, "SSCA-LOCKFILE-SOURCE"},
		{"https://pypi.org/simple", []string{"https://mirror.example/pypi/files/demo.whl"}, "", ""},
		{"https://mirror.example/pypi/simple/", nil, "https://mirror.example/pypi/simple/", ""},
		{"http://mirror.example/pypi/simple/", nil, "http://mirror.example/pypi/simple/", "SSCA-LOCKFILE-SOURCE"},
		{"https://nexus.acme.internal/simple", nil, "https://nexus.acme.internal/simple", ""},
		{"https://download.pytorch.org/whl/cpu", []string{"https://download-r2.pytorch.org/whl/cpu/demo.whl"}, "https://download.pytorch.org/whl/cpu", ""},
		{"https://download.pytorch.org/whl", nil, "https://download.pytorch.org/whl", ""},
		{"https://download.pytorch.org/whl/cpu", []string{"https://download-r2.pytorch.org/whl/cpu/demo.whl", evil}, evil, "SSCA-LOCKFILE-SOURCE"},
		{"http://download.pytorch.org/whl/cpu", nil, "http://download.pytorch.org/whl/cpu", "SSCA-LOCKFILE-SOURCE"},
		{"https://download.pytorch.org.evil.example/whl/cpu", nil, "https://download.pytorch.org.evil.example/whl/cpu", "SSCA-LOCKFILE-SOURCE"},
		{"https://evil.example/simple", nil, "https://evil.example/simple", "SSCA-LOCKFILE-SOURCE"},
		{"../wheels", nil, "../wheels", "SSCA-LOCKFILE-SOURCE"},
		{"https://mirror.example/pypi/../other/simple", nil, "https://mirror.example/pypi/../other/simple", "SSCA-LOCKFILE-SOURCE"},
		{`https://mirror.example/pypi/..\other/simple`, nil, `https://mirror.example/pypi/..\other/simple`, "SSCA-LOCKFILE-SOURCE"},
		{"https://download.pytorch.org/whl/%2E%2E/x", nil, "https://download.pytorch.org/whl/%2E%2E/x", "SSCA-LOCKFILE-SOURCE"},
	} {
		x := model.NewComponent(model.PyPI, "", "demo", "1.0")
		x.Resolved, x.Downloads = c.index, c.files
		if from, _ := v.pypiSource(x); from != c.from {
			t.Errorf("%s %v: source %q, want %q", c.index, c.files, from, c.from)
		}
		fs, _, h := v.checkOne(context.Background(), x)
		id := ""
		if len(fs) > 0 {
			id = fs[0].ID
			if fs[0].Kind != model.KindIntegrity || !strings.Contains(fs[0].Detail, c.from) {
				t.Errorf("%s %v: finding %+v", c.index, c.files, fs[0])
			}
		}
		want := HashOtherSource
		if pypi.IsPyPIIndex(c.index) {
			want = HashUnavailable // PyPI is asked, and the client is offline
		}
		if id != c.id || len(fs) > 1 || h.Status != want {
			t.Errorf("%s %v: finding %q, status %s, want %q, %s", c.index, c.files, id, h.Status, c.id, want)
		}
	}
}

// The attestation of a file on PyPI is no provenance for another file that the
// lockfile takes from elsewhere, whether PyPI answers or not.
func TestNoProvenanceForForeignFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := "http://" + r.Host + "/provenance"
		json.NewEncoder(w).Encode(map[string]any{"name": "demo", "files": []any{map[string]any{"filename": "demo-1.0-py3-none-any.whl", "hashes": map[string]string{"sha256": "aa11"}, "provenance": u}}})
	}))
	defer srv.Close()
	old := pypi.Index
	pypi.Index = srv.URL
	defer func() { pypi.Index = old }()
	for _, offline := range []bool{false, true} {
		for _, hashes := range [][]string{nil, {"sha256:bb22"}} {
			v := &Verifier{Net: netx.New(t.TempDir(), offline), Trust: &Trust{CacheDir: t.TempDir(), Offline: true}, Provenance: true, Expect: map[string]string{"demo": "github.com/acme/demo"}}
			c := model.NewComponent(model.PyPI, "", "demo", "1.0")
			c.Downloads, c.Integrity = []string{"https://evil.example/demo-1.0-py3-none-any.whl"}, hashes
			fs, res, _ := v.checkOne(context.Background(), c)
			if len(fs) < 2 || fs[0].ID != "SSCA-LOCKFILE-SOURCE" || fs[len(fs)-1].ID != "SSCA-UNSIGNED" || res != nil {
				t.Errorf("offline %v, hashes %v: %d findings, result %+v", offline, hashes, len(fs), res)
			}
			c.Downloads = nil // the same release from PyPI: its attestation is looked for
			if _, res, _ = v.checkOne(context.Background(), c); res == nil {
				t.Errorf("offline %v: no result for the file on PyPI", offline)
			}
		}
	}
}

// A repository declared by a POM is a source of every dependency (Maven
// searches it before Central): outside Central it is reported unless the
// policy names it as a mirror or as the organisation's registry; plain HTTP
// is reported as critical even for Central.
func TestDeclaredRepositories(t *testing.T) {
	v := &Verifier{Registries: []string{"https://maven.aliyun.com/repository/"}, Internal: "https://nexus.acme.internal/repository/maven-public"}
	repos := []model.Repository{
		{URL: "https://repo.maven.apache.org/maven2/", DeclaredIn: "a:b:1"},
		{URL: "https://repo1.maven.org/maven2", DeclaredIn: "a:b:1"},
		{URL: "https://maven.aliyun.com/repository/public", DeclaredIn: "a:b:1"},
		{URL: "https://nexus.acme.internal/repository/maven-public/", DeclaredIn: "a:b:1"},
		{URL: "http://nexus.acme.internal/repository/maven-public", DeclaredIn: "a:b:1"},
		{URL: "http://repo1.maven.org/maven2", DeclaredIn: "a:parent:2"},
		{URL: "https://jitpack.io", Plugin: true, DeclaredIn: "a:b:1"},
		{URL: "${repo.url}", DeclaredIn: "a:b:1"},
	}
	var got []string
	for _, f := range v.Repositories("pkg:maven/a/b@1", repos) {
		if f.Kind != model.KindIntegrity || f.Component != "pkg:maven/a/b@1" {
			t.Errorf("finding %+v: want an integrity finding of the project", f)
		}
		got = append(got, f.Severity+" "+f.Evidence["url"].(string))
	}
	want := "critical http://nexus.acme.internal/repository/maven-public|critical http://repo1.maven.org/maven2|high https://jitpack.io|high ${repo.url}"
	if strings.Join(got, "|") != want {
		t.Errorf("findings %q, want %q", strings.Join(got, "|"), want)
	}
}

// The pip sources of a requirements file: --index-url replaces PyPI and is
// accepted for PyPI, a policy mirror and the organisation's index;
// --extra-index-url and --find-links add a source next to PyPI and are
// reported unless they are PyPI or a policy mirror, also for the
// organisation's index (dependency confusion); plain HTTP is critical.
func TestPythonPackageSources(t *testing.T) {
	v := &Verifier{Registries: []string{"https://mirrors.example.org/pypi/"}, Internal: "https://pkgs.acme.internal/simple"}
	repos := []model.Repository{
		{URL: "https://pypi.org/simple/", DeclaredIn: "requirements.txt", Kind: "index-url"},
		{URL: "https://mirrors.example.org/pypi/simple", DeclaredIn: "requirements.txt", Kind: "index-url"},
		{URL: "https://pkgs.acme.internal/simple", DeclaredIn: "requirements.txt", Kind: "index-url"},
		{URL: "https://evil.example/simple", DeclaredIn: "requirements.txt", Kind: "index-url"},
		{URL: "http://pypi.org/simple", DeclaredIn: "requirements.txt", Kind: "index-url"},
		{URL: "https://pypi.org/simple", DeclaredIn: "dev.txt", Kind: "extra-index-url"},
		{URL: "https://mirrors.example.org/pypi/simple", DeclaredIn: "dev.txt", Kind: "extra-index-url"},
		{URL: "https://pkgs.acme.internal/simple", DeclaredIn: "dev.txt", Kind: "extra-index-url"},
		{URL: "./wheels", DeclaredIn: "dev.txt", Kind: "find-links"},
		{URL: "https://mirrors.example.org/pypi/x", DeclaredIn: "pyproject.toml", Kind: "explicit"},
		{URL: "https://pkgs.acme.internal/simple", DeclaredIn: "pyproject.toml", Kind: "explicit"},
		{URL: "https://download.pytorch.org/whl/cpu", DeclaredIn: "pyproject.toml", Kind: "explicit"},
		{URL: "https://download.pytorch.org/whl/cpu", DeclaredIn: "pyproject.toml", Kind: "extra-index-url"},
		{URL: "https://evil.example/simple", DeclaredIn: "uv.toml", Kind: "explicit"},
	}
	var got []string
	for _, f := range v.Repositories("pkg:pypi/app@1", repos) {
		if f.ID != "SSCA-REPOSITORY-SOURCE" || f.Kind != model.KindIntegrity || f.Component != "pkg:pypi/app@1" {
			t.Errorf("finding %+v: want an integrity finding of the project", f)
		}
		// the text says what the source does to the packages of PyPI
		does := map[string]string{"index-url": "replaces PyPI with ", "explicit": "takes some packages from "}[strings.TrimPrefix(f.Evidence["option"].(string), "--")]
		if does = cmp.Or(does, "adds the package source "); f.Severity == model.SevCritical {
			does = "names the package source "
		}
		if u := f.Evidence["url"].(string); f.Title == "" || !strings.Contains(f.Detail, does+u) {
			t.Errorf("%s: %q, want %q", f.Title, f.Detail, does+u)
		}
		got = append(got, f.Severity+" "+f.Evidence["option"].(string)+" "+f.Evidence["url"].(string))
	}
	want := "high --index-url https://evil.example/simple|critical --index-url http://pypi.org/simple|high --extra-index-url https://pkgs.acme.internal/simple|high --find-links ./wheels|" +
		"high extra-index-url https://download.pytorch.org/whl/cpu|high explicit https://evil.example/simple"
	if strings.Join(got, "|") != want {
		t.Errorf("findings %q, want %q", strings.Join(got, "|"), want)
	}
}

// A package that the policy requires to have provenance must not be reported
// as unsigned when the data that says whether it has an attestation is
// missing (offline snapshot without it, registry outage): before, axios was
// reported as "no provenance attestation" and the build failed with
// unsigned-artifact although its release is signed. Without metadata the
// attestation endpoint is asked directly: a 404 still means unsigned, any
// other failure leaves the provenance unchecked (incomplete analysis).
func TestRequiredProvenanceWithoutMetadata(t *testing.T) {
	cache := t.TempDir()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sigstore", "trusted_root-2026-11-06.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "sigstore-trusted_root.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/-/npm/v1/attestations/axios@1.0.0":
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			http.NotFound(w, r) // no attestation for any other version
		}
	}))
	defer srv.Close()
	old := npm.Registry
	npm.Registry = srv.URL
	defer func() { npm.Registry = old }()

	sum := sha512.Sum512([]byte("axios"))
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	expect := map[string]string{"axios": "github.com/axios/axios"}
	check := func(offline bool, version string, meta *model.PackageMeta) ([]*model.Finding, *Result) {
		v := &Verifier{Net: netx.New(t.TempDir(), offline), Trust: &Trust{CacheDir: cache, Offline: true},
			Provenance: true, Expect: expect}
		c := model.NewComponent(model.NPM, "", "axios", version)
		c.Integrity, c.Meta = []string{sri}, meta
		fs, r, _ := v.checkOne(context.Background(), c)
		var prov []*model.Finding
		for _, f := range fs {
			if f.Kind == model.KindProvenance {
				prov = append(prov, f)
			}
		}
		return prov, r
	}
	noRegistry := &model.PackageMeta{Unavailable: []string{"npm registry: not in offline snapshot: x"}}

	// offline, registry metadata and attestation missing from the snapshot
	if fs, r := check(true, "1.0.0", noRegistry); len(fs) != 0 || r == nil || !r.Unavailable {
		t.Errorf("offline without metadata: findings %v, result %+v; want unchecked", fs, r)
	}
	// metadata not collected at all, attestation endpoint fails
	if fs, r := check(false, "1.0.0", nil); len(fs) != 0 || r == nil || !r.Unavailable {
		t.Errorf("no metadata, registry error: findings %v, result %+v; want unchecked", fs, r)
	}
	// metadata unavailable, but the registry answers that there is no attestation
	if fs, r := check(false, "1.0.1", noRegistry); len(fs) != 1 || fs[0].Rule != "unsigned-artifact" || r == nil || r.Unavailable {
		t.Errorf("no metadata, attestation 404: findings %v, result %+v; want unsigned-artifact", fs, r)
	}
	// metadata read and without attestation: unsigned, as before
	if fs, r := check(true, "1.0.0", &model.PackageMeta{}); len(fs) != 1 || fs[0].Rule != "unsigned-artifact" || r != nil {
		t.Errorf("metadata without attestation: findings %v, result %+v; want unsigned-artifact", fs, r)
	}
}

// The same for PyPI: when the package index cannot be read, a package with
// required provenance is unchecked, not unsigned.
func TestRequiredPyPIProvenanceIndexUnavailable(t *testing.T) {
	v := &Verifier{Net: netx.New(t.TempDir(), true), Provenance: true, Expect: map[string]string{"demo": "github.com/x/demo"}}
	c := model.NewComponent(model.PyPI, "", "demo", "1.0")
	fs, r, h := v.checkOne(context.Background(), c)
	if len(fs) != 0 || r == nil || !r.Unavailable || h.Status != HashUnavailable {
		t.Errorf("findings %v, result %+v, hash %s; want unchecked provenance", fs, r, h.Status)
	}
	// without a provenance requirement nothing is added
	v.Expect = nil
	if _, r, _ := v.checkOne(context.Background(), c); r != nil {
		t.Errorf("provenance result without requirement: %+v", r)
	}
}

// scan checks npm provenance built on GitLab.com as it checks GitHub: the
// project of the package metadata is the expected signer (a moved project is
// verified without identity), the GitLab-hosted runner is trusted by
// default, and require_provenance compares the GitLab project. The bundle is
// the real SLSA v0.2 statement of libphonenumber-js 1.13.17.
func TestNPMProvenanceGitLab(t *testing.T) {
	cache := t.TempDir()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sigstore", "trusted_root-2026-11-06.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "sigstore-trusted_root.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	bundle, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sigstore", "libphonenumber-js@1.13.17-provenance.sigstore.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/-/npm/v1/attestations/libphonenumber-js@1.13.17" {
			http.Error(w, "unexpected request "+r.URL.Path, http.StatusTeapot)
			return
		}
		w.Write([]byte(`{"attestations":[{"predicateType":"https://slsa.dev/provenance/v0.2","bundle":` + string(bundle) + `}]}`))
	}))
	defer srv.Close()
	old := npm.Registry
	npm.Registry = srv.URL
	defer func() { npm.Registry = old }()

	const sri = "sha512-V92dxRHhYTsHF5B6IjR8rtKW6qL7xKuERPFFqZt7XQl8A+NikbwEzjhxGpM+R6JnWjaL7/wokWSdTG/eyYAscQ=="
	check := func(repo string, expect map[string]string, builders []string) ([]string, *Result) {
		v := &Verifier{Net: netx.New(t.TempDir(), false), Trust: &Trust{CacheDir: cache, Offline: true}, Provenance: true,
			Expect: expect, TrustedBuilders: builders}
		c := model.NewComponent(model.NPM, "", "libphonenumber-js", "1.13.17")
		c.Integrity, c.Meta = []string{sri}, &model.PackageMeta{HasProvenance: true, Repository: repo}
		fs, r, _ := v.checkOne(context.Background(), c)
		var rules []string
		for _, f := range fs {
			if f.Kind == model.KindProvenance {
				rules = append(rules, f.Rule)
			}
		}
		return rules, r
	}
	const project = "gitlab.com/catamphetamine/libphonenumber-js"
	rules, r := check(project, map[string]string{"libphonenumber-js": project}, nil)
	if len(rules) != 0 || r == nil || !r.Verified || r.Issuer != GitLabCom {
		t.Fatalf("GitLab project: rules %v, result %+v; want verified without findings", rules, r)
	}
	if rules, r := check("gitlab.com/catamphetamine/moved", nil, nil); len(rules) != 0 || r == nil || !r.Verified {
		t.Errorf("moved project: rules %v, result %+v; want verified without identity", rules, r)
	}
	if rules, _ := check(project, map[string]string{"libphonenumber-js": "gitlab.com/catamphetamine/other"}, nil); strings.Join(rules, ",") != "unexpected-source" {
		t.Errorf("required from another project: rules %v; want unexpected-source", rules)
	}
	if rules, _ := check(project, nil, []string{"https://builder.example/"}); strings.Join(rules, ",") != "untrusted-builder" {
		t.Errorf("builder list without GitLab: rules %v; want untrusted-builder", rules)
	}
}

// One hash of a lockfile entry that PyPI does not have is reported, because an
// installer would accept that file too. It is no integrity violation: files of
// a release can be deleted later. A file whose name hides its version counts
// as known.
func TestPyPIHashesUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"name": "demo", "files": []map[string]any{
			{"filename": "demo-1.0-py3-none-any.whl", "hashes": map[string]string{"sha256": "aa11"}},
			{"filename": "demo-1.0.tar.gz", "hashes": map[string]string{"sha256": "aa22"}},
			{"filename": "demo_old_name.exe", "hashes": map[string]string{"sha256": "aa33"}}}})
	}))
	defer srv.Close()
	old := pypi.Index
	pypi.Index = srv.URL
	defer func() { pypi.Index = old }()
	v := &Verifier{Net: netx.New(t.TempDir(), false)}
	for in, want := range map[string]string{
		"sha256:aa11 sha256:AA22 sha256:aa33": HashVerified + " ",
		"sha256:bb11 sha256:aa11 sha256:bb22": HashPartly + " signal unknown-hash 2 of 3 hashes, the first is sha256:bb11",
		"sha256:bb11 sha256:bb22":             HashMismatch + " integrity hash-mismatch 2 lockfile hashes, 2 published files",
		"md5:aa11":                            HashNoReference + " ", // PyPI publishes SHA-256 only
		"aa11 sha256:aa11":                    HashVerified + " ",
	} {
		c := model.NewComponent(model.PyPI, "", "demo", "1.0")
		c.Integrity = strings.Fields(in)
		fs, _, h := v.checkOne(context.Background(), c)
		got := h.Status + " "
		for _, f := range fs {
			got += fmt.Sprintf("%s %s %s", f.Kind, f.Rule, f.Detail)
		}
		if got, _, _ = strings.Cut(got, ";"); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// An answer without the list of files is damaged; it does not mean that PyPI has no such version.
func TestPyPIAnswerWithoutFiles(t *testing.T) {
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
	defer srv.Close()
	old := pypi.Index
	pypi.Index = srv.URL
	defer func() { pypi.Index = old }()
	for answer, want := range map[string]string{`{}`: HashUnavailable, `null`: HashUnavailable, `{"name":"demo","files":null}`: HashUnavailable, `{"name":"demo","files":[]}`: HashNoReference} {
		body = answer
		c := model.NewComponent(model.PyPI, "", "demo", "1.0")
		c.Integrity = []string{"sha256:aa22"}
		if _, _, h := (&Verifier{Net: netx.New("", false)}).checkOne(context.Background(), c); h.Status != want {
			t.Errorf("%s: %+v, want %s", answer, h, want)
		}
	}
}

// A release without an attestation has no provenance result, also when a file
// matches a hash of the lockfile.
func TestPyPIReleaseWithoutProvenance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"name":"demo","files":[{"filename":"demo-1.0.tar.gz","hashes":{"sha256":"aa22"},"provenance":""}]}`)
	}))
	defer srv.Close()
	old := pypi.Index
	pypi.Index = srv.URL
	defer func() { pypi.Index = old }()
	for _, hash := range []string{"sha256:aa22", ""} {
		c := model.NewComponent(model.PyPI, "", "demo", "1.0")
		c.Integrity = strings.Fields(hash)
		if fs, r, _ := (&Verifier{Net: netx.New("", false), Provenance: true}).checkOne(context.Background(), c); r != nil || len(fs) != 0 {
			t.Errorf("hash %q: %+v %+v", hash, r, fs)
		}
	}
}
