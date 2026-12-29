package integrity

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/npm"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/pypi"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// Verifier runs the M3 checks for all components.
type Verifier struct {
	Net   *netx.Client
	Trust *Trust
	// Provenance enables Sigstore verification of npm provenance and PyPI
	// PEP 740 attestations (one or two extra requests per component).
	Provenance bool
	// Expect maps package names to the repository that must have signed them
	// (policy "require_provenance"); a package listed here without valid
	// provenance is reported as an unsigned artifact.
	Expect map[string]string
	// Registries are mirrors of the public registries (policy
	// "registries"); Internal is the organisation's own registry.
	Registries []string
	Internal   string
	// IsInternal reports whether the policy names a package as one of the
	// organisation; the public registry does not know these.
	IsInternal func(name string) bool
	// TrustedBuilders are the accepted SLSA builder IDs (policy
	// "trusted_builders"; DefaultTrustedBuilders when empty).
	TrustedBuilders []string
}

// mavenCentral are the addresses of Maven Central (scheme removed).
var mavenCentral = []string{"repo.maven.apache.org/maven2", "repo1.maven.org/maven2"}

// Repositories checks the package repositories that the project files
// declare (T-08, T-12): the Maven repositories of the POMs here, the pip
// sources of requirements files in pythonIndex. Maven searches a repository declared in a POM before
// Maven Central, so a repository outside Central can replace any dependency
// with its own artifact, and Maven has no lockfile hash that would notice.
// Central itself, a mirror named in the policy (registries) and the
// organisation's repository (internal.registry) are accepted over HTTPS;
// plain HTTP is never accepted, because nothing protects the download.
// The findings belong to the project (root).
func (v *Verifier) Repositories(root string, repos []model.Repository) []*model.Finding {
	var out []*model.Finding
	for _, r := range repos {
		if r.Kind != "" {
			if f := v.pythonIndex(root, r); f != nil {
				out = append(out, f)
			}
			continue
		}
		u := strings.TrimSuffix(strings.TrimSpace(r.URL), "/")
		lu := strings.ToLower(u)
		what := "repository"
		if r.Plugin {
			what = "plugin repository"
		}
		ev := map[string]any{"url": r.URL, "declared_in": r.DeclaredIn, "plugin": r.Plugin}
		switch {
		case strings.HasPrefix(lu, "http://"):
			out = append(out, &model.Finding{
				ID: "SSCA-REPOSITORY-SOURCE", Kind: model.KindIntegrity, Rule: "repository-source", Component: root,
				Severity: model.SevCritical, Module: "M3", Evidence: ev,
				Title:  "Maven " + what + " without transport security",
				Detail: fmt.Sprintf("%s declares the %s %s over plain HTTP: anyone on the network path can replace the artifacts downloaded from it (Maven 3.8.1 and later block such repositories)", r.DeclaredIn, what, r.URL),
			})
		case strings.HasPrefix(lu, "https://") && slices.Contains(mavenCentral, strings.TrimPrefix(lu, "https://")):
		case v.acceptedMirror(u):
		default:
			out = append(out, &model.Finding{
				ID: "SSCA-REPOSITORY-SOURCE", Kind: model.KindIntegrity, Rule: "repository-source", Component: root,
				Severity: model.SevHigh, Module: "M3", Evidence: offer(ev, u),
				Title:  "Maven " + what + " outside Maven Central",
				Detail: fmt.Sprintf("%s declares the %s %s; Maven looks up artifacts there before Maven Central, so it can replace any dependency; add the mirror to the policy (registries), name the organisation's repository (internal.registry) or add an exception if this source is intended", r.DeclaredIn, what, r.URL),
			})
		}
	}
	return out
}

var pypiIndexes = []string{"pypi.org/simple", "pypi.python.org/simple"}

// pythonIndex checks a package source that a requirements file names with a
// pip option, or the settings of uv and Poetry. --index-url replaces PyPI:
// accepted for PyPI itself, a mirror named in the policy and the organisation's
// registry. --extra-index-url and --find-links add a source next to PyPI, and
// pip takes the highest version of a name from all of them, so a name published
// on PyPI can replace an internal package (dependency confusion): only PyPI
// itself and a mirror of the policy (registries) are accepted. An explicit
// index serves only the packages assigned to it, so it is accepted like one in a
// lockfile. Plain HTTP is never accepted. ssca resolves the requirements against
// PyPI, so what would be downloaded from such a source is not what was analysed.
func (v *Verifier) pythonIndex(root string, r model.Repository) *model.Finding {
	u := strings.TrimSuffix(strings.TrimSpace(r.URL), "/")
	lu := strings.ToLower(u)
	mirror := false
	for _, b := range v.Registries {
		if b != "" && strings.HasPrefix(lu, "https://") && !strings.Contains(u, model.HiddenUser) && (strings.EqualFold(strings.TrimSuffix(b, "/"), u) || underURL(u+"/", b)) {
			mirror = true
		}
	}
	option := "--" + r.Kind
	if path.Ext(r.DeclaredIn) == ".toml" {
		option = r.Kind
	}
	f := &model.Finding{
		ID: "SSCA-REPOSITORY-SOURCE", Kind: model.KindIntegrity, Rule: "repository-source", Component: root,
		Severity: model.SevHigh, Module: "M3",
		Evidence: map[string]any{"url": r.URL, "declared_in": r.DeclaredIn, "option": option},
	}
	switch {
	case strings.HasPrefix(lu, "https://") && slices.Contains(pypiIndexes, strings.TrimPrefix(lu, "https://")):
		return nil
	case strings.HasPrefix(lu, "http://"):
		f.Severity = model.SevCritical
		f.Title = "Python package source without transport security"
		f.Detail = fmt.Sprintf("%s names the package source %s over plain HTTP (%s): anyone on the network path can replace the packages downloaded from it", r.DeclaredIn, r.URL, option)
	case r.Kind == "index-url" && v.acceptedMirror(u), r.Kind == "explicit" && v.acceptedIndex(u):
		return nil
	case r.Kind == "index-url":
		f.Title, f.Evidence = "Python package index outside PyPI", offer(f.Evidence, u)
		f.Detail = fmt.Sprintf("%s replaces PyPI with %s (%s): every package is downloaded from there, while ssca analysed the packages of PyPI; add the mirror to the policy (registries), name the organisation's index (internal.registry) or add an exception if this source is intended", r.DeclaredIn, r.URL, option)
	case mirror:
		return nil
	case r.Kind == "explicit":
		f.Title, f.Evidence = "Python package index outside PyPI", offer(f.Evidence, u)
		f.Detail = fmt.Sprintf("%s takes some packages from %s (%s), while ssca analysed the packages of PyPI under these names; add the mirror to the policy (registries), name the organisation's index (internal.registry) or add an exception if this source is intended", r.DeclaredIn, r.URL, option)
	default:
		f.Title = "Additional Python package source"
		f.Detail = fmt.Sprintf("%s adds the package source %s (%s): the installer can take a package from it or from PyPI, so a package published under the same name on one of them can replace that of the other (dependency confusion), and packages from this source were not analysed; use one index that proxies PyPI, or add an exception if this source is intended", r.DeclaredIn, r.URL, option)
	}
	return f
}

// pytorch are the servers of the PyTorch project. uv and Poetry projects take
// torch from there by the instructions of PyTorch and uv, because PyPI has only
// some of the builds.
var pytorch = []string{"https://download.pytorch.org/whl/", "https://download-r2.pytorch.org/whl/"}

// acceptedIndex reports whether a Python lockfile may take a package from an
// address: a mirror named in the policy, the organisation's registry or
// PyTorch, over HTTPS.
func (v *Verifier) acceptedIndex(u string) bool {
	return v.acceptedMirror(u) || strings.HasPrefix(u, "https://") && slices.ContainsFunc(pytorch, func(p string) bool { return underURL(u+"/", p) })
}

// pypiSource returns the address outside of PyPI from which a lockfile installs
// a package, and whether it is accepted ("" for a package that PyPI has). Every
// index and every file must come from an accepted address, because the installer
// downloads the recorded files.
func (v *Verifier) pypiSource(c *model.Component) (from string, accepted bool) {
	if !pypi.IsPyPIIndex(c.Resolved) {
		from = c.Resolved
	}
	for _, u := range slices.Concat([]string{from}, c.Sources, c.Downloads) {
		if !pypi.IsPyPIIndex(u) && !v.acceptedIndex(u) {
			return u, false
		}
	}
	return from, true
}

// acceptedMirror reports whether an HTTPS repository is a mirror named in the
// policy or the organisation's registry.
func (v *Verifier) acceptedMirror(u string) bool {
	if !strings.HasPrefix(strings.ToLower(u), "https://") || strings.Contains(u, model.HiddenUser) {
		return false
	}
	for _, b := range append(append([]string{}, v.Registries...), v.Internal) {
		if b != "" && (strings.EqualFold(strings.TrimSuffix(b, "/"), u) || underURL(u+"/", b)) {
			return true
		}
	}
	return false
}

// Outcomes of the lockfile hash check, recorded in Component.HashCheck.
const (
	HashVerified    = "verified"         // every hash shared with the registry matches
	HashPartly      = "partly-verified"  // PyPI: some hashes match a published file, no file has the others (finding)
	HashMismatch    = "mismatch"         // a lockfile hash differs from the registry (finding)
	HashNoLockfile  = "no-lockfile-hash" // the lockfile records no hash, or there is no lockfile
	HashOtherSource = "other-source"     // not downloaded from the public registry or PyPI
	HashNoReference = "no-registry-hash" // the registry publishes no hash of the same algorithm
	HashNotFound    = "not-on-registry"  // the registry does not know this version
	HashUnavailable = "unavailable"      // registry data could not be fetched
)

// Check returns integrity and provenance findings, the provenance results and
// the reasons why registry data for the hash check was unavailable (which
// make the analysis incomplete). It sets Component.HashCheck.
func (v *Verifier) Check(ctx context.Context, comps []*model.Component) ([]*model.Finding, map[string]Result, map[string]string) {
	var mu sync.Mutex
	var out []*model.Finding
	results := map[string]Result{}
	unavailable := map[string]string{}
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, c := range comps {
		wg.Add(1)
		go func(c *model.Component) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			fs, r, h := v.checkOne(ctx, c)
			c.HashCheck = h.Status
			mu.Lock()
			out = append(out, fs...)
			if r != nil {
				results[c.PURL] = *r
			}
			if h.Status == HashUnavailable {
				unavailable[c.PURL] = h.Error
			}
			mu.Unlock()
		}(c)
	}
	wg.Wait()
	return out, results, unavailable
}

// HashResult is the outcome of the lockfile hash check of one component.
type HashResult struct {
	Status string
	Error  string // why registry data was unavailable
}

func (v *Verifier) checkOne(ctx context.Context, c *model.Component) ([]*model.Finding, *Result, HashResult) {
	var out []*model.Finding
	var res *Result
	h := HashResult{Status: HashNoLockfile} // Maven: no lockfile
	switch c.Ecosystem {
	case model.NPM:
		var fs []*model.Finding
		fs, h = v.npmHash(ctx, c)
		out = append(out, fs...)
		switch {
		case !v.Provenance:
		case c.Meta != nil && c.Meta.HasProvenance:
			r := v.npmProvenance(ctx, c)
			res = &r
		case v.expects(c) && !npmMetaRead(c):
			// the policy requires provenance, but the registry metadata that
			// says whether this version has an attestation was not read
			// (missing from the offline snapshot, registry outage, metadata
			// not collected): ask the attestation endpoint directly. A 404
			// means that there is none; any other error leaves the
			// provenance unchecked, which makes the analysis incomplete
			// instead of reporting the package as unsigned.
			r := v.npmProvenance(ctx, c)
			res = &r
		}
	case model.PyPI:
		var fs []*model.Finding
		fs, res, h = v.pypiCheck(ctx, c)
		out = append(out, fs...)
		if len(fs) == 0 && res == nil && h.Status == HashUnavailable && v.Provenance && v.expects(c) {
			// the package index (which lists the attestations) could not be
			// read, so it is unknown whether this release has provenance
			res = &Result{Error: "package index: " + h.Error, Unavailable: true}
		}
	}
	if c.Extraneous {
		// npm ci installs every entry of package-lock.json, also one that no
		// dependency requires: an entry added to the lockfile alone (for
		// example in a pull request) installs and runs a package that the
		// manifests do not mention
		out = append(out, &model.Finding{
			ID: "SSCA-LOCKFILE-EXTRANEOUS", Kind: model.KindIntegrity, Rule: "lockfile-extraneous", Component: c.PURL,
			Severity: model.SevHigh, Module: "M3",
			Title:  "Lockfile installs a package that no dependency requires",
			Detail: fmt.Sprintf("%s has an entry in the lockfile, but neither the project nor any locked package depends on it; npm ci installs it anyway", c.FullName()),
		})
	}
	if c.LockScope != "" {
		// the lockfile hides a package that production code needs from the
		// production view: --omit=dev would not install it, and scanners
		// that trust the flag skip its vulnerabilities
		out = append(out, &model.Finding{
			ID: "SSCA-LOCKFILE-SCOPE", Kind: model.KindIntegrity, Rule: "lockfile-scope", Component: c.PURL,
			Severity: model.SevHigh, Module: "M3",
			Title:  "Lockfile marks a production package as a development dependency",
			Detail: fmt.Sprintf("%s is marked %q in the lockfile, but %s needs it; it is analysed as a %s dependency", c.FullName(), c.LockScope, c.ScopeVia, c.Scope),
		})
	}
	// provenance that could not be checked is not reported as missing: it
	// makes the analysis incomplete (exit code 2), it is not a policy violation
	if exp, ok := v.Expect[c.FullName()]; ok && (res == nil || !res.Unavailable) {
		if res == nil || !res.Verified {
			reason := "no provenance attestation"
			if res != nil && res.Error != "" {
				reason = res.Error
			}
			out = append(out, &model.Finding{
				ID: "SSCA-UNSIGNED", Kind: model.KindProvenance, Rule: "unsigned-artifact", Component: c.PURL,
				Severity: model.SevHigh, Module: "M3",
				Title:  "Artifact without valid signature/provenance from the expected source",
				Detail: fmt.Sprintf("policy requires provenance from %s: %s", exp, reason),
			})
		} else if exp != "" && !FromRepo(*res, exp) {
			out = append(out, &model.Finding{
				ID: "SSCA-PROV-SOURCE", Kind: model.KindProvenance, Rule: "unexpected-source", Component: c.PURL,
				Severity: model.SevHigh, Module: "M3",
				Title:  "Provenance from an unexpected repository",
				Detail: fmt.Sprintf("expected %s, signed by %s", exp, res.SignerSAN),
			})
		}
	}
	if res != nil && res.Verified && !Trusted(*res, v.TrustedBuilders) {
		// a valid signature from the expected repository, but the build ran
		// on a builder that the policy does not trust (e.g. a self-hosted
		// runner, which gives SLSA Build L2 at most)
		out = append(out, &model.Finding{
			ID: "SSCA-PROV-BUILDER", Kind: model.KindProvenance, Rule: "untrusted-builder", Component: c.PURL,
			Severity: model.SevMedium, Module: "M3",
			Title:  "Provenance from a builder that is not trusted",
			Detail: fmt.Sprintf("built by %s (runner %s), which is not a trusted builder", res.BuilderID, orUnknown(res.RunnerEnvironment)),
		})
	}
	if res != nil && res.Error != "" && !res.Unavailable && c.Meta != nil && c.Meta.HasProvenance {
		if res.NotServed {
			out = append(out, &model.Finding{
				ID: "SSCA-PROV-UNAVAILABLE", Kind: model.KindProvenance, Rule: "provenance-unavailable", Component: c.PURL,
				Severity: model.SevMedium, Module: "M3",
				Title:  "Provenance attestation announced but not served by the registry",
				Detail: res.Error,
			})
		} else {
			out = append(out, &model.Finding{
				ID: "SSCA-PROV-INVALID", Kind: model.KindProvenance, Rule: "provenance-invalid", Component: c.PURL,
				Severity: model.SevCritical, Module: "M3",
				Title:  "Provenance attestation does not verify",
				Detail: res.Error,
			})
		}
	}
	return out, res, h
}

// expects reports whether the policy requires provenance for the package
// (require_provenance).
func (v *Verifier) expects(c *model.Component) bool {
	_, ok := v.Expect[c.FullName()]
	return ok
}

// npmMetaRead reports whether the npm registry metadata of the component was
// read, so that Meta.HasProvenance says whether the version has an
// attestation (a version that the registry does not know counts as read).
func npmMetaRead(c *model.Component) bool {
	if c.Meta == nil {
		return false
	}
	for _, u := range c.Meta.Unavailable {
		if strings.HasPrefix(u, "npm registry: ") {
			return false
		}
	}
	return true
}

// fetchFailed classifies a download error. An attestation that the registry
// reports as missing (404) is not served: nothing was verified, a warning when
// the metadata announces it (a required attestation stays unsigned); any other
// error (network, offline snapshot) only means that nothing could be checked
// and makes the analysis incomplete.
func fetchFailed(what string, err error) Result {
	notFound := errors.Is(err, netx.ErrNotFound)
	return Result{Error: what + ": " + err.Error(), Unavailable: !notFound, NotServed: notFound}
}

// notServed is the result for a registry response that is not the announced
// attestation (for example "OK" instead of a JSON document).
func notServed(what, why string) Result {
	return Result{Error: what + ": " + why, NotServed: true}
}

// npmPublic are the hosts that serve the packages of the public npm registry.
var npmPublic = []string{"https://registry.npmjs.org/", "https://registry.yarnpkg.com/"}

// npm download origins of a lockfile entry
const (
	originPublic   = iota // public registry or one of its mirrors
	originInternal        // the organisation's registry (policy internal.registry)
	originForeign         // anything else: another host, git, a local path
)

// npmOrigin classifies the download location recorded in a lockfile. An
// entry without one (pnpm and yarn berry registry packages, older npm
// lockfiles) is installed from the configured registry.
func (v *Verifier) npmOrigin(resolved string) int {
	if resolved == "" {
		return originPublic
	}
	for _, b := range append(append([]string{npm.Registry}, npmPublic...), v.Registries...) {
		if underURL(resolved, b) {
			return originPublic
		}
	}
	if v.Internal != "" && underURL(resolved, v.Internal) {
		return originInternal
	}
	return originForeign
}

// underURL reports whether u lies below base; http and https are treated
// alike, because the lockfile hash protects the download either way.
func underURL(u, base string) bool {
	if strings.Contains(u, model.HiddenUser) {
		return false
	}
	strip := func(s string) string {
		s = strings.ToLower(s)
		for _, p := range []string{"https://", "http://"} {
			if strings.HasPrefix(s, p) {
				return s[len(p):]
			}
		}
		return ""
	}
	if strings.ContainsFunc(u, func(r rune) bool { return r == '\\' || r < ' ' }) {
		return false // some clients read "\" as "/" and leave out a tab
	}
	b, x := strip(base), strip(u)
	if slices.Contains(strings.Split(strings.ReplaceAll(x, "%2e", "."), "/"), "..") {
		return false // https://mirror/npm/../other leaves the folder
	}
	return b != "" && x != "" && strings.HasPrefix(x, strings.TrimSuffix(b, "/")+"/")
}

// npmHash checks where the lockfile downloads a package from and compares
// its integrity values with the registry (T-08, T-11). Every algorithm that
// both sides record is compared: sha512 with dist.integrity and sha1 with
// dist.shasum, so that an old or edited lockfile with only a sha1 value is
// checked as well.
func (v *Verifier) npmHash(ctx context.Context, c *model.Component) ([]*model.Finding, HashResult) {
	copies := slices.SortedFunc(slices.Values(c.Entries()), func(a, b model.Copy) int { return strings.Compare(a.From, b.From) })
	var out []*model.Finding
	for _, e := range copies {
		from, by, foreign := v.npmDownload(c, e)
		if !foreign {
			continue
		}
		f, ok := v.npmForeign(ctx, c, model.Copy{From: from, Integrity: e.Integrity}, by)
		if !ok {
			return []*model.Finding{f}, HashResult{Status: HashOtherSource}
		}
		if len(out) == 0 {
			out = append(out, f)
		}
	}
	// the registry of the organisation has its own file for its own entries only
	copies = slices.DeleteFunc(copies, func(e model.Copy) bool { return v.npmOrigin(e.From) == originInternal })
	if len(copies) == 0 {
		return nil, HashResult{Status: HashOtherSource}
	}
	var integrity []string
	for _, e := range copies {
		integrity = append(integrity, e.Integrity...)
	}
	doc, err := npm.NewRegistry(v.Net).Version(ctx, c.FullName(), c.Version)
	if errors.Is(err, netx.ErrNotFound) {
		version, _, _ := strings.Cut(c.Version, "+")
		out = append(out, v.npmTarball(c, copies, npm.Registry+"/"+c.FullName()+"/-/"+c.Name+"-"+version+".tgz")...)
		return append(out, v.notFound(c, "the npm registry")...), HashResult{Status: HashNotFound}
	}
	if err != nil {
		return out, HashResult{Status: HashUnavailable, Error: err.Error()}
	}
	if doc.Dist.Integrity == "" && doc.Dist.Shasum == "" { // the registry has a hash of every file, so this answer is damaged
		return out, HashResult{Status: HashUnavailable, Error: "the answer of the registry for " + c.FullName() + "@" + c.Version + " has no hash of the package"}
	}
	out = append(out, v.npmTarball(c, copies, doc.Dist.Tarball)...)
	if lock, _ := sriDigests(integrity...); len(lock) == 0 {
		return out, HashResult{Status: HashNoLockfile}
	}
	algs, diff := compareSRI(integrity, doc)
	switch {
	case diff != "":
		return append(out, &model.Finding{
			ID: "SSCA-HASH-MISMATCH", Kind: model.KindIntegrity, Rule: "hash-mismatch", Component: c.PURL,
			Severity: model.SevCritical, Module: "M3",
			Title:  "Lockfile integrity value differs from the registry",
			Detail: diff,
		}), HashResult{Status: HashMismatch}
	case len(algs) == 0:
		return out, HashResult{Status: HashNoReference}
	}
	return out, HashResult{Status: HashVerified}
}

// npmTarball finds an entry whose URL is on the registry but names another
// package or version than tarball; without a lockfile hash npm would install it
// unchecked.
func (v *Verifier) npmTarball(c *model.Component, entries []model.Copy, tarball string) []*model.Finding {
	want := tarballSuffix(c.FullName(), tarball)
	for _, e := range entries {
		if e.From == "" || want == "" || v.npmOrigin(e.From) != originPublic || strings.HasSuffix(urlPath(e.From), want) {
			continue
		}
		return []*model.Finding{{
			ID: "SSCA-LOCKFILE-SOURCE", Kind: model.KindIntegrity, Rule: "lockfile-source", Component: c.PURL,
			Severity: model.SevCritical, Module: "M3",
			Title:  "Lockfile download URL is not the registry tarball of this version",
			Detail: fmt.Sprintf("lockfile %s, registry %s", e.From, tarball),
		}}
	}
	return nil
}

// npmDownload returns an address from which a lockfile entry is downloaded and which is
// neither the registry nor accepted by the policy, and the registry of the settings
// that leads there (by), if it is not the lockfile itself.
func (v *Verifier) npmDownload(c *model.Component, e model.Copy) (from string, by *model.Registry, foreign bool) {
	if v.npmOrigin(e.From) == originForeign {
		return e.From, nil, true
	}
	for _, r := range e.Registries {
		version, _, _ := strings.Cut(c.Version, "+")
		if u := r.URL + "/" + c.FullName() + "/-/" + c.Name + "-" + version + ".tgz"; v.npmOrigin(u) == originForeign {
			return u, &r, true
		}
	}
	return "", nil, false
}

// npmForeign judges a lockfile entry that downloads the package from an address
// that is neither the registry nor accepted by the policy. If the entry itself
// has the SHA-512 value of the registry, an installer accepts only the file that
// the registry has: the address is a mirror (ok) and no violation. by is the
// registry of the settings that npm puts in place of the address in the lockfile.
func (v *Verifier) npmForeign(ctx context.Context, c *model.Component, e model.Copy, by *model.Registry) (f *model.Finding, ok bool) {
	lock, odd := sriDigests(e.Integrity...)
	why, accept, differs := "", npmRegistries(c.FullName(), e.From, hashed(e.Integrity)), false
	from, title := e.From, "Lockfile installs the package from outside the registry"
	if by != nil {
		if accept = nil; !strings.Contains(by.URL, "$") { // a variable is no address
			accept = []string{by.URL}
		}
		from, title = by.URL+" (the registry in "+by.SetIn+")", "The project settings install the package from outside the registry"
	}
	if (npm.IsTarball(e.From) || by != nil) && len(lock["sha512"]) > 0 {
		doc, err := npm.NewRegistry(v.Net).Version(ctx, c.FullName(), c.Version)
		switch {
		case errors.Is(err, netx.ErrNotFound):
			why = ", which does not have this version"
		case err != nil:
			why, accept = fmt.Sprintf(" (its hash could not be compared with the registry: %v)", err), nil
		default:
			algs, diff := compareSRI(e.Integrity, doc)
			if diff == "" && !odd && slices.Contains(algs, "sha512") {
				f = mirror(c, from, accept, "the npm registry")
				if by != nil {
					f.Title = "The project settings download the package from a mirror; the hash is the one of the registry"
					f.Evidence = setIn(f.Evidence, by)
				}
				return f, true
			}
			why, accept, differs = ", and its hash is not the one of the registry", nil, true
		}
	}
	ev := setIn(source(e.From, accept), by)
	if differs {
		ev["hash_differs"] = true
	}
	return &model.Finding{
		ID: "SSCA-LOCKFILE-SOURCE", Kind: model.KindIntegrity, Rule: "lockfile-source", Component: c.PURL,
		Severity: model.SevHigh, Module: "M3", Evidence: ev,
		Title:  title,
		Detail: fmt.Sprintf("%s is downloaded from %s, not from the npm registry%s; add the mirror to the policy (registries) or an exception if this source is intended", c.FullName(), from, why),
	}, false
}

// setIn adds the settings file that names the source, nil for the lockfile.
func setIn(ev map[string]any, by *model.Registry) map[string]any {
	if by != nil {
		ev["url"], ev["declared_in"] = by.URL, by.SetIn
	}
	return ev
}

// isWeb reports whether the address is a web address, not a folder or git.
func isWeb(u string) bool {
	u = strings.ToLower(u)
	return strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")
}

// source is the evidence of a finding about an address outside the registry.
func source(from string, accept []string) map[string]any {
	return offer(map[string]any{"url": from}, accept...)
}

// offer adds the lines for "registries" of the policy that accept the source.
func offer(ev map[string]any, accept ...string) map[string]any {
	https := func(u string) bool {
		return strings.HasPrefix(strings.ToLower(u), "https://") && !strings.Contains(u, model.HiddenUser)
	}
	if len(accept) > 0 && !slices.ContainsFunc(accept, func(u string) bool { return !https(u) }) {
		ev["registries"] = accept
	}
	return ev
}

// hashed reports whether an installer can compare a file with the values: only
// complete SHA-512 values, and no other text.
func hashed(integrity []string) bool {
	digests, odd := sriDigests(integrity...)
	for _, f := range strings.Fields(strings.Join(integrity, " ")) {
		if text, ok := strings.CutPrefix(f, "sha512-"); ok {
			b, err := base64.StdEncoding.DecodeString(text)
			odd = odd || err != nil || len(b) != sha512.Size
		}
	}
	return !odd && len(digests["sha512"]) > 0
}

// npmRegistries returns the registry of a download address: what is before the name
// of the package. For an address without the name it is the folder of the file. A
// whole server is offered only if the lockfile has a hash (hashed), and the printed
// line says what it means.
func npmRegistries(name, from string, hashed bool) []string {
	u, err := url.Parse(from)
	if err != nil || !npm.IsTarball(from) || u.RawQuery != "" || u.Fragment != "" {
		return nil
	}
	p, server := u.EscapedPath(), u.Scheme+"://"+u.Host
	i := strings.LastIndex(p, "/"+name+"/-/")
	if i < 0 {
		i = strings.LastIndex(p, "/"+name+"/")
	} else if i == 0 && hashed {
		return []string{server}
	}
	if i > 0 {
		return []string{server + p[:i]}
	}
	if dir := path.Dir(p); dir != "/" {
		return []string{server + dir}
	}
	return nil
}

// pypiRegistries returns the index and the folders that have its files, nil if one
// of them is a whole server.
func pypiRegistries(c *model.Component, from string) []string {
	var out []string
	if !slices.Contains(c.Downloads, from) {
		out = append(out, strings.TrimSuffix(from, "/"))
	}
	folders := map[string][]string{} // server -> the common folder of its files
	for _, file := range c.Downloads {
		u, err := url.Parse(file)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil
		}
		dir := strings.Split(strings.Trim(path.Dir(u.EscapedPath()), "/"), "/")
		if old, ok := folders[u.Host]; ok {
			n := 0
			for n < min(len(old), len(dir)) && old[n] == dir[n] {
				n++
			}
			dir = dir[:n]
		}
		folders[u.Host] = dir
	}
	for _, host := range slices.Sorted(maps.Keys(folders)) {
		dir := strings.Join(folders[host], "/")
		if dir == "" {
			return nil
		}
		out = append(out, "https://"+host+"/"+dir)
	}
	return out
}

// mirror names a package that comes from another address with the hash of the
// registry. It is no violation: only the file of the registry can be installed.
func mirror(c *model.Component, from string, accept []string, registry string) *model.Finding {
	return &model.Finding{
		ID: "SSCA-LOCKFILE-MIRROR", Kind: model.KindSignal, Rule: "lockfile-mirror", Component: c.PURL,
		Severity: model.SevMedium, Module: "M3", Evidence: source(from, accept),
		Title: "Lockfile downloads the package from a mirror; the hash is the one of the registry",
		Detail: fmt.Sprintf("%s is downloaded from %s, and an installer accepts only the file that %s has; name the mirror in the policy (registries) if it is intended",
			c.FullName(), from, registry),
	}
}

// notFound names a package version that the public registry does not have: a
// release that was withdrawn, or a package of the organisation that the policy
// does not name.
func (v *Verifier) notFound(c *model.Component, registry string) []*model.Finding {
	if v.IsInternal != nil && v.IsInternal(c.FullName()) {
		return nil
	}
	return []*model.Finding{{
		ID: "SSCA-VERSION-NOT-FOUND", Kind: model.KindSignal, Rule: "version-not-found", Component: c.PURL,
		Severity: model.SevMedium, Module: "M3",
		Title:  "Version is not on the public registry",
		Detail: fmt.Sprintf("%s does not have %s %s: the release was withdrawn, or it is a package of your organisation; name such packages in the policy (internal)", registry, c.FullName(), c.Version),
	}}
}

// compareSRI compares the integrity values of the lockfile with those of the
// registry. It returns the algorithms that both sides record and, if a value
// differs, the first difference. npm accepts a file that matches any value of
// the strongest algorithm, so every value must be the one of the registry.
func compareSRI(integrity []string, doc *npm.VersionDoc) (algs []string, diff string) {
	lock, _ := sriDigests(integrity...)
	reg, _ := sriDigests(doc.Dist.Integrity)
	if b, err := hex.DecodeString(doc.Dist.Shasum); err == nil && len(b) == sha1.Size {
		reg["sha1"] = [][]byte{b}
	}
	for _, alg := range []string{"sha512", "sha384", "sha256", "sha1"} {
		if len(lock[alg]) == 0 || len(reg[alg]) == 0 {
			continue
		}
		algs = append(algs, alg)
		for _, l := range lock[alg] {
			if !slices.ContainsFunc(reg[alg], func(r []byte) bool { return bytes.Equal(l, r) }) {
				return algs, fmt.Sprintf("%s: lockfile %s, registry %s", alg, short(sriText(l)), short(sriText(reg[alg][0])))
			}
		}
	}
	return algs, ""
}

// sriDigests decodes Subresource Integrity values ("sha512-<base64>", several
// separated by spaces) into digests by algorithm. A value that is not valid
// base64 is kept as text, so that it is still compared (and differs from any
// real digest) instead of counting as no hash. Installers ignore a value that
// they do not understand, such as "SHA512-..."; odd reports that there is one.
func sriDigests(vals ...string) (digests map[string][][]byte, odd bool) {
	digests = map[string][][]byte{}
	for _, v := range vals {
		for _, f := range strings.Fields(v) {
			alg, b64, _ := strings.Cut(f, "-")
			if b64 == "" || !slices.Contains([]string{"sha512", "sha384", "sha256", "sha1"}, alg) {
				odd = true
				continue
			}
			b, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				b = []byte("text:" + b64)
			}
			digests[alg] = append(digests[alg], b)
		}
		odd = odd || strings.ContainsFunc(v, func(r rune) bool { return r != ' ' && (r < '!' || r > '~') })
	}
	return digests, odd
}

// sriText prints a digest of sriDigests as it appears in the lockfile.
func sriText(b []byte) string {
	if t, ok := strings.CutPrefix(string(b), "text:"); ok {
		return t
	}
	return base64.StdEncoding.EncodeToString(b)
}

// tarballSuffix returns "/<name>/-/<file>.tgz" of a registry tarball URL;
// mirrors keep this part of the path.
func tarballSuffix(name, tarball string) string {
	p := urlPath(tarball)
	if p == "" || !strings.Contains(p, "/-/") {
		return ""
	}
	return "/" + name + "/-/" + path.Base(p)
}

// urlPath returns the unescaped path of a URL ("" if it cannot be parsed).
func urlPath(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return u.Path
}

func short(s string) string {
	if len(s) > 24 {
		return s[:24] + "…"
	}
	return s
}

func (v *Verifier) npmProvenance(ctx context.Context, c *model.Component) Result {
	tr, err := v.Trust.Root()
	if err != nil {
		return Result{Error: "trusted root: " + err.Error(), Unavailable: true}
	}
	raw, err := npm.NewRegistry(v.Net).Attestations(ctx, c.FullName(), c.Version)
	if err != nil {
		return fetchFailed("attestations", err)
	}
	var doc struct {
		Attestations []struct {
			PredicateType string          `json:"predicateType"`
			Bundle        json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return notServed("attestations", "the registry response is not an attestation document ("+err.Error()+")")
	}
	digest, alg := sriDigest(c)
	if digest == nil {
		return Result{Error: "no sha512 integrity value to bind the provenance to"}
	}
	// the repository of the package metadata is the expected signer: a
	// GitHub repository or a GitLab.com project
	var id *Identity
	if c.Meta != nil && (strings.HasPrefix(c.Meta.Repository, "github.com/") || strings.HasPrefix(c.Meta.Repository, "gitlab.com/")) {
		x := RepoIdentity(c.Meta.Repository)
		id = &x
	}
	for _, a := range doc.Attestations {
		if !strings.HasPrefix(a.PredicateType, "https://slsa.dev/provenance/") {
			continue
		}
		r := VerifyBundle(tr, a.Bundle, alg, digest, nil, id)
		if !r.Verified && id != nil && strings.Contains(r.Error, "certificate") {
			// repository renamed or moved: verify without identity and report
			if r2 := VerifyBundle(tr, a.Bundle, alg, digest, nil, nil); r2.Verified {
				r2.Error = ""
				r2.Verified = true
				return r2
			}
		}
		return r
	}
	return notServed("attestations", "no SLSA provenance attestation in the registry response")
}

func sriDigest(c *model.Component) ([]byte, string) {
	for _, s := range c.Integrity {
		for _, f := range strings.Fields(s) { // an SRI value may list several hashes
			if v, ok := strings.CutPrefix(f, "sha512-"); ok {
				if b, err := base64.StdEncoding.DecodeString(v); err == nil {
					return b, "sha512"
				}
			}
		}
	}
	if c.Meta != nil && strings.HasPrefix(c.Meta.RegistryIntegrity, "sha512-") {
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(c.Meta.RegistryIntegrity, "sha512-"))
		if err == nil {
			return b, "sha512"
		}
	}
	return nil, ""
}

// pypiCheck compares lockfile hashes with the hashes published by PyPI and
// verifies PEP 740 attestations for the matching file.
func (v *Verifier) pypiCheck(ctx context.Context, c *model.Component) ([]*model.Finding, *Result, HashResult) {
	from, accepted := v.pypiSource(c)
	if vals, _ := sha256Values(c.Integrity); !pypi.IsPyPIIndex(c.Resolved) {
		switch {
		case accepted: // recorded as a graph note
			return nil, nil, HashResult{Status: HashOtherSource}
		case len(vals) == 0: // nothing to compare with PyPI
			return v.pypiForeign(c, from, nil, nil)
		}
	}
	cl := &pypi.Client{Net: v.Net}
	sp, err := cl.Simple(ctx, c.Name)
	var out []*model.Finding
	switch {
	case !accepted && isWeb(from) && err == nil && allPublished(c, sp): // only files of PyPI can be installed
		out = append(out, mirror(c, from, pypiRegistries(c, from), "PyPI"))
	case !accepted:
		return v.pypiForeign(c, from, sp, err)
	case errors.Is(err, netx.ErrNotFound):
		return v.notFound(c, "PyPI"), nil, HashResult{Status: HashNotFound}
	case err != nil:
		return nil, nil, HashResult{Status: HashUnavailable, Error: err.Error()}
	}
	found, h, file := pypiHashes(c, sp)
	if h.Status == HashNoReference && !hasFile(c, sp) {
		found = v.notFound(c, "PyPI")
	}
	out = append(out, found...)
	if !v.Provenance {
		return out, nil, h
	}
	if file == nil {
		file = attestedFile(c, sp)
	}
	if file == nil || file.Provenance == nil || *file.Provenance == "" {
		return out, nil, h
	}
	r := v.pep740(ctx, *file)
	return out, &r, h
}

// pypiForeign is the result for a package that the lockfile installs from an
// address that is not accepted. The attestations of PyPI say nothing about it.
func (v *Verifier) pypiForeign(c *model.Component, from string, sp *pypi.SimpleProject, err error) ([]*model.Finding, *Result, HashResult) {
	why, ev := "", source(from, pypiRegistries(c, from))
	switch {
	case err != nil && !errors.Is(err, netx.ErrNotFound):
		why, ev = " (its hashes could not be compared with PyPI)", source(from, nil)
	case sp != nil && len(c.Integrity) > 0 && hasFile(c, sp) && !allPublished(c, sp):
		// other files of a version that PyPI has too: nothing to accept without a look
		why, ev = ", and not all of its hashes are the ones of PyPI", source(from, nil)
		ev["hash_differs"] = true
	}
	out := []*model.Finding{{
		ID: "SSCA-LOCKFILE-SOURCE", Kind: model.KindIntegrity, Rule: "lockfile-source", Component: c.PURL,
		Severity: model.SevHigh, Module: "M3", Evidence: ev,
		Title:  "Lockfile installs the package from outside PyPI",
		Detail: fmt.Sprintf("%s is downloaded from %s, not from PyPI%s; add the index to the policy (registries) or an exception if this source is intended", c.FullName(), from, why),
	}}
	switch {
	case !pypi.IsPyPIIndex(c.Resolved):
		return out, nil, HashResult{Status: HashOtherSource}
	case errors.Is(err, netx.ErrNotFound):
		return out, nil, HashResult{Status: HashNotFound}
	case err != nil:
		return out, nil, HashResult{Status: HashUnavailable, Error: err.Error()}
	}
	found, h, _ := pypiHashes(c, sp)
	return append(out, found...), nil, h
}

// sha256Values are the SHA-256 values of a lockfile entry; other is true if it
// has a value of another kind, which PyPI does not publish.
func sha256Values(integrity []string) (vals []string, other bool) {
	for _, lh := range integrity {
		if alg, val, ok := strings.Cut(lh, ":"); ok && alg == "sha256" {
			vals = append(vals, strings.ToLower(val))
		} else {
			other = true
		}
	}
	return vals, other
}

// allPublished reports whether every hash of every lockfile entry is the one of
// a file that PyPI lists for this version.
func allPublished(c *model.Component, sp *pypi.SimpleProject) bool {
	unknown := func(val string) bool {
		return !slices.ContainsFunc(sp.Files, func(f pypi.SimpleFile) bool {
			return strings.EqualFold(f.Hashes["sha256"], val) && pypi.VersionFromFilename(sp.Name, f.Filename) == c.Version
		})
	}
	return !slices.ContainsFunc(c.Entries(), func(e model.Copy) bool {
		vals, other := sha256Values(e.Integrity)
		return other || len(vals) == 0 || slices.ContainsFunc(vals, unknown)
	})
}

// hasFile reports whether PyPI lists a file of this version, or one with a hash
// of the lockfile entry: some old file names do not say which version they
// belong to.
func hasFile(c *model.Component, sp *pypi.SimpleProject) bool {
	vals, _ := sha256Values(c.Integrity)
	return slices.ContainsFunc(sp.Files, func(f pypi.SimpleFile) bool {
		return pypi.VersionFromFilename(sp.Name, f.Filename) == c.Version || slices.Contains(vals, strings.ToLower(f.Hashes["sha256"]))
	})
}

// pypiHashes compares the hashes of the lockfile with those of the files that
// PyPI lists, and returns the file that a hash names, a wheel if there is one.
func pypiHashes(c *model.Component, sp *pypi.SimpleProject) ([]*model.Finding, HashResult, *pypi.SimpleFile) {
	published := map[string]pypi.SimpleFile{}
	known := map[string]bool{} // files of any version: some old file names do not say which
	for _, f := range sp.Files {
		known[strings.ToLower(f.Hashes["sha256"])] = true
		if pypi.VersionFromFilename(sp.Name, f.Filename) == c.Version {
			published[strings.ToLower(f.Hashes["sha256"])] = f
		}
	}
	var match *pypi.SimpleFile
	var unknown []string
	checked := false
	for _, lh := range c.Integrity {
		alg, val, ok := strings.Cut(lh, ":")
		if !ok || alg != "sha256" {
			continue // PyPI publishes sha256 only
		}
		checked = true
		if f, ok := published[strings.ToLower(val)]; ok {
			if match == nil || strings.HasSuffix(f.Filename, ".whl") {
				match = &f
			}
		} else if !known[strings.ToLower(val)] {
			unknown = append(unknown, val)
		}
	}
	switch {
	case len(c.Integrity) == 0:
		return nil, HashResult{Status: HashNoLockfile}, nil
	case !checked || len(published) == 0: // no file of this version on PyPI
		return nil, HashResult{Status: HashNoReference}, nil
	case match == nil:
		return []*model.Finding{{
			ID: "SSCA-HASH-MISMATCH", Kind: model.KindIntegrity, Rule: "hash-mismatch", Component: c.PURL,
			Severity: model.SevCritical, Module: "M3",
			Title:  "No lockfile hash matches a file published on PyPI",
			Detail: fmt.Sprintf("%d lockfile hashes, %d published files", len(c.Integrity), len(published)),
		}}, HashResult{Status: HashMismatch}, nil
	case len(unknown) > 0:
		// Installers accept a file with any of the hashes, so one added hash
		// would let in a file that PyPI does not have. It is no violation:
		// maintainers delete broken files of a release (matplotlib 3.9.1),
		// and the lockfiles keep their hashes.
		return []*model.Finding{{
			ID: "SSCA-HASH-UNKNOWN", Kind: model.KindSignal, Rule: "unknown-hash", Component: c.PURL,
			Severity: model.SevMedium, Module: "M3",
			Title: "Lockfile has hashes of files that PyPI does not list",
			Detail: fmt.Sprintf("%d of %d hashes, the first is sha256:%s; the files were deleted from PyPI after the lockfile was written, or the hashes were added to it",
				len(unknown), len(c.Integrity), unknown[0]),
		}}, HashResult{Status: HashPartly}, match
	}
	return nil, HashResult{Status: HashVerified}, match
}

// attestedFile returns a file of the version with provenance, a wheel if there
// is one: the first in the order of the index, so that every run checks the
// same file.
func attestedFile(c *model.Component, sp *pypi.SimpleProject) *pypi.SimpleFile {
	var match *pypi.SimpleFile
	for _, f := range sp.Files {
		if pypi.VersionFromFilename(sp.Name, f.Filename) != c.Version || f.Provenance == nil {
			continue
		}
		if match == nil || strings.HasSuffix(f.Filename, ".whl") && !strings.HasSuffix(match.Filename, ".whl") {
			match = &f
		}
	}
	return match
}

// pep740 converts a PEP 740 provenance object into Sigstore bundles and
// verifies them against the file digest and the trusted publisher identity.
func (v *Verifier) pep740(ctx context.Context, f pypi.SimpleFile) Result {
	tr, err := v.Trust.Root()
	if err != nil {
		return Result{Error: "trusted root: " + err.Error(), Unavailable: true}
	}
	raw, err := v.Net.Get(ctx, *f.Provenance, "application/vnd.pypi.integrity.v1+json")
	if err != nil {
		return fetchFailed("provenance", err)
	}
	var prov struct {
		Bundles []struct {
			Publisher struct {
				Kind       string `json:"kind"`
				Repository string `json:"repository"`
				Workflow   string `json:"workflow"`
			} `json:"publisher"`
			Attestations []struct {
				Material struct {
					Certificate string            `json:"certificate"`
					Entries     []json.RawMessage `json:"transparency_entries"`
				} `json:"verification_material"`
				Envelope struct {
					Statement string `json:"statement"`
					Signature string `json:"signature"`
				} `json:"envelope"`
			} `json:"attestations"`
		} `json:"attestation_bundles"`
	}
	if err := json.Unmarshal(raw, &prov); err != nil {
		return notServed("provenance", "the index response is not a provenance object ("+err.Error()+")")
	}
	digest, err := hex.DecodeString(f.Hashes["sha256"])
	if err != nil {
		return Result{Error: "file digest: " + err.Error()}
	}
	for _, b := range prov.Bundles {
		// the trusted publisher of PyPI names the repository: GitHub
		// (owner/name) or GitLab.com (group/project)
		var id *Identity
		repo := ""
		switch {
		case b.Publisher.Repository == "":
		case b.Publisher.Kind == "GitHub":
			repo = "github.com/" + b.Publisher.Repository
		case b.Publisher.Kind == "GitLab":
			repo = "gitlab.com/" + b.Publisher.Repository
		}
		if repo != "" {
			x := RepoIdentity(repo)
			id = &x
		}
		for _, a := range b.Attestations {
			bundleJSON, _ := json.Marshal(map[string]any{
				"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
				"verificationMaterial": map[string]any{
					"certificate": map[string]any{"rawBytes": a.Material.Certificate},
					"tlogEntries": a.Material.Entries,
				},
				"dsseEnvelope": map[string]any{
					"payload":     a.Envelope.Statement,
					"payloadType": "application/vnd.in-toto+json",
					"signatures":  []map[string]string{{"sig": a.Envelope.Signature}},
				},
			})
			r := VerifyBundle(tr, bundleJSON, "sha256", digest, nil, id)
			if r.Verified && r.SourceRepo == "" && repo != "" {
				r.SourceRepo = "https://" + repo
			}
			return r
		}
	}
	return notServed("provenance", "no attestation in the provenance object")
}

func orUnknown(s string) string {
	if s == "" {
		return "not stated"
	}
	return s
}
