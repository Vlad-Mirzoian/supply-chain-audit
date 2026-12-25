// verify-artifact: verification of a file against a Sigstore bundle (M3).

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/integrity"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// artifactCheck is what verify-artifact has to check.
type artifactCheck struct {
	g        *global
	path     string // of the artifact
	bundle   string
	repo     string // expected repository, "" for any
	digest   []byte // SHA-512 to verify instead of the file
	builders []string
	asJSON   bool
}

// cmdVerifyArtifact verifies a build artifact against its Sigstore bundle and
// the expected signer identity; a missing bundle is an unsigned artifact.
func cmdVerifyArtifact(args []string) int {
	fset := flag.NewFlagSet("verify-artifact", flag.ContinueOnError)
	a := artifactCheck{g: addNet(fset)}
	fset.StringVar(&a.bundle, "bundle", "", "Sigstore bundle (default: <artifact>.sigstore.json)")
	fset.StringVar(&a.repo, "repo", "", "expected repository of the signing CI job: GitHub owner/name or gitlab.com/group/project")
	digest := fset.String("sha512", "", "verify against this hex SHA-512 digest instead of the file")
	fset.BoolVar(&a.asJSON, "json", false, "print the verification result as JSON")
	builders := fset.String("builder", "", "comma-separated trusted SLSA builder IDs (a trailing / makes a prefix); default: GitHub-hosted and GitLab.com runners")
	if code, ok := parseArgs(fset, args); !ok {
		return code
	}
	if fset.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: ssca verify-artifact [--bundle B] [--repo REPO] [--builder IDS] [--sha512 HEX] [--json] ARTIFACT")
		return exitUsage
	}
	a.path = fset.Arg(0)
	// "a, b" lists two builders: spaces around the commas are not part of an ID
	for _, b := range strings.Split(*builders, ",") {
		if b = strings.TrimSpace(b); b != "" {
			a.builders = append(a.builders, b)
		}
	}
	if !a.checkFlags(*digest) {
		return exitUsage
	}
	return a.run()
}

// checkFlags checks the repository and the artifact or its digest; ok=false
// means that an error was printed.
func (a *artifactCheck) checkFlags(digest string) (ok bool) {
	// --repo is a GitHub repository (owner/name, github.com/owner/name or its
	// URL, as the output prints it) or a GitLab.com project (gitlab.com/group/
	// project, also in subgroups, or its URL); anything else could never match
	if a.repo != "" {
		if !integrity.SigningRepo(a.repo) {
			fmt.Fprintf(os.Stderr, "error: --repo %q is not a GitHub repository (owner/name) or a GitLab.com project (gitlab.com/group/project)\n", a.repo)
			return false
		}
		a.repo = strings.TrimPrefix(integrity.NormalizeRepo(a.repo), "github.com/")
	}
	if digest != "" {
		d, err := hex.DecodeString(digest)
		if err != nil || len(d) != 64 {
			fmt.Fprintf(os.Stderr, "error: --sha512 %q is not a hex SHA-512 digest (128 hex digits)\n", digest)
			return false
		}
		a.digest = d
	} else if st, err := os.Stat(a.path); err != nil || st.IsDir() {
		fmt.Fprintf(os.Stderr, "error: artifact %s is not a readable file\n", a.path)
		return false
	}
	if a.bundle == "" {
		a.bundle = a.path + ".sigstore.json"
	}
	return true
}

func (a *artifactCheck) run() int {
	raw, err := os.ReadFile(a.bundle)
	if err != nil {
		a.unsigned(err)
		return exitViolation
	}
	if !rootSelfCheck(a.g) {
		return exitSelfCheck
	}
	trust := &integrity.Trust{CacheDir: a.g.cacheDir, Offline: a.g.offline}
	tr, err := trust.Root()
	if err != nil {
		if a.asJSON {
			printJSON(integrity.Result{Error: "trusted root: " + err.Error(), Unavailable: true})
		} else {
			fmt.Println("INCOMPLETE signature not checked:", a.path)
			fmt.Printf("  %-12s %v\n", "trusted root", err)
		}
		return exitIncomplete
	}
	var id *integrity.Identity
	if a.repo != "" {
		x := integrity.RepoIdentity(a.repo)
		id = &x
	}
	var body []byte
	if a.digest == nil {
		if body, err = os.ReadFile(a.path); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitUsage
		}
	}
	verifyWith := func(id *integrity.Identity) integrity.Result {
		if a.digest != nil {
			return integrity.VerifyBundle(tr, raw, "sha512", a.digest, nil, id)
		}
		return integrity.VerifyBundle(tr, raw, "", nil, body, id)
	}
	res := verifyWith(id)
	res.TrustedRootCopy = trust.SavedCopy(time.Now())
	if res.Verified && !integrity.Trusted(res, a.builders) {
		// a valid signature, but the build ran on a builder that is not
		// trusted: the release gate does not accept it
		res.Verified = false
		res.Error = "untrusted builder: " + res.BuilderID
	}
	if a.asJSON {
		printJSON(res)
	} else {
		// when the signer identity is rejected, the signature is verified
		// once more without it to name the identity that did sign
		var actual integrity.Result
		if !res.Verified && id != nil {
			actual = verifyWith(nil)
		}
		printVerify(os.Stdout, a.path, a.repo, res, actual)
	}
	if !res.Verified {
		return exitViolation
	}
	return exitOK
}

// unsigned reports an artifact whose bundle cannot be read.
func (a *artifactCheck) unsigned(err error) {
	if a.asJSON {
		printJSON(integrity.Result{Error: "unsigned artifact: no Sigstore bundle: " + err.Error()})
		return
	}
	fmt.Printf("FAIL unsigned artifact: %s has no Sigstore bundle\n", a.path)
	if errors.Is(err, fs.ErrNotExist) {
		fmt.Printf("  bundle       %s not found (--bundle gives another path)\n", a.bundle)
	} else {
		fmt.Printf("  bundle       %v\n", err)
	}
}

// rootSelfCheck checks the saved trusted root of a sealed data snapshot
// before an offline run relies on it, as scan does: a damaged seal manifest
// or a changed copy is a self-check failure (exit code 4). Online runs
// obtain the trusted root through TUF and ignore the seal.
func rootSelfCheck(g *global) bool {
	if !g.offline {
		return true
	}
	sl, err := netx.LoadSeal(g.cacheDir)
	if err == nil && sl != nil {
		for _, f := range integrity.RootCopyFiles {
			if err = sl.CheckFile(g.cacheDir, f); err != nil {
				break
			}
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: self-check failed:", err)
		return false
	}
	return true
}

func printJSON(v any) {
	out, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(out))
}

// printVerify is the text form of the result: the decision first, then the
// identity and provenance of a verified artifact or the reason of a failure.
// actual is the result without the identity check (only after a failure).
func printVerify(w io.Writer, art, repo string, res, actual integrity.Result) {
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "  %-12s %s\n", k, v)
		}
	}
	rootRow := func() {
		if res.TrustedRootCopy != nil {
			row("trusted root", res.TrustedRootCopy.String())
		}
	}
	if res.Verified {
		fmt.Fprintln(w, "OK artifact verified:", art)
		rootRow()
		row("signer", res.SignerSAN)
		row("issuer", res.Issuer)
		row("repository", res.SourceRepo)
		row("builder", res.BuilderID)
		row("build type", res.BuildType)
		row("provenance", res.PredicateType)
		if res.LogIndex > 0 {
			row("rekor", fmt.Sprintf("log index %d", res.LogIndex))
		}
		if repo == "" {
			row("note", "the signer was not checked; --repo owner/name (or gitlab.com/group/project) requires a CI job of that repository")
		}
		return
	}
	fmt.Fprintln(w, "FAIL artifact signature or provenance does not verify:", art)
	rootRow()
	switch {
	case strings.HasPrefix(res.Error, "untrusted builder: "):
		row("reason", "built by a builder that is not trusted (--builder)")
		row("builder", strings.TrimPrefix(res.Error, "untrusted builder: "))
		row("signer", res.SignerSAN)
	case actual.Verified:
		row("reason", "signed by another identity than expected")
		if strings.HasPrefix(repo, "gitlab.com/") {
			row("expected", "a pipeline of "+repo)
		} else {
			row("expected", "a workflow of github.com/"+repo)
		}
		row("signer", actual.SignerSAN)
	case strings.Contains(res.Error, "digests do not match"):
		row("reason", "the file is not the one that was signed (its digest differs)")
		row("error", res.Error)
	case strings.HasPrefix(res.Error, "bundle: "):
		row("reason", "the bundle is not a valid Sigstore bundle")
		row("error", res.Error)
	default:
		row("error", res.Error)
	}
}
