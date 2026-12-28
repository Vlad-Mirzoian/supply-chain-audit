package npm

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// gitHosts are the servers whose addresses npm and yarn read as a git
// repository, also https://github.com/user/project.tgz.
var gitHosts = []string{"github.com", "gist.github.com", "gitlab.com", "bitbucket.org", "bitbucket.com", "git.sr.ht"}

var (
	plainHost = regexp.MustCompile(`^[a-z0-9.-]+$`)
	gitSuffix = regexp.MustCompile(`(?i)\.git(#|$)`)
)

// IsTarball reports whether npm, yarn and pnpm download the address as one file
// and compare it with the hash of the lockfile. They do not do that for a git
// repository, so its hash in the lockfile proves nothing. An address that
// clients can read in different ways is not accepted.
func IsTarball(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" && p.Scheme != "http" || p.User != nil || gitSuffix.MatchString(u) || strings.Contains(u, `\`) {
		return false
	}
	host := strings.ToLower(p.Hostname())
	if !plainHost.MatchString(host) || slices.Contains(gitHosts, strings.TrimPrefix(strings.TrimSuffix(host, "."), "www.")) {
		return false
	}
	return strings.HasSuffix(p.Path, ".tgz") || strings.HasSuffix(p.Path, ".tar.gz")
}
