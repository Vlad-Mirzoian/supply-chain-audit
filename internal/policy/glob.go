package policy

import (
	"errors"
	"path"
	"strings"
)

// checkGlob validates a pattern of coverage_ignore.
func checkGlob(g string) error {
	if strings.Trim(g, "/") == "" {
		return errors.New("empty pattern")
	}
	if strings.HasPrefix(g, "/") || strings.Contains("/"+g+"/", "/../") || strings.Contains(g, "\\") {
		return errors.New("not a path from the project directory, written with /")
	}
	_, err := path.Match(g, "")
	return err
}

// Ignored returns the pattern of coverage_ignore that covers a file, or "". A
// pattern covers a file when it matches the path of the file or of a folder
// above it, so "examples", "examples/" and "examples/**" are the same.
func (p *Policy) Ignored(file string) string {
	segs := strings.Split(file, "/")
	for _, g := range p.CoverageIgnore {
		pat := strings.Split(strings.Trim(strings.TrimPrefix(g, "./"), "/"), "/")
		for n := len(segs); n > 0; n-- {
			if globMatch(pat, segs[:n]) {
				return g
			}
		}
	}
	return ""
}

// globMatch matches a path with a pattern, both split at the slashes; "**"
// stands for any number of folders, none included.
func globMatch(pat, segs []string) bool {
	if len(pat) == 0 {
		return len(segs) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(segs); i++ {
			if globMatch(pat[1:], segs[i:]) {
				return true
			}
		}
		return false
	}
	if len(segs) == 0 {
		return false
	}
	ok, err := path.Match(pat[0], segs[0])
	return err == nil && ok && globMatch(pat[1:], segs[1:])
}
