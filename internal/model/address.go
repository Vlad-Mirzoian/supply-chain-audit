package model

import (
	"regexp"
	"strings"
)

// userInfo matches the user and password in an address, also in one that is part
// of a sentence or has a variable and is no valid URL.
var userInfo = regexp.MustCompile(`://[^/?#\\\s]*@`)

// HiddenUser stands for a user and password. No address with it is trusted: what it
// hides is not known any more.
const HiddenUser = "***@"

// WithoutUser returns an address without user and password.
func WithoutUser(u string) string { return userInfo.ReplaceAllString(u, "://") }

// HideUser replaces the user and password in an address or a text by "***". An
// address keeps its kind: npm treats one with a user in another way. "git@" of an
// SSH address is no secret.
func HideUser(s string) string {
	if !strings.Contains(s, "@") {
		return s
	}
	return userInfo.ReplaceAllStringFunc(s, func(m string) string {
		if m == "://git@" {
			return m
		}
		return "://" + HiddenUser
	})
}

// HiddenError is an error whose text does not have the credentials of an address
// that it quotes.
type HiddenError struct{ Err error }

func (e HiddenError) Error() string { return HideUser(e.Err.Error()) }
func (e HiddenError) Unwrap() error { return e.Err }

// HideUsers removes the credentials of private registries and repositories, which
// lockfiles and POMs can hold, before the graph gets into a report or an SBOM.
func (g *Graph) HideUsers() {
	for _, c := range g.Nodes {
		c.Resolved = HideUser(c.Resolved)
		for i := range c.Copies {
			c.Copies[i].From = HideUser(c.Copies[i].From)
			for j := range c.Copies[i].Registries {
				c.Copies[i].Registries[j].URL = HideUser(c.Copies[i].Registries[j].URL)
			}
		}
		c.Declared = HideUser(c.Declared)
		hideAll(c.Downloads)
		hideAll(c.Sources)
	}
	for i := range g.Repositories {
		// a variable of a POM is filled in by the POM itself
		g.Repositories[i].URL = SourceURL(g.Repositories[i].URL, func(string) bool { return true })
	}
	for _, es := range g.Out {
		for i := range es {
			es[i].Range = HideUser(es[i].Range)
		}
	}
	for i := range g.Conflicts {
		g.Conflicts[i].Range, g.Conflicts[i].Note = HideUser(g.Conflicts[i].Range), HideUser(g.Conflicts[i].Note)
	}
	hideAll(g.Incomplete)
	hideAll(g.Notes)
	if g.NotApplicable != nil {
		hideAll(g.NotApplicable.Requirements)
	}
}

// variable matches a variable of a shell or a CI system in an address.
var variable = regexp.MustCompile(`\$\{?(\w+)\}?`)

// credential matches the names of variables that hold a user or a password. Any other
// variable can have a value that the author of a pull request chooses, such as the
// name of a branch or a title.
var credential = regexp.MustCompile(`(?i)(^|_)(TOKEN|PASS|PASSWD|PASSWORD|PWD|PW|SECRET|KEY|APIKEY|PAT|CREDENTIALS?|AUTH|USER|USERNAME|LOGIN|ACTOR)\d*$`)

// credentialsOnly reports whether every variable in the text holds a credential.
func credentialsOnly(s string) bool {
	for _, m := range variable.FindAllStringSubmatch(s, -1) {
		if !credential.MatchString(m[1]) {
			return false
		}
	}
	return !strings.ContainsAny(variable.ReplaceAllString(s, ""), "${}")
}

// SourceURL returns the address of a package source without credentials. If they can
// change the server, a mark (HiddenUser) stays, and the address is not trusted: an
// installer fills in "https://${x}@pypi.org/simple", and x can be "evil.example/".
// A variable with the password of a private server is usual. In doubt are one with
// another name, any of them for a public server, which needs no password, and a
// second "@", which not every client reads in the same way.
func SourceURL(s string, public func(address string) bool) string {
	u, plain := userInfo.FindString(s), WithoutUser(s)
	if strings.HasSuffix(u, HiddenUser) || strings.Count(u, "@") > 1 || !credentialsOnly(u) || strings.ContainsAny(u, "$%{") && public(plain) {
		return HideUser(s)
	}
	return plain
}

func hideAll(ss []string) {
	for i := range ss {
		ss[i] = HideUser(ss[i])
	}
}
