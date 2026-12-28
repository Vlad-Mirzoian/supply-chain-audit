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
		}
		c.Declared = HideUser(c.Declared)
		hideAll(c.Downloads)
		hideAll(c.Sources)
	}
	for i := range g.Repositories {
		g.Repositories[i].URL = repositoryURL(g.Repositories[i].URL)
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
}

// repositoryURL returns the address of a repository without credentials. A user
// with a variable leaves a mark: Maven fills in "https://${x}@repo.example/maven",
// and x can name another server. So does a second "@", which not every client reads
// in the same way.
func repositoryURL(s string) string {
	if u := userInfo.FindString(s); strings.ContainsAny(u, "$%{") || strings.Count(u, "@") > 1 {
		return HideUser(s)
	}
	return WithoutUser(s)
}

func hideAll(ss []string) {
	for i := range ss {
		ss[i] = HideUser(ss[i])
	}
}
