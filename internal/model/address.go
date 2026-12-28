package model

import (
	"regexp"
	"strings"
)

// userInfo matches the user and password in an address, also in one that is part
// of a sentence or has a variable and is no valid URL.
var userInfo = regexp.MustCompile(`://[^/?#\\\s]*@`)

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
		return "://***@"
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
		// not WithoutUser: Maven fills in "https://${x}@repo.maven.apache.org/maven2",
		// and x can name another server
		g.Repositories[i].URL = HideUser(g.Repositories[i].URL)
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

func hideAll(ss []string) {
	for i := range ss {
		ss[i] = HideUser(ss[i])
	}
}
