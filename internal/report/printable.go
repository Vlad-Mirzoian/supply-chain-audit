package report

import (
	"strings"
	"unicode"
)

// Printable replaces the characters that a terminal obeys instead of showing
// them, and those that change the direction of the text around them. Names in
// a lockfile can hold both: they could hide a line of the result or make one
// name look like another. Line breaks and tabs stay.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case unicode.IsControl(r), r >= '\u202a' && r <= '\u202e', r >= '\u2066' && r <= '\u2069':
			return unicode.ReplacementChar
		}
		return r
	}, s)
}
