package common

import (
	"fmt"
	"strings"
)

// List joins the first five names and says how many follow.
func List(names []string) string {
	if n := len(names) - 5; n > 0 {
		names = append(names[:5:5], fmt.Sprintf("… %d more", n))
	}
	return strings.Join(names, ", ")
}

// LeftOver is the reason for an incomplete analysis when nothing leads to some
// entries of a lockfile: either the lockfile is older than the manifest, or the
// graph lacks what needs them.
func LeftOver(file string, names []string) string {
	what := "1 entry that no dependency leads to is"
	if len(names) != 1 {
		what = fmt.Sprintf("%d entries that no dependency leads to are", len(names))
	}
	return fmt.Sprintf("%s: %s not analysed: %s (writing the lockfile again removes entries that are not used any more)", file, what, List(names))
}
