package common

import (
	"slices"
	"testing"
)

func TestList(t *testing.T) {
	names := []string{"a", "b", "c", "d", "e", "f", "g"}
	for n, want := range map[int]string{0: "", 1: "a", 5: "a, b, c, d, e", 7: "a, b, c, d, e, … 2 more"} {
		if got := List(names[:n]); got != want {
			t.Errorf("%d names: %q, want %q", n, got, want)
		}
	}
	if !slices.Equal(names, []string{"a", "b", "c", "d", "e", "f", "g"}) {
		t.Errorf("the list was changed: %q", names)
	}
	for n, want := range map[int]string{1: "x.lock: 1 entry that no dependency leads to is not analysed: a", 2: "x.lock: 2 entries that no dependency leads to are not analysed: a, b"} {
		if got := LeftOver("x.lock", names[:n]); got != want+" (writing the lockfile again removes entries that are not used any more)" {
			t.Errorf("%d entries: %q", n, got)
		}
	}
}
