package model

import "testing"

func TestHideUser(t *testing.T) {
	for in, want := range map[string]string{
		"https://registry.npmjs.org/a/-/a-1.0.0.tgz":                 "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
		"https://bob:s3cret@npm.example/a.tgz":                       "https://***@npm.example/a.tgz",
		"git+https://s3cret@github.com/a/b.git#v1":                   "git+https://***@github.com/a/b.git#v1",
		"git+ssh://git@github.com/a/b.git":                           "git+ssh://git@github.com/a/b.git",
		"git+ssh://git:s3cret@github.com/a/b.git":                    "git+ssh://***@github.com/a/b.git",
		"https://${USER}:s3cret@npm.example/a and https://b.example": "https://***@npm.example/a and https://b.example",
		"https://b.example and a@1.0.0 (required by x@2)":            "https://b.example and a@1.0.0 (required by x@2)",
		"https://npm.example/@acme/a/-/a-1.0.0.tgz":                  "https://npm.example/@acme/a/-/a-1.0.0.tgz",
		"https://bob:s3@cret@npm.example/a":                          "https://***@npm.example/a",
	} {
		if got := HideUser(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
