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

// The address of a repository is judged after the credentials were removed. One
// whose user is a variable must not look like a repository without a user: Maven
// fills in the variable, and it can name another server.
func TestHideUsersKeepsDoubt(t *testing.T) {
	const central = "repo.maven.apache.org/maven2"
	for in, want := range map[string]string{
		"https://" + central: "https://" + central, "https://${x}@" + central: "https://***@" + central,
		"https://bob:pw@" + central: "https://" + central, "https://bob@evil.example@" + central: "https://***@" + central,
	} {
		g := NewGraph(NewComponent(Maven, "g", "a", "1"))
		g.Repositories = []Repository{{URL: in}}
		g.HideUsers()
		if got := g.Repositories[0].URL; got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
