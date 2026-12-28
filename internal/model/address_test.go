package model

import (
	"strings"
	"testing"
)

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

func TestSourceURL(t *testing.T) {
	public := func(s string) bool { return strings.HasPrefix(s, "https://pypi.org/") }
	for in, want := range map[string]string{
		"https://pypi.org/simple":                                       "https://pypi.org/simple",
		"https://bob:pw@pypi.org/simple":                                "https://pypi.org/simple",
		"https://${X}@pypi.org/simple":                                  "https://***@pypi.org/simple",
		"https://${PIP_USER}:${PIP_PASS}@pip.example/simple":            "https://pip.example/simple",
		"https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.example/a":      "https://gitlab.example/a",
		"https://${GITHUB_ACTOR}:${GITHUB_TOKEN}@pip.example/a":         "https://pip.example/a",
		"https://u:${STAGING_PASSWORD}@pip.example/a":                   "https://pip.example/a",
		"https://${GITHUB_HEAD_REF}@pip.example/simple":                 "https://***@pip.example/simple",
		"https://u:$CI_COMMIT_BRANCH@pip.example/simple":                "https://***@pip.example/simple",
		"https://${CI_MERGE_REQUEST_TITLE}@pip.example/simple":          "https://***@pip.example/simple",
		"https://${BUILD_SOURCEBRANCHNAME}@pip.example/simple":          "https://***@pip.example/simple",
		"https://${SYSTEM_PULLREQUEST_SOURCEBRANCH}@pip.example/simple": "https://***@pip.example/simple",
		"https://${GITLAB_USER_NAME}@pip.example/simple":                "https://***@pip.example/simple",
		"https://${ci_commit_ref_name}@pip.example/simple":              "https://***@pip.example/simple",
		"https://${USER:-evil.example}@pip.example/simple":              "https://***@pip.example/simple",
		"https://aws:$CODEARTIFACT_AUTH_TOKEN@pip.example/simple":       "https://pip.example/simple",
		"https://__token__:${FURY_API_KEY}@pip.example/simple":          "https://pip.example/simple",
		"https://bob@evil.example@pip.example/simple":                   "https://***@pip.example/simple",
	} {
		if got := SourceURL(in, public); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
		if again := SourceURL(want, public); again != want {
			t.Errorf("%s: %s after the second time", want, again)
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
