package pypi

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// `-r` can name any file. Before, a file outside of the repository was read,
// and the lines of it that are no requirements were quoted in the report.
func TestIncludeOutside(t *testing.T) {
	top := t.TempDir()
	for f, s := range map[string]string{
		"private.txt":      "hunter2\ntoken-abc secretline\n",
		"repo/.git/config": "[core]\ntoken = hunter2\n",
		"repo/base.txt":    "idna==3.10\n",
		"repo/.env":        "# comment\nPASSWORD=hunter2\nDB=https://u:hunter2@h.example/x\n\nKEY = \\\n  hunter2 x\nhun/ter2==\n",
		"repo/app/requirements.txt": "requests==2.32.3\n-r ../base.txt\n-r ../../private.txt\n-c ../../limits.txt\n-r ../.git/config\n-r ../.env\n-r none.txt\n" +
			"git+https://h.example/x\nx @ https://h.example/x.whl\n../lib\nlib/x-1.0-py3-none-any.whl ; python_version > '3'\nfoo ===== 1\n",
	} {
		p := filepath.Join(top, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(top, "repo", "app")
	rq, err := runtimeRequirements(filepath.Join(top, "repo"), openProject(dir))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, l := range rq.lines {
		names = append(names, l.Name)
	}
	if got := strings.Join(names, " "); got != "requests idna" {
		t.Errorf("requirements %q", got)
	}
	const pre = "requirements.txt: requirement not analysed: "
	outside := " (outside of the repository, so it was not read)"
	want := []string{
		pre + "-r ../../private.txt" + outside, pre + "-c ../../limits.txt" + outside, pre + "-r ../.git/config" + outside,
		pre + "line 2 of .env is not a valid requirement", pre + "line 3 of .env is not a valid requirement",
		pre + "line 5 of .env is not a valid requirement", pre + "line 7 of .env is not a valid requirement",
		pre + "-r none.txt (cannot be read)",
		pre + "git+https://h.example/x", pre + "x @ https://h.example/x.whl", pre + "../lib", pre + "lib/x-1.0-py3-none-any.whl ; python_version > '3'",
		pre + "line 12 of requirements.txt is not a valid requirement",
	}
	if !slices.Equal(rq.skipped, want) {
		t.Errorf("not analysed:\n%s\nwant:\n%s", strings.Join(rq.skipped, "\n"), strings.Join(want, "\n"))
	}
	// without a repository the folder of the project is the border
	if rq, err = runtimeRequirements(dir, openProject(dir)); err != nil || !slices.Contains(rq.skipped, pre+"-r ../base.txt"+outside) {
		t.Errorf("no repository: %q, %v", rq.skipped, err)
	}
}
