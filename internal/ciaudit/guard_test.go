package ciaudit

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"gopkg.in/yaml.v3"
)

const (
	isOwnPR  = "github.event.pull_request.head.repo.full_name == github.repository"
	isOwnRun = "github.event.workflow_run.head_repository.full_name == github.repository"
)

// Only a condition that a fork can never meet counts.
func TestOnlyOwnCode(t *testing.T) {
	for cond, want := range map[string]bool{
		isOwnPR: true, isOwnRun: true, "${{ " + isOwnPR + " }}": true, "github.repository == github.event.pull_request.head.repo.full_name": true,
		"github.event.workflow_run.event == 'push'":                                  true,
		"github.event.workflow_run.conclusion == 'success' &&\n  " + isOwnRun:        true,
		"always() && (contains(github.event.label.name, 'a||b') && " + isOwnPR + ")": true,
		"(github.actor == 'x' || github.actor == 'y') && " + isOwnPR:                 true,
		"": false, "true": false, "github.event.workflow_run.conclusion == 'success'": false,
		isOwnPR + " || github.actor == 'x'": false, "(" + isOwnPR + " || true)": false, "(" + isOwnPR + ") || (" + isOwnPR + ")": false,
		"!(" + isOwnPR + ")": false, "!(true && " + isOwnPR + " && true)": false,
		"github.event.pull_request.head.repo.full_name != github.repository": false,
		// a fork can have a branch of this name, and a deleted fork is null, which is false
		"github.event.workflow_run.head_branch == 'main'": false, "github.event.pull_request.head.repo.fork == false": false, "!github.event.pull_request.head.repo.fork": false,
		"github.event.workflow_run.event == 'pull_request'": false,
		"'" + isOwnPR + "' != ''":                           false, "format('{0}', 'x && " + isOwnPR + " && y') == ''": false,
		"${{ github.actor }} == 'x' && " + isOwnPR: false, // text, and always true
		isOwnPR + ")": false, "'a && " + isOwnPR: false,
	} {
		n := &yaml.Node{Kind: yaml.ScalarNode, Value: cond}
		if got := requires(n, ownPR) || requires(n, ownRun); got != want {
			t.Errorf("%q: %v, want %v", cond, got, want)
		}
	}
	if requires(nil, ownPR) {
		t.Error("a job without a condition")
	}
	// the line break that a block keeps is text outside of the expression
	for block, want := range map[string]bool{"if: |\n  ${{ X }}\n": false, "if: >\n  ${{ X }}\n": false, "if: |-\n  ${{ X }}\n": true, "if: >-\n  ${{ X }}\n": true, "if: |\n  X\n": true, "if: ' ${{ X }}'\n": false, "if: \"${{ true }} && X }}\"\n": false} {
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(strings.ReplaceAll(block, "X", isOwnPR)), &doc); err != nil {
			t.Fatal(err)
		}
		if got := requires(doc.Content[0].Content[1], ownPR); got != want {
			t.Errorf("%q: %v, want %v", block, got, want)
		}
	}
}

// A checkout under a privileged trigger is critical unless a condition admits only the
// code that it takes.
func TestCheckoutSeverity(t *testing.T) {
	const co = "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with: {ref: '${{ github.event.pull_request.head.sha }}'}\n"
	const fetch = "      - run: git fetch origin \"+refs/pull/${PR}/head:refs/remotes/pull/${PR}\"\n"
	job := func(cond, steps string) string {
		s := "on: pull_request_target\npermissions: {}\njobs:\n  a:\n"
		if cond != "" {
			s += "    if: " + cond + "\n"
		}
		return s + "    steps:\n" + steps
	}
	const action = "runs:\n  using: composite\n  steps:\n    - run: git fetch origin pull/1/head\n      shell: bash\n"
	for _, cmd := range []string{"git checkout x", "git switch x", "git reset --hard x", "git worktree add w x", "git merge x", "git -C . rebase x", "git restore -s x .", "git pull", "git cherry-pick x",
		"git read-tree -u x", "git diff a x | git apply", "git clone . w", "x=$(git merge)", "git \\\n            checkout x"} {
		dir := writeTree(t, map[string]string{".github/workflows/w.yml": job("", "      - run: |\n          "+cmd+"\n"+fetch)})
		fs, _, _ := Audit(dir)
		if !slices.ContainsFunc(fs, func(f *model.Finding) bool {
			return f.ID == "SSCA-CI-untrusted-checkout" && f.Severity == model.SevCritical
		}) {
			t.Errorf("fetch next to %q is not critical: %+v", cmd, fs)
		}
	}
	for name, tc := range map[string]struct{ workflow, want string }{
		"checkout":                      {job("", co), model.SevCritical},
		"checkout, own branches":        {job(isOwnPR, co), model.SevMedium},
		"checkout, step with condition": {job("", "      - name: x\n        if: "+isOwnPR+"\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with: {ref: '${{ github.head_ref }}'}\n"), model.SevMedium},
		"input in capital letters":      {job("", strings.ReplaceAll(co, "{ref:", "{REF:")), model.SevCritical},
		"another job has the condition": {job(isOwnPR, "      - run: echo\n") + "  b:\n    steps:\n" + co, model.SevCritical},
		"gh pr checkout":                {job("", "      - run: gh pr checkout 1\n"), model.SevCritical},
		"fetch":                         {job("", fetch), model.SevHigh},
		"fetch, only read":              {job("", fetch+"      - run: |\n          git merge-base HEAD x\n          git diff a b > pr.diff; git log --merges\n          git archive x | tar -x -C dir\n"), model.SevHigh},
		"fetch, another job checks out": {job("", fetch) + "  b:\n    steps:\n      - run: git checkout main\n", model.SevHigh},
		"fetch and checkout":            {job("", "      - run: git fetch origin pull/1/head && git checkout FETCH_HEAD\n"), model.SevCritical},
		"fetch, then a local action":    {job("", fetch+"      - uses: ./x\n"), model.SevCritical},
		"own branch, own number":        {job(isOwnPR, strings.ReplaceAll(co, "'${{ github.event.pull_request.head.sha }}'", "'refs/pull/${{ github.event.pull_request.number }}/merge'")), model.SevMedium},
		"own branch, any number":        {job(isOwnPR, strings.ReplaceAll(co, "'${{ github.event.pull_request.head.sha }}'", "'refs/pull/${{ inputs.n }}/merge'")), model.SevCritical},
		"own branch, a second number":   {job(isOwnPR, strings.ReplaceAll(co, "'${{ github.event.pull_request.head.sha }}'", "'refs/pull/${{ inputs.n }}/merge # ${{ github.event.number }}'")), model.SevCritical},
		"own branch, in a script":       {job(isOwnPR, "      - run: gh pr checkout ${{ github.event.number }}\n"), model.SevCritical},
		"own branch, repository of run": {job(isOwnPR, strings.ReplaceAll(co, "{ref:", "{repository: '${{ github.event.workflow_run.head_repository.full_name }}', ref:")), model.SevCritical},
		"condition on the run only":     {job(isOwnRun, co), model.SevCritical},
		"own run":                       {job(isOwnRun, strings.ReplaceAll(co, "pull_request.head.sha", "workflow_run.head_sha")), model.SevMedium},
		"own run, pull request":         {job(isOwnRun, "      - run: git fetch origin pull/${{ github.event.workflow_run.pull_requests[0].number }}/head && git checkout FETCH_HEAD\n"), model.SevCritical},
		"fetch in a local action":       {job("", "      - uses: ./fetch\n"), model.SevCritical},
	} {
		dir := writeTree(t, map[string]string{".github/workflows/a.yml": tc.workflow, "fetch/action.yml": action})
		fs, _, _ := Audit(dir)
		got := ""
		for _, f := range fs {
			if f.Rule == "untrusted-checkout" {
				got += f.Severity
			}
		}
		if got != tc.want {
			t.Errorf("%s: severity %q, want %q", name, got, tc.want)
		}
	}
	// a local action gets the code of a fork if one of the jobs that use it does
	const get = "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      with: {ref: '${{ github.head_ref }}'}\n"
	for name, tc := range map[string]struct{ other, want string }{"both with the condition": {isOwnPR, model.SevMedium}, "one without": {"", model.SevCritical}} {
		dir := writeTree(t, map[string]string{".github/workflows/a.yml": job(isOwnPR, "      - uses: ./get\n"), ".github/workflows/b.yml": job(tc.other, "      - uses: ./get\n"), "get/action.yml": get})
		fs, _, _ := Audit(dir)
		got := ""
		for _, f := range fs {
			if f.Rule == "untrusted-checkout" {
				got += f.Severity
			}
		}
		if got != tc.want {
			t.Errorf("local action, %s: severity %q, want %q", name, got, tc.want)
		}
	}
}

// actions/checkout takes no code of a fork since v7.0.0 and since the last release of
// each version before it, but not for issue_comment and not if the workflow permits it.
func TestCheckoutRefusesForks(t *testing.T) {
	const old, v440, v701 = "11bd71901bbe5b1630ceea73d27597364c9af683", "11d5960a326750d5838078e36cf38b85af677262", "3d3c42e5aac5ba805825da76410c181273ba90b1"
	unknown := strings.Repeat("ab", 20)
	for _, tc := range []struct{ on, uses, with, want string }{
		{"pull_request_target", "actions/checkout@v7", "", model.SevMedium},
		{"pull_request_target", "actions/checkout@v7.0.1", "", model.SevMedium},
		{"pull_request_target", "actions/checkout@v10.2", "", model.SevMedium},
		{"pull_request_target", "actions/checkout@v4", "", model.SevMedium},
		{"pull_request_target", "actions/checkout@v4.4.0", "", model.SevMedium},
		{"pull_request_target", "actions/checkout@4.3.1", "", model.SevCritical},
		{"pull_request_target", "actions/checkout@v6.0.3", "", model.SevCritical},
		{"pull_request_target", "actions/checkout@v1", "", model.SevCritical},
		{"pull_request_target", "actions/checkout@main", "", model.SevCritical},
		{"pull_request_target", "actions/checkout", "", model.SevCritical},
		{"pull_request_target", "actions/checkout@v7-beta", "", model.SevCritical},
		{"pull_request_target", "Actions/Checkout@v7", "", model.SevMedium},
		{"pull_request_target", "Actions/Checkout@v3.6.0", "", model.SevCritical},
		{"pull_request_target", "actions/checkout/sub@v7", "", model.SevCritical},
		{"pull_request_target", "actions/checkout@" + v701, "", model.SevMedium},
		{"pull_request_target", "actions/checkout@" + v440 + " # v4.4.0", "", model.SevMedium},
		{"pull_request_target", "actions/checkout@" + old + " # v4.2.2", "", model.SevCritical},
		{"pull_request_target", "actions/checkout@" + unknown, "", model.SevCritical},
		{"pull_request_target", "actions/checkout@" + unknown + " # v7.9.0", "", model.SevHigh},
		{"pull_request_target", "actions/checkout@" + unknown + " # v6.0.0", "", model.SevCritical},
		{"pull_request_target", "actions/checkout@main # v7", "", model.SevCritical},
		{"pull_request_target", "actions/checkout@v7", ", allow-unsafe-pr-checkout: true", model.SevCritical},
		{"pull_request_target", "actions/checkout@v7", ", allow-unsafe-pr-checkout: 'TRUE'", model.SevCritical},
		{"pull_request_target", "actions/checkout@v7", ", allow-unsafe-pr-checkout: '${{ inputs.x }}'", model.SevCritical},
		{"pull_request_target", "actions/checkout@v7", ", allow-unsafe-pr-checkout: false", model.SevMedium},
		{"workflow_run", "actions/checkout@v7", "", model.SevMedium},
		{"issue_comment", "actions/checkout@v7", "", model.SevCritical},
		{"[pull_request_target, issue_comment]", "actions/checkout@v7", "", model.SevCritical},
		{"[pull_request_target, issues]", "actions/checkout@v7", "", model.SevCritical},
		{"[workflow_run, workflow_call]", "actions/checkout@v7", "", model.SevCritical},
		{"[workflow_run, push, workflow_dispatch]", "actions/checkout@v7", "", model.SevMedium},
		{"pull_request_target", "actions/checkout@v7", ", Allow-Unsafe-PR-Checkout: true", model.SevCritical},
		{"pull_request_target", "actions/checkout@" + unknown + " # v7.0.1", "", model.SevCritical},
		{"pull_request_target", "actions/checkout@" + unknown + " # v6.1.0", "", model.SevCritical},
		{"pull_request_target", "actions/checkout@" + unknown + " # v6.1.1", "", model.SevHigh},
		{"pull_request_target", "actions/checkout@" + unknown + " # v7", "", model.SevHigh},
	} {
		dir := writeTree(t, map[string]string{".github/workflows/a.yml": "on: " + tc.on + "\npermissions: {}\njobs:\n  a:\n    steps:\n      - uses: " + tc.uses +
			"\n        with: {ref: 'refs/pull/${{ github.event.number }}/merge'" + tc.with + "}\n"})
		fs, _, _ := Audit(dir)
		got := ""
		for _, f := range fs {
			if f.Rule == "untrusted-checkout" {
				got += f.Severity
			}
		}
		if got != tc.want {
			t.Errorf("%s, %s%s: severity %q, want %q", tc.on, tc.uses, tc.with, got, tc.want)
		}
	}
	// a local action takes the code of a fork if one of its workflows permits it
	const get = "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v7\n      with: {ref: 'refs/pull/${{ inputs.n }}/head'}\n"
	flow := func(on string) string {
		return "on: " + on + "\npermissions: {}\njobs:\n  a:\n    steps:\n      - uses: ./get\n"
	}
	dir := writeTree(t, map[string]string{".github/workflows/a.yml": flow("pull_request_target"), ".github/workflows/b.yml": flow("issue_comment"), "get/action.yml": get})
	fs, _, _ := Audit(dir)
	if !slices.ContainsFunc(fs, func(f *model.Finding) bool { return f.Rule == "untrusted-checkout" && f.Severity == model.SevCritical }) {
		t.Error("the comment that starts the local action is not seen")
	}
}
