package ciaudit

import (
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
	const co = "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with: {ref: '${{ github.event.pull_request.head.sha }}'}\n"
	const fetch = "      - run: git fetch origin \"+refs/pull/${PR}/head:refs/remotes/pull/${PR}\"\n"
	job := func(cond, steps string) string {
		s := "on: pull_request_target\npermissions: {}\njobs:\n  a:\n"
		if cond != "" {
			s += "    if: " + cond + "\n"
		}
		return s + "    steps:\n" + steps
	}
	const action = "runs:\n  using: composite\n  steps:\n    - run: git fetch origin pull/1/head\n      shell: bash\n"
	for name, tc := range map[string]struct{ workflow, want string }{
		"checkout":                      {job("", co), model.SevCritical},
		"checkout, own branches":        {job(isOwnPR, co), model.SevMedium},
		"checkout, step with condition": {job("", "      - name: x\n        if: "+isOwnPR+"\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with: {ref: '${{ github.head_ref }}'}\n"), model.SevMedium},
		"another job has the condition": {job(isOwnPR, "      - run: echo\n") + "  b:\n    steps:\n" + co, model.SevCritical},
		"gh pr checkout":                {job("", "      - run: gh pr checkout 1\n"), model.SevCritical},
		"fetch":                         {job("", fetch), model.SevCritical},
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
	const get = "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      with: {ref: '${{ github.head_ref }}'}\n"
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
