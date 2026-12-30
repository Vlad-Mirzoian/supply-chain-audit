// Package ciaudit is module M5: static checks of CI/CD configuration that
// address threats T-05 and T-07 (unpinned actions, unsafe triggers, token
// permissions, install scripts and script injection).
package ciaudit

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

var (
	shaRef      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	installCmd  = regexp.MustCompile(`\b(npm (ci|install|i)\b|yarn( install)?\s*$|yarn install|pnpm (install|i)\b)`)
	pipeToShell = regexp.MustCompile(`(curl|wget)[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b`)
	// expressions and the attacker-controlled contexts that may appear
	// anywhere inside them ("${{ github.event.issue.title || 'x' }}",
	// "${{ github.event.commits[0].message }}")
	expression = regexp.MustCompile(`\$\{\{[^}]*\}\}`)
	untrusted  = regexp.MustCompile(`github\.head_ref\b|github\.event\.(` +
		`(issue|discussion|pull_request)\.(title|body)\b|` +
		`(comment|review|review_comment)\.body\b|` +
		`pull_request\.head\.(ref|label|repo\.default_branch)\b|` +
		`pages(\[[^\]]*\]|\.\*)?\.page_name\b|` +
		`(workflow_run\.)?head_commit\.(message|author\.(email|name))\b|` +
		`commits(\[[^\]]*\]|\.\*)?\.(message|author\.(email|name))\b|` +
		`workflow_run\.(head_branch|display_title)\b)`)
	// references to the code of a pull request or of the run that triggered
	// workflow_run, which a privileged workflow must not check out
	headCheckout = regexp.MustCompile(`github\.event\.pull_request\.head\.(sha|ref|repo\.full_name)|github\.head_ref|` +
		`github\.event\.workflow_run\.(head_sha|head_branch|head_repository\.full_name)|refs/pull/`)
	// shell commands that fetch the code of a pull request: "gh pr checkout",
	// and git commands with a pull-request ref ("git fetch origin
	// pull/${{ github.event.number }}/head:pr") or a head reference
	ghPRCheckout = regexp.MustCompile(`\bgh\s+pr\s+checkout\b`)
	gitFetchCmd  = regexp.MustCompile(`\bgit\b[^|;&]*\b(fetch|checkout|switch|reset|clone|pull|worktree)\b`)
	// git commands that put fetched code into the work tree, where the commands of the
	// job can run it; not "git merge-base"
	gitTreeCmd = regexp.MustCompile(`\bgit\s([^|;&]*\s)?(checkout|checkout-index|switch|reset|clone|pull|worktree|merge|rebase|restore|cherry-pick|read-tree|am|apply)([\s|;&)"'` + "`" + `]|$)`)
	pullRef    = regexp.MustCompile(`\bpull/(\$\{\{[^}]*\}\}|[^\s/]+)/(head|merge)\b`)
	// downloads of an artifact of another run (under workflow_run: the run
	// that triggered the workflow)
	ghRunDownload = regexp.MustCompile(`\bgh\s+run\s+download\b`)
	chained       = regexp.MustCompile(`(&&|;|\|\|)\s*\S`)
	// GitLab CI variables whose values the author of a commit, a branch or a
	// merge request chooses, and the commands that run a string as shell
	// code: GitLab passes variables to the shell as data, so they are
	// injected only when a command evaluates them again
	glUntrusted = regexp.MustCompile(`\$\{?(CI_COMMIT_(MESSAGE|TITLE|DESCRIPTION|REF_NAME|BRANCH|TAG_MESSAGE)|` +
		`CI_MERGE_REQUEST_(TITLE|DESCRIPTION|SOURCE_BRANCH_NAME))\b`)
	evalCmd = regexp.MustCompile(`\beval\b|\b(ba|z|da)?sh\s+-c\b`)
)

// laterCommand returns the line of the first command after position pos of
// line j of a script (0 if there is none).
func laterCommand(lines []string, j, pos, first int) int {
	if chained.MatchString(lines[j][pos:]) {
		return first + j
	}
	for k := j + 1; k < len(lines); k++ {
		if t := strings.TrimSpace(lines[k]); t != "" && !strings.HasPrefix(t, "#") {
			return first + k
		}
	}
	return 0
}

// injectionOf returns the first expression of s that interpolates
// attacker-controlled input.
func injectionOf(s string) string {
	for _, m := range expression.FindAllString(s, -1) {
		if untrusted.MatchString(m) {
			return m
		}
	}
	return ""
}

// Audit checks all workflow files below dir, the local actions they use and
// the other action definitions of the repository. It returns the findings, the
// files that were checked and the files that could not be read or parsed
// (problems make the CI part of the analysis incomplete).
func Audit(dir string) (findings []*model.Finding, files []string, problems []string) {
	wf := filepath.Join(dir, ".github", "workflows")
	entries, err := os.ReadDir(wf)
	if err != nil && !os.IsNotExist(err) {
		problems = append(problems, rel(dir, wf)+": "+err.Error())
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".yml") || strings.HasSuffix(e.Name(), ".yaml") {
			files = append(files, filepath.Join(wf, e.Name()))
		}
	}
	sort.Strings(files)
	var refs []localRef
	for _, f := range files {
		fs, rs, err := auditGitHub(dir, f)
		if err != nil {
			problems = append(problems, rel(dir, f)+": "+err.Error())
		}
		findings = append(findings, fs...)
		refs = append(refs, rs...)
	}
	afs, afiles, aproblems := auditActions(dir, refs)
	findings, files, problems = append(findings, afs...), append(files, afiles...), append(problems, aproblems...)
	if gl := filepath.Join(dir, ".gitlab-ci.yml"); fileExists(gl) {
		files = append(files, gl)
		fs, err := auditGitLab(dir, gl)
		if err != nil {
			problems = append(problems, rel(dir, gl)+": "+err.Error())
		}
		findings = append(findings, fs...)
	}
	return findings, files, problems
}

// load parses a CI configuration file of the repository around dir.
func load(dir, file string) (*yaml.Node, error) {
	if err := boundary.Check(boundary.Root(dir), file); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("cannot be parsed: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("cannot be parsed: not a YAML mapping")
	}
	return doc.Content[0], nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func rel(dir, f string) string {
	r, err := filepath.Rel(dir, f)
	if err != nil {
		return f
	}
	return filepath.ToSlash(r)
}

type ctx struct {
	file string
	out  []*model.Finding
}

// add records a finding once: a step that is reused through a YAML alias is
// reported at its anchored definition only.
func (c *ctx) add(rule, sev string, line int, title, detail string) *model.Finding {
	for _, f := range c.out {
		if f.Rule == rule && f.Line == line && f.Detail == detail {
			return f
		}
	}
	f := &model.Finding{
		ID: "SSCA-CI-" + rule, Kind: model.KindCI, Rule: rule, Severity: sev,
		Title: title, Detail: detail, File: c.file, Line: line, Module: "M5",
	}
	c.out = append(c.out, f)
	return f
}

// addRef records an action-reference finding with the kind of reference
// ("tag" for a tag or branch, "none" without any version, "image" for a
// container without a digest); policies read it as ci.action_ref_type.
func (c *ctx) addRef(refType, sev string, line int, title, detail string) {
	f := c.add("unpinned-action", sev, line, title, detail)
	f.Evidence = map[string]any{"action_ref_type": refType}
}

// deref follows a YAML alias ("steps: *common") to the anchored node.
func deref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// mapGet returns the value of key in a mapping, following aliases and merge
// keys ("<<: *defaults"); an explicit key wins over a merged one.
func mapGet(n *yaml.Node, key string) *yaml.Node {
	return mapGetDepth(n, func(k string) bool { return k == key }, 0)
}

// input returns an input of an action; GitHub does not look at the case of its name.
func input(with *yaml.Node, name string) *yaml.Node {
	return mapGetDepth(with, func(k string) bool { return strings.EqualFold(k, name) }, 0)
}

func mapGetDepth(n *yaml.Node, is func(key string) bool, depth int) *yaml.Node {
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode || depth > 10 {
		return nil
	}
	var merged []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if is(k.Value) && k.Tag != "!!merge" {
			return deref(v)
		}
		if k.Tag == "!!merge" {
			if v = deref(v); v != nil && v.Kind == yaml.SequenceNode {
				merged = append(merged, v.Content...)
			} else {
				merged = append(merged, v)
			}
		}
	}
	for _, m := range merged {
		if v := mapGetDepth(m, is, depth+1); v != nil {
			return v
		}
	}
	return nil
}

// items returns the elements of a sequence, following aliases.
func items(n *yaml.Node) []*yaml.Node {
	n = deref(n)
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	out := make([]*yaml.Node, len(n.Content))
	for i, x := range n.Content {
		out[i] = deref(x)
	}
	return out
}

// triggerLine returns the line where one of the given triggers is declared
// ("on: x", "on: [x, y]" or a mapping).
func triggerLine(on *yaml.Node, names ...string) int {
	if on == nil {
		return 1
	}
	for _, x := range on.Content {
		for _, n := range names {
			if x.Value == n {
				return x.Line
			}
		}
	}
	return on.Line
}

// scriptLine returns the line of the first script line of a scalar: block
// scalars ("run: |") start on the line after the key.
func scriptLine(n *yaml.Node) int {
	if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return n.Line + 1
	}
	return n.Line
}

// flags describe the context the steps run in.
type flags struct {
	privileged  bool // pull_request_target, workflow_run or issue_comment: secrets and a write token
	workflowRun bool // artifacts of another run are those of the triggering run
	fork        fork // code of a fork that can get there
	// fetchOnly: no command of the job puts code that git has fetched into the work
	// tree. It is false for the steps of a local action, whose job is not known
	fetchOnly bool
}

// local returns the path of an action or reusable workflow of the same
// repository: "./path", or "$/path" (GitHub.com since July 2026), which takes
// it from the running commit without a checkout.
func local(uses string) (string, bool) {
	for _, p := range []string{"./", "$/"} {
		if s, ok := strings.CutPrefix(uses, p); ok {
			return s, true
		}
	}
	return "", false
}

// localRef is a "uses: ./path" step: a local action that is audited with the
// flags of the workflow that runs it.
type localRef struct {
	path, from string
	line       int
	fl         flags
}

func auditGitHub(dir, file string) ([]*model.Finding, []localRef, error) {
	c := &ctx{file: rel(dir, file)}
	root, err := load(dir, file)
	if err != nil {
		return nil, nil, err
	}
	on := mapGet(root, "on")
	if on == nil {
		on = mapGet(root, "true") // YAML 1.1 parses "on" as boolean
	}
	on = deref(on)
	// issue_comment runs in the context of the base repository like
	// pull_request_target (secrets, write token), also for comments on pull
	// requests from forks
	tr := triggers(on)
	fl := flags{privileged: tr["pull_request_target"] || tr["workflow_run"] || tr["issue_comment"], workflowRun: tr["workflow_run"]}
	fl.fork = fork{pr: fl.privileged, run: fl.privileged}
	for event := range tr {
		fl.fork.unchecked = fl.fork.unchecked || !checkedEvents[event]
	}
	c.checkPermissions(root)
	var refs []localRef
	for _, j := range jobs(root) {
		if p := mapGet(j.node, "permissions"); isScalar(p, "write-all") {
			c.add("token-permissions", model.SevHigh, p.Line, "Job "+j.name+" grants write-all token permissions", writeAll)
		}
		if u := mapGet(j.node, "uses"); u != nil { // reusable workflow
			c.checkUses(u.Value, u.Line)
			if s := mapGet(j.node, "secrets"); isScalar(s, "inherit") {
				c.add("secrets-inherit", model.SevLow, s.Line, "Reusable workflow inherits all secrets", u.Value)
			}
		}
		c.checkJobImages(j)
		in := fl
		in.fork = fl.fork.behind(mapGet(j.node, "if"))
		steps := items(mapGet(j.node, "steps"))
		in.fetchOnly = !slices.ContainsFunc(steps, usesFetched)
		refs = append(refs, c.auditSteps(steps, in)...)
	}
	if fl.privileged {
		c.add("privileged-trigger", model.SevMedium, triggerLine(on, "pull_request_target", "workflow_run", "issue_comment"),
			"Workflow uses a privileged trigger", "pull_request_target, workflow_run and issue_comment have access to secrets; make sure no untrusted code is executed")
	}
	return c.out, refs, nil
}

// usesFetched reports whether a step can put code that git has fetched into the work
// tree: by a git command, or in a local action, which is audited apart from the job.
func usesFetched(step *yaml.Node) bool {
	if u := mapGet(step, "uses"); u != nil {
		_, ok := local(u.Value)
		return ok
	}
	run := mapGet(step, "run")
	if run == nil {
		return false
	}
	script := strings.ReplaceAll(run.Value, "\\\n", " ") // a command on several lines
	return slices.ContainsFunc(strings.Split(script, "\n"), gitTreeCmd.MatchString)
}

// triggers returns the events of "on: x", "on: [x, y]" or a mapping.
func triggers(on *yaml.Node) map[string]bool {
	out := map[string]bool{}
	if on == nil {
		return out
	}
	switch on.Kind {
	case yaml.ScalarNode:
		out[on.Value] = true
	case yaml.SequenceNode:
		for _, x := range on.Content {
			out[x.Value] = true
		}
	case yaml.MappingNode:
		for i := 0; i < len(on.Content); i += 2 {
			out[on.Content[i].Value] = true
		}
	}
	return out
}

func isScalar(n *yaml.Node, value string) bool {
	return n != nil && n.Kind == yaml.ScalarNode && n.Value == value
}

// checkPermissions checks the token permissions of the workflow; without them
// every job has to declare its own.
func (c *ctx) checkPermissions(root *yaml.Node) {
	perms := mapGet(root, "permissions")
	if isScalar(perms, "write-all") {
		c.add("token-permissions", model.SevHigh, perms.Line, "Workflow grants write-all token permissions", writeAll)
	}
	if perms == nil && slices.ContainsFunc(jobs(root), func(j job) bool { return mapGet(j.node, "permissions") == nil }) {
		c.add("token-permissions", model.SevMedium, 1, "No explicit token permissions",
			"GITHUB_TOKEN gets the repository default, which may include write access; declare 'permissions:' with least privilege")
	}
}

// checkJobImages reports job containers and service containers that are not
// pinned to a digest: every step of the job runs in the container image.
func (c *ctx) checkJobImages(j job) {
	check := func(n *yaml.Node, what string) {
		if n != nil && n.Kind == yaml.MappingNode {
			n = mapGet(n, "image")
		}
		if n == nil || n.Kind != yaml.ScalarNode || n.Value == "" || strings.Contains(n.Value, "${{") || strings.Contains(n.Value, "@sha256:") {
			return
		}
		c.addRef("image", model.SevMedium, n.Line, what+" image not pinned to a digest",
			n.Value+": pin to a digest (image@sha256:...); a tag can be moved to another image")
	}
	check(mapGet(j.node, "container"), "Job "+j.name+" container")
	if sv := mapGet(j.node, "services"); sv != nil && sv.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(sv.Content); i += 2 {
			check(deref(sv.Content[i+1]), "Service container "+sv.Content[i].Value)
		}
	}
}

// auditSteps checks the steps of a job or of a composite action and returns
// the local actions they use.
func (c *ctx) auditSteps(steps []*yaml.Node, fl flags) []localRef {
	var refs []localRef
	download, use := 0, 0 // of an artifact of the triggering run: the first line that fetches one and the first later line that runs commands
	for _, st := range steps {
		var s step
		fl := fl
		fl.fork = fl.fork.behind(mapGet(st, "if"))
		if u := mapGet(st, "uses"); u != nil {
			if _, ok := local(u.Value); ok {
				in := fl
				in.fetchOnly = false
				refs = append(refs, localRef{path: u.Value, from: c.file, line: u.Line, fl: in})
			}
			s = c.auditUses(u, mapGet(st, "with"), fl)
		}
		if r := mapGet(st, "run"); r != nil {
			c.checkRun(r.Value, scriptLine(r), fl)
			s.readScript(r)
		}
		switch {
		case !fl.workflowRun: // the run has no triggering run
		case download == 0:
			download, use = s.download, s.use
		case use == 0 && s.executes:
			use = st.Line
		}
	}
	if download == 0 {
		return refs
	}
	const why = "workflow_run runs with secrets and a write token, but the artifact was produced by the triggering run, which may be the code of a fork pull request; treat its content as untrusted data and never execute it (T-05, T-07)"
	if use > 0 {
		c.add("untrusted-artifact", model.SevHigh, download, "Privileged workflow runs commands after downloading an artifact of the triggering run",
			fmt.Sprintf("%s; line %d runs commands after the download", why, use))
	} else {
		c.add("untrusted-artifact", model.SevMedium, download, "Privileged workflow downloads an artifact of the triggering run", why)
	}
	return refs
}

// step is what auditSteps has to know about a step to follow an artifact.
type step struct {
	executes bool // runs commands or a local action
	download int  // line that downloads an artifact of another run (0: none)
	use      int  // line of the same script that runs a command after that (0: none)
}

// auditUses checks a step that uses an action.
func (c *ctx) auditUses(u, with *yaml.Node, fl flags) step {
	var s step
	c.checkUses(u.Value, u.Line)
	_, s.executes = local(u.Value)
	if fl.privileged && strings.HasPrefix(strings.ToLower(u.Value), "actions/checkout") {
		if line, what, own := fl.fork.checkout(with); line > 0 {
			c.untrustedCheckout(line, what, own, fl.fork.refusal(u, with))
		}
	}
	// actions/github-script evaluates its script input as JavaScript
	if strings.HasPrefix(u.Value, "actions/github-script") {
		s.executes = true
		if sc := mapGet(with, "script"); sc != nil {
			c.checkInjection(sc.Value, scriptLine(sc))
			if strings.Contains(sc.Value, "downloadArtifact") {
				s.download = u.Line
			}
		}
	}
	if downloadsForeignArtifact(u.Value, with) {
		s.download = u.Line
	}
	return s
}

// readScript looks for a download in the script of a step; commands of the same
// script after the download count as its use.
func (s *step) readScript(run *yaml.Node) {
	s.executes = true
	first := scriptLine(run)
	lines := strings.Split(run.Value, "\n")
	for j, l := range lines {
		if loc := ghRunDownload.FindStringIndex(l); loc != nil {
			s.executes, s.download, s.use = false, first+j, laterCommand(lines, j, loc[1], first)
			return
		}
	}
}

// downloadsForeignArtifact reports whether a step downloads an artifact of
// another workflow run: actions/download-artifact with a run-id, or an action
// made for that purpose.
func downloadsForeignArtifact(uses string, with *yaml.Node) bool {
	switch {
	case strings.HasPrefix(uses, "actions/download-artifact"):
		return mapGet(with, "run-id") != nil
	case strings.HasPrefix(uses, "dawidd6/action-download-artifact"):
		return true
	}
	return false
}

// untrustedCheckout reports a command or an action that gets the code of a pull
// request or of the triggering run. It is critical unless a condition admits only code
// of this repository (own) or actions/checkout refuses that of a fork (refusal: the
// severity that is left, see fork.refusal).
func (c *ctx) untrustedCheckout(line int, what string, own bool, refusal string) {
	sev, title := model.SevCritical, "Privileged trigger checks out untrusted pull-request code"
	switch {
	case own:
		sev, title = model.SevMedium, "Privileged trigger checks out the code of a pull request or run of this repository"
		what += " (the condition admits only code of this repository)"
	case refusal != "":
		sev, title = refusal, "Privileged trigger asks for untrusted pull-request code, which actions/checkout refuses"
		what += " (this release of actions/checkout fails for a fork; do not set allow-unsafe-pr-checkout)"
		if refusal == model.SevHigh {
			what += "; the release is known only from the comment behind the commit"
		}
	}
	c.add("untrusted-checkout", sev, line, title,
		"pull_request_target, workflow_run and issue_comment run with secrets; checking out the code of the pull request or of the triggering run lets an attacker run code with them (T-05, T-07): "+what)
}

// auditActions checks the local actions: those used by the workflows
// ("uses: ./path" or "$/path", also from other local actions) with the flags of the
// workflows that use them, and the other action.yml files of .github and of
// the repository root (actions published from the repository).
func auditActions(dir string, refs []localRef) (findings []*model.Finding, files, problems []string) {
	actions := map[string]flags{} // action.yml path -> flags
	queue := append([]localRef{}, refs...)
	for len(queue) > 0 {
		r := queue[0]
		queue = queue[1:]
		f := actionFile(dir, r.path)
		if f == "" {
			problems = append(problems, fmt.Sprintf("%s:%d: local action %s has no action.yml in the repository and was not audited", r.from, r.line, r.path))
			continue
		}
		old, seen := actions[f]
		merged := flags{privileged: old.privileged || r.fl.privileged, workflowRun: old.workflowRun || r.fl.workflowRun, fork: old.fork.or(r.fl.fork)}
		if seen && merged == old {
			continue // already audited in this context
		}
		actions[f] = merged
		// the actions used by this action get its flags
		if sub, _, err := auditAction(dir, f, merged); err == nil {
			queue = append(queue, sub...)
		}
	}
	for _, f := range actionDefinitions(dir) {
		if _, ok := actions[f]; !ok {
			actions[f] = flags{}
		}
	}
	for _, f := range slices.Sorted(maps.Keys(actions)) {
		files = append(files, f)
		_, fs, err := auditAction(dir, f, actions[f])
		if err != nil {
			problems = append(problems, rel(dir, f)+": "+err.Error())
		}
		findings = append(findings, fs...)
	}
	return findings, files, problems
}

// actionFile returns the definition of a local action ("" if there is none).
func actionFile(dir, uses string) string {
	p, _ := local(uses)
	for _, n := range []string{"action.yml", "action.yaml"} {
		if f := filepath.Join(dir, filepath.FromSlash(p), n); fileExists(f) {
			return f
		}
	}
	return ""
}

// actionDefinitions returns the action definitions of .github and of the
// repository root, also those that no workflow of the repository uses.
func actionDefinitions(dir string) []string {
	var out []string
	gh := filepath.Join(dir, ".github")
	filepath.WalkDir(gh, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && p == filepath.Join(gh, "workflows") {
			return filepath.SkipDir
		}
		if !d.IsDir() && (d.Name() == "action.yml" || d.Name() == "action.yaml") {
			out = append(out, p)
		}
		return nil
	})
	for _, n := range []string{"action.yml", "action.yaml"} {
		if f := filepath.Join(dir, n); fileExists(f) {
			out = append(out, f)
		}
	}
	return out
}

// auditAction checks one action definition: the steps of a composite action
// and the image of a container action.
func auditAction(dir, file string, fl flags) ([]localRef, []*model.Finding, error) {
	c := &ctx{file: rel(dir, file)}
	root, err := load(dir, file)
	if err != nil {
		return nil, nil, err
	}
	runs := mapGet(root, "runs")
	using := mapGet(runs, "using")
	if runs == nil || using == nil {
		return nil, nil, fmt.Errorf("not an action definition (no runs.using)")
	}
	var refs []localRef
	switch using.Value {
	case "composite":
		refs = c.auditSteps(items(mapGet(runs, "steps")), fl)
	case "docker":
		if img := mapGet(runs, "image"); img != nil && strings.HasPrefix(img.Value, "docker://") {
			c.checkUses(img.Value, img.Line)
		}
	}
	return refs, c.out, nil
}

const writeAll = "every scope of GITHUB_TOKEN gets write access; declare only the permissions the jobs need"

type job struct {
	name string
	node *yaml.Node
}

func jobs(root *yaml.Node) []job {
	js := mapGet(root, "jobs")
	if js == nil || js.Kind != yaml.MappingNode {
		return nil
	}
	var out []job
	for i := 0; i+1 < len(js.Content); i += 2 {
		out = append(out, job{js.Content[i].Value, deref(js.Content[i+1])})
	}
	return out
}

// checkUses reports actions not pinned to a full commit SHA (T-07).
func (c *ctx) checkUses(uses string, line int) {
	if _, ok := local(uses); ok {
		return
	}
	if strings.HasPrefix(uses, "docker://") {
		if !strings.Contains(uses, "@sha256:") {
			c.addRef("image", model.SevMedium, line, "Container action not pinned to a digest", uses)
		}
		return
	}
	at := strings.LastIndex(uses, "@")
	if at < 0 {
		c.addRef("none", model.SevHigh, line, "Action used without any version", uses)
		return
	}
	ref := uses[at+1:]
	if !shaRef.MatchString(ref) {
		sev := model.SevHigh
		owner := strings.Split(uses, "/")[0]
		if owner == "actions" || owner == "github" {
			sev = model.SevMedium // first-party actions are lower risk but still mutable
		}
		c.addRef("tag", sev, line, "Action referenced by a mutable tag or branch",
			fmt.Sprintf("%s: pin to a full commit SHA (tag %q can be moved, as in the tj-actions and trivy-action incidents)", uses, ref))
	}
}

// checkInjection checks a script that is not run by a shell (the JavaScript
// of actions/github-script) for interpolated untrusted input.
func (c *ctx) checkInjection(script string, first int) {
	for i, l := range strings.Split(script, "\n") {
		if m := injectionOf(l); m != "" {
			c.add("script-injection", model.SevHigh, first+i, "Untrusted input interpolated into a script", m)
		}
	}
}

// checkRun checks a shell script whose first line is on line first.
func (c *ctx) checkRun(run string, first int, fl flags) {
	for i, l := range strings.Split(run, "\n") {
		ln := first + i
		t := strings.TrimSpace(l)
		switch pr := ghPRCheckout.MatchString(t); {
		case !fl.privileged || !pr && !(gitFetchCmd.MatchString(t) && (pullRef.MatchString(t) || headCheckout.MatchString(t))):
		case fl.fetchOnly && !pr:
			c.add("untrusted-checkout", model.SevHigh, ln, "Privileged trigger fetches untrusted pull-request code",
				"pull_request_target, workflow_run and issue_comment run with secrets. No git command of the job puts the code of the pull request into the work tree; "+
					"make sure that the job does not run it in another way, for example after git show or git archive (T-05, T-07): "+t)
		default:
			c.untrustedCheckout(ln, t, false, "")
		}
		if installCmd.MatchString(t) && !strings.Contains(t, "--ignore-scripts") {
			c.add("install-scripts", model.SevMedium, ln, "Package installation runs install-time scripts",
				t+" — add --ignore-scripts (or an allowlist) so that dependency lifecycle scripts cannot run in CI (T-05)")
		}
		if m := injectionOf(t); m != "" {
			c.add("script-injection", model.SevHigh, ln, "Untrusted input interpolated into a shell command", m)
		}
		if pipeToShell.MatchString(t) {
			c.add("pipe-to-shell", model.SevMedium, ln, "Remote script piped into a shell", t)
		}
		if strings.Contains(t, "pip install") && !strings.Contains(t, "--require-hashes") && !strings.Contains(t, "-r ") && !strings.Contains(t, "--upgrade pip") {
			c.add("unpinned-install", model.SevLow, ln, "pip install without a lockfile or hashes", t)
		}
	}
}

// auditGitLab checks a GitLab CI file: images and service images not pinned
// to a digest, included configuration that can change (a remote URL, a file
// of another project or a CI/CD component without a pinned commit) and the
// shell commands of the scripts. A finding about a reference carries
// ci.action_ref_type, so that policy rules on it apply as on GitHub.
func auditGitLab(dir, file string) ([]*model.Finding, error) {
	c := &ctx{file: rel(dir, file)}
	root, err := load(dir, file)
	if err != nil {
		return nil, err
	}
	// each node is visited once: anchors (".defaults: &d") are reported at
	// their definition, and nested aliases cannot multiply the work
	visited := map[*yaml.Node]bool{}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		n = deref(n)
		if n == nil || visited[n] {
			return
		}
		visited[n] = true
		if n.Kind != yaml.MappingNode {
			for _, x := range n.Content {
				walk(x)
			}
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			v := deref(n.Content[i+1])
			c.gitLabKey(n.Content[i].Value, v)
			walk(v)
		}
	}
	walk(root)
	return c.out, nil
}

// gitLabKey checks one key of a job or of the whole file.
func (c *ctx) gitLabKey(key string, v *yaml.Node) {
	switch key {
	case "image":
		c.gitLabImage(v, "CI image")
	case "services":
		for _, s := range items(v) {
			c.gitLabImage(s, "Service image")
		}
	case "include":
		c.gitLabInclude(v)
	case "script", "before_script", "after_script":
		scripts := items(v)
		if v != nil && v.Kind == yaml.ScalarNode {
			scripts = []*yaml.Node{v}
		}
		for _, s := range scripts {
			if s != nil && s.Kind == yaml.ScalarNode {
				c.checkRun(s.Value, scriptLine(s), flags{})
				c.checkGitLabInjection(s.Value, scriptLine(s))
			}
		}
	}
}

// gitLabImage reports an image (a name or a mapping with name) that is not
// pinned to a digest; an image named through a variable cannot be judged.
func (c *ctx) gitLabImage(n *yaml.Node, what string) {
	if n != nil && n.Kind == yaml.MappingNode {
		n = mapGet(n, "name")
	}
	if n == nil || n.Kind != yaml.ScalarNode || n.Value == "" || strings.Contains(n.Value, "$") || strings.Contains(n.Value, "@sha256:") {
		return
	}
	f := c.add("unpinned-image", model.SevMedium, n.Line, what+" not pinned to a digest",
		n.Value+": pin to a digest (image@sha256:...); a tag can be moved to another image")
	f.Evidence = map[string]any{"action_ref_type": "image"}
}

// gitLabInclude checks the entries of include (a string, a mapping or a
// list of them). Included configuration runs with the variables and the job
// token of this project: a remote URL can change at any time, and a file of
// another project or a CI/CD component is pinned only by a full commit SHA.
func (c *ctx) gitLabInclude(v *yaml.Node) {
	entries := items(v)
	if v != nil && v.Kind != yaml.SequenceNode {
		entries = []*yaml.Node{v}
	}
	for _, e := range entries {
		switch {
		case e == nil:
		case e.Kind == yaml.ScalarNode: // a local file, or a URL
			if strings.HasPrefix(e.Value, "https://") || strings.HasPrefix(e.Value, "http://") {
				c.add("remote-include", model.SevMedium, e.Line, "Remote CI configuration included", e.Value)
			}
		case e.Kind == yaml.MappingNode:
			if r := mapGet(e, "remote"); r != nil && r.Kind == yaml.ScalarNode {
				c.add("remote-include", model.SevMedium, r.Line, "Remote CI configuration included", r.Value)
			}
			if p := mapGet(e, "project"); p != nil && p.Kind == yaml.ScalarNode {
				ref := mapGet(e, "ref")
				switch {
				case ref == nil || ref.Kind != yaml.ScalarNode || ref.Value == "":
					f := c.add("unpinned-include", model.SevHigh, p.Line, "CI configuration of another project included without a ref",
						p.Value+": the default branch of that project is used, which can change at any time; set ref to a full commit SHA")
					f.Evidence = map[string]any{"action_ref_type": "none"}
				case !strings.Contains(ref.Value, "$") && !shaRef.MatchString(ref.Value):
					f := c.add("unpinned-include", model.SevHigh, ref.Line, "CI configuration of another project included by a mutable ref",
						fmt.Sprintf("%s: pin ref to a full commit SHA (ref %q can be moved)", p.Value, ref.Value))
					f.Evidence = map[string]any{"action_ref_type": "tag"}
				}
			}
			if cp := mapGet(e, "component"); cp != nil && cp.Kind == yaml.ScalarNode {
				c.gitLabComponent(cp)
			}
		}
	}
}

// gitLabComponent reports a CI/CD component that is not pinned to a full
// commit SHA (path@version); the components of GitLab itself
// (gitlab.com/components) are lower risk, as first-party actions on GitHub.
func (c *ctx) gitLabComponent(n *yaml.Node) {
	path, ver := n.Value, ""
	if at := strings.LastIndex(n.Value, "@"); at >= 0 {
		path, ver = n.Value[:at], n.Value[at+1:]
	}
	sev := model.SevHigh
	if strings.HasPrefix(path, "gitlab.com/components/") {
		sev = model.SevMedium
	}
	switch {
	case ver == "":
		f := c.add("unpinned-include", model.SevHigh, n.Line, "CI/CD component used without any version", n.Value)
		f.Evidence = map[string]any{"action_ref_type": "none"}
	case !strings.Contains(ver, "$") && !shaRef.MatchString(ver):
		f := c.add("unpinned-include", sev, n.Line, "CI/CD component referenced by a mutable version",
			fmt.Sprintf("%s: pin to a full commit SHA (version %q can be moved or resolve to a newer release)", n.Value, ver))
		f.Evidence = map[string]any{"action_ref_type": "tag"}
	}
}

// checkGitLabInjection reports a shell command that evaluates a GitLab CI
// variable chosen by the author of a commit or a merge request (eval, sh -c):
// the value then runs as shell code.
func (c *ctx) checkGitLabInjection(run string, first int) {
	for i, l := range strings.Split(run, "\n") {
		t := strings.TrimSpace(l)
		if !evalCmd.MatchString(t) {
			continue
		}
		if m := glUntrusted.FindString(t); m != "" {
			c.add("script-injection", model.SevHigh, first+i, "Untrusted CI variable evaluated as shell code",
				t+" — "+m+" is chosen by the author of the commit or merge request; pass it to the command as data instead of evaluating it")
		}
	}
}
