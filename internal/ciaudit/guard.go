package ciaudit

import (
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// ownPR and ownRun match a comparison that is true only for code of this repository,
// which people with write access put there, and not for a fork: the repository of the
// pull request or of the triggering run, or a triggering run that a push started. The
// name of a branch says nothing (a fork can have a "main"), and neither does
// "fork == false": GitHub evaluates a repository that was deleted as null, and
// null == false is true.
var (
	ownPR = regexp.MustCompile(`(?i)^(github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository|` +
		`github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name)$`)
	ownRun = regexp.MustCompile(`(?i)^(github\.event\.workflow_run\.head_repository\.full_name\s*==\s*github\.repository|` +
		`github\.repository\s*==\s*github\.event\.workflow_run\.head_repository\.full_name|` +
		`github\.event\.workflow_run\.event\s*==\s*'push'|'push'\s*==\s*github\.event\.workflow_run\.event)$`)
)

// The code of the pull request of the event and of the triggering run, as the whole
// value of an input of actions/checkout. Anything else is not taken for them: another
// number, a second reference, a name with a default.
var (
	eventPR = regexp.MustCompile(`^\$\{\{\s*(github\.event\.pull_request\.head\.(sha|ref|repo\.full_name)|github\.head_ref)\s*\}\}$|` +
		`^refs/pull/\$\{\{\s*github\.event\.(pull_request\.)?number\s*\}\}/(head|merge)$`)
	eventRun = regexp.MustCompile(`^\$\{\{\s*github\.event\.workflow_run\.(head_sha|head_branch|head_repository\.full_name)\s*\}\}$`)
)

// fork says which code of a fork can get into a job with a privileged trigger.
type fork struct {
	pr, run bool
	comment bool // the job can be started by issue_comment, which actions/checkout does not check
}

func (f fork) or(g fork) fork { return fork{f.pr || g.pr, f.run || g.run, f.comment || g.comment} }

// behind returns what is left behind the condition of a job or a step ("if:").
func (f fork) behind(cond *yaml.Node) fork {
	return fork{f.pr && !requires(cond, ownPR), f.run && !requires(cond, ownRun), f.comment}
}

// checkout returns the input of actions/checkout that names the code of a pull request
// or of the triggering run (line 0: none does), and whether no fork can have put this
// code there.
func (f fork) checkout(with *yaml.Node) (line int, what string, own bool) {
	for _, key := range []string{"ref", "repository"} {
		r := mapGet(with, key)
		if r == nil || !headCheckout.MatchString(r.Value) {
			continue
		}
		if !(eventPR.MatchString(r.Value) && !f.pr || eventRun.MatchString(r.Value) && !f.run) {
			return r.Line, r.Value, false
		}
		if line == 0 {
			line, what, own = r.Line, r.Value, true
		}
	}
	return line, what, own
}

// refusing are the first releases of actions/checkout, by major version, that take no
// code of a fork under pull_request_target and workflow_run. The tags of the major
// versions ("v4") have pointed to such a release since 20 July 2026.
var refusing = map[int]int{2: 8, 3: 7, 4: 4, 5: 1, 6: 1}

// refusingCommits are the commits of these releases: v2.8.0, v3.7.0, v4.4.0, v5.1.0,
// v6.1.0, v7.0.0 and v7.0.1.
var refusingCommits = map[string]bool{
	"0717577d45739eb3c851188b29f50ed6c0b2194e": true, "a37ce9120846195fa4ece8f58b268e6043cb2f26": true,
	"11d5960a326750d5838078e36cf38b85af677262": true, "fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09": true,
	"d23441a48e516b6c34aea4fa41551a30e30af803": true, "9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0": true,
	"3d3c42e5aac5ba805825da76410c181273ba90b1": true,
}

var releaseTag = regexp.MustCompile(`^v?(\d{1,4})(?:\.(\d{1,4})(?:\.\d{1,4})?)?$`)

func refusingTag(tag string) bool {
	m := releaseTag.FindStringSubmatch(tag)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	if major >= 7 {
		return true
	}
	first, ok := refusing[major]
	minor, err := strconv.Atoi(m[2])
	return ok && (err != nil || minor >= first)
}

// refusal says whether a use of actions/checkout refuses the code of a fork: for sure
// (medium: the workflow is wrong, but nothing of the fork is run), or only according
// to the comment behind a commit that is not known here (high). "" stands for no.
func (f fork) refusal(uses, with *yaml.Node) (severity string) {
	allow := mapGet(with, "allow-unsafe-pr-checkout")
	if f.comment || allow != nil && !strings.EqualFold(strings.TrimSpace(allow.Value), "false") {
		return ""
	}
	name, version, _ := strings.Cut(uses.Value, "@")
	comment, _, _ := strings.Cut(strings.TrimLeft(uses.LineComment, "# "), " ")
	switch {
	case !strings.EqualFold(name, "actions/checkout"):
		return ""
	case refusingTag(version), refusingCommits[strings.ToLower(version)]:
		return model.SevMedium
	case shaRef.MatchString(version) && refusingTag(comment):
		return model.SevHigh
	}
	return ""
}

// requires reports whether a condition is true only if a comparison is. Text around
// "${{ }}", also the line break at the end of a block ("if: |"), makes a condition a
// string, which is always true.
func requires(cond *yaml.Node, comparison *regexp.Regexp) bool {
	if cond == nil || cond.Kind != yaml.ScalarNode {
		return false
	}
	s := cond.Value
	if strings.Contains(s, "${{") {
		inner, ok := strings.CutPrefix(s, "${{")
		if s, ok = strings.CutSuffix(inner, "}}"); !ok || strings.Contains(s, "${{") || strings.Contains(s, "}}") || len(inner) == len(cond.Value) {
			return false
		}
	}
	return requiredIn(s, comparison)
}

// requiredIn looks for the comparison among the parts of a conjunction, but not in
// an alternative or a negation.
func requiredIn(expr string, comparison *regexp.Regexp) bool {
	parts, ok := conjuncts(expr)
	if !ok {
		return false
	}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if comparison.MatchString(p) {
			return true
		}
		if inner, ok := enclosed(p); ok && requiredIn(inner, comparison) {
			return true
		}
	}
	return false
}

// conjuncts splits an expression at every "&&" outside of parentheses and strings;
// not ok if there is an "||" or the parentheses do not match.
func conjuncts(s string) (parts []string, ok bool) {
	depth, start, quoted := 0, 0, false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\'':
			quoted = !quoted
		case quoted:
		case s[i] == '(':
			depth++
		case s[i] == ')':
			if depth--; depth < 0 {
				return nil, false
			}
		case depth == 0 && strings.HasPrefix(s[i:], "||"):
			return nil, false
		case depth == 0 && strings.HasPrefix(s[i:], "&&"):
			parts = append(parts, s[start:i])
			i++
			start = i + 1
		}
	}
	return append(parts, s[start:]), depth == 0 && !quoted
}

// enclosed returns what is between the parentheses around a whole expression.
func enclosed(s string) (string, bool) {
	if !strings.HasPrefix(s, "(") || !strings.HasSuffix(s, ")") {
		return "", false
	}
	inner := s[1 : len(s)-1]
	_, ok := conjuncts(strings.ReplaceAll(inner, "||", "&&")) // "(a) && (b)" is not enclosed
	return inner, ok
}
