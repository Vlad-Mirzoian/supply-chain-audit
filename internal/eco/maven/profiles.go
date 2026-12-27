// profiles of a POM: which of them a build uses

package maven

import (
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
)

type activation struct {
	ActiveByDefault string  `xml:"activeByDefault"`
	JDK             *string `xml:"jdk"`
	OS              *struct {
		Family  string `xml:"family"`
		Name    string `xml:"name"`
		Arch    string `xml:"arch"`
		Version string `xml:"version"`
	} `xml:"os"`
	Property *struct {
		Name  string `xml:"name"`
		Value string `xml:"value"`
	} `xml:"property"`
	File *struct {
		Exists  string `xml:"exists"`
		Missing string `xml:"missing"`
	} `xml:"file"`
}

type profile struct {
	ID         string     `xml:"id"`
	Activation activation `xml:"activation"`
	pomParts
}

// The build that ssca assumes: `mvn` without options on Linux x86-64 with the
// long-term support release of Java 25. What the project sets for every build in
// .mvn/maven.config holds as well.
const (
	assumedBuild = "Linux x86-64 and Java 25"
	javaVersion  = "25.0.1"
	javaHome     = "/java.home"
)

var systemProps = map[string]string{
	"java.version": javaVersion, "java.specification.version": "25", "java.vm.specification.version": "25", "java.class.version": "69.0",
	"os.name": "Linux", "os.arch": "amd64", "file.separator": "/", "path.separator": ":", "line.separator": "\n",
}

// setProps matches the properties that every build has, with a value that
// depends on the computer.
var setProps = regexp.MustCompile(`^(java\.(home|vendor|vendor\.version|vendor\.url|vm\.(name|vendor|version)|runtime\.(name|version)|io\.tmpdir|class\.path|library\.path)|user\.(name|home|dir|language)|os\.version|maven\.(version|home|build\.version|conf|multiModuleProjectDirectory)|file\.encoding|native\.encoding|sun\.(arch\.data\.model|jnu\.encoding))$`)

// answer is the result of a condition; one that depends on the computer or on
// its environment variables is unknown.
type answer int

const (
	no answer = iota
	unknown
	yes
)

func when(b bool) answer {
	if b {
		return yes
	}
	return no
}

func (a answer) not() answer { return yes - a }

// options are the profiles (-P) and properties (-D) of .mvn/maven.config, and the
// properties of .mvn/jvm.config, which do not replace those of a POM.
type options struct {
	on, off []string
	props   map[string]string
	jvm     map[string]string
	files   []string // settings and POMs that the options name (-s, -gs, -f)
	unknown []string // arguments that are no option of Maven, or lack the value
}

// readOptions reads the options of a build in dir: those in the nearest folder
// .mvn, in dir itself or above it in the repository. skipped says what is not
// known because a file cannot be read or has settings that ssca does not follow.
func readOptions(root, dir string) (o options, skipped []string) {
	d := dir
	for {
		if st, err := os.Stat(filepath.Join(d, ".mvn")); err == nil && st.IsDir() {
			break
		}
		up := filepath.Dir(d)
		if up == d || boundary.Check(root, up) != nil {
			return options{}, nil
		}
		d = up
	}
	read := func(name string) string {
		text, err := readInside(root, filepath.Join(d, filepath.FromSlash(name)))
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v; the profiles and properties that it sets are not known", name, err))
		}
		return text
	}
	jvm := read(".mvn/jvm.config")
	o = parseOptions(read(".mvn/maven.config"), "true")
	o.jvm = parseOptions(jvm, "").props
	if len(o.unknown) > 0 {
		skipped = append(skipped, fmt.Sprintf(".mvn/maven.config: ssca does not know %s; the profiles and properties that it sets are not known", common.List(o.unknown)))
	}
	for _, f := range o.files {
		file := f
		if !filepath.IsAbs(file) {
			file = filepath.Join(d, file)
		}
		if text, err := readInside(root, file); err == nil && harmless(text) {
			continue
		}
		skipped = append(skipped, fmt.Sprintf(".mvn/maven.config uses %s for every build, which ssca does not follow: its profiles, mirrors or modules are not known", f))
	}
	return o, skipped
}

// harmless reports whether a settings.xml has only elements that do not change
// what a build installs.
func harmless(text string) bool {
	var settings struct {
		XMLName  xml.Name
		Elements []struct {
			XMLName xml.Name
		} `xml:",any"`
	}
	if xml.Unmarshal([]byte(text), &settings) != nil || settings.XMLName.Local != "settings" {
		return false
	}
	for _, e := range settings.Elements {
		if !slices.Contains([]string{"servers", "offline", "interactiveMode"}, e.XMLName.Local) {
			return false
		}
	}
	return true
}

// readInside reads a file of the repository, "" if there is none.
func readInside(root, file string) (string, error) {
	if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err := boundary.Check(root, file); err != nil {
		return "", err
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", errors.New("it cannot be read")
	}
	return string(b), nil
}

// parseOptions reads a file with options; plain is the value of a property
// without one (-Dx).
func parseOptions(text, plain string) options {
	args := splitOptions(text)
	o := options{props: map[string]string{}}
	for i := 0; i < len(args); i++ {
		opt, v, ok := cutOption(args[i])
		if ok && opt.value != noValue && v == "" && i+1 < len(args) {
			if _, _, next := cutOption(args[i+1]); !next {
				i++
				v = args[i]
			}
		}
		if n := len(v) - 1; n > 0 && v[0] == '"' && strings.IndexByte(v[1:], '"') == n-1 {
			v = v[1:n]
		}
		if !ok || opt.value == needsValue && v == "" {
			arg, _, _ := strings.Cut(args[i], "=") // a value can be a password
			o.unknown = append(o.unknown, strconv.Quote(arg))
			continue
		}
		switch opt.long {
		case "activate-profiles":
			for _, id := range strings.Split(v, ",") {
				switch id = strings.TrimSpace(id); {
				case id == "":
				case id[0] == '-' || id[0] == '!':
					o.off = append(o.off, id[1:])
				default:
					o.on = append(o.on, strings.TrimPrefix(id, "+"))
				}
			}
		case "define":
			name, val, ok := strings.Cut(v, "=")
			if !ok {
				val = plain
			}
			o.props[strings.TrimSpace(name)] = val
		case "settings", "global-settings", "project-settings", "file":
			o.files = append(o.files, v)
		}
	}
	return o
}

// splitOptions returns the arguments of a file with options. Maven 3.9 takes
// every line for one argument, earlier releases split the lines at white space.
func splitOptions(text string) []string {
	var args []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		if n := len(line) - 1; n > 0 && line[0] == line[n] && (line[0] == '"' || line[0] == '\'') {
			line = line[1:n]
		}
		whole, value := !strings.HasPrefix(line, "-"), false // the line, the next field is a value
		for i, f := range strings.Fields(line) {
			if i > 0 && (whole || value || f[0] != '-') {
				args[len(args)-1] += " " + f
				value = false
				continue
			}
			args = append(args, f)
			opt, v, _ := cutOption(f)
			value = opt.value != noValue && v == ""
		}
	}
	return args
}

type needs int

const (
	noValue needs = iota
	mayHaveValue
	needsValue
)

type option struct {
	short, long string
	value       needs
}

// mavenOptions are the options of Maven 3.9 and 4.
var mavenOptions = func() (all []option) {
	for value, names := range map[needs]string{
		noValue: "h/help o/offline v/version q/quiet X/debug X/verbose e/errors N/non-recursive U/update-snapshots B/batch-mode nsu/no-snapshot-updates C/strict-checksums c/lax-checksums " +
			"ff/fail-fast fae/fail-at-end fn/fail-never am/also-make amd/also-make-dependents V/show-version ntp/no-transfer-progress itr/ignore-transitive-repositories " +
			"npr/no-plugin-registry cpu/check-plugin-updates up/update-plugins npu/no-plugin-updates llr/legacy-local-repository /raw-streams /non-interactive /force-interactive",
		mayHaveValue: "emp/encrypt-master-password ep/encrypt-password /color canf/cache-artifact-not-found sadp/strict-artifact-descriptor-policy",
		needsValue: "f/file D/define P/activate-profiles s/settings gs/global-settings ps/project-settings t/toolchains gt/global-toolchains " +
			"rf/resume-from pl/projects l/log-file T/threads b/builder fos/fail-on-severity",
	} {
		for _, n := range strings.Fields(names) {
			short, long, _ := strings.Cut(n, "/")
			all = append(all, option{short, long, value})
		}
	}
	return all
}()

// cutOption splits "-Pvalue", "-P value", "-P=value" and
// "--activate-profiles=value". Maven 4 takes a long name that is cut short as
// well. It returns false for what is no option.
func cutOption(arg string) (option, string, bool) {
	name, value, _ := strings.Cut(arg, "=")
	name, rest, _ := strings.Cut(name, " ")
	if rest != "" { // "-P value", or a value with "="
		_, value, _ = strings.Cut(arg, " ")
	}
	long, isLong := strings.CutPrefix(name, "--")
	short, isShort := strings.CutPrefix(name, "-")
	for _, o := range mavenOptions {
		if isShort && !isLong && (short == o.short || short == o.long) && short != "" || isLong && long == o.long {
			return o, strings.TrimSpace(value), value == "" || o.value != noValue
		}
	}
	var found []option
	for _, o := range mavenOptions {
		switch {
		case isLong && len(long) > 1 && strings.HasPrefix(o.long, long):
			found = append(found, o)
		case isShort && !isLong && len(short) > 1 && short[:1] == o.short && o.value != noValue:
			return o, strings.TrimSpace(arg[2:]), true
		}
	}
	if len(found) != 1 {
		return option{}, "", false
	}
	return found[0], strings.TrimSpace(value), value == "" || found[0].value != noValue
}

// environment is what the profiles of a POM and of its parents depend on.
type environment struct {
	project bool // a POM of the project or a BOM that it imports, not one of a dependency
	options
	system map[string]string // properties that the POMs override
	dir    string            // folder of the module, "" for a POM of a repository
	root   string
	unset  []string // variables of the last condition that count as not set
}

// environment returns that of the model of p. -P and the folder count for the
// modules of the project. -D replaces the properties of their POMs and of the
// BOMs that they import; in a dependency it only adds to them.
func (r *Repo) environment(p *POM, imported bool) *environment {
	packaging := or(p.Packaging, "jar")
	switch {
	case p.dir != "":
		env := &environment{project: true, options: r.options, system: r.options.jvm, dir: p.dir, root: r.root}
		env.props = with(r.options.props, "packaging", packaging)
		return env
	case imported:
		return &environment{project: true, options: options{props: with(r.options.props, "packaging", packaging)}, system: r.options.jvm}
	}
	system := maps.Clone(r.options.jvm)
	if system == nil {
		system = map[string]string{}
	}
	maps.Copy(system, r.options.props)
	return &environment{options: options{props: map[string]string{"packaging": packaging}}, system: system}
}

func with(m map[string]string, k, v string) map[string]string {
	out := map[string]string{k: v}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// usualVariables are variables of the environment that many computers and CI
// systems set. Another one in the POM of a dependency (HUDI_QUIETER_LOGGING) is a
// switch for the developers of that dependency, and counts as not set; a note
// names the profile.
var usualVariables = regexp.MustCompile(`(?i)^env\.(CI|HOME|PATH|USER(NAME|PROFILE)?|LOGNAME|SHELL|LANG|TERM|TMPDIR|TEMP|TMP|PWD|HOSTNAME|DISPLAY|JAVA_.*|JDK_.*|M2.*|MAVEN_.*|MVN_.*|CI_.*|GITHUB_.*|GITLAB_.*|RUNNER_.*|JENKINS_.*|BUILD_.*|JOB_.*|TRAVIS.*|CIRCLE.*|APPVEYOR.*|TF_BUILD|TEAMCITY_.*|BITBUCKET_.*|BUILDKITE.*|CODEBUILD_.*)$`)

// lookup returns a property of the build: whether it has a value and, unless
// that depends on the computer (known), the value.
func (env *environment) lookup(name string) (v string, set answer, known bool) {
	for _, m := range []map[string]string{env.props, env.system, systemProps} {
		if v, ok := m[name]; ok {
			return v, when(v != ""), true
		}
	}
	switch {
	case strings.HasPrefix(name, "env.") && (env.project || usualVariables.MatchString(name)):
		return "", unknown, false
	case strings.HasPrefix(name, "env."):
		env.unset = append(env.unset, name)
	case setProps.MatchString(name):
		return "", yes, false
	}
	return "", no, true
}

// expand replaces the properties in a condition. One without a value stays as
// it is; the second result is false if a value is not known.
func (env *environment) expand(s string, own props) (string, bool) {
	ok := true
	s = propRe.ReplaceAllStringFunc(s, func(m string) string {
		name := m[2 : len(m)-1]
		if v, found := own[name]; found {
			return v
		}
		v, set, known := env.lookup(name)
		switch {
		case !known:
			ok = false
		case set == yes:
			return v
		}
		return m
	})
	return strings.TrimSpace(s), ok
}

// choice is a profile that the build uses or not for a reason that the reader of
// the report has to know.
type choice struct {
	id, pom string // the profile and its POM
	kind    choiceKind
	active  bool
	why     string    // condition that cannot be decided
	brings  []profile // the profiles that depend on the decision
	own     bool      // of the POM itself, not of a parent
}

type choiceKind int

const (
	undecided choiceKind = iota // the condition depends on the computer
	assumed                     // decided by the Java version or operating system
	inactive                    // needs an option (-P or -D)
	unset                       // of a dependency, needs an unusual variable of the environment
)

// choose returns the profiles of p that the build uses. As in Maven, all
// conditions of a profile must hold, and the profiles that are active by default
// are used only if no other one of the same POM is.
func (env *environment) choose(p *POM) (active []profile, choices []choice) {
	var byDefault []profile
	others := false
	for _, pr := range p.Profiles {
		id := strings.TrimSpace(pr.ID)
		if slices.Contains(env.off, id) {
			continue
		}
		env.unset = nil
		is, why := env.holds(&pr.Activation, p.Properties)
		if slices.Contains(env.on, id) {
			is = yes
		}
		c := choice{id: id, active: is == yes, why: why, brings: []profile{pr}, kind: inactive}
		switch {
		case is == yes:
			others = true
			active = append(active, pr)
		case is == no && strings.TrimSpace(pr.Activation.ActiveByDefault) == "true":
			byDefault = append(byDefault, pr)
			continue
		case is == unknown:
			c.kind = undecided
		}
		if is != unknown && len(env.unset) > 0 {
			c.kind, c.why = unset, strings.Join(env.unset, ", ")
		} else if is != unknown && (pr.Activation.JDK != nil || pr.Activation.OS != nil) && !slices.Contains(env.on, id) {
			c.kind = assumed
		}
		if c.kind != inactive || !c.active {
			choices = append(choices, c)
		}
	}
	for i := range choices {
		// it switches off those or would do so
		if c := choices[i]; !others && (c.kind == undecided || c.kind == unset) || c.kind == unset && c.active {
			choices[i].brings = append(choices[i].brings, byDefault...)
		}
	}
	if others {
		for _, pr := range byDefault {
			choices = append(choices, choice{id: strings.TrimSpace(pr.ID), kind: inactive, brings: []profile{pr}})
		}
		return active, choices
	}
	return byDefault, choices
}

// holds decides about the conditions of a profile, without activeByDefault. why
// names those that are unknown.
func (env *environment) holds(a *activation, own props) (is answer, why string) {
	type condition struct {
		what string
		is   answer
	}
	var all []condition
	if a.JDK != nil {
		all = append(all, condition{"jdk " + *a.JDK, env.jdk(*a.JDK, own)})
	}
	if o := a.OS; o != nil {
		all = append(all, condition{"os version " + o.Version, min(env.os(o.Family, own, func(s string) bool { return s == "unix" || strings.Contains("linux", s) }),
			env.os(o.Name, own, func(s string) bool { return s == "linux" }), env.os(o.Arch, own, func(s string) bool { return s == "amd64" }),
			when(o.Family+o.Name+o.Arch+o.Version != ""), max(unknown, when(o.Version == "")))})
	}
	if p := a.Property; p != nil {
		all = append(all, condition{strings.TrimSpace("property " + strings.TrimSpace(p.Name) + " " + strings.TrimSpace(p.Value)), env.property(p.Name, p.Value, own)})
	}
	if f := a.File; f != nil {
		all = append(all, condition{"file " + strings.TrimSpace(or(f.Exists, f.Missing)), env.file(f.Exists, f.Missing, own)})
	}
	if len(all) == 0 {
		return no, ""
	}
	is = yes
	var open []string
	for _, c := range all {
		if is = min(is, c.is); c.is == unknown {
			open = append(open, c.what)
		}
	}
	return is, strings.Join(open, ", ")
}

// os compares one property of the operating system, which can begin with "!".
func (env *environment) os(want string, own props, equal func(string) bool) answer {
	if want = strings.TrimSpace(want); want == "" {
		return yes
	}
	want, ok := env.expand(want, own)
	if !ok {
		return unknown
	}
	want, not := strings.CutPrefix(strings.ToLower(want), "!")
	return when(equal(want) != not)
}

// property is the condition on a property: that it has a value ("!name": that
// it has none) or that it has this one ("!value": another one or none).
func (env *environment) property(name, want string, own props) answer {
	name, ok := env.expand(name, own)
	want, ok2 := env.expand(want, own)
	if !ok || !ok2 {
		return unknown
	}
	name, not := strings.CutPrefix(name, "!")
	if name == "" {
		return no
	}
	v, set, known := env.lookup(name)
	if want == "" {
		if not {
			return set.not()
		}
		return set
	}
	want, not = strings.CutPrefix(want, "!")
	if set != no && !known {
		return unknown
	}
	return when((v == want) != not)
}

// oldJavaFiles are parts of Java 8 and earlier that Java 25 does not have.
var oldJavaFiles = []string{"tools.jar", "rt.jar", "jfxrt.jar", "classes.jar", "jce.jar", "jsse.jar", "dt.jar", "sa-jdi.jar"}

// file is the condition that a file exists or is missing. A file outside of the
// repository is unknown.
func (env *environment) file(exists, missing string, own props) answer {
	f, not := strings.TrimSpace(exists), false
	if f == "" {
		f, not = strings.TrimSpace(missing), true
	}
	if f == "" || env.dir == "" && strings.Contains(f, "${basedir}") {
		return no
	}
	if env.dir != "" {
		f = strings.NewReplacer("${basedir}", env.dir, "${project.basedir}", env.dir).Replace(f)
	}
	f = strings.ReplaceAll(f, "${java.home}", javaHome)
	f, ok := env.expand(f, own)
	if rest, inJava := strings.CutPrefix(f, javaHome+"/"); inJava && slices.Contains(oldJavaFiles, path.Base(filepath.ToSlash(rest))) {
		return when(not)
	}
	if !ok {
		return unknown
	}
	if !strings.HasPrefix(f, "/") && !filepath.IsAbs(f) {
		if env.dir == "" {
			return no
		}
		f = filepath.Join(env.dir, f)
	}
	if env.dir == "" || boundary.Check(env.root, f) != nil {
		return unknown
	}
	_, err := os.Stat(f)
	return when((err == nil) != not)
}

// jdk compares the Java version with a range or, as text, with its beginning.
func (env *environment) jdk(want string, own props) answer {
	want, ok := env.expand(want, own)
	if !ok {
		return unknown
	}
	if rest, not := strings.CutPrefix(want, "!"); not {
		return when(!strings.HasPrefix(javaVersion, rest))
	}
	if want == "" || want[0] != '[' && want[0] != '(' {
		return when(strings.HasPrefix(javaVersion, want))
	}
	type bound struct {
		v      string
		closed bool
	}
	var bs []bound
	for _, t := range strings.Split(strings.TrimRight(want, ","), ",") {
		switch {
		case t == "":
			bs = append(bs, bound{})
		case strings.ContainsRune("[(", rune(t[0])):
			bs = append(bs, bound{strings.TrimSpace(t[1:]), t[0] == '['})
		case strings.ContainsRune("])", rune(t[len(t)-1])):
			bs = append(bs, bound{strings.TrimSpace(t[:len(t)-1]), t[len(t)-1] == ']'})
		}
	}
	// compare returns the order of the Java version and a bound; a bound that
	// is not included lies beyond its version
	compare := func(b bound, beyond int) (int, bool) {
		if b.v == "" {
			return -beyond, true
		}
		have, limit := strings.Split(javaVersion, "."), append(strings.Split(b.v, "."), "0", "0")
		for i := range 3 {
			x, _ := strconv.Atoi(have[i])
			y, err := strconv.Atoi(limit[i])
			if err != nil {
				return 0, false
			}
			if x != y {
				return x - y, true
			}
		}
		if !b.closed {
			return beyond, true
		}
		return 0, true
	}
	low, ok := compare(bs[0], -1)
	if !ok || low < 0 {
		return no
	}
	if low == 0 || len(bs) == 1 {
		return yes
	}
	high, ok := compare(bs[1], 1)
	return when(ok && high <= 0)
}

// choicesOf returns the choices of a kind that change the dependencies.
func (e *Effective) choicesOf(kind choiceKind) []choice {
	if len(e.choices) == 0 {
		return nil
	}
	used := e.usedProperties()
	var out []choice
	for _, c := range e.choices {
		if c.kind == kind && slices.ContainsFunc(c.brings, func(pr profile) bool { return e.matters(&pr, c.own, used) }) {
			c.pom = interpolate(c.pom, e.Props)
			out = append(out, c)
		}
	}
	return out
}

func (e *Effective) matters(pr *profile, own bool, used map[string]bool) bool {
	for k := range pr.Properties {
		if used[k] {
			return true
		}
	}
	return len(pr.DependencyManagement.Dependencies) > 0 || e.project && (own && len(pr.Modules) > 0 || len(pr.Repositories)+len(pr.PluginRepositories) > 0) ||
		slices.ContainsFunc(pr.Dependencies, func(d pomDep) bool {
			if !e.project {
				_, ok := transitiveScope(d)
				return ok
			}
			return d.Scope != "system"
		})
}

// usedProperties are the properties that the declared dependencies and
// repositories use, directly or in the value of another property. It has to run
// before the properties are replaced.
func (e *Effective) usedProperties() map[string]bool {
	used := map[string]bool{}
	var visit func(s string)
	visit = func(s string) {
		for _, m := range propRe.FindAllStringSubmatch(s, -1) {
			if !used[m[1]] {
				used[m[1]] = true
				visit(e.Props[m[1]])
			}
		}
	}
	for _, d := range slices.Concat(e.Deps, e.Managed) {
		visit(strings.Join([]string{d.GroupID, d.ArtifactID, d.Version, d.Scope, d.Type, d.Classifier, d.Optional}, " "))
	}
	for _, r := range e.RepoDecls {
		visit(r.URL)
	}
	visit(e.GroupID + e.Version)
	return used
}

func (c choice) String() string { return fmt.Sprintf("%q of %s", c.id, c.pom) }

// unsetText names the variables that decided about the profile.
func (c choice) unsetText() string { return fmt.Sprintf("%s (%s)", c, c.why) }

// undecidedText says that the dependencies depend on the computer.
func (c choice) undecidedText() string {
	return fmt.Sprintf("profile %s changes the dependencies, and whether a build uses it depends on the computer (%s)", c, c.why)
}
