// The settings of the project that name a registry: .npmrc, .yarnrc, .yarnrc.yml and
// pnpm-workspace.yaml

package npm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// settings are the registries that the files of the project set, by scope ("@acme",
// "" for all other packages). A package manager can download a package from there
// although the lockfile names the public registry or no address at all.
type settings struct {
	registries map[string][]model.Registry
	// replaced is the host of the addresses that npm replaces by the registry of the
	// settings: "" for none, "*" for every host. The other package managers use an
	// address as the lockfile has it.
	replaced string
	gaps     []string // why the registries are not known for certain
}

const npmHost = "registry.npmjs.org"

// addRegistries records for every entry of the lockfile the registries of the
// settings from which it is downloaded. Only the addresses of registries are read, so
// that no token of these files can get into a report.
func addRegistries(g *model.Graph, root, dir string) {
	if len(g.Nodes) < 2 { // only the project itself
		return
	}
	s := readSettings(root, dir, g.Inputs)
	g.Incomplete = append(g.Incomplete, s.gaps...)
	if len(s.registries) == 0 {
		return
	}
	for id, c := range g.Nodes {
		if id == g.Root || c.Ecosystem != model.NPM {
			continue
		}
		c.Copies = c.Entries()
		for i := range c.Copies {
			c.Copies[i].Registries = s.of(c, c.Copies[i])
		}
	}
}

// of returns the registries that replace the address of a lockfile entry.
func (s *settings) of(c *model.Component, e model.Copy) []model.Registry {
	switch {
	case e.Bundled:
		return nil // part of the file of another package
	case e.From == "":
		r := s.registries[c.Namespace]
		if c.Namespace == "" || len(r) == 0 {
			return s.registries[""]
		}
		if slices.ContainsFunc(r, func(r model.Registry) bool { return s.replaces(r.URL) }) {
			return slices.Concat(r, s.registries[""]) // npm replaces the address that this registry answers
		}
		return r
	case s.replaces(e.From):
		return s.registries[""] // npm does not look at the scope here
	}
	return nil
}

func (s *settings) replaces(address string) bool {
	host := hostOf(address)
	return host != "" && (s.replaced == "*" || s.replaced == host)
}

// hostOf returns the server of a web address, "" for any other text.
func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func (s *settings) set(scope, address, file string) {
	if address = strings.TrimSpace(address); address == "" {
		return
	}
	r := model.Registry{URL: strings.TrimRight(model.SourceURL(address, publicServer), "/"), SetIn: file}
	s.registries[scope] = []model.Registry{r}
}

// join adds the settings of another package manager.
func (s *settings) join(o *settings) {
	for scope, r := range o.registries {
		s.registries[scope] = append(s.registries[scope], r...)
	}
	s.gaps = append(s.gaps, o.gaps...)
}

// publicServer reports whether everybody can read a registry.
func publicServer(address string) bool {
	return slices.Contains([]string{"", npmHost, "registry.yarnpkg.com"}, hostOf(address))
}

// readSettings reads the settings of the package manager that uses the lockfile;
// without a lockfile those of all, because any of them can install the project.
func readSettings(root, dir string, inputs []string) *settings {
	locked := func(name string) bool { return slices.Contains(inputs, name) }
	switch {
	case locked("package-lock.json") || locked("npm-shrinkwrap.json"):
		return npmSettings(root, dir)
	case locked("pnpm-lock.yaml"):
		return pnpmSettings(root, dir)
	case locked("yarn.lock"):
		if b, _ := os.ReadFile(filepath.Join(dir, "yarn.lock")); strings.Contains(string(b), "__metadata:") {
			return yarnBerrySettings(root, dir)
		}
		return yarnClassicSettings(root, dir)
	}
	s := npmSettings(root, dir)
	for _, read := range []func(root, dir string) *settings{pnpmSettings, yarnClassicSettings, yarnBerrySettings} {
		s.join(read(root, dir))
	}
	for scope, r := range s.registries { // several of them read .npmrc
		s.registries[scope] = unique(r)
	}
	s.gaps = unique(s.gaps)
	return s
}

func unique[T comparable](in []T) []T {
	var out []T
	for _, x := range in {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func newSettings() *settings { return &settings{registries: map[string][]model.Registry{}} }

// read returns the text of a settings file, "" if there is none.
func (s *settings) read(root, dir, name string) string {
	file := filepath.Join(dir, name)
	err := boundary.Check(root, file)
	if err == nil {
		var b []byte
		if b, err = os.ReadFile(file); err == nil || errors.Is(err, fs.ErrNotExist) {
			return string(b)
		}
	}
	s.gap(name, "cannot be read (%v)", reason(err))
	return ""
}

// reason is the error without the path of the file on this computer.
func reason(err error) error {
	if p := (*fs.PathError)(nil); errors.As(err, &p) {
		return p.Err
	}
	return err
}

func (s *settings) gap(name, format string, a ...any) {
	s.gaps = append(s.gaps, name+" "+fmt.Sprintf(format, a...)+"; the registry of the packages is not known")
}

// npmSettings reads the .npmrc of the project; npm does not look at those above it.
func npmSettings(root, dir string) *settings {
	s := newSettings()
	s.replaced = npmHost
	other := s.npmrc(root, dir)
	if len(other) > 0 && len(s.registries[""]) == 0 { // the .npmrc of the project comes before the others
		s.gap(".npmrc", "names other settings (%s), which ssca does not follow", strings.Join(other, ", "))
	}
	return s
}

// npmrc reads the registries of .npmrc and returns the names of the settings in it
// that lead npm to other files.
func (s *settings) npmrc(root, dir string) (other []string) {
	variable := false
	for _, kv := range parseINI(s.read(root, dir, ".npmrc")) {
		switch k, v := kv[0], kv[1]; {
		case k == "registry":
			s.set("", v, ".npmrc")
		case strings.HasPrefix(k, "@") && strings.HasSuffix(k, ":registry"):
			s.set(strings.TrimSuffix(k, ":registry"), v, ".npmrc")
		case k == "replace-registry-host":
			s.replaced = replacedHost(v)
		case k == "userconfig" || k == "globalconfig" || k == "prefix":
			other = append(other, k)
		case strings.Contains(k, "${") && !strings.HasPrefix(k, "//"): // "//" begins the settings of a server
			variable = true
		}
	}
	if variable {
		s.gap(".npmrc", "has a setting whose name depends on a variable")
	}
	return other
}

// replacedHost reads the setting replace-registry-host of npm.
func replacedHost(v string) string {
	switch {
	case v == "" || v == "npmjs":
		return npmHost
	case v == "never":
		return ""
	case v == "always" || strings.Contains(v, "${"):
		return "*"
	}
	return v
}

var iniSection = regexp.MustCompile(`^\[[^\]]*\]\s*$`)

// parseINI returns the names and values before the first section, in the way of the
// parser of npm. The last value of a name counts.
func parseINI(text string) [][2]string {
	var out [][2]string
	for _, l := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if iniSection.MatchString(l) {
			return out // npm has no setting in a section
		}
		t := trimJS(l)
		if t == "" || t[0] == ';' || t[0] == '#' {
			continue
		}
		k, v, _ := strings.Cut(l, "=")
		out = append(out, [2]string{unquoteINI(k), unquoteINI(v)})
	}
	return out
}

// trimJS removes what String.prototype.trim of JavaScript removes, which is also a
// byte order mark.
func trimJS(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == '\ufeff' })
}

func unquoteINI(s string) string {
	s = trimJS(s)
	if n := len(s); n > 1 && s[0] == s[n-1] && (s[0] == '"' || s[0] == '\'') {
		if s[0] == '\'' {
			s = s[1 : n-1]
		}
		var v string
		if json.Unmarshal([]byte(s), &v) == nil {
			return v
		}
		return s
	}
	var b strings.Builder
	esc := false
	for _, r := range s {
		switch {
		case esc:
			if !strings.ContainsRune(`\;#`, r) {
				b.WriteByte('\\')
			}
			b.WriteRune(r)
			esc = false
		case r == ';' || r == '#':
			return trimJS(b.String())
		case r == '\\':
			esc = true
		default:
			b.WriteRune(r)
		}
	}
	return trimJS(b.String())
}

// pnpmSettings reads .npmrc and pnpm-workspace.yaml, which comes before it.
func pnpmSettings(root, dir string) *settings {
	const name = "pnpm-workspace.yaml"
	s := newSettings()
	s.npmrc(root, dir)
	s.replaced = "" // pnpm uses an address as the lockfile has it
	var ws struct {
		Registry   string            `yaml:"registry"` // since pnpm 11
		Registries map[string]string `yaml:"registries"`
	}
	if err := yaml.Unmarshal([]byte(s.read(root, dir, name)), &ws); err != nil {
		s.gap(name, "is not valid")
		return s
	}
	if ws.Registry != "" {
		s.set("", ws.Registry, name)
	}
	for k, v := range ws.Registries {
		if k == "default" {
			k = ""
		}
		s.set(k, v, name)
	}
	return s
}

// yarnBerrySettings reads .yarnrc.yml of the project and of the folders above it in
// the repository; the nearest file that sets a registry counts.
func yarnBerrySettings(root, dir string) *settings {
	const name = ".yarnrc.yml"
	s := newSettings()
	for _, d := range foldersUp(root, dir) {
		var rc struct {
			Server string `yaml:"npmRegistryServer"`
			Scopes map[string]struct {
				Server string `yaml:"npmRegistryServer"`
			} `yaml:"npmScopes"`
		}
		if err := yaml.Unmarshal([]byte(s.read(root, d, name)), &rc); err != nil {
			s.gap(name, "is not valid")
			continue
		}
		if rc.Server != "" && s.registries[""] == nil {
			s.set("", rc.Server, name)
		}
		for k, v := range rc.Scopes {
			if k = "@" + strings.TrimPrefix(k, "@"); v.Server != "" && s.registries[k] == nil {
				s.set(k, v.Server, name)
			}
		}
	}
	return s
}

// yarnClassicSettings reads the .npmrc and .yarnrc of the project and of the folders
// above it in the repository. Which of them wins depends on the setting, so all count.
func yarnClassicSettings(root, dir string) *settings {
	s := newSettings()
	add := func(file string, kvs [][2]string) {
		for _, kv := range kvs {
			scope, ok := strings.CutSuffix(kv[0], ":registry")
			if ok = ok && strings.HasPrefix(scope, "@"); !ok && kv[0] != "registry" {
				continue
			}
			if !ok {
				scope = ""
			}
			one := newSettings()
			one.set(scope, kv[1], file)
			s.join(one)
		}
	}
	for _, d := range foldersUp(root, dir) {
		add(".npmrc", parseINI(s.read(root, d, ".npmrc")))
		add(".yarnrc", parseYarnRC(s.read(root, d, ".yarnrc")))
	}
	return s
}

// yarnOption matches the options of the command line that .yarnrc can hold, for every
// command (--registry) or for one (--install.registry).
var yarnOption = regexp.MustCompile(`^--(?:[\w-]+\.)?registry$`)

// parseYarnRC reads the lines `name "value"` of .yarnrc, also with a colon.
func parseYarnRC(text string) [][2]string {
	var out [][2]string
	for _, l := range strings.Split(text, "\n") {
		l = trimJS(l)
		if l == "" || l[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(l, " ")
		if l[0] == '"' {
			k, v, ok = strings.Cut(l[1:], `"`)
		}
		if !ok {
			continue
		}
		k, v = strings.TrimSuffix(k, ":"), strings.Trim(strings.TrimSpace(strings.TrimPrefix(v, ":")), `"`)
		if yarnOption.MatchString(k) {
			k = "registry"
		}
		out = append(out, [2]string{k, v})
	}
	return out
}

// foldersUp returns dir and the folders above it that belong to the repository.
func foldersUp(root, dir string) []string {
	var out []string
	for d := dir; boundary.Check(root, d) == nil; d = filepath.Join(d, "..") {
		out = append(out, d)
		if abs, err := filepath.Abs(d); err != nil || abs == filepath.Dir(abs) {
			break
		}
	}
	return out
}
