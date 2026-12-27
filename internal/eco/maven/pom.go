// Package maven is the Maven ecosystem plugin. Maven has no lockfile, so the
// graph is always resolved: the plugin builds the effective POM (parents,
// properties, BOM imports, profiles) and applies "nearest definition wins".
package maven

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// Central is the default remote repository.
var Central = "https://repo1.maven.org/maven2"

type props map[string]string

func (p *props) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	*p = props{}
	for {
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch x := t.(type) {
		case xml.StartElement:
			var v string
			if err := d.DecodeElement(&v, &x); err != nil {
				return err
			}
			(*p)[x.Name.Local] = strings.TrimSpace(v)
		case xml.EndElement:
			return nil
		}
	}
}

type exclusion struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
}

type pomDep struct {
	GroupID    string      `xml:"groupId"`
	ArtifactID string      `xml:"artifactId"`
	Version    string      `xml:"version"`
	Type       string      `xml:"type"`
	Classifier string      `xml:"classifier"`
	Scope      string      `xml:"scope"`
	Optional   string      `xml:"optional"`
	Exclusions []exclusion `xml:"exclusions>exclusion"`
}

func (d pomDep) key() string {
	t := d.Type
	if t == "" {
		t = "jar"
	}
	return d.GroupID + ":" + d.ArtifactID + ":" + t + ":" + d.Classifier
}

// jarTypes are the types whose artifact is a jar, with their classifier. Maven
// takes any other type for the file extension of the artifact.
var jarTypes = map[string]string{"": "", "jar": "", "ejb": "", "maven-plugin": "", "ejb-client": "client", "test-jar": "tests",
	"java-source": "sources", "javadoc": "javadoc"}

// variant tells the artifacts of one group and artifact ID apart as Maven does,
// by extension and classifier: "" for the plain jar, ":jar:tests" for its test
// classes. Maven chooses and manages the version of each of them on its own.
func (d pomDep) variant() string {
	ext, classifier := d.Type, d.Classifier
	if c, ok := jarTypes[d.Type]; ok {
		ext, classifier = "jar", or(d.Classifier, c)
	}
	if ext == "jar" && classifier == "" {
		return ""
	}
	return ":" + ext + ":" + classifier
}

type repository struct {
	URL      string `xml:"url"`
	Releases string `xml:"releases>enabled"`
}

// pomParts are the elements that a POM and its profiles have in common.
type pomParts struct {
	Properties           props    `xml:"properties"`
	Dependencies         []pomDep `xml:"dependencies>dependency"`
	DependencyManagement struct {
		Dependencies []pomDep `xml:"dependencies>dependency"`
	} `xml:"dependencyManagement"`
	Modules            []string     `xml:"modules>module"`
	Repositories       []repository `xml:"repositories>repository"`
	PluginRepositories []repository `xml:"pluginRepositories>pluginRepository"`
	// versions of what the build itself uses
	Plugins           []string `xml:"build>plugins>plugin>version"`
	PluginDeps        []string `xml:"build>plugins>plugin>dependencies>dependency>version"`
	ManagedPlugins    []string `xml:"build>pluginManagement>plugins>plugin>version"`
	ManagedPluginDeps []string `xml:"build>pluginManagement>plugins>plugin>dependencies>dependency>version"`
	Extensions        []string `xml:"build>extensions>extension>version"`
}

// POM is the subset of the Maven project model used by the suite.
type POM struct {
	XMLName xml.Name `xml:"project"`
	Parent  *struct {
		GroupID      string  `xml:"groupId"`
		ArtifactID   string  `xml:"artifactId"`
		Version      string  `xml:"version"`
		RelativePath *string `xml:"relativePath"`
	} `xml:"parent"`
	GroupID      string    `xml:"groupId"`
	ArtifactID   string    `xml:"artifactId"`
	Version      string    `xml:"version"`
	Packaging    string    `xml:"packaging"`
	Name         string    `xml:"name"`
	Organization string    `xml:"organization>name"`
	Developers   []string  `xml:"developers>developer>name"`
	Profiles     []profile `xml:"profiles>profile"`
	Licenses     []struct {
		Name string `xml:"name"`
	} `xml:"licenses>license"`
	pomParts
	Distribution struct {
		Relocation *struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
			Message    string `xml:"message"`
		} `xml:"relocation"`
	} `xml:"distributionManagement"`
	SCM struct {
		URL string `xml:"url"`
	} `xml:"scm"`
	URL string `xml:"url"`

	dir string // local directory for reactor modules
}

// Effective is the merged and interpolated model of a POM.
type Effective struct {
	GroupID, ArtifactID, Version string
	Packaging                    string
	Props                        map[string]string
	Managed                      []pomDep // dependencyManagement after BOM import
	Deps                         []pomDep
	Licenses                     []string
	Repos                        []string
	RepoDecls                    []model.Repository // Repos and the plugin repositories, with the POM that declares each
	SCM                          string
	Problems                     []string
	missing                      []error  // the parent POMs and BOMs behind Problems
	project                      bool     // of the project itself, not of a dependency
	choices                      []choice // the profiles of the POM and its parents that the report has to name
	open, assumed, inactive      []choice // those that change the dependencies, by kind
	unset                        []choice
	releases                     []string // of each of RepoDecls: "false" if it has none
	buildVersions                []string // of the plugins with their dependencies and of the extensions
	snapshots                    bool     // a parent POM or BOM of a repository, a plugin or an extension has a SNAPSHOT version
}

// problem records a parent POM or BOM that could not be read.
func (e *Effective) problem(what string, err error) {
	e.Problems = append(e.Problems, what+": "+err.Error())
	e.missing = append(e.missing, err)
}

func parsePOM(b []byte) (*POM, error) {
	var p POM
	dec := xml.NewDecoder(strings.NewReader(string(b)))
	dec.Strict = false
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

// Repo fetches and caches POMs and metadata from remote repositories.
type Repo struct {
	Net     *netx.Client
	URLs    []string
	root    string  // the repository of the project
	options options // of .mvn/maven.config

	mu    sync.Mutex
	poms  map[string]*pomResult
	effs  map[string]effResult
	local map[string]*POM   // reactor modules by g:a:v
	from  map[string]string // the repository that has the POM, by g:a:v
}

type pomResult struct {
	once sync.Once
	p    *POM
	err  error
}

type effResult struct {
	e   *Effective
	err error
}

// NewRepo creates a repository client for Maven Central.
func NewRepo(n *netx.Client) *Repo {
	return &Repo{Net: n, URLs: []string{Central}, poms: map[string]*pomResult{}, effs: map[string]effResult{}, local: map[string]*POM{}, from: map[string]string{}}
}

func gav(g, a, v string) string { return g + ":" + a + ":" + v }

// Fetch returns the raw POM of g:a:v.
func (r *Repo) Fetch(ctx context.Context, g, a, v string) (*POM, error) {
	k := gav(g, a, v)
	r.mu.Lock()
	if p, ok := r.local[k]; ok {
		r.mu.Unlock()
		return p, nil
	}
	res, ok := r.poms[k]
	if !ok {
		res = &pomResult{}
		r.poms[k] = res
	}
	r.mu.Unlock()
	res.once.Do(func() {
		path := strings.ReplaceAll(g, ".", "/") + "/" + a + "/" + v + "/" + a + "-" + v + ".pom"
		var lastErr error
		for _, base := range r.URLs {
			b, err := r.Net.Get(ctx, base+"/"+path, "application/xml")
			if err != nil {
				lastErr = err
				continue
			}
			r.mu.Lock()
			r.from[k] = base
			r.mu.Unlock()
			res.p, res.err = parsePOM(b)
			if res.err != nil {
				res.err = fmt.Errorf("%s: %w", k, res.err)
			}
			return
		}
		res.err = fmt.Errorf("POM %s: %w", k, lastErr)
	})
	return res.p, res.err
}

// RelocatedTo describes the relocation that the POM of g:a:v declares, for
// example "relocated to com.mysql:mysql-connector-j:8.0.33: MySQL Connector/J
// artifacts moved", or "" when the artifact has not moved.
func (r *Repo) RelocatedTo(ctx context.Context, g, a, v string) (string, error) {
	p, err := r.Fetch(ctx, g, a, v)
	if err != nil || p.Distribution.Relocation == nil {
		return "", err
	}
	rl := p.Distribution.Relocation
	to := gav(or(rl.GroupID, g), or(rl.ArtifactID, a), or(rl.Version, v))
	if to == gav(g, a, v) {
		return "", nil
	}
	if msg := strings.Join(strings.Fields(rl.Message), " "); msg != "" {
		to += ": " + msg
	}
	return "relocated to " + to, nil
}

// Dependencies returns the names (g:a) of the dependencies that a project
// gets with g:a:v: compile and runtime scope, not optional, as in the
// resolution. A parent POM or BOM that cannot be read is an error, because
// the list would lack the dependencies declared there.
func (r *Repo) Dependencies(ctx context.Context, g, a, v string) ([]string, error) {
	e, err := r.Effective(ctx, g, a, v)
	if err != nil {
		return nil, err
	}
	if len(e.missing) > 0 {
		for _, err := range e.missing {
			if !errors.Is(err, netx.ErrNotFound) {
				return nil, err
			}
		}
		return nil, e.missing[0]
	}
	var out []string
	for _, d := range e.Deps {
		if _, ok := transitiveScope(d); ok && !strings.Contains(d.GroupID+d.ArtifactID, "${") {
			out = append(out, d.GroupID+":"+d.ArtifactID)
		}
	}
	return out, nil
}

// Origin returns the repository from which Fetch read the POM of g:a:v, or ""
// when it was not fetched or no repository has it.
func (r *Repo) Origin(g, a, v string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.from[gav(g, a, v)]
}

// Versions lists the published versions of g:a from maven-metadata.xml.
func (r *Repo) Versions(ctx context.Context, g, a string) ([]string, error) {
	var md struct {
		Versions []string `xml:"versioning>versions>version"`
	}
	var lastErr error
	for _, base := range r.URLs {
		b, err := r.Net.Get(ctx, base+"/"+strings.ReplaceAll(g, ".", "/")+"/"+a+"/maven-metadata.xml", "application/xml")
		if err != nil {
			lastErr = err
			continue
		}
		if err := xml.Unmarshal(b, &md); err != nil {
			return nil, err
		}
		return md.Versions, nil
	}
	return nil, lastErr
}

var propRe = regexp.MustCompile(`\$\{([^}]+)\}`)

// Supplier returns the producer declared by the POM of a component or by its
// parents: the nearest <organization>, otherwise the nearest developer. The
// second result says that it is an organization. Unresolved "${...}" values
// are not names.
func (r *Repo) Supplier(ctx context.Context, g, a, v string) (string, bool) {
	var chain []*POM
	for i := 0; i < 16; i++ {
		p, err := r.Fetch(ctx, g, a, v)
		if err != nil {
			break
		}
		chain = append(chain, p)
		if p.Parent == nil {
			break
		}
		g, a, v = p.Parent.GroupID, p.Parent.ArtifactID, p.Parent.Version
	}
	usable := func(s string) bool { return s != "" && !strings.Contains(s, "${") }
	for _, p := range chain {
		if s := strings.Join(strings.Fields(p.Organization), " "); usable(s) {
			return s, true
		}
	}
	for _, p := range chain {
		for _, d := range p.Developers {
			if s := strings.Join(strings.Fields(d), " "); usable(s) {
				return s, false
			}
		}
	}
	return "", false
}

// JarSHA1 returns the SHA-1 that the repository publishes next to the jar of
// a component, or "" (no jar, for example a BOM, or the file is unavailable).
func (r *Repo) JarSHA1(ctx context.Context, g, a, v string) string {
	u := Central + "/" + strings.ReplaceAll(g, ".", "/") + "/" + a + "/" + v + "/" + a + "-" + v + ".jar.sha1"
	b, err := r.Net.Get(ctx, u, "")
	if err != nil {
		return ""
	}
	f := strings.Fields(string(b))
	if len(f) == 0 || len(f[0]) != 40 {
		return ""
	}
	h := strings.ToLower(f[0])
	if _, err := hex.DecodeString(h); err != nil {
		return ""
	}
	return h
}

func interpolate(s string, p map[string]string) string {
	for i := 0; i < 10 && strings.Contains(s, "${"); i++ {
		n := propRe.ReplaceAllStringFunc(s, func(m string) string {
			k := m[2 : len(m)-1]
			if v, ok := p[k]; ok {
				return v
			}
			return m
		})
		if n == s {
			break
		}
		s = n
	}
	return strings.TrimSpace(s)
}

// Effective computes the effective model of g:a:v (remote) or of a local POM.
func (r *Repo) Effective(ctx context.Context, g, a, v string) (*Effective, error) {
	return r.model(ctx, g, a, v, false)
}

// model computes the effective model of g:a:v. imported says that a POM of the
// project imports it as a BOM; the properties of .mvn/maven.config then replace
// those of the BOM.
func (r *Repo) model(ctx context.Context, g, a, v string, imported bool) (*Effective, error) {
	k := gav(g, a, v)
	if imported = imported && len(r.options.props) > 0; imported {
		k += " imported"
	}
	chain, _ := ctx.Value(chainKey{}).([]string)
	if slices.Contains(chain, k) {
		return nil, fmt.Errorf("the BOM imports or relocations form a cycle: %s", strings.Join(append(slices.Clone(chain), k), " -> "))
	}
	r.mu.Lock()
	res, ok := r.effs[k]
	r.mu.Unlock()
	if ok {
		return res.e, res.err
	}
	// Two goroutines may build the same model; the POMs are fetched once. One
	// that waited for the other could wait for ever when the POMs form a cycle.
	ctx = context.WithValue(ctx, chainKey{}, append(slices.Clone(chain), k))
	res.e, res.err = r.effective(ctx, g, a, v, imported)
	r.mu.Lock()
	defer r.mu.Unlock()
	if first, ok := r.effs[k]; ok {
		return first.e, first.err
	}
	r.effs[k] = res
	return res.e, res.err
}

// chainKey is the context key of the models (g:a:v) that are being built and
// need the current one.
type chainKey struct{}

func (r *Repo) effective(ctx context.Context, g, a, v string, imported bool) (*Effective, error) {
	p, err := r.Fetch(ctx, g, a, v)
	if err != nil {
		return nil, err
	}
	if rl := p.Distribution.Relocation; rl != nil {
		ng, na, nv := or(rl.GroupID, g), or(rl.ArtifactID, a), or(rl.Version, v)
		if gav(ng, na, nv) != gav(g, a, v) {
			return r.model(ctx, ng, na, nv, imported)
		}
	}
	return r.build(ctx, r.environment(p, imported), p)
}

// addLocal registers a module of the project, so that Fetch returns its local
// POM. Its coordinates may come from the parent or from properties.
func (r *Repo) addLocal(ctx context.Context, p *POM) error {
	e, err := r.raw(ctx, r.environment(p, false), p, 0)
	if err != nil {
		return err
	}
	k := gav(interpolate(e.GroupID, e.Props), interpolate(e.ArtifactID, e.Props), interpolate(e.Version, e.Props))
	r.mu.Lock()
	defer r.mu.Unlock()
	r.local[k] = p
	return nil
}

func (r *Repo) isLocal(d pomDep) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.local[gav(d.GroupID, d.ArtifactID, d.Version)] != nil
}

func or(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return b
}

// EffectiveLocal computes the effective model of a POM read from disk.
func (r *Repo) EffectiveLocal(ctx context.Context, p *POM) (*Effective, error) {
	return r.build(ctx, r.environment(p, false), p)
}

func (r *Repo) parentOf(ctx context.Context, p *POM) (*POM, error) {
	if p.Parent == nil {
		return nil, nil
	}
	pg, pa, pv := p.Parent.GroupID, p.Parent.ArtifactID, p.Parent.Version
	if p.dir != "" {
		rel := "../pom.xml"
		if p.Parent.RelativePath != nil {
			rel = *p.Parent.RelativePath
		}
		if rel != "" {
			path := filepath.Join(p.dir, rel)
			if st, err := os.Stat(path); err == nil && st.IsDir() {
				path = filepath.Join(path, "pom.xml")
			}
			if lp, err := ReadLocal(path); err == nil && lp.ArtifactID == pa {
				return lp, nil
			}
		}
	}
	return r.Fetch(ctx, pg, pa, pv)
}

// build computes the effective model: the parent chain is merged first with
// uninterpolated values, then the merged model is interpolated once with the
// final property set (a child property overrides the value used by inherited
// dependencyManagement, as in Maven), and finally BOMs are imported.
func (r *Repo) build(ctx context.Context, env *environment, p *POM) (*Effective, error) {
	e, err := r.raw(ctx, env, p, 0)
	if err != nil {
		return nil, err
	}
	return r.finalize(ctx, e), nil
}

func (r *Repo) raw(ctx context.Context, env *environment, p *POM, depth int) (*Effective, error) {
	if depth > 20 {
		return nil, fmt.Errorf("parent chain too deep")
	}
	e := &Effective{Props: map[string]string{}, project: env.project}
	maps.Copy(e.Props, env.system)
	if pp, err := r.parentOf(ctx, p); err != nil {
		e.problem("parent", err)
	} else if pp != nil {
		pe, err := r.raw(ctx, env, pp, depth+1)
		if err != nil {
			e.problem("parent", err)
		} else {
			for k, v := range pe.Props {
				e.Props[k] = v
			}
			e.Managed = append(e.Managed, pe.Managed...)
			e.Deps = append(e.Deps, pe.Deps...)
			e.Licenses = pe.Licenses
			e.Repos = pe.Repos
			e.RepoDecls = pe.RepoDecls
			e.SCM = pe.SCM
			e.GroupID, e.Version = pe.GroupID, pe.Version
			e.Problems = append(e.Problems, pe.Problems...)
			e.missing = append(e.missing, pe.missing...)
			e.releases, e.buildVersions = pe.releases, pe.buildVersions
			e.snapshots = pe.snapshots || pp.dir == "" && isSnapshot(p.Parent.Version)
			for _, c := range pe.choices {
				c.own = false
				e.choices = append(e.choices, c)
			}
		}
	}
	if p.Parent != nil {
		e.Props["project.parent.groupId"] = p.Parent.GroupID
		e.Props["project.parent.artifactId"] = p.Parent.ArtifactID
		e.Props["project.parent.version"] = p.Parent.Version
		e.Props["parent.version"] = p.Parent.Version
		e.GroupID = or(e.GroupID, p.Parent.GroupID)
		e.Version = or(e.Version, p.Parent.Version)
	}
	e.GroupID = or(p.GroupID, e.GroupID)
	e.ArtifactID = p.ArtifactID
	e.Version = or(p.Version, e.Version)
	e.Packaging = or(p.Packaging, "jar")
	if len(p.Licenses) > 0 {
		e.Licenses = nil
		for _, l := range p.Licenses {
			e.Licenses = append(e.Licenses, strings.TrimSpace(l.Name))
		}
	}
	if p.SCM.URL != "" {
		e.SCM = p.SCM.URL
	}
	self := gav(e.GroupID, e.ArtifactID, e.Version)
	active, choices := env.choose(p)
	for _, c := range choices {
		c.pom, c.own = self, true
		e.choices = append(e.choices, c)
	}
	parts := []*pomParts{&p.pomParts}
	for i := range active {
		parts = append(parts, &active[i].pomParts)
	}
	var managed, deps []pomDep
	for _, pt := range parts {
		maps.Copy(e.Props, pt.Properties)
		deps = append(deps, pt.Dependencies...)
		managed = append(managed, pt.DependencyManagement.Dependencies...)
	}
	maps.Copy(e.Props, env.props)
	for _, pt := range parts {
		e.addRepositories(pt, self)
	}
	for k, v := range map[string]string{
		"project.groupId": e.GroupID, "pom.groupId": e.GroupID, "groupId": e.GroupID,
		"project.artifactId": e.ArtifactID, "pom.artifactId": e.ArtifactID,
		"project.version": e.Version, "pom.version": e.Version, "version": e.Version,
	} {
		e.Props[k] = v
	}
	// child declarations override inherited ones with the same key; keys are
	// interpolated with the properties known so far only for matching. Of
	// several managed versions in one POM the first one counts, but the last one
	// as soon as Maven merges the list with that of a profile or a parent.
	managed = interpKeys(managed, e.Props)
	if len(e.Managed) > 0 || len(managed) > len(p.DependencyManagement.Dependencies) {
		managed = lastWins(managed)
	}
	e.Managed = mergeDeps(managed, e.Managed)
	e.Deps = mergeDeps(lastWins(interpKeys(deps, e.Props)), e.Deps)
	return e, nil
}

// addRepositories adds the repositories of a POM or of one of its profiles.
func (e *Effective) addRepositories(pt *pomParts, self string) {
	for _, rp := range pt.Repositories {
		e.Repos = append(e.Repos, strings.TrimSpace(rp.URL))
		e.RepoDecls = append(e.RepoDecls, model.Repository{URL: strings.TrimSpace(rp.URL), DeclaredIn: self})
		e.releases = append(e.releases, rp.Releases)
	}
	for _, rp := range pt.PluginRepositories {
		e.RepoDecls = append(e.RepoDecls, model.Repository{URL: strings.TrimSpace(rp.URL), Plugin: true, DeclaredIn: self})
		e.releases = append(e.releases, rp.Releases)
	}
	e.buildVersions = slices.Concat(e.buildVersions, pt.Plugins, pt.PluginDeps, pt.ManagedPlugins, pt.ManagedPluginDeps, pt.Extensions)
}

// lastWins keeps one of several declarations of a dependency in one POM (an
// active profile included) as Maven's model normaliser does: the last
// declaration wins and takes the position of the first.
func lastWins(ds []pomDep) []pomDep {
	at := map[string]int{}
	var out []pomDep
	for _, d := range ds {
		if i, ok := at[d.key()]; ok {
			out[i] = d
			continue
		}
		at[d.key()] = len(out)
		out = append(out, d)
	}
	return out
}

// interpKeys interpolates the coordinates (not the versions) so that merge
// keys are comparable across the parent chain.
func interpKeys(ds []pomDep, p map[string]string) []pomDep {
	out := make([]pomDep, len(ds))
	for i, d := range ds {
		d.GroupID = interpolate(d.GroupID, p)
		d.ArtifactID = interpolate(d.ArtifactID, p)
		out[i] = d
	}
	return out
}

func (r *Repo) finalize(ctx context.Context, e *Effective) *Effective {
	e.open, e.assumed, e.inactive = e.choicesOf(undecided), e.choicesOf(assumed), e.choicesOf(inactive)
	e.unset = e.choicesOf(unset)
	// the project's own coordinates may be properties ("CI-friendly"
	// versions: <version>${revision}</version>)
	e.GroupID = interpolate(e.GroupID, e.Props)
	e.ArtifactID = interpolate(e.ArtifactID, e.Props)
	e.Version = interpolate(e.Version, e.Props)
	for i := range e.RepoDecls {
		e.RepoDecls[i].URL = interpolate(e.RepoDecls[i].URL, e.Props)
		e.RepoDecls[i].DeclaredIn = interpolate(e.RepoDecls[i].DeclaredIn, e.Props)
		e.RepoDecls[i].SnapshotsOnly = interpolate(e.releases[i], e.Props) == "false"
	}
	for _, v := range e.buildVersions {
		v = interpolate(v, e.Props)
		e.snapshots = e.snapshots || Floating(v) || strings.Contains(v, "${")
	}
	for i := range e.Managed {
		interpDep(&e.Managed[i], e.Props)
	}
	for i := range e.Deps {
		interpDep(&e.Deps[i], e.Props)
	}
	e.Managed = r.withBOMs(ctx, e)
	e.manageDeps()
	return e
}

// withBOMs returns the managed dependencies with those of the imported BOMs.
// What the POM and its parents declare wins over every BOM, wherever the import
// stands; of several BOMs the earlier one wins.
func (r *Repo) withBOMs(ctx context.Context, e *Effective) []pomDep {
	var own, imported []pomDep
	for _, m := range e.Managed {
		if m.Scope != "import" || m.Type != "pom" {
			own = append(own, m)
			continue
		}
		e.snapshots = e.snapshots || Floating(m.Version) && !r.isLocal(m)
		be, err := r.model(ctx, m.GroupID, m.ArtifactID, m.Version, e.project)
		if err != nil {
			e.problem("BOM "+m.GroupID+":"+m.ArtifactID, err)
			continue
		}
		e.snapshots = e.snapshots || be.snapshots
		// what is missing in the BOM is missing here as well
		for _, p := range be.Problems {
			e.Problems = append(e.Problems, "BOM "+m.GroupID+":"+m.ArtifactID+": "+p)
		}
		e.open = append(e.open, be.open...)
		e.unset = append(e.unset, be.unset...)
		e.missing = append(e.missing, be.missing...)
		imported = append(imported, be.Managed...)
	}
	return mergeDeps(own, imported)
}

// manageDeps applies dependencyManagement to the direct dependencies.
func (e *Effective) manageDeps() {
	idx := map[string]pomDep{}
	for _, m := range e.Managed {
		if _, ok := idx[m.key()]; !ok {
			idx[m.key()] = m
		}
	}
	for i := range e.Deps {
		d := &e.Deps[i]
		m, ok := idx[d.key()]
		if !ok {
			continue
		}
		d.Version = cmp.Or(d.Version, m.Version)
		d.Scope = cmp.Or(d.Scope, m.Scope)
		if len(d.Exclusions) == 0 {
			d.Exclusions = m.Exclusions
		}
	}
}

// mergeDeps returns child entries followed by inherited entries whose key is
// not already declared by the child.
func mergeDeps(child, inherited []pomDep) []pomDep {
	seen := map[string]bool{}
	var out []pomDep
	for _, d := range child {
		if !seen[d.key()] {
			seen[d.key()] = true
			out = append(out, d)
		}
	}
	for _, d := range inherited {
		if !seen[d.key()] {
			seen[d.key()] = true
			out = append(out, d)
		}
	}
	return out
}

func interpDep(d *pomDep, p map[string]string) {
	d.GroupID = interpolate(d.GroupID, p)
	d.ArtifactID = interpolate(d.ArtifactID, p)
	d.Version = interpolate(d.Version, p)
	d.Scope = interpolate(d.Scope, p)
	d.Type = interpolate(d.Type, p)
	d.Classifier = interpolate(d.Classifier, p)
	d.Optional = interpolate(d.Optional, p)
}

// ReadLocal parses a pom.xml from disk.
func ReadLocal(path string) (*POM, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, err := parsePOM(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	p.dir = filepath.Dir(path)
	return p, nil
}
