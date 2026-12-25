// Package reach implements the optional reachability analysis at
// package level: starting from the import statements of the application, it
// follows the import statements found inside dependency archives. Archives
// are only read as data; no package code is executed.
package reach

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/npm"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/pypi"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// Status values.
const (
	Yes     = "yes"
	No      = "no"
	Unknown = "unknown"
)

// MaxArchive limits the size of a downloaded archive and of a source file.
const MaxArchive = 40 << 20

// maxConfig limits the size of a configuration file of the application: a
// larger one holds data.
const maxConfig = 2 << 20

var (
	jsReq     = regexp.MustCompile(`(?:require|import)\s*\(\s*['"]([^'"\s]+)['"]\s*\)`)
	jsImport  = regexp.MustCompile(`(?m)(?:^|[;\s])(?:import|export)\s[^'";]*?from\s*['"]([^'"\s]+)['"]|(?m)^\s*import\s*['"]([^'"\s]+)['"]`)
	jsDynamic = regexp.MustCompile(`(?:\brequire|\bimport)\s*\(\s*([^'"\x60)\s][^)]*)\)`)
	strLit    = regexp.MustCompile(`['"]([@A-Za-z0-9_][@A-Za-z0-9_./-]{1,80})['"]`)
	pyImport  = regexp.MustCompile(`(?m)^\s*import\s+([A-Za-z_][\w.]*(?:\s*(?:as\s+\w+)?\s*,\s*[A-Za-z_][\w.]*)*)`)
	pyFrom    = regexp.MustCompile(`(?m)^\s*from\s+([A-Za-z_][\w.]*)\s+import\b`)
	pyDynamic = regexp.MustCompile(`importlib\.import_module\(|__import__\(`)
)

// imports is what one code base imports.
type imports struct {
	names   map[string]bool // npm package names or Python top-level modules
	dynamic bool
	ok      bool
	files   int // source files of the code base that were read
	// unread lists source files and folders of the application that could not
	// be read; what they import is not known
	unread []string
}

func npmName(spec string) string {
	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "node:") {
		return ""
	}
	parts := strings.Split(spec, "/")
	if strings.HasPrefix(spec, "@") && len(parts) >= 2 {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

func scanJS(src []byte, into *imports) {
	for _, m := range jsReq.FindAllSubmatch(src, -1) {
		if n := npmName(string(m[1])); n != "" {
			into.names[n] = true
		}
	}
	for _, m := range jsImport.FindAllSubmatch(src, -1) {
		s := string(m[1])
		if s == "" {
			s = string(m[2])
		}
		if n := npmName(s); n != "" {
			into.names[n] = true
		}
	}
	for _, m := range jsDynamic.FindAllSubmatch(src, -1) {
		arg := string(m[1])
		// local files loaded through a computed path are not package imports
		if strings.Contains(arg, "__dirname") || strings.Contains(arg, "path.") || strings.Contains(arg, "./") ||
			strings.Contains(arg, "process.cwd") || strings.HasPrefix(arg, "require.resolve") {
			continue
		}
		into.dynamic = true
		break
	}
}

// scanStrings records quoted strings that may name a package or module, so
// that string-based loading in the application's own code (Django
// INSTALLED_APPS, plugin lists in configuration) is not missed.
func scanStrings(src []byte, into *imports, py bool) {
	for _, m := range strLit.FindAllSubmatch(src, -1) {
		s := string(m[1])
		if py {
			into.names[strings.Split(s, ".")[0]] = true
			continue
		}
		if n := npmName(s); n != "" {
			into.names[n] = true
		}
	}
}

func scanPy(src []byte, into *imports) {
	for _, m := range pyImport.FindAllSubmatch(src, -1) {
		for _, part := range strings.Split(string(m[1]), ",") {
			f := strings.Fields(part)
			if len(f) > 0 {
				into.names[strings.Split(f[0], ".")[0]] = true
			}
		}
	}
	for _, m := range pyFrom.FindAllSubmatch(src, -1) {
		into.names[strings.Split(string(m[1]), ".")[0]] = true
	}
	_ = pyDynamic // importlib with literal names is covered by scanStrings for the application
}

func isTestPath(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	for _, s := range []string{"/test/", "/tests/", "/__tests__/", "/spec/", "/example/", "/examples/", "/docs/", "/benchmark/", "/fixtures/"} {
		if strings.Contains("/"+l, s) {
			return true
		}
	}
	return strings.HasSuffix(l, ".test.js") || strings.HasSuffix(l, ".spec.js") || strings.HasSuffix(l, ".d.ts") ||
		strings.HasPrefix(filepath.Base(l), "test_")
}

// manifestFile lists dependency declarations, which name every dependency and
// therefore say nothing about use.
var manifestFile = map[string]bool{"package.json": true, "package-lock.json": true, "npm-shrinkwrap.json": true,
	"pnpm-lock.yaml": true, "yarn.lock": true, "pyproject.toml": true, "poetry.lock": true, "uv.lock": true,
	"Pipfile.lock": true, "tsconfig.json": true, ".pre-commit-config.yaml": true, "renovate.json": true}

// sourceFile and configFile list the extensions of the files of an application
// that say what it uses.
var (
	sourceFile = map[string][]string{model.NPM: {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue"}, model.PyPI: {".py"}}
	configFile = []string{".json", ".yml", ".yaml", ".cfg", ".ini", ".toml"}
)

// AppImports scans the project's own source files. Only source files of the
// ecosystem (not configuration files or tests) count as evidence: without any,
// the imports of the application are not known and the result is not ok, so
// that a directory holding only a manifest does not make every dependency
// unreachable.
func AppImports(dir, eco string) imports {
	im := imports{names: map[string]bool{}}
	dir = common.WalkRoot(dir)
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		rp, _ := filepath.Rel(dir, p)
		if p != dir && d != nil && common.SkipDir(d.Name()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err != nil {
			if !isTestPath(rp + "/x") {
				im.unread = append(im.unread, filepath.ToSlash(rp))
			}
			return nil
		}
		if d.IsDir() || isTestPath(rp) {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 && linksToOtherFolder(dir, p) || im.readFile(p, eco) != nil {
			im.unread = append(im.unread, filepath.ToSlash(rp))
		}
		return nil
	})
	im.ok = im.files > 0
	return im
}

// readFile scans a file of the application, if it is one that says what the
// application uses.
func (im *imports) readFile(p, eco string) error {
	ext := filepath.Ext(p)
	source := slices.Contains(sourceFile[eco], ext)
	if !source && (!slices.Contains(configFile, ext) || manifestFile[filepath.Base(p)]) {
		return nil
	}
	st, err := os.Stat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil // a link that points nowhere
	case err != nil:
		return err
	case st.IsDir():
		return nil // a link to a folder of the project
	case !st.Mode().IsRegular():
		return errors.New("not a regular file")
	case !source && st.Size() > maxConfig:
		return nil
	case st.Size() > MaxArchive:
		return errors.New("too large")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	scanStrings(b, im, eco == model.PyPI)
	if !source {
		return nil
	}
	im.files++
	if eco == model.PyPI {
		scanPy(b, im)
	} else {
		scanJS(b, im)
	}
	return nil
}

// linksToOtherFolder reports whether a link leads to a folder outside the
// project: the walk does not follow links, and only the folders of the project
// are read at their own place.
func linksToOtherFolder(dir, link string) bool {
	to, err := filepath.EvalSymlinks(link)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	if st, err := os.Stat(to); err != nil || !st.IsDir() {
		return false
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return true
	}
	rel, err := filepath.Rel(root, to)
	return err != nil || !filepath.IsLocal(rel)
}

// Analyzer computes reachability for a graph.
type Analyzer struct {
	Net *netx.Client
	Dir string
	// Stats
	Analysed, Failed int
	// NoSource lists the ecosystems for which no source file of the
	// application was found; their components are Unknown.
	NoSource []string
	// Unread lists, by ecosystem, the source files and folders of the
	// application that could not be read; the components that the analysis
	// did not reach are Unknown then, since these files may use them.
	Unread map[string][]string
}

// Result maps component purls to Yes, No or Unknown.
type Result map[string]string

// Run performs the analysis. Every component is analysed according to its own
// ecosystem, so that a project with several ecosystems (an npm front end next
// to a Python back end) is handled; ecosystems without an import scanner, and
// ecosystems without any source file of the application in Dir, are Unknown,
// as is a component that only a file that could not be read may use.
func (a *Analyzer) Run(ctx context.Context, g *model.Graph) Result {
	u := &usage{g: g, app: a.appImports(g)}
	res := Result{}
	var comps []*model.Component
	for _, c := range g.Components() {
		if u.app[c.Ecosystem].ok {
			comps = append(comps, c)
		} else {
			res[c.PURL] = Unknown
		}
	}
	u.packages = a.packages(ctx, comps)
	reached := u.reached()
	for _, c := range comps {
		switch {
		case reached[c.PURL]:
			res[c.PURL] = Yes
		case len(a.Unread[c.Ecosystem]) > 0:
			res[c.PURL] = Unknown
		default:
			res[c.PURL] = No
		}
	}
	return res
}

// appImports reads the source files of the application for each ecosystem of
// the graph that has an import scanner.
func (a *Analyzer) appImports(g *model.Graph) map[string]imports {
	app := map[string]imports{}
	a.Unread = map[string][]string{}
	for _, c := range g.Components() {
		if c.Ecosystem != model.NPM && c.Ecosystem != model.PyPI {
			continue
		}
		if _, ok := app[c.Ecosystem]; !ok {
			im := AppImports(a.Dir, c.Ecosystem)
			app[c.Ecosystem] = im
			if len(im.unread) > 0 {
				a.Unread[c.Ecosystem] = im.unread
			} else if !im.ok {
				a.NoSource = append(a.NoSource, c.Ecosystem)
			}
		}
	}
	sort.Strings(a.NoSource)
	return app
}

// packageCode is what the archive of a package says.
type packageCode struct {
	imports
	modules []string // Python: the top-level modules that it installs
}

// packages fetches and scans the archives in parallel.
func (a *Analyzer) packages(ctx context.Context, comps []*model.Component) map[string]packageCode {
	out := map[string]packageCode{}
	var mu sync.Mutex
	sem := make(chan struct{}, 12)
	var wg sync.WaitGroup
	for _, c := range comps {
		wg.Add(1)
		go func(c *model.Component) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var p packageCode
			switch c.Ecosystem {
			case model.NPM:
				p.imports = a.npmPackage(ctx, c)
			case model.PyPI:
				p.imports, p.modules = a.pyPackage(ctx, c)
			}
			mu.Lock()
			defer mu.Unlock()
			out[c.PURL] = p
			if p.ok {
				a.Analysed++
			} else {
				a.Failed++
			}
		}(c)
	}
	wg.Wait()
	return out
}

// usage says which package of the graph uses which.
type usage struct {
	g        *model.Graph
	app      map[string]imports // by ecosystem
	packages map[string]packageCode
}

// uses reports whether code with the imports im uses the package to. Code
// that loads modules dynamically may use any.
func (u *usage) uses(im imports, to string) bool {
	if im.dynamic {
		return true
	}
	c := u.g.Nodes[to]
	if c.Ecosystem == model.NPM {
		return im.names[c.FullName()]
	}
	mods := u.packages[to].modules
	if len(mods) == 0 {
		mods = []string{strings.ReplaceAll(c.Name, "-", "_")}
	}
	return slices.ContainsFunc(mods, func(m string) bool { return im.names[m] })
}

// reached walks the graph from the application along the packages that are
// used.
func (u *usage) reached() map[string]bool {
	reached := map[string]bool{}
	var q []string
	add := func(id string) {
		if !reached[id] {
			reached[id] = true
			q = append(q, id)
		}
	}
	for _, e := range u.g.Out[u.g.Root] {
		if c := u.g.Nodes[e.To]; c != nil && u.app[c.Ecosystem].ok && u.uses(u.app[c.Ecosystem], e.To) {
			add(e.To)
		}
	}
	for len(q) > 0 {
		p := u.packages[q[0]]
		deps := u.g.Out[q[0]]
		q = q[1:]
		for _, e := range deps {
			// code that could not be read: assume every child is used
			if !p.ok || u.uses(p.imports, e.To) {
				add(e.To)
			}
		}
	}
	return reached
}

// npmArchive returns the address of the archive of c on the public registry, ""
// if there is none. The address in the lockfile is used only if it is on the
// registry: the project could name a host of the internal network. A package
// that comes from another place is read from the registry if the lockfile has
// the hash of the archive there; otherwise its content is not known.
func (a *Analyzer) npmArchive(ctx context.Context, c *model.Component) string {
	for _, u := range []string{c.Resolved, strings.Replace(c.Resolved, "http://", "https://", 1)} {
		if npm.OnRegistry(u) {
			return u
		}
	}
	vd, err := npm.NewRegistry(a.Net).Version(ctx, c.FullName(), c.Version)
	if err != nil || c.Resolved != "" && !slices.Contains(strings.Fields(strings.Join(c.Integrity, " ")), vd.Dist.Integrity) {
		return ""
	}
	return vd.Dist.Tarball
}

func (a *Analyzer) npmPackage(ctx context.Context, c *model.Component) imports {
	im := imports{names: map[string]bool{}}
	url := a.npmArchive(ctx, c)
	if url == "" {
		return im
	}
	b, err := a.Net.Get(ctx, url, "application/octet-stream")
	if err != nil || len(b) > MaxArchive {
		return im
	}
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return im
	}
	// a damaged archive or a file that is too large hides imports: nothing can
	// be said about its children
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return im
		}
		name := h.Name
		ext := filepath.Ext(name)
		if h.Typeflag != tar.TypeReg || isTestPath(name) || !(ext == ".js" || ext == ".mjs" || ext == ".cjs") {
			continue
		}
		if h.Size > MaxArchive {
			return im
		}
		src, err := io.ReadAll(tr)
		if err != nil {
			return im
		}
		scanJS(src, &im)
	}
	im.ok = true
	return im
}

func (a *Analyzer) pyPackage(ctx context.Context, c *model.Component) (imports, []string) {
	im := imports{names: map[string]bool{}}
	sp, err := (&pypi.Client{Net: a.Net}).Simple(ctx, c.Name)
	if err != nil {
		return im, nil
	}
	var pick *pypi.SimpleFile
	for i, f := range sp.Files {
		if pypi.VersionFromFilename(sp.Name, f.Filename) != c.Version || !strings.HasSuffix(f.Filename, ".whl") {
			continue
		}
		if pick == nil || strings.Contains(f.Filename, "none-any") || strings.Contains(f.Filename, "manylinux") && strings.Contains(f.Filename, "x86_64") && !strings.Contains(pick.Filename, "none-any") {
			pick = &sp.Files[i]
		}
	}
	if pick == nil {
		return im, nil
	}
	b, err := a.Net.Get(ctx, pick.URL, "application/octet-stream")
	if err != nil || len(b) > MaxArchive {
		return im, nil
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return im, nil
	}
	top := map[string]bool{}
	damaged := false // a file that cannot be read hides imports
	for _, f := range zr.File {
		parts := strings.Split(f.Name, "/")
		if strings.HasSuffix(parts[0], ".dist-info") || strings.HasSuffix(parts[0], ".data") {
			continue
		}
		mod := strings.TrimSuffix(parts[0], ".py")
		if i := strings.Index(mod, "."); i > 0 { // compiled extension "x.cpython-312-...so"
			mod = mod[:i]
		}
		top[mod] = true
		if !strings.HasSuffix(f.Name, ".py") || isTestPath(f.Name) {
			continue
		}
		src, err := readZip(f)
		if err != nil {
			damaged = true
			continue
		}
		scanPy(src, &im)
	}
	var mods []string
	for m := range top {
		mods = append(mods, m)
	}
	im.ok = !damaged
	return im, mods
}

func readZip(f *zip.File) ([]byte, error) {
	if f.UncompressedSize64 > MaxArchive {
		return nil, errors.New("too large")
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}
