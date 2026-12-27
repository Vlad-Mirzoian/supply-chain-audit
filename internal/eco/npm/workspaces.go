package npm

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/boundary"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/common"
)

// readMembers reads the package.json of the workspace members (the "workspaces"
// field of npm and yarn). What cannot be read is recorded in unread, because the
// dependencies that it declares are not known.
func (m *manifest) readMembers(dir string) {
	if len(m.Workspaces) == 0 {
		return
	}
	var patterns []string
	if json.Unmarshal(m.Workspaces, &patterns) != nil {
		var obj struct {
			Packages []string `json:"packages"`
		}
		if _, err := common.DecodeJSON(m.Workspaces, &obj); err != nil {
			m.unread = append(m.unread, "package.json: the field workspaces cannot be read, so the dependencies of the workspace members are not known")
			return
		}
		patterns = obj.Packages
	}
	root := boundary.Root(dir)
	dirs, unread := memberDirs(root, dir, patterns)
	m.unread = append(m.unread, unread...)
	for _, d := range dirs {
		rel, err := filepath.Rel(dir, d)
		if err != nil || !common.Exists(d, "package.json") {
			continue
		}
		file, wm := filepath.ToSlash(filepath.Join(rel, "package.json")), manifest{dir: filepath.ToSlash(rel)}
		if err = boundary.Check(root, filepath.Join(d, "package.json")); err == nil {
			var b []byte
			if b, err = os.ReadFile(filepath.Join(d, "package.json")); err == nil {
				var odd []string
				if odd, err = common.DecodeJSON(b, &wm); len(odd) > 0 {
					m.notes = append(m.notes, common.KeyNote(file, odd))
				}
			}
		}
		if err != nil {
			m.unread = append(m.unread, fmt.Sprintf("%s: the workspace member cannot be read, so its dependencies are not known: %s", file, strings.ReplaceAll(err.Error(), d+string(filepath.Separator), "")))
			continue
		}
		m.members = append(m.members, &wm)
	}
}

// The patterns of a project may not be more, or lead to more folders, than this.
const maxPatterns, maxFolders = 5000, 200000

// folders finds the folders that a pattern names.
type folders struct {
	root    string          // files outside of it are not read
	seen    map[string]bool // folder and the parts that it was searched for
	outside []string
}

// memberDirs returns the folders that the patterns name and what is not known
// about them. As in the package managers, * and ? stay inside a name, ** is any
// number of folders, {a,b} is one of the texts, and a pattern with ! takes
// folders out again; node_modules and hidden folders are only found by name.
func memberDirs(root, dir string, patterns []string) (dirs, unread []string) {
	f := folders{root: root, seen: map[string]bool{}}
	have := map[string]bool{}
	for i, p := range patterns {
		p, not := strings.CutPrefix(strings.TrimSpace(p), "!")
		alternatives := braces(p)
		for _, q := range alternatives {
			for _, d := range f.matching(dir, strings.Split(path.Clean(filepath.ToSlash(q)), "/"), strconv.Itoa(i)) {
				if have[d] == not {
					dirs, have[d] = append(dirs, d), !not
				}
			}
		}
		if len(f.seen) > maxFolders || len(alternatives) > maxPatterns {
			unread = append(unread, "package.json: the field workspaces leads to too many folders, so not all of them were read")
			break
		}
	}
	for _, d := range f.outside {
		if rel, err := filepath.Rel(dir, d); err == nil {
			d = filepath.ToSlash(rel)
		}
		unread = append(unread, fmt.Sprintf("%s: the workspace member cannot be read, so its dependencies are not known: %v", d, boundary.ErrOutside))
	}
	found := map[string]bool{}
	return slices.DeleteFunc(dirs, func(d string) bool {
		drop := !have[d] || found[d]
		found[d] = true
		return drop
	}), unread
}

// braces replaces the first {a,b} of a pattern with each of its texts, and so on.
func braces(p string) []string {
	open := strings.IndexByte(p, '{')
	if open < 0 {
		return []string{p}
	}
	depth, parts, start := 0, []string{}, open+1
	for i := open; i < len(p); i++ {
		switch p[i] {
		case '{':
			depth++
		case ',':
			if depth == 1 {
				parts, start = append(parts, p[start:i]), i+1
			}
		case '}':
			if depth--; depth > 0 {
				continue
			}
			var out []string
			for _, part := range append(parts, p[start:i]) {
				out = append(out, braces(p[:open]+part+p[i+1:])...)
				if len(out) > maxPatterns {
					return out
				}
			}
			return out
		}
	}
	return []string{p}
}

// matching returns the folders below dir that match the parts of a pattern. A
// folder is searched once for the same parts; n tells the patterns apart.
func (f *folders) matching(dir string, parts []string, n string) []string {
	key := strings.Join(append([]string{dir, n}, parts...), "\x00")
	if f.seen[key] || len(f.seen) > maxFolders {
		return nil
	}
	f.seen[key] = true
	if len(parts) == 0 {
		return []string{dir}
	}
	part, rest := parts[0], parts[1:]
	if part != "**" && !strings.ContainsAny(part, `*?[\`) {
		return f.enter(filepath.Join(dir, part), rest, n)
	}
	var out []string
	if part == "**" {
		out = f.matching(dir, rest, n)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() == "node_modules" || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		d := filepath.Join(dir, e.Name())
		if part == "**" {
			if e.IsDir() { // no links: they can form a cycle
				out = append(out, f.matching(d, parts, n)...)
			}
		} else if ok, _ := path.Match(part, e.Name()); ok {
			out = append(out, f.enter(d, rest, n)...)
		}
	}
	return out
}

// enter goes on in a folder that can be a link or "..".
func (f *folders) enter(dir string, rest []string, n string) []string {
	if boundary.Check(f.root, dir) != nil {
		if !slices.Contains(f.outside, dir) {
			f.outside = append(f.outside, dir)
		}
		return nil
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil
	}
	return f.matching(dir, rest, n)
}
