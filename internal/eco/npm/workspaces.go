package npm

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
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
	for _, d := range memberDirs(dir, patterns) {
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

// memberDirs returns the folders that the patterns name. As in the package
// managers, * and ? stay inside a name, ** is any number of folders, {a,b} is one
// of the texts, and a pattern with ! takes folders out again; node_modules and
// hidden folders are only found by name.
func memberDirs(dir string, patterns []string) []string {
	var out []string
	for _, p := range patterns {
		p, not := strings.CutPrefix(strings.TrimSpace(p), "!")
		var found []string
		for _, q := range braces(p) {
			found = append(found, matching(dir, strings.Split(path.Clean(filepath.ToSlash(q)), "/"))...)
		}
		if not {
			out = slices.DeleteFunc(out, func(d string) bool { return slices.Contains(found, d) })
			continue
		}
		for _, d := range found {
			if !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out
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
				if len(out) > 1000 {
					return out
				}
			}
			return out
		}
	}
	return []string{p}
}

// matching returns the folders below dir that match the parts of a pattern.
func matching(dir string, parts []string) []string {
	if len(parts) == 0 {
		return []string{dir}
	}
	part, rest := parts[0], parts[1:]
	if part != "**" && !strings.ContainsAny(part, `*?[\`) {
		d := filepath.Join(dir, part)
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			return nil
		}
		return matching(d, rest)
	}
	var out []string
	if part == "**" {
		out = matching(dir, rest)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() == "node_modules" || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		d := filepath.Join(dir, e.Name())
		if part == "**" {
			if e.IsDir() { // no links: they can form a cycle
				out = append(out, matching(d, parts)...)
			}
		} else if ok, _ := path.Match(part, e.Name()); ok {
			if st, err := os.Stat(d); err == nil && st.IsDir() {
				out = append(out, matching(d, rest)...)
			}
		}
	}
	return out
}
