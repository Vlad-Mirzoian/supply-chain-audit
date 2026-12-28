package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
)

// Saved is the report of a project as a scan has written it.
type Saved struct {
	Path string // folder of the project in the repository, "." for its root
	*Report
}

// ErrNoReport: no scan has written a report to the folder.
var ErrNoReport = errors.New("no report")

// Read reads the reports of the last scan from its output directory: one, or those of
// all projects after "scan --recursive". The hashes in the manifests show a file that
// is damaged or was changed.
func Read(dir string) ([]Saved, error) {
	var o Overview
	switch err := readEvidence(dir, overviewJSON, &o); {
	case errors.Is(err, ErrNoReport):
		r, err := readReport(dir)
		if err != nil {
			return nil, err
		}
		return []Saved{{".", r}}, nil
	case err != nil:
		return nil, err
	}
	var out []Saved
	for _, p := range o.Projects {
		if !filepath.IsLocal(p.Reports) || !filepath.IsLocal(p.Path) {
			return nil, fmt.Errorf("%s: the folder %q is outside", filepath.Join(dir, overviewJSON), p.Reports)
		}
		r, err := readReport(filepath.Join(dir, filepath.FromSlash(p.Reports)))
		if err != nil {
			return nil, err
		}
		out = append(out, Saved{p.Path, r})
	}
	return out, nil
}

func readReport(dir string) (*Report, error) {
	r := &Report{}
	if err := readEvidence(dir, "report.json", r); err != nil {
		return nil, err
	}
	r.BroughtInBy = func(purl string) []string {
		if i := slices.IndexFunc(r.FixedVersions, func(f model.FixedVersion) bool { return f.PURL == purl }); i >= 0 {
			return r.FixedVersions[i].BroughtInBy
		}
		return nil
	}
	return r, nil
}

// readEvidence reads a JSON file of the evidence bundle after checking its hash.
func readEvidence(dir, name string, v any) error {
	file := filepath.Join(dir, name)
	b, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return fmt.Errorf("%w in %s", ErrNoReport, dir)
	}
	if err != nil {
		return err
	}
	var manifest struct {
		Files map[string]string `json:"files"`
	}
	mb, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(mb, &manifest); err != nil {
		return fmt.Errorf("%s: %w", filepath.Join(dir, "manifest.json"), err)
	}
	if manifest.Files[name] != hashOf(b) {
		return fmt.Errorf("%s is not the file that the scan has written", file)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}
