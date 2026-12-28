package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/policy"
)

// pip fills in the variables of an index address. One that can lead to another
// server than the policy accepts is a finding; a password from a variable is not.
func TestIndexWithVariable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(file, []byte("extends: builtin\nregistries: [\"https://pip.example/\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	for index, want := range map[string]bool{
		"https://pypi.org/simple": false, "https://${X}@pypi.org/simple": true, "https://a@b@pypi.org/simple": true,
		"https://u:${PASS}@pip.example/simple": false, "https://${GITHUB_HEAD_REF}@pip.example/simple": true,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("--index-url "+index+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		r, _, err := Scan(context.Background(), Options{Dir: dir, Net: netx.New(t.TempDir(), true), Policy: pol, Now: time.Now()})
		if err != nil {
			t.Fatal(index, err)
		}
		found := false
		for _, f := range r.Findings {
			found = found || f.Kind == model.KindIntegrity && f.ID == "SSCA-REPOSITORY-SOURCE"
		}
		if found != want {
			t.Errorf("%s: finding %v, want %v", index, found, want)
		}
	}
}
