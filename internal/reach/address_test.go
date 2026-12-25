package reach

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/eco/npm"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/model"
	"github.com/Vlad-Mirzoian/supply-chain-audit/internal/netx"
)

// The address of an archive comes from the lockfile only if it is on the
// registry. Before, any https address was requested, also one of the internal
// network.
func TestArchiveAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/npm/a/1.0.0" {
			t.Errorf("request of %s", r.URL)
		}
		w.Write([]byte(`{"dist":{"tarball":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"sha512-AAAA"}}`))
	}))
	defer srv.Close()
	old := npm.Registry
	npm.Registry = srv.URL + "/npm"
	defer func() { npm.Registry = old }()
	const tgz = "https://registry.npmjs.org/a/-/a-1.0.0.tgz"
	for _, c := range []struct{ resolved, integrity, want string }{
		{tgz, "", tgz},
		{strings.Replace(tgz, "https", "http", 1), "", tgz},
		{"https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#0a", "", "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#0a"},
		{srv.URL + "/npm/a/-/a-1.0.0.tgz", "", srv.URL + "/npm/a/-/a-1.0.0.tgz"},
		{"", "", tgz}, // pnpm, yarn berry
		{"https://mirror.example/a.tgz", "sha1-AA sha512-AAAA", tgz},
		{"https://10.0.0.1/admin", "sha512-BBBB", ""},
		{"https://10.0.0.1/admin", "", ""},
		{"https://registry.npmjs.org.evil.example/a.tgz", "", ""},
		{"https://registry.npmjs.org@evil.example/a.tgz", "", ""},
		{"git+https://github.com/x/a.git#0a", "", ""},
	} {
		p := &model.Component{Name: "a", Version: "1.0.0", Ecosystem: model.NPM, Resolved: c.resolved}
		if c.integrity != "" {
			p.Integrity = []string{c.integrity}
		}
		if got := (&Analyzer{Net: netx.New("", false)}).npmArchive(context.Background(), p); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.resolved, c.integrity, got, c.want)
		}
	}
}
