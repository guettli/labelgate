package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/guettli/labelgate/internal/config"
)

func TestGet(t *testing.T) {
	c := newCapture(t, nil)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := New(&config.Upstream{URL: c.srv.URL + "/mimir/", BearerTokenFile: tokenFile})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Get(context.Background(), "/api/v1/metadata", url.Values{"a": {"b c"}}, http.Header{"X-Scope-Orgid": {"prod"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if c.last.URL.Path != "/mimir/api/v1/metadata" || c.last.URL.Query().Get("a") != "b c" {
		t.Errorf("url %s", c.last.URL)
	}
	if c.last.Header.Get("X-Scope-OrgID") != "prod" || c.last.Header.Get("Authorization") != "Bearer secret" {
		t.Errorf("headers %v", c.last.Header)
	}
}

func TestGetDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://elsewhere.invalid/", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	p, err := New(&config.Upstream{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Get(context.Background(), "/x", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Errorf("status %d", res.StatusCode)
	}
}
