package upstream

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guettli/labelgate/internal/config"
	"github.com/guettli/labelgate/internal/testcerts"
)

// capture is an upstream that records the last request.
type capture struct {
	srv  *httptest.Server
	last *http.Request
	body string
}

func newCapture(t *testing.T, tlsCfg *tls.Config) *capture {
	t.Helper()
	c := &capture{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.last, c.body = r, string(b)
		_, _ = w.Write([]byte("upstream ok"))
	})
	if tlsCfg == nil {
		c.srv = httptest.NewServer(h)
	} else {
		c.srv = httptest.NewUnstartedServer(h)
		c.srv.TLS = tlsCfg
		c.srv.StartTLS()
	}
	t.Cleanup(c.srv.Close)
	return c
}

func serve(t *testing.T, p *Proxy, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}

func TestHeaders(t *testing.T) {
	up := newCapture(t, nil)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := New(&config.Upstream{URL: up.srv.URL + "/base", BearerTokenFile: tokenFile})
	if err != nil {
		t.Fatal(err)
	}

	r := httptest.NewRequest(http.MethodGet, "/loki/api/v1/query?query=x", nil)
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Authorization", "Bearer user-token")
	r.Header.Set("X-Scope-OrgID", "client-tenant")
	r.Header.Set("X-Prom-Label-Policy", "client:policy")
	r.Header.Set("Cookie", "grafana_session=1")
	// Hop-by-hop trick: ReverseProxy removes the headers named in
	// Connection. The enforced headers must survive it.
	r.Header.Set("Connection", "X-Scope-OrgID, X-Prom-Label-Policy, Authorization")
	enforced := http.Header{}
	enforced.Set("X-Scope-OrgID", "prod")
	enforced.Add("x-prom-label-policy", "prod:%7Bsystem%3D%22a%22%7D")
	r = WithHeaders(r, enforced)

	if w := serve(t, p, r); w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	got := up.last
	if got.URL.Path != "/base/loki/api/v1/query" || got.URL.RawQuery != "query=x" {
		t.Errorf("url = %s", got.URL)
	}
	want := map[string]string{
		"Accept":              "application/json",
		"Authorization":       "Bearer secret",
		"X-Scope-Orgid":       "prod",
		"X-Prom-Label-Policy": "prod:%7Bsystem%3D%22a%22%7D",
		"Cookie":              "",
	}
	for k, v := range want {
		if vs := got.Header.Values(k); strings.Join(vs, ",") != v {
			t.Errorf("header %s = %q, want %q", k, vs, v)
		}
	}
}

func TestNoEnforcedHeadersDropsClientHeaders(t *testing.T) {
	up := newCapture(t, nil)
	p, err := New(&config.Upstream{URL: up.srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.Header.Set("X-Scope-OrgID", "client")
	r.Header.Set("Authorization", "Bearer user")
	serve(t, p, r)
	if up.last.Header.Get("X-Scope-OrgID") != "" || up.last.Header.Get("Authorization") != "" {
		t.Errorf("client headers forwarded: %v", up.last.Header)
	}
}

func TestMutualTLS(t *testing.T) {
	certs := testcerts.Write(t)
	serverCert, err := tls.LoadX509KeyPair(certs.ServerCert, certs.ServerKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := mustPool(t, certs.CA)
	up := newCapture(t, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})

	p, err := New(&config.Upstream{URL: up.srv.URL, TLS: &config.ClientTLS{
		CAFile: certs.CA, CertFile: certs.ClientCert, KeyFile: certs.ClientKey, ServerName: "localhost",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if w := serve(t, p, httptest.NewRequest(http.MethodGet, "/x", nil)); w.Code != http.StatusOK {
		t.Fatalf("with client cert: status %d", w.Code)
	}

	// Without a client certificate the upstream refuses the connection.
	p, err = New(&config.Upstream{URL: up.srv.URL, TLS: &config.ClientTLS{CAFile: certs.CA}})
	if err != nil {
		t.Fatal(err)
	}
	if w := serve(t, p, httptest.NewRequest(http.MethodGet, "/x", nil)); w.Code != http.StatusBadGateway {
		t.Fatalf("without client cert: status %d", w.Code)
	}
}

func TestNewErrors(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	notPEM := filepath.Join(dir, "not-pem")
	for _, f := range []string{empty, notPEM} {
		if err := os.WriteFile(f, []byte(" \n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tests := map[string]*config.Upstream{
		"bad url":         {URL: "http://[::1"},
		"missing token":   {URL: "http://x", BearerTokenFile: filepath.Join(dir, "missing")},
		"empty token":     {URL: "http://x", BearerTokenFile: empty},
		"missing ca":      {URL: "http://x", TLS: &config.ClientTLS{CAFile: filepath.Join(dir, "missing")}},
		"ca not pem":      {URL: "http://x", TLS: &config.ClientTLS{CAFile: notPEM}},
		"bad client cert": {URL: "http://x", TLS: &config.ClientTLS{CertFile: notPEM, KeyFile: notPEM}},
	}
	for name, u := range tests {
		if _, err := New(u); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestUpstreamDown(t *testing.T) {
	p, err := New(&config.Upstream{URL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	w := serve(t, p, httptest.NewRequest(http.MethodGet, "/x", nil))
	if w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "127.0.0.1") {
		t.Fatalf("status %d body %q", w.Code, w.Body.String())
	}
}
