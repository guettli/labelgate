package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/guettli/labelgate/internal/auth"
	"github.com/guettli/labelgate/internal/config"
	"github.com/guettli/labelgate/internal/testcerts"
	"github.com/guettli/labelgate/internal/testoidc"
)

func testConfig(t *testing.T, iss *testoidc.Issuer, upstreamURL string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(`
auth: {issuer: "` + iss.URL + `", audience: ` + testoidc.Audience + `}
policy:
  label: system
  groups: {team-a: [a]}
  admin_groups: [platform]
loki: {url: "` + upstreamURL + `", tenant: prod}
prometheus: {url: "` + upstreamURL + `"}
max_request_body_bytes: 64
`))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

type upstreamRecorder struct {
	srv      *httptest.Server
	count    int
	last     *http.Request
	lastBody string
}

func newUpstream(t *testing.T) *upstreamRecorder {
	t.Helper()
	u := &upstreamRecorder{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.count++
		u.last = r
		b, _ := io.ReadAll(r.Body)
		u.lastBody = string(b)
		_, _ = w.Write([]byte(`{"status":"success"}`))
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func newGateway(t *testing.T) (*testoidc.Issuer, *upstreamRecorder, http.Handler) {
	t.Helper()
	iss := testoidc.New(t)
	up := newUpstream(t)
	cfg := testConfig(t, iss, up.srv.URL)
	authn, err := auth.New(context.Background(), cfg.Auth)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(cfg, authn)
	if err != nil {
		t.Fatal(err)
	}
	return iss, up, h
}

func get(h http.Handler, target, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestHandler(t *testing.T) {
	iss, up, h := newGateway(t)

	if w := get(h, "/healthz", ""); w.Code != http.StatusOK {
		t.Errorf("healthz: %d", w.Code)
	}
	if w := get(h, "/loki/api/v1/query?query=x", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("no token: %d", w.Code)
	}
	if w := get(h, "/unknown", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("unknown route without token: %d", w.Code)
	}
	if w := get(h, "/loki/api/v1/query?query=x", iss.Token(t, "eve", "other")); w.Code != http.StatusForbidden {
		t.Errorf("no group: %d", w.Code)
	}
	if up.count != 0 {
		t.Fatalf("forwarded %d requests", up.count)
	}

	if w := get(h, "/loki/api/v1/query?query=x", iss.Token(t, "alice", "team-a")); w.Code != http.StatusOK {
		t.Errorf("loki: %d", w.Code)
	}
	if p := up.last.Header.Get("X-Prom-Label-Policy"); p != "prod:%7Bsystem=%22a%22%7D" {
		t.Errorf("policy %q", p)
	}
	if w := get(h, "/prometheus/api/v1/query?query=up", iss.Token(t, "alice", "team-a")); w.Code != http.StatusOK {
		t.Errorf("prometheus: %d", w.Code)
	}
	if q := up.last.URL.Query().Get("query"); q != `up{system="a"}` {
		t.Errorf("query %q", q)
	}
	if w := get(h, "/prometheus/api/v1/query?query=up", iss.Token(t, "root", "platform")); w.Code != http.StatusOK {
		t.Errorf("admin: %d", w.Code)
	}
	if q := up.last.URL.Query().Get("query"); q != "up" {
		t.Errorf("admin query %q", q)
	}
}

func TestBodyLimit(t *testing.T) {
	iss, up, h := newGateway(t)
	r := httptest.NewRequest(http.MethodPost, "/prometheus/api/v1/query", strings.NewReader("query="+strings.Repeat("x", 100)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Bearer "+iss.Token(t, "alice", "team-a"))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || up.count != 0 {
		t.Fatalf("status %d, forwarded %d", w.Code, up.count)
	}
}

func TestNewHandlerErrors(t *testing.T) {
	iss := testoidc.New(t)
	cfg := testConfig(t, iss, "http://x")
	cfg.Loki.BearerTokenFile = filepath.Join(t.TempDir(), "missing")
	if _, err := NewHandler(cfg, nil); err == nil {
		t.Error("loki: no error")
	}
	cfg = testConfig(t, iss, "http://x")
	cfg.Loki.Tenant = "a,b"
	if _, err := NewHandler(cfg, nil); err == nil {
		t.Error("loki tenant: no error")
	}
	cfg = testConfig(t, iss, "http://x")
	cfg.Prometheus.BearerTokenFile = filepath.Join(t.TempDir(), "missing")
	if _, err := NewHandler(cfg, nil); err == nil {
		t.Error("prometheus: no error")
	}
}

func TestServeMutualTLS(t *testing.T) {
	certs := testcerts.Write(t)
	iss := testoidc.New(t)
	up := newUpstream(t)
	cfg := testConfig(t, iss, up.srv.URL)
	cfg.TLS = &config.ServerTLS{CertFile: certs.ServerCert, KeyFile: certs.ServerKey, ClientCAFile: certs.CA}
	authn, err := auth.New(context.Background(), cfg.Auth)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(cfg, authn)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(cfg, h)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, srv, ln) }()

	pem, err := os.ReadFile(certs.CA)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	clientCert, err := tls.LoadX509KeyPair(certs.ClientCert, certs.ClientKey)
	if err != nil {
		t.Fatal(err)
	}
	// A certificate from another CA is rejected in the handshake.
	otherCerts := testcerts.Write(t)
	otherCert, err := tls.LoadX509KeyPair(otherCerts.ClientCert, otherCerts.ClientKey)
	if err != nil {
		t.Fatal(err)
	}
	base := "https://" + ln.Addr().String()
	status := func(path string, certs ...tls.Certificate) int {
		t.Helper()
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: certs},
		}}
		req, err := http.NewRequest(http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+iss.Token(t, "alice", "team-a"))
		resp, err := c.Do(req)
		if err != nil {
			return -1
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	query := "/prometheus/api/v1/query?query=up"
	if got := status(query, clientCert); got != http.StatusOK {
		t.Errorf("with client cert: %d", got)
	}
	if got := status(query); got != http.StatusUnauthorized {
		t.Errorf("without client cert: %d", got)
	}
	if got := status("/metrics"); got != http.StatusUnauthorized {
		t.Errorf("metrics without client cert: %d", got)
	}
	if got := status("/healthz"); got != http.StatusOK {
		t.Errorf("healthz without client cert: %d", got)
	}
	// The rejections are counted; /metrics itself needs the certificate.
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{clientCert}},
	}}
	resp, err := c.Get(base + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), `labelgate_denied_total{reason="no_client_certificate"} 2`) {
		t.Errorf("no_client_certificate not counted:\n%s", body)
	}
	if got := status(query, otherCert); got != -1 {
		t.Errorf("cert from another CA: %d", got)
	}
	if up.count != 1 {
		t.Errorf("upstream saw %d requests, want 1", up.count)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
}

func TestServeReturnsListenerError(t *testing.T) {
	srv := &http.Server{ReadHeaderTimeout: time.Second}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	if err := Serve(context.Background(), srv, ln); err == nil || errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("err = %v", err)
	}
}

func TestNewServerErrors(t *testing.T) {
	certs := testcerts.Write(t)
	dir := t.TempDir()
	notPEM := filepath.Join(dir, "x")
	if err := os.WriteFile(notPEM, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := map[string]*config.ServerTLS{
		"missing cert":    {CertFile: filepath.Join(dir, "missing"), KeyFile: certs.ServerKey},
		"missing ca":      {CertFile: certs.ServerCert, KeyFile: certs.ServerKey, ClientCAFile: filepath.Join(dir, "missing")},
		"ca without cert": {CertFile: certs.ServerCert, KeyFile: certs.ServerKey, ClientCAFile: notPEM},
	}
	for name, tlsCfg := range tests {
		if _, err := NewServer(&config.Config{TLS: tlsCfg}, http.NotFoundHandler()); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestRunFailsForUnreachableIssuer(t *testing.T) {
	cfg := testConfig(t, testoidc.New(t), "http://x")
	cfg.Listen = "127.0.0.1:0"
	cfg.Auth.Issuer = "http://127.0.0.1:1"
	if err := Run(context.Background(), cfg); err == nil {
		t.Fatal("unreachable issuer: no error")
	}
}

func TestRunServesUntilCancelled(t *testing.T) {
	iss := testoidc.New(t)
	up := newUpstream(t)
	cfg := testConfig(t, iss, up.srv.URL)
	cfg.Listen = "127.0.0.1:0"
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := Run(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	cfg.Listen = "256.0.0.1:0"
	if err := Run(context.Background(), cfg); err == nil {
		t.Fatal("bad listen address: no error")
	}
	cfg.Listen = "127.0.0.1:0"
	cfg.TLS = &config.ServerTLS{CertFile: "missing", KeyFile: "missing"}
	if err := Run(context.Background(), cfg); err == nil {
		t.Fatal("bad tls: no error")
	}
	cfg.TLS = nil
	cfg.Loki.Tenant = "a,b"
	if err := Run(context.Background(), cfg); err == nil {
		t.Fatal("bad handler config: no error")
	}
}

func TestMetrics(t *testing.T) {
	iss, _, h := newGateway(t)
	get(h, "/loki/api/v1/query?query=x", "")
	get(h, "/loki/api/v1/query?query=x", iss.Token(t, "eve", "other"))
	get(h, "/prometheus/api/v1/query?query=up", iss.Token(t, "alice", "team-a"))
	get(h, "/nothing", iss.Token(t, "alice", "team-a"))

	w := get(h, "/metrics", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		`labelgate_denied_total{reason="unauthenticated"} 1`,
		`labelgate_denied_total{reason="no_group"} 1`,
		`labelgate_requests_total{backend="loki",code="401"} 1`,
		`labelgate_requests_total{backend="loki",code="403"} 1`,
		`labelgate_requests_total{backend="prometheus",code="200"} 1`,
		`labelgate_requests_total{backend="other",code="404"} 1`,
		`labelgate_request_duration_seconds_count{backend="prometheus"} 1`,
		`go_goroutines`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}
