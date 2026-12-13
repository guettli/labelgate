// Package upstream forwards checked requests to a backend.
//
// The request that reaches the backend carries only a short allowlist of the
// client's headers plus the headers labelgate sets. They are set in the
// RoundTripper, after httputil.ReverseProxy has removed the hop-by-hop
// headers, so a client cannot remove them by naming them in its Connection
// header.
package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/guettli/labelgate/internal/config"
)

// forwardedHeaders are the only client headers passed to the upstream.
var forwardedHeaders = []string{
	"Accept",
	"Accept-Encoding",
	"Content-Type",
	"User-Agent",
	"Traceparent",
	"Tracestate",
}

type headersKey struct{}

// WithHeaders returns r with headers that the upstream request will carry.
// They replace any header of the same name.
func WithHeaders(r *http.Request, h http.Header) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), headersKey{}, h))
}

// Proxy forwards requests to one upstream.
type Proxy struct {
	rp     *httputil.ReverseProxy
	base   *url.URL
	client *http.Client
}

// New builds a proxy for u.
func New(u *config.Upstream) (*Proxy, error) {
	base, err := url.Parse(u.URL)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := clientTLS(u.TLS)
	if err != nil {
		return nil, err
	}
	var bearer string
	if u.BearerTokenFile != "" {
		b, err := os.ReadFile(u.BearerTokenFile)
		if err != nil {
			return nil, fmt.Errorf("bearer_token_file: %w", err)
		}
		bearer = strings.TrimSpace(string(b))
		if bearer == "" {
			return nil, errors.New("bearer_token_file is empty")
		}
	}

	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("unexpected default transport")
	}
	t := transport.Clone()
	t.TLSClientConfig = tlsCfg
	t.ResponseHeaderTimeout = u.Timeout

	// otelhttp adds a client span and writes its trace context into the
	// request; headerTransport then forwards it (Traceparent is on the
	// allowlist).
	transportWithHeaders := otelhttp.NewTransport(headerTransport{next: t, bearer: bearer})
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(base)
		},
		Transport: transportWithHeaders,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			slog.ErrorContext(r.Context(), "upstream request failed", "upstream", base.Host, "path", r.URL.Path, "error", err)
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
		},
	}
	client := &http.Client{
		Transport: transportWithHeaders,
		Timeout:   u.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Proxy{rp: rp, base: base, client: client}, nil
}

// Get sends a GET request of labelgate's own (not a client's) to path below
// the upstream's base URL, with the headers h. The caller closes the body.
func (p *Proxy) Get(ctx context.Context, path string, params url.Values, h http.Header) (*http.Response, error) {
	u := *p.base
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	u.RawPath = ""
	u.RawQuery = params.Encode()
	req, err := http.NewRequestWithContext(context.WithValue(ctx, headersKey{}, h), http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	return p.client.Do(req)
}

// ServeHTTP forwards r, whose URL path is the upstream path relative to the
// upstream's base URL.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.rp.ServeHTTP(w, r)
}

type headerTransport struct {
	next   http.RoundTripper
	bearer string
}

func (t headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	// A RoundTripper must not modify its request.
	out := r.Clone(r.Context())
	out.Header = make(http.Header, len(forwardedHeaders)+3)
	for _, k := range forwardedHeaders {
		if v := r.Header.Values(k); len(v) > 0 {
			out.Header[k] = append([]string(nil), v...)
		}
	}
	if h, ok := r.Context().Value(headersKey{}).(http.Header); ok {
		for k, vs := range h {
			out.Header[http.CanonicalHeaderKey(k)] = append([]string(nil), vs...)
		}
	}
	if t.bearer != "" {
		out.Header.Set("Authorization", "Bearer "+t.bearer)
	}
	return t.next.RoundTrip(out)
}

func clientTLS(c *config.ClientTLS) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if c == nil {
		return cfg, nil
	}
	cfg.ServerName = c.ServerName
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("tls.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("tls.ca_file: no certificate found")
		}
		cfg.RootCAs = pool
	}
	if c.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("tls client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}
