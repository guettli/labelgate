// Package gateway wires authentication, policy and the upstream handlers
// into one HTTP handler and server.
package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/guettli/labelgate/internal/auth"
	"github.com/guettli/labelgate/internal/config"
	"github.com/guettli/labelgate/internal/loki"
	"github.com/guettli/labelgate/internal/policy"
	"github.com/guettli/labelgate/internal/prom"
	"github.com/guettli/labelgate/internal/upstream"
)

// Authenticator validates the user of a request.
type Authenticator interface {
	Authenticate(ctx context.Context, r *http.Request) (auth.Identity, error)
}

type accessKey struct{}

func accessFromRequest(r *http.Request) (policy.Access, bool) {
	a, ok := r.Context().Value(accessKey{}).(policy.Access)
	return a, ok
}

// NewHandler returns the gateway's HTTP handler.
func NewHandler(cfg *config.Config, authn Authenticator) (http.Handler, error) {
	mux := http.NewServeMux()
	if cfg.Loki != nil {
		p, err := upstream.New(cfg.Loki)
		if err != nil {
			return nil, fmt.Errorf("loki: %w", err)
		}
		tenants, err := config.Tenants(cfg.Loki.Tenant)
		if err != nil {
			return nil, fmt.Errorf("loki: %w", err)
		}
		loki.New(p, cfg.Loki.Tenant, tenants, cfg.LabelFor(cfg.Loki), accessFromRequest).
			TenantPerValue(cfg.Loki.TenantPerValue).Register(mux)
	}
	if cfg.Prometheus != nil {
		p, err := upstream.New(cfg.Prometheus)
		if err != nil {
			return nil, fmt.Errorf("prometheus: %w", err)
		}
		if cfg.Prometheus.TenantPerValue {
			slog.Warn("prometheus: tenant_per_value is on; the backend must be Mimir or Cortex with tenant federation, " +
				"Prometheus and Thanos ignore the tenant and would show every user everything")
		}
		prom.New(p, cfg.Prometheus.Tenant, cfg.LabelFor(cfg.Prometheus), cfg.MaxQueryBytes, accessFromRequest).
			TenantPerValue(cfg.Prometheus.TenantPerValue).Register(mux)
	}

	resolver := policy.NewResolver(cfg.Policy)
	m := newMetrics()
	protected := authenticate(authn, resolver, middlewareOptions{
		maxBody:    cfg.MaxRequestBodyBytes,
		limiter:    newUserLimiter(cfg.Limits.MaxInFlightPerUser, cfg.Limits.MaxWaitingPerUser, m.waiting),
		logQueries: cfg.LogQueries,
	}, m, mux)

	// /healthz and /metrics carry no log or metric data of users and need
	// no token. With tls.client_ca_file set, they still need a client
	// certificate, like every other request.
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	root.Handle("GET /metrics", m.handler())
	root.Handle("/", protected)
	var h http.Handler = root
	if cfg.TLS != nil && cfg.TLS.ClientCAFile != "" {
		h = requireClientCert(m, root)
	}
	// The handlers rewrite r.URL for the upstream; keep the client's URL
	// for the span name, which otelhttp reads when the request is done.
	inner := h
	h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2 := *r
		u := *r.URL
		r2.URL = &u
		inner.ServeHTTP(w, &r2)
	})
	// A server span per request, continuing the client's trace. Without a
	// configured tracer provider this records nothing.
	mTLS := cfg.TLS != nil && cfg.TLS.ClientCAFile != ""
	return otelhttp.NewHandler(h, "labelgate",
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
			return spanMethod(r.Method) + " " + backend(r.URL.Path)
		}),
		// Probes are not traced.
		otelhttp.WithFilter(func(r *http.Request) bool {
			return r.URL.Path != "/healthz" && r.URL.Path != "/metrics"
		}),
		// With mTLS, only a client with a certificate may set the parent
		// of labelgate's spans; others get a new trace with a link.
		otelhttp.WithPublicEndpointFn(func(r *http.Request) bool {
			return mTLS && (r.TLS == nil || len(r.TLS.VerifiedChains) == 0)
		}),
	), nil
}

// spanMethod keeps span names to a fixed set.
func spanMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return m
	default:
		return "_OTHER"
	}
}

// requireClientCert refuses requests without a verified client certificate,
// except /healthz: Kubernetes probes cannot present one. The TLS listener
// verifies a certificate if one is given (see NewServer).
func requireClientCert(m *metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" && (r.TLS == nil || len(r.TLS.VerifiedChains) == 0) {
			m.denied.WithLabelValues(reasonNoClientCert).Inc()
			m.observe(r.URL.Path, http.StatusUnauthorized, 0)
			slog.InfoContext(r.Context(), "request", "method", r.Method, "path", r.URL.Path,
				"status", http.StatusUnauthorized, "denied", reasonNoClientCert)
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// statusRecorder remembers the response status for the access log.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// statusClientClosedRequest is nginx' status for a client that went away.
const statusClientClosedRequest = 499

// maxLoggedValueBytes and maxLoggedParams bound the logged parameters of a
// request, so that one request cannot write a huge log line.
const (
	maxLoggedValueBytes = 2048
	maxLoggedParams     = 32
)

// requestParams returns the URL query and form body parameters of r as the
// client sent them, without changing r for the handlers: the body is read
// and put back, and r's form is not parsed. Malformed parts are skipped.
func requestParams(r *http.Request) (map[string][]string, error) {
	params, _ := url.ParseQuery(r.URL.RawQuery)
	if r.Body != nil && r.Body != http.NoBody {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct == "application/x-www-form-urlencoded" {
			form, _ := url.ParseQuery(string(body))
			for k, vs := range form {
				params[k] = append(params[k], vs...)
			}
		}
	}
	out := make(map[string][]string, min(len(params), maxLoggedParams))
	keys := slices.Sorted(maps.Keys(params))
	for _, k := range keys[:min(len(keys), maxLoggedParams)] {
		for _, v := range params[k] {
			if len(v) > maxLoggedValueBytes {
				v = v[:maxLoggedValueBytes] + "...(truncated)"
			}
			out[k] = append(out[k], v)
		}
	}
	return out, nil
}

type middlewareOptions struct {
	maxBody    int64
	limiter    *userLimiter
	logQueries bool
}

// authenticate rejects requests without a valid token or without access,
// limits the requests in flight per user, and stores the user's access for
// the handlers.
func authenticate(authn Authenticator, resolver *policy.Resolver, opts middlewareOptions, m *metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		// Handlers rewrite r.URL for the upstream; log the client's path.
		path := r.URL.Path
		logAttrs := []any{"method", r.Method, "path", path}
		defer func() {
			d := time.Since(start)
			m.observe(path, rec.status, d)
			slog.InfoContext(r.Context(), "request", append(logAttrs, "status", rec.status, "duration", d)...)
		}()

		id, err := authn.Authenticate(r.Context(), r)
		if err != nil {
			m.denied.WithLabelValues(reasonUnauthenticated).Inc()
			logAttrs = append(logAttrs, "denied", reasonUnauthenticated, "auth_error", err.Error())
			http.Error(rec, "unauthorized", http.StatusUnauthorized)
			return
		}
		logAttrs = append(logAttrs, "user", id.Username)
		access, err := resolver.Resolve(id.Groups)
		if err != nil {
			m.denied.WithLabelValues(reasonNoGroup).Inc()
			logAttrs = append(logAttrs, "denied", reasonNoGroup, "groups", id.Groups)
			http.Error(rec, "forbidden", http.StatusForbidden)
			return
		}
		logAttrs = append(logAttrs, "admin", access.Admin, "values", access.Values)

		r.Body = http.MaxBytesReader(rec, r.Body, opts.maxBody)
		if opts.logQueries {
			params, err := requestParams(r)
			if err != nil {
				// The handlers would refuse this body as well.
				logAttrs = append(logAttrs, "denied", "unreadable_body")
				http.Error(rec, "invalid request body", http.StatusBadRequest)
				return
			}
			logAttrs = append(logAttrs, "params", params)
		}

		user := id.Subject
		if user == "" {
			user = "username:" + id.Username
		}
		release, waited, err := opts.limiter.acquire(r.Context(), user)
		if waited {
			logAttrs = append(logAttrs, "waited", true)
		}
		if err != nil {
			reason, status := reasonTooManyWaiting, http.StatusTooManyRequests
			if !errors.Is(err, errTooManyWaiting) {
				// The client is gone. 499, as nginx records it: not a
				// server error.
				reason, status = reasonCancelled, statusClientClosedRequest
			}
			m.limited.WithLabelValues(reason).Inc()
			logAttrs = append(logAttrs, "denied", reason)
			if status == http.StatusTooManyRequests {
				rec.Header().Set("Retry-After", "1")
			}
			http.Error(rec, "too many requests of this user", status)
			return
		}
		defer release()
		if waited {
			m.limited.WithLabelValues(reasonWaited).Inc()
		}

		ctx := auth.WithIdentity(r.Context(), id)
		ctx = context.WithValue(ctx, accessKey{}, access)
		next.ServeHTTP(rec, r.WithContext(ctx))
	})
}

// NewServer returns the HTTP server for cfg.
func NewServer(cfg *config.Config, handler http.Handler) (*http.Server, error) {
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		// Request bodies are small; do not let a client trickle one.
		ReadTimeout: time.Minute,
		IdleTimeout: 2 * time.Minute,
	}
	if cfg.TLS == nil {
		return srv, nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	if cfg.TLS.ClientCAFile != "" {
		pem, err := os.ReadFile(cfg.TLS.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("tls.client_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("tls.client_ca_file: no certificate found")
		}
		tlsCfg.ClientCAs = pool
		// Verified if given; NewHandler refuses requests without one,
		// except the health check.
		tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	srv.TLSConfig = tlsCfg
	return srv, nil
}

// Serve runs srv on ln until ctx is done, then shuts it down gracefully.
func Serve(ctx context.Context, srv *http.Server, ln net.Listener) error {
	if srv.TLSConfig != nil {
		ln = tls.NewListener(ln, srv.TLSConfig)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		// 25s, so that flushing the traces afterwards fits into
		// Kubernetes' default grace period of 30s.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		return nil
	}
}

// Run loads everything from cfg and serves until ctx is done.
func Run(ctx context.Context, cfg *config.Config) error {
	authn, err := auth.New(ctx, cfg.Auth)
	if err != nil {
		return err
	}
	handler, err := NewHandler(cfg, authn)
	if err != nil {
		return err
	}
	srv, err := NewServer(cfg, handler)
	if err != nil {
		return err
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return err
	}
	if srv.TLSConfig == nil {
		slog.WarnContext(ctx, "no tls configured: serving plain HTTP, which is meant for local tests only")
	}
	slog.InfoContext(ctx, "labelgate listening", "addr", ln.Addr().String(), "tls", srv.TLSConfig != nil,
		"loki", cfg.Loki != nil, "prometheus", cfg.Prometheus != nil)
	return Serve(ctx, srv, ln)
}
