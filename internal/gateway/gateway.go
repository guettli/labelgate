// Package gateway wires authentication, policy and the upstream handlers
// into one HTTP handler and server.
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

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
		loki.New(p, cfg.Loki.Tenant, tenants, cfg.LabelFor(cfg.Loki), accessFromRequest).Register(mux)
	}
	if cfg.Prometheus != nil {
		p, err := upstream.New(cfg.Prometheus)
		if err != nil {
			return nil, fmt.Errorf("prometheus: %w", err)
		}
		prom.New(p, cfg.Prometheus.Tenant, cfg.LabelFor(cfg.Prometheus), accessFromRequest).Register(mux)
	}

	resolver := policy.NewResolver(cfg.Policy)
	protected := authenticate(authn, resolver, cfg.MaxRequestBodyBytes, mux)

	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	root.Handle("/", protected)
	return root, nil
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

// authenticate rejects requests without a valid token or without access,
// and stores the user's access for the handlers.
func authenticate(authn Authenticator, resolver *policy.Resolver, maxBody int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		logAttrs := []any{"method", r.Method, "path", r.URL.Path}
		defer func() {
			slog.InfoContext(r.Context(), "request", append(logAttrs, "status", rec.status, "duration", time.Since(start))...)
		}()

		id, err := authn.Authenticate(r.Context(), r)
		if err != nil {
			logAttrs = append(logAttrs, "auth_error", err.Error())
			http.Error(rec, "unauthorized", http.StatusUnauthorized)
			return
		}
		logAttrs = append(logAttrs, "user", id.Username)
		access, err := resolver.Resolve(id.Groups)
		if err != nil {
			logAttrs = append(logAttrs, "groups", id.Groups)
			http.Error(rec, "forbidden", http.StatusForbidden)
			return
		}
		logAttrs = append(logAttrs, "admin", access.Admin, "values", access.Values)

		r.Body = http.MaxBytesReader(rec, r.Body, maxBody)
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
		IdleTimeout:       2 * time.Minute,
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
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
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
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
	slog.InfoContext(ctx, "labelgate listening", "addr", ln.Addr().String(), "tls", srv.TLSConfig != nil,
		"loki", cfg.Loki != nil, "prometheus", cfg.Prometheus != nil)
	return Serve(ctx, srv, ln)
}
