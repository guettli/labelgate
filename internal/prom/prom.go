// Package prom forwards metrics queries to a backend with the Prometheus
// HTTP API (Prometheus, Thanos Query, Mimir, Cortex).
//
// No open-source metrics backend enforces a label policy itself, so
// labelgate rewrites the request: every selector of a PromQL query and every
// match[] selector gets the user's label matcher. The request sent upstream
// is rebuilt from an allowlist of parameters, so parameters labelgate does
// not enforce never reach the backend.
package prom

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/prometheus-community/prom-label-proxy/injectproxy"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/promql/parser"

	"github.com/guettli/labelgate/internal/policy"
	"github.com/guettli/labelgate/internal/upstream"
)

// Prefix is where labelgate serves the metrics API. A Grafana Prometheus
// data source points at https://labelgate/prometheus.
const Prefix = "/prometheus"

// TenantHeader names the tenant for Mimir and Cortex.
const TenantHeader = "X-Scope-OrgID"

type paramKind int

const (
	plain paramKind = iota
	promql
	matchers
)

type route struct {
	path    string
	methods []string
	params  map[string]paramKind
}

var common = map[string]paramKind{"start": plain, "end": plain, "limit": plain}

func with(base map[string]paramKind, extra map[string]paramKind) map[string]paramKind {
	m := map[string]paramKind{}
	for k, v := range base {
		m[k] = v
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

var (
	getPost = []string{http.MethodGet, http.MethodPost}
	getOnly = []string{http.MethodGet}
)

// routes are the data routes and the parameters forwarded for each. Not on
// the list, and therefore refused: metadata (cannot be filtered by label),
// status/TSDB, targets, rules, alerts, federate, remote read, admin.
var routes = []route{
	{"/api/v1/query", getPost, map[string]paramKind{
		"query": promql, "time": plain, "timeout": plain, "limit": plain, "stats": plain, "lookback_delta": plain,
	}},
	{"/api/v1/query_range", getPost, map[string]paramKind{
		"query": promql, "start": plain, "end": plain, "step": plain, "timeout": plain, "limit": plain, "stats": plain, "lookback_delta": plain,
	}},
	{"/api/v1/query_exemplars", getPost, map[string]paramKind{"query": promql, "start": plain, "end": plain}},
	{"/api/v1/series", getPost, with(common, map[string]paramKind{"match[]": matchers})},
	{"/api/v1/labels", getPost, with(common, map[string]paramKind{"match[]": matchers})},
	{"/api/v1/label/{name}/values", getOnly, with(common, map[string]paramKind{"match[]": matchers})},
}

// AccessFunc returns the access of the user of r.
type AccessFunc func(r *http.Request) (policy.Access, bool)

// Handler serves the metrics routes.
type Handler struct {
	proxy  http.Handler
	tenant string
	label  string
	access AccessFunc
}

// New returns a Handler. tenant may be empty.
func New(proxy http.Handler, tenant, label string, access AccessFunc) *Handler {
	return &Handler{proxy: proxy, tenant: tenant, label: label, access: access}
}

// Register adds the routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	for _, rt := range routes {
		for _, m := range rt.methods {
			mux.HandleFunc(m+" "+Prefix+rt.path, h.serve(rt))
		}
	}
	mux.HandleFunc("GET "+Prefix+"/api/v1/status/buildinfo", h.serveInfo)
}

func (h *Handler) headers() http.Header {
	hdr := http.Header{}
	if h.tenant != "" {
		hdr.Set(TenantHeader, h.tenant)
	}
	return hdr
}

func (h *Handler) serveInfo(w http.ResponseWriter, r *http.Request) {
	r.URL.Path = strings.TrimPrefix(r.URL.Path, Prefix)
	r.URL.RawPath = ""
	r.URL.RawQuery = ""
	r.Body = http.NoBody
	r.ContentLength = 0
	h.proxy.ServeHTTP(w, upstream.WithHeaders(r, h.headers()))
}

func (h *Handler) serve(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := h.access(r)
		if !ok {
			apiError(w, http.StatusForbidden, "forbidden")
			return
		}
		// ParseForm reads the URL query and, for POST, a form body.
		if err := r.ParseForm(); err != nil {
			apiError(w, http.StatusBadRequest, "invalid form: "+err.Error())
			return
		}
		var enforcer *injectproxy.PromQLEnforcer
		var matcher *labels.Matcher
		if !a.Admin {
			m, err := a.Matcher(h.label)
			if err != nil {
				apiError(w, http.StatusForbidden, "forbidden")
				return
			}
			matcher = m
			// errorOnReplace: a query for a label value the user may not
			// read is an error instead of silently returning nothing.
			enforcer = injectproxy.NewPromQLEnforcer(true, m)
		}
		out, err := rebuild(r.Form, rt.params, enforcer, matcher)
		if err != nil {
			apiError(w, http.StatusBadRequest, err.Error())
			return
		}

		r.URL.Path = strings.TrimPrefix(r.URL.Path, Prefix)
		r.URL.RawPath = ""
		encoded := out.Encode()
		if r.Method == http.MethodPost {
			r.URL.RawQuery = ""
			r.ContentLength = int64(len(encoded))
			r.Body = io.NopCloser(strings.NewReader(encoded))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			r.URL.RawQuery = encoded
			r.Body = http.NoBody
			r.ContentLength = 0
		}
		h.proxy.ServeHTTP(w, upstream.WithHeaders(r, h.headers()))
	}
}

// rebuild returns the parameters to send upstream: only those listed in
// params, a single value each except match[], with the policy enforced.
// enforcer and matcher are nil for admins.
func rebuild(in url.Values, params map[string]paramKind, enforcer *injectproxy.PromQLEnforcer, matcher *labels.Matcher) (url.Values, error) {
	out := url.Values{}
	for name, kind := range params {
		values := in[name]
		if len(values) == 0 {
			continue
		}
		if kind != matchers && len(values) > 1 {
			return nil, errors.New("parameter " + name + " given more than once")
		}
		switch kind {
		case plain:
			out.Set(name, values[0])
		case promql:
			q := values[0]
			if enforcer != nil {
				var err error
				q, err = enforcer.Enforce(q)
				if err != nil {
					return nil, err
				}
			}
			out.Set(name, q)
		case matchers:
			for _, sel := range values {
				enforced, err := enforceSelector(sel, enforcer)
				if err != nil {
					return nil, err
				}
				out.Add(name, enforced)
			}
		}
	}
	if matcher != nil {
		// Routes with match[] must never be unrestricted: without a
		// selector Prometheus returns everything.
		for name, kind := range params {
			if kind == matchers && len(out[name]) == 0 {
				out.Set(name, "{"+matcher.String()+"}")
			}
		}
	}
	return out, nil
}

func enforceSelector(sel string, enforcer *injectproxy.PromQLEnforcer) (string, error) {
	ms, err := parser.NewParser(parser.Options{}).ParseMetricSelector(sel)
	if err != nil {
		return "", err
	}
	if enforcer != nil {
		ms, err = enforcer.EnforceMatchers(ms)
		if err != nil {
			return "", err
		}
	}
	parts := make([]string, len(ms))
	for i, m := range ms {
		parts[i] = m.String()
	}
	return "{" + strings.Join(parts, ", ") + "}", nil
}

func apiError(w http.ResponseWriter, status int, msg string) {
	errType := "bad_data"
	if status == http.StatusForbidden {
		errType = "forbidden"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "error", "errorType": errType, "error": msg})
}
