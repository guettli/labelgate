// Package loki forwards log queries to Loki 4+ with its built-in label-based
// access control (lbac.enabled: true).
//
// labelgate does not rewrite LogQL. It sends the user's policy in the
// X-Prom-Label-Policy header and Loki filters the streams itself, in every
// component that reads data. Only routes that Loki is verified to filter are
// forwarded; everything else is refused.
package loki

import (
	"net/http"
	"net/url"

	"github.com/guettli/labelgate/internal/policy"
	"github.com/guettli/labelgate/internal/upstream"
)

const (
	// TenantHeader names the Loki tenant.
	TenantHeader = "X-Scope-OrgID"
	// PolicyHeader carries "<tenant>:<path-escaped selector>" values.
	PolicyHeader = "X-Prom-Label-Policy"
)

// dataRoutes are the GET routes whose results Loki's LBAC is verified to
// filter (Loki 4.0.0-rc.6, see the integration tests). Not on the list, and
// therefore refused: tail (not filtered by Loki), patterns (the pattern
// ingester ignores the policy), push, delete, rules and every admin route.
var dataRoutes = []string{
	"/loki/api/v1/query",
	"/loki/api/v1/query_range",
	"/loki/api/v1/labels",
	"/loki/api/v1/label/{name}/values",
	"/loki/api/v1/series",
	"/loki/api/v1/index/stats",
	"/loki/api/v1/index/volume",
	"/loki/api/v1/index/volume_range",
	"/loki/api/v1/detected_labels",
	"/loki/api/v1/detected_fields",
	"/loki/api/v1/detected_field/{name}/values",
}

// infoRoutes return no log data and are forwarded without a policy.
// Grafana reads the build info to decide which features Loki supports.
var infoRoutes = []string{
	"/loki/api/v1/status/buildinfo",
}

// AccessFunc returns the access of the user of r.
type AccessFunc func(r *http.Request) (policy.Access, bool)

// Handler serves the Loki routes.
type Handler struct {
	proxy   http.Handler
	tenant  string
	tenants []string
	label   string
	access  AccessFunc
}

// New returns a Handler. tenants is tenant split on "|".
func New(proxy http.Handler, tenant string, tenants []string, label string, access AccessFunc) *Handler {
	return &Handler{proxy: proxy, tenant: tenant, tenants: tenants, label: label, access: access}
}

// Register adds the routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	for _, p := range dataRoutes {
		mux.HandleFunc("GET "+p, h.serveData)
	}
	for _, p := range infoRoutes {
		mux.HandleFunc("GET "+p, h.serveInfo)
	}
}

func (h *Handler) serveInfo(w http.ResponseWriter, r *http.Request) {
	hdr := http.Header{}
	hdr.Set(TenantHeader, h.tenant)
	h.forward(w, r, hdr)
}

func (h *Handler) serveData(w http.ResponseWriter, r *http.Request) {
	a, ok := h.access(r)
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	hdr := http.Header{}
	hdr.Set(TenantHeader, h.tenant)
	if !a.Admin {
		values, err := PolicyHeaderValues(h.tenants, h.label, a)
		if err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		hdr[PolicyHeader] = values
	}
	h.forward(w, r, hdr)
}

func (h *Handler) forward(w http.ResponseWriter, r *http.Request, hdr http.Header) {
	r = upstream.WithHeaders(r, hdr)
	r.Body = http.NoBody
	r.ContentLength = 0
	h.proxy.ServeHTTP(w, r)
}

// PolicyHeaderValues returns one X-Prom-Label-Policy value per tenant, in the
// form Loki parses: "<tenant>:<url.PathEscape(selector)>". There is one
// selector per tenant, so Loki's volume endpoint, which ignores tenants with
// more than one policy, is filtered too.
func PolicyHeaderValues(tenants []string, label string, a policy.Access) ([]string, error) {
	m, err := a.Matcher(label)
	if err != nil {
		return nil, err
	}
	selector := url.PathEscape("{" + m.String() + "}")
	values := make([]string, len(tenants))
	for i, t := range tenants {
		values[i] = t + ":" + selector
	}
	return values, nil
}
