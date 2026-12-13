package loki

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/prometheus/prometheus/promql/parser"

	"github.com/guettli/labelgate/internal/config"
	"github.com/guettli/labelgate/internal/policy"
	"github.com/guettli/labelgate/internal/upstream"
)

type recorded struct {
	method, path, query string
	header              http.Header
}

func setup(t *testing.T, tenant string, access *policy.Access) (*http.ServeMux, *[]recorded) {
	t.Helper()
	return setupWith(t, tenant, false, access)
}

func setupWith(t *testing.T, tenant string, tenantPerValue bool, access *policy.Access) (*http.ServeMux, *[]recorded) {
	t.Helper()
	var got []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, recorded{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone()})
	}))
	t.Cleanup(srv.Close)
	p, err := upstream.New(&config.Upstream{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	tenants, err := config.Tenants(tenant)
	if err != nil {
		t.Fatal(err)
	}
	accessFn := func(*http.Request) (policy.Access, bool) {
		if access == nil {
			return policy.Access{}, false
		}
		return *access, true
	}
	mux := http.NewServeMux()
	New(p, tenant, tenants, "system", accessFn).TenantPerValue(tenantPerValue).Register(mux)
	return mux, &got
}

func do(mux http.Handler, method, target string, hdr map[string]string) int {
	r := httptest.NewRequest(method, target, strings.NewReader("body"))
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w.Code
}

func TestDataRoutesCarryPolicy(t *testing.T) {
	mux, got := setup(t, "prod", &policy.Access{Values: []string{"a", "b"}})
	for _, p := range dataRoutes {
		target := strings.NewReplacer("{name}", "job").Replace(p) + "?query=%7Bjob%3D%22x%22%7D"
		code := do(mux, http.MethodGet, target, map[string]string{
			"X-Prom-Label-Policy": "prod:%7Bsystem%3D~%22.%2A%22%7D",
			"X-Scope-OrgID":       "other",
		})
		if code != http.StatusOK {
			t.Fatalf("%s: status %d", p, code)
		}
		last := (*got)[len(*got)-1]
		if last.query != "query=%7Bjob%3D%22x%22%7D" {
			t.Errorf("%s: query changed to %q", p, last.query)
		}
		if v := last.header.Get(TenantHeader); v != "prod" {
			t.Errorf("%s: tenant %q", p, v)
		}
		pol := last.header.Values(PolicyHeader)
		if len(pol) != 1 || pol[0] != `prod:%7Bsystem=~%22a%7Cb%22%7D` {
			t.Errorf("%s: policy %q", p, pol)
		}
	}
}

func TestAdminHasNoPolicy(t *testing.T) {
	mux, got := setup(t, "prod", &policy.Access{Admin: true})
	if code := do(mux, http.MethodGet, "/loki/api/v1/query_range?query=x", map[string]string{"X-Prom-Label-Policy": "prod:x"}); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	h := (*got)[0].header
	if h.Get(TenantHeader) != "prod" || len(h.Values(PolicyHeader)) != 0 {
		t.Fatalf("headers %v", h)
	}
}

func TestInfoRouteWithoutPolicy(t *testing.T) {
	mux, got := setup(t, "prod", nil)
	if code := do(mux, http.MethodGet, "/loki/api/v1/status/buildinfo", nil); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if h := (*got)[0].header; h.Get(TenantHeader) != "prod" || h.Get(PolicyHeader) != "" {
		t.Fatalf("headers %v", h)
	}
}

func TestRefused(t *testing.T) {
	mux, got := setup(t, "prod", &policy.Access{Values: []string{"a"}})
	refused := []struct{ method, path string }{
		{http.MethodGet, "/loki/api/v1/tail?query=x"},
		{http.MethodGet, "/loki/api/v1/patterns?query=x"},
		{http.MethodPost, "/loki/api/v1/push"},
		{http.MethodPost, "/loki/api/v1/query_range"},
		{http.MethodPost, "/loki/api/v1/delete"},
		{http.MethodGet, "/loki/api/v1/rules"},
		{http.MethodGet, "/config"},
		{http.MethodGet, "/loki/api/v1/label/a/b/values"},
	}
	for _, r := range refused {
		if code := do(mux, r.method, r.path, nil); code < 400 {
			t.Errorf("%s %s: status %d", r.method, r.path, code)
		}
	}
	if len(*got) != 0 {
		t.Fatalf("forwarded: %+v", *got)
	}
}

func TestNoAccess(t *testing.T) {
	mux, got := setup(t, "prod", nil)
	if code := do(mux, http.MethodGet, "/loki/api/v1/query?query=x", nil); code != http.StatusForbidden {
		t.Fatalf("status %d", code)
	}
	mux, got2 := setup(t, "prod", &policy.Access{})
	if code := do(mux, http.MethodGet, "/loki/api/v1/query?query=x", nil); code != http.StatusForbidden {
		t.Fatalf("empty access: status %d", code)
	}
	if len(*got)+len(*got2) != 0 {
		t.Fatal("forwarded")
	}
}

func TestPolicyHeaderValues(t *testing.T) {
	values, err := PolicyHeaderValues([]string{"prod", "test"}, "system", policy.Access{Values: []string{"a,b", `q"x`}})
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 2 || !strings.HasPrefix(values[0], "prod:") || !strings.HasPrefix(values[1], "test:") {
		t.Fatalf("values %q", values)
	}
	for _, v := range values {
		// Loki splits the header on ",", so the selector must not contain one.
		if strings.Contains(v, ",") {
			t.Errorf("unescaped comma in %q", v)
		}
		// Decode the way Loki does and parse with the same parser.
		_, enc, _ := strings.Cut(v, ":")
		sel, err := url.PathUnescape(enc)
		if err != nil {
			t.Fatal(err)
		}
		ms, err := parser.NewParser(parser.Options{}).ParseMetricSelector(sel)
		if err != nil {
			t.Fatalf("Loki could not parse %q: %v", sel, err)
		}
		if len(ms) != 1 || !ms[0].Matches("a,b") || !ms[0].Matches(`q"x`) || ms[0].Matches("a") {
			t.Errorf("selector %q matches the wrong values", sel)
		}
	}
	if _, err := PolicyHeaderValues([]string{"prod"}, "system", policy.Access{}); err == nil {
		t.Error("no values: no error")
	}
}

func TestTenantPerValue(t *testing.T) {
	mux, got := setupWith(t, "a|b|c", true, &policy.Access{Values: []string{"a", "b"}})
	if code := do(mux, http.MethodGet, "/loki/api/v1/query_range?query={x=\"y\"}", map[string]string{"X-Scope-OrgID": "c"}); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	h := (*got)[0].header
	if h.Get(TenantHeader) != "a|b" || h.Get(PolicyHeader) != "" {
		t.Errorf("tenant %q, policy %q", h.Get(TenantHeader), h.Get(PolicyHeader))
	}

	mux, got = setupWith(t, "a|b|c", true, &policy.Access{Admin: true})
	do(mux, http.MethodGet, "/loki/api/v1/query_range?query={x=\"y\"}", nil)
	if h := (*got)[0].header; h.Get(TenantHeader) != "a|b|c" || h.Get(PolicyHeader) != "" {
		t.Errorf("admin: tenant %q, policy %q", h.Get(TenantHeader), h.Get(PolicyHeader))
	}

	mux, got = setupWith(t, "a|b|c", true, &policy.Access{})
	if code := do(mux, http.MethodGet, "/loki/api/v1/query_range?query={x=\"y\"}", nil); code != http.StatusForbidden || len(*got) != 0 {
		t.Errorf("no values: status %d, forwarded %d", code, len(*got))
	}
}
