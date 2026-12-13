package prom

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/guettli/labelgate/internal/config"
	"github.com/guettli/labelgate/internal/policy"
	"github.com/guettli/labelgate/internal/upstream"
)

type recorded struct {
	method, path string
	query        url.Values
	body         url.Values
	header       http.Header
}

func setup(t *testing.T, tenant string, access *policy.Access) (*http.ServeMux, *[]recorded) {
	t.Helper()
	return setupWith(t, tenant, false, access)
}

func setupWith(t *testing.T, tenant string, tenantPerValue bool, access *policy.Access) (*http.ServeMux, *[]recorded) {
	t.Helper()
	var got []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body, _ := url.ParseQuery(string(b))
		got = append(got, recorded{r.Method, r.URL.Path, r.URL.Query(), body, r.Header.Clone()})
		_, _ = w.Write([]byte(`{"status":"success"}`))
	}))
	t.Cleanup(srv.Close)
	p, err := upstream.New(&config.Upstream{URL: srv.URL + "/mimir"})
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
	New(p, tenant, "system", 4096, accessFn).TenantPerValue(tenantPerValue).Register(mux)
	return mux, &got
}

func do(t *testing.T, mux http.Handler, method, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, target, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

var restricted = &policy.Access{Values: []string{"a", "b"}}

func TestQueryIsEnforced(t *testing.T) {
	mux, got := setup(t, "prod", restricted)
	w := do(t, mux, http.MethodGet, Prefix+"/api/v1/query?query=sum(rate(http_requests_total[5m]))+or+up&time=1&unknown=x", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	r := (*got)[0]
	if r.path != "/mimir/api/v1/query" {
		t.Errorf("path %q", r.path)
	}
	want := `sum(rate(http_requests_total{system=~"a|b"}[5m])) or up{system=~"a|b"}`
	if q := r.query.Get("query"); q != want {
		t.Errorf("query = %q, want %q", q, want)
	}
	if r.query.Get("time") != "1" || r.query.Has("unknown") {
		t.Errorf("params %v", r.query)
	}
	if r.header.Get(TenantHeader) != "prod" {
		t.Errorf("tenant %q", r.header.Get(TenantHeader))
	}
}

func TestQueryKeepsNarrowerUserMatcher(t *testing.T) {
	mux, got := setup(t, "", restricted)
	do(t, mux, http.MethodGet, Prefix+"/api/v1/query?query="+url.QueryEscape(`up{system="a"}`), nil)
	if q := (*got)[0].query.Get("query"); q != `up{system="a",system=~"a|b"}` {
		t.Errorf("query = %q", q)
	}
	if h := (*got)[0].header.Get(TenantHeader); h != "" {
		t.Errorf("tenant header without tenant: %q", h)
	}
}

func TestQueryRejected(t *testing.T) {
	mux, got := setup(t, "", restricted)
	tests := map[string]string{
		"forbidden value": Prefix + "/api/v1/query?query=" + url.QueryEscape(`up{system="c"}`),
		"parse error":     Prefix + "/api/v1/query?query=" + url.QueryEscape(`up{`),
		"duplicate query": Prefix + "/api/v1/query?query=up&query=" + url.QueryEscape(`up{system="c"}`),
		"bad match":       Prefix + "/api/v1/series?match[]=" + url.QueryEscape(`{`),
		"forbidden match": Prefix + "/api/v1/series?match[]=" + url.QueryEscape(`{system="c"}`),
	}
	for name, target := range tests {
		w := do(t, mux, http.MethodGet, target, nil)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"status":"error"`) {
			t.Errorf("%s: status %d body %s", name, w.Code, w.Body)
		}
	}
	if len(*got) != 0 {
		t.Fatalf("forwarded %+v", *got)
	}
}

func TestPostQuery(t *testing.T) {
	mux, got := setup(t, "", restricted)
	form := url.Values{"query": {"up"}, "start": {"1"}, "end": {"2"}, "step": {"15"}}
	// A second query in the URL counts as a duplicate, not as a bypass.
	w := do(t, mux, http.MethodPost, Prefix+"/api/v1/query_range?query="+url.QueryEscape(`up{system="c"}`), form)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("query in URL and body: status %d", w.Code)
	}
	w = do(t, mux, http.MethodPost, Prefix+"/api/v1/query_range", form)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	r := (*got)[0]
	if r.method != http.MethodPost || len(r.query) != 0 {
		t.Errorf("method %s query %v", r.method, r.query)
	}
	if r.body.Get("query") != `up{system=~"a|b"}` || r.body.Get("step") != "15" {
		t.Errorf("body %v", r.body)
	}
}

func TestMatchers(t *testing.T) {
	mux, got := setup(t, "", restricted)
	// No match[]: one is added, so the result is never unrestricted.
	do(t, mux, http.MethodGet, Prefix+"/api/v1/labels?start=1", nil)
	do(t, mux, http.MethodGet, Prefix+"/api/v1/label/job/values", nil)
	// Each match[] is enforced; "match" without brackets is dropped.
	do(t, mux, http.MethodGet, Prefix+"/api/v1/series?match[]=up&match[]="+url.QueryEscape(`{job="x"}`)+"&match="+url.QueryEscape(`{system="c"}`), nil)
	do(t, mux, http.MethodPost, Prefix+"/api/v1/series", url.Values{"match[]": {"up"}})

	if len(*got) != 4 {
		t.Fatalf("forwarded %d", len(*got))
	}
	sel := `{system=~"a|b"}`
	if m := (*got)[0].query["match[]"]; len(m) != 1 || m[0] != sel || (*got)[0].query.Get("start") != "1" {
		t.Errorf("labels: %v", (*got)[0].query)
	}
	if (*got)[1].path != "/mimir/api/v1/label/job/values" || (*got)[1].query.Get("match[]") != sel {
		t.Errorf("label values: %s %v", (*got)[1].path, (*got)[1].query)
	}
	series := (*got)[2].query
	if len(series["match[]"]) != 2 || series["match[]"][0] != `{__name__="up", system=~"a|b"}` ||
		series["match[]"][1] != `{job="x", system=~"a|b"}` || series.Has("match") {
		t.Errorf("series: %v", series)
	}
	if b := (*got)[3].body["match[]"]; len(b) != 1 || b[0] != `{__name__="up", system=~"a|b"}` {
		t.Errorf("series POST: %v", (*got)[3].body)
	}
}

func TestAdminIsNotRewritten(t *testing.T) {
	mux, got := setup(t, "", &policy.Access{Admin: true})
	do(t, mux, http.MethodGet, Prefix+"/api/v1/query?query=up&evil=1", nil)
	do(t, mux, http.MethodGet, Prefix+"/api/v1/series?match[]=up", nil)
	if q := (*got)[0].query; q.Get("query") != "up" || q.Has("evil") {
		t.Errorf("query %v", q)
	}
	if m := (*got)[1].query.Get("match[]"); m != `{__name__="up"}` {
		t.Errorf("match %q", m)
	}
}

func TestRefusedAndForbidden(t *testing.T) {
	mux, got := setup(t, "", restricted)
	for _, target := range []string{
		Prefix + "/api/v1/status/tsdb",
		Prefix + "/api/v1/targets",
		Prefix + "/federate?match[]=up",
		Prefix + "/api/v1/read",
		"/api/v1/query?query=up",
	} {
		if w := do(t, mux, http.MethodGet, target, nil); w.Code != http.StatusNotFound {
			t.Errorf("%s: status %d", target, w.Code)
		}
	}
	if w := do(t, mux, http.MethodPost, Prefix+"/api/v1/label/job/values", url.Values{}); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST label values: status %d", w.Code)
	}

	mux, got2 := setup(t, "", nil)
	if w := do(t, mux, http.MethodGet, Prefix+"/api/v1/query?query=up", nil); w.Code != http.StatusForbidden {
		t.Errorf("no access: status %d", w.Code)
	}
	mux, got3 := setup(t, "", &policy.Access{})
	if w := do(t, mux, http.MethodGet, Prefix+"/api/v1/query?query=up", nil); w.Code != http.StatusForbidden {
		t.Errorf("empty access: status %d", w.Code)
	}
	if len(*got)+len(*got2)+len(*got3) != 0 {
		t.Fatal("forwarded")
	}
}

func TestBadForm(t *testing.T) {
	mux, got := setup(t, "", restricted)
	r := httptest.NewRequest(http.MethodPost, Prefix+"/api/v1/query", strings.NewReader("%zz"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || len(*got) != 0 {
		t.Fatalf("status %d", w.Code)
	}
}

func TestBuildInfo(t *testing.T) {
	mux, got := setup(t, "prod", nil)
	if w := do(t, mux, http.MethodGet, Prefix+"/api/v1/status/buildinfo?x=1", nil); w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	r := (*got)[0]
	if r.path != "/mimir/api/v1/status/buildinfo" || len(r.query) != 0 || r.header.Get(TenantHeader) != "prod" {
		t.Fatalf("%+v", r)
	}
}

func TestSizeLimits(t *testing.T) {
	mux, got := setup(t, "", restricted)
	deep := strings.Repeat("(", MaxNesting+1) + "up" + strings.Repeat(")", MaxNesting+1)
	tests := map[string]string{
		"long query": Prefix + "/api/v1/query?query=" + url.QueryEscape("up+"+strings.Repeat("up+", 2000)+"up"),
		"deep query": Prefix + "/api/v1/query?query=" + url.QueryEscape(deep),
		"long match": Prefix + "/api/v1/series?match[]=" + url.QueryEscape(`{job="`+strings.Repeat("x", 5000)+`"}`),
	}
	for name, target := range tests {
		if w := do(t, mux, http.MethodGet, target, nil); w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, w.Code)
		}
	}
	// Brackets inside string literals do not count.
	ok := `up{job="` + strings.Repeat("(", MaxNesting+5) + `"}`
	if w := do(t, mux, http.MethodGet, Prefix+"/api/v1/query?query="+url.QueryEscape(ok), nil); w.Code != http.StatusOK {
		t.Errorf("brackets in a string: status %d: %s", w.Code, w.Body)
	}
	if len(*got) != 1 {
		t.Fatalf("forwarded %d", len(*got))
	}
}

func TestNesting(t *testing.T) {
	tests := map[string]int{
		`up`:               0,
		`sum(rate(x[5m]))`: 3,
		`x{a="(("}`:        1,
		`x{a='\'(('}`:      1,
		"x{a=`\\`}":        1,
		`x{a="\"("}`:       1,
		`((a))`:            2,
	}
	for in, want := range tests {
		if got := nesting(in); got != want {
			t.Errorf("nesting(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestPostContentTypeIsEnforced(t *testing.T) {
	mux, got := setup(t, "", restricted)
	r := httptest.NewRequest(http.MethodPost, Prefix+"/api/v1/labels", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Connection", "Content-Type")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	last := (*got)[0]
	if ct := last.header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
		t.Errorf("content type %q", ct)
	}
	if m := last.body.Get("match[]"); m != `{system=~"a|b"}` {
		t.Errorf("match[] %q", m)
	}
}

func TestTenantPerValue(t *testing.T) {
	mux, got := setupWith(t, "a|b|c", true, restricted)
	if w := do(t, mux, http.MethodGet, Prefix+"/api/v1/query?query=up", nil); w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if w := do(t, mux, http.MethodGet, Prefix+"/api/v1/series", nil); w.Code != http.StatusOK {
		t.Fatalf("series: status %d: %s", w.Code, w.Body)
	}
	if w := do(t, mux, http.MethodGet, Prefix+"/api/v1/metadata?limit=1", nil); w.Code != http.StatusOK {
		t.Fatalf("metadata: status %d: %s", w.Code, w.Body)
	}
	q, series, md := (*got)[0], (*got)[1], (*got)[2]
	if q.query.Get("query") != "up" || q.header.Get(TenantHeader) != "a|b" {
		t.Errorf("query %q, tenant %q", q.query.Get("query"), q.header.Get(TenantHeader))
	}
	// No match[] is added: the tenant restricts, not a selector. Mimir
	// refuses series without match[].
	if series.query.Has("match[]") || series.header.Get(TenantHeader) != "a|b" {
		t.Errorf("series %v, tenant %q", series.query, series.header.Get(TenantHeader))
	}
	if md.path != "/mimir/api/v1/metadata" || md.query.Get("limit") != "1" || md.header.Get(TenantHeader) != "a|b" {
		t.Errorf("metadata %s %v, tenant %q", md.path, md.query, md.header.Get(TenantHeader))
	}

	mux, got = setupWith(t, "a|b|c", true, &policy.Access{Admin: true})
	do(t, mux, http.MethodGet, Prefix+"/api/v1/query?query=up", nil)
	if h := (*got)[0].header.Get(TenantHeader); h != "a|b|c" {
		t.Errorf("admin tenant %q", h)
	}

	mux, got = setupWith(t, "a|b|c", true, &policy.Access{})
	for _, target := range []string{"/api/v1/query?query=up", "/api/v1/metadata"} {
		if w := do(t, mux, http.MethodGet, Prefix+target, nil); w.Code != http.StatusForbidden {
			t.Errorf("%s no values: status %d", target, w.Code)
		}
	}
	if len(*got) != 0 {
		t.Errorf("forwarded %d", len(*got))
	}
}
