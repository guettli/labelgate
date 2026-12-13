package prom

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/guettli/labelgate/internal/config"
	"github.com/guettli/labelgate/internal/policy"
	"github.com/guettli/labelgate/internal/upstream"
)

const upstreamMetadata = `{"status":"success","data":{
	"http_requests_total":[{"type":"counter","help":"h","unit":""}],
	"http_request_duration_seconds":[{"type":"histogram","help":"h","unit":""}],
	"foo":[{"type":"counter","help":"openmetrics","unit":""}],
	"secret_total":[{"type":"counter","help":"h","unit":""}],
	"gauge_of_c":[{"type":"gauge","help":"h","unit":""}]},
	"warnings":["partial response"]}`

// metadataSetup serves label values and metadata like a backend and
// records the requests.
func metadataSetup(t *testing.T, access policy.Access, handler http.HandlerFunc) (http.Handler, *[]*http.Request) {
	t.Helper()
	var got []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Clone(r.Context()))
		if handler != nil {
			handler(w, r)
			return
		}
		switch r.URL.Path {
		case "/api/v1/label/__name__/values":
			_, _ = w.Write([]byte(`{"status":"success","data":["http_requests_total","http_request_duration_seconds_bucket","foo_total","gauge_of_c_count"]}`))
		case "/api/v1/metadata":
			_, _ = w.Write([]byte(upstreamMetadata))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	p, err := upstream.New(&config.Upstream{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	New(p, "prod", "system", 4096, func(*http.Request) (policy.Access, bool) { return access, true }).Register(mux)
	return mux, &got
}

func metadataNames(t *testing.T, w *httptest.ResponseRecorder) []string {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var resp struct {
		Status string                     `json:"status"`
		Data   map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Status != "success" {
		t.Fatalf("decode %s: %v", w.Body, err)
	}
	var names []string
	for n := range resp.Data {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func TestMetadataIsFiltered(t *testing.T) {
	mux, got := metadataSetup(t, *restricted, nil)
	w := do(t, mux, http.MethodGet, Prefix+"/api/v1/metadata?metric=x&limit_per_metric=2&unknown=1", nil)
	want := []string{"foo", "http_request_duration_seconds", "http_requests_total"}
	if names := metadataNames(t, w); !slices.Equal(names, want) {
		t.Errorf("names %v, want %v", names, want)
	}
	if !strings.Contains(w.Body.String(), `"warnings":["partial response"]`) {
		t.Errorf("warnings dropped: %s", w.Body)
	}
	if len(*got) != 2 {
		t.Fatalf("%d upstream requests", len(*got))
	}
	names, md := (*got)[0], (*got)[1]
	if q := names.URL.Query(); q.Get("match[]") != `{system=~"a|b"}` || q.Get("start") == "" {
		t.Errorf("label values params %v", q)
	}
	if q := md.URL.Query(); q.Get("metric") != "x" || q.Get("limit_per_metric") != "2" || q.Has("unknown") || q.Has("limit") {
		t.Errorf("metadata params %v", q)
	}
	for _, r := range *got {
		if r.Header.Get("X-Scope-OrgID") != "prod" {
			t.Errorf("%s: tenant %q", r.URL.Path, r.Header.Get("X-Scope-OrgID"))
		}
	}
}

func TestMetadataLimit(t *testing.T) {
	mux, got := metadataSetup(t, *restricted, nil)
	w := do(t, mux, http.MethodGet, Prefix+"/api/v1/metadata?limit=2", nil)
	if names := metadataNames(t, w); !slices.Equal(names, []string{"foo", "http_request_duration_seconds"}) {
		t.Errorf("names %v", names)
	}
	if (*got)[1].URL.Query().Has("limit") {
		t.Error("limit sent upstream, before filtering")
	}
	// As in Prometheus, limit=0 returns nothing and a negative limit all.
	if names := metadataNames(t, do(t, mux, http.MethodGet, Prefix+"/api/v1/metadata?limit=0", nil)); len(names) != 0 {
		t.Errorf("limit 0: %v", names)
	}
	if names := metadataNames(t, do(t, mux, http.MethodGet, Prefix+"/api/v1/metadata?limit=-1", nil)); len(names) != 3 {
		t.Errorf("limit -1: %v", names)
	}
}

func TestMetadataAdmin(t *testing.T) {
	mux, got := metadataSetup(t, policy.Access{Admin: true}, nil)
	w := do(t, mux, http.MethodGet, Prefix+"/api/v1/metadata?limit=1&unknown=1", nil)
	if names := metadataNames(t, w); len(names) != 5 {
		t.Errorf("admin: %v", names)
	}
	if len(*got) != 1 || (*got)[0].URL.RawQuery != "limit=1" {
		t.Errorf("upstream requests %d, query %q", len(*got), (*got)[0].URL.RawQuery)
	}
}

func TestMetadataErrors(t *testing.T) {
	failing := func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}
	garbage := func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}
	metadataFails := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/metadata" {
			failing(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}
	tests := []struct {
		name    string
		access  policy.Access
		handler http.HandlerFunc
		target  string
		want    int
	}{
		{"duplicate param", *restricted, nil, "?metric=a&metric=b", http.StatusBadRequest},
		{"bad limit", *restricted, nil, "?limit=x", http.StatusBadRequest},
		{"no values", policy.Access{}, nil, "", http.StatusForbidden},
		{"names fail", *restricted, failing, "", http.StatusBadGateway},
		{"names garbage", *restricted, garbage, "", http.StatusBadGateway},
		{"metadata fails", *restricted, metadataFails, "", http.StatusBadGateway},
	}
	for _, tt := range tests {
		mux, _ := metadataSetup(t, tt.access, tt.handler)
		if w := do(t, mux, http.MethodGet, Prefix+"/api/v1/metadata"+tt.target, nil); w.Code != tt.want {
			t.Errorf("%s: status %d, want %d: %s", tt.name, w.Code, tt.want, w.Body)
		}
	}

	mux, _ := setup(t, "", nil)
	if w := do(t, mux, http.MethodGet, Prefix+"/api/v1/metadata", nil); w.Code != http.StatusForbidden {
		t.Errorf("no access: status %d", w.Code)
	}
}

func TestMetadataTooLarge(t *testing.T) {
	big := func(w http.ResponseWriter, _ *http.Request) {
		chunk := make([]byte, 1<<20)
		for range maxMetadataBytes>>20 + 1 {
			_, _ = w.Write(chunk)
		}
	}
	mux, _ := metadataSetup(t, *restricted, big)
	if w := do(t, mux, http.MethodGet, Prefix+"/api/v1/metadata", nil); w.Code != http.StatusBadGateway {
		t.Errorf("status %d", w.Code)
	}
}

func TestFilterMetadataKeepsOnlyVisibleFamilies(t *testing.T) {
	md := map[string][]metadataEntry{
		"hist":   {{Type: "histogram"}},
		"gauge":  {{Type: "gauge"}},
		"om":     {{Type: "counter"}},
		"mixed":  {{Type: "gauge", Help: "of c"}, {Type: "summary", Help: "of a"}},
		"exact":  {{Type: "gauge"}},
		"hidden": {{Type: "counter"}},
	}
	// gauge_count and mixed_sum are visible series, but a gauge has no
	// _count or _sum series: they belong to other metrics.
	visible := []string{"hist_sum", "gauge_count", "om_total", "mixed_sum", "exact"}
	got := filterMetadata(md, visible, -1)
	want := map[string][]metadataEntry{
		"hist":  {{Type: "histogram"}},
		"om":    {{Type: "counter"}},
		"mixed": {{Type: "summary", Help: "of a"}},
		"exact": {{Type: "gauge"}},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for f, entries := range want {
		if !slices.Equal(got[f], entries) {
			t.Errorf("%s: %v, want %v", f, got[f], entries)
		}
	}
	if got := filterMetadata(md, visible, 2); len(got) != 2 || got["exact"] == nil || got["hist"] == nil {
		t.Errorf("limit 2: %v", got)
	}
}
