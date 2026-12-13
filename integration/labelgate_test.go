//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guettli/labelgate/internal/auth"
	"github.com/guettli/labelgate/internal/config"
	"github.com/guettli/labelgate/internal/gateway"
	"github.com/guettli/labelgate/internal/testoidc"
)

// startGateway runs labelgate in front of the given upstreams.
func startGateway(t *testing.T, iss *testoidc.Issuer, lokiURL, lokiTenant, promURL, promTenant string) string {
	t.Helper()
	return startGatewayWith(t, iss, `
loki: {url: "`+lokiURL+`", tenant: "`+lokiTenant+`"}
prometheus: {url: "`+promURL+`", tenant: "`+promTenant+`"}
`)
}

// startGatewayWith runs labelgate with the test policy and the given
// upstream configuration.
func startGatewayWith(t *testing.T, iss *testoidc.Issuer, upstreams string) string {
	t.Helper()
	cfg, err := config.Parse([]byte(`
auth: {issuer: "` + iss.URL + `", audience: ` + testoidc.Audience + `}
policy:
  label: system
  groups:
    team-a: [a]
    team-b: [b]
  admin_groups: [platform]
` + upstreams))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(context.Background(), cfg.Auth)
	if err != nil {
		t.Fatal(err)
	}
	h, err := gateway.NewHandler(cfg, authn)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

type client struct {
	t     *testing.T
	base  string
	token string
}

func (c client) do(method, path string, params url.Values, hdr map[string]string) (int, []byte) {
	c.t.Helper()
	var body io.Reader
	target := c.base + path
	if method == http.MethodPost {
		body = strings.NewReader(params.Encode())
	} else if params != nil {
		target += "?" + params.Encode()
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		c.t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func (c client) ok(method, path string, params url.Values, hdr map[string]string) []byte {
	c.t.Helper()
	code, out := c.do(method, path, params, hdr)
	if code != http.StatusOK {
		c.t.Fatalf("%s %s %v: status %d: %s", method, path, params, code, out)
	}
	return out
}

// systems returns the sorted, distinct values of label "system" in a
// Loki or Prometheus response: in data.result[].stream/metric, data[] of
// series, data.volumes or data as a list of strings (label values).
func systems(t *testing.T, body []byte) []string {
	t.Helper()
	var resp struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	var found []string
	addFrom := func(m map[string]string) {
		if v, ok := m["system"]; ok {
			found = append(found, v)
		}
	}
	var result struct {
		Result []struct {
			Stream map[string]string `json:"stream"`
			Metric map[string]string `json:"metric"`
		} `json:"result"`
	}
	var list []json.RawMessage
	switch {
	case json.Unmarshal(resp.Data, &result) == nil && result.Result != nil:
		for _, r := range result.Result {
			addFrom(r.Stream)
			addFrom(r.Metric)
		}
	case json.Unmarshal(resp.Data, &list) == nil:
		for _, raw := range list {
			var s string
			var m map[string]string
			if json.Unmarshal(raw, &s) == nil {
				found = append(found, s)
			} else if json.Unmarshal(raw, &m) == nil {
				addFrom(m)
			}
		}
	}
	slices.Sort(found)
	return slices.Compact(found)
}

func expectSystems(t *testing.T, what string, body []byte, want ...string) {
	t.Helper()
	if got := systems(t, body); !slices.Equal(got, want) {
		t.Errorf("%s: systems %v, want %v\n%s", what, got, want, tail(body, 600))
	}
}

func timeRange() url.Values {
	now := time.Now()
	return url.Values{
		"start": {strconv.FormatInt(now.Add(-time.Hour).UnixNano(), 10)},
		"end":   {strconv.FormatInt(now.Add(time.Minute).UnixNano(), 10)},
	}
}

func with(v url.Values, kv ...string) url.Values {
	out := url.Values{}
	for k, vs := range v {
		out[k] = slices.Clone(vs)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out.Add(kv[i], kv[i+1])
	}
	return out
}

func TestLoki(t *testing.T) {
	lokiURL := startLoki(t, lokiOptions{})
	pushLogs(t, lokiURL, "prod", "it", 30, "a", "b", "c")
	pushLogs(t, lokiURL, "test", "it", 1, "a", "c")

	iss := testoidc.New(t)
	gw := startGateway(t, iss, lokiURL, "prod", "http://127.0.0.1:1", "")
	alice := client{t, gw, iss.Token(t, "alice", "team-a")}
	both := client{t, gw, iss.Token(t, "bob", "team-a", "team-b")}
	admin := client{t, gw, iss.Token(t, "root", "platform")}

	rng := timeRange()
	all := `{job="it"}`
	t.Run("query_range", func(t *testing.T) {
		expectSystems(t, "alice", alice.ok("GET", "/loki/api/v1/query_range", with(rng, "query", all), nil), "a")
		expectSystems(t, "both", both.ok("GET", "/loki/api/v1/query_range", with(rng, "query", all), nil), "a", "b")
		expectSystems(t, "admin", admin.ok("GET", "/loki/api/v1/query_range", with(rng, "query", all), nil), "a", "b", "c")
		expectSystems(t, "forbidden selector", alice.ok("GET", "/loki/api/v1/query_range", with(rng, "query", `{system="c"}`), nil))
	})
	t.Run("metric query", func(t *testing.T) {
		q := `sum by (system) (count_over_time({job="it"}[1h]))`
		expectSystems(t, "alice", alice.ok("GET", "/loki/api/v1/query", url.Values{"query": {q}}, nil), "a")
		expectSystems(t, "range", alice.ok("GET", "/loki/api/v1/query_range", with(rng, "query", q, "step", "60"), nil), "a")
	})
	t.Run("labels", func(t *testing.T) {
		expectSystems(t, "values", alice.ok("GET", "/loki/api/v1/label/system/values", rng, nil), "a")
		expectSystems(t, "values with query", alice.ok("GET", "/loki/api/v1/label/system/values", with(rng, "query", `{system=~".+"}`), nil), "a")
		expectSystems(t, "admin values", admin.ok("GET", "/loki/api/v1/label/system/values", rng, nil), "a", "b", "c")
	})
	t.Run("series", func(t *testing.T) {
		expectSystems(t, "match[]", alice.ok("GET", "/loki/api/v1/series", with(rng, "match[]", all), nil), "a")
		// Loki also reads "match"; native filtering covers it.
		expectSystems(t, "match", alice.ok("GET", "/loki/api/v1/series", with(rng, "match", `{system="c"}`), nil))
		expectSystems(t, "no matcher", alice.ok("GET", "/loki/api/v1/series", rng, nil), "a")
	})
	t.Run("volume", func(t *testing.T) {
		q := with(rng, "query", all, "targetLabels", "system")
		vol := func(c client, path string) []string { return volumeSystems(t, c, path, q) }
		for _, p := range []string{"/loki/api/v1/index/volume", "/loki/api/v1/index/volume_range"} {
			// volume_range occasionally answers empty right after the
			// push; wait until the admin sees all three systems.
			polls := 0
			waitForPoll(t, func(poll string) bool {
				got := volumeSystems(t, admin, p, with(rng, "query", poll, "targetLabels", "system"))
				if polls++; polls%20 == 0 {
					t.Logf("%s: admin still sees %v", p, got)
				}
				return len(got) == 3
			})
			if got := vol(alice, p); !slices.Equal(got, []string{"a"}) {
				t.Errorf("%s alice: %v", p, got)
			}
			if got := vol(both, p); !slices.Equal(got, []string{"a", "b"}) {
				t.Errorf("%s both: %v", p, got)
			}
		}
	})
	// Last, because it moves the data from the ingester to the store: the
	// index stats only count flushed data, and the store path must be
	// filtered too.
	defer t.Run("flushed to the store", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, lokiURL+"/flush", nil)
		if err != nil {
			t.Fatal(err)
		}
		expectStatus(t, req, http.StatusNoContent)
		streamsOf := func(c client, query string) int {
			var s struct {
				Streams int `json:"streams"`
			}
			if err := json.Unmarshal(c.ok("GET", "/loki/api/v1/index/stats", with(rng, "query", query), nil), &s); err != nil {
				t.Fatal(err)
			}
			return s.Streams
		}
		// Loki looked up the stats of {job="it"} before the flush, to plan
		// the earlier queries, and may have that answer cached.
		streams := func(c client) int { return streamsOf(c, `{job="it", stats!="x"}`) }
		waitForPoll(t, func(poll string) bool { return streamsOf(admin, poll) == 3 })
		if a, ad := streams(alice), streams(admin); a != 1 || ad != 3 {
			t.Errorf("stats streams: alice %d admin %d", a, ad)
		}
		expectSystems(t, "query_range", alice.ok("GET", "/loki/api/v1/query_range", with(rng, "query", all), nil), "a")
		expectSystems(t, "series", alice.ok("GET", "/loki/api/v1/series", with(rng, "match[]", all), nil), "a")
		// Loki 4.0.0-rc.6 returns no label values at all for flushed data
		// when a policy is set. Whatever it returns must stay within the
		// policy.
		got := systems(t, alice.ok("GET", "/loki/api/v1/label/system/values", rng, nil))
		if len(got) > 1 || (len(got) == 1 && got[0] != "a") {
			t.Errorf("label values from the store: %v", got)
		}
		t.Logf("label values from the store for alice: %v (admin: %v)", got,
			systems(t, admin.ok("GET", "/loki/api/v1/label/system/values", rng, nil)))
	})
	t.Run("detected labels", func(t *testing.T) {
		body := string(alice.ok("GET", "/loki/api/v1/detected_labels", with(rng, "query", all), nil))
		if strings.Contains(body, `"cardinality":3`) {
			t.Errorf("detected_labels shows all three systems: %s", body)
		}
	})
	t.Run("client headers are ignored", func(t *testing.T) {
		hdr := map[string]string{
			"X-Prom-Label-Policy": `prod:` + url.PathEscape(`{job=~".+"}`),
			"X-Scope-OrgID":       "test",
			"Connection":          "X-Prom-Label-Policy, X-Scope-OrgID",
		}
		expectSystems(t, "spoofed", alice.ok("GET", "/loki/api/v1/query_range", with(rng, "query", all), hdr), "a")
	})
	t.Run("refused routes", func(t *testing.T) {
		for _, p := range []string{"/loki/api/v1/patterns", "/loki/api/v1/tail", "/loki/api/v1/push"} {
			if code, _ := alice.do("GET", p, with(rng, "query", all), nil); code < 400 {
				t.Errorf("%s: status %d", p, code)
			}
		}
		if code, _ := alice.do("POST", "/loki/api/v1/query_range", with(rng, "query", all), nil); code < 400 {
			t.Errorf("POST: status %d", code)
		}
	})
	t.Run("unauthenticated", func(t *testing.T) {
		anon := client{t, gw, ""}
		if code, _ := anon.do("GET", "/loki/api/v1/query_range", with(rng, "query", all), nil); code != http.StatusUnauthorized {
			t.Errorf("status %d", code)
		}
		other := client{t, gw, iss.Token(t, "eve", "nobody")}
		if code, _ := other.do("GET", "/loki/api/v1/query_range", with(rng, "query", all), nil); code != http.StatusForbidden {
			t.Errorf("no group: status %d", code)
		}
	})
	t.Run("buildinfo", func(t *testing.T) {
		if !strings.Contains(string(alice.ok("GET", "/loki/api/v1/status/buildinfo", nil, nil)), "version") {
			t.Error("no version")
		}
	})
	t.Run("two tenants", func(t *testing.T) {
		gw2 := startGateway(t, iss, lokiURL, "prod|test", "http://127.0.0.1:1", "")
		c := client{t, gw2, alice.token}
		var resp struct {
			Data struct {
				Result []struct {
					Stream map[string]string `json:"stream"`
				} `json:"result"`
			} `json:"data"`
		}
		if err := json.Unmarshal(c.ok("GET", "/loki/api/v1/query_range", with(rng, "query", all), nil), &resp); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range resp.Data.Result {
			got = append(got, r.Stream["__tenant_id__"]+"/"+r.Stream["system"])
		}
		slices.Sort(got)
		if !slices.Equal(got, []string{"prod/a", "test/a"}) {
			t.Errorf("streams %v", got)
		}
	})
}

// volumeSystems returns the distinct systems in a Loki volume response.
func volumeSystems(t *testing.T, c client, path string, q url.Values) []string {
	t.Helper()
	var resp struct {
		Data struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(c.ok("GET", path, q, nil), &resp); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range resp.Data.Result {
		out = append(out, r.Metric["system"])
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// waitFor polls cond for up to 60 seconds. Some Loki endpoints answer
// empty for a moment right after a push.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 60s")
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// waitForPoll is waitFor for Loki requests that may be cached: cond gets
// a query for {job="it"} that differs on each call, so an early, empty
// answer is not cached and returned on every poll.
func waitForPoll(t *testing.T, cond func(poll string) bool) {
	t.Helper()
	i := 0
	waitFor(t, func() bool {
		i++
		return cond(`{job="it", poll!="` + strconv.Itoa(i) + `"}`)
	})
}

var testSeries = []map[string]string{
	{"__name__": "it_requests_total", "system": "a", "job": "it"},
	{"__name__": "it_requests_total", "system": "b", "job": "it"},
	{"__name__": "it_requests_total", "system": "c", "job": "it"},
	{"__name__": "it_secret_total", "system": "c", "job": "it", "customer_of_c": "acme"},
	{"__name__": "it_unlabelled_total", "job": "it"},
}

func TestPrometheus(t *testing.T) {
	promURL, _ := startPrometheus(t, "{}")
	pushMetrics(t, promURL+"/api/v1/write", "", testSeries...)
	testMetrics(t, promURL, "")
}

func TestThanos(t *testing.T) {
	promURL, queryURL := startThanos(t)
	pushMetrics(t, promURL+"/api/v1/write", "", testSeries...)
	testMetrics(t, queryURL, "")
}

func TestMimir(t *testing.T) {
	mimirURL := startMimir(t)
	pushMetrics(t, mimirURL+"/api/v1/push", "prod", testSeries...)
	// Data of another tenant must not show up, not even for admins.
	pushMetrics(t, mimirURL+"/api/v1/push", "other", map[string]string{"__name__": "it_requests_total", "system": "x", "job": "it"})
	testMetrics(t, mimirURL+"/prometheus", "prod")
}

// testMetrics checks through labelgate what each user reads from a backend
// with the Prometheus HTTP API that holds testSeries.
func testMetrics(t *testing.T, backendURL, tenant string) {
	t.Helper()
	iss := testoidc.New(t)
	gw := startGateway(t, iss, "http://127.0.0.1:1", "prod", backendURL, tenant)
	alice := client{t, gw, iss.Token(t, "alice", "team-a")}
	both := client{t, gw, iss.Token(t, "bob", "team-a", "team-b")}
	admin := client{t, gw, iss.Token(t, "root", "platform")}

	// Thanos and Mimir need a moment until written data is queryable.
	deadline := time.Now().Add(60 * time.Second)
	for {
		got := systems(t, admin.ok("GET", "/prometheus/api/v1/query", url.Values{"query": {`{__name__=~"it_.*"}`}}, nil))
		if len(got) == 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Second)
	}

	now := time.Now()
	start, end := strconv.FormatInt(now.Add(-time.Hour).Unix(), 10), strconv.FormatInt(now.Add(time.Minute).Unix(), 10)
	every := `{__name__=~"it_.*"}`

	t.Run("query", func(t *testing.T) {
		expectSystems(t, "alice", alice.ok("GET", "/prometheus/api/v1/query", url.Values{"query": {every}}, nil), "a")
		expectSystems(t, "both", both.ok("GET", "/prometheus/api/v1/query", url.Values{"query": {every}}, nil), "a", "b")
		expectSystems(t, "admin", admin.ok("GET", "/prometheus/api/v1/query", url.Values{"query": {every}}, nil), "a", "b", "c")
		expectSystems(t, "POST", alice.ok("POST", "/prometheus/api/v1/query", url.Values{"query": {every}}, nil), "a")
		q := `sum by (system) (it_requests_total) or sum by (system) (it_secret_total)`
		expectSystems(t, "binary op", alice.ok("GET", "/prometheus/api/v1/query", url.Values{"query": {q}}, nil), "a")
		expectSystems(t, "range", alice.ok("GET", "/prometheus/api/v1/query_range",
			url.Values{"query": {every}, "start": {start}, "end": {end}, "step": {"60"}}, nil), "a")
	})
	t.Run("forbidden value is an error", func(t *testing.T) {
		code, body := alice.do("GET", "/prometheus/api/v1/query", url.Values{"query": {`it_secret_total{system="c"}`}}, nil)
		if code != http.StatusBadRequest {
			t.Errorf("status %d: %s", code, body)
		}
	})
	t.Run("series and labels", func(t *testing.T) {
		expectSystems(t, "series", alice.ok("GET", "/prometheus/api/v1/series",
			url.Values{"match[]": {every}, "start": {start}, "end": {end}}, nil), "a")
		expectSystems(t, "series match alias", alice.ok("GET", "/prometheus/api/v1/series",
			url.Values{"match": {`{system="c"}`}, "start": {start}, "end": {end}}, nil), "a")
		expectSystems(t, "label values", alice.ok("GET", "/prometheus/api/v1/label/system/values", nil, nil), "a")
		expectSystems(t, "admin label values", admin.ok("GET", "/prometheus/api/v1/label/system/values", nil, nil), "a", "b", "c")
		var names struct {
			Data []string `json:"data"`
		}
		if err := json.Unmarshal(alice.ok("GET", "/prometheus/api/v1/label/__name__/values", nil, nil), &names); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(names.Data, []string{"it_requests_total"}) {
			t.Errorf("metric names %v", names.Data)
		}
		if !strings.Contains(string(alice.ok("POST", "/prometheus/api/v1/labels", url.Values{}, nil)), "system") {
			t.Error("labels: no system")
		}
	})
	t.Run("client headers are ignored", func(t *testing.T) {
		hdr := map[string]string{"X-Scope-OrgID": "other", "Connection": "X-Scope-OrgID"}
		expectSystems(t, "spoofed", alice.ok("GET", "/prometheus/api/v1/query", url.Values{"query": {every}}, hdr), "a")
		// Dropping Content-Type would make the backend ignore the body
		// with the injected match[], and list every label name.
		hdr = map[string]string{"Connection": "Content-Type"}
		if body := string(alice.ok("POST", "/prometheus/api/v1/labels", url.Values{}, hdr)); strings.Contains(body, "customer_of_c") {
			t.Errorf("label names of other systems: %s", body)
		}
		if body := string(admin.ok("POST", "/prometheus/api/v1/labels", url.Values{}, nil)); !strings.Contains(body, "customer_of_c") {
			t.Errorf("admin does not see customer_of_c: %s", body)
		}
		expectSystems(t, "series", alice.ok("POST", "/prometheus/api/v1/series", url.Values{"match[]": {every}}, hdr), "a")
	})
	t.Run("metadata", func(t *testing.T) {
		metadata := func(c client, params url.Values) []string {
			var resp struct {
				Data map[string]json.RawMessage `json:"data"`
			}
			if err := json.Unmarshal(c.ok("GET", "/prometheus/api/v1/metadata", params, nil), &resp); err != nil {
				t.Fatal(err)
			}
			var names []string
			for n := range resp.Data {
				if strings.HasPrefix(n, "it_") {
					names = append(names, n)
				}
			}
			slices.Sort(names)
			return names
		}
		// Mimir stores remote-written metadata asynchronously.
		waitFor(t, func() bool { return len(metadata(admin, nil)) == 3 })
		if got := metadata(alice, nil); !slices.Equal(got, []string{"it_requests_total"}) {
			t.Errorf("alice: %v", got)
		}
		if got := metadata(alice, url.Values{"metric": {"it_secret_total"}}); len(got) != 0 {
			t.Errorf("alice, metric of another system: %v", got)
		}
		if got := metadata(admin, url.Values{"limit": {"1"}}); len(got) != 1 {
			t.Errorf("admin, limit 1: %v", got)
		}
	})
	t.Run("refused routes", func(t *testing.T) {
		for _, p := range []string{"/prometheus/federate", "/prometheus/api/v1/status/tsdb", "/api/v1/query"} {
			if code, _ := alice.do("GET", p, url.Values{"match[]": {every}, "query": {every}}, nil); code != http.StatusNotFound && code != http.StatusUnauthorized {
				t.Errorf("%s: status %d", p, code)
			}
		}
	})
	t.Run("buildinfo", func(t *testing.T) {
		if !strings.Contains(string(alice.ok("GET", "/prometheus/api/v1/status/buildinfo", nil, nil)), "version") {
			t.Error("no version")
		}
	})
}
