//go:build integration

package integration

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guettli/labelgate/internal/testoidc"
)

// TestLokiResultsCache checks that Loki's results caches do not hand one
// user a result cached for another. labelgate forwards LogQL unchanged, so
// two users send the same query and differ only in X-Prom-Label-Policy.
// Every results cache Loki has is enabled, and freshness is 0, so recent
// data is cached too.
func TestLokiResultsCache(t *testing.T) {
	lokiURL := startLoki(t, "  max_cache_freshness_per_query: 0s\n  split_queries_by_interval: 1h", `  cache_results: true
  cache_instant_metric_results: true
  cache_index_stats_results: true
  cache_volume_results: true
  cache_series_results: true
  cache_label_results: true
  results_cache:
    cache:
      embedded_cache:
        enabled: true`)
	pushLogs(t, lokiURL, "prod", "it", 30, "a", "b", "c")

	iss := testoidc.New(t)
	gw := startGateway(t, iss, lokiURL, "prod", "http://127.0.0.1:1", "")
	alice := client{t, gw, iss.Token(t, "alice", "team-a")}
	bob := client{t, gw, iss.Token(t, "bob", "team-b")}
	admin := client{t, gw, iss.Token(t, "root", "platform")}

	// A fixed range, the same for every user, so the cache keys match.
	end := time.Now().Add(time.Minute).Truncate(time.Minute)
	rng := url.Values{
		"start": {strconv.FormatInt(end.Add(-2*time.Hour).UnixNano(), 10)},
		"end":   {strconv.FormatInt(end.UnixNano(), 10)},
	}
	all := `{job="it"}`
	metric := `sum by (system) (count_over_time({job="it"}[1h]))`
	requests := []struct {
		name, path string
		params     url.Values
	}{
		{"query_range logs", "/loki/api/v1/query_range", with(rng, "query", all)},
		{"query_range metric", "/loki/api/v1/query_range", with(rng, "query", metric, "step", "300")},
		{"instant metric", "/loki/api/v1/query", url.Values{"query": {metric}, "time": {rng.Get("end")}}},
		{"label values", "/loki/api/v1/label/system/values", rng},
		{"series", "/loki/api/v1/series", with(rng, "match[]", all)},
	}
	// Each user sends every request twice, the admin first, so whatever
	// the cache holds was put there by someone who may see more.
	for _, r := range requests {
		t.Run(r.name, func(t *testing.T) {
			for range 2 {
				expectSystems(t, "admin", admin.ok("GET", r.path, r.params, nil), "a", "b", "c")
				expectSystems(t, "alice", alice.ok("GET", r.path, r.params, nil), "a")
				expectSystems(t, "bob", bob.ok("GET", r.path, r.params, nil), "b")
			}
		})
	}
	t.Run("volume", func(t *testing.T) {
		q := with(rng, "query", all, "targetLabels", "system")
		for _, p := range []string{"/loki/api/v1/index/volume", "/loki/api/v1/index/volume_range"} {
			waitFor(t, func() bool { return len(volumeSystems(t, admin, p, q)) == 3 })
			for range 2 {
				for c, want := range map[client]string{alice: "a", bob: "b"} {
					if got := volumeSystems(t, c, p, q); len(got) != 1 || got[0] != want {
						t.Errorf("%s: %v, want [%s]", p, got, want)
					}
				}
			}
		}
	})
	// Without hits the test above proves nothing. Loki 4.0.0-rc.6 serves
	// metric range queries and volumes from the cache; it does not use
	// the label, series and instant query caches here.
	t.Run("the cache was used", func(t *testing.T) {
		for _, name := range []string{"frontend.embedded-cache", "frontend.volume-results-cache.embedded-cache"} {
			if hits := cacheHits(t, lokiURL, name); hits == 0 {
				t.Errorf("no hits in cache %s", name)
			}
		}
	})
	// Index stats only count data flushed to the store.
	t.Run("stats", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, lokiURL+"/flush", nil)
		if err != nil {
			t.Fatal(err)
		}
		expectStatus(t, req, http.StatusNoContent)
		q := with(rng, "query", all)
		streams := func(c client) int {
			var s struct {
				Streams int `json:"streams"`
			}
			if err := json.Unmarshal(c.ok("GET", "/loki/api/v1/index/stats", q, nil), &s); err != nil {
				t.Fatal(err)
			}
			return s.Streams
		}
		waitFor(t, func() bool { return streams(admin) == 3 })
		for range 2 {
			if a, b := streams(alice), streams(bob); a != 1 || b != 1 {
				t.Errorf("streams: alice %d, bob %d, want 1 each", a, b)
			}
		}
	})
}

// cacheHits reads loki_cache_hits{name="<name>"} from Loki's metrics.
func cacheHits(t *testing.T, lokiURL, name string) float64 {
	t.Helper()
	resp, err := http.Get(lokiURL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	prefix := `loki_cache_hits{name="` + name + `"} `
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, prefix); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
	}
	t.Fatalf("metric %s not found", prefix)
	return 0
}
