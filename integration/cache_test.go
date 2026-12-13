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

// Loki's results caches, by the name in loki_cache_hits.
const (
	resultsCache = "frontend.embedded-cache"
	instantCache = "frontend.instant-metric-results-cache.embedded-cache"
	labelCache   = "frontend.label-results-cache.embedded-cache"
	seriesCache  = "frontend.series-results-cache.embedded-cache"
	volumeCache  = "frontend.volume-results-cache.embedded-cache"
	statsCache   = "frontend.index-stats-results-cache.embedded-cache"
)

// TestLokiResultsCache checks that Loki's results caches do not hand one
// user a result cached for another. labelgate forwards LogQL unchanged, so
// two users send the same query and differ only in X-Prom-Label-Policy.
//
// All results caches are enabled and every freshness window is 0, so recent
// data is cached. Each subtest sends the same request as the admin and as
// two restricted users, twice, and checks that the cache it is about was
// hit, so that a pass is not the result of an unused cache.
func TestLokiResultsCache(t *testing.T) {
	lokiURL := startLoki(t, lokiOptions{
		limits: `  max_cache_freshness_per_query: 0s
  max_metadata_cache_freshness: 0s
  max_stats_cache_freshness: 0s
  split_queries_by_interval: 1h
  split_instant_metric_queries_by_interval: 15m`,
		queryRange: `  cache_results: true
  cache_instant_metric_results: true
  cache_index_stats_results: true
  cache_volume_results: true
  cache_series_results: true
  cache_label_results: true
  results_cache:
    cache:
      embedded_cache:
        enabled: true`,
	})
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

	// expectHit fails the test if run does not hit cache.
	expectHit := func(t *testing.T, cache string, run func()) {
		t.Helper()
		before := cacheHits(t, lokiURL, cache)
		run()
		if after := cacheHits(t, lokiURL, cache); after <= before {
			t.Errorf("cache %s was not hit (%v hits before and after)", cache, before)
		}
	}
	// sameForEveryone sends the request as admin first, so whatever the
	// cache holds was put there by someone who may see more.
	sameForEveryone := func(t *testing.T, path string, params url.Values) {
		t.Helper()
		for range 2 {
			expectSystems(t, "admin", admin.ok("GET", path, params, nil), "a", "b", "c")
			expectSystems(t, "alice", alice.ok("GET", path, params, nil), "a")
			expectSystems(t, "bob", bob.ok("GET", path, params, nil), "b")
		}
	}

	t.Run("query_range metric", func(t *testing.T) {
		expectHit(t, resultsCache, func() {
			sameForEveryone(t, "/loki/api/v1/query_range", with(rng, "query", metric, "step", "300"))
		})
	})
	t.Run("label values", func(t *testing.T) {
		expectHit(t, labelCache, func() { sameForEveryone(t, "/loki/api/v1/label/system/values", rng) })
	})
	t.Run("series", func(t *testing.T) {
		expectHit(t, seriesCache, func() { sameForEveryone(t, "/loki/api/v1/series", with(rng, "match[]", all)) })
	})
	t.Run("volume", func(t *testing.T) {
		for _, p := range []string{"/loki/api/v1/index/volume", "/loki/api/v1/index/volume_range"} {
			// Poll with a query that differs each time, so an early,
			// empty answer is not cached and returned forever.
			i := 0
			waitFor(t, func() bool {
				i++
				q := with(rng, "query", `{job="it", poll!="`+strconv.Itoa(i)+`"}`, "targetLabels", "system")
				return len(volumeSystems(t, admin, p, q)) == 3
			})
			q := with(rng, "query", all, "targetLabels", "system")
			expectHit(t, volumeCache, func() {
				for range 2 {
					if got := volumeSystems(t, admin, p, q); len(got) != 3 {
						t.Errorf("%s admin: %v", p, got)
					}
					for name, c := range map[string]client{"a": alice, "b": bob} {
						if got := volumeSystems(t, c, p, q); len(got) != 1 || got[0] != name {
							t.Errorf("%s user of %s: %v", p, name, got)
						}
					}
				}
			})
		}
	})
	// The other direction: a result that is empty for alice must not
	// hide data from the admin. Loki caches empty log query results.
	t.Run("cached empty result", func(t *testing.T) {
		q := with(rng, "query", `{job="it", system="b"}`)
		expectSystems(t, "alice", alice.ok("GET", "/loki/api/v1/query_range", q, nil))
		expectSystems(t, "admin", admin.ok("GET", "/loki/api/v1/query_range", q, nil), "b")
		expectSystems(t, "bob", bob.ok("GET", "/loki/api/v1/query_range", q, nil), "b")
	})
	// Not served from a cache by Loki 4.0.0-rc.6 even with these settings,
	// so a pass says nothing about them: log queries with results, and
	// instant metric queries.
	t.Run("uncached", func(t *testing.T) {
		before := cacheHits(t, lokiURL, instantCache)
		sameForEveryone(t, "/loki/api/v1/query", url.Values{"query": {metric}, "time": {rng.Get("end")}})
		sameForEveryone(t, "/loki/api/v1/query_range", with(rng, "query", all))
		if cacheHits(t, lokiURL, instantCache) == before {
			t.Log("the instant metric results cache was not used")
		}
	})
	// Last: index stats only count data flushed to the store.
	t.Run("stats", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, lokiURL+"/flush", nil)
		if err != nil {
			t.Fatal(err)
		}
		expectStatus(t, req, http.StatusNoContent)
		streams := func(c client, query string) int {
			var s struct {
				Streams int `json:"streams"`
			}
			if err := json.Unmarshal(c.ok("GET", "/loki/api/v1/index/stats", with(rng, "query", query), nil), &s); err != nil {
				t.Fatal(err)
			}
			return s.Streams
		}
		i := 0
		waitFor(t, func() bool {
			i++
			return streams(admin, `{job="it", poll!="`+strconv.Itoa(i)+`"}`) == 3
		})
		// Not {job="it"}: Loki looked up its stats before the flush, to
		// plan the earlier queries, and has the old answer cached.
		q := `{job="it", stats!="x"}`
		expectHit(t, statsCache, func() {
			for range 2 {
				a, b, ad := streams(alice, q), streams(bob, q), streams(admin, q)
				if a != 1 || b != 1 || ad != 3 {
					t.Errorf("streams: alice %d, bob %d, admin %d", a, b, ad)
				}
			}
		})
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
