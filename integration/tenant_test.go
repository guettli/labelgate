//go:build integration

package integration

import (
	"net/url"
	"testing"

	"github.com/guettli/labelgate/internal/testoidc"
)

// TestTenantPerValue: each system has its own tenant, and a user reads the
// tenants named by the values of their groups.
func TestTenantPerValue(t *testing.T) {
	iss := testoidc.New(t)
	alice := iss.Token(t, "alice", "team-a")
	both := iss.Token(t, "bob", "team-a", "team-b")
	admin := iss.Token(t, "root", "platform")

	t.Run("loki", func(t *testing.T) {
		lokiURL := startLoki(t, lokiOptions{})
		for _, tenant := range []string{"a", "b", "c"} {
			// "from-a" marks the tenant a stream came from. It is not a
			// policy value, so filtering by label would find nothing.
			pushLogs(t, lokiURL, tenant, "it", 3, "from-"+tenant)
		}
		gw := startGatewayWith(t, iss, `loki: {url: "`+lokiURL+`", tenant: "a|b|c", tenant_per_value: true}`)
		q := with(timeRange(), "query", `{job="it"}`)
		expectSystems(t, "alice", client{t, gw, alice}.ok("GET", "/loki/api/v1/query_range", q, nil), "from-a")
		expectSystems(t, "both", client{t, gw, both}.ok("GET", "/loki/api/v1/query_range", q, nil), "from-a", "from-b")
		expectSystems(t, "admin", client{t, gw, admin}.ok("GET", "/loki/api/v1/query_range", q, nil), "from-a", "from-b", "from-c")
		spoofed := map[string]string{"X-Scope-OrgID": "c", "Connection": "X-Scope-OrgID"}
		expectSystems(t, "spoofed", client{t, gw, alice}.ok("GET", "/loki/api/v1/query_range", q, spoofed), "from-a")
	})
	t.Run("mimir", func(t *testing.T) {
		mimirURL := startMimir(t)
		for _, tenant := range []string{"a", "b", "c"} {
			pushMetrics(t, mimirURL+"/api/v1/push", tenant, map[string]string{"__name__": "it_requests_total", "job": "it", "system": "from-" + tenant})
		}
		gw := startGatewayWith(t, iss, `prometheus: {url: "`+mimirURL+`/prometheus", tenant: "a|b|c", tenant_per_value: true}`)
		q := url.Values{"query": {"it_requests_total"}}
		waitFor(t, func() bool {
			return len(systems(t, client{t, gw, admin}.ok("GET", "/prometheus/api/v1/query", q, nil))) == 3
		})
		expectSystems(t, "alice", client{t, gw, alice}.ok("GET", "/prometheus/api/v1/query", q, nil), "from-a")
		expectSystems(t, "both", client{t, gw, both}.ok("POST", "/prometheus/api/v1/query", q, nil), "from-a", "from-b")
	})
}
