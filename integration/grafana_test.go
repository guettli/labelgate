//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/guettli/labelgate/internal/testoidc"
)

// startGrafana runs Grafana with generic OAuth against iss and two data
// sources, Loki and Prometheus, both pointing at labelgate with "Forward
// OAuth Identity". It returns Grafana's URL.
func startGrafana(t *testing.T, iss *testoidc.Issuer, gatewayURL string) string {
	t.Helper()
	bin := binary(t, "GRAFANA_BINARY", "grafana")
	home := os.Getenv("GRAFANA_HOME")
	if home == "" {
		// The unpacked release: <home>/bin/grafana.
		real, err := filepath.EvalSymlinks(bin)
		if err != nil {
			t.Fatal(err)
		}
		home = filepath.Dir(filepath.Dir(real))
	}
	if _, err := os.Stat(filepath.Join(home, "conf", "defaults.ini")); err != nil {
		t.Fatalf("%s is not Grafana's home directory (no conf/defaults.ini); run the tests with `mise x --` or set GRAFANA_HOME", home)
	}
	dir := t.TempDir()
	port := freePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	prov := filepath.Join(dir, "provisioning")
	for _, d := range []string{"datasources", "dashboards", "plugins", "alerting", "notifiers"} {
		if err := os.MkdirAll(filepath.Join(prov, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	datasources := `apiVersion: 1
datasources:
  - name: Loki
    type: loki
    uid: loki
    url: ` + gatewayURL + `
    jsonData: {oauthPassThru: true}
  - name: Prometheus
    type: prometheus
    uid: prom
    url: ` + gatewayURL + `/prometheus
    jsonData: {oauthPassThru: true, httpMethod: POST}
`
	if err := os.WriteFile(filepath.Join(prov, "datasources", "ds.yaml"), []byte(datasources), 0o600); err != nil {
		t.Fatal(err)
	}
	ini := fmt.Sprintf(`[server]
http_addr = 127.0.0.1
http_port = %d
root_url = %s/
[paths]
data = %[3]s/data
logs = %[3]s/logs
plugins = %[3]s/plugins
provisioning = %[4]s
[analytics]
reporting_enabled = false
check_for_updates = false
check_for_plugin_updates = false
[log]
level = warn
[auth.generic_oauth]
enabled = true
name = test
client_id = %[6]s
client_secret = secret
scopes = openid profile email
auth_url = %[5]s/auth
token_url = %[5]s/token
api_url = %[5]s/userinfo
login_attribute_path = preferred_username
groups_attribute_path = groups
allow_sign_up = true
use_pkce = true
`, port, base, dir, prov, iss.URL, testoidc.ClientID)
	cfg := filepath.Join(dir, "grafana.ini")
	if err := os.WriteFile(cfg, []byte(ini), 0o600); err != nil {
		t.Fatal(err)
	}
	startProcess(t, "grafana", dir, base+"/api/health", bin, "server", "--homepath", home, "--config", cfg)
	return base
}

// grafanaLogin logs user in through Grafana's OAuth flow and returns a
// client with the session cookie.
func grafanaLogin(t *testing.T, iss *testoidc.Issuer, grafanaURL, user string, groups ...string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 30 * time.Second}
	iss.LoginAs(user, groups...)
	resp, err := c.Get(grafanaURL + "/login/generic_oauth")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp, err = c.Get(grafanaURL + "/api/user")
	if err != nil {
		t.Fatal(err)
	}
	me, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(me), `"login":"`+user+`"`) {
		t.Fatalf("login as %s failed: %d %s\nlogin page: %s", user, resp.StatusCode, me, tail(body, 400))
	}
	return c
}

// grafanaQuery runs one query through Grafana's query API and returns the
// response body. It fails the test unless Grafana answers 200.
func grafanaQuery(t *testing.T, c *http.Client, grafanaURL, dsType, dsUID, expr string) string {
	t.Helper()
	code, body := grafanaQueryStatus(t, c, grafanaURL, dsType, dsUID, expr)
	if code != http.StatusOK {
		t.Fatalf("%s query %s: status %d: %s", dsType, expr, code, tail([]byte(body), 600))
	}
	return body
}

func grafanaQueryStatus(t *testing.T, c *http.Client, grafanaURL, dsType, dsUID, expr string) (int, string) {
	t.Helper()
	now := time.Now()
	q := map[string]any{
		"from": strconv.FormatInt(now.Add(-time.Hour).UnixMilli(), 10),
		"to":   strconv.FormatInt(now.Add(time.Minute).UnixMilli(), 10),
		"queries": []map[string]any{{
			"refId": "A", "datasource": map[string]string{"type": dsType, "uid": dsUID},
			"expr": expr, "queryType": "range", "maxLines": 100,
			"range": true, "instant": false,
		}},
	}
	data, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Post(grafanaURL+"/api/ds/query", "application/json", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// TestGrafana is the end-to-end test: real Grafana logs users in with
// OIDC and queries Loki and Prometheus through labelgate, forwarding the
// user's access token, as in production. The ID token has another
// audience, so labelgate would refuse it if Grafana sent that instead.
func TestGrafana(t *testing.T) {
	lokiURL := startLoki(t, lokiOptions{})
	pushLogs(t, lokiURL, "prod", "it", 5, "a", "b", "c")
	promURL, _ := startPrometheus(t, "{}")
	pushMetrics(t, promURL+"/api/v1/write", "", testSeries...)

	iss := testoidc.New(t)
	gw := startGateway(t, iss, lokiURL, "prod", promURL, "")
	grafanaURL := startGrafana(t, iss, gw)

	alice := grafanaLogin(t, iss, grafanaURL, "alice", "team-a")
	admin := grafanaLogin(t, iss, grafanaURL, "root", "platform")
	eve := grafanaLogin(t, iss, grafanaURL, "eve", "nobody")

	t.Run("loki", func(t *testing.T) {
		body := grafanaQuery(t, alice, grafanaURL, "loki", "loki", `{job="it"}`)
		if !strings.Contains(body, "system=a") || strings.Contains(body, "system=b") || strings.Contains(body, "hunter2") {
			t.Errorf("alice: %s", tail([]byte(body), 800))
		}
		body = grafanaQuery(t, admin, grafanaURL, "loki", "loki", `{job="it"}`)
		if !strings.Contains(body, "system=b") || !strings.Contains(body, "hunter2") {
			t.Errorf("admin: %s", tail([]byte(body), 800))
		}
	})
	t.Run("prometheus", func(t *testing.T) {
		body := grafanaQuery(t, alice, grafanaURL, "prometheus", "prom", `{__name__=~"it_.*"}`)
		if !strings.Contains(body, `"system":"a"`) || strings.Contains(body, `"system":"b"`) || strings.Contains(body, "it_secret_total") {
			t.Errorf("alice: %s", tail([]byte(body), 800))
		}
		body = grafanaQuery(t, admin, grafanaURL, "prometheus", "prom", `{__name__=~"it_.*"}`)
		if !strings.Contains(body, `"system":"c"`) {
			t.Errorf("admin: %s", tail([]byte(body), 800))
		}
	})
	// Grafana reports labelgate's 403 inside a 400 response.
	t.Run("user without group", func(t *testing.T) {
		for _, ds := range [][3]string{{"loki", "loki", `{job="it"}`}, {"prometheus", "prom", `{__name__=~"it_.*"}`}} {
			code, body := grafanaQueryStatus(t, eve, grafanaURL, ds[0], ds[1], ds[2])
			if code != http.StatusBadRequest || !strings.Contains(body, `"status":403`) ||
				!strings.Contains(body, `"errorSource":"downstream"`) || strings.Contains(body, `system`) {
				t.Errorf("eve, %s: %d %s", ds[0], code, tail([]byte(body), 800))
			}
		}
	})
}
