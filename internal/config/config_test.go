package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const valid = `
auth:
  issuer: https://idp.example
  audience: grafana
policy:
  label: system
  groups:
    team-a: [a]
    team-b: [b, c]
  admin_groups: [platform]
loki:
  url: https://loki.example
  tenant: prod
prometheus:
  url: https://mimir.example/prometheus
  tenant: prod
  label: service
`

func TestParseValidAndDefaults(t *testing.T) {
	c, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8443" || c.MaxRequestBodyBytes != 256<<10 || c.MaxQueryBytes != 16<<10 {
		t.Errorf("defaults: listen=%q body=%d", c.Listen, c.MaxRequestBodyBytes)
	}
	if c.Limits.MaxInFlightPerUser != 8 || c.Limits.MaxWaitingPerUser != 64 || c.LogQueries {
		t.Errorf("limits defaults: %+v, log_queries %v", c.Limits, c.LogQueries)
	}
	if c.Auth.TokenHeader != "Authorization" || c.Auth.GroupsClaim != "groups" || c.Auth.UsernameClaim != "preferred_username" {
		t.Errorf("auth defaults: %+v", c.Auth)
	}
	if c.Loki.Timeout != 5*time.Minute || c.Prometheus.Timeout != 5*time.Minute {
		t.Errorf("timeout defaults: %v %v", c.Loki.Timeout, c.Prometheus.Timeout)
	}
	if got := c.LabelFor(c.Loki); got != "system" {
		t.Errorf("LabelFor(loki) = %q", got)
	}
	if got := c.LabelFor(c.Prometheus); got != "service" {
		t.Errorf("LabelFor(prometheus) = %q", got)
	}
}

func TestAudienceList(t *testing.T) {
	c, err := Parse([]byte(strings.Replace(valid, "audience: grafana", "audience: [grafana, account]", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Auth.Audience) != 2 || c.Auth.Audience[1] != "account" {
		t.Errorf("audience %v", c.Auth.Audience)
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name, yaml, want string
	}{
		{"unknown key", valid + "unknown: 1\n", "field unknown not found"},
		{"no issuer", strings.Replace(valid, "issuer: https://idp.example", "issuer: ''", 1), "auth.issuer is required"},
		{"empty audience", strings.Replace(valid, "audience: grafana", "audience: ''", 1), "auth.audience: empty value"},
		{"no audience", strings.Replace(valid, "audience: grafana", "audience: []", 1), "auth.audience is required"},
		{"null audience", strings.Replace(valid, "audience: grafana", "audience:", 1), "auth.audience is required"},
		{"missing audience", strings.Replace(valid, "  audience: grafana\n", "", 1), "auth.audience is required"},
		{"null in audience list", strings.Replace(valid, "audience: grafana", "audience: [grafana, null]", 1), "null in a list"},
		{"audience map", strings.Replace(valid, "audience: grafana", "audience: {a: b}", 1), "parse config"},
		{"audience number list", strings.Replace(valid, "audience: grafana", "audience: [[1]]", 1), "parse config"},
		{"bad label", strings.Replace(valid, "label: system", "label: 'sys-tem'", 1), "not a valid label name"},
		{"bad upstream label", strings.Replace(valid, "label: service", "label: '1x'", 1), "prometheus: label"},
		{"group without values", strings.Replace(valid, "team-a: [a]", "team-a: []", 1), "policy.groups.team-a: no label values"},
		{"empty value", strings.Replace(valid, "team-a: [a]", "team-a: ['']", 1), "empty label value"},
		{"admin and restricted", strings.Replace(valid, "admin_groups: [platform]", "admin_groups: [team-a]", 1), "both an admin group"},
		{"loki without tenant", strings.Replace(valid, "url: https://loki.example\n  tenant: prod", "url: https://loki.example", 1), "loki: tenant is required"},
		{"bad tenant", strings.Replace(valid, "url: https://loki.example\n  tenant: prod", "url: https://loki.example\n  tenant: 'a:b'", 1), "must not contain"},
		{"empty tenant part", strings.Replace(valid, "url: https://loki.example\n  tenant: prod", "url: https://loki.example\n  tenant: 'a|'", 1), "empty tenant name"},
		{"bad scheme", strings.Replace(valid, "https://loki.example", "ftp://loki.example", 1), "must start with http"},
		{"no host", strings.Replace(valid, "https://loki.example", "http://", 1), "url has no host"},
		{"query in url", strings.Replace(valid, "https://loki.example", "https://loki.example/?a=b", 1), "must not have a query"},
		{"unparsable url", strings.Replace(valid, "https://loki.example", "'http://[::1'", 1), "invalid url"},
		{"half client cert", valid + "  tls:\n    cert_file: c.pem\n", "cert_file and key_file must be set together"},
		{"negative timeout", valid + "  timeout: -1s\n", "timeout must not be negative"},
		{"server tls without key", valid + "tls:\n  cert_file: c.pem\n", "tls: cert_file and key_file are required"},
		{"negative body", valid + "max_request_body_bytes: -1\n", "must not be negative"},
		{"negative limit", valid + "limits: {max_in_flight_per_user: -2}\n", "limits must be -1 or more"},
		{"negative query size", valid + "max_query_bytes: -1\n", "max_query_bytes must not be negative"},
		{"no upstream", "auth: {issuer: x, audience: y}\npolicy: {label: system, admin_groups: [a]}\n", "configure at least one"},
		{"no groups", "auth: {issuer: x, audience: y}\npolicy: {label: system}\nprometheus: {url: 'http://p'}\n", "no groups and no admin_groups"},
		{"empty group name", strings.Replace(valid, "team-a: [a]", "'': [a]", 1), "empty group name"},
		{"not yaml", "[", "parse config"},
		{"tenant per value without tenant", strings.Replace(valid, "  tenant: prod\n  label: service", "  tenant_per_value: true\n  label: service", 1), "prometheus: tenant_per_value needs tenant"},
		{"tenant per value bad value", tenantPerValue("'a|x'", "prod"), `"a|x" is not a valid tenant ID`},
		{"tenant per value space", tenantPerValue("'a x'", "prod"), `"a x" is not a valid tenant ID`},
		{"tenant per value dot", tenantPerValue("'..'", "prod"), `".." is not a valid tenant ID`},
		{"tenant per value slash", tenantPerValue("a/b", "prod"), `"a/b" is not a valid tenant ID`},
		{"tenant per value too long", tenantPerValue(strings.Repeat("x", 151), "prod"), "is not a valid tenant ID"},
		{"tenant per value bad admin tenant", tenantPerValue("a", "'a|b c'"), `tenant "b c" is not a valid tenant ID`},
		{"tenant per value not readable by admins", tenantPerValue("a", "'b|c'"), `tenant "a" is not in tenant, so admins cannot read it`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "labelgate.yaml")
	if err := os.WriteFile(p, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p + ".missing"); err == nil {
		t.Fatal("missing file: no error")
	}
}

func TestTenants(t *testing.T) {
	got, err := Tenants("a|b")
	if err != nil || len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("Tenants(a|b) = %v, %v", got, err)
	}
	for _, bad := range []string{"", "a,b", "a b", "a\tb", "x|"} {
		if _, err := Tenants(bad); err == nil {
			t.Errorf("Tenants(%q): no error", bad)
		}
	}
}

func TestExampleConfigsAreValid(t *testing.T) {
	for _, p := range []string{"../../labelgate.example.yaml", "../../deploy/kubernetes/labelgate.yaml"} {
		if _, err := Load(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// tenantPerValue returns the valid config with tenant_per_value on Loki,
// team-a's values set to value and Loki's tenant to tenant.
func tenantPerValue(value, tenant string) string {
	c := strings.Replace(valid, "team-a: [a]", "team-a: ["+value+"]", 1)
	c = strings.Replace(c, "team-b: [b, c]", "team-b: [b]", 1)
	return strings.Replace(c, "url: https://loki.example\n  tenant: prod", "url: https://loki.example\n  tenant: "+tenant+"\n  tenant_per_value: true", 1)
}

func TestTenantPerValueValid(t *testing.T) {
	if _, err := Parse([]byte(tenantPerValue("a", "'a|b'"))); err != nil {
		t.Fatal(err)
	}
}
