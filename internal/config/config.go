// Package config loads and validates the labelgate configuration file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// Config is the whole labelgate configuration.
type Config struct {
	// Listen is the address the gateway listens on, for example ":8443".
	Listen string `yaml:"listen"`
	// TLS configures the listener. Without it the gateway serves plain HTTP,
	// which is only meant for tests and local development.
	TLS *ServerTLS `yaml:"tls"`
	// Auth configures how users are authenticated.
	Auth Auth `yaml:"auth"`
	// Policy maps groups to the label values they may read.
	Policy Policy `yaml:"policy"`
	// Loki is the logs upstream. Optional.
	Loki *Upstream `yaml:"loki"`
	// Prometheus is the metrics upstream (Prometheus, Thanos, Mimir, ...).
	// Optional.
	Prometheus *Upstream `yaml:"prometheus"`
	// MaxRequestBodyBytes limits request bodies. Default 256 KiB.
	MaxRequestBodyBytes int64 `yaml:"max_request_body_bytes"`
	// MaxQueryBytes limits each PromQL query and match[] selector, which
	// labelgate parses. Parsing time grows faster than the query length.
	// Default 16 KiB.
	MaxQueryBytes int `yaml:"max_query_bytes"`
	// Limits limits the requests of each user.
	Limits Limits `yaml:"limits"`
	// LogQueries adds the request parameters (the user's LogQL or PromQL
	// query as sent, before enforcement) to the request log, for auditing.
	// Queries may contain search strings, so this is off by default.
	LogQueries bool `yaml:"log_queries"`
}

// Limits limits the requests of each user. All users share one tenant in
// the backends, and with it the tenant's query limits.
type Limits struct {
	// MaxInFlightPerUser is the number of requests a user may have in
	// flight. Further requests wait. Default 8; -1 means no limit.
	MaxInFlightPerUser int `yaml:"max_in_flight_per_user"`
	// MaxWaitingPerUser is the number of requests a user may have waiting.
	// Further requests are refused with 429. Default 64; -1 refuses every
	// request over max_in_flight_per_user at once.
	MaxWaitingPerUser int `yaml:"max_waiting_per_user"`
}

// StringList is a YAML string or list of strings.
type StringList []string

// UnmarshalYAML accepts a single string as a list of one.
func (l *StringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		var s string
		if err := n.Decode(&s); err != nil {
			return err
		}
		*l = StringList{s}
		return nil
	}
	var list []string
	if err := n.Decode(&list); err != nil {
		return err
	}
	for _, item := range n.Content {
		if item.Tag == "!!null" {
			return fmt.Errorf("line %d: null in a list of strings", item.Line)
		}
	}
	*l = list
	return nil
}

// ServerTLS configures the listener's TLS.
type ServerTLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	// ClientCAFile, if set, requires clients (Grafana) to present a
	// certificate signed by this CA.
	ClientCAFile string `yaml:"client_ca_file"`
}

// Auth configures OIDC token validation.
type Auth struct {
	// Issuer is the OIDC issuer URL. Its discovery document and keys are
	// fetched at start.
	Issuer string `yaml:"issuer"`
	// Audience is the expected "aud" claim, usually Grafana's client ID: one
	// value or a list. A token is accepted if its "aud" contains any of
	// them. Keycloak access tokens, for example, carry "account" unless an
	// audience mapper adds the client ID. Do not list "account": every
	// client of the realm can get a token for it; add the mapper instead.
	Audience StringList `yaml:"audience"`
	// TokenHeader is the request header that carries the token. Default
	// "Authorization" (as "Bearer <token>"). Grafana's "Forward OAuth
	// Identity" also sends the ID token as "X-ID-Token".
	TokenHeader string `yaml:"token_header"`
	// GroupsClaim is the claim that lists the user's groups. Default "groups".
	GroupsClaim string `yaml:"groups_claim"`
	// UsernameClaim is used for logging only. Default "preferred_username".
	UsernameClaim string `yaml:"username_claim"`
}

// Policy maps groups to the values of one label.
//
// A user may read the data whose label has one of the values of any of
// their groups. There is deliberately one label name per policy, so the
// union of several groups is exact: system=~"a|b". Rules over several
// different labels cannot be combined with OR in a single selector, and
// flattening them is what widens access in other proxies.
type Policy struct {
	// Label is the label name, for example "system".
	Label string `yaml:"label"`
	// Groups maps a group name to the label values it may read.
	Groups map[string][]string `yaml:"groups"`
	// AdminGroups may read everything, without any label restriction.
	AdminGroups []string `yaml:"admin_groups"`
}

// Upstream is one backend.
type Upstream struct {
	// URL is the base URL. For Loki the gateway appends /loki/api/v1/...,
	// for metrics /api/v1/..., so for Mimir use http://mimir/prometheus.
	URL string `yaml:"url"`
	// Tenant is sent as X-Scope-OrgID. Required for Loki. For metrics it is
	// optional (Mimir/Cortex need it, Prometheus/Thanos do not). Several
	// Loki tenants are separated with "|".
	Tenant string `yaml:"tenant"`
	// Label overrides Policy.Label for this upstream.
	Label string `yaml:"label"`
	// TenantPerValue separates groups by tenant instead of by label: a
	// restricted user's label values are sent as the tenants to read
	// (X-Scope-OrgID "a|b"), and nothing is filtered by label. Tenant
	// stays the admins' tenant list. Only for backends that keep tenants
	// apart: Loki (with querier.multi_tenant_queries_enabled) and Mimir or
	// Cortex (with tenant federation). Prometheus and Thanos ignore the
	// header, so there every user would read everything.
	TenantPerValue bool `yaml:"tenant_per_value"`
	// TLS configures the connection to the upstream (CA, client cert).
	TLS *ClientTLS `yaml:"tls"`
	// BearerTokenFile, if set, is read at start and sent as
	// "Authorization: Bearer <token>" to the upstream.
	BearerTokenFile string `yaml:"bearer_token_file"`
	// Timeout for one upstream request. Default 5 minutes.
	Timeout time.Duration `yaml:"timeout"`
}

// ClientTLS configures TLS towards an upstream.
type ClientTLS struct {
	CAFile     string `yaml:"ca_file"`
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	ServerName string `yaml:"server_name"`
}

// Load reads, defaults and validates the file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the path comes from the operator
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse decodes, defaults and validates a configuration. Unknown keys are
// an error, so a typo cannot silently disable a setting.
func Parse(data []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.setDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) setDefaults() {
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.MaxRequestBodyBytes == 0 {
		c.MaxRequestBodyBytes = 256 << 10
	}
	if c.MaxQueryBytes == 0 {
		c.MaxQueryBytes = 16 << 10
	}
	if c.Limits.MaxInFlightPerUser == 0 {
		c.Limits.MaxInFlightPerUser = 8
	}
	if c.Limits.MaxWaitingPerUser == 0 {
		c.Limits.MaxWaitingPerUser = 64
	}
	if c.Auth.TokenHeader == "" {
		c.Auth.TokenHeader = "Authorization"
	}
	if c.Auth.GroupsClaim == "" {
		c.Auth.GroupsClaim = "groups"
	}
	if c.Auth.UsernameClaim == "" {
		c.Auth.UsernameClaim = "preferred_username"
	}
	for _, u := range []*Upstream{c.Loki, c.Prometheus} {
		if u != nil && u.Timeout == 0 {
			u.Timeout = 5 * time.Minute
		}
	}
}

// labelNameRE is the classic Prometheus/Loki label name syntax. Loki does
// not accept UTF-8 label names, so neither does labelgate.
var labelNameRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// Validate checks the configuration.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if c.TLS != nil {
		if c.TLS.CertFile == "" || c.TLS.KeyFile == "" {
			add("tls: cert_file and key_file are required")
		}
	}
	if c.Auth.Issuer == "" {
		add("auth.issuer is required")
	}
	if len(c.Auth.Audience) == 0 {
		add("auth.audience is required")
	}
	for _, a := range c.Auth.Audience {
		if a == "" {
			add("auth.audience: empty value")
		}
	}
	if c.MaxRequestBodyBytes < 0 {
		add("max_request_body_bytes must not be negative")
	}
	if c.MaxQueryBytes < 0 {
		add("max_query_bytes must not be negative")
	}
	if c.Limits.MaxInFlightPerUser < -1 || c.Limits.MaxWaitingPerUser < -1 {
		add("limits must be -1 or more")
	}

	if !labelNameRE.MatchString(c.Policy.Label) {
		add("policy.label %q is not a valid label name", c.Policy.Label)
	}
	if len(c.Policy.Groups) == 0 && len(c.Policy.AdminGroups) == 0 {
		add("policy: no groups and no admin_groups configured")
	}
	for g, values := range c.Policy.Groups {
		if g == "" {
			add("policy.groups: empty group name")
		}
		if len(values) == 0 {
			add("policy.groups.%s: no label values", g)
		}
		for _, v := range values {
			if v == "" {
				add("policy.groups.%s: empty label value", g)
			}
		}
	}
	for _, g := range c.Policy.AdminGroups {
		if _, ok := c.Policy.Groups[g]; ok {
			add("group %q is both an admin group and a restricted group", g)
		}
	}

	for name, u := range map[string]*Upstream{"loki": c.Loki, "prometheus": c.Prometheus} {
		if u == nil || !u.TenantPerValue {
			continue
		}
		if u.Tenant == "" {
			add("%s: tenant_per_value needs tenant, the admins' tenants", name)
		}
		adminTenants := map[string]bool{}
		for _, t := range strings.Split(u.Tenant, "|") {
			adminTenants[t] = true
			if !validTenantID(t) {
				add("%s: tenant %q is not a valid tenant ID", name, t)
			}
		}
		for _, g := range slices.Sorted(maps.Keys(c.Policy.Groups)) {
			for _, v := range c.Policy.Groups[g] {
				switch {
				case !validTenantID(v):
					add("%s: tenant_per_value: policy.groups.%s: %q is not a valid tenant ID", name, g, v)
				case !adminTenants[v]:
					add("%s: tenant_per_value: policy.groups.%s: tenant %q is not in tenant, so admins cannot read it", name, g, v)
				}
			}
		}
	}
	if c.Loki == nil && c.Prometheus == nil {
		add("configure at least one of loki and prometheus")
	}
	if c.Loki != nil {
		errs = append(errs, validateUpstream("loki", c.Loki, true)...)
	}
	if c.Prometheus != nil {
		errs = append(errs, validateUpstream("prometheus", c.Prometheus, false)...)
	}
	return errors.Join(errs...)
}

func validateUpstream(name string, u *Upstream, tenantRequired bool) []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(name+": "+format, a...)) }

	parsed, err := url.Parse(u.URL)
	switch {
	case err != nil:
		add("invalid url: %v", err)
	case parsed.Scheme != "http" && parsed.Scheme != "https":
		add("url must start with http:// or https://")
	case parsed.Host == "":
		add("url has no host")
	case parsed.RawQuery != "" || parsed.Fragment != "":
		add("url must not have a query or fragment")
	}
	if u.Label != "" && !labelNameRE.MatchString(u.Label) {
		add("label %q is not a valid label name", u.Label)
	}
	if tenantRequired && u.Tenant == "" {
		add("tenant is required")
	}
	if u.Tenant != "" {
		if _, err := Tenants(u.Tenant); err != nil {
			add("%v", err)
		}
	}
	if u.TLS != nil && (u.TLS.CertFile == "") != (u.TLS.KeyFile == "") {
		add("tls: cert_file and key_file must be set together")
	}
	if u.Timeout < 0 {
		add("timeout must not be negative")
	}
	return errs
}

// tenantIDRE is the tenant ID syntax of Loki and Mimir: at most 150 of
// these characters, and not "." or "..".
var tenantIDRE = regexp.MustCompile(`^[a-zA-Z0-9!._*'()-]{1,150}$`)

func validTenantID(t string) bool {
	return tenantIDRE.MatchString(t) && t != "." && t != ".."
}

// Tenants splits an X-Scope-OrgID value on "|" as Loki and Mimir do, and
// refuses tenant names that would be read differently in a label policy
// header ("<tenant>:<selector>", comma separated).
func Tenants(orgID string) ([]string, error) {
	tenants := strings.Split(orgID, "|")
	for _, t := range tenants {
		if t == "" {
			return nil, fmt.Errorf("tenant %q: empty tenant name", orgID)
		}
		if strings.ContainsAny(t, ":,") || strings.ContainsFunc(t, unicode.IsSpace) {
			return nil, fmt.Errorf("tenant %q must not contain ':', ',' or whitespace", t)
		}
	}
	return tenants, nil
}

// LabelFor returns the label name to enforce on an upstream.
func (c *Config) LabelFor(u *Upstream) string {
	if u != nil && u.Label != "" {
		return u.Label
	}
	return c.Policy.Label
}
