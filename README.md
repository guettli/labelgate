# labelgate

Label-based access control for Grafana's logs and metrics, without Grafana
Enterprise.

labelgate is an authenticating gateway between Grafana and your backends. It
validates the user's OIDC token, looks up the user's groups, and lets each
group read only the logs and metrics whose label (for example `system`) has
one of the group's values:

```text
                 mTLS + user's OIDC token                      policy header (Loki 4)
  Grafana  ─────────────────────────────────▶  labelgate  ───────────────────────────▶  Loki 4
 (data source                                  - validate token                         (lbac.enabled)
  per backend)                                 - groups → allowed values
                                               - allowlist of routes        rewritten PromQL
                                                                         ───────────────────▶  Prometheus /
                                                                                                Thanos / Mimir
```

Members of `team-a` see `{system="system-a"}`, members of `team-a` and
`team-b` see `{system=~"system-a|system-b"}`, admins see everything, and a
user without a configured group gets 403.

> **Status:** early. Loki 4 is still a release candidate (tested against
> 4.0.0-rc.6). Not yet used in production.

## How it works

### Logs: Loki 4 filters

Loki 4 has built-in label-based access control. With `lbac.enabled: true`
Loki reads a policy from the `X-Prom-Label-Policy` request header and filters
streams itself, in every component that reads data.

labelgate does **not** rewrite LogQL. It sets `X-Scope-OrgID` to the
configured tenant and `X-Prom-Label-Policy` to the user's policy, and forwards
the query unchanged. Only GET requests on routes Loki is verified to filter
are forwarded:

| Forwarded | Refused (404/405) |
|---|---|
| `query`, `query_range` | `tail` (Loki does not filter it) |
| `labels`, `label/{name}/values` | `patterns` (the pattern ingester ignores the policy) |
| `series` | `push`, `delete`, rules, admin and config routes |
| `index/stats`, `index/volume`, `index/volume_range` | POST on any route |
| `detected_labels`, `detected_fields`, `detected_field/{name}/values` | anything not on the left |

(HEAD requests match the GET routes; Loki answers them with 405.)
`status/buildinfo` is forwarded without a policy, because Grafana reads it to
detect Loki's features.

Loki must run with authentication and LBAC enabled:

```yaml
auth_enabled: true
lbac:
  enabled: true
```

Loki's results caches keep users apart: with Loki 4.0.0-rc.6 the
integration tests send the same query as different users and check that no
one gets a result cached for someone else. They check the caches Loki
actually uses for this: metric range queries, label values, series, volume
and index stats. Loki 4.0.0-rc.6 does not serve log queries with results or
instant metric queries from its cache, so those are not covered. Re-check
when upgrading Loki.

Without `lbac.enabled`, Loki ignores the header and every user sees
everything. Make sure that Loki is reachable only through labelgate, for
example with mTLS between labelgate and Loki.

### Metrics: labelgate rewrites the query

No open-source metrics backend enforces a label policy per request, so for
metrics labelgate rewrites the request. It uses the enforcer from
[prom-label-proxy](https://github.com/prometheus-community/prom-label-proxy),
which parses PromQL with the Prometheus parser and adds the user's matcher to
every selector:

```text
sum(rate(http_requests_total[5m]))  →  sum(rate(http_requests_total{system=~"a|b"}[5m]))
```

A query for a value the user may not read (`{system="c"}`) is an error, not an
empty result. The request sent upstream is rebuilt from an allowlist of
parameters, so a parameter labelgate does not enforce never reaches the
backend.

| Route (below `/prometheus`) | Enforcement |
|---|---|
| `/api/v1/query`, `/query_range`, `/query_exemplars` | rewrite the PromQL |
| `/api/v1/series`, `/labels`, `/label/{name}/values` | enforce every `match[]`, add one if missing |
| `/api/v1/metadata` | only the metrics the user can see, see below |
| `/api/v1/status/buildinfo` | forwarded, no data |
| everything else (`status/tsdb`, `targets`, `rules`, `alerts`, `federate`, remote read, admin) | refused |

Metric metadata (type, help text, unit) belongs to a metric name, not to a
series, so no backend can filter it by label. For a restricted user
labelgate first asks the backend for the metric names the user can see in
the last hour (`/api/v1/label/__name__/values` with the user's matcher),
then returns the metadata of only those metric families. A family counts as
visible through a series of its own type: a histogram through `_bucket`,
`_count` and `_sum`, a counter through `_total`, and so on. Grafana shows
help texts and types for the user's metrics, and no metric names the user
cannot query. One limit remains: the backends keep metadata per metric
name, without labels, so if another system exports a metric of the same
name with a different help text, the user sees that help text too.
`limit` is applied after filtering.

It works with every backend that speaks the Prometheus HTTP API:

| Backend | Notes |
|---|---|
| Prometheus | tested in CI |
| Thanos Query | tested in CI (Query in front of a sidecar) |
| Mimir | tested in CI; set `tenant`, use the `/prometheus` base path in `url` |
| Cortex | like Mimir, not tested |
| VictoriaMetrics | not tested; PromQL only, queries using MetricsQL-only syntax are refused |

## The policy model

```yaml
policy:
  label: system
  groups:
    team-a: [system-a]
    team-b: [system-b, system-c]
  admin_groups: [platform]
```

There is exactly one label name. A user's allowed values are the union of the
values of all their groups. Because every group restricts the same label, the
union of several groups is one exact selector, `system=~"system-a|system-b"`,
for logs and metrics alike. Values are regex-quoted, so `a.b` does not match
`axb`.

This is deliberately less flexible than rules over several labels. A single
LogQL or PromQL selector cannot express "(team=a and env=prod) or (team=b and
env=dev)", and merging such rules into one selector widens or narrows access
in ways nobody configured. If you need several dimensions, put a combined
value into one label when you ingest the data (`system="team-a-prod"`).

The label must be on every stream and series, set by a component you trust:
the log collector, the scrape config or the remote-write pipeline, not the
application. Whoever can write data can label it as another group, so the
write path needs its own access control. Data without the label is visible
only to admins.

### Separating by tenant instead

With `tenant_per_value: true` on an upstream, the policy values are tenant
names: each system writes to its own tenant, and labelgate sends a
restricted user's values as the tenants to read (`X-Scope-OrgID: a|b`)
instead of a label filter. Admins read the upstream's `tenant` list.

```yaml
loki:
  url: https://loki-gateway.loki.svc:3100
  tenant: "system-a|system-b|system-c"   # what admins read
  tenant_per_value: true
```

Tenants keep the data apart in storage, limits and caches, so this is the
stronger separation, and it does not depend on a label being set by a
trusted component. It needs multi-tenant queries in the backend: Loki with
`querier.multi_tenant_queries_enabled: true`, Mimir with
`tenant_federation.enabled: true`. **Prometheus and Thanos ignore the tenant
header; with `tenant_per_value` every user would read everything there.**
labelgate logs a warning at start when it is set for metrics.

Policy values must be valid tenant IDs (at most 150 of `a-z A-Z 0-9 ! - _ .
* ' ( )`, not `.` or `..`), and each must be in the upstream's `tenant`,
so admins can read it; labelgate refuses to start otherwise. Loki and Mimir
add a `__tenant_id__` label to results only when more than one tenant is
read, so a user with one tenant sees results without it, and a user with
several sees it on every series.

## Why not lgtm-lbac-proxy?

[lgtm-lbac-proxy](https://github.com/kaiko-ai/lgtm-lbac-proxy) (and its
ancestor multena-proxy) solve the same problem, and we started by extending
it. We built labelgate instead, for these reasons:

- **Flat list of rules.** When a user is in several groups, lgtm-lbac-proxy
  merges the policies of all groups into one flat list of rules. Which rules
  belonged together in one group is lost, and the merged list does not mean
  the same as "group A or group B" once a group has more than one rule.
  labelgate's model (one label, a set of values per group) makes the union of
  groups exact by construction.
- **Rewriting LogQL.** lgtm-lbac-proxy rewrites every LogQL query in the
  proxy. With Loki 4, Loki enforces the policy itself, in every component
  that reads data. labelgate forwards the query unchanged and only refuses
  the routes Loki does not filter, so there is no LogQL parser in the
  security boundary.
- **Scope.** labelgate does logs and metrics, one auth method (OIDC) and
  little else. Less code in the security boundary is easier to review and to
  test against the real backends.

## Installation

- Container image: `ghcr.io/guettli/labelgate:<version>`, for linux/amd64 and
  linux/arm64, signed with cosign (keyless) and with SBOM and build
  provenance attached.
- Binaries: `mise use github:guettli/labelgate`, or download them from the
  [releases](https://github.com/guettli/labelgate/releases).
- Kubernetes: [deploy/kubernetes](deploy/kubernetes) is a kustomize base with
  a Deployment (two replicas, restricted pod security), Service,
  PodDisruptionBudget and NetworkPolicy.

Verify an image:

```sh
cosign verify ghcr.io/guettli/labelgate:<version> \
  --certificate-identity-regexp '^https://github.com/guettli/labelgate/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Configuration

See [labelgate.example.yaml](labelgate.example.yaml). Check a file with:

```sh
labelgate -check -config labelgate.yaml
```

Unknown keys are an error. The configuration is read once at start; restart
labelgate (roll the pods) to change it.

### Grafana

Create one data source per backend, both pointing at labelgate:

- Loki data source URL: `https://labelgate:8443`
- Prometheus data source URL: `https://labelgate:8443/prometheus`
- Enable **Forward OAuth Identity**, so Grafana sends the user's token.
  The default `token_header: Authorization` validates the access token; use
  `X-ID-Token` to validate the ID token instead.
- `auth.audience` may be a list; a token is accepted if its `aud` contains
  any of the values. Keycloak access tokens carry `aud: account` unless an
  audience mapper adds Grafana's client ID. Add the mapper; do not put
  `account` into the list, because then labelgate accepts tokens issued to
  any client of the realm.
- With `tls.client_ca_file` set, add Grafana's client certificate under
  **TLS Client Auth**.

Grafana-managed alert and recording rules run without a user token. Give them
their own data source, which talks to the backend directly or through
labelgate with an admin identity.

## Security model

- With `tls.client_ca_file` set, every request except `/healthz` needs a
  client certificate signed by that CA (Kubernetes probes cannot present
  one). Certificates from other CAs fail the TLS handshake.
- Every request except `/healthz` and `/metrics` needs a valid token:
  signature, issuer, audience and expiry are checked. The groups claim must
  be a list of strings.
- Fail closed: unknown routes, unknown groups, POST on Loki and parse errors
  are refused.
- The upstream request carries only an allowlist of the client's headers
  (`Accept`, `Accept-Encoding`, `Content-Type`, `User-Agent`, trace context).
  `X-Scope-OrgID`, `X-Prom-Label-Policy` and `Authorization` are always set by
  labelgate. They are set after hop-by-hop headers are removed, so a client
  cannot strip them with `Connection: X-Prom-Label-Policy`.
- Request bodies are limited (`max_request_body_bytes`, default 256 KiB),
  and so is each PromQL query and `match[]` selector (`max_query_bytes`,
  default 16 KiB, and at most 64 levels of brackets): labelgate parses them,
  and parsing time grows faster than their length. Parsing runs on at most
  as many requests at once as there are CPUs.
- Each user may have 8 requests in flight (`limits.max_in_flight_per_user`).
  Further requests wait, so a dashboard's panels load one after another
  instead of failing; beyond 64 waiting requests
  (`limits.max_waiting_per_user`) labelgate answers 429 with `Retry-After`.
  All users share one tenant in the backends, and with it the tenant's query
  limits, so without this one user could use them up for everyone. The
  limit applies to admins and service accounts too; `-1` turns it off
  (`max_in_flight_per_user`) or turns off waiting (`max_waiting_per_user`).
  A request whose client gives up while waiting is logged with status 499.
- Requests to the identity provider have a timeout and are rate-limited, so
  forged tokens cannot make labelgate flood it with key refreshes.
- Without a `tls` block labelgate serves plain HTTP and logs a warning.
- No hot reload, so a request never sees half-updated configuration.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Observability

`/metrics` serves labelgate's own metrics in the Prometheus format. It needs
no token, but with `tls.client_ca_file` set it needs a client certificate
like every other route, so the scraping Prometheus needs a certificate from
that CA.

| Metric | Labels |
|---|---|
| `labelgate_requests_total` | `backend` (`loki`, `prometheus`, `other`), `code` |
| `labelgate_request_duration_seconds` | `backend` |
| `labelgate_denied_total` | `reason` (`unauthenticated`, `no_group`, `no_client_certificate`) |
| `labelgate_user_limited_total` | `result` (`waited`, `too_many_waiting`, `cancelled`) |
| `labelgate_user_requests_waiting` | |

Every request is logged as JSON with the user, the allowed values, the status
and, for refused requests, the reason (`denied`). With `log_queries: true`
the log also has the request parameters as the user sent them (`params`,
the LogQL or PromQL query before enforcement), for auditing who searched
for what; each value is cut at 2 KiB and at most 32 parameters are logged.
It is off by default, because queries can contain search strings such as
names or IDs.

### Tracing

labelgate records OpenTelemetry traces when an OTLP endpoint is set with
the standard environment variables, for example
`OTEL_EXPORTER_OTLP_ENDPOINT=http://tempo-distributor.tempo.svc:4318`
(OTLP over HTTP only; `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_TRACES_SAMPLER`,
`OTEL_SDK_DISABLED` and the other `OTEL_*` variables work as usual). Each
request gets a server span named after the backend (`GET loki`,
`GET prometheus`), which continues the trace context Grafana sends, and a
client span for the upstream request, whose `traceparent` the backend
continues. With `client_ca_file` set, only a client with a certificate can
set the parent of labelgate's spans. Probes (`/healthz`, `/metrics`) are not
traced. Before export, labelgate removes user data from the spans: query
strings (the LogQL or PromQL and the injected label values), client
addresses, user agents, headers and error texts. Without an endpoint,
labelgate records nothing and passes the client's `traceparent` through
unchanged.

## Known limitations

- Loki 4 is a release candidate, and the route allowlist is verified
  against 4.0.0-rc.6. Re-check it when upgrading Loki.
- Live tail and the patterns tab of Grafana's Logs Drilldown do not work,
  because Loki does not filter them.
- Experimental PromQL functions and syntax (for example `info()`) are
  refused, because the parser runs with Prometheus' default options.
- Traces (Tempo) are not supported yet.

## Development

Tools are pinned in [mise.toml](mise.toml), including the Loki, Prometheus,
Thanos, Mimir and Grafana binaries the integration tests run against.

```sh
mise install
task setup             # tools and the prek git hooks
task test              # unit tests
task test-integration  # unit + integration tests against the real backends
task coverage          # all tests; fails below 95 % coverage
task lint
task manifests         # render and validate the Kubernetes manifests
task check             # everything CI runs
```

The integration tests start real Loki, Prometheus, Thanos (sidecar and
Query) and Mimir processes, push data for three systems, and check through
labelgate what each user can read, including spoofed headers, refused routes,
other tenants and data flushed to Loki's store.
The OIDC issuer in the tests is an in-process issuer with real RS256 keys.
An end-to-end test runs a real Grafana: users log in through Grafana's
generic OAuth against that issuer, and Grafana queries Loki and Prometheus
through labelgate with "Forward OAuth Identity", as in production.

Dependencies, tool versions, GitHub Actions and the container base images are
kept up to date by [Renovate](renovate.json5), which runs as a GitHub Actions
workflow ([renovate.yml](.github/workflows/renovate.yml)) with the
`RENOVATE_TOKEN` repository secret.

## License

[Apache License 2.0](LICENSE)
