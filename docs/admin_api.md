# Admin API Reference

The Admin API provides CRUD operations for managing Ferrum Edge configuration at runtime. It is read/write in **Database** and **Control Plane** modes (unless `FERRUM_ADMIN_READ_ONLY=true`) and always read-only in **File**, **Data Plane**, and **Mesh** modes and on the optional **Node Agent** admin listener.

See also:
- [Admin API first create — minimal working requests](#admin-api-first-create--minimal-working-requests) — copy-pasteable first `POST` bodies
- [admin_read_only_mode.md](admin_read_only_mode.md) — Read-only mode configuration
- [admin_backup_restore.md](admin_backup_restore.md) — Backup and restore details
- [admin_batch_api.md](admin_batch_api.md) — Batch operations
- [admin_metrics.md](admin_metrics.md) — Metrics endpoint details
- [OpenAPI specification](../openapi.yaml) — Full API schema

## Authentication

Most endpoints require a valid HS256 JWT in the `Authorization: Bearer <token>` header, verified against `FERRUM_ADMIN_JWT_SECRET` (must be at least 32 characters). The observability surfaces have a tiered model:

| Endpoint | Unauthenticated | Authenticated |
| --- | --- | --- |
| `/live` | `{"status":"ok"}` (always; minimal liveness) | same |
| `/health`, `/status` | `status` + `ready` only, with the correct status code (200 / 503 starting or unavailable); a namespace-bounded JWT gets the [tenant tier](#tenant-tier-for-namespace-bounded-tokens) | full diagnostics (mode, DB/pool, cached-config counts, polling degradation, mesh state, sanitized listener failures, bounded `gateway_listeners` realization status, fixed-cardinality `jwks_trust`, the bounded `replay_authority` shared single-use aggregate, per-upstream `service_discovery` lifecycle/staleness) |
| `/overload` | coarse `{level}` + status code (503 at critical) | full pressure/counter and sanitized listener-failure snapshots |
| `/metrics` | **401** unless the client IP is in `FERRUM_METRICS_ALLOWED_CIDRS`; **403** for a namespace-bounded JWT from any source IP | 200 Prometheus text |

"Authenticated" here means **any** of: an admin JWT that is not namespace-bounded, a matching `FERRUM_METRICS_BEARER_TOKEN`, or a source IP within `FERRUM_METRICS_ALLOWED_CIDRS`. A namespace-bounded JWT — a viewer-key JWT with a namespace ceiling, or any admin JWT carrying an `ns` claim — does not itself authorize detail: without another authorization method, it receives the [tenant tier](#tenant-tier-for-namespace-bounded-tokens) of `/health` and `/status` and the coarse `{level}` of `/overload`. On those three routes an allowlisted source IP keeps the detail it would receive with no JWT; the namespace-bounded JWT never adds detail. `/metrics` and the other metrics routes are fleet-global: a namespace-bounded JWT receives `403` there, **even from a `FERRUM_METRICS_ALLOWED_CIDRS` source IP**. The source-IP allowance authorizes only scrapes that present no such token, so a scraper on an allowlisted subnet must scrape without one (or with `FERRUM_METRICS_BEARER_TOKEN`). This lets Prometheus scrape with a dedicated token or from an allowlisted subnet without minting admin JWTs, while operational internals are not exposed by default. `/metrics/runtime` and `/charges` always require a full admin JWT (process/host diagnostics and customer/billing data respectively).

The whole admin listener can additionally be restricted at the TCP layer with `FERRUM_ADMIN_ALLOWED_CIDRS`.

Admin JWTs must include `iss`, `sub`, `exp`, `iat`, `nbf`, `jti`, and a string `role` claim. `iss` must match `FERRUM_ADMIN_JWT_ISSUER` (default `ferrum-edge`), and `nbf`/`exp` are validated. The `FERRUM_ADMIN_JWT_MAX_TTL` cap (default `3600` seconds) is enforced against verifier time, not just the claims, and counts the accepted clock-skew leeway (60 seconds) exactly once: `exp - iat` must be positive and within the maximum, `iat` must not be later than verifier time plus the leeway, `exp - now` must stay within the maximum plus that same leeway, and `exp` must still be in the future at verifier time (the cap path applies no expiry grace, so the skew allowance is not counted a second time at expiration). Effective maximum real validity is therefore `FERRUM_ADMIN_JWT_MAX_TTL + 60s`, and shifting `iat` and `exp` together into the future cannot extend a token's real lifetime beyond that bound. Setting `FERRUM_ADMIN_JWT_MAX_TTL=0` intentionally disables the lifetime cap; a configured value above `9223372036854775807` is rejected at startup as invalid rather than treated as unlimited. When `FERRUM_ADMIN_JWT_AUDIENCE` is set, tokens must also carry a matching `aud` claim. When unset (default), tokens without an `aud` claim are accepted, but tokens that carry `aud` are rejected per RFC 7519 §4.1.3 (no acceptable audience is configured) — if your token minter stamps `aud`, set `FERRUM_ADMIN_JWT_AUDIENCE` to that value.

`FERRUM_METRICS_BEARER_TOKEN` must contain at least 32 characters after trimming.
Startup and `ferrum-edge validate` reject shorter nonempty values without
disclosing the token. Unset, empty, and whitespace-only values disable this
authentication path. Use a long random token; it does not grant admin roles.

### Per-namespace tenancy (`FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM`)

Only an absent `X-Ferrum-Namespace` header selects the default namespace
(`ferrum`). A present invalid value, including non-ASCII bytes, returns `400`
on namespace-scoped routes; it never silently selects the default. Invalid
backup attempts retain the canonical audit bucket and fixed
`namespace_status: invalid` metadata without storing the rejected value.

On a single-namespace deployment, admin JWTs **without an `ns` claim** are **global** by default: the `X-Ferrum-Namespace` header is a routing selector, not an authorization boundary — any valid Operator/Admin token can address any namespace. A token that **carries** an `ns` claim is always bounded by it: it may address only the namespaces it lists, and it is refused on fleet-global routes (see [Namespace-scoped tokens and fleet-global routes](#namespace-scoped-tokens-and-fleet-global-routes)). Setting `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM=true` additionally makes namespace-scoped admin routes refuse tokens that carry no `ns` claim.

**Enforcement also engages automatically on a multi-namespace control plane.** When `FERRUM_CP_NAMESPACES` names more than one namespace (e.g. `"prod,staging"`) or is `*`, `cp` mode turns namespace-claim enforcement on for the admin plane regardless of `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM` — the same rule the CP↔DP gRPC plane applies to `ConfigSync`, `MeshConfigSync`, and xDS streams. On such a CP, **admin tokens without an `ns` claim are refused with `403` on namespace-scoped routes**, including `GET /backup` (which serialises consumer credentials) and `POST /restore`. Mint admin tokens with an explicit `ns` claim before pointing them at a multi-namespace CP. `database`, `file`, `dp`, `mesh`, and `node_agent` modes have no CP scope and keep the flag's `false` default.

Enforcement details, in either case:

- The `ns` claim accepts the same shapes as the gRPC plane: a single string (`"ns": "prod"`) or an array of strings (`"ns": ["prod", "staging"]`).
- A request whose `X-Ferrum-Namespace` (or the `ferrum` default when the header is omitted) is not in the token's `ns` set is rejected with `403 Forbidden`, whether or not enforcement is on. With enforcement on, tokens without an `ns` claim are also rejected on namespace-scoped routes — tenancy intent must be explicit.
- Enforcement covers the namespace-scoped resource surfaces: `/proxies`, `/consumers` (including credentials), `/plugins/config`, `/upstreams`, `/api-specs`, `/batch`, `/backup`, `/deployment-snapshot`, `/config/export`, `/backend-egress-policy`, `/restore`, `/audit`, `/gateway-trust-bundles`, and `/gateway-trust` (including `/gateway-trust/status`). Those routes are selected by `X-Ferrum-Namespace`. `/config/apply-status` is not namespace-scoped.
- The `/namespaces` registry is a global surface (the header does not select a tenant). When the flag is on, or the token carries an `ns` claim, `GET /namespaces` is **filtered** to the JWT `ns` claim — with the flag on, a token with no claim receives an empty list rather than `403`. `GET`/`PUT`/`DELETE /namespaces/{name}` and `POST /namespaces` return `403` when the token cannot address that name; rename checks both the current and target names.
- Other global surfaces (observability, `/cluster`, TLS management, backend capabilities, mesh introspection, `GET /plugins` type listing) are not selected by `X-Ferrum-Namespace`; a token without an `ns` claim reaches them whatever the flag says, and a token with one is refused (see below). Audit events for those fleet-global mutations (including TLS/ACME management and `POST /mesh/config-revision/reset`) are stored under the canonical default namespace (`ferrum`), not the request header. The same canonical bucket is used for an invalid `X-Ferrum-Namespace` and for an `ns`-claim denial, so a scoped caller cannot file a privileged record under another tenant.
- Malformed `ns` claims (non-string entries, empty strings) are rejected at authentication time regardless of the flag — a garbled tenancy claim never widens access.
- With enforcement on, or whenever the token carries an `ns` claim (even with enforcement off), an `operator` creating or updating a proxy or upstream may introduce only inline PEM, `system://`, or a `k8s://` Secret in the addressed namespace in `backend_tls_client_cert_path`, `backend_tls_client_key_path`, and `backend_tls_server_ca_cert_path`. The same rule covers every plugin config field that names gateway TLS material: the route-local `client_cert_path`, `client_key_path`, and `server_ca_cert_path` in each `rules[].destination.backend_tls` of a `mesh_route_dispatch` plugin config, the `dtls_cert_path`, `dtls_key_path`, and `dtls_ca_cert_path` of a `udp_logging` plugin config, and each `x509_signature.trusted_certs` and `saml.trusted_signing_certs` entry of a `soap_ws_security` plugin config. Plugin fields that name a gateway filesystem path or a native library setting cannot be introduced by such an operator at all. These are the `kafka_logging` `ssl_certificate_location`, `ssl_key_location`, and `ssl_ca_location`, any `kafka_logging` `producer_config` key outside a reviewed tuning-only list, the `api_chargeback_sink` `clickhouse.tls.*_file` fields and `spool.dir`, `grpc.descriptor_path` of `ai_response_guard` and `ai_transcript_audit`, `body_validator` `protobuf_descriptor_path`, and `geo_restriction` `db_path`. An explicit `redis_key_prefix` on any Redis-backed plugin (`rate_limiting`, `graphql`, `grpc_method_router`, `ai_rate_limiter`, `ws_rate_limiting`, `udp_rate_limiting`, `request_deduplication`, `ai_semantic_cache`, and the `jwks_auth` / `hmac_auth` / `soap_ws_security` replay stores) must be the addressed namespace or start with `<addressed namespace>:`, the shape of the namespace-isolated default, so such an operator cannot point its policy at another namespace's keys on a shared Redis. A plugin that is not a built-in (a custom plugin) cannot be classified, so such an operator may not introduce or change its config. Every classified field is listed in `src/admin/crud/scoped_references.rs`. The gateway resolves these references with its own credentials, so another namespace's Secret, a secret-manager or managed/ACME/PKCS#11 store, and a gateway-local file are refused with `400` before anything is loaded; the answer does not depend on whether the material exists. A value already stored at the same field path of the resource (for array fields, the same index) is left alone, and `admin` tokens are unaffected. The check maps the Ferrum namespace an operator is scoped to onto the Kubernetes namespace of the same name: `k8s://<that namespace>/…` is admitted and is read with the gateway's own ServiceAccount, so do not give a Ferrum tenant namespace the name of a Kubernetes namespace that tenant must not read (for example `kube-system` or a platform namespace).

With enforcement off — the flag unset and the CP scope single-namespace — the namespace header remains a routing selector only for tokens without an `ns` claim.

#### Namespace-scoped tokens and fleet-global routes

An admin JWT that carries an `ns` claim is a tenant credential. Whatever
`FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM` says, the dispatcher refuses it with
`403 Forbidden` on every fleet-global route before the route runs, and the
refusal depends only on the credential and the route, never on the
`X-Ferrum-Namespace` header or on any resource. Fleet-global routes need an
admin JWT **without** an `ns` claim; there is no claim that re-grants fleet
scope to a token that names its namespaces. A `scope` claim (for example
`diagnostics:read`) does not widen it either.

| Route class | Token with an `ns` claim |
| --- | --- |
| Namespace-scoped routes (listed above) | Allowed for the claimed namespaces only; `403` for any other, including the `ferrum` default when the header is omitted |
| `GET /plugins` (plugin type catalog) | Allowed |
| `GET /live`, `/health`, `/status`, `/overload` | Allowed. `/health` and `/status` return the [tenant tier](#tenant-tier-for-namespace-bounded-tokens); `/overload` returns only `{level}`, like an unauthenticated probe. An allowlisted source IP still grants the detail it grants on its own |
| `GET /namespaces` | Allowed, filtered to the claim |
| `GET`/`PUT`/`DELETE /namespaces/{name}`, `POST /namespaces` | Allowed for claimed names only (rename checks both names); role checks still apply |
| `GET /diagnostics/v1/refs/{ref}` | Allowed; the lookup checks the reference against the claim itself |
| Everything else: `/charges`, `/charges/sink/status`, `/metrics`, `/admin/metrics`, `/metrics/runtime`, `/cluster`, `/config/apply-status`, `/backend-capabilities` (including `POST /backend-capabilities/refresh`), every `/mesh/*` route (including `POST /mesh/config-revision/reset`), `/node-waypoint/identities`, `/service-waypoint/services`, every `/admin/tls/*` route, and any route not listed in this table | `403` |

The list is explicit and fails closed: a global route added later is refused
to `ns`-claim tokens until it is classified here. Viewer-key tokens under
`FERRUM_ADMIN_JWT_VIEWER_NAMESPACES` follow the stricter ceiling allowlist
described under [Namespace ceiling](#namespace-ceiling-ferrum_admin_jwt_viewer_namespaces).
Refusals are logged as `audit.event = "admin_namespace_authz"` with
`namespace_claim = "global_route_denied"`.

| Role | Access |
| --- | --- |
| `viewer` | Ordinary read endpoints: proxies (including the `mcp_gateway` tool catalog), consumers (redacted), plugin configs, upstreams, namespaces, API spec metadata listing, the fingerprinted configuration export (`GET /config/export`), metrics, cluster, backend capabilities, and mesh introspection |
| `operator` | Viewer access plus proxy, upstream, and plugin config writes; gateway trust bundle reads and status; TLS store reads, inventory, events, validation, and forced rotation; `GET /config/apply-status`; backend capability refresh; mesh egress-scope test and config-revision reset |
| `admin` | Full access, including consumers, credentials, namespace create/rename/delete, raw API spec retrieval and mutations, gateway trust bundle writes, TLS material and ACME state management, batch/backup/restore, and audit logs |

Tokens without a valid `role` claim are rejected.

### Read-only credentials (`FERRUM_ADMIN_JWT_VIEWER_SECRET`)

`FERRUM_ADMIN_JWT_SECRET` is a symmetric key: whoever holds it can mint any
role. For a process that only needs to read configuration (drift detection,
dashboards, audit tooling), set a second secret, `FERRUM_ADMIN_JWT_VIEWER_SECRET`
(at least 32 characters), and give that process only the viewer secret. A token
whose signature verifies under the viewer secret is authorized as `viewer`
**whatever its `role` claim says**: a viewer-secret token claiming `admin` still
gets `403` on operator and admin routes such as `POST /proxies` and
`GET /backup`.

| Verified by | Effective role |
| --- | --- |
| `FERRUM_ADMIN_JWT_SECRET` | the `role` claim (`viewer`, `operator`, or `admin`) |
| `FERRUM_ADMIN_JWT_VIEWER_SECRET` | `viewer`, even if the claim says `operator` or `admin` |

- The ceiling comes from which key verified the signature, never from a token
  header or claim. It is applied when the request's actor is built, the single
  place every route reads its role from.
- Both keys accept only `HS256`. A token with any other `alg`, including
  `none`, `HS384`, `HS512`, or an asymmetric algorithm, is rejected. The
  primary key is tried first, and the viewer key only after a signature
  mismatch. A token rejected by the primary key for any other reason (wrong
  algorithm, expired, bad claims) is not retried under the viewer key.
- Viewer-secret tokens go through the same checks as primary tokens: required
  claims, issuer, audience, `FERRUM_ADMIN_JWT_MAX_TTL`, and `ns` claim parsing.
- Startup and `ferrum-edge validate` refuse a viewer secret equal to
  `FERRUM_ADMIN_JWT_SECRET` or `FERRUM_CP_DP_GRPC_JWT_SECRET`, or one shorter
  than 32 characters. The error names the settings and never the values.
- In `file`/`dp`/`mesh`/`node_agent` mode without `FERRUM_ADMIN_JWT_SECRET`,
  the random read-only primary secret still applies and the viewer secret keeps
  working. This is the recommended way to query a data plane: a DP must never
  hold a control plane's `FERRUM_ADMIN_JWT_SECRET`, and its viewer secret
  should be a value no CP uses.
- **`scope` claims grant nothing.** A viewer-secret token cannot obtain
  `diagnostics:read` (or any later scope) from its own claim, so diagnostic
  reference lookups answer `403`.

**Unless capped by `FERRUM_ADMIN_JWT_VIEWER_NAMESPACES`, the viewer secret is a
fleet-wide read credential.** Whoever holds it can mint a token with any `sub`
and any `ns` claim, so for these tokens neither is an identity or tenancy
boundary:

- With `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM` off, a viewer-secret token reads
  every namespace. With it on, the holder can still write whatever `ns` claim
  it likes. Only the operator-set namespace ceiling below bounds it.
- Log lines that name an actor also carry `key_tier` (`primary` or `viewer`),
  and audit records name a viewer-secret actor as `viewer-key:<sub>`. A chosen
  subject can therefore never pass for one minted with the primary key.
- For per-identity readers, or tenants that need different namespace sets,
  pre-mint short-lived `viewer` tokens with `FERRUM_ADMIN_JWT_SECRET` and an
  explicit `ns` claim instead, and hand out the tokens, not the secret.

- **Denied attempts are still audited under the chosen subject.** Security
  audit records for refused attempts, such as a `GET /backup` refused with
  `403`, are written as `DENIED` or `VALIDATION_FAILED` rows. A viewer-secret
  holder can therefore add such rows under any subject it chooses. They are
  labelled `viewer-key:<sub>` and grant nothing, but they can add noise to the
  audit log. This is accepted: suppressing them would hide real probing.
- A viewer-key token whose `sub` is longer than 256 bytes or contains a
  control character is rejected with `401`, so a chosen subject cannot forge
  or flood log lines. Primary-key subjects are unchanged.
- A primary-key token whose `sub` itself starts with `viewer-key:` or
  `primary-key:` is recorded as `primary-key:<sub>`, so no primary subject can
  render the same as a viewer-key actor.

#### Namespace ceiling (`FERRUM_ADMIN_JWT_VIEWER_NAMESPACES`)

Set `FERRUM_ADMIN_JWT_VIEWER_NAMESPACES` to a comma-separated list (for example
`staging,analytics`) to cap which namespaces viewer-secret tokens may read,
**whatever their `ns` claim or `X-Ferrum-Namespace` header says**. Unset keeps
the fleet-wide behaviour above. Tokens verified by `FERRUM_ADMIN_JWT_SECRET`
are never affected.

- Like the role ceiling, it is a property of the verifying key, applied when the
  request's actor is built and enforced by the admin dispatcher before any
  route runs. It does not depend on `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM`.
- Every namespace-scoped route listed above (proxies, consumers and
  credentials, plugin configs, upstreams, API specs, trust bundles and
  `/gateway-trust/status`, `/batch`, `/backup`, `/deployment-snapshot`,
  `/restore`, `/audit`) and
  `GET /config/export` and `GET /backend-egress-policy` answer `403` for a namespace outside the ceiling,
  including the `ferrum` default when the header is omitted. The refusal
  depends only on the credential and the requested namespace, never on whether
  any resource exists there, so it reveals nothing about another tenant.
- `GET /namespaces` is filtered to the ceiling (and, when claim enforcement is
  on, to the `ns` claim as well). `GET /namespaces/{name}` answers `403` for a
  name outside it, exactly as for an `ns`-claim denial.
- A present `ns` claim is narrowed to `claim ∩ ceiling`; a claim naming only
  namespaces outside the ceiling therefore authorizes nothing. With claim
  enforcement on, a namespace must be inside the ceiling **and** the claim.
  Diagnostic reference lookups use the narrowed claim, and viewer-key tokens
  never hold `diagnostics:read` in any case.
- Namespace matching is exact and case-sensitive.
- For a ceiling-bound viewer-key token, global routes fail closed with `403`
  unless they are `GET /namespaces`, `GET /namespaces/{name}`, `GET /plugins`
  (plugin type catalog), or health/liveness/readiness probes (`GET /health`,
  `/live`, `/status`, `/overload`). Their observability detail follows the
  namespace-bounded rules under [Authentication](#authentication). Detailed
  `/metrics` routes return `403`, even from an allowlisted source IP. Other
  denied routes include `/charges`, `/admin/metrics`,
  `/metrics/runtime`, `/cluster`, `/backend-capabilities`, mesh introspection,
  and all other global routes. The namespace registry remains filtered as
  described above. Primary-key tokens and viewer-key tokens without a namespace
  ceiling retain existing global-route access and observability detail.
- Namespace refusals log `audit.event = "admin_namespace_authz"` with
  `namespace_ceiling = "outside"` next to `actor` and `key_tier`; global-route
  refusals use `namespace_ceiling = "global_route_denied"`. `ns`-claim
  refusals and served exports also carry `namespace_ceiling`
  (`within`, `outside`, or `not_applicable`). `GET /backup` security audit
  records for a ceiling-bound token add `namespace_ceiling` to their `diff`.
- Startup and `ferrum-edge validate` refuse an empty value, an empty entry (for
  example `staging,,prod` or a trailing comma), `*`, and any name that breaks
  the namespace naming rules. Entries are trimmed and duplicates collapse. Set
  without `FERRUM_ADMIN_JWT_VIEWER_SECRET`, it has no effect and startup logs a
  warning.

Generate a token:
```bash
# Using any JWT library; include the required claims and an explicit role.
# Example using Node.js jsonwebtoken:
node -e "const jwt=require('jsonwebtoken'); const now=Math.floor(Date.now()/1000); console.log(jwt.sign({iss:'ferrum-edge', sub:'admin', role:'admin', iat:now, nbf:now, exp:now+3600, jti:require('crypto').randomUUID()}, 'my-super-secret-jwt-key-at-least-32-chars'))"
```

## Admin API first create — minimal working requests

First-time Admin API creates often fail on three naming rules that diverge from
naive REST guesses. The bodies below are the smallest `POST` shapes that match
[`openapi.yaml`](../openapi.yaml) (`ProxyCreate`, `PluginConfigCreate`,
`ConsumerCreate`, `UpstreamCreate`) and the example file-mode document
[`tests/config.yaml`](../tests/config.yaml). Unknown fields are rejected at
every level of a resource, not only at the top: a misspelled key inside
`health_checks`, `health_checks.active`/`passive`, `targets[]`,
`service_discovery` (and its provider object), `subsets[]`,
`port_overrides`, `locality_lb_setting`, `hash_on_cookie_config`,
`circuit_breaker`, `retry` (including the `retry.backoff` variant body) or
`plugins[]` fails validation with a `400` that names the key. Admin request
bodies must be JSON objects; a positional array is refused. The OpenAPI schemas say so with `additionalProperties: false`.
Free-form maps stay open: `labels`, plugin `config` (each plugin validates its
own config), and consumer `credentials`.

Mint `$TOKEN` as in [Authentication](#authentication) (`role` `admin` is
required for consumers; `operator` can create proxies, plugin configs, and
upstreams). Namespace-scoped routes read **`X-Ferrum-Namespace`**, not a
`namespace` field in the JSON body (that property is read-only on the wire and
is ignored). Omitting the header selects `ferrum`.

```bash
export TOKEN="<admin-jwt>"
export NS=ferrum   # or omit the header to get the same default
```

Every example sends both headers:

```
Authorization: Bearer $TOKEN
X-Ferrum-Namespace: $NS
Content-Type: application/json
```

### `POST /proxies`

HTTP-family proxies need `listen_path` and/or `hosts`, plus either
`backend_host`+`backend_port` or `upstream_id`. `auth_mode` accepts only
`single` or `multi` (default `single`). There is no `none`. Omitting
`backend_scheme` stores `https`; plaintext backends must send `http`.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: $NS" \
  -H "Content-Type: application/json" \
  -d '{
    "listen_path": "/httpbin",
    "backend_scheme": "http",
    "backend_host": "127.0.0.1",
    "backend_port": 8080,
    "auth_mode": "single"
  }' \
  http://localhost:9000/proxies
```

Save the returned `id` for the proxy-scoped plugin example below.

### `POST /plugins/config` (global)

Required fields are `plugin_name` and `scope`. There is no top-level `name`.
`GET /plugins` lists valid `plugin_name` values. `enabled` defaults to `true`
on create.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: $NS" \
  -H "Content-Type: application/json" \
  -d '{
    "plugin_name": "stdout_logging",
    "config": {},
    "scope": "global"
  }' \
  http://localhost:9000/plugins/config
```

### `POST /plugins/config` (proxy scope)

`scope: "proxy"` requires `proxy_id` of an existing proxy in this namespace.
The plugin type for API-key checks is `key_auth` (underscore). That is **not**
the consumer credential map key.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: $NS" \
  -H "Content-Type: application/json" \
  -d '{
    "plugin_name": "key_auth",
    "config": {"key_location": "header:X-API-Key"},
    "scope": "proxy",
    "proxy_id": "YOUR_PROXY_ID"
  }' \
  http://localhost:9000/plugins/config
```

Replace `YOUR_PROXY_ID` with the `id` returned by `POST /proxies`.

### `POST /consumers`

Required field is `username`. Built-in credential map keys are `keyauth`,
`basicauth`, `jwt`, `hmac_auth`, and `mtls_auth`. Each value is a **non-empty
rotation array** of objects, not a single object. `keyauth` is the API-key
credential type. Each `keyauth` `key` needs at least 16 non-whitespace
characters; a shorter key is rejected with `400`.

Do not spell the credential type like the plugin. Any other map key of 1-64
ASCII letters, digits, `_` or `-`, including `key_auth`, is accepted (`201`)
and stored as a custom credential type. Ordinary Consumer responses omit custom
types (a create that sends only
`key_auth` returns `"credentials": {}`); only admin-role reads such as
`GET /backup` and `GET /consumers/{id}/verification` return them. No built-in
auth plugin reads a custom type, so the `key_auth` plugin answers `401` for that
key unless the same key is also stored under `keyauth`. (Ordinary responses
also omit a valid `basicauth` type, so a missing type in the response is not by
itself a typo.) If you sent `key_auth`, fix it in two steps:

1. Store every key you still need under `keyauth`, each once. A key the
   consumer already has under `keyauth` needs no new entry. Each new entry must
   be a `{"key": "..."}` with at least 16 non-whitespace characters that no
   other consumer in the namespace uses (that write fails with `409`). For a
   `key_auth` entry that fails either rule, issue a new key and update its
   clients. The resulting `keyauth` array must stay within
   `FERRUM_MAX_CREDENTIALS_PER_TYPE`. `PUT /consumers/{id}/credentials/keyauth`
   replaces the whole `keyauth` array, so either include every key to keep in
   the `PUT` array or append only the missing keys with
   `POST /consumers/{id}/credentials/keyauth`.
2. After those writes succeed, remove the custom type, with all of its entries,
   using `DELETE /consumers/{id}/credentials/key_auth`.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: $NS" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "alice",
    "credentials": {
      "keyauth": [
        {"key": "alice-current-api-key"},
        {"key": "alice-next-api-key"}
      ]
    }
  }' \
  http://localhost:9000/consumers
```

Default max entries per type is `FERRUM_MAX_CREDENTIALS_PER_TYPE` (2). Ordinary
`GET` responses redact `keyauth` keys as `[REDACTED]`.

### `POST /upstreams`

Required field is `targets` (each target needs `host` and `port`). `name` is
optional. `algorithm` defaults to `round_robin`.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: $NS" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "example-pool",
    "targets": [
      {"host": "backend.example.com", "port": 8080}
    ]
  }' \
  http://localhost:9000/upstreams
```

A later proxy create may set `upstream_id` instead of `backend_host` /
`backend_port`; those two fields are then omitted.

### Common rejections

| Attempt | Rejection | Accepted shape |
| --- | --- | --- |
| Proxy `"auth_mode": "none"` | unknown variant | `"single"` or `"multi"` only (default `"single"`). No auth plugin is attached until you create a plugin config — that is not an `auth_mode` value. |
| Plugin config `"name": "key_auth"` | unknown field | `"plugin_name"` (e.g. `"key_auth"`, `"stdout_logging"`) plus `"scope"` (`"global"`, `"proxy"`, or `"proxy_group"`). `"name"` is a friendly label on proxies and upstreams, not on plugin configs. |
| Consumer `"credentials": {"key_auth": ...}` | not rejected: `201`, stored as a custom type that no built-in auth plugin reads; ordinary responses omit it (see [`POST /consumers`](#post-consumers) to fix it) | `"keyauth"` (also `"basicauth"`, `"jwt"`, `"hmac_auth"`, `"mtls_auth"`). Each value is a rotation **array** of objects: `"keyauth": [{"key": "..."}]`. The plugin type remains `"key_auth"`. |
| `"backend_scheme": "ws"` / `"grpc"` / `"none"`, or omitted plaintext | unknown variant, or HTTPS dial of HTTP | `"http"`, `"https"`, `"tcp"`, `"tcps"`, `"udp"`, or `"dtls"`. HTTP-family default is `"https"` (with some exceptions for a `listen_port`, see [Proxies](#proxies)); plaintext backends must send `"http"`. gRPC and WebSocket are detected per request, not pinned as a scheme. |
| `"namespace": "prod"` in the JSON body | silently ignored | `X-Ferrum-Namespace: prod` (pattern `^[a-zA-Z0-9][a-zA-Z0-9._-]*$`, max 254). Body `namespace` is read-only. |

Full field lists, status codes, and plugin `config` schemas stay in
[`openapi.yaml`](../openapi.yaml). Endpoint behavior is in the sections below.

### Resource validation bounds

The shared OpenAPI components encode the numeric and structural constraints
used by create, full-replace, batch, and restore admission. API-spec imports
validate the extracted resources with the same runtime validators after filling
in their generated IDs and associations. Nullable overrides still accept `null`;
an omitted override inherits the process default.

| Fields | Inclusive range |
| --- | --- |
| Proxy `backend_port` | 1–65535 for direct backends; 0–65535 with `upstream_id` |
| Proxy `listen_port`, upstream target `port`, discovery mesh `port` | 1–65535 when set |
| Proxy `backend_connect_timeout_ms`, active health `timeout_ms` | 1–86400000 |
| Proxy `backend_read_timeout_ms`, `backend_write_timeout_ms` | 0–86400000; 0 disables the bound |
| Proxy `dns_cache_ttl_seconds`, TCP/H2 pool keepalive intervals and timeout | 1–86400 |
| Proxy `pool_idle_timeout_seconds`, `udp_idle_timeout_seconds` | 1–3600 |
| Proxy `tcp_idle_timeout_seconds`, `websocket_idle_timeout_seconds` | 0–86400; 0 disables the idle bound |
| Proxy `websocket_permessage_deflate` | `strip` (default), `passthrough`, or `terminate`; anything but `strip` is 400 on stream proxies, and `passthrough` is also 400 on proxies with an effective plugin that requires the parsed WebSocket relay |
| Proxy `allow_path_parameters` | boolean, default `false`; `true` is 400 on stream proxies, and a literal `listen_path` containing `;` is 400 unless it is `true` |
| Proxy H2 stream/connection window sizes | 65535–134217728 bytes |
| Proxy H2 max frame size | 16384–1048576 bytes |
| Proxy H2 max concurrent streams | 1–2147483647 |
| Proxy H3 connections per backend | 1–256 |
| Target `weight`, discovery `default_weight` | 1–65535 |
| Circuit-breaker failure/success thresholds and half-open requests | 1–10000 |
| Circuit-breaker `timeout_seconds` (input alias `cooldown_seconds`) | 1–86400 |
| Retry `max_retries` | 0–100 |
| Retry backoff `delay_ms`, `base_ms`, `max_ms` | 0–300000 |
| Sticky-cookie `ttl_seconds` | 0–86400 |
| Active health interval and discovery poll intervals | 1–3600 seconds |
| Active health healthy/unhealthy thresholds | 1–10000 |
| Passive health unhealthy threshold | 1–1000 |
| Passive health unhealthy window | 1–86400 seconds |
| Passive health `healthy_after_seconds` | 0–86400; 0 disables timed recovery |
| Passive health `max_ejection_percent` | 0–100 |
| Circuit-breaker, retry, and health-check status-code entries | 100–599; at most 500 entries per list |
| Plugin `priority_override` | 0–10000 |

All fields in this table require integers. Discovery `max_stale_seconds` accepts
`null`, 0, or 5–86400; runtime policy controls whether unbounded retention (0)
is honored. UDP amplification accepts numbers from 0 through 1024 on UDP/DTLS
proxies, with 0 meaning explicitly unlimited; other schemes require a positive
value when this field is set.

Schema validation does not replace runtime admission. File existence and TLS
material parsing, DNS resolution and egress policy, port availability, resource
existence/uniqueness, and subset references depend on runtime state. Numeric
cross-field comparisons such as exponential backoff `base_ms <= max_ms` also
remain runtime checks.

## Liveness and Health Checks

### `/live` — liveness (unauthenticated, minimal)

```bash
curl http://localhost:9000/live
# Returns: {"status": "ok"}
```

`/live` is always unauthenticated and returns only `{"status":"ok"}` with a 200. It reveals no operational internals and is the recommended endpoint for load-balancer / Kubernetes **liveness** probes.

#### Withdrawn admin client-certificate trust

There is one transport-level exception that applies to **every** admin endpoint, `/live` included. When admin HTTPS terminates client certificates (`FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH`) and frontend TLS live reload is enabled, an established admin connection whose client certificate the operator has since revoked — via `FERRUM_TLS_CRL_FILE_PATH` — or whose issuing CA has left the bundle is **retired**: any request already buffered on that connection is refused with a fixed `401 {"error":"Client certificate trust withdrawn"}` (carrying `WWW-Authenticate: ClientCertificate realm="ferrum-edge"`) *before* it enters admin routing, and the connection ends through hyper's graceful shutdown (HTTP/2 gets a `GOAWAY`; HTTP/1.1 ends keep-alive). Plaintext admin connections and admin TLS connections that presented no client certificate are untouched, and the admin connection permit and slowloris accounting release exactly once on the paths that already own them. See [Frontend TLS → Client-Trust Generations and Established-Transport Retirement](frontend_tls.md#client-trust-generations-and-established-transport-retirement).

### `/health`, `/status` — readiness + diagnostics (tiered)

A configured TCP/UDP/TLS/DTLS stream listener with a hard bind/backend-TLS failure or an exited task makes `/health` and `/status` return 503 with `status: "degraded"` and `ready: false`. Soft frontend TLS/DTLS deferrals and DTLS config-build failures report `status: "degraded"` with HTTP 200 and `ready: true` when otherwise healthy. A pending asynchronous bind alone does not degrade health or withdraw readiness during runtime reconciliation. A supervisor retries degraded listeners every 30 seconds using current configuration; readiness recovers when the hard failure clears or the listener is withdrawn. Healthy listeners continue serving, and `/live` is unaffected. Detailed failures remain on authenticated `/overload`; unauthenticated health contains only `status` and `ready`. Initial hard bind failure remains fatal in file/database mode and non-fatal in DP and mesh mode. A stream listener that readiness does not depend on (in mesh mode, every one except an east-west gateway's own; in DP mode, one opened only for VirtualService `tcp[]`/`tls[]` routes) reports `status: "degraded"` with HTTP 200 and `ready: true` when it fails.

```bash
# Unauthenticated (LB / readiness probe): status + ready only.
curl http://localhost:9000/health
# Returns: {"status": "ok", "ready": true}     (503 with "starting" before ready)

# Authenticated: full diagnostics.
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/health
# Returns: {"status","timestamp","mode","namespace":{...},"database":{...},
#           "admin_writes_enabled",
#           "ready","cached_config":{"proxy_count":...},"database_polling":{...},
#           "config_rejected":true,"mesh":{"egress_scope":{...}},
#           "listener_failures":{"failures_total":...},
#           "jwks_trust":{"fresh":0,"grace":0,"expired":0,"max_age_seconds":{...}}, ...}
# While sticky DB failover is active, authenticated `database.failover_topology`
# is present and `admin_writes_enabled` is false unless
# FERRUM_DB_FAILOVER_ALLOW_WRITES=true (opt-in for sync multi-primary only).
# `admin_writes_enabled` is the config-database mutation signal (CRUD/specs/
# batch/restore); managed TLS/ACME stores are independent and are not gated by
# sticky DB failover topology. It is also false while a `fail_closed` audit
# pipeline is unavailable; `audit_pipeline.last_unavailable_reason` says why.
# While a MongoDB mTLS DNS admission fence is retained after an uncertain
# protected mutation, authenticated `database.mtls_dns_admission_fence`
# ({"fenced":true,"retained_fences":N,"namespaces":[...],
#   "oldest_retained_since_unix_ms":...}) is present; admissions for those
# namespaces fail closed while reconnect/failover stay available.
```

Service-discovery task lifecycle and bounded staleness drive the same coarse fields: a restarting, crash-looping, stale, or withdrawn upstream sets `status: "degraded"` while staying ready after a configured `withdraw` has published successfully. An expired upstream configured with `fail_readiness`, or a default `withdraw` upstream whose fail-closed withdrawal publication is still retrying, flips `ready: false` with `status: "unavailable"` and HTTP 503. Background task transitions precompute this fixed-cardinality coarse projection, so the unauthenticated probe remains an O(1), lock-free snapshot load rather than walking configured upstreams. The authenticated tier adds a `service_discovery` object with process aggregates plus per-upstream detail (provider, task state, stale/withdrawn flags, effective policy and window, last-success age, restart and consecutive-failure counts, and a closed-set `last_error` token) — never a registry URL, Consul/Kubernetes token, or response payload. `/metrics` carries only the fixed-cardinality `ferrum_service_discovery_*` aggregates; the namespaced upstream id is deliberately never a Prometheus label.

A terminating process reports `status: "draining"`, `ready: false`, and HTTP 503. The verdict is published the moment SIGTERM/SIGINT is observed — ahead of the accept-loop close — so an orchestrator or load balancer can withdraw the replica from its endpoint set before a new connection is refused; `FERRUM_SHUTDOWN_PREDRAIN_SECONDS` keeps every listener (proxy and admin) accepting for that window. `draining` is terminal and wins over every other status. `/live` is deliberately unaffected and keeps returning 200: a liveness probe pointed at a draining pod must not trigger a SIGKILL mid-drain. See [graceful_shutdown.md](graceful_shutdown.md).

Unauthenticated callers receive only `status` and `ready` (enough for a readiness probe) with the correct status code — 503 `"starting"` until the gateway is ready, 200 otherwise. Active remote and admin-managed (`jwks_source`) JWKS trust still drives those coarse fields without leaking detail: grace keeps `ready: true` with `status: "degraded"`; expiry flips `ready: false` with `status: "unavailable"` and HTTP 503; with no active remote JWKS the coarse shape stays neutral. The probe path is an O(1) ArcSwap load plus monotonic deadline comparison — it never walks attacker-sized cache state.

The detailed diagnostics (DB type/pool stats, optional `database.failover_topology`, optional `database.mtls_dns_admission_fence` (see [mongodb.md](mongodb.md#retained-mtls-dns-admission-fences)), cached-config proxy/consumer counts, `database_polling` degradation, `config_rejected`, mesh state, sanitized listener failures, fixed-cardinality `jwks_trust` fresh/grace/expired counts with per-state max ages — never URLs, kids, tokens, claims, or key material — and the `service_discovery` block described below) require the authenticated tier described under [Authentication](#authentication); a namespace-bounded JWT gets the [tenant tier](#tenant-tier-for-namespace-bounded-tokens).

- **Data-plane mode**: authenticated detail additionally includes a fixed-cardinality `dp_config` object; `cp_disconnected_seconds` there measures how long the DP has been without usable applied configuration (`0` only after a snapshot is accepted and applied, not on bare transport connect).
- **Database mode**: the authenticated response includes `database_polling`; repeated rejected incremental deltas set `status: "degraded"` (also visible unauthenticated) while the gateway keeps serving the last known-good config. The poll task is respawned after an unexpected exit while last-known-good config continues to serve.
- **Database and cp modes**: both expose `database_polling.last_poll_completed_at` (updated on every normally completed poll outcome — empty success, rejection, or handled error — not on panic/abort/cancel) so operators can alert when the supervised poll task stops advancing.
- **CP mode**: unexpected poll-task exit (panic/abort/unexpected completion — not ordinary shutdown) flips sticky `serving_degraded`, so `/health` returns 503 with `status: "unavailable"` and `ready: false`.
- **MongoDB change stream**: when the optional MongoDB change-stream watcher is enabled (`FERRUM_MONGO_CHANGE_STREAM_ENABLED`, replica sets only), `database_polling.change_stream` reports its bounded connected/degraded/reconnect state; it is a reload-latency signal only and never forces `status: "degraded"`, because periodic polling stays authoritative. See [mongodb.md](mongodb.md#change-stream-triggered-reloads).

In mesh mode, authenticated health detail includes
`mesh.egress_scope.sidecar_admitted_services` and
`mesh.egress_scope.sidecar_denied_services`, plus
`mesh.node_waypoint_observability` (ADR counters for HBONE handshake phases,
asserted-identity decisions, destination-policy rejections, missing destination
metadata, and blocked plaintext fallback attempts; `enabled` is true only for
`node_waypoint` topology), and `mesh.udp_placement_migration` (bounded phase,
outstanding count, closed-set failure reason, an `established_adoption` flag,
and a bounded `adoption_proof` for the node-local Ambient UDP placement guard;
no generation, node identity, path, or pod UID is exposed).
`established_adoption` is true when the node started WITHOUT a same-incarnation
durable placement record, i.e. it adopted on node-specific proof.
`adoption_proof` names which proof authorized that: `new_boot` (a durable record
written by an earlier boot of this same node UID, so no predecessor pod network
namespace survived), `node_cleanup` (the privileged node preflight retired both
predecessor placements on this exact node UID and boot id), `operator_exempt`
(an operator-written, node-bound exemption), or `none`. A release-level
attestation alone never authorizes adoption: a recordless node with no
node-specific proof reports failure reason `node_proof_missing` (or
`node_identity_mismatch` when the evidence names another machine) and stays
unready. A durable record that IS identity-bound while this node's current
identity cannot be resolved reports `node_identity_unresolved` and is refused
rather than trusted. The authenticated `/overload`
snapshot also includes `node_waypoint_drops`, with monotonic counters for
missing/unknown socket-cookie metadata, missing pod/workload identity data,
unknown pods, and workload-hash mismatches. These fields are omitted from the
coarse unauthenticated responses.

Mesh mode also carries `mesh.config_stream`, the closed-set attempt/liveness
status of the configuration stream (native `MeshSubscribe`, the Ferrum-private
ADS profile, or the third-party stock ADS profile). It is `null` for the
localized `file` mesh source, which consumes no stream, and before the active
consumer's first publication. Fields are `protocol` (`native`/`xds`/
`stock_xds`), `state` (`connected`, `never_received_slice`,
`stream_liveness_failed`, `serving_last_good` — a liveness failure is sticky
and outranks the other three until a stream installs usable configuration; the
admin listener binds only after the first slice, so `never_received_slice` is
not observable over HTTP),
`last_attempt_outcome` (a closed-set label matching
`ferrum_mesh_config_stream_attempts_total{outcome}`), `fallback_active` (true
only while a stream is actually established on a non-primary endpoint),
`consecutive_failures`, `credential` (`not_configured`, `unobserved`, `valid`,
`source_invalid` — the external stock bearer posture), and
`liveness_bound_seconds` (the documented bound within which a half-open
established stream is detected without any application frames). No endpoint
URL, control-plane host, node id, credential path, token, or decoded claim
appears in this object. See [mesh.md](mesh.md#configuration-stream-attempt-and-liveness-policy).

Ambient UDP placement rejection, unreadable/corrupt durable state, early
finalize, and cleanup-tooling preflight failure disable only the UDP producer
and keep mesh admin/control listeners running. Readiness remains false, so
authenticated `/health` and `/metrics` expose the process-static bounded phase
and reason needed for node-local repair while HBONE/TCP control remains
diagnosable.

In database **and control-plane** mode, if a **full** config load is rejected by the runtime-config validation contract (a reachable backend served a semantically-invalid snapshot — e.g. a partial/direct-DB write) **or because a stored row or document cannot be decoded** (a reachable backend served damaged data — e.g. malformed JSON in a SQL column or invalid BSON in MongoDB; see [Repairing a stored resource](#repairing-a-stored-resource-that-cannot-be-decoded)) the gateway keeps serving the last known-good config **and keeps the admin API writable**: `db_available` stays true because admin writes are the in-band repair path for the offending resource. Re-enabling writes is gated on any deferred schema migration applying first, so a reachable backend whose schema is still pending keeps writes blocked while `config_rejected` stays set. The rejection also skips failover (the same invalid snapshot lives on every replica). The authenticated `/health` detail then carries `config_rejected: true` and `status: "degraded"` (the boolean detail is authenticated-only; the coarse `degraded` status is also visible unauthenticated). The flag is sticky and clears only after an accepted authoritative **full** reload (an accepted incremental poll does not clear it). While the backend is later unreachable (`admin_writes_enabled` false) the `config_rejected` detail is suppressed so it never advertises the writable repair path during an outage, even though the underlying flag remains set. A genuine connectivity failure is unaffected and still flips `admin_writes_enabled` to false. Startup still fails loudly for undecodable rows and documents (backup bootstrap is not eligible), matching the non-transient decode policy.

While `admin_writes_enabled` is false because a database poll failed, every config-database mutation (CRUD, API specs, `POST /batch`, `POST /restore`) is refused before its handler runs with `503 {"error": "Database is currently unavailable — admin API is temporarily read-only", "failure_class": "connectivity"}`. Nothing was written; retry once a poll succeeds. `failure_class` is the same retryable class restore uses for its own connectivity aborts ([admin_backup_restore.md](admin_backup_restore.md)).

With `FERRUM_ADMIN_AUDIT_ENABLED=true` and `FERRUM_ADMIN_AUDIT_UNAVAILABLE_POLICY=fail_closed`, `admin_writes_enabled` is also false, and `status` is `degraded`, after the audit pipeline failed to record an event durably. Authenticated `audit_pipeline.last_unavailable_reason` gives the reason. The field reports the last attempt, and mutations are not refused because of it: each one tries its audit record again, is refused with `503` and `audit_unavailable_reason` only if that fails, and sets the field back to true when it succeeds. After repairing the spool, send a mutation instead of waiting for the field to change. Only `spool_saturated` also clears by itself, once the spool has capacity again.

In **database** mode a stored `plugin_configs` row that the shared plugin **construction** gate refuses (unknown key, bad regex, out-of-range value) is **quarantined** rather than fatal **only when the plugin's failure policy is `OptionalFailOpen`** (metrics, tracing, alerting and other instrumentation; log sinks are `KeepLastKnownGood` and are never quarantined): the serving-mode full load logs one `error!` for that row, omits its instance from the plugin cache, and raises `config_rejected`. This applies to `global`, `proxy` and `proxy_group` rows; the proxies that list the row keep serving without it. The process therefore reaches its admin listener with the offending row still visible through `GET /plugins/config/{id}` and deletable through `DELETE /plugins/config/{id}?expected_proxy_ids=…` ([required parameter](#plugin-config-association-precondition-expected_proxy_ids)), which is the in-band repair path. `config_rejected` is *not* cleared by a later accepted reload that still had to quarantine a row. A refused `FailClosed` or `KeepLastKnownGood` row, and any enabled row with an unknown or retired plugin name, is **never** quarantined: the serving-mode load rejects the whole snapshot, because silently omitting an authentication, authorization or traffic-policy plugin would serve requests without the control the operator configured. On a cold start the process then refuses to start unless a usable `FERRUM_DB_CONFIG_BACKUP_PATH` backup can be served. Without one, repair those rows out of band (directly in the database) before restarting. A control plane does not quarantine. It rejects a snapshot that contains a refused `FailClosed` or `KeepLastKnownGood` row or an enabled row with an unknown plugin name, and never broadcasts it. A refused `OptionalFailOpen` row does not reject the snapshot: the control plane broadcasts it without raising `config_rejected`, and each data plane omits the instance and logs a warning.

A malformed `FailClosed` / `KeepLastKnownGood` row therefore never yields a serving snapshot with that plugin omitted, on any path: a cold start without `FERRUM_DB_CONFIG_BACKUP_PATH` exits before any proxy or admin listener binds; a cold start with a usable backup serves the backup generation — security plugins included — with `config_rejected` raised and admin writes available for in-band repair; and a hot reload whose authoritative full load contains such a row never reaches `update_config`, so the complete previous runtime generation keeps serving. End-to-end coverage lives in `tests/functional/functional_plugin_quarantine_test.rs`.

In **file** mode, if a SIGHUP reload candidate fails read, parse, validation, or apply, the gateway likewise keeps serving the last known-good config and raises the same `config_rejected` signal: authenticated `/health` reports `config_rejected: true` with `status: "degraded"` (boolean detail authenticated-only; coarse `degraded` also visible unauthenticated). File-mode admin stays read-only; operators repair by fixing the config file and reloading. The flag clears on the next Applied or Unchanged reload.

In **CP, DP, and mesh modes**, if a supervised serving-listener task exits with an error *after* the gateway became ready (the CP gRPC server; a DP proxy/admin HTTP/HTTPS/H3 listener; or a mesh traffic/admin listener), `/health` returns 503 with `status: "unavailable"` and `ready: false`. The same sticky path applies in **CP mode** when the database config poll task exits unexpectedly (abort/unexpected completion — not ordinary shutdown). A Rust panic in a shipping build (`panic = "abort"`) terminates the process before this signal can be set; operators restart via a process supervisor. This is a **sticky** signal: it is set once and never cleared, so it survives a later readiness restore. Mesh authenticated `/health`/`/status` and `/overload` responses include `listener_failures` with `failures_total` and per-listener `listener`, `listen_port`, `kind`, and a deliberately sanitized `error`; raw error strings are not retained. Unauthenticated health/status responses remain exactly `status` plus `ready`, and unauthenticated overload remains `{level}`.

A **shared single-use replay authority** outage is a readiness failure, not a coarse degradation. `hmac_auth` with `replay_scope: "shared"` and `jwks_auth` providers with `dpop_replay_scope: "shared"` claim every proof against Redis and have **no local fallback** by design, so while that backend is unavailable every protected request on those policies fails closed. `/health` and `/status` therefore return 503 with `ready: false` and `status: "unavailable"`, and authenticated callers additionally receive `replay_authority` — exactly two fixed-cardinality counters, `shared_authorities` and `shared_authorities_unavailable`, read from the same precomputed lock-free snapshot `/metrics/runtime` uses. Never an endpoint, host, namespace, plugin id, provider, key prefix, credential, marker, or backend error string; unauthenticated `/health` still carries only `status` and `ready`. The block is present only when at least one committed live plugin generation has `shared` scope; construction and validation of a candidate do not register that dependency, start recovery, or dial Redis. A retired plugin generation drops out of it immediately, so a rebuilt plugin cache can neither hold readiness down nor inflate the aggregate. Recovery is automatic: the Redis client's background recovery checker republishes availability and the next probe is ready again, with no restart and no config reload. `/live` is unaffected.

In **file, database, and data-plane modes**, a *dynamic Gateway API listener port* that cannot be bound is reported separately and is **recoverable**, not sticky. Every HTTP-family proxy carrying a `listen_port` gets its own socket; a port that is occupied, reserved by another Ferrum listener, claimed by a stream proxy, declared TLS without frontend TLS material, or whose TCP accept loop died after a successful bind is refused fail closed for routing and retried every 30 seconds while every healthy listener keeps serving. A route whose `listen_port` is a process-global proxy port (`FERRUM_PROXY_HTTP_PORT` / `FERRUM_PROXY_HTTPS_PORT`) of the other listener class, or that puts a dedicated Sidecar ingress bind on one, is rejected by config validation instead (the database-mode Admin API answers `409`); if a data plane receives one anyway, only the routes scoped to that port are refused and the process-global frontend keeps serving its port-agnostic routes. A dead **HTTP/3 (QUIC)** listener task is scoped to its own half: it is reaped and retried without stopping the port's TCP accept loop, so HTTP/1.1 and HTTP/2 keep serving and the port's routes stay admitted while `Alt-Svc` simply stops advertising HTTP/3. While any such failure is active, `/health` reports `status: "degraded"`, and authenticated callers additionally receive `gateway_listeners`: `desired_listeners` / `active_listeners` / `failed_ports` counts, a fixed-cardinality `active_by_category` breakdown, and up to 64 bounded entries carrying `port`, `protocol` (`tcp` or `quic` — a QUIC-only failure leaves HTTP/1.1 and HTTP/2 serving on that port), a closed-set `category`, an `admission`/`runtime` `origin`, the deciding `config_generation`, a sanitized 200-character `detail`, first/last observation timestamps, and an `observations` retry count. The 64-entry cap bounds the *detail* only: a private text-free ledger tracks the first-seen time and observation count of every active `(port, protocol half, reason)` identity up to a hard bound of 4096, so `active_failures`, `failed_ports`, `active_by_category`, and the cumulative counters stay exact for identities whose detail was dropped — a retry never re-counts an onset, and an identity that recovers is counted once whether or not it was ever shown. A pass that exceeds that ledger bound sets `overflowed: true` and says its identity accounting is incomplete rather than publishing corrupted totals. The entry disappears — and `ferrum_gateway_listener_recoveries_total` increments — as soon as a retry binds the port. By default the response stays 200 with `ready: true`, because one unbindable port must not withdraw a replica whose other listeners are serving; `FERRUM_GATEWAY_LISTENER_FAILURE_FAILS_READINESS=true` makes it 503 with `ready: false` while keeping `status: "degraded"` rather than `"unavailable"`. `/live` is unaffected in both cases, and unauthenticated `/health` still carries only `status` and `ready` — never a port, error string, or configuration detail. The matching fixed-cardinality metrics are documented in [prometheus_metrics.md](prometheus_metrics.md#dynamic-gateway-api-listener-realization).

**Recommended split:** point liveness at `/live` and readiness at `/health`; route detailed diagnostics scraping through an authenticated path.

#### Tenant tier for namespace-bounded tokens

A namespace-bounded admin JWT — one carrying an `ns` claim, or a viewer-key
token under `FERRUM_ADMIN_JWT_VIEWER_NAMESPACES` — that has no independent
detail authorization (an allowlisted source IP) receives a bounded **tenant
tier** from `/health` and `/status`: the unauthenticated `status` and `ready`
plus three top-level fields, under exactly the names and shapes of the detailed
tier.

| Field | Shape | Present |
| --- | --- | --- |
| `status`, `ready` | as in every tier | always |
| `mode` | string, the operating mode (`database`, `file`, `cp`, `dp`, `mesh`, `node_agent`) | always |
| `admin_writes_enabled` | boolean, the config-database mutation signal | always |
| `namespace` | the [serving-scope object](#admin-is-multi-namespace-one-processs-data-plane-serves-one-namespace) (`active`, `serving_scope`, `data_plane_single_namespace`) | always; `active` is `null` when the token's bound does not admit the namespace this data plane routes |

The `namespace` object is always present, but it never names another tenant's
namespace. When this process's data plane routes a namespace outside the
token's `ns` claim (or outside the viewer-key ceiling), `active` is redacted to
`null` while `serving_scope` and `data_plane_single_namespace` keep the values
the detailed tier derives from the mode:

```json
{"active": null, "serving_scope": "single-namespace-data-plane", "data_plane_single_namespace": true}
```

The detailed tier never produces `active: null` together with
`data_plane_single_namespace: true`, so a client reads this combination as
"the namespace routed here is not one this token can address" and treats its
own namespace as unserved. On `cp` and `node_agent`, where `active` is `null`
anyway, the block is identical to the detailed tier's.

Every other detailed field (timestamp, database and pool state, cached-config
counts, polling, mesh, listener, trust, and sink detail) describes the whole
process and is withheld. The status code is the
same as in the other tiers. Tokens without an `ns` claim (and without a
viewer-key ceiling) keep the full detailed tier; unauthenticated probes keep
`status` + `ready`.

```bash
curl -H "Authorization: Bearer $TENANT_TOKEN" http://localhost:9000/health
# Returns: {"status":"ok","ready":true,"mode":"database","admin_writes_enabled":true,
#           "namespace":{"active":"tenant-a","serving_scope":"single-namespace-data-plane",
#                        "data_plane_single_namespace":true}}
```

## TLS Inventory

List configured TLS material sources and parsed certificate metadata:

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:9000/admin/tls/inventory?limit=100"
```

The response is paginated and includes each source's non-secret provenance, material kind, load state, certificate subject/issuer/SANs, validity window, SHA-256 certificate fingerprint, and the runtime/config surfaces using it. Inline PEM values and private key bytes are redacted. Unsupported URI providers are listed with `state: "unsupported"` until their runtime loader is enabled.

`sans` is an array of plain canonical strings with no `DNS:` / `IP:` type prefix, shared with managed and ACME certificate summaries: DNS names as encoded (`localhost`), IPv4 as dotted decimal (`127.0.0.1`), IPv6 as RFC 5952 (`2001:db8::1`), URI and email (`rfc822Name`) as their string values, and other `GeneralName` types as `othername:<oid>`, `directory:<dn>`, `rid:<oid>`, `x400`, `ediparty`, `invalid-ip:<hex>`, or `invalid:<tag>`. Values are unique and sorted.

This endpoint loads every configured source, including private keys (which are parse-checked and immediately dropped), so it performs real filesystem, Kubernetes, and secret-manager reads on each explicit request.

Exact `/metrics` never does that. It emits `ferrum_tls_cert_expiry_seconds` and `ferrum_tls_cert_not_before_seconds` from a cached, non-secret inventory snapshot and performs **zero** certificate, private-key, Kubernetes, HSM, or cloud-secret I/O on the scrape path. The snapshot is produced by a bounded, single-flight background refresh that reads only public certificate-family material (certificate, CA bundle, CRL, OCSP response) — private-key and JWKS sources are never materialized for metrics, and their entries report health from the owning validated config/reload state. A scrape whose snapshot is older than `FERRUM_TLS_INVENTORY_SNAPSHOT_TTL_SECONDS` (default 300, `0` disables the refresh) only *schedules* the refresh; it never waits on a provider. The refresh and the scrape's answer both run on the blocking thread pool, so this needs a free thread there: with `FERRUM_BLOCKING_THREADS=1`, a scrape waits until a refresh that is under way ends. Validated rotation and reload outcomes mark the snapshot stale so the next scrape refreshes immediately. Freshness is exported explicitly as `ferrum_tls_inventory_snapshot_timestamp_seconds` with the configured bound `ferrum_tls_inventory_snapshot_max_age_seconds`; the certificate gauges are absent until the first snapshot is published.

TLS inventory, event listing, inline validation, and forced reload endpoints require an `operator` or `admin` token. Endpoints that create, replace, delete, import, finalize, or renew persisted TLS/ACME material require an `admin` token because they can alter private keys, certificate chains, trust bundles, revocation data, JWKS records, or ACME account-backed state.

Forced reload is an operational action rather than a persisted configuration
mutation, so `POST /admin/tls/rotate/{surface}` remains available in file, DP,
and mesh modes when authenticated with an `operator` or `admin` JWT.

## TLS Events

List recent source watcher rotations and failures:

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:9000/admin/tls/events?surface=proxy_https&limit=100"
```

The event log is bounded and persisted under `FERRUM_TLS_MANAGED_STORE_PATH` as `tls-events.json`, so recent rotation history survives process restarts. It records successful rotations plus source failure transitions: first fixed failure class, changed class, recovery, and later regression. Repeated identical failures and no-op refresh polls are not stored; every attempt is still counted in `/metrics` through `ferrum_tls_source_refresh_total`. Returned `source_id` values are fixed-size non-reversible digests; use that returned value for the `source_id` filter. Configured source URIs, credentials, provider payloads, private-key fingerprints, and raw error strings never enter the ring. Rotation outcomes, source fetch latency, and bounded fetch failure reasons are exposed as `ferrum_tls_cert_rotations_total`, `ferrum_tls_source_fetch_duration_seconds`, and `ferrum_tls_source_fetch_failures_total`.

## TLS Forced Rotation

Ask active TLS source watchers to re-pull their configured sources immediately:

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  "http://localhost:9000/admin/tls/rotate/proxy_https"
```

Supported force-reload surfaces are `proxy_https`, `backend_tls`, `admin_https`, `dtls`, `database_tls`, `cp_grpc`, `dp_grpc`, `svid`, and `all` for every registered watcher plus the configured gateway SVID. Aliases `frontend`, `backend`, `admin`, `frontend_dtls`, `db`, `database`, `cp_grpc_tls`, `dp_grpc_tls`, and `gateway_svid` are accepted. Watcher-backed TLS reloads are enqueued and report success or failure asynchronously through `/admin/tls/events` and `/metrics`; `svid` reloads are validated synchronously and publish a backend SVID generation bump on success. The `dtls` / `frontend_dtls` surface validates one immutable generation (server cert/key, optional client CA, CRLs) before publishing it into every active DTLS server; a rejected candidate retains the previous generation and is recorded as a rebuild failure without secret paths or PEM material. Authenticated `GET /overload` includes the bounded `stream_listeners.frontend_dtls_reload` generation, last publish count, timestamps, and fixed-cardinality outcome. The owner-scoped mesh NodeWaypoint DTLS slot reports the same fields separately as `stream_listeners.mesh_node_waypoint_dtls_reload`, so a rejected mesh PeerAuthentication candidate is visible without touching the operator slot.

## TLS Validation

Validate PEM material without storing it:

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
    "key_pem": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
  }' \
  http://localhost:9000/admin/tls/validate
```

`cert_pem` and `key_pem` must be submitted together. `ca_bundle_pem` and `crl_pem` can be validated independently. `crl_pem` is checked against each record's own validity window — a future `thisUpdate`, a missing `nextUpdate`, or a `nextUpdate` that has been reached is rejected, and one unusable record rejects the whole bundle rather than reporting the usable subset. `allow_expired` covers certificates only and never relaxes CRL validity; managed CRL create/update (`POST /admin/tls/crls`, `PUT /admin/tls/crls/{id}`) applies the identical check. See [frontend_tls.md → CRL Policy](frontend_tls.md#crl-policy). Private key bytes are never logged or persisted by this endpoint.

## ACME-Issued Certificates

> **Published artifacts do not include ACME issuance.** Release images and binaries (including the `-ebpf` and `-ebpf-tools` image variants) are built with `--features cloud-secrets` and without the optional `acme` Cargo feature. On them, ACME certificate import (`/admin/tls/acme/certificates`) and `acme://` TLS sources work, but `POST /admin/tls/acme/orders`, order finalization and `POST /admin/tls/acme/renew/{cert_id}` return `501`, and `FERRUM_ACME_AUTO_RENEW_ENABLED` renews nothing. To issue or renew through Ferrum, build with the feature: `docker build --build-arg FEATURES=acme,cloud-secrets .` or `cargo build --release --features acme,cloud-secrets` (to replace an `-ebpf` or `-ebpf-tools` image, build the matching Dockerfile target, `runtime-ebpf` or `runtime-ebpf-tools`, with `--build-arg FEATURES=acme,cloud-secrets,ebpf`).

Ferrum persists issued ACME certificates in the same TLS store directory used by managed TLS records. Imported records can be referenced from any TLS source field:

```bash
export FERRUM_FRONTEND_TLS_CERT_SOURCE="acme://certificates/edge-cert#cert"
export FERRUM_FRONTEND_TLS_KEY_SOURCE="acme://certificates/edge-cert#key"
```

List, import, replace, or delete ACME-issued records:

`GET/POST /admin/tls/acme/certificates`, `GET/PUT/DELETE /admin/tls/acme/certificates/{id}`

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "edge-cert",
    "domains": ["api.example.com"],
    "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
    "cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
    "key_pem": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
  }' \
  http://localhost:9000/admin/tls/acme/certificates
```

Responses return non-secret certificate metadata, source URI, issuer, SANs, validity, fingerprint, ACME directory/account/order metadata, and timestamps. Private keys are persisted but never returned. Create, update, and delete operations ask active TLS source watchers to re-pull immediately; `DELETE` returns `409 Conflict` when any configuration still references the record (see [Managed record deletion](#managed-record-deletion)). SAN strings use the same canonical representation as [TLS Inventory](#tls-inventory).

`GET /admin/tls/acme/certificates/{id}` returns a strong `ETag`, and `PUT`, `DELETE`, and an `allow_overwrite: true` `POST` honour `If-Match` exactly as the managed records do (see [Conditional managed TLS writes](#conditional-managed-tls-writes)). Automatic renewal and order finalization replace the record through the same locked store write, so a tag read before a renewal no longer matches after it.

Import, update, and order finalization return `413 Payload Too Large` when the certificate, private key, or combined certificate chain exceeds `FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES`; the error never echoes material or source identifiers.

Creating a new ACME certificate or account record returns `409 Conflict` once `FERRUM_TLS_ACME_MAX_CERTIFICATES` / `FERRUM_TLS_ACME_MAX_ACCOUNTS` is reached; overwrite and delete stay available so capacity can be reclaimed. An authoritative shared ACME store document that already exceeds `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES` returns `500 Internal Server Error` on every route that tries to read it, including `GET` and `DELETE` — it is unreachable server state rather than a caller payload. A candidate write that would cross the same ceiling returns `413 Payload Too Large` before rename and leaves the previous document intact. Both diagnostics name the ceiling only, never record IDs, domains, paths, or material.

ACME HTTP-01, TLS-ALPN-01, and DNS-01 order issue flows are available under:

`GET /admin/tls/acme/accounts`, `GET/POST /admin/tls/acme/orders`, `GET/DELETE /admin/tls/acme/orders/{id}`, `POST /admin/tls/acme/orders/{id}/finalize`, `POST /admin/tls/acme/renew/{cert_id}`

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "edge-order",
    "certificate_id": "edge-cert",
    "domains": ["api.example.com"],
    "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "contact": ["mailto:ops@example.com"],
    "terms_of_service_agreed": true,
    "challenge_type": "http01"
  }' \
  http://localhost:9000/admin/tls/acme/orders
```

Creating orders requires the optional `acme` Cargo feature, which published release artifacts do not include (see the note at the top of this section). Every ACME endpoint must be an absolute `https` URL without userinfo or a fragment. Hosts must use an ordinary DNS name or a canonical IP literal; percent-encoded hosts and ambiguous legacy numeric IPv4 spellings (including integer, abbreviated, mixed-radix, and overflow forms) are rejected before DNS or network activity. Ferrum deliberately applies a fail-closed same-origin transition policy: `newNonce`, `newAccount`, `newOrder`, account, order, authorization, challenge, finalize, certificate, and optional directory endpoints must use the configured directory's normalized host and effective port. Different paths and queries are allowed; a host or port transition is rejected. Persisted credentials must contain that exact normalized directory URL and a same-origin account URL. Legacy credentials containing an embedded `urls` endpoint set are rejected and must be recreated from the configured directory.

Every new ACME connection bypasses the DNS cache and has one 30-second wall-clock budget covering the complete fresh A/AAAA lookup plus all concrete TCP attempts. Ferrum screens the entire answer for non-public addresses before applying an explicit 64-address cardinality limit; mixed or excessive answers are rejected whole and never truncated. Each approved candidate is checked again immediately before its concrete socket is opened, and each attempt receives only the shared deadline's remaining time. This covers stalled resolution, candidate-count amplification, DNS rebinding, and mixed public/private answers without first-answer pinning. The original hostname remains the rustls SNI and certificate-verification identity. Redirects are not followed and any redirect response is rejected. ACME endpoints must resolve to public addresses whatever `FERRUM_BACKEND_ALLOW_IPS` says; ACME CAs on private or reserved addresses (an internal step-ca, Pebble, or a Kubernetes Service) are not supported. A directory host that is such an IP literal, or a name that resolves to one, fails order creation with `400` and the egress-policy reason, never the generic `502` client error. Finalization keeps its `502` for every CA-side failure, but a host that resolves to such an address there also reports the egress-policy reason rather than `client error (Connect)`.

Every ACME response body, including an issued certificate chain, is limited to 1 MiB while Hyper streams it. An oversized declared `Content-Length` is rejected before collection, and streamed/chunked responses fail as soon as they cross the cap. The identical connection, response, and endpoint boundary applies to manual order creation/finalization, persisted `order_url` values, forced renewal, and automatic renewal. A rejected operator URL returns `400 Bad Request`; a hostile endpoint discovered while processing an ACME response fails the operation without contacting that destination.

`challenge_type` defaults to `http01`; set it to `tls_alpn01` to prepare TLS-ALPN-01 challenge material or `dns01` to prepare DNS-01 TXT material. HTTP-01 responses include public key-authorization values and challenge paths. TLS-ALPN-01 responses include the SNI identifier, token, `acme-tls/1` ALPN protocol, and base64url SHA-256 digest embedded in the validation certificate's critical `acmeIdentifier` extension. DNS-01 responses include the identifier, token, TXT record name, and TXT value. While an order is `pending_challenges`, `ready`, or `processing`, proxy listeners serve HTTP-01 key authorizations at `/.well-known/acme-challenge/{token}` before normal route matching, and TLS listeners return the TLS-ALPN-01 validation certificate when the ClientHello offers only `acme-tls/1` and SNI matches an active challenge. DNS-01 TXT records must be published in authoritative DNS before finalization. Account credentials are persisted in the order store for follow-up ACME calls but are never returned.

A new order id is always admitted. Re-using an existing id returns `409` unless the request sets `allow_overwrite`, and an overwrite is an order status write like any other, so it must be a legal lifecycle move. The replacement is a freshly prepared `pending_challenges` order, so only a stored `pending_challenges` order can be replaced: overwriting a `ready` or `processing` order would move it backwards, and overwriting a `valid`, `failed`, or `cancelled` order would reopen a terminal one, so both return `409` with an error naming the order and the two states. Both refusals happen before any directory request, so no CA order is created for a write that cannot land; the store re-checks under its lock. `POST /admin/tls/acme/renew/{cert_id}` with an explicit `id` follows the same rules.

`GET /admin/tls/acme/accounts` lists non-secret account identifiers, ACME directory URLs, order/certificate counts, whether resumable credentials exist, and last-seen timestamps. It merges credentials from order records and the dedicated `acme-accounts.json` account store, but never returns credential material.

After DNS points at the gateway and the HTTP-01 challenge path or TLS-ALPN-01 listener is externally reachable, or after DNS-01 TXT records are published, finalize the order:

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"poll_timeout_seconds": 90}' \
  http://localhost:9000/admin/tls/acme/orders/edge-order/finalize
```

Finalization re-reads the order's current state from the ACME directory and drives it from there: a `pending` order has its prepared HTTP-01, TLS-ALPN-01, or DNS-01 challenges marked ready and is polled to readiness before being finalized; a `ready` order is finalized exactly once with the CSR generated when the order was created; a `processing` or `valid` order is *not* finalized again, because that finalize already landed — its certificate is retrieved and paired with the private key persisted at creation time. An `invalid` order fails closed. Ferrum then fetches the PEM certificate chain, persists it as the order's `certificate_id`, and asks active TLS source watchers to re-pull. The stored certificate can then be used through `acme://certificates/edge-cert#cert` and `acme://certificates/edge-cert#key`.

Only an active order (`pending_challenges`, `ready`, or `processing`) can be finalized. `valid`, `failed`, and `cancelled` are terminal: finalizing one returns `409` before any directory request, so create a new order instead. Finalization marks the order `failed` only when the ACME directory reports it `invalid`; a network error, poll timeout, or local certificate validation failure returns the error and leaves the order active, so the same request can be retried. The final order write is a compare-and-set on the order as it was read before the directory I/O: if a renewal completed the order, an operator deleted it, or anything else rewrote it while finalization was in flight, the order is left untouched. For a successful finalization the endpoint then returns `409` (the issued certificate, when one was already stored, stays stored and TLS source watchers are asked to re-pull it); a directory-reported `invalid` result still returns the directory error (`502`), whether or not its best-effort `failed` write applied.

Finalize is idempotent for an order that is already complete. When the stored order is `valid`, was finalized into the certificate this request resolves to, and the stored certificate carries the same `order_url` — so it is the certificate this CA order produced — the endpoint returns `200` with the same `{order, certificate}` body as a fresh finalization. A repeated finalize after one that already succeeded is answered before any directory request. When a renewal or a concurrent finalize completes the same CA order while this request is in its directory I/O, the request still performs that I/O, then finds the order and certificate already published and also returns `200` — with or without `allow_overwrite` (without it, the existing certificate record is left as it is instead of returning `409`). Every other terminal or changed order — `failed`, `cancelled`, a `valid` order whose certificate came from another order or is missing, a deleted or rewritten order — and an existing certificate record from another CA order still return `409`.

An order that re-issues the certificate record it targets replaces that record without `allow_overwrite`: the order's own `certificate_id` names the existing record, the finalize request does not redirect it to another id, the order asks the same ACME directory for the same domain set, and the record has not been rewritten since the order was created (so a stale order never replaces a newer certificate; the write is also pinned to the record revision read before the directory requests). That is the order `POST /admin/tls/acme/renew/{cert_id}` creates, so a forced renewal is finalized like any other order. Any other existing certificate record under the target id needs `allow_overwrite: true`, and without it finalize returns `409` before any directory request, so the CA never issues a certificate that cannot be published.

The order is persisted under the `certificate_id` the request names (else its own `certificate_id`, else the order id); finalizing returns `409` before any directory request when that certificate's latest order is another active order, because the finalized order would otherwise hide it from renewal.

The private key and CSR are generated when the order is created and stored with the order, which is what makes finalization retryable after a crash. They are never returned by any endpoint and never appear in `GET /admin/tls/acme/orders` output. An order whose material is missing or unusable is rejected with `400` before any directory request using a fixed diagnostic that never describes the material.

To force renewal for an existing ACME certificate record, create a replacement order:

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{}' \
  http://localhost:9000/admin/tls/acme/renew/edge-cert
```

Ferrum resolves ACME account credentials in order: (1) `existing_account_credentials_json` supplied in the request, (2) persisted credentials from the latest order for that certificate, and (3) the shared `acme-accounts.json` account store when `certificate.account_id` is present, creating a new account only when none are available. The request accepts the same `challenge_type` values as order creation. The response is a new order whose selected challenges must become reachable before calling `/admin/tls/acme/orders/{id}/finalize`. Finalizing it replaces the existing `edge-cert` record with the newly issued certificate; it needs no `allow_overwrite`.

Automatic renewal can be enabled with `FERRUM_ACME_AUTO_RENEW_ENABLED=true`. The scheduler reuses persisted account credentials — the certificate's own account from the shared `acme-accounts.json` store, falling back to the latest order's credentials only when that store has none for the account — renews certificates inside `FERRUM_ACME_RENEW_WHEN_REMAINING_DAYS`, and finalizes HTTP-01/TLS-ALPN-01 renewals after Ferrum stores their challenge material. For DNS-01 renewals, set `FERRUM_ACME_DNS01_HOOK_COMMAND` to an executable that creates and cleans up provider TXT records; Ferrum passes the challenge through `FERRUM_ACME_DNS01_*` environment variables, waits `FERRUM_ACME_DNS01_PROPAGATION_SECONDS`, then finalizes the order.

## Managed TLS Records

Upload TLS material into Ferrum's file-backed managed store:

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "edge-cert",
    "name": "Edge certificate",
    "cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
    "key_pem": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
  }' \
  http://localhost:9000/admin/tls/certificates
```

Managed certificates, CA bundles, OCSP responses, CRLs, and JWKS documents are available under:

`GET/POST /admin/tls/certificates`, `GET/PUT/DELETE /admin/tls/certificates/{id}`

`GET/POST /admin/tls/ca-bundles`, `GET/PUT/DELETE /admin/tls/ca-bundles/{id}`

`GET/POST /admin/tls/crls`, `GET/PUT/DELETE /admin/tls/crls/{id}`

`GET/POST /admin/tls/ocsp-responses`, `GET/PUT/DELETE /admin/tls/ocsp-responses/{id}`

`GET/POST /admin/tls/jwks`, `GET/PUT/DELETE /admin/tls/jwks/{id}`

Record IDs are **globally unique** across those typed collections (one shared store map keyed by ID, not namespaced by kind). Create with `allow_overwrite=true` and every typed `PUT` require the existing record kind to match the route kind; a cross-kind collision returns `409 Conflict` with a stable error of the form `managed TLS record '{id}' already exists with kind {existing}, cannot overwrite with kind {requested}`. Typed `GET`/`DELETE` still reject a kind mismatch with `400 Bad Request`. Same-kind replacement is allowed even when the record is referenced: admission validates the new material before persistence, and TLS source watchers atomically activate or retain the previous runtime config.

`POST /admin/tls/ocsp-responses` and `PUT /admin/tls/ocsp-responses/{id}` validate the decoded DER structurally: at most 64 KiB, `responseStatus` `successful(0)`, `responseType` `id-pkix-ocsp-basic`, and a well-formed `BasicOCSPResponse` with at least one `SingleResponse`. It cannot bind the response to a certificate, because the record is stored before anything says which certificate it belongs to. Storing a record is therefore not a promise it can be served: the mandatory certificate-bound validation — `CertID` match against the served leaf and issuer, responder authorization, signature verification, `thisUpdate`/`nextUpdate` with a 5-minute skew allowance, and a `good` status — runs when a frontend TLS configuration that references `managed://ocsp-responses/{id}#ocsp` is built, and a mismatch is refused there while the previous known-good configuration keeps serving. With `FERRUM_FIPS_MODE=enforce` the structural pass additionally refuses a response whose responder signature algorithm is `sha1WithRSAEncryption` or Ed25519, or that carries a responder certificate with a non-approved key, so a non-approved response cannot be stored at all. See [Stapled OCSP Responses](frontend_tls.md#stapled-ocsp-responses).

Responses return non-secret metadata only: source URI, subject, issuer, SANs, validity, public-material fingerprint, counts, and timestamps. Private keys are persisted in the managed store but never returned. Configure the store directory with `FERRUM_TLS_MANAGED_STORE_PATH`; on Unix, the JSON store files are written with owner-only permissions. SAN strings use the same canonical representation as [TLS Inventory](#tls-inventory).

Managed TLS create and update operations return `413 Payload Too Large` when an admitted material value or combined certificate chain exceeds `FERRUM_TLS_MAX_MATERIAL_SIZE_BYTES`; the error never echoes material or source identifiers.

Creating a new managed record returns `409 Conflict` once `FERRUM_TLS_MANAGED_MAX_RECORDS` is reached; overwrite and delete stay available so capacity can be reclaimed. An authoritative `managed-tls.json` document that already exceeds `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES` returns `500 Internal Server Error` on every route that tries to read it, including `GET` and `DELETE` — it is unreachable server state rather than a caller payload. A candidate write that would cross the same ceiling returns `413 Payload Too Large` before rename and leaves the previous document intact. Both diagnostics name the ceiling only, never record IDs, paths, or material.

Create, update, and delete operations ask active TLS source watchers to re-pull immediately. Surfaces without a live watcher still pick up managed records when their owning config/runtime is rebuilt.

Use managed records from any TLS source field:

```bash
export FERRUM_FRONTEND_TLS_CERT_SOURCE="managed://certificates/edge-cert#cert"
export FERRUM_FRONTEND_TLS_KEY_SOURCE="managed://certificates/edge-cert#key"
export FERRUM_FRONTEND_TLS_OCSP_RESPONSE_SOURCE="managed://ocsp-responses/edge-ocsp#ocsp"
export FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED=true
```

JWKS records are read by `jwks_auth` (`providers[].jwks_source`) and `oidc_relying_party` (`providers[0].jwks_source`, with explicit endpoints) as `managed://jwks/{id}#jwks` (issue #7277):

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"id": "corp-idp", "name": "Corporate IdP keys", "jwks_json": "{\"keys\":[...]}"}' \
  http://localhost:9000/admin/tls/jwks
```

```yaml
plugin_name: jwks_auth
config:
  providers:
    - issuer: "https://idp.corp.example"
      jwks_source: "managed://jwks/corp-idp#jwks"
```

- **Admission.** `POST`/`PUT /admin/tls/jwks` admit `jwks_json` only when a JWKS consumer could verify with it: at most 1 MiB and 256 keys, no duplicate usable `kid`, and at least one usable signing key (same key rules as a fetched JWKS; unusable keys beside a usable one are skipped). A plugin write whose `jwks_source` names a record that does not exist, is of another kind, or holds no usable key returns `400`; so do `POST /batch` and `POST /restore` rows, and `POST`/`PUT /api-specs` refuses an enabled `x-ferrum-plugins` entry the same way (`422`). Namespace-bounded operator tokens cannot introduce a `managed://` reference.
- **Rotation.** Before a JWKS create, `PUT`, or delete returns, every key store on this node that is backed by a managed JWKS record is re-read, so a `kid` the update adds is accepted and a `kid` it removes is refused on this node when the response arrives. Other nodes sharing `FERRUM_TLS_MANAGED_STORE_PATH` (database replicas, data planes) re-read every `jwks_refresh_interval_secs` (`900` seconds for `oidc_relying_party`), and an unknown `kid` triggers a background re-read subject to `kid_miss_refresh_cooldown_seconds`. The request that names the unknown `kid` is still refused (fail closed); later requests verify once that re-read completes. To rotate without refusals, add the new key, wait until every node has re-read the record (one refresh interval), then move signers to it. Set the refresh interval to your key-removal objective.
- **Trust.** A present record with usable keys is `fresh` (no interval-based grace). A deleted, wrong-kind, oversized, malformed, or keyless record withdraws every key and the consumer refuses tokens, exactly like an expired remote set (`expired` in `jwks_trust`, readiness `unavailable`). A store that cannot be read keeps the last-read keys in `grace` for at most `jwks_max_stale_seconds`.
- **Control plane / data plane.** The record never travels on ConfigSync: the plugin config carries only the reference, and each node resolves it from its own `FERRUM_TLS_MANAGED_STORE_PATH`, like every other `managed://` source. Point the CP and every DP at one shared store volume (see [Managed TLS And ACME Across Multiple Replicas](frontend_tls.md#managed-tls-and-acme-across-multiple-replicas)); a DP without the record refuses the provider's tokens.

`DELETE` returns `409 Conflict` when any configuration still references the record (see [Managed record deletion](#managed-record-deletion)).

### Conditional managed TLS writes

Managed TLS records use the same `ETag` / `If-Match` convention as proxies,
upstreams, consumers, and plugin configs (see
[Conditional writes](#conditional-writes-etag--if-match)), so two operators
rotating the same record cannot silently overwrite each other:

- `GET /admin/tls/{certificates|ca-bundles|crls|ocsp-responses|jwks}/{id}` and
  `GET /admin/tls/acme/certificates/{id}` return a strong `ETag` (not to a
  token verified by `FERRUM_ADMIN_JWT_VIEWER_SECRET`). The tag is the same
  keyed MAC used for configuration resources, computed over the complete
  stored record, including the private key and other material the response
  never shows, and bound to the record id. Every successful write stamps the
  record with a new store revision (the monotonic version of the commit that
  wrote it), so the tag changes on every write, including a same-material
  rotation, a write whose clock repeats `updated_at`, and a
  delete-then-recreate: no write ever leaves an earlier tag valid. A record
  stored before this release carries no revision until it is next written,
  and only the written record gains one, so upgrading never grows the
  untouched records of a store close to `FERRUM_TLS_STORE_MAX_DOCUMENT_BYTES`.
- `PUT .../{id}` and `DELETE .../{id}` with `If-Match` are refused with
  `412 Precondition Failed` and `{"error": "managed TLS record '<id>' has changed since the supplied If-Match entity-tag was issued; re-read it and reapply your changes"}`
  (`ACME certificate '<id>' ...` for ACME records) unless the stored record
  still has that tag. Nothing is written and no watcher reload is requested.
  No audit event is recorded except the
  [`admin_mutation` event](#requests-that-did-not-complete) that a refused
  request can leave. The body names only the id, never material.
- A collection `POST` with `allow_overwrite: true` evaluates `If-Match` for
  the replacement case: the precondition never holds when the id is free
  (`412`, RFC 9110 §13.1.1), so a conditional overwrite can never turn into a
  create. The existing-record rules answer first: an existing id without
  `allow_overwrite` (`409`) and a cross-kind collision (`409`) are reported
  as such whatever the tag, and the precondition is evaluated only against a
  same-kind record the write could replace.
- Strict parsing, `*` (the record must exist), strong comparison, tag lists,
  and `400` for a malformed or empty header are identical to the
  configuration resources; `*` combined with anything else (`*, *`, `*,`,
  `,*`) is malformed (`400`) there as here.
- **Status precedence**, the same on `PUT`, `DELETE`, and overwrite `POST`
  and in every interleaving, because each later check is re-made under the
  store lock: `400` malformed `If-Match`; `404` missing id; the kind mismatch
  (`409` on `PUT` and `POST`, `400` on `DELETE`); `409` existing id without
  `allow_overwrite` (`POST`); on `DELETE`, `409` while the record is still
  referenced and `503` when the reference fence lapsed before the removal;
  then `412` for a stale tag. The reference scan runs before the store
  lock is taken, but its verdict is applied under the lock after the
  authoritative existence and kind checks, so references to a replacement of
  another kind never mask the kind mismatch.
- **Atomic across instances.** The comparison is made by the TLS store against
  the authoritative record inside the exclusive cross-process lock that also
  commits the write (the same read-modify-write that already makes
  create-without-overwrite and kind conflicts race-free), never by a read in
  the handler. Every gateway sharing `FERRUM_TLS_MANAGED_STORE_PATH` takes
  that lock, so no other admin request, replica, or ACME renewal can commit
  between the comparison and the write. The managed TLS store is the shared
  file store, not the configuration database, so this holds identically
  whichever database backend (PostgreSQL, MySQL, SQLite, MongoDB) or mode
  (`database`, `cp`) serves the Admin API. Tags agree across replicas that
  share `FERRUM_ADMIN_JWT_SECRET`.
- A `DELETE` evaluates the precondition after the reference check and the
  fence re-check, so a stale delete of a record that is now referenced
  answers `409` with `used_by`, and one whose fence lapsed answers `503`;
  `412` means the record itself changed.
- Write responses carry no tag; re-read for the tag of the accepted state.
  Omitting `If-Match` keeps the unconditional behaviour.

```bash
ETAG=$(curl -si -H "Authorization: Bearer $TOKEN" \
  http://localhost:9000/admin/tls/certificates/edge-cert \
  | awk 'tolower($1)=="etag:"{print $2}' | tr -d '\r')
curl -X PUT -H "Authorization: Bearer $TOKEN" -H "If-Match: $ETAG" \
  -H 'Content-Type: application/json' -d @rotated-cert.json \
  http://localhost:9000/admin/tls/certificates/edge-cert
# 200 if nobody rotated the record since the GET; 412 if anyone did.
```

### Managed record deletion

`DELETE` on a managed certificate, CA bundle, CRL, OCSP response, or JWKS
record, and on an ACME certificate, returns `409 Conflict` while any
configuration still names the record, with the referencing resources in
`used_by`. Every gateway that shares `FERRUM_TLS_MANAGED_STORE_PATH` reads the
record whatever namespace it serves, while a database-mode node serves only
`FERRUM_NAMESPACE` (and a control plane only `FERRUM_CP_NAMESPACES`) and its
Admin API writes any namespace through `X-Ferrum-Namespace`. The check
therefore covers this node's environment and served configuration and, on a
node with a configuration store (database and CP modes), every namespace in
that store; `used_by[].namespace` names the namespace of a reference found
there. Disabled plugin configs do not hold a reference. If the store cannot
be read, the delete is refused with `503` rather than guessed.

The scan and the delete are fenced against concurrent configuration writes.
The delete pins the config store's write topology, takes the
namespace-registry admission lease and every listed namespace's config
admission lease (the same leases every admin writer holds from validation to
commit), reads only proxies, upstreams and plugin configs under them,
re-reads the namespace list, and removes the record only after the TLS store
has re-validated the fence under its own exclusive lock. The store checks the
fence again once the removal is persisted, still under that lock, and restores
the record if the fence lapsed while the write was being persisted. The fence
stays held until that store write concludes, even if the request is
cancelled; if it lapsed or the topology changed, the record is left (or put
back) in place and the answer is `503`.
A namespace that appears during the scan restarts it (up to three times,
then `503`).

What the fence guarantees: no write in a scanned namespace commits between
the scan and the delete, so the `409`/`200` answer reflects the stored
configuration at the moment the record is removed. What happens to a write
that was waiting depends on whether its admission resolves the record. A
`managed://jwks/...` reference from `jwks_auth` or `oidc_relying_party` is
checked against the store, so it then fails admission (`400`) because the
record is gone. Backend TLS paths on proxies and upstreams
(`backend_tls_*_path`) are not resolved at admission, so such a write then
commits a reference to the deleted record, exactly as it could reference a
record that never existed; the backend TLS connection fails until the record
is restored.

One window remains: a first write into a namespace that still has no rows
when the list is re-read can commit before the record is removed, because no
lease covers a name that does not exist yet. While the fence is held, every
configuration write in the store waits, so a managed TLS delete briefly
pauses admin writes fleet-wide. Nodes without
a store (file and data-plane modes) check only their own configuration, and
no node can see another process's environment, so a record named only by
another gateway's `FERRUM_*` TLS settings is not protected by this check.

## Repairing a stored resource that cannot be decoded

A direct change in the database can leave a proxy, consumer, upstream or plugin
config that the gateway cannot decode: malformed JSON in a SQL column, a field of
the wrong type, or a MongoDB document that is not valid BSON. The gateway then
keeps its last good configuration and reports `config_rejected`, and answers that
need the resource return an error, in most cases one that names it.

Repair it with an ordinary `PUT` or `DELETE` of its id. Neither needs the damaged
content: the `PUT` body replaces the resource completely, and the checks before
the write ignore the stored version. So send the whole resource, also the `labels`
and, for a proxy, the `plugins`, which an ordinary `PUT` keeps when they are
omitted. Without `plugins`, the repaired proxy has no plugin config attached, also
no authentication plugin. A plugin config needs its
[`expected_proxy_ids`](#plugin-config-association-precondition-expected_proxy_ids),
as for every write.

- The write is refused, as for an intact resource, if something still refers to
  what it takes away: a plugin config that uses a log schema, or an
  `access_control` that names the consumer. For a `DELETE`, only its
  `allowed_consumers` counts. For a `PUT` with another `username`, its
  `disallowed_consumers` counts too. On MongoDB, an entry with the id or the
  `custom_id` of a damaged consumer also counts, because the stored username may
  not be the original one.
- Other resources are still read where a check needs them. With a policy that is
  checked against the whole namespace, such as `mtls_auth` with
  `cert_field: san_dns`, two damaged consumers block each other's repair and the
  removal of the policy, and so do two damaged plugin configs. Then repair one of
  them in the database.
- An enabled `prometheus_metrics` plugin config is checked against the plugin
  configs of every namespace. So the `PUT` that repairs it answers `503` while
  another plugin config is damaged, also in another namespace. Repair the others
  first.
- A damaged `mtls_auth`, `tcp_connection_throttle` or `udp_rate_limiting` plugin
  config can block other repairs, because nobody can tell whether it is a policy
  that they have to follow. Repair it first. Two of them can block each other;
  then repair one of them in the database.
- Without such a policy, the repair of a plugin config goes on beside another
  damaged resource. It leaves out the checks that cannot read everything they
  need, and the gateway logs a warning for each
  (`Repairing a plugin config without a check of ...`). Something may then
  still refer to what the repair took away, such as a log schema, or the new
  plugin config may not go together with the others, which can block the next
  repair. So write back what was stored before where you can, and look after the
  last repair whether the gateway still reports `config_rejected`.
- Until the last damaged resource is repaired, a repair can answer `503` with
  `"applied": false`. It is stored then, but the gateway cannot load the
  configuration yet.
- On the SQL databases, a `PUT` does not write the ownership tag (`api_spec_id`).
  If that column of a proxy or plugin config cannot be decoded, the `PUT` is
  stored, but the resource is still damaged. Repair the column in the database, or
  delete the resource.
- On SQLite, a text value that is not valid UTF-8 has to be repaired in the
  database. The driver cannot return such a row, so `PUT` and `DELETE` answer `503`.
- On MongoDB, some damage has to be repaired in the database: a namespace record
  or a gateway trust bundle that cannot be decoded, and a document whose `_id` is
  not `<namespace>:<id>`.
- On MongoDB, an upstream or plugin config whose ownership tag (`api_spec_id`) is
  an empty string, or neither a string nor `null`, can only be deleted. A `PUT`
  is refused, because it would take the resource away from its API spec.
- On standalone MongoDB, `DELETE` answers `501` for a proxy with any stored
  ownership tag, also a damaged one. Repair the proxy with `PUT` first: that
  takes the tag from the API spec that owns the proxy, or removes it. A proxy
  that an API spec owns still cannot be deleted there.

## Cached-config read fallback

When the database read for `GET /proxies`, `/consumers`, `/plugins/config`,
`/upstreams` (list or by id), or `GET /proxies/{id}/mcp/tools` fails, the
Admin API answers from the in-memory cached config instead and marks the
response with `X-Data-Source: cached`. The cached snapshot may lag the
database, so:

- **List and hit.** A list, or a by-id read the snapshot contains, returns
  `200` with `X-Data-Source: cached` and no `ETag`.
- **Miss.** A by-id read the snapshot does not contain is **not** confirmed
  absence: the resource may have been created after the snapshot was taken.
  It returns `503` with `X-Data-Source: cached` and
  `{"error": "Resource state unavailable: database read failed and the cached config does not contain it"}`,
  never the authoritative `404 {"error": "<Resource> not found"}`. Treat it
  as retryable. The MCP tool catalog answers the same way when the cached
  snapshot holds the proxy but no enabled `mcp_gateway` for it.
- **No cache.** With neither a database read nor a cached snapshot the read
  returns `503` with `{"error": "No database and no cached config available"}`.

Without a database (file mode) the cached config is the source of truth, so a
miss there stays the ordinary `404` and carries no `X-Data-Source` header;
hits and lists still carry `X-Data-Source: cached`. Gateway trust bundles have
no cached fallback (see [Gateway Trust Bundles](#gateway-trust-bundles)).

## Pagination

Resource and TLS list endpoints — `GET /proxies`, `/consumers`, `/plugins/config`, `/upstreams`, `/namespaces`, `/proxies/{id}/mcp/tools`, and the ten `GET /admin/tls/*` list routes — return a paginated envelope `{ "data": [...], "pagination": { "offset", "limit", "total" } }` (the four config-collection lists add `revision`; see [List search, bulk ids and revisions](#list-search-bulk-ids-and-revisions)) and accept `limit`/`offset` query parameters. An omitted `limit` applies the default of 100 (maximum 1000; `GET /backup` is the intentional full-export mechanism), `0` is coerced to the default, and representable unsigned 64-bit values above 1000 are capped. Malformed or negative values, limits beyond the unsigned 64-bit range, and offsets beyond `2^63 - 1` are rejected with `400`. The offset is retained as a 64-bit value on every target; for an in-memory collection, an offset too large for the target's address space is a valid request beyond the collection and returns an empty page.

`pagination.limit` reports the page size the server applied, not the number of items returned: an omitted `limit` reports 100 even when fewer rows exist.

Pagination is validated only by routes that consume it, after their authentication, namespace-claim, and role gates. A malformed `limit`/`offset` therefore never preempts the `401` or `403` the caller would otherwise receive, never affects the always-unauthenticated `/live` observability tier, and is ignored on non-paginated routes such as `/backup` and `/cluster`. On the paginated `GET` routes the check runs before the request body is read, so a malformed `limit`/`offset` returns `400` without buffering a body the read endpoint would never use. Route-specific ceilings narrower than the shared bounds — such as the `GET /audit` `offset` cap described below — are applied in that same pre-body check, so they also return `400` rather than a body-size `413`.

Two endpoints intentionally differ and document their own bounds below: `GET /audit` shares these bounds for `limit` but caps `offset` at `2^32 - 1`, and `GET /api-specs` uses a default of 50 and a maximum of 200. Both return their own `{ items, ..., next_offset }` envelope instead of `data`/`pagination`.

The four config-collection lists (`GET /proxies`, `/consumers`, `/upstreams`, `/plugins/config`) add a `revision` to `pagination` and accept the search, bulk-id and revision parameters described next.

## List search, bulk ids and revisions

`GET /proxies`, `GET /consumers`, `GET /upstreams` and `GET /plugins/config` accept these query parameters in addition to `limit`/`offset`. All are additive: a request without them behaves as before, except that `pagination` now also carries `revision`. Each parameter may appear at most once (a repeat is `400`); unknown query parameters stay ignored, as on every other route. Filters combine with each other and with `proxy_id` by AND, `pagination.total` counts the matches, and namespace scoping, `ns`-claim enforcement, role projections and the page-size limits apply unchanged — none of these parameters can reach another namespace or reveal a field the caller's role does not already see.

### `q` — server-side search

An ASCII-case-insensitive substring match over the collection's search fields:

| Collection | Fields |
|---|---|
| `/proxies` | `id`, `name`, `listen_path`, each `hosts` entry |
| `/consumers` | `id`, `username`, `custom_id` |
| `/upstreams` | `id`, `name` |
| `/plugins/config` | `id`, `plugin_name` |

- **Literal.** No wildcard or regex syntax: SQL escapes the `LIKE` metacharacters (`%`, `_`, and the escape character `!`), MongoDB escapes every ASCII punctuation character. `q=50%` finds `50%`, nothing else.
- **Case folding is ASCII-only, on every backend.** `A`–`Z` match `a`–`z`; every other character, including non-ASCII letters, must match exactly (by code point; no Unicode normalization, so NFC and NFD spellings differ). The backends' own folding is deliberately not used: PostgreSQL `lower()`/`ILIKE`, MySQL `_ci`/`_ai` collations and MongoDB `$options: "i"` fold beyond ASCII (for example the Kelvin sign `K` (U+212A) matches `k` under Unicode rules, and `utf8mb4_0900_ai_ci` matches `é` to `e`), and they disagree with SQLite. SQLite uses its ASCII-only `lower()`; PostgreSQL and MySQL use 26 case-sensitive `REPLACE` calls (MySQL additionally compares under `utf8mb4_0900_bin`); MongoDB uses a regex with `[xX]` classes and no options; the in-memory path uses Rust's ASCII lowercase. The same request therefore returns the same rows on PostgreSQL, MySQL, SQLite, MongoDB and from cached config.
- **Host entries match one at a time.** A term containing `"`, `\`, `,`, `[` or `]` never matches a `hosts` entry (no hostname contains one), so a match can never span two entries of the stored JSON array.
- **Empty and bounds.** `q=` (empty) means no search. The value is not trimmed. More than 256 UTF-8 bytes, or any control character, is `400`.
- **Viewer guard.** The `viewer` projection of proxies and upstreams strips URL userinfo, so for a `viewer` token a proxy `name` or `listen_path` containing `@`, any proxy whose `hosts` list contains an `@` entry (excluding the whole `hosts` field from search), and an upstream `name` containing `@` never match `q` (otherwise `q` could probe the withheld userinfo). Other roles and clean sibling fields are unaffected.
- **Cost.** A leading-wildcard substring match cannot use an index on any backend, so a search scans the namespace's rows of that collection (the namespace predicate is indexed; no new index or migration was added). Keep `limit` modest on very large namespaces.

### `ids` — bulk reference resolution

`ids=a,b,c` returns those records of the namespace in the usual envelope, ordered by id like every list; ids that do not exist are simply absent. Accepts write-admitted resource ids as well as system/mesh-generated read-side ids (1 to 254 ASCII `[A-Za-z0-9._:-]` characters). At most 100 ids; an empty value or element, a duplicate, more than 100 ids, or an id violating that grammar is `400`. Results are paginated like any list (the default `limit` of 100 covers the maximum id count).

### `applies_to_proxy` — effective plugin policy of one proxy (`/plugins/config` only)

`GET /plugins/config?applies_to_proxy=<proxy-id>` returns the plugin configs the data plane's plugin cache applies to that proxy **within the proxy's namespace**:

- every enabled `global` config in that namespace, unless an attached enabled scoped config of the same plugin (same name and the same built-in/custom standing) shadows it — the built-in `request_size_limiting` / `response_size_limiting` never shadow a global, and an Istio route-transform consumer shadows nothing, exactly as at runtime;
- every enabled `proxy`-scoped config whose `proxy_id` is the proxy and which the proxy's `plugins` association list names;
- every enabled `proxy_group` config the proxy's `plugins` association list names.

Disabled configs and the config-only `transaction_log_schema` are never listed. Process-wide `global` configs belonging to other namespaces (for example, mesh-injected globals in a waypoint's namespace when a bound-Service proxy is materialized in a tenant namespace) are intentionally excluded so the endpoint preserves `X-Ferrum-Namespace` authorization boundaries. The set is computed by the plugin cache's own function (`plugin_cache::plugin_configs_applied_to_proxy`, which shares the shadowing and attachment helpers with `PluginCache` construction), ordered by id, paginated in the shared envelope, and narrowed further by `q`, `ids` and `proxy_id` when given. It lists configurations, not instances: a config whose plugin a node's build omits at construction is still listed. An unknown proxy id is `404 {"error": "Proxy not found"}` (or `503` when a database outage falls back to a cached snapshot where absence is uncertain); an invalid one is `400`. Both `ids` and `applies_to_proxy` accept system/mesh-generated IDs (such as `__mesh-outbound-…` and `__mesh_authz`) in addition to write-admitted resource IDs. The parameter is ignored on the other list routes (unknown there).

### `pagination.revision` and `if_revision` — snapshot-consistent traversal

Every response of these four lists carries `pagination.revision`, an opaque string that changes whenever a create, update or delete commits in the listed collection of the namespace (for `applies_to_proxy`, in plugin configs **or** proxies, because a proxy's association list is part of the answer). Compare it only for equality; never parse it. It may also change without a write (change-log compaction, a cached-config reload) — that only causes an unnecessary restart, never a missed change.

To walk a collection consistently, read page 1, then send `if_revision=<revision from page 1>` with every later page. If anything changed in between — including a same-size change such as one delete plus one create — the server answers `409 {"error": "...", "revision": "<current>"}` instead of a page; restart from offset 0 (the body's `revision` is the new value).

How the revision is produced:

- **Database-served lists** (`database` and `cp` modes) derive it from the durable `config_changes` log the store already keeps for data-plane polling: the newest retained change sequence of the collection's resource type in the namespace, or, when compaction removed every such row, the namespace's oldest retained sequence. SQL stores serialize each namespace's change-log inserts on the namespace lock row, so sequences become visible in commit order; MongoDB replica sets allocate the sequence inside the write's transaction. A new change is therefore always newer than any value reported before it, whether or not it is later compacted. Each page is read between two reads of the revision and retried (up to five times) until both agree, so a page always reflects exactly the revision it reports; if the collection keeps changing on every attempt the request is `503` and can be retried. The revision is read from the same source as the page (a configured SQL read replica, falling back to the primary), and costs two reads per attempt. Each is one index seek per resource type (`config_changes (namespace, resource_type, sequence)`). When the log holds no change of the requested types any more, each needs one more index seek, for the namespace's oldest retained sequence. Standalone MongoDB (no `FERRUM_MONGO_REPLICA_SET`) writes a resource and its change record as two separate operations, so for the instant between them a page can already show the write while the revision does not; the next `if_revision` request detects it. Run MongoDB as a replica set for the strict guarantee (the same requirement as multi-document atomicity).
- **Lists served from the in-memory config** (`file`, `dp` and `mesh` modes, and the database-outage fallback marked `X-Data-Source: cached`) sort matching items by `id` (the same canonical order as the database path) and derive `pagination.revision` from a SHA-256 over the collection's id-ordered projection for the caller's role: `viewer` revisions hash only the redacted `viewer` projection (never acting as a secret oracle), while privileged roles hash their own role projection so any reload changing a field visible to them (including rotated credentials with unchanged timestamps) advances the revision, and replicas holding the same config report the same revision. These modes support `q`, `ids`, `applies_to_proxy` and `if_revision` with the same semantics as the database path (checking `if_revision` before reporting a missing target proxy, and answering `503` for a cached-fallback miss).

Database-derived revisions start with `s` and in-memory ones with `c`; the two never compare equal, so an `if_revision` taken from one source and sent while the server answers from the other is a `409`, which is the safe outcome.

An opaque snapshot-bound cursor (a page token that pins the walk to one database snapshot) is not offered: no supported backend can hold a read snapshot open across independent HTTP requests without a server-side session, so the revision check is the portable mechanism.

## Request body admission

The request body is read only for routes that consume it, and only after that route's role gate. An unknown path, a method the path does not route, a read/delete route, and a caller whose role the route would reject with `403` are all answered without the body being buffered — the receiver is dropped so the protocol layer discards any remaining bytes instead of collecting them into a buffer no handler will read.

For the routes that do consume a body, the size cap (1 MiB, or `FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB` for `POST /restore` and `FERRUM_ADMIN_SPEC_MAX_BODY_SIZE_MIB` for `POST`/`PUT /api-specs`) is paired with an absolute deadline, `FERRUM_ADMIN_BODY_READ_TIMEOUT_SECONDS` (default 30, `0` disables). A size cap bounds how many bytes a client may send, not how long it may take: without the deadline a client that trickles one byte at a time holds the collecting task, its buffer, and the underlying connection or HTTP/2 stream open indefinitely. A body that exceeds the size cap returns `413 Payload Too Large`. A body that has not finished arriving when the deadline expires returns `408 Request Timeout` and its HTTP/1.1 connection or HTTP/2 stream is released.

The deadline is the budget for a 1 MiB body; routes with a larger cap scale it by that cap, so the bound is one shared minimum throughput rather than a flat wall clock. At the defaults a 1 MiB body has 30s, a 25 MiB `/api-specs` body has 750s, and a 100 MiB `/restore` body has 3000s — the ~80 MB backups `/restore` exists to accept would otherwise need ~22 Mbit/s sustained to fit inside a flat 30s, and raising the knob far enough for a slow restore link would loosen every 1 MiB route by the same factor. Raising a route's size cap raises its deadline proportionally.

## Admin listener transport bounds

Both admin listeners (plaintext and HTTPS) serve HTTP/1.1 and HTTP/2 — HTTPS negotiates via ALPN, plaintext accepts h2c prior knowledge — and apply the same bounds:

- **HTTP/1.1 header reads** are bounded by `FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS` (default 10, `0` disables).
- **HTTP/2 concurrency** is bounded by the advertised `SETTINGS_MAX_CONCURRENT_STREAMS` (`FERRUM_ADMIN_HTTP2_MAX_CONCURRENT_STREAMS`, default 64), so `FERRUM_ADMIN_MAX_CONNECTIONS` also bounds the total number of retained admin request tasks and buffers rather than only the number of TCP connections.
- **HTTP/2 header blocks** are bounded by the advertised `SETTINGS_MAX_HEADER_LIST_SIZE` (`FERRUM_ADMIN_HTTP2_MAX_HEADER_LIST_SIZE_BYTES`, default 65536), so an incomplete `HEADERS`/`CONTINUATION` block cannot accumulate without limit on a stream.
- **Connection progress** is bounded by the same `FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS` window: a connection that neither delivers a new request nor holds one in flight for a whole window is closed. This covers the HTTP/1.1-vs-HTTP/2 version sniff (a peer that connects and sends nothing) and HTTP/2 streams whose header block never completes. An idle keep-alive admin connection is therefore closed after this long and the client reconnects, which is what the HTTP/1.1 header timer already did. A response still being written to a slow reader counts as in flight and is not interrupted.

Sizing note: there is no listener-wide budget for concurrently buffered request bodies, so the theoretical ceiling on retained body bytes is `FERRUM_ADMIN_MAX_CONNECTIONS` x `FERRUM_ADMIN_HTTP2_MAX_CONCURRENT_STREAMS` x the route's size cap. Reaching it requires credentials for a body-consuming route (every one of them is role-gated, and the role gate runs before the body is read), and in practice the binding constraint is the caller's upload bandwidth times the body deadline rather than the stream product — a caller can only hold what it has actually transmitted. Deployments that expose the admin plane to lower-trust `operator` tokens should size `FERRUM_ADMIN_MAX_CONNECTIONS`, `FERRUM_ADMIN_MAX_CONNECTIONS_PER_IP`, and `FERRUM_ADMIN_HTTP2_MAX_CONCURRENT_STREAMS` against the process memory limit rather than relying on the defaults.

## Namespaces

### Admin is multi-namespace; one process's data plane serves one namespace

The Admin API accepts any valid `X-Ferrum-Namespace`. A **proxy data plane does
not**: it projects every configuration snapshot down to the process's single
active namespace (`FERRUM_NAMESPACE`, default `ferrum`) before building the
router, plugin, consumer, and load-balancer caches. Writing a resource under a
namespace this process does not route therefore succeeds, stays visible to
Admin reads, and is never matched by the local proxy — the data plane answers
`404`.

That asymmetry is deliberate, not a bug in the storage layer:

| Mode | Admin writes | Data plane | Multi-namespace writes |
|---|---|---|---|
| `cp` | read/write | none | **Intended.** The CP stores every namespace in `FERRUM_CP_NAMESPACES` and each DP subscribes to its own. |
| `database` | read/write | one namespace | **Unrouted here.** Accepted and durable, but only `FERRUM_NAMESPACE` is served by this process. |
| `file`, `dp`, `mesh` | read-only | one namespace | Cannot arise — mutations are rejected with `403`. |
| `node_agent` | read-only | none | Not applicable. |

Two mechanisms make the mismatch visible instead of silent:

**1. Discover the served namespace up front.** The authenticated `/health` and
`/status` detail carries a `namespace` object:

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:9000/status \
  | jq '.namespace'
# {
#   "active": "ferrum",
#   "serving_scope": "single-namespace-data-plane",
#   "data_plane_single_namespace": true
# }
```

- `active` — the one namespace this process's data plane routes. `null` when the
  process has no data plane (`cp`, `node_agent`).
- `serving_scope` — closed set: `single-namespace-data-plane` (`database`,
  `file`, `dp`, `mesh`), `control-plane` (`cp`), `no-data-plane`
  (`node_agent`).
- `data_plane_single_namespace` — `true` when everything outside `active` is
  unrouted by this process. This is the field to branch on.

The block is authenticated-tier only (the namespace name is operator-supplied
deployment topology); the unauthenticated probe still carries only `status` and
`ready`. A namespace-bounded token always receives the block in the
[tenant tier](#tenant-tier-for-namespace-bounded-tokens), with `active`
redacted to `null` when its bound does not admit the namespace routed here.

**2. Detect it per write.** An **accepted** mutation (`2xx` on
`POST`/`PUT`/`DELETE`) to a namespace-scoped route under a namespace this
process does not route carries:

```
X-Ferrum-Namespace-Unserved: true
```

The header is absent when the requested namespace is the served one, on every
non-`2xx` response (a rejected write never reached the store), on reads, on
global admin surfaces that `X-Ferrum-Namespace` does not select, and in `cp`
mode. A deferred `202` never carries it either: `?apply=async` is already a
no-op for a namespace this process does not serve, so such a write returns its
synchronous success status and no `X-Ferrum-Config-Cursor`.

The gateway also logs one `WARN` per `(namespace, resource kind)` for these
accepted-but-unrouted mutations, deduplicated so a provisioning client looping
over one tenant logs once rather than once per resource, bounded to 256 distinct
pairs, and rate limited to one line per five seconds past that bound.

Nothing about routing, filtering, admission, or status codes changes: both
mechanisms are observability. If you need several namespaces served at once, run
`cp` mode with one `dp` per namespace rather than pointing a multi-namespace
client at a single-process gateway.

### Resource identity is `(namespace, id)`

Proxy, upstream, plugin-config, API-spec, and consumer ids are unique **within a
namespace**, not globally. Two tenants may each create an upstream `payments`
and a proxy `edge`; neither can reserve an id the other needs, and no admin
response ever mixes them. This is enforced in persistence, not only in
admission: SQL uses a composite `PRIMARY KEY (namespace, id)` on all five
tables, the `proxy_plugins` junction keys on
`(namespace, proxy_id, plugin_config_id)` with namespace-qualified foreign keys
to both sides, and MongoDB stores each document under
`_id = "{namespace}:{id}"`.

Practical consequences for API clients:

- A `POST` that would collide with a same-id resource in another namespace now
  succeeds. `409 Conflict` means the id is taken **in your namespace**.
- `PUT`, `GET`, and `DELETE` continue to address `(X-Ferrum-Namespace, id)`; an
  id that exists only in another namespace is a `404`, never someone else's
  resource.
- A `plugin_config.proxy_id`, a proxy's `upstream_id`, an API spec's `proxy_id`,
  and every entry of a proxy's `plugins` array resolve **only** within the
  request's namespace. A reference to an id owned by another tenant is rejected
  at admission with `400` and is structurally impossible to persist.
- Store-level duplicate-key details are never surfaced in a response body; a
  conflict is reported through the normal `409`/`400` shapes, so response codes
  cannot be used to probe whether another tenant owns a guessed id.

Namespaces are first-class registry objects. The durable `namespaces` table
(SQL and MongoDB) holds `name` (primary key), optional `description`,
`created_at`, and `updated_at`. Fresh initialization seeds canonical `ferrum`.
Startup does not backfill resource-derived names or recreate deleted registry
rows. Create empty tenants explicitly through `POST /namespaces`.

Writing a proxy (or other resource) with a new `X-Ferrum-Namespace` still isolates data without a prior `POST` — that implicit path remains valid. What the registry adds is the ability to create a tenant before any resource, and to rename or delete it.

`GET /namespaces` stays a paginated list of **name strings** (`data: string[]`) so existing clients, including Ferrum Foundry, do not break. The list is the union of registry names and derived resource names, so nothing disappears during rollout and empty tenants appear. Viewer and operator may list and get; create, rename, and delete require `admin`. File mode and other read-only topologies return `403` on writes.

Without a database, the list (and `GET /namespaces/{name}`) comes from the loaded configuration: `file` mode lists the document's namespaces, a `dp` lists the namespace its control plane serves it, and a `mesh` data plane lists the namespace of its mesh slice (the one `/health` reports as `namespace.active`).

```bash
# List (string[] envelope — unchanged for existing clients)
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/namespaces

# Create an empty tenant
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"staging","description":"pre-prod"}' \
  http://localhost:9000/namespaces

# Get / rename / delete
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/namespaces/staging
curl -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"prod","description":"production"}' \
  http://localhost:9000/namespaces/staging
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://localhost:9000/namespaces/prod
# Non-empty tenants return 409 unless explicitly confirmed:
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  "http://localhost:9000/namespaces/prod?confirm=true"
```

`name` uses the same rules as `X-Ferrum-Namespace`: `^[a-zA-Z0-9][a-zA-Z0-9._-]*$`, max 254. Duplicate names (registry or derived) return `409`.

### Request field semantics

- `description` is trimmed; an empty or whitespace-only value is stored as absent and omitted from the response. The 1024 limit counts **Unicode characters** (scalar values), not bytes, matching the OpenAPI `maxLength`.
- On `PUT`, an omitted field is left unchanged. `description: null` (or an empty string) clears it. `name` is valid only as a **string when present** — `name: null` is rejected, not treated as "unchanged". Presence-aware deserialization keeps a present JSON `null` distinct from an omitted field.
- Any other JSON type for either field is `400` with nothing mutated. A malformed `description` never silently erases the stored value. An empty body or a non-object JSON value is `400`.

### Atomicity and protected namespaces

Create, rename, and delete are serialized across gateway processes by a **global namespace-registry admission lease** plus one lease per affected name, taken in a fixed order (global first, then names ascending) so concurrent creates, deletes, and a two-name rename cannot deadlock. Each backend requires that exact canonical lease-key sequence before mutating anything; an empty, incomplete, duplicated, reordered, or substituted set is a retryable `503` with nothing applied. The committing transaction then re-verifies every held lease's owner and generation against the datastore's own clock; a lost or stolen lease aborts with the same `503`.

Every precondition that can race is evaluated inside that transaction, not by an earlier query: source existence, target vacancy, occupancy, protection of the configured namespace, and the last-remaining-namespace invariant. Handler prechecks exist only to produce better messages.

- Rename rewrites the registry row, every live resource `namespace` column (proxies, consumers, plugin configs, upstreams, gateway trust bundles, API specs), the consumer identity index, historical audit-event authorization namespaces, and the polling change-log tombstones in that one transaction. SQL also rewrites its separate consumer credential-index rows; MongoDB's credential uniqueness index lives on the consumer documents that already move with the rename. Stale route-bucket lock rows under the old name are removed; the admission lease rows proving the mutation are never touched. Rename also holds both the source and target mTLS DNS admission fences (sorted and de-duplicated) and fails closed if either has a restore owner; a description-only update holds the current name's fence.
- MongoDB registry lookups and vacancy checks scan both durable `_id` and embedded `name`, then require the two to agree. A split identity such as `_id = other, name = target` is a redacted corruption error; create, rename, and delete do not ignore it or insert a second identity for the same logical name.
- Historical `audit_events` rows are not deleted. On rename, their authorization-scoping `namespace` field follows the tenant to the new name so callers authorized for a later reuse of the old name cannot read the renamed tenant's history. The immutable `namespace_at_event` field keeps the namespace identity recorded when the event occurred and is never rewritten. The rename itself may still emit a new audit event under the new name with a before/after diff.
- Delete does not cascade by default; `?confirm=true` cascade-deletes occupancy resources (proxies, consumers, plugin configs, upstreams, API specs, the gateway trust bundle, the consumer indexes, and the tenant's route-bucket lock rows) and then the registry row. On MongoDB, cascade delete scans both the embedded `namespace` field and the durable key identity (`_id = "{namespace}:{suffix}"` for consumers and the consumer identity index, `_id = namespace` for the gateway trust bundle) before deleting anything. A missing, non-string, or mismatched identity aborts as a redacted `500` and rolls back; only identities already validated for the current namespace are deleted or tombstoned. `proxy_route_locks` remain prefix-keyed cleanup. Rename uses the same split-identity scan for the gateway trust bundle **before any rewrite**: `_id` and embedded `namespace` must agree with the source, while the separate operator-chosen resource `id` must be a nonempty string and is preserved. A document whose `_id` belongs to another tenant while its embedded `namespace` matches the source is occupancy, but the whole transaction aborts as typed registry corruption rather than leaving that document behind or rewriting another tenant.
- Change-log tombstones and the namespace's change-log retention floor are deliberately **retained** after a rename or delete so a gateway still polling the old name converges instead of serving stale configuration.
- The namespaces this gateway is configured to serve cannot be deleted **or renamed away** — a rename is semantically a removal of the old name. A description-only update of them is allowed. The set is resolved once from startup configuration (CLI > env > conf file > default), never from a request-time environment read, and it is enforced both in the handler precheck and inside the committing transaction so it cannot be raced or bypassed.
  - **Database mode** protects its resolved `FERRUM_NAMESPACE` (default `ferrum`).
  - **CP mode** additionally protects every explicitly configured `FERRUM_CP_NAMESPACES` entry. `CpScope::Single`/`Set` keeps polling exactly those names for the life of the process, so deleting or renaming one would leave the control plane polling a namespace that no longer exists and every DP subscribed to it converging to empty configuration until the process was restarted.
  - `FERRUM_CP_NAMESPACES=*` is dynamic and does **not** freeze every discovered name; a cluster-wide CP protects only `FERRUM_NAMESPACE`, and any other tenant stays removable.
  - The `409` reason is a fixed string naming the two configuration keys (`FERRUM_NAMESPACE` / `FERRUM_CP_NAMESPACES`). It never echoes the rest of the configured set, so the response cannot be used to enumerate which other tenants this gateway serves.
- The last remaining **registry row** cannot be deleted, re-checked at the commit boundary so two gateway instances cannot each observe two registry rows and concurrently delete a different one. `GET /namespaces` remains the union of registry names and derived resource names; ordinary resource CRUD is not serialized by the global registry lease and does not insert registry rows, so a derived-only name cannot be the durable authority for that invariant.

### Database-mode live apply for registry mutations

Registry mutations follow the same read-your-write contract as ordinary
config-database writes (see *Database-mode live apply*), but only when they
actually change what this process serves:

- `POST /namespaces` inserts one `namespaces` row and writes **no**
  `config_changes` record. The runtime snapshot does not contain the registry
  table, so `201` never waits for a poll-loop reload.
- A description-only `PUT` likewise writes no change record and does not wait.
- A **rename** rewrites resource `namespace` columns and writes `delete` /
  `upsert` tombstones under both the source and the target name. If either name
  is the namespace this process serves (`FERRUM_NAMESPACE`), the `200` is
  withheld until the poll loop accepts a covering generation.
- A **confirmed cascade delete** (`?confirm=true`) writes `delete` tombstones
  under the deleted name. If that is the served namespace, the `204` is withheld
  the same way. An unconfirmed delete can only remove an empty tenant's registry
  row and does not wait.

The covering `config_changes` watermark is captured from the pinned write
topology *after* the registry transaction commits and *before* the write-topology
permit and the registry admission leases are released; the wait itself happens
after those pins drop, so the poll (or a reconnect) that has to publish the
generation is never blocked by the waiting request. A reload that rejects, times
out, or whose watermark cannot be read returns the shared `503` with
`{"applied": false, "reason": "config_rejected" | "reload_timeout" |
"sequence_unavailable"}` and no `Retry-After` — the mutation is durable but not
yet live, which is a different outcome from the `Retry-After: 1` contention and
lost-lease `503`s below, where nothing was applied. CP, DP, and file modes, and
mutations targeting a namespace this process does not serve, never wait.

### Retryable database conflicts

A registry mutation can be aborted by the database itself rather than by the
gateway. PostgreSQL runs a rename or delete under `REPEATABLE READ` (the same
capture the namespace-wide delete path uses) and can answer `40001`
(`serialization_failure`) or `40P01` (`deadlock_detected`) when the independent
30-second admission-lease renewer updates `config_admission_locks` between the
transaction's snapshot and its final `SELECT ... FOR UPDATE` on the same rows.
MySQL reports a deadlock victim with the same `40001` SQLSTATE.

Nothing commits in that case, so the endpoint answers `503 Service Unavailable`
with `Retry-After: 1` and `{"rollback":"not_needed"}` — the same fail-closed,
safe-to-retry shape a lost admission lease produces — instead of a `500`. The
classification walks the whole error chain and looks **only** at the SQLSTATE:
the driver's message is never rendered or logged, and the response body is a
fixed redacted string. A uniqueness/name conflict (`23505` / `Duplicate entry`)
stays a `409` and a connectivity failure stays its own error, because neither
carries a retryable SQLSTATE.

### Derived-only namespace timestamps

`GET /namespaces/{name}` returns a **synthesized** detail record for a name that
exists only as a derived resource namespace (written under
`X-Ferrum-Namespace` with no registry row), and file mode synthesizes every
record it returns. There is no durable registry row behind those responses, so
`created_at` and `updated_at` are **observation timestamps stamped when the
request was served** — not stable registry metadata. Two `GET`s of the same
derived-only namespace return two different values. Do not compare them, cache
them as identity, or order by them. `POST /namespaces` (or a `PUT` that
materializes the row) is what gives a tenant durable timestamps. Both fields
remain required in the response schema so clients never have to special-case a
missing field.

### MongoDB limitation

Namespace `POST`/`PUT`/`DELETE` require MongoDB **multi-document transactions**. On a standalone `mongod` they are refused with `501 Not Implemented` before anything is modified, and the `detail` field names the configuration to change (`FERRUM_MONGO_REPLICA_SET`, or a `?replicaSet=` URL option). `GET /namespaces` and `GET /namespaces/{name}` remain available. SQL backends are unaffected.

These routes are **not** selected by `X-Ferrum-Namespace`. See [Per-namespace tenancy](#per-namespace-tenancy-ferrum_admin_require_namespace_claim) for how the JWT `ns` claim applies to list filtering and per-name writes.

## Proxies

```bash
# List proxies (first page)
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/proxies

# Create a proxy
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "listen_path": "/new-api",
    "backend_scheme": "http",
    "backend_host": "backend",
    "backend_port": 3000,
    "strip_listen_path": true
  }' \
  http://localhost:9000/proxies
```

Plaintext backends need `backend_scheme: http`. Omitting `backend_scheme` on
`POST /proxies` stores `https` (the HTTP-family default). An HTTP proxy that
sets `listen_port` without `listen_path` must set `backend_scheme`: a stream
proxy has the same shape, so no default is applied and the request is rejected.
The same applies to `listen_port` with a field that only stream proxies use,
such as `frontend_tls: true`.

HTTP proxies require non-empty `hosts` and/or a non-empty `listen_path`.
`listen_path: ""` is rejected even when hosts are present. Use `null` or omit
the path for host-only routing. `allowed_methods` must be null/omitted (allow
all) or a non-empty array; `[]` is rejected. Setting `upstream_subset` requires
`upstream_id` and is not supported on UDP/DTLS proxies.

```bash
# Get a proxy
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/proxies/{proxy_id}

# Update a proxy
curl -X PUT -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"listen_path": "/new-api", "backend_host": "new-backend", "backend_port": 4000, "backend_scheme": "http"}' \
  http://localhost:9000/proxies/{proxy_id}

# Delete a proxy
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://localhost:9000/proxies/{proxy_id}

# Delete a proxy but keep a last-referenced hand-owned upstream
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  "http://localhost:9000/proxies/{proxy_id}?cleanup_orphaned_upstream=false"
```

`DELETE /proxies/{id}` of a **hand-managed** proxy (no owning API-spec row) also
orphan-cleans that proxy's current `upstream_id` when the upstream is itself
hand-owned (`api_spec_id` is null) and no remaining proxy or
`mesh_route_dispatch` plugin still references it. That cascade is the **default**
(omitting the query parameter, or passing `cleanup_orphaned_upstream=true`).
Pass `cleanup_orphaned_upstream=false` to keep the upstream so it can be
reattached. Exactly one occurrence with the exact string `true` or `false` is
accepted; any other value or duplicate occurrence returns **400** rather than
guessing. A shared hand-owned upstream
survives regardless of the flag. Spec-owned upstreams are removed by the spec
cascade, not this generic orphan path; a spec-owned proxy that drifted onto a
hand-owned upstream leaves that upstream in place.

This is the opposite of `DELETE /upstreams/{id}`, which returns **409 Conflict**
while any proxy or `mesh_route_dispatch` plugin still references the upstream
and never cascades. See
[Cascade and ownership summary](#cascade-and-ownership-summary).

### MCP tool catalog (`GET /proxies/{id}/mcp/tools`)

Reads the tools an [`mcp_gateway`](plugins.md#mcp_gateway) proxy exposes,
without speaking MCP to it.

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Ferrum-Namespace: ferrum" \
  "http://localhost:9000/proxies/{proxy_id}/mcp/tools?limit=100"
```

- **Access.** Viewer role or above. The route is namespace-scoped like
  `GET /proxies/{id}`, so the `ns`-claim gate and the viewer-key namespace
  ceiling (`FERRUM_ADMIN_JWT_VIEWER_NAMESPACES`) apply before it runs: a
  namespace outside the caller's reach is `403`, and a proxy of another
  namespace is `404` (`Proxy not found`).
- **Not an MCP proxy.** A proxy with no enabled `mcp_gateway` answers `404`
  with `{"error": "Proxy has no mcp_gateway plugin"}`. The effective set
  follows the runtime merge: associated proxy / proxy-group instances, else
  global instances of the proxy's namespace. When the store read failed and
  the answer came from the cached config, a missing proxy or gateway is a
  stale `503` instead (see
  [Cached-config read fallback](#cached-config-read-fallback)).
- **Database mode limitation.** The proxy row and associated plugin configs
  are read from the store, but global `mcp_gateway` configs are discovered
  from this node's cached namespace config. If the store contains a proxy in a
  namespace absent from that cached config, and the proxy relies only on a
  global `mcp_gateway`, this endpoint currently returns the `404` above rather
  than a `not_served` catalog. A namespace-specific proxy or proxy-group
  association is still resolved from the store.
- **Cached only.** The response reads only what the running instances already
  cached. It never contacts an upstream and never starts a refresh. Catalogs
  are cached per downstream MCP session, so each instance reports the most
  recently refreshed session's catalog. An upstream may tailor its tools to
  the session principal, so the reported catalog can reflect one principal's
  view. `refreshed_at` and `stale` track the tools catalog; resource-template
  refreshes do not change them. Until a session has listed tools, `data`
  is empty, `refreshed_at` is `null`, `stale` is `true`, and the instance's
  `catalog_state` is `not_refreshed`. A catalog older than
  `discovery.cache_ttl_seconds` is `stale`; the next MCP request refreshes it.
- **Node-local.** On a control plane, or on a data plane that does not serve the
  proxy's namespace, each instance reports `catalog_state: not_served` and no
  tools. Query a node that serves the proxy. A `transparent_proxy` instance has
  no catalog (`unmediated`).
- **Per tool** (`data`, ordered by instance then public name): the public
  namespaced `name`; `source` (`upstream` with the server id, server
  namespace, and upstream tool name, or `openapi` with the generating
  operation's name, `method`, and `path` template); `title`, `description`
  (without the `[namespace]` prefix), and `annotations`; `policy` with the
  configured `action`, whether `policy.tools` names the tool, the `effective`
  outcome (`hidden_until_configured` under `discovery.on_new_tool:
  hide_until_configured`, `hidden_schema_changed` under
  `discovery.on_schema_change: hide_until_configured`, otherwise the action),
  and whether `tools/list` lists it and `tools/call` admits it for a consumer
  its grant admits. For OpenAPI bridge tools, both flags also account for the
  proxy's `allowed_methods`; `allowed_groups` (`null` when not
  group-conditioned) and `denied_groups`; `schema_hash`, the gateway's
  lowercase hex SHA-256 schema
  hash; and `discovered_at`. With `validation.validate_tool_results: false`,
  this hashes the serialized `inputSchema`. With it enabled, this hashes the
  serialized object `{ "inputSchema": ..., "outputSchema": ... }`, including
  `outputSchema: null` when none is declared. This is the same hash used by
  schema drift detection, `hidden_schema_changed`, and `mcp.input_schema_hash`
  metadata.
- **Per instance** (`catalogs`): `catalog_state`, `refreshed_at`, `stale`,
  `catalog_version`, the number of cached sessions, the discovery and policy
  defaults, the `validation.max_catalog_*` caps, and one entry per configured
  server with its `tools_refresh` outcome (`ok`, `stale` when the last
  `tools/list` failed and last-good tools are served, `failed` when it failed
  with none, `pending`, `not_listed`, or `disabled`) and a fixed-text
  `refresh_error`. Upstream error bodies are never returned.
- **Bounded.** `data` uses the shared `limit` / `offset` pagination. The
  catalog itself stays within the instance's `validation.max_catalog_items_per_list`
  and `validation.max_catalog_bytes_per_list` caps.
- **No secrets.** Every role receives the same projection. A server's
  `upstream_url` is always reduced to `scheme://host[:port]` plus
  `/[REDACTED_PATH]` when it has a path (the plugin-config endpoint projection,
  which also masks userinfo, query, and fragment). Headers, session ids, and
  tokens are never returned. Read the plugin config as `admin` for the stored
  URL.

### Stream Proxy (TCP/UDP)

Stream proxies require an explicit `tcp`, `tcps`, `udp`, or `dtls` scheme and
`listen_port`; omit `listen_path` or set it to null. `passthrough: true` and
`stream_proxy_protocol: true` are stream-only controls. Outbound
`backend_proxy_protocol` and non-null `stream_match` require TCP/TCPS.
Passthrough and frontend TLS termination are mutually exclusive. Stream proxies
use `response_body_mode: stream` (the default).

```bash
# Create a TCP stream proxy
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "listen_port": 5432,
    "backend_scheme": "tcp",
    "backend_host": "db.internal",
    "backend_port": 5432
  }' \
  http://localhost:9000/proxies
```

The Admin API validates `listen_port` at creation and update time:
- **409 Conflict** if the port is already used by another stream proxy
- **409 Conflict** if the port conflicts with a gateway reserved port (proxy HTTP/HTTPS, admin HTTP/HTTPS, or CP gRPC)
- **409 Conflict** if the port is already bound by another process on the host (OS-level probe). The probe is skipped in CP mode and for a namespace this gateway does not serve (`x-ferrum-namespace-unserved`), whose listeners run on other hosts

In **CP mode**, the gateway reserved port and OS-level checks are skipped since stream proxies run on remote Data Plane nodes.

### Database-mode live apply

In `FERRUM_MODE=database`, a successful create, update, or delete (proxies,
consumers, plugins, upstreams, credentials, API specs, batch, and restore)
returns 2xx only after the same authoritative poll-loop reload that periodic
ticks use has published a covering `config_changes` generation. The covering
cursor pairs the sequence with the process-local database topology epoch and is
captured from the pinned write topology after persist and before the
topology/namespace pins are released; a later concurrent same-namespace writer
may raise that watermark above this mutation's own row. A reconnect/failover
invalidates waiters from the replaced topology rather than comparing their old
high watermark with the new database's potentially lower sequence. A `201`
followed by a live snapshot that lacks the change is therefore not possible on
this process. If reload cannot apply or the
covering cursor becomes unverifiable, the API returns `503` with
`{"error":"...","applied":false,"reason":"config_rejected"|"reload_timeout"|"sequence_unavailable"}`.
The row is durable; retry or repair the rejected candidate. Writes to a
namespace this process does not serve, and writes in CP/file/DP modes, do not
wait. A CP instead polls and broadcasts soon after the response; see
[How soon an admin write reaches the data planes](cp_dp_mode.md#how-soon-an-admin-write-reaches-the-data-planes).
External writers still become live on the next poll interval or change-stream
wake.

Every database-mode config mutation that captures a covering cursor also
returns it as `X-Ferrum-Config-Cursor: {topology_epoch}:{sequence}` — on
synchronous 2xx (the proven-live generation), on deferred `202` (below), and
on the committed-but-not-live `503` (so a caller can keep gating on
`GET /config/apply-status` instead of guessing whether a durable commit
converged). Cursors are monotone per topology epoch.

### Deferred apply for bulk provisioning (`?apply=async`)

The synchronous contract pays one poll-loop reload per mutation, and reload
cost grows with total config size — the wrong shape for bulk provisioning or
high-churn automation. `?apply=async` is the explicit opt-out on
config mutations (proxies, consumers, upstreams, plugin configs, credentials,
gateway trust bundles, API specs, `/batch`, `/restore` — not `/namespaces`):

- The mutation commits durably and the covering cursor is still captured
  fail-closed under the write pins (a capture failure is the same truthful
  `503 sequence_unavailable` as the sync path).
- The response is **`202 Accepted`** with the normal success body plus the
  cursor header. A 202 never claims the generation is live.
- Deferred writes deliberately do NOT raise per-write poll wakes: bulk
  deferred churn with per-write wakes turns the poll loop into gapless
  back-to-back reloads that saturate the database in exactly the scenario
  this mode exists for. Background convergence rides the periodic
  `FERRUM_DB_POLL_INTERVAL` tick and the change-stream backstop (the same
  cadence external writers get), and a blocking `GET /config/apply-status`
  probe raises an immediate poll wake the moment convergence is actually
  demanded.
- Request-level validation (400s) still happens synchronously; only
  graph-level poll rejections are deferred to the status endpoint. Deferred
  mode therefore trades per-write rejection attribution for throughput — a
  rejected poll fails the whole pending range coarsely.
- In CP/file/DP modes, and for writes to a namespace this process does not
  serve, `apply=async` is accepted and does not change the response (those
  writes never wait). On a CP it also leaves the change to the next
  `FERRUM_DB_POLL_INTERVAL` tick instead of waking the poll loop. Exactly one
  occurrence of `sync` or `async` is accepted; anything else is `400`.

### `GET /config/apply-status`

Operator-gated (not namespace-scoped — cursors are process-topology values).
Query: `epoch`, `sequence` (both required u64s), optional `wait_ms`
(0–30000). Classifies the cursor without touching the database:

- `applied` — an accepted generation covers the cursor; every write at or
  below it is live on this process.
- `pending` — not yet accepted or rejected. A blocking probe that elapses
  also returns `pending`; retry harmlessly with the same cursor.
- `rejected` — a completed poll attempted a covering sequence and the runtime
  rejected the candidate. Fail-closed: durable but not live.
- `unverifiable` — the cursor was not issued by this process or its topology
  was replaced (failover/reconnect/restart); observe config directly instead.

With `wait_ms`, the probe registers as a live-apply waiter and inherits the
immediate poll nudge. The bulk recipe: POST every chunk with `apply=async`,
keep the **last** cursor header, then issue one blocking
`GET /config/apply-status?epoch=E&sequence=S&wait_ms=30000` — a single reload
proves the whole batch live, instead of one reload per write.

## Consumers

`GET /consumers/{id}/verification` requires an **admin-role JWT** and returns
all stored credential material from the same row as its strong `ETag`.
Operators, viewers, metrics credentials, and anonymous callers are rejected.
It uses an authoritative database read without cached fallback and admits a
security audit record before returning the body with `Cache-Control: no-store`.
Basic credentials contain stored password hashes, never plaintext passwords.
Ordinary consumer GETs retain their credential projection.
A stored consumer that cannot be decoded returns `500` with
`failure_class: "data_integrity"` and is named in `verification_error_details`;
a retry does not help until it is repaired. An unavailable database returns `503`.

For namespace-wide planning, `/backup?conditional=true` supplies complete rows,
per-row ETags and a namespace ETag from one primary snapshot. Send that namespace
ETag as `If-Match` to `/restore?confirm=true` for an atomic conditional
replacement. See [Conditional snapshots and restore](admin_backup_restore.md#conditional-snapshots-and-restore)
for topology requirements, historical credential handling, and refusal semantics.

Consumer identity is one keyspace per namespace: `id`, `username`, and `custom_id` must all be mutually unique across every consumer in a namespace (a consumer whose own `custom_id` equals its own `id`/`username` is fine). Cross-field collisions — e.g. one consumer's `username` equalling another's `custom_id` — are rejected with `409 Conflict`, enforced both by the admission precheck and by a persistence-level unique constraint (`consumer_identity_index`), so concurrent writes cannot race a collision in. Consumer `id` values are scoped per namespace: the same id may exist in two namespaces.

`mtls_auth` credential identities remain exact and case-sensitive for non-DNS certificate fields. When an enabled `san_dns` policy is effective, the namespace also admits those identities under one ASCII case-folded DNS keyspace. Consumer, policy, and proxy-association mutations are serialized in the persistent backend, so a concurrent case variant or policy-activation race cannot commit ambiguity; an ordinary conflicting CRUD request returns `409 Conflict`. Namespace-fence contention is backend-independent: guarded mutation endpoints return `503 Service Unavailable`, `Retry-After: 1`, and `{"error":"Namespace mutation is temporarily unavailable; retry later"}` without exposing database topology or lock-owner details. Retry after the delay; a fence intentionally retained for an uncertain write requires operator recovery before retries can succeed.

If an out-of-band restore or manual database edit has already created DNS ambiguity, deletes remain repair-oriented. Ferrum permits a delete only when every post-delete ambiguous canonical identity and owner set is a subset of the pre-delete state. Removing an unrelated resource or one of the conflicting Consumers is therefore allowed, while deleting a policy or association that would activate a new collision remains `409 Conflict`.

```bash
# List consumers
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/consumers

# Create consumer
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username": "alice", "credentials": {"keyauth": [{"key": "my-key-0123456789abcdef"}]}}' \
  http://localhost:9000/consumers

# Replace all credentials of a type (PUT replaces entirely and stores an array)
curl -X PUT -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '[{"key": "new-api-key-0123456789"}]' \
  http://localhost:9000/consumers/{consumer_id}/credentials/keyauth

# Append a credential for zero-downtime rotation (POST adds to array)
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"key": "rotated-api-key-0123456789"}' \
  http://localhost:9000/consumers/{consumer_id}/credentials/keyauth

# Delete a specific credential by index (0-based), conditioned on the
# Consumer's ETag from the GET the index was chosen from
curl -X DELETE -H "Authorization: Bearer $TOKEN" -H "If-Match: $CONSUMER_ETAG" \
  http://localhost:9000/consumers/{consumer_id}/credentials/keyauth/0

# Delete all credentials of a type
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  http://localhost:9000/consumers/{consumer_id}/credentials/keyauth
```

`DELETE /consumers/{id}` returns **409 Conflict** with
`{"error":"Consumer is referenced by one or more access_control plugin_configs and cannot be deleted"}`
when any `access_control` plugin config in the same namespace still lists that
consumer's **username** in `allowed_consumers`. The consumer and plugin configs
are left unchanged; Ferrum does not rewrite the operator's authorization
policy. Remove or edit the username in those plugin configs, then retry. A
consumer named only in `disallowed_consumers`, or not named in any
`access_control` allow-list, can still be deleted.

`PUT /consumers/{id}` that changes the consumer's `username` returns
**409 Conflict** with
`{"error":"Consumer is referenced by one or more access_control plugin_configs and cannot be renamed"}`
while any `access_control` plugin config in the same namespace still names the
**previous** username in `allowed_consumers` **or** `disallowed_consumers`.
Matching is byte-for-byte, so the rename would otherwise silently detach the
entry: an orphaned allow entry is inherited by any later consumer created under
that username, and an orphaned deny entry un-revokes the renamed consumer. Edit
those plugin configs first (for example, replace the old username with the new
one), then rename. Updates that keep the username are unaffected. File mode
applies the same rule on reload: a reloaded file that renames a consumer while
its own `access_control` configs still name the previous username is rejected
and the previous configuration is kept.

Credential rotation workflow:
1. `POST .../credentials/keyauth` with the new key — both old and new are now active
2. Roll out the new key to all clients
3. `GET /consumers/{consumer_id}`, then `DELETE .../credentials/keyauth/0` with
   that response's `ETag` as `If-Match` to remove the old key

The index is a position in the array as the caller last read it, and every
entry reads back redacted, so an index alone cannot say which credential was
meant once another writer (another admin, a second UI tab, automation) has
appended or removed one: an unconditional indexed delete removes whatever
entry now sits at that position. The credential endpoints (`PUT`, `POST` and
`DELETE` on `/consumers/{id}/credentials/{cred_type}`, and the indexed
`DELETE`) therefore evaluate `If-Match` against the Consumer's own `ETag` from
`GET /consumers/{id}`. The comparison runs under the namespace admission lease
the write commits under, so any change to the Consumer since that read is
refused with `412 Precondition Failed` and nothing is written; re-read the
Consumer and choose the entry again. Omitting `If-Match` keeps the write
unconditional. See [Conditional writes](#conditional-writes-etag--if-match).

Max credentials per type is controlled by `FERRUM_MAX_CREDENTIALS_PER_TYPE` (default: 2).

Ordinary Consumer responses are a closed, fail-safe credential projection: they omit the entire `basicauth` credential type and every unknown/custom credential type, return only `identity` for `mtls_auth`, and replace each `keyauth.key`, `jwt.secret`, and `hmac_auth.secret` with the exact `[REDACTED]` marker. Extra fields on legacy known entries are dropped rather than echoed. Consumer audit diffs use the same closed projection (plus one stable marker for Basic credentials), so unknown/custom credential values are omitted there too. This response-only projection does not alter stored values: Consumer create/update and batch input still accept custom credential maps, and authenticated backup/restore preserves them unredacted for faithful recovery. Because that projection is closed, whole-Consumer `PUT` is non-destructive for the credential state it hides, so a read-modify-write round trip (GET a consumer, edit `acl_groups`, PUT the returned body) cannot silently destroy credentials. When a stored credential type the ordinary response does not emit at all — `basicauth`, any unknown/custom type, or an `mtls_auth` map whose entries the projection filtered out — is omitted from the request, the stored value is preserved; use `DELETE /consumers/{id}/credentials/{cred_type}` to remove it. If an `mtls_auth` map is only partially visible because some legacy entries or fields were filtered, submitting the exact projected array restores the complete stored map as well; supplying any different mTLS value remains an intentional wholesale replacement. Restored legacy-invalid hidden state fails validation rather than being silently deleted. Concretely, for the Basic case: When `basicauth` is omitted from the request, an existing Basic credential type is preserved; use `DELETE /consumers/{id}/credentials/basicauth` to remove it. That delete route accepts the five known types unconditionally and an unknown/custom type when the consumer actually stores it, so hidden types stay removable without opening a new credential-type namespace (an unknown type the consumer does not store returns `400`). A `keyauth`, `jwt`, or `hmac_auth` entry submitted as the exact `[REDACTED]` placeholder is restored from the stored entry at the same array index, so a round-tripped response cannot overwrite a live API key or shared secret with the placeholder string; entries carrying real values are written through, so rotation by `PUT` still works. For `jwt` and `hmac_auth` the restore uses the stored entry's canonical `secret` only, so a legacy row that still carries an ignored extra field such as `algorithm` does not fail an otherwise unrelated edit; `keyauth`, which has no single-field rule, is restored with every stored field. `[REDACTED]` is reserved for exactly this round trip: it is never accepted as a real `keyauth` `key`, `jwt` `secret`, or `hmac_auth` `secret` on any surface — create, whole-Consumer `PUT`, batch, restore, or the dedicated credential endpoints — and a placeholder submitted at an array index with no corresponding stored entry is rejected with `400` rather than stored, so the marker can never become live credential material. Credential type keys are likewise restricted at every write and restore boundary to one path-safe URI segment (1-64 ASCII letters, digits, underscores, or hyphens); keys that are empty or contain `/`, `%`, whitespace, control bytes, or other reserved URI characters are rejected, which guarantees that every stored credential type — including a hidden custom type only `PUT` preservation can create — remains addressable by `DELETE /consumers/{id}/credentials/{cred_type}`, a route that matches the raw path split on `/` without percent-decoding. Omitting a credential type the ordinary response does represent (`keyauth`, `jwt`, `hmac_auth`, `mtls_auth`) still removes it. Only admin-role reads such as the authenticated `/backup` endpoint (for faithful restoration) and `GET /consumers/{id}/verification` return unredacted Basic password hashes. During active build-out, restore rejects legacy `basicauth` entries with extra fields: each entry must contain exactly one `password` or `password_hash` field.

Redaction is a response projection only; it says nothing about the stored
form. `keyauth` keys, `jwt` secrets, and `hmac_auth` secrets are
stored recoverable in the configuration database — the row holds the same value the
client presents, because verification needs it — while `basicauth` passwords
are stored hashed under `FERRUM_BASIC_AUTH_HMAC_SECRET`. Anyone who can read
the database, a replica, or a backup recovers every API key and shared secret.
See [Credential storage at rest](plugins.md#credential-storage-at-rest) for the
per-type breakdown and the mitigations.

The OpenAPI document models these wire differences with separate Consumer surface schemas: `ConsumerCreate` is the create/batch request shape (write-only credential inputs, including plaintext `basicauth` `password`, and no `[REDACTED]` values), `ConsumerUpdate` is the `PUT` request shape (identical to `ConsumerCreate` except that `keyauth`, `jwt`, and `hmac_auth` entries may also be the exact `[REDACTED]` placeholder, so the server's own redacted response validates as an update body), `Consumer` is the ordinary redacted response shape (`basicauth` absent; `keyauth.key`, `jwt.secret`, and `hmac_auth.secret` carry the exact `[REDACTED]` placeholder), and `ConsumerBackup`/`ConsumerRestore` are the unredacted backup/restore shapes documented in [docs/admin_backup_restore.md](admin_backup_restore.md). Every composed Consumer surface closes unknown top-level fields (`unevaluatedProperties: false`), matching runtime `Consumer` serde `deny_unknown_fields` on create, update, batch, restore, and file/CP-DP config deserialization (SQL/Mongo loaders construct Consumers from typed columns/documents rather than accepting free-form top-level JSON). Credential mutation request bodies use `ConsumerCredentialInput`, the union of the per-type input entry schemas. Dedicated credential `PUT`/`POST` path parameters advertise only `BuiltInCredentialType` (`basicauth`, `keyauth`, `jwt`, `hmac_auth`, `mtls_auth`), matching runtime `ALLOWED_CREDENTIAL_TYPES`; type-level `DELETE` keeps the broader path-safe `CredentialTypeName` so custom maps remain removable.

Consumer credential string maxima use Unicode character counts, matching OpenAPI `maxLength`: `basicauth.password`, `keyauth.key`, `hmac_auth.secret`, `jwt.secret`, and `mtls_auth.identity` are limited to 4096 characters and reject disallowed ASCII control bytes. HMAC and JWT secrets additionally require at least 32 non-whitespace characters. Consumer `jwt` credential entries support one key form: exactly one `secret` string (32-4096 characters, at least 32 non-whitespace) used for HMAC verification with the algorithm the `jwt_auth` instance pins (`HS256` by default). A `jwt` secret already configured on a different Consumer in the same namespace is refused on create, update, batch, restore, and the credential endpoints, the same as an `hmac_auth` secret: the token's signer chooses the identity claim, so a shared JWT secret would let either Consumer sign as the other. Rotation entries within one Consumer may repeat a secret, and separate namespaces may reuse one. Fields such as `algorithm`, `public_key`, `jwks`, and `jwks_uri` are rejected rather than ignored. RSA/EC/JWKS verification is configured through the separate `jwks_auth` plugin; it may map verified claims to a Consumer identity but does not read Consumer `jwt` credentials.

## Replace semantics for `PUT`

`PUT /proxies/{id}`, `PUT /upstreams/{id}` and `PUT /plugins/config/{id}` are
**full replaces**: the body is deserialized into a fresh resource, so a field
the body omits takes its schema default rather than the stored value. `POST`
is unaffected — a create has no prior state to overwrite. Two fields whose
default would otherwise silently change security state are handled explicitly:

- **`PluginConfig.enabled` is required on `PUT`.** Its default is `true`, so an
  omitted key would re-enable a deliberately disabled plugin config with a
  `200`. A `PUT` body that is a JSON object without an `enabled` key is
  rejected with `400` and nothing is mutated:
  `{"error":"PUT is a full replace: 'enabled' is required (openapi.yaml declares it required). Send the field explicitly."}`.
  `openapi.yaml` requires `enabled` on `PluginConfigReplace` (`PUT
  /plugins/config/{id}`) and on the stored `PluginConfig` response. `POST
  /plugins/config` uses `PluginConfigCreate`, which omits `enabled` from
  `required` so the server can default it to `true`.
- **An omitted `Proxy.plugins` preserves the stored associations.** Its default
  is the empty list, so an omitted key would detach every plugin association —
  including an authentication plugin — with a `200`. `PUT /proxies/{id}` is
  therefore presence-aware for this field, the same way `PUT
  /namespaces/{name}` is for its fields. Send `"plugins": []` explicitly to
  clear the associations; any present array replaces them wholesale.
- **`Upstream.targets` is required by the schema**, so a `PUT
  /upstreams/{id}` that omits it is already rejected with
  `400 Invalid body: ...`. `Upstream` has no field of this class and needs no
  special handling.

Every other field on these three resources replaces normally: a `GET`-modify-`PUT`
round trip is safe because the response serializes them, but a hand-authored or
templated partial body will reset anything it leaves out to the schema default.
The one exception is `labels`: an omitted key keeps the stored labels, and
`"labels": {}` clears them (see
[Resource labels](#resource-labels-and-application-attribution)).

A `PUT` that [repairs a stored resource](#repairing-a-stored-resource-that-cannot-be-decoded)
which can no longer be decoded keeps nothing that it omits. Send `labels`
explicitly in that case and, for a proxy, `plugins` too: an omitted `plugins`
then detaches every plugin config, including an authentication plugin.

A secret that the caller's own read masks is **not** an exception: a `PUT` that
omits the field clears the stored secret. Only sending the placeholder back is
refused, as described next.

### Masked secrets on write (redaction placeholders)

Non-admin reads withhold some stored values and put a redaction placeholder in
their place. For the roles that can write:

- **`operator` reads of upstreams** replace `service_discovery.consul.token`
  with `[REDACTED]`.
- **`operator` reads of proxies and upstreams** replace stored backend TLS
  private-key material with `[REDACTED]` (see
  [Backend TLS private keys in reads](#backend-tls-private-keys-in-reads)).
- **`operator` reads of plugin configs** use the redacted plugin-config
  projection described under [Plugin Configs](#plugin-configs): `[REDACTED]`
  for secrets, structural endpoint URLs retain markers for each stripped
  component (including `redacted@` userinfo when present), and Redis URLs
  retain `[REDACTED_QUERY]` and `[REDACTED_FRAGMENT]` markers when those
  components were stripped. A Redis URL with userinfo but no suffix projects
  as `redis://redacted@host:port/db`; one with a query projects as
  `redis://host:port/db?[REDACTED_QUERY]`.

`admin` reads of these resources are raw, and `operator` reads of proxies and
upstreams keep URL userinfo verbatim, so neither has anything to write back.

A `POST` or `PUT` of a proxy, upstream, or plugin config whose body carries one
of those placeholders at a field the caller's read projection masks is refused
with `400` and nothing is mutated (issue #5925). Without this check, an operator tool that
reads a resource, edits an unrelated field, and writes the body back would store
the literal placeholder as the secret. `If-Match` cannot catch it: the `ETag`
covers the full stored resource, so the masked body's tag still matches. The
error names each offending field by JSON pointer:

```json
{"error":"Upstream field(s) /service_discovery/consul/token carry the redaction placeholder that 'operator' reads return in place of the stored secret; writing it back would replace the secret with the placeholder. Send the real value, or remove the field only if you mean to clear it (PUT is a full replace and does not keep the stored value), or have an admin make the change"}
```

The check compares against the placeholder constants exactly: the string
`[REDACTED]`; a URL whose whole path is `/[REDACTED_PATH]`, whose whole query is
`[REDACTED_QUERY]`, or whose whole fragment is `[REDACTED_FRAGMENT]`; or a URL whose
username is `redacted` with no password. It looks only at fields the caller's
projection masks, so the same string in a field the read shows verbatim is
written as sent. One real value looks exactly like a placeholder: a URL whose
userinfo is the username `redacted` with no password, at a masked field. An
operator cannot write that value, but an admin can.

The exact string `[REDACTED]` is the exception: in a proxy, upstream, or
plugin config it is refused at **any** string field, not only at fields the
read masks. Stored TLS private-key material is withheld by its content
wherever it occurs (see
[Backend TLS private keys in reads](#backend-tls-private-keys-in-reads)), so a
masked key in a field with no TLS name looks, once echoed back, exactly like
`[REDACTED]` typed into an ordinary field. An operator cannot store the literal
string `[REDACTED]` in these resources; an admin can.

To change a resource that holds a masked secret, an operator must do one of these:

- **Send the real value.** A new token or header value is an ordinary write, so
  rotation by `PUT` works.
- **Remove the field, but only to clear the secret.** `PUT` stays a full
  replace. A body without `service_discovery.consul.token` stores no token, and
  a plugin config without the secret loses it, or fails validation if the
  plugin requires it. The stored secret is deliberately *not* kept for an
  omitted field. Keeping it would let an operator point the Consul `address` or
  a plugin endpoint at a host they control, and the gateway would then send
  that host a credential the operator cannot read.
- **Ask an `admin`**, whose raw read-modify-write round trip is unchanged.

These resources have no `PATCH`. `/batch`, `/restore` and API-spec writes are
`admin`-only and see raw values, so the check does not apply to them. Consumers
are also `admin`-only, and their credential projection has its own round-trip
rule: a `[REDACTED]` credential entry is restored from the stored entry (see
[Consumers](#consumers)).

### Backend TLS private keys in reads

Proxies and upstreams name TLS material in several places, and each accepts
inline PEM as well as a reference:

| Slot | Private-key field | Certificate / CA fields |
| --- | --- | --- |
| Proxy and Upstream top level | `backend_tls_client_key_path` | `backend_tls_client_cert_path`, `backend_tls_server_ca_cert_path` |
| Upstream `port_overrides.<port>.tls` (DestinationRule `portLevelSettings[].tls`) | `client_key_path` | `client_cert_path`, `server_ca_cert_path` |
| Upstream `subsets[].traffic_policy.tls` (DestinationRule subset `trafficPolicy.tls`) | `private_key` | `client_certificate`, `ca_certificates` |

Non-admin projections never return stored private-key material: `viewer` and
`operator` reads (single and list, from the database or a cached snapshot),
write responses to an `operator`, admin audit diffs, and `GET /config/export`
(as a fingerprint at the field's exact JSON pointer, for example
`/port_overrides/443/tls/client_key_path`) all withhold it. `admin` reads and
`/backup` stay raw.

- **Withheld.** In a private-key field, any value that is or may be inline
  material: PEM armour (`-----BEGIN`, in any case) anywhere in the value, or a
  line break or other control character, neither of which a path or typed URI
  contains. In a certificate or CA field, and in any other string of the
  resource, a value that carries a PEM private-key block (for example a
  certificate-plus-key bundle pasted into the certificate field). The field
  names are matched wherever they occur in the body, so a TLS slot nested
  somewhere new is covered the same way.
- **Visible.** References name the material without disclosing it and are
  returned verbatim: a filesystem path, `k8s://`, `vault://`, `aws://`,
  `azure://`, `gcp://`, `managed://`, `acme://`, `pkcs11://` and `system://`
  sources. Inline certificates and CA bundles are public and stay visible.

An `operator` write that echoes the `[REDACTED]` placeholder back in any of
these fields is refused with `400`, exactly as described above, and the stored
key is untouched. Because the certificate and key must be set together,
omitting the key does not clear it; send the real key (an inline PEM key or a
reference) with the change, or have an `admin` make it.

### Conditional writes (`ETag` / `If-Match`)

Because a `PUT` is a full replace, a client that submits an editor opened
before someone else's accepted change does not merely omit that change — it
reverts it. `GET /proxies/{id}`, `/upstreams/{id}`, `/consumers/{id}`, and
`/plugins/config/{id}` return a strong `ETag` (except to a token verified by
`FERRUM_ADMIN_JWT_VIEWER_SECRET`, which cannot write and must never hold a MAC
keyed by `FERRUM_ADMIN_JWT_SECRET`; GHSA-crqx-mp2f-v8c8); send it back as `If-Match` on
`PUT` or `DELETE` of the same resource and the write is refused with
`412 Precondition Failed` — writing nothing — unless the stored resource still
has the state validated by that tag. The validator covers complete stored
state, including credentials and associations, rather than the bytes of a
redacted or role-specific response.

```bash
ETAG=$(curl -si -H "Authorization: Bearer $TOKEN" \
  http://localhost:9000/proxies/orders | awk 'tolower($1)=="etag:"{print $2}' | tr -d '\r')
curl -X PUT -H "Authorization: Bearer $TOKEN" -H "If-Match: $ETAG" \
  -H 'Content-Type: application/json' -d @orders.json \
  http://localhost:9000/proxies/orders
# 200 if nobody changed the proxy since the GET; 412 if anyone did.
```

- **Atomic across every admin writer.** The comparison runs against the row
  the write path reads *after* acquiring the namespace config admission
  lease, and the write commits under that same lease. Every admin writer of
  these resources — CRUD, `/batch`, `/restore`, API-spec imports, consumer
  credential endpoints, namespace operations, and those same paths on another
  control-plane replica — takes the lease, so none can commit between the
  comparison and the write. A lease lost mid-write is handled by the existing
  late-write compensation, exactly as for every other admission invariant.
- **What the tag covers.** A keyed MAC over the full stored resource, bound to
  its kind, namespace, and id. It changes when any stored field changes,
  including fields redacted from the caller's view and plugin associations
  (which are compared order-independently). An ordinary consumer GET and the
  admin-only `GET /consumers/{id}/verification` issue the same tag for the same
  stored row; verification returns its complete stored credentials and tag
  together. Conditional backup row tags likewise validate the complete rows
  in that coherent snapshot. A tag from a redacted GET alone does not let the
  caller inspect hidden credentials. It is keyed by a subkey of
  `FERRUM_ADMIN_JWT_SECRET` so it cannot be used to test guesses of a redacted
  value; replicas sharing that secret issue identical tags, and rotating it
  invalidates outstanding tags (writes then return `412` until re-read).
- **Strict parsing for row writes.** `*` requires only that the resource exists;
  it must be the whole header, so `*` combined with anything else (`*, *`,
  `*,`, `,*`, or `*` beside a tag) is `400`.
  Comparison is strong, so a weak `W/"…"` tag never matches. A comma-separated list
  matches if any member does. A malformed or empty `If-Match` is `400`, never
  treated as absent. Row preconditions apply only to `PUT`/`DELETE` on the
  four resource routes above, to the consumer credential endpoints
  (`PUT`/`POST`/`DELETE /consumers/{id}/credentials/{cred_type}` and
  `DELETE /consumers/{id}/credentials/{cred_type}/{index}`), which take the
  Consumer's tag, and to the managed TLS record writes described in
  [Conditional managed TLS writes](#conditional-managed-tls-writes).
  `POST /restore` supports the separate namespace
  precondition described below. Opt-in deployment removal and spec replacement
  use the separate [deployment authority profile](deployment_mutations.md).
  `If-Match` on any other mutating route (including
  `POST` creates, `POST /api-specs`, `DELETE /api-specs/{id}` even with the
  `ETag` from `GET /api-specs/{id}`, `/batch`, and `/gateway-trust-bundles/{id}`,
  which keeps its own body `revision` contract) is `400` rather than applied
  unconditionally.
  When a well-formed row precondition is evaluated and the target resource
  (the Consumer, for the credential sub-routes, whose index is checked after
  the tag) does not exist, the response is still `404`. A route that does not evaluate the
  header (including all three `/api-specs` mutations, whose `PUT` accepts only
  the deployment profile) refuses it before any lookup, so a missing ID is
  `400` there, and the refusal also precedes the read-only `403`.
- **Namespace restore precondition.** `GET /backup?conditional=true` returns
  an `ETag` equal to `conditional.namespace_etag` for the complete coherent
  namespace state. Send that tag as `If-Match` to `POST /restore?confirm=true`
  on the same namespace. The store compares the expected snapshot and replaces
  the namespace in one transaction, including the lease checks; a stale tag
  returns `412` without replacement. Strong comparison and tag lists apply,
  but `*`, malformed and empty headers return `400`. A row tag cannot authorize
  this namespace replacement, and body `conditional` metadata alone does not
  make restore conditional. An unsupported topology returns `501`; unavailable
  authoritative state or admission lease returns `503`. A stored resource that
  cannot be decoded returns `500` with `failure_class: "data_integrity"` and is
  named, on the backup and on the restore; it is not compared, so this precedes
  `412`. The namespace registry record counts as a resource of type `namespace`
  here. See
  [Conditional snapshots and restore](admin_backup_restore.md#conditional-snapshots-and-restore).
- **After a `412`,** re-read the resource, or take another conditional namespace
  backup for restore, and reapply the intended edits to the current state.
  Resending the same body with the fresh tag
  would revert the change that caused the refusal.
- **Write responses carry no tag.** Re-read to obtain the tag for the accepted
  state. The cached-config `GET` fallback (`X-Data-Source: cached`) also
  carries none, because it may lag the database.
- **Unconditional writes are unchanged.** Omitting `If-Match` keeps today's
  last-writer-wins behavior, including unconditional restore.

### Plugin-config association precondition (`expected_proxy_ids`)

A plugin config's own `ETag` cannot fence its proxy associations: they live
on proxy rows, and `DELETE /plugins/config/{id}` (or a `proxy`/`global`
`PUT`) removes them. `PUT` and `DELETE` on `/plugins/config/{id}` therefore
**require** the `expected_proxy_ids` query parameter — a comma-separated
list of every proxy the caller expects to reference the config and accepts
the write detaching (a `proxy`-scoped PUT's kept `proxy_id` target may be
listed or omitted; send the parameter with an empty value to expect none).
Absent, repeated, or malformed is `400`. The gateway compares the set
against primary association state *now*, under the same namespace config
admission lease as `If-Match`; a referencing proxy outside the set refuses
the write with `412` naming it, and nothing is mutated. SQL and replica-set
MongoDB also recheck inside the backend write transaction, so a write delayed
past admission-lease loss cannot bypass the precondition. The association-only
read does not decode the plugin row, preserving DELETE repair of damaged rows.
Standalone MongoDB checks immediately before its mutation sequence; it cannot
provide multi-document atomicity without a replica set. Re-read the
namespace and retry with the current referencing set to accept detaching
those proxies. This is unconditional (forge-ops #569): there is no opt-out,
and older clients that omit the parameter now receive `400`.

## Dependency-fenced deployment recovery (#6010)

Use admin-only `GET /deployment-snapshot` for complete original spec metadata,
stored-document digests, one base64 copy of the stored spec bytes
(`api_spec_contents`), plugin and raw dependency evidence. Send its original
deployment token to
`DELETE /proxies/{id}?conditional=true&cleanup_orphaned_upstream=false` or
`PUT /api-specs/{id}?conditional=true`. These opt-in operations compare and
partially mutate inside one owner-fenced transaction on all four supported
stores (MongoDB requires a replica set). Stale evidence is `412`; invalid modes
or headers refuse without fallback. A stored resource of the namespace that
cannot be decoded is a `500` that names it in `deployment_error_details`, on the
snapshot and on both mutations; nothing is applied. Ordinary row deletion, spec replacement,
backup and restore profiles retain their supported behavior.

Only an acknowledgement with `durable: "committed"`, `live: "applied"` and
`recovery_cleanup_authorized: true` authorizes automatic journal removal.
Durable-only CP/unserved results explicitly return `false`. Preserve the original
encrypted journal after every refusal or uncertain outcome. See the
[consumer adoption guide](deployment_mutations.md) for exact evidence, query,
ownership, preservation and acknowledgement rules.

## Plugin Configs

`plugin_name` must be non-empty (whitespace-only names are rejected).
`scope: proxy` requires a non-empty, valid `proxy_id`, even when the plugin is
disabled. Global and proxy-group plugins do not require a proxy attachment.

```bash
# List available plugin types
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/plugins

# List plugin configs (first page)
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/plugins/config

# List only the plugin configs whose `proxy_id` equals `my-proxy` (paginated
# over the filtered set)
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:9000/plugins/config?proxy_id=my-proxy"

# Create plugin config
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "plugin_name": "rate_limiting",
    "config": {"limit_by": "ip", "limits": [{"scope": "default", "requests_per_minute": 60}]},
    "scope": "global",
    "enabled": true
  }' \
  http://localhost:9000/plugins/config
```

`GET /plugins/config` accepts an optional `proxy_id` query parameter that
narrows the list to configs whose `proxy_id` field matches exactly (the
proxy-scoped association). The pagination envelope is unchanged, and
`pagination.total` counts the filtered set, so a caller paging one proxy's
configs never has to page the whole namespace and filter client-side. The
value follows the same identifier rules as every other resource id and returns
`400` when invalid. An unknown `proxy_id` (one no config targets) returns an
empty page, not `404`, matching every other empty list. The filter is enforced
in every backend (SQL, MongoDB, and the in-memory/file path) and respects the
caller's namespace and role exactly as the unfiltered list does.

### Proxy-scoped configs attach the proxy association

A proxy-scoped plugin applies only when the target proxy lists it in `plugins`;
`proxy_id` alone never attaches it (see `docs/plugins.md` → Scope). In
**database mode** the Admin API keeps the two surfaces in step, atomically:

| Write | Effect on `proxies[].plugins` |
| --- | --- |
| `POST /plugins/config` with `scope: "proxy"`, `proxy_id: P` | appends `{"plugin_config_id": "<id>"}` to `P` (idempotent) |
| `PUT /plugins/config/{id}` moving `proxy_id` from `P1` to `P2` | removes it from `P1`, adds it to `P2` |
| `PUT /plugins/config/{id}` changing `scope` to `global` | removes the stale association |
| `DELETE /plugins/config/{id}` | removes it from every proxy that lists it |
| `POST /batch` or `POST /restore` containing a `scope: "proxy"`, `proxy_id: P` config | appends it to `P` (idempotent) with the config's own write, on SQL and MongoDB alike |

The plugin-config row and the association commit in one transaction, and every
touched proxy is republished by the next poll / control-plane broadcast. The
single-resource routes also advance the touched proxy's `updated_at`; the
`/batch` and `/restore` paths leave it unchanged. Those paths reject a `proxy_id`
that does not exist in the namespace with `400` before anything is written. `GET /proxies/{id}` is therefore authoritative: a
`201` from `POST /plugins/config` means *attached*, not merely created. A
`proxy_id` that does not exist in the request's namespace is rejected with
`400 {"error":"proxy_id '<P>' does not exist in namespace '<ns>'"}` and nothing
is persisted, as before.

Plugin and proxy writes validate their complete prospective plugin composition
before persistence. Invalid CORS/mesh-dispatch ordering, exclusive-instance
conflicts, metric-tag plan budgets and global registry ownership return `400`;
the rejected plugin row and association are not committed. File/DB/CP admission
and runtime cache publication use the same checks. See
[Composition admission](plugins.md#composition-admission).

`scope: "proxy_group"` associations are unaffected — they are operator-managed
through `PUT /proxies/{id}` and stay valid for any proxy in the namespace. File
mode is unchanged: the configuration file's association arrays are the only
attachment surface there.

Disabled plugin configs are stored without plugin-specific construction, so operators can stage configuration before runtime-only prerequisites are present. For example, `basic_auth` may be created or imported with `enabled: false` before `FERRUM_BASIC_AUTH_HMAC_SECRET` is provisioned. Enabling the config performs normal construction and fails closed unless the secret is present and at least 32 bytes. The shared OpenAPI wrapper matches that admission: plugin-specific `config` schemas apply only while `enabled` is true (or omitted on `POST`, which defaults to true), and plugins whose constructors accept JSON `null` (`stdout_logging`, `prometheus_metrics`, `mtls_auth`, `compression`) document `config` as `[object, null]`. An omitted `config` is stored and validated as the empty object `{}` (the documented default), not as `null`; an explicit `null` is kept as sent. Plugins whose schema declares `config` required while enabled — those for which `{}` is not a valid config (for example `cors`, `graphql`, `request_transformer`) and those where `{}` has a consequential meaning (an empty `request_termination` config answers every request with `503`; an empty `mesh_outbound_registry` admits no egress destination) — keep refusing an omitted `config` instead of defaulting it.

Global-scope requirements for `transaction_log_schema` and `prometheus_metrics` still apply while disabled.

Plugin-config reads by `viewer` and `operator` roles use the same redacted projection stored in admin audit diffs; `admin` reads remain raw. The projection covers the plugin `config` and its resource-level execution `trigger`. An `operator` write that sends one of the projection's placeholders back at a masked field is refused with `400`; see [Masked secrets on write](#masked-secrets-on-write-redaction-placeholders).

That projection is driven by a **schema-aware sensitivity contract** (`src/admin/plugin_config_projection.rs`), not by field-name guessing. Every built-in plugin has an entry declaring which config paths carry credentials, and a CI parity test fails if a new built-in ships without one. Four layers run in order, and each can only add redaction:

1. **Schema rules** — exact per-plugin paths, with `*` wildcards for arbitrary maps and arrays and case/delimiter-insensitive segment matching that also equates compact spellings (`customHeaders`, `custom-headers`, `custom.headers`, `custom_headers`, and `customheaders` are one path). Rules classify a value as a wholesale secret, a structural endpoint URL, a Redis URL, or a librdkafka producer-property map.
2. **Name heuristics** — the historical substring matcher (`api_key`, `client_secret`, `private_key`, `*_integrity_key`, `*function_key*`, `webhook`, plus the shared log-redaction key list). It is a floor beneath the built-in schemas; a custom plugin, which has no schema, has every scalar leaf withheld instead (see below).
3. **Structural URL sweep** — any remaining string anywhere in the config that parses as a URL carrying userinfo has that userinfo replaced by `redacted`, so `https://user:pass@host/x` cannot survive a projection even on a path no rule names.
4. **TLS-material sweep** — the same classification as [Backend TLS private keys in reads](#backend-tls-private-keys-in-reads), applied to the whole config: a string carrying a PEM private-key block is withheld wherever it occurs, and a field named as a TLS private-key, certificate, or CA source (`client_key_path`, `client_cert_path`, `server_ca_cert_path`, `backend_tls_*`, `private_key`, `client_certificate`, `ca_certificates`) is classified exactly as in a Proxy or Upstream, which also covers the `mesh_route_dispatch` route-local `destination.backend_tls` and the Proxy / Upstream objects a `mesh_authz` `mesh_slice` embeds.

A structurally projected endpoint URL keeps `scheme://host[:port]`, replaces userinfo with `redacted@` when present, and emits `[REDACTED_PATH]`, `[REDACTED_QUERY]`, and `[REDACTED_FRAGMENT]` markers for the components that were present. A value that does not parse as a URL, or that has no host, fails closed to `[REDACTED]`. A plugin `config` that is not an object (and not `null`) is replaced wholesale — no built-in accepts a scalar or array config, so its interior cannot be classified. Explicit JSON `null` values on sensitive fields stay `null` (they disclose nothing) rather than becoming `[REDACTED]`.

Fields covered by the schema include:

| Plugin | Paths | Projection |
|---|---|---|
| `serverless_function` | `function_url`, `aws_endpoint_url` | structural URL |
| `serverless_function` | `azure_function_key` | `[REDACTED]` (sent verbatim as `x-functions-key`) |
| `http_logging`, `loki_logging`, `ws_logging` | `endpoint_url` | structural URL |
| `http_logging`, `loki_logging`, `ws_logging` | `custom_headers.*` | `[REDACTED]` |
| `loki_logging` | `authorization_header` | `[REDACTED]` |
| `otel_tracing` | `endpoint` | structural URL |
| `otel_tracing` | `authorization`, `headers.*` | `[REDACTED]` |
| `opa`, `ai_transcript_audit` | `headers.*`, `custom_headers.*` | `[REDACTED]` |
| `opa` | `opa_host` | structural URL (a base path is kept in every decision URL; `policy_path` stays visible) |
| `request_mirror`, `mesh_route_dispatch` | `mirror_path`, `rules.*.rewrite.uri` | `[REDACTED]` unless empty or `/`: an outbound destination path configured apart from its host and port is treated like an endpoint URL's path (the host, port, protocol, and `rewrite.authority` stay visible; the client-facing `redirect.uri` is not outbound and stays visible) |
| `ai_transcript_audit` | `sink.endpoint_url` | structural URL |
| `ai_transcript_audit` | `sink.custom_headers.*` | `[REDACTED]` |
| `api_chargeback_sink` | `clickhouse.insert_query_params.*` | `[REDACTED]` (credential-*named* keys are already rejected at admission; the values stay arbitrary) |
| `proxy_alerts` | `channels.*.url`, `channels.*.api_url` | structural URL (`channels.*.webhook_url` is caught wholesale by the name heuristic and projects as `[REDACTED]`) |
| `proxy_alerts` | `channels.*.routing_key`, `channels.*.api_key`, `channels.*.headers.*`, `channels.*.body_template` | `[REDACTED]` |
| `request_transformer` | `rules.*.value` | `[REDACTED]` (header, query and body values are written into the upstream request and may carry a backend credential; `operation`, `target` and `new_key` stay visible, while `key` is already masked by the name heuristic) |
| `mesh_route_dispatch` | `rules.*.request_transform.*.value` | `[REDACTED]` (same reason as `request_transformer`) |
| `mesh_route_dispatch` | `rules.*.match.headers.*`, `rules.*.match.without_headers.*`, `rules.*.match.query_params.*` | `[REDACTED]` for a bare-string operand; an `{exact\|prefix\|regex}` operand keeps its match kind and masks the value |
| `mesh_authz` | `rules.*.to.*.headers.*`, `rules.*.when.*.values`, `rules.*.when.*.not_values` of every policy in `mesh_policies`, `mesh_slice.mesh_policies` and `mesh_slice.node_waypoint_capture_mesh_policies` | `[REDACTED]` per entry, so the lists keep their length (every condition value is withheld, because the condition `key` decides whether it is a header value) |
| `mesh_authz` | `mesh_slice.ext_authz_providers.*.include_additional_headers_in_check.*.value`, `mesh_slice.ext_authz_providers.*.path_prefix`, `mesh_slice.proxy_configs.*.environment.*`, `mesh_slice.extension_configs.*.value` | `[REDACTED]` (the provider's `name`, `service`, and `port` stay visible) |
| `mesh_authz` | the TLS key, certificate, and CA sources of every `mesh_slice.virtual_service_l4_proxies.*` / `virtual_service_l4_upstreams.*` object (`backend_tls_*`, `port_overrides.*.tls.*`, `subsets.*.traffic_policy.tls.*`) | TLS-material sweep: inline key material, or a certificate-plus-key bundle in a certificate or CA field, is `[REDACTED]`; references and certificate-only PEM stay visible |
| `mesh_authz` | `mesh_slice.telemetry_resources.*.config.tracing.providers.*.config.{url,agent_url,collector_url,endpoint}`, `mesh_slice.request_authentications.*.jwt_rules.*.jwks_uri`, `mesh_slice.multi_cluster.federation_endpoint`, `mesh_slice.multi_cluster.remote_clusters.*.{control_plane_url,federation_endpoint}` | structural URL |
| every plugin (resource-level `trigger`, a sibling of `config`) | `header` / `query` / `cookie` `value.exact[*]`, `value.prefix[*]`, `value.regex` anywhere in the `all` / `any` / `not` tree | `[REDACTED]` (field names, `presence`, `multi_value`, `case_insensitive`, match kinds, and the other predicates stay visible; a shape the trigger schema does not define is withheld wholesale) |
| `request_termination` | `trigger.header_value` | `[REDACTED]` (`trigger.header` stays visible) |
| `mesh_route_dispatch`, `udp_logging` | `rules.*.destination.backend_tls.client_key_path` (TLS-material sweep), `dtls_key_path` | `[REDACTED]` when the value is or may be inline key material; a path or `k8s://` / `vault://` / `managed://` reference stays visible |
| `mesh_route_dispatch`, `udp_logging`, `soap_ws_security`, `mtls_auth` | `rules.*.destination.backend_tls.{client_cert_path,server_ca_cert_path}` (TLS-material sweep), `dtls_cert_path`, `dtls_ca_cert_path`, `x509_signature.trusted_certs.*`, `saml.trusted_signing_certs.*`, `allowed_issuers.*.ca_certificate_pem` | `[REDACTED]` only when the value carries a PEM private-key block (a certificate-plus-key bundle); certificate-only PEM and references stay visible |
| `transaction_debugger` | `capture_request_header_value` | `[REDACTED]` (`capture_request_header` stays visible) |
| `ai_semantic_firewall` | `privacy.snippet_hash_salt` | `[REDACTED]` |
| `kafka_logging` | `producer_config.*` | `[REDACTED]` unless the property is on the safe-tuning allow-list |
| `jwks_auth`, `oauth2_introspection`, `oidc_relying_party` | `providers.*.{discovery_url,jwks_uri,introspection_endpoint,userinfo_endpoint,end_session_endpoint}` | structural URL |
| `oidc_relying_party` | `providers.*.{token_endpoint,authorization_endpoint}` | `[REDACTED]` after structural projection because the additive name heuristic treats `token` and `authorization` as sensitive |
| `mcp_gateway` | `servers.*.upstream_url` | structural URL |
| `mcp_gateway` | `servers.*.headers.*` | `[REDACTED]` |
| `ai_tool_governor` | `approval.headers.*` | `[REDACTED]` |
| `openapi_validator` | `bypass.header_present.*` | `[REDACTED]` (shared secrets that skip validation) |
| `waf` | `global_exemptions.header_present.*` | `[REDACTED]` (shared secrets that suppress every rule) |
| `waf` | `custom_rules.*.conditions.headers.*`, `rule_overrides.*.conditions.headers.*` | `[REDACTED]` (a `null` presence-only condition stays `null`) |
| `ldap_auth`, `spec_expose`, `api_chargeback_sink`, `ai_*` provider endpoints | discovery/base/endpoint URLs | structural URL |
| `workload_metrics` | `tracing_provider.config.{url,agent_url,collector_url,endpoint}` and the corresponding `tracing_providers.*` paths | structural URL |

Header **values** are secret by default wherever a plugin accepts an arbitrary header map, because vendor authentication header names (`x-honeycomb-team`, `dd-api-key`, `lightstep-access-token`) match no substring pattern. Header **names** stay visible as routing diagnostics. Configuration keys that hold header *name lists* rather than values (`expose_headers`, `claim_headers`, `vary_by_headers`, `forward_headers`, `redact_headers`, …) are deliberately not redacted — distinguishing them from value maps is exactly what the schema exists to do.

A custom plugin (a plugin name with no built-in schema entry) cannot be classified: the projection cannot tell which of its values are credentials, whether a header map under an unexpected key, a list of name/value pairs, or a numeric account id. Its config therefore fails closed. `viewer` and `operator` reads, audit diffs, and the configuration export withhold **every scalar leaf** (string, number, and boolean), showing `[REDACTED]` (a fingerprint in the export). Object keys, array shapes, and `null` values stay visible, so the structure is still readable. Because keys stay visible, a custom plugin must not put a secret in an object key (for example a map keyed by token); only values are withheld. An `operator` write that echoes those placeholders is refused like any other masked secret. To change a custom plugin's config, an operator must send real values, or an `admin` must make the change. `admin` reads stay raw. Built-ins keep their declared projection.

`kafka_logging.producer_config` is an open escape hatch forwarded verbatim to librdkafka, several of whose properties are marked sensitive upstream (`ssl.key.pem`, `ssl.key.password`, `ssl.keystore.password`, `sasl.password`, `sasl.oauthbearer.config`, …). The projection therefore allow-lists the known non-credential tuning properties and redacts everything else, so a newly added upstream sensitive property is redacted by default. Separately, `producer_config` values carrying inline PEM private-key material are **rejected at admission** — use the top-level `ssl_key_location` field or an external secret reference. The rejection message names only the property, never the rejected material.

`GET /backup` remains `admin`-only and intentionally exports raw configuration: backups must stay restorable.

For Redis-backed plugins (`rate_limiting`, `ai_rate_limiter`, `ws_rate_limiting`, `udp_rate_limiting`, `request_deduplication`, `graphql`, `grpc_method_router`, `ai_semantic_cache`, and the shared replay caches of `jwks_auth`, `hmac_auth`, and `soap_ws_security`) the same projection covers two more secrets. `redis_integrity_key` — the HMAC-SHA256 secret that authenticates `ai_semantic_cache` Redis envelopes — is replaced wholesale by `[REDACTED]`, as is any other key whose normalized (delimiter-stripped lowercase) name contains `integritykey` (so `redis_integrity_key`, `redisIntegrityKey`, and `redisintegritykey` match); disclosure would let a reader forge an envelope the gateway replays as a cache hit. `redis_url` (including delimiter-stripped forms such as `redisUrl`, `redis-url`, and `redisurl`) is *not* wholesale-redacted, because its scheme, host, port, and database number are the diagnostics an operator needs: userinfo is replaced and stripped query/fragment components get `[REDACTED_QUERY]` and `[REDACTED_FRAGMENT]` markers. For example, `redis://user:pass@cache.internal:6379/3?token=secret#private` projects as `redis://redacted@cache.internal:6379/3?[REDACTED_QUERY]#[REDACTED_FRAGMENT]`, while a query-free URL with userinfo projects as `redis://redacted@cache.internal:6379/3`. A `redis_url` value that cannot be parsed as a URL, or that uses any scheme other than `redis`/`rediss`, fails closed to `[REDACTED]`. The separate `redis_password` field is already covered by the existing password matcher; `redis_username` is not secret material and stays visible. Because full `admin` reads stay raw, rotating either secret by read-modify-write still works.

## Upstreams

`targets` is required, and must contain at least one target unless a
`service_discovery` source is configured; discovery-only upstreams send
`targets: []`. Each target requires a non-empty `host`, a port in 1–65535, and
a weight in 1–65535 (default 1). At most 1000 static targets are accepted.
Omit `subsets` or send null when none are configured; `subsets: []` is rejected,
and at most 100 subsets are accepted. A supplied `backend_tls_sni` must be a
non-empty exact DNS name. Sticky-cookie `path` must be non-empty and start with
`/`; a supplied `domain` must be a non-empty ASCII domain name.

```bash
# List upstreams (first page)
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/upstreams

# Create an upstream (load-balanced backend group)
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "my-backend-pool",
    "targets": [
      {"host": "backend1.example.com", "port": 8080, "weight": 5},
      {"host": "backend2.example.com", "port": 8080, "weight": 3}
    ],
    "algorithm": "weighted_round_robin",
    "health_checks": {
      "active": {
        "http_path": "/health",
        "interval_seconds": 10,
        "healthy_threshold": 3,
        "unhealthy_threshold": 3
      }
    }
  }' \
  http://localhost:9000/upstreams

# Get an upstream
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/upstreams/{upstream_id}

# Update an upstream
curl -X PUT -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "my-backend-pool",
    "targets": [
      {"host": "backend1.example.com", "port": 8080, "weight": 5},
      {"host": "backend3.example.com", "port": 8080, "weight": 2}
    ],
    "algorithm": "round_robin"
  }' \
  http://localhost:9000/upstreams/{upstream_id}

# Delete an upstream
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://localhost:9000/upstreams/{upstream_id}
```

`DELETE /upstreams/{id}` returns **409 Conflict** with
`{"error":"Upstream is referenced by one or more proxies and cannot be deleted"}`
when any proxy still has that `upstream_id`. The upstream and referencing
proxies are left unchanged. A `mesh_route_dispatch` plugin config that still
names the upstream likewise returns 409 with
`{"error":"Upstream is referenced by a mesh_route_dispatch plugin_config and cannot be deleted"}`.

This is the opposite of `DELETE /proxies/{id}`, which orphan-cleans a
last-referenced **hand-owned** upstream by default. To keep that upstream when
deleting the last referencing proxy, pass `cleanup_orphaned_upstream=false` on
the proxy delete. See the [Proxies](#proxies) section.

Supported algorithms: `round_robin`, `weighted_round_robin`, `least_connections`, `least_latency`, `consistent_hashing`, `random`, `passthrough`.

To use an upstream with a proxy, set the proxy's `upstream_id` field. When set, the upstream's targets supply the dial address and `backend_host`/`backend_port` may be omitted (they are ignored if sent). Each target may also specify an optional `path` field which overrides the proxy's `backend_path` when that target is selected.

## Gateway Trust Bundles

Namespace-keyed gateway/mesh trust roots that the control plane distributes to
its data planes through the ConfigSync `trust_bundles_json` side channel.
The resource is a **singleton per namespace** and is selected by
`X-Ferrum-Namespace` like every other namespace-scoped surface — when
`FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM=true`, the token's `ns` claim must
authorize that namespace.

Reads require the `operator` role; writes require `admin`, because a write here
changes which peer identities the whole fleet will accept. There is no
cached-config read fallback: if the database is unreachable these endpoints
report the outage rather than answering from a possibly-stale snapshot.

```bash
# Read the namespace's trust bundle (list returns 0 or 1 items)
curl -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: production" \
  http://localhost:9000/gateway-trust-bundles

# Create it
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: production" -H "Content-Type: application/json" \
  -d '{
        "id": "production",
        "trust_domain": "cluster.local",
        "bundle": {
          "local": {
            "trust_domain": "cluster.local",
            "x509_authorities": ["<base64 DER root>"]
          }
        }
      }' \
  http://localhost:9000/gateway-trust-bundles

# Rotate: add the new root alongside the old one, echoing the revision you read
curl -X PUT -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: production" -H "Content-Type: application/json" \
  -d '{
        "trust_domain": "cluster.local",
        "revision": 3,
        "bundle": {
          "local": {
            "trust_domain": "cluster.local",
            "x509_authorities": ["<base64 old root>", "<base64 new root>"]
          }
        }
      }' \
  http://localhost:9000/gateway-trust-bundles/production

# Revoke (explicit clear — data planes withdraw the roots)
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: production" \
  http://localhost:9000/gateway-trust-bundles/production

# Load / convergence status (material-free)
curl -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: production" \
  http://localhost:9000/gateway-trust/status
```

**Optimistic concurrency.** `PUT` treats the request body's `revision` as the
expected *current* revision. A mismatch returns `409` with `expected_revision`
and `current_revision` and writes nothing, so a rotation from a second admin
replica cannot be silently overwritten. Omit `revision` (or send `0`) to skip
the check. The store assigns the next revision itself, and the successful
`POST`/`PUT` response body carries that assigned revision — the same value a
following `GET` returns — rather than echoing what the request sent.

Revisions come from the backend's durable config-change sequence, not from a
per-record counter that restarts at 1. That is what makes the check safe across
a `DELETE` + re-`POST`: the delete advances the sequence too, so a recreated
record is always strictly newer than the incarnation it replaced. A client that
read the old record and later `PUT`s with the revision it saw gets `409` (or
`404` if the record is simply gone) instead of overwriting trust material it
never read.

**Singleton.** A `POST` into a namespace that already holds a record returns
`409`. Rotate with `PUT`, or `DELETE` first.

**Validation.** `trust_domain` must equal `bundle.local.trust_domain`; every
`x509_authorities` entry must be valid base64 *and* parse as an X.509
certificate; every JWT authority needs a unique non-empty `key_id` and a
`public_key_pem` the JWT-SVID validator can actually use — either an SPKI
`PUBLIC KEY` PEM or a SPIFFE-federation JWK object, each proved by running the
real parser; duplicate trust domains across `local` + `federated` are
rejected. Material is bounded (16 X.509 and 16 JWT authorities per bundle, 256
federated bundles, 16 KiB per authority, 512 KiB encoded). The federated-bundle
count is the same maximum mesh multi-cluster already accepts
(`MAX_MESH_REMOTE_CLUSTERS`), so a documented remote-cluster inventory is always
*representable*; the 512 KiB encoded ceiling is the binding resource bound and is
what a full inventory is measured against. See
[cp_dp_mode.md](cp_dp_mode.md#how-the-trust-bounds-compose) for how the three
bound families compose. A rejected candidate
never replaces the live generation, and the error names field, index, and size
only — never the material.

**Rotation and revocation.** An added root overlaps for rollout: keep both
entries in `x509_authorities` until every workload presents a certificate from
the new root, then `PUT` again with only the new one. A removed root stops being
accepted on the next control-plane poll cycle
(`FERRUM_DB_POLL_INTERVAL`, default 30s), which is the bounded schedule — no
restart, and certificate/key generations are never mixed because the resources
and the trust side channel publish from one snapshot.

**Status payload.** `GET /gateway-trust/status` returns the trust domain,
authority counts, this namespace's **live published** revision, timestamps, a bounded
failure-reason enum (`none`, `invalid_material`, `undecodable`,
`ambiguous_authority`), and a `generation` digest — a stable configuration
identity for the namespace's trust state that two control-plane replicas
reconstruct identically and that changes on every rotation or revocation. It
also returns label-free process counters
(`published_generations_total`, `load_rejections_total`,
`ambiguous_authority_total`, `last_published_unix_seconds`), which count
generations that reached the live-configuration swap rather than candidates
that merely loaded. There is no process-wide revision: revisions are per
namespace. The payload never returns PEM/DER/JWKS bytes, key ids, or
secret/provider URIs. `configured` and `bundle` describe the generation that
actually reached that swap, not the newest database row: a freshly committed
candidate remains absent/at the prior revision until the poller validates and
publishes it, and a rejected candidate never replaces the reported
last-known-good generation. Use the CRUD endpoints to inspect persisted
candidate state.

See [CP/DP mode](cp_dp_mode.md#the-gateway_trust_bundles-resource-issue-3727)
for the storage shape, propagation semantics, precedence rule, and metrics.

## Backup & Restore

```bash
# Full backup — exports all proxies, consumers, plugins, upstreams (unredacted)
curl -H "Authorization: Bearer $TOKEN" \
  http://localhost:9000/backup > ferrum-backup.json

# Partial backup — only proxies and upstreams
# (percent-encoded commas and keys decode to the same filter)
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:9000/backup?resources=proxies,upstreams" > partial-backup.json

# Restore from backup (replaces config after taking a recovery snapshot)
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d @ferrum-backup.json \
  "http://localhost:9000/restore?confirm=true"
```

The backup output can be passed unchanged to `POST /batch` (additive) or `POST /restore` (full replacement); batch takes at most 1 MiB and refuses a backup that holds an `openapi_validator` plugin config together with its proxy (see [Additive import](admin_backup_restore.md#additive-import-and-openapi_validator)). Backup resources always include `id`s; restore requires them, while batch generates them if a caller strips them. [admin_backup_restore.md](admin_backup_restore.md) is the full reference; in summary:

- **Backup is audited unconditionally**, independent of `FERRUM_ADMIN_AUDIT_ENABLED`; if no audit sink accepts the success record, the export returns `503` with no attachment. See [Audit Log](#audit-log).
- **Strict `resources` filter.** A malformed `resources` parameter (key-only, repeated, or not strictly percent-decodable) and unknown filter tokens fail closed with `400`. Inside the one `resources=` value, empty segments and a token listed twice are ignored, so `resources=proxies,proxies` and `resources=proxies,` select the same classes as `resources=proxies`; neither can widen the export.
- **Closed restore envelope.** `POST /restore` rejects unknown top-level keys with `400` before anything is deleted.
- **Validate, snapshot, then replace.** Restore validates the payload and snapshots the current namespace under a persistent namespace guard before the destructive clear; if the snapshot cannot be taken it aborts before deleting anything. It answers `503` when the database is unavailable, and `500` with `failure_class: "data_integrity"` when a stored resource cannot be decoded; that `500` names the resource in `restore_error_details` (`resource_type`, and `resource_id` when it is known). This is the same with and without `If-Match`. `GET /backup?conditional=true` answers the same two statuses and names the resource in `backup_error_details`.

Destructive-restore exceptions to know: restoring a backup without an `api_specs` section into a namespace that still holds specs requires `?confirm_api_spec_deletion=true`, an unconditional restore on MongoDB without `FERRUM_MONGO_REPLICA_SET` requires `?confirm_non_atomic=true` (it cannot be committed atomically, so routes may briefly be served without their plugins), and an **absent** `gateway_trust_bundles` array leaves trust untouched while a **present** one (including an empty one, which revokes) is authoritative. A full export carries the namespace's registry row (`namespace_registry`), which restore writes back only into the namespace it came from ([details](admin_backup_restore.md#the-namespace-registry-row-is-part-of-a-full-backup)); stored API-spec documents go through the same extension admission a spec submit runs; `ferrum-edge validate --backup <file>` runs the same payload admission offline ([details](admin_backup_restore.md#checking-a-backup-offline--ferrum-edge-validate---backup)); and [MongoDB restore refuses malformed split identities](admin_backup_restore.md#mongodb-restore-refuses-malformed-split-identities).

### Read-only configuration export (`GET /config/export`)

`GET /backup` is `admin`-only because it releases raw credentials.
`GET /config/export` returns the namespace's proxies, consumers, plugin configs,
and upstreams for **any** authenticated role, including viewer-secret tokens.
It uses the same authoritative load as `/backup`, but every credential is
replaced by a keyed fingerprint. Drift detection can tell *that* a credential
changed without ever seeing it.

```bash
curl -H "Authorization: Bearer $VIEWER_TOKEN" \
  -H "X-Ferrum-Namespace: prod" \
  -D - http://localhost:9000/config/export
```

- **What is fingerprinted.** The export does not decide on its own which
  fields are sensitive. It runs the same projections that ordinary viewer
  reads use, and puts a fingerprint wherever those would put `[REDACTED]` or a
  masked URL:
  - Consumer `keyauth` `key` and `jwt`/`hmac_auth` `secret` get one fingerprint
    per entry.
  - In plugin configs, fingerprints replace secrets and credential-bearing
    URLs, including URLs whose path or query would otherwise be masked.
  - Upstream `service_discovery.consul.token` gets a fingerprint, as does
    stored backend TLS private-key material in a Proxy or Upstream (see
    [Backend TLS private keys in reads](#backend-tls-private-keys-in-reads));
    key references stay verbatim. Any URL carrying userinfo anywhere in a
    Proxy or Upstream (a Consul `address`, for example) is fingerprinted.
    `viewer` reads and audit diffs strip that userinfo to `redacted@` as well.
    `operator` and `admin` reads of proxies and upstreams keep it verbatim:
    both roles write those resources, and a GET-then-PUT must not replace
    stored userinfo with `redacted@`.

  A value the viewer projection shows is shown verbatim.
- **Hidden credential types.** Ordinary Consumer reads omit `basicauth` and
  unknown/custom credential types entirely, and so does the export's
  `credentials` map. Instead, every exported consumer carries
  `hidden_credentials_fingerprint`, one fingerprint over those omitted types.
  It is present even when a consumer has none, so it shows that hidden
  credentials changed without revealing whether any exist.
- **Fingerprint format.** `hmac-sha256:<64 lowercase hex>`, computed as
  HMAC-SHA-256 under a subkey derived from
  `FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET`
  (`HMAC-SHA-256(secret, "ferrum-edge/admin-config-export-fingerprint/v1")`).
  - The subkey is never derived from the viewer secret, so the reader cannot
    compute or dictionary-test a fingerprint.
  - It is never derived from `FERRUM_ADMIN_JWT_SECRET` either
    (GHSA-crqx-mp2f-v8c8). `fingerprint_key_id` and the fingerprint of an
    empty hidden-credential map are MACs over inputs every reader knows; keyed
    by the primary secret they would let a viewer-key holder test offline
    guesses of the secret that mints `admin` tokens. The fingerprint secret
    must be at least 32 characters and differ from `FERRUM_ADMIN_JWT_SECRET`,
    `FERRUM_ADMIN_JWT_VIEWER_SECRET`, and `FERRUM_CP_DP_GRPC_JWT_SECRET`.
  - The MAC input binds the resource kind, namespace, id, and the field's JSON
    pointer (for example `/credentials/keyauth/0/key` or
    `/config/headers/x-api-key`) to a key-sorted canonical JSON of the stored
    value.
  - Equal secrets in two fields, or on two resources, therefore fingerprint
    differently.
  - Each JSON pointer is fingerprinted once, even when more than one
    projection rule matches it (a schema rule and the name heuristic). A
    fingerprint of an ancestor, such as a whole value that fails closed, may
    still cover fingerprints of its children.
  - A legacy single-object credential is emitted as a one-element array, and
    its pointer uses index `0` (for example `/credentials/keyauth/0/key`), so
    the pointer always names the emitted position.
- **Stable.** An unchanged credential fingerprints identically across calls and
  across replicas that share `FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET`.
  Rotating that secret changes every fingerprint and
  `redaction.fingerprint_key_id`. Two caveats:
  - Without `FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET`, in any mode, the
    key is random per process, so fingerprints change on every restart and
    differ between replicas. Set it on every replica whose exports a drift
    tool compares.
  - A CP and a DP (or any two replicas) whose fingerprint secrets differ never
    produce comparable fingerprints.
- **Residual oracle.** A principal that can *write* a field (an operator for
  plugin configs, upstreams, and proxies; an admin for consumers) can confirm
  a guess of that field's previous value by writing the guess and comparing
  the new fingerprint with the old one. That needs write access to the exact
  field, which already allows replacing the secret, and it destroys the stored
  value.
- **Byte-stable.** Collections are sorted by `id`, proxy plugin associations
  by config id, and object keys are sorted. The document carries no timestamp,
  so two exports of unchanged configuration under one key are byte-identical.
  `api_spec_id` ownership tags are stripped so a cached fallback compares equal
  to a database read.
- **Data source.** Like `/backup`, the export falls back to the cached
  configuration when the database is unavailable and says so with
  `X-Data-Source: cached`. It returns `503` when there is neither.
- **Concurrency limits.** Each process bounds export work so parallel exports
  cannot tie up the admin plane:
  - At most one export loads from the database at a time. A concurrent export
    does not wait for it: it serves the labelled cached snapshot
    (`X-Data-Source: cached`), exactly as on a database error. When there is
    no cached snapshot yet, it gets `503` with `Retry-After: 1` instead.
  - At most four exports are in flight at a time, from either source. The
    document is built and serialized on the blocking pool, not on an async
    admin worker. A request that cannot start within 5 seconds gets `503`
    with `Retry-After: 1`.
- **Scope.** The export is namespace-scoped through `X-Ferrum-Namespace`. A
  present `ns` claim must authorize the namespace (`403` otherwise), even with
  `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM` off. API-spec documents (Admin-gated)
  and gateway trust bundles (Operator-gated) are not included.
- **Not a backup.** The document cannot be restored and is not accepted by
  `POST /restore`. It needs a valid admin JWT; a metrics bearer token or a
  metrics CIDR allowlist does not grant it. It is a read, so it writes no audit
  record, but each export logs one INFO line with the actor, `key_tier`,
  namespace, data source, and size, and no configuration content.

## Audit Log

When `FERRUM_ADMIN_AUDIT_ENABLED=true`, an audited admin mutation is made durable **before it runs**, not after it commits. `POST /batch` is all-or-nothing, so it emits exactly one `batch_create` event when its graph commits and none when it does not. Restore attempts that reach the delete/import phase normally emit a `restore` event; failed attempts record whether rollback completed or was incomplete. A request that ends without an event of its own normally leaves an `admin_mutation` event instead (see [Requests that did not complete](#requests-that-did-not-complete), which also lists exceptions). Each event includes an ID, timestamp, actor (`sub` claim, or `viewer-key:<sub>` for a token verified by `FERRUM_ADMIN_JWT_VIEWER_SECRET`), action, resource type, resource ID, namespace, outcome, and a JSON `diff` object with redacted consumer credentials and sensitive plugin configuration. The `namespace` field is the authorization-scoping key `GET /audit` filters on. Namespace-scoped mutations (after the `ns`-claim gate, when that flag is on) use the validated request namespace. Fleet-global mutations, invalid-header backup attempts, and namespace-claim denials use the canonical default namespace (`ferrum`) rather than an unvalidated `X-Ferrum-Namespace`. Basic credential mutations remain visible by type and action, but every Basic value, entry field, shape, and count is replaced by one stable `[REDACTED]` marker before persistence. Loki plugin diffs preserve only the endpoint scheme/host/port and redact its path, query, authorization, and all custom-header values. Redis-backed plugin diffs replace `redis_integrity_key` (and any other `*_integrity_key` signing secret) with `[REDACTED]` and replace `redis_url` userinfo/query/fragment with markers while keeping its scheme/host/port/database. Every redaction above is applied before the durable spool write, so a spooled or retained record carries exactly the same redacted representation as the `audit_events` row.

This pipeline covers every Admin action that emits an ordinary mutation audit
event: configuration-database mutations (CRUD, credentials, API specs, batch,
and restore), managed TLS/ACME file-store mutations, and explicit TLS rotation.
The TLS/ACME stores remain independent of config-database topology, but their
audit handoff still happens before the action. A `fail_closed` audit outage
therefore refuses the audited TLS/ACME action without applying sticky database
failover policy to that independent store or operational reload.

### Modes without a configuration database

`mesh`, `file`, and `dp` have no `audit_events` table. Their audited actions
(for example `POST /mesh/config-revision/reset` and `POST /admin/tls/rotate/{surface}`)
still prepare and finalize through the spool exactly as below, but the delivery
target is the **bounded local audit retention file**
`admin-audit-retention.json` in `FERRUM_ADMIN_AUDIT_FALLBACK_PATH` (issue #7200):

- A delivery worker starts with the admin listener. It adopts records
  abandoned by earlier process generations (`unknown_outcome` included),
  replays them, and drains every finalized record from `pending/` into the
  retention file, so the spool stays empty instead of growing until
  `FERRUM_ADMIN_AUDIT_SPOOL_MAX_RECORDS` saturates and `fail_closed` refuses
  audited actions.
- Without a spool the finalized event is written to the retention file
  directly before the response returns.
- The file is hardened, locked, and atomically published like the backup
  fallback file beside it, and rotates the same way: it keeps the newest
  records by event timestamp within
  `FERRUM_ADMIN_AUDIT_LOCAL_RETENTION_MAX_RECORDS` (default 4096) and
  `FERRUM_ADMIN_AUDIT_LOCAL_RETENTION_MAX_BYTES` (default 16 MiB), dropping the
  oldest with a content-free `audit_local_retention_rotated` warning. Delivery
  order does not matter: a late replay of an older record never rotates a
  newer one out. Lowering either bound takes effect on the next append, which
  rotates the existing file down. A replayed record (same event id) is not
  written twice; the retention directory is synced again before the replay is
  acknowledged.
- `ferrum_admin_audit_evidence_lost` latches only when the retention write
  itself fails; a replayed record whose write fails stays durable in the spool
  and is retried like any delivery.
- Nothing ships the file: it is not returned by `GET /audit`. Collect it like
  any other on-host security log, and put `FERRUM_ADMIN_AUDIT_FALLBACK_PATH` on
  a persistent, writable volume.

### Durable evidence before the mutation

1. **Prepare.** The admin write gate durably creates an *audit intent* — a
   stable event id plus the minimal audit request context (authenticated actor
   subject, method, sanitized path and namespace, canonical socket source
   address, bounded request id) —
   fsyncing both the record and its directory **before** the configuration
   mutation is invoked.
2. **Finalize.** Once the mutation returns, the same stable id is durably
   finalized with its real outcome (`success` or `failure`) and diff, and only
   then is the prepared record unlinked. The outcome is never written before
   the mutation result is known.
3. **Deliver.** Insertion into `audit_events` happens asynchronously with
   bounded exponential backoff (250 ms → 30 s, capped by
   `FERRUM_ADMIN_AUDIT_MAX_DELIVERY_ATTEMPTS`), and the durable record is
   deleted only after the backend accepts the event.

There is therefore no window in which a configuration mutation is committed with
no durable audit evidence.

#### Requests that did not complete

Most handlers prepare the intent before they parse the body, look up the
resource, compare `If-Match` or validate. When a handler then refuses the
request, or the database step fails, without an event of its own, the intent
itself is finalized as the event. A `PUT /proxies/orders` refused with `412`
gives this one (id, time, actor and request fields left out):

```json
{
  "action": "PUT /proxies/orders",
  "resource_type": "admin_mutation",
  "resource_id": "/proxies/orders",
  "outcome": "failure",
  "diff": { "outcome_evidence": "mutation_did_not_complete", "status": 412 }
}
```

`GET /audit?resource_type=admin_mutation` lists these events. A filter on the
resource's own type, such as `resource_type=proxy`, does not return them.
A path that cannot be stored safely, or is longer than 256 bytes, is recorded as
`invalid`. `diff.outcome_evidence` is one of:

| Value | `outcome` | Meaning |
|---|---|---|
| `mutation_did_not_complete` | `failure` | The response in `diff.status` was not a success |
| `mutation_completed_without_handler_audit_event` | `success` | The response in `diff.status` was a success, but the handler emitted no event |
| `spawned_mutation_persistence_did_not_emit_success_event` | `failure` | The write step ended without an event: the database or store failed, or refused the write (for example `404`, `409`, or `412` for managed TLS and ACME records). There is no `diff.status` |
| `request_task_cancelled_before_outcome_was_observed` | `unknown_outcome` | The request was cancelled before its result was known |
| `request_task_cancelled_while_audit_intent_prepare_was_in_flight` | `unknown_outcome` | The request was cancelled while the intent was being prepared |
| `prior_process_generation_did_not_finalize` | `unknown_outcome` | The process ended before its result was known |

The order of the checks differs between routes, and there are exceptions, such
as:

- A request refused before its intent is prepared, for example by
  authentication, role, read-only mode or an unavailable database, leaves no
  such event.
- Without a prepared intent there is no such event either: when
  `FERRUM_ADMIN_AUDIT_SPOOL_DIR` is empty, and when `fail_open` let the request
  through after a spool failure.
- `/namespaces` checks the `ns` claim against the namespace name after it
  prepared the intent, so that `403` does leave an event.
- A conditional restore that fails in its transaction, and a restore that loses
  its config admission lease or cannot release its restore guard, can leave only
  an `admin_mutation` event. In the second case the configuration may have
  changed.
- An `admin_mutation` event records a namespace longer than 128 bytes as
  `invalid`, so `GET /audit` for that namespace does not list it.
- MySQL cannot store an `action` longer than 64 characters. Such an event does
  not reach `GET /audit`; its record ends in `<spool>/failed/`.

#### Records in the spool

- **Unknowable outcomes are recorded as such.** A crash between commit and
  finalize leaves the prepared record on disk. A later process generation
  replays it as an explicit `outcome: unknown_outcome` event with
  `diff.outcome_evidence = prior_process_generation_did_not_finalize`. Such a
  record is never deleted silently and never promoted to a known success or
  failure — the mutation may or may not have taken effect, and reconciling that
  is an operator decision.
- **Ownership across processes.** Records live under
  `<spool>/instances/<generation>/`, whose `owner.lock` this process holds with
  an exclusive, non-blocking OS lock for its entire lifetime. A process adopts
  only instance directories whose lock it can take — exactly the generations
  that are no longer running — so it can never classify its own in-flight
  prepared record, and several gateway processes may share one configured spool
  root safely.
- **Destination binding.** Every record carries a non-secret audit-destination
  identity (database type, namespace, and a SHA-256 digest of the *redacted*
  connection URL). A record whose destination does not match the adopting
  process is quarantined into `<spool>/failed/` rather than delivered, so
  repointing a gateway cannot replay one deployment's audit evidence into
  another's database or namespace. The connection secret itself is never stored
  or logged.
- **Startup replay.** Discovery, adoption, and replay begin when the mode's
  database backend starts, not when a later mutation happens to arrive, so a
  process that receives no new mutations still drains the backlog it inherited.
- **Request cancellation.** Mutation persistence tasks explicitly inherit the
  request audit slot because Tokio task-local state is not inherited by
  `tokio::spawn`. Cancellation ownership transfers before the task is spawned,
  so a disconnected client cannot make the parent finalize an intent while the
  settlement task is still committing it. If no task owns settlement when a
  request is cancelled, the prepared record is finalized as
  `unknown_outcome`. The blocking prepare/fsync itself is owned by a detached
  settlement task: if cancellation arrives while that write is still in flight,
  the task installs the newly durable id into the request slot and immediately
  finalizes it as `unknown_outcome`, rather than leaving it dormant under a live
  process generation until restart. If the runtime is already stopping, it
  remains durable for next-process adoption instead of being deleted.
- **Delivery semantics: at-least-once with a stable id.** All four backends
  insert **insert-only and idempotently** on that id (PostgreSQL/SQLite
  `ON CONFLICT (id) DO NOTHING`, MySQL `ON DUPLICATE KEY UPDATE id = id` — a
  no-op assignment that mutates no column, not `INSERT IGNORE`, which would also
  downgrade unrelated errors; MongoDB `insert_one` with a duplicate key treated
  as success). A duplicate delivery of the same id is success and never
  replaces the event payload. Namespace rename
  rewrites `audit_events.namespace` so historical events follow the tenant and
  cannot be disclosed through a later reuse of the old name. The immutable
  `namespace_at_event` field keeps the namespace recorded when the event
  occurred and is never rewritten. Confirmed namespace
  deletion still retains audit rows under the deleted name. The
  MongoDB path is a single-document write, so it needs no multi-document
  transaction and works on standalone deployments.
- **Unrecoverable evidence is retained, not dropped.** After the attempt budget
  is exhausted, the record moves to `<spool>/failed/` for operator remediation.
  Corrupt records (bad version, unparseable, oversized, non-finalized, or an id
  that disagrees with the filename) and foreign-destination records are
  quarantined there too and are never replayed.
- **Hostile-filesystem hardening.** Spool directories are created owner-only
  (`0700` on Unix) and validated as non-symlink real directories; record files
  are created `O_EXCL`/`O_NOFOLLOW` at `0600`, read back through a no-follow
  open validated as a single-link regular file, and published with an atomic
  same-directory rename. Record filenames derive from the event UUID and are
  charset-validated before any path join, so no actor- or operator-controlled
  string reaches the filesystem. A **directory fsync failure is a durability
  failure**, not a warning: the record is not reported as durable.
- **Shutdown.** Serving modes drain accepted audit work before the database
  handle is released, bounded by `FERRUM_SHUTDOWN_DRAIN_SECONDS` (clamped to
  5–60 s). Every retry wait and replay loop is cancellation-aware, so the drain
  signal interrupts a 30 s backoff instead of outliving the budget. If the
  deadline still expires, the worker is explicitly aborted **and joined** — it
  is never detached. With a configured spool, anything undelivered stays
  durable for the next process, so an expired deadline costs latency, not
  events. In explicitly configured memory-only `fail_open` mode, undelivered
  entries cannot survive process exit; they are counted as dropped and latch
  `audit_pipeline.evidence_lost` plus degraded health instead of being silently
  abandoned or falsely reported as durable.
- **Unavailability policy.** With
  `FERRUM_ADMIN_AUDIT_UNAVAILABLE_POLICY=fail_closed`, a failed pre-mutation
  handoff refuses that mutation with `503` and a closed-set
  `audit_unavailable_reason` **before** it is performed, so a change that cannot
  be audited is never made. With `fail_open` (default) the mutation proceeds,
  but only after an explicit fixed-cardinality warning and
  `ferrum_admin_audit_fail_open_unaudited_mutations_total`, and the pipeline
  stops claiming durable audit coverage.
- **Observability.** Authenticated `/health` and `/status` carry an
  `audit_pipeline` object (backlog, retries, failures, retained/unrecoverable
  state, drops, sticky degradation, and closed-set reason labels), and an
  unavailable or degraded pipeline forces `status: degraded`. Every field is
  read from a process atomic or cached background state, so the reads are O(1):
  no admin request path performs a filesystem walk or a database query for audit
  observability. Evidence of corrupt, unrecoverable, or capacity-discarded
  records is **sticky** — a later successful delivery does not clear it; only
  resolving `<spool>/failed/` does, and a record actually discarded for capacity
  latches `evidence_lost` permanently. The same counters are exported as
  `ferrum_admin_audit_*` Prometheus families. These surfaces expose counts and
  static labels only — never an actor subject, token, request body, audit diff,
  connection string, or spool path.

Audit events may also carry `namespace_at_event` (the namespace in effect when the event was written — never rewritten on tenant rename), `source_address` (canonical admin socket peer — never a client-spoofable forwarding header), a bounded `request_id` (from a validated `X-Request-Id` / `X-Correlation-Id`, otherwise generated), and a fixed-cardinality `outcome`. Mutation events that predate those fields omit them (empty / skipped in JSON).

`GET /backup` security auditing is unconditional and does not consult `FERRUM_ADMIN_AUDIT_ENABLED`: before any unredacted configuration bytes leave the process, Ferrum admits a security record via a synchronous `audit_events` insert when a database backend is available, otherwise via the bounded local fallback under `FERRUM_ADMIN_AUDIT_FALLBACK_PATH` (so a cached-config export during a primary outage is still recorded without depending on that same unavailable database). If neither sink admits the event, the export returns `503` and does not attach a backup body. Fallback-stored records are not served by `GET /audit` and are not replayed into `audit_events` once the primary recovers; the file keeps the newest 4096 events and logs a content-free `audit_local_fallback_evicted` warning whenever an append evicts an older record. Authenticated denied/failed backup attempts (role denial, `ns`-claim denial, validation failure — including an invalid `X-Ferrum-Namespace` recorded under the default audit namespace with fixed `namespace_status: invalid` — and unavailable) are audited best-effort with fixed failure categories only; audit records never contain raw backend, parser, authorization, or serialization error strings, and never credentials, tokens, cookies, JWTs, or backup payload fragments. An `ns`-claim denial is stored under that same canonical default bucket rather than the rejected header. The recorded `resources` filter is an allow-listed name or the fixed `invalid` sentinel, never the rejected text. See [admin_backup_restore.md](admin_backup_restore.md) for the full backup audit contract.

`GET /audit` requires an `admin` role token and supports `actor`, `action`, `resource_type`, `resource_id`, `start`, `end`, `limit`, and `offset` query parameters. `limit` follows the shared bounds (default 100, maximum 1000): an omitted `limit` or `0` applies the default, representable values above 1000 are capped, and malformed, negative, or unrepresentable values are rejected with `400`. The audit store indexes offsets as a 32-bit value, so `offset` is capped at `2^32 - 1` here rather than the `2^63 - 1` other list endpoints allow — a larger offset returns `400`. The audit response keeps its own `{ "items", "limit", "offset", "next_offset", "total" }` envelope. `next_offset` is always strictly greater than `offset`; it is `null` when no further page exists or the next cursor would exceed the 32-bit ceiling.

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:9000/audit?resource_type=proxy&resource_id=PROXY_ID"
```

## Diagnostic References

`GET /diagnostics/v1/refs/{ref}` resolves an opaque `X-Ferrum-Diagnostic-Ref`
response header to the gateway's own detail about that response (issue
#5767). With `FERRUM_DIAGNOSTIC_REFS=errors`, references are minted only on
HTTP/1.1, HTTP/2, and HTTP/3 proxy responses that carry the gateway's own
`X-Gateway-Error` token. With `FERRUM_DIAGNOSTIC_REFS=all` (issue #5846), every
other gateway-authored error response carries one too — plugin rejections
(`401`, `403`, `429`, ...), gateway policy fences, and routing `404`s — with a
`null` `gateway_error` and a `detail.rejection` naming the rejecting phase and
plugin. A backend's own error response never carries a reference, whether
relayed to the client or replayed by a plugin (a cache hit, an idempotent
replay, a serverless terminate reply, a federated provider response); in either
mode a plugin's replay is left unmarked even when it carries an
`X-Gateway-Error` token (a cached `502`, say). A gRPC-Web rejection whose
`grpc-status` is carried only in the body's trailer frame is not marked in
`all` mode: it can be under-marked, never falsely referenced. Only the
gateway process that served the response can resolve it. See
[error_classification.md](error_classification.md#gateway-diagnostic-references)
for the contract and bounds.

**Across replicas.** With `FERRUM_DIAGNOSTIC_REF_REPLICA_TAG=true` (issue
#5846), references take the form `fd2_<8 hex replica>_<32 hex>`, where the
replica id is 32 random bits the process draws at startup; the owning
process's `200` body adds `replica_id`. Asked for a reference another replica
minted, a gateway answers the same `404` and body as any miss plus
`X-Ferrum-Diagnostic-Owner-Replica: <replica id>`, only when the token carries
`diagnostics:read` and an `ns` claim naming the answering gateway's namespace.
Operator tooling then sends the lookup to the replica whose
`ferrum_diagnostic_ref_replica_info{replica_id}` metric (or INFO-level startup
log) shows that id; the
control plane does not proxy lookups. `fd1_` references keep resolving on the
untagged gateway that minted them. See
[error_classification.md](error_classification.md#lookup-across-replicas).

```bash
curl -i -H "Authorization: Bearer $DIAGNOSTICS_TOKEN" \
  http://replica-b:9000/diagnostics/v1/refs/fd2_1a2b3c4d_3f9c2a7e5b1d4c8a9e0f6b2d7c4a1e5f
# HTTP/1.1 404 Not Found
# x-ferrum-diagnostic-owner-replica: 1a2b3c4d
# {"error":"Diagnostic reference not found"}
```

The token needs two claims beyond a normal admin JWT. The admin `role` never
implies either:

- `scope` containing `diagnostics:read`, either as an OAuth 2.0
  space-delimited string (`"scope": "diagnostics:read"`) or as an array of
  strings.
- `ns`, naming the namespace(s) the caller may read. A reference is visible
  only when its namespace (the serving gateway's `FERRUM_NAMESPACE`) is in the
  claim. `X-Ferrum-Namespace` is ignored on this route.

```bash
curl -H "Authorization: Bearer $DIAGNOSTICS_TOKEN" \
  http://localhost:9000/diagnostics/v1/refs/fd1_3f9c2a7e5b1d4c8a9e0f6b2d7c4a1e5f
```

```json
{
  "schema_version": "ferrum.diagnostic_ref.v1",
  "ref": "fd1_3f9c2a7e5b1d4c8a9e0f6b2d7c4a1e5f",
  "namespace": "ferrum",
  "created_at": "2026-09-27T10:15:02.114273Z",
  "expires_at": "2026-09-27T10:30:02.114273Z",
  "protocol": "http2",
  "status": 502,
  "gateway_error": "connection_failure",
  "detail_available": true,
  "detail": {
    "error_class": "dns_lookup_error",
    "body_error_class": null,
    "rejection_phase": null,
    "route_timeout_phase": null,
    "backend_dispatch": "pre_wire_failure",
    "proxy_id": "orders-api",
    "backend_target": "https://orders.internal:8443",
    "duration_bucket": "lt_100ms",
    "attempts": [
      {"attempt": 1, "backend_dispatch": "pre_wire_failure", "error_class": "dns_lookup_error"}
    ]
  }
}
```

`created_at` and `expires_at` are RFC 3339 UTC instants at the precision the
gateway recorded: 3, 6 or 9 fractional digits, whichever is exact, and none on
a whole second. They are never rounded, so a client that bracketed its request
with its own clock can bind the record to that window (#7619).

`detail.attempts` lists every backend attempt in dispatch order (at most 8;
`detail.attempts_omitted` counts the rest), each with its dispatch outcome, the
backend `status` or granular `error_class`, and for a TLS failure a closed
`tls` object such as `{"failure": "certificate_verification", "reason":
"expired"}` or `{"failure": "alert_received", "reason": "unknown_ca"}`. An
`all`-mode reference on a plugin rejection resolves to, for example:

```json
{
  "status": 401,
  "gateway_error": null,
  "detail_available": true,
  "detail": {
    "backend_dispatch": "not_dispatched",
    "proxy_id": "orders-api",
    "rejection": {"source": "plugin", "phase": "authenticate", "plugin": "key_auth"}
  }
}
```

(other fields elided). `rejection.source` is `plugin`, `gateway` (a policy
fence such as `allowed_methods` or `overload`), or `routing`
(`route_not_found`, `mesh_registry_only`). Both objects are absent when they do
not apply, so an `errors`-mode body without retries or a rejection keeps its
#5767 shape.

| Status | When |
|---|---|
| `200` | Resolved. `detail` is `null` (and `detail_available` is `false`) until the request's terminal transaction record exists — a streamed response records it when its body ends — and, in `errors` mode, for the overload and stale-configuration fences, which answer before a request context exists (`all` mode records their detail) |
| `401` | Missing or invalid admin JWT. Carries `WWW-Authenticate`: `Bearer` (missing token or unavailable authentication), `Bearer error="invalid_request"` (malformed `Authorization`), or `Bearer error="invalid_token"` (failed verification) |
| `403` | The JWT lacks the `diagnostics:read` scope or carries no `ns` claim. Decided from the credential alone, before the reference is read. The attempt still counts against the rate limit |
| `404` | Malformed, unknown, expired, or evicted reference; a reference outside the token's `ns` namespaces; a replica-tagged reference another gateway process minted; or references are off. All identical, so references cannot be probed. Only the replica-tagged case adds `X-Ferrum-Diagnostic-Owner-Replica`, and only for a token whose `ns` claim names this gateway's namespace; the value is read from the reference itself |
| `429` | More than `FERRUM_DIAGNOSTIC_REF_LOOKUP_RATE_PER_SECOND` (default 10) attempts in the current second across all callers, or more than half of it (at least 1) from one JWT `sub`. Every attempt counts against its subject's share, including one refused with `403`; only an attempt whose credential passes the scope and `ns` checks also consumes the global budget, and an attempt refused by either budget consumes neither. Carries `Retry-After: 1` |

Every `200` and `404` emits one WARN-level
`audit.event = "diagnostic_ref_lookup"` event with the JWT subject, the
reference (or `malformed`), and the result. `403` (`forbidden`) and `429`
(`rate_limited`) events are throttled to one per second each and carry
`suppressed_since_last`, so a misconfigured or hostile client cannot flood the
log. The four results (`found`, `not_found`, `forbidden`, `rate_limited`) also
label `ferrum_diagnostic_ref_lookups_total{result}` on `/metrics`, which counts
every attempt.

## Cluster Status

The `/cluster` endpoint provides live CP/DP connection state. Available in all modes, but most useful in CP and DP modes.

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/cluster
```

### CP Mode Response

Returns all currently connected Data Plane nodes and Mesh nodes. Each registry is independent: a node that subscribes to both `ConfigSync.Subscribe` (DP) and `MeshConfigSync.MeshSubscribe` (mesh) appears in both arrays with separate `connected_at` timestamps.

Both subscription services require the request's `node_id` to equal the
authenticated bearer JWT's `sub` (surrounding whitespace is ignored in the
comparison). The `node_id` must also be non-empty printable ASCII, so one with
surrounding whitespace is still refused, with `INVALID_ARGUMENT` when it
otherwise matches. A mismatched identity is rejected before
registration and cannot replace another node's `GET /cluster` entry. Built-in
DP token minting uses the node ID as `sub`; external issuers must do the same.

```json
{
  "mode": "cp",
  "connected_data_planes": 2,
  "data_planes": [
    {
      "node_id": "abc-123",
      "version": "1.0.0",
      "namespace": "ferrum",
      "status": "online",
      "connected_at": "2025-01-15T10:30:00Z",
      "last_sync_at": "2025-01-15T10:35:00Z",
      "backend_egress_policy_attestation": "reported",
      "backend_egress_policy": {
        "mode": "public",
        "mode_allowed_ip_classes": ["public"],
        "mode_blocked_ip_classes": ["private-reserved"],
        "dangerous_ranges_blocked": true,
        "allow_cidr_overrides_present": false,
        "deny_cidr_overrides_present": false,
        "public_only_guaranteed": true
      }
    },
    {
      "node_id": "def-456",
      "version": "1.0.0",
      "namespace": "staging",
      "status": "online",
      "connected_at": "2025-01-15T10:31:00Z",
      "last_sync_at": "2025-01-15T10:35:00Z",
      "backend_egress_policy_attestation": "unknown",
      "backend_egress_policy": null
    }
  ],
  "data_plane_backend_egress_policy": {
    "connected_data_planes": 2,
    "reporting_data_planes": 1,
    "unknown_data_planes": 1,
    "weakest_policy": {
      "mode": "public",
      "mode_allowed_ip_classes": ["public"],
      "mode_blocked_ip_classes": ["private-reserved"],
      "dangerous_ranges_blocked": true,
      "allow_cidr_overrides_present": false,
      "deny_cidr_overrides_present": false,
      "public_only_guaranteed": true
    },
    "weakest_policy_complete": false,
    "all_connected_public_only_guaranteed": false
  },
  "connected_mesh_nodes": 1,
  "mesh_nodes": [
    {
      "node_id": "mesh-789",
      "version": "1.0.0",
      "namespace": "ferrum",
      "status": "online",
      "connected_at": "2025-01-15T10:32:00Z",
      "last_heartbeat_at": "2025-01-15T10:34:30Z",
      "last_sync_at": "2025-01-15T10:35:00Z"
    }
  ]
}
```

- **`status`** is always `online` — disconnected DPs and mesh nodes are automatically removed from their registries when their gRPC stream drops. Mesh nodes also send lightweight `MeshSubscribe` heartbeats; the CP reaps entries that stop producing stream activity for 5 minutes.
- **`last_sync_at`** updates whenever the CP broadcasts a config update (full snapshot or delta) to that registry. DP and mesh broadcasts share the same database polling cycle, so the timestamps converge on every successful poll.
- **`last_heartbeat_at`** is mesh-only and updates whenever the CP produces a mesh stream item for that node: the initial snapshot, a config delta/full snapshot, or a heartbeat.
- **`data_planes`** has one entry per live `ConfigSync.Subscribe` stream, and **`connected_data_planes`** counts those streams. Several streams can share one `node_id` (another namespace, shared-principal replicas, or reconnect overlap), and each is listed.
- **`backend_egress_policy_attestation`** / **`backend_egress_policy`** are DP-only: the backend egress policy metadata the DP reported on `ConfigSync.Subscribe` (`reported`), or `unknown` with a `null` policy when it sent no recognised report. **`data_plane_backend_egress_policy`** aggregates every live DP stream across namespaces with the same fields and rules as `data_plane_attestation` on [`GET /backend-egress-policy`](#backend-egress-policy), which is the namespace-scoped form.

### DP Mode Response

Returns the connection status to the Control Plane:

```json
{
  "mode": "dp",
  "control_plane": {
    "url": "http://cp-host:50051",
    "status": "online",
    "is_primary": true,
    "connected_since": "2025-01-15T10:30:00Z",
    "last_config_received_at": "2025-01-15T10:35:00Z",
    "config_diverged": false,
    "config_diverged_since": null,
    "config_divergence_recoveries_total": 0
  }
}
```

- **`status`**: `online` when the gRPC stream to the CP is active, `offline` when disconnected (e.g., CP is down, DP is in backoff retry).
- **`is_primary`**: `true` when connected to the primary (first) CP URL, `false` when connected to a fallback CP (multi-CP failover).
- **`last_config_received_at`**: Timestamp of the last successfully *accepted* config update (full snapshot or delta) from the CP. Rejected resource deltas do not advance this stamp. `null` if no config has been accepted yet.
- **`config_diverged`**: Sticky operator signal set when a non-empty ConfigSync DELTA is rejected, or when an admitted FULL_SNAPSHOT fails to apply (most commonly a plugin config this data plane cannot construct — the DP logs the plugin name, config id, and constructor error). Cleared only after an authoritative FULL_SNAPSHOT is accepted. Last-known-good config continues to serve while `true`. `ConfigSync.Subscribe` is server-streaming with no client acknowledgement, so this DP-side field is the in-band signal that a data plane is frozen; the CP's `last_sync_at` only records that the CP *sent* an update.
- **`config_diverged_since`**: When sticky divergence was first raised (`null` when not diverged).
- **`config_divergence_recoveries_total`**: Count of divergence → FULL_SNAPSHOT recovery transitions.

### Database/File Mode Response

```json
{
  "mode": "database",
  "message": "Cluster status is only available in cp or dp modes"
}
```

## Metrics

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/admin/metrics
```

Returns (abridged; cached for 5 seconds):
```json
{
  "gateway": {
    "mode": "database",
    "config_last_updated_at": "2025-01-15T10:30:00Z",
    "config_source_status": "online",
    "proxy_count": 5,
    "consumer_count": 10,
    "total_requests": 523401,
    "status_codes_total": {"200": 520000, "404": 2891, "429": 510},
    "requests_per_second": 150,
    "status_codes_per_second": {"200": 145, "404": 3, "429": 2},
    "metrics_window_seconds": 30
  },
  "connection_pools": { ... },
  "circuit_breakers": [ ... ],
  "health_check": { ... },
  "load_balancers": { ... },
  "caches": { ... },
  "consumer_index": { ... },
  "rate_limiting": { ... },
  "adaptive_concurrency": { ... },
  "tcp_connection_throttle": { ... }
}
```

See [admin_metrics.md](admin_metrics.md) for the full `/admin/metrics` field reference and [prometheus_metrics.md](prometheus_metrics.md) for the Prometheus family reference.

### Prometheus `/metrics` (gated)

The exact `/metrics` endpoint returns Prometheus text exposition for scrapers. **It is gated by default** — a scraper must present a valid admin JWT that is not namespace-bounded, a matching `FERRUM_METRICS_BEARER_TOKEN`, or originate from a `FERRUM_METRICS_ALLOWED_CIDRS` source IP. Without one of these, `/metrics` returns `401` with a `WWW-Authenticate: Bearer` header. Unauthenticated scraping is an explicit operator opt-in. A namespace-bounded admin JWT (an `ns` claim, or a viewer-key namespace ceiling) is refused with `403` from every source IP: the CIDR allowance covers only scrapes that present no such token. At most four scrapes are rendered at once and further ones wait. If a render is cancelled, the answer is `500` with `{"error":"metrics render failed"}`.

Safe Prometheus scrape configurations:

```yaml
# Option A — dedicated metrics bearer token (FERRUM_METRICS_BEARER_TOKEN=<token>)
scrape_configs:
  - job_name: ferrum-edge
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials: "<token>"          # or credentials_file: /etc/prometheus/ferrum.token
    static_configs:
      - targets: ["ferrum-admin:9000"]

# Option B — allowlist the Prometheus subnet (FERRUM_METRICS_ALLOWED_CIDRS=10.0.0.0/8)
#   then scrape with no credential. Combine with FERRUM_ADMIN_ALLOWED_CIDRS and/or
#   a NetworkPolicy so only the scrape network can reach the admin listener.
```

The output includes TLS inventory gauges `ferrum_tls_cert_expiry_seconds` and `ferrum_tls_cert_not_before_seconds` for loaded certificate sources — served from the cached non-secret inventory snapshot with the freshness pair `ferrum_tls_inventory_snapshot_timestamp_seconds` / `ferrum_tls_inventory_snapshot_max_age_seconds`, never by loading TLS material on the scrape path — plus `ferrum_tls_cert_rotations_total`, `ferrum_tls_source_refresh_total`, `ferrum_tls_source_fetch_duration_seconds`, and `ferrum_tls_source_fetch_failures_total` for background source watcher activity. It also exposes the admin/management-plane connection limiter: `ferrum_admin_active_connections` (gauge of admin connections in flight), `ferrum_admin_max_connections` (the configured `FERRUM_ADMIN_MAX_CONNECTIONS` cap, `0` = unlimited), and `ferrum_admin_rejected_connections_total{reason="max_connections"|"max_connections_per_ip"}` (admin connections dropped by the cap). In control-plane mode it also exposes the CP gRPC pre-authentication connection limiter: `ferrum_cp_grpc_active_connections`, `ferrum_cp_grpc_max_connections`, `ferrum_cp_grpc_max_connections_per_ip`, and `ferrum_cp_grpc_rejected_connections_total{reason="max_connections"|"max_connections_per_ip"}` (sockets closed before any TLS handshake work was allocated; no source-IP labels). In database mode it also includes bounded rejected-delta polling metrics such as `ferrum_database_delta_rejections_total`, `ferrum_database_delta_backoff_bucket`, `ferrum_database_delta_forced_full_reloads_total`, and `ferrum_database_delta_recoveries_total`. In mesh mode it also includes `ferrum_mesh_cert_expiry_seconds`, `ferrum_mesh_cert_rotation_failures_total`, `ferrum_mesh_ca_health`, `ferrum_mesh_trust_bundle_version`, `ferrum_mesh_config_last_received_timestamp_seconds`, `ferrum_mesh_config_stream_connected`, and `ferrum_mesh_mtls_handshake_failures_total` alongside request RED metrics. Mesh RED and certificate series include SPIFFE identity labels — another reason the endpoint is gated by default; in Kubernetes, still put it behind a `NetworkPolicy` as defense in depth when workload identity inventory is sensitive.

### Runtime Metrics

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/metrics/runtime
```

Returns one process-global JSON snapshot for host and gateway triage: process CPU and memory, file descriptors, ephemeral-port pressure, HTTP status windows, error classes, DNS outcomes, backend pool churn, TCP reset counts, bounded log counters, and overload state.

The response is cached briefly (`FERRUM_METRICS_RUNTIME_CACHE_MS`, default `1000`) to avoid amplifying sampler work under polling. Log counters count Ferrum project tracing events allowed by the output `FERRUM_LOG_LEVEL` / `RUST_LOG` filter, and the 1m/5m HTTP status windows can be disabled with `FERRUM_METRICS_STATUS_TRACKING_ENABLED=false` for maximum hot-path throughput.

## Charges

The `/charges` endpoint exposes per-consumer API usage charges tracked by the `api_chargeback` plugin. It requires the same admin JWT authentication as other sensitive admin endpoints.

Each row's `consumer` (the JSON `consumers` key and the Prometheus `consumer` label) is the authenticated principal's billing identity: a mapped Consumer's username unchanged, or `external:<mechanism>:<authority>:<identity>` for an unmapped external principal, so a Consumer and same-named external principals from distinct mechanisms or authorities never share a row (GHSA-q9vj-rf66-3j58). The `external:` prefix is reserved: a Consumer whose username begins with it is reported in its `~sha256:` digest form, as are oversized or marker-bearing values. Rows recorded before this keying took effect carry bare display identities; see the [upgrade guide](upgrade_guide.md) for the cutover. See [plugins.md](plugins.md#api_chargeback) for the full form.

Only a **designated billing collector** acknowledges delivery: a token whose `scope` claim grants `charges:collect` (a space-delimited string such as `"scope": "charges:collect"`, or an array). Its delivered responses count toward the two-hand-off rule that lets idle rows past `stale_entry_ttl_seconds` be evicted (see [plugins.md](plugins.md#api_chargeback)). Every other authenticated read gets the same document without side effects, so a dashboard, an operator `curl`, or any `FERRUM_ADMIN_JWT_VIEWER_SECRET` token (whose scope claims grant nothing) cannot make rows the collector never received evictable (GHSA-jjvr-vvwv-8qmh). The `role` claim never implies the scope; a `viewer` token with `charges:collect` is a sufficient collector credential.

Monetary samples convert the stored `u64` counter to IEEE-754 binary64 and
multiply it by the configured binary64 unit price (accepted rates are finite
and ≤ `1e288`). Counters above 2^53 follow normal binary64 rounding; Ferrum
applies no additional decimal or currency-subunit rounding. If export
arithmetic would produce a non-finite value, the endpoint returns **HTTP 500**
with `{"error":"<message>"}` for both Prometheus and JSON formats instead of
emitting JSON `null` or Prometheus `inf`.

```bash
# Prometheus text format (default)
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/charges

# JSON format
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/charges?format=json
```

**Prometheus format** returns counter families:
- `ferrum_api_chargeable_calls_total` — HTTP-family call counts with labels `consumer`, `proxy_id`, `proxy_name`, `status_code`, and `currency`. Ordinary HTTP uses the wire status; native gRPC and translated gRPC-Web use the final terminal `grpc-status` mapped to Ferrum's canonical effective HTTP status (for example `0→200`, `7→403`, `14→503`).
- `ferrum_api_charges_total` — HTTP per-call monetary charges with the same HTTP labels
- `ferrum_api_stream_connections_total` — stream session counts (TCP/TCP+TLS/UDP/DTLS proxies) with labels `consumer`, `proxy_id`, `proxy_name`, and `currency`
- `ferrum_api_stream_connection_charges_total` — stream per-session monetary charges with the same stream labels
- `ferrum_api_bytes_sent_total` / `ferrum_api_bytes_received_total` — bandwidth byte counters aggregated per `consumer`/`proxy_id`/`currency`/`protocol_family`
- `ferrum_api_bandwidth_charges_total` — bandwidth monetary charges, labelled with `direction="sent"`/`"received"` and `protocol_family="http"`/`"stream"`

All families include the matched proxy's `namespace` label. A gateway-wide
global plugin still records that per-proxy namespace, so same-id tenant proxies
remain separate.

**JSON format** returns a nested breakdown:
```json
{
  "currency": "USD",
  "generated_at": "2025-01-15T10:30:00Z",
  "consumers": {
    "alice": {
      "total_charges": 1.5502,
      "total_calls": 150042,
      "per_call_charges": 1.50,
      "stream_connection_charges": 0.021,
      "bandwidth_charges": 0.0292,
      "proxies": {
        "proxy-abc": {
          "namespace": "ferrum",
          "proxy_name": "Payments API",
          "currency": "USD",
          "protocol_family": "http",
          "total_charges": 1.5105,
          "total_calls": 150000,
          "by_status": {
            "200": { "calls": 145000, "charges": 1.45 },
            "201": { "calls": 5000, "charges": 0.05 }
          },
          "bandwidth": {
            "bytes_sent": 1500000,
            "bytes_received": 4500000,
            "charge_sent": 0.0015,
            "charge_received": 0.009
          }
        },
        "tcp-edge": {
          "namespace": "ferrum",
          "proxy_name": "TCP Edge",
          "currency": "USD",
          "protocol_family": "stream",
          "total_charges": 0.0397,
          "total_calls": 42,
          "by_status": {},
          "bandwidth": {
            "bytes_sent": 95000,
            "bytes_received": 184000,
            "charge_sent": 0.0095,
            "charge_received": 0.0092
          },
          "stream": {
            "connections": 42,
            "connection_charges": 0.021
          }
        }
      }
    }
  }
}
```

Each `api_chargeback` plugin instance owns its own `currency` (per global/proxy/proxy_group scope), while charge identity and the exported `namespace` label come from the matched proxy. A process hosting multiple instances with different currencies reports each proxy under its own currency rather than a single last-writer-wins value, and one global instance cannot conflate same-id proxies in different namespaces. The top-level `currency` is the single currency in use, or `"mixed"` when instances disagree — read the per-proxy `currency` field in that case.

**`proxy_name` contract:** `proxy_name` is live display metadata for the stable `(namespace, proxy_id)` and is not part of the in-memory registry key, so a name-only reload keeps the accumulated counter values continuous. After an accepted configuration is published, both JSON and Prometheus resolve every active proxy through the same namespace-qualified lock-free snapshot of that configuration's names; request completion order cannot change the exported label, so late traffic admitted under a retired generation cannot restore an old name. Because `proxy_name` is still a Prometheus label, a rename creates a controlled label transition at the accepted reload boundary; the new label carries the existing cumulative counter rather than restarting its in-memory value. Pricing changes still create distinct pricing-generation entries (price bits remain in the key), but overlapping entries collapse under the current published name. Retained rows for a deleted proxy fall back deterministically to their recorded metadata.

**Mixed-currency consumer totals:** Monetary values are never summed across currencies. When every proxy for a consumer shares one currency, the historical flat fields (`total_charges`, `per_call_charges`, `stream_connection_charges`, `bandwidth_charges`) remain numeric and reconcilable with that consumer's proxy rows. When a single consumer spans more than one currency, those flat monetary fields are `null` and a `charges_by_currency` map is emitted instead — one partition per currency with the same component fields. `total_calls` stays numeric because it is unitless. Billing integrations must treat `null` as "not a settlement total" (do not coerce to `0`) and invoice from `charges_by_currency` and/or per-proxy rows. Within each currency, `charges_by_currency[currency].total_charges` equals the sum of `proxies[*].total_charges` for proxies carrying that currency.

A proxy that serves both HTTP and stream traffic under one `proxy_id` reports `"protocol_family": "mixed"` and includes both a populated `by_status` map and a `stream` sub-object, so the per-family breakdown always reconciles with the totals. For gRPC/gRPC-Web, `by_status` is the effective billing status derived from the final client-visible terminal code; it does not overwrite the wire HTTP status in transaction logs. Missing, malformed, and unknown terminal codes fail closed to the `500` bucket.

**Multi-node deployments**: Each gateway node accumulates charges independently in memory. In CP/DP topologies, scrape `/charges` from every DP node with admin JWT credentials and aggregate externally. See [plugins.md](plugins.md#api_chargeback) for Prometheus scrape configuration examples.

`GET /charges/sink/status` returns `api_chargeback_sink` delivery status as JSON under the same admin-JWT gate; see [plugins.md](plugins.md#api_chargeback_sink).

## API Spec Management

Ferrum Edge can ingest an OpenAPI 2.0 (Swagger), 3.0.x, 3.1.x, or 3.2.x specification document and atomically provision a proxy, optional upstream, and proxy-scoped plugins as a single bundle. Specs are admin-plane-only metadata and the gateway runtime never reads them — submitting or updating a spec has no effect on in-flight requests. Authenticated `viewer`, `operator`, and `admin` tokens can list non-secret spec metadata. Retrieving an original spec document requires `admin` because it can contain sensitive upstream or plugin configuration that the normal Viewer/Operator resource responses redact. Creating, replacing, or deleting a spec also requires `admin`. See [docs/api_specs.md](api_specs.md) for the full extension contract, worked examples, and curl recipes.

**Endpoints at a glance:**

| Method | Path | Minimum role | Description |
|--------|------|--------------|-------------|
| `POST` | `/api-specs` | `admin` | Submit new spec; create proxy + upstream + plugins |
| `GET` | `/api-specs` | `viewer` | List spec metadata (paginated, no content) |
| `GET` | `/api-specs/{id}` | `admin` | Retrieve spec document (content negotiation + ETag) |
| `PUT` | `/api-specs/{id}` | `admin` | Replace spec; recreate spec-owned resources |
| `DELETE` | `/api-specs/{id}` | `admin` | Delete spec; cascade proxy + plugins + upstream |
| `GET` | `/api-specs/by-proxy/{proxy_id}` | `admin` | Look up spec by proxy ID |

### `POST /api-specs`

Submit an OpenAPI or Swagger document. The spec must include a `x-ferrum-proxy` extension at the root. Optional `x-ferrum-upstream` and `x-ferrum-plugins` extensions create additional resources. Optional `x-ferrum-validate` generates an `openapi_validator` plugin. Optional `x-ferrum-external-refs` opts into external/cross-document `$ref` resolution when the process gate `FERRUM_ADMIN_SPEC_EXTERNAL_REFS_ENABLED` is also enabled; absent either gate, external refs fail closed with HTTP 422 `UnsupportedExternalRef`. See [api_specs.md](api_specs.md#external-ref-policy). All created resources are tagged with the spec's `api_spec_id` by the server. Clients must omit `api_spec_id` from all three resource extensions; copied ownership tags return 422 on POST and PUT.

```bash
curl -X POST https://gateway/api-specs \
  -H "Authorization: Bearer $JWT" \
  -H "Content-Type: application/yaml" \
  --data-binary @orders-api.yaml
```

Returns **201** with `{ id, proxy_id, content_hash, spec_version }` on success. The `Location` header points to the new spec. Returns **400** for parse failures, **409** if a spec already exists for the same proxy, **422** if resources fail validation, **413** if the body exceeds `FERRUM_ADMIN_SPEC_MAX_BODY_SIZE_MIB` (default 25 MiB).

### `GET /api-specs`

Returns paginated spec summaries (no spec content). The list includes Tier 1 metadata fields extracted at submit time (`description`, `contact_name`, `contact_email`, `license_name`, `license_identifier`, `tags`, `server_urls`, `operation_count`). The internal `resource_hash` is excluded.

Response shape: `{ "items": [...], "limit": N, "offset": N, "next_offset": N|null, "total": N }`. The `total` field is the count of all matching rows ignoring pagination — use it to render "showing X–Y of Z" in UIs.

`limit` defaults to 50 with a maximum of 200 here — stricter than the 100/1000 used by the other list endpoints — and `offset` is a 32-bit value. As elsewhere, malformed or negative `limit`/`offset` values are rejected with 400 rather than coerced to a default.

Supports filter and sort query parameters: `proxy_id` (exact), `spec_version` (prefix), `title_contains` (case-insensitive substring), `updated_since` (ISO-8601), `has_tag` (tag name), `sort_by` (`updated_at`, `title`, `operation_count`, `created_at`; default `updated_at`), and `order` (`asc`/`desc`; default `desc`). Unknown `sort_by` or `order` values return 400.

```bash
curl "https://gateway/api-specs?limit=20&offset=0" \
  -H "Authorization: Bearer $JWT"

curl "https://gateway/api-specs?has_tag=public&spec_version=3.1&sort_by=title&order=asc" \
  -H "Authorization: Bearer $JWT"
```

### `GET /api-specs/{id}` and `GET /api-specs/by-proxy/{proxy_id}`

Return the raw spec document. Supports `Accept` header content negotiation (`application/json` ↔ `application/yaml`) and conditional GET via `If-None-Match`. The `ETag` is representation-specific: verbatim responses use `"<content_hash>-json"` or `"<content_hash>-yaml"`, while format-converted responses use `"<content_hash>-<target>-from-<stored>-v1"`, where `content_hash` is the lower-case SHA-256 hex of the uncompressed stored bytes — so a cached tag never produces a false 304 across formats or conversions. Replay the exact ETag returned by a previous `GET` to short-circuit to **304 Not Modified** directly from lightweight metadata (a bare hash is not the tag). Wildcard `*` also short-circuits verbatim reads within the decompression cap, whereas on cross-format reads `*` defers **304** until bounded conversion validation succeeds and can still return **500** on conversion failure/oversize or **503** (`Retry-After: 1`) under per-connection response-budget backpressure.

```bash
# Retrieve as YAML (regardless of stored format)
curl https://gateway/api-specs/SPEC_ID \
  -H "Authorization: Bearer $JWT" \
  -H "Accept: application/yaml"

# Conditional GET -- capture and replay the exact returned ETag (same Accept)
ETAG=$(curl -sS -D - -o /dev/null https://gateway/api-specs/SPEC_ID \
  -H "Authorization: Bearer $JWT" \
  -H "Accept: application/yaml" | awk 'tolower($1)=="etag:"{print $2}' | tr -d '\r')
curl https://gateway/api-specs/SPEC_ID \
  -H "Authorization: Bearer $JWT" \
  -H "Accept: application/yaml" \
  -H "If-None-Match: $ETAG"

# Look up by proxy ID
curl https://gateway/api-specs/by-proxy/orders-proxy \
  -H "Authorization: Bearer $JWT"
```

### `PUT /api-specs/{id}`

Replaces the spec and recreates all **spec-owned** resources (those with `api_spec_id` matching this spec). Resources added manually to the same proxy via direct admin endpoints (`api_spec_id = null`) are not touched. `created_at` is preserved; `updated_at` and `content_hash` reflect the new document.

**Idempotent PUT**: if the submitted bundle produces the same resource hash as the stored one (e.g. only `info.description` changed), the proxy/upstream/plugin rows are left untouched — their `updated_at` does not advance and no polling or DP broadcast fires. The `api_specs` row is always updated. This makes PUT safe to call on every CI/CD deploy cycle.

### `DELETE /api-specs/{id}`

Deletes the spec and cascades:

- Spec-owned **proxy** is deleted → FK cascade removes its plugins (including any added manually after import).
- Spec-owned **upstream** is deleted if present. Upstreams without `api_spec_id` survive.
- Calling `DELETE /proxies/{id}` directly also removes the spec row via the `ON DELETE CASCADE` FK constraint.
- On standalone MongoDB, direct deletion of an API-spec-owned proxy returns
  `501 Not Implemented` before mutating the proxy, scoped plugins, owner spec,
  generated upstreams, or config-change rows. Configure
  `FERRUM_MONGO_REPLICA_SET` (or a `replicaSet` URL option) and retry. Direct
  deletion of a hand-managed proxy remains supported.
- Before a direct delete of an API-spec-owned proxy, Ferrum re-reads the
  current upstream and every cascade plugin with ownership metadata intact.
  Hand-owned rows remain hand-owned; foreign API-spec ownership, missing rows,
  or an ownership/scope shape that atomic recovery cannot reproduce returns 400
  without deleting the proxy.
- If the cascade would leave an invalid aggregate plugin graph, the API returns
  422 with validation failures and no resources are deleted. Direct proxy or
  plugin-config deletion reports the equivalent precondition failure as 400.
- Before deletion, the complete compensation snapshot is checked for ownership
  and restorable plugin shape. Foreign API-spec ownership, a global plugin tied
  to or explicitly associated with the deleted proxy, a proxy-scoped association
  targeting another proxy, a proxy-group plugin carrying `proxy_id`, or an
  embedded proxy association naming a missing config returns the structured 422
  validation-failure response without deleting anything, leaving the malformed
  graph available for operator repair.
- If namespace admission is lost after the delete commits, SQL backends and
  replica-set MongoDB restore the upstream, proxy, all spec-owned and hand-owned
  plugins removed by the cascade, associations, spec row, and config-change
  records in one transaction. Valid proxy-scoped configs without a reverse
  proxy association are restored in that same transaction and remain
  unattached. Reference validation is limited to this recovered proxy graph, so
  unrelated malformed associations remain available for in-band repair. Route
  uniqueness, namespace-wide guarded plugin composition, mTLS identity policy,
  and referenced-upstream existence are still rechecked inside the restore
  transaction after any intervening writer; a conflict rolls the complete
  restore back. Recovery validation uses the same configured backend egress
  policy and real-IP header as normal admin plugin validation. Standalone
  MongoDB cannot provide that boundary, so compensation fails before writing
  and leaves the route deleted rather than publishing a partially protected
  proxy.

### Cascade and ownership summary

| Operation | Spec-owned resources | Hand-added resources |
|---|---|---|
| `POST /api-specs` | Created; tagged with `api_spec_id` | — |
| `PUT /api-specs/{id}` | Replaced (deleted + re-inserted) | Survive unchanged |
| `DELETE /api-specs/{id}` | Proxy + plugins deleted; spec-owned upstream deleted | Non-spec upstreams survive |
| `DELETE /proxies/{id}` | Proxy, spec row, scoped plugins, and generated (spec-owned) upstreams deleted atomically on SQL/replica-set MongoDB; standalone MongoDB refuses before mutation | Last-referenced **hand-owned** upstream (`api_spec_id` null) is orphan-cleaned by default when the deleted proxy is itself hand-managed and no remaining proxy or `mesh_route_dispatch` plugin still references it. Pass `?cleanup_orphaned_upstream=false` to keep it. A shared hand-owned upstream survives. A spec-owned proxy that drifted onto a hand-owned upstream leaves that upstream in place. Direct `DELETE /upstreams/{id}` still returns 409 while referenced. |

### Mode behavior

| Mode | Write (`POST`/`PUT`/`DELETE`) | Read (`GET`) |
|---|---|---|
| `database` | Supported | Supported |
| `cp` | Supported — resources distributed to DPs via gRPC; spec stays on CP | Supported |
| `dp`, `file`, `mesh` | 403 (read-only) | 503 (no database) |

For the full extension contract, supported versions, validation rules, and worked examples, see [docs/api_specs.md](api_specs.md).

## Backend Egress Policy

### `GET /backend-egress-policy`

Returns bounded metadata about the **loaded backend address policy** used by
this process. `viewer`, `operator`, and `admin` JWTs may read it, including
viewer-key JWTs, on writable and read-only admin listeners. Metrics tokens,
metrics CIDR allowlists, and anonymous requests receive `401`; policy metadata
is not added to `/health`, `/status`, or metrics.

`X-Ferrum-Namespace` selects the authorization namespace (absent means `ferrum`).
Invalid headers return `400`. The viewer-key namespace ceiling always applies,
and a present JWT `ns` claim must include the selected namespace even when
`FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM` is off. With claim enforcement enabled,
including on a multi-namespace CP, a missing `ns` claim returns `403`. Denials
return no policy fields. The namespace need not already have stored resources.

```bash
curl -H "Authorization: Bearer $VIEWER_TOKEN" \
  -H "X-Ferrum-Namespace: ferrum" \
  http://localhost:9000/backend-egress-policy
```

A default serving gateway for `ferrum` responds with `Cache-Control: no-store`:

```json
{
  "schema_version": 2,
  "ip_classification": "ferrum-private-reserved-v1",
  "namespace": "ferrum",
  "policy_scope": "process",
  "enforcement_scope": "local-data-plane",
  "mode": "both",
  "mode_allowed_ip_classes": ["public", "private-reserved"],
  "mode_blocked_ip_classes": [],
  "dangerous_ranges_blocked": true,
  "allow_cidr_overrides_present": false,
  "deny_cidr_overrides_present": false,
  "evaluation_order": ["allow-cidrs", "deny-cidrs", "dangerous-ranges", "ip-mode"],
  "public_only_guaranteed": false
}
```

The snapshot comes from the immutable `BackendEgressPolicy` in `ProxyState` on
a serving process, or the loaded admin admission policy when there is no local
proxy. It does not reread environment strings, expose CIDRs, address lists,
entry counts, secrets, or backend names, or perform a DNS probe. Config reloads
do not change this process policy; changing it requires a process restart.

`policy_scope=process` means the same policy applies across namespaces.
`enforcement_scope` limits what the response proves:

| Value | Meaning |
| --- | --- |
| `local-data-plane` | A local `ProxyState` serves the requested namespace; metadata describes its backend address policy. |
| `unserved-namespace` | A local data plane exists but serves another namespace. |
| `admission-only` | CP with no local proxy; the top-level fields describe its configuration admission policy, without attesting any DP. `data_plane_attestation` separately reports its connected DPs (below). |
| `no-data-plane` | No local proxy or CP admission scope (for example `node_agent`). |

Mode class lists describe the **mode stage**, after overlays and the baseline:

| `mode` | `mode_allowed_ip_classes` | `mode_blocked_ip_classes` |
| --- | --- | --- |
| `both` (production default) | `["public", "private-reserved"]` | `[]` |
| `public` | `["public"]` | `["private-reserved"]` |
| `private` | `["private-reserved"]` | `["public"]` |

For `ip_classification=ferrum-private-reserved-v1`, `private-reserved` is the
existing Edge `is_private_ip` classification and `public` is its complement.
These are fixed Edge categories, not a promise to track a changing external
registry. The v1 classifier includes:

- IPv4 loopback, RFC1918, link-local, `0.0.0.0/8`, CGNAT `100.64.0.0/10`,
  `192.0.0.0/24` except globally reachable `192.0.0.9` and `192.0.0.10`,
  documentation `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, deprecated
  6to4 relay `192.88.99.0/24`, benchmarking `198.18.0.0/15`, multicast
  `224.0.0.0/4`, reserved/broadcast `240.0.0.0/4`, and the Azure WireServer
  address `168.63.129.16`.
- IPv6 unspecified/loopback, discard-only `100::/64`, dummy `100:0:0:1::/64`,
  documentation `2001:db8::/32`, deprecated 6to4 `2002::/16`, ULA `fc00::/7`,
  link-local `fe80::/10`, multicast `ff00::/8`, and `2001::/23` except the
  globally reachable `2001:1::1`, `2001:1::2`, `2001:1::3`, `2001:3::/32`,
  `2001:4:112::/48`, `2001:20::/28`, and `2001:30::/28` assignments.
- IPv4-mapped and compatible IPv6 use the embedded IPv4 classification.
  Well-known NAT64 `64:ff9b::/96` uses its embedded IPv4 classification; local-use
  NAT64 `64:ff9b:1::/48` is private/reserved as a whole.

`evaluation_order` is fixed: explicit allow CIDRs, explicit deny CIDRs, dangerous
baseline, then mode (first match wins). CIDR rules also consider recognized
embedded IPv4 addresses. An ambiguous local-use NAT64 address must pass the
full policy for both contiguous and RFC 6052 /48 IPv4 decodings, then the policy
for the original IPv6 address. An allow on one decoding cannot excuse a denied
other decoding. The endpoint reports the existing evaluator; it does not
implement a second classifier or change connection behavior.

`dangerous_ranges_blocked=true` (production default) blocks IPv4 link-local,
`0.0.0.0/8`, multicast, and limited broadcast; IPv6 unspecified, link-local, and
multicast; the exact
[metadata hosts outside link-local](configuration.md#backend-egress--ssrf-protection);
and recognized embedded equivalents. Ordinary loopback and
RFC1918/ULA remain reachable under the default `both` mode. Explicit allow CIDRs
override the baseline and mode, so baseline-on **does not mean public-only**.
The two override-presence booleans disclose only whether parsed lists are
nonempty; operators' network topology stays private.

`public_only_guaranteed` is true exactly for `enforcement_scope=local-data-plane`
and `mode=public` with no allow CIDR overrides. It is always false for
`admission-only`, `unserved-namespace`, and `no-data-plane`: those processes do
not enforce the reported policy for the selected namespace. (Schema version 1
reported the policy-only value, including `true` on a public-mode CP.) Deny
overrides only restrict and do not invalidate this guarantee.
Even a wholly public allow list yields false: the endpoint conservatively
refuses to certify undisclosed overrides. False does not prove that a private
address is reachable (for example, a deny list might block everything).

### Data-plane attestation on a control plane

On a CP (`enforcement_scope=admission-only`) the response also carries
`data_plane_attestation`. Each data plane reports bounded metadata about its own
loaded policy on `ConfigSync.Subscribe` (mode and the three presence flags, never
CIDRs, addresses or counts), and the CP keeps it for as long as that Subscribe
stream is connected. The CP records one entry per live Subscribe stream, keyed
by namespace, authenticated principal, node id and a per-stream sequence
number, so streams that share a node id (the same id in another namespace,
shared-principal replicas, or a reconnect that overlaps the old stream) never
replace or hide each other, and a stream's disconnect removes only its own
entry. The object lists only the streams connected for the selected namespace,
so a namespace-scoped reader never sees another namespace's nodes, and another
namespace's Subscribe never changes this namespace's view:

```json
"data_plane_attestation": {
  "source": "configsync-subscribe",
  "connected_data_planes": 2,
  "reporting_data_planes": 2,
  "unknown_data_planes": 0,
  "weakest_policy": {
    "mode": "public",
    "mode_allowed_ip_classes": ["public"],
    "mode_blocked_ip_classes": ["private-reserved"],
    "dangerous_ranges_blocked": true,
    "allow_cidr_overrides_present": false,
    "deny_cidr_overrides_present": false,
    "public_only_guaranteed": true
  },
  "weakest_policy_complete": true,
  "all_connected_public_only_guaranteed": true,
  "data_planes": [
    {
      "node_id": "dp-a",
      "connected_at": "2026-10-06T12:00:00+00:00",
      "attestation": "reported",
      "policy": { "mode": "public", "...": "same fields as weakest_policy" }
    }
  ]
}
```

- `connected_data_planes` counts live Subscribe **streams**, not distinct node
  ids: each stream is one entry in `data_planes` and weakens the aggregate on
  its own. Two streams for one `node_id` (for example an old `both` pod and its
  `public` replacement during a rollout that share a principal) are both listed,
  and the weakest policy is `both` until the old stream disconnects.
- `data_planes` is sorted by `node_id`, then `connected_at`. Entries carry no
  build version: the ConfigSync build gate pins every DP to the CP's own build,
  and `GET /cluster` still reports `version`. Each `policy` uses
  the top-level field meanings for a local data plane: `public_only_guaranteed`
  is true exactly for `mode=public` with no allow CIDR overrides.
- `attestation` is `reported` for a recognised report, or `unknown` (with
  `policy: null`) when the DP sent none or an unrecognised mode.
- `weakest_policy` combines the reporting DPs field by field, keeping the least
  restrictive value: the mode admitting the union of their mode-stage classes
  (`public` + `private` is `both`), `dangerous_ranges_blocked` only if every DP
  blocks, allow overrides if any DP has them, deny overrides only if every DP
  has them. It is `null` when no DP reported and omits unknown DPs.
- `weakest_policy_complete` is true only when at least one DP is connected and
  every connected DP reported.
- `all_connected_public_only_guaranteed` is true only when
  `weakest_policy_complete` is true and every connected DP reports
  `public_only_guaranteed`. An unknown DP or an empty set makes it false.

The CP's own top-level fields keep their `admission-only` meaning;
`public_only_guaranteed` there stays false. The object is optional and absent on
every non-CP response, so `schema_version` remains `2` (a new optional property
within a major version, per the ferrum-contracts versioning rules).

The attestation has limits. Reports come from JWT-authenticated DPs that run the
CP's exact build (the ConfigSync build identity gate), but each is the DP's
self-description, not a cryptographic attestation of its host. The set is a
point-in-time view of connected Subscribe streams: a DP that is partitioned
from the CP keeps serving its cached config but is not listed, and a DP using
another control plane is never seen. Consumers should require
`all_connected_public_only_guaranteed=true` **and** require a count of distinct
`node_id` values in `data_planes` that reaches the number of data-plane
processes they expect for the namespace. Each Edge DP process subscribes under
its own random `node_id`; `connected_data_planes` counts streams, so a
reconnect overlap can count one process twice. Replicas that share one node id
(externally minted DP JWTs) count once, so the check fails closed for them.
`GET /cluster` shows the same per-stream reports for every namespace.

Authorization: this endpoint is open to `viewer` tokens and viewer-key
ceilings for the authorized namespace, so on a CP it discloses that
namespace's DP `node_id`s, connection times and reported policy metadata. It
discloses nothing about other namespaces and no build versions.

### Consumer guidance

A control plane requiring public-only upstreams must check the serving gateway
for its namespace, recognize schema version 2 and its complete vocabulary,
require `enforcement_scope=local-data-plane`, and require
`public_only_guaranteed=true`. Missing endpoints/fields, unknown versions or
labels, authorization failures, unserved namespaces, CP-only metadata, and
weaker policies must block publication. Recheck every serving DP and after
gateway replacement/restart; a CP's policy is not distributed as proof of a
DP's environment. In CP/DP deployments, a consumer that cannot reach every DP's
admin API may instead read the CP's `data_plane_attestation` for the namespace
and require `all_connected_public_only_guaranteed=true` together with the
expected connected inventory, within the limits described above. Consumers
allowing private upstreams must explicitly define which known modes/overrides
they accept rather than treating an unknown value as permissive.

This is a policy snapshot, not DNS validation or a socket-connect test. It
does not attest external firewall rules or add enforcement to outbound paths.
Existing backend enforcement and its documented path limitations remain
unchanged; see [Backend egress / SSRF protection](configuration.md#backend-egress--ssrf-protection).
The response and classification identifiers are contract vocabulary; changing
their meaning requires a versioned contract update in `ferrum-contracts`.

## Backend Capability Registry

Ferrum Edge classifies each HTTP-family backend target's protocol support (HTTP/1.1, HTTP/2 over TLS, HTTP/3, gRPC-over-TLS, h2c) at startup and on a periodic background refresh (`FERRUM_BACKEND_CAPABILITY_REFRESH_INTERVAL_SECS`, default 24h). The hot path consults this registry to decide whether to route plain HTTPS traffic through the native H3 pool, the direct HTTP/2 pool, or the generic reqwest path without per-request probing. See [docs/http3.md](http3.md) for the underlying design.

Plaintext HTTP backends are still probed for prior-knowledge h2c because gRPC is a runtime flavor, not a scheme — a single `http` origin may carry native gRPC. That probe uses the same pool handshake as live gRPC, but with explicit capability-probe context: an expected HTTP/1.1 classification miss (`h2c handshake failed`) is a debug-level event, including on SIGHUP refresh, and does not emit `WARN` at the documented default `FERRUM_LOG_LEVEL=warn`. Request-time gRPC establishment failures, probe dial timeouts, port exhaustion, and unexpected candidate connection/handshake failures remain `WARN`/`ERROR`. Secrets and credential metadata are never included in these lines.

An HTTPS target's entry is published in two stages. The HTTP/2-over-TLS verdict (`plain_http.h2_tls`, `grpc_transport.h2_tls`, `plain_http.h1`) is written as soon as that probe answers; the HTTP/3 verdict follows when its probe finishes, which against a backend with no QUIC listener is the probe timeout (`backend_connect_timeout_ms`, capped at 5 s). While a background refresh is between the two, `GET /backend-capabilities` shows the new HTTP/2 classification next to the **previous** `plain_http.h3` value — `"unknown"` for a target that has never been classified. Poll for the field you need rather than for the entry's existence. Startup warmup and `POST /backend-capabilities/refresh` return only after both stages, so the state they leave is complete.

Two JWT-authenticated endpoints let operators inspect and force-refresh the registry at runtime.

### `GET /backend-capabilities`

Returns every cached entry keyed by the deduplicated backend-target identity the registry uses internally: scheme, host, port, `dns_override`, the effective backend TLS identity and policy (CA, client cert/key, SNI, SAN digest, verify flag, optional `tlsrefused`/`noglobalid` markers, and the `svidg=` segment, `svidg=static` here), plus HBONE port, dial host, and peer SPIFFE identity for targets tagged `mesh.hbone=true`. The key is an opaque internal connection identity; its field layout may change.

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/backend-capabilities
```

Response:

```json
{
  "entries": [
    {
      "key": "https|api.example.internal|443|…|1|svidg=static|",
      "plain_http": {
        "h1": "supported",
        "h2_tls": "supported",
        "h3": "supported"
      },
      "grpc_transport": {
        "h2_tls": "supported",
        "h2c": "unknown"
      },
      "hbone": "unsupported",
      "last_probe_at_unix_secs": 1714003200,
      "last_probe_error": null
    },
    {
      "key": "https|legacy.example.internal|443|…|0|svidg=static|",
      "plain_http": {
        "h1": "supported",
        "h2_tls": "unsupported",
        "h3": "unsupported"
      },
      "grpc_transport": {
        "h2_tls": "unsupported",
        "h2c": "unknown"
      },
      "hbone": "unknown",
      "last_probe_at_unix_secs": 1714003200,
      "last_probe_error": "H2/TLS downgraded after ALPN-negotiated HTTP/1.1 on request path"
    }
  ]
}
```

Field semantics:

- **`key`** — stable identity used by the router to look up the entry. Safe to match across responses to detect churn.
- **`plain_http.{h1, h2_tls, h3}`** — whether the native dispatch path for plain HTTP traffic may use HTTP/1.1 (always true for reachable HTTPS backends), the direct HTTP/2 pool (`h2_tls`), or the native HTTP/3 pool (`h3`). Values: `"supported"`, `"unsupported"`, or `"unknown"` (not yet probed). `"unknown"` and `"unsupported"` both cause the hot path to fall back through the reqwest HTTP/1.1+HTTP/2 client.
- **`grpc_transport.{h2_tls, h2c}`** — same semantics for gRPC. `h2c` is native gRPC over plaintext HTTP/2 prior-knowledge; rarely deployed.
- **`hbone`** — gateway-to-mesh HBONE support for upstream targets tagged `mesh.hbone=true`. `"supported"` means the gateway can open HTTP/2 CONNECT over SPIFFE mTLS to the sidecar port, `"unsupported"` skips the tunnel after definitive identity/TLS configuration evidence, and `"unknown"` is used when the target is not HBONE-tagged, the gateway has no SVID, the probe has not completed, or a cold probe hit only a transient DNS/connect/timeout or post-TLS HTTP/2 preface/handshake failure. Those transient failures preserve an existing verdict and never permanently poison HBONE during a rolling peer restart.
- **`last_probe_at_unix_secs`** — epoch seconds of the most recent probe or live-traffic downgrade. Updates on every refresh AND on each live `mark_h2_tls_unsupported` / `mark_h3_unsupported` / `mark_hbone_unsupported` invocation.
- **`last_probe_error`** — human-readable error string set when the last classification update came from a live-traffic downgrade (ALPN mismatch, QUIC failure, definitive HBONE identity/TLS configuration failure) or from a genuine probe failure (TLS config error, connection error on an HTTPS backend, or a transient HBONE reachability failure whose classification was preserved). `null` when the most recent update classified the backend cleanly. Expected-unsupported outcomes (h2c on plaintext HTTP, H3 on most HTTPS backends, untagged HBONE, per-request HBONE CONNECT rejection) do NOT populate this field — only genuine errors / live downgrades do. An H3 probe failure against a target the registry had already classified `h3: supported` always populates it, including when a transient DNS/connect/refused/timeout class preserves the previous classification instead of downgrading it — that record is intentionally stale and the operator should see why.

Use cases:

- **Routing-decision debugging**: "Why did this H3-capable backend just fall back to reqwest?" → check `last_probe_error`.
- **Protocol-rollout monitoring**: poll after enabling H3 on a backend fleet to verify every target flipped to `h3: "supported"`.
- **Stale-cache auditing**: verify `last_probe_at_unix_secs` is within your expected refresh interval.

### `POST /backend-capabilities/refresh`

Force an immediate, synchronous classification pass over every HTTP-family backend in the current config. Blocks until the coalesced refresh pass completes (bounded by `FERRUM_POOL_WARMUP_CONCURRENCY` parallelism + per-probe timeout). Concurrent requests collapse onto the shared `RefreshCoalescer`, so at most one probe fan-out runs at a time; additional callers wait for the in-flight pass instead of spawning duplicate work.

This operational recovery endpoint is available in every proxy-serving mode,
including read-only file, DP, and mesh admin states. It does not persist a
configuration or database mutation. It requires a valid admin JWT with the
`operator` role; a viewer token is refused with `403 Forbidden`.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:9000/backend-capabilities/refresh
```

Response when this request drove the pass:

```json
{
  "status": "refreshed"
}
```

Response when a refresh was already in flight and this request joined it:

```json
{
  "status": "joined"
}
```

Use after:

- Deliberately toggling a backend's H3 / H2 support without waiting for the 24h timer.
- Rotating backend TLS material that the previous probe didn't see.
- Manually resolving an incident where the cache is known stale (e.g., backend came back online after a QUIC failure downgraded `h3` or a definitive HBONE identity/TLS configuration failure downgraded `hbone` to `unsupported`).

Because this endpoint is **synchronous**, callers can assert on the post-refresh state by immediately issuing `GET /backend-capabilities` afterward. Request body is ignored; no fields are required.

### No payload data exposed

The registry stores only protocol classifications and probe timestamps — never request bodies, credentials, TLS keys, or anything resembling user payload. Both endpoints are safe to expose in any environment where admin JWTs are issued.

### Related environment variables

- `FERRUM_BACKEND_CAPABILITY_REFRESH_INTERVAL_SECS` — periodic refresh cadence (default `86400`).
- `FERRUM_POOL_WARMUP_ENABLED` — when `true`, the initial classification runs synchronously during startup; when `false`, the gateway issues the first refresh in the background and reports ready before it completes (DP mode always gates readiness on first-refresh completion regardless).
- `FERRUM_POOL_WARMUP_CONCURRENCY` — parallelism cap for both startup and refresh probe passes.

## Node-Waypoint Identities (mesh `NodeWaypoint` topology)

The node-waypoint topology accepts traffic on behalf of many pods on the same node. Each pod's identity is enrolled into a per-resolver index keyed by Kubernetes pod UID; the eBPF data path records the socket cookie and original destination per outbound connection. `GET /node-waypoint/identities` exposes the live snapshot of that index so operators can answer "which pods is this waypoint actually serving?" without scraping eBPF maps.

The endpoint returns `503 Service Unavailable` with `"proxy_state unavailable in this mode"` when `proxy_state` is not wired (typical `cp` mode). It returns `404 Not Found` when the node-waypoint resolver is not installed on `ProxyState` — including mesh modes other than `NodeWaypoint` topology. This avoids surfacing an empty stub list that could be mistaken for "no pods enrolled yet" on a sidecar/ambient/east-west/egress-gateway DP.

### `GET /node-waypoint/identities`

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/node-waypoint/identities
```

Response:

```json
{
  "identity_count": 2,
  "cookies": {
    "orig_dst4": 17,
    "orig_dst6": 0
  },
  "identities": [
    {
      "pod_uid": "11111111-1111-1111-1111-111111111111",
      "spiffe_id": "spiffe://cluster.local/ns/default/sa/api",
      "workload_spiffe_hash": 7034895985921056185,
      "orig_dst4_cookies": 5,
      "orig_dst6_cookies": 0,
      "has_policy_scope": true
    },
    {
      "pod_uid": "22222222-2222-2222-2222-222222222222",
      "spiffe_id": "spiffe://cluster.local/ns/default/sa/billing",
      "workload_spiffe_hash": 11217503067615104173,
      "orig_dst4_cookies": 12,
      "orig_dst6_cookies": 0,
      "has_policy_scope": false
    }
  ]
}
```

Field semantics:

- `pod_uid` — hyphenated lowercase UUID matching the Kubernetes `metadata.uid` operators see in `kubectl get pod -o yaml`.
- `spiffe_id` — SPIFFE ID assigned to that pod's service account (`spiffe://{trust_domain}/ns/{namespace}/sa/{service_account}` by convention).
- `workload_spiffe_hash` — first 8 bytes of SHA-256 over the SPIFFE ID, big-endian as `u64`. Matches the value the eBPF `OrigDst{4,6}` map carries for cross-correlation with `node_agent` telemetry.
- `orig_dst4_cookies` / `orig_dst6_cookies` — number of socket cookies currently mapped to this pod via the IPv4 / IPv6 original-destination map. `0` means the pod is enrolled but has no in-flight outbound connection on that family.
- `has_policy_scope` — `true` iff a per-pod `PolicyScopeCache` is derived for this pod from the accepted mesh slice's workload metadata. When `false`, the pod's workload is not in the live slice generation, so mesh-authz **fails closed** (rejects with 403) if any namespace- or selector-scoped policy is configured; a mesh with only mesh-wide policies stays fully evaluable and falls through to mesh-wide-only.

`identities` is sorted by `pod_uid` so polling produces stable output. Entries with zero cookies are kept — enrolled-but-idle pods are operationally interesting (the cookie count answers "is this pod taking traffic?").

The endpoint is cold-path: it iterates the unified cookie-record map and identity map, then reads the policy-scope snapshot. Don't poll faster than a few times per second on a busy node.

## Service-Waypoint Services (mesh `ServiceWaypoint` topology)

The service-waypoint topology accepts HBONE traffic for services bound to one GAMMA waypoint. `GET /service-waypoint/services` exposes the currently installed slice projection so operators can answer "which services is this waypoint actually serving?" without inspecting raw Gateway API resources.

The endpoint returns `404 Not Found` when service-waypoint topology is not active, when no mesh slice has been installed yet, or when the installed slice has no `waypoint_name`. This avoids surfacing an empty stub list on unrelated sidecar/ambient/node-waypoint/east-west/egress DPs. (A mesh DP binds its admin listener only after its first slice, so the "no slice yet" case is not observable over HTTP.)

### `GET /service-waypoint/services`

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/service-waypoint/services
```

Response:

```json
{
  "waypoint_name": "api-waypoint",
  "namespace": "default",
  "service_count": 2,
  "services": [
    {
      "namespace": "default",
      "name": "reviews",
      "ports": [8080],
      "workload_count": 3,
      "l7_http_ports": [8080],
      "virtual_service_route_count": 1
    },
    {
      "namespace": "default",
      "name": "ratings",
      "ports": [8081],
      "workload_count": 1,
      "l7_http_ports": [8081],
      "virtual_service_route_count": 0
    }
  ]
}
```

Field semantics:

- `waypoint_name` — the `FERRUM_MESH_WAYPOINT_NAME` / native `MeshSubscribe` binding name used to build this slice.
- `namespace` — the namespace of the installed mesh slice.
- `service_count` — number of services admitted into the slice for this waypoint.
- `services[].ports` — service ports from the admitted `MeshService`; port protocol metadata is intentionally omitted from this compact operability view.
- `services[].workload_count` — number of workload SPIFFE references behind that service in the installed slice.
- `services[].l7_http_ports` — HTTP-family ports of the Service that this waypoint terminates L7 HTTP for (issues #7500/#7501), ascending, including bound virtual Services with zero backing workloads (which serve carried `VirtualService` routes and return `503` when unmatched). Empty when the Service is not bound by a binding that claims service traffic (`waypoint_for` `service` or `all`), or when it declares no HTTP-family ports. Stream-family ports never appear. Read from the generation the proxy currently serves.
- `services[].virtual_service_route_count` — number of distinct materialized VirtualService route proxies attached to the bound Service in that generation (a route attaches to the Service its hosts name, not to its split legs). It counts data-plane routes, not authored `http[]` entries: one entry with several `match` clauses can materialize several route proxies. Route rules and match predicates are not exposed.

`services` are returned in slice order. The payload exposes service names, namespaces, ports, workload counts, L7 ports, and route counts, but no route rules, request bodies, credentials, or backend TLS material.

## Mesh Config Drift (mesh mode)

`GET /mesh/config-drift` is JWT-authenticated and mesh-only. It returns a structured "where is this DP relative to the CP's last push?" view: accepted-slice fingerprint, per-kind resource counts, `source_protocol`/`source_cp_url`, optional xDS `convergence`, RTDS `runtime_overlay` (included by default; omit it with `?include_overlay=false`), and the authoritative `revision` block. It sees only what this DP has accepted into the proxy runtime — cross-DP comparison is done by operator tooling that walks `/mesh/config-drift` on every member of a deployment and diffs the fingerprints.

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/mesh/config-drift
```

Returns `404 Not Found` outside mesh mode (no `mesh_runtime_state`). A mesh DP binds its admin listeners only after it accepts its first slice, for every `FERRUM_MESH_CONFIG_PROTOCOL`, so this endpoint is not reachable before then: the admin port refuses connections. Diagnose a DP that has not converged from its logs (see [docs/mesh.md](mesh.md#config-drift-introspection)). See [docs/mesh.md](mesh.md#authoritative-config-revisions-and-stale-fallback-rejection) for revision semantics and [openapi.yaml](../openapi.yaml) for the full response schema.

## Mesh Config Revision Reset (mesh mode)

`POST /mesh/config-revision/reset` clears this DP's accepted authoritative config revision so the next mesh slice from **any** config authority is eligible again. Requires JWT authentication and the **`operator`** role (`403 Forbidden` without it). Returns `404 Not Found` outside mesh mode. This lowers a fail-closed freshness guard, so it requires explicit operator confirmation via `?confirm=true` (same pattern as destructive namespace and restore operations) and leaves a durable audit record when `FERRUM_ADMIN_AUDIT_ENABLED` is on. Mesh mode has no configuration database, so that record is kept in the bounded local audit retention file (`admin-audit-retention.json` in `FERRUM_ADMIN_AUDIT_FALLBACK_PATH`; see [Modes without a configuration database](#modes-without-a-configuration-database)). On success returns `200 OK`:

```json
{
  "status": "reset",
  "cleared_revision": {
    "authority": "db",
    "sequence": 4821
  }
}
```

`cleared_revision` is `null` when the gate held no accepted revision.

Use this for the one case that is never auto-adopted: a sequence rewind **inside** one authority (for example a config store restored from backup without bumping `FERRUM_MESH_CONFIG_AUTHORITY_ID`). Foreign-authority adoption uses `FERRUM_MESH_CONFIG_REVISION_ADOPT_SECS` instead; fleet-wide ordering-domain resets are preferably done by bumping `FERRUM_MESH_CONFIG_AUTHORITY_ID` or `FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID` so every DP adopts through the normal grace period without a per-DP call. The reset installs nothing itself — the next slice still has to pass subscription binding and update validation. Pair with `GET /mesh/config-drift` to confirm convergence after recovery.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" "http://localhost:9000/mesh/config-revision/reset?confirm=true"
```

## Mesh Slice Drift (CP mode)

`GET /mesh/slice-drift` is JWT-authenticated and **control-plane only**. It reports per-authenticated mesh data plane desired / sent / acknowledged / applied / rejected slice-version watermarks so operators can spot stuck, partitioned, or repeatedly rejecting DPs after a successful CP reconciliation. `acknowledged` is the DP's install-time acceptance and `applied` is its proxy-runtime acceptance; only `applied` converges a row (issue #4812).

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/mesh/slice-drift
```

Returns `404` outside CP mode. Returns `400` for an invalid `X-Ferrum-Namespace` header. Returns `200` with an empty `data_planes` list when CP mode is active but no local `MeshSubscribe` DP has connected yet. Desired versions reflect actual per-DP projected content changes, not global reload timestamps; rejection diagnostics retain only a closed `rejected.stage` (`install` / `runtime`) and `rejected.reason` label mapped from the DP's wire enum, and no caller-supplied text is ever accepted or retained.

This surface is **observability only and never gates mesh configuration delivery**: a DP the bounded registry declines to track (4096-identity cap, oversized retained selector) is still served its full mesh slice, it simply does not appear in `data_planes`. A missing DP therefore means "not tracked, not connected, or not using `FERRUM_MESH_CONFIG_PROTOCOL=native`", not "not configured" — cross-check `GET /cluster` for the connected set. On fleets above 256 tracked identities the published watermarks may lag live state by up to one maintenance interval while high-frequency send/ACK updates coalesce.

Pair with each DP's `GET /mesh/config-drift` for the DP-local applied fingerprint. See [docs/mesh.md](mesh.md#cp-get-meshslice-drift-contract) for field semantics, retention, session-bound ACK/NACK wiring, and strict version admission.

## Mesh Service Graph (mesh mode)

`GET /mesh/service-graph` returns the live HTTP-family mesh service graph aggregated from the auto-injected `workload_metrics` plugin. It is JWT-authenticated and contains only identity, workload, protocol, and RED-counter metadata; request bodies, headers, and credentials are never stored.

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/mesh/service-graph
```

Response:

```json
{
  "generated_at": "2026-05-17T16:30:00Z",
  "generated_at_unix_ms": 1779035400000,
  "edge_count": 1,
  "edges": [
    {
      "source_principal": "spiffe://cluster.local/ns/default/sa/frontend",
      "source_workload": "frontend",
      "source_namespace": "default",
      "source_app": "frontend",
      "source_service": "frontend",
      "destination_principal": "spiffe://cluster.local/ns/default/sa/reviews",
      "destination_workload": "reviews",
      "destination_namespace": "default",
      "destination_app": "reviews",
      "destination_service": "reviews",
      "request_protocol": "http",
      "connection_security_policy": "mutual_tls",
      "requests_total": 1250,
      "errors_total": 3,
      "duration_ms_total": 8420.5,
      "duration_ms_avg": 6.7364,
      "last_seen": "2026-05-17T16:29:58Z",
      "last_seen_unix_ms": 1779035398000
    }
  ]
}
```

The graph is node-local. In CP/DP or multi-replica mesh deployments, query each data plane and aggregate externally. The admin read path serves an `ArcSwap` snapshot, so frequent polling does not iterate live request counters.

## Mesh Egress Scope (mesh mode)

Two JWT-authenticated endpoints expose the live Sidecar egress scope for operability and pre-enforcement validation. They are mesh-only. `GET /mesh/egress-scope` returns `503 Service Unavailable` with `"No proxy state available"` when `proxy_state` is unwired (typical `cp` mode). Both endpoints return `404 Not Found` outside mesh mode or before an egress-scope snapshot exists.

### `GET /mesh/egress-scope`

Returns the current workload's resolved egress scope: namespace, admitted services, admitted service-entries, admitted destination-rules, the deduplicated `known_destinations` host list used by the outbound registry, dry-run status, and admit/deny service and DestinationRule counts.

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/mesh/egress-scope
```

Response (truncated):

```json
{
  "namespace": "alpha",
  "scope": {
    "sidecar_enforced": false,
    "dry_run": true,
    "sidecar_applied": false,
    "sidecar_admitted_services": 1,
    "sidecar_denied_services": 1,
    "sidecar_admitted_destination_rules": 1,
    "sidecar_denied_destination_rules": 0,
    "services": [
      {
        "namespace": "alpha",
        "name": "reviews",
        "hosts": ["reviews.alpha.svc.cluster.local"],
        "ports": [8080]
      }
    ],
    "destination_rules": [
      {"namespace": "alpha", "name": "reviews", "hosts": ["reviews.alpha.svc.cluster.local"]}
    ],
    "known_destinations": ["reviews.alpha.svc.cluster.local:8080"]
  },
  "health": {
    "sidecar_admitted_services": 1,
    "sidecar_denied_services": 1
  }
}
```

**Disclosure surface**: the payload reveals the mesh topology shape the current workload can reach — service names, namespaces, hosts, ports, FQDN aliases. This is not secret traffic data (no bodies, headers, or credentials), but operators wiring this into long-running scrapers should still scope JWT issuance accordingly.

Returns `503 Service Unavailable` when proxy state is not yet available, `404 Not Found` when no active mesh egress scope has been installed, and `400 Bad Request` for an invalid `X-Ferrum-Namespace` header.

### `POST /mesh/egress-scope/test`

Dry-runs a candidate destination against the current scope. Accepts a JSON object with `host` (required) and `port` (optional). Returns whether the destination is admitted by the resolved scope. Never mutates slice state. `host` may embed a port (`reviews.alpha.svc.cluster.local:8080`, `[2001:db8::1]:443`) using the data-plane grammar (decimal 1–65535, leading zeros allowed); an explicit `port` overrides it. Any other suffix (`:0`, `:+8080`, `:http`) stays part of the host and the candidate is reported as a `deny`, matching how the `mesh_outbound_registry` plugin judges that `Host`.

Requires an `operator` or `admin` JWT (see the role table under
[Authentication](#authentication)); a `viewer` token gets `403`, although it
can read `GET /mesh/egress-scope`. The route reads a request body, and every
body-consuming admin route is role-gated before the body is buffered. Because
it never mutates slice state, it remains available in read-only mesh and DP
admin states.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"host":"reviews.alpha.svc.cluster.local","port":8080}' \
  http://localhost:9000/mesh/egress-scope/test
```

Response:

```json
{
  "allowed": true,
  "decision": "admit",
  "host": "reviews.alpha.svc.cluster.local",
  "port": 8080,
  "dry_run": true
}
```

The handler memoises the resolved `OutboundRegistry` against the installed snapshot, so repeated calls do not re-parse `known_destinations` on every request.

Returns `503` when proxy state is unavailable, `404` when no active mesh egress scope, `403` when the token lacks the `operator` role, `413` when the body exceeds the 1 MiB shared cap, and `400` when the body is not valid JSON / `host` is missing or empty / `port` is `0`.

### Related environment variables

- `FERRUM_MESH_SIDECAR_ENFORCED` — gates the slice-narrowing pass (default `false`).
- `FERRUM_MESH_SIDECAR_ENFORCED_DRY_RUN` — computes the scope and exposes it through these endpoints while leaving the slice unenforced.

## Mesh Remote Clusters (mesh mode)

### `GET /mesh/remote-clusters`

JWT-authenticated, mesh-only introspection of the data plane's view of multicluster east-west discovery. Operators previously inferred remote-cluster state only indirectly from `GET /mesh/config-drift` workload/service `resources` counts; this endpoint names the remote clusters directly and distinguishes "configured but never polled" from "not configured".

Two views are returned:

- `discovered` — remote clusters this DP has successfully polled over the native `MeshSubscribe` stream (cross-cluster endpoint discovery), keyed and sorted by `cluster_name`, each with per-cluster `workload_count` / `service_count`, the `fetched_at_unix_seconds` of the last successful poll, and the derived `age_seconds`. `age_seconds` measures time since the last successful **poll**, not the last endpoint **change**: a stable cluster whose endpoints have not changed still has its `fetched_at_unix_seconds` refreshed on every successful poll, so a healthy-but-static remote cluster does not look stale. This view is scoped to the **accepted** slice's configured remote clusters (matched by `cluster_name` and `trust_domain`): a cluster present in the discovery store but absent from the accepted config — e.g. left over from a slice the proxy rejected — is omitted, so an invalid slice never appears as live discovery. Empty when discovery is disabled (`FERRUM_MESH_REMOTE_DISCOVERY_POLL_INTERVAL_SECONDS` is `0`), no slice has been accepted, no remote cluster is trust-eligible, or no poll has succeeded yet.
- `configured` — remote clusters declared in the **accepted** slice's multicluster config: name, trust domain, network, and whether a control plane (`control_plane_configured`) / federation endpoint (`federation_endpoint_configured`) is set, plus the derived `discovery_audience` (`ferrum-mesh-discovery:<cluster_name>`, present only when a control plane is configured) this data plane binds that cluster's remote-discovery token to — the peer control plane's `FERRUM_MESH_CLUSTER_AUDIENCE` must produce the same value or the poll is refused. Each carries a `discovered` flag cross-referencing the scoped `discovered` view, plus `outbound_trust_active`, `inbound_trust_active`, `trust_source`, and polled-bundle freshness when available so asymmetric trust and fail-closed bootstrap are visible.

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:9000/mesh/remote-clusters
```

Response:

```json
{
  "discovery_enabled": true,
  "discovered": [
    {
      "cluster_name": "remote-east",
      "trust_domain": "east.example.com",
      "network": "net2",
      "workload_count": 12,
      "service_count": 3,
      "fetched_at_unix_seconds": 1747595531,
      "age_seconds": 8
    }
  ],
  "configured": [
    {
      "cluster_name": "remote-east",
      "trust_domain": "east.example.com",
      "network": "net2",
      "control_plane_configured": true,
      "federation_endpoint_configured": true,
      "discovery_audience": "ferrum-mesh-discovery:remote-east",
      "discovered": true,
      "outbound_trust_active": true,
      "inbound_trust_active": true,
      "trust_source": "polled",
      "trust_bundle_fetched_at_unix_seconds": 1747595530,
      "trust_bundle_age_seconds": 9
    },
    {
      "cluster_name": "remote-west",
      "trust_domain": "west.example.com",
      "control_plane_configured": false,
      "federation_endpoint_configured": true,
      "discovered": false,
      "outbound_trust_active": false,
      "inbound_trust_active": false,
      "trust_source": "blocked_pending_poll"
    }
  ]
}
```

**Disclosure surface**: the payload reveals the cross-cluster topology shape the DP participates in — remote cluster names, trust domains, networks, and per-cluster endpoint counts. It deliberately omits raw workload addresses, SPIFFE IDs, and the control-plane / federation URLs themselves (those are reported only as booleans), keeping the same sensitive detail that `/mesh/config-drift` keeps off `/metrics` behind the JWT.

Returns `404 Not Found` outside mesh mode (when the mesh runtime state is not wired into the admin API). In mesh mode with nothing configured or discovered yet, both lists are empty (a `200`, not a `404`). A mesh DP binds its admin listener only after its first slice, so this endpoint is unreachable before then.

### Related environment variables

- `FERRUM_MESH_REMOTE_DISCOVERY_POLL_INTERVAL_SECONDS` — poll interval for cross-cluster endpoint discovery; `0` (default) disables it and forces `discovered` empty.
- `FERRUM_MESH_REMOTE_DISCOVERY_POLL_TIMEOUT_SECONDS` — per-poll request timeout (default `30`).

## Mesh Federation (mesh mode)

`GET /mesh/federation` is JWT-authenticated and mesh-only. It returns the currently cached cross-cluster SPIFFE trust bundles fetched by the federation poller — the poller hits each `MultiClusterConfig.remote_clusters[].federation_endpoint` at `FERRUM_MESH_FEDERATION_POLL_INTERVAL_SECONDS` and overlays the validated bundle on `TrustBundleSet.federated`. Each entry reports the originating cluster name, trust domain, endpoint origin (`scheme://host[:port]` only — userinfo, path, query, and fragment of the configured `federation_endpoint` are never returned, since they may carry credentials), fetch timestamp, derived bundle age, and X.509/JWT authority counts. Returns `404` outside mesh mode or before any federation bundle has been cached. Raw workload addresses and bundle contents are never exposed.

## Mesh Runtime Overlay (mesh mode)

`GET /mesh/runtime-overlay` is JWT-authenticated and mesh-only. It returns the merged xDS RTDS runtime overlay built from every `envoy.service.runtime.v3.Runtime` layer the mesh xDS client has received: each layer's top-level fields are flattened into a single keyed map, with later layers overriding earlier ones on key conflicts. Values are typed (`number` → `f64`, `string` → UTF-8 string, etc.). Returns `404` outside mesh mode (a mesh DP's admin listener binds only after its first slice, so no pre-slice response is observable); an active mesh that has received no RTDS layers returns `200` with an empty overlay (matching `/mesh/egress-scope`), so dashboards/health checks can poll continuously.

## Mesh Policy Denies (mesh mode)

`GET /mesh/policy-denies/recent` is JWT-authenticated and mesh-only. It returns the top-N most recent `mesh_authz` deny events grouped by the `(rule, source, destination, reason, reevaluation)` tuple, for ad-hoc triage. `reevaluation: true` marks an HBONE admission-fence revocation of an already-admitted live tunnel (issue #5042) rather than a request a peer made; it is always present and is part of the grouping key, so the two never merge into one row. The recorder is a process-singleton bounded FIFO ring (`FERRUM_MESH_POLICY_DENY_LOG_CAPACITY`, default `10000`) written only on the `mesh_authz` deny branch — allowed requests never touch it, and a denied request takes the recorder mutex once to push the event (so under a deny storm the cost is on the deny path, not on normal traffic). The endpoint reads a one-shot snapshot, filters to a recent `window`, groups by the 5-tuple, sorts by count descending, and truncates to `limit`. Identity / route / policy metadata only; no request bodies, headers, or credentials. Set `FERRUM_MESH_POLICY_DENY_LOG_CAPACITY=0` to disable the recorder (the endpoint still serves an empty `grouped` array).

## Resource labels and application attribution

Proxies, consumers, upstreams, and plugin configurations accept a `labels`
map of strings, for example:

```json
{"labels": {"provisioned-by": "ferrum-nexus", "team": "platform"}}
```

Labels appear on GET/list, backup/restore, file configuration, and CP/DP
configuration, and survive namespace renames. Empty maps are omitted from
responses. A resource PUT without
`labels` preserves the current map if the stored resource can be decoded; a
supplied map replaces it, and `{}` clears it. At most 64 labels are allowed,
with nonblank keys up to 128 UTF-8 bytes and values up to 512 bytes; neither may contain control characters.

Provisioning clients can send `X-Ferrum-Provisioned-By: ferrum-foundry`.
CRUD creates, batch creates, and non-spec-owned restore rows fill an absent
`provisioned-by` label from this header, retaining all existing labels.
API-spec POST/PUT also label extracted proxies, upstreams, plugins and generated
validators; PUT carries forward missing labels on existing resource identities.
Spec-owned restore graphs remain verbatim to preserve their resource hashes.
The three companion values are `ferrum-edge-git-forge-ops`, `ferrum-nexus`, and
`ferrum-foundry`. Existing unlabeled resources remain unknown until explicitly
labeled or reconciled by their provisioning tool; editing one through another
application does not establish its original creator.

Labels are informational, not authorization, ownership, audit identity or
routing selectors. In particular they do not replace `api_spec_id`, the GitOps
managed-resource ledger, consumer identities, or upstream target `tags`.
The gateway namespace registry and fleet-global TLS/ACME/trust management
surfaces are separate from these four gateway configuration resource types.

In
control-plane deployments the CP and every DP must run the same build: the
ConfigSync build-identity gate refuses a mismatched peer before any config is
streamed. Until a DP is replaced it keeps serving its last applied config only
within `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` (default 3600); after that, the
default `fail_closed` stale action refuses new traffic (see
[configuration.md](configuration.md#control-plane--data-plane)).

Diagnostic builds with the default-off `bench-h1-profile` feature append fixed
`ferrum_h1_profile_*` metrics to the existing authenticated `/metrics` response.
See [H1 internal profiling](h1_internal_profile.md) for source coverage, allocator
safety, publication loss and hosted-only collection.

### Diagnostic UDP profiling metrics

Default-off `bench-udp-profile` builds append a fixed `ferrum_udp_profile_*`
family to the existing authenticated `/metrics` response. See
[UDP profile contract](udp_internal_profile.md) for its literal schema, sampled
synchronous timings, direction attribution, and explicit partial-data limits.
Authentication and ordinary builds are unchanged.
