# Admin Read-Only Mode

## Overview

Read-only mode blocks Admin API requests that persist configuration or write to the database, while reads and authenticated operational actions keep working. Use it in production to prevent accidental configuration changes without losing diagnostic and recovery controls.

## Behavior

### Read Operations (Always Allowed)
All GET endpoints continue to work normally in read-only mode:
- `GET /proxies` - List proxies (paginated)
- `GET /proxies/{id}` - Get specific proxy
- `GET /consumers` - List consumers (paginated)
- `GET /consumers/{id}` - Get specific consumer
- `GET /plugins/config` - List plugin configurations (paginated)
- `GET /plugins/config/{id}` - Get specific plugin configuration

List endpoints return one page at a time (default 100 items, maximum 1000); see
[admin_api.md](admin_api.md) for the full pagination contract.

### Configuration Mutations (Blocked in Read-Only Mode)
Configuration and database mutations are blocked and return `403 Forbidden`, for example:
- `POST /proxies` - Create new proxy
- `PUT /proxies/{id}` - Update existing proxy
- `DELETE /proxies/{id}` - Delete proxy
- `POST /consumers` - Create new consumer
- `PUT /consumers/{id}` - Update existing consumer
- `DELETE /consumers/{id}` - Delete consumer
- `POST /plugins/config` - Create new plugin configuration
- `PUT /plugins/config/{id}` - Update existing plugin configuration
- `DELETE /plugins/config/{id}` - Delete plugin configuration

The same applies to every other persisted-config write: upstreams, consumer
credentials, namespaces, gateway trust bundles, API specs, managed TLS and ACME
store writes (`/admin/tls/*` other than `validate` and `rotate/{surface}`),
`POST /batch`, and `POST /restore`
(in file and DP modes, which have no database, `POST /restore` returns
`503 Service Unavailable` instead). A request refused for its shape before
write admission, such as `If-Match` on a route that does not evaluate it
(`400`), gets that refusal instead and is not counted as a read-only
rejection.

Operational POST endpoints that do not persist configuration remain available
with their normal JWT and role checks. These include
`POST /mesh/egress-scope/test`, `POST /mesh/config-revision/reset`,
`POST /backend-capabilities/refresh`, `POST /admin/tls/validate`, and
`POST /admin/tls/rotate/{surface}`.

### Error Response

When write operations are attempted in read-only mode, the API returns:

```json
{
  "error": "Admin API is in read-only mode"
}
```

With HTTP status code `403 Forbidden`.

## Configuration

### Environment Variable

| Variable | Default | Description |
|---|---|---|
| `FERRUM_ADMIN_READ_ONLY` | `false` | Opt in to read-only mode for `database` and `cp`. `file`, `dp`, `mesh`, and the optional `node_agent` admin listener are always read-only regardless of this value. |

Changing `FERRUM_ADMIN_READ_ONLY` requires a process restart and only affects `database` and `cp`; `database` and `cp` default to read-write.

### Mode-Specific Behavior

#### Database and Control Plane (CP) Modes
- **Respects** the `FERRUM_ADMIN_READ_ONLY` environment variable
- **Default**: Read-write (unless explicitly set to read-only)
- **Use Case**: Configuration-management modes where operators may want to restrict changes

#### File, Data Plane (DP), and Mesh Modes
- **Always** read-only regardless of environment variable
- **Reasoning**: These modes consume configuration from a file or management plane rather than persisting Admin API mutations
- **Security**: Setting the variable to `false` cannot enable writes in these modes

#### Node Agent Mode
- **Always** read-only when its opt-in admin listener is enabled
- **Scope**: The listener exposes operational health and metrics surfaces, not configuration mutation APIs

## Examples

Each example is self-contained: it sets every variable that startup validation
requires for that mode, so it runs without an ambient `ferrum.conf` or exported
`FERRUM_*` settings. Both JWT secrets must be at least 32 characters, and the
admin and CP/DP gRPC secrets must differ. The plaintext gRPC addresses are
loopback-only, which is what plaintext CP/DP sync allows by default; for a
networked deployment configure gRPC TLS as described in
[cp_dp_mode.md](cp_dp_mode.md).

### Enable Read-Only Mode
```bash
# Control Plane with read-only Admin API (loopback plaintext gRPC — local only)
FERRUM_MODE=cp \
FERRUM_ADMIN_READ_ONLY=true \
FERRUM_DB_TYPE=postgres \
FERRUM_DB_URL="postgres://user:pass@localhost/ferrum" \
FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret" \
FERRUM_CP_GRPC_LISTEN_ADDR="127.0.0.1:50051" \
FERRUM_CP_DP_GRPC_JWT_SECRET="change-me-to-a-32-character-grpc-secret" \
cargo run --release --bin ferrum-edge -- run
```

A CP that authenticates DPs with a trust bundle can set
`FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH` instead of `FERRUM_CP_DP_GRPC_JWT_SECRET`.

### Data Plane (Always Read-Only)
```bash
# Data Plane - Admin API is always read-only (loopback CP — local only)
FERRUM_MODE=dp \
FERRUM_DP_CP_GRPC_URLS="http://127.0.0.1:50051" \
FERRUM_ADMIN_HTTP_PORT=9001 \
FERRUM_CP_DP_GRPC_JWT_SECRET="change-me-to-a-32-character-grpc-secret" \
cargo run --release --bin ferrum-edge -- run
```

`FERRUM_ADMIN_HTTP_PORT=9001` keeps the DP's admin listener from colliding with
a CP on the same host. The DP deliberately gets no `FERRUM_ADMIN_JWT_SECRET`: a
data plane must never hold a control plane's admin signing secret, which would
let its holder mint admin tokens the CP accepts. Without it the DP generates a
random read-only key; to query the DP, set a `FERRUM_ADMIN_JWT_VIEWER_SECRET`
that no CP uses. A remote CP needs an `https://` URL: a non-loopback
`http://` URL is refused unless `FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true`. Set
`FERRUM_DP_GRPC_TLS_CA_CERT_PATH` when the CP certificate is not signed by a
public CA in the bundled Mozilla/webpki roots (see [cp_dp_mode.md](cp_dp_mode.md)).

### Database Mode with Read-Only
```bash
# Database mode with read-only Admin API
FERRUM_MODE=database \
FERRUM_ADMIN_READ_ONLY=true \
FERRUM_DB_TYPE=sqlite \
FERRUM_DB_URL="sqlite://ferrum.db?mode=rwc" \
FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret" \
cargo run --release --bin ferrum-edge -- run
```

## Implementation Details

`FERRUM_ADMIN_READ_ONLY` is parsed into `EnvConfig.admin_read_only` and copied to
`AdminState.read_only`. Every write handler passes through the admission gate
(`AdminState::admit_write` and related helpers in `src/admin/mod.rs`), which
returns the `403` above when `read_only` is set. The `file`, `dp`, `mesh`, and
`node_agent` modes hard-code `read_only: true`; `database` and `cp` use the
environment variable.

### Security Considerations
- **Authentication**: Management endpoints require an admin JWT. Observability endpoints retain their documented tiering: `/live` is minimal and unauthenticated; `/health`, `/status`, and `/overload` expose only coarse unauthenticated state; `/metrics` and detailed diagnostics require an accepted admin or metrics credential/policy.
- **Network Isolation**: Read-only mode is enforced at the application level
- **Blocked Write Observability**: Every blocked write increments the `ferrum_admin_read_only_rejected_mutations_total` Prometheus counter. A sampled structured `warn!` log (`admin mutation blocked by read-only mode`, with HTTP method, sanitized path, namespace, `outcome=forbidden`, and the running total; never request bodies, tokens, or credentials) is emitted for the first rejection and then at most once per 5 seconds on every 1,024th rejection. Observe-only surfaces such as `/health` do not increment the counter or emit these warnings, so health probes cannot inflate the signal.
- **Audit Events**: Blocked read-only mutations do **not** produce admin audit events; the durable audit pipeline runs only after read-only admission succeeds. Use the structured warning log and Prometheus counter for alerting and compliance evidence.
- **Sensitive Reads**: Read-only mode blocks mutations only; it does not make management-plane reads, diagnostics, or bearer tokens safe to expose on an untrusted network
- **Graceful Degradation**: Read operations continue to work during read-only enforcement
- **Alerting**: Alert on `increase(ferrum_admin_read_only_rejected_mutations_total[15m]) > 0` and on the structured `admin mutation blocked by read-only mode` warning log

## Troubleshooting

### Write Operations Still Work
- Confirm the gateway is running in `database` or `cp` mode; those are the only modes where the variable can enable or disable mutations
- Check if `FERRUM_ADMIN_READ_ONLY=false` is set
- Verify the gateway process was restarted after changing the variable

### Read Operations Fail
- Read-only mode never blocks reads, in any mode
- Verify JWT authentication and namespace authorization (`401`/`403`), and review logs for authentication errors
- Check config-source availability, for example an unreachable database

### Unexpected 403 Errors
- Check environment variable spelling: `FERRUM_ADMIN_READ_ONLY`
- Verify the gateway is using the correct configuration mode
- Check `ferrum_admin_read_only_rejected_mutations_total` or the `admin mutation blocked by read-only mode` warning to confirm read-only mode is the cause
