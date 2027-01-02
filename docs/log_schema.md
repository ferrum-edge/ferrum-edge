# Customizing Transaction Log Output

Operators can shape the JSON / line-protocol output of every logging plugin
(`stdout_logging`, `http_logging`, `tcp_logging`, `udp_logging`,
`ws_logging`, `kafka_logging`, `loki_logging`, `statsd_logging`) through a
per-plugin `schema:` block. `api_chargeback`, `api_chargeback_sink`, and
`transaction_debugger` accept the same contract against their own record
families — see [Non-Summary Record Families](#non-summary-record-families). This lets you rename
keys, drop fields, reorder output, add static stamping, and inject a few
derived fields without forking the gateway.

The customization layer is purely a serialization-time wrapper. Existing
deployments are unaffected — when no `schema` / `schema_ref` is set, the
plugin emits native field names exactly as before.

HTTP-family schemas include `grpc_status` as a native numeric field. It is the
final gRPC application status and remains separate from
`response_status_code`; missing terminal status on a known gRPC transaction
normalizes to UNKNOWN (`2`), while malformed input retains the existing
`u32::MAX` invalid-status sentinel. It can be omitted, renamed, or placed in
`order` like any other HTTP native field.

They also include `grpc_request_messages` and `grpc_response_messages`, the
complete length-prefixed gRPC message counts observed for the transaction.
Like native serialization, each is emitted only when nonzero — zero means the
transaction was not gRPC — so attaching a schema never removes message-count
observability, and both names are valid in `omit`, `rename`, and `order`.

HTTP-family records always carry `response_delivery` (`not_observed` or
`observed`), which says whether the record was finalized before the frontend
transport took the response or at the response's transport terminal. It
bounds what `client_disconnected` and `body_completed` can claim (see the
Transaction Summary Reference in `docs/plugins.md`), and is a native string
field like any other: valid in `omit`, `rename`, and `order`.

## Quick Start

```yaml
plugin_configs:
  - id: stdout-customized
    plugin_name: stdout_logging
    scope: global
    config:
      schema:
        rename:
          proxy_id: route_id
          response_status_code: status
        omit: [request_user_agent, latency_plugin_external_io_ms]
        static_fields:
          env: production
          service: api-gateway
        derived_fields:
          - { name: status_class, kind: status_class }
          - { name: outcome, kind: outcome }
        metadata:
          mode: flatten
          prefix: "meta_"
        timestamp_format: epoch_ms
```

Output (HTTP request, redacted for brevity):

```json
{
  "namespace": "ferrum",
  "timestamp_received": 1778500800000,
  "client_ip": "10.0.0.1",
  "route_id": "things-api",
  "status": 200,
  "latency_total_ms": 12.5,
  "env": "production",
  "service": "api-gateway",
  "status_class": "2xx",
  "outcome": "ok",
  "meta_trace_id": "abc-123",
  "meta_authorization": "[REDACTED]"
}
```

## Where Schemas Live

Two equivalent forms:

### 1. Inline

Embed the schema directly under each logging plugin's `config:`. Simplest
when only one or two sinks need customization, or when each sink wants a
different schema.

### 2. Named (DRY)

Define a `transaction_log_schema` plugin once, reference it from any
number of logging plugins via `schema_ref:`:

```yaml
plugin_configs:
  - id: shared-log-schema
    plugin_name: transaction_log_schema
    scope: global             # required — schemas are process-global
    config:
      schemas:
        splunk_cim:
          summary_type: both
          rename: { proxy_id: route_id }
          metadata: { mode: flatten, prefix: "fields." }

  - id: my-stdout
    plugin_name: stdout_logging
    scope: global
    config:
      schema_ref: splunk_cim

  - id: my-loki
    plugin_name: loki_logging
    scope: global
    config:
      endpoint_url: http://loki:3100/loki/api/v1/push
      schema_ref: splunk_cim
```

The gateway loader processes `transaction_log_schema` plugins **before**
any plugin that uses `schema_ref:`, so reload ordering is automatic. The
named-schemas registry is fully replaced on every config reload — renamed
or removed schemas do not leak.

Loggers resolve `schema_ref:` once, at construction. When a reload changes a
named definition, every referrer is reconstructed against the new definition
before the new cache is published — including `proxy_group`-scoped loggers,
whose single shared instance is otherwise retained across incremental reloads
when their own config row is unchanged. A group logger whose referenced
definition is byte-for-byte unchanged keeps its instance (and any state it
holds); one whose definition changed is rebuilt once and shared again by every
associated proxy, so a newly added `omit` reaches every sink on the next
reload.

`schema:` and `schema_ref:` are mutually exclusive on a single plugin.

### Admin-API prospective graph validation

Every relevant `POST`, `PUT`, or `DELETE` under `/plugins/config` is
validated against the configuration that would exist after the mutation:
the authoritative current namespace snapshot, overlaid with the submitted
resource or with the deleted resource removed. Definitions are staged first
and enabled `schema_ref` consumers are validated second. The staging area is
discarded after validation and never changes the registry serving live traffic.

This rejects duplicate schema names and schema renames/deletes that would leave
an enabled logger dangling before anything is persisted. It also means a
logger submitted immediately after its schema definition resolves from the
database snapshot; validation does not depend on whether a runtime poll has
already refreshed the live registry.

A stored row of an `OptionalFailOpen` plugin whose `schema_ref` resolves but
whose constructor refuses the config blocks such a mutation only when the
mutation submits that row or the schema it names. Several such rows can
therefore be repaired or deleted one at a time.

Graph-relevant direct CRUD, batch, restore, and API-spec mutations for the same
namespace hold a renewable datastore lease from the authoritative snapshot read
through persistence. The process-local admission guard remains as a cheap first
tier, while the SQL/MongoDB lease also serializes writable gateway instances
that share persistence. Concurrent requests therefore cannot both validate
against snapshots that omit the other request's committed graph change.
If a write settles after its lease expires, Ferrum reacquires admission and
validates the authoritative graph before accepting or compensating that result.
Late restore clears use an additive, current-ID-wins recovery: the combined
current and pre-restore graph is validated before any missing snapshot resource
is replayed, so an intervening writer is neither erased nor combined into an
invalid schema graph.

Batch and restore payloads use the same definition-first graph pass, so a
payload can list referrers before definitions. Each namespace is validated in
isolation: the same schema name can be defined independently in separate
namespaces, while a referrer cannot resolve a definition from another
namespace. File reloads, DB poll cycles, and control-plane snapshots use the
same prospective graph rules before atomically publishing a new runtime cache.
SQL keeps every enabled graph participant in one batch transaction even when
an unrelated large plugin import would normally be split into bounded chunks.
API-spec `POST` validates extracted plugins against the same authoritative
namespace snapshot, and exact `PUT` first removes the plugins owned by the old
spec before overlaying the replacement bundle. API-spec `DELETE` validates the
same removal-only candidate and rejects deletion when retained referrers would
be left dangling.

Graph participation never bypasses the checks that every other plugin
configuration gets. Direct, batch and restore writes check these parts even of a
disabled configuration:

- the execution `trigger`
- a literal IP address in `redis_url` and in the route destinations of
  `mesh_route_dispatch`, against the backend egress policy
- the `producer_config` keys of `kafka_logging` that need
  [`FERRUM_KAFKA_ALLOW_NATIVE_CONFIG=true`](plugins.md#kafka_logging)

Direct and batch writes also check the endpoints of `ws_logging`, `kafka_logging`,
`ldap_auth` and `jwks_auth` against the backend egress policy, even of a disabled
configuration. A restore does not: it stores such a disabled configuration.

A disabled configuration defers construction and graph validation until it is
enabled. That includes everything that only the constructor of the plugin checks,
such as any other `producer_config` key. With FIPS mode enforced, an enabled
configuration also has to follow the
[plugin rules](fips.md#what-fips-mode-enforces).
Enabled `schema_ref` consumers also receive the policy-only checks that follow
prospective graph construction, including custom plugins and plugins that ignore
an unrecognized `schema_ref` key. SQL, MongoDB, and control-plane runtime
snapshots reject dangling/non-string references before cache publication. A
constructor failure that is unrelated to the schema graph follows the plugin's
failure policy. Every log sink is `KeepLastKnownGood`, so an invalid enabled
sink is refused; of the plugins that accept a log schema, only
`transaction_debugger` is `OptionalFailOpen`, and a refused one leaves out only
that instance. See
[Config admission and failure policy](plugins.md#config-admission-and-failure-policy).

Upgrade note: every **enabled** plugin carrying a top-level `schema_ref`
participates in this fail-closed graph, even if that plugin does not otherwise
recognize the key. Remove accidental/stale `schema_ref` keys or add the named
definition before upgrading or reloading. Disabled entries remain inert until
they are enabled, at which point the same graph validation applies.

Inline `schema:` blocks have no registry dependency; they compile directly
against the static field metadata in `fields.rs`.

## Schema Fields

| Key | Type | Default | Description |
|---|---|---|---|
| `summary_type` | `http` / `stream` / `both` | `both` | Limits the schema to one summary type. Other summary types fall back to native output. |
| `omit` | `[String]` | `[]` | Native field names to drop. |
| `rename` | `{old: new}` | `{}` | Map native field names to output keys. |
| `order` | `[String]` | – | Explicit output order. May contain `"*"` once as a wildcard for "all unlisted entries in natural order." Without `"*"`, every field must be listed. |
| `static_fields` | `{key: value}` | `{}` | Literal JSON values injected at top level. Keys matching sensitive substrings (see [Sensitive substrings](#sensitive-substrings)) are rejected. String values that begin with an HTTP auth scheme token (`Bearer xxx`, `Basic xxx`, `AWS4-HMAC-SHA256 ...`, etc.) are also rejected as a defense-in-depth check against literal credential copy-paste. |
| `derived_fields` | `[{name, kind}]` | `[]` | Computed values; see [Derived Kinds](#derived-kinds). |
| `metadata` | object | `{mode: nested}` | How to render the `metadata` map: `nested` / `omit` / `flatten`. |
| `timestamp_format` | `rfc3339` / `epoch_ms` / `epoch_s` | `rfc3339` | Conversion for timestamp string fields. Parse failures fall back to the raw string. |
| `transforms` | `{field: {type, …}}` | `{}` | Per-field value transforms (`truncate`, `ip_prefix`, `hash`); see [Value Transforms](#value-transforms). |

Bounds (checked at construction, mirrored in `openapi.yaml`): `omit` and
`order` take at most 256 entries and `rename` at most 256 pairs; rename
targets, `static_fields` keys, and `derived_fields` names are at most 128
bytes; `static_fields` takes at most 64 entries, and the whole object
serialized as JSON (escaped keys and values, quotes, separators, and braces)
is at most 16384 bytes, with values nested at most 8
objects/arrays deep; `derived_fields` takes at most 32 entries; and
`metadata.prefix` is at most 64 bytes. A `transaction_log_schema` config
declares at most 256 named schemas with names of at most 128 bytes. Static
fields are stamped into every record on every sink using the schema, so these
bounds keep a shared schema from turning into per-record serialization cost
(or into a record that can never fit a bounded sink's entry cap).

### WebSocket Disconnect Fields (`ws_logging` only)

These keys are scoped to the **`ws_logging`** plugin. `ws_logging` applies
`summary_type: http` and `summary_type: both` schemas to the record emitted
when a WebSocket session disconnects, and only there are the WebSocket-disconnect
keys valid. The native keys available to `omit`, `rename`, and `order` are:

`event`, `namespace`, `proxy_id`, `proxy_name`, `client_ip`,
`consumer_username`, `auth_method`, `backend_target`, `http_method`,
`request_path`, `handshake_status_code`, `protocol`, `listen_port`,
`connection_id`, `duration_ms`, `frames_client_to_backend`,
`frames_backend_to_client`, `bytes_client_to_backend`,
`bytes_backend_to_client`, `timestamp_connected`, `timestamp_disconnected`,
`direction`, `io_side`, `error_class`, and `metadata`.

The disconnect-specific keys are `event`, `handshake_status_code`,
`connection_id`, `frames_client_to_backend`, `frames_backend_to_client`,
`bytes_client_to_backend`, `bytes_backend_to_client`, `timestamp_connected`,
`timestamp_disconnected`, `direction`, and `io_side`. `http_method`,
`request_path`, and `handshake_status_code` repeat the upgrade handshake
(`GET` / `101` for HTTP/1.1, `CONNECT` / `200` for HTTP/2 and HTTP/3 Extended
CONNECT; `request_path` is the original client path, not a rewritten backend
path). `connection_id` is the process-local WebSocket session ID that
`ws_frame_logging` frame events carry; join on (`gateway_instance_id`,
`proxy_id`, `connection_id`) across gateway processes. Byte totals are the session payload volume already
computed by the relay (including H1/H2 tunnel mode, where frame counts stay
zero). Timestamps are RFC3339 wall-clock instants captured at upgrade and
teardown so delayed batch delivery does not replace event time with receipt
time; `timestamp_format` applies when a custom schema is configured. A
`summary_type: stream` schema remains limited to TCP, UDP, and DTLS entries;
WebSocket disconnects retain their native shape under that setting.

Every other logging plugin (`http_logging`, `kafka_logging`,
`loki_logging`, `stdout_logging`, `tcp_logging`, `udp_logging`,
`statsd_logging`) uses the shared compiler without this field family: these
WebSocket-disconnect names are **rejected** in `omit` / `rename` / `order`
and never reserve output keys, so a non-`ws_logging` schema is free to use
names like `event` for a `static_fields` entry or a flattened metadata key.

Named schemas defined via `transaction_log_schema` are process-global and are
registered without the WebSocket-disconnect family, so a portable definition
can never name a ws-only field. When `ws_logging` resolves such a schema via
`schema_ref:`, the named schema is recompiled under the `ws_logging`
capability, so the WebSocket-disconnect fields **do** apply to disconnect
entries (with their default names and order) — `schema_ref` reaches parity
with an inline `ws_logging` `schema:` rather than dropping the disconnect
fields. Because the named definition cannot reference ws-only field names, use
an inline `ws_logging` `schema:` when you need to `rename` / `omit` / `order`
the disconnect-specific keys themselves. (A `schema_ref` whose `static_fields`
key or rename target collides with a now-reserved WebSocket-disconnect field
name is rejected for `ws_logging` — the same error the equivalent inline
schema raises.)

### Derived Kinds

| `kind` | HTTP / WS summary | WebSocket disconnect | Stream summary |
|---|---|---|---|
| `status_class` | `"1xx"` / `"2xx"` / `"3xx"` / `"4xx"` / `"5xx"` / `"other"` from `response_status_code` | always `"none"` | always `"none"` |
| `backend_host` | hostname from `backend_target` (port stripped, IPv6 brackets honored) | hostname from `backend_target` (port stripped, IPv6 brackets honored) | hostname from `backend_target` (port stripped, IPv6 brackets honored) |
| `summary_kind` | `"http"` | `"websocket_disconnect"` | `"stream"` |
| `outcome` | `"error"` when `response_status_code >= 500` or the authoritative terminal predicate matches (dispatch/body/incomplete/disconnect/rejection/nonzero gRPC status); else `"ok"` | `"error"` when `error_class` is set; else `"ok"` | `"error"` when `connection_error`, `error_class`, or `disconnect_cause: backend_error` is set; else `"ok"` |

### Metadata Modes

- **`nested`** (default): emits `metadata: { ... }` as a single nested
  object. Sensitive keys are redacted to `"[REDACTED]"`.
- **`omit`**: drops the metadata entirely.
- **`flatten`**: promotes each metadata entry to a top-level key.
  Accepts:
  - `prefix:` (optional string prepended to every flattened key, e.g.
    `"meta_"` → `meta_trace_id`).
  - `on_collision:` — `skip` (default; existing key wins) or
    `overwrite` (the metadata entry replaces the colliding field's value
    **in place**, so the record still carries each key exactly once and its
    meaning does not depend on how a downstream parser treats duplicate
    keys). The replacing value is redaction-filtered like every flattened
    value, so a non-allowlisted metadata key overwrites with `"[REDACTED]"`.

`omit` and `rename` of the native `metadata` field apply only to the nested
object. Under `mode: flatten`, `omit: [metadata]` (which would otherwise
silently promote every entry to the top level — the opposite of what it says)
and `rename: {metadata: …}` are rejected; under `mode: omit`, `rename:
{metadata: …}` is rejected. `omit: [metadata]` together with `mode: omit` is
redundant but consistent and is accepted.

`prefix` and `on_collision` only take effect under `flatten`, but they are
type- and value-checked in **every** mode. A `nested` or `omit` schema
carrying `prefix: 3` or `on_collision: "bad"` is rejected at construction
rather than accepted and discarded, so switching a working schema to
`mode: flatten` can never turn a stored config into a load failure.

Sensitive keys (`authorization`, `cookie`, credential tokens, API keys, etc.)
are **always** redacted, on every path — `nested`, `flatten`, even when the
operator renames the outer `metadata` field via `rename:`. There is no
way to bypass redaction through the schema. Request-private lifecycle keys
under the `_dedup_` prefix, and the gRPC-Web request-trailer staging container
`grpc_web.request_trailers`, are **omitted entirely** (not redacted) from every
summary projection.

### Value Transforms

`transforms` minimizes selected string values at the point of emission instead
of shipping them raw or dropping them entirely. Keys are native **source**
field names (before `rename`); the transformed value is emitted under the
field's output key.

```yaml
schema:
  summary_type: both
  transforms:
    client_ip: { type: ip_prefix, ipv4_bits: 24, ipv6_bits: 48 }
    request_user_agent: { type: truncate, max_bytes: 128 }
    consumer_username:
      type: hash
      secret_ref: "${FERRUM_PLUGIN_SECRET_LOG_PSEUDONYM_KEY}"
```

| `type` | Options | Output |
|---|---|---|
| `truncate` | `max_bytes` (required, 1–65536) | The longest prefix of at most `max_bytes` bytes that ends on a UTF-8 character boundary. |
| `ip_prefix` | `ipv4_bits` (0–32, default 24), `ipv6_bits` (0–128, default 48) | The network prefix with the host bits zeroed (`203.0.113.0`, `2001:db8:1::`). IPv4-mapped IPv6 is masked as IPv4. A value that is not an IP address (or `ip:port`) is emitted as `null`, never raw. Only `client_ip` and `backend_resolved_ip`. |
| `hash` | `secret_ref` (required) | Lowercase hex HMAC-SHA-256 of the value under the referenced secret: stable for a given key (joinable across records and sinks) and not reversible without it. |

Transformable fields: `client_ip`, `consumer_username`, `request_path`,
`request_user_agent`, `backend_target`, `backend_resolved_ip`, and
`sni_hostname` (each only where the selected `summary_type` carries it). A
field that is absent on a record (`None`) keeps its native null-or-skip
output. A transformed field may not also be omitted.

`secret_ref` must be exactly a `${FERRUM_PLUGIN_SECRET_<NAME>}` reference: a
literal key is refused so the secret never lands in stored plugin config, and
no other environment variable can be named (see
[`FERRUM_PLUGIN_SECRET_<NAME>`](configuration.md)). The variable is resolved
when the schema compiles — at admission, on reload, and on every node that
loads the config (including a CP that validates it) — and must hold at least
32 bytes; an unset, empty, or short value fails construction. The value is
never echoed in diagnostics. Rotating the secret changes every pseudonym.

Scope and limits:

- Transforms apply to the JSON projection of the transaction-summary loggers
  (`stdout_logging`, `http_logging`, `tcp_logging`, `udp_logging`,
  `ws_logging`, `kafka_logging`, `loki_logging`). `kafka_logging` partition
  keys and `loki_logging` labels read typed fields and are **not**
  transformed; do not key Kafka partitions by `client_ip` if the raw address
  must not leave the gateway. `statsd_logging` ignores `transforms` (no statsd
  tag is backed by a transformable field).
- `api_chargeback`, `api_chargeback_sink`, and `transaction_debugger` reject
  `transforms`.
- Under `metadata: { mode: flatten, on_collision: overwrite }`, a metadata
  entry that overwrites a transformed field replaces it with the (redacted)
  metadata value.
- Transforms are compiled and keyed once. The emit path does no allocation and
  no regex work: a boundary scan, an address parse and mask, or one HMAC.

### Fail-closed metadata allowlist

Metadata VALUES are redacted by default (issue #6619). Every sink that emits
metadata (native summaries, nested and flattened schema metadata, the
transaction debugger's selected metadata, `ai_transcript_audit` records and
`mesh.*` trace attributes) serializes a value only when its key is on the
allowlist **and** the deny rules below do not match it. Every other value is
written as `[REDACTED]`; the key itself stays visible.

The allowlist is:

- the gateway's own reviewed metadata keys: exact names such as
  `mesh.source.workload`, `grpc_web_mode`, `request_id` or `ai_total_tokens`
  (the complete list is `BUILTIN_SAFE_METADATA_KEYS` in
  `src/plugins/utils/metadata_redaction.rs`), plus a few per-instance
  families with a fixed grammar (`grpc_web.instance.<id>.mode`,
  `ai_semantic_cache.<id>.cache_status`, `ai_ratelimit_remaining#<id>`, …).
  Whole namespaces are never allowlisted: a name a plugin invents under a
  built-in prefix (`mesh.vault_blob`) stays redacted;
- the operator allowlist `FERRUM_LOG_SAFE_METADATA_KEYS`: comma-separated exact
  names (case-insensitive) or prefixes ending in `*` (`tenant.*`). Add the
  names a custom plugin writes, `workload_metrics` custom tag names, and any
  operator-configured metadata key (for example a custom `model_key`) here to
  log their values.

`request_body` and `response_body` carry payloads and are never emitted,
whatever any allowlist says; an operator entry naming them is ignored and
logged as a startup warning that names it as a payload field.
The deny rules always win. An allowlist entry they match (for example
`session_id` or `key_private`) is ignored and logged as a startup warning, so a
credential-shaped name cannot be allowlisted. Both warnings are emitted when
the gateway starts and by `ferrum-edge validate`, before any traffic. Because unknown names are
redacted by default, a credential spelling that the classifiers below do not
recognize (`gpgpass_phrase`, `key_private`, `hsm_piné`) still never reaches a
sink: the classifiers are now a second line of defense, not the primary gate.

Operator-chosen OUTPUT names (`static_fields`, `derived_fields`, `rename`
targets, `workload_metrics` custom tag names) are not values copied from
metadata, so they are checked only against the deny rules below.

### Sensitive substrings

The full canonical list (`DEFAULT_SENSITIVE_METADATA_KEYS` in
`src/plugins/utils/metadata_redaction.rs`):

| Substring     | Matches (examples)                                       |
|---------------|----------------------------------------------------------|
| `authorization` | `authorization`, `request_authorization_header`, `downstream_authorization` |
| `cookie`      | `cookie`, `legacy.cookie.value`                          |
| `set-cookie`  | `set-cookie`                                             |
| `x-api-key`   | `x-api-key`, `X-API-KEY`                                 |
| `x-auth-token`| `x-auth-token`                                           |
| `x-csrf-token`| `x-csrf-token`                                           |
| `bearer`      | `bearer`, `auth.bearer.value`                            |
| `password`    | `password`, `user_password`                              |
| `secret`      | `secret`, `api_secret`, `secret_count` *(also matched — see below)* |
| `cache_request_headers_snapshot` | `cache_request_headers_snapshot` |
| `grpc_web_shadowed_trailers` | `grpc_web_shadowed_trailers` |
| `claim_header.` | `jwks_auth.claim_header.sub`, `oidc_rp.claim_header.email` |
| `last_event_id` / `last-event-id` | `sse:last_event_id`, `last-event-id` |

Matching is **case-insensitive substring**, not exact match. That means
operator-chosen rename targets / `static_fields` keys / `derived_fields`
names that *contain* one of these substrings will be rejected at compile
time — even if the operator's intent is benign. For example:

- `secret_count` is rejected because it contains `secret`.
- `secrets_loaded` is rejected for the same reason.
- `cookie_count_per_request` is rejected because it contains `cookie`.

This is **intentional defense-in-depth**: the read-path redactor uses
the same substring rule, so a benign-named field would be silently
replaced with `[REDACTED]` at every log sink. Erroring at compile time
is louder than letting the operator deploy a field that vanishes from
logs.

Workaround: rename the field so it matches neither a substring nor a
credential class below (e.g. `secret_count` → `vault_entry_count`).

### Per-segment credential classifiers

Singular `token` keys and API-key spellings go through narrower per-segment
classifiers in `src/plugins/utils/metadata_redaction.rs` so the same decision
applies to native serialization, nested/flattened schema metadata, renamed
outer metadata fields, and explicitly selected `static_fields`:

| Concept | Sensitive examples | Not sensitive (controls) |
|---------|--------------------|--------------------------|
| Token | `token`, `access_token`, `refreshToken`, `id-token`, `APIToken`, `session_token` | `ai_total_tokens`, `ai_prompt_tokens`, `ai_completion_tokens`, `prompt_tokens` |
| API key | `api_key`, `api-key`, `apikey`, `APIKey`, `x-api-key`, `openai_api_key` | `cache_key`, `routing_key`, `api_response_count`, `ai_total_tokens` |
| Credential class | `session_id`, `x-session-id`, `userSessionIdentifier`, `sid`, `passwd`, `db_pwd`, `GPG_PASSPHRASE`, `doorPasscode`, `hsm_pin`, `totp_seed`, `credential`, `client_credentials`, `jwt`, `request_signature`, `private_key`, `awsAccessKey`, `signing_key`, `client_assertion`, `samlAssertion`, `x-csrf`, `accesstoken` | `request_id`, `cache_key`, `keyboard_layout`, `spin_count`, `pinned_version`, `auth_method`, `mesh_authz.ignored_baggage.assertion_out_of_scope` |

The credential-class classifier is the deny layer on top of the allowlist
above. It fails closed on spellings that appear in no list (issue #6619). A key is credential-shaped when one of its segments is a
credential-class word (`session`, `sessions`, `sess`, `sessid`, `sessionid`,
`sid`, `jwt`, `jws`, `jwe`, `passwd`, `pwd`, `passphrase`, `passcode`, `pin`,
`otp`, `totp`, `hotp`, `credential(s)`, `cred(s)`, `signature(s)`, `sig`,
`csrf`, `xsrf`). It is also credential-shaped when a segment contains a
credential stem or a qualified compound (`usersession`, `dbpassword`,
`dbpwd`, `gpgpassphrase`, `idjwt`, `requestsignature`, `assertion`,
`clientassertion`, `csrfvalue`, `totpseed`, `hsmpin`, `otpcode`, `mfasecret`),
contains `jws`/`jwe`, contains a short class (`pin`, `sid`, `otp`, `sig`, `cred`)
inside a qualified compound, meaning followed by a listed trailer word
(`value`, `code`, `id`, `hash`, `base64`, `hex`, `pem`, …, including composed
trailers such as `valuehex` or `base64url`) or ending the segment after a
qualifier of at least one letter, or any representation after an owner word
such as `db`, `vendor`, `user`, `tenant` or `client` (`xpin`, `dbpin`,
`dbpinvalue`, `dbpincleartext`, `usersid`,
`smsotpcode`, `sigbase64`, `vendorcred`; ordinary words such as `spin`,
`hairpin`, `inside`, `design`, `footprint`, `signal`, `credit`, `sacred` and
`sidecar` stay visible), or ends in `token` after a qualifier (`accesstoken`). Matching is
linear in the key length. Key material counts when a
segment contains a key-material qualifier (`private`, `access`, `secret`,
`signing`, `session`, `client`, `master`, `encryption`, `decryption`, `ssh`,
`pgp`, `gpg`, `hmac`, `jwt`) followed by `key` in the same segment
(`privatekey`, `awsaccesskeyid`, `privateecp256key`), or when a later segment
of the key contains `key`. Any algorithm, curve, size, encoding or mode
descriptors in between never close the context (`private_key`,
`private_rsa_2048_key`, `private_ec_p256_key`, `signing_rsa_pss_key`,
`private_ec_p256_pkcs8_pem_key`), and so does the reverse order (`key_private`,
`keyPrivate`, `x-key-signing`), while `cache_key` and `routing_key` stay visible. Lowercase compounds are
recognized as well as camelCase ones, so a name normalized before
classification (an HTTP header name such as `x-hsmpin`) is still caught for
every rule above. An owner word joined to `pass` before a split `phrase`,
`code` or `word` segment counts too (`gpgpass_phrase`, `x-gpgpass-phrase`),
while `bypass_code` stays visible. One residual of the classifier is
documented rather than closed (the allowlist still redacts such values unless
an operator allowlists the name): a
delimiter-free lowercase name that joins an unlisted owner word, a short class
(`pin`, `sid`, `otp`, `sig`, `cred`) and an unlisted representation (for
example `projectpinopaque`) cannot be told apart from ordinary words such as
`mapping` or `inside` without a dictionary. Delimit or camel-case such names,
or add them to `FERRUM_LOG_REDACT_METADATA_KEYS`. Header names are lowercased
by HTTP, so camelCase only helps where the configured spelling is also
judged: `workload_metrics` header-tag admission checks both the configured
and the normalized header name. Mixed-case irregular spellings (`JwT`,
`HSM_PiN`, `privateKeY`, `ToKeN`, `SIGNING_KeY`) are also judged fully
lowercased with every rule. This fails closed, so a camelCase name whose
joined lowercase form is a credential compound counts as one (prefer
snake_case for ordinary dimensions such as `signal_strength`). The
only exemption is the complete documented outcome key
`mesh_authz.ignored_baggage.assertion_out_of_scope`. Any other key, including
one that merely ends the same way, is classified normally. Ordinary dimensions such as `cache_key`, `routing_key` and
`ai_total_tokens` stay visible. Values under such keys are redacted on every
sink, `mesh.*` trace attributes with such names are not exported, and the
transaction debugger redacts captured body fields with such names. Schema `static_fields`, `derived_fields` names, and `rename` targets
that match are rejected, and so are `workload_metrics` custom tag names,
header tags, and environment-variable tags.

Segmentation splits on non-alphanumeric delimiters, camelCase boundaries, and
acronym→word boundaries (`APIKey` → `API` + `Key`, `APIToken` → `API` +
`Token`). Concatenated `apikey` is recognized as its own segment.

Operator-supplied extras may be added via the
`FERRUM_LOG_REDACT_METADATA_KEYS` env var (comma-separated, also
substring-matched). Those apply to the redaction path only — schema
compile-time rejection runs against the env-extras too, so adding a
substring there will start rejecting matching schema names on the next
reload.

### Internal-only lifecycle metadata

Keys in the reserved `_dedup_*` lifecycle namespace are **internal-only**.
Matching is fail-closed across ASCII case, delimiter (`-` / `.` / `_`), and
camelCase spellings: a leading `_` whose first alphanumeric segment is `dedup`
(for example `_dedup_key`, `_DEDUP_REDIS_LOCK_TOKEN`, `_dedup-redis-lock-token`,
`_DedupRedisLockToken`). They are stripped by `clone_log_metadata` and omitted
by every native / schema serializer. Names that merely contain `dedup`
(`request_dedup_key`, `_deduplication`) stay observable.
`request_deduplication` keeps ownership key, fingerprint, local inflight token,
and Redis lock token in typed non-serializable request state instead of public
metadata; the `_dedup_` filter is the shared fail-closed contract if any
producer still writes the legacy names (`_dedup_key`, `_dedup_fingerprint`,
`_dedup_local_inflight_token`, `_dedup_redis_lock_token`). Schema
`static_fields` / rename targets that match this namespace are rejected at
compile time.

The gRPC-Web request-trailer staging container `grpc_web.request_trailers` is
internal-only under the same contract. It holds the client's complete validated
end-of-stream metadata block as a base64 JSON array — transport state the gRPC
dispatch paths consume, not observability metadata — and the trailer names live
*inside* the encoded value, so outer-key sensitive matching cannot reach them
and base64 is an encoding rather than confidentiality. `clone_log_metadata`
strips it, every native / schema serializer omits it, and `static_fields` /
rename targets naming it are rejected at compile time. The response-side
counterpart `grpc_web_shadowed_trailers` remains in the sensitive-substring
list and serializes as `[REDACTED]`.

## Shortened Records

A record over the sink's size limit is written in a shortened form that ends
with a `truncated_fields` list (see
[Long records](plugins.md#long-records)). The list uses the output names of the
schema, after `rename:` and the `flatten` prefix. The marker is not a schema
field: it cannot be renamed or omitted, and in a shortened record it takes the
place of a schema, static, or metadata field of the same name.

## Per-Plugin Notes

| Plugin | Schema-aware output | Notes |
|---|---|---|
| `stdout_logging` | Full | Reserves bounded stdout queue capacity before serialization; independent of `FERRUM_LOG_LEVEL`. Optional flat filter (`status_code_min/max`, `min_latency_ms`, `errors_only`) or compiled `expression` tree, then optional `sampling`, run before schema application. |
| `http_logging` | Full | Batched JSON array. |
| `tcp_logging` | Full | NDJSON, one line per entry. |
| `udp_logging` | Full | Batched JSON array per UDP datagram. Operators should keep per-summary size under MTU. |
| `ws_logging` | Full | HTTP / WebSocket entries use `summary_type: http`; TCP / UDP / DTLS entries use `summary_type: stream`. WebSocket disconnect fields and derived-value behavior are documented above. |
| `kafka_logging` | Full | One JSON message per summary. Partition key (`client_ip` / `proxy_id`) still reads typed fields, so partition keys are NOT affected by `rename:` or `transforms:`. |
| `loki_logging` | Full | Schema-customized JSON appears inside the Loki log line. Loki **labels** (`build_http_labels` / `build_stream_labels`) keep reading typed fields, so labels are NOT affected by `rename:` or `transforms:`. |
| `statsd_logging` | Tag rename / omit only | See [statsd_logging schema support](#statsd_logging-schema-support). |

### statsd_logging schema support

StatsD is a line protocol, not JSON, so only `summary_type`, `rename`, and
`omit` affect its output. `static_fields`, `derived_fields`, `metadata`,
`timestamp_format`, `order`, and `transforms` are no-ops; when an inline `schema:` carries
any of them the plugin logs a `warn!` at construction. `schema_ref:` is not
inspected (per-referrer warnings would be noisy), so check a shared schema's
intent at its `transaction_log_schema` definition.

`rename` and `omit` operate on the native fields backing the statsd tags:

| Family | Native field ↔ tag |
|---|---|
| HTTP | `http_method`↔`method`, `response_status_code`↔`status`, `proxy_id`↔`proxy` |
| Stream | `protocol`↔`protocol`, `proxy_id`↔`proxy`, `disconnect_cause`↔`cause`, `disconnect_direction`↔`direction` |
| WebSocket | `proxy_id`↔`proxy` |

Computed tags with no native field (`status_class`, `grpc_status`, `error`,
`body_outcome`, `body_error`, `result`, `io_side`, `error_class`, and the
authoritative `namespace`) are always emitted under their default names;
`omit` and `rename` do not affect them. `grpc_status` is emitted only for gRPC
transactions and is bounded to `0`–`16` plus `OTHER`.

Rename targets must match a portable StatsD tag-key grammar
(`[A-Za-z_][A-Za-z0-9_.-]*`) and cannot collide with reserved runtime tags, so
a schema that is valid for JSON loggers may still be rejected when attached to
`statsd_logging` (inline or via `schema_ref`).

`prometheus_metrics` rejects `schema:` and `schema_ref:` at construction
time: it exposes metrics with label names baked into the time-series store,
so there is no serialization boundary to project.

## Non-Summary Record Families

`api_chargeback`, `api_chargeback_sink`, and `transaction_debugger` do not
serialize `TransactionSummary` for shipping, but they each have an externally
emitted representation of their own. They accept the same `schema:` /
`schema_ref:` contract, compiled by the same resolver against their own field
inventory (a **record family**). Everything a family cannot express is rejected
at construction with a plugin- and field-specific diagnostic — never ignored.

| Plugin | Projected surface | Field inventory | Rejected for this family |
|---|---|---|---|
| `api_chargeback` | The per-proxy billing row inside `GET /charges` (`consumers.<consumer>.proxies.<key>`) | `proxy_id`, `namespace`, `proxy_name`, `currency`, `protocol_family`, `total_calls`, `total_charges`, `by_status`, `bandwidth`, `stream` | `summary_type`, `timestamp_format`, `metadata`, `order`, `transforms`, every derived kind except `summary_kind` |
| `api_chargeback_sink` | The exported charge event — the JSONEachRow row delivered to ClickHouse and the durable spool artifact that replays it | `event_id`, `received_at`, `node_id`, `namespace`, `consumer_id`, `consumer_name`, `proxy_id`, `proxy_name`, `route_id`, `status_code`, `http_status_code`, `grpc_status`, `protocol`, `call_count`, `charge_call`, `bytes_sent`, `bytes_received`, `charge_bytes_sent`, `charge_bytes_received`, `charge_total`, `currency`, `pricing_version`, `request_id`, `trace_id`, `snapshot_id` | `summary_type`, `timestamp_format`, `metadata`, `transforms`, the `backend_host` derived kind |
| `transaction_debugger` | The terminal diagnostic records on the `transaction_debug` tracing target (HTTP, stream, WebSocket disconnect) | its own diagnostic names — `outcome`, `method`, `path`, `status`, `rejection_phase`, `latency_plugin_ms`, `latency_gw_overhead_ms`, `metadata`, … — **not** the transaction-summary names | `transforms` (otherwise the full contract, including `summary_type` and `metadata`) |

Shared rules for all three:

- **Nothing but the emitted representation moves.** Projection never touches
  billing identity, charge accounting, registry or accumulator keys, snapshot
  keys, Prometheus label sets, or spool ownership. Renaming `proxy_id` renames
  a JSON key, not the row it is accounted under.
- **Compiled once, never on the emit path.** `schema` compiles and `schema_ref`
  resolves at plugin construction / reload, exactly as for the log-shipping
  plugins, and `schema_ref` keeps the global-first lifecycle and fails closed
  for a missing definition.
- **Default output is unchanged.** With no `schema` / `schema_ref` configured
  every one of these surfaces emits its pre-existing bytes through its
  pre-existing path, with no projection machinery and no added allocation.
- **Named schemas are portable, so they are limited here.** A
  `transaction_log_schema` definition is authored and registered against the
  transaction-summary registry, so under another family it can only name the
  fields that family happens to share with the summary registry. Only
  `namespace`, `proxy_id`, and `proxy_name` are shared by all three families.
  `protocol`, `bytes_sent`, and `bytes_received` reach the charge event and the
  debugger diagnostics but **not** the chargeback billing row, which carries
  `protocol_family` and a nested `bandwidth` object instead. Recompiling a
  definition under a family that lacks one of its names fails closed on that
  name — use an inline `schema:` for family-specific fields.

Family-specific notes:

- **`api_chargeback`** governs one process-global render cache, so — exactly
  like `render_cache_ttl_seconds` and the registry budgets — every enabled
  `api_chargeback` instance must resolve to the same `schema` / `schema_ref`.
  A disagreement is rejected at admission. Changing the projection drops the
  cached `/charges` document. `order` is rejected because the row is a member
  of a `serde_json::Map`-backed document whose member order the projection does
  not control.
- **`api_chargeback_sink`** projects the ClickHouse INSERT row, so renaming a
  field renames the column the row inserts into — the target table must agree.
  The native (unprojected) JSONEachRow key set is gated against
  `schemas/clickhouse/charges.sql` in CI (issue #4441); see
  `docs/plugins/api_chargeback_sink.md`.
  Mind the sort key in particular: the reference `ferrum.charges_raw` is a
  `ReplacingMergeTree` ordered by
  `(namespace, consumer_id, received_at, event_id)`, and that ordering is what
  makes at-least-once spool replay idempotent. Renaming or omitting one of
  those four without matching the destination table leaves its column at the
  default for every row, so distinct charges collapse onto one sort key and the
  `FINAL` reads behind the hourly/daily/monthly rollup views keep only one of
  them. Ferrum cannot inspect the remote table, so preserving the destination
  sort key is the operator's responsibility.
  `received_at` is always the decimal Unix seconds string
  (`"1797217874.424645200"`, the version-neutral `DateTime64(9)` form; see the
  [JSONEachRow wire contract](plugins/api_chargeback_sink.md#jsoneachrow-wire-contract)):
  its representation is fixed by the column it inserts into, so
  `timestamp_format` is rejected rather than silently changing a column's type. The durable spool artifact is a copy of the delivery body and is replayed
  verbatim, so a spool file written before a schema change replays under the
  schema in force when it was written. The retained-byte reservation for a
  batch adds a precomputed worst-case per-row surcharge for the projection, so
  the reservation still strictly precedes serialization.
- **`transaction_debugger`** emits one `record` field carrying the projected
  JSON document instead of the individual `tracing` fields when a schema is
  configured. The projected record is a faithful projection of the default
  one — same names, same values, same `"-"` placeholder for an absent optional
  — plus a `metadata` native field exposing the (redacted, `_dedup_*`-stripped)
  summary metadata map, so `nested` / `omit` / `flatten` work here as on any
  shipping sink. A schema whose `summary_type` excludes an entry kind leaves
  that record on its native diagnostic, matching every log-shipping plugin.

The transaction debugger's config is otherwise closed as well: only
`redacted_headers`, `log_request_body`, `log_response_body`,
`max_request_body_bytes`, `max_response_body_bytes`, `redacted_body_fields`,
`schema`, and `schema_ref` are accepted, and every other unsupported key is
rejected rather than ignored. Bounded body samples are emitted only on the
`transaction_debug` tracing target and are never projected into
`TransactionSummary` metadata, so no shipping sink can observe them — and they
are not part of the diagnostic field inventory either.

## Validation

`SummarySchema::compile` rejects (with a clear error and Levenshtein
suggestion where applicable):

1. Unknown keys in the fixed-shape outer `transaction_log_schema` config,
   each `derived_fields` entry, and the `metadata` policy. Errors identify the
   named schema and nested path. The operator-named `schemas` map and the
   `rename` and `static_fields` maps remain intentionally open.
2. Unknown field names in `omit`, `rename`, and `order`.
3. Renaming and omitting the same field.
4. Duplicate output keys (e.g. renaming two fields onto the same target). The error names both colliding entries, for example `duplicate output key "x" produced by native field "proxy_id" (renamed) and native field "proxy_name" (renamed)`; a `static_fields` or `derived_fields` entry is named by its key.
5. `order` referencing unknown output keys.
6. `order` without `"*"` missing some fields.
7. `order` containing more than one `"*"`.
8. `summary_type: http` referring to stream-only fields, and vice versa.
9. `static_fields` keys that match sensitive substrings.
10. `static_fields` values containing nested keys with sensitive substrings.
11. `static_fields` string values that begin with an HTTP auth scheme token (`Bearer xxx`, `Basic xxx`, `Digest`, `Negotiate`, `NTLM`, `HOBA`, `Mutual`, `SCRAM-SHA-1`, `SCRAM-SHA-256`, `vapid`, `AWS4-HMAC-SHA256`). Defense-in-depth against literal credential copy-paste.
12. `static_fields` values that are `null`.
13. `metadata.prefix` containing control characters, and any non-string
    `metadata.prefix` or `metadata.on_collision` outside the `skip` /
    `overwrite` enum — checked in every `metadata.mode`, not just `flatten`.
14. Unknown derived `kind`.
15. Unknown top-level schema keys (typo guard).
16. `schema:` and `schema_ref:` both present on the same plugin.
17. `schema_ref:` pointing at a name absent from the prospective namespace.
18. `omit: [metadata]` or `rename: {metadata: …}` under `metadata.mode:
    flatten`, and `rename: {metadata: …}` under `metadata.mode: omit`.
19. Lists, maps, keys, and static payloads beyond the bounds listed under
    [Schema Fields](#schema-fields).
20. `transforms` naming an unknown, non-transformable, or omitted field; an
    unknown `type` or option key; `ip_prefix` on a non-IP field; out-of-range
    `max_bytes` / `ipv4_bits` / `ipv6_bits`; a `hash` `secret_ref` that is not
    a `${FERRUM_PLUGIN_SECRET_<NAME>}` reference or that resolves to an unset,
    empty, or shorter-than-32-byte value; and `transforms` on a non-summary
    record family.

For named schemas:

21. `transaction_log_schema` with `scope: proxy` or `scope: proxy_group`
    is rejected at the admin write path (`PluginConfig::validate_fields`,
    returning a `400`) and by the runtime rejecting contract
    (`validate_plugin_references`). Both surfaces agree so an admitted write can
    never be rejected by a later full-config load (which would wedge the DB poll
    loop read-only — see issue #2158).
22. Two enabled `transaction_log_schema` instances in the same namespace
    defining the same name.
23. More than 256 named schemas in one config, or a name longer than 128
    bytes.

## Performance

- Schema parsing happens once at plugin construction. The compiled
  `Vec<FieldSpec>` lives behind an `Arc` and is shared cheaply.
- At log time, `SchemaView` walks the compiled vec and forwards each
  field through the typed HTTP, stream, or WebSocket-disconnect entry. No
  `serde_json::Value` is built; no per-request `HashMap` is allocated.
  Default-configured plugins (no schema) go through the identical
  pre-existing serde path with zero added cost.
- `metadata: { mode: flatten }` needs a set of already-claimed output keys to
  detect collisions. The invariant part of that set — every `static_fields`
  key, plus every native output key — is compiled once into
  `SummarySchema::flatten_reserved` and borrowed per record. Only the
  record-dependent claims are collected per record, as borrowed `&str`: a derived field claims its key only when the value was actually
  emitted (`backend_host` yields nothing when the target carries no host), and
  under a `ws_logging` capability schema a native field claims its key only for
  the entry kind that owns it. A record with neither — the common case — makes
  no allocation at all. `nested` and `omit` never build or consult the set.
- The named-schemas registry is read-only on the hot path; `schema_ref`
  resolution is a one-shot `Arc::clone` at plugin construction.
- `transaction_log_schema` instances are config-only: cache construction
  compiles and stages their definitions, then discards the instances instead
  of retaining them in global, per-proxy, capability, or HTTP/gRPC/WebSocket/
  TCP/UDP protocol lists. A schema-only configuration therefore leaves every
  runtime list empty and preserves the existing no-plugin transaction-summary
  fast path.

## Operator Cookbook

### Splunk-style "Common Information Model" output

CIM wants one `time` key, but an HTTP summary and a stream summary carry
different timestamp fields (`timestamp_received` and `timestamp_connected`).
Under one `summary_type: both` schema both renames would target `time` and the
compiler rejects the duplicate output key, so declare one named schema per
summary type and point each logger at the one it needs. `duration` likewise
comes from `latency_total_ms` on HTTP and `duration_ms` on a stream.

```yaml
plugin_name: transaction_log_schema
scope: global
config:
  schemas:
    splunk_cim_http:
      summary_type: http
      rename:
        timestamp_received: time
        proxy_id: route
        response_status_code: status
        client_ip: src
        backend_target: dest
        latency_total_ms: duration
      derived_fields:
        - { name: status_class, kind: status_class }
        - { name: outcome,      kind: outcome      }
      metadata: { mode: flatten, prefix: "fields." }
      timestamp_format: epoch_ms
    splunk_cim_stream:
      summary_type: stream
      rename:
        timestamp_connected: time
        proxy_id: route
        client_ip: src
        backend_target: dest
        duration_ms: duration
      derived_fields:
        - { name: outcome, kind: outcome }
      metadata: { mode: flatten, prefix: "fields." }
      timestamp_format: epoch_ms
```

```yaml
plugin_name: stdout_logging
config:
  schema_ref: splunk_cim_http
```

### Datadog logs

```yaml
schema:
  summary_type: both
  static_fields:
    service: ferrum-edge
    ddsource: ferrum-edge
    env: production
  derived_fields:
    - { name: status_class, kind: status_class }
  rename:
    namespace: tenant
    response_status_code: http.status_code
    http_method: http.method
    backend_target: http.url
    request_path: http.url_details.path
  timestamp_format: rfc3339
```

### Strict JSON shape (minimal allowlist)

```yaml
schema:
  summary_type: http
  order:
    - timestamp_received
    - http_method
    - request_path
    - response_status_code
    - latency_total_ms
  omit:
    - namespace
    - client_ip
    - consumer_username
    - auth_method
    - proxy_id
    - proxy_name
    - backend_target
    - backend_resolved_ip
    - grpc_status
    - latency_gateway_processing_ms
    - latency_backend_ttfb_ms
    - latency_backend_total_ms
    - latency_plugin_execution_ms
    - latency_plugin_external_io_ms
    - latency_gateway_overhead_ms
    - request_user_agent
    - response_streamed
    - client_disconnected
    - error_class
    - body_error_class
    - body_completed
    - response_delivery
    - bytes_sent
    - bytes_received
    - grpc_request_messages
    - grpc_response_messages
    - mirror
    - metadata
```

`order` has no `"*"`, so every native field must be either listed or omitted,
and an HTTP record carries only the five listed fields, plus `truncated_fields`
when it is [shortened](#shortened-records). A release that adds a
native field makes this schema fail at construction (`order` missing entries)
until you list or omit the new field, instead of shipping it: run
`ferrum-edge validate` with the new version before you upgrade. Two record
types are not covered:

- `summary_type: http` leaves TCP/UDP records in their native shape. For a sink
  that also receives them, use `summary_type: both` and list or omit the stream
  fields as well.
- `ws_logging` still appends the WebSocket-disconnect fields that are neither
  listed nor omitted to its disconnect records. Omit them in an inline
  `ws_logging` schema (see
  [WebSocket Disconnect Fields](#websocket-disconnect-fields-ws_logging-only)).

To only reorder and trim, end `order` with `"*"`: every field that is neither
listed nor omitted is then emitted after the listed ones, including fields that
later releases add.

### statsd tag rename for a Datadog migration

Renaming a field and omitting it are alternatives, not a pair: naming the same
field in both `rename` and `omit` is rejected at construction (`schema field
'proxy_id' is both omitted and renamed`). Pick one.

Rename the proxy tag:

```yaml
schema:
  summary_type: http
  rename:
    http_method: verb
    proxy_id: route_id
    response_status_code: code
```

Output line: `ferrum.request.count:1|c|#verb:GET,code:200,status_class:2xx,route_id:things-api,body_outcome:none,body_error:none,namespace:ferrum`.
The computed tags after the renamed ones (`body_outcome`, `body_error`, the
authoritative `namespace`, plus `grpc_status` on gRPC transactions and any
operator `global_tags`) are always appended and are not affected by the schema;
see [statsd_logging schema support](#statsd_logging-schema-support). Their
values vary per transaction: for example `body_outcome` is `complete` for a
streamed response body that finished.

Or drop the proxy tag entirely:

```yaml
schema:
  summary_type: http
  rename:
    http_method: verb
    response_status_code: code
  omit:
    - proxy_id
```

Output line: `ferrum.request.count:1|c|#verb:GET,code:200,status_class:2xx,body_outcome:none,body_error:none,namespace:ferrum`.

## Extending in Custom Plugins

Custom plugins authored under `custom_plugins/` can opt into the same
behavior by importing:

```rust
use ferrum_edge::plugins::utils::log_schema::{
    SchemaCapabilities, SchemaView, SummarySchema, resolve_schema,
};
```

Store `Option<Arc<SummarySchema>>` on the plugin struct and call
`resolve_schema(config, "my_plugin", SchemaCapabilities::BASE)` in `new()`.
At each serialization site, serialize
`SchemaView { summary, schema: schema.as_ref() }` when the schema
`applies_to_http()` (or `applies_to_stream()` for stream summaries), and the
plain summary otherwise — the same `match` the built-in loggers use (see
`src/plugins/kafka_logging.rs`).

`resolve_schema` takes a `SchemaCapabilities` argument that gates optional
field families. Pass `SchemaCapabilities::BASE` unless your plugin serializes
WebSocket-disconnect entries (only the built-in `ws_logging` plugin does, via
`SchemaCapabilities::WS_LOGGING`). The capability is honored for both inline
`schema:` and `schema_ref:` — a named schema is recompiled under your
capability so `schema_ref` matches an inline schema.
