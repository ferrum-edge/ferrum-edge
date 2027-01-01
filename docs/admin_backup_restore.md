# Admin API: Backup & Restore

The Admin API provides endpoints for full configuration backup and restore, for disaster recovery, environment migration, and configuration snapshots.

## Overview

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/backup` | GET | Export complete gateway config as JSON |
| `/restore?confirm=true` | POST | Replace all config from a backup payload |

Both endpoints require JWT authentication. File/DP restore returns `503` (`{"error":"No database"}`) because there is no database. Database mode with `FERRUM_ADMIN_READ_ONLY=true` still returns `403`.

## Backup — `GET /backup`

Returns the entire gateway configuration as a single JSON document that can be passed unchanged to `POST /restore` (full replacement) or `POST /batch` (additive import). `POST /batch` cannot import every backup: see [Additive import and `openapi_validator`](#additive-import-and-openapi_validator). Every resource in a backup carries a non-empty `id`. `POST /restore` requires those ids and returns `400` without deleting existing config if any resource omits one; `POST /batch` generates omitted ids, so a backup with ids stripped can still be imported additively.

### Key Behaviors

- **Unredacted credentials**: `GET /consumers` omits `basicauth` and unknown/custom credential types, drops legacy extra fields, and redacts `hmac_auth.secret`, `jwt.secret`, and `keyauth.key`. The backup instead returns the raw stored credential values, including custom credential maps, so that restore is faithful. **Protect backup files as secrets.** For `keyauth`, `jwt`, and `hmac_auth` the backup holds the same recoverable value the configuration database holds, so it is no *more* sensitive than the database; see [Credential storage at rest](plugins.md#credential-storage-at-rest).
  - OpenAPI schemas: backup consumer items use `ConsumerBackup` (`basicauth` entries carry the stored `password_hash`; plaintext passwords are never exported). Restore consumer items use `ConsumerRestore`, which also accepts a plaintext `password` per entry and hashes it on import. Exported `keyauth` entries use `KeyAuthCredentialBackup`, the stored-value shape: a key stored before the 16-character floor is still exported as-is. Restore `keyauth` entries use `KeyAuthCredential`, which requires at least 16 non-whitespace characters, so rotate such a key before restoring that backup. Both reject the reserved `[REDACTED]` marker because `Consumer::validate_fields()` refuses it on restore.
- **Security audit trail**: Every successful export and every authenticated denied or failed attempt is audited. This is unconditional and independent of `FERRUM_ADMIN_AUDIT_ENABLED` (which gates ordinary mutation audit events only).
  - *Success records* carry actor, namespace, resource filter, data source (`database` / `cached`), resource counts, final byte count, canonical peer `source_address`, bounded `request_id`, and `outcome=success`. `counts` mirrors what the payload actually released: `proxies`, `consumers`, `plugin_configs`, `upstreams`, `api_specs`, and `gateway_trust_bundles`. The trust-bundle entry is a count only (`0` when the payload omits the section); certificate bytes, PEM, subjects, and revisions never appear in audit fields or logs.
  - *Denied/failed records* carry only a fixed-cardinality `failure_category` / `outcome`. They never contain raw backend, parser, authorization, or serialization error text, credentials, tokens, cookies, JWTs, query/header secrets, or payload fragments.
  - The recorded resource filter is an allow-listed name, the sentinel `all`, or the sentinel `invalid` (unknown tokens or a malformed `resources` parameter; the raw text is never stored or logged).
  - An invalid `X-Ferrum-Namespace`, or a header denied against the JWT `ns` claim under `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM=true`, is still audited best-effort under the default audit namespace (`ferrum`) with fixed metadata only. An audit-sink failure never changes the original `400`/`403`.
  - *Sinks*: the success record is written before the body is released, preferably as a synchronous `audit_events` insert. When no primary store is available or it rejects the insert (for example, a cached-config export during a database outage), Ferrum appends to the local fallback file at `FERRUM_ADMIN_AUDIT_FALLBACK_PATH`. **If neither sink accepts the record, `GET /backup` returns `503` and sends no attachment.**
  - *Fallback file*: owner-only permissions, cross-process locking with a 5 s deadline, atomic replace, no-follow open that rejects symlinks, non-regular files, and hard links, and a 16 MiB size ceiling checked before parsing. Lock contention and oversized or corrupt input fail closed. The file keeps the newest 4096 events; each eviction logs a content-free `audit_local_fallback_evicted` warning. Fallback records are not returned by `GET /audit` and are not replayed into `audit_events` when the primary recovers, so ship the file off the node as an on-host security log.
- **Canonical JWT credentials**: Consumer `jwt` entries in input, backup, and restore contain exactly one `secret` string (32-4096 characters) for HS256. Algorithm selectors, public keys, and JWKS fields are rejected; RSA/EC/JWKS verification belongs to the separate `jwks_auth` plugin. So that backups of older databases stay restorable, `GET /backup` rewrites credentials on export:
  - Single-field credential types are reduced to their canonical field (`jwt` and `hmac_auth` → `secret`, `mtls_auth` → `identity`), dropping ignored extras such as a `jwt` `algorithm`.
  - A credential value stored in the legacy single-object form is wrapped in a one-element array, because restore requires a non-empty array of objects.
  - Stored values are never modified, rotation entries keep their order, and an entry with no string at the canonical field is left as-is so it surfaces as a restore error instead of being dropped. `basicauth`, `keyauth`, and unknown/custom types are copied verbatim.
  - A `?resources=` export that omits `consumers` skips this step.
- **Credential bounds**: Credential string maxima use Unicode character counts. Basic passwords, API keys, HMAC secrets, JWT secrets, and mTLS identities are limited to 4096 characters and reject disallowed ASCII control bytes; HMAC secrets must contain at least 32 non-whitespace characters on input and restore.
- **Database-first with cached fallback**: Reads from the database when available. If the database is unreachable, falls back to the in-memory cached config and sets the `X-Data-Source: cached` response header. That includes a full export whose namespace config admission lease (which keeps `api_specs` and ownership tags in one generation) cannot be acquired because the datastore is unreachable; the cached export omits `api_specs` as described under Response Format. A full database-backed export returns `503` (`Backup aborted: config admission unavailable`) when another writer holds that lease for the whole acquisition window, or when the acquisition fails and the cached config is missing or holds no proxies, consumers, plugin configs or upstreams in the requested namespace, since an empty export of a namespace this node never loaded would wipe it on restore. The backup audit path above does not use that same unavailable database as its sole record sink.
- **Content-Disposition header**: Includes `attachment; filename="ferrum-backup.json"` for browser-friendly downloads.
- **Resource filtering**: Use `?resources=proxies,consumers` to export only specific resource types. Valid values: `proxies`, `consumers`, `plugin_configs`, `upstreams`, `api_specs`. Omit the parameter to export everything. Every malformed filter fails closed with `400` and no attachment; it never widens to an unfiltered, credential-bearing export.
  - Keys and values are strictly percent-decoded before the parameter is identified and split on commas, so `resources=proxies%2Cconsumers` is a two-token filter and `%72esources=proxies` is the same parameter as `resources=proxies`.
  - Rejected with `400`: `+`, whitespace (raw or encoded, e.g. `?resources=proxies, upstreams`), incomplete or non-hex `%` escapes, and invalid UTF-8.
  - The parameter must appear at most once, as `resources=<csv>`. A key-only `?resources`, duplicates (including ones that differ only in encoding, such as `?resources=proxies&%72esources=consumers`), and unknown tokens return the static `Unsupported backup resource filter` message. Rejected text is never echoed or stored; audit records the `invalid` sentinel.
  - Inside that one value, empty segments and a token listed twice are ignored: `resources=proxies,proxies`, `resources=proxies,` and `resources=,proxies` select the same classes as `resources=proxies`. They never widen the export.
  - A filter that includes `api_specs` must also include `proxies`, `upstreams`, and `plugin_configs`, so the export stays restorable (owning proxy plus generated upstream/plugin relationships). `consumers` is not required.
  - Gateway trust bundles are exported only in full, unfiltered database exports. Every `?resources=` export omits them, so replaying a partial artifact cannot rotate or revoke trust.

### Example

```bash
# Full backup
curl -s -H "Authorization: Bearer $TOKEN" \
  http://localhost:9000/backup | jq . > ferrum-backup.json

# Partial backup (proxies and upstreams only)
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://localhost:9000/backup?resources=proxies,upstreams" | jq . > proxies-backup.json

# Check what's in the backup
cat ferrum-backup.json | jq '.counts'
# {
#   "proxies": 42,
#   "consumers": 150,
#   "plugin_configs": 85,
#   "upstreams": 12,
#   "api_specs": 3,
#   "gateway_trust_bundles": 1
# }
```

### Response Format

```json
{
  "version": "1",
  "ferrum_version": "1.0.0",
  "exported_at": "2025-03-26T10:30:00Z",
  "source": "database",
  "counts": {
    "proxies": 42,
    "consumers": 150,
    "plugin_configs": 85,
    "upstreams": 12,
    "api_specs": 3,
    "gateway_trust_bundles": 1
  },
  "proxies": [ ... ],
  "consumers": [ ... ],
  "plugin_configs": [ ... ],
  "upstreams": [ ... ],
  "gateway_trust_bundles": [ ... ],
  "api_specs": {
    "section_version": "2",
    "items": [ ... ]
  }
}
```

The `source` field (and the `X-Data-Source` response header) is `database` or `cached`.

The `api_specs` field is a **versioned section** (`section_version`) carrying raw gzip-compressed documents as `spec_content_base64` plus the ownership/generated-resource metadata needed to reproduce managed relationships (`proxy_id`, `resource_hash`, timestamps, and companion `api_spec_id` tags on restored proxies/upstreams/plugin configs). `resource_hash` is exactly 64 lowercase hexadecimal characters. Section version `"2"` may also carry optional `external_ref_snapshot_base64` / `external_ref_digest` for specs admitted with external `$ref` resolution; the two fields must be present together, stay within the fixed 64 MiB compressed / 128 MiB decompressed caps, and match the snapshot's recomputed document and aggregate digests. Restore rejects any other section version. Database-backed exports always include the section (possibly with an empty `items` array).

An export that cannot carry spec documents also clears the `api_spec_id` tags on the resources it does export, so the payload never references specs it does not contain (restore rejects that shape). Two cases:

- **Cached fallback** (`X-Data-Source: cached`): the in-memory runtime config has already been stripped of ownership tags, so ownership cannot be proven. The section is omitted entirely and the file restores as a legacy backup — see restore preflight below.
- **`?resources=` excluding `api_specs`**: the section is emitted empty (an intentional wipe) and exported proxies/upstreams/plugin configs restore as hand-managed.

A filtered export that includes `api_specs` without `proxies`, `upstreams`, and `plugin_configs` is rejected with `400` before any database or spec loading, because that shape is not directly restorable.

## Dependency-fenced deployment recovery (#6010)

For exact-owner proxy removal and spec replacement fenced by `GET /deployment-snapshot`, see [deployment_mutations.md](deployment_mutations.md) and [admin_api.md](admin_api.md#dependency-fenced-deployment-recovery-6010).

## Restore — `POST /restore?confirm=true`

Replaces the entire gateway configuration with the provided backup payload. This is a **destructive operation**, but the payload is normalized and validated before any data is deleted:

1. **Normalizes** the restore payload once with the same `normalize_fields()` admission used by CRUD, batch, file mode, and database loaders (lowercase hosts/backend hosts/upstream targets, backend TLS SNI and DNS SAN allow-list entries, blank `custom_id` / plugin `proxy_id` → omitted). That exact canonical instance is what later preparation and persistence use — credential hashing and restore timestamps do not reintroduce the discarded wire-form original.
2. **Validates** the normalized payload for internal consistency (config version compatibility, resource ID uniqueness, consumer identity/credential uniqueness, proxy and upstream `name` uniqueness, regex listen_path compilation and length limits, listen_path+hosts uniqueness, stream proxy configuration including response_body_mode, stream `mtls_auth` transport compatibility, upstream references, and plugin-config admission — plugin name and definition, including `enabled: false` rows, exactly as `POST /batch` validates them). Upstream fields are checked as `POST /upstreams` checks them: an upstream's `backend_tls_*_path` is validated syntactically and never opened, because the data plane, not necessarily the admin host, resolves it; a backup holding a path that does not exist on the restoring host therefore restores unchanged, and a missing file stays a runtime backend-TLS failure (issue #7714). Proxy fields keep the `POST /proxies` rules. If validation fails, the request returns `400` with detailed errors and **existing config is NOT deleted**.
3. **Snapshots** the current namespace configuration for recovery (fail-safe — see below)
4. **Deletes** all existing proxies, consumers, plugin configs, upstreams, junction table entries, and API specs
5. **Imports** the provided resources in dependency order (consumers & upstreams → proxies, plugin configs and their associations → API specs). Proxies, plugin configs and proxy↔plugin associations commit together in one transaction on every store that supports it (PostgreSQL, MySQL, SQLite, MongoDB with `FERRUM_MONGO_REPLICA_SET`), so no reload can see a route without the plugins that guard it
6. **Rolls back** to the snapshot if the delete or any import persistence step fails

**Availability during an unconditional restore.** Without `If-Match`, step 4
commits on its own and step 5 imports resource families one after another in
separate transactions (on SQL backends, chunks of up to 1,000 records; see
[Memory and Performance](#memory-and-performance)). A gateway or control plane
that reloads from the same database while that runs can load an intermediate
state that is neither the old nor the new configuration: for example, routes
answer `404` (even routes that exist both before and after the restore) while
the namespace is empty. On PostgreSQL, MySQL, SQLite and replica-set MongoDB
(`FERRUM_MONGO_REPLICA_SET` set) a route is never visible without its plugins:
proxies, plugin configs and their associations commit in one transaction.
MongoDB without `FERRUM_MONGO_REPLICA_SET` has no multi-document transactions,
so an unconditional restore there is refused with `409` before anything is
deleted unless the request also carries `?confirm_non_atomic=true` (see
[Safety Guard](#safety-guard)). With that flag the families are written one
after another. The clear deletes proxies before plugin configs, and the import
writes global and proxy-group plugin configs (except named-schema
participants) before any proxy. That narrows the window but does not close it:
a full reload reads proxies and plugin configs separately and can straddle
those writes, and a route's proxy-scoped plugins (for example its `key_auth`)
are still written after the route itself, so a reload in that gap can serve it
without them until the next reload. Each node keeps that state until its next successful
configuration reload after the import has finished (normally its next poll,
`FERRUM_DB_POLL_INTERVAL`, default 30 s), so how long it lasts varies by node.
A control plane also polls soon after each admin write it takes, so another
tenant's write during the restore makes such a load more likely there. It polls
soon after the restore too, whether the restore succeeded or failed and was
rolled back (`"rollback": "completed"`), so its data planes normally
recover within seconds; see
[How soon an admin write reaches the data planes](cp_dp_mode.md#how-soon-an-admin-write-reaches-the-data-planes).
A successful restore sent with `?apply=async`, an incomplete rollback, and every
restore on a standalone MongoDB wait for the periodic poll.
Use an unconditional restore only on a target that serves no live traffic. On
a live fleet, use a [conditional restore](#conditional-snapshots-and-restore):
with `If-Match`, the clear and the whole import commit in one transaction, so
pollers see either the old or the new configuration.

### The restore envelope is closed

Because every resource collection is optional and defaults to empty, a body that
Ferrum *misreads* as "an empty backup" is a request to delete the namespace.
The envelope is therefore closed on both axes, and both checks run before the
snapshot and the clear:

- **It must be a JSON object.** A top-level array (`[]`), a positional sequence
  (`["1",[],[],[],[]]`), or a scalar is `400`. Serde's derived struct visitors
  otherwise accept a sequence *positionally*, filling each declared field in
  turn and defaulting the rest — which is how `[]` used to parse as a backup
  with every collection empty.
- **Unknown top-level keys are rejected.** A misspelled collection
  (`{"proxise": [ ... ]}`) is `400`, not "restore zero proxies". The accepted
  keys are `version`, `proxies`, `consumers`, `plugin_configs`, `upstreams`,
  `api_specs`, `gateway_trust_bundles`, `namespace_registry`, and the
  `GET /backup` metadata members
  `ferrum_version`, `exported_at`, `source`, and `counts`, which are accepted
  and ignored so an unmodified backup artifact round-trips. A conditional
  export's `conditional` object is accepted and ignored as well (see
  [Conditional snapshots and restore](#conditional-snapshots-and-restore)). Ignored is not
  unchecked: `counts` must be a JSON object (the `type: object` `openapi.yaml`
  publishes) and the other three must be strings, so a malformed artifact is a
  `400` like every other shape mismatch rather than reaching the destructive
  clear. `api_specs` and each of its items are closed the same way.

An explicit `{}` and explicit empty collections keep their documented meaning:
that is the deliberate way to ask for an empty namespace.

`version`, when present and non-empty, must match the configuration version this
gateway expects; an incompatible value is `400` and nothing is deleted.

The same object-shape requirement applies to `POST /batch` and to the ordinary
single-resource admin `POST`/`PUT` bodies, and nested object-valued fields are
held to it too: `circuit_breaker`, `retry`, `stream_match`, `trigger`,
`health_checks`, `hash_on_cookie_config`, `service_discovery`, and
`locality_lb_setting` accept an object or `null`, never an array that would
otherwise become a default-constructed configuration object.

Each `basicauth` entry must contain exactly one `password` or `password_hash` field. Remove obsolete fields from older backups (for example an entry-local `username`) before restoring; there is no compatibility shim.

### Conditional snapshots and restore

Use `GET /backup?conditional=true` to plan conditional writes. This explicit
opt-in requires a full, unfiltered export and a primary store that supports
snapshot transactions: PostgreSQL, MySQL, SQLite, or replica-set MongoDB.
Standalone MongoDB returns `501`; missing/unavailable stores return `503`.
On MongoDB backends, conditional restores where a serialized `api_specs`
document exceeds the ~15 MiB BSON preflight limit return `413`.
This path never substitutes a cached snapshot or an unconditional write.

The response includes an `ETag` header and a `conditional` metadata object:

```json
{
  "namespace_etag": "\"opaque-namespace-tag\"",
  "row_etags": {
    "proxies": {"proxy-id": "\"opaque-row-tag\""},
    "consumers": {},
    "upstreams": {},
    "plugin_configs": {}
  }
}
```

Every row and token comes from the same database snapshot. Row tags are the
same strong tags individual CRUD reads issue, suitable for `PUT`/`DELETE`
with `If-Match`. Consumer credentials are copied **exactly** on this path,
including rotation entries, password hashes, and any historical fields.
Ordinary `/backup` retains its archival credential canonicalization; historical
values in a conditional export may need repair before restore admits them.

The namespace tag covers all four resource families, proxy/plugin associations,
API-spec documents and ownership, gateway trust bundles, namespace registry
metadata, and the durable namespace change watermark. The export carries the
registry row's `name` and `description`, and a restore into that namespace
writes them back; only its timestamps are left out (see
[The namespace registry row](#the-namespace-registry-row-is-part-of-a-full-backup)).
Delete/recreate and reverted resource
mutations invalidate old namespace tags. Read timestamps, lease maintenance,
audit events, and missing-resource no-ops do not. Tokens use keyed HMACs under
the admin JWT secret, so replicas need the same secret to share tokens; tags
are not offline credential-guessing digests.

The response `ETag` equals `conditional.namespace_etag`. It is a namespace
state token, not a validator for the response bytes: two exports of unchanged
state carry the same tag although their bodies differ (`exported_at`, for
example). Use it only as the `If-Match` of a conditional restore on this
namespace, never for HTTP caching or `If-None-Match`.

Stored API-spec documents (and external-reference snapshots) enter the tag as
the SHA-256 and length of the stored gzip bytes, not as the bytes themselves,
and the canonical representation is streamed into the digest rather than
materialized. Any changed stored byte still invalidates the tag. A namespace
whose canonical representation (excluding spec bytes) would exceed **64 MiB**
is refused with `507 Insufficient Storage` instead of being fenced; nothing is
applied. Stale or mismatched namespace tags fail closed with `412`: re-read
`GET /backup?conditional=true` and rebuild the intended restore against the
current snapshot rather than resending the previous body with a fresh tag (see
[Conditional writes](admin_api.md#conditional-writes-etag--if-match)).

Send the namespace tag as `If-Match` to `POST /restore?confirm=true`. Comparison,
clear, every import chunk, ownership restoration, trust changes, config-change
records, and admission-lease verification share **one transaction**. A stale
tag returns `412` and changes nothing. Weak tags never match; malformed/empty
headers and `*` return `400`. A comma-separated list matches any strong member.
Empty replacements still evaluate the precondition. Transaction failure aborts
the entire replacement; an ambiguous MongoDB commit acknowledgement requires
reading the authoritative state before deciding whether to retry.

A stored resource that cannot be decoded stops both steps with a `500` and
`failure_class: "data_integrity"`. Nothing is deleted, and a retry does not help
until the resource is repaired. An unavailable database answers `503` instead.
The restore gives the same answer as one without `If-Match` (see
[Restore aborted — `500` data integrity](#restore-aborted--500-data-integrity)),
also when the resource is damaged after the tag was compared. The backup issues
no tag and names the resource in `backup_error_details`:

```json
{
  "error": "Conditional backup aborted: the stored configuration contains a data-integrity error, so no namespace ETag was issued. Repair the identified stored resource before retrying.",
  "failure_class": "data_integrity",
  "backup_error_details": [
    { "resource_type": "proxy", "resource_id": "proxy-123" }
  ]
}
```

The namespace registry record counts as a resource here. When the store rejects
it, for example for an invalid `created_at`, both steps name it with the type
`namespace` and the namespace as its id. Repair the record in the database: the
admin API refuses a corrupt one.

`conditional` body metadata is accepted and ignored by restore and batch. It
does not establish a precondition by itself. Omitting `If-Match` retains the
existing unconditional restore behavior described above. Admin role, namespace
JWT authorization, write-mode/topology restrictions, validation, audit, and live
apply semantics still apply.

### Recovery snapshot is authoritative and fail-safe

The recovery snapshot in step 3 is captured with a **non-validating raw load from the primary** (`load_namespace_snapshot`), *not* the validating `load_full_config`. That distinction matters two ways:

- **Invalid-but-present config still snapshots.** An already-invalid namespace (dangling references, conflicting listen_paths, invalid regex) — precisely what an operator runs restore to *repair* — loads its raw rows without the fatal validation pipeline, so the snapshot succeeds and rollback stays available throughout the repair. A restore that imports cleanly succeeds and repairs the namespace; if a later step fails, rollback reapplies the (still invalid) prior config, without the route and reference checks that a new write passes.
- **One guard normally spans the entire restore.** Ferrum acquires a persistent namespace-scoped datastore guard before reading the rollback snapshot and keeps the same owner through the destructive clear, every successful-import batch, and any compensating replay. Other admin processes therefore cannot insert resources absent from the payload between phases or have a concurrent write erased by rollback. Cancellation before the first protected mutation starts bounded owner-qualified cleanup. Once clear/import/replay is dispatched, cancellation retains the fence until the outcome is definitively verified or replay settles; cancellation between a completed clear and import also retains it because the multi-phase restore is incomplete. The restore records its phase (cleared, imported with or without errors, rolled back, rollback incomplete) separately from per-mutation state, and both explicit releases and cancellation cleanup follow that phase (#7032). The guard is released only when no destructive phase has started, the clear definitively aborted, the import succeeded, or the compensating replay completed. After a clear commits, the guard stays retained if the import returned errors and the replay never ran (for example, namespace admission was lost before the replay started), if the request is cancelled before the replay finishes, or if the replay fails (`rollback: "incomplete"`). If namespace admission is lost during the clear or the import, recovery keeps the same guard owner while it reacquires the namespace lease (#7062). The fence is never released for recovery, so if that reacquisition fails (`503`) or the request is cancelled, the cleared or partially imported namespace stays fenced and guarded writes keep failing with `503`. A clear that failed without a definitive atomic abort counts as incomplete here, because it may have removed rows. Every recovery `503` that leaves the namespace fenced this way (reacquisition failed, admission unavailable before the replay, or recovery skipped because another writer took the namespace lease) lists `namespace admission guard retained; manual recovery required` in `restore_errors`. A fence retained this way needs the same manual recovery as `unknown_outcome` (see below). On MongoDB, an active owner pins the exact connection generation, so reconnect/failover cannot move a later phase to a different bundle; once a phase's outcome is uncertain, or the owner is abandoned in an incomplete phase, it is converted into a namespace admission fence that keeps the namespace failing closed without blocking reconnect/failover (see [mongodb.md](mongodb.md#retained-mtls-dns-admission-fences)). The guarded rollback replay bypasses normal mTLS DNS admission only for the captured snapshot; the guarded successful import still runs full admission. If the renewable namespace lease expires while a successful clear is still settling and another writer takes the next lease generation, recovery reacquires the lease while the restore guard stays held, so that writer's guarded writes to this namespace are refused. Recovery still treats any resources it finds as authoritative for matching IDs, validates the combined transaction-log schema graph, and inserts only missing snapshot resources. Recovery never runs a second clear over the intervening write. An invalid combined graph, or a missing snapshot HTTP proxy that has the same `listen_path` and `listen_port` as an HTTP proxy of the intervening writer and an overlapping host, fails closed without replaying any snapshot resources. Stream proxies on either side are not checked there. Snapshot API specs follow the same rule and are selected by their whole owning graph, not by spec id alone: a prior spec is replayed only when its owning snapshot proxy (and every snapshot upstream/plugin config that spec owns) is also being replayed. If the intervening writer already re-created one of those ids, the spec is left unrestored and reported instead of being attached to a resource this replay never wrote, and any replayed resource whose owning spec cannot be replayed is inserted **hand-managed** with its `api_spec_id` cleared. Both cases are counted in `rollback_errors` and mark the rollback `incomplete`.
- **An unavailable guard or unreadable snapshot aborts the restore.** A connectivity/timeout failure while acquiring the pre-snapshot guard or reading the snapshot returns `503` with `failure_class: "connectivity"`; the guard-acquisition response redacts backend details. Guard contention returns the stable retryable namespace-admission `503` with `Retry-After: 1` and is not mislabeled as a database outage. Corrupt or undecodable stored rows/documents return `500` with `failure_class: "data_integrity"`, and the resource type and, when known, id in `restore_error_details`. All paths abort before deleting anything. Semantic config invalidity alone is still tolerated by this raw snapshot path.

Both the config resources and the full `api_specs` documents are read from the **primary**, never a lagging read replica, so the recovery snapshot is authoritative.

### API specs are included in backup and restore

`api_specs` remain admin-only metadata outside `GatewayConfig` and are never loaded by the gateway runtime, but they **are** part of the disaster-recovery artifact:

- `GET /backup` exports a versioned `api_specs` section with compressed source documents and ownership metadata.
- Successful `POST /restore` recreates those documents after config resources, preserving `api_spec_id` ownership tags (no double-create / re-extraction).
- Failed restores roll API specs back from the recovery snapshot together with config resources.

#### `api_specs` section validation

The whole section is validated **before** the delete phase; any failure returns `400` with `validation_errors` and leaves existing config untouched. In addition to the section version, per-item size/compression bounds, `content_hash`, and the stored-metadata bounds that ordinary `POST`/`PUT` admission enforces, restore checks:

- **Document format and version.** Each document is parsed with the same bounded parser as ingestion under its declared `spec_format`, and the `swagger`/`openapi` version it declares must be supported *and* equal to the item's `spec_version`. Parse/version errors are reported generically and never echo document fragments or the submitted values.
- **Extension admission (issue #7532).** Each stored document goes through the same strict extension admission `POST` / `PUT /api-specs` runs: `x-ferrum-proxy`, `x-ferrum-upstream` and `x-ferrum-plugins` are decoded into the closed resource types with their id, scope, ownership and credential checks, and `x-ferrum-validate` / `x-ferrum-mcp` get their shape checks. A document that carries an unknown or removed key (for example the removed passive-health `gateway_error_codes` under `x-ferrum-upstream.health_checks.passive`) is refused before anything is deleted, with the error a submission of that document returns, so a backup that restores is a backup whose specs can be re-submitted. External `$ref`s are not re-fetched (the restoring node may not be allowed to); the stored external-ref snapshot is integrity-checked instead.
- **Server-managed ownership graph.** The declared owning proxy must exist and carry the spec's `api_spec_id`, and no second proxy may claim it; a spec may own at most one upstream, and a spec-owned upstream may not be referenced by any other proxy; every spec-owned plugin config must be proxy-scoped to the owning proxy and associated with it. Hand-managed resources (`api_spec_id` absent) are not inspected, so the direct-admin drift that API-spec `PUT`/`DELETE` deliberately supports — hand-added plugins/upstreams on a spec-owned proxy, or a spec-owned proxy pointed at a hand-managed upstream — still restores unchanged.

#### Legacy backups that omit `api_specs`

Older backups taken before this contract omit the `api_specs` section entirely. Restoring such a payload against a namespace that currently holds API specs would permanently delete those documents. Ferrum refuses that path with `409 Conflict` unless the operator also passes `?confirm_api_spec_deletion=true` (in addition to `?confirm=true`). When that confirmation is supplied, ownership tags on restored resources are cleared so they become hand-managed rather than pointing at deleted specs. A backup that includes `api_specs` with an empty `items` array is an intentional wipe and does not require the extra flag.

### Gateway trust bundles in backup and restore

The namespace-keyed gateway trust resource (issue #3727) is part of the
disaster-recovery artifact, with an explicitly three-valued contract so a
restore can never *accidentally* change trust:

- `GET /backup` on a full, unfiltered database export always emits a
  `gateway_trust_bundles` array — **possibly empty** — so a restore can tell
  "this backup recorded that the namespace had no trust resource" apart from
  "this backup predates the resource". Cached-fallback exports and every
  `?resources=` filtered export omit the section instead.
- On `POST /restore`, an **absent** section is a no-op: trust is left exactly as
  it is. Silently revoking a namespace's roots because an operator restored an
  older config artifact would be an outage, not a rollback.
- A **present-but-empty** section is an explicit revocation and deletes the
  namespace's record.
- A **present, non-empty** section is authoritative and reconciles to exactly
  what it lists. The resource is a namespace singleton, so more than one record
  for the target namespace is refused outright rather than silently reduced to
  whichever came first.

Namespace isolation and re-validation are not optional on this path. The target
namespace is the **authenticated** one and is never read from the payload, and
every record is re-normalized and re-validated through the same admission path
an admin `POST` uses — so a hand-edited or hostile artifact cannot inject
oversized, malformed, mis-identified, or duplicate trust material by going
around the API. Server-owned fields survive the payload: a restored record keeps
its stored identity and creation time, `revision` is assigned by the store
from the durable change sequence rather than adopted from the file (so a
restored record can never reuse a revision a stale client still holds), and
`updated_by` is the restoring admin's verified JWT subject (at most 255
characters; a longer subject is rejected rather than truncated).

Trust material is exported unredacted, like credentials, so backup artifacts
must be protected as secrets. The export audit record carries a
`gateway_trust_bundles` **count** only — never certificate bytes, PEM, subjects,
or revisions.

`GET /backup` output can be provisioned unchanged as
`FERRUM_DB_CONFIG_BACKUP_PATH` for **database-mode** outage bootstrap. Raw
`GatewayConfig` JSON remains accepted. The loader requires a supported config
`version`, ignores only the known administrative envelope fields
(`ferrum_version`, `exported_at`, `source`, `counts`, `conditional`,
`gateway_trust_bundles`, `api_specs`, `namespace_registry`), and rejects
unknown runtime fields. It reads a stable regular file
of at most 64 MiB; provision updates by atomic replacement, with permissions
appropriate for unredacted credentials.

Before admission, resources are filtered to the gateway's `FERRUM_NAMESPACE`.
Duplicate resource IDs reject the candidate before quarantine. As in the
database full-load policy, colliding consumer identities and invalid
`hmac_auth` credentials are deterministically quarantined (removed with a
warning) rather than rejected, so admission validates the *surviving*
candidate: malformed consumer fields or duplicate credentials among the
survivors still reject, and a removed credential cannot authenticate through
the removed mechanism. Only a fully admitted surviving candidate can become the
startup generation. A healthy database start also checks the configured backup
and warns if it is unusable, while continuing to serve the authoritative
database configuration.

Bootstrap **does not restore API specs or gateway trust**. Those administrative
sections are ignored even when present. Namespace trust remains **unknown** and
gateway-to-mesh identity is refused until an authoritative database full reload
settles it. `GET /gateway-trust/status` reports `authority_unresolved: true`
for that duration. Use `POST /restore` to move administrative resources between
databases; mounting an export as a startup backup does not write to the database.

<a id="namespace-metadata-is-not-part-of-a-backup"></a>

### The namespace registry row is part of a full backup

A full, unfiltered database-backed `GET /backup` carries the exported
namespace's registry row in a `namespace_registry` section (issue #7532):

```json
"namespace_registry": {
  "section_version": "1",
  "name": "tenant-a",
  "description": "Tenant A production"
}
```

The section is emitted only when the namespace has a registry row, and is
omitted from `?resources=` filtered exports and cached-fallback exports.
Registry timestamps are not carried. A conditional export
(`?conditional=true`) reads the section from the same snapshot as its
namespace `ETag`, and that `ETag` covers the registry row.

On `POST /restore` the section is validated with the rest of the payload,
before anything is deleted (`section_version` must be `"1"`, `name` must be a
valid namespace name, and `description` follows the `POST /namespaces` rules).
Restore then writes the row:

- **Same namespace** (the section's `name` is the target namespace): a row
  that already matches the backup is left as it is; otherwise an
  existing row's description is replaced and its `created_at` kept; a namespace
  that only had derived existence is registered; an empty, unregistered
  namespace — a registered namespace that held no resources when it was
  exported — is created with new timestamps. A rebuild therefore recreates
  every registered namespace, including empty ones, by restoring each
  namespace's export into the namespace of the same name.
- **Different namespace** (restoring tenant A's export into tenant B): the
  section is not applied, and B's registry row is left as it is. Restore writes
  into the authenticated target namespace and must not relabel it with another
  tenant's metadata.
- **No section** (every 0.9.x export, filtered and cached-fallback exports):
  the target's registry row is left exactly as it is, including across the
  destructive clear.

When the section names the target namespace, restore takes registry
admission — the global namespace-registry lease, then the namespace's own
lease, the order `POST`, `PUT` and `DELETE /namespaces` use — instead of plain
namespace admission, and holds it from before the clear until the row is
written. No registry mutation can interleave with the restore, and the two
cannot deadlock.

- **Conditional restore** (`If-Match`): the row is written inside the
  replacement transaction, after the namespace `ETag` comparison. The `ETag`
  covers the registry row, so a description changed after the backup makes the
  restore a `412` with nothing applied, and the write can never replace a
  newer description.
- **Non-conditional restore**: the row is written after the chunked import
  commits, still under the registry admission and the write-topology permit,
  and before live apply is awaited. If that single write fails, restore
  returns `500` with `configuration_restored: true`: the configuration is
  restored and committed, and retrying the restore (or
  `PUT /namespaces/{name}`) writes the row.

On standalone MongoDB, which cannot write the registry atomically, an
unchanged row (for example the seeded `ferrum` row) restores normally, while a
backup that would change the row is refused with `501` before anything is
deleted. Configure `FERRUM_MONGO_REPLICA_SET`, or remove the
`namespace_registry` section to restore the configuration alone.

The section is additive, so the backup's top-level `version` stays `"1"`
(see [support_policy.md](support_policy.md#backup-export-and-file-config-format)):
exports without it keep restoring unchanged, and `namespace_registry.section_version`
versions the section itself.

### Checking a backup offline — `ferrum-edge validate --backup`

`ferrum-edge validate --backup <file>` checks a `GET /backup` export without a
database (issue #7532). It runs exactly the database-independent admission
`POST /restore` runs on the same build — the envelope, every resource
collection, `gateway_trust_bundles`, `api_specs` (with each stored document's
extension admission) and `namespace_registry` — through the same function, so a
file the check accepts is accepted by restore's payload validation and a file
restore's payload validation refuses is refused by the check. It reads the file
under the restore body limit (`FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB`, default
`100`), not the 64 MiB fallback-file ceiling, and a missing or unreadable file
exits non-zero.

```bash
FERRUM_NAMESPACE=tenant-a ferrum-edge validate -m database --backup tenant-a.json
```

Run it with `-m database` or `-m cp` and the environment of the node you will
restore on: plugin validation, the backend egress policy and the spec body
limits come from it, and `FERRUM_NAMESPACE` names the restore target. Three
refusals depend on the target database rather than on the file and are only
decided by the restore itself: another namespace already owning the
process-global `prometheus_metrics` instance, the `confirm_api_spec_deletion`
confirmation a backup *without* an `api_specs` section needs when the target
holds specs, a conditional restore's `If-Match` precondition, and on
standalone MongoDB whether the `namespace_registry` section would change the
registry row (`501`). On a control plane whose cached configuration carries a
mesh model, restore also validates mesh references against that model, which
the offline check does not have.

The check also prepares the payload as restore does: plaintext Basic-auth
passwords are hashed with `FERRUM_BASIC_AUTH_HMAC_SECRET`, so a deployment
without a usable secret is refused offline as restore refuses it. With
`-m database` plugins are validated with the serving node's client, so
node-local egress checks (for example a `load_testing` instance whose loopback
dial the backend egress policy denies) refuse the file as database-mode
restore does; `-m cp` checks plugin shape only, as a control plane does.

`FERRUM_DB_CONFIG_BACKUP_PATH` is a different, narrower check: `validate -m
database` loads it through the startup fallback loader (the namespace's
runtime resources only, at most 64 MiB). A fallback path that does not exist is
a warning at startup, and `validate` reports it as `file not found; nothing
was checked` instead of passing silently.

### MongoDB restore refuses malformed split identities

`POST /restore` on MongoDB uses the same strict namespace cascade as namespace
`DELETE ?confirm=true`. Before its destructive clear, it validates every
consumer and consumer-identity-index document's durable key against its
embedded `namespace` (`_id = "{namespace}:{suffix}"` plus a matching
`namespace` field and identity value), and deletes only the identities it
validated.

A document whose `_id` and embedded `namespace` disagree (a split identity that
only a hand-edited database or an out-of-band writer can produce) aborts the
restore as registry corruption: a redacted `500`, rolled back, prior
configuration retained. This is intentional: deleting it could delete another
tenant's data, and skipping it would leave the target namespace half-cleared.
Repair or deliberately remove the offending document and re-run the restore.

### Safety Guard

The `?confirm=true` query parameter is required. Without it, the endpoint returns `400 Bad Request` with a descriptive error message. This prevents accidental invocation.

When restoring a legacy backup that omits the `api_specs` section while the target namespace still holds API specs, also pass `?confirm_api_spec_deletion=true`. Without that second flag the endpoint returns `409 Conflict` and deletes nothing.

On standalone MongoDB (neither `FERRUM_MONGO_REPLICA_SET` nor a `?replicaSet=` URL option), an unconditional restore (no `If-Match`) cannot be committed atomically: the proxies, plugin configs and their associations are written in separate steps, so a gateway or data plane that reloads during the restore may briefly serve routes without their plugins, including authentication and access control. The endpoint therefore returns `409 Conflict` with `"confirmation_required": "confirm_non_atomic=true"` and deletes nothing unless the request also passes `?confirm_non_atomic=true`. Pass it only while no live gateway or control plane polls the database, or configure `FERRUM_MONGO_REPLICA_SET` instead. The flag is ignored on stores that commit atomically; a conditional restore on standalone MongoDB is still refused with `501`.

### Request Format

Accepts the same JSON format produced by `GET /backup`. All resource arrays are optional — omitted types are treated as empty (meaning existing resources of that type will be deleted but not replaced). Every included proxy, consumer, plugin config, and upstream must carry a non-empty `id` — the ids `GET /backup` always emits. `POST /batch` auto-generates omitted ids; restore does not, because a second restore of the same body would otherwise invent different identities on a destructive replacement. A batch-shaped body without ids returns `400` with `validation_errors` and does not delete existing config.

```json
{
  "proxies": [ ... ],
  "consumers": [ ... ],
  "plugin_configs": [ ... ],
  "upstreams": [ ... ],
  "api_specs": {
    "section_version": "2",
    "items": [ ... ]
  }
}
```

The `exported_at`, `source`, and `counts` metadata fields from a backup are ignored if present (subject to the shape checks above), so you can pass a backup response directly as the restore payload. The `version` field, if present, is validated against the current config version — a mismatch returns `400 Bad Request`.

### Body Size Limit

The restore endpoint accepts up to **100 MiB** request bodies by default (vs. 1 MiB for other endpoints), which comfortably covers 30K proxies + 30K consumers + 90K plugins (~80 MB). Configurable via the `FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB` environment variable:

```bash
# Reduce to 50 MiB for constrained environments
FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB=50

# Increase to 200 MiB for extremely large deployments
FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB=200
```

The same limit bounds the aggregate decompressed API-spec content in one
restore. Each document is also bounded by
`FERRUM_ADMIN_SPEC_MAX_BODY_SIZE_MIB`. Validation rejects an aggregate declared
size over the restore limit before decompressing anything and stops at the
first corrupt or oversized gzip member. All of these checks happen before
existing configuration is deleted.

### Size Guidance

| Deployment | Resources | Approx backup size |
|---|---|---|
| Small | ~100 proxies, ~50 consumers | 100-200 KB |
| Medium | ~1,000 proxies, ~500 consumers | 1-2 MB |
| Large | ~5,000 proxies, ~3,000 consumers | 5-10 MB |
| Very large | 10,000+ proxies, 5,000+ consumers | 15+ MB |
| Enterprise | 30,000 proxies, 30,000 consumers, 90,000 plugins | ~80 MB |

For deployments exceeding the body limit, raise `FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB`. `POST /batch` is not a substitute for a large restore: it accepts at most 1 MiB per request and ignores the `api_specs` section. Partial backups split with `?resources=` do not help, because a proxy and its proxy-scoped plugin configs refer to each other and batch refuses either one without the other. [Additive import](#additive-import-and-openapi_validator) says what batch can import.

### Memory and Performance

**Backup** serializes directly from in-memory config structs to the output buffer — no intermediate `serde_json::Value` copy. Peak memory overhead is roughly equal to the output JSON size.

**Restore** deserializes the request body directly into typed structs — again skipping the `Value` intermediate. Peak memory is body bytes + parsed structs.

**Database inserts** during unconditional restores (without `If-Match`) use backend- and resource-dependent batching: consumers and upstreams commit in 1,000-record transactions on SQL backends; proxies, plugin configs and proxy↔plugin associations commit together in one transaction on SQL backends and replica-set MongoDB (internally still written in 1,000-record chunks), so that phase is bounded by the store's transaction limits exactly as a conditional restore is (for example MongoDB's transaction lifetime limit, 60 s by default); standalone MongoDB (only with `confirm_non_atomic=true`) uses bulk writes per resource family, global and proxy-group plugin configs before proxies. Conditional restores (with `If-Match`) commit the complete namespace replacement in one atomic transaction without chunked fallback.

### Example: Backup & Restore Workflow

```bash
TOKEN="your-jwt-token"
SOURCE="http://source-gateway:9000"
TARGET="http://target-gateway:9000"

# 1. Backup the source gateway
curl -s -H "Authorization: Bearer $TOKEN" \
  "$SOURCE/backup" > backup.json

echo "Backed up $(cat backup.json | jq '.counts')"

# 2. Restore to the target gateway. Run ONE of the two forms.

# 2a. Target serving no live traffic only: unconditional restore (left
#     commented out). Gateways that reload from the target's database while
#     it runs can serve an intermediate configuration (for example 404s).
#     MongoDB without FERRUM_MONGO_REPLICA_SET also needs
#     &confirm_non_atomic=true (see Safety Guard).
# curl -s -X POST "$TARGET/restore?confirm=true" \
#   -H "Authorization: Bearer $TOKEN" \
#   -H "Content-Type: application/json" \
#   -d @backup.json | jq .

# 2b. Live target: conditional restore. Take the namespace tag from the
#     TARGET's current state and send it as If-Match; the replacement commits
#     in one transaction, and a 412 means the target changed in between.
#     Needs PostgreSQL, MySQL, SQLite or replica-set MongoDB on the target.
#     Without a tag the request would run unconditionally, so stop instead.
TAG=$(curl -sf -H "Authorization: Bearer $TOKEN" \
  "$TARGET/backup?conditional=true" | jq -r '.conditional.namespace_etag // empty')
if [ -z "$TAG" ]; then
  echo "conditional backup of the target failed; not restoring" >&2
else
  curl -s -X POST "$TARGET/restore?confirm=true" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -H "If-Match: $TAG" \
    -d @backup.json | jq .
fi

# Response:
# {
#   "restored": {
#     "proxies": 42,
#     "consumers": 150,
#     "plugin_configs": 85,
#     "upstreams": 12,
#     "api_specs": 3,
#     "gateway_trust_bundles": 1
#   }
# }
```

### Error Handling

If the delete or any resource type fails during import, the endpoint removes the partial state, reapplies the pre-restore snapshot, and returns `500 Internal Server Error`:

```json
{
  "error": "Restore failed; restore rolled back and prior config retained",
  "restore_errors": [
    "consumers: Consumer identity or credential conflicts with another Consumer in the namespace"
  ],
  "rollback": "completed"
}
```

When rollback completes, prior config **and** prior API specs are restored from the recovery snapshot. `api_specs_not_restored` / `api_specs_note` appear only when rollback is `incomplete` and the prior namespace carried specs; verify with `GET /api-specs`.

The `rollback` field reports the outcome:

- `completed` — the prior config was reapplied and retained. After a clear that committed beyond its expired lease, this can instead mean the valid union of intervening resources and missing prior resources was retained.
- `incomplete` — reapplying the prior config failed; the response includes `rollback_errors` and instructs the operator to perform manual recovery. Ferrum retains the namespace admission guard, because the namespace may be cleared, partially imported, or partially replayed. `rollback_errors` includes `namespace admission guard retained; manual recovery required`, and the `error` message says the guard was retained. Guarded writes to the namespace fail closed until recovery: repair the namespace (for example with a fresh restore from a verified backup once the guard is cleared), stop or restart the owning admin process, and remove only the verified owner-qualified guard, as for `unknown_outcome`. If only the guard release failed after a completed replay, `rollback` is also `incomplete` and `rollback_errors` names the release failure. This also covers a late-clear additive recovery whose combined transaction-log schema graph is invalid, or in which a missing snapshot HTTP proxy has the same `listen_path` and `listen_port` as an HTTP proxy of the intervening writer and an overlapping host: Ferrum preserves the intervening configuration and rejects the replay before writing any snapshot resources. The rollback is best-effort because it uses the same database backend that reported the failure.
- `not_needed` — the **clear definitively aborted atomically** (SQL runs it in one transaction; replica-set MongoDB in a multi-document transaction). Nothing was deleted, so the prior config — including its `api_specs` — is fully intact and no compensating re-import runs. An unknown MongoDB transaction commit result is not a definitive abort, even when an immediate read still sees the prior counts. Only standalone (non-replica-set) MongoDB, whose clear deletes collections one-by-one, can leave a known partial state and take the `completed`/`incomplete` path on an ordinary delete failure.
- `not_needed_after_intervening_write` — returned with `503` when an atomic clear definitively aborted and another writer acquired the namespace lease before recovery re-checked the lease; nothing was deleted and rollback is unnecessary.
- `skipped_after_intervening_write` — returned with `503` when a potentially partial clear (such as a failed non-atomic standalone MongoDB clear) lost the namespace lease to another writer; rollback is skipped to preserve the intervening writer's state, and the namespace admission guard remains held so manual recovery is required.
- `unknown_clear_outcome` — returned with `503` when the clear transaction had an ambiguous commit result and namespace admission could not be reacquired (or another writer took the lease) before recovery could inspect or restore the namespace; the namespace admission guard remains held and an `unknown_outcome` audit event is recorded.
- `unknown_outcome` — MongoDB reported an unknown transaction commit result. Ferrum retains the namespace admission guard even when an immediate count suggests the prior config is intact, because a timed-out write may still settle later. Inspect the namespace, stop or restart the owning admin process, and remove only the verified owner-qualified guard during manual recovery.

For an unknown MongoDB commit result, Ferrum verifies authoritative namespace
counts before classifying the failure. An empty namespace is treated as a
committed clear and rolled back from the held in-memory snapshot, but the outer
guard remains fail-closed because the original commit result was uncertain.
Counts matching the snapshot likewise report `unknown_outcome` and retain the
guard. Only a definitive atomic abort takes the `not_needed` short-circuit and
releases the guard, preserving `api_specs`.

When the pre-snapshot guard cannot be acquired or the prior config cannot be
snapshotted, restore **aborts before any delete** (see
[Recovery snapshot is authoritative and fail-safe](#recovery-snapshot-is-authoritative-and-fail-safe)).
Connectivity failures return `503` with `failure_class: "connectivity"`; stored
data that cannot be decoded returns `500` with `failure_class: "data_integrity"`,
so persistent corruption is distinguishable from a retryable outage.

Once a database poll has failed, the gateway marks the database unavailable and
refuses every Admin API write, restore and `POST /batch` included, before the
handler runs and until a poll succeeds again. That gate also answers `503` with
`failure_class: "connectivity"`, so a restore attempted at any point of an
outage carries the same class:

```json
{
  "error": "Database is currently unavailable — admin API is temporarily read-only",
  "failure_class": "connectivity"
}
```

#### Restore aborted — `503`

```json
{
  "error": "Restore aborted: the prior configuration could not be snapshotted for rollback (database unavailable). Existing config was NOT deleted; retry once the database is reachable.",
  "failure_class": "connectivity",
  "restore_errors": [
    "failed to snapshot prior config for rollback: Database unavailable — operation failed"
  ]
}
```

#### Restore aborted — `500` data integrity

```json
{
  "error": "Restore aborted: the prior configuration contains a data-integrity error and could not be snapshotted for rollback. Existing config was NOT deleted; repair the identified stored resource before retrying.",
  "failure_class": "data_integrity",
  "restore_errors": [
    "data-integrity failure decoding proxy resource \"proxy-123\""
  ],
  "restore_error_details": [
    { "resource_type": "proxy", "resource_id": "proxy-123" }
  ]
}
```

This is the answer with and without `If-Match`. A restore whose body has
`namespace_registry` also reads the namespace registry record; a corrupt one gives
this answer with the type `namespace`. Without `If-Match` and that section, the
record is not read.
`restore_error_details` names the stored resource as fields, so a client does not
have to parse the text in `restore_errors`. It has one entry and appears only on
this answer. `resource_id` is the id without the namespace, and is absent when
the id is unknown. The decode error itself is never returned. To find the
document in MongoDB, use the `_id` `<namespace>:<id>`, or the namespace for a
gateway trust bundle or a registry record. A proxy, consumer, plugin config or upstream document
whose `_id` is not `<namespace>:<id>` is reported with its whole `_id`.

## Restore vs. Batch

| Feature | `POST /restore` | `POST /batch` |
|---------|-----------------|---------------|
| Deletes existing data | Yes (full wipe) | No (additive) |
| Safety guard | Requires `?confirm=true` | None |
| Resource ids | Required (as in `GET /backup`) | Auto-generated if omitted |
| Unknown envelope keys | Rejected (`400`); backup metadata accepted and ignored | Rejected (`400`); backup metadata accepted and ignored |
| Use case | Disaster recovery, environment migration | Incremental provisioning |
| Body size limit | 100 MiB (configurable) | 1 MiB |
| Response key | `restored` | `created` |

### Additive import and `openapi_validator`

`POST /batch` refuses, with nothing applied, a backup that holds an
`openapi_validator` plugin config together with its proxy. That plugin needs a
proxy with an attached API spec, and a proxy that batch creates never has one.
A single spec with `x-ferrum-validate: true` puts such a plugin config into the
backup.

Import such a backup, or one over 1 MiB, with a full `POST /restore` into an
empty namespace, which `X-Ferrum-Namespace` selects.

If the target must keep its own resources, import additively, but only while the
target serves **no traffic**, until step 5 is done. A route can go live before
all of its plugins are imported, for example without its authentication. First
take a `GET /backup` of the target. If a step fails, a full restore of it undoes
the earlier steps.

Do not import additively if a spec's proxy, upstream or plugin configs were
changed directly after the spec was submitted, for example if the proxy was
pointed at another upstream or given a `proxy_group` plugin config. The spec
document does not contain such changes. Use the full restore. Only added
`proxy`-scoped plugin configs are no obstacle; step 3 imports them.

1. `POST /batch` with all resources that have no `api_spec_id`, except the
   `proxy`-scoped plugin configs of a spec's proxy. Send the proxies and plugin
   configs in **one** request, because some need each other: a `global`
   `tcp_connection_throttle`, for example, is refused when the namespace has
   proxies but none for TCP. Only consumers and upstreams can go ahead in requests
   of their own, if the request is over 1 MiB.
2. `POST /api-specs` with each spec document (`GET /api-specs/{id}` on the source
   returns it), after setting the `id`s in its `x-ferrum-proxy`,
   `x-ferrum-upstream` and `x-ferrum-plugins` to those in the backup.
3. `POST /batch` with the plugin configs that step 1 left out.
4. Batch ignores the gateway trust bundle and the namespace description, so the
   target keeps its own. To import the trust bundle, send the record in
   `gateway_trust_bundles` to `POST /gateway-trust-bundles`. If the target already
   has one, that answers `409`: combine the two with
   `PUT /gateway-trust-bundles/{id}`. To import the description in
   `namespace_registry`, send it to `PUT /namespaces/{name}`.
5. Compare the resources in `GET /backup` of the target with the original.

Leave the resources with an `api_spec_id` out of steps 1 and 3, because step 2
creates them. Only the full restore into an empty namespace works if the proxies
and plugin configs of step 1 are over 1 MiB, or if step 1 needs a resource of a spec,
for example the upstream that a `mesh_route_dispatch` config names.

## Backup in File Mode and Data Plane Mode

In **file mode** and **data plane mode**, there is no database. The backup endpoint falls back to the in-memory cached config:

```bash
# Works in file/DP mode — returns cached config
curl -s -H "Authorization: Bearer $TOKEN" \
  http://localhost:9000/backup

# Response includes: "source": "cached"
```

Restore requires a database and returns `503 Service Unavailable` with `{"error":"No database"}` in file/DP mode. Other file-mode writes (`POST /proxies`, `POST /batch`) still return `403` `{"error":"Admin API is in read-only mode"}`. Database mode with `FERRUM_ADMIN_READ_ONLY=true` also returns that `403` for restore.

## Recommended Practices

1. **Keep external backups**: Restore takes an automatic recovery snapshot, but periodic external backups remain necessary for database-wide outages and disaster recovery.
2. **Validate backup integrity**: Check the `counts` field matches expectations before restoring.
3. **Use batch for incremental changes**: If you only need to add resources without wiping existing ones, use `POST /batch` instead.
4. **Automate periodic backups**: Schedule `GET /backup` via cron for disaster recovery snapshots.
5. **Cross-environment migration**: Use backup/restore to promote configuration from staging to production.
