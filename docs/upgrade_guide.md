# Safe Upgrade Guide

> **Upgrading from a 0.x release rebuilds the database.** Releases before 1.0.0
> folded core schema changes into the editable `V001` baseline, and 1.0.0
> records a new, frozen `V001` identity, so a 1.0.0 binary refuses every
> PostgreSQL, MySQL or SQLite database created by a 0.x release
> ([migration history integrity](migrations.md#migration-history-integrity)).
> A 0.x MongoDB database is rebuilt the same way. There is no in-place path
> from 0.x: populate a **fresh database** from a namespace-complete logical
> export, and keep the **old database intact** as rollback (roll back to the
> old binary on the old database, never to an older binary on the new
> database). See
> [Build-Out database upgrade](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)
> and [migrations.md → Build-Out Schema Policy](migrations.md#build-out-schema-policy).
> From 1.0.0 onward the core schema is frozen and later schema changes ship as
> forward-only migrations ([support policy](support_policy.md#database-schema),
> [migrations.md](migrations.md#schema-compatibility-policy)). An older binary
> refuses a database that a newer release migrated, so take a backup before
> every upgrade: rolling back across a migration means restoring that backup.

This guide describes how to upgrade Ferrum Edge without losing configuration
and with a clear rollback path. A backup carries namespace-scoped resources
only; the namespace registry (descriptions) is recorded and recreated
separately, and writes must be frozen from the final export through cutover. The approach varies by operating mode, but the core
principle is the same: **export logical configuration, validate the new binary
against a fresh datastore (or config copy) on non-production ports, then cut
over production traffic.** File mode has no database; its config format is
`version: "1"` with no shipped config transforms, so breaking field changes are
applied by editing the file (see [File Mode](#file-mode-ferrum_modefile)).

Per-release sections below are written when a release is cut. Changes already
on `main` but not yet released, including breaking ones, are listed under
`[Unreleased]` in [CHANGELOG.md](../CHANGELOG.md); review that section before
deploying a build from `main`.

## Upgrading to 1.0.0

1.0.0 was prepared on 2026-11-27 UTC from `main` and follows published 0.9.21
directly. It is the first stable release: from 1.0.0 onward the
[support policy](support_policy.md) applies (semantic versioning over the
declared public surface, support for the newest release only, deprecation
before removal, forward-only schema migrations). The upgrade from 0.9.21 is
the last one that uses the build-out rules, and several sections below refuse
configuration that 0.9.21 accepted, so review every section before upgrading.
Every PostgreSQL, MySQL, SQLite and MongoDB database created by a 0.9.x
release is rebuilt from a logical backup
([Database rebuild-and-restore](#every-09x-database-is-rebuilt-and-restored-7523)).
CP/DP must run the same build, and the ConfigSync revision is now `10`
(`1.0.0+configsync.r10`;
[ConfigSync revision 10](#configsync-revision-10-and-the-cp-first-upgrade-7520-7524-7499-7500-7501)).
The matching `contracts-edge-1.0.0` release must be cut from the verified
release commit after the Edge release is published; move downstream contract
pins when each consumer adopts 1.0.0.

### Upgrade order for 0.9.21 deployments

Do these in order; each step links to the section that explains it.

1. **On 0.9.21, remove what 1.0.0 refuses.** Delete
   `FERRUM_TLS_OFFLOAD_THREADS` and `FERRUM_UDP_GRO_ENABLED` from
   `ferrum.conf` and manifests, and remove `gateway_error_codes` and
   `split_external_local_origin_errors` from every
   `health_checks.passive` block in config files, stored upstreams and API-spec
   `x-ferrum-upstream` extensions
   ([Removed settings](#removed-settings-and-passive-health-fields-7520-7524)).
2. **Check every document with the 1.0.0 binary** before any production
   change: file-mode configs, mesh documents, and a rehearsal `GET /backup`
   export per namespace, which you also restore into a scratch 1.0.0 database
   ([Unknown configuration keys](#unknown-configuration-keys-are-rejected-7520-7524)).
   Fix what they name on 0.9.21.
3. **If you build Ferrum Edge with custom plugins, rebuild them against
   1.0.0** before staging: public timestamp types are now `UtcTimestamp`, and
   a plugin that still uses `chrono` must depend on it itself
   ([Custom plugins](#custom-plugins-timestamps-use-utctimestamp-instead-of-chrono-issue-7419)).
4. **Rebuild each database under a configuration-write freeze**: record the
   namespace registry, freeze writes, take the final exports, recreate the
   namespaces and restore with the 1.0.0 binary on staging ports, and cut over
   before lifting the freeze, keeping the 0.9.21 database untouched for
   rollback
   ([Database rebuild-and-restore](#every-09x-database-is-rebuilt-and-restored-7523)).
5. **Upgrade the control plane, then every data plane, in one window**
   ([ConfigSync revision 10](#configsync-revision-10-and-the-cp-first-upgrade-7520-7524-7499-7500-7501)),
   including native mesh data planes.
6. **Move contract pins** to `contracts-edge-1.0.0` once it is published and
   each consumer adopts Edge 1.0.0.

### Every 0.9.x database is rebuilt and restored (#7523)

1.0.0 freezes the core SQL baseline `V001` and records a new identity for it:
the checksum is now derived from the canonical DDL `V001` executes rather than
from Rust source text, and is pinned by the committed `V001_BASELINE_CHECKSUM`.
The baseline itself also changed after 0.9.21 (#7485 added
`config_change_locks.changes_since_compaction` and a binary MySQL `listen_path`
collation). Every identity a 0.9.x release recorded therefore differs, and a
1.0.0 binary refuses a PostgreSQL, MySQL or SQLite database created by any
0.9.x release, at startup and in `FERRUM_MODE=migrate`, with
`migration history integrity check failed: kind=checksum_mismatch ...
namespace=core version=1`. This is by design and cannot be bypassed.

Upgrade each database once by rebuild-and-restore, following
[Build-Out Database Upgrade](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)
and [admin_backup_restore.md](admin_backup_restore.md):

1. **Rehearse.** With the 0.9.21 binary still serving, export an unfiltered
   `GET /backup` per namespace, check each export with the 1.0.0 binary (see
   [Unknown configuration keys](#unknown-configuration-keys-are-rejected-7520-7524)
   and its limitations), restore it into a scratch 1.0.0 database, and fix what
   either step names on 0.9.21. Rehearsal exports are not the cutover data.
2. **Record the namespace registry.** A backup carries only namespace-scoped
   resources, never the namespace registry row
   ([admin_backup_restore.md](admin_backup_restore.md#the-namespace-registry-row-is-part-of-a-full-backup)).
   Record every registered namespace and its `description` with
   `GET /namespaces` and `GET /namespaces/{name}`.
3. **Freeze configuration writes** from the final exports through cutover: stop
   every Admin API writer, including people, automation and API-spec
   pipelines, against the 0.9.21 database. A write made after a namespace's
   final export is lost at cutover, and comparing counts does not detect an
   in-place edit such as a disabled route.
4. **Under the freeze, repeat the export, check and restore.** Initialize an
   empty database with 1.0.0 (`FERRUM_MODE=migrate
   FERRUM_MIGRATE_ACTION=up`), start 1.0.0 on staging ports against it,
   recreate each recorded namespace with `POST /namespaces`
   (`{"name": ..., "description": ...}`; use `PUT /namespaces/{name}` for one
   that already exists, such as the default `ferrum` namespace),
   `POST /restore?confirm=true` each final export, and compare the restored
   counts. Registry timestamps are assigned anew, and a registered namespace
   that holds no resources comes back only through this recreate step:
   restore does not create it.
5. **Cut over** while the freeze still holds, then lift it on the 1.0.0
   deployment. Keep the 0.9.21 database unchanged until rollback is no longer
   needed. Roll back by returning the 0.9.21 binary to the 0.9.21 database;
   writes made on 1.0.0 after cutover are not carried back.

**MongoDB** takes the same path. 1.0.0 applies a versioned, forward-only index
plan and records the plan version it applied in `_ferrum_migrations`
(`_id: "core_index_plan"`); `migrate status` reports the recorded and binary
plan versions. 1.0.0 does **not** refuse a 0.9.x MongoDB database: a database
with no plan record is read as plan version 0. Rebuild-and-restore is still the
only supported upgrade path for MongoDB, because 1.0.0 rejects stored documents
that carry removed or unknown keys (see the sections below) and no in-place
conversion exists. Do not rely on an un-rebuilt 0.9.x MongoDB database.

From 1.0.0 onward, later releases ship schema changes as forward migrations
(`V002`+) and MongoDB index changes as new index-plan versions, and each
release's upgrade section says when it ships one; see
[migrations.md](migrations.md#schema-compatibility-policy). An older binary
refuses a database that a newer release migrated
(`kind=unknown_applied_version` for SQL; a newer recorded or in-progress index
plan for MongoDB), so take a backup before every upgrade: rolling back across a
migration means restoring that backup, not restarting the old binary.

### Removed settings and passive-health fields (#7520, #7524)

These were accepted and then ignored. 1.0.0 removes them so that they do not
become part of the frozen configuration surface.

- **`FERRUM_TLS_OFFLOAD_THREADS`** (#7520). TLS handshake offload was never
  implemented, and any nonzero value has failed startup since #4294.
- **`FERRUM_UDP_GRO_ENABLED`** (#7524). Frontend UDP sockets never enabled
  `UDP_GRO` whatever the value; on Linux, `true` only produced a misleading
  probe log line.

Both keys are no longer recognized: a `ferrum.conf` that still sets either
fails startup and `ferrum-edge validate` with `Unknown ferrum.conf key`. Set in
the process environment, either is ignored like any other unknown variable;
remove it from manifests and Helm `extraEnv` anyway.

- **`health_checks.passive.gateway_error_codes` and
  `split_external_local_origin_errors`** (#7520). Both were stored but never
  changed passive-health behaviour, and both are gone from the schema and
  `openapi.yaml`. Passive health behaves exactly as before: HTTP status
  failures and connection errors share one bucket. For an Istio-style
  consecutive detector, use `consecutive_error_mode: true`. An Istio
  DestinationRule with `outlierDetection.splitExternalLocalOriginErrors: true`
  still translates; the field is now reported in
  `status.ferrum.translation.deferred_fields`.

**Operator action, before upgrading:**
- Delete both env keys from `ferrum.conf`, manifests and chart values.
- Remove both passive-health fields from config files and backups. For
  database and CP deployments, re-`PUT` each affected upstream without them
  while still on 0.9.21; a stored upstream that still carries either field
  fails to load on 1.0.0, and `POST /restore` refuses a backup that carries it.
- If an API spec owns the upstream, remove the fields from
  `x-ferrum-upstream.health_checks.passive` in the source spec document and
  re-submit the spec (`PUT /api-specs/{id}`). Restore copies stored spec
  documents without re-extracting them, so an unchanged old spec document is
  only refused the next time it is submitted, which can be long after the
  upgrade.

### Unknown configuration keys are rejected (#7520, #7524)

In 0.9.21 the top-level resources (`GatewayConfig`, `Proxy`, `Upstream`,
`Consumer`, `PluginConfig`, `ApiSpec`, `FrontendTlsCertificateSource`) and some
nested objects (stream `stream_match` criteria and arms, plugin trigger
objects, and the mesh policy, authentication, telemetry and VirtualService
route objects) already refused unknown keys, but the nested objects listed
below dropped them silently, so a misspelled `health_checks.pasive` or
`circuit_breaker.failure_treshold` produced a resource with that policy
missing. 1.0.0 closes these nested objects:

- in proxies and upstreams: `health_checks` and its `active` / `passive`
  blocks, `targets[]`, `service_discovery` and its `dns_sd`, `kubernetes`,
  `consul` and mesh provider objects, `subsets[]` and their `traffic_policy`,
  `port_overrides`, `locality_lb_setting`, `hash_on_cookie_config`, backend
  TLS and TCP keepalive settings, `circuit_breaker`, `retry` and its `backoff`
  variant body, and `plugins[]` associations;
- every native mesh resource object (`MeshConfig`, workloads, services,
  service entries, endpoints, trust bundles, JWT authorities, Sidecars,
  DestinationRules and their traffic policies and subsets, and the gateway
  trust-bundle objects that reuse them);
- the managed TLS, ACME, namespace (`POST /namespaces`,
  `PUT /namespaces/{name}`), `/admin/tls/validate` and
  `/mesh/egress-scope/test` Admin API request bodies, which must also be JSON
  objects: a positional array is refused.

Free-form maps stay open: `labels` and other operator-named string maps,
plugin `config` (each built-in plugin already rejects unknown keys at every
depth), and consumer `credentials`.

A key that 0.9.21 ignored now fails with an error that names it:
- Admin API `POST` / `PUT` and `/batch` return `400`.
- File mode and `ferrum-edge validate` fail to load the file.
- A mesh file document or a MeshConfig ConfigMap is refused. The mesh
  `Workload` and `MeshService` inventory types used to tolerate unknown members
  so that an older data plane could read a newer control plane's inventory;
  they are closed too, so control planes and mesh data planes must run the same
  build.
- `POST /restore` refuses a backup that carries such a key.
- In database and CP mode, a stored row that carries such a key fails to load.
  One exception: when MongoDB reads a stored proxy, it projects each embedded
  `plugins[]` association onto the members `PluginAssociation` declares
  (`plugin_config_id`) before the strict decode, because deployment mutations
  keep opaque association metadata in the store. Such stored metadata does not
  block a load; the same member sent through the Admin API, `/batch`, a restore
  or a file is still refused.
- `POST` / `PUT /api-specs` refuses a spec whose `x-ferrum-proxy` or
  `x-ferrum-upstream` carries one.

**Operator action, before upgrading.** Run the 1.0.0 binary with the
deployment's `ferrum.conf` and environment. `validate` makes no database or
control-plane connection, but it first resolves external secret sources
(`_FILE`, `_VAULT`, `_AWS`, `_AZURE`, `_GCP`) exactly as `run` does, so the host
needs access to any secret provider the deployment uses.
- File mode: `ferrum-edge validate -m file -c resources.yaml`, and fix every
  key it names.
- Mesh: check each localized `{version?, mesh}` document with
  `FERRUM_MESH_CONFIG_PROTOCOL=file ferrum-edge validate -m mesh -c slice.yaml`.
  A native or xDS data plane's environment sets
  `FERRUM_MESH_CONFIG_PROTOCOL=native` or `xds`, which refuses a localized
  document from `-c`, so override it for this check, and unset
  `FERRUM_MESH_FILE_CONFIG_PATH` unless it names the same file. The workload
  identity and CA settings are still required.
- Database and CP: save `GET /backup` per namespace from 0.9.21 and confirm the
  file is readable (for example `test -r /path/to/backup.json`), then check it
  through the database-mode backup loader:
  `FERRUM_DB_CONFIG_BACKUP_PATH=/path/to/backup.json FERRUM_NAMESPACE=<ns> ferrum-edge validate -m database`,
  with the deployment's usual database environment. Correct each resource it
  names through the 0.9.21 Admin API, then export again.
- API specs: fix the same keys in `x-ferrum-proxy` / `x-ferrum-upstream`
  extensions in your source spec documents and re-submit the owning specs.

**Limitations of these checks.** The staging `POST /restore` on 1.0.0 is the
check of the full backup payload; the backup loader is a partial preflight:
- It deserializes and validates the namespace's `proxies`, `consumers`,
  `plugin_configs` and `upstreams`. It strips the envelope fields and the
  `api_specs` and `gateway_trust_bundles` sections without checking them, so
  an invalid trust-bundle record or API-spec item passes it and is refused
  only by the restore.
- A path that does not exist is not an error: the loader logs a warning, checks
  nothing, and the command still prints `Validation passed.` (an existing file
  it cannot read fails). Confirm the file is readable before trusting a pass.
- It reads at most 64 MiB, while `POST /restore` accepts up to
  `FERRUM_ADMIN_RESTORE_MAX_BODY_SIZE_MIB` (default `100`). Send a larger
  export straight to the staging restore, with that limit raised to fit it.
- `POST /restore` copies stored API-spec documents without re-extracting them.
  A spec document whose `x-ferrum-proxy` or `x-ferrum-upstream` still carries an
  unknown or removed key restores successfully, and is refused only the next
  time it is submitted with `POST` / `PUT /api-specs`. Neither check finds such
  a key; review the source spec documents themselves.

### ConfigSync revision 10 and the CP-first upgrade (#7520, #7524, #7499, #7500, #7501)

The ConfigSync build identity is now `1.0.0+configsync.r10`. Revision 7 (#7520)
removed the two passive-health fields and closed the passive object; revision
8 (#7524) closes the other nested proxy, upstream and mesh objects; revision 9
(#7499) adds cross-namespace VirtualService destination metadata; revision 10
(#7500, #7501) adds ServiceWaypoint route projection and automatic L7
termination metadata (advertising the `service_waypoint_l7_termination`
capability so #7500 peers never decode #7501 cross-namespace grant fields).
ServiceWaypoints now automatically terminate HTTP/1.1 and HTTP/2 inside HBONE
`:15008` tunnels for bound Service HTTP-family ports (applying VirtualService
`http[]` routes and reporting
`mesh_http_routes=sidecar_node_and_service_waypoint` in VirtualService status),
while keeping stream-family ports and unbound destinations on the L4 relay.
Because Kubernetes ports classified as HTTP-family (including ports hinted as
`ws` or `wss`) are now terminated at L7—where inner HTTP/1.1 `Upgrade` /
WebSocket requests are refused with `405 Method Not Allowed` and HTTP/2 Extended
CONNECT is disabled (resetting the stream), whereas prior L4 tunnels could carry
WebSocket upgrades transparently—any WebSocket-only bound Service port that must
stay on the L4 relay should set `appProtocol: tcp` explicitly on the Service
port (a recognized HTTP `appProtocol` overrides the port name, and some `tcp-*`
port names still match HTTP-family hints). A
0.9.21 peer (`0.9.21+configsync.r6`) or any peer on an earlier 1.0.0 revision
is refused at `Subscribe` with `ConfigSync build mismatch` (see
[Build Identity Gate](#build-identity-gate)). Native mesh data planes subscribe
with `MeshSubscribe`, which refuses a peer with a different major.minor version,
so a 0.9.x mesh data plane is refused by a 1.0.0 control plane as well.

**Operator action:** follow [Upgrade Order](#upgrade-order): upgrade every
control plane first (on its rebuilt database), then every data plane and mesh
data plane, in one maintenance window. A refused 0.9.21 data plane keeps
serving its last applied configuration only until
`FERRUM_DP_CONFIG_MAX_STALE_SECONDS` (default `3600`) after it last applied a
snapshot, and under the default `FERRUM_DP_CONFIG_STALE_ACTION=fail_closed`
it then stops admitting new traffic, so replace the data planes immediately
after the control plane
([support policy](support_policy.md#control-plane--data-plane-version-skew)).

### Duplicate JSON member names are refused in config files and backups (#7487)

File-mode JSON configuration, the offline backup loader
(`FERRUM_DB_CONFIG_BACKUP_PATH`) and config migration
(`FERRUM_MODE=migrate FERRUM_MIGRATE_ACTION=config`) now refuse a JSON document
in which an object repeats a member name, at any depth, instead of keeping the
last value. YAML documents were already refused this way.

**Operator action:** run `ferrum-edge validate` on JSON config files and remove
repeated members. A `GET /backup` export never contains them.

### Cross-namespace VirtualService destinations require a ReferenceGrant (#7499)

Sidecar, NodeWaypoint, and ServiceWaypoint mesh data planes now serve cross-namespace Istio
`VirtualService` `http[]` destinations (direct, dispatch-rule, and weighted-split
legs) when authorized by a matching Gateway API `ReferenceGrant` in the target
Service's namespace (`from: networking.istio.io/VirtualService` in the route's
namespace, `to: ""/Service` matching the target Service or namespace-wide).
Every destination without a matching `ReferenceGrant` is refused fail-closed:
admission runs before route translation and rejects the entire mesh-bound
`VirtualService` (including any gateway routes on a dual-bound object) with
`FerrumAccepted=False` / `RefNotPermitted`, emitting no routes for it. If a
previously translated carried route arrives at a data plane without
authorization metadata during slice materialization, the data plane withholds
routes naming the unauthorized destination or split, leaving plain Service
routing where one exists (and keeping any already-translated unconditional
`404` with the refused split detached).

Authorized cross-namespace destinations are reported under
`status.ferrum.translation.cross_namespace_destinations` (rather than
`deferred_fields`). The controller judges fully qualified hosts against its own
cluster domain (`FERRUM_K8S_CLUSTER_DOMAIN`), so the status matches data-plane
enforcement only when that equals the data planes' `FERRUM_MESH_CLUSTER_DOMAIN`.

**Operator action:** create a `ReferenceGrant` in each target Service's
namespace authorizing the `VirtualService`'s namespace (or move split legs into
the route's own namespace). Keep `FERRUM_K8S_CLUSTER_DOMAIN` and
`FERRUM_MESH_CLUSTER_DOMAIN` equal. Inspect `FerrumAccepted=False` /
`RefNotPermitted` and `status.ferrum.translation.cross_namespace_destinations`
on mesh-bound VirtualServices after upgrading.

### Admin API behaviour changes (#7491, #7484)

- `/live`, `/health` and `/status` answer only `GET` and `HEAD`. Point any
  probe that used another method at `GET`.
- On `DELETE` and bodyless `POST` routes, the role check runs before the
  `If-Match` / `?conditional=true` refusals, so a caller without the write role
  now gets `403` instead of `400`.
- `confirm` and `confirm_api_spec_deletion` fail closed when any repeated
  occurrence is not `true` (for example `?confirm=true&confirm=false`).
- `GET /metrics`, `GET /metrics/runtime` and backup serialization return `500`
  on a serialization failure instead of `200` with an empty object.
- `/api-specs` returns `503` for a transient database outage instead of `500`,
  and ACME order creation and renewal return `502` for an upstream CA or DNS
  failure.
- Gateway trust-bundle IDs follow the shared resource-ID rules (at most 254
  bytes).

**Operator action:** none for clients that follow `openapi.yaml`. Generated
clients should be regenerated from the 1.0.0 `openapi.yaml`, which also marks
every closed schema `additionalProperties: false`.

### Custom plugins: timestamps use `UtcTimestamp` instead of chrono (issue #7419)

Ferrum Edge no longer depends on `chrono`. Every timestamp in its public Rust
types is now `ferrum_edge::time_compat::UtcTimestamp`, and durations passed to
its APIs are `time::SignedDuration`. A custom plugin that touches any of the
following must be updated:

- **Request and notifications:** `RequestContext::timestamp_received`;
  `Notification::fired_at` and its builder setter.
- **Config model and records** (#7527, #7529): `GatewayConfig.loaded_at`;
  `created_at` / `updated_at` on `Proxy`, `Consumer`, `PluginConfig`,
  `Upstream`, `ApiSpec`, `NamespaceRecord` and `GatewayTrustBundleRecord`
  (and `updated_at` on `GatewayTrustBundleSummary`); `AuditEvent.ts`;
  `ApiSpecSnapshotView`'s `created_at` / `updated_at`; and the
  `ApiSpecListFilter.updated_since` and `AuditListFilter.start` / `end` list
  filters.
- **CP/DP and mesh status** (#7530): `DpNodeInfo` (`connected_at`,
  `last_update_at`), `MeshNodeInfo` (`connected_at`, `last_heartbeat_at`,
  `last_update_at`), `DpCpConnectionState` (`last_config_received_at`,
  `connected_since`, `config_diverged_since`), mesh policy-deny events and
  aggregates, the mesh slice-drift registry types
  (`MeshSliceDriftSnapshot.generated_at`, and
  `MeshSliceDriftEntry.session_connected_at` / `disconnected_at` with the `at`
  stamps of its nested version and rejection records), the Admin drift view
  (`MeshSliceDriftView`, `MeshConfigDriftInputs`), and the mesh revision gate
  and runtime install/apply stamps. `mesh_node_registry_stale_ttl()` returns a
  `time::SignedDuration`, and `MeshNodeRegistry::remove_stale_heartbeats` /
  `MeshSliceDriftRegistry::reap_expired` take `now: UtcTimestamp` and a
  `time::SignedDuration`.

**Converting.** `UtcTimestamp::now()` replaces `Utc::now()`. `to_rfc3339()`,
`to_rfc3339_opts(..)` and serde produce the same text as chrono for in-range,
non-leap-second values. `unix_timestamp()` / `unix_timestamp_millis()` replace
`timestamp()` / `timestamp_millis()`. `checked_add` / `checked_sub` take a
`time::SignedDuration`. `"...".parse::<UtcTimestamp>()` or
`UtcTimestamp::from_unix_timestamp(secs)` builds one from text or epoch
seconds. A `chrono::DateTime<Utc>` you still hold converts with
`dt.to_rfc3339().parse::<UtcTimestamp>()`. Two edge cases differ from chrono:
an instant outside years -9999..=9999 is rejected
(`TimestampError::OutOfRange`) rather than represented, and a leap second
(`:60`) is stored as the following second.

Plugins also gain an optional `ON_RESPONSE_STREAM_TERMINATED` lifecycle hook
bit (#7471); custom plugins keep the conservative dispatch path whether or not
they declare it.

**Operator action:** rebuild custom plugins against 1.0.0 and replace chrono
types on these fields with the `UtcTimestamp` equivalents. A custom plugin that
still calls `chrono` itself must add it to `[dependencies]` in its own
`Cargo.toml`, because Ferrum Edge no longer brings it in
([Adding Dependencies](../CUSTOM_PLUGINS.md#adding-dependencies)). The
custom-plugin Rust API stays unstable after 1.0.0
([support policy](support_policy.md#custom-plugin-rust-api)).

### Other behaviour changes

- **Relay shard threads (#7506).** Serving modes hand accepted TCP/TLS stream
  connections and upgraded HTTP/1.1 WebSocket tunnels to a pool of
  single-threaded runtimes (`ferrum-relay-0..N-1`), sized from
  `FERRUM_WORKER_THREADS` or the host's parallelism and clamped to `1..=64`.
  A serving process therefore runs up to that many more threads; raise a
  container PID or thread limit that was sized to the old count.
- **`^` in request paths (#7479).** A literal `^` in the request path reaches
  the backend as `%5E`, matching `url` 2.5.9's WHATWG path encoding; `^` in the
  query string is unchanged. A backend that matched the raw byte must accept
  the encoded form.
- **Timestamp edge cases (issue #7419).** Timestamps parse with the same
  syntax chrono accepted, with two differences. A leap second (`:60`) is stored
  as the following second. An instant outside years -9999..=9999 that chrono
  accepted is now invalid and takes each site's existing invalid-value path:
  - the `GET /admin/tls/events` `since`, audit `start` / `end` and API-spec
    `updated_since` filters return their `400`;
  - `transaction_debugger` `capture_expires_at`, `response_caching` HTTP dates
    and `soap_ws_security` instants are treated as invalid;
  - a file-mode config or backup whose `loaded_at` is out of range fails to
    load (#7527);
  - a stored `created_at`, `updated_at` or audit `ts` out of range is read with
    the current time and a warning from SQL, but fails to decode from MongoDB,
    where an audit list that selects such a row returns `503` (#7529);
  - a Kubernetes `metadata.creationTimestamp` out of range is treated like a
    missing one wherever resources are ordered by creation time (#7530).

  The detail text after `invalid since timestamp: ` and
  `Invalid audit start timestamp: ` / `Invalid audit end timestamp: ` changed;
  the status codes and envelopes did not. See the CHANGELOG for the full
  list.
- **Charts.** Both charts' `appVersion` is `1.0.0`, which is the default image
  tag. Pin a published release tag when you override `image.tag`, and keep the
  migration Job and gateway pins on the same build.

## Upgrading to 0.9.21

0.9.21 was published on 2026-11-22 UTC from commit
`f9915358c8032214f4034a17c28cdf72d14006c3` and follows published 0.9.20
directly; see the [publication record](releases/v0.9.21-publication.md). It collects security-advisory fixes, mesh VirtualService and
DestinationRule data-plane work, and the removal of configuration that nothing
read. Many sections below refuse configuration or traffic that 0.9.20
accepted, so review every section before upgrading. The `V001` baseline
checksum changes from 0.9.20 (issues #7218 and #7228), so a PostgreSQL, MySQL
or SQLite database that applied the 0.9.20 baseline is refused on
migration-history grounds; rebuild it as described in
[Build-Out database upgrade](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb).
CP/DP must run the same build, and the ConfigSync revision is now `6`. The
matching `contracts-edge-0.9.21` release was published on 2026-11-22 and pairs
with this release commit. Move downstream contract pins when each consumer
adopts 0.9.21.

### `;`-aliased query tokens are refused by `jwt_auth`, `jwks_auth`, and `oauth2_introspection` (GHSA-c259-vchc-3vgr)

`jwt_auth` (`token_lookup: query:<name>`), `jwks_auth`, and
`oauth2_introspection` (`providers[].from_params`) now apply the `key_auth`
issue #6579 contract to query token locations. A request whose configured query
name also appears as a `;`-separated sub-parameter (`?carrier=;token=...`, or a
name such as `token;x`) gets the token plugin's `401`
`{"error":"Ambiguous token query parameter"}` rejection instead of being
treated as carrying no token; in multi-auth mode another configured mechanism
can still authenticate the request. For `jwks_auth` and `oauth2_introspection` an alias at any
provider's query location is terminal for the whole instance, even when a
valid token is also present in a header or `Authorization`. The alias is also
marked for OPA and `request_mirror` redaction (including a raw spelling such as
`workspace%2Dslot`, for a top-level occurrence as well as an alias), a copy of
its value under another query name is withheld from `request_mirror`, a
`request_transformer` `$(query.<name>)` template never copies a pair the
credential strip removes, and it is removed from the forwarded query —
including when another mechanism authenticates the request — under
`jwt_auth` `hide_credentials: true` or a provider's
`forward_original_token: false`.

**Operator action:** none for ordinary clients. A client that sent a query
token alongside a `;` sub-parameter of the same name must send the token as a
normal `&`-separated parameter (or percent-encode a literal `;` as `%3B`).

### `access_control` external-identity rules can bind the verifying authority (GHSA-r378-r7j8-2qm3)

`allowed_external_identities` and `disallowed_external_identities` entries accept
an optional `authority`: the 64-character hex realm authority digest of the
provider that verified the identity (the value `opa` reports as
`input.consumer.realm.authority`, the same encoding the plugin-trigger
`external_identity_authority` predicate takes). `jwks_auth`,
`oauth2_introspection`, `ldap_auth`, and `oidc_relying_party` commit a digest for
every identity, single-provider routes included; `soap_ws_security` commits none.
An authority-scoped allow entry matches only an identity committed with that
authority. An authority-scoped deny entry also matches an identity with no
verified realm or no committed digest, unless the entry also names a `mechanism`
and the identity came from a different one. Entries without `authority` behave
as before.

**Operator action:** on routes that authenticate through more than one provider
of one mechanism (multi-provider `jwks_auth` or `oauth2_introspection`), a
`mechanism`-only entry matches an equal subject from every one of those
providers. Add `authority` to each external-identity entry that is meant for one
provider. `oauth2_introspection` client credentials do not distinguish
authorities. An introspection provider without an `issuer` pin commits one digest
per returned `iss`, plus a base digest when `iss` is absent. Two such providers on
the same endpoint and identity claim share a digest whenever the returned issuer
is equal. Pin a distinct `issuer` (responses must then carry that `iss`) to give
each provider exactly one authority; distinct endpoints separate providers, but an
unpinned provider still commits one digest per returned `iss`, so cover each digest
it commits with its own entry. Older builds reject the new key, so upgrade every gateway node (CP and
DPs together) before adding it.

### `oidc_relying_party` post-login redirects are emitted in canonical form (GHSA-6rwj-gc4r-3jm9)

After a successful OIDC callback, an accepted post-login target is now sent as
the normalized URL the plugin validated rather than the text the browser
supplied: the host is lowercased, an explicit default port is dropped, dot
segments are resolved, and characters such as spaces and non-ASCII are
percent-encoded. A target containing an ASCII control character or a
backslash, in absolute or path-relative form, is refused and lands on
`behavior.post_login_default_path`. The target is now judged when the login
starts, and only an accepted target whose normalized form fits 2048 bytes is
kept in the pending-login cookie; anything else is recorded as "use the default
path". As a result, an oversized target now lands on `post_login_default_path`
as configured, instead of on that path rebuilt as an absolute URL on the
login request's host, and a refused target can no longer make the login
challenge fail with `503`. The callback still re-checks the stored target. A
`post_login_default_path` that contains an ASCII control character or a
backslash, or only whitespace, is rejected at config validation.

**Operator action:** none for ordinary deep links. Tests or tooling that
compare the post-login `Location` byte-for-byte with the original target may
need to expect the normalized form.

### EastWestGateway passthrough legs now follow DestinationRules (#7424)

An EastWestGateway data plane now applies DestinationRules to its
auto-materialized SNI-passthrough Service upstreams. Each upstream is looked up
by the Service host `<name>.<namespace>.svc.<cluster-domain>`, with the usual
lookup order (the gateway's own namespace, then the Service's namespace, then
the root namespace) and most-specific-host precedence. Exact and wildcard hosts
both apply. Before this release these upstreams were ignored by every
DestinationRule.

What now applies on the passthrough leg: `connectionPool.tcp.connectTimeout`,
`maxConnections`, `tcpKeepalive`, `idleTimeout`, `outlierDetection`,
`loadBalancer` and `localityLbSetting`, plus the `portLevelSettings` entry for
that upstream's own Service port. What never applies: `tls` at any scope (the
gateway forwards the client's end-to-end mTLS and never originates TLS) and
subsets.

**Operator action:** review DestinationRules that cover Services exposed through
an east-west gateway, mesh-wide root-namespace wildcards (`*`,
`*.cluster.local`) in particular. Their connection limits, timeouts,
load-balancing and outlier settings now also shape cross-cluster traffic
entering through the gateway. A rule meant only for in-cluster clients can be
narrowed with `exportTo` so it is not visible to the gateway's namespace.

### Chargeback rows for external principals are realm-qualified (GHSA-q9vj-rf66-3j58)

`api_chargeback` (`/charges`) and `api_chargeback_sink` (`consumer_id`) now key
billing rows on the authenticated principal rather than on the logged
`consumer_username` display string. A mapped gateway Consumer's row is
unchanged, except for a username that begins with `external:` (see below). An unmapped external principal (`jwks_auth`, `oidc_relying_party`,
`oauth2_introspection`, `ldap_auth`, `soap_ws_security`, or an external stream
identity) is now reported as `external:<mechanism>:<authority>:<identity>`, for
example `external:jwks_auth:<64 hex>:alice`, where `<authority>` is the opaque
verifying-authority digest. A missing mechanism or authority is written as
`-`; a principal with no realm, such as an external stream identity, has `-` in
both positions (`external:-:-:alice`). Like a Consumer username, an
oversized or marker-bearing key is reported in its `~sha256:` digest form.
Previously such a principal was
billed under its bare identity, sharing a row with any Consumer or other
provider that used the same string. A Consumer whose username begins with
`external:` is now always reported in its `~sha256:` digest form.

**Treat the upgrade as a billing boundary.** Rows recorded before it — ClickHouse
rows, Prometheus series, and charge events still pending in the sink spool,
which replay with their original bytes after the upgrade — are keyed on the bare
display identity and are not realm-qualified. A pre-upgrade bare value can even
coincide with a post-upgrade key: a Consumer whose username was literally
`external:jwks_auth:<64 hex>:alice` billed under that string before the upgrade,
while after it the same string identifies the external principal and the
Consumer moves to its digest form. Because the shipped ClickHouse rollups group
by `consumer_id` without the realm, keep the two eras separately attributable
for the first realm-qualified rollout — for example ship it with a new
`pricing_version` (part of every rollup key) or write it to a new table — and
let pending spool rows drain before reconciling across the boundary.

**Operator action:** update invoicing and reconciliation that maps `/charges`
consumer keys or ClickHouse `consumer_id` values for external principals to
customers: match the `external:` key (or its identity suffix together with the
mechanism and authority) instead of the bare identity. External rows are
qualified by the realm authority the mechanism commits; `soap_ws_security`
currently commits none, so its principals are qualified by mechanism only
(`external:soap_ws_security:-:<identity>`). Transaction log output
(`consumer_username`) is unchanged.

### Sidecar VirtualService HTTP routes (#7423)

Sidecar data planes now apply the `http[]` routes of VirtualServices bound to
the mesh (`spec.gateways` omitted or naming `mesh`) in their namespace, subject
to `exportTo` and any Sidecar egress scope. Before, a Sidecar ignored them and
routed those hosts to the plain Service. East-west traffic from Sidecars now
follows weighted splits, match dispatch, rewrites, retries, timeouts, faults and
mirrors, exactly as on a NodeWaypoint.

- A route whose destination is an in-cluster Service the Sidecar's slice does
  not model is refused, and the host keeps its Service route when one exists.
  So is a route that claims the Sidecar's own inbound route (same path and
  host); the inbound route is always kept.
- `match.sourceNamespace` is decided from the Sidecar's own workload, per
  `match[]` condition. A condition naming another namespace is removed on its
  own, and its OR siblings, later rules and the route's unconditional fallback
  keep applying. A route is refused only when no condition and no fallback
  remain, that is, when every condition was removed and the route serves
  matched requests only (issue #7440).
- A carried route presents its selected destination Service
  (`<service>.<namespace>.svc:<port>`) as the `:authority`, and the client Host
  rides `x-forwarded-host`. An explicit `rewrite.authority` that names that
  destination is forwarded verbatim; a port-less rewrite is accepted only for a
  single-port Service, and any rewrite the destination could not route refuses
  the route. Plain Service traffic is unchanged.
- A carried route whose direct or dispatch-rule destination is a Service in
  another namespace is refused unless authorized by a Gateway API
  `ReferenceGrant` (see [Cross-namespace destinations](mesh.md#cross-namespace-destinations);
  before #7499/#7501 it was refused unconditionally on every topology, and
  before #7423 such a route left a dangling upstream reference that refused the
  whole configuration); a refused host keeps its Service route when one exists.
- Carried traffic shares the destination's DestinationRule `http2MaxRequests`
  and `http1MaxPendingRequests` budgets with plain Service traffic.
- Destination AuthorizationPolicy and RequestAuthentication apply at the
  destination Sidecar for Sidecar-routed traffic; on NodeWaypoint and
  ServiceWaypoint, AuthorizationPolicy applies per branch while
  RequestAuthentication validates the shared policy set before dispatch (routes
  whose destinations carry disagreeing RequestAuthentication sets are refused).
  Carried VirtualService routes are never served on direct inbound mesh lookups
  (Sidecar `:15006`, NodeWaypoint `:15008`, or a direct non-CONNECT request on
  ServiceWaypoint `:15008`); on ServiceWaypoint, carried routes are served only
  inside admitted L7-terminated HBONE tunnels.
- VirtualService status `status.ferrum.translation.mesh_http_routes` was
  introduced as `sidecar_and_node_waypoint` in #7423 and reports
  `sidecar_node_and_service_waypoint` as a control-plane capability once the
  upgraded control plane (#7501) is running (even while older
  ServiceWaypoints that have not yet upgraded still relay at L4).

**Operator action:** upgrade the control plane and data planes together, and
review mesh-bound VirtualServices before upgrading Sidecars.

### `a2a_gateway` refuses unclassifiable JSON-RPC while Agent Card rewriting is on (GHSA-q25c-76f4-fp7h)

With `discovery.rewrite_agent_card_urls` enabled (the default) on an instance
that serves the `jsonrpc` binding, every `POST endpoint.path` request must now
be classified as JSON-RPC at arrival, even under the default `allow` policy. An
instance without the `jsonrpc` binding is unaffected. Each instance enforces its
own requirement whichever instance claimed the request first, so a stricter
instance behind a more permissive one on the same endpoint (a smaller
`detection.max_request_body_size`, for example) now refuses what it cannot
classify itself, and an Agent Card call a sibling claimed as a non-card
operation, or claimed without rewriting Agent Cards, is refused with `-32001`
(`a2a.error: operation_class_changed`). Such POSTs are buffered whatever their
original media type. An `endpoint.path` that equals a native gRPC method path
now fails closed for that gRPC call; keep the JSON-RPC endpoint on its own
path. Before, only a deny-capable policy made the plugin fail closed on a body
it could not classify; otherwise the request was forwarded unclaimed, and an
Agent Card call inside it was answered with the backend's un-rewritten internal
URLs.

What is now refused when rewriting is on:

- a body over `detection.max_request_body_size` (default 1 MiB): HTTP `413`,
  JSON-RPC `-32013`, `a2a.error: request_body_too_large`;
- a duplicate-member body (a case-variant spelling of `jsonrpc`, `method`,
  `params`, or `id`, such as `METHOD`, counts as one), a batch with a member
  the plugin does not recognize, an empty batch, a method-bearing body that is not a well-formed
  JSON-RPC 2.0 request, an unknown method sent without the version header, a
  body that is not a JSON document or has no JSON-RPC envelope, and a POST with
  a non-JSON media type: JSON-RPC `-32001`,
  `a2a.error: request_body_uninspectable` (a batch is answered per member).

Wherever classification is required (rewriting as above, or a deny-capable
policy), a body with a leading UTF-8 byte order mark is now classified on the
bytes after the mark instead of being treated as unparseable, a case-variant
envelope member is refused like a duplicate one, and a changed final request
body is refused when its media type is no longer JSON, the classifier's parser
rejects it, or it carries no JSON-RPC envelope. The forwarded
bytes are unchanged. A transparent configuration (rewriting off, no deny-capable
policy) classifies the raw bytes exactly as before.

`a2a_gateway`'s replay-provenance digest moved to a new version, so
`request_deduplication` / `response_caching` representations retained before
the upgrade on a proxy with `a2a_gateway` no longer replay: a retry under a
previous idempotency key answers `409 Conflict` until the record expires, and a
cached response is re-fetched.

**Operator action:** if JSON-RPC bodies legitimately exceed 1 MiB (inline file
parts, for example), raise `detection.max_request_body_size` or set it to `0`.
Clients that call non-A2A methods on the endpoint should send the version header
(`detection.allow_unknown_methods_with_version_header` defaults to `true`). To
keep the previous transparent passthrough of unrecognized JSON-RPC, set
`discovery.rewrite_agent_card_urls: false` and configure no deny-capable policy.
Deployments with a deny-capable policy already failed closed at arrival; for
them only BOM and case-variant member handling, the final-body refusals above,
and buffering of non-JSON POSTs to the endpoint change.

### A backend's WebSocket upgrade refusal is relayed to the client (GHSA-7x2j-3389-2h35)

When a backend answers the gateway's WebSocket upgrade with its own `3xx`,
`4xx` or `5xx`, clients now receive that status, the backend's headers (after
the backend-response strip and response policy) and its body when it arrived
complete. Previously they received `502 {"error":"Backend WebSocket connection
failed"}` with `X-Gateway-Error: backend_error`. The transaction log records
the backend status with no `error_class` or `rejection_phase`. The circuit
breaker and backend admission count the status exactly as on the HTTP path, so
a `4xx` refusal no longer counts as a backend failure.

**Operator action:** alerts or dashboards that counted WebSocket `502`s or
`rejection_phase="websocket_backend_error"` as backend refusals should key on
the relayed status instead. Dead or unreachable backends, timeouts, and
protocol faults still produce the gateway `502`/`504`.

### Duplicate JSON member names are refused by the transformers (GHSA-pq95-952r-2x32)

`request_transformer` and `response_transformer` instances with JSON body rules
now screen the body for object member names that repeat, compared after escape
decoding and at any depth, before applying the rules. A request with such a
body is refused with `400`; a backend response with one is replaced with a
`502`. Before, a repeated member collapsed to its last value and the rules ran
against that value, which a first-key-wins next hop could read differently;
when no rule changed the document the original bytes were forwarded. A
body with an invalid Unicode surrogate escape, one past the duplicate-key
scanner's depth (256), token, member, member-name, or size budget, or a
well-formed document the rule engine cannot materialize (nesting deeper than
128 levels, a number outside the `f64` range) is refused the same way. Clients
and backends must send each member once.

The `response_transformer` presentation-policy digest moved to a new version,
so Redis-persisted `request_deduplication` replays recorded before the upgrade
take the superseded-policy path once instead of being served.

Body rules now also strip one leading UTF-8 byte order mark before parsing, so
they apply to BOM-prefixed request bodies (the backend receives the rewritten
document without the BOM). A BOM-prefixed backend response under a body policy
is still refused by the shared response representation gate, as before.
A body-rule `request_transformer` now counts as a final request-body policy,
so a configuration that orders `ai_semantic_cache` at or ahead of it with
`priority_override` is refused. Instances with only header or query rules are unaffected.

### `preserve_host_header` now applies to WebSocket backends (#7392)

With `preserve_host_header: true`, direct `ws://`/`wss://` backend handshakes
now carry the client's Host instead of the selected target's authority. TLS SNI
and certificate verification are unchanged.

**Operator action:** a WebSocket backend behind a proxy with
`preserve_host_header: true` must accept the client-facing virtual host on
upgrades, as it already must for HTTP.

### Backend WebSocket handshake headers reach the client (#7391)

Successful upgrade responses now include the backend's end-to-end handshake
headers, such as `Set-Cookie`. Use a response policy (for example
`security_headers.remove`) to suppress any you do not want exposed.


### `/charges` acknowledges collection only for a `charges:collect` token (GHSA-jjvr-vvwv-8qmh, #7413)

`api_chargeback` evicts an idle row past `stale_entry_ttl_seconds` only after
two delivered `/charges` exports collected it. Only a request whose admin JWT
`scope` claim grants `charges:collect` now counts as a delivery. The claim can
be a space-delimited string (`"scope": "charges:collect"`) or an array. The
`role` never implies it, and tokens verified by
`FERRUM_ADMIN_JWT_VIEWER_SECRET` never grant it. Other authenticated reads
return the same document without acknowledging anything.

Before upgrading, re-mint the billing collector's token (for example the
Prometheus `bearer_token_file`) with `"scope": "charges:collect"`; a `viewer`
role is sufficient. Give dashboards and other scrapers tokens without the
scope. If the collector keeps a token without the scope, nothing is lost: idle
rows are retained and counted in
`ferrum_api_chargeback_uncollected_retained_entries` until the registry budgets
fold new rows into the overflow row.

### `/config/export` fingerprints are keyed from `FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET` (GHSA-crqx-mp2f-v8c8)

Export fingerprints and `redaction.fingerprint_key_id` are no longer derived
from `FERRUM_ADMIN_JWT_SECRET`, so every value changes on upgrade. Set
`FERRUM_ADMIN_CONFIG_EXPORT_FINGERPRINT_SECRET` to the same value on every
replica whose exports you compare. It must be at least 32 characters and differ
from `FERRUM_ADMIN_JWT_SECRET`, `FERRUM_ADMIN_JWT_VIEWER_SECRET` and
`FERRUM_CP_DP_GRPC_JWT_SECRET`; reused or short values fail startup and
`validate`. Then re-baseline drift tooling once. Without the setting, each
process uses a random key, so the key id changes on every restart and differs
between replicas.

Tokens verified by `FERRUM_ADMIN_JWT_VIEWER_SECRET` also now receive
`cp_dp_trust.active_generation: null` on `/health`/`/status` and no `ETag` on
resource GETs. Compare `active_generation` across replicas with a primary-key
token (any role).

### `mcp_gateway` OpenAPI bridge route confinement and endpoint overlap (#7406, #7410)

- **Bridge routes.** Bridged tool calls now reach only operation paths under
  the matched proxy's literal listen prefix, whether or not `strip_listen_path`
  is set. Any other path gets JSON-RPC `-32603`. Serve an OpenAPI bridge from a
  literal-prefix or host-only route; on exact (`=`) and regex (`~`) routes
  every bridged call is refused.
- **Endpoint overlap.** The MCP endpoint reserves its whole subtree, ASCII
  case-insensitively, on the canonical request path. A spec import
  (`x-ferrum-mcp`) or an `mcp_gateway` config is now rejected when any
  operation path can land there. That includes a path parameter that can spell
  an endpoint segment (`/{name}/status` beside `/mcp`) and operations served
  under a second server base. Move `endpoint.path`
  (`x-ferrum-mcp.endpoint.path`) to a path no operation can produce, for
  example one segment deeper than every templated path.
- **Embedded endpoint.** An embedded `x-ferrum-plugins` `mcp_gateway` may no
  longer override the generated `endpoint.path`. Set
  `x-ferrum-mcp.endpoint.path` instead. `endpoint.protocol_versions` still
  merges.


### Consumer-name policy no longer matches external identities (GHSA-rxwj-x6c6-f4j5, #7417)

Lists configured as Consumer usernames now match only a request whose
authentication plugin mapped a gateway Consumer: WAF
`global_exemptions.consumers` and custom-rule `conditions.consumers`,
`openapi_validator` `bypass.consumers`, `rate_limiting` `scope: consumers`
rules, `ai_rate_limiter` `consumer_limits`, and the plugin-trigger `consumer`
predicate. An unmapped external identity (`jwks_auth`, `oidc_relying_party`,
`oauth2_introspection`, `ldap_auth`, `soap_ws_security`) never matches them,
even when it spells a listed username.

- To exempt or select an external principal, use the new trigger predicates
  `external_identity` and `external_identity_authority`, the latter set to the
  provider's realm authority digest (`opa` reports it as
  `input.consumer.realm.authority`), for example `when: {not: {all: [{match:
  {external_identity: {value: {exact: [svc-user]}}}}, {match:
  {external_identity_authority: ["<64-hex digest>"]}}]}}` on the plugin
  instance to skip. `auth_method` alone does not distinguish two providers of
  one `jwks_auth` / `oauth2_introspection` instance.
- With `limit_by: consumer`, external principals are counted under
  `external:<mechanism>:<authority>:<identity>` keys, separate from Consumers
  and from other realms. Existing counters for external principals restart once
  after upgrade, including Redis-backed ones.

### Duplicate JSON member names are refused by more plugins (GHSA-49cr-v28q-9hgp, #7417)

`ai_prompt_shield` (every scan mode), `ai_semantic_firewall` (request and
buffered JSON response), `a2a_gateway` (JSON-RPC, under a deny-capable policy
or, since GHSA-q25c-76f4-fp7h, with Agent Card rewriting on for the `jsonrpc`
binding) and `ai_rate_limiter` (with `model_limits`) now screen request bodies
for JSON objects that repeat a member name, compared after escape decoding and
at any depth. `a2a_gateway` and `ai_rate_limiter` refuse such a body.
`ai_prompt_shield` refuses it under `reject` / `redact` and records
`ambiguous_json` under `warn`. `ai_semantic_firewall` treats it as uninspectable,
so `fail_on_uninspectable_body`, `on_error` and dry-run mode decide whether it
is refused. Clients must send each member once.

### ConfigSync revision 6 (#7417)

Plugin triggers gained the `external_identity` and
`external_identity_authority` predicates, so the ConfigSync protocol revision
is now 6: upgrade CPs and DPs together. A DP from an older build is refused at
the build-identity gate and keeps its cached configuration until it is
upgraded.


### Refused Istio security resources now fail closed (GHSA-2r85-85hh-23mw, #7415)

A refused AuthorizationPolicy, PeerAuthentication or Sidecar
(`FerrumAccepted=False`) used to be dropped from the published mesh
configuration. It is now enforced fail-closed until it is fixed or deleted:

- AuthorizationPolicy ALLOW: allow-nothing.
- AuthorizationPolicy DENY, CUSTOM, or an unreadable action: deny every request
  and connection to its scope.
- AuthorizationPolicy AUDIT: nothing.
- PeerAuthentication: STRICT.
- Sidecar: an untranslatable `egress` becomes `egress: []` with REGISTRY_ONLY,
  and an untranslatable `ingress` becomes `ingress: []`.

A `targetRef(s)` AuthorizationPolicy's marker covers its namespace, or the
whole mesh in the Istio root namespace. Before upgrading, run `kubectl get
authorizationpolicies,peerauthentications,sidecars -A` and fix or delete every
resource whose `FerrumAccepted` condition is `False`. The Istio status detail
for a rejected Sidecar now reports `outbound_traffic_policy_enforced` under the
rollout gate, plus `enforcement`, `egress_blocked` and `ingress_blocked`.

### Wildcard DestinationRules now apply on the data plane (#7395)

DestinationRules whose `host` is a wildcard (`*.example.com`, `*`) used to be
accepted and ignored by every mesh data plane. They now apply with Istio
semantics, so they start governing destinations they used to leave untouched:

- Review every wildcard DestinationRule, especially a mesh-wide `*` or
  `*.local` rule in the root namespace. Its `trafficPolicy` (TLS origination,
  load balancer, outlier detection, connection pool, timeouts) now reaches
  every matching destination that has no more specific rule in a
  higher-precedence namespace. Within one namespace an exact host still beats a
  wildcard. A client-namespace wildcard beats the destination owner's exact
  rule, as in Istio.
- An upstream whose destinations now resolve to different winning rule sets
  (for example an operator upstream that dials a host a wildcard covers next to
  a Service an exact rule governs) is refused, and the data plane keeps its
  last good config. Split the upstream or give its destinations one common
  winning rule.
- A wildcard declared in a namespace other than the client's or the root
  namespace applies only to destinations that namespace owns (its own Services,
  or external hosts — wildcard ServiceEntry hosts included — only its
  ServiceEntries declare). A Sidecar egress scope judges a wildcard rule by the
  destinations it covers.
- Mesh-generated upstreams are matched on their logical host only: a Service
  upstream on its FQDN, an EgressGateway ServiceEntry upstream on its
  ServiceEntry host (never its STATIC endpoint addresses). EastWestGateway
  SNI-passthrough Service upstreams are matched on their Service host and never
  originate TLS; see
  [EastWestGateway passthrough legs now follow DestinationRules](#eastwestgateway-passthrough-legs-now-follow-destinationrules-7424).
- Gateways running in the root namespace (`istio-system`): only the root
  namespace's private rules (`exportTo: ["."]`) take precedence over a
  destination owner's rules. Exported root rules are now the mesh-wide default
  behind the owner's rules. Mark gateway-only overrides `exportTo: ["."]`.
- NodeWaypoint: VirtualService weighted-split legs covered by a wildcard rule
  are served again with that rule (they were refused). A direct external
  backend a wildcard names is still refused; the warning field is now
  `wildcard_direct_backend_refused`.
- A DestinationRule exported to some namespaces but not to a subscriber, and
  more specific than a visible wildcard rule of the same namespace, now hides
  that wildcard for its hosts (Istio's lookup order). The control plane
  resolves this and sends only the outcome
  (`destination_rule_host_exclusions`). Upgrade control planes and data planes
  together.


### Managed TLS and ACME deletes check every namespace (#7394)

On database and control-plane nodes, `DELETE
/admin/tls/{certificates,ca-bundles,crls,ocsp-responses,jwks}/{id}` and `DELETE
/admin/tls/acme/certificates/{id}` now refuse with `409` when a proxy, upstream
or enabled plugin config in *any* namespace of the configuration store
references the record. Before, only the namespaces the node serves were
checked. Each `used_by` entry found in the store carries a `namespace`. Remove
or disable those references first. The delete returns `503` (retry) when the
store or the namespace admission leases cannot be read or held, and every
configuration write in the store waits for the duration of the delete.
File-mode and data-plane nodes check only their own configuration.

### `request_mirror` refuses cleartext to a non-loopback host without `allow_plaintext` (GHSA-gcwp-xp94-4pcv, #6659)

`request_mirror` now follows the plugin-egress rule of #6659: `mirror_protocol:
http` (still the default) is admitted without an opt-in only when `mirror_host`
is a loopback IP literal (`127.0.0.0/8`, `::1`). Any other host is refused at
construction like any other invalid `KeepLastKnownGood` plugin config: the
Admin API returns 400, a reload or data-plane update that carries one is
rejected and the last accepted configuration keeps serving, and a file- or
database-mode startup that loads one fails. Fix existing configs before
upgrading. The mirror replays the
backend-visible request, body included by default, so this closes a path that
sent request bodies (and any allowlisted credentials) in cleartext.

**Operator action:** for every `request_mirror` whose `mirror_host` is a name
or a non-loopback IP, set `mirror_protocol: https` (and `mirror_port` if the
mirror's TLS port is not 443). Only where the path to the mirror is otherwise
protected, set `allow_plaintext: true` instead.

Istio `VirtualService.http[].mirror` translation changes with it. Ferrum's
mirror dials the destination directly from the proxy process, not over mesh
mTLS, and a VirtualService cannot express the opt-in, so a non-zero mirror to
any host other than a loopback IP literal is now **omitted**: the
VirtualService and its routes keep translating (`FerrumAccepted=True`), no
mirror traffic is sent, and `status.ferrum.translation.deferred_fields` names
the omitted `http[].mirror` with the reason. **Operator action:** if you rely
on that mirroring, configure it with a native `request_mirror` plugin using
`mirror_protocol: https`; otherwise remove the `mirror` block to clear the
deferred field.

### CNI ADD fails closed until an opted-in pod is enrolled (GHSA-7x6j-vmqm-xx2v)

With `nodeAgent.cni.enabled=true`, ADD now enrolls an opted-in pod from the
primary CNI's `prevResult` addresses and returns a CNI error (kubelet retries
the sandbox) instead of acknowledging it when the pod's Kubernetes metadata
cannot be read, when the API pod UID is missing or differs from
`K8S_POD_UID`, or when an opted-in pod's enrollment did not land.

**Operator action:** on a CNI that gives every pod a dedicated host route
(an exact `/32` or `/128` route to a per-pod veth) nothing changes except that
enrollment now happens before the pod starts. On a CNI that reaches pods only
through a shared device (`cni0`, Cilium's default `cilium_host`), the
node-agent could never capture those pods; opted-in pods there now stay in
`ContainerCreating`, so remove the mesh opt-in or the chained conflist on such
nodes. The new ADD request field means `ferrum-cni` and the node-agent must run
the same build; the chart installs the binary from the node-agent DaemonSet, so
a normal rolling upgrade keeps them in step.

### ferrum-mesh chart value removals (#7297, #7299)

Two `charts/ferrum-mesh` values are removed. The values schema rejects them, so
an install or upgrade that still sets them fails at `helm template`.

- `ambient.inboundPort`, `ambient.outboundPort` and `ambient.hbonePort` only
  declared container ports; the proxy never listened on them (#7297). The
  `outbound`, `inbound` and `hbone` container ports are now derived from the
  listen addresses the proxy binds. **Operator action:** move a non-default
  port into `ambient.env` as `FERRUM_MESH_OUTBOUND_LISTEN_ADDR` (default
  `127.0.0.1:15001`), `FERRUM_MESH_INBOUND_LISTEN_ADDR` (default
  `0.0.0.0:15006`) or `FERRUM_MESH_HBONE_LISTEN_ADDR` (default
  `0.0.0.0:15008`), and delete the `*Port` value.
- `crds.adoptExisting` was a confirmation flag for adopting the
  `UDPResponseAmplificationPolicy` CRD installed by the former `crds/`
  directory (#7299). Helm's own ownership check already refuses an unmanaged
  CRD, and `helm upgrade --take-ownership` adopts it. **Operator action:** drop
  `--set crds.adoptExisting=...`; keep `--take-ownership` for a one-time
  adoption.

### Helm renders that would not run now fail (#7298, #7299)

These inputs used to render cleanly and then fail on the cluster. They now
fail `helm template` / `helm upgrade` with the fix in the message.

- `ferrum-mesh` with `controlPlane.enabled=true` and a non-loopback plaintext
  CP gRPC listener: the control plane refuses that bind at startup (#7298).
  **Operator action:** set `controlPlane.env.FERRUM_CP_GRPC_TLS_CERT_PATH` and
  `controlPlane.env.FERRUM_CP_GRPC_TLS_KEY_PATH` (and mount them, as
  `examples/production-existing-secrets-values.yaml` now does), or set
  `controlPlane.env.FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT: "true"` for development
  and test.
- `ferrum-gateway` with a null `terminationGracePeriodSeconds`: that rendered an
  empty field, leaving the pod on Kubernetes' 30s default (#7299). **Operator
  action:** set an integer at least the minimum the error names.
- `ferrum-gateway` with `admin.service.enabled=true` or
  `metrics.serviceMonitor.enabled=true` and an `admin.bindAddress` that is
  loopback in another spelling (for example `0:0:0:0:0:0:0:1`), or
  `cp.service.enabled=true` with such a `cp.grpcBindAddress`: loopback is now
  parsed, not prefix-matched, so the Service is refused as unreachable
  (#7299). **Operator action:** bind a routable address such as `0.0.0.0` or
  `::`.

`ferrum-gateway` no longer fails the SleepAction check under `helm template`'s
default Kubernetes version (1.20.0), which is not a real cluster; an explicit
`--kube-version` below 1.29 still fails, as in `ferrum-mesh`.

### `ferrum-mesh` chart: the standalone mesh CA is removed (#7298)

The `ca` component (`ca.enabled=true`) ran a second `FERRUM_MODE=cp` Deployment
that issued no certificates. It is removed: the `ferrum-mesh-ca` Deployment,
Service, ServiceAccount, PodDisruptionBudget and `ferrum-mesh-ca-metrics`
Service are deleted on upgrade, and the values schema refuses every `ca.*` key.
Mesh workload identity comes from SPIRE (`FERRUM_MESH_CA_BACKEND=spire`), file
SVIDs (`FERRUM_GATEWAY_SVID_*`), or the dev-only in-process `internal` CA; none
of them used the removed Deployment.

**Operator action:** delete `ca.*` from your values files before
`helm upgrade`. A release installed with `ca.*` values keeps them in its stored
values. `--reuse-values`, `--reset-then-reuse-values` and a plain
`helm upgrade` that passes no values all bring those stored values back, so the
`ca` block returns and the upgrade fails schema validation. Upgrade such a release
with:

```sh
helm upgrade <release> <chart> --reset-values -f <complete-values.yaml>
```

`--reset-values` starts from the chart defaults and discards every stored
override, so `<complete-values.yaml>` must carry all of the release's custom
settings (database, secrets, TLS, `env`, replicas and so on), without `ca`.
Running `helm get values <release>` first shows what the release carries
today.

The plaintext CP gRPC render check that covered `ca.env` now covers
`controlPlane.env` (see the `ferrum-mesh` bullet in the previous section). The
production example `examples/production-existing-secrets-values.yaml` now
serves CP gRPC over TLS with data-plane client certificates from the Secret
`ferrum-mesh-production-cp-grpc-tls` (`tls.crt`, `tls.key`, `ca.crt`); create
it before installing that example.

### `correlation_id` metadata is no longer a request-ID fallback (#7303)

`ai_tool_governor` approval requests and `ws_frame_logging` disconnect records
read the request ID from private canonical correlation state (the built-in
`correlation_id` plugin), then from the `request_id` transaction metadata key.
They no longer fall back to a `correlation_id` metadata key. **Operator
action:** a custom plugin that publishes a request ID for these consumers must
write it to `request_id` (`ferrum_edge::plugins::REQUEST_ID_METADATA_KEY`).

### `pool_max_requests_per_connection` is removed (#7218)

The proxy field `pool_max_requests_per_connection` and the upstream
`port_overrides[].http_max_requests_per_connection` carrier were accepted and
persisted but never applied (Ferrum has no close-after-N-requests runtime).
Both are removed: a proxy or upstream document that still sets them is refused
as an unknown field by the Admin API, `POST /batch`, `POST /restore` and file
mode, and the `proxies.pool_max_requests_per_connection` column is gone from
the `V001` baseline (a database that already applied the old baseline is
refused at startup; rebuild it as described in
[Build-Out database upgrade](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)).
Delete the field from configs and backups before upgrading. The ConfigSync
build identity revision is bumped, so CP and DP must be upgraded together.

### Restore refuses `api_specs` section version `"1"` and empty `resource_hash` (#7218)

`POST /restore` now accepts only `api_specs.section_version: "2"` (what every
current `GET /backup` writes) and requires each item's `resource_hash` to be
64 lowercase hex characters (every spec writer records it). A backup taken
with an older build that carries section version `"1"` or an empty
`resource_hash` is refused with `400`; take a fresh `GET /backup` from the
running deployment before upgrading.

### Undocumented TLS source option spellings are no longer read (#7218)

A TLS material source URI sets its refresh cadence only with the documented
`?poll=` option; the undocumented `poll_interval` and `poll_interval_seconds`
spellings are now ignored, so such a source uses the default cadence. A
`pkcs11://` key source selects its key type only with `key_type`; a `type`
option is now ignored. Rename those options before upgrading.

### `FERRUM_TLS_CURVES` is no longer read (#7218)

`FERRUM_TLS_CURVES` was a compatibility alias of
`FERRUM_TLS_KEY_EXCHANGE_GROUPS`. The alias is removed under the build-out
policy, so a value set only through `FERRUM_TLS_CURVES` (including its
`_FILE` / secret-manager suffixes) is now ignored and the default groups
(`X25519,secp256r1`) apply. Rename the variable to
`FERRUM_TLS_KEY_EXCHANGE_GROUPS` before upgrading.

### `mcp_gateway`: `discovery.hide_denied_items` is removed; `emit_metadata` gates every `mcp.*` key (#7136)

`discovery.hide_denied_items` duplicated `policy.hide_denied_tools`: a denied
tool was listed only when both were `false`, so changing either one alone did
nothing. It is now an unknown key and fails config load. Delete it, and set
`policy.hide_denied_tools: false` where denied tools should be listed.

`observability.emit_metadata: false` now also suppresses the `mcp.*` keys some
paths recorded regardless of the flag: `mcp.route_decision` on synthetic and
refused responses, `mcp.session.downstream`, `mcp.protocol_version`,
`mcp.protocol_version_negotiated`, and the `mcp.sse.*` delivery tokens. Only
`mcp.bridge.upstream_status` / `mcp.bridge.gateway_error` and the argument keys
(governed by `log_argument_hash` / `log_raw_arguments`) are still recorded.
Leave `emit_metadata` at its default `true` if dashboards read those keys.

### WebSocket frame records spell `direction` like every other record (#7144)

`ws_frame_logging` frame records (the `ws_frame_log` tracing target), the
`ws_rate_limiting` and `waf` WebSocket warnings, and the WebSocket relay's
size-policy warnings (`ws_message_size_limiting`, the global message limit,
incomplete-message and permessage-deflate rejections) now write `direction` as
`client_to_backend` / `backend_to_client`, the spelling the `ws_frame_logging`
`direction` filter, its disconnect records, stream summaries, metrics and
traces already used. They wrote `client->backend` / `backend->client` before.
Update any log query, alert or parser that matches the arrow spelling.

### Plugin config: deprecated options and alias spellings removed (#7114)

Each of these was a compatibility shape with no producer that needs it. Each
is now an unknown key or value and fails config load like any other; edit the
config before upgrading:

- **`hmac_auth` `signing_profile: ferrum-hmac-v1`** and
  **`allow_unsafe_replayable_v1`** are gone. Every client must sign
  `ferrum-hmac-v2` (with a fresh `nonce` per request) or `rfc9421`, and every
  `hmac_auth` config needs `replay_scope` (`process`, or `shared` with
  `sync_mode: redis`). `/metrics/runtime` no longer reports
  `replay_authority.legacy_unsafe_profile_accepted`.
- **`workload_metrics`**: use `span_reporting_disabled` (not
  `disable_span_reporting` / `disableSpanReporting`) and, for a Lightstep
  provider, `access_token_env` (not `accessTokenEnv`). Istio `Telemetry` and
  `meshConfig` translation is unchanged.
- **`jwks_auth`**: a provider's singular `audience` is gone; list the value in
  `audiences`.
- **`mcp_gateway`**: `discovery.on_new_tool` / `on_schema_change` accept only
  `allow` or `hide_until_configured` (not `allow_immediately` / `expose`), and
  `sessions.initialize_upstreams` / `servers.<id>.initialize_strategy` accept
  only `lazy` or `passthrough` (not `startup`, which behaved as `lazy`).
- **`ai_semantic_firewall`**: remove `privacy.log_raw_text`.
- **`response_caching`**: remove `cache_key_include_query` and
  `cache_key_include_consumer`. The query and the caller partition are always
  part of the key, as before; the in-memory keyspace is rebuilt on the reload.
- **`soap_ws_security`**: a SAML assertion is identified by its SAML 2.0 `ID`
  attribute only; an assertion carrying only the SAML 1.x `AssertionID` is
  refused.
- **`ip_restriction`**: remove `mode`. It never changed whether a request was
  admitted (deny always wins, and a non-empty `allow` list always rejects
  addresses outside it); an address that fails both checks is now always
  reported as `IP address not allowed`, the former `allow_first` default.
- **`openapi_validator`**: `error_truncate_chars` now defaults to `256`, the
  value that was always enforced; no action is needed.

### `tcp_connection_throttle`: `cleanup_interval_seconds` removed (#7152)

The `tcp_connection_throttle` background sweep and its
`cleanup_interval_seconds` field are gone. A counter entry is created at one
connection and removed by the release that takes it to zero, under the same
map entry guard, so the sweep never had a zero-count entry to remove. The
field is now an unknown key: a config that still sets it, including
`cleanup_interval_seconds: 0`, is refused at admission and fails file-mode
startup. Delete the field before upgrading; connection accounting is
unchanged.

### `workload_metrics`: custom tags cannot reuse gateway metadata names (#7092)

A `workload_metrics` `custom_tags`, `custom_header_tags` or `custom_env_tags`
entry whose name is a reviewed gateway-published metadata key (for example
`grpc_full_method`, `consumer_username`, `namespace`, `request_body`,
`ai_stream_router_pass_through`), that sits in a shared gateway metadata
namespace (`a2a.`, `auth.`, `authorization.`, `ferrum.`, `geo.`, `hbone.`,
`mcp.`, `mesh_request_auth.`, `oidc_rp.`, `websocket.`), or that sits in a built-in plugin's metadata
namespace (`<plugin>.<key>` or `<plugin>_<key>`, for example
`ai_transcript_audit.record_id` or `waf.action`), is now refused as reserved,
like `trace_id` (GHSA-9mmx-ghcv-x25q, follow-up to #7081). In mesh mode this includes an Istio
`Telemetry.tracing[].customTags` entry with such a name; that Telemetry
resource is reported `FerrumAccepted=False`/`Invalid`. Such a tag overwrote
gateway-published metadata other plugins read. Rename the tag (for example
`rpc_method`, `k8s_namespace` or `team.owner`) before upgrading.

### `oidc_relying_party`: non-string `private_key_jwt_alg` / `private_key_jwt_kid` are refused (#7069)

`providers[].client_auth.private_key_jwt_alg` and `private_key_jwt_kid` must be
a string, `null`, or absent, for every `client_auth.method`, as the OpenAPI
schema already required. A number, boolean, array or object used to fall back
silently to `RS256` / no `kid`; it now fails config load with
``oidc_relying_party: `client_auth.<field>` must be a string``. Replace such a
value with the intended string (for example `"ES384"` instead of `["ES384"]`)
or remove it before upgrading.

### OAuth `client_secret` placeholders are refused (#7275)

`oauth2_introspection` (`providers[].client_auth.client_secret`) and
`oidc_relying_party` (`client_auth.client_secret`) now refuse a value that
contains an unresolved `${NAME}` placeholder, for example
`"${OIDC_CLIENT_SECRET}"`. Plugin config is never environment-expanded, so such
a value was sent to the provider verbatim and every introspection or token
exchange failed. Substitute the real secret (for example with your deployment
tooling) before applying the config. Other text containing `${` is unaffected.

### `dp` mode refuses `FERRUM_DP_CP_GRPC_TOKEN_FILE` (#7273)

A stock DP (`FERRUM_MODE=dp`) now fails `ferrum-edge validate` and startup when
`FERRUM_DP_CP_GRPC_TOKEN_FILE` is set, with or without
`FERRUM_CP_DP_GRPC_JWT_SECRET`, and always requires the secret. The DP sends a
random per-process `node_id`, and `ConfigSync.Subscribe` requires the token's
`sub` to equal it, so such a DP started cleanly and then looped on
`PERMISSION_DENIED` without ever receiving config. The `ferrum-gateway` chart
no longer has `dp.cpGrpcTokenFile`, and `grpc.jwtSecret` is always required in
`dp` mode. Before upgrading, remove the token file from DP deployments and give
each DP its own per-tenant secret plus `FERRUM_CP_DP_GRPC_JWT_KEY_ID`
(`grpc.jwtKeyId` in the chart). Mesh nodes keep the token-file option.

### Repeated `Content-Type` and gateway-asserted request headers (#7064)

- **Repeated or list-valued `Content-Type` is refused.** `Content-Type` is a
  singleton field (RFC 9110 §8.3). Ferrum now refuses, on every route and
  before routing, a request that sends `Content-Type` as more than one field
  line, or whose value lists more than one media type after a comma outside a
  quoted string (`application/json, application/grpc-web+proto`). Ordinary
  HTTP/1.x, HTTP/2 and HTTP/3 requests get `400` (`Request contains multiple
  Content-Type headers` / `Content-Type header contains more than one media
  type`). Native gRPC and gRPC-Web receive the protocol-error framing for their
  flavor. A comma inside a quoted parameter (`boundary="a,b"`) is unaffected.
  Clients or intermediaries that duplicate `Content-Type` must send one.
- **Gateway-asserted request headers.** On a route where `jwks_auth`,
  `oauth2_introspection` or `oidc_relying_party` configure `claim_headers` /
  `output_claim_headers`, OPA sets `decision_request_headers`, or
  `spiffe_identity` forwards `x-ferrum-peer-spiffe-id`, a client value under
  one of those names never reaches the backend, including on requests an
  instance's execution trigger skips and in request trailers. Backends that
  relied on a client value under such a name must read it from another header.
- **Untranslated gRPC-Web on such a route gets `415`.** Add `grpc_web` to the
  route to serve gRPC-Web clients there.
- **Configuration refused at load or publication.** These destinations must be
  application-specific headers: a standard HTTP request field (`Accept`,
  `User-Agent`, `Origin`, `Content-*`, `Sec-*`, the trace context, `grpc-*`,
  ...) is rejected, including a mesh RequestAuthentication
  `outputClaimToHeaders` (the slice fails closed and the last good one keeps
  serving). A `request_transformer` rule or `mesh_route_dispatch`
  `request_transform` that writes one of a route's owned headers, or that could
  set a gRPC-Web `content-type` on such a route without `grpc_web`, is refused
  at publication. Rename the destination or remove the rule before upgrading.

### `ai_stream_router`: `anthropic_version` only on `anthropic` providers (#7128)

A non-null `anthropic_version` on an `openai`, `openai_compatible`,
`azure_openai` or `google_gemini` provider is now a configuration error, as
`default_max_tokens` already was. No other provider type sends the header, so
the value never had an effect. Remove it from those providers (or set it to
`null`) before upgrading.

### Custom plugins: `ResponseStreamInspector::on_chunk` takes `&Bytes` (#7117)

`ResponseStreamInspector::on_chunk` now receives the chunk as a shared buffer,
`chunk: &bytes::Bytes`, instead of `&[u8]`. A custom inspector that implements
it no longer compiles until its signature is updated. The body usually needs
no other change, because `&Bytes` dereferences to `&[u8]`. An inspector that
forwards the chunk unchanged should return `Forward(chunk.clone())`, which
shares the buffer, rather than `Forward(Bytes::copy_from_slice(chunk))`. See
[Inspect while streaming](../CUSTOM_PLUGINS.md#inspect-while-streaming).

### ACME auto-renew is refused outside database, file and dp modes (#7251)

`FERRUM_ACME_AUTO_RENEW_ENABLED=true` is now refused at startup and by
`ferrum-edge validate` in `mesh`, `cp`, `injector`, `node_agent` and `migrate`
modes. None of them runs the ACME renewal scheduler, so the flag used to be
accepted and certificates silently stopped renewing. Remove the flag from those
processes' configuration (a configuration shared with a dp or file process
must set it per process) and renew their `acme://` material out of band, or
serve it from a database, file or dp process that runs the scheduler.

### PeerAuthentication requires `scope` (#7243)

A native, file-source or xDS-carried `PeerAuthentication` must now carry
`scope`, like every other mesh policy resource (`kind: namespace` with
`namespace`, `kind: workload_selector` with `selector`, or `kind: mesh_wide`).
The earlier scope-less form is refused: a policy without `scope` fails as
missing a required field, and the legacy `selector` member fails as an unknown
field, with or without a `scope` beside it. Rewrite each policy before
upgrading:

- no `selector`, or one with no labels: `scope: {kind: namespace, namespace: <policy namespace>}`;
- a labelled `selector`: `scope: {kind: workload_selector, selector: {labels: ..., namespace: <policy namespace>}}`.

Policies translated from Istio `PeerAuthentication` objects need no change.
Revision 4 of the ConfigSync protocol introduced this shape, and 0.9.21 ships
revision 6 (see [ConfigSync revision 6](#configsync-revision-6-7417)), so a CP
and DP from different builds refuse each other at `Subscribe` and never
exchange the earlier form.

### Every log sink is `KeepLastKnownGood` (#7144)

`http_logging`, `udp_logging`, `statsd_logging`, `loki_logging` and
`ws_frame_logging` were `OptionalFailOpen`: an invalid enabled config was
logged and the instance silently dropped from the published plugin cache. They
are now `KeepLastKnownGood`, like `stdout_logging`, `tcp_logging`,
`kafka_logging` and `ws_logging`, so a typo can no longer turn off an access log
unnoticed:

- `ferrum-edge validate` and file-mode startup fail on an invalid log-sink
  config.
- Database-mode cold start refuses to start (or serves
  `FERRUM_DB_CONFIG_BACKUP_PATH` with `config_rejected` raised). Such a row is
  no longer quarantined.
- Control-plane admission rejects the snapshot, so it is never broadcast.
- A file, database or DP reload that carries one is rejected, and the previous
  generation keeps serving until the config is fixed.
- `udp_logging` with `dtls: true` whose certificate, key or CA cannot be loaded
  on a database-mode or DP node now rejects the load instead of omitting the
  instance.

**Operator action:** before upgrading, run `ferrum-edge validate` (file mode)
or list the plugin configs of these five sinks (`GET /plugins/config`). Fix or
disable every invalid enabled instance. Check that `udp_logging` DTLS files
exist on every node that loads them.

`http_logging`, `tcp_logging`, `udp_logging`, `kafka_logging` and
`loki_logging` also now emit one extra record per WebSocket session: the
session-end record `stdout_logging` already wrote. Collectors that count
records per request should expect it. It is identified by
`metadata["websocket.timestamp_disconnected"]`.

### DB-less admin audit records move to a local retention file (#7200)

In `mesh`, `file` and `dp` modes with `FERRUM_ADMIN_AUDIT_ENABLED=true`,
audited admin actions are now retained in `admin-audit-retention.json` under
`FERRUM_ADMIN_AUDIT_FALLBACK_PATH` (default `./ferrum-admin-audit`, relative to
the working directory). With a spool configured, records drain out of
`pending/` into that file instead of accumulating until the spool ceiling is
reached.

**Operator action:** in these modes, set `FERRUM_ADMIN_AUDIT_FALLBACK_PATH` to
a persistent, writable directory (for example on the same volume as
`FERRUM_ADMIN_AUDIT_SPOOL_DIR`) and collect the file like any other on-host
security log; it is not served by `GET /audit`. Size it with
`FERRUM_ADMIN_AUDIT_LOCAL_RETENTION_MAX_RECORDS` and
`FERRUM_ADMIN_AUDIT_LOCAL_RETENTION_MAX_BYTES`. If the directory is not
writable, records stay in the spool and, after
`FERRUM_ADMIN_AUDIT_MAX_DELIVERY_ATTEMPTS`, move to `<spool>/failed/` with
degraded health. Lowering either bound is safe at any time: the next append
rotates the existing file down to the new bounds.

### `allowed_ws_origins: ["*"]` and non-origin entries fail file-mode loads (#7218)

In file mode, a proxy whose `allowed_ws_origins` contains `*` or any entry that
is not a literal origin (`scheme://host[:port]`, with scheme `http`, `https`,
`ws` or `wss`) now fails startup and SIGHUP reload. Previously it loaded with a
warning. Every namespace in the file is checked. `*` was never a wildcard: the
empty list is the only allow-all, so replace `["*"]` with `[]` (allow every
origin) or with the literal origins you mean, and drop paths, queries and
`null`. `ferrum-edge validate` reports the same error. Database, CP and DP
deployments are unchanged: stored rows with these values still load with one
warning per proxy, and Admin API writes still refuse them.

### `/admin/tls/jwks` refuses key sets no consumer can verify with (#7277)

Managed JWKS records now have consumers: `jwks_auth` and `oidc_relying_party`
read them through `providers[].jwks_source: managed://jwks/<id>#jwks`. To
guarantee that a stored record can verify tokens, `POST /admin/tls/jwks` and
`PUT /admin/tls/jwks/{id}` apply the same rules a fetched JWKS gets. They
return `400 Bad Request` with `jwks_json is not a usable key set: ...` when the
document:

- is not a JSON object with a `keys` array, or exceeds 1 MiB or 256 keys;
- contains a duplicate usable `kid`;
- contains no usable signing key. Usable means a non-empty `kid`, `use` absent
  or `sig`, `key_ops` absent or including `verify`, and a supported RSA
  (2048-bit or larger), P-256/P-384 EC, or Ed25519 key whose `alg` (if present)
  names a signature algorithm. Ed25519 is refused while FIPS mode is enforced.

Before this release any document with a non-empty `keys` array was accepted,
symmetric (`kty: oct`) keys included.

**Operator action:**
- Re-upload any automation fixture that stored a symmetric or otherwise
  unusable JWKS through these endpoints, with a real public signing key.
- Records already in the store are not rewritten. A record that holds no usable
  key makes every consumer that references it refuse tokens.
- In CP/DP deployments, point the CP and every data plane at one shared
  `FERRUM_TLS_MANAGED_STORE_PATH` volume before referencing a managed JWKS
  record. A data plane whose store lacks the record refuses that provider's
  tokens.

### EgressGateway `HTTP2`/`GRPC` ports follow the DestinationRule (#7236)

The EgressGateway used to originate verified TLS to every external
`ServiceEntry` port declared `HTTP2` or `GRPC`, and a DestinationRule
`tls.mode: DISABLE` could not turn it off. It now follows Istio: `HTTP`,
`HTTP2`, `GRPC` and undeclared-protocol ports are plaintext (gRPC over h2c)
unless the effective DestinationRule `tls.mode` for the host is `SIMPLE`,
`MUTUAL` or `ISTIO_MUTUAL`. The effective mode is the `portLevelSettings` entry
for the ServiceEntry port, else the top-level `trafficPolicy.tls`. `TLS` ports
are unchanged and always re-originate TLS. `ISTIO_MUTUAL` on an egress host
presents the file-based gateway SVID; without `FERRUM_GATEWAY_SVID_*` paths the
slice is refused, so use `MUTUAL` or `SIMPLE` for external hosts.

**Operator action:** for every external `GRPC`/`HTTP2` host the gateway must
reach over TLS, add a DestinationRule in the ServiceEntry's namespace (or the
gateway's, or the root namespace):

```yaml
apiVersion: networking.istio.io/v1
kind: DestinationRule
metadata:
  name: api-example-com
spec:
  host: api.example.com
  trafficPolicy:
    tls:
      mode: SIMPLE
```

An `HTTP` port that already carries such a rule now originates TLS as well.
The rule also applies to a `resolution: STATIC` ServiceEntry, whose upstream is
now named with the ServiceEntry host.

### An absent `targetPort` means the service port everywhere (#7236)

Sidecar inbound routes for a native or file `MeshService` port without
`target_port` used to pick a container port by shared port name, then equal
port number, then the workload's only port. They now use the service port, like
the outbound, east-west and NodeWaypoint paths. Kubernetes-sourced services are
unaffected because the API server always sets `targetPort`. **Operator action:**
add `target_port` to native/file service ports whose container listens on a
different port.

### Sidecar identity narrowing is on by default (#7243)

`FERRUM_MESH_SIDECAR_IDENTITY_NARROWING` now defaults to `true`. With
`FERRUM_MESH_SIDECAR_ENFORCED=true`, `slice.workloads` holds only the SPIFFE
identities referenced by the services the applicable Sidecar admits.
**Operator action:** if a workload relies on identities outside its Sidecar
egress scope, admit those services in the Sidecar, or set
`FERRUM_MESH_SIDECAR_IDENTITY_NARROWING=false` on the control plane (and on
file-source data planes) to keep namespace-wide identity lists.

### NodeWaypoint VirtualService HTTP routes and ConfigSync revision 5 (#7233)

`MeshConfig` gained `virtual_service_http_routes` and `MeshSlice` gained
`http_routes`, which moved the ConfigSync protocol revision to 5 (0.9.21 ships
revision 6; see [ConfigSync revision 6](#configsync-revision-6-7417)): upgrade
CPs and DPs together. A mesh data plane from an older build refuses slices from a newer
control plane (`invalid_slice_json`) and keeps its last-good slice until it is
upgraded. On NodeWaypoint, mesh-bound VirtualService `http[]` routes in the
waypoint's namespace now take effect: their in-mesh destinations dial over the
NodeWaypoint transport, a route whose destination is an in-cluster Service the
waypoint does not model (including a two-label `<svc>.<ns>` host), or whose
direct external backend has a TLS-originating or wildcard DestinationRule, is
refused (the host keeps its Service route when one exists), a weighted split that names a
DestinationRule-governed Service or external host is dispatched leg by leg
(#7387; see the section below), a malformed or empty `spec.gateways` no longer counts
as `mesh`, and when a merged route's `mesh_route_dispatch` rules can select a
destination other than the route's own, each destination's `AuthorizationPolicy`
(CUSTOM delegations included) decides the requests that reach it (#7383): a
branch its destination's policy admits is served, one it refuses answers with
that policy's refusal, and a destination the route's candidate table does not
name is refused. See
[Per-destination authorization for dispatch branches](mesh.md#per-destination-authorization-for-dispatch-branches). Review VirtualServices bound to the mesh before upgrading
NodeWaypoints.

### Weighted splits across DestinationRule-governed Services (#7387)

On a NodeWaypoint, a VirtualService weighted split that names a Service a
DestinationRule governs is no longer refused. It is served leg by leg (see
[Weighted splits across DestinationRule-governed Services](mesh.md#weighted-splits-across-destinationrule-governed-services)),
unless it cannot be represented: a split with an unmodeled, unreachable or
cross-namespace Service leg, more than 32 legs, more than 64 candidate
destinations, more than 64 leg-dispatched splits on one route, a residual
or upstream id already in use is still refused, and the host keeps its Service
route. An external leg a wildcard DestinationRule covers is dispatched on its
own residual leg with the winning rule, TLS origination included (#7395).

- **Policy per leg.** Each leg gets only its own Service's DestinationRule.
- **Authorization per leg.** Each leg's own AuthorizationPolicy, CUSTOM checks
  included, decides the requests that reach it. A DENY that names one leg's
  workloads used to refuse the whole split route; it now refuses only that
  leg's share of requests.
- **Connect timeout.** A DestinationRule's top-level `connectTimeout` now
  applies to the destination a `mesh_route_dispatch` rule or leg selects. A
  route that can reach several destinations keeps its own connect timeout for
  destinations whose rule sets none.
- **`weighted_splits` key.** `mesh_route_dispatch` gains `weighted_splits`
  (legs may set `originate_tls`); the data plane writes it, and a slice that
  already carries it on a VirtualService route is refused.
- **External hosts and TLS origination.** A split whose external host an exact
  DestinationRule names is dispatched leg by leg as well, and an external leg
  whose rule asks for TLS origination (`SIMPLE`, `MUTUAL`, `ISTIO_MUTUAL`,
  per-port precedence) is now dialed over TLS; it used to be dialed in
  plaintext. A route whose *direct* external backend has such a rule is refused
  instead (no DestinationRule applies to a direct backend); move TLS
  origination for that host to an EgressGateway.
- **Wildcard DestinationRules.** Wildcard DestinationRule hosts are applied on
  the data plane (#7395). A NodeWaypoint VirtualService route whose external
  split leg a wildcard rule covers is dispatched leg by leg, and the winning
  rule for that host (TLS origination and connection policy included) applies
  to that leg. A route whose *direct* external backend a wildcard rule names is
  refused (`wildcard_direct_backend_refused`), since no rule can apply to a
  direct backend: route such hosts through an EgressGateway.

Review AuthorizationPolicies on Services that weighted splits name before
upgrading NodeWaypoints.

### `cors`: Public Suffix List refreshed to `psl` 2.1.255 (#7402)

The bundled Public Suffix List moves to `psl` 2.1.255 and the regenerated CORS
ancestor index gains `amba.host` (the list now carries rules beneath it). With
`allow_credentials: true`, the wildcard origin `"*.amba.host"` is now
refused as effectively universal, so a config that carries one fails
validation the same way as the matchers listed under PR #6639. Use exact
origins, or drop credentials for that matcher.

## Upgrading to 0.9.20

0.9.20 was published on 2026-11-03 UTC from commit
`e4a606a00352674daaef08636e3e359e6c48ba18` and follows published 0.9.19
directly; see the [publication record](releases/v0.9.20-publication.md). It closes plugin and mesh Telemetry configuration at every
depth and collects mesh, gRPC and HTTP correctness fixes. Some sections below
refuse configuration or traffic that 0.9.19 accepted, so review every section
before upgrading. The `V001` baseline checksum is unchanged from 0.9.19, so a
0.9.19 database is not refused on migration-history grounds. Stored
configuration the sections below now refuse still fails validation when it is
loaded, so fix or remove it first. CP/DP must run the same build, and the
ConfigSync revision remains `3`. The matching
[`contracts-edge-0.9.20`](https://github.com/ferrum-edge/ferrum-contracts/releases/tag/contracts-edge-0.9.20)
release was published on 2026-11-03. Move downstream contract pins when
each consumer adopts 0.9.20.

### Plugin configs reject unknown keys in nested objects (#6967, issue #6616)

Plugin configs were already closed at their root. Nested objects that used to
ignore unknown keys now reject them, including `workload_metrics` tracing
providers, metrics and `tag_overrides`, and `mesh_authz` policy scopes,
target-ref attachments, `ext_authz_providers`, `request_authentications`,
`peer_authentications`, `multi_cluster` and `node_waypoint_route_upstreams`.
Remove misspelled or obsolete nested keys from stored plugin configs and
config files before upgrading; operator-named maps such as header maps are
unchanged. The mesh slice root and `PeerAuthentication` are now closed
wherever they are decoded. A 0.9.19 data plane still tolerates unknown slice
members, so it keeps applying slices from a 0.9.20 control plane. From 0.9.20
on, a data plane refuses slices from a newer control plane that add a closed
member and keeps serving its last-good slice until it is upgraded: MeshSubscribe
admits any same major.minor peer, unlike ConfigSync's exact
[build identity gate](#build-identity-gate). Upgrade mesh control planes and
data planes together.

### Custom plugins must export `config_contract()` (#6967, issue #6616)

Every custom plugin must export
`config_contract() -> crate::plugins::PluginConfigContract` with example
configs, plus any free-form maps or embedded documents it accepts. A plugin
without it no longer compiles. The plugin test sweep validates each example,
rejects an unknown key injected into any nested object, and fails if
validation needs a Tokio runtime or spawns a task. Start background work in
`commit_background_tasks`, not the constructor. See
[Config contract](../CUSTOM_PLUGINS.md#config-contract).

### Mesh Telemetry documents and policy `targetRefs` are closed (#6972, issue #6616)

On native, file and Ferrum xDS mesh slices, a Telemetry resource rejects
unknown members at every level: the resource and its `config`, the `tracing`,
`metrics` and `access_logging` sections, tracing provider envelopes and their
`config`, `tag_overrides` entries and their `operation`, and the access-log
`filter`. Remove unknown members from Telemetry documents first. The OpenAPI
schema for policy `targetRefs` now requires `name` on every attachment and
`namespace` on `service` / `gateway`, matching runtime admission; clients
generated from the schema must send them.

### Stalled proxy clients are cut after 60 seconds (#6998, #7005)

The new `FERRUM_HTTP_CLIENT_WRITE_TIMEOUT_SECONDS` (default `60`, `0`
disables, at most `86400`) bounds how long a proxy client can stall a response:

- It closes a client connection whose socket accepts no bytes for that long
  while the gateway has bytes to write: HTTP/1.1, HTTP/2 connections whose
  socket stops accepting bytes, and upgraded WebSockets. Any accepted write
  re-arms it, and time spent waiting on a slow backend never counts.
- On the HTTP/2 frontends (h2c and ALPN `h2`) it also resets, with
  `RST_STREAM(CANCEL)`, a stream whose response has a chunk ready but gets no
  flow-control window from the client for that long. The connection and its
  other streams continue.

A client that genuinely pauses reading, or withholds HTTP/2 `WINDOW_UPDATE`,
for more than a minute, such as a stalled long download, now gets a truncated
response or a reset stream; raise the value or set `0` for such workloads.
Values above `86400` are refused at startup. HTTP/3 and admin listeners are
unchanged. See [configuration](configuration.md) for the exact rules.

### Waypoint RequestAuthentication follows the destination workload (#6961, issue #6670)

On a shared NodeWaypoint or ServiceWaypoint, RequestAuthentication is now
selected by the destination workload instead of the waypoint's own namespace
and labels. A selector RA that names a destination workload starts enforcing
JWT validation, token stripping and claim-header ownership on NodeWaypoint
Service routes for that destination, so requests that RA rejects and that
used to pass through the waypoint unchecked are now rejected. Conversely, a
route whose destination is selected by no RA with a usable JWT rule is
excluded from the waypoint's own RA instance, so a cross-namespace destination
that relied on the waypoint namespace's RA loses that JWT validation; add an
RA that selects the destination to keep it.

A route is refused with `503` when its destination is selected by a refused
RA, its reachable workloads are selected by different RA sets, it reaches a
modeled destination whose workloads cannot be resolved while destination RAs
exist, or its provider union exceeds what one `jwks_auth` instance can verify
(64 providers in total; one issuer's providers plus providers without an
`issuer` must total at most 8). An inbound HBONE relay, or a NodeWaypoint
transparent-capture connection, to a destination selected by a refused RA gets
`503`, and so does a NodeWaypoint relay whose destination cannot be resolved
while any refused RA is present. With the mesh-managed `mesh_authz`, relays to
other destinations now keep flowing instead of being blanket-refused; an
operator `mesh_authz` that replaces the managed one also replaces this check.
Review RAs that select workloads behind a waypoint, and the waypoint's own
RAs, before upgrading. See [RequestAuthentication](mesh.md#requestauthentication).

### NodeWaypoint rechecks capture sources per request (#6964, issue #6800)

A NodeWaypoint now resolves enrolled sources outside its subscription
namespace instead of refusing them as `UnknownPod`. It also rechecks the
source on every HTTP request and answers `403` once the pod is withdrawn, and
it refuses a captured TCP stream whose source is withdrawn, conflicted or not
yet enrolled at accept, counted in `/overload.node_waypoint_drops`, instead of
evaluating it with mesh-wide policy only. This includes a stream from a pod
whose enrollment is still propagating to the waypoint's slice, which is now
refused until the slice arrives. UDP/DTLS source attribution is unchanged: a
capture-only cross-namespace source's datagrams stay unattributed. No
configuration change is required.

### gRPC and gRPC-Web pre-routing refusals on HTTP/1.1 and HTTP/2 (#6965, #6969, issue #6943)

HTTP/1.1 and HTTP/2 pre-routing refusals now answer native gRPC with a
Trailers-Only status and gRPC-Web with a framed trailer status, matching
HTTP/3: URL length and native gRPC header limits (`RESOURCE_EXHAUSTED`),
query-parameter count, the protocol-header guard and Host/`:authority`
problems (`INVALID_ARGUMENT`), the per-IP concurrency limit
(`RESOURCE_EXHAUSTED`), 0-RTT and the retired listener (`UNAVAILABLE`), and
TRACE (`UNIMPLEMENTED`). gRPC-Web header-limit refusals keep the JSON `431`.
Clients that parsed the JSON `400` / `414` / `429` bodies for these gRPC
requests must read `grpc-status` instead. A CONNECT is never treated as gRPC:
refusals keep their HTTP status and JSON body, and a mesh HBONE CONNECT that
declares a gRPC or gRPC-Web Content-Type is refused with a plain `400`. No
configuration changes are required.

### gRPC failures observed after the client deadline report `DEADLINE_EXCEEDED` (#6973, #6979, issues #6022 / #6976)

A backend failure observed at or after a gRPC client deadline, such as a
grpc-java `CANCEL` that beats a late gateway timer, now ends as
`DEADLINE_EXCEEDED` instead of `UNAVAILABLE` and is not charged to circuit
breakers, passive health or the backend's HTTP/3 capability. Where two bounds
race, the earlier one owns the outcome. Alerts keyed on `UNAVAILABLE` for
deadline-bound calls may see fewer events. No configuration changes are
required.

## Upgrading to 0.9.19

0.9.19 was published on 2026-10-27 UTC from commit
`510ce7121c3d9754110d330a30a3bd9b7a7b278e`. It carries the changes prepared
for 0.9.18 on 2026-10-26 UTC. That immutable tag exists, but its production
ARM64 build failed and no GitHub Release was published, so upgrade directly
from 0.9.17 to 0.9.19. See the [ARM64 OOM recovery record](releases/v0.9.18-arm64-recovery.md).

The upgrade follows published 0.9.17 directly. It collects the plugin
production-launch hardening review together
with other security and correctness fixes. Many sections below refuse
configuration or traffic that 0.9.17 accepted, so review every section before
upgrading. The `V001` baseline checksum is unchanged from 0.9.17, so a 0.9.17
database is not refused on migration-history grounds. Stored configuration the
sections below now refuse still fails validation when it is loaded, so fix or
remove it first. CP/DP must run the same build, and the ConfigSync revision
remains `3`. The matching
[`contracts-edge-0.9.19`](https://github.com/ferrum-edge/ferrum-contracts/releases/tag/contracts-edge-0.9.19)
release was published on 2026-10-27; there is no `contracts-edge-0.9.18`.
Move downstream contract pins when each consumer adopts 0.9.19.

### `response_caching` refuses underscore-spelled transport fields in `ignore_request_headers` (#6913, issue #6887)

Remove `keep_alive`, `proxy_connection`, and `transfer_encoding` (in any ASCII
case) from `response_caching.ignore_request_headers` before upgrading; these
transport-owned names are now rejected at configuration admission. There is no
supported replacement ignore entry for these reserved fields. Runtime header
stripping and cache-key matching keep their documented exact field-name
semantics.

### `request_deduplication`: credential names reused through rename chains (#6914, issue #6884)

With `caller_partition: authenticated_identity`, keep credential query
destinations distinct from business parameters, and make sure each credential
name occurs once in the final query if token rotation must replay. Repeated
names now require byte-identical query values. Reused credential header names
that carry business data also require identical business values. Retained
operations whose corrected fingerprint differs return `409` for the rest of
their protection window. No configuration migration is needed.

### `a2a_gateway`: rewritten Agent Cards must be complete JSON (#6919)

Origins serving rewritten Agent Cards must return a complete JSON
representation rather than multipart byte ranges. No configuration migration
is required; previously retained responses are invalidated by the new
presentation-policy digest. Routes with `discovery.rewrite_agent_card_urls:
false` keep their existing handling.

### `ldap_auth` `member_of`: one 16-attempt proof budget per request (#6922, issue #6893)

Directory failover and stale-cache fallback no longer reset the fixed
16-attempt proof budget. Requests that previously relied on more than 16
attempts in total now receive `500`. Resolve ambiguous required-group names
(prefer a directory-unique `group_attribute`) and directory availability
problems. No configuration field or schema changes.

### `hmac_auth` RFC 9421: authority-form `@request-target` (#6925, issue #6890)

RFC 9421 clients that cover an authority-form `@request-target` must sign the
exact CONNECT `host:port` target, including original case and IPv6 brackets.
For a pathless target, `@path` remains `/` and `@query` remains `?`. HBONE
CONNECT remains incompatible with `hmac_auth` because its DATA is tunnel
traffic. The replay-prune memory fix needs no configuration or backend
migration.

### `opa`: `decision_request_headers` and credential publishers need distinct names (#6926)

Before upgrading, give `opa` `decision_request_headers` and credential
publishers distinct backend-visible header names. Names are compared
case-insensitively with `_` and `-` treated as equivalent. WAF
`global_exemptions.header_present`, `openapi_validator`
`bypass.header_present`, MCP session headers, and custom credential publishers
now take part in admission alongside authentication plugins. Changing
`fail_open` does not permit a conflict.

### `request_transformer`: request digests and outbound `Content-Length` rewrites (#6927, issue #6898)

Do not rely on outbound `Content-Length` rewrites to preserve
`Content-Digest`, `Repr-Digest`, `Digest`, or `Content-MD5` behind
`request_transformer` body rules. Only retained original client zero-length
framing supplies that exemption. Routes whose backend requires a client
request digest must avoid body rules that may rewrite the request. No
configuration syntax changes; logs now reflect pre-body late non-JSON relabels
while preserving actual body-hook outcomes across finalized-egress overlays.

### `security_headers`: duplicate backend STS/nosniff spellings emit one field (#6929)

With `override_existing: false`, duplicate backend `Strict-Transport-Security`
and `X-Content-Type-Options` spellings now emit one lowercase field. When
several backend copies are effective, the bytewise-first header-name spelling
supplies the value; emit a single upstream field to choose a particular
policy. `X-Frame-Options` combinations that jointly deny framing, and
effective HSTS values containing quoted extensions, are preserved.
Configuration fields and strict HSTS admission are unchanged.

### `jwt_auth`: replace the whole rotation array of a quarantined credential (#6930, issue #6902)

Replace the entire JWT rotation array with new, distinct secrets on every
former holder of a quarantined credential. Reusing a previously unique
secondary key from that removed array now stays quarantined in the running
process. History is still bounded and process-local; restarts, CP full
reloads, stripped DP snapshots, and eviction are not substitutes for rotation.
Concurrently staged updates that meet newly tainted keys retry from the
authoritative source.

### Custom plugins: one lowercase entry per plugin-written request header (#6932, issue #6899)

Update custom plugins to write one lowercase entry per request field. If
several case variants remain, list and extension values now join
deterministically, and known singletons prefer lowercase, otherwise the
byte-wise smallest key; policies and CUSTOM providers judge that same
forwarded value. See [plugin-written request header
names](plugins.md#plugin-written-request-header-names) for the singleton
inventory. Ordinary client wire-header repetition is unchanged.

### `api_chargeback`: preallocated overflow rows and reload refusal (#6934, issue #6891)

Size `max_retained_bytes` for at least twice the expanded overflow matrix,
including global unknown-proxy fallback rows. Unused preallocations consume
estimated bytes. Charged aggregate series stay pinned while a cache generation
needs their rows and become eligible for ordinary collection/TTL eviction
after those owners retire. A node keeps its entire live configuration when
missing fallback rows cannot fit under a reload's budget; raise the budget, or
collect or evict retired history, before retrying. A lower budget with every
fallback row already present is still allowed and drains existing state
without deleting it.

Zero-byte WebSocket bandwidth disconnects create no retained billing row.
Later payload activity remains attributable to the consumer, and zero-byte
HTTP calls and stream connections still count normally. `/charges` body
hand-offs do not prove collector ingestion; use `api_chargeback_sink` for
durable billing.

### Global `correlation_id` applies to unmatched routes (#6938, issue #6907)

Existing global `correlation_id` configurations now apply to unmatched routes
as well as matched traffic. Expect the configured echoed ID header on
route-miss responses when `echo_downstream` is enabled, and the canonical
`request_id` in global stdout access records even when echo is disabled. No
configuration migration is required; proxy and proxy-group policies still
apply only after route matching.

### Native gRPC protocol-header refusals on HTTP/1.1 and HTTP/2 (#6940)

Clients that interpret native-gRPC protocol-header validation failures on
HTTP/1.1 or HTTP/2 must read `grpc-status: 3` and `grpc-message: Protocol
header violation` from the HTTP 200 Trailers-Only response. Ordinary HTTP and
WebSocket handshake refusals still use HTTP 400. No configuration changes are
required.

Mesh WebSocket peers now receive queued policy Close frames during orderly
backend teardown. No configuration change is required; a non-cooperative
backend adds at most a bounded 100 ms transport drain.

### `adaptive_concurrency`: intermediate retry samples follow backend-only timing (#6941, issue #6911)

Intermediate `adaptive_concurrency` retry samples now follow the existing
backend-only timing contract: the originating direct-HTTP/2 client-upload gate
is excluded, and a new retry timer ignores an earlier attempt's gate. No
configuration changes are required; final-attempt timing and failure backoff
keep their prior behavior.

### `waf` governs bodies on every method and inspects gRPC per message (PR #6813)

- Request bodies are no longer gated by `body_methods`: a request on any
  method except `CONNECT` is buffered and scanned whenever a body may follow
  its head (a `Content-Type`, HTTP/1.1 `Content-Length` > 0 /
  `Transfer-Encoding`, an HTTP/2 HEADERS frame without END_STREAM, or any
  HTTP/3 request), and any non-empty finalized body is decided. Under an
  enforcing body policy this buffers HTTP/3 `GET`s too. A `GET` / `SEARCH` / `PROPFIND` body that an enforcing rule (or
  `on_unlisted_content_type`) would refuse on `POST` is now refused too.
- Framed gRPC / gRPC-Web bodies the WAF scans (`application/grpc+json`,
  `application/grpc-web+json`, or every gRPC type with `inspect_binary_body`)
  are inspected per message. Under an enforcing body policy a
  `grpc-encoding`-compressed message is refused (`403` /
  `PERMISSION_DENIED`); have clients of those routes send uncompressed
  messages, or exempt the route. A body under such a type that is not a
  well-formed frame sequence is refused the same way rather than scanned as
  one document.
- A response relabeled `text/event-stream` by the `sse` plugin's
  `wrap_non_sse_responses` (or a response transformer) is now scanned by the
  response-body rules instead of skipped.
- `global_exemptions.header_present` now also suppresses the `block` values of
  `on_body_too_large`, `on_unlisted_content_type`,
  `on_unlisted_response_content_type`, and `on_scan_timeout`.
- Non-canonical exact or `prefix*` `global_exemptions.paths` entries (a percent
  escape, `\`, a dot segment, or `//`) are refused at load. They never matched;
  replace them with the canonical path.

### `ai_federation`: unrepresentable generation controls are refused, provider timeouts capped (PR #6816)

The translating providers (`anthropic`, `google_gemini`, `google_vertex`,
`aws_bedrock`) used to drop OpenAI fields they could not express and still
answer `200`. They now map what they can (Gemini/Vertex: `response_format`
JSON modes, `n > 1`, `seed`, non-zero penalties; Anthropic:
`parallel_tool_calls: false`) and refuse the rest before any provider call.
With `fallback_enabled` the next matching provider is tried; when none can
represent the control the client receives `400` with
`code: provider_translation_failed` naming the field. Clients that sent, for
example, `response_format` to Anthropic, `seed` to Bedrock, `logprobs: true`,
`tools[].function.strict: true`, `reasoning_effort`, `reasoning`, `verbosity`,
or a schema-less `json_schema` must drop the field for those providers, route
the model to a provider that supports it (OpenAI-compatible providers and
Cohere still receive the body unchanged), or add such a provider as a
fallback. A `strict: true` JSON schema routed to Gemini/Vertex must stay
inside the enforced keyword subset listed in `docs/plugins.md`; set
`strict: false` to forward any schema as guidance. Neutral values (`n: 1`,
zero penalties, `logprobs: false`, `parallel_tool_calls: true`) are unaffected.

Per-provider `connect_timeout_seconds` and `read_timeout_seconds` now accept
`1`–`86400`. A configuration with a larger value fails validation and
admission; lower it (use `streaming.read_timeout_seconds: 0` for an unbounded
streaming budget).

### `request_deduplication`: live in-flight ceiling and `v7` logical keys (#6818)

`request_deduplication` now hard-caps live local in-flight markers with the new
`max_inflight_entries`, which defaults to `max_entries`. When the ceiling is
reached, a request with a **new** idempotency key is refused with `503`
(`Idempotency in-flight capacity is saturated`); keys already tracked still
replay or conflict. If an instance sets a small `max_entries` to bound
completed-response retention while serving more concurrent idempotent requests
than that, set `max_inflight_entries` explicitly to the concurrency the route
must admit before upgrading.

Logical keys move from `v6:` to `v7:`, because the matched route's
response-header policy left the key for the request fingerprint. Local state
starts empty after a restart anyway; in `sync_mode: redis`, records written by
the previous binary under `v6:` keys are not consulted. Any cutover, including
an atomic, fully drained replacement of every gateway, therefore loses
coordination with every still-valid old record: a retry of an operation that
completed under a `v6:` key within its replay TTL executes again on the new
binary. Draining only settles in-flight work; it does not protect retries of
completed operations. Deployments that need that protection must keep old-key
retries on the old deployment until the longest replay TTL has elapsed, rely on
backend idempotency for that window, or explicitly accept the re-execution
window. The old records expire on their own TTL.

### `soap_ws_security`: `${...}` passwords, evicting shared Redis, SAML conditions (#6820)

- A `username_token.credentials[].password` of exactly
  `${FERRUM_PLUGIN_SECRET_<NAME>}` is now resolved from that environment
  variable at admission. A literal password of the shape `${...}`, or a
  reference to any other variable, is refused at admission. Change such a
  literal password, or move the secret into a `FERRUM_PLUGIN_SECRET_<NAME>`
  variable (directly or through `_FILE` / `_VAULT` / `_AWS` / `_AZURE` /
  `_GCP`) set on every node that constructs the plugin, CP included.
- `nonce.replay_scope: shared` now requires a Redis that cannot evict claims:
  `maxmemory: 0` or `maxmemory_policy: noeviction`, proven with `INFO MEMORY`
  (grant `INFO` to the ACL user). An evicting endpoint fails every SOAP replay
  claim closed (`401`) until its policy is fixed and the plugin is reloaded.
- SAML assertions carrying a condition other than a standard-shape
  `AudienceRestriction`, `OneTimeUse`, or `ProxyRestriction` (including
  `xsi:type`-derived or extended standard conditions) are now rejected.
- Governed envelopes with more than 64 attributes on one element, an
  attribute name over 128 bytes, a namespace declaration name over 70 bytes,
  a namespace URI over 2048 bytes, more than 256 namespace declarations in
  scope at one element, more than 256 distinct namespace bindings, or parser
  comparison work beyond 32 × envelope length
  are now refused with
  `400` (`xml_namespace_bounds`) before parsing.

### `ai_stream_router`: refused configurations, requests, and provider TLS isolation (#6824)

Re-run `ferrum-edge validate` on every `ai_stream_router` config. These were
admitted before and are now configuration errors: `anthropic_version: ""`
(omit it or use `null` for the default), an endpoint with `user:password@`
userinfo or a `#fragment`, `default_max_tokens` on any provider other than
`anthropic`, and a `google_gemini` endpoint without `{model}` whose
`model_patterns` is anything but the single model name the URL path names —
add `{model}` to the endpoint or narrow the patterns.

Clients that relied on silently dropped parameters now receive an
OpenAI-shaped `400` naming the parameter: a non-integer or non-positive
`max_tokens` / `max_completion_tokens`; `logit_bias` (non-empty),
`logprobs: true`, or `top_logprobs`; for Anthropic, `n > 1`, non-zero
`presence_penalty` / `frequency_penalty`, `seed`, or a JSON `response_format`;
for Gemini, `parallel_tool_calls: false` with callable tools or a strict
`json_schema` that uses keywords Gemini does not enforce. Anthropic extended
thinking (`enabled` or `adaptive`) is refused with callable tools or on a
tool-result continuation; send `tool_choice: "none"` or disable thinking for
tool turns. Anthropic requests without an output bound still forward `4096`
unless the provider sets `default_max_tokens`.

A claimed Anthropic `2xx` response that is not `text/event-stream` now fails
closed with a `502` instead of streaming provider-native bytes. An `https`
provider without `inherit_backend_tls: true` is verified against the built-in
public roots only: a private `FERRUM_TLS_CA_BUNDLE_PATH` no longer applies, so
an internal provider behind private PKI must set `inherit_backend_tls: true`
(which keeps the proxy's resolved TLS and its global fallbacks), and the
global backend client certificate is no longer presented to third-party
providers.

### `jwks_auth`: issuer-less `require_mtls_binding` providers need bound siblings (#6828)

A `jwks_auth` provider that sets `require_mtls_binding: true` but no `issuer`
is now rejected at configuration load when any other provider in the same
plugin instance does not also set `require_mtls_binding`. Without an issuer
realm, the unbound sibling could accept the bound provider's tokens without
the client certificate. Before upgrading, run `ferrum-edge validate` against
your configuration; to fix a refused instance, pin the exact `issuer` on the
mTLS-bound provider (recommended), set `require_mtls_binding` on every
provider, or move the providers into separate plugin instances on their own
routes. Instances whose providers all pin an issuer, or that have a single
provider, are unaffected.

### `response_caching` no longer admits `401` / `407` as cacheable statuses (#6830)

`cacheable_status_codes` now refuses `401` and `407` at admission, alongside
`1xx`, `206`, and `304`. A cached `401` / `407` could only be replayed without
its authentication challenge (`WWW-Authenticate` is stripped from retained
entries as per-response state, and `Proxy-Authenticate` is hop-scoped), which
clients cannot act on. Remove `401` and `407` from every `response_caching`
`cacheable_status_codes` list before upgrading; a config that still lists
either fails validation and, under `KeepLastKnownGood`, is not applied on
reload. No other migration is needed — these responses are simply forwarded
uncached.

### `oidc_relying_party` session context, logout, discovery, and redirects (PR #6833)

- **Users sign in again once.** The session and pending-login encryption
  context now covers only what a session asserts, so every cookie issued by the
  previous release is refused and the browser is sent through login. After the
  upgrade, changing presentation or admission settings (challenge statuses,
  redirect allowlist, cache sizes, logout settings, `max_cookie_bytes`) no
  longer signs users out.
- **Logout needs a same-origin request.** Link to `logout_path` from pages on
  the same origin or submit a same-origin `POST`. A `GET`/`HEAD` without
  `Sec-Fetch-Site: same-origin` or `none`, or a cross-site `POST`, now answers
  `403` and changes nothing; non-browser clients should `POST`.
- **Discovery must report the configured issuer.** Set `providers[].issuer` to
  exactly the `issuer` member of the discovery document (including any trailing
  slash). HTTPS endpoints on other origins are now accepted.
- **Paths and redirect entries are validated.** `callback_path` and
  `logout_path` must be canonical request paths (no percent-escapes, `//`, dot
  segments, or backslashes); update `redirect_uri` to match.
  `trusted_redirect_hosts` entries must be `host` or `host:port`; list
  `host:8443` explicitly for a non-default port, and keep the redirect target
  on `redirect_uri`'s scheme.

### `ai_tool_governor`: cleartext approval endpoints need an explicit opt-in (#6835)

An `ai_tool_governor` `approval.endpoint_url` that uses `http://` is now
admitted only when its host is a loopback IP literal (`127.d.d.d` or `[::1]`, a
co-located sidecar; URL userinfo is ignored for this check). A configuration
whose cleartext approval endpoint points anywhere else is rejected at admission
(admin API `400`, file-mode startup failure). Before upgrading, move the
approval service to `https://`, or set `approval.allow_plaintext: true` to keep
the cleartext channel knowingly. No other approval field changes meaning.

### `oauth2_introspection` `private_key_jwt` assertion audience (#6840)

A `private_key_jwt` client assertion now carries `aud` = the resolved
introspection endpoint URL (the configured `introspection_endpoint`, or the
endpoint OIDC discovery resolved) unless the new
`providers[].client_auth.client_assertion_audience` is set. It no longer
follows `providers[].issuer`. Providers without `issuer` already used the
endpoint and are unaffected. If a provider pins `issuer`, uses
`private_key_jwt`, and its authorization server expects the issuer
identifier as the assertion audience, add
`client_assertion_audience: "<issuer>"` to its `client_auth` before
upgrading; otherwise every uncached introspection call is refused by the
authorization server and the gateway answers `503`.

### `a2a_gateway` rewrites GRPC and HTTP+JSON card interfaces (PR #6841)

With `discovery.rewrite_agent_card_urls` enabled (the default), Agent Cards now
advertise the gateway for every transport it fronts. `GRPC` interface URLs
(and a `GRPC`-preferred top-level `url`) become `discovery.public_base_url` (or
the admitted forwarded origin), and `HTTP+JSON` / `REST` URLs become that base
plus `endpoint.path`, alongside the JSON-RPC URLs that were already rewritten.
Card signatures are dropped whenever a URL changes, so cards that were
previously forwarded still signed because only GRPC/REST interfaces differed
are now re-served unsigned. Make sure your gateway listener serves gRPC and
the REST binding at those addresses. Interfaces on any other transport are
unchanged. To publish backend cards exactly as written, set
`discovery.rewrite_agent_card_urls: false`.

The same release also refuses a JSON-RPC request whose final backend-visible
body changes Agent Card or streaming class after `a2a_gateway` admitted it (for
example a `request_transformer` rule that rewrites `method`), or whose final
body grows past `detection.max_request_body_size` or stops being a JSON
document. A body rewrite that keeps the operation within one class is still
admitted.

`a2a_gateway`'s replay-provenance digest moved to a new version, so
`request_deduplication` / `response_caching` representations retained before
the upgrade on a proxy with `a2a_gateway` no longer replay: a retry under a
previous idempotency key answers `409 Conflict` until the record expires, and a
cached response is re-fetched.

### `api_chargeback` budget bounds and WebSocket billing basis (PR #6842)

`api_chargeback` now refuses `cleanup_interval_seconds` above `31536000`
(one year). To disable periodic cleanup, use `0`, not a huge interval.

The aggregate overflow rows the configured proxies and pricing tiers can
create are now reserved, plus equal headroom for a pricing reload. That covers
one row per priced status, one shared status-`0` row when bandwidth is priced,
and one row per stream proxy. Admission refuses a `max_retained_bytes` smaller
than twice that matrix: a validation error names both numbers, so raise the
budget if it appears. A reload is also refused when its new overflow rows do
not fit beside the billing state the live registry already retains, for
example a repricing while the registry is saturated. Raise
`max_retained_bytes`, or let retained rows be collected and evicted, then
retry. The check runs where each node builds the plugin generation it serves,
so `ferrum-edge validate` and control-plane validation do not report it. A
reload that only lowers `max_retained_bytes`, while every reserved overflow row
already exists, is not refused; occupancy drains through eviction as before.
The reserved bytes are no longer available to per-identity rows. In the overflow row, bandwidth recorded at a status no tier
prices is filed under status `0`.

An instance with nonzero `bandwidth_pricing` now forces its proxy's WebSocket
sessions onto the parsed relay. `FERRUM_WEBSOCKET_TUNNEL_MODE` raw copy no
longer applies to that proxy, and bandwidth is billed on payload bytes rather
than wire bytes. Invoices for tunnel-mode deployments therefore drop by the
WebSocket framing overhead, and sessions stopped by gateway policy are no longer
billed zero bytes. Such an instance is refused on a proxy with
`websocket_permessage_deflate: passthrough`; switch that proxy to `strip` or
`terminate`, or remove bandwidth pricing from the instance. gRPC calls whose
terminal status the gateway cannot read (for example a compressed gRPC-Web
trailer frame) are now billed at the `500` tier by both `api_chargeback` and
`api_chargeback_sink`.

Idle rows are now evicted only together with every row sharing their consumer,
proxy, and currency. They become evictable only after two delivered `/charges`
responses have included their current counters, so expect idle rows to linger
one collection interval longer. Neither change needs action.

### `serverless_function` Lambda errors, AWS credentials, and ceilings (PR #6843)

- **Lambda Invoke API failures follow `on_error`.** For `provider: aws_lambda`,
  a non-2xx Invoke API status (429 throttling, 403 access denied, 404 missing
  function, 413 oversized payload, 5xx) is now the invocation failure
  `lambda_service_error` in every mode. Terminate mode no longer returns the
  AWS status and error body to the client: `on_error: reject` answers the
  configured `error_status_code` (default 502) with the fixed error body, and
  `on_error: continue` proxies to the backend. Clients or alerts that keyed on
  a passed-through Lambda 429/403 should key on the configured status or the
  `serverless_function.<id>.error_class` metadata instead. Native gRPC
  terminate now honors `on_error: continue` for these failures. Azure and GCP
  HTTP triggers are unchanged.
- **AWS header-bearing credentials are validated at admission.** An
  `aws_access_key_id` or `aws_session_token` — in the config or in
  `AWS_ACCESS_KEY_ID` / `AWS_SESSION_TOKEN` — containing NUL, CR, LF, or another
  control byte other than horizontal tab is refused at load. Such a value
  previously failed every invocation; strip the stray newline (a common
  copy-paste artifact) from the secret.
- **Bounded ceilings.** `timeout_ms` above 900000 (15 minutes) and
  `max_response_body_bytes` above 67108864 (64 MiB) are refused at load. Lower
  any larger value before upgrading.
- **Optional, no action needed:** `aws_credentials: default_chain` (builds with
  `secrets-aws` / `cloud-secrets`) lets IRSA, ECS task role, or EC2 instance
  profile deployments drop static keys, and `payload_format:
  aws_api_gateway_v2` fronts existing API Gateway HTTP API Lambda handlers.

### `body_validator`: response status scope, media-type defaults, per-method entries (#6845)

- **Response validation is limited to `2XX` by default.** A backend error
  document (`4xx` / `5xx`) is no longer judged against the success schema and
  replaced by a `502`. To keep validating error statuses, set
  `response_status_codes`, for example `["2XX", "4XX"]` or `[200, 422]`.
  Partial (`206`) and delta (`226`) responses are never validated.
- **Structured-suffix media types are validated by default.** The defaults now
  include `application/*+json` and `application/*+xml`, so
  `application/problem+json`, `application/vnd.*+json`, and
  `application/soap+xml` bodies are validated where they previously passed
  through. To restore the old set, list it explicitly:
  `["application/json", "application/xml", "text/xml"]`.
- **An empty `content_types` / `response_content_types` list is refused.** It
  used to mean "every valid media type". Omit the field for the defaults, or
  list the media types to validate.
- **`protobuf_method_messages` entries are direction-authoritative.** An entry
  that sets only `response` (or only `request`) no longer validates the other
  direction against `protobuf_request_type` / `protobuf_response_type`. To keep
  the old behavior, name the type for both directions in that entry.
- **Protobuf validation is broader and bounded.** It now also covers gRPC-Web
  (binary and text) in both directions, so translated gRPC-Web responses are
  validated. Per-method request rules now apply on HTTP/3 and generic
  dispatch. Unenrolled gRPC methods now keep streaming. A message over 50000
  nested messages, 1048576 field values, or 32 levels is refused for every
  descriptor pool. A proto2 closed-enum number outside the declared set no
  longer satisfies `required`. When the aggregate decode budget is exhausted,
  the plugin answers `503` / `RESOURCE_EXHAUSTED`.
- **New options.** `enforcement_mode: log_only` lets you roll out a schema
  without rejecting traffic. `reject_unsupported_media_types: true` refuses
  ungoverned request bodies with `415`. Violations are recorded as
  `body_validator.{request,response}_{outcome,status,detail}` metadata, and
  these keys are on the built-in log allowlist.

### `ldap_auth`: authoritative group attribute and stricter admission (PR #6846)

`group_attribute` now decides required-group membership on its own. A group
entry whose returned `group_attribute` value does not match no longer passes
through its CN, and a configured non-`cn` attribute that the directory omits
fails closed. Before upgrading, check that your directory returns
`group_attribute` for every required group and that its value equals the
`required_groups` entry (for Active Directory, prefer the domain-unique
`sAMAccountName`). A deployment that relied on the CN fallback with
`group_attribute: sAMAccountName` must either list the `sAMAccountName` values
in `required_groups` or switch to `group_attribute: cn`. Users who reach a
required AD group only through nested groups also need
`group_membership_mode: ad_in_chain`.

`search_base_dn`, `group_base_dn`, and DN-shaped `bind_dn_template` /
`service_account_dn` must be RFC 4514 DNs, and attribute fields must be
RFC 4512 attribute descriptions. Escape any `=`, `<`, `>`, or `"` inside a DN
value (`\=` or `\3D`), remove stray spaces from attribute names, and replace an
`ldap_url` port of `0`. Run `ferrum-edge validate` to find affected
configurations.

### `ai_rate_limiter`: body-based classification and AI-only budget scope (#6847)

`ai_rate_limiter` now buffers and classifies every uncompressed `POST` from
its body, not its `Content-Type`. On a route that mixes AI and non-AI traffic,
review these effects before upgrading:

- AI bodies sent with a non-JSON label (or none) are now reserved and charged.
  Clients that relied on that gap will start receiving `429`s at the budget.
- A JSON `POST` the gateway cannot parse is now a fail-closed AI candidate:
  under the default `on_unmetered_response: charge_estimate` a `2xx` without
  token usage is answered with `502`. Upstreams normally reject malformed JSON
  with a `4xx`, which still just releases; scope the limiter to AI routes if a
  backend legitimately accepts such bodies.
- `GET` and other out-of-scope requests no longer consult the budget, so they
  are no longer refused with `429` once AI traffic exhausts it, or with `503`
  during a Redis outage.
- With the new `model_limits`, an AI call whose model cannot be read before
  dispatch is refused (`415` for a still-compressed body, `400` for an
  unparseable one); co-locate `compression` with `decompress_request: true` on
  such routes.

Budget `429`s now carry `Retry-After: <window_seconds>`. The new optional
`consumer_limits`, `model_limits`, and `media_token_estimate` fields default to
the previous behavior. Existing configurations need no edits.

### `compression`: stricter list admission and length-gated large-limit behavior (#6848)

Plugin config validation now refuses a `compression` instance whose
`algorithms` repeats an algorithm (`["br", "brotli"]` included), whose
`content_types` repeats a rule (compared case-insensitively) or lists more
than 64 rules, or whose `content_types` contains `*` anywhere other than a
whole subtype (`*/*`, `*/json`, `application/vnd.*+json`). Remove the
duplicates; replace a `*/*` rule with the explicit types to compress, or with
`type/*` ranges such as `text/*`, which are now matched. Validate configs with
`ferrum-edge validate` before cutover.

Deployments with `FERRUM_MAX_RESPONSE_BODY_SIZE_BYTES=0` or above 32 MiB used
to get no gateway compression at all. Compression now applies to responses
whose backend declares a `Content-Length` within the ceiling, so client-visible
`Content-Encoding` and response sizes change for those responses; chunked or
larger responses still stream uncompressed. To keep the old behavior, remove
the `compression` plugin from those proxies. Expect a construction-time
warning naming the limit.

Negotiation now ignores `request_transformer` rewrites of `Accept-Encoding`
for the client response. A rule that set or removed that header to steer the
gateway's response coding no longer does; use the `compression` `algorithms`
order or remove the plugin instead. The rule still changes what the backend
receives (with `remove_accept_encoding: false`).

### `ai_request_guard` evaluates more request shapes (PR #6849)

- Duplicate JSON object members are rejected (HTTP 400, reason
  `ambiguous_json`). Clients must send each member once.
- `POST` bodies with a missing, non-JSON (`text/plain`, form), or joined
  `Content-Type` are now buffered. If the body opens a JSON object it is
  evaluated (and malformed JSON fails closed). Uploads that must keep streaming
  should use `multipart/*`, `application/octet-stream`, or an
  `audio/` / `image/` / `video/` type.
- An output cap that is not a non-negative integer (negative, fractional,
  boolean, unparseable string) is rejected whenever `max_tokens_limit` or
  `default_max_tokens` is set. Quoted or float integers are now evaluated by
  value, so an over-limit `"8192"` is rejected or clamped instead of passing.
- `require_user_field` needs a non-empty string `user`. `required_metadata_fields`
  rejects `null` and blank strings.
- Model policy also checks models named in Gemini/Vertex
  (`models/{model}:{method}`), Bedrock (`model/{id}/converse|invoke`), and Azure
  (`openai/deployments/{deployment}`) paths. Every path and body model must
  pass. List Azure deployment names in `allowed_models` / `blocked_models`.
- Bedrock Converse deployments that want `default_max_tokens` without a
  top-level cap should set `supported_schema: bedrock_converse`.
- Log pipelines with closed metadata columns must accept
  `ai_request_guard.action` and `ai_request_guard.reason`.

### `kafka_logging` producer and SASL admission is stricter (#6850)

A `kafka_logging` config that previously started a sink which could never
deliver is now refused at admission. File mode fails startup, admin writes
return `400`, and a data plane keeps its previous generation. Before you
upgrade, check every `kafka_logging` row:

- Move `producer_config` `acks` / `request.required.acks` to top-level `acks`,
  `message.timeout.ms` / `delivery.timeout.ms` to `message_timeout_ms`, and
  `compression.type` / `compression.codec` to `compression`. Every spelling of
  these properties, including `topic.`-prefixed and re-cased forms, is refused
  in `producer_config`.
- Set queue and message budgets only under their own names: for example
  `message.max.bytes`, not `topic.message.max.bytes`.
- Keep one spelling per librdkafka property. For example, use `linger.ms` or
  `queue.buffering.max.ms`, not both.
- If you set `producer_config.message.max.bytes`, make it at least
  `max_entry_bytes` + 128, or remove it and let the default fit.
- `enable.idempotence: "true"` requires `acks: all` (or omit `acks`).
- On `sasl_plaintext` / `sasl_ssl`, set `sasl_mechanism` to the exact
  uppercase name (`PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512`, `OAUTHBEARER`).
  PLAIN and SCRAM need `sasl_username` and `sasl_password`; remove them for
  `OAUTHBEARER`. `GSSAPI` is accepted only on Windows builds.

To keep the gateway's backend egress policy on while you use `kafka_logging`,
list the cluster's brokers in `FERRUM_KAFKA_ALLOWED_BROKERS` on every node that
admits or runs the plugin. Include every broker the cluster advertises, or
their subnet. See
[`kafka_logging` and restrictive egress policies](configuration.md#kafka_logging-and-restrictive-egress-policies).

### `ws_logging`: collector credentials move to `custom_headers`; disconnect records gain fields (#6852)

`ws_logging` now refuses an `endpoint_url` whose query carries a
credential-shaped parameter name (exact `jwt`, `pass`, `pwd`, `sid`,
`sig`, `signature`; any name ending in `key`; or any name containing `token`,
`secret`, `password`, `passwd`, `passphrase`, `api_key` / `apikey` /
`api-key`, `access_key` / `accesskey`, `assertion`, `auth` (so also `authorization`, `x-auth`), `bearer`,
`cookie`, `credential`, or `session`), a name that is still percent-encoded
after one decode, an explicit port `0`, or a fragment. Such a config fails
validation (Admin API `400`, file-mode/`validate` failure; `KeepLastKnownGood`
keeps the previous instance). Move the credential into the new
`custom_headers` object, preferably through the plugin-secret namespace. The
reference is only shape-checked at admission, so a control plane does not need
the variable; set it on every serving node, where an unset or empty value
rejects the config reload (the previous configuration keeps serving) or aborts
gateway startup:

```yaml
plugin_name: ws_logging
config:
  endpoint_url: "wss://collector.example.com/ingest"
  custom_headers:
    Authorization: "Bearer ${FERRUM_PLUGIN_SECRET_LOG_COLLECTOR_TOKEN}"
```

The collector must accept the credential as a handshake header. Non-credential
query parameters (`?stream=edge`) are still admitted.

WebSocket disconnect records now include `http_method`, `request_path`,
`handshake_status_code`, and `connection_id`. Log pipelines with a closed
column set must accept them (or drop them with a `schema` `omit`).
Flattened disconnect metadata keys named `http_method` or `request_path` now
yield to the native values under `on_collision: skip`. An existing schema
`order` needs no change: disconnect-only fields it does not list are appended.

### `hmac_auth` `replay_max_entries` bounds (#6853)

`replay_max_entries` now accepts `1`–`10000000`, and it is refused on a
`signing_profile: ferrum-hmac-v1` policy, where it never had an effect. Before
upgrading, remove `replay_max_entries` from every `ferrum-hmac-v1` `hmac_auth`
config, and lower any larger value to at most `10000000`. When one process
needs more replay state, move the policy to `replay_scope: shared` with
`sync_mode: redis`, and still remove `replay_max_entries` (or keep it within
the admitted range): it is validated in every scope, though shared scope
ignores it. A config that still carries either is rejected at admission
and at startup. No other `hmac_auth` setting changes: `signed_headers`,
`required_components`, `max_body_bytes`, and `signing_profile: rfc9421` are
new opt-ins, and a policy that sets none of them keeps its signing base
byte-for-byte.

### `ai_prompt_compressor` refuses residual preserve markers (#6854)

With `preserve_tag` configured, the final request-body hook now refuses (`400`)
an admitted Chat/Text Completions (or fixed-family) JSON `POST` whose final
string values still contain a configured marker. Check for body transforms
that run after the compressor (priority 4055), such as a `request_transformer`
rule with a later `priority_override`, and make sure they never write
`<TAG>` / `</TAG>` into prompt-bearing values.

Content-coded candidate requests are now buffered and their decoded view is
verified. An unsupported or malformed `Content-Encoding` on such a request is a
`400` instead of passthrough. To keep compressing those uploads, configure
`compression` with `decompress_request: true`. Otherwise make sure clients send
only `gzip`, `br`, or `identity`.

`compress_roles` now accepts at most 32 entries of at most 64 characters. Trim
a longer list before upgrading; such a config is rejected at load.

### `load_testing` cleartext fan-out peers and acknowledgments (PR #6856)

`load_testing` now refuses an `http://` `gateway_addresses` entry at load time
unless its host is a loopback IP literal written as `127.d.d.d` or `[::1]`,
because fan-out carries the trigger key and the triggering request's
credentials. Before upgrading, for each such peer either switch it to
`https://`, or set `allow_plaintext: true` on the plugin when cleartext to that
peer is intended.

Fan-out peers now acknowledge an admitted trigger with `204` plus
`X-Loadtesting-Ack` echoing the controller's `X-Loadtesting-Run-Id`, and a
fan-out request whose key fails is refused with `403` instead of reaching the
peer's backend. Upgrade every node that takes part in fan-out together: a
controller reports a peer on an older build as not acknowledged.

### `ai_token_metrics`: priority 4070 and default streaming metering (#6857)

`ai_token_metrics` now runs at priority 4070 instead of 4100: after
`ai_federation` (4060) and before `ai_response_guard` (4075) and
`security_headers` (4080). Custom plugins or `priority_override` values in the
4070–4099 range that relied on running before token metrics (for example, to
rewrite a response body it reads) must move below 4070. When a guard rejects a
2xx generation, that generation's `ai_*` token metadata, estimated cost, and
Prometheus counters are now kept; before this change the request recorded
nothing.

Streamed `text/event-stream` and AWS `application/vnd.amazon.eventstream`
responses are now metered by default without buffering, including on
retry-enabled routes. A collected SSE or event-stream body is metered whether
or not `buffer_streaming_responses` is set. With an unchanged configuration,
`ferrum_ai_*_tokens_total` and `ferrum_ai_estimated_cost_currency_units_total`
therefore now include streamed traffic that previously contributed nothing,
and those transactions gain `ai_*` metadata and `ai_streaming: "true"`.
Rebaseline cost dashboards and alert thresholds. You only need
`buffer_streaming_responses: true` to meter content-coded (`gzip`/`br`) SSE
origins, which the incremental observer cannot read. A 2xx JSON or streamed
response that yields no usable usage now carries `{prefix}_unmetered_reason`.
A backend model longer than 256 bytes or containing control characters is no
longer copied into `{prefix}_model`.

### `request_transformer`: stricter admission, WebSocket handshakes, request digests (#6858)

Check every `request_transformer` config with `ferrum-edge validate` before
upgrading:

- Header add/update/rename destinations under `x-path-param-*` are refused, and
  so are `_` spellings of gateway-owned destinations (`X_Forwarded_For`,
  `x_forwarded_proto`, `content_length`, `transfer_encoding`, …). Remove those
  rules; the router owns path captures and the gateway owns forwarding
  identity and framing.
- Body `key` / `new_key` paths with an empty dot-segment (`""`, `user.`,
  `.user`, `a..b`) are refused in `request_transformer` and
  `response_transformer`. Fix the typo, or escape a literal dot as `\.`.
- A header or query `value` containing `$(` is now a template. Replace a
  literal `$(` with `$$(`; an unknown variable, or a credential-class source
  name (`$(header.authorization)`, `$(query.access_token)`, …), is refused at
  load.
- `mesh_route_dispatch` `request_transform` add/update destinations under
  `x-path-param-*` are refused. The translators refuse the offending resource
  only: an HTTPRoute/GRPCRoute `RequestHeaderModifier` `set`/`add` of such a
  name reports `Accepted=False` (`UnsupportedValue`), and a VirtualService
  `headers.request.set`/`add` of an `x-path-param-*` or `x-consumer-*` name
  is refused at translation; the rest of the cluster's config still loads.

Behaviour changes that need no config edit but may matter downstream:

- Header and query rules, and `mesh_route_dispatch` route-header transforms,
  now apply to WebSocket upgrade handshakes on the same route. A transformer
  meant only for plain HTTP requests needs a route that does not serve
  WebSocket.
- When an instance has body rules, `Content-Digest`, `Repr-Digest`,
  `Digest`, and `Content-MD5` are removed from any request whose FINAL
  outbound `Content-Type` is JSON (or absent) and whose body is not proven
  empty by `Content-Length: 0` (including a lengthless HTTP/2 or HTTP/3
  `GET`) — even when the rules end up not changing it. A backend that requires request digests cannot sit behind body
  rules.
- Transaction logs gain `request_transformer.rule_skipped` and
  `request_transformer.body_skipped` metadata when a rule or body pass did not
  apply.

### `opa`: identity realms, repeated headers, credential redaction, and empty bodies (#6860)

- **Realm-aware policies.** For an external identity (no mapped Consumer),
  `input.consumer` now includes `realm: {mechanism, authority}`. Policies that
  authorize on `input.consumer.identity` should also match `realm` (and
  require it to be non-null): read each authority's digest from OPA's
  decision log for a test request and pin it in Rego. Existing fields are
  unchanged.
- **Repeated headers are denied by default.** A request that repeats a
  non-list header (for example two `X-Role` lines) now receives
  `deny_status` before OPA is called (`opa.reason` `ambiguous_header`).
  Clients that legitimately send such duplicates must fold them, or set
  `header_ambiguity_policy: delegate` and deny on
  `input.header_ambiguity` in Rego. List-valued fields (`Accept*`,
  `Cache-Control`, `Cookie`, `Via`, `X-Forwarded-*`, …) are unaffected.
- **More names are redacted.** Headers and query parameters that the shared
  sensitive-name classifier recognizes as credentials (`x-vault-token`,
  `x-session-id`, `refresh_token`, `client_secret`, `password`,
  `X-Amz-Signature`, …) no longer reach `input.headers`, `input.query`, or
  the pair lists. A policy that read one must stop relying on it; for query
  names, `include_query_credentials: true` restores them.
- **Empty bodies.** With `include_body: true`, a bodiless HTTP/1.1 or HTTP/2
  request now has `input.body == ""` (it was `null`), matching HTTP/3 and
  `Content-Length: 0`. `null` now only means no body was collected (for
  example a WebSocket handshake). Rules that tested `input.body == null` for
  an empty request must test `""`.
- New opt-in keys `decision_request_headers`, `decision_deny_response`, and
  `max_concurrent_decisions` change nothing unless configured.

### WebSocket decision observers and `ws_frame_logging` records (#6862)

Custom plugins that implement `Plugin::prepare_ws_frame_delivery` must add the
new `connection_id: u64` and `direction: WebSocketFrameDirection` parameters
before `message`. Custom plugins that return `true` from
`observes_ws_frame_decisions()` and recorded the terminal Close from
`on_ws_frame` must move that logic to the new `on_ws_policy_close(proxy_id,
connection_id, direction, close)` hook. The relay no longer invokes any plugin,
observers included, for a message after a terminal Close. It reports the final
decision to every observer exactly once, also for fragment-budget and parser
rejections. Observers still receive ordinary messages through `on_ws_frame`.

`ws_frame_logging` configs need no change. Log consumers will see:

- a new `plugin_id` field on every record;
- a new `termination_reason` field on disconnect records;
- `outcome=policy_close` for parser, fragment, and priority-reordered
  rejections that previously produced no record.

The new `sample_rate`, `direction`, and `max_records_per_connection` options
default to the previous behavior (everything is logged).

### `stdout_logging`: keep-last-known-good, unsatisfiable filters, route-miss logging (#6863)

`stdout_logging` is now registered `KeepLastKnownGood`. An enabled config the
constructor refuses (for example a typo such as `filtr:`) fails file-mode
startup and `ferrum-edge validate`, and a reload carrying it is refused while
the previous generation keeps serving. It is no longer omitted with a
warning, and database mode no longer quarantines the row. Fix or disable such
rows before upgrading. Status-code bounds now accept `0..=999`, and a filter
that can never match is refused: an `and` conjunction in `filter.expression`
whose `status_code_min` exceeds its `status_code_max`, or a mesh Telemetry
`accessLogging.filter.expression` with a `response.code` bound above 999 or
crossed bounds (the Telemetry resource becomes invalid). A global
`stdout_logging` without an execution trigger, including the mesh-injected
`__mesh_access_log`, now also logs route-miss `404`s
(`metadata.rejection_phase = "route_not_found"`). Add a `filter` or the new
`sampling` block if that volume is unwanted. On the WebSocket session-end line,
latency fields other than `latency_total_ms` are now `-1.0` instead of `0.0`.

### `security_headers`: gateway-owned names, HSTS grammar, and size caps (#6864)

`set` and `remove` now refuse `Content-Type`, `Content-Encoding`,
`Content-Range`, and the protocol-managed framing names (`Connection`,
`Content-Length`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Connection`,
`TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`), case-insensitively. Before
upgrading, delete such entries. Use `response_transformer` if a backend's
content type really must change, and remove `remove` entries for framing
names, which never had an effect. An `hsts` string or a
`Strict-Transport-Security` `set` value must contain exactly one
`max-age=<seconds>` directive and at most one valueless `includeSubDomains`
(duplicates of other directives, such as `preload`, are not checked). Replace a value such as `includeSubDomains; preload`
with `max-age=31536000; includeSubDomains; preload`, or use the `hsts` object
form. A policy with more than 64 `set` entries, more than 64 `remove` names,
or a value longer than 8192 bytes is refused: split it across instances or
shorten it. Validate the edited configuration with `ferrum-edge validate`
before rollout. With `override_existing: false`, a backend value for a built-in
security header that browsers ignore entirely (empty, or ineffective for that
header) is now replaced by the configured value; any value a browser acts on is
still kept.

### Consumer JWT secrets: unique per namespace, 32 non-whitespace characters (#6865)

Each Consumer now needs its own `jwt` secret within a namespace. Writes and
file-mode loading refuse a secret that another Consumer in the namespace
already has. On a database, CP, or DP load, every Consumer that shares a JWT
secret loses its `jwt` credential and gets `401` from `jwt_auth` until you
rotate the secret. Each removal is logged at `error` as `Quarantined jwt
credential of consumer ...`. The same happens to stored `jwt` secrets with
fewer than 32 non-whitespace characters (whitespace no longer counts toward the
floor) and to malformed stored `jwt` values, which previously loaded with only
a validation warning. Before upgrading:
- give every Consumer a distinct CSPRNG secret of at least 32 non-whitespace
  characters;
- rotate any secret that was copied across Consumers.

A running gateway remembers a secret it has seen shared until it restarts,
so replace it on **every** Consumer that held it rather than only on one.
Database-mode and control-plane polling now take a full reload for any changed
Consumer that carries `jwt`. Rotation entries inside one Consumer and reuse
across namespaces are still allowed. `jwt_auth` also gains `algorithm` (`HS256` default) and
`hide_credentials` (default `false`); existing configurations keep their
behavior. See [plugins.md](plugins.md#jwt_auth).

### `request_termination`: stricter trigger and content-type admission (#6866)

A `request_termination` config is now rejected at load, reload, or admin
write when:

- `content_type` contains a character other than visible ASCII, space, or
  tab (for example `text/pläin` or a leading newline);
- `trigger.header_value` contains a control character other than tab, or is
  made only of spaces/tabs;
- `trigger.path_prefix` contains `<`, `>`, or a backtick.

None of these could ever match a live request, apart from the `content_type`
case, which the admin API schema already refused. Fix each value: spell the
media type in ASCII, omit `header_value` (or set it to `""`) for a presence
match, and drop the unreachable character from the prefix. A non-empty
`header_value` now matches after surrounding spaces/tabs are stripped from
each field line. A client that previously slipped past an exact-value
trigger on HTTP/2 or HTTP/3 by padding the value is now terminated, as it
always was on HTTP/1.1. The new optional `headers` object needs no
migration. See [plugins.md](plugins.md#request_termination).

### `udp_rate_limiting`: UDP/DTLS-only attachments and session retirement on hook reloads (#6868)

A proxy- or proxy-group-scoped `udp_rate_limiting` plugin config whose targets
include a TCP/TCP+TLS or HTTP-family proxy is now refused at configuration
admission (admin API, file load, database/CP snapshot) and plugin-cache
validation. Such an attachment never enforced anything — the plugin only runs
on UDP/DTLS datagrams — so remove it, attach it to the UDP/DTLS proxies only,
or make it a global policy (globals keep applying to UDP/DTLS listeners only).
Use `tcp_connection_throttle` for TCP connection admission and `rate_limiting`
for HTTP-family requests.

A reload that changes a UDP/DTLS proxy's datagram-hook plugin configs (adding,
removing, reordering, or reconfiguring `udp_rate_limiting`, `waf`,
`fault_injection`, or another datagram plugin, including its trigger or
priority override) now ends that
proxy's established sessions at their next datagram, which is dropped; the
client's following datagram opens a new session under the current policy.
Plain-UDP backends see the client arrive from a new gateway source port, and
DTLS-terminating clients must complete a new handshake (DTLS passthrough clients
must reconnect: their next record is not a new ClientHello). Local rate-limit
budgets carry over for a compatible policy. If a protocol cannot tolerate that,
schedule datagram-plugin changes for those proxies in a maintenance window.
Reloads that leave the proxy's datagram-hook configs unchanged do not end
sessions, including full reloads (file-mode `SIGHUP`, a DP full snapshot, a
database-mode full reload). A global `udp_rate_limiting` with no UDP/DTLS proxy
logs a warning that it is inert.
The new optional `ipv6_prefix` (default 64) and `direction` (default `both`)
keys keep the previous behavior when omitted. See
[plugins.md](plugins.md#udp_rate_limiting).

### `response_mock` delays, statuses, and config sizes are bounded (#6869)

`response_mock` `delay_ms` now accepts at most `60000` (one minute, the same
ceiling as `fault_injection`); a rule above it fails startup/reload and admin
API writes. Lower any larger delay before upgrading. Delays also count against
`FERRUM_MAX_CONCURRENT_FAULT_DELAYS` (default 256, shared with
`fault_injection`): when that budget is exhausted, or the gateway is shutting
down, the mock is served without its delay, so raise the budget if a latency
test parks more concurrent requests than that.

`status_code: 101` is no longer accepted. Previously it produced a synthetic
handshake that no client could use (and that HTTP/2 / HTTP/3 cannot carry).
A `2xx` rule that matches a WebSocket handshake now answers `500` on every
frontend; mock a refused handshake with a non-`2xx` status (for example `401`,
`403`, `418`, or `503`) instead, or set `passthrough_on_no_match: true` and
let the real backend answer.

Configs are bounded to 1024 rules, a 262144-byte `body` per rule, 64 response
`headers` per rule, and 8192-byte header values. Split oversized rule sets
across proxies or trim fixture bodies. Configs within these bounds need no
change.

### `grpc_deadline`: `headroom_ms` and stalled streaming readers (#6870)

No migration is required. `grpc_deadline` accepts an optional `headroom_ms`
(positive, less than `max_deadline_ms`). A gRPC client on HTTP/1.1 or HTTP/2
that stops reading a streaming response past its RPC deadline now has its
connection closed after a 2 s grace (on HTTP/2 after a `GOAWAY`), instead of
holding the backend stream indefinitely.

### `spiffe_identity` on non-terminating stream proxies (#6871)

A proxy- or proxy-group-scoped `spiffe_identity` PluginConfig associated with
a `tcp`/`udp` stream proxy must now be paired with `frontend_tls: true` and
`passthrough: false` on that proxy. Configs that violate this are refused at
Admin API write, API-spec create/replace, batch, restore, and file/database/CP
load (``Proxy "<id>" cannot use `spiffe_identity` PluginConfig "<id>": stream
SPIFFE identity extraction requires `frontend_tls=true` with TLS/DTLS
termination (`passthrough=false`)``). Such an attachment never extracted an
identity, so to migrate either enable TLS/DTLS termination on the proxy or
remove the scoped association. A global `spiffe_identity` (including the
mesh-injected `__mesh_spiffe_identity`) is not affected.

### `ip_restriction` rules must use canonical spellings (#6872)

A CIDR prefix must be written in canonical unsigned decimal: write
`10.0.0.0/8`, not `10.0.0.0/08` or `10.0.0.0/+8`, and `::ffff:192.0.2.0/96`,
not `/096`. An IPv6 rule's zone identifier, if present, must be non-empty and
contain no whitespace, `/`, or `]`. Drop a trailing `%` (`fe80::1%` →
`fe80::1`). Each such spelling meant the same rule as its canonical form, so
rewriting it does not change the policy. Run `ferrum-edge validate` to find
offending rules before upgrading; a rejected reload keeps the previous plugin
generation.

### `access_control`: Consumer renames and live HBONE tunnels (#6873)

- **Consumer renames referenced by `access_control`.** Edit the
  `access_control` plugin configs that name the old username first (for
  example, replace it with the new username), then rename the Consumer. In
  file mode, change the rule and the Consumer in the same reload. Updates that
  keep the username are unaffected.
- **Live HBONE tunnels follow Consumer edits.** In mesh deployments that map
  HBONE peers to Consumers (for example `mtls_auth`), removing a Consumer from
  an allowed group or deleting it now resets its live tunnels on the next
  config publication. Peers reconnect under the current policy. No
  configuration change is needed.

### `request_size_limiting` `413` body (#6875)

Clients that parsed `limit` from the plugin's `413` (`{"error":"Request body
too large","limit":N}`) or its ambiguous-`Content-Length` `400` will no longer
find it. Every request-body-size `413` now has the body `{"error":"Request
body exceeds maximum size"}`, whichever enforcement point fired. Match on
status `413` (gRPC `RESOURCE_EXHAUSTED`) rather than the body text. To see
which limit fired, read `request_size_limiting.limit_bytes`,
`.observed_bytes`, `.reason`, and `.instance` from the transaction log
metadata. These keys are present for plugin header-phase and buffered-body
refusals. They are absent for proxy-core streaming overruns. For final-body
refusals, on any protocol, they are present only when the hook receives a
request context: always on the native HTTP/3 preparation and HTTP/3 bridge
paths, and elsewhere (H1/H2 and the native HTTP/3 buffered ladder) only when
another plugin on the route requests the final-body context. `.observed_bytes`
is absent for an ambiguous `Content-Length`.

### `correlation_id` refuses `x-geo-country` and `x-real-ip` as `header_name` (#6876)

Configs using either name (including `X_Geo_Country` and other case/separator
variants of `x-geo-country`) are now rejected at admin admission, file/DB
load, and reload, with keep-last-known-good on reload. Neither config ever
delivered the ID to the backend, because the proxy strips or replaces those
fields before dispatch. Pick a dedicated name such as `x-request-id` or
`x-correlation-id`. Custom plugins whose `correlation_id_header_name()`
returns either name are refused at plugin-chain composition.

### `bot_detection`: blank and non-UTF-8 User-Agents (#6878)

A `User-Agent` field line that is not valid UTF-8 is now rejected with
`custom_response_code` instead of being treated as missing (and allowed under
the default `allow_missing_user_agent: true`). The allow-list doesn't change
this. With `allow_missing_user_agent: false`, an empty or whitespace-only
`User-Agent` is now rejected like a missing one. No config migration is
needed. Clients that send non-UTF-8 bytes in `User-Agent`, or send a blank
`User-Agent` to a route with `allow_missing_user_agent: false`, must send a
valid UTF-8, non-blank User-Agent (or omit it where missing UAs are allowed).
If a probe or internal client sends `User-Agent:` with no value and should
keep passing, leave `allow_missing_user_agent` at `true`.

### `response_size_limiting` strict mode and aggregate MCP SSE (#6880)

A route that combines `response_size_limiting` with `require_buffered_check:
true` and `mcp_gateway` aggregate SSE multiplexing now answers the session
`GET` listener with HTTP 502 instead of streaming it, because the listener's
complete size cannot be proven. To keep the listener, use a non-strict
instance (`require_buffered_check: false`). Its `max_bytes` then bounds the
listener's cumulative bytes, and the stream is reset once the next event or
keepalive would cross the limit. Size `max_bytes` accordingly, or rely on
`sessions.sse_listener_max_lifetime_seconds` rotation. Known-length SSE
responses within `max_bytes` are no longer refused under strict mode on routes
with no streaming response inspector. Routes with such an inspector, for
example `sse` with `retry_ms`, keep the refusal.

### Custom plugins: `WebSocketSizeLimits` is directional (#6881)

Custom plugins that implement `Plugin::websocket_size_limits()` must return
`WebSocketSizeLimits { client_to_backend, backend_to_client }`, where each
field is a `WebSocketDirectionSizeLimits` with the former `max_frame_bytes`,
`max_message_bytes` and `close_reason` fields. To keep the old symmetric
behavior, put the same value in both fields. `ws_message_size_limiting`
configs need no change. The new `client_to_backend` / `backend_to_client`
override objects are optional.

### Multiple `Authorization` credentials and `key_auth` `;` query aliases are refused (#6882)

- **Multiple `Authorization` credentials.** `Authorization` is a single
  credential (RFC 9110 §11.6.2). Ferrum now refuses, on every route, a request
  that sends `Authorization` as more than one field line or whose value
  carries a second credential after a top-level comma (`Bearer x, Basic …`).
  Ordinary HTTP/1.1, HTTP/2, HTTP/3 and WebSocket requests get `400`. Native
  gRPC and gRPC-Web receive the protocol-error framing for their flavor (on
  HTTP/3, a trailers-only `INVALID_ARGUMENT` status) rather than a literal
  `400`. Clients or intermediaries that duplicate or comma-fold
  `Authorization` must send exactly one credential. `auth-param` lists such as
  Digest, AWS SigV4, or Ferrum `hmac` are unaffected.
- **`key_auth` query aliases behind `;`.** With `key_location: query:<name>`,
  a request whose name also appears as a `;`-separated sub-parameter
  (`?carrier=;api_key=k`) now returns `401 {"error":"Ambiguous API key query
  parameter"}` instead of being treated as missing. Send the key as an
  ordinary `&`-separated parameter. A `;` inside the value is unaffected.

### `cors` method and header lists are bounded (#6844)

`cors` `allowed_methods`, `allowed_headers`, and `exposed_headers` each accept
at most 128 entries, and each entry at most 256 bytes. A plugin config over
either bound now fails startup/reload with a field-specific error naming the
list, admin API writes are rejected by the same constructor, and an Istio
`VirtualService` `corsPolicy` over the bound is reported as a deferred
`http[].corsPolicy` field instead of being projected. Before upgrading, check
those three lists in every `cors` plugin config and Istio `corsPolicy`, and
remove duplicates or unused names until each is within the bound. Configs
already within the bounds need no change.

### `mcp_gateway`: prompt/resource policy, client credentials, and session DELETE (#6819)

In `aggregate_router` mode prompts, resources, and resource templates are now
policy-gated. `policy.default_prompt_action` and
`policy.default_resource_action` fall back to `policy.default_action`, whose
default is `deny`, so a gateway that exposed prompts or resources with
`default_action: deny` now lists and routes none of them. Allow them per item
in `policy.prompts` / `policy.resources`, or set the family default to `allow`
to keep the previous behavior. Aggregate-routed calls no longer carry the
client's `Authorization`, `Proxy-Authorization`, `Cookie`, route credential
headers, or query string to the upstream (the backend query is committed
empty, and the header boundary is re-asserted after later header rules); set `servers.<id>.forward_client_credentials:
true` for an upstream that must receive end-user tokens, or configure a
service credential in `servers.<id>.headers`. A `discovery.on_schema_change:
hide_until_configured` quarantine now holds across new sessions until the
configuration changes. An aggregate `DELETE` without the session header now
answers `400` instead of `200`. See [plugins.md](plugins.md#mcp_gateway).

### HTTP transaction logs: `response_delivery` and pre-response `499` / `400` / `444` records (#6768, #6769)

Every HTTP-family transaction record now includes `response_delivery`
(`not_observed` or `observed`). Log pipelines with a closed column set must
accept the new key, or drop it with a `schema` `omit`. An HTTP/1.1 or HTTP/2
request whose client resets or disconnects before any response head now
produces a transaction record and a `499` status sample (rejection phase
`client_disconnect_before_response`) where it previously produced none;
dashboards that treat every `4xx` as a client error will start counting these
cancellations. A request the gateway's HTTP/2 stack reset for a client
protocol violation is recorded as `400` (`protocol_error_before_response`), and
one still pending when the gateway itself closes its connection (withdrawn
client-certificate trust, a sibling's authorization-lifetime close, shutdown
teardown after the drain wait) as `444` with a `gateway_close_*` rejection
phase.

### Every gateway `401` carries an applicable `WWW-Authenticate` challenge (#6774)

Authentication `401`s now always carry a challenge for the mechanism that
applies (see "Authentication Challenges" in `docs/plugins.md`). `key_auth`
advertises `ApiKey realm="ferrum-edge"`, `jwt_auth` and `jwks_auth` answer
`Bearer` (with RFC 6750 `error` codes on rejected tokens) or `DPoP`,
`hmac_auth` answers `hmac realm="ferrum-edge"`, `mtls_auth` answers
`ClientCertificate realm="ferrum-edge"`, and `soap_ws_security` answers
`WS-Security realm="ferrum-edge"`. A route that previously answered a
`key_auth`-only missing credential with `WWW-Authenticate: ferrum-edge` now
answers `ApiKey realm="ferrum-edge"`, and a chain of several mechanisms lists
every applicable challenge instead of only the first. Any other plugin `401`
without a valid challenge gets the route's challenges, or `ferrum-edge`, and a
`security_headers`/`response_transformer` rule can no longer remove the field
from a gateway `401` (it may still replace it). Authorization-expiry and
client-trust-withdrawal `401`s and admin JWT `401`s now carry a challenge.
Clients
or tests that match the exact `WWW-Authenticate` value must be updated; status
codes and response bodies are unchanged. Custom authentication plugins should
implement `Plugin::authentication_challenge`.

### Gateway-authored status codes follow the failure cause (issues #6770, #6771, #6773, #6775)

- A backend **connect timeout** now answers `504` instead of `502` on the
  reqwest, direct HTTP/2, native HTTP/3 (from any frontend), HTTP/3 bridge,
  HBONE / sidecar-mTLS pool and WebSocket transports, with the shared
  `{"error":"Backend timeout"}` body (the inbound HBONE relay keeps its own
  timeout wording). Unix sockets and the sidecar readiness
  budget already answered `504`. Native gRPC answers `DEADLINE_EXCEEDED` (`4`)
  for a connect timeout on every path, including sidecar mTLS and native
  HTTP/3, which used to answer `UNAVAILABLE` (`14`). It is still a pre-wire
  connection failure:
  `error_class=connection_timeout`, `X-Gateway-Error: connection_failure`,
  `retry_on_connect_failure` replay, target rotation, and circuit-breaker
  accounting are unchanged. A `retryable_status_codes` list containing `504`
  does not make it status-retryable. An established HTTP/3 (QUIC) backend
  connection that times out while the gateway waits on it is also `504`
  (post-wire, like a read timeout), so a route listing `504` in
  `retryable_status_codes` retries it for `retryable_methods` only.
- A DestinationRule `maxConnections` refusal on the pooled transports (direct
  HTTP/2, native HTTP/3, HBONE, sidecar mTLS) now answers `503`
  `{"error":"Backend connection limit exceeded"}`, the status reqwest, the
  Unix-socket pool and raw TCP already used. `error_class=backend_connection_limit`
  stays pre-wire and backend-health-neutral.
- A native gRPC internal gateway failure (backend TLS config or backend
  URL/authority could not be built) now carries `grpc-status: 13` (`INTERNAL`)
  with `grpc-message: Internal gateway error` on HTTP/1.1, HTTP/2 and the
  native-HTTP/3 backend dispatch, as the HTTP/3 bridges already did, instead of
  `14` (`UNAVAILABLE`). It stays neutral for backend health on every path,
  including the HTTP/3 → gRPC bridges, which used to charge it as a `502`.
- A native-HTTP/3 gRPC backend connect timeout answers `DEADLINE_EXCEEDED`
  (`4`) like HTTP/1.1 / HTTP/2, instead of `UNAVAILABLE` (`14`).
- A failed WebSocket backend dial or handshake now carries `X-Gateway-Error`
  (`connection_failure`, `backend_timeout` or `backend_error`).
- A response the proxy or admin API response builder rejects now answers an
  explicit `500` (it used to fall back to a `200` carrying an error body).
- `FERRUM_VIA_PSEUDONYM` must be an RFC 9110 token, optionally followed by
  `:<port>`; startup rejects other values.

**Operator action:** dashboards or alerts that count connect timeouts by
`502`, or `maxConnections` saturation by `502`, should select by `error_class`
(`connection_timeout`, `backend_connection_limit`) or the new status. gRPC
clients that retried `UNAVAILABLE` will no longer retry a deterministic
gateway configuration fault.

### Plugin-config writes require `expected_proxy_ids` (forge-ops #569, PR #6744)

`PUT` and `DELETE /plugins/config/{id}` now require the
`expected_proxy_ids` query parameter: a comma-separated list of every proxy
the caller expects to reference the configuration and accepts the write
detaching (present-but-empty expects none). Absent, repeated, or malformed
values are `400`. If a proxy outside that set — other than the target a
`proxy`-scoped `PUT` keeps — currently references the configuration, the
write is refused with `412` and nothing is mutated, instead of silently
detaching a proxy attached after the caller's read. The namespace config
admission lease provides the early check, and SQL and replica-set MongoDB
recheck inside the backend write transaction. Standalone MongoDB checks
immediately before its mutation sequence; multi-document atomicity requires
a replica set. Before upgrading, update every admin client that updates or deletes plugin
configurations to send the parameter (gitforgeops, ferrum-nexus, and
ferrum-foundry already do).

### `security_headers` values browsers ignore are refused (#6617, PR #6685)

Custom `content_type_options`, `frame_options` and `referrer_policy` strings,
and `set` entries for `X-Content-Type-Options`, `X-Frame-Options` and
`Referrer-Policy`, must now be values browsers recognize: `nosniff`; `DENY` or
`SAMEORIGIN`; a comma-separated list of Referrer-Policy tokens. Matching is
ASCII case-insensitive. Any other value, including `ALLOW-FROM` and an empty
`set` value, fails config admission. Before upgrading, correct such values or
disable the header with `false`.

### Mesh RequestAuthentication needs `jwksUri` or `jwks` (follow-up to PR #6668)

A Kubernetes RequestAuthentication whose `jwtRules[]` entry has neither
`jwksUri` nor `jwks` is now refused at translation, and its selected workloads
answer inbound HTTP with `503` (see the fail-closed note under Security in the
CHANGELOG). Previously such a resource vetoed every mesh reload. Add a key
source to each rule before upgrading.

### `ai_semantic_cache` keys bind response policy and honor retention directives (#6822)

No configuration change is required, but cached content behaves differently
after the upgrade:

- Exact keys and semantic scopes move to a new key domain (v4) and bind the
  request's response-side policy provenance (RTDS response gate content plus
  the static response-presentation digest). Every entry retained by an earlier
  version, locally or in Redis, is unreachable, so expect a cold cache after
  the rollout. Changing a `response_transformer` (or other enrolled
  presentation) rule now also starts a fresh cache instead of replaying old
  bodies. Old Redis keys expire by their TTL; rotate `redis_key_prefix` if you
  want them gone sooner.
- A proxy whose response-presentation policy cannot be established (for
  example one carrying `mcp_gateway`, whose rewrite is `Dynamic`) now gets
  `X-Ai-Cache-Status: BYPASS` on every request. Custom code or tests that drive
  the plugin with a bare `RequestContext` must set the digest the protocol
  entry paths copy from the plugin-cache view
  (`_test_support::set_response_presentation_policy_digest_for_test`).
- Responses carrying `Cache-Control: no-store` or `private`, or `Set-Cookie`,
  are no longer stored. Requests with `Cache-Control: no-store` / `no-cache`,
  Cohere v1 `conversation_id`, or duplicate JSON members bypass the cache.
- Semantic scopes bind instruction text byte-exactly, so prompts whose
  system/developer instructions differ only in case or whitespace no longer
  share semantic hits.
- A `priority_override` that places `ai_semantic_cache` at or before a
  final-request-body policy plugin (`waf`, `body_validator`,
  `openapi_validator`, `ai_prompt_compressor`, …) is now refused at admission;
  restore the default ordering.

### Backend idle connections: higher default ceiling (#6793)

`FERRUM_POOL_MAX_IDLE_PER_HOST` now defaults to `256` (was `64`). No configuration change is required. The ceiling reserves nothing: each backend keeps only the connections its own concurrent requests opened, and the direct HTTP/1.1 pool now reuses the most recently returned connection first, so connections left over from a burst close after `FERRUM_POOL_IDLE_TIMEOUT_SECONDS`. A backend whose sustained concurrency exceeded 64 (up to 256) now keeps those connections instead of having them dropped and redialed; for higher sustained concurrency per backend, raise the ceiling up to `1024`. If a backend caps its own accepted connections, or the gateway runs under a tight `ulimit -n`, size that limit for the backend's peak concurrency, or set `FERRUM_POOL_MAX_IDLE_PER_HOST=64` to keep the previous behavior. The new `ferrum_connection_pool_h1_*` metrics show idle connections, dials, reuse, and evictions.

### Mesh workload labels in built-in-only chains (#6793)

No action is required. `Plugin` gains `observes_mesh_label_metadata()`,
defaulting to `true`, so custom plugins keep seeing the `mesh.source.*` /
`mesh.destination.*` labels that `workload_metrics` stamps. A request whose
chain contains only `spiffe_identity`, `mesh_authz` and a `workload_metrics`
instance without span exporters (for example a sidecar with Telemetry access
logging disabled) no longer carries those label keys in
`RequestContext.metadata` / `TransactionSummary.metadata`; nothing in such a
chain can read them, and mesh metrics and the service graph report the same
labels as before. See [mesh.md → How workload labels reach
metrics](mesh.md#how-workload-labels-reach-metrics-issue-6793).

### Custom plugins: request metadata is a `MetadataMap` (PR #6787)

These metadata maps are now `ferrum_edge::plugins::MetadataMap`:

- `RequestContext.metadata`, `TransactionSummary.metadata` and
  `StreamTransactionSummary.metadata`;
- `WsDisconnectContext.metadata`, which every `on_ws_disconnect` receives;
- `StreamConnectionContext.metadata` (an `Option<MetadataMap>`) and the map
  `take_metadata()` returns, in `on_stream_connect`;
- the map a `UdpMetadataSink::update` closure receives, in `on_udp_datagram`,
  and the session map `UdpMetadataSink::new` wraps (it takes a
  `&Mutex<MetadataMap>`; build one with `Mutex::new(MetadataMap::default())`).

`MetadataMap` is a `HashMap<String, String>` keyed with
`ahash`'s per-process randomly seeded hasher instead of std's SipHash. Keys,
values, redaction and every serialized log or metric are unchanged, and
`get`, `insert`, `remove` and iteration work as before. Built-in plugins are
unaffected. Before upgrading, update custom plugins that name the type:

- Build an empty map with `MetadataMap::default()`, not `HashMap::new()`, and
  a populated one with `MetadataMap::from_iter([...])`.
- A helper that takes `&HashMap<String, String>` and receives metadata should
  take `&MetadataMap`, or be generic over `S: std::hash::BuildHasher` to accept
  both maps.
- Convert between the two map types with `.into_iter().collect()`.

### Custom plugins: `PluginHttpClient` accessors return an owned client (#6651, PR #6669)

`PluginHttpClient::get()`, `get_http1()` and `get_http2()` now return
`Result<reqwest::Client, PluginHttpClientUnavailable>` instead of
`Result<&reqwest::Client, PluginHttpClientUnavailable>`. The owned handle is a
cheap `Arc` clone. With gateway CRLs enforced it is the client for the current
CRL generation, and a CRL refresh replaces it, so a client cached across
requests would keep using connections opened before a revocation. Built-in
plugins are unaffected. Before upgrading, update custom plugins:

- Call the accessor per request and bind the result
  (`let client = http.get()?;`), then use `client.post(...)` as before.
- Pass `&client` where a function takes `&reqwest::Client`.
- Do not store the returned client in plugin state; keep the
  `PluginHttpClient` and call the accessor again on the next request.
- Keep handling the `Err(PluginHttpClientUnavailable)` case as before: the
  shared client could not be built, and the request should fail closed.

### Underscore spellings in `output_claim_headers` / `outputClaimToHeaders` (#6656)

`output_claim_headers` on `jwks_auth`, and Istio `RequestAuthentication`
`outputClaimToHeaders`, now treat `_` as `-` when checking reserved and duplicate
destinations. A mapping to `X_Real_IP`, `X_Forwarded_User` or another underscore
spelling of a reserved header, or two mappings such as `X-Tenant-Id` and
`X_Tenant_Id`, is refused. A RequestAuthentication refused for any reason now makes
the workloads it selects answer every inbound HTTP request with `503` until it is
fixed, so check `FerrumAccepted` on every RequestAuthentication before upgrading.

### Metadata values are redacted unless allowlisted (issue #6619)

- Metadata values are now logged only under the gateway's reviewed built-in
  keys, an exact list of names rather than whole namespaces. Transaction-log
  metadata from custom plugins (including names under a built-in prefix such as
  `mesh.`), operator-configured metadata keys (for example a custom
  `model_key`) and `workload_metrics` custom tag names now log as
  `[REDACTED]`. List the names you have reviewed as non-secret in
  `FERRUM_LOG_SAFE_METADATA_KEYS` (comma-separated, exact names or `prefix*`).
  Credential-shaped entries are ignored with a startup warning.
- `workload_metrics` `custom_header_tags` / `custom_env_tags` now emit
  `[REDACTED]` unless the source header or environment variable is listed in
  `safe_tag_sources` (plugin config, or mesh `tracing.safe_tag_sources`).
  Tags translated from an Istio `Telemetry` CRD need the same declaration.
- `transaction_debugger` `text/plain` captures drop every assignment line
  whose field name is not listed in `safe_text_fields`.

### Stricter admission of credential-shaped names (issue #6619)

Configuration that names a credential-class field is now rejected at
validation time where it previously loaded:

- log-schema `static_fields` (including nested names), rename targets and
  derived field names such as `session_id`, `client_assertion` or
  `gpg_passphrase`;
- `workload_metrics` custom tag dimension names, header-tag sources such as
  `x-session-id` or `x-key-private`, and environment-variable tag sources
  such as `GPG_PASSPHRASE`, `HSM_PIN` or `KEY_PRIVATE`.

Before upgrading, remove each such field or tag, or replace its value with a
fixed placeholder. Values logged under these names are treated as secrets, so
renaming a field that still carries one (for example `session_id` to
`correlation`) would log the same secret under the new name. Rename only a
field whose value you have confirmed is not a secret.

### Cleartext OPA, serverless and tracing endpoints need an opt-in (issue #6617)

`opa` (`opa_host`), `serverless_function` (`function_url`, `aws_endpoint_url`),
`otel_tracing` (`endpoint`) and `workload_metrics` (tracing-provider URLs) now
refuse an `http://` endpoint at load time unless its host is a loopback IP
literal written as `127.d.d.d` or `[::1]`. Before upgrading, for each such
plugin either:

- switch the endpoint to `https://`,
- point a co-located sidecar at `127.0.0.1` instead of `localhost`, or
- set `allow_plaintext: true` on the plugin when cleartext to that host is
  intended (for example an in-cluster OPA or collector service).

Mesh mode needs no action: injection sets `allow_plaintext: true` on the
`workload_metrics` plugin for translated providers that use `http://`. A
`workload_metrics` instance you configure directly needs the flag yourself.

### `claim_headers` follows the `output_claim_headers` bounds (#6620)

On `jwks_auth`, `oauth2_introspection` and `oidc_relying_party`, a
`claim_headers` object now admits at most 16 mappings, claim paths of at most
256 bytes with no whitespace or control characters, header names of at most
128 bytes, no two mappings naming the same header (`X_Tenant_Id` counts as
`X-Tenant-Id`), and none of the framing, provenance, credential-bearing or
gateway-reserved destinations `output_claim_headers` already refused
(`cookie`, `content-length`, `forwarded`, `via`, `x-real-ip`, `x-forwarded-*`,
`x-ferrum-*` and similar). A stored config outside these bounds fails to load:
map the claim to a non-reserved header such as `x-authenticated-user`, and
split or merge mappings as needed. At request time a claim value that is not a
valid header value or exceeds 8192 bytes now leaves the destination absent.

### AI guard pattern and scan bounds (#6608, PR #6640)

`ai_response_guard` and `ai_prompt_shield` now refuse at admission:
- a custom regex that matches the empty string;
- a pattern `name` over 128 characters;
- a rendered `redaction_placeholder` over 512 bytes;
- a repeated built-in pattern name;
- more than 256 custom regex patterns per list (1024 `blocked_phrases`);
- a `max_scan_bytes` above 67108864 (64 MiB).

Structured redaction that would grow a response past its allowance now fails closed (`502` for the response guard, `413` for the prompt shield) instead of delivering an oversized rewrite. Adjust configs that exceed these bounds before upgrading.

### `jwks_auth` provider limits (PR #6644)

A `jwks_auth` instance accepts at most 64 `providers`. For every `issuer`, the providers that share it plus the providers that set no `issuer` must total at most 8, and at most 8 providers may omit `issuer`. A config past these limits is refused at construction. A token is now verified only against providers whose `issuer` equals its `iss`, plus issuer-less providers. Merge duplicate providers, or split very large provider sets across routes. In mesh mode, identical RequestAuthentication rules are installed once. A combined set past the limits fails construction, so the data plane keeps its last accepted configuration.

### `VAULT_ADDR` must use `https` for a remote Vault (#6582)

`_VAULT` and `vault://` resolution now refuses a plaintext `http` `VAULT_ADDR`
unless the host is loopback (`localhost`, `127.0.0.0/8`, `::1`). Startup and
`ferrum-edge validate` exit with a diagnostic naming `VAULT_ADDR`. Switch the
address to `https`. If you must keep plaintext to a remote Vault, set
`FERRUM_VAULT_ALLOW_PLAINTEXT=true` in the environment and expect a warning at
startup. A Vault redirect to a plaintext address is refused under the same
rule, and a loopback `http` Vault (for example a local agent) is no longer
reached through `HTTP_PROXY`/`ALL_PROXY`.

### `soap_ws_security` checks pinned certificate validity and refuses zoneless instants (PR #6632)

A certificate in `x509_signature.trusted_certs` or
`saml.trusted_signing_certs` is now trusted only between its `notBefore` and
`notAfter`. Signatures from an expired or not-yet-valid pin get `401`. Such a
pin still loads, with a warning, so a replacement can be staged ahead of its
`notBefore`. Before upgrading, replace any pinned certificate that has expired.
`xsd:dateTime` values without a `Z` or `±hh:mm` designator (Timestamp,
PasswordDigest `Created`, SAML `Conditions`/`SubjectConfirmationData`) are now
rejected. Make sure partners send UTC instants with a designator.

### Hard ceilings on cache and decode size knobs (#6612, PR #6638)

These plugin fields are now refused at admission above a hard ceiling:
- `response_caching` `max_entries` is capped at 10000000.
- `openapi_validator` `max_body_bytes` is capped at 67108864 (64 MiB).
- `body_validator` `grpc_max_decompressed_size_bytes` is capped at 67108864.

An omitted `body_validator` value inherited from a larger `FERRUM_MAX_REQUEST_BODY_SIZE_BYTES` is clamped to the ceiling instead of refused. Lower any configured value above its ceiling before upgrading; otherwise the plugin config is rejected (`400` on the Admin API, startup failure in file mode).

### `waf` exemption and unlisted-content-type defaults are stricter (PR #6646)

- `global_exemptions.header_present` values must be shared secrets of at
  least 16 characters. Replace any `null` (presence-only) or short value with
  a secret that a trusted hop in front of the gateway injects, and have that
  hop strip client copies of the header.
- `global_exemptions` criteria now combine with AND. If an exemption lists
  several of `paths`, `methods`, `ips`, and `consumers` and relied on any one
  of them matching, add `match: any` (or split the intent so each criterion is
  safe alone).
- `on_unlisted_content_type` and the new `on_unlisted_response_content_type`
  default to `fail_closed`. Under enforcing body rules, a non-empty body whose
  `Content-Type` is not in the scan scope is now refused (`403`).
  `text/event-stream` responses, bodiless responses (`HEAD`, 1xx, 204, 304)
  and exempt requests are not governed by the response option. Before
  upgrading, add the types your routes legitimately carry to
  `body_content_types`, enable `inspect_multipart` / `inspect_binary_body`,
  exempt upload/download routes, or set the option to `allow` explicitly.
  gRPC, protobuf, and image bodies are unlisted by default.
- `body_methods` now includes `DELETE`.

### `ai_transcript_audit` `redaction.hash_secret` needs 32 characters (issue #6617)

The minimum length of `redaction.hash_secret` rose from 16 to 32 characters
(Unicode code points). A config with a shorter secret is refused at load time.
Before upgrading, replace the secret with a random value of at least 32
characters. Placeholder digests and body hashes keyed with the old secret will
no longer match the new ones, so collectors that correlate across the upgrade
see a one-time break.

### Cleartext AI embedding endpoints need an opt-in (issue #6617)

`ai_semantic_cache` and `ai_semantic_firewall` send an API key with every
embedding call. An `http://` embedding endpoint is now refused at load time
unless its host is a loopback IP literal written as `127.d.d.d` or `[::1]`.
The name `localhost` does not count, because DNS overrides decide where it
connects. Before upgrading, either:

- switch the endpoint to `https://`,
- point a local sidecar at `127.0.0.1` instead of `localhost`, or
- set `semantic_embedding_allow_plaintext: true` (cache) or
  `provider.allow_plaintext: true` (firewall) when cleartext to that host is
  intended.

`ai_semantic_firewall` also refuses a `provider.endpoint` that contains
whitespace or control characters instead of trimming them.

### keyauth API keys need at least 16 non-whitespace characters (#6577)

Consumer create, update, batch, restore, and the credential endpoints now
reject a `keyauth` `key` with fewer than 16 non-whitespace characters (`400`),
and a file-mode config that contains one fails to load. A database-mode gateway
or control plane keeps authenticating keys it already stores, with a validation
warning at each load. A data plane, however, refuses any CP snapshot that
contains a short key and keeps its previous config; a newly started DP has no
config at all. **Rotate every short key before upgrading** file-mode gateways
and CP/DP deployments, through `POST /consumers/{id}/credentials/keyauth` (add
the new key, move clients, then delete the old entry).

### `cors` credentialed origin matchers (PR #6639)

With `allow_credentials: true`, a `"*.suffix"` origin is refused when the suffix is a single label, a public suffix, or has a Public Suffix List rule beneath it (`*.com`, `*.co.uk`, `*.github.io`, `*.amazonaws.com`). A credentialed `regex` origin must prove that it pins the host. Use exact origins, a registrable-domain wildcard such as `"*.example.com"`, an anchored regex ending in a fixed domain, or the host-bounded prefix `scheme://host:`. Without credentials these matchers are unchanged.

0.9.19 refreshes the bundled Public Suffix List to `psl` 2.1.245 and regenerates
the ancestor index (PR #6954). Revalidate credentialed wildcard origins
against the updated shared-hosting boundaries before upgrading.

### `access_control` refuses an explicitly empty allow-list (#6607)

`allowed_consumers: []` or `allowed_groups: []` used to mean "no allow
restriction", so beside a deny-list or `allow_authenticated_identity` it
admitted everyone the deny side did not name. A present but empty allow-list
is now a config validation error, and a stored config that carries one fails
to load. Delete the key if no allow restriction is intended, or list the
consumers or groups that should be admitted. Empty deny-lists are unaffected.

### Azure Key Vault references must use `https://` (#6570, PR #6603)

The Azure Key Vault backend now uses the 1.x Azure SDK. That SDK sends the
Entra bearer token only over TLS, and Ferrum now refuses any vault URL that is
not `https://`. This applies to `_AZURE` values and to `azure://` TLS sources.
Such a URL fails `ferrum-edge validate` and startup.

- **Public or private-link vaults (`https://<vault>.vault.azure.net/...`):** no
  change.
- **`http://` emulators, fakes, sidecars, or proxies:** serve them over TLS. If
  their certificate is not publicly trusted, set `FERRUM_TLS_CA_BUNDLE_PATH` in
  the process environment to the issuing CA. Key Vault calls trust it in
  addition to the platform roots. An unreadable, non-regular, or oversized
  bundle, or one with no certificates, now fails resolution. A sidecar that
  relays Azure's `resource="https://vault.azure.net"` challenge must be
  addressed as `<vault>.vault.azure.net`, because the SDK checks the challenge
  domain against the request host.
- **Embedding code:** `AzureCredentials::new` and
  `AzureCredentials::from_static_token` are `async` and return a `Result`.

See [FEATURES.md](../FEATURES.md#tls-and-trust) for an emulator example.

### `jwt_auth` rejects an unexpected `aud` claim (#6576)

With no `audiences` configured, `jwt_auth` used to skip audience checks
entirely. It now keeps strict validation: a token without `aud` still
authenticates, but a token that carries an `aud` claim gets `401` unless
`audiences` lists a matching value. If your issuers put `aud` in consumer
tokens, list the accepted values in the plugin's `audiences`.

### `request_mirror` strips credential-shaped names (PR #6631)

Cross-origin mirrors now drop any header or decoded query name that looks like a credential (for example `x-session-id`, `jwt`, `session_id`, `key`, `code`, `PHPSESSID`), in addition to the previous lists. If a mirror target legitimately needs one of these names, list it in `forward_sensitive_header_allowlist` or `forward_sensitive_query_allowlist` together with `forward_sensitive_headers` / `forward_sensitive_query: true`. Query allowlist entries may now contain brackets (`filter[key]`) but not `%`, `+` or query delimiters.

### Shared consumer credentials are refused (#6572)

Consumers whose `id`, `username` or `custom_id` collide are still quarantined
as before: the later consumer is left out of the snapshot. Among the remaining
consumers, a configuration in which two consumers of one namespace share a
`keyauth` key, a `basicauth` username, or an exact `mtls_auth` identity is now
refused by
database full loads, control planes, data planes, and incremental applies; the
previous configuration stays live on a running gateway. The Admin API already
refused to create such collisions, so only rows written out of band or before
that check can trigger it.

At **startup** there is no previous configuration: a database-mode gateway
whose initial load is refused falls back to a valid backup if one is configured,
and otherwise exits before its Admin API binds. **Before upgrading**, look for
`Credential collision` warnings in the gateway log and rotate or remove one
side of each collision, either through the Admin API of a still-running
(pre-upgrade) instance or directly in storage.

### `openapi_validator` bypass headers need a secret (PR #6634)

Each `bypass.header_present` entry must now map the header name to a secret of 16–4096 visible ASCII characters. A request skips validation only when the header carries exactly that secret. Replace `null` (presence-only) entries with a long random secret, and have a trusted hop or gateway plugin inject the header. Configs that still use `null` or a short value are refused at construction.

### `jwks_auth` metadata flag no longer allows missing tokens (PR #6596)

`emit_mesh_request_principal_metadata: true` used to let a request without a
token through unauthenticated when that `jwks_auth` was the only applicable
auth plugin. It now only emits metadata, and such a request gets `401`. Mesh
mode is unaffected: its generated RequestAuthentication plugin sets the new
`allow_missing_token: true` option. If a standalone gateway relied on the old
pass-through for optional authentication, set `allow_missing_token: true` on
that `jwks_auth` explicitly. The gateway logs a warning for it.

### Gateway material references from `ns`-claimed operator tokens (#6092, PR #6316)

An `operator` admin token that carries an `ns` claim is now confined even when
`FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM=false`.

- **Backend TLS and TLS-material plugin fields** accept only inline PEM,
  `system://` or a `k8s://` Secret in the addressed namespace. This covers
  proxy and upstream `backend_tls_client_cert_path`,
  `backend_tls_client_key_path` and `backend_tls_server_ca_cert_path`, the
  `mesh_route_dispatch` route-local `backend_tls` fields, `udp_logging`
  `dtls_*`, and the `soap_ws_security` trusted certificate lists.
- **Plugin fields that name a gateway file or native library setting** are
  refused outright. This covers the `kafka_logging` `ssl_*_location` fields
  and non-tuning `producer_config` keys, the `api_chargeback_sink` ClickHouse
  TLS files and `spool.dir`, gRPC descriptor paths, and `geo_restriction`
  `db_path`.
- **Custom (non-built-in) plugins** cannot be created or changed with such a
  token.

Anything else is refused with `400` before it is loaded. Values already stored
at the same field path keep working and survive unrelated updates, and `admin`
tokens are not restricted. Automation that writes these fields with
`ns`-claimed operator tokens must use an `admin` token instead.

### `kafka_logging` native `producer_config` keys need an opt-in (#6539)

`kafka_logging` now refuses `producer_config` keys that load native code, run
a host command, or make librdkafka read or write a gateway file, for every
token including `admin`: `plugin.library.paths`, `ssl.engine.location`,
`ssl.engine.id`, `ssl.providers`, `sasl.kerberos.kinit.cmd`,
`sasl.kerberos.keytab`, `sasl.oauthbearer.assertion.private.key.file`,
`sasl.oauthbearer.assertion.file`,
`sasl.oauthbearer.assertion.jwt.template.file`, `https.ca.location` and
`offset.store.path`. A stored config that carries one fails to build its
producer. Remove the key, or set `FERRUM_KAFKA_ALLOW_NATIVE_CONFIG=true` on
every node that admits or runs the plugin when you rely on one of these
librdkafka features and trust your admin writers with code execution on the
gateway host.

### MongoDB 4.4.2 is the oldest supported server (#6592, PR #6571)

The `mongodb` driver is now 3.9.1, which refuses servers that report a wire
version below 9. Before you upgrade a gateway that uses `FERRUM_DB_TYPE=mongodb`,
check the server version with `db.version()`.

- **MongoDB 4.2 and older, and 4.4.0–4.4.1:** upgrade the server to 4.4.2 or
  later first. The new binary cannot start against them.
- **Azure Cosmos DB for MongoDB (RU):** not supported. Move to MongoDB, Atlas,
  or another backend.

See [docs/mongodb.md](mongodb.md#supported-server-versions) for the full table
and the Linux kernel note for MongoDB 8.0.21+, 8.3 and 9.0.

### HTTP/3 `ctx.query_params` is percent-decoded (#6580)

HTTP/3 now fills `ctx.query_params` with percent-decoded names and values, as
HTTP/1.1 and HTTP/2 always have. Built-in plugins are unaffected. A custom
plugin that read the raw HTTP/3 form (`%2Fadmin`) now sees `/admin`, the
same value it already saw over HTTP/1.1 and HTTP/2. Remove any HTTP/3-only
decoding you added. A custom plugin that called
`RequestContext::materialize_query_params_raw()` or tested the
`NEEDS_DECODED_QUERY_PARAMS` capability bit must drop those calls, because both
are removed. For a security decision on the query, use
`plugins::utils::query::canonical_query_for_policy`, as described in
[CUSTOM_PLUGINS.md](../CUSTOM_PLUGINS.md#request-context).

## Upgrading to 0.9.17

0.9.17 was published on 2026-10-10 UTC from commit
`669c574c1d1e88e84dccb26a8159939e6694644d`. It carries the changes prepared
for 0.9.16. The 0.9.16 tag exists, but its production ARM64 build failed twice
and no release was published, so upgrade directly from 0.9.15 to 0.9.17.

0.9.17 fixes the published QUIC advisories affecting 0.9.15 and includes
security and correctness changes that can refuse previously accepted
configuration or traffic. CP/DP must run the same build. The ConfigSync
revision remains `3`; the build-out database rules above still apply.

Before rollout, review namespace-bounded admin clients (#6095), custom plugin
name collisions (#6022), AWS endpoint overrides (#6111), Gateway API and mesh
EndpointSlices (#6108, #6123), node-agent/CNI privileges (#6112, #6122),
HTTP proxy cycles (#6109, #6128), gRPC-intended route policy (#6110), and
HTTP/2 WebSocket early data (#6107). Review dashboards for the upload error
changes (#6022), and treat cached admin `503` as unavailable rather than
deleted (#6143). The matching
[`contracts-edge-0.9.17`](https://github.com/ferrum-edge/ferrum-contracts/releases/tag/contracts-edge-0.9.17)
release was published on 2026-10-10; there is no `contracts-edge-0.9.16`.
Move downstream contract pins when each consumer adopts 0.9.17.

### Namespace-bounded admin tokens and Nexus metrics (#6091, #6095)

An admin JWT carrying an `ns` claim is now namespace-bounded even when
`FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM=false`. That flag controls whether
namespace claims are required; it no longer disables a claim that is present.
The requested namespace, including the default `ferrum` when the header is
absent, must be covered by the token. Namespace listings are filtered.

Namespace routes include configuration resources, `/plugins`, `/diagnostics`,
`/deployment-snapshot` and namespace-scoped probes. Fleet routes such as
cluster/process operations and global exports refuse bounded tokens, and
unclassified routes fail closed. Use an appropriate claimless fleet credential
for global operations. A fleet token does not replace the namespace claim
required by a namespace route when claim enforcement is enabled.

Bounded JWTs and viewer-ceiling credentials receive a tenant health/status
shape: `status`, `ready`, `mode`, `admin_writes_enabled` and `namespace`.
The namespace block is always present. Its `active` is `null` when the served
namespace is outside the credential's claim or ceiling; it never reveals
another namespace's name. Existing allowlisted-IP detailed health behavior
is separate from JWT authorization.

`/metrics` refuses a namespace-bounded JWT with `403` even if its source IP
is on the metrics allowlist. Before Nexus adopts 0.9.17, set its
**`FERRUM_METRICS_BEARER_TOKEN`** to the separate Edge metrics bearer token.
Otherwise the Usage card reports **unavailable (refused)**. Retain the
namespace-bounded admin token for ordinary Nexus requests. Foundry and
GitForgeOps must use their coordinated namespace-aware client updates too.

### Custom plugins and stored compositions (#6022)

Trust follows the concrete type registered by the built-in factory, including
the cache's own wrappers. A custom plugin's reported built-in name no longer
substitutes for a built-in global policy or acquires its exemptions. Global
built-ins compose with scoped built-ins even when a custom same-named plugin
is present. Scoped custom request-size plugins still replace a same-named
global custom instance; they cannot hide the real built-in limit.

Review chains whose custom plugins report built-in names, especially around
admission, body limits, compression, caching, gRPC-Web and mesh authorization.
A managed mesh listener's `mesh_authz` readiness requires the actual built-in
enforcer. gRPC-Web method-router/deadline admission and response translation
likewise recognize the registered built-ins only.

**An upgrade is a restart.** In database mode, an invalid stored composition
can prevent the new process from starting. Reload retention of a last-good
configuration does not rescue that startup. Validate file-mode configuration
with `ferrum-edge validate`. In database mode that command checks only the
backup file; exercise the admin API dry-run or a staging node against a copy
of the stored configuration before replacing the serving process. Invalid
admin writes return `400`; a later rejected reload retains the existing
running configuration.

### Process AWS credentials and endpoint overrides (#6111)

When `serverless_function` (`aws_lambda`) or `ai_federation` (`aws_bedrock`)
obtains an access-key id or secret from the process environment, it admits
only a lowercase supported commercial, GovCloud or China region and that
service's regional HTTPS endpoint on the default port. Supported forms
include standard, FIPS, dual-stack and interface VPC endpoints. The China
Bedrock default now derives `bedrock-runtime.<region>.amazonaws.com.cn`.
See [Ambient AWS credential scope](plugins.md#ambient-aws-credential-scope)
for the exact endpoint grammar.

Review rows using LocalStack, mock/proxy endpoints, malformed regions, ISO
partitions or the European Sovereign Cloud with environment credentials.
Use an admitted AWS endpoint, provide the row's own complete credentials,
or deliberately set `allow_custom_endpoint_with_ambient_credentials: true`
(top-level in `serverless_function`, per provider in `ai_federation`). The
opt-in lets that config writer redirect the gateway's ambient credentials;
restrict who may write it.

`AWS_SESSION_TOKEN` is paired only with an environment-derived key pair.
Put `aws_session_token` beside a config-provided key pair when needed.
An operator-set `AWS_LAMBDA_ENDPOINT_URL` remains trusted when the row does
not override `aws_endpoint_url`; the region is still screened.

Admin/file validation rejects inadmissible configurations, and stored invalid
rows can be quarantined. Runtime revalidation happens before signing:
`serverless_function` fails closed with `500` /
`ambient_credential_endpoint_refused` regardless of `on_error`; AI federation
refuses the provider before sending credentials.

### Gateway API Service EndpointSlices (#6108)

For a non-ExternalName Service in the observed Pod scope, every dialable
endpoint in every slice labelled `kubernetes.io/service-name` must belong
to an observed Pod in the Service's namespace and not another namespace's
Pod. This includes additional slices attached to a selector-backed Service
and slices carrying both ordinary Service and MCS labels. For a
selector-backed Service, a same-namespace Pod `targetRef` whose own status
reports the IP also supports host-network DaemonSets.

An endpoint explicitly reporting both `ready: false` and `serving: false`
is ignored. A departed Pod's IP remains attributed for 60 seconds after the
first reconcile that no longer observes it, with a newly observed Pod taking
precedence. With a cluster-wide watch (`FERRUM_CP_NAMESPACES="*"` and
`FERRUM_K8S_WATCH_NAMESPACES` unset), that remembered claim can vouch for
any endpoint. With a restricted watch, it can vouch only for an endpoint
marked `terminating: true` and explicitly `ready: false`; a ready endpoint
at a departed Pod's IP is refused until an observed Pod claims it.

HTTPRoute/GRPCRoute refuse the affected backend's traffic; TCPRoute,
TLSRoute and UDPRoute refuse the route. Status reports
`ResolvedRefs=False` / `RefNotPermitted`, with a translation warning.
Before upgrading:

- Keep Pod discovery enabled and cover the Services' namespaces. With
  `FERRUM_K8S_POD_DISCOVERY_ENABLED=false` or a Service outside the Pod watch
  scope, selector-less backends are unverifiable and refused; selector-backed
  Services are admitted with an explicit warning that attached slices cannot
  be checked.
- For a same-namespace selector-less Service fronting an external database
  or VM, set `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS=true` only
  when intended. Also enable `FERRUM_K8S_NODE_LOCALITY_ENABLED=true`, grant
  cluster-scoped Node list/watch (`controlPlane.rbac.nodeLocality: true` in
  the chart), and ensure at least one Node is observed. Endpoints claimed by
  an observed Pod, Service ClusterIP, Node address or Pod CIDR are excluded.
  A cross-namespace ReferenceGrant does not enable this opt-in.
- Review selector-backed Services fed by KubeVirt, Multus or other secondary
  address writers. Addresses absent from Pod status are refused. Move an
  intended external backend to a selector-less Service and evaluate the
  preceding opt-in; it never applies to selector-backed Services.
- Move a backendRef to the Service in the owning Pods' namespace, with a
  ReferenceGrant when appropriate. EndpointSlice write permission does not
  grant permission to bypass namespace ownership.

FQDN/unparseable, loopback, link-local, unspecified, multicast, broadcast and
cloud-metadata addresses are always refused, including `169.254.169.254`,
`fd00:ec2::254`, `100.100.100.200` and `168.63.129.16`, and their NAT64 or
IPv4-compatible representations. A Pod reporting such an address does not
make it a permitted backend.

### Mesh Pod targets and ServiceImport endpoints (#6123)

A Pod `targetRef` must name a Pod in the same namespace whose own status
reports the endpoint IP, with no other namespace's non-host-network Pod
claiming it. A missing targetRef can use only uniquely attributable,
non-host-network Pod IPs. Host-network endpoints need a checked targetRef.
Normalized IP spellings are equivalent; secondary addresses absent from
Pod status are dropped with a warning. Model non-Pod workloads with the
supported WorkloadEntry mechanism instead of a misleading Pod reference.

ServiceImport slices must have the expected controller provenance and an
observed import within the Pod watch scope. FQDNs, other-namespace Pod
addresses and local infrastructure are refused. Service ClusterIPs require
checked attribution to the same exported Service. Enable Node inventory and
RBAC plus a cluster-wide Pod watch to make the full local-address check
possible; incomplete inventory produces an unchecked warning.

The managed-by label records provenance; it is not authentication. Keep
EndpointSlice/ServiceImport writes and ReferenceGrants under trusted RBAC.
Remote endpoints still rely on that controller trust. When no endpoints
are admitted, discovery uses its clusterset-DNS fallback; a headless
Service's port must match the Pod container port.

### Backend TLS refusal and reload (#6105)

Invalid backend TLS material now refuses dispatch across all pooled/direct
HTTP, gRPC, H3 and WSS paths even when `FERRUM_TLS_NO_VERIFY=true`. Repair
the referenced CA, certificate or key instead of relying on the no-verify
setting to bypass an invalid-material marker. Reload refuses only affected
destinations and drains their old pools.

For TCP TLS, an invalid in-place rotation may retain a running listener only
when its source references, routing and CRL inputs are unchanged; the reason
is `backend_tls_rotation_invalid`. Changed CRL inputs require stopping it
with `backend_tls_invalid`. A failure to load the whole CRL file aborts the
reload, preserving the previous global configuration.

### Node-agent and CNI privileges (#6112, #6122, #6126)

The node agent no longer needs `hostPID`. NodeWaypoint capture drops
`SYS_ADMIN` by default; an explicitly set `dropCapSysAdmin: false` preserves
the older-kernel exception (for example Linux 5.7). Missing/null values mean
drop. The separate Ambient/NodeWaypoint proxy privilege requirements do not
change. Current capture needs `PERFMON` and a runtime seccomp profile that
permits its BPF operations; older runtimes may need the documented Localhost
seccomp profile.

The CNI installer still runs as uid 0, with `capabilities.drop: [ALL]`,
`allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true` and
`privileged: false`. The rollback sidecar explicitly sets `privileged: false`
too. Make `nodeAgent.cni.hostBinDir`, `hostConfDir` and `hostSocketDir`
root-owned with owner read/write/search access, and scanned config files
root-owned/readable (mode `0600` is sufficient) or world-readable. Without
DAC override capabilities, root is subject to these ordinary permissions.

The upgrade first removes the release's old chained conflist. A subsequent
permission failure leaves the node unchained and the node-agent in Init
error until ownership/access is repaired. Copy the security contexts into
hand-maintained manifests. CNI staging now sets file modes through the open
file descriptor before rename, preserving the intended protection against
path substitution.

### Proxy hop budgets and plugin egress (#6109, #6128)

HTTP-family requests propagate gateway-owned `X-Ferrum-Hops`. The default
maximum is `10`, configurable with `FERRUM_MAX_PROXY_HOPS` (`0` disables,
range `0`–`255`). Each outbound HTTP proxy hop sends received count plus
one. Plugins cannot strip or replace it. A malformed or repeated client
field returns `400` without an `X-Gateway-Error` token (gRPC
`INVALID_ARGUMENT`); the limit returns `508` / `loop_detected` (gRPC
`FAILED_PRECONDITION`). Admission occurs before gRPC-Web translation, so
that frontend can receive an ordinary HTTP error here.

Check intentional chains longer than ten hops and update dashboards for
`loop_detected`, `proxy_hop_limit` and `proxy_hops_invalid`. Frontend hop
admission uses status counters and bounded warnings; it does not create a
normal transaction-summary/request-error row. A preceding gateway relaying
the refusal can report its usual backend-error outcome. A backend `508`
is never retried.

Request-scoped plugin HTTP calls and mirrors inherit hop context, including
calls that could re-enter a gateway. Their configured header maps cannot
override it. Background exporters and credential refresh jobs have no
request context and do not carry this header; do not configure them into
self-loops. Stream protocols carry no HTTP hop header. Mesh delivery to
a local workload does not add a proxy hop, but listener-cycle endpoints
are refused rather than used as a loop escape.

### gRPC-intended routes, CORS and Sidecar CONNECT (#6110)

A route-scoped `grpc_method_router` or custom gRPC-only admission plugin
makes the plain HTTP/WebSocket view refuse with `403` /
`route_protocol_admission`. A global method router alone does not restrict
plain HTTP (it emits the existing warning). gRPC-Web can run the registered
built-in method-router/deadline policy, but refuses other native gRPC
admission it cannot enforce.

For browser preflight, use a CORS plugin that actually answers locally.
The exemption requires a bodiless request and transport END_STREAM proof;
H3 waits no more than two seconds or the shorter backend read timeout.
An unmatched or forwarding preflight is still refused and never sent to
the backend. Bare Sidecar CONNECT to a port governed by an HTTP application
route is refused with `403` / `http_application_port`, including after a
live reload. When stream and HTTP port declarations overlap, HTTP policy
wins. Other stream ports, CONNECT-UDP and Ambient/Waypoint behavior retain
their separate admission rules.

### Client aborts record `499` / `CANCELLED` on every path (#6772)

A client that resets its request stream, sends `STOP_SENDING`, or closes its
connection before response headers now gets one terminal on every
HTTP-family path. It is logged and counted as `499` with
`error_class: client_disconnect` and `client_disconnected: true`, and native
gRPC records `CANCELLED`. Before this change, the streamed HTTP/3 paths
recorded these aborts differently. The native HTTP/3 backend path wrote and
counted a gateway `502`. Native HTTP/3 gRPC and the HTTP/3-to-gRPC bridge
answered `UNAVAILABLE`. The plain HTTP/3-to-HTTP bridge logged status `0`.
The aborted client is no longer sent a `502`: its HTTP/3 response is reset
with `H3_REQUEST_CANCELLED`, and gRPC clients still on the response direction
receive `CANCELLED` trailers. Backend health stays neutral.

Alerts and dashboards keyed on `5xx`, on gRPC `UNAVAILABLE`, or on status `0`
see fewer of these requests, and those keyed on `499` or `CANCELLED` see
more. Only proven client actions count. A stream or connection the gateway
closed itself (a shutdown, its own graceful or error close, or its own
idle-timeout expiry) is logged as the
gateway's `503` / `UNAVAILABLE` and is not a client disconnect. This applies
to the buffered HTTP/3 drains too, under the new rejection phase
`gateway_closed_h3_upload`. An HTTP/3 framing violation (an undecodable
trailer section, a frame after it, or a frame error) is `400` /
`INVALID_ARGUMENT`. The plain bridge previously recorded it as a client
disconnect, and the gRPC paths as `UNAVAILABLE`. A client that cancels a native
HTTP/3 request while the backend withholds its response head is now a client
abort, not a backend timeout. The buffered plain and mesh bridges no longer
write a `499` response to a departed client; they reset the response.
Deadlines, authorization-lifetime terminals, and backend failures keep their
status.

### Upload completion and error accounting (#6022)

Sending trailers no longer proves that a request stream ended. H2/H3
buffered collection waits for the real END_STREAM/FIN, including when
transport wrappers mask a `NO_ERROR` reset. A reset after trailers cannot
deliver a complete backend request. On the streamed H3-to-HTTP bridge,
HTTP/1 backends see the connection close without its terminal chunk and
HTTP/2 backends see a reset. This holds with or without a client
Content-Length. The one clean early end is an intentional halt after a
valid early backend response.

The native H3 path reports an upload stream reset as `502` with
`protocol_error`; an idle connection timeout uses `connection_timeout`.
Native H3 gRPC streaming and the streaming gRPC bridge use `UNAVAILABLE`
with client-disconnect accounting. These client faults do not charge backend
health, breakers or H3 capability. Alerts can see more `5xx`/`UNAVAILABLE`
and fewer of the previous `400`/`INVALID_ARGUMENT` responses. Undecodable
trailers or illegal frames after trailers are recorded as client disconnects
on the plain streamed bridge; a buffered H3 drain can instead raise an H3
connection error and close the whole connection. #6772 (above) replaces the
streamed-path accounting in this paragraph with the shared `499` /
`CANCELLED` client-abort terminal and `400` / `INVALID_ARGUMENT` for
malformed uploads.

Early H1/H2 prebuffers, terminal-body drains and buffered H3/gRPC bridges
finalize cancelled uploads exactly once, run cleanup/committed hooks, and
record `client_disconnect` with `499` or gRPC `CANCELLED`. Malformed input
remains distinct from a real cancellation. New rejection phases identify
the relevant prebuffer, terminal-body or buffered bridge stage. Consumers
must accept the updated diagnostic-ref vocabulary.

Native gRPC request-buffer capacity failures use trailers-only
`RESOURCE_EXHAUSTED` across ordinary, Unix-socket and mesh-mTLS paths.
The built-in gRPC-Web translator converts once; plain HTTP keeps `503`.
The `499` → `CANCELLED` conversion also applies to HTTP/3 rejects and
operator-configured `499` responses from `request_termination` and
`fault_injection` when no explicit gRPC status is supplied.

A client delaying FIN after trailers can now hold the backend body open
until FIN or the configured header/route deadline. Keep finite upload and
response bounds. Backend timeout accounting is retained even if the client
closes before the gateway can deliver its 504.

### Cached admin misses and other operational changes (#6143, #6106, #6073)

When a database read fails and the fallback cache lacks a by-id resource,
the admin API returns `503 CachedReadUnavailable` with
`X-Data-Source: cached`. Retry or show unavailable; never delete local
state based on this response. A confirmed authoritative `404` still proves
absence. Cached hits/lists and file-mode `404` behavior are unchanged.
Nexus's confirmed-absence logic already treats non-404 errors as unavailable.

Expired replay entries consume the current principal's quota on re-admission,
and SOAP nonce refreshes honor lowered live caps. Size these limits for
the admitted concurrency; a full store refuses new claims without evicting
live protection.

Keep `FERRUM_POOL_HTTP2_ADAPTIVE_WINDOW=false` unless the workload requires
otherwise: concurrent large bidirectional transfers can deadlock upstream
adaptive mode. HBONE uses a separate raw-H2 window policy. h2 0.4.20 also
counts refused streams toward the local-reset limit (default `256`), so
clients repeatedly exceeding concurrency limits can receive
`GOAWAY(ENHANCE_YOUR_CALM)`. Route-total expiry after backend handoff is
`backend_timeout`, including during TCP/TLS establishment.


### HTTP/2 WebSocket early data is gated on `CONNECT` (issue [#6107](https://github.com/ferrum-edge/ferrum-edge/issues/6107))

With `FERRUM_TLS_EARLY_DATA_METHODS` set, an HTTP/2 Extended CONNECT
WebSocket (RFC 8441) carrying `Early-Data: 1` is now checked against the
wire method `CONNECT`, as HTTP/3 (RFC 9220) already was. It used to be
checked against `GET`, the method route and plugin policy see. An allowlist
of `GET` alone now answers such a request `425 Too Early`; add `CONNECT` to
the allowlist only if WebSocket upgrades in early data are replay-safe for
your backends. HTTP/1.1 Upgrade (`GET`) is unchanged.

WebSocket session log records on HTTP/2 and HTTP/3 are unchanged and keep
logging the wire method `CONNECT` with status `200`; the documentation that
said `GET` was wrong and has been corrected.

## Upgrading to 0.9.15

0.9.15 was published on 2026-10-08 UTC at release merge
`25b37395ff61bfea0f3ffd189d9011c4984fa755`, whose reviewed second parent is
`ba667a64c9bf1a3289d49f98e5fb205f5c42d3a3`. All previously released breaking
identifiers and guidance below remain applicable. CP/DP must run the same
build; the ConfigSync protocol revision stays `3`. 0.9.15 adds no core schema
change; a changed baseline in any later release still requires a fresh
database with the old database kept intact for rollback.

Before rolling out, check:

- Gateway API backendRefs to `type: ExternalName` Services, DestinationRules
  outside the mesh root namespace that name another namespace's Secret, a
  secret-manager source or a local file, namespace-scoped `operator`
  automation that writes `backend_tls_*` file paths or secret-manager
  references, dashboards that match generated ids of cross-namespace routes,
  and configs that carry two resources of one kind with the same
  `(namespace, id)` (#6092);
- `AuthorizationPolicy` rules with L7 fields that select a workload reached
  over HBONE, which now apply to the whole tunnel (#6081);
- routes that serve native gRPC or WebSocket clients and carry an
  authentication or admission plugin that runs only on HTTP, and custom
  enforcement plugins that keep the HTTP-only `supported_protocols()` default
  (#6087);
- clients that nominate request fields in `Connection` (for example
  `Connection: authorization`) on HTTP/1.1 or HTTP/3 (#6090);
- every plugin-config environment reference, and the `serverless_function`
  Azure/GCP fallback variables, which must move to
  `FERRUM_PLUGIN_SECRET_<NAME>` (#6086);
- backends that read `X-Consumer-Username` for external identities,
  Consumer-specific policy that relied on an external claim matching a
  Consumer, LDAP `consumer_mapping`, and header rules that set
  `X-Authenticated-Identity` (#6082), plus replay-store sizing for
  high-volume principals (#6088);
- `ferrum-mesh` chart installs: the new workload ServiceAccounts,
  `ambient.tlsSecretRefs`, SPIRE entries and policies that pin
  `sa/ferrum-mesh`, and node agents on CNIs without per-pod host routes
  (#6096);
- HTTP/3 CONNECT-UDP clients that hold more than 32 tunnels from one address
  or one `FERRUM_PER_IP_IPV6_PREFIX` IPv6 prefix (default `/64`), and H3
  WebSocket routes or policies that match `CONNECT` (#6098);
- IPv6 per-source caps and IP-keyed plugin quotas, which now group a `/64` by
  default, aggregate MCP session caps, and `body_validator` configs that set
  `grpc_max_decompressed_size_bytes: 0` (#6079);
- MTOM producers that do not put the root part first or that emit padded,
  LF-only or extra boundary tokens (#6077);
- HTTP/1.1 WebSocket clients that upgrade with a method other than `GET`, and
  DTLS passthrough clients that send a malformed ClientHello SNI (#6080);
- HTTP/3 deployments that see bursts of first-time clients, which may now pay
  one Retry round trip, and peers that send QUIC DATAGRAM frames (#6085);
- external tooling that calls the unary ConfigSync `GetFullConfig`, which now
  requires `node_id` to equal the JWT subject (#6078);
- MongoDB deployments that created proxy-scoped plugin configs through
  `POST /batch`, restore or import before 0.9.15 (#6065, #6070).

### Namespace-scoped configuration stays inside its namespace (issue [#6092](https://github.com/ferrum-edge/ferrum-edge/issues/6092))

Namespace-scoped configuration can no longer reach material or backends
outside its own namespace. Before rolling out, check:

- **Gateway API backendRefs to `type: ExternalName` Services.** They are now
  refused (`ResolvedRefs=False` / `UnsupportedProtocol`): HTTPRoute and
  GRPCRoute answer that backend's share of traffic fail-closed, and
  TCPRoute/TLSRoute/UDPRoute reject the route. Find them with
  `kubectl get svc -A -o jsonpath='{range .items[?(@.spec.type=="ExternalName")]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'`
  and point each backendRef at a selector Service in the route's namespace,
  or at a Service in another namespace that a ReferenceGrant authorizes.
- **Istio DestinationRules with client TLS material.** Outside the mesh root
  namespace, `caCertificates`, `clientCertificate` and `privateKey` may name
  only inline PEM, `system://`, or a `k8s://` Secret in the rule's own
  namespace. A rule that names another namespace's Secret or a `vault://`,
  `aws://`, `azure://`, `gcp://`, `managed://`, `acme://` or `pkcs11://` source
  now fails translation (`FerrumAccepted=False`) and native, file and xDS slice
  validation. Copy the Secret into the rule's namespace, or move the rule into
  the mesh root namespace if it is platform policy.
- **DestinationRules outside the mesh root namespace can no longer name local
  files by default.** A path or `file://` value in `caCertificates`,
  `clientCertificate` or `privateKey` is refused unless it is an absolute path,
  without `..`, under a directory listed in the new
  `FERRUM_MESH_TENANT_TLS_FILE_ROOTS` (empty by default). A data plane
  re-checks each listed file after resolving symlinks when it applies the rule
  to one of its upstreams. If the file is missing on that node or resolves
  outside the listed directories, backend TLS fails closed for the
  destinations that rule governs and the rest of the configuration still
  applies. If tenants legitimately mount their own certificates (for example
  into their Sidecar pods), list only those directories, on the control plane
  and on every mesh data plane; otherwise switch the rule to a `k8s://` Secret
  in its own namespace. Root-namespace rules are unchanged.
- **Namespace-scoped Admin API operators.** Where the `ns` claim is enforced
  (`FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM=true`, or a multi-namespace control
  plane), an `operator` token can set `backend_tls_client_cert_path`,
  `backend_tls_client_key_path` and `backend_tls_server_ca_cert_path` only to
  inline PEM, `system://`, or a `k8s://` Secret in the addressed namespace.
  Automation that writes file paths or secret-manager references with operator
  tokens must use an `admin` token instead. Values already stored on a
  resource keep working and survive unrelated updates. The check treats the
  Ferrum namespace an operator is scoped to as the Kubernetes namespace of the
  same name: `k8s://<that namespace>/…` stays admitted and is read with the
  gateway's own ServiceAccount. Do not give a Ferrum tenant namespace the name
  of a Kubernetes namespace that tenant should not read (for example
  `kube-system` or a platform namespace).
- **Generated ids of cross-namespace HTTPRoutes, GRPCRoutes and UDPRoutes**
  now end in `__<digest>` (TCPRoute/TLSRoute already followed this rule). Nothing needs to change in Kubernetes, but dashboards, alerts
  or log queries that match these proxy, upstream or plugin ids by exact value
  must be updated. Same-namespace routes keep their ids.
- **Duplicate `(namespace, id)` resources are refused.** The control plane
  refuses a full or incremental candidate, or a Kubernetes translation, that
  carries two resources of one kind with the same namespace and id; a refused
  translation keeps the last accepted Kubernetes configuration and logs the
  duplicate ids. Data planes also refuse such a ConfigSync snapshot and keep
  serving their last accepted configuration. Run the control plane and data
  planes on the same build, as always.

### Mesh CONNECT relays are authorized on transport attributes only (issue [#6081](https://github.com/ferrum-edge/ferrum-edge/issues/6081))

An HBONE byte-stream or datagram CONNECT — the Ambient / waypoint `:15008`
transport, and a bare authenticated HTTP/2 CONNECT on the Sidecar `:15006`
listener — relays the traffic inside the tunnel unparsed. `mesh_authz` now
evaluates it as a Layer-4 session: `to.operation` methods, paths, hosts and
headers (and their `not*` forms), `requestPrincipals` / `notRequestPrincipals`,
and `when: request.headers[...]` / `request.auth.*` conditions are
unobservable. Before upgrading, review every `AuthorizationPolicy` that selects
a workload reached over HBONE:

- a DENY rule with L7 fields now matches the tunnel on its remaining
  constraints and refuses it, where it previously missed;
- an ALLOW rule that relies on L7 fields (`paths: ["/*"]`, `notPaths`,
  `methods`, `notMethods`, header or `request.auth.*` conditions,
  `requestPrincipals`) no longer admits the tunnel, so an ALLOW set made only
  of such rules refuses it;
- a matched CUSTOM rule refuses the tunnel without calling the provider.

Scope L7 rules with `to.operation.ports` so they do not select the ports a
workload is reached on over HBONE, or enforce L7 policy on an HTTP route
where the request is parsed. Sidecar HTTP traffic between workloads rides plain
mesh-mTLS HTTP/2, not a CONNECT, and is unaffected.

### gRPC and WebSocket requests need the route's admission plugins (issue [#6087](https://github.com/ferrum-edge/ferrum-edge/issues/6087))

A native gRPC or WebSocket request now gets `403`
(`{"error":"Request protocol not permitted on this route"}`) or trailers-only
`PERMISSION_DENIED` when its flavor's plugin view would omit a plugin that
gates admission on the route's HTTP view. These requests used to run without
that plugin. Before rolling out, check routes (and global plugin sets) that
carry any of the following and also serve native gRPC or WebSocket clients:

- `soap_ws_security` in any configuration, including a timestamp-only
  (freshness) policy or `strict` media-type governance without identity;
- a custom authentication plugin that keeps the HTTP-only
  `supported_protocols()` default;
- `openapi_validator` in `block` mode, `mcp_gateway`,
  `request_deduplication` with `enforce_required`, `ai_prompt_shield`,
  `ai_rate_limiter`, `ai_tool_governor`, `ai_semantic_firewall`, or
  `rate_limiting` with `mcp_tool_calls`;
- `graphql` with any protection rule (native gRPC only; it runs on
  WebSocket);
- `a2a_gateway` with a deny policy (WebSocket only; it runs on gRPC).

Serve that gRPC or WebSocket traffic from a separate route without those
plugins, or authenticate it with a plugin that supports the flavor (every other
built-in authentication plugin does). Refusals are logged with
`rejection_phase: "route_protocol_admission"`. gRPC-Web is unaffected. In mesh
mode, a live HBONE tunnel admitted on a gRPC-classified view is revoked
(`authorization_denied`) when a reload adds such a plugin to its route.

**Custom plugins must declare how they relate to gRPC and WebSocket.** Only
authentication plugins participate by default
(`gates_request_admission()` defaults to `is_auth_plugin()`). A custom plugin
that refuses requests a route must not serve (in `authorize`, `before_proxy`,
or any other hook) but is not an authentication plugin, and that keeps the
HTTP-only `supported_protocols()` default, is still skipped silently on native
gRPC and WebSocket requests. Such a plugin must either list the flavors it
handles in `supported_protocols()` or return `true` from
`Plugin::gates_request_admission()` so the gateway refuses the flavors it
cannot run on. Custom authentication plugins that handle gRPC or WebSocket
should list those protocols in `supported_protocols()`.

### Client `Connection` nominations are resolved at ingress (#6090)

On HTTP/1.1 and HTTP/3, the fields a client's `Connection` header names are
removed before any plugin runs, instead of only at the backend boundary. A
client that sends `Connection: authorization` (to keep its token away from the
backend) now has that credential removed before authentication and gets `401`
on an authenticated route; send the credential without nominating it, and let
the route strip it with a request transformer if the backend must not see it.
`Host`, `Content-Length`, `Expect`, and the forwarding fields
(`X-Forwarded-*`, `Forwarded`, `X-Real-IP`, and the configured
`FERRUM_REAL_IP_HEADER`) are never removed this way, so trusted-proxy
client-IP resolution is unchanged. Client spellings of `claim_headers`
destinations, `x-geo-country`, and `x-path-param-*` that use `_` for `-` are
now removed too.

### Plugin-config environment references use `FERRUM_PLUGIN_SECRET_<NAME>` (issue [#6086](https://github.com/ferrum-edge/ferrum-edge/issues/6086))

Every plugin config field that names a process environment variable now
resolves only `FERRUM_PLUGIN_SECRET_<NAME>` (`<NAME>` uppercase
`[A-Z_][A-Z0-9_]*`). Any other name, including every other `FERRUM_*`
setting, is refused at plugin-config admission: the Admin API answers `400`,
file mode and `ferrum-edge validate` fail, and existing database rows are
quarantined as unconstructible (optional plugins such as `proxy_alerts` and
`workload_metrics` are omitted with a warning instead). Affected fields:

| Plugin | Field | Accepted reference |
|---|---|---|
| `api_chargeback_sink` | `clickhouse.password_ref` | `FERRUM_PLUGIN_SECRET_<NAME>` |
| `ai_semantic_firewall` | `provider.api_key_env` | `FERRUM_PLUGIN_SECRET_<NAME>` |
| `ai_stream_router` | `providers[].api_key: "${...}"` | `${FERRUM_PLUGIN_SECRET_<NAME>}` |
| `workload_metrics` | Lightstep `access_token_env` / `accessTokenEnv` (also Istio `Telemetry` / `meshConfig.extensionProviders`) | `FERRUM_PLUGIN_SECRET_<NAME>` |
| `proxy_alerts` | channel `webhook_url_env`, `url_env`, `username_env`, `password_env` | `FERRUM_PLUGIN_SECRET_<NAME>` |
| `serverless_function` | implicit Azure / GCP credential fallback | `FERRUM_PLUGIN_SECRET_AZURE_FUNCTIONS_KEY`, `FERRUM_PLUGIN_SECRET_GCP_CLOUD_FUNCTIONS_BEARER_TOKEN` (replacing `AZURE_FUNCTIONS_KEY`, `GCP_CLOUD_FUNCTIONS_BEARER_TOKEN`) |

An unset **or empty** referenced variable now fails the plugin where it
resolves instead of sending an empty credential.

Before upgrading:

1. For every referenced variable, set the value under a namespaced name in the
   gateway environment, for example rename `FERRUM_CLICKHOUSE_PASSWORD_FILE` to
   `FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD_FILE` (the external-secret
   suffixes `_FILE`, `_VAULT`, `_AWS`, `_AZURE`, `_GCP` still materialize the
   base name at startup). Values are read from the process environment only.
2. Update the plugin configs to reference the new names
   (`password_ref: FERRUM_PLUGIN_SECRET_CLICKHOUSE_PASSWORD`,
   `api_key: "${FERRUM_PLUGIN_SECRET_OPENAI_API_KEY}"`, and so on). On a CP/DP
   deployment set the variables on every data plane before pushing the new
   configs.
3. Run `ferrum-edge validate` against file-mode configs.

Only place a value in this namespace when every principal allowed to write
plugin configs may be trusted with it.

### External authentication identity headers (issue [#6082](https://github.com/ferrum-edge/ferrum-edge/issues/6082))

`X-Consumer-Username` now carries only the username of a gateway Consumer that
the authentication flow mapped. An external identity or display claim is sent
as `X-Authenticated-Identity`; this value is not a Consumer assertion. Update
backends that read `X-Consumer-Username` for JWKS, OIDC, introspection, LDAP,
or SOAP identities to read `X-Authenticated-Identity` when they need the
external display value. Matching an external claim to a Consumer by username,
ID, or custom ID no longer establishes a Consumer mapping, so those requests
no longer inherit Consumer-specific ACL groups or policy tiers through that
implicit match. Remove the LDAP `consumer_mapping` option; it is no longer
accepted.

`X-Authenticated-Identity` is gateway-owned and is refused as a configured
destination at config load, including in `request_transformer`,
`claim_headers`, Gateway API `RequestHeaderModifier`, and similar header
mutation rules. Remove rules that attempt to set it; verified external
identities are injected by the gateway.

Process-scoped DPoP, HMAC, PasswordDigest, and SAML replay stores cap each
principal at one quarter of the configured marker ceiling (#6088). Size
capacity for each high-volume principal or expect fail-closed authentication
refusals at that share; four principals can collectively fill a process lane,
and live markers are never evicted to make room. Shared Redis replay scopes do
not enforce per-principal quotas; a principal can still fill the shared store
and cause claims to fail closed for everyone.

### Helm Chart Workload ServiceAccounts

**BREAKING** (issue [#6096](https://github.com/ferrum-edge/ferrum-edge/issues/6096)).
The `ferrum-mesh` chart assigns separate ServiceAccounts to the control plane
(`ferrum-mesh-control-plane`), Ambient proxy (`ferrum-mesh-ambient`), east-west
gateway (`ferrum-mesh-east-west`), injector (`ferrum-mesh-injector`), and CA
(`ferrum-mesh-ca`); the shared `ferrum-mesh` ServiceAccount is removed. Upgrade
the chart to roll these workloads onto their new identities. Only the
control-plane account keeps the cluster-wide controller permissions. The
east-west gateway, injector, and CA accounts do not mount API tokens
automatically.

- **Ambient Secret access is opt-in.** By default the Ambient account cannot
  read any Secret. If Ambient `k8s://<namespace>/<name>` TLS sources reference
  Secrets, list each one in `ambient.tlsSecretRefs`:

  ```yaml
  ambient:
    tlsSecretRefs:
      - namespace: edge
        name: edge-frontend-tls
  ```

  The chart renders one Role and RoleBinding per namespace, restricted by
  `resourceNames` with `get`, `list`, and `watch` (the reload watcher lists and
  watches the one named Secret). Do not list the control plane's credential
  Secrets, and do not restore namespace-wide or cluster-wide Secret access for
  this account: its token is present on every node. Ambient keeps the optional
  read-only node lookup used by its UDP preflight.
- **NodeWaypoint discovery trusts only `ferrum-mesh-ambient`.** The control
  plane marks a pod as a NodeWaypoint only when it runs as
  `ferrum-mesh-ambient`. Roll the control plane and the Ambient DaemonSet
  together; until both are upgraded, NodeWaypoint endpoints are withdrawn
  (fail closed).
- **SPIFFE IDs change under SPIRE `k8s:sa` selectors.** The Ambient SVID path
  becomes `spiffe://<trust-domain>/ns/<namespace>/sa/ferrum-mesh-ambient/...`.
  Update SPIRE registration entries to select `k8s:sa:ferrum-mesh-ambient`, set
  `ambient.spire.workloadSpiffeId` to the new path, and update every
  `AuthorizationPolicy`, `trusted_hbone_assertors` entry, or other policy that
  pins the old `sa/ferrum-mesh` path. Control-plane, east-west, injector, and
  CA identities change the same way if your SPIRE entries select them.

### Node-Agent Capture Requires A Dedicated Pod Interface

**BREAKING** (issue [#6096](https://github.com/ferrum-edge/ferrum-edge/issues/6096)).
The node agent resolves each enrolled pod's host-side interface only from an
unambiguous `/32` or `/128` host route to the pod address, and only when that
device is a dedicated host-side peer (a distinct `iflink`, not a bridge). It
never reads the pod's own sysfs view. CNIs that route each pod through a
per-pod veth host route (Calico, Cilium with endpoint routes, kindnet) are
unaffected. On a CNI that reaches pods only through a subnet route on a shared
device, such as a flannel/bridge `cni0` or Cilium's default `cilium_host`
routing, eBPF enrollment is refused (`attach_errors` increments and the pod is
not captured) rather than attaching the inbound guard to the shared device.
Enable per-pod host routes in the CNI (for example Cilium
`endpointRoutes.enabled`) before upgrading such a node agent.

### HTTP/3 CONNECT-UDP tunnels and WebSocket method policy (issue [#6098](https://github.com/ferrum-edge/ferrum-edge/issues/6098))

**CONNECT-UDP tunnels are bounded per client.** With
`FERRUM_HTTP3_CONNECT_UDP_ENABLED=true`, a single resolved client (IPv4
address, or IPv6 prefix of `FERRUM_PER_IP_IPV6_PREFIX`, default `/64`) may hold at most
`FERRUM_HTTP3_CONNECT_UDP_MAX_SESSIONS_PER_IP` concurrent tunnels (default
`32`); further tunnels from that client receive `503`. If a legitimate client
or a NAT/egress address in front of many clients needs more, raise the value
(or set `0` to disable the per-client cap) before upgrading. Preserve the
client address through `FERRUM_TRUSTED_PROXIES` rather than disabling the cap
when a load balancer fronts the gateway.

**HTTP/3 WebSocket method policy sees `GET`.** An H3 Extended CONNECT
WebSocket is now evaluated as `GET` by route `allowed_methods`, `mesh_authz`
`:method`, and `opa` `input.method`, as HTTP/1.1 and HTTP/2 WebSocket already
are. A WebSocket route whose `allowed_methods` lists `CONNECT` but not `GET`
now refuses H3 WebSocket with `405`; list `GET` instead. Policies that matched
`CONNECT` to identify H3 WebSocket should match `GET` (plain CONNECT and
CONNECT-UDP are unchanged).

### Per-source quota grouping and MCP session caps (#6079)

Per-client state keyed by IP now groups native IPv6 sources by network prefix
instead of keying each address. IPv4, including IPv4-mapped IPv6, remains
per-address.

- **Gateway-wide per-source caps** (`FERRUM_MAX_CONCURRENT_REQUESTS_PER_IP`,
  `FERRUM_WEBSOCKET_MAX_CONNECTIONS_PER_IP`,
  `FERRUM_TCP_MAX_CONNECTIONS_PER_IP`, `FERRUM_UDP_MAX_SESSIONS_PER_IP`,
  `FERRUM_ADMIN_MAX_CONNECTIONS_PER_IP`,
  `FERRUM_CP_GRPC_MAX_CONNECTIONS_PER_IP`,
  `FERRUM_MESH_APP_PROBE_MAX_CONNECTIONS_PER_IP`, and the CONNECT-UDP
  per-client cap `FERRUM_HTTP3_CONNECT_UDP_MAX_SESSIONS_PER_IP` (#6098))
  group IPv6 addresses by the
  new `FERRUM_PER_IP_IPV6_PREFIX` (default `64`). Set it to `128` for per-host
  accounting. In Kubernetes clusters where pods on a node share a `/64` pod
  CIDR, the default groups those pods under one cap; choose `128` if that
  node-wide grouping is not intended.
- **`rate_limiting`** IP keys now default to an IPv6 `/64` as well. Set the
  new per-policy `ipv6_prefix` option (`1`–`128`) to change the grouping, or
  `128` to keep per-address keys. `FERRUM_PER_IP_IPV6_PREFIX` does not apply
  to the plugin.
- **Other IP-keyed plugin state uses a fixed `/64`** with no override:
  `graphql`, `grpc_method_router`, `udp_rate_limiting`, `ai_rate_limiter`, and
  `tcp_connection_throttle` IP keys, `mcp_gateway` anonymous session quotas,
  and `oidc_relying_party` pending-login source quotas.

By default, IPv6 clients that share a `/64` now share one budget, so review
IPv6 limits for clients behind a shared prefix. IPv6 quota keys change, so old and new
IPv6 counters (local and in Redis) do not overlap during rollout; expect each
IPv6 client's window to restart once.

`body_validator` now rejects `grpc_max_decompressed_size_bytes: 0`; set a
positive limit or omit the field to use its default.

Aggregate MCP sessions now default to at most 128 live sessions per
authenticated principal. Anonymous session quota buckets use the resolved
client `/64`. When a caller reaches its own cap, its oldest session is
replaced; when the global session store is full and that caller has no session
to replace, initialization is refused rather than evicting another caller's
live session. Review `sessions.max_sessions` and
`sessions.max_sessions_per_principal` against expected concurrency before
rollout.

### MTOM package framing (#6077)

`soap_ws_security` now refuses, with `400`, MTOM/XOP packages that are not
strictly framed:

- the `--boundary` token may appear only as an exact CRLF delimiter line at
  the start of the body or immediately after a CRLF. A padded (trailing space
  or tab), LF-terminated, or `--boundaryX` delimiter line, a token opened by a
  bare LF or CR, and a token in the middle of a line (in the preamble, inside
  the envelope or an attachment, or in the epilogue) are refused;
- the root part is always the first part. When the package `Content-Type`
  supplies `start`, it must name the first part; a package whose `start`
  names a later part is refused;
- a `Content-ID` or `start` carrying `%`, `+`, or embedded whitespace is
  refused, and `Content-ID` uniqueness and `start` matching ignore ASCII case
  and a leading `cid:`;
- an RFC 2231 extended or continuation form of `boundary`, `type`, or
  `start` (for example `boundary*=`) on the package `Content-Type`, or a
  `charset*` on a SOAP `Content-Type`, is refused.

Standard MTOM stacks put the root first and generate random boundaries, so
they are unaffected. Check custom producers that reorder parts or build
multipart bodies by hand.

### WebSocket upgrade methods, DTLS SNI, and HTTP/3 address validation (#6080, #6085)

An HTTP/1.1 WebSocket upgrade that uses a method other than `GET` is now
rejected, and HTTP/2 Extended CONNECT WebSockets are evaluated as `GET` by
method policy (#6080). DTLS passthrough drops a ClientHello whose SNI is
malformed or unrepresentable before catch-all routing; a well-formed
ClientHello without SNI can still use the catch-all.

HTTP/3 handshakes from unvalidated client addresses now run inside
`FERRUM_HTTP3_MAX_UNVALIDATED_HANDSHAKES` (default `1024`) (#6085). Under
handshake pressure, or with the budget set to `0`, first-time clients pay one
extra round trip for a QUIC Retry, and clients without a token no longer get
the 0.5-RTT early-response path. The listener and backend pools no longer
advertise QUIC DATAGRAM; a peer that sends a DATAGRAM frame is closed with
`PROTOCOL_VIOLATION`. See
[QUIC address validation](http3.md#quic-address-validation-and-handshake-admission).

### ConfigSync `GetFullConfig` node identity (#6078)

The unary `ConfigSync.GetFullConfig` RPC now requires the request `node_id` to
equal the authenticated JWT subject, as `Subscribe` already did, and answers a
mismatch with `PERMISSION_DENIED`. It is also rate limited per authenticated
principal. First-party data planes use `Subscribe` and are unaffected; update
external tooling that calls `GetFullConfig` to send its JWT subject as
`node_id` and to avoid polling it in a tight loop.

### MongoDB proxy-scoped plugin attachments (#6065, issue [#6070](https://github.com/ferrum-edge/ferrum-edge/issues/6070))

On MongoDB, `POST /batch`, `POST /restore` and import now add a
`scope: proxy` plugin config to its target proxy's `plugins` list in the same
write, as SQL does, and batch admission validates the graph with those
associations in place. Before 0.9.15 these paths saved the config without the
association, so the runtime did not apply it to that proxy. Rows written
before the upgrade are not rewritten: after upgrading a MongoDB deployment,
check that every proxy-scoped config is listed in its proxy's `plugins`, and
add any that should apply. Once listed, the plugin runs on that proxy, so
confirm its policy first.

## Upgrading to 0.9.14

0.9.14 was published at **2026-10-07T08:59:56Z** at release merge
`9bd4d5f9caa4ebe8f0ea13e76d8a6e2172eaca7d`, whose second parent is reviewed
#6050 head `c89044a3cc5a9ad1dd5e5a197a19760745e5ebfb`. All previously released
breaking identifiers and guidance below remain applicable. CP/DP must run the
same build; the ConfigSync protocol revision is now `3` (#6020). 0.9.14 adds no
core schema change; a changed baseline in any later release still requires a
fresh database with the old database kept intact for rollback.

Before rolling out, check:

- code that links the `ferrum-edge` crate: `GrpcProxyError::ClientDeadlineExceeded`
  carries a `GrpcDeadlinePhase`, the test-only `Http3ConnectionPool` streaming
  entry points are removed, `request` / `request_with_target` are crate-private,
  and `Plugin` now has `Any` as a supertrait (#6022);
- custom plugins whose `name()` reports a built-in plugin name: trust,
  composition checks and finalizer cleanup now treat them as custom plugins
  (#6022);
- dashboards, alerts, and circuit-breaker or passive-health tuning keyed on
  `error_class` or `body_error_class`: backend HTTP/2 resets other than
  `NO_ERROR` are now `protocol_error` and charged to the target (#6019, #6022),
  and buffered response read errors report their real class;
- backends that receive HTTP/2 client uploads: a client reset now reaches them
  as a cancelled or aborted upload, never as a complete body (#6022);
- gRPC clients that match request-buffer capacity refusals: the HTTP/1.1 and
  HTTP/2 terminal drain and the gRPC-Web plain bridge now answer
  `RESOURCE_EXHAUSTED` instead of `UNAVAILABLE` (#6022);
- control-plane consumers of `GET /backend-egress-policy` and `GET /cluster`,
  which gain optional data-plane egress attestation (#6020);
- deployment-mutation clients that branch on `durable`, which can now be
  `"not_started"` or `"not_committed"` where it used to be `"unknown"` (#6021).

**Library API:** code linking the `ferrum-edge` crate that constructs or matches
`GrpcProxyError::ClientDeadlineExceeded` must build the new
`GrpcDeadlinePhase` payload instead of the removed `String` (#6022); use
`phase.message()` or `to_string()` for the diagnostic text. Code that called
`Http3ConnectionPool::request_streaming`, `request_with_target_streaming`,
`request_streaming_incoming_body` or `request_with_target_streaming_incoming_body`
must stop: they are removed, and `request` / `request_with_target` are now
crate-private (#6022). None carried an authorization lifetime, and the gateway
never called them. Gateway configuration, the Admin API, and metrics are
unchanged.

**Backend HTTP/2 resets and buffered response read errors are reclassified
(#6022).** No `gateway-errors` class, token, status, or `request_reached_wire`
value changes, but operators who key dashboards, alerts, or breaker policy on
`error_class` should check:

- a backend `RST_STREAM` or `GOAWAY` with any reason but `NO_ERROR` before the
  response headers on a reqwest route is now `protocol_error`, not
  `request_error`, and is charged to that target's circuit breaker and passive
  health. That includes `RST_STREAM(REFUSED_STREAM)`;
- a read error while buffering a larger or size-limited reqwest response now
  reports its real class (`protocol_error`, `connection_closed`,
  `read_write_timeout`, and so on) instead of `response_body_too_large`. The
  breaker charge is decided by the status predicate first: a buffered
  `request_error` read error retains status `502` and is charged whenever `502`
  is in the configured `failure_status_codes` (it is by default), even though
  the class is not a post-wire backend-failure class. Only an outcome whose
  status is not in that list falls back to the class predicate, where
  `request_error` is not charged on that basis alone;
- a reqwest read timeout while buffering that response is now `504`
  (`backend_timeout`), and the other read errors' `502` body is now
  `{"error":"Backend response body read failed"}` instead of
  `{"error":"Backend response read error"}`;
- those `502`s can now be retried under `retryable_status_codes` for a method
  in `retryable_methods`, as the small-response collector's already were.
  `response_body_too_large` was never retried.

A backend reset with any reason but `NO_ERROR` after the response headers on a
direct HTTP/2 or gRPC response body is likewise `protocol_error` rather than
`request_error` (#6019), so `body_error_class` dashboards move and those
backends can now open circuit breakers and fail passive health checks.

**Data-plane backend egress attestation (#6020).** On a control plane,
`GET /backend-egress-policy` gains an optional `data_plane_attestation` object
for the selected namespace, and `GET /cluster` adds each data plane's
`backend_egress_policy_attestation` / `backend_egress_policy` plus a
cluster-wide `data_plane_backend_egress_policy` aggregate. The fields are
additive and `schema_version` stays `2`; the CP's own `public_only_guaranteed`
stays false on `admission-only`. A data plane that sends no report is
`unknown` and makes `all_connected_public_only_guaranteed` false, so upgrade
data planes with the control plane. Disconnected data planes that still serve
cached config are not listed; compare `connected_data_planes` with your
expected inventory.

**Deployment mutation `durable` values (#6021).** A conditional
`DELETE /proxies/{id}` or `PUT /api-specs/{id}` that fails before commit now
returns `503` with `durable: "not_started"` (failure ahead of the transaction)
or `durable: "not_committed"` (rolled-back transaction) instead of
`"unknown"`. The pre-transaction guarantee is not universal: the SQL stores
open their write transaction with a bare `begin_write_tx().await?`, so a raw
pool-checkout or `BEGIN` error that occurs before any transaction opens
carries no typed `not_started` marker and is reported through the generic
503/`not_committed` fallback, not `not_started`. Only a failure explicitly
tagged ahead of the transaction by the store reports `not_started`. Only a
failed commit or commit acknowledgement still reports `"unknown"`. None of
these values authorizes cleanup or replay; retain the original evidence and
journal as for any other refusal. See
[deployment mutations](deployment_mutations.md).

## Upgrading to 0.9.13

0.9.13 was published at **2026-10-06T17:04:49Z** at release merge
`9b83115de7ec23ab51ec4feae6bed65e596db425`, whose second parent is reviewed
#6026 head `71c282279a38591c8c50fd11a1d0ba0c5be4a484`. All previously released
breaking identifiers and guidance below remain applicable. CP/DP must run the
same build. 0.9.13 adds no core schema change; a changed baseline in any later
release still requires a fresh database with the old database kept intact for
rollback.

Before rolling out, check:

- admin automation that stores namespace backup tags or `deployment-v1-` tokens
  (they must be re-read after upgrading, and conditional paths can return `507`);
- consumers of `GET /deployment-snapshot` (digest-only spec evidence plus the new
  `api_spec_contents` array) and `GET /backend-egress-policy` (`schema_version: 2`);
- native HTTP/3 routes that buffer uploads (`503` / `RESOURCE_EXHAUSTED` when the
  shared request-buffer budget is exhausted);
- routes with HTTP route total deadlines that collect bodies before
  authentication, and custom plugins that rewrite request inputs before proxying;
- gRPC backends' connection limits (affinity can open more backend connections);
- local development stacks started from the sample Compose files.

**Native HTTP/3 buffered uploads take retained-request admission (#6009).**
An H3 upload the gateway buffers (for a body-inspecting plugin, a protocol
translation, or retry replay) now takes the same
`FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES` admission as HTTP/1.1 and HTTP/2. With
`FERRUM_MAX_REQUEST_BODY_SIZE_BYTES=0` it is also capped at
`FERRUM_REQUEST_BUFFER_FALLBACK_MAX_BYTES` (`413` above it). When the budget is
exhausted the request gets `503` / gRPC `RESOURCE_EXHAUSTED` instead of being
buffered. As on HTTP/1.1 and HTTP/2, a buffered body holds its charge only
until dispatch and every retry are done, not while the response streams, so
size the budget for concurrent buffered H3 uploads exactly as you already do
for HTTP/1.1 and HTTP/2; streamed H3 uploads are unaffected.

**Route total deadlines bound early body collection (#6008).** A body collected
before `before_proxy` on a route whose `mesh_route_dispatch` rule (HTTPRoute
`timeouts.request`) carries `request_timeout_ms` now ends at that total with the
route-timeout `504` (gRPC `DEADLINE_EXCEEDED`) instead of running to
`backend_read_timeout_ms`. When the rule cannot be decided before
authentication, the largest candidate total applies, and no route bound applies
if any candidate is untimed. Keep `backend_read_timeout_ms` finite on routes
that collect bodies before authentication. Custom plugins must now declare
header, query, path, and destination changes made in **any** pre-proxy phase
(`authenticate`, `authorize`, body normalization, `before_proxy`) and return
`true` from `declares_request_input_mutations()`; until they do, their routes
get no early route bound. See
[plugins.md → Route request deadline](plugins.md#route-request-deadline).

**Snapshot tokens must be re-read (#5999 / #6012).** Namespace backup tags
(`GET /backup?conditional=true`) and `deployment-v1-` tokens
(`GET /deployment-snapshot`) now MAC a bounded SHA-256 of the canonical
snapshot in which stored spec documents, external-reference snapshots and other
binary values are represented by the SHA-256 and length of the stored bytes.
Every tag issued by v0.9.12 or earlier still parses but no longer matches:
`POST /restore` and the conditional deployment mutations return `412` and
change nothing. Finish or abandon in-flight recoveries before upgrading, then
read fresh authority. Deployment evidence changed shape: top-level `api_specs`
and `evidence.resources[5]` carry `spec_content: {"sha256", "len"}` instead of a
byte array, SQL blob columns are `{"sha256", "len"}` instead of
`{"bytes_hex"}`, and MongoDB raw rows carry `bson_sha256` (binary fields as
`binary_sha256`/`len`/`subtype`) instead of `bson_hex`. Top-level `api_specs` is
sorted by id and equals `evidence.resources[5]`. Read the stored bytes from the
new `api_spec_contents` array in the same response. Each entry's
`spec_content_base64` and `external_ref_snapshot_base64` decode to the bytes
whose `sha256`/`len` the evidence fences, so recovery journals still need only
this one read. Do not substitute `GET /api-specs/{id}`: it returns the
decompressed document (format-converted unless requested in the stored
`spec_format`), so it cannot match `spec_content.sha256`. In the stored format it
matches only `content_hash`, and it never returns external-reference snapshot
bytes. A namespace whose canonical representation (excluding spec bytes) would
exceed 64 MiB is refused with `507` on these conditional paths, as is a
deployment snapshot whose base64 spec content would exceed 256 MiB. Use the
unconditional profiles or split the namespace. A `507` is deterministic for
unchanged state, so do not retry it. Inside a deployment mutation transaction it
reports `durable: "not_committed"`; otherwise it reports `durable: "not_started"`.

**Backend egress `schema_version` 2 (#5994 / #5999).**
`public_only_guaranteed` is now true only with
`enforcement_scope=local-data-plane`; CP `admission-only`, `unserved-namespace`
and `no-data-plane` responses always report `false`. Consumers must recognize
`schema_version: 2` and keep failing closed on unknown versions.

**Deployment-mode refusals (#6012).** Already in v0.9.12: an ordinary
`PUT /api-specs/{id}` that sends any `If-Match` returns `400` unless it is a
complete `conditional=true` deployment request; any mutating admin request
(`POST`, `PUT`, `PATCH`, `DELETE`) carrying a `conditional` query parameter or an
`If-Match` value containing `deployment-v1-` returns `400` on every route other
than `DELETE /proxies/{id}` and `PUT /api-specs/{id}`, including
`POST /restore`. Drop stray `If-Match` headers from ordinary spec replacement and
never reuse a deployment token on another route.

**gRPC affinity backend connection count (#5991 follow-up).** A missing or
closed affinity shard no longer makes a call wait for a fresh dial while a
sibling is ready; the shard is created in the background instead. A backend
connection now pins at most `min(32, SETTINGS_MAX_CONCURRENT_STREAMS)` calls
before spilling to a sibling. Clients that open many short-lived HTTP/2
connections can therefore see up to `FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST`
backend connections per backend host from each gateway. Size backend connection
limits (and DestinationRule `maxConnections`) for that width, or lower
`FERRUM_POOL_HTTP2_CONNECTIONS_PER_HOST`; see
[connection pooling](connection_pooling.md#grpc-pool-saturation).

### Development Compose fixtures

These changes affect only the sample `docker-compose.yml`, the SQL TLS test
stack (`docker-compose.tls-test.yml`, `scripts/setup_db_tls.sh`) and local
functional tests. Images, Helm charts and binaries are unchanged. Advisories:
GHSA-wq9h-xxp4-7r2m and GHSA-x87v-w7p2-77f4; see issue #6002.

**MongoDB sample profile.** `docker compose up` no longer starts MongoDB, and
there is no default password. Start it explicitly:

```bash
export MONGO_PASSWORD="$(openssl rand -hex 32)"   # >= 32 chars of A-Z a-z 0-9 . _ ~ -
export FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret"
docker compose --profile mongodb up -d mongodb ferrum-mongodb
```

The container refuses to start when `MONGO_PASSWORD` is missing, shorter than
32 characters, or contains other characters. This also rejects long passwords
that use `+`, `/`, `=` or other URI-reserved characters; for example, generate
one with `openssl rand -hex 32` instead of `openssl rand -base64`.

**Remove MongoDB started by an earlier plain `docker compose up`.** In v0.9.0–v0.9.12,
plain `docker compose up` started MongoDB with the default password
`dev-password-change-in-production`, even if you never used the database. The
new MongoDB profile leaves that old container running. If its data is
disposable, remove the old container and its volume:

```bash
docker compose --profile mongodb rm -sf mongodb ferrum-mongodb
docker volume rm <project>_mongodb_data
```

Find the volume name with `docker volume ls --filter name=mongodb_data`; it is
normally `<project>_mongodb_data`. If you need the data, rotate the password
using the steps below.

**Rotate an existing MongoDB volume.** `MONGO_INITDB_ROOT_PASSWORD` is applied
only when the volume is first initialized. A `mongodb_data` volume created by
v0.9.0–v0.9.12 without `MONGO_PASSWORD` still accepts
`dev-password-change-in-production`, and anything that can reach the container
(for example, other services on the Compose network) can use it until you
rotate it. The gateway authenticates with the new `MONGO_PASSWORD`, so it fails
until the stored password matches. Run the steps in one shell with
`FERRUM_ADMIN_JWT_SECRET` set and `POSTGRES_PASSWORD` set if required by your
Compose environment; step 1 sets the new `MONGO_PASSWORD`. To rotate without
putting either MongoDB password on a command line:

```bash
# 1. Choose the new password and start only the database. The stored password
#    is still the old one.
export MONGO_PASSWORD="$(openssl rand -hex 32)"
docker compose --profile mongodb up -d mongodb

# 2. Authenticate with the OLD password at the prompt. The new value is read
#    from the container environment, which Compose set from MONGO_PASSWORD.
docker compose --profile mongodb exec mongodb mongosh --quiet \
  --authenticationDatabase admin -u ferrum \
  --eval "db.getSiblingDB('admin').changeUserPassword('ferrum', process.env.MONGO_INITDB_ROOT_PASSWORD)"

# 3. Check that the old password is refused ("Authentication failed") and the
#    new one is accepted (prints 1). Enter each at the prompt.
docker compose --profile mongodb exec mongodb mongosh --quiet \
  --authenticationDatabase admin -u ferrum --eval "db.runCommand({ping: 1}).ok"

# 4. Start the gateway with the new password.
docker compose --profile mongodb up -d ferrum-mongodb
```

If the data is disposable, delete the volume instead. Find its name with
`docker volume ls --filter name=mongodb_data` (normally `<project>_mongodb_data`),
stop the Mongo services with `docker compose --profile mongodb rm -sf mongodb ferrum-mongodb`,
then run `docker volume rm <project>_mongodb_data`. Do not use
`docker compose down -v` unless you also mean to delete the PostgreSQL volume.

**SQL TLS test stack.** `scripts/setup_db_tls.sh` (still reachable as
`tests/scripts/setup_db_tls.sh`) now:

- requires Docker Compose v2 (`docker compose ... --wait`);
- publishes PostgreSQL and MySQL on `127.0.0.1:15432` and `127.0.0.1:13306` only;
- generates fresh PostgreSQL, MySQL and MySQL root passwords on every run and
  writes the client URLs to `<dir>/connections.env` (default directory
  `/tmp/ferrum-db-tls-certs`), instead of using `test-password`;
- refuses to reuse an existing directory or container, and refuses a directory
  inside the repository checkout unless you pass `--allow-repo-dir`.

Before the first run, remove what the old helper left behind:

```bash
docker rm -f ferrum-test-pg-tls ferrum-test-mysql-tls
rm -rf /tmp/ferrum-db-tls-certs   # or the directory you passed to the old helper
./scripts/setup_db_tls.sh
```

The SQL TLS functional tests now read `connections.env` from
`FERRUM_TEST_CERT_DIR` (default `/tmp/ferrum-db-tls-certs`). Tooling that
hard-coded `test-password` for ports 15432 or 13306 must read that file instead.
Tear down with `./scripts/setup_db_tls.sh --cleanup [dir]`.

## Upgrading to 0.9.12

0.9.12 was published at **2026-10-05T12:33:02Z** at release merge
`0d917701b63ef38210c49df830f48cf0457cbc7d`, whose second parent is reviewed
#6013 head `b277bbb1fc20ed7fb5d785165c7ced5650957a89`. Read the
[0.9.12 record](releases/v0.9.12.md) for source evidence. All previously
released breaking identifiers and guidance below remain applicable. CP/DP must
run the same build. A changed core baseline still requires a fresh database and
the intact old database for rollback; this release provides no online schema
migration or binary-only rollback promise.

**Dependency-fenced partial deployment mutations (#6010 / #6012).** Capture
`GET /deployment-snapshot` with an admin-role JWT and the intended namespace;
keep the complete credential-bearing evidence and original quoted
`namespace_etag`/HTTP `ETag` encrypted. Compare the full original proxy/spec,
generated plugins, associations and external-reference evidence before sending
that original `deployment-v1` token in exactly one `If-Match` to:

```text
DELETE /proxies/{id}?conditional=true&cleanup_orphaned_upstream=false
PUT /api-specs/{id}?conditional=true
```

Backup namespace tokens and row ETags cannot authorize these operations.
The discriminator and removal cleanup value must each occur exactly once;
only one optional `apply=sync` is allowed. Missing/duplicate/invalid authority,
wrong-profile/weak/wildcard/list tokens, unknown modes and `apply=async` refuse.
Ordinary profiles outside conditional mode retain their supported behavior.
Target or unrelated namespace changes invalidate the original token (`412`).

SQLite uses a writer lock; PostgreSQL refreshes READ COMMITTED evidence after
namespace writer fences; MySQL requires REPEATABLE READ after those fences;
MongoDB requires replica-set snapshot/majority transactions with a lease-document
write pin (standalone is `501`). All four compare original raw evidence inside
entry/commit fences. Missing/unavailable/undecodable state fails closed without
cached authority. Unsupported SQL types, unsafe selected-row reinsertion and
MongoDB top-level fields rejected by the typed schema refuse rather than
silently dropping state. Supported unknown columns/association metadata and
credential/config maps survive; unknown collections are not deployable resources.
Partial writes preserve unrelated timestamps, historical credentials, trust,
retained upstreams and surviving owners; unchanged proxy fields/row ETags survive
plugin-only replacement.

Require the expected profile/id plus `durable: "committed"`, `live: "applied"`
and `recovery_cleanup_authorized: true` before automatic journal removal.
This `200` acknowledgement includes applicable covering local apply, final
security audit admission and owner-qualified lease release. Its cursor proves
this process only. CP/unserved-namespace `200/committed/not_applicable/false`
cannot authorize cleanup. A confirmed commit with unconfirmed apply/audit/lease
is `503/committed/unconfirmed/false`; database/commit/transport unknown is
`503/unknown/unconfirmed/false` when a response exists. Initial failures may be
`not_started`; stale/typed graph refusals are `not_committed`. Missing fields,
cancellation or no response grant no authority. Keep the original encrypted
snapshot/token/journal; never retry recovery with a fresh token, infer rollback
from an untyped error, or restore an entire namespace minus one graph.

**Precise dependency refusal (#6010 / #6012).** Proven external references to
spec-owned upstreams refuse resource-changing conditional PUT/DELETE with
`409/not_committed/unconfirmed/recovery_cleanup_authorized=false`. Metadata-only
replacement retains its shortcut before the guard. Ordinary invalid external
owner admission remains `400` without a durable proxy row or covering change.
Driver, commit, auxiliary lease-release and untyped failures remain uncertain;
no conflict identifiers or driver details are returned.

**SQLx Any typed NULL preservation (#6010 / #6012).** REAL NULL now binds via
`Option<f32>` and DOUBLE NULL via `Option<f64>`. Native PostgreSQL type witnesses
use uncast parameters and check explicit NULLs. The extended fixture finishes
all ALTERs and reconnects once to its original durable database before authority
capture. This does not identify the earlier PostgreSQL initial-import 500's
cause or establish online DDL safety. Retire the float correction only after a
compatible upstream release passes the same hosted regression; keep SQLx's vendor
copy while the separate TLS patch needs it, and retain behavioral tests after
both patches retire. 0.9.12 made no dependency graph or schema changes.
See [consumer adoption and limitations](deployment_mutations.md) and the
[patch retirement record](upstream-sqlx-patches/002-typed-float-null-bindings/README.md).

## Upgrading to 0.9.11

0.9.11 was published at **2026-10-04T21:26:11Z** at
`c764084b3b51c3f7ffde268c039688d35e49c553`. All 14 pre-tag main-push
workflows and all 20 release jobs succeeded; assets/checksums and all three
image families were verified. See the [verified release](releases/v0.9.11.md)
for exact identities and GHCR/revision-label limits. The guidance below includes
merged dependency fix [#6004](https://github.com/ferrum-edge/ferrum-edge/pull/6004)
and qualified gRPC fixtures [#6007](https://github.com/ferrum-edge/ferrum-edge/pull/6007).
The historical source evidence is distinct from final release qualification.

**TLS source selectors must match their field (issue #5959; breaking).**
Correct references whose explicit fragment, Kubernetes data key, `?kind=` hint,
or managed/ACME collection contradicts the material the field requires. CA
fields require CA selectors, certificate fields require certificate selectors,
and key fields require key selectors. A leaf certificate and its chain cannot
be selected as a CA bundle through `managed://certificates/<id>#cert`.
Unknown managed collections, unsupported ACME collections, and unknown kind
hints are also refused. Check proxy/upstream TLS, Gateway frontend TLS,
DestinationRule TLS, and environment TLS settings before rollout; admission
and material loading both enforce this rule. Fragmentless
`managed://ca-bundles/<id>` now works in CA expiry checks (issue #5957).
Fragmentless Kubernetes and provider CA references check CA material rather
than the leaf certificate. See [TLS source schemes](frontend_tls.md).

**OIDC session secrets require unique random material (issue #5987).**
Enabled `oidc_relying_party` configurations now reject published example keys,
obvious placeholders, and unresolved templates in both
`session.encryption_secret` and `session.encryption_secret_previous`, including
Base64 spellings of rejected key material. Replace those values with unique
random secrets of at least 32 bytes before config load or admin mutation.
Disabled configurations may still be saved before a key is supplied. Rotation
through the previous-secret field remains available, but it must also contain
acceptable material. See [OIDC relying party](plugins.md#oidc_relying_party).

**Backend authorization lifetimes cover dispatch waits (issues #5990 / #5995).**
Acquisition, final handoff, response-header waits, and retries retain the
admitted absolute authorization deadline across direct HTTP/1.1, HTTP/2,
native gRPC, mesh transports, and HTTP/3. Authorization expiry is not retried
and does not penalize backend health. Native gRPC preserves HTTP 200 with
`grpc-status: 16` before response commitment; an earlier client or operator
bound retains its existing attribution. Review clients that depended on a
backend wait outliving authorization. See
[authorization lifetime during backend dispatch](request_lifetime_dispatch.md).

**HTTP/2 write stalls and shard affinity (issue #5588; PRs #5991 / #6001).**
Direct HTTP/2 uploads with request-size limits disabled now honor a nonzero
`backend_write_timeout_ms`. Before response headers the timeout produces the
existing `504` / `backend_timeout` result; after headers it resets the stream.
Native gRPC write stalls retain their deadline terminal before headers and
reset after headers. A ready chunk can progress through any positive legal
backend window. HTTP/2 frontend gRPC calls use one backend shard while up to
32 calls are open, then spill to siblings; unfinished uploads remain counted
through transport completion. Setting a route's write timeout to `0` disables
that bound for every upload path on the route, so assess the whole route.

**Direct HTTP/1.1 pool and memory sizing (issue #5961).**
`FERRUM_POOL_HTTP1_DIRECT` now defaults to `true`; setting it to `false` selects
the reqwest path. Retry attempts and requests with pending body-plugin work
still use reqwest. Reassess memory sizing for jemalloc's new 128 KiB thread
cache ceiling; `_RJEM_MALLOC_CONF=tcache_max:32768` restores its former default.
Windows is unaffected by that allocator change. CP and DP must run the same
build; follow the [upgrade order](#upgrade-order) and the build-out database
rebuild procedure rather than treating this patch version as mixed-build or
in-place schema compatibility.

**Dependency security chain (#5912 / #6004).** The integrated Hyper 1.10.0
and reqwest 0.13.4 vendor refresh retains every local patch and preserves the
selected ordinary/FIPS crypto profiles. GCP uses the compatible GAX-internal
0.7.14 / GAX 1.11.0 / OpenTelemetry 0.32 generation with SDK 0.32.1; root
locks Smithy JSON 0.62.7, root/mesh lock xxhash 0.8.16, and fuzz retains xxhash
0.8.18. The root, mesh and fuzz lockfiles came from the verified hosted Cargo
producer; 0.9.11 preparation
changed only their own `ferrum-edge` package version to 0.9.11. Dependency
versions, checksums, graph inputs and producer provenance are unchanged from
main's security fix. Hosted source qualification passed at the reviewed
#6004 head and issue #5912 is closed; the subsequent 0.9.11 release
qualification and distribution verification completed separately. Cloud secrets
remain unsupported in enforcing FIPS mode. See the
[dependency security-floor policy](dependency-policy.md#security-floor-pins)
and the archive reconstruction notes in the Hyper and reqwest patch records,
and the
[completed source integration evidence](releases/v0.9.11.md#dependency-source-integration-evidence)
for the merge and exact-head hosted proof. Those historical results do not
qualify future release candidates or close product advisories.

**Conditional admin snapshots and restore (#5992).** Use an admin-role JWT
for `GET /consumers/{id}/verification` when checking the complete stored
credential state. Ordinary consumer reads retain their redacted projection.
For namespace replacement, read an unfiltered `GET /backup?conditional=true`
and send its `ETag` (also `conditional.namespace_etag`) in `If-Match` to
`POST /restore?confirm=true`. The per-row maps in `conditional.row_etags` are
for individual resource `PUT`/`DELETE` operations. These are opaque keyed
strong state tags; do not derive them from a redacted response or use a row
tag as a namespace tag. Replicas must share `FERRUM_ADMIN_JWT_SECRET`, and
rotating it requires fresh reads.

A conditional restore returns `412` without applying the replacement when
the namespace changed, including delete/recreate or changes later reverted.
Re-read and re-plan against the new state before retrying. Weak tags cannot
match; empty/malformed headers and `*` are `400` for restore. The conditional
snapshot/restore path requires PostgreSQL, MySQL, SQLite, or replica-set
MongoDB: standalone MongoDB is `501`, and unavailable primary state is `503`.
Lease loss fails closed; cleanup cannot reacquire an expired identity to
authorize another write. A long replacement uses one transaction and remains
subject to store transaction limits. After an ambiguous MongoDB commit
acknowledgement, read authoritative state before deciding whether to retry.

Conditional exports preserve stored credential fields exactly. Repair invalid
historical entries before restoring them through current admission rules.
The `conditional` body member is metadata only; it does not activate a
precondition. Omitting `If-Match` retains unconditional restore. See the
[backup and restore contract](admin_backup_restore.md#conditional-snapshots-and-restore).

**Backend egress metadata (#5994).** Control planes can read
`GET /backend-egress-policy` with a namespace-authorized viewer, operator, or
admin JWT to inspect the immutable loaded policy inherited by this process.
Metrics credentials cannot read it. Require the expected `schema_version`,
`ip_classification`, and `enforcement_scope`; CP `admission-only` metadata
does not prove a DP's policy. `public_only_guaranteed` is false whenever an
allow-CIDR override exists, even if that override appears harmless. The
production default remains `both`; adopting public-only backends still
requires explicitly configuring each serving process and restarting it.
This discovery endpoint does not expand the existing enforcement coverage.
See [backend egress policy](admin_api.md#backend-egress-policy); its contract
is published in
[`contracts-edge-0.9.11`](https://github.com/ferrum-edge/ferrum-contracts/tree/390edbd5b2485af0988e02f7827fde778d76ae0a).

**Dependencies**

- **Vendored h2:** h2 0.4.19 is now a path-sourced fork
  (`vendor/h2-0.4.19-ferrum-patched/`) that writes several DATA frames per
  write call; see the
  [patch README](upstream-h2-patches/001-coalesce-data-frame-writes/README.md).
  `cargo deny` may not match RUSTSEC `h2` advisories against a path source, so
  h2 advisories are checked manually.

## Upgrading to 0.9.9

**HBONE relay socket errors reset the CONNECT stream (#5781).** When an HBONE
TCP or UDP relay ends on a socket error (for example the backend connection is
reset, or a datagram send fails), the gateway now ends the HTTP/2 `CONNECT`
stream with `RST_STREAM(CONNECT_ERROR)` (RFC 9113 §8.5) instead of a clean
`END_STREAM`. HBONE clients that treated every tunnel end as a normal close
now see a stream error on a failed relay; a byte stream truncated by a socket
error is no longer reported as complete.

**HBONE deadlines and revocations reset the CONNECT stream (#5858).** A backend
read or write deadline (`backend_read_timeout_ms`, `backend_write_timeout_ms`)
that cuts a byte-stream HBONE relay, the TCP half-close cap
(`FERRUM_TCP_HALF_CLOSE_MAX_WAIT_SECONDS`) expiring on a byte-stream relay, a
datagram relay's tunnel write stall, and an admission-fence revocation of
either relay now also end the `CONNECT` stream with `RST_STREAM(CONNECT_ERROR)`
instead of `END_STREAM`. Only a peer close or an idle expiry still ends with
`END_STREAM`. A client that read a tunnel cut by a stalled backend, by the
half-close cap while the backend was still streaming, or by policy as a
complete stream now sees a stream error.

**What a revoked HBONE tunnel looks like (intentional, kept).** When the
admission fence revokes a live tunnel mid-stream, the HBONE client or waypoint
on the other end sees a stream error, `RST_STREAM(CONNECT_ERROR)`, not a
complete response. v0.9.8 ended the same tunnel with a clean `END_STREAM`,
which presented a policy cut as a finished stream; the reset is deliberate and
stays. On the gateway, a revocation counts in
`ferrum_mesh_hbone_tunnel_revocations_total{proxy_id,reason}` (for example
`reason="peer_revoked"` or `"authorization_denied"`), logs
`HBONE tunnel closed: admission revoked` at `info` (`HBONE UDP tunnel closed:
admission revoked` for the datagram relay), and records
`hbone.udp.termination_reason=revoked` on a datagram relay's transaction line. It never counts as a relay failure. A
backend or socket failure instead counts in
`ferrum_mesh_hbone_relay_failures_total{proxy_id,direction,error_class}` with
the `HBONE tunnel relay failed` warning for the byte-stream relay, and records
`tunnel_read_error`, `tunnel_write_error`, `tunnel_write_stalled`,
`app_send_error`, or `app_recv_error` as the datagram relay's termination
reason.

**Dependencies**

- **Vendored hyper:** hyper 1.9.0 is now a path-sourced fork
  (`vendor/hyper-1.9.0-ferrum-patched/`) that adds
  `Upgraded::reset_with_connect_error()`; see the
  [patch README](upstream-hyper-patches/001-upgraded-h2-connect-error-reset/README.md).
  `cargo deny` may not match RUSTSEC `hyper` advisories against a path source,
  so hyper advisories are checked manually.

## Upgrading to 0.9.8

v0.9.8 makes native HTTP/3 enforce HTTPRoute rule `timeouts`, changes the
`ValidateJWTSVID` claims wire type, and adds the `request_timeout`
`X-Gateway-Error` token. Most other changes are fixes that bring HTTP/3,
gRPC-Web pass-through, and the AI SSE stream inspectors in line with HTTP/1.1
and HTTP/2 or with WHATWG event-stream framing. The full list is in the
CHANGELOG `[0.9.8]` section.

**Native HTTP/3 enforces HTTPRoute rule `timeouts` (#5646).** HTTP/3 no longer
refuses a plain request routed under a rule carrying `timeouts.request` or
`timeouts.backendRequest` with `503`: it serves the request under both bounds,
exactly as HTTP/1.1 and HTTP/2 do, and a response body the deadline cuts is
reset with `H3_REQUEST_CANCELLED`. HTTP/1.1 and HTTP/2 listeners advertise
HTTP/3 (`Alt-Svc`) again on ports that serve such rules.

**Operator action:** with `FERRUM_ENABLE_HTTP3=true`, clients that fell back to
TCP while `Alt-Svc` was withheld switch back to HTTP/3 on those ports, so their
UDP port must be reachable wherever the TCP port is. Size `request` and
`backendRequest` for the longest response the rule serves: a longer response is
now cut on HTTP/3 as it already was on HTTP/1.1 and HTTP/2. See
[Rule timeouts](gateway_api_conformance.md#rule-timeouts).

**`ValidateJWTSVID` returns claims as `google.protobuf.Struct` (#5764).** The
in-process SPIFFE Workload API (`FERRUM_MESH_WORKLOAD_API_ENABLED`) now declares
`ValidateJWTSVIDResponse.claims = 2` as `google.protobuf.Struct`, matching the
upstream SPIFFE `workload.proto`, instead of the JSON-encoded `bytes
claims_json = 2` field Ferrum previously vendored. go-spiffe and other clients
generated from the upstream proto need no change.

**Client action:** a client generated from Ferrum's previous vendored
`workload_api.proto` that parses `claims_json` as JSON must be regenerated from
the upstream (or current vendored) proto and read `claims` as a `Struct`.
Numbers arrive as doubles, and a token whose claims nest deeper than 32 levels
is refused with `INVALID_ARGUMENT`. See
[mesh.md → Workload API JWT-SVID](mesh.md#workload-api-jwt-svid).

**Gateway error attribution (`X-Gateway-Error`)**

- **New `request_timeout` token:** a route-deadline `504` that no backend
  received (expiry during the client upload, a gateway-local phase, admission,
  or retry backoff) now carries `X-Gateway-Error: request_timeout` instead of
  `backend_timeout`, logged as `before_dispatch` or `retry_backoff` (#5762).
  `backend_timeout` now always means a backend held the request. The token
  vocabulary grows from seven to eight; the metrics `error_class` label is
  unchanged. Update alerts and client tooling that match on `backend_timeout`.
- **Backend copies are stripped:** a backend can no longer supply
  `X-Gateway-Error` or `X-Gateway-Upstream-Status` (#5759). Every backend
  response boundary strips them, in headers or trailers, buffered or streamed.
  The headers are still unauthenticated, so trust them only on a response from
  a gateway the client authenticated.
- **HTTP/3 terminals:** a backend 5xx on every HTTP/3 path now reads
  `backend_error`, and a copy a plugin or hook wrote is replaced (#5783). An
  HTTP/3 `502` for a declared `Content-Length` over the response size limit now
  carries `backend_error`, as do the HTTP/3 bridge's other buffered-collection
  refusals (#5804). The HTTP/3 bridge's gateway error terminals write the token
  after the `after_proxy` hooks, so hooks can no longer see, replace, duplicate,
  or erase it, and a hook-set non-5xx status without a connection error carries
  no token (#5807). An HTTP/3 bridge attempt whose connection-pool client could
  not be built answers `502` with `connection_failure`, and a gRPC-Web client's
  copy is decorated by the `after_proxy` hooks (#5783 / #5819 / #5824).
- **HTTP/1.1 and HTTP/2 native gRPC:** the buffered and streamed builders write
  the token after the last response hook (#5798). A gRPC backend's HTTP 5xx now
  carries `backend_error`, and a plugin- or hook-written copy is replaced.
- **Fixed retry body:** a reqwest retry attempt whose backend client cannot be
  built answers the same fixed `502` `{"error":"Bad Gateway"}` body as the
  first attempt; the construction error goes only to the operator log.

**Behavior changes to plan for**

- **HBONE relay refusals:** an inbound HBONE CONNECT refused at relay synthesis
  returns the documented `403` instead of a route-miss `404`, and writes a
  transaction line with `rejection_phase: hbone_relay_destination_denied` (or
  `hbone_udp_relay_destination_denied`) (#5763). A terminator that has not
  applied its first mesh slice answers `503` `hbone_relay_not_ready`, and a
  CONNECT without a verified SPIFFE identity gets `hbone_unauthenticated_peer`.
  Neither is counted as a `relay_destination_denied` rejection. A
  datagram-over-HBONE relay that ends on a socket error is recorded as an error
  with `hbone.udp.termination_reason` (#5765). Update dashboards keyed on the
  old `404`.
- **Ambient node-agent registry:** when
  `FERRUM_MESH_NODE_WAYPOINT_POD_REGISTRY_DIR` (default
  `/run/ferrum/node-waypoint-pods`) is missing or incomplete, a warning naming
  the directory repeats every 60 seconds (#5766). The default is authoritative
  even when no node agent runs, so every declared destination is refused; run
  the node agent or clear the variable.
- **Gateway API redirects and response headers:** an HTTPRoute
  `RequestRedirect` `path` is validated like a `URLRewrite` path, so a violating
  route is now `Accepted=False` with a field-specific reason instead of
  producing a corrupted `Location` (#5752). An empty `replacePrefixMatch` or
  `replaceFullPath` now redirects to `/`. A matched rule's
  `ResponseHeaderModifier` (or Istio `headers.response`) now also applies to
  the rule's `RequestRedirect`, fail-closed `500`, and aborted `fault`
  responses (#5753).
- **HTTP/3 early data:** with `FERRUM_TLS_EARLY_DATA_METHODS` set, a request
  sent after the TLS handshake no longer gets `425 Too Early` or
  `Early-Data: 1` (#5761). Requests opened by 0-RTT data are still
  method-gated.
- **gRPC-Web pass-through:** a backend's gRPC-Web body reaches the client byte
  for byte on HTTP/1.1 and HTTP/2, without a synthesized second trailer frame
  (#5758). The transaction log's `grpc_status` is read from the backend's final
  trailer frame instead of defaulting to `UNKNOWN`; an unreadable final frame
  leaves it unset and names the reason in `metadata.grpc_status_unreadable`
  (#5758 / #5784). The request and response message counters count pass-through
  gRPC-Web on its decoded message frames, streamed or buffered, including the
  HTTP/3 bridge's uploads, and no longer count the trailer frame or scan
  `grpc-web-text` base64 as frames (#5784 / #5798 / #5807 / #5819). On the
  HTTP/3 bridge to HTTP/1.1 and HTTP/2 backends, each attempt sends the backend
  its remaining RPC budget in `grpc-timeout`, and a `backendRequest` expiry
  after send answers `Backend deadline exceeded` (#5734).
- **gRPC-Web errors carry CORS headers:** gateway-generated gRPC-Web errors
  (backend unavailable, the gateway's own deadline, an oversized response, a
  charged `backendRequest` expiry) now run the bounded reject-path
  `after_proxy` decorators, so browsers can read the gRPC status (#5744 /
  #5747). `ai_rate_limiter` releases its token reservation on a gRPC-Web call
  that ends in one of these terminals. An expired credential still gets the
  fixed authorization terminal and no hook is polled over it.
- **AI SSE inspection framing:** the shared SSE parser follows WHATWG
  event-stream framing, consuming leading BOMs and splitting on CRLF, LF, or a
  lone CR (#5795). `ai_semantic_firewall` windowed inspection,
  `ai_transcript_audit` capture, `ai_response_guard` rewriters,
  `ai_rate_limiter` usage parsing, `ai_stream_router`, and `ai_tool_governor`
  share that splitting (#5803 / #5808 / #5809 / #5814), so CR-only and mixed
  CR/LF/CRLF streams are handled like LF ones; `ai_response_guard` redact mode
  rewrites such streams instead of rejecting them. A fail-open hold timeout that
  forwards only framing, metadata lines, or the data-less start of an event no
  longer starts pass-through, so the next event (or that event's data) is still
  inspected.
- **SSE firewall cut framing:** a windowed `ai_semantic_firewall` cut after
  forwarded bytes that end mid-line now ends that line with one LF before the
  terminal error event, so clients read `event: error` and its JSON data
  intact (#5820). Bytes the same chunk already cleared leave ahead of the error
  event instead of being dropped, and a `cut_silent` cut sends them too.
- **Stream inspector chains:** when an `ai_semantic_firewall` or
  `ai_tool_governor` inspector that is not last in the chain cuts, the bytes it
  cleared in that call now run through every later stream inspector before the
  terminal error event, and the later inspectors are told the stream ended with
  a cut, so a later `ai_transcript_audit` records a truncated transcript
  (#5826). If a later inspector cuts on those bytes, its cut wins. At that
  flush a later `ai_tool_governor` drops a still-pending tool-call batch
  without governing it: no approval webhook fires, even in `dry_run`, and no
  decision metadata is recorded.
- **Cached rate-limit headers:** `response_caching`, `request_deduplication`,
  and `ai_semantic_cache` strip the IETF `RateLimit` field and the
  `RateLimit-*`, `X-RateLimit-*` (and, for `response_caching`,
  `X-AI-RateLimit-*` and `Anthropic-RateLimit-*`) fields from stored entries,
  so a hit no longer reports another client's stale quota (#5788 / #5790).
  `ai_federation` relays a provider's combined `RateLimit` field.
- **`adaptive_concurrency` baseline:** the minimum-latency baseline is now the
  minimum of the current and previous window of `baseline_window_samples`
  healthy samples (new option, default `1000`), so one unusually fast response
  no longer tightens the target forever (#5737).
- **HTTP/2 trailers:** backend HTTP/2 response trailers now reach HTTP/2
  clients on the reqwest relay and every buffered collection path (#5760).
  Clients that previously saw no trailer section on those paths now receive
  it; HTTP/1.1 clients still receive none.
- **Streaming error ordering:** a streaming response that fails soon after its
  first bytes (a backend error or reset, or an over-limit body without
  `Content-Length`) now shows the client the committed status and the bytes
  received before it is cut, instead of closing before the status line
  (#5801 / #5802 / #5811). The ordering is deterministic on HTTP/1.1 and best
  effort on HTTP/2 and HTTP/3.
- **Graceful shutdown log line:** database, file, dp, and mesh modes log
  `Shutdown drain begun: Connection: close hint and new-request rejection are
  active` at `info` once the drain flags are set (#5821). A closed proxy port
  does not by itself mean drain has begun: the flags are set only after every
  listener task returns, including the HTTP/3 listener's own drain. The
  graceful-shutdown functional test now waits for this line. `cp` mode has no
  proxy drain and does not log it.
- **Health probes and logs:** HTTP active health probes decide the verdict from
  the response headers and drain small bodies (up to 64 KiB, within at most 1
  second and the remaining probe timeout) in the background, so HTTP/1.1 probe
  connections stay pooled (#5791). The circuit-breaker cache at-capacity warning
  is rate-limited to one line per second with a suppressed count;
  `ferrum_circuit_breaker_cache_admission_refused_total` still counts every
  refusal (#5787).

**Backend TLS**

- **Cold builds leave the request worker:** the first request to a new backend
  TLS identity (and the first after a cache clear or SVID rotation) builds its
  TLS configuration on the bounded TLS source executor instead of inline
  (#5754). Each waiting request has a total budget of
  `FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS` (at most 5s) and fails closed when
  it runs out; a late success is cached for the next request. Concurrent
  misses for one identity share a single build.
- **Follow-ups (#5782):** `wss://` backends reuse one cached config per TLS
  identity and follow CRL reloads. A build that fails only after holding its
  slot for the full budget backs that identity off for one more budget. A
  quarter of the executor's slots (at least one when it has two or more) is
  reserved for request-path builds. Every config load prebuilds, in idle
  capacity, the reqwest backend TLS config of each HTTPS proxy whose identity
  is not cached; with a small `FERRUM_TLS_SOURCE_MAX_BLOCKING_CONCURRENCY`, two
  running prebuilds reduce refresh capacity for up to 3×
  `FERRUM_TLS_SOURCE_LOAD_TIMEOUT_SECONDS`.

**Dependencies**

- **Vendored hyper-util:** the pooled HTTP/1.1 close patch (#5714) is rebased
  onto hyper-util 0.1.21 (`vendor/hyper-util-0.1.21-ferrum-patched/`), bringing
  0.1.21's upstream fixes and adding `base64` 0.23.1 to the lockfiles. The
  patch's behavior is unchanged.
- **Vendored `h3`:** the frame-drain patch defers only QUIC connection errors
  behind buffered bytes, matching upstream (hyperium/h3#339). A peer that resets an
  HTTP/3 stream mid-DATA no longer tears down the whole QUIC connection
  (PR #5741), and a close that truncates a DATA frame surfaces as the close.

## Upgrading to 0.9.7

v0.9.7 is the first published release after 0.9.5 (`v0.9.6` was tagged but
never published). It adds Gateway API `ResponseHeaderModifier` and `URLRewrite`
filters, plus HTTPRoute rule-level `timeouts` and `retry` (#5646). `timeouts.request` bounds
the full request, including retries and the streaming response body;
`timeouts.backendRequest` bounds each backend attempt until its full response
has been received, with a fresh budget per retry attempt. Any response that
takes longer than that budget to deliver is cut, including large fast downloads,
Server-Sent Events, long polls, and server-streaming gRPC calls, so size
`backendRequest` for the longest complete response the rule must serve, or omit
it. Native HTTP/3 refuses non-gRPC requests governed by either timeout with
`503` until it can enforce them, and the gateway does not advertise HTTP/3 on
listener ports serving such rules. See
[Rule timeouts](gateway_api_conformance.md#rule-timeouts) and
[Rule retry](gateway_api_conformance.md#rule-retry).

Run `ferrum-edge validate` with the production environment, `ferrum.conf`, and
configuration before upgrading: several settings that were silently accepted or
defaulted now refuse to start.

**Configuration that now fails validation or startup**

- **Health-check probe paths:** `active.http_path` must start with `/` (#5683).
  A path such as `@169.254.169.254/` was spliced after `host:port` and sent the
  probe to a different host. Prefix every configured path with `/`.
- **Health-check UDP payloads:** `active.udp_probe_payload` must be an
  even-length hex string (#5688). Invalid values previously probed with a
  single zero byte; correct the hex or remove the field.
- **Non-finite env values:** `NaN`, `inf`, and similar non-finite values in
  floating-point `FERRUM_*` settings are rejected (#5684). A `NaN`
  `FERRUM_OVERLOAD_*_THRESHOLD` previously passed validation and disabled load
  shedding.
- **Credential limit:** `FERRUM_MAX_CREDENTIALS_PER_TYPE=0` now fails startup
  (#5689). Set a positive limit or remove the variable to use the default.
- **Secret-fetch timeout and mesh DNS limits:**
  `FERRUM_SECRET_FETCH_TIMEOUT_SECONDS` and the `FERRUM_MESH_DNS_*` limits no
  longer fall back to defaults on malformed, zero, or out-of-range values
  (#5699 / #5700). See
  [Malformed secret-fetch timeout and mesh DNS limits refuse to start](#malformed-secret-fetch-timeout-and-mesh-dns-limits-refuse-to-start-issues-5699--5700).
- **Mesh listeners:** inbound and outbound TCP listeners may not share a
  nonzero port number, even on different addresses (#5595). Choose distinct
  ports before restarting affected mesh deployments; UDP capture and port `0`
  are excluded.
- **Redis URLs:** database selectors must be canonical decimal integers from
  `0` through `2147483647`, without signs, leading zeroes, or extra path
  segments (#5518).
- **mTLS CA bundles:** an `mtls_auth` `ca_certificate_pem` that also carries an
  `ECHCONFIG` PEM block is now rejected (#5721 / #5723). Remove non-certificate
  blocks from the bundle.

**Behavior changes to plan for**

- **Gateway API retry:** HTTPRoute rule `retry` (experimental channel) is now
  accepted and enforced instead of refused (#5695). A route that relied on the
  refusal now retries listed statuses for idempotent methods, spending the
  rule's `timeouts.request` budget. GRPCRoute `retry` is still refused with
  `UnsupportedValue`.
- **Admin writes:** proxies, upstreams, consumers, and plugin configs now expose
  strong `ETag` values on `GET` (#5659). Send the returned `If-Match` on `PUT`
  or `DELETE` to reject stale drafts with `412`; requests without `If-Match`
  retain their previous behavior. A malformed `If-Match`, or one sent to a
  route that does not evaluate it, is now `400`. See
  [Conditional writes](admin_api.md#conditional-writes-etag--if-match).
  `GET /plugins/config` also accepts an optional `proxy_id` filter (#5726).
- **MCP routes:** the single trailing-slash alias is no longer rewritten
  (#5582). Set clients to the exact configured `endpoint.path`, or configure
  that path with the slash clients use.
- **Rate limiting:** `rate_limiting.redis_failure_policy` now defaults to
  `local_fallback`, applying the configured quota independently in each pod
  during Redis outages (#5519). Set `fail_closed` if centralized enforcement is
  required. Redis-backed request quotas (`rate_limiting`, `graphql`, and
  `grpc_method_router`) also require Redis `TIME` permission (`+time` or a
  category that includes it). Their counter key layout changed (#5517), so
  expect up to one window of reduced enforcement while new counters fill and
  separate old/new counters during a rolling upgrade. `graphql` and
  `grpc_method_router` `limit_by: consumer` keys are now tagged `consumer:` or
  `ip:` (#5692), so their local and Redis counters also restart once.
- **Replay caches:** `response_caching`, `request_deduplication`, and
  `ai_semantic_cache` now bind the route's response-header transforms and the
  route-override backend TLS and DNS policy into the replay key (#5709 / #5710,
  PR #5718). Existing replay keys rotate once after upgrading, so expect a
  transient drop in hit rate. See
  [Retained-Response Replay Partition](#retained-response-replay-partition-breaking)
  for the shared partition contract.
- **HTTP/1 backend connection closes:** a request queued on a pooled HTTP/1.1
  connection that the backend resets or closes at that moment no longer waits
  for `backend_read_timeout_ms` and returns `504` (#5714 / #5719, #5720). A
  reused connection is retried on a new one, and a fresh connection returns
  `502` (`connection_pool_error`) at once. Alerts keyed on these `504`s will
  see `502`s or successful retries instead. The fix ships in a vendored
  hyper-util 0.1.20; see
  [dependency-policy.md](dependency-policy.md) and the
  [patch README](upstream-hyper-util-patches/001-release-h1-sender-on-dispatch-close/README.md).
- **TCP/TLS relays:** pending buffered writes are flushed before a relay parks
  on its reader (#5588). With nonzero `backend_write_timeout_ms`, a TLS backend
  whose pending write or half-close stalls can now hit the backend write
  inactivity timeout. See
  [TCP Backend Timeouts](tcp_udp_proxy.md#tcp-backend-timeouts).
- **WAF scan budget:** `scan_budget_ms` no longer skips a body scan; the scan
  always completes and an enforcing hit still rejects (#5528). The new opt-in
  `on_scan_timeout: fail_closed` rejects over-budget bodies; measure the
  `waf.scan_timed_out` rate before enabling it or `block`.
- **HBONE inner reuse:** a mesh destination advertises inner-connection reuse
  only when every admitting plugin declares itself reuse-safe (#5583). Custom
  plugins refuse reuse by default, so chains that include them cost one
  CONNECT per operation. See
  [HBONE Inner Application Connection Reuse](mesh.md#hbone-inner-application-connection-reuse).
- **Other plugin behavior:** `bot_detection` `allow_list` entries whose first or
  last character is punctuation now match (#5685), and `spec_expose` responses
  carry `Content-Security-Policy: default-src 'none'; sandbox` (#5686).
- **Diagnostics:** startup and reload errors print the full cause chain and
  withhold supplied configuration values (#5589 / #5591). PEM parse error
  wording changed in admin TLS validation, the TLS inventory, ACME certificate
  checks, and the managed TLS store (#5721 / #5723). Update tooling that matches
  on exact error text.

**Dependencies, databases, and library users**

- **MongoDB driver:** `mongodb` moves from 3.6.0 to 3.8.2 and stays below 3.9,
  keeping MongoDB 4.2 and Cosmos DB 4.2 support (#5721 / #5723). The optional
  `secrets-aws` build no longer pulls hyper 0.14 or rustls 0.21, and
  `rustls-pemfile` is replaced by the `rustls-pki-types` PEM API.
- **Database initialization:** core SQL schema stays in `V001`; startup no
  longer runs column/index repairs or namespace backfills, and MongoDB no longer
  replaces conflicting indexes. Rebuild databases that predate the current
  baseline with the
  [build-out procedure](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb).
  The external ClickHouse baseline is now `schemas/clickhouse/charges.sql`.
- **Managed TLS store path:** an empty `FERRUM_TLS_MANAGED_STORE_PATH` now
  counts as unset (#5706). Only the `ferrum-edge` binary defaults to
  `./ferrum-managed-tls`; processes that link the library, including test
  harnesses, use a private per-process temporary directory. Set the variable
  explicitly if an embedding process relied on the checkout-relative default.
- **Library API:** code that links the `ferrum-edge` crate must move to the new
  load-balancer runtime-state API (#5693). See
  [Load-balancer runtime-state library API](#load-balancer-runtime-state-library-api-issue-5693).
  Gateway configuration, the Admin API, and metrics are unchanged.

## Upgrading to 0.9.5

v0.9.5 is the first tagged release accepting resource `labels` on proxies,
consumers, upstreams, and plugin configurations. v0.9.4 and earlier reject the
field. See [Resource labels and application attribution](admin_api.md#resource-labels-and-application-attribution)
for limits, PUT semantics, and `X-Ferrum-Provisioned-By` behavior.

- **Database mode / control plane:** the PostgreSQL, MySQL, and SQLite baseline
  now includes labels columns. Follow the [build-out database procedure](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)
  using a fresh database and a namespace-complete logical export; retain the old
  database for rollback. MongoDB stores labels in its existing BSON resources.
- **CP/DP:** upgrade all data planes to v0.9.5 or later before the control plane.
  Older data planes reject any namespace snapshot containing non-empty labels.
- **File mode and companion clients:** upgrade gateways and file validators
  before clients begin emitting labels, including `labels.provisioned-by`.
  Companion clients that inject `labels.provisioned-by` require matching
  gateway builds: Git Forge Ops ≥ [#218](https://github.com/ferrum-edge/ferrum-edge-git-forge-ops/pull/218),
  Nexus ≥ [#245](https://github.com/ferrum-edge/ferrum-nexus/pull/245), and
  Foundry ≥ [#340](https://github.com/ferrum-edge/ferrum-foundry/pull/340).
  Existing unlabeled resources remain valid and are not automatically attributed.

## Breaking changes in 0.9.0

Every `BREAKING` changelog entry in the `[0.9.0]` release is listed here exactly
once, with its issue number and operator action. A few later breaking changes
that need the same kind of operator action are also kept here (issues #4768,
#4816, #4817, #5693, #5699 / #5700). Several entries fail **silently** at
cutover (HMAC clients get `401`, WAF `literal` rules stop matching folded
spellings, backends stop seeing client-supplied XFF hops) rather than refusing
config load. Read this section before the per-mode procedures below.

### ConfigSync subscription identity binding

`ConfigSync.Subscribe` now requires the request's trimmed `node_id` to equal
the authenticated JWT's `sub`, matching native `MeshSubscribe`. Mismatches
return `PERMISSION_DENIED` before stream allocation or cluster registration.
Before upgrading, update external DP token issuers and custom subscribers to
use the same node identity for both fields. Built-in DP token minting already
does this. Enforcement is immediate; there is no compatibility mode.

### Backend mTLS handshake without a client certificate is pre-wire (issue [#4406](https://github.com/ferrum-edge/ferrum-edge/issues/4406))

An HTTPS origin that requires a client certificate previously logged `error_class=connection_reset` (or the `request_error` catch-all) and `X-Gateway-Error: backend_error` when the gateway presented none. That failure never reached HTTP. Typed rustls handshake errors still log `error_class=tls_error`. On the reqwest HTTP/1 path the rustls error is not in the request chain (hyper `is_canceled`), so the class is `connection_pool_error`. Both are pre-wire; `X-Gateway-Error` is `connection_failure`. `retry_on_connect_failure` replays regardless of method. The circuit breaker uses the connect-error path (`trip_on_connection_errors`) instead of a 502-status / post-wire reset charge. Plugin outbound HTTP (`FERRUM_PLUGIN_HTTP_MAX_RETRIES`) also retries `connection_pool_error` on GET/HEAD/OPTIONS; that list is not identical to `request_reached_wire`.

**Operator action:** retarget alerts keyed on `connection_reset` / `backend_error` for this misconfig onto `tls_error` / `connection_pool_error` / `connection_failure`. If you set `trip_on_connection_errors: false` to ignore connect failures, this handshake will no longer trip the breaker via 502 in `failure_status_codes`. Configure `backend_tls_client_cert_path` / `backend_tls_client_key_path` (or stop requiring client certs on the origin).

### TLS event source IDs are opaque digests (issue [#4435](https://github.com/ferrum-edge/ferrum-edge/issues/4435))

`GET /admin/tls/events` no longer returns configured source paths or URIs in
`sources[].source_id`. The field is a fixed-size non-reversible digest, and the
event log records only first/changed failure-class, recovery, and later
regression transitions while Prometheus counters continue counting every poll.
Recovery is now represented by the `recovered` outcome. Existing persisted
events are normalized when the bounded store is opened, so raw legacy source
identifiers and error strings do not remain in snapshots.

**Operator action:** consumers of `GET /admin/tls/events` must treat
`sources[].source_id` as an opaque returned digest and use that value, rather
than a configured URI/path, in the `source_id` query filter; accept the new
`recovered` outcome.

### Native ConfigSync and MeshSubscribe share xDS stream admission (issue [#4432](https://github.com/ferrum-edge/ferrum-edge/issues/4432))

Authenticated `ConfigSync.Subscribe` and `MeshConfigSync.MeshSubscribe` streams previously had no process, namespace, principal, or node ceiling. They now draw from the existing ADS admission controller (`FERRUM_XDS_MAX_TOTAL_STREAMS` and the per-namespace / per-principal / per-node / distinct-node ceilings). Excess streams are refused with gRPC `RESOURCE_EXHAUSTED` before a snapshot or response channel is allocated. Under `FERRUM_MESH_PRODUCTION_MODE=true`, a previously valid unbounded (`0`) configuration is refused at validate and CP startup unless `FERRUM_XDS_ALLOW_UNBOUNDED_STREAM_LIMITS=true`, including when ADS is disabled.

**Operator action:** size the `FERRUM_XDS_MAX_*` budgets for native DP and mesh subscribers as well as ADS, and replace any production `0` (unbounded) values with finite ceilings or the explicit unsafe override before upgrading. Check the current defaults against your fleet first: `FERRUM_XDS_MAX_TOTAL_STREAMS` is **8192**, `FERRUM_XDS_MAX_STREAMS_PER_NAMESPACE` **4096**, `FERRUM_XDS_MAX_STREAMS_PER_PRINCIPAL` **2048**, and `FERRUM_XDS_MAX_STREAMS_PER_NODE` **4** (0.9.0 shipped with 1024 / 512 / 256 / 4). A CP that serves more DP and mesh subscribers than the total ceiling — or a fleet that shares one credential across more than 2048 subscribers — starts refusing streams with `RESOURCE_EXHAUSTED` at that boundary, where before the upgrade every native stream was admitted. Raise the ceilings to match the fleet before cutover, not after the first refusal.

### AI gateway authentication `401` bodies use the OpenAI nested envelope (issue [#4408](https://github.com/ferrum-edge/ferrum-edge/issues/4408))

Proxies with an effective `ai_federation` or `ai_stream_router` plugin now return OpenAI-shaped `{"error":{"message","type","param","code"}}` bodies for gateway-authored authentication `401`s (missing or invalid credentials from `key_auth`, JWT/JWKS/Basic/HMAC/LDAP/mTLS/OIDC/introspection plugins). Status codes and `WWW-Authenticate` are unchanged. Authorization-phase rejects (`access_control`, `rate_limiting`, and other `authorize` plugins) and non-`401` authentication outcomes keep their existing bodies.

**Operator action:** on AI gateway routes, read `error.message` / `error.code` (or use an OpenAI-compatible client) instead of parsing the flat `{"error":"<string>"}` shape for authentication failures.

### Opaque-TLS SNI admission refusals classify as `dispatch_policy_rejected` / `gateway_policy` (issue [#4407](https://github.com/ferrum-edge/ferrum-edge/issues/4407))

Fail-closed opaque-TLS SNI admission (plaintext on an SNI port, ClientHello timeout / incomplete / malformed hello, unmatched SNI with no catch-all) still RSTs the client and still does not dial or charge a backend. The `StreamTransactionSummary` taxonomy is what changed: those refusals previously logged `error_class=connection_refused` with `disconnect_cause=backend_error` / `disconnect_direction=backend_to_client` (or unmatched SNI as `request_error` / `recv_error`) even though `backend_target` was empty. They now log `error_class=dispatch_policy_rejected`, `disconnect_cause=gateway_policy`, and `disconnect_direction=unknown`. Real backend connect refusals remain `connection_refused`.

**Operator action:** retarget alerts and dashboards that keyed opaque-TLS SNI scanner/plaintext/slow-hello noise on `connection_refused` or `backend_error` to `dispatch_policy_rejected` / `gateway_policy`.

### Malformed or out-of-range `FERRUM_POOL_*` settings refuse to start (issue [#4428](https://github.com/ferrum-edge/ferrum-edge/issues/4428))

Connection-pool environment settings previously ignored failed numeric parses, treated two boolean parse failures as `true`, and silently clamped several out-of-range values. `ferrum-edge validate` and `run` now fail closed with the variable name and the offending value. These are process environment / `ferrum.conf` settings, not CP-pushed gateway config, so a DP does not newly reject a snapshot it previously accepted.

**Two boolean settings change meaning without refusing to start.** Everything else in this entry fails closed and names itself, but `FERRUM_POOL_ENABLE_HTTP2=0` and `FERRUM_POOL_ENABLE_HTTP_KEEP_ALIVE=0` previously failed to parse as booleans and fell back to `true`. They are now honoured as `false`. A gateway configured with either will start cleanly and silently disable backend HTTP/2 multiplexing, or backend keep-alive — which on the reqwest pool drops the TCP keepalive socket option and on the Sidecar-ingress Unix transport disables HTTP/1.1 connection reuse entirely, so every request dials a freshly admitted connection. Expect a latency and throughput regression that looks unrelated to the upgrade. Grep your environment and `ferrum.conf` for both before cutover.

**Operator action:** run `ferrum-edge validate` before upgrade and correct typos (`flase` → `false`) and out-of-range values. Accepted booleans are `true`/`false`/`1`/`0`. Idle per host must be 4–1024; H2 connections per host and max concurrent streams must be ≥ 1; stream/connection windows 65535–134217728; max frame 16384–1048576. If you set either boolean to `0` intending "leave it on", change it to `true`.

### Injected Ferrum is a Kubernetes native sidecar (issue [#4430](https://github.com/ferrum-edge/ferrum-edge/issues/4430))

The injector no longer appends Ferrum as an ordinary `spec.containers` entry. New pods receive a native sidecar (`spec.initContainers` with `restartPolicy: Always`) and exec probes against loopback `/health`. That is also what unblocks Kubernetes Job completion. **Minimum Kubernetes version is 1.29** (native sidecars enabled by default; 1.28 needs `SidecarContainers=true`). There is no ordinary-container fallback: the webhook always emits the native-sidecar shape, and a cluster older than that will reject the patched Pod.

HTTP `httpGet` and TCP `tcpSocket` kubelet probe ports are now inbound-excluded automatically (issue [#4431](https://github.com/ferrum-edge/ferrum-edge/issues/4431)); unresolved named probe ports fail admission.

**Operator action:** run the injector only on Kubernetes 1.29+ (or 1.28 with the `SidecarContainers` feature gate), then roll every injected Deployment/StatefulSet/DaemonSet/Job so replacement pods receive the new shape. Pods that still carry `ferrum-edge` in `spec.containers` will be refused on re-admission until they are recreated.

### `ferrum-gateway` `mode=cp` no longer starts the in-cluster K8s controller (issue [#4384](https://github.com/ferrum-edge/ferrum-edge/issues/4384))

The `ferrum-edge` binary defaults `FERRUM_K8S_CONTROLLER_ENABLED` and
`FERRUM_K8S_POD_DISCOVERY_ENABLED` to true whenever `KUBERNETES_SERVICE_HOST` is
set, which is every in-cluster pod. `charts/ferrum-gateway` renders no
`ClusterRole`, so those core watches (namespaces, services, secrets, configmaps,
endpointslices) were rejected `403` on every list and retried for the life of the
process.

`k8sController.enabled` now defaults to `false`, and `mode=cp` renders both
environment variables as `"false"`. Setting `k8sController.enabled=true` fails
rendering with a message pointing at `charts/ferrum-mesh`, which already ships the
matching RBAC — the chart will not render a controller it cannot grant. Both
variable names are reserved, so `env` / `extraEnv` cannot re-enable the watch
loops behind the first-class value.

**Operator action:** if you were running this chart as a Kubernetes CRD
controller, migrate to `charts/ferrum-mesh` (`controlPlane.enabled=true`).
Database-backed CP + DP pairs need no change, and the documented
`examples/cp-values.yaml` quickstart now matches the chart's grant surface.

### HTTP/2 and HTTP/3 requests without `:authority` or Host are rejected with 400 (issue [#4416](https://github.com/ferrum-edge/ferrum-edge/issues/4416))

RFC 9113 §8.3.1 and RFC 9114 §4.3.1 require either `:authority` or Host. Ferrum previously treated the both-absent case as agreement and admitted the request, so routing skipped exact/wildcard host tiers and could fall through to a catch-all (empty `hosts`) route. `check_host_authority_consistency()` now rejects that shape with 400. `:authority`-only (typical H2/H3 clients, including RFC 8441 / RFC 9220 Extended CONNECT) and Host-only remain valid. HTTP/1.1 is unchanged and still owned by `check_protocol_headers()` (issue #4390).

**Operator action:** any HTTP/2 or HTTP/3 client that omitted both `:authority` and Host will start seeing `400` `{"error":"Request is missing both :authority and Host"}` instead of being routed. Send `:authority` or Host.

### Configured `jwks_auth` audiences and issuer require the claim to be present (issue [#4264](https://github.com/ferrum-edge/ferrum-edge/issues/4264))

The shared JWT verifier used by `jwks_auth`, OIDC, and mesh `RequestAuthentication` translation now adds `iss` and `aud` to `required_spec_claims` whenever those restrictions are configured. `jsonwebtoken` previously rejected only a *mismatching* claim, so a correctly signed token with no `aud` (or no `iss`) authenticated against every provider fronting the same IdP regardless of the configured audience — a silent `401` at cutover for existing clients. Mesh rules with `audiences` now refuse aud-less tokens before staging `mesh.request_principal` or `request.auth.audiences`. `jwks_auth` and CP/DP gRPC also enable `validate_nbf`; a present future `nbf` is rejected under each surface's leeway. Unconfigured audiences are unchanged: tokens without `aud` still pass; a token that carries `aud` is still rejected when no acceptable audience is configured.

**Operator action:** ensure every client mints an `aud` (and `iss` when the provider pins one) that matches the configured restriction, or remove the restriction if aud-less tokens are intentional.

### Credentialed CORS refuses effectively universal prefix/regex matchers at config load (issue [#4269](https://github.com/ferrum-edge/ferrum-edge/issues/4269))

The wildcard-plus-credentials interlock previously inspected only the `AllowedOrigins::Wildcard` variant, so Istio-style matchers such as `{"prefix": "https://"}`, `{"regex": ".*"}`, or `{"prefix": "h"}` with `allow_credentials: true` reflected any matching origin with `Access-Control-Allow-Credentials: true`. Breadth is now classified once at construction and the same predicate drives the credentials interlock, `uses_strict_origin_policy()`, and Istio/mesh admission; universal prefix/regex plus credentials is refused rather than silently weakened. In file mode this is refuse-to-start. Exact `*` still drops credentials per the documented contract.

**Operator action:** narrow `allowed_origins` to a host-constraining prefix or regex, or set `allow_credentials: false` if a universal matcher is required.

### CRL validity windows and full-chain revocation are enforced (issues [#4297](https://github.com/ferrum-edge/ferrum-edge/issues/4297) / [#4298](https://github.com/ferrum-edge/ferrum-edge/issues/4298))

Every CRL-enabled verifier now routes through a shared policy module. Admission refuses CRLs whose `thisUpdate` is in the future, whose `nextUpdate` is absent, or whose `nextUpdate` has passed; there is no `allow_expired` escape. Handshake verification enables rustls's default full-chain revocation depth (leaf-only checking removed) and `enforce_revocation_expiration()`, so a revoked intermediate stops authenticating the certificates it issued and an expired CRL stops authorizing new handshakes. `allow_unknown_revocation_status()` is retained: a chain with no applicable configured CRL is still accepted.

**Operator action:** publish fresh CRLs with a valid `nextUpdate` before expiry, and expect clients signed by a revoked intermediate to be rejected even when the leaf is not listed.

### `trusted_hbone_assertors` entries carry an `AssertionGrant` (issue [#4274](https://github.com/ferrum-edge/ferrum-edge/issues/4274))

Bare service-account matchers (`"ztunnel"`, `"waypoint"`) now default to `SameNamespace`, so an Istio ambient `ztunnel` in `istio-system` can no longer assert application-namespace identities. Object forms support an exact `asserts` inventory or explicit `scope: same_namespace` / `scope: mesh_wide` (the latter requires an exact SPIFFE assertor pin and logs a construction warning). `mesh_authz` and `workload_metrics` share the same compiled relation; there is no global compatibility switch restoring namespace-blind behavior.

**Operator action:** pin the exact assertor SPIFFE ID and either the exact fronted identities or `scope: mesh_wide` when a ztunnel/waypoint must assert cross-namespace workloads. Example:

```yaml
trusted_hbone_assertors:
  - assertor: "spiffe://cluster.local/ns/istio-system/sa/ztunnel"
    asserts:
      - "spiffe://cluster.local/ns/prod/sa/payments"
```

### Ambient pod-registry migration proofs require canonical entries (issue [#4249](https://github.com/ferrum-edge/ferrum-edge/issues/4249))

Durable Ambient UDP placement cleanup now reads the same strict, bounded,
all-or-nothing pod-registry snapshot as the inbound HBONE relay node bound. A
leaf that disappears between directory enumeration and open is treated as an
ordinary pod withdrawal and skipped. Any present malformed optional field,
duplicate recognized key, unknown non-empty line, unsafe leaf name, symlink,
oversized or non-regular file, ownership mismatch, or other read failure makes
the cleanup pass report `registry_not_synchronized`; several malformed body
shapes were previously tolerated. The node-agent publisher also refuses leaf
names outside the canonical grammar: non-empty, at most 256 bytes, ASCII
alphanumeric first, then ASCII alphanumeric, hyphen, or underscore.

**Operator action:** before starting an Ambient UDP placement migration, remove
stale hand-authored pod-registry artifacts and let the node-agent regenerate
every pod entry. Any external publisher must use only the documented leaf and
body grammar; otherwise cleanup/finalize remains fail-closed.

### Ferrum-owned UDP policy CRD now upgrades with the mesh chart (issue [#4443](https://github.com/ferrum-edge/ferrum-edge/issues/4443))

`UDPResponseAmplificationPolicy` moved out of Helm's install-once `crds/`
directory into `charts/ferrum-mesh/templates/crds-udpresponseamplificationpolicy.yaml`
gated by `crds.install` (default `true`). A cluster installed at an older chart
version kept the obsolete schema through every successful `helm upgrade`
because Helm never updates `crds/`. The live CRD is stamped with
`gateway.ferrum.io/crd-schema-version: v1alpha1-1`. Compare:

```bash
kubectl get crd udpresponseamplificationpolicies.gateway.ferrum.io \
  -o jsonpath='{.metadata.annotations.gateway\.ferrum\.io/crd-schema-version}'
```

Uninstall keeps the CRD (`helm.sh/resource-policy: keep`) so policy objects are
not cascade-deleted. `crds.install=false` without
`crds.skipInstallAcknowledged=true` fails render.

A CRD that already exists from the former `crds/` directory is not in the Helm
release. The first upgrade to this chart fails on Helm's ownership check unless
Helm takes ownership of it.

**Operator action:** before the first `helm upgrade` to this chart version on a
cluster that already has `udpresponseamplificationpolicies.gateway.ferrum.io`:

```bash
helm upgrade <release> ./charts/ferrum-mesh -n <namespace> \
  --take-ownership
```

`--take-ownership` was added in Helm 3.17.0, so this adoption step needs a
Helm 3.17+ client; older clients reject the flag. Upgrade the Helm client
before this upgrade rather than editing Helm ownership metadata on the CRD by
hand.

Adoption keeps the CRD in the cluster and leaves its existing policy
objects untouched. The chart renders the CRD with
`helm.sh/resource-policy: keep`, so a later uninstall still does not delete
it. After adoption, leave `crds.install=true`. Do not set `crds.install=false`
to silence the error. (The chart's former `crds.adoptExisting` confirmation
value was removed; see [#7299](#ferrum-mesh-chart-value-removals-7297-7299)
below.)

### Enabled mesh injector requires a webhook CA trust source (issue [#4433](https://github.com/ferrum-edge/ferrum-edge/issues/4433))

`injector.enabled=true` with empty `injector.caBundle` previously omitted
`clientConfig.caBundle` while keeping `failurePolicy: Fail`. Kubernetes could
not authenticate the webhook, so admission for the matched scope failed closed.
Helm now requires exactly one of `injector.caBundle` (base64 PEM) or
`injector.certManager.injectCaFrom` (`namespace/certificate-name`). The chart
never changes `failurePolicy` to `Ignore` to make a broken webhook render.

**Operator action:** set `injector.caBundle` or
`injector.certManager.injectCaFrom` before enabling the injector. `helm
template` / `helm upgrade` fail until one trust source is set.

### `preserve_host_header` now sets `:authority` on direct-H2 and gRPC backends (issue [#4410](https://github.com/ferrum-edge/ferrum-edge/issues/4410))

Ferrum's outbound direct-H2 and native-gRPC dispatch previously sent a hostname-only `Host` while Hyper derived `:authority` from the full backend URI including a non-default port. RFC 9113 §8.3.1 forbids that disagreement, so RFC-compliant HTTP/2 origins reset the stream and the client saw `502 backend_error` or gRPC `UNAVAILABLE`. Both fields now carry the same authority.

Closing that gap changes what a backend observes when `preserve_host_header: true` on the direct-H2 pool and native-gRPC Direct transport. Previously `Host` carried the client's authority while `:authority` carried the backend's; now both carry the client's — but only when that Host is a valid request authority (`split_request_authority`: no userinfo, no path, bracketed IPv6, non-empty). An invalid client Host is ignored and both fields keep the backend URI authority. Native-gRPC mesh-mTLS dispatch does not let `preserve_host_header` override a pinned `mesh.mtls_authority_host`: the mesh service host and port stay in both `Host` and `:authority`.

**Operator action:** on direct-H2 or native-gRPC Direct routes that set `preserve_host_header: true`, confirm the backend's virtual-host routing still selects the intended vhost now that `:authority` carries the client's Host. A client `Host` that is not a valid authority (userinfo, path, empty, unbracketed IPv6, opaque IP-literal) is ignored. Set `preserve_host_header: false` on those routes to keep the backend authority in both fields. Routes with `preserve_host_header` unset or false are unaffected, default-port backends (80 for `http`/`ws`, 443 for `https`/`wss`) still omit the port from both fields, and mesh-mTLS routes with a pinned service authority keep that authority.

### HTTP/1.1 requests without a Host header are rejected with 400 (issue [#4390](https://github.com/ferrum-edge/ferrum-edge/issues/4390))

RFC 9112 §3.2.2 requires a 400 when an HTTP/1.1 request lacks a Host field. Ferrum previously only rejected multiple Host fields, so a Host-less origin-form request skipped exact/wildcard host tiers and could fall through to a catch-all (empty `hosts`) route. `check_protocol_headers()` now rejects HTTP/1.1 when both the Host field and the URI authority are absent. HTTP/1.0 still does not require Host. Absolute-form request-targets that already carry an authority are accepted without a Host field. An empty Host value (`Host:` with no tokens) is treated as present-but-invalid and also returns 400 on HTTP/1.1. HTTP/2 and HTTP/3 are unchanged.

**Operator action:** any HTTP/1.1 client that omitted Host (non-conformant scanners, some raw sockets, misconfigured health probes) will start seeing `400` `{"error":"HTTP/1.1 request is missing a Host header"}` instead of being routed. Send a Host field, or use HTTP/1.0 / absolute-form if that is the intended protocol.

### Retired reqwest SVID generations honor the drain window (issue #4768)

Reqwest-backed pool entries now leave the pool when their retired SVID
generation's `FERRUM_MESH_SVID_ROTATION_DRAIN_SECONDS` window expires, just as
H2, gRPC and H3 entries do. Previously the reqwest key's configuration suffix
prevented the drain matcher from finding these entries, leaving them until
idle eviction. Current-generation and operator-supplied static identities are
retained. The default drain value of `0` still disables timed forced drains;
committed trust withdrawal continues to retire outgoing generations immediately.
New requests already used the current generation, so this correction concerns
prompt retirement of pooled clients rather than a change to request admission.

### EndpointSlice ports take precedence for direct endpoint routing (issue #4817)

For selectorless and headless Services that expand onto EndpointSlice addresses,
a matching slice port now takes precedence over the Service `targetPort`.
This includes `targetPort` defaulted by Kubernetes to the Service port and an
explicitly different numeric value: the served object cannot distinguish them.
Named Service ports match the slice port name; an unnamed Service port matches
only a sole unnamed slice port. If no matching slice port is available, the
numeric target remains the fallback. Named targets also match the Service port
name first; the prior target-name lookup remains a fallback for manual slices
that do not publish a matching Service port name. Without a targetPort, a
matching unnamed slice port also takes precedence over the Service port.
Selector-based ClusterIP routing still uses the Service DNS name and port.

**Operator action:** verify manually managed EndpointSlices carry the intended
backend port. Headless DNS fallback also uses a matching slice port, since its
DNS answers are endpoint addresses rather than a ClusterIP. See Kubernetes'
[EndpointSlice contract](https://kubernetes.io/docs/concepts/services-networking/endpoint-slices/).

### Unsupported Gateway API rule actions are rejected (issue #4816)

HTTPRoute and GRPCRoute translation now validates all rules before emitting any
route configuration. A known but unimplemented filter, including
`ResponseHeaderModifier`, `URLRewrite`, `RequestMirror` and `ExtensionRef`, or a
non-empty `backendRefs[].filters`, rejects the whole route with
`Accepted=False` / `IncompatibleFilters` and `Programmed=False`. Unknown filter
types and unimplemented rule fields (including `timeouts` and `retry`) report
`Accepted=False` / `UnsupportedValue`. Previously these declarations were
silently discarded while the route could report success.

**Operator action:** remove unsupported actions only if their absence is
acceptable, or use a supported Ferrum configuration surface that enforces the
required behavior. RequestHeaderModifier and HTTPRoute RequestRedirect remain
supported. A valid rule does not partially rescue an unsupported sibling in the
same route; independently valid routes continue to be programmed. Gateway API
response-header modification remains deferred; the earlier support claim in
this guide was incorrect. This remains a documented conformance gap, including
the GRPCRoute filter-type contract that lists response-header modification as Core.

**Update (issue [#5646](https://github.com/ferrum-edge/ferrum-edge/issues/5646)):**
rule-level `ResponseHeaderModifier` (HTTPRoute and GRPCRoute) and HTTPRoute
`URLRewrite` are now translated and enforced, and HTTPRoute `rules[].timeouts`
(`request`, `backendRequest`) and `rules[].retry` (experimental channel) are now
enforced. GRPCRoute `timeouts` and `retry`, `RequestMirror`, `ExtensionRef`,
`CORS`, `ExternalAuth` and backend-reference filters are still refused as
described above. An HTTPRoute that carried `retry` and was previously refused
is now accepted and retries the requests its rule matches. `backendRequest`
bounds each attempt until its full response has been received (a fresh budget
per retry attempt). **Any response that takes longer than that budget to
deliver is cut** — not only a trickled body, but also a large fast download, a
Server-Sent Events stream, a long poll, and a server-streaming gRPC call — so
size `backendRequest` for the longest complete response the rule must serve,
or omit it. The current admission contract, including the remaining refusals
and the HTTP/3 `request`- and `backendRequest`-timeout limitations, is
[`docs/gateway_api_conformance.md`](gateway_api_conformance.md).
Native HTTP/3 enforces these timeouts from 0.9.8; see
[Upgrading to 0.9.8](#upgrading-to-098).

### Route header transforms now compose with global transformers (issue [#4304](https://github.com/ferrum-edge/ferrum-edge/issues/4304))

Auto-emitted `istio-vs-req-xform-*` / `istio-vs-resp-xform-*` consumers no
longer shadow global `request_transformer` / `response_transformer` instances.
Global static rules now run first, followed by the matched route rules. This
changes existing Gateway API `HTTPRoute` deployments using
`RequestHeaderModifier`. Gateway API `ResponseHeaderModifier` was not yet
implemented at that point; it is now (issue
[#5646](https://github.com/ferrum-edge/ferrum-edge/issues/5646)) and follows the
same composition contract, as do the supported Istio VirtualService header
transforms.

**Operator action:** audit HTTPRoute-backed proxies that relied on the former
accidental suppression, then scope or remove global static transformer rules
that should not compose with those routes.

### `hmac_auth` v2 nonce / client rollout and DPoP replay protection (issues [#3834](https://github.com/ferrum-edge/ferrum-edge/issues/3834) / [#3837](https://github.com/ferrum-edge/ferrum-edge/issues/3837))

**Silent HMAC outage.** `hmac_auth` now defaults to **`ferrum-hmac-v2`**. Version 2 requires a client-generated `nonce` in the `Authorization: hmac …` parameters and binds it into the signing base:

```text
ferrum-hmac-v2\n{NAMESPACE}\n{USERNAME}\n{AUTHORITY}\n{METHOD}\n{PATH}\n{QUERY}\n{DATE}\n{DIGEST}\n{NONCE}
```

The profile version is the first field and the nonce is the last, so a v1 signature can never verify as v2. Every unmodified HMAC client starts getting `401` at cutover. The nonce must be base64url-unpadded or hex, carry at least 128 bits of entropy (22 base64url or 32 hex characters), and be at most 86 characters. A verbatim transport retry **is** a replay and is rejected with `401`; a client that needs safe retries sends a fresh nonce with a recomputed signature.

`hmac_auth` also requires an explicit **`replay_scope`** (`process` or `shared`) whenever the v2 profile is active. There is no default: a gateway cannot observe its own replica count. A missing `replay_scope` is refused at admission. `clock_skew_seconds` is bounded at **300**. The configuration root is a closed key set (`clock_skew_seconds`, `signing_profile`, `allow_unsafe_replayable_v1`, `replay_scope`, `replay_max_entries`, plus the shared Redis fields); a misspelled key is refused. `require_digest` stays removed; digests remain mandatory.

**Operator action (HMAC):** roll clients to send and sign a v2 nonce **before** cutover; add `"replay_scope": "process"` (single process) or `"replay_scope": "shared"` with `sync_mode: "redis"` and a `redis_url` (multi-replica, including a rolling deploy) to every `hmac_auth` config; lower any `clock_skew_seconds` above 300.

To defer the client change, select the legacy freshness-only profile with **both** `signing_profile: "ferrum-hmac-v1"` and `allow_unsafe_replayable_v1: true`. Plugin admission in `src/plugins/hmac_auth.rs` and [hmac_auth in plugins.md](plugins.md#hmac_auth) require that pair; `signing_profile` alone is refused. That profile accepts neither `replay_scope` nor a Redis backend, has no single-use guarantee (a captured valid request replays verbatim for the whole freshness window), **rejects** a `nonce` parameter rather than ignoring it, and increments `legacy_unsafe_profile_accepted`. Do not use it on non-idempotent routes.

**DPoP / `jwks_auth` as shipped.** Both admission controls claim each proof exactly once through one shared, fail-closed replay authority:

- Every `jwks_auth` provider with `require_dpop: true` needs an explicit `providers[].dpop_replay_scope` (`process` or `shared`) and a nonblank exact `issuer` (the replay realm). `dpop_replay_scope` is rejected when `require_dpop` is false.
- `dpop_jti_ttl_secs` and `dpop_jti_cache_max_entries` were **removed**. Retention is a fixed 601-second horizon; capacity is `providers[].dpop_replay_max_entries`. Configs that still carry the removed keys are rejected with the replacement named.
- Equivalent DPoP providers that share a replay domain must declare the same `dpop_replay_scope` and the same process-scope cap. A mixed process/shared pair is refused even when Redis is configured. Providers that share one exact issuer share one realm and must agree on `require_dpop` (a non-DPoP sibling is a bearer-only bypass).
- Any deployment running more than one gateway replica behind a load balancer — including a rolling deployment — must declare `shared` scope and provision Redis via `sync_mode: "redis"`. `process` scope in a multi-replica deployment means one replay per replica. There is no fallback between scopes: a shared-backend timeout, partition, authentication failure, capacity failure, proven-unsupported topology, or proven-unsafe Redis eviction policy (`allkeys-*` / `volatile-*`) refuses the protected request. Replay Redis clients accept a connection only when `INFO MEMORY` proves `maxmemory == 0` or `maxmemory_policy == noeviction`.
- Authenticated `/health` and `/status` fail readiness (`status: "unavailable"`) while a live policy's shared backend is unavailable, and publish a bounded `replay_authority` aggregate; recovery restores readiness with no restart. See [admin_api.md](admin_api.md).

**Operator action (DPoP):** add `dpop_replay_scope` to every `require_dpop` provider, declare a nonblank exact `issuer` on those providers, and drop `dpop_jti_ttl_secs` / `dpop_jti_cache_max_entries`.

### WAF custom `match_kind: literal` is now case-sensitive (issue [#3937](https://github.com/ferrum-edge/ferrum-edge/issues/3937))

`literal` was compiled with `(?i)` exactly like `contains`, so a rule spelled `pattern: EVIL-LITERAL` also blocked `evil-literal`, and there was no way to express a case-sensitive literal match. `literal` is now a case-sensitive Unicode substring; `contains` keeps the folded substring semantics and `equals` keeps the folded anchored match. A pre-existing `literal` rule that relied on the accidental folding **silently stops matching** other spellings — there is no config-load error.

**Operator action:** audit every custom `match_kind: literal` rule; change it to `contains` to keep the old folded substring behavior, or to `regex` with an explicit `(?i)` prefix for partial folding. Metacharacters stay escaped under both `literal` and `contains`. See the `match_kind` table in [waf.md](waf.md).

### Untrusted `X-Forwarded-For` is no longer forwarded to backends (issue [#4034](https://github.com/ferrum-edge/ferrum-edge/issues/4034))

With the default empty `FERRUM_TRUSTED_PROXIES`, Ferrum already ignored a client-supplied XFF chain for its own `client_ip` resolution, but the outbound request still carried that spoofable chain with the socket peer appended (`spoofed, peer`). Backends that trust the leftmost hop therefore saw an attacker-injected address. Outbound XFF now matches [client_ip_resolution.md](client_ip_resolution.md): an untrusted peer (including every peer when the trust list is empty) produces `peer` only; a trusted peer still has its inbound chain honored and appended to. The same drop applies to `X-Real-IP` on untrusted peers (Ferrum never regenerates that header). RFC 7239 `Forwarded` is unchanged: when `FERRUM_ADD_FORWARDED_HEADER=true` it is still regenerated from the resolved client IP; when false, pass-through remains the operator contract from issue #2952.

This changes what every backend observes, with no error surface.

**Operator action:** if a backend depended on seeing client-supplied XFF hops in front of an untrusted Ferrum, add the connecting peer to `FERRUM_TRUSTED_PROXIES` so Ferrum will honor and append that chain; otherwise configure the backend to trust only the rightmost hop (Ferrum's socket peer).

### Seven plugin constructors reject unknown config keys (issues [#4405](https://github.com/ferrum-edge/ferrum-edge/issues/4405) / [#4409](https://github.com/ferrum-edge/ferrum-edge/issues/4409))

A typo in a plugin's `config` object was previously admitted and silently ignored, so a misspelled key became a no-op that still passed `validate` with exit 0. Unknown keys are now rejected, matching `PluginConfig`'s `deny_unknown_fields` and the behavior `jwt_auth`, `cors`, `ai_federation`, and `ai_stream_router` already had.

`request_size_limiting`, `ws_message_size_limiting`, `a2a_gateway`, `ws_logging`, and `mcp_gateway` fail closed at construction, so file-mode `validate` exits 1. `http_logging` and `prometheus_metrics` keep their `OptionalFailOpen` policy: construction returns an error naming the unknown key, and `validate` / reload warn and omit that instance rather than failing the gateway — the same shape `stdout_logging` already had.

`mcp_gateway` additionally rejects `command`, `args`, and `stdio` at the root and inside `servers.*` with an HTTP-only diagnostic. The gateway speaks HTTP to MCP upstreams and never spawned a stdio child, so a Claude-Desktop-style `command` field was previously accepted and ignored. Diagnostics include a spelling suggestion when the typo is close to a valid key. See [plugins.md](plugins.md).

**Operator action:** run `ferrum-edge validate` before upgrading and fix any key it now names — typos such as `max_bytez`, `max_frame_bytez`, `endpont_url`, or `render_cache_ttl_secnds`. Replace any `servers.*.command` with an `upstream_url` using `http://` or `https://`.

### `POST /batch` rejects unknown top-level envelope keys (issue [#4042](https://github.com/ferrum-edge/ferrum-edge/issues/4042))

`POST /batch` is create-only (`consumers`, `upstreams`, `proxies`, `plugin_configs`). Sending `updates`, `deletes`, or `dry_run` previously returned `201` and created only the resource arrays while silently ignoring the other keys. Unknown envelope keys now return `400`. `GET /backup` metadata (`version`, `ferrum_version`, `exported_at`, `source`, `counts`) and the backup-only `api_specs` / `gateway_trust_bundles` sections remain accepted and ignored so a backup file is still a valid additive import. See [admin_api.md](admin_api.md) and [admin_backup_restore.md](admin_backup_restore.md).

**Operator action:** stop sending unimplemented mutation verbs on `/batch`; use per-resource PUT/DELETE or `POST /restore` for replacement.

### File/DP `POST /restore` returns `503` instead of `403` (issue [#4027](https://github.com/ferrum-edge/ferrum-edge/issues/4027))

Restore requires a database. File and data-plane mode now answer `{"error":"No database"}` with `503`, matching [admin_backup_restore.md](admin_backup_restore.md). Other file-mode writes still return `403` `{"error":"Admin API is in read-only mode"}`. Database mode with `FERRUM_ADMIN_READ_ONLY=true` still returns that `403` for restore.

**Operator action:** match file/DP restore unavailability on `503` / `No database`, not on the generic read-only `403`.

### `DELETE /consumers/{id}` returns 409 while `access_control.allowed_consumers` still names the username (issue [#4045](https://github.com/ferrum-edge/ferrum-edge/issues/4045))

The previous 204 left live plugin configs authorizing an identity that no longer exists. Ferrum now scans `access_control` plugin configs in the same namespace and refuses the delete with `{"error":"Consumer is referenced by one or more access_control plugin_configs and cannot be deleted"}`. Plugin configs are not rewritten. A consumer named only in `disallowed_consumers` can still be deleted. See [admin_api.md](admin_api.md).

**Operator action:** remove or edit the username in those plugin configs, then retry.

### DP last-known-good configuration has a bounded age (issue [#3726](https://github.com/ferrum-edge/ferrum-edge/issues/3726))

In `dp` mode, a data plane that has applied one CP snapshot keeps serving it while every control plane is unreachable. That window is now bounded by `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` (default **`3600`**). Age is measured on a **monotonic clock** from the last snapshot or delta that was validated and successfully applied; wall-clock or NTP steps cannot extend or shorten the window. Heartbeats, reconnect attempts, CP transport success, fenced or rejected snapshots, rejected deltas, and snapshots that fail to apply do **not** reset the age — only an applied snapshot does. The configured maximum is the boundary itself; nothing is added to it.

Staleness additionally requires the DP to have actually lost its authoritative CP source: an intentional primary-retry or TLS-rotation reconnect, and a successful failover to an alternate CP, leave the DP `reconnecting` and never latch, while a failed connect/subscribe attempt latches the moment the applied snapshot reaches the bound. At the bound, `/health` reports `ready: false` with `status: "unavailable"`. Under the default `FERRUM_DP_CONFIG_STALE_ACTION=fail_closed`, new HTTP/1.1, HTTP/2, HTTP/3, TCP, UDP-session, and DTLS-session admissions are refused while already-accepted connections, established sessions, and in-flight requests drain normally. `readiness_only` is the named compatibility mode that degrades readiness only and keeps admitting traffic.

`FERRUM_DP_CONFIG_MAX_STALE_SECONDS=0` restores the previous unbounded behavior as an explicit, deliberately unsafe production opt-in and logs a startup warning. Recovery requires a snapshot that passes every normal validation and freshness check **and applies successfully** — reconnecting alone does not restore readiness or admission. Authenticated `/health` adds a fixed-cardinality `dp_config` diagnostic (`cp_disconnected`, `snapshot_stale`, `snapshot_rejected`, `snapshot_apply_failed`, and related counters). See [cp_dp_mode.md](cp_dp_mode.md#bounded-last-known-good-configuration-age).

**Operator action:** set `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` and `FERRUM_DP_CONFIG_STALE_ACTION` before cutover so orchestrators and load balancers honor degraded readiness at the bound; do not rely on `0` except as a deliberate unsafe opt-in. After a CP outage, restore an authoritative CP and confirm an applied snapshot before steering new traffic back.

**`ferrum-gateway` chart users (issue [#4438](https://github.com/ferrum-edge/ferrum-edge/issues/4438)):** both variables are now first-class chart values — `dp.configMaxStaleSeconds` and `dp.configStaleAction` — and are therefore **reserved**. Setting `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` or `FERRUM_DP_CONFIG_STALE_ACTION` (or any `_VAULT` / `_AWS` / `_AZURE` / `_GCP` / `_FILE` suffixed form) through `env:` or `extraEnv:` now **fails template rendering** instead of being applied, so an existing DP install that configured the fence that way will not upgrade until the values move. Translate directly:

```yaml
# before (now rejected)
extraEnv:
  - name: FERRUM_DP_CONFIG_STALE_ACTION
    value: "readiness_only"

# after
dp:
  configStaleAction: readiness_only
```

Leave either value as `""` (the chart default) to omit the env entirely and take the binary defaults (`3600` / `fail_closed`). An explicit `dp.configMaxStaleSeconds: 0` still renders, and remains the deliberately unsafe opt-in described above.

### `a2a_gateway` `endpoint.grpc_services` default and declared Agent Card wire layouts (issue [#3297](https://github.com/ferrum-edge/ferrum-edge/issues/3297))

`endpoint.grpc_services` now defaults to the canonical A2A **0.3** service `a2a.v1.A2AService` (package `a2a.v1`, from `a2aproject/A2A` at tag `v0.3.0`) and A2A **1.0**'s `lf.a2a.v1.A2AService`. Every configured entry carries a declared Agent Card wire layout. The default 0.3 identity matches the card layout that default `endpoint.protocol_versions` (`0.3.0`) actually describes; retaining the 1.0 identity preserves method-policy enforcement for deployments that relied on the former default, while its schema prevents the 0.3 decoder from interpreting its renumbered card.

Entries may be plain service-name strings — a published A2A name resolves to the layout the specification gives it (`a2a.v1.A2AService` → `a2a-0.3`, `lf.a2a.v1.A2AService` → `a2a-1.0`) and any custom name resolves to `none` — or the explicit `{service, card_schema}` object form a custom deployment uses to declare which published layout its own service serves. Declaring a `card_schema` that contradicts a published A2A service name is rejected at admission. Detection, method policy, and `a2a.*` metadata are unchanged for every schema, but Agent Card protobuf rewriting is implemented only for `a2a-0.3` and fails closed with `agent_card_grpc_schema_unsupported` (`a2a-1.0`) or `agent_card_grpc_schema_undeclared` (`none`) before a byte of the reply is decoded — a 1.0 card is never interpreted with 0.3 field numbers.

**Operator action:** for deployments fronting A2A 1.0 or a custom gRPC service whose cards must pass through untouched, set `discovery.rewrite_agent_card_urls: false`, or declare an explicit `{service, card_schema}` pair that truthfully matches the service you publish (for example `card_schema: a2a-0.3` only when the backend actually serves the 0.3 card layout). Do not pair a published A2A service name with a contradicting `card_schema`. See [plugins.md](plugins.md#a2a_gateway).

### `FERRUM_TLS_OFFLOAD_THREADS` nonzero values fail startup (issue [#4294](https://github.com/ferrum-edge/ferrum-edge/issues/4294))

TLS handshake offload is not implemented. A nonzero `FERRUM_TLS_OFFLOAD_THREADS` was parsed, documented in five places, and then silently ignored, so operators who set it believed handshakes were being offloaded when nothing had changed. `EnvConfig::validate()` now rejects any value other than `0` before mode dispatch, which turns a previously accepted configuration into a refused start.

**Operator action:** leave `FERRUM_TLS_OFFLOAD_THREADS` unset, or set it to `0`. There is no configuration that enables offload; removing the variable is equivalent to the behaviour every prior release actually had.

### `FERRUM_GRPC_POOL_READY_WAIT_MS` removed (issue [#4427](https://github.com/ferrum-edge/ferrum-edge/issues/4427))

`FERRUM_GRPC_POOL_READY_WAIT_MS` was parsed, documented, and accepted by `run`/`validate`, but the gRPC pool selection path never read it. Ferrum uses an immediate `now_or_never` readiness probe when choosing among shard senders — there is no configurable wait, and reintroducing one would regress gRPC tail latency under burst concurrency.

**Operator action:** remove `FERRUM_GRPC_POOL_READY_WAIT_MS` from your configuration; it never had a runtime effect. There is no replacement knob.

### Malformed secret-fetch timeout and mesh DNS limits refuse to start (issues [#5699](https://github.com/ferrum-edge/ferrum-edge/issues/5699) / [#5700](https://github.com/ferrum-edge/ferrum-edge/issues/5700))

These settings used to fall back silently when their value could not be used:

- `FERRUM_SECRET_FETCH_TIMEOUT_SECONDS=0` was accepted and made every external secret fetch that waited on I/O time out at once. A malformed or negative value, such as `30s` or `-1`, silently became the 30-second default.
- `FERRUM_MESH_DNS_TTL_SECONDS`, `FERRUM_MESH_DNS_MAX_CONCURRENT_QUERIES` and `FERRUM_MESH_DNS_RESPONSE_CACHE_MAX_ENTRIES` used their defaults (60, 1024, 4096) when the value was malformed or overflowed. The two capacity settings also ignored `0`.

Each of these now fails `ferrum-edge run` and `ferrum-edge validate` with an error that names the variable and its accepted range. The value itself is not echoed. Accepted ranges are whole numbers from 1 to 600 seconds for the secret-fetch timeout, 0 to 86400 seconds for the mesh DNS TTL, 1 to 16384 for mesh DNS concurrency, and 1 to 262144 for the per-slice mesh DNS response cache. Unset variables keep their defaults.

The secret-fetch timeout is checked at startup secret resolution, which reads only the process environment. It is checked again when settings load, which also reads `ferrum.conf`, and on each later runtime fetch. A bad value in either place stops startup.

**Operator action:** run `ferrum-edge validate` with the production environment and `ferrum.conf` before upgrading. Correct any value it reports, or remove the variable to use its default.

### Load-balancer runtime-state library API (issue [#5693](https://github.com/ferrum-edge/ferrum-edge/issues/5693))

This only affects code that links the `ferrum-edge` library, such as custom plugins or embedding crates. Gateway configuration, the Admin API and metrics are unchanged, apart from the fix itself: least-connections counts and least-latency averages now survive service-discovery and upstream updates for targets that remain.

The public `LoadBalancer::active_connections`, `LoadBalancer::latency_ewma` and `LoadBalancer::latency_sample_count` `DashMap` fields are removed, along with `LoadBalancerCache::record_connection_start` / `record_connection_end`.

**Operator action:** none for gateway deployments. Library users read per-target state through `LoadBalancer::target_runtime_state(&target)` (`active_connections()`, `latency_ewma_us()`, `latency_sample_count()`), and count a connection with `LoadBalancer::lease_connection(&target)`, whose lease releases on drop, instead of pairing `record_connection_start` and `record_connection_end` by hand.

`LoadBalancer::record_connection_start` and `LoadBalancer::record_connection_end` remain, but they must now be strictly paired: every start needs exactly one end, on the same balancer, on every exit path. A rebuild no longer resets a leaked count, so a missed end keeps the target looking busier than it is to least-connections, and to the per-target connection metrics, until the target leaves the upstream.

## Build-Out Database Upgrade (PostgreSQL, MySQL, SQLite, MongoDB)

Use this procedure for every database created by a 0.x release, including the
upgrade to 1.0.0: the 1.0.0 `V001` identity differs from every identity a 0.x
release recorded. It moves **logical configuration** (not raw SQL rows) through
the Admin API backup format documented in
[admin_backup_restore.md](admin_backup_restore.md).

A namespace-complete export includes, per authenticated namespace:

| Resource | In `GET /backup` | Restored by `POST /restore` |
|----------|------------------|-----------------------------|
| Proxies (with plugin associations) | `proxies` | yes |
| Consumers (credentials unredacted) | `consumers` | yes |
| Plugin configs | `plugin_configs` | yes |
| Upstreams | `upstreams` | yes |
| API specs (compressed documents + ownership metadata) | `api_specs` | yes |
| Gateway trust bundles | `gateway_trust_bundles` (full export only) | yes |

Partial `?resources=` exports are **not** sufficient for a rebuild;
use an unfiltered `GET /backup` per namespace. Multi-tenant deployments repeat
the export/import pair for every namespace (set `X-Ferrum-Namespace` on both
calls). Backup files contain live secrets — store them like database dumps.

Two things are **not** carried by the export, and the steps below handle them:

- **The namespace registry.** A backup never contains the namespace registry
  row (its `description` and timestamps), and restore never creates one
  ([details](admin_backup_restore.md#the-namespace-registry-row-is-part-of-a-full-backup)).
  Record each registered namespace and description with `GET /namespaces` and
  `GET /namespaces/{name}` before exporting, and recreate them on the fresh
  database with `POST /namespaces` (or `PUT /namespaces/{name}` for one that
  already exists there, such as the default `ferrum` namespace). Registry
  timestamps are assigned anew, and a registered namespace that holds no
  resources exists on the new database only if you recreate it.
- **Writes after the export.** Anything written to the old database after a
  namespace's final export is lost at cutover, and comparing counts does not
  detect an in-place edit. Exports taken while writes continue are rehearsal
  only: before the final export, **freeze configuration writes** (stop every
  Admin API writer, including people, automation and API-spec pipelines), then
  repeat the export, validation and restore under the freeze and keep it in
  place through cutover.

### Step-by-Step (all SQL backends and MongoDB)

#### 1. Export a namespace-complete logical backup

With the **current** binary still serving production and configuration
writes frozen (see above; an export taken without the freeze is a rehearsal),
capture one full backup per namespace from the Admin API (database mode or CP).
Do **not** delete or mutate the production database; it becomes the rollback
artifact.

```bash
TOKEN="your-jwt-token"
NS="production"   # omit the header when using the default namespace
curl -s -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: $NS" \
  http://localhost:9000/backup > "ferrum-backup-${NS}.json"

# Record counts now — no secrets in this object
jq '.counts' "ferrum-backup-${NS}.json"
```

The `counts` object reports `proxies`, `consumers`, `plugin_configs`,
`upstreams`, `api_specs`, and `gateway_trust_bundles`. Confirm, per namespace,
before continuing:

- the export request succeeded and the payload's `source` is `"database"`, not
  `"cached"` — after an authoritative config-load failure the gateway can serve
  a labeled cached fallback that omits `api_specs` and
  `gateway_trust_bundles` entirely;
- the `api_specs` and `gateway_trust_bundles` sections are present, not just
  non-zero `counts`;
- every resource class you expect is non-zero (or intentionally empty), and the
  counts match the source database's independently observed resource counts.

#### 2. Provision a fresh database from the current baseline

Create an **empty** database (or MongoDB database name) that has never run
Ferrum Edge. Point only a staging process at it while validating.

```bash
# PostgreSQL
createdb -h db-host -U ferrum ferrum_db_new

# MySQL
mysql -h db-host -u ferrum -p -e "CREATE DATABASE ferrum_db_new"

# SQLite
rm -f /path/to/ferrum_staging.db   # or use a new path

# MongoDB — use a new database name (for example ferrum_new)
```

Initialize the current binary's `V001` baseline on the empty store. On SQL
backends this creates `_ferrum_migrations` and applies the baseline schema; on
MongoDB it creates indexes from the canonical plan.

```bash
FERRUM_MODE=migrate \
  FERRUM_MIGRATE_ACTION=up \
  FERRUM_DB_TYPE=postgres \
  FERRUM_DB_URL=postgres://ferrum:pass@db-host/ferrum_db_new \
  ./ferrum-edge-new run
```

For MongoDB, set `FERRUM_DB_TYPE=mongodb`, `FERRUM_DB_URL`, and
`FERRUM_MONGO_DATABASE`. If this step fails with a migration history integrity
error, the target is not empty or not fresh — provision a new database name and
retry. Do not attempt to "migrate" the production database in place.

#### 3. Import, validate on staging ports, then cut over

Start the new binary against the **fresh** database on non-production ports,
import each backup, and exercise the gateway before switching production
`FERRUM_DB_URL`.

```bash
FERRUM_MODE=database \
  FERRUM_DB_TYPE=postgres \
  FERRUM_DB_URL=postgres://ferrum:pass@db-host/ferrum_db_new \
  FERRUM_PROXY_HTTP_PORT=8100 \
  FERRUM_PROXY_HTTPS_PORT=8543 \
  FERRUM_ADMIN_HTTP_PORT=9100 \
  FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  ./ferrum-edge-new run
```

```bash
# Import (destructive within the namespace — runs against the staging DB only)
curl -s -X POST "http://localhost:9100/restore?confirm=true" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Ferrum-Namespace: $NS" \
  -H "Content-Type: application/json" \
  -d @"ferrum-backup-${NS}.json" | jq .
```

Verify import **without logging secrets**:

- Compare `jq '.counts'` on the backup file to the `restored` object in the
  restore response (`proxies`, `consumers`, `plugin_configs`, `upstreams`,
  `api_specs`, `gateway_trust_bundles`).
- Optionally cross-check list totals (pagination only, no credential bodies):
  `curl -s -H "Authorization: Bearer $TOKEN" -H "X-Ferrum-Namespace: $NS" \
  'http://localhost:9100/proxies?limit=1' | jq '.pagination.total'` (repeat for
  `/consumers`, `/plugins/config`, `/upstreams`, and `GET /api-specs` as
  needed).
- Run `ferrum-edge validate` with the same env contract when validating file
  overlays or sidecar config.
- **Health**: `curl http://localhost:9100/health` — confirm `status: ok` and
  `ready: true`.
- **Proxy traffic**: send test requests through port 8100.
- **Logs**: check for warnings or errors at `FERRUM_LOG_LEVEL=info`.

Repeat export/import for every namespace, and recreate the recorded namespace
registry entries on the fresh database. When staging validation passes, and
with the write freeze still in place, stop the production binary, point `FERRUM_DB_URL` at the validated fresh database (or
swap connection strings / DNS), and start the new binary on production ports.
Leave the **old database files or instance unchanged** — do not drop them until
rollback is no longer required.

#### 4. Rollback path

If issues arise after cutover:

1. **Stop** the new binary.
2. **Repoint** the old binary at the **original, untouched production database**
   (the one you exported from in step 1). Do not point the old binary at
   `ferrum_db_new` / the fresh MongoDB database — its `V001` checksum and rows
   belong to the new baseline only.
3. **Restart** the old binary against the old database.

The old binary + old database is a consistent pair. The backup JSON from step 1
is a secondary recovery copy if the old database were damaged independently.
Configuration written through the new binary after cutover is not carried back
to the old database.

> **Unsupported for a 0.x database:** running `FERRUM_MODE=migrate` against the
> production database to apply "pending" core schema changes, relying on startup
> to convert an existing 0.x `V001` row, or swapping only the binary while
> keeping the same database.

---

## Database Mode (`FERRUM_MODE=database`)

Database-mode upgrades from a 0.x release, including the upgrade to 1.0.0, follow
[Build-Out Database Upgrade](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)
above. The subsections below are **staging validation checks** to run on the
fresh database after import and before production cutover.

### Protocol Hardening Checks

Recent proxy-boundary hardening intentionally rejects several malformed request
forms that older builds could tolerate:

- `Content-Length` lists with empty elements, such as `42,`, `,42`, or `4,,2`
- HTTP/2 or HTTP/3 `TE` lists with empty elements or values other than `trailers`
- HTTP/2 or HTTP/3 requests whose `Host` header disagrees with `:authority`
- unbracketed IPv6 literals in `Host` or `:authority`; use `[2001:db8::1]` form
- TLS or DTLS clients that do not complete the frontend handshake within `FERRUM_FRONTEND_TLS_HANDSHAKE_TIMEOUT_SECONDS` (default 10s)
- HTTP/1.1-or-HTTP/2 clients that complete TCP accept (or the frontend TLS handshake) and then never deliver a request head within `FERRUM_HTTP_HEADER_READ_TIMEOUT_SECONDS` (default 10s). This covers the version sniff and an HTTP/2 SETTINGS/header exchange that never reaches the service. Idle HTTP/2 keep-alive *after* the first request is unchanged.

During staged validation, scan access/error logs for unexpected 400s or frontend
TLS/DTLS handshake timeout warnings. Legacy clients that emit these malformed
headers should be fixed rather than allowlisted, since the stricter behavior
prevents request-smuggling and authority-confusion parser differentials.

The per-proxy `backend_connect_timeout_ms` budget also now covers the full
backend connection setup pipeline for direct TLS/H2/gRPC/H3 paths, including
TLS and HTTP/2 or HTTP/3 handshakes. Operators who previously sized this field
assuming it applied only to the TCP SYN phase should validate cold-connection
latency during rollout.

### TCP Connection Throttle Validation Hardening

Upgrades now fail closed when persisted `tcp_connection_throttle` configuration
would claim protection that the runtime cannot provide or contains an invalid
plugin shape. In particular, config load is rejected when:

- an enabled global throttle has a nonempty effective target set containing
  only HTTP-family, UDP, or DTLS proxies (a mixed target set remains valid when
  it includes at least one TCP/TCP+TLS proxy)
- a proxy- or proxy-group-scoped throttle is attached to a non-TCP protocol
- the plugin `config` contains fields other than `max_connections_per_key` and
  `cleanup_interval_seconds`
- `cleanup_interval_seconds` exceeds 86400 seconds

This is intentional fail-closed behavior; the upgrade does not ignore unknown
fields or preserve unsupported attachments through a compatibility shim.
Database, control-plane, and data-plane publication rejects invalid attachment
graphs, and a DP keeps its last accepted snapshot. Runtime plugin-cache staging
also rejects the invalid plugin shape or cleanup interval. File-mode startup or
reload likewise rejects the invalid file.

Before cutover, inspect every enabled `tcp_connection_throttle` in the cloned
database or staging config. Remove misspelled/obsolete fields, set the cleanup
interval to `0..=86400`, and either attach scoped policies only to TCP/TCP+TLS
proxies or add a supported TCP target for an enabled global policy. If the new
binary cannot accept the initial database snapshot, repair the row through the
old version's Admin API (preferably against the cloned database first), then
restart validation. For file mode, edit the YAML/JSON copy and run the staged
validation step again. Do not bypass the check by adding placeholder HTTP/UDP
targets; disable or remove a policy that has no TCP listener to protect.

### `kafka_logging` Fails Closed Under a Restrictive Egress Policy

`kafka_logging` is now refused at config admission whenever the backend egress
policy is able to deny any address — which includes the **default** posture
(`FERRUM_BACKEND_ALLOW_IPS=both` plus the dangerous-range baseline) — unless
the node operator attests the cluster's brokers with
`FERRUM_KAFKA_ALLOWED_BROKERS`. librdkafka
resolves bootstrap hostnames itself and dials brokers advertised by cluster
metadata, and the pinned `rdkafka 0.39` exposes no connect/resolve callback, so
Ferrum cannot screen the addresses it actually connects to. The gateway refuses
the configuration rather than leaving an unenforced egress path.

Symptoms on upgrade: file mode fails startup; database/CP admin writes return
400; a data plane refuses the update and keeps its last accepted generation
(`kafka_logging` is `KeepLastKnownGood`).

Before cutover, inventory every enabled `kafka_logging` plugin row and choose
one of:

- **Recommended.** Move log shipping to a sink that dials through Ferrum's
  policy-aware path (`http_logging`, `tcp_logging`, `ws_logging`,
  `loki_logging`) and bridge to Kafka outside the gateway.
- Remove or disable the `kafka_logging` rows.
- List every broker the cluster advertises in `FERRUM_KAFKA_ALLOWED_BROKERS` on
  every node that admits or runs the plugin, which keeps the backend egress
  policy on (see [`kafka_logging` and restrictive egress
  policies](configuration.md#kafka_logging-and-restrictive-egress-policies)).
- Accept an unrestricted backend egress policy for the whole gateway
  (`FERRUM_BACKEND_ALLOW_IPS=both`, no `FERRUM_BACKEND_DENY_CIDRS`,
  `FERRUM_BACKEND_BLOCK_DANGEROUS_RANGES=false`). This weakens every other
  outbound path — proxy backends, service discovery, and all other plugin
  endpoints — and the gateway logs an unrestricted-egress warning at startup.

Separately, `broker_list` is now parsed with librdkafka's exact
`[proto://]host[:port]` grammar. Two shapes that were previously accepted are
now rejected even under a fully-open policy: an unsupported or malformed
protocol prefix, and a protocol prefix that disagrees with `security_protocol`
(librdkafka would have discarded that entry and stopped parsing the rest of the
list, silently shrinking the broker set).

### Ambient Proxy Environment Is Ignored by Plugin Clients

Plugin outbound HTTP no longer honours `HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY`, or `NO_PROXY` inherited from the process environment. Deployments
that relied on an ambient proxy to reach a log sink, AI provider, JWKS/OIDC
endpoint, webhook, or ClickHouse chargeback sink must point the plugin's
configured endpoint directly at the reachable destination instead.

### Body Validator Enforcement Hardening

`body_validator` now enforces the policy it advertises, which makes several
previously-accepted configurations fail closed. Because the plugin is
fail-closed, a rejected configuration keeps the last known-good generation:
database and control-plane publication rejects the row, a DP keeps its last
accepted snapshot, and file-mode startup or reload rejects the file. Audit every
`body_validator` config in the cloned database or staging config before cutover.

Configuration is now rejected when:

- an unknown top-level key is present (previously ignored), or a
  `protobuf_method_messages` entry contains any key other than `request` /
  `response`. Typos such as `response_json_scheam` or `respones` used to be
  silently dropped while the remaining valid rule kept admission succeeding.
- `json_schema` / `response_json_schema` is not a valid JSON Schema under the
  configured draft. Schemas are now compiled with the `jsonschema` crate at
  plugin construction instead of being interpreted by a partial evaluator, so
  malformed keyword shapes, invalid type names (`"type": "objcet"`), and invalid
  `pattern` regexes are configuration errors rather than no-ops.
- an actual schema position uses a non-local `$ref`/`$dynamicRef` (anything not
  starting with `#`), a non-fragment `$id` / `id`, a `$vocabulary` declaration,
  or a `$schema` naming a draft other than the configured one. Property and
  definition names with those spellings, and literal objects under `enum`,
  `const`, `default`, or `examples`, are not schema keywords unless a supported
  local URI-fragment JSON Pointer actually targets that object. Pointer targets
  are audited with percent-decoding and JSON Pointer escaping before compile,
  including targets under otherwise literal/unknown containers. No external
  reference is ever fetched: the dependency is built without HTTP or file
  retrievers.
- the complete supplied schema value nests deeper than 32 levels or contains
  more than 20000 JSON nodes. Literal and annotation data counts toward both
  budgets.
- `json_schema_draft` (new, default `draft2020-12`, also accepts `draft7`) has
  any other value. Draft-4 spellings such as a boolean `exclusiveMinimum` are
  rejected; convert them to the numeric draft-7/2020-12 form.

Runtime behavior also tightens:

- Standard keywords the old evaluator ignored are now enforced. `$ref`/`$defs`,
  array `type` unions, conditionals, and dependent keywords all take effect, so
  traffic a schema was always meant to reject now actually gets rejected.
  Draft 7 treats `definitions` as its ordinary definition container; `$defs`
  remains an unknown/literal value there unless a local pointer explicitly
  targets it. Draft 2020-12 follows both `$defs` and the validator library's
  compatible `definitions` map. `$dynamicRef` has reference semantics under
  Draft 2020-12 and remains an unknown, inert keyword under Draft 7.
- XML bodies are parsed by a real XML parser instead of a tag-balancing scan.
  Documents with multiple roots, text outside the root, invalid element or
  attribute names, unquoted or duplicated attributes, undeclared entity
  references, invalid characters, or non-XML Unicode whitespace outside the
  document are now rejected. The original body is parsed without trimming;
  legal XML space (`SP`, `TAB`, `CR`, `LF`) around the root remains accepted.
  `required_xml_elements` matches parsed element names: a bare name matches that
  local name in any namespace, `{uri}local` requires both, and `{}local`
  requires no namespace. A configured entry that previously relied on a raw
  `prefix:local` source match must be rewritten as `local` or `{uri}local`.
- External XML identifiers (`SYSTEM` / `PUBLIC`) on the DOCTYPE external subset
  or an entity declaration are always rejected. Internal DTD subsets remain
  supported under the entity count/nesting policy.
- Decoded gRPC protobuf messages must satisfy proto2 required-field
  initialization, recursively through present nested, repeated, map, and
  extension message values. proto3 descriptors are unaffected. Clients that
  relied on sending an uninitialized proto2 message must be fixed before
  upgrade.

### Retained-Response Replay Partition (breaking)

`response_caching`, `request_deduplication`, and `ai_semantic_cache` now share
one fail-closed replay-partition contract
(`plugins::utils::replay_partition`). Plan for four operational changes:

- **All three caches start cold after upgrade.** Key derivation changed in every
  plugin, so entries and idempotency records written by an earlier build are
  unreachable. That is deliberate: anything keyed under the weaker partition
  must not be replayable. Expect a transient origin-load spike proportional to
  your cache hit rate, and expect idempotency keys that were mid-flight across
  the upgrade to be re-executable exactly once.
- **`response_caching` accepts only bodyless retrieval methods.** A
  `cacheable_methods` list containing `POST`, `PUT`, `PATCH`, `DELETE`, or any
  other body-bearing method now fails admission in database, control-plane,
  data-plane, and file modes. Audit every enabled `response_caching` plugin row
  before cutover and reduce the list to `GET` / `HEAD`. At runtime, any request
  that declares a body (`Transfer-Encoding`, or a non-zero/unparsable
  `Content-Length`) bypasses lookup and storage.
- **Every caller is partitioned by canonical peer address.** The origin
  observes it through Ferrum's regenerated `X-Forwarded-For`, for authenticated
  callers as much as anonymous ones. The new `anonymous_caller_scope` option
  (default `caller_address`) lets you attest that a route's origin does not vary
  by caller address and restore the previous sharing with
  `anonymous_caller_scope: "shared"` — but that attestation covers **anonymous**
  callers only; authenticated callers always bind their address, and there is no
  opt-out. A caller whose canonical address cannot be derived bypasses the cache
  (and is not deduplicated).
- **`request_deduplication` moved from priority `2750` to `3010`.** It now runs
  after route dispatch and request-transformer header/query rules, so its
  logical key binds the effective destination and its fingerprint binds the
  outbound headers/query. It remains before terminate-mode
  `serverless_function`, preserving ownership before that external operation.
  Audit compositions and priority overrides: every same-protocol header/query
  mutator at or after deduplication is rejected. A deferred request-body
  transformer is also rejected because `before_proxy` cannot witness its final
  wire bytes; the exception is a transformer that proves its final output is
  exactly the body already produced by pre-`before_proxy` normalization. A
  plugin that still changes headers later remains incompatible even when its
  body normalization is observable. `mcp_gateway` remains incompatible because
  its skipped response rewrite depends on mutable live discovery state.
- **`ai_semantic_cache` lookup moved to the final-request-body stage, priority
  `2996` → `4057`.** Lookup previously ran in `before_proxy`, ahead of
  `request_transformer` (3000) and every `transform_request_body` hook, so the
  headers, query, and prompt bytes it keyed were *pre-transform* — not what the
  provider would receive — and a hit could bypass a fail-closed final-body
  validator. It now runs in `on_final_request_body_with_context`, after
  `ai_prompt_compressor` (4055) enforces its staged marker-sanitization
  rejection and before `ai_federation` (4060) performs provider I/O. Practical
  consequences:
  - keys change; every previously retained entry is unreachable (intended
    fail-closed outcome);
  - a request whose headers, query, or body a transform rewrites now keys on the
    rewritten form, so deployments running `request_transformer`,
    `compression` request decode, or `ai_prompt_compressor` alongside the cache
    will see a one-time key change and possibly a different hit distribution;
  - a `before_proxy` short-circuit that previously lost to a cache hit
    (`serverless_function` 3025, `response_mock` 3030) now wins, because it runs
    first;
  - a priority override that places an `ai_semantic_cache` instance at or before
    a co-located `ai_prompt_compressor` re-opens the bypass and should not be
    used.
- **`ai_semantic_cache` keys bind more of the request.** They now use the shared
  destination contract (which includes the proxy **namespace**, previously
  omitted) plus a backend-visible request-context digest covering the original
  client authority, the effective outbound query, and every non-credential
  request header. Deployments that varied only by header or query parameter and
  were previously sharing one completion will now miss. Only transport/hop-by-hop
  framing fields Ferrum provably regenerates for the backend hop are excluded;
  `Host`/authority is bound as its own field.
- **`response_caching` now binds the complete request context too.** The
  backend-effective query and every origin-visible request header are mandatory
  base-key dimensions, even when the origin omits a header from `Vary`.
  `cache_key_include_query: false` remains accepted only to rotate/partition
  legacy keyspaces; it no longer allows responses to be shared across
  origin-visible query values. The only header exemptions are operations this
  cache actually implements: `If-None-Match` / `If-Modified-Since`, zero-length
  `Content-Length`, and a pure bare, argument-free `no-cache` / `no-store`
  refresh while `respect_no_cache` is enabled. `Range`, unsupported
  preconditions, `Pragma`, mixed/arbitrary/argument-bearing request
  `Cache-Control`, and all request `Cache-Control` when `respect_no_cache` is
  disabled remain bound. The complete `Vary` tuple (backend-nominated
  dimensions, `vary_by_headers`, and mandatory credential/session auto-Vary)
  is an additional digest. Header/query priority overrides that run at or after
  `response_caching` and deferred request-body transformers now fail
  configuration admission. Expect a one-time key rotation and more conservative
  misses for requests whose headers previously shared one Vary-only partition.
  `Authorization`, `Proxy-Authorization`, and `Cookie` are mandatory Vary
  dimensions even when absent, so anonymous cache HITs now include those names
  in `Vary`; present values remain hashed.
  Authorization storage admission also checks both the pristine inbound and
  live backend-visible header views, so a transformer that removes or adds the
  field cannot bypass the origin shared-cache opt-in requirement.
- **GET/HEAD cache lookup now requires an observed empty upload.** Ferrum drains
  the complete H1/H2/H3 request body before cache lookup and bypasses when it is
  non-empty or cannot be proven empty. This closes H2/H3 GET-with-DATA replay
  even when no `Content-Length` is present. Expect those requests to reach the
  origin instead of receiving or populating a cached response.
- **Tracing and correlation request headers are now retained-cache key
  dimensions.** `traceparent`, `tracestate`, `b3`, `X-B3-*`, `X-Request-Id`,
  `X-Correlation-Id` and similar headers reach the origin, so they are bound
  like any other backend-visible header (they were previously excluded). A
  client that varies its trace header per request will now miss per request; `response_caching` now binds the same origin-visible fields directly
  in its base partition even when the origin does not nominate them in `Vary`.
  **Plan for this before enabling either retained cache alongside request
  tracing.** `otel_tracing` injects a `traceparent` carrying a freshly generated
  span ID into the backend-visible header map on *every* request (in both
  `trace_context_trust` modes, whenever `generate_trace_id` is `true`), and
  `correlation_id` injects a generated identifier whenever the client supplied
  none. Either one makes the response-cache base key and the semantic cache's
  exact/scope keys unique per request, so neither cache can hit; the semantic
  cache also pays for an embedding call and a store on every miss.
  `trace_context_trust: untrusted` does **not**
  help: it generates a fresh root rather than normalizing to a shared value. To
  keep either cache effective, run the cached route on a proxy that does not
  inject a per-request identifier (`otel_tracing` with
  `generate_trace_id: false` and no
  trusted inbound parent, or no `correlation_id` instance), or remove the
  identifier from the backend-visible view with a `request_transformer` header
  rule at priority `3000` — which also removes it from what the provider
  receives, so downstream propagation is lost. Response-header replay
  sanitation still strips trace identifiers from a retained response; that
  contract is unchanged.
- **`scope_by_consumer: false` and `cache_key_include_consumer` no longer
  disable caller isolation.** Every key now binds an authorization-context
  fingerprint (mechanism, identity, consumer, peer SPIFFE identity, and digests
  of the credentials presented), so two credentials that render as one display
  subject with different scopes never share a retained result. The credential
  registry includes configured custom header locations for `key_auth`,
  `jwt_auth`, `jwks_auth`, and `oauth2_introspection`; credential-bearing query
  parameters are privately digested before authentication or transformer
  stripping, even when `response_caching.cache_key_include_query` is `false`.
  Routes that intentionally shared entries across distinct credentials will see
  a lower hit rate; there is no opt-out, because that sharing was the
  vulnerability.

### Response Cache Shared-Storage Hardening

`response_caching` now applies RFC 9111 shared-cache rules that earlier
versions only applied partially. Three behaviors change:

- **Authorized requests need an explicit opt-in.** A request carrying an
  `Authorization` header is treated as authorized even when Ferrum itself
  performs no authentication (the common "forward the bearer token to a backend
  that validates it" topology). Such responses are stored only when the origin
  sends `Cache-Control: public`, `must-revalidate`, or `s-maxage`.
  `cache_key_include_consumer` no longer overrides this origin policy; it only
  changes cache-key partitioning. Deployments that relied on caching
  backend-authenticated responses under a plain `max-age` will see those routes
  go to the origin every time. Restore caching by adding an appropriate origin
  directive so backend revocation and scope changes remain authoritative.
- **Qualified `private` / `no-cache` field lists are enforced.** Fields named by
  `private="x-account"` / `no-cache="x-secret"` are dropped from the stored
  entry, and a malformed qualified argument (unquoted, unterminated, empty, or
  not a valid field name) refuses the whole response. Origins that emit such
  headers will see those routes become uncacheable until the header is
  well-formed.
- **`cacheable_status_codes` no longer accepts `1xx`, `206`, or `304`.** Config
  load fails closed on those values in database, control-plane, data-plane, and
  file modes. Before cutover, inspect every enabled `response_caching` plugin
  row and remove them; a `206` or `304` entry could previously be replayed to
  later unconditional requests as a truncated or empty representation. A `2xx`
  response carrying `Content-Range` is now refused at store time as well.

### Chargeback Scrape Authentication

`GET /charges` now requires an admin JWT. Update Prometheus or external billing
collectors that scrape this endpoint to send `Authorization: Bearer <token>`
(for example, Prometheus `bearer_token_file`) before upgrading. Observability
endpoints are also tiered by default now: `/metrics` returns `401` unless the
caller presents an admin JWT, a matching `FERRUM_METRICS_BEARER_TOKEN`, or a
source IP in `FERRUM_METRICS_ALLOWED_CIDRS`; `/health`, `/status`, and
`/overload` return only a coarse status/level summary unauthenticated and full
diagnostics only to an authenticated caller; `/live` stays unauthenticated and
minimal. Update any collector that scrapes `/metrics` (or that relies on full
`/health` / `/status` / `/overload` detail) to authenticate before upgrading.

---

## Control Plane / Data Plane Mode (`FERRUM_MODE=cp` / `dp`)

CP/DP upgrades from a 0.x release use the same
[database rebuild](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)
for the CP datastore, with the added consideration of rolling out DP nodes. The
key property that makes this safe: **DPs cache their config in memory and
continue serving traffic while the CP is temporarily unavailable** — up to
`FERRUM_DP_CONFIG_MAX_STALE_SECONDS` (default `3600`), after which the default
`fail_closed` action refuses new traffic (see
[bounded last-known-good age](cp_dp_mode.md#bounded-last-known-good-configuration-age)).
Keep each CP outage well inside that window.

### Helm Chart Runtime Defaults

The `charts/ferrum-mesh` chart no longer enables CP, injector, or CA runtime
Deployments by default. A default install is scaffolding-only until you opt into
the desired component. This prevents a fresh default Helm install from rendering
a CP pod that immediately fails startup because `FERRUM_DB_TYPE`,
`FERRUM_DB_URL`, `FERRUM_ADMIN_JWT_SECRET`, and
`FERRUM_CP_DP_GRPC_JWT_SECRET` are absent.

Before upgrading an existing Helm install that relied on the old defaults, set
the component switches and move reserved CP settings into the new structured
values:

```yaml
controlPlane:
  enabled: true
  database:
    type: postgres
    existingSecret:
      name: ferrum-mesh-production-db
      urlKey: url
  credentials:
    adminJwtSecret:
      existingSecret:
        name: ferrum-mesh-production-credentials
        key: admin-jwt-secret
    cpDpGrpcJwtSecret:
      existingSecret:
        name: ferrum-mesh-production-credentials
        key: cp-dp-grpc-jwt-secret
```

Do not keep `FERRUM_DB_TYPE`, `FERRUM_DB_URL`, `FERRUM_ADMIN_JWT_SECRET`, or
`FERRUM_CP_DP_GRPC_JWT_SECRET` under `controlPlane.env`; Helm validation now
rejects those reserved entries with a template-time error.

### CP/DP Trust-Bundle Path Coherence (Breaking)

CP startup and trust-bundle reload now require every `secret_path` or
`public_key_path` to belong to the same pinned Kubernetes projected-volume
generation as `FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH`. A reference outside that
generation—including an ordinary file next to the projected entries—must carry
the exact lowercase SHA-256 of its bytes in `material_sha256`. An existing CP
whose path-backed references do not meet either condition will fail startup
rather than independently re-resolving material from a potentially different
generation.

Before upgrading, either move the document and all referenced files into one
projected volume or bind each external reference in the document. For example:

```bash
digest=$(sha256sum /etc/ferrum/trust/tenant-a.pub | cut -d' ' -f1)
jq --arg d "$digest" '.keys[0].material_sha256 = $d' \
  /etc/ferrum/cp-dp-trust.json > /etc/ferrum/cp-dp-trust.json.new
mv /etc/ferrum/cp-dp-trust.json.new /etc/ferrum/cp-dp-trust.json
```

Repeat that binding for every external path before starting the new CP. Inline
`secret`, `secret_env`, and `public_key_pem` sources must not declare
`material_sha256`; they are already read atomically with their source. Each
path-backed file and their aggregate material in one candidate are limited to 1
MiB, so split oversized trust inventories across control planes before the
upgrade.

### Build Identity Gate

**CP and DP must run the same build.** The ConfigSync wire contract (the protobuf messages and the JSON config bodies they carry) is only guaranteed between identical builds; there is no mixed-version compatibility layer, including between patch versions.

CP and DP enforce this with a ConfigSync **build identity**, `<crate version>+configsync.r<revision>` (for example `0.9.8+configsync.r1`). The revision is the `CONFIG_SYNC_PROTOCOL_REVISION` constant in `src/grpc/configsync_lifecycle.rs`. Builds do not embed a git commit, so two builds that share a crate version are told apart only by the revision: it is bumped on every change to the ConfigSync messages, frame semantics, or snapshot/delta JSON contract, even when the crate version stays the same.

- The DP sends its identity on `SubscribeRequest` / `FullConfigRequest` (`config_sync_build`). The CP compares it with its own and refuses any difference — a different crate version (patch, prerelease, and build metadata included), a different revision, or a missing identity — with `FAILED_PRECONDITION` before any config is streamed.
- The CP stamps its identity on every `ConfigUpdate`, heartbeats included, and on `FullConfigResponse`. The DP terminates the stream on any frame from another build without applying it.

| CP build | DP build | Result |
|----------|----------|--------|
| `0.9.8+configsync.r1` | `0.9.8+configsync.r1` | Allowed |
| `0.9.8+configsync.r1` | `0.9.8+configsync.r2` | **Rejected** — same crate version, different build |
| `0.9.8+configsync.r1` | `0.9.9+configsync.r1` | **Rejected** — different crate version |
| `0.9.8+configsync.r1` | (none) | **Rejected** — the DP build predates the field |

What happens on rejection:
- The **CP** returns a gRPC `FAILED_PRECONDITION` status starting with `ConfigSync build mismatch` that names both build identities, and records a failed tenant-subscription audit event.
- The **DP** logs the refusal with both identities and backs off on the standard exponential-backoff/failover schedule instead of reconnecting in a tight loop. It keeps failing until CP and DP run the same build.
- **No config is exchanged** — the DP continues serving traffic with whatever config it had cached before the connection attempt, subject to the `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` bound.

This prevents a scenario where a CP pushes config containing fields or structures that a DP from another build cannot deserialize, which could cause silent data loss or deserialization failures.

You can verify versions via the authenticated `GET /admin/metrics` endpoint on any node — the `gateway.ferrum_version` field reports the running binary version.

### Upgrade Order

Always upgrade in this order: **CP first, then DPs.** The CP owns the
configuration database; a database created by a 0.x release is rebuilt with
`GET /backup` / `POST /restore`, not migrated in place. DPs are
stateless proxies that receive config via gRPC. Upgrade CP and DP together;
mixed builds are rejected at subscribe. Until a DP is upgraded, the new CP
refuses its `Subscribe` and the DP keeps serving its last-known-good config
while it backs off (see [Build Identity Gate](#build-identity-gate)).

### Step-by-Step

#### 1. Export and rebuild the CP database

Follow
[Build-Out Database Upgrade](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb):
`GET /backup` from the running CP (per namespace), provision a fresh database
with the new binary's `V001` baseline, `POST /restore` on staging, and keep the
original CP database untouched for rollback.

#### 2. Validate new CP against the fresh database

Run the new CP binary against the validated fresh database on staging ports:

```bash
FERRUM_MODE=cp \
  FERRUM_DB_TYPE=postgres \
  FERRUM_DB_URL=postgres://ferrum:pass@db-host/ferrum_db_new \
  FERRUM_CP_GRPC_LISTEN_ADDR=0.0.0.0:50052 \
  FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true \
  FERRUM_ADMIN_HTTP_PORT=9100 \
  FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret \
  ./ferrum-edge-new run
```

The staging examples use plaintext CP/DP config sync on a non-loopback
address, so both sides must set `FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true` as an
explicit opt-in; without it the new CP refuses a plaintext bind on
`0.0.0.0:` and the new DP refuses a plaintext `http://` CP URL. This is
staging-validation only — restrict it to a test network and do not run it in
the same shape against production. For real deployments, give the CP
`FERRUM_CP_GRPC_TLS_CERT_PATH` / `FERRUM_CP_GRPC_TLS_KEY_PATH`, point the DP at
an `https://` URL with `FERRUM_DP_GRPC_TLS_CA_CERT_PATH` (or mTLS), or keep
both sides on a loopback address, and omit the plaintext opt-in flag.

Optionally connect a test DP to the staging CP to verify the full gRPC config sync pipeline:

```bash
FERRUM_MODE=dp \
  FERRUM_DP_CP_GRPC_URLS=http://cp-host:50052 \
  FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true \
  FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret \
  FERRUM_PROXY_HTTP_PORT=8100 \
  FERRUM_ADMIN_HTTP_PORT=9200 \
  FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  ./ferrum-edge-new run
```

Verify the test DP receives the full config snapshot and proxies traffic correctly.

#### 3. Upgrade the production CP

Stop the old CP, repoint `FERRUM_DB_URL` at the validated fresh database (or
swap DNS/connection strings), and start the new CP. Do **not** run in-place
`FERRUM_MODE=migrate` against a 0.x production CP database.

During the CP restart window, existing DPs keep serving their last applied
config, but only while its age is below `FERRUM_DP_CONFIG_MAX_STALE_SECONDS`.
The age is measured from the DP's last applied snapshot, not from the start of
the restart: a DP whose config has not changed for longer than the bound
degrades readiness and, under the default `fail_closed`, refuses new traffic as
soon as its subscribe to the restarting CP fails (see
[cp_dp_mode.md](cp_dp_mode.md#bounded-last-known-good-configuration-age)).

```bash
# Stop old CP, then:
FERRUM_MODE=cp \
  FERRUM_DB_TYPE=postgres \
  FERRUM_DB_URL=postgres://ferrum:pass@db-host/ferrum_db_new \
  FERRUM_CP_GRPC_LISTEN_ADDR=0.0.0.0:50051 \
  FERRUM_CP_GRPC_TLS_CERT_PATH=/certs/server.pem \
  FERRUM_CP_GRPC_TLS_KEY_PATH=/certs/server-key.pem \
  FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret \
  ./ferrum-edge-new run
```

#### 4. Upgrade the DPs

Upgrade CP and DP together; mixed builds are rejected at subscribe. Replace every DP right after the CP: an old DP cannot receive config from the new CP, so it serves its last applied config and backs off until it is replaced. `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` keeps counting from that DP's last applied snapshot, so its remaining time can already be zero. Each upgraded DP connects to the CP and receives a fresh config snapshot.

```bash
# On each DP node, stop old binary and start new:
FERRUM_MODE=dp \
  FERRUM_DP_CP_GRPC_URLS=https://cp-host:50051 \
  FERRUM_DP_GRPC_TLS_CA_CERT_PATH=/certs/ca.pem \
  FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret \
  FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  ./ferrum-edge-new run
```

The production commands above carry their CP/DP transport configuration
explicitly: the CP presents a TLS certificate/key and each DP connects over
`https://` with the matching CA trust. Reuse your already-configured TLS (or
mTLS) setup and certificate paths instead of the placeholders shown; a
non-loopback plaintext CP bind or `http://` DP URL is rejected at startup
unless both sides set `FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true`, which is a
development-only opt-in (see the staging examples above). See
[cp_dp_mode.md](cp_dp_mode.md#transport-security-tlsmtls).

If a load balancer sits in front of the DP fleet, drain each node before restarting to avoid dropping in-flight requests.

#### Multi-CP Failover Deployments

When DPs are configured with `FERRUM_DP_CP_GRPC_URLS` (multiple CPs), every CP must run the same build as the DPs. Upgrade CP and DP together; mixed builds are rejected at subscribe. Upgrade all CPs, then all DPs, in one maintenance window. Failover does not bridge builds: a DP refuses a CP on another build, and a CP refuses a DP on another build.

```bash
# DP configured for multi-CP failover:
FERRUM_MODE=dp \
  FERRUM_DP_CP_GRPC_URLS=https://cp1:50051,https://cp2:50051 \
  FERRUM_DP_GRPC_TLS_CA_CERT_PATH=/certs/ca.pem \
  FERRUM_CP_DP_GRPC_JWT_SECRET=change-me-to-a-32-character-grpc-secret \
  FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  ./ferrum-edge-new run
```

#### 5. Rollback path

Rollback is a coordinated, matching-build operation, like the upgrade. The
[Build Identity Gate](#build-identity-gate) has no compatibility window. A DP
on the old build is refused by a CP on the new build, and the reverse, whatever
config generation either side holds. Binary or config-shape compatibility
does not admit a mismatched peer.

- **CP rollback**: Stop the new CP, repoint the **old** CP binary at the
  **original, untouched CP database** (the one exported in step 1), and restart.
  Do not point the old CP at the fresh `ferrum_db_new` database. In a multi-CP
  deployment, roll back every CP.
- **DP rollback**: Replace every DP with the old binary as well. A DP rolled
  back on its own, while the CP still runs the new build, is refused at
  subscribe and receives no config. Any upgraded DP left running is refused by
  the rolled-back CP in the same way.

While builds differ, a refused DP that is still running keeps serving the
config it last applied, but that config only lasts so long. Its age keeps
growing, and once it passes `FERRUM_DP_CONFIG_MAX_STALE_SECONDS` the DP
degrades readiness. With the default `FERRUM_DP_CONFIG_STALE_ACTION=fail_closed`
it also refuses new traffic (see
[cp_dp_mode.md](cp_dp_mode.md#bounded-last-known-good-configuration-age)).
Finish the rollback inside that window.

> **Note**: A DP holds no on-disk config cache. A DP restarted on the old build
> starts empty, stays not-ready until it applies its first snapshot, and takes
> that snapshot from the rolled-back CP once both run the same build. Rolling
> back the CP database to the pre-upgrade instance therefore re-establishes the
> prior config shape on the DP fleet. That is the supported rollback path, not
> binary-only rollback against a changed or migrated database.

---

## File Mode (`FERRUM_MODE=file`)

File mode is the simplest to upgrade because there's no database. The config file is read at startup and on SIGHUP reload (Unix). Both reads require a stable regular-file snapshot (byte-identical consecutive probes with matching path identity) and fail closed on torn in-place writes; SIGHUP keeps the last known-good generation. Publish config updates with atomic rename (or ConfigMap symlink swap), not save-in-place / shell redirection onto the live path — see [configuration.md](configuration.md#file-mode). The risk on version upgrades is that a new Ferrum version might interpret existing config fields differently or require new fields.

### Step-by-Step

#### 1. Backup Your Config File

```bash
cp config.yaml config.yaml.backup-v1
```

#### 2. Update the Config Shape

The current config format is `version: "1"`; no config migration transforms are
shipped. Apply the documented breaking field changes to your config and keep
the backup until validation succeeds. No config transforms ship for format
version `1`, so `FERRUM_MIGRATE_ACTION=config` does not convert older field
shapes.

#### 3. Validate the New Version

Start the new binary on non-production ports pointing at the updated config file:

```bash
FERRUM_MODE=file \
  FERRUM_FILE_CONFIG_PATH=./config.yaml \
  FERRUM_PROXY_HTTP_PORT=8100 \
  FERRUM_PROXY_HTTPS_PORT=8543 \
  FERRUM_ADMIN_HTTP_PORT=9100 \
  FERRUM_ADMIN_JWT_SECRET=change-me-to-a-32-character-admin-secret \
  FERRUM_LOG_LEVEL=info \
  ./ferrum-edge-new run
```

Without `FERRUM_ADMIN_JWT_SECRET`, file mode generates a random admin secret and
externally minted tokens cannot read the Admin API. Validate:

- **Health check**: `curl http://localhost:9100/health`
- **Config loaded**: `curl -H "Authorization: Bearer $TOKEN" http://localhost:9100/proxies` — verify all routes are present
- **Proxy traffic**: send test requests through port 8100
- **Logs**: look for config parsing errors or warnings

#### 4. Cut Over

Stop the old binary, start the new one on production ports:

```bash
FERRUM_MODE=file \
  FERRUM_FILE_CONFIG_PATH=./config.yaml \
  ./ferrum-edge-new run
```

#### 5. Rollback Path

1. Stop the new binary
2. Restore the config backup: `cp config.yaml.backup-v1 config.yaml`
3. Restart the old binary

---

## General Recommendations

### Pre-Upgrade Checklist

- [ ] Read the section for your target release above (for example [Upgrading to 1.0.0](#upgrading-to-100)), [Breaking changes in 0.9.0](#breaking-changes-in-090), and the release notes for breaking changes, deprecated fields, and new required fields
- [ ] For database/CP modes upgrading from a 0.x release: plan a
      [fresh-database rebuild](#build-out-database-upgrade-postgresql-mysql-sqlite-mongodb)
      (`GET /backup` → fresh `V001` baseline → `POST /restore`); keep the old
      database for rollback
- [ ] Back up your config file (file mode) or export every namespace with
      `GET /backup` (database/CP modes)
- [ ] Back up your `ferrum.conf` if you use one — new versions may add env vars with different defaults
- [ ] Validate the new version on non-production ports before cutting over

### Version Compatibility

Releases before 1.0.0 carry no compatibility commitment. From 1.0.0 onward, the
[support policy](support_policy.md) defines what each interface promises.

| Component | Upgrade (older data, newer binary) | Downgrade (newer data, older binary) |
|-----------|-------------------|---------------------|
| Database schema, `0.x` releases and `0.x` → 1.0.0 | No — rebuild a fresh DB + `POST /restore` | No — old binary + old DB only |
| Database schema, from 1.0.0 onward | Yes — forward-only migrations ([support policy](support_policy.md#database-schema)) | No — restore the pre-upgrade database |
| Config file and backup documents | `0.x`: no guarantee; update the config shape and validate. From 1.0.0: a document written by a 1.x release loads on every later 1.x release ([support policy](support_policy.md#backup-export-and-file-config-format)) | No guarantee |
| gRPC protocol (CP↔DP) | No — CP and DP must run the same build in every release; any other ConfigSync wire identity (`<crate version>+configsync.r<revision>`) is rejected at Subscribe ([support policy](support_policy.md#control-plane--data-plane-version-skew)) | No — same build required |
| Admin API | `0.x`: no guarantee; changes are visible through the `openapi.yaml` parity gate. From 1.0.0: SemVer and the deprecation notice period ([support policy](support_policy.md#deprecation-notice-period)) | Check release notes |

### Downtime Expectations

| Mode | Upgrade Downtime | With Load Balancer |
|------|-----------------|-------------------|
| Database (single instance) | Brief (cutover to fresh DB) | Near-zero (drain + restart) |
| CP/DP | Zero for API consumers | Zero (rolling DP restart) |
| File (single instance) | Brief (binary restart) | Near-zero (drain + restart) |

### Environment Variable Changes

New Ferrum versions may introduce new `FERRUM_*` environment variables. Review `ferrum.conf` in the release for new defaults.

### Process Logging Buffer Bounds

The process logging writer now defaults to 4,096 admitted records per sink
instead of the former 128,000-line channel and adds a 32 MiB aggregate byte
budget plus a 64 KiB per-record limit. Stdout runtime events and
`stdout_logging` access records share one sink; stderr has an independent sink
with the same bounds. Existing `FERRUM_LOG_BUFFER_CAPACITY=128000` settings are
applied as 65,536, the current maximum, and emit a startup warning rather than
being changed silently.

Admission still reserves the maximum record size before serializing untrusted
data. After serialization succeeds, the reservation shrinks to the actual
record length and remains charged until the worker finishes writing it. Size
`FERRUM_LOG_BUFFER_CAPACITY` and `FERRUM_LOG_BUFFER_BYTES` together: raising the
record limit is ineffective if actual outstanding bytes plus the provisional
maximum-record reservation reach the byte budget first. Monitor the
authenticated log-sink diagnostics and `ferrum_log_sink_*` metrics before and
after rollout for saturation, oversize, writer, flush, and drain failures.

### Logging Metadata Redaction

Transaction metadata is redacted at serialization time before any built-in logger sink writes it, and redaction fails closed: a value is logged only under a reviewed built-in key or a name listed in `FERRUM_LOG_SAFE_METADATA_KEYS`; every other value serializes as `[REDACTED]` (see [Metadata values are redacted unless allowlisted](#metadata-values-are-redacted-unless-allowlisted-issue-6619)). Built-in sensitive substrings such as `authorization`, `cookie`, `password`, `secret`, or `token`, and any operator-specific substrings in `FERRUM_LOG_REDACT_METADATA_KEYS`, always win over the allowlist. The in-memory metadata map is unchanged for plugin logic.
