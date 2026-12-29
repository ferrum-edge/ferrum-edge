---
paths:
  - "src/config/**"
  - "src/config_sources/**"
  - "src/modes/database.rs"
  - "src/modes/file.rs"
  - "src/modes/control_plane.rs"
  - "src/modes/data_plane.rs"
  - "src/modes/migrate.rs"
  - "src/grpc/cp_server.rs"
  - "src/grpc/dp_client.rs"
  - "src/grpc/auth.rs"
  - "src/service_discovery/**"
  - "ferrum.conf"
  - "proto/ferrum.proto"
  - "docs/configuration.md"
  - "docs/mongodb.md"
  - "docs/database_tls.md"
  - "docs/migrations.md"
  - "docs/cp_dp_mode.md"
  - "docs/cp_namespace_tenancy.md"
  - "docs/upgrade_guide.md"
  - "tests/unit/config/**"
  - "tests/unit/gateway_core/*{cp_server,dp_client,config_delta,service_discovery}*"
  - "tests/integration/*{db,cp,config,incremental,offline}*"
  - "tests/functional/*{database,mongodb,db,cp_dp,file,migrate,namespace}*"
---

# Config And Database Rules

## Domain Model

- `GatewayConfig` contains `Proxy`, `Consumer`, `Upstream`, and `PluginConfig`. Each has `namespace`, defaulting to `ferrum`.
- `ApiSpec` is intentionally not in `GatewayConfig`; it is admin-only metadata.
- `Proxy`, `Upstream`, and `PluginConfig` carry optional `api_spec_id` ownership tags. Do not strip or repurpose them.
- `FERRUM_NAMESPACE` controls what a gateway loads. DB queries filter by namespace. File mode filters after deserialize. Admin API uses `X-Ferrum-Namespace`.
- Uniqueness is per namespace for listen path, proxy name, consumer identity, and upstream name. Stream listen ports use application-level group admission instead of a unique database index: one port may hold a validated opaque-TLS SNI group, terminating-TLS SNI group, or L4 `stream_match` group, while every other duplicate shape is rejected from the exact post-mutation namespace snapshot under the admission lease. Same listen port across namespaces remains allowed at config level; OS bind catches real conflicts.
- Consumer ids are per-namespace (SQL PK `(namespace, id)`; Mongo consumer `_id` is `"{namespace}:{id}"`). Consumer id, username, and custom_id share ONE identity keyspace per namespace, enforced in persistence by the `consumer_identity_index` table/collection written transactionally with every consumer write (cross-field collisions are 409s; self-collisions within one consumer are allowed). Full config loads quarantine pre-existing colliding consumers fail-closed via `GatewayConfig::quarantine_colliding_consumer_identities()` — do not revert to warn-and-overwrite.
- ID-only `DatabaseBackend` reads/deletes/updates are namespace-predicated at the query level (`get_/delete_/update_*` carry the namespace in the WHERE clause / filter document); update methods return `Ok(false)` on zero matched rows and must not emit a config-change record for phantom updates.
- Hostname normalization is ASCII-lowercase at admission through `normalize_fields()` for `Proxy.hosts`, `Proxy.backend_host`, and `UpstreamTarget.host`.
- Apply normalization at admin API, loaders, DP gRPC, and restore entrypoints. Do not re-lowercase in DNS, pool, health, or LB keys.

## Multi-Namespace CP/DP

- `FERRUM_CP_NAMESPACES` controls CP scope. Empty or unset is the default `Single(FERRUM_NAMESPACE)`, `*` is cluster-wide, CSV is an explicit set.
- `src/grpc/cp_server.rs::NamespaceBroadcasts` partitions broadcasts by namespace so DPs receive only their namespace slice.
- DP still runs `dp_client::filter_config_to_namespace` as defense in depth.
- `FERRUM_CP_REQUIRE_NAMESPACE_CLAIM=true` requires DP `ConfigSync.Subscribe` JWTs to carry an `ns` claim, string or array, authorizing the subscribe namespace.
- xDS ADS consumes the payload-free wake-ups of the per-namespace `NamespaceBroadcasts` (`with_namespace_broadcasts`; one per published update, never the serialized payload; the channel is created by a namespace's first ADS subscription) and rebuilds from the shared config; the K8s controller publishes per namespace through `NamespaceBroadcasts` + `CpScope`. MeshConfigSync uses one `MeshConfigBroadcast` channel and applies scope/`ns`-claim filtering per subscriber.
- CP and DP must run the same build. ConfigSync enforces it with `configsync_lifecycle::config_sync_build_identity()` (`<crate version>+configsync.r<CONFIG_SYNC_PROTOCOL_REVISION>`) on `SubscribeRequest`/`FullConfigRequest` and on every `ConfigUpdate`/`FullConfigResponse`. Bump `CONFIG_SYNC_PROTOCOL_REVISION` on any ConfigSync wire or snapshot/delta JSON change; never reuse the reserved proto field numbers.

## Config Admission And Schemas

- New config fields go in `src/config/types.rs` with `#[serde(default)]` when optional.
- Env-driven fields also update `src/config/env_config.rs`, `docs/configuration.md`, and `ferrum.conf`.
- From 1.0.0 onward the V001 baseline in `src/config/migrations/sql_dialect.rs` is frozen (identity pinned by `V001_BASELINE_CHECKSUM` and `tests/unit/config/v001_baseline_golden_tests.rs`). SQL storage changes ship as the next forward migration (`SqlMigration`, appended to `MigrationRunner::shipped_migrations()` in `src/config/migrations/mod.rs`), with parsing in `db_loader.rs`. Releases before 1.0.0 folded changes into V001; see `docs/migrations.md`.
- The recheck inside a guarded admin write loads the policy graph only when
  `policy_graph_scope::is_guarded_admission_policy` matches a stored or written plugin config.
  A new recheck that acts on another plugin must extend that predicate; on MongoDB pass every
  plugin config the write adds or replaces as `written_plugins`.
- MongoDB persists through serde BSON unless a queried field needs an index in
  `src/config/mongo_index_plan.rs` (consumed by `MongoStore::run_migrations()`,
  migrate dry-run, and migrate status). Index changes bump
  `MONGO_INDEX_PLAN_VERSION`; old indexes are dropped only via
  `RETIRED_MONGO_INDEXES`.
- Add unit tests under `tests/unit/config/` and update `openapi.yaml` when admin-exposed.
- From 1.0.0 onward, env vars, config shapes, and stored DB values are compatibility surfaces: a required-field or other incompatible change needs a forward migration (for storage) and a documented deprecation path, plus release notes ("Tighter validation" in `docs/support_policy.md` names the values that need no deprecation path). No startup schema repairs/backfills outside a declared migration. Releases before 1.0.0 changed the schema in place and recreated databases.
- Check parent structs for `#[serde(deny_unknown_fields)]` before adding fields.
- Deliberate exception to the no-legacy-shims policy (issue #7218): the
  security read paths keep tolerating pre-contract stored Consumer credential
  shapes — a single-object (non-array) `jwt` / `hmac_auth` / `mtls_auth` value,
  and extra fields on the `SINGLE_FIELD_CREDENTIAL_TYPES` entries. That covers
  `jwt_credential_secret_values` (JWT secret ownership counts a stored secret
  whatever its shape), the credential redaction projection
  (`redact_consumer_credentials*`), `preserve_response_hidden_consumer_credentials`,
  and `canonicalize_consumer_credentials_for_backup`. They are security
  fail-closed reads: the JWT ownership check counts a secret whatever its
  stored shape (defence in depth against two consumers sharing a JWT secret),
  and the redaction, response-hidden preservation and backup paths keep
  treating an old row's secret as a secret instead of losing or mis-projecting
  it. Removing them would make such a row's secret invisible to those checks
  rather than refuse it. Admission still accepts only the current shapes. Keep
  them; do not add new legacy-shape writers.
- `allowed_ws_origins` `*` / non-origin entries are refused by Admin API
  writes, restore, and file-mode load/reload (`file_loader`, fatal like any
  invalid local config); database, CP and DP loads keep #5454's grandfathering
  and only warn (`Proxy::warn_legacy_allowed_ws_origins`), so a stored row
  never takes a running gateway down (issue #7218).

## Database Backends

- Supported stores are PostgreSQL, MySQL, SQLite through sqlx, and MongoDB.
- MongoDB 4.4.2 is the server floor (the `mongodb` 3.9 driver's wire version 9,
  plus the `hello` command Ferrum sends directly).
  Do not add MongoDB queries that need a newer server without updating the
  supported-version table in `docs/mongodb.md` and the CI 4.4 fixture.
- SQLite must keep `PRAGMA journal_mode=WAL`, `busy_timeout=5000`, and `foreign_keys=ON` through `after_connect`.
- `DatabaseBackend` in `src/config/db_backend.rs` is the shared trait. `DatabaseStore` and `MongoStore` both implement it. Admin and modes use `Arc<dyn DatabaseBackend>`.
- SQL wraps multi-step CRUD in `sqlx::Transaction`.
- MongoDB single-doc writes are atomic. Multi-doc atomicity requires `FERRUM_MONGO_REPLICA_SET`; otherwise flows must be idempotent with poll-cycle cleanup.
- `FERRUM_DB_FAILOVER_URLS` uses the same `FERRUM_DB_TYPE`.
- Admin config-database writes fail closed while the active pool is on a
  failover URL unless `FERRUM_DB_FAILOVER_ALLOW_WRITES=true` (opt-in only for
  operator-asserted synchronously replicated multi-primary topologies).
  Polling/reads stay available. After an opt-in Admin mutation is admitted,
  a process-local automatic-primary-failback fence remains armed until the
  process is restarted after operator reconciliation or confirmed replication
  catch-up, so a stale primary cannot replace failover-side configuration. The
  fence is exposed on authenticated `/health`, does not
  suppress healthy failover reconnect candidates, and is not coordinated
  across gateway replicas. Topology/divergence signals use redacted URLs only.
  Config-database mutation handlers admit under
  a write-topology pin (SQL reconnect `RwLock` read / Mongo distinct
  `admin_write_topology` `RwLock` read) retained for the full persistence
  lifetime so a reconnect cannot redirect an already-admitted write; Mongo
  admission continues to pin only `connection_generation` (an uncertain
  mutation never keeps that pin: it becomes an explicit per-namespace
  `AdmissionFence` checked under the pin, surfaced on authenticated `/health`
  and `ferrum_database_mtls_dns_admission_fences_retained`, cleared only by a
  probe of the ORIGINAL bundle proving the owner-qualified lock absent; publication
  `try_write`s Admin topology then generation, both fail-fast, and publishes the
  connection and its topology in one store under those guards; issue #7061).
  Managed TLS/ACME handlers use the non-topology write gate only (read-only +
  database-unavailable) and must not inherit sticky DB failover policy. The
  one exception to "no pin" is the managed TLS/ACME delete's cross-namespace
  reference fence (issue #7394): it reads and leases the config store, so it
  takes `acquire_write_topology_permit` (not `admit_write`) before its leases
  and holds it until the TLS-store delete concludes.
  Observe-only `/health` uses the synchronous policy check;
  `admin_writes_enabled` reports config-database mutation admission.
- Runtime config polling is authoritative and primary-consistent: startup full loads, incremental change-log reads, relationship reads, cursor advancement, and accepted association state must not use SQL read replicas or MongoDB secondary read preferences.
- `FERRUM_DB_READ_REPLICA_URL` is SQL-only and may offload eligible admin-only reads; writes and runtime polling always use primary. Replica query failure must mark the replica unavailable and retry the admin read on primary.
- MongoDB replica-set failover comes from listing members in `FERRUM_DB_URL`; Ferrum's config store forces primary reads and ignores URL read preferences.
- MongoDB pool sizing comes from driver URL options such as `maxPoolSize` and `minPoolSize`; `FERRUM_DB_POOL_*` is ignored.

## Incremental Polling And Broadcast

- `FERRUM_DB_POLL_INTERVAL` defaults to 30s.
- Startup performs a full load and seeds the accepted durable change sequence. Subsequent SQL and MongoDB polls read `config_changes` after that sequence, collapse each resource to its final operation in the batch, and point-load changed IDs only.
- Poll results are validated before apply; on reject, the accepted sequence remains unchanged.
- Poll failure or an expired retained sequence auto-falls back to full reload.
- CP broadcasts deltas through a tokio broadcast channel sized by `FERRUM_CP_BROADCAST_CHANNEL_CAPACITY`.
- Lagging DPs automatically receive a full snapshot.
- A CP admin write wakes that CP's own poll loop through the shared mutation completion (`AdminWriteApply::Wake`); the response never waits for the poll, and `?apply=async` raises no wake. `AdminWritePollPacer` (`src/config/config_change_watch.rs`) spaces woken polls by the cost of the last one, sending to DPs excluded, and never past the periodic tick. A store whose config reads are not one snapshot (`DatabaseBackend::config_reads_are_snapshots`, standalone MongoDB) gets no woken polls.
- If config source is unavailable, keep serving the last cached config.

## Database TLS

- Canonical envs are `FERRUM_DB_TLS_MODE`, `FERRUM_DB_TLS_CA_CERT_PATH`, `FERRUM_DB_TLS_CLIENT_CERT_PATH`, and `FERRUM_DB_TLS_CLIENT_KEY_PATH`.
- SQL modes support `disable`, `allow`, `prefer`, `require`, `verify-ca`, and `verify-full` subject to backend limits.
- MySQL rejects `allow`.
- What a PostgreSQL/MySQL URL means is the driver's decision. Read its TLS mode and parameter names only through `src/config/sql_store_url.rs`, and build store URLs only through `EnvConfig::effective_db_*_url*` (`append_db_tls_params_to_url`), which refuses a URL the driver would open with another mode than `FERRUM_DB_TLS_MODE`. Diagnostics name the setting and the parameter, never a value.
- `verify-ca` needs a CA wherever the mode comes from (`FERRUM_DB_TLS_MODE`, the URL, `PGSSLMODE`): without the hostname check, only the CA identifies the server. `PGSSLROOTCERT` counts except under FIPS enforcement.
- MongoDB supports only `disable`, `require`, and `verify-full`.
- SQLite accepts only `disable` and rejects cert paths and other TLS modes.
- Keep `docs/database_tls.md`, `docs/configuration.md`, and env parsing synchronized.
- Deliberate exception to the no-legacy-shims policy: `validate_db_tls_config`
  refuses startup when any retired DB TLS variable (`FERRUM_DB_TLS_ENABLED`,
  `FERRUM_DB_TLS_INSECURE`, `FERRUM_DB_SSL_MODE`, `FERRUM_DB_SSL_ROOT_CERT`,
  `FERRUM_DB_SSL_CLIENT_CERT`, `FERRUM_DB_SSL_CLIENT_KEY`) is set. It accepts
  nothing old; it fails closed so a stale TLS setting cannot be silently
  ignored and leave the config-database connection without the TLS the
  operator asked for (issue #7218). Keep it.

## File Mode And Validation

- File mode is read-only admin plus proxy. It loads YAML/JSON and reloads on SIGHUP on Unix.
- Config validators must behave by mode: file mode should fail startup for invalid local config, DB mode should warn for bad existing data when appropriate, DP should reject bad updates and keep cached config.
- Backend TLS cert paths are validated by `validate_all_fields_with_ip_policy()`: file mode is fatal, DB/CP admin warns, and DP rejects the update while keeping old config. Frontend TLS cert failure is always fatal; no silent fallback.
- Plugin file dependencies such as MaxMind `.mmdb` are validated separately by `validate_plugin_file_dependencies()`: file mode is fatal; DB warns for absent/unreadable files; CP admin validates structure but skips node-local files because it does not construct proxy plugins; DP full snapshots and affected incremental rebuilds validate/refresh the DP node's local files off the runtime worker. Constructors apply the configured request-time fallback for absent/unreadable files on DB/DP nodes, while readable invalid files reject the candidate and preserve the last published generation. On a DP forced node-local refresh the load session substitutes the live generation's last-known-good snapshot for a temporarily unavailable path (keyed on `db_path`), so a transient outage cannot downgrade an enforcing geo gate; the instance is still rebuilt from the incoming config so policy changes are never stale.

## Proto And gRPC Config Sync

- `proto/ferrum.proto` compiles through `build.rs` and `tonic_prost_build`.
- `ConfigSync` exposes streaming `Subscribe` and unary `GetFullConfig`.
- `FERRUM_REAL_IP_HEADER` is an enforced CP/DP cluster ownership setting. DPs
  advertise an explicitly present effective value (empty means unset) on both
  ConfigSync requests; CP rejects missing or mismatched values before config
  distribution so CP admission and serving-DP correlation ownership cannot diverge.
- CP/DP auth is HS256 JWT in `authorization` metadata. The channel carries that JWT plus the full gateway config, so the transport is secure-by-default: `EnvConfig::validate_cp_dp_grpc_transport_security()` refuses a non-loopback plaintext CP bind and a non-loopback `http://` DP URL unless `FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true`. Loopback (`127.0.0.1`/`::1`/`localhost`) plaintext is always allowed; permitted plaintext still logs a high-severity warning on CP and DP. mTLS (`FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH`) is the only DP auth factor beyond the bearer JWT — warn when CP TLS is configured without it.
- `FERRUM_DP_GRPC_TLS_NO_VERIFY=true` is rejected at startup: tonic's `ClientTlsConfig` exposes no public verifier-skip hook, so the flag never disabled verification (CRL is likewise not applied to the tonic-managed CP/DP client). Pin the CP CA via `FERRUM_DP_GRPC_TLS_CA_CERT_PATH` for self-signed test certs. Do not re-add a no-verify path by hand-rolling a tonic connector.
- A rejected CP/DP trust-bundle reload retains the ENTIRE last accepted verifier, but only for `FERRUM_CP_DP_TRUST_MAX_STALE_SECONDS` (default 900, monotonic, reset only by an accepted reload including a semantically unchanged one). The first refusal marks trust reload degraded on authenticated `/health` (`cp_dp_trust`) and in the `ferrum_cp_dp_trust_*` families; at the bound readiness fails and `bind_to_store` refuses new ConfigSync/MeshSubscribe/SotW-ADS/Delta-ADS admissions while the shared lease ends established streams with `trust_stale`. An unexpectedly dead reload worker fails readiness immediately; a stalled worker (no completed attempt inside three poll intervals, floored at 60s) is immediately degraded and `ferrum_cp_dp_trust_reload_worker_stalled=1` but does not fail readiness inside the bound; a clean shutdown never counts as a failure. `0` is unbounded and requires `FERRUM_CP_DP_TRUST_ALLOW_UNBOUNDED_STALE=true`; a bound below three poll intervals fails startup. Unauthenticated `/health`/`/status` uses the lock-free coarse verdict (no closed-reason-map allocation). Published Prometheus state is fixed-cardinality and carries no path, `kid`, namespace, token, key material, or generation identifier. `/health`/`/status` authenticated by a fleet-wide primary-key admin JWT (never a `FERRUM_ADMIN_JWT_VIEWER_SECRET` token, metrics bearer, or CIDR source, which get `null`) additionally publish `active_generation`, a replica-stable HMAC-SHA-256 of the private configuration fingerprint under fleet-shared `FERRUM_ADMIN_JWT_SECRET` with domain `ferrum-cp-dp-trust-status-id-v1\0` (64 lowercase hex). Never an unkeyed digest. The identifier is incomparable across replicas that do not share the HMAC key, never appears in logs, Prometheus, or errors, and does not reveal the HMAC key. The internal configuration fingerprint stays private to the reload worker as a change detector. `attempts_total` counts attempts started (a wedged in-flight read is visible; acceptances+rejections may trail by one).
- `CpGrpcServer::builder(...).build()` is the only constructor (default channel capacity 128); production threads `channel_capacity(env_config.cp_broadcast_channel_capacity)` and the other operator knobs through it. `build()` returns only the server: reach a namespace's sender through `broadcasts().sender_for(ns)`. `MeshGrpcServer` likewise has only `builder()`.
- DP reconnects priority-ordered CP URLs with exponential backoff from 1s to 30s and plus/minus 25% jitter. Backoff follows the failure sequence across CP switches; a clean close that delivered no config message counts as a failure. A transport/RPC failure after the attempt already accepted config resets backoff to the initial delay (healthy progress) while still failing over. Intentional disconnect may reset without treating the attempt as a failure.
- ConfigSync Subscribe streams use HTTP/2/TCP keepalive plus application heartbeats that are always on: the CP emits heartbeat frames on every Subscribe stream and the DP always arms the `CONFIGSYNC_MAX_SILENCE_SECS` watchdog, so DPs reconnect after bounded silence rather than hanging on idle `message().await`. There is no capability negotiation (CP and DP run the same build; proto fields `SubscribeRequest` 5 and `ConfigUpdate` 8 are `reserved`). A heartbeat is admissible only after the subscription's FULL_SNAPSHOT base is applied (`heartbeat_frame_admissible`). `ConfigSyncStreamTimings` is a per-invocation stack argument, production default `production()`; do not add a global/env override.
- ConfigSync DELTA bodies (`IncrementalResult` JSON) carry every removal key (`removed_proxy_ids`/`removed_consumer_ids`/`removed_plugin_config_ids`/`removed_upstream_ids`) as a namespace-qualified `{namespace, id}` object, in memory and on the wire; a bare-ID string fails decode. The DP still runs `filter_incremental_to_namespace` so cross-namespace deletion stays impossible. `sequence_cursor` is required.
- A cross-source FULL_SNAPSHOT that is older than (or unorderable against) the applied authority is fenced: the DP refuses it, terminates that stream, and fails over (`DpStreamEnd::StaleSnapshotFenced` → `ConfigSyncAttemptOutcome::StaleSnapshotFenced`, accounted like a connection failure). It must not `continue` on the same stream — that would let the stale CP's next delta apply against newer config. The fence does not mark config received, touch `last_config_received_at`, or update snapshot authority. The one safe exception is an older cross-source snapshot whose complete authoritative payload matches the applied payload: canonical `GatewayConfig` content excluding `loaded_at` plus effective CP gateway-trust side-channel state. Remembered trust equivalence on `AppliedSnapshotAuthority` is `Unknown` until an accepted explicit Clear or Replace establishes Absent/Present; empty/Unchanged side channels leave trust Unknown (or preserve prior Unknown) and fail closed for equivalence — they must never invent Absent. Accepted trust-only Clear/Replace updates refresh that remembered trust view so the exception cannot match against a stale or unestablished trust view. Same-source recovery snapshots stay accepted, and the ordering watermark remains monotonic even when that recovery body is older. Freshness authority also advances from every accepted non-empty resource delta's committed timestamp (not from rejected deltas or empty/trust-only side-channels); resource-delta-only authority construction leaves trust Unknown. A DELTA older than the authority watermark is refused before apply and terminates the stream (`evaluate_delta_authority` → `DpStreamEnd::InvalidDeltaFreshness`), even after an older equivalent snapshot established the current subscription base, preventing ABA replay from a lagging CP. That fence is source-blind on purpose — an accepted cross-source snapshot becomes the authority source, so a same-source exemption would make it inert — and it covers empty/trust-only bodies (a stale trust-only replay is an anchor rollback) without raising divergence for them. `ConfigUpdate.version` must reconcile with the corresponding body stamp (`GatewayConfig.loaded_at` for FULL_SNAPSHOT, `IncrementalResult.poll_timestamp` for DELTA). A committed stamp more than `CONFIGSYNC_MAX_FUTURE_SKEW_SECS` (300s) ahead of the DP's wall clock is refused fail-closed before either snapshot or delta apply (`evaluate_snapshot_clock_skew` → `StaleSnapshotReject::ImplausiblyFutureStamp`) so a skewed/hostile CP clock cannot poison the monotonic watermark; never clamp the untrusted stamp into authority. Same-source detection canonicalizes CP endpoint URLs to `(scheme, host, port)` (`cp_endpoints_same_source`), so a trailing slash is not cross-source while distinct scheme/host/port stay distinct and malformed URLs fall back to exact equality. The complete-payload equivalence check is lazy — only computed for a cross-source candidate strictly older than a parseable applied watermark (`snapshot_requires_older_payload_exception`) — and it compares like against like: the candidate first goes through `ProxyState::canonicalize_snapshot_for_comparison`, which reproduces the pre-swap canonicalization `update_config` applies before storing (normalize, resolve upstream TLS, HMAC quarantine, gateway workload-metrics identity injection). Comparing a raw CP payload against the applied config would make the exception silently inert on any node those steps touch (notably a DP with a gateway SVID); keep the two in step when adding a pre-swap mutation. Plugins are compared as the source sent them: the SVID `workload_metrics` injection records the pre-decoration list in the process-local `GatewayConfig::plugin_configs_before_local_injection`, `gateway_config_content_matches` compares that list when present, and `apply_incremental` merges each delta onto it and decorates again, so a delta-built base equals a full snapshot of the same source rows (issue #7571). A delta that changes nothing request-visible still records its document metadata (`version`, `known_namespaces`, `loaded_at`) and that source record on a copy of the stored base, under the publication lock and only while the base is still the one the delta was built on; it never stores the candidate itself, whose serde-skipped dispatch/admission fields (e.g. `Upstream::k8s_service_uid`) were not staged into the epoch. A DP-local decoration added later must keep the same shape: record what it changed, never let a delta merge onto it. Every fenced FULL_SNAPSHOT (stale/older, unorderable/inconsistent, or implausibly-future skew) increments the fixed-cardinality `ferrum_configsync_fenced_full_snapshots_total` counter and does not raise sticky `config_diverged`; an inconsistent, implausibly-future, or stale (pre-watermark) non-empty DELTA raises sticky divergence and fails over with accumulating backoff. Each subscription must commit a valid FULL_SNAPSHOT before any DELTA — `SubscriptionApplyState` starts `base_applied = false` even when `startup_ready` is `None` (startup readiness is independent). An unusable FULL_SNAPSHOT always terminates the subscription (`snapshot_failure_stream_disposition` → terminate/reconnect); mid-stream failures after an accepted base keep last-known-good config and force a fresh authoritative snapshot. A pre-snapshot DELTA terminates with accumulating failure backoff. After any non-empty DELTA parse/validation/apply rejection (or unclassifiable parse / invalid trust side-channel), stop consuming the stream, raise sticky `config_diverged`, and reconnect for FULL_SNAPSHOT recovery; clear divergence only after an accepted FULL_SNAPSHOT. Decision seam: `configsync_lifecycle::full_snapshot_stream_disposition` / `evaluate_delta_against_subscription_base` / `evaluate_delta_authority` / `delta_rejection_stream_disposition`.
- CP and DP must run the same build; there is no mixed-version compatibility layer. The SemVer gate (`check_peer_version_compatibility`) scopes to MeshSubscribe only: empty/malformed rejected; major.minor must match; CP admission returns `FailedPrecondition`; every mesh config envelope, including a heartbeat, must carry a compatible version. ConfigSync Subscribe/GetFullConfig and their response frames instead enforce the exact `<crate version>+configsync.r<revision>` build identity above; the SemVer floor is not a supported mixed-build deployment policy.
- The DP FULL_SNAPSHOT gate screens fields with `GatewayConfig::validate_all_fields_without_node_local_checks` (issue #7858): it refuses on field errors that are the same on every node (inline PEM is still parsed), never on backend TLS file/provider loads, validity dates, `pkcs11://` module resolution, or this node's `FERRUM_BACKEND_ALLOW_IPS`. Those stay warn-only in `ProxyState::validate_full_config` for snapshots and deltas alike; a gate stricter than the DELTA path lets a DP apply a proxy by DELTA and then refuse every later snapshot carrying it.
- On fallback CP, DP races the stream against primary-retry timer `FERRUM_DP_CP_FAILOVER_PRIMARY_RETRY_SECS` between messages so in-flight applies are not cancelled mid-`spawn_blocking`.
