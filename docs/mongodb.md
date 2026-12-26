# MongoDB Deployment Guide

This guide covers deploying Ferrum Edge with MongoDB as the configuration database. MongoDB is a NoSQL alternative to the SQL backends (PostgreSQL, MySQL, SQLite), offering document-based storage with native replica set support.

## When to Use MongoDB

| Choose MongoDB when... | Choose SQL when... |
|---|---|
| Your team already operates MongoDB | You want the simplest setup (SQLite) |
| You want built-in replica set failover | You need multi-document ACID transactions without a replica set |
| You prefer document-based config storage | You want mature schema migration tooling |
| You're deploying on MongoDB Atlas | You're using managed RDS/Cloud SQL |
| You want driver-managed topology discovery | You need SQL read-replica admin-read offload |

## Supported Server Versions

Ferrum Edge uses the Rust `mongodb` driver 3.9.1, which accepts servers that
report wire versions 9 through 29: **MongoDB 4.4 through 9.0**. The driver
rejects older servers during server selection with an incompatible wire version
error, so the gateway cannot start against them. Ferrum also sends the `hello`
command directly (server-time reads for leases), which MongoDB added in 4.4.2,
so the practical floor is **4.4.2**.

| Server | Status |
|---|---|
| MongoDB 9.0 | Supported and recommended. CI runs the replica-set, TLS, mTLS, coverage, and scale suites on 9.0 (with the rseq override in the kernel note below). |
| MongoDB 5.0 – 8.x | Supported. |
| MongoDB 4.4.2+ | Oldest supported version. CI runs the standalone plaintext functional matrix on 4.4.29. Upstream support has ended, so use it only while you upgrade. |
| MongoDB 4.4.0 – 4.4.1, 4.2 and older | Not supported (no `hello` command, or wire version 8 or lower). |
| MongoDB Atlas | Supported on any Atlas-offered version. |
| Azure Cosmos DB for MongoDB (RU) | Not supported. Accounts on server version 4.2 or older fail the driver's wire-version check. Accounts on 5.0+ pass it, but they cannot create Ferrum's baseline indexes (sparse, and non-unique partial). They also lack cross-collection transactions. See [Azure Cosmos DB](#azure-cosmos-db-mongodb-api). |
| Azure Cosmos DB for MongoDB (vCore) / Azure DocumentDB | Wire-compatible (5.0 and later). Not tested by Ferrum. |
| AWS DocumentDB | Engines 5.0 and 8.0 pass the driver's wire-version check. DocumentDB 3.6 and 4.0 report wire versions 6 and 7 and are rejected, so upgrade the cluster. Not tested by Ferrum; see [AWS DocumentDB](#aws-documentdb) for the known behavior differences. |

**Linux kernel note.** Recent MongoDB releases refuse to start on some Linux
kernels because of a tcmalloc/rseq safeguard. The upstream compatibility matrix
is in [SERVER-125742](https://jira.mongodb.org/browse/SERVER-125742).

- 8.0.30+, 8.3.9+, and 9.0 exit on kernels 6.19 through 7.0.13 and run on
  7.0.14+.
- 8.0.21–8.0.29 and 8.3.0–8.3.8 exit on every kernel from 6.19 up, including
  7.0.14+.
- 8.0.0–8.0.20 start on 6.19+ but can crash shortly afterwards. Do not use them
  there.
- 7.0 is unaffected.

Hosts whose kernel reports 7.0.0, such as Ubuntu 26.04 and the GitHub-hosted
`ubuntu-26.04` runners, fall inside that range, and the `mongo:9` image (9.0.4
included) exits there with "Linux kernel versions 6.19.0 through 7.0.13 have a
known incompatibility" ([SERVER-121912](https://jira.mongodb.org/browse/SERVER-121912)).

mongod enforces the range only while tcmalloc's per-CPU caches are active.
Those caches need the kernel's rseq registration, which the official image
frees for tcmalloc with `GLIBC_TUNABLES=glibc.pthread.rseq=0`. Setting
`GLIBC_TUNABLES=glibc.pthread.rseq=1` leaves rseq with glibc, so tcmalloc falls
back to per-thread caches and mongod starts on an affected kernel:

```bash
docker run -d --name mongo -e GLIBC_TUNABLES=glibc.pthread.rseq=1 \
  -p 127.0.0.1:27017:27017 mongo:9
```

`db.serverStatus({tcmalloc: 1}).tcmalloc.usingPerCPUCaches` then reports
`false`. The cost is some allocator throughput, which is acceptable for
development and CI. Ferrum's CI fixtures and the `docker-compose.yml`
`mongodb` service set this override. On a production host, prefer a kernel at
7.0.14 or later.

Replica-set features (transactions, `POST /batch`, change streams) need a
replica set on any version; see [Replica Sets and
Transactions](#replica-sets-and-transactions).

## Quick Start

```bash
# Start MongoDB (Docker)
docker run -d --name mongo -p 127.0.0.1:27017:27017 mongo:9

# Start Ferrum Edge
FERRUM_MODE=database \
FERRUM_DB_TYPE=mongodb \
FERRUM_DB_URL="mongodb://localhost:27017" \
FERRUM_MONGO_DATABASE=ferrum \
FERRUM_ADMIN_JWT_SECRET="change-me-to-a-32-character-admin-secret" \
FERRUM_LOG_LEVEL=info \
cargo run --release --bin ferrum-edge -- run
```

## URL Path vs FERRUM_MONGO_DATABASE

The database name in the MongoDB URL path (e.g., `mongodb://host:27017/mydb`) is the **auth database** — where MongoDB looks up user credentials. `FERRUM_MONGO_DATABASE` controls which database the gateway stores its config collections in. These are independent:

```bash
# Authenticate against "admin" DB, store config in "ferrum" DB
FERRUM_DB_URL="mongodb://user:pass@host:27017/?authSource=admin"
FERRUM_MONGO_DATABASE=ferrum

# No authentication (dev) — URL path is ignored, config goes to "ferrum"
FERRUM_DB_URL="mongodb://localhost:27017"
FERRUM_MONGO_DATABASE=ferrum
```

For production with authentication, always use `?authSource=admin` (or your auth DB) explicitly rather than putting the database name in the URL path.

## Configuration Reference

### MongoDB-Specific Settings

| Variable | Default | Description |
|---|---|---|
| `FERRUM_MONGO_DATABASE` | `ferrum` | Database name for gateway config storage |
| `FERRUM_MONGO_APP_NAME` | (none) | App name visible in `db.currentOp()` and server logs |
| `FERRUM_MONGO_REPLICA_SET` | (none) | Replica set name. Required for transactions and change streams |
| `FERRUM_MONGO_AUTH_MECHANISM` | (auto) | Auth override: `SCRAM-SHA-256`, `MONGODB-X509`, etc. |
| `FERRUM_MONGO_SERVER_SELECTION_TIMEOUT_SECONDS` | (unset) | Explicit server selection timeout. Unset preserves URI/`serverSelectionTimeoutMS` (or driver default); when set, overrides the URI |
| `FERRUM_MONGO_CONNECT_TIMEOUT_SECONDS` | (unset) | Explicit TCP connect timeout. Unset preserves URI/`connectTimeoutMS` (or driver default); when set, overrides the URI |
| `FERRUM_MONGO_CHANGE_STREAM_ENABLED` | `false` | Database mode, replica sets only. Wake the config poll loop from a `config_changes` change stream instead of waiting for the next interval. See [Change-Stream Reloads](#change-stream-triggered-reloads) |
| `FERRUM_MONGO_CHANGE_STREAM_DEBOUNCE_MS` | `250` | Burst-coalescing window before a stream-triggered reload; also caps the wake rate at one poll per window. Clamped to 10–60000 |
| `FERRUM_MONGO_CHANGE_STREAM_MAX_BACKOFF_SECONDS` | `30` | Watcher reconnect backoff ceiling. Starts at 1s, doubles, ±25% jitter. Clamped to 1–3600 |

### MongoDB Driver Runtime Options

MongoDB connection pooling and topology behavior mostly lives in the MongoDB URI. `FERRUM_DB_POOL_*` is not read on the MongoDB code path.

| Concern | Configure with | Notes |
|---|---|---|
| Max pool size | `maxPoolSize` URI option | MongoDB equivalent of pool capacity. Example: `?maxPoolSize=100` |
| Minimum idle pool size | `minPoolSize` URI option | Keeps warm driver connections open. Example: `?minPoolSize=5` |
| Idle connection age | `maxIdleTimeMS` URI option | Driver-side idle eviction. Example: `?maxIdleTimeMS=600000` |
| Pool checkout wait | Not supported | The `mongodb` 3.9.1 driver parses `waitQueueTimeoutMS` from the URI but does not implement it as a connection-checkout deadline; pooling waits on a connection request without a checkout timeout. Do not rely on it when tuning under pool pressure. |
| Server selection timeout | `FERRUM_MONGO_SERVER_SELECTION_TIMEOUT_SECONDS` or `serverSelectionTimeoutMS` URI option | Env override applies only when explicitly set; unset leaves the URI value (or driver default) intact. |
| TCP connect timeout | `FERRUM_MONGO_CONNECT_TIMEOUT_SECONDS` or `connectTimeoutMS` URI option | Env override applies only when explicitly set; unset leaves the URI value (or driver default) intact. |
| Read preference | Ignored by Ferrum's config store | Runtime config reads are forced to primary for authoritative polling consistency. |
| TLS | `FERRUM_DB_TLS_MODE` plus certificate path env vars, or URI options such as `tls=true`, `tlsCAFile`, `tlsCertificateKeyFile` | Env mode values supported for MongoDB are `disable`, `require`, and `verify-full`. |
| App name | `FERRUM_MONGO_APP_NAME` or `appName` URI option | Helps identify Ferrum connections in MongoDB server diagnostics. The env var overrides the URI value when set. |

### Shared Settings (SQL + MongoDB)

These `FERRUM_DB_*` settings apply to both SQL and MongoDB backends:

| Variable | MongoDB Behavior |
|---|---|
| `FERRUM_DB_TYPE` | Set to `mongodb` |
| `FERRUM_DB_URL` | MongoDB connection string (`mongodb://` or `mongodb+srv://`) |
| `FERRUM_DB_POLL_INTERVAL` | Polling interval in seconds (same as SQL) |
| `FERRUM_DB_CONFIG_BACKUP_PATH` | On-disk JSON backup served if the initial config load fails transiently after connect. Filtered to `FERRUM_NAMESPACE` before validation, so a multi-namespace export is safe to use. Unlike SQL backends, MongoDB has no lazy-pool connect-time bootstrap: if every configured Mongo URL is unreachable at startup the process exits rather than serving the backup |
| `FERRUM_DB_FAILOVER_URLS` | Comma-separated fallback MongoDB URLs (same pattern as SQL, but see [Failover](#failover) below) |
| `FERRUM_DB_SLOW_QUERY_THRESHOLD_MS` | Slow query warning threshold (same as SQL) |
| `FERRUM_DB_TLS_MODE` | MongoDB TLS policy: `disable`, `require`, or `verify-full` (see [TLS](#tls)) |
| `FERRUM_DB_TLS_CA_CERT_PATH` | CA certificate for server verification |
| `FERRUM_DB_TLS_CLIENT_CERT_PATH` | Client certificate for mTLS; may be an already-combined cert+key PEM when `FERRUM_DB_TLS_CLIENT_KEY_PATH` is omitted |
| `FERRUM_DB_TLS_CLIENT_KEY_PATH` | Client private key for mTLS when cert and key are supplied as separate files |

### SQL-Only Settings (Ignored for MongoDB)

These settings have no effect when `FERRUM_DB_TYPE=mongodb`:

| Variable | Why N/A for MongoDB |
|---|---|
| `FERRUM_DB_READ_REPLICA_URL` | SQL-only. MongoDB uses one authoritative client and Ferrum forces primary reads. |
| `FERRUM_DB_POOL_MAX_CONNECTIONS` | MongoDB driver manages its own connection pool internally |
| `FERRUM_DB_POOL_MIN_CONNECTIONS` | MongoDB driver manages its own connection pool internally |
| `FERRUM_DB_POOL_ACQUIRE_TIMEOUT_SECONDS` | MongoDB uses `FERRUM_MONGO_SERVER_SELECTION_TIMEOUT_SECONDS` instead |
| `FERRUM_DB_POOL_IDLE_TIMEOUT_SECONDS` | MongoDB driver manages idle connection eviction internally |
| `FERRUM_DB_POOL_MAX_LIFETIME_SECONDS` | MongoDB driver manages connection cycling internally |
| `FERRUM_DB_POOL_CONNECT_TIMEOUT_SECONDS` | Use `FERRUM_MONGO_CONNECT_TIMEOUT_SECONDS` instead |
| `FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS` | MongoDB has no per-statement timeout (use `maxTimeMS` in queries if needed) |

## Read Consistency

Ferrum's MongoDB config store uses primary reads for startup full loads,
incremental change-log polling, relationship reads, and admin reads.
If `FERRUM_DB_URL` includes a `readPreference` option, Ferrum logs a warning and
overrides it to primary when building the MongoDB client. This prevents replica
lag from hiding runtime config changes or advancing polling cursors against a
stale secondary.

When `FERRUM_MONGO_REPLICA_SET` is configured, startup and fallback full loads
run inside a snapshot transaction so proxies, consumers, plugin configs, and
upstreams come from one multi-collection view. A full-load query, decode, or
validation failure rejects the complete candidate and the gateway keeps serving
the last known-good runtime configuration. Standalone MongoDB deployments cannot
provide multi-collection snapshots; Ferrum uses sequential primary reads there
and rejects candidates only for errors and validation checks enforced by the
runtime load path, so concurrent writes can require a later poll to converge.

`FERRUM_DB_READ_REPLICA_URL` is SQL-only. MongoDB replica sets are still useful
for primary failover, transactions, and majority write concern; they are not a
Ferrum config-polling read-offload mechanism.

## Change-Stream-Triggered Reloads

Database mode normally learns about committed config changes on the next
`FERRUM_DB_POLL_INTERVAL` tick (default 30s). On a replica set you can opt into
a change-stream watcher that wakes that same poll loop as soon as a change
commits:

```bash
FERRUM_MONGO_REPLICA_SET=rs0
FERRUM_MONGO_CHANGE_STREAM_ENABLED=true
# Optional tuning
FERRUM_MONGO_CHANGE_STREAM_DEBOUNCE_MS=250
FERRUM_MONGO_CHANGE_STREAM_MAX_BACKOFF_SECONDS=30
```

### What it is (and is not)

The watcher is a **coalesced wake-up signal only**. It watches the durable
`config_changes` collection — not the resource collections — and it never reads
a resource document, decodes a change payload, advances the accepted sequence
cursor, or publishes a runtime config generation. Each wake-up runs exactly the
authoritative cursor-based incremental/full reload path that a periodic tick
would have run, with the same validation, the same last-good retention on
rejection, and the same unchanged cursor on rejection.

That design makes the failure modes uninteresting by construction:

| Situation | Result |
|---|---|
| Duplicate or out-of-order notifications | Harmless — the sequence cursor decides what is applied |
| A malformed or unexpected event | Harmless — the payload is never read; only "something changed" is used |
| A missed event (watcher down, history lost, defect) | Repaired by the next periodic poll; nothing is skipped |
| Burst of mutations | Coalesced into one reload per `FERRUM_MONGO_CHANGE_STREAM_DEBOUNCE_MS` window |
| Reload rejected by validation | Identical to polling: last known-good config keeps serving, cursor unchanged, backoff applies |
| Standalone MongoDB, or failover onto a non-replica-set topology | Watcher is not started (or marks itself `unsupported_topology`); periodic polling continues unchanged |

Namespace isolation is enforced server-side: the change stream matches only
`config_changes` inserts whose `namespace` equals `FERRUM_NAMESPACE`, so a
co-tenant namespace's mutations neither wake nor are visible to this gateway.
Retention-compaction deletes are excluded, so pruning cannot manufacture reload
work.

### Reconnect, invalidation, and shutdown

A resume point is retained **in memory only** — never persisted, never logged.
On primary election, connection loss, or any stream error the watcher marks
itself degraded, raises one wake-up so the authoritative poll closes whatever
gap may exist, and reconnects with exponential backoff from 1s to
`FERRUM_MONGO_CHANGE_STREAM_MAX_BACKOFF_SECONDS` with ±25% jitter. Backoff
escalates across open-then-immediate-error/end cycles; it resets to the initial
delay only after a watch session has delivered at least one usable event, not
merely because `watch()` opened successfully. If the resume point falls out of
the oplog (`ChangeStreamHistoryLost`) or the collection is
dropped/renamed (invalidation), the token is dropped and the watch reopens from
now; the sequence cursor is what actually repairs the gap. Shutdown joins the
watcher task with the other background tasks.

Required MongoDB privileges: `changeStream` and `find` on the configured
database (both are included in `read`).

### Observability

Authenticated `GET /health` reports the watcher under
`database_polling.change_stream`, and `GET /admin/metrics` under
`database_polling.change_stream`. A disconnected watcher is a **reload-latency**
signal and does not force `status: degraded`, because polling still applies
committed changes.

`GET /metrics` exposes fixed-cardinality families (the only deployment label is
the configured gateway namespace; no resource IDs or URLs appear as labels):

- `ferrum_database_change_stream_connected`
- `ferrum_database_change_stream_degraded_reason{reason="none|connect_failed|stream_error|history_lost|invalidated|unauthorized|unsupported_topology|stopped"}`
- `ferrum_database_change_stream_events_total`
- `ferrum_database_change_stream_reconnects_total`
- `ferrum_database_change_stream_invalidations_total`
- `ferrum_database_change_stream_history_losses_total`

Counters refresh on watcher state transitions and on every completed poll, so
they can lag a scrape by at most one poll interval.

Scope: database mode only. Control-plane (`cp`) mode opens no change stream: its
distribution loop polls on the periodic interval and, with a replica set, soon
after an admin write that the same control plane took.

## Failover

### Native Replica Set Failover (Preferred)

When using a MongoDB replica set, the driver handles failover automatically. List all members in the connection string:

```bash
FERRUM_DB_URL="mongodb://mongo1:27017,mongo2:27017,mongo3:27017/ferrum?replicaSet=rs0"
FERRUM_MONGO_REPLICA_SET=rs0
```

If the primary goes down, the driver automatically discovers and connects to the new primary after election. **No `FERRUM_DB_FAILOVER_URLS` needed** — this is the key difference from SQL backends.

### SRV Record Failover (Atlas / DNS-based)

MongoDB Atlas and DNS-based deployments use SRV records for automatic topology discovery:

```bash
FERRUM_DB_URL="mongodb+srv://user:pass@cluster0.abc123.mongodb.net/ferrum"
```

The driver resolves SRV records to discover all replica set members. No additional failover configuration needed.

### FERRUM_DB_FAILOVER_URLS (Standalone Fallback)

`FERRUM_DB_FAILOVER_URLS` still works with MongoDB for standalone (non-replica-set) endpoints that expose the same authoritative dataset:

```bash
FERRUM_DB_URL="mongodb://primary-mongo:27017"
FERRUM_DB_FAILOVER_URLS="mongodb://backup-mongo:27017"
```

Do not point these URLs at independent, unreplicated datasets: no datastore lock or
write can serialize two divergent databases. For replica sets, list all members
in the primary URL instead of using `FERRUM_DB_FAILOVER_URLS`.

## TLS

MongoDB TLS can be configured two ways. See [docs/database_tls.md](database_tls.md#mongodb) for full details.

**Driver limitation:** the Rust `mongodb` driver always builds its own rustls crypto provider, so MongoDB TLS connections do not follow Ferrum's pinned key-exchange group order or `FERRUM_TLS_AEAD_BACKEND`, unlike PostgreSQL and MySQL. See [Rustls CryptoProvider and Key-Exchange Order](database_tls.md#rustls-cryptoprovider-and-key-exchange-order).

### Approach 1: FERRUM_DB_TLS_* Environment Variables (Recommended)

Uses the canonical database TLS env vars. MongoDB supports `disable`, `require`, and `verify-full` here; use URI options for more specialized driver TLS settings.

```bash
FERRUM_DB_TLS_MODE=verify-full
FERRUM_DB_TLS_CA_CERT_PATH=/certs/ca.pem
FERRUM_DB_TLS_CLIENT_CERT_PATH=/certs/client.crt    # mTLS
FERRUM_DB_TLS_CLIENT_KEY_PATH=/certs/client.key      # mTLS
```

`FERRUM_DB_TLS_MODE=require` enables encrypted MongoDB connections but allows invalid server certificates. `FERRUM_DB_TLS_MODE=verify-full` enables TLS and validates the server certificate chain, using `FERRUM_DB_TLS_CA_CERT_PATH` when provided. An expiration while the gateway runs can go unnoticed; see [Server Certificate Expiration](database_tls.md#server-certificate-expiration).

**Note:** MongoDB requires client cert + key in a single PEM file. Set only `FERRUM_DB_TLS_CLIENT_CERT_PATH` when it already points to a combined PEM, or provide separate cert/key files and the gateway automatically combines them into an owner-scoped temporary PEM. Generated PEMs use restrictive permissions, remain available while the active MongoDB driver client may need them, and are removed automatically after the owning connection bundle is dropped.

### Approach 2: Connection String Options

```bash
FERRUM_DB_URL="mongodb://host:27017/ferrum?tls=true&tlsCAFile=/certs/ca.pem&tlsCertificateKeyFile=/certs/client-combined.pem"
```

Configure MongoDB TLS in exactly one source: either the `FERRUM_DB_TLS_*` environment variables **or** connection-string TLS options — not both. If `FERRUM_DB_TLS_MODE` is set and any configured MongoDB URI (`FERRUM_DB_URL` or a `FERRUM_DB_FAILOVER_URLS` entry) also carries TLS options (a `tls`/`ssl` query parameter or the implicit-TLS `mongodb+srv://` scheme), the gateway fails startup with a conflict error rather than silently letting one source win. Unset `FERRUM_DB_TLS_MODE` when you want the connection string to be authoritative.

### X.509 Certificate Authentication

For passwordless authentication using client certificates:

```bash
FERRUM_MONGO_AUTH_MECHANISM=MONGODB-X509
FERRUM_DB_TLS_MODE=verify-full
FERRUM_DB_TLS_CA_CERT_PATH=/certs/ca.pem
FERRUM_DB_TLS_CLIENT_CERT_PATH=/certs/client.crt
FERRUM_DB_TLS_CLIENT_KEY_PATH=/certs/client.key
```

## Replica Sets and Transactions

### When You Need a Replica Set

| Feature | Standalone | Replica Set |
|---|---|---|
| Single-document CRUD | Atomic | Atomic |
| Multi-document operations (e.g., delete proxy + plugins) | Hand-managed proxy deletes use fail-safe sequential ordering; direct API-spec-owned proxy deletes are **rejected with `501` before mutation** | Transactional (ACID) via `ClientSession::start_transaction` |
| `POST /batch` (all-or-nothing config graph) | **Rejected with `501` before any mutation** | Supported — the whole graph commits in one transaction |
| `POST`/`PUT`/`DELETE /namespaces` (registry CRUD) | **Rejected with `501` before any mutation** | Supported — the whole tenant mutation commits in one transaction |
| Change-stream-triggered config reloads | Not available (periodic polling only) | Available, opt-in via `FERRUM_MONGO_CHANGE_STREAM_ENABLED` |
| Read preference routing | Not available | Available to other clients (Ferrum's config store always reads from the primary) |
| Automatic failover | Not available | Automatic |

For production, a **replica set is strongly recommended**. Setting `FERRUM_MONGO_REPLICA_SET` (or `?replicaSet=...` in the connection string) enables true multi-document ACID transactions for `delete_proxy` / `update_proxy` — the proxy document, its proxy-scoped plugin configs, API-spec owner metadata and generated upstreams when applicable, config-change records, and the orphaned-proxy_group cleanup all commit atomically.

It is also **required for `POST /batch`**. That endpoint guarantees the submitted
dependency graph is applied all-or-nothing (issue #2401), which needs a single
transaction spanning consumers, upstreams, proxies, and plugin configs.
`startTransaction` is rejected on a standalone `mongod`, and a config graph has no
single-document representation to swap atomically instead, so a standalone
deployment is refused with `501 Not Implemented` **before any mutation** rather
than applying part of a graph. Individual resource endpoints
(`POST /proxies`, `POST /consumers`, …) are unaffected. See
[docs/admin_batch_api.md](admin_batch_api.md#atomicity-guarantee).

A batch is bounded by Ferrum's 1 MiB admin request-body limit, by MongoDB's
16 MiB per-document / per-oplog-entry limit (a transaction spans as many oplog
entries as it needs, so this is not a cap on the whole transaction), and by
`transactionLifetimeLimitSeconds`. A request that exceeds any of them fails
atomically (nothing applied); split very large imports into several
`POST /batch` requests, each atomic on its own. See
[docs/admin_batch_api.md](admin_batch_api.md#atomicity-guarantee).

Without a replica set, hand-managed proxies still use a fail-safe sequential
ordering: the proxy document is deleted **before** its plugin configs, so a
partial failure can only leave orphaned plugin configs (no proxy references
them). Orphans are recoverable; the reverse order could leave a proxy
referencing deleted plugin_config IDs, which validation would reject on every
polling cycle until manually cleaned up.

Namespace registry CRUD (`POST /namespaces`, `PUT /namespaces/{name}`,
`DELETE /namespaces/{name}`, issue #3955) has the same requirement. A rename or
confirmed cascade delete spans the registry document, every live resource
document, the consumer identity index, the gateway trust bundle, the tenant's
route-bucket lock documents, and the polling change records; and every registry
mutation re-verifies its namespace-admission leases *inside* the committing
transaction so a lost or stolen lease can never produce a durable write.
The backend also requires the exact canonical lease-key sequence (global
`!namespace-registry` first, then affected names sorted and de-duplicated)
before opening that transaction; an incomplete or substituted set is the same
retryable lost-lease refusal. Fresh initialization seeds canonical `ferrum` only when the registry is empty.
Live registry mutations preserve at least one registry row, so later startups
do not reseed a deleted default. Startup does not materialize resource-derived
names or maintain a compatibility marker. This single-document initialization
also works on standalone MongoDB; registry CRUD still requires a replica set.

Registry lookups and vacancy checks scan both durable `_id` and embedded `name`,
then require them to agree; a split identity is typed corruption, never an
absent name that create or rename may reuse. Confirmed cascade delete scans both
the embedded `namespace` field and the durable key identity for consumers, the consumer
identity index, and the gateway trust bundle, and aborts as typed registry
corruption if those identities disagree, so a key-only or mismatched document
cannot be ignored or deleted under the wrong tenant. Rename uses the same
split-identity scan for the gateway trust bundle before rewriting anything:
`_id` and embedded `namespace` must agree with the source namespace; the
separate operator-chosen resource `id` must be a nonempty string and is
preserved. Otherwise the whole transaction aborts as typed corruption and never
rewrites another tenant's document. Historical `audit_events` documents are
retained, but rename bulk-rewrites their authorization-scoping `namespace` so
the history follows the tenant and cannot be disclosed to a caller authorized
for a later reuse of the old name. The immutable `namespace_at_event` field
keeps the namespace recorded when the event occurred and is never rewritten.
Last-remaining protection is a remaining **registry document**, not
the GET union of derived resource names: ordinary resource CRUD is not
serialized by the global registry lease and does not insert registry documents.
Neither guarantee is available on a standalone `mongod`, so all three write
operations return `501 Not Implemented` before touching anything and name
`FERRUM_MONGO_REPLICA_SET` (or the `replicaSet` URL option) as the remediation.
`GET /namespaces` and `GET /namespaces/{name}` remain available, and SQL
backends are unaffected.

`POST /restore` shares that strict cascade. Its destructive clear of `consumers`
and `consumer_identity_index` validates each document's durable
`_id = "{namespace}:{suffix}"` against the embedded `namespace` and identity
value first, and deletes only the identities it validated. A split identity
(which only a hand-edited database or an out-of-band writer can produce) aborts
the restore as typed registry corruption (redacted `500`, rolled back, prior
configuration retained) instead of being deleted blindly. Deleting a
document whose durable key belongs to another tenant would be a cross-tenant
deletion, and ignoring it would leave the target namespace half-cleared before
the import, so this check is deliberately fail-closed. Repair or deliberately
remove the offending document and re-run the restore.

A full, unfiltered `GET /backup` also carries the exported namespace's registry
document as the `namespace_registry` section (its `name` and `description`;
filtered and cached-fallback exports omit it). `POST /restore` applies it only
when `name` is the target namespace, so restore never transplants a source
tenant's description into a different namespace, and registry timestamps are
never exported. A registry document that already matches the backup is not
rewritten, so an unchanged backup (including the seeded `ferrum` row) restores
on a standalone `mongod`. A backup that would change the registry document is
refused with `501` before anything is deleted, because standalone MongoDB
cannot write the registry atomically: configure `FERRUM_MONGO_REPLICA_SET`, or
remove the `namespace_registry` section to restore the configuration alone. See
[admin_backup_restore.md](admin_backup_restore.md) for the full rules.

A direct `DELETE /proxies/{id}` for an API-spec-owned proxy is different: its
ownership cascade spans the proxy, scoped plugins, the `api_specs` owner
document, generated upstreams, and their `config_changes`. Standalone MongoDB
returns `501 Not Implemented` before the first ownership-graph mutation and
names `FERRUM_MONGO_REPLICA_SET` (or the `replicaSet` URL option) as the
remediation. The response is redacted and no resource IDs, BSON documents, or
database URL are exposed. Ordinary hand-managed proxy deletion remains
available.

### Minimum Replica Set (Development)

```bash
# Start a single-node replica set for development
docker run -d --name mongo-rs -p 127.0.0.1:27017:27017 mongo:9 --replSet rs0

# Wait for mongod to accept connections
until docker exec mongo-rs mongosh --quiet --eval "db.adminCommand('ping').ok" >/dev/null 2>&1; do sleep 1; done

# Initiate with an explicit member address the HOST can reach. A bare
# rs.initiate() advertises the container hostname, which a client on the host
# cannot resolve, so replica-set discovery from the host would fail even
# though the seed localhost:27017 connects.
docker exec mongo-rs mongosh --quiet --eval \
  'rs.initiate({_id: "rs0", members: [{_id: 0, host: "localhost:27017"}]})'

# Wait until the member has been elected primary
until docker exec mongo-rs mongosh --quiet --eval "db.hello().isWritablePrimary" | grep -q true; do sleep 1; done

# Configure Ferrum Edge (running on the host)
FERRUM_DB_URL="mongodb://localhost:27017/ferrum?replicaSet=rs0"
FERRUM_MONGO_REPLICA_SET=rs0
```

`localhost:27017` works as the member address here because it resolves to the
same mongod both inside the container and, through the published port, on the
host. This only suits a single-node development set with Ferrum on the same
host. If Ferrum runs in another container, use a member hostname both sides
can resolve, such as a shared Docker network alias. Alternatively, for this
single-endpoint development case only, append `&directConnection=true` to the
URL to skip discovery. Do not use `directConnection=true` for the production
replica set below, where the driver must discover and fail over between
members.

### Production Replica Set

A production MongoDB replica set typically has 3+ members:

```bash
FERRUM_DB_URL="mongodb://mongo1:27017,mongo2:27017,mongo3:27017/ferrum?replicaSet=rs0&w=majority"
FERRUM_MONGO_REPLICA_SET=rs0
FERRUM_MONGO_DATABASE=ferrum
```

The `w=majority` write concern ensures writes are acknowledged by a majority of members before returning, providing durability guarantees.

### Concurrent-Write Admission Hardening (issue #2122)

Admission checks that cannot be expressed as unique indexes (host-overlap route uniqueness, upstream reference integrity) are check-then-write and therefore raceable. The gateway hardens them differently per topology:

**Replica set (full serialization):**

- **Route uniqueness (DB-H1)** — `create_proxy`/`update_proxy` transactions first upsert a nonce document in the `proxy_route_locks` collection (`_id = "{namespace}:{route_key_hash}"`), then re-run the host/listen-path uniqueness check *inside* the transaction. Two concurrent transactions touching the same route bucket write-conflict on the lock document; the driver aborts and retries one, serializing them — the Mongo analogue of SQL's `SELECT ... FOR UPDATE` lock row.
- **Upstream references (DB-H4)** — proxy writes that reference an upstream upsert a nonce document in `upstream_ref_guards` (`_id = "{namespace}:{upstream_id}"`) and verify the upstream exists in-session; `delete_upstream` writes the same guard document and runs its referencing-proxy checks inside its transaction. A concurrent create-referencing-proxy and delete-upstream pair write-conflict on the guard and serialize. The upstream document itself is never modified.

**Standalone (convergent post-write reconciliation):** without transactions the gateway performs the check again *after* the write. Route conflicts resolve by deterministic loser-yield on `(created_at, _id)` — the losing document removes/restores itself and the request gets a 409; upstream delete-vs-reference races re-check after the delete and restore the upstream if a reference appeared. Every interleaving of one concurrent pair converges, but a narrow residual window remains — **replica sets are required for full concurrent-write safety**, consistent with the incremental-polling and multi-document-atomicity requirements above.

Consumer identity uniqueness (issue #2121 — `id`/`username`/`custom_id` share one keyspace per namespace) needs no lock documents: it is enforced atomically by the `consumer_identity_index` collection's `_id = "{namespace}:{identity_value}"` uniqueness, reserved *before* the consumer write on standalone deployments and written in the same transaction on replica sets. Consumer documents themselves use `_id = "{namespace}:{id}"`, making consumer ids per-namespace.

**Standalone crash-orphan limitation (issue #2987):** if a process dies after committing identity reservations but before the consumer document lands, those reservations remain and 409 any *different* consumer that claims the same identity values. Same-owner retries heal in-band via E11000 adoption (the conflicting docs are treated as already reserved by that consumer id). Ferrum does **not** automatically delete reservations whose consumer document is absent at startup: the migration lease serializes migration runners only, not normal consumer CRUD, so a point-read "consumer missing" observation can race a live reserve-first create on another serving node and would drop that create's uniqueness guard. Prefer permanent conservative lockout (or manual mongosh removal of a confirmed orphan) over corrupting uniqueness. A generation/lease takeover protocol would be required for safe automatic different-owner reclamation.

mTLS `san_dns` identity admission uses a separate majority-durable,
non-expiring namespace mutex in `mtls_dns_admission_locks`. The connection
bundle that acquires the mutex is pinned through the authoritative candidate
read, protected mutation, and owner-qualified release; reconnect/failover is
deferred while that generation is pinned. A cancelled, timed-out, or failed
future before any protected mutation is dispatched starts bounded,
owner-qualified mutex cleanup and releases the generation pin when cleanup
settles. A cancellation after a mutation was dispatched has an uncertain write
outcome, so Ferrum retains the MongoDB mutex document instead of deleting the
fence from `Drop`, and records an explicit process-local **admission fence**
for that namespace (issue #7031). See
[Retained mTLS DNS admission fences](#retained-mtls-dns-admission-fences).
Definitive server rejections (including a
duplicate-key loser) and definitively aborted transactions explicitly settle
and release the mutex; they do not create a permanent operator-recovery fence.
A settled operation also releases its process-local connection-generation pin
when owner-qualified mutex cleanup fails or loses its acknowledgement. The
durable document remains fail-closed when it still exists, cleanup status is
logged for operator recovery, and reconnect/failover can recover the process.
An uncertain protected mutation retains the durable mutex and the namespace
fence, but not the connection-generation pin.
Cleanup that runs *after* a confirmed commit never changes the response: the
release is logged (namespace and lock label only) and the durable result is
still reported as success, so an all-or-nothing `POST /batch` cannot answer
"failed" for a graph that exists and invite a colliding retry. Every remaining
mutex in that batch is released in the same pass, so one failed release cannot
strand the others' locks or connection pins.
A restore keeps one pin and owner from its pre-clear rollback snapshot through
the clear, all import batches, and any compensating replay. Credential endpoints
likewise acquire that owner before reading the Consumer and borrow it for the
write, so an unrelated credential update cannot resurrect a concurrently
rotated mTLS identity from a stale full-Consumer snapshot.
If a replica-set clear returns `UnknownTransactionCommitResult`, an immediate
read that still sees the pre-restore resource counts does not prove abort: the
delayed commit can become visible later on another pooled connection. Ferrum
therefore retains the owner-qualified fence and the namespace admission fence
for manual recovery instead of admitting writes that the delayed clear could
erase.

Both lock/guard collections hold tiny nonce documents (one per route bucket / referenced upstream) and are created explicitly at migration time: a cross-shard write transaction cannot create a collection implicitly, and concurrent first writes inside transactions can conflict.

#### Retained mTLS DNS admission fences

A dispatched mutation whose outcome is unknown (cancelled future, network,
write-concern, or `UnknownTransactionCommitResult` error) may still commit.
While that is possible this process must not admit a conflicting mTLS DNS
identity into the same namespace — on the original topology, or on any
topology a later reconnect or failover publishes, where the durable mutex
document may be absent. Ferrum therefore keeps a per-namespace fence:

- The fence is recorded before the guard's `connection_generation` read pin is
  released, and every admission checks it while holding its own generation pin.
  mTLS DNS admissions for the fenced namespace (single writes, batch, restore,
  namespace rename/delete) fail closed with a redacted `503` on every topology.
  Other namespaces are unaffected.
- The fence does **not** pin the connection generation, so primary reconnect
  and `FERRUM_DB_FAILOVER_URLS` failover keep working. (Earlier builds held the
  generation pin for the rest of the process, so one ambiguous write disabled
  failover until restart.)
- A multi-step guard (restore / clear + replay) whose borrowed mutation became
  uncertain is converted into the same fence when its owner releases or
  abandons it. A *settled* multi-step guard hands its generation pin to a
  cancellation-safe cleanup state before awaiting the owner-qualified lock
  delete: if that delete errors, or the release is cancelled (for example by
  the Admin 5-second cleanup timeout, which is shorter than the driver's
  default server selection), the generation pin is still released and the
  namespace is fenced (`uncertain_cleanup`) because the lock may still exist.
- **Exit:** verify the write outcome, then remove the exact owner-qualified
  document from `mtls_dns_admission_locks` on the original database. The next
  admission attempt for the namespace re-verifies each retained fence with a
  majority, primary read through the **original** connection bundle (one
  shared 5-second deadline for the whole pass over that namespace's retained
  fences, before the generation pin is taken) and clears it only when the
  owner-qualified document is proven absent. A probe error, timeout, or a
  still-present document keeps the fence; absence on a different failover
  topology never clears it. No restart is required. If the original topology is
  permanently gone, the fence stays until the process is restarted after
  operator reconciliation.
- **Known limitation:** the exit probe always requests `readConcern:
  "majority"` so a delete that could still roll back never clears a fence. A
  deployment that rejects majority read concern (some MongoDB-compatible
  services, or a primary-secondary-arbiter replica set with
  `enableMajorityReadConcern: false`) makes every probe unverifiable, so its
  fences clear only when the process restarts after operator reconciliation.
  Reconnect and failover are unaffected.
- **Visibility:** authenticated `/health` reports
  `database.mtls_dns_admission_fence` (`fenced`, `retained_fences`,
  `namespaces`, `oldest_retained_since_unix_ms`) while any fence is retained,
  and `/metrics` exports the
  `ferrum_database_mtls_dns_admission_fences_retained` gauge.

The fence is process-local; other admin processes are fenced only by the
durable mutex document on the topology they are connected to.

## Managed Services

### MongoDB Atlas

```bash
FERRUM_DB_TYPE=mongodb
FERRUM_DB_URL="mongodb+srv://ferrum-user:password@cluster0.abc123.mongodb.net/ferrum?retryWrites=true&w=majority"
FERRUM_MONGO_DATABASE=ferrum
# No FERRUM_MONGO_REPLICA_SET needed — Atlas handles this via SRV
# No FERRUM_DB_TLS_* needed — Atlas enables TLS by default via mongodb+srv://
```

Atlas automatically provides:
- TLS encryption (via `mongodb+srv://`)
- Replica set topology discovery (via DNS SRV records)
- Read preference routing
- Automatic failover

### AWS DocumentDB

AWS DocumentDB is MongoDB-compatible but has some differences:

```bash
FERRUM_DB_TYPE=mongodb
FERRUM_DB_URL="mongodb://ferrum-user:password@docdb-cluster.cluster-xxxx.us-east-1.docdb.amazonaws.com:27017/ferrum?retryWrites=false"
FERRUM_MONGO_DATABASE=ferrum
FERRUM_DB_TLS_MODE=verify-full
FERRUM_DB_TLS_CA_CERT_PATH=/certs/rds-combined-ca-bundle.pem
```

**DocumentDB differences:**
- `retryWrites=false` required (DocumentDB doesn't support retryable writes)
- Download the [Amazon RDS CA bundle](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html) for TLS verification
- When using `FERRUM_DB_TLS_MODE` and `FERRUM_DB_TLS_CA_CERT_PATH`, leave URI TLS options such as `tls=true` out of `FERRUM_DB_URL` so Ferrum builds the MongoDB driver's TLS options from the env settings.
  If you configure TLS in the URI instead, include `tlsCAFile` in the URI and omit the env CA path.
- Change streams require enabling them on the cluster parameter group before
  `FERRUM_MONGO_CHANGE_STREAM_ENABLED=true` can connect. Until then the watcher
  reports `degraded_reason` and periodic polling stays authoritative
- **Migration lease uses the client clock on DocumentDB.** On real MongoDB the
  migration lease evaluates expiry and stamps timestamps from MongoDB *server*
  time (an aggregation-pipeline `$$NOW` update), so replica clock skew can never
  stomp an active lease. DocumentDB does not support aggregation-pipeline-form
  updates, so Ferrum detects that rejection on the first lease acquire and
  transparently falls back to a classic operator update stamped from the
  *client* clock for that migration run. Ownership fencing, the 120s lease
  window, and safe release are unchanged, but the lease is only skew-safe to the
  extent your DocumentDB replicas keep their clocks in sync (use NTP). This
  affects concurrent startups running index migrations, not steady-state
  proxying.

### Azure Cosmos DB (MongoDB API)

The request-unit (RU) offering is **not supported**. Microsoft's compatibility
pages list three gaps:

- Sparse indexes are not supported, and partial indexes must be unique.
  Ferrum's migration plan (`src/config/mongo_index_plan.rs`) needs both
  kinds, so `migrate up` fails.
- Multi-document transactions cannot span collections, and Ferrum's
  replica-set batch and config-load paths use them.
- Server versions 4.2 and older report a wire version below the `mongodb` 3.9
  driver's floor of 9.

The vCore offering (now Azure DocumentDB) is wire-compatible but untested. If
you evaluate it, run `FERRUM_MODE=migrate FERRUM_MIGRATE_ACTION=up` against a
scratch database first and confirm that every index is created. A vCore
connection string looks like this:

```bash
FERRUM_DB_TYPE=mongodb
FERRUM_DB_URL="mongodb+srv://ferrum-user:password@ferrum-cluster.mongocluster.cosmos.azure.com/?tls=true&authMechanism=SCRAM-SHA-256&retryWrites=false"
FERRUM_MONGO_DATABASE=ferrum
```

## Kubernetes Deployment

### MongoDB with Ferrum Edge on Kubernetes

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ferrum-edge
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: ferrum-edge
  template:
    metadata:
      labels:
        app.kubernetes.io/name: ferrum-edge
    spec:
      containers:
        - name: ferrum-edge
          image: docker.io/ferrumedge/ferrum-edge:1.4.0
          ports:
            - containerPort: 8000  # Proxy
            # No admin port: admin binds 127.0.0.1 inside the pod by default.
          env:
            - name: FERRUM_MODE
              value: database
            - name: FERRUM_DB_TYPE
              value: mongodb
            - name: FERRUM_DB_URL
              valueFrom:
                secretKeyRef:
                  name: ferrum-secrets
                  key: mongodb-url
            - name: FERRUM_MONGO_DATABASE
              value: ferrum
            - name: FERRUM_MONGO_REPLICA_SET
              value: rs0
            - name: FERRUM_ADMIN_JWT_SECRET
              valueFrom:
                secretKeyRef:
                  name: ferrum-secrets
                  key: admin-jwt-secret
            - name: FERRUM_LOG_LEVEL
              value: info
```

The Admin API listens on loopback inside the pod by default, so the example
declares no admin `containerPort` and a Service could not reach one. Use
`kubectl port-forward deploy/ferrum-edge 9000:9000` (which connects to the
pod's loopback) for operator access and an exec probe
(`["/app/ferrum-edge","health","-p","9000","--host","127.0.0.1"]`) for health
checks. To reach admin from other pods, set `FERRUM_ADMIN_BIND_ADDRESS=0.0.0.0`
together with one of the protections described in
[Kubernetes Deployment: Port Layout](kubernetes_deployment.md#port-layout):
admin TLS with plaintext disabled (`FERRUM_ADMIN_HTTP_PORT=0`),
`FERRUM_ADMIN_ALLOWED_CIDRS`, or the NetworkPolicy-backed
`FERRUM_ALLOW_INSECURE_ADMIN_HTTP=true` opt-in. Without one of them the gateway
refuses to start.

For MongoDB itself, consider using the [MongoDB Community Kubernetes Operator](https://github.com/mongodb/mongodb-kubernetes-operator) to manage replica sets.

## Document Keys and Namespaces

Every namespaced resource collection — `proxies`, `upstreams`, `plugin_configs`,
`api_specs`, and `consumers` — stores its documents under the composite durable
key

```
_id = "{namespace}:{id}"
```

matching the SQL `PRIMARY KEY (namespace, id)`. The namespace charset forbids
`:`, so the first `:` is an unambiguous delimiter and no two `(namespace, id)`
pairs can collide. A resource id is therefore unique **per namespace** rather
than globally: two tenants may each own a `payments` upstream, and one tenant
cannot reserve an id another tenant needs.

The serde-serialized `id` and `namespace` fields remain in every document, and
every read strips `_id` before deserializing. **Hand-written queries and
mongosh maintenance must build the composite key**, and any projection that
needs the bare resource id must ask for `id`, never `_id`:

```js
// Correct
db.upstreams.findOne({ _id: "tenant-a:payments", namespace: "tenant-a" })
db.proxies.find({ namespace: "tenant-a" }, { _id: 0, id: 1 })

// Wrong — matches nothing
db.upstreams.findOne({ _id: "payments" })
```

Plugin associations stay embedded in the proxy document's `plugins` array
(there is no `proxy_plugins` collection); because the proxy document is already
namespace-keyed, an association cannot bind across tenants. Namespace rename
moves these documents to a new `_id` with the same fail-closed split-identity
validation used for consumers: `_id`, the embedded `namespace`, and the `id`
field must agree, or the whole rename aborts as typed registry corruption.

## Schema and Migrations

MongoDB uses **indexes** instead of SQL table migrations. Indexes are created
automatically at startup or via `FERRUM_MODE=migrate` from the versioned,
forward-only plan in `src/config/mongo_index_plan.rs` (shared by `up`, dry-run,
and status):

```bash
FERRUM_MODE=migrate FERRUM_MIGRATE_ACTION=up \
  FERRUM_DB_TYPE=mongodb \
  FERRUM_DB_URL="mongodb://localhost:27017" \
  FERRUM_MONGO_DATABASE=ferrum \
  ferrum-edge run
```

`FERRUM_MIGRATE_ACTION=status` connects and compares live indexes with that
plan via `listIndexes` (present / missing / mismatched) without mutating;
it also reports required guard-collection shells and the recorded and binary
index-plan versions. Unreachable or unauthorized MongoDB fails the status
command.
`FERRUM_MIGRATE_DRY_RUN=true` prints the same plan without connecting.

Index creation is idempotent (`createIndex` is a no-op if the full index spec
already matches). `up` records the plan version it applied in the
`_ferrum_migrations` collection (`_id: "core_index_plan"`); a binary whose plan
version is older than the recorded one refuses to start or migrate, and an old
index is dropped only when a later plan version explicitly retires it by name.
See [docs/migrations.md](migrations.md#mongodb-migrations).

### Databases created by 0.9.x releases are refused

0.9.x releases never recorded an index-plan version. A 1.0.0 binary therefore
treats a database that holds a document in any Ferrum collection (`proxies`,
`consumers`, `plugin_configs`, `upstreams`, `api_specs`,
`gateway_trust_bundles`, `namespaces`, `config_changes`,
`consumer_identity_index`, `audit_events`) but has no `core_index_plan`
record as a 0.9.x database. Startup, `FERRUM_MIGRATE_ACTION=up` and
`FERRUM_MIGRATE_ACTION=status` refuse it before any write with
`migration history integrity check failed: kind=pre_release_database
backend=mongodb`, naming the collection and the rebuild-and-restore
procedure, the same outcome a 0.9.x PostgreSQL, MySQL or SQLite database gets.
Rebuild it: export each namespace with `GET /backup` from the 0.9.x
deployment, check each export with `ferrum-edge validate --backup`, point
1.0.0 at an empty database, and `POST /restore` each export (see
[upgrade_guide.md](upgrade_guide.md#every-09x-database-is-rebuilt-and-restored-7523)
and [admin_backup_restore.md](admin_backup_restore.md)). An empty database is
never refused, and every 1.0.0+ `up` writes its plan record before it creates
a collection or document, so a 1.x database always has one.

### Adding New Fields

New fields added to the Rust domain types (`Proxy`, `Consumer`, `Upstream`, `PluginConfig`) are automatically persisted to MongoDB via serde BSON serialization — no ALTER TABLE equivalent needed. From 1.0.0 onward, SQL backends instead need the column added by a new forward migration (`V002`+), since the `V001` baseline is frozen; releases before 1.0.0 folded such columns into `V001` and required a fresh database. See [migrations.md](migrations.md#schema-compatibility-policy). A new field that is queried still needs an index, added through the versioned index plan.

## Incremental Polling

MongoDB replica sets use the same durable incremental polling strategy as SQL backends:

1. **Startup:** A full load reads all runtime collections and seeds the latest accepted `config_changes.sequence`. Replica sets use a snapshot transaction; standalone deployments use sequential primary reads and only reject inconsistencies caught by the runtime load validation path.
2. **Subsequent polls:** Pollers read ordered `config_changes` documents after the accepted sequence cursor, collapse each resource to its final operation in the batch, and point-load changed IDs only.
3. **Deletion detection:** Deletes are delivered by durable `config_changes` delete records; normal incremental polling does not scan every runtime collection ID.
4. **Retention:** Old change records are compacted after the retained per-namespace window. If a poller's cursor is older than retained history, it falls back to the same full-load path and reseeds the sequence cursor.
5. **Fallback:** If incremental poll fails, Ferrum falls back to the same full-load path and rejects the candidate on any query, decode, or runtime load validation error.

The `config_changes` collection has `{namespace, sequence}` and `{sequence}` indexes so polling cost is proportional to the number of retained changes read, not total runtime resource count. Its `{namespace, resource_type, sequence}` index serves the [revision of the admin list endpoints](admin_api.md#paginationrevision-and-if_revision--snapshot-consistent-traversal).

### `config_changes.sequence` types

Ferrum writes `config_changes.sequence` as a 64-bit integer. Every reader —
incremental decode, the `latest_change_sequence` watermark, the all-scope
`latest_global_change_sequence` roll-up, and change-log compaction — accepts:

- `Int64` (BSON `long`) — what Ferrum itself writes;
- `Int32` (BSON `int`);
- `Double` (BSON `double`) **only** when the value is finite, non-negative,
  has no fractional part, and is at or below 2^53 (`9007199254740992`), the
  largest double that still names exactly one integer.

Everything else — a string, a negative or fractional number, a value beyond
2^53, or a missing field — is rejected, and the poll fails closed rather than
advancing the cursor past a record it could not read.

If you insert `config_changes` documents by hand, write
`NumberLong(<n>)`. `mongosh`'s default numeric literal
(`db.config_changes.insertOne({ sequence: 5, ... })`) is a `double`; an integral
double is accepted for compatibility with that shell default, but `NumberLong`
is the type Ferrum stores and the one to use.

Never choose `<n>` yourself — not `max(sequence) + 1`, not any other value.
Ferrum allocates every sequence from one counter document,
`config_change_counters` `{_id: "global"}`, with an atomic `$inc`, and never
checks `config_changes` for a value that is already used (the `sequence`
indexes are not unique). A hand-picked value that the counter has not handed
out is handed out again by the next Admin API write. Both records then share
one sequence, and every gateway whose cursor already reached it never reads the
Admin API write: the write is acknowledged (`201` with an
`x-ferrum-config-cursor` header) and stored, but not served until a restart or
another full reload, and no poll-failure metric reports it.

Reserve the sequence from the counter instead, in the same transaction as the
resource write and the change record. The counter update then serializes with
Ferrum's own writers, so records commit in sequence order, no poller moves its
cursor past a sequence that has not committed yet, and a change record can
never land after (and so override) a later Admin API write to the same
resource:

```javascript
const session = db.getMongo().startSession();
session.withTransaction(() => {
  const ferrum = session.getDatabase("ferrum");
  // Write the resource document here, inside this transaction.
  const { sequence } = ferrum.config_change_counters.findOneAndUpdate(
    { _id: "global" },
    { $inc: { sequence: NumberLong(1) } },
    { upsert: true, returnDocument: "after" },
  );
  ferrum.config_changes.insertOne({
    sequence,                     // already a NumberLong
    namespace: "ferrum",
    resource_type: "proxy",       // proxy | consumer | plugin_config | upstream | ...
    resource_id: "my-proxy",
    operation: "upsert",          // upsert | delete
    created_at: new Date().toISOString(),
  });
});
session.endSession();
```

If you cannot do all three in one transaction, write resources through the Admin API, or restart the
gateways (or otherwise force a full reload) after a direct write instead of
hand-writing a change record.

If change records were already written with hand-picked sequences, the counter
may be behind them, and the recipe above (like the next Admin API write) would
hand out one of those values again. Catch the counter up first, then restart
the gateways (or force a full reload) so a change that already reused a
sequence is served. Read from the primary, or a lagging secondary can miss the
newest hand-written record:

```javascript
const [top] = db.getSiblingDB("ferrum").config_changes
  .find({}, { sequence: 1 }).readPref("primary")
  .sort({ sequence: -1 }).limit(1).toArray();
if (top) {
  db.getSiblingDB("ferrum").config_change_counters.updateOne(
    { _id: "global" },
    { $max: { sequence: NumberLong(top.sequence.toString()) } },
    { upsert: true },
  );
}
```

A `sequence` value that no reader can decode does not wedge the gateway: the
full-reload fallback logs a warning and continues with a `0` watermark rather
than aborting, so fresh config is still published; the next incremental poll
re-reads the retained change log.

Every reader that takes the newest (or oldest) `config_changes` row by
`sequence` considers only rows whose `sequence` has a numeric BSON type: the
per-namespace watermark read after every Admin API write to wait for live
apply, the CP's namespace boundaries and All-scope watermark, the Admin list
revision, the deployment snapshot, and change-log compaction. BSON sorts every
non-numeric value (a string, an object, …) above every number, so without that
filter one such row would be the "newest" record on every read, and every
Admin write would answer `503` `sequence_unavailable` although it committed. A
non-numeric row is never a change Ferrum wrote and the incremental cursor never
matches it; delete it when convenient. A numeric value that is out of contract
(negative, fractional, or beyond 2^53) still fails these reads closed.

Standalone MongoDB does not provide multi-document transactions, so resource writes and their `config_changes` records cannot be made crash-atomic. Ferrum therefore forces standalone MongoDB pollers through the full-load fallback path instead of accepting an incremental cursor that could miss a resource mutation whose change record was not committed.
