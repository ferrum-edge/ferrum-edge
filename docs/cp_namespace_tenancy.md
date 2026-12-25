# Multi-namespace control plane (MESH-T2-A)

By default a Ferrum Edge control plane (CP) serves exactly one namespace, so
multi-tenant deployments would need one CP per namespace. A multi-namespace CP
removes that restriction with three pieces:

1. A CP **scope** (`FERRUM_CP_NAMESPACES`) that declares which namespaces the
   CP serves.
2. Per-namespace **broadcast partitioning** in the CP gRPC server so each
   DP only ever receives its own namespace's config.
3. A **JWT tenancy claim** (`ns`) that pins which namespaces a token bearer
   is authorised to subscribe to, independent of the CP scope. The claim is
   automatically required for `Set` and `All` scopes on both the CP↔DP gRPC
   config plane and the REST admin plane (issue #4529), so both planes treat
   namespace as the same authorisation boundary.

This document is the operator guide for adopting it. When neither
`FERRUM_CP_NAMESPACES` nor `FERRUM_CP_REQUIRE_NAMESPACE_CLAIM` is set, the CP
keeps the default single-namespace behavior.

## Env var reference

| Variable | Default | Description |
|---|---|---|
| `FERRUM_CP_NAMESPACES` | unset | Scope. Empty/unset = default single namespace (`FERRUM_NAMESPACE`). `*` = cluster-wide CP (discovers namespaces dynamically). CSV (`prod,staging`) = explicit set. |
| `FERRUM_CP_REQUIRE_NAMESPACE_CLAIM` | `false` | When `true`, every CP/DP configuration JWT must carry an `ns` claim. This remains optional only for `Single` scope; `Set` and `All` scopes require `ns` claims automatically even when this flag is `false`. |
| `FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH` | unset | **CP side.** Path to the namespace-bound verification credentials described in [Trust binding](#trust-binding-ghsa-3f2j-wwqw-grmg). **Required for `Set` and `All` scopes** — a multi-namespace CP refuses to start with only `FERRUM_CP_DP_GRPC_JWT_SECRET`. |
| `FERRUM_CP_DP_GRPC_JWT_KEY_ID` | unset | **DP / mesh / xDS client side.** JWS `kid` stamped on self-minted tokens, selecting which trust-bundle credential verifies them. |
| `FERRUM_DP_CP_GRPC_TOKEN_FILE` | unset | **Mesh / xDS client side; refused in `dp` mode.** Path to an externally issued bearer token presented instead of minting one. The node then holds no signing key at all. |
| `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM` | `false` (forced on for `Set`/`All` scopes) | REST-plane counterpart (issue #2120): when `true`, namespace-scoped **admin API** routes require the admin JWT (signed with `FERRUM_ADMIN_JWT_SECRET`) to carry an `ns` claim authorizing the `X-Ferrum-Namespace` value; violations are 403. Same claim shapes as the gRPC plane. Like `FERRUM_CP_REQUIRE_NAMESPACE_CLAIM`, this remains optional only for `Single` scope: `Set` and `All` scopes engage admin enforcement automatically (issue #4529), so admin tokens without an `ns` claim are refused on namespace-scoped routes. See `docs/admin_api.md`. |

On Kubernetes, `charts/ferrum-gateway` exposes both tenancy flags as first-class
values: `cp.requireNamespaceClaim` and `admin.requireNamespaceClaim` (default
`false` each). Neither value is needed to obtain enforcement on a multi-namespace
CP: setting `cp.namespaces` to more than one namespace (or `*`) engages the `ns`
claim requirement on both the gRPC and the admin plane on its own. The values
remain the way to require `ns` claims on a **single-namespace** CP.

> **Breaking on adoption.** Pointing an existing admin token at a CP whose
> `FERRUM_CP_NAMESPACES` names multiple namespaces now returns `403` on
> namespace-scoped admin routes (`/proxies`, `/consumers`, `/upstreams`,
> `/plugins/config`, `/api-specs`, `/batch`, `/backup`, `/restore`, `/audit`,
> `/gateway-trust-bundles`, `/gateway-trust` including `/gateway-trust/status`)
> unless the token carries an `ns` claim. Re-mint operator tokens with `ns`
> before widening the CP scope.

> **Ferrum namespaces and Kubernetes namespaces share names.** With admin
> enforcement on, an `operator` may set backend TLS material
> (`backend_tls_client_cert_path`, `backend_tls_client_key_path`,
> `backend_tls_server_ca_cert_path`) only to inline PEM, `system://`, or a
> `k8s://` Secret in the addressed namespace (see `docs/admin_api.md`). That
> Secret is read with the gateway's own ServiceAccount from the Kubernetes
> namespace with the same name as the Ferrum namespace, so name Ferrum tenant
> namespaces so they never coincide with a Kubernetes namespace the tenant must
> not read, such as `kube-system` or a platform namespace.

Both CP vars live in the *Control Plane / Data Plane (CP/DP)* section of
`ferrum.conf` next to `FERRUM_CP_BROADCAST_CHANNEL_CAPACITY`. The CP startup log
prints the resolved scope's shape: `CP mode: serving single namespace ...`,
`... N namespaces: [...]` with the namespace count, or
`... ALL namespaces (cluster-wide)`. The namespace names themselves are
configuration values and are withheld there (`<redacted scalar>`) under the
[diagnostic redaction](cli.md#diagnostic-redaction) rules, so compare the count
with the set you configured.

## Scope resolution

`FERRUM_CP_NAMESPACES` parses to one of three internal shapes:

- **`Single(ns)`** — the default. CP loads `FERRUM_NAMESPACE` from
  the database and serves only that namespace. DPs in other namespaces are
  rejected at subscribe time with `FAILED_PRECONDITION` and an error
  message naming both namespaces.

- **`Set({ns_a, ns_b, ...})`** — multi-tenant explicit set. CP loads each
  namespace independently and partitions deltas per namespace at broadcast
  time. DPs in unlisted namespaces are rejected. New namespaces require a
  CP rolling restart.

- **`All`** — cluster-wide. CP discovers namespaces from the database on
  every poll tick (`list_namespaces()`), so new tenants are picked up
  automatically. Because this is multi-tenant, every configuration surface
  requires an authenticated `ns` claim before serialising a snapshot.

Whitespace is trimmed; duplicates are deduplicated; `*` cannot be combined
with explicit entries (validation error).

For `Set` and `All`, the CP loads several namespaces at once within each
polling phase: incremental deltas, the pre-load change-sequence boundaries,
and full reloads. A phase finishes before the next one starts, so every
boundary is captured before any resource load. Results are merged in
namespace order, and one namespace's load failure never blocks the others.

The per-phase budget depends on the backend:

- **SQL** (PostgreSQL, MySQL, SQLite): a quarter of
  `FERRUM_DB_POOL_MAX_CONNECTIONS`, between 1 and 4. The default pool of 32
  allows 4; pools below 8 load namespaces one at a time. An in-flight full
  load holds one primary pool connection for its whole snapshot transaction;
  incremental loads and boundary reads hold a connection only for each query.
- **MongoDB**: up to 4. `FERRUM_DB_POOL_*` does not apply; size the driver
  pool with the URI `maxPoolSize` option (driver default 10), leaving room for
  admin traffic. Driver checkouts wait rather than time out, so a smaller pool
  only queues the extra loads.

## Per-namespace broadcast partitioning

A single broadcast channel shared by every DP would leak other namespaces'
resources onto the wire once a CP serves more than one namespace. The CP
therefore keeps a per-namespace `DashMap` of broadcast senders. Each subscriber connects to exactly one channel (its own namespace), so a
delta written into namespace A is invisible to subscribers in namespace B.
The initial snapshot is filtered to the DP's namespace before serialisation
— the wire never carries cross-namespace data.

The DP-side `dp_client::filter_config_to_namespace` filter still runs as a
defense-in-depth backstop: if a future CP regression were to bypass the
per-namespace filter, the DP would still drop the cross-namespace rows
before applying them. Both filters keep only resources (proxies, consumers,
plugin configs, upstreams, and namespace-qualified listener/TLS entries) whose
`namespace` equals the requested namespace.

### Memory footprint

A per-namespace broadcast channel is created the first time a DP subscribes
to that namespace. Each channel has `FERRUM_CP_BROADCAST_CHANNEL_CAPACITY`
slots (default 128; tokio rounds the value up to a power of two).

xDS ADS streams do not read that channel's payload. The first ADS subscription
to a namespace creates a second channel with the same number of slots that only
wakes them. Its slots hold no configuration, so it does not change the payload
sizing below. Without ADS subscriptions it does not exist.

Size memory by retained payload bytes, not by `sizeof(ConfigUpdate)`. Each
retained `ConfigUpdate` owns its heap payload: `config_json` (the serialized
namespace snapshot or delta), `trust_bundles_json`, and short version
strings. A slot therefore costs roughly its encoded message size. The
ConfigSync 16 MiB limit applies to each message; it is not a channel budget.

The worst case, with every slot occupied, is about:

```text
slots_per_channel × namespaces_with_subscribers × average retained payload
```

For example, 128 slots × 100 namespaces × 100 KiB payloads is 1,310,720,000
bytes (about 1.22 GiB) for the channels alone.

That is the full-occupancy figure. Actual occupancy is usually much lower:

- A send to a namespace with no subscribed DP retains nothing.
- A slot drops its value once every receiver that existed at send time has
  read it.
- Retention approaches capacity only while a subscriber is lagging. Lag
  recovery then sends a fresh full snapshot.

Each subscriber's stream also holds its own clone of the message it is
sending, which adds about one payload per connected DP on top of the channel
figure.

Operators running `*` scope against thousands of tenants, or serving large
snapshots, should lower `FERRUM_CP_BROADCAST_CHANNEL_CAPACITY` (for example
to 32) to bound the lagging-subscriber worst case.

## JWT tenancy claim

DP, native mesh, and xDS configuration JWTs carry an `ns` claim that pins
which namespaces the bearer is authorised to subscribe to. The claim accepts:

- a single string: `"ns": "prod"`
- an array of strings: `"ns": ["prod","staging"]`

The CP authorisation order is:

1. **Credential selection**: the JWS `kid` header selects which trusted
   verification credential must check the signature. `kid` is a *selector*,
   never a grant — naming another tenant's `kid` without holding that key
   fails step 2. A CP running a trust bundle rejects a token with no `kid`
   (`missing_key_id` — actionable for migration), an unknown one
   (`unknown_key_id`), or one whose `alg` is not the algorithm that credential
   was provisioned for (`algorithm_mismatch`). Unknown-key, algorithm-mismatch,
   and signature/claims-validation failures share one fixed outward
   `UNAUTHENTICATED` message so response text cannot enumerate the trusted
   inventory; internal diagnostics use the closed reason labels above.

2. **Standard JWT validation**: signature under the selected credential,
   `iss == FERRUM_CP_DP_GRPC_JWT_ISSUER`, `exp`/`iat`/`sub` present, `exp`
   not expired, and a present `nbf` already reached. Both time checks apply
   a 60-second clock-skew allowance (`GRPC_JWT_LEEWAY_SECONDS`): a token is
   accepted until `exp + 60s`, and from `nbf - 60s` when it carries `nbf`.
   An admitted configuration stream ends at that effective lease
   (`exp + 60s`) or at the independent
   `FERRUM_CP_GRPC_MAX_STREAM_LIFETIME_SECONDS` ceiling, whichever comes
   first (see [Authenticated stream lifetime](cp_dp_mode.md#authenticated-stream-lifetime)).
   Single-namespace CPs may still use the legacy fleet-wide HS256 secret
   here.

3. **Namespace resolution (server-derived)**: the authorised set is the
   intersection of
   - the credential's `namespaces` allow-list from *CP configuration* (the
     ceiling — absent only for the legacy shared secret),
   - the namespace encoded in the authenticated mTLS peer's SPIFFE identity,
     when the connection presents one, and
   - the token's own `ns` claim, when present.

   Every input can only remove namespaces. An empty intersection is
   `PERMISSION_DENIED` (`no_authorized_namespace`) at authentication time,
   before any tenant state is read.

4. **`ns` claim presence policy**: when the CP scope is `Set` or `All`, or
   when `FERRUM_CP_REQUIRE_NAMESPACE_CLAIM=true`, a JWT that does not carry an
   `ns` claim is rejected with `PERMISSION_DENIED` — even if a trust-bundle
   credential or SPIFFE peer already produced a non-empty effective set. A
   server-derived ceiling must never make a missing claim look present.
   Missing claims remain compatible only for `Single` scope with the flag
   unset; in that case the effective credential ∩ peer bound still applies.

5. **Requested-namespace authorisation**: if the requested namespace is NOT in
   the resolved (effective) set, reject with `PERMISSION_DENIED`. This is the
   most-restrictive gate — even if the CP scope would otherwise allow the
   namespace, a restrictive credential or claim wins.

6. **CP scope authorisation**: if the requested DP namespace is not
   covered by `FERRUM_CP_NAMESPACES` (or `FERRUM_NAMESPACE` in
   single-namespace mode), reject with `FAILED_PRECONDITION`.

Malformed `ns` claims are rejected as authentication failures. Empty
strings, non-string values, or arrays containing non-strings are not treated
as "missing" because that would let ambiguous tokens fall back to legacy
single-namespace compatibility.

Self-minted DP tokens (the `connect_and_subscribe` path in
`src/grpc/dp_client.rs`) and native mesh-client tokens
(`src/modes/mesh/config_consumer/native_client.rs`) embed a single-string
`ns` claim from the process' own `FERRUM_NAMESPACE`, so data planes and mesh
nodes continue to work out of the box even when the CP runs with
`FERRUM_CP_REQUIRE_NAMESPACE_CLAIM=true`. Operator-minted tokens that should
grant access to multiple namespaces should embed the claim as an array. xDS
ADS has no explicit namespace request field, so multi-tenant xDS accepts only
a single resolved namespace; an ambiguous multi-namespace resolution is
rejected.

**The `ns` claim is not, by itself, an authorization boundary.** It is
whatever the token's signer wrote. It becomes a boundary only once the signing
authority is bound to a namespace set the signer cannot change — which is what
the next section describes.

## Trust binding (GHSA-3f2j-wwqw-grmg)

### The problem

`FERRUM_CP_DP_GRPC_JWT_SECRET` is symmetric and fleet-wide. Every data plane,
mesh node, and xDS client that *presents* a token also holds the key that
*mints* one. Verifying that signature proves possession of a key every tenant
already has; it cannot establish that the signer was entitled to the namespace
it wrote into `ns`. A compromised tenant-A node could re-sign
`ns = "tenant-b"` and subscribe to tenant B's ConfigSync, native mesh, or xDS
configuration. Issuer pinning, short expiries, and requiring the `ns` claim do
not help — the attacker is a valid signing authority for all of them.

### The binding

Authorization is now derived from control-plane configuration, not from the
token. `FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH` points at a JSON document:

```json
{
  "version": 1,
  "keys": [
    {
      "kid": "tenant-a",
      "algorithm": "ES256",
      "public_key_path": "/etc/ferrum/trust/tenant-a.pub",
      "material_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "namespaces": ["tenant-a"]
    },
    {
      "kid": "tenant-b",
      "algorithm": "HS256",
      "secret_env": "FERRUM_TENANT_B_CP_DP_SECRET",
      "namespaces": ["tenant-b", "tenant-b-stage"]
    }
  ]
}
```

- `kid` is matched against the JWS header and selects **which key verifies the
  signature**. It authorizes nothing on its own.
- `namespaces` is the **ceiling**, fixed by CP configuration. A token's `ns`
  claim intersects it; the bearer can only narrow.
- When the CP scope is a single namespace or an explicit
  `FERRUM_CP_NAMESPACES` list (not `*`), a served namespace that no credential
  binds is logged as a warning at startup and on
  every reload that changes the bundle. It is not a refusal: data planes in
  that namespace cannot subscribe until a credential is bound to it.
- Material comes from exactly one of `public_key_pem`, `public_key_path`,
  `secret`, `secret_env`, or `secret_path`. Asymmetric algorithms
  (`RS256`/`RS384`/`RS512`/`PS256`/`PS384`/`PS512`/`ES256`/`ES384`/`EdDSA`) are
  strongly preferred: the CP then holds only public material, and **no data
  plane is a signing authority at all**.
- RSA public keys (`RS*`/`PS*`) must be 2048–8192 bits, as SPKI `PUBLIC KEY`
  or PKCS#1 `RSA PUBLIC KEY` PEM. JWT signatures are verified with AWS-LC,
  which accepts only that range, so a key outside it is refused when the
  bundle loads or reloads, with its size named. A refused reload keeps the
  previous verifier.
- The symmetric (`HS*`) path remains supported for migration, but only because
  each secret is per-credential and bound CP-side. It requires at least 32
  bytes. Do not reuse one `HS*` secret across tenants — that reintroduces the
  original defect.
- **In particular, never back a credential with `FERRUM_CP_DP_GRPC_JWT_SECRET`**
  — not inline, not via `"secret_env": "FERRUM_CP_DP_GRPC_JWT_SECRET"`, and not
  via a `secret_path` pointing at the same material. Every data plane in the
  fleet already holds that value, so any of them could name that credential's
  `kid` and reach its namespaces: the bundle would be structurally valid and
  semantically identical to the pre-advisory posture. **Startup refuses it.**
  `"secret_env": "FERRUM_CP_DP_GRPC_JWT_SECRET"` is rejected by variable name
  before the read, and an inline `secret` or a `secret_path` whose contents
  equal the effective fleet secret is rejected by resolved bytes. The
  diagnostic states which check failed and names the variable
  (`FERRUM_CP_DP_GRPC_JWT_SECRET`); like other configuration values, the
  bundle path and the `kid` are withheld from logs (they render as
  `<redacted scalar>`), and key material is never shown. The same applies to
  the other bundle diagnostics, such as an unsupported `algorithm`. To find the
  offending entry, list the bundle's entries
  (`jq -r '.keys[] | .kid' "$FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH"`) and check
  each one's `algorithm`, `secret`, `secret_env` and `secret_path`. Generate
  one fresh secret per credential — or, better, use an asymmetric key so the
  data plane cannot sign at all.
- `material_sha256` is the lowercase hex SHA-256 of the exact bytes of that
  key's `secret_path` / `public_key_path` file, as `sha256sum` prints them. It
  binds the material to the document that names it — see
  [Rotation is atomic per source generation](#rotation-is-atomic-per-source-generation)
  for when it is required. It is parsed strictly (exactly 64 lowercase hex
  digits, no `sha256:` prefix, no surrounding whitespace) and is rejected on
  inline and environment-backed sources, which have nothing to bind.
- Startup refuses duplicate `kid`s (ambiguous key selection), unknown
  algorithms, algorithm/material mismatches, empty namespace lists, and
  unreadable material.

### Rotation is atomic per source generation

The bundle document is a policy statement *about* the files it names. If the
document is read from one filesystem generation and each referenced key is then
resolved independently a moment later, a rotation can pair one generation's
namespace ceiling with another generation's key material. Both halves are
individually valid and the result is internally self-consistent, so a signing
key ends up bound to a namespace allow-list that existed in neither the old nor
the new configuration. Ferrum loads the document and every file it references as
**one coherent source generation** instead.

Which combinations are atomic:

| Shape | Atomic? | Why |
|---|---|---|
| One self-contained document (`public_key_pem` / `secret` inline) | Yes | One bounded read of one file. The safest default for public verification material. |
| `secret_env` | Yes | Resolved from the process environment, not the filesystem. |
| Document and every referenced file in one Kubernetes projected mount | Yes | The mount's `..data` generation directory is pinned by descriptor **before** the document is read, and every same-mount file is opened through that descriptor. |
| Any path outside that pinned generation | Only with `material_sha256` | Nothing else proves the bytes read belong to the generation the document came from. |
| Several separate `mv`/`rename` operations over unrelated paths | **No** | Refused unless every referenced file carries `material_sha256`. |

Concretely:

- **Kubernetes projected ConfigMap/Secret mounts are the supported zero-effort
  shape.** Put `bundle.json` and every `secret_path` / `public_key_path` file in
  the *same* volume and reference them by their mount-visible paths
  (`/etc/ferrum/cp-trust/tenant-a.pub`). Ferrum opens `..data` once, reads the
  document through it, and resolves every reference against that one pinned
  directory with `openat(…, O_NOFOLLOW)`. A rotation that lands mid-load cannot
  redirect anything — including a rapid A→B→A sequence, which a document
  re-read stability check would not notice.
- **Anywhere else, declare `material_sha256`.** An arbitrary external path, an
  ordinary filesystem, or a document that does not itself live in the projected
  mount all fall here. A path-backed key with no digest is refused at startup
  and on reload. There is deliberately **no unsafe compatibility opt-in**;
  inline `public_key_pem` is the escape hatch when a digest is impractical.
- **Non-Unix hosts cannot pin a generation.** A projected `..data` layout is
  refused outright there rather than silently downgraded to per-file symlink
  re-resolution; ordinary path-backed material still works with
  `material_sha256`.
- **Traversal and escapes are refused.** A `..` component in a referenced path,
  and a symlink planted inside a pinned generation directory, are both closed
  rejections.
- **Candidate memory is bounded.** Each path-backed file and the aggregate
  path-backed material retained while one coherent candidate is assembled are
  limited to 1 MiB.

Rejections are classified into a closed, fixed-cardinality set
(`document_unreadable`, `document_invalid`, `material_unreadable`,
`material_integrity_unbound`, `material_integrity_malformed`,
`material_integrity_mismatch`, `source_generation_escape`,
`source_generation_unstable`, `source_generation_unsupported`). The reason label
is all that is ever logged: material bytes, referenced paths, namespace
inventories, and digests never appear in logs, metrics, or errors — a digest
over a symmetric secret is an offline verification oracle for that secret. A
rejected candidate never partially replaces anything; the entire last accepted
verifier is retained, and startup fails closed.

#### Safe rotation example

Rotating a credential's key material *and* its namespace binding together is the
case the coherence contract exists for. With a projected mount, do it in one
Secret update so the kubelet swaps `..data` atomically:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: ferrum-cp-trust
stringData:
  # Both the policy and the material it describes move in one generation.
  bundle.json: |
    {
      "version": 1,
      "keys": [
        { "kid": "tenant-a",
          "algorithm": "ES256",
          "public_key_path": "/etc/ferrum/cp-trust/tenant-a.pub",
          "namespaces": ["tenant-a", "tenant-a-stage"] }
      ]
    }
  tenant-a.pub: |
    -----BEGIN PUBLIC KEY-----
    ...the new key...
    -----END PUBLIC KEY-----
```

mounted at `/etc/ferrum/cp-trust` with
`FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH=/etc/ferrum/cp-trust/bundle.json`. The next
poll observes both halves of the new generation or neither.

Outside Kubernetes, update the material file first, then write the document that
carries its new `material_sha256` (a `rename(2)` over the bundle path):

```bash
install -m 0644 tenant-a.pub.new /etc/ferrum/trust/tenant-a.pub
digest=$(sha256sum /etc/ferrum/trust/tenant-a.pub | cut -d' ' -f1)
jq --arg d "$digest" '.keys[0].material_sha256 = $d | .keys[0].namespaces = ["tenant-a","tenant-a-stage"]' \
  /etc/ferrum/cp-dp-trust.json > /etc/ferrum/cp-dp-trust.json.new
mv /etc/ferrum/cp-dp-trust.json.new /etc/ferrum/cp-dp-trust.json
```

Between the two steps the old document's digest no longer matches, so the
candidate is refused and the CP keeps the last accepted verifier — the window is
fail-closed rather than mixed.

### Retention of an unrevalidatable verifier is bounded (issue #3813)

Retaining the entire last accepted verifier through a transient failure is the
right availability policy. Left unbounded it is also a silent one: a credential
an operator removed from the bundle keeps authorizing for as long as every
reload keeps failing, and the hourly maximum stream lifetime does not help —
the reconnect re-verifies under the same retained key.

The reload worker therefore publishes its own health, and the retention window
has a finite default.

**What is published.** Authenticated `/health` and `/status` carry a
`cp_dp_trust` object, and `/metrics` carries the `ferrum_cp_dp_trust_*`
families. Both are fixed-cardinality: booleans, counters, seconds, the closed
reason set above (plus `reader_unavailable`, `reload_reader_failed`,
`reload_read_timed_out`, and `worker_exited`).
Nothing more on Prometheus: no path, `kid`, namespace, token, key byte, or
generation identifier. Health authenticated by a fleet-wide admin JWT that
`FERRUM_ADMIN_JWT_SECRET` verified (any role) additionally carries
`active_generation`, a replica-stable HMAC-SHA-256 of the private configuration
fingerprint under the fleet-shared `FERRUM_ADMIN_JWT_SECRET` (domain
`ferrum-cp-dp-trust-status-id-v1\0`). Replicas that share the same accepted
bundle and the same HMAC key publish the same 64-hex value; a semantic bundle
change mints a new value; an unchanged revalidation keeps it. Replicas that do
not share the HMAC key are incomparable. An admin JWT lets an operator *see*
the identifier; it does not reveal the HMAC key. Tokens verified by
`FERRUM_ADMIN_JWT_VIEWER_SECRET`, metrics bearer tokens, and
metrics-allowlisted source addresses receive the detailed object with
`active_generation: null`: none of them already holds a MAC under
`FERRUM_ADMIN_JWT_SECRET`, so a keyed value over a guessable input would give
them an offline verifier for guesses of that secret (GHSA-crqx-mp2f-v8c8). An
unkeyed digest of the fingerprint is never published — that would be an offline
oracle against a guessed HS\* secret. The private fingerprint stays inside the
reload worker.
Unauthenticated probes still receive only the documented coarse `status` /
`ready` pair.

**What the states mean.**

| State | Trigger | Effect |
|---|---|---|
| degraded | The first refused attempt in an episode, a stalled worker, or an unexpected worker exit | `status: degraded`; `ferrum_cp_dp_trust_degraded 1`. Streams and admission are unaffected inside the bound — the retained verifier is still serving. A stalled worker is also `ferrum_cp_dp_trust_reload_worker_stalled 1`. |
| stale | The active generation reaches `FERRUM_CP_DP_TRUST_MAX_STALE_SECONDS` | `ready: false`, `status: unavailable`; new ConfigSync, local/remote MeshSubscribe, SotW ADS, and Delta ADS streams are refused with `UNAVAILABLE`, and established streams end at the same boundary through the shared authorization lease. |
| worker stalled | No attempt has completed inside three poll intervals (floored at 60s) | Immediately degraded and `worker_state=stalled`. Readiness still follows the stale bound. Cleared by the next completed attempt (acceptance or rejection); a valid candidate also clears degraded. |
| worker failed | The reload task exited or panicked without being asked to | `ready: false` immediately, independent of the bound: nothing in that process can publish a revocation again. A shutdown-signalled exit is `stopped` and is never reported as a failure. |
| recovered | A valid candidate is accepted | Degraded and stale clear, admission and readiness return, and `ferrum_cp_dp_trust_reload_recoveries_total` increments exactly once for the episode. |

The age is measured on a monotonic clock from the last **accepted** reload, so
an NTP step cannot extend or shorten it, and attempts, refusals, and reconnects
never reset it. A semantically *unchanged* candidate is an acceptance: no
verifier swap is needed, but the source was read coherently and revalidated,
which is exactly what the bound asks about.

The configured maximum is the boundary; no grace period is added to it. It must
be at least three poll intervals (`FERRUM_SECRET_REFRESH_INTERVAL_SECONDS`) or
startup fails closed, because a shorter bound would latch between two healthy
polls. `FERRUM_CP_DP_TRUST_MAX_STALE_SECONDS=0` means unbounded retention and is
refused unless `FERRUM_CP_DP_TRUST_ALLOW_UNBOUNDED_STALE=true` — "retain a
verifier nobody can revalidate, forever, while ready" is never an implicit
default.

Suggested alerts: `ferrum_cp_dp_trust_degraded == 1` for longer than one poll
interval (a rotation is not landing), `ferrum_cp_dp_trust_stale == 1` (this
replica is refusing its data planes), `ferrum_cp_dp_trust_reload_worker_stalled
== 1` (the watcher is wedged), `ferrum_cp_dp_trust_reload_worker_running
== 0` (supervision failure), disagreement of authenticated
`cp_dp_trust.active_generation` across replicas that share
`FERRUM_ADMIN_JWT_SECRET` (a replica has not accepted the same bundle), and
`max(ferrum_cp_dp_trust_last_acceptance_age_seconds) > 3 *
FERRUM_SECRET_REFRESH_INTERVAL_SECONDS` (some replica has stopped revalidating
even if it has not yet reached its bound).

### mTLS / SPIFFE intersection

When the CP gRPC listener terminates mTLS and the peer's leaf certificate
carries a SPIFFE URI SAN of the Istio shape
`spiffe://<trust-domain>/ns/<namespace>/sa/<sa>`, that namespace is intersected
into the resolved set as well. It is computed once at handshake completion and
travels with the connection.

Certificate validation alone is **not** namespace authorization: a peer whose
certificate encodes no SPIFFE namespace contributes no evidence, and a
shared-CA certificate can never *widen* what a credential permits. Two tenants
issued leaves by one CA are separated by their credentials and (when present)
by their SPIFFE namespaces — never by the fact that both chains validate.

**Align the two namespace keyspaces.** A SPIFFE namespace is the *workload's* namespace (in Kubernetes,
the pod's), while `SubscribeRequest.namespace` / `FERRUM_NAMESPACE` is the
*Ferrum configuration* namespace. Mesh data planes align by construction. A
plain `dp`-mode gateway does not have to: if it presents a SPIFFE client
certificate from, say, `ns/ferrum-system` while subscribing to configuration
namespace `ferrum`, the intersection is empty and the CP answers
`PermissionDenied` ("not authorized for any namespace"). Fix it by aligning the
Ferrum namespace with the workload namespace, or by presenting a CP/DP gRPC
client certificate that carries no SPIFFE URI SAN (which contributes no
evidence, leaving the credential binding as the only ceiling). Do not "fix" it
by widening the credential's `namespaces` list — that grants the bearer the
extra namespaces for real.

### Fail-closed startup

A CP whose scope is `Set` or `All` refuses to start when the only configured
credential is `FERRUM_CP_DP_GRPC_JWT_SECRET`. There is no unsafe override and
no legacy shim. `Single` scope keeps working with the shared secret because it
is security-equivalent: there is no second tenant on that control plane for a
forged claim to reach, and the scope check refuses everything else anyway.

### Data-plane side

Two client-side options for DP ConfigSync, native `MeshSubscribe`, and xDS
ADS. The external-token option is for mesh nodes only; `dp` mode refuses it at
startup (see the note under it):

- **Externally issued token (preferred)** — `FERRUM_DP_CP_GRPC_TOKEN_FILE`
  points at a token minted by a trusted issuer. The node presents it and holds
  no signing key, so it cannot mint an authorization for any namespace,
  including its own. The file is re-read on every connection attempt, so a
  short-lived rotated token needs no restart.

  The issuer — not the node — decides what the token asserts, so it must mint
  to Ferrum's CP/DP token contract exactly. The CP requires the claims in the
  table below.

  > **Not available to DP ConfigSync.** A stock DP (`FERRUM_MODE=dp`)
  > generates a random per-process `node_id` at startup and sends it in
  > `ConfigSync.Subscribe`. It does not derive that ID from an external
  > token's `sub`, and there is no setting to pin it. Because the CP requires
  > `sub` to equal `node_id`, an externally issued token would be refused with
  > `PERMISSION_DENIED`, so `dp` mode refuses `FERRUM_DP_CP_GRPC_TOKEN_FILE`
  > at startup instead of looping without config. Give each DP its own
  > per-tenant secret plus `FERRUM_CP_DP_GRPC_JWT_KEY_ID`, the second option
  > below. A
  > self-minted token always carries the DP's own `node_id` as `sub`. Mesh
  > `MeshSubscribe` and xDS clients send their configured node ID, so an issuer
  > can mint `sub` to match it.

  | Claim | Requirement |
  |---|---|
  | `kid` (JWS header) | the trust-bundle credential to verify under; required on a trust-bundle CP |
  | `iss` | exactly one string, equal to `FERRUM_CP_DP_GRPC_JWT_ISSUER` (default `ferrum-edge-cp-dp`); arrays and other non-string shapes are rejected |
  | `sub` | required; must equal the `node_id` the node sends (surrounding whitespace is ignored in the comparison, but a `node_id` that contains whitespace or other bytes outside printable ASCII is refused anyway, with `INVALID_ARGUMENT` if it otherwise matches). Enforced on `ConfigSync.Subscribe`, unary `GetFullConfig`, and native `MeshSubscribe`, which refuse a mismatch with `PERMISSION_DENIED` before allocating any subscription state |
  | `iat` | required |
  | `exp` | required; accepted until `exp` + 60 s clock-skew allowance, which is also the effective stream lease (the maximum stream lifetime can end a stream earlier) |
  | `nbf` | optional; when present, accepted from `nbf` − 60 s |
  | `ns` | required by `Set`/`All` scope and by `FERRUM_CP_REQUIRE_NAMESPACE_CLAIM`; narrows the credential's allow-list |
  | `aud` | **must be absent** on DP `ConfigSync` and xDS ADS; **must be exactly `ferrum-mesh-subscribe:local`** on native `MeshSubscribe` |

  The `aud` rule is the easy one to get wrong, and it is enforced strictly:
  `ConfigSync`/ADS run `ReservedForbidden`, so a token carrying *any* audience
  is refused. A raw Kubernetes projected ServiceAccount token is therefore
  **not** usable as-is — projected tokens always carry an `aud`, and they carry
  the cluster's `iss` rather than Ferrum's. Mint a purpose-built token (a
  short-lived one, refreshed into the file) instead. One token file also cannot
  serve both a `ConfigSync` node and a native-mesh node, because their audience
  requirements are mutually exclusive.
- **Per-tenant self-mint (migration)** — the node keeps a *per-tenant* secret
  and sets `FERRUM_CP_DP_GRPC_JWT_KEY_ID` so its token names the credential the
  CP has bound to that tenant.

Cross-cluster mesh remote discovery still self-mints, because it needs a
per-target audience no external issuer can be asked for. It signs only with the
per-`RemoteCluster` credential (`discovery_credential_ref` resolved against
`FERRUM_MESH_REMOTE_DISCOVERY_CREDENTIALS`), so a credential for one cluster
cannot authenticate to another; a cluster without a resolvable credential is not
polled. `FERRUM_CP_DP_GRPC_JWT_KEY_ID` rides on every per-remote credential, so
a peer control plane running a trust bundle can select the credential it bound
to this cluster.

**Admin secret.** A tenant data plane must not hold the control plane's
`FERRUM_ADMIN_JWT_SECRET` either. That secret mints admin tokens without an `ns`
claim, which the CP's admin plane accepts as fleet-global, so its holder
bypasses the admin-plane `ns` enforcement described above. `dp` mode does not
require it: leave it unset and the DP's read-only admin API generates a random
key. To query a tenant DP, give it a `FERRUM_ADMIN_JWT_VIEWER_SECRET` that no CP
uses, capped with `FERRUM_ADMIN_JWT_VIEWER_NAMESPACES`.

### Rotate the shared secret

Every data plane that holds the fleet-wide `FERRUM_CP_DP_GRPC_JWT_SECRET`
possesses signing authority for every namespace. Rotate (or retire) that secret
as part of moving to a trust bundle; changing control-plane scope alone does
not revoke keys already distributed.

## Migration steps

1. **Inventory**: enumerate the namespaces you want the CP to serve.
   `kubectl get ns -l ferrum-tenant=true -o name | sed 's|namespace/||'`
   is a typical pattern.

2. **Start single-namespace**: run the CPs with the existing
   `FERRUM_NAMESPACE` and `FERRUM_CP_NAMESPACES` unset. Each CP serves
   a single namespace; verify with your existing single-namespace smoke tests.

3. **Build the trust bundle without cutting off existing data planes.**
   Setting `FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH` switches the CP to `kid`-based
   credential selection **immediately**, whatever its namespace scope and
   whether or not `FERRUM_CP_DP_GRPC_JWT_SECRET` is still set: from then on
   the fleet secret is no longer a verification credential, and every token
   without a `kid` (every existing DP's token) is refused with
   `UNAUTHENTICATED`. Per-tenant tokens cannot go first either, because a
   CP without a bundle verifies only against the fleet secret. To keep DPs
   subscribed, use a transition credential:

   1. **Tag existing tokens.** Set `FERRUM_CP_DP_GRPC_JWT_KEY_ID=legacy` on
      every self-minting DP/mesh node, keep its fleet secret, and roll the
      nodes. A CP without a trust bundle ignores the `kid`, so nothing changes
      yet. A node that presents an external token
      (`FERRUM_DP_CP_GRPC_TOKEN_FILE`) sends the file unchanged, so its issuer
      must start issuing tokens with `kid: legacy`, still signed with the
      fleet secret, and every node's token file must have been refreshed
      with such a token before 3.2 (an untagged token still in a file is
      refused once the bundle is active). Do not switch the node to its tenant
      credential yet: until 3.2 the CP verifies only against the fleet secret. On
      mesh nodes the `kid` also rides on cross-cluster remote-discovery
      credentials (see [above](#data-plane-side)), so coordinate the change
      with any remote CP that already runs a trust bundle.
   2. **Build the bundle with a transition entry.** Create one verification
      credential per tenant (see
      [Trust binding](#trust-binding-ghsa-3f2j-wwqw-grmg)). Asymmetric keys are
      preferred for nodes that present external tokens, because the CP then
      stores only public material. Stock DPs self-mint HS256 tokens and need
      an `HS256` per-tenant secret. Also add a
      `legacy` entry that holds the current fleet value under a *different*
      variable name and is bound only to the namespace this CP serves today:

      ```json
      {"kid": "legacy", "algorithm": "HS256", "secret_env": "LEGACY_FLEET_SECRET", "namespaces": ["<current namespace>"]}
      ```

      On the CP, set `LEGACY_FLEET_SECRET` to the old fleet value, **remove
      `FERRUM_CP_DP_GRPC_JWT_SECRET`**, and set
      `FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH`. Startup refuses a bundle entry
      backed by the fleet secret while that variable is still set (see
      [Trust binding](#trust-binding-ghsa-3f2j-wwqw-grmg)). The tagged DP
      tokens now verify against `legacy`.

   This step is mandatory before step 5: a multi-namespace CP will not start
   without a trust bundle.

4. **Point data planes at their credential**: give each DP/mesh node either
   `FERRUM_DP_CP_GRPC_TOKEN_FILE` (an externally issued short-lived token, so
   the node holds no signing key) or its own per-tenant secret plus
   `FERRUM_CP_DP_GRPC_JWT_KEY_ID=<tenant kid>`. Stock DPs (`FERRUM_MODE=dp`)
   must use the per-tenant secret: see the
   [DP ConfigSync limitation](#data-plane-side) on external tokens. Once every
   node has moved, including any cross-cluster mesh peer that polls this CP
   for remote discovery with credentials signed by the old fleet value (move
   those to their own bound credentials too), **delete the `legacy` entry**
   (and `LEGACY_FLEET_SECRET`) before step 5. Every node holds the old fleet value, so while that entry
   exists, any of them can reach the namespace it is bound to. Before step 5,
   also make sure every externally issued token carries an `ns` claim: a
   single-namespace CP accepts tokens without one, but `Set` and `All` scopes
   require it.

5. **Expand scope incrementally**: set `FERRUM_CP_NAMESPACES="ns-a,ns-b"`
   on one CP at a time. The CP startup log will print the resolved scope's
   shape and namespace count (the names are withheld, see
   [above](#env-var-reference)) and the namespace-authorization source. DPs
   whose credentials are bound to a matching namespace can now subscribe; unbound credentials, missing `kid`s,
   and wrong claims fail before snapshot serialisation.

6. **Retire the old fleet value**: every DP that held the shared secret has
   fleet-wide signing authority. Make sure the `legacy` transition entry from
   step 3 is gone and that no node still signs with the old fleet value.
   Self-minting DPs keep `FERRUM_CP_DP_GRPC_JWT_SECRET`, which now holds their
   per-tenant secret; rotate any copy of the old value that remains.

7. **(Optional) Switch to `*`**: once you're comfortable with the explicit
   set, set `FERRUM_CP_NAMESPACES=*` so new namespaces are picked up
   automatically. Required for `helm install`-style provisioning where the
   CP doesn't know the tenant list ahead of time.

8. **(Optional) Tighten single-namespace CPs**: set
   `FERRUM_CP_REQUIRE_NAMESPACE_CLAIM=true` on single-namespace CPs after
   all DPs carry `ns` claims. Multi-namespace CPs already enforce this
   automatically.

9. **Decommission per-namespace CP fleet**: once the multi-namespace CP is
   serving all tenants, drain DPs from the old CPs and tear them down.

## Threat model and validation evidence

The attacker is a compromised tenant A DP, mesh node, or xDS client that
holds every credential actually installed in tenant A — including its JWT
signing material — and tries to receive tenant B data by changing local
environment, subscription request namespace, the self-asserted `ns` claim, xDS
node metadata, reconnect timing, resume resource versions, or failover target.
The attacker must not receive tenant B gateway resources, mesh resources, or
trust material on the wire.

GHSA-3f2j-wwqw-grmg found that a fleet-wide symmetric secret does not satisfy
this model: the attacker was a valid signing authority for the very claim used
to authorize it. The [trust binding](#trust-binding-ghsa-3f2j-wwqw-grmg) moves
the ceiling into control-plane configuration, so re-signing a claim for tenant
B now resolves to an empty namespace set and is refused at authentication —
before any tenant B configuration, mesh slice, trust material, or xDS resource
is serialized. A shared-CA client certificate does not change this: it is
authentication, not namespace authorization.

CI gates this with `tests/integration/cp_multi_namespace_tests.rs`:
missing, malformed, wrong, and ambiguous claims fail before the first
snapshot; tenant A mesh wire JSON contains only tenant A services; and
multi-tenant *unpartitioned* trust bundle side channels serialise as `null`.

Issue #3727 then added the namespaced replacement rather than removing that
defense: the unpartitioned clear still runs first, and only afterwards does the
CP project the subscribing namespace's own `gateway_trust_bundles` record into
the side channel. The *classification* of which authorities exist happens
before that clear (`resolve_namespace_trust_projection`), so a namespace
carrying both a database record and a file-sourced value is still recognisable
as ambiguous instead of looking database-only once the clear has run. A namespace with no record still receives nothing, and no
namespace can observe another's material through a payload, a delta, an
emptiness signal, an error, or a status surface — the record vector is pruned to
the subscriber's namespace at the primary authorization boundary and is
`#[serde(skip)]` on `GatewayConfig`, so it can never ride the `config_json`
wire.

## Protocol matrix

| Surface | Authenticated namespace source | Multi-namespace behaviour |
|---|---|---|
| `ConfigSync.Subscribe` | `SubscribeRequest.namespace` authorised by the resolved set (credential binding ∩ mTLS SPIFFE ∩ `ns`) | Missing/wrong/malformed claims fail before initial snapshot serialisation. Full snapshots, deltas, lag recovery, and K8s-triggered broadcasts are namespace-filtered. |
| `ConfigSync.GetFullConfig` | `FullConfigRequest.namespace` authorised by the resolved set | Same authorisation and filtering as `Subscribe`; wrong claims fail before response serialisation. Admission is held through body delivery, with one request per authenticated principal per second. |
| Native `MeshConfigSync.MeshSubscribe` | `MeshSubscribeRequest.namespace` authorised by the resolved set | Same authorisation as ConfigSync. Full, delta, and lag recovery slices are built from a namespace-filtered config. |
| xDS ADS | Single namespace from the resolved set | Multi-tenant streams require exactly one `ns` value because ADS has no namespace request field. Node metadata and resume resource versions cannot change tenant identity. |
| Kubernetes controller broadcast | Reconciled config namespaces | ConfigSync broadcasts fan out via `NamespaceBroadcasts`; each namespace is serialised independently. |
| Gateway trust bundles | `gateway_trust_bundles` record keyed by the authorised namespace | Every scope. The unpartitioned `GatewayConfig.trust_bundles` and mesh trust bundles are still withheld in `Set` and `All` scopes; the CP then projects the subscribing namespace's own database record into the `trust_bundles_json` side channel. Full snapshots state the complete current value (`Replace` or `Clear`); resource deltas state `Unchanged`. A namespace that presents both a database record and a file-sourced value is ambiguous: the publication is refused as `Unchanged` (subscribers keep their last accepted trust) rather than converted into a `Clear`. See [CP/DP mode](cp_dp_mode.md#the-gateway_trust_bundles-resource-issue-3727). |
