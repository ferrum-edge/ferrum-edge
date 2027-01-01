# Dependency-fenced deployment mutations

The opt-in `deployment-v1` profile (#6010) supports exact proxy cascade removal
and API-spec replacement without replaying a whole namespace through restore.
Ordinary CRUD, API-spec replacement, backup and restore keep their existing
profiles. A proxy row ETag does not authorize this profile.

## Coherent owner evidence

Read `GET /deployment-snapshot` with an admin-role JWT and the intended
`X-Ferrum-Namespace`. Queries and resource filters are refused. The response has
`Cache-Control: no-store`, a strong `ETag`, and these members:

- `profile`: exactly `deployment-v1`.
- `namespace_etag`: the same quoted token as the HTTP `ETag`.
- `proxies`, `upstreams`, `plugin_configs`, `api_specs`: typed inspection data
  from the same primary snapshot. Specs carry content/hash/ownership metadata;
  the stored gzip document (`spec_content`) and any stored external-reference
  snapshot appear as `{"sha256": "<hex of stored bytes>", "len": <bytes>}`.
  `api_specs` is sorted by `id` in byte order and equals
  `evidence.resources[5]`, whatever order or collation the store returns.
- `api_spec_contents`: the stored bytes from the same snapshot, in the same
  order as `api_specs`. Each entry is `{"id", "spec_content_base64",
  "external_ref_snapshot_base64"}`, with `external_ref_snapshot_base64` `null`
  when no external-reference snapshot is stored. Each value decodes to the
  exact stored bytes whose `sha256`/`len` the evidence fences. Verify them
  against `api_specs`. This is the only copy of the bytes in the response. It
  sits outside `evidence`, so it is not part of the token's digest, but its
  digest and length are, so one read recovers the original documents. Together
  the base64 values are bounded at **256 MiB**. A namespace past that returns
  `507` with `durable: "not_started"` and discloses nothing. While the response
  is built, the base64 strings and the serialized body coexist, so this member
  needs about twice its size in server memory (up to roughly 512 MiB at the
  bound), on top of the stored gzip bytes (up to about 192 MiB) the snapshot
  already loaded. Size admin processes for that peak or keep stored specs well
  below the bound.
- `evidence`: the complete comparison representation. It binds all namespace
  resources, spec metadata and stored-document digests, associations, trust,
  namespace metadata, the durable change watermark, and raw stored
  rows/documents. SQL includes every column of the resource and association
  tables, including credential indexes, with each column's SQLx type, runtime
  value type and lossless scalar evidence (float bits; blobs as `sha256`/`len`).
  Typed nulls retain their column type. MongoDB includes raw documents (binary
  values as `binary_sha256`/`len`/`subtype`) and the SHA-256 of their BSON
  bytes (`bson_sha256`), covering embedded association metadata.
  MongoDB credential representations and uniqueness hashes are stored on
  `consumers` and covered by those raw documents; `consumer_identity_index`
  is the separate identity reservation collection. Lease maintenance and audit
  records do not invalidate authority.

The read is admin-only because evidence contains unredacted credentials and
spec/plugin material. Security-audit admission is mandatory before disclosure,
independent of ordinary audit enablement. Keep the response and original token
in encrypted recovery storage; do not put evidence or tokens in routine logs.
A token uses a distinct `deployment-v1-` prefix and keyed HMAC under the admin
JWT secret over a bounded SHA-256 of the canonical evidence. Replicas must share
that secret. A backup/restore namespace token or individual row token is not
deployment authority. Stores compare that digest, not a retained copy of the
evidence, inside the mutation transaction. A namespace whose canonical evidence
would exceed **64 MiB** returns `507` with no token. Stores count typed
resources against that bound before reading raw rows/documents, then count each
raw row/document as they convert it. An over-bound namespace is therefore
refused before the rest of its evidence is built. A snapshot read or the
pre-transaction check of a mutation reports `durable: "not_started"`. A refusal
raised inside the mutation transaction, which rolls back, reports
`durable: "not_committed"`. A `507` is deterministic for unchanged namespace
state, so do not retry it. Stored spec documents count only as their digest
toward the 64 MiB bound, but every stored spec of the namespace is still loaded
in full to compute it.
Tokens whose stored spec digest no longer matches fail closed with `412`.
Never refresh authority to retry a refused recovery — a `412` ends that
recovery attempt and requires reconciling against the current authoritative
state before starting a new operation.

Snapshots require PostgreSQL, MySQL, SQLite or replica-set MongoDB. Standalone
MongoDB returns `501`. Missing stores or unavailable coherent state return `503`,
without cached fallback. A stored resource that cannot be decoded returns `500`
(see [Undecodable stored resources](#undecodable-stored-resources)). That includes
an unknown top-level field on a MongoDB resource whose typed schema rejects
unknown fields: it refuses authority and is never erased to make the operation
succeed. Unknown metadata inside supported association objects and arbitrary
credential/config maps is retained and fenced. Unknown collections are not
mutated or represented as deployable resources by this profile.

## Exact owner writes

After comparing the entire original target proxy, specification, generated
plugins and associations to the intended deployment, send the **original**
quoted token on exactly one `If-Match` field to one of:

```text
DELETE /proxies/{id}?conditional=true&cleanup_orphaned_upstream=false
PUT /api-specs/{id}?conditional=true
```

PUT takes the ordinary OpenAPI JSON/YAML body, preserves proxy identity, and
runs the existing spec extraction/admission rules. Both writes require their
existing roles (operator for proxy removal, admin for spec replacement) and
namespace authorization. They still obey read-only and database topology gates.
`apply=sync` may occur once; `apply=async` is refused in this profile.

`conditional` must occur exactly once with the value `true`. Removal also
requires exactly one `cleanup_orphaned_upstream=false`. Unknown parameters,
missing/duplicate/invalid mode values, missing/duplicate headers, lists,
wildcards, weak tags and tokens from another profile return `400`. Sending a
deployment token without the discriminator also refuses. Deployment mode on
other mutation routes refuses instead of applying their ordinary write. Ordinary requests
without this mode keep their supported missing-If-Match behavior.

An original token that no longer matches returns `412` without mutation. This
includes an operator changing hosts, plugins or a document-only spec field,
unrelated writes in the same namespace, and recorded changes later reverted. The store
compares evidence again inside the selected mutation's transaction. A live
owner/generation lease is pinned **before** establishing that snapshot; its
renewal is handed from the local keeper to the transaction and fenced at commit.
SQL uses the writer lock on SQLite and transaction row locks on PostgreSQL and
MySQL. PostgreSQL refreshes its READ COMMITTED view after acquiring the namespace
writer fences; MySQL establishes its REPEATABLE READ snapshot after those fences.
All selected dependency reads remain protected through commit. MongoDB uses snapshot/majority
transactions with a changed lease-document write pin. Driver transaction retries
retain the original expected representation and cannot substitute fresh authority.

**The fence is namespace-wide.** A token covers the whole namespace, not only
the target's dependency graph, because the evidence also carries the
namespace-wide inputs to uniqueness and admission (names, listen paths, hosts,
credential identities, trust). Any consumer, credential, trust,
registry-metadata or other resource write in the namespace therefore
invalidates every outstanding deployment token, including routine consumer
provisioning and credential rotation that never touch the target. A `412` ends
that recovery attempt, and a fresh token must not be used to replay it, so under
steady unrelated write traffic recovery can be refused indefinitely. Pause other
writers to the namespace (consumer provisioning, credential rotation, trust
updates) from capturing the snapshot until the acknowledgement arrives, or
resolve the recovery manually. Writes to other namespaces, lease maintenance and
audit records do not invalidate the token.

Removal deletes only the selected proxy, owner spec, its cascade plugins,
selected associations and generated upstreams. A last-referenced hand-owned
upstream is retained. A shared group plugin, its other owners and their fields
survive. The orphan cleanup of ordinary proxy writes is not used. Spec replacement
preserves unrelated resources, hand-added plugin rows/associations, retained
association metadata and unknown fields on surviving supported documents.
Unrelated timestamps, historical credentials and trust revisions are never
prepared or rewritten. Matching resource bundles update only the spec row;
this profile also records a covering proxy change for acknowledgement. A group
plugin left without associations by spec replacement is retained for explicit
operator cleanup. Generated rows retain their original creation timestamps and
supported unknown columns/fields when the same ID survives. A surviving row
whose known semantics did not change retains its complete historical fields and
both timestamps. This includes a proxy whose final merged fields and associations
are unchanged during a plugin-only replacement: its raw row/document, timestamps
and row ETag stay intact, including hand-added association metadata. Explicit
associations must be unique and reference existing plugins scoped to this proxy,
or ownerless group plugins; foreign scopes refuse. A store schema that cannot
reinsert a selected row safely refuses and rolls back.

Missing or inconsistent target ownership/dependencies, foreign owners or shared
owners of a plugin the cascade would delete return `409` before selected writes.
Proven external references to spec-owned upstreams use the same typed
`409/not_committed/unconfirmed/recovery_cleanup_authorized=false` refusal on
resource-changing PUT/DELETE. Metadata-only replacement keeps its shortcut before
that guard. A store failure raised before commit is attempted reports `503`
with `durable: "not_started"` when it precedes the mutation transaction (a
read, transaction start or MongoDB mTLS admission refusal ahead of it) and
`durable: "not_committed"` when the transaction opened and rolled back (a lost
namespace admission lease, or a statement, admission or validation failure
inside the transaction). Only a failed commit or commit acknowledgement (for
example a dropped connection or MongoDB
`UnknownTransactionCommitResult`/write-concern failure at commit), or a
settlement task that never reports, leaves `durable: "unknown"`.
Driver messages are never returned. Ordinary invalid external-owner
proxy admission still returns `400` without a durable row or covering change.
Composition, named-schema, TCP-throttle and mTLS policy admission still apply
to the fenced candidate using the configured validation client. Invalid
submitted specs retain their ordinary validation errors. Admission
rejection or a definitive transaction failure rolls back every selected write.
No whole-namespace restore, late compensation or unconditional fallback runs.

## Acknowledgements and recovery adoption

Mutation results contain only identifiers and status, with no credential/spec
body echoes. A confirmed response has `profile: "deployment-v1"`, `id`,
`durable: "committed"`, `live`, and `recovery_cleanup_authorized`:

| Result | HTTP | Live status | Cleanup authorization |
| --- | --- | --- | --- |
| Commit and covering local generation applied; final audit and namespace admission lease release acknowledged | 200 | `applied` | `true` |
| Commit in CP mode, an unserved namespace, or a process without a serving coordinator | 200 | `not_applicable` | `false` |
| Commit confirmed but local apply, final audit, cursor capture or namespace admission lease release cannot be confirmed | 503 | `unconfirmed` | `false` |
| Commit or commit acknowledgement failed, or the settlement task was lost | 503 if a response is available | `unconfirmed` | `false`; durable state `unknown` |
| Store, lease or admission failure before commit was attempted, ahead of the mutation transaction | 503 | `unconfirmed` | `false`; durable state `not_started` |
| Lease loss or statement/admission failure inside the rolled-back mutation transaction | 503 | `unconfirmed` | `false`; durable state `not_committed` |
| A stored resource cannot be decoded | 500 | `unconfirmed` | `false`; durable state `not_started` ahead of the mutation transaction, `not_committed` inside it |
| Precondition/graph refusal | 412/409 | `unconfirmed` | `false`; durable state `not_committed` |
| Namespace too large inside the mutation transaction | 507 | `unconfirmed` | `false`; durable state `not_committed` |

Initial mode/evidence/admission failures may report `durable: "not_started"`.
Legacy validation/authentication errors need not contain these acknowledgement
members and cannot authorize cleanup. A covering local live result carries
`X-Ferrum-Config-Cursor`. This proves only this process's application; it does
not assert every remote DP has applied the change. CP consumers must separately
qualify downstream live application and retain recovery state in the meantime.

After a MongoDB transaction is confirmed committed, internal mTLS admission
mutex cleanup drains every guard and logs redacted cleanup failures for operator
recovery. Cleanup cannot turn that confirmed durable result into a failed or
unknown mutation. Transaction commit uncertainty still retains the mTLS fence;
the final audit, namespace admission lease release and live checks above still
control cleanup authorization.

Ordinary mutations on these routes retain their error contracts: proxy deletion
uses `Error` for plugin-composition rejection (`400`) and the typed `error` /
`detail` atomicity refusal (`501`). Namespace contention (`503`) may carry
`Retry-After: 1`; ordinary committed-not-live responses have `applied: false`
and may carry `X-Ferrum-Config-Cursor`. Pre-commit responses never carry that
cursor. Conditional dependency or ownership refusals use the deployment
acknowledgement at `409` for both removal and spec replacement. A `503` from
either mode never authorizes automatic recovery replay or journal removal.

### Undecodable stored resources

The snapshot and both mutations read the whole namespace, so one stored resource
that cannot be decoded stops them, also when it does not belong to the target.
They answer `500`, issue no token and apply nothing:

```json
{
  "error": "Deployment authority refused: the stored configuration contains a data-integrity error. Repair the identified stored resource.",
  "failure_class": "data_integrity",
  "deployment_error_details": [
    { "resource_type": "proxy", "resource_id": "proxy-123" }
  ],
  "durable": "not_started",
  "live": "unconfirmed",
  "recovery_cleanup_authorized": false
}
```

`resource_id` is absent when it is unknown, and the decode error itself is never
returned. A retry does not help until the resource is
[repaired](admin_api.md#repairing-a-stored-resource-that-cannot-be-decoded). The repair
changes the namespace, so a token from before it can be stale (`412`). Releases
up to 1.7.0 answered `503` here, like an unavailable database.

### What a consumer must do

A consumer adopting this capability must:

1. Capture and retain one coherent owner snapshot and its original token before
   validating the intended deployment. Compare the complete target spec and
   plugin bodies, including stored external-reference evidence.
2. Use the exact write route above with that original token. Never refresh the
   token merely to make recovery pass, and never downgrade to an ordinary
   DELETE, spec PUT, or restore-minus-target.
3. Require a complete response with the expected profile/target,
   `durable: "committed"`, `live: "applied"`, and
   `recovery_cleanup_authorized: true` before removing an automatic recovery
   journal or proceeding with dependent cleanup.
4. Retain the encrypted original journal after refusal, missing fields,
   committed-but-not-live results, audit/lease failures, cancellation or lost
   transport. Cancellation can leave an owned transaction settling on the
   server; absence of a response is never replay authorization. Reconciliation
   may inspect current owner state, but a fresh read cannot retroactively
   authorize replay of the original destructive action.

This is an owner capability and adoption contract. It does not assert Nexus
adoption, packaged qualification, publication or advisory closure.
