//! Database config loader with incremental polling.
//!
//! **Incremental polling strategy**:
//! 1. Admin and import write paths append durable `config_changes` records in
//!    the same transaction as SQL resource mutations.
//! 2. Pollers read ordered change records after their accepted sequence cursor,
//!    collapse each resource to its final operation in the batch, and point-load
//!    only changed resource IDs. Consumer changes force an authoritative full
//!    reload so credentials stripped from the published snapshot by runtime
//!    quarantine can be rehydrated after a repair.
//! 3. Deletes are delivered from durable delete records; normal incremental
//!    polling does not scan every resource ID or rely on wall-clock timestamps.
//!
//! On startup, a transaction-scoped full load seeds the initial config and
//! accepted sequence cursor. Full loads use deterministic keyset pagination
//! (`id > last_id`) so mutable tables cannot shift under `OFFSET`. If an
//! incremental poll fails or the cursor is older than retained change history,
//! the loop falls back to a full reload and reseeds the accepted sequence.
//!
//! **Key implementation details**:
//! - Postgres `?` → `$N` placeholder rewrite via `q()` method (sqlx `Any` uses `?`)
//! - ID lookups are chunked by `ASSOCIATION_LOOKUP_CHUNK_SIZE` (500) per IN clause
//! - The active pool is published atomically with its failover topology
//!   (`DbFailoverTopologyState`), enabling zero-downtime DNS re-resolution on failover
//! - Batch chunking (`BATCH_CHUNK_SIZE`) for large imports to stay within DB limits

use crate::config::db_backend::{
    ConditionalNamespaceRestore, ConditionalNamespaceSnapshot, GatewayTrustBundleRevisionConflict,
    NamespacePreconditionFailed, PluginAssociationPreconditionFailed, RouteKey, UniqueValue,
    route_key_groups,
};
use crate::config::db_backend::{
    ConsumerQuarantineTracker, consumer_change_requires_authoritative_reload, undecodable_target_id,
};
use crate::config::deployment_mutation::{
    DeploymentGraphInvalid, DeploymentPrecondition, DeploymentSnapshot,
    ExternalSpecUpstreamConflict, StoredEvidence, deployment_commit_unknown,
    deployment_known_columns, validate_deployment_candidate,
};
use crate::config::gateway_trust::GatewayTrustBundleRecord;
use crate::config::list_query::{self, ResourceListFilter};
use crate::config::namespace_registry::{
    NamespaceRegistryError as RegistryError, NamespaceRegistryPhase as RegistryPhase,
    NamespaceRegistryRetryableConflict, check_namespace_registry_fault, namespace_registry_fault,
    protected_namespaces_contains, require_namespace_registry_admission_leases,
};
use crate::config::policy_graph_scope::{
    PolicyGraphScope, guarded_admission_policy_plugin_names, is_guarded_admission_policy,
};
use crate::config::store_policy::{
    access_control_plugin_allows_consumer, consumer_identity_values,
    consumer_identity_values_from_fields, mesh_route_dispatch_referenced_upstream,
    mesh_route_dispatch_references_upstream_id, store_canonical_resource_hash_async,
};
use crate::config::types::{
    AuthMode, BackendScheme, CircuitBreakerConfig, Consumer, DispatchKind, GatewayConfig,
    HealthCheckConfig, LoadBalancerAlgorithm, PluginAssociation, PluginConfig, PluginScope, Proxy,
    ResponseBodyMode, RetryConfig, ServiceDiscoveryConfig, Upstream, UpstreamTarget,
};
use crate::config::validation_pipeline::{
    ConfigValidationRejection, ValidationAction, ValidationPipeline,
    collect_rejecting_runtime_config_errors, validate_plugin_file_dependencies_off_thread,
};
use crate::fips::approved::Sha256;
use crate::proxy::stream_match::StreamMatchCriteria;
use crate::time_compat::UtcTimestamp;
use crate::util::deserialization as config_decode;
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use dashmap::DashMap;
use sqlx::Executor;
use sqlx::Row;
use sqlx::{AnyPool, any::AnyPoolOptions, any::AnyRow};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

// Re-export trait types so existing `use crate::config::db_loader::{IncrementalResult, ...}` works.
#[allow(unused_imports)]
pub use crate::config::batch_atomicity::{
    AtomicBatchCounts, AtomicBatchFault, AtomicBatchGraph, AtomicBatchPhase,
    BatchAdmissionLeaseLost,
};
#[allow(unused_imports)]
pub use crate::config::db_backend::{
    ApiSpecListFilter, ApiSpecSortBy, BatchConfigWriteMode, DatabaseBackend,
    DbFailoverTopologyState, DbTlsReconnectError, DbTlsReconnectStage, FullConfigLoadPurpose,
    IncrementalResult, MtlsDnsAdmissionUnavailable, MtlsDnsIdentityConflict,
    NamespaceConfigAdmissionLeaseBackend, NamespaceResourceCounts, NamespacedResourceId,
    PROXY_ROUTE_CONFLICT_ERROR, PaginatedResult, ProxySubsetReference, SnapshotDataIntegrityError,
    SortOrder, TcpConnectionThrottleAttachmentConflict, extract_db_hostname, redact_url,
};

pub(crate) const CONFIG_ADMISSION_LEASE_DURATION_MILLIS: i64 = 120_000;

/// Rewrite `?` placeholders into PostgreSQL's `$n` form.
pub(crate) fn rewrite_query_placeholders(db_type: &str, sql: &str) -> String {
    if db_type != "postgres" {
        return sql.to_string();
    }
    let mut result = String::with_capacity(sql.len() + 16);
    let mut n = 0u32;
    for ch in sql.chars() {
        if ch == '?' {
            n += 1;
            result.push('$');
            // Inline u32 formatting to avoid format!() overhead
            let s = n.to_string();
            result.push_str(&s);
        } else {
            result.push(ch);
        }
    }
    result
}

/// SQL text Ferrum authored, rewritten for the target dialect.
///
/// SQLx 0.9 takes query text only as a `&'static str` or behind an explicit
/// [`sqlx::AssertSqlSafe`]. This type is the SQL backend's single assertion
/// point for the dynamic SQL it builds, so every constructor must uphold the
/// invariant: the text is assembled only from SQL literals, `?` placeholder
/// lists, numeric limits, dialect fragments chosen by `db_type`, and table or
/// column identifiers taken from fixed allowlists (or from database metadata
/// that was validated as a plain identifier). Request, stored, or other
/// operator data is never formatted into it; it is bound with `.bind()`.
#[derive(Debug, Clone)]
pub(crate) struct FerrumSql(String);

impl FerrumSql {
    /// Rewrite `?` placeholders for `db_type` (see
    /// [`rewrite_query_placeholders`]) and mark the result as Ferrum-authored
    /// SQL under the type-level invariant above.
    pub(crate) fn for_dialect(db_type: &str, sql: &str) -> Self {
        Self(rewrite_query_placeholders(db_type, sql))
    }
}

impl std::ops::Deref for FerrumSql {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for FerrumSql {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl sqlx::SqlSafeStr for FerrumSql {
    fn into_sql_str(self) -> sqlx::SqlStr {
        sqlx::SqlSafeStr::into_sql_str(sqlx::AssertSqlSafe(self.0))
    }
}

/// Lets one built statement be reused (`sqlx::query(&sql)` in a loop); each
/// use copies the text into the query.
impl sqlx::SqlSafeStr for &FerrumSql {
    fn into_sql_str(self) -> sqlx::SqlStr {
        sqlx::SqlSafeStr::into_sql_str(sqlx::AssertSqlSafe(self.0.as_str()))
    }
}

/// Database-side "now" in epoch milliseconds. Lease expiry is always compared
/// against the datastore's own clock, never a process clock.
pub(crate) fn config_admission_lease_now_sql(db_type: &str) -> &'static str {
    match db_type {
        "mysql" => "CAST(UNIX_TIMESTAMP(CURRENT_TIMESTAMP(3)) * 1000 AS SIGNED)",
        "sqlite" => "CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)",
        _ => "CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS BIGINT)",
    }
}

/// Conditional lease acquisition: takes the row only when it is unowned,
/// expired, or already owned by this owner. It never steals an unexpired
/// owner's lease, and it bumps `generation` on every ownership change.
pub(crate) fn config_admission_lease_acquire_sql(db_type: &str) -> FerrumSql {
    let now = config_admission_lease_now_sql(db_type);
    match db_type {
        "mysql" => FerrumSql::for_dialect(
            db_type,
            &format!(
                "INSERT INTO config_admission_locks \
             (namespace, owner, expires_at, generation) VALUES (?, ?, {now} + ?, 1) \
             ON DUPLICATE KEY UPDATE \
             generation = IF(\
                 expires_at <= {now} OR owner = VALUES(owner), \
                 IF(owner = VALUES(owner), generation, generation + 1), \
                 generation), \
             owner = IF(expires_at <= {now} OR owner = VALUES(owner), VALUES(owner), owner), \
             expires_at = IF(owner = VALUES(owner), VALUES(expires_at), expires_at)"
            ),
        ),
        _ => FerrumSql::for_dialect(
            db_type,
            &format!(
                "INSERT INTO config_admission_locks \
                 (namespace, owner, expires_at, generation) VALUES (?, ?, {now} + ?, 1) \
                 ON CONFLICT (namespace) DO UPDATE SET \
                 generation = CASE \
                     WHEN config_admission_locks.owner = excluded.owner \
                     THEN config_admission_locks.generation \
                     ELSE config_admission_locks.generation + 1 END, \
                 owner = excluded.owner, expires_at = excluded.expires_at \
                 WHERE config_admission_locks.expires_at <= {now} \
                    OR config_admission_locks.owner = excluded.owner"
            ),
        ),
    }
}

/// SQLSTATE classes a namespace registry mutation may safely retry.
///
/// `40001` is `serialization_failure` (PostgreSQL) and also the SQLSTATE MySQL
/// reports for a deadlock victim; `40P01` is PostgreSQL's `deadlock_detected`.
/// Both are raised by the server *instead of* committing, so nothing from the
/// transaction is durable. Nothing else belongs here: `23505`/`23000`
/// uniqueness violations are real conflicts a retry would only repeat, and
/// connectivity failures carry no SQLSTATE at all.
const RETRYABLE_TRANSACTION_CONFLICT_SQLSTATES: &[&str] = &["40001", "40P01"];

/// True when `code` is a SQLSTATE the database uses to say "I aborted your
/// transaction; nothing was applied, try again".
pub fn sqlstate_is_retryable_transaction_conflict(code: &str) -> bool {
    RETRYABLE_TRANSACTION_CONFLICT_SQLSTATES.contains(&code)
}

/// Chain-aware, code-based classification of a database-aborted transaction.
///
/// Persistence layers wrap driver errors with their own context, so the
/// outermost message alone misses the abort. Only the SQLSTATE — or, on SQLite,
/// the numeric result code — is inspected; the driver's message is never read,
/// rendered, or logged, because it names the relation and the conflicting
/// transaction.
pub fn is_retryable_sql_transaction_conflict(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<sqlx::Error>())
        .any(sqlx_error_is_retryable_transaction_conflict)
}

fn sqlx_error_is_retryable_transaction_conflict(error: &sqlx::Error) -> bool {
    use sqlx::error::DatabaseError;
    let sqlx::Error::Database(database_error) = error else {
        return false;
    };
    // SQLite reports the same "I refused to serialize these two transactions"
    // outcome as a busy/locked extended code instead of a SQLSTATE.
    if database_error
        .try_downcast_ref::<sqlx::sqlite::SqliteError>()
        .is_some()
    {
        return DatabaseError::code(&**database_error)
            .is_some_and(|code| sqlite_code_is_retryable_write_conflict(code.as_ref()));
    }
    DatabaseError::code(&**database_error)
        .is_some_and(|code| sqlstate_is_retryable_transaction_conflict(code.as_ref()))
}

/// True when `code` is a SQLite result code that means "this write could not
/// take the writer lock, so nothing from the transaction was applied".
///
/// `SQLITE_BUSY` (5) and `SQLITE_LOCKED` (6) — and every extended code built on
/// them, notably `SQLITE_BUSY_SNAPSHOT` (517), which `PRAGMA busy_timeout`
/// deliberately does *not* wait out — are raised **instead of** committing.
/// They are the SQLite analogue of PostgreSQL's `40001`, so the caller gets the
/// same typed retryable conflict rather than a 500 carrying driver text.
pub fn sqlite_code_is_retryable_write_conflict(code: &str) -> bool {
    code.parse::<i32>()
        .is_ok_and(|code| matches!(code & 0xff, 5 | 6))
}

/// Replace a database-aborted registry mutation with the typed retryable
/// conflict so admin responders never have to inspect driver text.
///
/// The original error is deliberately dropped rather than chained: it is the
/// only place the driver message could still leak into a `{:#}` rendering, and
/// the SQLSTATE has already been consumed by the classification above.
fn classify_namespace_registry_result<T>(
    result: Result<T, anyhow::Error>,
) -> Result<T, anyhow::Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) if is_retryable_sql_transaction_conflict(&error) => {
            Err(anyhow::Error::new(NamespaceRegistryRetryableConflict))
        }
        Err(error) => Err(error),
    }
}

pub(crate) const MYSQL_MTLS_DNS_ADMISSION_LOCK_INSERT_SQL: &str = "INSERT INTO mtls_dns_admission_locks \
     (namespace, updated_at) VALUES (?, ?) \
     ON DUPLICATE KEY UPDATE updated_at = mtls_dns_admission_locks.updated_at";
pub(crate) const MYSQL_CONFIG_CHANGE_LOCK_INSERT_SQL: &str = "INSERT INTO config_change_locks \
     (lock_name, updated_at) VALUES (?, ?) \
     ON DUPLICATE KEY UPDATE updated_at = config_change_locks.updated_at";
pub(crate) const MYSQL_PROXY_ROUTE_LOCK_INSERT_SQL: &str = "INSERT INTO proxy_route_locks \
     (namespace, route_key_hash, created_at) VALUES (?, ?, ?) \
     ON DUPLICATE KEY UPDATE created_at = proxy_route_locks.created_at";

// ── Gateway trust bundles (issue #3727) ─────────────────────────────────────
//
// `namespace` is the primary key, so `WHERE namespace = ?` is already a unique
// index seek and the `(namespace, id)` form only narrows it. Every statement
// carries the namespace: the tenant boundary is in the query, never applied
// after the read.

/// `config_changes.resource_type` for gateway trust-bundle mutations. The
/// incremental loaders match on this exact string.
pub(crate) const GATEWAY_TRUST_BUNDLE_RESOURCE_TYPE: &str = "gateway_trust_bundle";

/// The proxies of a namespace that name one upstream together with a subset.
/// Without `ORDER BY`: asked for the order of `id`, SQLite reads the whole
/// namespace through `idx_proxies_ns_id` instead of seeking
/// `idx_proxies_ns_upstream_id`.
pub(crate) const PROXY_SUBSET_REFERENCES_SQL: &str = "SELECT id, upstream_subset FROM proxies \
     WHERE namespace = ? AND upstream_id = ? AND upstream_subset IS NOT NULL";

/// The newest retained change sequence of each of `resource_types` types in a
/// namespace. Binds `(namespace, resource_type)` once per type.
///
/// One `ORDER BY sequence DESC LIMIT 1` seek per type on the `(namespace,
/// resource_type, sequence)` index. A single `IN` over several types has no
/// index order to stop early on: the engine would sort every retained change of
/// those types, or walk back over newer changes of the others. One statement
/// keeps the types on one snapshot.
pub(crate) fn newest_config_changes_sql(resource_types: usize) -> String {
    let seeks: Vec<String> = (0..resource_types)
        .map(|index| {
            format!(
                "SELECT sequence FROM (SELECT sequence FROM config_changes \
                 WHERE namespace = ? AND resource_type = ? \
                 ORDER BY sequence DESC LIMIT 1) AS newest_{index}"
            )
        })
        .collect();
    seeks.join(" UNION ALL ")
}

const GATEWAY_TRUST_BUNDLE_SELECT_BY_NAMESPACE_SQL: &str =
    "SELECT * FROM gateway_trust_bundles WHERE namespace = ?";
const GATEWAY_TRUST_BUNDLE_SELECT_BY_ID_SQL: &str =
    "SELECT * FROM gateway_trust_bundles WHERE namespace = ? AND id = ?";
const GATEWAY_TRUST_BUNDLE_SELECT_REVISION_SQL: &str =
    "SELECT revision FROM gateway_trust_bundles WHERE namespace = ? AND id = ?";
const GATEWAY_TRUST_BUNDLE_COUNT_SQL: &str =
    "SELECT COUNT(*) AS cnt FROM gateway_trust_bundles WHERE namespace = ?";
const GATEWAY_TRUST_BUNDLE_PAGE_SQL: &str =
    "SELECT * FROM gateway_trust_bundles WHERE namespace = ? ORDER BY id LIMIT ? OFFSET ?";
const GATEWAY_TRUST_BUNDLE_INSERT_SQL: &str = "INSERT INTO gateway_trust_bundles \
     (namespace, id, trust_domain, bundle, revision, updated_by, created_at, updated_at) \
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
/// Compare-and-set update. `revision` is in the WHERE clause, so the write is
/// the compare: two admin replicas that both read revision N issue the same
/// statement and the database serializes them — the loser matches zero rows
/// under any isolation level, including plain READ COMMITTED, and reports a
/// conflict instead of overwriting the winner's rotation.
const GATEWAY_TRUST_BUNDLE_UPDATE_SQL: &str = "UPDATE gateway_trust_bundles \
     SET trust_domain = ?, bundle = ?, revision = ?, updated_by = ?, updated_at = ? \
     WHERE namespace = ? AND id = ? AND revision = ?";
const GATEWAY_TRUST_BUNDLE_DELETE_SQL: &str =
    "DELETE FROM gateway_trust_bundles WHERE namespace = ? AND id = ?";

#[derive(Clone, Copy, PartialEq, Eq)]
enum FullLoadPurpose {
    /// Runtime / poll full loads. Undecodable rows become
    /// [`RowDecodeRejection`] so poll loops keep last-known-good config and
    /// leave admin writes open for in-band repair (issue #2997 / #2158).
    Runtime,
    /// Snapshot restore integrity path. Undecodable rows become
    /// [`SnapshotDataIntegrityError`] (not a poll-repair marker).
    RestoreSnapshot,
    /// Synchronous admin-write admission validation. Undecodable rows must
    /// fail the write with the actionable decode reason, but must **not**
    /// carry [`RowDecodeRejection`] — that marker means "keep admin writable
    /// / keep last-known-good" for background poll loops, not for the
    /// admission check that is already running inside an admin write.
    AdmissionValidation,
    /// Pre-mutation baseline graph read taken by a repair-safe DELETE before it
    /// removes the row. Undecodable rows keep [`RowDecodeRejection`] so the
    /// delete path can recognise that the baseline is blocked by the very row
    /// being repaired and fall back to the strictest empty baseline instead of
    /// failing the write (issue #2997).
    RepairDeleteBaseline,
}

impl FullLoadPurpose {
    fn operation(self) -> &'static str {
        match self {
            Self::Runtime => "load_full_config",
            Self::RestoreSnapshot => "load_namespace_snapshot",
            Self::AdmissionValidation => "validate_namespace_admission",
            Self::RepairDeleteBaseline => "mtls_dns_repair_delete_baseline",
        }
    }

    /// Classify a failed query of `resource_type` rows. The driver decodes every
    /// value while it fetches, so a stored value that it cannot decode fails the
    /// whole query. A restore snapshot reports that as corrupt data, without the
    /// id that no row gave. Everything else, such as a lost connection, stays an
    /// availability failure.
    fn map_query_error(self, resource_type: &'static str, error: anyhow::Error) -> anyhow::Error {
        if self == Self::RestoreSnapshot && is_undecodable_sql_value(&error) {
            return self.map_row_error(resource_type, None, error);
        }
        error
    }

    fn map_row_error(
        self,
        resource_type: &'static str,
        resource_id: Option<String>,
        error: anyhow::Error,
    ) -> anyhow::Error {
        match self {
            Self::RestoreSnapshot => anyhow::Error::new(SnapshotDataIntegrityError::new(
                resource_type,
                resource_id,
                error,
            )),
            Self::AdmissionValidation => {
                // Peel any poll-loop marker attached by row_to_* wrappers so
                // synchronous admission returns a plain decode failure.
                demote_row_decode_rejection(error)
            }
            Self::Runtime | Self::RepairDeleteBaseline => {
                if is_proxy_plugin_association_load_error(&error)
                    || is_transient_database_error(&error)
                {
                    // Association integrity markers and connectivity/driver
                    // faults must not be rebadged as RowDecodeRejection
                    // (issue #2997 precision).
                    error
                } else {
                    mark_row_decode_rejection(resource_type, resource_id, error)
                }
            }
        }
    }
}

/// [`RowDecodeRejection::stored_as`] of the SQL stores.
pub(crate) const SQL_ROW: &str = "SQL row";
/// [`RowDecodeRejection::stored_as`] of MongoDB.
pub(crate) const MONGO_DOCUMENT: &str = "MongoDB document";

/// Marker for a stored SQL row or MongoDB document that could not be decoded into
/// the domain model (malformed JSON, `ColumnDecode`, etc.).
///
/// Distinct from connectivity/driver failures and from
/// [`ConfigValidationRejection`]: the database answered, but one or more rows
/// are undecodable. Poll loops treat this like a validation rejection — keep
/// last-known-good runtime config and leave admin writable after the migration
/// gate — while startup still marks the load non-transient so backup bootstrap
/// cannot mask a broken row (issue #2997).
///
/// `Display` includes the underlying decode/parse reason so operator-facing
/// `to_string()` / `{}` sites (poll logs, admin surfaces that render the
/// chain) keep the actionable detail without requiring `{:#}`. The reason is
/// the prior error's Display text (parse/decode messages), never raw column
/// bodies.
#[derive(Debug)]
pub(crate) struct RowDecodeRejection {
    /// What could not be decoded: [`SQL_ROW`] or [`MONGO_DOCUMENT`].
    pub stored_as: &'static str,
    pub resource_type: &'static str,
    pub resource_id: Option<String>,
    pub reason: String,
}

impl std::fmt::Display for RowDecodeRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.resource_id {
            Some(id) => write!(
                f,
                "{} decode rejected for {} {:?}: {}",
                self.stored_as, self.resource_type, id, self.reason
            ),
            None => write!(
                f,
                "{} decode rejected for {}: {}",
                self.stored_as, self.resource_type, self.reason
            ),
        }
    }
}

impl std::error::Error for RowDecodeRejection {}

/// Returns `true` when the error carries a [`RowDecodeRejection`] marker.
///
/// The marker is attached as the owned [`anyhow::Error`] payload (or as an
/// anyhow context value) and is downcastable through the chain via
/// [`anyhow::Error::is`].
pub(crate) fn is_row_decode_rejection(err: &anyhow::Error) -> bool {
    err.is::<RowDecodeRejection>()
}

/// Returns `true` when the SQL driver failed because it could not decode a
/// stored value, not because the database did not answer.
pub(crate) fn is_undecodable_sql_value(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<sqlx::Error>(),
            Some(
                sqlx::Error::Decode(_)
                    | sqlx::Error::ColumnDecode { .. }
                    | sqlx::Error::ColumnIndexOutOfBounds { .. }
                    | sqlx::Error::ColumnNotFound(_)
                    | sqlx::Error::TypeNotFound { .. }
            )
        )
    })
}

/// Returns `true` when a read failed because a stored resource cannot be decoded.
/// An outage, a refused query or a failed task is not such a failure, and neither
/// is a plugin association that decodes but refers to nothing.
pub(crate) fn is_undecodable_resource_error(error: &anyhow::Error) -> bool {
    if is_undecodable_sql_value(error) {
        return true;
    }
    !error
        .chain()
        .any(|cause| cause.is::<ProxyPluginAssociationLoadError>())
        && error.chain().any(|cause| {
            cause.is::<RowDecodeRejection>()
                || cause.is::<SnapshotDataIntegrityError>()
                || cause.is::<UndecodableAdmissionRow>()
        })
}

/// Attach a [`RowDecodeRejection`] marker of a SQL row unless one is already
/// present.
///
/// Builds a self-contained marker via [`anyhow::Error::new`] (not
/// `.context(...)`) so top-level `Display` / `to_string()` carry the decode
/// reason without relying on the `{:#}` alternate formatter, and so `{:#}`
/// does not duplicate the reason through a source link.
pub(crate) fn mark_row_decode_rejection(
    resource_type: &'static str,
    resource_id: Option<String>,
    error: anyhow::Error,
) -> anyhow::Error {
    mark_decode_rejection(SQL_ROW, resource_type, resource_id, error)
}

/// [`mark_row_decode_rejection`] for a MongoDB document.
pub(crate) fn mark_document_decode_rejection(
    resource_type: &'static str,
    resource_id: Option<String>,
    error: anyhow::Error,
) -> anyhow::Error {
    mark_decode_rejection(MONGO_DOCUMENT, resource_type, resource_id, error)
}

fn mark_decode_rejection(
    stored_as: &'static str,
    resource_type: &'static str,
    resource_id: Option<String>,
    error: anyhow::Error,
) -> anyhow::Error {
    if is_row_decode_rejection(&error) {
        error
    } else {
        let reason = error.to_string();
        anyhow::Error::new(RowDecodeRejection {
            stored_as,
            resource_type,
            resource_id,
            reason,
        })
    }
}

/// The decode reason of a row that a synchronous admission check met, without
/// the poll-loop meaning of [`RowDecodeRejection`].
#[derive(Debug)]
struct UndecodableAdmissionRow(String);

impl std::fmt::Display for UndecodableAdmissionRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UndecodableAdmissionRow {}

/// Drop a [`RowDecodeRejection`] marker, preserving the actionable decode
/// reason. Used by synchronous admission validation so admin-write failures
/// are not classified as poll-loop repairable rejections.
fn demote_row_decode_rejection(error: anyhow::Error) -> anyhow::Error {
    if !is_row_decode_rejection(&error) {
        return error;
    }
    match error.downcast::<RowDecodeRejection>() {
        Ok(rejection) => anyhow::Error::new(UndecodableAdmissionRow(rejection.reason)),
        Err(error) => error,
    }
}

thread_local! {
    /// Route buckets write transactions read on this thread, so a test can
    /// prove a bulk insert does not read one per proxy. Thread-local so
    /// parallel tests cannot perturb the count.
    static ROUTE_BUCKET_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Number of route buckets write transactions read on the calling thread since
/// it started.
#[doc(hidden)]
pub fn route_bucket_reads_for_test() -> u64 {
    ROUTE_BUCKET_READS.with(std::cell::Cell::get)
}

/// The hosts already routed in one `(namespace, listen_port, listen_path)`
/// bucket, for a bulk insert that checks many proxies against it.
///
/// [`Self::overlaps`] answers what [`crate::config::types::hosts_overlap`]
/// against each routed proxy in turn would, without walking all of them for a
/// plain hostname.
#[derive(Default)]
struct RouteBucketHosts {
    /// A routed proxy has no hosts, so it takes every host.
    catch_all: bool,
    hosts: HashSet<String>,
    /// The `*.` entries of `hosts`.
    wildcards: Vec<String>,
}

impl RouteBucketHosts {
    fn add(&mut self, hosts: Vec<String>) {
        self.catch_all |= hosts.is_empty();
        for host in hosts {
            if host.starts_with("*.") && !self.hosts.contains(&host) {
                self.wildcards.push(host.clone());
            }
            self.hosts.insert(host);
        }
    }

    fn overlaps(&self, hosts: &[String]) -> bool {
        use crate::config::types::wildcard_matches;

        if self.catch_all {
            return true;
        }
        if hosts.is_empty() {
            return !self.hosts.is_empty();
        }
        hosts.iter().any(|host| {
            self.hosts.contains(host)
                || self
                    .wildcards
                    .iter()
                    .any(|wildcard| wildcard_matches(wildcard, host))
                || (host.starts_with("*.")
                    && self
                        .hosts
                        .iter()
                        .any(|routed| wildcard_matches(host, routed)))
        })
    }
}

/// The JSON text columns of one `consumers` row.
struct ConsumerJsonColumns {
    labels: String,
    credentials: String,
    acl_groups: String,
}

struct PluginConfigRef {
    id: String,
    scope: PluginScope,
    proxy_id: Option<String>,
}

type ProxyPluginAssociations = HashMap<String, Vec<PluginAssociation>>;
type PluginConfigRefs = HashMap<String, PluginConfigRef>;

#[derive(Debug)]
pub(crate) struct ProxyPluginAssociationLoadError {
    message: String,
    source: Option<sqlx::Error>,
}

impl ProxyPluginAssociationLoadError {
    fn new(message: String) -> Self {
        Self {
            message,
            source: None,
        }
    }

    fn with_source(message: String, source: sqlx::Error) -> Self {
        Self {
            message,
            source: Some(source),
        }
    }
}

impl std::fmt::Display for ProxyPluginAssociationLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProxyPluginAssociationLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}

pub(crate) fn is_proxy_plugin_association_load_error(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<ProxyPluginAssociationLoadError>()
        .is_some()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ConsumerCredentialIndexEntry {
    credential_type: &'static str,
    credential_hash: String,
}

pub(crate) fn credential_value_hash(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hex::encode(hasher.finalize())
}

fn canonical_mtls_identity(identity: &str) -> &str {
    identity.trim()
}

fn consumer_credential_index_entries(consumer: &Consumer) -> Vec<ConsumerCredentialIndexEntry> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();

    for entry in consumer.credential_entries("keyauth") {
        if let Some(key) = entry.get("key").and_then(|value| value.as_str()) {
            let indexed = ConsumerCredentialIndexEntry {
                credential_type: "keyauth",
                credential_hash: credential_value_hash(key),
            };
            if seen.insert(indexed.clone()) {
                entries.push(indexed);
            }
        }
    }

    for entry in consumer.credential_entries("mtls_auth") {
        if let Some(identity) = entry.get("identity").and_then(|value| value.as_str()) {
            let indexed = ConsumerCredentialIndexEntry {
                credential_type: "mtls_auth",
                credential_hash: credential_value_hash(canonical_mtls_identity(identity)),
            };
            if seen.insert(indexed.clone()) {
                entries.push(indexed);
            }
        }
    }

    // HMAC secrets are hashed before entering the index: the composite primary
    // key is the cross-process uniqueness backstop, while the stored index
    // never contains the credential itself. Namespace remains part of that
    // primary key, so separate tenants may intentionally reuse a secret.
    for entry in consumer.credential_entries("hmac_auth") {
        if let Some(secret) = entry.get("secret").and_then(|value| value.as_str()) {
            let indexed = ConsumerCredentialIndexEntry {
                credential_type: "hmac_auth",
                credential_hash: credential_value_hash(secret),
            };
            if seen.insert(indexed.clone()) {
                entries.push(indexed);
            }
        }
    }

    entries
}

fn consumer_identity_probe_fields<'a>(
    consumer_id: &'a str,
    username: &'a str,
    custom_id: Option<&'a str>,
) -> Vec<(&'a str, &'a str)> {
    let mut candidates = vec![("id", consumer_id), ("username", username)];
    if let Some(custom_id) = custom_id {
        candidates.push(("custom_id", custom_id));
    }
    candidates
}

pub(crate) fn proxy_route_key_hash(listen_path: Option<&str>) -> String {
    let mut hasher = Sha256::new();
    match listen_path {
        Some(path) => {
            hasher.update(b"path\0");
            hasher.update(path.as_bytes());
        }
        None => hasher.update(b"host-only\0"),
    }
    hex::encode(hasher.finalize())
}

pub(crate) fn format_consumer_identity_conflict(
    candidate_field: &str,
    candidate_value: &str,
    existing_field: &str,
    existing_id: &str,
) -> String {
    match (candidate_field, existing_field) {
        ("username", "username") => format!(
            "A consumer with username {:?} already exists (consumer {:?})",
            candidate_value, existing_id
        ),
        ("custom_id", "custom_id") => format!(
            "A consumer with custom_id {:?} already exists (consumer {:?})",
            candidate_value, existing_id
        ),
        ("username", "custom_id") => format!(
            "Consumer username {:?} conflicts with custom_id of consumer {:?}",
            candidate_value, existing_id
        ),
        ("custom_id", "username") => format!(
            "Consumer custom_id {:?} conflicts with username of consumer {:?}",
            candidate_value, existing_id
        ),
        _ => format!(
            "Consumer {} {:?} conflicts with {} of consumer {:?}",
            candidate_field, candidate_value, existing_field, existing_id
        ),
    }
}

fn upstream_backend_tls_san_allow_list_json(
    upstream: &Upstream,
) -> Result<Option<String>, anyhow::Error> {
    if upstream.backend_tls_san_allow_list.is_empty() {
        Ok(None)
    } else {
        serde_json::to_string(&upstream.backend_tls_san_allow_list)
            .map(Some)
            .map_err(Into::into)
    }
}

#[derive(Debug)]
struct ConfigChangeRecord {
    sequence: u64,
    resource_type: String,
    resource_id: String,
    operation: String,
}

/// Database connection pool tuning parameters.
///
/// These are exposed via `FERRUM_DB_POOL_*` environment variables and applied
/// to all SQLx pools (primary, failover, and read replica).
#[derive(Debug, Clone)]
pub struct DbPoolConfig {
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout_seconds: u64,
    pub idle_timeout_seconds: u64,
    pub max_lifetime_seconds: u64,
    /// Maximum time (seconds) for each SQL pool *creation* attempt (initial
    /// connect, failover, replica, reconnect, migrate). Default: 10.
    ///
    /// Enforced by [`await_pool_connect_with_timeout`] around sqlx
    /// `AnyPoolOptions::connect` — sqlx's native PG/MySQL drivers (still in 0.9.1) ignore a
    /// `connect_timeout` URL query parameter, so Ferrum must bound the future
    /// itself. Separate from [`Self::acquire_timeout_seconds`], which still
    /// covers in-pool checkout wait + connect. `0` disables the bound.
    pub connect_timeout_seconds: u64,
    /// Maximum execution time (seconds) for any single SQL statement. Default:
    /// 30, max 3600 (clamped at `EnvConfig` parse time). Set via
    /// `SET statement_timeout` (PostgreSQL) or `SET SESSION max_execution_time`
    /// (MySQL) on every new connection. Prevents runaway queries from holding
    /// connections indefinitely. 0 = disabled (no per-statement timeout).
    /// Ignored for SQLite.
    pub statement_timeout_seconds: u64,
}

impl Default for DbPoolConfig {
    fn default() -> Self {
        Self {
            max_connections: 32,
            min_connections: 1,
            acquire_timeout_seconds: 30,
            idle_timeout_seconds: 600,
            max_lifetime_seconds: 300,
            connect_timeout_seconds: 10,
            statement_timeout_seconds: 30,
        }
    }
}

/// Await a SQL pool-connect future with the configured per-attempt bound.
///
/// Centralized so initial, failover, replica, reconnect, and migrate paths
/// cannot drift. `timeout_seconds == 0` leaves the future unbounded (OS /
/// `acquire_timeout` still apply inside sqlx). On expiry the connect future is
/// dropped — no detached connect attempt — and the error is a typed
/// `sqlx::Error::Io(TimedOut)` with a non-secret message so failover / backup
/// classification stays transient without embedding the DSN.
///
/// [`connect_any_pool_with_timeout`] reads TLS material before dialing; that
/// read runs on a detached OS thread fenced by a process-wide one-permit
/// semaphore, so a stalled mount leaves at most one blocked reader for the
/// whole process rather than one per attempt, and never a pinned blocking-pool
/// thread that would hold up runtime teardown.
pub(crate) async fn await_pool_connect_with_timeout<F, T>(
    timeout_seconds: u64,
    connect: F,
) -> Result<T, sqlx::Error>
where
    F: std::future::Future<Output = Result<T, sqlx::Error>>,
{
    if timeout_seconds == 0 {
        return connect.await;
    }
    match tokio::time::timeout(std::time::Duration::from_secs(timeout_seconds), connect).await {
        Ok(result) => result,
        Err(_elapsed) => Err(sqlx::Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("database pool connect timed out after {timeout_seconds}s"),
        ))),
    }
}

/// Make sure a PostgreSQL or MySQL pool will find Ferrum's pinned rustls
/// provider as the process default before it dials.
///
/// Vendored `sqlx-core` (patch 003, issue #8098) builds its TLS connector from
/// `CryptoProvider::get_default()`. The binary installs that provider at
/// bootstrap; this covers library consumers and tests that never ran it, which
/// would otherwise connect with the driver's own unpinned fallback. While FIPS
/// mode is enforced it also refuses a non-FIPS process default. A no-op for
/// SQLite, which has no TLS.
pub(crate) fn ensure_sql_tls_crypto_provider(db_type: &str) -> Result<(), sqlx::Error> {
    if matches!(db_type, "postgres" | "mysql") {
        crate::fips::ensure_internal_client_crypto_provider()
            .map_err(|err| sqlx::Error::Tls(Box::new(err)))?;
    }
    Ok(())
}

/// Connect an `AnyPool` under [`await_pool_connect_with_timeout`].
///
/// Snapshot TLS paths before connecting so a rejected rotation cannot change
/// the material used by replacement connections in the retained pool. The
/// snapshot read goes through `SqlTlsSnapshot::load_detached`, never
/// `spawn_blocking`: a stalled CA mount must not pin a blocking-pool thread
/// that runtime teardown then waits for, and the one-permit fence keeps a fast
/// reload watcher from accumulating abandoned readers.
pub(crate) async fn connect_any_pool_with_timeout(
    options: AnyPoolOptions,
    url: &str,
    db_type: &str,
    connect_timeout_seconds: u64,
) -> Result<AnyPool, sqlx::Error> {
    ensure_sql_tls_crypto_provider(db_type)?;
    await_pool_connect_with_timeout(
        effective_pool_connect_timeout_seconds(db_type, connect_timeout_seconds),
        async {
            let snapshot =
                crate::config::db_tls_snapshot::SqlTlsSnapshot::load_detached(url, db_type).await?;
            let (options, url) = snapshot.pin(options);
            options.connect(&url).await
        },
    )
    .await
}

/// Keep the SQL pool knob scoped to network database connects.
///
/// SQLite is local file I/O and the previous implementation deliberately did
/// not append a driver timeout for it. Preserve that contract while replacing
/// the ineffective PostgreSQL/MySQL URL parameter with a real future bound.
pub(crate) fn effective_pool_connect_timeout_seconds(
    db_type: &str,
    configured_seconds: u64,
) -> u64 {
    if db_type == "sqlite" {
        0
    } else {
        configured_seconds
    }
}

/// Build the `SET` SQL bounding how long a MySQL statement waits on a row
/// lock, or `None` when disabled or not MySQL.
///
/// PostgreSQL's `statement_timeout` already covers lock waits — it bounds the
/// whole statement, blocked or not. MySQL's `max_execution_time` does not: it
/// applies to read-only `SELECT`s, so an `INSERT` or `UPDATE` queued behind
/// another transaction's row or duplicate-key lock is unbounded there.
///
/// That is the pileup shape in issue #4146. When an admin client abandons a
/// config mutation, the server-side statements keep their locks until they
/// finish; the client's retry of the same all-or-nothing body then waits on
/// the abandoned attempt's locks, and each retry adds another waiter. Bounding
/// the wait with the same budget as the statement timeout makes an attempt
/// that can no longer succeed give its locks back instead of accumulating.
///
/// `innodb_lock_wait_timeout` is expressed in **seconds**, unlike the
/// millisecond `max_execution_time` above. The caller is responsible for
/// clamping `timeout_seconds` before calling (enforced at `EnvConfig` parse
/// time, 0..=3600), so the interpolation is always a plain integer literal.
pub(crate) fn lock_wait_timeout_sql(timeout_seconds: u64, is_mysql: bool) -> Option<String> {
    if timeout_seconds == 0 || !is_mysql {
        return None;
    }
    Some(format!(
        "SET SESSION innodb_lock_wait_timeout = {timeout_seconds}"
    ))
}

/// Add strict mode to a MySQL session, next to the modes it already has.
///
/// Without it, which is a server setting, MySQL cuts a value that is too long for
/// its column and only warns. A cut JSON column cannot be read back, so one accepted
/// write would keep every later load of its namespace from succeeding.
pub(crate) const MYSQL_STRICT_MODE_SQL: &str =
    "SET SESSION sql_mode = CONCAT(@@SESSION.sql_mode, ',STRICT_TRANS_TABLES')";

/// Build the `SET` SQL for per-statement timeouts, or `None` when disabled.
///
/// Returns:
/// - PostgreSQL: `SET statement_timeout = <ms>` (unquoted numeric)
/// - MySQL: `SET SESSION max_execution_time = <ms>`
/// - SQLite / `timeout_seconds == 0`: `None`
///
/// The caller is responsible for clamping `timeout_seconds` before calling
/// (enforced at `EnvConfig` parse time, 0..=3600).
pub(crate) fn statement_timeout_sql(
    timeout_seconds: u64,
    is_postgres: bool,
    is_mysql: bool,
) -> Option<String> {
    if timeout_seconds == 0 {
        return None;
    }
    let timeout_ms = timeout_seconds * 1000;
    if is_postgres {
        Some(format!("SET statement_timeout = {timeout_ms}"))
    } else if is_mysql {
        Some(format!("SET SESSION max_execution_time = {timeout_ms}"))
    } else {
        None
    }
}

/// Topology label passed to SQL reconnect transition test hooks (issue #3001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlReconnectTopology {
    Primary,
    Failover,
}

/// Async callback installed by external tests around
/// [`DatabaseStore::reconnect_for_topology`]'s publication/topology critical
/// section. Production leaves hooks unset.
pub type SqlReconnectTransitionHook = Arc<
    dyn Fn(SqlReconnectTopology) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// Optional test seams for proving reconnect transition serialization without
/// sleeps. Both callbacks are no-ops when unset.
#[derive(Clone, Default)]
pub struct SqlReconnectTransitionTestHooks {
    /// Invoked after a successful connect and immediately before awaiting the
    /// reconnect transition write lock.
    pub before_lock: Option<SqlReconnectTransitionHook>,
    /// Invoked while the reconnect transition write lock is held, after
    /// deferred migrations on the staged pool and after the pool and its
    /// topology were published together.
    pub while_holding: Option<SqlReconnectTransitionHook>,
}

/// Database configuration store.
///
/// The active pool is published inside `failover_topology` so it can be
/// atomically replaced when DNS re-resolution detects that the database FQDN
/// now points to a different IP, or on failover/failback. All readers (query
/// methods, transactions) take a cheap clone of the current pool, so in-flight
/// queries finish on the old pool while new queries go to the freshly
/// connected one.
#[derive(Clone)]
pub struct DatabaseStore {
    read_replica_url: Option<String>,
    read_replica_pool: Arc<ArcSwapOption<AnyPool>>,
    /// Read replicas belong to the configured primary topology. While the
    /// active write/runtime pool points at a failover URL, admin reads must
    /// stay on that same active pool rather than crossing into a replica of
    /// the unavailable primary topology. Also tracks sticky failover topology
    /// and the process-local opt-in divergence-risk marker (issue #3001), and
    /// publishes the active pool together with that topology as one value
    /// (issue #7061).
    failover_topology: DbFailoverTopologyState<AnyPool>,
    /// Write-locks serialize SQL reconnect publication + topology transitions
    /// across concurrent callers (DB polling/failover and DB TLS reload),
    /// including the deferred-migration await window. Admin mutations take a
    /// shared read lock via [`DatabaseBackend::acquire_write_topology_permit`]
    /// so a reconnect cannot redirect an in-flight write. Not taken on ordinary
    /// read/request hot paths.
    reconnect_transition: Arc<tokio::sync::RwLock<()>>,
    /// Monotonic process-local generation of the pool published under
    /// `reconnect_transition`. Captured by Admin writes and authoritative poll
    /// loads so sequence watermarks from different databases are never
    /// compared as one namespace history.
    topology_epoch: Arc<AtomicU64>,
    /// External-test hooks around [`Self::reconnect_transition`]. Empty in
    /// production; see [`Self::set_reconnect_transition_hooks_for_test`].
    reconnect_transition_test_hooks: Arc<std::sync::Mutex<Option<SqlReconnectTransitionTestHooks>>>,
    /// When true, [`Self::latest_change_sequence`] fails closed so tests can
    /// prove `sequence_unavailable` after a durable commit (issue #3926).
    latest_change_sequence_test_fault: Arc<AtomicBool>,
    /// When true, [`DatabaseBackend::ensure_atomic_batch_supported`] refuses
    /// as standalone MongoDB does, so tests can drive the non-atomic restore
    /// path on SQLite. Exists only in `test-support` builds.
    #[cfg(feature = "test-support")]
    atomic_batch_unsupported_test_fault: Arc<AtomicBool>,
    db_type: String,
    failover_urls: Vec<String>,
    pool_config: DbPoolConfig,
    slow_query_threshold_ms: Option<u64>,
    /// Maximum rows fetched per query during full config loading.
    /// Configurable via `FERRUM_DB_FULL_LOAD_PAGE_SIZE`. Default: 10000.
    full_load_page_size: i64,
    cert_expiry_warning_days: u64,
    backend_allow_ips: crate::config::BackendEgressPolicy,
    /// Optional age / per-namespace row retention for `audit_events`.
    audit_retention: crate::admin::audit::AuditRetentionPolicy,
    /// Per-namespace soft-cap cadence for max-row boundary scans (shared across
    /// store clones in this process). See [`crate::admin::audit::AuditMaxRowsPruneGate`].
    audit_max_rows_prune_gates: Arc<DashMap<String, crate::admin::audit::AuditMaxRowsPruneGate>>,
    /// Set to `true` when the store was created via
    /// [`DatabaseStore::connect_offline_with_pool_config`] — the lazy pool
    /// never ran migrations because the DB was unreachable at startup.
    /// Cleared once migrations succeed against a recovered DB. `reconnect()`
    /// checks this flag and runs migrations on the first successful reconnect
    /// so the polling loop does not loop forever on a missing schema.
    /// Shared via `Arc<AtomicBool>` so all clones of the store observe the
    /// same cleared-state after recovery.
    migrations_pending: Arc<std::sync::atomic::AtomicBool>,
    /// The namespaces this process is configured to serve, sorted and
    /// de-duplicated, applied once at startup from the already-resolved
    /// `EnvConfig` (issue #3955). Namespace DELETE and rename-away consult THIS
    /// set rather than re-reading `std::env::var("FERRUM_NAMESPACE")` /
    /// `FERRUM_CP_NAMESPACES` at request time, which would bypass the
    /// CLI > env > conf-file > default precedence and could protect the wrong
    /// namespaces.
    protected_namespaces: Vec<String>,
    /// Namespaces whose last published full load quarantined no consumer, so
    /// consumer changes can ride the incremental delta (issue #6060).
    consumer_quarantine: Arc<ConsumerQuarantineTracker>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdminReadSource {
    Primary,
    ReadReplica,
}

struct AdminReadPool {
    pool: AnyPool,
    source: AdminReadSource,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DatabaseTopology {
    Primary,
    Failover,
}

fn is_transient_failover_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .find_map(|source| source.downcast_ref::<sqlx::Error>())
        .is_some_and(is_transient_sqlx_error)
}

/// Marker carried by a database-initialization/reconnect error that a
/// failover or backup caller must treat as permanent (non-transient). Attached
/// under the human-readable context so the message is unchanged while the
/// classification stays discoverable via `anyhow`'s chained downcast.
#[derive(Debug)]
struct NonTransientDbInitError;

impl std::fmt::Display for NonTransientDbInitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("non-transient database initialization error")
    }
}

impl std::error::Error for NonTransientDbInitError {}

/// Wrap a non-transient failure with the [`NonTransientDbInitError`] marker
/// and an outer message that folds in the redacted driver cause.
///
/// `main` logs fatal startup/reconnect errors with `{}` (Display), which for an
/// `anyhow::Error` renders only the outermost context. Attaching just a static
/// explanation would therefore hide the actionable driver cause (bad password,
/// missing table, constraint failure, ...). We render the cause chain now —
/// before the marker/context are attached — redact any connection URLs in
/// `secrets`, and append it to the outer message so operators see what to fix.
/// The marker is kept below the message so it stays discoverable via `anyhow`'s
/// chained downcast.
fn mark_non_transient(
    error: anyhow::Error,
    context: impl std::fmt::Display,
    secrets: &[&str],
) -> anyhow::Error {
    let cause = crate::config::db_backend::redact_error_text(format!("{error:#}"), secrets);
    let message = format!("{context}: {cause}");
    error.context(NonTransientDbInitError).context(message)
}

/// Returns true when an error chain contains a transient database
/// connectivity/resource failure from SQL or MongoDB.
///
/// Full-config loading uses this to decide whether an on-disk backup is safe to
/// serve. Restore also uses it when the pre-snapshot namespace guard cannot be
/// acquired, so a pool/network outage retains the same operator-facing
/// `failure_class: connectivity` contract as a snapshot query outage. Schema
/// drift, decode, query, authentication, and validation failures return false.
pub(crate) fn is_transient_database_error(error: &anyhow::Error) -> bool {
    error.chain().any(|source| {
        if let Some(sqlx_err) = source.downcast_ref::<sqlx::Error>() {
            return is_transient_sqlx_error(sqlx_err);
        }
        if let Some(mongo_err) = source.downcast_ref::<mongodb::error::Error>() {
            return is_transient_mongo_load_error(mongo_err);
        }
        false
    })
}

fn is_transient_config_load_error(error: &anyhow::Error) -> bool {
    is_transient_database_error(error)
}

/// MongoDB counterpart to [`is_transient_sqlx_error`] for the full-config load
/// path: network I/O, connection-pool, server-selection, DNS, and retryable
/// topology command failures are transient. Other command/write/auth/decode
/// failures are non-transient.
pub(crate) fn is_transient_mongo_load_error(error: &mongodb::error::Error) -> bool {
    match error.kind.as_ref() {
        mongodb::error::ErrorKind::Io(_)
        | mongodb::error::ErrorKind::ConnectionPoolCleared { .. }
        | mongodb::error::ErrorKind::ServerSelection { .. }
        | mongodb::error::ErrorKind::DnsResolve { .. } => true,
        mongodb::error::ErrorKind::Command(command_error) => {
            // Prefer retryability labels supplied/derived by the driver, then
            // cover topology command responses that may remain after its one
            // retry and do not consistently carry a label across server
            // versions.
            error.contains_label(mongodb::error::RETRYABLE_WRITE_ERROR)
                || error.contains_label(mongodb::error::RETRYABLE_ERROR)
                || error.contains_label(mongodb::error::TRANSIENT_TRANSACTION_ERROR)
                || is_transient_mongo_command_code(command_error.code)
        }
        _ => false,
    }
}

// Retryable topology codes from the MongoDB retryable-reads specification and
// the driver's retryable read/write code lists. Authentication, decode, and
// write-concern validation codes are intentionally absent.
const TRANSIENT_MONGO_COMMAND_CODES: &[i32] = &[
    6,     // HostUnreachable
    7,     // HostNotFound
    89,    // NetworkTimeout
    91,    // ShutdownInProgress
    189,   // PrimarySteppedDown
    262,   // ExceededTimeLimit
    9001,  // SocketException
    10107, // NotWritablePrimary
    11600, // InterruptedAtShutdown
    11602, // InterruptedDueToReplStateChange
    13435, // NotPrimaryNoSecondaryOk
    13436, // NotPrimaryOrSecondary
];

pub(crate) fn is_transient_mongo_command_code(code: i32) -> bool {
    TRANSIENT_MONGO_COMMAND_CODES.contains(&code)
}

fn is_transient_sqlx_error(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Io(_)
        | sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed
        | sqlx::Error::WorkerCrashed => true,
        sqlx::Error::Database(database_error) => {
            if let Some(mysql_error) =
                database_error.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                && is_transient_mysql_error_number(mysql_error.number())
            {
                return true;
            }
            let is_sqlite = database_error
                .try_downcast_ref::<sqlx::sqlite::SqliteError>()
                .is_some();
            database_error
                .code()
                .is_some_and(|code| is_transient_database_code(code.as_ref(), is_sqlite))
        }
        _ => false,
    }
}

pub(crate) fn is_transient_database_code(code: &str, is_sqlite: bool) -> bool {
    code.starts_with("08")
        || is_sqlite
            && code
                .parse::<i32>()
                .is_ok_and(|code| matches!(code & 0xff, 5 | 6 | 14))
        || matches!(
            code,
            // PostgreSQL shutdown and resource-exhaustion connection failures
            // are listed explicitly. SQLite base/extended codes are handled
            // above only when the Any-driver error downcasts to SqliteError.
            "53300" | "57P01" | "57P02" | "57P03"
        )
}

pub(crate) fn is_transient_mysql_error_number(number: u16) -> bool {
    matches!(
        number,
        // Connection/resource and network read/write failures. Query and lock
        // wait timeouts (1205/3024) stay on the active topology.
        1040
            | 1158
            | 1159
            | 1160
            | 1161
            | 1203 // ER_TOO_MANY_USER_CONNECTIONS (max_user_connections)
            | 1226 // ER_USER_LIMIT_REACHED (per-user resource quota)
            | 2002
            | 2003
            | 2006
            | 2013
    )
}

/// Fold a failed MySQL `@@transaction_isolation` read and its `@@tx_isolation`
/// fallback into one error that PRESERVES the fallback `sqlx::Error` as its
/// source.
///
/// A MySQL primary can drop mid-`configure_full_load_snapshot` while this read
/// runs; that is a transient post-connect load failure the backup path is meant
/// to cover. If we stringified both `sqlx` failures into an opaque `anyhow!`
/// message, [`is_transient_config_load_error`] would find no typed
/// `sqlx::Error` in the chain and [`DatabaseStore::classify_initial_config_load_error`]
/// would mark the outage non-transient, refusing `FERRUM_DB_CONFIG_BACKUP_PATH`.
/// Keeping the fallback error as the chained SOURCE keeps a transient disconnect
/// backup-eligible while the primary error text survives in the context.
pub(crate) fn wrap_mysql_isolation_read_error(
    primary_error: &sqlx::Error,
    fallback_error: sqlx::Error,
) -> anyhow::Error {
    anyhow::Error::new(fallback_error).context(format!(
        "failed to read MySQL transaction isolation (primary @@transaction_isolation error: {primary_error})"
    ))
}

impl DatabaseStore {
    /// Rewrite `?` placeholders to `$N` for PostgreSQL.
    ///
    /// The `sqlx::Any` driver does not automatically translate `?` bind
    /// parameters to PostgreSQL's `$1`, `$2`, ... syntax. PostgreSQL reserves
    /// `?` as a JSON "exists" operator, so unescaped `?` in a query string
    /// causes a parse error.
    ///
    /// This method is a no-op for MySQL and SQLite (which use `?` natively).
    /// Dialect-rewritten, Ferrum-authored SQL; see [`FerrumSql`] for what
    /// `sql` may contain.
    fn q(&self, sql: &str) -> FerrumSql {
        FerrumSql::for_dialect(&self.db_type, sql)
    }

    fn proxy_route_lock_insert_sql(&self) -> FerrumSql {
        match self.db_type.as_str() {
            // Same S->X upgrade trap as config_change_locks / mTLS DNS
            // admission: INSERT IGNORE takes a shared duplicate-key lock, then
            // SELECT ... FOR UPDATE upgrades it. Prefer the no-op upsert so
            // MySQL holds the exclusive row lock up front.
            "mysql" => self.q(MYSQL_PROXY_ROUTE_LOCK_INSERT_SQL),
            "sqlite" => self.q("INSERT OR IGNORE INTO proxy_route_locks \
                 (namespace, route_key_hash, created_at) VALUES (?, ?, ?)"),
            _ => self.q("INSERT INTO proxy_route_locks \
                 (namespace, route_key_hash, created_at) VALUES (?, ?, ?) \
                 ON CONFLICT (namespace, route_key_hash) DO NOTHING"),
        }
    }

    fn config_change_lock_insert_sql(&self) -> FerrumSql {
        match self.db_type.as_str() {
            // Each namespace owns its own lock row. INSERT IGNORE + FOR UPDATE
            // deadlocks on the S->X upgrade under concurrent first-writers of
            // the same namespace; the no-op upsert acquires the exclusive lock
            // immediately.
            "mysql" => self.q(MYSQL_CONFIG_CHANGE_LOCK_INSERT_SQL),
            "sqlite" => self.q("INSERT OR IGNORE INTO config_change_locks \
                 (lock_name, updated_at) VALUES (?, ?)"),
            _ => self.q("INSERT INTO config_change_locks \
                 (lock_name, updated_at) VALUES (?, ?) \
                 ON CONFLICT (lock_name) DO NOTHING"),
        }
    }

    fn config_admission_lease_acquire_sql(&self) -> FerrumSql {
        config_admission_lease_acquire_sql(&self.db_type)
    }

    fn config_admission_lease_now_sql(&self) -> &'static str {
        config_admission_lease_now_sql(&self.db_type)
    }

    fn config_admission_lease_renew_sql(&self) -> FerrumSql {
        let now = self.config_admission_lease_now_sql();
        self.q(&format!(
            "UPDATE config_admission_locks SET expires_at = {now} + ? \
             WHERE namespace = ? AND owner = ? AND expires_at > {now}"
        ))
    }

    fn mtls_dns_admission_lock_insert_sql(&self) -> FerrumSql {
        match self.db_type.as_str() {
            // INSERT IGNORE takes a shared duplicate-key lock before the
            // SELECT ... FOR UPDATE below tries to upgrade it. Two contenders
            // can deadlock on that S->X upgrade. The no-op duplicate-key UPDATE
            // acquires the row exclusively up front, so same-namespace writers
            // serialize before the SELECT instead of mutually upgrading.
            "mysql" => self.q(MYSQL_MTLS_DNS_ADMISSION_LOCK_INSERT_SQL),
            "sqlite" => self.q("INSERT OR IGNORE INTO mtls_dns_admission_locks \
                 (namespace, updated_at) VALUES (?, ?)"),
            _ => self.q("INSERT INTO mtls_dns_admission_locks \
                 (namespace, updated_at) VALUES (?, ?) \
                 ON CONFLICT (namespace) DO NOTHING"),
        }
    }
    fn config_change_retention_upsert_sql(&self) -> FerrumSql {
        match self.db_type.as_str() {
            "mysql" => self.q("INSERT INTO config_change_retention \
                 (namespace, retained_sequence, updated_at) VALUES (?, ?, ?) \
                 ON DUPLICATE KEY UPDATE \
                 retained_sequence = GREATEST(retained_sequence, VALUES(retained_sequence)), \
                 updated_at = VALUES(updated_at)"),
            "sqlite" => self.q("INSERT INTO config_change_retention \
                 (namespace, retained_sequence, updated_at) VALUES (?, ?, ?) \
                 ON CONFLICT (namespace) DO UPDATE SET \
                 retained_sequence = max(config_change_retention.retained_sequence, excluded.retained_sequence), \
                 updated_at = excluded.updated_at"),
            _ => self.q("INSERT INTO config_change_retention \
                 (namespace, retained_sequence, updated_at) VALUES (?, ?, ?) \
                 ON CONFLICT (namespace) DO UPDATE SET \
                 retained_sequence = GREATEST(config_change_retention.retained_sequence, EXCLUDED.retained_sequence), \
                 updated_at = EXCLUDED.updated_at"),
        }
    }

    fn listen_path_candidate_sql(
        &self,
        listen_port: Option<u16>,
        listen_path: Option<&str>,
        exclude_id: Option<&str>,
    ) -> FerrumSql {
        let port_filter = if listen_port.is_some() {
            "listen_port = ?"
        } else {
            "listen_port IS NULL"
        };
        let path_filter = if listen_path.is_some() {
            "listen_path = ?"
        } else {
            "listen_path IS NULL"
        };
        let exclude_filter = if exclude_id.is_some() {
            " AND id != ?"
        } else {
            ""
        };
        self.q(&format!(
            "SELECT id, hosts, listen_path FROM proxies WHERE namespace = ? \
             AND backend_scheme NOT IN ('tcp', 'tcps', 'udp', 'dtls') \
             AND {port_filter} AND {path_filter}{exclude_filter}"
        ))
    }

    async fn listen_path_candidate_rows_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        listen_port: Option<u16>,
        listen_path: Option<&str>,
        exclude_id: Option<&str>,
    ) -> Result<Vec<AnyRow>, anyhow::Error> {
        ROUTE_BUCKET_READS.with(|reads| reads.set(reads.get().saturating_add(1)));
        let sql = self.listen_path_candidate_sql(listen_port, listen_path, exclude_id);
        let mut query = sqlx::query(&sql).bind(namespace);
        if let Some(port) = listen_port {
            query = query.bind(i32::from(port));
        }
        if let Some(path) = listen_path {
            query = query.bind(path);
        }
        if let Some(eid) = exclude_id {
            query = query.bind(eid);
        }
        Ok(query.fetch_all(&mut **tx).await?)
    }

    fn listen_path_rows_are_unique(
        listen_path: Option<&str>,
        hosts: &[String],
        rows: &[AnyRow],
    ) -> Result<bool, anyhow::Error> {
        if listen_path.is_none() && hosts.is_empty() {
            return Ok(false);
        }
        if rows.is_empty() {
            return Ok(true);
        }

        for row in rows {
            if !Self::listen_path_row_matches(listen_path, row)? {
                continue;
            }
            if listen_path.is_some() && hosts.is_empty() {
                return Ok(false);
            }
            let existing_hosts = Self::listen_path_row_hosts(row)?;

            if crate::config::types::hosts_overlap(hosts, &existing_hosts) {
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Whether a candidate row really has `listen_path`.
    ///
    /// Defense in depth against case-/accent-insensitive collations on
    /// pre-existing MySQL schemas: verify byte-exact path equality before
    /// treating a candidate row as a collision.
    fn listen_path_row_matches(
        listen_path: Option<&str>,
        row: &AnyRow,
    ) -> Result<bool, anyhow::Error> {
        let Some(expected_path) = listen_path else {
            return Ok(true);
        };
        let existing_path = optional_utf8_text_column(row, "listen_path")?;
        Ok(existing_path.as_deref() == Some(expected_path))
    }

    fn listen_path_row_hosts(row: &AnyRow) -> Result<Vec<String>, anyhow::Error> {
        let hosts = required_utf8_text_column(row, "hosts")?;
        config_decode::from_json_str(&hosts).map_err(|error| {
            anyhow::anyhow!("failed to parse hosts JSON during uniqueness check: {error}")
        })
    }

    async fn lock_proxy_route_bucket_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        listen_path: Option<&str>,
    ) -> Result<(), anyhow::Error> {
        let route_key_hash = proxy_route_key_hash(listen_path);
        let now = crate::time_compat::UtcTimestamp::now().to_rfc3339();
        let insert_sql = self.proxy_route_lock_insert_sql();
        sqlx::query(&insert_sql)
            .bind(namespace)
            .bind(&route_key_hash)
            .bind(&now)
            .execute(&mut **tx)
            .await?;

        // SQLite: INSERT OR IGNORE serializes via the DB writer lock.
        // MySQL: the no-op ON DUPLICATE KEY UPDATE already holds X; a follow-up
        // SELECT ... FOR UPDATE would be redundant and reintroduce S->X races
        // if the insert shape ever regresses to INSERT IGNORE.
        // PostgreSQL: INSERT ... DO NOTHING does not lock the existing row, so
        // SELECT ... FOR UPDATE remains required.
        if self.db_type != "sqlite" && self.db_type != "mysql" {
            let lock_sql = self.q("SELECT route_key_hash FROM proxy_route_locks \
                 WHERE namespace = ? AND route_key_hash = ? FOR UPDATE");
            sqlx::query(&lock_sql)
                .bind(namespace)
                .bind(&route_key_hash)
                .fetch_optional(&mut **tx)
                .await?;
        }

        Ok(())
    }

    async fn lock_config_change_sequence_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
    ) -> Result<(), anyhow::Error> {
        // Serialize SQL change-log inserts for this namespace so auto-incremented
        // sequences become visible to that namespace's poller in commit order.
        // Distinct namespaces take distinct lock rows and do not wait on each
        // other. Multi-namespace transactions acquire these rows in sorted name
        // order before inserting change-log rows, matching mTLS DNS admission.
        let now = crate::time_compat::UtcTimestamp::now().to_rfc3339();
        let insert_sql = self.config_change_lock_insert_sql();
        sqlx::query(&insert_sql)
            .bind(namespace)
            .bind(&now)
            .execute(&mut **tx)
            .await?;

        if self.db_type == "sqlite" {
            // SQLite has no SELECT ... FOR UPDATE. This write takes the
            // database writer lock inside the same transaction that will
            // insert the change-log row.
            sqlx::query("UPDATE config_change_locks SET updated_at = ? WHERE lock_name = ?")
                .bind(crate::time_compat::UtcTimestamp::now().to_rfc3339())
                .bind(namespace)
                .execute(&mut **tx)
                .await?;
        } else if self.db_type != "mysql" {
            // PostgreSQL: INSERT ... DO NOTHING does not lock the existing row.
            // MySQL: MYSQL_CONFIG_CHANGE_LOCK_INSERT_SQL already holds the
            // exclusive row lock for the rest of this transaction — do not
            // follow with SELECT ... FOR UPDATE (that was the S->X deadlock).
            let lock_sql =
                self.q("SELECT lock_name FROM config_change_locks WHERE lock_name = ? FOR UPDATE");
            sqlx::query(&lock_sql)
                .bind(namespace)
                .fetch_optional(&mut **tx)
                .await?;
        }

        Ok(())
    }

    async fn lock_config_change_sequences_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespaces: &[&str],
    ) -> Result<(), anyhow::Error> {
        let mut ordered = namespaces.to_vec();
        ordered.sort_unstable();
        ordered.dedup();
        for namespace in ordered {
            self.lock_config_change_sequence_tx(tx, namespace).await?;
        }
        Ok(())
    }

    /// Serialize every mutation that can change either consumer mTLS
    /// credentials or the effective plugin association graph, and block every
    /// namespace resource mutation while a persistent restore owner exists.
    /// The caller holds this row through candidate validation and commit.
    async fn lock_mtls_dns_admission_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
    ) -> Result<(), anyhow::Error> {
        self.lock_mtls_dns_admission_for_owner_tx(tx, namespace, None)
            .await
    }

    async fn lock_mtls_dns_admission_for_owner_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        allowed_restore_owner: Option<&str>,
    ) -> Result<(), anyhow::Error> {
        let now = crate::time_compat::UtcTimestamp::now().to_rfc3339();
        let insert_sql = self.mtls_dns_admission_lock_insert_sql();
        sqlx::query(&insert_sql)
            .bind(namespace)
            .bind(&now)
            .execute(&mut **tx)
            .await?;

        let restore_owner = if self.db_type == "sqlite" {
            // SQLite has no SELECT ... FOR UPDATE. This write takes the
            // database writer lock inside the same transaction that will
            // persist and validate the candidate.
            sqlx::query("UPDATE mtls_dns_admission_locks SET updated_at = ? WHERE namespace = ?")
                .bind(now)
                .bind(namespace)
                .execute(&mut **tx)
                .await?;
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT restore_owner FROM mtls_dns_admission_locks WHERE namespace = ?",
            )
            .bind(namespace)
            .fetch_one(&mut **tx)
            .await?
        } else {
            let lock_sql = self.q("SELECT restore_owner FROM mtls_dns_admission_locks \
                 WHERE namespace = ? FOR UPDATE");
            sqlx::query_scalar::<_, Option<String>>(&lock_sql)
                .bind(namespace)
                .fetch_one(&mut **tx)
                .await?
        };

        match (restore_owner.as_deref(), allowed_restore_owner) {
            (None, None) => {}
            (Some(actual), Some(allowed)) if actual == allowed => {}
            (Some(_), _) => {
                return Err(
                    anyhow::Error::new(MtlsDnsAdmissionUnavailable).context(format!(
                        "mTLS DNS admission is blocked while a guarded operation owns namespace \
                     {namespace:?}"
                    )),
                );
            }
            (None, Some(_)) => {
                return Err(
                    anyhow::Error::new(MtlsDnsAdmissionUnavailable).context(format!(
                        "mTLS DNS admission guard ownership was lost for namespace {namespace:?}"
                    )),
                );
            }
        }

        Ok(())
    }

    async fn acquire_mtls_dns_admission_guard_inner(
        &self,
        namespace: &str,
    ) -> Result<String, anyhow::Error> {
        let owner = Uuid::new_v4().to_string();
        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, namespace).await?;
        let result = sqlx::query(self.q(
            "UPDATE mtls_dns_admission_locks SET restore_owner = ?, updated_at = ? \
             WHERE namespace = ? AND restore_owner IS NULL",
        ))
        .bind(&owner)
        .bind(crate::time_compat::UtcTimestamp::now().to_rfc3339())
        .bind(namespace)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            anyhow::bail!("failed to claim mTLS DNS admission guard");
        }
        tx.commit().await?;
        Ok(owner)
    }

    async fn release_mtls_dns_admission_guard_inner(
        &self,
        namespace: &str,
        owner: &str,
    ) -> Result<(), anyhow::Error> {
        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_for_owner_tx(&mut tx, namespace, Some(owner))
            .await?;
        let result = sqlx::query(self.q(
            "UPDATE mtls_dns_admission_locks SET restore_owner = NULL, updated_at = ? \
             WHERE namespace = ? AND restore_owner = ?",
        ))
        .bind(crate::time_compat::UtcTimestamp::now().to_rfc3339())
        .bind(namespace)
        .bind(owner)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            anyhow::bail!("mTLS DNS admission guard ownership was lost");
        }
        tx.commit().await?;
        Ok(())
    }

    /// Whether the namespace stores a plugin config that `matters` to a guarded
    /// admission validator. When it stores none, the validators accept every
    /// graph and the caller must not load one: that load decodes every proxy
    /// and plugin config of the namespace. Reads through the caller's
    /// transaction, so it sees the candidate write. An undecodable row of one
    /// of these plugins fails exactly as it does in the full load.
    async fn stores_guarded_admission_policy_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        purpose: FullLoadPurpose,
        matters: fn(&PluginConfig) -> bool,
    ) -> Result<bool, anyhow::Error> {
        let names = guarded_admission_policy_plugin_names();
        let name_placeholders = std::iter::repeat_n("?", names.len())
            .collect::<Vec<_>>()
            .join(", ");
        let mut last_id: Option<String> = None;

        // One page is usually enough: the first config that matters ends the search.
        loop {
            let after_last_id = if last_id.is_some() { "AND id > ? " } else { "" };
            // `plugin_name` compares byte for byte on every dialect (`_bin` on
            // MySQL) and is never normalized, so this matches the Rust predicate.
            let sql = self.q(&format!(
                "SELECT * FROM plugin_configs WHERE namespace = ? \
                 AND plugin_name IN ({name_placeholders}) {after_last_id}ORDER BY id LIMIT ?"
            ));
            let mut query = sqlx::query(&sql).bind(namespace);
            for name in &names {
                query = query.bind(*name);
            }
            if let Some(last_id) = last_id.as_deref() {
                query = query.bind(last_id);
            }
            let rows: Vec<AnyRow> = query
                .bind(self.full_load_page_size)
                .fetch_all(&mut **tx)
                .await?;
            let fetched = rows.len();
            for row in rows {
                let id: String = row.try_get("id").map_err(|error| {
                    purpose.map_row_error("plugin_config", None, anyhow::Error::new(error))
                })?;
                let plugin = row_to_plugin_config(&row).map_err(|error| {
                    purpose.map_row_error("plugin_config", Some(id.clone()), error)
                })?;
                if matters(&plugin) {
                    return Ok(true);
                }
                last_id = Some(id);
            }
            if (fetched as i64) < self.full_load_page_size {
                return Ok(false);
            }
        }
    }

    /// Load the proxy/plugin policy graph once while the caller holds the
    /// namespace admission lock. Combined admission checks share this exact
    /// transaction candidate instead of repeating the full graph read.
    async fn load_namespace_admission_policy_candidate_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        purpose: FullLoadPurpose,
    ) -> Result<GatewayConfig, anyhow::Error> {
        let proxies = self.load_proxies_tx(namespace, purpose, tx).await?;
        let plugin_configs = self.load_plugin_configs_tx(namespace, purpose, tx).await?;
        let mut candidate = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            proxies,
            plugin_configs,
            loaded_at: UtcTimestamp::now(),
            ..Default::default()
        };
        candidate.normalize_fields();
        Ok(candidate)
    }

    /// Complete an already-loaded policy candidate only when an enabled
    /// effective `san_dns` policy requires Consumer identities.
    async fn load_mtls_dns_consumers_for_candidate_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        mut candidate: GatewayConfig,
        purpose: FullLoadPurpose,
    ) -> Result<Option<GatewayConfig>, anyhow::Error> {
        if !candidate.has_effective_mtls_dns_identity_policy() {
            return Ok(None);
        }
        candidate.consumers = self.load_consumers_tx(namespace, purpose, tx).await?;
        candidate.normalize_fields();
        Ok(Some(candidate))
    }

    /// Load the policy graph only when a `san_dns` policy is stored, and every
    /// Consumer only when that policy is also effective. The caller already owns the
    /// namespace lock, so the graph and optional Consumer load describe one
    /// serialized transaction candidate.
    async fn load_mtls_dns_admission_candidate_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        purpose: FullLoadPurpose,
    ) -> Result<Option<GatewayConfig>, anyhow::Error> {
        if !self
            .stores_guarded_admission_policy_tx(
                tx,
                namespace,
                purpose,
                PluginConfig::is_mtls_dns_identity_policy,
            )
            .await?
        {
            return Ok(None);
        }
        let candidate = self
            .load_namespace_admission_policy_candidate_tx(tx, namespace, purpose)
            .await?;
        self.load_mtls_dns_consumers_for_candidate_tx(tx, namespace, candidate, purpose)
            .await
    }

    /// Validate the exact transaction candidate after its resource mutations
    /// but before its change record and commit. Because every relevant writer
    /// first holds [`Self::lock_mtls_dns_admission_tx`], the snapshot cannot be
    /// invalidated by a second admin process between this check and commit.
    async fn validate_mtls_dns_admission_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
    ) -> Result<(), anyhow::Error> {
        let Some(candidate) = self
            .load_mtls_dns_admission_candidate_tx(
                tx,
                namespace,
                FullLoadPurpose::AdmissionValidation,
            )
            .await?
        else {
            return Ok(());
        };
        candidate
            .validate_unique_mtls_dns_identities()
            .map_err(|errors| anyhow::Error::new(MtlsDnsIdentityConflict::new(errors)))
    }

    fn validate_tcp_connection_throttle_admission_candidate(
        candidate: &GatewayConfig,
    ) -> Result<(), anyhow::Error> {
        crate::plugin_cache::validate_tcp_connection_throttle_attachments(candidate).map_err(
            |errors| anyhow::Error::new(TcpConnectionThrottleAttachmentConflict::new(errors)),
        )
    }

    /// Re-read the namespace policy graph once and feed that exact transaction
    /// candidate to both guarded validators, or skip the read when no stored
    /// plugin config can fail either one. The caller holds the namespace
    /// admission row through commit, so a second admin process cannot
    /// invalidate the snapshot between validation and persistence.
    async fn validate_namespace_admission_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
    ) -> Result<(), anyhow::Error> {
        if !self
            .stores_guarded_admission_policy_tx(
                tx,
                namespace,
                FullLoadPurpose::AdmissionValidation,
                is_guarded_admission_policy,
            )
            .await?
        {
            return Ok(());
        }
        let candidate = self
            .load_namespace_admission_policy_candidate_tx(
                tx,
                namespace,
                FullLoadPurpose::AdmissionValidation,
            )
            .await?;
        Self::validate_tcp_connection_throttle_admission_candidate(&candidate)?;
        let Some(candidate) = self
            .load_mtls_dns_consumers_for_candidate_tx(
                tx,
                namespace,
                candidate,
                FullLoadPurpose::AdmissionValidation,
            )
            .await?
        else {
            return Ok(());
        };
        candidate
            .validate_unique_mtls_dns_identities()
            .map_err(|errors| anyhow::Error::new(MtlsDnsIdentityConflict::new(errors)))
    }

    /// Validate the exact proxy/plugin graph produced by an API-spec restore.
    /// This is intentionally stricter than the shared admission validator:
    /// compensation must never attach a restored proxy to a pre-existing
    /// global, cross-proxy, cross-namespace, or otherwise wrong plugin row.
    async fn validate_api_spec_restore_candidate_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        restored_proxy_id: &str,
        validation_http_client: &crate::plugins::PluginHttpClient,
    ) -> Result<(), anyhow::Error> {
        let mut candidate = self
            .load_namespace_admission_policy_candidate_tx(
                tx,
                namespace,
                FullLoadPurpose::AdmissionValidation,
            )
            .await?;
        candidate.upstreams = self
            .load_upstreams_tx(namespace, FullLoadPurpose::AdmissionValidation, tx)
            .await?;
        candidate.normalize_fields();
        let recovered_graph = crate::config::db_backend::api_spec_recovered_proxy_graph(
            candidate.clone(),
            restored_proxy_id,
        )?;
        Self::reject_invalid_gateway_plugin_references(
            "restore_api_spec_bundle",
            &recovered_graph,
        )?;
        Self::reject_invalid_gateway_upstream_references(
            "restore_api_spec_bundle",
            &recovered_graph,
        )?;
        crate::config::db_backend::validate_api_spec_recovered_plugin_graph(
            &recovered_graph,
            validation_http_client,
        )
        .await?;
        Self::validate_tcp_connection_throttle_admission_candidate(&candidate)?;
        let Some(candidate) = self
            .load_mtls_dns_consumers_for_candidate_tx(
                tx,
                namespace,
                candidate,
                FullLoadPurpose::AdmissionValidation,
            )
            .await?
        else {
            return Ok(());
        };
        candidate
            .validate_unique_mtls_dns_identities()
            .map_err(|errors| anyhow::Error::new(MtlsDnsIdentityConflict::new(errors)))
    }

    /// Pre-mutation ambiguity baseline for a repair-safe DELETE.
    ///
    /// Issue #2997: this read happens BEFORE the row is removed, so it decodes
    /// the very reachable-but-undecodable row the DELETE is repairing. Failing
    /// here would make the in-band admin repair path impossible for exactly the
    /// resource kinds whose rows are read into this baseline (`mtls_auth` plugin
    /// configs always, proxies and the other plugin configs when a `san_dns`
    /// policy is stored, consumers when one is effective). Fall back to an EMPTY baseline instead — the strictest possible
    /// comparison, because `introduces_new_mtls_dns_identity_conflict` then
    /// requires the post-delete graph to be entirely conflict-free. The
    /// post-mutation validator re-reads the graph and remains the authority, so
    /// this can only tighten admission, never loosen it. Every non-decode
    /// failure (connectivity, driver, association integrity) still aborts.
    async fn mtls_dns_identity_conflicts_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
    ) -> Result<BTreeMap<String, BTreeSet<String>>, anyhow::Error> {
        match self
            .load_mtls_dns_admission_candidate_tx(
                tx,
                namespace,
                FullLoadPurpose::RepairDeleteBaseline,
            )
            .await
        {
            Ok(candidate) => Ok(candidate
                .map(|candidate| candidate.mtls_dns_identity_conflicts())
                .unwrap_or_default()),
            Err(error) if is_row_decode_rejection(&error) => Ok(BTreeMap::new()),
            Err(error) => Err(error),
        }
    }

    /// Deletes are repair-safe when every remaining ambiguity was already
    /// present with the same (or a smaller) owner set. This permits operators
    /// to remove unrelated or conflicting resources from a restored/out-of-band
    /// ambiguous namespace, while still rejecting a delete that exposes a new
    /// effective `san_dns` policy collision.
    async fn validate_mtls_dns_repair_delete_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        prior_conflicts: &BTreeMap<String, BTreeSet<String>>,
    ) -> Result<(), anyhow::Error> {
        let Some(candidate) = self
            .load_mtls_dns_admission_candidate_tx(
                tx,
                namespace,
                FullLoadPurpose::AdmissionValidation,
            )
            .await?
        else {
            return Ok(());
        };
        if candidate.introduces_new_mtls_dns_identity_conflict(prior_conflicts) {
            let errors = candidate
                .validate_unique_mtls_dns_identities()
                .err()
                .unwrap_or_else(|| {
                    vec!["Mutation would introduce a new mTLS DNS identity ambiguity".to_string()]
                });
            return Err(anyhow::Error::new(MtlsDnsIdentityConflict::new(errors)));
        }
        Ok(())
    }

    /// Validate both guarded policy contracts from one post-delete graph read,
    /// while retaining the repair-safe mTLS DNS comparison against the exact
    /// pre-mutation conflict set.
    async fn validate_namespace_repair_delete_admission_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        prior_mtls_dns_conflicts: &BTreeMap<String, BTreeSet<String>>,
    ) -> Result<(), anyhow::Error> {
        if !self
            .stores_guarded_admission_policy_tx(
                tx,
                namespace,
                FullLoadPurpose::AdmissionValidation,
                is_guarded_admission_policy,
            )
            .await?
        {
            return Ok(());
        }
        let candidate = self
            .load_namespace_admission_policy_candidate_tx(
                tx,
                namespace,
                FullLoadPurpose::AdmissionValidation,
            )
            .await?;
        Self::validate_tcp_connection_throttle_admission_candidate(&candidate)?;
        let Some(candidate) = self
            .load_mtls_dns_consumers_for_candidate_tx(
                tx,
                namespace,
                candidate,
                FullLoadPurpose::AdmissionValidation,
            )
            .await?
        else {
            return Ok(());
        };
        if candidate.introduces_new_mtls_dns_identity_conflict(prior_mtls_dns_conflicts) {
            let errors = candidate
                .validate_unique_mtls_dns_identities()
                .err()
                .unwrap_or_else(|| {
                    vec!["Mutation would introduce a new mTLS DNS identity ambiguity".to_string()]
                });
            return Err(anyhow::Error::new(MtlsDnsIdentityConflict::new(errors)));
        }
        Ok(())
    }

    async fn ensure_proxy_route_unique_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        proxy: &Proxy,
        exclude_id: Option<&str>,
    ) -> Result<(), anyhow::Error> {
        if proxy.effective_scheme().is_stream() {
            return Ok(());
        }

        self.lock_and_check_route_bucket_tx(tx, proxy, exclude_id)
            .await?;
        Ok(())
    }

    /// Lock the route bucket of a non-stream proxy, refuse the proxy if it
    /// conflicts with a stored one, and return the bucket's candidate rows.
    /// The lock is held until the transaction ends.
    async fn lock_and_check_route_bucket_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        proxy: &Proxy,
        exclude_id: Option<&str>,
    ) -> Result<Vec<AnyRow>, anyhow::Error> {
        let listen_path = proxy.listen_path.as_deref();
        self.lock_proxy_route_bucket_tx(tx, &proxy.namespace, listen_path)
            .await?;
        let rows = self
            .listen_path_candidate_rows_tx(
                tx,
                &proxy.namespace,
                proxy.listen_port,
                listen_path,
                exclude_id,
            )
            .await?;
        if !Self::listen_path_rows_are_unique(listen_path, &proxy.hosts, &rows)? {
            anyhow::bail!(PROXY_ROUTE_CONFLICT_ERROR);
        }
        Ok(rows)
    }

    /// The hosts that `rows` already route on `listen_path`.
    fn route_bucket_hosts(
        listen_path: Option<&str>,
        rows: &[AnyRow],
    ) -> Result<RouteBucketHosts, anyhow::Error> {
        let mut bucket = RouteBucketHosts::default();
        for row in rows {
            if Self::listen_path_row_matches(listen_path, row)? {
                bucket.add(Self::listen_path_row_hosts(row)?);
            }
        }
        Ok(bucket)
    }

    async fn delete_consumer_credential_index_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        consumer_id: &str,
    ) -> Result<(), anyhow::Error> {
        // Consumer ids are only unique per namespace (composite consumers PK),
        // so the delete must be namespace-scoped or it would wipe another
        // namespace's rows for a same-id consumer.
        sqlx::query(
            self.q("DELETE FROM consumer_credential_index WHERE namespace = ? AND consumer_id = ?"),
        )
        .bind(namespace)
        .bind(consumer_id)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// `INSERT INTO {target} VALUES (...), (...)` for `rows` rows of `columns`
    /// placeholders. `target` is a table and column list from a literal.
    fn multi_row_insert_sql(&self, target: &'static str, columns: usize, rows: usize) -> FerrumSql {
        let row = format!("({})", vec!["?"; columns].join(", "));
        self.q(&format!(
            "INSERT INTO {target} VALUES {}",
            vec![row.as_str(); rows].join(", ")
        ))
    }

    /// Insert the credential index rows of `consumers`, in consumer order.
    async fn insert_consumer_credential_index_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        consumers: &[Consumer],
    ) -> Result<(), anyhow::Error> {
        const COLUMNS: usize = 4;
        let rows: Vec<_> = consumers
            .iter()
            .flat_map(|consumer| {
                consumer_credential_index_entries(consumer)
                    .into_iter()
                    .map(move |entry| (consumer, entry))
            })
            .collect();
        for chunk in rows.chunks(Self::MULTI_ROW_INSERT_MAX_BINDS / COLUMNS) {
            let sql = self.multi_row_insert_sql(
                "consumer_credential_index \
                 (namespace, credential_type, credential_hash, consumer_id)",
                COLUMNS,
                chunk.len(),
            );
            let mut query = sqlx::query(&sql);
            for (consumer, entry) in chunk {
                query = query
                    .bind(&consumer.namespace)
                    .bind(entry.credential_type)
                    .bind(&entry.credential_hash)
                    .bind(&consumer.id);
            }
            query.execute(&mut **tx).await?;
        }
        Ok(())
    }

    async fn delete_consumer_identity_index_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        consumer_id: &str,
    ) -> Result<(), anyhow::Error> {
        sqlx::query(
            self.q("DELETE FROM consumer_identity_index WHERE namespace = ? AND consumer_id = ?"),
        )
        .bind(namespace)
        .bind(consumer_id)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Insert one `consumer_identity_index` row per identity value each
    /// consumer claims (issue #2121). The table's composite
    /// `PRIMARY KEY (namespace, identity_value)` is the persistence-level
    /// cross-field collision guard: a violation here means another consumer in
    /// the namespace already claims the value as its id, username, or
    /// custom_id. The constraint error is intentionally propagated — the admin
    /// layer maps unique-constraint text to HTTP 409.
    async fn insert_consumer_identity_index_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        consumers: &[Consumer],
    ) -> Result<(), anyhow::Error> {
        const COLUMNS: usize = 4;
        let created_at = crate::time_compat::UtcTimestamp::now().to_rfc3339();
        let rows: Vec<_> = consumers
            .iter()
            .flat_map(|consumer| {
                consumer_identity_values(consumer)
                    .into_iter()
                    .map(move |value| (consumer, value))
            })
            .collect();
        for chunk in rows.chunks(Self::MULTI_ROW_INSERT_MAX_BINDS / COLUMNS) {
            let sql = self.multi_row_insert_sql(
                "consumer_identity_index \
                 (namespace, identity_value, consumer_id, created_at)",
                COLUMNS,
                chunk.len(),
            );
            let mut query = sqlx::query(&sql);
            for (consumer, value) in chunk {
                query = query
                    .bind(&consumer.namespace)
                    .bind(*value)
                    .bind(&consumer.id)
                    .bind(&created_at);
            }
            query.execute(&mut **tx).await?;
        }
        Ok(())
    }

    // set_slow_query_threshold, set_cert_expiry_warning_days, and
    // set_backend_allow_ips are implemented via the DatabaseBackend trait.

    /// Log a warning if the elapsed time since `start` exceeds the configured
    /// slow query threshold. No-op when the threshold is disabled.
    fn check_slow_query(&self, operation: &str, start: Instant) {
        if let Some(threshold_ms) = self.slow_query_threshold_ms {
            let elapsed_ms = start.elapsed().as_millis() as u64;
            if elapsed_ms > threshold_ms {
                warn!(
                    "Slow database query: {} took {}ms (threshold: {}ms)",
                    operation, elapsed_ms, threshold_ms
                );
            }
        }
    }

    /// Build `AnyPoolOptions` from the stored pool configuration.
    ///
    /// Used by all pool creation paths (initial connect, reconnect, read replica)
    /// to ensure consistent tuning from `FERRUM_DB_POOL_*` env vars.
    fn build_pool_options(&self) -> AnyPoolOptions {
        Self::build_pool_options_from_config(&self.pool_config, &self.db_type)
    }

    /// Build `AnyPoolOptions` from a given pool configuration.
    fn build_pool_options_from_config(config: &DbPoolConfig, db_type: &str) -> AnyPoolOptions {
        let is_sqlite = db_type == "sqlite";
        let is_postgres = db_type == "postgres";
        let is_mysql = db_type == "mysql";
        let statement_timeout_seconds = config.statement_timeout_seconds;

        AnyPoolOptions::new()
            .max_connections(config.max_connections)
            .min_connections(config.min_connections)
            .acquire_timeout(std::time::Duration::from_secs(
                config.acquire_timeout_seconds,
            ))
            .idle_timeout(std::time::Duration::from_secs(config.idle_timeout_seconds))
            // Force connection cycling so new TCP connections re-resolve DNS.
            // Defence-in-depth alongside the explicit DnsCache-based reconnect.
            .max_lifetime(std::time::Duration::from_secs(config.max_lifetime_seconds))
            .after_connect(move |conn, _meta| {
                Box::pin(async move {
                    // SQLite per-connection PRAGMAs (not persistent across pool
                    // connections — must be set on every checkout).
                    if is_sqlite {
                        conn.execute("PRAGMA foreign_keys = ON").await?;
                        // WAL mode dramatically improves concurrent read/write
                        // performance. Unlike other PRAGMAs this persists on the
                        // database file, but setting it per-connection is a harmless
                        // no-op once applied and ensures it is always enabled even
                        // after a fresh database creation.
                        conn.execute("PRAGMA journal_mode = WAL").await?;
                        // Without busy_timeout, concurrent writes immediately fail
                        // with SQLITE_BUSY. 5 000 ms gives the WAL writer time to
                        // finish before returning an error.
                        conn.execute("PRAGMA busy_timeout = 5000").await?;
                    }
                    if is_mysql {
                        conn.execute(MYSQL_STRICT_MODE_SQL).await?;
                    }
                    // Set per-statement timeout on network databases to prevent
                    // runaway queries from holding connections indefinitely.
                    //
                    // Safety: `statement_timeout_seconds` is a `u64` parsed from
                    // `FERRUM_DB_POOL_STATEMENT_TIMEOUT_SECONDS` and clamped to
                    // 0..=3600 at `EnvConfig` parse time, so the `format!()`
                    // interpolation always produces a plain integer literal.
                    // `SET` commands do not support `$1`/`?` parameterized
                    // placeholders in sqlx, hence the string interpolation.
                    if let Some(sql) =
                        statement_timeout_sql(statement_timeout_seconds, is_postgres, is_mysql)
                    {
                        conn.execute(sqlx::AssertSqlSafe(sql)).await?;
                    }
                    // MySQL only: `max_execution_time` above does not bound a
                    // write blocked on another transaction's row lock, which is
                    // the zombie-lock pileup in issue #4146.
                    // Same integer-only interpolation as above.
                    if let Some(sql) = lock_wait_timeout_sql(statement_timeout_seconds, is_mysql) {
                        conn.execute(sqlx::AssertSqlSafe(sql)).await?;
                    }
                    Ok(())
                })
            })
    }

    /// Connect to the database with the provided pool configuration and run migrations.
    pub async fn connect_with_pool_config(
        db_type: &str,
        db_url: &str,
        pool_config: DbPoolConfig,
    ) -> Result<Self, anyhow::Error> {
        // Install all drivers
        sqlx::any::install_default_drivers();
        // Debug-only: arm functional-test DB outage control when configured.
        crate::config::test_db_fault::arm_from_env().await;

        let pool = connect_any_pool_with_timeout(
            Self::build_pool_options_from_config(&pool_config, db_type),
            db_url,
            db_type,
            pool_config.connect_timeout_seconds,
        )
        .await?;

        let store = Self {
            read_replica_url: None,
            read_replica_pool: Arc::new(ArcSwapOption::empty()),
            failover_topology: DbFailoverTopologyState::new(pool),
            reconnect_transition: Arc::new(tokio::sync::RwLock::new(())),
            topology_epoch: Arc::new(AtomicU64::new(1)),
            reconnect_transition_test_hooks: Arc::new(std::sync::Mutex::new(None)),
            latest_change_sequence_test_fault: Arc::new(AtomicBool::new(false)),
            #[cfg(feature = "test-support")]
            atomic_batch_unsupported_test_fault: Arc::new(AtomicBool::new(false)),
            db_type: db_type.to_string(),
            failover_urls: Vec::new(),
            pool_config,
            slow_query_threshold_ms: None,
            full_load_page_size: Self::DEFAULT_FULL_LOAD_PAGE_SIZE,
            cert_expiry_warning_days: crate::tls::DEFAULT_CERT_EXPIRY_WARNING_DAYS,
            backend_allow_ips: crate::config::BackendEgressPolicy::unrestricted(),
            audit_retention: crate::admin::audit::AuditRetentionPolicy::default(),
            audit_max_rows_prune_gates: Arc::new(DashMap::new()),
            migrations_pending: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            protected_namespaces: vec![crate::config::types::DEFAULT_NAMESPACE.to_string()],
            consumer_quarantine: Arc::new(ConsumerQuarantineTracker::default()),
        };

        store.run_migrations().await?;

        info!(
            "Database connected and migrations applied (type={}, max_connections={}, min_connections={})",
            db_type, store.pool_config.max_connections, store.pool_config.min_connections
        );
        Ok(store)
    }

    /// Construct a `DatabaseStore` with a lazy pool — no TCP connection is
    /// opened and no migrations run. The first query will trigger connection
    /// (and may fail). Use this only as a bootstrap fallback when eager
    /// connection has failed but a backup config is being loaded from disk:
    /// the gateway serves from cached config while the background polling
    /// loop retries the pool until the DB becomes reachable again.
    ///
    /// `failover_urls` is stored on the returned `DatabaseStore` so that the
    /// polling loop's `try_failover_reconnect()` call can probe each URL in
    /// order — a primary that stays down should not prevent recovery when a
    /// configured failover DB is healthy.
    ///
    /// The returned store has `migrations_pending=true`. The first successful
    /// `reconnect()` (primary or failover) will run migrations, because a DB
    /// that comes back with a fresh or outdated schema must be brought up to
    /// the expected version before the polling loop can read from it.
    ///
    /// TLS material is snapshotted best-effort here and ONLY here. This path
    /// exists so the gateway can come up on `FERRUM_DB_CONFIG_BACKUP_PATH`
    /// while the database environment is broken, and an unreadable CA secret
    /// (not yet projected, unwritable `TMPDIR`, stalled mount) is part of that
    /// broken environment — failing closed would defeat the one path whose
    /// purpose is surviving it. The pool is lazy, so no connection uses this URL until a
    /// query runs, and every later `reconnect*` goes through
    /// [`connect_any_pool_with_timeout`], which snapshots properly: the first
    /// successful reconnect restores the retained-material guarantee in full.
    /// Reads use the same detached one-permit fence as eager connects and are
    /// bounded by the configured connect timeout, or the default 10s when that
    /// timeout is disabled. Waiting for the permit is included in the bound.
    pub async fn connect_offline_with_pool_config(
        db_type: &str,
        db_url: &str,
        failover_urls: &[String],
        pool_config: DbPoolConfig,
    ) -> Result<Self, anyhow::Error> {
        ensure_sql_tls_crypto_provider(db_type)?;
        sqlx::any::install_default_drivers();

        // `connect_lazy` does not attempt a connection — the pool is ready to
        // hand out connections on first query. Migrations are deferred until
        // the database becomes reachable and the polling loop drives a
        // successful `reconnect()`. Eager reconnect/failover paths apply
        // `connect_timeout_seconds` via [`connect_any_pool_with_timeout`].
        let options = Self::build_pool_options_from_config(&pool_config, db_type);
        // Backup bootstrap must remain finite even when eager network connect
        // timeouts are explicitly disabled. That opt-out cannot make a broken
        // material mount prevent serving the backup.
        let snapshot_timeout_seconds = if pool_config.connect_timeout_seconds == 0 {
            DbPoolConfig::default().connect_timeout_seconds
        } else {
            pool_config.connect_timeout_seconds
        };
        let snapshot = await_pool_connect_with_timeout(
            snapshot_timeout_seconds,
            crate::config::db_tls_snapshot::SqlTlsSnapshot::load_detached(db_url, db_type),
        )
        .await;
        let (options, snapshot_url) = match snapshot {
            Ok(snapshot) => snapshot.pin(options),
            Err(error) => {
                let safe_error = crate::startup::sanitize_startup_cause(&error, &[db_url]);
                warn!(
                    "Database TLS material could not be snapshotted for the backup-bootstrap pool; starting from the unmodified URL and retrying on reconnect: {safe_error}"
                );
                (options, db_url.to_string())
            }
        };
        let pool = options.connect_lazy(&snapshot_url)?;

        Ok(Self {
            read_replica_url: None,
            read_replica_pool: Arc::new(ArcSwapOption::empty()),
            failover_topology: DbFailoverTopologyState::new(pool),
            reconnect_transition: Arc::new(tokio::sync::RwLock::new(())),
            topology_epoch: Arc::new(AtomicU64::new(1)),
            reconnect_transition_test_hooks: Arc::new(std::sync::Mutex::new(None)),
            latest_change_sequence_test_fault: Arc::new(AtomicBool::new(false)),
            #[cfg(feature = "test-support")]
            atomic_batch_unsupported_test_fault: Arc::new(AtomicBool::new(false)),
            db_type: db_type.to_string(),
            failover_urls: failover_urls.to_vec(),
            pool_config,
            slow_query_threshold_ms: None,
            full_load_page_size: Self::DEFAULT_FULL_LOAD_PAGE_SIZE,
            cert_expiry_warning_days: crate::tls::DEFAULT_CERT_EXPIRY_WARNING_DAYS,
            backend_allow_ips: crate::config::BackendEgressPolicy::unrestricted(),
            audit_retention: crate::admin::audit::AuditRetentionPolicy::default(),
            audit_max_rows_prune_gates: Arc::new(DashMap::new()),
            migrations_pending: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            protected_namespaces: vec![crate::config::types::DEFAULT_NAMESPACE.to_string()],
            consumer_quarantine: Arc::new(ConsumerQuarantineTracker::default()),
        })
    }

    /// Run versioned schema migrations using the MigrationRunner.
    async fn run_migrations(&self) -> Result<(), anyhow::Error> {
        self.run_migrations_on_pool(self.pool()).await
    }

    /// [`Self::run_migrations`] against an explicit pool. Reconnect uses this
    /// to migrate a staged pool *before* publishing it (issue #7033).
    async fn run_migrations_on_pool(&self, pool: AnyPool) -> Result<(), anyhow::Error> {
        use crate::config::migrations::MigrationRunner;

        let runner = MigrationRunner::new(pool, self.db_type.clone());
        let plugin_migrations = crate::custom_plugins::collect_all_custom_plugin_migrations();
        let applied = runner
            .run_pending_with_plugin_history(&plugin_migrations)
            .await?;

        if applied.is_empty() {
            info!("Database schema is up to date");
        } else {
            info!("Applied {} migration(s)", applied.len());
        }

        Ok(())
    }

    /// If `migrations_pending` is set (only true for offline-bootstrapped
    /// stores), try to run migrations now. Returns `Ok(true)` if migrations
    /// were actually executed, `Ok(false)` if nothing was pending.
    ///
    /// Uses a CAS from `true → false` so concurrent callers don't run
    /// migrations twice: whichever caller wins the CAS is the designated
    /// runner. On failure, the flag is restored so the next caller retries.
    ///
    /// This is the canonical entry point for clearing the deferred-migration
    /// state. Call it:
    /// - At startup right after offline bootstrap (so the startup path
    ///   doesn't wait for the first polling tick to catch up).
    /// - At the end of `reconnect()` (for the failover-reconnect path).
    /// - On each successful polling-loop query (for the case where the lazy
    ///   pool happened to connect on the first query and `reconnect()` never
    ///   fired — otherwise the flag would stay `true` indefinitely).
    pub async fn maybe_apply_deferred_migrations(&self) -> Result<bool, anyhow::Error> {
        self.maybe_apply_deferred_migrations_on_pool(self.pool())
            .await
    }

    /// [`Self::maybe_apply_deferred_migrations`] against an explicit pool.
    ///
    /// Reconnect publication runs this on the newly connected pool before it
    /// is swapped in, so a migration failure leaves the previously published
    /// pool and topology untouched instead of exposing an unmigrated pool
    /// whose topology was never finalized (issue #7033).
    async fn maybe_apply_deferred_migrations_on_pool(
        &self,
        pool: AnyPool,
    ) -> Result<bool, anyhow::Error> {
        // Only one caller wins the CAS and runs migrations; the rest see
        // `Ok(false)` and return early. Acquire on success ensures we see
        // the constructor's write of `true`; Release on the clear ensures
        // other CPUs observe post-migration state after we complete.
        if self
            .migrations_pending
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(false);
        }

        info!("Applying deferred migrations after backup-bootstrap recovery");
        match self.run_migrations_on_pool(pool).await {
            Ok(()) => {
                info!("Deferred migrations applied — database ready for polling");
                Ok(true)
            }
            Err(e) => {
                // Restore the flag so the next caller retries. Without this,
                // a transient migration failure would silently skip forever.
                self.migrations_pending.store(true, Ordering::Release);
                Err(e)
            }
        }
    }

    fn proxy_plugin_association_query_error(
        operation: &str,
        namespace: Option<&str>,
        source: sqlx::Error,
    ) -> anyhow::Error {
        let message = match namespace {
            Some(namespace) => format!(
                "operation={} resource=proxy_plugins namespace={:?}: failed to query proxy/plugin associations: {}",
                operation, namespace, source
            ),
            None => format!(
                "operation={} resource=proxy_plugins: failed to query proxy/plugin associations: {}",
                operation, source
            ),
        };
        if operation == "load_namespace_snapshot" {
            // Snapshot callers must distinguish an unavailable database from a
            // row-integrity failure. Query failures are availability failures;
            // decode/dangling-association paths retain the typed marker below.
            anyhow::Error::new(source).context(message)
        } else {
            anyhow::Error::new(ProxyPluginAssociationLoadError::with_source(
                message, source,
            ))
        }
    }

    fn proxy_plugin_association_proxy_id(
        row: &AnyRow,
        operation: &str,
    ) -> Result<String, anyhow::Error> {
        row.try_get::<String, _>("proxy_id").map_err(|e| {
            anyhow::Error::new(ProxyPluginAssociationLoadError::with_source(
                format!(
                    "operation={} resource=proxy_plugins column=proxy_id: failed to decode proxy/plugin association row: {}",
                    operation, e
                ),
                e,
            ))
        })
    }

    fn proxy_plugin_association_plugin_config_id(
        row: &AnyRow,
        operation: &str,
        proxy_id: &str,
    ) -> Result<String, anyhow::Error> {
        row.try_get::<String, _>("plugin_config_id").map_err(|e| {
            anyhow::Error::new(ProxyPluginAssociationLoadError::with_source(
                format!(
                    "operation={} resource=proxy_plugins proxy_id={:?} column=plugin_config_id: failed to decode proxy/plugin association row: {}",
                    operation, proxy_id, e
                ),
                e,
            ))
        })
    }

    fn proxy_plugin_reference_lookup_error(
        operation: &str,
        namespace: &str,
        column: Option<&str>,
        source: sqlx::Error,
    ) -> anyhow::Error {
        let column_context = column
            .map(|column| format!(" column=plugin_configs.{column}"))
            .unwrap_or_default();
        anyhow::Error::new(ProxyPluginAssociationLoadError::with_source(
            format!(
                "operation={} resource=proxy_plugins namespace={:?}{}: failed to load plugin_config references for proxy/plugin association validation: {}",
                operation, namespace, column_context, source
            ),
            source,
        ))
    }

    fn push_proxy_plugin_association_row(
        associations: &mut ProxyPluginAssociations,
        row: &AnyRow,
        operation: &str,
    ) -> Result<(), anyhow::Error> {
        let proxy_id = Self::proxy_plugin_association_proxy_id(row, operation)?;
        let plugin_config_id =
            Self::proxy_plugin_association_plugin_config_id(row, operation, &proxy_id)?;
        associations
            .entry(proxy_id)
            .or_default()
            .push(PluginAssociation { plugin_config_id });
        Ok(())
    }

    fn ensure_no_unmatched_proxy_plugin_associations(
        operation: &str,
        associations: &ProxyPluginAssociations,
    ) -> Result<(), anyhow::Error> {
        if let Some(proxy_id) = associations.keys().next() {
            return Err(anyhow::Error::new(ProxyPluginAssociationLoadError::new(
                format!(
                    "operation={} resource=proxy_plugins proxy_id={:?}: association row references a proxy that was not present in the loaded proxy candidate",
                    operation, proxy_id
                ),
            )));
        }
        Ok(())
    }

    async fn load_proxy_plugin_associations_for_namespace_tx(
        &self,
        namespace: &str,
        operation: &str,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<ProxyPluginAssociations, anyhow::Error> {
        // `proxy_plugins` carries its own `namespace` column and keys on
        // `(namespace, proxy_id, plugin_config_id)` (issue #4627), so the
        // junction is read directly instead of joining `proxies` for the
        // tenant predicate.
        let sql =
            self.q("SELECT proxy_id, plugin_config_id FROM proxy_plugins WHERE namespace = ?");
        let rows: Vec<AnyRow> = sqlx::query(&sql)
            .bind(namespace)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| {
                Self::proxy_plugin_association_query_error(operation, Some(namespace), e)
            })?;

        let mut associations = HashMap::with_capacity(rows.len());
        for row in &rows {
            Self::push_proxy_plugin_association_row(&mut associations, row, operation)?;
        }
        Ok(associations)
    }

    /// One proxy's junction rows inside an open transaction. Deployment
    /// preservation needs a single proxy's associations; loading the whole
    /// namespace's junction while holding the admission row, change lock and
    /// lease was redundant work (issue #7209).
    async fn load_proxy_plugin_associations_for_proxy_tx(
        &self,
        namespace: &str,
        proxy_id: &str,
        operation: &str,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<Vec<PluginAssociation>, anyhow::Error> {
        let sql = self.q(
            "SELECT proxy_id, plugin_config_id FROM proxy_plugins WHERE namespace = ? AND proxy_id = ?",
        );
        let rows: Vec<AnyRow> = sqlx::query(&sql)
            .bind(namespace)
            .bind(proxy_id)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| {
                Self::proxy_plugin_association_query_error(operation, Some(namespace), e)
            })?;

        let mut associations = HashMap::with_capacity(1);
        for row in &rows {
            Self::push_proxy_plugin_association_row(&mut associations, row, operation)?;
        }
        Ok(associations.remove(proxy_id).unwrap_or_default())
    }

    /// Load junction rows for `proxy_ids` **within `namespace`**.
    ///
    /// The namespace predicate is load-bearing (issue #4627): proxy ids are
    /// only unique per tenant, so a bare-id `IN (...)` would pull another
    /// tenant's associations into this tenant's proxies.
    async fn load_proxy_plugin_associations_for_proxy_ids_from_pool(
        &self,
        namespace: &str,
        proxy_ids: &[String],
        operation: &str,
        pool: &AnyPool,
    ) -> Result<ProxyPluginAssociations, anyhow::Error> {
        if proxy_ids.is_empty() {
            return Ok(HashMap::new());
        }

        let mut associations: ProxyPluginAssociations = HashMap::new();
        for chunk in proxy_ids.chunks(Self::ASSOCIATION_LOOKUP_CHUNK_SIZE) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql = self.q(&format!(
                "SELECT proxy_id, plugin_config_id FROM proxy_plugins \
                 WHERE namespace = ? AND proxy_id IN ({})",
                placeholders
            ));
            let mut query = sqlx::query(&sql).bind(namespace);
            for id in chunk {
                query = query.bind(id);
            }
            let rows = query
                .fetch_all(pool)
                .await
                .map_err(|e| Self::proxy_plugin_association_query_error(operation, None, e))?;
            for row in &rows {
                Self::push_proxy_plugin_association_row(&mut associations, row, operation)?;
            }
        }

        Ok(associations)
    }

    async fn load_proxy_plugin_associations_for_proxy_ids_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        proxy_ids: &[String],
        operation: &str,
    ) -> Result<ProxyPluginAssociations, anyhow::Error> {
        if proxy_ids.is_empty() {
            return Ok(HashMap::new());
        }

        let mut associations: ProxyPluginAssociations = HashMap::new();
        for chunk in proxy_ids.chunks(Self::ASSOCIATION_LOOKUP_CHUNK_SIZE) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql = self.q(&format!(
                "SELECT proxy_id, plugin_config_id FROM proxy_plugins \
                 WHERE namespace = ? AND proxy_id IN ({})",
                placeholders
            ));
            let mut query = sqlx::query(&sql).bind(namespace);
            for id in chunk {
                query = query.bind(id);
            }
            let rows = query
                .fetch_all(&mut **tx)
                .await
                .map_err(|e| Self::proxy_plugin_association_query_error(operation, None, e))?;
            for row in &rows {
                Self::push_proxy_plugin_association_row(&mut associations, row, operation)?;
            }
        }

        Ok(associations)
    }

    async fn reject_invalid_loaded_proxy_plugin_associations(
        &self,
        operation: &str,
        proxy: &Proxy,
    ) -> Result<(), anyhow::Error> {
        let plugin_config_ids = Self::loaded_proxy_plugin_config_ids(std::slice::from_ref(proxy));
        let plugin_refs = self
            .load_plugin_config_refs(&plugin_config_ids, &proxy.namespace, operation)
            .await?;
        let errors = Self::validate_loaded_proxy_plugin_associations_with_refs(
            &proxy.id,
            &proxy.plugins,
            &plugin_refs,
        );
        if errors.is_empty() {
            return Ok(());
        }

        Err(anyhow::Error::new(ProxyPluginAssociationLoadError::new(
            format!(
                "operation={} resource=proxy_plugins proxy_id={:?} namespace={:?}: invalid proxy/plugin associations: {}",
                operation,
                proxy.id,
                proxy.namespace,
                errors.join("; ")
            ),
        )))
    }

    async fn reject_invalid_loaded_proxy_plugin_association_page(
        &self,
        operation: &str,
        namespace: &str,
        proxies: &[Proxy],
        pool: &AnyPool,
    ) -> Result<(), anyhow::Error> {
        let plugin_config_ids = Self::loaded_proxy_plugin_config_ids(proxies);
        let plugin_refs = self
            .load_plugin_config_refs_from_pool(&plugin_config_ids, namespace, operation, pool)
            .await?;
        let mut errors = Vec::new();
        for proxy in proxies {
            errors.extend(Self::validate_loaded_proxy_plugin_associations_with_refs(
                &proxy.id,
                &proxy.plugins,
                &plugin_refs,
            ));
        }
        if errors.is_empty() {
            return Ok(());
        }

        Err(anyhow::Error::new(ProxyPluginAssociationLoadError::new(
            format!(
                "operation={} resource=proxy_plugins namespace={:?}: invalid proxy/plugin associations: {}",
                operation,
                namespace,
                errors.join("; ")
            ),
        )))
    }

    fn loaded_proxy_plugin_config_ids(proxies: &[Proxy]) -> Vec<String> {
        let mut requested_ids = Vec::new();
        let mut seen_ids = HashSet::new();
        for proxy in proxies {
            for assoc in &proxy.plugins {
                if seen_ids.insert(assoc.plugin_config_id.as_str()) {
                    requested_ids.push(assoc.plugin_config_id.clone());
                }
            }
        }
        requested_ids
    }

    fn validate_loaded_proxy_plugin_associations_with_refs(
        proxy_id: &str,
        associations: &[PluginAssociation],
        plugin_refs: &PluginConfigRefs,
    ) -> Vec<String> {
        let mut seen_assoc_ids: HashSet<&str> = HashSet::new();
        let mut errors = Vec::new();

        for assoc in associations {
            if !seen_assoc_ids.insert(assoc.plugin_config_id.as_str()) {
                errors.push(format!(
                    "Proxy {:?} references plugin_config {:?} more than once",
                    proxy_id, assoc.plugin_config_id
                ));
            } else {
                match plugin_refs.get(assoc.plugin_config_id.as_str()) {
                    Some(plugin) => match plugin.scope {
                        PluginScope::Global => {
                            errors.push(format!(
                                "Proxy {:?} references global plugin_config {:?}",
                                proxy_id, plugin.id
                            ));
                        }
                        PluginScope::ProxyGroup => {
                            if plugin.proxy_id.is_some() {
                                errors.push(format!(
                                    "Proxy {:?} references proxy_group plugin_config {:?} with \
                                     proxy_id {:?}",
                                    proxy_id,
                                    plugin.id,
                                    plugin.proxy_id.as_deref().unwrap_or("<none>")
                                ));
                            }
                        }
                        PluginScope::Proxy => {
                            if plugin.proxy_id.as_deref() != Some(proxy_id) {
                                errors.push(format!(
                                    "Proxy {:?} references plugin_config {:?} targeted to proxy \
                                     {:?}",
                                    proxy_id,
                                    plugin.id,
                                    plugin.proxy_id.as_deref().unwrap_or("<none>")
                                ));
                            }
                        }
                    },
                    None => errors.push(format!(
                        "Proxy {:?} references non-existent plugin_config {:?}",
                        proxy_id, assoc.plugin_config_id
                    )),
                }
            }
        }

        errors
    }

    fn reject_invalid_gateway_plugin_references(
        operation: &str,
        config: &GatewayConfig,
    ) -> Result<(), anyhow::Error> {
        if let Err(errors) = config.validate_plugin_references() {
            let context = format!(
                "operation={} resource=proxy_plugins: invalid proxy/plugin associations: {}",
                operation,
                errors.join("; ")
            );
            // A malformed association graph is a semantic rejection from a
            // reachable database, not a connectivity failure. Preserve the
            // operation/resource detail as outer context while carrying the
            // same typed marker used by the rest of the runtime validation
            // contract so database-mode polling keeps admin writes available
            // for in-band repair (issue #2158).
            return Err(ConfigValidationRejection {
                backend: "Database",
                errors,
            }
            .into_anyhow()
            .context(context));
        }
        Ok(())
    }

    /// Validate every loaded gateway trust-bundle record before the snapshot can
    /// be published (issue #3727).
    ///
    /// This is the "validate the complete candidate before the live swap" gate:
    /// a stored bundle that no longer passes admission (oversized, malformed
    /// base64, unparseable certificate, identity mismatch) rejects the whole
    /// load, so the caller keeps its previous valid generation instead of
    /// swapping in trust it cannot verify with. Messages are already redacted
    /// by `validate_fields` — field names, indices, and sizes only.
    pub(crate) fn reject_invalid_gateway_trust_bundles(
        operation: &str,
        config: &GatewayConfig,
    ) -> Result<(), anyhow::Error> {
        let mut errors = Vec::new();
        for record in &config.gateway_trust_bundles {
            if let Err(record_errors) = record.validate_fields() {
                errors.extend(record_errors);
            }
        }
        if errors.is_empty() {
            // Deliberately NOT counted as a published generation here: this
            // candidate still has overlay composition, the `ArcSwap` swap, and
            // broadcast ahead of it. Acceptance is recorded at the real
            // publication boundary (`record_trust_generation_published`).
            return Ok(());
        }
        crate::config::gateway_trust::record_trust_load_rejection(
            crate::config::gateway_trust::GatewayTrustFailureReason::InvalidMaterial,
        );
        let context = format!(
            "operation={operation} resource=gateway_trust_bundle: invalid stored trust material"
        );
        Err(ConfigValidationRejection {
            backend: "Database",
            errors,
        }
        .into_anyhow()
        .context(context))
    }

    fn reject_invalid_gateway_upstream_references(
        operation: &str,
        config: &GatewayConfig,
    ) -> Result<(), anyhow::Error> {
        if let Err(errors) = config.validate_upstream_references() {
            let context = format!(
                "operation={operation} resource=upstreams: invalid proxy/upstream references: {}",
                errors.join("; ")
            );
            return Err(ConfigValidationRejection {
                backend: "Database",
                errors,
            }
            .into_anyhow()
            .context(context));
        }
        Ok(())
    }

    /// Load the full gateway configuration from the database.
    pub async fn load_full_config(&self, namespace: &str) -> Result<GatewayConfig, anyhow::Error> {
        self.load_full_config_for_purpose(namespace, FullConfigLoadPurpose::Runtime)
            .await
    }

    /// Load the full gateway configuration for a runtime, control-plane, or
    /// export consumer. Only runtime loads retain node-local plugin snapshots.
    pub async fn load_full_config_for_purpose(
        &self,
        namespace: &str,
        purpose: FullConfigLoadPurpose,
    ) -> Result<GatewayConfig, anyhow::Error> {
        let start = Instant::now();
        // Config version stamp for this load; captured before the queries run.
        let loaded_at = UtcTimestamp::now();
        let mut tx = self.pool().begin().await?;
        self.configure_full_load_snapshot(&mut tx).await?;

        let proxies = self
            .load_proxies_tx(namespace, FullLoadPurpose::Runtime, &mut tx)
            .await?;
        let consumers = self
            .load_consumers_tx(namespace, FullLoadPurpose::Runtime, &mut tx)
            .await?;
        let plugin_configs = self
            .load_plugin_configs_tx(namespace, FullLoadPurpose::Runtime, &mut tx)
            .await?;
        let upstreams = self
            .load_upstreams_tx(namespace, FullLoadPurpose::Runtime, &mut tx)
            .await?;
        // Read trust on the SAME snapshot transaction as the resources: a
        // rotation committed mid-load must not produce a snapshot that pairs
        // post-rotation configuration with pre-rotation roots (issue #3727).
        let gateway_trust_bundles = self
            .load_gateway_trust_bundle_tx(namespace, &mut tx)
            .await?
            .into_iter()
            .collect::<Vec<_>>();
        tx.commit().await?;

        let mut config = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            proxies,
            consumers,
            plugin_configs,
            upstreams,
            gateway_trust_bundles,
            loaded_at,
            known_namespaces: Vec::new(),
            ..Default::default()
        };

        // Validate the complete trust candidate before it can be published.
        // A malformed or oversized stored bundle is rejected here, which leaves
        // the caller's previous valid generation active (the poll loop keeps
        // last-known-good on a rejected load) and surfaces a redacted reason.
        Self::reject_invalid_gateway_trust_bundles("load_full_config", &config)?;

        ValidationPipeline::new(&mut config)
            .normalize_fields()
            .run()?;
        Self::reject_invalid_gateway_plugin_references("load_full_config", &config)?;

        // Fail-closed Consumer `jwt` secret policy: strip weak, malformed, or
        // cross-Consumer shared JWT secrets (on every Consumer sharing one)
        // instead of publishing them behind the warning-only field validation
        // below. Admin write-time validation rejects new violations; this
        // guard covers stored rows. It runs BEFORE identity quarantine: a
        // consumer that identity quarantine removes still knows its secrets,
        // so it must count as a holder when shared-key ownership is judged.
        let jwt_outcome = config.quarantine_invalid_jwt_credentials_against(
            &crate::config::types::JwtSharedSecretHistory::default(),
        );
        // Hand the stripped shared secrets to the serving `ProxyState`, which
        // would otherwise receive this snapshot with no trace of them.
        config.quarantined_jwt_shared_secrets = jwt_outcome.shared;
        let jwt_quarantined = jwt_outcome.messages;
        if !jwt_quarantined.is_empty() {
            for message in &jwt_quarantined {
                error!("{}", crate::startup::sanitize_startup_cause(message, &[]));
            }
            error!(
                "Quarantined {} jwt credential(s) during full config load",
                jwt_quarantined.len()
            );
        }

        // Fail-closed consumer identity handling (issue #2121): quarantine
        // (remove) consumers whose id/username/custom_id collides with an
        // earlier-loaded consumer instead of warn-and-overwrite, which
        // mis-routes JWKS/JWT authentication. The consumer_identity_index
        // table blocks new collisions at write time; this covers pre-existing
        // rows.
        let quarantined = config.quarantine_colliding_consumer_identities();
        if !quarantined.is_empty() {
            for message in &quarantined {
                error!("{}", crate::startup::sanitize_startup_cause(message, &[]));
            }
            error!(
                "Quarantined {} consumer(s) with colliding identities during full config load",
                quarantined.len()
            );
        }

        // Fail-closed hmac_auth secret policy: strip pre-existing or
        // out-of-band credentials with weak or cross-consumer duplicate
        // secrets instead of publishing them behind a warning-only
        // validation run. Admin write-time validation rejects new
        // violations; this guard covers stored rows.
        let hmac_quarantined = config.quarantine_invalid_hmac_credentials();
        if !hmac_quarantined.is_empty() {
            for message in &hmac_quarantined {
                error!("{}", crate::startup::sanitize_startup_cause(message, &[]));
            }
            error!(
                "Quarantined {} hmac_auth credential(s) during full config load",
                hmac_quarantined.len()
            );
        }

        let consumer_quarantine_active =
            !quarantined.is_empty() || !hmac_quarantined.is_empty() || !jwt_quarantined.is_empty();

        ValidationPipeline::new(&mut config)
            .validate_all_fields_with_ip_policy(
                self.cert_expiry_warning_days,
                &self.backend_allow_ips,
                ValidationAction::Warn,
            )
            .validate_hosts(ValidationAction::Warn)
            .run()?;

        // Serving-mode repairability (issue #4526): plugin construction is the
        // real schema gate for most plugins, and a stored row that no serving
        // mode can construct used to abort `database` mode startup at
        // `ProxyState::new` — before the admin listener bound — so the operator
        // could not delete it in-band. Quarantine the enabled
        // `OptionalFailOpen` ones here instead, so the process starts with the
        // plugin omitted and the offending row still readable and deletable
        // through the admin API. CP loads never quarantine: they admit and
        // broadcast a refused `OptionalFailOpen` row, and each data plane omits
        // the instance.
        if matches!(purpose, FullConfigLoadPurpose::Runtime) {
            let quarantined =
                crate::config::validation_pipeline::quarantine_unconstructible_plugin_configs(
                    &mut config,
                );
            for message in &quarantined {
                error!(
                    "Database config: quarantined unconstructible plugin config — {}",
                    crate::startup::sanitize_startup_cause(message, &[])
                );
            }
            if !quarantined.is_empty() {
                error!(
                    "Quarantined {} plugin config(s) during full config load; serving without \
                     them and publishing config_rejected so they can be repaired through the \
                     admin API",
                    quarantined.len()
                );
            }
            config.quarantined_plugin_configs = quarantined;
        }

        let validation_errors = collect_rejecting_runtime_config_errors(&config);
        if !validation_errors.is_empty() {
            for message in &validation_errors {
                tracing::error!(
                    "Database config rejected — {}",
                    crate::startup::sanitize_startup_cause(message, &[])
                );
            }
            // Typed, downcast-discoverable rejection (parity with the Mongo
            // loader) so the database-mode poll loop classifies this as a
            // reachable-but-invalid snapshot and keeps admin writes enabled for
            // in-band repair (issue #2158), rather than treating it as a
            // connectivity outage. Still an `Err`, so caches / CP broadcast
            // fail closed.
            return Err(
                crate::config::validation_pipeline::ConfigValidationRejection {
                    backend: "Database",
                    errors: validation_errors,
                }
                .into_anyhow(),
            );
        }

        ValidationPipeline::new(&mut config)
            .validate_unique_consumer_identities(ValidationAction::Warn)
            .validate_unique_consumer_credentials(ValidationAction::Warn)
            .validate_plugin_configs(&self.backend_allow_ips, ValidationAction::Warn)
            .run()?;
        if purpose.loads_node_local_plugin_files() {
            config = validate_plugin_file_dependencies_off_thread(config, ValidationAction::Warn)
                .await?;
        }

        // Hot-path isolation: strip api_spec_id from runtime and CP config. The
        // row mappers preserve api_spec_id so admin GET/list and backup export
        // can serialise ownership; here we ensure the gateway's in-memory
        // `GatewayConfig` and CP broadcasts do not carry the tag. Backup export
        // keeps the tags so restore can recreate managed relationships.
        if !matches!(purpose, FullConfigLoadPurpose::BackupExport) {
            strip_api_spec_id_from_runtime_config(&mut config);
        }

        // Only a load that reached here can be published, and only runtime
        // and control-plane loads seed a poller (issue #6060).
        if !matches!(purpose, FullConfigLoadPurpose::BackupExport) {
            self.consumer_quarantine
                .record_full_load(namespace, consumer_quarantine_active);
        }
        self.check_slow_query("load_full_config", start);
        Ok(config)
    }

    /// Load a namespace's raw resources for a rollback snapshot WITHOUT the
    /// fatal validation chain that `load_full_config` runs.
    ///
    /// Reads from the PRIMARY pool (`self.pool()`), never the read replica, so a
    /// rollback snapshot is authoritative. Runs only `normalize_fields()` (parity
    /// with admission — idempotent, infallible), NOT the regex/listen-path/
    /// upstream-reference/etc. validators. That is deliberate: restore is the
    /// tool an operator uses to *repair* an invalid-but-present config, so such a
    /// config must still snapshot (rollback stays available during the repair).
    /// Only a genuine DB/connectivity error (or unparseable rows) makes this
    /// fail, which is exactly the case where the caller must abort rather than
    /// wipe a config it cannot restore.
    pub async fn load_namespace_snapshot(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error> {
        let start = Instant::now();
        let loaded_at = UtcTimestamp::now();
        // Authoritative read: the primary pool, not `admin_read_pool()`.
        let mut tx = self.pool().begin().await?;
        self.configure_full_load_snapshot(&mut tx).await?;

        let purpose = FullLoadPurpose::RestoreSnapshot;
        let proxies = self.load_proxies_tx(namespace, purpose, &mut tx).await?;
        let consumers = self.load_consumers_tx(namespace, purpose, &mut tx).await?;
        let plugin_configs = self
            .load_plugin_configs_tx(namespace, purpose, &mut tx)
            .await?;
        let upstreams = self.load_upstreams_tx(namespace, purpose, &mut tx).await?;
        let gateway_trust_bundles = self
            .load_gateway_trust_bundle_for_restore_snapshot_tx(namespace, &mut tx)
            .await?
            .into_iter()
            .collect::<Vec<_>>();
        tx.commit().await?;

        let mut config = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            proxies,
            consumers,
            plugin_configs,
            upstreams,
            gateway_trust_bundles,
            loaded_at,
            known_namespaces: Vec::new(),
            ..Default::default()
        };

        // Normalize like admission (hostnames/etc.) but run NO fatal validators:
        // an invalid-but-present prior config must still snapshot so restore can
        // repair it while retaining rollback capability.
        ValidationPipeline::new(&mut config)
            .normalize_fields()
            .run()?;

        // Preserve api_spec_id ownership tags. Restore rollback now recreates
        // api_specs documents from the recovery snapshot and must re-stamp
        // managed relationships rather than converting them to hand-managed.

        self.check_slow_query("load_namespace_snapshot", start);
        Ok(config)
    }

    /// Load proxies + plugin_configs for plugin-graph admission without
    /// decoding every Consumer or Upstream row (issue #4234).
    pub async fn load_namespace_policy_graph(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error> {
        let start = Instant::now();
        let loaded_at = UtcTimestamp::now();
        let mut tx = self.pool().begin().await?;
        self.configure_full_load_snapshot(&mut tx).await?;
        let purpose = FullLoadPurpose::AdmissionValidation;
        let proxies = self.load_proxies_tx(namespace, purpose, &mut tx).await?;
        let plugin_configs = self
            .load_plugin_configs_tx(namespace, purpose, &mut tx)
            .await?;
        tx.commit().await?;
        let mut config = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            proxies,
            plugin_configs,
            loaded_at,
            known_namespaces: Vec::new(),
            ..Default::default()
        };
        config.normalize_fields();
        self.check_slow_query("load_namespace_policy_graph", start);
        Ok(config)
    }

    /// Load the plugin configs of a namespace in one primary snapshot, without
    /// the proxies of [`Self::load_namespace_policy_graph`].
    pub async fn load_namespace_plugin_configs(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error> {
        let start = Instant::now();
        let loaded_at = UtcTimestamp::now();
        let mut tx = self.pool().begin().await?;
        self.configure_full_load_snapshot(&mut tx).await?;
        let plugin_configs = self
            .load_plugin_configs_tx(namespace, FullLoadPurpose::AdmissionValidation, &mut tx)
            .await?;
        tx.commit().await?;
        let mut config = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            plugin_configs,
            loaded_at,
            ..Default::default()
        };
        config.normalize_fields();
        self.check_slow_query("load_namespace_plugin_configs", start);
        Ok(config)
    }

    /// Load the proxies of a namespace, with their plugin associations, in one
    /// primary snapshot, without the plugin configs of
    /// [`Self::load_namespace_policy_graph`].
    pub async fn load_namespace_proxies(
        &self,
        namespace: &str,
    ) -> Result<Vec<Proxy>, anyhow::Error> {
        let start = Instant::now();
        let mut tx = self.pool().begin().await?;
        self.configure_full_load_snapshot(&mut tx).await?;
        let proxies = self
            .load_proxies_tx(namespace, FullLoadPurpose::AdmissionValidation, &mut tx)
            .await?;
        tx.commit().await?;
        let mut config = GatewayConfig {
            proxies,
            ..Default::default()
        };
        config.normalize_fields();
        self.check_slow_query("load_namespace_proxies", start);
        Ok(config.proxies)
    }

    /// Load proxies, upstreams and plugin configs (the resources that can name
    /// a TLS source) in one primary snapshot, for the managed TLS / ACME
    /// delete guard (issue #7394). Consumers and trust bundles are not read.
    pub async fn load_namespace_tls_reference_graph(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error> {
        let start = Instant::now();
        let loaded_at = UtcTimestamp::now();
        let mut tx = self.pool().begin().await?;
        self.configure_full_load_snapshot(&mut tx).await?;
        let purpose = FullLoadPurpose::AdmissionValidation;
        let proxies = self.load_proxies_tx(namespace, purpose, &mut tx).await?;
        let plugin_configs = self
            .load_plugin_configs_tx(namespace, purpose, &mut tx)
            .await?;
        let upstreams = self.load_upstreams_tx(namespace, purpose, &mut tx).await?;
        tx.commit().await?;
        let mut config = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            proxies,
            plugin_configs,
            upstreams,
            loaded_at,
            known_namespaces: Vec::new(),
            ..Default::default()
        };
        config.normalize_fields();
        self.check_slow_query("load_namespace_tls_reference_graph", start);
        Ok(config)
    }

    /// Load the policy-graph neighborhood `scope` names with indexed point
    /// reads in one snapshot transaction, so plugin-graph admission costs what
    /// the write touches rather than the namespace (issue #6056). Equal to
    /// `scope.restrict(load_namespace_policy_graph(namespace))`.
    pub async fn load_namespace_policy_neighborhood(
        &self,
        namespace: &str,
        scope: &PolicyGraphScope,
    ) -> Result<GatewayConfig, anyhow::Error> {
        let start = Instant::now();
        let loaded_at = UtcTimestamp::now();
        let purpose = FullLoadPurpose::AdmissionValidation;
        let operation = purpose.operation();
        let mut tx = self.pool().begin().await?;
        self.configure_full_load_snapshot(&mut tx).await?;

        // Proxies associated with a changed plugin config join the scope.
        let changed_ids: Vec<&str> = scope
            .changed_plugin_config_ids
            .iter()
            .map(String::as_str)
            .collect();
        let mut proxy_ids: BTreeSet<String> = scope.proxy_ids.clone();
        for row in self
            .fetch_namespace_rows_in_tx(
                &mut tx,
                "SELECT DISTINCT proxy_id FROM proxy_plugins WHERE namespace = ? AND plugin_config_id IN",
                namespace,
                &changed_ids,
                "",
                Self::ASSOCIATION_LOOKUP_CHUNK_SIZE,
            )
            .await
            .map_err(|e| Self::proxy_plugin_association_query_error(operation, Some(namespace), e))?
        {
            proxy_ids.insert(Self::proxy_plugin_association_proxy_id(&row, operation)?);
        }
        let proxy_ids: Vec<&str> = proxy_ids.iter().map(String::as_str).collect();

        let mut plugins_by_proxy: ProxyPluginAssociations = HashMap::new();
        for row in self
            .fetch_namespace_rows_in_tx(
                &mut tx,
                "SELECT proxy_id, plugin_config_id FROM proxy_plugins WHERE namespace = ? AND proxy_id IN",
                namespace,
                &proxy_ids,
                "",
                Self::ASSOCIATION_LOOKUP_CHUNK_SIZE,
            )
            .await
            .map_err(|e| Self::proxy_plugin_association_query_error(operation, Some(namespace), e))?
        {
            Self::push_proxy_plugin_association_row(&mut plugins_by_proxy, &row, operation)?;
        }
        let mut plugin_ids: BTreeSet<&str> = scope.named_plugin_config_ids();
        plugin_ids.extend(
            plugins_by_proxy
                .values()
                .flatten()
                .map(|association| association.plugin_config_id.as_str()),
        );
        let plugin_ids: Vec<String> = plugin_ids.into_iter().map(str::to_string).collect();
        let plugin_ids: Vec<&str> = plugin_ids.iter().map(String::as_str).collect();

        let mut proxies = Vec::with_capacity(proxy_ids.len());
        for row in self
            .fetch_namespace_rows_in_tx(
                &mut tx,
                "SELECT * FROM proxies WHERE namespace = ? AND id IN",
                namespace,
                &proxy_ids,
                " ORDER BY id",
                Self::ORDERED_NEIGHBORHOOD_CHUNK_SIZE,
            )
            .await?
        {
            let id: String = row
                .try_get("id")
                .map_err(|error| purpose.map_row_error("proxy", None, anyhow::Error::new(error)))?;
            let plugins = plugins_by_proxy.remove(&id).unwrap_or_default();
            proxies.push(
                row_to_proxy(&row, id.clone(), plugins)
                    .map_err(|error| purpose.map_row_error("proxy", Some(id), error))?,
            );
        }
        Self::ensure_no_unmatched_proxy_plugin_associations(operation, &plugins_by_proxy)?;

        // One statement per chunk, ordered by the database like the full
        // load, so plugin-chain tie order matches runtime under any collation.
        // Every value is bound: namespace, the namespace-wide plugin names,
        // then the chunk's ids.
        let namespace_wide_names =
            crate::config::policy_graph_scope::NAMESPACE_WIDE_POLICY_PLUGIN_NAMES;
        let name_placeholders = std::iter::repeat_n("?", namespace_wide_names.len())
            .collect::<Vec<_>>()
            .join(", ");
        let plugin_select = format!(
            "SELECT * FROM plugin_configs WHERE namespace = ? AND (scope = 'global' \
             OR plugin_name IN ({name_placeholders})"
        );
        let multi_chunk = plugin_ids.len() > Self::ORDERED_NEIGHBORHOOD_CHUNK_SIZE;
        let mut plugin_rows = Vec::new();
        let mut db_id_order: HashMap<String, usize> = HashMap::new();
        if !multi_chunk {
            // Single statement ordered directly by the database like the full
            // load, so plugin-chain tie order matches runtime under any collation.
            let sql = if plugin_ids.is_empty() {
                self.q(&format!("{plugin_select}) ORDER BY id"))
            } else {
                let id_placeholders = std::iter::repeat_n("?", plugin_ids.len())
                    .collect::<Vec<_>>()
                    .join(", ");
                self.q(&format!(
                    "{plugin_select} OR id IN ({id_placeholders})) ORDER BY id"
                ))
            };
            let mut query = sqlx::query(&sql).bind(namespace);
            for name in namespace_wide_names {
                query = query.bind(*name);
            }
            for id in &plugin_ids {
                query = query.bind(*id);
            }
            plugin_rows.extend(query.fetch_all(&mut *tx).await?);
        } else {
            // Fetch global/namespace-wide plugins once rather than repeating
            // them on every chunk, load chunked IDs, and capture the database's
            // own `ORDER BY id` rank list inside the same snapshot transaction
            // so equal-priority plugin tie order matches the full load under
            // any database collation (including non-C PostgreSQL locales).
            let wide_sql = self.q(&format!("{plugin_select}) ORDER BY id"));
            let mut wide_query = sqlx::query(&wide_sql).bind(namespace);
            for name in namespace_wide_names {
                wide_query = wide_query.bind(*name);
            }
            plugin_rows.extend(wide_query.fetch_all(&mut *tx).await?);

            for chunk in plugin_ids.chunks(Self::ORDERED_NEIGHBORHOOD_CHUNK_SIZE) {
                let id_placeholders = std::iter::repeat_n("?", chunk.len())
                    .collect::<Vec<_>>()
                    .join(", ");
                let sql = self.q(&format!(
                    "SELECT * FROM plugin_configs WHERE namespace = ? AND id IN ({id_placeholders}) ORDER BY id"
                ));
                let mut query = sqlx::query(&sql).bind(namespace);
                for id in chunk {
                    query = query.bind(*id);
                }
                plugin_rows.extend(query.fetch_all(&mut *tx).await?);
            }

            let order_sql = self.q("SELECT id FROM plugin_configs WHERE namespace = ? ORDER BY id");
            let ordered_rows = sqlx::query(&order_sql)
                .bind(namespace)
                .fetch_all(&mut *tx)
                .await?;
            db_id_order.reserve(ordered_rows.len());
            for (rank, row) in ordered_rows.into_iter().enumerate() {
                let id: String = row.try_get("id").map_err(|error| {
                    purpose.map_row_error("plugin_config", None, anyhow::Error::new(error))
                })?;
                db_id_order.insert(id, rank);
            }
        }
        tx.commit().await?;

        // Rows repeat only when the ids span more than one chunk; keep the
        // first occurrence and restore the database's exact `ORDER BY id` order.
        let mut seen_plugin_ids = HashSet::with_capacity(plugin_rows.len());
        let mut plugin_configs = Vec::with_capacity(plugin_rows.len());
        for row in plugin_rows {
            let id: String = row.try_get("id").map_err(|error| {
                purpose.map_row_error("plugin_config", None, anyhow::Error::new(error))
            })?;
            if !seen_plugin_ids.insert(id.clone()) {
                continue;
            }
            plugin_configs.push(
                row_to_plugin_config(&row)
                    .map_err(|error| purpose.map_row_error("plugin_config", Some(id), error))?,
            );
        }
        if multi_chunk {
            plugin_configs.sort_by(|a, b| {
                let rank_a = db_id_order.get(&a.id).copied().unwrap_or(usize::MAX);
                let rank_b = db_id_order.get(&b.id).copied().unwrap_or(usize::MAX);
                rank_a.cmp(&rank_b).then_with(|| a.id.cmp(&b.id))
            });
        }

        let mut config = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            proxies,
            plugin_configs,
            loaded_at,
            known_namespaces: Vec::new(),
            ..Default::default()
        };
        config.normalize_fields();
        self.check_slow_query("load_namespace_policy_neighborhood", start);
        Ok(config)
    }

    /// `{select_prefix} (?, ?, ...){suffix}` over `values` in chunks of
    /// `chunk_size` inside `tx`. `select_prefix` must bind `namespace` as its
    /// only placeholder and end with `IN`.
    async fn fetch_namespace_rows_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        select_prefix: &str,
        namespace: &str,
        values: &[&str],
        suffix: &str,
        chunk_size: usize,
    ) -> Result<Vec<AnyRow>, sqlx::Error> {
        let mut rows = Vec::new();
        for chunk in values.chunks(chunk_size) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql = self.q(&format!("{select_prefix} ({placeholders}){suffix}"));
            let mut query = sqlx::query(&sql).bind(namespace);
            for value in chunk {
                query = query.bind(*value);
            }
            rows.extend(query.fetch_all(&mut **tx).await?);
        }
        Ok(rows)
    }

    async fn conditional_namespace_snapshot_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        codec_slots: Option<&std::sync::Arc<tokio::sync::Semaphore>>,
    ) -> Result<ConditionalNamespaceSnapshot, anyhow::Error> {
        let purpose = FullLoadPurpose::RestoreSnapshot;
        let mut config = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            proxies: self.load_proxies_tx(namespace, purpose, tx).await?,
            consumers: self.load_consumers_tx(namespace, purpose, tx).await?,
            plugin_configs: self.load_plugin_configs_tx(namespace, purpose, tx).await?,
            upstreams: self.load_upstreams_tx(namespace, purpose, tx).await?,
            gateway_trust_bundles: self
                .load_gateway_trust_bundle_for_restore_snapshot_tx(namespace, tx)
                .await?
                .into_iter()
                .collect(),
            ..Default::default()
        };
        config.normalize_fields();
        let rows = sqlx::query(self.q("SELECT * FROM api_specs WHERE namespace = ? ORDER BY id"))
            .bind(namespace)
            .fetch_all(&mut **tx)
            .await
            .map_err(snapshot_api_spec_query_error)?;
        let mut api_specs = Vec::with_capacity(rows.len());
        for row in &rows {
            let decoded = match codec_slots {
                Some(slots) => row_to_api_spec_async(row, slots).await,
                None => row
                    .try_get::<Vec<u8>, _>("spec_content")
                    .map_err(anyhow::Error::new)
                    .and_then(|content| row_to_api_spec_with_content(row, content, true)),
            };
            api_specs.push(decoded.map_err(|error| snapshot_api_spec_row_error(row, error))?);
        }
        // Release the driver copy of every stored spec document now that each
        // is decoded, rather than holding both until the snapshot returns.
        drop(rows);
        let namespace_record = self
            .get_namespace_tx(tx, namespace)
            .await
            .map_err(|error| snapshot_namespace_record_error(namespace, error))?;
        let row = sqlx::query(self.q(
            "SELECT COALESCE(MAX(sequence), 0) AS sequence FROM config_changes WHERE namespace = ?",
        ))
        .bind(namespace)
        .fetch_one(&mut **tx)
        .await?;
        let sequence: i64 = row.try_get("sequence")?;
        let retention = sqlx::query(
            self.q("SELECT retained_sequence FROM config_change_retention WHERE namespace = ?"),
        )
        .bind(namespace)
        .fetch_optional(&mut **tx)
        .await?;
        let retained: i64 = retention
            .map(|row| row.try_get("retained_sequence"))
            .transpose()?
            .unwrap_or(0);
        if sequence < 0 || retained < 0 {
            anyhow::bail!("Invalid namespace change watermark");
        }
        let change_sequence = u64::try_from(sequence.max(retained))
            .map_err(|_| anyhow::anyhow!("Invalid namespace change watermark"))?;
        Ok(ConditionalNamespaceSnapshot {
            config,
            api_specs,
            namespace_record,
            change_sequence,
        })
    }

    pub async fn load_conditional_namespace_snapshot(
        &self,
        namespace: &str,
    ) -> Result<ConditionalNamespaceSnapshot, anyhow::Error> {
        self.load_conditional_namespace_snapshot_with_slots(
            namespace,
            &crate::admin::api_specs::SPEC_READ_CODEC_SLOTS,
        )
        .await
    }

    async fn load_conditional_namespace_snapshot_with_slots(
        &self,
        namespace: &str,
        codec_slots: &std::sync::Arc<tokio::sync::Semaphore>,
    ) -> Result<ConditionalNamespaceSnapshot, anyhow::Error> {
        let mut tx = self.pool().begin().await?;
        self.configure_full_load_snapshot(&mut tx).await?;
        let snapshot = self
            .conditional_namespace_snapshot_tx(&mut tx, namespace, None)
            .await?;
        tx.commit().await?;
        // Validate external-ref snapshots only after releasing the SQL pool
        // connection so read-side snapshot exports cannot invert lock ordering
        // against `GET /api-specs/{id}` handlers holding `SPEC_READ_CODEC_SLOTS`.
        crate::admin::api_specs::external_refs::validate_api_spec_snapshots_async(
            &snapshot.api_specs,
            codec_slots,
        )
        .await?;
        Ok(snapshot)
    }

    async fn deployment_snapshot_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        codec_slots: Option<&std::sync::Arc<tokio::sync::Semaphore>>,
    ) -> Result<DeploymentSnapshot, anyhow::Error> {
        use futures_util::TryStreamExt;

        let snapshot = self
            .conditional_namespace_snapshot_tx(tx, namespace, codec_slots)
            .await?;
        // Refuses an over-bound typed snapshot before any raw row is read.
        let mut stored = StoredEvidence::for_snapshot(snapshot)?;
        for table in [
            "proxies",
            "consumers",
            "upstreams",
            "plugin_configs",
            "proxy_plugins",
            "api_specs",
            "gateway_trust_bundles",
            "consumer_identity_index",
            "consumer_credential_index",
            "namespaces",
        ] {
            let column = if table == "namespaces" {
                "name"
            } else {
                "namespace"
            };
            let query = self.q(&format!("SELECT * FROM {table} WHERE {column} = ?"));
            // Stream rows so each is converted and charged against the
            // representation bound before the next one is fetched.
            let mut rows = sqlx::query(&query).bind(namespace).fetch(&mut **tx);
            while let Some(row) = rows.try_next().await? {
                stored.push(deployment_raw_sql_row(&row)?)?;
            }
            drop(rows);
            stored.end_table(table)?;
        }
        Ok(stored.finish())
    }

    async fn load_deployment_snapshot_inner(
        &self,
        namespace: &str,
        codec_slots: &std::sync::Arc<tokio::sync::Semaphore>,
    ) -> Result<DeploymentSnapshot, anyhow::Error> {
        let mut tx = self.pool().begin().await?;
        self.configure_full_load_snapshot(&mut tx).await?;
        let snapshot = self
            .deployment_snapshot_tx(&mut tx, namespace, None)
            .await?;
        tx.commit().await?;
        crate::admin::api_specs::external_refs::validate_api_spec_snapshots_async(
            &snapshot.snapshot().api_specs,
            codec_slots,
        )
        .await?;
        Ok(snapshot)
    }

    /// Entry pin precedes every snapshot read. Commit renewal is only valid
    /// after this pin; no external keeper runs during these transactions.
    async fn enter_deployment_mutation_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        precondition: &DeploymentPrecondition<'_>,
    ) -> Result<DeploymentSnapshot, anyhow::Error> {
        // PostgreSQL locking reads establish an MVCC snapshot before a
        // contended fence is acquired. READ COMMITTED deliberately refreshes
        // that snapshot after the fences; every namespace writer holds the
        // mTLS admission row, so the following multi-table read stays coherent.
        if self.db_type == "postgres" {
            sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut **tx)
                .await?;
        }
        if self.db_type == "mysql" {
            let isolation = Self::mysql_transaction_isolation(tx).await?;
            if !Self::is_mysql_repeatable_read(&isolation) {
                anyhow::bail!("Deployment mutations require REPEATABLE READ isolation");
            }
        }
        self.verify_namespace_config_admission_lease_tx(
            tx,
            precondition.namespace,
            &precondition.lease,
        )
        .await?;
        self.lock_mtls_dns_admission_tx(tx, precondition.namespace)
            .await?;
        self.lock_config_change_sequence_tx(tx, precondition.namespace)
            .await?;
        let snapshot = self
            .deployment_snapshot_tx(
                tx,
                precondition.namespace,
                Some(&crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS),
            )
            .await?;
        if snapshot.digest()? != precondition.expected {
            return Err(NamespacePreconditionFailed.into());
        }
        crate::config::batch_atomicity::pause_conditional_restore_for_test(precondition.namespace)
            .await;
        Ok(snapshot)
    }

    async fn remove_deployment_inner(
        &self,
        id: &str,
        precondition: &DeploymentPrecondition<'_>,
    ) -> Result<(), anyhow::Error> {
        let namespace = precondition.namespace;
        let mut tx = self.begin_write_tx().await?;
        let snapshot = self
            .enter_deployment_mutation_tx(&mut tx, precondition)
            .await?;
        let plan = snapshot.removal_plan(id)?;
        if let Some(spec_id) = &plan.spec_id {
            self.ensure_no_external_spec_upstream_refs_tx(&mut tx, namespace, spec_id, id)
                .await?;
        }
        let mut candidate = snapshot.snapshot().config.clone();
        candidate.proxies.retain(|p| p.id != id);
        candidate
            .plugin_configs
            .retain(|p| !plan.plugins.contains(&p.id));
        candidate
            .upstreams
            .retain(|u| !plan.upstreams.contains(&u.id));
        validate_deployment_candidate(&candidate, precondition.validation_http_client).await?;
        let prior_conflicts = self
            .mtls_dns_identity_conflicts_tx(&mut tx, namespace)
            .await?;
        // Only selected associations and rows are removed. Never run the
        // ordinary orphan cleanup or restore unrelated stored resources.
        sqlx::query(self.q("DELETE FROM proxy_plugins WHERE namespace = ? AND proxy_id = ?"))
            .bind(namespace)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for plugin_id in &plan.plugins {
            sqlx::query(self.q("DELETE FROM plugin_configs WHERE namespace = ? AND id = ?"))
                .bind(namespace)
                .bind(plugin_id)
                .execute(&mut *tx)
                .await?;
            self.record_config_change_tx(&mut tx, namespace, "plugin_config", plugin_id, "delete")
                .await?;
        }
        sqlx::query(self.q("DELETE FROM proxies WHERE namespace = ? AND id = ?"))
            .bind(namespace)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if let Some(spec_id) = &plan.spec_id {
            sqlx::query(self.q("DELETE FROM api_specs WHERE namespace = ? AND id = ?"))
                .bind(namespace)
                .bind(spec_id)
                .execute(&mut *tx)
                .await?;
        }
        for upstream_id in &plan.upstreams {
            sqlx::query(self.q("DELETE FROM upstreams WHERE namespace = ? AND id = ?"))
                .bind(namespace)
                .bind(upstream_id)
                .execute(&mut *tx)
                .await?;
            self.record_config_change_tx(&mut tx, namespace, "upstream", upstream_id, "delete")
                .await?;
        }
        self.validate_namespace_repair_delete_admission_tx(&mut tx, namespace, &prior_conflicts)
            .await?;
        self.record_config_change_tx(&mut tx, namespace, "proxy", id, "delete")
            .await?;
        self.compact_config_changes_tx(&mut tx, namespace).await?;
        self.renew_pinned_restore_lease_tx(&mut tx, namespace, &precondition.lease)
            .await?;
        let (fault, _) = crate::config::batch_atomicity::atomic_batch_test_overrides(namespace);
        Self::check_atomic_batch_fault(fault, AtomicBatchPhase::Commit, 0)?;
        tx.commit().await.map_err(deployment_commit_unknown)?;
        Ok(())
    }

    /// Count ApiSpecs from the authoritative primary pool without hydrating rows.
    pub async fn count_api_specs(&self, namespace: &str) -> Result<u64, anyhow::Error> {
        let start = Instant::now();
        let primary_pool = self.pool();
        let row = sqlx::query(self.q("SELECT COUNT(*) AS cnt FROM api_specs WHERE namespace = ?"))
            .bind(namespace)
            .fetch_one(&primary_pool)
            .await?;
        let count: i64 = row.try_get("cnt")?;
        self.check_slow_query("count_api_specs", start);
        u64::try_from(count).map_err(|_| anyhow::anyhow!("api_specs count cannot be negative"))
    }

    /// Primary-only full export of every ApiSpec row including `spec_content`.
    ///
    /// Used by `GET /backup` and restore recovery snapshots. Never call from
    /// runtime config loading or polling.
    pub async fn list_api_specs_with_content(
        &self,
        namespace: &str,
    ) -> Result<Vec<crate::config::types::ApiSpec>, anyhow::Error> {
        let start = Instant::now();
        let rows: Vec<AnyRow> =
            sqlx::query(self.q("SELECT * FROM api_specs WHERE namespace = ? ORDER BY id ASC"))
                .bind(namespace)
                .fetch_all(&self.pool())
                .await
                .map_err(snapshot_api_spec_query_error)?;
        let mut specs = Vec::with_capacity(rows.len());
        for row in &rows {
            // Every production caller (consistent backup export and restore
            // rollback snapshots) holds namespace admission; validate under
            // write codec slots so viewer GET bursts cannot stall namespace
            // admission.
            let spec = row_to_api_spec_async(row, &crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS)
                .await
                .map_err(|error| snapshot_api_spec_row_error(row, error))?;
            specs.push(spec);
        }
        self.check_slow_query("list_api_specs_with_content", start);
        Ok(specs)
    }

    /// Insert API-spec metadata rows after their owned resources already exist.
    pub async fn batch_insert_api_specs(
        &self,
        specs: &[crate::config::types::ApiSpec],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        let start = Instant::now();
        if specs.is_empty() {
            return Ok(0);
        }
        let mut total = 0usize;
        for chunk in specs.chunks(Self::BATCH_CHUNK_SIZE) {
            total += self.batch_insert_api_specs_chunk(chunk, mode).await?;
        }
        self.check_slow_query("batch_insert_api_specs", start);
        Ok(total)
    }

    async fn batch_insert_api_specs_chunk(
        &self,
        specs: &[crate::config::types::ApiSpec],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        let mut tx = self.begin_write_tx().await?;
        let mut admission_namespaces: Vec<&str> =
            specs.iter().map(|spec| spec.namespace.as_str()).collect();
        admission_namespaces.sort_unstable();
        admission_namespaces.dedup();
        for namespace in &admission_namespaces {
            self.lock_mtls_dns_admission_for_owner_tx(&mut tx, namespace, mode.guard_owner())
                .await?;
        }
        self.lock_config_change_sequences_tx(&mut tx, &admission_namespaces)
            .await?;
        for spec in specs {
            // Defense in depth: the owning proxy must already exist. Ownership
            // tags are stamped separately because ordinary batch inserts omit
            // `api_spec_id` so direct admin writes cannot forge managed state.
            let proxy_row: Option<AnyRow> =
                sqlx::query(self.q("SELECT id FROM proxies WHERE namespace = ? AND id = ?"))
                    .bind(&spec.namespace)
                    .bind(&spec.proxy_id)
                    .fetch_optional(&mut *tx)
                    .await?;
            if proxy_row.is_none() {
                anyhow::bail!(
                    "cannot restore api_spec {:?}: owning proxy {:?} is missing",
                    spec.id,
                    spec.proxy_id
                );
            }
            self.insert_api_spec_tx(&mut tx, spec).await?;
        }
        let count = specs.len();
        tx.commit().await?;
        Ok(count)
    }

    /// Stamp `api_spec_id` tags onto restored resources from backup payload values.
    pub async fn apply_api_spec_ownership_from_resources(
        &self,
        proxies: &[Proxy],
        upstreams: &[Upstream],
        plugin_configs: &[PluginConfig],
        mode: &BatchConfigWriteMode,
    ) -> Result<(), anyhow::Error> {
        let start = Instant::now();
        let mut tx = self.begin_write_tx().await?;
        let mut namespaces: Vec<&str> = proxies
            .iter()
            .map(|p| p.namespace.as_str())
            .chain(upstreams.iter().map(|u| u.namespace.as_str()))
            .chain(plugin_configs.iter().map(|p| p.namespace.as_str()))
            .collect();
        namespaces.sort_unstable();
        namespaces.dedup();
        for namespace in &namespaces {
            self.lock_mtls_dns_admission_for_owner_tx(&mut tx, namespace, mode.guard_owner())
                .await?;
        }
        for proxy in proxies {
            if let Some(spec_id) = proxy.api_spec_id.as_deref() {
                sqlx::query(
                    self.q("UPDATE proxies SET api_spec_id = ? WHERE namespace = ? AND id = ?"),
                )
                .bind(spec_id)
                .bind(&proxy.namespace)
                .bind(&proxy.id)
                .execute(&mut *tx)
                .await?;
            }
        }
        for upstream in upstreams {
            if let Some(spec_id) = upstream.api_spec_id.as_deref() {
                sqlx::query(
                    self.q("UPDATE upstreams SET api_spec_id = ? WHERE namespace = ? AND id = ?"),
                )
                .bind(spec_id)
                .bind(&upstream.namespace)
                .bind(&upstream.id)
                .execute(&mut *tx)
                .await?;
            }
        }
        for plugin in plugin_configs {
            if let Some(spec_id) = plugin.api_spec_id.as_deref() {
                sqlx::query(
                    self.q(
                        "UPDATE plugin_configs SET api_spec_id = ? WHERE namespace = ? AND id = ?",
                    ),
                )
                .bind(spec_id)
                .bind(&plugin.namespace)
                .bind(&plugin.id)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        self.check_slow_query("apply_api_spec_ownership_from_resources", start);
        Ok(())
    }

    pub async fn count_namespace_resources(
        &self,
        namespace: &str,
    ) -> Result<NamespaceResourceCounts, anyhow::Error> {
        let sql = self.q("SELECT \
             (SELECT COUNT(*) FROM proxies WHERE namespace = ?) AS proxies, \
             (SELECT COUNT(*) FROM consumers WHERE namespace = ?) AS consumers, \
             (SELECT COUNT(*) FROM plugin_configs WHERE namespace = ?) AS plugin_configs, \
             (SELECT COUNT(*) FROM upstreams WHERE namespace = ?) AS upstreams, \
             (SELECT COUNT(*) FROM api_specs WHERE namespace = ?) AS api_specs");
        let row = sqlx::query(&sql)
            .bind(namespace)
            .bind(namespace)
            .bind(namespace)
            .bind(namespace)
            .bind(namespace)
            .fetch_one(&self.pool())
            .await?;
        let count = |column: &str| -> Result<u64, anyhow::Error> {
            let value: i64 = row.try_get(column)?;
            u64::try_from(value).map_err(|_| anyhow::anyhow!("{} count cannot be negative", column))
        };
        Ok(NamespaceResourceCounts {
            proxies: count("proxies")?,
            consumers: count("consumers")?,
            plugin_configs: count("plugin_configs")?,
            upstreams: count("upstreams")?,
            api_specs: count("api_specs")?,
        })
    }

    async fn configure_full_load_snapshot(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<(), anyhow::Error> {
        match self.db_type.as_str() {
            "postgres" => {
                sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    .execute(&mut **tx)
                    .await?;
            }
            "mysql" => {
                let isolation = Self::mysql_transaction_isolation(tx).await?;
                if !Self::is_mysql_repeatable_read(&isolation) {
                    return Err(anyhow::anyhow!(
                        "MySQL full-load transactions require REPEATABLE READ isolation; current \
                         transaction isolation is {:?}. Configure the MySQL server or Ferrum \
                         session default to REPEATABLE READ so full runtime loads fail closed \
                         instead of publishing mixed snapshots.",
                        isolation
                    ));
                }
            }
            "sqlite" => {
                // SQLite read transactions observe one database snapshot from
                // the first read.
            }
            _ => {}
        }
        Ok(())
    }

    async fn mysql_transaction_isolation(
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<String, anyhow::Error> {
        match sqlx::query_scalar::<_, String>("SELECT @@transaction_isolation")
            .fetch_one(&mut **tx)
            .await
        {
            Ok(value) => Ok(value),
            Err(primary_error) => sqlx::query_scalar::<_, String>("SELECT @@tx_isolation")
                .fetch_one(&mut **tx)
                .await
                .map_err(|fallback_error| {
                    wrap_mysql_isolation_read_error(&primary_error, fallback_error)
                }),
        }
    }

    fn is_mysql_repeatable_read(isolation: &str) -> bool {
        isolation
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace() && *ch != '-' && *ch != '_')
            .flat_map(char::to_uppercase)
            .collect::<String>()
            == "REPEATABLEREAD"
    }

    async fn load_proxies_tx(
        &self,
        namespace: &str,
        purpose: FullLoadPurpose,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<Vec<Proxy>, anyhow::Error> {
        let start = Instant::now();

        // Batch-load proxy_plugins for proxies in this namespace (eliminates N+1).
        // Association rows are part of the security/policy graph, so any
        // query or decode error rejects the whole candidate instead of
        // publishing proxies with silently empty plugin lists.
        let mut plugins_by_proxy = self
            .load_proxy_plugin_associations_for_namespace_tx(namespace, purpose.operation(), tx)
            .await
            .map_err(|error| {
                if purpose == FullLoadPurpose::RestoreSnapshot
                    && is_proxy_plugin_association_load_error(&error)
                {
                    purpose.map_row_error("proxy_plugin", None, error)
                } else {
                    purpose.map_query_error("proxy_plugin", error)
                }
            })?;

        // Load proxies in chunks to avoid unbounded SELECT * at scale.
        let mut proxies = Vec::new();
        let mut last_id: Option<String> = None;
        let repaired_id = undecodable_target_id("proxy", namespace);

        loop {
            let sql = if last_id.is_some() {
                "SELECT * FROM proxies WHERE namespace = ? AND id > ? ORDER BY id LIMIT ?"
            } else {
                "SELECT * FROM proxies WHERE namespace = ? ORDER BY id LIMIT ?"
            };
            let query_sql = self.q(sql);
            let mut query = sqlx::query(&query_sql).bind(namespace);
            if let Some(last_id) = last_id.as_deref() {
                query = query.bind(last_id);
            }
            let rows: Vec<AnyRow> = query
                .bind(self.full_load_page_size)
                .fetch_all(&mut **tx)
                .await
                .map_err(|error| purpose.map_query_error("proxy", error.into()))?;
            let fetched = rows.len();
            for row in rows {
                let id: String = row.try_get("id").map_err(|error| {
                    purpose.map_row_error("proxy", None, anyhow::Error::new(error))
                })?;
                let plugins = plugins_by_proxy.remove(&id).unwrap_or_default();
                if repaired_id.as_ref() == Some(&id) {
                    last_id = Some(id);
                    continue;
                }
                let proxy = row_to_proxy(&row, id.clone(), plugins)
                    .map_err(|error| purpose.map_row_error("proxy", Some(id.clone()), error))?;
                proxies.push(proxy);
                last_id = Some(id);
            }
            if (fetched as i64) < self.full_load_page_size {
                break;
            }
        }
        Self::ensure_no_unmatched_proxy_plugin_associations(purpose.operation(), &plugins_by_proxy)
            .map_err(|error| {
                // Match association-query handling: only remap for restore
                // snapshots. Runtime keeps ProxyPluginAssociationLoadError so it
                // is not misclassified as RowDecodeRejection.
                if purpose == FullLoadPurpose::RestoreSnapshot {
                    purpose.map_row_error("proxy_plugin", None, error)
                } else {
                    error
                }
            })?;

        self.check_slow_query("load_proxies", start);
        Ok(proxies)
    }

    async fn load_consumers_tx(
        &self,
        namespace: &str,
        purpose: FullLoadPurpose,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<Vec<Consumer>, anyhow::Error> {
        let start = Instant::now();
        let mut consumers = Vec::new();
        let mut last_id: Option<String> = None;
        let repaired_id = undecodable_target_id("consumer", namespace);

        loop {
            let sql = if last_id.is_some() {
                "SELECT * FROM consumers WHERE namespace = ? AND id > ? ORDER BY id LIMIT ?"
            } else {
                "SELECT * FROM consumers WHERE namespace = ? ORDER BY id LIMIT ?"
            };
            let query_sql = self.q(sql);
            let mut query = sqlx::query(&query_sql).bind(namespace);
            if let Some(last_id) = last_id.as_deref() {
                query = query.bind(last_id);
            }
            let rows: Vec<AnyRow> = query
                .bind(self.full_load_page_size)
                .fetch_all(&mut **tx)
                .await
                .map_err(|error| purpose.map_query_error("consumer", error.into()))?;
            let fetched = rows.len();
            for row in rows {
                let id: String = row.try_get("id").map_err(|error| {
                    purpose.map_row_error("consumer", None, anyhow::Error::new(error))
                })?;
                if repaired_id.as_ref() == Some(&id) {
                    last_id = Some(id);
                    continue;
                }
                consumers.push(
                    row_to_consumer(&row).map_err(|error| {
                        purpose.map_row_error("consumer", Some(id.clone()), error)
                    })?,
                );
                last_id = Some(id);
            }
            if (fetched as i64) < self.full_load_page_size {
                break;
            }
        }

        self.check_slow_query("load_consumers", start);
        Ok(consumers)
    }

    async fn load_plugin_configs_tx(
        &self,
        namespace: &str,
        purpose: FullLoadPurpose,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<Vec<PluginConfig>, anyhow::Error> {
        let start = Instant::now();
        let mut configs = Vec::new();
        let mut last_id: Option<String> = None;
        let repaired_id = undecodable_target_id("plugin_config", namespace);

        loop {
            let sql = if last_id.is_some() {
                "SELECT * FROM plugin_configs WHERE namespace = ? AND id > ? ORDER BY id LIMIT ?"
            } else {
                "SELECT * FROM plugin_configs WHERE namespace = ? ORDER BY id LIMIT ?"
            };
            let query_sql = self.q(sql);
            let mut query = sqlx::query(&query_sql).bind(namespace);
            if let Some(last_id) = last_id.as_deref() {
                query = query.bind(last_id);
            }
            let rows: Vec<AnyRow> = query
                .bind(self.full_load_page_size)
                .fetch_all(&mut **tx)
                .await
                .map_err(|error| purpose.map_query_error("plugin_config", error.into()))?;
            let fetched = rows.len();
            for row in rows {
                let id: String = row.try_get("id").map_err(|error| {
                    purpose.map_row_error("plugin_config", None, anyhow::Error::new(error))
                })?;
                if repaired_id.as_ref() == Some(&id) {
                    last_id = Some(id);
                    continue;
                }
                configs.push(row_to_plugin_config(&row).map_err(|error| {
                    purpose.map_row_error("plugin_config", Some(id.clone()), error)
                })?);
                last_id = Some(id);
            }
            if (fetched as i64) < self.full_load_page_size {
                break;
            }
        }

        self.check_slow_query("load_plugin_configs", start);
        Ok(configs)
    }

    // ---- Proxy INSERT SQL helpers ----
    //
    // ── Drift-prevention contract for proxy write call sites ─────────────────
    //
    // The 53-column proxy column list is canonical. When you add a new column
    // to the `proxies` table, it must be added — in the same position — to ALL
    // of:
    //
    //   1. `PROXY_INSERT_SQL` and its `.bind()` chains in `create_proxy` (admin
    //      POST /proxies) and `insert_proxies_in_tx` (bulk import)
    //   2. `PROXY_INSERT_WITH_API_SPEC_ID_SQL` and its `.bind()` chain in
    //      `restore_api_spec_bundle_inner` (spec-owned; adds `api_spec_id`
    //      before `created_at`)
    //   3. the `update_proxy` SET clause + bind chain
    //   4. the proxy UPDATE in `replace_api_spec_bundle_inner`
    //   5. the `proxies` entry of `DEPLOYMENT_KNOWN_COLUMNS`
    //      (`src/config/deployment_mutation.rs`)
    //   6. `PROXY_INSERT_PLACEHOLDER_COUNT` and
    //      `PROXY_INSERT_WITH_API_SPEC_ID_PLACEHOLDER_COUNT` below
    //
    // `proxy_insert_sql_placeholder_count_matches_const` (in
    // `proxy_insert_sql_drift_tests`) counts the `?` placeholders in
    // `PROXY_INSERT_SQL` and asserts against the constant. If you update the
    // constant but forget to bind, sqlx returns "wrong number of parameters"
    // at execute time.
    //
    // We chose this drift-catcher pattern over a fully-generic
    // `bind_proxy_base_columns` helper because the sqlx::Any generic makes
    // such helpers verbose without meaningful runtime benefit.

    /// Number of `?` placeholders in `PROXY_INSERT_SQL` (no api_spec_id).
    /// 53 resource columns + `created_at` + `updated_at` = 55.
    ///
    /// Used only by the drift-catcher tests in `proxy_insert_sql_drift_tests`;
    /// kept available outside `#[cfg(test)]` so it remains a visible
    /// drift-prevention anchor when reading the SQL definition.
    #[allow(dead_code)]
    pub(crate) const PROXY_INSERT_PLACEHOLDER_COUNT: usize = 55;

    /// Number of `?` placeholders in the `submit_api_spec_bundle` proxy
    /// INSERT statement (which adds `api_spec_id` between
    /// `stream_match` and `created_at`).
    /// 55 base + 1 (api_spec_id) = 56.
    #[allow(dead_code)]
    pub(crate) const PROXY_INSERT_WITH_API_SPEC_ID_PLACEHOLDER_COUNT: usize = 56;

    /// Proxy INSERT SQL without `api_spec_id` (direct admin path and bulk import).
    ///
    /// Note: the `?` placeholder is rewritten to `$N` for PostgreSQL by `self.q()`.
    /// Any new column must be appended in the same position in `PROXY_INSERT_SQL`
    /// and the corresponding `.bind()` chain — see the drift-prevention contract
    /// block above.
    const PROXY_INSERT_SQL: &'static str = "\
        INSERT INTO proxies (labels, id, namespace, name, hosts, listen_path, backend_scheme, \
         backend_host, backend_port, backend_path, strip_listen_path, preserve_host_header, \
         backend_connect_timeout_ms, backend_read_timeout_ms, backend_write_timeout_ms, \
         backend_tls_client_cert_path, backend_tls_client_key_path, \
         backend_tls_verify_server_cert, backend_tls_server_ca_cert_path, \
         dns_override, dns_cache_ttl_seconds, auth_mode, upstream_id, \
         circuit_breaker, retry, response_body_mode, \
         pool_idle_timeout_seconds, pool_enable_http_keep_alive, pool_enable_http2, \
         pool_tcp_keepalive_seconds, pool_http2_keep_alive_interval_seconds, \
         pool_http2_keep_alive_timeout_seconds, pool_http2_initial_stream_window_size, \
         pool_http2_initial_connection_window_size, pool_http2_adaptive_window, \
         pool_http2_max_frame_size, pool_http2_max_concurrent_streams, \
         pool_http3_connections_per_backend, \
         listen_port, frontend_tls, passthrough, \
         udp_idle_timeout_seconds, tcp_idle_timeout_seconds, websocket_idle_timeout_seconds, \
         websocket_permessage_deflate, allow_path_parameters, \
         allowed_methods, allowed_ws_origins, udp_max_response_amplification_factor, \
         stream_proxy_protocol, backend_proxy_protocol, stream_match, \
         upstream_subset, \
         created_at, updated_at) \
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \
                ?, ?, ?, ?, ?, ?, ?, ?, ?)";

    /// Spec-owned proxy INSERT used by `restore_api_spec_bundle_inner`: the
    /// `PROXY_INSERT_SQL` columns plus `api_spec_id` before `created_at`.
    /// Kept as a constant so the placeholder drift test counts the statement
    /// that actually runs.
    const PROXY_INSERT_WITH_API_SPEC_ID_SQL: &'static str = "INSERT INTO proxies \
        (labels, id, namespace, name, hosts, listen_path, backend_scheme, backend_host, \
        backend_port, backend_path, strip_listen_path, preserve_host_header, \
        backend_connect_timeout_ms, backend_read_timeout_ms, backend_write_timeout_ms, \
        backend_tls_client_cert_path, backend_tls_client_key_path, \
        backend_tls_verify_server_cert, backend_tls_server_ca_cert_path, \
        dns_override, dns_cache_ttl_seconds, auth_mode, upstream_id, upstream_subset, \
        circuit_breaker, retry, response_body_mode, \
        pool_idle_timeout_seconds, pool_enable_http_keep_alive, pool_enable_http2, \
        pool_tcp_keepalive_seconds, pool_http2_keep_alive_interval_seconds, \
        pool_http2_keep_alive_timeout_seconds, pool_http2_initial_stream_window_size, \
        pool_http2_initial_connection_window_size, pool_http2_adaptive_window, \
        pool_http2_max_frame_size, pool_http2_max_concurrent_streams, \
        pool_http3_connections_per_backend, \
        listen_port, frontend_tls, passthrough, \
        udp_idle_timeout_seconds, tcp_idle_timeout_seconds, websocket_idle_timeout_seconds, \
        websocket_permessage_deflate, allow_path_parameters, \
        allowed_methods, allowed_ws_origins, udp_max_response_amplification_factor, \
        stream_proxy_protocol, backend_proxy_protocol, stream_match, \
        api_spec_id, created_at, updated_at) \
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

    // ---- CRUD for Admin API ----

    pub async fn create_proxy(&self, proxy: &Proxy) -> Result<(), anyhow::Error> {
        let start = Instant::now();
        let circuit_breaker_json = proxy
            .circuit_breaker
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let retry_json = proxy
            .retry
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let response_body_mode_str = match proxy.response_body_mode {
            ResponseBodyMode::Buffer => "buffer",
            ResponseBodyMode::Stream => "stream",
        };
        let stream_match_json = serialize_stream_match(proxy)?;

        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, &proxy.namespace)
            .await?;
        self.ensure_proxy_route_unique_tx(&mut tx, proxy, None)
            .await?;

        let hosts_json = serde_json::to_string(&proxy.hosts)?;

        sqlx::query(self.q(Self::PROXY_INSERT_SQL))
            .bind(serde_json::to_string(&proxy.labels)?)
            .bind(&proxy.id)
            .bind(&proxy.namespace)
            .bind(&proxy.name)
            .bind(&hosts_json)
            .bind(&proxy.listen_path)
            .bind(proxy.effective_scheme().to_scheme_str())
            .bind(&proxy.backend_host)
            .bind(proxy.backend_port as i32)
            .bind(&proxy.backend_path)
            .bind(if proxy.strip_listen_path { 1i32 } else { 0 })
            .bind(if proxy.preserve_host_header { 1i32 } else { 0 })
            .bind(proxy.backend_connect_timeout_ms as i64)
            .bind(proxy.backend_read_timeout_ms as i64)
            .bind(proxy.backend_write_timeout_ms as i64)
            .bind(&proxy.backend_tls_client_cert_path)
            .bind(&proxy.backend_tls_client_key_path)
            .bind(if proxy.backend_tls_verify_server_cert {
                1i32
            } else {
                0
            })
            .bind(&proxy.backend_tls_server_ca_cert_path)
            .bind(&proxy.dns_override)
            .bind(proxy.dns_cache_ttl_seconds.map(|v| v as i64))
            .bind(match proxy.auth_mode {
                AuthMode::Multi => "multi",
                _ => "single",
            })
            .bind(&proxy.upstream_id)
            .bind(&circuit_breaker_json)
            .bind(&retry_json)
            .bind(response_body_mode_str)
            .bind(proxy.pool_idle_timeout_seconds.map(|v| v as i64))
            .bind(
                proxy
                    .pool_enable_http_keep_alive
                    .map(|v| if v { 1i32 } else { 0 }),
            )
            .bind(proxy.pool_enable_http2.map(|v| if v { 1i32 } else { 0 }))
            .bind(proxy.pool_tcp_keepalive_seconds.map(|v| v as i64))
            .bind(
                proxy
                    .pool_http2_keep_alive_interval_seconds
                    .map(|v| v as i64),
            )
            .bind(
                proxy
                    .pool_http2_keep_alive_timeout_seconds
                    .map(|v| v as i64),
            )
            .bind(
                proxy
                    .pool_http2_initial_stream_window_size
                    .map(|v| v as i64),
            )
            .bind(
                proxy
                    .pool_http2_initial_connection_window_size
                    .map(|v| v as i64),
            )
            .bind(
                proxy
                    .pool_http2_adaptive_window
                    .map(|v| if v { 1i32 } else { 0 }),
            )
            .bind(proxy.pool_http2_max_frame_size.map(|v| v as i64))
            .bind(proxy.pool_http2_max_concurrent_streams.map(|v| v as i64))
            .bind(proxy.pool_http3_connections_per_backend.map(|v| v as i64))
            .bind(proxy.listen_port.map(|v| v as i32))
            .bind(if proxy.frontend_tls { 1i32 } else { 0 })
            .bind(if proxy.passthrough { 1i32 } else { 0 })
            .bind(proxy.udp_idle_timeout_seconds as i64)
            .bind(proxy.tcp_idle_timeout_seconds.map(|v| v as i64))
            .bind(proxy.websocket_idle_timeout_seconds.map(|v| v as i64))
            .bind(proxy.websocket_permessage_deflate.as_str())
            .bind(if proxy.allow_path_parameters { 1i32 } else { 0 })
            .bind(
                proxy
                    .allowed_methods
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?,
            )
            .bind(if proxy.allowed_ws_origins.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&proxy.allowed_ws_origins)?)
            })
            .bind(
                proxy
                    .udp_max_response_amplification_factor
                    .map(|v| v as f64),
            )
            .bind(
                proxy
                    .stream_proxy_protocol
                    .map(|v| if v { 1i32 } else { 0 }),
            )
            .bind(proxy.backend_proxy_protocol.map(|v| v.as_str()))
            .bind(&stream_match_json)
            .bind(&proxy.upstream_subset)
            .bind(proxy.created_at.to_rfc3339())
            .bind(proxy.updated_at.to_rfc3339())
            .execute(&mut *tx)
            .await?;

        // Persist plugin associations in the junction table
        for assoc in &proxy.plugins {
            sqlx::query(self.q(
                "INSERT INTO proxy_plugins (namespace, proxy_id, plugin_config_id) \
                 VALUES (?, ?, ?)",
            ))
            .bind(&proxy.namespace)
            .bind(&proxy.id)
            .bind(&assoc.plugin_config_id)
            .execute(&mut *tx)
            .await?;
        }

        self.validate_namespace_admission_tx(&mut tx, &proxy.namespace)
            .await?;
        self.record_config_change_tx(&mut tx, &proxy.namespace, "proxy", &proxy.id, "upsert")
            .await?;
        self.compact_config_changes_tx(&mut tx, &proxy.namespace)
            .await?;
        tx.commit().await?;

        self.check_slow_query("create_proxy", start);
        Ok(())
    }

    pub async fn update_proxy(&self, proxy: &Proxy) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let circuit_breaker_json = proxy
            .circuit_breaker
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let retry_json = proxy
            .retry
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let response_body_mode_str = match proxy.response_body_mode {
            ResponseBodyMode::Buffer => "buffer",
            ResponseBodyMode::Stream => "stream",
        };

        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, &proxy.namespace)
            .await?;
        // Existence read inside the transaction is the not-found authority —
        // not the UPDATE's rows_affected. MySQL without CLIENT_FOUND_ROWS
        // (sqlx's default) counts *changed* rows, so an update writing
        // identical values would falsely report 0 for an existing row.
        // FOR UPDATE locks the row against a concurrent delete until commit.
        let proxy_select_sql = if self.db_type == "sqlite" {
            self.q("SELECT upstream_id FROM proxies WHERE id = ? AND namespace = ?")
        } else {
            self.q("SELECT upstream_id FROM proxies WHERE id = ? AND namespace = ? FOR UPDATE")
        };
        let proxy_row: Option<AnyRow> = sqlx::query(&proxy_select_sql)
            .bind(&proxy.id)
            .bind(&proxy.namespace)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(proxy_row) = proxy_row else {
            tx.rollback().await?;
            self.check_slow_query("update_proxy", start);
            return Ok(false);
        };
        let old_upstream_id: Option<String> = proxy_row.try_get::<String, _>("upstream_id").ok();
        self.ensure_proxy_route_unique_tx(&mut tx, proxy, Some(&proxy.id))
            .await?;

        let hosts_json = serde_json::to_string(&proxy.hosts)?;
        let stream_match_json = serialize_stream_match(proxy)?;

        sqlx::query(
            self.q("UPDATE proxies SET labels=?, name=?, hosts=?, listen_path=?, backend_scheme=?, backend_host=?, backend_port=?, backend_path=?, strip_listen_path=?, preserve_host_header=?, backend_connect_timeout_ms=?, backend_read_timeout_ms=?, backend_write_timeout_ms=?, backend_tls_client_cert_path=?, backend_tls_client_key_path=?, backend_tls_verify_server_cert=?, backend_tls_server_ca_cert_path=?, dns_override=?, dns_cache_ttl_seconds=?, auth_mode=?, upstream_id=?, upstream_subset=?, circuit_breaker=?, retry=?, response_body_mode=?, pool_idle_timeout_seconds=?, pool_enable_http_keep_alive=?, pool_enable_http2=?, pool_tcp_keepalive_seconds=?, pool_http2_keep_alive_interval_seconds=?, pool_http2_keep_alive_timeout_seconds=?, pool_http2_initial_stream_window_size=?, pool_http2_initial_connection_window_size=?, pool_http2_adaptive_window=?, pool_http2_max_frame_size=?, pool_http2_max_concurrent_streams=?, pool_http3_connections_per_backend=?, listen_port=?, frontend_tls=?, passthrough=?, udp_idle_timeout_seconds=?, tcp_idle_timeout_seconds=?, websocket_idle_timeout_seconds=?, websocket_permessage_deflate=?, allow_path_parameters=?, allowed_methods=?, allowed_ws_origins=?, udp_max_response_amplification_factor=?, stream_proxy_protocol=?, backend_proxy_protocol=?, stream_match=?, updated_at=? WHERE id=? AND namespace=?")
        )
        .bind(serde_json::to_string(&proxy.labels)?)
        .bind(&proxy.name)
        .bind(&hosts_json)
        .bind(&proxy.listen_path)
        .bind(proxy.effective_scheme().to_scheme_str())
        .bind(&proxy.backend_host)
        .bind(proxy.backend_port as i32)
        .bind(&proxy.backend_path)
        .bind(if proxy.strip_listen_path { 1i32 } else { 0 })
        .bind(if proxy.preserve_host_header { 1i32 } else { 0 })
        .bind(proxy.backend_connect_timeout_ms as i64)
        .bind(proxy.backend_read_timeout_ms as i64)
        .bind(proxy.backend_write_timeout_ms as i64)
        .bind(&proxy.backend_tls_client_cert_path)
        .bind(&proxy.backend_tls_client_key_path)
        .bind(if proxy.backend_tls_verify_server_cert { 1i32 } else { 0 })
        .bind(&proxy.backend_tls_server_ca_cert_path)
        .bind(&proxy.dns_override)
        .bind(proxy.dns_cache_ttl_seconds.map(|v| v as i64))
        .bind(match proxy.auth_mode { AuthMode::Multi => "multi", _ => "single" })
        .bind(&proxy.upstream_id)
        .bind(&proxy.upstream_subset)
        .bind(&circuit_breaker_json)
        .bind(&retry_json)
        .bind(response_body_mode_str)
        .bind(proxy.pool_idle_timeout_seconds.map(|v| v as i64))
        .bind(proxy.pool_enable_http_keep_alive.map(|v| if v { 1i32 } else { 0 }))
        .bind(proxy.pool_enable_http2.map(|v| if v { 1i32 } else { 0 }))
        .bind(proxy.pool_tcp_keepalive_seconds.map(|v| v as i64))
        .bind(proxy.pool_http2_keep_alive_interval_seconds.map(|v| v as i64))
        .bind(proxy.pool_http2_keep_alive_timeout_seconds.map(|v| v as i64))
        .bind(proxy.pool_http2_initial_stream_window_size.map(|v| v as i64))
        .bind(proxy.pool_http2_initial_connection_window_size.map(|v| v as i64))
        .bind(proxy.pool_http2_adaptive_window.map(|v| if v { 1i32 } else { 0 }))
        .bind(proxy.pool_http2_max_frame_size.map(|v| v as i64))
        .bind(proxy.pool_http2_max_concurrent_streams.map(|v| v as i64))
        .bind(proxy.pool_http3_connections_per_backend.map(|v| v as i64))
        .bind(proxy.listen_port.map(|v| v as i32))
        .bind(if proxy.frontend_tls { 1i32 } else { 0 })
        .bind(if proxy.passthrough { 1i32 } else { 0 })
        .bind(proxy.udp_idle_timeout_seconds as i64)
        .bind(proxy.tcp_idle_timeout_seconds.map(|v| v as i64))
        .bind(proxy.websocket_idle_timeout_seconds.map(|v| v as i64))
        .bind(proxy.websocket_permessage_deflate.as_str())
        .bind(if proxy.allow_path_parameters { 1i32 } else { 0 })
        .bind(proxy.allowed_methods.as_ref().map(serde_json::to_string).transpose()?)
        .bind(if proxy.allowed_ws_origins.is_empty() { None } else { Some(serde_json::to_string(&proxy.allowed_ws_origins)?) })
        .bind(proxy.udp_max_response_amplification_factor.map(|v| v as f64))
        .bind(proxy.stream_proxy_protocol.map(|v| if v { 1i32 } else { 0 }))
        .bind(proxy.backend_proxy_protocol.map(|v| v.as_str()))
        .bind(&stream_match_json)
        .bind(proxy.updated_at.to_rfc3339())
        .bind(&proxy.id)
        .bind(&proxy.namespace)
        .execute(&mut *tx)
        .await?;

        let associated_proxy_group_plugins = self
            .associated_proxy_group_plugin_ids_tx(&mut tx, &proxy.namespace, &proxy.id)
            .await?;

        // Update plugin associations: remove old, insert new
        sqlx::query(self.q("DELETE FROM proxy_plugins WHERE namespace = ? AND proxy_id = ?"))
            .bind(&proxy.namespace)
            .bind(&proxy.id)
            .execute(&mut *tx)
            .await?;

        for assoc in &proxy.plugins {
            sqlx::query(self.q(
                "INSERT INTO proxy_plugins (namespace, proxy_id, plugin_config_id) \
                 VALUES (?, ?, ?)",
            ))
            .bind(&proxy.namespace)
            .bind(&proxy.id)
            .bind(&assoc.plugin_config_id)
            .execute(&mut *tx)
            .await?;
        }

        // Clean up proxy_group plugin configs that lost their last association
        self.cleanup_orphaned_proxy_group_plugins(
            &mut tx,
            &proxy.namespace,
            &associated_proxy_group_plugins,
        )
        .await?;

        if let Some(old_upstream_id) = old_upstream_id.as_deref()
            && proxy.upstream_id.as_deref() != Some(old_upstream_id)
        {
            self.cleanup_orphaned_upstream_tx(&mut tx, &proxy.namespace, old_upstream_id, true)
                .await?;
        }

        self.validate_namespace_admission_tx(&mut tx, &proxy.namespace)
            .await?;
        self.record_config_change_tx(&mut tx, &proxy.namespace, "proxy", &proxy.id, "upsert")
            .await?;
        self.compact_config_changes_tx(&mut tx, &proxy.namespace)
            .await?;
        tx.commit().await?;

        self.check_slow_query("update_proxy", start);
        Ok(true)
    }

    pub async fn delete_proxy(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error> {
        self.delete_proxy_with_orphan_cleanup(namespace, id, true)
            .await
    }

    pub async fn delete_proxy_with_orphan_cleanup(
        &self,
        namespace: &str,
        id: &str,
        cleanup_orphaned_upstream: bool,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, namespace).await?;
        let prior_mtls_dns_conflicts = self
            .mtls_dns_identity_conflicts_tx(&mut tx, namespace)
            .await?;

        // Look up the proxy's current upstream_id before deleting so we can
        // cascade-delete that upstream if it becomes orphaned. Also capture the
        // api_spec row, if this proxy owns one, before the FK cascade removes it.
        // The lookup is scoped to the caller's namespace so a tenant cannot
        // reach a same-id proxy in another namespace (issue #2122).
        let proxy_select_sql = if self.db_type == "sqlite" {
            self.q("SELECT upstream_id FROM proxies WHERE id = ? AND namespace = ?")
        } else {
            self.q("SELECT upstream_id FROM proxies WHERE id = ? AND namespace = ? FOR UPDATE")
        };
        let proxy_row: Option<AnyRow> = sqlx::query(&proxy_select_sql)
            .bind(id)
            .bind(namespace)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(proxy_row) = proxy_row else {
            tx.rollback().await?;
            self.check_slow_query("delete_proxy", start);
            return Ok(false);
        };
        let upstream_id: Option<String> = proxy_row.try_get::<String, _>("upstream_id").ok();

        let spec_row: Option<AnyRow> = sqlx::query(
            self.q("SELECT id, namespace FROM api_specs WHERE namespace = ? AND proxy_id = ?"),
        )
        .bind(namespace)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let spec_owner: Option<(String, String)> = spec_row
            .as_ref()
            .map(|row| Ok::<_, anyhow::Error>((row.try_get("id")?, row.try_get("namespace")?)))
            .transpose()?;
        if let Some((ref spec_id, ref spec_namespace)) = spec_owner {
            self.ensure_no_external_spec_upstream_refs_tx(&mut tx, spec_namespace, spec_id, id)
                .await?;
        }
        let proxy_scoped_plugin_rows: Vec<AnyRow> = sqlx::query(
            self.q("SELECT id, namespace FROM plugin_configs WHERE namespace = ? AND proxy_id = ?"),
        )
        .bind(namespace)
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        let proxy_scoped_plugins: Vec<(String, String)> = proxy_scoped_plugin_rows
            .iter()
            .map(|row| Ok::<_, anyhow::Error>((row.try_get("id")?, row.try_get("namespace")?)))
            .collect::<Result<_, _>>()?;

        let associated_proxy_group_plugins = self
            .associated_proxy_group_plugin_ids_tx(&mut tx, namespace, id)
            .await?;

        // Clean up junction table (defense in depth alongside ON DELETE CASCADE)
        sqlx::query(self.q("DELETE FROM proxy_plugins WHERE namespace = ? AND proxy_id = ?"))
            .bind(namespace)
            .bind(id)
            .execute(&mut *tx)
            .await?;

        let result = sqlx::query(self.q("DELETE FROM proxies WHERE id = ? AND namespace = ?"))
            .bind(id)
            .bind(namespace)
            .execute(&mut *tx)
            .await?;

        if result.rows_affected() == 0 {
            tx.rollback().await?;
            self.check_slow_query("delete_proxy", start);
            return Ok(false);
        }

        // Clean up proxy_group plugin configs that lost their last association
        self.cleanup_orphaned_proxy_group_plugins(
            &mut tx,
            namespace,
            &associated_proxy_group_plugins,
        )
        .await?;

        // If this was a spec-owned proxy, delete every upstream tagged with the
        // spec id, not only the proxy's current upstream_id. Direct admin CRUD
        // can drift the pointer away from the original spec-owned upstream.
        if let Some((ref spec_id, ref spec_namespace)) = spec_owner {
            let upstream_rows: Vec<AnyRow> = sqlx::query(
                self.q("SELECT id FROM upstreams WHERE api_spec_id = ? AND namespace = ?"),
            )
            .bind(spec_id)
            .bind(spec_namespace)
            .fetch_all(&mut *tx)
            .await?;
            let upstream_ids: Vec<String> = upstream_rows
                .iter()
                .map(|row| row.try_get("id"))
                .collect::<Result<_, _>>()?;
            sqlx::query(self.q("DELETE FROM upstreams WHERE api_spec_id = ? AND namespace = ?"))
                .bind(spec_id)
                .bind(spec_namespace)
                .execute(&mut *tx)
                .await?;
            for upstream_id in upstream_ids {
                self.record_config_change_tx(
                    &mut tx,
                    spec_namespace,
                    "upstream",
                    &upstream_id,
                    "delete",
                )
                .await?;
            }
        }

        // Generic proxy deletion owns ordinary orphan cleanup. A spec-owned
        // proxy can drift to a hand-owned upstream, though, and that resource
        // must survive deletion of the spec graph. Spec-owned upstreams were
        // already removed explicitly above.
        if spec_owner.is_none()
            && let Some(ref uid) = upstream_id
        {
            self.cleanup_orphaned_upstream_tx(&mut tx, namespace, uid, cleanup_orphaned_upstream)
                .await?;
        }

        self.validate_namespace_repair_delete_admission_tx(
            &mut tx,
            namespace,
            &prior_mtls_dns_conflicts,
        )
        .await?;
        self.record_config_change_tx(&mut tx, namespace, "proxy", id, "delete")
            .await?;
        // Compact once per touched namespace after every change row is
        // written, not once per plugin (issue #7209).
        let mut compact_namespaces: BTreeSet<String> = BTreeSet::new();
        compact_namespaces.insert(namespace.to_string());
        for (plugin_id, plugin_namespace) in proxy_scoped_plugins {
            self.record_config_change_tx(
                &mut tx,
                &plugin_namespace,
                "plugin_config",
                &plugin_id,
                "delete",
            )
            .await?;
            compact_namespaces.insert(plugin_namespace);
        }
        for compact_namespace in &compact_namespaces {
            self.compact_config_changes_tx(&mut tx, compact_namespace)
                .await?;
        }
        tx.commit().await?;

        self.check_slow_query("delete_proxy", start);
        Ok(true)
    }

    /// Ids of the proxy_group-scoped plugin configs `proxy_id` references.
    ///
    /// Read before a write that can remove associations, and hand the result to
    /// [`Self::cleanup_orphaned_proxy_group_plugins`] after it.
    async fn associated_proxy_group_plugin_ids_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<Vec<String>, anyhow::Error> {
        // Every selected row must decode. Silently dropping a row on try_get
        // failure would commit the parent mutation while retaining the orphan
        // and omitting its delete change record (issue #3221).
        sqlx::query(self.q("SELECT pc.id FROM proxy_plugins pp \
                 JOIN plugin_configs pc \
                     ON pc.namespace = pp.namespace AND pc.id = pp.plugin_config_id \
                 WHERE pp.namespace = ? AND pp.proxy_id = ? AND pc.scope = 'proxy_group' \
                 ORDER BY pc.id"))
        .bind(namespace)
        .bind(proxy_id)
        .fetch_all(&mut **tx)
        .await?
        .iter()
        .map(|row| {
            row.try_get::<String, _>("id").map_err(|e| {
                anyhow::Error::from(e).context(
                    "operation=cleanup_orphaned_proxy_group_plugins resource=plugin_configs column=id: failed to decode associated proxy_group plugin row",
                )
            })
        })
        .collect()
    }

    /// Delete the proxy_group-scoped plugin configs in `previously_associated`
    /// that have no remaining proxy association in the proxy_plugins junction
    /// table. Called within a transaction after a proxy or API-spec write that
    /// may have removed associations.
    ///
    /// Only configs the written proxy referenced are candidates. A config that
    /// no proxy has attached yet did not lose an association, so it survives.
    async fn cleanup_orphaned_proxy_group_plugins(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        previously_associated: &[String],
    ) -> Result<(), anyhow::Error> {
        for id in previously_associated {
            let deleted = sqlx::query(self.q("DELETE FROM plugin_configs \
                     WHERE id = ? AND namespace = ? AND scope = 'proxy_group' \
                     AND NOT EXISTS (SELECT 1 FROM proxy_plugins \
                         WHERE proxy_plugins.namespace = plugin_configs.namespace \
                         AND proxy_plugins.plugin_config_id = plugin_configs.id)"))
            .bind(id)
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
            if deleted.rows_affected() == 0 {
                continue;
            }
            info!(
                "Cascade-deleting orphaned proxy_group plugin config {}",
                crate::startup::sanitize_startup_scalar(id)
            );
            self.record_config_change_tx(tx, namespace, "plugin_config", id, "delete")
                .await?;
            self.compact_config_changes_tx(tx, namespace).await?;
        }

        Ok(())
    }

    async fn cleanup_orphaned_upstream_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        upstream_id: &str,
        cleanup_orphaned_upstream: bool,
    ) -> Result<(), anyhow::Error> {
        if !cleanup_orphaned_upstream {
            return Ok(());
        }
        let upstream_row: Option<AnyRow> = sqlx::query(
            self.q("SELECT api_spec_id FROM upstreams WHERE id = ? AND namespace = ? LIMIT 1"),
        )
        .bind(upstream_id)
        .bind(namespace)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(upstream_row) = upstream_row else {
            return Ok(());
        };
        let api_spec_id: Option<String> = upstream_row.try_get("api_spec_id")?;
        if api_spec_id.is_some() {
            return Ok(());
        }

        let ref_rows: Vec<AnyRow> = sqlx::query(
            self.q("SELECT id FROM proxies WHERE upstream_id = ? AND namespace = ? LIMIT 1"),
        )
        .bind(upstream_id)
        .bind(namespace)
        .fetch_all(&mut **tx)
        .await?;

        let dispatch_ref = if ref_rows.is_empty() {
            self.find_mesh_route_dispatch_upstream_ref_tx(tx, upstream_id, namespace)
                .await?
        } else {
            None
        };

        if ref_rows.is_empty() && dispatch_ref.is_none() {
            info!(
                "Cleaning up orphaned upstream {}",
                crate::startup::sanitize_startup_scalar(upstream_id)
            );
            sqlx::query(self.q("DELETE FROM upstreams WHERE id = ? AND namespace = ?"))
                .bind(upstream_id)
                .bind(namespace)
                .execute(&mut **tx)
                .await?;
            self.record_config_change_tx(tx, namespace, "upstream", upstream_id, "delete")
                .await?;
            self.compact_config_changes_tx(tx, namespace).await?;
        }

        Ok(())
    }

    pub async fn get_proxy(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<Proxy>, anyhow::Error> {
        let start = Instant::now();
        let proxy = self
            .load_proxy_with_associations(namespace, id, "get_proxy")
            .await?;
        if let Some(proxy) = proxy.as_ref() {
            self.reject_invalid_loaded_proxy_plugin_associations("get_proxy", proxy)
                .await?;
        }
        self.check_slow_query("get_proxy", start);
        Ok(proxy)
    }

    pub async fn get_proxy_for_write(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<Proxy>, anyhow::Error> {
        let start = Instant::now();
        let proxy = self
            .load_proxy_with_associations(namespace, id, "get_proxy_for_write")
            .await?;
        self.check_slow_query("get_proxy_for_write", start);
        Ok(proxy)
    }

    async fn load_proxy_with_associations(
        &self,
        namespace: &str,
        id: &str,
        operation: &str,
    ) -> Result<Option<Proxy>, anyhow::Error> {
        let pool = self.pool();
        self.load_proxy_with_associations_from_pool(namespace, id, operation, &pool)
            .await
    }

    async fn load_proxy_with_associations_from_pool(
        &self,
        namespace: &str,
        id: &str,
        operation: &str,
        pool: &AnyPool,
    ) -> Result<Option<Proxy>, anyhow::Error> {
        // Namespace predicate keeps ID-only admin reads tenant-scoped
        // (issue #2122): a caller can never see a same-id proxy that lives in
        // another namespace.
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT * FROM proxies WHERE id = ? AND namespace = ?"))
                .bind(id)
                .bind(namespace)
                .fetch_optional(pool)
                .await?;

        let row = match row {
            Some(r) => r,
            None => return Ok(None),
        };

        let proxy_ids = [id.to_string()];
        let mut plugins_by_proxy = self
            .load_proxy_plugin_associations_for_proxy_ids_from_pool(
                namespace, &proxy_ids, operation, pool,
            )
            .await?;
        let plugins = plugins_by_proxy.remove(id).unwrap_or_default();
        Self::ensure_no_unmatched_proxy_plugin_associations(operation, &plugins_by_proxy)?;

        let mut proxy = row_to_proxy(&row, id.to_string(), plugins)?;
        proxy.normalize_fields();
        Ok(Some(proxy))
    }

    async fn get_proxy_from_pool(
        &self,
        namespace: &str,
        id: &str,
        pool: &AnyPool,
    ) -> Result<Option<Proxy>, anyhow::Error> {
        let start = Instant::now();
        let proxy = self
            .load_proxy_with_associations_from_pool(namespace, id, "get_proxy", pool)
            .await?;
        if let Some(proxy) = proxy.as_ref() {
            self.reject_invalid_loaded_proxy_plugin_association_page(
                "get_proxy",
                namespace,
                std::slice::from_ref(proxy),
                pool,
            )
            .await?;
        }
        self.check_slow_query("get_proxy", start);
        Ok(proxy)
    }

    /// Check whether a proxy with the given ID exists in `namespace`.
    ///
    /// The `namespace` filter is required: admin-API callers must scope
    /// reference checks to the requesting tenant's namespace so that, for
    /// example, a `plugin_config.proxy_id` cannot point at a proxy that lives
    /// in a different namespace (such a config would never load at runtime
    /// because the polling path filters by namespace).
    pub async fn check_proxy_exists(
        &self,
        proxy_id: &str,
        namespace: &str,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT id FROM proxies WHERE id = ? AND namespace = ?"))
                .bind(proxy_id)
                .bind(namespace)
                .fetch_optional(&self.pool())
                .await?;
        self.check_slow_query("check_proxy_exists", start);
        Ok(row.is_some())
    }

    pub async fn create_consumer(&self, consumer: &Consumer) -> Result<(), anyhow::Error> {
        let start = Instant::now();
        let creds_json = serde_json::to_string(&consumer.credentials)?;
        let acl_groups_json = serde_json::to_string(&consumer.acl_groups)?;
        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, &consumer.namespace)
            .await?;
        sqlx::query(
            self.q("INSERT INTO consumers (labels, id, namespace, username, custom_id, credentials, acl_groups, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
        )
        .bind(serde_json::to_string(&consumer.labels)?)
        .bind(&consumer.id)
        .bind(&consumer.namespace)
        .bind(&consumer.username)
        .bind(&consumer.custom_id)
        .bind(&creds_json)
        .bind(&acl_groups_json)
        .bind(consumer.created_at.to_rfc3339())
        .bind(consumer.updated_at.to_rfc3339())
        .execute(&mut *tx)
        .await?;
        self.insert_consumer_credential_index_tx(&mut tx, std::slice::from_ref(consumer))
            .await?;
        // Identity rows ride the same transaction as the consumer INSERT: a
        // cross-field identity collision aborts the whole create via the
        // consumer_identity_index PK (mapped to HTTP 409 by the admin layer).
        self.insert_consumer_identity_index_tx(&mut tx, std::slice::from_ref(consumer))
            .await?;
        self.validate_mtls_dns_admission_tx(&mut tx, &consumer.namespace)
            .await?;
        self.record_config_change_tx(
            &mut tx,
            &consumer.namespace,
            "consumer",
            &consumer.id,
            "upsert",
        )
        .await?;
        self.compact_config_changes_tx(&mut tx, &consumer.namespace)
            .await?;
        tx.commit().await?;

        self.check_slow_query("create_consumer", start);
        Ok(())
    }

    async fn update_consumer_for_guard(
        &self,
        consumer: &Consumer,
        guard_owner: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let creds_json = serde_json::to_string(&consumer.credentials)?;
        let acl_groups_json = serde_json::to_string(&consumer.acl_groups)?;
        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_for_owner_tx(&mut tx, &consumer.namespace, guard_owner)
            .await?;
        // Existence read inside the transaction is the not-found authority —
        // not the UPDATE's rows_affected. MySQL without CLIENT_FOUND_ROWS
        // (sqlx's default) counts *changed* rows, so an update writing
        // identical values would falsely report 0 for an existing row.
        // FOR UPDATE locks the row against a concurrent delete until commit.
        let exists_sql = if self.db_type == "sqlite" {
            self.q("SELECT id, username FROM consumers WHERE id = ? AND namespace = ?")
        } else {
            self.q("SELECT id, username FROM consumers WHERE id = ? AND namespace = ? FOR UPDATE")
        };
        let existing: Option<AnyRow> = sqlx::query(&exists_sql)
            .bind(&consumer.id)
            .bind(&consumer.namespace)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(existing) = existing else {
            tx.rollback().await?;
            self.check_slow_query("update_consumer", start);
            return Ok(false);
        };
        // A rename detaches every byte-for-byte `access_control` entry naming
        // the old username, so it is refused while one does (the delete guard's
        // sibling; see `access_control::config_names_consumer_username`).
        let previous_username: String = existing.try_get("username")?;
        if previous_username != consumer.username
            && let Some(plugin) = self
                .find_access_control_consumer_ref_tx(
                    &mut tx,
                    &consumer.namespace,
                    &previous_username,
                    crate::plugins::access_control::config_names_consumer_username,
                )
                .await?
        {
            tx.rollback().await?;
            anyhow::bail!(
                "Consumer {:?} is referenced by access_control plugin_config {:?} and cannot be \
                 renamed",
                consumer.id,
                plugin.id
            );
        }
        self.delete_consumer_credential_index_tx(&mut tx, &consumer.namespace, &consumer.id)
            .await?;
        self.delete_consumer_identity_index_tx(&mut tx, &consumer.namespace, &consumer.id)
            .await?;
        sqlx::query(self.q(
            "UPDATE consumers SET labels=?, username=?, custom_id=?, credentials=?, acl_groups=?, updated_at=? WHERE id=? AND namespace=?",
        ))
        .bind(serde_json::to_string(&consumer.labels)?)
        .bind(&consumer.username)
        .bind(&consumer.custom_id)
        .bind(&creds_json)
        .bind(&acl_groups_json)
        .bind(consumer.updated_at.to_rfc3339())
        .bind(&consumer.id)
        .bind(&consumer.namespace)
        .execute(&mut *tx)
        .await?;
        self.insert_consumer_credential_index_tx(&mut tx, std::slice::from_ref(consumer))
            .await?;
        self.insert_consumer_identity_index_tx(&mut tx, std::slice::from_ref(consumer))
            .await?;
        self.validate_mtls_dns_admission_tx(&mut tx, &consumer.namespace)
            .await?;
        self.record_config_change_tx(
            &mut tx,
            &consumer.namespace,
            "consumer",
            &consumer.id,
            "upsert",
        )
        .await?;
        self.compact_config_changes_tx(&mut tx, &consumer.namespace)
            .await?;
        tx.commit().await?;

        self.check_slow_query("update_consumer", start);
        Ok(true)
    }

    pub async fn delete_consumer(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, namespace).await?;
        let prior_mtls_dns_conflicts = self
            .mtls_dns_identity_conflicts_tx(&mut tx, namespace)
            .await?;
        // Scope the existence check to the caller's namespace (issue #2122):
        // consumer ids are only unique per namespace.
        let existing: Option<AnyRow> = sqlx::query(
            self.q("SELECT id, username FROM consumers WHERE id = ? AND namespace = ?"),
        )
        .bind(id)
        .bind(namespace)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(existing) = existing else {
            tx.rollback().await?;
            self.check_slow_query("delete_consumer", start);
            return Ok(false);
        };
        let username: String = existing.try_get("username")?;
        if let Some(plugin) = self
            .find_access_control_consumer_ref_tx(
                &mut tx,
                namespace,
                &username,
                access_control_plugin_allows_consumer,
            )
            .await?
        {
            tx.rollback().await?;
            anyhow::bail!(
                "Consumer {:?} is referenced by access_control plugin_config {:?} and cannot be \
                 deleted",
                id,
                plugin.id
            );
        }
        // The FK cascade on both index tables covers these deletes; keep them
        // explicit for defense in depth (mirrors delete_all_resources).
        self.delete_consumer_credential_index_tx(&mut tx, namespace, id)
            .await?;
        self.delete_consumer_identity_index_tx(&mut tx, namespace, id)
            .await?;
        let result = sqlx::query(self.q("DELETE FROM consumers WHERE id = ? AND namespace = ?"))
            .bind(id)
            .bind(namespace)
            .execute(&mut *tx)
            .await?;
        self.validate_mtls_dns_repair_delete_tx(&mut tx, namespace, &prior_mtls_dns_conflicts)
            .await?;
        self.record_config_change_tx(&mut tx, namespace, "consumer", id, "delete")
            .await?;
        self.compact_config_changes_tx(&mut tx, namespace).await?;
        tx.commit().await?;
        self.check_slow_query("delete_consumer", start);
        Ok(result.rows_affected() > 0)
    }

    pub async fn get_consumer(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<Consumer>, anyhow::Error> {
        let start = Instant::now();
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT * FROM consumers WHERE id = ? AND namespace = ?"))
                .bind(id)
                .bind(namespace)
                .fetch_optional(&self.pool())
                .await?;

        let result = match row {
            Some(r) => {
                let mut consumer = row_to_consumer(&r)?;
                consumer.normalize_fields();
                Ok(Some(consumer))
            }
            None => Ok(None),
        };
        self.check_slow_query("get_consumer", start);
        result
    }

    /// Reconcile the `proxy_plugins` junction for a proxy-scoped plugin config
    /// write, inside the caller's transaction (issue #4611).
    ///
    /// `scope: "proxy"` + `proxy_id` is the operator's *attachment* intent, but
    /// the runtime only applies a plugin config the target proxy lists in its
    /// association array (`docs/plugins.md`). Writing only `plugin_configs`
    /// therefore committed a config that `GET /proxies/{id}` reported as
    /// unattached and that the proxy never applied, while the write surface
    /// answered `201`/`200`. Both sides now move together.
    ///
    /// Reconciliation is validity-driven, so it also repairs a scope/`proxy_id`
    /// move:
    /// - `proxy` — the only valid association is `proxy_id`; every other
    ///   association is invalid config (`GatewayConfig::validate` rejects a
    ///   proxy referencing a config targeted at a different proxy) and is
    ///   removed.
    /// - `global` — a global config must not be associated with any proxy, so
    ///   every association is removed.
    /// - `proxy_group` — associations are operator-managed via `proxy.plugins`
    ///   and any proxy may reference the config, so existing rows are left
    ///   alone. Stripping them would detach the config from proxies that still
    ///   list it.
    ///
    /// Returns the proxies whose association set actually changed, so the
    /// caller can bump `updated_at` and record their `config_changes` rows.
    async fn sync_proxy_scoped_plugin_association_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        plugin_config_id: &str,
        scope: &PluginScope,
        proxy_id: Option<&str>,
    ) -> Result<Vec<String>, anyhow::Error> {
        if *scope == PluginScope::ProxyGroup {
            return Ok(Vec::new());
        }
        let desired = match scope {
            PluginScope::Proxy => proxy_id,
            _ => None,
        };

        // Every association row must decode before destructive mutation: a
        // silently dropped row would leave an invalid association behind while
        // the write reported success (same contract as `delete_plugin_config`).
        let existing_rows: Vec<AnyRow> =
            sqlx::query(self.q(
                "SELECT proxy_id FROM proxy_plugins WHERE namespace = ? AND plugin_config_id = ?",
            ))
            .bind(namespace)
            .bind(plugin_config_id)
            .fetch_all(&mut **tx)
            .await?;
        let attached: Vec<String> = existing_rows
            .iter()
            .map(|row| {
                row.try_get::<String, _>("proxy_id").map_err(|e| {
                    anyhow::Error::from(e).context(
                        "operation=sync_proxy_scoped_plugin_association resource=proxy_plugins column=proxy_id: failed to decode association row required for proxy attachment",
                    )
                })
            })
            .collect::<Result<_, _>>()?;

        let mut touched: Vec<String> = Vec::new();
        let detach_sql = self.q("DELETE FROM proxy_plugins \
             WHERE namespace = ? AND proxy_id = ? AND plugin_config_id = ?");
        for current in &attached {
            if desired == Some(current.as_str()) {
                continue;
            }
            sqlx::query(&detach_sql)
                .bind(namespace)
                .bind(current)
                .bind(plugin_config_id)
                .execute(&mut **tx)
                .await?;
            touched.push(current.clone());
        }

        if let Some(desired) = desired
            && !attached.iter().any(|current| current.as_str() == desired)
        {
            sqlx::query(self.q(
                "INSERT INTO proxy_plugins (namespace, proxy_id, plugin_config_id) \
                 VALUES (?, ?, ?)",
            ))
            .bind(namespace)
            .bind(desired)
            .bind(plugin_config_id)
            .execute(&mut **tx)
            .await?;
            touched.push(desired.to_string());
        }

        if !touched.is_empty() {
            // Advance `updated_at` so the incremental poller / CP broadcast
            // publishes the proxy whose plugin set just changed.
            let touch_ts = crate::time_compat::UtcTimestamp::now().to_rfc3339();
            let touch_sql =
                self.q("UPDATE proxies SET updated_at = ? WHERE id = ? AND namespace = ?");
            for proxy in &touched {
                sqlx::query(&touch_sql)
                    .bind(&touch_ts)
                    .bind(proxy)
                    .bind(namespace)
                    .execute(&mut **tx)
                    .await?;
            }
        }

        Ok(touched)
    }

    pub async fn create_plugin_config(&self, pc: &PluginConfig) -> Result<(), anyhow::Error> {
        let start = Instant::now();
        let config_json = serde_json::to_string(&pc.config)?;
        let scope_str = match pc.scope {
            PluginScope::Proxy => "proxy",
            PluginScope::ProxyGroup => "proxy_group",
            PluginScope::Global => "global",
        };
        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, &pc.namespace)
            .await?;
        sqlx::query(
            self.q("INSERT INTO plugin_configs (labels, id, namespace, plugin_name, config, scope, proxy_id, enabled, priority_override, trigger_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        )
        .bind(serde_json::to_string(&pc.labels)?)
        .bind(&pc.id)
        .bind(&pc.namespace)
        .bind(&pc.plugin_name)
        .bind(&config_json)
        .bind(scope_str)
        .bind(&pc.proxy_id)
        .bind(if pc.enabled { 1i32 } else { 0 })
        .bind(pc.priority_override.map(|v| v as i32))
        .bind(plugin_config_trigger_json(pc)?)
        .bind(pc.created_at.to_rfc3339())
        .bind(pc.updated_at.to_rfc3339())
        .execute(&mut *tx)
        .await?;
        self.record_config_change_tx(&mut tx, &pc.namespace, "plugin_config", &pc.id, "upsert")
            .await?;
        // Attach/re-home/detach the proxy association in the same transaction
        // so a committed proxy-scoped write is actually applied (issue #4611).
        let touched_proxies = self
            .sync_proxy_scoped_plugin_association_tx(
                &mut tx,
                &pc.namespace,
                &pc.id,
                &pc.scope,
                pc.proxy_id.as_deref(),
            )
            .await?;
        for proxy_id in &touched_proxies {
            self.record_config_change_tx(&mut tx, &pc.namespace, "proxy", proxy_id, "upsert")
                .await?;
        }
        if pc.scope == PluginScope::Proxy
            && let Some(proxy_id) = pc.proxy_id.as_deref()
            && !touched_proxies
                .iter()
                .any(|touched| touched.as_str() == proxy_id)
        {
            self.record_config_change_tx(&mut tx, &pc.namespace, "proxy", proxy_id, "upsert")
                .await?;
        }
        self.validate_namespace_admission_tx(&mut tx, &pc.namespace)
            .await?;
        self.compact_config_changes_tx(&mut tx, &pc.namespace)
            .await?;
        tx.commit().await?;

        self.check_slow_query("create_plugin_config", start);
        Ok(())
    }

    pub async fn update_plugin_config(&self, pc: &PluginConfig) -> Result<bool, anyhow::Error> {
        self.update_plugin_config_inner(pc, None).await
    }

    async fn update_plugin_config_inner(
        &self,
        pc: &PluginConfig,
        expected: Option<&BTreeSet<String>>,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let config_json = serde_json::to_string(&pc.config)?;
        let scope_str = match pc.scope {
            PluginScope::Proxy => "proxy",
            PluginScope::ProxyGroup => "proxy_group",
            PluginScope::Global => "global",
        };
        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, &pc.namespace)
            .await?;
        // Existence read inside the transaction is the not-found authority —
        // not the UPDATE's rows_affected. MySQL without CLIENT_FOUND_ROWS
        // (sqlx's default) counts *changed* rows, so an update writing
        // identical values would falsely report 0 for an existing row.
        // FOR UPDATE locks the row against a concurrent delete until commit.
        let exists_sql = if self.db_type == "sqlite" {
            self.q("SELECT id FROM plugin_configs WHERE id = ? AND namespace = ?")
        } else {
            self.q("SELECT id FROM plugin_configs WHERE id = ? AND namespace = ? FOR UPDATE")
        };
        let existing: Option<AnyRow> = sqlx::query(&exists_sql)
            .bind(&pc.id)
            .bind(&pc.namespace)
            .fetch_optional(&mut *tx)
            .await?;
        if existing.is_none() {
            tx.rollback().await?;
            self.check_slow_query("update_plugin_config", start);
            return Ok(false);
        }
        if let Some(expected) = expected {
            let current: Vec<String> = sqlx::query_scalar(self.q(
                "SELECT proxy_id FROM proxy_plugins WHERE namespace = ? AND plugin_config_id = ?",
            ))
            .bind(&pc.namespace)
            .bind(&pc.id)
            .fetch_all(&mut *tx)
            .await?;
            let kept = if pc.scope == PluginScope::Proxy {
                pc.proxy_id.as_deref()
            } else {
                None
            };
            PluginAssociationPreconditionFailed::check(
                &pc.id,
                &current.into_iter().collect(),
                expected,
                kept,
            )?;
        }
        sqlx::query(
            self.q("UPDATE plugin_configs SET labels=?, plugin_name=?, config=?, scope=?, proxy_id=?, enabled=?, priority_override=?, trigger_json=?, updated_at=? WHERE id=? AND namespace=?")
        )
        .bind(serde_json::to_string(&pc.labels)?)
        .bind(&pc.plugin_name)
        .bind(&config_json)
        .bind(scope_str)
        .bind(&pc.proxy_id)
        .bind(if pc.enabled { 1i32 } else { 0 })
        .bind(pc.priority_override.map(|v| v as i32))
        .bind(plugin_config_trigger_json(pc)?)
        .bind(pc.updated_at.to_rfc3339())
        .bind(&pc.id)
        .bind(&pc.namespace)
        .execute(&mut *tx)
        .await?;
        self.record_config_change_tx(&mut tx, &pc.namespace, "plugin_config", &pc.id, "upsert")
            .await?;
        // Attach/re-home/detach the proxy association in the same transaction
        // so a committed proxy-scoped write is actually applied (issue #4611).
        let touched_proxies = self
            .sync_proxy_scoped_plugin_association_tx(
                &mut tx,
                &pc.namespace,
                &pc.id,
                &pc.scope,
                pc.proxy_id.as_deref(),
            )
            .await?;
        for proxy_id in &touched_proxies {
            self.record_config_change_tx(&mut tx, &pc.namespace, "proxy", proxy_id, "upsert")
                .await?;
        }
        if pc.scope == PluginScope::Proxy
            && let Some(proxy_id) = pc.proxy_id.as_deref()
            && !touched_proxies
                .iter()
                .any(|touched| touched.as_str() == proxy_id)
        {
            self.record_config_change_tx(&mut tx, &pc.namespace, "proxy", proxy_id, "upsert")
                .await?;
        }
        self.validate_namespace_admission_tx(&mut tx, &pc.namespace)
            .await?;
        self.compact_config_changes_tx(&mut tx, &pc.namespace)
            .await?;
        tx.commit().await?;

        self.check_slow_query("update_plugin_config", start);
        Ok(true)
    }

    pub async fn delete_plugin_config(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<bool, anyhow::Error> {
        self.delete_plugin_config_inner(namespace, id, None).await
    }

    async fn delete_plugin_config_inner(
        &self,
        namespace: &str,
        id: &str,
        expected: Option<&BTreeSet<String>>,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, namespace).await?;
        let prior_mtls_dns_conflicts = self
            .mtls_dns_identity_conflicts_tx(&mut tx, namespace)
            .await?;
        // Scope the existence check to the caller's namespace (issue #2122) so
        // a tenant cannot delete a same-id plugin config in another namespace.
        let existing: Option<AnyRow> =
            sqlx::query(self.q("SELECT id FROM plugin_configs WHERE id = ? AND namespace = ?"))
                .bind(id)
                .bind(namespace)
                .fetch_optional(&mut *tx)
                .await?;
        if existing.is_none() {
            tx.rollback().await?;
            self.check_slow_query("delete_plugin_config", start);
            return Ok(false);
        }

        // Every association row required for proxy invalidation must decode
        // before destructive mutation. Silently dropping a row on try_get
        // failure would delete the plugin while omitting proxies.updated_at
        // bumps and proxy config_change upserts (issue #3209).
        let affected_proxy_rows: Vec<AnyRow> =
            sqlx::query(self.q(
                "SELECT proxy_id FROM proxy_plugins WHERE namespace = ? AND plugin_config_id = ?",
            ))
            .bind(namespace)
            .bind(id)
            .fetch_all(&mut *tx)
            .await?;
        let affected_proxy_ids: Vec<String> = affected_proxy_rows
            .iter()
            .map(|row| {
                row.try_get::<String, _>("proxy_id").map_err(|e| {
                    anyhow::Error::from(e).context(
                        "operation=delete_plugin_config resource=proxy_plugins column=proxy_id: failed to decode association row required for proxy invalidation",
                    )
                })
            })
            .collect::<Result<_, _>>()?;

        if let Some(expected) = expected {
            PluginAssociationPreconditionFailed::check(
                id,
                &affected_proxy_ids.iter().cloned().collect(),
                expected,
                None,
            )?;
        }

        // Clean up junction table (defense in depth alongside ON DELETE CASCADE).
        // The namespace predicate is what keeps a plugin-config delete in one
        // tenant from unbinding a same-id plugin config in another (issue
        // #4627).
        sqlx::query(
            self.q("DELETE FROM proxy_plugins WHERE namespace = ? AND plugin_config_id = ?"),
        )
        .bind(namespace)
        .bind(id)
        .execute(&mut *tx)
        .await?;

        if !affected_proxy_ids.is_empty() {
            let updated_at = crate::time_compat::UtcTimestamp::now().to_rfc3339();
            let sql = self.q("UPDATE proxies SET updated_at = ? WHERE id = ? AND namespace = ?");
            for proxy_id in &affected_proxy_ids {
                sqlx::query(&sql)
                    .bind(&updated_at)
                    .bind(proxy_id)
                    .bind(namespace)
                    .execute(&mut *tx)
                    .await?;
            }
        }

        let result =
            sqlx::query(self.q("DELETE FROM plugin_configs WHERE id = ? AND namespace = ?"))
                .bind(id)
                .bind(namespace)
                .execute(&mut *tx)
                .await?;
        self.validate_namespace_repair_delete_admission_tx(
            &mut tx,
            namespace,
            &prior_mtls_dns_conflicts,
        )
        .await?;
        self.record_config_change_tx(&mut tx, namespace, "plugin_config", id, "delete")
            .await?;
        for proxy_id in affected_proxy_ids {
            self.record_config_change_tx(&mut tx, namespace, "proxy", &proxy_id, "upsert")
                .await?;
        }
        self.compact_config_changes_tx(&mut tx, namespace).await?;

        tx.commit().await?;

        self.check_slow_query("delete_plugin_config", start);
        Ok(result.rows_affected() > 0)
    }

    pub async fn get_plugin_config(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<PluginConfig>, anyhow::Error> {
        let start = Instant::now();
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT * FROM plugin_configs WHERE id = ? AND namespace = ?"))
                .bind(id)
                .bind(namespace)
                .fetch_optional(&self.pool())
                .await?;

        let result = match row {
            Some(r) => {
                let mut plugin_config = row_to_plugin_config(&r)?;
                plugin_config.normalize_fields();
                Ok(Some(plugin_config))
            }
            None => Ok(None),
        };
        self.check_slow_query("get_plugin_config", start);
        result
    }

    /// [`Self::get_plugin_config`] for a set of ids, on the same primary pool.
    pub async fn get_plugin_configs_by_ids(
        &self,
        namespace: &str,
        ids: &[String],
    ) -> Result<Vec<PluginConfig>, anyhow::Error> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.pool().acquire().await?;
        self.load_plugin_configs_by_ids(&mut conn, namespace, ids)
            .await
    }

    // ---- Upstream CRUD ----

    async fn load_upstreams_tx(
        &self,
        namespace: &str,
        purpose: FullLoadPurpose,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<Vec<Upstream>, anyhow::Error> {
        let start = Instant::now();
        let mut upstreams = Vec::new();
        let mut last_id: Option<String> = None;
        let repaired_id = undecodable_target_id("upstream", namespace);

        loop {
            let sql = if last_id.is_some() {
                "SELECT * FROM upstreams WHERE namespace = ? AND id > ? ORDER BY id LIMIT ?"
            } else {
                "SELECT * FROM upstreams WHERE namespace = ? ORDER BY id LIMIT ?"
            };
            let query_sql = self.q(sql);
            let mut query = sqlx::query(&query_sql).bind(namespace);
            if let Some(last_id) = last_id.as_deref() {
                query = query.bind(last_id);
            }
            let rows: Vec<AnyRow> = query
                .bind(self.full_load_page_size)
                .fetch_all(&mut **tx)
                .await
                .map_err(|error| purpose.map_query_error("upstream", error.into()))?;
            let fetched = rows.len();
            for row in rows {
                let id: String = row.try_get("id").map_err(|error| {
                    purpose.map_row_error("upstream", None, anyhow::Error::new(error))
                })?;
                if repaired_id.as_ref() == Some(&id) {
                    last_id = Some(id);
                    continue;
                }
                upstreams.push(
                    row_to_upstream(&row).map_err(|error| {
                        purpose.map_row_error("upstream", Some(id.clone()), error)
                    })?,
                );
                last_id = Some(id);
            }
            if (fetched as i64) < self.full_load_page_size {
                break;
            }
        }

        self.check_slow_query("load_upstreams", start);
        Ok(upstreams)
    }

    // ---- Admin list filters (`q`, `ids`) and collection revisions ----

    /// SQL expression that folds ASCII `A`-`Z` in `column` to lowercase and
    /// leaves every other character untouched, identically on all three SQL
    /// dialects (see [`crate::config::list_query`]).
    ///
    /// SQLite's built-in `lower()` is ASCII-only by definition. PostgreSQL's
    /// `lower()` and MySQL's `LOWER()` follow the collation's Unicode case
    /// mapping, so those dialects use 26 nested `REPLACE` calls, which match
    /// case-sensitively on both. MySQL additionally converts to `utf8mb4` and
    /// forces the binary `utf8mb4_0900_bin` collation so a column with a `_ci`
    /// / `_ai` default collation (`proxies.hosts`) cannot fold or strip
    /// accents inside `LIKE`.
    fn ascii_fold_sql(&self, column: &str) -> String {
        if self.db_type == "sqlite" {
            return format!("LOWER({column})");
        }
        let mut expr = if self.db_type == "mysql" {
            format!("CONVERT({column} USING utf8mb4)")
        } else {
            column.to_string()
        };
        for upper in b'A'..=b'Z' {
            let upper = char::from(upper);
            let lower = upper.to_ascii_lowercase();
            let mut next = String::with_capacity(expr.len() + 24);
            next.push_str("REPLACE(");
            next.push_str(&expr);
            next.push_str(", '");
            next.push(upper);
            next.push_str("', '");
            next.push(lower);
            next.push_str("')");
            expr = next;
        }
        if self.db_type == "mysql" {
            format!("({expr}) COLLATE utf8mb4_0900_bin")
        } else {
            expr
        }
    }

    /// `WHERE` clause (starting with the namespace predicate) and the text
    /// binds that follow the namespace bind, for an admin list filter.
    fn admin_list_where(
        &self,
        filter: &ResourceListFilter,
        search_fields: &[&str],
        hosts_field: Option<&str>,
    ) -> (String, Vec<String>) {
        let mut where_clause = String::from("namespace = ?");
        let mut binds = Vec::new();
        if let Some(term) = &filter.search {
            // `ESCAPE '!'` is `list_query::SQL_LIKE_ESCAPE`, the character
            // `sql_like_pattern` escapes with.
            let pattern = term.sql_like_pattern();
            let mut alternatives = Vec::new();
            for field in search_fields {
                let matcher = format!("{} LIKE ? ESCAPE '!'", self.ascii_fold_sql(field));
                if filter.exclude_at_sign_names
                    && list_query::VIEWER_AT_SIGN_GUARDED_FIELDS.contains(field)
                {
                    alternatives.push(format!("({field} NOT LIKE '%@%' AND {matcher})"));
                } else {
                    alternatives.push(matcher);
                }
                binds.push(pattern.clone());
            }
            if let Some(hosts_field) = hosts_field
                && term.can_match_host_list()
            {
                let matcher = format!("{} LIKE ? ESCAPE '!'", self.ascii_fold_sql(hosts_field));
                if filter.exclude_at_sign_names {
                    alternatives.push(format!("({hosts_field} NOT LIKE '%@%' AND {matcher})"));
                } else {
                    alternatives.push(matcher);
                }
                binds.push(pattern.clone());
            }
            where_clause.push_str(" AND (");
            where_clause.push_str(&alternatives.join(" OR "));
            where_clause.push(')');
        }
        if let Some(ids) = &filter.ids {
            if ids.is_empty() {
                where_clause.push_str(" AND 1 = 0");
            } else {
                let placeholders = vec!["?"; ids.len()].join(", ");
                where_clause.push_str(&format!(" AND id IN ({placeholders})"));
                binds.extend(ids.iter().cloned());
            }
        }
        (where_clause, binds)
    }

    /// `COUNT(*)` of an admin list query built by [`Self::admin_list_where`].
    async fn admin_list_count(
        &self,
        pool: &AnyPool,
        table: &'static str,
        where_clause: &str,
        namespace: &str,
        binds: &[String],
    ) -> Result<i64, anyhow::Error> {
        let sql = self.q(&format!(
            "SELECT COUNT(*) AS cnt FROM {table} WHERE {where_clause}"
        ));
        let mut query = sqlx::query(&sql).bind(namespace);
        for bind in binds {
            query = query.bind(bind.as_str());
        }
        let row = query.fetch_one(pool).await?;
        Ok(row.try_get("cnt")?)
    }

    /// One id-ordered page of an admin list query built by
    /// [`Self::admin_list_where`].
    #[allow(clippy::too_many_arguments)]
    async fn admin_list_rows(
        &self,
        pool: &AnyPool,
        table: &'static str,
        where_clause: &str,
        namespace: &str,
        binds: &[String],
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AnyRow>, anyhow::Error> {
        let order_by = if self.db_type == "postgres" {
            r#"id COLLATE "C""#
        } else {
            // SQLite uses BINARY collation by default and MySQL's `(namespace, id)`
            // key columns already use `utf8mb4_0900_bin`, so plain `ORDER BY id`
            // preserves bytewise order without defeating index-ordered pagination.
            "id"
        };
        let sql = self.q(&format!(
            "SELECT * FROM {table} WHERE {where_clause} ORDER BY {order_by} LIMIT ? OFFSET ?"
        ));
        let mut query = sqlx::query(&sql).bind(namespace);
        for bind in binds {
            query = query.bind(bind.as_str());
        }
        Ok(query.bind(limit).bind(offset).fetch_all(pool).await?)
    }

    /// Plugin configs that can apply to a proxy: every `global` config in the
    /// namespace plus the configs the proxy's association list names.
    pub async fn list_plugin_config_candidates_for_proxy(
        &self,
        namespace: &str,
        attached_ids: &[String],
    ) -> Result<Vec<PluginConfig>, anyhow::Error> {
        let admin_read = self.admin_read_pool();
        let source = admin_read.source;
        match self
            .list_plugin_config_candidates_from_pool(namespace, attached_ids, &admin_read.pool)
            .await
        {
            Ok(result) => Ok(result),
            Err(error)
                if source == AdminReadSource::ReadReplica
                    && should_fallback_read_replica_error(&error) =>
            {
                self.mark_read_replica_unavailable("list_plugin_config_candidates", &error);
                warn!(
                    "Read replica admin query failed; retrying list_plugin_config_candidates against primary"
                );
                let primary_pool = self.pool();
                self.list_plugin_config_candidates_from_pool(namespace, attached_ids, &primary_pool)
                    .await
            }
            Err(error) => Err(error),
        }
    }

    async fn list_plugin_config_candidates_from_pool(
        &self,
        namespace: &str,
        attached_ids: &[String],
        pool: &AnyPool,
    ) -> Result<Vec<PluginConfig>, anyhow::Error> {
        /// Bounded bind count per `IN (...)` query (SQLite's historical
        /// variable limit is 999).
        const CANDIDATE_ID_CHUNK: usize = 500;
        let start = Instant::now();
        let mut configs = Vec::new();
        let rows: Vec<AnyRow> = sqlx::query(
            self.q("SELECT * FROM plugin_configs WHERE namespace = ? AND scope = 'global'"),
        )
        .bind(namespace)
        .fetch_all(pool)
        .await?;
        for row in rows {
            configs.push(row_to_plugin_config(&row)?);
        }
        let mut unique_ids: Vec<&str> = attached_ids.iter().map(String::as_str).collect();
        unique_ids.sort_unstable();
        unique_ids.dedup();
        for chunk in unique_ids.chunks(CANDIDATE_ID_CHUNK) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let sql = self.q(&format!(
                "SELECT * FROM plugin_configs WHERE namespace = ? AND scope <> 'global' \
                 AND id IN ({placeholders})"
            ));
            let mut query = sqlx::query(&sql).bind(namespace);
            for id in chunk {
                query = query.bind(*id);
            }
            for row in query.fetch_all(pool).await? {
                configs.push(row_to_plugin_config(&row)?);
            }
        }
        self.check_slow_query("list_plugin_config_candidates", start);
        Ok(configs)
    }

    /// Collection revision for `resource_types` in `namespace` (see
    /// [`list_query::collection_revision_from_sequences`]), read from the
    /// admin read source with the usual replica-to-primary fallback.
    pub async fn config_collection_revision(
        &self,
        namespace: &str,
        resource_types: &[&str],
    ) -> Result<u64, anyhow::Error> {
        let admin_read = self.admin_read_pool();
        let source = admin_read.source;
        match self
            .config_collection_revision_from_pool(namespace, resource_types, &admin_read.pool)
            .await
        {
            Ok(result) => Ok(result),
            Err(error)
                if source == AdminReadSource::ReadReplica
                    && should_fallback_read_replica_error(&error) =>
            {
                self.mark_read_replica_unavailable("config_collection_revision", &error);
                warn!(
                    "Read replica admin query failed; retrying config_collection_revision against primary"
                );
                let primary_pool = self.pool();
                self.config_collection_revision_from_pool(namespace, resource_types, &primary_pool)
                    .await
            }
            Err(error) => Err(error),
        }
    }

    async fn config_collection_revision_from_pool(
        &self,
        namespace: &str,
        resource_types: &[&str],
        pool: &AnyPool,
    ) -> Result<u64, anyhow::Error> {
        let mut newest: Option<i64> = None;
        if !resource_types.is_empty() {
            let sql = self.q(&newest_config_changes_sql(resource_types.len()));
            let mut query = sqlx::query(&sql);
            for resource_type in resource_types {
                query = query.bind(namespace).bind(*resource_type);
            }
            for row in query.fetch_all(pool).await? {
                newest = newest.max(Some(row.try_get::<i64, _>("sequence")?));
            }
        }
        let oldest = if newest.is_some() {
            None
        } else {
            sqlx::query(
                self.q("SELECT sequence FROM config_changes WHERE namespace = ? \
                 ORDER BY sequence ASC LIMIT 1"),
            )
            .bind(namespace)
            .fetch_optional(pool)
            .await?
            .map(|row| row.try_get::<i64, _>("sequence"))
            .transpose()?
        };
        let to_u64 = |value: i64| {
            u64::try_from(value)
                .map_err(|_| anyhow::anyhow!("config change sequence is out of range"))
        };
        Ok(list_query::collection_revision_from_sequences(
            newest.map(to_u64).transpose()?,
            oldest.map(to_u64).transpose()?,
        ))
    }

    /// Execute a revision-bracketed admin list or `applies_to_proxy` read on
    /// one consistent pool per attempt. If a read replica fails mid-bracket,
    /// the entire `(before, read, after)` bracket restarts on the primary pool
    /// so revision and payload never come from different servers.
    async fn revisioned_admin_read<T, F, Fut>(
        &self,
        operation: &'static str,
        namespace: &str,
        resource_types: &[&str],
        if_revision: Option<&str>,
        read: F,
    ) -> Result<crate::config::db_backend::RevisionedListRead<T>, anyhow::Error>
    where
        F: Fn(AnyPool) -> Fut,
        Fut: std::future::Future<Output = Result<T, anyhow::Error>>,
    {
        for _ in 0..crate::config::db_backend::LIST_REVISION_READ_ATTEMPTS {
            let admin_read = self.admin_read_pool();
            let source = admin_read.source;
            let attempt = async {
                let before = self
                    .config_collection_revision_from_pool(
                        namespace,
                        resource_types,
                        &admin_read.pool,
                    )
                    .await?;
                if let Some(expected) = if_revision
                    && expected != crate::config::db_backend::store_revision_token(before)
                {
                    return Ok(Some(
                        crate::config::db_backend::RevisionedListRead::Mismatch { current: before },
                    ));
                }
                let value = read(admin_read.pool.clone()).await?;
                let after = self
                    .config_collection_revision_from_pool(
                        namespace,
                        resource_types,
                        &admin_read.pool,
                    )
                    .await?;
                if before == after {
                    Ok(Some(crate::config::db_backend::RevisionedListRead::Read {
                        value,
                        revision: before,
                    }))
                } else {
                    Ok(None)
                }
            }
            .await;

            match attempt {
                Ok(Some(done)) => return Ok(done),
                Ok(None) => continue,
                Err(error)
                    if source == AdminReadSource::ReadReplica
                        && should_fallback_read_replica_error(&error) =>
                {
                    self.mark_read_replica_unavailable(operation, &error);
                    warn!("Read replica admin query failed; retrying {operation} against primary");
                    let primary_pool = self.pool();
                    let before = self
                        .config_collection_revision_from_pool(
                            namespace,
                            resource_types,
                            &primary_pool,
                        )
                        .await?;
                    if let Some(expected) = if_revision
                        && expected != crate::config::db_backend::store_revision_token(before)
                    {
                        return Ok(crate::config::db_backend::RevisionedListRead::Mismatch {
                            current: before,
                        });
                    }
                    let value = read(primary_pool.clone()).await?;
                    let after = self
                        .config_collection_revision_from_pool(
                            namespace,
                            resource_types,
                            &primary_pool,
                        )
                        .await?;
                    if before == after {
                        info!("Admin read fallback to primary succeeded for {operation}");
                        return Ok(crate::config::db_backend::RevisionedListRead::Read {
                            value,
                            revision: before,
                        });
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(crate::config::db_backend::RevisionedListRead::Unstable)
    }

    pub async fn list_proxies_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<crate::config::db_backend::RevisionedListRead<PaginatedResult<Proxy>>, anyhow::Error>
    {
        let resource_types = [list_query::PROXY_RESOURCE_TYPE];
        self.revisioned_admin_read(
            "list_proxies_revisioned",
            namespace,
            &resource_types,
            if_revision,
            |pool| async move {
                self.list_proxies_paginated_from_admin_read(namespace, filter, limit, offset, &pool)
                    .await
            },
        )
        .await
    }

    pub async fn list_consumers_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<
        crate::config::db_backend::RevisionedListRead<PaginatedResult<Consumer>>,
        anyhow::Error,
    > {
        let resource_types = [list_query::CONSUMER_RESOURCE_TYPE];
        self.revisioned_admin_read(
            "list_consumers_revisioned",
            namespace,
            &resource_types,
            if_revision,
            |pool| async move {
                self.list_consumers_paginated_from_admin_read(
                    namespace, filter, limit, offset, &pool,
                )
                .await
            },
        )
        .await
    }

    pub async fn list_upstreams_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<
        crate::config::db_backend::RevisionedListRead<PaginatedResult<Upstream>>,
        anyhow::Error,
    > {
        let resource_types = [list_query::UPSTREAM_RESOURCE_TYPE];
        self.revisioned_admin_read(
            "list_upstreams_revisioned",
            namespace,
            &resource_types,
            if_revision,
            |pool| async move {
                self.list_upstreams_paginated_from_admin_read(
                    namespace, filter, limit, offset, &pool,
                )
                .await
            },
        )
        .await
    }

    pub async fn list_plugin_configs_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        proxy_id: Option<&str>,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<
        crate::config::db_backend::RevisionedListRead<PaginatedResult<PluginConfig>>,
        anyhow::Error,
    > {
        let resource_types = [list_query::PLUGIN_CONFIG_RESOURCE_TYPE];
        self.revisioned_admin_read(
            "list_plugin_configs_revisioned",
            namespace,
            &resource_types,
            if_revision,
            |pool| async move {
                self.list_plugin_configs_paginated_from_admin_read(
                    namespace, filter, proxy_id, limit, offset, &pool,
                )
                .await
            },
        )
        .await
    }

    pub async fn list_plugin_configs_applied_to_proxy_revisioned(
        &self,
        namespace: &str,
        proxy_id: &str,
        if_revision: Option<&str>,
    ) -> Result<
        crate::config::db_backend::RevisionedListRead<Option<(Proxy, Vec<PluginConfig>)>>,
        anyhow::Error,
    > {
        let resource_types = [
            list_query::PLUGIN_CONFIG_RESOURCE_TYPE,
            list_query::PROXY_RESOURCE_TYPE,
        ];
        self.revisioned_admin_read(
            "list_plugin_configs_applied_to_proxy_revisioned",
            namespace,
            &resource_types,
            if_revision,
            |pool| async move {
                let Some(proxy) = self.get_proxy_from_pool(namespace, proxy_id, &pool).await?
                else {
                    return Ok(None);
                };
                let attached: Vec<String> = proxy
                    .plugins
                    .iter()
                    .map(|association| association.plugin_config_id.clone())
                    .collect();
                let candidates = self
                    .list_plugin_config_candidates_from_pool(namespace, &attached, &pool)
                    .await?;
                Ok(Some((proxy, candidates)))
            },
        )
        .await
    }

    // ---- Paginated list queries for Admin API ----

    /// List proxies with database-level LIMIT/OFFSET pagination.
    pub async fn list_proxies_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Proxy>, anyhow::Error> {
        self.list_proxies_filtered(namespace, &ResourceListFilter::default(), limit, offset)
            .await
    }

    /// [`Self::list_proxies_paginated`] narrowed by an admin list filter.
    pub async fn list_proxies_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Proxy>, anyhow::Error> {
        let admin_read = self.admin_read_pool();
        let source = admin_read.source;
        match self
            .list_proxies_paginated_from_admin_read(
                namespace,
                filter,
                limit,
                offset,
                &admin_read.pool,
            )
            .await
        {
            Ok(result) => Ok(result),
            Err(error)
                if source == AdminReadSource::ReadReplica
                    && should_fallback_read_replica_error(&error) =>
            {
                self.mark_read_replica_unavailable("list_proxies_paginated", &error);
                warn!(
                    "Read replica admin query failed; retrying list_proxies_paginated against primary"
                );
                let primary_pool = self.pool();
                let retry = self
                    .list_proxies_paginated_from_admin_read(
                        namespace,
                        filter,
                        limit,
                        offset,
                        &primary_pool,
                    )
                    .await;
                if retry.is_ok() {
                    info!("Admin read fallback to primary succeeded for list_proxies_paginated");
                }
                retry
            }
            Err(error) => Err(error),
        }
    }

    async fn list_proxies_paginated_from_admin_read(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        pool: &AnyPool,
    ) -> Result<PaginatedResult<Proxy>, anyhow::Error> {
        let start = Instant::now();

        let (where_clause, binds) = self.admin_list_where(
            filter,
            list_query::PROXY_SEARCH_FIELDS,
            Some(list_query::PROXY_HOSTS_FIELD),
        );
        let total = self
            .admin_list_count(pool, "proxies", &where_clause, namespace, &binds)
            .await?;
        let rows = self
            .admin_list_rows(
                pool,
                "proxies",
                &where_clause,
                namespace,
                &binds,
                limit,
                offset,
            )
            .await?;

        // Batch-load proxy_plugins for only the proxies in this page
        let proxy_ids: Vec<String> = rows
            .iter()
            .filter_map(|r| r.try_get::<String, _>("id").ok())
            .collect();

        let mut plugins_by_proxy = self
            .load_proxy_plugin_associations_for_proxy_ids_from_pool(
                namespace,
                &proxy_ids,
                "list_proxies_paginated",
                pool,
            )
            .await?;

        let mut proxies = Vec::new();
        for row in rows {
            let id: String = row.try_get("id")?;
            let plugins = plugins_by_proxy.remove(&id).unwrap_or_default();
            let mut proxy = row_to_proxy(&row, id, plugins)?;
            proxy.normalize_fields();
            proxies.push(proxy);
        }
        Self::ensure_no_unmatched_proxy_plugin_associations(
            "list_proxies_paginated",
            &plugins_by_proxy,
        )?;
        self.reject_invalid_loaded_proxy_plugin_association_page(
            "list_proxies_paginated",
            namespace,
            &proxies,
            pool,
        )
        .await?;

        self.check_slow_query("list_proxies_paginated", start);
        Ok(PaginatedResult {
            items: proxies,
            total,
        })
    }

    /// List consumers with database-level LIMIT/OFFSET pagination.
    pub async fn list_consumers_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Consumer>, anyhow::Error> {
        self.list_consumers_filtered(namespace, &ResourceListFilter::default(), limit, offset)
            .await
    }

    /// [`Self::list_consumers_paginated`] narrowed by an admin list filter.
    pub async fn list_consumers_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Consumer>, anyhow::Error> {
        let admin_read = self.admin_read_pool();
        let source = admin_read.source;
        match self
            .list_consumers_paginated_from_admin_read(
                namespace,
                filter,
                limit,
                offset,
                &admin_read.pool,
            )
            .await
        {
            Ok(result) => Ok(result),
            Err(error)
                if source == AdminReadSource::ReadReplica
                    && should_fallback_read_replica_error(&error) =>
            {
                self.mark_read_replica_unavailable("list_consumers_paginated", &error);
                warn!(
                    "Read replica admin query failed; retrying list_consumers_paginated against primary"
                );
                let primary_pool = self.pool();
                let retry = self
                    .list_consumers_paginated_from_admin_read(
                        namespace,
                        filter,
                        limit,
                        offset,
                        &primary_pool,
                    )
                    .await;
                if retry.is_ok() {
                    info!("Admin read fallback to primary succeeded for list_consumers_paginated");
                }
                retry
            }
            Err(error) => Err(error),
        }
    }

    async fn list_consumers_paginated_from_admin_read(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        pool: &AnyPool,
    ) -> Result<PaginatedResult<Consumer>, anyhow::Error> {
        let start = Instant::now();

        let (where_clause, binds) =
            self.admin_list_where(filter, list_query::CONSUMER_SEARCH_FIELDS, None);
        let total = self
            .admin_list_count(pool, "consumers", &where_clause, namespace, &binds)
            .await?;
        let rows = self
            .admin_list_rows(
                pool,
                "consumers",
                &where_clause,
                namespace,
                &binds,
                limit,
                offset,
            )
            .await?;

        let mut consumers = Vec::new();
        for row in rows {
            consumers.push(row_to_consumer(&row)?);
        }

        self.check_slow_query("list_consumers_paginated", start);
        Ok(PaginatedResult {
            items: consumers,
            total,
        })
    }

    /// List plugin configs with database-level LIMIT/OFFSET pagination and an
    /// optional `proxy_id` filter.
    pub async fn list_plugin_configs_paginated(
        &self,
        namespace: &str,
        proxy_id: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<PluginConfig>, anyhow::Error> {
        self.list_plugin_configs_filtered(
            namespace,
            &ResourceListFilter::default(),
            proxy_id,
            limit,
            offset,
        )
        .await
    }

    /// [`Self::list_plugin_configs_paginated`] narrowed by an admin list filter.
    pub async fn list_plugin_configs_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        proxy_id: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<PluginConfig>, anyhow::Error> {
        let admin_read = self.admin_read_pool();
        let source = admin_read.source;
        match self
            .list_plugin_configs_paginated_from_admin_read(
                namespace,
                filter,
                proxy_id,
                limit,
                offset,
                &admin_read.pool,
            )
            .await
        {
            Ok(result) => Ok(result),
            Err(error)
                if source == AdminReadSource::ReadReplica
                    && should_fallback_read_replica_error(&error) =>
            {
                self.mark_read_replica_unavailable("list_plugin_configs_paginated", &error);
                warn!(
                    "Read replica admin query failed; retrying list_plugin_configs_paginated against primary"
                );
                let primary_pool = self.pool();
                let retry = self
                    .list_plugin_configs_paginated_from_admin_read(
                        namespace,
                        filter,
                        proxy_id,
                        limit,
                        offset,
                        &primary_pool,
                    )
                    .await;
                if retry.is_ok() {
                    info!(
                        "Admin read fallback to primary succeeded for list_plugin_configs_paginated"
                    );
                }
                retry
            }
            Err(error) => Err(error),
        }
    }

    async fn list_plugin_configs_paginated_from_admin_read(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        proxy_id: Option<&str>,
        limit: i64,
        offset: i64,
        pool: &AnyPool,
    ) -> Result<PaginatedResult<PluginConfig>, anyhow::Error> {
        let start = Instant::now();

        let (mut where_clause, mut binds) =
            self.admin_list_where(filter, list_query::PLUGIN_CONFIG_SEARCH_FIELDS, None);
        if let Some(proxy_id) = proxy_id {
            where_clause.push_str(" AND proxy_id = ?");
            binds.push(proxy_id.to_string());
        }
        let total = self
            .admin_list_count(pool, "plugin_configs", &where_clause, namespace, &binds)
            .await?;
        let rows = self
            .admin_list_rows(
                pool,
                "plugin_configs",
                &where_clause,
                namespace,
                &binds,
                limit,
                offset,
            )
            .await?;

        let repaired_id = undecodable_target_id("plugin_config", namespace);
        let mut configs = Vec::new();
        for row in rows {
            if repaired_id.is_some() && row.try_get::<String, _>("id").ok() == repaired_id {
                continue;
            }
            configs.push(row_to_plugin_config(&row)?);
        }

        self.check_slow_query("list_plugin_configs_paginated", start);
        Ok(PaginatedResult {
            items: configs,
            total,
        })
    }

    // -----------------------------------------------------------------------
    // Gateway trust bundles (issue #3727)
    // -----------------------------------------------------------------------

    /// Read the namespace's trust-bundle record inside an existing transaction.
    ///
    /// Full loads call this on the same snapshot transaction as the resource
    /// reads so a rotation committed halfway through a load can never produce a
    /// snapshot pairing new proxies with the previous generation's roots.
    async fn load_gateway_trust_bundle_tx(
        &self,
        namespace: &str,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<Option<GatewayTrustBundleRecord>, anyhow::Error> {
        let sql = self.q(GATEWAY_TRUST_BUNDLE_SELECT_BY_NAMESPACE_SQL);
        let row = sqlx::query(&sql)
            .bind(namespace)
            .fetch_optional(&mut **tx)
            .await?;
        row.map(|row| row_to_gateway_trust_bundle(&row)).transpose()
    }

    /// [`Self::load_gateway_trust_bundle_tx`] for a restore snapshot, with or
    /// without `If-Match`: a corrupt row is a [`SnapshotDataIntegrityError`].
    ///
    /// Captured WITHOUT validation, like every other resource of a snapshot:
    /// an invalid-but-present bundle is exactly what an operator runs restore
    /// to repair, so it must still snapshot.
    async fn load_gateway_trust_bundle_for_restore_snapshot_tx(
        &self,
        namespace: &str,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<Option<GatewayTrustBundleRecord>, anyhow::Error> {
        self.load_gateway_trust_bundle_tx(namespace, tx)
            .await
            .map_err(|error| {
                // A query failure has no row-decode marker.
                let resource_id = match error.downcast_ref::<RowDecodeRejection>() {
                    Some(rejection) => rejection.resource_id.clone(),
                    None => {
                        return FullLoadPurpose::RestoreSnapshot
                            .map_query_error(GATEWAY_TRUST_BUNDLE_RESOURCE_TYPE, error);
                    }
                };
                FullLoadPurpose::RestoreSnapshot.map_row_error(
                    GATEWAY_TRUST_BUNDLE_RESOURCE_TYPE,
                    resource_id,
                    error,
                )
            })
    }

    /// Fetch the record addressed by `(namespace, id)`.
    ///
    /// Authoritative primary read: trust state gates peer verification, so it
    /// must never be answered from a lagging replica.
    pub async fn get_gateway_trust_bundle(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<GatewayTrustBundleRecord>, anyhow::Error> {
        let start = Instant::now();
        let sql = self.q(GATEWAY_TRUST_BUNDLE_SELECT_BY_ID_SQL);
        let row = sqlx::query(&sql)
            .bind(namespace)
            .bind(id)
            .fetch_optional(&self.pool())
            .await?;
        self.check_slow_query("get_gateway_trust_bundle", start);
        row.map(|row| row_to_gateway_trust_bundle(&row)).transpose()
    }

    /// Fetch the namespace's singleton record regardless of its id. This is the
    /// projection path used by full loads and control-plane publication.
    pub async fn get_namespace_gateway_trust_bundle(
        &self,
        namespace: &str,
    ) -> Result<Option<GatewayTrustBundleRecord>, anyhow::Error> {
        let start = Instant::now();
        let sql = self.q(GATEWAY_TRUST_BUNDLE_SELECT_BY_NAMESPACE_SQL);
        let row = sqlx::query(&sql)
            .bind(namespace)
            .fetch_optional(&self.pool())
            .await?;
        self.check_slow_query("get_namespace_gateway_trust_bundle", start);
        row.map(|row| row_to_gateway_trust_bundle(&row)).transpose()
    }

    /// Page the namespace's records (0 or 1 items — the resource is a
    /// singleton, but the paginated shape keeps the admin surface uniform).
    pub async fn list_gateway_trust_bundles_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<GatewayTrustBundleRecord>, anyhow::Error> {
        let start = Instant::now();
        let pool = self.pool();
        let count_sql = self.q(GATEWAY_TRUST_BUNDLE_COUNT_SQL);
        let count_row = sqlx::query(&count_sql)
            .bind(namespace)
            .fetch_one(&pool)
            .await?;
        let total: i64 = count_row.try_get("cnt")?;

        let page_sql = self.q(GATEWAY_TRUST_BUNDLE_PAGE_SQL);
        let rows: Vec<AnyRow> = sqlx::query(&page_sql)
            .bind(namespace)
            .bind(limit)
            .bind(offset)
            .fetch_all(&pool)
            .await?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            items.push(row_to_gateway_trust_bundle(&row)?);
        }
        self.check_slow_query("list_gateway_trust_bundles_paginated", start);
        Ok(PaginatedResult { items, total })
    }

    /// Insert a new record and its config-change row in ONE transaction, so a
    /// poller can never observe a committed bundle with no change to detect
    /// (or a change pointing at a row that was rolled back).
    ///
    /// A namespace that already holds a record fails on the `namespace` primary
    /// key — that is the cross-process backstop for the singleton rule.
    ///
    /// `record.revision` is IGNORED. The stored revision comes from the change
    /// row this transaction writes, so every incarnation of the namespace
    /// singleton — including one recreated moments after a delete — starts at a
    /// value strictly greater than anything the previous incarnation ever held.
    /// Honouring a caller-supplied revision (or restarting at 1) is what would
    /// let a stale pre-delete expectation compare-and-set against a new
    /// incarnation's material.
    pub async fn create_gateway_trust_bundle(
        &self,
        record: &GatewayTrustBundleRecord,
    ) -> Result<(), anyhow::Error> {
        let start = Instant::now();
        let bundle_json = serde_json::to_string(&record.bundle)?;

        let mut tx = self.begin_write_tx().await?;
        // Written FIRST so the insert can carry the assigned revision. Both
        // statements are in one transaction, so a poller can still never see a
        // committed bundle with no change to detect, or the reverse.
        let revision = self
            .record_config_change_returning_sequence_tx(
                &mut tx,
                &record.namespace,
                GATEWAY_TRUST_BUNDLE_RESOURCE_TYPE,
                &record.id,
                "upsert",
            )
            .await?;
        let revision = i64::try_from(revision)
            .map_err(|_| anyhow::anyhow!("gateway trust bundle revision exceeds BIGINT range"))?;
        let insert_sql = self.q(GATEWAY_TRUST_BUNDLE_INSERT_SQL);
        sqlx::query(&insert_sql)
            .bind(&record.namespace)
            .bind(&record.id)
            .bind(&record.trust_domain)
            .bind(&bundle_json)
            .bind(revision)
            .bind(&record.updated_by)
            .bind(record.created_at.to_rfc3339())
            .bind(record.updated_at.to_rfc3339())
            .execute(&mut *tx)
            .await?;
        self.compact_config_changes_tx(&mut tx, &record.namespace)
            .await?;
        tx.commit().await?;
        self.check_slow_query("create_gateway_trust_bundle", start);
        Ok(())
    }

    /// Replace an existing record and its config-change row in one
    /// transaction, bumping `revision`.
    ///
    /// The optimistic-concurrency guard is a REAL compare-and-set: the revision
    /// the caller expects is a predicate of the `UPDATE` itself
    /// (`... AND revision = ?`), not a value read first and trusted afterwards.
    /// A read-then-write would be safe only under a row lock or serializable
    /// isolation; under ordinary READ COMMITTED two admin replicas could both
    /// read N and both write N+1, and the second rotation would silently
    /// destroy the first. With the predicate in the statement the database
    /// serializes the two writes and the loser matches zero rows.
    ///
    /// `expected_revision` is `Some(n)` when a client stated an expectation and
    /// `None` for restore/import, which is already serialized behind the
    /// namespace admission lease; `None` compares against the revision this
    /// transaction just read, so even that path can never blind-overwrite a
    /// writer that committed in between.
    ///
    /// Returns `Ok(false)` when no record exists at `(namespace, id)` so a PUT
    /// racing a delete surfaces as not-found rather than a phantom success, and
    /// [`GatewayTrustBundleRevisionConflict`] when the record exists but its
    /// revision moved.
    pub async fn update_gateway_trust_bundle(
        &self,
        record: &GatewayTrustBundleRecord,
        expected_revision: Option<u64>,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let bundle_json = serde_json::to_string(&record.bundle)?;

        let mut tx = self.begin_write_tx().await?;
        let select_sql = self.q(GATEWAY_TRUST_BUNDLE_SELECT_REVISION_SQL);
        let existing = sqlx::query(&select_sql)
            .bind(&record.namespace)
            .bind(&record.id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(existing) = existing else {
            tx.rollback().await?;
            self.check_slow_query("update_gateway_trust_bundle", start);
            return Ok(false);
        };
        let current_revision = strict_stored_revision(&existing)?;
        if let Some(expected) = expected_revision
            && expected != current_revision
        {
            tx.rollback().await?;
            self.check_slow_query("update_gateway_trust_bundle", start);
            return Err(anyhow::Error::new(GatewayTrustBundleRevisionConflict {
                expected,
                current: current_revision,
            }));
        }
        // The revision the CAS asserts. With an expectation it is the client's;
        // without one it is what this transaction observed.
        let asserted_revision = expected_revision.unwrap_or(current_revision);
        let asserted_revision_sql = i64::try_from(asserted_revision)
            .map_err(|_| anyhow::anyhow!("gateway trust bundle revision exceeds BIGINT range"))?;
        // The next revision is BACKEND-assigned from the change sequence, not
        // `asserted + 1`. Both forms are monotonic within one incarnation, but
        // only the sequence keeps advancing across a delete/recreate, which is
        // what stops a stale pre-delete expectation from ever matching again.
        // Recorded before the compare-and-set so the write can carry it; a lost
        // CAS rolls the whole transaction back, change row included.
        let next_revision = self
            .record_config_change_returning_sequence_tx(
                &mut tx,
                &record.namespace,
                GATEWAY_TRUST_BUNDLE_RESOURCE_TYPE,
                &record.id,
                "upsert",
            )
            .await?;
        // Fail closed rather than clamp: a source that did not advance past the
        // revision being replaced is not the monotonic source this contract
        // requires, and writing a non-increasing revision would resurrect the
        // reuse window.
        if next_revision <= current_revision || next_revision <= asserted_revision {
            tx.rollback().await?;
            anyhow::bail!("gateway trust bundle revision source is not monotonic");
        }
        let next_revision = i64::try_from(next_revision)
            .map_err(|_| anyhow::anyhow!("gateway trust bundle revision exceeds BIGINT range"))?;

        let update_sql = self.q(GATEWAY_TRUST_BUNDLE_UPDATE_SQL);
        let result = sqlx::query(&update_sql)
            .bind(&record.trust_domain)
            .bind(&bundle_json)
            .bind(next_revision)
            .bind(&record.updated_by)
            .bind(record.updated_at.to_rfc3339())
            .bind(&record.namespace)
            .bind(&record.id)
            .bind(asserted_revision_sql)
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            // Lost the compare-and-set. End the failed transaction FIRST, then
            // re-read: a re-read inside this transaction is not authoritative.
            // MySQL's default REPEATABLE READ serves every later consistent
            // read from the snapshot the SELECT above established, so the
            // in-transaction re-read would return the revision we already know
            // (reporting `current == expected`, which reads as a fabricated
            // conflict) and could not observe a concurrent DELETE at all.
            // PostgreSQL READ COMMITTED and SQLite would have seen the winner,
            // so the same statement had three different meanings per backend.
            //
            // A fresh statement on the pool, after the rollback released this
            // transaction's snapshot and locks, is authoritative on all three:
            // it observes committed state at the moment it runs. It is still a
            // best-effort *report* — another writer may commit between the lost
            // CAS and this read, so `current` is the newest revision this call
            // could see, and absence means the record was revoked. Both are
            // strictly better than echoing the stale pre-race value, and the
            // CAS predicate is what actually protects the data either way.
            tx.rollback().await?;
            let observed = sqlx::query(&select_sql)
                .bind(&record.namespace)
                .bind(&record.id)
                .fetch_optional(&self.pool())
                .await?;
            let conflict = match observed {
                Some(row) => Some(strict_stored_revision(&row)?),
                None => None,
            };
            self.check_slow_query("update_gateway_trust_bundle", start);
            return match conflict {
                Some(current) => Err(anyhow::Error::new(GatewayTrustBundleRevisionConflict {
                    expected: asserted_revision,
                    current,
                })),
                None => Ok(false),
            };
        }
        self.compact_config_changes_tx(&mut tx, &record.namespace)
            .await?;
        tx.commit().await?;
        self.check_slow_query("update_gateway_trust_bundle", start);
        Ok(true)
    }

    /// Delete the record addressed by `(namespace, id)` and record the change.
    ///
    /// This is the explicit revocation path, and it is distinguishable from "no
    /// change" downstream: the change-log row makes the next poll observe a
    /// `delete`, which becomes a `Clear` on the ConfigSync side channel rather
    /// than an absent field.
    pub async fn delete_gateway_trust_bundle(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let mut tx = self.begin_write_tx().await?;
        // Lock the namespace's change-sequence row BEFORE touching
        // `gateway_trust_bundles` so lock order matches create/update/restore/
        // rename (`config_change_locks` -> `gateway_trust_bundles`) and cannot
        // AB-BA deadlock on PostgreSQL/MySQL.
        self.lock_config_change_sequence_tx(&mut tx, namespace)
            .await?;
        let delete_sql = self.q(GATEWAY_TRUST_BUNDLE_DELETE_SQL);
        let result = sqlx::query(&delete_sql)
            .bind(namespace)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() == 0 {
            tx.rollback().await?;
            self.check_slow_query("delete_gateway_trust_bundle", start);
            return Ok(false);
        }
        self.record_config_change_tx(
            &mut tx,
            namespace,
            GATEWAY_TRUST_BUNDLE_RESOURCE_TYPE,
            id,
            "delete",
        )
        .await?;
        self.compact_config_changes_tx(&mut tx, namespace).await?;
        tx.commit().await?;
        self.check_slow_query("delete_gateway_trust_bundle", start);
        Ok(true)
    }

    /// List upstreams with database-level LIMIT/OFFSET pagination.
    pub async fn list_upstreams_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Upstream>, anyhow::Error> {
        self.list_upstreams_filtered(namespace, &ResourceListFilter::default(), limit, offset)
            .await
    }

    /// [`Self::list_upstreams_paginated`] narrowed by an admin list filter.
    pub async fn list_upstreams_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Upstream>, anyhow::Error> {
        let admin_read = self.admin_read_pool();
        let source = admin_read.source;
        match self
            .list_upstreams_paginated_from_admin_read(
                namespace,
                filter,
                limit,
                offset,
                &admin_read.pool,
            )
            .await
        {
            Ok(result) => Ok(result),
            Err(error)
                if source == AdminReadSource::ReadReplica
                    && should_fallback_read_replica_error(&error) =>
            {
                self.mark_read_replica_unavailable("list_upstreams_paginated", &error);
                warn!(
                    "Read replica admin query failed; retrying list_upstreams_paginated against primary"
                );
                let primary_pool = self.pool();
                let retry = self
                    .list_upstreams_paginated_from_admin_read(
                        namespace,
                        filter,
                        limit,
                        offset,
                        &primary_pool,
                    )
                    .await;
                if retry.is_ok() {
                    info!("Admin read fallback to primary succeeded for list_upstreams_paginated");
                }
                retry
            }
            Err(error) => Err(error),
        }
    }

    async fn list_upstreams_paginated_from_admin_read(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        pool: &AnyPool,
    ) -> Result<PaginatedResult<Upstream>, anyhow::Error> {
        let start = Instant::now();

        let (where_clause, binds) =
            self.admin_list_where(filter, list_query::UPSTREAM_SEARCH_FIELDS, None);
        let total = self
            .admin_list_count(pool, "upstreams", &where_clause, namespace, &binds)
            .await?;
        let rows = self
            .admin_list_rows(
                pool,
                "upstreams",
                &where_clause,
                namespace,
                &binds,
                limit,
                offset,
            )
            .await?;

        let mut upstreams = Vec::new();
        for row in rows {
            upstreams.push(row_to_upstream(&row)?);
        }

        self.check_slow_query("list_upstreams_paginated", start);
        Ok(PaginatedResult {
            items: upstreams,
            total,
        })
    }

    pub async fn create_upstream(&self, upstream: &Upstream) -> Result<(), anyhow::Error> {
        let start = Instant::now();
        let targets_json = serde_json::to_string(&upstream.targets)?;
        let algo_json = serde_json::to_string(&upstream.algorithm)?;
        // algo_json is quoted like "\"round_robin\"", strip the quotes
        let algo_str = algo_json.trim_matches('"');
        let health_checks_json = upstream
            .health_checks
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let service_discovery_json = upstream
            .service_discovery
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let subsets_json = upstream
            .subsets
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let hash_on_cookie_config_json = upstream
            .hash_on_cookie_config
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let backend_tls_san_allow_list_json = upstream_backend_tls_san_allow_list_json(upstream)?;

        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, &upstream.namespace)
            .await?;
        sqlx::query(
            self.q("INSERT INTO upstreams (labels, id, namespace, name, targets, algorithm, hash_on, hash_on_cookie_config, health_checks, service_discovery, subsets, backend_tls_client_cert_path, backend_tls_client_key_path, backend_tls_verify_server_cert, backend_tls_server_ca_cert_path, backend_tls_sni, backend_tls_san_allow_list, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        )
        .bind(serde_json::to_string(&upstream.labels)?)
        .bind(&upstream.id)
        .bind(&upstream.namespace)
        .bind(&upstream.name)
        .bind(&targets_json)
        .bind(algo_str)
        .bind(&upstream.hash_on)
        .bind(&hash_on_cookie_config_json)
        .bind(&health_checks_json)
        .bind(&service_discovery_json)
        .bind(&subsets_json)
        .bind(&upstream.backend_tls_client_cert_path)
        .bind(&upstream.backend_tls_client_key_path)
        .bind(upstream.backend_tls_verify_server_cert as i32)
        .bind(&upstream.backend_tls_server_ca_cert_path)
        .bind(&upstream.backend_tls_sni)
        .bind(&backend_tls_san_allow_list_json)
        .bind(upstream.created_at.to_rfc3339())
        .bind(upstream.updated_at.to_rfc3339())
        .execute(&mut *tx)
        .await?;
        self.record_config_change_tx(
            &mut tx,
            &upstream.namespace,
            "upstream",
            &upstream.id,
            "upsert",
        )
        .await?;
        self.compact_config_changes_tx(&mut tx, &upstream.namespace)
            .await?;
        tx.commit().await?;

        self.check_slow_query("create_upstream", start);
        Ok(())
    }

    pub async fn update_upstream(&self, upstream: &Upstream) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let targets_json = serde_json::to_string(&upstream.targets)?;
        let algo_json = serde_json::to_string(&upstream.algorithm)?;
        let algo_str = algo_json.trim_matches('"');
        let health_checks_json = upstream
            .health_checks
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let service_discovery_json = upstream
            .service_discovery
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let subsets_json = upstream
            .subsets
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let hash_on_cookie_config_json = upstream
            .hash_on_cookie_config
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let backend_tls_san_allow_list_json = upstream_backend_tls_san_allow_list_json(upstream)?;

        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, &upstream.namespace)
            .await?;
        // Existence read inside the transaction is the not-found authority —
        // not the UPDATE's rows_affected. MySQL without CLIENT_FOUND_ROWS
        // (sqlx's default) counts *changed* rows, so an update writing
        // identical values would falsely report 0 for an existing row.
        // FOR UPDATE locks the row against a concurrent delete until commit.
        let exists_sql = if self.db_type == "sqlite" {
            self.q("SELECT id FROM upstreams WHERE id = ? AND namespace = ?")
        } else {
            self.q("SELECT id FROM upstreams WHERE id = ? AND namespace = ? FOR UPDATE")
        };
        let existing: Option<AnyRow> = sqlx::query(&exists_sql)
            .bind(&upstream.id)
            .bind(&upstream.namespace)
            .fetch_optional(&mut *tx)
            .await?;
        if existing.is_none() {
            tx.rollback().await?;
            self.check_slow_query("update_upstream", start);
            return Ok(false);
        }
        sqlx::query(
            self.q("UPDATE upstreams SET labels=?, name=?, targets=?, algorithm=?, hash_on=?, hash_on_cookie_config=?, health_checks=?, service_discovery=?, subsets=?, backend_tls_client_cert_path=?, backend_tls_client_key_path=?, backend_tls_verify_server_cert=?, backend_tls_server_ca_cert_path=?, backend_tls_sni=?, backend_tls_san_allow_list=?, updated_at=? WHERE id=? AND namespace=?")
        )
        .bind(serde_json::to_string(&upstream.labels)?)
        .bind(&upstream.name)
        .bind(&targets_json)
        .bind(algo_str)
        .bind(&upstream.hash_on)
        .bind(&hash_on_cookie_config_json)
        .bind(&health_checks_json)
        .bind(&service_discovery_json)
        .bind(&subsets_json)
        .bind(&upstream.backend_tls_client_cert_path)
        .bind(&upstream.backend_tls_client_key_path)
        .bind(upstream.backend_tls_verify_server_cert as i32)
        .bind(&upstream.backend_tls_server_ca_cert_path)
        .bind(&upstream.backend_tls_sni)
        .bind(&backend_tls_san_allow_list_json)
        .bind(upstream.updated_at.to_rfc3339())
        .bind(&upstream.id)
        .bind(&upstream.namespace)
        .execute(&mut *tx)
        .await?;
        self.record_config_change_tx(
            &mut tx,
            &upstream.namespace,
            "upstream",
            &upstream.id,
            "upsert",
        )
        .await?;
        self.compact_config_changes_tx(&mut tx, &upstream.namespace)
            .await?;
        tx.commit().await?;

        self.check_slow_query("update_upstream", start);
        Ok(true)
    }

    /// Enabled `mesh_route_dispatch` plugin configs in `namespace`.
    ///
    /// A rule's `destination.upstream_id` resolves against the upstreams the
    /// gateway loaded for the plugin's own namespace, and since issue #4627 an
    /// upstream id is only unique within a namespace. Scanning other tenants
    /// would report a same-id upstream in another namespace as a live
    /// reference and refuse an unrelated delete.
    async fn mesh_route_dispatch_plugin_configs_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
    ) -> Result<Vec<PluginConfig>, anyhow::Error> {
        let rows: Vec<AnyRow> = sqlx::query(self.q("SELECT * FROM plugin_configs \
             WHERE namespace = ? AND plugin_name = ? AND enabled = 1"))
        .bind(namespace)
        .bind("mesh_route_dispatch")
        .fetch_all(&mut **tx)
        .await?;

        let mut plugins = Vec::with_capacity(rows.len());
        for row in &rows {
            plugins.push(row_to_plugin_config(row)?);
        }
        Ok(plugins)
    }

    async fn find_mesh_route_dispatch_upstream_ref_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        upstream_id: &str,
        namespace: &str,
    ) -> Result<Option<PluginConfig>, anyhow::Error> {
        let plugins = self
            .mesh_route_dispatch_plugin_configs_tx(tx, namespace)
            .await?;
        Ok(plugins.into_iter().find(|plugin| {
            plugin.namespace == namespace
                && mesh_route_dispatch_references_upstream_id(plugin, upstream_id)
        }))
    }

    /// First `access_control` plugin config in `namespace` whose config
    /// `references` reports as naming `username`.
    async fn find_access_control_consumer_ref_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        username: &str,
        references: fn(&serde_json::Value, &str) -> bool,
    ) -> Result<Option<PluginConfig>, anyhow::Error> {
        let rows: Vec<AnyRow> = sqlx::query(
            self.q("SELECT * FROM plugin_configs WHERE plugin_name = ? AND namespace = ?"),
        )
        .bind("access_control")
        .bind(namespace)
        .fetch_all(&mut **tx)
        .await?;

        for row in &rows {
            let plugin = row_to_plugin_config(row)?;
            if plugin.plugin_name == "access_control" && references(&plugin.config, username) {
                return Ok(Some(plugin));
            }
        }
        Ok(None)
    }

    /// Delete an upstream only if it is not referenced by any proxy.
    /// Returns `Err` if the upstream is still in use.
    /// Uses a transaction to prevent race conditions between the reference
    /// check and the delete.
    pub async fn delete_upstream(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, namespace).await?;
        // Scope the existence check to the caller's namespace (issue #2122) so
        // a tenant cannot delete a same-id upstream in another namespace.
        let existing: Option<AnyRow> =
            sqlx::query(self.q("SELECT id FROM upstreams WHERE id = ? AND namespace = ?"))
                .bind(id)
                .bind(namespace)
                .fetch_optional(&mut *tx)
                .await?;
        if existing.is_none() {
            tx.rollback().await?;
            self.check_slow_query("delete_upstream", start);
            return Ok(false);
        }

        // Check reference within the transaction to prevent races
        let ref_rows: Vec<AnyRow> = sqlx::query(
            self.q("SELECT id FROM proxies WHERE upstream_id = ? AND namespace = ? LIMIT 1"),
        )
        .bind(id)
        .bind(namespace)
        .fetch_all(&mut *tx)
        .await?;
        if !ref_rows.is_empty() {
            tx.rollback().await?;
            anyhow::bail!(
                "Upstream {:?} is referenced by one or more proxies and cannot be deleted",
                id
            );
        }
        if let Some(plugin) = self
            .find_mesh_route_dispatch_upstream_ref_tx(&mut tx, id, namespace)
            .await?
        {
            tx.rollback().await?;
            anyhow::bail!(
                "Upstream {:?} is referenced by mesh_route_dispatch plugin_config {:?} and cannot \
                 be deleted",
                id,
                plugin.id
            );
        }

        let result = sqlx::query(self.q("DELETE FROM upstreams WHERE id = ? AND namespace = ?"))
            .bind(id)
            .bind(namespace)
            .execute(&mut *tx)
            .await?;
        self.record_config_change_tx(&mut tx, namespace, "upstream", id, "delete")
            .await?;
        self.compact_config_changes_tx(&mut tx, namespace).await?;

        tx.commit().await?;

        self.check_slow_query("delete_upstream", start);
        Ok(result.rows_affected() > 0)
    }

    /// When a proxy changes its upstream_id, clean up the old upstream if it
    /// became orphaned (no other proxies reference it).
    /// Uses a transaction to prevent race conditions between check and delete.
    pub async fn cleanup_orphaned_upstream(
        &self,
        namespace: &str,
        old_upstream_id: &str,
    ) -> Result<(), anyhow::Error> {
        let start = Instant::now();
        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, namespace).await?;

        self.cleanup_orphaned_upstream_tx(&mut tx, namespace, old_upstream_id, true)
            .await?;

        tx.commit().await?;

        self.check_slow_query("cleanup_orphaned_upstream", start);
        Ok(())
    }

    pub async fn get_upstream(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<Upstream>, anyhow::Error> {
        let start = Instant::now();
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT * FROM upstreams WHERE id = ? AND namespace = ?"))
                .bind(id)
                .bind(namespace)
                .fetch_optional(&self.pool())
                .await?;

        let result = match row {
            Some(r) => Ok(Some(row_to_upstream(&r)?)),
            None => Ok(None),
        };
        self.check_slow_query("get_upstream", start);
        result
    }

    /// [`Self::get_upstream`] for a set of ids, on the same primary pool.
    pub async fn get_upstreams_by_ids(
        &self,
        namespace: &str,
        ids: &[String],
    ) -> Result<Vec<Upstream>, anyhow::Error> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.pool().acquire().await?;
        let rows = self
            .load_rows_by_ids(
                &mut conn,
                "upstreams",
                namespace,
                ids,
                "get_upstreams_by_ids",
            )
            .await?;
        rows.iter().map(row_to_upstream).collect()
    }

    /// See [`DatabaseBackend::any_value_stored`]. Reads the primary pool, like
    /// the point checks.
    pub async fn any_value_stored(
        &self,
        namespace: &str,
        kind: UniqueValue,
        values: &[String],
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let (source, column) = match kind {
            UniqueValue::ConsumerIdentity => ("consumer_identity_index WHERE", "identity_value"),
            UniqueValue::KeyauthKey => (
                "consumer_credential_index WHERE credential_type = 'keyauth' AND",
                "credential_hash",
            ),
            UniqueValue::MtlsIdentity => (
                "consumer_credential_index WHERE credential_type = 'mtls_auth' AND",
                "credential_hash",
            ),
            UniqueValue::ProxyName => ("proxies WHERE", "name"),
            UniqueValue::UpstreamName => ("upstreams WHERE", "name"),
        };
        for chunk in values.chunks(Self::ASSOCIATION_LOOKUP_CHUNK_SIZE) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let sql = self.q(&format!(
                "SELECT {column} FROM {source} namespace = ? \
                 AND {column} IN ({placeholders}) LIMIT 1"
            ));
            let mut query = sqlx::query(&sql).bind(namespace);
            for value in chunk {
                query = query.bind(match kind {
                    UniqueValue::KeyauthKey => credential_value_hash(value),
                    UniqueValue::MtlsIdentity => {
                        credential_value_hash(canonical_mtls_identity(value))
                    }
                    _ => value.clone(),
                });
            }
            if query.fetch_optional(&self.pool()).await?.is_some() {
                self.check_slow_query("any_value_stored", start);
                return Ok(true);
            }
        }
        self.check_slow_query("any_value_stored", start);
        Ok(false)
    }

    /// See [`DatabaseBackend::stored_route_keys`]. The predicates are those of
    /// `listen_path_candidate_sql`, with `IN` for `=`.
    pub async fn stored_route_keys(
        &self,
        namespace: &str,
        keys: &[RouteKey],
    ) -> Result<HashSet<RouteKey>, anyhow::Error> {
        let start = Instant::now();
        let filter = |column: &str, values: usize| {
            if values == 0 {
                format!("{column} IS NULL")
            } else {
                format!("{column} IN ({})", vec!["?"; values].join(", "))
            }
        };
        let mut stored = HashSet::new();
        for (ports, paths) in route_key_groups(keys) {
            let port_filter = filter("listen_port", ports.len());
            let path_filter = filter("listen_path", paths.len());
            let sql = self.q(&format!(
                "SELECT DISTINCT listen_port, listen_path FROM proxies WHERE namespace = ? \
                 AND backend_scheme NOT IN ('tcp', 'tcps', 'udp', 'dtls') \
                 AND {port_filter} AND {path_filter}"
            ));
            let mut query = sqlx::query(&sql).bind(namespace);
            for port in ports {
                query = query.bind(i32::from(port));
            }
            for path in paths {
                query = query.bind(path);
            }
            for row in &query.fetch_all(&self.pool()).await? {
                let port = row
                    .try_get::<Option<i32>, _>("listen_port")?
                    .map(|port| port_from_column(port, "listen_port"))
                    .transpose()?;
                stored.insert((port, optional_utf8_text_column(row, "listen_path")?));
            }
        }
        self.check_slow_query("stored_route_keys", start);
        Ok(stored)
    }

    /// Check if a proxy's (hosts, listen_path) combination is unique.
    ///
    /// See `DatabaseBackend::check_listen_path_unique` for the full conflict
    /// semantics. In short: `Some(path)` candidates are uniqueness-keyed by
    /// `(namespace, listen_path)` + host overlap; `None` (host-only) candidates
    /// are uniqueness-keyed by `(namespace, listen_path IS NULL)` + host
    /// overlap. `None + empty hosts` is rejected by the caller — returned
    /// `Ok(false)` defensively here.
    pub async fn check_listen_path_unique(
        &self,
        namespace: &str,
        listen_port: Option<u16>,
        listen_path: Option<&str>,
        hosts: &[String],
        exclude_id: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        // Defensive: None + empty hosts has no meaningful uniqueness scope.
        // validate_fields_inner rejects this at admission time; we still guard
        // so the DB layer never accepts a "match everything" proxy if a caller
        // slips past validation.
        if listen_path.is_none() && hosts.is_empty() {
            return Ok(false);
        }

        let start = Instant::now();
        let sql = self.listen_path_candidate_sql(listen_port, listen_path, exclude_id);
        let mut query = sqlx::query(&sql).bind(namespace);
        if let Some(port) = listen_port {
            query = query.bind(i32::from(port));
        }
        if let Some(path) = listen_path {
            query = query.bind(path);
        }
        if let Some(eid) = exclude_id {
            query = query.bind(eid);
        }
        let rows: Vec<AnyRow> = query.fetch_all(&self.pool()).await?;

        self.check_slow_query("check_listen_path_unique", start);
        Self::listen_path_rows_are_unique(listen_path, hosts, &rows)
    }

    /// Check if a proxy name is unique (when present).
    /// Returns `true` if the name is unique (no conflicts found).
    pub async fn check_proxy_name_unique(
        &self,
        namespace: &str,
        name: &str,
        exclude_id: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let rows: Vec<AnyRow> = if let Some(eid) = exclude_id {
            sqlx::query(
                self.q("SELECT id FROM proxies WHERE namespace = ? AND name = ? AND id != ?"),
            )
            .bind(namespace)
            .bind(name)
            .bind(eid)
            .fetch_all(&self.pool())
            .await?
        } else {
            sqlx::query(self.q("SELECT id FROM proxies WHERE namespace = ? AND name = ?"))
                .bind(namespace)
                .bind(name)
                .fetch_all(&self.pool())
                .await?
        };
        self.check_slow_query("check_proxy_name_unique", start);
        Ok(rows.is_empty())
    }

    /// Check if an upstream name is unique (when present).
    /// Returns `true` if the name is unique (no conflicts found).
    pub async fn check_upstream_name_unique(
        &self,
        namespace: &str,
        name: &str,
        exclude_id: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let rows: Vec<AnyRow> = if let Some(eid) = exclude_id {
            sqlx::query(
                self.q("SELECT id FROM upstreams WHERE namespace = ? AND name = ? AND id != ?"),
            )
            .bind(namespace)
            .bind(name)
            .bind(eid)
            .fetch_all(&self.pool())
            .await?
        } else {
            sqlx::query(self.q("SELECT id FROM upstreams WHERE namespace = ? AND name = ?"))
                .bind(namespace)
                .bind(name)
                .fetch_all(&self.pool())
                .await?
        };
        self.check_slow_query("check_upstream_name_unique", start);
        Ok(rows.is_empty())
    }

    /// Check that a consumer id/username/custom_id combination does not collide
    /// with another consumer's shared identity namespace.
    ///
    /// Point-lookup on `consumer_identity_index` (PK `(namespace,
    /// identity_value)`). A full `consumers` scan would make namespace
    /// admission O(namespace size) under the serialized lease (issue #4234).
    pub async fn check_consumer_identity_unique(
        &self,
        namespace: &str,
        consumer_id: &str,
        username: &str,
        custom_id: Option<&str>,
        exclude_id: Option<&str>,
    ) -> Result<Option<String>, anyhow::Error> {
        let start = Instant::now();
        let candidates = consumer_identity_probe_fields(consumer_id, username, custom_id);
        let values = consumer_identity_values_from_fields(consumer_id, username, custom_id);

        let placeholders = std::iter::repeat_n("?", values.len())
            .collect::<Vec<_>>()
            .join(", ");
        let exclude_filter = if exclude_id.is_some() {
            " AND consumer_id != ?"
        } else {
            ""
        };
        // One typed 409 is enough to reject the batch. LIMIT 1 keeps the
        // datastore from returning identity rows the caller would discard.
        let sql = self.q(&format!(
            "SELECT identity_value, consumer_id \
             FROM consumer_identity_index \
             WHERE namespace = ? \
             AND identity_value IN ({placeholders}){exclude_filter} \
             LIMIT 1"
        ));
        let mut query = sqlx::query(&sql).bind(namespace);
        for value in &values {
            query = query.bind(*value);
        }
        if let Some(exclude_id) = exclude_id {
            query = query.bind(exclude_id);
        }

        if let Some(row) = query.fetch_optional(&self.pool()).await? {
            let identity_value: String = row.try_get("identity_value")?;
            let owner_id: String = row.try_get("consumer_id")?;
            let conflict = self
                .format_indexed_consumer_identity_conflict(
                    namespace,
                    &candidates,
                    &identity_value,
                    &owner_id,
                )
                .await?;
            self.check_slow_query("check_consumer_identity_unique", start);
            return Ok(Some(conflict));
        }

        self.check_slow_query("check_consumer_identity_unique", start);
        Ok(None)
    }

    async fn format_indexed_consumer_identity_conflict(
        &self,
        namespace: &str,
        candidates: &[(&str, &str)],
        identity_value: &str,
        owner_id: &str,
    ) -> Result<String, anyhow::Error> {
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT id, username, custom_id FROM consumers \
             WHERE namespace = ? AND id = ?"))
            .bind(namespace)
            .bind(owner_id)
            .fetch_optional(&self.pool())
            .await?;
        let Some(row) = row else {
            // Index claimed a collision but the owner row is gone. Fail
            // closed rather than treating an inconclusive index hit as unique.
            return Ok(format!(
                "Consumer identity {:?} conflicts with consumer {:?}",
                identity_value, owner_id
            ));
        };
        let existing_id: String = row.try_get("id")?;
        let existing_username: String = row.try_get("username")?;
        let existing_custom_id: Option<String> = row.try_get("custom_id").ok();
        let existing_fields = [
            ("id", Some(existing_id.as_str())),
            ("username", Some(existing_username.as_str())),
            ("custom_id", existing_custom_id.as_deref()),
        ];
        for (candidate_field, candidate_value) in candidates {
            for (existing_field, existing_value) in existing_fields {
                if existing_value == Some(*candidate_value) {
                    return Ok(format_consumer_identity_conflict(
                        candidate_field,
                        candidate_value,
                        existing_field,
                        owner_id,
                    ));
                }
            }
        }
        Ok(format!(
            "Consumer identity {:?} conflicts with consumer {:?}",
            identity_value, owner_id
        ))
    }

    /// Check if a keyauth API key is unique across all consumers.
    /// Returns `true` if the key is unique (no conflicts found).
    ///
    pub async fn check_keyauth_key_unique(
        &self,
        namespace: &str,
        api_key: &str,
        exclude_consumer_id: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let credential_hash = credential_value_hash(api_key);
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT consumer_id FROM consumer_credential_index \
                 WHERE namespace = ? AND credential_type = ? AND credential_hash = ?"))
            .bind(namespace)
            .bind("keyauth")
            .bind(credential_hash)
            .fetch_optional(&self.pool())
            .await?;
        let is_unique = match row {
            Some(row) => {
                let consumer_id: String = row.try_get("consumer_id")?;
                exclude_consumer_id == Some(consumer_id.as_str())
            }
            None => true,
        };
        self.check_slow_query("check_keyauth_key_unique", start);
        Ok(is_unique)
    }

    /// Check that an mTLS identity is not already used by another consumer.
    ///
    /// `consumer_credential_index` is authoritative: every SQL consumer writer
    /// (create, update, batch/restore, namespace rename) writes the trimmed
    /// identity hash in the same transaction as `consumers.credentials`, and
    /// its primary key lets only one consumer hold a hash. A point lookup is
    /// therefore equivalent to scanning the stored credentials. Matching is
    /// exact here; only san_dns plugin candidates apply ASCII case folding.
    pub async fn check_mtls_identity_unique(
        &self,
        namespace: &str,
        mtls_identity: &str,
        exclude_consumer_id: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let credential_hash = credential_value_hash(canonical_mtls_identity(mtls_identity));
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT consumer_id FROM consumer_credential_index \
                 WHERE namespace = ? AND credential_type = ? AND credential_hash = ?"))
            .bind(namespace)
            .bind("mtls_auth")
            .bind(credential_hash)
            .fetch_optional(&self.pool())
            .await?;
        let is_unique = match row {
            Some(row) => {
                let consumer_id: String = row.try_get("consumer_id")?;
                exclude_consumer_id == Some(consumer_id.as_str())
            }
            None => true,
        };
        self.check_slow_query("check_mtls_identity_unique", start);
        Ok(is_unique)
    }

    /// Check if an upstream with the given ID exists in `namespace`.
    /// Returns `true` only when the row is in the requested namespace.
    ///
    /// The `namespace` filter is mandatory: cross-namespace references would
    /// pass admin validation but silently 502 at runtime because the proxy
    /// load path filters upstreams by namespace.
    pub async fn check_upstream_exists(
        &self,
        upstream_id: &str,
        namespace: &str,
    ) -> Result<bool, anyhow::Error> {
        let start = Instant::now();
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT id FROM upstreams WHERE id = ? AND namespace = ?"))
                .bind(upstream_id)
                .bind(namespace)
                .fetch_optional(&self.pool())
                .await?;
        self.check_slow_query("check_upstream_exists", start);
        Ok(row.is_some())
    }

    /// See [`DatabaseBackend::list_proxy_subset_references`]. Served by
    /// `idx_proxies_ns_upstream_id`.
    pub async fn list_proxy_subset_references(
        &self,
        namespace: &str,
        upstream_id: &str,
    ) -> Result<Vec<ProxySubsetReference>, anyhow::Error> {
        let start = Instant::now();
        let rows: Vec<AnyRow> = sqlx::query(self.q(PROXY_SUBSET_REFERENCES_SQL))
            .bind(namespace)
            .bind(upstream_id)
            .fetch_all(&self.pool())
            .await?;
        self.check_slow_query("list_proxy_subset_references", start);
        let mut references = Vec::with_capacity(rows.len());
        for row in &rows {
            if let Some(subset) = optional_utf8_text_column(row, "upstream_subset")? {
                references.push(ProxySubsetReference {
                    proxy_id: row.try_get("id")?,
                    subset,
                });
            }
        }
        references.sort_unstable();
        Ok(references)
    }

    /// Validate that a proxy's plugin associations reference existing
    /// proxy-scoped plugin configs targeted at the same proxy, and that the
    /// resolved plugin names remain unique for that proxy.
    ///
    /// Plugin configs are resolved only within `namespace`. References to
    /// plugin_configs in a different namespace surface as
    /// `non-existent plugin_config '<id>'` errors so admin validation
    /// cannot admit cross-namespace pollution.
    pub async fn validate_proxy_plugin_associations(
        &self,
        proxy_id: &str,
        namespace: &str,
        associations: &[PluginAssociation],
    ) -> Result<Vec<String>, anyhow::Error> {
        if associations.is_empty() {
            return Ok(Vec::new());
        }

        let mut requested_ids = Vec::with_capacity(associations.len());
        let mut seen_assoc_ids: HashSet<&str> = HashSet::new();
        let mut errors = Vec::new();

        for assoc in associations {
            if !seen_assoc_ids.insert(assoc.plugin_config_id.as_str()) {
                errors.push(format!(
                    "Proxy {:?} references plugin_config {:?} more than once",
                    proxy_id, assoc.plugin_config_id
                ));
            } else {
                requested_ids.push(assoc.plugin_config_id.clone());
            }
        }

        let plugin_refs = self
            .load_plugin_config_refs(
                &requested_ids,
                namespace,
                "validate_proxy_plugin_associations",
            )
            .await?;

        for assoc in associations {
            match plugin_refs.get(assoc.plugin_config_id.as_str()) {
                Some(plugin) => match plugin.scope {
                    PluginScope::Global => {
                        errors.push(format!(
                            "Proxy {:?} references plugin_config {:?} with scope `global` — proxy \
                             associations may only reference proxy-scoped or proxy_group-scoped \
                             plugin configs",
                            proxy_id, plugin.id
                        ));
                        continue;
                    }
                    PluginScope::Proxy => {
                        if plugin.proxy_id.as_deref() != Some(proxy_id) {
                            errors.push(format!(
                                "Proxy {:?} references plugin_config {:?} targeted to proxy {:?}",
                                proxy_id,
                                plugin.id,
                                plugin.proxy_id.as_deref().unwrap_or("<none>")
                            ));
                        }
                    }
                    PluginScope::ProxyGroup => {
                        if plugin.proxy_id.is_some() {
                            errors.push(format!(
                                "Proxy {:?} references proxy_group plugin_config {:?} with \
                                 proxy_id {:?}",
                                proxy_id,
                                plugin.id,
                                plugin.proxy_id.as_deref().unwrap_or("<none>")
                            ));
                        }
                    }
                },
                None => errors.push(format!(
                    "Proxy {:?} references non-existent plugin_config {:?}",
                    proxy_id, assoc.plugin_config_id
                )),
            }
        }

        Ok(errors)
    }

    // ---- Incremental Polling ----

    pub async fn latest_change_sequence(&self, namespace: &str) -> Result<u64, anyhow::Error> {
        if self
            .latest_change_sequence_test_fault
            .load(Ordering::Acquire)
        {
            anyhow::bail!("latest_change_sequence test fault");
        }
        let row = sqlx::query(
            self.q("SELECT COALESCE(MAX(sequence), 0) AS max_sequence FROM config_changes WHERE namespace = ?"),
        )
        .bind(namespace)
        .fetch_one(&self.pool())
        .await?;
        let max_sequence: i64 = row.try_get("max_sequence")?;
        Ok(max_sequence.max(0) as u64)
    }

    pub async fn latest_global_change_sequence(&self) -> Result<u64, anyhow::Error> {
        // All-scope mesh revision cannot use store-wide MAX(sequence). With
        // per-namespace sequence locks, a later-committed lower sequence in
        // another namespace does not advance MAX, so a mesh DP would observe
        // Same revision with different content. The sum of each namespace's
        // high-water mark is strictly monotonic when any namespace advances
        // and still includes deleted namespaces whose change-log rows remain.
        let rows = sqlx::query(self.q("SELECT COALESCE(MAX(sequence), 0) AS max_sequence \
             FROM config_changes GROUP BY namespace"))
        .fetch_all(&self.pool())
        .await?;
        let mut total: u64 = 0;
        for row in rows {
            let ns_max: i64 = row.try_get("max_sequence")?;
            if ns_max < 0 {
                anyhow::bail!("config change sequence is out of range");
            }
            total = total.checked_add(ns_max as u64).ok_or_else(|| {
                anyhow::anyhow!("all-scope config-change sequence overflowed u64")
            })?;
        }
        Ok(total)
    }

    /// Load only resources referenced by durable change records after `after_sequence`.
    pub async fn load_incremental_config(
        &self,
        namespace: &str,
        after_sequence: u64,
    ) -> Result<IncrementalResult, anyhow::Error> {
        let start = Instant::now();
        let poll_timestamp = UtcTimestamp::now();
        // Run change-log cursor checks, change-log reads, and every point-load
        // (including `proxies` + `proxy_plugins`) inside one REPEATABLE READ
        // snapshot transaction so a concurrent delete/update cannot produce a
        // torn read (for example loading a proxy row with empty `proxy_plugins`).
        let mut tx = self.pool().begin().await?;
        self.configure_full_load_snapshot(&mut tx).await?;

        self.ensure_change_cursor_available(&mut tx, namespace, after_sequence)
            .await?;
        let changes = self
            .load_config_changes_after(&mut tx, namespace, after_sequence)
            .await?;
        self.ensure_change_cursor_available(&mut tx, namespace, after_sequence)
            .await?;

        if changes.is_empty() {
            tx.commit().await?;
            self.check_slow_query("load_incremental_config", start);
            return Ok(IncrementalResult {
                added_or_modified_proxies: Vec::new(),
                removed_proxy_ids: Vec::new(),
                added_or_modified_consumers: Vec::new(),
                removed_consumer_ids: Vec::new(),
                added_or_modified_plugin_configs: Vec::new(),
                removed_plugin_config_ids: Vec::new(),
                added_or_modified_upstreams: Vec::new(),
                removed_upstream_ids: Vec::new(),
                sequence_cursor: after_sequence,
                poll_timestamp,
            });
        }

        let sequence_cursor = changes
            .iter()
            .map(|change| change.sequence)
            .max()
            .unwrap_or(after_sequence);
        let mut proxy_ops = HashMap::new();
        let mut consumer_ops = HashMap::new();
        let mut plugin_config_ops = HashMap::new();
        let mut upstream_ops = HashMap::new();
        let mut gateway_trust_bundle_changed = false;

        for change in changes {
            if change.operation != "upsert" && change.operation != "delete" {
                warn!(
                    "Ignoring `config_changes` row with unknown `operation`; \
                     `operation`, `resource_type`, and `resource_id` values withheld"
                );
                continue;
            }
            match change.resource_type.as_str() {
                "proxy" => {
                    proxy_ops.insert(change.resource_id, change.operation);
                }
                "consumer" => {
                    consumer_ops.insert(change.resource_id, change.operation);
                }
                "plugin_config" => {
                    plugin_config_ops.insert(change.resource_id, change.operation);
                }
                "upstream" => {
                    upstream_ops.insert(change.resource_id, change.operation);
                }
                GATEWAY_TRUST_BUNDLE_RESOURCE_TYPE => {
                    gateway_trust_bundle_changed = true;
                }
                _ => {
                    warn!(
                        "Ignoring `config_changes` row with unknown `resource_type`; \
                         `resource_type` and `resource_id` values withheld"
                    );
                }
            }
        }

        // Consumer changes ride the delta only while the published consumer
        // set has nothing quarantined; otherwise a delete or update may have
        // to rehydrate a stripped credential (issue #6060).
        if !consumer_ops.is_empty() && !self.consumer_quarantine.allows_consumer_deltas(namespace) {
            return Err(anyhow::Error::new(
                crate::config::db_backend::IncrementalFullReloadRequired::for_consumer_changes(
                    namespace,
                ),
            ));
        }

        // Trust rotations/revocations escalate to a full reload so the snapshot
        // and its `trust_bundles_json` side channel are published from one
        // authoritative read (issue #3727). Checked before any point-load so a
        // trust-only batch costs a single decision, not a round trip.
        if gateway_trust_bundle_changed {
            return Err(anyhow::Error::new(
                crate::config::db_backend::IncrementalFullReloadRequired::for_gateway_trust_bundle_changes(
                    namespace,
                ),
            ));
        }

        let (proxy_upserts, mut removed_proxy_ids) = Self::split_change_ops(proxy_ops);
        let (consumer_upserts, mut removed_consumer_ids) = Self::split_change_ops(consumer_ops);
        // Point-load consumers first: an upsert carrying a credential that
        // quarantine judges across consumers escalates before any other
        // resource is loaded.
        let added_or_modified_consumers = self
            .load_consumers_by_ids(&mut tx, namespace, &consumer_upserts)
            .await?;
        if added_or_modified_consumers
            .iter()
            .any(consumer_change_requires_authoritative_reload)
        {
            return Err(anyhow::Error::new(
                crate::config::db_backend::IncrementalFullReloadRequired::for_consumer_changes(
                    namespace,
                ),
            ));
        }
        let (plugin_config_upserts, mut removed_plugin_config_ids) =
            Self::split_change_ops(plugin_config_ops);
        let (upstream_upserts, mut removed_upstream_ids) = Self::split_change_ops(upstream_ops);

        let mut added_or_modified_proxies = self
            .load_proxies_by_ids(&mut tx, namespace, &proxy_upserts)
            .await?;
        let loaded_proxy_ids: HashSet<String> = added_or_modified_proxies
            .iter()
            .map(|proxy| proxy.id.clone())
            .collect();
        removed_proxy_ids.extend(
            proxy_upserts
                .iter()
                .filter(|id| !loaded_proxy_ids.contains(*id))
                .cloned(),
        );

        let loaded_consumer_ids: HashSet<String> = added_or_modified_consumers
            .iter()
            .map(|consumer| consumer.id.clone())
            .collect();
        removed_consumer_ids.extend(
            consumer_upserts
                .iter()
                .filter(|id| !loaded_consumer_ids.contains(*id))
                .cloned(),
        );
        let removed_consumer_ids = removed_consumer_ids
            .into_iter()
            .map(|id| NamespacedResourceId::new(namespace, id))
            .collect();

        let mut added_or_modified_plugin_configs = self
            .load_plugin_configs_by_ids(&mut tx, namespace, &plugin_config_upserts)
            .await?;
        let loaded_plugin_config_ids: HashSet<String> = added_or_modified_plugin_configs
            .iter()
            .map(|config| config.id.clone())
            .collect();
        removed_plugin_config_ids.extend(
            plugin_config_upserts
                .iter()
                .filter(|id| !loaded_plugin_config_ids.contains(*id))
                .cloned(),
        );

        let mut added_or_modified_upstreams = self
            .load_upstreams_by_ids(&mut tx, namespace, &upstream_upserts)
            .await?;
        tx.commit().await?;
        let loaded_upstream_ids: HashSet<String> = added_or_modified_upstreams
            .iter()
            .map(|upstream| upstream.id.clone())
            .collect();
        removed_upstream_ids.extend(
            upstream_upserts
                .iter()
                .filter(|id| !loaded_upstream_ids.contains(*id))
                .cloned(),
        );

        for p in &mut added_or_modified_proxies {
            p.api_spec_id = None;
        }
        for u in &mut added_or_modified_upstreams {
            u.api_spec_id = None;
        }
        for pc in &mut added_or_modified_plugin_configs {
            pc.api_spec_id = None;
        }

        let removed_proxy_ids = removed_proxy_ids
            .into_iter()
            .map(|id| NamespacedResourceId::new(namespace, id))
            .collect();
        let removed_plugin_config_ids = removed_plugin_config_ids
            .into_iter()
            .map(|id| NamespacedResourceId::new(namespace, id))
            .collect();
        let removed_upstream_ids = removed_upstream_ids
            .into_iter()
            .map(|id| NamespacedResourceId::new(namespace, id))
            .collect();

        let result = IncrementalResult {
            added_or_modified_proxies,
            removed_proxy_ids,
            added_or_modified_consumers,
            removed_consumer_ids,
            added_or_modified_plugin_configs,
            removed_plugin_config_ids,
            added_or_modified_upstreams,
            removed_upstream_ids,
            sequence_cursor,
            poll_timestamp,
        };

        if result.is_empty() {
            debug!(
                "Incremental poll: no resource changes after sequence {}",
                after_sequence
            );
        } else {
            info!(
                "Incremental poll through sequence {}: {} proxies, {} consumers, {} plugins, {} upstreams changed; {} proxies, {} consumers, {} plugins, {} upstreams removed",
                result.sequence_cursor,
                result.added_or_modified_proxies.len(),
                result.added_or_modified_consumers.len(),
                result.added_or_modified_plugin_configs.len(),
                result.added_or_modified_upstreams.len(),
                result.removed_proxy_ids.len(),
                result.removed_consumer_ids.len(),
                result.removed_plugin_config_ids.len(),
                result.removed_upstream_ids.len(),
            );
        }

        self.check_slow_query("load_incremental_config", start);
        Ok(result)
    }

    async fn ensure_change_cursor_available(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        after_sequence: u64,
    ) -> Result<(), anyhow::Error> {
        let row = sqlx::query(
            self.q("SELECT retained_sequence FROM config_change_retention WHERE namespace = ?"),
        )
        .bind(namespace)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some(row) = row {
            let retained_sequence: i64 = row.try_get("retained_sequence")?;
            let retained_sequence = retained_sequence.max(0) as u64;
            if after_sequence < retained_sequence {
                return Err(crate::config::db_backend::ChangeLogCursorUnusable::error(
                    format!(
                        "config change cursor {after_sequence} for namespace {namespace:?} is behind \
                     retained sequence {retained_sequence}"
                    ),
                ));
            }
        }
        Ok(())
    }

    async fn load_config_changes_after(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        after_sequence: u64,
    ) -> Result<Vec<ConfigChangeRecord>, anyhow::Error> {
        if after_sequence > i64::MAX as u64 {
            anyhow::bail!("config change cursor exceeds SQL BIGINT range");
        }
        // Page by sequence so each query stays bounded while a large batch
        // still applies as a delta; only a backlog past the cap falls back to
        // a full reload (issue #6058).
        let max_rows = crate::config::db_backend::change_log_max_rows(namespace);
        let page_rows = crate::config::db_backend::CHANGE_LOG_PAGE_ROWS.min(max_rows);
        let mut changes = Vec::new();
        let mut page_after = after_sequence;
        loop {
            let rows = sqlx::query(self.q(
                "SELECT sequence, resource_type, resource_id, operation \
                 FROM config_changes \
                 WHERE namespace = ? AND sequence > ? \
                 ORDER BY sequence ASC \
                 LIMIT ?",
            ))
            .bind(namespace)
            .bind(page_after as i64)
            .bind(page_rows as i64)
            .fetch_all(&mut **tx)
            .await?;
            let page_len = rows.len();
            for row in rows {
                let sequence: i64 = row.try_get("sequence")?;
                let sequence = sequence.max(0) as u64;
                page_after = page_after.max(sequence);
                changes.push(ConfigChangeRecord {
                    sequence,
                    resource_type: row.try_get("resource_type")?,
                    resource_id: row.try_get("resource_id")?,
                    operation: row.try_get("operation")?,
                });
            }
            if changes.len() >= max_rows {
                return Err(crate::config::db_backend::ChangeLogCursorUnusable::error(
                    format!(
                        "config change batch for namespace {namespace:?} reached limit {max_rows}; \
                     forcing full reload"
                    ),
                ));
            }
            if page_len < page_rows {
                break;
            }
        }
        Ok(changes)
    }

    fn split_change_ops(ops: HashMap<String, String>) -> (Vec<String>, Vec<String>) {
        let mut upserts = Vec::new();
        let mut deletes = Vec::new();
        for (id, op) in ops {
            if op == "delete" {
                deletes.push(id);
            } else {
                upserts.push(id);
            }
        }
        upserts.sort();
        deletes.sort();
        (upserts, deletes)
    }

    async fn load_proxies_by_ids(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        ids: &[String],
    ) -> Result<Vec<Proxy>, anyhow::Error> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut rows = Vec::new();
        for chunk in ids.chunks(Self::ASSOCIATION_LOOKUP_CHUNK_SIZE) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql = self.q(&format!(
                "SELECT * FROM proxies WHERE namespace = ? AND id IN ({})",
                placeholders
            ));
            let mut query = sqlx::query(&sql).bind(namespace);
            for id in chunk {
                query = query.bind(id);
            }
            rows.extend(query.fetch_all(&mut **tx).await?);
        }

        let changed_ids: Vec<String> = rows
            .iter()
            .filter_map(|r| r.try_get::<String, _>("id").ok())
            .collect();
        let mut plugins_by_proxy = self
            .load_proxy_plugin_associations_for_proxy_ids_tx(
                tx,
                namespace,
                &changed_ids,
                "load_incremental_config",
            )
            .await?;

        let mut proxies = Vec::with_capacity(rows.len());
        for row in &rows {
            let id: String = row.try_get("id")?;
            let plugins = plugins_by_proxy.remove(&id).unwrap_or_default();
            let mut proxy = row_to_proxy(row, id, plugins)?;
            // Match get_proxy / full-load admission: compiled_stream_match and
            // host canonicalization are serde-skipped / derived, so incremental
            // point-loads must normalize before publishing the delta.
            proxy.normalize_fields();
            proxies.push(proxy);
        }
        Self::ensure_no_unmatched_proxy_plugin_associations(
            "load_incremental_config",
            &plugins_by_proxy,
        )?;
        Ok(proxies)
    }

    async fn load_consumers_by_ids(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        ids: &[String],
    ) -> Result<Vec<Consumer>, anyhow::Error> {
        let rows = self
            .load_rows_by_ids(tx, "consumers", namespace, ids, "load_consumers_by_ids")
            .await?;
        let mut consumers = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut consumer = row_to_consumer(row)?;
            consumer.normalize_fields();
            consumers.push(consumer);
        }
        Ok(consumers)
    }

    async fn load_plugin_configs_by_ids(
        &self,
        conn: &mut sqlx::AnyConnection,
        namespace: &str,
        ids: &[String],
    ) -> Result<Vec<PluginConfig>, anyhow::Error> {
        let rows = self
            .load_rows_by_ids(
                conn,
                "plugin_configs",
                namespace,
                ids,
                "load_plugin_configs_by_ids",
            )
            .await?;
        let mut configs = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut plugin_config = row_to_plugin_config(row)?;
            plugin_config.normalize_fields();
            configs.push(plugin_config);
        }
        Ok(configs)
    }

    async fn load_upstreams_by_ids(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        ids: &[String],
    ) -> Result<Vec<Upstream>, anyhow::Error> {
        let rows = self
            .load_rows_by_ids(tx, "upstreams", namespace, ids, "load_upstreams_by_ids")
            .await?;
        let mut upstreams = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut upstream = row_to_upstream(row)?;
            upstream.normalize_fields();
            upstreams.push(upstream);
        }
        Ok(upstreams)
    }

    async fn load_rows_by_ids(
        &self,
        conn: &mut sqlx::AnyConnection,
        table: &'static str,
        namespace: &str,
        ids: &[String],
        operation: &'static str,
    ) -> Result<Vec<AnyRow>, anyhow::Error> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let start = Instant::now();
        let mut rows = Vec::new();
        for chunk in ids.chunks(Self::ASSOCIATION_LOOKUP_CHUNK_SIZE) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql = self.q(&format!(
                "SELECT * FROM {} WHERE namespace = ? AND id IN ({})",
                table, placeholders
            ));
            let mut query = sqlx::query(&sql).bind(namespace);
            for id in chunk {
                query = query.bind(id);
            }
            rows.extend(query.fetch_all(&mut *conn).await?);
        }
        self.check_slow_query(operation, start);
        Ok(rows)
    }

    async fn select_resource_ids_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        table: &'static str,
        namespace: &str,
        extra_predicate: Option<(&'static str, &str)>,
        lock_rows: bool,
    ) -> Result<Vec<String>, anyhow::Error> {
        let lock_clause = if lock_rows && self.db_type != "sqlite" {
            " FOR UPDATE"
        } else {
            ""
        };
        let sql = if let Some((column, _)) = extra_predicate {
            self.q(&format!(
                "SELECT id FROM {} WHERE namespace = ? AND {} = ?{}",
                table, column, lock_clause
            ))
        } else {
            self.q(&format!(
                "SELECT id FROM {} WHERE namespace = ?{}",
                table, lock_clause
            ))
        };
        let mut query = sqlx::query(&sql).bind(namespace);
        if let Some((_, value)) = extra_predicate {
            query = query.bind(value);
        }
        let rows = query.fetch_all(&mut **tx).await?;
        rows.iter()
            .map(|row| row.try_get("id").map_err(anyhow::Error::from))
            .collect()
    }

    async fn use_delete_capture_snapshot_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<(), anyhow::Error> {
        // PostgreSQL defaults to READ COMMITTED, where a namespace-wide DELETE
        // can see rows committed after the pre-scan used for change logging.
        // Callers must invoke this immediately after `begin()` — Postgres
        // rejects SET TRANSACTION after any other statement in the transaction.
        if self.db_type == "postgres" {
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut **tx)
                .await?;
        }
        Ok(())
    }

    async fn record_config_change_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        resource_type: &str,
        resource_id: &str,
        operation: &str,
    ) -> Result<(), anyhow::Error> {
        self.lock_config_change_sequence_tx(tx, namespace).await?;
        self.insert_config_change_rows_tx(tx, resource_type, operation, &[(namespace, resource_id)])
            .await
    }

    /// Insert one change row per `(namespace, resource_id)` pair WITHOUT taking
    /// the namespace change-sequence lock. Rows take their sequence in slice
    /// order.
    ///
    /// Only for callers that already hold [`Self::lock_config_change_sequences_tx`]
    /// for every namespace in this transaction: the batch insert helpers, whose
    /// callers lock every item's namespace in sorted order first, and the
    /// namespace clear and rename. Re-taking the lock per row cost an upsert
    /// plus `SELECT ... FOR UPDATE` (or an SQLite `UPDATE`) for every one of up
    /// to thousands of rows (issue #7209). Everyone else uses
    /// [`Self::record_config_change_tx`].
    async fn insert_config_change_rows_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        resource_type: &str,
        operation: &str,
        resources: &[(&str, &str)],
    ) -> Result<(), anyhow::Error> {
        const COLUMNS: usize = 5;
        let created_at = crate::time_compat::UtcTimestamp::now().to_rfc3339();
        let mut rows_by_namespace: BTreeMap<&str, i64> = BTreeMap::new();
        for chunk in resources.chunks(Self::MULTI_ROW_INSERT_MAX_BINDS / COLUMNS) {
            let sql = self.multi_row_insert_sql(
                "config_changes \
                 (namespace, resource_type, resource_id, operation, created_at)",
                COLUMNS,
                chunk.len(),
            );
            let mut query = sqlx::query(&sql);
            for (namespace, resource_id) in chunk {
                query = query
                    .bind(*namespace)
                    .bind(resource_type)
                    .bind(*resource_id)
                    .bind(operation)
                    .bind(&created_at);
                *rows_by_namespace.entry(*namespace).or_default() += 1;
            }
            query.execute(&mut **tx).await?;
        }
        // Track per-namespace change volume on the already-locked sequence
        // row so compaction cadence does not depend on global sequence
        // divisibility (which breaks under alternating namespaces, batches, or
        // multi-primary auto_increment_increment).
        for (namespace, rows) in rows_by_namespace {
            sqlx::query(self.q("UPDATE config_change_locks \
                 SET changes_since_compaction = changes_since_compaction + ? \
                 WHERE lock_name = ?"))
            .bind(rows)
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
        }
        Ok(())
    }

    /// Record a config change and return the durable sequence the backend
    /// assigned it (issue #3727).
    ///
    /// `config_changes.sequence` is a database-assigned auto-increment key that
    /// is never reused, and [`Self::lock_config_change_sequence_tx`] — taken
    /// inside [`Self::record_config_change_tx`] on this namespace's lock row and
    /// held for the rest of this transaction — is the only way a row reaches
    /// the table. No other transaction can therefore commit a change row for
    /// this namespace between the insert above and the read below, which makes
    /// `MAX(sequence)` for the namespace exactly the row this call just wrote.
    ///
    /// This is the monotonic source gateway trust-bundle revisions come from:
    /// it advances on every mutation *including a delete*, so a delete/recreate
    /// pair can never hand a recreated record a revision a stale client still
    /// holds.
    async fn record_config_change_returning_sequence_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        resource_type: &str,
        resource_id: &str,
        operation: &str,
    ) -> Result<u64, anyhow::Error> {
        self.record_config_change_tx(tx, namespace, resource_type, resource_id, operation)
            .await?;
        let row = sqlx::query(self.q("SELECT COALESCE(MAX(sequence), 0) AS max_sequence \
             FROM config_changes WHERE namespace = ?"))
        .bind(namespace)
        .fetch_one(&mut **tx)
        .await?;
        let sequence: i64 = row.try_get("max_sequence")?;
        // Checked, never clamped: a sequence that is not a positive signed
        // BIGINT is not the monotonic key the revision contract assumes, and
        // substituting a default would reintroduce revision reuse.
        if sequence < 1 {
            anyhow::bail!("config change sequence is out of range");
        }
        Ok(sequence as u64)
    }

    async fn compact_config_changes_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
    ) -> Result<(), anyhow::Error> {
        self.compact_config_changes_with_limits_tx(
            tx,
            namespace,
            Self::CHANGE_LOG_RETAIN_PER_NAMESPACE,
            Self::CHANGE_LOG_COMPACTION_STRIDE,
        )
        .await
    }

    async fn compact_config_changes_with_limits_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        retain_per_namespace: u64,
        compaction_stride: u64,
    ) -> Result<(), anyhow::Error> {
        // Gate compaction on the per-namespace counter maintained on the
        // already-locked `config_change_locks` row. Unlike gating on global
        // `sequence % STRIDE`, this fires deterministically under alternating
        // multi-tenant writes, multi-row batches, and multi-primary
        // `auto_increment_increment` topologies.
        let lock_row = sqlx::query(
            self.q("SELECT changes_since_compaction FROM config_change_locks WHERE lock_name = ?"),
        )
        .bind(namespace)
        .fetch_optional(&mut **tx)
        .await?;
        let changes_since_compaction = match lock_row {
            Some(row) => row.try_get::<i64, _>("changes_since_compaction")?.max(0) as u64,
            None => return Ok(()),
        };
        if changes_since_compaction < compaction_stride.max(1) {
            return Ok(());
        }
        sqlx::query(
            self.q(
                "UPDATE config_change_locks SET changes_since_compaction = 0 WHERE lock_name = ?",
            ),
        )
        .bind(namespace)
        .execute(&mut **tx)
        .await?;

        // Two separate single-row indexed endpoint seeks (`ORDER BY sequence
        // DESC/ASC LIMIT 1`) rather than `SELECT MIN(...), MAX(...)`: SQLite's
        // single-aggregate min/max optimization only fires for one endpoint
        // aggregate, so separate LIMIT 1 queries stay O(log N) across SQLite,
        // PostgreSQL, and MySQL alike.
        let max_row = sqlx::query(self.q("SELECT sequence FROM config_changes \
             WHERE namespace = ? \
             ORDER BY sequence DESC \
             LIMIT 1"))
        .bind(namespace)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(max_row) = max_row else {
            return Ok(());
        };
        let max_sequence = max_row.try_get::<i64, _>("sequence")?.max(0) as u64;
        if max_sequence <= retain_per_namespace {
            return Ok(());
        }
        let min_row = sqlx::query(self.q("SELECT sequence FROM config_changes \
             WHERE namespace = ? \
             ORDER BY sequence ASC \
             LIMIT 1"))
        .bind(namespace)
        .fetch_optional(&mut **tx)
        .await?;
        let min_sequence = match min_row {
            Some(row) => row.try_get::<i64, _>("sequence")?.max(0) as u64,
            None => return Ok(()),
        };
        if max_sequence.saturating_sub(min_sequence) < retain_per_namespace {
            return Ok(());
        }
        // Compute the cutoff strictly within `namespace` so a busy tenant
        // advancing the global auto-increment sequence cannot evict a quieter
        // tenant's rows.
        let cutoff_row = sqlx::query(self.q("SELECT sequence FROM config_changes \
             WHERE namespace = ? \
             ORDER BY sequence DESC \
             LIMIT 1 OFFSET ?"))
        .bind(namespace)
        .bind(retain_per_namespace as i64)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(cutoff_row) = cutoff_row else {
            return Ok(());
        };
        let retained_sequence: i64 = cutoff_row.try_get("sequence")?;
        if retained_sequence <= 0 {
            return Ok(());
        }
        sqlx::query(self.q("DELETE FROM config_changes WHERE namespace = ? AND sequence <= ?"))
            .bind(namespace)
            .bind(retained_sequence)
            .execute(&mut **tx)
            .await?;
        let upsert_sql = self.config_change_retention_upsert_sql();
        sqlx::query(&upsert_sql)
            .bind(namespace)
            .bind(retained_sequence)
            .bind(crate::time_compat::UtcTimestamp::now().to_rfc3339())
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    /// Test-only helper exposing bounded retention/stride compaction for
    /// external unit tests without needing to insert 100k change rows.
    #[doc(hidden)]
    pub async fn compact_config_changes_with_limits_for_test(
        &self,
        namespace: &str,
        retain_per_namespace: u64,
        compaction_stride: u64,
    ) -> Result<(), anyhow::Error> {
        let mut tx = self.begin_write_tx().await?;
        self.lock_config_change_sequence_tx(&mut tx, namespace)
            .await?;
        self.compact_config_changes_with_limits_tx(
            &mut tx,
            namespace,
            retain_per_namespace,
            compaction_stride,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Load `(id, scope, proxy_id)` for each plugin_config ID **within
    /// `namespace`**. Rows whose namespace does not match are filtered out
    /// at the SQL layer, so callers using the result map to validate
    /// references will report rows in other namespaces as missing.
    async fn load_plugin_config_refs(
        &self,
        ids: &[String],
        namespace: &str,
        operation: &str,
    ) -> Result<PluginConfigRefs, anyhow::Error> {
        let pool = self.pool();
        self.load_plugin_config_refs_from_pool(ids, namespace, operation, &pool)
            .await
    }

    async fn load_plugin_config_refs_from_pool(
        &self,
        ids: &[String],
        namespace: &str,
        operation: &str,
        pool: &AnyPool,
    ) -> Result<PluginConfigRefs, anyhow::Error> {
        if ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }

        let mut plugin_refs = std::collections::HashMap::new();
        for chunk in ids.chunks(Self::ASSOCIATION_LOOKUP_CHUNK_SIZE) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let sql = self.q(&format!(
                "SELECT id, scope, proxy_id FROM plugin_configs WHERE namespace = ? AND id IN ({})",
                placeholders
            ));

            let mut query = sqlx::query(&sql);
            query = query.bind(namespace);
            for id in chunk {
                query = query.bind(id);
            }

            let rows = query.fetch_all(pool).await.map_err(|e| {
                Self::proxy_plugin_reference_lookup_error(operation, namespace, None, e)
            })?;
            for row in rows {
                let id: String = row.try_get("id").map_err(|e| {
                    Self::proxy_plugin_reference_lookup_error(operation, namespace, Some("id"), e)
                })?;
                let scope_raw: String = row.try_get("scope").map_err(|e| {
                    Self::proxy_plugin_reference_lookup_error(
                        operation,
                        namespace,
                        Some("scope"),
                        e,
                    )
                })?;
                // Strict: an unknown stored scope must not widen a proxy-scoped
                // plugin to global (issue #7192).
                let scope = parse_plugin_scope(&scope_raw).map_err(|reason| {
                    anyhow::Error::new(ProxyPluginAssociationLoadError::new(format!(
                        "operation={} resource=proxy_plugins namespace={} \
                         column=plugin_configs.scope: {}",
                        operation, namespace, reason
                    )))
                })?;
                let proxy_id = row
                    .try_get::<Option<String>, _>("proxy_id")
                    .map_err(|e| {
                        Self::proxy_plugin_reference_lookup_error(
                            operation,
                            namespace,
                            Some("proxy_id"),
                            e,
                        )
                    })?
                    .filter(|id| !id.trim().is_empty());
                plugin_refs.insert(
                    id.clone(),
                    PluginConfigRef {
                        id,
                        scope,
                        proxy_id,
                    },
                );
            }
        }

        Ok(plugin_refs)
    }

    /// Maximum records per database transaction for batch operations.
    /// Keeps transaction WAL/redo log size manageable and reduces lock hold time.
    const BATCH_CHUNK_SIZE: usize = 1000;
    const ASSOCIATION_LOOKUP_CHUNK_SIZE: usize = 500;
    /// Bind parameters per multi-row `INSERT`. Below every supported engine's
    /// limit, including the 999 of older SQLite builds.
    const MULTI_ROW_INSERT_MAX_BINDS: usize = 900;
    /// Bound bytes per multi-row consumer `INSERT`, so grouping rows stays well
    /// below a small MySQL `max_allowed_packet`. A single larger consumer
    /// still goes out alone, as it always has.
    const MULTI_ROW_INSERT_MAX_BYTES: usize = 256 * 1024;
    /// Ids per ordered policy-neighborhood read. One statement orders the
    /// whole neighborhood by the database's collation, like the full load;
    /// beyond this many ids the chunks are each ordered. Stays under SQLite's
    /// 32,766 and PostgreSQL/MySQL's 65,535 bind-parameter limits.
    const ORDERED_NEIGHBORHOOD_CHUNK_SIZE: usize = 10_000;
    const CHANGE_LOG_RETAIN_PER_NAMESPACE: u64 = 100_000;
    const CHANGE_LOG_COMPACTION_STRIDE: u64 = 1_024;

    /// Fallback page size used only when no runtime override has been set
    /// via `set_full_load_page_size()`. Matches the default for
    /// `FERRUM_DB_FULL_LOAD_PAGE_SIZE`.
    const DEFAULT_FULL_LOAD_PAGE_SIZE: i64 = 10_000;

    /// Batch-create multiple proxies without their plugin associations,
    /// chunked into transactions of [`BATCH_CHUNK_SIZE`] for large-scale
    /// imports. Associations are written afterwards by
    /// [`Self::batch_attach_proxy_plugins`], once the referenced plugin
    /// configs exist.
    pub async fn batch_create_proxies_without_plugins(
        &self,
        proxies: &[Proxy],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        let start = Instant::now();
        if proxies.is_empty() {
            return Ok(0);
        }
        let mut total = 0usize;
        for chunk in proxies.chunks(Self::BATCH_CHUNK_SIZE) {
            total += self.batch_create_proxies_chunk(chunk, mode).await?;
        }
        self.check_slow_query("batch_create_proxies_without_plugins", start);
        Ok(total)
    }

    /// Insert a single chunk of proxies in one transaction.
    async fn batch_create_proxies_chunk(
        &self,
        proxies: &[Proxy],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        let mut tx = self.begin_write_tx().await?;
        let mut admission_namespaces: Vec<&str> = proxies
            .iter()
            .map(|proxy| proxy.namespace.as_str())
            .collect();
        admission_namespaces.sort_unstable();
        admission_namespaces.dedup();
        for namespace in &admission_namespaces {
            self.lock_mtls_dns_admission_for_owner_tx(&mut tx, namespace, mode.guard_owner())
                .await?;
        }
        self.lock_config_change_sequences_tx(&mut tx, &admission_namespaces)
            .await?;
        let mut touched_namespaces = HashSet::new();
        self.insert_proxies_in_tx(&mut tx, proxies, mode, &mut touched_namespaces)
            .await?;

        if mode.validates_mtls_dns() {
            for namespace in &admission_namespaces {
                self.validate_namespace_admission_tx(&mut tx, namespace)
                    .await?;
            }
        }
        for namespace in &touched_namespaces {
            self.compact_config_changes_tx(&mut tx, namespace).await?;
        }
        let count = proxies.len();
        tx.commit().await?;
        Ok(count)
    }

    /// The rows one proxy's route can conflict with share this key.
    fn route_bucket_key(proxy: &Proxy) -> (&str, Option<u16>, Option<&str>) {
        (
            proxy.namespace.as_str(),
            proxy.listen_port,
            proxy.listen_path.as_deref(),
        )
    }

    /// Insert one chunk of proxies into a caller-owned transaction, without
    /// their plugin associations.
    ///
    /// Shared by the chunk-per-transaction import path and the
    /// single-transaction atomic batch graph write so both write identical rows
    /// and change records. Associations are attached in a later phase, once
    /// the referenced plugin configs exist. The caller owns the namespace
    /// admission lock, the post-write admission re-validation, change-log
    /// compaction, and the commit.
    async fn insert_proxies_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        proxies: &[Proxy],
        mode: &BatchConfigWriteMode,
        touched_namespaces: &mut HashSet<String>,
    ) -> Result<(), anyhow::Error> {
        let insert_sql = self.q(Self::PROXY_INSERT_SQL);

        // The same decision as `ensure_proxy_route_unique_tx` per proxy, but
        // each route bucket is locked and read once. Many proxies commonly
        // share one path and differ by host, and re-reading the bucket for
        // each of them made a large import quadratic. A bucket's hosts are kept
        // only while a later proxy of this chunk still needs them, so a chunk
        // of proxies on distinct paths keeps none.
        let mut route_buckets: HashMap<_, (usize, Option<RouteBucketHosts>)> = HashMap::new();
        for proxy in proxies {
            // A replayed snapshot may hold routes that already conflicted, so
            // its proxies are in no bucket and are not checked.
            if !mode.replays_snapshot() && !proxy.effective_scheme().is_stream() {
                route_buckets
                    .entry(Self::route_bucket_key(proxy))
                    .or_default()
                    .0 += 1;
            }
        }

        for proxy in proxies {
            // A stream proxy and a replayed proxy are in no bucket.
            if let Some((remaining, bucket)) = route_buckets.get_mut(&Self::route_bucket_key(proxy))
                && !proxy.effective_scheme().is_stream()
            {
                *remaining -= 1;
                match bucket {
                    Some(hosts) => {
                        if hosts.overlaps(&proxy.hosts) {
                            anyhow::bail!(PROXY_ROUTE_CONFLICT_ERROR);
                        }
                    }
                    None => {
                        let rows = self
                            .lock_and_check_route_bucket_tx(&mut *tx, proxy, None)
                            .await?;
                        if *remaining > 0 {
                            *bucket = Some(Self::route_bucket_hosts(
                                proxy.listen_path.as_deref(),
                                &rows,
                            )?);
                        }
                    }
                }
                // Only read again after this proxy's insert succeeded: any
                // failure below abandons the transaction and this map with it.
                if *remaining == 0 {
                    *bucket = None;
                } else if let Some(hosts) = bucket {
                    hosts.add(proxy.hosts.clone());
                }
            }

            let circuit_breaker_json = proxy
                .circuit_breaker
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let retry_json = proxy
                .retry
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let response_body_mode_str = match proxy.response_body_mode {
                ResponseBodyMode::Buffer => "buffer",
                ResponseBodyMode::Stream => "stream",
            };
            let hosts_json = serde_json::to_string(&proxy.hosts)?;
            let stream_match_json = serialize_stream_match(proxy)?;

            sqlx::query(&insert_sql)
                .bind(serde_json::to_string(&proxy.labels)?)
                .bind(&proxy.id)
                .bind(&proxy.namespace)
                .bind(&proxy.name)
                .bind(&hosts_json)
                .bind(&proxy.listen_path)
                .bind(proxy.effective_scheme().to_scheme_str())
                .bind(&proxy.backend_host)
                .bind(proxy.backend_port as i32)
                .bind(&proxy.backend_path)
                .bind(if proxy.strip_listen_path { 1i32 } else { 0 })
                .bind(if proxy.preserve_host_header { 1i32 } else { 0 })
                .bind(proxy.backend_connect_timeout_ms as i64)
                .bind(proxy.backend_read_timeout_ms as i64)
                .bind(proxy.backend_write_timeout_ms as i64)
                .bind(&proxy.backend_tls_client_cert_path)
                .bind(&proxy.backend_tls_client_key_path)
                .bind(if proxy.backend_tls_verify_server_cert {
                    1i32
                } else {
                    0
                })
                .bind(&proxy.backend_tls_server_ca_cert_path)
                .bind(&proxy.dns_override)
                .bind(proxy.dns_cache_ttl_seconds.map(|v| v as i64))
                .bind(match proxy.auth_mode {
                    AuthMode::Multi => "multi",
                    _ => "single",
                })
                .bind(&proxy.upstream_id)
                .bind(&circuit_breaker_json)
                .bind(&retry_json)
                .bind(response_body_mode_str)
                .bind(proxy.pool_idle_timeout_seconds.map(|v| v as i64))
                .bind(
                    proxy
                        .pool_enable_http_keep_alive
                        .map(|v| if v { 1i32 } else { 0 }),
                )
                .bind(proxy.pool_enable_http2.map(|v| if v { 1i32 } else { 0 }))
                .bind(proxy.pool_tcp_keepalive_seconds.map(|v| v as i64))
                .bind(
                    proxy
                        .pool_http2_keep_alive_interval_seconds
                        .map(|v| v as i64),
                )
                .bind(
                    proxy
                        .pool_http2_keep_alive_timeout_seconds
                        .map(|v| v as i64),
                )
                .bind(
                    proxy
                        .pool_http2_initial_stream_window_size
                        .map(|v| v as i64),
                )
                .bind(
                    proxy
                        .pool_http2_initial_connection_window_size
                        .map(|v| v as i64),
                )
                .bind(
                    proxy
                        .pool_http2_adaptive_window
                        .map(|v| if v { 1i32 } else { 0 }),
                )
                .bind(proxy.pool_http2_max_frame_size.map(|v| v as i64))
                .bind(proxy.pool_http2_max_concurrent_streams.map(|v| v as i64))
                .bind(proxy.pool_http3_connections_per_backend.map(|v| v as i64))
                .bind(proxy.listen_port.map(|v| v as i32))
                .bind(if proxy.frontend_tls { 1i32 } else { 0 })
                .bind(if proxy.passthrough { 1i32 } else { 0 })
                .bind(proxy.udp_idle_timeout_seconds as i64)
                .bind(proxy.tcp_idle_timeout_seconds.map(|v| v as i64))
                .bind(proxy.websocket_idle_timeout_seconds.map(|v| v as i64))
                .bind(proxy.websocket_permessage_deflate.as_str())
                .bind(if proxy.allow_path_parameters { 1i32 } else { 0 })
                .bind(
                    proxy
                        .allowed_methods
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()?,
                )
                .bind(if proxy.allowed_ws_origins.is_empty() {
                    None
                } else {
                    Some(serde_json::to_string(&proxy.allowed_ws_origins)?)
                })
                .bind(
                    proxy
                        .udp_max_response_amplification_factor
                        .map(|v| v as f64),
                )
                .bind(
                    proxy
                        .stream_proxy_protocol
                        .map(|v| if v { 1i32 } else { 0 }),
                )
                .bind(proxy.backend_proxy_protocol.map(|v| v.as_str()))
                .bind(&stream_match_json)
                .bind(&proxy.upstream_subset)
                .bind(proxy.created_at.to_rfc3339())
                .bind(proxy.updated_at.to_rfc3339())
                .execute(&mut **tx)
                .await?;

            touched_namespaces.insert(proxy.namespace.clone());
        }
        let changes: Vec<(&str, &str)> = proxies
            .iter()
            .map(|proxy| (proxy.namespace.as_str(), proxy.id.as_str()))
            .collect();
        self.insert_config_change_rows_tx(&mut *tx, "proxy", "upsert", &changes)
            .await
    }

    pub async fn batch_attach_proxy_plugins(
        &self,
        proxies: &[Proxy],
        mode: &BatchConfigWriteMode,
    ) -> Result<(), anyhow::Error> {
        let start = Instant::now();
        if proxies.is_empty() {
            return Ok(());
        }

        for chunk in proxies.chunks(Self::BATCH_CHUNK_SIZE) {
            let mut tx = self.begin_write_tx().await?;
            let mut admission_namespaces: Vec<&str> =
                chunk.iter().map(|proxy| proxy.namespace.as_str()).collect();
            admission_namespaces.sort_unstable();
            admission_namespaces.dedup();
            for namespace in &admission_namespaces {
                self.lock_mtls_dns_admission_for_owner_tx(&mut tx, namespace, mode.guard_owner())
                    .await?;
            }
            self.lock_config_change_sequences_tx(&mut tx, &admission_namespaces)
                .await?;
            let mut touched_namespaces = HashSet::new();
            self.attach_proxy_plugins_in_tx(&mut tx, chunk, &mut touched_namespaces)
                .await?;
            if mode.validates_mtls_dns() {
                for namespace in &admission_namespaces {
                    self.validate_namespace_admission_tx(&mut tx, namespace)
                        .await?;
                }
            }
            for namespace in &touched_namespaces {
                self.compact_config_changes_tx(&mut tx, namespace).await?;
            }
            tx.commit().await?;
        }

        self.check_slow_query("batch_attach_proxy_plugins", start);
        Ok(())
    }

    /// Attach one chunk of proxy↔plugin associations inside a caller-owned
    /// transaction. Idempotent per association, so a retry of the same graph
    /// re-attaches nothing.
    async fn attach_proxy_plugins_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        proxies: &[Proxy],
        touched_namespaces: &mut HashSet<String>,
    ) -> Result<(), anyhow::Error> {
        let assoc_exists_sql = self.q("SELECT 1 FROM proxy_plugins \
             WHERE namespace = ? AND proxy_id = ? AND plugin_config_id = ? LIMIT 1");
        let assoc_sql = self.q(
            "INSERT INTO proxy_plugins (namespace, proxy_id, plugin_config_id) VALUES (?, ?, ?)",
        );
        let touch_proxy_sql =
            self.q("UPDATE proxies SET updated_at = ? WHERE id = ? AND namespace = ?");
        let mut seen = HashSet::new();
        // `(namespace, id)`, ordered so the change log does not depend on hashing.
        let mut touched_proxies: BTreeSet<(&str, &str)> = BTreeSet::new();
        for proxy in proxies {
            for assoc in &proxy.plugins {
                // Proxy and plugin-config ids are unique per namespace only, so
                // the dedupe key carries the namespace like `touched_proxies`.
                if !seen.insert((
                    proxy.namespace.as_str(),
                    proxy.id.as_str(),
                    assoc.plugin_config_id.as_str(),
                )) {
                    continue;
                }
                let already_attached = sqlx::query(&assoc_exists_sql)
                    .bind(&proxy.namespace)
                    .bind(&proxy.id)
                    .bind(&assoc.plugin_config_id)
                    .fetch_optional(&mut **tx)
                    .await?
                    .is_some();
                if already_attached {
                    continue;
                }
                sqlx::query(&assoc_sql)
                    .bind(&proxy.namespace)
                    .bind(&proxy.id)
                    .bind(&assoc.plugin_config_id)
                    .execute(&mut **tx)
                    .await?;
                touched_proxies.insert((proxy.namespace.as_str(), proxy.id.as_str()));
                touched_namespaces.insert(proxy.namespace.clone());
            }
        }
        if !touched_proxies.is_empty() {
            let touch_ts = crate::time_compat::UtcTimestamp::now().to_rfc3339();
            for (namespace, proxy_id) in &touched_proxies {
                sqlx::query(&touch_proxy_sql)
                    .bind(&touch_ts)
                    .bind(*proxy_id)
                    .bind(*namespace)
                    .execute(&mut **tx)
                    .await?;
            }
            let changes: Vec<(&str, &str)> = touched_proxies.into_iter().collect();
            self.insert_config_change_rows_tx(&mut *tx, "proxy", "upsert", &changes)
                .await?;
        }
        Ok(())
    }

    /// Batch-create multiple consumers, chunked into transactions of
    /// [`BATCH_CHUNK_SIZE`] for large-scale imports.
    pub async fn batch_create_consumers(
        &self,
        consumers: &[Consumer],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        let start = Instant::now();
        if consumers.is_empty() {
            return Ok(0);
        }
        let mut total = 0usize;
        for chunk in consumers.chunks(Self::BATCH_CHUNK_SIZE) {
            total += self.batch_create_consumers_chunk(chunk, mode).await?;
        }
        self.check_slow_query("batch_create_consumers", start);
        Ok(total)
    }

    /// Insert a single chunk of consumers in one transaction.
    async fn batch_create_consumers_chunk(
        &self,
        consumers: &[Consumer],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        let mut tx = self.begin_write_tx().await?;
        let mut admission_namespaces: Vec<&str> = consumers
            .iter()
            .map(|consumer| consumer.namespace.as_str())
            .collect();
        admission_namespaces.sort_unstable();
        admission_namespaces.dedup();
        for namespace in &admission_namespaces {
            self.lock_mtls_dns_admission_for_owner_tx(&mut tx, namespace, mode.guard_owner())
                .await?;
        }
        self.lock_config_change_sequences_tx(&mut tx, &admission_namespaces)
            .await?;
        let mut touched_namespaces = HashSet::new();
        self.insert_consumers_in_tx(&mut tx, consumers, &mut touched_namespaces)
            .await?;

        if mode.validates_mtls_dns() {
            for namespace in &admission_namespaces {
                self.validate_mtls_dns_admission_tx(&mut tx, namespace)
                    .await?;
            }
        }
        for namespace in &touched_namespaces {
            self.compact_config_changes_tx(&mut tx, namespace).await?;
        }
        let count = consumers.len();
        tx.commit().await?;
        Ok(count)
    }

    /// Insert one chunk of consumers into a caller-owned transaction, including
    /// the credential and identity index rows that must be written
    /// transactionally with every consumer.
    async fn insert_consumers_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        consumers: &[Consumer],
        touched_namespaces: &mut HashSet<String>,
    ) -> Result<(), anyhow::Error> {
        let mut remaining = consumers;
        while !remaining.is_empty() {
            let (rows, serialized) = Self::next_consumer_insert_group(remaining)?;
            let (group, rest) = remaining.split_at(rows);
            remaining = rest;

            let sql = self.multi_row_insert_sql(
                "consumers (labels, id, namespace, username, custom_id, credentials, acl_groups, created_at, updated_at)",
                Self::CONSUMER_INSERT_COLUMNS,
                rows,
            );
            let mut query = sqlx::query(&sql);
            for (consumer, json) in group.iter().zip(&serialized) {
                query = query
                    .bind(&json.labels)
                    .bind(&consumer.id)
                    .bind(&consumer.namespace)
                    .bind(&consumer.username)
                    .bind(&consumer.custom_id)
                    .bind(&json.credentials)
                    .bind(&json.acl_groups)
                    .bind(consumer.created_at.to_rfc3339())
                    .bind(consumer.updated_at.to_rfc3339());
            }
            query.execute(&mut **tx).await?;
            self.insert_consumer_credential_index_tx(&mut *tx, group)
                .await?;
            self.insert_consumer_identity_index_tx(&mut *tx, group)
                .await?;
            let changes: Vec<(&str, &str)> = group
                .iter()
                .map(|consumer| (consumer.namespace.as_str(), consumer.id.as_str()))
                .collect();
            self.insert_config_change_rows_tx(&mut *tx, "consumer", "upsert", &changes)
                .await?;
            for consumer in group {
                if !touched_namespaces.contains(&consumer.namespace) {
                    touched_namespaces.insert(consumer.namespace.clone());
                }
            }
        }

        Ok(())
    }

    const CONSUMER_INSERT_COLUMNS: usize = 9;

    /// How many consumers at the front of the non-empty `consumers` share the
    /// next multi-row insert, with their serialized JSON columns. Every value
    /// the row binds counts toward the byte limit.
    fn next_consumer_insert_group(
        consumers: &[Consumer],
    ) -> Result<(usize, Vec<ConsumerJsonColumns>), anyhow::Error> {
        /// Two RFC 3339 timestamps with nanoseconds and offset.
        const TIMESTAMP_BYTES: usize = 2 * 35;
        let mut serialized = Vec::new();
        let mut bytes = 0usize;
        for consumer in consumers
            .iter()
            .take(Self::MULTI_ROW_INSERT_MAX_BINDS / Self::CONSUMER_INSERT_COLUMNS)
        {
            let json = ConsumerJsonColumns {
                labels: serde_json::to_string(&consumer.labels)?,
                credentials: serde_json::to_string(&consumer.credentials)?,
                acl_groups: serde_json::to_string(&consumer.acl_groups)?,
            };
            bytes += json.labels.len()
                + json.credentials.len()
                + json.acl_groups.len()
                + consumer.id.len()
                + consumer.namespace.len()
                + consumer.username.len()
                + consumer.custom_id.as_ref().map_or(0, String::len)
                + TIMESTAMP_BYTES;
            if !serialized.is_empty() && bytes > Self::MULTI_ROW_INSERT_MAX_BYTES {
                break;
            }
            serialized.push(json);
        }
        Ok((serialized.len(), serialized))
    }

    /// Batch-create multiple plugin configs. Graph-aware batches stay in one
    /// transaction so a later insert failure cannot strand a referrer or its
    /// schema definition; unrelated large imports retain bounded chunks.
    pub async fn batch_create_plugin_configs(
        &self,
        configs: &[PluginConfig],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        let start = Instant::now();
        if configs.is_empty() {
            return Ok(0);
        }
        let (graph_configs, unrelated_configs): (Vec<_>, Vec<_>) = configs
            .iter()
            .cloned()
            .partition(crate::plugins::transaction_log_schema::is_enabled_config_graph_participant);
        let mut total = 0usize;
        if !graph_configs.is_empty() {
            total += self
                .batch_create_plugin_configs_chunk(&graph_configs, mode)
                .await?;
        }
        for chunk in unrelated_configs.chunks(Self::BATCH_CHUNK_SIZE) {
            total += self.batch_create_plugin_configs_chunk(chunk, mode).await?;
        }
        self.check_slow_query("batch_create_plugin_configs", start);
        Ok(total)
    }

    /// Insert a single chunk of plugin configs in one transaction.
    async fn batch_create_plugin_configs_chunk(
        &self,
        configs: &[PluginConfig],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        let mut tx = self.begin_write_tx().await?;
        let mut admission_namespaces: Vec<&str> = configs
            .iter()
            .map(|config| config.namespace.as_str())
            .collect();
        admission_namespaces.sort_unstable();
        admission_namespaces.dedup();
        for namespace in &admission_namespaces {
            self.lock_mtls_dns_admission_for_owner_tx(&mut tx, namespace, mode.guard_owner())
                .await?;
        }
        self.lock_config_change_sequences_tx(&mut tx, &admission_namespaces)
            .await?;
        let mut touched_namespaces = HashSet::new();
        self.insert_plugin_configs_in_tx(&mut tx, configs, &mut touched_namespaces)
            .await?;

        if mode.validates_mtls_dns() {
            for namespace in &admission_namespaces {
                self.validate_namespace_admission_tx(&mut tx, namespace)
                    .await?;
            }
        }
        for namespace in &touched_namespaces {
            self.compact_config_changes_tx(&mut tx, namespace).await?;
        }
        let count = configs.len();
        tx.commit().await?;
        Ok(count)
    }

    /// Insert one chunk of plugin configs into a caller-owned transaction,
    /// including the proxy-scoped association row each one implies.
    async fn insert_plugin_configs_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        configs: &[PluginConfig],
        touched_namespaces: &mut HashSet<String>,
    ) -> Result<(), anyhow::Error> {
        let sql = self.q("INSERT INTO plugin_configs (labels, id, namespace, plugin_name, config, scope, proxy_id, enabled, priority_override, trigger_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
        let assoc_sql = self.q(
            "INSERT INTO proxy_plugins (namespace, proxy_id, plugin_config_id) VALUES (?, ?, ?)",
        );

        // Each proxy that gains an association, once, in first-seen order.
        let mut attached_proxies: Vec<(&str, &str)> = Vec::new();
        let mut attached_proxies_seen: HashSet<(&str, &str)> = HashSet::new();
        for pc in configs {
            let config_json = serde_json::to_string(&pc.config)?;
            let scope_str = match pc.scope {
                PluginScope::Proxy => "proxy",
                PluginScope::ProxyGroup => "proxy_group",
                PluginScope::Global => "global",
            };
            sqlx::query(&sql)
                .bind(serde_json::to_string(&pc.labels)?)
                .bind(&pc.id)
                .bind(&pc.namespace)
                .bind(&pc.plugin_name)
                .bind(&config_json)
                .bind(scope_str)
                .bind(&pc.proxy_id)
                .bind(if pc.enabled { 1i32 } else { 0 })
                .bind(pc.priority_override.map(|v| v as i32))
                .bind(plugin_config_trigger_json(pc)?)
                .bind(pc.created_at.to_rfc3339())
                .bind(pc.updated_at.to_rfc3339())
                .execute(&mut **tx)
                .await?;

            if let Some(proxy_id) = pc.implied_proxy_association() {
                sqlx::query(&assoc_sql)
                    .bind(&pc.namespace)
                    .bind(proxy_id)
                    .bind(&pc.id)
                    .execute(&mut **tx)
                    .await?;
                if attached_proxies_seen.insert((pc.namespace.as_str(), proxy_id)) {
                    attached_proxies.push((pc.namespace.as_str(), proxy_id));
                }
            }
            touched_namespaces.insert(pc.namespace.clone());
        }
        self.insert_config_change_rows_tx(&mut *tx, "proxy", "upsert", &attached_proxies)
            .await?;
        let changes: Vec<(&str, &str)> = configs
            .iter()
            .map(|pc| (pc.namespace.as_str(), pc.id.as_str()))
            .collect();
        self.insert_config_change_rows_tx(&mut *tx, "plugin_config", "upsert", &changes)
            .await
    }

    /// Batch-create multiple upstreams, chunked into transactions of
    /// [`BATCH_CHUNK_SIZE`] for large-scale imports.
    pub async fn batch_create_upstreams(
        &self,
        upstreams: &[Upstream],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        let start = Instant::now();
        if upstreams.is_empty() {
            return Ok(0);
        }
        let mut total = 0usize;
        for chunk in upstreams.chunks(Self::BATCH_CHUNK_SIZE) {
            total += self.batch_create_upstreams_chunk(chunk, mode).await?;
        }
        self.check_slow_query("batch_create_upstreams", start);
        Ok(total)
    }

    /// Insert a single chunk of upstreams in one transaction.
    async fn batch_create_upstreams_chunk(
        &self,
        upstreams: &[Upstream],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        let mut tx = self.begin_write_tx().await?;
        let mut admission_namespaces: Vec<&str> = upstreams
            .iter()
            .map(|upstream| upstream.namespace.as_str())
            .collect();
        admission_namespaces.sort_unstable();
        admission_namespaces.dedup();
        for namespace in &admission_namespaces {
            self.lock_mtls_dns_admission_for_owner_tx(&mut tx, namespace, mode.guard_owner())
                .await?;
        }
        self.lock_config_change_sequences_tx(&mut tx, &admission_namespaces)
            .await?;
        let mut touched_namespaces = HashSet::new();
        self.insert_upstreams_in_tx(&mut tx, upstreams, &mut touched_namespaces)
            .await?;

        for namespace in &touched_namespaces {
            self.compact_config_changes_tx(&mut tx, namespace).await?;
        }
        let count = upstreams.len();
        tx.commit().await?;
        Ok(count)
    }

    /// Insert one chunk of upstreams into a caller-owned transaction.
    async fn insert_upstreams_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        upstreams: &[Upstream],
        touched_namespaces: &mut HashSet<String>,
    ) -> Result<(), anyhow::Error> {
        let sql = self.q("INSERT INTO upstreams (labels, id, namespace, name, targets, algorithm, hash_on, hash_on_cookie_config, health_checks, service_discovery, subsets, backend_tls_client_cert_path, backend_tls_client_key_path, backend_tls_verify_server_cert, backend_tls_server_ca_cert_path, backend_tls_sni, backend_tls_san_allow_list, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");

        for upstream in upstreams {
            let targets_json = serde_json::to_string(&upstream.targets)?;
            let algo_json = serde_json::to_string(&upstream.algorithm)?;
            let algo_str = algo_json.trim_matches('"');
            let hash_on_cookie_config_json = upstream
                .hash_on_cookie_config
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let health_checks_json = upstream
                .health_checks
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let service_discovery_json = upstream
                .service_discovery
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let subsets_json = upstream
                .subsets
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let backend_tls_san_allow_list_json =
                upstream_backend_tls_san_allow_list_json(upstream)?;
            sqlx::query(&sql)
                .bind(serde_json::to_string(&upstream.labels)?)
                .bind(&upstream.id)
                .bind(&upstream.namespace)
                .bind(&upstream.name)
                .bind(&targets_json)
                .bind(algo_str)
                .bind(&upstream.hash_on)
                .bind(&hash_on_cookie_config_json)
                .bind(&health_checks_json)
                .bind(&service_discovery_json)
                .bind(&subsets_json)
                .bind(&upstream.backend_tls_client_cert_path)
                .bind(&upstream.backend_tls_client_key_path)
                .bind(upstream.backend_tls_verify_server_cert as i32)
                .bind(&upstream.backend_tls_server_ca_cert_path)
                .bind(&upstream.backend_tls_sni)
                .bind(&backend_tls_san_allow_list_json)
                .bind(upstream.created_at.to_rfc3339())
                .bind(upstream.updated_at.to_rfc3339())
                .execute(&mut **tx)
                .await?;
            touched_namespaces.insert(upstream.namespace.clone());
        }
        let changes: Vec<(&str, &str)> = upstreams
            .iter()
            .map(|upstream| (upstream.namespace.as_str(), upstream.id.as_str()))
            .collect();
        self.insert_config_change_rows_tx(&mut *tx, "upstream", "upsert", &changes)
            .await
    }

    /// Persist an entire validated batch graph in one transaction.
    ///
    /// Every dependency phase and every bounded chunk inside a phase share this
    /// single transaction, so a failure anywhere — including after a chunk
    /// boundary — rolls the whole graph back and leaves nothing durable
    /// (issue #2401). Chunking survives only to bound how many statements are
    /// prepared and issued at a time; a chunk boundary commits nothing.
    ///
    /// Ordering inside the transaction:
    /// 1. Lock every touched namespace's admission row, so no other namespace
    ///    resource writer can commit until this transaction ends.
    /// 2. Write consumers, then upstreams, then proxies (without associations),
    ///    then plugin configs, then the proxy↔plugin associations.
    /// 3. Re-validate the merged namespace admission graph against this exact
    ///    transaction candidate.
    /// 4. Re-verify the caller's namespace config-admission lease, so a lapsed
    ///    lease aborts instead of committing a graph another writer may have
    ///    invalidated.
    /// 5. Compact the change log and commit once.
    pub async fn batch_create_config_graph_atomically(
        &self,
        graph: &AtomicBatchGraph<'_>,
        mode: &BatchConfigWriteMode,
    ) -> Result<AtomicBatchCounts, anyhow::Error> {
        self.write_config_graph_atomically(graph, mode, None).await
    }

    async fn write_config_graph_atomically(
        &self,
        graph: &AtomicBatchGraph<'_>,
        mode: &BatchConfigWriteMode,
        restore: Option<&ConditionalNamespaceRestore<'_>>,
    ) -> Result<AtomicBatchCounts, anyhow::Error> {
        let start = Instant::now();
        if graph.is_empty() && restore.is_none() {
            return Ok(AtomicBatchCounts::default());
        }
        let (fault, chunk_size_override) =
            crate::config::batch_atomicity::atomic_batch_test_overrides(graph.namespace);
        let chunk_size = chunk_size_override.unwrap_or(Self::BATCH_CHUNK_SIZE);
        // The override registry already rejects zero, but `chunks(0)` panics,
        // so clamp rather than trust it.
        let chunk_size = chunk_size.max(1);
        let admission_namespaces = graph.admission_namespaces();

        let mut tx = self.begin_write_tx().await?;
        if restore.is_some() {
            self.use_delete_capture_snapshot_tx(&mut tx).await?;
            if self.db_type == "mysql" {
                let isolation = Self::mysql_transaction_isolation(&mut tx).await?;
                if !Self::is_mysql_repeatable_read(&isolation) {
                    anyhow::bail!("MySQL conditional restore requires REPEATABLE READ isolation");
                }
            }
            // Pin the live lease before establishing the resource snapshot.
            // The Admin keeper has handed renewal to this transaction. A row
            // lock prevents takeover even if the original TTL elapses, and the
            // commit gate renews only this pinned owner and generation.
            let lease = graph
                .admission_lease
                .as_ref()
                .ok_or(BatchAdmissionLeaseLost)?;
            self.verify_namespace_config_admission_lease_tx(&mut tx, graph.namespace, lease)
                .await?;
        }
        for namespace in &admission_namespaces {
            self.lock_mtls_dns_admission_for_owner_tx(&mut tx, namespace, mode.guard_owner())
                .await?;
        }
        self.lock_config_change_sequences_tx(&mut tx, &admission_namespaces)
            .await?;
        if let Some(restore) = restore {
            let current = self
                .conditional_namespace_snapshot_tx(
                    &mut tx,
                    graph.namespace,
                    Some(&crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS),
                )
                .await?;
            if current.digest()? != restore.expected {
                return Err(anyhow::Error::new(NamespacePreconditionFailed));
            }
            crate::config::batch_atomicity::pause_conditional_restore_for_test(graph.namespace)
                .await;
            self.delete_all_resources_in_tx(&mut tx, graph.namespace, mode)
                .await?;
        }
        let mut touched_namespaces = HashSet::new();

        Self::check_atomic_batch_fault(fault, AtomicBatchPhase::Consumers, 0)?;
        for (index, chunk) in graph.consumers.chunks(chunk_size).enumerate() {
            self.insert_consumers_in_tx(&mut tx, chunk, &mut touched_namespaces)
                .await?;
            Self::check_atomic_batch_fault(fault, AtomicBatchPhase::Consumers, index + 1)?;
        }

        Self::check_atomic_batch_fault(fault, AtomicBatchPhase::Upstreams, 0)?;
        for (index, chunk) in graph.upstreams.chunks(chunk_size).enumerate() {
            self.insert_upstreams_in_tx(&mut tx, chunk, &mut touched_namespaces)
                .await?;
            Self::check_atomic_batch_fault(fault, AtomicBatchPhase::Upstreams, index + 1)?;
        }

        Self::check_atomic_batch_fault(fault, AtomicBatchPhase::Proxies, 0)?;
        for (index, chunk) in graph.proxies.chunks(chunk_size).enumerate() {
            // Associations are attached in their own phase below so a plugin
            // config submitted in the same graph is already present.
            self.insert_proxies_in_tx(&mut tx, chunk, mode, &mut touched_namespaces)
                .await?;
            Self::check_atomic_batch_fault(fault, AtomicBatchPhase::Proxies, index + 1)?;
        }

        Self::check_atomic_batch_fault(fault, AtomicBatchPhase::PluginConfigs, 0)?;
        for (index, chunk) in graph.plugin_configs.chunks(chunk_size).enumerate() {
            self.insert_plugin_configs_in_tx(&mut tx, chunk, &mut touched_namespaces)
                .await?;
            Self::check_atomic_batch_fault(fault, AtomicBatchPhase::PluginConfigs, index + 1)?;
        }

        Self::check_atomic_batch_fault(fault, AtomicBatchPhase::ProxyPluginAssociations, 0)?;
        for (index, chunk) in graph.proxies.chunks(chunk_size).enumerate() {
            self.attach_proxy_plugins_in_tx(&mut tx, chunk, &mut touched_namespaces)
                .await?;
            Self::check_atomic_batch_fault(
                fault,
                AtomicBatchPhase::ProxyPluginAssociations,
                index + 1,
            )?;
        }

        Self::check_atomic_batch_fault(fault, AtomicBatchPhase::AdmissionRevalidation, 0)?;
        if mode.validates_mtls_dns() && graph.requires_post_write_policy_admission() {
            for namespace in &admission_namespaces {
                self.validate_namespace_admission_tx(&mut tx, namespace)
                    .await?;
            }
        }

        if let Some(restore) = restore {
            // Ordinary batch inserts intentionally omit ownership. Restore
            // validated the complete ownership graph before entering this tx.
            for spec in restore.api_specs {
                self.insert_api_spec_tx(&mut tx, spec).await?;
            }
            for (table, rows) in [
                (
                    "proxies",
                    graph
                        .proxies
                        .iter()
                        .map(|p| (&p.id, &p.api_spec_id))
                        .collect::<Vec<_>>(),
                ),
                (
                    "upstreams",
                    graph
                        .upstreams
                        .iter()
                        .map(|p| (&p.id, &p.api_spec_id))
                        .collect(),
                ),
                (
                    "plugin_configs",
                    graph
                        .plugin_configs
                        .iter()
                        .map(|p| (&p.id, &p.api_spec_id))
                        .collect(),
                ),
            ] {
                for (id, spec_id) in rows {
                    if let Some(spec_id) = spec_id {
                        sqlx::query(self.q(&format!(
                            "UPDATE {table} SET api_spec_id = ? WHERE namespace = ? AND id = ?"
                        )))
                        .bind(spec_id)
                        .bind(graph.namespace)
                        .bind(id)
                        .execute(&mut *tx)
                        .await?;
                    }
                }
            }
            if let Some(records) = restore.gateway_trust_bundles {
                if let Some(current) = self
                    .load_gateway_trust_bundle_tx(graph.namespace, &mut tx)
                    .await?
                {
                    sqlx::query(self.q(GATEWAY_TRUST_BUNDLE_DELETE_SQL))
                        .bind(graph.namespace)
                        .bind(&current.id)
                        .execute(&mut *tx)
                        .await?;
                    self.record_config_change_tx(
                        &mut tx,
                        graph.namespace,
                        GATEWAY_TRUST_BUNDLE_RESOURCE_TYPE,
                        &current.id,
                        "delete",
                    )
                    .await?;
                }
                for record in records {
                    let revision = self
                        .record_config_change_returning_sequence_tx(
                            &mut tx,
                            graph.namespace,
                            GATEWAY_TRUST_BUNDLE_RESOURCE_TYPE,
                            &record.id,
                            "upsert",
                        )
                        .await?;
                    let revision = i64::try_from(revision)
                        .map_err(|_| anyhow::anyhow!("Trust revision exceeds BIGINT range"))?;
                    sqlx::query(self.q(GATEWAY_TRUST_BUNDLE_INSERT_SQL))
                        .bind(graph.namespace)
                        .bind(&record.id)
                        .bind(&record.trust_domain)
                        .bind(serde_json::to_string(&record.bundle)?)
                        .bind(revision)
                        .bind(&record.updated_by)
                        .bind(record.created_at.to_rfc3339())
                        .bind(record.updated_at.to_rfc3339())
                        .execute(&mut *tx)
                        .await?;
                }
            }
            // The backup's registry row (issue #7532), behind the same digest
            // comparison and lease pin as every resource above.
            if let Some(description) = &restore.namespace_registry {
                let existing = self.get_namespace_tx(&mut tx, graph.namespace).await?;
                if existing
                    .as_ref()
                    .is_none_or(|record| &record.description != description)
                {
                    let now = UtcTimestamp::now();
                    let mut record = existing.unwrap_or_else(|| {
                        crate::config::namespace_registry::NamespaceRecord::new(
                            graph.namespace.to_string(),
                            None,
                            now,
                        )
                    });
                    record.description = description.clone();
                    record.updated_at = now;
                    self.upsert_namespace_registry_row_tx(
                        &mut tx,
                        graph.namespace,
                        &record,
                        &now.to_rfc3339(),
                    )
                    .await?;
                }
            }
            touched_namespaces.insert(graph.namespace.to_string());
        }

        // Ownership is re-read inside the transaction that is about to commit,
        // while this transaction still holds every touched namespace's
        // admission row. Any writer that could have invalidated the validated
        // graph had to take the lease first, so a matching owner and generation
        // here proves nobody interleaved.
        if restore.is_none()
            && let Some(lease) = graph.admission_lease
        {
            self.verify_namespace_config_admission_lease_tx(&mut tx, graph.namespace, &lease)
                .await?;
        }

        for namespace in &touched_namespaces {
            self.compact_config_changes_tx(&mut tx, namespace).await?;
        }

        // Keep renewal adjacent to commit, after potentially lengthy change-log
        // compaction. The live entry pin remains held throughout both phases.
        if restore.is_some()
            && let Some(lease) = graph.admission_lease
        {
            self.renew_pinned_restore_lease_tx(&mut tx, graph.namespace, &lease)
                .await?;
        }

        Self::check_atomic_batch_fault(fault, AtomicBatchPhase::Commit, 0)?;
        tx.commit().await?;
        self.check_slow_query("batch_create_config_graph_atomically", start);
        Ok(AtomicBatchCounts {
            consumers: graph.consumers.len(),
            upstreams: graph.upstreams.len(),
            proxies: graph.proxies.len(),
            plugin_configs: graph.plugin_configs.len(),
        })
    }

    fn check_atomic_batch_fault(
        fault: Option<AtomicBatchFault>,
        phase: AtomicBatchPhase,
        completed_chunks: usize,
    ) -> Result<(), anyhow::Error> {
        match fault {
            Some(fault) if fault.trips(phase, completed_chunks) => Err(fault.error()),
            _ => Ok(()),
        }
    }

    /// Confirm inside `tx` that `lease` still owns the namespace's config
    /// admission row and has not expired.
    ///
    /// `FOR UPDATE` pins the row until commit so a competing acquirer cannot
    /// take the lease between this check and the commit. SQLite has no
    /// `FOR UPDATE`, but this transaction already holds the database writer
    /// lock (taken by `lock_mtls_dns_admission_for_owner_tx`), which gives the
    /// same exclusion.
    async fn verify_namespace_config_admission_lease_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        lease: &crate::config::batch_atomicity::NamespaceConfigAdmissionLeaseRef<'_>,
    ) -> Result<(), anyhow::Error> {
        let now = self.config_admission_lease_now_sql();
        let for_update = if self.db_type == "sqlite" {
            ""
        } else {
            " FOR UPDATE"
        };
        let sql = self.q(&format!(
            "SELECT 1 FROM config_admission_locks \
             WHERE namespace = ? AND owner = ? AND generation = ? AND expires_at > {now}{for_update}"
        ));
        let generation = i64::try_from(lease.generation).map_err(|_| {
            anyhow::anyhow!("namespace config admission generation is out of range")
        })?;
        let held = sqlx::query(&sql)
            .bind(namespace)
            .bind(lease.owner)
            .bind(generation)
            .fetch_optional(&mut **tx)
            .await?
            .is_some();
        if held {
            Ok(())
        } else {
            Err(anyhow::Error::new(BatchAdmissionLeaseLost).context(format!(
                "namespace {namespace:?} config admission lease generation {generation} was not \
                 held at commit"
            )))
        }
    }

    /// Renew the lease already locked and verified live at restore entry.
    /// Expiry here does not permit takeover: the same row has remained locked
    /// for this entire transaction. Never use this gate without that entry pin.
    async fn renew_pinned_restore_lease_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        lease: &crate::config::batch_atomicity::NamespaceConfigAdmissionLeaseRef<'_>,
    ) -> Result<(), anyhow::Error> {
        let now = self.config_admission_lease_now_sql();
        let sql = self.q(&format!(
            "UPDATE config_admission_locks SET expires_at = {now} + ? \
             WHERE namespace = ? AND owner = ? AND generation = ?"
        ));
        let generation = i64::try_from(lease.generation).map_err(|_| {
            anyhow::anyhow!("namespace config admission generation is out of range")
        })?;
        let result = sqlx::query(&sql)
            .bind(CONFIG_ADMISSION_LEASE_DURATION_MILLIS)
            .bind(namespace)
            .bind(lease.owner)
            .bind(generation)
            .execute(&mut **tx)
            .await?;
        if result.rows_affected() != 1 {
            return Err(anyhow::Error::new(BatchAdmissionLeaseLost));
        }
        Ok(())
    }

    /// Delete all resources from all tables in a single transaction.
    ///
    /// Deletion order respects foreign key constraints:
    /// 1. proxy_plugins (junction table)
    /// 2. plugin_configs (may reference proxies)
    /// 3. proxies (may reference upstreams)
    /// 4. consumer_credential_index
    /// 5. consumer_identity_index
    /// 6. consumers
    /// 7. upstreams
    pub async fn delete_all_resources(
        &self,
        namespace: &str,
        mode: &BatchConfigWriteMode,
    ) -> Result<(), anyhow::Error> {
        let start = Instant::now();
        let mut tx = self.begin_write_tx().await?;
        // PostgreSQL requires SET TRANSACTION before any other statement in the
        // transaction (including the mTLS DNS admission lock queries below).
        self.use_delete_capture_snapshot_tx(&mut tx).await?;
        self.delete_all_resources_in_tx(&mut tx, namespace, mode)
            .await?;
        tx.commit().await?;
        self.check_slow_query("delete_all_resources", start);
        Ok(())
    }

    /// The body of [`Self::delete_all_resources`], written into a transaction
    /// the caller owns.
    ///
    /// Namespace DELETE composes this with the trust bundle, guard rows, and
    /// registry row so the whole tenant removal is one commit — the repository
    /// rule that multi-step SQL CRUD lives in a single `sqlx::Transaction`. The
    /// caller must already have applied
    /// [`Self::use_delete_capture_snapshot_tx`] as the transaction's first
    /// statement.
    async fn delete_all_resources_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        mode: &BatchConfigWriteMode,
    ) -> Result<(), anyhow::Error> {
        self.lock_mtls_dns_admission_for_owner_tx(tx, namespace, mode.guard_owner())
            .await?;
        let proxy_ids = self
            .select_resource_ids_tx(tx, "proxies", namespace, None, true)
            .await?;
        let plugin_config_ids = self
            .select_resource_ids_tx(tx, "plugin_configs", namespace, None, true)
            .await?;
        let consumer_ids = self
            .select_resource_ids_tx(tx, "consumers", namespace, None, true)
            .await?;
        let upstream_ids = self
            .select_resource_ids_tx(tx, "upstreams", namespace, None, true)
            .await?;

        sqlx::query(self.q("DELETE FROM proxy_plugins WHERE namespace = ?"))
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
        sqlx::query(self.q("DELETE FROM plugin_configs WHERE namespace = ?"))
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
        // Delete api_specs BEFORE proxies: the FK cascade (proxy_id → proxies ON
        // DELETE CASCADE) would handle it, but explicit deletion is clearer and
        // matches the Mongo path.  Also ensures cleanup even if FK enforcement is
        // disabled (e.g. SQLite PRAGMA foreign_keys=OFF in recovery scenarios).
        sqlx::query(self.q("DELETE FROM api_specs WHERE namespace = ?"))
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
        sqlx::query(self.q("DELETE FROM proxies WHERE namespace = ?"))
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
        sqlx::query(self.q("DELETE FROM consumer_credential_index WHERE namespace = ?"))
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
        sqlx::query(self.q("DELETE FROM consumer_identity_index WHERE namespace = ?"))
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
        sqlx::query(self.q("DELETE FROM consumers WHERE namespace = ?"))
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
        sqlx::query(self.q("DELETE FROM upstreams WHERE namespace = ?"))
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
        if mode.validates_mtls_dns() {
            self.validate_mtls_dns_admission_tx(tx, namespace).await?;
        }
        // Every row below is in this one namespace: take its change-sequence
        // lock once instead of once per deleted resource (issue #7209).
        self.lock_config_change_sequence_tx(tx, namespace).await?;
        for (resource_type, ids) in [
            ("proxy", &proxy_ids),
            ("plugin_config", &plugin_config_ids),
            ("consumer", &consumer_ids),
            ("upstream", &upstream_ids),
        ] {
            let changes: Vec<(&str, &str)> =
                ids.iter().map(|id| (namespace, id.as_str())).collect();
            self.insert_config_change_rows_tx(tx, resource_type, "delete", &changes)
                .await?;
        }
        self.compact_config_changes_tx(tx, namespace).await?;
        Ok(())
    }

    /// Get a snapshot of the current connection pool.
    ///
    /// Returns an owned clone (cheap — `AnyPool` is `Arc`-based internally).
    /// The returned handle remains valid even if `reconnect()` swaps the pool.
    ///
    /// Under debug builds, a TEST-ONLY fault control (see
    /// [`crate::config::test_db_fault`]) may substitute a pre-closed pool so
    /// admin/poll paths observe ordinary connectivity errors without corrupting
    /// live SQLite mappings. Release builds never take that branch. Not used on
    /// the proxy request hot path.
    pub fn pool(&self) -> AnyPool {
        if let Some(fault_pool) = crate::config::test_db_fault::tripped_fault_pool() {
            return fault_pool;
        }
        self.failover_topology.handle()
    }

    pub fn db_type_str(&self) -> &str {
        &self.db_type
    }

    /// Begin a transaction that WILL write before it commits.
    ///
    /// SQLite's default `BEGIN` is *deferred*: the transaction takes a read
    /// snapshot on its first `SELECT` and only tries to upgrade to the writer
    /// lock at its first write. In WAL mode that upgrade fails immediately with
    /// `SQLITE_BUSY_SNAPSHOT` (extended code 517, "database is locked") when
    /// any other connection committed in between — and `PRAGMA busy_timeout`
    /// does NOT retry that error, because the snapshot the transaction already
    /// read from can never become writable. Every read-then-write path in this
    /// module (a namespace delete that checks occupancy before taking the mTLS
    /// DNS admission lock, for example) is exposed to it the moment a second
    /// connection writes — an admission lease renewal or release is enough.
    ///
    /// `BEGIN IMMEDIATE` takes the writer lock up front, so contention becomes
    /// an ordinary `SQLITE_BUSY` that `busy_timeout` waits out. PostgreSQL and
    /// MySQL take row locks and report a retryable `40001`/`40P01` instead, so
    /// they keep the plain `BEGIN`.
    pub async fn begin_write_tx(
        &self,
    ) -> Result<sqlx::Transaction<'static, sqlx::Any>, sqlx::Error> {
        if self.db_type == "sqlite" {
            self.pool().begin_with("BEGIN IMMEDIATE").await
        } else {
            self.pool().begin().await
        }
    }

    /// Atomically replace the connection pool with a freshly connected one.
    ///
    /// Called by the DB polling loop when DnsCache detects that the database
    /// FQDN now resolves to a different set of IPs, and by DB TLS live reload.
    /// Callers pass the configured primary URL (`FERRUM_DB_URL` effective form).
    /// On success this records primary topology — never label an active
    /// failover URL as primary (failover reconnects use
    /// [`Self::reconnect_for_topology`] with [`DatabaseTopology::Failover`] or
    /// [`Self::try_failover_reconnect`]). The old pool is closed gracefully in
    /// the background — in-flight queries complete normally.
    pub async fn reconnect(&self, db_url: &str) -> Result<(), anyhow::Error> {
        self.reconnect_for_topology(db_url, DatabaseTopology::Primary)
            .await
    }

    /// Reconnect labeling the URL as sticky failover topology.
    ///
    /// Crate-visible so `_test_support` can drive failover publication without
    /// going through [`Self::try_failover_reconnect`]'s primary-first probe.
    pub(crate) async fn reconnect_as_failover(&self, db_url: &str) -> Result<(), anyhow::Error> {
        self.reconnect_for_topology(db_url, DatabaseTopology::Failover)
            .await
    }

    /// Install (or clear) async test hooks around the reconnect transition
    /// write lock. Production leaves this unset.
    pub fn set_reconnect_transition_hooks_for_test(
        &self,
        hooks: Option<SqlReconnectTransitionTestHooks>,
    ) {
        let mut guard = self
            .reconnect_transition_test_hooks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = hooks;
    }

    /// Fail the next [`Self::latest_change_sequence`] reads (issue #3926 tests).
    pub fn set_latest_change_sequence_fault_for_test(&self, fail: bool) {
        self.latest_change_sequence_test_fault
            .store(fail, Ordering::Release);
    }

    /// Make [`DatabaseBackend::ensure_atomic_batch_supported`] refuse, as on
    /// standalone MongoDB, so a test can exercise the non-atomic paths.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn set_atomic_batch_unsupported_for_test(&self, unsupported: bool) {
        self.atomic_batch_unsupported_test_fault
            .store(unsupported, Ordering::Release);
    }

    /// Re-arm the offline-bootstrap deferred-migration flag so reconnect tests
    /// can drive a failback whose deferred migrations fail (issue #7033).
    pub(crate) fn set_migrations_pending_for_test(&self, pending: bool) {
        self.migrations_pending.store(pending, Ordering::Release);
    }

    async fn invoke_reconnect_transition_hook(
        &self,
        select: impl Fn(&SqlReconnectTransitionTestHooks) -> Option<&SqlReconnectTransitionHook>,
        topology: SqlReconnectTopology,
    ) {
        let hook = {
            let guard = self
                .reconnect_transition_test_hooks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.as_ref().and_then(&select).cloned()
        };
        if let Some(hook) = hook {
            hook(topology).await;
        }
    }

    async fn reconnect_for_topology(
        &self,
        db_url: &str,
        topology: DatabaseTopology,
    ) -> Result<(), anyhow::Error> {
        sqlx::any::install_default_drivers();

        // Connect outside the transition write lock so concurrent reconnect
        // attempts can open sockets in parallel; only publication/topology
        // (including deferred migrations) is serialized. Request hot paths
        // never take this lock; Admin mutations take a shared read pin via
        // `acquire_write_topology_permit` instead.
        let new_pool = connect_any_pool_with_timeout(
            self.build_pool_options(),
            db_url,
            &self.db_type,
            self.pool_config.connect_timeout_seconds,
        )
        .await?;

        self.publish_reconnected_pool(db_url, topology, new_pool, None)
            .await
    }

    /// Stage the primary and (when configured) the admin-read replica, then
    /// publish both together so a rejected candidate cannot leave one pool on
    /// new material and the other on old.
    ///
    /// Each staged pool gets the same liveness probe its dedicated sibling
    /// performs (`reconnect_read_replica` for the replica): a pool that
    /// connects but cannot answer `SELECT 1` must not replace a working one.
    async fn reconnect_tls_pools(
        &self,
        db_url: &str,
        replica_url: Option<&str>,
    ) -> Result<(), DbTlsReconnectError> {
        // Symmetry with `reconnect_for_topology` / `reconnect_read_replica`:
        // every reachable store is constructed through a path that already
        // installs the drivers, but this must not depend on that.
        sqlx::any::install_default_drivers();

        let new_pool = connect_any_pool_with_timeout(
            self.build_pool_options(),
            db_url,
            &self.db_type,
            self.pool_config.connect_timeout_seconds,
        )
        .await
        .map_err(|error| DbTlsReconnectError::primary(error.into()))?;
        let new_replica = if let Some(replica_url) = replica_url {
            let replica_pool = connect_any_pool_with_timeout(
                self.build_pool_options(),
                replica_url,
                &self.db_type,
                self.pool_config.connect_timeout_seconds,
            )
            .await
            .map_err(|error| DbTlsReconnectError::read_replica(error.into()))?;
            sqlx::query("SELECT 1")
                .fetch_one(&replica_pool)
                .await
                .map_err(|error| DbTlsReconnectError::read_replica(error.into()))?;
            Some(replica_pool)
        } else {
            None
        };
        self.publish_reconnected_pool(db_url, DatabaseTopology::Primary, new_pool, new_replica)
            .await
            .map_err(DbTlsReconnectError::primary)
    }

    async fn publish_reconnected_pool(
        &self,
        db_url: &str,
        topology: DatabaseTopology,
        new_pool: AnyPool,
        new_replica: Option<AnyPool>,
    ) -> Result<(), anyhow::Error> {
        let topology_kind = match topology {
            DatabaseTopology::Primary => SqlReconnectTopology::Primary,
            DatabaseTopology::Failover => SqlReconnectTopology::Failover,
        };
        self.invoke_reconnect_transition_hook(|hooks| hooks.before_lock.as_ref(), topology_kind)
            .await;
        // Exclusive write lock: waits for in-flight mutation topology pins
        // (shared reads) and serializes concurrent reconnect publishers.
        let _transition_guard = self.reconnect_transition.write().await;

        let primary_failback_permit = match topology {
            DatabaseTopology::Primary => {
                Some(self.failover_topology.ensure_primary_failback_allowed()?)
            }
            DatabaseTopology::Failover => None,
        };
        let next_topology_epoch = crate::config::db_backend::checked_next_config_topology_epoch(
            self.topology_epoch.load(Ordering::Acquire),
        )?;

        // If this store was bootstrapped via `connect_offline_with_pool_config`
        // (backup-file startup with an unreachable DB), migrations never ran.
        // Run them against the *staged* pool before anything is published
        // (issue #7033): a failure then returns with the previous pool, replica
        // and topology all still installed, instead of leaving the new pool
        // live while topology still reports the old side (on a primary
        // failback that let opt-in Admin writes land on the primary while
        // being recorded as failover writes, fencing the next failback). The
        // helper uses a CAS so concurrent callers don't run migrations twice,
        // and restores the flag on failure so a transient error doesn't
        // silently skip migrations forever.
        //
        // The failback permit is then revalidated right before publication: a
        // permit gone stale (an Admin write admitted on failover since the
        // fence check) aborts here with nothing published.
        let staged = async {
            self.maybe_apply_deferred_migrations_on_pool(new_pool.clone())
                .await?;
            if let Some(permit) = primary_failback_permit.as_ref() {
                self.failover_topology.revalidate_primary_failback(permit)?;
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = staged {
            tokio::spawn(async move {
                new_pool.close().await;
            });
            if let Some(new_replica) = new_replica {
                tokio::spawn(async move {
                    new_replica.close().await;
                });
            }
            return Err(error);
        }

        // Nothing below can fail: the pool and its topology are published
        // together under this same lock.

        // A replica only serves reads while the primary is published, so a
        // fresh one is installed before the publication that activates it.
        if let Some(new_replica) = new_replica {
            let old_replica = self.read_replica_pool.swap(Some(Arc::new(new_replica)));
            if let Some(old_replica) = old_replica {
                tokio::spawn(async move {
                    old_replica.close().await;
                });
            }
        }

        // One atomic store publishes the pool AND its topology (issue #7061):
        // `check_write_allowed()` / `admit_write()` can never observe a
        // failover pool while `primary_active` is still true, and a primary
        // pool never goes live while topology still reports failover. Readers
        // that already loaded the old pool keep using it. The primary arm
        // consumes the failback permit checked under this same lock.
        let old_pool = match primary_failback_permit {
            Some(permit) => {
                self.failover_topology
                    .publish_primary(new_pool, permit, &Self::redact_url(db_url))
            }
            None => self
                .failover_topology
                .publish_failover(new_pool, &Self::redact_url(db_url)),
        };
        // Disable and close the configured primary-topology replica once the
        // failover topology is published. Keeping the dormant pool would make
        // it look immediately available on failback and skip the one
        // reconnect that refreshes its connections after the transition.
        // Suppressing AFTER publication closes the race with a concurrent
        // `reconnect_read_replica`: one that installed its pool before this
        // point is removed here, and one that installs later sees failover
        // topology in its own post-install check and removes itself.
        if topology == DatabaseTopology::Failover {
            self.suppress_read_replica_pool();
        }
        self.topology_epoch
            .store(next_topology_epoch, Ordering::Release);
        info!(
            "Database pool reconnected (db_type={}). Old pool closing in background.",
            self.db_type
        );

        // Close old pool gracefully in the background so in-flight queries
        // finish without blocking the polling loop.
        tokio::spawn(async move {
            old_pool.close().await;
        });

        // Test seam: hold the transition after publication so a concurrent
        // failover/primary must wait for this one to release the lock.
        self.invoke_reconnect_transition_hook(|hooks| hooks.while_holding.as_ref(), topology_kind)
            .await;

        Ok(())
    }

    /// Extract the hostname from a database URL, if it contains one.
    ///
    /// Delegates to [`crate::config::db_backend::extract_db_hostname`].
    pub fn extract_db_hostname(db_url: &str) -> Option<String> {
        crate::config::db_backend::extract_db_hostname(db_url)
    }

    /// Connect to the primary database, trying failover URLs if the primary fails.
    ///
    /// Tries the primary URL first. If it fails and failover URLs are provided,
    /// tries each in order. The first successful connection is used. Migrations
    /// are run on the connected database.
    pub async fn connect_with_failover(
        db_type: &str,
        primary_url: &str,
        failover_urls: &[String],
        pool_config: DbPoolConfig,
    ) -> Result<Self, anyhow::Error> {
        match Self::connect_with_pool_config(db_type, primary_url, pool_config.clone()).await {
            Ok(mut store) => {
                store.failover_urls = failover_urls.to_vec();
                Ok(store)
            }
            Err(primary_err) => {
                if !is_transient_failover_error(&primary_err) {
                    return Err(mark_non_transient(
                        primary_err,
                        "Primary database initialization failed with a non-transient query, schema, data, constraint, authentication, or configuration error; failover was not attempted",
                        &[primary_url],
                    ));
                }
                if failover_urls.is_empty() {
                    return Err(primary_err);
                }
                let safe_primary_error =
                    crate::config::db_backend::redact_error_text(&primary_err, &[primary_url]);
                warn!(
                    "Primary database connection failed: {}. Trying {} failover URL(s)...",
                    safe_primary_error,
                    failover_urls.len()
                );
                for (i, url) in failover_urls.iter().enumerate() {
                    match Self::connect_with_pool_config(db_type, url, pool_config.clone()).await {
                        Ok(mut store) => {
                            info!(
                                "Connected to failover database #{} ({})",
                                i + 1,
                                Self::redact_url(url)
                            );
                            store.failover_urls = failover_urls.to_vec();
                            store
                                .failover_topology
                                .mark_connected_to_failover(&Self::redact_url(url));
                            return Ok(store);
                        }
                        Err(e) => {
                            if !is_transient_failover_error(&e) {
                                return Err(mark_non_transient(
                                    e,
                                    format!(
                                        "Failover database #{} initialization returned a non-transient query, schema, data, constraint, authentication, or configuration error; no further failover URLs were attempted",
                                        i + 1
                                    ),
                                    &[url.as_str()],
                                ));
                            }
                            let safe_error =
                                crate::config::db_backend::redact_error_text(&e, &[url]);
                            warn!(
                                "Failover database #{} ({}) failed: {}",
                                i + 1,
                                Self::redact_url(url),
                                safe_error
                            );
                        }
                    }
                }
                Err(anyhow::anyhow!(
                    "All database URLs failed. Primary: {}. Tried {} failover URL(s).",
                    safe_primary_error,
                    failover_urls.len()
                ))
            }
        }
    }

    /// Record the admin-read replica URL without dialing it.
    ///
    /// Startup pairs this with a background
    /// [`reconnect_read_replica`](Self::reconnect_read_replica) so an unreachable
    /// replica cannot delay the authoritative primary load; admin reads use the
    /// primary until the replica pool is published.
    pub fn set_read_replica_url(&mut self, replica_url: &str) {
        self.read_replica_url = Some(replica_url.to_string());
    }

    /// Connect a read replica pool for admin read offload.
    ///
    /// The read replica pool uses the same connection settings (max_connections,
    /// max_lifetime) as the primary. Migrations are NOT run on the replica.
    pub async fn connect_read_replica(&mut self, replica_url: &str) -> Result<(), anyhow::Error> {
        sqlx::any::install_default_drivers();
        self.set_read_replica_url(replica_url);

        if !self.failover_topology.primary_active() {
            info!(
                "Read replica configured but connection deferred while the database is failed over"
            );
            return Ok(());
        }

        let pool = connect_any_pool_with_timeout(
            self.build_pool_options(),
            replica_url,
            &self.db_type,
            self.pool_config.connect_timeout_seconds,
        )
        .await?;
        sqlx::query("SELECT 1").fetch_one(&pool).await?;

        self.read_replica_pool.store(Some(Arc::new(pool)));
        info!(
            "Read replica connected for admin reads (db_type={}, url={})",
            self.db_type,
            Self::redact_url(replica_url)
        );
        Ok(())
    }

    /// Get a snapshot of the read pool for admin-only list/read APIs.
    ///
    /// Runtime configuration polling is intentionally excluded from this path:
    /// authoritative startup loads, incremental changed-row queries, deletion
    /// scans, and association validation must read from the primary pool so
    /// replica lag cannot hide changes or advance cursors incorrectly.
    fn admin_read_pool(&self) -> AdminReadPool {
        if self.failover_topology.primary_active()
            && self.read_replica_url.is_some()
            && let Some(replica) = self.read_replica_pool.load_full()
        {
            let pool = replica.as_ref().clone();
            if !pool.is_closed() {
                return AdminReadPool {
                    pool,
                    source: AdminReadSource::ReadReplica,
                };
            }
            self.mark_read_replica_unavailable("admin_read_pool", "replica pool is closed");
        }

        AdminReadPool {
            pool: self.pool(),
            source: AdminReadSource::Primary,
        }
    }

    fn mark_read_replica_unavailable(
        &self,
        operation: &'static str,
        error: impl std::fmt::Display,
    ) {
        let old_pool = self.read_replica_pool.swap(None);
        if old_pool.is_some() {
            warn!(
                operation,
                error = %error,
                "Read replica marked unavailable; admin reads will use primary until reconnect succeeds"
            );
        } else {
            warn!(
                operation,
                error = %error,
                "Read replica unavailable; admin reads are using primary"
            );
        }
        if let Some(pool) = old_pool {
            tokio::spawn(async move {
                pool.close().await;
            });
        }
    }

    /// Remove the primary-topology replica pool while failover is active.
    /// The configured URL remains recorded so the scheduler reconnects it
    /// once after primary failback makes the replica eligible again.
    fn suppress_read_replica_pool(&self) {
        let old_pool = self.read_replica_pool.swap(None);
        if let Some(pool) = old_pool {
            info!(
                "Read replica pool suppressed while the database is failed over; it will reconnect after primary failback"
            );
            tokio::spawn(async move {
                pool.close().await;
            });
        }
    }

    /// Atomically replace the read replica pool with a freshly connected one.
    ///
    /// Called by the DB polling loop when DnsCache detects that the read
    /// replica FQDN now resolves to a different set of IPs, by the TLS reload
    /// watcher, and after startup if the initial replica connection failed.
    pub async fn reconnect_read_replica(&self, replica_url: &str) -> Result<(), anyhow::Error> {
        sqlx::any::install_default_drivers();

        if !self.failover_topology.primary_active() {
            debug!("Read replica reconnect deferred while the database is failed over");
            return Ok(());
        }

        info!(
            "Attempting read replica reconnect for admin reads (db_type={}, url={})",
            self.db_type,
            Self::redact_url(replica_url)
        );
        let new_pool = connect_any_pool_with_timeout(
            self.build_pool_options(),
            replica_url,
            &self.db_type,
            self.pool_config.connect_timeout_seconds,
        )
        .await?;
        sqlx::query("SELECT 1").fetch_one(&new_pool).await?;

        // Failover may have started while the connection was opening. Do not
        // publish a replica pool that admin reads must suppress; closing it
        // leaves the post-failback scheduler responsible for one fresh retry.
        if !self.failover_topology.primary_active() {
            new_pool.close().await;
            debug!(
                "Discarded read replica reconnect because the database failed over while it was opening"
            );
            return Ok(());
        }

        let old_pool = self.read_replica_pool.swap(Some(Arc::new(new_pool)));

        // Close the remaining race between the check above and publication:
        // if failover flipped the topology and ran its first suppression just
        // before this swap, remove the newly-published pool ourselves.
        if !self.failover_topology.primary_active() {
            let raced_pool = self.read_replica_pool.swap(None);
            if let Some(pool) = raced_pool {
                tokio::spawn(async move {
                    pool.close().await;
                });
            }
            if let Some(pool) = old_pool {
                tokio::spawn(async move {
                    pool.close().await;
                });
            }
            debug!(
                "Discarded read replica reconnect because the database failed over while it was being published"
            );
            return Ok(());
        }

        info!(
            "Read replica restored for admin reads (db_type={}). Old pool closing in background.",
            self.db_type,
        );

        if let Some(old_pool) = old_pool {
            tokio::spawn(async move {
                old_pool.close().await;
            });
        }

        Ok(())
    }

    /// Try to reconnect to any available database URL (primary first, then failover).
    ///
    /// Called by the polling loop when the current connection is failing.
    /// Returns the URL that succeeded, or an error if all failed.
    ///
    /// Primary failback is refused after an Admin write was admitted on the
    /// failover topology, preventing a stale primary snapshot from replacing it.
    pub async fn try_failover_reconnect(&self, primary_url: &str) -> Result<String, anyhow::Error> {
        // Try primary first.
        match self
            .reconnect_for_topology(primary_url, DatabaseTopology::Primary)
            .await
        {
            Ok(()) => {
                info!("Reconnected to primary database");
                return Ok(primary_url.to_string());
            }
            Err(error) if crate::config::db_backend::primary_failback_fenced(&error) => {
                warn!(
                    "Primary database failback remains fenced after an admitted failover-window Admin write; retrying configured failover URLs"
                );
            }
            Err(error) if !is_transient_failover_error(&error) => {
                return Err(mark_non_transient(
                    error,
                    "Primary database reconnect returned a non-transient query, schema, data, constraint, authentication, or configuration error; failover was not attempted",
                    &[primary_url],
                ));
            }
            Err(error) => {
                let safe_error =
                    crate::config::db_backend::redact_error_text(&error, &[primary_url]);
                warn!("Primary database reconnect failed transiently: {safe_error}");
            }
        }

        // Try failover URLs in order
        for (i, url) in self.failover_urls.iter().enumerate() {
            match self.reconnect_as_failover(url).await {
                Ok(()) => {
                    info!(
                        "Reconnected to failover database #{} ({})",
                        i + 1,
                        Self::redact_url(url)
                    );
                    return Ok(url.clone());
                }
                Err(error) if !is_transient_failover_error(&error) => {
                    return Err(mark_non_transient(
                        error,
                        format!(
                            "Failover database #{} reconnect returned a non-transient query, schema, data, constraint, authentication, or configuration error; no further failover URLs were attempted",
                            i + 1
                        ),
                        &[url.as_str()],
                    ));
                }
                Err(error) => {
                    let safe_error = crate::config::db_backend::redact_error_text(&error, &[url]);
                    warn!(
                        "Failover database #{} ({}) reconnect failed transiently: {}",
                        i + 1,
                        Self::redact_url(url),
                        safe_error
                    );
                }
            }
        }

        Err(anyhow::anyhow!(
            "All database URLs failed during reconnect ({} failover URL(s) tried)",
            self.failover_urls.len()
        ))
    }

    /// Redact credentials from a database URL for safe logging.
    ///
    /// Delegates to [`crate::config::db_backend::redact_url`].
    pub fn redact_url(url: &str) -> String {
        crate::config::db_backend::redact_url(url)
    }

    /// Classify a [`connect_with_failover`](Self::connect_with_failover) (or
    /// reconnect) error as permanent/non-transient.
    ///
    /// `database::run` uses this to decide backup eligibility: only transient
    /// connectivity/resource/connect-timeout failures may bootstrap from
    /// `FERRUM_DB_CONFIG_BACKUP_PATH`. A non-transient schema/auth/config/query
    /// error must fail startup instead of silently serving a stale on-disk
    /// backup.
    pub fn is_non_transient_init_error(error: &anyhow::Error) -> bool {
        error.downcast_ref::<NonTransientDbInitError>().is_some()
    }

    /// Classify an initial full-config load failure for backup eligibility.
    ///
    /// `database::run` applies the same [`is_non_transient_init_error`] gate to
    /// the initial load that it uses for connect failures: only transient
    /// connectivity/resource failures may bootstrap from
    /// `FERRUM_DB_CONFIG_BACKUP_PATH`. Schema drift, bad rows, decode, query,
    /// authentication, and validation errors are marked non-transient here so
    /// startup fails loudly instead of masking a broken database with stale
    /// on-disk config. Works for both SQL and MongoDB backends.
    ///
    /// [`is_non_transient_init_error`]: Self::is_non_transient_init_error
    pub fn classify_initial_config_load_error(error: anyhow::Error) -> anyhow::Error {
        if is_transient_config_load_error(&error) {
            error
        } else {
            mark_non_transient(
                error,
                "Initial database config load failed with a non-transient schema, data, query, decode, or validation error; refusing to bootstrap from FERRUM_DB_CONFIG_BACKUP_PATH",
                &[],
            )
        }
    }

    /// Returns true if a read replica URL is configured.
    pub fn has_read_replica_pool(&self) -> bool {
        self.read_replica_url.is_some()
    }

    /// Return all distinct namespaces across all resource tables for admin reads.
    pub async fn list_namespaces(&self) -> Result<Vec<String>, anyhow::Error> {
        let admin_read = self.admin_read_pool();
        let source = admin_read.source;
        match self.list_namespaces_from_admin_read(&admin_read.pool).await {
            Ok(result) => Ok(result),
            Err(error)
                if source == AdminReadSource::ReadReplica
                    && should_fallback_read_replica_error(&error) =>
            {
                self.mark_read_replica_unavailable("list_namespaces", &error);
                warn!("Read replica admin query failed; retrying list_namespaces against primary");
                let primary_pool = self.pool();
                let retry = self.list_namespaces_from_admin_read(&primary_pool).await;
                if retry.is_ok() {
                    info!("Admin read fallback to primary succeeded for list_namespaces");
                }
                retry
            }
            Err(error) => Err(error),
        }
    }

    /// Return all distinct namespaces from the authoritative primary pool.
    pub async fn list_namespaces_authoritative(&self) -> Result<Vec<String>, anyhow::Error> {
        let pool = self.pool();
        self.list_namespaces_from_pool(&pool).await
    }

    async fn list_namespaces_from_admin_read(
        &self,
        pool: &AnyPool,
    ) -> Result<Vec<String>, anyhow::Error> {
        self.list_namespaces_from_pool(pool).await
    }

    async fn list_namespaces_from_pool(
        &self,
        pool: &AnyPool,
    ) -> Result<Vec<String>, anyhow::Error> {
        let start = Instant::now();
        self.ensure_namespace_registry_rows_readable(pool).await?;
        // Registry ∪ derived resource names so empty tenants appear and
        // nothing disappears during rollout (issue #3955). Trust-only
        // namespaces still enumerate via gateway_trust_bundles.
        let sql = "SELECT name FROM ( \
                   SELECT name FROM namespaces \
                   UNION SELECT DISTINCT namespace FROM proxies \
                   UNION SELECT DISTINCT namespace FROM consumers \
                   UNION SELECT DISTINCT namespace FROM plugin_configs \
                   UNION SELECT DISTINCT namespace FROM upstreams \
                   UNION SELECT DISTINCT namespace FROM gateway_trust_bundles \
                   ) AS ferrum_namespaces ORDER BY 1";
        let rows: Vec<AnyRow> = sqlx::query(sql).fetch_all(pool).await?;
        let mut namespaces = Vec::with_capacity(rows.len());
        for row in rows {
            namespaces.push(list_namespace_name(&row)?);
        }
        self.check_slow_query("list_namespaces", start);
        Ok(namespaces)
    }

    /// List distinct namespaces with database-level LIMIT/OFFSET pagination.
    pub async fn list_namespaces_paginated(
        &self,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<String>, anyhow::Error> {
        let admin_read = self.admin_read_pool();
        let source = admin_read.source;
        match self
            .list_namespaces_paginated_from_pool(limit, offset, &admin_read.pool)
            .await
        {
            Ok(result) => Ok(result),
            Err(error)
                if source == AdminReadSource::ReadReplica
                    && should_fallback_read_replica_error(&error) =>
            {
                self.mark_read_replica_unavailable("list_namespaces_paginated", &error);
                warn!(
                    "Read replica admin query failed; retrying list_namespaces_paginated against primary"
                );
                let primary_pool = self.pool();
                let retry = self
                    .list_namespaces_paginated_from_pool(limit, offset, &primary_pool)
                    .await;
                if retry.is_ok() {
                    info!("Admin read fallback to primary succeeded for list_namespaces_paginated");
                }
                retry
            }
            Err(error) => Err(error),
        }
    }

    async fn list_namespaces_paginated_from_pool(
        &self,
        limit: i64,
        offset: i64,
        pool: &AnyPool,
    ) -> Result<PaginatedResult<String>, anyhow::Error> {
        let start = Instant::now();
        self.ensure_namespace_registry_rows_readable(pool).await?;
        // The union subquery keeps one deterministic ordering for both the
        // count and the page so `total` and the returned slice cannot drift
        // apart across the registry and the five resource tables (including
        // empty registry tenants and trust-only namespaces).
        let count_sql = "SELECT COUNT(*) AS cnt FROM (\
                         SELECT name FROM namespaces \
                         UNION SELECT DISTINCT namespace FROM proxies \
                         UNION SELECT DISTINCT namespace FROM consumers \
                         UNION SELECT DISTINCT namespace FROM plugin_configs \
                         UNION SELECT DISTINCT namespace FROM upstreams \
                         UNION SELECT DISTINCT namespace FROM gateway_trust_bundles\
                         ) AS ferrum_namespaces";
        let count_row = sqlx::query(count_sql).fetch_one(pool).await?;
        let total: i64 = count_row.try_get("cnt")?;

        let page_sql = "SELECT name FROM ( \
                        SELECT name FROM namespaces \
                        UNION SELECT DISTINCT namespace FROM proxies \
                        UNION SELECT DISTINCT namespace FROM consumers \
                        UNION SELECT DISTINCT namespace FROM plugin_configs \
                        UNION SELECT DISTINCT namespace FROM upstreams \
                        UNION SELECT DISTINCT namespace FROM gateway_trust_bundles \
                        ) AS ferrum_namespaces ORDER BY 1 LIMIT ? OFFSET ?";
        let rows: Vec<AnyRow> = sqlx::query(self.q(page_sql))
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?;
        let mut namespaces = Vec::with_capacity(rows.len());
        for row in rows {
            namespaces.push(list_namespace_name(&row)?);
        }
        self.check_slow_query("list_namespaces_paginated", start);
        Ok(PaginatedResult {
            items: namespaces,
            total,
        })
    }

    pub async fn get_namespace(
        &self,
        name: &str,
    ) -> Result<Option<crate::config::namespace_registry::NamespaceRecord>, anyhow::Error> {
        let pool = self.pool();
        let row =
            sqlx::query(self.q(
                "SELECT name, description, created_at, updated_at FROM namespaces WHERE name = ?",
            ))
            .bind(name)
            .fetch_optional(&pool)
            .await
            .map_err(namespace_record_query_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(self.row_to_namespace_record(Some(name), &row)?))
    }

    /// Fail closed if any durable registry row cannot be interpreted.
    /// Derived-only resource names are not synthesized here; they still appear
    /// in the GET union after this check.
    async fn ensure_namespace_registry_rows_readable(
        &self,
        pool: &AnyPool,
    ) -> Result<(), anyhow::Error> {
        let rows: Vec<AnyRow> =
            sqlx::query("SELECT name, description, created_at, updated_at FROM namespaces")
                .fetch_all(pool)
                .await
                .map_err(namespace_record_query_error)?;
        for row in rows {
            self.row_to_namespace_record(None, &row)?;
        }
        Ok(())
    }

    fn row_to_namespace_record(
        &self,
        expected_name: Option<&str>,
        row: &AnyRow,
    ) -> Result<crate::config::namespace_registry::NamespaceRecord, anyhow::Error> {
        use crate::config::namespace_registry::{
            NamespaceRegistryCorrupt, parse_namespace_rfc3339,
            require_canonical_stored_description, require_namespace_identity,
        };
        let name: String = row
            .try_get("name")
            .map_err(|_| NamespaceRegistryCorrupt::field("name"))?;
        let name = require_namespace_identity(&name, &name, expected_name)?;
        let created_raw: String = row
            .try_get("created_at")
            .map_err(|_| NamespaceRegistryCorrupt::field("created_at"))?;
        let created_at = parse_namespace_rfc3339(&created_raw, "created_at")?;
        let updated_raw: String = row
            .try_get("updated_at")
            .map_err(|_| NamespaceRegistryCorrupt::field("updated_at"))?;
        let updated_at = parse_namespace_rfc3339(&updated_raw, "updated_at")?;
        let description = match optional_utf8_text_column(row, "description") {
            Ok(value) => require_canonical_stored_description(value.as_deref())?,
            Err(_) => {
                return Err(NamespaceRegistryCorrupt::field("description").into_error());
            }
        };
        Ok(crate::config::namespace_registry::NamespaceRecord {
            name,
            description,
            created_at,
            updated_at,
        })
    }

    /// `SELECT 1` existence probe over the registry plus every occupancy table,
    /// shared by the pooled read and the in-transaction authority so the two can
    /// never diverge. Seven identical `name` binds, in column order.
    const NAMESPACE_NAME_IN_USE_SQL: &str = "SELECT 1 AS present FROM ( \
         SELECT 1 FROM (SELECT 1 FROM namespaces WHERE name = ? LIMIT 1) AS t_namespaces \
         UNION ALL SELECT 1 FROM (SELECT 1 FROM proxies WHERE namespace = ? LIMIT 1) AS t_proxies \
         UNION ALL SELECT 1 FROM (SELECT 1 FROM consumers WHERE namespace = ? LIMIT 1) AS t_consumers \
         UNION ALL SELECT 1 FROM (SELECT 1 FROM plugin_configs WHERE namespace = ? LIMIT 1) AS t_plugin_configs \
         UNION ALL SELECT 1 FROM (SELECT 1 FROM upstreams WHERE namespace = ? LIMIT 1) AS t_upstreams \
         UNION ALL SELECT 1 FROM (SELECT 1 FROM gateway_trust_bundles WHERE namespace = ? LIMIT 1) AS t_gateway_trust_bundles \
         UNION ALL SELECT 1 FROM (SELECT 1 FROM api_specs WHERE namespace = ? LIMIT 1) AS t_api_specs \
         ) AS ferrum_ns_in_use LIMIT 1";

    /// Occupancy that blocks an unconfirmed DELETE: the same tables, minus the
    /// registry row itself. Six identical `name` binds.
    const NAMESPACE_HAS_RESOURCES_SQL: &str = "SELECT 1 AS present FROM ( \
         SELECT 1 FROM (SELECT 1 FROM proxies WHERE namespace = ? LIMIT 1) AS t_proxies \
         UNION ALL SELECT 1 FROM (SELECT 1 FROM consumers WHERE namespace = ? LIMIT 1) AS t_consumers \
         UNION ALL SELECT 1 FROM (SELECT 1 FROM plugin_configs WHERE namespace = ? LIMIT 1) AS t_plugin_configs \
         UNION ALL SELECT 1 FROM (SELECT 1 FROM upstreams WHERE namespace = ? LIMIT 1) AS t_upstreams \
         UNION ALL SELECT 1 FROM (SELECT 1 FROM gateway_trust_bundles WHERE namespace = ? LIMIT 1) AS t_gateway_trust_bundles \
         UNION ALL SELECT 1 FROM (SELECT 1 FROM api_specs WHERE namespace = ? LIMIT 1) AS t_api_specs \
         ) AS ferrum_ns_occupied LIMIT 1";

    /// Does ANY durable registry row still exist? Last-remaining protection is
    /// registry-row based because every registry-row removal is serialized by
    /// the global registry lease. Ordinary resource CRUD is not, so a
    /// derived-only name cannot be the authority. `GET /namespaces` remains
    /// registry ∪ derived resource names. No binds.
    const ANY_NAMESPACE_REMAINS_SQL: &str = "SELECT 1 AS present FROM namespaces LIMIT 1";

    pub async fn namespace_name_in_use(&self, name: &str) -> Result<bool, anyhow::Error> {
        let pool = self.pool();
        let sql = self.q(Self::NAMESPACE_NAME_IN_USE_SQL);
        let mut query = sqlx::query(&sql);
        for _ in 0..7 {
            query = query.bind(name);
        }
        Ok(query.fetch_optional(&pool).await?.is_some())
    }

    async fn namespace_name_in_use_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        name: &str,
    ) -> Result<bool, anyhow::Error> {
        let sql = self.q(Self::NAMESPACE_NAME_IN_USE_SQL);
        let mut query = sqlx::query(&sql);
        for _ in 0..7 {
            query = query.bind(name);
        }
        Ok(query.fetch_optional(&mut **tx).await?.is_some())
    }

    pub async fn namespace_has_resources(&self, name: &str) -> Result<bool, anyhow::Error> {
        let pool = self.pool();
        let sql = self.q(Self::NAMESPACE_HAS_RESOURCES_SQL);
        let mut query = sqlx::query(&sql);
        for _ in 0..6 {
            query = query.bind(name);
        }
        Ok(query.fetch_optional(&pool).await?.is_some())
    }

    async fn namespace_has_resources_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        name: &str,
    ) -> Result<bool, anyhow::Error> {
        let sql = self.q(Self::NAMESPACE_HAS_RESOURCES_SQL);
        let mut query = sqlx::query(&sql);
        for _ in 0..6 {
            query = query.bind(name);
        }
        Ok(query.fetch_optional(&mut **tx).await?.is_some())
    }

    async fn any_namespace_remains_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    ) -> Result<bool, anyhow::Error> {
        Ok(sqlx::query(Self::ANY_NAMESPACE_REMAINS_SQL)
            .fetch_optional(&mut **tx)
            .await?
            .is_some())
    }

    /// True when `name` is one of the namespaces this process is configured to
    /// serve, and therefore may not be deleted or renamed away.
    ///
    /// Read from the set applied once at startup, never from the process
    /// environment, and re-checked inside every committing registry
    /// transaction so a handler precheck cannot be raced or bypassed.
    fn is_protected_namespace_name(&self, name: &str) -> bool {
        protected_namespaces_contains(&self.protected_namespaces, name)
    }

    async fn get_namespace_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        name: &str,
    ) -> Result<Option<crate::config::namespace_registry::NamespaceRecord>, anyhow::Error> {
        let row =
            sqlx::query(self.q(
                "SELECT name, description, created_at, updated_at FROM namespaces WHERE name = ?",
            ))
            .bind(name)
            .fetch_optional(&mut **tx)
            .await
            .map_err(namespace_record_query_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(self.row_to_namespace_record(Some(name), &row)?))
    }

    /// Re-verify EVERY admission lease this registry mutation holds — the
    /// global registry key and each affected namespace — inside the transaction
    /// that is about to commit.
    ///
    /// The supplied key sequence must already be the canonical set for
    /// `names`; a substituted slice is a lost lease and never reaches the
    /// owner/generation check. Expiry is compared against the database's own
    /// clock, and the rows are pinned (`FOR UPDATE`, or SQLite's
    /// transaction-wide writer lock) until commit, so a competing acquirer
    /// cannot take a lease between this check and the commit. A lost lease
    /// aborts the transaction: nothing becomes durable and there is nothing to
    /// compensate.
    async fn verify_namespace_registry_leases_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        names: &[&str],
        leases: &[crate::config::batch_atomicity::NamespaceAdmissionLeaseHold<'_>],
        fault: Option<RegistryPhase>,
    ) -> Result<(), anyhow::Error> {
        require_namespace_registry_admission_leases(names, leases).map_err(anyhow::Error::new)?;
        check_namespace_registry_fault(fault, RegistryPhase::LeaseLost)?;
        check_namespace_registry_fault(fault, RegistryPhase::TransactionConflict)?;
        for hold in leases {
            self.verify_namespace_config_admission_lease_tx(tx, hold.key, &hold.lease)
                .await?;
        }
        Ok(())
    }

    /// Insert a registry row, all-or-nothing.
    ///
    /// A database-side serialization failure or deadlock abort is reported as
    /// the typed retryable conflict: the transaction never committed, so the
    /// caller gets a documented safe-retry answer instead of a generic 500.
    pub async fn create_namespace(
        &self,
        record: &crate::config::namespace_registry::NamespaceRecord,
        leases: &[crate::config::batch_atomicity::NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<(), anyhow::Error> {
        classify_namespace_registry_result(self.create_namespace_inner(record, leases).await)
    }

    async fn create_namespace_inner(
        &self,
        record: &crate::config::namespace_registry::NamespaceRecord,
        leases: &[crate::config::batch_atomicity::NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<(), anyhow::Error> {
        require_namespace_registry_admission_leases(&[&record.name], leases)
            .map_err(anyhow::Error::new)?;
        let fault = namespace_registry_fault(&record.name);
        let mut tx = self.begin_write_tx().await?;
        check_namespace_registry_fault(fault, RegistryPhase::Start)?;
        // Vacancy is decided HERE, inside the serialized transaction — an
        // earlier handler query could only improve the error message.
        if self.namespace_name_in_use_tx(&mut tx, &record.name).await? {
            return Err(RegistryError::name_in_use(&record.name));
        }
        sqlx::query(self.q(
            "INSERT INTO namespaces (name, description, created_at, updated_at) VALUES (?, ?, ?, ?)",
        ))
        .bind(&record.name)
        .bind(&record.description)
        .bind(record.created_at.to_rfc3339())
        .bind(record.updated_at.to_rfc3339())
        .execute(&mut *tx)
        .await?;
        check_namespace_registry_fault(fault, RegistryPhase::RegistryRow)?;
        self.verify_namespace_registry_leases_tx(&mut tx, &[&record.name], leases, fault)
            .await?;
        check_namespace_registry_fault(fault, RegistryPhase::Commit)?;
        tx.commit().await?;
        Ok(())
    }

    /// Description update and/or rename, committed all-or-nothing.
    ///
    /// Existence, target vacancy, and process-default protection are decided
    /// inside this transaction; the handler's prechecks only shape the message.
    /// A derived-only namespace (resources but no registry row) is materialized
    /// here, so "update the description of an implicitly created tenant" has the
    /// same well-defined atomic outcome as any other update.
    ///
    /// A database-side serialization failure or deadlock abort is reported as
    /// the typed retryable conflict rather than a generic failure.
    pub async fn update_namespace(
        &self,
        current_name: &str,
        new_name: &str,
        description: Option<Option<String>>,
        leases: &[crate::config::batch_atomicity::NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<crate::config::namespace_registry::NamespaceRecord, anyhow::Error> {
        classify_namespace_registry_result(
            self.update_namespace_inner(current_name, new_name, description, leases)
                .await,
        )
    }

    async fn update_namespace_inner(
        &self,
        current_name: &str,
        new_name: &str,
        description: Option<Option<String>>,
        leases: &[crate::config::batch_atomicity::NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<crate::config::namespace_registry::NamespaceRecord, anyhow::Error> {
        require_namespace_registry_admission_leases(&[current_name, new_name], leases)
            .map_err(anyhow::Error::new)?;
        let start = Instant::now();
        let renaming = new_name != current_name;
        let fault = namespace_registry_fault(current_name);
        let mut tx = self.begin_write_tx().await?;
        // Postgres needs `SET TRANSACTION` before any other statement; a rename
        // deletes namespace-keyed rows after pre-scanning them for change-log
        // tombstones, so it needs the same repeatable-read capture the
        // namespace-wide delete path uses.
        self.use_delete_capture_snapshot_tx(&mut tx).await?;
        check_namespace_registry_fault(fault, RegistryPhase::Start)?;

        let existing = self.get_namespace_tx(&mut tx, current_name).await?;
        if existing.is_none() && !self.namespace_name_in_use_tx(&mut tx, current_name).await? {
            return Err(RegistryError::not_found(current_name));
        }
        if renaming {
            // A rename is semantically a removal of the old name: the gateway
            // (or, in CP mode, every DP subscribed to an explicitly configured
            // namespace) would be left serving a namespace that no longer
            // exists.
            if self.is_protected_namespace_name(current_name) {
                return Err(RegistryError::protected(
                    current_name,
                    RegistryError::PROTECTED_CONFIGURED_NAMESPACE,
                ));
            }
            if self.namespace_name_in_use_tx(&mut tx, new_name).await? {
                return Err(RegistryError::name_in_use(new_name));
            }
        }
        // Description-only holds the current name's fence. A rename also
        // writes resources into `new_name`, so both source and target fences
        // are taken in sorted order inside this same transaction and fail
        // closed when either has a restore owner.
        for name in
            crate::config::namespace_registry::mtls_dns_admission_namespaces(current_name, new_name)
        {
            self.lock_mtls_dns_admission_for_owner_tx(&mut tx, name, None)
                .await?;
            self.lock_config_change_sequence_tx(&mut tx, name).await?;
        }

        let now = UtcTimestamp::now();
        let now_rfc = now.to_rfc3339();
        let mut record = existing.unwrap_or_else(|| {
            crate::config::namespace_registry::NamespaceRecord::new(
                current_name.to_string(),
                None,
                now,
            )
        });
        if let Some(description) = description {
            record.description = description;
        }
        record.updated_at = now;
        record.name = new_name.to_string();

        if !renaming {
            self.upsert_namespace_registry_row_tx(&mut tx, current_name, &record, &now_rfc)
                .await?;
            check_namespace_registry_fault(fault, RegistryPhase::RegistryRow)?;
            self.verify_namespace_registry_leases_tx(
                &mut tx,
                &[current_name, new_name],
                leases,
                fault,
            )
            .await?;
            check_namespace_registry_fault(fault, RegistryPhase::Commit)?;
            tx.commit().await?;
            self.check_slow_query("update_namespace", start);
            return Ok(record);
        }

        self.rename_namespace_in_tx(&mut tx, current_name, new_name, &record, &now_rfc, fault)
            .await?;
        self.verify_namespace_registry_leases_tx(&mut tx, &[current_name, new_name], leases, fault)
            .await?;
        check_namespace_registry_fault(fault, RegistryPhase::Commit)?;
        tx.commit().await?;
        self.check_slow_query("update_namespace", start);
        Ok(record)
    }

    /// Insert-or-update the registry row for `name` inside `tx`, materializing
    /// a derived-only namespace on the way.
    async fn upsert_namespace_registry_row_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        name: &str,
        record: &crate::config::namespace_registry::NamespaceRecord,
        now_rfc: &str,
    ) -> Result<(), anyhow::Error> {
        let updated = sqlx::query(
            self.q("UPDATE namespaces SET description = ?, updated_at = ? WHERE name = ?"),
        )
        .bind(&record.description)
        .bind(now_rfc)
        .bind(name)
        .execute(&mut **tx)
        .await?;
        if updated.rows_affected() > 0 {
            return Ok(());
        }
        sqlx::query(self.q(
            "INSERT INTO namespaces (name, description, created_at, updated_at) \
             VALUES (?, ?, ?, ?)",
        ))
        .bind(name)
        .bind(&record.description)
        .bind(record.created_at.to_rfc3339())
        .bind(now_rfc)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Move every row that carries the tenant's name onto `new_name`, inside
    /// the caller's transaction.
    ///
    /// Ordering is FK-driven: each namespace-keyed table's rows are inserted
    /// under the new name BEFORE the old rows are removed, so a child row whose
    /// foreign key names `(namespace, id)` always has a live parent.
    /// `config_admission_locks` is deliberately untouched — those rows are the
    /// leases proving this mutation.
    async fn rename_namespace_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        current_name: &str,
        new_name: &str,
        record: &crate::config::namespace_registry::NamespaceRecord,
        now_rfc: &str,
        fault: Option<RegistryPhase>,
    ) -> Result<(), anyhow::Error> {
        // The target row is inserted and the source row removed at the end, so a
        // derived-only tenant (resources but no registry row) is materialized by
        // the same statement pair as a registered one.
        sqlx::query(self.q(
            "INSERT INTO namespaces (name, description, created_at, updated_at) \
             VALUES (?, ?, ?, ?)",
        ))
        .bind(new_name)
        .bind(&record.description)
        .bind(record.created_at.to_rfc3339())
        .bind(now_rfc)
        .execute(&mut **tx)
        .await?;

        // Consumers are keyed `(namespace, id)`, and both consumer index tables
        // carry an FK onto that pair. Insert the new parents, repoint the
        // children, then drop the old parents.
        self.copy_namespace_pk_rows_tx(
            tx,
            "consumers",
            "labels, id, namespace, username, custom_id, credentials, acl_groups, created_at, updated_at",
            "labels, id, ?, username, custom_id, credentials, acl_groups, created_at, updated_at",
            current_name,
            new_name,
        )
        .await?;
        sqlx::query(
            self.q("UPDATE consumer_credential_index SET namespace = ? WHERE namespace = ?"),
        )
        .bind(new_name)
        .bind(current_name)
        .execute(&mut **tx)
        .await?;
        sqlx::query(self.q("UPDATE consumer_identity_index SET namespace = ? WHERE namespace = ?"))
            .bind(new_name)
            .bind(current_name)
            .execute(&mut **tx)
            .await?;
        sqlx::query(self.q("DELETE FROM consumers WHERE namespace = ?"))
            .bind(current_name)
            .execute(&mut **tx)
            .await?;

        // `gateway_trust_bundles` is keyed by `namespace`, so the row moves
        // rather than being updated in place.
        self.copy_namespace_pk_rows_tx(
            tx,
            "gateway_trust_bundles",
            "namespace, id, trust_domain, bundle, revision, updated_by, created_at, updated_at",
            "?, id, trust_domain, bundle, revision, updated_by, created_at, updated_at",
            current_name,
            new_name,
        )
        .await?;
        sqlx::query(self.q("DELETE FROM gateway_trust_bundles WHERE namespace = ?"))
            .bind(current_name)
            .execute(&mut **tx)
            .await?;

        // `proxies`, `upstreams`, `plugin_configs`, `proxy_plugins`, and
        // `api_specs` all carry `namespace` inside their primary key and inside
        // every relationship between them (issue #4627), so they are copied
        // parent-first under the new name and then deleted under the old one —
        // the same shape `consumers` and `gateway_trust_bundles` use above. An
        // in-place `UPDATE ... SET namespace = ?` has no ordering that keeps
        // the composite foreign keys satisfied.
        for (table, columns) in crate::config::namespace_registry::NAMESPACE_RENAME_COPY_TABLES {
            let (insert_columns, select_expr) = Self::namespace_rename_copy_sql_parts(columns);
            self.copy_namespace_pk_rows_tx(
                &mut *tx,
                table,
                &insert_columns,
                &select_expr,
                current_name,
                new_name,
            )
            .await?;
        }
        for (table, _) in crate::config::namespace_registry::NAMESPACE_RENAME_COPY_TABLES
            .iter()
            .rev()
        {
            sqlx::query(self.q(&format!("DELETE FROM {table} WHERE namespace = ?")))
                .bind(current_name)
                .execute(&mut **tx)
                .await?;
        }

        // `audit_events` is keyed on `id` alone and has no foreign keys, so its
        // authorization-scoping `namespace` column is still rewritten in place.
        for table in crate::config::namespace_registry::NAMESPACE_RENAME_SIMPLE_TABLES {
            let sql = format!("UPDATE {table} SET namespace = ? WHERE namespace = ?");
            sqlx::query(self.q(&sql))
                .bind(new_name)
                .bind(current_name)
                .execute(&mut **tx)
                .await?;
        }

        check_namespace_registry_fault(fault, RegistryPhase::Resources)?;

        // Route-bucket lock rows are NOT copied: every proxy admission upserts
        // the one it needs on demand, and copying could collide with a row a
        // previous tenant of the target name left behind, aborting an otherwise
        // valid rename. Removing the stale old-name rows is the deliberate
        // cleanup.
        self.delete_namespace_guard_rows_tx(tx, current_name)
            .await?;

        check_namespace_registry_fault(fault, RegistryPhase::Ancillary)?;

        // Polling tombstones: every mover is a `delete` under the old name and
        // an `upsert` under the new one. Historical `config_changes` rows and
        // the old name's `config_change_retention` floor stay put — the
        // tombstones we just wrote live under the old name and still need it.
        // The caller holds the change-sequence locks of both names.
        for (resource_type, table) in [
            ("proxy", "proxies"),
            ("consumer", "consumers"),
            ("plugin_config", "plugin_configs"),
            ("upstream", "upstreams"),
            (GATEWAY_TRUST_BUNDLE_RESOURCE_TYPE, "gateway_trust_bundles"),
        ] {
            let ids = self
                .select_resource_ids_tx(tx, table, new_name, None, false)
                .await?;
            for (namespace, operation) in [(current_name, "delete"), (new_name, "upsert")] {
                let changes: Vec<(&str, &str)> =
                    ids.iter().map(|id| (namespace, id.as_str())).collect();
                self.insert_config_change_rows_tx(tx, resource_type, operation, &changes)
                    .await?;
            }
        }
        self.compact_config_changes_tx(tx, current_name).await?;
        self.compact_config_changes_tx(tx, new_name).await?;

        sqlx::query(self.q("DELETE FROM namespaces WHERE name = ?"))
            .bind(current_name)
            .execute(&mut **tx)
            .await?;
        check_namespace_registry_fault(fault, RegistryPhase::RegistryRow)?;
        Ok(())
    }

    /// Remove the namespace's route-bucket lock rows.
    ///
    /// Every proxy admission upserts the row it needs, so removing the tenant's
    /// rows is safe: this transaction holds the namespace's config-admission
    /// lease, so no concurrent proxy admission for it can be waiting on one.
    ///
    /// Two lock tables are deliberately NOT removed. `config_admission_locks`
    /// holds the leases proving this very mutation — deleting one before commit
    /// would destroy the fence the commit-boundary verification depends on.
    /// `mtls_dns_admission_locks` is the row this transaction took
    /// `FOR UPDATE`; another transaction may be blocked on exactly that row, and
    /// deleting it would turn its `SELECT ... FOR UPDATE` into a spurious
    /// "row not found". Leaving one empty lock-anchor row behind costs nothing
    /// and is re-used verbatim if the name is ever recreated.
    async fn delete_namespace_guard_rows_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
    ) -> Result<(), anyhow::Error> {
        sqlx::query(self.q("DELETE FROM proxy_route_locks WHERE namespace = ?"))
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    /// Build the `INSERT` column list and the matching `SELECT` projection for
    /// one `NAMESPACE_RENAME_COPY_TABLES` entry.
    ///
    /// `namespace` becomes a placeholder in the projection. It is always the
    /// FIRST placeholder in the finished statement because the projection
    /// precedes the `WHERE namespace = ?` predicate, which is the bind order
    /// [`Self::copy_namespace_pk_rows_tx`] uses.
    fn namespace_rename_copy_sql_parts(columns: &[&str]) -> (String, String) {
        let insert_columns = columns.join(", ");
        let select_expr = columns
            .iter()
            .map(|column| if *column == "namespace" { "?" } else { *column })
            .collect::<Vec<_>>()
            .join(", ");
        (insert_columns, select_expr)
    }

    /// Copy one namespace's rows of a namespace-keyed table under the new name.
    ///
    /// The INSERT is strict: the transaction has already proved the target name
    /// is entirely unoccupied, so a primary-key collision here is a real
    /// integrity failure and must abort the rename rather than be swallowed.
    async fn copy_namespace_pk_rows_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        table: &str,
        insert_columns: &str,
        select_expr: &str,
        current_name: &str,
        new_name: &str,
    ) -> Result<(), anyhow::Error> {
        let sql = format!(
            "INSERT INTO {table} ({insert_columns}) \
             SELECT {select_expr} FROM {table} WHERE namespace = ?"
        );
        sqlx::query(self.q(&sql))
            .bind(new_name)
            .bind(current_name)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    /// Delete a namespace — occupancy resources, API specs, trust bundle,
    /// derived indexes, advisory guard rows, polling tombstones, and the
    /// registry row — in ONE transaction.
    ///
    /// Every security/integrity precondition that can race is evaluated here,
    /// under the caller's admission leases and inside the committing
    /// transaction: process-default protection, occupancy, and the last
    /// remaining **registry row**. The lease identities are re-verified
    /// against the database's clock immediately before commit, so a lost or
    /// stolen lease aborts with nothing durable.
    ///
    /// A database-side serialization failure or deadlock abort is reported as
    /// the typed retryable conflict rather than a generic failure.
    pub async fn delete_namespace(
        &self,
        name: &str,
        cascade: bool,
        leases: &[crate::config::batch_atomicity::NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<bool, anyhow::Error> {
        classify_namespace_registry_result(self.delete_namespace_inner(name, cascade, leases).await)
    }

    async fn delete_namespace_inner(
        &self,
        name: &str,
        cascade: bool,
        leases: &[crate::config::batch_atomicity::NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<bool, anyhow::Error> {
        require_namespace_registry_admission_leases(&[name], leases).map_err(anyhow::Error::new)?;
        let start = Instant::now();
        let fault = namespace_registry_fault(name);
        let mut tx = self.begin_write_tx().await?;
        // Postgres: must precede every other statement in the transaction.
        self.use_delete_capture_snapshot_tx(&mut tx).await?;
        check_namespace_registry_fault(fault, RegistryPhase::Start)?;
        if self.is_protected_namespace_name(name) {
            return Err(RegistryError::protected(
                name,
                RegistryError::PROTECTED_CONFIGURED_NAMESPACE,
            ));
        }

        if !self.namespace_name_in_use_tx(&mut tx, name).await? {
            return Ok(false);
        }
        // Locks the namespace's mTLS DNS admission row for the rest of this
        // transaction and fails closed (retryable 503) while a guarded restore
        // replay owns it. `delete_all_resources_in_tx` takes the same lock, but
        // an EMPTY namespace never reaches that call.
        self.lock_mtls_dns_admission_for_owner_tx(&mut tx, name, None)
            .await?;
        if self.namespace_has_resources_tx(&mut tx, name).await? {
            if !cascade {
                return Err(RegistryError::not_empty(name));
            }
            self.delete_all_resources_in_tx(&mut tx, name, &BatchConfigWriteMode::Admission)
                .await?;
            self.delete_namespace_trust_bundle_in_tx(&mut tx, name)
                .await?;
        }
        check_namespace_registry_fault(fault, RegistryPhase::Resources)?;

        self.delete_namespace_guard_rows_tx(&mut tx, name).await?;
        check_namespace_registry_fault(fault, RegistryPhase::Ancillary)?;

        sqlx::query(self.q("DELETE FROM namespaces WHERE name = ?"))
            .bind(name)
            .execute(&mut *tx)
            .await?;
        check_namespace_registry_fault(fault, RegistryPhase::RegistryRow)?;

        // Re-checked HERE against durable registry rows, not the GET union.
        // Ordinary resource deletion in a derived-only namespace does not take
        // the global registry lease; requiring one remaining registry row is
        // the fence that cannot race with those writers.
        if !self.any_namespace_remains_tx(&mut tx).await? {
            return Err(RegistryError::protected(
                name,
                RegistryError::PROTECTED_LAST_REMAINING,
            ));
        }
        check_namespace_registry_fault(fault, RegistryPhase::LastNamespaceCheck)?;

        self.verify_namespace_registry_leases_tx(&mut tx, &[name], leases, fault)
            .await?;
        check_namespace_registry_fault(fault, RegistryPhase::Commit)?;
        tx.commit().await?;
        self.check_slow_query("delete_namespace", start);
        Ok(true)
    }

    /// Remove the namespace's gateway trust bundle inside the caller's
    /// transaction, recording the same `delete` change record the standalone
    /// [`Self::delete_gateway_trust_bundle`] writes.
    async fn delete_namespace_trust_bundle_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
    ) -> Result<(), anyhow::Error> {
        // Acquire the namespace change-sequence lock BEFORE locking or deleting
        // `gateway_trust_bundles` so lock order matches create/update/restore/
        // rename (`config_change_locks` -> `gateway_trust_bundles`).
        self.lock_config_change_sequence_tx(tx, namespace).await?;
        let ids = self
            .select_resource_ids_tx(tx, "gateway_trust_bundles", namespace, None, true)
            .await?;
        if ids.is_empty() {
            return Ok(());
        }
        sqlx::query(self.q("DELETE FROM gateway_trust_bundles WHERE namespace = ?"))
            .bind(namespace)
            .execute(&mut **tx)
            .await?;
        for id in ids {
            self.record_config_change_tx(
                tx,
                namespace,
                GATEWAY_TRUST_BUNDLE_RESOURCE_TYPE,
                &id,
                "delete",
            )
            .await?;
        }
        self.compact_config_changes_tx(tx, namespace).await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // ApiSpec operations — admin-only, never called from the hot proxy path.
    //
    // IMPORTANT: Do NOT call these from db_loader polling loops, GatewayConfig
    // loading, or gRPC distribution paths. The api_specs table is pure admin
    // metadata; the gateway runtime never reads it.
    // -----------------------------------------------------------------------

    /// Atomically insert all bundle resources + the api_spec row.
    ///
    /// Insertion order (respects FK dependencies):
    ///   1. upstream (optional) — no FK on proxies
    ///   2. proxy — depends on upstream FK
    ///   3. plugin_configs — depend on proxy FK
    ///   4. api_specs — depends on proxy FK (ON DELETE CASCADE)
    ///
    /// Each resource is tagged with `api_spec_id = spec.id` so that a later
    /// `replace_api_spec_bundle` / `delete_api_spec` can identify spec-owned
    /// rows via `WHERE api_spec_id = ?`.
    pub async fn submit_api_spec_bundle(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &crate::config::types::ApiSpec,
    ) -> Result<(), anyhow::Error> {
        self.restore_api_spec_bundle_inner(bundle, spec, &[], &[], None, false)
            .await
    }

    pub async fn restore_api_spec_bundle(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &crate::config::types::ApiSpec,
        additional_upstreams: &[crate::config::types::Upstream],
        additional_plugins: &[crate::config::types::PluginConfig],
        validation_http_client: &crate::plugins::PluginHttpClient,
    ) -> Result<(), anyhow::Error> {
        self.restore_api_spec_bundle_inner(
            bundle,
            spec,
            additional_upstreams,
            additional_plugins,
            Some(validation_http_client),
            true,
        )
        .await
    }

    async fn restore_api_spec_bundle_inner(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &crate::config::types::ApiSpec,
        additional_upstreams: &[crate::config::types::Upstream],
        additional_plugins: &[crate::config::types::PluginConfig],
        validation_http_client: Option<&crate::plugins::PluginHttpClient>,
        compensation_restore: bool,
    ) -> Result<(), anyhow::Error> {
        use crate::config::types::{AuthMode, ResponseBodyMode};

        crate::config::db_backend::validate_api_spec_restore_inputs(
            bundle,
            spec,
            additional_upstreams,
            additional_plugins,
            compensation_restore,
        )?;

        let mut tx = self.begin_write_tx().await?;
        self.lock_mtls_dns_admission_tx(&mut tx, &spec.namespace)
            .await?;

        // 1. INSERT upstream (if present), tagged with api_spec_id. Additional
        // hand-owned upstreams may still exist when another proxy or mesh
        // dispatch kept them live through the delete. Preserve those current
        // rows instead of turning compensation into a duplicate-key failure.
        let mut inserted_additional_upstream_ids = HashSet::new();
        for (u, api_spec_id, allow_existing) in bundle
            .upstream
            .iter()
            .map(|upstream| (upstream, Some(spec.id.as_str()), false))
            .chain(
                additional_upstreams
                    .iter()
                    .map(|upstream| (upstream, upstream.api_spec_id.as_deref(), true)),
            )
        {
            if allow_existing {
                let existing_sql = if self.db_type == "sqlite" {
                    self.q("SELECT * FROM upstreams WHERE id = ? AND namespace = ?")
                } else {
                    self.q("SELECT * FROM upstreams WHERE id = ? AND namespace = ? FOR UPDATE")
                };
                let existing: Option<AnyRow> = sqlx::query(&existing_sql)
                    .bind(&u.id)
                    .bind(&u.namespace)
                    .fetch_optional(&mut *tx)
                    .await?;
                if let Some(existing) = existing {
                    let existing = row_to_upstream(&existing)?;
                    crate::config::db_backend::validate_api_spec_retained_upstream_identity(
                        u, &existing,
                    )?;
                    continue;
                }
                inserted_additional_upstream_ids.insert(u.id.clone());
            }
            let targets_json = serde_json::to_string(&u.targets)?;
            let algo_json = serde_json::to_string(&u.algorithm)?;
            let algo_str = algo_json.trim_matches('"');
            let health_checks_json = u
                .health_checks
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let service_discovery_json = u
                .service_discovery
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let subsets_json = u.subsets.as_ref().map(serde_json::to_string).transpose()?;
            let hash_on_cookie_config_json = u
                .hash_on_cookie_config
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let backend_tls_san_allow_list_json = upstream_backend_tls_san_allow_list_json(u)?;

            sqlx::query(self.q("INSERT INTO upstreams \
                 (labels, id, namespace, name, targets, algorithm, hash_on, hash_on_cookie_config, \
                  health_checks, service_discovery, subsets, backend_tls_client_cert_path, \
                  backend_tls_client_key_path, backend_tls_verify_server_cert, \
                  backend_tls_server_ca_cert_path, backend_tls_sni, \
                  backend_tls_san_allow_list, api_spec_id, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"))
            .bind(serde_json::to_string(&u.labels)?)
            .bind(&u.id)
            .bind(&u.namespace)
            .bind(&u.name)
            .bind(&targets_json)
            .bind(algo_str)
            .bind(&u.hash_on)
            .bind(&hash_on_cookie_config_json)
            .bind(&health_checks_json)
            .bind(&service_discovery_json)
            .bind(&subsets_json)
            .bind(&u.backend_tls_client_cert_path)
            .bind(&u.backend_tls_client_key_path)
            .bind(u.backend_tls_verify_server_cert as i32)
            .bind(&u.backend_tls_server_ca_cert_path)
            .bind(&u.backend_tls_sni)
            .bind(&backend_tls_san_allow_list_json)
            .bind(api_spec_id)
            .bind(u.created_at.to_rfc3339())
            .bind(u.updated_at.to_rfc3339())
            .execute(&mut *tx)
            .await?;
        }

        // 2. INSERT proxy, tagged with api_spec_id.
        //
        // This SQL differs from `Self::PROXY_INSERT_SQL` only by the addition of
        // the `api_spec_id` column before `created_at`.  When adding a new column
        // to `proxies`, update BOTH this query AND `Self::PROXY_INSERT_SQL` (and
        // the corresponding `.bind()` chains in `create_proxy`, `insert_proxies_in_tx`,
        // and the `replace_api_spec_bundle` UPDATE path).
        {
            let p = &bundle.proxy;
            self.ensure_proxy_route_unique_tx(&mut tx, p, None).await?;
            let hosts_json = serde_json::to_string(&p.hosts)?;
            let circuit_breaker_json = p
                .circuit_breaker
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let retry_json = p.retry.as_ref().map(serde_json::to_string).transpose()?;
            let response_body_mode_str = match p.response_body_mode {
                ResponseBodyMode::Buffer => "buffer",
                ResponseBodyMode::Stream => "stream",
            };
            let stream_match_json = serialize_stream_match(p)?;

            sqlx::query(self.q(Self::PROXY_INSERT_WITH_API_SPEC_ID_SQL))
                .bind(serde_json::to_string(&p.labels)?)
                .bind(&p.id)
                .bind(&p.namespace)
                .bind(&p.name)
                .bind(&hosts_json)
                .bind(&p.listen_path)
                .bind(p.effective_scheme().to_scheme_str())
                .bind(&p.backend_host)
                .bind(p.backend_port as i32)
                .bind(&p.backend_path)
                .bind(if p.strip_listen_path { 1i32 } else { 0 })
                .bind(if p.preserve_host_header { 1i32 } else { 0 })
                .bind(p.backend_connect_timeout_ms as i64)
                .bind(p.backend_read_timeout_ms as i64)
                .bind(p.backend_write_timeout_ms as i64)
                .bind(&p.backend_tls_client_cert_path)
                .bind(&p.backend_tls_client_key_path)
                .bind(if p.backend_tls_verify_server_cert {
                    1i32
                } else {
                    0
                })
                .bind(&p.backend_tls_server_ca_cert_path)
                .bind(&p.dns_override)
                .bind(p.dns_cache_ttl_seconds.map(|v| v as i64))
                .bind(match p.auth_mode {
                    AuthMode::Multi => "multi",
                    _ => "single",
                })
                .bind(&p.upstream_id)
                .bind(&p.upstream_subset)
                .bind(&circuit_breaker_json)
                .bind(&retry_json)
                .bind(response_body_mode_str)
                .bind(p.pool_idle_timeout_seconds.map(|v| v as i64))
                .bind(
                    p.pool_enable_http_keep_alive
                        .map(|v| if v { 1i32 } else { 0 }),
                )
                .bind(p.pool_enable_http2.map(|v| if v { 1i32 } else { 0 }))
                .bind(p.pool_tcp_keepalive_seconds.map(|v| v as i64))
                .bind(p.pool_http2_keep_alive_interval_seconds.map(|v| v as i64))
                .bind(p.pool_http2_keep_alive_timeout_seconds.map(|v| v as i64))
                .bind(p.pool_http2_initial_stream_window_size.map(|v| v as i64))
                .bind(
                    p.pool_http2_initial_connection_window_size
                        .map(|v| v as i64),
                )
                .bind(
                    p.pool_http2_adaptive_window
                        .map(|v| if v { 1i32 } else { 0 }),
                )
                .bind(p.pool_http2_max_frame_size.map(|v| v as i64))
                .bind(p.pool_http2_max_concurrent_streams.map(|v| v as i64))
                .bind(p.pool_http3_connections_per_backend.map(|v| v as i64))
                .bind(p.listen_port.map(|v| v as i32))
                .bind(if p.frontend_tls { 1i32 } else { 0 })
                .bind(if p.passthrough { 1i32 } else { 0 })
                .bind(p.udp_idle_timeout_seconds as i64)
                .bind(p.tcp_idle_timeout_seconds.map(|v| v as i64))
                .bind(p.websocket_idle_timeout_seconds.map(|v| v as i64))
                .bind(p.websocket_permessage_deflate.as_str())
                .bind(if p.allow_path_parameters { 1i32 } else { 0 })
                .bind(
                    p.allowed_methods
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()?,
                )
                .bind(if p.allowed_ws_origins.is_empty() {
                    None
                } else {
                    Some(serde_json::to_string(&p.allowed_ws_origins)?)
                })
                .bind(p.udp_max_response_amplification_factor.map(|v| v as f64))
                .bind(p.stream_proxy_protocol.map(|v| if v { 1i32 } else { 0 }))
                .bind(p.backend_proxy_protocol.map(|v| v.as_str()))
                .bind(&stream_match_json)
                .bind(&spec.id)
                .bind(p.created_at.to_rfc3339())
                .bind(p.updated_at.to_rfc3339())
                .execute(&mut *tx)
                .await?;

            // NOTE: proxy_plugins junction rows are inserted AFTER plugin_configs
            // below (step 3) to satisfy the FK: plugin_config_id REFERENCES
            // plugin_configs(id). Inserting them here would violate that FK because
            // the plugin_configs rows don't exist yet.
        }

        // 3. INSERT plugin_configs, tagged with api_spec_id.
        for (pc, api_spec_id) in bundle
            .plugins
            .iter()
            .map(|plugin| (plugin, Some(spec.id.as_str())))
            .chain(additional_plugins.iter().map(|plugin| (plugin, None)))
        {
            let config_json = serde_json::to_string(&pc.config)?;
            let scope_str = match pc.scope {
                crate::config::types::PluginScope::Proxy => "proxy",
                crate::config::types::PluginScope::ProxyGroup => "proxy_group",
                crate::config::types::PluginScope::Global => "global",
            };
            sqlx::query(self.q("INSERT INTO plugin_configs \
                 (labels, id, namespace, plugin_name, config, scope, proxy_id, enabled, \
                  priority_override, trigger_json, api_spec_id, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"))
            .bind(serde_json::to_string(&pc.labels)?)
            .bind(&pc.id)
            .bind(&pc.namespace)
            .bind(&pc.plugin_name)
            .bind(&config_json)
            .bind(scope_str)
            .bind(&pc.proxy_id)
            .bind(if pc.enabled { 1i32 } else { 0 })
            .bind(pc.priority_override.map(|v| v as i32))
            .bind(plugin_config_trigger_json(pc)?)
            .bind(api_spec_id)
            .bind(pc.created_at.to_rfc3339())
            .bind(pc.updated_at.to_rfc3339())
            .execute(&mut *tx)
            .await?;
        }

        // 3b. INSERT proxy_plugins junction rows — AFTER plugin_configs so the
        //     plugin_config_id FK is satisfied.
        {
            let p = &bundle.proxy;
            for assoc in &p.plugins {
                sqlx::query(self.q(
                    "INSERT INTO proxy_plugins (namespace, proxy_id, plugin_config_id) \
                     VALUES (?, ?, ?)",
                ))
                .bind(&spec.namespace)
                .bind(&p.id)
                .bind(&assoc.plugin_config_id)
                .execute(&mut *tx)
                .await?;
            }
        }

        // 4. INSERT api_specs row.
        self.insert_api_spec_tx(&mut tx, spec).await?;
        if compensation_restore {
            let validation_http_client = validation_http_client.ok_or_else(|| {
                anyhow::anyhow!(
                    "restore_api_spec_bundle requires the configured plugin validation client"
                )
            })?;
            self.validate_api_spec_restore_candidate_tx(
                &mut tx,
                &spec.namespace,
                &bundle.proxy.id,
                validation_http_client,
            )
            .await?;
        } else {
            // Preserve the normal submission contract: ordinary API-spec
            // writes run the same guarded admission checks as the other
            // resource writers, but must remain available to repair an
            // unrelated invalid-but-present plugin graph. Compensation is
            // stricter because it must prove that the graph being restored
            // cannot publish the recovered proxy with the wrong plugin
            // instance or association.
            self.validate_namespace_admission_tx(&mut tx, &spec.namespace)
                .await?;
        }
        for u in bundle.upstream.iter().chain(
            additional_upstreams
                .iter()
                .filter(|upstream| inserted_additional_upstream_ids.contains(&upstream.id)),
        ) {
            self.record_config_change_tx(&mut tx, &u.namespace, "upstream", &u.id, "upsert")
                .await?;
        }
        self.record_config_change_tx(
            &mut tx,
            &bundle.proxy.namespace,
            "proxy",
            &bundle.proxy.id,
            "upsert",
        )
        .await?;
        for pc in bundle.plugins.iter().chain(additional_plugins) {
            self.record_config_change_tx(&mut tx, &pc.namespace, "plugin_config", &pc.id, "upsert")
                .await?;
        }
        self.compact_config_changes_tx(&mut tx, &spec.namespace)
            .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Atomically replace a spec: delete spec-owned resources, re-insert from
    /// the new bundle, then update the api_specs row in place.
    pub async fn replace_api_spec_bundle(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &crate::config::types::ApiSpec,
    ) -> Result<(), anyhow::Error> {
        self.replace_api_spec_bundle_inner(bundle, spec, None).await
    }

    async fn replace_api_spec_bundle_inner(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &crate::config::types::ApiSpec,
        precondition: Option<&DeploymentPrecondition<'_>>,
    ) -> Result<(), anyhow::Error> {
        use crate::config::types::{AuthMode, ResponseBodyMode};

        crate::admin::api_specs::external_refs::validate_external_ref_snapshot_pair_async(
            spec.external_ref_snapshot.as_deref(),
            spec.external_ref_digest.as_deref(),
            &crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS,
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!("api_specs external-ref snapshot integrity validation failed")
        })?;

        // --- Resource no-op shortcut (Wave 5 Feature A) -----------------------
        // Compare the current spec-owned resource graph to the incoming bundle
        // inside the SAME transaction as any subsequent write. If they already
        // match, only the api_specs metadata row is updated; proxy/upstream/plugin
        // tables are left untouched. Because this reads the live resources, direct
        // admin CRUD drift forces the full replace path even when the submitted
        // spec's resource_hash matches the stored metadata.
        let mut tx = self.begin_write_tx().await?;
        let previous_proxy = if let Some(precondition) = precondition {
            if precondition.namespace != spec.namespace
                || bundle.proxy.namespace != spec.namespace
                || bundle.proxy.id != spec.proxy_id
                || bundle.plugins.iter().any(|p| {
                    p.namespace != spec.namespace
                        || p.scope != crate::config::types::PluginScope::Proxy
                        || p.proxy_id.as_deref() != Some(spec.proxy_id.as_str())
                })
                || bundle
                    .upstream
                    .as_ref()
                    .is_some_and(|u| u.namespace != spec.namespace)
            {
                return Err(DeploymentGraphInvalid.into());
            }
            let snapshot = self
                .enter_deployment_mutation_tx(&mut tx, precondition)
                .await?;
            let plan = snapshot.removal_plan(&spec.proxy_id)?;
            if plan.spec_id.as_deref() != Some(spec.id.as_str()) {
                return Err(DeploymentGraphInvalid.into());
            }
            Some(
                snapshot
                    .snapshot()
                    .config
                    .proxies
                    .iter()
                    .find(|p| p.id == spec.proxy_id)
                    .cloned()
                    .ok_or(DeploymentGraphInvalid)?,
            )
        } else {
            self.lock_mtls_dns_admission_tx(&mut tx, &spec.namespace)
                .await?;
            None
        };

        // Existence read inside the transaction is the not-found authority —
        // not the UPDATE's rows_affected. MySQL without CLIENT_FOUND_ROWS
        // (sqlx's default) counts *changed* rows, so an update writing
        // identical values would falsely report 0 for an existing row.
        // FOR UPDATE locks the row against a concurrent delete until commit.
        // SQLite has no FOR UPDATE, but this transaction already holds the
        // database writer lock (taken by lock_mtls_dns_admission_tx).
        let existing_spec_sql = if self.db_type == "sqlite" {
            self.q("SELECT * FROM api_specs WHERE namespace = ? AND id = ?")
        } else {
            self.q("SELECT * FROM api_specs WHERE namespace = ? AND id = ? FOR UPDATE")
        };
        let existing_spec_row = sqlx::query(&existing_spec_sql)
            .bind(&spec.namespace)
            .bind(&spec.id)
            .fetch_optional(&mut *tx)
            .await?;
        let existing_spec: Option<crate::config::types::ApiSpec> = match existing_spec_row {
            Some(row) => Some(
                row_to_api_spec_async(&row, &crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS)
                    .await?,
            ),
            None => None,
        };
        let previous_declared_assoc_ids = match existing_spec.as_ref() {
            Some(existing) => {
                crate::admin::api_specs::declared_proxy_plugin_association_ids_from_stored_spec_async(
                    existing.clone(),
                    None,
                )
                .await
                .map_err(anyhow::Error::msg)?
            }
            None => HashSet::new(),
        };
        let desired_resource_hash = store_canonical_resource_hash_async(bundle.clone()).await?;

        let current_resource_hash = if !spec.resource_hash.is_empty() {
            self.current_api_spec_resource_hash_tx(
                &mut tx,
                bundle,
                spec,
                &previous_declared_assoc_ids,
            )
            .await?
        } else {
            None
        };
        if !spec.resource_hash.is_empty()
            && current_resource_hash.as_deref() == Some(desired_resource_hash.as_str())
        {
            // Bundle is unchanged — only update the api_specs metadata row.
            // The live resource hash never reads `api_specs`, so dangling
            // `api_spec_id` tags can match while the spec row is absent. The
            // SELECT above is the existence authority (and holds FOR UPDATE
            // on PostgreSQL/MySQL until commit). Do not treat rows_affected as
            // matched-row existence: a MySQL no-op UPDATE of an existing row
            // can return 0 changed rows.
            if existing_spec.is_none() {
                anyhow::bail!(
                    "API spec row not found for id {:?} in namespace {:?} during \
                     metadata-only replace",
                    spec.id,
                    spec.namespace
                );
            }
            let tags_json = serialize_api_spec_string_list(&spec.id, "tags", &spec.tags)?;
            let server_urls_json =
                serialize_api_spec_string_list(&spec.id, "server_urls", &spec.server_urls)?;
            let spec_format_str = match spec.spec_format {
                crate::config::types::SpecFormat::Json => "json",
                crate::config::types::SpecFormat::Yaml => "yaml",
            };
            sqlx::query(self.q("UPDATE api_specs SET \
                 spec_content = ?, content_encoding = ?, content_hash = ?, \
                 uncompressed_size = ?, resource_hash = ?, \
                 external_ref_snapshot = ?, external_ref_digest = ?, \
                 spec_format = ?, spec_version = ?, title = ?, info_version = ?, \
                 description = ?, contact_name = ?, contact_email = ?, \
                 license_name = ?, license_identifier = ?, \
                 tags = ?, server_urls = ?, operation_count = ?, \
                 updated_at = ? \
                 WHERE namespace = ? AND id = ?"))
            .bind(&spec.spec_content)
            .bind(&spec.content_encoding)
            .bind(&spec.content_hash)
            .bind(spec.uncompressed_size as i64)
            .bind(&spec.resource_hash)
            .bind(&spec.external_ref_snapshot)
            .bind(&spec.external_ref_digest)
            .bind(spec_format_str)
            .bind(&spec.spec_version)
            .bind(&spec.title)
            .bind(&spec.info_version)
            .bind(&spec.description)
            .bind(&spec.contact_name)
            .bind(&spec.contact_email)
            .bind(&spec.license_name)
            .bind(&spec.license_identifier)
            .bind(&tags_json)
            .bind(&server_urls_json)
            .bind(spec.operation_count as i64)
            .bind(spec.updated_at.to_rfc3339())
            .bind(&spec.namespace)
            .bind(&spec.id)
            .execute(&mut *tx)
            .await?;
            if let Some(precondition) = precondition {
                let candidate = self
                    .conditional_namespace_snapshot_tx(
                        &mut tx,
                        &spec.namespace,
                        Some(&crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS),
                    )
                    .await?;
                validate_deployment_candidate(
                    &candidate.config,
                    precondition.validation_http_client,
                )
                .await?;
                self.record_config_change_tx(
                    &mut tx,
                    &spec.namespace,
                    "proxy",
                    &spec.proxy_id,
                    "upsert",
                )
                .await?;
                self.compact_config_changes_tx(&mut tx, &spec.namespace)
                    .await?;
                self.renew_pinned_restore_lease_tx(&mut tx, &spec.namespace, &precondition.lease)
                    .await?;
            }
            if precondition.is_some() {
                let (fault, _) =
                    crate::config::batch_atomicity::atomic_batch_test_overrides(&spec.namespace);
                Self::check_atomic_batch_fault(fault, AtomicBatchPhase::Commit, 0)?;
                tx.commit().await.map_err(deployment_commit_unknown)?;
            } else {
                tx.commit().await?;
            }
            return Ok(());
        }
        // Resource graph mismatch — fall through to the full replace path. The
        // same `tx` wraps the rest of the operation; opening another `begin()`
        // would double-nest and is redundant.

        self.ensure_no_external_spec_upstream_refs_tx(
            &mut tx,
            &spec.namespace,
            &spec.id,
            &spec.proxy_id,
        )
        .await?;
        // Preserve unknown columns when a selected generated identity survives.
        let retained_generated_rows = if precondition.is_some() {
            let mut rows = Vec::new();
            for table in ["proxies", "plugin_configs", "upstreams"] {
                let stored = sqlx::query(self.q(&format!(
                    "SELECT * FROM {table} WHERE namespace = ? AND api_spec_id = ?"
                )))
                .bind(&spec.namespace)
                .bind(&spec.id)
                .fetch_all(&mut *tx)
                .await?;
                rows.extend(stored.into_iter().map(|row| (table, row)));
            }
            let associations = sqlx::query(
                self.q("SELECT * FROM proxy_plugins WHERE namespace = ? AND proxy_id = ?"),
            )
            .bind(&spec.namespace)
            .bind(&spec.proxy_id)
            .fetch_all(&mut *tx)
            .await?;
            rows.extend(associations.into_iter().map(|row| ("proxy_plugins", row)));
            rows
        } else {
            Vec::new()
        };
        let deleted_plugin_config_ids = self
            .select_resource_ids_tx(
                &mut tx,
                "plugin_configs",
                &spec.namespace,
                Some(("api_spec_id", &spec.id)),
                false,
            )
            .await?;
        let deleted_upstream_ids = self
            .select_resource_ids_tx(
                &mut tx,
                "upstreams",
                &spec.namespace,
                Some(("api_spec_id", &spec.id)),
                false,
            )
            .await?;

        // The conditional profile never removes a shared group plugin.
        let associated_proxy_group_plugins = if precondition.is_none() {
            self.associated_proxy_group_plugin_ids_tx(&mut tx, &spec.namespace, &spec.proxy_id)
                .await?
        } else {
            Vec::new()
        };

        // Delete only spec-owned plugin_configs. Hand-added plugins (api_spec_id IS NULL)
        // are intentionally preserved. The proxy itself is updated in place (not deleted)
        // so FK cascades do not wipe hand-added plugins.
        sqlx::query(self.q("DELETE FROM plugin_configs WHERE api_spec_id = ? AND namespace = ?"))
            .bind(&spec.id)
            .bind(&spec.namespace)
            .execute(&mut *tx)
            .await?;

        // Fix 3: proxies.upstream_id FK is ON DELETE RESTRICT (not SET NULL).
        // We must clear proxy.upstream_id BEFORE deleting the old upstream row,
        // otherwise the DELETE violates the FK and rolls back the transaction.
        sqlx::query(self.q("UPDATE proxies SET upstream_id = NULL \
                 WHERE id = ? AND api_spec_id = ? AND namespace = ?"))
        .bind(&spec.proxy_id)
        .bind(&spec.id)
        .bind(&spec.namespace)
        .execute(&mut *tx)
        .await?;

        // Now safe to delete spec-owned upstreams — no proxy references them.
        sqlx::query(self.q("DELETE FROM upstreams WHERE api_spec_id = ? AND namespace = ?"))
            .bind(&spec.id)
            .bind(&spec.namespace)
            .execute(&mut *tx)
            .await?;
        for id in &deleted_plugin_config_ids {
            self.record_config_change_tx(&mut tx, &spec.namespace, "plugin_config", id, "delete")
                .await?;
        }
        for id in &deleted_upstream_ids {
            self.record_config_change_tx(&mut tx, &spec.namespace, "upstream", id, "delete")
                .await?;
        }

        // Insert the new upstream (if present).
        if let Some(u) = &bundle.upstream {
            let targets_json = serde_json::to_string(&u.targets)?;
            let algo_json = serde_json::to_string(&u.algorithm)?;
            let algo_str = algo_json.trim_matches('"');
            let health_checks_json = u
                .health_checks
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let service_discovery_json = u
                .service_discovery
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let subsets_json = u.subsets.as_ref().map(serde_json::to_string).transpose()?;
            let hash_on_cookie_config_json = u
                .hash_on_cookie_config
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let backend_tls_san_allow_list_json = upstream_backend_tls_san_allow_list_json(u)?;

            sqlx::query(self.q("INSERT INTO upstreams \
                 (labels, id, namespace, name, targets, algorithm, hash_on, hash_on_cookie_config, \
                  health_checks, service_discovery, subsets, backend_tls_client_cert_path, \
                  backend_tls_client_key_path, backend_tls_verify_server_cert, \
                  backend_tls_server_ca_cert_path, backend_tls_sni, \
                  backend_tls_san_allow_list, api_spec_id, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"))
            .bind(serde_json::to_string(&u.labels)?)
            .bind(&u.id)
            .bind(&u.namespace)
            .bind(&u.name)
            .bind(&targets_json)
            .bind(algo_str)
            .bind(&u.hash_on)
            .bind(&hash_on_cookie_config_json)
            .bind(&health_checks_json)
            .bind(&service_discovery_json)
            .bind(&subsets_json)
            .bind(&u.backend_tls_client_cert_path)
            .bind(&u.backend_tls_client_key_path)
            .bind(u.backend_tls_verify_server_cert as i32)
            .bind(&u.backend_tls_server_ca_cert_path)
            .bind(&u.backend_tls_sni)
            .bind(&backend_tls_san_allow_list_json)
            .bind(&spec.id)
            .bind(u.created_at.to_rfc3339())
            .bind(u.updated_at.to_rfc3339())
            .execute(&mut *tx)
            .await?;
        }

        // UPDATE proxy in place (preserves the primary key and created_at, so
        // hand-added plugins whose proxy_id FK points at this row are unaffected).
        {
            let p = &bundle.proxy;
            self.ensure_proxy_route_unique_tx(&mut tx, p, Some(&p.id))
                .await?;
            let hosts_json = serde_json::to_string(&p.hosts)?;
            let circuit_breaker_json = p
                .circuit_breaker
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let retry_json = p.retry.as_ref().map(serde_json::to_string).transpose()?;
            let response_body_mode_str = match p.response_body_mode {
                ResponseBodyMode::Buffer => "buffer",
                ResponseBodyMode::Stream => "stream",
            };
            let stream_match_json = serialize_stream_match(p)?;

            sqlx::query(self.q("UPDATE proxies SET labels=?, \
                 namespace = ?, name = ?, hosts = ?, listen_path = ?, backend_scheme = ?, \
                 backend_host = ?, backend_port = ?, backend_path = ?, \
                 strip_listen_path = ?, preserve_host_header = ?, \
                 backend_connect_timeout_ms = ?, backend_read_timeout_ms = ?, \
                 backend_write_timeout_ms = ?, \
                 backend_tls_client_cert_path = ?, backend_tls_client_key_path = ?, \
                 backend_tls_verify_server_cert = ?, backend_tls_server_ca_cert_path = ?, \
                 dns_override = ?, dns_cache_ttl_seconds = ?, auth_mode = ?, upstream_id = ?, \
                 upstream_subset = ?, \
                 circuit_breaker = ?, retry = ?, response_body_mode = ?, \
                 pool_idle_timeout_seconds = ?, pool_enable_http_keep_alive = ?, \
                 pool_enable_http2 = ?, pool_tcp_keepalive_seconds = ?, \
                 pool_http2_keep_alive_interval_seconds = ?, \
                 pool_http2_keep_alive_timeout_seconds = ?, \
                 pool_http2_initial_stream_window_size = ?, \
                 pool_http2_initial_connection_window_size = ?, \
                 pool_http2_adaptive_window = ?, pool_http2_max_frame_size = ?, \
                 pool_http2_max_concurrent_streams = ?, \
                 pool_http3_connections_per_backend = ?, \
                 listen_port = ?, frontend_tls = ?, passthrough = ?, \
                 udp_idle_timeout_seconds = ?, tcp_idle_timeout_seconds = ?, \
                 websocket_idle_timeout_seconds = ?, websocket_permessage_deflate = ?, \
                 allow_path_parameters = ?, \
                 allowed_methods = ?, allowed_ws_origins = ?, \
                 udp_max_response_amplification_factor = ?, \
                 stream_proxy_protocol = ?, backend_proxy_protocol = ?, stream_match = ?, \
                 api_spec_id = ?, updated_at = ? \
                 WHERE id = ? AND namespace = ?"))
            .bind(serde_json::to_string(&p.labels)?)
            .bind(&p.namespace)
            .bind(&p.name)
            .bind(&hosts_json)
            .bind(&p.listen_path)
            .bind(p.effective_scheme().to_scheme_str())
            .bind(&p.backend_host)
            .bind(p.backend_port as i32)
            .bind(&p.backend_path)
            .bind(if p.strip_listen_path { 1i32 } else { 0 })
            .bind(if p.preserve_host_header { 1i32 } else { 0 })
            .bind(p.backend_connect_timeout_ms as i64)
            .bind(p.backend_read_timeout_ms as i64)
            .bind(p.backend_write_timeout_ms as i64)
            .bind(&p.backend_tls_client_cert_path)
            .bind(&p.backend_tls_client_key_path)
            .bind(if p.backend_tls_verify_server_cert {
                1i32
            } else {
                0
            })
            .bind(&p.backend_tls_server_ca_cert_path)
            .bind(&p.dns_override)
            .bind(p.dns_cache_ttl_seconds.map(|v| v as i64))
            .bind(match p.auth_mode {
                AuthMode::Multi => "multi",
                _ => "single",
            })
            .bind(&p.upstream_id)
            .bind(&p.upstream_subset)
            .bind(&circuit_breaker_json)
            .bind(&retry_json)
            .bind(response_body_mode_str)
            .bind(p.pool_idle_timeout_seconds.map(|v| v as i64))
            .bind(
                p.pool_enable_http_keep_alive
                    .map(|v| if v { 1i32 } else { 0 }),
            )
            .bind(p.pool_enable_http2.map(|v| if v { 1i32 } else { 0 }))
            .bind(p.pool_tcp_keepalive_seconds.map(|v| v as i64))
            .bind(p.pool_http2_keep_alive_interval_seconds.map(|v| v as i64))
            .bind(p.pool_http2_keep_alive_timeout_seconds.map(|v| v as i64))
            .bind(p.pool_http2_initial_stream_window_size.map(|v| v as i64))
            .bind(
                p.pool_http2_initial_connection_window_size
                    .map(|v| v as i64),
            )
            .bind(
                p.pool_http2_adaptive_window
                    .map(|v| if v { 1i32 } else { 0 }),
            )
            .bind(p.pool_http2_max_frame_size.map(|v| v as i64))
            .bind(p.pool_http2_max_concurrent_streams.map(|v| v as i64))
            .bind(p.pool_http3_connections_per_backend.map(|v| v as i64))
            .bind(p.listen_port.map(|v| v as i32))
            .bind(if p.frontend_tls { 1i32 } else { 0 })
            .bind(if p.passthrough { 1i32 } else { 0 })
            .bind(p.udp_idle_timeout_seconds as i64)
            .bind(p.tcp_idle_timeout_seconds.map(|v| v as i64))
            .bind(p.websocket_idle_timeout_seconds.map(|v| v as i64))
            .bind(p.websocket_permessage_deflate.as_str())
            .bind(if p.allow_path_parameters { 1i32 } else { 0 })
            .bind(
                p.allowed_methods
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?,
            )
            .bind(if p.allowed_ws_origins.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&p.allowed_ws_origins)?)
            })
            .bind(p.udp_max_response_amplification_factor.map(|v| v as f64))
            .bind(p.stream_proxy_protocol.map(|v| if v { 1i32 } else { 0 }))
            .bind(p.backend_proxy_protocol.map(|v| v.as_str()))
            .bind(&stream_match_json)
            .bind(&spec.id)
            .bind(p.updated_at.to_rfc3339())
            // WHERE clause — match by primary key
            .bind(&p.id)
            .bind(&p.namespace)
            .execute(&mut *tx)
            .await?;
        }

        // Insert new spec-owned plugin_configs.
        for pc in &bundle.plugins {
            let config_json = serde_json::to_string(&pc.config)?;
            let scope_str = match pc.scope {
                crate::config::types::PluginScope::Proxy => "proxy",
                crate::config::types::PluginScope::ProxyGroup => "proxy_group",
                crate::config::types::PluginScope::Global => "global",
            };
            sqlx::query(self.q("INSERT INTO plugin_configs \
                 (labels, id, namespace, plugin_name, config, scope, proxy_id, enabled, \
                  priority_override, trigger_json, api_spec_id, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"))
            .bind(serde_json::to_string(&pc.labels)?)
            .bind(&pc.id)
            .bind(&pc.namespace)
            .bind(&pc.plugin_name)
            .bind(&config_json)
            .bind(scope_str)
            .bind(&pc.proxy_id)
            .bind(if pc.enabled { 1i32 } else { 0 })
            .bind(pc.priority_override.map(|v| v as i32))
            .bind(plugin_config_trigger_json(pc)?)
            .bind(&spec.id)
            .bind(pc.created_at.to_rfc3339())
            .bind(pc.updated_at.to_rfc3339())
            .execute(&mut *tx)
            .await?;
        }

        // Rebuild the proxy_plugins junction table for this proxy. Associations
        // declared in the previous spec are removed when absent from the new
        // document; truly hand-added associations remain untouched.
        let desired_assoc_ids: HashSet<String> = bundle
            .proxy
            .plugins
            .iter()
            .map(|a| a.plugin_config_id.clone())
            .collect();
        for previous_id in &previous_declared_assoc_ids {
            if !desired_assoc_ids.contains(previous_id) {
                sqlx::query(self.q("DELETE FROM proxy_plugins \
                     WHERE namespace = ? AND proxy_id = ? AND plugin_config_id = ?"))
                .bind(&spec.namespace)
                .bind(&bundle.proxy.id)
                .bind(previous_id)
                .execute(&mut *tx)
                .await?;
            }
        }
        for assoc in &bundle.proxy.plugins {
            if precondition.is_some() {
                continue;
            }
            sqlx::query(self.q("DELETE FROM proxy_plugins \
                 WHERE namespace = ? AND proxy_id = ? AND plugin_config_id = ?"))
            .bind(&spec.namespace)
            .bind(&bundle.proxy.id)
            .bind(&assoc.plugin_config_id)
            .execute(&mut *tx)
            .await?;
        }
        // Re-insert — plugin_configs rows now exist (inserted above), so FK is satisfied.
        for assoc in &bundle.proxy.plugins {
            let exists = sqlx::query(self.q("SELECT 1 FROM proxy_plugins \
                WHERE namespace = ? AND proxy_id = ? AND plugin_config_id = ?"))
            .bind(&spec.namespace)
            .bind(&bundle.proxy.id)
            .bind(&assoc.plugin_config_id)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
            if !exists {
                sqlx::query(self.q("INSERT INTO proxy_plugins \
                    (namespace, proxy_id, plugin_config_id) VALUES (?, ?, ?)"))
                .bind(&spec.namespace)
                .bind(&bundle.proxy.id)
                .bind(&assoc.plugin_config_id)
                .execute(&mut *tx)
                .await?;
            }
        }
        if precondition.is_none() {
            self.cleanup_orphaned_proxy_group_plugins(
                &mut tx,
                &spec.namespace,
                &associated_proxy_group_plugins,
            )
            .await?;
        }

        // Update the api_specs row (no CASCADE delete needed since proxy survives).
        let tags_json = serialize_api_spec_string_list(&spec.id, "tags", &spec.tags)?;
        let server_urls_json =
            serialize_api_spec_string_list(&spec.id, "server_urls", &spec.server_urls)?;
        let spec_format_str = match spec.spec_format {
            crate::config::types::SpecFormat::Json => "json",
            crate::config::types::SpecFormat::Yaml => "yaml",
        };
        sqlx::query(self.q("UPDATE api_specs SET \
             proxy_id = ?, spec_content = ?, content_encoding = ?, content_hash = ?, \
             uncompressed_size = ?, \
             spec_format = ?, spec_version = ?, title = ?, info_version = ?, \
             description = ?, contact_name = ?, contact_email = ?, \
             license_name = ?, license_identifier = ?, \
             tags = ?, server_urls = ?, operation_count = ?, resource_hash = ?, \
             external_ref_snapshot = ?, external_ref_digest = ?, \
             updated_at = ? \
             WHERE namespace = ? AND id = ?"))
        .bind(&spec.proxy_id)
        .bind(&spec.spec_content)
        .bind(&spec.content_encoding)
        .bind(&spec.content_hash)
        .bind(spec.uncompressed_size as i64)
        .bind(spec_format_str)
        .bind(&spec.spec_version)
        .bind(&spec.title)
        .bind(&spec.info_version)
        .bind(&spec.description)
        .bind(&spec.contact_name)
        .bind(&spec.contact_email)
        .bind(&spec.license_name)
        .bind(&spec.license_identifier)
        .bind(&tags_json)
        .bind(&server_urls_json)
        .bind(spec.operation_count as i64)
        .bind(&spec.resource_hash)
        .bind(&spec.external_ref_snapshot)
        .bind(&spec.external_ref_digest)
        .bind(spec.updated_at.to_rfc3339())
        .bind(&spec.namespace)
        .bind(&spec.id)
        .execute(&mut *tx)
        .await?;
        self.validate_namespace_admission_tx(&mut tx, &spec.namespace)
            .await?;
        self.record_config_change_tx(
            &mut tx,
            &bundle.proxy.namespace,
            "proxy",
            &bundle.proxy.id,
            "upsert",
        )
        .await?;
        if let Some(u) = &bundle.upstream {
            self.record_config_change_tx(&mut tx, &u.namespace, "upstream", &u.id, "upsert")
                .await?;
        }
        for pc in &bundle.plugins {
            self.record_config_change_tx(&mut tx, &pc.namespace, "plugin_config", &pc.id, "upsert")
                .await?;
        }
        self.compact_config_changes_tx(&mut tx, &spec.namespace)
            .await?;

        for (table, row) in &retained_generated_rows {
            self.preserve_deployment_unknown_columns_tx(
                &mut tx,
                table,
                row,
                previous_proxy.as_ref(),
            )
            .await?;
        }
        if let Some(precondition) = precondition {
            let candidate = self
                .conditional_namespace_snapshot_tx(
                    &mut tx,
                    &spec.namespace,
                    Some(&crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS),
                )
                .await?;
            validate_deployment_candidate(&candidate.config, precondition.validation_http_client)
                .await?;
            self.renew_pinned_restore_lease_tx(&mut tx, &spec.namespace, &precondition.lease)
                .await?;
        }
        if precondition.is_some() {
            let (fault, _) =
                crate::config::batch_atomicity::atomic_batch_test_overrides(&spec.namespace);
            Self::check_atomic_batch_fault(fault, AtomicBatchPhase::Commit, 0)?;
            tx.commit().await.map_err(deployment_commit_unknown)?;
        } else {
            tx.commit().await?;
        }
        Ok(())
    }

    async fn preserve_deployment_unknown_columns_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        table: &str,
        row: &AnyRow,
        previous_proxy: Option<&Proxy>,
    ) -> Result<(), anyhow::Error> {
        use sqlx::Column;
        use sqlx::any::AnyTypeInfoKind;
        let Some(known) = deployment_known_columns(table) else {
            anyhow::bail!("Unsupported deployment resource table");
        };
        let predicate = if table == "proxy_plugins" {
            "namespace = ? AND proxy_id = ? AND plugin_config_id = ?"
        } else {
            "namespace = ? AND id = ?"
        };
        let select = self.q(&format!("SELECT * FROM {table} WHERE {predicate}"));
        let query = sqlx::query(&select).bind(row.try_get::<String, _>("namespace")?);
        let query = if table == "proxy_plugins" {
            query
                .bind(row.try_get::<String, _>("proxy_id")?)
                .bind(row.try_get::<String, _>("plugin_config_id")?)
        } else {
            query.bind(row.try_get::<String, _>("id")?)
        };
        let Some(current) = query.fetch_optional(&mut **tx).await? else {
            // A selected identity intentionally removed by this replacement.
            return Ok(());
        };
        // Compare the final association projection, after generated links are
        // rebuilt and hand-added links have survived the replacement.
        let (old_plugins, new_plugins) = if table == "proxies" {
            let previous = previous_proxy.ok_or(DeploymentGraphInvalid)?;
            let associations = self
                .load_proxy_plugin_associations_for_proxy_tx(
                    &previous.namespace,
                    &previous.id,
                    "deployment preservation",
                    tx,
                )
                .await?;
            (previous.plugins.clone(), associations)
        } else {
            (Vec::new(), Vec::new())
        };
        let mut old_known = deployment_known_sql_resource(table, row, old_plugins)?;
        let mut new_known = deployment_known_sql_resource(table, &current, new_plugins)?;
        for value in [&mut old_known, &mut new_known] {
            if let Some(object) = value.as_object_mut() {
                object.remove("created_at");
                object.remove("updated_at");
            }
        }
        let unchanged = old_known == new_known;
        for column in row.columns() {
            if !unchanged && known.contains(&column.name()) && column.name() != "created_at" {
                continue;
            }
            // Identifiers come from database metadata, never request input.
            // Refuse an identifier that cannot be quoted safely on every store.
            if !column
                .name()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                anyhow::bail!("Unsupported deployment column identifier");
            }
            let quoted = if self.db_type == "mysql" {
                format!("`{}`", column.name())
            } else {
                format!("\"{}\"", column.name())
            };
            let sql = self.q(&format!(
                "UPDATE {table} SET {quoted} = ? WHERE {predicate}"
            ));
            let value = deployment_sql_scalar(row, column.ordinal())?;
            let query = sqlx::query(&sql);
            let query = match value {
                DeploymentSqlScalar::Null(kind) => match kind {
                    AnyTypeInfoKind::Bool => query.bind(Option::<bool>::None),
                    AnyTypeInfoKind::SmallInt => query.bind(Option::<i16>::None),
                    AnyTypeInfoKind::Integer => query.bind(Option::<i32>::None),
                    AnyTypeInfoKind::BigInt => query.bind(Option::<i64>::None),
                    AnyTypeInfoKind::Real => query.bind(Option::<f32>::None),
                    AnyTypeInfoKind::Double => query.bind(Option::<f64>::None),
                    AnyTypeInfoKind::Blob => query.bind(Option::<Vec<u8>>::None),
                    AnyTypeInfoKind::Text | AnyTypeInfoKind::Null => {
                        query.bind(Option::<String>::None)
                    }
                },
                DeploymentSqlScalar::Bool(value) => query.bind(value),
                DeploymentSqlScalar::SmallInt(value) => query.bind(value),
                DeploymentSqlScalar::Integer(value) => query.bind(value),
                DeploymentSqlScalar::BigInt(value) => query.bind(value),
                DeploymentSqlScalar::Real(value) => query.bind(value),
                DeploymentSqlScalar::Double(value) => query.bind(value),
                DeploymentSqlScalar::Text(value) => query.bind(value),
                DeploymentSqlScalar::Blob(value) => query.bind(value),
            };
            let query = query.bind(row.try_get::<String, _>("namespace")?);
            let query = if table == "proxy_plugins" {
                query
                    .bind(row.try_get::<String, _>("proxy_id")?)
                    .bind(row.try_get::<String, _>("plugin_config_id")?)
            } else {
                query.bind(row.try_get::<String, _>("id")?)
            };
            query.execute(&mut **tx).await?;
        }
        Ok(())
    }

    async fn current_api_spec_resource_hash_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &crate::config::types::ApiSpec,
        previous_declared_assoc_ids: &HashSet<String>,
    ) -> Result<Option<String>, anyhow::Error> {
        let plugin_rows: Vec<AnyRow> = sqlx::query(self.q(concat!(
            "SELECT * FROM plugin_configs ",
            "WHERE namespace = ? AND api_spec_id = ? ",
            "ORDER BY created_at ASC, id ASC"
        )))
        .bind(&spec.namespace)
        .bind(&spec.id)
        .fetch_all(&mut **tx)
        .await?;
        let mut plugins = Vec::with_capacity(plugin_rows.len());
        for row in &plugin_rows {
            let mut plugin = row_to_plugin_config(row)?;
            plugin.normalize_fields();
            plugins.push(plugin);
        }

        let spec_owned_plugin_ids: HashSet<String> =
            plugins.iter().map(|pc| pc.id.clone()).collect();
        let desired_assoc_ids: HashSet<String> = bundle
            .proxy
            .plugins
            .iter()
            .map(|assoc| assoc.plugin_config_id.clone())
            .collect();
        let mut relevant_assoc_ids = spec_owned_plugin_ids.clone();
        relevant_assoc_ids.extend(previous_declared_assoc_ids.iter().cloned());
        relevant_assoc_ids.extend(desired_assoc_ids.iter().cloned());

        let assoc_rows: Vec<AnyRow> =
            sqlx::query(self.q(
                "SELECT plugin_config_id FROM proxy_plugins WHERE namespace = ? AND proxy_id = ?",
            ))
            .bind(&spec.namespace)
            .bind(&spec.proxy_id)
            .fetch_all(&mut **tx)
            .await?;
        let mut current_relevant_assoc_ids = HashSet::new();
        for row in &assoc_rows {
            if let Ok(id) = row.try_get::<String, _>("plugin_config_id")
                && relevant_assoc_ids.contains(&id)
            {
                current_relevant_assoc_ids.insert(id);
            }
        }
        if current_relevant_assoc_ids != desired_assoc_ids {
            return Ok(None);
        }

        let proxy_row: Option<AnyRow> = sqlx::query(
            self.q("SELECT * FROM proxies WHERE id = ? AND namespace = ? AND api_spec_id = ?"),
        )
        .bind(&spec.proxy_id)
        .bind(&spec.namespace)
        .bind(&spec.id)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(proxy_row) = proxy_row else {
            return Ok(None);
        };
        let desired_assocs: Vec<PluginAssociation> = bundle
            .proxy
            .plugins
            .iter()
            .filter(|assoc| current_relevant_assoc_ids.contains(&assoc.plugin_config_id))
            .cloned()
            .collect();
        let mut proxy = row_to_proxy(&proxy_row, spec.proxy_id.clone(), desired_assocs)?;
        proxy.normalize_fields();

        let upstream_rows: Vec<AnyRow> =
            sqlx::query(self.q("SELECT * FROM upstreams WHERE namespace = ? AND api_spec_id = ?"))
                .bind(&spec.namespace)
                .bind(&spec.id)
                .fetch_all(&mut **tx)
                .await?;
        if upstream_rows.len() > 1 {
            return Ok(None);
        }
        let upstream =
            upstream_rows
                .first()
                .map(row_to_upstream)
                .transpose()?
                .map(|mut upstream| {
                    upstream.normalize_fields();
                    upstream
                });

        let current = crate::admin::api_specs::ExtractedBundle {
            proxy,
            upstream,
            plugins,
        };
        crate::admin::api_specs::hash_resource_bundle_async(current)
            .await
            .map(Some)
    }

    async fn ensure_no_external_spec_upstream_refs_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        namespace: &str,
        spec_id: &str,
        spec_proxy_id: &str,
    ) -> Result<(), anyhow::Error> {
        let row: Option<AnyRow> = sqlx::query(self.q(concat!(
            "SELECT p.id AS proxy_id, p.upstream_id AS upstream_id ",
            "FROM proxies p ",
            // Upstream identity is (namespace, id) since issue #4627, so the
            // join must carry the namespace or it would match a same-id
            // upstream owned by a different tenant.
            "INNER JOIN upstreams u ",
            "ON p.namespace = u.namespace AND p.upstream_id = u.id ",
            "WHERE u.namespace = ? AND u.api_spec_id = ? AND p.id <> ? ",
            "LIMIT 1"
        )))
        .bind(namespace)
        .bind(spec_id)
        .bind(spec_proxy_id)
        .fetch_optional(&mut **tx)
        .await?;

        if let Some(row) = row {
            let proxy_id = row
                .try_get::<String, _>("proxy_id")
                .unwrap_or_else(|_| "<unknown>".to_string());
            let upstream_id = row
                .try_get::<String, _>("upstream_id")
                .unwrap_or_else(|_| "<unknown>".to_string());
            return Err(ExternalSpecUpstreamConflict::Proxy {
                proxy_id,
                upstream_id,
                spec_id: spec_id.to_string(),
            }
            .into());
        }

        // Every selected spec-owned upstream id must decode. Silently dropping
        // a row on try_get failure shrinks the protected set and can make an
        // all-failed selection look empty, skipping the mesh_route_dispatch
        // scan and allowing replace/delete to commit with dangling external
        // references (issue #3210). The empty-set fast path is only for a
        // query that truly returned no rows.
        let upstream_rows: Vec<AnyRow> =
            sqlx::query(self.q("SELECT id FROM upstreams WHERE namespace = ? AND api_spec_id = ?"))
                .bind(namespace)
                .bind(spec_id)
                .fetch_all(&mut **tx)
                .await?;
        if upstream_rows.is_empty() {
            return Ok(());
        }
        let mut spec_upstream_ids = HashSet::with_capacity(upstream_rows.len());
        for row in &upstream_rows {
            let id = row.try_get::<String, _>("id").map_err(|e| {
                anyhow::Error::from(e).context(format!(
                    "operation=ensure_no_external_spec_upstream_refs resource=upstreams \
                     namespace={namespace:?} api_spec_id={spec_id:?} column=id: \
                     failed to decode spec-owned upstream id required for external reference checks"
                ))
            })?;
            spec_upstream_ids.insert(id);
        }

        // Namespace-scoped for the same reason as
        // `mesh_route_dispatch_plugin_configs_tx`: a same-id upstream in
        // another tenant is not a reference to this spec's upstream.
        let plugin_rows: Vec<AnyRow> = sqlx::query(self.q("SELECT * FROM plugin_configs \
             WHERE namespace = ? AND plugin_name = ? AND enabled = 1"))
        .bind(namespace)
        .bind("mesh_route_dispatch")
        .fetch_all(&mut **tx)
        .await?;
        for row in &plugin_rows {
            let plugin = row_to_plugin_config(row)?;
            if plugin.api_spec_id.as_deref() == Some(spec_id) {
                continue;
            }
            if let Some(upstream_id) =
                mesh_route_dispatch_referenced_upstream(&plugin, &spec_upstream_ids)
            {
                return Err(ExternalSpecUpstreamConflict::MeshRouteDispatch {
                    plugin_config_id: plugin.id,
                    upstream_id,
                    spec_id: spec_id.to_string(),
                }
                .into());
            }
        }

        Ok(())
    }

    /// Insert the api_specs row inside an existing transaction.
    async fn insert_api_spec_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        spec: &crate::config::types::ApiSpec,
    ) -> Result<(), anyhow::Error> {
        crate::admin::api_specs::external_refs::validate_external_ref_snapshot_pair_async(
            spec.external_ref_snapshot.as_deref(),
            spec.external_ref_digest.as_deref(),
            &crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS,
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!("api_specs external-ref snapshot integrity validation failed")
        })?;
        let spec_format_str = match spec.spec_format {
            crate::config::types::SpecFormat::Json => "json",
            crate::config::types::SpecFormat::Yaml => "yaml",
        };
        let tags_json = serialize_api_spec_string_list(&spec.id, "tags", &spec.tags)?;
        let server_urls_json =
            serialize_api_spec_string_list(&spec.id, "server_urls", &spec.server_urls)?;
        sqlx::query(self.q("INSERT INTO api_specs \
             (id, namespace, proxy_id, spec_version, spec_format, spec_content, \
              content_encoding, uncompressed_size, content_hash, title, info_version, \
              description, contact_name, contact_email, license_name, license_identifier, \
              tags, server_urls, operation_count, resource_hash, \
              external_ref_snapshot, external_ref_digest, \
              created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"))
        .bind(&spec.id)
        .bind(&spec.namespace)
        .bind(&spec.proxy_id)
        .bind(&spec.spec_version)
        .bind(spec_format_str)
        .bind(&spec.spec_content)
        .bind(&spec.content_encoding)
        .bind(spec.uncompressed_size as i64)
        .bind(&spec.content_hash)
        .bind(&spec.title)
        .bind(&spec.info_version)
        .bind(&spec.description)
        .bind(&spec.contact_name)
        .bind(&spec.contact_email)
        .bind(&spec.license_name)
        .bind(&spec.license_identifier)
        .bind(&tags_json)
        .bind(&server_urls_json)
        .bind(spec.operation_count as i64)
        .bind(&spec.resource_hash)
        .bind(&spec.external_ref_snapshot)
        .bind(&spec.external_ref_digest)
        .bind(spec.created_at.to_rfc3339())
        .bind(spec.updated_at.to_rfc3339())
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Fetch a single ApiSpec by namespace + id.
    pub async fn get_api_spec(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<crate::config::types::ApiSpec>, anyhow::Error> {
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT * FROM api_specs WHERE namespace = ? AND id = ?"))
                .bind(namespace)
                .bind(id)
                .fetch_optional(&self.pool())
                .await?;
        match row {
            Some(r) => Ok(Some(
                row_to_api_spec_async(&r, &crate::admin::api_specs::SPEC_READ_CODEC_SLOTS).await?,
            )),
            None => Ok(None),
        }
    }

    /// Fetch a single ApiSpec by namespace + id for write-side admission (`PUT` /
    /// `DELETE`), validating any persisted snapshot under `SPEC_WRITE_CODEC_SLOTS`.
    pub async fn get_api_spec_for_write(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<crate::config::types::ApiSpec>, anyhow::Error> {
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT * FROM api_specs WHERE namespace = ? AND id = ?"))
                .bind(namespace)
                .bind(id)
                .fetch_optional(&self.pool())
                .await?;
        match row {
            Some(r) => Ok(Some(
                row_to_api_spec_async(&r, &crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS).await?,
            )),
            None => Ok(None),
        }
    }

    /// Fetch the ApiSpec that owns a given proxy_id.
    ///
    /// Content GETs use [`Self::get_api_spec_content_by_proxy`]; production
    /// callers of this full-row lookup run under namespace admission (direct
    /// proxy delete recovery/ownership checks), so snapshot validation uses
    /// `SPEC_WRITE_CODEC_SLOTS`.
    pub async fn get_api_spec_by_proxy(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<Option<crate::config::types::ApiSpec>, anyhow::Error> {
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT * FROM api_specs WHERE namespace = ? AND proxy_id = ?"))
                .bind(namespace)
                .bind(proxy_id)
                .fetch_optional(&self.pool())
                .await?;
        match row {
            Some(r) => Ok(Some(
                row_to_api_spec_async(&r, &crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS).await?,
            )),
            None => Ok(None),
        }
    }

    /// Fetch a single ApiSpec by namespace + id for content retrieval without
    /// projecting `external_ref_snapshot`, avoiding snapshot gzip decompression
    /// and SHA-256 verification on Tokio workers during `GET` / `304` reads.
    pub async fn get_api_spec_content(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<crate::config::types::ApiSpec>, anyhow::Error> {
        let row: Option<AnyRow> = sqlx::query(self.q(
            "SELECT id, namespace, proxy_id, spec_version, spec_format, spec_content, \
             content_encoding, uncompressed_size, content_hash, title, info_version, \
             description, contact_name, contact_email, license_name, license_identifier, \
             tags, server_urls, operation_count, resource_hash, external_ref_digest, \
             created_at, updated_at \
             FROM api_specs WHERE namespace = ? AND id = ?",
        ))
        .bind(namespace)
        .bind(id)
        .fetch_optional(&self.pool())
        .await?;
        match row {
            Some(r) => Ok(Some(row_to_api_spec_content(&r)?)),
            None => Ok(None),
        }
    }

    /// Fetch an ApiSpec by proxy_id for content retrieval without projecting
    /// `external_ref_snapshot`.
    pub async fn get_api_spec_content_by_proxy(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<Option<crate::config::types::ApiSpec>, anyhow::Error> {
        let row: Option<AnyRow> = sqlx::query(self.q(
            "SELECT id, namespace, proxy_id, spec_version, spec_format, spec_content, \
             content_encoding, uncompressed_size, content_hash, title, info_version, \
             description, contact_name, contact_email, license_name, license_identifier, \
             tags, server_urls, operation_count, resource_hash, external_ref_digest, \
             created_at, updated_at \
             FROM api_specs WHERE namespace = ? AND proxy_id = ?",
        ))
        .bind(namespace)
        .bind(proxy_id)
        .fetch_optional(&self.pool())
        .await?;
        match row {
            Some(r) => Ok(Some(row_to_api_spec_content(&r)?)),
            None => Ok(None),
        }
    }

    /// Fetch only `(spec_format, content_hash, uncompressed_size)` by
    /// namespace + id for conditional `If-None-Match` (`304`) or budget
    /// preflight checks without transferring blobs.
    pub async fn get_api_spec_conditional_meta(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<crate::config::db_backend::ApiSpecConditionalMeta>, anyhow::Error> {
        let row: Option<AnyRow> = sqlx::query(
            self.q("SELECT spec_format, content_hash, uncompressed_size \
             FROM api_specs WHERE namespace = ? AND id = ?"),
        )
        .bind(namespace)
        .bind(id)
        .fetch_optional(&self.pool())
        .await?;
        match row {
            Some(r) => Ok(Some(row_to_api_spec_conditional_meta(&r)?)),
            None => Ok(None),
        }
    }

    /// Fetch only `(spec_format, content_hash, uncompressed_size)` by
    /// namespace + proxy_id for conditional `If-None-Match` (`304`) or budget
    /// preflight checks without transferring blobs.
    pub async fn get_api_spec_conditional_meta_by_proxy(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<Option<crate::config::db_backend::ApiSpecConditionalMeta>, anyhow::Error> {
        let row: Option<AnyRow> = sqlx::query(
            self.q("SELECT spec_format, content_hash, uncompressed_size \
             FROM api_specs WHERE namespace = ? AND proxy_id = ?"),
        )
        .bind(namespace)
        .bind(proxy_id)
        .fetch_optional(&self.pool())
        .await?;
        match row {
            Some(r) => Ok(Some(row_to_api_spec_conditional_meta(&r)?)),
            None => Ok(None),
        }
    }

    /// List ApiSpecs in a namespace with optional filtering, sorting, and pagination.
    ///
    /// Returns a [`PaginatedResult`] that includes the filtered `total` row count
    /// (ignoring limit/offset) so callers can build "showing X of Y" UI.
    /// The count query uses the same WHERE conditions as the data query; both
    /// are issued against the read pool and run sequentially on a single
    /// connection from that pool.
    pub async fn list_api_specs(
        &self,
        namespace: &str,
        filter: &crate::config::db_backend::ApiSpecListFilter,
    ) -> Result<
        crate::config::db_backend::PaginatedResult<crate::config::types::ApiSpec>,
        anyhow::Error,
    > {
        let admin_read = self.admin_read_pool();
        let source = admin_read.source;
        match self
            .list_api_specs_from_admin_read(namespace, filter, &admin_read.pool)
            .await
        {
            Ok(result) => Ok(result),
            Err(error)
                if source == AdminReadSource::ReadReplica
                    && should_fallback_read_replica_error(&error) =>
            {
                self.mark_read_replica_unavailable("list_api_specs", &error);
                warn!("Read replica admin query failed; retrying list_api_specs against primary");
                let primary_pool = self.pool();
                let retry = self
                    .list_api_specs_from_admin_read(namespace, filter, &primary_pool)
                    .await;
                if retry.is_ok() {
                    info!("Admin read fallback to primary succeeded for list_api_specs");
                }
                retry
            }
            Err(error) => Err(error),
        }
    }

    async fn list_api_specs_from_admin_read(
        &self,
        namespace: &str,
        filter: &crate::config::db_backend::ApiSpecListFilter,
        pool: &AnyPool,
    ) -> Result<
        crate::config::db_backend::PaginatedResult<crate::config::types::ApiSpec>,
        anyhow::Error,
    > {
        use crate::config::db_backend::{ApiSpecSortBy, PaginatedResult, SortOrder};

        // Build WHERE clause dynamically.
        // We collect bind values as strings/i64 in order to use sqlx's typed bind API.
        // All column references are whitelisted — no user input goes into the SQL template.
        //
        // Note: the COUNT and data queries run sequentially without a shared
        // transaction, so `total` can be stale relative to `items` if a
        // concurrent write lands between them.  Standard pagination trade-off;
        // wrapping both in a transaction would serialize all list calls.
        let mut conditions: Vec<&'static str> = vec!["namespace = ?"];
        let mut proxy_id_val: Option<String> = None;
        let mut spec_version_val: Option<String> = None;
        let mut title_contains_val: Option<String> = None;
        let mut updated_since_val: Option<String> = None;
        let mut has_tag_val: Option<String> = None;

        if filter.proxy_id.is_some() {
            conditions.push("proxy_id = ?");
            proxy_id_val = filter.proxy_id.clone();
        }
        if let Some(ref prefix) = filter.spec_version_prefix {
            conditions.push("spec_version LIKE ? ESCAPE '!'");
            spec_version_val = Some(format!("{}%", escape_sql_like_literal(prefix)));
        }
        if let Some(ref substr) = filter.title_contains {
            // LOWER() + LIKE for case-insensitive substring with escaped wildcards.
            conditions.push("LOWER(title) LIKE ? ESCAPE '!'");
            title_contains_val = Some(format!(
                "%{}%",
                escape_sql_like_literal(&substr.to_lowercase())
            ));
        }
        if let Some(ref since) = filter.updated_since {
            conditions.push("updated_at >= ?");
            updated_since_val = Some(since.to_rfc3339());
        }
        if let Some(ref tag) = filter.has_tag {
            // Tags are stored as a JSON text array e.g. `["foo","bar"]`.
            // We match with LIKE `%"tag_name"%` — this correctly handles the JSON
            // quote-wrapping without requiring JSON functions (cross-dialect).
            //
            // SAFETY-CRITICAL CROSS-FILE INVARIANT:
            // The bare LIKE pattern here has NO ESCAPE clause.  It is safe ONLY
            // because tag names containing `"`, `%`, `_`, or `\` are rejected
            // at extract time via `ExtractError::InvalidTagName` in
            // src/admin/api_specs/extractor.rs (tag validation section).
            // Note: `_` is the SQL LIKE single-character wildcard — without
            // rejecting it, `?has_tag=api_v1` would falsely match `apixv1`.
            // If you ever relax that extractor whitelist, you MUST switch this
            // query to use `LIKE ... ESCAPE '\\'` and pre-escape the tag value
            // before binding it — otherwise `%`, `_`, or `\` in a tag name
            // would turn into a wildcard or escape token, producing false
            // positives.
            //
            // MongoDB uses native array membership (`filter_doc.insert("tags", tag)`)
            // with a multikey index and is unaffected by this pattern.
            conditions.push(r#"tags LIKE ?"#);
            has_tag_val = Some(format!("%\"{}\"", tag) + "%");
        }

        let where_clause = conditions.join(" AND ");

        // --- COUNT query (same WHERE, no ORDER BY / LIMIT / OFFSET) ----------
        let count_sql = self.q(&format!(
            "SELECT COUNT(*) AS cnt FROM api_specs WHERE {where_clause}"
        ));
        let mut count_query = sqlx::query(&count_sql).bind(namespace);
        if let Some(ref v) = proxy_id_val {
            count_query = count_query.bind(v);
        }
        if let Some(ref v) = spec_version_val {
            count_query = count_query.bind(v);
        }
        if let Some(ref v) = title_contains_val {
            count_query = count_query.bind(v);
        }
        if let Some(ref v) = updated_since_val {
            count_query = count_query.bind(v);
        }
        if let Some(ref v) = has_tag_val {
            count_query = count_query.bind(v);
        }
        let count_row = count_query.fetch_one(pool).await?;
        let total: i64 = count_row.try_get("cnt")?;

        // --- Data query (ORDER BY + LIMIT + OFFSET) --------------------------
        // Whitelist the ORDER BY column to prevent injection.
        let order_col = match filter.sort_by {
            ApiSpecSortBy::UpdatedAt => "updated_at",
            ApiSpecSortBy::Title => "title",
            ApiSpecSortBy::OperationCount => "operation_count",
            ApiSpecSortBy::CreatedAt => "created_at",
        };
        let order_dir = match filter.order {
            SortOrder::Asc => "ASC",
            SortOrder::Desc => "DESC",
        };

        let sql = self.q(&format!(
            "SELECT id, namespace, proxy_id, spec_version, spec_format, \
             content_encoding, uncompressed_size, content_hash, title, \
             info_version, description, contact_name, contact_email, \
             license_name, license_identifier, tags, server_urls, \
             operation_count, external_ref_digest, created_at, updated_at \
             FROM api_specs WHERE {where_clause} \
             ORDER BY {order_col} {order_dir} LIMIT ? OFFSET ?"
        ));

        let mut query = sqlx::query(&sql).bind(namespace);
        if let Some(ref v) = proxy_id_val {
            query = query.bind(v);
        }
        if let Some(ref v) = spec_version_val {
            query = query.bind(v);
        }
        if let Some(ref v) = title_contains_val {
            query = query.bind(v);
        }
        if let Some(ref v) = updated_since_val {
            query = query.bind(v);
        }
        if let Some(ref v) = has_tag_val {
            query = query.bind(v);
        }
        let rows: Vec<AnyRow> = query
            .bind(filter.limit as i64)
            .bind(filter.offset as i64)
            .fetch_all(pool)
            .await?;
        let mut specs = Vec::with_capacity(rows.len());
        for row in &rows {
            specs.push(row_to_api_spec_summary(row)?);
        }
        Ok(PaginatedResult {
            items: specs,
            total,
        })
    }

    /// Delete an ApiSpec and all resources it owns.
    ///
    /// The api_spec row has FK `proxy_id REFERENCES proxies(id) ON DELETE CASCADE`,
    /// so deleting the proxy cascades to remove the api_specs row and the
    /// proxy-scoped plugin_configs (via plugin_configs.proxy_id FK). Upstreams
    /// have no FK to proxies, so they are cleaned up manually by api_spec_id.
    pub async fn delete_api_spec(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error> {
        let mut tx = self.begin_write_tx().await?;
        // PostgreSQL requires SET TRANSACTION before any other statement in the
        // transaction (including the mTLS DNS admission lock queries below).
        self.use_delete_capture_snapshot_tx(&mut tx).await?;
        self.lock_mtls_dns_admission_tx(&mut tx, namespace).await?;
        let prior_mtls_dns_conflicts = self
            .mtls_dns_identity_conflicts_tx(&mut tx, namespace)
            .await?;

        // Find the proxy_id for this spec.
        let row: Option<AnyRow> =
            sqlx::query(self.q("SELECT proxy_id FROM api_specs WHERE namespace = ? AND id = ?"))
                .bind(namespace)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;

        let Some(row) = row else {
            tx.commit().await?;
            return Ok(false);
        };

        let proxy_id: String = row.try_get("proxy_id")?;

        let proxy_lock_sql = if self.db_type == "sqlite" {
            self.q("SELECT id FROM proxies WHERE id = ? AND namespace = ?")
        } else {
            self.q("SELECT id FROM proxies WHERE id = ? AND namespace = ? FOR UPDATE")
        };
        sqlx::query(&proxy_lock_sql)
            .bind(&proxy_id)
            .bind(namespace)
            .fetch_optional(&mut *tx)
            .await?;

        self.ensure_no_external_spec_upstream_refs_tx(&mut tx, namespace, id, &proxy_id)
            .await?;
        let mut deleted_plugin_config_ids = self
            .select_resource_ids_tx(
                &mut tx,
                "plugin_configs",
                namespace,
                Some(("api_spec_id", id)),
                true,
            )
            .await?;
        let proxy_plugin_sql = if self.db_type == "sqlite" {
            self.q("SELECT id FROM plugin_configs WHERE proxy_id = ? AND namespace = ?")
        } else {
            self.q("SELECT id FROM plugin_configs WHERE proxy_id = ? AND namespace = ? FOR UPDATE")
        };
        let proxy_plugin_rows: Vec<AnyRow> = sqlx::query(&proxy_plugin_sql)
            .bind(&proxy_id)
            .bind(namespace)
            .fetch_all(&mut *tx)
            .await?;
        for row in proxy_plugin_rows {
            let plugin_id: String = row.try_get("id")?;
            if !deleted_plugin_config_ids.contains(&plugin_id) {
                deleted_plugin_config_ids.push(plugin_id);
            }
        }
        let deleted_upstream_ids = self
            .select_resource_ids_tx(
                &mut tx,
                "upstreams",
                namespace,
                Some(("api_spec_id", id)),
                true,
            )
            .await?;

        let associated_proxy_group_plugins = self
            .associated_proxy_group_plugin_ids_tx(&mut tx, namespace, &proxy_id)
            .await?;

        // Delete spec-owned plugin_configs by api_spec_id (belt-and-suspenders;
        // the proxy FK cascade below would handle proxy-scoped ones, but
        // being explicit ensures correctness even if FK enforcement is disabled).
        sqlx::query(self.q("DELETE FROM plugin_configs WHERE api_spec_id = ? AND namespace = ?"))
            .bind(id)
            .bind(namespace)
            .execute(&mut *tx)
            .await?;

        // Delete the proxy. FK ON DELETE CASCADE on api_specs.proxy_id removes
        // the api_specs row. FK ON DELETE CASCADE on plugin_configs.proxy_id
        // removes any remaining proxy-scoped plugins.
        sqlx::query(self.q("DELETE FROM proxies WHERE id = ? AND namespace = ?"))
            .bind(&proxy_id)
            .bind(namespace)
            .execute(&mut *tx)
            .await?;

        // Deleting the proxy removes proxy_plugins junction rows via FK
        // cascade. If a spec-associated proxy was the last proxy referencing a
        // proxy_group plugin, mirror delete_proxy() and remove that now-orphaned
        // shared plugin config inside the same transaction.
        self.cleanup_orphaned_proxy_group_plugins(
            &mut tx,
            namespace,
            &associated_proxy_group_plugins,
        )
        .await?;

        // Delete spec-owned upstream (no FK cascade on this path).
        sqlx::query(self.q("DELETE FROM upstreams WHERE api_spec_id = ? AND namespace = ?"))
            .bind(id)
            .bind(namespace)
            .execute(&mut *tx)
            .await?;

        // Defensive explicit delete of the api_specs row in case the FK
        // cascade did not fire (e.g. SQLite with foreign_keys OFF).
        sqlx::query(self.q("DELETE FROM api_specs WHERE id = ? AND namespace = ?"))
            .bind(id)
            .bind(namespace)
            .execute(&mut *tx)
            .await?;
        self.validate_namespace_repair_delete_admission_tx(
            &mut tx,
            namespace,
            &prior_mtls_dns_conflicts,
        )
        .await?;
        self.record_config_change_tx(&mut tx, namespace, "proxy", &proxy_id, "delete")
            .await?;
        for plugin_id in deleted_plugin_config_ids {
            self.record_config_change_tx(&mut tx, namespace, "plugin_config", &plugin_id, "delete")
                .await?;
        }
        for upstream_id in deleted_upstream_ids {
            self.record_config_change_tx(&mut tx, namespace, "upstream", &upstream_id, "delete")
                .await?;
        }
        self.compact_config_changes_tx(&mut tx, namespace).await?;

        tx.commit().await?;
        Ok(true)
    }

    /// List plugin configs owned by `spec_id` (i.e., tagged with
    /// `api_spec_id = spec_id`).
    ///
    /// Used by the PUT handler to reuse existing plugin IDs rather than
    /// minting fresh UUIDs on every re-submit of a spec with empty plugin IDs.
    /// Admin-only — NEVER call from polling loops or GatewayConfig loading.
    pub async fn list_spec_owned_plugin_configs(
        &self,
        namespace: &str,
        spec_id: &str,
    ) -> Result<Vec<PluginConfig>, anyhow::Error> {
        let start = std::time::Instant::now();
        let rows: Vec<AnyRow> = sqlx::query(self.q(concat!(
            "SELECT * FROM plugin_configs ",
            "WHERE namespace = ? AND api_spec_id = ? ",
            "ORDER BY created_at ASC, id ASC"
        )))
        .bind(namespace)
        .bind(spec_id)
        .fetch_all(&self.pool())
        .await?;

        let mut configs = Vec::with_capacity(rows.len());
        for row in rows {
            configs.push(row_to_plugin_config(&row)?);
        }
        self.check_slow_query("list_spec_owned_plugin_configs", start);
        Ok(configs)
    }

    /// List upstreams owned by `spec_id` (i.e., tagged with
    /// `api_spec_id = spec_id`).
    ///
    /// Used by the PUT handler to reuse the previous spec-owned upstream ID
    /// even when direct admin CRUD drifted the proxy's upstream pointer.
    /// Admin-only — NEVER call from polling loops or GatewayConfig loading.
    pub async fn list_spec_owned_upstreams(
        &self,
        namespace: &str,
        spec_id: &str,
    ) -> Result<Vec<Upstream>, anyhow::Error> {
        let start = std::time::Instant::now();
        let rows: Vec<AnyRow> = sqlx::query(self.q(concat!(
            "SELECT * FROM upstreams ",
            "WHERE namespace = ? AND api_spec_id = ? ",
            "ORDER BY created_at ASC, id ASC"
        )))
        .bind(namespace)
        .bind(spec_id)
        .fetch_all(&self.pool())
        .await?;

        let mut upstreams = Vec::with_capacity(rows.len());
        for row in rows {
            upstreams.push(row_to_upstream(&row)?);
        }
        self.check_slow_query("list_spec_owned_upstreams", start);
        Ok(upstreams)
    }

    pub async fn insert_audit_event(
        &self,
        event: &crate::admin::audit::AuditEvent,
    ) -> Result<(), anyhow::Error> {
        let start = std::time::Instant::now();
        let diff = serde_json::to_string(&event.diff)?;
        // Insert-only and idempotent on the primary key (issue #2421).
        // Durable-spool replay after a crash, a partial failure, or a shutdown
        // deadline re-delivers the *same* `id`, so a second delivery must
        // converge to the one already-durable row instead of raising a
        // duplicate-key error the retry loop would keep burning attempts on.
        // Neither branch ever mutates an existing audit row: PostgreSQL/SQLite
        // use `DO NOTHING`, and MySQL's `ON DUPLICATE KEY UPDATE id = id`
        // assigns the primary key to itself, which is a no-op write of no
        // column. `INSERT IGNORE` is deliberately not used because it also
        // downgrades unrelated errors (truncation, bad values) to warnings and
        // would silently accept a malformed audit row. This is a single
        // statement, so it needs no transaction.
        let on_conflict = if self.db_type == "mysql" {
            " ON DUPLICATE KEY UPDATE id = id"
        } else {
            " ON CONFLICT (id) DO NOTHING"
        };
        sqlx::query(self.q(&format!(
            "INSERT INTO audit_events \
             (id, ts, actor, action, resource_type, resource_id, namespace, \
              namespace_at_event, source_address, request_id, outcome, diff) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?){on_conflict}"
        )))
        .bind(&event.id)
        .bind(audit_ts_string(&event.ts))
        .bind(&event.actor)
        .bind(&event.action)
        .bind(&event.resource_type)
        .bind(&event.resource_id)
        .bind(&event.namespace)
        .bind(&event.namespace_at_event)
        .bind(&event.source_address)
        .bind(&event.request_id)
        .bind(&event.outcome)
        .bind(diff)
        .execute(&self.pool())
        .await?;
        self.check_slow_query("insert_audit_event", start);
        // Retention is best-effort after a successful insert so enqueue/insert
        // semantics stay unchanged when prune fails (see #2421 for delivery loss).
        if self.audit_retention.is_enabled()
            && let Err(error) = self
                .prune_audit_events_with_mode(&event.namespace, /* force_max_rows */ false)
                .await
        {
            warn!(
                namespace = %event.namespace,
                error = %error,
                "Failed to prune audit_events after insert; retention will retry on later writes"
            );
        }
        Ok(())
    }

    /// Chunked, namespace-scoped audit retention. Age uses strict `ts < cutoff`;
    /// the row cap keeps the newest `max_rows` by deterministic `(ts, id)`.
    /// Work is bounded by [`AUDIT_RETENTION_PRUNE_BATCH_SIZE`] ×
    /// [`AUDIT_RETENTION_PRUNE_MAX_BATCHES`] and uses `idx_audit_events_namespace_ts_id`.
    ///
    /// Explicit calls always evaluate the max-row soft cap. Insert-path
    /// piggyback uses [`crate::admin::audit::AuditMaxRowsPruneGate`] so
    /// steady-state inserts do not pay an O(max_rows) boundary scan on every
    /// write.
    pub async fn prune_audit_events(&self, namespace: &str) -> Result<u64, anyhow::Error> {
        self.prune_audit_events_with_mode(namespace, /* force_max_rows */ true)
            .await
    }

    /// Periodic age-retention sweep across every namespace that holds audit
    /// rows (see [`DatabaseBackend::prune_expired_audit_events`]). Namespaces
    /// are walked one index seek at a time on
    /// `idx_audit_events_namespace_ts_id`, never with a full `DISTINCT` scan.
    pub async fn prune_expired_audit_events(&self) -> Result<u64, anyhow::Error> {
        let Some(days) = self.audit_retention.retention_days else {
            return Ok(0);
        };
        let start = std::time::Instant::now();
        let first_sql = self.q("SELECT namespace FROM audit_events ORDER BY namespace LIMIT 1");
        let next_sql = self
            .q("SELECT namespace FROM audit_events WHERE namespace > ? ORDER BY namespace LIMIT 1");
        let mut deleted = 0u64;
        let mut previous: Option<String> = None;
        loop {
            let row = match previous.as_deref() {
                None => sqlx::query(&first_sql).fetch_optional(&self.pool()).await?,
                Some(after) => {
                    sqlx::query(&next_sql)
                        .bind(after)
                        .fetch_optional(&self.pool())
                        .await?
                }
            };
            let Some(row) = row else {
                break;
            };
            let namespace: String = row.try_get("namespace")?;
            deleted =
                deleted.saturating_add(self.prune_audit_events_by_age(&namespace, days).await?);
            previous = Some(namespace);
        }
        self.check_slow_query("prune_expired_audit_events", start);
        Ok(deleted)
    }

    async fn prune_audit_events_with_mode(
        &self,
        namespace: &str,
        force_max_rows: bool,
    ) -> Result<u64, anyhow::Error> {
        if !self.audit_retention.is_enabled() {
            return Ok(0);
        }
        let start = std::time::Instant::now();
        let mut deleted = 0u64;
        if let Some(days) = self.audit_retention.retention_days {
            deleted =
                deleted.saturating_add(self.prune_audit_events_by_age(namespace, days).await?);
        }
        if let Some(max_rows) = self.audit_retention.max_rows_per_namespace {
            let should_run = crate::admin::audit::audit_max_rows_prune_gate_should_run(
                &self.audit_max_rows_prune_gates,
                namespace,
                max_rows,
                force_max_rows,
            );
            if should_run {
                let (batch_deleted, hit_budget) = self
                    .prune_audit_events_by_max_rows(namespace, max_rows)
                    .await?;
                deleted = deleted.saturating_add(batch_deleted);
                if let Some(mut gate) = self.audit_max_rows_prune_gates.get_mut(namespace) {
                    gate.note_max_rows_prune_result(hit_budget);
                }
            }
        }
        self.check_slow_query("prune_audit_events", start);
        Ok(deleted)
    }

    async fn prune_audit_events_by_age(
        &self,
        namespace: &str,
        retention_days: u64,
    ) -> Result<u64, anyhow::Error> {
        let days_i64 = i64::try_from(retention_days).unwrap_or(i64::MAX);
        let cutoff = days_i64
            .checked_mul(86_400)
            .and_then(crate::time_compat::chrono_try_seconds)
            .and_then(|age| UtcTimestamp::now().checked_sub(age))
            .map(|cutoff| audit_ts_string(&cutoff))
            .ok_or_else(|| anyhow::anyhow!("audit retention cutoff is out of range"))?;
        let delete_sql = self.audit_age_delete_sql();
        let mut total = 0u64;
        for _ in 0..crate::admin::audit::AUDIT_RETENTION_PRUNE_MAX_BATCHES {
            let result = sqlx::query(&delete_sql)
                .bind(namespace)
                .bind(&cutoff)
                .execute(&self.pool())
                .await?;
            let batch = result.rows_affected();
            total = total.saturating_add(batch);
            if batch < crate::admin::audit::AUDIT_RETENTION_PRUNE_BATCH_SIZE {
                break;
            }
        }
        Ok(total)
    }

    async fn prune_audit_events_by_max_rows(
        &self,
        namespace: &str,
        max_rows: u64,
    ) -> Result<(u64, bool), anyhow::Error> {
        // Newest-first OFFSET max_rows is O(max_rows); insert-path callers gate
        // this behind AuditMaxRowsPruneGate so steady state is not per-insert.
        let offset = i64::try_from(max_rows).unwrap_or(i64::MAX);
        let boundary_sql = self.q("SELECT ts, id FROM audit_events WHERE namespace = ? \
             ORDER BY ts DESC, id DESC LIMIT 1 OFFSET ?");
        let boundary = sqlx::query(&boundary_sql)
            .bind(namespace)
            .bind(offset)
            .fetch_optional(&self.pool())
            .await?;
        let Some(boundary) = boundary else {
            return Ok((0, false));
        };
        let boundary_ts: String = boundary.try_get("ts")?;
        let boundary_id: String = boundary.try_get("id")?;
        let delete_sql = self.audit_max_rows_delete_sql();
        let mut total = 0u64;
        for _ in 0..crate::admin::audit::AUDIT_RETENTION_PRUNE_MAX_BATCHES {
            let result = sqlx::query(&delete_sql)
                .bind(namespace)
                .bind(&boundary_ts)
                .bind(&boundary_ts)
                .bind(&boundary_id)
                .execute(&self.pool())
                .await?;
            let batch = result.rows_affected();
            total = total.saturating_add(batch);
            if batch < crate::admin::audit::AUDIT_RETENTION_PRUNE_BATCH_SIZE {
                break;
            }
        }
        let hit_batch_budget = crate::admin::audit::audit_retention_hit_prune_batch_budget(total);
        Ok((total, hit_batch_budget))
    }

    fn audit_age_delete_sql(&self) -> FerrumSql {
        let batch = crate::admin::audit::AUDIT_RETENTION_PRUNE_BATCH_SIZE;
        match self.db_type.as_str() {
            "postgres" => self.q(&format!(
                "DELETE FROM audit_events WHERE ctid IN (\
                     SELECT ctid FROM audit_events \
                     WHERE namespace = ? AND ts < ? \
                     ORDER BY ts ASC, id ASC \
                     LIMIT {batch}\
                 )"
            )),
            "sqlite" => self.q(&format!(
                "DELETE FROM audit_events WHERE rowid IN (\
                     SELECT rowid FROM audit_events \
                     WHERE namespace = ? AND ts < ? \
                     ORDER BY ts ASC, id ASC \
                     LIMIT {batch}\
                 )"
            )),
            _ => self.q(&format!(
                "DELETE FROM audit_events \
                 WHERE namespace = ? AND ts < ? \
                 ORDER BY ts ASC, id ASC \
                 LIMIT {batch}"
            )),
        }
    }

    fn audit_max_rows_delete_sql(&self) -> FerrumSql {
        let batch = crate::admin::audit::AUDIT_RETENTION_PRUNE_BATCH_SIZE;
        // Include the boundary row itself: it is the first excess event under
        // newest-first OFFSET max_rows, so `(ts, id) <= boundary` is correct.
        match self.db_type.as_str() {
            "postgres" => self.q(&format!(
                "DELETE FROM audit_events WHERE ctid IN (\
                     SELECT ctid FROM audit_events \
                     WHERE namespace = ? AND (ts < ? OR (ts = ? AND id <= ?)) \
                     ORDER BY ts ASC, id ASC \
                     LIMIT {batch}\
                 )"
            )),
            "sqlite" => self.q(&format!(
                "DELETE FROM audit_events WHERE rowid IN (\
                     SELECT rowid FROM audit_events \
                     WHERE namespace = ? AND (ts < ? OR (ts = ? AND id <= ?)) \
                     ORDER BY ts ASC, id ASC \
                     LIMIT {batch}\
                 )"
            )),
            _ => self.q(&format!(
                "DELETE FROM audit_events \
                 WHERE namespace = ? AND (ts < ? OR (ts = ? AND id <= ?)) \
                 ORDER BY ts ASC, id ASC \
                 LIMIT {batch}"
            )),
        }
    }

    pub async fn list_audit_events(
        &self,
        namespace: &str,
        filter: &crate::admin::audit::AuditListFilter,
    ) -> Result<PaginatedResult<crate::admin::audit::AuditEvent>, anyhow::Error> {
        let admin_read = self.admin_read_pool();
        let source = admin_read.source;
        match self
            .list_audit_events_from_admin_read(namespace, filter, &admin_read.pool)
            .await
        {
            Ok(result) => Ok(result),
            Err(error)
                if source == AdminReadSource::ReadReplica
                    && should_fallback_read_replica_error(&error) =>
            {
                self.mark_read_replica_unavailable("list_audit_events", &error);
                warn!(
                    "Read replica admin query failed; retrying list_audit_events against primary"
                );
                let primary_pool = self.pool();
                let retry = self
                    .list_audit_events_from_admin_read(namespace, filter, &primary_pool)
                    .await;
                if retry.is_ok() {
                    info!("Admin read fallback to primary succeeded for list_audit_events");
                }
                retry
            }
            Err(error) => Err(error),
        }
    }

    async fn list_audit_events_from_admin_read(
        &self,
        namespace: &str,
        filter: &crate::admin::audit::AuditListFilter,
        pool: &AnyPool,
    ) -> Result<PaginatedResult<crate::admin::audit::AuditEvent>, anyhow::Error> {
        let start = std::time::Instant::now();
        let mut conditions: Vec<&'static str> = vec!["namespace = ?"];

        if filter.actor.is_some() {
            conditions.push("actor = ?");
        }
        if filter.action.is_some() {
            conditions.push("action = ?");
        }
        if filter.resource_type.is_some() {
            conditions.push("resource_type = ?");
        }
        if filter.resource_id.is_some() {
            conditions.push("resource_id = ?");
        }
        if filter.start.is_some() {
            conditions.push("ts >= ?");
        }
        if filter.end.is_some() {
            conditions.push("ts <= ?");
        }

        let where_clause = conditions.join(" AND ");
        let count_sql = self.q(&format!(
            "SELECT COUNT(*) AS cnt FROM audit_events WHERE {where_clause}"
        ));
        let mut count_query = sqlx::query(&count_sql).bind(namespace);
        if let Some(ref value) = filter.actor {
            count_query = count_query.bind(value);
        }
        if let Some(ref value) = filter.action {
            count_query = count_query.bind(value);
        }
        if let Some(ref value) = filter.resource_type {
            count_query = count_query.bind(value);
        }
        if let Some(ref value) = filter.resource_id {
            count_query = count_query.bind(value);
        }
        if let Some(ref value) = filter.start {
            count_query = count_query.bind(audit_ts_string(value));
        }
        if let Some(ref value) = filter.end {
            count_query = count_query.bind(audit_ts_string(value));
        }
        let total: i64 = count_query.fetch_one(pool).await?.try_get("cnt")?;

        let sql = self.q(&format!(
            "SELECT id, ts, actor, action, resource_type, resource_id, namespace, \
             namespace_at_event, source_address, request_id, outcome, diff \
             FROM audit_events WHERE {where_clause} \
             ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
        ));
        let mut query = sqlx::query(&sql).bind(namespace);
        if let Some(ref value) = filter.actor {
            query = query.bind(value);
        }
        if let Some(ref value) = filter.action {
            query = query.bind(value);
        }
        if let Some(ref value) = filter.resource_type {
            query = query.bind(value);
        }
        if let Some(ref value) = filter.resource_id {
            query = query.bind(value);
        }
        if let Some(ref value) = filter.start {
            query = query.bind(audit_ts_string(value));
        }
        if let Some(ref value) = filter.end {
            query = query.bind(audit_ts_string(value));
        }
        let rows = query
            .bind(filter.limit as i64)
            .bind(filter.offset as i64)
            .fetch_all(pool)
            .await?;
        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(row_to_audit_event(row)?);
        }
        self.check_slow_query("list_audit_events", start);
        Ok(PaginatedResult { items, total })
    }
}

// ---------------------------------------------------------------------------
// DatabaseBackend trait implementation for sqlx-backed DatabaseStore
// ---------------------------------------------------------------------------

#[async_trait]
impl NamespaceConfigAdmissionLeaseBackend for DatabaseStore {
    async fn try_acquire_namespace_config_admission_lease(
        &self,
        namespace: &str,
        owner: &str,
    ) -> Result<Option<u64>, anyhow::Error> {
        let sql = self.config_admission_lease_acquire_sql();
        sqlx::query(&sql)
            .bind(namespace)
            .bind(owner)
            .bind(CONFIG_ADMISSION_LEASE_DURATION_MILLIS)
            .execute(&self.pool())
            .await?;
        let now = self.config_admission_lease_now_sql();
        let generation_sql = self.q(&format!(
            "SELECT generation FROM config_admission_locks \
             WHERE namespace = ? AND owner = ? AND expires_at > {now}"
        ));
        let generation_result = sqlx::query_scalar::<_, i64>(&generation_sql)
            .bind(namespace)
            .bind(owner)
            .fetch_optional(&self.pool())
            .await;
        let generation_result = match generation_result {
            Ok(generation) => generation
                .map(u64::try_from)
                .transpose()
                .map_err(|_| anyhow::anyhow!("namespace config admission generation is negative")),
            Err(error) => Err(error.into()),
        };
        match generation_result {
            Ok(generation) => Ok(generation),
            Err(error) => {
                if let Err(release_error) = self
                    .release_namespace_config_admission_lease(namespace, owner)
                    .await
                {
                    return Err(anyhow::anyhow!(
                        "namespace config admission generation lookup failed: {error}; \
                         additionally failed to release the claimed lease: {release_error}"
                    ));
                }
                Err(error)
            }
        }
    }

    async fn renew_namespace_config_admission_lease(
        &self,
        namespace: &str,
        owner: &str,
    ) -> Result<bool, anyhow::Error> {
        let sql = self.config_admission_lease_renew_sql();
        let result = sqlx::query(&sql)
            .bind(CONFIG_ADMISSION_LEASE_DURATION_MILLIS)
            .bind(namespace)
            .bind(owner)
            .execute(&self.pool())
            .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn release_namespace_config_admission_lease(
        &self,
        namespace: &str,
        owner: &str,
    ) -> Result<bool, anyhow::Error> {
        let sql = self.q("UPDATE config_admission_locks SET expires_at = 0 \
             WHERE namespace = ? AND owner = ?");
        let result = sqlx::query(&sql)
            .bind(namespace)
            .bind(owner)
            .execute(&self.pool())
            .await?;
        Ok(result.rows_affected() == 1)
    }
}

#[async_trait]
impl DatabaseBackend for DatabaseStore {
    fn ensure_atomic_batch_supported(
        &self,
    ) -> Result<(), crate::config::db_backend::AtomicBatchUnsupported> {
        #[cfg(feature = "test-support")]
        if self
            .atomic_batch_unsupported_test_fault
            .load(Ordering::Acquire)
        {
            return Err(crate::config::db_backend::AtomicBatchUnsupported::new(
                "test fault: atomic batches disabled for this store",
            ));
        }
        Ok(())
    }

    async fn health_check(&self) -> Result<(), anyhow::Error> {
        sqlx::query("SELECT 1").fetch_one(&self.pool()).await?;
        Ok(())
    }

    fn db_type(&self) -> &str {
        &self.db_type
    }

    fn has_read_replica(&self) -> bool {
        self.has_read_replica_pool()
    }

    fn read_replica_available(&self) -> bool {
        self.failover_topology.primary_active()
            && self
                .read_replica_pool
                .load_full()
                .is_some_and(|pool| !pool.is_closed())
    }

    fn read_replica_suppressed(&self) -> bool {
        // A configured replica is suppressed (not broken) precisely while the
        // active write/runtime pool points at a failover URL. The scheduler
        // skips reconnects in this state; failback re-enables eligibility.
        self.read_replica_url.is_some() && !self.failover_topology.primary_active()
    }

    fn failover_topology_status(&self) -> crate::config::db_backend::DbFailoverTopologyStatus {
        self.failover_topology.status()
    }

    fn set_failover_allow_writes(&mut self, allow: bool) {
        self.failover_topology.set_allow_writes(allow);
    }

    fn note_failover_admin_write(&self) {
        self.failover_topology.note_admin_write();
    }

    async fn acquire_write_topology_permit(
        &self,
    ) -> crate::config::db_backend::DbWriteTopologyPermit {
        // Shared read pin: blocks reconnect write publication for the
        // mutation's lifetime without serializing concurrent Admin writes.
        let guard = self.reconnect_transition.clone().read_owned().await;
        let topology_epoch = self.topology_epoch.load(Ordering::Acquire);
        crate::config::db_backend::DbWriteTopologyPermit::pinned(guard, topology_epoch)
    }

    fn config_topology_epoch(&self) -> u64 {
        self.topology_epoch.load(Ordering::Acquire)
    }

    fn pool_stats(&self) -> Option<crate::config::db_backend::DbPoolStats> {
        let (primary, topology) = self.failover_topology.handle_and_status();
        let size = primary.size();
        let idle = primary.num_idle() as u32;

        let replica = topology
            .primary_active
            .then(|| self.read_replica_pool.load_full())
            .flatten()
            .map(|rp| {
                Box::new(crate::config::db_backend::DbPoolStatsInner {
                    size: rp.size(),
                    idle: rp.num_idle() as u32,
                    active: rp.size().saturating_sub(rp.num_idle() as u32),
                })
            });

        Some(crate::config::db_backend::DbPoolStats {
            size,
            idle,
            active: size.saturating_sub(idle),
            max_connections: self.pool_config.max_connections,
            min_connections: self.pool_config.min_connections,
            read_replica: replica,
        })
    }

    fn set_slow_query_threshold(&mut self, threshold_ms: Option<u64>) {
        self.slow_query_threshold_ms = threshold_ms;
    }

    fn set_full_load_page_size(&mut self, page_size: u64) {
        self.full_load_page_size = page_size as i64;
    }

    fn set_cert_expiry_warning_days(&mut self, days: u64) {
        self.cert_expiry_warning_days = days;
    }

    fn set_backend_allow_ips(&mut self, policy: crate::config::BackendEgressPolicy) {
        self.backend_allow_ips = policy;
    }

    fn set_audit_retention_policy(&mut self, policy: crate::admin::audit::AuditRetentionPolicy) {
        self.audit_retention = policy;
    }

    async fn load_full_config_for_purpose(
        &self,
        namespace: &str,
        purpose: FullConfigLoadPurpose,
    ) -> Result<GatewayConfig, anyhow::Error> {
        match purpose {
            FullConfigLoadPurpose::Runtime => {
                DatabaseStore::load_full_config(self, namespace).await
            }
            FullConfigLoadPurpose::ControlPlane | FullConfigLoadPurpose::BackupExport => {
                DatabaseStore::load_full_config_for_purpose(self, namespace, purpose).await
            }
        }
    }

    async fn load_namespace_snapshot(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error> {
        DatabaseStore::load_namespace_snapshot(self, namespace).await
    }

    async fn load_deployment_snapshot(
        &self,
        namespace: &str,
    ) -> Result<DeploymentSnapshot, anyhow::Error> {
        self.load_deployment_snapshot_inner(
            namespace,
            &crate::admin::api_specs::SPEC_READ_CODEC_SLOTS,
        )
        .await
    }

    async fn load_deployment_snapshot_for_write(
        &self,
        namespace: &str,
    ) -> Result<DeploymentSnapshot, anyhow::Error> {
        self.load_deployment_snapshot_inner(
            namespace,
            &crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS,
        )
        .await
    }

    async fn remove_deployment_conditionally(
        &self,
        id: &str,
        precondition: &DeploymentPrecondition<'_>,
    ) -> Result<(), anyhow::Error> {
        self.remove_deployment_inner(id, precondition).await
    }

    async fn replace_deployment_conditionally(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &crate::config::types::ApiSpec,
        precondition: &DeploymentPrecondition<'_>,
    ) -> Result<(), anyhow::Error> {
        self.replace_api_spec_bundle_inner(bundle, spec, Some(precondition))
            .await
    }

    async fn load_conditional_namespace_snapshot(
        &self,
        namespace: &str,
    ) -> Result<ConditionalNamespaceSnapshot, anyhow::Error> {
        DatabaseStore::load_conditional_namespace_snapshot(self, namespace).await
    }

    async fn load_conditional_namespace_snapshot_for_write(
        &self,
        namespace: &str,
    ) -> Result<ConditionalNamespaceSnapshot, anyhow::Error> {
        self.load_conditional_namespace_snapshot_with_slots(
            namespace,
            &crate::admin::api_specs::SPEC_WRITE_CODEC_SLOTS,
        )
        .await
    }

    async fn restore_namespace_conditionally(
        &self,
        restore: &ConditionalNamespaceRestore<'_>,
        mode: &BatchConfigWriteMode,
    ) -> Result<(), anyhow::Error> {
        restore.validate_scope()?;
        self.write_config_graph_atomically(&restore.graph, mode, Some(restore))
            .await?;
        Ok(())
    }

    async fn load_namespace_policy_graph(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error> {
        DatabaseStore::load_namespace_policy_graph(self, namespace).await
    }

    async fn load_namespace_plugin_configs(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error> {
        DatabaseStore::load_namespace_plugin_configs(self, namespace).await
    }

    async fn load_namespace_proxies(&self, namespace: &str) -> Result<Vec<Proxy>, anyhow::Error> {
        DatabaseStore::load_namespace_proxies(self, namespace).await
    }

    async fn load_namespace_tls_reference_graph(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error> {
        DatabaseStore::load_namespace_tls_reference_graph(self, namespace).await
    }

    async fn load_namespace_policy_neighborhood(
        &self,
        namespace: &str,
        scope: &PolicyGraphScope,
    ) -> Result<GatewayConfig, anyhow::Error> {
        DatabaseStore::load_namespace_policy_neighborhood(self, namespace, scope).await
    }

    fn forget_consumer_quarantine_state(&self, namespace: &str) {
        self.consumer_quarantine.forget(namespace);
    }

    async fn count_namespace_resources(
        &self,
        namespace: &str,
    ) -> Result<NamespaceResourceCounts, anyhow::Error> {
        DatabaseStore::count_namespace_resources(self, namespace).await
    }

    async fn latest_change_sequence(&self, namespace: &str) -> Result<u64, anyhow::Error> {
        DatabaseStore::latest_change_sequence(self, namespace).await
    }

    async fn latest_global_change_sequence(&self) -> Result<u64, anyhow::Error> {
        DatabaseStore::latest_global_change_sequence(self).await
    }

    async fn load_incremental_config(
        &self,
        namespace: &str,
        after_sequence: u64,
    ) -> Result<IncrementalResult, anyhow::Error> {
        DatabaseStore::load_incremental_config(self, namespace, after_sequence).await
    }

    async fn create_proxy(&self, proxy: &Proxy) -> Result<(), anyhow::Error> {
        DatabaseStore::create_proxy(self, proxy).await
    }

    async fn update_proxy(&self, proxy: &Proxy) -> Result<bool, anyhow::Error> {
        DatabaseStore::update_proxy(self, proxy).await
    }

    async fn delete_proxy(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error> {
        DatabaseStore::delete_proxy(self, namespace, id).await
    }

    async fn delete_proxy_with_orphan_cleanup(
        &self,
        namespace: &str,
        id: &str,
        cleanup_orphaned_upstream: bool,
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::delete_proxy_with_orphan_cleanup(
            self,
            namespace,
            id,
            cleanup_orphaned_upstream,
        )
        .await
    }

    async fn get_proxy(&self, namespace: &str, id: &str) -> Result<Option<Proxy>, anyhow::Error> {
        DatabaseStore::get_proxy(self, namespace, id).await
    }

    async fn get_proxy_for_write(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<Proxy>, anyhow::Error> {
        DatabaseStore::get_proxy_for_write(self, namespace, id).await
    }

    async fn check_proxy_exists(
        &self,
        proxy_id: &str,
        namespace: &str,
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::check_proxy_exists(self, proxy_id, namespace).await
    }

    async fn list_proxies_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Proxy>, anyhow::Error> {
        DatabaseStore::list_proxies_paginated(self, namespace, limit, offset).await
    }

    async fn create_consumer(&self, consumer: &Consumer) -> Result<(), anyhow::Error> {
        DatabaseStore::create_consumer(self, consumer).await
    }

    async fn update_consumer(
        &self,
        consumer: &Consumer,
        mode: &BatchConfigWriteMode,
    ) -> Result<bool, anyhow::Error> {
        self.update_consumer_for_guard(consumer, mode.guard_owner())
            .await
    }

    async fn delete_consumer(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error> {
        DatabaseStore::delete_consumer(self, namespace, id).await
    }

    async fn get_consumer(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<Consumer>, anyhow::Error> {
        DatabaseStore::get_consumer(self, namespace, id).await
    }

    async fn list_consumers_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Consumer>, anyhow::Error> {
        DatabaseStore::list_consumers_paginated(self, namespace, limit, offset).await
    }

    async fn create_plugin_config(&self, pc: &PluginConfig) -> Result<(), anyhow::Error> {
        DatabaseStore::create_plugin_config(self, pc).await
    }

    async fn update_plugin_config(&self, pc: &PluginConfig) -> Result<bool, anyhow::Error> {
        DatabaseStore::update_plugin_config(self, pc).await
    }

    async fn delete_plugin_config(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error> {
        DatabaseStore::delete_plugin_config(self, namespace, id).await
    }

    async fn update_plugin_config_expected(
        &self,
        pc: &PluginConfig,
        expected: &BTreeSet<String>,
    ) -> Result<bool, anyhow::Error> {
        self.update_plugin_config_inner(pc, Some(expected)).await
    }

    async fn delete_plugin_config_expected(
        &self,
        namespace: &str,
        id: &str,
        expected: &BTreeSet<String>,
    ) -> Result<bool, anyhow::Error> {
        self.delete_plugin_config_inner(namespace, id, Some(expected))
            .await
    }

    async fn list_plugin_config_referencing_proxy_ids(
        &self,
        namespace: &str,
        plugin_id: &str,
    ) -> Result<BTreeSet<String>, anyhow::Error> {
        let ids: Vec<String> =
            sqlx::query_scalar(self.q(
                "SELECT proxy_id FROM proxy_plugins WHERE namespace = ? AND plugin_config_id = ?",
            ))
            .bind(namespace)
            .bind(plugin_id)
            .fetch_all(&self.pool())
            .await?;
        Ok(ids.into_iter().collect())
    }

    async fn list_proxy_scoped_plugin_config_ids(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<BTreeSet<String>, anyhow::Error> {
        let ids: Vec<String> = sqlx::query_scalar(
            self.q("SELECT id FROM plugin_configs WHERE namespace = ? AND proxy_id = ?"),
        )
        .bind(namespace)
        .bind(proxy_id)
        .fetch_all(&self.pool())
        .await?;
        Ok(ids.into_iter().collect())
    }

    async fn get_plugin_config(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<PluginConfig>, anyhow::Error> {
        DatabaseStore::get_plugin_config(self, namespace, id).await
    }

    async fn get_plugin_configs_by_ids(
        &self,
        namespace: &str,
        ids: &[String],
    ) -> Result<Vec<PluginConfig>, anyhow::Error> {
        DatabaseStore::get_plugin_configs_by_ids(self, namespace, ids).await
    }

    async fn list_plugin_configs_paginated(
        &self,
        namespace: &str,
        proxy_id: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<PluginConfig>, anyhow::Error> {
        DatabaseStore::list_plugin_configs_paginated(self, namespace, proxy_id, limit, offset).await
    }

    async fn create_upstream(&self, upstream: &Upstream) -> Result<(), anyhow::Error> {
        DatabaseStore::create_upstream(self, upstream).await
    }

    async fn update_upstream(&self, upstream: &Upstream) -> Result<bool, anyhow::Error> {
        DatabaseStore::update_upstream(self, upstream).await
    }

    async fn delete_upstream(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error> {
        DatabaseStore::delete_upstream(self, namespace, id).await
    }

    async fn get_upstream(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<Upstream>, anyhow::Error> {
        DatabaseStore::get_upstream(self, namespace, id).await
    }

    async fn get_upstreams_by_ids(
        &self,
        namespace: &str,
        ids: &[String],
    ) -> Result<Vec<Upstream>, anyhow::Error> {
        DatabaseStore::get_upstreams_by_ids(self, namespace, ids).await
    }

    async fn any_value_stored(
        &self,
        namespace: &str,
        kind: UniqueValue,
        values: &[String],
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::any_value_stored(self, namespace, kind, values).await
    }

    async fn stored_route_keys(
        &self,
        namespace: &str,
        keys: &[RouteKey],
    ) -> Result<HashSet<RouteKey>, anyhow::Error> {
        DatabaseStore::stored_route_keys(self, namespace, keys).await
    }

    async fn list_proxy_subset_references(
        &self,
        namespace: &str,
        upstream_id: &str,
    ) -> Result<Vec<ProxySubsetReference>, anyhow::Error> {
        DatabaseStore::list_proxy_subset_references(self, namespace, upstream_id).await
    }

    async fn cleanup_orphaned_upstream(
        &self,
        namespace: &str,
        upstream_id: &str,
    ) -> Result<(), anyhow::Error> {
        DatabaseStore::cleanup_orphaned_upstream(self, namespace, upstream_id).await
    }

    async fn list_upstreams_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Upstream>, anyhow::Error> {
        DatabaseStore::list_upstreams_paginated(self, namespace, limit, offset).await
    }

    async fn list_proxies_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Proxy>, anyhow::Error> {
        DatabaseStore::list_proxies_filtered(self, namespace, filter, limit, offset).await
    }

    async fn list_consumers_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Consumer>, anyhow::Error> {
        DatabaseStore::list_consumers_filtered(self, namespace, filter, limit, offset).await
    }

    async fn list_upstreams_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Upstream>, anyhow::Error> {
        DatabaseStore::list_upstreams_filtered(self, namespace, filter, limit, offset).await
    }

    async fn list_plugin_configs_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        proxy_id: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<PluginConfig>, anyhow::Error> {
        DatabaseStore::list_plugin_configs_filtered(
            self, namespace, filter, proxy_id, limit, offset,
        )
        .await
    }

    async fn list_plugin_config_candidates_for_proxy(
        &self,
        namespace: &str,
        attached_ids: &[String],
    ) -> Result<Vec<PluginConfig>, anyhow::Error> {
        DatabaseStore::list_plugin_config_candidates_for_proxy(self, namespace, attached_ids).await
    }

    async fn config_collection_revision(
        &self,
        namespace: &str,
        resource_types: &[&str],
    ) -> Result<u64, anyhow::Error> {
        DatabaseStore::config_collection_revision(self, namespace, resource_types).await
    }

    async fn list_proxies_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<crate::config::db_backend::RevisionedListRead<PaginatedResult<Proxy>>, anyhow::Error>
    {
        DatabaseStore::list_proxies_revisioned(self, namespace, filter, limit, offset, if_revision)
            .await
    }

    async fn list_consumers_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<
        crate::config::db_backend::RevisionedListRead<PaginatedResult<Consumer>>,
        anyhow::Error,
    > {
        DatabaseStore::list_consumers_revisioned(
            self,
            namespace,
            filter,
            limit,
            offset,
            if_revision,
        )
        .await
    }

    async fn list_upstreams_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<
        crate::config::db_backend::RevisionedListRead<PaginatedResult<Upstream>>,
        anyhow::Error,
    > {
        DatabaseStore::list_upstreams_revisioned(
            self,
            namespace,
            filter,
            limit,
            offset,
            if_revision,
        )
        .await
    }

    async fn list_plugin_configs_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        proxy_id: Option<&str>,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<
        crate::config::db_backend::RevisionedListRead<PaginatedResult<PluginConfig>>,
        anyhow::Error,
    > {
        DatabaseStore::list_plugin_configs_revisioned(
            self,
            namespace,
            filter,
            proxy_id,
            limit,
            offset,
            if_revision,
        )
        .await
    }

    async fn list_plugin_configs_applied_to_proxy_revisioned(
        &self,
        namespace: &str,
        proxy_id: &str,
        if_revision: Option<&str>,
    ) -> Result<
        crate::config::db_backend::RevisionedListRead<Option<(Proxy, Vec<PluginConfig>)>>,
        anyhow::Error,
    > {
        DatabaseStore::list_plugin_configs_applied_to_proxy_revisioned(
            self,
            namespace,
            proxy_id,
            if_revision,
        )
        .await
    }

    async fn get_gateway_trust_bundle(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<GatewayTrustBundleRecord>, anyhow::Error> {
        DatabaseStore::get_gateway_trust_bundle(self, namespace, id).await
    }

    async fn get_namespace_gateway_trust_bundle(
        &self,
        namespace: &str,
    ) -> Result<Option<GatewayTrustBundleRecord>, anyhow::Error> {
        DatabaseStore::get_namespace_gateway_trust_bundle(self, namespace).await
    }

    async fn list_gateway_trust_bundles_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<GatewayTrustBundleRecord>, anyhow::Error> {
        DatabaseStore::list_gateway_trust_bundles_paginated(self, namespace, limit, offset).await
    }

    async fn create_gateway_trust_bundle(
        &self,
        record: &GatewayTrustBundleRecord,
    ) -> Result<(), anyhow::Error> {
        DatabaseStore::create_gateway_trust_bundle(self, record).await
    }

    async fn update_gateway_trust_bundle(
        &self,
        record: &GatewayTrustBundleRecord,
        expected_revision: Option<u64>,
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::update_gateway_trust_bundle(self, record, expected_revision).await
    }

    async fn delete_gateway_trust_bundle(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::delete_gateway_trust_bundle(self, namespace, id).await
    }

    async fn check_listen_path_unique(
        &self,
        namespace: &str,
        listen_port: Option<u16>,
        listen_path: Option<&str>,
        hosts: &[String],
        exclude_proxy_id: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::check_listen_path_unique(
            self,
            namespace,
            listen_port,
            listen_path,
            hosts,
            exclude_proxy_id,
        )
        .await
    }

    async fn check_proxy_name_unique(
        &self,
        namespace: &str,
        name: &str,
        exclude_proxy_id: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::check_proxy_name_unique(self, namespace, name, exclude_proxy_id).await
    }

    async fn check_upstream_name_unique(
        &self,
        namespace: &str,
        name: &str,
        exclude_upstream_id: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::check_upstream_name_unique(self, namespace, name, exclude_upstream_id).await
    }

    async fn check_consumer_identity_unique(
        &self,
        namespace: &str,
        consumer_id: &str,
        username: &str,
        custom_id: Option<&str>,
        exclude_consumer_id: Option<&str>,
    ) -> Result<Option<String>, anyhow::Error> {
        DatabaseStore::check_consumer_identity_unique(
            self,
            namespace,
            consumer_id,
            username,
            custom_id,
            exclude_consumer_id,
        )
        .await
    }

    async fn check_keyauth_key_unique(
        &self,
        namespace: &str,
        key: &str,
        exclude_consumer_id: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::check_keyauth_key_unique(self, namespace, key, exclude_consumer_id).await
    }

    async fn check_mtls_identity_unique(
        &self,
        namespace: &str,
        identity: &str,
        exclude_consumer_id: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::check_mtls_identity_unique(self, namespace, identity, exclude_consumer_id)
            .await
    }

    async fn check_upstream_exists(
        &self,
        upstream_id: &str,
        namespace: &str,
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::check_upstream_exists(self, upstream_id, namespace).await
    }

    async fn validate_proxy_plugin_associations(
        &self,
        proxy_id: &str,
        namespace: &str,
        plugins: &[crate::config::types::PluginAssociation],
    ) -> Result<Vec<String>, anyhow::Error> {
        DatabaseStore::validate_proxy_plugin_associations(self, proxy_id, namespace, plugins).await
    }

    async fn batch_create_config_graph_atomically(
        &self,
        graph: &AtomicBatchGraph<'_>,
        mode: &BatchConfigWriteMode,
    ) -> Result<AtomicBatchCounts, anyhow::Error> {
        DatabaseStore::batch_create_config_graph_atomically(self, graph, mode).await
    }

    async fn batch_create_proxies_without_plugins(
        &self,
        proxies: &[Proxy],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        DatabaseStore::batch_create_proxies_without_plugins(self, proxies, mode).await
    }

    async fn batch_attach_proxy_plugins(
        &self,
        proxies: &[Proxy],
        mode: &BatchConfigWriteMode,
    ) -> Result<(), anyhow::Error> {
        DatabaseStore::batch_attach_proxy_plugins(self, proxies, mode).await
    }

    async fn batch_create_consumers(
        &self,
        consumers: &[Consumer],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        DatabaseStore::batch_create_consumers(self, consumers, mode).await
    }

    async fn batch_create_plugin_configs(
        &self,
        configs: &[PluginConfig],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        DatabaseStore::batch_create_plugin_configs(self, configs, mode).await
    }

    async fn batch_create_upstreams(
        &self,
        upstreams: &[Upstream],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        DatabaseStore::batch_create_upstreams(self, upstreams, mode).await
    }

    async fn delete_all_resources(
        &self,
        namespace: &str,
        write_mode: &BatchConfigWriteMode,
    ) -> Result<
        crate::config::db_backend::DeleteMode,
        crate::config::db_backend::DeleteAllResourcesError,
    > {
        let mode = crate::config::db_backend::DeleteMode::Atomic;
        DatabaseStore::delete_all_resources(self, namespace, write_mode)
            .await
            .map(|()| mode)
            .map_err(|error| crate::config::db_backend::DeleteAllResourcesError::new(mode, error))
    }

    async fn acquire_mtls_dns_admission_guard(
        &self,
        namespace: &str,
    ) -> Result<String, anyhow::Error> {
        self.acquire_mtls_dns_admission_guard_inner(namespace).await
    }

    async fn release_mtls_dns_admission_guard(
        &self,
        namespace: &str,
        guard_owner: &str,
    ) -> Result<(), anyhow::Error> {
        self.release_mtls_dns_admission_guard_inner(namespace, guard_owner)
            .await
    }

    async fn reconnect(&self, db_url: &str) -> Result<(), anyhow::Error> {
        DatabaseStore::reconnect(self, db_url).await
    }

    async fn reconnect_read_replica(&self, replica_url: &str) -> Result<(), anyhow::Error> {
        DatabaseStore::reconnect_read_replica(self, replica_url).await
    }

    async fn reconnect_tls(
        &self,
        db_url: &str,
        replica_url: Option<&str>,
    ) -> Result<(), DbTlsReconnectError> {
        self.reconnect_tls_pools(db_url, replica_url).await
    }

    async fn try_failover_reconnect(&self, primary_url: &str) -> Result<String, anyhow::Error> {
        DatabaseStore::try_failover_reconnect(self, primary_url).await
    }

    async fn run_migrations(&self) -> Result<(), anyhow::Error> {
        DatabaseStore::run_migrations(self).await
    }

    async fn maybe_apply_deferred_migrations(&self) -> Result<bool, anyhow::Error> {
        DatabaseStore::maybe_apply_deferred_migrations(self).await
    }

    async fn pending_plugin_migrations(
        &self,
        plugin_migrations: &[(&str, Vec<crate::config::migrations::CustomPluginMigration>)],
    ) -> Result<Vec<crate::config::migrations::PendingPluginMigration>, anyhow::Error> {
        let runner =
            crate::config::migrations::MigrationRunner::new(self.pool(), self.db_type.clone());
        let status = runner.plugin_status(plugin_migrations).await?;
        Ok(status.pending)
    }

    async fn apply_plugin_migrations(
        &self,
        plugin_migrations: &[(&str, Vec<crate::config::migrations::CustomPluginMigration>)],
    ) -> Result<Vec<crate::config::migrations::PluginMigrationRecord>, anyhow::Error> {
        let runner =
            crate::config::migrations::MigrationRunner::new(self.pool(), self.db_type.clone());
        runner.run_plugin_pending(plugin_migrations).await
    }

    async fn list_namespaces(&self) -> Result<Vec<String>, anyhow::Error> {
        DatabaseStore::list_namespaces(self).await
    }

    async fn list_namespaces_authoritative(&self) -> Result<Vec<String>, anyhow::Error> {
        DatabaseStore::list_namespaces_authoritative(self).await
    }

    async fn list_namespaces_paginated(
        &self,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<String>, anyhow::Error> {
        DatabaseStore::list_namespaces_paginated(self, limit, offset).await
    }

    async fn get_namespace(
        &self,
        name: &str,
    ) -> Result<Option<crate::config::namespace_registry::NamespaceRecord>, anyhow::Error> {
        DatabaseStore::get_namespace(self, name).await
    }

    async fn namespace_name_in_use(&self, name: &str) -> Result<bool, anyhow::Error> {
        DatabaseStore::namespace_name_in_use(self, name).await
    }

    async fn namespace_has_resources(&self, name: &str) -> Result<bool, anyhow::Error> {
        DatabaseStore::namespace_has_resources(self, name).await
    }

    fn protected_namespaces(&self) -> &[String] {
        &self.protected_namespaces
    }

    fn set_protected_namespaces(&mut self, namespaces: &[String]) {
        self.protected_namespaces =
            crate::config::namespace_registry::normalize_protected_namespaces(namespaces);
    }

    async fn create_namespace(
        &self,
        record: &crate::config::namespace_registry::NamespaceRecord,
        leases: &[crate::config::db_backend::NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<(), anyhow::Error> {
        DatabaseStore::create_namespace(self, record, leases).await
    }

    async fn update_namespace(
        &self,
        current_name: &str,
        new_name: &str,
        description: Option<Option<String>>,
        leases: &[crate::config::db_backend::NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<crate::config::namespace_registry::NamespaceRecord, anyhow::Error> {
        DatabaseStore::update_namespace(self, current_name, new_name, description, leases).await
    }

    async fn delete_namespace(
        &self,
        name: &str,
        cascade: bool,
        leases: &[crate::config::db_backend::NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<bool, anyhow::Error> {
        DatabaseStore::delete_namespace(self, name, cascade, leases).await
    }

    async fn submit_api_spec_bundle(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &crate::config::types::ApiSpec,
    ) -> Result<(), anyhow::Error> {
        DatabaseStore::submit_api_spec_bundle(self, bundle, spec).await
    }

    async fn restore_api_spec_bundle(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &crate::config::types::ApiSpec,
        additional_upstreams: &[crate::config::types::Upstream],
        additional_plugins: &[crate::config::types::PluginConfig],
        validation_http_client: &crate::plugins::PluginHttpClient,
    ) -> Result<(), anyhow::Error> {
        DatabaseStore::restore_api_spec_bundle(
            self,
            bundle,
            spec,
            additional_upstreams,
            additional_plugins,
            validation_http_client,
        )
        .await
    }

    async fn replace_api_spec_bundle(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &crate::config::types::ApiSpec,
    ) -> Result<(), anyhow::Error> {
        DatabaseStore::replace_api_spec_bundle(self, bundle, spec).await
    }

    async fn get_api_spec(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<crate::config::types::ApiSpec>, anyhow::Error> {
        DatabaseStore::get_api_spec(self, namespace, id).await
    }

    async fn get_api_spec_for_write(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<crate::config::types::ApiSpec>, anyhow::Error> {
        DatabaseStore::get_api_spec_for_write(self, namespace, id).await
    }

    async fn get_api_spec_by_proxy(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<Option<crate::config::types::ApiSpec>, anyhow::Error> {
        DatabaseStore::get_api_spec_by_proxy(self, namespace, proxy_id).await
    }

    async fn get_api_spec_content(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<crate::config::types::ApiSpec>, anyhow::Error> {
        DatabaseStore::get_api_spec_content(self, namespace, id).await
    }

    async fn get_api_spec_content_by_proxy(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<Option<crate::config::types::ApiSpec>, anyhow::Error> {
        DatabaseStore::get_api_spec_content_by_proxy(self, namespace, proxy_id).await
    }

    async fn get_api_spec_conditional_meta(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<crate::config::db_backend::ApiSpecConditionalMeta>, anyhow::Error> {
        DatabaseStore::get_api_spec_conditional_meta(self, namespace, id).await
    }

    async fn get_api_spec_conditional_meta_by_proxy(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<Option<crate::config::db_backend::ApiSpecConditionalMeta>, anyhow::Error> {
        DatabaseStore::get_api_spec_conditional_meta_by_proxy(self, namespace, proxy_id).await
    }

    async fn list_api_specs(
        &self,
        namespace: &str,
        filter: &crate::config::db_backend::ApiSpecListFilter,
    ) -> Result<
        crate::config::db_backend::PaginatedResult<crate::config::types::ApiSpec>,
        anyhow::Error,
    > {
        DatabaseStore::list_api_specs(self, namespace, filter).await
    }

    async fn count_api_specs(&self, namespace: &str) -> Result<u64, anyhow::Error> {
        DatabaseStore::count_api_specs(self, namespace).await
    }

    async fn list_api_specs_with_content(
        &self,
        namespace: &str,
    ) -> Result<Vec<crate::config::types::ApiSpec>, anyhow::Error> {
        DatabaseStore::list_api_specs_with_content(self, namespace).await
    }

    async fn batch_insert_api_specs(
        &self,
        specs: &[crate::config::types::ApiSpec],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error> {
        DatabaseStore::batch_insert_api_specs(self, specs, mode).await
    }

    async fn apply_api_spec_ownership_from_resources(
        &self,
        proxies: &[Proxy],
        upstreams: &[Upstream],
        plugin_configs: &[PluginConfig],
        mode: &BatchConfigWriteMode,
    ) -> Result<(), anyhow::Error> {
        DatabaseStore::apply_api_spec_ownership_from_resources(
            self,
            proxies,
            upstreams,
            plugin_configs,
            mode,
        )
        .await
    }

    async fn delete_api_spec(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error> {
        DatabaseStore::delete_api_spec(self, namespace, id).await
    }

    async fn list_spec_owned_plugin_configs(
        &self,
        namespace: &str,
        spec_id: &str,
    ) -> Result<Vec<PluginConfig>, anyhow::Error> {
        DatabaseStore::list_spec_owned_plugin_configs(self, namespace, spec_id).await
    }

    async fn list_spec_owned_upstreams(
        &self,
        namespace: &str,
        spec_id: &str,
    ) -> Result<Vec<Upstream>, anyhow::Error> {
        DatabaseStore::list_spec_owned_upstreams(self, namespace, spec_id).await
    }

    async fn insert_audit_event(
        &self,
        event: &crate::admin::audit::AuditEvent,
    ) -> Result<(), anyhow::Error> {
        DatabaseStore::insert_audit_event(self, event).await
    }

    async fn list_audit_events(
        &self,
        namespace: &str,
        filter: &crate::admin::audit::AuditListFilter,
    ) -> Result<PaginatedResult<crate::admin::audit::AuditEvent>, anyhow::Error> {
        DatabaseStore::list_audit_events(self, namespace, filter).await
    }

    async fn prune_audit_events(&self, namespace: &str) -> Result<u64, anyhow::Error> {
        DatabaseStore::prune_audit_events(self, namespace).await
    }

    async fn prune_expired_audit_events(&self) -> Result<u64, anyhow::Error> {
        DatabaseStore::prune_expired_audit_events(self).await
    }
}

/// Parse a stored backend scheme string into the canonical 6-variant
/// `BackendScheme`.
pub(crate) fn parse_scheme(s: &str) -> Result<BackendScheme, String> {
    match s.to_lowercase().as_str() {
        "http" => Ok(BackendScheme::Http),
        "https" => Ok(BackendScheme::Https),
        "tcp" => Ok(BackendScheme::Tcp),
        "tcps" => Ok(BackendScheme::Tcps),
        "udp" => Ok(BackendScheme::Udp),
        "dtls" => Ok(BackendScheme::Dtls),
        // Do not embed the raw scheme column — hostile/oversized DB values must
        // not reach poll/startup rejection logs (issue #2997 redaction).
        _ => Err(
            "unsupported backend_scheme (expected one of: http, https, tcp, tcps, udp, dtls)"
                .to_string(),
        ),
    }
}

/// Parse a stored `plugin_configs.scope` value. Exact match on the values the
/// writers store; anything else is a row-decode failure, never `Global`
/// (issue #7192). The raw column is not embedded in the error.
pub(crate) fn parse_plugin_scope(s: &str) -> Result<PluginScope, String> {
    match s {
        "global" => Ok(PluginScope::Global),
        "proxy" => Ok(PluginScope::Proxy),
        "proxy_group" => Ok(PluginScope::ProxyGroup),
        _ => Err("unsupported scope (expected one of: global, proxy, proxy_group)".to_string()),
    }
}

/// Strict `proxies.auth_mode` decode (issue #7192): an unknown value rejects
/// the row instead of silently becoming `single`, matching MongoDB's strict
/// serde enum. The raw column is never echoed.
pub(crate) fn parse_auth_mode(s: &str) -> Result<AuthMode, String> {
    match s.to_lowercase().as_str() {
        "single" => Ok(AuthMode::Single),
        "multi" => Ok(AuthMode::Multi),
        _ => Err("unsupported auth_mode (expected one of: single, multi)".to_string()),
    }
}

/// Strict `proxies.response_body_mode` decode (issue #7192).
fn parse_response_body_mode(s: &str) -> Result<ResponseBodyMode, String> {
    match s {
        "stream" => Ok(ResponseBodyMode::Stream),
        "buffer" => Ok(ResponseBodyMode::Buffer),
        _ => Err("unsupported response_body_mode (expected one of: stream, buffer)".to_string()),
    }
}

/// Decode a NOT NULL integer flag column (`0`/non-zero). A decode failure
/// rejects the row instead of inventing the schema default (issue #7192).
fn required_flag_column(row: &AnyRow, column: &str) -> Result<bool, anyhow::Error> {
    Ok(row.try_get::<i32, _>(column)? != 0)
}

/// Decode a nullable integer flag column; SQL NULL is `None`, a decode
/// failure rejects the row (issue #7192).
fn optional_flag_column(row: &AnyRow, column: &str) -> Result<Option<bool>, anyhow::Error> {
    Ok(row.try_get::<Option<i32>, _>(column)?.map(|v| v != 0))
}

/// Decode a nullable integer column; SQL NULL is `None`, a decode failure
/// rejects the row (issue #7192).
fn optional_i64_column(row: &AnyRow, column: &str) -> Result<Option<i64>, anyhow::Error> {
    Ok(row.try_get::<Option<i64>, _>(column)?)
}

/// Decode a port column, rejecting a value outside `0..=65535` instead of
/// clamping it to a different port (issue #7192).
fn port_from_column(value: i32, column: &str) -> Result<u16, anyhow::Error> {
    u16::try_from(value).map_err(|_| anyhow::anyhow!("{column} is out of range"))
}

fn serialize_stream_match(proxy: &Proxy) -> Result<Option<String>, anyhow::Error> {
    proxy
        .stream_match
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| {
            anyhow::anyhow!(
                "Proxy {:?}: failed to serialize stream_match JSON: {}",
                proxy.id,
                e
            )
        })
}

/// Parse a proxy row into a Proxy struct.
fn row_to_proxy(
    row: &AnyRow,
    id: String,
    plugins: Vec<PluginAssociation>,
) -> Result<Proxy, anyhow::Error> {
    row_to_proxy_inner(row, id.clone(), plugins)
        .map_err(|error| mark_row_decode_rejection("proxy", Some(id), error))
}

fn row_to_proxy_inner(
    row: &AnyRow,
    id: String,
    plugins: Vec<PluginAssociation>,
) -> Result<Proxy, anyhow::Error> {
    // Clone id for use in error messages (the original is moved into the Proxy struct).
    let pid = id.clone();
    let scheme_str: String = row
        .try_get::<String, _>("backend_scheme")
        .map_err(|e| anyhow::anyhow!("Proxy {:?}: failed to read backend_scheme: {}", pid, e))?;
    let backend_scheme =
        parse_scheme(&scheme_str).map_err(|e| anyhow::anyhow!("Proxy {:?}: {}", pid, e))?;
    let auth_mode_str: String = row
        .try_get("auth_mode")
        .map_err(|e| anyhow::anyhow!("Proxy {:?}: failed to read auth_mode: {}", pid, e))?;

    let hosts_str = required_utf8_text_column(row, "hosts").map_err(|error| {
        anyhow::anyhow!("Proxy {:?}: failed to read hosts column: {}", pid, error)
    })?;
    let hosts: Vec<String> = config_decode::from_json_str(&hosts_str).map_err(|e| {
        // Do not embed the raw hosts column — poll/startup rejection logs
        // surface this message (issue #2997 redaction).
        anyhow::anyhow!("Proxy {:?}: failed to parse hosts JSON: {}", pid, e)
    })?;

    Ok(Proxy {
        labels: config_decode::from_json_str(&required_utf8_text_column(row, "labels")?)?,
        id,
        namespace: row_namespace_or_default(row),
        name: optional_utf8_text_column(row, "name")?,
        hosts,
        // Propagate decode errors — silently defaulting to None would turn a
        // malformed listen_path into a host-only proxy and change routing
        // behavior. `Option<String>` already represents SQL NULL, so `?` is
        // safe for the expected nullable case and fails fast on real errors.
        listen_path: optional_utf8_text_column(row, "listen_path")?,
        backend_scheme: Some(backend_scheme),
        // `dispatch_kind` is populated by `GatewayConfig::normalize_fields()`
        // once the full config is loaded. Seed it here from the row values so
        // single-row reads (e.g., `get_proxy`) still return a usable Proxy
        // even when no normalization pass runs.
        dispatch_kind: DispatchKind::from(backend_scheme),
        backend_host: row.try_get("backend_host")?,
        // Every NOT NULL column below is decoded with `?`: inventing the
        // schema default on a decode failure would send traffic to port 80,
        // drop a frontend-TLS listener to plaintext, and so on (issue #7192).
        // The row is rejected and the last good config stays live.
        backend_port: port_from_column(row.try_get::<i32, _>("backend_port")?, "backend_port")
            .map_err(|e| anyhow::anyhow!("Proxy {:?}: {}", pid, e))?,
        backend_path: optional_utf8_text_column(row, "backend_path")?,
        strip_listen_path: required_flag_column(row, "strip_listen_path")?,
        preserve_host_header: required_flag_column(row, "preserve_host_header")?,
        backend_connect_timeout_ms: row.try_get::<i64, _>("backend_connect_timeout_ms")?.max(0)
            as u64,
        backend_read_timeout_ms: row.try_get::<i64, _>("backend_read_timeout_ms")?.max(0) as u64,
        backend_write_timeout_ms: row.try_get::<i64, _>("backend_write_timeout_ms")?.max(0) as u64,
        // Propagate decode errors — silently defaulting to None would disable
        // backend mTLS (client cert/key) or swap the trust anchor from a custom
        // CA to the global bundle/webpki. `Option<String>` already represents
        // SQL NULL; optional_utf8_text_column keeps that contract while decoding
        // MySQL MEDIUMTEXT via sqlx-Any's BLOB mapping.
        backend_tls_client_cert_path: optional_utf8_text_column(
            row,
            "backend_tls_client_cert_path",
        )?,
        backend_tls_client_key_path: optional_utf8_text_column(row, "backend_tls_client_key_path")?,
        backend_tls_verify_server_cert: required_flag_column(
            row,
            "backend_tls_verify_server_cert",
        )?,
        backend_tls_server_ca_cert_path: optional_utf8_text_column(
            row,
            "backend_tls_server_ca_cert_path",
        )?,
        // DNS override redirects egress; silently dropping it can send traffic
        // to an unintended resolved address.
        dns_override: optional_utf8_text_column(row, "dns_override")?,
        dns_cache_ttl_seconds: optional_i64_column(row, "dns_cache_ttl_seconds")?.map(|v| v as u64),
        auth_mode: parse_auth_mode(&auth_mode_str)
            .map_err(|e| anyhow::anyhow!("Proxy {:?}: {}", pid, e))?,
        plugins,
        // Propagate decode errors — silently defaulting to None would detach
        // the proxy from its load-balanced upstream and fall back to
        // `backend_host`, changing routing behavior.
        upstream_id: optional_utf8_text_column(row, "upstream_id")?,
        circuit_breaker: match optional_utf8_text_column(row, "circuit_breaker")? {
            Some(s) => Some(
                config_decode::from_json_str::<CircuitBreakerConfig>(&s).map_err(|e| {
                    anyhow::anyhow!(
                        "Proxy {:?}: failed to parse circuit_breaker JSON: {}",
                        pid,
                        e
                    )
                })?,
            ),
            None => None,
        },
        retry: match optional_utf8_text_column(row, "retry")? {
            Some(s) => Some(
                config_decode::from_json_str::<RetryConfig>(&s).map_err(|e| {
                    anyhow::anyhow!("Proxy {:?}: failed to parse retry JSON: {}", pid, e)
                })?,
            ),
            None => None,
        },
        response_body_mode: parse_response_body_mode(&required_utf8_text_column(
            row,
            "response_body_mode",
        )?)
        .map_err(|e| anyhow::anyhow!("Proxy {:?}: {}", pid, e))?,
        pool_idle_timeout_seconds: optional_i64_column(row, "pool_idle_timeout_seconds")?
            .map(|v| v as u64),
        pool_enable_http_keep_alive: optional_flag_column(row, "pool_enable_http_keep_alive")?,
        pool_enable_http2: optional_flag_column(row, "pool_enable_http2")?,
        pool_tcp_keepalive_seconds: optional_i64_column(row, "pool_tcp_keepalive_seconds")?
            .map(|v| v as u64),
        pool_http2_keep_alive_interval_seconds: optional_i64_column(
            row,
            "pool_http2_keep_alive_interval_seconds",
        )?
        .map(|v| v as u64),
        pool_http2_keep_alive_timeout_seconds: optional_i64_column(
            row,
            "pool_http2_keep_alive_timeout_seconds",
        )?
        .map(|v| v as u64),
        pool_http2_initial_stream_window_size: optional_i64_column(
            row,
            "pool_http2_initial_stream_window_size",
        )?
        .map(|v| v as u32),
        pool_http2_initial_connection_window_size: optional_i64_column(
            row,
            "pool_http2_initial_connection_window_size",
        )?
        .map(|v| v as u32),
        pool_http2_adaptive_window: optional_flag_column(row, "pool_http2_adaptive_window")?,
        pool_http2_max_frame_size: optional_i64_column(row, "pool_http2_max_frame_size")?
            .map(|v| v as u32),
        pool_http2_max_concurrent_streams: optional_i64_column(
            row,
            "pool_http2_max_concurrent_streams",
        )?
        .map(|v| v as u32),
        pool_http3_connections_per_backend: optional_i64_column(
            row,
            "pool_http3_connections_per_backend",
        )?
        .map(|v| v.max(1) as usize),
        // Derived-only: `h2_upgrade_policy` is projected from the mesh
        // DestinationRule port overrides at dispatch time, never persisted as a
        // proxy column, so a DB-loaded proxy always starts at `None`.
        h2_upgrade_policy: None,
        // Derived-only: `pool_http1_max_pending_requests` is projected from the
        // mesh DestinationRule port overrides at dispatch time, never persisted
        // as a proxy column, so a DB-loaded proxy always starts at `None`.
        pool_http1_max_pending_requests: None,
        // Subset selection is routing-sensitive; silently mapping a decode
        // failure to None would broaden traffic across all upstream targets.
        upstream_subset: optional_utf8_text_column(row, "upstream_subset")?,
        listen_port: row
            .try_get::<Option<i32>, _>("listen_port")?
            .map(|v| port_from_column(v, "listen_port"))
            .transpose()
            .map_err(|e| anyhow::anyhow!("Proxy {:?}: {}", pid, e))?,
        frontend_tls: required_flag_column(row, "frontend_tls")?,
        passthrough: required_flag_column(row, "passthrough")?,
        udp_idle_timeout_seconds: row.try_get::<i64, _>("udp_idle_timeout_seconds")?.max(0) as u64,
        tcp_idle_timeout_seconds: optional_i64_column(row, "tcp_idle_timeout_seconds")?
            .map(|v| v.max(0) as u64),
        websocket_idle_timeout_seconds: optional_i64_column(row, "websocket_idle_timeout_seconds")?
            .map(|v| v.max(0) as u64),
        websocket_permessage_deflate: decode_websocket_permessage_deflate(row, &pid)?,
        allow_path_parameters: required_flag_column(row, "allow_path_parameters")?,
        allowed_methods: match optional_utf8_text_column(row, "allowed_methods")? {
            Some(s) => Some(
                config_decode::from_json_str::<Vec<String>>(&s).map_err(|e| {
                    anyhow::anyhow!(
                        "Proxy {:?}: failed to parse allowed_methods JSON: {}",
                        pid,
                        e
                    )
                })?,
            ),
            None => None,
        },
        allowed_ws_origins: match optional_utf8_text_column(row, "allowed_ws_origins")? {
            Some(s) => config_decode::from_json_str::<Vec<String>>(&s).map_err(|e| {
                anyhow::anyhow!(
                    "Proxy {:?}: failed to parse allowed_ws_origins JSON: {}",
                    pid,
                    e
                )
            })?,
            None => Vec::new(),
        },
        udp_max_response_amplification_factor: optional_f32_column(
            row,
            "udp_max_response_amplification_factor",
        )?,
        // Written as an i32 0/1 (like the other proxy booleans); decode with
        // the same width. `Option<i32>` represents SQL NULL, so `?` fails only
        // on real decode errors — silently mapping those to `None` would
        // disable PROXY-header consumption on an enabled listener and corrupt
        // the first bytes of the application/TLS stream.
        stream_proxy_protocol: row
            .try_get::<Option<i32>, _>("stream_proxy_protocol")?
            .map(|v| v != 0),
        backend_proxy_protocol: match optional_utf8_text_column(row, "backend_proxy_protocol")? {
            Some(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(
                        crate::config::types::BackendProxyProtocol::parse(trimmed).ok_or_else(
                            || {
                                anyhow::anyhow!(
                                    "Proxy {:?}: invalid backend_proxy_protocol value",
                                    pid
                                )
                            },
                        )?,
                    )
                }
            }
            None => None,
        },
        stream_match: match optional_utf8_text_column(row, "stream_match")? {
            Some(s) => Some(
                config_decode::from_json_str::<StreamMatchCriteria>(&s).map_err(|_| {
                    anyhow::anyhow!("Proxy {:?}: failed to parse stream_match JSON", pid)
                })?,
            ),
            None => None,
        },
        compiled_stream_match: None,
        // api_spec_id: PRESERVE here. This row mapper is shared between
        // admin GET/list paths (which need the real owning spec id to
        // serialise per the OpenAPI schema) and the runtime config loader
        // (which must NOT see it). The runtime callers
        // `load_full_config` / `load_incremental_config` strip it
        // explicitly via `strip_api_spec_id_from_runtime_config(&mut cfg)`
        // before returning — see Wave 1A's hot-path isolation invariant.
        api_spec_id: optional_utf8_text_column(row, "api_spec_id")?,
        resolved_tls: Default::default(),
        // Populated by `GatewayConfig::resolve_dispatch_port_overrides()` after
        // upstreams are loaded and any mesh DR overrides applied.
        dispatch_port_overrides: None,
        dispatch_port_override_fallback: None,
        created_at: parse_datetime_column(row, "created_at"),
        updated_at: parse_datetime_column(row, "updated_at"),
        pending_limit_scope: None,
    })
}

/// Decode a required TEXT/MEDIUMTEXT column, including MySQL's sqlx-Any BLOB
/// wire form. Reject invalid UTF-8 instead of inventing a default.
fn required_utf8_text_column(row: &AnyRow, column: &str) -> Result<String, anyhow::Error> {
    match row.try_get::<String, _>(column) {
        Ok(value) => Ok(value),
        Err(text_error) => {
            // SQLx 0.8's Any driver mapped MySQL TEXT-family wire types
            // (including MEDIUMTEXT) to its generic BLOB type; 0.9 reports a
            // non-binary collation as text. Accept bytes too, but still
            // reject invalid UTF-8 rather than hiding a corrupt JSON/config
            // value behind a default.
            let bytes: Vec<u8> = row.try_get(column).map_err(|blob_error| {
                anyhow::anyhow!(
                    "column `{column}` could not be decoded as SQL text ({text_error}) \
                     or bytes ({blob_error})"
                )
            })?;
            String::from_utf8(bytes)
                .map_err(|error| anyhow::anyhow!("column `{column}` is not valid UTF-8: {error}"))
        }
    }
}

fn list_namespace_name(row: &AnyRow) -> Result<String, anyhow::Error> {
    row.try_get::<String, _>("name")
        .or_else(|_| row.try_get::<String, _>("namespace"))
        .map_err(|_| {
            crate::config::namespace_registry::NamespaceRegistryCorrupt::field("name").into_error()
        })
}

/// Decode `proxies.websocket_permessage_deflate`. An unknown stored value
/// rejects the row instead of silently falling back to either mode.
fn decode_websocket_permessage_deflate(
    row: &AnyRow,
    pid: &str,
) -> Result<crate::config::types::WebSocketPermessageDeflate, anyhow::Error> {
    match optional_utf8_text_column(row, "websocket_permessage_deflate")? {
        Some(value) => crate::config::types::WebSocketPermessageDeflate::parse(value.trim())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Proxy {:?}: invalid websocket_permessage_deflate value",
                    pid
                )
            }),
        None => Ok(crate::config::types::WebSocketPermessageDeflate::Strip),
    }
}

/// Decode an optional SQL floating-point column into `Option<f32>` across
/// PostgreSQL (`REAL` / `float4`), MySQL (`REAL` / `DOUBLE` or `FLOAT`), and
/// SQLite (`REAL` / `f64`).
///
/// `sqlx::Any`'s `Type<Any> for f64` checks `Double == Real` and rejects
/// PostgreSQL `REAL` values before `Decode::decode` runs, so a plain
/// `try_get::<f64, _>(col).ok()` silently coerced PostgreSQL values to `None`.
/// Try `Option<f32>` first and `Option<f64>` second, failing closed on genuine
/// decode errors.
fn optional_f32_column(row: &AnyRow, column: &str) -> Result<Option<f32>, anyhow::Error> {
    match row.try_get::<Option<f32>, _>(column) {
        Ok(value) => Ok(value),
        Err(f32_error) => match row.try_get::<Option<f64>, _>(column) {
            Ok(value) => Ok(value.map(|v| v as f32)),
            Err(f64_error) => Err(anyhow::anyhow!(
                "column `{column}` could not be decoded as optional SQL float \
                 (f32: {f32_error}; f64: {f64_error})"
            )),
        },
    }
}

/// Escape literal SQL `LIKE` wildcard characters using `!` as the portable
/// `ESCAPE '!'` character across SQLite, PostgreSQL, and MySQL.
fn escape_sql_like_literal(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '!' | '%' | '_' => {
                escaped.push('!');
                escaped.push(ch);
            }
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Returns `false` when an admin-read failure is a deterministic row-decode or
/// data-integrity rejection rather than a database/replica query failure.
/// Such failures reproduce identically on primary and must not tear down a
/// healthy read-replica pool.
fn should_fallback_read_replica_error(error: &anyhow::Error) -> bool {
    !error.chain().any(|cause| {
        cause.is::<RowDecodeRejection>()
            || cause.is::<crate::config::namespace_registry::NamespaceRegistryCorrupt>()
            || cause.is::<serde_json::Error>()
            || cause
                .downcast_ref::<ProxyPluginAssociationLoadError>()
                .is_some_and(|assoc_err| std::error::Error::source(assoc_err).is_none())
    })
}

/// Decode a nullable TEXT/MEDIUMTEXT column. `Ok(None)` preserves SQL NULL;
/// non-NULL Blob/text values that are not valid UTF-8 still reject the row so
/// trust/routing material cannot silently become `None`.
fn optional_utf8_text_column(row: &AnyRow, column: &str) -> Result<Option<String>, anyhow::Error> {
    match row.try_get::<Option<String>, _>(column) {
        Ok(value) => Ok(value),
        Err(text_error) => match row.try_get::<Option<Vec<u8>>, _>(column) {
            Ok(None) => Ok(None),
            Ok(Some(bytes)) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|error| anyhow::anyhow!("column `{column}` is not valid UTF-8: {error}")),
            Err(blob_opt_error) => {
                // Some MySQL/sqlx-Any paths (SQLx 0.8) surfaced non-NULL
                // TEXT-family values as a bare BLOB rather than Option<BLOB>.
                let bytes: Vec<u8> = row.try_get(column).map_err(|blob_error| {
                    anyhow::anyhow!(
                        "column `{column}` could not be decoded as optional SQL text \
                         ({text_error}), optional bytes ({blob_opt_error}), or bytes \
                         ({blob_error})"
                    )
                })?;
                String::from_utf8(bytes).map(Some).map_err(|error| {
                    anyhow::anyhow!("column `{column}` is not valid UTF-8: {error}")
                })
            }
        },
    }
}

fn row_to_consumer(row: &AnyRow) -> Result<Consumer, anyhow::Error> {
    let id_preview: String = row
        .try_get("id")
        .unwrap_or_else(|_| "<unknown>".to_string());
    row_to_consumer_inner(row, &id_preview).map_err(|error| {
        let id = row.try_get::<String, _>("id").ok();
        mark_row_decode_rejection("consumer", id, error)
    })
}

fn row_to_consumer_inner(row: &AnyRow, id_preview: &str) -> Result<Consumer, anyhow::Error> {
    let creds_str = required_utf8_text_column(row, "credentials").map_err(|e| {
        anyhow::anyhow!(
            "Consumer {:?}: failed to read credentials column: {}",
            id_preview,
            e
        )
    })?;
    let credentials = config_decode::from_json_str(&creds_str).map_err(|e| {
        anyhow::anyhow!(
            "Consumer {:?}: failed to parse credentials JSON: {}",
            id_preview,
            e
        )
    })?;

    let acl_groups_str = required_utf8_text_column(row, "acl_groups").map_err(|e| {
        anyhow::anyhow!(
            "Consumer {:?}: failed to read acl_groups column: {}",
            id_preview,
            e
        )
    })?;
    let acl_groups: Vec<String> = config_decode::from_json_str(&acl_groups_str).map_err(|e| {
        // Never embed the raw acl_groups column in the error — poll rejection
        // logs would otherwise leak row content (issue #2997).
        anyhow::anyhow!(
            "Consumer {:?}: failed to parse acl_groups JSON: {}",
            id_preview,
            e
        )
    })?;

    Ok(Consumer {
        labels: config_decode::from_json_str(&required_utf8_text_column(row, "labels")?)?,
        id: row.try_get("id")?,
        namespace: row_namespace_or_default(row),
        username: row.try_get("username")?,
        // An identity column: a decode failure must not silently drop it.
        custom_id: optional_utf8_text_column(row, "custom_id")?,
        credentials,
        acl_groups,
        created_at: parse_datetime_column(row, "created_at"),
        updated_at: parse_datetime_column(row, "updated_at"),
    })
}

/// Serialize the optional per-instance execution trigger for the
/// `plugin_configs.trigger_json` column.
///
/// `None` is stored as SQL `NULL` so an untriggered instance keeps exactly the
/// historical row shape and the loader cannot mistake `"null"` for a trigger.
fn plugin_config_trigger_json(pc: &PluginConfig) -> Result<Option<String>, anyhow::Error> {
    match pc.trigger.as_ref() {
        Some(trigger) => Ok(Some(serde_json::to_string(trigger)?)),
        None => Ok(None),
    }
}

/// Parse a plugin_config row into a PluginConfig struct.
fn row_to_plugin_config(row: &AnyRow) -> Result<PluginConfig, anyhow::Error> {
    let id_preview: String = row
        .try_get("id")
        .unwrap_or_else(|_| "<unknown>".to_string());
    row_to_plugin_config_inner(row, &id_preview).map_err(|error| {
        let id = row.try_get::<String, _>("id").ok();
        mark_row_decode_rejection("plugin_config", id, error)
    })
}

fn row_to_plugin_config_inner(
    row: &AnyRow,
    id_preview: &str,
) -> Result<PluginConfig, anyhow::Error> {
    let config_str = required_utf8_text_column(row, "config").map_err(|e| {
        anyhow::anyhow!(
            "PluginConfig {:?}: failed to read config column: {}",
            id_preview,
            e
        )
    })?;
    let config_val = config_decode::from_json_str(&config_str).map_err(|e| {
        anyhow::anyhow!(
            "PluginConfig {:?}: failed to parse config JSON: {}",
            id_preview,
            e
        )
    })?;
    let scope_str: String = row.try_get("scope").map_err(|e| {
        anyhow::anyhow!(
            "PluginConfig {:?}: failed to read scope column: {}",
            id_preview,
            e
        )
    })?;

    let trigger = optional_utf8_text_column(row, "trigger_json").map_err(|e| {
        anyhow::anyhow!(
            "PluginConfig {:?}: failed to read trigger_json column: {}",
            id_preview,
            e
        )
    })?;
    let trigger = match trigger {
        // A stored trigger that no longer parses is a fail-closed error, not a
        // silently untriggered instance: dropping it would run a plugin the
        // operator scoped away.
        Some(raw) => Some(config_decode::from_json_str(&raw).map_err(|e| {
            anyhow::anyhow!(
                "PluginConfig {:?}: failed to parse trigger JSON: {}",
                id_preview,
                e
            )
        })?),
        None => None,
    };

    Ok(PluginConfig {
        labels: config_decode::from_json_str(&required_utf8_text_column(row, "labels")?)?,
        id: row.try_get("id")?,
        namespace: row_namespace_or_default(row),
        plugin_name: row.try_get("plugin_name")?,
        config: config_val,
        // Strict (issue #7192): an unknown scope used to become `Global`,
        // widening a proxy-scoped plugin to every proxy in the namespace; a
        // `proxy_id` decode failure detached it and an `enabled` decode
        // failure enabled it. MongoDB rejects the same values through serde.
        scope: parse_plugin_scope(&scope_str)
            .map_err(|reason| anyhow::anyhow!("PluginConfig {:?}: {}", id_preview, reason))?,
        proxy_id: optional_utf8_text_column(row, "proxy_id")?,
        enabled: row.try_get::<i32, _>("enabled")? != 0,
        // A decode failure must not silently drop the override and change
        // plugin execution order (issue #7192).
        priority_override: row
            .try_get::<Option<i32>, _>("priority_override")?
            .map(|v| v.clamp(0, 10_000) as u16),
        trigger,
        // See row_to_proxy for the rationale: preserve here so admin reads
        // get the real owning spec id; runtime callers strip via
        // strip_api_spec_id_from_runtime_config.
        api_spec_id: optional_utf8_text_column(row, "api_spec_id")?,
        created_at: parse_datetime_column(row, "created_at"),
        updated_at: parse_datetime_column(row, "updated_at"),
    })
}

/// Decode one `gateway_trust_bundles` row (issue #3727).
///
/// Failures are reported through the shared row-decode rejection marker so a
/// corrupt trust row is treated like any other undecodable config row: the load
/// fails closed and the previous valid generation stays active. The error text
/// deliberately names the column only — never the stored material.
fn row_to_gateway_trust_bundle(row: &AnyRow) -> Result<GatewayTrustBundleRecord, anyhow::Error> {
    // Strict: the namespace column IS the tenant boundary and the document key.
    // A row whose namespace is unreadable must not silently become the default
    // namespace's trust.
    let namespace = required_utf8_text_column(row, "namespace").map_err(|error| {
        crate::config::gateway_trust::record_trust_load_rejection(
            crate::config::gateway_trust::GatewayTrustFailureReason::Undecodable,
        );
        mark_row_decode_rejection(
            "gateway_trust_bundle",
            None,
            anyhow::anyhow!("gateway trust bundle namespace column is unreadable: {error}"),
        )
    })?;
    row_to_gateway_trust_bundle_inner(row, &namespace).map_err(|error| {
        crate::config::gateway_trust::record_trust_load_rejection(
            crate::config::gateway_trust::GatewayTrustFailureReason::Undecodable,
        );
        let id = row.try_get::<String, _>("id").ok();
        mark_row_decode_rejection("gateway_trust_bundle", id, error)
    })
}

/// Strictly decode a stored `revision`.
///
/// Security metadata must fail closed: a revision that is missing, not an
/// integer, zero, or negative means the row is not the monotonic record the
/// optimistic-concurrency contract assumes, and silently substituting `1` (or
/// clamping a negative to `0`) would let a corrupt row win a compare-and-set or
/// resurrect an older generation. Never echoes the stored value.
fn strict_stored_revision(row: &AnyRow) -> Result<u64, anyhow::Error> {
    let revision: i64 = row
        .try_get("revision")
        .map_err(|_| anyhow::anyhow!("gateway trust bundle revision column is unreadable"))?;
    if revision < 1 {
        anyhow::bail!("gateway trust bundle revision column is out of range");
    }
    Ok(revision as u64)
}

/// Strictly decode a stored timestamp column.
///
/// Unlike the shared [`parse_datetime_column`], this never falls back to
/// `Utc::now()`: a trust record whose `created_at`/`updated_at` cannot be read
/// is corrupt security metadata, and inventing "now" would make a corrupted row
/// look like a fresh rotation on every load. Never echoes the stored value.
fn strict_datetime_column(
    row: &AnyRow,
    column: &'static str,
) -> Result<UtcTimestamp, anyhow::Error> {
    let raw: String = row
        .try_get(column)
        .map_err(|_| anyhow::anyhow!("gateway trust bundle {column} column is unreadable"))?;
    parse_stored_timestamp(&raw).map_err(|_| {
        anyhow::anyhow!("gateway trust bundle {column} column is not a valid timestamp")
    })
}

/// Decode stored timestamp text: strict RFC 3339 (what Ferrum writes), else
/// SQLite's and MySQL's `CURRENT_TIMESTAMP` default (`YYYY-MM-DD HH:MM:SS`,
/// UTC), as the chrono-based loader did (issue #7419), else PostgreSQL's
/// `CURRENT_TIMESTAMP` default cast to TEXT (`YYYY-MM-DD HH:MM:SS.ffffff+00`).
/// Rows that keep the V001 schema's column defaults store the last form on
/// PostgreSQL; before it was accepted they fell back to "now" on every load,
/// so a rejected delta never repeated its fingerprint (issue #7686). An
/// instant outside `UtcTimestamp`'s year range is an error like any other
/// undecodable value.
fn parse_stored_timestamp(raw: &str) -> Result<UtcTimestamp, crate::time_compat::TimestampError> {
    crate::time_compat::parse_rfc3339_chrono(raw)
        .or_else(|_| crate::time_compat::parse_naive_from_str_chrono(raw, "%Y-%m-%d %H:%M:%S"))
        .and_then(|parsed| parsed.to_utc_timestamp())
        .or_else(|_| crate::time_compat::parse_postgres_datetime_text(raw))
}

fn row_to_gateway_trust_bundle_inner(
    row: &AnyRow,
    namespace: &str,
) -> Result<GatewayTrustBundleRecord, anyhow::Error> {
    let id = required_utf8_text_column(row, "id").map_err(|error| {
        anyhow::anyhow!("gateway trust bundle id column is unreadable: {error}")
    })?;
    let trust_domain = required_utf8_text_column(row, "trust_domain").map_err(|error| {
        anyhow::anyhow!("gateway trust bundle trust_domain column is unreadable: {error}")
    })?;
    let bundle_json = required_utf8_text_column(row, "bundle").map_err(|error| {
        anyhow::anyhow!("gateway trust bundle bundle column is unreadable: {error}")
    })?;
    if bundle_json.len() > crate::config::gateway_trust::MAX_TRUST_BUNDLE_JSON_BYTES {
        anyhow::bail!(
            "gateway trust bundle stored material exceeds the {} byte limit",
            crate::config::gateway_trust::MAX_TRUST_BUNDLE_JSON_BYTES
        );
    }
    // Never surface serde's message: it can quote the offending document.
    let bundle: crate::modes::mesh::config::TrustBundleSet =
        config_decode::from_json_str(&bundle_json).map_err(|_| {
            anyhow::anyhow!("gateway trust bundle stored material is not decodable")
        })?;
    let revision = strict_stored_revision(row)?;
    let updated_by = optional_utf8_text_column(row, "updated_by").map_err(|error| {
        anyhow::anyhow!("gateway trust bundle updated_by column is unreadable: {error}")
    })?;

    Ok(GatewayTrustBundleRecord {
        id,
        namespace: namespace.to_string(),
        trust_domain,
        bundle,
        revision,
        updated_by,
        created_at: strict_datetime_column(row, "created_at")?,
        updated_at: strict_datetime_column(row, "updated_at")?,
    })
}

/// Parse an upstream row into an Upstream struct.
fn row_to_upstream(row: &AnyRow) -> Result<Upstream, anyhow::Error> {
    let id_preview: String = row
        .try_get("id")
        .unwrap_or_else(|_| "<unknown>".to_string());
    row_to_upstream_inner(row, &id_preview).map_err(|error| {
        let id = row.try_get::<String, _>("id").ok();
        mark_row_decode_rejection("upstream", id, error)
    })
}

fn row_to_upstream_inner(row: &AnyRow, id_preview: &str) -> Result<Upstream, anyhow::Error> {
    let targets_str = required_utf8_text_column(row, "targets").map_err(|e| {
        anyhow::anyhow!(
            "Upstream {:?}: failed to read targets column: {}",
            id_preview,
            e
        )
    })?;
    let targets: Vec<UpstreamTarget> = config_decode::from_json_str(&targets_str).map_err(|e| {
        anyhow::anyhow!(
            "Upstream {:?}: failed to parse targets JSON: {}",
            id_preview,
            e
        )
    })?;

    let algo_str = required_utf8_text_column(row, "algorithm").map_err(|e| {
        anyhow::anyhow!(
            "Upstream {:?}: failed to read algorithm column: {}",
            id_preview,
            e
        )
    })?;
    let algorithm: LoadBalancerAlgorithm =
        config_decode::from_json_value(serde_json::Value::String(algo_str)).map_err(|_| {
            // Do not embed the raw algorithm column — hostile/oversized DB
            // values must not reach poll/startup rejection logs through either
            // this message or serde's unknown-variant error (issue #2997).
            anyhow::anyhow!("Upstream {:?}: failed to parse algorithm", id_preview)
        })?;

    let health_checks: Option<HealthCheckConfig> =
        match optional_utf8_text_column(row, "health_checks")? {
            Some(s) => Some(config_decode::from_json_str(&s).map_err(|e| {
                anyhow::anyhow!(
                    "Upstream {:?}: failed to parse health_checks JSON: {}",
                    id_preview,
                    e
                )
            })?),
            None => None,
        };

    let service_discovery: Option<ServiceDiscoveryConfig> =
        match optional_utf8_text_column(row, "service_discovery")? {
            Some(s) => Some(config_decode::from_json_str(&s).map_err(|e| {
                anyhow::anyhow!(
                    "Upstream {:?}: failed to parse service_discovery JSON: {}",
                    id_preview,
                    e
                )
            })?),
            None => None,
        };

    let hash_on_cookie_config: Option<crate::config::types::HashOnCookieConfig> =
        match optional_utf8_text_column(row, "hash_on_cookie_config")? {
            Some(s) => Some(config_decode::from_json_str(&s).map_err(|e| {
                anyhow::anyhow!(
                    "Upstream {:?}: failed to parse hash_on_cookie_config JSON: {}",
                    id_preview,
                    e
                )
            })?),
            None => None,
        };

    // Parse backend TLS fields
    let backend_tls_verify_server_cert =
        required_flag_column(row, "backend_tls_verify_server_cert")?;

    let subsets = match optional_utf8_text_column(row, "subsets")? {
        Some(s) => Some(config_decode::from_json_str(&s).map_err(|e| {
            anyhow::anyhow!(
                "Upstream {:?}: failed to parse subsets JSON: {}",
                id_preview,
                e
            )
        })?),
        None => None,
    };

    let backend_tls_san_allow_list =
        match optional_utf8_text_column(row, "backend_tls_san_allow_list")? {
            Some(s) => config_decode::from_json_str::<Vec<String>>(&s).map_err(|e| {
                anyhow::anyhow!(
                    "Upstream {:?}: failed to parse backend_tls_san_allow_list JSON: {}",
                    id_preview,
                    e
                )
            })?,
            None => Vec::new(),
        };
    let backend_tls_sni = optional_utf8_text_column(row, "backend_tls_sni")?;

    Ok(Upstream {
        labels: config_decode::from_json_str(&required_utf8_text_column(row, "labels")?)?,
        id: row.try_get("id")?,
        namespace: row_namespace_or_default(row),
        name: optional_utf8_text_column(row, "name")?,
        targets,
        algorithm,
        hash_on: optional_utf8_text_column(row, "hash_on")?,
        hash_on_cookie_config,
        health_checks,
        service_discovery,
        subsets,
        // Per-port overrides are populated in-memory by the mesh apply
        // pipeline (`apply_destination_rules`); they are not persisted to SQL
        // backends today, so SQL rows always start with an empty map.
        port_overrides: std::collections::HashMap::new(),
        // `source_locality` is projected at mesh slice apply by
        // `project_mesh_source_locality` from the workload's locality; SQL
        // backends do not persist it (no column), and `Upstream::validate_fields`
        // rejects operator writes via the admin API. SQL rows always start `None`.
        source_locality: None,
        source_labels: Default::default(),
        // Mesh-only projection (`FERRUM_MESH_LOCALITY_LB_STRICT`): SQL backends
        // do not persist it and `Upstream::validate_fields` rejects operator
        // writes, so SQL rows always start `false`.
        locality_lb_strict: false,
        locality_lb_setting: None,
        // Same trust/mTLS contract as `row_to_proxy`: reject non-NULL decode
        // failures instead of silently disabling custom CA / client identity.
        // MySQL MEDIUMTEXT NULL/BLOB values go through optional_utf8_text_column
        // so sqlx-Any BLOB mapping cannot fake a missing row.
        backend_tls_client_cert_path: optional_utf8_text_column(
            row,
            "backend_tls_client_cert_path",
        )?,
        backend_tls_client_key_path: optional_utf8_text_column(row, "backend_tls_client_key_path")?,
        backend_tls_verify_server_cert,
        backend_tls_server_ca_cert_path: optional_utf8_text_column(
            row,
            "backend_tls_server_ca_cert_path",
        )?,
        backend_tls_sni,
        backend_tls_san_allow_list,
        // Per-subset TLS overlays are derived state populated by mesh
        // `apply_destination_rules`; SQL backends do not persist them, so SQL
        // rows always start with an empty map.
        resolved_subset_tls: std::collections::HashMap::new(),
        backend_tls_refused: false,
        dispatch_port_override_fallback: None,
        // See row_to_proxy for the rationale: preserve here so admin reads
        // get the real owning spec id; runtime callers strip via
        // strip_api_spec_id_from_runtime_config.
        api_spec_id: row
            .try_get::<Option<String>, _>("api_spec_id")
            .ok()
            .flatten(),
        created_at: parse_datetime_column(row, "created_at"),
        updated_at: parse_datetime_column(row, "updated_at"),
        k8s_service_uid: None,
        admission_upstream_id: None,
        pending_limit_scope: None,
    })
}

/// Strip `api_spec_id` from every resource in a `GatewayConfig` so the
/// gateway runtime never observes the ownership tag.
///
/// The row mappers (`row_to_proxy`, `row_to_upstream`, `row_to_plugin_config`)
/// PRESERVE `api_spec_id` so admin GET/list paths can serialise it per the
/// OpenAPI schema. The runtime callers (`load_full_config`,
/// `load_incremental_config`) call this helper before returning to enforce
/// the hot-path isolation invariant: api_specs is admin-only metadata,
/// CP gRPC broadcasts must not leak ownership tags to DPs, and the
/// polling delta path keys off resource fields that should not include
/// admin metadata.
///
/// Mirror of the Mongo path's strip in `MongoStore::load_full_config` /
/// `MongoStore::load_incremental_config`.
pub(crate) fn strip_api_spec_id_from_runtime_config(config: &mut GatewayConfig) {
    for p in &mut config.proxies {
        p.api_spec_id = None;
    }
    for u in &mut config.upstreams {
        u.api_spec_id = None;
    }
    for pc in &mut config.plugin_configs {
        pc.api_spec_id = None;
    }
}

/// Parse an api_specs row into an [`ApiSpec`] struct.
///
/// This function is used exclusively by the admin-layer api_spec methods.
/// It must NEVER be called from runtime polling paths.
async fn row_to_api_spec_async(
    row: &AnyRow,
    codec_slots: &std::sync::Arc<tokio::sync::Semaphore>,
) -> Result<crate::config::types::ApiSpec, anyhow::Error> {
    // spec_content is stored as BLOB/BYTEA — sqlx returns Vec<u8>.
    let spec_content: Vec<u8> = row.try_get("spec_content")?;
    let spec = row_to_api_spec_with_content(row, spec_content, true)?;
    crate::admin::api_specs::external_refs::validate_external_ref_snapshot_pair_async(
        spec.external_ref_snapshot.as_deref(),
        spec.external_ref_digest.as_deref(),
        codec_slots,
    )
    .await
    .map_err(|_| anyhow::anyhow!("api_specs external-ref snapshot integrity validation failed"))?;
    Ok(spec)
}

/// Classify a failed `api_specs` query of a restore snapshot.
fn snapshot_api_spec_query_error(error: sqlx::Error) -> anyhow::Error {
    FullLoadPurpose::RestoreSnapshot.map_query_error("api_spec", error.into())
}

/// Classify a failed query of `namespaces` rows. A stored value that the driver
/// cannot decode is a corrupt record, like one that the store rejects later. Its
/// column is not known.
fn namespace_record_query_error(error: sqlx::Error) -> anyhow::Error {
    let error = anyhow::Error::new(error);
    if is_undecodable_sql_value(&error) {
        return crate::config::namespace_registry::NamespaceRegistryCorrupt::field("row")
            .into_error();
    }
    error
}

/// Name the registry record of a restore snapshot that the store rejects. A
/// failed read, such as a lost connection, stays an availability failure.
fn snapshot_namespace_record_error(namespace: &str, error: anyhow::Error) -> anyhow::Error {
    if crate::config::namespace_registry::is_namespace_registry_corrupt(&error).is_none() {
        return error;
    }
    SnapshotDataIntegrityError::namespace_record(namespace, error).into()
}

/// Name the `api_specs` row of a restore snapshot that cannot be decoded.
fn snapshot_api_spec_row_error(row: &AnyRow, error: anyhow::Error) -> anyhow::Error {
    let spec_id = row
        .try_get::<String, _>("id")
        .ok()
        .filter(|id| !id.is_empty());
    anyhow::Error::new(SnapshotDataIntegrityError::new("api_spec", spec_id, error))
}

/// Parse an api_specs content-read row whose query intentionally omitted
/// `external_ref_snapshot`, keeping `spec_content` while validating only the
/// summary digest format in O(1).
fn row_to_api_spec_content(row: &AnyRow) -> Result<crate::config::types::ApiSpec, anyhow::Error> {
    let spec_content: Vec<u8> = row.try_get("spec_content")?;
    row_to_api_spec_with_content(row, spec_content, false)
}

fn row_to_api_spec_conditional_meta(
    row: &AnyRow,
) -> Result<crate::config::db_backend::ApiSpecConditionalMeta, anyhow::Error> {
    use crate::config::types::SpecFormat;

    let spec_format_str: String = row.try_get("spec_format")?;
    let spec_format = match spec_format_str.as_str() {
        "json" => SpecFormat::Json,
        "yaml" => SpecFormat::Yaml,
        _ => anyhow::bail!("unsupported api_specs.spec_format (expected one of: json, yaml)"),
    };
    let content_hash: String = row.try_get("content_hash")?;
    let uncompressed_size: i64 = row.try_get("uncompressed_size")?;
    Ok(crate::config::db_backend::ApiSpecConditionalMeta {
        spec_format,
        content_hash,
        uncompressed_size: uncompressed_size.max(0) as u64,
    })
}

/// Parse an api_specs list row into an [`ApiSpec`] summary.
///
/// The list endpoint must not pull the compressed `spec_content` blob for
/// every row. Keep `spec_content` empty here; full document retrieval goes
/// through [`row_to_api_spec_async`].
fn row_to_api_spec_summary(row: &AnyRow) -> Result<crate::config::types::ApiSpec, anyhow::Error> {
    row_to_api_spec_with_content(row, Vec::new(), false)
}

fn row_to_api_spec_with_content(
    row: &AnyRow,
    spec_content: Vec<u8>,
    snapshot_projected: bool,
) -> Result<crate::config::types::ApiSpec, anyhow::Error> {
    use crate::config::types::{ApiSpec, SpecFormat};

    let spec_format_str: String = row.try_get("spec_format")?;
    // Strict (issue #7192): an unknown stored format is not silently YAML.
    let spec_format = match spec_format_str.as_str() {
        "json" => SpecFormat::Json,
        "yaml" => SpecFormat::Yaml,
        _ => anyhow::bail!("unsupported api_specs.spec_format (expected one of: json, yaml)"),
    };
    let uncompressed_size: i64 = row.try_get("uncompressed_size")?;

    // Wave 5: parse JSON-text arrays for tags / server_urls.
    let tags_raw = required_utf8_text_column(row, "tags")?;
    let tags: Vec<String> = config_decode::from_json_str(&tags_raw)
        .map_err(|error| anyhow::anyhow!("failed to parse api_specs.tags JSON: {error}"))?;
    let server_urls_raw = required_utf8_text_column(row, "server_urls")?;
    let server_urls: Vec<String> = config_decode::from_json_str(&server_urls_raw)
        .map_err(|error| anyhow::anyhow!("failed to parse api_specs.server_urls JSON: {error}"))?;
    let operation_count: u32 = row
        .try_get::<i64, _>("operation_count")
        .map(|v| v.clamp(0, u32::MAX as i64) as u32)
        .unwrap_or(0);
    let resource_hash: String = row
        .try_get::<String, _>("resource_hash")
        .unwrap_or_default();
    let external_ref_snapshot: Option<Vec<u8>> = if snapshot_projected {
        row.try_get("external_ref_snapshot")?
    } else {
        None
    };
    let external_ref_digest: Option<String> = row.try_get("external_ref_digest")?;
    if !snapshot_projected {
        crate::admin::api_specs::external_refs::validate_external_ref_summary_digest(
            external_ref_digest.as_deref(),
        )
        .map_err(|_| anyhow::anyhow!("api_specs external-ref digest validation failed"))?;
    }

    Ok(ApiSpec {
        id: row.try_get("id")?,
        namespace: row_namespace_or_default(row),
        proxy_id: row.try_get("proxy_id")?,
        spec_version: row.try_get("spec_version")?,
        spec_format,
        spec_content,
        content_encoding: row
            .try_get::<String, _>("content_encoding")
            .unwrap_or_else(|_| "gzip".to_string()),
        uncompressed_size: uncompressed_size.max(0) as u64,
        content_hash: row.try_get("content_hash")?,
        title: optional_utf8_text_column(row, "title")?,
        info_version: row.try_get("info_version").ok().flatten(),
        description: optional_utf8_text_column(row, "description")?,
        contact_name: optional_utf8_text_column(row, "contact_name")?,
        contact_email: optional_utf8_text_column(row, "contact_email")?,
        license_name: optional_utf8_text_column(row, "license_name")?,
        license_identifier: optional_utf8_text_column(row, "license_identifier")?,
        tags,
        server_urls,
        operation_count,
        resource_hash,
        external_ref_snapshot,
        external_ref_digest,
        created_at: parse_datetime_column(row, "created_at"),
        updated_at: parse_datetime_column(row, "updated_at"),
    })
}

fn row_to_audit_event(row: &AnyRow) -> Result<crate::admin::audit::AuditEvent, anyhow::Error> {
    let id: String = row.try_get("id")?;
    let diff_raw = required_utf8_text_column(row, "diff")?;
    let diff = config_decode::from_json_str(&diff_raw).unwrap_or_else(|e| {
        warn!(
            audit_event_id = %crate::startup::sanitize_startup_cause(format!("{id:?}"), &[]),
            error = %crate::startup::sanitize_startup_cause(e, &[]),
            "Audit event diff column is not valid JSON; returning empty diff"
        );
        serde_json::json!({})
    });
    Ok(crate::admin::audit::AuditEvent {
        id,
        ts: parse_datetime_column(row, "ts"),
        actor: row.try_get("actor")?,
        action: row.try_get("action")?,
        resource_type: row.try_get("resource_type")?,
        resource_id: row.try_get("resource_id")?,
        namespace: row.try_get("namespace")?,
        namespace_at_event: row.try_get("namespace_at_event")?,
        source_address: row.try_get("source_address")?,
        request_id: row.try_get("request_id")?,
        outcome: row.try_get("outcome")?,
        diff,
    })
}

fn audit_ts_string(ts: &UtcTimestamp) -> String {
    ts.to_rfc3339_opts(crate::time_compat::SecondsFormat::Nanos, true)
}

fn serialize_api_spec_string_list(
    spec_id: &str,
    field: &str,
    values: &[String],
) -> Result<String, anyhow::Error> {
    serde_json::to_string(values).map_err(|e| {
        anyhow::anyhow!(
            "ApiSpec {:?}: failed to serialize {} JSON: {}",
            spec_id,
            field,
            e
        )
    })
}

fn row_namespace_or_default(row: &AnyRow) -> String {
    row.try_get::<String, _>("namespace")
        .unwrap_or_else(|_| crate::config::types::default_namespace())
}

/// Parse a datetime column from a database row. Database stores timestamps as
/// RFC 3339 strings or SQLite `CURRENT_TIMESTAMP` format.
fn parse_datetime_column(row: &AnyRow, column: &str) -> UtcTimestamp {
    match row.try_get::<String, _>(column) {
        Ok(raw) => parse_stored_timestamp(&raw).unwrap_or_else(|_| {
            warn!(
                column,
                value = %crate::startup::sanitize_startup_cause(format!("{raw:?}"), &[]),
                "Could not parse datetime column, falling back to Utc::now()"
            );
            UtcTimestamp::now()
        }),
        Err(error) => {
            warn!(
                column,
                error = %crate::startup::sanitize_startup_cause(error, &[]),
                "Could not read datetime column, falling back to Utc::now()"
            );
            UtcTimestamp::now()
        }
    }
}

/// Compare known semantics before deciding whether a surviving row changed.
/// Unchanged generated resources retain their complete historical stored row.
fn deployment_known_sql_resource(
    table: &str,
    row: &AnyRow,
    mut plugins: Vec<PluginAssociation>,
) -> Result<serde_json::Value, anyhow::Error> {
    match table {
        "proxies" => {
            plugins.sort_by(|a, b| a.plugin_config_id.cmp(&b.plugin_config_id));
            let mut proxy = row_to_proxy(row, row.try_get("id")?, plugins)?;
            proxy.normalize_fields();
            Ok(serde_json::to_value(proxy)?)
        }
        "plugin_configs" => {
            let mut plugin = row_to_plugin_config(row)?;
            plugin.normalize_fields();
            Ok(serde_json::to_value(plugin)?)
        }
        "upstreams" => {
            let mut upstream = row_to_upstream(row)?;
            upstream.normalize_fields();
            Ok(serde_json::to_value(upstream)?)
        }
        "proxy_plugins" => Ok(serde_json::json!({
            "namespace": row.try_get::<String, _>("namespace")?,
            "proxy_id": row.try_get::<String, _>("proxy_id")?,
            "plugin_config_id": row.try_get::<String, _>("plugin_config_id")?,
        })),
        _ => Err(DeploymentGraphInvalid.into()),
    }
}

/// Owned scalars decoded through SQLx's public Any API. Decode each non-null
/// value by its runtime type, not its declared column type (SQLite is dynamic).
/// Nulls retain the column type for correctly typed binds on PostgreSQL.
enum DeploymentSqlScalar {
    Null(sqlx::any::AnyTypeInfoKind),
    Bool(bool),
    SmallInt(i16),
    Integer(i32),
    BigInt(i64),
    Real(f32),
    Double(f64),
    Text(String),
    Blob(Vec<u8>),
}

fn deployment_sql_scalar(
    row: &AnyRow,
    ordinal: usize,
) -> Result<DeploymentSqlScalar, anyhow::Error> {
    use sqlx::any::AnyTypeInfoKind;
    use sqlx::{Column, ValueRef};

    let raw = row.try_get_raw(ordinal)?;
    if raw.is_null() {
        return Ok(DeploymentSqlScalar::Null(
            row.try_column(ordinal)?.type_info().kind(),
        ));
    }
    Ok(match raw.type_info().kind() {
        AnyTypeInfoKind::Bool => DeploymentSqlScalar::Bool(row.try_get(ordinal)?),
        AnyTypeInfoKind::SmallInt => DeploymentSqlScalar::SmallInt(row.try_get(ordinal)?),
        AnyTypeInfoKind::Integer => DeploymentSqlScalar::Integer(row.try_get(ordinal)?),
        AnyTypeInfoKind::BigInt => DeploymentSqlScalar::BigInt(row.try_get(ordinal)?),
        AnyTypeInfoKind::Real => {
            let value: f32 = row.try_get(ordinal)?;
            if !value.is_finite() {
                anyhow::bail!("Non-finite stored scalar");
            }
            DeploymentSqlScalar::Real(value)
        }
        AnyTypeInfoKind::Double => {
            let value: f64 = row.try_get(ordinal)?;
            if !value.is_finite() {
                anyhow::bail!("Non-finite stored scalar");
            }
            DeploymentSqlScalar::Double(value)
        }
        AnyTypeInfoKind::Text => DeploymentSqlScalar::Text(row.try_get(ordinal)?),
        AnyTypeInfoKind::Blob => DeploymentSqlScalar::Blob(row.try_get(ordinal)?),
        AnyTypeInfoKind::Null => anyhow::bail!("Non-null stored scalar has null type"),
    })
}

/// Full typed column evidence, including columns unknown to the domain decoder.
/// Float bits, integer widths, blobs and typed nulls cannot alias text or each
/// other. Unsupported SQLx Any types refuse authority at row loading.
fn deployment_raw_sql_row(row: &AnyRow) -> Result<serde_json::Value, anyhow::Error> {
    use sqlx::{Column, TypeInfo, ValueRef};

    let mut fields = serde_json::Map::new();
    for column in row.columns() {
        let raw = row.try_get_raw(column.ordinal())?;
        let value = match deployment_sql_scalar(row, column.ordinal())? {
            DeploymentSqlScalar::Null(_) => serde_json::Value::Null,
            DeploymentSqlScalar::Bool(value) => serde_json::json!(value),
            DeploymentSqlScalar::SmallInt(value) => serde_json::json!(value),
            DeploymentSqlScalar::Integer(value) => serde_json::json!(value),
            DeploymentSqlScalar::BigInt(value) => serde_json::json!(value),
            DeploymentSqlScalar::Real(value) => serde_json::json!({"bits": value.to_bits()}),
            DeploymentSqlScalar::Double(value) => serde_json::json!({"bits": value.to_bits()}),
            DeploymentSqlScalar::Text(value) => serde_json::json!(value),
            // Digest and length only: a stored spec document must not be
            // copied into the snapshot evidence.
            DeploymentSqlScalar::Blob(value) => {
                crate::config::db_backend::stored_bytes_digest(&value)
            }
        };
        fields.insert(
            column.name().to_string(),
            serde_json::json!({
                "column_type": column.type_info().name(),
                "value_type": raw.type_info().name(),
                "value": value,
            }),
        );
    }
    Ok(serde_json::Value::Object(fields))
}

#[cfg(test)]
mod proxy_insert_sql_drift_tests {
    //! Drift-catcher tests for the proxy INSERT call sites.
    //!
    //! See the "Drift-prevention contract for proxy INSERT call sites"
    //! comment block in [`DatabaseStore::PROXY_INSERT_PLACEHOLDER_COUNT`]
    //! for the contract these tests enforce.
    //!
    //! When you add a column to `proxies`:
    //!   1. Bump `PROXY_INSERT_PLACEHOLDER_COUNT` by 1.
    //!   2. Bump `PROXY_INSERT_WITH_API_SPEC_ID_PLACEHOLDER_COUNT` by 1.
    //!   3. Add the column + `?` placeholder + `.bind()` to all four sites
    //!      listed in the contract block.
    //!   4. Re-run these tests; they verify the SQL placeholder counts match
    //!      the constants. If the bind chain is missing a column, sqlx will
    //!      surface "wrong number of parameters" at execute time (caught by
    //!      the existing integration tests).
    use super::{DatabaseStore, audit_ts_string};

    #[test]
    fn audit_ts_string_is_fixed_width_and_lexically_ordered() {
        let base: crate::time_compat::UtcTimestamp =
            "2026-05-18T03:00:00Z".parse().expect("base timestamp");
        let later = base
            .checked_add(::time::SignedDuration::milliseconds(100))
            .expect("later timestamp");

        assert_eq!(audit_ts_string(&base), "2026-05-18T03:00:00.000000000Z");
        assert_eq!(audit_ts_string(&later), "2026-05-18T03:00:00.100000000Z");
        assert!(audit_ts_string(&base) < audit_ts_string(&later));
    }

    #[test]
    fn proxy_insert_sql_placeholder_count_matches_const() {
        let placeholders = DatabaseStore::PROXY_INSERT_SQL.matches('?').count();
        assert_eq!(
            placeholders,
            DatabaseStore::PROXY_INSERT_PLACEHOLDER_COUNT,
            "PROXY_INSERT_SQL `?` placeholder count drifted from \
             PROXY_INSERT_PLACEHOLDER_COUNT — see the drift-prevention \
             contract comment block in db_loader.rs",
        );
    }

    /// The spec-owned proxy INSERT carries an extra `api_spec_id` column;
    /// count the statement `restore_api_spec_bundle_inner` executes.
    #[test]
    fn submit_api_spec_bundle_proxy_insert_placeholder_count_matches_const() {
        let placeholders = DatabaseStore::PROXY_INSERT_WITH_API_SPEC_ID_SQL
            .matches('?')
            .count();
        assert_eq!(
            placeholders,
            DatabaseStore::PROXY_INSERT_WITH_API_SPEC_ID_PLACEHOLDER_COUNT,
            "spec-owned proxy INSERT placeholder count must match \
             PROXY_INSERT_WITH_API_SPEC_ID_PLACEHOLDER_COUNT — see drift-prevention contract",
        );
    }
}

#[cfg(test)]
mod row_decode_rejection_classification_tests {
    use super::{
        FullLoadPurpose, ProxyPluginAssociationLoadError, is_row_decode_rejection,
        is_transient_database_error, is_undecodable_resource_error, mark_row_decode_rejection,
    };

    #[test]
    fn association_load_error_is_not_rebadged_as_row_decode_rejection() {
        let err = anyhow::Error::new(ProxyPluginAssociationLoadError::new(
            "operation=load_full_config resource=proxy_plugins proxy_id=missing: association row references a proxy that was not present in the loaded proxy candidate".to_string(),
        ));
        let mapped = FullLoadPurpose::Runtime.map_row_error("proxy_plugin", None, err);
        assert!(
            !is_row_decode_rejection(&mapped),
            "ProxyPluginAssociationLoadError must not become RowDecodeRejection: {mapped:#}"
        );
    }

    #[test]
    fn transient_sqlx_error_is_not_rebadged_as_row_decode_rejection() {
        let err = anyhow::Error::new(sqlx::Error::PoolTimedOut);
        assert!(is_transient_database_error(&err));
        let mapped = FullLoadPurpose::Runtime.map_row_error("consumer", Some("c1".into()), err);
        assert!(
            !is_row_decode_rejection(&mapped),
            "connectivity/driver faults must stay non-repairable: {mapped:#}"
        );
    }

    #[test]
    fn genuine_decode_failure_is_marked_for_poll_repair() {
        let err = anyhow::anyhow!("Consumer c-bad: failed to parse credentials JSON: EOF");
        let marked = mark_row_decode_rejection("consumer", Some("c-bad".into()), err);
        assert!(is_row_decode_rejection(&marked));
        assert!(
            marked
                .to_string()
                .contains("failed to parse credentials JSON"),
            "top-level Display must carry the decode reason for operator {{}} sites: {marked}"
        );
        let mapped =
            FullLoadPurpose::Runtime.map_row_error("consumer", Some("c-bad".into()), marked);
        assert!(
            is_row_decode_rejection(&mapped),
            "undecodable rows must remain RowDecodeRejection: {mapped:#}"
        );
    }

    #[test]
    fn admission_validation_purpose_does_not_retain_row_decode_marker() {
        // Admin-write admission shares load_*_tx helpers with runtime full
        // loads, but must not leave RowDecodeRejection on the returned error:
        // that marker means "poll: keep admin writable / last-known-good".
        let err = anyhow::anyhow!(
            "Consumer malformed: failed to parse credentials JSON: expected ident at line 1 column 2"
        );
        let marked = mark_row_decode_rejection("consumer", Some("malformed".into()), err);
        assert!(is_row_decode_rejection(&marked));
        let mapped = FullLoadPurpose::AdmissionValidation.map_row_error(
            "consumer",
            Some("malformed".into()),
            marked,
        );
        assert!(
            !is_row_decode_rejection(&mapped),
            "admission must demote the poll marker: {mapped:#}"
        );
        assert!(
            is_undecodable_resource_error(&mapped),
            "a repair must still tell it from a failed query: {mapped:#}"
        );
        for failed in [
            sqlx::Error::Protocol("permission denied for table consumers".into()),
            sqlx::Error::PoolTimedOut,
        ] {
            let failed = anyhow::Error::new(failed).context("load consumers");
            assert!(!is_undecodable_resource_error(&failed), "{failed:#}");
        }
        // Loaded for a snapshot, an orphan association is an integrity error too.
        let orphan = ProxyPluginAssociationLoadError::new("no such proxy".to_string());
        let orphan = FullLoadPurpose::RestoreSnapshot.map_row_error("proxy", None, orphan.into());
        assert!(!is_undecodable_resource_error(&orphan), "{orphan:#}");
        assert!(
            mapped
                .to_string()
                .contains("failed to parse credentials JSON"),
            "admission must still surface the decode reason: {mapped}"
        );
        assert!(
            mapped.to_string().contains("malformed")
                || mapped.to_string().contains("Consumer malformed"),
            "admission must identify the offending consumer: {mapped}"
        );
    }

    #[test]
    fn decode_error_messages_must_not_embed_raw_column_bodies() {
        let source = include_str!("db_loader.rs");
        let consumer = source
            .split("fn row_to_consumer_inner(")
            .nth(1)
            .and_then(|s| s.split("\nfn row_to_plugin_config(").next())
            .expect("row_to_consumer_inner body");
        assert!(
            !consumer.contains("(raw: {})"),
            "consumer decode errors must not embed raw column bodies"
        );
        let proxy = source
            .split("fn row_to_proxy_inner(")
            .nth(1)
            .and_then(|s| s.split("\nfn row_to_consumer(").next())
            .expect("row_to_proxy_inner body");
        assert!(
            !proxy.contains("hosts JSON '{}'"),
            "proxy hosts decode errors must not embed the raw hosts column"
        );
        let parse_scheme = source
            .split("pub(crate) fn parse_scheme(")
            .nth(1)
            .and_then(|s| s.split("\npub(crate) fn parse_auth_mode(").next())
            .expect("parse_scheme body");
        assert!(
            !parse_scheme.contains("backend_scheme '{s}'")
                && !parse_scheme.contains("backend_scheme '{}'"),
            "proxy backend_scheme decode errors must not embed the raw scheme column"
        );
        let upstream = source
            .split("fn row_to_upstream_inner(")
            .nth(1)
            .and_then(|s| s.split("\nfn ").next())
            .expect("row_to_upstream_inner body");
        assert!(
            !upstream.contains("algorithm '{}'"),
            "upstream algorithm decode errors must not embed the raw algorithm column"
        );
        assert!(
            !upstream.contains("failed to parse algorithm: {}"),
            "upstream algorithm decode errors must not relay serde's raw unknown variant"
        );
    }
}
