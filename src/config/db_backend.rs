//! Database backend trait — abstracts config storage for SQL (sqlx) and NoSQL (MongoDB) backends.
//!
//! All database operations needed by the admin API, operating modes, and config
//! polling are defined here. Each backend (sqlx, MongoDB) provides its own
//! implementation. The trait is object-safe so it can be used as `Arc<dyn DatabaseBackend>`.

// Re-exported for `use crate::config::db_backend::{AtomicBatchGraph, ...}` call
// sites. The `ferrum-edge` binary target reaches these names through
// `crate::config::batch_atomicity` directly, so the re-export is unused there.
#[allow(unused_imports)]
pub use crate::config::batch_atomicity::{
    ATOMIC_BATCH_UNSUPPORTED_MESSAGE, AtomicBatchCounts, AtomicBatchGraph, AtomicBatchUnsupported,
    BATCH_ADMISSION_LEASE_LOST_MESSAGE, BatchAdmissionLeaseLost, NamespaceAdmissionLeaseHold,
    NamespaceConfigAdmissionLeaseRef, atomic_batch_unsupported, is_batch_admission_lease_lost,
};
use crate::config::gateway_trust::{GatewayTrustBundleIdentity, GatewayTrustBundleRecord};
use crate::config::list_query;
pub use crate::config::list_query::ResourceListFilter;
use crate::config::types::{
    ApiSpec, Consumer, GatewayConfig, PluginConfig, PluginScope, Proxy, Upstream,
};
use crate::plugins::PluginHttpClient;
use crate::time_compat::UtcTimestamp;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{error, info, warn};

/// Upper bound, in canonical JSON bytes, on the representation that fences one
/// namespace snapshot (`GET /backup?conditional=true`, conditional `/restore`,
/// `GET /deployment-snapshot` and the conditional deployment mutations).
///
/// Stored API-spec documents and every other binary column count only as a
/// fixed-size digest and length, so the bound covers the namespace's proxies,
/// consumers, upstreams, plugin configs, trust, registry metadata and raw row
/// evidence. A namespace whose representation would exceed it is refused with
/// [`NamespaceSnapshotTooLarge`] (HTTP 507) instead of being materialized.
pub const MAX_NAMESPACE_SNAPSHOT_REPRESENTATION_BYTES: usize = 64 * 1024 * 1024;

/// Unkeyed SHA-256 over the bounded canonical representation of a namespace
/// snapshot. It never leaves the server: admin tags are an HMAC over it, and
/// stores compare it inside their write transactions instead of retaining and
/// comparing whole representations.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SnapshotDigest([u8; 32]);

impl SnapshotDigest {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Digest an already materialized representation, bounded by
    /// [`MAX_NAMESPACE_SNAPSHOT_REPRESENTATION_BYTES`]. Equal to the streamed
    /// `digest()` of the snapshot that produced the representation.
    pub fn of_representation(representation: &serde_json::Value) -> Result<Self, anyhow::Error> {
        let mut writer = SnapshotDigestWriter::new(MAX_NAMESPACE_SNAPSHOT_REPRESENTATION_BYTES);
        let written =
            crate::admin::preconditions::write_canonical_json_to(representation, &mut writer);
        writer.finish(written)
    }
}

impl std::fmt::Debug for SnapshotDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SnapshotDigest({})", hex::encode(self.0))
    }
}

/// The namespace snapshot representation exceeds
/// [`MAX_NAMESPACE_SNAPSHOT_REPRESENTATION_BYTES`].
#[derive(Debug, Clone, Copy)]
pub struct NamespaceSnapshotTooLarge;

impl std::fmt::Display for NamespaceSnapshotTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Namespace snapshot representation exceeds the {} MiB conditional authority limit",
            MAX_NAMESPACE_SNAPSHOT_REPRESENTATION_BYTES / (1024 * 1024)
        )
    }
}

impl std::error::Error for NamespaceSnapshotTooLarge {}

/// Whether `error` reports an over-bound namespace snapshot representation.
pub fn is_namespace_snapshot_too_large(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<NamespaceSnapshotTooLarge>())
}

/// Canonical JSON sink that hashes as it goes and refuses to accept more than
/// `limit` bytes. Nothing is buffered.
pub(crate) struct SnapshotDigestWriter {
    hasher: crate::fips::approved::Sha256,
    written: usize,
    limit: usize,
    exceeded: bool,
}

impl SnapshotDigestWriter {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            hasher: crate::fips::approved::Sha256::new(),
            written: 0,
            limit,
            exceeded: false,
        }
    }

    /// Continue a digest whose first `written` canonical bytes `hasher` has
    /// already absorbed. Those bytes still count against `limit`.
    pub(crate) fn resume(
        hasher: crate::fips::approved::Sha256,
        written: usize,
        limit: usize,
    ) -> Self {
        Self {
            hasher,
            written,
            limit,
            exceeded: written > limit,
        }
    }

    /// Finish after the caller's last write, reporting an exceeded bound as
    /// [`NamespaceSnapshotTooLarge`] rather than as the I/O error it surfaced as.
    pub(crate) fn finish(
        self,
        written: Result<(), std::io::Error>,
    ) -> Result<SnapshotDigest, anyhow::Error> {
        if self.exceeded {
            return Err(NamespaceSnapshotTooLarge.into());
        }
        written?;
        Ok(SnapshotDigest(self.hasher.finalize()))
    }
}

impl std::io::Write for SnapshotDigestWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.written.saturating_add(buf.len());
        if written > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other(NamespaceSnapshotTooLarge));
        }
        self.written = written;
        self.hasher.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Running canonical-byte budget for evidence assembled piece by piece. Every
/// charge is part of the final canonical representation, so an exhausted
/// budget proves that [`SnapshotDigestWriter`] would refuse it too, and lets
/// assembly stop before materializing the rest.
pub(crate) struct SnapshotByteBudget {
    remaining: usize,
    exceeded: bool,
}

impl SnapshotByteBudget {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            remaining: limit,
            exceeded: false,
        }
    }

    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), NamespaceSnapshotTooLarge> {
        match self.remaining.checked_sub(bytes) {
            Some(remaining) => {
                self.remaining = remaining;
                Ok(())
            }
            None => {
                self.exceeded = true;
                Err(NamespaceSnapshotTooLarge)
            }
        }
    }

    /// Settle a streamed write into this budget, reporting an exhausted budget
    /// as [`NamespaceSnapshotTooLarge`] rather than as the I/O error it
    /// surfaced as.
    pub(crate) fn settle(&self, written: std::io::Result<()>) -> Result<(), anyhow::Error> {
        if self.exceeded {
            return Err(NamespaceSnapshotTooLarge.into());
        }
        written?;
        Ok(())
    }
}

impl std::io::Write for SnapshotByteBudget {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.charge(buf.len()).map_err(std::io::Error::other)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// SHA-256 and length of stored binary content. Snapshot representations
/// carry this instead of the bytes, which `serde_json` would otherwise render
/// as an array of numbers (tens of bytes of heap per stored byte).
pub(crate) fn stored_bytes_digest(bytes: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "sha256": hex::encode(crate::fips::approved::Sha256::digest(bytes)),
        "len": bytes.len(),
    })
}

/// Revision reads bracketing one database list page before the route gives up
/// with `503`. Each retry means a write to the same collection committed while
/// the page was being read.
pub const LIST_REVISION_READ_ATTEMPTS: usize = 5;

/// Outcome of a revision-bracketed admin list or `applies_to_proxy` read.
#[derive(Debug)]
pub enum RevisionedListRead<T> {
    Read { value: T, revision: u64 },
    Mismatch { current: u64 },
    Unstable,
}

/// Format a database collection revision sequence into its API token.
pub fn store_revision_token(sequence: u64) -> String {
    format!("s{sequence}")
}

/// Snapshot view of one stored [`ApiSpec`]. Every field is carried verbatim
/// except the stored binary documents, which are represented by
/// [`stored_bytes_digest`]. `content_hash` is the digest of the *uncompressed*
/// document, so it cannot stand in for the stored bytes.
#[derive(serde::Serialize)]
pub struct ApiSpecSnapshotView<'a> {
    pub id: &'a str,
    pub namespace: &'a str,
    pub proxy_id: &'a str,
    pub spec_version: &'a str,
    pub spec_format: crate::config::types::SpecFormat,
    pub spec_content: serde_json::Value,
    pub content_encoding: &'a str,
    pub uncompressed_size: u64,
    pub content_hash: &'a str,
    pub title: Option<&'a str>,
    pub info_version: Option<&'a str>,
    pub description: Option<&'a str>,
    pub contact_name: Option<&'a str>,
    pub contact_email: Option<&'a str>,
    pub license_name: Option<&'a str>,
    pub license_identifier: Option<&'a str>,
    pub tags: &'a [String],
    pub server_urls: &'a [String],
    pub operation_count: u32,
    pub resource_hash: &'a str,
    pub external_ref_snapshot: Option<serde_json::Value>,
    pub external_ref_digest: Option<&'a str>,
    pub created_at: UtcTimestamp,
    pub updated_at: UtcTimestamp,
}

impl<'a> From<&'a ApiSpec> for ApiSpecSnapshotView<'a> {
    fn from(spec: &'a ApiSpec) -> Self {
        // Exhaustive destructuring: a new `ApiSpec` field fails to compile here
        // until it is added to the fenced representation.
        let ApiSpec {
            id,
            namespace,
            proxy_id,
            spec_version,
            spec_format,
            spec_content,
            content_encoding,
            uncompressed_size,
            content_hash,
            title,
            info_version,
            description,
            contact_name,
            contact_email,
            license_name,
            license_identifier,
            tags,
            server_urls,
            operation_count,
            resource_hash,
            external_ref_snapshot,
            external_ref_digest,
            created_at,
            updated_at,
        } = spec;
        Self {
            id,
            namespace,
            proxy_id,
            spec_version,
            spec_format: *spec_format,
            spec_content: stored_bytes_digest(spec_content),
            content_encoding,
            uncompressed_size: *uncompressed_size,
            content_hash,
            title: title.as_deref(),
            info_version: info_version.as_deref(),
            description: description.as_deref(),
            contact_name: contact_name.as_deref(),
            contact_email: contact_email.as_deref(),
            license_name: license_name.as_deref(),
            license_identifier: license_identifier.as_deref(),
            tags,
            server_urls,
            operation_count: *operation_count,
            resource_hash,
            external_ref_snapshot: external_ref_snapshot.as_deref().map(stored_bytes_digest),
            external_ref_digest: external_ref_digest.as_deref(),
            created_at: *created_at,
            updated_at: *updated_at,
        }
    }
}

/// One member of the snapshot representation tuple.
enum RepresentationMember<'a> {
    /// A sorted array whose elements are produced, and released, one at a time.
    Items(Box<dyn Iterator<Item = Result<serde_json::Value, serde_json::Error>> + 'a>),
    Value(Result<serde_json::Value, serde_json::Error>),
}

fn sorted_items<'a, T: serde::Serialize + 'a>(
    items: &'a [T],
    id: fn(&T) -> &str,
) -> RepresentationMember<'a> {
    let mut sorted: Vec<&T> = items.iter().collect();
    sorted.sort_by(|a, b| id(a).cmp(id(b)));
    RepresentationMember::Items(Box::new(sorted.into_iter().map(serde_json::to_value)))
}

/// Complete primary snapshot for opt-in conditional administrative exports.
/// Runtime-only state and read timestamps never contribute to the revision.
pub struct ConditionalNamespaceSnapshot {
    pub config: GatewayConfig,
    pub api_specs: Vec<ApiSpec>,
    pub namespace_record: Option<crate::config::namespace_registry::NamespaceRecord>,
    pub change_sequence: u64,
}

impl ConditionalNamespaceSnapshot {
    /// Stable full stored representation, including credentials, associations,
    /// spec metadata and stored-content digests, trust and registry metadata.
    /// The durable namespace change watermark also fences delete/recreate and
    /// reverted mutations.
    ///
    /// Shape: `[proxies, consumers, upstreams, plugin_configs,
    /// gateway_trust_bundles, api_specs, namespace_record, change_sequence]`,
    /// each array sorted by id. Prefer [`Self::digest`], which streams the same
    /// canonical bytes without materializing them.
    pub fn representation(&self) -> Result<serde_json::Value, serde_json::Error> {
        let mut members = Vec::with_capacity(8);
        for member in self.representation_members() {
            members.push(match member {
                RepresentationMember::Items(items) => {
                    serde_json::Value::Array(items.collect::<Result<_, _>>()?)
                }
                RepresentationMember::Value(value) => value?,
            });
        }
        Ok(serde_json::Value::Array(members))
    }

    /// Bounded digest of [`Self::representation`], streamed one resource at a
    /// time. Fails with [`NamespaceSnapshotTooLarge`] past
    /// [`MAX_NAMESPACE_SNAPSHOT_REPRESENTATION_BYTES`].
    pub fn digest(&self) -> Result<SnapshotDigest, anyhow::Error> {
        self.digest_within(MAX_NAMESPACE_SNAPSHOT_REPRESENTATION_BYTES)
    }

    /// [`Self::digest`] with an explicit canonical-byte bound.
    pub fn digest_within(&self, limit: usize) -> Result<SnapshotDigest, anyhow::Error> {
        let mut writer = SnapshotDigestWriter::new(limit);
        let written = self.write_canonical(&mut writer);
        writer.finish(written)
    }

    /// Stream the canonical rendering of [`Self::representation`].
    pub(crate) fn write_canonical<W: std::io::Write>(&self, out: &mut W) -> std::io::Result<()> {
        use crate::admin::preconditions::write_canonical_json_to;
        out.write_all(b"[")?;
        for (index, member) in self.representation_members().into_iter().enumerate() {
            if index > 0 {
                out.write_all(b",")?;
            }
            match member {
                RepresentationMember::Items(items) => {
                    out.write_all(b"[")?;
                    for (position, item) in items.enumerate() {
                        if position > 0 {
                            out.write_all(b",")?;
                        }
                        write_canonical_json_to(&item.map_err(std::io::Error::other)?, out)?;
                    }
                    out.write_all(b"]")?;
                }
                RepresentationMember::Value(value) => {
                    write_canonical_json_to(&value.map_err(std::io::Error::other)?, out)?;
                }
            }
        }
        out.write_all(b"]")
    }

    fn representation_members(&self) -> [RepresentationMember<'_>; 8] {
        let mut proxies: Vec<&Proxy> = self.config.proxies.iter().collect();
        proxies.sort_by(|a, b| a.id.cmp(&b.id));
        let proxies = proxies.into_iter().map(|proxy| {
            let mut proxy = proxy.clone();
            proxy
                .plugins
                .sort_by(|a, b| a.plugin_config_id.cmp(&b.plugin_config_id));
            serde_json::to_value(proxy)
        });
        let mut specs: Vec<&ApiSpec> = self.api_specs.iter().collect();
        specs.sort_by(|a, b| a.id.cmp(&b.id));
        let specs = specs
            .into_iter()
            .map(|spec| serde_json::to_value(ApiSpecSnapshotView::from(spec)));
        [
            RepresentationMember::Items(Box::new(proxies)),
            sorted_items(&self.config.consumers, |c| c.id.as_str()),
            sorted_items(&self.config.upstreams, |u| u.id.as_str()),
            sorted_items(&self.config.plugin_configs, |p| p.id.as_str()),
            RepresentationMember::Value(serde_json::to_value(&self.config.gateway_trust_bundles)),
            RepresentationMember::Items(Box::new(specs)),
            RepresentationMember::Value(serde_json::to_value(&self.namespace_record)),
            RepresentationMember::Value(Ok(serde_json::Value::from(self.change_sequence))),
        ]
    }
}

/// A validated replacement plus the exact namespace state it may replace.
/// Stores compare the digest of the current snapshot with `expected` inside the
/// same transaction as every mutation and pin a live admission lease before
/// reading the snapshot, then renew that pinned owner/generation before commit.
/// Callers must stop and join external renewal before invoking this operation.
/// No fallback to chunked restore.
pub struct ConditionalNamespaceRestore<'a> {
    pub graph: AtomicBatchGraph<'a>,
    pub expected: SnapshotDigest,
    pub api_specs: &'a [ApiSpec],
    /// Omission preserves trust; an empty slice explicitly revokes it.
    pub gateway_trust_bundles: Option<&'a [GatewayTrustBundleRecord]>,
    /// `Some(description)` writes the namespace's registry row (creating it
    /// when absent, keeping `created_at` when present) inside the same
    /// transaction, after the digest comparison (issue #7532). The registry
    /// row is a member of the digest's representation and every registry
    /// mutation of this name holds this namespace's admission lease, which
    /// the transaction pins, so the write can never replace a description
    /// newer than the one `expected` covers. `None` leaves the row untouched.
    pub namespace_registry: Option<Option<String>>,
}

impl ConditionalNamespaceRestore<'_> {
    pub(crate) fn validate_scope(&self) -> Result<(), anyhow::Error> {
        if self.graph.admission_lease.is_none() {
            anyhow::bail!("Conditional restore requires a namespace admission lease");
        }
        let namespace = self.graph.namespace;
        if self.graph.admission_namespaces() != [namespace]
            || self
                .api_specs
                .iter()
                .any(|spec| spec.namespace != namespace)
            || self.gateway_trust_bundles.is_some_and(|records| {
                records.len() > 1 || records.iter().any(|record| record.namespace != namespace)
            })
        {
            anyhow::bail!("Conditional restore requires a single namespace");
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct NamespacePreconditionFailed;

impl std::fmt::Display for NamespacePreconditionFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Namespace changed; conditional restore was not applied")
    }
}

impl std::error::Error for NamespacePreconditionFailed {}

/// A restored `api_specs` document exceeds the storage backend's per-document
/// size limit (for example MongoDB's ~15 MiB BSON preflight cap).
#[derive(Debug, Clone, Copy)]
pub struct ApiSpecDocumentTooLarge;

impl std::fmt::Display for ApiSpecDocumentTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MongoDB API spec document exceeds restore limit")
    }
}

impl std::error::Error for ApiSpecDocumentTooLarge {}

/// Bounded, credential-free snapshot of sticky DB failover topology.
///
/// Exposed on authenticated `/health` detail and used by admin write gating so
/// operators can see when the active pool points at a failover URL without
/// leaking URL userinfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbFailoverTopologyStatus {
    /// `true` while the active write/runtime pool points at the configured primary.
    pub primary_active: bool,
    /// Unix epoch milliseconds when failover topology became active; `None` on primary.
    pub failover_since_unix_ms: Option<u64>,
    /// Redacted active DB URL (`redact_url`); never contains credentials.
    pub active_url_redacted: Option<String>,
    /// Whether `FERRUM_DB_FAILOVER_ALLOW_WRITES` is currently enabled on this store.
    pub allow_writes: bool,
    /// Sticky for the current failover window: opt-in writes were enabled at
    /// any point while on failover. Conservative process-local risk marker only;
    /// it does not count successful mutations.
    pub opt_in_writes_enabled_during_window: bool,
    /// `true` after this process admits a failover-window Admin mutation.
    pub primary_failback_fenced: bool,
}

impl Default for DbFailoverTopologyStatus {
    fn default() -> Self {
        Self {
            primary_active: true,
            failover_since_unix_ms: None,
            active_url_redacted: None,
            allow_writes: false,
            opt_in_writes_enabled_during_window: false,
            primary_failback_fenced: false,
        }
    }
}

/// Bounded snapshot of process-local mTLS DNS admission fences (issue #7031).
///
/// A fence is retained when a dispatched protected mutation inside an mTLS
/// DNS admission has an uncertain outcome (cancelled future, network or
/// write-concern error). While retained, mTLS DNS admissions for the fenced
/// namespaces fail closed in this process on every topology; reconnect and
/// failover are NOT blocked. Exposed on authenticated `/health` detail only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MtlsDnsAdmissionFenceStatus {
    /// Retained fence entries (one per uncertain guard owner).
    pub retained_fences: usize,
    /// Sorted, de-duplicated fenced namespaces.
    pub namespaces: Vec<String>,
    /// Unix epoch milliseconds of the oldest retained entry.
    pub oldest_retained_since_unix_ms: Option<u64>,
}

impl MtlsDnsAdmissionFenceStatus {
    /// `true` while at least one namespace is fenced.
    pub fn fenced(&self) -> bool {
        self.retained_fences > 0
    }
}

/// Opaque Admin API mutation pin of the active config-store write topology.
///
/// Holding this value retains a shared read lock on the backend reconnect
/// transition gate (SQL `reconnect_transition`) or Mongo Admin write-topology
/// gate (`admin_write_topology`) so a concurrent reconnect cannot publish a new
/// topology (pool or Mongo connection) until the permit is dropped. Mongo keeps
/// this lock distinct from the admission `connection_generation` gate so
/// mutations may safely enter CRUD/admission paths without nesting the same
/// fair Tokio `RwLock`. Acquire via
/// [`DatabaseBackend::acquire_write_topology_permit`] and retain through the
/// full mutation persistence lifetime (issue #3001 check-to-use race).
pub struct DbWriteTopologyPermit {
    _guard: Option<tokio::sync::OwnedRwLockReadGuard<()>>,
    topology_epoch: u64,
}

impl DbWriteTopologyPermit {
    /// Construct a pin that holds `guard` until dropped and binds every read or
    /// write performed under it to `topology_epoch`.
    pub(crate) fn pinned(
        guard: tokio::sync::OwnedRwLockReadGuard<()>,
        topology_epoch: u64,
    ) -> Self {
        let permit = Self {
            _guard: Some(guard),
            topology_epoch,
        };
        debug_assert!(permit.is_pinned());
        permit
    }

    /// No-op permit for backends / modes without a reconnect topology gate.
    pub fn noop() -> Self {
        let permit = Self {
            _guard: None,
            topology_epoch: 0,
        };
        debug_assert!(!permit.is_pinned());
        permit
    }

    /// Whether this permit holds a live topology pin (test/observe helper).
    pub fn is_pinned(&self) -> bool {
        self._guard.is_some()
    }

    /// Process-local generation of the config-store topology held by this pin.
    ///
    /// Epoch zero is reserved for no-op backends. SQL and MongoDB start at one
    /// and advance inside their exclusive reconnect publication section.
    pub fn topology_epoch(&self) -> u64 {
        self.topology_epoch
    }
}

/// Pin container accepted by the Admin live-apply completion helper.
///
/// Most mutations retain only the write-topology permit. Namespace-wide batch
/// and restore operations retain an admission guard beside it, so the tuple
/// implementation deliberately reads the epoch from the same permit while
/// leaving the unrelated guard opaque.
pub trait LiveApplyTopologyPins {
    fn topology_epoch(&self) -> u64;
}

impl LiveApplyTopologyPins for DbWriteTopologyPermit {
    fn topology_epoch(&self) -> u64 {
        DbWriteTopologyPermit::topology_epoch(self)
    }
}

impl<T> LiveApplyTopologyPins for (T, DbWriteTopologyPermit) {
    fn topology_epoch(&self) -> u64 {
        self.1.topology_epoch()
    }
}

/// Refuse topology-generation wrap instead of letting an ancient generation
/// become indistinguishable from a future one (ABA).
pub fn checked_next_config_topology_epoch(current: u64) -> Result<u64, anyhow::Error> {
    current.checked_add(1).ok_or_else(|| {
        anyhow::anyhow!(
            "Configuration database topology epoch exhausted; refusing connection publication"
        )
    })
}

/// Which side of the sticky-failover window the published topology is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DbTopologyPhase {
    Primary,
    /// `since_unix_ms` is when this failover window began.
    Failover {
        since_unix_ms: u64,
    },
}

/// Every status-bearing field of the sticky-failover topology. Published only
/// as part of a [`DbTopologyPublication`], so a reader always sees one
/// consistent cut (issue #7061).
#[derive(Debug, Clone)]
struct DbTopologyView {
    phase: DbTopologyPhase,
    active_url_redacted: Option<String>,
    allow_writes: bool,
    /// Sticky for the current failover window: opt-in writes were enabled at
    /// any point while on failover.
    opt_in_during_window: bool,
    /// Conservative process-local fence: an Admin mutation was admitted on
    /// failover. Cleared only when a new failover window begins.
    failover_write_admitted: bool,
    /// Bumped by every Admin mutation admitted on failover, so a
    /// [`PrimaryFailbackPermit`] taken before such a write is detectably stale.
    /// Monotonic for the life of the process.
    failover_write_generation: u64,
}

impl DbTopologyView {
    fn primary_active(&self) -> bool {
        self.phase == DbTopologyPhase::Primary
    }

    fn status(&self) -> DbFailoverTopologyStatus {
        DbFailoverTopologyStatus {
            primary_active: self.primary_active(),
            failover_since_unix_ms: match self.phase {
                DbTopologyPhase::Primary => None,
                DbTopologyPhase::Failover { since_unix_ms } => Some(since_unix_ms),
            },
            active_url_redacted: self.active_url_redacted.clone(),
            allow_writes: self.allow_writes,
            opt_in_writes_enabled_during_window: self.opt_in_during_window,
            primary_failback_fenced: self.failover_write_admitted,
        }
    }

    fn permit_stale(&self, permit: &PrimaryFailbackPermit) -> bool {
        self.failover_write_generation != permit.fence_generation
            || (!self.primary_active() && self.failover_write_admitted)
    }
}

/// The active datastore handle (SQL pool, Mongo connection bundle) and the
/// topology it belongs to, published as ONE value (issue #7061). A reader
/// can never see a new handle next to the previous topology or the reverse.
struct DbTopologyPublication<H> {
    handle: H,
    view: DbTopologyView,
}

/// Shared sticky-failover window state for SQL and MongoDB config stores,
/// published together with the store's active datastore handle `H`.
///
/// Tracks topology transitions and a process-local opt-in risk marker for
/// issue #3001. Contract: default fail-closed admin writes on failover;
/// `FERRUM_DB_FAILOVER_ALLOW_WRITES=true` is only for operator-asserted
/// synchronously replicated multi-primary topologies. An admitted mutation
/// fences automatic primary failback until the process is restarted after
/// operator reconciliation or confirmed replication catch-up. This state is
/// not durable across process restart.
///
/// The handle and every status field live in one `ArcSwap` (issue #7061):
/// [`Self::status`], [`Self::primary_active`] and [`Self::handle`] each read
/// one consistent snapshot. The only way to change the handle is
/// [`Self::publish_failover`] or [`Self::publish_primary`], which replace the
/// handle and the topology in a single store, so "the write gate flips before
/// a failover handle is visible" and "a primary handle is never visible while
/// topology still reports failover" hold by construction rather than by
/// statement order at each call site. Clones share the same state.
pub struct DbFailoverTopologyState<H = ()> {
    current: Arc<ArcSwap<DbTopologyPublication<H>>>,
}

impl<H> Clone for DbFailoverTopologyState<H> {
    fn clone(&self) -> Self {
        Self {
            current: Arc::clone(&self.current),
        }
    }
}

impl Default for DbFailoverTopologyState<()> {
    fn default() -> Self {
        Self::new(())
    }
}

/// What one topology update changed, for logging after it is published.
struct DbTopologyTransition {
    entered_failover: Option<u64>,
    /// `(window start, opt-in was enabled during the window)`.
    left_failover: Option<(u64, bool)>,
    opt_in_became_effective: bool,
    fenced_now: bool,
    /// Start of the failover window the update left published (0 on primary).
    window_since_unix_ms: u64,
    allow_writes: bool,
    /// The redacted URL the update left published.
    active_url_redacted: Option<String>,
}

impl DbTopologyTransition {
    fn between(prev: &DbTopologyView, next: &DbTopologyView) -> Self {
        let entered_failover = match (prev.phase, next.phase) {
            (DbTopologyPhase::Primary, DbTopologyPhase::Failover { since_unix_ms }) => {
                Some(since_unix_ms)
            }
            _ => None,
        };
        let left_failover = match (prev.phase, next.phase) {
            (DbTopologyPhase::Failover { since_unix_ms }, DbTopologyPhase::Primary) => {
                Some((since_unix_ms, prev.opt_in_during_window))
            }
            _ => None,
        };
        Self {
            entered_failover,
            left_failover,
            opt_in_became_effective: next.opt_in_during_window
                && (!prev.opt_in_during_window || entered_failover.is_some()),
            fenced_now: next.failover_write_admitted && !prev.failover_write_admitted,
            window_since_unix_ms: match next.phase {
                DbTopologyPhase::Failover { since_unix_ms } => since_unix_ms,
                DbTopologyPhase::Primary => 0,
            },
            allow_writes: next.allow_writes,
            active_url_redacted: next.active_url_redacted.clone(),
        }
    }
}

impl<H: Clone> DbFailoverTopologyState<H> {
    /// A store that starts on the configured primary with `handle` active.
    pub fn new(handle: H) -> Self {
        Self {
            current: Arc::new(ArcSwap::from_pointee(DbTopologyPublication {
                handle,
                view: DbTopologyView {
                    phase: DbTopologyPhase::Primary,
                    active_url_redacted: None,
                    allow_writes: false,
                    opt_in_during_window: false,
                    failover_write_admitted: false,
                    failover_write_generation: 0,
                },
            })),
        }
    }

    /// The active datastore handle.
    pub fn handle(&self) -> H {
        self.current.load().handle.clone()
    }

    /// The active datastore handle and the topology status it was published
    /// with, from one load.
    pub fn handle_and_status(&self) -> (H, DbFailoverTopologyStatus) {
        let current = self.current.load();
        (current.handle.clone(), current.view.status())
    }

    /// Apply `update` to the current publication with compare-and-swap,
    /// retrying on a concurrent update, and return what changed between the
    /// publication it replaced and the one it stored.
    fn update(
        &self,
        mut update: impl FnMut(&DbTopologyPublication<H>) -> DbTopologyPublication<H>,
    ) -> DbTopologyTransition {
        let mut current = self.current.load_full();
        loop {
            let next = Arc::new(update(current.as_ref()));
            let transition = DbTopologyTransition::between(&current.view, &next.view);
            let previous = self.current.compare_and_swap(&current, next);
            if Arc::ptr_eq(&previous, &current) {
                return transition;
            }
            current = arc_swap::Guard::into_inner(previous);
        }
    }

    fn update_view(&self, mut update: impl FnMut(&mut DbTopologyView)) -> DbTopologyTransition {
        self.update(|current| {
            let mut view = current.view.clone();
            update(&mut view);
            DbTopologyPublication {
                handle: current.handle.clone(),
                view,
            }
        })
    }

    pub fn set_allow_writes(&self, allow: bool) {
        let transition = self.update_view(|view| {
            view.allow_writes = allow;
            if allow && !view.primary_active() {
                view.opt_in_during_window = true;
            }
        });
        self.log_transition(&transition);
    }

    fn log_transition(&self, transition: &DbTopologyTransition) {
        let url = transition
            .active_url_redacted
            .as_deref()
            .unwrap_or("<unknown>");
        log_topology_transition(transition, url);
    }

    pub fn allow_writes(&self) -> bool {
        self.current.load().view.allow_writes
    }

    pub fn primary_active(&self) -> bool {
        self.current.load().view.primary_active()
    }

    /// Status derived from one load, so every field describes the same
    /// published topology.
    pub fn status(&self) -> DbFailoverTopologyStatus {
        self.current.load().view.status()
    }

    /// Move `view` onto the failover URL. Entering failover from the primary
    /// opens a new window: its start time, a fresh opt-in marker (already set
    /// if opt-in writes are enabled) and a cleared failover-write fence.
    /// Already on failover, only the redacted URL changes.
    fn enter_failover(view: &mut DbTopologyView, redacted_url: &str, now_unix_ms: u64) {
        view.active_url_redacted = Some(redacted_url.to_string());
        if view.primary_active() {
            view.phase = DbTopologyPhase::Failover {
                since_unix_ms: now_unix_ms,
            };
            view.opt_in_during_window = view.allow_writes;
            view.failover_write_admitted = false;
        }
    }

    /// Record that a store which was just connected (not yet shared) is on a
    /// failover URL: its initial handle already is the failover connection.
    /// Runtime transitions use [`Self::publish_failover`], which swaps the
    /// handle in the same store.
    pub fn mark_connected_to_failover(&self, redacted_url: &str) {
        let now = topology_now_unix_ms();
        let transition = self.update_view(|view| Self::enter_failover(view, redacted_url, now));
        log_topology_transition(&transition, redacted_url);
    }

    /// Publish `handle` as the active connection to a failover URL, together
    /// with the failover topology, in one store. Emits a bounded topology
    /// signal only when leaving primary topology; subsequent failover
    /// reconnects update the redacted URL silently (poll/TLS retry safe).
    /// Returns the handle it replaced.
    pub fn publish_failover(&self, handle: H, redacted_url: &str) -> H {
        let now = topology_now_unix_ms();
        let mut replaced = None;
        let transition = self.update(|current| {
            replaced = Some(current.handle.clone());
            let mut view = current.view.clone();
            Self::enter_failover(&mut view, redacted_url, now);
            DbTopologyPublication {
                handle: handle.clone(),
                view,
            }
        });
        log_topology_transition(&transition, redacted_url);
        replaced.unwrap_or(handle)
    }

    /// Publish `handle` as the active connection to the configured primary,
    /// together with the primary topology, in one store. Emits one failback
    /// summary; when opt-in writes were enabled during the window, that
    /// summary is the bounded divergence-risk marker (issue #3001).
    ///
    /// Requires the [`PrimaryFailbackPermit`] returned by
    /// [`Self::ensure_primary_failback_allowed`], so a caller cannot publish
    /// the primary without first consulting the failover-write fence (issue
    /// #7033). Publishers revalidate the permit with
    /// [`Self::revalidate_primary_failback`] immediately before publishing,
    /// all under one exclusive topology transition.
    ///
    /// This never clears the failover-write fence: it holds until the
    /// operator reconciles and restarts the process. A permit that went stale
    /// before this call (a broken caller) is logged at error level and the
    /// fence is left set and visible in status. Returns the handle it
    /// replaced.
    pub fn publish_primary(
        &self,
        handle: H,
        permit: PrimaryFailbackPermit,
        redacted_url: &str,
    ) -> H {
        let mut replaced = None;
        let mut stale_permit = false;
        let transition = self.update(|current| {
            replaced = Some(current.handle.clone());
            // Judged against exactly the publication this store replaces.
            stale_permit = current.view.permit_stale(&permit);
            let mut view = current.view.clone();
            view.phase = DbTopologyPhase::Primary;
            view.opt_in_during_window = false;
            view.active_url_redacted = Some(redacted_url.to_string());
            DbTopologyPublication {
                handle: handle.clone(),
                view,
            }
        });
        if stale_permit {
            error!(
                active_url_redacted = %redacted_url,
                "Primary failback finalized with a stale failback permit: an Admin mutation was admitted on failover after the fence check. The failover-write fence stays set; reconcile the failover changes onto the primary or confirm replication catch-up, then restart this process"
            );
        }
        log_topology_transition(&transition, redacted_url);
        replaced.unwrap_or(handle)
    }

    /// Record an Admin mutation admitted while the failover topology is pinned.
    pub fn note_admin_write(&self) {
        let transition = self.update_view(|view| {
            if !view.primary_active() {
                view.failover_write_generation = view.failover_write_generation.wrapping_add(1);
                view.failover_write_admitted = true;
            }
        });
        self.log_transition(&transition);
    }

    /// Prevent a stale recovered primary from replacing failover-side writes.
    ///
    /// On success returns the [`PrimaryFailbackPermit`] that
    /// [`Self::publish_primary`] consumes. The permit records the
    /// failover-write generation it was issued at, read from the same
    /// snapshot as the fence; see [`Self::revalidate_primary_failback`].
    pub fn ensure_primary_failback_allowed(&self) -> Result<PrimaryFailbackPermit, anyhow::Error> {
        let current = self.current.load();
        let view = &current.view;
        if view.primary_active() || !view.failover_write_admitted {
            return Ok(PrimaryFailbackPermit {
                fence_generation: view.failover_write_generation,
            });
        }
        Err(PrimaryFailbackFenced.into())
    }

    /// Fallible freshness check for a permit, run immediately before the
    /// primary connection is published. Refuses with [`PrimaryFailbackFenced`]
    /// when an Admin mutation was admitted on failover after the permit was
    /// issued, so a stale permit aborts before anything is published.
    pub fn revalidate_primary_failback(
        &self,
        permit: &PrimaryFailbackPermit,
    ) -> Result<(), anyhow::Error> {
        if self.current.load().view.permit_stale(permit) {
            return Err(PrimaryFailbackFenced.into());
        }
        Ok(())
    }
}

fn topology_now_unix_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Emit the bounded topology signals for one published update.
fn log_topology_transition(transition: &DbTopologyTransition, redacted_url: &str) {
    let since = transition.window_since_unix_ms;
    if let Some(since) = transition.entered_failover {
        warn!(
            active_url_redacted = %redacted_url,
            failover_since_unix_ms = since,
            allow_writes = transition.allow_writes,
            "Database topology transitioned to failover; admin writes fail closed unless FERRUM_DB_FAILOVER_ALLOW_WRITES=true"
        );
    }
    if transition.opt_in_became_effective {
        warn!(
            active_url_redacted = %redacted_url,
            failover_since_unix_ms = since,
            "FERRUM_DB_FAILOVER_ALLOW_WRITES is enabled on failover topology; an admitted Admin mutation will fence automatic primary failback until this process is restarted after operator reconciliation or confirmed replication catch-up. Use only with operator-asserted synchronously replicated multi-primary replication"
        );
    }
    if transition.fenced_now {
        warn!(
            active_url_redacted = %redacted_url,
            failover_since_unix_ms = since,
            "Admin mutation admitted on failover topology; automatic primary failback is now fenced until this process is restarted after operator reconciliation or confirmed replication catch-up"
        );
    }
    if let Some((since, opt_in)) = transition.left_failover {
        let until = topology_now_unix_ms();
        if opt_in {
            warn!(
                active_url_redacted = %redacted_url,
                failover_since_unix_ms = since,
                failover_until_unix_ms = until,
                "Database topology transitioned back to primary after an opt-in failover write window; Admin API mutations during that window are not guaranteed on this primary unless the operator's synchronously replicated multi-primary topology already applied them. This divergence-risk marker is process-local and does not survive restart"
            );
        } else {
            info!(
                active_url_redacted = %redacted_url,
                failover_since_unix_ms = since,
                failover_until_unix_ms = until,
                "Database topology transitioned back to primary"
            );
        }
    }
}

/// Proof that [`DbFailoverTopologyState::ensure_primary_failback_allowed`]
/// passed. Only that method constructs it, and
/// [`DbFailoverTopologyState::publish_primary`] consumes it, so "publish the
/// primary only after the failover-write fence was checked" is enforced by the
/// type system rather than by call-site convention (issue #7033). It carries
/// the failover-write generation it was issued at, so
/// [`DbFailoverTopologyState::revalidate_primary_failback`] can refuse it
/// once a later failover write has been admitted.
#[derive(Debug)]
#[must_use = "a primary failback permit is only useful when passed to publish_primary"]
pub struct PrimaryFailbackPermit {
    fence_generation: u64,
}

/// Typed policy refusal so reconnect loops can skip a stale primary without
/// mistaking the fence for a permanent database error that suppresses healthy
/// failover candidates.
#[derive(Debug)]
pub struct PrimaryFailbackFenced;

impl std::fmt::Display for PrimaryFailbackFenced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "Refusing primary database failback because an Admin write was admitted on the active failover topology; reconcile the failover changes onto the primary or confirm replication catch-up, then restart this process",
        )
    }
}

impl std::error::Error for PrimaryFailbackFenced {}

/// Return whether an error chain carries the primary-failback policy refusal.
pub fn primary_failback_fenced(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<PrimaryFailbackFenced>().is_some())
}

/// Validate that a plugin row can be restored as an explicit association on
/// `proxy_id`. Global plugins are inherited rather than associated, while a
/// proxy-scoped plugin may only be attached to its own target proxy.
pub(crate) fn validate_api_spec_proxy_plugin_association(
    plugin: &PluginConfig,
    proxy_id: &str,
) -> Result<(), anyhow::Error> {
    match plugin.scope {
        PluginScope::Global => anyhow::bail!(
            "API-spec restore associated plugin {:?} is global and cannot be associated \
             explicitly with proxy {:?}",
            plugin.id,
            proxy_id
        ),
        PluginScope::Proxy if plugin.proxy_id.as_deref() != Some(proxy_id) => anyhow::bail!(
            "API-spec restore associated plugin {:?} targets proxy {:?}, not restored proxy {:?}",
            plugin.id,
            plugin.proxy_id.as_deref().unwrap_or("<none>"),
            proxy_id
        ),
        PluginScope::ProxyGroup if plugin.proxy_id.is_some() => anyhow::bail!(
            "API-spec restore associated proxy-group plugin {:?} unexpectedly carries proxy_id \
             {:?}",
            plugin.id,
            plugin.proxy_id.as_deref().unwrap_or("<none>")
        ),
        PluginScope::Proxy | PluginScope::ProxyGroup => Ok(()),
    }
}

/// Project a namespace transaction candidate down to the recovered proxy graph.
///
/// Restore must fail closed for the proxy it is publishing, including attached
/// shared proxy-group rows, effective global rows, and unattached proxy-scoped
/// rows that the cascade removed. Unrelated malformed associations remain
/// available for in-band repair and must not make otherwise-valid compensation
/// impossible.
pub(crate) fn api_spec_recovered_proxy_graph(
    mut candidate: GatewayConfig,
    proxy_id: &str,
) -> Result<GatewayConfig, anyhow::Error> {
    let restored_proxy = candidate
        .proxies
        .iter()
        .find(|proxy| proxy.id == proxy_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("API-spec restore proxy {:?} is missing", proxy_id))?;
    let associated_plugin_ids: HashSet<&str> = restored_proxy
        .plugins
        .iter()
        .map(|association| association.plugin_config_id.as_str())
        .collect();
    candidate.plugin_configs.retain(|plugin| {
        plugin.scope == PluginScope::Global
            || associated_plugin_ids.contains(plugin.id.as_str())
            || plugin.proxy_id.as_deref() == Some(proxy_id)
    });
    candidate.proxies.clear();
    candidate.proxies.push(restored_proxy);
    Ok(candidate)
}

/// Re-run the plugin composition and named-schema contracts against the exact
/// recovered proxy graph. Compensation can follow an intervening writer, so
/// the pre-delete admission result is no longer authoritative when the restore
/// transaction commits.
pub(crate) async fn validate_api_spec_recovered_plugin_graph(
    candidate: &GatewayConfig,
    http_client: &PluginHttpClient,
) -> Result<(), anyhow::Error> {
    let candidate = candidate.clone();
    let http_client = http_client.clone();
    tokio::task::spawn_blocking(move || {
        for plugin in &candidate.plugin_configs {
            if !plugin.enabled {
                continue;
            }
            crate::plugins::validate_plugin_config_with_http_client(
                &plugin.plugin_name,
                &plugin.config,
                http_client.clone(),
            )
            .map_err(|error| {
                anyhow::anyhow!(
                    "API-spec restore plugin {:?} validation failed: {}",
                    plugin.id,
                    error
                )
            })?;
        }
        crate::plugin_cache::validate_plugin_composition_candidate(&candidate, &http_client)
            .map_err(anyhow::Error::msg)?;
        crate::plugins::transaction_log_schema::validate_config_graph(
            &candidate,
            &http_client,
            |_| true,
        )
        .map_err(|errors| {
            anyhow::anyhow!(
                "API-spec restore produced an invalid transaction-log schema graph: {}",
                errors.join("; ")
            )
        })
    })
    .await
    .map_err(|error| anyhow::anyhow!("API-spec restore graph validation task failed: {error}"))?
}

/// Validate the immutable identity and ownership boundaries of an API-spec
/// bundle before a backend starts an atomic restore.
///
/// A restore deliberately avoids upserts. These checks make that contract
/// explicit: normal submissions must be unstamped, compensation resources must
/// be stamped with this spec, and compensating upstreams and plugins preserve
/// their exact ownership. Backends may reuse an additional hand-owned upstream
/// only after validating its stable pre-delete identity.
pub(crate) fn validate_api_spec_restore_inputs(
    bundle: &crate::admin::api_specs::ExtractedBundle,
    spec: &ApiSpec,
    additional_upstreams: &[Upstream],
    additional_plugins: &[PluginConfig],
    compensation_restore: bool,
) -> Result<(), anyhow::Error> {
    if bundle.proxy.id != spec.proxy_id {
        anyhow::bail!(
            "API-spec restore proxy id {:?} does not match spec proxy_id {:?}",
            bundle.proxy.id,
            spec.proxy_id
        );
    }
    if bundle.proxy.namespace != spec.namespace {
        anyhow::bail!(
            "API-spec restore proxy namespace {:?} does not match spec namespace {:?}",
            bundle.proxy.namespace,
            spec.namespace
        );
    }
    match (bundle.proxy.api_spec_id.as_deref(), compensation_restore) {
        (Some(owner), true) if owner != spec.id => anyhow::bail!(
            "API-spec restore proxy {:?} is owned by a different API spec",
            bundle.proxy.id
        ),
        (None, true) => anyhow::bail!(
            "API-spec restore proxy {:?} is not owned by API spec {:?}",
            bundle.proxy.id,
            spec.id
        ),
        (Some(_), false) => anyhow::bail!(
            "API-spec submission proxy {:?} carries server-managed API-spec ownership",
            bundle.proxy.id
        ),
        (Some(_), true) | (None, false) => {}
    }

    if let Some(upstream) = &bundle.upstream {
        if upstream.namespace != spec.namespace {
            anyhow::bail!(
                "API-spec restore upstream {:?} belongs to namespace {:?}, not {:?}",
                upstream.id,
                upstream.namespace,
                spec.namespace
            );
        }
        match (upstream.api_spec_id.as_deref(), compensation_restore) {
            (Some(owner), true) if owner != spec.id => anyhow::bail!(
                "API-spec restore upstream {:?} is owned by a different API spec",
                upstream.id
            ),
            (None, true) => anyhow::bail!(
                "API-spec restore upstream {:?} is not owned by API spec {:?}",
                upstream.id,
                spec.id
            ),
            (Some(_), false) => anyhow::bail!(
                "API-spec submission upstream {:?} carries server-managed API-spec ownership",
                upstream.id
            ),
            (Some(_), true) | (None, false) => {}
        }
    }

    let mut inserted_upstream_ids = HashSet::with_capacity(
        bundle
            .upstream
            .iter()
            .count()
            .saturating_add(additional_upstreams.len()),
    );
    if let Some(upstream) = &bundle.upstream {
        inserted_upstream_ids.insert(upstream.id.as_str());
    }
    for upstream in additional_upstreams {
        if upstream.namespace != spec.namespace {
            anyhow::bail!(
                "API-spec restore additional upstream {:?} belongs to namespace {:?}, not {:?}",
                upstream.id,
                upstream.namespace,
                spec.namespace
            );
        }
        if upstream
            .api_spec_id
            .as_deref()
            .is_some_and(|owner| owner != spec.id.as_str())
        {
            anyhow::bail!(
                "API-spec restore additional upstream {:?} is owned by a different API spec",
                upstream.id
            );
        }
        if !inserted_upstream_ids.insert(upstream.id.as_str()) {
            anyhow::bail!(
                "API-spec restore contains overlapping upstream id {:?}",
                upstream.id
            );
        }
    }

    let mut association_ids = HashSet::with_capacity(bundle.proxy.plugins.len());
    for association in &bundle.proxy.plugins {
        if !association_ids.insert(association.plugin_config_id.as_str()) {
            anyhow::bail!(
                "API-spec restore proxy {:?} contains duplicate association to plugin {:?}",
                bundle.proxy.id,
                association.plugin_config_id
            );
        }
    }

    let mut inserted_plugin_ids = HashSet::with_capacity(
        bundle
            .plugins
            .len()
            .saturating_add(additional_plugins.len()),
    );
    for plugin in &bundle.plugins {
        if plugin.namespace != spec.namespace {
            anyhow::bail!(
                "API-spec restore plugin {:?} belongs to namespace {:?}, not {:?}",
                plugin.id,
                plugin.namespace,
                spec.namespace
            );
        }
        match (plugin.api_spec_id.as_deref(), compensation_restore) {
            (Some(owner), true) if owner != spec.id => anyhow::bail!(
                "API-spec restore plugin {:?} is owned by a different API spec",
                plugin.id
            ),
            (None, true) => anyhow::bail!(
                "API-spec restore plugin {:?} is not owned by API spec {:?}",
                plugin.id,
                spec.id
            ),
            (Some(_), false) => anyhow::bail!(
                "API-spec submission plugin {:?} carries server-managed API-spec ownership",
                plugin.id
            ),
            (Some(_), true) | (None, false) => {}
        }
        if compensation_restore && plugin.scope == PluginScope::Global && plugin.proxy_id.is_some()
        {
            anyhow::bail!(
                "API-spec restore global plugin {:?} unexpectedly carries proxy_id {:?}",
                plugin.id,
                plugin.proxy_id.as_deref().unwrap_or("<none>")
            );
        }
        let is_proxy_scoped_to_bundle = plugin.scope == PluginScope::Proxy
            && plugin.proxy_id.as_deref() == Some(bundle.proxy.id.as_str());
        let is_unassociated_compensation_global = compensation_restore
            && plugin.scope == PluginScope::Global
            && plugin.proxy_id.is_none()
            && !association_ids.contains(plugin.id.as_str());
        if !is_proxy_scoped_to_bundle && !is_unassociated_compensation_global {
            anyhow::bail!(
                "API-spec restore plugin {:?} is not proxy-scoped to proxy {:?}",
                plugin.id,
                bundle.proxy.id
            );
        }
        if !inserted_plugin_ids.insert(plugin.id.as_str()) {
            anyhow::bail!(
                "API-spec restore contains duplicate plugin id {:?}",
                plugin.id
            );
        }
    }

    for plugin in additional_plugins {
        if plugin.namespace != spec.namespace {
            anyhow::bail!(
                "API-spec restore additional plugin {:?} belongs to namespace {:?}, not {:?}",
                plugin.id,
                plugin.namespace,
                spec.namespace
            );
        }
        if plugin.api_spec_id.is_some() {
            anyhow::bail!(
                "API-spec restore additional plugin {:?} is owned by an API spec",
                plugin.id
            );
        }
        validate_api_spec_proxy_plugin_association(plugin, &bundle.proxy.id)?;
        if !inserted_plugin_ids.insert(plugin.id.as_str()) {
            anyhow::bail!(
                "API-spec restore contains overlapping plugin id {:?}",
                plugin.id
            );
        }
    }

    Ok(())
}

/// Prove that an additional hand-owned upstream still present during
/// compensation is the row captured before deletion, rather than a replacement
/// created by an intervening writer after an orphan cascade removed it.
pub(crate) fn validate_api_spec_retained_upstream_identity(
    expected: &Upstream,
    existing: &Upstream,
) -> Result<(), anyhow::Error> {
    if existing.id != expected.id
        || existing.namespace != expected.namespace
        || existing.api_spec_id != expected.api_spec_id
        || existing.created_at != expected.created_at
    {
        anyhow::bail!(
            "API-spec restore additional upstream {:?} does not match its pre-delete identity",
            expected.id
        );
    }
    Ok(())
}

/// User-facing proxy route conflict message shared by preflight and persistence checks.
pub const PROXY_ROUTE_CONFLICT_ERROR: &str =
    "A proxy with overlapping hosts and listen_path already exists";

/// Stable admin-facing message for an API-spec-owned proxy delete that the
/// configured backend deployment cannot commit atomically.
pub const PROXY_DELETE_ATOMICITY_UNSUPPORTED_MESSAGE: &str = "Atomic deletion of an API-spec-owned proxy is not supported by the configured database deployment";

/// The configured backend cannot atomically delete a proxy ownership graph.
///
/// Standalone MongoDB cannot roll back a proxy delete if removing its owning
/// API-spec row or spec-generated upstreams fails. The store therefore returns
/// this typed refusal before mutating any member of that graph.
#[derive(Debug, Clone)]
pub struct ProxyDeleteAtomicityUnsupported {
    detail: String,
}

impl ProxyDeleteAtomicityUnsupported {
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }

    /// Redacted operator remediation suitable for an authenticated admin
    /// response. It names configuration only, never resource IDs or BSON data.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl std::fmt::Display for ProxyDeleteAtomicityUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{PROXY_DELETE_ATOMICITY_UNSUPPORTED_MESSAGE}: {}",
            self.detail
        )
    }
}

impl std::error::Error for ProxyDeleteAtomicityUnsupported {}

/// Borrow the typed refusal from anywhere in an error chain so admin response
/// mapping never renders surrounding database-driver context.
pub fn proxy_delete_atomicity_unsupported(
    error: &anyhow::Error,
) -> Option<&ProxyDeleteAtomicityUnsupported> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ProxyDeleteAtomicityUnsupported>())
}

/// A plugin write would detach a proxy the caller did not account for.
#[derive(Debug, Clone)]
pub struct PluginAssociationPreconditionFailed {
    pub plugin_id: String,
    pub unexpected: Vec<String>,
}

impl PluginAssociationPreconditionFailed {
    pub(crate) fn check(
        plugin_id: &str,
        current: &BTreeSet<String>,
        expected: &BTreeSet<String>,
        kept: Option<&str>,
    ) -> Result<(), Self> {
        let unexpected: Vec<String> = current
            .iter()
            .filter(|proxy| Some(proxy.as_str()) != kept && !expected.contains(*proxy))
            .cloned()
            .collect();
        if unexpected.is_empty() {
            Ok(())
        } else {
            Err(Self {
                plugin_id: plugin_id.to_string(),
                unexpected,
            })
        }
    }
}

impl std::fmt::Display for PluginAssociationPreconditionFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "plugin config {:?} is referenced by proxies outside expected_proxy_ids: {:?}; re-read the namespace and retry with the current referencing set",
            self.plugin_id, self.unexpected
        )
    }
}

impl std::error::Error for PluginAssociationPreconditionFailed {}

/// Find the refusal without exposing surrounding database-driver context.
pub fn plugin_association_precondition_failed(
    error: &anyhow::Error,
) -> Option<&PluginAssociationPreconditionFailed> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<PluginAssociationPreconditionFailed>())
}

/// Operator-facing message for a lost optimistic-concurrency race on a gateway
/// trust-bundle write (issue #3727).
pub const GATEWAY_TRUST_BUNDLE_REVISION_CONFLICT_MESSAGE: &str = "gateway trust bundle was modified concurrently; re-read the resource and retry with the \
     current revision";

/// Typed optimistic-concurrency refusal for a gateway trust-bundle update.
///
/// Carries the expected and observed revisions — both are monotonically
/// increasing counters, never trust material — so an operator can tell a lost
/// race apart from a stale client cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayTrustBundleRevisionConflict {
    pub expected: u64,
    pub current: u64,
}

impl std::fmt::Display for GatewayTrustBundleRevisionConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{GATEWAY_TRUST_BUNDLE_REVISION_CONFLICT_MESSAGE} (expected revision {}, current {})",
            self.expected, self.current
        )
    }
}

impl std::error::Error for GatewayTrustBundleRevisionConflict {}

/// Borrow the typed revision conflict from anywhere in an error chain so admin
/// response mapping never renders surrounding database-driver context.
pub fn gateway_trust_bundle_revision_conflict(
    error: &anyhow::Error,
) -> Option<&GatewayTrustBundleRevisionConflict> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<GatewayTrustBundleRevisionConflict>())
}

/// Durable cross-process fence for namespace-scoped config admission.
///
/// Implementations atomically claim a namespace for `owner` and return the
/// claim's persistent monotonic generation, renew only while that owner still
/// holds the unexpired lease, and release only on an exact owner match. Admin
/// validation keeps a process-local mutex as a cheap first tier, while this
/// lease closes races between writable gateway instances that share the same
/// datastore.
#[allow(clippy::double_must_use)] // async-trait adds a bare #[must_use]
#[async_trait]
pub trait NamespaceConfigAdmissionLeaseBackend: Send + Sync {
    async fn try_acquire_namespace_config_admission_lease(
        &self,
        namespace: &str,
        owner: &str,
    ) -> Result<Option<u64>, anyhow::Error>;

    async fn renew_namespace_config_admission_lease(
        &self,
        namespace: &str,
        owner: &str,
    ) -> Result<bool, anyhow::Error>;

    async fn release_namespace_config_admission_lease(
        &self,
        namespace: &str,
        owner: &str,
    ) -> Result<bool, anyhow::Error>;
}

/// Stable admin-facing message for a namespace mutation that could not enter
/// the datastore-backed admission critical section. Backend/topology details
/// stay in server logs and the chained error only.
pub const MTLS_DNS_ADMISSION_UNAVAILABLE_MESSAGE: &str =
    "Namespace mutation is temporarily unavailable; retry later";

/// Marker for transient namespace-admission contention.
///
/// This is distinct from [`MtlsDnsIdentityConflict`]: contention means the
/// caller should retry the same request later (HTTP 503), while an identity
/// conflict means the candidate itself must change (HTTP 409).
#[derive(Debug)]
pub struct MtlsDnsAdmissionUnavailable;

impl std::fmt::Display for MtlsDnsAdmissionUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(MTLS_DNS_ADMISSION_UNAVAILABLE_MESSAGE)
    }
}

impl std::error::Error for MtlsDnsAdmissionUnavailable {}

pub fn is_mtls_dns_admission_unavailable(error: &anyhow::Error) -> bool {
    error.is::<MtlsDnsAdmissionUnavailable>()
}

pub(crate) fn mark_mtls_dns_admission_unavailable(error: anyhow::Error) -> anyhow::Error {
    error.context(MtlsDnsAdmissionUnavailable)
}

/// Whether a batch owns its namespace admission guard and whether it runs
/// normal namespace candidate validation (mTLS DNS plus guarded plugin-graph
/// contracts).
///
/// `RestoreRollbackReplay` is intentionally narrow: it may only replay the
/// exact raw snapshot captured immediately before a destructive restore. That
/// snapshot can contain a pre-existing ambiguity the normal runtime rejects,
/// so validating it during rollback could destroy the operator's prior state.
/// That covers the persistence checks too: the same rows were stored side by
/// side a moment ago, whatever route overlap or dangling reference they hold.
/// The caller must not replay proxies after it failed to replay the upstreams
/// they reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchConfigWriteMode {
    Admission,
    GuardedAdmission { guard_owner: String },
    RestoreRollbackReplay { guard_owner: String },
}

impl BatchConfigWriteMode {
    pub(crate) fn validates_mtls_dns(&self) -> bool {
        matches!(self, Self::Admission | Self::GuardedAdmission { .. })
    }

    /// Whether this write replays the snapshot a failed restore cleared.
    pub(crate) fn replays_snapshot(&self) -> bool {
        matches!(self, Self::RestoreRollbackReplay { .. })
    }

    pub(crate) fn guard_owner(&self) -> Option<&str> {
        match self {
            Self::Admission => None,
            Self::GuardedAdmission { guard_owner }
            | Self::RestoreRollbackReplay { guard_owner } => Some(guard_owner),
        }
    }
}

/// A datastore-serialized candidate would make an effective `mtls_auth`
/// `san_dns` policy ambiguous under ASCII case folding.
///
/// Persistence implementations carry this typed error through their normal
/// transaction/lease boundary so the admin API can return a conflict without
/// exposing unrelated database details. The identities themselves are not
/// secrets, but callers should still prefer the validation messages already
/// produced by [`GatewayConfig::validate_unique_mtls_dns_identities`].
#[derive(Clone, Debug)]
pub struct MtlsDnsIdentityConflict {
    errors: Vec<String>,
}

impl MtlsDnsIdentityConflict {
    pub fn new(errors: Vec<String>) -> Self {
        Self { errors }
    }
}

impl std::fmt::Display for MtlsDnsIdentityConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mTLS DNS identity conflict: {}", self.errors.join("; "))
    }
}

impl std::error::Error for MtlsDnsIdentityConflict {}

pub fn is_mtls_dns_identity_conflict(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<MtlsDnsIdentityConflict>())
}

/// Borrow the typed conflict itself so responders can render *its* `Display`
/// rather than the anyhow chain's outermost message. Classification matches
/// anywhere in the chain, so rendering the outermost error would echo any
/// driver-provided context a future caller attaches above the conflict.
pub fn mtls_dns_identity_conflict(error: &anyhow::Error) -> Option<&MtlsDnsIdentityConflict> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<MtlsDnsIdentityConflict>())
}

/// A datastore-serialized candidate would leave an enabled
/// `tcp_connection_throttle` attached only to unsupported protocols (global
/// scope) or directly attached to an unsupported proxy (proxy/proxy-group
/// scope).
///
/// Persistence implementations carry this typed error through the namespace
/// admission lock/lease so admin handlers can return the same validation
/// response as their optimistic preflight without exposing database details.
#[derive(Clone, Debug)]
pub struct TcpConnectionThrottleAttachmentConflict {
    errors: Vec<String>,
}

impl TcpConnectionThrottleAttachmentConflict {
    pub fn new(errors: Vec<String>) -> Self {
        Self { errors }
    }

    pub fn errors(&self) -> &[String] {
        &self.errors
    }
}

impl std::fmt::Display for TcpConnectionThrottleAttachmentConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "tcp_connection_throttle attachment validation failed: {}",
            self.errors.join("; ")
        )
    }
}

impl std::error::Error for TcpConnectionThrottleAttachmentConflict {}

pub fn tcp_connection_throttle_attachment_conflict(
    error: &anyhow::Error,
) -> Option<&TcpConnectionThrottleAttachmentConflict> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<TcpConnectionThrottleAttachmentConflict>())
}

// ---------------------------------------------------------------------------
// ApiSpec list filter types (Wave 5)
// ---------------------------------------------------------------------------

/// Sort column for `list_api_specs`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ApiSpecSortBy {
    /// `updated_at` — default, most recent first.
    #[default]
    UpdatedAt,
    Title,
    OperationCount,
    CreatedAt,
}

/// Sort direction for `list_api_specs`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SortOrder {
    /// Descending — default (most recent first for timestamps).
    #[default]
    Desc,
    Asc,
}

/// Minimal metadata required to evaluate `Accept` negotiation,
/// `If-None-Match` (`304 Not Modified`), and per-connection buffered response
/// budget admission without reading `spec_content` or `external_ref_snapshot`
/// from the database.
#[derive(Debug, Clone)]
pub struct ApiSpecConditionalMeta {
    pub spec_format: crate::config::types::SpecFormat,
    pub content_hash: String,
    pub uncompressed_size: u64,
}

/// Filter parameters for `list_api_specs`.
#[derive(Debug, Clone)]
pub struct ApiSpecListFilter {
    /// Exact match on `proxy_id`.
    pub proxy_id: Option<String>,
    /// Prefix match on `spec_version` (e.g. `"3.1"` matches `"3.1.0"`, `"3.1.1"`).
    pub spec_version_prefix: Option<String>,
    /// Case-insensitive substring match on `title`.
    pub title_contains: Option<String>,
    /// `updated_at >= ?`
    pub updated_since: Option<UtcTimestamp>,
    /// Exact tag membership (tag name must appear in the stored JSON array).
    pub has_tag: Option<String>,
    /// Column to sort by (default: `UpdatedAt`).
    pub sort_by: ApiSpecSortBy,
    /// Sort direction (default: `Desc`).
    pub order: SortOrder,
    /// Maximum number of rows to return (default 50, max 200).
    pub limit: u32,
    /// Row offset for pagination (default 0).
    pub offset: u32,
}

impl Default for ApiSpecListFilter {
    fn default() -> Self {
        Self {
            proxy_id: None,
            spec_version_prefix: None,
            title_contains: None,
            updated_since: None,
            has_tag: None,
            sort_by: ApiSpecSortBy::default(),
            order: SortOrder::default(),
            limit: 50,
            offset: 0,
        }
    }
}

/// Namespace-qualified key for resources whose IDs are not globally unique.
///
/// Resource identity is the `(namespace, id)` pair end to end: config deltas,
/// incremental removals, and runtime cache pruning all use this type so the
/// same id in two namespaces cannot collide or leave stale tenant state.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct NamespacedResourceId {
    pub namespace: String,
    pub id: String,
}

impl NamespacedResourceId {
    pub fn new(namespace: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            id: id.into(),
        }
    }

    /// Borrowed `(namespace, id)` pair for zero-alloc set lookups.
    #[inline]
    pub fn as_key(&self) -> (&str, &str) {
        (self.namespace.as_str(), self.id.as_str())
    }

    /// Runtime cache key using `|` as the delimiter (same convention as pool keys).
    ///
    /// Prefer [`write_runtime_key`](Self::write_runtime_key) / a thread-local
    /// buffer on request hot paths to avoid per-lookup allocation.
    #[inline]
    pub fn runtime_key(&self) -> String {
        namespaced_runtime_key(&self.namespace, &self.id)
    }

    /// Write `namespace|id` into `out` (clears `out` first).
    #[inline]
    pub fn write_runtime_key(&self, out: &mut String) {
        write_namespaced_runtime_key(out, &self.namespace, &self.id);
    }
}

/// Format a namespace-qualified runtime cache key (`namespace|id`).
#[inline]
pub fn namespaced_runtime_key(namespace: &str, id: &str) -> String {
    let mut key = String::with_capacity(namespace.len() + 1 + id.len());
    write_namespaced_runtime_key(&mut key, namespace, id);
    key
}

/// Clear `out` and write `namespace|id` into it.
#[inline]
pub fn write_namespaced_runtime_key(out: &mut String, namespace: &str, id: &str) {
    out.clear();
    out.reserve(namespace.len() + 1 + id.len());
    out.push_str(namespace);
    out.push('|');
    out.push_str(id);
}

/// True when `key` is exactly `namespace|id` or a target-scoped
/// `namespace|id::…` circuit-breaker style suffix key.
#[inline]
pub fn runtime_key_matches_resource(key: &str, namespace: &str, id: &str) -> bool {
    let ns_len = namespace.len();
    let id_len = id.len();
    let prefix_len = ns_len + 1 + id_len;
    if key.len() < prefix_len {
        return false;
    }
    let bytes = key.as_bytes();
    if &bytes[..ns_len] != namespace.as_bytes() || bytes[ns_len] != b'|' {
        return false;
    }
    let id_start = ns_len + 1;
    let id_end = id_start + id_len;
    if &bytes[id_start..id_end] != id.as_bytes() {
        return false;
    }
    key.len() == prefix_len || (key.len() > prefix_len + 1 && &bytes[id_end..id_end + 2] == b"::")
}

impl std::fmt::Display for NamespacedResourceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.namespace, self.id)
    }
}

/// Result of an incremental config poll.
///
/// Contains only resources referenced by durable change-log records newer than
/// the caller's sequence cursor, plus keys of resources that were deleted.
/// Consumer mutations ride the delta unless quarantine could change their
/// outcome; then loaders return [`IncrementalFullReloadRequired`] so previously
/// quarantined credentials can be rehydrated from storage (see
/// [`ConsumerQuarantineTracker`]). The polling loop advances `sequence_cursor`
/// only after the delta validates and applies, so rejected deltas are retried
/// from the same durable point.
///
/// Serializable for CP-to-DP gRPC delta broadcasts. Every removal key is a
/// namespace-qualified `{namespace, id}` object on the wire and in memory.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct IncrementalResult {
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub added_or_modified_proxies: Vec<Proxy>,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub removed_proxy_ids: Vec<NamespacedResourceId>,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub added_or_modified_consumers: Vec<Consumer>,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub removed_consumer_ids: Vec<NamespacedResourceId>,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub added_or_modified_plugin_configs: Vec<PluginConfig>,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub removed_plugin_config_ids: Vec<NamespacedResourceId>,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub added_or_modified_upstreams: Vec<Upstream>,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object_vec")]
    pub removed_upstream_ids: Vec<NamespacedResourceId>,
    /// Highest durable config change sequence included in this poll.
    pub sequence_cursor: u64,
    /// Timestamp to use as the in-memory/gRPC config version for this delta.
    pub poll_timestamp: UtcTimestamp,
}

impl IncrementalResult {
    /// True when nothing changed — skip all cache work.
    pub fn is_empty(&self) -> bool {
        self.added_or_modified_proxies.is_empty()
            && self.removed_proxy_ids.is_empty()
            && self.added_or_modified_consumers.is_empty()
            && self.removed_consumer_ids.is_empty()
            && self.added_or_modified_plugin_configs.is_empty()
            && self.removed_plugin_config_ids.is_empty()
            && self.added_or_modified_upstreams.is_empty()
            && self.removed_upstream_ids.is_empty()
    }
}

/// `config_changes` rows one incremental-poll query reads. Paging keeps each
/// query's memory bounded while a large batch still applies as a delta.
pub const CHANGE_LOG_PAGE_ROWS: usize = 10_000;

/// Change rows one incremental poll reads before it falls back to a full
/// reload. Matches the per-namespace change-log retention (100,000 rows), so
/// any backlog that is still retained applies as a delta. Below this, point-
/// loading the changed resources is far cheaper than decoding, diffing and
/// staging the whole namespace: one admin batch of a few thousand proxies with
/// plugins already writes more than 10,000 rows, which used to force a full
/// reload on every large write (issue #6058).
pub const CHANGE_LOG_MAX_ROWS: usize = 100_000;

static CHANGE_LOG_MAX_ROWS_OVERRIDDEN: AtomicBool = AtomicBool::new(false);
static CHANGE_LOG_MAX_ROWS_OVERRIDES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, usize>>,
> = std::sync::OnceLock::new();

fn change_log_max_rows_overrides()
-> std::sync::MutexGuard<'static, std::collections::HashMap<String, usize>> {
    CHANGE_LOG_MAX_ROWS_OVERRIDES
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The change-row cap for `namespace`: [`CHANGE_LOG_MAX_ROWS`] unless a test
/// lowered it. Production pays one relaxed load per poll.
pub fn change_log_max_rows(namespace: &str) -> usize {
    if !CHANGE_LOG_MAX_ROWS_OVERRIDDEN.load(Ordering::Acquire) {
        return CHANGE_LOG_MAX_ROWS;
    }
    change_log_max_rows_overrides()
        .get(namespace)
        .copied()
        .unwrap_or(CHANGE_LOG_MAX_ROWS)
}

/// Lower (or, with `None`, restore) the change-row cap for one namespace so a
/// test can saturate an incremental poll without writing 100,000 rows.
pub(crate) fn set_change_log_max_rows(namespace: &str, max_rows: Option<usize>) {
    let mut overrides = change_log_max_rows_overrides();
    match max_rows.filter(|rows| *rows > 0) {
        Some(rows) => {
            overrides.insert(namespace.to_string(), rows);
        }
        None => {
            overrides.remove(namespace);
        }
    }
    CHANGE_LOG_MAX_ROWS_OVERRIDDEN.store(!overrides.is_empty(), Ordering::Release);
}

/// Static category for an incremental poll that fell back to a full reload,
/// safe to log: it classifies the loaders' own fallback errors without
/// echoing database error text.
pub fn incremental_fallback_reason(error: &anyhow::Error) -> &'static str {
    let message = error.to_string();
    if message.contains("reached limit") {
        "change-log batch over the cap"
    } else if message.contains("behind retained sequence") {
        "cursor behind the retained change log"
    } else if message.contains("non-transactional config_changes") {
        "standalone MongoDB change log"
    } else if is_incremental_batch_read_rejected(error) {
        "batched read refused by the database"
    } else {
        "incremental load error"
    }
}

/// Marker returned by MongoDB's incremental loader on a standalone server.
///
/// Standalone MongoDB has no multi-document transactions, so its
/// `config_changes` writes are not atomic with the resource writes and an
/// incremental cursor cannot be trusted; every poll deliberately takes the
/// full-load path instead (`docs/mongodb.md`). This is the designed
/// standalone behaviour, not a poll failure, so pollers must not log it as
/// one (issue #7682).
#[derive(Debug)]
pub struct StandaloneMongoIncrementalUnsupported;

impl std::fmt::Display for StandaloneMongoIncrementalUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "standalone MongoDB uses non-transactional config_changes writes; forcing full reload",
        )
    }
}

impl std::error::Error for StandaloneMongoIncrementalUnsupported {}

/// Whether an incremental-load error is the designed standalone-MongoDB
/// refusal (every poll is a full reload) rather than a real poll failure.
pub fn is_standalone_mongo_incremental_refusal(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<StandaloneMongoIncrementalUnsupported>())
}

/// Context on an incremental-load error when the database refused the batched
/// read of changed resources.
///
/// A MongoDB-compatible database could refuse that query and still answer the
/// plain reads of a full load. The next incremental poll would send the same
/// query again, so pollers must take the full-reload path instead of leaving
/// the namespace on its old configuration.
#[derive(Debug)]
pub struct IncrementalBatchReadRejected;

impl std::fmt::Display for IncrementalBatchReadRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the database refused a batched read of changed resources")
    }
}

/// Whether an incremental load failed because the database refused its batched
/// read (see [`IncrementalBatchReadRejected`]).
pub fn is_incremental_batch_read_rejected(error: &anyhow::Error) -> bool {
    error.is::<IncrementalBatchReadRejected>()
}

/// An incremental load that cannot continue from its cursor: the change log no
/// longer holds the rows after it, or holds more than one poll reads.
///
/// The next incremental poll would fail the same way, so a poller of several
/// namespaces must take the full-reload path at once. Treated as one
/// namespace's transient failure, it would leave that namespace on its old
/// configuration for as long as another namespace still loads.
#[derive(Debug)]
pub struct ChangeLogCursorUnusable(String);

impl ChangeLogCursorUnusable {
    pub(crate) fn error(message: String) -> anyhow::Error {
        anyhow::Error::new(Self(message))
    }
}

impl std::fmt::Display for ChangeLogCursorUnusable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ChangeLogCursorUnusable {}

/// Whether only a full reload can move the namespace's cursor forward (see
/// [`ChangeLogCursorUnusable`]).
pub fn is_change_log_cursor_unusable(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<ChangeLogCursorUnusable>())
}

/// `true` the first time a poller in this process takes the standalone
/// MongoDB full-reload path, so it is announced once at `info` and then
/// logged per poll at `debug` only.
pub fn first_standalone_mongo_full_reload() -> bool {
    static ANNOUNCED: AtomicBool = AtomicBool::new(false);
    !ANNOUNCED.swap(true, Ordering::Relaxed)
}

/// Marker returned by an incremental loader when a consumer mutation must be
/// applied from an authoritative full snapshot.
///
/// Runtime HMAC quarantine deliberately removes invalid credentials from the
/// published config. Patching a later consumer-only delta onto that sanitized
/// snapshot cannot restore a different consumer whose stored credential was
/// previously stripped. Consumer creates, updates, and deletes therefore
/// escalate to the poller's existing same-tick full-reload path, which reloads
/// every stored consumer before applying quarantine again, whenever quarantine
/// could change the outcome (issue #6060): see [`ConsumerQuarantineTracker`].
#[derive(Debug)]
pub struct IncrementalFullReloadRequired {
    namespace: String,
    reason: IncrementalFullReloadReason,
}

/// Why an incremental batch escalated to a full reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncrementalFullReloadReason {
    /// Consumer mutation — see the type-level docs.
    ConsumerChanges,
    /// Gateway trust-bundle mutation (issue #3727).
    ///
    /// Trust material is not carried in the `IncrementalResult` body: that body
    /// is a same-build CP/DP wire contract, and trust travels exclusively
    /// through the `ConfigUpdate.trust_bundles_json` side channel so it never
    /// enters the DP-facing `GatewayConfig` JSON. Escalating instead of
    /// inventing a delta field keeps the rotation atomic — the control plane
    /// republishes one snapshot whose resources and whose trust side channel
    /// come from the same authoritative read, so a subscriber can never observe
    /// new configuration paired with the previous generation's roots.
    ///
    /// Rotations and revocations are rare by construction, so the cost of a
    /// full reload on those ticks is paid only when trust actually changes.
    GatewayTrustBundleChanges,
}

impl IncrementalFullReloadRequired {
    pub(crate) fn for_consumer_changes(namespace: &str) -> Self {
        Self {
            namespace: namespace.to_string(),
            reason: IncrementalFullReloadReason::ConsumerChanges,
        }
    }

    pub(crate) fn for_gateway_trust_bundle_changes(namespace: &str) -> Self {
        Self {
            namespace: namespace.to_string(),
            reason: IncrementalFullReloadReason::GatewayTrustBundleChanges,
        }
    }

    /// Read by external integration tests (which link the lib target); the bin
    /// target never inspects the reason, so it is dead code there.
    pub fn reason(&self) -> IncrementalFullReloadReason {
        self.reason
    }
}

impl std::fmt::Display for IncrementalFullReloadRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.reason {
            IncrementalFullReloadReason::ConsumerChanges => write!(
                f,
                "consumer changes in namespace {:?} require an authoritative full reload to \
                 rehydrate quarantined credentials",
                self.namespace
            ),
            IncrementalFullReloadReason::GatewayTrustBundleChanges => write!(
                f,
                "gateway trust bundle changes in namespace {:?} require an authoritative full \
                 reload so configuration and trust material publish from one snapshot",
                self.namespace
            ),
        }
    }
}

impl std::error::Error for IncrementalFullReloadRequired {}

/// Whether consumer deltas can be applied incrementally for each namespace
/// (issue #6060).
///
/// Load-time quarantine removes colliding consumers, strips weak or
/// duplicate `hmac_auth` credentials (first-loaded consumer wins), and strips
/// weak, malformed, or shared `jwt` credentials (from every holder). A delta
/// patched onto that sanitized snapshot is only equivalent to a fresh full
/// load when nothing is quarantined: then a delete or update cannot free a
/// stripped credential or a shadowed identity, because there is none, and
/// persistence (`consumer_identity_index`, credential uniqueness) refuses a
/// new collision at write time.
///
/// A loader records a namespace as clean only at the end of a successful
/// authoritative full load (runtime or control plane) that quarantined
/// nothing, and forgets it as soon as the load quarantines anything or is not
/// published ([`DatabaseBackend::forget_consumer_quarantine_state`]). An
/// unknown namespace escalates, so a missed record costs one extra full
/// reload, never a stale credential.
///
/// Independently of this state, a changed consumer carrying `hmac_auth` or
/// `jwt` always escalates ([`consumer_change_requires_authoritative_reload`]):
/// which of two consumers keeps a shared HMAC secret depends on full-load
/// order, and a shared JWT secret quarantines every holder, which only the
/// full namespace snapshot can see.
#[derive(Debug, Default)]
pub struct ConsumerQuarantineTracker {
    clean_namespaces: std::sync::Mutex<HashSet<String>>,
}

impl ConsumerQuarantineTracker {
    /// Record the result of a successful authoritative full load.
    pub fn record_full_load(&self, namespace: &str, quarantined_anything: bool) {
        if quarantined_anything {
            self.forget(namespace);
            return;
        }
        if let Ok(mut clean) = self.clean_namespaces.lock() {
            clean.insert(namespace.to_string());
        }
    }

    /// Return `namespace` to unknown, so its next consumer change escalates.
    pub fn forget(&self, namespace: &str) {
        if let Ok(mut clean) = self.clean_namespaces.lock() {
            clean.remove(namespace);
        }
    }

    /// Whether consumer deltas for `namespace` may skip the full reload. A
    /// poisoned lock answers `false` (escalate).
    pub fn allows_consumer_deltas(&self, namespace: &str) -> bool {
        self.clean_namespaces
            .lock()
            .is_ok_and(|clean| clean.contains(namespace))
    }
}

/// Whether a changed consumer carries a credential that load-time quarantine
/// judges against other consumers, so only a full load decides its outcome.
pub fn consumer_change_requires_authoritative_reload(consumer: &Consumer) -> bool {
    consumer.credentials.contains_key("hmac_auth") || consumer.credentials.contains_key("jwt")
}

/// Whether an incremental-load error is the expected consumer-change
/// escalation rather than a database connectivity or query failure.
pub fn is_incremental_full_reload_required(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<IncrementalFullReloadRequired>())
}

/// Result of a paginated database query.
pub struct PaginatedResult<T> {
    pub items: Vec<T>,
    pub total: i64,
}

/// Connection pool statistics for observability.
///
/// Exposed via the admin `/status` endpoint to help operators tune pool settings.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DbPoolStats {
    /// Current number of connections managed by the pool (idle + active).
    pub size: u32,
    /// Number of idle connections available for checkout.
    pub idle: u32,
    /// Number of connections currently checked out (in-use).
    pub active: u32,
    /// Maximum configured connections (`FERRUM_DB_POOL_MAX_CONNECTIONS`).
    pub max_connections: u32,
    /// Minimum configured idle connections (`FERRUM_DB_POOL_MIN_CONNECTIONS`).
    pub min_connections: u32,
    /// Read replica pool stats, if a configured admin-read replica is active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_replica: Option<Box<DbPoolStatsInner>>,
}

/// Inner pool stats (used for read replicas to avoid infinite nesting).
#[derive(Debug, Clone, serde::Serialize)]
pub struct DbPoolStatsInner {
    pub size: u32,
    pub idle: u32,
    pub active: u32,
}

/// Atomicity mode used by a namespace-wide resource clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteMode {
    Atomic,
    NonAtomic,
}

/// Authoritative resource counts used to classify an ambiguous atomic clear.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NamespaceResourceCounts {
    pub proxies: u64,
    pub consumers: u64,
    pub plugin_configs: u64,
    pub upstreams: u64,
    pub api_specs: u64,
}

impl NamespaceResourceCounts {
    pub fn is_empty(self) -> bool {
        self == Self::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicClearVerification {
    ClearCommitted,
    PriorCountsStillVisible,
    UnknownOutcome,
}

impl AtomicClearVerification {
    /// Whether the namespace guard must remain retained after verification.
    /// Fail closed for every result except a definitively committed clear.
    pub fn requires_guard_retention(self) -> bool {
        !matches!(self, Self::ClearCommitted)
    }
}

pub fn classify_atomic_clear_verification<E>(
    prior: NamespaceResourceCounts,
    verification: Result<NamespaceResourceCounts, E>,
) -> AtomicClearVerification {
    match verification {
        // Matching the prior snapshot only proves the clear was not visible to
        // this read. An UnknownTransactionCommitResult may still commit later
        // on another pooled connection, so this is not a definitive abort.
        Ok(post_clear) if post_clear == prior => AtomicClearVerification::PriorCountsStillVisible,
        Ok(post_clear) if post_clear.is_empty() => AtomicClearVerification::ClearCommitted,
        Ok(_) | Err(_) => AtomicClearVerification::UnknownOutcome,
    }
}

/// A row/document that exists but cannot be decoded into its resource type.
///
/// The display text is intentionally safe for admin responses: it identifies
/// the resource without including serialized row contents or credential data.
#[derive(Debug)]
pub struct SnapshotDataIntegrityError {
    resource_type: &'static str,
    resource_id: Option<String>,
    source: anyhow::Error,
}

impl SnapshotDataIntegrityError {
    pub fn new(
        resource_type: &'static str,
        resource_id: Option<String>,
        source: anyhow::Error,
    ) -> Self {
        Self {
            resource_type,
            resource_id,
            source,
        }
    }

    /// The registry record of `namespace`, which is its own id.
    pub fn namespace_record(namespace: &str, source: anyhow::Error) -> Self {
        Self::new("namespace", Some(namespace.to_string()), source)
    }

    /// The same identity without the decode error, for an error that only
    /// lends its content. No caller reads the decode error.
    pub(crate) fn without_source(&self) -> Self {
        Self::new(
            self.resource_type,
            self.resource_id.clone(),
            anyhow::anyhow!("stored resource is not decodable"),
        )
    }

    /// The resource type, as the display text prints it.
    pub fn resource_type(&self) -> &'static str {
        self.resource_type
    }

    /// The id the display text quotes, unescaped; `None` when unknown.
    pub fn resource_id(&self) -> Option<&str> {
        self.resource_id.as_deref()
    }
}

impl std::fmt::Display for SnapshotDataIntegrityError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.resource_id.as_deref() {
            Some(id) => write!(
                formatter,
                "data-integrity failure decoding {} resource {:?}",
                self.resource_type, id
            ),
            None => write!(
                formatter,
                "data-integrity failure decoding {} resource (id unavailable)",
                self.resource_type
            ),
        }
    }
}

impl std::error::Error for SnapshotDataIntegrityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

impl DeleteMode {
    pub fn is_atomic(self) -> bool {
        matches!(self, Self::Atomic)
    }
}

/// A failed namespace clear, coupled to the exact mode that executed it.
#[derive(Debug)]
pub struct DeleteAllResourcesError {
    mode: DeleteMode,
    unknown_commit_result: bool,
    source: anyhow::Error,
}

impl DeleteAllResourcesError {
    pub fn new(mode: DeleteMode, source: anyhow::Error) -> Self {
        Self {
            mode,
            unknown_commit_result: false,
            source,
        }
    }

    pub fn with_unknown_commit_result(mode: DeleteMode, source: anyhow::Error) -> Self {
        Self {
            mode,
            unknown_commit_result: true,
            source,
        }
    }

    pub fn mode(&self) -> DeleteMode {
        self.mode
    }

    pub fn has_unknown_commit_result(&self) -> bool {
        self.unknown_commit_result
    }
}

impl std::fmt::Display for DeleteAllResourcesError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

impl std::error::Error for DeleteAllResourcesError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

/// Why a full configuration is being loaded.
///
/// Only runtime loads are immediately followed by a `PluginCache` build, so
/// only they may validate node-local plugin files and retain their immutable
/// snapshots for that build. Control-plane distribution and backup exports
/// validate portable configuration only; opening a data-plane-local MMDB there
/// would waste up to the full aggregate budget and leave no cache consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FullConfigLoadPurpose {
    Runtime,
    ControlPlane,
    BackupExport,
}

impl FullConfigLoadPurpose {
    pub fn loads_node_local_plugin_files(self) -> bool {
        matches!(self, Self::Runtime)
    }
}

/// Which staged pool refused a database TLS reload candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbTlsReconnectStage {
    /// The primary pool (or the publication of an already-staged pair).
    Primary,
    /// The admin-read replica pool.
    ReadReplica,
}

impl DbTlsReconnectStage {
    pub fn label(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::ReadReplica => "admin-read replica",
        }
    }
}

/// A failed database TLS reload, tagged with the stage that refused it.
///
/// Both pools are staged before either is published, so an undifferentiated
/// error would report a replica-only rotation failure as a primary failure and
/// send an operator to the wrong pool.
#[derive(Debug)]
pub struct DbTlsReconnectError {
    pub stage: DbTlsReconnectStage,
    pub error: anyhow::Error,
}

impl DbTlsReconnectError {
    pub fn primary(error: anyhow::Error) -> Self {
        Self {
            stage: DbTlsReconnectStage::Primary,
            error,
        }
    }

    pub fn read_replica(error: anyhow::Error) -> Self {
        Self {
            stage: DbTlsReconnectStage::ReadReplica,
            error,
        }
    }
}

impl std::fmt::Display for DbTlsReconnectError {
    /// Renders the stage plus the underlying error. Callers that log this must
    /// still redact URLs themselves; this type carries no URL of its own.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} reconnect failed: {}", self.stage.label(), self.error)
    }
}

// `source()` is deliberately the default `None`: `anyhow::Error` already
// renders its own chain, and `Display` above includes it.
impl std::error::Error for DbTlsReconnectError {}

/// The values [`DatabaseBackend::any_value_stored`] can look for. Each one
/// names the point check whose comparison it repeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UniqueValue {
    /// [`DatabaseBackend::check_consumer_identity_unique`]
    ConsumerIdentity,
    /// [`DatabaseBackend::check_keyauth_key_unique`]
    KeyauthKey,
    /// [`DatabaseBackend::check_mtls_identity_unique`]
    MtlsIdentity,
    /// [`DatabaseBackend::check_proxy_name_unique`]
    ProxyName,
    /// [`DatabaseBackend::check_upstream_name_unique`]
    UpstreamName,
}

/// The `(listen_port, listen_path)` bucket of an HTTP-family route.
pub type RouteKey = (Option<u16>, Option<String>);

/// Split `keys` into the port and path lists of bounded bulk reads, at most
/// 500 values each. An empty list stands for a missing port or path.
pub(crate) fn route_key_groups(keys: &[RouteKey]) -> Vec<(BTreeSet<u16>, BTreeSet<&str>)> {
    let mut groups = Vec::new();
    for chunk in keys.chunks(250) {
        for (has_port, has_path) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut group = chunk
                .iter()
                .filter(|(port, path)| port.is_some() == has_port && path.is_some() == has_path)
                .peekable();
            if group.peek().is_none() {
                continue;
            }
            let mut ports = BTreeSet::new();
            let mut paths = BTreeSet::new();
            for (port, path) in group {
                ports.extend(*port);
                paths.extend(path.as_deref());
            }
            groups.push((ports, paths));
        }
    }
    groups
}

/// The stored resource that an admin write replaces or deletes because the store
/// cannot decode it (issue #2997).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UndecodableTarget {
    /// `"proxy"`, `"consumer"`, `"upstream"` or `"plugin_config"`.
    pub resource_type: &'static str,
    pub namespace: String,
    pub id: String,
}

tokio::task_local! {
    static UNDECODABLE_TARGET: UndecodableTarget;
}

/// Run the admission checks of a repair: while `checks` runs, the loads and
/// lists of the store leave `target` out.
///
/// Those checks judge the configuration that the write leaves behind, and the
/// write replaces or removes `target`, so its stored content never matters to
/// them. Every other resource is still read, and still fails the write when it
/// cannot be decoded. Do not run the write itself in here: afterwards `target`
/// is a good resource that must be read.
pub(crate) async fn without_undecodable_target<C: Future>(
    target: UndecodableTarget,
    checks: C,
) -> C::Output {
    UNDECODABLE_TARGET.scope(target, checks).await
}

/// The id to leave out of a load of `resource_type` in `namespace`, if the
/// current task runs the checks of [`without_undecodable_target`] for it.
pub(crate) fn undecodable_target_id(resource_type: &str, namespace: &str) -> Option<String> {
    UNDECODABLE_TARGET
        .try_with(|target| {
            (target.resource_type == resource_type && target.namespace == namespace)
                .then(|| target.id.clone())
        })
        .ok()
        .flatten()
}

/// Whether the current task runs the checks of [`without_undecodable_target`]
/// for a resource of `namespace`.
pub(crate) fn repairs_undecodable_target(namespace: &str) -> bool {
    UNDECODABLE_TARGET
        .try_with(|target| target.namespace == namespace)
        .unwrap_or(false)
}

/// A stored proxy that routes to a named subset of an upstream.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProxySubsetReference {
    pub proxy_id: String,
    pub subset: String,
}

/// Unified database backend trait.
///
/// This trait defines all operations needed by the admin API, operating modes,
/// and config polling. Concrete implementations exist for:
/// - `DatabaseStore` (sqlx) — PostgreSQL, MySQL, SQLite
/// - `MongoStore` (mongodb) — MongoDB
///
/// Connection lifecycle (connect, reconnect, failover) is NOT in the trait
/// because construction is inherently backend-specific. The trait covers only
/// operations on an already-connected store.
#[allow(clippy::double_must_use)] // async-trait adds a bare #[must_use]
#[async_trait]
pub trait DatabaseBackend: NamespaceConfigAdmissionLeaseBackend + Send + Sync {
    // -----------------------------------------------------------------------
    // Health & metadata
    // -----------------------------------------------------------------------

    /// Run a lightweight health check (e.g. `SELECT 1` for SQL, `ping` for MongoDB).
    async fn health_check(&self) -> Result<(), anyhow::Error>;

    /// Return the database type identifier (e.g. "postgres", "mysql", "sqlite", "mongodb").
    fn db_type(&self) -> &str;

    /// Returns true if a read replica is configured.
    fn has_read_replica(&self) -> bool;

    /// Returns true if a configured read replica currently has an active pool.
    fn read_replica_available(&self) -> bool {
        self.has_read_replica()
    }

    /// Returns true when a configured read replica is intentionally suppressed
    /// rather than broken — e.g. the SQL store is serving on a failover
    /// topology and the replica belongs to the (currently unavailable) primary
    /// topology. A suppressed replica reports `read_replica_available() ==
    /// false`, but the poll scheduler MUST NOT treat it as a pool to repair:
    /// reconnecting it every cycle can never converge while admin reads stay on
    /// the failover pool. It becomes eligible again on primary failback.
    fn read_replica_suppressed(&self) -> bool {
        false
    }

    /// Whether a config read sees one consistent snapshot on the topology that
    /// is active now. When it does not, a read that overlaps a write to several
    /// resources can combine old and new rows. A control plane then does not
    /// start a poll because a write happened: more writes may follow at once.
    fn config_reads_are_snapshots(&self) -> bool {
        true
    }

    /// Bounded sticky-failover topology snapshot for admin write gating and
    /// operator health signals. Default is "primary active" for backends that
    /// do not participate in `FERRUM_DB_FAILOVER_URLS`.
    fn failover_topology_status(&self) -> DbFailoverTopologyStatus {
        DbFailoverTopologyStatus::default()
    }

    /// Apply `FERRUM_DB_FAILOVER_ALLOW_WRITES` after store construction.
    fn set_failover_allow_writes(&mut self, allow: bool) {
        let _ = allow;
    }

    /// Record an Admin mutation admitted while the failover topology is pinned.
    fn note_failover_admin_write(&self) {}

    /// Process-local mTLS DNS admission fences retained after an uncertain
    /// protected mutation outcome (issue #7031). Default: none, for backends
    /// whose admission fence is only the durable lock row.
    fn mtls_dns_admission_fence_status(&self) -> MtlsDnsAdmissionFenceStatus {
        MtlsDnsAdmissionFenceStatus::default()
    }

    /// Hand off a multi-step admission guard that its caller is abandoning
    /// with an uncertain mutation outcome (it will never call
    /// [`Self::release_mtls_dns_admission_guard`]). The backend must keep the
    /// durable fence and fail closed for the namespace, but must not keep a
    /// process-wide reconnect pin for the guard. Synchronous: called from
    /// `Drop`. Default no-op.
    fn retain_uncertain_mtls_dns_admission_guard(&self, namespace: &str, guard_owner: &str) {
        let _ = (namespace, guard_owner);
    }

    /// Acquire a mutation-only pin of the current write topology.
    ///
    /// Holding the returned permit prevents reconnect publication from
    /// redirecting this mutation onto a different topology. Default is a
    /// no-op permit for backends that do not participate in sticky failover.
    /// Ordinary read/request hot paths must not call this.
    async fn acquire_write_topology_permit(&self) -> DbWriteTopologyPermit {
        DbWriteTopologyPermit::noop()
    }

    /// Process-local generation of the active config-store topology.
    ///
    /// The default epoch zero matches [`DbWriteTopologyPermit::noop`]. SQL and
    /// MongoDB implementations publish a monotonically increasing, non-wrapping
    /// value under the same exclusive gate that swaps their pool/connection.
    fn config_topology_epoch(&self) -> u64 {
        0
    }

    /// Return connection pool statistics for observability.
    ///
    /// Returns `None` when the backend does not expose pool internals
    /// (e.g. MongoDB, whose driver manages pooling internally).
    fn pool_stats(&self) -> Option<DbPoolStats> {
        None
    }

    /// Optionally start a backend-native config-change **wake-up** watcher
    /// (issue #3330).
    ///
    /// Returning `Some(handle)` means the backend will raise coalesced
    /// wake-ups on `params.signal` when a durable config change commits. The
    /// signal carries no config data and must never advance the accepted
    /// sequence cursor: every wake-up runs the same authoritative cursor-based
    /// poll a periodic tick would have run, and the periodic interval stays
    /// armed as the correctness backstop.
    ///
    /// The default is `None` — no watcher, unchanged periodic polling. A
    /// backend must also return `None` when its connected topology cannot
    /// support the watch (e.g. standalone MongoDB).
    fn spawn_config_change_wake_watcher(
        &self,
        params: crate::config::config_change_watch::ConfigChangeWakeWatcherParams,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let _ = params;
        None
    }

    // -----------------------------------------------------------------------
    // Settings (mutable — called once at startup before sharing via Arc)
    // -----------------------------------------------------------------------

    /// Set the slow query threshold (in milliseconds).
    fn set_slow_query_threshold(&mut self, threshold_ms: Option<u64>);

    /// Set the maximum rows fetched per query during full config loading.
    /// Only meaningful for SQL backends; MongoDB uses cursor-based loading.
    fn set_full_load_page_size(&mut self, page_size: u64);

    /// Set the certificate expiry warning threshold (days before expiration).
    fn set_cert_expiry_warning_days(&mut self, days: u64);

    /// Set the backend IP allowlist policy for SSRF protection.
    fn set_backend_allow_ips(&mut self, policy: crate::config::BackendEgressPolicy);

    /// Set optional age / per-namespace row retention for durable audit events.
    fn set_audit_retention_policy(&mut self, policy: crate::admin::audit::AuditRetentionPolicy);

    // -----------------------------------------------------------------------
    // Full config loading
    // -----------------------------------------------------------------------

    /// Load the full gateway configuration for a specific consumer.
    async fn load_full_config_for_purpose(
        &self,
        namespace: &str,
        purpose: FullConfigLoadPurpose,
    ) -> Result<GatewayConfig, anyhow::Error>;

    /// Load a runtime configuration that will immediately build proxy caches.
    async fn load_full_config(&self, namespace: &str) -> Result<GatewayConfig, anyhow::Error> {
        self.load_full_config_for_purpose(namespace, FullConfigLoadPurpose::Runtime)
            .await
    }

    /// Load a namespace's resources for a rollback snapshot WITHOUT running the
    /// semantic validation pipeline that [`load_full_config`](Self::load_full_config)
    /// applies.
    ///
    /// Restore captures the prior state with this before its destructive clear.
    /// A rollback snapshot only needs the current rows in order to restore them,
    /// not validation — so an *invalid-but-present* config (exactly what an
    /// operator runs restore to *repair*) is still captured, keeping rollback
    /// available during the repair. A genuine connectivity/timeout failure, by
    /// contrast, surfaces as `Err`, letting the caller ABORT the destructive
    /// restore instead of wiping a config that was merely transiently
    /// unreachable.
    ///
    /// Reads MUST come from the authoritative primary — a rollback snapshot must
    /// never be built from a possibly-stale read replica. Unlike runtime/CP
    /// `load_full_config` loads, this snapshot PRESERVES `api_spec_id` ownership
    /// tags: the caller captures the `api_specs` documents separately (see
    /// [`Self::list_api_specs_with_content`]) and a rollback recreates the
    /// managed relationship rather than downgrading it to hand-managed. Do not
    /// re-add a strip here — it would silently convert every spec-owned resource
    /// to hand-managed on rollback.
    async fn load_namespace_snapshot(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error>;

    /// Read all namespace resources and their revision in ONE primary snapshot.
    /// A deployment without snapshot transactions must refuse this safe path.
    ///
    /// A stored resource that cannot be decoded is a
    /// [`SnapshotDataIntegrityError`]; a failed read is not.
    async fn load_conditional_namespace_snapshot(
        &self,
        _namespace: &str,
    ) -> Result<ConditionalNamespaceSnapshot, anyhow::Error> {
        Err(anyhow::anyhow!(
            "Conditional namespace snapshots are unsupported"
        ))
    }

    /// Write-side conditional snapshot preflight validated under
    /// `SPEC_WRITE_CODEC_SLOTS` so viewer `GET` bursts cannot delay conditional
    /// restores holding namespace admission.
    async fn load_conditional_namespace_snapshot_for_write(
        &self,
        namespace: &str,
    ) -> Result<ConditionalNamespaceSnapshot, anyhow::Error> {
        self.load_conditional_namespace_snapshot(namespace).await
    }

    /// Compare and replace the complete namespace in ONE transaction. Empty
    /// graphs still check the precondition and can delete existing resources.
    ///
    /// A stored resource that cannot be decoded for the comparison is a
    /// [`SnapshotDataIntegrityError`], and nothing was deleted.
    async fn restore_namespace_conditionally(
        &self,
        _restore: &ConditionalNamespaceRestore<'_>,
        _mode: &BatchConfigWriteMode,
    ) -> Result<(), anyhow::Error> {
        Err(anyhow::anyhow!(
            "Conditional namespace restore is unsupported"
        ))
    }

    /// Opt-in complete raw dependency evidence. Unsupported stores fail closed.
    ///
    /// Here and in the conditional deployment mutations, a stored resource that
    /// cannot be decoded is a [`SnapshotDataIntegrityError`].
    async fn load_deployment_snapshot(
        &self,
        _namespace: &str,
    ) -> Result<crate::config::deployment_mutation::DeploymentSnapshot, anyhow::Error> {
        Err(anyhow::anyhow!("Deployment authority unavailable"))
    }

    /// Write-side deployment snapshot preflight validated under
    /// `SPEC_WRITE_CODEC_SLOTS` so viewer `GET` bursts cannot delay conditional
    /// `PUT`/`DELETE` admission.
    async fn load_deployment_snapshot_for_write(
        &self,
        namespace: &str,
    ) -> Result<crate::config::deployment_mutation::DeploymentSnapshot, anyhow::Error> {
        self.load_deployment_snapshot(namespace).await
    }

    /// Compare original evidence and remove only the selected cascade atomically.
    async fn remove_deployment_conditionally(
        &self,
        _id: &str,
        _precondition: &crate::config::deployment_mutation::DeploymentPrecondition<'_>,
    ) -> Result<(), anyhow::Error> {
        Err(anyhow::anyhow!("Deployment authority unavailable"))
    }

    /// Replace a spec under original dependency authority, without restore preparation.
    async fn replace_deployment_conditionally(
        &self,
        _bundle: &crate::admin::api_specs::ExtractedBundle,
        _spec: &ApiSpec,
        _precondition: &crate::config::deployment_mutation::DeploymentPrecondition<'_>,
    ) -> Result<(), anyhow::Error> {
        Err(anyhow::anyhow!("Deployment authority unavailable"))
    }

    /// Load the namespace policy graph (proxies + plugin_configs) without
    /// consumers or upstreams.
    ///
    /// Plugin-graph admission only needs those families. Callers that would
    /// otherwise take [`Self::load_namespace_snapshot`] just to overlay a
    /// Proxy or PluginConfig candidate must use this so a large Consumer
    /// table cannot dominate admission (issue #4234). The namespace predicate
    /// belongs in the query, not a post-filter.
    async fn load_namespace_policy_graph(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error>;

    /// Load [`Self::load_namespace_policy_graph`] without its proxies, for a
    /// check that reads plugin configs only: a proxy that cannot be decoded then
    /// does not make it fail. The default loads the proxies too.
    async fn load_namespace_plugin_configs(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error> {
        self.load_namespace_policy_graph(namespace).await
    }

    /// Load the proxies of [`Self::load_namespace_policy_graph`] without its
    /// plugin configs, for a check that has to run although one of those cannot
    /// be decoded. The default loads the plugin configs too.
    async fn load_namespace_proxies(&self, namespace: &str) -> Result<Vec<Proxy>, anyhow::Error> {
        Ok(self.load_namespace_policy_graph(namespace).await?.proxies)
    }

    /// Load the resources that can name a TLS source (proxies, upstreams and
    /// plugin configs) from the primary, without consumers or trust bundles.
    ///
    /// The managed TLS / ACME delete guard scans every namespace with it
    /// (issue #7394), so a large or partly undecodable Consumer table cannot
    /// make a TLS delete expensive or unavailable. The default falls back to
    /// [`Self::load_namespace_snapshot`], which loads a superset; the SQL and
    /// MongoDB backends override it with the three families only.
    async fn load_namespace_tls_reference_graph(
        &self,
        namespace: &str,
    ) -> Result<GatewayConfig, anyhow::Error> {
        self.load_namespace_snapshot(namespace).await
    }

    /// Forget that `namespace`'s last full load quarantined nothing, so its
    /// next consumer change escalates to a full reload. Pollers call this when
    /// a loaded full snapshot is rejected or not published: the live consumer
    /// set then still comes from an older snapshot (issue #6060). The default
    /// is a no-op for backends without a [`ConsumerQuarantineTracker`], whose
    /// consumer changes always escalate.
    fn forget_consumer_quarantine_state(&self, _namespace: &str) {}

    /// Load only the policy-graph neighborhood `scope` names: the proxies a
    /// plugin-graph write affects, the plugin configs they are associated
    /// with, every global, and every instance of a namespace-wide plugin type
    /// (issue #6056). The result must equal
    /// [`PolicyGraphScope::restrict`](crate::config::policy_graph_scope::PolicyGraphScope::restrict)
    /// applied to [`Self::load_namespace_policy_graph`]; the default does
    /// exactly that, and backends override it with targeted queries so the
    /// cost follows the write rather than the namespace.
    async fn load_namespace_policy_neighborhood(
        &self,
        namespace: &str,
        scope: &crate::config::policy_graph_scope::PolicyGraphScope,
    ) -> Result<GatewayConfig, anyhow::Error> {
        Ok(scope.restrict(self.load_namespace_policy_graph(namespace).await?))
    }

    /// Count namespace resources on the authoritative primary without
    /// deserializing rows/documents.
    async fn count_namespace_resources(
        &self,
        namespace: &str,
    ) -> Result<NamespaceResourceCounts, anyhow::Error>;

    // -----------------------------------------------------------------------
    // Incremental polling
    // -----------------------------------------------------------------------

    /// Return the highest durable config-change sequence currently committed
    /// for `namespace`. Callers seed this after a full reload so subsequent
    /// incremental polls start from an authoritative snapshot boundary.
    async fn latest_change_sequence(&self, namespace: &str) -> Result<u64, anyhow::Error>;

    /// Return the All-scope durable config-change high-water mark.
    ///
    /// Incremental polling and DP broadcast are per-namespace. All-scope mesh
    /// revision publication uses the sum of each namespace's
    /// `MAX(sequence)` so a namespace disappearing from the active scope cannot
    /// rewind the advertised generation after a CP restart, and so a write in
    /// one namespace still advances the stamp when another namespace already
    /// holds a higher auto-increment id (per-namespace sequence locks, issue
    /// #4130).
    async fn latest_global_change_sequence(&self) -> Result<u64, anyhow::Error>;

    /// Load only resources changed after `after_sequence`.
    async fn load_incremental_config(
        &self,
        namespace: &str,
        after_sequence: u64,
    ) -> Result<IncrementalResult, anyhow::Error>;

    // -----------------------------------------------------------------------
    // Proxy CRUD
    //
    // ID-only reads/deletes/updates are namespace-predicated at the query
    // level (issue #2122 DB-M1): the tenant boundary is enforced by the
    // WHERE clause / filter document itself, not by a post-read comparison
    // in the caller. `update_*` returns `Ok(false)` when no row/document
    // matched `(namespace, id)` (issue #2122 DB-M4) so a PUT racing a
    // concurrent delete surfaces as not-found instead of a phantom success;
    // implementations must not emit a config-change record in that case.
    // -----------------------------------------------------------------------

    async fn create_proxy(&self, proxy: &Proxy) -> Result<(), anyhow::Error>;
    async fn update_proxy(&self, proxy: &Proxy) -> Result<bool, anyhow::Error>;
    async fn delete_proxy(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error> {
        self.delete_proxy_with_orphan_cleanup(namespace, id, true)
            .await
    }
    /// Delete a proxy. When `cleanup_orphaned_upstream` is `true` (the
    /// default, matching [`Self::delete_proxy`]), a last-referenced
    /// hand-owned upstream is orphan-cleaned. Spec-owned upstreams and
    /// still-referenced upstreams are never cleaned regardless of the flag.
    async fn delete_proxy_with_orphan_cleanup(
        &self,
        namespace: &str,
        id: &str,
        cleanup_orphaned_upstream: bool,
    ) -> Result<bool, anyhow::Error>;
    async fn get_proxy(&self, namespace: &str, id: &str) -> Result<Option<Proxy>, anyhow::Error>;
    /// Load an existing proxy for write prechecks/audit without rejecting
    /// repairable proxy-plugin reference corruption. Backends that store
    /// associations inline can use the normal read path.
    async fn get_proxy_for_write(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<Proxy>, anyhow::Error> {
        self.get_proxy(namespace, id).await
    }
    /// Check whether a proxy with the given ID exists in `namespace`.
    /// Returns `true` only when the row is in the requested namespace, so
    /// admin-side reference checks cannot be satisfied by a row that lives
    /// in a different namespace.
    async fn check_proxy_exists(
        &self,
        proxy_id: &str,
        namespace: &str,
    ) -> Result<bool, anyhow::Error>;
    /// Return a stable, backend-paginated proxy page and the namespace total.
    /// Callers must pass a positive bounded `limit` and an `offset` in
    /// `0..=i64::MAX`; admin callers satisfy this through validated pagination.
    async fn list_proxies_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Proxy>, anyhow::Error>;

    // -----------------------------------------------------------------------
    // Consumer CRUD
    // -----------------------------------------------------------------------

    async fn create_consumer(&self, consumer: &Consumer) -> Result<(), anyhow::Error>;
    /// `mode` lets a multi-step credential or restore operation borrow the
    /// namespace guard it acquired before its authoritative read.
    async fn update_consumer(
        &self,
        consumer: &Consumer,
        mode: &BatchConfigWriteMode,
    ) -> Result<bool, anyhow::Error>;
    async fn delete_consumer(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error>;
    async fn get_consumer(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<Consumer>, anyhow::Error>;
    /// Return a stable, backend-paginated consumer page and the namespace total.
    /// Callers must pass a positive bounded `limit` and an `offset` in
    /// `0..=i64::MAX`; admin callers satisfy this through validated pagination.
    async fn list_consumers_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Consumer>, anyhow::Error>;

    // -----------------------------------------------------------------------
    // Plugin config CRUD
    // -----------------------------------------------------------------------

    async fn create_plugin_config(&self, pc: &PluginConfig) -> Result<(), anyhow::Error>;
    async fn update_plugin_config(&self, pc: &PluginConfig) -> Result<bool, anyhow::Error>;
    async fn delete_plugin_config(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error>;
    /// Request-facing writes recheck associations before mutating stored state.
    /// The plain methods remain available to whole-graph writers and recovery.
    async fn update_plugin_config_expected(
        &self,
        pc: &PluginConfig,
        expected: &BTreeSet<String>,
    ) -> Result<bool, anyhow::Error>;
    async fn delete_plugin_config_expected(
        &self,
        namespace: &str,
        id: &str,
        expected: &BTreeSet<String>,
    ) -> Result<bool, anyhow::Error>;
    /// Primary association-only read, independent of plugin-config decoding.
    async fn list_plugin_config_referencing_proxy_ids(
        &self,
        namespace: &str,
        plugin_id: &str,
    ) -> Result<BTreeSet<String>, anyhow::Error>;
    /// Primary id-only read of plugin configs scoped to one proxy
    /// (`proxy_id` equals `proxy_id`), for compensation-safety checks that
    /// must not trust a lagging read replica.
    async fn list_proxy_scoped_plugin_config_ids(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<BTreeSet<String>, anyhow::Error>;

    async fn get_plugin_config(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<PluginConfig>, anyhow::Error>;
    /// Read the plugin configs in `ids` that exist in `namespace`, with the
    /// same authoritative source and decoding as [`Self::get_plugin_config`]
    /// but in bounded batches instead of one read per id. Ids with no row are
    /// absent from the result, and the result order is unspecified.
    async fn get_plugin_configs_by_ids(
        &self,
        namespace: &str,
        ids: &[String],
    ) -> Result<Vec<PluginConfig>, anyhow::Error>;
    /// Return a stable, backend-paginated plugin-config page and namespace
    /// total, optionally narrowed to a single `proxy_id`. Callers must pass a
    /// positive bounded `limit` and an `offset` in `0..=i64::MAX`; admin
    /// callers satisfy this through validated pagination.
    async fn list_plugin_configs_paginated(
        &self,
        namespace: &str,
        proxy_id: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<PluginConfig>, anyhow::Error>;

    // -----------------------------------------------------------------------
    // Upstream CRUD
    // -----------------------------------------------------------------------

    async fn create_upstream(&self, upstream: &Upstream) -> Result<(), anyhow::Error>;
    async fn update_upstream(&self, upstream: &Upstream) -> Result<bool, anyhow::Error>;
    async fn delete_upstream(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error>;
    async fn get_upstream(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<Upstream>, anyhow::Error>;
    /// Read the upstreams in `ids` that exist in `namespace`, with the same
    /// authoritative source and decoding as [`Self::get_upstream`] but in
    /// bounded batches. Ids with no row are absent from the result, and the
    /// result order is unspecified.
    async fn get_upstreams_by_ids(
        &self,
        namespace: &str,
        ids: &[String],
    ) -> Result<Vec<Upstream>, anyhow::Error>;
    /// The proxies of `namespace` that name `upstream_id` together with a
    /// subset, ordered by proxy id. The upstream need not exist.
    ///
    /// The database looks the proxies up by `upstream_id`, so the cost follows
    /// the number of proxies that name the upstream, with or without a subset,
    /// and not the size of the namespace. Only the id and subset of a match are
    /// read, so another proxy that cannot be decoded does not fail the query. It
    /// guards a write, so it reads the authoritative primary.
    async fn list_proxy_subset_references(
        &self,
        namespace: &str,
        upstream_id: &str,
    ) -> Result<Vec<ProxySubsetReference>, anyhow::Error>;
    async fn cleanup_orphaned_upstream(
        &self,
        namespace: &str,
        upstream_id: &str,
    ) -> Result<(), anyhow::Error>;
    /// Return a stable, backend-paginated upstream page and the namespace total.
    /// Callers must pass a positive bounded `limit` and an `offset` in
    /// `0..=i64::MAX`; admin callers satisfy this through validated pagination.
    async fn list_upstreams_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Upstream>, anyhow::Error>;

    // -----------------------------------------------------------------------
    // Filtered admin lists (`q`, `ids`) and collection revisions
    // -----------------------------------------------------------------------

    /// [`Self::list_proxies_paginated`] narrowed by `filter` inside the
    /// backend query, so `total` counts the matches. The matching rule is
    /// [`crate::config::list_query`]'s, identical on every backend.
    async fn list_proxies_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Proxy>, anyhow::Error>;
    /// Consumer counterpart of [`Self::list_proxies_filtered`].
    async fn list_consumers_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Consumer>, anyhow::Error>;
    /// Upstream counterpart of [`Self::list_proxies_filtered`].
    async fn list_upstreams_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<Upstream>, anyhow::Error>;
    /// Plugin-config counterpart of [`Self::list_proxies_filtered`], also
    /// optionally narrowed to one `proxy_id`.
    async fn list_plugin_configs_filtered(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        proxy_id: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<PluginConfig>, anyhow::Error>;
    /// Every plugin config in `namespace` that can apply to a proxy whose
    /// association list is `attached_ids`: all `global` configs plus the
    /// configs named in `attached_ids` (any scope). Unordered and unpaginated;
    /// the caller applies the plugin cache's scope rule
    /// (`plugin_cache::plugin_configs_applied_to_proxy`) to this candidate set.
    async fn list_plugin_config_candidates_for_proxy(
        &self,
        namespace: &str,
        attached_ids: &[String],
    ) -> Result<Vec<PluginConfig>, anyhow::Error>;
    /// Revision of the `resource_types` collections in `namespace`, derived
    /// from the durable `config_changes` log (see
    /// [`crate::config::list_query::collection_revision_from_sequences`]).
    /// Read from the same source the admin list reads use.
    async fn config_collection_revision(
        &self,
        namespace: &str,
        resource_types: &[&str],
    ) -> Result<u64, anyhow::Error>;

    /// Read a filtered page of proxies bracketed by `config_collection_revision`
    /// on one consistent read source.
    async fn list_proxies_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<RevisionedListRead<PaginatedResult<Proxy>>, anyhow::Error> {
        let resource_types = [list_query::PROXY_RESOURCE_TYPE];
        for _ in 0..LIST_REVISION_READ_ATTEMPTS {
            let before = self
                .config_collection_revision(namespace, &resource_types)
                .await?;
            if let Some(expected) = if_revision
                && expected != store_revision_token(before)
            {
                return Ok(RevisionedListRead::Mismatch { current: before });
            }
            let value = self
                .list_proxies_filtered(namespace, filter, limit, offset)
                .await?;
            let after = self
                .config_collection_revision(namespace, &resource_types)
                .await?;
            if before == after {
                return Ok(RevisionedListRead::Read {
                    value,
                    revision: before,
                });
            }
        }
        Ok(RevisionedListRead::Unstable)
    }

    /// Consumer counterpart of [`Self::list_proxies_revisioned`].
    async fn list_consumers_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<RevisionedListRead<PaginatedResult<Consumer>>, anyhow::Error> {
        let resource_types = [list_query::CONSUMER_RESOURCE_TYPE];
        for _ in 0..LIST_REVISION_READ_ATTEMPTS {
            let before = self
                .config_collection_revision(namespace, &resource_types)
                .await?;
            if let Some(expected) = if_revision
                && expected != store_revision_token(before)
            {
                return Ok(RevisionedListRead::Mismatch { current: before });
            }
            let value = self
                .list_consumers_filtered(namespace, filter, limit, offset)
                .await?;
            let after = self
                .config_collection_revision(namespace, &resource_types)
                .await?;
            if before == after {
                return Ok(RevisionedListRead::Read {
                    value,
                    revision: before,
                });
            }
        }
        Ok(RevisionedListRead::Unstable)
    }

    /// Upstream counterpart of [`Self::list_proxies_revisioned`].
    async fn list_upstreams_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<RevisionedListRead<PaginatedResult<Upstream>>, anyhow::Error> {
        let resource_types = [list_query::UPSTREAM_RESOURCE_TYPE];
        for _ in 0..LIST_REVISION_READ_ATTEMPTS {
            let before = self
                .config_collection_revision(namespace, &resource_types)
                .await?;
            if let Some(expected) = if_revision
                && expected != store_revision_token(before)
            {
                return Ok(RevisionedListRead::Mismatch { current: before });
            }
            let value = self
                .list_upstreams_filtered(namespace, filter, limit, offset)
                .await?;
            let after = self
                .config_collection_revision(namespace, &resource_types)
                .await?;
            if before == after {
                return Ok(RevisionedListRead::Read {
                    value,
                    revision: before,
                });
            }
        }
        Ok(RevisionedListRead::Unstable)
    }

    /// Plugin-config counterpart of [`Self::list_proxies_revisioned`].
    async fn list_plugin_configs_revisioned(
        &self,
        namespace: &str,
        filter: &ResourceListFilter,
        proxy_id: Option<&str>,
        limit: i64,
        offset: i64,
        if_revision: Option<&str>,
    ) -> Result<RevisionedListRead<PaginatedResult<PluginConfig>>, anyhow::Error> {
        let resource_types = [list_query::PLUGIN_CONFIG_RESOURCE_TYPE];
        for _ in 0..LIST_REVISION_READ_ATTEMPTS {
            let before = self
                .config_collection_revision(namespace, &resource_types)
                .await?;
            if let Some(expected) = if_revision
                && expected != store_revision_token(before)
            {
                return Ok(RevisionedListRead::Mismatch { current: before });
            }
            let value = self
                .list_plugin_configs_filtered(namespace, filter, proxy_id, limit, offset)
                .await?;
            let after = self
                .config_collection_revision(namespace, &resource_types)
                .await?;
            if before == after {
                return Ok(RevisionedListRead::Read {
                    value,
                    revision: before,
                });
            }
        }
        Ok(RevisionedListRead::Unstable)
    }

    /// Read a proxy and its candidate plugin configs bracketed by the combined
    /// `(plugin_config, proxy)` revision on one consistent read source.
    async fn list_plugin_configs_applied_to_proxy_revisioned(
        &self,
        namespace: &str,
        proxy_id: &str,
        if_revision: Option<&str>,
    ) -> Result<RevisionedListRead<Option<(Proxy, Vec<PluginConfig>)>>, anyhow::Error> {
        let resource_types = [
            list_query::PLUGIN_CONFIG_RESOURCE_TYPE,
            list_query::PROXY_RESOURCE_TYPE,
        ];
        for _ in 0..LIST_REVISION_READ_ATTEMPTS {
            let before = self
                .config_collection_revision(namespace, &resource_types)
                .await?;
            if let Some(expected) = if_revision
                && expected != store_revision_token(before)
            {
                return Ok(RevisionedListRead::Mismatch { current: before });
            }
            let value = match self.get_proxy(namespace, proxy_id).await? {
                Some(proxy) => {
                    let attached: Vec<String> = proxy
                        .plugins
                        .iter()
                        .map(|association| association.plugin_config_id.clone())
                        .collect();
                    let candidates = self
                        .list_plugin_config_candidates_for_proxy(namespace, &attached)
                        .await?;
                    Some((proxy, candidates))
                }
                None => None,
            };
            let after = self
                .config_collection_revision(namespace, &resource_types)
                .await?;
            if before == after {
                return Ok(RevisionedListRead::Read {
                    value,
                    revision: before,
                });
            }
        }
        Ok(RevisionedListRead::Unstable)
    }

    // -----------------------------------------------------------------------
    // Validation queries
    // -----------------------------------------------------------------------

    /// Whether any of `values` is already stored in `namespace`, read in
    /// bounded batches with the comparison of the point check `kind` names.
    /// `false` means that check would accept every value.
    async fn any_value_stored(
        &self,
        namespace: &str,
        kind: UniqueValue,
        values: &[String],
    ) -> Result<bool, anyhow::Error>;

    /// The buckets of the stored HTTP-family routes that
    /// [`Self::check_listen_path_unique`] would compare with a candidate in
    /// one of `keys`, read in bounded batches. The result can hold buckets
    /// that are not in `keys`. A stored port or path that is not an exact
    /// [`RouteKey`] is an error.
    async fn stored_route_keys(
        &self,
        namespace: &str,
        keys: &[RouteKey],
    ) -> Result<HashSet<RouteKey>, anyhow::Error>;

    /// Returns `true` when the `(listen_port, listen_path, hosts)` combination
    /// does not conflict with any existing proxy in `namespace`.
    ///
    /// Conflict semantics (matching `GatewayConfig::validate_unique_listen_paths`):
    /// - Distinct `listen_port` values (and `None` vs `Some(port)`) do not
    ///   conflict.
    /// - `Some(path) + non-empty hosts` — conflict with any existing proxy with
    ///   the same `(listen_port, listen_path)` AND overlapping hosts (empty
    ///   hosts on the existing row counts as catch-all and overlaps with
    ///   everything).
    /// - `Some(path) + empty hosts` — conflict with any existing proxy with the
    ///   same `(listen_port, listen_path)` regardless of hosts.
    /// - `None + non-empty hosts` (host-only proxy) — conflict with any
    ///   existing proxy that has the same `listen_port` and `listen_path IS NULL`
    ///   AND overlapping hosts.
    /// - `None + empty hosts` — rejected upstream of this call in
    ///   `validate_fields_inner`. Defensive implementations should return an
    ///   error or `Ok(false)` here.
    async fn check_listen_path_unique(
        &self,
        namespace: &str,
        listen_port: Option<u16>,
        listen_path: Option<&str>,
        hosts: &[String],
        exclude_proxy_id: Option<&str>,
    ) -> Result<bool, anyhow::Error>;

    async fn check_proxy_name_unique(
        &self,
        namespace: &str,
        name: &str,
        exclude_proxy_id: Option<&str>,
    ) -> Result<bool, anyhow::Error>;

    async fn check_upstream_name_unique(
        &self,
        namespace: &str,
        name: &str,
        exclude_upstream_id: Option<&str>,
    ) -> Result<bool, anyhow::Error>;

    async fn check_consumer_identity_unique(
        &self,
        namespace: &str,
        consumer_id: &str,
        username: &str,
        custom_id: Option<&str>,
        exclude_consumer_id: Option<&str>,
    ) -> Result<Option<String>, anyhow::Error>;

    async fn check_keyauth_key_unique(
        &self,
        namespace: &str,
        key: &str,
        exclude_consumer_id: Option<&str>,
    ) -> Result<bool, anyhow::Error>;

    async fn check_mtls_identity_unique(
        &self,
        namespace: &str,
        identity: &str,
        exclude_consumer_id: Option<&str>,
    ) -> Result<bool, anyhow::Error>;

    /// Check whether an upstream with the given ID exists in `namespace`.
    /// Returns `true` only when the row is in the requested namespace, so a
    /// proxy in namespace A cannot reference an upstream that actually lives
    /// in namespace B (which would silently 502 at runtime).
    async fn check_upstream_exists(
        &self,
        upstream_id: &str,
        namespace: &str,
    ) -> Result<bool, anyhow::Error>;

    /// Validate that a proxy's plugin association list references existing
    /// plugin configs. Plugin configs are looked up only within `namespace`
    /// — references to plugin_configs in other namespaces are rejected as
    /// non-existent so cross-namespace pollution is impossible.
    async fn validate_proxy_plugin_associations(
        &self,
        proxy_id: &str,
        namespace: &str,
        plugins: &[crate::config::types::PluginAssociation],
    ) -> Result<Vec<String>, anyhow::Error>;

    // -----------------------------------------------------------------------
    // Batch operations
    // -----------------------------------------------------------------------

    /// Whether this backend deployment can persist a whole batch graph
    /// all-or-nothing right now.
    ///
    /// Callers must consult this **before** mutating anything so a deployment
    /// that cannot provide the guarantee is refused rather than silently
    /// applying a partial graph. Implementations that always support it keep
    /// the default. Backends whose capability depends on live topology
    /// (MongoDB replica set vs standalone) must re-check inside
    /// [`DatabaseBackend::batch_create_config_graph_atomically`] so a reconnect
    /// between the two cannot open a partial-commit window.
    fn ensure_atomic_batch_supported(&self) -> Result<(), AtomicBatchUnsupported> {
        Ok(())
    }

    /// Persist an entire validated batch graph in one transaction.
    ///
    /// Every dependency phase — consumers, upstreams, proxies, plugin configs,
    /// proxy↔plugin associations — and every bounded chunk inside a phase share
    /// one transaction and one commit. A failure anywhere, including a failure
    /// after a chunk boundary, leaves nothing from the request durable, so a
    /// retry of the identical payload is idempotent.
    ///
    /// The namespace config-admission lease in
    /// [`AtomicBatchGraph::admission_lease`] is re-verified inside that same
    /// transaction immediately before commit. A lapsed or stolen lease aborts
    /// the transaction ([`BatchAdmissionLeaseLost`]) instead of committing a
    /// graph another writer may have invalidated — there is no post-hoc
    /// compensation to fail.
    async fn batch_create_config_graph_atomically(
        &self,
        graph: &AtomicBatchGraph<'_>,
        mode: &BatchConfigWriteMode,
    ) -> Result<AtomicBatchCounts, anyhow::Error>;

    async fn batch_create_proxies_without_plugins(
        &self,
        proxies: &[Proxy],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error>;
    async fn batch_attach_proxy_plugins(
        &self,
        proxies: &[Proxy],
        mode: &BatchConfigWriteMode,
    ) -> Result<(), anyhow::Error>;
    async fn batch_create_consumers(
        &self,
        consumers: &[Consumer],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error>;
    async fn batch_create_plugin_configs(
        &self,
        configs: &[PluginConfig],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error>;
    async fn batch_create_upstreams(
        &self,
        upstreams: &[Upstream],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error>;
    /// Clear all resources in a namespace and report the mode that actually ran.
    ///
    /// SQL backends run the clear inside a single transaction, so a failure
    /// commits nothing and leaves the prior config fully intact. A replica-set
    /// MongoDB deployment likewise runs it in a transaction. Standalone MongoDB
    /// has no multi-document transactions, so it deletes collections one-by-one
    /// and a mid-clear failure can leave a partially-cleared namespace.
    ///
    /// Failures carry the same mode captured by the operation before it starts,
    /// so a MongoDB reconnect cannot make the caller classify the clear against
    /// a different topology than the one whose branch actually executed.
    async fn delete_all_resources(
        &self,
        namespace: &str,
        mode: &BatchConfigWriteMode,
    ) -> Result<DeleteMode, DeleteAllResourcesError>;

    /// Block namespace resource writers across a multi-step operation. The
    /// opaque owner must be supplied to guarded writes until release.
    async fn acquire_mtls_dns_admission_guard(
        &self,
        namespace: &str,
    ) -> Result<String, anyhow::Error>;

    /// Release only the guard owned by `guard_owner`. An owner mismatch must
    /// fail closed rather than unblocking another operation.
    async fn release_mtls_dns_admission_guard(
        &self,
        namespace: &str,
        guard_owner: &str,
    ) -> Result<(), anyhow::Error>;

    // -----------------------------------------------------------------------
    // Connection lifecycle (called from polling loops)
    // -----------------------------------------------------------------------

    /// Atomically replace the connection pool with a freshly connected one.
    ///
    /// The URL must be the effective URL produced by `EnvConfig`, including any
    /// database TLS parameters derived from `FERRUM_DB_TLS_MODE`.
    async fn reconnect(&self, db_url: &str) -> Result<(), anyhow::Error>;

    /// Atomically replace the admin-read replica pool with a freshly connected one.
    async fn reconnect_read_replica(&self, replica_url: &str) -> Result<(), anyhow::Error>;

    /// Admit a TLS reload. SQL stages both pools before publishing either;
    /// backends without SQL read replicas retain their normal reconnect path.
    ///
    /// The error names the stage that refused the candidate so the watcher can
    /// tell an operator which pool failed — the first question when only one of
    /// the two has rotated material.
    async fn reconnect_tls(
        &self,
        db_url: &str,
        replica_url: Option<&str>,
    ) -> Result<(), DbTlsReconnectError> {
        self.reconnect(db_url)
            .await
            .map_err(DbTlsReconnectError::primary)?;
        if let Some(replica_url) = replica_url {
            self.reconnect_read_replica(replica_url)
                .await
                .map_err(DbTlsReconnectError::read_replica)?;
        }
        Ok(())
    }

    /// Try to reconnect to any available database URL (primary first, then failover).
    async fn try_failover_reconnect(&self, primary_url: &str) -> Result<String, anyhow::Error>;

    /// Run schema migrations (SQL) or ensure indexes/collections exist (MongoDB).
    async fn run_migrations(&self) -> Result<(), anyhow::Error>;

    /// If the backend has pending migrations deferred from offline bootstrap,
    /// try to apply them now. Returns `Ok(true)` if migrations were run, or
    /// `Ok(false)` if nothing was pending (the normal case). `Err` means the
    /// database is still unreachable or the migration itself failed; the
    /// caller should leave the "pending" state unchanged.
    ///
    /// Call this anywhere an outcome-agnostic migration check is cheap: at
    /// startup after offline bootstrap, on each polling-loop success, and
    /// at the end of `reconnect()`. Implementations must be idempotent —
    /// concurrent calls should not run migrations twice.
    ///
    /// The default implementation is a no-op for backends that don't have
    /// an offline-bootstrap / lazy-pool concept (e.g., MongoDB).
    async fn maybe_apply_deferred_migrations(&self) -> Result<bool, anyhow::Error> {
        Ok(false)
    }

    /// Return the list of custom-plugin migrations that have not yet been
    /// applied to the database. Used at startup to warn operators when a
    /// gateway upgrade brings in new plugin schema changes that have not yet
    /// been applied.
    ///
    /// The default implementation returns an empty list — appropriate for
    /// backends that do not support SQL-based plugin migrations (e.g.,
    /// MongoDB; per the docs, `CustomPluginMigration` is SQL-only and
    /// MongoDB plugins create collections/indexes from their own background
    /// worker, never inside `create_plugin()`).
    async fn pending_plugin_migrations(
        &self,
        _plugin_migrations: &[(&str, Vec<crate::config::migrations::CustomPluginMigration>)],
    ) -> Result<Vec<crate::config::migrations::PendingPluginMigration>, anyhow::Error> {
        Ok(Vec::new())
    }

    /// Apply all pending custom-plugin migrations. Used by the opt-in
    /// `FERRUM_AUTO_APPLY_PLUGIN_MIGRATIONS=true` startup path so operators
    /// can ship a binary upgrade with bundled plugin schema changes without
    /// running a separate `FERRUM_MODE=migrate FERRUM_MIGRATE_ACTION=up`
    /// step.
    ///
    /// The default implementation is a no-op for backends that do not
    /// support SQL-based plugin migrations (e.g., MongoDB).
    async fn apply_plugin_migrations(
        &self,
        _plugin_migrations: &[(&str, Vec<crate::config::migrations::CustomPluginMigration>)],
    ) -> Result<Vec<crate::config::migrations::PluginMigrationRecord>, anyhow::Error> {
        Ok(Vec::new())
    }

    /// Return all distinct namespaces across all resource tables for admin reads.
    async fn list_namespaces(&self) -> Result<Vec<String>, anyhow::Error>;

    /// Return all distinct namespaces using the authoritative primary read path.
    ///
    /// Runtime config polling uses this when `FERRUM_CP_NAMESPACES=*` so namespace
    /// discovery cannot lag behind primary resource reads.
    async fn list_namespaces_authoritative(&self) -> Result<Vec<String>, anyhow::Error> {
        self.list_namespaces().await
    }

    /// Return a stable, backend-paginated namespace page and the total
    /// namespace count, ordered ascending by namespace name.
    /// Callers must pass a positive bounded `limit` and an `offset` in
    /// `0..=i64::MAX`; admin callers satisfy this through validated pagination.
    async fn list_namespaces_paginated(
        &self,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<String>, anyhow::Error>;

    /// Load one registry row. Returns `None` when the name is not in the
    /// registry. Callers that need derived-only names should also check
    /// [`Self::namespace_name_in_use`].
    async fn get_namespace(
        &self,
        name: &str,
    ) -> Result<Option<crate::config::namespace_registry::NamespaceRecord>, anyhow::Error> {
        let _ = name;
        Ok(None)
    }

    /// True when `name` exists in the registry or as a derived resource
    /// namespace (the five resource tables plus API specs).
    async fn namespace_name_in_use(&self, name: &str) -> Result<bool, anyhow::Error> {
        Ok(self
            .list_namespaces_authoritative()
            .await?
            .iter()
            .any(|existing| existing == name))
    }

    /// True when the tenant still has occupancy resources that block an
    /// unconfirmed DELETE (proxies, consumers, plugins, upstreams, trust
    /// bundles, API specs).
    async fn namespace_has_resources(&self, name: &str) -> Result<bool, anyhow::Error> {
        let counts = self.count_namespace_resources(name).await?;
        if !counts.is_empty() {
            return Ok(true);
        }
        Ok(self
            .get_namespace_gateway_trust_bundle(name)
            .await?
            .is_some())
    }

    /// The namespaces this process is configured to serve, sorted and
    /// de-duplicated.
    ///
    /// Applied once at startup through [`Self::set_protected_namespaces`] from
    /// the already-resolved `EnvConfig`, so no request-time code has to re-read
    /// the process environment (which would bypass the
    /// CLI > env > conf-file > default precedence `EnvConfig` already applied).
    ///
    /// Database mode contributes its resolved `FERRUM_NAMESPACE`. A control
    /// plane additionally contributes every explicitly configured
    /// `FERRUM_CP_NAMESPACES` entry, because `CpScope::Single`/`Set` keeps
    /// polling exactly those names forever: removing or renaming one would
    /// leave the CP polling a namespace that no longer exists, and every DP
    /// subscribed to it would converge to empty configuration until the process
    /// was restarted. `FERRUM_CP_NAMESPACES=*` is dynamic and contributes
    /// nothing beyond `FERRUM_NAMESPACE`.
    ///
    /// Every namespace here is protected from DELETE **and** from rename-away:
    /// a rename is semantically a removal of the old name. A description-only
    /// update remains allowed.
    fn protected_namespaces(&self) -> &[String] {
        crate::config::namespace_registry::default_protected_namespaces()
    }

    /// Apply the resolved protected namespace set after store construction, the
    /// same way [`Self::set_failover_allow_writes`] applies its env-derived
    /// setting. Implementations normalize through
    /// [`crate::config::namespace_registry::normalize_protected_namespaces`].
    fn set_protected_namespaces(&mut self, namespaces: &[String]) {
        let _ = namespaces;
    }

    /// True when `name` may not be deleted or renamed away.
    fn is_protected_namespace(&self, name: &str) -> bool {
        crate::config::namespace_registry::protected_namespaces_contains(
            self.protected_namespaces(),
            name,
        )
    }

    /// Whether this backend deployment can commit a namespace registry
    /// mutation all-or-nothing right now.
    ///
    /// Admin handlers must consult this before acquiring admission leases so
    /// an unsupported deployment is refused without touching even the guard
    /// documents. Backends whose capability depends on live topology must
    /// re-check inside [`DatabaseBackend::create_namespace`],
    /// [`DatabaseBackend::update_namespace`], and
    /// [`DatabaseBackend::delete_namespace`] so a reconnect between preflight
    /// and persistence cannot open a partial-commit window.
    fn ensure_namespace_registry_atomicity_supported(
        &self,
    ) -> Result<(), crate::config::namespace_registry::NamespaceRegistryAtomicityUnsupported> {
        Ok(())
    }

    /// Insert a registry row, all-or-nothing, re-verifying every `leases` entry
    /// inside the committing transaction.
    ///
    /// Returns [`crate::config::namespace_registry::NamespaceRegistryError::NameInUse`]
    /// when the name already exists in the registry or as a derived namespace —
    /// checked inside the transaction, not by an earlier handler query.
    async fn create_namespace(
        &self,
        record: &crate::config::namespace_registry::NamespaceRecord,
        leases: &[NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<(), anyhow::Error> {
        let _ = (record, leases);
        Err(anyhow::anyhow!(
            "namespace registry writes are not supported by this backend"
        ))
    }

    /// Update description and/or rename, all-or-nothing.
    ///
    /// A rename rewrites the registry row, every resource `namespace` column,
    /// every namespace-keyed ancillary row, and the polling change-log
    /// tombstones in ONE transaction, re-verifying the source, target, and
    /// global registry leases immediately before commit.
    async fn update_namespace(
        &self,
        current_name: &str,
        new_name: &str,
        description: Option<Option<String>>,
        leases: &[NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<crate::config::namespace_registry::NamespaceRecord, anyhow::Error> {
        let _ = (current_name, new_name, description, leases);
        Err(anyhow::anyhow!(
            "namespace registry writes are not supported by this backend"
        ))
    }

    /// Delete a namespace, all-or-nothing.
    ///
    /// Occupancy, process-default protection, and the last remaining
    /// **registry row** are all evaluated INSIDE the committing transaction — a
    /// handler precheck can only improve the error message, never be the
    /// authority. When `cascade` is false and resources remain, returns
    /// [`crate::config::namespace_registry::NamespaceRegistryError::NotEmpty`]
    /// with nothing deleted.
    async fn delete_namespace(
        &self,
        name: &str,
        cascade: bool,
        leases: &[NamespaceAdmissionLeaseHold<'_>],
    ) -> Result<bool, anyhow::Error> {
        let _ = (name, cascade, leases);
        Err(anyhow::anyhow!(
            "namespace registry writes are not supported by this backend"
        ))
    }

    // -----------------------------------------------------------------------
    // ApiSpec CRUD (admin-only — NEVER call from polling loops, gRPC
    // distribution, or GatewayConfig loading. Hot-path isolation is critical.)
    // -----------------------------------------------------------------------

    /// Atomically insert the api_spec row plus all bundle resources.
    ///
    /// Insertion order: upstream (optional) → proxy → plugin_configs → api_spec.
    /// All four resource kinds are tagged with `api_spec_id = spec.id`.
    ///
    /// Returns `Err` if any unique constraint is violated (e.g. duplicate proxy
    /// id or duplicate `(namespace, proxy_id)` on api_specs). Wave 3 handlers
    /// map constraint violations to HTTP 409.
    async fn submit_api_spec_bundle(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &ApiSpec,
    ) -> Result<(), anyhow::Error>;

    /// Atomically restore a deleted API spec together with upstreams and
    /// non-spec-owned plugins affected by the proxy delete cascade. A
    /// hand-owned additional upstream that remained live through the delete
    /// is preserved rather than inserted again.
    ///
    /// SQL backends and replica-set MongoDB implement this transactionally for
    /// database and control-plane modes. A backend/topology without a
    /// multi-document transaction must return an error before its first write;
    /// data-plane and file modes have no writable database path. Recovery-time
    /// plugin construction must use `validation_http_client`, which is the same
    /// configured egress-policy and real-IP client used by admin admission.
    async fn restore_api_spec_bundle(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &ApiSpec,
        additional_upstreams: &[Upstream],
        additional_plugins: &[PluginConfig],
        validation_http_client: &PluginHttpClient,
    ) -> Result<(), anyhow::Error>;

    /// Atomically replace an existing api spec identified by `spec.id`.
    ///
    /// Deletes the spec-owned resources (those whose `api_spec_id = spec.id`),
    /// then inserts the new bundle in their place, and updates the api_spec row.
    /// Resources not owned by the spec (e.g. hand-added plugins whose
    /// `api_spec_id` is NULL) are left untouched.
    async fn replace_api_spec_bundle(
        &self,
        bundle: &crate::admin::api_specs::ExtractedBundle,
        spec: &ApiSpec,
    ) -> Result<(), anyhow::Error>;

    /// Fetch a single ApiSpec by namespace + id.
    async fn get_api_spec(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<ApiSpec>, anyhow::Error>;

    /// Fetch a single ApiSpec by namespace + id for write-side admission (`PUT` /
    /// `DELETE`), validating any persisted `external_ref_snapshot` under
    /// `SPEC_WRITE_CODEC_SLOTS` so viewer `GET` bursts cannot starve writers.
    async fn get_api_spec_for_write(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<ApiSpec>, anyhow::Error>;

    /// Fetch the ApiSpec that owns a given proxy (by proxy_id), if any.
    async fn get_api_spec_by_proxy(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<Option<ApiSpec>, anyhow::Error>;

    /// Fetch an ApiSpec for content retrieval (`GET /api-specs/{id}`),
    /// omitting `external_ref_snapshot` so read paths (including `304`) never
    /// transfer, decompress, or hash the snapshot blob or re-acquire
    /// `SPEC_READ_CODEC_SLOTS` while the handler already holds a read permit.
    async fn get_api_spec_content(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<ApiSpec>, anyhow::Error>;

    /// Fetch an ApiSpec by proxy for content retrieval
    /// (`GET /api-specs/by-proxy/{proxy_id}`), omitting `external_ref_snapshot`.
    async fn get_api_spec_content_by_proxy(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<Option<ApiSpec>, anyhow::Error>;

    /// Fetch only `(spec_format, content_hash, uncompressed_size)` for a
    /// conditional GET (`If-None-Match`) or partial-budget preflight so `304`
    /// hits and doomed `503` reads bypass `SPEC_READ_CODEC_SLOTS` and never
    /// transfer `spec_content` or `external_ref_snapshot`.
    async fn get_api_spec_conditional_meta(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<ApiSpecConditionalMeta>, anyhow::Error> {
        Ok(self
            .get_api_spec_content(namespace, id)
            .await?
            .map(|spec| ApiSpecConditionalMeta {
                spec_format: spec.spec_format,
                content_hash: spec.content_hash,
                uncompressed_size: spec.uncompressed_size,
            }))
    }

    /// Fetch only `(spec_format, content_hash, uncompressed_size)` by proxy_id
    /// for conditional GET (`If-None-Match`) or partial-budget preflight.
    async fn get_api_spec_conditional_meta_by_proxy(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Result<Option<ApiSpecConditionalMeta>, anyhow::Error> {
        Ok(self
            .get_api_spec_content_by_proxy(namespace, proxy_id)
            .await?
            .map(|spec| ApiSpecConditionalMeta {
                spec_format: spec.spec_format,
                content_hash: spec.content_hash,
                uncompressed_size: spec.uncompressed_size,
            }))
    }

    /// List ApiSpecs in a namespace, with filtering, sorting, and pagination.
    ///
    /// This is a summary path: implementations must not hydrate the
    /// `spec_content` blob for each row. Returned items carry empty
    /// `spec_content`; callers that need the original document must use
    /// `get_api_spec` or `get_api_spec_by_proxy`.
    ///
    /// Default sort is `updated_at DESC` (most recent first).
    /// `filter.limit` and `filter.offset` drive pagination.
    /// The returned [`PaginatedResult`] includes a `total` count of all matching
    /// rows (ignoring limit/offset) so callers can build "showing X of Y" UI.
    async fn list_api_specs(
        &self,
        namespace: &str,
        filter: &ApiSpecListFilter,
    ) -> Result<PaginatedResult<ApiSpec>, anyhow::Error>;

    /// Count ApiSpecs in a namespace using the authoritative primary read path.
    ///
    /// This count-only operation must not fetch or deserialize item metadata.
    async fn count_api_specs(&self, namespace: &str) -> Result<u64, anyhow::Error>;

    /// Load every ApiSpec in a namespace **including** gzip `spec_content`.
    ///
    /// Authoritative primary-only path used by backup export and restore
    /// recovery snapshots. Must never be called from polling loops, gRPC
    /// distribution, or `GatewayConfig` loading.
    async fn list_api_specs_with_content(
        &self,
        namespace: &str,
    ) -> Result<Vec<ApiSpec>, anyhow::Error>;

    /// Insert API-spec rows after config resources have already been restored.
    ///
    /// Does not create proxies/upstreams/plugins (those come from the restore
    /// payload). Callers must import specs after proxies exist so the SQL FK /
    /// ownership relationship holds, then call
    /// [`Self::apply_api_spec_ownership_from_resources`] to stamp `api_spec_id`
    /// tags that ordinary batch inserts intentionally omit.
    async fn batch_insert_api_specs(
        &self,
        specs: &[ApiSpec],
        mode: &BatchConfigWriteMode,
    ) -> Result<usize, anyhow::Error>;

    /// Stamp `api_spec_id` ownership tags onto already-inserted restore
    /// resources. Ordinary batch inserts omit the column so direct admin/batch
    /// writes cannot forge ownership; restore reapplies tags from the backup.
    async fn apply_api_spec_ownership_from_resources(
        &self,
        proxies: &[Proxy],
        upstreams: &[Upstream],
        plugin_configs: &[PluginConfig],
        mode: &BatchConfigWriteMode,
    ) -> Result<(), anyhow::Error>;

    /// Delete an ApiSpec and all resources it owns.
    ///
    /// Deletion order: spec-owned plugin_configs and upstreams (manual cleanup
    /// because the `api_spec_id` back-links are not FK-enforced), then the
    /// proxy (whose FK cascade also removes the api_specs row). Returns `true`
    /// if a spec was found and deleted.
    async fn delete_api_spec(&self, namespace: &str, id: &str) -> Result<bool, anyhow::Error>;

    /// List the plugin configs owned by a specific api spec (tagged with
    /// `api_spec_id = spec_id`).
    ///
    /// Used by the PUT handler to resolve existing spec-owned plugin IDs so
    /// re-submitted specs with empty plugin IDs can reuse them rather than
    /// minting fresh UUIDs every time.
    ///
    /// Admin-only. NEVER call from polling loops, gRPC distribution, or
    /// GatewayConfig loading.
    async fn list_spec_owned_plugin_configs(
        &self,
        namespace: &str,
        spec_id: &str,
    ) -> Result<Vec<crate::config::types::PluginConfig>, anyhow::Error>;

    /// List upstreams owned by a specific api spec (tagged with
    /// `api_spec_id = spec_id`).
    ///
    /// Used by the PUT handler to resolve the existing spec-owned upstream
    /// independently from the mutable proxy.upstream_id pointer, which regular
    /// admin CRUD can change.
    ///
    /// Admin-only. NEVER call from polling loops, gRPC distribution, or
    /// GatewayConfig loading.
    async fn list_spec_owned_upstreams(
        &self,
        namespace: &str,
        spec_id: &str,
    ) -> Result<Vec<crate::config::types::Upstream>, anyhow::Error>;

    // -----------------------------------------------------------------------
    // Gateway trust bundles (issue #3727).
    //
    // The authoritative namespace-keyed gateway/mesh trust resource. Every
    // method below is namespace-predicated at the query level — the namespace
    // is in the SQL `WHERE` clause / Mongo filter document, never applied after
    // the read — so a caller holding the wrong namespace cannot observe another
    // tenant's roots even through an error or an empty result.
    //
    // All reads are authoritative-primary: trust state feeds runtime config
    // polling and CP publication, so a read replica must never serve it.
    // -----------------------------------------------------------------------

    /// Fetch the trust-bundle record addressed by `(namespace, id)`.
    async fn get_gateway_trust_bundle(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<Option<GatewayTrustBundleRecord>, anyhow::Error>;

    /// Fetch the namespace's singleton trust-bundle record regardless of its
    /// id. This is the projection path used by full loads and CP publication.
    async fn get_namespace_gateway_trust_bundle(
        &self,
        namespace: &str,
    ) -> Result<Option<GatewayTrustBundleRecord>, anyhow::Error>;

    /// Whether a trust document mutation and its `config_changes` poll signal
    /// commit as ONE atomic unit on this backend's connected topology.
    ///
    /// `true` (the default, and the answer for every SQL backend) means a
    /// poller that consumed a change sequence could already read the mutation
    /// that sequence describes, so the signal alone is a complete visibility
    /// proof and the poll path performs no extra work.
    ///
    /// A backend that cannot make that guarantee — standalone MongoDB, which
    /// has no multi-document transaction — MUST return `false`. No ordering of
    /// the two writes repairs it: signal-first loses to a live poller that
    /// consumes the signal, completes a full reload against the old document,
    /// and advances its cursor before the document commits; document-first
    /// loses to a crash before the signal. Returning `false` enables the
    /// authoritative reader-side drift check
    /// ([`crate::config::gateway_trust::detect_gateway_trust_drift`]), which
    /// depends on neither ordering nor process survival.
    fn gateway_trust_writes_are_atomic_with_change_log(&self) -> bool {
        true
    }

    /// Material-free identity of the namespace's stored trust document, read
    /// from the authoritative primary.
    ///
    /// This is the cold-path drift-detection read. Implementations SHOULD
    /// project only the identity fields so trust material never crosses the
    /// store boundary for a visibility check; the default derives it from the
    /// full record, which is correct but reads more than it needs and is only
    /// ever exercised by backends that report atomic trust writes.
    async fn gateway_trust_bundle_identity(
        &self,
        namespace: &str,
    ) -> Result<Option<GatewayTrustBundleIdentity>, anyhow::Error> {
        Ok(self
            .get_namespace_gateway_trust_bundle(namespace)
            .await?
            .as_ref()
            .map(GatewayTrustBundleIdentity::of))
    }

    /// Page the namespace's trust-bundle records (0 or 1 items — the resource
    /// is a singleton, but the paginated shape keeps the admin surface uniform
    /// with every other resource list).
    async fn list_gateway_trust_bundles_paginated(
        &self,
        namespace: &str,
        limit: i64,
        offset: i64,
    ) -> Result<PaginatedResult<GatewayTrustBundleRecord>, anyhow::Error>;

    /// Insert a new record and its config-change row in one transaction.
    ///
    /// A namespace that already holds a record must fail — the store's
    /// namespace primary key is the cross-process backstop for the singleton
    /// rule, so a concurrent create surfaces as a unique-constraint conflict
    /// rather than silently replacing another writer's roots.
    ///
    /// `record.revision` is IGNORED. The implementation must stamp a revision
    /// taken from the backend's durable monotonic change sequence, which every
    /// trust mutation (including a delete) advances. Starting each incarnation
    /// at 1 — or honouring a caller-supplied value — would let a client that
    /// read the pre-delete record win a compare-and-set against the record that
    /// replaced it.
    async fn create_gateway_trust_bundle(
        &self,
        record: &GatewayTrustBundleRecord,
    ) -> Result<(), anyhow::Error>;

    /// Replace an existing record and its config-change row in one transaction,
    /// advancing `revision` to the next value the backend's durable change
    /// sequence yields (not `current + 1`, which would restart per incarnation).
    ///
    /// `expected_revision` is the optimistic-concurrency guard: `Some(n)`
    /// requires the stored revision to still be `n`, and a mismatch returns
    /// [`GatewayTrustBundleRevisionConflict`] without writing. `None` skips the
    /// check (used by restore/import, which is already serialized behind the
    /// namespace admission lease). Returns `Ok(false)` when no record matched
    /// `(namespace, id)` so a PUT racing a delete surfaces as not-found rather
    /// than a phantom success.
    ///
    /// Both outcomes must also hold when the race is lost at the compare-and-set
    /// itself rather than at the pre-read: an implementation whose atomic write
    /// matches zero rows must re-read authoritatively — outside the failed
    /// transaction, so no backend's snapshot isolation can serve the pre-race
    /// value back — and report the revision it actually observes, or `Ok(false)`
    /// when the record is gone. Echoing the pre-race revision would produce a
    /// conflict whose `current` equals `expected` and would claim existence for
    /// a record a concurrent revocation had already removed.
    async fn update_gateway_trust_bundle(
        &self,
        record: &GatewayTrustBundleRecord,
        expected_revision: Option<u64>,
    ) -> Result<bool, anyhow::Error>;

    /// Delete the record addressed by `(namespace, id)` and record the change.
    ///
    /// This is the explicit revocation path. It is distinguishable from "no
    /// change" downstream: the change-log row makes the next incremental poll
    /// observe a `delete`, which becomes a `Clear` on the ConfigSync side
    /// channel rather than an absent field.
    async fn delete_gateway_trust_bundle(
        &self,
        namespace: &str,
        id: &str,
    ) -> Result<bool, anyhow::Error>;

    // -----------------------------------------------------------------------
    // Admin audit log (admin-only — runtime config loading and proxy hot paths
    // must never read this table/collection).
    // -----------------------------------------------------------------------

    async fn insert_audit_event(
        &self,
        event: &crate::admin::audit::AuditEvent,
    ) -> Result<(), anyhow::Error>;

    async fn list_audit_events(
        &self,
        namespace: &str,
        filter: &crate::admin::audit::AuditListFilter,
    ) -> Result<PaginatedResult<crate::admin::audit::AuditEvent>, anyhow::Error>;

    /// Namespace-scoped, bounded audit retention prune. No-op when retention
    /// policy is unset. Must never delete rows belonging to another namespace.
    async fn prune_audit_events(&self, namespace: &str) -> Result<u64, anyhow::Error>;

    /// Periodic age-retention sweep: apply the `retention_days` half of the
    /// policy to every namespace that holds audit rows, including namespaces
    /// that no longer receive inserts (insert-path pruning never revisits
    /// them). Each namespace is pruned separately with the same bounded,
    /// chunked delete as [`Self::prune_audit_events`], so a larger backlog
    /// drains over successive sweeps. The row cap is not evaluated: an idle
    /// namespace cannot grow. No-op when age retention is unset.
    async fn prune_expired_audit_events(&self) -> Result<u64, anyhow::Error>;
}

/// The poll path holds `Arc<dyn DatabaseBackend>`, so the narrow drift surface
/// is implemented for exactly that trait object rather than as a blanket impl
/// over every backend. A blanket impl would make it impossible for an external
/// test crate to implement `GatewayTrustDriftSource` for its own deterministic
/// fake (coherence cannot rule out that the fake also implements
/// `DatabaseBackend`), and a fake that can interleave a consumed signal with a
/// later document commit is the only way to prove this detector.
#[async_trait]
impl crate::config::gateway_trust::GatewayTrustDriftSource for dyn DatabaseBackend {
    fn gateway_trust_writes_are_atomic_with_change_log(&self) -> bool {
        DatabaseBackend::gateway_trust_writes_are_atomic_with_change_log(self)
    }

    async fn gateway_trust_bundle_identity(
        &self,
        namespace: &str,
    ) -> Result<Option<GatewayTrustBundleIdentity>, anyhow::Error> {
        DatabaseBackend::gateway_trust_bundle_identity(self, namespace).await
    }
}

/// Extract resource IDs from a full config.
///
/// This is a pure function on `GatewayConfig`, independent of any backend.
pub fn extract_known_ids(
    config: &GatewayConfig,
) -> (
    HashSet<String>,
    HashSet<String>,
    HashSet<String>,
    HashSet<String>,
) {
    let proxy_ids: HashSet<String> = config.proxies.iter().map(|p| p.id.clone()).collect();
    let consumer_ids: HashSet<String> = config.consumers.iter().map(|c| c.id.clone()).collect();
    let plugin_config_ids: HashSet<String> = config
        .plugin_configs
        .iter()
        .map(|pc| pc.id.clone())
        .collect();
    let upstream_ids: HashSet<String> = config.upstreams.iter().map(|u| u.id.clone()).collect();
    (proxy_ids, consumer_ids, plugin_config_ids, upstream_ids)
}

/// Extract the hostname from a database URL, if it contains one.
///
/// Returns `None` for SQLite URLs (file-based, no network host) or
/// if the host portion is already an IP address literal.
pub fn extract_db_hostname(db_url: &str) -> Option<String> {
    let parsed = match url::Url::parse(db_url) {
        Ok(parsed) => parsed,
        Err(_) => return extract_mongodb_multi_host_hostname(db_url),
    };

    let scheme = parsed.scheme().to_lowercase();
    if scheme.contains("sqlite") {
        return None;
    }

    let host = parsed.host_str()?;

    // MongoDB seed lists without explicit ports (e.g.
    // `mongodb://user:pass@mongo1,mongo2/ferrum`) are accepted by `url` as a
    // single comma-joined host. Re-route through the multi-host extractor so
    // DNS rotation tracks the first seed host instead of an unresolvable
    // combined authority.
    if host.contains(',') {
        return extract_mongodb_multi_host_hostname(db_url);
    }

    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }

    Some(host.to_string())
}

/// Redact credentials from a database URL for safe logging.
pub fn redact_url(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(mut parsed) => {
            if parsed.password().is_some() && parsed.set_password(Some("***")).is_err() {
                return "<invalid-url>".to_string();
            }
            if !parsed.username().is_empty() && parsed.set_username("***").is_err() {
                return "<invalid-url>".to_string();
            }
            if let Some(query) = parsed.query() {
                // Redact via the shared option-aware scrubber rather than
                // `query_pairs()`, which only splits on `&` and would leak
                // credentials carried in MongoDB `;`-separated options or in
                // `authMechanismProperties` token lists.
                let redacted_query = redact_query_string(query);
                parsed.set_query(Some(&redacted_query));
            }
            parsed.to_string()
        }
        Err(_) => redact_mongodb_multi_host_url(url).unwrap_or_else(|| "<invalid-url>".to_string()),
    }
}

/// Redact configured database URLs if a driver error includes them verbatim.
pub fn redact_error_text(error: impl std::fmt::Display, urls: &[&str]) -> String {
    let mut text = error.to_string();
    for url in urls {
        text = text.replace(url, &redact_url(url));
    }
    text
}

fn extract_mongodb_multi_host_hostname(db_url: &str) -> Option<String> {
    let authority = mongodb_multi_host_authority(db_url)?;
    let hosts = strip_mongodb_userinfo(authority);
    let first_host = hosts.split(',').next()?.trim();
    if first_host.is_empty() {
        return None;
    }

    let host = if let Some(rest) = first_host.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        first_host.split(':').next().unwrap_or(first_host)
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }

    Some(host.to_string())
}

fn redact_mongodb_multi_host_url(raw_url: &str) -> Option<String> {
    let scheme_len = mongodb_multi_host_scheme_len(raw_url)?;
    let rest = &raw_url[scheme_len..];
    let authority_end = rest
        .find(|ch| ['/', '?', '#'].contains(&ch))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if !authority.contains(',') {
        return None;
    }

    let redacted_authority = if let Some(at) = authority.rfind('@') {
        format!("***@{}", &authority[at + 1..])
    } else {
        authority.to_string()
    };
    let suffix = redact_url_suffix_query(&rest[authority_end..]);
    Some(format!(
        "{}{}{}",
        &raw_url[..scheme_len],
        redacted_authority,
        suffix
    ))
}

fn mongodb_multi_host_authority(db_url: &str) -> Option<&str> {
    let scheme_len = mongodb_multi_host_scheme_len(db_url)?;
    let rest = &db_url[scheme_len..];
    let authority_end = rest
        .find(|ch| ['/', '?', '#'].contains(&ch))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    authority.contains(',').then_some(authority)
}

fn mongodb_multi_host_scheme_len(db_url: &str) -> Option<usize> {
    const MONGODB_SCHEME: &str = "mongodb://";
    db_url
        .get(..MONGODB_SCHEME.len())
        .filter(|scheme| scheme.eq_ignore_ascii_case(MONGODB_SCHEME))
        .map(str::len)
}

fn strip_mongodb_userinfo(authority: &str) -> &str {
    authority
        .rfind('@')
        .map(|at| &authority[at + 1..])
        .unwrap_or(authority)
}

fn redact_url_suffix_query(suffix: &str) -> String {
    let Some(query_start) = suffix.find('?') else {
        return suffix.to_string();
    };
    let (before_query, query_and_fragment) = suffix.split_at(query_start + 1);
    let (query, fragment) = match query_and_fragment.find('#') {
        Some(fragment_start) => query_and_fragment.split_at(fragment_start),
        None => (query_and_fragment, ""),
    };
    let redacted_query = redact_query_string(query);
    format!("{before_query}{redacted_query}{fragment}")
}

/// Redact credential-bearing values from a URL query string.
///
/// Splits on both `&` and `;`. MongoDB documents `;` as an accepted option
/// separator, and `url`'s `form_urlencoded` parser only splits on `&`, so a
/// `;`-joined option such as `replicaSet=rs0;password=secret` would otherwise be
/// treated as a single non-sensitive `replicaSet` value and leak the password.
/// Re-serialization normalizes the separator to `&`, which every driver accepts.
fn redact_query_string(query: &str) -> String {
    query
        .split(['&', ';'])
        .filter(|option| !option.is_empty())
        .map(redact_query_option)
        .collect::<Vec<_>>()
        .join("&")
}

/// Redact a single `name[=value]` query option according to its key.
fn redact_query_option(option: &str) -> String {
    let (key, value) = match option.split_once('=') {
        Some((key, value)) => (key, Some(value)),
        None => (option, None),
    };

    let Some(value) = value else {
        return key.to_string();
    };

    let decoded_key = percent_decode_str(key).decode_utf8_lossy();
    let decoded_key = decoded_key.as_ref();

    if is_sensitive_url_query_key(decoded_key) {
        return format!("{key}=***");
    }

    // MongoDB's `authMechanismProperties` carries a comma-separated list of
    // `NAME:VALUE` properties; with MONGODB-AWS the AWS session token rides in
    // `AWS_SESSION_TOKEN:<secret>`. The key itself is not sensitive, so redact
    // any credential-bearing property value within it while keeping benign
    // properties (e.g. `CANONICALIZE_HOST_NAME:true`) for observability. Query
    // parameter names must be matched after percent-decoding so encoded aliases
    // such as `authMechanismPropert%69es` cannot bypass nested redaction.
    if normalize_query_key(decoded_key) == "authmechanismproperties" {
        return format!("{key}={}", redact_mechanism_properties(value));
    }

    format!("{key}={value}")
}

/// Characters re-encoded when a decoded `authMechanismProperties` entry is
/// echoed into a redacted URL, so the output keeps one property per `,`, one
/// name/value split per `:`, and cannot start a new query option.
const MECHANISM_PROPERTY_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'+')
    .add(b',')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?');

/// Redact credential-bearing properties inside a MongoDB
/// `authMechanismProperties` value (`NAME:VALUE` pairs separated by `,`).
///
/// Drivers percent-decode the value before splitting it, so URI builders that
/// encode the separators (`AWS_SESSION_TOKEN%3A<token>`, `%2C`) or the
/// property name (`AWS_SESSION_TOK%45N`) are matched on the decoded form.
/// Fails closed: a non-empty entry with no decoded `:` delimiter is replaced
/// by `***` whole, and a name that still contains `%` after one decode (a
/// doubly encoded name the matcher cannot read) is treated as sensitive.
fn redact_mechanism_properties(value: &str) -> String {
    let encode = |text: &str| utf8_percent_encode(text, MECHANISM_PROPERTY_ENCODE_SET).to_string();
    let decoded = percent_decode_str(value).decode_utf8_lossy();
    decoded
        .split(',')
        .map(|property| {
            if property.is_empty() {
                return String::new();
            }
            match property.split_once(':') {
                Some((name, _)) if name.contains('%') || is_sensitive_url_query_key(name) => {
                    format!("{}:***", encode(name))
                }
                Some((name, property_value)) => {
                    format!("{}:{}", encode(name), encode(property_value))
                }
                None => "***".to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn is_sensitive_url_query_key(key: &str) -> bool {
    // Callers pass percent-decoded key names so encoded sensitive aliases such
    // as `pass%77ord` are matched using their semantic query-parameter name.
    // Exact (separator-insensitive) matches for credential-bearing keys that do
    // not contain one of the `SENSITIVE_SUBSTRINGS` below. Compared against the
    // normalized key, so `api_key`, `api-key`, and `apiKey` all match `apikey`.
    const SENSITIVE_KEYS: &[&str] = &[
        "apikey",
        "key",
        "pass",
        "privatekey",
        "sslkey",
        // SQL TLS options may carry provider URIs (including credentials or
        // secret selectors) or inline PEM before pool-owned snapshotting.
        "sslrootcert",
        "sslca",
        "sslcert",
        "user",
        "username",
    ];

    // Driver query parameters frequently embed credentials under
    // option-specific aliases (e.g. MongoDB's `tlsCertificateKeyFilePassword`,
    // PostgreSQL's `sslpassword`, OAuth-style `client_secret`/`access_token`).
    // Matching these credential-bearing substrings after normalization keeps
    // such aliases redacted even when they are not in the exact-key list. Only
    // unambiguously secret substrings are listed; path or identifier options
    // like `tlsCertificateKeyFile` (a file path) must not be matched here, so
    // `key`/`user` are intentionally excluded from the substring set.
    const SENSITIVE_SUBSTRINGS: &[&str] = &["password", "passwd", "secret", "token", "credential"];

    let normalized = normalize_query_key(key);
    SENSITIVE_KEYS
        .iter()
        .any(|sensitive| normalized == *sensitive)
        || SENSITIVE_SUBSTRINGS
            .iter()
            .any(|sensitive| normalized.contains(sensitive))
}

/// Normalize a query-parameter key for sensitivity matching: lowercase and
/// strip `-`/`_`/`.` separators so aliases like `client-secret`, `client_secret`,
/// and `clientSecret` all compare equal.
fn normalize_query_key(key: &str) -> String {
    key.chars()
        .filter(|ch| !matches!(ch, '-' | '_' | '.'))
        .flat_map(char::to_lowercase)
        .collect()
}
