//! Durable ClickHouse chargeback sink.
//!
//! This plugin is intentionally independent from `api_chargeback`: it uses the
//! same pricing parser/math but owns its queue, spool, replay, metrics, and
//! optional snapshot accumulator.
//!
//! Delivery is persistence-aware by default: HTTP 200/204 alone is not success.
//! The sink requires a complete empty acknowledgement without ClickHouse
//! exception markers/headers before counting an export or deleting spool data.
//! Omitted `wait_for_async_insert` is pinned to `1` on every durable request
//! so a ClickHouse user/profile default cannot enable fire-and-forget async
//! inserts. Explicit `wait_for_async_insert=0` is rejected unless
//! `clickhouse.allow_lossy_async_insert` is explicitly enabled.
//!
//! Construction (`new`) is runtime-free shape validation: it does not create
//! spool directories, materialize secrets, build a dedicated TLS client, spawn
//! the batching worker / background tasks, or publish accepted-generation
//! observability. Live staging happens from [`Plugin::start_background_tasks`];
//! workers stay dormant until [`Plugin::commit_background_tasks`] after
//! PluginCache publication. Observability tracks the current accepted
//! generation for every stable plugin-config ID — never a process-wide
//! last-constructor-wins singleton.

use crate::plugins::utils::log_sampling::warn_sampled;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use dashmap::DashMap;
use http::header::CONTENT_TYPE;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tracing::{debug, warn};
use url::Url;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use super::chargeback::pricing::{ChargeComputation, PricingConfig, require_finite_charge};
use super::chargeback::{
    HttpBillingOutcome, billing_principal, http_billing_outcome, is_websocket_handshake,
    owned_principal_billing_identity, principal_billing_identity, with_principal_billing_identity,
};
use super::utils::byte_budget::{
    GrowableProcessReservation, JSON_STRING_WORST_CASE_EXPANSION, PayloadMaterializationError,
    ProcessByteReservation, ReservedPayload, RetainedByteCeiling, materialize_reserved_buffer,
    materialize_reserved_payload, process_ceiling,
};
use super::utils::plugin_secret_env::{resolve_plugin_secret_env, validate_plugin_secret_env_name};
use super::utils::response_body::{BoundedReadError, read_response_body_bounded};
use super::utils::sink_loss::SinkLossReason;
use super::utils::{
    BatchConfig, BatchingLogger, ByteBudget, ByteLease, DEFAULT_BUFFER_MAX_BYTES,
    HARD_MAX_BUFFER_MAX_BYTES, HTTP_BATCH_RESPONSE_DRAIN_TIMEOUT, LoggerHooks,
    MAX_BATCH_FLUSH_INTERVAL_MS, MAX_BATCH_SIZE, MAX_BUFFER_CAPACITY, PluginHttpClient,
    RetryPolicy, TrySendOutcome, redacted_endpoint_url, redacted_endpoint_url_str,
    wait_until_committed, wait_until_committed_or_closed,
};
use super::{Plugin, StreamTransactionSummary, TransactionSummary, WsDisconnectContext};
use crate::dns::DnsCacheResolver;
use crate::observability_delivery::DeliveryWorkerControl;
use crate::plugins::utils::http_client::{
    DedicatedClientAlpn, DedicatedPluginClient, DedicatedVerification,
};
use crate::plugins::utils::log_schema::view::status_class;
use crate::plugins::utils::log_schema::{
    DerivedKind, EmittedKeys, FieldSpec, MetadataPolicy, SchemaCapabilities, SchemaSerializable,
    SchemaView, SummarySchema, TimestampFormat, resolve_schema,
};
use tokio::sync::mpsc;

const PLUGIN_NAME: &str = "api_chargeback_sink";
const PASSWORD_REF_FIELD: &str = "api_chargeback_sink: `clickhouse.password_ref`";
const STREAM_STATUS_SENTINEL: u16 = 0;
const DEFAULT_PRICING_VERSION: &str = "default";
const DEFAULT_CURRENCY: &str = "USD";
const DEFAULT_SPOOL_DIR: &str = "/var/lib/ferrum/chargeback-spool";
const STATUS_CACHE_TTL: Duration = Duration::from_secs(1);
const SNAPSHOT_FINALIZE_TIMEOUT: Duration = Duration::from_secs(5);
const SNAPSHOT_FINALIZE_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const MAX_FIELD_LEN: usize = 512;
const MAX_METADATA_FIELD_LEN: usize = 256;
/// Byte ceiling for the operator-configured `currency` and `pricing_version`
/// labels.
///
/// Unlike request-derived fields these are copied into every `ChargeEvent`
/// without bounding, so they are admitted at the same per-field ceiling the
/// event budget reserves rather than truncated (truncation would merge two
/// distinct pricing or currency identities into one exported row).
const MAX_LABEL_LEN: usize = MAX_FIELD_LEN;
/// Conservative ceiling for one owned [`ChargeEvent`] after field bounding.
const MAX_CHARGE_EVENT_BYTES: usize = 224 + (MAX_FIELD_LEN * 16) + (MAX_METADATA_FIELD_LEN * 4);
/// Smallest admitted `spool.max_bytes` when spooling is enabled.
///
/// A policy floor, not a proof that every artifact fits: a quota much smaller
/// than this refuses ordinary failed batches and snapshot chunks so often that
/// spooling (and, in snapshot mode, finalization) cannot be relied on.
const MIN_SPOOL_MAX_BYTES: u64 = 1024 * 1024;
const SPOOL_WARN_INTERVAL_SECS: i64 = 60;
const SPOOL_JOB_WARN_EVERY: u64 = 100;
/// Bound refreshes when another process mutates the shared spool during quota eviction.
const SPOOL_QUOTA_MAX_INVENTORY_PASSES: u64 = 8;
const GRPC_STATUS_OTHER_SENTINEL: u32 = u32::MAX;
/// Versioned on-disk ownership format for managed chargeback spool trees.
const SPOOL_FORMAT_VERSION: u32 = 1;
const SPOOL_META_FILENAME: &str = "spool.meta.json";
const SPOOL_OWNER_DIGEST_DOMAIN: &[u8] = b"ferrum-edge/api_chargeback_sink/spool-owner\0";
/// Hex characters of the ownership digest kept in the namespace path component.
const SPOOL_OWNER_DIGEST_LEN: usize = 32;
/// Hex characters of the ownership digest embedded in every managed filename.
const SPOOL_OWNER_TAG_LEN: usize = 32;
const SPOOL_INFLIGHT_SUFFIX: &str = ".inflight";
const SPOOL_CLAIM_MARKER: &str = ".claim-";
const SPOOL_WRITE_MARKER: &str = ".write-";
const SPOOL_TMP_SUFFIX: &str = ".tmp";
/// Bound recursive spool walks (day dirs + namespace depth headroom).
const MAX_SPOOL_TRAVERSAL_DEPTH: u32 = 8;
/// Hard cap on directory entries visited by one bounded tree walk, and on the
/// aggregate sibling-namespace portion of the unbound-record scan.
/// Counting directories and symlinks as well as regular files prevents an
/// attacker-controlled tree of empty directories from escaping the bound.
const MAX_SPOOL_TRAVERSAL_ENTRIES: usize = 100_000;
/// Production age before a foreign or unattributable temp may be reconciled.
const STALE_TEMP_AGE_SECS: u64 = 300;
/// Floor for the in-flight replay claim lease derived from the configured
/// ClickHouse delivery budget.
const SPOOL_CLAIM_LEASE_MIN_SECS: u64 = 300;
/// Safety multiplier applied to the worst-case delivery budget so an expiring
/// lease cannot overtake a delivery that is still legitimately in progress.
const SPOOL_CLAIM_LEASE_BUDGET_FACTOR: u64 = 4;

fn default_buffer_max_bytes() -> usize {
    DEFAULT_BUFFER_MAX_BYTES
}

fn default_spool_delivery_queue_capacity() -> usize {
    4_096
}

/// Deployment-safe ceiling for ClickHouse export attempt count (total attempts,
/// including the initial try). Rejects the historical silent `.max(1)` rewrite
/// of `0` and unbounded `u32::MAX` budgets that can pin the sole flush worker.
const MAX_RETRY_MAX_ATTEMPTS: u32 = 32;
/// Deployment-safe ceiling for each configured inter-attempt delay field
/// (`retry.initial_delay_ms` and `retry.max_delay_ms`).
const MAX_RETRY_DELAY_MS: u64 = 60_000;
/// Bound on how far one compressed spool record may expand during replay.
///
/// JSONEachRow charge batches normally compress at roughly 5-20x, so a 200x
/// allowance accepts ordinary zstd artifacts while a planted high-ratio archive
/// inside the managed tree cannot expand without limit inside the billing
/// process. The writer pads an unusually compressible legitimate frame with a
/// zstd skippable frame when needed, so every compressed artifact it publishes
/// remains within this ratio and replayable. An over-limit planted record is
/// quarantined, never silently dropped.
const SPOOL_MAX_DECOMPRESSION_RATIO: u64 = 200;
/// Floor for the expansion allowance so a very small legitimate record is never
/// bounded below its own framing overhead.
const SPOOL_MIN_DECOMPRESSED_BYTES: u64 = 1024 * 1024;
/// Hard ceiling for both encoded and decoded bytes in one spool artifact.
///
/// This matches the process-wide retained-byte ceiling accepted for sink
/// buffers. The writer refuses a larger artifact, so replay never rejects a
/// record this build successfully published. The absolute bound complements
/// the ratio check: a ratio alone still permits a multi-gigabyte allocation
/// when a same-UID attacker plants a large archive in the managed tree.
const SPOOL_MAX_ARTIFACT_BYTES: u64 = HARD_MAX_BUFFER_MAX_BYTES as u64;
/// Hard decoded row ceiling for an untrusted JSONEachRow spool artifact.
///
/// Writer-produced charge rows are far smaller (all source fields are bounded),
/// while a same-UID actor can plant an arbitrary record in the managed tree.
/// Reserving this scratch bound before reading a row keeps a missing newline
/// from growing memory up to the whole artifact ceiling.
const SPOOL_MAX_ROW_BYTES: usize = 1024 * 1024;
/// Hard row-count ceiling for one spool artifact.
///
/// The limit is checked before incrementing the count and before allocating any
/// row-indexed state. Production replay no longer has an artifact-wide index,
/// but the explicit ceiling also bounds HTTP isolation work and operator
/// recovery time for a hostile file containing millions of empty objects.
const SPOOL_MAX_ROWS_PER_ARTIFACT: usize = MAX_BATCH_SIZE;
/// Maximum decoded bytes retained in one streaming replay batch.
const SPOOL_REPLAY_BATCH_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum rows in one batch that can enter permanent-failure isolation.
///
/// A complete binary isolation tree makes at most `2 * rows - 1` requests, so
/// this gives each batch a deterministic 255-attempt ceiling even when every
/// row is rejected independently.
const SPOOL_REPLAY_BATCH_MAX_ROWS: usize = 128;
const SPOOL_REPLAY_ISOLATION_MAX_ATTEMPTS: usize = 2 * SPOOL_REPLAY_BATCH_MAX_ROWS - 1;
/// Explicit input buffering used around the decoded stream.
const SPOOL_REPLAY_READER_BYTES: usize = 64 * 1024;
/// Maximum zstd back-reference window accepted from an untrusted frame.
const SPOOL_ZSTD_WINDOW_LOG_MAX: u32 = 23;
const SPOOL_ZSTD_WINDOW_MAX_BYTES: usize = 1usize << SPOOL_ZSTD_WINDOW_LOG_MAX;
/// Conservative fixed charge for zstd's decoder context and internal input /
/// output buffers in addition to the separately bounded history window.
const SPOOL_ZSTD_CODEC_OVERHEAD_BYTES: usize = 512 * 1024;
/// Fixed reservation covering the per-status tally, one batch's rejected-row
/// indices, and the maximum-capacity safe outcome vector while they coexist.
const SPOOL_DEAD_LETTER_STATE_BYTES: usize = 64 * 1024;
/// Hard bound for the payload-free dead-letter metadata JSON document.
const SPOOL_MAX_DEAD_LETTER_META_BYTES: usize = 128 * 1024;
// `spool_decompression_limit` clamps into this range, and `clamp` panics when
// the upper bound is below the lower one. Prove the ordering at compile time so
// the replay path can never panic inside the billing process.
const _: () = assert!(SPOOL_MIN_DECOMPRESSED_BYTES <= SPOOL_MAX_ARTIFACT_BYTES);
/// Headroom added to `ZSTD_compressBound` for the reserved compression buffer.
///
/// `compress_bound` already covers the worst-case incompressible expansion plus
/// the frame header this build asks for (the one-shot API records the
/// decompressed size). The slack only guards against a future zstd frame-format
/// addition; an under-sized buffer would fail closed, never truncate.
const SPOOL_ZSTD_FRAME_SLACK_BYTES: usize = 4 * 1024;
/// Reserved capacity of the 413 split worklist.
///
/// The worklist is a depth-first stack of `(start, end)` *line index* ranges. It
/// used to be allocated (and charged) at one entry per line, even though its
/// live occupancy is logarithmic — enough to deterministically exhaust the
/// ceiling for a legitimate high-row-count artifact. The real bound is:
///
/// * A pop that 413s pushes exactly two ranges partitioning the popped one, and
///   `replay_split_len` gives the **left** child `min(batch_size, len / 2)`
///   rows — never more than `len / 2`.
/// * The left child is pushed last, so it is popped first. Popping a right
///   sibling replaces the entry it occupied rather than adding one, so stack
///   occupancy grows only along a chain of successive *left* descents.
/// * Each left descent at least halves the row count, so a chain over `N` lines
///   is at most `ceil(log2(N))` long, plus the root and one pending sibling.
///
/// For any `N <= usize::MAX` that is at most `usize::BITS + 2`; the constant
/// carries extra slack. The stack is allocated at exactly this capacity,
/// reserved before it exists, and fails closed rather than growing past it — so
/// the reservation always covers the real allocation.
const SPOOL_SPLIT_WORKLIST_MAX_ENTRIES: usize = usize::BITS as usize + 4;

/// Minimum charged capacity required to replay one writer-produced artifact.
///
/// The value is independent of artifact length beyond the capped row scratch
/// and zstd window. It includes one row-sized batch, the at-most-128-row index,
/// isolation worklist, and fixed dead-letter tally. Replay may use a larger
/// (up to 4 MiB) batch when the configured ceiling has room, but it always
/// chooses that capacity from the remaining budget before allocation.
fn spool_streaming_replay_minimum_bytes(decoded_bound: u64, compressed: bool) -> Option<u64> {
    let row_bytes = decoded_bound.min(SPOOL_MAX_ROW_BYTES as u64);
    // The reader reserves the hard-bounded batch index before it knows whether
    // a short artifact will fill it. Charge the hard batch-row maximum here so
    // every writer-produced artifact remains replayable with any valid batch
    // configuration, including a one-row artifact and a 128-row replay batch.
    let index_bytes =
        (SPOOL_REPLAY_BATCH_MAX_ROWS as u64).checked_mul(SPOOL_INDEX_ENTRY_BYTES as u64)?;
    let worklist_bytes =
        (SPOOL_SPLIT_WORKLIST_MAX_ENTRIES as u64).checked_mul(SPOOL_INDEX_ENTRY_BYTES as u64)?;
    let zstd_window = if compressed {
        decoded_bound
            .max(1 << 10)
            .min(SPOOL_ZSTD_WINDOW_MAX_BYTES as u64)
            .next_power_of_two()
    } else {
        0
    };
    let zstd_overhead = if compressed {
        SPOOL_ZSTD_CODEC_OVERHEAD_BYTES as u64
    } else {
        0
    };
    let streaming_bytes = row_bytes
        .checked_add(SPOOL_REPLAY_READER_BYTES as u64)?
        .checked_add(zstd_window)?
        .checked_add(zstd_overhead)?
        .checked_add(row_bytes)?
        .checked_add(index_bytes)?
        .checked_add(worklist_bytes)?
        .checked_add(SPOOL_DEAD_LETTER_STATE_BYTES as u64)?;
    let finalization_bytes = (SPOOL_DEAD_LETTER_STATE_BYTES as u64)
        .checked_add(SPOOL_MAX_DEAD_LETTER_META_BYTES as u64)?;
    Some(streaming_bytes.max(finalization_bytes))
}
/// Bound for the ownership manifest (`spool.meta.json`).
///
/// The manifest is a small fixed-shape record, but it is read *before* this
/// owner's identity is established and on every prepare and replay listing, so
/// it is the one managed file a same-UID actor can inflate without first
/// deriving the owner tag. 64 KiB is orders of magnitude above the real record
/// and keeps a planted manifest from allocating inside the billing process.
const SPOOL_MAX_META_BYTES: usize = 64 * 1024;
/// Stable advisory-lock inode shared by every cooperating writer for one
/// ownership-bound namespace. The zero-length coordination file is not a
/// billing artifact and is excluded from quota/status inventory.
const SPOOL_COORDINATION_LOCK_FILENAME: &str = ".spool-quota.lock";
/// Durable, namespace-wide record of the single outstanding dead-letter source
/// credit. Like the coordination inode this is not a billing artifact and is
/// excluded from quota/status inventory; unlike it, the record carries a small
/// JSON body so a crashed handoff's reservation is inspectable and
/// reconstructible from on-disk state rather than from process memory.
const SPOOL_SOURCE_CREDIT_FILENAME: &str = ".spool-dead-letter-credit";
/// Hard bound for the fixed-shape source-credit record. The reservation is
/// written before any dead-letter temp exists, so it is materialized against the
/// retained-byte ceiling like every other attacker-shaped copy.
const SPOOL_MAX_SOURCE_CREDIT_BYTES: usize = 1024;
/// Format version of the durable source-credit record. A record written by a
/// different version is not honoured and is reconciled rather than parsed.
const SPOOL_SOURCE_CREDIT_FORMAT_VERSION: u32 = 1;
/// Bound one ClickHouse attempt so the derived cross-process claim lease remains
/// finite and representable. Ten minutes is already substantially above the
/// default five-second export timeout.
const MAX_CLICKHOUSE_TIMEOUT_MS: u64 = 600_000;
/// Worst-case cumulative inter-attempt delay budget across retries after the
/// initial try (exponential/capped schedule, ignoring jitter reduction).
const MAX_RETRY_TOTAL_DELAY_MS: u64 = 600_000;
/// Hard cap on ClickHouse acknowledgement bodies retained for exception sniffing.
///
/// Successful inserts are empty; exception text is small. Bytes are classified
/// and dropped — never logged or retained beyond the drain.
const CLICKHOUSE_ACK_BODY_LIMIT_BYTES: usize = 64 * 1024;
/// ClickHouse HTTP setting that disables persistence-aware async-insert waits.
const WAIT_FOR_ASYNC_INSERT_PARAM: &str = "wait_for_async_insert";
/// Standalone / validation constructors that omit a plugin-config resource id.
/// Production `PluginCache` always supplies the configured resource id.
const DEFAULT_PLUGIN_CONFIG_ID: &str = "__standalone__";
/// Ledger identity used when a caller supplies no Ferrum namespace.
const DEFAULT_FERRUM_NAMESPACE: &str = "ferrum";

/// Accepted active sinks published after PluginCache commit. Keyed by stable
/// plugin-config ID so sibling configurations coexist while a newly accepted
/// generation atomically replaces the prior generation for the same ID. Drop
/// removes an entry only when it still points at that exact runtime.
static ACTIVE_SINKS: OnceLock<ArcSwap<BTreeMap<String, Arc<SinkRuntime>>>> = OnceLock::new();
static ACTIVE_SNAPSHOT_FINALIZATIONS: OnceLock<Mutex<BTreeMap<u64, PendingSnapshotFinalization>>> =
    OnceLock::new();
static STATUS_CACHE: OnceLock<ArcSwap<Option<(Instant, String)>>> = OnceLock::new();
static NEXT_SINK_GENERATION: AtomicU64 = AtomicU64::new(1);
static ULID_COUNTER: AtomicU64 = AtomicU64::new(0);
static ULID_RANDOM_PREFIX: OnceLock<u128> = OnceLock::new();

fn active_sinks() -> &'static ArcSwap<BTreeMap<String, Arc<SinkRuntime>>> {
    ACTIVE_SINKS.get_or_init(|| ArcSwap::from_pointee(BTreeMap::new()))
}

fn status_cache() -> &'static ArcSwap<Option<(Instant, String)>> {
    STATUS_CACHE.get_or_init(|| ArcSwap::from_pointee(None))
}

/// Drop the cached `/charges/sink/status` body.
///
/// Called on every per-event enqueue and settlement, so it must stay a
/// read-mostly no-op while the cache is already empty: only a populated cache
/// pays the `ArcSwap` store and its fresh `Arc` allocation. A render racing an
/// invalidation can still publish a just-stale body, which the one-second
/// [`STATUS_CACHE_TTL`] bounds exactly as before.
fn invalidate_status_cache() {
    invalidate_status_cache_in(status_cache());
}

/// Check-then-store invalidation of one status cache cell. Returns whether a
/// store happened.
fn invalidate_status_cache_in(cache: &ArcSwap<Option<(Instant, String)>>) -> bool {
    if cache.load().is_none() {
        return false;
    }
    cache.store(Arc::new(None));
    true
}

/// Exercise status-cache invalidation against a test-owned cell, returning
/// `(empty_cell_store_skipped, populated_cell_cleared)`. A test-owned cell keeps
/// the assertion exact while other tests render the process-global cache.
#[doc(hidden)]
pub fn probe_status_cache_invalidation_for_tests() -> (bool, bool) {
    let cache: ArcSwap<Option<(Instant, String)>> = ArcSwap::from_pointee(None);
    let before = cache.load_full();
    let stored_on_empty = invalidate_status_cache_in(&cache);
    let empty_cell_store_skipped = !stored_on_empty && Arc::ptr_eq(&before, &cache.load_full());

    cache.store(Arc::new(Some((Instant::now(), "{}".to_string()))));
    let stored_on_populated = invalidate_status_cache_in(&cache);
    let populated_cell_cleared = stored_on_populated && cache.load().is_none();
    (empty_cell_store_skipped, populated_cell_cleared)
}

fn active_snapshot_finalizations() -> &'static Mutex<BTreeMap<u64, PendingSnapshotFinalization>> {
    ACTIVE_SNAPSHOT_FINALIZATIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Failed or in-progress snapshot finalization retained for bounded retry.
#[derive(Clone)]
enum PendingSnapshotFinalization {
    /// Full sink generation still owning accumulator/runtime state.
    Full(Arc<SnapshotLifecycle>),
    /// Compact durable-recovery payload after the heavy generation was released.
    Compact(Arc<CompactSnapshotRecovery>),
}

impl PendingSnapshotFinalization {
    fn generation(&self) -> u64 {
        match self {
            Self::Full(lifecycle) => lifecycle.generation,
            Self::Compact(recovery) => recovery.generation,
        }
    }

    fn retained_bytes(&self) -> u64 {
        match self {
            Self::Full(lifecycle) => lifecycle.retained_finalization_bytes(),
            Self::Compact(recovery) => recovery.retained_bytes as u64,
        }
    }

    fn age_secs(&self, now: Instant) -> u64 {
        match self {
            Self::Full(lifecycle) => lifecycle.closed_age_secs(),
            Self::Compact(recovery) => now.saturating_duration_since(recovery.closed_at).as_secs(),
        }
    }

    fn is_pending(&self) -> bool {
        match self {
            Self::Full(lifecycle) => {
                lifecycle.committed.load(Ordering::Acquire)
                    && !lifecycle.accepting.load(Ordering::Acquire)
                    && !lifecycle.finalized.load(Ordering::Acquire)
            }
            Self::Compact(_) => true,
        }
    }
}

/// Compact recovery state for a failed snapshot finalization.
///
/// Retains only the pending terminal deltas and the spool handle needed to
/// retry durable handoff, instead of the full accumulator/runtime generation.
struct CompactSnapshotRecovery {
    generation: u64,
    plugin_config_id: Arc<str>,
    /// Serializes the take/write/restore transaction. An empty `events` vector
    /// is only a durable-success signal while no other retry owns the pending
    /// set outside the mutex.
    attempt_lock: Mutex<()>,
    events: Mutex<Vec<ChargeEvent>>,
    retained_bytes: usize,
    /// Process-wide charge on [`Self::events`], transferred from the Full
    /// generation's accumulator at compaction and released on drop — that is,
    /// on durable success, on abandonment, and on process teardown alike.
    _reservation: GrowableProcessReservation,
    closed_at: Instant,
    spool: Option<Arc<SpoolManager>>,
    metrics: Arc<SinkMetrics>,
}

/// Restores borrowed pending deltas to their [`CompactSnapshotRecovery`] unless
/// the handoff committed.
///
/// Retry must not clone the pending set (an uncharged full-batch copy on every
/// attempt), and it must not hold the recovery's mutex across the blocking spool
/// write. Taking ownership for the duration of the attempt satisfies both; this
/// guard makes the return path unconditional, so a panic or an early return in
/// between cannot lose a billing delta.
struct BorrowedPendingDeltas<'a> {
    recovery: &'a CompactSnapshotRecovery,
    events: Vec<ChargeEvent>,
}

impl BorrowedPendingDeltas<'_> {
    fn events(&self) -> &[ChargeEvent] {
        &self.events
    }

    /// Give up ownership of the rows a durable write actually covered.
    ///
    /// A snapshot larger than one artifact is spooled as several bounded
    /// artifacts, so a retry can land a prefix and then fail. Only that prefix
    /// is released; the remainder is restored on drop and retried with its
    /// event identity unchanged, so nothing is lost and nothing is charged
    /// twice.
    fn commit_prefix(&mut self, written: usize) -> usize {
        let written = written.min(self.events.len());
        self.events.drain(..written);
        written
    }
}

impl Drop for BorrowedPendingDeltas<'_> {
    fn drop(&mut self) {
        if self.events.is_empty() {
            return;
        }
        let mut guard = match self.recovery.events.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        // A concurrent attempt may have re-published its own set; prepend ours
        // so ordering across retries stays stable and nothing is discarded.
        let mut restored = std::mem::take(&mut self.events);
        restored.append(&mut guard);
        *guard = restored;
    }
}

impl CompactSnapshotRecovery {
    fn borrow_pending(&self) -> BorrowedPendingDeltas<'_> {
        let mut guard = match self.events.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        BorrowedPendingDeltas {
            recovery: self,
            events: std::mem::take(&mut *guard),
        }
    }

    fn try_spool(&self) -> bool {
        let _attempt_guard = match self.attempt_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        // Ownership is taken out of the mutex, which is released before any
        // filesystem work begins. `attempt_lock` remains held until the
        // borrowed set commits or is restored, so another retry cannot mistake
        // the temporary empty vector for durable success.
        let mut borrowed = self.borrow_pending();
        if borrowed.events().is_empty() {
            return true;
        }
        let Some(spool) = self.spool.as_ref() else {
            self.metrics.record_failure(
                FailureReason::Serialize,
                "compact snapshot recovery requires an available spool",
            );
            return false;
        };
        let outcome = spool_snapshot_chunks(spool, borrowed.events());
        let delivered = borrowed.commit_prefix(outcome.written);
        if delivered > 0 {
            self.metrics
                .snapshot_emits_total
                .fetch_add(delivered as u64, Ordering::Relaxed);
        }
        if let Some(error) = outcome.error {
            self.metrics.spool_available.store(false, Ordering::Release);
            self.metrics.record_failure(
                FailureReason::Serialize,
                format!("compact snapshot recovery spool handoff failed: {error}"),
            );
            warn!(
                plugin = PLUGIN_NAME,
                generation = self.generation,
                plugin_config_id = %self.plugin_config_id,
                durable_rows = delivered,
                error = %error,
                "Chargeback sink compact snapshot recovery could not spool every pending delta"
            );
            // `borrowed` drops here and restores the undelivered remainder.
            return false;
        }
        true
    }
}

fn register_snapshot_generation(lifecycle: Arc<SnapshotLifecycle>) {
    let mut generations = match active_snapshot_finalizations().lock() {
        Ok(generations) => generations,
        Err(poisoned) => poisoned.into_inner(),
    };
    generations
        .entry(lifecycle.generation)
        .or_insert(PendingSnapshotFinalization::Full(lifecycle));
}

fn unregister_full_snapshot_generation(generation: u64) {
    let mut generations = match active_snapshot_finalizations().lock() {
        Ok(generations) => generations,
        Err(poisoned) => poisoned.into_inner(),
    };
    // Full finalizers must never remove a Compact recovery that now owns the
    // generation's pending deltas after compaction.
    if matches!(
        generations.get(&generation),
        Some(PendingSnapshotFinalization::Full(_))
    ) {
        generations.remove(&generation);
    }
}

fn unregister_compact_snapshot_generation(generation: u64) {
    let mut generations = match active_snapshot_finalizations().lock() {
        Ok(generations) => generations,
        Err(poisoned) => poisoned.into_inner(),
    };
    if matches!(
        generations.get(&generation),
        Some(PendingSnapshotFinalization::Compact(_))
    ) {
        generations.remove(&generation);
    }
}

fn compact_recovery_for_generation(generation: u64) -> Option<Arc<CompactSnapshotRecovery>> {
    let generations = match active_snapshot_finalizations().lock() {
        Ok(generations) => generations,
        Err(poisoned) => poisoned.into_inner(),
    };
    match generations.get(&generation) {
        Some(PendingSnapshotFinalization::Compact(recovery)) => Some(Arc::clone(recovery)),
        _ => None,
    }
}

/// Retry compact recovery synchronously from non-async disposal paths.
fn try_finalize_compact_recovery_without_await(generation: u64) -> bool {
    let Some(recovery) = compact_recovery_for_generation(generation) else {
        // Compact already drained or never published.
        return true;
    };
    if recovery.try_spool() {
        unregister_compact_snapshot_generation(generation);
        invalidate_status_cache();
        true
    } else {
        false
    }
}

/// Retry compact recovery without blocking an async runtime worker on spool I/O.
async fn try_finalize_compact_recovery(generation: u64) -> bool {
    let Some(recovery) = compact_recovery_for_generation(generation) else {
        // Compact already drained or never published.
        return true;
    };
    let durable = tokio::task::spawn_blocking({
        let recovery = Arc::clone(&recovery);
        move || recovery.try_spool()
    })
    .await
    .unwrap_or(false);
    if durable {
        unregister_compact_snapshot_generation(generation);
        invalidate_status_cache();
    }
    durable
}

fn pending_snapshot_finalization_stats() -> (usize, u64, u64, usize, u64) {
    let generations = match active_snapshot_finalizations().lock() {
        Ok(generations) => generations,
        Err(poisoned) => poisoned.into_inner(),
    };
    let now = Instant::now();
    let mut pending = 0usize;
    let mut bytes = 0u64;
    let mut oldest_age = 0u64;
    let mut full = 0usize;
    let mut compact_bytes = 0u64;
    for entry in generations.values() {
        if !entry.is_pending() {
            continue;
        }
        pending = pending.saturating_add(1);
        let retained = entry.retained_bytes();
        bytes = bytes.saturating_add(retained);
        oldest_age = oldest_age.max(entry.age_secs(now));
        match entry {
            PendingSnapshotFinalization::Full(_) => full = full.saturating_add(1),
            PendingSnapshotFinalization::Compact(_) => {
                compact_bytes = compact_bytes.saturating_add(retained);
            }
        }
    }
    (pending, bytes, oldest_age, full, compact_bytes)
}

fn pending_finalization_budget_exceeded() -> bool {
    let (pending, _bytes, _age, _full, compact_bytes) = pending_snapshot_finalization_stats();
    pending >= MAX_PENDING_SNAPSHOT_FINALIZATIONS
        || compact_bytes >= MAX_COMPACT_SNAPSHOT_RECOVERY_BYTES as u64
}

/// Stop snapshot admission and durably spool every generation's final delta.
///
/// Serving modes call this after request/connection drain. Reload disposal
/// follows the same exact-once lifecycle from [`Drop for ApiChargebackSink`].
pub async fn finalize_all_snapshot_generations() {
    let generations: Vec<PendingSnapshotFinalization> = {
        let generations = match active_snapshot_finalizations().lock() {
            Ok(generations) => generations,
            Err(poisoned) => poisoned.into_inner(),
        };
        generations.values().cloned().collect()
    };
    futures_util::future::join_all(generations.iter().map(finalize_pending_snapshot)).await;
}

/// Finalize the generation being retired and retry every older generation
/// whose bounded handoff previously failed. Retrying the retained set on each
/// later reload prevents a persistent spool outage from accumulating
/// never-revisited generations until process shutdown.
async fn finalize_snapshot_generation_and_pending(current: Arc<SnapshotLifecycle>) {
    let mut pending = Vec::new();
    {
        let registered = match active_snapshot_finalizations().lock() {
            Ok(generations) => generations,
            Err(poisoned) => poisoned.into_inner(),
        };
        // Prefer the registry mapping: a prior failed finalization may already
        // have compacted this generation to Compact recovery state. Always
        // wrapping as Full would skip Compact and can later clear it.
        match registered.get(&current.generation) {
            Some(entry) => pending.push(entry.clone()),
            None if !current.compacted.load(Ordering::Acquire)
                && !current.finalized.load(Ordering::Acquire) =>
            {
                pending.push(PendingSnapshotFinalization::Full(Arc::clone(&current)));
            }
            None => {}
        }
        pending.extend(
            registered
                .values()
                .filter(|entry| entry.generation() != current.generation && entry.is_pending())
                .cloned(),
        );
    }
    futures_util::future::join_all(pending.iter().map(finalize_pending_snapshot)).await;

    // Full→Compact can occur while we still hold a Full handle from the local
    // pending snapshot taken above. Retry Compact ownership for this generation.
    if current.compacted.load(Ordering::Acquire)
        || compact_recovery_for_generation(current.generation).is_some()
    {
        let _ = try_finalize_compact_recovery(current.generation).await;
    }
}

async fn finalize_pending_snapshot(pending: &PendingSnapshotFinalization) -> bool {
    match pending {
        PendingSnapshotFinalization::Full(lifecycle) => {
            lifecycle.finalize_within(SNAPSHOT_FINALIZE_TIMEOUT).await
        }
        PendingSnapshotFinalization::Compact(recovery) => {
            try_finalize_compact_recovery(recovery.generation).await
        }
    }
}

/// Reduce a Full snapshot generation to compact durable recovery, but never
/// while an admitted terminal hook or queued overflow delivery can still
/// mutate the accumulator.
///
/// Losslessness takes precedence over meeting a smaller full-generation count:
/// admission is closed first and, until both terminal-hook admission and async
/// overflow-delivery ownership are observably zero, the Full generation is
/// retained untouched (returns `false`) so a later compaction pass — the next
/// reload or shutdown — can retry after drain. The budget gate is checked
/// against the current retained estimate *before* any staged overflow is
/// drained, so a refused compaction never loses events.
///
/// Every refusal after preparation restores the staged overflow it borrowed and
/// leaves the generation's periodic emitter running, so the Full generation is
/// genuinely retained: it still owns every pending delta exactly once and still
/// has a live path to durability.
///
/// Preparation through publication runs under the generation's `emission_lock`,
/// the same lock the periodic and final emitters hold across their own
/// prepare→durable-commit sequence. That makes emission and compaction mutually
/// exclusive owners of the pending deltas: no emitter can advance the
/// accumulator baseline in the interval between the deltas compaction prepared
/// and the moment it publishes them, so the same charge cannot be emitted twice.
fn compact_snapshot_lifecycle(lifecycle: &SnapshotLifecycle) -> bool {
    compact_snapshot_lifecycle_measured(lifecycle, None)
}

/// [`compact_snapshot_lifecycle`] with a test-only override of the *measured*
/// compact payload size.
///
/// Production always passes `None` and measures the real events, so no
/// production admission decision is relaxed by this parameter. It exists only
/// so external unit tests can reach the measured-payload-exceeds-projection
/// branch — which the deliberately conservative projection bound makes
/// unreachable with honest inputs — and prove that branch keeps the staged
/// overflow and the generation's retry mechanism.
fn compact_snapshot_lifecycle_measured(
    lifecycle: &SnapshotLifecycle,
    measured_bytes_override: Option<usize>,
) -> bool {
    // Stop new admissions and require the admitted set to drain before touching
    // full-generation state. `admit()`'s double-checked `accepting` flag means
    // that once we observe `accepting == false`, `in_flight == 0`, and no
    // overflow delivery ownership, no guard or stage-back job can mutate the
    // accumulator.
    lifecycle.mark_admission_closed();
    if lifecycle.in_flight.load(Ordering::Acquire) > 0
        || lifecycle.accumulator.overflow_deliveries_in_flight() > 0
    {
        return false;
    }

    let estimated_bytes = lifecycle.accumulator.retained_bytes();
    let (pending, _bytes, _age, full, compact_bytes) = pending_snapshot_finalization_stats();
    if (compact_bytes.saturating_add(estimated_bytes as u64)
        > MAX_COMPACT_SNAPSHOT_RECOVERY_BYTES as u64
        || pending >= MAX_PENDING_SNAPSHOT_FINALIZATIONS)
        && full <= 1
    {
        warn!(
            plugin = PLUGIN_NAME,
            generation = lifecycle.generation,
            retained_bytes = estimated_bytes,
            "Chargeback sink cannot compact failed finalization; pending recovery budget exhausted"
        );
        return false;
    }

    // Admission is closed and drained; preparing the pending deltas is now
    // race-free against the request path.
    //
    // The remaining race is the generation's own periodic/final emitter, which
    // is still running: it holds `emission_lock` across its whole
    // prepare-deltas → durable-spool → advance-baseline sequence. Compaction
    // therefore takes the same lock *before* it prepares anything and keeps it
    // until Compact ownership is published and the Full accumulator is cleared.
    // Aborting the periodic task is not synchronous, so the abort alone cannot
    // close this window: without the lock an emitter could durably advance the
    // baseline after compaction snapshotted its deltas, and compaction would
    // then publish the same deltas a second time.
    //
    // Only in-memory work runs under this guard: Full→Compact preparation and
    // publication perform no filesystem or network I/O.
    let emission_guard = match lifecycle.emission_lock.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };

    // The projection is a second attacker-shaped representation that coexists
    // with the still-charged accumulator, so it owns its own process-wide
    // reservation *before* it is built. On refusal the Full generation is
    // retained untouched, the emission lock is released, and compaction retries
    // later; nothing is lost.
    let projection = GrowableProcessReservation::new(process_ceiling());
    let Some(projection_bound) = lifecycle.delta_projection_bound() else {
        warn!(
            plugin = PLUGIN_NAME,
            generation = lifecycle.generation,
            "Chargeback sink compaction projection byte bound overflowed; generation retained"
        );
        return false;
    };
    if !projection.try_grow(projection_bound) {
        warn!(
            plugin = PLUGIN_NAME,
            generation = lifecycle.generation,
            projection_bound,
            "Chargeback sink cannot compact failed finalization; {}",
            PayloadMaterializationError::CeilingExhausted.reason()
        );
        return false;
    }
    let Some((events, overflow_count, overflow_retained_bytes)) =
        lifecycle.prepare_compaction_events(&emission_guard)
    else {
        // Serialize failure: keep the Full generation intact and retry later.
        // `prepare_compaction_events` already restaged its borrowed overflow.
        return false;
    };

    let retained_bytes = measured_bytes_override.unwrap_or_else(|| {
        events
            .iter()
            .map(charge_event_retained_bytes)
            .fold(0usize, usize::saturating_add)
    });
    // Transfer the projection's reservation to the Compact owner and true it up
    // to the measured retained size. A shortfall is not expected because the
    // projection bound is conservative, but it must still fail closed: retain
    // the Full generation and retry later instead of publishing an undercharged
    // compact recovery.
    //
    // This is the last refusal point, so it runs *before* the generation's
    // periodic emitter is stopped: a refusal must leave both the staged
    // overflow and the retry mechanism exactly as compaction found them.
    if retained_bytes <= projection.held() {
        projection.shrink_by(projection.held().saturating_sub(retained_bytes));
    } else if !projection.try_grow(retained_bytes.saturating_sub(projection.held())) {
        warn!(
            plugin = PLUGIN_NAME,
            generation = lifecycle.generation,
            retained_bytes,
            "Chargeback sink cannot compact failed finalization because its measured recovery payload exceeds the reserved projection; Full generation retained"
        );
        // The staged overflow was taken out of the accumulator by preparation
        // and exists nowhere else; hand it back before dropping `events`.
        lifecycle.restage_compaction_overflow(events, overflow_count, overflow_retained_bytes);
        return false;
    }

    // Past the last refusal point: compaction now commits. Stop the periodic
    // emitter for this generation. This still runs under `emission_guard`, so
    // an emitter that was already blocked on the lock (or a blocking worker the
    // abort cannot cancel) cannot slip between the prepared deltas above and
    // the publication below; it can only observe the cleared accumulator
    // afterwards, which yields no events.
    let _ = lifecycle.shutdown_tx.send(true);
    {
        let mut task = match lifecycle.task.lock() {
            Ok(task) => task,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(task) = task.take() {
            task.abort();
        }
    }

    if events.is_empty() {
        // Nothing pending to hand off; the generation is already durable. Retire
        // it as a successful finalization rather than leaking a Full entry.
        lifecycle.accumulator.clear_for_compaction();
        lifecycle.finalized.store(true, Ordering::Release);
        unregister_full_snapshot_generation(lifecycle.generation);
        // Release this generation's emission lock before compacting *other*
        // generations, so no two emission locks are ever held at once.
        drop(emission_guard);
        enforce_full_pending_finalization_bound(lifecycle.generation);
        invalidate_status_cache();
        return true;
    }

    let recovery = Arc::new(CompactSnapshotRecovery {
        generation: lifecycle.generation,
        plugin_config_id: Arc::clone(&lifecycle.runtime.plugin_config_id),
        attempt_lock: Mutex::new(()),
        events: Mutex::new(events),
        retained_bytes,
        _reservation: projection,
        closed_at: Instant::now(),
        spool: lifecycle.runtime.spool.clone(),
        metrics: Arc::clone(&lifecycle.runtime.metrics),
    });
    // Publish Compact ownership before clearing Full state so a concurrent Full
    // finalizer cannot observe an empty accumulator and unregister the generation
    // while pending deltas exist only in this stack frame.
    {
        let mut generations = match active_snapshot_finalizations().lock() {
            Ok(generations) => generations,
            Err(poisoned) => poisoned.into_inner(),
        };
        generations.insert(
            lifecycle.generation,
            PendingSnapshotFinalization::Compact(Arc::clone(&recovery)),
        );
    }
    lifecycle.compacted.store(true, Ordering::Release);
    lifecycle.accumulator.clear_for_compaction();
    // Compact ownership is published and Full state is cleared; from here an
    // emission can safely run again — it observes an empty accumulator and
    // emits nothing. Release before compacting other generations so no two
    // emission locks are ever held at once.
    drop(emission_guard);
    enforce_full_pending_finalization_bound(lifecycle.generation);
    invalidate_status_cache();
    true
}

fn enforce_full_pending_finalization_bound(keep_generation: u64) {
    let overflow: Vec<Arc<SnapshotLifecycle>> = {
        let generations = match active_snapshot_finalizations().lock() {
            Ok(generations) => generations,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut full: Vec<Arc<SnapshotLifecycle>> = generations
            .values()
            .filter_map(|entry| match entry {
                PendingSnapshotFinalization::Full(lifecycle)
                    if entry.is_pending() && lifecycle.generation != keep_generation =>
                {
                    Some(Arc::clone(lifecycle))
                }
                _ => None,
            })
            .collect();
        if full.len() < MAX_FULL_PENDING_SNAPSHOT_FINALIZATIONS {
            return;
        }
        full.sort_by_key(|lifecycle| lifecycle.generation);
        let remove_count = full
            .len()
            .saturating_add(1)
            .saturating_sub(MAX_FULL_PENDING_SNAPSHOT_FINALIZATIONS);
        full.into_iter().take(remove_count).collect()
    };
    for lifecycle in overflow {
        // compact_snapshot_lifecycle closes admission and refuses (retaining the
        // Full generation) until its own in_flight drains, so an admitted hook
        // can never race the accumulator clear here.
        let _ = compact_snapshot_lifecycle(&lifecycle);
    }
}

fn register_active_sink(runtime: Arc<SinkRuntime>) {
    let key = runtime.plugin_config_id.to_string();
    active_sinks().rcu(|map| {
        if map
            .get(&key)
            .is_some_and(|existing| Arc::ptr_eq(existing, &runtime))
        {
            return Arc::clone(map);
        }
        let mut next = (**map).clone();
        next.insert(key.clone(), Arc::clone(&runtime));
        Arc::new(next)
    });
    invalidate_status_cache();
}

fn unregister_active_sink(runtime: &Arc<SinkRuntime>) {
    let key = runtime.plugin_config_id.as_ref();
    let previous = active_sinks().load_full();
    if !previous
        .get(key)
        .is_some_and(|existing| Arc::ptr_eq(existing, runtime))
    {
        return;
    }
    active_sinks().rcu(|map| {
        if !map
            .get(key)
            .is_some_and(|existing| Arc::ptr_eq(existing, runtime))
        {
            return Arc::clone(map);
        }
        let mut next = (**map).clone();
        next.remove(key);
        Arc::new(next)
    });
    invalidate_status_cache();
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SinkMode {
    #[default]
    PerEvent,
    Snapshot,
}

impl SinkMode {
    fn as_str(self) -> &'static str {
        match self {
            SinkMode::PerEvent => "per_event",
            SinkMode::Snapshot => "snapshot",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SpoolCompression {
    #[default]
    Zstd,
    None,
}

impl SpoolCompression {
    fn extension(self) -> &'static str {
        match self {
            SpoolCompression::Zstd => "ndjson.zst",
            SpoolCompression::None => "ndjson",
        }
    }
}

fn default_batch_size() -> usize {
    500
}

fn default_flush_interval_ms() -> u64 {
    2_000
}

fn default_buffer_capacity() -> usize {
    50_000
}

fn default_retry_max_attempts() -> u32 {
    5
}

fn default_retry_initial_delay_ms() -> u64 {
    250
}

fn default_retry_max_delay_ms() -> u64 {
    10_000
}

fn default_retry_jitter() -> bool {
    true
}

fn default_spool_enabled() -> bool {
    true
}

fn default_spool_dir() -> PathBuf {
    PathBuf::from(DEFAULT_SPOOL_DIR)
}

fn default_spool_max_bytes() -> u64 {
    10 * 1024 * 1024 * 1024
}

fn default_spool_replay_interval_secs() -> u64 {
    60
}

fn default_snapshot_interval_secs() -> u64 {
    30
}

fn default_snapshot_cleanup_interval_secs() -> u64 {
    300
}

fn default_snapshot_stale_entry_ttl_secs() -> u64 {
    3_600
}

fn default_snapshot_max_entries() -> usize {
    100_000
}

fn default_snapshot_max_retained_bytes() -> usize {
    64 * 1024 * 1024
}

/// Ceiling on full failed-finalization generations retained in memory.
/// Additional failures compact to [`CompactSnapshotRecovery`] instead.
const MAX_FULL_PENDING_SNAPSHOT_FINALIZATIONS: usize = 2;
/// Ceiling on compact + full pending finalizations retained for retry.
const MAX_PENDING_SNAPSHOT_FINALIZATIONS: usize = 64;
/// Aggregate retained-byte budget for compact recovery payloads.
const MAX_COMPACT_SNAPSHOT_RECOVERY_BYTES: usize = 64 * 1024 * 1024;
/// Operator-facing recovery policy for pending snapshot finalizations.
const SNAPSHOT_FINALIZATION_RECOVERY_POLICY: &str = "restore_spool_writability; compact recoveries retry on reload and shutdown; new snapshot generations fail closed while pending recovery count or bytes exceed budget";

fn default_clickhouse_database() -> String {
    "ferrum".to_string()
}

fn default_clickhouse_table() -> String {
    "charges_raw".to_string()
}

fn default_timeout_ms() -> u64 {
    5_000
}

fn default_verify_hostname() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClickHouseTlsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_file: Option<PathBuf>,
    #[serde(default = "default_verify_hostname")]
    pub verify_hostname: bool,
    pub insecure_skip_verify: bool,
}

impl Default for ClickHouseTlsConfig {
    fn default() -> Self {
        Self {
            ca_file: None,
            client_cert_file: None,
            client_key_file: None,
            verify_hostname: true,
            insecure_skip_verify: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClickHouseConfig {
    pub url: String,
    #[serde(default = "default_clickhouse_database")]
    pub database: String,
    #[serde(default = "default_clickhouse_table")]
    pub table: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_ref: Option<String>,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub tls: ClickHouseTlsConfig,
    pub insert_query_params: HashMap<String, String>,
    /// Explicit opt-in to fire-and-forget ClickHouse async inserts
    /// (`wait_for_async_insert=0`). Default durable mode rejects that setting
    /// because ClickHouse acknowledges buffered inserts before persistence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_lossy_async_insert: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for ClickHouseConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            database: default_clickhouse_database(),
            table: default_clickhouse_table(),
            username: None,
            password_ref: None,
            tls: ClickHouseTlsConfig::default(),
            insert_query_params: HashMap::new(),
            allow_lossy_async_insert: false,
            timeout_ms: default_timeout_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BatchSettings {
    #[serde(default = "default_batch_size")]
    pub size: usize,
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u64,
    #[serde(default = "default_buffer_capacity")]
    pub buffer_capacity: usize,
    /// Aggregate retained-byte budget for queued charge events awaiting export.
    #[serde(default = "default_buffer_max_bytes")]
    pub buffer_max_bytes: usize,
}

impl Default for BatchSettings {
    fn default() -> Self {
        Self {
            size: default_batch_size(),
            flush_interval_ms: default_flush_interval_ms(),
            buffer_capacity: default_buffer_capacity(),
            buffer_max_bytes: default_buffer_max_bytes(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetrySettings {
    #[serde(default = "default_retry_max_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_retry_initial_delay_ms")]
    pub initial_delay_ms: u64,
    #[serde(default = "default_retry_max_delay_ms")]
    pub max_delay_ms: u64,
    #[serde(default = "default_retry_jitter")]
    pub jitter: bool,
}

impl Default for RetrySettings {
    fn default() -> Self {
        Self {
            max_attempts: default_retry_max_attempts(),
            initial_delay_ms: default_retry_initial_delay_ms(),
            max_delay_ms: default_retry_max_delay_ms(),
            jitter: default_retry_jitter(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SpoolSettings {
    #[serde(default = "default_spool_enabled")]
    pub enabled: bool,
    #[serde(default = "default_spool_dir")]
    pub dir: PathBuf,
    #[serde(default = "default_spool_max_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_spool_replay_interval_secs")]
    pub replay_interval_secs: u64,
    /// Bounded async handoff queue for overflow/failed-batch spool writes.
    /// Request-path hooks only enqueue here; compression/write/fsync run on the
    /// dedicated delivery worker.
    #[serde(default = "default_spool_delivery_queue_capacity")]
    pub delivery_queue_capacity: usize,
    pub compression: SpoolCompression,
}

impl Default for SpoolSettings {
    fn default() -> Self {
        Self {
            enabled: default_spool_enabled(),
            dir: default_spool_dir(),
            max_bytes: default_spool_max_bytes(),
            replay_interval_secs: default_spool_replay_interval_secs(),
            delivery_queue_capacity: default_spool_delivery_queue_capacity(),
            compression: SpoolCompression::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnapshotSettings {
    #[serde(default = "default_snapshot_interval_secs")]
    pub interval_secs: u64,
    pub emit_zero_deltas: bool,
    #[serde(default = "default_snapshot_cleanup_interval_secs")]
    pub cleanup_interval_secs: u64,
    #[serde(default = "default_snapshot_stale_entry_ttl_secs")]
    pub stale_entry_ttl_secs: u64,
    /// Hard ceiling on distinct accumulator identities retained in memory.
    #[serde(default = "default_snapshot_max_entries")]
    pub max_entries: usize,
    /// Hard ceiling on estimated retained bytes for accumulator identities.
    #[serde(default = "default_snapshot_max_retained_bytes")]
    pub max_retained_bytes: usize,
}

impl Default for SnapshotSettings {
    fn default() -> Self {
        Self {
            interval_secs: default_snapshot_interval_secs(),
            emit_zero_deltas: false,
            cleanup_interval_secs: default_snapshot_cleanup_interval_secs(),
            stale_entry_ttl_secs: default_snapshot_stale_entry_ttl_secs(),
            max_entries: default_snapshot_max_entries(),
            max_retained_bytes: default_snapshot_max_retained_bytes(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiChargebackSinkConfig {
    pub mode: SinkMode,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub clickhouse: ClickHouseConfig,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub batch: BatchSettings,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub retry: RetrySettings,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub spool: SpoolSettings,
    #[serde(deserialize_with = "crate::util::json_object::deserialize_object")]
    pub snapshot: SnapshotSettings,
    pub pricing_version: String,
    pub currency: String,
    pub include_request_id: bool,
    pub include_trace_id: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pricing_tiers: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_pricing: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_connection_pricing: Option<Value>,
    /// Inline transaction-log schema projecting the exported charge event.
    /// Validated and compiled by [`resolve_schema`]; retained here only so the
    /// `deny_unknown_fields` config struct admits the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<Value>,
    /// Named schema reference resolved against the global
    /// `transaction_log_schema` registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_ref: Option<String>,
}

impl Default for ApiChargebackSinkConfig {
    fn default() -> Self {
        Self {
            mode: SinkMode::PerEvent,
            clickhouse: ClickHouseConfig::default(),
            batch: BatchSettings::default(),
            retry: RetrySettings::default(),
            spool: SpoolSettings::default(),
            snapshot: SnapshotSettings::default(),
            pricing_version: DEFAULT_PRICING_VERSION.to_string(),
            currency: DEFAULT_CURRENCY.to_string(),
            include_request_id: true,
            include_trace_id: true,
            pricing_tiers: None,
            bandwidth_pricing: None,
            stream_connection_pricing: None,
            schema: None,
            schema_ref: None,
        }
    }
}

/// JSONEachRow wire form of [`ChargeEvent::received_at`]: the epoch-nanosecond
/// instant as a JSON *string* of decimal Unix seconds with exactly nine
/// fractional digits (`"1774000000.123456789"`).
///
/// ClickHouse 26.8 flipped `input_format_read_datetime_number_as_raw_value`
/// from 1 to 0, so an unquoted integer bound for a `DateTime64` column is read
/// as Unix *seconds* and an epoch-nanosecond value overflows (`Code: 407`).
/// The quoted decimal-seconds form is parsed to the same instant by every
/// supported ClickHouse release (24.8 through 26.8+), independent of that
/// setting and of the column's timezone. A quoted all-digit string is not a
/// safe alternative: 26.8+ picks its unit from the digit count (10 = seconds,
/// 13 = millis, 16 = micros, 19 = nanos) while older releases read raw ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceivedAtWire(pub i64);

impl std::fmt::Display for ReceivedAtWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sign = if self.0 < 0 { "-" } else { "" };
        let magnitude = self.0.unsigned_abs();
        write!(
            f,
            "{sign}{}.{:09}",
            magnitude / 1_000_000_000,
            magnitude % 1_000_000_000
        )
    }
}

impl Serialize for ReceivedAtWire {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl ReceivedAtWire {
    /// Parse the decimal-seconds wire form back into epoch nanoseconds.
    fn parse(text: &str) -> Option<i64> {
        let (negative, unsigned) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let (seconds, fraction) = unsigned.split_once('.')?;
        if seconds.is_empty()
            || fraction.is_empty()
            || fraction.len() > 9
            || !seconds.bytes().all(|b| b.is_ascii_digit())
            || !fraction.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let seconds: i128 = seconds.parse().ok()?;
        let mut nanos: i128 = fraction.parse().ok()?;
        for _ in fraction.len()..9 {
            nanos *= 10;
        }
        let magnitude = seconds.checked_mul(1_000_000_000)?.checked_add(nanos)?;
        i64::try_from(if negative { -magnitude } else { magnitude }).ok()
    }
}

fn serialize_received_at<S: serde::Serializer>(
    received_at: &i64,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    ReceivedAtWire(*received_at).serialize(serializer)
}

/// Accept both the current decimal-seconds string and the pre-#7643 bare
/// epoch-nanosecond integer, so rows written by either release read back.
fn deserialize_received_at<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<i64, D::Error> {
    struct ReceivedAtVisitor;

    impl serde::de::Visitor<'_> for ReceivedAtVisitor {
        type Value = i64;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("decimal Unix seconds string or epoch-nanosecond integer")
        }

        fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<i64, E> {
            Ok(value)
        }

        fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<i64, E> {
            i64::try_from(value).map_err(|_| E::custom("received_at out of range"))
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<i64, E> {
            ReceivedAtWire::parse(value)
                .ok_or_else(|| E::custom(format!("invalid received_at {value:?}")))
        }
    }

    deserializer.deserialize_any(ReceivedAtVisitor)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChargeEvent {
    pub event_id: String,
    /// Emission time in Unix epoch nanoseconds. Serialized through
    /// [`ReceivedAtWire`] (a decimal-seconds string), never as a bare integer.
    #[serde(
        serialize_with = "serialize_received_at",
        deserialize_with = "deserialize_received_at"
    )]
    pub received_at: i64,
    pub node_id: String,
    pub namespace: String,
    pub consumer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_name: Option<String>,
    pub proxy_id: String,
    pub proxy_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
    /// Billable status: wire HTTP for ordinary requests, canonical effective
    /// HTTP status for native gRPC and translated gRPC-Web.
    pub status_code: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_status: Option<u32>,
    pub protocol: String,
    /// Lossless call/session count. Snapshot deltas and ClickHouse DDL use u64
    /// so intervals that exceed `u32::MAX` never clamp while the baseline advances.
    pub call_count: u64,
    pub charge_call: f64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub charge_bytes_sent: f64,
    pub charge_bytes_received: f64,
    pub charge_total: f64,
    pub currency: String,
    pub pricing_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Charge-event schema projection
// ---------------------------------------------------------------------------

/// Worst-case rendered bytes of a derived value for this family.
///
/// `backend_host` (the only unbounded derived kind) is rejected at compile time
/// for the charge-event family, so every derived value is one of the fixed
/// tokens `"1xx"`…`"other"`, `"ok"` / `"error"`, or `"charge_event"`.
const MAX_DERIVED_VALUE_BYTES: usize = 24;

/// `"key":value,` framing charged on top of an added member's key and value.
const JSON_MEMBER_FRAMING_BYTES: usize = 4;

/// A compiled charge-event projection plus the extra worst-case bytes one
/// projected row costs beyond its native rendering.
///
/// The retained-byte reservation for a JSONEachRow body is taken **before** a
/// single byte is serialized, so the bound has to account for renamed keys and
/// injected static / derived members up front. The overhead is computed once at
/// construction — never on a flush path — and a schema whose overhead cannot be
/// bounded fails closed at construction rather than blowing the reservation
/// later.
#[derive(Debug)]
pub struct ChargeEventProjection {
    schema: Arc<SummarySchema>,
    row_overhead_bytes: usize,
}

impl ChargeEventProjection {
    fn new(schema: Arc<SummarySchema>) -> Result<Self, String> {
        let row_overhead_bytes = projection_row_overhead_bytes(&schema).ok_or_else(|| {
            format!("{PLUGIN_NAME}: `schema` adds an unboundable number of bytes per exported row")
        })?;
        Ok(Self {
            schema,
            row_overhead_bytes,
        })
    }

    /// The compiled schema. Test-visible so parity assertions can inspect it.
    #[doc(hidden)]
    pub fn schema(&self) -> &SummarySchema {
        &self.schema
    }

    /// Worst-case extra bytes one projected row costs.
    #[doc(hidden)]
    pub fn row_overhead_bytes(&self) -> usize {
        self.row_overhead_bytes
    }
}

/// Resolve and compile a charge-event projection straight from a raw plugin
/// config. Test-facing mirror of what the constructor does.
#[doc(hidden)]
pub fn compile_charge_event_projection(
    config: &Value,
) -> Result<Option<ChargeEventProjection>, String> {
    match resolve_schema(config, PLUGIN_NAME, SchemaCapabilities::API_CHARGEBACK_SINK)? {
        Some(schema) => ChargeEventProjection::new(schema).map(Some),
        None => Ok(None),
    }
}

/// Worst-case JSON cost of an output key, assuming maximal escaping.
fn json_key_bound(key: &str) -> Option<usize> {
    key.len()
        .checked_mul(JSON_STRING_WORST_CASE_EXPANSION)?
        .checked_add(2)
}

/// Worst-case extra bytes a compiled schema adds to one serialized row.
///
/// Omissions and shortened rename targets only shrink the row, so they are
/// deliberately not credited back — the result is an upper bound.
fn projection_row_overhead_bytes(schema: &SummarySchema) -> Option<usize> {
    let mut extra: usize = 0;
    for spec in &schema.fields {
        match spec {
            FieldSpec::Native { out_key, .. } => {
                extra = extra.checked_add(json_key_bound(out_key)?)?;
            }
            FieldSpec::Static { out_key, value } => {
                let rendered = serde_json::to_string(value).ok()?;
                extra = extra
                    .checked_add(json_key_bound(out_key)?)?
                    .checked_add(rendered.len())?
                    .checked_add(JSON_MEMBER_FRAMING_BYTES)?;
            }
            FieldSpec::Derived { out_key, .. } => {
                extra = extra
                    .checked_add(json_key_bound(out_key)?)?
                    .checked_add(MAX_DERIVED_VALUE_BYTES)?
                    .checked_add(JSON_MEMBER_FRAMING_BYTES)?;
            }
        }
    }
    Some(extra)
}

impl SchemaSerializable for ChargeEvent {
    fn owns_native(&self, source: &str) -> bool {
        crate::plugins::utils::log_schema::CHARGE_EVENT_FIELDS
            .iter()
            .any(|field| field.name == source)
    }

    fn serialize_native<S>(
        &self,
        source: &'static str,
        out_key: &str,
        _ts_format: TimestampFormat,
        map: &mut S,
    ) -> Result<(), S::Error>
    where
        S: serde::ser::SerializeMap,
    {
        // Optional members preserve their native `skip_serializing_if` shape so
        // a projected row and a native row agree on presence, not just naming.
        match source {
            "event_id" => map.serialize_entry(out_key, &self.event_id),
            "received_at" => map.serialize_entry(out_key, &ReceivedAtWire(self.received_at)),
            "node_id" => map.serialize_entry(out_key, &self.node_id),
            "namespace" => map.serialize_entry(out_key, &self.namespace),
            "consumer_id" => map.serialize_entry(out_key, &self.consumer_id),
            "consumer_name" => match &self.consumer_name {
                Some(value) => map.serialize_entry(out_key, value),
                None => Ok(()),
            },
            "proxy_id" => map.serialize_entry(out_key, &self.proxy_id),
            "proxy_name" => map.serialize_entry(out_key, &self.proxy_name),
            "route_id" => match &self.route_id {
                Some(value) => map.serialize_entry(out_key, value),
                None => Ok(()),
            },
            "status_code" => map.serialize_entry(out_key, &self.status_code),
            "http_status_code" => match &self.http_status_code {
                Some(value) => map.serialize_entry(out_key, value),
                None => Ok(()),
            },
            "grpc_status" => match &self.grpc_status {
                Some(value) => map.serialize_entry(out_key, value),
                None => Ok(()),
            },
            "protocol" => map.serialize_entry(out_key, &self.protocol),
            "call_count" => map.serialize_entry(out_key, &self.call_count),
            "charge_call" => map.serialize_entry(out_key, &self.charge_call),
            "bytes_sent" => map.serialize_entry(out_key, &self.bytes_sent),
            "bytes_received" => map.serialize_entry(out_key, &self.bytes_received),
            "charge_bytes_sent" => map.serialize_entry(out_key, &self.charge_bytes_sent),
            "charge_bytes_received" => map.serialize_entry(out_key, &self.charge_bytes_received),
            "charge_total" => map.serialize_entry(out_key, &self.charge_total),
            "currency" => map.serialize_entry(out_key, &self.currency),
            "pricing_version" => map.serialize_entry(out_key, &self.pricing_version),
            "request_id" => match &self.request_id {
                Some(value) => map.serialize_entry(out_key, value),
                None => Ok(()),
            },
            "trace_id" => match &self.trace_id {
                Some(value) => map.serialize_entry(out_key, value),
                None => Ok(()),
            },
            "snapshot_id" => match &self.snapshot_id {
                Some(value) => map.serialize_entry(out_key, value),
                None => Ok(()),
            },
            _ => Ok(()),
        }
    }

    fn serialize_derived<S>(
        &self,
        kind: DerivedKind,
        out_key: &str,
        map: &mut S,
    ) -> Result<bool, S::Error>
    where
        S: serde::ser::SerializeMap,
    {
        match kind {
            DerivedKind::StatusClass => {
                map.serialize_entry(out_key, status_class(self.status_code))?;
                Ok(true)
            }
            DerivedKind::SummaryKind => {
                map.serialize_entry(out_key, "charge_event")?;
                Ok(true)
            }
            DerivedKind::Outcome => {
                let is_error =
                    self.status_code >= 500 || self.grpc_status.is_some_and(|status| status != 0);
                map.serialize_entry(out_key, if is_error { "error" } else { "ok" })?;
                Ok(true)
            }
            // Rejected at compile time for this family — a charge event has no
            // backend target to extract a host from.
            DerivedKind::BackendHost => Ok(false),
        }
    }

    fn serialize_metadata<S>(
        &self,
        _policy: &MetadataPolicy,
        _emitted: &EmittedKeys<'_>,
        _map: &mut S,
    ) -> Result<(), S::Error>
    where
        S: serde::ser::SerializeMap,
    {
        // Charge events carry no metadata map; the compiler rejects a
        // `metadata` policy for this family, so the default `Nested` policy is
        // the only value that reaches here and it has nothing to emit.
        Ok(())
    }
}

#[derive(Clone)]
struct SinkSummary {
    mode: SinkMode,
    pricing_version: String,
    /// Structurally redacted ClickHouse endpoint (`scheme://host:port/redacted`).
    ///
    /// Never the spool owner's `sanitized_endpoint`: that value keeps the URL
    /// path so durable ownership stays stable, and a path can carry a
    /// credential the admin config projection redacts for non-admin readers.
    endpoint: String,
    database: String,
    table: String,
    batch_size: usize,
    flush_interval_ms: u64,
    retry_max_attempts: u32,
    retry_initial_delay_ms: u64,
    retry_max_delay_ms: u64,
    retry_jitter: bool,
}

/// Worst-case cumulative inter-attempt delay for `max_attempts` total tries
/// (including the initial). Matches [`RetryPolicy::backoff_delay`]'s
/// exponential/capped schedule, excludes the initial attempt, ignores jitter
/// reduction, and uses overflow-safe saturating arithmetic.
fn worst_case_inter_attempt_delay_ms(
    max_attempts: u32,
    initial_delay_ms: u64,
    max_delay_ms: u64,
) -> u64 {
    if max_attempts <= 1 {
        return 0;
    }
    let cap_ms = max_delay_ms.max(initial_delay_ms);
    let mut total: u64 = 0;
    for attempt in 1..max_attempts {
        let shift = (attempt - 1).min(63);
        let grown = initial_delay_ms.saturating_mul(1u64 << shift);
        let capped = grown.min(cap_ms);
        total = total.saturating_add(capped);
    }
    total
}

pub struct ApiChargebackSink {
    pricing: PricingConfig,
    config: Arc<ApiChargebackSinkConfig>,
    /// Compiled charge-event projection resolved at construction. `None` keeps
    /// the exported JSONEachRow representation byte-for-byte native with no
    /// added allocation.
    projection: Option<Arc<ChargeEventProjection>>,
    node_id: Arc<str>,
    /// Stable plugin-config resource id used for accepted-generation
    /// observability. Production cache supplies `PluginConfig.id`; standalone
    /// constructors fall back to [`DEFAULT_PLUGIN_CONFIG_ID`].
    plugin_config_id: Arc<str>,
    /// Ferrum namespace (billing ledger) this instance was built for. Part of
    /// the durable spool ownership identity so two ledgers can never share a
    /// managed spool namespace.
    ferrum_namespace: Arc<str>,
    /// Shared gateway client retained for dedicated ClickHouse client build at start.
    http_client: PluginHttpClient,
    /// Live sink runtime after [`Plugin::start_background_tasks`].
    runtime: OnceLock<Arc<SinkRuntime>>,
    snapshot_accumulator: OnceLock<Arc<SnapshotAccumulator>>,
    /// Awaitable ownership of snapshot admission and the periodic emitter.
    /// Present only in snapshot mode.
    snapshot_lifecycle: OnceLock<Arc<SnapshotLifecycle>>,
    /// Handles for the per-instance background loops (spool replayer and, in
    /// per-event mode, all runtime work). Snapshot emitter ownership lives in
    /// [`SnapshotLifecycle`] so reload/shutdown can await its final handoff.
    background_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    start_lock: Mutex<()>,
}

struct SinkRuntime {
    plugin_config_id: Arc<str>,
    generation: u64,
    summary: SinkSummary,
    logger: BatchingLogger<QueuedChargeEvent>,
    byte_budget: Arc<ByteBudget>,
    metrics: Arc<SinkMetrics>,
    spool: Option<Arc<SpoolManager>>,
    spool_delivery: Option<Arc<SpoolDelivery>>,
}

/// Charge event retained in the export queue under a byte lease.
#[derive(Clone)]
struct QueuedChargeEvent {
    event: ChargeEvent,
    lease: Arc<ByteLease>,
    accounting: Option<Arc<PendingCharge>>,
}

/// One lifetime owner per newly emitted event; retries and spool handoffs share
/// it. Cancellation runs Drop, but process termination cannot run this code.
struct PendingCharge {
    metrics: Arc<SinkMetrics>,
    persisted: AtomicBool,
}

impl PendingCharge {
    fn new(metrics: Arc<SinkMetrics>) -> Self {
        metrics
            .per_event_received_total
            .fetch_add(1, Ordering::Relaxed);
        Self {
            metrics,
            persisted: AtomicBool::new(false),
        }
    }

    /// Owner for a row whose durable copy already exists.
    ///
    /// Snapshot mode writes the spool artifact *before* enqueueing the same
    /// events for low-latency ClickHouse delivery, and the spool write is a
    /// documented settlement point. The delivery attempt therefore must not be
    /// able to report billing loss for a row that is durable and replayable:
    /// the settled ledger records it as persisted at creation, and a later
    /// `persist` after an acknowledged export is the usual idempotent no-op.
    fn already_persisted(metrics: Arc<SinkMetrics>) -> Self {
        metrics
            .per_event_received_total
            .fetch_add(1, Ordering::Relaxed);
        metrics
            .per_event_persisted_total
            .fetch_add(1, Ordering::Relaxed);
        Self {
            metrics,
            persisted: AtomicBool::new(true),
        }
    }

    fn persist(&self) {
        if !self.persisted.swap(true, Ordering::AcqRel) {
            self.metrics
                .per_event_persisted_total
                .fetch_add(1, Ordering::Relaxed);
            invalidate_status_cache();
        }
    }
}

impl Drop for PendingCharge {
    fn drop(&mut self) {
        if !self.persisted.load(Ordering::Acquire) {
            self.metrics
                .per_event_dropped_total
                .fetch_add(1, Ordering::Relaxed);
            invalidate_status_cache();
        }
    }
}

enum SpoolJob {
    Events(Arc<Vec<QueuedChargeEvent>>),
    /// Snapshot cardinality/byte overflow charges. On durable write success the
    /// worker advances the overflow-spooled counters; on write/cancellation
    /// failure it re-stages the exact events into the accumulator's bounded
    /// overflow so a Tokio worker never blocks on compression/write/fsync.
    SnapshotOverflow(SnapshotOverflowJob),
}

/// Owned snapshot-overflow delivery.
///
/// The queued form preserves byte leases without copying events. Once a worker
/// starts a blocking write, `recovery_events` keeps an `Arc` to the exact
/// payload. Dropping this owner before durable success (queue teardown, worker
/// abort, or a failed blocking task) re-stages the payload and always releases
/// the lifecycle's delivery count.
struct SnapshotOverflowJob {
    queued_events: Vec<QueuedChargeEvent>,
    recovery_events: Option<Arc<Vec<ChargeEvent>>>,
    accumulator: Arc<SnapshotAccumulator>,
    generation: u64,
    metrics: Arc<SinkMetrics>,
    pending_jobs: Arc<AtomicUsize>,
    pending_events: Arc<AtomicUsize>,
    event_count: usize,
    durable: bool,
}

impl SnapshotOverflowJob {
    fn new(
        events: Vec<QueuedChargeEvent>,
        accumulator: Arc<SnapshotAccumulator>,
        generation: u64,
        metrics: Arc<SinkMetrics>,
        pending_jobs: Arc<AtomicUsize>,
        pending_events: Arc<AtomicUsize>,
    ) -> Self {
        let event_count = events.len();
        Self {
            queued_events: events,
            recovery_events: None,
            accumulator,
            generation,
            metrics,
            pending_jobs,
            pending_events,
            event_count,
            durable: false,
        }
    }

    fn event_count(&self) -> usize {
        self.event_count
    }

    fn prepare_write(&mut self) -> (Arc<Vec<ChargeEvent>>, Vec<Arc<ByteLease>>) {
        let queued_events = std::mem::take(&mut self.queued_events);
        let (events, leases): (Vec<_>, Vec<_>) = queued_events
            .into_iter()
            .map(|queued| (queued.event, queued.lease))
            .unzip();
        let events = Arc::new(events);
        self.recovery_events = Some(Arc::clone(&events));
        (events, leases)
    }

    fn mark_durable(&mut self) {
        self.durable = true;
        self.recovery_events = None;
    }

    fn restage(&mut self) {
        if self.durable {
            return;
        }
        // Held for the whole restage when the payload had to be copied out of a
        // shared handle, so the transient copy is never uncharged.
        let mut clone_reservation: Option<ProcessByteReservation> = None;
        let events = if !self.queued_events.is_empty() {
            std::mem::take(&mut self.queued_events)
                .into_iter()
                .map(|queued| queued.event)
                .collect()
        } else if let Some(events) = self.recovery_events.take() {
            match Arc::try_unwrap(events) {
                Ok(events) => events,
                Err(events) => {
                    // A blocking write task that panicked or was cancelled can
                    // still hold the other handle. Cloning is the only way to
                    // recover the payload, and the clone coexists with it, so
                    // it is reserved before it is allocated.
                    let bytes = events
                        .iter()
                        .map(charge_event_retained_bytes)
                        .fold(0usize, usize::saturating_add);
                    let Some(reservation) = ProcessByteReservation::try_acquire(bytes) else {
                        self.metrics.record_spool_job_loss(
                            self.event_count as u64,
                            "snapshot overflow restage refused by the retained-byte ceiling",
                        );
                        self.durable = true;
                        return;
                    };
                    clone_reservation = Some(reservation);
                    events.as_ref().clone()
                }
            }
        } else {
            self.metrics.record_failure(
                FailureReason::Serialize,
                "snapshot overflow delivery lost internal payload ownership",
            );
            self.durable = true;
            return;
        };
        stage_overflow_events_or_reject(&self.accumulator, &self.metrics, self.generation, events);
        drop(clone_reservation);
        self.durable = true;
    }
}

impl Drop for SnapshotOverflowJob {
    fn drop(&mut self) {
        self.restage();
        self.pending_jobs.fetch_sub(1, Ordering::Relaxed);
        self.pending_events
            .fetch_sub(self.event_count, Ordering::Relaxed);
        self.accumulator.finish_overflow_delivery();
    }
}

/// Bounded async handoff for spool compression/write/fsync work.
struct SpoolDelivery {
    sender: mpsc::Sender<SpoolJob>,
    worker: Arc<DeliveryWorkerControl>,
    pending_jobs: Arc<AtomicUsize>,
    pending_events: Arc<AtomicUsize>,
    metrics: Arc<SinkMetrics>,
}

impl SpoolDelivery {
    fn try_enqueue(&self, events: Arc<Vec<QueuedChargeEvent>>) -> bool {
        if events.is_empty() {
            return true;
        }
        let event_count = events.len();
        let Some(_admission) = self.worker.try_admit() else {
            self.metrics
                .record_spool_job_loss(event_count as u64, "worker unavailable during shutdown");
            return false;
        };
        self.pending_jobs.fetch_add(1, Ordering::Relaxed);
        self.pending_events
            .fetch_add(event_count, Ordering::Relaxed);
        match self.sender.try_send(SpoolJob::Events(events)) {
            Ok(()) => {
                self.metrics
                    .spool_jobs_enqueued_total
                    .fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.pending_jobs.fetch_sub(1, Ordering::Relaxed);
                self.pending_events
                    .fetch_sub(event_count, Ordering::Relaxed);
                self.metrics
                    .record_spool_job_loss(event_count as u64, "delivery queue full");
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.pending_jobs.fetch_sub(1, Ordering::Relaxed);
                self.pending_events
                    .fetch_sub(event_count, Ordering::Relaxed);
                self.metrics
                    .record_spool_job_loss(event_count as u64, "delivery queue closed");
                false
            }
        }
    }

    /// Enqueue snapshot overflow events for durable async spooling. The bounded
    /// queue owns compression/write/fsync and preserves the byte leases until
    /// the blocking write finishes. Admission or queue-capacity refusal returns
    /// the exact events to the caller before delivery ownership begins. Once a
    /// reserved slot accepts the job, worker teardown re-stages it before
    /// releasing that ownership.
    fn try_enqueue_snapshot_overflow(
        &self,
        events: Vec<QueuedChargeEvent>,
        accumulator: Arc<SnapshotAccumulator>,
        generation: u64,
    ) -> Result<(), Vec<QueuedChargeEvent>> {
        if events.is_empty() {
            return Ok(());
        }
        let event_count = events.len();
        let Some(_admission) = self.worker.try_admit() else {
            return Err(events);
        };
        // Reserve the typed channel slot before constructing or transferring
        // the SnapshotOverflow job. A failed `try_send(SpoolJob)` returned a
        // mixed enum and forced an "impossible" production panic arm for the
        // sibling Events variant. Keeping the exact Vec here until a permit is
        // secured both removes that panic and lets a full/closed queue return
        // the original charged events to the caller without cloning.
        let permit = match self.sender.try_reserve() {
            Ok(permit) => permit,
            Err(_) => return Err(events),
        };
        accumulator.begin_overflow_delivery();
        self.pending_jobs.fetch_add(1, Ordering::Relaxed);
        self.pending_events
            .fetch_add(event_count, Ordering::Relaxed);
        let job = SnapshotOverflowJob::new(
            events,
            accumulator,
            generation,
            Arc::clone(&self.metrics),
            Arc::clone(&self.pending_jobs),
            Arc::clone(&self.pending_events),
        );
        permit.send(SpoolJob::SnapshotOverflow(job));
        self.metrics
            .spool_jobs_enqueued_total
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn pending_jobs(&self) -> usize {
        self.pending_jobs.load(Ordering::Relaxed)
    }
}

fn start_spool_delivery(
    spool: Arc<SpoolManager>,
    metrics: Arc<SinkMetrics>,
    capacity: usize,
    commit_rx: watch::Receiver<bool>,
) -> Arc<SpoolDelivery> {
    start_spool_delivery_with_clone_ceiling(spool, metrics, capacity, commit_rx, process_ceiling())
}

/// Internal constructor with an explicit ceiling for the exceptional
/// shared-`Arc` clone. Production always passes [`process_ceiling`]; external
/// tests pass an isolated leaked ceiling so refusal coverage cannot consume the
/// process-global admission budget used by concurrently running tests.
fn start_spool_delivery_with_clone_ceiling(
    spool: Arc<SpoolManager>,
    metrics: Arc<SinkMetrics>,
    capacity: usize,
    commit_rx: watch::Receiver<bool>,
    clone_ceiling: &'static RetainedByteCeiling,
) -> Arc<SpoolDelivery> {
    let capacity = capacity.clamp(1, MAX_BUFFER_CAPACITY);
    let (sender, mut receiver) = mpsc::channel(capacity);
    let pending_jobs = Arc::new(AtomicUsize::new(0));
    let pending_events = Arc::new(AtomicUsize::new(0));
    let pending_events_for_control = Arc::clone(&pending_events);
    let pending_jobs_for_loop = Arc::clone(&pending_jobs);
    let pending_events_for_loop = Arc::clone(&pending_events);
    let (worker_control, close_rx) = DeliveryWorkerControl::new(PLUGIN_NAME, move || {
        pending_events_for_control.load(Ordering::Relaxed) as u64
    });
    let completion = worker_control.completion();
    let worker_drain = Arc::clone(&worker_control);
    let metrics_for_worker = Arc::clone(&metrics);
    let task = tokio::spawn(async move {
        let mut completion = completion;
        if !wait_until_committed_or_closed(commit_rx, close_rx.clone()).await {
            drop(receiver);
            completion.complete();
            return;
        }
        let mut closing = *close_rx.borrow();
        if closing {
            worker_drain.wait_for_admissions().await;
            receiver.close();
        }
        let mut close_rx = close_rx;
        loop {
            tokio::select! {
                biased;
                _ = close_rx.changed(), if !closing => {
                    closing = true;
                    worker_drain.wait_for_admissions().await;
                    receiver.close();
                }
                job = receiver.recv() => {
                    match job {
                        Some(SpoolJob::Events(queued_events)) => {
                            let event_count = queued_events.len();
                            // The failed-batch handoff normally transfers the
                            // logger's final Arc, so this unwrap is zero-copy.
                            // If a future caller retains another handle, recover
                            // without an unaccounted deep clone: reserve the
                            // duplicate ChargeEvent payload first and keep that
                            // reservation through the blocking write.
                            let mut clone_reservation: Option<ProcessByteReservation> = None;
                            let queued_events = match Arc::try_unwrap(queued_events) {
                                Ok(queued_events) => queued_events,
                                Err(shared) => {
                                    let bytes = shared
                                        .iter()
                                        .map(|queued| charge_event_retained_bytes(&queued.event))
                                        .fold(0usize, usize::saturating_add);
                                    let Some(reservation) = clone_ceiling.try_acquire(bytes) else {
                                        metrics_for_worker.record_spool_job_loss(
                                            event_count as u64,
                                            "shared spool batch clone refused by the retained-byte ceiling",
                                        );
                                        pending_jobs_for_loop.fetch_sub(1, Ordering::Relaxed);
                                        pending_events_for_loop
                                            .fetch_sub(event_count, Ordering::Relaxed);
                                        continue;
                                    };
                                    clone_reservation = Some(reservation);
                                    shared.as_ref().clone()
                                }
                            };
                            let (events, leases): (Vec<_>, Vec<_>) = queued_events
                                .into_iter()
                                .map(|queued| (queued.event, (queued.lease, queued.accounting)))
                                .unzip();
                            let spool = Arc::clone(&spool);
                            let metrics = Arc::clone(&metrics_for_worker);
                            let write_result = tokio::task::spawn_blocking(move || {
                                let result = spool.write_events(&events);
                                if result.is_ok() {
                                    for (_, accounting) in &leases {
                                        if let Some(accounting) = accounting {
                                            accounting.persist();
                                        }
                                    }
                                }
                                // Keep retained bytes charged until the actual
                                // blocking write finishes, even if its async
                                // waiter is cancelled during a timed-out drain.
                                drop(leases);
                                drop(clone_reservation);
                                result
                            })
                            .await;
                            match write_result {
                                Ok(Ok(_)) => {
                                    metrics
                                        .spool_jobs_written_total
                                        .fetch_add(1, Ordering::Relaxed);
                                    invalidate_status_cache();
                                }
                                Ok(Err(error)) => {
                                    warn_sampled!(
                                        plugin = PLUGIN_NAME,
                                        error = %error,
                                        "Chargeback sink async spool write failed"
                                    );
                                    metrics.record_spool_job_loss(
                                        event_count as u64,
                                        "spool write failed",
                                    );
                                }
                                Err(error) => {
                                    warn_sampled!(
                                        plugin = PLUGIN_NAME,
                                        error = %error,
                                        "Chargeback sink async spool write task failed"
                                    );
                                    metrics.record_spool_job_loss(
                                        event_count as u64,
                                        "spool write task failed",
                                    );
                                }
                            }
                            pending_jobs_for_loop.fetch_sub(1, Ordering::Relaxed);
                            pending_events_for_loop
                                .fetch_sub(event_count, Ordering::Relaxed);
                        }
                        Some(SpoolJob::SnapshotOverflow(mut job)) => {
                            let event_count = job.event_count();
                            let generation = job.generation;
                            let (events, leases) = job.prepare_write();
                            let spool = Arc::clone(&spool);
                            let metrics = Arc::clone(&metrics_for_worker);
                            let events_for_write = Arc::clone(&events);
                            drop(events);
                            let write_result = tokio::task::spawn_blocking(move || {
                                let result = spool.write_events(events_for_write.as_slice());
                                // Leases stay charged across the blocking write
                                // even if its async waiter is cancelled mid-drain.
                                drop(leases);
                                result
                            })
                            .await;
                            match write_result {
                                Ok(Ok(_)) => {
                                    job.mark_durable();
                                    metrics
                                        .spool_jobs_written_total
                                        .fetch_add(1, Ordering::Relaxed);
                                    metrics
                                        .snapshot_overflow_spooled_total
                                        .fetch_add(event_count as u64, Ordering::Relaxed);
                                    metrics
                                        .snapshot_emits_total
                                        .fetch_add(event_count as u64, Ordering::Relaxed);
                                    invalidate_status_cache();
                                }
                                Ok(Err(error)) => {
                                    metrics.spool_available.store(false, Ordering::Release);
                                    warn_sampled!(
                                        plugin = PLUGIN_NAME,
                                        generation,
                                        error = %error,
                                        "Chargeback sink async snapshot overflow spool write failed; staging in bounded overflow"
                                    );
                                    job.restage();
                                }
                                Err(error) => {
                                    warn_sampled!(
                                        plugin = PLUGIN_NAME,
                                        generation,
                                        error = %error,
                                        "Chargeback sink async snapshot overflow spool task failed"
                                    );
                                    metrics.record_spool_job_loss(
                                        event_count as u64,
                                        "snapshot overflow spool task failed",
                                    );
                                    job.restage();
                                }
                            }
                        }
                        None => break,
                    }
                }
            }
        }
        completion.complete();
    });
    if let Err(error) = worker_control.install_abort_handle(task.abort_handle()) {
        warn!(plugin = PLUGIN_NAME, "{PLUGIN_NAME}: {error}");
        task.abort();
    }
    drop(task);
    crate::observability_delivery::register_worker(Arc::clone(&worker_control));
    Arc::new(SpoolDelivery {
        sender,
        worker: worker_control,
        pending_jobs,
        pending_events,
        metrics,
    })
}

struct SnapshotLifecycle {
    generation: u64,
    runtime: Arc<SinkRuntime>,
    accumulator: Arc<SnapshotAccumulator>,
    config: Arc<ApiChargebackSinkConfig>,
    node_id: Arc<str>,
    accepting: AtomicBool,
    in_flight: AtomicUsize,
    committed: AtomicBool,
    finalized: AtomicBool,
    /// Set when this generation's pending deltas were transferred to
    /// [`PendingSnapshotFinalization::Compact`]. Full finalize paths must not
    /// treat the cleared accumulator as an empty successful finalization.
    compacted: AtomicBool,
    closed_at_secs: AtomicI64,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<tokio::task::JoinHandle<bool>>>,
    emission_lock: Arc<Mutex<()>>,
    finalize_lock: AsyncMutex<()>,
}

struct SnapshotAdmissionGuard<'a> {
    in_flight: &'a AtomicUsize,
}

impl Drop for SnapshotAdmissionGuard<'_> {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl SnapshotLifecycle {
    fn admit(&self) -> Option<SnapshotAdmissionGuard<'_>> {
        if !self.accepting.load(Ordering::Acquire) {
            return None;
        }
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        if !self.accepting.load(Ordering::Acquire) {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(SnapshotAdmissionGuard {
            in_flight: &self.in_flight,
        })
    }

    fn commit(&self) {
        self.committed.store(true, Ordering::Release);
    }

    fn mark_admission_closed(&self) {
        if self.accepting.swap(false, Ordering::AcqRel) {
            self.closed_at_secs
                .store(unix_timestamp_seconds(), Ordering::Release);
            invalidate_status_cache();
        }
    }

    fn closed_age_secs(&self) -> u64 {
        let closed = self.closed_at_secs.load(Ordering::Acquire);
        if closed <= 0 {
            return 0;
        }
        unix_timestamp_seconds().saturating_sub(closed) as u64
    }

    fn retained_finalization_bytes(&self) -> u64 {
        self.accumulator.retained_bytes() as u64
    }

    /// Conservative process-ceiling bound for the delta projection this
    /// generation would produce, computed before anything is allocated.
    fn delta_projection_bound(&self) -> Option<usize> {
        self.accumulator
            .delta_projection_bound(snapshot_event_extra_bytes(&self.config, &self.node_id))
    }

    /// Build the compact payload, returning it with the number of leading
    /// events that came from staged overflow.
    ///
    /// The staged overflow is *taken*, not cloned, so it has no other
    /// authoritative copy while the returned vector is alive. Every caller path
    /// that does not reach the compact publication point must hand it back
    /// through [`Self::restage_compaction_overflow`].
    ///
    /// The caller must already hold this generation's `emission_lock` and must
    /// keep holding it until compaction either publishes these deltas or
    /// restages them: the prepared set is only race-free against the periodic
    /// and final emitters for as long as that guard is alive. The guard is
    /// taken by reference purely as a compile-time witness of that requirement.
    fn prepare_compaction_events(
        &self,
        _emission_guard: &MutexGuard<'_, ()>,
    ) -> Option<(Vec<ChargeEvent>, usize, usize)> {
        let snapshot_id = new_ulid();
        let received_at = unix_timestamp_nanos();
        // Compaction owns the staged overflow going forward, so take it rather
        // than cloning it: a clone would be a second uncharged full-batch copy
        // that coexists with the still-staged originals.
        let taken = self.accumulator.take_overflow_pending();
        let overflow_count = taken.events.len();
        let overflow_retained_bytes = taken.retained_bytes;
        let mut events = taken.events;
        match self.accumulator.prepare_deltas(
            &self.config,
            &self.node_id,
            received_at,
            &snapshot_id,
        ) {
            Ok(prepared) => {
                events.extend(prepared.events);
                Some((events, overflow_count, overflow_retained_bytes))
            }
            Err(error) => {
                self.runtime
                    .metrics
                    .record_failure(FailureReason::Serialize, error);
                // Keep the full generation intact: compacting only the staged
                // overflow would clear accumulator totals that failed to
                // serialize. Return the borrowed overflow to bounded staging so
                // no pending billing delta is lost on this path.
                self.restage_compaction_overflow(events, overflow_count, overflow_retained_bytes);
                None
            }
        }
    }

    /// Give the borrowed staged overflow back to bounded staging.
    ///
    /// `SnapshotLifecycle::generation` is `runtime.generation`, so this is the
    /// same restore the periodic and final emitters use. The byte reservation
    /// remains continuously charged while the events are borrowed, so restore
    /// cannot be refused by unrelated process-wide ceiling pressure.
    fn restage_compaction_overflow(
        &self,
        events: Vec<ChargeEvent>,
        overflow_count: usize,
        overflow_retained_bytes: usize,
    ) {
        restage_borrowed_overflow(
            &self.accumulator,
            events,
            overflow_count,
            overflow_retained_bytes,
        );
    }

    async fn finalize_attempt(&self, deadline: Instant) -> bool {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        let _guard = match tokio::time::timeout(remaining, self.finalize_lock.lock()).await {
            Ok(guard) => guard,
            Err(_) => return false,
        };
        if self.compacted.load(Ordering::Acquire)
            || compact_recovery_for_generation(self.generation).is_some()
        {
            self.compacted.store(true, Ordering::Release);
            return try_finalize_compact_recovery(self.generation).await;
        }
        if self.finalized.load(Ordering::Acquire) {
            unregister_full_snapshot_generation(self.generation);
            return true;
        }

        self.mark_admission_closed();
        while self.in_flight.load(Ordering::Acquire) > 0
            || self.accumulator.overflow_deliveries_in_flight() > 0
        {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                invalidate_status_cache();
                return false;
            }
            tokio::time::sleep(remaining.min(Duration::from_millis(1))).await;
        }

        let _ = self.shutdown_tx.send(true);
        let mut task = {
            let mut task = match self.task.lock() {
                Ok(task) => task,
                Err(poisoned) => poisoned.into_inner(),
            };
            task.take()
        };
        if task.is_none() && self.committed.load(Ordering::Acquire) {
            let accumulator = Arc::clone(&self.accumulator);
            let runtime = Arc::clone(&self.runtime);
            let config = Arc::clone(&self.config);
            let node_id = Arc::clone(&self.node_id);
            let emission_lock = Arc::clone(&self.emission_lock);
            task = Some(tokio::task::spawn_blocking(move || {
                emit_final_snapshot_to_spool(
                    &accumulator,
                    &runtime,
                    &config,
                    &node_id,
                    &emission_lock,
                )
            }));
        }
        let durable = match task {
            Some(mut task) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    let mut slot = match self.task.lock() {
                        Ok(slot) => slot,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    *slot = Some(task);
                    invalidate_status_cache();
                    return false;
                }
                match tokio::time::timeout(remaining, &mut task).await {
                    Ok(Ok(durable)) => durable,
                    Ok(Err(_)) if self.committed.load(Ordering::Acquire) => {
                        self.runtime.metrics.record_failure(
                            FailureReason::Serialize,
                            "snapshot finalizer task did not complete",
                        );
                        false
                    }
                    Ok(Err(_)) => true,
                    Err(_) => {
                        let mut slot = match self.task.lock() {
                            Ok(slot) => slot,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        *slot = Some(task);
                        invalidate_status_cache();
                        return false;
                    }
                }
            }
            None => true,
        };
        if durable {
            // A concurrent compaction may have published Compact while this Full
            // path observed an emptied accumulator. Never finalize away Compact.
            if compact_recovery_for_generation(self.generation).is_some() {
                self.compacted.store(true, Ordering::Release);
                invalidate_status_cache();
                return try_finalize_compact_recovery(self.generation).await;
            }
            self.finalized.store(true, Ordering::Release);
            unregister_full_snapshot_generation(self.generation);
        }
        invalidate_status_cache();
        durable
    }

    async fn finalize_within(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.finalize_attempt(deadline).await {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                warn!(
                    plugin = PLUGIN_NAME,
                    generation = self.generation,
                    timeout_ms = timeout.as_millis(),
                    "Chargeback sink final snapshot handoff timed out; compacting generation state"
                );
                self.compact_failed_finalization();
                // Ownership may now be Compact; retry that recovery once here so
                // a single finalize_within call does not leave Compact untouched.
                return try_finalize_compact_recovery(self.generation).await;
            }
            tokio::time::sleep(remaining.min(SNAPSHOT_FINALIZE_RETRY_INTERVAL)).await;
        }
    }

    fn compact_failed_finalization(&self) {
        if self.finalized.load(Ordering::Acquire)
            || self.compacted.load(Ordering::Acquire)
            || !self.committed.load(Ordering::Acquire)
        {
            return;
        }
        // Already compacted by a concurrent finalizer.
        {
            let generations = match active_snapshot_finalizations().lock() {
                Ok(generations) => generations,
                Err(poisoned) => poisoned.into_inner(),
            };
            if matches!(
                generations.get(&self.generation),
                Some(PendingSnapshotFinalization::Compact(_))
            ) {
                self.compacted.store(true, Ordering::Release);
                return;
            }
        }
        // compact_snapshot_lifecycle owns the whole gated sequence: it closes
        // admission, refuses (leaving the Full generation for a later retry)
        // until in_flight drains, then prepares and compacts the pending deltas.
        let _ = compact_snapshot_lifecycle(self);
    }

    fn finalize_without_await(&self) {
        if self.compacted.load(Ordering::Acquire)
            || compact_recovery_for_generation(self.generation).is_some()
        {
            self.compacted.store(true, Ordering::Release);
            let _ = try_finalize_compact_recovery_without_await(self.generation);
            return;
        }
        if self.finalized.load(Ordering::Acquire) {
            unregister_full_snapshot_generation(self.generation);
            return;
        }
        self.mark_admission_closed();
        let _ = self.shutdown_tx.send(true);
        let task = {
            let mut task = match self.task.lock() {
                Ok(task) => task,
                Err(poisoned) => poisoned.into_inner(),
            };
            task.take()
        };
        if let Some(task) = task {
            task.abort();
        }
        let durable = if self.committed.load(Ordering::Acquire) {
            emit_final_snapshot_to_spool(
                &self.accumulator,
                &self.runtime,
                &self.config,
                &self.node_id,
                &self.emission_lock,
            )
        } else {
            true
        };
        if durable {
            if compact_recovery_for_generation(self.generation).is_some() {
                self.compacted.store(true, Ordering::Release);
                let _ = try_finalize_compact_recovery_without_await(self.generation);
            } else {
                self.finalized.store(true, Ordering::Release);
                unregister_full_snapshot_generation(self.generation);
            }
        } else if self.committed.load(Ordering::Acquire) {
            self.compact_failed_finalization();
            let _ = try_finalize_compact_recovery_without_await(self.generation);
        }
        invalidate_status_cache();
    }
}

impl Drop for SnapshotLifecycle {
    fn drop(&mut self) {
        let task = match self.task.get_mut() {
            Ok(task) => task,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(task) = task.take() {
            task.abort();
        }
    }
}

/// Fixed-cardinality process totals. No policy IDs, retired runtimes, payloads,
/// or credentials are retained. Late completions update these same atomics.
static PROCESS_METRICS: OnceLock<SinkMetrics> = OnceLock::new();

fn process_metrics() -> &'static SinkMetrics {
    PROCESS_METRICS.get_or_init(SinkMetrics::default)
}

#[derive(Default)]
struct SinkCounter {
    value: AtomicU64,
    process: Option<&'static SinkCounter>,
}

impl SinkCounter {
    fn load(&self, ordering: Ordering) -> u64 {
        self.value.load(ordering)
    }

    fn fetch_add(&self, value: u64, ordering: Ordering) -> u64 {
        if let Some(process) = self.process {
            process.value.fetch_add(value, ordering);
        }
        self.value.fetch_add(value, ordering)
    }
}

struct SinkMetrics {
    per_event_dropped_total: SinkCounter,
    per_event_persisted_total: SinkCounter,
    per_event_received_total: SinkCounter,
    events_enqueued_total: SinkCounter,
    events_exported_total: SinkCounter,
    failures_total: SinkCounter,
    failure_reasons: FailureReasonCounters,
    /// Observed queue depth at/above the high-water mark (telemetry only).
    queue_high_water_hits_total: SinkCounter,
    /// High-water events whose durable spool-delivery handoff actually accepted
    /// the job. Saturation/closure of the delivery queue is counted by spool
    /// loss metrics instead.
    queue_high_water_diversions_total: SinkCounter,
    /// Events lost because the bounded in-memory channel was actually full and
    /// no durable overflow path accepted ownership. Never incremented for
    /// shutdown/unavailable admission.
    queue_full_drops_total: SinkCounter,
    queue_byte_budget_exhausted_total: SinkCounter,
    spool_drops_total: SinkCounter,
    spool_available: AtomicBool,
    spool_prepare_failures_total: SinkCounter,
    spool_jobs_enqueued_total: SinkCounter,
    spool_jobs_written_total: SinkCounter,
    spool_jobs_lost_total: SinkCounter,
    spool_events_lost_total: SinkCounter,
    /// HTTP attempts made by bounded streaming replay, including isolation
    /// children after a permanent batch rejection.
    spool_replay_attempts_total: SinkCounter,
    /// Rejected rows durably handed to the private dead-letter payload store.
    spool_dead_letter_rows_total: SinkCounter,
    /// Retained spool records this identity does not own: namespaces orphaned
    /// by a destination/configuration change. Never
    /// replayed, never deleted; reported so operators can reconcile them.
    spool_unbound_files: AtomicU64,
    spool_unbound_namespaces: AtomicU64,
    snapshot_emits_total: SinkCounter,
    snapshot_overflow_spooled_total: SinkCounter,
    snapshot_overflow_pending_total: SinkCounter,
    snapshot_cardinality_rejections_total: SinkCounter,
    /// Snapshot charges whose record hook ran after this generation closed
    /// snapshot admission (reload retirement or shutdown), so they were never
    /// accumulated or spooled (issue #7112).
    snapshot_late_charges_dropped_total: SinkCounter,
    last_success_at: AtomicI64,
    last_failure_at: AtomicI64,
    last_replay_at: AtomicI64,
    last_failure_reason: RwLock<Option<String>>,
    last_spool_job_warn_at: AtomicI64,
    latency: LatencyHistogram,
    process_totals: bool,
}

impl Default for SinkMetrics {
    fn default() -> Self {
        Self {
            per_event_dropped_total: SinkCounter::default(),
            per_event_persisted_total: SinkCounter::default(),
            per_event_received_total: SinkCounter::default(),
            events_enqueued_total: SinkCounter::default(),
            events_exported_total: SinkCounter::default(),
            failures_total: SinkCounter::default(),
            failure_reasons: FailureReasonCounters::default(),
            queue_high_water_hits_total: SinkCounter::default(),
            queue_high_water_diversions_total: SinkCounter::default(),
            queue_full_drops_total: SinkCounter::default(),
            queue_byte_budget_exhausted_total: SinkCounter::default(),
            spool_drops_total: SinkCounter::default(),
            spool_available: AtomicBool::new(false),
            spool_prepare_failures_total: SinkCounter::default(),
            spool_jobs_enqueued_total: SinkCounter::default(),
            spool_jobs_written_total: SinkCounter::default(),
            spool_jobs_lost_total: SinkCounter::default(),
            spool_events_lost_total: SinkCounter::default(),
            spool_replay_attempts_total: SinkCounter::default(),
            spool_dead_letter_rows_total: SinkCounter::default(),
            spool_unbound_files: AtomicU64::new(0),
            spool_unbound_namespaces: AtomicU64::new(0),
            snapshot_emits_total: SinkCounter::default(),
            snapshot_overflow_spooled_total: SinkCounter::default(),
            snapshot_overflow_pending_total: SinkCounter::default(),
            snapshot_cardinality_rejections_total: SinkCounter::default(),
            snapshot_late_charges_dropped_total: SinkCounter::default(),
            last_success_at: AtomicI64::new(0),
            last_failure_at: AtomicI64::new(0),
            last_replay_at: AtomicI64::new(0),
            last_failure_reason: RwLock::new(None),
            last_spool_job_warn_at: AtomicI64::new(0),
            latency: LatencyHistogram::default(),
            process_totals: false,
        }
    }
}

impl SinkMetrics {
    fn event_counts(&self) -> (u64, u64, u64, u64) {
        let persisted = self.per_event_persisted_total.load(Ordering::Relaxed);
        let dropped = self.per_event_dropped_total.load(Ordering::Relaxed);
        let received = self.per_event_received_total.load(Ordering::Relaxed);
        let pending = received.saturating_sub(persisted).saturating_sub(dropped);
        (received, persisted, dropped, pending)
    }

    fn event_accounting(&self) -> Value {
        let (received, persisted, dropped, pending) = self.event_counts();
        serde_json::json!({
            "received_total": received,
            "persisted_total": persisted,
            "dropped_total": dropped,
            "pending": pending,
        })
    }

    fn with_process_totals() -> Self {
        let mut metrics = Self {
            process_totals: true,
            ..Self::default()
        };
        let process = process_metrics();
        metrics.per_event_dropped_total.process = Some(&process.per_event_dropped_total);
        metrics.per_event_persisted_total.process = Some(&process.per_event_persisted_total);
        metrics.per_event_received_total.process = Some(&process.per_event_received_total);
        metrics.events_enqueued_total.process = Some(&process.events_enqueued_total);
        metrics.events_exported_total.process = Some(&process.events_exported_total);
        metrics.failures_total.process = Some(&process.failures_total);
        metrics.queue_high_water_hits_total.process = Some(&process.queue_high_water_hits_total);
        metrics.queue_high_water_diversions_total.process =
            Some(&process.queue_high_water_diversions_total);
        metrics.queue_full_drops_total.process = Some(&process.queue_full_drops_total);
        metrics.queue_byte_budget_exhausted_total.process =
            Some(&process.queue_byte_budget_exhausted_total);
        metrics.spool_drops_total.process = Some(&process.spool_drops_total);
        metrics.spool_prepare_failures_total.process = Some(&process.spool_prepare_failures_total);
        metrics.spool_jobs_enqueued_total.process = Some(&process.spool_jobs_enqueued_total);
        metrics.spool_jobs_written_total.process = Some(&process.spool_jobs_written_total);
        metrics.spool_jobs_lost_total.process = Some(&process.spool_jobs_lost_total);
        metrics.spool_events_lost_total.process = Some(&process.spool_events_lost_total);
        metrics.spool_replay_attempts_total.process = Some(&process.spool_replay_attempts_total);
        metrics.spool_dead_letter_rows_total.process = Some(&process.spool_dead_letter_rows_total);
        metrics.snapshot_emits_total.process = Some(&process.snapshot_emits_total);
        metrics.snapshot_overflow_spooled_total.process =
            Some(&process.snapshot_overflow_spooled_total);
        metrics.snapshot_overflow_pending_total.process =
            Some(&process.snapshot_overflow_pending_total);
        metrics.snapshot_cardinality_rejections_total.process =
            Some(&process.snapshot_cardinality_rejections_total);
        metrics.snapshot_late_charges_dropped_total.process =
            Some(&process.snapshot_late_charges_dropped_total);
        metrics.failure_reasons.network.process = Some(&process.failure_reasons.network);
        metrics.failure_reasons.http_4xx.process = Some(&process.failure_reasons.http_4xx);
        metrics.failure_reasons.http_5xx.process = Some(&process.failure_reasons.http_5xx);
        metrics.failure_reasons.serialize.process = Some(&process.failure_reasons.serialize);
        metrics.failure_reasons.tls.process = Some(&process.failure_reasons.tls);
        metrics.failure_reasons.timeout.process = Some(&process.failure_reasons.timeout);
        metrics
    }

    fn record_spool_job_loss(&self, events: u64, reason: &'static str) {
        self.spool_jobs_lost_total.fetch_add(1, Ordering::Relaxed);
        self.spool_events_lost_total
            .fetch_add(events, Ordering::Relaxed);
        let lost = self.spool_jobs_lost_total.load(Ordering::Relaxed);
        let now = unix_timestamp_seconds();
        let last = self.last_spool_job_warn_at.load(Ordering::Relaxed);
        let should_warn = (lost == 1 || lost.is_multiple_of(SPOOL_JOB_WARN_EVERY))
            && now.saturating_sub(last) >= SPOOL_WARN_INTERVAL_SECS
            && self
                .last_spool_job_warn_at
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok();
        if should_warn {
            warn!(
                plugin = PLUGIN_NAME,
                reason,
                jobs_lost_total = lost,
                events_lost_total = self.spool_events_lost_total.load(Ordering::Relaxed),
                "Chargeback sink spool delivery job was dropped (rate-limited)"
            );
        }
        invalidate_status_cache();
    }
}

#[derive(Default)]
struct FailureReasonCounters {
    network: SinkCounter,
    http_4xx: SinkCounter,
    http_5xx: SinkCounter,
    serialize: SinkCounter,
    tls: SinkCounter,
    timeout: SinkCounter,
}

#[derive(Debug, Clone, Copy)]
enum FailureReason {
    Network,
    Http4xx,
    Http5xx,
    Serialize,
    Tls,
    Timeout,
}

impl FailureReason {
    fn as_str(self) -> &'static str {
        match self {
            FailureReason::Network => "network",
            FailureReason::Http4xx => "http_4xx",
            FailureReason::Http5xx => "http_5xx",
            FailureReason::Serialize => "serialize",
            FailureReason::Tls => "tls",
            FailureReason::Timeout => "timeout",
        }
    }
}

impl SinkMetrics {
    fn record_failure(&self, reason: FailureReason, detail: impl Into<String>) {
        self.failures_total.fetch_add(1, Ordering::Relaxed);
        match reason {
            FailureReason::Network => self.failure_reasons.network.fetch_add(1, Ordering::Relaxed),
            FailureReason::Http4xx => self
                .failure_reasons
                .http_4xx
                .fetch_add(1, Ordering::Relaxed),
            FailureReason::Http5xx => self
                .failure_reasons
                .http_5xx
                .fetch_add(1, Ordering::Relaxed),
            FailureReason::Serialize => self
                .failure_reasons
                .serialize
                .fetch_add(1, Ordering::Relaxed),
            FailureReason::Tls => self.failure_reasons.tls.fetch_add(1, Ordering::Relaxed),
            FailureReason::Timeout => self.failure_reasons.timeout.fetch_add(1, Ordering::Relaxed),
        };
        self.last_failure_at
            .store(unix_timestamp_seconds(), Ordering::Relaxed);
        if let Ok(mut slot) = self.last_failure_reason.write() {
            *slot = Some(bound_string(&detail.into(), MAX_METADATA_FIELD_LEN));
        }
        invalidate_status_cache();
    }

    fn record_success(&self, event_count: usize, elapsed: Duration) {
        self.events_exported_total
            .fetch_add(event_count as u64, Ordering::Relaxed);
        self.last_success_at
            .store(unix_timestamp_seconds(), Ordering::Relaxed);
        self.latency.observe(elapsed.as_secs_f64());
        if self.process_totals {
            process_metrics().latency.observe(elapsed.as_secs_f64());
        }
        invalidate_status_cache();
    }
}

struct LatencyHistogram {
    buckets: &'static [f64],
    counts: Vec<AtomicU64>,
    sum_bits: AtomicU64,
    count: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        const BUCKETS: &[f64] = &[
            0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
        ];
        Self {
            buckets: BUCKETS,
            counts: BUCKETS.iter().map(|_| AtomicU64::new(0)).collect(),
            sum_bits: AtomicU64::new(0f64.to_bits()),
            count: AtomicU64::new(0),
        }
    }
}

impl LatencyHistogram {
    fn observe(&self, seconds: f64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        add_f64_atomic(&self.sum_bits, seconds);
        for (idx, bucket) in self.buckets.iter().enumerate() {
            if seconds <= *bucket {
                self.counts[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[derive(Clone)]
struct ClickHouseFlushConfig {
    http: ClickHouseHttpClient,
    /// Complete INSERT URL, including the `database`/`query` parameters and
    /// every operator `insert_query_params` pair. Used **only** to build the
    /// outbound request.
    insert_url: String,
    /// Structurally redacted rendering of [`Self::insert_url`] for every
    /// diagnostic surface. Credential-bearing `insert_query_params` names are
    /// already rejected at validation, but arbitrary values remain admitted, so
    /// no diagnostic ever renders the query string.
    redacted_insert_url: String,
    username: Option<String>,
    password: Option<String>,
    timeout: Duration,
    metrics: Arc<SinkMetrics>,
    /// Retained-byte ceiling the JSONEachRow request body is charged to. The
    /// queued `ChargeEvent`s already hold a per-instance lease; the serialized
    /// body is a second attacker-shaped copy that coexists with them.
    ceiling: &'static RetainedByteCeiling,
    /// Compiled charge-event projection for the emitted representation.
    /// `None` keeps the native JSONEachRow rows byte-for-byte.
    projection: Option<Arc<ChargeEventProjection>>,
}

#[derive(Clone)]
enum ClickHouseHttpClient {
    Shared(Box<PluginHttpClient>),
    Dedicated(DedicatedPluginClient),
}

impl ClickHouseHttpClient {
    /// Send the INSERT while keeping the complete URL out of diagnostics.
    ///
    /// The shared-client arm routes through `execute_with_redacted_url` so the
    /// literal-IP egress denial, retry, and slow-call warnings emitted inside
    /// `PluginHttpClient` record `redacted_url` instead of the INSERT URL. The
    /// dedicated custom-TLS arm emits no diagnostics of its own; its
    /// `reqwest::Error` is reduced to a fixed [`FailureReason`] by the caller
    /// and never rendered, so the URL cannot reach a log line there either.
    async fn execute(
        &self,
        request: reqwest::RequestBuilder,
        redacted_url: &str,
    ) -> Result<reqwest::Response, reqwest::Error> {
        match self {
            ClickHouseHttpClient::Shared(client) => {
                client
                    .execute_with_redacted_url(request, PLUGIN_NAME, redacted_url)
                    .await
            }
            ClickHouseHttpClient::Dedicated(_) => request.send().await,
        }
    }
}

impl ApiChargebackSink {
    pub fn new(
        raw_config: &Value,
        http_client: PluginHttpClient,
        namespace: &str,
    ) -> Result<Self, String> {
        Self::new_with_config_id(raw_config, http_client, namespace, None)
    }

    /// Construct with an optional stable plugin-config resource id.
    ///
    /// `plugin_config_id` partitions accepted-generation status/metrics across
    /// sibling sink instances. Blank supplied ids fail closed. `None` uses
    /// [`DEFAULT_PLUGIN_CONFIG_ID`] for standalone validation/tests.
    pub fn new_with_config_id(
        raw_config: &Value,
        http_client: PluginHttpClient,
        namespace: &str,
        plugin_config_id: Option<&str>,
    ) -> Result<Self, String> {
        if !raw_config.is_object() {
            return Err(format!("{PLUGIN_NAME}: `config` must be an object"));
        }
        // Compile / resolve once here — never on a flush path. `schema_ref`
        // keeps the global-first lifecycle and fails closed when the named
        // definition is missing or is not representable for charge events.
        let projection = match resolve_schema(
            raw_config,
            PLUGIN_NAME,
            SchemaCapabilities::API_CHARGEBACK_SINK,
        )? {
            Some(schema) => Some(Arc::new(ChargeEventProjection::new(schema)?)),
            None => None,
        };

        let plugin_config_id = match plugin_config_id {
            Some(id) if id.trim().is_empty() => {
                return Err(format!(
                    "{PLUGIN_NAME}: plugin config id must be a non-empty stable identity"
                ));
            }
            Some(id) => Arc::<str>::from(id),
            None => Arc::<str>::from(DEFAULT_PLUGIN_CONFIG_ID),
        };

        let config: ApiChargebackSinkConfig =
            serde_path_to_error::deserialize(raw_config.clone()).map_err(config_decode_error)?;
        validate_config(&config)?;
        let pricing = PricingConfig::from_config(raw_config, PLUGIN_NAME)?;
        if !pricing.has_any_pricing() {
            return Err(format!(
                "{PLUGIN_NAME}: at least one of `pricing_tiers`, `bandwidth_pricing`, or \
                 `stream_connection_pricing` must be configured"
            ));
        }

        let parsed_url = parse_clickhouse_url(&config.clickhouse.url)?;
        warn_ignored_clickhouse_url_components(&parsed_url);
        // The ClickHouse sink builds a dedicated client, so screen a literal-IP
        // clickhouse.url against the egress policy at config-load (the shared
        // DNS-cache screen still applies at send time).
        crate::plugins::utils::log_helpers::screen_url_host_egress(
            PLUGIN_NAME,
            "clickhouse.url",
            &parsed_url,
            http_client.backend_allow_ips(),
        )?;

        let ferrum_namespace = if namespace.trim().is_empty() {
            Arc::<str>::from(DEFAULT_FERRUM_NAMESPACE)
        } else {
            Arc::<str>::from(namespace.trim())
        };

        Ok(Self {
            pricing,
            config: Arc::new(config),
            projection,
            node_id: Arc::<str>::from(resolve_node_id()),
            plugin_config_id,
            ferrum_namespace,
            http_client,
            runtime: OnceLock::new(),
            snapshot_accumulator: OnceLock::new(),
            snapshot_lifecycle: OnceLock::new(),
            background_tasks: Mutex::new(Vec::new()),
            start_lock: Mutex::new(()),
        })
    }

    fn activate(&self) -> Result<(), String> {
        // Fallible setup first. Staged workers share one commit gate and stay
        // dormant until commit_background_tasks; ACTIVE_SINKS stays unpublished.
        let parsed_url = parse_clickhouse_url(&self.config.clickhouse.url)?;
        let endpoint = sanitized_endpoint(&parsed_url);
        // Diagnostic rendering for the JWT-authenticated status surface.
        // `endpoint` keeps the URL path because the spool owner digest is a
        // stable durable identity, but a ClickHouse URL path can itself carry a
        // reusable credential and the admin plugin-config projection already
        // withholds it from non-admin readers. Status therefore renders the
        // structural `scheme://host:port/redacted` form every other
        // HTTP-backed sink uses, so no reader recovers a path token the config
        // read path redacts (GHSA-wq9r-g773-7c4q).
        let status_endpoint = redacted_endpoint_url(&parsed_url);
        let insert_url = build_insert_url(&parsed_url, &self.config.clickhouse);
        // Structural, not substring: nothing from the INSERT query string is
        // copied into the diagnostic rendering.
        let redacted_insert_url = redacted_endpoint_url(&parsed_url);
        let password = resolve_password_ref(self.config.clickhouse.password_ref.as_deref())?;
        let http = build_clickhouse_http_client(&self.config.clickhouse, &self.http_client)?;
        // Spool replay shares the live delivery client and its connection pool,
        // exactly as the default (shared plugin client) arm always has. A clone
        // of the dedicated custom-TLS client shares its pool and CRL rotation,
        // so the TLS files are read and their warnings logged once per
        // activation (issue #7112).
        let replay_http = self.config.spool.enabled.then(|| http.clone());
        let metrics = Arc::new(SinkMetrics::with_process_totals());
        let generation = NEXT_SINK_GENERATION.fetch_add(1, Ordering::Relaxed);
        let spool = if self.config.spool.enabled {
            // Ownership binds the stable plugin-config id, the Ferrum namespace
            // (ledger), the sanitized ClickHouse endpoint, and the destination
            // schema. `endpoint` is credential-free by construction, so nothing
            // secret reaches a path, a manifest, or a log line.
            let owner = SpoolOwner::new(
                Arc::clone(&self.plugin_config_id),
                Arc::clone(&self.ferrum_namespace),
                endpoint.clone(),
                self.config.clickhouse.database.clone(),
                self.config.clickhouse.table.clone(),
                Arc::clone(&self.node_id),
            );
            Some(Arc::new(SpoolManager::new(
                self.config.spool.clone(),
                owner,
                generation,
                SpoolManagerOptions {
                    metrics: Arc::clone(&metrics),
                    stale_temp_age_secs: STALE_TEMP_AGE_SECS,
                    claim_lease_secs: spool_claim_lease_secs(&self.config),
                    fs_ops: SpoolFsOps::REAL,
                    ceiling: process_ceiling(),
                    projection: self.projection.clone(),
                },
            )?))
        } else {
            None
        };

        let flush_config = ClickHouseFlushConfig {
            http,
            insert_url: insert_url.clone(),
            redacted_insert_url: redacted_insert_url.clone(),
            username: self.config.clickhouse.username.clone(),
            password,
            timeout: Duration::from_millis(self.config.clickhouse.timeout_ms),
            metrics: Arc::clone(&metrics),
            ceiling: process_ceiling(),
            projection: self.projection.clone(),
        };

        let snapshot_events_are_pre_spooled = self.config.mode == SinkMode::Snapshot;
        let high_water_metrics = Arc::clone(&metrics);
        let (commit_tx, commit_rx) = watch::channel(false);
        let spool_enqueue = spool.as_ref().map(|spool_manager| {
            start_spool_delivery(
                Arc::clone(spool_manager),
                Arc::clone(&metrics),
                self.config.spool.delivery_queue_capacity,
                commit_tx.subscribe(),
            )
        });
        let failed_enqueue = spool_enqueue.clone();
        // Install diversion only when a durable owner exists. Without spool,
        // high water is telemetry-only and the bounded channel remains usable
        // until it is actually full (issue #3038).
        let on_overflow: Option<
            Arc<dyn Fn(QueuedChargeEvent, &'static str) -> bool + Send + Sync>,
        > = spool_enqueue.as_ref().map(|overflow_enqueue| {
            let overflow_metrics = Arc::clone(&metrics);
            let overflow_enqueue = Arc::clone(overflow_enqueue);
            Arc::new(move |queued: QueuedChargeEvent, reason: &'static str| {
                if snapshot_events_are_pre_spooled {
                    // Snapshot charges are already durably owned; acknowledge
                    // ownership without counting a fresh high-water diversion.
                    // Their `PendingCharge` was created already settled, so
                    // dropping it here cannot report billing loss either.
                    invalidate_status_cache();
                    return true;
                }
                let accepted = overflow_enqueue.try_enqueue(Arc::new(vec![queued]));
                if accepted && reason == "queue high water" {
                    overflow_metrics
                        .queue_high_water_diversions_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                invalidate_status_cache();
                accepted
            }) as Arc<dyn Fn(QueuedChargeEvent, &'static str) -> bool + Send + Sync>
        });
        let hooks = LoggerHooks {
            on_failed_batch: Some(Arc::new(
                move |batch: Arc<Vec<QueuedChargeEvent>>, error| {
                    if snapshot_events_are_pre_spooled {
                        // The spool already owns every row in this batch, and
                        // each carries an already-settled `PendingCharge`, so
                        // a failed delivery is not a loss to re-own or report.
                        return true;
                    }
                    if let Some(enqueue) = failed_enqueue.as_ref() {
                        // Terminal failure receives the shared batch handle; spool
                        // ownership continues under the same Arc without cloning
                        // ChargeEvent records.
                        enqueue.try_enqueue(batch)
                    } else {
                        warn_sampled!(
                            plugin = PLUGIN_NAME,
                            error = %error,
                            "Chargeback sink export failed and spool is disabled; batch was lost"
                        );
                        false
                    }
                },
            )),
            on_overflow,
            on_high_water: Some(Arc::new(move |_, _| {
                high_water_metrics
                    .queue_high_water_hits_total
                    .fetch_add(1, Ordering::Relaxed);
                invalidate_status_cache();
            })),
            high_watermark_percent: 80,
        };

        let logger = BatchingLogger::spawn_with_hooks_on_commit_gate(
            BatchConfig {
                batch_size: self.config.batch.size,
                flush_interval: Duration::from_millis(self.config.batch.flush_interval_ms),
                buffer_capacity: self.config.batch.buffer_capacity,
                // Honor the advertised retry schema: bounded exponential
                // backoff from initial_delay_ms up to max_delay_ms, with
                // optional full jitter (finding #77).
                retry: RetryPolicy {
                    max_attempts: self.config.retry.max_attempts,
                    delay: Duration::from_millis(self.config.retry.initial_delay_ms),
                    max_delay: Duration::from_millis(self.config.retry.max_delay_ms),
                    jitter: self.config.retry.jitter,
                },
                plugin_name: PLUGIN_NAME,
            },
            hooks,
            commit_tx,
            commit_rx,
            {
                let flush_config = flush_config.clone();
                move |batch: Arc<Vec<QueuedChargeEvent>>| {
                    let flush_config = flush_config.clone();
                    async move { send_batch(&flush_config, &batch).await }
                }
            },
        );

        let byte_budget = Arc::new(ByteBudget::new_observability(
            PLUGIN_NAME,
            self.config
                .batch
                .buffer_max_bytes
                .max(MAX_CHARGE_EVENT_BYTES),
        ));
        let runtime = Arc::new(SinkRuntime {
            plugin_config_id: Arc::clone(&self.plugin_config_id),
            generation,
            summary: SinkSummary {
                mode: self.config.mode,
                pricing_version: self.config.pricing_version.clone(),
                endpoint: status_endpoint,
                database: self.config.clickhouse.database.clone(),
                table: self.config.clickhouse.table.clone(),
                batch_size: self.config.batch.size,
                flush_interval_ms: self.config.batch.flush_interval_ms,
                retry_max_attempts: self.config.retry.max_attempts,
                retry_initial_delay_ms: self.config.retry.initial_delay_ms,
                retry_max_delay_ms: self.config.retry.max_delay_ms,
                retry_jitter: self.config.retry.jitter,
            },
            logger,
            byte_budget,
            metrics,
            spool,
            spool_delivery: spool_enqueue,
        });

        let mut background_tasks = Vec::new();
        if let (Some(spool), Some(replay_http)) = (runtime.spool.clone(), replay_http) {
            background_tasks.push(start_spool_replayer(
                Arc::clone(&spool),
                ClickHouseFlushConfig {
                    http: replay_http,
                    insert_url,
                    redacted_insert_url,
                    username: self.config.clickhouse.username.clone(),
                    password: flush_config.password.clone(),
                    timeout: Duration::from_millis(self.config.clickhouse.timeout_ms),
                    metrics: Arc::clone(&runtime.metrics),
                    ceiling: process_ceiling(),
                    projection: self.projection.clone(),
                },
                self.config.batch.size,
                self.config.spool.replay_interval_secs,
                runtime.logger.commit_sender().subscribe(),
            ));
        }

        let snapshot_lifecycle = if self.config.mode == SinkMode::Snapshot {
            if pending_finalization_budget_exceeded() {
                return Err(format!(
                    "{PLUGIN_NAME}: refusing new snapshot generation while pending finalization recovery budget is exhausted ({SNAPSHOT_FINALIZATION_RECOVERY_POLICY})"
                ));
            }
            let accumulator = Arc::new(SnapshotAccumulator::with_limits_and_shards(
                self.config.snapshot.max_entries,
                self.config.snapshot.max_retained_bytes,
                self.http_client.pool_shard_amount(),
            ));
            let emission_lock = Arc::new(Mutex::new(()));
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let task = start_snapshot_task(
                Arc::clone(&accumulator),
                Arc::clone(&runtime),
                Arc::clone(&self.config),
                Arc::clone(&self.node_id),
                runtime.logger.commit_sender().subscribe(),
                shutdown_rx,
                Arc::clone(&emission_lock),
            );
            Some(Arc::new(SnapshotLifecycle {
                generation: runtime.generation,
                runtime: Arc::clone(&runtime),
                accumulator,
                config: Arc::clone(&self.config),
                node_id: Arc::clone(&self.node_id),
                // The cache atomically publishes this staged instance just
                // before commit_background_tasks runs. Admission must already
                // be ready for readers that observe that new cache snapshot;
                // external workers and spool activity remain commit-gated.
                accepting: AtomicBool::new(true),
                in_flight: AtomicUsize::new(0),
                committed: AtomicBool::new(false),
                finalized: AtomicBool::new(false),
                compacted: AtomicBool::new(false),
                closed_at_secs: AtomicI64::new(0),
                shutdown_tx,
                task: Mutex::new(Some(task)),
                emission_lock,
                finalize_lock: AsyncMutex::new(()),
            }))
        } else {
            None
        };

        // Stage ownership. Abort every staged task on any failure so infinite
        // replayer/snapshot loops cannot outlive a rejected activation. The
        // BatchingLogger is owned by `runtime` and is not published to
        // ACTIVE_SINKS until commit succeeds; dropping `runtime` cancels its
        // commit gate. ACTIVE_SINKS is published only after `self.runtime` is set.
        let abort_tasks = |tasks: &mut Vec<tokio::task::JoinHandle<()>>| {
            for task in tasks.drain(..) {
                task.abort();
            }
        };

        let mut owned_tasks = match self.background_tasks.lock() {
            Ok(guard) => guard,
            Err(_) => {
                abort_tasks(&mut background_tasks);
                if let Some(lifecycle) = snapshot_lifecycle.as_ref() {
                    lifecycle.finalize_without_await();
                }
                return Err(format!(
                    "{PLUGIN_NAME}: background task lock poisoned; refusing to start"
                ));
            }
        };

        *owned_tasks = std::mem::take(&mut background_tasks);

        if let Some(lifecycle) = snapshot_lifecycle.as_ref()
            && self
                .snapshot_accumulator
                .set(Arc::clone(&lifecycle.accumulator))
                .is_err()
        {
            abort_tasks(&mut owned_tasks);
            lifecycle.finalize_without_await();
            return Err(format!(
                "{PLUGIN_NAME}: snapshot accumulator already activated; refusing duplicate start"
            ));
        }

        if self.runtime.set(Arc::clone(&runtime)).is_err() {
            abort_tasks(&mut owned_tasks);
            if let Some(lifecycle) = snapshot_lifecycle.as_ref() {
                lifecycle.finalize_without_await();
            }
            return Err(format!(
                "{PLUGIN_NAME}: runtime already activated; refusing duplicate start"
            ));
        }

        if let Some(lifecycle) = snapshot_lifecycle
            && let Err(lifecycle) = self.snapshot_lifecycle.set(lifecycle)
        {
            abort_tasks(&mut owned_tasks);
            lifecycle.finalize_without_await();
            return Err(format!(
                "{PLUGIN_NAME}: snapshot lifecycle already activated; refusing duplicate start"
            ));
        }

        Ok(())
    }

    fn enqueue(&self, event: ChargeEvent) {
        let Some(runtime) = self.runtime.get() else {
            return;
        };
        enqueue_charge_event(runtime, event);
    }

    /// Whether this instance currently owns a published slot in the
    /// process-global accepted-generation registry. Staging
    /// (`start_background_tasks`) must leave this false; only
    /// [`Plugin::commit_background_tasks`] publishes ownership.
    pub fn owns_active_sink(&self) -> bool {
        let Some(runtime) = self.runtime.get() else {
            return false;
        };
        active_sinks()
            .load_full()
            .get(runtime.plugin_config_id.as_ref())
            .is_some_and(|published| Arc::ptr_eq(published, runtime))
    }

    /// Accepted observability generation for this instance, if activated.
    pub fn active_generation(&self) -> Option<u64> {
        self.runtime.get().map(|runtime| runtime.generation)
    }

    /// Stable plugin-config id used for observability identity.
    pub fn plugin_config_id(&self) -> &str {
        &self.plugin_config_id
    }

    pub(crate) fn snapshot_accumulator_for_tests(&self) -> Option<Arc<SnapshotAccumulator>> {
        self.snapshot_accumulator.get().cloned()
    }

    pub(crate) async fn finalize_snapshot_for_tests(&self) -> Option<bool> {
        let lifecycle = self.snapshot_lifecycle.get()?;
        Some(
            lifecycle
                .finalize_attempt(Instant::now() + SNAPSHOT_FINALIZE_TIMEOUT)
                .await,
        )
    }

    pub(crate) async fn finalize_snapshot_with_held_admission_for_tests(
        &self,
        timeout: Duration,
    ) -> Option<bool> {
        let lifecycle = self.snapshot_lifecycle.get()?;
        let _admission = lifecycle.admit()?;
        Some(lifecycle.finalize_attempt(Instant::now() + timeout).await)
    }

    pub(crate) fn snapshot_finalized_for_tests(&self) -> Option<bool> {
        self.snapshot_lifecycle
            .get()
            .map(|lifecycle| lifecycle.finalized.load(Ordering::Acquire))
    }

    pub(crate) fn snapshot_generation_registered_for_tests(&self) -> Option<bool> {
        let lifecycle = self.snapshot_lifecycle.get()?;
        let generations = match active_snapshot_finalizations().lock() {
            Ok(generations) => generations,
            Err(poisoned) => poisoned.into_inner(),
        };
        Some(match generations.get(&lifecycle.generation) {
            Some(PendingSnapshotFinalization::Full(registered)) => {
                Arc::ptr_eq(registered, lifecycle)
            }
            Some(PendingSnapshotFinalization::Compact(_)) => false,
            None => false,
        })
    }

    /// Force Full→Compact transfer for adversarial recovery tests.
    pub(crate) fn force_compact_snapshot_finalization_for_tests(&self) -> bool {
        let Some(lifecycle) = self.snapshot_lifecycle.get() else {
            return false;
        };
        lifecycle.compact_failed_finalization();
        lifecycle.compacted.load(Ordering::Acquire)
            || compact_recovery_for_generation(lifecycle.generation).is_some()
    }

    /// True when this generation is retained as compact durable recovery.
    pub(crate) fn snapshot_compact_recovery_registered_for_tests(&self) -> Option<bool> {
        let lifecycle = self.snapshot_lifecycle.get()?;
        Some(compact_recovery_for_generation(lifecycle.generation).is_some())
    }

    pub(crate) fn emit_snapshot_tick_for_tests(&self) -> Option<Result<usize, String>> {
        let lifecycle = self.snapshot_lifecycle.get()?;
        Some(emit_periodic_snapshot(
            &lifecycle.accumulator,
            &lifecycle.runtime,
            &lifecycle.config,
            &lifecycle.node_id,
            &lifecycle.emission_lock,
        ))
    }

    /// Drive one snapshot cardinality overflow charge through the non-blocking
    /// delivery path for tests. Returns false when no snapshot lifecycle exists.
    pub(crate) fn spool_snapshot_overflow_for_tests(&self, event: ChargeEvent) -> bool {
        let Some(lifecycle) = self.snapshot_lifecycle.get() else {
            return false;
        };
        spool_snapshot_overflow_event(lifecycle, event);
        true
    }

    /// Abort the owned spool-delivery worker so tests can prove queued snapshot
    /// overflow ownership re-stages on teardown before durable processing.
    pub(crate) fn abort_spool_delivery_for_tests(&self) -> bool {
        let Some(runtime) = self.runtime.get() else {
            return false;
        };
        let Some(delivery) = runtime.spool_delivery.as_ref() else {
            return false;
        };
        delivery.worker.abort();
        true
    }

    /// Snapshot overflow counters `(spooled, pending, cardinality_rejections)`
    /// for the live generation; lets tests poll async durable-handoff outcomes.
    pub(crate) fn snapshot_overflow_counters_for_tests(&self) -> Option<(u64, u64, u64)> {
        let lifecycle = self.snapshot_lifecycle.get()?;
        let metrics = &lifecycle.runtime.metrics;
        Some((
            metrics
                .snapshot_overflow_spooled_total
                .load(Ordering::Relaxed),
            metrics
                .snapshot_overflow_pending_total
                .load(Ordering::Relaxed),
            metrics
                .snapshot_cardinality_rejections_total
                .load(Ordering::Relaxed),
        ))
    }

    /// Prove compaction refuses while an admission guard is held and succeeds
    /// after the admitted hook drains. Returns
    /// `(refused_while_admitted, compacted_after_drain)`.
    pub(crate) fn compact_refuses_while_admitted_then_succeeds_for_tests(
        &self,
    ) -> Option<(bool, bool)> {
        let lifecycle = self.snapshot_lifecycle.get()?;
        lifecycle.commit();
        let refused_while_held = {
            let _admission = lifecycle.admit()?;
            lifecycle.compact_failed_finalization();
            !lifecycle.compacted.load(Ordering::Acquire)
                && compact_recovery_for_generation(lifecycle.generation).is_none()
        };
        // Admission guard dropped; in_flight is now zero. Retry compaction.
        lifecycle.compact_failed_finalization();
        let compacted_after_drain = lifecycle.compacted.load(Ordering::Acquire)
            || compact_recovery_for_generation(lifecycle.generation).is_some();
        Some((refused_while_held, compacted_after_drain))
    }

    /// Prove Full→Compact refuses while an async overflow delivery can still
    /// stage back into the accumulator, then succeeds after delivery ownership
    /// drains.
    pub(crate) fn compact_refuses_while_overflow_delivery_then_succeeds_for_tests(
        &self,
    ) -> Option<(bool, bool)> {
        let lifecycle = self.snapshot_lifecycle.get()?;
        lifecycle.commit();
        lifecycle.accumulator.begin_overflow_delivery();
        lifecycle.compact_failed_finalization();
        let refused_while_held = !lifecycle.compacted.load(Ordering::Acquire)
            && compact_recovery_for_generation(lifecycle.generation).is_none();
        lifecycle.accumulator.finish_overflow_delivery();
        lifecycle.compact_failed_finalization();
        let compacted_after_drain = lifecycle.compacted.load(Ordering::Acquire)
            || compact_recovery_for_generation(lifecycle.generation).is_some();
        Some((refused_while_held, compacted_after_drain))
    }

    /// Drive Full→Compact with a forced measured-payload overshoot so the
    /// fail-closed projection-shortfall branch is exercised.
    ///
    /// Returns `(compacted, overflow_pending_len, periodic_task_alive)` observed
    /// after the attempt. A correct refusal reports
    /// `(false, <what was staged>, true)`: the generation kept the staged
    /// overflow it borrowed and kept its retry mechanism.
    pub(crate) fn compact_projection_shortfall_for_tests(&self) -> Option<(bool, usize, bool)> {
        let lifecycle = self.snapshot_lifecycle.get()?;
        lifecycle.commit();
        let compacted = compact_snapshot_lifecycle_measured(lifecycle, Some(usize::MAX));
        let task_alive = {
            let task = match lifecycle.task.lock() {
                Ok(task) => task,
                Err(poisoned) => poisoned.into_inner(),
            };
            task.is_some()
        };
        Some((
            compacted || compact_recovery_for_generation(lifecycle.generation).is_some(),
            lifecycle.accumulator.overflow_pending_len(),
            task_alive,
        ))
    }

    /// Prove emission and Full→Compact compaction are mutually exclusive owners
    /// of a generation's pending deltas.
    ///
    /// This holds the generation's emission lock — exactly what
    /// `emit_periodic_snapshot` / `emit_final_snapshot_to_spool` hold across
    /// their whole prepare→durable-commit sequence — while a worker thread runs
    /// the entire compaction sequence. Compaction must not be able to reach its
    /// commit while that lock is held, and must complete once it is released.
    ///
    /// Returns `(blocked_while_emission_held, compacted_after_release)`; the
    /// correct observation is `(true, true)`. One mutex guards both directions,
    /// so this equally proves an emission cannot enter compaction's
    /// prepare→publish interval.
    pub(crate) fn compact_excluded_by_emission_lock_for_tests(
        &self,
        hold: Duration,
    ) -> Option<(bool, bool)> {
        let lifecycle = Arc::clone(self.snapshot_lifecycle.get()?);
        lifecycle.commit();
        let started = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let emission_guard = match lifecycle.emission_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let worker = std::thread::spawn({
            let lifecycle = Arc::clone(&lifecycle);
            let started = Arc::clone(&started);
            let finished = Arc::clone(&finished);
            move || {
                started.store(true, Ordering::Release);
                let compacted = compact_snapshot_lifecycle(&lifecycle);
                finished.store(true, Ordering::Release);
                compacted
            }
        });
        // Only assert on blocking once the worker is actually running, so the
        // observation is about the lock rather than thread start-up latency.
        let spin_deadline = Instant::now() + hold;
        while !started.load(Ordering::Acquire) && Instant::now() < spin_deadline {
            std::thread::yield_now();
        }
        let running = started.load(Ordering::Acquire);
        std::thread::sleep(hold);
        let blocked_while_held = running && !finished.load(Ordering::Acquire);
        drop(emission_guard);
        let compacted = worker.join().unwrap_or(false);
        Some((
            blocked_while_held,
            compacted || compact_recovery_for_generation(lifecycle.generation).is_some(),
        ))
    }
}

impl Drop for ApiChargebackSink {
    fn drop(&mut self) {
        if let Some(lifecycle) = self.snapshot_lifecycle.get()
            && !lifecycle.finalized.load(Ordering::Acquire)
        {
            if let Ok(handle) = tokio::runtime::Handle::try_current()
                && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
            {
                let lifecycle = Arc::clone(lifecycle);
                tokio::task::block_in_place(|| {
                    handle.block_on(async move {
                        finalize_snapshot_generation_and_pending(lifecycle).await;
                    });
                });
            } else if let Some(main_handle) = crate::proxy::relay_shards::main_runtime_handle() {
                // Dropped on a `current_thread` relay shard while the serving
                // main multi-thread runtime is active: do not run
                // `finalize_without_await()` inline on the relay event loop
                // (where the snapshot task may still run concurrently on the
                // main runtime). Hand finalization, task abort, and sink
                // unregistration off in order to the main runtime.
                let lifecycle = Arc::clone(lifecycle);
                let tasks: Vec<_> = self
                    .background_tasks
                    .lock()
                    .map(|mut guard| guard.drain(..).collect())
                    .unwrap_or_default();
                let runtime = self.runtime.get().cloned();
                main_handle.spawn(async move {
                    finalize_snapshot_generation_and_pending(lifecycle).await;
                    for task in tasks {
                        task.abort();
                    }
                    if let Some(runtime) = runtime {
                        unregister_active_sink(&runtime);
                    }
                });
                return;
            } else {
                // Current-thread tests and teardown after runtime exit cannot
                // synchronously await a Tokio task. No task can run
                // concurrently on the current-thread path while Drop is
                // executing, so abort it and perform the same final spool
                // handoff inline.
                lifecycle.finalize_without_await();
            }
        }

        // Stop the per-instance spool replay loop so a config reload or an
        // admin-validation throwaway does not leak an immortal task. The
        // BatchingLogger flush loop remains covered by the shared queued-work
        // lifecycle tracked in issue #2533.
        if let Ok(mut tasks) = self.background_tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        let Some(runtime) = self.runtime.get() else {
            // Never started: ACTIVE_SINKS was never published for this instance.
            return;
        };
        // Remove only when this exact runtime is still the accepted generation
        // for its plugin-config ID. Siblings and a newer replacement stay
        // published; a validation throwaway that never committed is a no-op.
        unregister_active_sink(runtime);
    }
}

#[async_trait]
impl Plugin for ApiChargebackSink {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn priority(&self) -> u16 {
        super::priority::API_CHARGEBACK_SINK
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::LOG
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        super::ALL_PROTOCOLS
    }

    fn start_background_tasks(&self) -> Result<(), String> {
        if self.runtime.get().is_some() {
            return Ok(());
        }
        let _guard = self.start_lock.lock().map_err(|_| {
            format!("{PLUGIN_NAME}: start lock poisoned; refusing to start chargeback sink")
        })?;
        if self.runtime.get().is_some() {
            return Ok(());
        }
        let _runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            format!("{PLUGIN_NAME}: start_background_tasks requires a Tokio runtime")
        })?;
        self.activate()
    }

    fn commit_background_tasks(&self) {
        let Some(runtime) = self.runtime.get() else {
            return;
        };
        // Release flush/replay/snapshot dormancy before publishing diagnostics
        // so the live instance cannot appear active while workers are gated.
        runtime.logger.commit();
        if let Some(lifecycle) = self.snapshot_lifecycle.get() {
            lifecycle.commit();
            register_snapshot_generation(Arc::clone(lifecycle));
        }
        register_active_sink(Arc::clone(runtime));
    }

    async fn log(&self, summary: &TransactionSummary) {
        // Shadow/mirror summaries retain the primary consumer identity for
        // logging correlation, but they are internal backend probes — never
        // consumer-billable per-call or bandwidth charges (issue #2437).
        if summary.mirror {
            return;
        }

        let Some(principal) = billing_principal(
            summary.consumer_username.as_deref(),
            summary.principal_origin,
        ) else {
            return;
        };
        let outcome = http_billing_outcome(summary);
        let Some(charge) = self.pricing.compute_http(
            outcome.status_code,
            summary.bytes_sent,
            summary.bytes_received,
        ) else {
            return;
        };
        // `consumer_id` keeps a mapped Consumer and unmapped external
        // principals of distinct mechanisms/authorities apart even when their
        // display strings match (GHSA-q9vj-rf66-3j58); it is already bounded.
        if self.config.mode == SinkMode::Snapshot {
            if let Some(lifecycle) = self.snapshot_lifecycle.get() {
                let Some(_admission) = lifecycle.admit() else {
                    record_late_snapshot_charge(lifecycle);
                    return;
                };
                // Synchronous: the identity is borrowed from the shared
                // scratch encoding, so an accumulator hit allocates nothing.
                with_principal_billing_identity(principal, MAX_FIELD_LEN, |consumer| {
                    match lifecycle
                        .accumulator
                        .record_http(summary, consumer, outcome, charge)
                    {
                        SnapshotRecordOutcome::Accumulated => {}
                        SnapshotRecordOutcome::OverflowImmediate => {
                            // The overflow row carries the same `grpc_status`
                            // the accumulator keys on, so one request class
                            // never appears under two values (issue #7112).
                            spool_snapshot_overflow_event(
                                lifecycle,
                                event_from_http_summary(
                                    summary,
                                    consumer.to_owned(),
                                    snapshot_http_outcome(outcome),
                                    charge,
                                    &self.config,
                                    &self.node_id,
                                    None,
                                ),
                            );
                        }
                    }
                });
            }
            return;
        }
        self.enqueue(event_from_http_summary(
            summary,
            owned_principal_billing_identity(principal, MAX_FIELD_LEN),
            outcome,
            charge,
            &self.config,
            &self.node_id,
            None,
        ));
    }

    async fn on_stream_disconnect(&self, summary: &StreamTransactionSummary) {
        let Some(principal) = billing_principal(
            summary.consumer_username.as_deref(),
            summary.principal_origin,
        ) else {
            return;
        };
        let Some(charge) = self
            .pricing
            .compute_stream(summary.bytes_sent, summary.bytes_received)
        else {
            return;
        };
        if self.config.mode == SinkMode::Snapshot {
            if let Some(lifecycle) = self.snapshot_lifecycle.get() {
                let Some(_admission) = lifecycle.admit() else {
                    record_late_snapshot_charge(lifecycle);
                    return;
                };
                with_principal_billing_identity(
                    principal,
                    MAX_FIELD_LEN,
                    |consumer| match lifecycle
                        .accumulator
                        .record_stream(summary, consumer, charge)
                    {
                        SnapshotRecordOutcome::Accumulated => {}
                        SnapshotRecordOutcome::OverflowImmediate => {
                            spool_snapshot_overflow_event(
                                lifecycle,
                                event_from_stream_summary(
                                    summary,
                                    consumer.to_owned(),
                                    charge,
                                    &self.config,
                                    &self.node_id,
                                    None,
                                ),
                            );
                        }
                    },
                );
            }
            return;
        }
        self.enqueue(event_from_stream_summary(
            summary,
            owned_principal_billing_identity(principal, MAX_FIELD_LEN),
            charge,
            &self.config,
            &self.node_id,
            None,
        ));
    }

    fn requires_ws_disconnect_hooks(&self) -> bool {
        true
    }

    async fn on_ws_disconnect(&self, summary: &WsDisconnectContext) {
        let Some(principal) = billing_principal(
            summary.consumer_username.as_deref(),
            summary.principal_origin,
        ) else {
            return;
        };
        let Some(charge) = self.pricing.compute_websocket_bandwidth(
            summary.bytes_client_to_backend,
            summary.bytes_backend_to_client,
        ) else {
            return;
        };
        if self.config.mode == SinkMode::Snapshot {
            if let Some(lifecycle) = self.snapshot_lifecycle.get() {
                let Some(_admission) = lifecycle.admit() else {
                    record_late_snapshot_charge(lifecycle);
                    return;
                };
                with_principal_billing_identity(
                    principal,
                    MAX_FIELD_LEN,
                    |consumer| match lifecycle
                        .accumulator
                        .record_websocket(summary, consumer, charge)
                    {
                        SnapshotRecordOutcome::Accumulated => {}
                        SnapshotRecordOutcome::OverflowImmediate => {
                            spool_snapshot_overflow_event(
                                lifecycle,
                                event_from_ws_summary(
                                    summary,
                                    consumer.to_owned(),
                                    charge,
                                    &self.config,
                                    &self.node_id,
                                    None,
                                ),
                            );
                        }
                    },
                );
            }
            return;
        }
        self.enqueue(event_from_ws_summary(
            summary,
            owned_principal_billing_identity(principal, MAX_FIELD_LEN),
            charge,
            &self.config,
            &self.node_id,
            None,
        ));
    }

    fn warmup_hostnames(&self) -> Vec<String> {
        parse_clickhouse_url(&self.config.clickhouse.url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string))
            .into_iter()
            .collect()
    }
}

pub fn render_status_json() -> String {
    let cache = status_cache();
    let cached = cache.load();
    if let Some((cached_at, ref output)) = **cached
        && cached_at.elapsed() < STATUS_CACHE_TTL
    {
        return output.clone();
    }

    let body = serde_json::to_string(&aggregate_status_snapshot(&active_sinks().load_full()))
        .unwrap_or_else(|_| {
            "{\"enabled\":false,\"instance_count\":0,\"snapshot_finalizations_pending\":0,\"snapshot_finalizations_pending_bytes\":0,\"snapshot_finalizations_oldest_age_secs\":0,\"snapshot_finalization_recovery_policy\":\"restore_spool_writability\",\"totals\":{},\"instances\":[]}".to_string()
        });

    cache.store(Arc::new(Some((Instant::now(), body.clone()))));
    body
}

pub fn render_prometheus() -> String {
    let sinks = active_sinks().load_full();
    let (pending_finalizations, pending_bytes, oldest_age, _full, _compact) =
        pending_snapshot_finalization_stats();
    if sinks.is_empty() && pending_finalizations == 0 && PROCESS_METRICS.get().is_none() {
        return String::new();
    }
    render_prometheus_for_sinks(
        sinks.as_ref(),
        pending_finalizations,
        pending_bytes,
        oldest_age,
    )
}

/// Refresh maintained owned-usage gauges for every accepted sink from a bounded
/// on-disk inventory. Status/Prometheus scrapes never call this; external tests
/// use it after planting files outside the writer path.
#[doc(hidden)]
pub fn reconcile_active_spool_usage_for_tests() {
    for runtime in active_sinks().load_full().values() {
        if let Some(spool) = runtime.spool.as_ref() {
            let _ = spool.reconcile_cached_usage();
        }
    }
}

/// Sum of owned-spool inventory walks across every accepted sink.
///
/// External tests use this to prove status/Prometheus rendering itself does not
/// perform the walk.
#[doc(hidden)]
pub fn active_spool_inventory_walks_for_tests() -> u64 {
    active_sinks()
        .load_full()
        .values()
        .map(|runtime| {
            runtime
                .spool
                .as_ref()
                .map(|spool| spool.inventory_walks_for_tests())
                .unwrap_or(0)
        })
        .fold(0u64, u64::saturating_add)
}

fn aggregate_status_snapshot(sinks: &BTreeMap<String, Arc<SinkRuntime>>) -> Value {
    let instances: Vec<Value> = sinks
        .values()
        .map(|runtime| runtime.status_snapshot())
        .collect();

    let mut queue_depth = 0u64;
    let mut queue_outstanding = 0u64;
    let mut queue_capacity = 0u64;
    let high_water = process_metrics()
        .queue_high_water_hits_total
        .load(Ordering::Relaxed);
    let high_water_diversions = process_metrics()
        .queue_high_water_diversions_total
        .load(Ordering::Relaxed);
    let full_drops = process_metrics()
        .queue_full_drops_total
        .load(Ordering::Relaxed);
    let mut spool_files = 0u64;
    let mut spool_bytes = 0u64;
    let spool_drops = process_metrics().spool_drops_total.load(Ordering::Relaxed);
    let spool_prepare_failures = process_metrics()
        .spool_prepare_failures_total
        .load(Ordering::Relaxed);
    let mut spool_unbound_files = 0u64;
    let mut spool_unbound_namespaces = 0u64;
    let spool_replay_attempts = process_metrics()
        .spool_replay_attempts_total
        .load(Ordering::Relaxed);
    let spool_dead_letter_rows = process_metrics()
        .spool_dead_letter_rows_total
        .load(Ordering::Relaxed);
    let mut spool_enabled_any = false;
    let mut spool_all_available = true;
    let events_enqueued = process_metrics()
        .events_enqueued_total
        .load(Ordering::Relaxed);
    let events_exported = process_metrics()
        .events_exported_total
        .load(Ordering::Relaxed);
    let failures = process_metrics().failures_total.load(Ordering::Relaxed);

    for runtime in sinks.values() {
        queue_depth = queue_depth.saturating_add(runtime.logger.queue_depth() as u64);
        queue_outstanding =
            queue_outstanding.saturating_add(runtime.logger.outstanding_count() as u64);
        queue_capacity = queue_capacity.saturating_add(runtime.logger.buffer_capacity() as u64);

        let unbound_files = runtime.metrics.spool_unbound_files.load(Ordering::Relaxed);
        spool_unbound_files = spool_unbound_files.saturating_add(unbound_files);
        let unbound_ns = runtime
            .metrics
            .spool_unbound_namespaces
            .load(Ordering::Relaxed);
        spool_unbound_namespaces = spool_unbound_namespaces.saturating_add(unbound_ns);

        if let Some(spool) = runtime.spool.as_ref() {
            spool_enabled_any = true;
            let stats = spool.cached_stats();
            spool_files = spool_files.saturating_add(stats.files);
            spool_bytes = spool_bytes.saturating_add(stats.bytes);
            if !runtime.metrics.spool_available.load(Ordering::Acquire) {
                spool_all_available = false;
            }
        }
    }

    let (pending, pending_bytes, oldest_age, _full, _compact) =
        pending_snapshot_finalization_stats();
    serde_json::json!({
        "enabled": !sinks.is_empty(),
        "instance_count": sinks.len(),
        "snapshot_finalizations_pending": pending,
        "snapshot_finalizations_pending_bytes": pending_bytes,
        "snapshot_finalizations_oldest_age_secs": oldest_age,
        "snapshot_finalization_recovery_policy": SNAPSHOT_FINALIZATION_RECOVERY_POLICY,
        "totals": {
            "per_event": process_metrics().event_accounting(),
            "queue": {
                "depth": queue_depth,
                "outstanding": queue_outstanding,
                "capacity": queue_capacity,
                "high_water_hits_total": high_water,
                "high_water_diversions_total": high_water_diversions,
                "full_drops_total": full_drops
            },
            "spool": {
                "files": spool_files,
                "bytes": spool_bytes,
                "drops_total": spool_drops,
                "prepare_failures_total": spool_prepare_failures,
                "unbound_files": spool_unbound_files,
                "unbound_namespaces": spool_unbound_namespaces,
                "replay_attempts_total": spool_replay_attempts,
                "dead_letter_rows_total": spool_dead_letter_rows,
                "available": spool_enabled_any && spool_all_available
            },
            "export": {
                "events_enqueued_total": events_enqueued,
                "events_exported_total": events_exported,
                "failures_total": failures
            }
        },
        "instances": instances
    })
}

impl SinkRuntime {
    fn status_snapshot(&self) -> Value {
        let (spool_enabled, spool_files, spool_bytes) = match self.spool.as_ref() {
            Some(spool) => {
                let stats = spool.cached_stats();
                (true, stats.files, stats.bytes)
            }
            None => (false, 0, 0),
        };
        let last_failure_reason = self
            .metrics
            .last_failure_reason
            .read()
            .ok()
            .and_then(|guard| guard.clone());
        let snapshot = snapshot_accumulator_status(self.generation);
        serde_json::json!({
            "plugin_config_id": self.plugin_config_id.as_ref(),
            "generation": self.generation,
            "mode": self.summary.mode.as_str(),
            "pricing_version": self.summary.pricing_version,
            "clickhouse": {
                "endpoint": self.summary.endpoint,
                "database": self.summary.database,
                "table": self.summary.table,
            },
            "batch": {
                "size": self.summary.batch_size,
                "flush_interval_ms": self.summary.flush_interval_ms,
            },
            "retry": {
                "max_attempts": self.summary.retry_max_attempts,
                "initial_delay_ms": self.summary.retry_initial_delay_ms,
                "max_delay_ms": self.summary.retry_max_delay_ms,
                "jitter": self.summary.retry_jitter,
            },
            "per_event": self.metrics.event_accounting(),
            "queue": {
                "outstanding": self.logger.outstanding_count(),
                "depth": self.logger.queue_depth(),
                "capacity": self.logger.buffer_capacity(),
                "high_water_hits_total": self.metrics.queue_high_water_hits_total.load(Ordering::Relaxed),
                "high_water_diversions_total": self
                    .metrics
                    .queue_high_water_diversions_total
                    .load(Ordering::Relaxed),
                "full_drops_total": self.metrics.queue_full_drops_total.load(Ordering::Relaxed),
                "retained_bytes": self.byte_budget.used(),
                "buffer_max_bytes": self.byte_budget.max_bytes(),
                "byte_budget_exhausted_total": self
                    .metrics
                    .queue_byte_budget_exhausted_total
                    .load(Ordering::Relaxed),
            },
            "snapshot": snapshot,
            "spool": {
                "enabled": spool_enabled,
                "available": spool_enabled && self.metrics.spool_available.load(Ordering::Acquire),
                "prepare_failures_total": self.metrics.spool_prepare_failures_total.load(Ordering::Relaxed),
                "files": spool_files,
                "bytes": spool_bytes,
                "drops_total": self.metrics.spool_drops_total.load(Ordering::Relaxed),
                "unbound_files": self.metrics.spool_unbound_files.load(Ordering::Relaxed),
                "unbound_namespaces": self.metrics.spool_unbound_namespaces.load(Ordering::Relaxed),
                "delivery_queue_depth": self
                    .spool_delivery
                    .as_ref()
                    .map(|delivery| delivery.pending_jobs())
                    .unwrap_or(0),
                "jobs_enqueued_total": self.metrics.spool_jobs_enqueued_total.load(Ordering::Relaxed),
                "jobs_written_total": self.metrics.spool_jobs_written_total.load(Ordering::Relaxed),
                "jobs_lost_total": self.metrics.spool_jobs_lost_total.load(Ordering::Relaxed),
                "events_lost_total": self.metrics.spool_events_lost_total.load(Ordering::Relaxed),
                "replay_attempts_total": self.metrics.spool_replay_attempts_total.load(Ordering::Relaxed),
                "dead_letter_rows_total": self.metrics.spool_dead_letter_rows_total.load(Ordering::Relaxed),
                "last_replay_at": timestamp_json(self.metrics.last_replay_at.load(Ordering::Relaxed)),
            },
            "export": {
                "events_enqueued_total": self.metrics.events_enqueued_total.load(Ordering::Relaxed),
                "events_exported_total": self.metrics.events_exported_total.load(Ordering::Relaxed),
                "failures_total": self.metrics.failures_total.load(Ordering::Relaxed),
                "last_success_at": timestamp_json(self.metrics.last_success_at.load(Ordering::Relaxed)),
                "last_failure_at": timestamp_json(self.metrics.last_failure_at.load(Ordering::Relaxed)),
                "last_failure_reason": last_failure_reason,
            }
        })
    }
}

fn snapshot_accumulator_gauges(generation: u64) -> Option<(u64, u64)> {
    let generations = match active_snapshot_finalizations().lock() {
        Ok(generations) => generations,
        Err(poisoned) => poisoned.into_inner(),
    };
    match generations.get(&generation) {
        Some(PendingSnapshotFinalization::Full(lifecycle)) => Some((
            lifecycle.accumulator.entry_count() as u64,
            lifecycle.accumulator.retained_bytes() as u64,
        )),
        Some(PendingSnapshotFinalization::Compact(recovery)) => {
            Some((0, recovery.retained_bytes as u64))
        }
        None => None,
    }
}

fn snapshot_accumulator_status(generation: u64) -> Value {
    let generations = match active_snapshot_finalizations().lock() {
        Ok(generations) => generations,
        Err(poisoned) => poisoned.into_inner(),
    };
    match generations.get(&generation) {
        Some(PendingSnapshotFinalization::Full(lifecycle)) => serde_json::json!({
            "entries": lifecycle.accumulator.entry_count(),
            "retained_bytes": lifecycle.accumulator.retained_bytes(),
            "max_entries": lifecycle.accumulator.max_entries,
            "max_retained_bytes": lifecycle.accumulator.max_retained_bytes,
            "overflow_spooled_total": lifecycle.runtime.metrics.snapshot_overflow_spooled_total.load(Ordering::Relaxed),
            "overflow_pending_total": lifecycle.runtime.metrics.snapshot_overflow_pending_total.load(Ordering::Relaxed),
            "cardinality_rejections_total": lifecycle.runtime.metrics.snapshot_cardinality_rejections_total.load(Ordering::Relaxed),
        }),
        Some(PendingSnapshotFinalization::Compact(recovery)) => serde_json::json!({
            "entries": 0,
            "retained_bytes": recovery.retained_bytes,
            "max_entries": 0,
            "max_retained_bytes": 0,
            "overflow_spooled_total": recovery.metrics.snapshot_overflow_spooled_total.load(Ordering::Relaxed),
            "overflow_pending_total": recovery.metrics.snapshot_overflow_pending_total.load(Ordering::Relaxed),
            "cardinality_rejections_total": recovery.metrics.snapshot_cardinality_rejections_total.load(Ordering::Relaxed),
            "recovery": "compact",
        }),
        None => serde_json::json!({
            "entries": 0,
            "retained_bytes": 0,
            "max_entries": 0,
            "max_retained_bytes": 0,
            "overflow_spooled_total": 0,
            "overflow_pending_total": 0,
            "cardinality_rejections_total": 0,
        }),
    }
}

fn render_prometheus_for_sinks(
    sinks: &BTreeMap<String, Arc<SinkRuntime>>,
    pending_finalizations: usize,
    pending_finalization_bytes: u64,
    pending_finalization_oldest_age_secs: u64,
) -> String {
    let mut output = String::with_capacity(4096 * sinks.len().max(1));

    // Cumulative counters outlive all generations; gauges describe live state.
    let process = process_metrics();
    let events_enqueued = process.events_enqueued_total.load(Ordering::Relaxed);
    let events_exported = process.events_exported_total.load(Ordering::Relaxed);
    let failure_network = process.failure_reasons.network.load(Ordering::Relaxed);
    let failure_http_4xx = process.failure_reasons.http_4xx.load(Ordering::Relaxed);
    let failure_http_5xx = process.failure_reasons.http_5xx.load(Ordering::Relaxed);
    let failure_serialize = process.failure_reasons.serialize.load(Ordering::Relaxed);
    let failure_tls = process.failure_reasons.tls.load(Ordering::Relaxed);
    let failure_timeout = process.failure_reasons.timeout.load(Ordering::Relaxed);
    let mut queue_depth = 0u64;
    let mut queue_outstanding = 0u64;
    let mut spool_bytes = 0u64;
    let mut spool_files = 0u64;
    let spool_drops = process.spool_drops_total.load(Ordering::Relaxed);
    let spool_prepare_failures = process.spool_prepare_failures_total.load(Ordering::Relaxed);
    let spool_jobs_enqueued = process.spool_jobs_enqueued_total.load(Ordering::Relaxed);
    let spool_jobs_written = process.spool_jobs_written_total.load(Ordering::Relaxed);
    let spool_jobs_lost = process.spool_jobs_lost_total.load(Ordering::Relaxed);
    let spool_events_lost = process.spool_events_lost_total.load(Ordering::Relaxed);
    let mut spool_unbound_files = 0u64;
    let mut spool_unbound_namespaces = 0u64;
    let spool_replay_attempts = process.spool_replay_attempts_total.load(Ordering::Relaxed);
    let spool_dead_letter_rows = process.spool_dead_letter_rows_total.load(Ordering::Relaxed);
    let mut spool_enabled_any = false;
    let mut spool_all_available = true;
    let mut queue_retained_bytes = 0u64;
    let queue_byte_budget_exhausted = process
        .queue_byte_budget_exhausted_total
        .load(Ordering::Relaxed);
    let queue_high_water_hits = process.queue_high_water_hits_total.load(Ordering::Relaxed);
    let queue_high_water_diversions = process
        .queue_high_water_diversions_total
        .load(Ordering::Relaxed);
    let queue_full_drops = process.queue_full_drops_total.load(Ordering::Relaxed);
    let snapshot_emits = process.snapshot_emits_total.load(Ordering::Relaxed);
    let mut snapshot_entries = 0u64;
    let mut snapshot_retained_bytes = 0u64;
    let snapshot_overflow_spooled = process
        .snapshot_overflow_spooled_total
        .load(Ordering::Relaxed);
    let snapshot_overflow_pending = process
        .snapshot_overflow_pending_total
        .load(Ordering::Relaxed);
    let snapshot_cardinality_rejections = process
        .snapshot_cardinality_rejections_total
        .load(Ordering::Relaxed);
    let snapshot_late_charges_dropped = process
        .snapshot_late_charges_dropped_total
        .load(Ordering::Relaxed);
    let mut any_snapshot = false;

    for runtime in sinks.values() {
        let metrics = &runtime.metrics;

        queue_depth = queue_depth.saturating_add(runtime.logger.queue_depth() as u64);
        queue_outstanding =
            queue_outstanding.saturating_add(runtime.logger.outstanding_count() as u64);

        let unbound_files = metrics.spool_unbound_files.load(Ordering::Relaxed);
        spool_unbound_files = spool_unbound_files.saturating_add(unbound_files);
        let unbound_ns = metrics.spool_unbound_namespaces.load(Ordering::Relaxed);
        spool_unbound_namespaces = spool_unbound_namespaces.saturating_add(unbound_ns);
        queue_retained_bytes =
            queue_retained_bytes.saturating_add(runtime.byte_budget.used() as u64);

        let spool_stats = runtime
            .spool
            .as_ref()
            .map(|spool| spool.cached_stats())
            .unwrap_or_default();
        spool_bytes = spool_bytes.saturating_add(spool_stats.bytes);
        spool_files = spool_files.saturating_add(spool_stats.files);
        if runtime.spool.is_some() {
            spool_enabled_any = true;
            if !metrics.spool_available.load(Ordering::Acquire) {
                spool_all_available = false;
            }
        }
        if runtime.summary.mode == SinkMode::Snapshot {
            any_snapshot = true;

            if let Some(status) = snapshot_accumulator_gauges(runtime.generation) {
                snapshot_entries = snapshot_entries.saturating_add(status.0);
                snapshot_retained_bytes = snapshot_retained_bytes.saturating_add(status.1);
            }
        }
    }

    let latency_buckets = process.latency.buckets;
    let latency_counts: Vec<u64> = process
        .latency
        .counts
        .iter()
        .map(|count| count.load(Ordering::Relaxed))
        .collect();
    let latency_sum = f64::from_bits(process.latency.sum_bits.load(Ordering::Relaxed));
    let latency_total = process.latency.count.load(Ordering::Relaxed);

    let (received, persisted, dropped, pending) = process.event_counts();
    output.push_str("# HELP chargeback_sink_per_event_received_total New per-event rows presented to bounded sink admission, including refusals.\n");
    output.push_str("# TYPE chargeback_sink_per_event_received_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_per_event_received_total {}\n",
        received
    ));
    output.push_str("# HELP chargeback_sink_per_event_persisted_total New per-event rows acknowledged by ClickHouse or written to spool at least once.\n");
    output.push_str("# TYPE chargeback_sink_per_event_persisted_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_per_event_persisted_total {}\n",
        persisted
    ));
    output.push_str("# HELP chargeback_sink_per_event_dropped_total New per-event rows whose last memory owner was lost before acknowledgement or spooling.\n");
    output.push_str("# TYPE chargeback_sink_per_event_dropped_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_per_event_dropped_total {}\n",
        dropped
    ));
    output.push_str("# HELP chargeback_sink_per_event_pending New per-event rows still awaiting acknowledgement or spooling, including retired workers.\n");
    output.push_str("# TYPE chargeback_sink_per_event_pending gauge\n");
    output.push_str(&format!("chargeback_sink_per_event_pending {}\n", pending));

    output.push_str("# HELP chargeback_sink_events_enqueued_total Chargeback sink events admitted to the in-memory channel or accepted by a durable overflow handoff.\n");
    output.push_str("# TYPE chargeback_sink_events_enqueued_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_events_enqueued_total {}\n",
        events_enqueued
    ));
    output.push_str("# HELP chargeback_sink_events_exported_total Chargeback sink events successfully exported to ClickHouse.\n");
    output.push_str("# TYPE chargeback_sink_events_exported_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_events_exported_total {}\n",
        events_exported
    ));
    output.push_str("# HELP chargeback_sink_export_failures_total Chargeback sink export failures by bounded reason.\n");
    output.push_str("# TYPE chargeback_sink_export_failures_total counter\n");
    for (reason, value) in [
        ("network", failure_network),
        ("http_4xx", failure_http_4xx),
        ("http_5xx", failure_http_5xx),
        ("serialize", failure_serialize),
        ("tls", failure_tls),
        ("timeout", failure_timeout),
    ] {
        output.push_str(&format!(
            "chargeback_sink_export_failures_total{{reason=\"{}\"}} {}\n",
            reason, value
        ));
    }
    output.push_str("# HELP chargeback_sink_queue_outstanding Current accepted generations' queued, batched, and exporting rows.\n");
    output.push_str("# TYPE chargeback_sink_queue_outstanding gauge\n");
    output.push_str(&format!(
        "chargeback_sink_queue_outstanding {}\n",
        queue_outstanding
    ));
    output.push_str("# HELP chargeback_sink_queue_depth Chargeback sink in-memory queue depth.\n");
    output.push_str("# TYPE chargeback_sink_queue_depth gauge\n");
    output.push_str(&format!("chargeback_sink_queue_depth {}\n", queue_depth));
    output.push_str(
        "# HELP chargeback_sink_queue_high_water_hits_total Chargeback sink enqueue attempts observed at or above the queue high-water mark (telemetry only).\n",
    );
    output.push_str("# TYPE chargeback_sink_queue_high_water_hits_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_queue_high_water_hits_total {}\n",
        queue_high_water_hits
    ));
    output.push_str(
        "# HELP chargeback_sink_queue_high_water_diversions_total Chargeback sink events whose high-water durable spool-delivery handoff was accepted. Spool delivery saturation/closure is counted by spool loss metrics, not this counter.\n",
    );
    output.push_str("# TYPE chargeback_sink_queue_high_water_diversions_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_queue_high_water_diversions_total {}\n",
        queue_high_water_diversions
    ));
    output.push_str(
        "# HELP chargeback_sink_queue_full_drops_total Chargeback sink events dropped because the bounded in-memory queue was full and no durable overflow path accepted ownership. Shutdown/unavailable admission is not counted here.\n",
    );
    output.push_str("# TYPE chargeback_sink_queue_full_drops_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_queue_full_drops_total {}\n",
        queue_full_drops
    ));
    output.push_str("# HELP chargeback_sink_snapshot_finalizations_pending Snapshot generations retaining unspooled terminal deltas after admission closed.\n");
    output.push_str("# TYPE chargeback_sink_snapshot_finalizations_pending gauge\n");
    output.push_str(&format!(
        "chargeback_sink_snapshot_finalizations_pending {}\n",
        pending_finalizations
    ));
    output.push_str("# HELP chargeback_sink_snapshot_finalizations_pending_bytes Estimated retained bytes for pending snapshot finalization recovery state.\n");
    output.push_str("# TYPE chargeback_sink_snapshot_finalizations_pending_bytes gauge\n");
    output.push_str(&format!(
        "chargeback_sink_snapshot_finalizations_pending_bytes {}\n",
        pending_finalization_bytes
    ));
    output.push_str("# HELP chargeback_sink_snapshot_finalizations_oldest_age_seconds Age in seconds of the oldest pending snapshot finalization recovery.\n");
    output.push_str("# TYPE chargeback_sink_snapshot_finalizations_oldest_age_seconds gauge\n");
    output.push_str(&format!(
        "chargeback_sink_snapshot_finalizations_oldest_age_seconds {}\n",
        pending_finalization_oldest_age_secs
    ));
    if any_snapshot
        || pending_finalizations > 0
        || snapshot_overflow_spooled > 0
        || snapshot_overflow_pending > 0
        || snapshot_cardinality_rejections > 0
        || snapshot_late_charges_dropped > 0
    {
        output.push_str("# HELP chargeback_sink_snapshot_entries Snapshot accumulator identities retained in memory.\n");
        output.push_str("# TYPE chargeback_sink_snapshot_entries gauge\n");
        output.push_str(&format!(
            "chargeback_sink_snapshot_entries {}\n",
            snapshot_entries
        ));
        output.push_str("# HELP chargeback_sink_snapshot_retained_bytes Estimated snapshot accumulator retained bytes under configured max_retained_bytes.\n");
        output.push_str("# TYPE chargeback_sink_snapshot_retained_bytes gauge\n");
        output.push_str(&format!(
            "chargeback_sink_snapshot_retained_bytes {}\n",
            snapshot_retained_bytes
        ));
        output.push_str("# HELP chargeback_sink_snapshot_overflow_spooled_total Snapshot charges durably spooled through the bounded async delivery worker after accumulator cardinality or byte budget overflow.\n");
        output.push_str("# TYPE chargeback_sink_snapshot_overflow_spooled_total counter\n");
        output.push_str(&format!(
            "chargeback_sink_snapshot_overflow_spooled_total {}\n",
            snapshot_overflow_spooled
        ));
        output.push_str("# HELP chargeback_sink_snapshot_overflow_pending_total Snapshot overflow charges staged for the next durable emission when async spool handoff was unavailable or its write failed.\n");
        output.push_str("# TYPE chargeback_sink_snapshot_overflow_pending_total counter\n");
        output.push_str(&format!(
            "chargeback_sink_snapshot_overflow_pending_total {}\n",
            snapshot_overflow_pending
        ));
        output.push_str("# HELP chargeback_sink_snapshot_cardinality_rejections_total Snapshot charges that could not be accumulated or overflow-spooled under hard budgets.\n");
        output.push_str("# TYPE chargeback_sink_snapshot_cardinality_rejections_total counter\n");
        output.push_str(&format!(
            "chargeback_sink_snapshot_cardinality_rejections_total {}\n",
            snapshot_cardinality_rejections
        ));
        output.push_str("# HELP chargeback_sink_snapshot_late_charges_dropped_total Snapshot charges dropped because their record hook ran after the generation closed snapshot admission (reload retirement or shutdown).\n");
        output.push_str("# TYPE chargeback_sink_snapshot_late_charges_dropped_total counter\n");
        output.push_str(&format!(
            "chargeback_sink_snapshot_late_charges_dropped_total {}\n",
            snapshot_late_charges_dropped
        ));
    }
    output.push_str(
        "# HELP chargeback_sink_spool_bytes Chargeback sink on-disk owned spool bytes (active, temp, in-flight claim, corrupt, and dead-lettered files).\n",
    );
    output.push_str("# TYPE chargeback_sink_spool_bytes gauge\n");
    output.push_str(&format!("chargeback_sink_spool_bytes {}\n", spool_bytes));
    output.push_str(
        "# HELP chargeback_sink_spool_files Chargeback sink on-disk owned spool file count (active, temp, in-flight claim, corrupt, and dead-lettered files).\n",
    );
    output.push_str("# TYPE chargeback_sink_spool_files gauge\n");
    output.push_str(&format!("chargeback_sink_spool_files {}\n", spool_files));
    output.push_str("# HELP chargeback_sink_spool_drops_total Chargeback sink spool files dropped to enforce max_bytes.\n");
    output.push_str("# TYPE chargeback_sink_spool_drops_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_spool_drops_total {}\n",
        spool_drops
    ));
    output.push_str("# HELP chargeback_sink_spool_available Whether committed spool storage is currently writable (1) or unavailable (0). Aggregate is 1 only when every spool-enabled live instance is available.\n");
    output.push_str("# TYPE chargeback_sink_spool_available gauge\n");
    output.push_str(&format!(
        "chargeback_sink_spool_available {}\n",
        if spool_enabled_any && spool_all_available {
            1
        } else {
            0
        }
    ));
    output.push_str("# HELP chargeback_sink_spool_prepare_failures_total Chargeback sink committed spool storage preparation failures.\n");
    output.push_str("# TYPE chargeback_sink_spool_prepare_failures_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_spool_prepare_failures_total {}\n",
        spool_prepare_failures
    ));
    output.push_str("# HELP chargeback_sink_spool_unbound_files Retained spool records not bound to a live destination identity. Never replayed or deleted; an observed lower bound when the bounded aggregate scan is truncated.\n");
    output.push_str("# TYPE chargeback_sink_spool_unbound_files gauge\n");
    output.push_str(&format!(
        "chargeback_sink_spool_unbound_files {}\n",
        spool_unbound_files
    ));
    output.push_str("# HELP chargeback_sink_spool_unbound_namespaces Managed spool namespaces still holding records for a destination identity no live instance owns; an observed lower bound when the bounded aggregate scan is truncated.\n");
    output.push_str("# TYPE chargeback_sink_spool_unbound_namespaces gauge\n");
    output.push_str(&format!(
        "chargeback_sink_spool_unbound_namespaces {}\n",
        spool_unbound_namespaces
    ));
    output.push_str(
        "# HELP chargeback_sink_spool_jobs_enqueued_total Chargeback sink jobs accepted by the async spool delivery worker.\n",
    );
    output.push_str("# TYPE chargeback_sink_spool_jobs_enqueued_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_spool_jobs_enqueued_total {}\n",
        spool_jobs_enqueued
    ));
    output.push_str(
        "# HELP chargeback_sink_spool_jobs_written_total Chargeback sink jobs successfully written by the async spool delivery worker.\n",
    );
    output.push_str("# TYPE chargeback_sink_spool_jobs_written_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_spool_jobs_written_total {}\n",
        spool_jobs_written
    ));
    output.push_str(
        "# HELP chargeback_sink_spool_jobs_lost_total Chargeback sink spool delivery jobs dropped under saturation or write failure.\n",
    );
    output.push_str("# TYPE chargeback_sink_spool_jobs_lost_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_spool_jobs_lost_total {}\n",
        spool_jobs_lost
    ));
    output.push_str(
        "# HELP chargeback_sink_spool_events_lost_total Chargeback sink events lost with dropped spool delivery jobs.\n",
    );
    output.push_str("# TYPE chargeback_sink_spool_events_lost_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_spool_events_lost_total {}\n",
        spool_events_lost
    ));
    output.push_str("# HELP chargeback_sink_spool_replay_attempts_total ClickHouse HTTP attempts made by bounded spool replay, including permanent-failure isolation children.\n");
    output.push_str("# TYPE chargeback_sink_spool_replay_attempts_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_spool_replay_attempts_total {}\n",
        spool_replay_attempts
    ));
    output.push_str("# HELP chargeback_sink_spool_dead_letter_rows_total Permanently rejected rows durably handed to the private dead-letter payload store.\n");
    output.push_str("# TYPE chargeback_sink_spool_dead_letter_rows_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_spool_dead_letter_rows_total {}\n",
        spool_dead_letter_rows
    ));
    output.push_str(
        "# HELP chargeback_sink_queue_retained_bytes Chargeback sink retained export and spool-delivery bytes under the configured buffer_max_bytes budget.\n",
    );
    output.push_str("# TYPE chargeback_sink_queue_retained_bytes gauge\n");
    output.push_str(&format!(
        "chargeback_sink_queue_retained_bytes {}\n",
        queue_retained_bytes
    ));
    output.push_str(
        "# HELP chargeback_sink_queue_byte_budget_exhausted_total Chargeback sink export admissions rejected by the retained-byte budget.\n",
    );
    output.push_str("# TYPE chargeback_sink_queue_byte_budget_exhausted_total counter\n");
    output.push_str(&format!(
        "chargeback_sink_queue_byte_budget_exhausted_total {}\n",
        queue_byte_budget_exhausted
    ));
    output.push_str("# HELP chargeback_sink_export_latency_seconds Chargeback sink ClickHouse export latency in seconds.\n");
    output.push_str("# TYPE chargeback_sink_export_latency_seconds histogram\n");
    for (idx, bucket) in latency_buckets.iter().enumerate() {
        let cumulative = latency_counts.get(idx).copied().unwrap_or(0);
        output.push_str(&format!(
            "chargeback_sink_export_latency_seconds_bucket{{le=\"{}\"}} {}\n",
            bucket, cumulative
        ));
    }
    output.push_str(&format!(
        "chargeback_sink_export_latency_seconds_bucket{{le=\"+Inf\"}} {}\n",
        latency_total
    ));
    output.push_str(&format!(
        "chargeback_sink_export_latency_seconds_sum {:.6}\n",
        latency_sum
    ));
    output.push_str(&format!(
        "chargeback_sink_export_latency_seconds_count {}\n",
        latency_total
    ));
    if any_snapshot || snapshot_emits > 0 || snapshot_cardinality_rejections > 0 {
        output.push_str("# HELP chargeback_sink_snapshot_emits_total Chargeback sink snapshot delta events emitted.\n");
        output.push_str("# TYPE chargeback_sink_snapshot_emits_total counter\n");
        output.push_str(&format!(
            "chargeback_sink_snapshot_emits_total {}\n",
            snapshot_emits
        ));
    }

    output
}

/// Structured ClickHouse delivery result.
///
/// Distinguishes retryable transport/backpressure failures from permanent HTTP
/// rejection and payload-too-large (413) so spool replay can dead-letter or
/// split without head-of-line blocking newer files. Safe messages never include
/// response bodies, credentials, or charge-record fields.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DeliveryOutcome {
    Delivered,
    Retryable { message: String },
    Permanent { status: u16, message: String },
    PayloadTooLarge { message: String },
}

impl DeliveryOutcome {
    fn safe_message(&self) -> &str {
        match self {
            DeliveryOutcome::Delivered => "delivered",
            DeliveryOutcome::Retryable { message }
            | DeliveryOutcome::Permanent { message, .. }
            | DeliveryOutcome::PayloadTooLarge { message } => message.as_str(),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            DeliveryOutcome::Delivered => "delivered",
            DeliveryOutcome::Retryable { .. } => "retryable",
            DeliveryOutcome::Permanent { .. } => "permanent",
            DeliveryOutcome::PayloadTooLarge { .. } => "payload_too_large",
        }
    }
}

/// Bounded ClickHouse HTTP acknowledgement after headers arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClickHouseAckRead {
    /// Full body drained within the byte/time caps. `exception` is set when the
    /// body carries a ClickHouse exception marker.
    Complete {
        byte_len: u64,
        exception: Option<ClickHouseException>,
    },
    /// Drain did not finish cleanly; treat as ambiguous for durability.
    Incomplete { kind: ClickHouseAckIncomplete },
}

/// A ClickHouse exception signalled under a success HTTP status, either by the
/// `X-ClickHouse-Exception-Code` header or by an exception marker in the
/// acknowledgement body.
///
/// Only the bounded numeric code is retained — never the message text — so the
/// classification can distinguish a transient server condition from a defect
/// in the inserted rows without ever carrying response payload into
/// diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClickHouseException {
    /// Parsed ClickHouse error code, or `None` when none could be read.
    code: Option<u32>,
}

/// ClickHouse error codes that describe a transient server or availability
/// condition rather than a defect in the inserted rows. ClickHouse can report
/// these after it has already committed HTTP 200, so they must stay retryable
/// instead of dead-lettering otherwise valid billing rows once the server
/// recovers.
///
/// The set is ClickHouse's own client retry classification
/// (`clickhouse-java` client-v2 `ServerException::discoverIsRetryable`):
/// `UNEXPECTED_END_OF_FILE` (3), `FILE_DOESNT_EXIST` (107), `READONLY` (164),
/// `TOO_MANY_SIMULTANEOUS_QUERIES` (202), `NO_FREE_CONNECTION` (203),
/// `SOCKET_TIMEOUT` (209), `NETWORK_ERROR` (210), `MEMORY_LIMIT_EXCEEDED`
/// (241), `TABLE_IS_READ_ONLY` (242), `TOO_MANY_PARTS` (252),
/// `TOO_FEW_LIVE_REPLICAS` (285), `UNKNOWN_STATUS_OF_INSERT` (319),
/// `SYSTEM_ERROR` (425), and `KEEPER_EXCEPTION` (999) — plus four more
/// transient execution/transport conditions: `ATTEMPT_TO_READ_AFTER_EOF` (32,
/// a truncated request body), `TIMEOUT_EXCEEDED` (159),
/// `QUERY_WAS_CANCELLED` (394, server-side cancellation such as shutdown), and
/// `CANNOT_SCHEDULE_TASK` (439, thread-pool exhaustion). Every other code, and
/// an exception whose code cannot be read, stays permanent.
const CLICKHOUSE_TRANSIENT_EXCEPTION_CODES: &[u32] = &[
    3, 32, 107, 159, 164, 202, 203, 209, 210, 241, 242, 252, 285, 319, 394, 425, 439, 999,
];

/// Longest decimal ClickHouse error code accepted. Real codes have at most four
/// digits; the bound keeps parsing fixed-cost on hostile acknowledgement bytes.
const CLICKHOUSE_EXCEPTION_CODE_MAX_DIGITS: usize = 6;

impl ClickHouseException {
    fn is_transient(self) -> bool {
        self.code
            .is_some_and(|code| CLICKHOUSE_TRANSIENT_EXCEPTION_CODES.contains(&code))
    }
}

/// Parse the bounded decimal ClickHouse error code at the start of `bytes`.
fn parse_clickhouse_exception_code(bytes: &[u8]) -> Option<u32> {
    let digits = bytes
        .iter()
        .take(CLICKHOUSE_EXCEPTION_CODE_MAX_DIGITS + 1)
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits == 0 || digits > CLICKHOUSE_EXCEPTION_CODE_MAX_DIGITS {
        return None;
    }
    bytes.get(..digits)?.iter().try_fold(0u32, |code, byte| {
        code.checked_mul(10)?
            .checked_add(u32::from(byte.wrapping_sub(b'0')))
    })
}

/// Read the `X-ClickHouse-Exception-Code` header, when present. The header is
/// an exception signal even when its value cannot be parsed as a code.
fn clickhouse_exception_header(
    headers: &reqwest::header::HeaderMap,
) -> Option<ClickHouseException> {
    let value = headers.get("x-clickhouse-exception-code")?;
    Some(clickhouse_exception_from_header_value(value.as_bytes()))
}

fn clickhouse_exception_from_header_value(value: &[u8]) -> ClickHouseException {
    let trimmed = value.trim_ascii();
    let code =
        parse_clickhouse_exception_code(trimmed).filter(|_| trimmed.iter().all(u8::is_ascii_digit));
    ClickHouseException { code }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClickHouseAckIncomplete {
    LimitExceeded,
    Timeout,
    TransportFailure,
}

impl ClickHouseAckIncomplete {
    fn as_str(self) -> &'static str {
        match self {
            Self::LimitExceeded => "acknowledgement body exceeded the drain limit",
            Self::Timeout => "acknowledgement body drain timed out",
            Self::TransportFailure => "acknowledgement body drain had a transport failure",
        }
    }
}

/// Fixed JSONEachRow row framing plus the compile-time field-name set one
/// serialized charge event costs beyond its own retained strings.
const CHARGE_ROW_JSON_OVERHEAD_BYTES: usize = 1_024;

/// Conservative upper bound on the JSONEachRow request body for `batch`.
///
/// Charge-event strings are raw, so JSON escaping can expand each byte six-fold.
///
/// Generic over owned and borrowed events so the live INSERT body (built from
/// `&ChargeEvent` borrows of queued records) and the durable spool artifact
/// (owned events) share one bound, one validator, and one writer.
fn charge_body_byte_bound<E: Borrow<ChargeEvent>>(
    batch: &[E],
    projection: Option<&ChargeEventProjection>,
) -> Option<usize> {
    // A projection can only ADD bytes per row (renamed keys, injected static /
    // derived members). The per-row surcharge is precomputed at construction so
    // the reservation still precedes serialization.
    let projection_row_bytes = projection.map_or(0, |p| p.row_overhead_bytes);
    let mut total = CHARGE_ROW_JSON_OVERHEAD_BYTES;
    for event in batch {
        total = total
            .checked_add(
                charge_event_retained_bytes(event.borrow())
                    .checked_mul(JSON_STRING_WORST_CASE_EXPANSION)?,
            )?
            .checked_add(CHARGE_ROW_JSON_OVERHEAD_BYTES)?
            .checked_add(projection_row_bytes)?;
    }
    Some(total)
}

/// Serialize `batch` into the reserved-and-charged JSONEachRow request body.
///
/// The queued events still hold their per-instance leases here, so the body is a
/// second attacker-shaped copy: it is reserved against the retained-byte ceiling
/// before serialization and stays charged until the request (and every retry
/// handle taken from it) is gone.
fn materialize_charge_body<E: Borrow<ChargeEvent>>(
    cfg: &ClickHouseFlushConfig,
    batch: &[E],
) -> Result<ReservedPayload, String> {
    materialize_json_each_row(cfg.ceiling, batch, cfg.projection.as_deref())
}

/// Reject a batch whose charges cannot be represented in JSON before any
/// attacker-shaped representation of it is allocated.
fn validate_charge_batch<E: Borrow<ChargeEvent>>(batch: &[E]) -> Result<(), String> {
    for event in batch {
        let event: &ChargeEvent = event.borrow();
        for (field, value) in [
            ("charge_call", event.charge_call),
            ("charge_bytes_sent", event.charge_bytes_sent),
            ("charge_bytes_received", event.charge_bytes_received),
            ("charge_total", event.charge_total),
        ] {
            require_finite_charge(value, field).map_err(|error| {
                format!(
                    "{PLUGIN_NAME}: event '{}' cannot be serialized: {error}",
                    event.event_id
                )
            })?;
        }
    }
    Ok(())
}

/// Write `batch` as JSONEachRow into `writer` without ever building an
/// intermediate owned row `String`.
/// This is the single funnel every externally emitted charge-event
/// representation goes through — the HTTP INSERT body and the durable spool
/// artifact alike — so the projection is applied here exactly once. The spool
/// artifact is a durable copy of the delivery body and is replayed verbatim, so
/// a file written before a schema change replays under the schema in force when
/// it was written. Internal identities (`SnapshotEntry` keys, spool ownership,
/// accumulator keys) never pass through here and are untouched by projection.
fn write_json_each_row<W: Write, E: Borrow<ChargeEvent>>(
    writer: &mut W,
    batch: &[E],
    projection: Option<&ChargeEventProjection>,
) -> Result<(), String> {
    for (index, event) in batch.iter().enumerate() {
        let event: &ChargeEvent = event.borrow();
        if index > 0 {
            writer
                .write_all(b"\n")
                .map_err(|error| format!("failed to write row separator: {error}"))?;
        }
        let result = match projection {
            None => serde_json::to_writer(&mut *writer, event),
            Some(projection) => serde_json::to_writer(
                &mut *writer,
                &SchemaView {
                    summary: event,
                    schema: &projection.schema,
                },
            ),
        };
        result.map_err(|error| format!("failed to serialize charge event: {error}"))?;
    }
    Ok(())
}

/// Serialize `batch` into a JSONEachRow payload whose allocation is reserved
/// against `ceiling` before a single byte is written and stays charged for the
/// payload's whole life.
///
/// Every producer of an attacker-shaped JSONEachRow representation — the HTTP
/// delivery body and the durable spool artifact alike — goes through here, so
/// no caller can serialize first and measure afterwards.
fn materialize_json_each_row<E: Borrow<ChargeEvent>>(
    ceiling: &'static RetainedByteCeiling,
    batch: &[E],
    projection: Option<&ChargeEventProjection>,
) -> Result<ReservedPayload, String> {
    validate_charge_batch(batch)?;
    let bound = charge_body_byte_bound(batch, projection).ok_or_else(|| {
        format!(
            "{PLUGIN_NAME}: {}",
            PayloadMaterializationError::BoundOverflowed.reason()
        )
    })?;
    materialize_reserved_payload(ceiling, bound, |writer| {
        write_json_each_row(writer, batch, projection)
    })
    .map_err(|error| format!("{PLUGIN_NAME}: {}", error.reason()))
}

async fn send_batch(
    cfg: &ClickHouseFlushConfig,
    batch: &[QueuedChargeEvent],
) -> Result<(), String> {
    let event_count = batch.len();
    let events: Vec<&ChargeEvent> = batch.iter().map(|queued| &queued.event).collect();
    let body = materialize_charge_body(cfg, &events).inspect_err(|error| {
        cfg.metrics
            .record_failure(FailureReason::Serialize, error.clone());
    })?;
    // The reserved body is the only per-attempt attacker-shaped representation.
    // Queued records stay under the shared logger's Arc across retries; dropping
    // this slice borrow here does not release their leases early.
    drop(events);
    match post_json_each_row(cfg, body, event_count).await {
        DeliveryOutcome::Delivered => {
            for queued in batch {
                if let Some(accounting) = &queued.accounting {
                    accounting.persist();
                }
            }
            Ok(())
        }
        other => Err(other.safe_message().to_string()),
    }
}

async fn post_json_each_row(
    cfg: &ClickHouseFlushConfig,
    body: ReservedPayload,
    event_count: usize,
) -> DeliveryOutcome {
    post_json_each_row_bytes(cfg, body.bytes(), event_count).await
}

/// Diagnostic for a delivery attempt whose plugin HTTP client could not be
/// obtained for the current CRL generation.
const CLIENT_UNAVAILABLE_MESSAGE: &str = "plugin HTTP client unavailable";

/// Send a refcounted JSONEachRow range whose owner keeps the corresponding
/// retained-byte reservation alive across this call.
///
/// Streaming replay uses `Bytes::slice` to bisect one bounded batch without
/// copying row payloads at every isolation level. Live delivery continues to
/// enter through [`post_json_each_row`], whose [`ReservedPayload`] is the owner.
async fn post_json_each_row_bytes(
    cfg: &ClickHouseFlushConfig,
    body: bytes::Bytes,
    event_count: usize,
) -> DeliveryOutcome {
    let start = Instant::now();
    // An unavailable client is a local, transient condition (a CRL-generation
    // rebuild failed and is retried on the next call), not a destination
    // verdict on these rows. `Permanent` would make spool replay dead-letter
    // every row ClickHouse never saw (issue #7110), so it is `Retryable`, and
    // counted like any other failed attempt.
    let client = match &cfg.http {
        ClickHouseHttpClient::Shared(client) => client.get(),
        ClickHouseHttpClient::Dedicated(client) => client.current(),
    };
    let Ok(client) = client else {
        let message = CLIENT_UNAVAILABLE_MESSAGE.to_string();
        cfg.metrics
            .record_failure(FailureReason::Tls, message.clone());
        return DeliveryOutcome::Retryable { message };
    };
    let mut request = client
        .post(&cfg.insert_url)
        .timeout(cfg.timeout)
        .header(CONTENT_TYPE, "application/json")
        // `Bytes` is a refcount/range handle; retries and isolation do not copy the
        // attacker-shaped payload owned by the caller's charged batch.
        .body(body);
    if let Some(username) = cfg.username.as_deref() {
        request = request.basic_auth(username, cfg.password.clone());
    }
    let result = cfg.http.execute(request, &cfg.redacted_insert_url).await;
    match result {
        Ok(response) => {
            let status = response.status();
            let exception_header = clickhouse_exception_header(response.headers());
            let ack = read_clickhouse_acknowledgement(response).await;
            classify_clickhouse_delivery(
                cfg,
                status,
                ack,
                exception_header,
                event_count,
                start.elapsed(),
            )
        }
        Err(error) => {
            let reason = classify_reqwest_failure(&error);
            let message = reason.as_str().to_string();
            cfg.metrics.record_failure(reason, message.clone());
            DeliveryOutcome::Retryable { message }
        }
    }
}

async fn read_clickhouse_acknowledgement(response: reqwest::Response) -> ClickHouseAckRead {
    if response
        .content_length()
        .is_some_and(|length| length > CLICKHOUSE_ACK_BODY_LIMIT_BYTES as u64)
    {
        return ClickHouseAckRead::Incomplete {
            kind: ClickHouseAckIncomplete::LimitExceeded,
        };
    }
    match tokio::time::timeout(
        HTTP_BATCH_RESPONSE_DRAIN_TIMEOUT,
        read_response_body_bounded(response, CLICKHOUSE_ACK_BODY_LIMIT_BYTES),
    )
    .await
    {
        Err(_) => ClickHouseAckRead::Incomplete {
            kind: ClickHouseAckIncomplete::Timeout,
        },
        Ok(Ok(bytes)) => {
            // Response (and its pooled connection) were dropped when the read
            // future completed; yield so idle-pool reclaim can run before the
            // next POST on this client.
            tokio::task::yield_now().await;
            ClickHouseAckRead::Complete {
                byte_len: bytes.len() as u64,
                exception: body_clickhouse_exception(&bytes),
            }
        }
        Ok(Err(BoundedReadError::LimitExceeded { .. })) => ClickHouseAckRead::Incomplete {
            kind: ClickHouseAckIncomplete::LimitExceeded,
        },
        Ok(Err(BoundedReadError::Stream(_))) => ClickHouseAckRead::Incomplete {
            kind: ClickHouseAckIncomplete::TransportFailure,
        },
    }
}

/// Detect ClickHouse exception markers in a bounded acknowledgement body.
///
/// Inspects bytes only for known markers; never logs or returns the payload.
fn body_has_clickhouse_exception(body: &[u8]) -> bool {
    const MARKERS: &[&[u8]] = &[b"DB::Exception", b"Code: "];
    MARKERS
        .iter()
        .any(|marker| find_bytes_subslice(body, marker).is_some())
}

/// Classify a bounded acknowledgement body's ClickHouse exception, keeping only
/// the numeric code that follows the `Code: ` marker.
fn body_clickhouse_exception(body: &[u8]) -> Option<ClickHouseException> {
    const CODE_MARKER: &[u8] = b"Code: ";
    if !body_has_clickhouse_exception(body) {
        return None;
    }
    let code = find_bytes_subslice(body, CODE_MARKER)
        .and_then(|start| body.get(start.saturating_add(CODE_MARKER.len())..))
        .and_then(parse_clickhouse_exception_code);
    Some(ClickHouseException { code })
}

fn find_bytes_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn classify_clickhouse_delivery(
    cfg: &ClickHouseFlushConfig,
    status: StatusCode,
    ack: ClickHouseAckRead,
    exception_header: Option<ClickHouseException>,
    event_count: usize,
    elapsed: Duration,
) -> DeliveryOutcome {
    if matches!(status, StatusCode::OK | StatusCode::NO_CONTENT) {
        return classify_success_status_acknowledgement(
            cfg,
            status,
            ack,
            exception_header,
            event_count,
            elapsed,
        );
    }

    let code = status.as_u16();
    let message = format!("clickhouse returned HTTP {code}");
    if code == 413 {
        cfg.metrics
            .record_failure(FailureReason::Http4xx, message.clone());
        return DeliveryOutcome::PayloadTooLarge { message };
    }
    if code == 401 || code == 403 || code == 408 || code == 429 || status.is_server_error() {
        let reason = if status.is_server_error() {
            FailureReason::Http5xx
        } else {
            FailureReason::Http4xx
        };
        cfg.metrics.record_failure(reason, message.clone());
        return DeliveryOutcome::Retryable { message };
    }
    if status.is_client_error() {
        cfg.metrics
            .record_failure(FailureReason::Http4xx, message.clone());
        return DeliveryOutcome::Permanent {
            status: code,
            message,
        };
    }
    cfg.metrics
        .record_failure(FailureReason::Network, message.clone());
    DeliveryOutcome::Retryable { message }
}

fn classify_success_status_acknowledgement(
    cfg: &ClickHouseFlushConfig,
    status: StatusCode,
    ack: ClickHouseAckRead,
    exception_header: Option<ClickHouseException>,
    event_count: usize,
    elapsed: Duration,
) -> DeliveryOutcome {
    let code = status.as_u16();
    if let Some(header) = exception_header {
        // The header is authoritative for the exception signal; an unreadable
        // header code may still be recovered from a body marker.
        let body_code = match ack {
            ClickHouseAckRead::Complete {
                exception: Some(body),
                ..
            } => body.code,
            _ => None,
        };
        let exception = ClickHouseException {
            code: header.code.or(body_code),
        };
        return classify_success_status_exception(
            cfg,
            code,
            exception,
            "X-ClickHouse-Exception-Code",
        );
    }
    match ack {
        ClickHouseAckRead::Complete {
            byte_len: 0,
            exception: None,
        } => {
            cfg.metrics.record_success(event_count, elapsed);
            DeliveryOutcome::Delivered
        }
        ClickHouseAckRead::Complete {
            exception: Some(exception),
            ..
        } => classify_success_status_exception(
            cfg,
            code,
            exception,
            "an exception in the acknowledgement body",
        ),
        ClickHouseAckRead::Complete {
            byte_len,
            exception: None,
        } => {
            // Non-empty success bodies are not a persistence-proof ACK for
            // INSERT JSONEachRow; keep the spool and retry idempotently.
            let message = format!(
                "clickhouse returned HTTP {code} with an ambiguous non-empty acknowledgement ({byte_len} bytes)"
            );
            cfg.metrics
                .record_failure(FailureReason::Network, message.clone());
            DeliveryOutcome::Retryable { message }
        }
        ClickHouseAckRead::Incomplete { kind } => {
            let message = format!(
                "clickhouse returned HTTP {code} but acknowledgement was incomplete: {}",
                kind.as_str()
            );
            let reason = match kind {
                ClickHouseAckIncomplete::Timeout => FailureReason::Timeout,
                ClickHouseAckIncomplete::LimitExceeded
                | ClickHouseAckIncomplete::TransportFailure => FailureReason::Network,
            };
            cfg.metrics.record_failure(reason, message.clone());
            DeliveryOutcome::Retryable { message }
        }
    }
}

/// Classify a ClickHouse exception reported under HTTP 200/204.
///
/// A known transient server condition (see
/// [`CLICKHOUSE_TRANSIENT_EXCEPTION_CODES`]) is retryable: the spool keeps the
/// rows and replays them with unchanged event IDs once ClickHouse recovers.
/// Every other exception — including one whose code cannot be read — is a
/// permanent row/schema defect. Diagnostics carry only the bounded numeric code.
fn classify_success_status_exception(
    cfg: &ClickHouseFlushConfig,
    code: u16,
    exception: ClickHouseException,
    carrier: &'static str,
) -> DeliveryOutcome {
    if exception.is_transient() {
        let exception_code = exception.code.unwrap_or_default();
        let message = format!(
            "clickhouse returned HTTP {code} with transient ClickHouse exception code {exception_code} in {carrier}"
        );
        cfg.metrics
            .record_failure(FailureReason::Http5xx, message.clone());
        return DeliveryOutcome::Retryable { message };
    }
    let message = format!("clickhouse returned HTTP {code} with {carrier}");
    cfg.metrics
        .record_failure(FailureReason::Http4xx, message.clone());
    DeliveryOutcome::Permanent {
        status: code,
        message,
    }
}

/// Deterministic split point for a 413 replay chunk.
///
/// Prefers `batch_size` when that still shrinks the chunk; otherwise halves.
/// Always returns a value in `1..len` when `len >= 2` so splitting makes progress.
fn replay_split_len(len: usize, batch_size: usize) -> usize {
    debug_assert!(len >= 2);
    let half = len / 2;
    let preferred = batch_size.min(half).max(1);
    preferred.min(len - 1)
}

/// Serialize `batch` into an owned JSONEachRow `String`.
///
/// Production never uses this shape: the resulting `String` outlives any
/// retained-byte reservation, which is exactly the uncharged materialization
/// [`materialize_json_each_row`] exists to prevent. External unit tests use it
/// to build expected wire bytes.
pub fn serialize_json_each_row(batch: &[ChargeEvent]) -> Result<String, String> {
    serialize_json_each_row_projected(batch, None)
}

/// [`serialize_json_each_row`] under an optional compiled projection.
///
/// External unit tests use this to assert that a projected wire representation
/// matches the operator's schema while the native shape is unchanged.
#[doc(hidden)]
pub fn serialize_json_each_row_projected(
    batch: &[ChargeEvent],
    projection: Option<&ChargeEventProjection>,
) -> Result<String, String> {
    validate_charge_batch(batch)?;
    let mut output: Vec<u8> = Vec::new();
    write_json_each_row(&mut output, batch, projection)
        .map_err(|error| format!("{PLUGIN_NAME}: {error}"))?;
    String::from_utf8(output)
        .map_err(|error| format!("{PLUGIN_NAME}: failed to serialize charge event: {error}"))
}

fn classify_reqwest_failure(error: &reqwest::Error) -> FailureReason {
    if error.is_timeout() {
        return FailureReason::Timeout;
    }
    // The rendered error holds the request URL but not its source, so matching
    // text would miss a failed handshake and match a hostname such as
    // `clickhouse-tls`. Only the typed source tells them apart.
    if crate::retry::rustls_error_in_chain(error) {
        FailureReason::Tls
    } else {
        FailureReason::Network
    }
}

fn config_decode_error(error: serde_path_to_error::Error<serde_json::Error>) -> String {
    let path = error.path().to_string();
    // This allowlist controls diagnostic text only, never admission. Serde paths
    // can include document keys, notably below `insert_query_params`; retain
    // only complete schema paths and fixed parent context for all other paths.
    let field = match path.as_str() {
        "mode"
        | "clickhouse"
        | "clickhouse.url"
        | "clickhouse.database"
        | "clickhouse.table"
        | "clickhouse.username"
        | "clickhouse.password_ref"
        | "clickhouse.tls"
        | "clickhouse.tls.ca_file"
        | "clickhouse.tls.client_cert_file"
        | "clickhouse.tls.client_key_file"
        | "clickhouse.tls.verify_hostname"
        | "clickhouse.tls.insecure_skip_verify"
        | "clickhouse.insert_query_params"
        | "clickhouse.allow_lossy_async_insert"
        | "clickhouse.timeout_ms"
        | "batch"
        | "batch.size"
        | "batch.flush_interval_ms"
        | "batch.buffer_capacity"
        | "batch.buffer_max_bytes"
        | "retry"
        | "retry.max_attempts"
        | "retry.initial_delay_ms"
        | "retry.max_delay_ms"
        | "retry.jitter"
        | "spool"
        | "spool.enabled"
        | "spool.dir"
        | "spool.max_bytes"
        | "spool.replay_interval_secs"
        | "spool.delivery_queue_capacity"
        | "spool.compression"
        | "snapshot"
        | "snapshot.interval_secs"
        | "snapshot.emit_zero_deltas"
        | "snapshot.cleanup_interval_secs"
        | "snapshot.stale_entry_ttl_secs"
        | "snapshot.max_entries"
        | "snapshot.max_retained_bytes"
        | "pricing_version"
        | "currency"
        | "include_request_id"
        | "include_trace_id"
        | "pricing_tiers"
        | "bandwidth_pricing"
        | "stream_connection_pricing"
        | "schema"
        | "schema_ref" => path.as_str(),
        path if path.starts_with("clickhouse.insert_query_params.") => {
            "clickhouse.insert_query_params"
        }
        path if path.starts_with("clickhouse.tls.") => "clickhouse.tls",
        path if path.starts_with("clickhouse.") => "clickhouse",
        path if path.starts_with("mode.") => "mode",
        path if path.starts_with("batch.") => "batch",
        path if path.starts_with("retry.") => "retry",
        path if path.starts_with("spool.compression.") => "spool.compression",
        path if path.starts_with("spool.") => "spool",
        path if path.starts_with("snapshot.") => "snapshot",
        _ => "config",
    };
    let inner = error.into_inner().to_string();
    // Serde renders unknown document keys in unescaped backticks. Do not pass
    // that family through the scalar sanitizer, which preserves schema names.
    let reason = if inner.starts_with("unknown field ") {
        // Reconstruct choices from the derived structs above, never from an
        // error suffix: a document key can itself contain serde delimiters.
        // Keep these diagnostic-only sets in sync with all seven config structs.
        let fields = match field {
            "config" => {
                "mode clickhouse batch retry spool snapshot pricing_version currency \
                include_request_id include_trace_id pricing_tiers bandwidth_pricing \
                stream_connection_pricing schema schema_ref"
            }
            "clickhouse" => {
                "url database table username password_ref tls insert_query_params \
                allow_lossy_async_insert timeout_ms"
            }
            "clickhouse.tls" => {
                "ca_file client_cert_file client_key_file verify_hostname \
                insecure_skip_verify"
            }
            "batch" => "size flush_interval_ms buffer_capacity buffer_max_bytes",
            "retry" => "max_attempts initial_delay_ms max_delay_ms jitter",
            "spool" => {
                "enabled dir max_bytes replay_interval_secs delivery_queue_capacity \
                compression"
            }
            "snapshot" => {
                "interval_secs emit_zero_deltas cleanup_interval_secs \
                stale_entry_ttl_secs max_entries max_retained_bytes"
            }
            _ => "",
        };
        let choices = fields
            .split_ascii_whitespace()
            .map(|field| format!("`{field}`"))
            .collect::<Vec<_>>();
        if choices.is_empty() {
            "unknown field".to_string()
        } else {
            format!("unknown field; expected one of {}", choices.join(", "))
        }
    } else {
        crate::util::deserialization::sanitize_message(&inner)
    };
    format!("{PLUGIN_NAME}: invalid `config` at `{field}`: {reason}")
}

fn validate_config(config: &ApiChargebackSinkConfig) -> Result<(), String> {
    let url = parse_clickhouse_url(&config.clickhouse.url)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.url` must not contain user-info; use `clickhouse.username`/`clickhouse.password_ref`"
        ));
    }
    validate_clickhouse_identifier(&config.clickhouse.database, "database", 1)?;
    validate_clickhouse_identifier(&config.clickhouse.table, "table", 2)?;
    if config.clickhouse.timeout_ms == 0 || config.clickhouse.timeout_ms > MAX_CLICKHOUSE_TIMEOUT_MS
    {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.timeout_ms` must be between 1 and {MAX_CLICKHOUSE_TIMEOUT_MS}"
        ));
    }
    validate_query_params(&config.clickhouse.insert_query_params)?;
    // The sink skips hostname verification only together with a pinned CA
    // bundle or with certificate verification off; anything else fails when the
    // client is built, so the sink could never activate. Refuse it at admission
    // instead.
    if !config.clickhouse.tls.verify_hostname
        && !config.clickhouse.tls.insecure_skip_verify
        && config.clickhouse.tls.ca_file.is_none()
    {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.tls.verify_hostname: false` requires `clickhouse.tls.ca_file` (the server certificate is still verified against that pinned bundle) or `clickhouse.tls.insecure_skip_verify: true`"
        ));
    }
    validate_insert_durability_settings(&config.clickhouse)?;

    if config.batch.size == 0 || config.batch.size > MAX_BATCH_SIZE {
        return Err(format!(
            "{PLUGIN_NAME}: `batch.size` must be between 1 and {MAX_BATCH_SIZE}"
        ));
    }
    if config.batch.buffer_capacity == 0 || config.batch.buffer_capacity > MAX_BUFFER_CAPACITY {
        return Err(format!(
            "{PLUGIN_NAME}: `batch.buffer_capacity` must be between 1 and {MAX_BUFFER_CAPACITY}"
        ));
    }
    if config.batch.buffer_max_bytes < MAX_CHARGE_EVENT_BYTES
        || config.batch.buffer_max_bytes > HARD_MAX_BUFFER_MAX_BYTES
    {
        return Err(format!(
            "{PLUGIN_NAME}: `batch.buffer_max_bytes` must be between {MAX_CHARGE_EVENT_BYTES} and {HARD_MAX_BUFFER_MAX_BYTES}"
        ));
    }
    if config.batch.flush_interval_ms == 0
        || config.batch.flush_interval_ms > MAX_BATCH_FLUSH_INTERVAL_MS
    {
        return Err(format!(
            "{PLUGIN_NAME}: `batch.flush_interval_ms` must be between 1 and {MAX_BATCH_FLUSH_INTERVAL_MS}"
        ));
    }
    if config.retry.max_attempts == 0 || config.retry.max_attempts > MAX_RETRY_MAX_ATTEMPTS {
        return Err(format!(
            "{PLUGIN_NAME}: `retry.max_attempts` must be between 1 and {MAX_RETRY_MAX_ATTEMPTS}"
        ));
    }
    if config.retry.initial_delay_ms > MAX_RETRY_DELAY_MS {
        return Err(format!(
            "{PLUGIN_NAME}: `retry.initial_delay_ms` must be between 0 and {MAX_RETRY_DELAY_MS}"
        ));
    }
    if config.retry.max_delay_ms > MAX_RETRY_DELAY_MS {
        return Err(format!(
            "{PLUGIN_NAME}: `retry.max_delay_ms` must be between 0 and {MAX_RETRY_DELAY_MS}"
        ));
    }
    if config.retry.max_delay_ms < config.retry.initial_delay_ms {
        return Err(format!(
            "{PLUGIN_NAME}: `retry.max_delay_ms` must be >= `retry.initial_delay_ms`"
        ));
    }
    let worst_case_delay_ms = worst_case_inter_attempt_delay_ms(
        config.retry.max_attempts,
        config.retry.initial_delay_ms,
        config.retry.max_delay_ms,
    );
    if worst_case_delay_ms > MAX_RETRY_TOTAL_DELAY_MS {
        return Err(format!(
            "{PLUGIN_NAME}: `retry` worst-case cumulative inter-attempt delay (\"{worst_case_delay_ms}\" ms) exceeds the {MAX_RETRY_TOTAL_DELAY_MS} ms budget; reduce `retry.max_attempts`, `retry.initial_delay_ms`, and/or `retry.max_delay_ms`"
        ));
    }
    if config.spool.enabled {
        if config.spool.max_bytes < MIN_SPOOL_MAX_BYTES {
            return Err(format!(
                "{PLUGIN_NAME}: `spool.max_bytes` must be at least {MIN_SPOOL_MAX_BYTES} bytes (policy floor for a usable durable spool)"
            ));
        }
        if config.spool.replay_interval_secs == 0 {
            return Err(format!(
                "{PLUGIN_NAME}: `spool.replay_interval_secs` must be at least 1"
            ));
        }
        if config.spool.delivery_queue_capacity == 0
            || config.spool.delivery_queue_capacity > MAX_BUFFER_CAPACITY
        {
            return Err(format!(
                "{PLUGIN_NAME}: `spool.delivery_queue_capacity` must be between 1 and {MAX_BUFFER_CAPACITY}"
            ));
        }
        // Shape-only: do not mkdir/chmod/probe here. Live storage preparation
        // starts only after the candidate generation is committed.
        validate_spool_dir_shape(&config.spool.dir)?;
    } else if config.mode == SinkMode::Snapshot {
        return Err(format!(
            "{PLUGIN_NAME}: `snapshot` mode requires `spool.enabled=true` so emitted deltas remain durable during ClickHouse outages"
        ));
    }
    if config.snapshot.interval_secs == 0 {
        return Err(format!(
            "{PLUGIN_NAME}: `snapshot.interval_secs` must be at least 1"
        ));
    }
    if config.snapshot.cleanup_interval_secs == 0 {
        return Err(format!(
            "{PLUGIN_NAME}: `snapshot.cleanup_interval_secs` must be at least 1"
        ));
    }
    if config.snapshot.stale_entry_ttl_secs == 0 {
        return Err(format!(
            "{PLUGIN_NAME}: `snapshot.stale_entry_ttl_secs` must be at least 1"
        ));
    }
    if config.snapshot.stale_entry_ttl_secs < config.snapshot.interval_secs {
        return Err(format!(
            "{PLUGIN_NAME}: `snapshot.stale_entry_ttl_secs` must be >= `snapshot.interval_secs` so idle keys cannot expire before their first durable emission window"
        ));
    }
    if config.snapshot.max_entries == 0 || config.snapshot.max_entries > MAX_BUFFER_CAPACITY {
        return Err(format!(
            "{PLUGIN_NAME}: `snapshot.max_entries` must be between 1 and {MAX_BUFFER_CAPACITY}"
        ));
    }
    if config.snapshot.max_retained_bytes < MAX_CHARGE_EVENT_BYTES
        || config.snapshot.max_retained_bytes > HARD_MAX_BUFFER_MAX_BYTES
    {
        return Err(format!(
            "{PLUGIN_NAME}: `snapshot.max_retained_bytes` must be between {MAX_CHARGE_EVENT_BYTES} and {HARD_MAX_BUFFER_MAX_BYTES}"
        ));
    }
    if config
        .clickhouse
        .password_ref
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty() && url.scheme() != "https")
    {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.password_ref` requires `clickhouse.url` to use `https://`"
        ));
    }
    if config
        .clickhouse
        .password_ref
        .as_deref()
        .is_some_and(|value| {
            !value.trim().is_empty()
                && (config.clickhouse.tls.insecure_skip_verify
                    || !config.clickhouse.tls.verify_hostname)
        })
    {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.password_ref` cannot be used when ClickHouse TLS certificate or hostname verification is disabled"
        ));
    }
    // Shape-only secret-ref check (do not materialize the env value here).
    if let Some(reference) = config
        .clickhouse
        .password_ref
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        validate_plugin_secret_env_name(PASSWORD_REF_FIELD, reference)?;
        // The password is only ever sent as the HTTP Basic password of
        // `clickhouse.username`. Without a username the resolved secret would be
        // silently discarded and every INSERT would go out unauthenticated.
        if config.clickhouse.username.is_none() {
            return Err(format!(
                "{PLUGIN_NAME}: `clickhouse.password_ref` requires `clickhouse.username`; the password is sent as the HTTP Basic password of that user"
            ));
        }
    }
    // A blank username would send `Basic <":password">` (or an empty user),
    // which never names the intended ClickHouse account.
    if config
        .clickhouse
        .username
        .as_deref()
        .is_some_and(|username| username.trim().is_empty())
    {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.username` must not be empty or whitespace when set"
        ));
    }
    // Pair completeness is a pure Option shape, so it belongs in cold
    // admission rather than in client construction alone. Reading or parsing
    // the PEM files stays in `build_clickhouse_http_client`, which keeps
    // `validate` free of filesystem side effects while refusing a
    // configuration that could only ever abort serving startup.
    if config.clickhouse.tls.client_cert_file.is_some()
        != config.clickhouse.tls.client_key_file.is_some()
    {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.tls.client_cert_file` and `clickhouse.tls.client_key_file` must be set together"
        ));
    }
    if config.pricing_version.trim().is_empty() {
        return Err(format!(
            "{PLUGIN_NAME}: `pricing_version` must not be empty"
        ));
    }
    if config.currency.trim().is_empty() {
        return Err(format!("{PLUGIN_NAME}: `currency` must not be empty"));
    }
    // Both labels are copied verbatim into exported rows and count
    // against `MAX_CHARGE_EVENT_BYTES`. An unbounded label therefore admits a
    // configuration in which every per-event charge is refused after the
    // request already succeeded, silently disabling billing export. Reject the
    // label instead of truncating it: a truncated currency or pricing
    // generation would merge two distinct billing identities in ClickHouse.
    if config.currency.len() > MAX_LABEL_LEN {
        return Err(format!(
            "{PLUGIN_NAME}: `currency` must be at most {MAX_LABEL_LEN} UTF-8 bytes"
        ));
    }
    if config.pricing_version.len() > MAX_LABEL_LEN {
        return Err(format!(
            "{PLUGIN_NAME}: `pricing_version` must be at most {MAX_LABEL_LEN} UTF-8 bytes"
        ));
    }
    Ok(())
}

fn validate_spool_dir_shape(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{PLUGIN_NAME}: `spool.dir` must not be empty"));
    }
    // Reject NUL-containing paths without touching the filesystem.
    let display = path.to_string_lossy();
    if display.contains('\0') {
        return Err(format!(
            "{PLUGIN_NAME}: `spool.dir` must not contain NUL bytes"
        ));
    }
    // The managed-path containment check compares lexically normalized spool
    // paths with `spool.dir` as written, so a leading `.` or any `..`
    // component can never pass it: such a config used to validate and then
    // abort `run` with "managed spool path ... is outside root" (issue #7660).
    // A plain relative path (`spool`) still resolves against the working
    // directory.
    if path.components().any(|component| {
        matches!(
            component,
            std::path::Component::CurDir | std::path::Component::ParentDir
        )
    }) {
        return Err(format!(
            "{PLUGIN_NAME}: `spool.dir` must not start with a `.` component or contain a `..` \
             component; use an absolute path"
        ));
    }
    Ok(())
}

/// `build_insert_url` replaces the URL query with the sink's own INSERT
/// parameters, so settings written into `clickhouse.url` never reach
/// ClickHouse. Configs carrying them were accepted before, so this warns
/// rather than refusing (issue #7660). The query itself is not logged: it can
/// carry credentials.
fn warn_ignored_clickhouse_url_components(url: &Url) {
    let has_query = url.query().is_some_and(|query| !query.is_empty());
    let has_fragment = url.fragment().is_some_and(|fragment| !fragment.is_empty());
    if has_query || has_fragment {
        warn!(
            plugin = PLUGIN_NAME,
            "{PLUGIN_NAME}: the query string and fragment of `clickhouse.url` are ignored; \
             set ClickHouse INSERT settings in `clickhouse.insert_query_params` instead \
             (deprecated: a future release will refuse them)"
        );
    }
}

fn parse_clickhouse_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw)
        .map_err(|_| format!("{PLUGIN_NAME}: invalid `clickhouse.url`: malformed URL"))?;
    match url.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(format!(
                "{PLUGIN_NAME}: `clickhouse.url` must use `http://` or `https://` (got {scheme:?})"
            ));
        }
    }
    if url.host_str().is_none() {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.url` must include a hostname or IP address"
        ));
    }
    Ok(url)
}

/// ClickHouse database/table names are interpolated directly into the
/// `INSERT INTO <table> FORMAT JSONEachRow` query string in [`build_insert_url`],
/// so restrict them to a safe identifier charset (ASCII letters, digits,
/// underscore, and a `.` db-qualifier) to keep operator config from injecting
/// SQL into the export query.
///
/// `max_parts` bounds the dot-separated qualification: `database` is a single
/// identifier (1) and `table` is `table` or `database.table` (2), the only
/// unquoted INSERT target shapes ClickHouse accepts.
fn validate_clickhouse_identifier(
    value: &str,
    field: &str,
    max_parts: usize,
) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.{field}` must not be empty"
        ));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.{field}` may only contain ASCII letters, digits, underscores, and dots"
        ));
    }
    // The charset alone admits names ClickHouse can never parse unquoted
    // (`123charges`, `.`, `ferrum.`, `a..b`), which would turn every INSERT
    // into a syntax error and dead-letter every row. Each dot-separated part
    // must be a plain identifier: nonempty and not starting with a digit.
    if value
        .split('.')
        .any(|part| part.is_empty() || part.starts_with(|c: char| c.is_ascii_digit()))
    {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.{field}` must be a ClickHouse identifier: each dot-separated part must be nonempty and must not start with a digit"
        ));
    }
    if value.split('.').count() > max_parts {
        return Err(if max_parts == 1 {
            format!(
                "{PLUGIN_NAME}: `clickhouse.{field}` must be a single ClickHouse identifier without dots"
            )
        } else {
            format!(
                "{PLUGIN_NAME}: `clickhouse.{field}` must be `table` or `database.table` (at most one dot)"
            )
        });
    }
    Ok(())
}

/// ClickHouse parameter names that carry a reusable credential.
///
/// ClickHouse accepts `user`/`password`/`access_token` as HTTP query
/// parameters, so an operator could authenticate that way. Ferrum does not
/// support it: `clickhouse.username` and `clickhouse.password_ref` are the
/// dedicated channel and send the credential as an HTTP Basic header, which is
/// never rendered in diagnostics and never appended to a URL. Admitting the
/// query form would put a reusable database credential into the configured
/// `insert_query_params` map — a value that admin projections and config
/// exports treat as ordinary tuning.
///
/// This list is exact-match and lowercase; it is deliberately bounded rather
/// than a substring screen so that legitimate ClickHouse settings are never
/// refused by accident.
const CREDENTIAL_QUERY_PARAM_NAMES: &[&str] = &["access_token", "password", "session_id", "user"];

/// Substrings that mark an operator-invented credential-bearing parameter name.
///
/// ClickHouse has no settings containing these tokens, so a name that does is
/// far more likely to be a hand-rolled secret than a tuning knob. Kept short
/// and explicit for the same reason as [`CREDENTIAL_QUERY_PARAM_NAMES`].
const CREDENTIAL_QUERY_PARAM_MARKERS: &[&str] = &[
    "apikey",
    "api_key",
    "credential",
    "passwd",
    "secret",
    "token",
];

/// INSERT URL parameters the sink itself sets from `clickhouse.database` and
/// the fixed `INSERT INTO <table> FORMAT JSONEachRow` statement. A second
/// occurrence from `insert_query_params` would leave the executed statement or
/// database to ClickHouse's duplicate-parameter handling — escaping the
/// identifier confinement on `database`/`table` — so these names are reserved.
/// Exact-match and lowercase; compared case-insensitively.
const RESERVED_QUERY_PARAM_NAMES: &[&str] = &["database", "query"];

fn validate_query_params(params: &HashMap<String, String>) -> Result<(), String> {
    for (key, value) in params {
        if key.is_empty() || key.len() > 128 || key.chars().any(char::is_control) {
            return Err(format!(
                "{PLUGIN_NAME}: `clickhouse.insert_query_params` contains invalid key"
            ));
        }
        // Reject credential-bearing *names* outright. Values stay arbitrary
        // (bounded length, no control characters) and are protected instead by
        // never rendering the INSERT query string in any diagnostic — see
        // `ClickHouseFlushConfig::redacted_insert_url`.
        let lowered = key.to_ascii_lowercase();
        if CREDENTIAL_QUERY_PARAM_NAMES.contains(&lowered.as_str())
            || CREDENTIAL_QUERY_PARAM_MARKERS
                .iter()
                .any(|marker| lowered.contains(marker))
        {
            return Err(format!(
                "{PLUGIN_NAME}: `clickhouse.insert_query_params` key {key:?} names a credential; \
                 ClickHouse credentials belong in `clickhouse.username` and \
                 `clickhouse.password_ref`, which are sent as an HTTP Basic header rather than \
                 appended to the INSERT URL"
            ));
        }
        if RESERVED_QUERY_PARAM_NAMES.contains(&lowered.as_str()) {
            return Err(format!(
                "{PLUGIN_NAME}: `clickhouse.insert_query_params` key {key:?} is reserved; the sink \
                 sets `database` from `clickhouse.database` and `query` to its fixed INSERT \
                 statement for `clickhouse.table`"
            ));
        }
        if value.len() > 512 || value.chars().any(char::is_control) {
            return Err(format!(
                "{PLUGIN_NAME}: `clickhouse.insert_query_params` key {key:?} contains invalid value"
            ));
        }
    }
    Ok(())
}

/// Durable mode rejects fire-and-forget async inserts unless the operator sets
/// an explicitly named lossy opt-in that cannot be confused with durable mode.
fn validate_insert_durability_settings(cfg: &ClickHouseConfig) -> Result<(), String> {
    let Some(wait_value) = cfg.insert_query_params.get(WAIT_FOR_ASYNC_INSERT_PARAM) else {
        return Ok(());
    };
    if !is_falsy_clickhouse_setting(wait_value) {
        return Ok(());
    }
    if !cfg.allow_lossy_async_insert {
        return Err(format!(
            "{PLUGIN_NAME}: `clickhouse.insert_query_params.{WAIT_FOR_ASYNC_INSERT_PARAM}`=\
             {wait_value:?} disables persistence-aware acknowledgement; set \
             `wait_for_async_insert` to `1` for durable export, or set \
             `clickhouse.allow_lossy_async_insert=true` to explicitly opt into \
             fire-and-forget loss"
        ));
    }
    Ok(())
}

fn is_falsy_clickhouse_setting(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn build_insert_url(base: &Url, cfg: &ClickHouseConfig) -> String {
    let mut url = base.clone();
    url.set_query(None);
    url.set_fragment(None);
    let pins_durable_async_ack = !cfg
        .insert_query_params
        .contains_key(WAIT_FOR_ASYNC_INSERT_PARAM);
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("database", &cfg.database);
        pairs.append_pair(
            "query",
            &format!("INSERT INTO {} FORMAT JSONEachRow", cfg.table),
        );
        for (key, value) in &cfg.insert_query_params {
            pairs.append_pair(key, value);
        }
        if pins_durable_async_ack {
            // Pin persistence-aware async-insert acknowledgement on every
            // durable request. ClickHouse user/profile defaults may enable
            // async_insert with wait_for_async_insert=0 even when Ferrum omits
            // both settings. An explicit falsy value remains available only
            // through the separately validated lossy opt-in.
            pairs.append_pair(WAIT_FOR_ASYNC_INSERT_PARAM, "1");
        }
    }
    url.to_string()
}

fn sanitized_endpoint(url: &Url) -> String {
    let mut safe = url.clone();
    let _ = safe.set_username("");
    let _ = safe.set_password(None);
    safe.set_query(None);
    safe.set_fragment(None);
    safe.to_string().trim_end_matches('/').to_string()
}

fn resolve_password_ref(password_ref: Option<&str>) -> Result<Option<String>, String> {
    let Some(reference) = password_ref
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    resolve_plugin_secret_env(PASSWORD_REF_FIELD, reference).map(Some)
}

fn build_clickhouse_http_client(
    cfg: &ClickHouseConfig,
    shared: &PluginHttpClient,
) -> Result<ClickHouseHttpClient, String> {
    let custom_tls = cfg.tls.ca_file.is_some()
        || cfg.tls.client_cert_file.is_some()
        || cfg.tls.client_key_file.is_some()
        || !cfg.tls.verify_hostname
        || cfg.tls.insecure_skip_verify;
    if !custom_tls {
        return Ok(ClickHouseHttpClient::Shared(Box::new(shared.clone())));
    }

    if cfg.tls.insecure_skip_verify {
        warn!(
            plugin = PLUGIN_NAME,
            "ClickHouse TLS certificate verification is disabled; use only for testing"
        );
    }
    if !cfg.tls.verify_hostname {
        warn!(
            plugin = PLUGIN_NAME,
            "ClickHouse TLS hostname verification is disabled; use only for testing"
        );
    }
    let ca_pem = match cfg.tls.ca_file.as_ref() {
        Some(ca_file) => Some(
            fs::read(ca_file)
                .map_err(|_| format!("{PLUGIN_NAME}: failed to read `clickhouse.tls.ca_file`"))?,
        ),
        None => None,
    };
    if let Some(pem) = ca_pem.as_ref() {
        let certificates = reqwest::Certificate::from_pem_bundle(pem).map_err(|_| {
            format!("{PLUGIN_NAME}: failed to parse `clickhouse.tls.ca_file`: invalid PEM bundle")
        })?;
        if certificates.is_empty() && !cfg.tls.insecure_skip_verify {
            return Err(format!(
                "{PLUGIN_NAME}: `clickhouse.tls.ca_file` contains no certificates"
            ));
        }
    }
    let identity_pem = match (&cfg.tls.client_cert_file, &cfg.tls.client_key_file) {
        (Some(cert), Some(key)) => {
            let cert_pem = fs::read(cert).map_err(|_| {
                format!("{PLUGIN_NAME}: failed to read `clickhouse.tls.client_cert_file`")
            })?;
            let key_pem = fs::read(key).map_err(|_| {
                format!("{PLUGIN_NAME}: failed to read `clickhouse.tls.client_key_file`")
            })?;
            Some((cert_pem, key_pem))
        }
        (None, None) => None,
        _ => {
            return Err(format!(
                "{PLUGIN_NAME}: `clickhouse.tls.client_cert_file` and `clickhouse.tls.client_key_file` must be set together"
            ));
        }
    };
    let identity_error = || {
        format!(
            "{PLUGIN_NAME}: failed to parse ClickHouse client identity: invalid PEM in \
             `clickhouse.tls.client_cert_file` or `clickhouse.tls.client_key_file`"
        )
    };
    let reqwest_identity = match identity_pem.as_ref() {
        Some((cert_pem, key_pem)) => {
            let mut pem = cert_pem.clone();
            pem.push(b'\n');
            pem.extend_from_slice(key_pem);
            Some(reqwest::Identity::from_pem(&pem).map_err(|_| identity_error())?)
        }
        None => None,
    };
    // Gateway CRLs apply only while this client verifies the server fully
    // (issue #6651); with verification or hostname checks disabled the
    // operator has opted out of server authentication for this sink.
    let verification = if cfg.tls.insecure_skip_verify {
        DedicatedVerification::Disabled
    } else if cfg.tls.verify_hostname {
        DedicatedVerification::Full
    } else {
        DedicatedVerification::ChainOnly
    };
    use rustls::pki_types::pem::PemObject;
    let client_auth = match identity_pem.as_ref() {
        Some((cert_pem, key_pem)) if verification != DedicatedVerification::Disabled => {
            let certs = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| identity_error())?;
            if certs.is_empty() {
                return Err(identity_error());
            }
            let key = crate::tls::parse_pem_private_key(
                key_pem,
                "ClickHouse client key",
                "clickhouse.tls.client_key_file",
            )
            .map_err(|_| identity_error())?;
            Some((certs, key))
        }
        _ => None,
    };

    let dns_cache = shared.dns_cache().cloned();
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let insecure_skip_verify = cfg.tls.insecure_skip_verify;
    shared
        .dedicated_client(
            verification,
            ca_pem.as_deref(),
            client_auth,
            DedicatedClientAlpn::Negotiated,
            move |verified_tls| {
                // Ignore ambient `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` /
                // `NO_PROXY` process state (matches the shared PluginHttpClient
                // builders). With a proxy selected, the connector dials and
                // screens the *proxy* while the proxy resolves and connects to
                // the configured ClickHouse host, so the ultimate destination
                // address never passes the `DnsCacheResolver` egress screen
                // installed below.
                let mut builder = reqwest::Client::builder()
                    .no_proxy()
                    .connect_timeout(timeout)
                    .timeout(timeout)
                    // Do not follow redirects: a 3xx from an allowed ClickHouse
                    // host could otherwise bounce an export to an
                    // egress-policy-denied IP (matches the shared
                    // PluginHttpClient redirect policy).
                    .redirect(reqwest::redirect::Policy::none());
                if let Some(dns_cache) = dns_cache.clone() {
                    builder = builder.dns_resolver(Arc::new(DnsCacheResolver::new(dns_cache)));
                }
                match verified_tls {
                    // CA, client identity and the server verifier are all in
                    // the preconfigured rustls config.
                    Some(tls) => builder = builder.use_preconfigured_tls(tls),
                    None => {
                        builder = builder.danger_accept_invalid_certs(insecure_skip_verify);
                        if let Some(identity) = reqwest_identity.clone() {
                            builder = builder.identity(identity);
                        }
                    }
                }
                builder.build().map_err(|_| {
                    "failed to build ClickHouse HTTP client for `clickhouse.tls`".to_string()
                })
            },
        )
        .map(ClickHouseHttpClient::Dedicated)
        .map_err(|error| format!("{PLUGIN_NAME}: {error}"))
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpoolStats {
    pub files: u64,
    pub bytes: u64,
}

/// Authoritative owned-file/byte gauges maintained across write, eviction,
/// replay, quarantine, dead-letter, and cleanup transitions.
///
/// Status and Prometheus scrapes read these atomics (or the last successful
/// reconcile publish) instead of walking the spool. Background workers refresh
/// absolute on-disk truth through a bounded `spawn_blocking` inventory and keep
/// the previous values when that reconcile fails.
#[derive(Debug, Default)]
struct SpoolUsageCounters {
    files: AtomicU64,
    bytes: AtomicU64,
    /// Test-only observation of how many times this manager inventoried owned
    /// spool metadata. Production scrapes must not increment it.
    inventory_walks: AtomicU64,
}

impl SpoolUsageCounters {
    fn snapshot(&self) -> SpoolStats {
        SpoolStats {
            files: self.files.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
        }
    }

    fn publish(&self, stats: SpoolStats) {
        self.files.store(stats.files, Ordering::Relaxed);
        self.bytes.store(stats.bytes, Ordering::Relaxed);
    }

    fn account_add(&self, files: u64, bytes: u64) {
        let _ = self
            .files
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_add(files))
            });
        let _ = self
            .bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_add(bytes))
            });
    }

    fn account_sub(&self, files: u64, bytes: u64) {
        // Filesystem races (peer unlink, duplicate finalize) must never wrap.
        let _ = self
            .files
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(files))
            });
        let _ = self
            .bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(bytes))
            });
    }
}

/// One owned spool artifact with the size used for quota accounting.
#[derive(Debug, Clone)]
struct OwnedSpoolEntry {
    path: PathBuf,
    len: u64,
}

/// Single walk/sort/stat snapshot of owned spool usage.
#[derive(Debug, Clone, Default)]
struct OwnedSpoolInventory {
    entries: Vec<OwnedSpoolEntry>,
    stats: SpoolStats,
}

/// Deterministic report from one quota-eviction admission attempt.
///
/// External tests use this to prove multi-file reclaim is planned from a single
/// inventory/sort rather than rescanning after every deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuotaEvictionReport {
    /// How many times owned spool metadata was inventoried/sorted. Greater than
    /// one only when a selected candidate disappeared and the snapshot had to be
    /// refreshed before an admission decision could be made.
    pub inventory_passes: u64,
    /// Owned files observed, summed across every inventory pass.
    pub files_inventoried: u64,
    /// Owned bytes observed by the first inventory pass, before any deletion.
    pub bytes_before: u64,
    /// Files successfully unlinked during the pass.
    pub files_deleted: u64,
    /// Bytes freed according to the inventory snapshot sizes.
    pub bytes_freed: u64,
}

/// Versioned durable ownership record for one managed chargeback spool namespace.
///
/// Binds the whole namespace to the accepted plugin-config identity, the Ferrum
/// namespace/ledger, the node identity, and the ClickHouse destination/schema it
/// was produced for. It holds no credentials: `destination_endpoint` is the
/// credential-free configured base URL (including its path, when present) and
/// the ClickHouse password is deliberately excluded so neither the record nor
/// the derived digest is credential-derived. Replay validates this record before
/// touching any billing file, and every individual file additionally carries
/// [`SpoolOwner::tag`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SpoolNamespaceMeta {
    version: u32,
    owner_digest: String,
    owner_tag: String,
    plugin_config_id: String,
    ferrum_namespace: String,
    destination_endpoint: String,
    database: String,
    table: String,
    node_id: String,
    created_at_unix: i64,
}

/// Stable, validated, non-secret spool ownership identity.
#[derive(Debug, Clone)]
struct SpoolOwner {
    plugin_config_id: Arc<str>,
    ferrum_namespace: Arc<str>,
    destination_endpoint: Arc<str>,
    database: Arc<str>,
    table: Arc<str>,
    node_id: Arc<str>,
    /// Full hex digest over the complete ownership tuple.
    digest: Arc<str>,
    /// Digest prefix embedded in every managed filename.
    tag: Arc<str>,
}

impl SpoolOwner {
    fn new(
        plugin_config_id: impl Into<Arc<str>>,
        ferrum_namespace: impl Into<Arc<str>>,
        destination_endpoint: impl Into<Arc<str>>,
        database: impl Into<Arc<str>>,
        table: impl Into<Arc<str>>,
        node_id: impl Into<Arc<str>>,
    ) -> Self {
        let plugin_config_id = plugin_config_id.into();
        let ferrum_namespace = ferrum_namespace.into();
        let destination_endpoint = destination_endpoint.into();
        let database = database.into();
        let table = table.into();
        let node_id = node_id.into();
        let digest = spool_owner_digest(&[
            plugin_config_id.as_ref(),
            ferrum_namespace.as_ref(),
            destination_endpoint.as_ref(),
            database.as_ref(),
            table.as_ref(),
            node_id.as_ref(),
        ]);
        let tag = digest[..SPOOL_OWNER_TAG_LEN].to_string();
        Self {
            plugin_config_id,
            ferrum_namespace,
            destination_endpoint,
            database,
            table,
            node_id,
            digest: Arc::<str>::from(digest),
            tag: Arc::<str>::from(tag),
        }
    }

    fn to_meta(&self, created_at_unix: i64) -> SpoolNamespaceMeta {
        SpoolNamespaceMeta {
            version: SPOOL_FORMAT_VERSION,
            owner_digest: self.digest.to_string(),
            owner_tag: self.tag.to_string(),
            plugin_config_id: self.plugin_config_id.to_string(),
            ferrum_namespace: self.ferrum_namespace.to_string(),
            destination_endpoint: self.destination_endpoint.to_string(),
            database: self.database.to_string(),
            table: self.table.to_string(),
            node_id: self.node_id.to_string(),
            created_at_unix,
        }
    }

    fn matches_meta(&self, meta: &SpoolNamespaceMeta) -> bool {
        meta.version == SPOOL_FORMAT_VERSION
            && meta.owner_digest == self.digest.as_ref()
            && self.matches_tag(&meta.owner_tag)
            && meta.plugin_config_id == self.plugin_config_id.as_ref()
            && meta.ferrum_namespace == self.ferrum_namespace.as_ref()
            && meta.destination_endpoint == self.destination_endpoint.as_ref()
            && meta.database == self.database.as_ref()
            && meta.table == self.table.as_ref()
            && meta.node_id == self.node_id.as_ref()
    }

    fn matches_tag(&self, tag: &str) -> bool {
        tag == self.tag.as_ref()
    }
}

/// Domain-separated, length-prefixed ownership digest.
///
/// Length prefixes keep two different tuples from colliding by shifting text
/// across a field boundary (`db="a", table="bc"` versus `db="ab", table="c"`).
fn spool_owner_digest(fields: &[&str]) -> String {
    use crate::fips::approved::Sha256;
    let mut hasher = Sha256::new();
    hasher.update(SPOOL_OWNER_DIGEST_DOMAIN);
    hasher.update(u64::from(SPOOL_FORMAT_VERSION).to_be_bytes());
    for field in fields {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    let digest = hasher.finalize();
    hex::encode(&digest[..])
}

/// Durable-write step a test asks one spool manager to fail at.
///
/// Fault selection is per-[`SpoolManager`] state supplied at construction, not a
/// process-global switch, so no production sink can be steered away from the
/// real filesystem calls.
///
/// Compiled only with the `test-support` cargo feature (issue #7122), which
/// test targets enable through the crate's self dev-dependency: a production
/// build carries no fault-injection entry point on the billing-spool
/// fsync/rename path. Constructed by the external unit-test suite via
/// [`SpoolManager::for_tests_with_owner_and_faults`].
#[cfg(feature = "test-support")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoolFsFault {
    None,
    FileSync,
    Rename,
    DirOpen,
    DirSync,
    /// A peer republishes the final path between this attempt's rename and its
    /// parent-directory fsync, and that fsync then fails. Models the
    /// interleaving in which a path-based rollback would unlink an entry this
    /// attempt no longer owns.
    PeerRepublishThenDirSync,
}

/// Whether any other *legitimate protocol writer* can publish to the name this
/// attempt is publishing to.
///
/// This is a statement about the protocol's own name generation, not a proof
/// about the filesystem. The variant only decides *whether an unlink is ever
/// considered*; when it is, the pathname is compared with the still-open writer
/// descriptor by [`remove_path_if_descriptor_matches`] while every cooperating
/// Ferrum writer is excluded by the namespace lock. The descriptor keeps the
/// published inode stable and makes that comparison meaningful; the shared lock,
/// rather than the descriptor alone, prevents a protocol peer from interleaving
/// a rename between the comparison and unlink. A fully adversarial process with
/// the same UID can already mutate the owner-only spool tree directly and is
/// outside that cooperative-writer trust boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoolFinalOwnership {
    /// A name generated so that no other writer of this protocol publishes to
    /// it: the ULID-derived data batch `<ulid>.<owner_tag>.<ext>`, and the
    /// `<that name>.rejected.meta` dead-letter record derived from one. Rollback
    /// after a post-rename failure unlinks such a final *only* when the locked
    /// identity check still resolves it to the descriptor this attempt wrote; a
    /// replacement already visible at that boundary is left byte-for-byte
    /// untouched.
    Unique,
    /// A well-known name every writer of the namespace publishes to — currently
    /// only `spool.meta.json`. Rollback never unlinks such a final, even when it
    /// is still provably this attempt's: a peer's newer manifest is a legitimate
    /// publication to that name, so "never unlink" is the only safe rule for it.
    Shared,
}

/// Durable-write steps for the atomic spool publish sequence.
///
/// Production always uses [`SpoolFsOps::REAL`]; only a `test-support` build can
/// substitute a failing step (`SpoolFsOps::with_fault`). Parent-directory
/// fsync is a Unix-only step, so the two directory hooks are unread on other
/// targets.
#[derive(Clone, Copy)]
#[cfg_attr(not(unix), allow(dead_code))]
struct SpoolFsOps {
    sync_file: fn(&File, &Path) -> Result<(), String>,
    rename: fn(&Path, &Path) -> Result<(), String>,
    /// Runs immediately after a successful rename. Production wires it to a
    /// no-op; tests use it to interleave a peer republication of the final path
    /// between this attempt's rename and its parent-directory fsync.
    after_rename: fn(&Path),
    open_dir: fn(&Path) -> Result<File, String>,
    sync_dir: fn(&File, &Path) -> Result<(), String>,
}

impl SpoolFsOps {
    const REAL: Self = Self {
        sync_file: real_sync_spool_file,
        rename: real_rename_spool_file,
        after_rename: noop_after_rename,
        open_dir: real_open_spool_dir,
        sync_dir: real_sync_spool_dir,
    };

    #[cfg(feature = "test-support")]
    fn with_fault(fault: SpoolFsFault) -> Self {
        let mut ops = Self::REAL;
        match fault {
            SpoolFsFault::None => {}
            SpoolFsFault::FileSync => ops.sync_file = fail_sync_spool_file,
            SpoolFsFault::Rename => ops.rename = fail_rename_spool_file,
            SpoolFsFault::DirOpen => ops.open_dir = fail_open_spool_dir,
            SpoolFsFault::DirSync => ops.sync_dir = fail_sync_spool_dir,
            SpoolFsFault::PeerRepublishThenDirSync => {
                ops.after_rename = republish_final_path_as_peer;
                ops.sync_dir = fail_sync_spool_dir;
            }
        }
        ops
    }
}

fn noop_after_rename(_final_path: &Path) {}

fn real_sync_spool_file(file: &File, path: &Path) -> Result<(), String> {
    file.sync_all().map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to fsync spool temp file '{}': {error}",
            path.display()
        )
    })
}

fn real_rename_spool_file(from: &Path, to: &Path) -> Result<(), String> {
    fs::rename(from, to).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to rename spool temp file '{}' to '{}': {error}",
            from.display(),
            to.display()
        )
    })
}

fn real_open_spool_dir(path: &Path) -> Result<File, String> {
    File::open(path).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to open spool parent directory '{}' after rename: {error}",
            path.display()
        )
    })
}

fn real_sync_spool_dir(dir: &File, path: &Path) -> Result<(), String> {
    dir.sync_all().map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to fsync spool parent directory '{}' after rename: {error}",
            path.display()
        )
    })
}

#[cfg(feature = "test-support")]
#[allow(dead_code)] // reachable only through the test-only faulted constructors
fn fail_sync_spool_file(_file: &File, path: &Path) -> Result<(), String> {
    Err(format!(
        "{PLUGIN_NAME}: injected fault: failed to fsync spool temp file '{}'",
        path.display()
    ))
}

#[cfg(feature = "test-support")]
#[allow(dead_code)] // reachable only through the test-only faulted constructors
fn fail_rename_spool_file(from: &Path, to: &Path) -> Result<(), String> {
    Err(format!(
        "{PLUGIN_NAME}: injected fault: failed to rename spool temp file '{}' to '{}'",
        from.display(),
        to.display()
    ))
}

#[cfg(feature = "test-support")]
#[allow(dead_code)] // reachable only through the test-only faulted constructors
fn fail_open_spool_dir(path: &Path) -> Result<File, String> {
    Err(format!(
        "{PLUGIN_NAME}: injected fault: failed to open spool parent directory '{}' after rename",
        path.display()
    ))
}

/// Atomically replace the just-published final path with a distinct file, as a
/// peer writer racing this attempt would. The replacement is renamed into place
/// so the entry always names a complete file with a different inode.
#[cfg(feature = "test-support")]
#[allow(dead_code)] // reachable only through the test-only faulted constructors
fn republish_final_path_as_peer(final_path: &Path) {
    let mut peer_tmp = final_path.as_os_str().to_os_string();
    peer_tmp.push(".peer-republish");
    let peer_tmp = PathBuf::from(peer_tmp);
    if fs::write(&peer_tmp, PEER_REPUBLISH_MARKER).is_ok() {
        let _ = fs::rename(&peer_tmp, final_path);
    }
}

/// Contents written by [`republish_final_path_as_peer`]; asserted by tests that
/// check a peer publication survived another writer's rollback.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub const PEER_REPUBLISH_MARKER: &[u8] = b"{\"peer_republished\":true}\n";

#[cfg(feature = "test-support")]
#[allow(dead_code)] // reachable only through the test-only faulted constructors
fn fail_sync_spool_dir(_dir: &File, path: &Path) -> Result<(), String> {
    Err(format!(
        "{PLUGIN_NAME}: injected fault: failed to fsync spool parent directory '{}' after rename",
        path.display()
    ))
}

static SPOOL_PROCESS_TAG: OnceLock<String> = OnceLock::new();
static LIVE_SPOOL_PATHS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

/// Per-process instance tag embedded in every temp and in-flight claim name.
///
/// Distinguishes this process's live files from those left behind by a crashed
/// or restarted process sharing the same persistent volume: a restart always
/// draws a fresh tag, so leftovers are recovered through the lease path instead
/// of being mistaken for live work.
fn spool_process_tag() -> &'static str {
    SPOOL_PROCESS_TAG
        .get_or_init(|| {
            let nonce = uuid::Uuid::new_v4();
            hex::encode(nonce.as_bytes())
        })
        .as_str()
}

/// Managed paths this process is actively writing or delivering.
///
/// Shared by every [`SpoolManager`] in the process so an overlapping accepted
/// generation, or a replacement generation created by a reload, can never
/// reconcile or reclaim a live peer's temp or in-flight claim.
fn live_spool_paths() -> &'static Mutex<HashSet<PathBuf>> {
    LIVE_SPOOL_PATHS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn is_live_spool_path(path: &Path) -> bool {
    let live = match live_spool_paths().lock() {
        Ok(live) => live,
        Err(poisoned) => poisoned.into_inner(),
    };
    live.contains(path)
}

/// RAII lease keeping one managed path registered as live for this process.
pub struct LiveSpoolPathGuard {
    path: PathBuf,
}

impl LiveSpoolPathGuard {
    fn new(path: PathBuf) -> Self {
        let mut live = match live_spool_paths().lock() {
            Ok(live) => live,
            Err(poisoned) => poisoned.into_inner(),
        };
        live.insert(path.clone());
        drop(live);
        Self { path }
    }
}

impl Drop for LiveSpoolPathGuard {
    fn drop(&mut self) {
        let mut live = match live_spool_paths().lock() {
            Ok(live) => live,
            Err(poisoned) => poisoned.into_inner(),
        };
        live.remove(&self.path);
    }
}

fn short_spool_hash(input: &str) -> String {
    use crate::fips::approved::Sha256;
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(&digest[..16])
}

/// Reject absolute, parent, separator, NUL, drive/UNC, and platform-prefix forms.
fn is_hostile_path_component(value: &str) -> bool {
    if value.is_empty() || value == "." || value == ".." {
        return true;
    }
    if value.contains('\0') {
        return true;
    }
    if value.contains('/') || value.contains('\\') {
        return true;
    }
    let bytes = value.as_bytes();
    if bytes.starts_with(b"/") {
        return true;
    }
    // Windows drive / path prefix forms (`C:`, `\\?\`, `\\.`, UNC).
    if bytes.len() >= 2 && bytes[1] == b':' {
        return true;
    }
    if value.starts_with(r"\\") || value.starts_with("//") {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    lower.starts_with(r"\\?\")
        || lower.starts_with(r"\\.\")
        || lower.starts_with("//?/")
        || lower.starts_with("//./")
}

fn is_safe_literal_path_component(value: &str) -> bool {
    !is_hostile_path_component(value)
        && value.len() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Encode operator/config text as one managed path component that cannot escape
/// the configured spool root. Hostile or overlong values are hashed.
fn encode_spool_path_component(raw: &str, prefix: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "{PLUGIN_NAME}: spool path component must not be empty"
        ));
    }
    if trimmed.contains('\0') {
        return Err(format!(
            "{PLUGIN_NAME}: spool path component must not contain NUL bytes"
        ));
    }
    if is_safe_literal_path_component(trimmed) {
        return Ok(trimmed.to_string());
    }
    Ok(format!("{prefix}_{}", short_spool_hash(trimmed)))
}

/// Managed path components for one owner: `<safe_node>/<safe_plugin>/o<digest>`.
///
/// The readable node/plugin components keep operator navigation possible; the
/// `o<digest>` component is what actually partitions ownership, because it also
/// covers the Ferrum namespace/ledger and the ClickHouse destination/schema.
struct SpoolNamespaceComponents {
    node: String,
    plugin: String,
    owner: String,
}

fn spool_namespace_components(owner: &SpoolOwner) -> Result<SpoolNamespaceComponents, String> {
    Ok(SpoolNamespaceComponents {
        node: encode_spool_path_component(owner.node_id.as_ref(), "n")?,
        plugin: encode_spool_path_component(owner.plugin_config_id.as_ref(), "p")?,
        owner: format!("o{}", &owner.digest[..SPOOL_OWNER_DIGEST_LEN]),
    })
}

fn build_namespace_root(spool_dir: &Path, owner: &SpoolOwner) -> Result<PathBuf, String> {
    let components = spool_namespace_components(owner)?;
    let root = spool_dir
        .join(&components.node)
        .join(&components.plugin)
        .join(&components.owner);
    ensure_path_within_root(spool_dir, &root)?;
    Ok(root)
}

/// Derive the in-flight claim lease from the configured worst-case delivery
/// budget so a lease cannot expire while a legitimate delivery is still running.
fn spool_claim_lease_secs(config: &ApiChargebackSinkConfig) -> u64 {
    let attempts = u64::from(config.retry.max_attempts.max(1));
    let attempt_budget_ms = config.clickhouse.timeout_ms.saturating_mul(attempts);
    let delay_budget_ms = worst_case_inter_attempt_delay_ms(
        config.retry.max_attempts,
        config.retry.initial_delay_ms,
        config.retry.max_delay_ms,
    );
    attempt_budget_ms
        .saturating_add(delay_budget_ms)
        .div_ceil(1_000)
        .saturating_mul(SPOOL_CLAIM_LEASE_BUDGET_FACTOR)
        .max(SPOOL_CLAIM_LEASE_MIN_SECS)
}

#[doc(hidden)]
pub fn spool_claim_lease_secs_for_tests(config: &ApiChargebackSinkConfig) -> u64 {
    spool_claim_lease_secs(config)
}

fn ensure_path_within_root(root: &Path, candidate: &Path) -> Result<(), String> {
    // Lexical containment first (no filesystem touch): reject `..` escape and
    // absolute replacement joins before any create/scan/delete.
    let mut normalized = PathBuf::new();
    for component in candidate.components() {
        match component {
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return Err(format!(
                        "{PLUGIN_NAME}: managed spool path '{}' escapes root '{}'",
                        candidate.display(),
                        root.display()
                    ));
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                normalized = PathBuf::from(component.as_os_str());
            }
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => normalized.push(part),
        }
    }
    if !normalized.starts_with(root) {
        return Err(format!(
            "{PLUGIN_NAME}: managed spool path '{}' is outside root '{}'",
            candidate.display(),
            root.display()
        ));
    }
    Ok(())
}

/// Prove one existing directory resolves beneath the canonical managed root.
///
/// Used once per prepare for the namespace root itself and once per directory
/// descended during a walk. Individual files do not need this: every managed
/// file path is built by joining validated components onto the namespace root,
/// and every walk rejects symlinks with `symlink_metadata` at every level, so no
/// reachable file can resolve outside the canonical root.
fn directory_is_within_canonical_root(canonical_root: &Path, dir: &Path) -> Result<(), String> {
    let canonical_dir = fs::canonicalize(dir).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to canonicalize spool directory '{}': {error}",
            dir.display()
        )
    })?;
    if !canonical_dir.starts_with(canonical_root) {
        return Err(format!(
            "{PLUGIN_NAME}: canonical spool directory '{}' escapes root '{}'",
            canonical_dir.display(),
            canonical_root.display()
        ));
    }
    Ok(())
}

/// Spool claim identity state before any destructive claim-pathname mutation.
///
/// See [`SpoolManager::managed_claim_state`]. Shape is not authority: a claim
/// pathname that merely holds *some* regular file is not the authoritative
/// artifact this handoff opened, so [`ManagedClaimState::ReplacedRegularFile`]
/// is kept distinct from [`ManagedClaimState::LiveClaim`]. Missing and
/// wrong-type claims stay distinct from both so diagnostics can distinguish a
/// completed handoff from hostile interference. No state but
/// [`ManagedClaimState::LiveClaim`] ever authorizes creating, replacing,
/// unlinking, publishing, or accounting a claim pathname or any of its derived
/// siblings; see [`SpoolManager::require_live_claim`], which is the single
/// predicate every destructive and every constructive dead-letter step goes
/// through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManagedClaimState {
    /// The claim pathname still resolves to the exact pinned authoritative
    /// artifact, and that artifact is unchanged.
    LiveClaim,
    /// A regular file is present at the claim pathname, but it is not the
    /// pinned artifact — or an extra hard link was planted on either view.
    /// Same-UID substitution, never authority.
    ReplacedRegularFile,
    Missing,
    NotRegularFile,
}

/// The authoritative replay claim, held as an OPEN, validated descriptor for the
/// whole handoff.
///
/// A device/inode/length/mtime *snapshot* is not an authorization capability. On
/// Unix an inode number is recyclable once no descriptor holds it, so a same-UID
/// actor can unlink the claim, create a same-length file that lands on the freed
/// inode, and set its mtime to match. Keeping the descriptor open from before the
/// initial claim rename through every destructive sibling cleanup, payload/meta
/// publication, and terminal claim operation is what makes the comparison real:
/// the kernel cannot hand that inode number to a replacement while this
/// descriptor lives, so substitution is always visible as a different node.
/// Every destructive step re-proves pathname-to-descriptor identity under the
/// namespace mutation lock immediately before it mutates
/// ([`SpoolManager::require_live_claim`]).
///
/// Renewing a claim renames it but keeps the same file node, so claim renewal
/// never weakens the comparison ([`SpoolFileIdentity::same_claim_artifact`]).
/// Nothing here reads the artifact: pinning is one `open` plus one `fstat`, and
/// revalidation is one `fstat` plus one `lstat`, so no hot or replay path gains
/// an unbounded read or a hash. This proves pathname-to-descriptor identity; it
/// does not claim byte-for-byte immutability against a process that already has
/// write access to the same inode. Replay separately validates the exact
/// descriptor contents before delivery.
///
/// The unpinned state authorizes nothing. Production always pins the replayable
/// source before claiming it; the unpinned state only arises for probe seams
/// whose claim pathname is already missing or not a regular file.
struct PinnedClaimArtifact {
    pinned: Option<(File, SpoolFileIdentity)>,
}

impl PinnedClaimArtifact {
    /// Open and pin the exact replayable artifact before its initial claim
    /// rename. Holding this descriptor closes the only pre-preflight gap: a
    /// later ceiling or decode failure can release or quarantine only the inode
    /// that this claim operation actually moved.
    fn pin_required(path: &Path) -> Result<Self, String> {
        let file = open_spool_file_no_follow(path)?;
        let identity = pinned_claim_descriptor_identity(&file, path)?;
        Ok(Self::from_pinned(file, identity))
    }

    /// Adopt a descriptor that has already been securely opened and validated by
    /// [`pinned_claim_descriptor_identity`].
    fn from_pinned(file: File, identity: SpoolFileIdentity) -> Self {
        Self {
            pinned: Some((file, identity)),
        }
    }

    /// Refresh the immutable preflight baseline after an intentional claim
    /// rename. Rename updates ctime on Unix, so the first streaming open must
    /// compare against the descriptor's post-rename metadata rather than the
    /// pre-rename snapshot.
    fn refresh_identity(&mut self, path: &Path) -> Result<(), String> {
        let Some((file, identity)) = self.pinned.as_mut() else {
            return Err(format!(
                "{PLUGIN_NAME}: spool claim '{}' has no pinned descriptor",
                path.display()
            ));
        };
        *identity = pinned_claim_descriptor_identity(file, path)?;
        Ok(())
    }

    fn identity(&self, path: &Path) -> Result<SpoolFileIdentity, String> {
        self.pinned
            .as_ref()
            .map(|(_, identity)| *identity)
            .ok_or_else(|| {
                format!(
                    "{PLUGIN_NAME}: spool claim '{}' has no pinned descriptor",
                    path.display()
                )
            })
    }

    /// Pin whatever regular file currently occupies `path`, if any.
    ///
    /// Only for entry points that legitimately observe the live claim before any
    /// destructive step (probe seams). The replay path pins the descriptor it
    /// already validated instead.
    fn pin_path(path: &Path) -> Self {
        Self::pin_required(path).unwrap_or_else(|_| Self::unpinned())
    }

    fn unpinned() -> Self {
        Self { pinned: None }
    }

    /// Length of the pinned artifact, for accounting bound to the exact file
    /// this handoff owns rather than to whatever the pathname currently names.
    fn pinned_len(&self) -> Option<u64> {
        self.pinned.as_ref().map(|(_, identity)| identity.len)
    }

    /// Re-stat the still-open authoritative descriptor and return its current
    /// length only while it remains a regular file (and single-link on Unix).
    ///
    /// A source-credit reservation is sized from the descriptor at claim time,
    /// but a same-UID peer can retain another writable descriptor and truncate
    /// or extend that inode later. Spending the old size after such a mutation
    /// could credit bytes the terminal unlink will not actually free, so every
    /// spend compares the reservation with this live descriptor view.
    fn current_pinned_len(&self) -> Result<Option<u64>, String> {
        let Some((file, _)) = self.pinned.as_ref() else {
            return Ok(None);
        };
        let metadata = file.metadata().map_err(|error| {
            format!("{PLUGIN_NAME}: failed to stat the pinned spool claim descriptor: {error}")
        })?;
        if !metadata.file_type().is_file() {
            return Ok(None);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.nlink() != 1 {
                return Ok(None);
            }
        }
        Ok(Some(metadata.len()))
    }

    /// Prove one `lstat` of the claim pathname names this exact pinned artifact.
    ///
    /// The descriptor is re-`fstat`ed too, and a hard link planted at either end
    /// — which would survive the terminal unlink — is refused on both. Metadata
    /// is not a content digest: the authorization proof is that both views name
    /// the same still-open inode.
    fn resolves_path_metadata(&self, path_metadata: &fs::Metadata) -> Result<bool, String> {
        let Some((file, pinned)) = self.pinned.as_ref() else {
            return Ok(false);
        };
        let descriptor_metadata = file.metadata().map_err(|error| {
            format!("{PLUGIN_NAME}: failed to stat the pinned spool claim descriptor: {error}")
        })?;
        if !descriptor_metadata.file_type().is_file() || !path_metadata.file_type().is_file() {
            return Ok(false);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if descriptor_metadata.nlink() != 1 || path_metadata.nlink() != 1 {
                return Ok(false);
            }
        }
        let observed = SpoolFileIdentity::from_metadata(&descriptor_metadata);
        Ok(pinned.same_claim_artifact(&observed)
            && observed.same_claim_artifact(&SpoolFileIdentity::from_metadata(path_metadata)))
    }
}

/// Validate one freshly opened claim descriptor and snapshot its exact identity.
fn pinned_claim_descriptor_identity(file: &File, path: &Path) -> Result<SpoolFileIdentity, String> {
    let metadata = file.metadata().map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to stat spool claim '{}': {error}",
            path.display()
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "{PLUGIN_NAME}: spool claim '{}' is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(format!(
                "{PLUGIN_NAME}: spool claim '{}' must have exactly one hard link",
                path.display()
            ));
        }
    }
    Ok(SpoolFileIdentity::from_metadata(&metadata))
}

/// Everything one dead-letter handoff needs to act on its claim pathname: the
/// pinned authoritative descriptor that authorizes every destructive and
/// constructive step, plus the optional namespace-wide reservation crediting the
/// source bytes the terminal claim removal will free.
///
/// The two are deliberately separate concerns. The artifact is *authority*: no
/// step runs without it. The reservation is *capacity*: without it a handoff
/// still runs, it just admits against the plain `spool.max_bytes` ceiling and
/// fails closed when the source and its rejected copy cannot coexist. Only a
/// production claim carries a reservation, and at most one claim per namespace
/// holds it at a time.
#[derive(Clone, Copy)]
struct DeadLetterHandoffAuthority<'a> {
    artifact: &'a PinnedClaimArtifact,
    reservation: Option<&'a SpoolSourceCreditReservation>,
}

impl<'a> DeadLetterHandoffAuthority<'a> {
    /// A handoff with authority but no capacity credit. Every dead-letter step
    /// behaves exactly as it did before reservations existed.
    #[allow(dead_code)] // reached only from the external-test entry points
    fn uncredited(artifact: &'a PinnedClaimArtifact) -> Self {
        Self {
            artifact,
            reservation: None,
        }
    }
}

/// Why a destructive claim-pathname operation did not complete.
///
/// The split is load-bearing on the replay error path: only [`Self::Retryable`]
/// — an ordinary I/O, ceiling, or accounting failure taken while the exact claim
/// is still live — may be followed by releasing the claim back to its durable
/// replayable name. [`Self::Unauthorized`] means the pathname could not be
/// proven to resolve to the opened authoritative artifact, and nothing at all
/// may be released, renamed, quarantined, unlinked, or accounted for it.
enum ClaimMutationError {
    Unauthorized(String),
    Retryable(String),
}

impl ClaimMutationError {
    fn into_message(self) -> String {
        match self {
            Self::Unauthorized(message) | Self::Retryable(message) => message,
        }
    }
}

/// Preserve a claim-mutation refusal's classification while naming the stage
/// that observed it.
///
/// Only the unauthorized message is prefixed: the classification is what decides
/// whether the caller may release the claim, and the stage name is what tells an
/// operator *where* authorization was lost. The prefix is a compiled-in literal
/// and the wrapped message is the pathname-scoped refusal
/// [`SpoolManager::require_live_claim`] already produces; no row bytes, charge
/// fields, or credentials are involved on this path.
fn claim_stage_error(stage: &'static str, error: ClaimMutationError) -> ClaimMutationError {
    match error {
        ClaimMutationError::Unauthorized(message) => ClaimMutationError::Unauthorized(format!(
            "{PLUGIN_NAME}: unauthorized {stage}: {message}"
        )),
        retryable @ ClaimMutationError::Retryable(_) => retryable,
    }
}

/// External-test view of a refused claim mutation, classification intact.
///
/// The variants mirror the internal `ClaimMutationError`: only `Retryable` may
/// be followed by releasing the claim back to its durable replayable name, so a
/// regression test that asserts the *classification* — not merely the message —
/// is what keeps an authorization loss out of the release path.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimMutationOutcomeForTests {
    Unauthorized(String),
    Retryable(String),
}

impl ClaimMutationOutcomeForTests {
    #[allow(dead_code)] // external unit tests only
    fn into_message(self) -> String {
        match self {
            Self::Unauthorized(message) | Self::Retryable(message) => message,
        }
    }
}

impl From<ClaimMutationError> for ClaimMutationOutcomeForTests {
    fn from(error: ClaimMutationError) -> Self {
        match error {
            ClaimMutationError::Unauthorized(message) => Self::Unauthorized(message),
            ClaimMutationError::Retryable(message) => Self::Retryable(message),
        }
    }
}

/// Reject a managed path that is itself a symlink.
///
/// Spool maintenance must operate on the real file it enumerated, never on a
/// link planted by a same-UID process pointing outside the managed tree.
fn reject_symlinked_spool_path(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "{PLUGIN_NAME}: refusing to operate on symlinked spool path '{}'",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "{PLUGIN_NAME}: failed to lstat spool path '{}': {error}",
            path.display()
        )),
    }
}

/// Reject an existing symlink at any managed component below `root`.
///
/// `create_dir_all` follows existing directory symlinks. Preflighting the
/// validated node/plugin/owner chain prevents initial preparation from chmoding
/// or write-probing a replacement tree before canonical containment is
/// established.
fn reject_symlinked_managed_chain(root: &Path, candidate: &Path) -> Result<(), String> {
    ensure_path_within_root(root, candidate)?;
    let relative = candidate.strip_prefix(root).map_err(|_| {
        format!(
            "{PLUGIN_NAME}: managed spool path '{}' is outside root '{}'",
            candidate.display(),
            root.display()
        )
    })?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(part) = component else {
            return Err(format!(
                "{PLUGIN_NAME}: invalid managed spool component in '{}'",
                candidate.display()
            ));
        };
        current.push(part);
        reject_symlinked_spool_path(&current)?;
    }
    Ok(())
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct DirIdentity {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn dir_identity(meta: &fs::Metadata) -> Option<DirIdentity> {
    use std::os::unix::fs::MetadataExt;
    Some(DirIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

#[cfg(not(unix))]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct DirIdentity;

#[cfg(not(unix))]
fn dir_identity(_meta: &fs::Metadata) -> Option<DirIdentity> {
    None
}

/// Test-facing description of one spool owner identity.
///
/// Mirrors the fields production derives from the accepted plugin config so
/// external tests can build sibling instances without a live ClickHouse.
#[derive(Debug, Clone)]
pub struct SpoolOwnerSpec<'a> {
    pub node_id: &'a str,
    pub plugin_config_id: &'a str,
    pub ferrum_namespace: &'a str,
    pub destination_endpoint: &'a str,
    pub database: &'a str,
    pub table: &'a str,
}

impl SpoolOwnerSpec<'_> {
    fn to_owner(&self) -> SpoolOwner {
        SpoolOwner::new(
            self.plugin_config_id.to_string(),
            self.ferrum_namespace.to_string(),
            self.destination_endpoint.to_string(),
            self.database.to_string(),
            self.table.to_string(),
            self.node_id.to_string(),
        )
    }
}

/// Pinned identity for the stable namespace coordination inode.
///
/// Keeping one handle open prevents inode-number reuse from making a replaced
/// pathname look like the original lock. Mutation transactions use a fresh
/// descriptor so closing the transaction guard releases its OS lock without a
/// fallible explicit unlock step.
///
/// Cached equality uses [`SpoolFileIdentity::same_coordination_inode`]: mode
/// repair and other metadata updates change ctime/mtime on the same inode and
/// must not look like a replaced lock domain. Path-vs-descriptor replacement
/// checks still run on every validate/acquire.
struct SpoolNamespaceLock {
    path: PathBuf,
    identity: SpoolFileIdentity,
    pinned: File,
}

/// Exclusive namespace lock released by closing its descriptor.
struct SpoolNamespaceFileGuard {
    _file: File,
}

/// Complete mutation guard: process-local serialization plus the durable
/// cross-process namespace lock. Field order releases the file lock before the
/// local mutex guard.
struct SpoolMutationGuard<'a> {
    _namespace: SpoolNamespaceFileGuard,
    _local: MutexGuard<'a, ()>,
}

/// Durable body of the one outstanding dead-letter source credit.
///
/// The record is authoritative on-disk state, not a cache of a process-local
/// number: every admission that spends the credit re-reads and re-validates it
/// through the descriptor that holds the namespace-wide exclusive lock.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SpoolSourceCreditRecord {
    format_version: u32,
    /// Durable replayable file name the credited claim was renamed from. Claim
    /// renewal renames the claim pathname but never this base, so the binding
    /// survives a renewal chain.
    claim_base: String,
    /// Bytes the terminal claim removal will free, taken from the pinned
    /// authoritative descriptor rather than from the pathname.
    reserved_bytes: u64,
    reserved_at_unix: i64,
    process_tag: String,
    generation: u64,
}

/// Borrowed subset of the durable record needed to authorize one spend.
///
/// Parsing from the fixed-size stack buffer in
/// [`SpoolSourceCreditReservation::record_matches`] avoids allocating a fresh
/// byte vector and owned strings for every rejected replay batch.
#[derive(Deserialize)]
struct SpoolSourceCreditWitness<'a> {
    format_version: u32,
    #[serde(borrow)]
    claim_base: &'a str,
    reserved_bytes: u64,
}

/// The namespace-wide exclusive credit for the authoritative source bytes one
/// dead-letter handoff will free when it removes its claim.
///
/// Publishing a dead-letter payload requires the authoritative source *and* the
/// rejected payload to exist at once, so the handoff is transiently allowed to
/// sit above `spool.max_bytes` by exactly the reserved source length. That
/// excursion is safe only if it cannot be taken twice, which is what this
/// reservation enforces:
///
/// - **Exclusive.** The credit lives in one namespace-wide file whose OS
///   advisory lock is held for the claim's lifetime. A second manager, a second
///   generation, or a second process observes `WouldBlock` and gets no credit at
///   all, so it admits against the plain ceiling and fails closed instead of
///   double-spending. Peak on-disk bytes are therefore bounded by
///   `spool.max_bytes + reserved_bytes` no matter how many handoffs run.
/// - **Crash-safe.** The lock is owned by the kernel, so process death, an
///   aborted tick, a dropped claim, or a panic releases it with no leaked
///   capacity and no lease horizon to wait out.
/// - **Reconstructible.** The durable record names the credited claim and the
///   exact reserved byte count. A credit is spent only after the record is
///   re-read from this descriptor and still matches both the claim base and the
///   pinned artifact length, so a stale record left by a crashed holder grants
///   nothing to anybody and is reconciled at the next prepare.
struct SpoolSourceCreditReservation {
    path: PathBuf,
    claim_base: String,
    reserved_bytes: u64,
    /// Holds the exclusive advisory lock. Dropping it releases the credit.
    file: File,
}

impl SpoolSourceCreditReservation {
    /// Re-read the durable record through the locked descriptor.
    ///
    /// The credit is never taken from these in-memory fields alone: they are
    /// only the expectation the on-disk truth has to satisfy.
    fn record_matches(&self, claim_base: &str, reserved_bytes: u64) -> Result<bool, String> {
        let mut file = &self.file;
        file.seek(SeekFrom::Start(0)).map_err(|error| {
            format!(
                "{PLUGIN_NAME}: failed to rewind spool dead-letter credit record '{}': {error}",
                self.path.display()
            )
        })?;
        let mut bytes = [0u8; SPOOL_MAX_SOURCE_CREDIT_BYTES + 1];
        let mut filled = 0usize;
        loop {
            if filled == bytes.len() {
                return Err(format!(
                    "{PLUGIN_NAME}: spool dead-letter credit record '{}' exceeds its hard bound",
                    self.path.display()
                ));
            }
            match file.read(&mut bytes[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(format!(
                        "{PLUGIN_NAME}: failed to read spool dead-letter credit record '{}': {error}",
                        self.path.display()
                    ));
                }
            }
        }
        if filled > SPOOL_MAX_SOURCE_CREDIT_BYTES {
            return Err(format!(
                "{PLUGIN_NAME}: spool dead-letter credit record '{}' exceeds its hard bound",
                self.path.display()
            ));
        }
        let record: SpoolSourceCreditWitness<'_> = serde_json::from_slice(&bytes[..filled])
            .map_err(|error| {
                format!(
                    "{PLUGIN_NAME}: invalid spool dead-letter credit record '{}': {error}",
                    self.path.display()
                )
            })?;
        Ok(record.format_version == SPOOL_SOURCE_CREDIT_FORMAT_VERSION
            && record.claim_base == claim_base
            && record.reserved_bytes == reserved_bytes)
    }
}

impl Drop for SpoolSourceCreditReservation {
    /// Release the namespace-wide credit.
    ///
    /// Clearing the record is best effort and is not what makes release safe:
    /// closing the descriptor drops the OS lock, and the next holder truncates
    /// and rewrites the body before it can spend anything. A record left behind
    /// by a failed truncate — or by a crash that never reached this point —
    /// grants no credit to any process, because only the lock holder ever reads
    /// it and the holder always rewrites it first.
    fn drop(&mut self) {
        let _ = self.file.set_len(0);
    }
}

pub struct SpoolManager {
    cfg: SpoolSettings,
    owner: SpoolOwner,
    generation: u64,
    namespace_root: PathBuf,
    /// Canonicalized namespace root, resolved once the tree exists.
    canonical_root: OnceLock<PathBuf>,
    metrics: Arc<SinkMetrics>,
    /// Maintained owned-file/byte gauges for status and Prometheus scrapes.
    usage: SpoolUsageCounters,
    last_drop_warn_at: AtomicI64,
    last_unbound_warn_at: AtomicI64,
    last_stranded_claim_warn_at: AtomicI64,
    live_storage_prepared: AtomicBool,
    /// Serializes this manager before it contends for the namespace-wide file
    /// lock. Correctness never relies on this process-local guard alone.
    write_lock: Mutex<()>,
    /// Pinned identity of the stable cross-process coordination inode.
    namespace_lock: OnceLock<SpoolNamespaceLock>,
    /// Foreign or unattributable temps are reconciled only once this old.
    stale_temp_age_secs: u64,
    /// Lifetime after which a descriptor-free in-flight claim is reported as
    /// stranded for operator reconciliation.
    claim_lease_secs: u64,
    /// Durable-write steps; production always uses [`SpoolFsOps::REAL`].
    fs_ops: SpoolFsOps,
    /// Retained-byte ceiling every spool-write materialization is charged to.
    /// Queued events still hold their per-instance export leases while the
    /// serialized (and optionally compressed) artifact exists, so both are
    /// attacker-shaped copies that must be reserved before they are built.
    ceiling: &'static RetainedByteCeiling,
    /// Charge-event projection applied to the durable artifact.
    projection: Option<Arc<ChargeEventProjection>>,
}

struct SpoolManagerOptions {
    metrics: Arc<SinkMetrics>,
    stale_temp_age_secs: u64,
    claim_lease_secs: u64,
    fs_ops: SpoolFsOps,
    ceiling: &'static RetainedByteCeiling,
    /// Projection applied to the durable spool artifact. The spool is a durable
    /// copy of the delivery body and is replayed verbatim, so it must carry the
    /// same representation the live INSERT path emits.
    projection: Option<Arc<ChargeEventProjection>>,
}

impl SpoolManager {
    fn new(
        cfg: SpoolSettings,
        owner: SpoolOwner,
        generation: u64,
        options: SpoolManagerOptions,
    ) -> Result<Self, String> {
        let namespace_root = build_namespace_root(&cfg.dir, &owner)?;
        Ok(Self {
            cfg,
            owner,
            generation,
            namespace_root,
            canonical_root: OnceLock::new(),
            metrics: options.metrics,
            usage: SpoolUsageCounters::default(),
            last_drop_warn_at: AtomicI64::new(0),
            last_unbound_warn_at: AtomicI64::new(0),
            last_stranded_claim_warn_at: AtomicI64::new(0),
            live_storage_prepared: AtomicBool::new(false),
            write_lock: Mutex::new(()),
            namespace_lock: OnceLock::new(),
            stale_temp_age_secs: options.stale_temp_age_secs,
            claim_lease_secs: options.claim_lease_secs,
            fs_ops: options.fs_ops,
            ceiling: options.ceiling,
            projection: options.projection,
        })
    }

    fn coordination_lock_path(&self) -> PathBuf {
        self.namespace_root.join(SPOOL_COORDINATION_LOCK_FILENAME)
    }

    /// Create/adopt and pin the stable namespace coordination inode.
    ///
    /// The caller holds `write_lock` and has already canonicalized the managed
    /// root. Concurrent managers may open the same newly-created inode; a
    /// symlink, non-file, hard link, or path/descriptor identity mismatch fails
    /// closed and never becomes a second lock domain.
    fn initialize_namespace_lock_locked(&self) -> Result<(), String> {
        let path = self.coordination_lock_path();
        self.assert_managed_path(&path)?;
        if let Some(anchor) = self.namespace_lock.get() {
            self.validate_namespace_lock_path(anchor)?;
            return Ok(());
        }
        let file = open_spool_coordination_file(&path, true)?;
        let identity = validate_spool_coordination_file(&path, &file)?;
        let anchor = SpoolNamespaceLock {
            path,
            identity,
            pinned: file,
        };
        self.namespace_lock.set(anchor).map_err(|_| {
            format!("{PLUGIN_NAME}: spool namespace coordination lock was initialized concurrently")
        })
    }

    fn validate_namespace_lock_path(&self, anchor: &SpoolNamespaceLock) -> Result<(), String> {
        self.assert_managed_path(&anchor.path)?;
        let current = validate_spool_coordination_file(&anchor.path, &anchor.pinned)?;
        if !current.same_coordination_inode(&anchor.identity) {
            return Err(format!(
                "{PLUGIN_NAME}: spool namespace coordination lock changed identity"
            ));
        }
        Ok(())
    }

    /// Acquire the ownership-bound cross-process lock after `write_lock`.
    fn acquire_namespace_lock_locked(&self) -> Result<SpoolNamespaceFileGuard, String> {
        let anchor = self.namespace_lock.get().ok_or_else(|| {
            format!("{PLUGIN_NAME}: spool namespace coordination lock is not initialized")
        })?;
        self.validate_namespace_lock_path(anchor)?;
        let file = open_spool_coordination_file(&anchor.path, false)?;
        let before = validate_spool_coordination_file(&anchor.path, &file)?;
        if !before.same_coordination_inode(&anchor.identity) {
            return Err(format!(
                "{PLUGIN_NAME}: refusing a replaced spool namespace coordination lock"
            ));
        }
        file.lock().map_err(|error| {
            format!(
                "{PLUGIN_NAME}: failed to acquire spool namespace coordination lock '{}': {error}",
                anchor.path.display()
            )
        })?;
        // Revalidate after acquisition so a pathname replacement racing the
        // open/lock interval is never accepted as the shared lock domain.
        let after = validate_spool_coordination_file(&anchor.path, &file)?;
        if !after.same_coordination_inode(&anchor.identity) {
            return Err(format!(
                "{PLUGIN_NAME}: spool namespace coordination lock changed identity while acquiring it"
            ));
        }
        Ok(SpoolNamespaceFileGuard { _file: file })
    }

    /// Serialize one namespace mutation across manager instances and Ferrum
    /// processes, then revalidate the durable owner record under that lock.
    fn lock_spool_mutation(&self) -> Result<SpoolMutationGuard<'_>, String> {
        if let Some(hook) = snapshot_spool_write_hook_for_tests() {
            hook(
                SpoolWriteHookPoint::BeforeNamespaceLock,
                &self.namespace_root,
            );
        }
        let local = self
            .write_lock
            .lock()
            .map_err(|_| format!("{PLUGIN_NAME}: spool writer lock is poisoned"))?;
        let namespace = self.acquire_namespace_lock_locked()?;
        self.validate_namespace_meta()?;
        Ok(SpoolMutationGuard {
            _namespace: namespace,
            _local: local,
        })
    }

    fn source_credit_path(&self) -> PathBuf {
        self.namespace_root.join(SPOOL_SOURCE_CREDIT_FILENAME)
    }

    /// Take the one namespace-wide dead-letter source credit for this claim.
    ///
    /// Called under the namespace mutation lock immediately after the claim
    /// rename, so the reserved byte count is the pinned authoritative artifact's
    /// own length. `None` means another live claim in this namespace already
    /// holds the credit, or the record could not be published — either way the
    /// handoff proceeds uncredited against the plain `spool.max_bytes` ceiling
    /// and fails closed on quota rather than double-spending capacity.
    ///
    /// The namespace mutation lock does not make this redundant. That lock
    /// serializes two admissions; it does not stop each of them evaluating a
    /// snapshot that ignores the other's outstanding credit. The exclusive lock
    /// on this record is what makes a second credit unobtainable while the first
    /// is outstanding.
    fn try_reserve_source_credit(
        &self,
        claim_path: &Path,
        artifact: &PinnedClaimArtifact,
    ) -> Option<SpoolSourceCreditReservation> {
        let reserved_bytes = artifact.pinned_len()?;
        // Only artifacts admitted by this namespace's configured quota may
        // raise that quota. A planted or externally enlarged owned-looking file
        // must not manufacture an excursion larger than the documented 2x
        // bound.
        if reserved_bytes == 0 || reserved_bytes > self.cfg.max_bytes {
            return None;
        }
        let claim_base = claim_path
            .file_name()
            .and_then(|name| name.to_str())
            .map(spool_artifact_base_name)?
            .to_string();
        let path = self.source_credit_path();
        self.assert_managed_path(&path).ok()?;
        let file = open_spool_source_credit_file(&path).ok()?;
        let before = validate_spool_source_credit_file(&path, &file).ok()?;
        if file.try_lock().is_err() {
            return None;
        }
        // Revalidate after acquisition so a pathname replacement racing the
        // open/lock interval never becomes a second credit domain.
        let after = validate_spool_source_credit_file(&path, &file).ok()?;
        if !after.same_coordination_inode(&before) {
            return None;
        }
        let record = SpoolSourceCreditRecord {
            format_version: SPOOL_SOURCE_CREDIT_FORMAT_VERSION,
            claim_base: claim_base.clone(),
            reserved_bytes,
            reserved_at_unix: unix_timestamp_seconds(),
            process_tag: spool_process_tag().to_string(),
            generation: self.generation,
        };
        let reservation = SpoolSourceCreditReservation {
            path,
            claim_base,
            reserved_bytes,
            file,
        };
        // Publish the durable record before the credit can be spent. A failure
        // here drops the reservation — releasing the lock — so no admission ever
        // spends capacity that no on-disk record witnesses.
        write_spool_source_credit_record(&reservation, &record, self.ceiling).ok()?;
        Some(reservation)
    }

    /// Bytes this dead-letter admission may transiently spend above
    /// `spool.max_bytes`, re-derived from authoritative on-disk state.
    ///
    /// Callers hold the namespace mutation lock and have already proved the
    /// claim through [`Self::require_live_claim`]. Every unproven state yields
    /// `0` rather than an error: no reservation, a reservation bound to another
    /// claim, a claim that stopped resolving to the pinned artifact, a record
    /// that does not match, or a record this format version does not own. A
    /// handoff that loses its credit still runs — it simply admits against the
    /// plain ceiling and fails closed if the source and its rejected copy cannot
    /// coexist.
    fn source_credit_bytes(
        &self,
        claim_path: &Path,
        authority: DeadLetterHandoffAuthority<'_>,
    ) -> u64 {
        let Some(reservation) = authority.reservation else {
            return 0;
        };
        // The lock is held on a descriptor, but Unix permits a same-UID peer to
        // unlink and replace its pathname. Re-prove on every spend that this
        // descriptor is still the namespace's one coordination inode; otherwise
        // a replacement path could establish a second independently locked
        // credit domain.
        if validate_spool_source_credit_file(&reservation.path, &reservation.file).is_err() {
            return 0;
        }
        let Some(base) = claim_path
            .file_name()
            .and_then(|name| name.to_str())
            .map(spool_artifact_base_name)
        else {
            return 0;
        };
        if base != reservation.claim_base {
            return 0;
        }
        // Accounting authority is the pinned descriptor, not the pathname: the
        // credit must equal the bytes the terminal removal will actually free.
        let Some(pinned_len) = authority.artifact.pinned_len() else {
            return 0;
        };
        let Ok(Some(current_pinned_len)) = authority.artifact.current_pinned_len() else {
            return 0;
        };
        if pinned_len != reservation.reserved_bytes
            || current_pinned_len != reservation.reserved_bytes
            || reservation.reserved_bytes > self.cfg.max_bytes
        {
            return 0;
        }
        if !matches!(
            self.managed_claim_state(claim_path, authority.artifact),
            Ok(ManagedClaimState::LiveClaim)
        ) {
            return 0;
        }
        if reservation
            .record_matches(base, pinned_len)
            .unwrap_or(false)
        {
            pinned_len
        } else {
            0
        }
    }

    /// Reconcile the durable source-credit record during a full prepare.
    ///
    /// A crashed or killed holder leaves the record behind with no OS lock. It
    /// already grants nothing — only the lock holder ever reads it, and the
    /// holder rewrites it before spending — but stale bytes would misreport what
    /// capacity is outstanding to an operator, so clear them. A live peer still
    /// holding the credit reports `WouldBlock` and is left completely untouched.
    ///
    /// Fail-closed: a symlinked or non-regular reservation path, or a hard-linked
    /// one on Unix, is a substitution of shared coordination state and refuses
    /// prepare, exactly as the namespace coordination inode does. Windows pins
    /// a no-delete handle while a credit is live.
    fn reconcile_source_credit_record_locked(&self) -> Result<(), String> {
        let path = self.source_credit_path();
        self.assert_managed_path(&path)?;
        let file = open_spool_source_credit_file(&path)?;
        let before = validate_spool_source_credit_file(&path, &file)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(()),
            Err(TryLockError::Error(error)) => {
                return Err(format!(
                    "{PLUGIN_NAME}: failed to acquire spool dead-letter credit record '{}': {error}",
                    path.display()
                ));
            }
        }
        let after = validate_spool_source_credit_file(&path, &file)?;
        if !after.same_coordination_inode(&before) {
            return Err(format!(
                "{PLUGIN_NAME}: spool dead-letter credit record changed identity while reconciling it"
            ));
        }
        if after.len != 0 {
            file.set_len(0).map_err(|error| {
                format!(
                    "{PLUGIN_NAME}: failed to clear stale spool dead-letter credit record '{}': {error}",
                    path.display()
                )
            })?;
            file.sync_all().map_err(|error| {
                format!(
                    "{PLUGIN_NAME}: failed to sync cleared spool dead-letter credit record '{}': {error}",
                    path.display()
                )
            })?;
        }
        Ok(())
    }

    pub fn for_tests(cfg: SpoolSettings, node_id: &str) -> Result<Self, String> {
        Self::for_tests_with_owner(cfg, &default_test_spool_owner_spec(node_id), 1)
    }

    /// [`Self::for_tests`] bound to a test-owned retained-byte ceiling.
    #[doc(hidden)]
    pub fn for_tests_with_ceiling(
        cfg: SpoolSettings,
        node_id: &str,
        ceiling: &'static RetainedByteCeiling,
    ) -> Result<Self, String> {
        Self::for_tests_with_ops(
            cfg,
            &default_test_spool_owner_spec(node_id),
            1,
            SpoolFsOps::REAL,
            0,
            SPOOL_CLAIM_LEASE_MIN_SECS,
            ceiling,
        )
    }

    #[doc(hidden)]
    pub fn for_tests_with_owner(
        cfg: SpoolSettings,
        spec: &SpoolOwnerSpec<'_>,
        generation: u64,
    ) -> Result<Self, String> {
        // Tests treat a foreign temp as immediately reconcilable unless a live
        // in-process writer lease protects it.
        Self::for_tests_with_ops(
            cfg,
            spec,
            generation,
            SpoolFsOps::REAL,
            0,
            SPOOL_CLAIM_LEASE_MIN_SECS,
            process_ceiling(),
        )
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn for_tests_with_owner_and_faults(
        cfg: SpoolSettings,
        spec: &SpoolOwnerSpec<'_>,
        generation: u64,
        fault: SpoolFsFault,
    ) -> Result<Self, String> {
        Self::for_tests_with_owner_faults_and_ages(
            cfg,
            spec,
            generation,
            fault,
            // Tests treat a foreign temp as immediately reconcilable unless a
            // live in-process writer lease protects it.
            0,
            SPOOL_CLAIM_LEASE_MIN_SECS,
        )
    }

    /// Same as [`Self::for_tests_with_owner_and_faults`] with explicit
    /// stale-temp and claim-lease horizons, so age-gated stranded-claim
    /// reporting is exercised without wall-clock sleeps.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn for_tests_with_owner_faults_and_ages(
        cfg: SpoolSettings,
        spec: &SpoolOwnerSpec<'_>,
        generation: u64,
        fault: SpoolFsFault,
        stale_temp_age_secs: u64,
        claim_lease_secs: u64,
    ) -> Result<Self, String> {
        Self::for_tests_with_owner_faults_ages_and_ceiling(
            cfg,
            spec,
            generation,
            fault,
            stale_temp_age_secs,
            claim_lease_secs,
            process_ceiling(),
        )
    }

    /// Same as [`Self::for_tests_with_owner_faults_and_ages`] against a
    /// test-owned retained-byte ceiling, so write-side reservation and refusal
    /// assertions stay exact while other tests in the same binary reserve
    /// against the process-global counter.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    #[allow(dead_code, clippy::too_many_arguments)] // external unit tests only
    pub fn for_tests_with_owner_faults_ages_and_ceiling(
        cfg: SpoolSettings,
        spec: &SpoolOwnerSpec<'_>,
        generation: u64,
        fault: SpoolFsFault,
        stale_temp_age_secs: u64,
        claim_lease_secs: u64,
        ceiling: &'static RetainedByteCeiling,
    ) -> Result<Self, String> {
        Self::for_tests_with_ops(
            cfg,
            spec,
            generation,
            SpoolFsOps::with_fault(fault),
            stale_temp_age_secs,
            claim_lease_secs,
            ceiling,
        )
    }

    /// Shared body of the test constructors: `fs_ops` is
    /// [`SpoolFsOps::REAL`] except in a `test-support` build's faulted
    /// constructors.
    #[allow(clippy::too_many_arguments)]
    fn for_tests_with_ops(
        cfg: SpoolSettings,
        spec: &SpoolOwnerSpec<'_>,
        generation: u64,
        fs_ops: SpoolFsOps,
        stale_temp_age_secs: u64,
        claim_lease_secs: u64,
        ceiling: &'static RetainedByteCeiling,
    ) -> Result<Self, String> {
        let manager = Self::new(
            cfg,
            spec.to_owner(),
            generation,
            SpoolManagerOptions {
                metrics: Arc::new(SinkMetrics::default()),
                stale_temp_age_secs,
                claim_lease_secs,
                fs_ops: SpoolFsOps::REAL,
                ceiling,
                projection: None,
            },
        )?;
        // Test callers model a committed/live sink and retain the historical
        // eager startup validation contract. The managed tree is prepared with
        // the real filesystem so an injected fault applies only to the durable
        // writes actually under test.
        manager.prepare_live_storage()?;
        Ok(Self { fs_ops, ..manager })
    }

    #[doc(hidden)]
    pub fn namespace_root_for_tests(&self) -> &Path {
        &self.namespace_root
    }

    /// Path of the durable namespace-wide dead-letter source-credit record.
    ///
    /// External tests use it to plant a crashed holder's stale record and to
    /// assert that restart reconciliation clears it.
    #[doc(hidden)]
    pub fn source_credit_record_path_for_tests(&self) -> PathBuf {
        self.source_credit_path()
    }

    #[doc(hidden)]
    pub fn owner_tag_for_tests(&self) -> &str {
        self.owner.tag.as_ref()
    }

    #[doc(hidden)]
    pub fn generation_for_tests(&self) -> u64 {
        self.generation
    }

    #[doc(hidden)]
    pub fn prepare_live_storage_for_tests(&self) -> Result<(), String> {
        self.prepare_live_storage()
    }

    #[doc(hidden)]
    pub fn namespace_root_path_for_tests(
        spool_dir: &Path,
        spec: &SpoolOwnerSpec<'_>,
    ) -> Result<PathBuf, String> {
        build_namespace_root(spool_dir, &spec.to_owner())
    }

    #[doc(hidden)]
    pub fn owner_tag_of_spec_for_tests(spec: &SpoolOwnerSpec<'_>) -> String {
        spec.to_owner().tag.to_string()
    }

    #[doc(hidden)]
    pub fn encode_spool_path_component_for_tests(raw: &str) -> Result<String, String> {
        encode_spool_path_component(raw, "n")
    }

    /// Exercise the lexical containment guard that every managed create,
    /// rename, and unlink runs before touching the filesystem.
    #[doc(hidden)]
    pub fn ensure_path_within_root_for_tests(root: &Path, candidate: &Path) -> Result<(), String> {
        ensure_path_within_root(root, candidate)
    }

    /// Renew a held claim onto an explicit lease deadline so the rename half of
    /// the claim protocol is covered deterministically.
    #[doc(hidden)]
    pub fn renew_claim_at_for_tests(
        &self,
        claim: &mut SpoolClaimHandle,
        lease_deadline_unix: i64,
    ) -> Result<(), String> {
        self.probe_renew_claim_at_for_tests(claim, lease_deadline_unix)
            .map_err(ClaimMutationOutcomeForTests::into_message)
    }

    /// Renew a held claim and report the exact refusal classification.
    ///
    /// Renewal is the one destructive claim-pathname step whose rename only
    /// happens when the lease deadline actually moves, so an end-to-end replay
    /// tick reaches it only when a chunk boundary crosses a wall-clock second.
    /// External tests drive it here with an explicit deadline to prove
    /// deterministically that an authorization loss stays
    /// [`ClaimMutationOutcomeForTests::Unauthorized`] and mutates nothing.
    #[doc(hidden)]
    pub fn probe_renew_claim_at_for_tests(
        &self,
        claim: &mut SpoolClaimHandle,
        lease_deadline_unix: i64,
    ) -> Result<(), ClaimMutationOutcomeForTests> {
        let _guard = self
            .lock_spool_mutation()
            .map_err(ClaimMutationOutcomeForTests::Retryable)?;
        self.renew_claim_locked_at(claim, lease_deadline_unix)
            .map_err(ClaimMutationOutcomeForTests::from)
    }

    /// Claim one replay candidate, returning `None` when another owner,
    /// generation, or process won the atomic rename first.
    #[doc(hidden)]
    pub fn claim_replay_file_for_tests(&self, path: &Path) -> Result<Option<PathBuf>, String> {
        let _guard = self.lock_spool_mutation()?;
        Ok(self
            .claim_replay_file_locked(path)?
            .into_claimed()?
            .map(|claim| claim.path().to_path_buf()))
    }

    /// Claim one replay candidate and keep the live-path lease held for the
    /// caller so tests can model an in-flight delivery across other operations.
    #[doc(hidden)]
    pub fn hold_replay_claim_for_tests(
        &self,
        path: &Path,
    ) -> Result<Option<SpoolClaimHandle>, String> {
        let _guard = self.lock_spool_mutation()?;
        self.claim_replay_file_locked(path)?.into_claimed()
    }

    #[doc(hidden)]
    pub fn release_inflight_claim_for_tests(
        &self,
        claim: &SpoolClaimHandle,
    ) -> Result<Option<PathBuf>, String> {
        let _guard = self.lock_spool_mutation()?;
        self.release_claim_bound(claim.path(), claim.artifact())
            .map_err(ClaimMutationError::into_message)
    }

    /// Exercise the pure claim-marker parser without authorizing a rename.
    #[doc(hidden)]
    pub fn claim_restore_path_for_tests(claim: &Path) -> Result<PathBuf, String> {
        spool_claim_restore_path(claim)
    }

    #[doc(hidden)]
    pub fn list_owned_spool_files_for_tests(&self) -> Result<Vec<PathBuf>, String> {
        self.list_owned_spool_files()
    }

    /// Publish absolute owned-file/byte gauges from a bounded on-disk inventory.
    ///
    /// External tests use this after planting files outside the writer path, and
    /// to prove status/Prometheus scrapes read maintained counters rather than
    /// performing the walk themselves.
    #[doc(hidden)]
    pub fn reconcile_cached_usage_for_tests(&self) -> Result<SpoolStats, String> {
        self.reconcile_cached_usage()
    }

    /// Lock-light view of the maintained owned-file/byte gauges.
    #[doc(hidden)]
    pub fn cached_stats_for_tests(&self) -> SpoolStats {
        self.cached_stats()
    }

    /// How many owned-spool inventory walks this manager has performed.
    #[doc(hidden)]
    pub fn inventory_walks_for_tests(&self) -> u64 {
        self.usage.inventory_walks.load(Ordering::Relaxed)
    }

    /// Run quota eviction under the writer lock and return the planning report.
    ///
    /// External tests use this to assert multi-file reclaim is driven by one
    /// inventory/sort pass rather than a per-deletion rescan.
    #[doc(hidden)]
    pub fn evict_until_can_admit_for_tests(
        &self,
        incoming_len: u64,
    ) -> Result<QuotaEvictionReport, String> {
        let _guard = self.lock_spool_mutation()?;
        self.evict_until_can_admit_with_report(incoming_len)
    }

    #[doc(hidden)]
    pub fn list_owned_spool_files_with_entry_limit_for_tests(
        &self,
        max_entries: usize,
    ) -> Result<Vec<PathBuf>, String> {
        self.validate_namespace_meta_if_present()?;
        let mut files = Vec::new();
        self.collect_with_entry_limit(&mut files, SpoolFileClass::Owned, max_entries)?;
        files.sort();
        Ok(files)
    }

    #[doc(hidden)]
    pub fn list_replayable_spool_files_for_tests(&self) -> Result<Vec<PathBuf>, String> {
        self.list_replayable_spool_files()
    }

    /// Register one managed path as live for this process, as an in-progress
    /// write or delivery would.
    #[doc(hidden)]
    pub fn hold_live_spool_path_for_tests(path: &Path) -> LiveSpoolPathGuard {
        LiveSpoolPathGuard::new(path.to_path_buf())
    }

    /// Build the generation-owned temp name `write_events` would use.
    #[doc(hidden)]
    pub fn write_temp_path_for_tests(&self, final_path: &Path) -> Result<PathBuf, String> {
        spool_write_temp_path(final_path, self.generation)
    }

    #[doc(hidden)]
    pub fn unbound_record_counts_for_tests(&self) -> (u64, u64) {
        (
            self.metrics.spool_unbound_files.load(Ordering::Relaxed),
            self.metrics
                .spool_unbound_namespaces
                .load(Ordering::Relaxed),
        )
    }

    /// Re-run the aggregate unbound-record scan with a deterministic global
    /// entry budget. External tests use this to prove sibling namespaces share
    /// one bound rather than each receiving a fresh traversal allowance.
    #[doc(hidden)]
    pub fn scan_unbound_records_with_entry_limit_for_tests(
        &self,
        max_entries: usize,
    ) -> (u64, u64, bool) {
        self.scan_unbound_records_with_entry_limit(max_entries)
    }

    pub fn write_events(&self, events: &[ChargeEvent]) -> Result<PathBuf, String> {
        if events.is_empty() {
            return Err(format!("{PLUGIN_NAME}: refusing to spool empty batch"));
        }
        if !self.live_storage_prepared.load(Ordering::Acquire) {
            self.prepare_live_storage()?;
        }
        // Serialize/compress before taking the blocking cross-process lock. The
        // resulting exact encoded length is what the locked quota transaction
        // admits, and no managed filesystem state changes during materialization.
        let bytes = self.materialize_spool_artifact(events)?;
        let _guard = self.lock_spool_mutation()?;
        // Optional test seam: runs under the writer lock so injected stalls
        // model real compression/write/fsync latency without changing the
        // request-path enqueue contract. Snapshot the hook once so AfterWrite
        // cannot observe a different (later-installed) hook than BeforeWrite.
        let _after_hook = SpoolWriteHookAfterGuard::enter(&self.namespace_root);
        let incoming_len = bytes.len() as u64;
        if incoming_len > SPOOL_MAX_ARTIFACT_BYTES {
            return Err(format!(
                "{PLUGIN_NAME}: encoded spool batch ({incoming_len} bytes) exceeds the hard per-artifact limit ({SPOOL_MAX_ARTIFACT_BYTES} bytes)"
            ));
        }
        if incoming_len > self.cfg.max_bytes {
            return Err(format!(
                "{PLUGIN_NAME}: encoded spool batch ({incoming_len} bytes) exceeds spool.max_bytes ({})",
                self.cfg.max_bytes
            ));
        }
        self.evict_until_can_admit(incoming_len)?;
        let day = crate::time_compat::UtcTimestamp::now().to_compact_date();
        let dir = self.namespace_root.join(day);
        self.assert_managed_path(&dir)?;
        ensure_private_dir(&dir)?;
        // Every file carries the owner tag, so a record can be attributed to its
        // intended plugin config / namespace / destination / schema even if it is
        // later moved between directories.
        let final_path = dir.join(format!(
            "{}.{}.{}",
            new_ulid(),
            self.owner.tag,
            self.cfg.compression.extension()
        ));
        let tmp_path = spool_write_temp_path(&final_path, self.generation)?;
        self.assert_managed_path(&final_path)?;
        self.assert_managed_path(&tmp_path)?;
        // Hold the live-path lease across the whole atomic write so no peer
        // generation in this process can reconcile the temp mid-write.
        let write_result = {
            let _live = LiveSpoolPathGuard::new(tmp_path.clone());
            // The final name carries a freshly minted ULID, so no other writer
            // of this protocol publishes to it. Rollback of a failed publish is
            // still descriptor-bound, so a replacement already visible at the
            // locked identity check survives instead of being deleted.
            write_private_file_atomically_with_ops(
                &tmp_path,
                &final_path,
                bytes.as_slice(),
                self.fs_ops,
                SpoolFinalOwnership::Unique,
            )
        };
        write_result?;
        // The reservation on the encoded artifact is released only here, after
        // the blocking write, fsync, and rename have all completed.
        drop(bytes);
        self.usage.account_add(1, incoming_len);
        invalidate_status_cache();
        Ok(final_path)
    }

    /// Build the durable spool artifact for `events` with every coexisting
    /// representation reserved against the retained-byte ceiling **before** it
    /// is allocated.
    ///
    /// Two attacker-shaped representations can exist here at once — the
    /// JSONEachRow text and, under `zstd`, its compressed form — while the
    /// caller's queued events still hold their per-instance export leases.
    /// Both are charged; the JSON reservation is released as soon as the
    /// compressed form owns the bytes, so only one artifact-sized charge
    /// survives into the blocking durable write.
    ///
    /// The artifact is additionally refused unless streaming replay of one row
    /// would fit under the same configured ceiling. When a
    /// legitimate zstd payload exceeds the untrusted-archive expansion ratio,
    /// materialization pads it with an ignored zstd skippable frame until the
    /// encoded size satisfies that ratio. Writing a file this process could
    /// never read back is a permanent loss; every artifact returned here is
    /// structurally replayable.
    fn materialize_spool_artifact(
        &self,
        events: &[ChargeEvent],
    ) -> Result<ReservedPayload, String> {
        if events.len() > SPOOL_MAX_ROWS_PER_ARTIFACT {
            return Err(format!(
                "{PLUGIN_NAME}: refusing to spool {} rows above the hard {SPOOL_MAX_ROWS_PER_ARTIFACT}-row artifact bound",
                events.len()
            ));
        }
        let projection_row_bytes = self
            .projection
            .as_deref()
            .map_or(0, |projection| projection.row_overhead_bytes);
        for event in events {
            let row_bound = charge_event_retained_bytes(event)
                .checked_mul(JSON_STRING_WORST_CASE_EXPANSION)
                .and_then(|bound| bound.checked_add(CHARGE_ROW_JSON_OVERHEAD_BYTES))
                .and_then(|bound| bound.checked_add(projection_row_bytes))
                .ok_or_else(|| format!("{PLUGIN_NAME}: spool row byte bound overflowed"))?;
            if row_bound > SPOOL_MAX_ROW_BYTES {
                return Err(format!(
                    "{PLUGIN_NAME}: refusing to spool a row whose conservative {row_bound}-byte bound exceeds the hard {SPOOL_MAX_ROW_BYTES}-byte row limit"
                ));
            }
        }
        let json = materialize_json_each_row(self.ceiling, events, self.projection.as_deref())?;
        let decoded_len = json.len() as u64;
        if decoded_len > SPOOL_MAX_ARTIFACT_BYTES {
            return Err(format!(
                "{PLUGIN_NAME}: serialized spool batch ({decoded_len} bytes) exceeds the hard per-artifact limit ({SPOOL_MAX_ARTIFACT_BYTES} bytes)"
            ));
        }
        let replay_minimum = spool_streaming_replay_minimum_bytes(
            decoded_len,
            self.cfg.compression == SpoolCompression::Zstd,
        )
        .ok_or_else(|| format!("{PLUGIN_NAME}: spool artifact replay byte bound overflowed"))?;
        let ceiling_max = self.ceiling.max() as u64;
        if replay_minimum > ceiling_max {
            return Err(format!(
                "{PLUGIN_NAME}: refusing to spool a {decoded_len}-byte / {}-row artifact whose streaming replay needs at least {replay_minimum} retained bytes under the configured {ceiling_max}-byte process ceiling",
                events.len()
            ));
        }
        match self.cfg.compression {
            // The JSON payload is already the artifact: no second copy exists.
            SpoolCompression::None => Ok(json),
            SpoolCompression::Zstd => {
                let bound = zstd::zstd_safe::compress_bound(json.len())
                    .checked_add(SPOOL_ZSTD_FRAME_SLACK_BYTES)
                    .ok_or_else(|| {
                        format!("{PLUGIN_NAME}: spool compression byte bound overflowed")
                    })?;

                let encoded = materialize_reserved_buffer(self.ceiling, bound, |buffer| {
                    // One-shot compression records the decompressed size in the
                    // zstd frame header. Replay uses it only when the whole file
                    // also satisfies the untrusted-archive ratio limit.
                    let written = zstd::bulk::compress_to_buffer(json.as_slice(), buffer, 0)
                        .map_err(|error| format!("zstd compression failed: {error}"))?;
                    pad_zstd_to_replay_ratio(buffer, written, decoded_len)
                })
                .map_err(|error| {
                    format!(
                        "{PLUGIN_NAME}: spool artifact compression failed: {}",
                        error.reason()
                    )
                })?;
                // Release the JSON charge now that the compressed artifact owns
                // the only representation the durable write needs.
                drop(json);
                Ok(encoded)
            }
        }
    }

    /// Deterministic spool-artifact materialization probe for external tests.
    ///
    /// Returns `(encoded_len, ceiling_used_while_artifact_held,
    /// ceiling_used_after_drop)`. Read `RetainedByteCeiling::high_water` around
    /// the call to observe the coexisting JSON + compressed peak.
    #[doc(hidden)]
    pub fn probe_spool_artifact_materialization_for_tests(
        &self,
        events: &[ChargeEvent],
    ) -> Result<(usize, usize, usize), String> {
        let artifact = self.materialize_spool_artifact(events)?;
        let encoded_len = artifact.len();
        let held = self.ceiling.used();
        drop(artifact);
        Ok((encoded_len, held, self.ceiling.used()))
    }

    /// Prepare mutable spool state only for a committed generation. Candidate
    /// staging must not create directories, write probes, or reconcile files.
    fn prepare_live_storage(&self) -> Result<(), String> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| format!("{PLUGIN_NAME}: spool writer lock is poisoned"))?;
        self.prepare_live_storage_locked()
    }

    fn prepare_live_storage_locked(&self) -> Result<(), String> {
        let result = self.prepare_live_storage_locked_inner();
        let available = result.is_ok();
        let changed = self
            .metrics
            .spool_available
            .swap(available, Ordering::AcqRel)
            != available;
        if !available {
            self.metrics
                .spool_prepare_failures_total
                .fetch_add(1, Ordering::Relaxed);
        }
        if changed || !available {
            invalidate_status_cache();
        }
        result
    }

    fn prepare_live_storage_locked_inner(&self) -> Result<(), String> {
        ensure_path_within_root(&self.cfg.dir, &self.namespace_root)?;
        let already_prepared = self.live_storage_prepared.load(Ordering::Acquire)
            && self.cfg.dir.is_dir()
            && self.namespace_root.is_dir();
        if already_prepared {
            self.verify_stable_namespace_root()?;
            self.initialize_namespace_lock_locked()?;
            let _namespace_guard = self.acquire_namespace_lock_locked()?;
            self.validate_namespace_meta()?;
            // A descriptor-free claim cannot prove that its pathname still
            // names the artifact the former owner claimed. Leave stranded
            // claims inert and surface them for operator reconciliation.
            self.report_stranded_claims()?;
            return Ok(());
        }
        ensure_private_dir(&self.cfg.dir)?;
        reject_symlinked_managed_chain(&self.cfg.dir, &self.namespace_root)?;
        ensure_private_dir(&self.namespace_root)?;
        self.resolve_canonical_root()?;
        self.initialize_namespace_lock_locked()?;
        let _namespace_guard = self.acquire_namespace_lock_locked()?;
        self.persist_or_validate_namespace_meta()?;
        self.scan_unbound_records();
        self.report_stranded_claims()?;
        // A crashed handoff's dead-letter source credit is released by the OS
        // when its descriptor dies, so nothing leaks; clear the stale record so
        // the durable state an operator inspects matches that.
        self.reconcile_source_credit_record_locked()?;
        self.reconcile_stale_temp_files()?;
        // Seed authoritative gauges from the reconciled tree before the
        // first status/metrics scrape can observe this generation.
        self.publish_usage_from_inventory_locked()?;
        self.live_storage_prepared.store(true, Ordering::Release);
        Ok(())
    }

    /// Canonicalize the managed root once and prove it resolves under the
    /// configured `spool.dir`, so later walks only need lexical containment plus
    /// symlink rejection.
    fn resolve_canonical_root(&self) -> Result<(), String> {
        if self.canonical_root.get().is_some() {
            return self.verify_stable_namespace_root();
        }
        reject_symlinked_managed_chain(&self.cfg.dir, &self.namespace_root)?;
        reject_symlinked_spool_path(&self.namespace_root)?;
        let canonical_dir = fs::canonicalize(&self.cfg.dir).map_err(|error| {
            format!(
                "{PLUGIN_NAME}: failed to canonicalize spool.dir '{}': {error}",
                self.cfg.dir.display()
            )
        })?;
        directory_is_within_canonical_root(&canonical_dir, &self.namespace_root)?;
        let canonical_root = fs::canonicalize(&self.namespace_root).map_err(|error| {
            format!(
                "{PLUGIN_NAME}: failed to canonicalize managed spool namespace '{}': {error}",
                self.namespace_root.display()
            )
        })?;
        let _ = self.canonical_root.set(canonical_root);
        Ok(())
    }

    /// Verify that the namespace path still names the exact directory prepared
    /// for this manager.
    ///
    /// A same-UID process can replace a directory entry after initial prepare.
    /// Reject both a symlink replacement and any canonical-target change before
    /// validating metadata, walking, replaying, renaming, or unlinking.
    fn verify_stable_namespace_root(&self) -> Result<(), String> {
        let expected = self.canonical_root.get().ok_or_else(|| {
            format!(
                "{PLUGIN_NAME}: managed spool namespace '{}' has no canonical root",
                self.namespace_root.display()
            )
        })?;
        reject_symlinked_spool_path(&self.namespace_root)?;
        let current = fs::canonicalize(&self.namespace_root).map_err(|error| {
            format!(
                "{PLUGIN_NAME}: failed to canonicalize managed spool namespace '{}': {error}",
                self.namespace_root.display()
            )
        })?;
        if &current != expected {
            return Err(format!(
                "{PLUGIN_NAME}: managed spool namespace '{}' changed canonical target from '{}' to '{}'",
                self.namespace_root.display(),
                expected.display(),
                current.display()
            ));
        }
        Ok(())
    }

    /// Prove one path is a managed, non-symlinked node of this namespace before
    /// any create, rename, or unlink.
    fn assert_managed_path(&self, path: &Path) -> Result<(), String> {
        ensure_path_within_root(&self.namespace_root, path)?;
        reject_symlinked_spool_path(path)?;
        if let Some(canonical_root) = self.canonical_root.get() {
            self.verify_stable_namespace_root()?;
            if let Some(parent) = path.parent()
                && parent.is_dir()
            {
                directory_is_within_canonical_root(canonical_root, parent)?;
            }
        }
        Ok(())
    }

    /// Classify a managed claim path against the pinned authoritative artifact
    /// before any destructive step.
    ///
    /// Destructive behavior is different for each non-live outcome and must not
    /// be collapsed:
    /// - [`ManagedClaimState::Missing`]: the handoff already completed. Do not
    ///   unlink durable siblings or the claim pathname, and refuse to open a new
    ///   writer against the stale claim.
    /// - [`ManagedClaimState::NotRegularFile`]: hostile interference at the
    ///   claim path. Skip every mutation of that pathname, of every existing
    ///   sibling, and of the derived `.rejected.*` namespace: shape is not
    ///   authority, and nothing about the substituted pathname proves this
    ///   handoff still owns the names derived from it.
    /// - [`ManagedClaimState::ReplacedRegularFile`]: same-UID substitution of a
    ///   *different* regular file at the claim pathname — or an extra hard link
    ///   on the pinned inode. Shape is not authority, and the replacement may be
    ///   another live handoff's data artifact for this exact name, so every
    ///   mutation *and* every publication into its derived sibling namespace is
    ///   refused. Only the pinned artifact can authorize deleting, renaming, or
    ///   accounting a claim pathname or its derived siblings.
    ///
    /// The contract for every caller: hold the namespace mutation lock across
    /// this classification and the destructive step it authorizes, and pass the
    /// [`PinnedClaimArtifact`] whose descriptor has been open since the claim
    /// was validated — never an identity re-derived from the pathname at the
    /// destructive site.
    ///
    /// Symlinks are refused by the opening [`Self::assert_managed_path`] call
    /// (via [`reject_symlinked_spool_path`]); this classification never sees one.
    fn managed_claim_state(
        &self,
        path: &Path,
        artifact: &PinnedClaimArtifact,
    ) -> Result<ManagedClaimState, String> {
        self.assert_managed_path(path)?;
        let path_metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ManagedClaimState::Missing);
            }
            Err(error) => {
                return Err(format!(
                    "{PLUGIN_NAME}: failed to lstat managed spool source '{}': {error}",
                    path.display()
                ));
            }
        };
        if !path_metadata.file_type().is_file() {
            return Ok(ManagedClaimState::NotRegularFile);
        }
        if artifact.resolves_path_metadata(&path_metadata)? {
            Ok(ManagedClaimState::LiveClaim)
        } else {
            Ok(ManagedClaimState::ReplacedRegularFile)
        }
    }

    /// Fail closed unless the claim pathname still resolves to the pinned
    /// authoritative artifact.
    ///
    /// Callers hold the namespace mutation lock across this proof and the
    /// destructive rename/unlink/accounting it authorizes. A classification that
    /// cannot be completed is [`ClaimMutationError::Unauthorized`] as well: an
    /// unproven claim never authorizes a mutation. If the live descriptor is
    /// later lost, the claim stays inert for operator reconciliation.
    ///
    /// This is also the authorization predicate for dead-letter *publication*.
    /// The `.rejected.ndjson` / `.rejected.meta` namespace is derived from the
    /// claim pathname, so publishing into it is only this handoff's to do while
    /// that pathname still names the exact artifact this handoff opened. There
    /// is deliberately no weaker "constructive-only" admission for a wrong-type
    /// or otherwise unproven pathname: a state that cannot authorize the
    /// destructive half cannot authorize creating a handoff temp, appending to
    /// it, evicting quota candidates for it, or publishing a final under a name
    /// it does not own either.
    fn require_live_claim(
        &self,
        path: &Path,
        artifact: &PinnedClaimArtifact,
    ) -> Result<(), ClaimMutationError> {
        match self.managed_claim_state(path, artifact) {
            Ok(ManagedClaimState::LiveClaim) => Ok(()),
            Ok(_) => Err(ClaimMutationError::Unauthorized(format!(
                "{PLUGIN_NAME}: refusing to mutate spool claim '{}': the pathname no longer resolves to the authoritative claimed artifact",
                path.display()
            ))),
            Err(error) => Err(ClaimMutationError::Unauthorized(error)),
        }
    }

    fn meta_path(&self) -> PathBuf {
        self.namespace_root.join(SPOOL_META_FILENAME)
    }

    fn persist_or_validate_namespace_meta(&self) -> Result<(), String> {
        let path = self.meta_path();
        self.assert_managed_path(&path)?;
        if path.exists() {
            return self.validate_namespace_meta();
        }
        let meta = self.owner.to_meta(unix_timestamp_seconds());
        let bytes = serde_json::to_vec_pretty(&meta).map_err(|error| {
            format!("{PLUGIN_NAME}: failed to serialize spool namespace metadata: {error}")
        })?;
        // Attribute the manifest temp to this process and generation like every
        // other managed temp. A fixed `spool.meta.json.tmp` is the same name for
        // every peer, so a concurrent first prepare by another generation or
        // another process sharing the volume would collide on `create_new` and
        // then unlink the live writer's temp during rollback — exactly the
        // cross-writer clobber the rest of this protocol forbids. The attributed
        // name is also recognized by `reconcile_stale_temp_files`, so a crash
        // leftover is reclaimed and quota-accounted instead of leaking.
        let tmp = spool_write_temp_path(&path, self.generation)?;
        self.assert_managed_path(&tmp)?;
        let _live = LiveSpoolPathGuard::new(tmp.clone());
        // `spool.meta.json` is the one shared final name in this protocol: every
        // writer of the namespace publishes to it. A failed publish therefore
        // cleans only the attributed temp above and leaves the manifest entry
        // alone — see the rollback in `write_private_file_atomically_with_ops`.
        // The error still propagates, so `live_storage_prepared` stays unset and
        // the next prepare revalidates or regenerates the manifest.
        write_private_file_atomically_with_ops(
            &tmp,
            &path,
            &bytes,
            self.fs_ops,
            SpoolFinalOwnership::Shared,
        )
    }

    /// Fail closed when the on-disk ownership record does not name this exact
    /// sink identity. Nothing is deleted, replayed, or rerouted on mismatch.
    fn validate_namespace_meta(&self) -> Result<(), String> {
        self.verify_stable_namespace_root()?;
        let path = self.meta_path();
        if !path.exists() {
            return Err(format!(
                "{PLUGIN_NAME}: missing spool namespace metadata at '{}'",
                path.display()
            ));
        }
        reject_symlinked_spool_path(&path)?;
        // The manifest is read before ownership is established, on every prepare
        // and every replay listing, so it is the one managed file a same-UID
        // actor can grow without first knowing this owner's tag. Bound it like
        // any other spool artifact instead of reading it whole.
        let file = File::open(&path).map_err(|error| {
            format!(
                "{PLUGIN_NAME}: failed to read spool namespace metadata '{}': {error}",
                path.display()
            )
        })?;
        let bytes = read_spool_bytes_bounded(file, SPOOL_MAX_META_BYTES, &path)?;
        let meta: SpoolNamespaceMeta = serde_json::from_slice(&bytes).map_err(|error| {
            format!(
                "{PLUGIN_NAME}: invalid spool namespace metadata '{}': {error}",
                path.display()
            )
        })?;
        if !self.owner.matches_meta(&meta) {
            return Err(format!(
                "{PLUGIN_NAME}: spool namespace metadata at '{}' does not match this sink identity (format version/plugin_config_id/ferrum namespace/destination/schema/node)",
                path.display()
            ));
        }
        Ok(())
    }

    /// Full owned-spool inventory for external tests that need on-disk truth.
    #[doc(hidden)]
    pub fn scan_stats_for_tests(&self) -> Result<SpoolStats, String> {
        Ok(self.inventory_owned_spool_files()?.stats)
    }

    /// Lock-light owned-file/byte gauges for status and Prometheus scrapes.
    ///
    /// Never walks or stats the spool tree. Values are maintained by writer,
    /// replay, quarantine, deletion, and background reconcile transitions.
    fn cached_stats(&self) -> SpoolStats {
        self.usage.snapshot()
    }

    /// Replace maintained gauges from a bounded on-disk inventory under the
    /// writer lock. On inventory failure the previous last-good values are kept.
    fn reconcile_cached_usage(&self) -> Result<SpoolStats, String> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| format!("{PLUGIN_NAME}: spool writer lock is poisoned"))?;
        self.publish_usage_from_inventory_locked()
    }

    fn publish_usage_from_inventory_locked(&self) -> Result<SpoolStats, String> {
        let stats = self.inventory_owned_spool_files()?.stats;
        let previous = self.usage.snapshot();
        self.usage.publish(stats);
        if previous != stats {
            invalidate_status_cache();
        }
        Ok(stats)
    }

    /// Collect owned `(path, size)` metadata once, sorted oldest-first.
    ///
    /// Quota eviction plans from this snapshot so reclaiming K files never
    /// repeats a full directory walk/sort per deletion.
    fn inventory_owned_spool_files(&self) -> Result<OwnedSpoolInventory, String> {
        self.usage.inventory_walks.fetch_add(1, Ordering::Relaxed);
        let files = self.list_owned_spool_files()?;
        let mut inventory = OwnedSpoolInventory {
            entries: Vec::with_capacity(files.len()),
            stats: SpoolStats::default(),
        };
        for file in files {
            match fs::symlink_metadata(&file) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    let len = meta.len();
                    inventory.stats.files = inventory.stats.files.saturating_add(1);
                    inventory.stats.bytes = inventory.stats.bytes.saturating_add(len);
                    inventory.entries.push(OwnedSpoolEntry { path: file, len });
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    // A peer sharing the volume can unlink a listed file between
                    // the walk and this stat. A path with no directory entry
                    // occupies no quota bytes, so drop it from the snapshot
                    // instead of failing the caller. The quota refresh loop
                    // exists to survive exactly this race and cannot do so if
                    // re-inventorying hard-errors on it.
                    continue;
                }
                Err(error) => {
                    return Err(format!(
                        "{PLUGIN_NAME}: failed to stat spool file '{}': {error}",
                        file.display()
                    ));
                }
            }
        }
        Ok(inventory)
    }

    /// Drop oldest evictable owned spool files until
    /// `owned_bytes + incoming_len <= max_bytes`.
    ///
    /// Owned bytes include active data files, crash-left temps, corrupt
    /// quarantine, dead-letter payload/metadata files, in-flight
    /// replay claims, and any unattributable record still occupying the tree.
    /// Eviction never selects an in-flight claim, a temp under an active write,
    /// or a record whose owner tag is not ours: deleting any of them would
    /// destroy another owner's or another delivery's billing data. When only
    /// such files remain the write fails closed instead of over-admitting or
    /// stealing them.
    ///
    /// Planning inventories and sorts the owned set once, then deletes enough
    /// eligible files from that snapshot in a single bounded pass. If a peer
    /// removes a selected file, refresh the inventory before admitting so a
    /// peer replacement absent from the stale snapshot is quota-accounted.
    fn evict_until_can_admit(&self, incoming_len: u64) -> Result<(), String> {
        self.evict_until_can_admit_with_report(incoming_len)
            .map(|_| ())
    }

    /// Admit `incoming_len` against `spool.max_bytes` raised by an outstanding
    /// dead-letter source credit.
    ///
    /// `credit` is the byte length of an authoritative replay source that this
    /// handoff will remove once its rejected payload and metadata are durable.
    /// Only a handoff holding the one namespace-wide reservation can pass a
    /// non-zero value, so the ceiling is raised for at most one handoff at a
    /// time and the transient peak stays `spool.max_bytes + credit` regardless
    /// of how many managers or processes are running. Ordinary spool writes
    /// never carry a credit.
    fn evict_until_can_admit_with_credit(
        &self,
        incoming_len: u64,
        credit: u64,
    ) -> Result<(), String> {
        self.evict_until_can_admit_with_report_and_credit(incoming_len, credit)
            .map(|_| ())
    }

    fn evict_until_can_admit_with_report(
        &self,
        incoming_len: u64,
    ) -> Result<QuotaEvictionReport, String> {
        self.evict_until_can_admit_with_report_and_credit(incoming_len, 0)
    }

    fn evict_until_can_admit_with_report_and_credit(
        &self,
        incoming_len: u64,
        credit: u64,
    ) -> Result<QuotaEvictionReport, String> {
        // The effective ceiling for this one admission. Diagnostics keep naming
        // the configured `spool.max_bytes`, which is what an operator sized.
        let admit_ceiling = self.cfg.max_bytes.saturating_add(credit);
        if incoming_len > admit_ceiling {
            return Err(format!(
                "{PLUGIN_NAME}: encoded spool batch ({incoming_len} bytes) exceeds spool.max_bytes ({})",
                self.cfg.max_bytes
            ));
        }
        let mut report = QuotaEvictionReport {
            inventory_passes: 0,
            files_inventoried: 0,
            bytes_before: 0,
            files_deleted: 0,
            bytes_freed: 0,
        };
        let mut warned = false;
        loop {
            let inventory = self.inventory_owned_spool_files()?;
            report.inventory_passes = report.inventory_passes.saturating_add(1);
            report.files_inventoried = report
                .files_inventoried
                .saturating_add(inventory.stats.files);
            if report.inventory_passes == 1 {
                report.bytes_before = inventory.stats.bytes;
            }
            let mut remaining_bytes = inventory.stats.bytes;
            if remaining_bytes.saturating_add(incoming_len) <= admit_ceiling {
                self.notify_quota_admission_ready_for_tests();
                return Ok(report);
            }

            // Test seam only: one uncontended slot read, taken after the early
            // "already fits" return so the common admission path is untouched,
            // and on a pass that has already paid for a full directory walk.
            if let Some(hook) = snapshot_spool_write_hook_for_tests() {
                hook(
                    SpoolWriteHookPoint::QuotaInventoryTaken,
                    &self.namespace_root,
                );
            }

            let wall_clock = SystemTime::now();
            let mut protected = 0u64;
            let mut inventory_stale = false;
            for entry in &inventory.entries {
                if remaining_bytes.saturating_add(incoming_len) <= admit_ceiling {
                    self.notify_quota_admission_ready_for_tests();
                    return Ok(report);
                }
                if !self.is_evictable_owned_file(entry.path.as_path(), wall_clock) {
                    protected = protected.saturating_add(1);
                    continue;
                }
                self.assert_managed_path(&entry.path)?;
                match fs::remove_file(&entry.path) {
                    Ok(()) => {
                        remaining_bytes = remaining_bytes.saturating_sub(entry.len);
                        report.files_deleted = report.files_deleted.saturating_add(1);
                        report.bytes_freed = report.bytes_freed.saturating_add(entry.len);
                        self.usage.account_sub(1, entry.len);
                        self.metrics
                            .spool_drops_total
                            .fetch_add(1, Ordering::Relaxed);
                        if !warned {
                            let now = unix_timestamp_seconds();
                            let last = self.last_drop_warn_at.load(Ordering::Relaxed);
                            if now.saturating_sub(last) >= SPOOL_WARN_INTERVAL_SECS
                                && self
                                    .last_drop_warn_at
                                    .compare_exchange(
                                        last,
                                        now,
                                        Ordering::Relaxed,
                                        Ordering::Relaxed,
                                    )
                                    .is_ok()
                            {
                                warn!(
                                    plugin = PLUGIN_NAME,
                                    max_bytes = self.cfg.max_bytes,
                                    incoming_bytes = incoming_len,
                                    "Chargeback sink spool exceeded max_bytes; oldest owned spool file was dropped"
                                );
                                warned = true;
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        // A peer may have replaced the missing file with a new
                        // path after this snapshot. Never credit stale bytes;
                        // refresh before making an admission decision.
                        inventory_stale = true;
                        break;
                    }
                    Err(error) => {
                        return Err(format!(
                            "{PLUGIN_NAME}: failed to remove oldest spool file '{}': {error}",
                            entry.path.display()
                        ));
                    }
                }
            }

            if inventory_stale {
                if report.inventory_passes < SPOOL_QUOTA_MAX_INVENTORY_PASSES {
                    continue;
                }
                return Err(format!(
                    "{PLUGIN_NAME}: spool changed concurrently during {} quota inventory passes; refusing to admit encoded batch ({incoming_len} bytes)",
                    report.inventory_passes
                ));
            }

            if remaining_bytes.saturating_add(incoming_len) <= admit_ceiling {
                self.notify_quota_admission_ready_for_tests();
                return Ok(report);
            }
            return Err(format!(
                "{PLUGIN_NAME}: encoded spool batch ({incoming_len} bytes) cannot fit within spool.max_bytes ({}); {protected} retained spool file(s) are in-flight, under an active write, dead-letter evidence, or owned by another identity and are never evicted",
                self.cfg.max_bytes
            ));
        }
    }

    fn notify_quota_admission_ready_for_tests(&self) {
        if let Some(hook) = snapshot_spool_write_hook_for_tests() {
            hook(
                SpoolWriteHookPoint::QuotaAdmissionReady,
                &self.namespace_root,
            );
        }
    }

    /// Whether one owned file may be dropped to make room for a new batch.
    ///
    /// Eviction runs under the namespace-wide filesystem lock shared by every
    /// cooperating generation/process. A temp that a non-cooperating or stale
    /// peer is actively publishing is additionally protected by the
    /// reconciliation predicate: unlinking it would leave the
    /// peer's already-fsynced payload with no directory entry to rename onto,
    /// failing that publish and silently losing a billing batch. Crash-left
    /// temps stay reclaimable, so quota pressure still makes progress.
    fn is_evictable_owned_file(&self, path: &Path, now: SystemTime) -> bool {
        if is_spool_inflight_file(path)
            || is_spool_rejected_meta_file(path)
            || is_spool_rejected_payload_file(path)
            || is_live_spool_path(path)
        {
            return false;
        }
        if is_spool_temp_file(path) && !self.temp_is_reclaimable(path, now) {
            return false;
        }
        match spool_file_owner_tag(path) {
            // Untagged retained artifacts inside this namespace belong to it
            // and stay evictable.
            None => true,
            Some(tag) => self.owner.matches_tag(tag),
        }
    }

    /// Same ownership/age test [`Self::reconcile_stale_temp_files`] applies,
    /// minus the live-path check the caller has already made. An unreadable
    /// temp is treated as protected so a transient stat failure can never
    /// escalate into deleting a peer's in-progress write.
    fn temp_is_reclaimable(&self, path: &Path, now: SystemTime) -> bool {
        let owned_by_this_process = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(parse_spool_write_temp)
            .is_some_and(|temp| temp.process_tag == spool_process_tag());
        if owned_by_this_process {
            return true;
        }
        spool_temp_is_stale(path, now, self.stale_temp_age_secs).unwrap_or(false)
    }

    fn collect(&self, files: &mut Vec<PathBuf>, class: SpoolFileClass) -> Result<(), String> {
        self.collect_with_entry_limit(files, class, MAX_SPOOL_TRAVERSAL_ENTRIES)
    }

    fn collect_with_entry_limit(
        &self,
        files: &mut Vec<PathBuf>,
        class: SpoolFileClass,
        max_entries: usize,
    ) -> Result<(), String> {
        self.verify_stable_namespace_root()?;
        let canonical_root = self.canonical_root.get().ok_or_else(|| {
            format!(
                "{PLUGIN_NAME}: managed spool namespace '{}' has no canonical root",
                self.namespace_root.display()
            )
        })?;
        let mut walk = SpoolWalk::new_with_expected_root(
            self.namespace_root.as_path(),
            class,
            canonical_root,
            max_entries,
        )?;
        walk.run(&self.namespace_root, files)
    }

    /// Reconcile abandoned atomic-write temps.
    ///
    /// A temp is removed only when this process demonstrably owns it and is no
    /// longer writing it, or when it is foreign/unattributable and older than
    /// `stale_temp_age_secs`. A reloaded generation therefore cannot unlink the
    /// active temp of an older accepted generation or of a peer process sharing
    /// the volume.
    fn reconcile_stale_temp_files(&self) -> Result<(), String> {
        let mut temps = Vec::new();
        self.collect(&mut temps, SpoolFileClass::Temp)?;
        let now = SystemTime::now();
        for path in temps {
            self.assert_managed_path(&path)?;
            if is_live_spool_path(&path) {
                // A live writer in this process owns it, whichever generation.
                continue;
            }
            let owned_by_this_process = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(parse_spool_write_temp)
                .is_some_and(|temp| temp.process_tag == spool_process_tag());
            if owned_by_this_process {
                self.remove_stale_temp(&path, "interrupted write in this process")?;
                continue;
            }
            if spool_temp_is_stale(&path, now, self.stale_temp_age_secs)? {
                self.remove_stale_temp(&path, "stale unattributed temp")?;
            }
        }
        Ok(())
    }

    fn remove_stale_temp(&self, path: &Path, reason: &'static str) -> Result<(), String> {
        let accounted_len = spool_regular_file_len(path);
        match fs::remove_file(path) {
            Ok(()) => {
                if let Some(len) = accounted_len {
                    self.usage.account_sub(1, len);
                }
                warn!(
                    plugin = PLUGIN_NAME,
                    path = %path.display(),
                    generation = self.generation,
                    reason,
                    "Chargeback sink removed a stale spool temp file left by an interrupted write"
                );
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!(
                "{PLUGIN_NAME}: failed to remove stale spool temp file '{}': {error}",
                path.display()
            )),
        }
    }

    /// Report descriptor-free in-flight claims without restoring them.
    ///
    /// A lease horizon proves only that no live task is expected to own the
    /// pathname. It does not prove that the pathname still names the artifact
    /// the former task claimed: a same-UID actor can replace an abandoned claim
    /// and preserve its ownership-bearing filename. Restoring such a pathname
    /// would promote the replacement into the replayable namespace and let the
    /// filename, rather than an authoritative descriptor, select the billing
    /// destination.
    ///
    /// Live claim handles retain the only automatic release capability through
    /// [`Self::release_claim_bound`]. Once that descriptor is gone, the claim is
    /// deliberately left inert for evidence-backed operator reconciliation.
    /// The persistent owned-file/byte inventory still counts it.
    fn report_stranded_claims(&self) -> Result<(), String> {
        let mut claims = Vec::new();
        self.collect(&mut claims, SpoolFileClass::Inflight)?;
        let now = unix_timestamp_seconds();
        let wall_clock = SystemTime::now();
        let mut stranded = 0u64;
        for path in claims {
            self.assert_managed_path(&path)?;
            if is_live_spool_path(&path) {
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let report = match parse_spool_claim(name) {
                Some(claim) if claim.process_tag == spool_process_tag() => {
                    // Our process, no live descriptor: the owning replay task
                    // was aborted or deliberately refused a mutation.
                    true
                }
                Some(claim) => now >= claim.lease_deadline_unix,
                None => {
                    // Unparseable claim marker: treat conservatively as live
                    // peer work until a full lease horizon has elapsed.
                    spool_temp_is_stale(&path, wall_clock, self.claim_lease_secs)?
                }
            };
            if report {
                stranded = stranded.saturating_add(1);
            }
        }
        if stranded == 0 {
            return Ok(());
        }
        let last = self.last_stranded_claim_warn_at.load(Ordering::Relaxed);
        if now.saturating_sub(last) < SPOOL_WARN_INTERVAL_SECS
            || self
                .last_stranded_claim_warn_at
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return Ok(());
        }
        warn!(
            plugin = PLUGIN_NAME,
            generation = self.generation,
            stranded_claims = stranded,
            spool_dir = %self.cfg.dir.display(),
            managed_namespace = %self.namespace_root.display(),
            "Chargeback sink left descriptor-free in-flight spool claims inert; automatic restoration is refused because their pathname identity is no longer authoritative, and an operator must verify and reconcile them (rate-limited)"
        );
        Ok(())
    }

    /// Rename one claim back to its durable replayable name.
    ///
    /// `Ok(None)` means the claim disappeared before its live owner completed a
    /// bound release and is not an error.
    fn restore_claim_path(&self, claim: &Path) -> Result<Option<PathBuf>, String> {
        let restored = spool_claim_restore_path(claim)?;
        self.assert_managed_path(&restored)?;
        match fs::rename(claim, &restored) {
            Ok(()) => Ok(Some(restored)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!(
                "{PLUGIN_NAME}: failed to restore in-flight spool claim '{}' to '{}': {error}",
                claim.display(),
                restored.display()
            )),
        }
    }

    fn list_owned_spool_files(&self) -> Result<Vec<PathBuf>, String> {
        self.validate_namespace_meta_if_present()?;
        let mut files = Vec::new();
        self.collect(&mut files, SpoolFileClass::Owned)?;
        files.sort();
        Ok(files)
    }

    /// Replay candidates owned by this exact identity.
    ///
    /// Ownership metadata is validated first, then every candidate must carry
    /// this owner's tag. A data file whose tag names a different owner is never
    /// read, delivered, deleted, or dead-lettered here; it is only counted and
    /// surfaced so operators can reconcile it.
    fn list_replayable_spool_files(&self) -> Result<Vec<PathBuf>, String> {
        self.validate_namespace_meta()?;
        let mut candidates = Vec::new();
        self.collect(&mut candidates, SpoolFileClass::Replayable)?;
        let mut files = Vec::new();
        for path in candidates {
            if spool_file_owner_tag(&path).is_some_and(|tag| self.owner.matches_tag(tag)) {
                files.push(path);
            }
        }
        // Refresh the exported gauge as well as the warning. A foreign file may
        // be planted after initial prepare, and warning without updating status
        // would hide live operational evidence until the next full prepare.
        self.scan_unbound_records();
        files.sort();
        Ok(files)
    }

    /// Records inside this managed namespace whose owner tag names a different
    /// identity. Reachable only by tampering or a hand-moved file; counted so
    /// quota reporting stays honest, and never replayed, evicted, or deleted.
    fn count_foreign_tagged_records(&self) -> u64 {
        let mut candidates = Vec::new();
        let class = SpoolFileClass::Replayable;
        if self.collect(&mut candidates, class).is_err() {
            return 0;
        }
        let mut foreign = 0u64;
        for path in &candidates {
            if !spool_file_owner_tag(path).is_some_and(|tag| self.owner.matches_tag(tag)) {
                foreign = foreign.saturating_add(1);
            }
        }
        foreign
    }

    fn validate_namespace_meta_if_present(&self) -> Result<(), String> {
        if self.meta_path().exists() {
            self.validate_namespace_meta()?;
        }
        Ok(())
    }

    /// Atomically claim one replay candidate.
    ///
    /// The rename is the mutual-exclusion primitive: on a shared volume exactly
    /// one accepted generation or process can win it.
    /// [`ReplayClaimOutcome::Contended`] means somebody else won, and the caller
    /// must simply move on. [`ReplayClaimOutcome::Unclaimable`] means the
    /// candidate could not be pinned as an authoritative artifact at all; it is
    /// never delivered and never renamed into an authoritative destination, and
    /// it must not abort progress on unrelated later records.
    fn claim_replay_file_locked(&self, path: &Path) -> Result<ReplayClaimOutcome, String> {
        self.assert_managed_path(path)?;
        if !is_spool_data_file(path) {
            return Err(format!(
                "{PLUGIN_NAME}: refusing to claim non-replayable spool file '{}'",
                path.display()
            ));
        }
        match spool_file_owner_tag(path) {
            Some(tag) if self.owner.matches_tag(tag) => {}
            _ => {
                return Err(format!(
                    "{PLUGIN_NAME}: refusing to claim spool file '{}' owned by another identity",
                    path.display()
                ));
            }
        }
        let lease_delta = self.claim_lease_secs.min(i64::MAX as u64) as i64;
        let lease_deadline = unix_timestamp_seconds().saturating_add(lease_delta);
        let claim_path = spool_claim_path(path, self.generation, lease_deadline)?;
        self.assert_managed_path(&claim_path)?;
        // Pin the source before the first pathname mutation. The descriptor is
        // carried by the returned claim handle, so even the first preflight
        // ceiling/error paths have an authority capability and can never rename
        // a substitute that arrived after this point.
        //
        // Pinning is also where honest contention first becomes visible: the
        // winner's rename removes this pathname, so a pre-open `NotFound` is the
        // same lost race the rename below reports and must stay ordinary
        // contention. Every other secure-open or descriptor-validation failure
        // stays fail-closed — the candidate is refused, never claimed.
        let file = match open_spool_file_no_follow_raw(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ReplayClaimOutcome::Contended);
            }
            Err(error) => {
                return Ok(ReplayClaimOutcome::Unclaimable(UnclaimableCandidate {
                    reason: format!(
                        "{PLUGIN_NAME}: failed to securely open spool file '{}': {error}",
                        path.display()
                    ),
                    opened: None,
                }));
            }
        };
        let identity = match pinned_claim_descriptor_identity(&file, path) {
            Ok(identity) => identity,
            Err(reason) => {
                // The open succeeded, so the refusal observed one exact inode.
                // Carrying the descriptor lets the caller demote that inode — and
                // only that inode — into the inert quarantine namespace.
                return Ok(ReplayClaimOutcome::Unclaimable(UnclaimableCandidate {
                    reason,
                    opened: Some(file),
                }));
            }
        };
        let mut artifact = PinnedClaimArtifact::from_pinned(file, identity);
        // Register the live lease before the rename so a concurrent prepare in
        // this process can never see the claim as orphaned.
        let guard = LiveSpoolPathGuard::new(claim_path.clone());
        match fs::rename(path, &claim_path) {
            Ok(()) => {
                artifact.refresh_identity(&claim_path)?;
                self.require_live_claim(&claim_path, &artifact)
                    .map_err(ClaimMutationError::into_message)?;
                // Reserve the capacity this claim's bytes will free if it ever
                // needs a dead-letter handoff. Taking it here — while the
                // pinned length is known and the namespace mutation lock is
                // held — is what makes the credit exclusive across managers and
                // processes. Failing to obtain it is ordinary contention and
                // never blocks the claim.
                let credit = self.try_reserve_source_credit(&claim_path, &artifact);
                Ok(ReplayClaimOutcome::Claimed(SpoolClaimHandle {
                    path: claim_path,
                    _live: guard,
                    artifact,
                    credit,
                }))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(ReplayClaimOutcome::Contended)
            }
            Err(error) => Err(format!(
                "{PLUGIN_NAME}: failed to claim spool file '{}' as in-flight '{}': {error}",
                path.display(),
                claim_path.display()
            )),
        }
    }

    /// Isolate a replay candidate that could not be pinned as an authoritative
    /// artifact, without letting it abort progress on unrelated later records.
    ///
    /// Quarantine is attempted only when the refusal itself opened the inode, so
    /// the demotion is exact-inode authorized. Anything else — a candidate whose
    /// secure open failed outright, or one whose pathname stopped naming the
    /// refused inode — is left exactly where it is, reported, and still counted
    /// in the owned inventory for operator reconciliation.
    fn isolate_unclaimable_candidate(&self, path: &Path, candidate: UnclaimableCandidate) {
        let UnclaimableCandidate { reason, opened } = candidate;
        self.metrics
            .record_failure(FailureReason::Serialize, reason.clone());
        let Some(file) = opened else {
            warn!(
                plugin = PLUGIN_NAME,
                error = %reason,
                path = %path.display(),
                generation = self.generation,
                "Chargeback sink left an unopenable spool replay candidate inert and will continue replay; it is still counted as owned and an operator must reconcile it"
            );
            return;
        };
        match quarantine_unclaimable_candidate(self, path, &file) {
            Ok(quarantine_path) => {
                warn!(
                    plugin = PLUGIN_NAME,
                    error = %reason,
                    path = %path.display(),
                    quarantine_path = %quarantine_path.display(),
                    generation = self.generation,
                    "Chargeback sink quarantined a spool replay candidate that could not be pinned as an authoritative artifact and will continue replay"
                );
            }
            Err(quarantine_error) => {
                warn!(
                    plugin = PLUGIN_NAME,
                    error = %reason,
                    quarantine_error = %quarantine_error,
                    path = %path.display(),
                    generation = self.generation,
                    "Chargeback sink left an unpinnable spool replay candidate inert because it could not be safely quarantined; replay will continue"
                );
            }
        }
    }

    /// Extend one live claim before starting the next bounded ClickHouse
    /// delivery attempt.
    ///
    /// A single spool file can contain multiple replay chunks. Renewing between
    /// chunks prevents the aggregate file-delivery time from outliving a lease
    /// that is intentionally derived from one bounded request/retry budget.
    ///
    /// The two-valued outcome is load-bearing: renewal renames the claim
    /// pathname, so losing the pinned claim here is an authorization loss and
    /// never an ordinary storage failure. See [`Self::renew_claim_locked_at`].
    fn renew_claim_locked(&self, claim: &mut SpoolClaimHandle) -> Result<(), ClaimMutationError> {
        let lease_delta = self.claim_lease_secs.min(i64::MAX as u64) as i64;
        let lease_deadline = unix_timestamp_seconds().saturating_add(lease_delta);
        self.renew_claim_locked_at(claim, lease_deadline)
    }

    /// Renew one live claim onto an explicit lease deadline.
    ///
    /// Split out from [`Self::renew_claim_locked`] so the rename half of the
    /// protocol is exercised deterministically instead of only when a chunk
    /// boundary happens to cross a wall-clock second.
    ///
    /// [`ClaimMutationError::Unauthorized`] means the claim pathname stopped
    /// resolving to the opened authoritative artifact. Collapsing that into a
    /// retryable failure would send the caller into the claim-release path,
    /// where the release is correctly refused but the diagnostic that says
    /// authorization was lost *at renewal* is replaced by the refusal's own.
    fn renew_claim_locked_at(
        &self,
        claim: &mut SpoolClaimHandle,
        lease_deadline: i64,
    ) -> Result<(), ClaimMutationError> {
        let durable =
            spool_claim_restore_path(claim.path()).map_err(ClaimMutationError::Retryable)?;
        let renewed = spool_claim_path(&durable, self.generation, lease_deadline)
            .map_err(ClaimMutationError::Retryable)?;
        if renewed == claim.path {
            return Ok(());
        }
        // Renewal renames the claim pathname, so it is a destructive step like
        // any other: prove the pathname still resolves to the pinned artifact
        // first, or a substitute planted mid-delivery would be renamed into a
        // fresh lease and inherit this handoff's authority. The rename keeps the
        // node the descriptor pin compares, so an honest renewal chain never
        // invalidates the claim identity.
        self.require_live_claim(claim.path(), claim.artifact())?;
        self.assert_managed_path(&renewed)
            .map_err(ClaimMutationError::Retryable)?;
        // Register the renewed name before the atomic rename so another
        // generation in this process cannot observe an unleased path.
        let renewed_live = LiveSpoolPathGuard::new(renewed.clone());
        fs::rename(claim.path(), &renewed).map_err(|error| {
            ClaimMutationError::Retryable(format!(
                "{PLUGIN_NAME}: failed to renew in-flight spool claim '{}' as '{}': {error}",
                claim.path().display(),
                renewed.display()
            ))
        })?;
        claim.path = renewed;
        let old_live = std::mem::replace(&mut claim._live, renewed_live);
        drop(old_live);
        Ok(())
    }

    /// Release a claim back to its durable replayable name after a retryable
    /// delivery failure. `Ok(None)` means the claim was already recovered.
    fn release_claim_locked(&self, claim: &Path) -> Result<Option<PathBuf>, String> {
        self.assert_managed_path(claim)?;
        self.restore_claim_path(claim)
    }

    /// Release a claim bound to the pinned authoritative artifact.
    ///
    /// Release renames the claim pathname back into the *replayable* namespace,
    /// which queues whatever it names for delivery on the next tick. A pathname
    /// that no longer resolves to the exact opened artifact must therefore never
    /// be released: doing so would promote a same-UID substitute — or a planted
    /// directory — into an authoritative replay source.
    fn release_claim_bound(
        &self,
        claim: &Path,
        artifact: &PinnedClaimArtifact,
    ) -> Result<Option<PathBuf>, ClaimMutationError> {
        self.require_live_claim(claim, artifact)?;
        self.release_claim_locked(claim)
            .map_err(ClaimMutationError::Retryable)
    }

    /// Release a claim whose replay was cancelled while it still owned the
    /// pinned descriptor (for example a retiring generation aborting its replay
    /// worker mid-delivery).
    ///
    /// Runs the same descriptor-bound release as a retryable delivery failure,
    /// under the namespace mutation lock, so the complete original returns to
    /// the replayable namespace with its stable event IDs. A refusal — the
    /// pathname no longer resolves to the pinned artifact, or the lock could not
    /// be taken — renames nothing and is reported; the claim then stays inert
    /// exactly as any other descriptor-free claim does.
    fn release_cancelled_claim(&self, claim: &SpoolClaimHandle) {
        let released = self.lock_spool_mutation().and_then(|_guard| {
            self.release_claim_bound(claim.path(), claim.artifact())
                .map_err(ClaimMutationError::into_message)
        });
        match released {
            Ok(Some(restored)) => {
                warn!(
                    plugin = PLUGIN_NAME,
                    path = %restored.display(),
                    generation = self.generation,
                    "Chargeback sink replay was cancelled mid-delivery; released its spool claim back to the replayable namespace"
                );
            }
            Ok(None) => {}
            Err(error) => {
                self.metrics
                    .record_failure(FailureReason::Serialize, error.clone());
                warn!(
                    plugin = PLUGIN_NAME,
                    error = %error,
                    path = %claim.path().display(),
                    generation = self.generation,
                    "Chargeback sink replay was cancelled mid-delivery and could not release its spool claim; it is left inert for operator reconciliation"
                );
            }
        }
    }

    /// Remove a claim whose rows were fully delivered.
    ///
    /// Takes the spool mutation lock (writer lock plus the namespace
    /// coordination lock) around classification + unlink + gauge update, so a
    /// concurrent `reconcile_cached_usage` cannot inventory the still-present
    /// claim and then publish absolute gauges that resurrect the deleted
    /// file/bytes, and so the identity proof cannot be separated from the unlink
    /// it authorizes. Bytes are accounted from the pinned artifact, not from a
    /// re-`lstat` of the pathname.
    fn remove_delivered_claim(
        &self,
        claim: &Path,
        artifact: &PinnedClaimArtifact,
    ) -> Result<(), ClaimMutationError> {
        let _guard = self
            .lock_spool_mutation()
            .map_err(ClaimMutationError::Retryable)?;
        match self
            .managed_claim_state(claim, artifact)
            .map_err(ClaimMutationError::Unauthorized)?
        {
            ManagedClaimState::LiveClaim => {}
            // Another actor may already have removed the claim. Nothing is left
            // to unlink or account, and no pathname is recreated here.
            ManagedClaimState::Missing => {
                warn!(
                    plugin = PLUGIN_NAME,
                    path = %claim.display(),
                    generation = self.generation,
                    "Chargeback sink delivered a spool claim that another owner had already recovered"
                );
                return Ok(());
            }
            ManagedClaimState::NotRegularFile | ManagedClaimState::ReplacedRegularFile => {
                return Err(ClaimMutationError::Unauthorized(format!(
                    "{PLUGIN_NAME}: refusing to remove replayed spool file '{}': the pathname no longer resolves to the authoritative claimed artifact",
                    claim.display()
                )));
            }
        }
        let accounted_len = artifact.pinned_len();
        fs::remove_file(claim).map_err(|error| {
            ClaimMutationError::Retryable(format!(
                "{PLUGIN_NAME}: failed to remove replayed spool file '{}': {error}",
                claim.display()
            ))
        })?;
        if let Some(len) = accounted_len {
            self.usage.account_sub(1, len);
        }
        invalidate_status_cache();
        Ok(())
    }

    /// Count records under this node/plugin subtree that no accepted generation
    /// owns: sibling namespaces left behind by a destination/schema/
    /// Ferrum-namespace change. A node-id or plugin-config-id
    /// change moves to a different parent subtree and requires explicit operator
    /// discovery. Unbound records are never replayed, deleted, or rerouted.
    fn scan_unbound_records(&self) {
        let _ = self.scan_unbound_records_with_entry_limit(MAX_SPOOL_TRAVERSAL_ENTRIES);
    }

    /// Scan sibling namespaces under one aggregate entry budget.
    ///
    /// Giving every sibling subtree a fresh [`MAX_SPOOL_TRAVERSAL_ENTRIES`]
    /// allowance would make a shared-volume maintenance tick unbounded in the
    /// number of owner namespaces. A truncated scan reports the observed lower
    /// bound and an explicit warning; it never replays or mutates an unvisited
    /// record.
    fn scan_unbound_records_with_entry_limit(&self, max_entries: usize) -> (u64, u64, bool) {
        let components = match spool_namespace_components(&self.owner) {
            Ok(components) => components,
            Err(_) => return (0, 0, false),
        };
        let root = self.namespace_root.as_path();
        let dir = self.cfg.dir.as_path();
        let (orphaned, namespaces, truncated) =
            count_unbound_spool_records(dir, &components, root, max_entries);
        let files = orphaned.saturating_add(self.count_foreign_tagged_records());
        self.metrics
            .spool_unbound_files
            .store(files, Ordering::Relaxed);
        self.metrics
            .spool_unbound_namespaces
            .store(namespaces, Ordering::Relaxed);
        if files > 0 || namespaces > 0 || truncated {
            self.warn_unbound_records(files, namespaces, truncated);
        }
        (files, namespaces, truncated)
    }

    fn warn_unbound_records(&self, files: u64, namespaces: u64, truncated: bool) {
        let now = unix_timestamp_seconds();
        let last = self.last_unbound_warn_at.load(Ordering::Relaxed);
        if now.saturating_sub(last) < SPOOL_WARN_INTERVAL_SECS
            || self
                .last_unbound_warn_at
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        warn!(
            plugin = PLUGIN_NAME,
            generation = self.generation,
            unbound_files = files,
            unbound_namespaces = namespaces,
            scan_truncated = truncated,
            spool_dir = %self.cfg.dir.display(),
            managed_namespace = %self.namespace_root.display(),
            "Chargeback sink found spool records that are not bound to this destination identity, or reached the bounded scan limit; reported counts are lower bounds when scan_truncated=true, records are never replayed or deleted, and an operator must reconcile them (rate-limited)"
        );
    }
}

/// A replay candidate this generation refused to pin as an authoritative
/// artifact.
///
/// `opened` is `Some` only when the secure open itself succeeded and the
/// *descriptor* validation refused it (wrong type, or an extra hard link). That
/// descriptor is the only thing that can authorize an exact-inode quarantine of
/// the pathname, so it is carried out of the claim protocol rather than dropped.
struct UnclaimableCandidate {
    reason: String,
    opened: Option<File>,
}

/// Result of one atomic replay-claim attempt.
enum ReplayClaimOutcome {
    /// The candidate is claimed and the handle carries its pinned descriptor.
    Claimed(SpoolClaimHandle),
    /// Another accepted generation or process won the atomic rename, or the
    /// candidate had already left the replayable pathname before this attempt
    /// could pin it. Ordinary contention, never an error.
    Contended,
    /// The candidate cannot be pinned as an authoritative artifact. It is never
    /// claimed, read, delivered, or promoted, and it must not abort the tick.
    Unclaimable(UnclaimableCandidate),
}

impl ReplayClaimOutcome {
    /// Collapse to the simple claimed/contended shape used by the test seams,
    /// where an unpinnable candidate is reported as an ordinary refusal instead
    /// of being isolated by the replay loop.
    fn into_claimed(self) -> Result<Option<SpoolClaimHandle>, String> {
        match self {
            Self::Claimed(claim) => Ok(Some(claim)),
            Self::Contended => Ok(None),
            Self::Unclaimable(candidate) => Err(candidate.reason),
        }
    }
}

/// One in-flight replay claim plus the live-path lease that protects it.
pub struct SpoolClaimHandle {
    path: PathBuf,
    _live: LiveSpoolPathGuard,
    artifact: PinnedClaimArtifact,
    /// The one namespace-wide dead-letter source credit, when this claim won
    /// it. `None` is ordinary contention: the claim replays normally and only
    /// its dead-letter handoff loses the transient excursion above
    /// `spool.max_bytes`. Dropping the handle releases the credit.
    credit: Option<SpoolSourceCreditReservation>,
}

impl SpoolClaimHandle {
    fn path(&self) -> &Path {
        &self.path
    }

    fn artifact(&self) -> &PinnedClaimArtifact {
        &self.artifact
    }

    /// Authority plus capacity for this claim's dead-letter handoff.
    fn handoff_authority(&self) -> DeadLetterHandoffAuthority<'_> {
        DeadLetterHandoffAuthority {
            artifact: &self.artifact,
            reservation: self.credit.as_ref(),
        }
    }

    #[doc(hidden)]
    pub fn claim_path_for_tests(&self) -> &Path {
        &self.path
    }

    /// Whether this claim holds the namespace-wide dead-letter source credit.
    ///
    /// External tests use this to prove exclusivity directly: across N managers
    /// and N claims of one namespace, exactly one claim can hold it.
    #[doc(hidden)]
    pub fn holds_source_credit_for_tests(&self) -> bool {
        self.credit.is_some()
    }

    /// Reserved byte count of the held credit, or `0` when this claim holds
    /// none.
    #[doc(hidden)]
    pub fn source_credit_bytes_for_tests(&self) -> u64 {
        match self.credit.as_ref() {
            Some(reservation) => reservation.reserved_bytes,
            None => 0,
        }
    }
}

/// Default owner identity used by the simple test constructor.
fn default_test_spool_owner_spec(node_id: &str) -> SpoolOwnerSpec<'_> {
    SpoolOwnerSpec {
        node_id,
        plugin_config_id: "test-plugin",
        ferrum_namespace: "ferrum",
        destination_endpoint: "http://127.0.0.1:8123",
        database: "ferrum",
        table: "charges_raw",
    }
}

/// Operator-facing message for a spool probe that failed for a reason other
/// than the name having vanished (callers handle `NotFound` before this).
fn spool_probe_failure(what: &str, path: &Path, error: &std::io::Error) -> String {
    format!(
        "{PLUGIN_NAME}: failed to {what} '{}': {error}",
        path.display()
    )
}

/// Whether an enumerated temp/claim is old enough to be reclaimed.
///
/// A name that has already vanished reports `false`, not an error: the walk that
/// listed it and this stat are separate syscalls, so a peer writer sharing the
/// namespace can finalize or roll the name back in between. There is nothing
/// left to reclaim and nothing to report as stranded, and returning an error
/// would let that ordinary peer step fail the whole reconcile pass. Every other
/// stat failure still refuses, which keeps the "unreadable temp is protected"
/// rule intact for a live peer write.
fn spool_temp_is_stale(path: &Path, now: SystemTime, age_secs: u64) -> Result<bool, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(spool_probe_failure("stat spool temp", path, &error)),
    };
    if meta.file_type().is_symlink() {
        return Ok(false);
    }
    if age_secs == 0 {
        return Ok(true);
    }
    let modified = meta.modified().map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to read mtime for spool temp '{}': {error}",
            path.display()
        )
    })?;
    let elapsed = now.duration_since(modified).unwrap_or_default();
    Ok(elapsed >= Duration::from_secs(age_secs))
}

/// Parsed generation-owned atomic-write temp marker. The generation segment
/// must parse as a `u64` for the name to be recognized, but ownership is
/// decided by the process tag alone, so the value is not retained.
struct SpoolWriteTemp<'a> {
    process_tag: &'a str,
}

/// `<data-name>.write-<process_tag>-<generation>.tmp`
fn spool_write_temp_path(final_path: &Path, generation: u64) -> Result<PathBuf, String> {
    let name = final_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{PLUGIN_NAME}: invalid spool file path"))?;
    Ok(final_path.with_file_name(format!(
        "{name}{SPOOL_WRITE_MARKER}{}-{generation}{SPOOL_TMP_SUFFIX}",
        spool_process_tag()
    )))
}

fn parse_spool_write_temp(name: &str) -> Option<SpoolWriteTemp<'_>> {
    let marker = name.strip_suffix(SPOOL_TMP_SUFFIX)?;
    let (_, attribution) = marker.rsplit_once(SPOOL_WRITE_MARKER)?;
    let (process_tag, generation) = attribution.rsplit_once('-')?;
    if process_tag.is_empty() || generation.parse::<u64>().is_err() {
        return None;
    }
    Some(SpoolWriteTemp { process_tag })
}

/// Parsed in-flight replay claim marker. The generation segment must parse as
/// a `u64` for the name to be recognized; it is not retained.
struct SpoolClaim<'a> {
    process_tag: &'a str,
    lease_deadline_unix: i64,
}

/// `<data-name>.claim-<process_tag>-<generation>-<lease_deadline_unix>.inflight`
fn spool_claim_path(
    path: &Path,
    generation: u64,
    lease_deadline_unix: i64,
) -> Result<PathBuf, String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{PLUGIN_NAME}: invalid spool file path"))?;
    Ok(path.with_file_name(format!(
        "{name}{SPOOL_CLAIM_MARKER}{}-{generation}-{lease_deadline_unix}{SPOOL_INFLIGHT_SUFFIX}",
        spool_process_tag()
    )))
}

fn parse_spool_claim(name: &str) -> Option<SpoolClaim<'_>> {
    let marker = name.strip_suffix(SPOOL_INFLIGHT_SUFFIX)?;
    let (_, attribution) = marker.rsplit_once(SPOOL_CLAIM_MARKER)?;
    let mut parts = attribution.split('-');
    let process_tag = parts.next()?;
    if parts.next()?.parse::<u64>().is_err() {
        return None;
    }
    let lease_deadline_unix = parts.next()?.parse().ok()?;
    if process_tag.is_empty() || parts.next().is_some() {
        return None;
    }
    Some(SpoolClaim {
        process_tag,
        lease_deadline_unix,
    })
}

/// Strip a claim marker back to the durable replayable name.
fn spool_claim_restore_path(claim: &Path) -> Result<PathBuf, String> {
    let name = claim
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{PLUGIN_NAME}: invalid spool file path"))?;
    let base = spool_claim_base_name(name).ok_or_else(|| {
        format!(
            "{PLUGIN_NAME}: in-flight spool path '{}' is missing a claim marker",
            claim.display()
        )
    })?;
    Ok(claim.with_file_name(base))
}

fn spool_claim_base_name(name: &str) -> Option<&str> {
    let marker = name.strip_suffix(SPOOL_INFLIGHT_SUFFIX)?;
    let (base, _) = marker.rsplit_once(SPOOL_CLAIM_MARKER)?;
    Some(base)
}

/// Managed base name of any derived artifact (claim or temp).
fn spool_artifact_base_name(name: &str) -> &str {
    if let Some(base) = spool_claim_base_name(name) {
        return base;
    }
    if let Some(marker) = name.strip_suffix(SPOOL_TMP_SUFFIX)
        && let Some((base, _)) = marker.rsplit_once(SPOOL_WRITE_MARKER)
    {
        return base;
    }
    name
}

/// Owner tag embedded in `<ULID>.<owner_tag>.ndjson[.zst]`, including derived
/// claim, temp, corrupt, and dead-letter artifacts of that name.
fn spool_file_owner_tag(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    spool_owner_tag_of_name(spool_artifact_base_name(name))
}

fn spool_owner_tag_of_name(name: &str) -> Option<&str> {
    // Peel retained-artifact suffixes outermost-first so a dead-letter temp
    // (`....ndjson.rejected.meta.tmp`) still resolves back to its data name.
    let mut rest = name;
    for suffix in [".tmp", ".rejected.meta", ".rejected.ndjson", ".corrupt"] {
        rest = rest.strip_suffix(suffix).unwrap_or(rest);
    }
    let stem = rest
        .strip_suffix(".ndjson.zst")
        .or_else(|| rest.strip_suffix(".ndjson"))?;
    let (_, tag) = stem.rsplit_once('.')?;
    if tag.len() == SPOOL_OWNER_TAG_LEN && tag.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(tag)
    } else {
        None
    }
}

/// Count spool records under this node/plugin subtree that no accepted
/// generation owns: sibling owner namespaces left behind when the ClickHouse
/// destination, database, table, or Ferrum namespace changed. A
/// plugin-config-id or node-id change moves to another parent subtree and is
/// intentionally not attributed to this live instance. Discoverable records are
/// reported, never replayed and never deleted, so an operator decides whether
/// they still belong to the new destination.
fn count_unbound_spool_records(
    spool_dir: &Path,
    components: &SpoolNamespaceComponents,
    namespace_root: &Path,
    max_entries: usize,
) -> (u64, u64, bool) {
    let plugin_dir = spool_dir.join(&components.node).join(&components.plugin);
    let mut files = 0u64;
    let mut namespaces = 0u64;
    let mut remaining = max_entries;
    let mut truncated = false;

    // Sibling owner namespaces under this node/plugin: what a destination,
    // database, table, ledger, or plugin-id change leaves behind.
    for owner_dir in child_dirs_bounded(
        &plugin_dir,
        |name| name.starts_with('o'),
        &mut remaining,
        &mut truncated,
    ) {
        if owner_dir == namespace_root {
            continue;
        }
        let (records, complete) = count_records_in_bounded(&owner_dir, &mut remaining);
        if records > 0 {
            namespaces = namespaces.saturating_add(1);
            files = files.saturating_add(records);
        }
        if !complete {
            truncated = true;
            break;
        }
    }
    (files, namespaces, truncated)
}

/// Non-symlink child directories of `dir` whose name passes `accept`, charged
/// against the caller's aggregate traversal budget.
fn child_dirs_bounded(
    dir: &Path,
    accept: impl Fn(&str) -> bool,
    remaining: &mut usize,
    truncated: &mut bool,
) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        if *remaining == 0 {
            *truncated = true;
            break;
        }
        *remaining = (*remaining).saturating_sub(1);
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if accept(name) {
            dirs.push(path);
        }
    }
    dirs
}

/// Count records while consuming the same global budget used to discover
/// sibling roots. `complete=false` stops the aggregate scan immediately.
fn count_records_in_bounded(dir: &Path, remaining: &mut usize) -> (u64, bool) {
    if *remaining == 0 {
        return (0, false);
    }
    let mut records = Vec::new();
    let mut walk = match SpoolWalk::new_inner(dir, SpoolFileClass::AnyRecord, None, *remaining) {
        Ok(walk) => walk,
        Err(_) => return (0, false),
    };
    let complete = walk.run(dir, &mut records).is_ok();
    *remaining = (*remaining).saturating_sub(walk.entry_count);
    (records.len() as u64, complete)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpoolFileClass {
    /// Active data, crash-left temps, corrupt quarantine, dead-letter payload
    /// and metadata files, and in-flight replay claims — quota/status.
    Owned,
    /// Durable replay candidates (`*.ndjson` / `*.ndjson.zst`).
    Replayable,
    /// Interrupted atomic-write temps.
    Temp,
    /// Atomically claimed replay files.
    Inflight,
    /// Any durable record shape, whether or not it carries an owner tag; used
    /// only by the unbound/legacy reconciliation scan.
    AnyRecord,
}

/// Bounded, symlink-free, cycle-free walk of one managed subtree.
///
/// The walk tolerates an enumerated name vanishing before its `lstat` probe: a
/// peer writer sharing the namespace may finalize, restore, or roll back a
/// `*.write-<tag>-<gen>.tmp` or `*.claim-*.inflight` between the two syscalls,
/// and that ordinary step must not fail an unrelated writer's inventory. It is
/// still fail-closed for every other probe error, for symlinks, and for
/// directories that escape the canonical root.
struct SpoolWalk<'a> {
    root: &'a Path,
    class: SpoolFileClass,
    entry_count: usize,
    max_entries: usize,
    visited: HashSet<DirIdentity>,
    canonical_root: Option<PathBuf>,
    /// Snapshotted once per walk rather than per entry: the slot is a global
    /// mutex and this walk runs under the namespace lock over a bounded but
    /// large entry budget.
    entry_probe_hook: Option<SpoolWalkHookForTests>,
}

impl<'a> SpoolWalk<'a> {
    fn new_with_expected_root(
        root: &'a Path,
        class: SpoolFileClass,
        expected_root: &Path,
        max_entries: usize,
    ) -> Result<Self, String> {
        Self::new_inner(root, class, Some(expected_root), max_entries)
    }

    fn new_inner(
        root: &'a Path,
        class: SpoolFileClass,
        expected_root: Option<&Path>,
        max_entries: usize,
    ) -> Result<Self, String> {
        let canonical_root = match fs::symlink_metadata(root) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "{PLUGIN_NAME}: refusing to walk symlinked spool root '{}'",
                    root.display()
                ));
            }
            Ok(_) => Some(fs::canonicalize(root).map_err(|error| {
                format!(
                    "{PLUGIN_NAME}: failed to canonicalize spool walk root '{}': {error}",
                    root.display()
                )
            })?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(format!(
                    "{PLUGIN_NAME}: failed to lstat spool walk root '{}': {error}",
                    root.display()
                ));
            }
        };
        if let (Some(expected), Some(actual)) = (expected_root, canonical_root.as_deref())
            && actual != expected
        {
            return Err(format!(
                "{PLUGIN_NAME}: spool walk root '{}' changed canonical target from '{}' to '{}'",
                root.display(),
                expected.display(),
                actual.display()
            ));
        }
        Ok(Self {
            root,
            class,
            entry_count: 0,
            max_entries,
            visited: HashSet::new(),
            canonical_root,
            entry_probe_hook: snapshot_spool_walk_hook_for_tests(),
        })
    }

    fn run(&mut self, dir: &Path, files: &mut Vec<PathBuf>) -> Result<(), String> {
        self.walk(dir, files, 0)
    }

    fn walk(&mut self, dir: &Path, files: &mut Vec<PathBuf>, depth: u32) -> Result<(), String> {
        if depth > MAX_SPOOL_TRAVERSAL_DEPTH {
            return Err(format!(
                "{PLUGIN_NAME}: spool traversal exceeded max depth ({MAX_SPOOL_TRAVERSAL_DEPTH}) under '{}'",
                self.root.display()
            ));
        }
        ensure_path_within_root(self.root, dir)?;
        reject_symlinked_spool_path(dir)?;
        if let Some(canonical_root) = self.canonical_root.as_deref() {
            directory_is_within_canonical_root(canonical_root, dir)?;
        }
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(format!(
                    "{PLUGIN_NAME}: failed to read spool directory '{}': {error}",
                    dir.display()
                ));
            }
        };
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!(
                    "{PLUGIN_NAME}: failed to read spool directory entry '{}': {error}",
                    dir.display()
                )
            })?;
            if self.entry_count >= self.max_entries {
                return Err(format!(
                    "{PLUGIN_NAME}: spool traversal exceeded max entry count ({}) under '{}'",
                    self.max_entries,
                    self.root.display()
                ));
            }
            self.entry_count = self.entry_count.saturating_add(1);
            let path = entry.path();
            ensure_path_within_root(self.root, &path)?;
            if let Some(hook) = self.entry_probe_hook.as_deref() {
                hook(SpoolWalkHookPoint::BeforeEntryProbe, &path);
            }
            // Never follow symlinks for scan, replay, eviction, quarantine, or
            // temp cleanup: the entry must be the real node we enumerated.
            //
            // `read_dir` enumeration and this probe are two separate syscalls,
            // so a peer writer sharing the namespace (another `SpoolManager`
            // generation in this process, or another process on the volume) can
            // finalize, restore, or roll back the name in between. `NotFound`
            // here is unambiguously "the name is gone": `symlink_metadata` is an
            // `lstat`, which does not follow the final component, so a dangling
            // symlink still reports `Ok` with `is_symlink()` set and can never
            // be laundered into a skip. A vanished entry needs no scan, replay,
            // eviction, quarantine, or temp cleanup, so skipping it is the
            // correct outcome for every caller of this walk — and failing the
            // whole walk instead would let a peer's ordinary temp rollback abort
            // an unrelated writer's quota admission.
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    debug!(
                        plugin = PLUGIN_NAME,
                        path = %path.display(),
                        "Chargeback sink skipped a spool entry that vanished between enumeration and probe"
                    );
                    continue;
                }
                Err(error) => return Err(spool_probe_failure("lstat spool path", &path, &error)),
            };
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                warn!(
                    plugin = PLUGIN_NAME,
                    path = %path.display(),
                    "Chargeback sink ignored a symlink under the managed spool namespace"
                );
                continue;
            }
            if file_type.is_dir() {
                if let Some(identity) = dir_identity(&meta)
                    && !self.visited.insert(identity)
                {
                    warn!(
                        plugin = PLUGIN_NAME,
                        path = %path.display(),
                        "Chargeback sink skipped a spool directory cycle"
                    );
                    continue;
                }
                self.walk(&path, files, depth + 1)?;
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            if path.file_name().and_then(|name| name.to_str()) == Some(SPOOL_META_FILENAME) {
                continue;
            }
            if spool_file_matches(&path, self.class) {
                files.push(path);
            }
        }
        Ok(())
    }
}

fn quarantine_spool_file(
    spool: &SpoolManager,
    path: &Path,
    artifact: &PinnedClaimArtifact,
) -> Result<PathBuf, String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{PLUGIN_NAME}: invalid spool file path"))?;
    // Quarantine under the durable data name so the owner tag survives.
    let base = spool_artifact_base_name(name);
    let quarantine_path = path.with_file_name(format!("{base}.corrupt"));
    // Quarantine is still destructive to the pathname it renames. Bind it to
    // the descriptor this replay pinned before the initial claim rename; a
    // substituted or unproven artifact is left untouched for operator recovery.
    let _guard = spool.lock_spool_mutation()?;
    spool
        .require_live_claim(path, artifact)
        .map_err(ClaimMutationError::into_message)?;
    spool.assert_managed_path(&quarantine_path)?;
    fs::rename(path, &quarantine_path).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to quarantine corrupt spool file '{}' to '{}': {error}",
            path.display(),
            quarantine_path.display()
        )
    })?;
    Ok(quarantine_path)
}

/// Demote one refused replay candidate into the inert `.corrupt` namespace,
/// bound to the exact inode the refusal opened.
///
/// [`SpoolManager::require_live_claim`] cannot authorize this step: its proof
/// deliberately refuses `nlink != 1`, which is one of the very refusals being
/// isolated here. The demotion is still exact-inode bound — the pathname must
/// still name the descriptor this refusal opened — and its destination is never
/// delivered, restored, or replayed. An existing quarantine sibling is never
/// clobbered, and nothing outside the managed namespace is touched.
fn quarantine_unclaimable_candidate(
    spool: &SpoolManager,
    path: &Path,
    file: &File,
) -> Result<PathBuf, String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{PLUGIN_NAME}: invalid spool file path"))?;
    let base = spool_artifact_base_name(name);
    let quarantine_path = path.with_file_name(format!("{base}.corrupt"));
    let _guard = spool.lock_spool_mutation()?;
    spool.assert_managed_path(path)?;
    spool.assert_managed_path(&quarantine_path)?;
    let descriptor_metadata = file.metadata().map_err(|error| {
        format!("{PLUGIN_NAME}: failed to stat a refused spool replay candidate: {error}")
    })?;
    let path_metadata = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to lstat refused spool replay candidate '{}': {error}",
            path.display()
        )
    })?;
    if !descriptor_metadata.file_type().is_file()
        || !path_metadata.file_type().is_file()
        || !SpoolFileIdentity::from_metadata(&descriptor_metadata)
            .same_file_node(&SpoolFileIdentity::from_metadata(&path_metadata))
    {
        return Err(format!(
            "{PLUGIN_NAME}: refusing to quarantine '{}': the pathname no longer names the refused artifact",
            path.display()
        ));
    }
    if fs::symlink_metadata(&quarantine_path).is_ok() {
        return Err(format!(
            "{PLUGIN_NAME}: refusing to quarantine '{}': '{}' already exists",
            path.display(),
            quarantine_path.display()
        ));
    }
    fs::rename(path, &quarantine_path).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to quarantine refused spool replay candidate '{}' to '{}': {error}",
            path.display(),
            quarantine_path.display()
        )
    })?;
    invalidate_status_cache();
    Ok(quarantine_path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeadLetterReason {
    PermanentHttp,
    PayloadTooLarge,
}

impl DeadLetterReason {
    fn as_str(self) -> &'static str {
        match self {
            DeadLetterReason::PermanentHttp => "permanent_http",
            DeadLetterReason::PayloadTooLarge => "payload_too_large",
        }
    }
}

/// One aggregated safe outcome within a payload-free dead-letter metadata record.
#[derive(Debug, Clone, Serialize)]
struct DeadLetterOutcomeMeta {
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
    row_count: usize,
}

const _: () = assert!(
    std::mem::size_of::<[usize; DEAD_LETTER_STATUS_SPAN]>()
        + ((DEAD_LETTER_STATUS_SPAN + 2) * std::mem::size_of::<DeadLetterOutcomeMeta>())
        + (SPOOL_REPLAY_BATCH_MAX_ROWS * std::mem::size_of::<usize>())
        <= SPOOL_DEAD_LETTER_STATE_BYTES
);

/// Safe dead-letter metadata only: no response bodies, credentials, or charge fields.
#[derive(Debug, Clone, Serialize)]
struct DeadLetterMeta<'a> {
    rejected_rows: usize,
    outcomes: &'a [DeadLetterOutcomeMeta],
    quarantined_at_unix: i64,
    payload_file: String,
    payload_bytes: u64,
    payload_sha256: String,
}

struct PublishedDeadLetterPayload {
    path: PathBuf,
    byte_len: u64,
    sha256: String,
    file: File,
    identity: SpoolFileIdentity,
}

impl PublishedDeadLetterPayload {
    /// Revalidate the durable payload immediately before the authoritative
    /// replay claim is removed. Keeping the renamed descriptor pinned makes
    /// this check about the file we actually wrote, not merely whatever a
    /// same-UID actor has arranged for the published pathname to name.
    fn revalidate(&mut self, spool: &SpoolManager) -> Result<(), String> {
        spool.assert_managed_path(&self.path)?;
        self.identity = verify_dead_letter_payload(
            &mut self.file,
            &self.path,
            self.byte_len,
            &self.sha256,
            DeadLetterIdentityExpectation::Exact(self.identity),
        )?;
        Ok(())
    }
}

/// Incremental private writer for the exact rejected JSONEachRow payloads.
///
/// The claimed source remains authoritative while this temp is populated and
/// while it is fsynced/renamed. Only after the payload and safe metadata are
/// both durable does finalization remove the source claim.
struct DeadLetterPayloadWriter {
    source_path: PathBuf,
    temp_path: PathBuf,
    final_path: PathBuf,
    file: Option<File>,
    rows: usize,
    byte_len: u64,
    hasher: crate::fips::approved::Sha256,
    _live: Option<LiveSpoolPathGuard>,
}

impl DeadLetterPayloadWriter {
    /// The two-valued outcome is load-bearing for the caller:
    /// [`ClaimMutationError::Unauthorized`] means the claim pathname stopped
    /// resolving to the opened authoritative artifact, which is not a transient
    /// storage failure and must never be answered with a claim release.
    fn open(
        spool: &SpoolManager,
        source_path: &Path,
        authority: DeadLetterHandoffAuthority<'_>,
    ) -> Result<Self, ClaimMutationError> {
        let (temp_path, final_path) =
            dead_letter_payload_paths(spool, source_path).map_err(ClaimMutationError::Retryable)?;
        let (_, prior_meta_path) =
            dead_letter_meta_paths(source_path).map_err(ClaimMutationError::Retryable)?;
        let _guard = spool
            .lock_spool_mutation()
            .map_err(ClaimMutationError::Retryable)?;
        // Opening begins a publication transaction whose later rename may
        // replace a completed sibling, and whose temp already consumes owned
        // quota. Require the exact pinned claim up front; a missing, wrong-type,
        // or substituted pathname authorizes no part of that transaction, so no
        // temp is created, no quota candidate is evicted for it, and no sibling
        // is touched.
        spool.require_live_claim(source_path, authority.artifact)?;
        spool
            .assert_managed_path(&temp_path)
            .map_err(ClaimMutationError::Retryable)?;
        spool
            .assert_managed_path(&final_path)
            .map_err(ClaimMutationError::Retryable)?;
        spool
            .assert_managed_path(&prior_meta_path)
            .map_err(ClaimMutationError::Retryable)?;
        // The source claim remains authoritative until payload + metadata are
        // durable and the claim is removed. A previous attempt may therefore
        // have published either sibling before failing. Remove those partial
        // handoff artifacts under the namespace lock before rebuilding so
        // recovery never needs quota for two complete rejected payloads and
        // never evicts unrelated active spool data merely to duplicate one.
        // Only the exact pinned claim reaches this cleanup.
        let prior_siblings = [(&prior_meta_path, "metadata"), (&final_path, "payload")];
        for (path, kind) in prior_siblings {
            let removed_len = spool_regular_file_len(path);
            match fs::remove_file(path) {
                Ok(()) => {
                    if let Some(len) = removed_len {
                        spool.usage.account_sub(1, len);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(ClaimMutationError::Retryable(format!(
                        "{PLUGIN_NAME}: failed to remove prior partial dead-letter {kind} '{}': {error}",
                        path.display()
                    )));
                }
            }
        }
        let live = LiveSpoolPathGuard::new(temp_path.clone());
        #[cfg(unix)]
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&temp_path);
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&temp_path);
        let file = file.map_err(|error| {
            ClaimMutationError::Retryable(format!(
                "{PLUGIN_NAME}: failed to create dead-letter payload temp '{}': {error}",
                temp_path.display()
            ))
        })?;
        Ok(Self {
            source_path: source_path.to_path_buf(),
            temp_path,
            final_path,
            file: Some(file),
            rows: 0,
            byte_len: 0,
            hasher: crate::fips::approved::Sha256::new(),
            _live: Some(live),
        })
    }

    /// Same two-valued contract as [`Self::open`]: a claim substituted between
    /// delivery chunks is [`ClaimMutationError::Unauthorized`], never a
    /// retryable storage failure.
    fn append_batch(
        &mut self,
        spool: &SpoolManager,
        authority: DeadLetterHandoffAuthority<'_>,
        batch: &StreamingReplayBatch,
        row_indices: &[usize],
    ) -> Result<(), ClaimMutationError> {
        let incoming_bytes = dead_letter_append_byte_bound(self.rows, batch, row_indices)
            .map_err(ClaimMutationError::Retryable)?;
        let _guard = spool
            .lock_spool_mutation()
            .map_err(ClaimMutationError::Retryable)?;
        // Admission may evict other replayable files, and the append mutates
        // this handoff's temp. Revalidate the exact claim before either action;
        // a substitution between delivery chunks authorizes neither.
        spool.require_live_claim(&self.source_path, authority.artifact)?;
        spool
            .assert_managed_path(&self.temp_path)
            .map_err(ClaimMutationError::Retryable)?;
        spool
            .assert_managed_path(&self.final_path)
            .map_err(ClaimMutationError::Retryable)?;
        // The live temp and authoritative source already appear in the owned
        // inventory. Admit each bounded replay-batch append before writing it so
        // a compressed source cannot temporarily expand an uncompressed
        // rejected payload past the documented hard on-disk quota. Batching the
        // admission also prevents an all-poison artifact from causing one full
        // spool walk per hostile row.
        //
        // The source is still authoritative and still counted, but it is exactly
        // what this handoff will remove. Spend the namespace-wide reservation
        // for those bytes so an oversized source is not starved by its own
        // inventory footprint; a handoff that does not hold the reservation
        // admits against the plain ceiling and fails closed.
        let credit = spool.source_credit_bytes(&self.source_path, authority);
        spool
            .evict_until_can_admit_with_credit(incoming_bytes, credit)
            .map_err(ClaimMutationError::Retryable)?;
        self.write_rows(batch, row_indices)
            .map_err(ClaimMutationError::Retryable)
    }

    /// Append the admitted rows to this handoff's temp. Only reached once the
    /// exact pinned claim has been re-proved under the namespace mutation lock.
    fn write_rows(
        &mut self,
        batch: &StreamingReplayBatch,
        row_indices: &[usize],
    ) -> Result<(), String> {
        let file = self.file.as_mut().ok_or_else(|| {
            format!("{PLUGIN_NAME}: dead-letter payload writer is already closed")
        })?;
        for row_index in row_indices.iter().copied() {
            let row = batch.row(row_index)?;
            if self.rows != 0 {
                file.write_all(b"\n").map_err(|error| {
                    format!("{PLUGIN_NAME}: failed to write dead-letter row separator: {error}")
                })?;
                self.hasher.update(b"\n");
                self.byte_len = self.byte_len.checked_add(1).ok_or_else(|| {
                    format!("{PLUGIN_NAME}: dead-letter payload byte count overflowed")
                })?;
            }
            file.write_all(row).map_err(|error| {
                format!("{PLUGIN_NAME}: failed to write dead-letter row payload: {error}")
            })?;
            self.hasher.update(row);
            self.byte_len = self.byte_len.checked_add(row.len() as u64).ok_or_else(|| {
                format!("{PLUGIN_NAME}: dead-letter payload byte count overflowed")
            })?;
            self.rows = self.rows.checked_add(1).ok_or_else(|| {
                format!("{PLUGIN_NAME}: dead-letter payload row count overflowed")
            })?;
        }
        Ok(())
    }

    /// Same two-valued contract as [`Self::open`] and [`Self::append_batch`]:
    /// losing the pinned claim between the last append and this replacing rename
    /// is [`ClaimMutationError::Unauthorized`], never a retryable storage
    /// failure. Collapsing it would send the caller into the claim-release path,
    /// where the release is correctly refused but this stage's diagnostic is
    /// replaced by the refusal's own.
    fn publish(
        mut self,
        spool: &SpoolManager,
        authority: DeadLetterHandoffAuthority<'_>,
    ) -> Result<PublishedDeadLetterPayload, ClaimMutationError> {
        if self.rows == 0 {
            return Err(ClaimMutationError::Retryable(format!(
                "{PLUGIN_NAME}: refusing to publish an empty dead-letter payload"
            )));
        }
        let expected_sha256 = hex::encode(self.hasher.clone().finalize());
        let synced_identity = {
            let file = self.file.as_mut().ok_or_else(|| {
                ClaimMutationError::Retryable(format!(
                    "{PLUGIN_NAME}: dead-letter payload writer is already closed"
                ))
            })?;
            (spool.fs_ops.sync_file)(file, &self.temp_path)
                .map_err(ClaimMutationError::Retryable)?;
            dead_letter_payload_identity(file, &self.temp_path, self.byte_len)
                .map_err(ClaimMutationError::Retryable)?
        };

        let _guard = spool
            .lock_spool_mutation()
            .map_err(ClaimMutationError::Retryable)?;
        // The final rename can replace an existing payload and is destructive
        // even when no explicit cleanup runs. Bind the entire publish to the
        // exact pinned claim, under the namespace lock.
        spool
            .assert_managed_path(&self.source_path)
            .map_err(ClaimMutationError::Retryable)?;
        spool
            .assert_managed_path(&self.temp_path)
            .map_err(ClaimMutationError::Retryable)?;
        spool
            .assert_managed_path(&self.final_path)
            .map_err(ClaimMutationError::Retryable)?;
        spool.require_live_claim(&self.source_path, authority.artifact)?;
        self.publish_authorized(spool, authority, &expected_sha256, synced_identity)
            .map_err(ClaimMutationError::Retryable)
    }

    /// Complete publication once the exact pinned claim has been proved under
    /// the namespace mutation lock held by [`Self::publish`].
    ///
    /// Everything that can fail from here on is an ordinary storage, identity,
    /// or quota failure taken while the claim is still live, so every one of
    /// them is retryable and the caller may release the claim.
    fn publish_authorized(
        &mut self,
        spool: &SpoolManager,
        authority: DeadLetterHandoffAuthority<'_>,
        expected_sha256: &str,
        synced_identity: SpoolFileIdentity,
    ) -> Result<PublishedDeadLetterPayload, String> {
        // Before mutating any prior partial handoff, prove the live temp path
        // still names the descriptor whose completed metadata we captured at
        // fsync. This is a cheap fail-closed boundary; the exact streamed hash
        // is checked after rename and again before source removal.
        {
            let file = self.file.as_mut().ok_or_else(|| {
                format!("{PLUGIN_NAME}: dead-letter payload writer is already closed")
            })?;
            dead_letter_payload_identity_matching(
                file,
                &self.temp_path,
                self.byte_len,
                DeadLetterIdentityExpectation::Exact(synced_identity),
            )?;
        }
        // A prior attempt may have published the payload before metadata or
        // source removal failed. The still-present source is authoritative, so
        // discard that replaceable sibling before quota admission; otherwise
        // large recovery payloads would require space for two identical finals
        // and could become permanently unrecoverable. Revalidated here, under
        // the namespace lock, against the descriptor this handoff has held open
        // since the claim was validated: a missing, non-file, or substituted
        // claim must not authorize that unlink (completed handoff, hostile
        // directory plant, planted regular file).
        let replaced_payload_len = spool_regular_file_len(&self.final_path);
        match fs::remove_file(&self.final_path) {
            Ok(()) => {
                if let Some(len) = replaced_payload_len {
                    spool.usage.account_sub(1, len);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "{PLUGIN_NAME}: failed to replace prior dead-letter payload '{}': {error}",
                    self.final_path.display()
                ));
            }
        }
        // The temp and still-authoritative source are both present in the
        // inventory. Enforce the hard on-disk ceiling before publishing; if
        // protected files leave no room, the temp is dropped and the source is
        // restored for a later/operator-assisted attempt. The source has not
        // been removed yet, so this handoff's reservation for its bytes is still
        // outstanding and is spent here too.
        let credit = spool.source_credit_bytes(&self.source_path, authority);
        spool.evict_until_can_admit_with_credit(0, credit)?;
        let pre_rename_identity = {
            let file = self.file.as_mut().ok_or_else(|| {
                format!("{PLUGIN_NAME}: dead-letter payload writer is already closed")
            })?;
            dead_letter_payload_identity_matching(
                file,
                &self.temp_path,
                self.byte_len,
                DeadLetterIdentityExpectation::Exact(synced_identity),
            )?
        };
        (spool.fs_ops.rename)(&self.temp_path, &self.final_path)?;
        (spool.fs_ops.after_rename)(&self.final_path);
        // Rename while the original descriptor remains open, then prove the
        // published name resolves to that same node and still contains exactly
        // the bytes hashed from the rejected rows. Rename may legitimately
        // update inode metadata, so this first final-path check pins node
        // identity and returns the new complete metadata snapshot.
        let published_identity = {
            let file = self.file.as_mut().ok_or_else(|| {
                format!("{PLUGIN_NAME}: dead-letter payload writer is already closed")
            })?;
            match verify_dead_letter_payload(
                file,
                &self.final_path,
                self.byte_len,
                expected_sha256,
                DeadLetterIdentityExpectation::SameNode(pre_rename_identity),
            ) {
                Ok(identity) => identity,
                Err(error) => {
                    remove_dead_letter_path_if_descriptor_matches(&self.final_path, file);
                    return Err(error);
                }
            }
        };
        #[cfg(unix)]
        {
            let parent = self.final_path.parent().ok_or_else(|| {
                format!("{PLUGIN_NAME}: dead-letter payload has no parent directory")
            })?;
            let dir = match (spool.fs_ops.open_dir)(parent) {
                Ok(dir) => dir,
                Err(error) => {
                    if let Some(file) = self.file.as_ref() {
                        remove_dead_letter_path_if_descriptor_matches(&self.final_path, file);
                    }
                    return Err(error);
                }
            };
            if let Err(error) = (spool.fs_ops.sync_dir)(&dir, parent) {
                if let Some(file) = self.file.as_ref() {
                    remove_dead_letter_path_if_descriptor_matches(&self.final_path, file);
                }
                return Err(error);
            }
        }
        self._live.take();
        // The published payload is an owned spool file. Account for it only on
        // this success path: every failure return above unlinks the rename
        // result after the locked identity check still names this handoff's
        // descriptor, so it never entered the maintained gauges.
        spool.usage.account_add(1, self.byte_len);
        invalidate_status_cache();
        let file = self.file.take().ok_or_else(|| {
            format!("{PLUGIN_NAME}: dead-letter payload writer is already closed")
        })?;
        Ok(PublishedDeadLetterPayload {
            path: self.final_path.clone(),
            byte_len: self.byte_len,
            sha256: expected_sha256.to_string(),
            file,
            identity: published_identity,
        })
    }
}

impl Drop for DeadLetterPayloadWriter {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            remove_dead_letter_path_if_descriptor_matches(&self.temp_path, &file);
        }
    }
}

/// Exact on-disk growth an append of `row_indices` would add to a payload that
/// already holds `existing_rows`, row separators included.
///
/// Computed before the namespace mutation lock is taken and before any quota
/// admission, so an overflow refuses the append without evicting anything.
fn dead_letter_append_byte_bound(
    existing_rows: usize,
    batch: &StreamingReplayBatch,
    row_indices: &[usize],
) -> Result<u64, String> {
    let mut incoming_bytes = 0usize;
    for (offset, row_index) in row_indices.iter().copied().enumerate() {
        let row = batch.row(row_index)?;
        let separator_bytes = usize::from(existing_rows != 0 || offset != 0);
        incoming_bytes = incoming_bytes
            .checked_add(separator_bytes)
            .and_then(|bytes| bytes.checked_add(row.len()))
            .ok_or_else(|| {
                format!("{PLUGIN_NAME}: dead-letter payload append byte count overflowed")
            })?;
    }
    u64::try_from(incoming_bytes).map_err(|_| {
        format!("{PLUGIN_NAME}: dead-letter payload append byte count is not addressable")
    })
}

#[derive(Clone, Copy)]
enum DeadLetterIdentityExpectation {
    Exact(SpoolFileIdentity),
    SameNode(SpoolFileIdentity),
}

/// Validate the descriptor and pathname shape without reading the payload.
///
/// Unix exposes stable device/inode and link-count metadata, so a hard link or
/// pathname replacement is rejected directly. Other platforms use the full
/// portable metadata snapshot here and the exact streamed digest at every
/// publication boundary below; a replacement with different bytes can never
/// satisfy the handoff even where `std` exposes no inode/link-count primitive.
fn dead_letter_payload_identity(
    file: &File,
    path: &Path,
    expected_len: u64,
) -> Result<SpoolFileIdentity, String> {
    dead_letter_payload_identity_inner(file, path, expected_len, None)
}

fn dead_letter_payload_identity_matching(
    file: &File,
    path: &Path,
    expected_len: u64,
    expectation: DeadLetterIdentityExpectation,
) -> Result<SpoolFileIdentity, String> {
    dead_letter_payload_identity_inner(file, path, expected_len, Some(expectation))
}

fn dead_letter_payload_identity_inner(
    file: &File,
    path: &Path,
    expected_len: u64,
    expectation: Option<DeadLetterIdentityExpectation>,
) -> Result<SpoolFileIdentity, String> {
    let descriptor_metadata = file.metadata().map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to stat open dead-letter payload '{}': {error}",
            path.display()
        )
    })?;
    validate_dead_letter_payload_metadata(path, &descriptor_metadata, expected_len)?;
    let descriptor_identity = SpoolFileIdentity::from_metadata(&descriptor_metadata);
    match expectation {
        Some(DeadLetterIdentityExpectation::Exact(expected)) if descriptor_identity != expected => {
            return Err(format!(
                "{PLUGIN_NAME}: dead-letter payload metadata changed before durable publication"
            ));
        }
        Some(DeadLetterIdentityExpectation::SameNode(expected))
            if !descriptor_identity.same_file_node(&expected) =>
        {
            return Err(format!(
                "{PLUGIN_NAME}: dead-letter payload changed file identity during durable publication"
            ));
        }
        _ => {}
    }

    let path_metadata = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to stat dead-letter payload path '{}': {error}",
            path.display()
        )
    })?;
    validate_dead_letter_payload_metadata(path, &path_metadata, expected_len)?;
    let path_identity = SpoolFileIdentity::from_metadata(&path_metadata);
    if !descriptor_identity.same_file_node(&path_identity) {
        return Err(format!(
            "{PLUGIN_NAME}: dead-letter payload path '{}' does not name the opened writer file",
            path.display()
        ));
    }
    Ok(descriptor_identity)
}

fn validate_dead_letter_payload_metadata(
    path: &Path,
    metadata: &fs::Metadata,
    expected_len: u64,
) -> Result<(), String> {
    if !metadata.file_type().is_file() {
        return Err(format!(
            "{PLUGIN_NAME}: dead-letter payload '{}' is not a regular file",
            path.display()
        ));
    }
    if metadata.len() != expected_len {
        return Err(format!(
            "{PLUGIN_NAME}: dead-letter payload byte length changed before durable publication"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(format!(
                "{PLUGIN_NAME}: dead-letter payload '{}' must have exactly one hard link",
                path.display()
            ));
        }
        if metadata.permissions().mode() & 0o777 != 0o600 {
            return Err(format!(
                "{PLUGIN_NAME}: dead-letter payload '{}' does not have owner-only 0600 access",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Stream the pinned descriptor through a fixed-size buffer and require both
/// its exact rejected-row digest and a stable descriptor/path metadata snapshot
/// across the read. No artifact-wide verification allocation is introduced.
fn verify_dead_letter_payload(
    file: &mut File,
    path: &Path,
    expected_len: u64,
    expected_sha256: &str,
    expectation: DeadLetterIdentityExpectation,
) -> Result<SpoolFileIdentity, String> {
    let before = dead_letter_payload_identity_matching(file, path, expected_len, expectation)?;
    file.seek(SeekFrom::Start(0)).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to seek dead-letter payload '{}' for verification: {error}",
            path.display()
        )
    })?;
    let mut hasher = crate::fips::approved::Sha256::new();
    let mut verified_len = 0u64;
    let mut buffer = [0u8; SPOOL_DECODE_CHUNK_BYTES];
    loop {
        let read = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(format!(
                    "{PLUGIN_NAME}: failed to read dead-letter payload '{}' for verification: {error}",
                    path.display()
                ));
            }
        };
        verified_len = verified_len.checked_add(read as u64).ok_or_else(|| {
            format!("{PLUGIN_NAME}: dead-letter payload verification length overflowed")
        })?;
        let bytes = buffer.get(..read).ok_or_else(|| {
            format!("{PLUGIN_NAME}: dead-letter payload verification range is invalid")
        })?;
        hasher.update(bytes);
    }
    if verified_len != expected_len || hex::encode(hasher.finalize()) != expected_sha256 {
        return Err(format!(
            "{PLUGIN_NAME}: dead-letter payload content changed before durable publication"
        ));
    }
    dead_letter_payload_identity_matching(
        file,
        path,
        expected_len,
        DeadLetterIdentityExpectation::Exact(before),
    )
}

/// Outcome of one descriptor-bound rollback unlink.
enum DescriptorBoundUnlink {
    /// The pathname resolved to the open descriptor and was unlinked.
    Removed,
    /// The pathname is absent, is not a regular file, carries an extra hard
    /// link, or names a *different* file node than the open descriptor. Nothing
    /// was touched.
    NotThisDescriptor,
    /// The identity proof or the unlink itself could not be completed, so no
    /// rollback may be claimed. Nothing was unlinked.
    Failed(String),
}

/// Unlink `path` only while it still resolves to the exact regular file `file`
/// has open.
///
/// The open descriptor — not a metadata snapshot — keeps this attempt's inode
/// stable while the caller holds the namespace mutation lock. That lets the
/// pathname be compared with the exact published node and rejects a replacement
/// already visible at the check; the lock prevents cooperating Ferrum writers
/// from interleaving another rename before the unlink. This helper is not an
/// atomic unlink-by-descriptor primitive against an arbitrary same-UID process.
/// An extra hard link on either view would survive the unlink and is refused.
fn remove_path_if_descriptor_matches(path: &Path, file: &File) -> DescriptorBoundUnlink {
    let descriptor_metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            return DescriptorBoundUnlink::Failed(format!(
                "failed to stat the open writer descriptor for '{}': {error}",
                path.display()
            ));
        }
    };
    let path_metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return DescriptorBoundUnlink::NotThisDescriptor;
        }
        Err(error) => {
            return DescriptorBoundUnlink::Failed(format!(
                "failed to lstat rollback path '{}': {error}",
                path.display()
            ));
        }
    };
    if !descriptor_metadata.file_type().is_file() || !path_metadata.file_type().is_file() {
        return DescriptorBoundUnlink::NotThisDescriptor;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if descriptor_metadata.nlink() != 1 || path_metadata.nlink() != 1 {
            return DescriptorBoundUnlink::NotThisDescriptor;
        }
    }
    let descriptor_identity = SpoolFileIdentity::from_metadata(&descriptor_metadata);
    let path_identity = SpoolFileIdentity::from_metadata(&path_metadata);
    if !descriptor_identity.same_file_node(&path_identity) {
        return DescriptorBoundUnlink::NotThisDescriptor;
    }
    match fs::remove_file(path) {
        Ok(()) => DescriptorBoundUnlink::Removed,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            DescriptorBoundUnlink::NotThisDescriptor
        }
        Err(error) => DescriptorBoundUnlink::Failed(format!(
            "failed to remove rollback path '{}': {error}",
            path.display()
        )),
    }
}

/// Best-effort rollback may unlink only a path that still resolves to the open
/// writer descriptor. A planted replacement is left untouched for operator
/// inspection while the authoritative source remains replayable.
fn remove_dead_letter_path_if_descriptor_matches(path: &Path, file: &File) {
    let _ = remove_path_if_descriptor_matches(path, file);
}

fn dead_letter_payload_paths(
    spool: &SpoolManager,
    path: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{PLUGIN_NAME}: invalid spool file path"))?;
    let base = spool_artifact_base_name(name);
    let final_path = path.with_file_name(format!("{base}.rejected.ndjson"));
    let temp_path = spool_write_temp_path(&final_path, spool.generation)?;
    Ok((temp_path, final_path))
}

fn dead_letter_meta_paths(path: &Path) -> Result<(PathBuf, PathBuf), String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{PLUGIN_NAME}: invalid spool file path"))?;
    // Name the record after the durable data file, not after the claim marker,
    // so the dead letter keeps the owner tag and stays attributable.
    let base = spool_artifact_base_name(name);
    let meta_path = path.with_file_name(format!("{base}.rejected.meta"));
    let tmp_path = path.with_file_name(format!("{base}.rejected.meta.tmp"));
    Ok((tmp_path, meta_path))
}

/// Publish the payload-free dead-letter metadata record for one claimed source.
///
/// Two-valued like every other claim-bound step:
/// [`ClaimMutationError::Unauthorized`] means the claim pathname stopped
/// resolving to the opened authoritative artifact, so nothing may be released,
/// renamed, quarantined, unlinked, or accounted for it — and reporting that as a
/// retryable storage failure would replace this stage's diagnostic with the
/// (correctly) refused release's own.
fn write_dead_letter_meta(
    spool: &SpoolManager,
    source_path: &Path,
    authority: DeadLetterHandoffAuthority<'_>,
    meta: &DeadLetterMeta<'_>,
) -> Result<PathBuf, ClaimMutationError> {
    let (tmp_path, meta_path) =
        dead_letter_meta_paths(source_path).map_err(ClaimMutationError::Retryable)?;
    let bytes =
        materialize_reserved_payload(spool.ceiling, SPOOL_MAX_DEAD_LETTER_META_BYTES, |writer| {
            serde_json::to_writer(writer, meta).map_err(|error| error.to_string())
        })
        .map_err(|error| {
            ClaimMutationError::Retryable(format!(
                "{PLUGIN_NAME}: failed to serialize bounded dead-letter metadata: {}",
                error.reason()
            ))
        })?;
    let _guard = spool
        .lock_spool_mutation()
        .map_err(ClaimMutationError::Retryable)?;
    spool
        .assert_managed_path(&meta_path)
        .map_err(ClaimMutationError::Retryable)?;
    spool
        .assert_managed_path(&tmp_path)
        .map_err(ClaimMutationError::Retryable)?;
    // The final metadata rename can replace an existing record and is
    // destructive even when no explicit cleanup runs. Bind the whole publish
    // transaction to the exact pinned claim under this namespace lock; a
    // missing, wrong-type, or substituted pathname reaches neither the
    // quota admission below nor any mutation of the derived record name.
    spool
        .assert_managed_path(source_path)
        .map_err(ClaimMutationError::Retryable)?;
    spool.require_live_claim(source_path, authority.artifact)?;
    // The authoritative source is still on disk and is removed only after this
    // record is durable, so the reservation for its bytes is still outstanding.
    let credit = spool.source_credit_bytes(source_path, authority);
    write_dead_letter_meta_authorized(spool, &tmp_path, &meta_path, bytes.as_slice(), credit)
        .map_err(ClaimMutationError::Retryable)
}

/// Publish the metadata record once the exact pinned claim has been proved under
/// the namespace mutation lock held by [`write_dead_letter_meta`].
fn write_dead_letter_meta_authorized(
    spool: &SpoolManager,
    tmp_path: &Path,
    meta_path: &Path,
    bytes: &[u8],
    credit: u64,
) -> Result<PathBuf, String> {
    spool.evict_until_can_admit_with_credit(bytes.len() as u64, credit)?;
    // Measured after eviction: a reclaim that already deleted this record has
    // accounted for it, so re-measuring here cannot double-subtract. The
    // identity check runs under the same namespace mutation lock as the unlink.
    let replaced_meta_len = spool_regular_file_len(meta_path);
    match fs::remove_file(meta_path) {
        Ok(()) => {
            if let Some(len) = replaced_meta_len {
                spool.usage.account_sub(1, len);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "{PLUGIN_NAME}: failed to replace dead-letter metadata '{}': {error}",
                meta_path.display()
            ));
        }
    }
    let _live = LiveSpoolPathGuard::new(tmp_path.to_path_buf());
    // `<ulid>.<owner_tag>.<ext>.rejected.meta` inherits the uniqueness of the
    // ULID-named source artifact it describes, so no other writer of this
    // protocol publishes to it and a failed publish rolls back the entry it
    // published — descriptor-bound, so a replacement visible at the locked
    // identity check is left alone.
    write_private_file_atomically_with_ops(
        tmp_path,
        meta_path,
        bytes,
        spool.fs_ops,
        SpoolFinalOwnership::Unique,
    )?;
    // Publish the new metadata record into the maintained gauges. Removing the
    // authoritative source, accounting for it, and re-enforcing the owned-byte
    // quota belong to `finalize_replayed_spool_file`, which does that only after
    // the durable dead-letter payload revalidates.
    spool.usage.account_add(1, bytes.len() as u64);
    invalidate_status_cache();
    Ok(meta_path.to_path_buf())
}

fn spool_file_matches(path: &Path, class: SpoolFileClass) -> bool {
    match class {
        SpoolFileClass::Owned => is_spool_owned_file(path),
        SpoolFileClass::Replayable => is_spool_data_file(path),
        SpoolFileClass::Temp => is_spool_temp_file(path),
        SpoolFileClass::Inflight => is_spool_inflight_file(path),
        SpoolFileClass::AnyRecord => is_spool_data_file(path),
    }
}

fn is_spool_data_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if name.ends_with(SPOOL_INFLIGHT_SUFFIX)
        || name.ends_with(SPOOL_TMP_SUFFIX)
        || name.ends_with(".corrupt")
        || name.ends_with(".rejected.ndjson")
        || name.ends_with(".meta")
    {
        return false;
    }
    name.ends_with(".ndjson.zst") || name.ends_with(".ndjson")
}

fn is_spool_temp_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !name.ends_with(SPOOL_TMP_SUFFIX) {
        return false;
    }
    // Generation/process-attributed record temps and dead-letter metadata
    // temps, the two temp shapes this format writes.
    parse_spool_write_temp(name).is_some() || name.ends_with(".rejected.meta.tmp")
}

fn is_spool_inflight_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    name.ends_with(SPOOL_INFLIGHT_SUFFIX)
}

fn is_spool_corrupt_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    name.ends_with(".ndjson.corrupt") || name.ends_with(".ndjson.zst.corrupt")
}

fn is_spool_rejected_meta_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    name.ends_with(".ndjson.rejected.meta") || name.ends_with(".ndjson.zst.rejected.meta")
}

fn is_spool_rejected_payload_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    name.ends_with(".ndjson.rejected.ndjson") || name.ends_with(".ndjson.zst.rejected.ndjson")
}

fn is_spool_owned_file(path: &Path) -> bool {
    is_spool_data_file(path)
        || is_spool_temp_file(path)
        || is_spool_corrupt_file(path)
        || is_spool_rejected_meta_file(path)
        || is_spool_rejected_payload_file(path)
        || is_spool_inflight_file(path)
}

/// Regular-file length for usage accounting. Symlinks and vanished paths yield
/// `None` so callers keep last-good gauges and let reconcile correct drift.
fn spool_regular_file_len(path: &Path) -> Option<u64> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
            Some(meta.len())
        }
        _ => None,
    }
}

/// Unreserved reference encoder for external tests.
///
/// Byte-for-byte equivalent to the artifact
/// [`SpoolManager::materialize_spool_artifact`] publishes — same one-shot zstd
/// path, so the frame carries the decompressed size — but without the ceiling
/// reservation that makes the production path safe. Tests use it to predict
/// on-disk sizes; production must never call it.
fn encode_spool_bytes(bytes: &[u8], compression: SpoolCompression) -> Result<Vec<u8>, String> {
    match compression {
        SpoolCompression::Zstd => {
            let bound = zstd::zstd_safe::compress_bound(bytes.len())
                .checked_add(SPOOL_ZSTD_FRAME_SLACK_BYTES)
                .ok_or_else(|| format!("{PLUGIN_NAME}: spool compression byte bound overflowed"))?;
            let mut encoded = vec![0u8; bound];
            let written = zstd::bulk::compress_to_buffer(bytes, &mut encoded, 0)
                .map_err(|error| format!("{PLUGIN_NAME}: zstd compression failed: {error}"))?;
            let written = pad_zstd_to_replay_ratio(&mut encoded, written, bytes.len() as u64)?;
            encoded.truncate(written);
            Ok(encoded)
        }
        SpoolCompression::None => Ok(bytes.to_vec()),
    }
}

/// Encode a raw one-shot zstd frame without the writer's ratio padding.
///
/// External tests use this to model a planted frame whose truthful declared
/// size would exceed the replay ratio. Production must never call it.
#[doc(hidden)]
pub fn encode_spool_bytes_without_ratio_padding_for_tests(bytes: &[u8]) -> Result<Vec<u8>, String> {
    zstd::bulk::compress(bytes, 0)
        .map_err(|error| format!("{PLUGIN_NAME}: zstd compression failed: {error}"))
}

/// Encode a spool artifact with the *streaming* zstd encoder, which omits the
/// decompressed size from the frame header.
///
/// This is the legacy / foreign-archive shape replay must still accept by
/// falling back to the ratio clamp; no production path produces it.
#[doc(hidden)]
pub fn encode_spool_bytes_without_content_size_for_tests(
    bytes: &[u8],
    compression: SpoolCompression,
) -> Result<Vec<u8>, String> {
    match compression {
        SpoolCompression::Zstd => zstd::stream::encode_all(bytes, 0)
            .map_err(|error| format!("{PLUGIN_NAME}: zstd compression failed: {error}")),
        SpoolCompression::None => Ok(bytes.to_vec()),
    }
}

/// Observation points for the optional spool-write test seam.
///
/// Used by external unit tests to inject deliberate stalls around
/// [`SpoolManager::write_events`] without relying on wall-clock sleeps, and to
/// force namespace-lock/quota-admission interleavings or mutate the spool tree
/// at the exact instant a quota-eviction snapshot has been taken, so races are
/// deterministic rather than timed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoolWriteHookPoint {
    /// A manager is about to contend for the namespace-wide filesystem lock.
    BeforeNamespaceLock,
    BeforeWrite,
    AfterWrite,
    /// A quota snapshot proves the incoming mutation fits, but the mutation has
    /// not started. The namespace-wide lock remains held across this point.
    QuotaAdmissionReady,
    /// One quota-eviction inventory snapshot has been taken and the tree is over
    /// the ceiling; deletions from that snapshot have not started yet.
    QuotaInventoryTaken,
}

/// Deterministic injection points around bounded streaming spool replay.
///
/// External tests use these to prove fail-closed reopen semantics after a
/// complete preflight: identity changes, ceiling starvation between passes, and
/// quarantine outcomes when the second open refuses the artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoolReplayHookPoint {
    /// The first replay descriptor could not reserve its bounded working set;
    /// the identity-bound release has not run yet.
    BeforeInitialCeilingRelease,
    /// The first replay descriptor refused the artifact; the identity-bound
    /// quarantine rename has not run yet.
    BeforeInitialUnreadableQuarantine,
    /// Preflight finished and released its stream reservation; the matching
    /// reopen has not started. The path argument is the claimed artifact.
    AfterStreamingPreflight,
    /// The matching reopen succeeded, so the exact validated artifact is open
    /// and pinned; no row has been delivered yet. A substitution staged here
    /// models a same-UID actor replacing the claim pathname after the
    /// authoritative descriptor was validated.
    AfterMatchingReplayOpen,
    /// This batch produced permanently rejected rows and no dead-letter payload
    /// writer exists yet; the writer's claim-bound open has not run. A
    /// substitution staged here models a same-UID actor replacing the claim
    /// pathname after delivery refused the rows but before any evidence temp
    /// exists.
    BeforeDeadLetterPayloadOpen,
    /// The dead-letter payload writer exists and its claim-bound append of this
    /// batch's rejected rows has not run. A substitution staged here models the
    /// same actor racing *between* delivery chunks, after the handoff temp was
    /// already created.
    BeforeDeadLetterPayloadAppend,
    /// Streaming finished and its reader was dropped; the dead-letter
    /// finalization that publishes durable evidence and performs the terminal
    /// claim operation has not started. The first claim-bound step it reaches is
    /// the rejected-payload publication.
    BeforeReplayFinalize,
    /// The durable rejected payload was published while the claim was still
    /// live; the metadata record's own claim-bound publication has not run. A
    /// substitution staged here models the same actor racing *between* the two
    /// durable publications.
    BeforeDeadLetterMetaPublish,
    /// Payload and metadata are both durable; the terminal claim-bound removal
    /// of the authoritative source has not run. A substitution staged here
    /// models the last window in the handoff, where an unproven pathname must
    /// not be unlinked or accounted out even though the evidence beside it is
    /// complete.
    BeforeTerminalClaimRemoval,
}

/// The hook carries the namespace root of the [`SpoolManager`] that reached the
/// point, so a hook installed by one test is inert for every other manager.
///
/// The slot is process-global and the test binary runs tests in parallel, so
/// without that discriminator an unrelated test's eviction or write fires the
/// installed closure — which is an extra, unaccounted invocation for the test
/// that owns it, not a bug in the code under test.
type SpoolWriteHookForTests = Arc<dyn Fn(SpoolWriteHookPoint, &Path) + Send + Sync + 'static>;

#[cfg(feature = "test-support")]
fn spool_write_hook_slot() -> &'static Mutex<Option<SpoolWriteHookForTests>> {
    static HOOK: OnceLock<Mutex<Option<SpoolWriteHookForTests>>> = OnceLock::new();
    HOOK.get_or_init(|| Mutex::new(None))
}

/// Install or clear a process-global hook around spool filesystem writes.
///
/// Tests must clear the hook before finishing (including panic paths), serialize
/// against other chargeback-sink tests that publish ACTIVE_SINKS, and ignore
/// every point whose namespace root is not their own spool.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn set_spool_write_hook_for_tests(hook: Option<SpoolWriteHookForTests>) {
    if let Ok(mut slot) = spool_write_hook_slot().lock() {
        *slot = hook;
    }
}

#[cfg(feature = "test-support")]
fn snapshot_spool_write_hook_for_tests() -> Option<SpoolWriteHookForTests> {
    spool_write_hook_slot()
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
}

/// Without `test-support` no hook can be installed, so the per-operation
/// check is a constant `None` the compiler folds away: production never takes
/// the process-global hook mutex (issue #7122).
#[cfg(not(feature = "test-support"))]
#[inline(always)]
fn snapshot_spool_write_hook_for_tests() -> Option<SpoolWriteHookForTests> {
    None
}

/// Deterministic injection point inside the bounded spool tree walk.
///
/// `read_dir` enumeration and the per-entry `lstat` probe are separate
/// syscalls. External tests use this seam to mutate an enumerated name in that
/// exact window, so the peer-writer race the walk must tolerate is reproduced
/// deterministically rather than by timing two threads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoolWalkHookPoint {
    /// One directory entry has been enumerated and containment-checked; its
    /// `lstat` probe has not run.
    BeforeEntryProbe,
}

/// The hook carries the enumerated entry path, so a hook installed by one test
/// must ignore every invocation outside its own spool root: the slot is
/// process-global and the test binary runs tests in parallel.
type SpoolWalkHookForTests = Arc<dyn Fn(SpoolWalkHookPoint, &Path) + Send + Sync + 'static>;

#[cfg(feature = "test-support")]
fn spool_walk_hook_slot() -> &'static Mutex<Option<SpoolWalkHookForTests>> {
    static HOOK: OnceLock<Mutex<Option<SpoolWalkHookForTests>>> = OnceLock::new();
    HOOK.get_or_init(|| Mutex::new(None))
}

/// Install or clear a process-global hook inside the bounded spool tree walk.
///
/// Tests must clear the hook before finishing (including panic paths) and
/// ignore every invocation whose entry path is outside their own spool root.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn set_spool_walk_hook_for_tests(hook: Option<SpoolWalkHookForTests>) {
    if let Ok(mut slot) = spool_walk_hook_slot().lock() {
        *slot = hook;
    }
}

#[cfg(feature = "test-support")]
fn snapshot_spool_walk_hook_for_tests() -> Option<SpoolWalkHookForTests> {
    spool_walk_hook_slot()
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
}

/// Without `test-support` no hook can be installed, so the per-operation
/// check is a constant `None` the compiler folds away: production never takes
/// the process-global hook mutex (issue #7122).
#[cfg(not(feature = "test-support"))]
#[inline(always)]
fn snapshot_spool_walk_hook_for_tests() -> Option<SpoolWalkHookForTests> {
    None
}

type SpoolReplayHookForTests = Arc<dyn Fn(SpoolReplayHookPoint, &Path) + Send + Sync + 'static>;

#[cfg(feature = "test-support")]
fn spool_replay_hook_slot() -> &'static Mutex<Option<SpoolReplayHookForTests>> {
    static HOOK: OnceLock<Mutex<Option<SpoolReplayHookForTests>>> = OnceLock::new();
    HOOK.get_or_init(|| Mutex::new(None))
}

/// Install or clear a process-global hook around streaming spool replay.
///
/// Tests must clear the hook before finishing (including panic paths) and
/// ignore every invocation whose claimed path is outside their own spool root.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn set_spool_replay_hook_for_tests(hook: Option<SpoolReplayHookForTests>) {
    if let Ok(mut slot) = spool_replay_hook_slot().lock() {
        *slot = hook;
    }
}

#[cfg(feature = "test-support")]
fn snapshot_spool_replay_hook_for_tests() -> Option<SpoolReplayHookForTests> {
    spool_replay_hook_slot()
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
}

/// Without `test-support` no hook can be installed, so the per-operation
/// check is a constant `None` the compiler folds away: production never takes
/// the process-global hook mutex (issue #7122).
#[cfg(not(feature = "test-support"))]
#[inline(always)]
fn snapshot_spool_replay_hook_for_tests() -> Option<SpoolReplayHookForTests> {
    None
}

/// Ensures [`SpoolWriteHookPoint::AfterWrite`] runs on every `write_events`
/// exit path with the same hook instance that observed `BeforeWrite`.
///
/// Re-reading the process-global slot on drop would let a write that entered
/// under hook A publish `AfterWrite` to a later-installed hook B — breaking
/// tests that deliberately stall one generation's write while asserting that
/// generation has not finished.
struct SpoolWriteHookAfterGuard {
    hook: Option<SpoolWriteHookForTests>,
    namespace_root: PathBuf,
}

impl SpoolWriteHookAfterGuard {
    fn enter(namespace_root: &Path) -> Self {
        let hook = snapshot_spool_write_hook_for_tests();
        if let Some(ref hook) = hook {
            hook(SpoolWriteHookPoint::BeforeWrite, namespace_root);
        }
        Self {
            hook,
            namespace_root: namespace_root.to_path_buf(),
        }
    }
}

impl Drop for SpoolWriteHookAfterGuard {
    fn drop(&mut self) {
        if let Some(hook) = self.hook.take() {
            hook(SpoolWriteHookPoint::AfterWrite, &self.namespace_root);
        }
    }
}

#[doc(hidden)]
pub fn encode_spool_bytes_for_tests(
    bytes: &[u8],
    compression: SpoolCompression,
) -> Result<Vec<u8>, String> {
    encode_spool_bytes(bytes, compression)
}

/// Bytes one `(start, end)` entry of the spool line index or replay worklist
/// occupies.
const SPOOL_INDEX_ENTRY_BYTES: usize = 2 * std::mem::size_of::<usize>();

/// Growth step for the bounded spool decode buffer.
const SPOOL_DECODE_CHUNK_BYTES: usize = 64 * 1024;

/// Why a spool artifact could not be decoded into a charged representation.
enum SpoolDecodeError {
    /// The artifact itself is unreadable, oversized, or corrupt. The caller
    /// quarantines it so an operator can review it.
    Unreadable(String),
    /// The retained-byte ceiling refused the artifact *before* it was decoded.
    /// Nothing is wrong with the file: the caller releases the claim so a later
    /// tick replays it in order.
    CeilingExhausted(String),
}

impl SpoolDecodeError {
    // Only the external decode test helper flattens the variants; the binary
    // target does not compile that caller.
    #[allow(dead_code)]
    fn into_message(self) -> String {
        match self {
            Self::Unreadable(message) | Self::CeilingExhausted(message) => message,
        }
    }
}

/// One bounded JSONEachRow batch read incrementally from a spool artifact.
///
/// `payload` is the only batch-wide copy. `lines` contains byte offsets into
/// that payload, allowing HTTP 413 and permanent-response isolation to use
/// zero-copy `Bytes` ranges. Both allocations were reserved before creation.
struct StreamingReplayBatch {
    payload: ReservedPayload,
    lines: Vec<(usize, usize)>,
    _line_reservation: ProcessByteReservation,
}

impl StreamingReplayBatch {
    fn row_count(&self) -> usize {
        self.lines.len()
    }

    fn body_range(&self, start: usize, end: usize) -> Result<bytes::Bytes, String> {
        if start >= end {
            return Err(format!(
                "{PLUGIN_NAME}: spool replay requested an empty batch range"
            ));
        }
        let byte_start =
            self.lines.get(start).map(|line| line.0).ok_or_else(|| {
                format!("{PLUGIN_NAME}: spool replay batch start is out of range")
            })?;
        let byte_end = self
            .lines
            .get(end.saturating_sub(1))
            .map(|line| line.1)
            .ok_or_else(|| format!("{PLUGIN_NAME}: spool replay batch end is out of range"))?;
        let bytes = self.payload.bytes();
        if byte_start > byte_end || byte_end > bytes.len() {
            return Err(format!(
                "{PLUGIN_NAME}: spool replay batch byte range is invalid"
            ));
        }
        Ok(bytes.slice(byte_start..byte_end))
    }

    fn row(&self, index: usize) -> Result<&[u8], String> {
        let (start, end) = *self
            .lines
            .get(index)
            .ok_or_else(|| format!("{PLUGIN_NAME}: spool replay row index is out of range"))?;
        self.payload
            .as_slice()
            .get(start..end)
            .ok_or_else(|| format!("{PLUGIN_NAME}: spool replay row byte range is invalid"))
    }
}

/// Stable identity captured from the file descriptor used for replay
/// preflight. Replay opens a second descriptor only after the full validation
/// pass and must prove that descriptor still names the same artifact.
///
/// Full [`PartialEq`] includes length and timestamps so metadata-visible
/// in-place changes between preflight and reopen fail closed. This snapshot is
/// not a content digest and does not claim to detect a same-length rewrite whose
/// observable timestamps are unchanged.
/// Coordination-lock pinning uses [`Self::same_coordination_inode`] instead:
/// intentional mode repair updates ctime on the same lock inode and must remain
/// admissible.
#[derive(Clone, Copy, PartialEq, Eq)]
struct SpoolFileIdentity {
    len: u64,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    modified_secs: i64,
    #[cfg(unix)]
    modified_nanos: i64,
    #[cfg(unix)]
    changed_secs: i64,
    #[cfg(unix)]
    changed_nanos: i64,
    #[cfg(not(unix))]
    modified: Option<SystemTime>,
    #[cfg(not(unix))]
    created: Option<SystemTime>,
}

impl SpoolFileIdentity {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: metadata.len(),
                device: metadata.dev(),
                inode: metadata.ino(),
                modified_secs: metadata.mtime(),
                modified_nanos: metadata.mtime_nsec(),
                changed_secs: metadata.ctime(),
                changed_nanos: metadata.ctime_nsec(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: metadata.len(),
                modified: metadata.modified().ok(),
                created: metadata.created().ok(),
            }
        }
    }

    /// File-node equality where the platform exposes a stable device/inode.
    /// Non-Unix targets conservatively require the complete portable metadata
    /// snapshot to match and pair this with exact streamed content checks at
    /// dead-letter publication boundaries.
    fn same_file_node(&self, other: &Self) -> bool {
        #[cfg(unix)]
        {
            self.device == other.device && self.inode == other.inode
        }
        #[cfg(not(unix))]
        {
            self == other
        }
    }

    /// Lock-domain equality for the namespace coordination inode.
    ///
    /// Replacement is a different device/inode at the coordination path.
    /// Metadata mutations on the pinned inode (mode repair, empty-file touch)
    /// are not a second lock domain.
    fn same_coordination_inode(&self, other: &Self) -> bool {
        self.same_file_node(other)
    }

    /// Claim-pathname equality for the authoritative replay artifact.
    ///
    /// The open descriptor is the capability: while it is held, the kernel
    /// cannot recycle its device/inode for a pathname replacement. An intentional
    /// claim or lease-renewal rename changes ctime, and a same-inode corruption
    /// may change length or mtime, so those metadata fields are evidence for the
    /// streaming decoder rather than pathname-mutation authority. Link-count
    /// checks live in [`PinnedClaimArtifact::resolves_path_metadata`].
    fn same_claim_artifact(&self, other: &Self) -> bool {
        self.same_file_node(other)
    }
}

/// Open (creating if absent) the namespace-wide dead-letter source-credit
/// record with the same private, no-follow, reparse-point-refusing posture the
/// coordination inode uses. Unlike that inode this file carries a body, so its
/// length is validated by the reader rather than required to be zero.
fn open_spool_source_credit_file(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;
        options
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to securely open spool dead-letter credit record '{}': {error}",
            path.display()
        )
    })
}

/// Prove the credit record is a private regular file this namespace owns, that
/// the pathname and the descriptor name the same node, and, on Unix, that no
/// extra hard link exists on either view.
fn validate_spool_source_credit_file(
    path: &Path,
    file: &File,
) -> Result<SpoolFileIdentity, String> {
    let mut metadata = file.metadata().map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to stat spool dead-letter credit record '{}': {error}",
            path.display()
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "{PLUGIN_NAME}: spool dead-letter credit record '{}' is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.nlink() != 1 {
            return Err(format!(
                "{PLUGIN_NAME}: spool dead-letter credit record '{}' must have exactly one hard link",
                path.display()
            ));
        }
        if metadata.permissions().mode() & 0o777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| {
                    format!(
                        "{PLUGIN_NAME}: failed to secure spool dead-letter credit record '{}': {error}",
                        path.display()
                    )
                })?;
            metadata = file.metadata().map_err(|error| {
                format!(
                    "{PLUGIN_NAME}: failed to restat spool dead-letter credit record '{}': {error}",
                    path.display()
                )
            })?;
        }
    }
    let path_metadata = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to stat spool dead-letter credit path '{}': {error}",
            path.display()
        )
    })?;
    if !path_metadata.file_type().is_file() {
        return Err(format!(
            "{PLUGIN_NAME}: spool dead-letter credit path '{}' is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if path_metadata.nlink() != 1 {
            return Err(format!(
                "{PLUGIN_NAME}: spool dead-letter credit path '{}' must have exactly one hard link",
                path.display()
            ));
        }
    }
    let file_identity = SpoolFileIdentity::from_metadata(&metadata);
    let path_identity = SpoolFileIdentity::from_metadata(&path_metadata);
    if !file_identity.same_coordination_inode(&path_identity) {
        return Err(format!(
            "{PLUGIN_NAME}: spool dead-letter credit path '{}' does not name the opened record",
            path.display()
        ));
    }
    Ok(file_identity)
}

/// Publish the durable body of a freshly acquired credit through its locked
/// descriptor. The record is materialized against the retained-byte ceiling
/// like every other attacker-shaped copy this plugin builds.
fn write_spool_source_credit_record(
    reservation: &SpoolSourceCreditReservation,
    record: &SpoolSourceCreditRecord,
    ceiling: &'static RetainedByteCeiling,
) -> Result<(), String> {
    let bytes = materialize_reserved_payload(ceiling, SPOOL_MAX_SOURCE_CREDIT_BYTES, |writer| {
        serde_json::to_writer(writer, record).map_err(|error| error.to_string())
    })
    .map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to serialize bounded spool dead-letter credit record: {}",
            error.reason()
        )
    })?;
    let mut file = &reservation.file;
    // Truncate first so a longer stale record from a crashed holder cannot leave
    // trailing bytes behind this one.
    reservation.file.set_len(0).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to truncate spool dead-letter credit record '{}': {error}",
            reservation.path.display()
        )
    })?;
    file.seek(SeekFrom::Start(0)).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to rewind spool dead-letter credit record '{}': {error}",
            reservation.path.display()
        )
    })?;
    file.write_all(bytes.as_slice()).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to write spool dead-letter credit record '{}': {error}",
            reservation.path.display()
        )
    })?;
    reservation.file.sync_all().map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to sync spool dead-letter credit record '{}': {error}",
            reservation.path.display()
        )
    })
}

fn open_spool_coordination_file(path: &Path, create: bool) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false);
    #[cfg(unix)]
    {
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Open the reparse point itself so validation rejects it instead of
        // following a planted junction/symlink into another lock domain. Share
        // reads/writes so peer managers can contend on the byte-range lock, but
        // deny delete/rename while any manager's anchor remains pinned.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;
        options
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to securely open spool namespace coordination lock '{}': {error}",
            path.display()
        )
    })
}

fn validate_spool_coordination_file(path: &Path, file: &File) -> Result<SpoolFileIdentity, String> {
    let mut metadata = file.metadata().map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to stat spool namespace coordination lock '{}': {error}",
            path.display()
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "{PLUGIN_NAME}: spool namespace coordination lock '{}' is not a regular file",
            path.display()
        ));
    }
    if metadata.len() != 0 {
        return Err(format!(
            "{PLUGIN_NAME}: spool namespace coordination lock '{}' is not empty",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.nlink() != 1 {
            return Err(format!(
                "{PLUGIN_NAME}: spool namespace coordination lock '{}' must have exactly one hard link",
                path.display()
            ));
        }
        if metadata.permissions().mode() & 0o777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| {
                    format!(
                        "{PLUGIN_NAME}: failed to secure spool namespace coordination lock '{}': {error}",
                        path.display()
                    )
                })?;
            metadata = file.metadata().map_err(|error| {
                format!(
                    "{PLUGIN_NAME}: failed to restat spool namespace coordination lock '{}': {error}",
                    path.display()
                )
            })?;
        }
    }
    let path_metadata = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to stat spool namespace coordination path '{}': {error}",
            path.display()
        )
    })?;
    if !path_metadata.file_type().is_file() {
        return Err(format!(
            "{PLUGIN_NAME}: spool namespace coordination path '{}' is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if path_metadata.nlink() != 1 {
            return Err(format!(
                "{PLUGIN_NAME}: spool namespace coordination path '{}' must have exactly one hard link",
                path.display()
            ));
        }
    }
    let file_identity = SpoolFileIdentity::from_metadata(&metadata);
    let path_identity = SpoolFileIdentity::from_metadata(&path_metadata);
    // Path vs descriptor must name the same lock inode. Timestamp drift between
    // the two stats is not a replacement; device/inode mismatch is.
    if !file_identity.same_coordination_inode(&path_identity) {
        return Err(format!(
            "{PLUGIN_NAME}: spool namespace coordination path '{}' does not name the opened lock file",
            path.display()
        ));
    }
    Ok(file_identity)
}

/// Separator plus one row must fit in `usize` before a streaming batch grows.
fn spool_replay_batch_row_charge(
    separator: usize,
    row_len: usize,
) -> Result<usize, SpoolDecodeError> {
    separator.checked_add(row_len).ok_or_else(|| {
        SpoolDecodeError::Unreadable(format!(
            "{PLUGIN_NAME}: spool replay batch byte bound overflowed"
        ))
    })
}

/// Refuse when the first row of a streaming batch cannot fit its charged body.
fn spool_replay_refuse_oversized_first_row(
    required: usize,
    batch_bytes: usize,
    body_len: usize,
) -> Result<(), SpoolDecodeError> {
    if required > batch_bytes.saturating_sub(body_len) {
        return Err(SpoolDecodeError::CeilingExhausted(format!(
            "{PLUGIN_NAME}: spool replay deferred: one row cannot fit the charged streaming batch"
        )));
    }
    Ok(())
}

/// Attach the streaming batch body reservation after bounded assembly.
fn charge_streaming_replay_batch_payload(
    body: Vec<u8>,
    body_reservation: ProcessByteReservation,
) -> Result<ReservedPayload, SpoolDecodeError> {
    ReservedPayload::from_preallocated_vec(body, body_reservation).map_err(|error| {
        SpoolDecodeError::Unreadable(format!(
            "{PLUGIN_NAME}: streaming spool batch violated its retained-byte bound: {}",
            error.reason()
        ))
    })
}

/// Advance the decoded-byte counter without wrapping `u64`.
fn spool_decoder_next_decoded_total(
    decoded_bytes: u64,
    consumed: u64,
) -> Result<u64, SpoolDecodeError> {
    decoded_bytes.checked_add(consumed).ok_or_else(|| {
        SpoolDecodeError::Unreadable(format!(
            "{PLUGIN_NAME}: spool decoded byte count overflowed"
        ))
    })
}

/// Slice one row's content out of the decoder's current input buffer.
fn spool_decoder_row_content(
    available: &[u8],
    content_len: usize,
) -> Result<&[u8], SpoolDecodeError> {
    available.get(..content_len).ok_or_else(|| {
        SpoolDecodeError::Unreadable(format!(
            "{PLUGIN_NAME}: spool decoder returned an invalid buffer range"
        ))
    })
}

/// Increment the validated row count without wrapping `usize`.
fn spool_decoder_next_row_count(row_count: usize) -> Result<usize, SpoolDecodeError> {
    row_count.checked_add(1).ok_or_else(|| {
        SpoolDecodeError::Unreadable(format!(
            "{PLUGIN_NAME}: spool artifact row count overflowed"
        ))
    })
}

/// Charged streaming reader for one claimed spool artifact.
///
/// No decoded artifact-wide buffer or row index exists. The only mutable row
/// scratch is hard-capped at [`SPOOL_MAX_ROW_BYTES`], and one batch is capped by
/// both rows and bytes. `decoded_bytes`/`row_count` are checked before appending
/// or incrementing, so a malformed delimiter stream cannot allocate first and
/// fail later.
struct StreamingSpoolReader {
    reader: BufReader<Box<dyn Read + Send>>,
    identity: SpoolFileIdentity,
    ceiling: &'static RetainedByteCeiling,
    decoded_limit: u64,
    decoded_bytes: u64,
    row_count: usize,
    row: Vec<u8>,
    row_capacity: usize,
    row_ready: bool,
    batch_bytes: usize,
    batch_rows: usize,
    _stream_reservation: ProcessByteReservation,
}

impl StreamingSpoolReader {
    fn open(path: &Path, ceiling: &'static RetainedByteCeiling) -> Result<Self, SpoolDecodeError> {
        Self::open_with_identity(path, ceiling, None)
    }

    fn open_matching(
        path: &Path,
        ceiling: &'static RetainedByteCeiling,
        expected: SpoolFileIdentity,
    ) -> Result<Self, SpoolDecodeError> {
        Self::open_with_identity(path, ceiling, Some(expected))
    }

    fn open_with_identity(
        path: &Path,
        ceiling: &'static RetainedByteCeiling,
        expected: Option<SpoolFileIdentity>,
    ) -> Result<Self, SpoolDecodeError> {
        let mut file = open_spool_file_no_follow(path).map_err(SpoolDecodeError::Unreadable)?;
        let metadata = file.metadata().map_err(|error| {
            SpoolDecodeError::Unreadable(format!(
                "{PLUGIN_NAME}: failed to stat spool file '{}': {error}",
                path.display()
            ))
        })?;
        if !metadata.file_type().is_file() {
            return Err(SpoolDecodeError::Unreadable(format!(
                "{PLUGIN_NAME}: spool path '{}' is not a regular file",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.nlink() != 1 {
                return Err(SpoolDecodeError::Unreadable(format!(
                    "{PLUGIN_NAME}: spool file '{}' must have exactly one hard link",
                    path.display()
                )));
            }
        }
        let identity = SpoolFileIdentity::from_metadata(&metadata);
        if expected.is_some_and(|expected| expected != identity) {
            return Err(SpoolDecodeError::Unreadable(format!(
                "{PLUGIN_NAME}: spool artifact changed file identity after bounded preflight"
            )));
        }
        let encoded_len = metadata.len();
        if encoded_len > SPOOL_MAX_ARTIFACT_BYTES {
            return Err(SpoolDecodeError::Unreadable(format!(
                "{PLUGIN_NAME}: spool file '{}' exceeds the hard {SPOOL_MAX_ARTIFACT_BYTES}-byte artifact bound",
                path.display()
            )));
        }

        let compressed = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.contains(".ndjson.zst"));
        let (decoded_limit, zstd_window_bytes, zstd_window_log) = if compressed {
            let ratio_limit = spool_decompression_limit(encoded_len);
            let declared = read_zstd_frame_content_size(&mut file, path)?;
            if let Some(declared) = declared
                && declared > SPOOL_MAX_ARTIFACT_BYTES
            {
                return Err(SpoolDecodeError::Unreadable(format!(
                    "{PLUGIN_NAME}: spool file '{}' declares a {declared}-byte decoded size above the hard {SPOOL_MAX_ARTIFACT_BYTES}-byte artifact bound",
                    path.display()
                )));
            }
            let decoded_limit = declared.map_or(ratio_limit, |size| size.min(ratio_limit));
            // A writer-produced frame declares its decoded length, allowing a
            // correspondingly tight zstd window cap. Headerless foreign frames
            // receive the ratio bound. A planted oversized window is rejected
            // by the decoder before it can allocate past this charged amount.
            let window_bytes = usize::try_from(decoded_limit)
                .unwrap_or(usize::MAX)
                .clamp(1 << 10, SPOOL_ZSTD_WINDOW_MAX_BYTES)
                .next_power_of_two();
            let window_log = usize::BITS - window_bytes.leading_zeros() - 1;
            (decoded_limit, window_bytes, window_log)
        } else {
            (encoded_len, 0, 0)
        };

        let row_capacity = usize::try_from(decoded_limit)
            .unwrap_or(usize::MAX)
            .min(SPOOL_MAX_ROW_BYTES);
        let stream_bound = row_capacity
            .checked_add(SPOOL_REPLAY_READER_BYTES)
            .and_then(|bound| {
                if compressed {
                    bound
                        .checked_add(zstd_window_bytes)?
                        .checked_add(SPOOL_ZSTD_CODEC_OVERHEAD_BYTES)
                } else {
                    Some(bound)
                }
            })
            .ok_or_else(|| {
                SpoolDecodeError::Unreadable(format!(
                    "{PLUGIN_NAME}: spool replay stream byte bound overflowed"
                ))
            })?;
        let stream_reservation = ceiling.try_acquire(stream_bound).ok_or_else(|| {
            SpoolDecodeError::CeilingExhausted(format!(
                "{PLUGIN_NAME}: spool replay deferred for '{}': {}",
                path.display(),
                PayloadMaterializationError::CeilingExhausted.reason()
            ))
        })?;

        let decoded: Box<dyn Read + Send> = if compressed {
            let mut decoder = zstd::stream::read::Decoder::new(file).map_err(|error| {
                SpoolDecodeError::Unreadable(format!(
                    "{PLUGIN_NAME}: failed to open spool file '{}' for decompression: {error}",
                    path.display()
                ))
            })?;
            decoder.window_log_max(zstd_window_log).map_err(|error| {
                SpoolDecodeError::Unreadable(format!(
                    "{PLUGIN_NAME}: spool file '{}' exceeds the bounded zstd window: {error}",
                    path.display()
                ))
            })?;
            Box::new(decoder)
        } else {
            Box::new(file)
        };

        let fixed_index_bytes = SPOOL_REPLAY_BATCH_MAX_ROWS
            .checked_mul(SPOOL_INDEX_ENTRY_BYTES)
            .ok_or_else(|| {
                SpoolDecodeError::Unreadable(format!(
                    "{PLUGIN_NAME}: spool replay batch index byte bound overflowed"
                ))
            })?;
        let fixed_worklist_bytes = SPOOL_SPLIT_WORKLIST_MAX_ENTRIES
            .checked_mul(SPOOL_INDEX_ENTRY_BYTES)
            .ok_or_else(|| {
                SpoolDecodeError::Unreadable(format!(
                    "{PLUGIN_NAME}: spool replay worklist byte bound overflowed"
                ))
            })?;
        let available_for_body = ceiling
            .max()
            .saturating_sub(stream_bound)
            .saturating_sub(fixed_index_bytes)
            .saturating_sub(fixed_worklist_bytes)
            .saturating_sub(SPOOL_DEAD_LETTER_STATE_BYTES);
        let batch_bytes = SPOOL_REPLAY_BATCH_MAX_BYTES.min(available_for_body);
        if batch_bytes < row_capacity {
            return Err(SpoolDecodeError::CeilingExhausted(format!(
                "{PLUGIN_NAME}: spool replay deferred for '{}': configured retained-byte ceiling cannot hold one bounded row and streaming batch",
                path.display()
            )));
        }

        Ok(Self {
            reader: BufReader::with_capacity(SPOOL_REPLAY_READER_BYTES, decoded),
            identity,
            ceiling,
            decoded_limit,
            decoded_bytes: 0,
            row_count: 0,
            row: Vec::with_capacity(row_capacity),
            row_capacity,
            row_ready: false,
            batch_bytes,
            batch_rows: SPOOL_REPLAY_BATCH_MAX_ROWS,
            _stream_reservation: stream_reservation,
        })
    }

    fn row_count(&self) -> usize {
        self.row_count
    }

    fn identity(&self) -> SpoolFileIdentity {
        self.identity
    }

    /// Validate the complete decoded stream before the first HTTP request.
    ///
    /// This bounded preflight prevents a valid prefix from being delivered
    /// before a late compressed-bomb, row-count, row-length, UTF-8, or JSON
    /// violation is discovered. Replay then reopens the claimed path, verifies
    /// that the new descriptor has the same file identity, and streams the
    /// already-validated rows in bounded batches.
    fn validate_to_end(&mut self) -> Result<usize, SpoolDecodeError> {
        while self.read_row()? {
            self.row.clear();
            self.row_ready = false;
        }
        Ok(self.row_count)
    }

    fn next_batch(&mut self) -> Result<Option<StreamingReplayBatch>, SpoolDecodeError> {
        let body_reservation = self.ceiling.try_acquire(self.batch_bytes).ok_or_else(|| {
            SpoolDecodeError::CeilingExhausted(format!(
                "{PLUGIN_NAME}: spool replay deferred: {}",
                PayloadMaterializationError::CeilingExhausted.reason()
            ))
        })?;
        let index_bytes = self
            .batch_rows
            .checked_mul(SPOOL_INDEX_ENTRY_BYTES)
            .ok_or_else(|| {
                SpoolDecodeError::Unreadable(format!(
                    "{PLUGIN_NAME}: spool replay batch index byte bound overflowed"
                ))
            })?;
        let index_reservation = self.ceiling.try_acquire(index_bytes).ok_or_else(|| {
            SpoolDecodeError::CeilingExhausted(format!(
                "{PLUGIN_NAME}: spool replay deferred: {}",
                PayloadMaterializationError::CeilingExhausted.reason()
            ))
        })?;
        let mut body = Vec::with_capacity(self.batch_bytes);
        let mut lines = Vec::with_capacity(self.batch_rows);

        while lines.len() < self.batch_rows {
            if !self.row_ready && !self.read_row()? {
                break;
            }
            let separator = usize::from(!lines.is_empty());
            let required = spool_replay_batch_row_charge(separator, self.row.len())?;
            if required > self.batch_bytes.saturating_sub(body.len()) {
                if lines.is_empty() {
                    spool_replay_refuse_oversized_first_row(
                        required,
                        self.batch_bytes,
                        body.len(),
                    )?;
                }
                break;
            }
            if separator != 0 {
                body.push(b'\n');
            }
            let start = body.len();
            body.extend_from_slice(&self.row);
            let end = body.len();
            lines.push((start, end));
            self.row.clear();
            self.row_ready = false;
        }

        if lines.is_empty() {
            return Ok(None);
        }
        let payload = charge_streaming_replay_batch_payload(body, body_reservation)?;
        Ok(Some(StreamingReplayBatch {
            payload,
            lines,
            _line_reservation: index_reservation,
        }))
    }

    /// Read the next non-empty JSON row into the fixed-capacity scratch buffer.
    fn read_row(&mut self) -> Result<bool, SpoolDecodeError> {
        self.row.clear();
        loop {
            let available = self.reader.fill_buf().map_err(|error| {
                SpoolDecodeError::Unreadable(format!(
                    "{PLUGIN_NAME}: failed to stream spool artifact: {error}"
                ))
            })?;
            if available.is_empty() {
                if self.row.is_empty() {
                    return Ok(false);
                }
                return self.finish_row();
            }
            let newline = available.iter().position(|byte| *byte == b'\n');
            let consumed = newline.map_or(available.len(), |offset| offset.saturating_add(1));
            let content_len = newline.unwrap_or(available.len());
            let next_decoded =
                spool_decoder_next_decoded_total(self.decoded_bytes, consumed as u64)?;
            if next_decoded > self.decoded_limit || next_decoded > SPOOL_MAX_ARTIFACT_BYTES {
                return Err(SpoolDecodeError::Unreadable(format!(
                    "{PLUGIN_NAME}: spool artifact exceeds its hard decoded-byte bound"
                )));
            }
            if content_len > self.row_capacity.saturating_sub(self.row.len()) {
                return Err(SpoolDecodeError::Unreadable(format!(
                    "{PLUGIN_NAME}: spool artifact row exceeds the hard {SPOOL_MAX_ROW_BYTES}-byte bound"
                )));
            }
            let content = spool_decoder_row_content(available, content_len)?;
            self.row.extend_from_slice(content);
            self.reader.consume(consumed);
            self.decoded_bytes = next_decoded;
            if newline.is_some() {
                if self.row.iter().all(u8::is_ascii_whitespace) {
                    self.row.clear();
                    continue;
                }
                return self.finish_row();
            }
        }
    }

    fn finish_row(&mut self) -> Result<bool, SpoolDecodeError> {
        if self.row.iter().all(u8::is_ascii_whitespace) {
            self.row.clear();
            return Ok(false);
        }
        if self.row_count >= SPOOL_MAX_ROWS_PER_ARTIFACT {
            return Err(SpoolDecodeError::Unreadable(format!(
                "{PLUGIN_NAME}: spool artifact exceeds the hard {SPOOL_MAX_ROWS_PER_ARTIFACT}-row bound"
            )));
        }
        std::str::from_utf8(&self.row).map_err(|_| {
            SpoolDecodeError::Unreadable(format!(
                "{PLUGIN_NAME}: spool artifact contains a non-UTF-8 JSONEachRow row"
            ))
        })?;
        let first = self
            .row
            .iter()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace());
        let last = self
            .row
            .iter()
            .rev()
            .copied()
            .find(|byte| !byte.is_ascii_whitespace());
        if first != Some(b'{') || last != Some(b'}') {
            return Err(SpoolDecodeError::Unreadable(format!(
                "{PLUGIN_NAME}: spool artifact JSONEachRow row is not an object"
            )));
        }
        serde_json::from_slice::<serde::de::IgnoredAny>(&self.row).map_err(|_| {
            SpoolDecodeError::Unreadable(format!(
                "{PLUGIN_NAME}: spool artifact contains malformed JSONEachRow"
            ))
        })?;
        self.row_count = spool_decoder_next_row_count(self.row_count)?;
        self.row_ready = true;
        Ok(true)
    }
}

/// Secure open of a managed spool file, preserving the raw [`std::io::Error`].
///
/// The claim protocol has to distinguish an ordinary lost-race `NotFound` from
/// every other secure-open failure, and only the typed error can do that.
fn open_spool_file_no_follow_raw(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    options.open(path)
}

fn open_spool_file_no_follow(path: &Path) -> Result<File, String> {
    open_spool_file_no_follow_raw(path).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to securely open spool file '{}': {error}",
            path.display()
        )
    })
}

/// Bytes of a zstd frame prefix that always contain the complete frame header.
///
/// A zstd frame header is at most 18 bytes (4-byte magic + 14-byte header).
const ZSTD_FRAME_HEADER_PROBE_BYTES: usize = 18;

/// Read the declared decompressed size from a zstd frame header, leaving the
/// file positioned back at byte zero for the streaming decoder.
///
/// Returns `Ok(None)` when the frame carries no content size (a foreign archive,
/// or one produced by a streaming encoder), in which case the caller falls back
/// to the ratio clamp. A corrupt header is not diagnosed here: the streaming
/// decoder reports it with its existing quarantine path.
fn read_zstd_frame_content_size(
    file: &mut File,
    path: &Path,
) -> Result<Option<u64>, SpoolDecodeError> {
    let seek_error = |error: std::io::Error| {
        SpoolDecodeError::Unreadable(format!(
            "{PLUGIN_NAME}: failed to read spool file '{}' frame header: {error}",
            path.display()
        ))
    };
    let mut header = [0u8; ZSTD_FRAME_HEADER_PROBE_BYTES];
    let mut filled = 0usize;
    while filled < header.len() {
        let Some(spare) = header.get_mut(filled..) else {
            break;
        };
        match file.read(spare) {
            Ok(0) => break,
            Ok(read) => filled = filled.saturating_add(read),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(seek_error(error)),
        }
    }
    file.seek(SeekFrom::Start(0)).map_err(seek_error)?;
    let Some(prefix) = header.get(..filled) else {
        return Ok(None);
    };
    Ok(zstd::zstd_safe::get_frame_content_size(prefix)
        .ok()
        .flatten())
}

/// Decompress one spool record, failing closed past `limit` decoded bytes.
///
/// The caller quarantines an undecodable record to `<data-name>.corrupt` rather
/// than deleting it, so a rejected archive stays on disk for operator review.
fn spool_decompression_limit(encoded_len: u64) -> u64 {
    // `clamp` cannot panic here: both bounds are constants and
    // `SPOOL_MIN_DECOMPRESSED_BYTES` (1 MiB) is far below
    // `SPOOL_MAX_ARTIFACT_BYTES` (the retained-byte ceiling).
    encoded_len
        .saturating_mul(SPOOL_MAX_DECOMPRESSION_RATIO)
        .clamp(SPOOL_MIN_DECOMPRESSED_BYTES, SPOOL_MAX_ARTIFACT_BYTES)
}

/// Make one writer-owned zstd artifact satisfy the same expansion-ratio bound
/// replay applies to untrusted files.
///
/// Zstd skippable frames are explicitly ignored by decoders but count toward
/// the on-disk encoded length. Appending a zero-filled skippable frame therefore
/// preserves the decoded JSON exactly while preventing an unusually
/// compressible legitimate batch from becoming an artifact replay would
/// quarantine. A local actor who removes the padding only makes the file fail
/// closed at replay.
fn pad_zstd_to_replay_ratio(
    buffer: &mut [u8],
    encoded_len: usize,
    decoded_len: u64,
) -> Result<usize, String> {
    let encoded_len_u64 = u64::try_from(encoded_len)
        .map_err(|_| format!("{PLUGIN_NAME}: zstd encoded length exceeds u64"))?;
    if decoded_len <= spool_decompression_limit(encoded_len_u64) {
        return Ok(encoded_len);
    }

    const SKIPPABLE_MAGIC: u32 = 0x184D_2A50;
    const SKIPPABLE_HEADER_BYTES: usize = 8;

    let required_encoded_len = decoded_len.div_ceil(SPOOL_MAX_DECOMPRESSION_RATIO);
    let required_encoded_len = usize::try_from(required_encoded_len)
        .map_err(|_| format!("{PLUGIN_NAME}: zstd ratio padding length exceeds this platform"))?;
    let final_len = required_encoded_len.max(
        encoded_len
            .checked_add(SKIPPABLE_HEADER_BYTES)
            .ok_or_else(|| format!("{PLUGIN_NAME}: zstd ratio padding length overflowed"))?,
    );
    let padding = buffer.get_mut(encoded_len..final_len).ok_or_else(|| {
        format!("{PLUGIN_NAME}: reserved zstd buffer is too small for ratio padding")
    })?;
    let payload_len = padding
        .len()
        .checked_sub(SKIPPABLE_HEADER_BYTES)
        .ok_or_else(|| format!("{PLUGIN_NAME}: zstd ratio padding header is incomplete"))?;
    let payload_len = u32::try_from(payload_len)
        .map_err(|_| format!("{PLUGIN_NAME}: zstd ratio padding payload is too large"))?;
    {
        let header = padding
            .get_mut(..SKIPPABLE_HEADER_BYTES)
            .ok_or_else(|| format!("{PLUGIN_NAME}: zstd ratio padding header is incomplete"))?;
        let magic = header
            .get_mut(..4)
            .ok_or_else(|| format!("{PLUGIN_NAME}: zstd ratio padding magic is incomplete"))?;
        magic.copy_from_slice(&SKIPPABLE_MAGIC.to_le_bytes());
        let size = header
            .get_mut(4..SKIPPABLE_HEADER_BYTES)
            .ok_or_else(|| format!("{PLUGIN_NAME}: zstd ratio padding size is incomplete"))?;
        size.copy_from_slice(&payload_len.to_le_bytes());
    }
    let payload = padding
        .get_mut(SKIPPABLE_HEADER_BYTES..)
        .ok_or_else(|| format!("{PLUGIN_NAME}: zstd ratio padding payload is missing"))?;
    payload.fill(0);
    let final_len_u64 = u64::try_from(final_len)
        .map_err(|_| format!("{PLUGIN_NAME}: padded zstd length exceeds u64"))?;
    if decoded_len > spool_decompression_limit(final_len_u64) {
        return Err(format!(
            "{PLUGIN_NAME}: zstd ratio padding did not satisfy the replay bound"
        ));
    }
    Ok(final_len)
}

/// Read at most `limit` bytes, growing geometrically but never allocating past
/// `limit`.
///
/// The caller has already reserved `limit` against the retained-byte ceiling, so
/// the buffer must not overshoot it — which rules out `read_to_end`, whose
/// amortized growth can allocate roughly twice the bytes actually read.
fn read_spool_bytes_bounded(
    mut reader: impl Read,
    limit: usize,
    path: &Path,
) -> Result<Vec<u8>, String> {
    let read_error = |error: std::io::Error| {
        format!(
            "{PLUGIN_NAME}: failed to read spool file '{}': {error}",
            path.display()
        )
    };
    let mut decoded: Vec<u8> = Vec::new();
    let mut filled = 0usize;
    loop {
        if filled == decoded.len() {
            if filled >= limit {
                // One probe byte past the bound: anything still readable means
                // the artifact exceeds the reservation, so fail closed.
                let mut probe = [0u8; 1];
                return match reader.read(&mut probe) {
                    Ok(0) => {
                        decoded.truncate(filled);
                        Ok(decoded)
                    }
                    Ok(_) => Err(format!(
                        "{PLUGIN_NAME}: spool file '{}' exceeds its {limit}-byte artifact bound",
                        path.display()
                    )),
                    Err(error) => Err(read_error(error)),
                };
            }
            let target = filled
                .max(SPOOL_DECODE_CHUNK_BYTES)
                .saturating_mul(2)
                .min(limit);
            // `reserve_exact` (not `resize`'s amortized `reserve`) keeps the
            // real capacity from overshooting `limit`, which is what the caller
            // reserved: an amortized doubling past the bound would leave the
            // buffer's true allocation undercharged.
            decoded.reserve_exact(target.saturating_sub(decoded.len()));
            decoded.resize(target, 0);
        }
        let Some(spare) = decoded.get_mut(filled..) else {
            break;
        };
        match reader.read(spare) {
            Ok(0) => break,
            Ok(read) => filled = filled.saturating_add(read),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(read_error(error)),
        }
    }
    decoded.truncate(filled);
    Ok(decoded)
}

/// Decode-only helper for external unit tests.
///
/// Reads the artifact through the same bounded [`StreamingSpoolReader`] replay
/// uses — identical size, ratio, row, UTF-8, and JSON-object checks — and
/// returns the validated rows joined by `\n`. The returned `String` outlives
/// every ceiling reservation, which is why production never uses this shape.
pub fn decode_spool_file_for_tests(path: &Path) -> Result<String, String> {
    let mut reader = StreamingSpoolReader::open(path, process_ceiling())
        .map_err(SpoolDecodeError::into_message)?;
    let mut text = String::new();
    while let Some(batch) = reader
        .next_batch()
        .map_err(SpoolDecodeError::into_message)?
    {
        let body = batch.body_range(0, batch.row_count())?;
        let rows = std::str::from_utf8(&body)
            .map_err(|_| format!("{PLUGIN_NAME}: decoded spool rows are not UTF-8"))?;
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(rows);
    }
    Ok(text)
}

#[doc(hidden)]
pub fn spool_artifact_byte_limit_for_tests() -> u64 {
    SPOOL_MAX_ARTIFACT_BYTES
}

/// Reserved capacity of the 413 split worklist.
#[doc(hidden)]
pub fn spool_split_worklist_max_entries_for_tests() -> usize {
    SPOOL_SPLIT_WORKLIST_MAX_ENTRIES
}

/// `(row_bytes, rows_per_artifact, batch_bytes, isolation_attempts)` hard
/// streaming replay limits for deterministic external regression tests.
#[doc(hidden)]
pub fn spool_streaming_limits_for_tests() -> (usize, usize, usize, usize) {
    (
        SPOOL_MAX_ROW_BYTES,
        SPOOL_MAX_ROWS_PER_ARTIFACT,
        SPOOL_REPLAY_BATCH_MAX_BYTES,
        SPOOL_REPLAY_ISOLATION_MAX_ATTEMPTS,
    )
}

/// Plant a zstd frame whose header declares `declared_size` decompressed bytes.
///
/// Used by external tests to exercise the fail-closed declared-size bound before
/// the streaming decoder is constructed. The trailing bytes are intentionally
/// not a complete frame body — header inspection happens first.
#[doc(hidden)]
pub fn encode_zstd_declaring_content_size_for_tests(declared_size: u64) -> Vec<u8> {
    // Magic (little-endian 0xFD2FB528) + Frame_Header_Descriptor with
    // FCS_Size=3 (8-byte content size) and Single_Segment=1 (no Window_Descriptor).
    let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0xE0];
    frame.extend_from_slice(&declared_size.to_le_bytes());
    frame
}

/// Fail-closed streaming spool-reader arithmetic and range probes for external
/// tests. Returns the six defensive refusal diagnostics exercised by the
/// extracted helpers that guard batch assembly and row decoding.
#[doc(hidden)]
pub fn probe_streaming_spool_reader_defensive_paths_for_tests(
    ceiling: &'static RetainedByteCeiling,
) -> Result<[String; 6], String> {
    let batch_overflow = match spool_replay_batch_row_charge(1, usize::MAX) {
        Err(SpoolDecodeError::Unreadable(message)) => message,
        _ => return Err("batch row charge probe must overflow".into()),
    };
    let single_row = match spool_replay_refuse_oversized_first_row(64, 8, 0) {
        Err(SpoolDecodeError::CeilingExhausted(message)) => message,
        _ => return Err("single-row batch defer probe must refuse".into()),
    };
    let reservation = ceiling.try_acquire(8).ok_or_else(|| {
        PayloadMaterializationError::CeilingExhausted
            .reason()
            .to_string()
    })?;
    let mut body = Vec::with_capacity(64);
    body.extend_from_slice(b"probe");
    let payload_charge = match charge_streaming_replay_batch_payload(body, reservation) {
        Err(SpoolDecodeError::Unreadable(message)) => message,
        _ => return Err("batch payload charge probe must refuse".into()),
    };
    let decoded_overflow = match spool_decoder_next_decoded_total(u64::MAX, 1) {
        Err(SpoolDecodeError::Unreadable(message)) => message,
        _ => return Err("decoded-byte total probe must overflow".into()),
    };
    let buffer_range = match spool_decoder_row_content(b"short", 16) {
        Err(SpoolDecodeError::Unreadable(message)) => message,
        _ => return Err("decoder buffer-range probe must refuse".into()),
    };
    let row_count = match spool_decoder_next_row_count(usize::MAX) {
        Err(SpoolDecodeError::Unreadable(message)) => message,
        _ => return Err("row-count probe must overflow".into()),
    };
    Ok([
        batch_overflow,
        single_row,
        payload_charge,
        decoded_overflow,
        buffer_range,
        row_count,
    ])
}

/// Fail-closed `StreamingReplayBatch::body_range` probes for external tests.
///
/// Returns the three refusal diagnostics for an empty range, an out-of-range
/// start, and an inverted retained byte range.
#[doc(hidden)]
pub fn probe_streaming_replay_batch_range_errors_for_tests(
    ceiling: &'static RetainedByteCeiling,
) -> Result<[String; 3], String> {
    let payload = materialize_reserved_payload(ceiling, 64, |writer| {
        writer
            .write_all(b"{\"a\":1}\n{\"b\":2}")
            .map_err(|error| error.to_string())
    })
    .map_err(|error| error.reason().to_string())?;
    let index_reservation = ceiling
        .try_acquire(2usize.saturating_mul(SPOOL_INDEX_ENTRY_BYTES))
        .ok_or_else(|| {
            PayloadMaterializationError::CeilingExhausted
                .reason()
                .to_string()
        })?;
    let batch = StreamingReplayBatch {
        payload,
        lines: vec![(0, 7), (8, 15)],
        _line_reservation: index_reservation,
    };
    let empty = batch
        .body_range(0, 0)
        .expect_err("empty batch ranges must fail closed");
    let out_of_range = batch
        .body_range(8, 9)
        .expect_err("out-of-range batch starts must fail closed");

    let mismatched_payload = materialize_reserved_payload(ceiling, 64, |writer| {
        writer
            .write_all(b"{\"a\":1}\n{\"b\":2}")
            .map_err(|error| error.to_string())
    })
    .map_err(|error| error.reason().to_string())?;
    let mismatched_index = ceiling
        .try_acquire(2usize.saturating_mul(SPOOL_INDEX_ENTRY_BYTES))
        .ok_or_else(|| {
            PayloadMaterializationError::CeilingExhausted
                .reason()
                .to_string()
        })?;
    let mismatched_batch = StreamingReplayBatch {
        payload: mismatched_payload,
        // Byte end precedes byte start — structurally impossible for a real
        // decoder, so the range validator must refuse it.
        lines: vec![(10, 7), (8, 15)],
        _line_reservation: mismatched_index,
    };
    let inverted = mismatched_batch
        .body_range(0, 1)
        .expect_err("inverted batch byte ranges must fail closed");
    Ok([empty, out_of_range, inverted])
}

/// Replace a validated spool pathname before the replay open and return the
/// fail-closed diagnostic. External tests use this to prove the two-pass reader
/// cannot deliver a different same-shape artifact through a path swap.
#[doc(hidden)]
pub fn probe_streaming_replay_path_swap_for_tests(
    path: &Path,
    replacement: &Path,
    ceiling: &'static RetainedByteCeiling,
) -> Result<String, String> {
    let mut preflight =
        StreamingSpoolReader::open(path, ceiling).map_err(SpoolDecodeError::into_message)?;
    preflight
        .validate_to_end()
        .map_err(SpoolDecodeError::into_message)?;
    let validated_identity = preflight.identity();
    fs::rename(replacement, path).map_err(|error| {
        format!("{PLUGIN_NAME}: failed to replace preflight path in replay identity probe: {error}")
    })?;
    drop(preflight);
    match StreamingSpoolReader::open_matching(path, ceiling, validated_identity) {
        Err(SpoolDecodeError::Unreadable(error)) => Ok(error),
        Err(SpoolDecodeError::CeilingExhausted(error)) => Err(error),
        Ok(_) => Err(format!(
            "{PLUGIN_NAME}: replay identity probe accepted a replaced spool artifact"
        )),
    }
}

/// Attempt to publish a dead-letter payload writer that never received a row.
///
/// External tests only: proves the empty-publish refusal keeps the authoritative
/// source claim intact rather than inventing an empty rejected artifact.
#[doc(hidden)]
pub fn probe_empty_dead_letter_publish_for_tests(
    spool: &SpoolManager,
    source_path: &Path,
) -> Result<(), String> {
    let pinned = pin_dead_letter_claim_identity_for_tests(source_path);
    probe_empty_dead_letter_publish_with_identity_for_tests(spool, source_path, &pinned)
}

/// Attempt an empty dead-letter publish against an identity pinned earlier.
///
/// Open runs its destructive prior-sibling cleanup and the publish then refuses
/// the empty payload, so whatever survives this call is exactly what `open`'s
/// authorization decided.
#[doc(hidden)]
pub fn probe_empty_dead_letter_publish_with_identity_for_tests(
    spool: &SpoolManager,
    source_path: &Path,
    pinned: &PinnedClaimIdentityForTests,
) -> Result<(), String> {
    let authority = DeadLetterHandoffAuthority::uncredited(&pinned.0);
    let writer = DeadLetterPayloadWriter::open(spool, source_path, authority)
        .map_err(ClaimMutationError::into_message)?;
    writer
        .publish(spool, authority)
        .map(|_| ())
        .map_err(ClaimMutationError::into_message)
}

/// Opaque pinned replay-claim artifact for external tests.
///
/// Replay pins this from the descriptor its bounded preflight validated and
/// keeps it open for the whole handoff. Tests pin it from the live claim
/// pathname *before* staging a substitution, so the probe seams below carry the
/// same authorization capability production does.
#[doc(hidden)]
#[allow(dead_code)] // external unit tests only
pub struct PinnedClaimIdentityForTests(PinnedClaimArtifact);

/// Pin the exact regular file currently at `path`, holding its descriptor open.
///
/// A pathname that is missing or not a regular file yields the unpinned state,
/// which authorizes no destructive step at all.
#[doc(hidden)]
pub fn pin_dead_letter_claim_identity_for_tests(path: &Path) -> PinnedClaimIdentityForTests {
    PinnedClaimIdentityForTests(PinnedClaimArtifact::pin_path(path))
}

/// Publish one production-format dead-letter payload through the real streamed
/// append/admission protocol. External concurrency tests use this to isolate
/// the filesystem transaction from HTTP failure classification.
#[doc(hidden)]
pub fn publish_dead_letter_payload_for_tests(
    spool: &SpoolManager,
    source_path: &Path,
    row: &[u8],
) -> Result<PathBuf, String> {
    let pinned = PinnedClaimArtifact::pin_path(source_path);
    publish_dead_letter_payload_inner_for_tests(spool, source_path, &pinned, row, None)
        .map(|(path, _)| path)
}

/// Publish one production-format dead-letter payload for a live replay claim,
/// carrying that claim's real authority — pinned artifact *and* whichever
/// namespace-wide source credit it actually won.
///
/// This is the streamed open/append/publish protocol production runs, driven
/// from a claim the production claim path produced. External concurrency tests
/// use it to prove that two managers sharing one namespace cannot both spend
/// source-replacement capacity.
#[doc(hidden)]
pub fn publish_dead_letter_payload_for_claim_for_tests(
    spool: &SpoolManager,
    claim: &SpoolClaimHandle,
    row: &[u8],
) -> Result<PathBuf, String> {
    let batch = single_row_replay_batch_for_tests(spool, row)?;
    let authority = claim.handoff_authority();
    let mut writer = DeadLetterPayloadWriter::open(spool, claim.path(), authority)
        .map_err(ClaimMutationError::into_message)?;
    writer
        .append_batch(spool, authority, &batch, &[0])
        .map_err(ClaimMutationError::into_message)?;
    writer
        .publish(spool, authority)
        .map(|published| published.path)
        .map_err(ClaimMutationError::into_message)
}

/// Re-derive spendable dead-letter source-credit bytes exactly as admission does.
///
/// External tests use this to prove the capacity fail-closed paths independently
/// of claim-pathname authorization. The credit is capacity, never authority: a
/// reservation still held in memory grants `0` once the durable record, the
/// coordination inode, the claim pathname, or the pinned artifact no longer
/// re-proves the spend. Production callers always pair this check with
/// [`SpoolManager::require_live_claim`]; the probe deliberately does not, so a
/// regression that collapses capacity checks into authorization alone cannot
/// hide behind an earlier Unauthorized return.
#[doc(hidden)]
pub fn probe_dead_letter_source_credit_bytes_for_tests(
    spool: &SpoolManager,
    claim_path: &Path,
    claim: &SpoolClaimHandle,
) -> u64 {
    spool.source_credit_bytes(claim_path, claim.handoff_authority())
}

/// Publish one dead-letter payload against an identity pinned earlier,
/// optionally planting an accounted prior final between append and publish.
///
/// External tests use this to model same-UID substitution: pin the live claim,
/// replace the claim pathname with a different regular file, then attempt to
/// publish. Both explicit cleanup and the final replacing rename must refuse the
/// substitute before the optional prior payload is planted.
#[doc(hidden)]
pub fn publish_dead_letter_payload_with_identity_for_tests(
    spool: &SpoolManager,
    source_path: &Path,
    pinned: &PinnedClaimIdentityForTests,
    row: &[u8],
    prior_payload: Option<&[u8]>,
) -> Result<(PathBuf, SpoolStats), String> {
    publish_dead_letter_payload_inner_for_tests(spool, source_path, &pinned.0, row, prior_payload)
}

/// Publish a dead-letter payload after planting an accounted prior final.
///
/// `DeadLetterPayloadWriter::open` clears prior siblings before creating the
/// temp, so the successful `account_sub` on publish only runs when a prior
/// final appears between open and publish. External tests use this seam to
/// prove that replace decrements spool usage by the replaced length.
///
/// Returns the published path and the usage snapshot taken after the prior was
/// planted and accounted, immediately before publish replaces it.
#[doc(hidden)]
pub fn publish_dead_letter_payload_replacing_prior_for_tests(
    spool: &SpoolManager,
    source_path: &Path,
    row: &[u8],
    prior_payload: &[u8],
) -> Result<(PathBuf, SpoolStats), String> {
    let pinned = PinnedClaimArtifact::pin_path(source_path);
    publish_dead_letter_payload_inner_for_tests(
        spool,
        source_path,
        &pinned,
        row,
        Some(prior_payload),
    )
}

/// Reserve and build the one-row streaming batch every dead-letter probe feeds
/// through the real append protocol.
fn single_row_replay_batch_for_tests(
    spool: &SpoolManager,
    row: &[u8],
) -> Result<StreamingReplayBatch, String> {
    if row.is_empty() || row.len() > SPOOL_MAX_ROW_BYTES {
        return Err(format!(
            "{PLUGIN_NAME}: dead-letter append probe row is outside the hard row bound"
        ));
    }
    let payload = materialize_reserved_payload(spool.ceiling, row.len(), |writer| {
        writer.write_all(row).map_err(|error| error.to_string())
    })
    .map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to materialize dead-letter append probe: {}",
            error.reason()
        )
    })?;
    let line_reservation = spool
        .ceiling
        .try_acquire(SPOOL_INDEX_ENTRY_BYTES)
        .ok_or_else(|| {
            format!("{PLUGIN_NAME}: dead-letter append probe could not reserve its row index")
        })?;
    Ok(StreamingReplayBatch {
        payload,
        lines: vec![(0, row.len())],
        _line_reservation: line_reservation,
    })
}

/// Stage of one dead-letter payload handoff at which an external test stages
/// hostile interference with the claim pathname.
///
/// Every stage re-proves the claim independently, so interference staged
/// *between* two stages is the only way to show the later stage is bound on its
/// own rather than inheriting the earlier stage's proof. Production reaches the
/// same interleavings across bounded replay batches and across the streaming /
/// finalization boundary.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadLetterHandoffStageForTests {
    /// After the writer opened its temp, before the first row is admitted or
    /// appended.
    BeforeAppend,
    /// After the row was appended, before the completed temp is published.
    BeforePublish,
}

/// Drive one dead-letter payload handoff through the production
/// open/append/publish protocol, running `interfere` at `stage`.
///
/// The claim is pinned before any interference, exactly as replay pins it before
/// the initial claim rename, so the probe carries the same authorization
/// capability production does.
#[doc(hidden)]
pub fn probe_dead_letter_handoff_interference_for_tests(
    spool: &SpoolManager,
    source_path: &Path,
    row: &[u8],
    stage: DeadLetterHandoffStageForTests,
    interfere: &dyn Fn(&Path),
) -> Result<PathBuf, String> {
    let batch = single_row_replay_batch_for_tests(spool, row)?;
    let pinned = PinnedClaimArtifact::pin_path(source_path);
    let authority = DeadLetterHandoffAuthority::uncredited(&pinned);
    let mut writer = DeadLetterPayloadWriter::open(spool, source_path, authority)
        .map_err(ClaimMutationError::into_message)?;
    if stage == DeadLetterHandoffStageForTests::BeforeAppend {
        interfere(source_path);
    }
    writer
        .append_batch(spool, authority, &batch, &[0])
        .map_err(ClaimMutationError::into_message)?;
    if stage == DeadLetterHandoffStageForTests::BeforePublish {
        interfere(source_path);
    }
    let published = writer
        .publish(spool, authority)
        .map_err(ClaimMutationError::into_message)?;
    Ok(published.path)
}

fn publish_dead_letter_payload_inner_for_tests(
    spool: &SpoolManager,
    source_path: &Path,
    pinned: &PinnedClaimArtifact,
    row: &[u8],
    prior_payload: Option<&[u8]>,
) -> Result<(PathBuf, SpoolStats), String> {
    let batch = single_row_replay_batch_for_tests(spool, row)?;
    let authority = DeadLetterHandoffAuthority::uncredited(pinned);
    let mut writer = DeadLetterPayloadWriter::open(spool, source_path, authority)
        .map_err(ClaimMutationError::into_message)?;
    writer
        .append_batch(spool, authority, &batch, &[0])
        .map_err(ClaimMutationError::into_message)?;
    if let Some(prior) = prior_payload {
        let (_, final_path) = dead_letter_payload_paths(spool, source_path)?;
        fs::write(&final_path, prior).map_err(|error| {
            format!(
                "{PLUGIN_NAME}: failed to plant prior dead-letter payload '{}': {error}",
                final_path.display()
            )
        })?;
        spool.usage.account_add(1, prior.len() as u64);
    }
    let accounted_before_publish = spool.cached_stats();
    let path = writer
        .publish(spool, authority)
        .map_err(ClaimMutationError::into_message)?
        .path;
    Ok((path, accounted_before_publish))
}

/// Publish one production-format dead-letter metadata record for an already
/// published payload. External tests use this with
/// [`publish_dead_letter_payload_for_tests`] to prove a non-live claim refuses
/// metadata publication before any existing sibling can be replaced.
///
/// Callers pass the payload bytes they already published so this probe does not
/// re-stat or re-read the on-disk file solely to rebuild the metadata record.
#[doc(hidden)]
pub fn write_dead_letter_meta_for_tests(
    spool: &SpoolManager,
    source_path: &Path,
    payload_path: &Path,
    payload: &[u8],
    rejected_rows: usize,
) -> Result<PathBuf, String> {
    let pinned = pin_dead_letter_claim_identity_for_tests(source_path);
    write_dead_letter_meta_with_identity_for_tests(
        spool,
        source_path,
        &pinned,
        payload_path,
        payload,
        rejected_rows,
    )
}

/// Publish dead-letter metadata against an identity pinned earlier.
///
/// Companion to [`publish_dead_letter_payload_with_identity_for_tests`] for the
/// substitution model: a claim pathname holding a different regular file must
/// not authorize unlinking a completed `.rejected.meta` sibling.
#[doc(hidden)]
pub fn write_dead_letter_meta_with_identity_for_tests(
    spool: &SpoolManager,
    source_path: &Path,
    pinned: &PinnedClaimIdentityForTests,
    payload_path: &Path,
    payload: &[u8],
    rejected_rows: usize,
) -> Result<PathBuf, String> {
    let payload_file = payload_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            format!("{PLUGIN_NAME}: dead-letter meta probe has an invalid payload filename")
        })?
        .to_string();
    let payload_bytes = payload.len() as u64;
    let payload_sha256 = {
        let mut hasher = crate::fips::approved::Sha256::new();
        hasher.update(payload);
        hex::encode(hasher.finalize())
    };
    let outcomes = [DeadLetterOutcomeMeta {
        reason: DeadLetterReason::PermanentHttp.as_str(),
        http_status: Some(400),
        row_count: rejected_rows,
    }];
    let meta = DeadLetterMeta {
        rejected_rows,
        outcomes: &outcomes,
        quarantined_at_unix: unix_timestamp_seconds(),
        payload_file,
        payload_bytes,
        payload_sha256,
    };
    write_dead_letter_meta(
        spool,
        source_path,
        DeadLetterHandoffAuthority::uncredited(&pinned.0),
        &meta,
    )
    .map_err(ClaimMutationError::into_message)
}

/// Bytes one spool line-index / worklist entry occupies.
#[doc(hidden)]
pub fn spool_index_entry_bytes_for_tests() -> usize {
    SPOOL_INDEX_ENTRY_BYTES
}

/// Deterministic compact-recovery probe for external unit tests.
///
/// Builds a [`CompactSnapshotRecovery`] that owns `events` under a reservation
/// against `ceiling`, runs one retry that cannot reach a spool, and reports
/// `(reserved_bound, held_after_failed_retry, pending_events_after_failed_retry,
/// ceiling_used_after_drop)`.
///
/// This is the ownership contract compaction relies on: the retry never clones
/// the pending set, a failed retry restores every pending delta, and the
/// reservation is released exactly once when the recovery is dropped.
#[doc(hidden)]
pub fn probe_compact_recovery_retry_for_tests(
    ceiling: &'static RetainedByteCeiling,
    events: Vec<ChargeEvent>,
) -> Result<(usize, usize, usize, usize), String> {
    let retained_bytes = events
        .iter()
        .map(charge_event_retained_bytes)
        .fold(0usize, usize::saturating_add);
    let reservation = GrowableProcessReservation::new(ceiling);
    if !reservation.try_grow(retained_bytes) {
        return Err(format!(
            "{PLUGIN_NAME}: {}",
            PayloadMaterializationError::CeilingExhausted.reason()
        ));
    }
    let recovery = CompactSnapshotRecovery {
        generation: 1,
        plugin_config_id: Arc::from("probe"),
        attempt_lock: Mutex::new(()),
        events: Mutex::new(events),
        retained_bytes,
        _reservation: reservation,
        closed_at: Instant::now(),
        // No spool: `try_spool` must fail and restore every pending delta.
        spool: None,
        metrics: Arc::new(SinkMetrics::default()),
    };
    let durable = recovery.try_spool();
    if durable {
        return Err(format!(
            "{PLUGIN_NAME}: probe expected a failed compact recovery handoff"
        ));
    }
    let held = ceiling.used();
    let pending = match recovery.events.lock() {
        Ok(guard) => guard.len(),
        Err(poisoned) => poisoned.into_inner().len(),
    };
    drop(recovery);
    Ok((retained_bytes, held, pending, ceiling.used()))
}

/// Outcome of [`probe_shared_spool_batch_clone_for_tests`].
///
/// External tests assert the shared-owner `SpoolJob::Events` recovery: a
/// duplicate ChargeEvent payload is reserved against the injected ceiling
/// before cloning, held through the blocking write, released on completion, or
/// refused without writing when the ceiling cannot admit the clone. Production
/// injects the process ceiling.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct SharedSpoolBatchCloneProbe {
    pub clone_bytes: usize,
    pub ceiling_used_baseline: usize,
    /// Injected-ceiling usage while BeforeWrite ran with the clone reservation
    /// still held. `None` when the ceiling refused the clone.
    pub ceiling_used_while_clone_held: Option<usize>,
    pub ceiling_used_after: usize,
    pub jobs_written: u64,
    pub jobs_lost: u64,
    pub durable_owned_files: usize,
}

/// Drive one shared-owner `SpoolJob::Events` recovery through the live delivery
/// worker.
///
/// The probe retains an extra `Arc` handle so `Arc::try_unwrap` fails — the
/// exceptional path that reserves before cloning. `clone_ceiling` is injected
/// into the real delivery worker, allowing external tests to exercise both
/// admission and refusal without perturbing the process-global ceiling.
/// Installs a spool write hook, so it exists only with `test-support`.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub async fn probe_shared_spool_batch_clone_for_tests(
    spool: Arc<SpoolManager>,
    events: Vec<ChargeEvent>,
    clone_ceiling: &'static RetainedByteCeiling,
) -> SharedSpoolBatchCloneProbe {
    let clone_bytes = events
        .iter()
        .map(charge_event_retained_bytes)
        .fold(0usize, usize::saturating_add);

    let budget = ByteBudget::new(
        PLUGIN_NAME,
        MAX_CHARGE_EVENT_BYTES.saturating_mul(events.len().max(1)),
    );
    let mut queued = Vec::with_capacity(events.len());
    for event in events {
        let retained = charge_event_retained_bytes(&event);
        let lease = budget
            .try_acquire(retained)
            .expect("shared spool clone probe must lease queued events");
        queued.push(QueuedChargeEvent {
            event,
            lease,
            accounting: None,
        });
    }
    let shared = Arc::new(queued);
    // Retain a second handle for the whole probe so try_unwrap takes the Err path.
    let retained_handle = Arc::clone(&shared);

    let ceiling_used_baseline = clone_ceiling.used();

    struct ClearHook;
    impl Drop for ClearHook {
        fn drop(&mut self) {
            set_spool_write_hook_for_tests(None);
        }
    }
    let _clear_hook = ClearHook;
    let held_sample = Arc::new(AtomicUsize::new(usize::MAX));
    let hook_root = spool.namespace_root_for_tests().to_path_buf();
    let sample = Arc::clone(&held_sample);
    set_spool_write_hook_for_tests(Some(Arc::new(move |point, namespace_root| {
        if point != SpoolWriteHookPoint::BeforeWrite {
            return;
        }
        if !namespace_root.starts_with(&hook_root) {
            return;
        }
        // clone_reservation is still live inside spawn_blocking until after
        // write_events returns, so BeforeWrite observes the charged clone.
        sample.store(clone_ceiling.used(), Ordering::SeqCst);
    })));

    let metrics = Arc::new(SinkMetrics::default());
    let (commit_tx, commit_rx) = watch::channel(false);
    let delivery = start_spool_delivery_with_clone_ceiling(
        Arc::clone(&spool),
        Arc::clone(&metrics),
        8,
        commit_rx,
        clone_ceiling,
    );
    let _ = commit_tx.send(true);

    assert!(
        delivery.try_enqueue(shared),
        "{PLUGIN_NAME}: shared spool clone probe failed to enqueue"
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while delivery.pending_jobs() > 0 {
        assert!(
            Instant::now() < deadline,
            "{PLUGIN_NAME}: shared spool clone probe timed out waiting for delivery"
        );
        tokio::task::yield_now().await;
    }

    let ceiling_used_after = clone_ceiling.used();
    let ceiling_used_while_clone_held = {
        let sampled = held_sample.load(Ordering::SeqCst);
        if sampled == usize::MAX {
            None
        } else {
            Some(sampled)
        }
    };
    let jobs_written = metrics.spool_jobs_written_total.load(Ordering::Relaxed);
    let jobs_lost = metrics.spool_jobs_lost_total.load(Ordering::Relaxed);
    let durable_owned_files = spool
        .list_owned_spool_files_for_tests()
        .expect("shared spool clone probe must list owned files")
        .len();

    delivery.worker.abort();
    // Keep the retained handle alive through abort so strong_count stayed > 1
    // for the entire worker recovery window.
    drop(retained_handle);

    SharedSpoolBatchCloneProbe {
        clone_bytes,
        ceiling_used_baseline,
        ceiling_used_while_clone_held,
        ceiling_used_after,
        jobs_written,
        jobs_lost,
        durable_owned_files,
    }
}

/// Opaque compact-recovery handle for deterministic external concurrency tests.
#[doc(hidden)]
#[allow(dead_code)]
pub struct CompactRecoveryProbe {
    recovery: CompactSnapshotRecovery,
}

#[allow(dead_code)]
impl CompactRecoveryProbe {
    /// Run one synchronous retry through the production take/write/restore path.
    #[doc(hidden)]
    pub fn try_spool_for_tests(&self) -> bool {
        self.recovery.try_spool()
    }

    /// Pending deltas currently owned by the recovery.
    #[doc(hidden)]
    pub fn pending_len_for_tests(&self) -> usize {
        match self.recovery.events.lock() {
            Ok(guard) => guard.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }
}

/// Build a compact recovery backed by a real spool for deterministic external
/// concurrency tests.
#[doc(hidden)]
pub fn compact_recovery_probe_for_tests(
    ceiling: &'static RetainedByteCeiling,
    events: Vec<ChargeEvent>,
    spool: SpoolManager,
) -> Result<CompactRecoveryProbe, String> {
    let retained_bytes = events
        .iter()
        .map(charge_event_retained_bytes)
        .fold(0usize, usize::saturating_add);
    let reservation = GrowableProcessReservation::new(ceiling);
    if !reservation.try_grow(retained_bytes) {
        return Err(format!(
            "{PLUGIN_NAME}: {}",
            PayloadMaterializationError::CeilingExhausted.reason()
        ));
    }
    Ok(CompactRecoveryProbe {
        recovery: CompactSnapshotRecovery {
            generation: 1,
            plugin_config_id: Arc::from("concurrency-probe"),
            attempt_lock: Mutex::new(()),
            events: Mutex::new(events),
            retained_bytes,
            _reservation: reservation,
            closed_at: Instant::now(),
            spool: Some(Arc::new(spool)),
            metrics: Arc::new(SinkMetrics::default()),
        },
    })
}

#[doc(hidden)]
pub fn spool_decompression_limit_for_tests(encoded_len: u64) -> u64 {
    spool_decompression_limit(encoded_len)
}

#[doc(hidden)]
pub async fn replay_spool_once_for_tests(
    spool: &SpoolManager,
    insert_url: &str,
) -> Result<(), String> {
    replay_spool_once_with_batch_size_for_tests(spool, insert_url, default_batch_size()).await
}

#[doc(hidden)]
pub async fn replay_spool_once_with_batch_size_for_tests(
    spool: &SpoolManager,
    insert_url: &str,
    batch_size: usize,
) -> Result<(), String> {
    replay_spool_once_with_ceiling_for_tests(spool, insert_url, batch_size, process_ceiling()).await
}

/// Replay one tick against a test-owned retained-byte ceiling, so ownership and
/// refusal assertions stay exact while other tests in the same binary reserve
/// against the process-global counter.
#[doc(hidden)]
pub async fn replay_spool_once_with_ceiling_for_tests(
    spool: &SpoolManager,
    insert_url: &str,
    batch_size: usize,
    ceiling: &'static RetainedByteCeiling,
) -> Result<(), String> {
    let flush_config = replay_flush_config_for_tests(spool, insert_url, ceiling);
    replay_spool_once(spool, &flush_config, batch_size.max(1)).await
}

/// Replay one tick exactly as the production replayer schedules it: on the
/// blocking pool, cancellable by dropping the returned future.
#[doc(hidden)]
#[allow(dead_code)]
pub async fn replay_spool_tick_off_worker_for_tests(
    spool: Arc<SpoolManager>,
    insert_url: &str,
) -> Result<(), String> {
    let flush_config = Arc::new(replay_flush_config_for_tests(
        &spool,
        insert_url,
        process_ceiling(),
    ));
    replay_spool_tick_off_worker(spool, flush_config, default_batch_size()).await
}

fn replay_flush_config_for_tests(
    spool: &SpoolManager,
    insert_url: &str,
    ceiling: &'static RetainedByteCeiling,
) -> ClickHouseFlushConfig {
    ClickHouseFlushConfig {
        http: ClickHouseHttpClient::Dedicated(DedicatedPluginClient::fixed(reqwest::Client::new())),
        insert_url: insert_url.to_string(),
        redacted_insert_url: redacted_endpoint_url_str(insert_url),
        username: None,
        password: None,
        timeout: Duration::from_secs(5),
        metrics: Arc::clone(&spool.metrics),
        ceiling,
        projection: spool.projection.clone(),
    }
}

/// Deterministic body-materialization probe for external unit tests.
///
/// Returns `(reserved_bound, ceiling_used_while_body_held, ceiling_used_after_drop)`,
/// or `Err` when the ceiling refused the body before it was serialized.
#[doc(hidden)]
pub fn probe_charge_body_materialization_for_tests(
    ceiling: &'static RetainedByteCeiling,
    batch: &[ChargeEvent],
) -> Result<(usize, usize, usize), String> {
    probe_charge_body_materialization_with_projection_for_tests(ceiling, batch, None)
}

/// [`probe_charge_body_materialization_for_tests`] under a compiled projection,
/// so a schema's reservation bound can be asserted to still precede — and cover
/// — the projected serialization.
#[doc(hidden)]
pub fn probe_charge_body_materialization_with_projection_for_tests(
    ceiling: &'static RetainedByteCeiling,
    batch: &[ChargeEvent],
    projection: Option<Arc<ChargeEventProjection>>,
) -> Result<(usize, usize, usize), String> {
    let metrics = Arc::new(SinkMetrics::default());
    let cfg = ClickHouseFlushConfig {
        http: ClickHouseHttpClient::Dedicated(DedicatedPluginClient::fixed(reqwest::Client::new())),
        insert_url: "http://127.0.0.1/".to_string(),
        redacted_insert_url: "http://127.0.0.1/redacted".to_string(),
        username: None,
        password: None,
        timeout: Duration::from_secs(1),
        metrics,
        ceiling,
        projection: projection.clone(),
    };
    // The same borrowed-event instantiation `send_batch` delivers through.
    let events: Vec<&ChargeEvent> = batch.iter().collect();
    let bound = charge_body_byte_bound(&events, projection.as_deref())
        .ok_or_else(|| format!("{PLUGIN_NAME}: bound overflowed"))?;
    let body = materialize_charge_body(&cfg, &events)?;
    let held = ceiling.used();
    drop(body);
    Ok((bound, held, ceiling.used()))
}

#[doc(hidden)]
pub fn classify_clickhouse_http_status_for_tests(status: u16) -> &'static str {
    // Status-only helper for non-success paths. HTTP 200/204 durable success
    // additionally requires a complete empty acknowledgement body with no
    // exception header; see classify_clickhouse_acknowledgement_for_tests.
    match status {
        200 | 204 => "delivered",
        413 => "payload_too_large",
        401 | 403 | 408 | 429 => "retryable",
        code if (500..600).contains(&code) => "retryable",
        code if (400..500).contains(&code) => "permanent",
        _ => "retryable",
    }
}

/// Classify a ClickHouse acknowledgement the same way production delivery does.
///
/// `body = None` models an incomplete/ambiguous drain. `body = Some(b"")` is the
/// durable success shape for HTTP 200/204. Exception markers and
/// `X-ClickHouse-Exception-Code` never appear in returned labels or messages
/// beyond bounded reason classes.
#[doc(hidden)]
pub fn classify_clickhouse_acknowledgement_for_tests(
    status: u16,
    body: Option<&[u8]>,
    has_exception_code_header: bool,
) -> &'static str {
    classify_clickhouse_acknowledgement_with_header_for_tests(
        status,
        body,
        has_exception_code_header.then_some(""),
    )
}

/// [`classify_clickhouse_acknowledgement_for_tests`] with an explicit
/// `X-ClickHouse-Exception-Code` header value (`None` = header absent), so the
/// transient/permanent exception-code split is covered for both carriers.
#[doc(hidden)]
pub fn classify_clickhouse_acknowledgement_with_header_for_tests(
    status: u16,
    body: Option<&[u8]>,
    exception_code_header: Option<&str>,
) -> &'static str {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let exception_header =
        exception_code_header.map(|value| clickhouse_exception_from_header_value(value.as_bytes()));
    let ack = match body {
        Some(bytes) => ClickHouseAckRead::Complete {
            byte_len: bytes.len() as u64,
            exception: body_clickhouse_exception(bytes),
        },
        None => ClickHouseAckRead::Incomplete {
            kind: ClickHouseAckIncomplete::TransportFailure,
        },
    };
    let metrics = Arc::new(SinkMetrics::default());
    let cfg = ClickHouseFlushConfig {
        http: ClickHouseHttpClient::Dedicated(DedicatedPluginClient::fixed(reqwest::Client::new())),
        insert_url: "http://127.0.0.1/".to_string(),
        redacted_insert_url: "http://127.0.0.1/redacted".to_string(),
        username: None,
        password: None,
        timeout: Duration::from_secs(1),
        metrics,
        ceiling: process_ceiling(),
        projection: None,
    };
    classify_clickhouse_delivery(
        &cfg,
        status,
        ack,
        exception_header,
        1,
        Duration::from_millis(1),
    )
    .label()
}

#[doc(hidden)]
pub fn clickhouse_insert_url_for_tests(config: &ApiChargebackSinkConfig) -> Result<String, String> {
    let base = Url::parse(&config.clickhouse.url)
        .map_err(|err| format!("invalid ClickHouse URL: {err}"))?;
    Ok(build_insert_url(&base, &config.clickhouse))
}

#[doc(hidden)]
pub fn write_private_file_atomically_for_tests(
    tmp_path: &Path,
    final_path: &Path,
    bytes: &[u8],
    ownership: SpoolFinalOwnership,
) -> Result<(), String> {
    let ops = SpoolFsOps::REAL;
    write_private_file_atomically_with_ops(tmp_path, final_path, bytes, ops, ownership)
}

/// Exercise the durable-write contract with one step forced to fail.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn write_private_file_atomically_with_fault_for_tests(
    tmp_path: &Path,
    final_path: &Path,
    bytes: &[u8],
    fault: SpoolFsFault,
    ownership: SpoolFinalOwnership,
) -> Result<(), String> {
    let ops = SpoolFsOps::with_fault(fault);
    write_private_file_atomically_with_ops(tmp_path, final_path, bytes, ops, ownership)
}

fn write_private_file_atomically_with_ops(
    tmp_path: &Path,
    final_path: &Path,
    bytes: &[u8],
    ops: SpoolFsOps,
    ownership: SpoolFinalOwnership,
) -> Result<(), String> {
    // The temp writer descriptor stays open across this attempt's rename and
    // parent-directory fsync, so rollback holds a capability rather than a
    // snapshot: while it lives the kernel cannot recycle its device/inode. The
    // caller's namespace lock excludes cooperating writers while rollback
    // compares that stable identity and unlinks the pathname. The descriptor is
    // released when this function returns, after every rollback decision below
    // has been taken.
    let mut progress = AtomicWriteProgress::default();
    let result =
        write_private_file_atomically_inner(tmp_path, final_path, bytes, ops, &mut progress);
    let Err(primary_error) = result else {
        return Ok(());
    };

    // Keep quota accounting honest and make rollback as durable as the
    // filesystem permits after a failed write, rename, or directory sync. A
    // second real parent-directory fsync persists successful cleanup even when
    // the injected or first production sync failed. If cleanup itself cannot be
    // completed, preserve that evidence in the returned error rather than
    // claiming a guaranteed rollback.
    let mut cleanup_errors = Vec::new();
    // Every temp this helper is given is derived from a name only this attempt
    // can be writing: a fresh ULID for data batches, the
    // `*.write-<process_tag>-<generation>.tmp` attribution for the shared
    // manifest, and the claimed source artifact's ULID for dead-letter metadata.
    // Unlinking it can therefore only discard this attempt's own bytes.
    match fs::remove_file(tmp_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => cleanup_errors.push(format!(
            "failed to remove rollback path '{}': {error}",
            tmp_path.display()
        )),
    }
    // `final_path`, unlike the temp, is not always this attempt's to delete.
    //
    // For a [`SpoolFinalOwnership::Unique`] name — a ULID-derived data batch or
    // its dead-letter metadata — no other *legitimate protocol writer* owns the
    // generated name. The unlink is therefore considered, but is bound to the
    // still-open writer descriptor: under the namespace lock it removes the
    // entry only when the identity check still names the exact regular file this
    // attempt published. A replacement already visible at that check is left
    // byte-for-byte untouched while the primary durability error is still
    // returned. A pre-rename failure never matches either, because the
    // descriptor still names the temp.
    //
    // For a [`SpoolFinalOwnership::Shared`] name — `spool.meta.json`, one
    // well-known path for every writer of the namespace — the unlink is skipped
    // entirely, and descriptor binding does not change that. A peer's newer
    // manifest is a legitimate publication to that shared name, so even a
    // provably-still-ours entry may not be removed once any peer could have
    // raced it: the only safe rule for a name with many honest writers is to
    // never unlink it.
    //
    // Skipping it can leave a manifest whose directory entry was never fsynced,
    // or whose bytes replaced a peer's. That is recoverable: the durability
    // error is still returned, live storage is never marked prepared, and the
    // next prepare validates the manifest against this sink's identity and
    // regenerates or fails closed on it. Deleting a peer's publication is not
    // recoverable, so the residual is deliberately pushed to the safe side.
    //
    // A failure before the rename publishes nothing at `final_path`, so that
    // pathname is out of scope for rollback entirely.
    if ownership == SpoolFinalOwnership::Unique
        && progress.renamed
        && let Some(file) = progress.writer.as_ref()
    {
        match remove_path_if_descriptor_matches(final_path, file) {
            DescriptorBoundUnlink::Removed => {}
            DescriptorBoundUnlink::NotThisDescriptor => {
                // The entry no longer named this attempt's descriptor when
                // rollback checked it. The replacement is not this attempt's
                // to delete, so it is left exactly as found and the primary
                // durability error is returned on its own.
                warn!(
                    plugin = PLUGIN_NAME,
                    path = %final_path.display(),
                    "Chargeback sink left a spool publication path untouched during rollback: it no longer names this attempt's file"
                );
            }
            DescriptorBoundUnlink::Failed(error) => cleanup_errors.push(error),
        }
    }
    #[cfg(unix)]
    if let Some(parent) = final_path.parent() {
        match File::open(parent) {
            Ok(dir) => {
                if let Err(error) = dir.sync_all() {
                    cleanup_errors.push(format!(
                        "failed to fsync rollback directory '{}': {error}",
                        parent.display()
                    ));
                }
            }
            Err(error) => cleanup_errors.push(format!(
                "failed to open rollback directory '{}': {error}",
                parent.display()
            )),
        }
    }
    if cleanup_errors.is_empty() {
        Err(primary_error)
    } else {
        Err(format!(
            "{primary_error}; rollback cleanup also failed: {}",
            cleanup_errors.join("; ")
        ))
    }
}

/// What one publish attempt got far enough to own, so rollback can reason about
/// the final pathname with a capability instead of a guess.
#[derive(Default)]
struct AtomicWriteProgress {
    /// The temp writer descriptor, held open across rename and parent-directory
    /// fsync on Unix. `None` before it is created, and on platforms where no
    /// step after the rename can fail.
    writer: Option<File>,
    /// Whether this attempt's rename onto the final pathname completed.
    renamed: bool,
}

/// Publish `bytes` at `final_path` durably: private temp, write, fsync, rename,
/// parent-directory fsync. Rollback of a partial sequence is the caller's job,
/// and `progress` is what it rolls back with.
fn write_private_file_atomically_inner(
    tmp_path: &Path,
    final_path: &Path,
    bytes: &[u8],
    ops: SpoolFsOps,
    progress: &mut AtomicWriteProgress,
) -> Result<(), String> {
    if let Some(parent) = tmp_path.parent() {
        ensure_private_dir(parent)?;
    }
    #[cfg(unix)]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp_path)
        .map_err(|error| {
            format!(
                "{PLUGIN_NAME}: failed to create spool temp file '{}': {error}",
                tmp_path.display()
            )
        })?;
    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
        .map_err(|error| {
            format!(
                "{PLUGIN_NAME}: failed to create spool temp file '{}': {error}",
                tmp_path.display()
            )
        })?;
    file.write_all(bytes).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to write spool temp file '{}': {error}",
            tmp_path.display()
        )
    })?;
    (ops.sync_file)(&file, tmp_path)?;
    // Hand the writer descriptor to the caller's rollback state *before* the
    // rename, and keep it open across the rename and the parent-directory fsync
    // below. That open descriptor is the only thing that can later prove which
    // file `final_path` resolves to, because the kernel cannot recycle its
    // device/inode while it lives.
    progress.writer = Some(file);
    // Windows cannot rename a pathname whose open handle lacks
    // `FILE_SHARE_DELETE`, and no step after the rename can fail there (the
    // directory fsync below is Unix-only), so that target releases the
    // descriptor first and needs no rollback capability.
    #[cfg(not(unix))]
    {
        progress.writer = None;
    }
    (ops.rename)(tmp_path, final_path)?;
    progress.renamed = true;
    // Test-only interleaving point: production wires this to a no-op, and the
    // fault-injection suite uses it to republish `final_path` as a peer would
    // before the directory fsync below fails.
    (ops.after_rename)(final_path);
    // Durably persist the rename itself. The file contents were fsynced above,
    // but the directory entry pointing at them is only guaranteed after an fsync
    // of the containing directory. On Unix a parent-directory open or fsync
    // failure is therefore a write failure: it is reported to the caller and the
    // publish is rolled back, before any snapshot baseline can advance.
    //
    // Directory fsync is a Unix concept. On platforms without it (notably
    // Windows) a successful file sync plus rename is the durability boundary
    // this plugin can offer, and the documentation states that limit rather than
    // claiming a guarantee the platform does not provide. Both platforms run the
    // same fault-injection contract tests.
    #[cfg(unix)]
    {
        let Some(parent) = final_path.parent() else {
            return Ok(());
        };
        let dir = (ops.open_dir)(parent)?;
        (ops.sync_dir)(&dir, parent)?;
    }
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    // Refuse a pre-existing symlink before `create_dir_all` or chmod can follow
    // it, then lstat again after creation to close the ordinary check/create
    // race as far as path-based filesystem APIs permit.
    reject_symlinked_spool_path(path)?;
    fs::create_dir_all(path).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to create spool directory '{}': {error}",
            path.display()
        )
    })?;
    reject_symlinked_spool_path(path)?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| {
            format!(
                "{PLUGIN_NAME}: failed to set permissions on spool directory '{}': {error}",
                path.display()
            )
        })?;
    }
    // A fixed `create + truncate` probe lets a same-UID actor pre-plant a
    // symlink and redirect truncation outside the managed tree. Use an
    // unpredictable name and `create_new` so an existing path of any type is
    // never followed.
    let probe = path.join(format!(".ferrum-write-test-{}.tmp", new_ulid()));
    #[cfg(unix)]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
        .map_err(|error| {
            format!(
                "{PLUGIN_NAME}: spool directory '{}' is not writable: {error}",
                path.display()
            )
        })?;
    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(|error| {
            format!(
                "{PLUGIN_NAME}: spool directory '{}' is not writable: {error}",
                path.display()
            )
        })?;
    if let Err(error) = file.write_all(b"ok") {
        drop(file);
        let _ = fs::remove_file(&probe);
        return Err(format!(
            "{PLUGIN_NAME}: spool directory '{}' write probe failed: {error}",
            path.display()
        ));
    }
    drop(file);
    fs::remove_file(&probe).map_err(|error| {
        format!(
            "{PLUGIN_NAME}: failed to remove spool directory write probe '{}': {error}",
            probe.display()
        )
    })?;
    Ok(())
}

fn start_spool_replayer(
    spool: Arc<SpoolManager>,
    flush_config: ClickHouseFlushConfig,
    batch_size: usize,
    replay_interval_secs: u64,
    commit_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let batch_size = batch_size.max(1);
    let flush_config = Arc::new(flush_config);
    tokio::spawn(async move {
        if !wait_until_committed(commit_rx).await {
            return;
        }
        let mut timer = tokio::time::interval(Duration::from_secs(replay_interval_secs));
        // A tick that overran its interval (a large spool during a ClickHouse
        // outage) waits a full interval before the next one instead of being
        // followed by a burst of catch-up ticks.
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            // Prepare and refresh owned-usage gauges off the Tokio worker so a
            // large spool never blocks admin/metrics scrapes or unrelated tasks
            // on this runtime thread. Scrapes never launch this work themselves.
            let spool_for_refresh = Arc::clone(&spool);
            match tokio::task::spawn_blocking(move || {
                spool_for_refresh.prepare_live_storage()?;
                spool_for_refresh.reconcile_cached_usage()
            })
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => {
                    warn!(
                        plugin = PLUGIN_NAME,
                        error = %error,
                        "Chargeback sink live spool preparation or usage reconcile failed"
                    );
                    continue;
                }
                Err(error) => {
                    warn!(
                        plugin = PLUGIN_NAME,
                        error = %error,
                        "Chargeback sink spool usage refresh worker did not complete"
                    );
                    continue;
                }
            }
            if let Err(error) = replay_spool_tick_off_worker(
                Arc::clone(&spool),
                Arc::clone(&flush_config),
                batch_size,
            )
            .await
            {
                warn!(plugin = PLUGIN_NAME, error = %error, "Chargeback sink spool replay failed");
            }
        }
    })
}

/// Run one [`replay_spool_once`] tick on Tokio's blocking pool.
///
/// A tick walks the spool tree, takes the cross-process namespace lock (before
/// every delivery attempt, for claim renewal), decodes and validates whole
/// artifacts before the first request, and fsyncs and renames dead-letter
/// evidence — all synchronous file work that must not pin a runtime worker
/// while unrelated tasks wait behind it (issue #7111). The tick is therefore
/// driven by `Handle::block_on` on a blocking-pool thread; its ClickHouse POSTs
/// stay asynchronous on the runtime's I/O and timer drivers.
///
/// Cancellation keeps its previous meaning. Dropping this future (a retiring
/// generation aborts its replay task; runtime shutdown drops it) drops the
/// cancellation sender, and the tick stops at its next await — the delivery
/// POST — where dropping the replay future runs [`ReplayCancellationRelease`]
/// and returns the in-flight claim to its durable replayable name.
async fn replay_spool_tick_off_worker(
    spool: Arc<SpoolManager>,
    flush_config: Arc<ClickHouseFlushConfig>,
    batch_size: usize,
) -> Result<(), String> {
    let handle = tokio::runtime::Handle::current();
    let (cancel_tx, mut cancel_rx) = watch::channel(());
    let tick = tokio::task::spawn_blocking(move || {
        handle.block_on(async move {
            tokio::select! {
                biased;
                // No value is ever sent: `changed` resolves only when the
                // sender is dropped, i.e. when this tick was cancelled.
                _ = cancel_rx.changed() => Err(format!(
                    "{PLUGIN_NAME}: spool replay tick cancelled"
                )),
                result = replay_spool_once(&spool, &flush_config, batch_size) => result,
            }
        })
    });
    let outcome = tick.await;
    drop(cancel_tx);
    outcome.unwrap_or_else(|error| {
        Err(format!(
            "{PLUGIN_NAME}: spool replay worker did not complete: {error}"
        ))
    })
}

/// Returns an in-flight replay claim to the replayable namespace when replay is
/// cancelled mid-delivery.
///
/// A plugin generation aborts its replay worker when it retires (an ordinary
/// reload). Without this guard the aborted future would drop the claim handle —
/// and with it the only pinned descriptor that can authorize a release — leaving
/// a descriptor-free `.inflight` artifact that is deliberately never replayed or
/// reclaimed automatically, so its charges would leave automatic delivery for
/// good.
///
/// While armed, dropping the guard takes the namespace mutation lock and runs
/// the same descriptor-bound release the retryable-delivery branch uses. A
/// pathname that no longer resolves to the pinned artifact is refused exactly as
/// it is there, so cancellation can never promote a substitute into the
/// replayable namespace. The guard is disarmed as soon as the delivery future
/// completes, so every non-cancelled outcome keeps its explicit disposition. The
/// release is one bounded rename under the namespace lock, so running it
/// synchronously on whichever thread drops the cancelled task is acceptable.
struct ReplayCancellationRelease<'a> {
    spool: &'a SpoolManager,
    claim: &'a mut SpoolClaimHandle,
    armed: bool,
}

impl<'a> ReplayCancellationRelease<'a> {
    fn arm(spool: &'a SpoolManager, claim: &'a mut SpoolClaimHandle) -> Self {
        Self {
            spool,
            claim,
            armed: true,
        }
    }

    fn claim_mut(&mut self) -> &mut SpoolClaimHandle {
        &mut *self.claim
    }

    /// The delivery future completed; its caller owns the claim's disposition.
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for ReplayCancellationRelease<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.spool.release_cancelled_claim(&*self.claim);
    }
}

/// Replay one tick of this owner's durable spool files.
///
/// Each candidate is atomically claimed before it is read or delivered, so an
/// overlapping accepted generation, a reloaded replacement generation, or a peer
/// process sharing the volume can never deliver or destroy the same file. Losing
/// the claim race is normal and simply skips that file. Quota eviction never
/// selects a claimed file, so a retryable failure can always release the claim
/// back to a durable name.
async fn replay_spool_once(
    spool: &SpoolManager,
    flush_config: &ClickHouseFlushConfig,
    batch_size: usize,
) -> Result<(), String> {
    let files = spool.list_replayable_spool_files()?;
    for file in files {
        let outcome = {
            let _guard = spool.lock_spool_mutation()?;
            spool.claim_replay_file_locked(&file)?
        };
        let mut claim = match outcome {
            ReplayClaimOutcome::Claimed(claim) => claim,
            // Another accepted generation or process won the atomic claim.
            ReplayClaimOutcome::Contended => continue,
            // A hostile or unreadable candidate is isolated where that can be
            // done safely and left inert otherwise. Either way it is reported
            // and never allowed to abort replay of unrelated later records.
            // Isolation retakes the namespace mutation lock, so it runs only
            // after the claim guard above has been released.
            ReplayClaimOutcome::Unclaimable(candidate) => {
                spool.isolate_unclaimable_candidate(&file, candidate);
                continue;
            }
        };
        let inflight = claim.path().to_path_buf();
        spool.assert_managed_path(&inflight)?;
        let initial_identity = claim.artifact().identity(&inflight)?;
        let mut preflight = match StreamingSpoolReader::open_matching(
            &inflight,
            flush_config.ceiling,
            initial_identity,
        ) {
            Ok(reader) => reader,
            Err(SpoolDecodeError::CeilingExhausted(error)) => {
                // The artifact is fine; the process is at its retained-byte
                // ceiling. Quarantining here would destroy a healthy record, so
                // release the claim and stop the tick, exactly as for a
                // retryable delivery failure. The source descriptor was pinned
                // before the claim rename, so this first release is bound too.
                spool
                    .metrics
                    .record_failure(FailureReason::Serialize, error.clone());
                if let Some(hook) = snapshot_spool_replay_hook_for_tests() {
                    hook(
                        SpoolReplayHookPoint::BeforeInitialCeilingRelease,
                        claim.path(),
                    );
                }
                let _guard = spool.lock_spool_mutation()?;
                spool
                    .release_claim_bound(claim.path(), claim.artifact())
                    .map_err(ClaimMutationError::into_message)?;
                return Err(error);
            }
            Err(SpoolDecodeError::Unreadable(error)) => {
                spool
                    .metrics
                    .record_failure(FailureReason::Serialize, error.clone());
                if let Some(hook) = snapshot_spool_replay_hook_for_tests() {
                    hook(
                        SpoolReplayHookPoint::BeforeInitialUnreadableQuarantine,
                        claim.path(),
                    );
                }
                match quarantine_spool_file(spool, &inflight, claim.artifact()) {
                    Ok(quarantine_path) => {
                        warn!(
                            plugin = PLUGIN_NAME,
                            error = %error,
                            path = %inflight.display(),
                            quarantine_path = %quarantine_path.display(),
                            "Chargeback sink quarantined an unreadable spool file and will continue replay"
                        );
                    }
                    Err(quarantine_error) => {
                        warn!(
                            plugin = PLUGIN_NAME,
                            error = %error,
                            quarantine_error = %quarantine_error,
                            path = %inflight.display(),
                            "Chargeback sink could not quarantine an unreadable spool file; replay will continue"
                        );
                    }
                }
                continue;
            }
        };
        let validated_identity = preflight.identity();
        let line_count = match preflight.validate_to_end() {
            Ok(line_count) => line_count,
            Err(SpoolDecodeError::CeilingExhausted(error)) => {
                drop(preflight);
                let _guard = spool.lock_spool_mutation()?;
                spool
                    .release_claim_bound(claim.path(), claim.artifact())
                    .map_err(ClaimMutationError::into_message)?;
                return Err(error);
            }
            Err(SpoolDecodeError::Unreadable(error)) => {
                spool
                    .metrics
                    .record_failure(FailureReason::Serialize, error.clone());
                drop(preflight);
                match quarantine_spool_file(spool, claim.path(), claim.artifact()) {
                    Ok(quarantine_path) => {
                        warn!(
                            plugin = PLUGIN_NAME,
                            error = %error,
                            path = %claim.path().display(),
                            quarantine_path = %quarantine_path.display(),
                            "Chargeback sink quarantined a spool file that failed bounded streaming preflight"
                        );
                    }
                    Err(quarantine_error) => {
                        warn!(
                            plugin = PLUGIN_NAME,
                            error = %error,
                            quarantine_error = %quarantine_error,
                            path = %claim.path().display(),
                            "Chargeback sink could not quarantine a spool file that failed bounded streaming preflight"
                        );
                    }
                }
                continue;
            }
        };
        drop(preflight);
        if line_count == 0 {
            spool
                .remove_delivered_claim(claim.path(), claim.artifact())
                .map_err(ClaimMutationError::into_message)?;
            continue;
        }
        if let Some(hook) = snapshot_spool_replay_hook_for_tests() {
            hook(SpoolReplayHookPoint::AfterStreamingPreflight, claim.path());
        }
        let mut reader = match StreamingSpoolReader::open_matching(
            claim.path(),
            flush_config.ceiling,
            validated_identity,
        ) {
            Ok(reader) => reader,
            Err(SpoolDecodeError::CeilingExhausted(error)) => {
                let _guard = spool.lock_spool_mutation()?;
                spool
                    .release_claim_bound(claim.path(), claim.artifact())
                    .map_err(ClaimMutationError::into_message)?;
                return Err(error);
            }
            Err(SpoolDecodeError::Unreadable(error)) => {
                // Quarantine is permitted only while the pathname still names
                // the pre-claim pinned inode. A substituted pathname is neither
                // delivered nor renamed into an operator-visible destination.
                match quarantine_spool_file(spool, claim.path(), claim.artifact()) {
                    Ok(_) => continue,
                    Err(quarantine_error) => {
                        return Err(format!(
                            "{error}; failed to quarantine changed spool artifact: {quarantine_error}"
                        ));
                    }
                }
            }
        };
        if let Some(hook) = snapshot_spool_replay_hook_for_tests() {
            hook(SpoolReplayHookPoint::AfterMatchingReplayOpen, claim.path());
        }
        // The streaming delivery below is the only await in this loop, so it is
        // the only point at which a retiring generation's abort can cancel the
        // replay. The guard keeps the claim's pinned descriptor authoritative
        // across that cancellation and releases the claim back to its durable
        // replayable name instead of stranding a descriptor-free `.inflight`.
        let streamed = {
            let mut cancellation = ReplayCancellationRelease::arm(spool, &mut claim);
            let streamed = replay_spool_stream(
                spool,
                cancellation.claim_mut(),
                flush_config,
                &mut reader,
                batch_size,
            )
            .await;
            cancellation.disarm();
            streamed
        };
        match streamed {
            Ok(completion) => {
                if reader.row_count() != line_count {
                    drop(reader);
                    drop(completion);
                    let error =
                        format!("{PLUGIN_NAME}: spool artifact changed row count during replay");
                    spool
                        .metrics
                        .record_failure(FailureReason::Serialize, error.clone());
                    // The reader still owns the original inode. Quarantine that
                    // inode only if the claim pathname remains bound to it; a
                    // replacement is left untouched and fails the tick.
                    quarantine_spool_file(spool, claim.path(), claim.artifact())?;
                    continue;
                }
                drop(reader);
                if let Some(hook) = snapshot_spool_replay_hook_for_tests() {
                    hook(SpoolReplayHookPoint::BeforeReplayFinalize, claim.path());
                }
                match finalize_replayed_spool_file(
                    spool,
                    claim.path(),
                    claim.handoff_authority(),
                    line_count,
                    completion,
                ) {
                    Ok(()) => {}
                    Err(ClaimMutationError::Retryable(error)) => {
                        // A durable rejected-payload/metadata handoff did not
                        // finish while the exact claim was still live. Release
                        // it so the complete original remains replayable. Any
                        // already-published dead-letter payload is still
                        // ownership-bound evidence and is safely replaced by a
                        // later successful replay. The release is still bound:
                        // if the pathname stopped resolving to the pinned
                        // artifact between the failure and here, nothing is
                        // renamed and both diagnostics are reported.
                        let _guard = spool.lock_spool_mutation()?;
                        if let Err(release_error) =
                            spool.release_claim_bound(claim.path(), claim.artifact())
                        {
                            return Err(format!("{error}; {}", release_error.into_message()));
                        }
                        return Err(error);
                    }
                    Err(ClaimMutationError::Unauthorized(error)) => {
                        // The claim pathname no longer resolves to the opened
                        // authoritative artifact. Releasing here would rename
                        // whatever now occupies it back to the replayable source
                        // name and queue an unauthoritative artifact for
                        // delivery, so nothing is released, renamed,
                        // quarantined, unlinked, or accounted. Any durable
                        // evidence completed before authorization was lost stays
                        // published; no later publication step is allowed.
                        spool
                            .metrics
                            .record_failure(FailureReason::Serialize, error.clone());
                        return Err(error);
                    }
                }
                spool
                    .metrics
                    .last_replay_at
                    .store(unix_timestamp_seconds(), Ordering::Relaxed);
                invalidate_status_cache();
            }
            Err(ReplayStreamError::Retryable(error)) => {
                drop(reader);
                // Retryable delivery failure: release the claim back to a durable
                // replayable name and stop the tick so ordering is preserved
                // across transient outages. The release is bound to the pinned
                // artifact, so a claim substituted mid-delivery is never
                // promoted into the replayable namespace.
                let _guard = spool.lock_spool_mutation()?;
                spool
                    .release_claim_bound(claim.path(), claim.artifact())
                    .map_err(ClaimMutationError::into_message)?;
                return Err(error);
            }
            Err(ReplayStreamError::Unauthorized(error)) => {
                // Dead-letter staging lost claim authorization: the pathname
                // stopped resolving to the opened authoritative artifact. This
                // is the explicit no-mutation path — releasing here would rename
                // whatever now occupies the pathname back into the replayable
                // namespace, and quarantining or unlinking would destroy it. So
                // nothing is released, renamed, quarantined, unlinked,
                // accounted, or published, no further row is delivered for this
                // artifact, and the stage's own diagnostic is recorded and
                // returned rather than being replaced by a release refusal.
                drop(reader);
                spool
                    .metrics
                    .record_failure(FailureReason::Serialize, error.clone());
                return Err(error);
            }
            Err(ReplayStreamError::Unreadable(error)) => {
                drop(reader);
                spool
                    .metrics
                    .record_failure(FailureReason::Serialize, error.clone());
                match quarantine_spool_file(spool, claim.path(), claim.artifact()) {
                    Ok(quarantine_path) => {
                        warn!(
                            plugin = PLUGIN_NAME,
                            error = %error,
                            path = %claim.path().display(),
                            quarantine_path = %quarantine_path.display(),
                            "Chargeback sink quarantined a malformed streaming spool file and will continue replay"
                        );
                    }
                    Err(quarantine_error) => {
                        warn!(
                            plugin = PLUGIN_NAME,
                            error = %error,
                            quarantine_error = %quarantine_error,
                            path = %claim.path().display(),
                            "Chargeback sink could not quarantine a malformed streaming spool file; replay will continue"
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// Why bounded streaming replay of one claimed artifact stopped.
///
/// The split decides what the caller may then do to the claim pathname:
/// - [`Self::Unreadable`]: the artifact itself is malformed. Quarantine it.
/// - [`Self::Retryable`]: an ordinary delivery, I/O, quota, or serialization
///   failure taken while the exact claim is still live. Release the claim back
///   to its durable replayable name through the exact-claim-bound path.
/// - [`Self::Unauthorized`]: the claim pathname stopped resolving to the opened
///   authoritative artifact during dead-letter staging. This is not a transient
///   failure of anything, so nothing at all may be released, renamed,
///   quarantined, unlinked, accounted, or published for that pathname — the
///   diagnostic is recorded and returned as-is.
enum ReplayStreamError {
    Unreadable(String),
    Retryable(String),
    Unauthorized(String),
}

struct ReplayCompletion {
    dead_letters: DeadLetterTally,
    payload: Option<DeadLetterPayloadWriter>,
}

/// Lowest HTTP status code the dead-letter tally addresses directly.
const DEAD_LETTER_STATUS_BASE: u16 = 100;
/// Number of directly addressed HTTP status codes (100..=999). `http`'s
/// `StatusCode` admits exactly this range, so the tally is lossless for every
/// status a real response can carry.
const DEAD_LETTER_STATUS_SPAN: usize = 900;

/// Fixed-size dead-letter accounting for one replayed artifact.
///
/// Replay previously pushed one record per permanently rejected row, so an
/// artifact with an attacker-controlled row count grew an uncharged `O(rows)`
/// vector while a delivery batch was retained. This aggregate is the same size
/// — one counter per
/// addressable status plus two scalars — no matter how many rows are rejected,
/// and it preserves the exact per-status row counts the sidecar metadata
/// records.
struct DeadLetterTally {
    payload_too_large_rows: usize,
    permanent_rows_by_status: Box<[usize; DEAD_LETTER_STATUS_SPAN]>,
    /// Rows rejected with a status outside the addressable range. Recorded
    /// without a status rather than dropped.
    permanent_rows_unclassified: usize,
    _reservation: ProcessByteReservation,
}

struct ReservedDeadLetterOutcomes {
    outcomes: Vec<DeadLetterOutcomeMeta>,
    _reservation: ProcessByteReservation,
}

impl ReservedDeadLetterOutcomes {
    fn as_slice(&self) -> &[DeadLetterOutcomeMeta] {
        &self.outcomes
    }

    fn len(&self) -> usize {
        self.outcomes.len()
    }
}

impl DeadLetterTally {
    fn new(ceiling: &'static RetainedByteCeiling) -> Result<Self, ReplayStreamError> {
        let reservation = ceiling
            .try_acquire(SPOOL_DEAD_LETTER_STATE_BYTES)
            .ok_or_else(|| {
                ReplayStreamError::Retryable(format!(
                    "{PLUGIN_NAME}: spool replay deferred: {}",
                    PayloadMaterializationError::CeilingExhausted.reason()
                ))
            })?;
        Ok(Self {
            payload_too_large_rows: 0,
            permanent_rows_by_status: Box::new([0usize; DEAD_LETTER_STATUS_SPAN]),
            permanent_rows_unclassified: 0,
            _reservation: reservation,
        })
    }

    fn record_payload_too_large(&mut self, rows: usize) {
        self.payload_too_large_rows = self.payload_too_large_rows.saturating_add(rows);
    }

    fn record_permanent(&mut self, status: u16, rows: usize) {
        let slot = status
            .checked_sub(DEAD_LETTER_STATUS_BASE)
            .map(usize::from)
            .and_then(|index| self.permanent_rows_by_status.get_mut(index));
        match slot {
            Some(counter) => *counter = counter.saturating_add(rows),
            None => {
                self.permanent_rows_unclassified =
                    self.permanent_rows_unclassified.saturating_add(rows);
            }
        }
    }

    fn rejected_rows(&self) -> usize {
        self.permanent_rows_by_status
            .iter()
            .copied()
            .fold(self.payload_too_large_rows, usize::saturating_add)
            .saturating_add(self.permanent_rows_unclassified)
    }

    fn is_empty(&self) -> bool {
        self.rejected_rows() == 0
    }

    /// Expand into sidecar metadata rows. Bounded by the addressable status
    /// span, never by the artifact's row count.
    fn into_outcomes(self) -> ReservedDeadLetterOutcomes {
        let mut outcomes = Vec::with_capacity(DEAD_LETTER_STATUS_SPAN + 2);
        if self.payload_too_large_rows > 0 {
            outcomes.push(DeadLetterOutcomeMeta {
                reason: DeadLetterReason::PayloadTooLarge.as_str(),
                http_status: Some(413),
                row_count: self.payload_too_large_rows,
            });
        }
        for (index, row_count) in self.permanent_rows_by_status.iter().copied().enumerate() {
            if row_count == 0 {
                continue;
            }
            let status = u16::try_from(index)
                .ok()
                .and_then(|offset| offset.checked_add(DEAD_LETTER_STATUS_BASE));
            outcomes.push(DeadLetterOutcomeMeta {
                reason: DeadLetterReason::PermanentHttp.as_str(),
                http_status: status,
                row_count,
            });
        }
        if self.permanent_rows_unclassified > 0 {
            outcomes.push(DeadLetterOutcomeMeta {
                reason: DeadLetterReason::PermanentHttp.as_str(),
                http_status: None,
                row_count: self.permanent_rows_unclassified,
            });
        }
        ReservedDeadLetterOutcomes {
            outcomes,
            _reservation: self._reservation,
        }
    }
}

/// Stream bounded JSONEachRow batches with deterministic permanent-failure
/// isolation.
///
/// Both 413 and every other permanent response split until a single rejected
/// row remains. A batch has at most 128 rows and therefore at most 255 attempts;
/// exceeding that proven budget fails retryably with the source claim intact.
async fn replay_spool_stream(
    spool: &SpoolManager,
    claim: &mut SpoolClaimHandle,
    flush_config: &ClickHouseFlushConfig,
    reader: &mut StreamingSpoolReader,
    split_batch_size: usize,
) -> Result<ReplayCompletion, ReplayStreamError> {
    let mut tally = DeadLetterTally::new(flush_config.ceiling)?;
    let mut payload = None;
    loop {
        let batch = match reader.next_batch() {
            Ok(Some(batch)) => batch,
            Ok(None) => break,
            Err(SpoolDecodeError::Unreadable(error)) => {
                return Err(ReplayStreamError::Unreadable(error));
            }
            Err(SpoolDecodeError::CeilingExhausted(error)) => {
                return Err(ReplayStreamError::Retryable(error));
            }
        };
        replay_stream_batch(
            spool,
            claim,
            flush_config,
            &batch,
            &mut tally,
            &mut payload,
            split_batch_size,
        )
        .await?;
    }
    Ok(ReplayCompletion {
        dead_letters: tally,
        payload,
    })
}

// The pinned claim artifact is the destructive-mutation authorization
// capability; it is threaded, not re-derived at the rename/unlink sites.
#[allow(clippy::too_many_arguments)]
async fn replay_stream_batch(
    spool: &SpoolManager,
    claim: &mut SpoolClaimHandle,
    flush_config: &ClickHouseFlushConfig,
    batch: &StreamingReplayBatch,
    tally: &mut DeadLetterTally,
    payload: &mut Option<DeadLetterPayloadWriter>,
    split_batch_size: usize,
) -> Result<(), ReplayStreamError> {
    let worklist_bytes = SPOOL_SPLIT_WORKLIST_MAX_ENTRIES
        .checked_mul(SPOOL_INDEX_ENTRY_BYTES)
        .ok_or_else(|| {
            ReplayStreamError::Retryable(format!(
                "{PLUGIN_NAME}: spool replay worklist byte bound overflowed"
            ))
        })?;
    let _worklist_reservation = flush_config
        .ceiling
        .try_acquire(worklist_bytes)
        .ok_or_else(|| {
            ReplayStreamError::Retryable(format!(
                "{PLUGIN_NAME}: spool replay deferred: {}",
                PayloadMaterializationError::CeilingExhausted.reason()
            ))
        })?;
    let mut stack = Vec::with_capacity(SPOOL_SPLIT_WORKLIST_MAX_ENTRIES);
    stack.push((0usize, batch.row_count()));
    // Capacity is covered by the fixed dead-letter-state reservation and can
    // never grow beyond this batch's hard 128-row ceiling.
    let mut rejected_row_indices = Vec::with_capacity(batch.row_count());
    let mut attempts = 0usize;
    while let Some((start, end)) = stack.pop() {
        let Some(rows) = end.checked_sub(start).filter(|rows| *rows > 0) else {
            continue;
        };
        if attempts >= SPOOL_REPLAY_ISOLATION_MAX_ATTEMPTS {
            return Err(ReplayStreamError::Retryable(format!(
                "{PLUGIN_NAME}: spool replay exceeded the bounded permanent-isolation attempt budget"
            )));
        }
        attempts = attempts.saturating_add(1);
        {
            let _guard = spool
                .lock_spool_mutation()
                .map_err(ReplayStreamError::Retryable)?;
            // Renewal renames the claim pathname. A claim substituted between
            // delivery chunks is an authorization loss, not a storage failure,
            // so it must not be answered with a claim release.
            spool
                .renew_claim_locked(claim)
                .map_err(|error| replay_stage_error("claim renewal", error))?;
        }
        let body = batch
            .body_range(start, end)
            .map_err(ReplayStreamError::Retryable)?;
        spool
            .metrics
            .spool_replay_attempts_total
            .fetch_add(1, Ordering::Relaxed);
        match post_json_each_row_bytes(flush_config, body, rows).await {
            DeliveryOutcome::Delivered => {}
            DeliveryOutcome::Retryable { message } => {
                return Err(ReplayStreamError::Retryable(message));
            }
            DeliveryOutcome::PayloadTooLarge { .. } => {
                if rows == 1 {
                    tally.record_payload_too_large(1);
                    if rejected_row_indices.len() >= batch.row_count() {
                        return Err(ReplayStreamError::Retryable(format!(
                            "{PLUGIN_NAME}: rejected-row index exceeded its reserved batch bound"
                        )));
                    }
                    rejected_row_indices.push(start);
                } else {
                    if stack.len().saturating_add(2) > SPOOL_SPLIT_WORKLIST_MAX_ENTRIES {
                        return Err(ReplayStreamError::Retryable(format!(
                            "{PLUGIN_NAME}: spool replay split worklist exceeded its reserved {SPOOL_SPLIT_WORKLIST_MAX_ENTRIES}-entry bound"
                        )));
                    }
                    let split_at = start.saturating_add(replay_split_len(rows, split_batch_size));
                    // Stack: push right first so left is delivered first.
                    stack.push((split_at, end));
                    stack.push((start, split_at));
                }
            }
            DeliveryOutcome::Permanent { status, .. } => {
                if rows == 1 {
                    tally.record_permanent(status, 1);
                    if rejected_row_indices.len() >= batch.row_count() {
                        return Err(ReplayStreamError::Retryable(format!(
                            "{PLUGIN_NAME}: rejected-row index exceeded its reserved batch bound"
                        )));
                    }
                    rejected_row_indices.push(start);
                } else {
                    if stack.len().saturating_add(2) > SPOOL_SPLIT_WORKLIST_MAX_ENTRIES {
                        return Err(ReplayStreamError::Retryable(format!(
                            "{PLUGIN_NAME}: spool replay split worklist exceeded its reserved {SPOOL_SPLIT_WORKLIST_MAX_ENTRIES}-entry bound"
                        )));
                    }
                    let split_at = start.saturating_add(rows / 2);
                    stack.push((split_at, end));
                    stack.push((start, split_at));
                }
            }
        }
    }
    append_dead_letter_rows(
        spool,
        claim.path(),
        claim.handoff_authority(),
        batch,
        &rejected_row_indices,
        payload,
    )?;
    Ok(())
}

/// Stage this batch's permanently rejected rows into the durable dead-letter
/// payload writer.
///
/// Both stages are authorized by the exact pinned claim, so both can fail
/// *because that authorization was lost* rather than because storage misbehaved.
/// The two outcomes are kept apart all the way up: collapsing an unauthorized
/// loss into [`ReplayStreamError::Retryable`] would send the caller into the
/// claim-release path, where the release is correctly refused but the original
/// authorization diagnostic is replaced by the refusal's.
fn append_dead_letter_rows(
    spool: &SpoolManager,
    source: &Path,
    authority: DeadLetterHandoffAuthority<'_>,
    batch: &StreamingReplayBatch,
    row_indices: &[usize],
    payload: &mut Option<DeadLetterPayloadWriter>,
) -> Result<(), ReplayStreamError> {
    if row_indices.is_empty() {
        return Ok(());
    }
    if payload.is_none() {
        if let Some(hook) = snapshot_spool_replay_hook_for_tests() {
            hook(SpoolReplayHookPoint::BeforeDeadLetterPayloadOpen, source);
        }
        let writer = DeadLetterPayloadWriter::open(spool, source, authority)
            .map_err(|error| replay_stage_error("dead-letter payload open", error))?;
        *payload = Some(writer);
    }
    let Some(writer) = payload.as_mut() else {
        return Err(ReplayStreamError::Retryable(format!(
            "{PLUGIN_NAME}: dead-letter payload writer was not initialized"
        )));
    };
    if let Some(hook) = snapshot_spool_replay_hook_for_tests() {
        hook(SpoolReplayHookPoint::BeforeDeadLetterPayloadAppend, source);
    }
    writer
        .append_batch(spool, authority, batch, row_indices)
        .map_err(|error| replay_stage_error("dead-letter payload append", error))
}

/// Carry a claim-bound replay failure up without losing its classification.
///
/// The unauthorized diagnostic is preserved verbatim and only prefixed with the
/// stage that observed it (see [`claim_stage_error`]), so an operator can tell
/// *where* authorization was lost.
fn replay_stage_error(stage: &'static str, error: ClaimMutationError) -> ReplayStreamError {
    match claim_stage_error(stage, error) {
        ClaimMutationError::Unauthorized(message) => ReplayStreamError::Unauthorized(message),
        ClaimMutationError::Retryable(message) => ReplayStreamError::Retryable(message),
    }
}

/// Complete one replayed artifact: either remove a fully delivered claim, or
/// publish durable dead-letter evidence and then perform the terminal claim
/// operation.
///
/// The outcome is deliberately two-valued. [`ClaimMutationError::Retryable`]
/// means the exact claim is still live and the caller may release it back to a
/// replayable name; [`ClaimMutationError::Unauthorized`] means the claim
/// pathname stopped resolving to the opened authoritative artifact, and the
/// caller must not release, rename, quarantine, unlink, account, or publish for
/// it. Durable evidence completed before authorization was lost stays
/// published, but the unproven claim authorizes no later payload or metadata
/// publication.
fn finalize_replayed_spool_file(
    spool: &SpoolManager,
    file: &Path,
    authority: DeadLetterHandoffAuthority<'_>,
    original_row_count: usize,
    completion: ReplayCompletion,
) -> Result<(), ClaimMutationError> {
    if completion.dead_letters.is_empty() {
        return spool.remove_delivered_claim(file, authority.artifact);
    }

    let rejected_rows = completion.dead_letters.rejected_rows();
    if rejected_rows > original_row_count {
        return Err(ClaimMutationError::Retryable(format!(
            "{PLUGIN_NAME}: dead-letter row count ({rejected_rows}) exceeds source row count ({original_row_count})"
        )));
    }
    let payload = completion.payload.ok_or_else(|| {
        ClaimMutationError::Retryable(format!(
            "{PLUGIN_NAME}: rejected rows are missing their dead-letter payload writer"
        ))
    })?;
    if payload.rows != rejected_rows {
        return Err(ClaimMutationError::Retryable(format!(
            "{PLUGIN_NAME}: dead-letter payload row count ({}) does not match rejected row count ({rejected_rows})",
            payload.rows
        )));
    }
    // Publication is claim-bound like every other destructive step, so losing
    // the pinned claim between streaming and here is an authorization loss and
    // stays one all the way to the caller.
    let mut published_payload = payload
        .publish(spool, authority)
        .map_err(|error| claim_stage_error("dead-letter payload publish", error))?;
    let payload_file = published_payload
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            ClaimMutationError::Retryable(format!(
                "{PLUGIN_NAME}: invalid dead-letter payload filename"
            ))
        })?
        .to_string();
    let outcomes = completion.dead_letters.into_outcomes();
    let meta = DeadLetterMeta {
        rejected_rows,
        outcomes: outcomes.as_slice(),
        quarantined_at_unix: unix_timestamp_seconds(),
        payload_file,
        payload_bytes: published_payload.byte_len,
        payload_sha256: published_payload.sha256.clone(),
    };
    if let Some(hook) = snapshot_spool_replay_hook_for_tests() {
        hook(SpoolReplayHookPoint::BeforeDeadLetterMetaPublish, file);
    }
    let meta_path = write_dead_letter_meta(spool, file, authority, &meta)
        .map_err(|error| claim_stage_error("dead-letter metadata publish", error))?;
    if let Some(hook) = snapshot_spool_replay_hook_for_tests() {
        hook(SpoolReplayHookPoint::BeforeTerminalClaimRemoval, file);
    }
    {
        let _guard = spool
            .lock_spool_mutation()
            .map_err(ClaimMutationError::Retryable)?;
        // Terminal claim removal is the most destructive step in the handoff: it
        // unlinks the authoritative artifact and releases its owned bytes. Bind
        // it to the exact opened descriptor under the same namespace mutation
        // lock, immediately before the unlink. A missing, directory, symlink, or
        // substituted regular pathname is never removed as the authoritative
        // claim — durable payload and metadata above are already published, and
        // the caller is told the claim is gone so it performs no release,
        // rename, quarantine, or accounting on this pathname either.
        spool
            .require_live_claim(file, authority.artifact)
            .map_err(|error| claim_stage_error("terminal claim removal", error))?;
        published_payload
            .revalidate(spool)
            .map_err(ClaimMutationError::Retryable)?;
        // Accounted from the pinned artifact rather than a re-`lstat` of the
        // pathname, so the decrement can only ever describe the file this
        // handoff owns.
        let source_len = authority.artifact.pinned_len();
        fs::remove_file(file).map_err(|error| {
            ClaimMutationError::Retryable(format!(
                "{PLUGIN_NAME}: failed to remove replay source after durable dead-letter handoff '{}': {error}",
                file.display()
            ))
        })?;
        // The authoritative source leaves the owned inventory here, replaced by
        // the much smaller metadata record `write_dead_letter_meta` published.
        if let Some(len) = source_len {
            spool.usage.account_sub(1, len);
        }
        invalidate_status_cache();
    }
    spool.metrics.spool_dead_letter_rows_total.fetch_add(
        u64::try_from(rejected_rows).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    let quota_result = {
        let _guard = spool
            .lock_spool_mutation()
            .map_err(ClaimMutationError::Retryable)?;
        spool.evict_until_can_admit(0)
    };
    if let Err(error) = quota_result {
        warn!(
            plugin = PLUGIN_NAME,
            error = %error,
            "Chargeback sink could not enforce spool quota immediately after durable dead-letter handoff"
        );
    }
    warn!(
        plugin = PLUGIN_NAME,
        rejected_rows,
        source_rows = original_row_count,
        outcome_count = outcomes.len(),
        path = %file.display(),
        meta_path = %meta_path.display(),
        "Chargeback sink recorded safe dead-letter metadata for permanently rejected spool rows and will continue replay"
    );
    Ok(())
}

/// Immutable categorical dimensions for one snapshot accumulator identity.
///
/// The complete value is the typed accumulator key and is also copied into
/// emitted `ChargeEvent`s. It must not be treated as first-writer-wins
/// decoration on a coarser or delimiter-encoded identity.
///
/// `Hash` and map equality go through [`SnapshotKeyRef`], so the accumulator
/// can look an identity up with a key borrowed from the request summary and
/// build this owned key only when the identity is new (issue #7112).
#[derive(Clone, Eq, PartialEq)]
struct SnapshotMetadata {
    namespace: String,
    consumer_id: String,
    consumer_name: Option<String>,
    proxy_id: String,
    proxy_name: String,
    route_id: Option<String>,
    status_code: u16,
    http_status_code: Option<u16>,
    grpc_status: Option<u32>,
    protocol: String,
}

/// Borrowed form of a [`SnapshotMetadata`] identity: the same fields in the
/// same order, borrowed from the request summary (already bounded).
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct SnapshotKeyRef<'a> {
    namespace: &'a str,
    consumer_id: &'a str,
    consumer_name: Option<&'a str>,
    proxy_id: &'a str,
    proxy_name: &'a str,
    route_id: Option<&'a str>,
    status_code: u16,
    http_status_code: Option<u16>,
    grpc_status: Option<u32>,
    protocol: &'a str,
}

impl SnapshotKeyRef<'_> {
    fn to_metadata(self) -> SnapshotMetadata {
        SnapshotMetadata {
            namespace: self.namespace.to_owned(),
            consumer_id: self.consumer_id.to_owned(),
            consumer_name: self.consumer_name.map(str::to_owned),
            proxy_id: self.proxy_id.to_owned(),
            proxy_name: self.proxy_name.to_owned(),
            route_id: self.route_id.map(str::to_owned),
            status_code: self.status_code,
            http_status_code: self.http_status_code,
            grpc_status: self.grpc_status,
            protocol: self.protocol.to_owned(),
        }
    }
}

/// The lookup view shared by owned and borrowed snapshot identities. The
/// accumulator maps borrow their `SnapshotMetadata` keys as this trait object,
/// and both forms hash and compare through [`SnapshotKeyView::key_ref`], so a
/// borrowed probe finds exactly the entry the owned key was stored under.
trait SnapshotKeyView {
    fn key_ref(&self) -> SnapshotKeyRef<'_>;
}

impl SnapshotKeyView for SnapshotMetadata {
    fn key_ref(&self) -> SnapshotKeyRef<'_> {
        SnapshotKeyRef {
            namespace: &self.namespace,
            consumer_id: &self.consumer_id,
            consumer_name: self.consumer_name.as_deref(),
            proxy_id: &self.proxy_id,
            proxy_name: &self.proxy_name,
            route_id: self.route_id.as_deref(),
            status_code: self.status_code,
            http_status_code: self.http_status_code,
            grpc_status: self.grpc_status,
            protocol: &self.protocol,
        }
    }
}

impl SnapshotKeyView for SnapshotKeyRef<'_> {
    fn key_ref(&self) -> SnapshotKeyRef<'_> {
        *self
    }
}

impl std::hash::Hash for SnapshotMetadata {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key_ref().hash(state);
    }
}

impl std::hash::Hash for dyn SnapshotKeyView + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key_ref().hash(state);
    }
}

impl PartialEq for dyn SnapshotKeyView + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key_ref() == other.key_ref()
    }
}

impl Eq for dyn SnapshotKeyView + '_ {}

impl<'a> Borrow<dyn SnapshotKeyView + 'a> for SnapshotMetadata {
    fn borrow(&self) -> &(dyn SnapshotKeyView + 'a) {
        self
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq)]
pub struct SnapshotTotals {
    pub call_count: u64,
    pub charge_call: f64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub charge_bytes_sent: f64,
    pub charge_bytes_received: f64,
    pub charge_total: f64,
}

impl SnapshotTotals {
    fn delta_since(self, last: SnapshotTotals) -> Result<SnapshotTotals, String> {
        Ok(SnapshotTotals {
            call_count: self.call_count.saturating_sub(last.call_count),
            charge_call: non_negative_delta(self.charge_call, last.charge_call, "charge_call")?,
            bytes_sent: self.bytes_sent.saturating_sub(last.bytes_sent),
            bytes_received: self.bytes_received.saturating_sub(last.bytes_received),
            charge_bytes_sent: non_negative_delta(
                self.charge_bytes_sent,
                last.charge_bytes_sent,
                "charge_bytes_sent",
            )?,
            charge_bytes_received: non_negative_delta(
                self.charge_bytes_received,
                last.charge_bytes_received,
                "charge_bytes_received",
            )?,
            charge_total: non_negative_delta(self.charge_total, last.charge_total, "charge_total")?,
        })
    }

    fn is_zero(self) -> bool {
        self.call_count == 0
            && self.bytes_sent == 0
            && self.bytes_received == 0
            && self.charge_call == 0.0
            && self.charge_bytes_sent == 0.0
            && self.charge_bytes_received == 0.0
            && self.charge_total == 0.0
    }
}

struct SnapshotAtomicTotals {
    call_count: AtomicU64,
    charge_call_bits: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    charge_bytes_sent_bits: AtomicU64,
    charge_bytes_received_bits: AtomicU64,
    charge_total_bits: AtomicU64,
}

impl Default for SnapshotAtomicTotals {
    fn default() -> Self {
        Self {
            call_count: AtomicU64::new(0),
            charge_call_bits: AtomicU64::new(0f64.to_bits()),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            charge_bytes_sent_bits: AtomicU64::new(0f64.to_bits()),
            charge_bytes_received_bits: AtomicU64::new(0f64.to_bits()),
            charge_total_bits: AtomicU64::new(0f64.to_bits()),
        }
    }
}

impl SnapshotAtomicTotals {
    fn try_add(&self, charge: ChargeComputation) -> Result<(), String> {
        let added_calls = charge.call_count as u64;
        let previous =
            self.call_count
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                    current.checked_add(added_calls)
                });
        if previous.is_err() {
            return Err(format!(
                "{PLUGIN_NAME}: snapshot call_count overflowed u64 while accumulating"
            ));
        }
        add_f64_atomic(&self.charge_call_bits, charge.charge_call);
        self.bytes_sent
            .fetch_add(charge.bytes_sent, Ordering::Relaxed);
        self.bytes_received
            .fetch_add(charge.bytes_received, Ordering::Relaxed);
        add_f64_atomic(&self.charge_bytes_sent_bits, charge.charge_bytes_sent);
        add_f64_atomic(
            &self.charge_bytes_received_bits,
            charge.charge_bytes_received,
        );
        add_f64_atomic(&self.charge_total_bits, charge.charge_total);
        Ok(())
    }

    fn snapshot(&self) -> SnapshotTotals {
        SnapshotTotals {
            call_count: self.call_count.load(Ordering::Relaxed),
            charge_call: f64::from_bits(self.charge_call_bits.load(Ordering::Relaxed)),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            charge_bytes_sent: f64::from_bits(self.charge_bytes_sent_bits.load(Ordering::Relaxed)),
            charge_bytes_received: f64::from_bits(
                self.charge_bytes_received_bits.load(Ordering::Relaxed),
            ),
            charge_total: f64::from_bits(self.charge_total_bits.load(Ordering::Relaxed)),
        }
    }
}

struct SnapshotEntry {
    meta: SnapshotMetadata,
    totals: SnapshotAtomicTotals,
    last_seen_at: AtomicI64,
    /// Stable identity for this map slot. Assigned once at insert and never
    /// changed by in-place refreshes. Couples `last_emitted` cleanup to the
    /// exact entry generation that eviction removed.
    generation: u64,
    /// Bumped on every `record` (insert or refresh). Stale cleanup observes a
    /// revision and only evicts when that exact revision is still present, so a
    /// same-key refresh that races after the stale check cannot be deleted.
    revision: AtomicU64,
    /// Estimated retained bytes charged against `max_retained_bytes` at insert.
    retained_bytes: usize,
}

/// Baseline emitted for one accumulator generation of a snapshot identity.
struct LastEmitted {
    generation: u64,
    totals: SnapshotTotals,
}

struct PreparedSnapshot {
    events: Vec<ChargeEvent>,
    emitted_totals: Vec<(SnapshotMetadata, u64, SnapshotTotals)>,
}

/// Staged overflow moved out of the accumulator while its existing byte charge
/// remains owned by the accumulator.
///
/// Keeping the reservation in place closes a loss window: if a spool write
/// fails, another sink cannot consume this process-ceiling capacity while the
/// events are borrowed and make restoration of the already-admitted billing
/// deltas fail.
struct TakenOverflow {
    events: Vec<ChargeEvent>,
    retained_bytes: usize,
}

#[cfg(test)]
type CleanupAfterStaleCheckHook = Arc<dyn Fn() + Send + Sync + 'static>;

/// Outcome of attempting to accumulate one charge under cardinality/byte budgets.
#[derive(Debug)]
enum SnapshotRecordOutcome {
    Accumulated,
    /// New identity exceeded the hard budget; caller must durably spool this event.
    OverflowImmediate,
}

pub struct SnapshotAccumulator {
    entries: DashMap<SnapshotMetadata, SnapshotEntry>,
    last_emitted: DashMap<SnapshotMetadata, LastEmitted>,
    next_generation: AtomicU64,
    max_entries: usize,
    max_retained_bytes: usize,
    /// Authoritative identity-slot reservation gate. Reserved before a new key
    /// is published and released on eviction or a lost publish race, so the
    /// hard `max_entries` ceiling holds under concurrent inserts without a
    /// global request-path lock. Tracks `entries.len()` up to transient
    /// same-key reservation windows that only ever reject conservatively.
    reserved_entries: AtomicUsize,
    /// Combined retained-byte reservation (accumulator entries plus staged
    /// overflow). Both entry insertion and overflow staging CAS against this
    /// single counter so the combined hard ceiling cannot be exceeded even when
    /// they race.
    retained_bytes: AtomicUsize,
    /// Matching process-wide charge for [`Self::retained_bytes`].
    ///
    /// `max_retained_bytes` bounds **one** accumulator; without this the same
    /// attacker-shaped identity keys and staged overflow could be multiplied by
    /// the number of configured plugin instances and pending generations before
    /// anything refused. Every admission grows it before the key or the staged
    /// event exists, every eviction/drain/clear shrinks it by exactly the same
    /// amount, and `Drop` releases whatever is still held — so a generation that
    /// is dropped without an explicit clear cannot leak the charge.
    process_retained: GrowableProcessReservation,
    overflow_pending: Mutex<Vec<ChargeEvent>>,
    /// Overflow subset of `retained_bytes`, tracked separately so a take can
    /// transfer logical ownership without releasing the charge, while
    /// durable commit or clear releases exactly the staged portion.
    overflow_pending_bytes: AtomicUsize,
    /// Async snapshot-overflow jobs that can still re-stage an event after a
    /// durable spool failure. Full→Compact and finalization must wait for these
    /// jobs as well as terminal-hook admission guards before transferring or
    /// clearing accumulator state.
    overflow_deliveries_in_flight: AtomicUsize,
    /// Test-only callback invoked after a key is selected as a stale candidate
    /// and before conditional eviction. Production leaves this unset.
    #[cfg(test)]
    cleanup_after_stale_check_hook: Mutex<Option<CleanupAfterStaleCheckHook>>,
}

impl SnapshotAccumulator {
    pub fn new() -> Self {
        Self::with_limits(
            default_snapshot_max_entries(),
            default_snapshot_max_retained_bytes(),
        )
    }

    pub fn with_limits(max_entries: usize, max_retained_bytes: usize) -> Self {
        Self::with_limits_and_shards(
            max_entries,
            max_retained_bytes,
            crate::util::sharding::pool_shard_amount(0),
        )
    }

    /// Build an accumulator whose hot-path maps use `shard_amount` shards.
    ///
    /// `shard_amount` must already be normalized (production passes
    /// `PluginHttpClient::pool_shard_amount()`, which applies
    /// `FERRUM_POOL_SHARD_AMOUNT` exactly once). Both maps are written from the
    /// request path under attacker-shaped key cardinality, so they must not
    /// keep DashMap's default shard count.
    pub fn with_limits_and_shards(
        max_entries: usize,
        max_retained_bytes: usize,
        shard_amount: usize,
    ) -> Self {
        Self::with_limits_shards_and_ceiling(
            max_entries,
            max_retained_bytes,
            shard_amount,
            process_ceiling(),
        )
    }

    /// Build an accumulator whose retained state is charged to an explicit
    /// ceiling. Production always passes [`process_ceiling`]; external tests
    /// pass their own leaked ceiling so multi-instance saturation assertions
    /// stay exact alongside concurrently running tests.
    pub fn with_limits_shards_and_ceiling(
        max_entries: usize,
        max_retained_bytes: usize,
        shard_amount: usize,
        ceiling: &'static RetainedByteCeiling,
    ) -> Self {
        Self {
            entries: DashMap::with_shard_amount(shard_amount),
            last_emitted: DashMap::with_shard_amount(shard_amount),
            next_generation: AtomicU64::new(1),
            max_entries: max_entries.max(1),
            max_retained_bytes: max_retained_bytes.max(1),
            reserved_entries: AtomicUsize::new(0),
            retained_bytes: AtomicUsize::new(0),
            process_retained: GrowableProcessReservation::new(ceiling),
            overflow_pending: Mutex::new(Vec::new()),
            overflow_pending_bytes: AtomicUsize::new(0),
            overflow_deliveries_in_flight: AtomicUsize::new(0),
            #[cfg(test)]
            cleanup_after_stale_check_hook: Mutex::new(None),
        }
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Combined retained bytes (accumulator entries plus staged overflow).
    /// `retained_bytes` already tracks both, so the accessor is a single load.
    fn retained_bytes(&self) -> usize {
        self.retained_bytes.load(Ordering::Acquire)
    }

    fn begin_overflow_delivery(&self) {
        self.overflow_deliveries_in_flight
            .fetch_add(1, Ordering::AcqRel);
    }

    fn finish_overflow_delivery(&self) {
        self.overflow_deliveries_in_flight
            .fetch_sub(1, Ordering::AcqRel);
    }

    fn overflow_deliveries_in_flight(&self) -> usize {
        self.overflow_deliveries_in_flight.load(Ordering::Acquire)
    }

    pub fn retained_bytes_for_tests(&self) -> usize {
        self.retained_bytes()
    }

    /// Bytes this accumulator currently charges to the process-wide ceiling.
    /// External tests assert it tracks the per-instance counter exactly, so N
    /// instances cannot multiply past the shared ceiling.
    pub fn process_retained_bytes_for_tests(&self) -> usize {
        self.process_retained.held()
    }

    /// Release every process-wide charge as `Drop` would, without consuming the
    /// accumulator. External tests use it to assert exact release.
    pub fn clear_for_compaction_for_tests(&self) {
        self.clear_for_compaction();
    }

    /// Reserve one identity slot and its retained bytes against the hard
    /// ceilings before a new key is published. Returns `false` when either
    /// ceiling would be exceeded so the caller durably spools the charge. On a
    /// byte-ceiling refusal the already-taken slot reservation is released.
    fn try_reserve_identity(&self, entry_bytes: usize) -> bool {
        if self
            .reserved_entries
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < self.max_entries).then_some(count + 1)
            })
            .is_err()
        {
            return false;
        }
        if self.try_reserve_bytes(entry_bytes) {
            true
        } else {
            self.reserved_entries.fetch_sub(1, Ordering::AcqRel);
            false
        }
    }

    /// Reserve `bytes` against the combined retained-byte ceiling. Shared by
    /// entry insertion and overflow staging so their combined footprint can
    /// never exceed `max_retained_bytes` under concurrency.
    fn try_reserve_bytes(&self, bytes: usize) -> bool {
        // The process ceiling is taken first so a per-instance reservation is
        // never left held while the shared reservation fails.
        if !self.process_retained.try_grow(bytes) {
            return false;
        }
        if self
            .retained_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes)
                    .filter(|next| *next <= self.max_retained_bytes)
            })
            .is_ok()
        {
            true
        } else {
            self.process_retained.shrink_by(bytes);
            false
        }
    }

    /// Release a previously reserved identity slot and its retained bytes.
    fn release_identity(&self, entry_bytes: usize) {
        self.reserved_entries.fetch_sub(1, Ordering::AcqRel);
        self.retained_bytes.fetch_sub(entry_bytes, Ordering::AcqRel);
        self.process_retained.shrink_by(entry_bytes);
    }

    fn clear_for_compaction(&self) {
        self.entries.clear();
        self.last_emitted.clear();
        self.reserved_entries.store(0, Ordering::Release);
        self.retained_bytes.store(0, Ordering::Release);
        if let Ok(mut pending) = self.overflow_pending.lock() {
            pending.clear();
        }
        self.overflow_pending_bytes.store(0, Ordering::Release);
        // Both per-instance counters are now zero, so the whole process-wide
        // charge belongs to state that no longer exists. `release_all` is
        // idempotent and saturating, so a later drop cannot double-release.
        self.process_retained.release_all();
    }

    /// `consumer` (here and in `record_stream` / `record_websocket`) is the
    /// principal's already-bounded billing identity from
    /// [`principal_billing_identity`]; it is used verbatim as `consumer_id`.
    fn record_http(
        &self,
        summary: &TransactionSummary,
        consumer: &str,
        outcome: HttpBillingOutcome,
        charge: ChargeComputation,
    ) -> SnapshotRecordOutcome {
        let namespace = bounded_key_field(&summary.namespace, MAX_FIELD_LEN);
        let consumer_name = metadata_value_cow(&summary.metadata, &["consumer_name"]);
        let proxy_id = bounded_key_field(
            summary.proxy_id.as_deref().unwrap_or("unknown"),
            MAX_FIELD_LEN,
        );
        let proxy_name = bounded_key_field(
            summary.proxy_name.as_deref().unwrap_or("unknown"),
            MAX_FIELD_LEN,
        );
        let route_id = metadata_value_cow(&summary.metadata, &["route_id"]);
        let protocol = infer_http_protocol_cow(summary);
        self.record(
            SnapshotKeyRef {
                namespace: &namespace,
                consumer_id: consumer,
                consumer_name: consumer_name.as_deref(),
                proxy_id: &proxy_id,
                proxy_name: &proxy_name,
                route_id: route_id.as_deref(),
                status_code: outcome.status_code,
                http_status_code: Some(outcome.http_status_code),
                grpc_status: snapshot_http_outcome(outcome).grpc_status,
                protocol: &protocol,
            },
            charge,
        )
    }

    fn record_stream(
        &self,
        summary: &StreamTransactionSummary,
        consumer: &str,
        charge: ChargeComputation,
    ) -> SnapshotRecordOutcome {
        let namespace = bounded_key_field(&summary.namespace, MAX_FIELD_LEN);
        let consumer_name = metadata_value_cow(&summary.metadata, &["consumer_name"]);
        let proxy_id = bounded_key_field(&summary.proxy_id, MAX_FIELD_LEN);
        let proxy_name = bounded_key_field(
            summary.proxy_name.as_deref().unwrap_or("unknown"),
            MAX_FIELD_LEN,
        );
        let route_id = metadata_value_cow(&summary.metadata, &["route_id"]);
        let protocol = bounded_key_field(&summary.protocol, MAX_FIELD_LEN);
        self.record(
            SnapshotKeyRef {
                namespace: &namespace,
                consumer_id: consumer,
                consumer_name: consumer_name.as_deref(),
                proxy_id: &proxy_id,
                proxy_name: &proxy_name,
                route_id: route_id.as_deref(),
                status_code: STREAM_STATUS_SENTINEL,
                http_status_code: None,
                grpc_status: None,
                protocol: &protocol,
            },
            charge,
        )
    }

    fn record_websocket(
        &self,
        summary: &WsDisconnectContext,
        consumer: &str,
        charge: ChargeComputation,
    ) -> SnapshotRecordOutcome {
        let namespace = bounded_key_field(&summary.namespace, MAX_FIELD_LEN);
        let consumer_name = metadata_value_cow(&summary.metadata, &["consumer_name"]);
        let proxy_id = bounded_key_field(&summary.proxy_id, MAX_FIELD_LEN);
        let proxy_name = bounded_key_field(
            summary.proxy_name.as_deref().unwrap_or("unknown"),
            MAX_FIELD_LEN,
        );
        let route_id = metadata_value_cow(&summary.metadata, &["route_id"]);
        self.record(
            SnapshotKeyRef {
                namespace: &namespace,
                consumer_id: consumer,
                consumer_name: consumer_name.as_deref(),
                proxy_id: &proxy_id,
                proxy_name: &proxy_name,
                route_id: route_id.as_deref(),
                status_code: STREAM_STATUS_SENTINEL,
                http_status_code: None,
                grpc_status: None,
                protocol: "ws",
            },
            charge,
        )
    }

    fn record(&self, key: SnapshotKeyRef<'_>, charge: ChargeComputation) -> SnapshotRecordOutcome {
        self.record_at(key, charge, unix_timestamp_seconds())
    }

    fn record_at(
        &self,
        key: SnapshotKeyRef<'_>,
        charge: ChargeComputation,
        now: i64,
    ) -> SnapshotRecordOutcome {
        // Fast path: refresh an already-published identity in place with a
        // lookup borrowed from the request summary. No new admission is charged
        // and no owned key is built for a same-key refresh; the owned
        // `SnapshotMetadata` is materialized only on a miss.
        if let Some(entry) = self.entries.get(&key as &dyn SnapshotKeyView) {
            entry.last_seen_at.store(now, Ordering::Relaxed);
            entry.revision.fetch_add(1, Ordering::Relaxed);
            if let Err(error) = entry.totals.try_add(charge) {
                warn!(plugin = PLUGIN_NAME, error = %error, "Chargeback sink rejected impossible snapshot call_count overflow");
                return SnapshotRecordOutcome::OverflowImmediate;
            }
            return SnapshotRecordOutcome::Accumulated;
        }

        let meta = key.to_metadata();
        let entry_bytes = snapshot_metadata_retained_bytes(&meta);
        // Reserve the identity slot and its retained bytes against the hard
        // ceilings *before* publishing the key. Because the reservation is
        // atomic, concurrent new-key inserts can never publish state above
        // `max_entries`/`max_retained_bytes`, and the old publish-then-recheck
        // overshoot window (which could pin an over-budget entry when a same-key
        // refresh raced the recheck) no longer exists.
        if !self.try_reserve_identity(entry_bytes) {
            return SnapshotRecordOutcome::OverflowImmediate;
        }

        let key = meta.clone();
        let mut created = false;
        let refresh_result = {
            let entry = self.entries.entry(key.clone()).or_insert_with(|| {
                created = true;
                SnapshotEntry {
                    meta,
                    totals: SnapshotAtomicTotals::default(),
                    last_seen_at: AtomicI64::new(now),
                    generation: self.next_generation.fetch_add(1, Ordering::Relaxed),
                    revision: AtomicU64::new(0),
                    retained_bytes: entry_bytes,
                }
            });
            entry.last_seen_at.store(now, Ordering::Relaxed);
            entry.revision.fetch_add(1, Ordering::Relaxed);
            entry.totals.try_add(charge)
        };

        if !created {
            // Lost the publish race: another inserter already owns the single
            // reservation for this identity. Release ours exactly once so the
            // budget stays exact, and keep the winner's refresh above.
            self.release_identity(entry_bytes);
        }

        match refresh_result {
            Ok(()) => SnapshotRecordOutcome::Accumulated,
            Err(error) => {
                warn!(plugin = PLUGIN_NAME, error = %error, "Chargeback sink rejected impossible snapshot call_count overflow");
                if created {
                    // The freshly created identity could not accept the charge
                    // and still holds zero totals. Roll it back (releasing its
                    // reservation) unless a concurrent refresh already attached
                    // real totals, in which case its reservation is legitimate.
                    self.remove_pristine_entry(&key);
                }
                SnapshotRecordOutcome::OverflowImmediate
            }
        }
    }

    /// Remove a just-created identity that never accepted a charge, releasing
    /// its reservation. A concurrent same-key refresh that attached real totals
    /// keeps the entry (and the single reservation that backs it).
    fn remove_pristine_entry(&self, key: &SnapshotMetadata) {
        if let Some((_, evicted)) = self.entries.remove_if(key, |_, live| {
            live.totals.snapshot().is_zero() && live.revision.load(Ordering::Relaxed) <= 1
        }) {
            self.release_identity(evicted.retained_bytes);
        }
    }

    fn stage_overflow_event(&self, event: ChargeEvent) -> bool {
        let bytes = charge_event_retained_bytes(&event);
        // Reserve against the combined retained-byte ceiling shared with entry
        // insertion, so concurrent staging and new-key admission can never push
        // the accumulator over `max_retained_bytes`.
        if !self.try_reserve_bytes(bytes) {
            return false;
        }
        let mut pending = match self.overflow_pending.lock() {
            Ok(pending) => pending,
            Err(poisoned) => poisoned.into_inner(),
        };
        pending.push(event);
        // Track the staged portion of the combined reservation so take can
        // transfer ownership and durable commit or clear can release exactly
        // these bytes.
        self.overflow_pending_bytes
            .fetch_add(bytes, Ordering::AcqRel);
        true
    }

    pub fn stage_overflow_event_for_tests(&self, event: ChargeEvent) -> bool {
        self.stage_overflow_event(event)
    }

    /// Deterministic external-test probe for borrowed overflow ownership.
    ///
    /// Returns `(taken_events, taken_bytes, held_while_taken,
    /// competing_byte_admitted, pending_after_restore, held_after_restore)`.
    /// Tests set `ceiling.max()` to the staged charge before calling this. A
    /// correct take keeps the ceiling saturated, so the competing byte is
    /// refused and restoration cannot need a second admission.
    pub fn probe_taken_overflow_ownership_for_tests(
        &self,
        ceiling: &'static RetainedByteCeiling,
    ) -> (usize, usize, usize, bool, usize, usize) {
        let taken = self.take_overflow_pending();
        let taken_events = taken.events.len();
        let taken_bytes = taken.retained_bytes;
        let held_while_taken = self.process_retained.held();
        let competing = ceiling.try_acquire(1);
        let competing_byte_admitted = competing.is_some();
        drop(competing);
        self.restore_taken_overflow(taken);
        (
            taken_events,
            taken_bytes,
            held_while_taken,
            competing_byte_admitted,
            self.overflow_pending_len(),
            self.process_retained.held(),
        )
    }

    fn take_overflow_pending(&self) -> TakenOverflow {
        let mut pending = match self.overflow_pending.lock() {
            Ok(pending) => pending,
            Err(poisoned) => poisoned.into_inner(),
        };
        TakenOverflow {
            events: std::mem::take(&mut *pending),
            // Move the logical ownership out of `overflow_pending`, but keep
            // both byte reservations charged until durable success commits the
            // take or failure restores it. A concurrent stage starts a fresh
            // `overflow_pending_bytes` subtotal without being released by this
            // take.
            retained_bytes: self.overflow_pending_bytes.swap(0, Ordering::AcqRel),
        }
    }

    /// Commit a successfully persisted overflow take, releasing the reservation
    /// that stayed charged while the events were outside the accumulator.
    fn commit_taken_overflow(&self, retained_bytes: usize) {
        if retained_bytes == 0 {
            return;
        }
        self.retained_bytes
            .fetch_sub(retained_bytes, Ordering::AcqRel);
        self.process_retained.shrink_by(retained_bytes);
    }

    /// Restore a failed overflow take without any new byte admission.
    ///
    /// The old events precede concurrently staged ones, preserving retry order.
    /// Their retained-byte charge never left the accumulator, so restoration
    /// cannot fail under process-wide ceiling pressure.
    fn restore_taken_overflow(&self, mut taken: TakenOverflow) {
        if taken.events.is_empty() {
            debug_assert_eq!(taken.retained_bytes, 0);
            return;
        }
        let mut pending = match self.overflow_pending.lock() {
            Ok(pending) => pending,
            Err(poisoned) => poisoned.into_inner(),
        };
        taken.events.append(&mut pending);
        *pending = taken.events;
        self.overflow_pending_bytes
            .fetch_add(taken.retained_bytes, Ordering::AcqRel);
    }

    /// Staged overflow events still awaiting durable handoff.
    fn overflow_pending_len(&self) -> usize {
        match self.overflow_pending.lock() {
            Ok(pending) => pending.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// Conservative process-ceiling bound for the delta projection this
    /// accumulator would produce right now.
    ///
    /// `prepare_deltas` allocates two attacker-shaped copies per live identity —
    /// the emitted `ChargeEvent` and the `emitted_totals` key clone — on top of
    /// the entries and staged overflow that are already charged. `per_event_extra`
    /// covers the per-event fields that come from configuration rather than from
    /// the accumulator key.
    fn delta_projection_bound(&self, per_event_extra: usize) -> Option<usize> {
        let identities = self
            .entries
            .len()
            .checked_add(self.overflow_pending_len())?;
        self.retained_bytes()
            .checked_mul(SNAPSHOT_PROJECTION_COPIES)?
            .checked_add(identities.checked_mul(per_event_extra)?)
    }

    pub fn compute_deltas(
        &self,
        config: &ApiChargebackSinkConfig,
        node_id: &str,
        received_at: i64,
        snapshot_id: &str,
    ) -> Result<Vec<ChargeEvent>, String> {
        let prepared = self.prepare_deltas(config, node_id, received_at, snapshot_id)?;
        self.commit_prepared(&prepared);
        Ok(prepared.events)
    }

    fn prepare_deltas(
        &self,
        config: &ApiChargebackSinkConfig,
        node_id: &str,
        received_at: i64,
        snapshot_id: &str,
    ) -> Result<PreparedSnapshot, String> {
        let mut events = Vec::new();
        let mut emitted_totals = Vec::new();
        for entry in self.entries.iter() {
            let key = entry.key().clone();
            let generation = entry.value().generation;
            let current = entry.value().totals.snapshot();
            // Ignore a baseline tagged for a different generation (for example
            // an orphan left after eviction+reinsert). That treats the live
            // entry as starting from zero rather than subtracting a stale
            // prior total.
            let last = self
                .last_emitted
                .get(&key)
                .filter(|value| value.generation == generation)
                .map(|value| value.totals)
                .unwrap_or_default();
            let delta = current.delta_since(last)?;
            if !delta.is_zero() || config.snapshot.emit_zero_deltas {
                events.push(event_from_snapshot(
                    &entry.value().meta,
                    delta,
                    config,
                    node_id,
                    received_at,
                    snapshot_id,
                ));
                emitted_totals.push((key, generation, current));
            }
        }
        Ok(PreparedSnapshot {
            events,
            emitted_totals,
        })
    }

    // Only the external `compute_deltas` test contract still commits a whole
    // `PreparedSnapshot`; production moves the projection apart and commits the
    // emitted totals directly.
    fn commit_prepared(&self, prepared: &PreparedSnapshot) {
        self.commit_emitted_totals(&prepared.emitted_totals);
    }

    fn commit_emitted_totals(&self, emitted_totals: &[(SnapshotMetadata, u64, SnapshotTotals)]) {
        for (key, generation, current) in emitted_totals {
            // Publish the baseline only while this generation is still live so
            // a concurrent eviction cannot leave an orphaned baseline that a
            // later reinsert would mis-subtract, and so we cannot overwrite a
            // newer generation's baseline with an older snapshot read.
            if let Some(entry) = self.entries.get(key)
                && entry.generation == *generation
            {
                // Keep the entry guard through publication. Cleanup cannot
                // evict this generation and remove its baseline between
                // the generation check and the insert.
                self.last_emitted.insert(
                    key.clone(),
                    LastEmitted {
                        generation: *generation,
                        totals: *current,
                    },
                );
            }
        }
    }

    fn entry_has_uncommitted_delta(&self, entry: &SnapshotEntry) -> bool {
        let current = entry.totals.snapshot();
        let last = self
            .last_emitted
            .get(&entry.meta)
            .filter(|value| value.generation == entry.generation)
            .map(|value| value.totals)
            .unwrap_or_default();
        match current.delta_since(last) {
            Ok(delta) => !delta.is_zero(),
            // Fail closed: non-finite/regressed state must not be deleted.
            Err(_) => true,
        }
    }

    pub fn cleanup_stale_for_tests(&self, stale_entry_ttl_secs: u64) -> usize {
        self.cleanup_stale(unix_timestamp_seconds(), stale_entry_ttl_secs)
    }

    #[cfg(test)]
    fn set_cleanup_after_stale_check_hook(&self, hook: Option<CleanupAfterStaleCheckHook>) {
        if let Ok(mut slot) = self.cleanup_after_stale_check_hook.lock() {
            *slot = hook;
        }
    }

    #[cfg(test)]
    fn run_cleanup_after_stale_check_hook(&self) {
        let hook = self
            .cleanup_after_stale_check_hook
            .lock()
            .ok()
            .and_then(|slot| slot.clone());
        if let Some(hook) = hook {
            hook();
        }
    }

    fn cleanup_stale(&self, now: i64, stale_entry_ttl_secs: u64) -> usize {
        let cutoff = now.saturating_sub(stale_entry_ttl_secs.min(i64::MAX as u64) as i64);
        // Candidate scan is best-effort. Eviction re-validates generation,
        // revision, staleness, and pending-delta state atomically under the
        // DashMap shard lock so a same-key refresh cannot be deleted, unemitted
        // totals survive TTL, and unrelated keys stay non-blocking.
        let candidates: Vec<(SnapshotMetadata, u64, u64)> = self
            .entries
            .iter()
            .filter(|entry| {
                entry.value().last_seen_at.load(Ordering::Relaxed) <= cutoff
                    && !self.entry_has_uncommitted_delta(entry.value())
            })
            .map(|entry| {
                (
                    entry.key().clone(),
                    entry.value().generation,
                    entry.value().revision.load(Ordering::Relaxed),
                )
            })
            .collect();
        let mut removed = 0;
        for (key, observed_generation, observed_revision) in candidates {
            #[cfg(test)]
            self.run_cleanup_after_stale_check_hook();
            if let Some((_, evicted)) = self.entries.remove_if(&key, |_, entry| {
                entry.generation == observed_generation
                    && entry.revision.load(Ordering::Relaxed) == observed_revision
                    && entry.last_seen_at.load(Ordering::Relaxed) <= cutoff
                    && !self.entry_has_uncommitted_delta(entry)
            }) {
                // Drop the baseline only for the generation that was actually
                // evicted. A concurrent reinsert+emit for a newer generation
                // must keep its last_emitted row.
                self.last_emitted.remove_if(&key, |_, baseline| {
                    baseline.generation == evicted.generation
                });
                self.release_identity(evicted.retained_bytes);
                removed += 1;
            }
        }
        removed
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_for_test(
        &self,
        namespace: &str,
        consumer: &str,
        proxy_id: &str,
        proxy_name: &str,
        status_code: u16,
        protocol: &str,
        charge: ChargeComputation,
    ) {
        let _ = self.record_at(
            SnapshotKeyRef {
                namespace,
                consumer_id: consumer,
                consumer_name: None,
                proxy_id,
                proxy_name,
                route_id: None,
                status_code,
                http_status_code: (protocol == "http").then_some(status_code),
                grpc_status: None,
                protocol,
            },
            charge,
            unix_timestamp_seconds(),
        );
    }

    /// Record a charge and report whether it was accumulated (`true`) or spilled
    /// to durable overflow (`false`). Adversarial concurrency tests tally the
    /// two outcomes to prove no charge is double-counted or silently dropped.
    #[allow(clippy::too_many_arguments)]
    pub fn record_accumulated_for_test(
        &self,
        namespace: &str,
        consumer: &str,
        proxy_id: &str,
        proxy_name: &str,
        status_code: u16,
        protocol: &str,
        charge: ChargeComputation,
    ) -> bool {
        matches!(
            self.record_at(
                SnapshotKeyRef {
                    namespace,
                    consumer_id: consumer,
                    consumer_name: None,
                    proxy_id,
                    proxy_name,
                    route_id: None,
                    status_code,
                    http_status_code: (protocol == "http").then_some(status_code),
                    grpc_status: None,
                    protocol,
                },
                charge,
                unix_timestamp_seconds(),
            ),
            SnapshotRecordOutcome::Accumulated
        )
    }

    /// Sum of accumulated `call_count` across every live identity. Equals the
    /// number of accumulated records in a test that seeds one call per record.
    pub fn total_call_count_for_tests(&self) -> u64 {
        self.entries
            .iter()
            .map(|entry| entry.value().totals.call_count.load(Ordering::Relaxed))
            .fold(0u64, u64::saturating_add)
    }

    #[doc(hidden)]
    pub fn record_http_for_test(
        &self,
        summary: &TransactionSummary,
        consumer: &str,
        charge: ChargeComputation,
    ) {
        let consumer_id = principal_billing_identity(
            crate::plugins::utils::principal::Principal::Consumer(consumer),
            MAX_FIELD_LEN,
        );
        let _ = self.record_http(summary, &consumer_id, http_billing_outcome(summary), charge);
    }

    /// Seed a single identity with an arbitrary `call_count` for boundary tests.
    #[doc(hidden)]
    // External boundary tests need every identity dimension explicit.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn seed_call_count_for_test(
        &self,
        namespace: &str,
        consumer: &str,
        proxy_id: &str,
        proxy_name: &str,
        status_code: u16,
        protocol: &str,
        call_count: u64,
    ) {
        let meta = SnapshotMetadata {
            namespace: namespace.to_string(),
            consumer_id: consumer.to_string(),
            consumer_name: None,
            proxy_id: proxy_id.to_string(),
            proxy_name: proxy_name.to_string(),
            route_id: None,
            status_code,
            http_status_code: (protocol == "http").then_some(status_code),
            grpc_status: None,
            protocol: protocol.to_string(),
        };
        let entry_bytes = snapshot_metadata_retained_bytes(&meta);
        let key = meta.clone();
        let entry = self.entries.entry(key).or_insert_with(|| SnapshotEntry {
            meta,
            totals: SnapshotAtomicTotals::default(),
            last_seen_at: AtomicI64::new(unix_timestamp_seconds()),
            generation: self.next_generation.fetch_add(1, Ordering::Relaxed),
            revision: AtomicU64::new(0),
            retained_bytes: entry_bytes,
        });
        if entry.totals.call_count.load(Ordering::Relaxed) == 0
            && entry.revision.load(Ordering::Relaxed) == 0
        {
            self.reserved_entries.fetch_add(1, Ordering::AcqRel);
            self.retained_bytes.fetch_add(entry_bytes, Ordering::AcqRel);
            // Keep the process-wide charge in lockstep with the per-instance
            // counter so a seeded identity releases exactly what it took.
            let _ = self.process_retained.try_grow(entry_bytes);
        }
        entry.totals.call_count.store(call_count, Ordering::Relaxed);
        entry.revision.fetch_add(1, Ordering::Relaxed);
        entry
            .last_seen_at
            .store(unix_timestamp_seconds(), Ordering::Relaxed);
    }
}

impl Default for SnapshotAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

fn start_snapshot_task(
    accumulator: Arc<SnapshotAccumulator>,
    runtime: Arc<SinkRuntime>,
    config: Arc<ApiChargebackSinkConfig>,
    node_id: Arc<str>,
    commit_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    emission_lock: Arc<Mutex<()>>,
) -> tokio::task::JoinHandle<bool> {
    tokio::spawn(async move {
        if *shutdown_rx.borrow() {
            return if *commit_rx.borrow() {
                emit_final_snapshot_to_spool_off_thread(
                    Arc::clone(&accumulator),
                    Arc::clone(&runtime),
                    Arc::clone(&config),
                    Arc::clone(&node_id),
                    Arc::clone(&emission_lock),
                )
                .await
            } else {
                true
            };
        }
        let commit_observer = commit_rx.clone();
        let committed = tokio::select! {
            committed = wait_until_committed(commit_rx) => committed,
            _ = wait_for_snapshot_shutdown(&mut shutdown_rx) => {
                if *commit_observer.borrow() {
                    return emit_final_snapshot_to_spool_off_thread(
                        Arc::clone(&accumulator),
                        Arc::clone(&runtime),
                        Arc::clone(&config),
                        Arc::clone(&node_id),
                        Arc::clone(&emission_lock),
                    )
                    .await;
                }
                false
            },
        };
        if !committed {
            return true;
        }
        let mut snapshot_timer =
            tokio::time::interval(Duration::from_secs(config.snapshot.interval_secs));
        let mut cleanup_timer =
            tokio::time::interval(Duration::from_secs(config.snapshot.cleanup_interval_secs));
        // Tokio intervals are immediately ready on their first tick. Consume
        // those scheduling ticks so the documented interval starts at
        // generation commit instead of racing the first request.
        snapshot_timer.tick().await;
        cleanup_timer.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = wait_for_snapshot_shutdown(&mut shutdown_rx) => {
                    return emit_final_snapshot_to_spool_off_thread(
                        Arc::clone(&accumulator),
                        Arc::clone(&runtime),
                        Arc::clone(&config),
                        Arc::clone(&node_id),
                        Arc::clone(&emission_lock),
                    )
                    .await;
                }
                _ = snapshot_timer.tick() => {
                    let _ = emit_periodic_snapshot_off_thread(
                        Arc::clone(&accumulator),
                        Arc::clone(&runtime),
                        Arc::clone(&config),
                        Arc::clone(&node_id),
                        Arc::clone(&emission_lock),
                    )
                    .await;
                }
                _ = cleanup_timer.tick() => {
                    let removed = accumulator.cleanup_stale(
                        unix_timestamp_seconds(),
                        config.snapshot.stale_entry_ttl_secs,
                    );
                    if removed > 0 {
                        invalidate_status_cache();
                    }
                }
            }
        }
    })
}

async fn emit_periodic_snapshot_off_thread(
    accumulator: Arc<SnapshotAccumulator>,
    runtime: Arc<SinkRuntime>,
    config: Arc<ApiChargebackSinkConfig>,
    node_id: Arc<str>,
    emission_lock: Arc<Mutex<()>>,
) -> Result<usize, String> {
    let metrics = Arc::clone(&runtime.metrics);
    let generation = runtime.generation;
    match tokio::task::spawn_blocking(move || {
        emit_periodic_snapshot(&accumulator, &runtime, &config, &node_id, &emission_lock)
    })
    .await
    {
        Ok(result) => result,
        Err(error) => {
            let error = format!("periodic snapshot worker did not complete: {error}");
            metrics.record_failure(FailureReason::Serialize, error.clone());
            warn!(
                plugin = PLUGIN_NAME,
                generation,
                error = %error,
                "Chargeback sink periodic snapshot worker failed"
            );
            Err(error)
        }
    }
}

async fn emit_final_snapshot_to_spool_off_thread(
    accumulator: Arc<SnapshotAccumulator>,
    runtime: Arc<SinkRuntime>,
    config: Arc<ApiChargebackSinkConfig>,
    node_id: Arc<str>,
    emission_lock: Arc<Mutex<()>>,
) -> bool {
    let metrics = Arc::clone(&runtime.metrics);
    let generation = runtime.generation;
    match tokio::task::spawn_blocking(move || {
        emit_final_snapshot_to_spool(&accumulator, &runtime, &config, &node_id, &emission_lock)
    })
    .await
    {
        Ok(durable) => durable,
        Err(error) => {
            metrics.record_failure(
                FailureReason::Serialize,
                format!("final snapshot worker did not complete: {error}"),
            );
            warn!(
                plugin = PLUGIN_NAME,
                generation,
                error = %error,
                "Chargeback sink final snapshot worker failed; generation state retained"
            );
            false
        }
    }
}

fn emit_periodic_snapshot(
    accumulator: &SnapshotAccumulator,
    runtime: &SinkRuntime,
    config: &ApiChargebackSinkConfig,
    node_id: &str,
    emission_lock: &Mutex<()>,
) -> Result<usize, String> {
    let _emission_guard = match emission_lock.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let snapshot_id = new_ulid();
    let received_at = unix_timestamp_nanos();
    // The projection coexists with the still-charged accumulator, so reserve it
    // before it is built. Refusal is a retryable emission failure: no baseline
    // is advanced and the next tick retries.
    let _projection =
        reserve_delta_projection(accumulator, config, node_id).inspect_err(|error| {
            runtime
                .metrics
                .record_failure(FailureReason::Serialize, error.clone());
        })?;
    let prepared = match accumulator.prepare_deltas(config, node_id, received_at, &snapshot_id) {
        Ok(prepared) => prepared,
        Err(error) => {
            runtime
                .metrics
                .record_failure(FailureReason::Serialize, error.clone());
            warn!(
                plugin = PLUGIN_NAME,
                error = %error,
                "Chargeback sink snapshot arithmetic failed; no delta was advanced"
            );
            return Err(error);
        }
    };
    let PreparedSnapshot {
        events: delta_events,
        emitted_totals,
    } = prepared;
    // Take the staged overflow instead of cloning it, and move the prepared
    // deltas rather than copying them: both were previously duplicated into a
    // third uncharged full-batch vector.
    let taken = accumulator.take_overflow_pending();
    let overflow_count = taken.events.len();
    let overflow_retained_bytes = taken.retained_bytes;
    let mut events = taken.events;
    events.extend(delta_events);
    let event_count = events.len();
    if event_count == 0 {
        accumulator.commit_taken_overflow(overflow_retained_bytes);
        return Ok(0);
    }
    let Some(spool) = runtime.spool.as_ref() else {
        let error = "snapshot emission requires an available spool".to_string();
        runtime
            .metrics
            .record_failure(FailureReason::Serialize, error.clone());
        restage_borrowed_overflow(accumulator, events, overflow_count, overflow_retained_bytes);
        return Err(error);
    };
    // Bind the result first so the borrow of `events` ends before the failure
    // arm needs to move them back into bounded staging.
    let outcome = spool_snapshot_chunks(spool, &events);
    let written = outcome.written;
    // Snapshot mode requires the spool. It is the durable commit point before
    // the accumulator baseline advances; the same event IDs are then enqueued as
    // a low-latency delivery attempt. A reload racing this point can abort the
    // queue worker without losing or double-charging the snapshot: replay is
    // idempotent on event_id. The staged overflow was already taken above, so
    // durable success simply keeps the durable prefix taken.
    let durable = settle_snapshot_emission(
        accumulator,
        events,
        written,
        overflow_count,
        overflow_retained_bytes,
        &emitted_totals,
    );
    if written > 0 {
        runtime
            .metrics
            .snapshot_emits_total
            .fetch_add(written as u64, Ordering::Relaxed);
        for event in durable {
            // Already durable: the delivery attempt below must never be able
            // to report billing loss for a spooled, replayable row.
            enqueue_pre_spooled_charge_event(runtime, event);
        }
    }
    if let Some(error) = outcome.error {
        runtime
            .metrics
            .spool_available
            .store(false, Ordering::Release);
        let error = format!("periodic snapshot spool handoff failed: {error}");
        runtime
            .metrics
            .record_failure(FailureReason::Serialize, error.clone());
        warn!(
            plugin = PLUGIN_NAME,
            generation = runtime.generation,
            durable_rows = written,
            error = %error,
            "Chargeback sink could not durably spool its whole periodic snapshot; only the durable prefix advanced a baseline"
        );
        invalidate_status_cache();
        return Err(error);
    }
    debug_assert_eq!(written, event_count);
    invalidate_status_cache();
    Ok(written)
}

async fn wait_for_snapshot_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    while !*(*shutdown_rx).borrow() {
        if shutdown_rx.changed().await.is_err() {
            break;
        }
    }
}

fn emit_final_snapshot_to_spool(
    accumulator: &SnapshotAccumulator,
    runtime: &SinkRuntime,
    config: &ApiChargebackSinkConfig,
    node_id: &str,
    emission_lock: &Mutex<()>,
) -> bool {
    let _emission_guard = match emission_lock.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let snapshot_id = new_ulid();
    let received_at = unix_timestamp_nanos();
    let _projection = match reserve_delta_projection(accumulator, config, node_id) {
        Ok(reservation) => reservation,
        Err(error) => {
            runtime
                .metrics
                .record_failure(FailureReason::Serialize, error.clone());
            warn!(
                plugin = PLUGIN_NAME,
                generation = runtime.generation,
                error = %error,
                "Chargeback sink final snapshot could not reserve its projection; generation state retained"
            );
            return false;
        }
    };
    let prepared = match accumulator.prepare_deltas(config, node_id, received_at, &snapshot_id) {
        Ok(prepared) => prepared,
        Err(error) => {
            runtime
                .metrics
                .record_failure(FailureReason::Serialize, error.clone());
            warn!(
                plugin = PLUGIN_NAME,
                generation = runtime.generation,
                error = %error,
                "Chargeback sink final snapshot arithmetic failed; generation state retained"
            );
            return false;
        }
    };
    let PreparedSnapshot {
        events: delta_events,
        emitted_totals,
    } = prepared;
    let taken = accumulator.take_overflow_pending();
    let overflow_count = taken.events.len();
    let overflow_retained_bytes = taken.retained_bytes;
    let mut events = taken.events;
    events.extend(delta_events);
    if events.is_empty() {
        accumulator.commit_taken_overflow(overflow_retained_bytes);
        return true;
    }
    let Some(spool) = runtime.spool.as_ref() else {
        runtime.metrics.record_failure(
            FailureReason::Serialize,
            "snapshot finalization requires an available spool",
        );
        restage_borrowed_overflow(accumulator, events, overflow_count, overflow_retained_bytes);
        return false;
    };
    // Bind the result first so the borrow of `events` ends before the failure
    // arm needs to move them back into bounded staging.
    let outcome = spool_snapshot_chunks(spool, &events);
    let written = outcome.written;
    drop(settle_snapshot_emission(
        accumulator,
        events,
        written,
        overflow_count,
        overflow_retained_bytes,
        &emitted_totals,
    ));
    if written > 0 {
        runtime
            .metrics
            .snapshot_emits_total
            .fetch_add(written as u64, Ordering::Relaxed);
    }
    if let Some(error) = outcome.error {
        runtime
            .metrics
            .spool_available
            .store(false, Ordering::Release);
        runtime.metrics.record_failure(
            FailureReason::Serialize,
            format!("final snapshot spool handoff failed: {error}"),
        );
        warn!(
            plugin = PLUGIN_NAME,
            generation = runtime.generation,
            durable_rows = written,
            error = %error,
            "Chargeback sink could not durably spool its whole final snapshot; generation state retained"
        );
        invalidate_status_cache();
        return false;
    }
    invalidate_status_cache();
    true
}

/// `consumer_id` (here and in the stream/WebSocket builders) is the
/// principal's already-bounded billing identity from
/// [`principal_billing_identity`], moved into the event.
fn event_from_http_summary(
    summary: &TransactionSummary,
    consumer_id: String,
    outcome: HttpBillingOutcome,
    charge: ChargeComputation,
    config: &ApiChargebackSinkConfig,
    node_id: &str,
    snapshot_id: Option<String>,
) -> ChargeEvent {
    let metadata = &summary.metadata;
    ChargeEvent {
        event_id: new_ulid(),
        received_at: unix_timestamp_nanos(),
        node_id: bound_string(node_id, MAX_FIELD_LEN),
        namespace: bound_key_field(&summary.namespace, MAX_FIELD_LEN),
        consumer_id,
        consumer_name: metadata_value(metadata, &["consumer_name"]),
        proxy_id: bound_key_field(
            summary.proxy_id.as_deref().unwrap_or("unknown"),
            MAX_FIELD_LEN,
        ),
        proxy_name: bound_key_field(
            summary.proxy_name.as_deref().unwrap_or("unknown"),
            MAX_FIELD_LEN,
        ),
        route_id: metadata_value(metadata, &["route_id"]),
        status_code: outcome.status_code,
        http_status_code: Some(outcome.http_status_code),
        grpc_status: outcome.grpc_status,
        protocol: infer_http_protocol(summary),
        call_count: u64::from(charge.call_count),
        charge_call: charge.charge_call,
        bytes_sent: charge.bytes_sent,
        bytes_received: charge.bytes_received,
        charge_bytes_sent: charge.charge_bytes_sent,
        charge_bytes_received: charge.charge_bytes_received,
        charge_total: charge.charge_total,
        currency: config.currency.clone(),
        pricing_version: config.pricing_version.clone(),
        request_id: if config.include_request_id {
            metadata_value(metadata, &[super::REQUEST_ID_METADATA_KEY])
        } else {
            None
        },
        trace_id: if config.include_trace_id {
            metadata_value(metadata, &["trace_id", "traceparent"])
        } else {
            None
        },
        snapshot_id,
    }
}

fn event_from_stream_summary(
    summary: &StreamTransactionSummary,
    consumer_id: String,
    charge: ChargeComputation,
    config: &ApiChargebackSinkConfig,
    node_id: &str,
    snapshot_id: Option<String>,
) -> ChargeEvent {
    let metadata = &summary.metadata;
    ChargeEvent {
        event_id: new_ulid(),
        received_at: unix_timestamp_nanos(),
        node_id: bound_string(node_id, MAX_FIELD_LEN),
        namespace: bound_key_field(&summary.namespace, MAX_FIELD_LEN),
        consumer_id,
        consumer_name: metadata_value(metadata, &["consumer_name"]),
        proxy_id: bound_key_field(&summary.proxy_id, MAX_FIELD_LEN),
        proxy_name: bound_key_field(
            summary.proxy_name.as_deref().unwrap_or("unknown"),
            MAX_FIELD_LEN,
        ),
        route_id: metadata_value(metadata, &["route_id"]),
        status_code: STREAM_STATUS_SENTINEL,
        http_status_code: None,
        grpc_status: None,
        protocol: bound_key_field(&summary.protocol, MAX_FIELD_LEN),
        call_count: u64::from(charge.call_count),
        charge_call: charge.charge_call,
        bytes_sent: charge.bytes_sent,
        bytes_received: charge.bytes_received,
        charge_bytes_sent: charge.charge_bytes_sent,
        charge_bytes_received: charge.charge_bytes_received,
        charge_total: charge.charge_total,
        currency: config.currency.clone(),
        pricing_version: config.pricing_version.clone(),
        request_id: if config.include_request_id {
            metadata_value(metadata, &[super::REQUEST_ID_METADATA_KEY])
        } else {
            None
        },
        trace_id: if config.include_trace_id {
            metadata_value(metadata, &["trace_id", "traceparent"])
        } else {
            None
        },
        snapshot_id,
    }
}

fn event_from_ws_summary(
    summary: &WsDisconnectContext,
    consumer_id: String,
    charge: ChargeComputation,
    config: &ApiChargebackSinkConfig,
    node_id: &str,
    snapshot_id: Option<String>,
) -> ChargeEvent {
    let metadata = &summary.metadata;
    ChargeEvent {
        event_id: new_ulid(),
        received_at: unix_timestamp_nanos(),
        node_id: bound_string(node_id, MAX_FIELD_LEN),
        namespace: bound_key_field(&summary.namespace, MAX_FIELD_LEN),
        consumer_id,
        consumer_name: metadata_value(metadata, &["consumer_name"]),
        proxy_id: bound_key_field(&summary.proxy_id, MAX_FIELD_LEN),
        proxy_name: bound_key_field(
            summary.proxy_name.as_deref().unwrap_or("unknown"),
            MAX_FIELD_LEN,
        ),
        route_id: metadata_value(metadata, &["route_id"]),
        status_code: STREAM_STATUS_SENTINEL,
        http_status_code: None,
        grpc_status: None,
        protocol: "ws".to_string(),
        call_count: u64::from(charge.call_count),
        charge_call: charge.charge_call,
        bytes_sent: charge.bytes_sent,
        bytes_received: charge.bytes_received,
        charge_bytes_sent: charge.charge_bytes_sent,
        charge_bytes_received: charge.charge_bytes_received,
        charge_total: charge.charge_total,
        currency: config.currency.clone(),
        pricing_version: config.pricing_version.clone(),
        request_id: if config.include_request_id {
            metadata_value(metadata, &[super::REQUEST_ID_METADATA_KEY])
        } else {
            None
        },
        trace_id: if config.include_trace_id {
            metadata_value(metadata, &["trace_id", "traceparent"])
        } else {
            None
        },
        snapshot_id,
    }
}

fn event_from_snapshot(
    meta: &SnapshotMetadata,
    totals: SnapshotTotals,
    config: &ApiChargebackSinkConfig,
    node_id: &str,
    received_at: i64,
    snapshot_id: &str,
) -> ChargeEvent {
    ChargeEvent {
        event_id: new_ulid(),
        received_at,
        node_id: bound_string(node_id, MAX_FIELD_LEN),
        namespace: meta.namespace.clone(),
        consumer_id: meta.consumer_id.clone(),
        consumer_name: meta.consumer_name.clone(),
        proxy_id: meta.proxy_id.clone(),
        proxy_name: meta.proxy_name.clone(),
        route_id: meta.route_id.clone(),
        status_code: meta.status_code,
        http_status_code: meta.http_status_code,
        grpc_status: meta.grpc_status,
        protocol: meta.protocol.clone(),
        call_count: totals.call_count,
        charge_call: totals.charge_call,
        bytes_sent: totals.bytes_sent,
        bytes_received: totals.bytes_received,
        charge_bytes_sent: totals.charge_bytes_sent,
        charge_bytes_received: totals.charge_bytes_received,
        charge_total: totals.charge_total,
        currency: config.currency.clone(),
        pricing_version: config.pricing_version.clone(),
        request_id: None,
        trace_id: None,
        snapshot_id: Some(snapshot_id.to_string()),
    }
}

fn infer_http_protocol(summary: &TransactionSummary) -> String {
    infer_http_protocol_cow(summary).into_owned()
}

fn infer_http_protocol_cow(summary: &TransactionSummary) -> std::borrow::Cow<'_, str> {
    if is_websocket_handshake(summary) {
        return std::borrow::Cow::Borrowed("ws");
    }
    if let Some(protocol) = summary
        .metadata
        .get("request_protocol")
        .or_else(|| summary.metadata.get("mesh.request_protocol"))
    {
        return bounded_key_field(protocol, MAX_FIELD_LEN);
    }
    std::borrow::Cow::Borrowed("http")
}

fn metadata_value<MS: std::hash::BuildHasher>(
    metadata: &HashMap<String, String, MS>,
    keys: &[&str],
) -> Option<String> {
    metadata_value_cow(metadata, keys).map(std::borrow::Cow::into_owned)
}

fn metadata_value_cow<'a, MS: std::hash::BuildHasher>(
    metadata: &'a HashMap<String, String, MS>,
    keys: &[&str],
) -> Option<std::borrow::Cow<'a, str>> {
    keys.iter()
        .find_map(|key| metadata.get(*key))
        .map(|value| bounded_key_field(value, MAX_METADATA_FIELD_LEN))
        .filter(|value| !value.is_empty())
}

/// Durably record a snapshot cardinality/byte overflow charge without ever
/// blocking the calling Tokio worker on compression/write/fsync.
///
/// The event is handed to the owned, bounded [`SpoolDelivery`] worker (charged
/// against the export byte budget until the worker's blocking write finishes),
/// which advances the durable-success counters only after the write genuinely
/// lands. If the bounded queue is full or closed, or the byte budget is
/// exhausted, the exact event is staged in the accumulator's bounded overflow
/// instead; only when durable handoff *and* bounded staging both fail is a
/// genuine cardinality loss recorded.
/// Count a snapshot charge whose record hook ran after its generation closed
/// snapshot admission. The generation's terminal delta has already been (or is
/// being) finalized, so the charge is neither accumulated nor spooled; this
/// fixed-cardinality counter is the only trace of it (issue #7112).
fn record_late_snapshot_charge(lifecycle: &SnapshotLifecycle) {
    lifecycle
        .runtime
        .metrics
        .snapshot_late_charges_dropped_total
        .fetch_add(1, Ordering::Relaxed);
}

fn spool_snapshot_overflow_event(lifecycle: &SnapshotLifecycle, event: ChargeEvent) {
    let runtime = &lifecycle.runtime;
    let metrics = &runtime.metrics;
    // Prefer the bounded async delivery worker so terminal hooks never run spool
    // I/O inline. Recover the exact event when it cannot be handed off.
    let event = match runtime.spool_delivery.as_ref() {
        Some(delivery) => {
            let retained = charge_event_retained_bytes(&event);
            match runtime.byte_budget.try_acquire(retained) {
                Some(lease) => {
                    let queued = QueuedChargeEvent {
                        event,
                        lease,
                        accounting: None,
                    };
                    match delivery.try_enqueue_snapshot_overflow(
                        vec![queued],
                        Arc::clone(&lifecycle.accumulator),
                        lifecycle.generation,
                    ) {
                        Ok(()) => {
                            // The delivery worker owns the job; durable counters
                            // advance only after the write completes.
                            invalidate_status_cache();
                            return;
                        }
                        // Admission or queue-capacity refused: recover the event
                        // (the lease drops here, releasing its export-queue
                        // byte reservation) and fall through to bounded staging.
                        Err(mut returned) => match returned.pop() {
                            Some(queued) => queued.event,
                            None => return,
                        },
                    }
                }
                // Export byte budget exhausted: stage the original event below.
                None => event,
            }
        }
        None => event,
    };
    stage_overflow_events_or_reject(
        &lifecycle.accumulator,
        metrics,
        lifecycle.generation,
        vec![event],
    );
}

/// Stage overflow charges into bounded pending state, or record a genuine
/// cardinality loss for any that the retained-byte budget cannot hold.
fn stage_overflow_events_or_reject(
    accumulator: &SnapshotAccumulator,
    metrics: &SinkMetrics,
    generation: u64,
    events: Vec<ChargeEvent>,
) {
    let mut rejected = 0u64;
    for event in events {
        if accumulator.stage_overflow_event(event) {
            metrics
                .snapshot_overflow_pending_total
                .fetch_add(1, Ordering::Relaxed);
        } else {
            rejected = rejected.saturating_add(1);
        }
    }
    if rejected > 0 {
        metrics
            .snapshot_cardinality_rejections_total
            .fetch_add(rejected, Ordering::Relaxed);
        warn!(
            plugin = PLUGIN_NAME,
            generation,
            rejected,
            "Chargeback sink snapshot cardinality budget exhausted and overflow could not be staged; restore spool capacity"
        );
    }
    invalidate_status_cache();
}

/// Reserve the process-ceiling charge for a delta projection **before** it is
/// built.
///
/// The projection (`ChargeEvent`s plus their `emitted_totals` key clones) is an
/// attacker-shaped copy that coexists with the still-charged accumulator, so it
/// must own a reservation for its whole life. Refusal is retryable: no baseline
/// is advanced and nothing is discarded.
fn reserve_delta_projection(
    accumulator: &SnapshotAccumulator,
    config: &ApiChargebackSinkConfig,
    node_id: &str,
) -> Result<GrowableProcessReservation, String> {
    let bound = accumulator
        .delta_projection_bound(snapshot_event_extra_bytes(config, node_id))
        .ok_or_else(|| {
            format!(
                "{PLUGIN_NAME}: {}",
                PayloadMaterializationError::BoundOverflowed.reason()
            )
        })?;
    let reservation = GrowableProcessReservation::new(process_ceiling());
    if !reservation.try_grow(bound) {
        return Err(format!(
            "{PLUGIN_NAME}: snapshot delta projection deferred: {}",
            PayloadMaterializationError::CeilingExhausted.reason()
        ));
    }
    Ok(reservation)
}

/// Outcome of a chunked snapshot spool handoff.
struct ChunkedSpoolOutcome {
    /// Rows durably written, counted from the front of the batch.
    written: usize,
    /// First chunk failure. `None` means every chunk landed.
    error: Option<String>,
}

/// Write a snapshot batch as a sequence of bounded, independently replayable
/// spool artifacts.
///
/// `snapshot.max_entries` admits up to `MAX_BUFFER_CAPACITY` identities while
/// one artifact may hold at most `SPOOL_MAX_ROWS_PER_ARTIFACT` rows, so a
/// single-artifact handoff makes every emission from a large accumulator fail
/// permanently — periodic ticks, finalization, and compact recovery alike
/// (issue #5264). Chunks are written in order and the caller advances exactly
/// the baselines the durable prefix covers, so an interrupted emission retries
/// only what never landed and keeps each row's `event_id`, which
/// `ReplacingMergeTree` deduplicates. A full chunk cannot exceed the encoded
/// artifact ceiling either: `SPOOL_MAX_ROWS_PER_ARTIFACT` rows conservatively
/// bounded at `MAX_CHARGE_EVENT_BYTES` stay well inside
/// `SPOOL_MAX_ARTIFACT_BYTES`.
fn spool_snapshot_chunks(spool: &SpoolManager, events: &[ChargeEvent]) -> ChunkedSpoolOutcome {
    let mut written = 0usize;
    for chunk in events.chunks(SPOOL_MAX_ROWS_PER_ARTIFACT) {
        if let Err(error) = spool.write_events(chunk) {
            return ChunkedSpoolOutcome {
                written,
                error: Some(error),
            };
        }
        written = written.saturating_add(chunk.len());
    }
    ChunkedSpoolOutcome {
        written,
        error: None,
    }
}

/// Split the taken overflow reservation at the durable prefix.
///
/// `stage_overflow_event` reserves exactly `charge_event_retained_bytes` per
/// event and `take_overflow_pending` moves that aggregate out under the same
/// lock, so the take divides exactly. The whole-prefix and empty-prefix cases
/// return the recorded aggregate verbatim rather than a recomputed sum, and the
/// partial case is clamped: releasing more than was reserved would under-count
/// the accumulator's retained bytes.
fn split_overflow_reservation(
    events: &[ChargeEvent],
    overflow_written: usize,
    overflow_count: usize,
    overflow_retained_bytes: usize,
) -> (usize, usize) {
    if overflow_written >= overflow_count {
        return (overflow_retained_bytes, 0);
    }
    if overflow_written == 0 {
        return (0, overflow_retained_bytes);
    }
    let written_bytes = events[..overflow_written]
        .iter()
        .map(charge_event_retained_bytes)
        .fold(0usize, usize::saturating_add)
        .min(overflow_retained_bytes);
    (written_bytes, overflow_retained_bytes - written_bytes)
}

/// Settle a snapshot emission that may only have been partially durable.
///
/// `events` is the taken overflow prefix followed by the prepared deltas, which
/// are index-aligned with `emitted_totals`. Everything below `written` is
/// durable: its share of the overflow reservation is released and its delta
/// baselines advance. Everything above is restaged (overflow) or left to be
/// recomputed from the unchanged accumulator baseline on the next tick
/// (deltas). The durable prefix is returned so the caller can attempt
/// low-latency delivery for exactly those rows.
fn settle_snapshot_emission(
    accumulator: &SnapshotAccumulator,
    mut events: Vec<ChargeEvent>,
    written: usize,
    overflow_count: usize,
    overflow_retained_bytes: usize,
    emitted_totals: &[(SnapshotMetadata, u64, SnapshotTotals)],
) -> Vec<ChargeEvent> {
    let written = written.min(events.len());
    let overflow_written = written.min(overflow_count);
    let (commit_bytes, restage_bytes) = split_overflow_reservation(
        &events,
        overflow_written,
        overflow_count,
        overflow_retained_bytes,
    );
    let retryable = events.split_off(written);
    restage_borrowed_overflow(
        accumulator,
        retryable,
        overflow_count - overflow_written,
        restage_bytes,
    );
    accumulator.commit_taken_overflow(commit_bytes);
    accumulator.commit_emitted_totals(&emitted_totals[..written.saturating_sub(overflow_count)]);
    events
}

/// Return the leading `overflow_count` events of a borrowed emission set to
/// bounded overflow staging.
///
/// The emission paths take staged overflow rather than cloning it. Every path
/// that does not reach the durable commit point must give it back, or a pending
/// billing delta would be silently lost. Prepared deltas beyond `overflow_count`
/// are intentionally dropped: their baseline was not advanced, so they are
/// still held by the accumulator and are recomputed on the next emission.
fn restage_borrowed_overflow(
    accumulator: &SnapshotAccumulator,
    mut events: Vec<ChargeEvent>,
    overflow_count: usize,
    overflow_retained_bytes: usize,
) {
    if overflow_count == 0 {
        debug_assert_eq!(overflow_retained_bytes, 0);
        return;
    }
    events.truncate(overflow_count);
    accumulator.restore_taken_overflow(TakenOverflow {
        events,
        retained_bytes: overflow_retained_bytes,
    });
    invalidate_status_cache();
}

/// Attacker-shaped copies of one accumulator identity that a delta projection
/// holds at once: the emitted `ChargeEvent` and the `emitted_totals` key clone.
const SNAPSHOT_PROJECTION_COPIES: usize = 2;
/// ULID text length (`event_id`, `snapshot_id`).
const SNAPSHOT_ULID_TEXT_BYTES: usize = 26;

/// Per-event bytes a projected `ChargeEvent` carries beyond the accumulator key
/// it is derived from: its own identifiers and the configured currency and
/// pricing version.
fn snapshot_event_extra_bytes(config: &ApiChargebackSinkConfig, node_id: &str) -> usize {
    SNAPSHOT_ULID_TEXT_BYTES
        .saturating_mul(2)
        .saturating_add(node_id.len().min(MAX_FIELD_LEN))
        .saturating_add(config.currency.len())
        .saturating_add(config.pricing_version.len())
}

/// Copies of one identity's strings the accumulator retains: the `entries`
/// map key, the [`SnapshotEntry::meta`] copy, and the `last_emitted` key the
/// first committed emission publishes.
const SNAPSHOT_RETAINED_IDENTITY_COPIES: usize = 3;
/// Hash-table control/bucket and allocator slack charged per identity across
/// the `entries` and `last_emitted` maps.
const SNAPSHOT_RETAINED_MAP_SLACK_BYTES: usize = 64;

/// Retained bytes one snapshot identity is charged at admission.
///
/// Charges every copy that actually exists for the identity's lifetime rather
/// than one: the inline `entries` key and [`SnapshotEntry`] (which itself
/// carries a full [`SnapshotMetadata`]), the inline `last_emitted` key and
/// [`LastEmitted`] baseline, each identity string once per retained copy, and
/// fixed map slack. The baseline copy is charged up front so the first emission
/// never grows retained state past the hard `max_retained_bytes` and process
/// ceilings that admission already checked.
fn snapshot_metadata_retained_bytes(meta: &SnapshotMetadata) -> usize {
    let mut field_bytes = 0usize;
    field_bytes = field_bytes.saturating_add(meta.namespace.len());
    field_bytes = field_bytes.saturating_add(meta.consumer_id.len());
    field_bytes =
        field_bytes.saturating_add(meta.consumer_name.as_ref().map(String::len).unwrap_or(0));
    field_bytes = field_bytes.saturating_add(meta.proxy_id.len());
    field_bytes = field_bytes.saturating_add(meta.proxy_name.len());
    field_bytes = field_bytes.saturating_add(meta.route_id.as_ref().map(String::len).unwrap_or(0));
    field_bytes = field_bytes.saturating_add(meta.protocol.len());
    let fixed = std::mem::size_of::<SnapshotMetadata>()
        .saturating_mul(2)
        .saturating_add(std::mem::size_of::<SnapshotEntry>())
        .saturating_add(std::mem::size_of::<LastEmitted>())
        .saturating_add(SNAPSHOT_RETAINED_MAP_SLACK_BYTES);
    fixed.saturating_add(field_bytes.saturating_mul(SNAPSHOT_RETAINED_IDENTITY_COPIES))
}

/// Retained bytes one snapshot identity is charged at admission, for external
/// budget tests: `(charged, field_bytes)` for an identity built from the given
/// string fields.
#[doc(hidden)]
pub fn snapshot_identity_retained_bytes_for_tests(
    namespace: &str,
    consumer: &str,
    proxy_id: &str,
    proxy_name: &str,
    protocol: &str,
) -> (usize, usize) {
    let meta = SnapshotMetadata {
        namespace: namespace.to_string(),
        consumer_id: consumer.to_string(),
        consumer_name: None,
        proxy_id: proxy_id.to_string(),
        proxy_name: proxy_name.to_string(),
        route_id: None,
        status_code: 200,
        http_status_code: Some(200),
        grpc_status: None,
        protocol: protocol.to_string(),
    };
    let field_bytes = namespace
        .len()
        .saturating_add(consumer.len())
        .saturating_add(proxy_id.len())
        .saturating_add(proxy_name.len())
        .saturating_add(protocol.len());
    (snapshot_metadata_retained_bytes(&meta), field_bytes)
}

fn charge_event_retained_bytes(event: &ChargeEvent) -> usize {
    let mut total = 96usize;
    total = total.saturating_add(event.event_id.len());
    total = total.saturating_add(event.node_id.len());
    total = total.saturating_add(event.namespace.len());
    total = total.saturating_add(event.consumer_id.len());
    total = total.saturating_add(event.consumer_name.as_ref().map(String::len).unwrap_or(0));
    total = total.saturating_add(event.proxy_id.len());
    total = total.saturating_add(event.proxy_name.len());
    total = total.saturating_add(event.route_id.as_ref().map(String::len).unwrap_or(0));
    total = total.saturating_add(event.protocol.len());
    total = total.saturating_add(event.currency.len());
    total = total.saturating_add(event.pricing_version.len());
    total = total.saturating_add(event.request_id.as_ref().map(String::len).unwrap_or(0));
    total = total.saturating_add(event.trace_id.as_ref().map(String::len).unwrap_or(0));
    total = total.saturating_add(event.snapshot_id.as_ref().map(String::len).unwrap_or(0));
    total
}

fn enqueue_charge_event(runtime: &SinkRuntime, event: ChargeEvent) {
    enqueue_charge_event_with_durability(runtime, event, false);
}

/// Enqueue a row whose durable spool copy already exists.
///
/// Used only by snapshot emission, which commits its artifact before the
/// low-latency delivery attempt. Every refusal and every failed delivery below
/// must leave the settled ledger reporting the row as persisted rather than
/// dropped (issue #5266).
fn enqueue_pre_spooled_charge_event(runtime: &SinkRuntime, event: ChargeEvent) {
    enqueue_charge_event_with_durability(runtime, event, true);
}

fn enqueue_charge_event_with_durability(
    runtime: &SinkRuntime,
    event: ChargeEvent,
    already_durable: bool,
) {
    let accounting = if already_durable {
        PendingCharge::already_persisted(Arc::clone(&runtime.metrics))
    } else {
        PendingCharge::new(Arc::clone(&runtime.metrics))
    };
    // Charge the Arc allocation and lifetime bookkeeping to the existing budget.
    let retained = charge_event_retained_bytes(&event).saturating_add(128);
    if retained > MAX_CHARGE_EVENT_BYTES {
        let budget = runtime.byte_budget.as_ref();
        budget.record_drop(
            SinkLossReason::RecordTooLarge,
            "charge event exceeded max retained bytes",
        );
        invalidate_status_cache();
        return;
    }
    let Some(lease) = runtime.byte_budget.try_acquire(retained) else {
        runtime
            .metrics
            .queue_byte_budget_exhausted_total
            .fetch_add(1, Ordering::Relaxed);
        invalidate_status_cache();
        return;
    };
    match runtime.logger.try_send_outcome(QueuedChargeEvent {
        event,
        lease,
        accounting: Some(Arc::new(accounting)),
    }) {
        TrySendOutcome::ChannelAccepted | TrySendOutcome::DiversionAccepted => {
            runtime
                .metrics
                .events_enqueued_total
                .fetch_add(1, Ordering::Relaxed);
        }
        TrySendOutcome::BufferFull => {
            // Genuine full in-memory channel with no accepted durable ownership.
            runtime
                .metrics
                .queue_full_drops_total
                .fetch_add(1, Ordering::Relaxed);
        }
        TrySendOutcome::DiversionRejected | TrySendOutcome::WorkerUnavailable => {
            // DiversionRejected: spool delivery saturation/closure already
            // recorded spool job/event loss. WorkerUnavailable: shutdown must
            // not masquerade as a full-buffer drop.
        }
    }
    invalidate_status_cache();
}

/// Bound a **display-only** field. Never use this for a value that
/// participates in a snapshot key or an exported billing identity — see
/// [`bound_key_field`].
fn bound_string(value: &str, max_len: usize) -> String {
    crate::plugins::chargeback::bounded_display(value, max_len).to_string()
}

/// Bound a field that is part of the snapshot accumulator key or the exported
/// billing identity.
///
/// Prefix truncation here would merge two distinct authenticated principals
/// (or two distinct routes/proxies) that share a prefix into one exported row
/// and, in snapshot mode, into one accumulator entry that combines both
/// parties' calls, bytes, and charges (GHSA-m28c-f3v5-26qg). Oversized values
/// therefore keep a readable prefix plus a domain-separated digest of the
/// complete value, which is stable, collision-resistant, and still bounded.
///
/// Authenticated external identities are additionally capped at the
/// authentication boundary
/// ([`crate::plugins::utils::auth_flow::MAX_AUTHENTICATED_IDENTITY_BYTES`]), so
/// in practice this path is reached only by long operator-configured Consumer
/// usernames, display names, or route identifiers.
fn bound_key_field(value: &str, max_len: usize) -> String {
    bounded_key_field(value, max_len).into_owned()
}

/// [`bound_key_field`] without the copy when the value is already in bounds.
fn bounded_key_field(value: &str, max_len: usize) -> std::borrow::Cow<'_, str> {
    crate::plugins::chargeback::bounded_billing_identity(value, max_len)
}

/// Snapshot-mode view of an HTTP billing outcome: a non-standard gRPC status
/// collapses to [`GRPC_STATUS_OTHER_SENTINEL`]. Both the accumulated row and an
/// overflow row spooled under cardinality pressure use it, so their
/// `grpc_status` values agree.
fn snapshot_http_outcome(outcome: HttpBillingOutcome) -> HttpBillingOutcome {
    HttpBillingOutcome {
        grpc_status: outcome.grpc_status.map(normalize_snapshot_grpc_status),
        ..outcome
    }
}

fn normalize_snapshot_grpc_status(status: u32) -> u32 {
    if status <= 16 {
        status
    } else {
        GRPC_STATUS_OTHER_SENTINEL
    }
}

fn non_negative_delta(current: f64, last: f64, field: &str) -> Result<f64, String> {
    if !current.is_finite() || !last.is_finite() {
        return Err(format!(
            "{PLUGIN_NAME}: snapshot {field} is non-finite (current={current}, last={last})"
        ));
    }
    if current < last {
        return Err(format!(
            "{PLUGIN_NAME}: snapshot {field} regressed (current={current}, last={last})"
        ));
    }
    Ok(current - last)
}

fn add_f64_atomic(slot: &AtomicU64, delta: f64) {
    loop {
        let old = slot.load(Ordering::Relaxed);
        let new_val = f64::from_bits(old) + delta;
        match slot.compare_exchange_weak(
            old,
            new_val.to_bits(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(_) => continue,
        }
    }
}

pub fn new_ulid() -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const RANDOM_MASK: u128 = (1u128 << 80) - 1;
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
        & 0x0000_FFFF_FFFF_FFFF;
    let seq = ULID_COUNTER.fetch_add(1, Ordering::Relaxed) as u128;
    let random_prefix =
        *ULID_RANDOM_PREFIX.get_or_init(|| uuid::Uuid::new_v4().as_u128() & RANDOM_MASK);
    let value = ((millis as u128) << 80) | (random_prefix.wrapping_add(seq) & RANDOM_MASK);
    let mut encoded = [b'0'; 26];
    let mut n = value;
    for idx in (0..26).rev() {
        encoded[idx] = ALPHABET[(n & 0x1f) as usize];
        n >>= 5;
    }
    String::from_utf8_lossy(&encoded).into_owned()
}

fn resolve_node_id() -> String {
    resolve_node_id_with_primary(crate::config::conf_file::resolve_ferrum_var(
        "FERRUM_NODE_ID",
    ))
}

/// Resolve chargeback node identity from the conf-aware `FERRUM_NODE_ID` value,
/// then the usual hostname fallbacks.
pub fn resolve_node_id_with_primary(primary: Option<String>) -> String {
    primary
        .filter(|value| !value.trim().is_empty())
        .map(|value| bound_string(value.trim(), MAX_FIELD_LEN))
        .or_else(|| {
            std::env::var("HOSTNAME")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .map(|value| bound_string(value.trim(), MAX_FIELD_LEN))
        })
        .or_else(|| {
            fs::read_to_string("/etc/hostname")
                .ok()
                .map(|value| bound_string(value.trim(), MAX_FIELD_LEN))
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_string())
}

fn unix_timestamp_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn unix_timestamp_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

fn timestamp_json(timestamp: i64) -> Value {
    if timestamp <= 0 {
        Value::Null
    } else {
        // An instant outside UtcTimestamp's range renders as null, the same
        // as any other unrepresentable timestamp (issue #7419).
        match crate::time_compat::UtcTimestamp::from_unix_timestamp(timestamp) {
            Ok(ts) => {
                Value::String(ts.to_rfc3339_opts(crate::time_compat::SecondsFormat::Secs, true))
            }
            Err(_) => Value::Null,
        }
    }
}

#[cfg(test)]
mod snapshot_cleanup_race_tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;

    fn test_metadata() -> SnapshotMetadata {
        SnapshotMetadata {
            namespace: "ferrum".to_string(),
            consumer_id: "alice".to_string(),
            consumer_name: None,
            proxy_id: "proxy-a".to_string(),
            proxy_name: "Payments".to_string(),
            route_id: None,
            status_code: 200,
            http_status_code: Some(200),
            grpc_status: None,
            protocol: "http".to_string(),
        }
    }

    fn call_charge(call_count: u32, price: f64) -> ChargeComputation {
        ChargeComputation {
            call_count,
            charge_call: price,
            charge_total: price,
            ..ChargeComputation::default()
        }
    }

    #[test]
    fn cleanup_loses_race_to_same_key_refresh_after_stale_check() {
        // Deterministic issue #2576 interleaving: park cleanup after candidate
        // selection, refresh the same key, then prove conditional eviction
        // preserves and emits the refresh exactly once.
        let config = ApiChargebackSinkConfig {
            mode: SinkMode::Snapshot,
            currency: "USD".to_string(),
            pricing_version: "test-v1".to_string(),
            ..Default::default()
        };

        let accumulator = Arc::new(SnapshotAccumulator::new());
        let metadata = test_metadata();
        accumulator.record_at(metadata.key_ref(), call_charge(1, 0.01), 100);
        assert_eq!(
            accumulator
                .compute_deltas(&config, "node-a", 100, "snap-1")
                .expect("initial delta")
                .len(),
            1
        );

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        accumulator.set_cleanup_after_stale_check_hook(Some(Arc::new({
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            move || {
                entered.wait();
                release.wait();
            }
        })));

        let cleanup_accumulator = Arc::clone(&accumulator);
        let cleanup =
            thread::spawn(move || cleanup_accumulator.cleanup_stale(200, /* ttl */ 0));

        entered.wait();
        accumulator.record_at(metadata.key_ref(), call_charge(2, 0.02), 201);
        release.wait();

        assert_eq!(
            cleanup.join().expect("cleanup thread"),
            0,
            "conditional eviction must preserve a same-key refresh"
        );
        accumulator.set_cleanup_after_stale_check_hook(None);
        assert_eq!(accumulator.entries.len(), 1);
        assert_eq!(accumulator.last_emitted.len(), 1);

        let delta = accumulator
            .compute_deltas(&config, "node-a", 200, "snap-2")
            .expect("refresh delta");
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].call_count, 2);
        assert!((delta[0].charge_total - 0.02).abs() < f64::EPSILON);
        assert!(
            accumulator
                .compute_deltas(&config, "node-a", 300, "snap-3")
                .expect("post-refresh delta")
                .is_empty(),
            "refreshed charge must emit exactly once"
        );
    }
}
