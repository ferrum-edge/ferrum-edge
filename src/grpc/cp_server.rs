//! Control Plane gRPC server implementing the `ConfigSync` service.
//!
//! Provides two RPCs:
//! - `Subscribe` — server-streaming: DP connects and receives a `FULL_SNAPSHOT`
//!   (update_type=0), then incremental `DELTA` updates (update_type=1) as config changes.
//!   If a DP lags behind the broadcast channel (default capacity 128, configurable
//!   via `FERRUM_CP_BROADCAST_CHANNEL_CAPACITY`), it receives a fresh
//!   full snapshot instead of the missed deltas. Retained broadcasts that were
//!   queued when that snapshot was loaded (by channel position, captured with
//!   the load under the CP publication gate, never by timestamp) are then
//!   dropped, so the DP's stale-delta fence does not end the stream
//!   (issue #6163).
//! - `GetFullConfig` — unary: returns the current full config snapshot on demand.
//!
//! Authentication: JWT (HS256 shared secret, or a `kid`-selected trust-bundle
//! credential) in the `authorization` gRPC metadata key.
//! Required claims: `exp`, `iat`, `sub`, `iss`. The `iss` claim must exactly
//! match the configured expected issuer (`FERRUM_CP_DP_GRPC_JWT_ISSUER`,
//! default `"ferrum-edge-cp-dp"`); this prevents a token minted with the same
//! shared secret for a different audience (e.g. the admin API JWT secret if
//! it was reused) from authenticating to the gRPC channel. CP and DP must run
//! the same build: the CP refuses any DP whose ConfigSync build identity
//! (`<crate version>+configsync.r<revision>`) differs.
//!
//! Issuer rotation: changing `FERRUM_CP_DP_GRPC_JWT_ISSUER` is a breaking
//! change. The CP rejects any token whose `iss` does not match its expected
//! value, so the CP and all DPs must roll together. Pre-deployment, decide
//! whether to roll DPs first (CP keeps accepting old issuer until upgraded)
//! or CP first (CP must temporarily accept multiple issuers — not currently
//! supported, so prefer DPs-first) and plan accordingly.
//!
//! Multi-namespace CPs (MESH-T2-A): a single CP can serve DPs across many
//! namespaces. The scope is controlled by [`CpScope`] (built from
//! `FERRUM_CP_NAMESPACES`), and per-namespace broadcast channels guarantee a
//! DP only receives deltas for its own namespace. JWT tokens carry an `ns`
//! claim (single string or array) that pins which namespaces the bearer is
//! authorised to subscribe to. `Set` and `All` scopes require this claim
//! automatically; `Single` scope preserves the legacy no-claim path unless
//! `FERRUM_CP_REQUIRE_NAMESPACE_CLAIM=true`. See
//! `docs/cp_namespace_tenancy.md` for the operator guide.

use arc_swap::ArcSwap;
use dashmap::DashMap;
use futures_util::stream;
use prost::Message;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;
use tokio::time::{Instant, interval_at};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::IntervalStream;
use tonic::{Request, Response, Status};
use tracing::{error, info, warn};

use super::admission::{
    CpGrpcAdmissionController, CpGrpcAdmissionLimits, CpGrpcStreamPermit, CpGrpcStreamSurface,
    record_native_rejection,
};
use super::auth::{
    AllowedNamespaces, AuthorizedResponseStream, DEFAULT_GRPC_MAX_STREAM_LIFETIME_SECONDS,
    StreamAuthSurface, VerifiedGrpcIdentity,
};
use super::backend_egress_attestation::ReportedEgressPolicy;
use super::configsync_lifecycle::{
    CONFIGSYNC_HEARTBEAT_INTERVAL_SECS, CpConfigSourceFreshness, SubscriberSnapshotCursor,
    check_config_sync_build_identity, config_sync_build_identity,
};
use super::cp_trust::{CpDpVerifier, CpDpVerifierStore, CpGrpcConnectInfo};
use super::proto::config_sync_server::{ConfigSync, ConfigSyncServer};
use super::proto::{ConfigUpdate, FullConfigRequest, FullConfigResponse, SubscribeRequest};
use super::response_admission::FullConfigPermitHandle;
use crate::FERRUM_VERSION;
use crate::config::gateway_trust::GatewayTrustPublication;
use crate::config::types::{GatewayConfig, default_namespace};
use crate::k8s_controller::CpPublicationGate;
use crate::modes::mesh::config::{
    MeshConfig, MeshPolicy, MeshSidecar, MeshSidecarEgress, NodeWaypointAssertor,
    PeerAuthentication, PolicyScope, SidecarHostPattern, Workload, WorkloadSelector,
    service_entry_exported_to_namespace,
};
use crate::modes::mesh::config_consumer::common::MESH_CONFIG_GRPC_MAX_DECODING_MESSAGE_SIZE;
use crate::modes::mesh::slice::{
    MeshSliceRequest, node_waypoint_assertors_from_workloads,
    node_waypoint_capture_destinations_from_workloads,
};
use crate::time_compat::UtcTimestamp;

/// Application-level ConfigSync heartbeat interval (matches DP silence budget).
pub const CONFIGSYNC_SUBSCRIBE_HEARTBEAT_INTERVAL: Duration =
    Duration::from_secs(CONFIGSYNC_HEARTBEAT_INTERVAL_SECS);
#[derive(Default)]
struct TenantRejectionLogState {
    last_logged: u64,
    suppressed: u64,
}

static TENANT_SUBSCRIPTION_REJECTION_LOGS: LazyLock<
    Mutex<HashMap<(&'static str, &'static str), TenantRejectionLogState>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

const TENANT_REJECTION_LOG_INTERVAL_SECS: u64 = 60;

/// Status message for a ConfigSync message over the size limit. Value-free:
/// the DP logs it verbatim.
pub const CONFIGSYNC_MESSAGE_TOO_LARGE: &str =
    "Configuration exceeds the ConfigSync message size limit";
fn bounded_log_value(value: &str) -> String {
    let mut output = String::new();
    for character in value.chars() {
        let escaped = if character.is_control() {
            format!("\\u{{{:x}}}", u32::from(character))
        } else {
            character.to_string()
        };
        if output.len().saturating_add(escaped.len()) > 128 {
            output.push('…');
            break;
        }
        output.push_str(&escaped);
    }
    output
}

/// Closed refusal classes recorded by [`CpGrpcServer::audit_tenant_subscription`]
/// (issue #7202). Callers pass one of these (or another compile-time label
/// such as [`crate::grpc::admission::CpGrpcAdmissionRejection::metric_reason`])
/// rather than a `Status` message, so the audit says why a data plane was
/// refused without echoing request data, and the 60 s limiter keyed by
/// `(surface, reason)` keeps one bucket per refusal class.
pub(crate) mod tenant_rejection_reason {
    /// The request `node_id` is not the authenticated JWT subject.
    pub(crate) const NODE_ID_MISMATCH: &str = "node_id does not match authenticated subject";
    /// The ConfigSync build identity differs from this CP's.
    pub(crate) const BUILD_MISMATCH: &str = "config_sync build identity mismatch";
    /// The advertised `FERRUM_REAL_IP_HEADER` is missing or differs.
    pub(crate) const REAL_IP_HEADER_MISMATCH: &str = "real IP header mismatch";
    /// The namespace is outside the token's `ns` claim or the CP scope.
    pub(crate) const NAMESPACE_NOT_AUTHORIZED: &str = "namespace not authorized";
    /// The CP cannot revalidate its verification trust source.
    pub(crate) const TRUST_STALE: &str = "verification trust stale";
    /// The token's verification credential was removed after verification.
    pub(crate) const CREDENTIAL_REVOKED: &str = "verification credential no longer trusted";
    /// Any other credential verification refusal.
    pub(crate) const AUTHENTICATION_FAILED: &str = "authentication failed";
}

/// Classify a credential-verification refusal into a closed reason.
///
/// The verifier's fixed messages that operators already search for are kept
/// verbatim; every other verification refusal maps to a fixed class by its
/// gRPC code, so no token or claim text can reach the audit record.
pub(crate) fn tenant_authentication_rejection_reason(status: &Status) -> &'static str {
    match status.message() {
        "Invalid token: authentication failed" => "Invalid token: authentication failed",
        "Invalid token: malformed JWS header" => "Invalid token: malformed JWS header",
        "Missing authorization token" => "Missing authorization token",
        "Stream verification credential is no longer trusted" => {
            tenant_rejection_reason::CREDENTIAL_REVOKED
        }
        _ if status.code() == tonic::Code::Unavailable => tenant_rejection_reason::TRUST_STALE,
        _ => tenant_rejection_reason::AUTHENTICATION_FAILED,
    }
}

/// Project this subscriber's namespace view of Gateway frontend TLS.
///
/// The whole certificate set for the namespace is retained — a namespace may
/// own many certificates (#3267 / #3268) — and every other namespace's entries
/// are dropped before the snapshot leaves the CP. One shared implementation
/// with the DP-side filter so the two cannot drift apart.
fn filter_frontend_tls_sources_to_namespace(config: &mut GatewayConfig, namespace: &str) {
    let _ = config.filter_frontend_tls_to_namespace(namespace);
}

/// What set of namespaces a CP instance is authorised to serve.
///
/// Built from `FERRUM_CP_NAMESPACES` + `FERRUM_NAMESPACE` at CP startup:
///
/// - empty `FERRUM_CP_NAMESPACES` → `Single(FERRUM_NAMESPACE)` (back-compat).
/// - `FERRUM_CP_NAMESPACES="*"` → `All` (cluster-wide CP).
/// - `FERRUM_CP_NAMESPACES="prod,staging"` → `Set({prod,staging})`.
///
/// The scope is the *upper bound* on which namespaces a DP can subscribe to.
/// JWT `ns` claims further restrict this on a per-token basis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpScope {
    /// Back-compat single-namespace CP. Identical semantics to the pre-T2-A
    /// behavior: a DP that advertises any other namespace is rejected at
    /// `Subscribe` / `GetFullConfig` time.
    Single(String),
    /// Multi-tenant CP serving an explicit set of namespaces. A DP that
    /// advertises a namespace not in the set is rejected.
    Set(HashSet<String>),
    /// Cluster-wide CP serving every namespace present in the database. The
    /// scope check is a no-op; the per-token JWT `ns` claim bounds what each
    /// DP sees.
    All,
}

impl CpScope {
    /// Resolve the operator's `FERRUM_CP_NAMESPACES` + `FERRUM_NAMESPACE`
    /// values into a [`CpScope`]. The parser already validated entries; here
    /// we only translate them.
    pub fn from_env(cp_namespaces: &[String], fallback_namespace: &str) -> Self {
        if cp_namespaces.is_empty() {
            return CpScope::Single(fallback_namespace.to_string());
        }
        if cp_namespaces.iter().any(|raw| raw.trim() == "*") {
            return CpScope::All;
        }
        let set: HashSet<String> = cp_namespaces
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if set.is_empty() {
            // Defensive: all-whitespace input falls back to single-namespace
            // so the CP still starts up with a usable default.
            return CpScope::Single(fallback_namespace.to_string());
        }
        if set.len() == 1 {
            // Logically equivalent to Single; pick the simpler representation
            // so back-compat code paths see the same shape they used to.
            return CpScope::Single(set.into_iter().next().expect("non-empty set"));
        }
        CpScope::Set(set)
    }

    /// True when this CP scope authorises serving `namespace`. `All`
    /// returns `true` for every namespace.
    pub fn includes(&self, namespace: &str) -> bool {
        match self {
            CpScope::Single(ns) => ns == namespace,
            CpScope::Set(set) => set.contains(namespace),
            CpScope::All => true,
        }
    }

    /// Multi-namespace scopes must not rely on the legacy "shared bearer
    /// authorises every namespace in CP scope" behavior.
    pub fn requires_namespace_claim_by_default(&self) -> bool {
        matches!(self, CpScope::Set(_) | CpScope::All)
    }

    /// True when callers must require a JWT `ns` claim for this scope.
    pub fn namespace_claim_required(&self, require_ns_claim: bool) -> bool {
        require_ns_claim || self.requires_namespace_claim_by_default()
    }

    /// Returns the explicit namespace list the CP loads from the database.
    ///
    /// - `Single(ns)` → `Some(vec![ns])`
    /// - `Set({ns_a, ns_b, ...})` → `Some(vec![ns_a, ns_b, ...])` (stable order)
    /// - `All` → `None` — the caller must discover namespaces dynamically.
    pub fn explicit_namespaces(&self) -> Option<Vec<String>> {
        match self {
            CpScope::Single(ns) => Some(vec![ns.clone()]),
            CpScope::Set(set) => {
                let mut v: Vec<String> = set.iter().cloned().collect();
                v.sort();
                Some(v)
            }
            CpScope::All => None,
        }
    }

    /// Human-readable scope description for startup logs.
    pub fn describe(&self) -> String {
        match self {
            CpScope::Single(ns) => format!("single namespace {ns:?}"),
            CpScope::Set(set) => {
                let mut v: Vec<&String> = set.iter().collect();
                v.sort();
                format!("{} namespaces: [{}]", v.len(), {
                    let joined: Vec<&str> = v.iter().map(|s| s.as_str()).collect();
                    joined.join(", ")
                })
            }
            CpScope::All => "ALL namespaces (cluster-wide)".to_string(),
        }
    }

    /// Durable mesh config-revision sequence for a CP full load (issue #2473).
    ///
    /// The sequence domain must match what incremental polling advances from,
    /// otherwise identical-scope replicas diverge across a restart:
    ///
    /// - [`CpScope::Single`] / [`CpScope::Set`]: saturating sum of the durable
    ///   per-namespace `latest_change_sequence` cursors for the explicit scope.
    ///   Sum (not max) is strictly monotonic when any scoped namespace advances,
    ///   which is required once change-log sequence locks are per-namespace
    ///   (issue #4130). An unrelated namespace's change must not advance (or
    ///   permanently quarantine) a restarted peer that never observed that
    ///   namespace.
    /// - [`CpScope::All`]: the store-wide sum of per-namespace high-water marks,
    ///   because the dynamically discovered namespace list can shrink after the
    ///   last resource in a namespace is deleted and a restarted CP would
    ///   otherwise rewind past that deleted namespace's sequences.
    ///
    /// `floor` is the in-process published high-water mark so an in-process
    /// full reload cannot stamp backwards either.
    pub fn mesh_full_load_sequence(
        &self,
        scoped_namespace_sequences: &HashMap<String, u64>,
        store_global_sequence: u64,
        floor: u64,
    ) -> u64 {
        let domain = match self {
            CpScope::Single(_) | CpScope::Set(_) => {
                sum_namespace_change_sequences(scoped_namespace_sequences)
            }
            CpScope::All => store_global_sequence,
        };
        domain.max(floor)
    }
}

/// Saturating sum of per-namespace durable change-log cursors.
pub(crate) fn sum_namespace_change_sequences(sequences: &HashMap<String, u64>) -> u64 {
    sequences.values().copied().fold(0u64, u64::saturating_add)
}

/// Per-namespace broadcast channel set.
///
/// Each namespace served by the CP gets its own `broadcast::Sender`. A DP
/// subscribes to exactly one channel (its own namespace), so a delta for
/// namespace A is never seen by a subscriber in namespace B — fixing the
/// pre-T2-A cross-namespace fan-out.
///
/// Channels are created lazily on first use (first subscriber or first
/// broadcast). Each channel is sized at `channel_capacity`, so the retained
/// payloads are bounded by `channel_capacity * |namespaces|`.
///
/// xDS ADS streams rebuild from the shared config and never read the payload,
/// so they subscribe to a payload-free wake-up channel beside it instead of
/// cloning the serialized config on every receive (issue #8280). It is keyed
/// by namespace and sized exactly like the payload channel, and from its
/// creation on one wake-up is sent for every published [`ConfigUpdate`], so an
/// ADS stream wakes, lags and closes as it would on the payload channel.
///
/// The first ADS subscription of a namespace creates its wake-up channel, which
/// then lives as long as the payload channel. Only those namespaces hold a
/// second ring of `channel_capacity` slots, and its slots carry no payload.
pub struct NamespaceBroadcasts {
    channels: DashMap<String, NamespaceChannel>,
    channel_capacity: usize,
}

#[derive(Clone)]
struct NamespaceChannel {
    updates: broadcast::Sender<ConfigUpdate>,
    wakes: Arc<WakeChannel>,
}

/// The wake-up channel of one namespace, absent until the first ADS
/// subscription.
///
/// The lock orders that first subscription against a concurrent publication: a
/// publisher that finds no channel releases the lock before the subscriber
/// takes it, so the subscriber's following config load sees what the publisher
/// had already committed.
#[derive(Default)]
struct WakeChannel(Mutex<Option<broadcast::Sender<()>>>);

impl WakeChannel {
    fn subscribe(&self, capacity: usize) -> broadcast::Receiver<()> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(|| broadcast::channel(capacity).0)
            .subscribe()
    }

    /// The channel, if any ADS stream has ever subscribed.
    fn sender(&self) -> Option<broadcast::Sender<()>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Wake every subscribed ADS stream. False if there is none.
    fn wake(&self) -> bool {
        self.sender().is_some_and(|wakes| wakes.send(()).is_ok())
    }
}

impl NamespaceBroadcasts {
    pub fn new(channel_capacity: usize) -> Self {
        Self {
            channels: DashMap::new(),
            channel_capacity: channel_capacity.max(1),
        }
    }

    /// Return the existing sender for `namespace`, creating one lazily.
    ///
    /// Sending on it directly reaches ConfigSync streams only; production
    /// publishes through [`CpGrpcServer::broadcast_namespace_update`] and
    /// [`CpGrpcServer::broadcast_namespace_delta`], which also wake ADS.
    pub fn sender_for(&self, namespace: &str) -> broadcast::Sender<ConfigUpdate> {
        self.channel_for(namespace).updates
    }

    /// Subscribe to the wake-ups of `namespace`, one per published update,
    /// creating its wake-up channel if this is the first subscription.
    ///
    /// Every update published after this returns wakes the receiver. One whose
    /// publication overlaps the call may not, so load the shared config after
    /// subscribing: a publisher commits it before it broadcasts.
    pub fn subscribe_wakes(&self, namespace: &str) -> broadcast::Receiver<()> {
        self.channel_for(namespace)
            .wakes
            .subscribe(self.channel_capacity)
    }

    fn channel_for(&self, namespace: &str) -> NamespaceChannel {
        if let Some(existing) = self.channels.get(namespace) {
            return existing.value().clone();
        }
        // Two writers can race here; whichever inserts second drops its
        // freshly-created sender on `or_insert_with`. Acceptable: this is a
        // one-time cost per namespace, off the request hot path.
        self.channels
            .entry(namespace.to_string())
            .or_insert_with(|| NamespaceChannel {
                updates: broadcast::channel(self.channel_capacity).0,
                wakes: Arc::default(),
            })
            .value()
            .clone()
    }

    /// Return the existing sender for `namespace` without creating one when
    /// it doesn't exist. Used by `broadcast_*` helpers so they no-op when
    /// no subscriber has registered for the namespace yet.
    pub fn try_sender_for(&self, namespace: &str) -> Option<broadcast::Sender<ConfigUpdate>> {
        self.try_channel_for(namespace)
            .map(|channel| channel.updates)
    }

    fn try_channel_for(&self, namespace: &str) -> Option<NamespaceChannel> {
        self.channels.get(namespace).map(|e| e.value().clone())
    }

    /// Total namespaces with active or previously-active broadcast channels.
    /// Exposed for observability and tests.
    pub fn len(&self) -> usize {
        self.channels.len()
    }

    /// Whether any broadcast channels exist.
    pub fn is_empty(&self) -> bool {
        self.channels.is_empty()
    }

    /// Snapshot of namespace names with live broadcast channels (sorted).
    /// Used by the CP polling loop to fan trust-bundle-only ticks to every
    /// subscribed namespace.
    pub fn namespaces(&self) -> Vec<String> {
        let mut v: Vec<String> = self.channels.iter().map(|e| e.key().clone()).collect();
        v.sort();
        v
    }
}

/// Metadata about a connected Data Plane node.
#[derive(Clone, Serialize)]
pub struct DpNodeInfo {
    pub node_id: String,
    pub version: String,
    pub namespace: String,
    pub connected_at: UtcTimestamp,
    pub last_update_at: UtcTimestamp,
    /// Backend egress policy metadata the DP reported on Subscribe (#6020).
    /// `None` means unknown: the DP sent no report or an unrecognised mode.
    pub backend_egress_policy: Option<ReportedEgressPolicy>,
}

/// Process-wide source of ConfigSync stream sequence numbers. Every admitted
/// Subscribe stream gets a distinct value, so two live streams never share a
/// registry key even when namespace, principal and node id all match.
static NEXT_DP_STREAM_SEQ: AtomicU64 = AtomicU64::new(1);

/// Identity of one live ConfigSync Subscribe stream in [`DpNodeRegistry`].
///
/// Admission allows several concurrent streams per node id (other namespaces,
/// shared-principal replicas, reconnect overlap), so the registry is keyed per
/// stream rather than per node id: one stream can never hide or replace
/// another, and a stream's drop removes exactly its own entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DpStreamKey {
    pub namespace: String,
    pub principal: String,
    pub node_id: String,
    pub stream_seq: u64,
}

/// Registry of live DP ConfigSync streams. Shared between the gRPC server and
/// the admin API so that `GET /cluster` can report live connection state.
#[derive(Default)]
pub struct DpNodeRegistry {
    streams: DashMap<DpStreamKey, DpNodeInfo>,
}

impl DpNodeRegistry {
    pub fn new() -> Self {
        Self {
            streams: DashMap::new(),
        }
    }

    /// Register one admitted Subscribe stream authenticated as `principal`
    /// under a fresh stream sequence number. Never replaces another stream's
    /// entry; the returned key removes exactly this entry.
    pub fn register_stream(&self, principal: &str, info: DpNodeInfo) -> DpStreamKey {
        let key = DpStreamKey {
            namespace: info.namespace.clone(),
            principal: principal.to_string(),
            node_id: info.node_id.clone(),
            stream_seq: NEXT_DP_STREAM_SEQ.fetch_add(1, Ordering::Relaxed),
        };
        self.streams.insert(key.clone(), info);
        key
    }

    /// Remove the entry of the stream identified by `key`. Other streams for
    /// the same node id, in any namespace, are left untouched.
    pub fn remove_stream(&self, key: &DpStreamKey) {
        self.streams.remove(key);
    }

    /// Update `last_update_at` for live streams in a specific namespace.
    /// Used by the per-namespace broadcast path so a delta for namespace A
    /// does not bump the `last_update_at` of namespace B's DPs.
    pub fn touch_namespace(&self, namespace: &str) {
        let now = UtcTimestamp::now();
        for mut entry in self.streams.iter_mut() {
            if entry.namespace == namespace {
                entry.last_update_at = now;
            }
        }
    }

    /// Return a snapshot with one entry per live stream.
    pub fn snapshot(&self) -> Vec<DpNodeInfo> {
        self.streams
            .iter()
            .map(|entry| entry.value().clone())
            .collect()
    }

    /// Number of live DP streams.
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    /// Whether the registry has no live DP streams.
    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }
}

/// Per-stream state for a ConfigSync Subscribe broadcast receiver: the raw
/// receiver (so lag recovery can read its queued count) plus what a
/// lag-recovery snapshot needs (issue #6163).
struct ConfigSyncBroadcastState {
    rx: broadcast::Receiver<ConfigUpdate>,
    snapshot_cursor: SubscriberSnapshotCursor,
    publication_gate: CpPublicationGate,
    config: Arc<ArcSwap<GatewayConfig>>,
    namespace: String,
    scope: CpScope,
}

/// Capture what one ConfigSync snapshot covers on `rx`: the receiver's queued
/// broadcast count and the config to snapshot, read together inside the CP
/// publication gate (issue #6163).
///
/// Every production publisher commits to `config` and broadcasts inside that
/// gate, so while it is held no publication sits between its commit and its
/// broadcast. The queued positions are then exactly the publications the
/// loaded config contains, and every later position was committed after the
/// load. Read outside the gate, a publication could commit and broadcast
/// between the two reads, and the cursor would forward a delta the snapshot
/// already contains.
///
/// `between_reads` runs inside the gate after the count and before the load;
/// production passes a no-op. It is the deterministic seam for injecting a
/// concurrent publication. The gate is released before the caller filters
/// and serializes the snapshot.
pub(crate) fn capture_configsync_snapshot_coverage(
    publication_gate: &CpPublicationGate,
    rx: &broadcast::Receiver<ConfigUpdate>,
    config: &ArcSwap<GatewayConfig>,
    between_reads: impl FnOnce(),
) -> (u64, Arc<GatewayConfig>) {
    publication_gate.publish(|| {
        let queued = rx.len() as u64;
        between_reads();
        (queued, config.load_full())
    })
}

/// A stream wrapper that removes its own registry entry when the gRPC stream
/// is dropped (i.e. the DP disconnects). Removal is by exact [`DpStreamKey`],
/// so an older or newer stream for the same node id stays registered.
struct TrackedStream<S> {
    inner: Pin<Box<S>>,
    _admission_permit: CpGrpcStreamPermit,
    registry: Arc<DpNodeRegistry>,
    stream_key: DpStreamKey,
}

impl<S> Drop for TrackedStream<S> {
    fn drop(&mut self) {
        self.registry.remove_stream(&self.stream_key);
        info!(
            "{}",
            crate::startup::sanitize_startup_cause(
                format!(
                    "DP node {:?} disconnected (stream dropped)",
                    self.stream_key.node_id
                ),
                &[]
            )
        );
    }
}

impl<S> tokio_stream::Stream for TrackedStream<S>
where
    S: tokio_stream::Stream + Unpin,
{
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

/// Default expected issuer for CP/DP gRPC JWTs. Operators override via
/// `FERRUM_CP_DP_GRPC_JWT_ISSUER`. Kept as a `pub const` so the DP token
/// minter can fall back to the same constant when constructing tokens
/// without an `EnvConfig` in scope (tests, library callers).
pub const DEFAULT_CP_DP_JWT_ISSUER: &str = "ferrum-edge-cp-dp";

/// CP gRPC server state.
pub struct CpGrpcServer {
    config: Arc<ArcSwap<GatewayConfig>>,
    admission: CpGrpcAdmissionController,
    /// How inbound tokens are verified and what namespaces each credential is
    /// bound to. Shared with the mesh and xDS servers so all three
    /// configuration surfaces enforce one authorization source
    /// (advisory GHSA-3f2j-wwqw-grmg).
    verifier: Arc<CpDpVerifierStore>,
    max_stream_lifetime: Duration,
    /// Expected `iss` claim on inbound DP tokens. Tokens whose `iss` does not
    /// exactly match this string are rejected with `unauthenticated`.
    expected_issuer: String,
    /// Per-namespace broadcast channels. Callers reach a namespace's sender
    /// through [`CpGrpcServer::broadcasts`].
    broadcasts: Arc<NamespaceBroadcasts>,
    registry: Arc<DpNodeRegistry>,
    /// Which namespaces this CP is authorised to serve. See [`CpScope`].
    scope: CpScope,
    /// When `true`, every inbound JWT must carry an `ns` claim and the
    /// requested namespace must be in it. `Set` and `All` scopes enforce the
    /// same rule automatically even when this flag is `false`.
    require_ns_claim: bool,
    /// Effective CP-side `FERRUM_REAL_IP_HEADER`. Every DP must advertise the
    /// same value before receiving configuration, making this an enforced
    /// cluster ownership contract rather than a CP-local assumption.
    real_ip_header: Option<String>,
    /// The gate every CP config publisher holds across commit + broadcast.
    /// Subscribe streams take it only to capture a snapshot's broadcast
    /// coverage (issue #6163).
    publication_gate: CpPublicationGate,
    /// Freshness of this CP's own configuration source, stamped on every
    /// outgoing ConfigSync frame (issue #7639). `None` (tests, sources with no
    /// poll loop) stamps `0`: source reachable.
    config_source_freshness: Option<Arc<CpConfigSourceFreshness>>,
}

impl CpGrpcServer {
    /// The only constructor: a fluent builder seeded with the fleet-wide
    /// shared secret. Production code in `control_plane.rs` threads the full
    /// set of operator knobs (capacity, issuer, scope, claim policy) through it.
    ///
    /// Production CP startup replaces the seeded verifier via
    /// [`CpGrpcServerBuilder::verifier_store`] so ConfigSync, MeshSubscribe,
    /// and ADS share one reloadable authorization source. The shared-secret
    /// seed survives only for single-namespace control planes and tests, where
    /// it is security-equivalent.
    pub fn builder(config: Arc<ArcSwap<GatewayConfig>>, jwt_secret: String) -> CpGrpcServerBuilder {
        CpGrpcServerBuilder {
            config,
            admission: CpGrpcAdmissionController::new(CpGrpcAdmissionLimits::default()),
            verifier: Arc::new(CpDpVerifierStore::new(CpDpVerifier::SharedSecret(
                jwt_secret,
            ))),
            max_stream_lifetime: Duration::from_secs(DEFAULT_GRPC_MAX_STREAM_LIFETIME_SECONDS),
            channel_capacity: 128,
            registry: None,
            expected_issuer: DEFAULT_CP_DP_JWT_ISSUER.to_string(),
            scope: CpScope::Single(default_namespace()),
            require_ns_claim: false,
            real_ip_header: None,
            publication_gate: CpPublicationGate::new(),
            config_source_freshness: None,
        }
    }

    /// Shared stream-admission controller. Production wires one controller
    /// through the BUILDER (`.admission(...)`) into ConfigSync, MeshSubscribe,
    /// and ADS; this getter exists so external tests can reach the same
    /// controller.
    pub fn admission(&self) -> CpGrpcAdmissionController {
        self.admission.clone()
    }

    #[allow(clippy::result_large_err)]
    fn check_real_ip_header_compatibility(&self, advertised: Option<&str>) -> Result<(), Status> {
        let Some(advertised) = advertised else {
            return Err(Status::failed_precondition(
                "DP did not advertise its effective FERRUM_REAL_IP_HEADER; upgrade or restart the DP with the current CP/DP ownership contract",
            ));
        };
        let advertised = (!advertised.is_empty()).then_some(advertised);
        let expected = self
            .real_ip_header
            .as_deref()
            .filter(|header| !header.is_empty());
        let matches = match (expected, advertised) {
            (None, None) => true,
            (Some(expected), Some(actual)) => expected.eq_ignore_ascii_case(actual),
            _ => false,
        };
        if matches {
            return Ok(());
        }

        Err(Status::failed_precondition(format!(
            "DP effective FERRUM_REAL_IP_HEADER ({advertised:?}) does not match the CP cluster ownership contract ({:?}); configure the same value on every CP and DP",
            expected
        )))
    }

    /// Resolve the bearer's allowed namespace set, then check whether the
    /// requested DP namespace is permitted under both the CP scope and the
    /// JWT claim. Returns the broadcast sender for the namespace on success.
    #[allow(clippy::result_large_err)]
    fn authorise_namespace(
        &self,
        allowed: &AllowedNamespaces,
        dp_namespace: &str,
    ) -> Result<broadcast::Sender<ConfigUpdate>, Status> {
        Self::authorise_namespace_for_scope(
            &self.scope,
            self.require_ns_claim,
            allowed,
            dp_namespace,
        )?;
        Ok(self.broadcasts.sender_for(dp_namespace))
    }

    /// Shared tenant authorisation for every CP-facing configuration surface.
    /// Missing claims are accepted only for genuinely single-namespace CPs
    /// unless the operator opted into strict claims there as well.
    #[allow(clippy::result_large_err)]
    pub(crate) fn authorise_namespace_for_scope(
        scope: &CpScope,
        require_ns_claim: bool,
        allowed: &AllowedNamespaces,
        namespace: &str,
    ) -> Result<(), Status> {
        if namespace.is_empty() {
            return Err(Status::failed_precondition(
                "DP did not advertise a namespace",
            ));
        }

        if scope.namespace_claim_required(require_ns_claim) && !allowed.is_present() {
            if require_ns_claim && !scope.requires_namespace_claim_by_default() {
                return Err(Status::permission_denied(
                    "FERRUM_CP_REQUIRE_NAMESPACE_CLAIM=true on this CP: the JWT must include an `ns` claim listing the namespaces this DP may subscribe to",
                ));
            }
            return Err(Status::permission_denied(
                "Multi-namespace CP scope requires the JWT to include an `ns` claim listing the namespaces this DP may subscribe to",
            ));
        }

        // Enforce the effective set (claim and/or server-derived ceiling) even
        // when the JWT carried no `ns` claim. A missing claim must not drop a
        // trust-bundle / SPIFFE bound.
        if allowed.effective_namespaces().is_some() && !allowed.allows(namespace) {
            if allowed.is_present() {
                return Err(Status::permission_denied(format!(
                    "JWT `ns` claim does not authorise namespace {namespace:?}; \
                     the bearer can only subscribe to the namespaces listed in its token"
                )));
            }
            return Err(Status::permission_denied(format!(
                "Presented credential is not authorised for namespace {namespace:?}"
            )));
        }

        if !scope.includes(namespace) {
            return Err(Status::failed_precondition(format!(
                "CP scope ({}) does not include DP namespace {namespace:?}. \
                 Add it to FERRUM_CP_NAMESPACES (or use `*` for cluster-wide).",
                scope.describe()
            )));
        }

        Ok(())
    }

    /// Resolve the tenant namespace for stream protocols that do not carry an
    /// explicit namespace request (xDS ADS). Multi-namespace scopes require a
    /// single-namespace claim; a multi-namespace claim is ambiguous and fails
    /// closed instead of letting node metadata choose the tenant.
    #[allow(clippy::result_large_err)]
    pub(crate) fn resolve_stream_namespace_for_scope(
        scope: &CpScope,
        require_ns_claim: bool,
        allowed: &AllowedNamespaces,
    ) -> Result<String, Status> {
        // Compatible single-scope path when no claim is required. Still apply
        // any server-derived ceiling before accepting the CP's sole namespace —
        // a missing claim must not drop the credential/peer bound.
        if !scope.namespace_claim_required(require_ns_claim)
            && !allowed.is_present()
            && let CpScope::Single(namespace) = scope
        {
            Self::authorise_namespace_for_scope(scope, require_ns_claim, allowed, namespace)?;
            return Ok(namespace.clone());
        }

        if scope.namespace_claim_required(require_ns_claim) && !allowed.is_present() {
            return Err(Status::permission_denied(
                "Multi-namespace CP scope requires xDS JWTs to include a single `ns` claim",
            ));
        }

        if let CpScope::Single(namespace) = scope {
            Self::authorise_namespace_for_scope(scope, require_ns_claim, allowed, namespace)?;
            return Ok(namespace.clone());
        }

        let Some(namespace) = allowed.sole_namespace() else {
            return Err(Status::permission_denied(
                "xDS requires a JWT `ns` claim containing exactly one namespace",
            ));
        };
        Self::authorise_namespace_for_scope(scope, require_ns_claim, allowed, namespace)?;
        Ok(namespace.to_string())
    }

    pub(crate) fn audit_tenant_subscription(
        surface: &'static str,
        node_id: &str,
        namespace: &str,
        result: &'static str,
        reason: &'static str,
    ) {
        // Record the bounded values as `&str` so the text formatter quotes
        // them and the JSON formatter stores the plain string.
        let node_id = bounded_log_value(node_id);
        let namespace = bounded_log_value(namespace);
        match result {
            "success" => info!(
                audit.event = "tenant_subscription",
                surface,
                node_id = node_id.as_str(),
                namespace = namespace.as_str(),
                result,
                "Tenant subscription accepted"
            ),
            _ => {
                if let Ok(elapsed) = SystemTime::now().duration_since(UNIX_EPOCH) {
                    let now = elapsed.as_secs();
                    let suppressed =
                        TENANT_SUBSCRIPTION_REJECTION_LOGS
                            .lock()
                            .ok()
                            .and_then(|mut logs| {
                                let state = logs.entry((surface, reason)).or_default();
                                if state.last_logged != 0
                                    && now.saturating_sub(state.last_logged)
                                        < TENANT_REJECTION_LOG_INTERVAL_SECS
                                {
                                    state.suppressed = state.suppressed.saturating_add(1);
                                    return None;
                                }
                                state.last_logged = now;
                                Some(std::mem::take(&mut state.suppressed))
                            });
                    if let Some(suppressed) = suppressed {
                        warn!(
                            audit.event = "tenant_subscription",
                            surface,
                            node_id = node_id.as_str(),
                            namespace = namespace.as_str(),
                            result,
                            reason,
                            suppressed_count = suppressed,
                            "Tenant subscription rejected"
                        );
                    }
                }
            }
        }
    }

    /// Verify a ConfigSync token and resolve the namespaces its bearer is
    /// actually authorized for.
    ///
    /// `extensions` carries the per-connection [`CpGrpcConnectInfo`] the CP
    /// gRPC listener attaches at handshake time. When that connection presented
    /// an mTLS certificate encoding a SPIFFE namespace, the resolved set is
    /// intersected with it — server-derived evidence that the bearer cannot
    /// influence.
    #[allow(clippy::result_large_err)]
    fn verify_jwt_metadata(
        &self,
        metadata: &tonic::metadata::MetadataMap,
        extensions: &tonic::Extensions,
    ) -> Result<VerifiedGrpcIdentity, Status> {
        let verifier_snapshot = self.verifier.load();
        verifier_snapshot.verify_and_bind_grpc_identity(
            metadata,
            &self.expected_issuer,
            extensions.get::<CpGrpcConnectInfo>(),
            &self.verifier,
        )
    }

    pub fn into_service(self) -> ConfigSyncServer<Self> {
        ConfigSyncServer::new(self)
            .max_encoding_message_size(MESH_CONFIG_GRPC_MAX_DECODING_MESSAGE_SIZE)
    }

    /// Access the per-namespace broadcast map. Used by the CP polling loop
    /// to partition deltas at broadcast time.
    pub fn broadcasts(&self) -> Arc<NamespaceBroadcasts> {
        self.broadcasts.clone()
    }

    /// Access the scope this CP was configured with. Used by the CP polling
    /// loop to decide which namespaces to load from the database.
    pub fn scope(&self) -> &CpScope {
        &self.scope
    }

    /// MeshSubscribe version floor for a mesh data plane.
    ///
    /// Empty, malformed, and different-major.minor versions are rejected with
    /// `FailedPrecondition` (issue #2395; see
    /// [`crate::grpc::configsync_lifecycle::check_peer_version_compatibility`]).
    /// ConfigSync does not use this check: it requires the exact build identity
    /// ([`Self::check_config_sync_build`]).
    #[allow(clippy::result_large_err)]
    pub(crate) fn check_version_compatibility(dp_version: &str) -> Result<(), Status> {
        use crate::grpc::configsync_lifecycle::check_peer_version_compatibility;

        check_peer_version_compatibility(FERRUM_VERSION, dp_version)
            .map_err(|err| Status::failed_precondition(err.message("CP", "DP", FERRUM_VERSION)))?;

        // The floor passed, but anything other than this exact version is a
        // different build, which is unsupported.
        if dp_version != FERRUM_VERSION {
            warn!(
                "Mesh data plane v{} connected to CP v{}: CP and data planes must run the \
                 same build; upgrade them together",
                crate::startup::sanitize_startup_cause(format!("{dp_version:?}"), &[]),
                FERRUM_VERSION
            );
        }

        Ok(())
    }

    /// Require a ConfigSync DP to run this CP's exact build.
    ///
    /// Compares the DP's `config_sync_build` with
    /// [`config_sync_build_identity`]. A mismatch, including a missing
    /// identity, is audited as a build mismatch and refused with
    /// `FailedPrecondition` before any configuration is streamed. The DP
    /// treats that status as a build mismatch and backs off.
    #[allow(clippy::result_large_err)]
    fn check_config_sync_build(
        surface: &'static str,
        node_id: &str,
        namespace: &str,
        dp_build: &str,
    ) -> Result<(), Status> {
        let Err(mismatch) = check_config_sync_build_identity(dp_build) else {
            return Ok(());
        };
        let message = mismatch.message("CP", "DP");
        Self::audit_tenant_subscription(
            surface,
            node_id,
            namespace,
            "failure",
            tenant_rejection_reason::BUILD_MISMATCH,
        );
        Err(Status::failed_precondition(message))
    }

    /// Filter a multi-namespace `GatewayConfig` down to a single namespace.
    ///
    /// Multi-tenant CPs load every served namespace into a single
    /// `GatewayConfig` (so admin / observability paths still see the whole
    /// picture), but each DP must only receive its own namespace's slice.
    /// This filter strips cross-namespace resources before the snapshot
    /// reaches the broadcast wire — the DP-side defense-in-depth filter in
    /// `dp_client::filter_config_to_namespace` is a redundant backstop, not
    /// the primary boundary.
    pub(crate) fn filter_config_to_namespace(
        config: &GatewayConfig,
        namespace: &str,
    ) -> GatewayConfig {
        let mut filtered = Self::clone_non_mesh_config_for_namespace(config, namespace);
        if let Some(mesh) = filtered.mesh.as_mut() {
            Self::filter_mesh_config_to_namespace(mesh, namespace);
        }
        filtered
    }

    /// Clone `config` with every namespace-partitioned collection reduced to
    /// `namespace`, cloning only the matching elements (issue #7208).
    ///
    /// The result is identical to cloning the whole multi-namespace config and
    /// then `retain`ing one namespace — element order is preserved — but a CP
    /// serving many namespaces no longer copies every other tenant's proxies,
    /// consumers, plugins and upstreams per subscriber. The exhaustive
    /// destructuring makes a new `GatewayConfig` field a compile error here, so
    /// it cannot silently bypass the tenant boundary. `mesh` is cloned whole;
    /// callers filter it for their request shape.
    fn clone_non_mesh_config_for_namespace(
        config: &GatewayConfig,
        namespace: &str,
    ) -> GatewayConfig {
        let GatewayConfig {
            version,
            proxies,
            consumers,
            plugin_configs,
            upstreams,
            loaded_at,
            known_namespaces: _,
            frontend_tls_cert_path,
            frontend_tls_key_path,
            frontend_tls_source_namespace,
            frontend_tls_certificate_sources,
            trust_bundles,
            gateway_trust_bundles,
            quarantined_plugin_configs,
            quarantined_jwt_shared_secrets,
            mesh,
            http_tls_listen_ports,
            stream_tls_alpn_disabled_ports,
            mesh_revision,
            node_waypoint_udp_steer_destinations,
            node_waypoint_udp_destination_routes,
            k8s_mesh_overlay,
            k8s_granted_references: _,
            k8s_mesh_slice_source: _,
            validated_country_mmdb_generation: _,
            plugin_configs_before_local_injection: _,
        } = config;
        let mut filtered = GatewayConfig {
            version: version.clone(),
            proxies: proxies
                .iter()
                .filter(|p| p.namespace == namespace)
                .cloned()
                .collect(),
            consumers: consumers
                .iter()
                .filter(|c| c.namespace == namespace)
                .cloned()
                .collect(),
            plugin_configs: plugin_configs
                .iter()
                .filter(|pc| pc.namespace == namespace)
                .cloned()
                .collect(),
            upstreams: upstreams
                .iter()
                .filter(|u| u.namespace == namespace)
                .cloned()
                .collect(),
            loaded_at: *loaded_at,
            known_namespaces: vec![namespace.to_string()],
            frontend_tls_cert_path: frontend_tls_cert_path.clone(),
            frontend_tls_key_path: frontend_tls_key_path.clone(),
            frontend_tls_source_namespace: frontend_tls_source_namespace.clone(),
            frontend_tls_certificate_sources: frontend_tls_certificate_sources.clone(),
            trust_bundles: trust_bundles.clone(),
            // Namespace-keyed trust records are tenant material. Pruning them at
            // this PRIMARY authorization boundary means no later step —
            // projection, serialization, error text, or a future addition — can
            // observe another tenant's roots on this subscriber's path (issue
            // #3727).
            gateway_trust_bundles: gateway_trust_bundles
                .iter()
                .filter(|record| record.namespace == namespace)
                .cloned()
                .collect(),
            quarantined_plugin_configs: quarantined_plugin_configs.clone(),
            quarantined_jwt_shared_secrets: quarantined_jwt_shared_secrets.clone(),
            mesh: mesh.clone(),
            // The Gateway-listener TLS classification is namespace-qualified, so
            // it carries other tenants' namespace names and listener-port
            // topology. Prune it at this PRIMARY authorization boundary — the
            // DP-side filter is defense in depth, not the place a tenant's port
            // map stops being serialized to another tenant's subscriber.
            http_tls_listen_ports: http_tls_listen_ports
                .iter()
                .filter(|(entry_namespace, _)| entry_namespace == namespace)
                .cloned()
                .collect(),
            stream_tls_alpn_disabled_ports: stream_tls_alpn_disabled_ports
                .iter()
                .filter(|(entry_namespace, _)| entry_namespace == namespace)
                .cloned()
                .collect(),
            mesh_revision: mesh_revision.clone(),
            node_waypoint_udp_steer_destinations: node_waypoint_udp_steer_destinations.clone(),
            node_waypoint_udp_destination_routes: node_waypoint_udp_destination_routes.clone(),
            k8s_mesh_overlay: k8s_mesh_overlay.clone(),
            // The grants of every namespace stay on the control plane.
            k8s_granted_references: Default::default(),
            // ConfigSync sends the snapshot's own content. A mesh subscriber's
            // view takes the slice content over before it is filtered; see
            // `filter_config_to_mesh_request_for_scope_and_bearer`.
            k8s_mesh_slice_source: None,
            // Process-local MMDB handoff bookkeeping never leaves this node.
            validated_country_mmdb_generation: None,
            plugin_configs_before_local_injection: None,
        };
        filter_frontend_tls_sources_to_namespace(&mut filtered, namespace);
        filtered
    }

    /// Resolve what this subscriber's snapshot should say about trust
    /// (issue #3727).
    ///
    /// CRITICAL ORDERING: the authorities are classified from the UNFILTERED
    /// configuration, before [`Self::clear_unpartitioned_trust_material`] has
    /// removed the unpartitioned value. Classifying afterwards would make a
    /// deployment that carries both a database record and a file/overlay value
    /// look database-only, and the ambiguity issue #3727 asks us to reject
    /// would be silently resolved in favour of one authority per replica.
    ///
    /// The three outcomes:
    ///
    /// - `Replace` — the single authority's material, which for a
    ///   claim-requiring scope can only ever be this namespace's own database
    ///   record;
    /// - `Clear` — this namespace has no trust to publish, an explicit
    ///   withdrawal so a reconnecting DP reconstructs the true state;
    /// - `KeepPrevious` — two authorities disagree. Trust is NOT revoked:
    ///   subscribers keep the last generation they accepted while the redacted
    ///   diagnostic surfaces the misconfiguration. The process counter is
    ///   recorded once at the live publication boundary, not per subscriber.
    ///   Converting the ambiguity into a clear would take a working fleet
    ///   offline over a leftover file value.
    fn resolve_namespace_trust_projection(
        config: &GatewayConfig,
        namespace: &str,
        scope: &CpScope,
    ) -> crate::config::gateway_trust::NamespaceTrustProjection {
        let projection = crate::config::gateway_trust::project_namespace_trust(
            config.gateway_trust_bundle_for(namespace),
            config.trust_bundles.as_deref(),
            !scope.requires_namespace_claim_by_default(),
        );
        if matches!(
            projection,
            crate::config::gateway_trust::NamespaceTrustProjection::KeepPrevious
        ) {
            error!(
                namespace = %crate::startup::sanitize_startup_cause(
                    format!("{:?}", namespace),
                    &[]
                ),
                "{}",
                crate::config::gateway_trust::AMBIGUOUS_TRUST_AUTHORITY_MESSAGE
            );
        }
        projection
    }

    /// Apply a resolved projection to the filtered snapshot's unpartitioned
    /// slot. `KeepPrevious` leaves nothing behind: the side channel says
    /// nothing, so the slot must not carry material either.
    fn apply_trust_projection(
        filtered: &mut GatewayConfig,
        projection: &crate::config::gateway_trust::NamespaceTrustProjection,
    ) {
        use crate::config::gateway_trust::NamespaceTrustProjection as Projection;
        filtered.trust_bundles = match projection {
            Projection::Replace(bundle) => Some(Box::new(bundle.clone())),
            Projection::Clear | Projection::KeepPrevious => None,
        };
    }

    /// Filter a snapshot to `namespace` AND resolve its trust side channel in
    /// one step, so the two can never disagree.
    ///
    /// Returns the filtered configuration and the exact `trust_bundles_json`
    /// value: the serialized bundle for a replace, `"null"` for an explicit
    /// clear, and an EMPTY string when the ambiguity refusal means the
    /// subscriber must keep what it already applied.
    /// An invalid or unserializable Replace returns an error so callers skip or
    /// fail the COMPLETE snapshot; it is never reinterpreted as Clear.
    /// `pub` so external integration tests can assert the exact side-channel
    /// encoding of every publication decision, including the ambiguity refusal.
    pub fn filter_config_and_trust_for_scope(
        config: &GatewayConfig,
        namespace: &str,
        scope: &CpScope,
    ) -> Result<(GatewayConfig, String), &'static str> {
        use crate::config::gateway_trust::NamespaceTrustProjection as Projection;

        let (filtered, projection) = Self::filter_config_and_projection(config, namespace, scope);
        let trust_json = match &projection {
            Projection::KeepPrevious => String::new(),
            Projection::Clear => "null".to_string(),
            Projection::Replace(_) => Self::trust_bundles_json(filtered.trust_bundles.as_deref())?,
        };
        Ok((filtered, trust_json))
    }

    #[cfg(test)]
    pub(crate) fn filter_config_to_mesh_request_for_scope(
        config: &GatewayConfig,
        request: &MeshSliceRequest,
        scope: &CpScope,
    ) -> GatewayConfig {
        Self::filter_config_to_mesh_request_for_scope_and_bearer(config, request, scope, None)
    }

    pub(crate) fn filter_config_to_mesh_request_for_scope_and_bearer(
        config: &GatewayConfig,
        request: &MeshSliceRequest,
        scope: &CpScope,
        bearer_namespaces: Option<&HashSet<String>>,
    ) -> GatewayConfig {
        let mut filtered = Self::clone_non_mesh_config_for_namespace(config, &request.namespace);
        // A slice carries the content its revision was published with, which can
        // be older than the rest of this snapshot.
        let slice_source = match config.k8s_mesh_slice_source.as_deref() {
            Some(published) => {
                Self::take_over_slice_source(&mut filtered, published, &request.namespace);
                published
            }
            None => config,
        };
        if request.service_waypoint_http_routes {
            Self::retain_service_waypoint_route_resources(
                slice_source,
                &mut filtered,
                request,
                Some(scope),
            );
        } else if request.sidecar_http_routes || request.node_waypoint_capture_scoping {
            Self::retain_cross_namespace_gamma_producer_route_resources(
                slice_source,
                &mut filtered,
                request,
                Some(scope),
                bearer_namespaces,
            );
        }
        if let Some(mesh) = filtered.mesh.as_mut() {
            Self::filter_mesh_config_to_request(
                mesh,
                request,
                true,
                Some(scope),
                bearer_namespaces,
            );
        }
        // Classify the trust authorities from the UNFILTERED config, then
        // clear, then apply — see `resolve_namespace_trust_projection`.
        let projection =
            Self::resolve_namespace_trust_projection(config, &request.namespace, scope);
        if scope.requires_namespace_claim_by_default() {
            Self::clear_unpartitioned_trust_material(&mut filtered);
        }
        Self::apply_trust_projection(&mut filtered, &projection);
        filtered
    }

    /// Replace everything `filtered` holds that a slice is built from with the
    /// content of `published` for `namespace`
    /// ([`GatewayConfig::k8s_mesh_slice_source`]). `filtered` still has the
    /// whole mesh block at this point; the caller filters it afterwards.
    fn take_over_slice_source(
        filtered: &mut GatewayConfig,
        published: &GatewayConfig,
        namespace: &str,
    ) {
        use crate::modes::mesh::slice::{is_slice_route_proxy_id, is_slice_route_upstream_id};

        filtered.mesh = published.mesh.clone();
        filtered.k8s_mesh_overlay = published.k8s_mesh_overlay.clone();
        filtered
            .proxies
            .retain(|proxy| !is_slice_route_proxy_id(&proxy.id));
        filtered.proxies.extend(
            published
                .proxies
                .iter()
                .filter(|proxy| proxy.namespace == namespace)
                .cloned(),
        );
        filtered
            .upstreams
            .retain(|upstream| !is_slice_route_upstream_id(&upstream.id));
        filtered.upstreams.extend(
            published
                .upstreams
                .iter()
                .filter(|upstream| upstream.namespace == namespace)
                .cloned(),
        );
        filtered.plugin_configs.retain(|plugin| {
            !plugin
                .proxy_id
                .as_deref()
                .is_some_and(is_slice_route_proxy_id)
        });
        filtered.plugin_configs.extend(
            published
                .plugin_configs
                .iter()
                .filter(|plugin| plugin.namespace == namespace)
                .cloned(),
        );
    }

    /// Keep the translator-owned VirtualService HTTP route resources a
    /// ServiceWaypoint subscription can be served from its bound Services'
    /// namespaces (issue #7500).
    ///
    /// [`Self::clone_non_mesh_config_for_namespace`] keeps only the
    /// subscription namespace's proxies, upstreams and plugin configs. A
    /// Service bound to this waypoint through `istio.io/use-waypoint-namespace`
    /// lives in another namespace, and its own VirtualService routes live
    /// there too. This copies back exactly the route resources the slice
    /// builder may project for it: `istio-vs-*` route proxies listed by a
    /// mesh `virtual_service_http_routes` binding of that namespace, their
    /// `istio-vs-upstream-*` upstreams, and their proxy-scoped `istio-vs-*`
    /// plugins. Only the namespaces of THIS waypoint's service-claiming
    /// binding are considered, each bounded by the CP scope (consistent with
    /// `mesh.services`, `mesh.workloads`, `mesh.mesh_policies`, and
    /// `mesh.request_authentications` for bound Services: the waypoint's
    /// credential authenticates its own subscription namespace — xDS ADS
    /// mandates a single-namespace `ns` claim on multi-namespace CPs — while
    /// the authoritative `WaypointBinding` in that namespace authorizes
    /// serving bound Services and their exported routes). The resources stay
    /// in-process: `MeshSlice::from_gateway_config` applies the binding gate,
    /// the anti-hijack namespace rule, host and destination admission and
    /// self-containment before anything reaches the data plane.
    fn retain_service_waypoint_route_resources(
        config: &GatewayConfig,
        filtered: &mut GatewayConfig,
        request: &MeshSliceRequest,
        scope: Option<&CpScope>,
    ) {
        let Some(mesh) = config.mesh.as_deref() else {
            return;
        };
        let bound = crate::modes::mesh::slice::service_waypoint_bound_service_refs(
            &mesh.waypoint_bindings,
            request.waypoint_name.as_deref(),
            &request.namespace,
        );
        let namespaces: BTreeSet<&str> = bound
            .iter()
            .map(|service| service.namespace.as_str())
            .filter(|namespace| {
                *namespace != request.namespace
                    && Self::namespace_allowed_by_scope(namespace, scope)
            })
            .collect();
        if namespaces.is_empty() {
            return;
        }
        let route_ids: HashSet<(&str, &str)> = mesh
            .virtual_service_http_routes
            .iter()
            .filter(|binding| namespaces.contains(binding.namespace.as_str()))
            .flat_map(|binding| {
                binding
                    .proxy_ids
                    .iter()
                    .map(move |id| (binding.namespace.as_str(), id.as_str()))
            })
            .collect();
        if route_ids.is_empty() {
            return;
        }
        filtered.proxies.extend(
            config
                .proxies
                .iter()
                .filter(|proxy| {
                    route_ids.contains(&(proxy.namespace.as_str(), proxy.id.as_str()))
                        && crate::modes::mesh::config::is_virtual_service_http_route_proxy_id(
                            &proxy.id,
                        )
                })
                .cloned(),
        );
        filtered.upstreams.extend(
            config
                .upstreams
                .iter()
                .filter(|upstream| {
                    namespaces.contains(upstream.namespace.as_str())
                        && upstream.id.starts_with(
                            crate::modes::mesh::slice::VIRTUAL_SERVICE_HTTP_ROUTE_UPSTREAM_ID_PREFIX,
                        )
                })
                .cloned(),
        );
        filtered.plugin_configs.extend(
            config
                .plugin_configs
                .iter()
                .filter(|plugin| {
                    namespaces.contains(plugin.namespace.as_str())
                        && plugin.id.starts_with(
                            crate::modes::mesh::slice::VIRTUAL_SERVICE_HTTP_ROUTE_PROXY_PLUGIN_PREFIX,
                        )
                        && plugin.proxy_id.as_deref().is_some_and(|proxy_id| {
                            route_ids.contains(&(plugin.namespace.as_str(), proxy_id))
                        })
                })
                .cloned(),
        );
    }

    /// Keep translator-owned GAMMA producer HTTP route resources from
    /// cross-namespace Service namespaces visible to a Sidecar or NodeWaypoint
    /// subscriber (issue #7538 phase 2).
    ///
    /// Only producer bindings (`gamma_<svc_ns>_<svc_name>` living in `svc_ns`)
    /// exported to `request.namespace`, in namespaces visible to this
    /// subscription and authorized by both CP scope and bearer `ns` claims, are
    /// copied back into the in-process filtered config; `MeshSlice` then
    /// enforces Sidecar egress visibility, GEP-1294 consumer override, and
    /// cross-namespace destination authorization before anything leaves the CP.
    fn retain_cross_namespace_gamma_producer_route_resources(
        config: &GatewayConfig,
        filtered: &mut GatewayConfig,
        request: &MeshSliceRequest,
        scope: Option<&CpScope>,
        bearer_namespaces: Option<&HashSet<String>>,
    ) {
        let Some(mesh) = config.mesh.as_deref() else {
            return;
        };
        let mut visible_namespaces = Self::mesh_visible_namespaces(mesh, request, true);
        Self::constrain_visible_namespaces_to_scope(&mut visible_namespaces, scope);
        let route_ids: HashSet<(&str, &str)> = mesh
            .virtual_service_http_routes
            .iter()
            .filter(|binding| {
                binding.namespace != request.namespace
                    && visible_namespaces.contains(&binding.namespace)
                    && Self::cross_namespace_route_target_allowed_by_scope(
                        &binding.namespace,
                        scope,
                    )
                    && bearer_namespaces.is_none_or(|allowed| allowed.contains(&binding.namespace))
                    && crate::modes::mesh::config::gamma_producer_binding_service_name(binding)
                        .is_some()
                    && crate::modes::mesh::config::virtual_service_http_routes_exported_to_namespace(
                        binding,
                        &request.namespace,
                    )
            })
            .flat_map(|binding| {
                binding
                    .proxy_ids
                    .iter()
                    .map(move |id| (binding.namespace.as_str(), id.as_str()))
            })
            .collect();
        if route_ids.is_empty() {
            return;
        }
        let namespaces: BTreeSet<&str> = route_ids.iter().map(|(ns, _)| *ns).collect();
        filtered.proxies.extend(
            config
                .proxies
                .iter()
                .filter(|proxy| {
                    route_ids.contains(&(proxy.namespace.as_str(), proxy.id.as_str()))
                        && crate::modes::mesh::config::is_gamma_http_route_proxy_id(&proxy.id)
                })
                .cloned(),
        );
        filtered.upstreams.extend(
            config
                .upstreams
                .iter()
                .filter(|upstream| {
                    namespaces.contains(upstream.namespace.as_str())
                        && upstream
                            .id
                            .starts_with(crate::modes::mesh::config::GAMMA_ROUTE_UPSTREAM_ID_PREFIX)
                })
                .cloned(),
        );
        filtered.plugin_configs.extend(
            config
                .plugin_configs
                .iter()
                .filter(|plugin| {
                    namespaces.contains(plugin.namespace.as_str())
                        && plugin.id.starts_with(
                            crate::modes::mesh::slice::VIRTUAL_SERVICE_HTTP_ROUTE_PROXY_PLUGIN_PREFIX,
                        )
                        && plugin.proxy_id.as_deref().is_some_and(|proxy_id| {
                            route_ids.contains(&(plugin.namespace.as_str(), proxy_id))
                        })
                })
                .cloned(),
        );
    }

    fn filter_mesh_config_to_namespace(mesh: &mut MeshConfig, namespace: &str) {
        let request = MeshSliceRequest {
            namespace: namespace.to_string(),
            ..MeshSliceRequest::default()
        };
        Self::filter_mesh_config_to_request(mesh, &request, false, None, None);
    }

    fn filter_mesh_config_to_request(
        mesh: &mut MeshConfig,
        request: &MeshSliceRequest,
        allow_cross_namespace_mesh_visibility: bool,
        scope: Option<&CpScope>,
        bearer_namespaces: Option<&HashSet<String>>,
    ) {
        let namespace = request.namespace.as_str();
        let mut visible_namespaces =
            Self::mesh_visible_namespaces(mesh, request, allow_cross_namespace_mesh_visibility);
        Self::constrain_visible_namespaces_to_scope(&mut visible_namespaces, scope);
        mesh.virtual_service_cors_policies.retain(|policy| {
            visible_namespaces.contains(&policy.namespace)
                && Self::namespace_allowed_by_scope(&policy.namespace, scope)
                && bearer_namespaces.is_none_or(|allowed| allowed.contains(&policy.namespace))
                && crate::modes::mesh::config::virtual_service_cors_policy_exported_to_namespace(
                    policy, namespace,
                )
        });
        let service_waypoint_bound_namespaces: BTreeSet<String> =
            if request.service_waypoint_http_routes {
                crate::modes::mesh::slice::service_waypoint_bound_service_refs(
                    &mesh.waypoint_bindings,
                    request.waypoint_name.as_deref(),
                    namespace,
                )
                .into_iter()
                .map(|service| service.namespace)
                .filter(|bound_ns| Self::namespace_allowed_by_scope(bound_ns, scope))
                .collect()
            } else {
                BTreeSet::new()
            };
        mesh.virtual_service_http_routes.retain_mut(|routes| {
            let is_cross_namespace_gamma_producer = !request.service_waypoint_http_routes
                && routes.namespace != namespace
                && crate::modes::mesh::config::gamma_producer_binding_service_name(routes)
                    .is_some();
            let scope_allows_binding = if is_cross_namespace_gamma_producer {
                Self::cross_namespace_route_target_allowed_by_scope(&routes.namespace, scope)
            } else {
                Self::namespace_allowed_by_scope(&routes.namespace, scope)
            };
            let retained = visible_namespaces.contains(&routes.namespace)
                && scope_allows_binding
                && (bearer_namespaces.is_none_or(|allowed| allowed.contains(&routes.namespace))
                    || (request.service_waypoint_http_routes
                        && service_waypoint_bound_namespaces.contains(&routes.namespace)))
                && (crate::modes::mesh::config::virtual_service_http_routes_exported_to_namespace(
                    routes, namespace,
                )
                    // A ServiceWaypoint may serve its own namespace's route
                    // for a bound Service in another namespace when the route
                    // is exported to THAT namespace (issue #7500); the slice
                    // projection applies the exact owner rule.
                    || (request.service_waypoint_http_routes && routes.namespace == namespace));
            // Issue #7499: an authorized cross-namespace destination is a
            // ceiling, not a grant of visibility. Keep only targets in a
            // namespace this subscription sees, that the CP scope serves for
            // cross-namespace routing, and that the bearer `ns` claim
            // authorizes. The slice builder then also requires the Service in
            // the subscriber's own view.
            if retained {
                routes.authorized_cross_namespace_targets.retain(|target| {
                    (visible_namespaces.contains(&target.namespace)
                        || request.service_waypoint_l7_termination)
                        && Self::cross_namespace_route_target_allowed_by_scope(
                            &target.namespace,
                            scope,
                        )
                        && bearer_namespaces
                            .is_none_or(|allowed| allowed.contains(&target.namespace))
                });
            }
            retained
        });
        // Issues #7499, #7501: the namespaces (and, for ServiceWaypoint, exact
        // target Services) of the authorized cross-namespace destinations that
        // survived the CP-scope and bearer `ns` ceilings above. Both
        // NodeWaypoint and ServiceWaypoint judge those destinations'
        // AuthorizationPolicy and RequestAuthentication themselves, so their
        // namespaces' policies and DestinationRules survive the retains below
        // (the slice builder keeps only those selecting a destination workload
        // or matching an authorized target Service). For ServiceWaypoint, only
        // the exact authorized target Service and its own-namespace workloads
        // cross this coarse filter so unrelated Services in the target
        // namespace never enter the filtered config.
        let cross_namespace_destination_namespaces: BTreeSet<String> = if request
            .node_waypoint_capture_scoping
            || request.service_waypoint_l7_termination
        {
            mesh.virtual_service_http_routes
                .iter()
                .flat_map(|routes| {
                    let producer_ns = (routes.namespace != namespace
                        && crate::modes::mesh::config::gamma_producer_binding_service_name(routes)
                            .is_some())
                    .then(|| routes.namespace.clone());
                    routes
                        .authorized_cross_namespace_targets
                        .iter()
                        .map(|target| target.namespace.clone())
                        .chain(producer_ns)
                })
                .collect()
        } else {
            BTreeSet::new()
        };
        let service_waypoint_cross_namespace_targets: BTreeSet<(String, String)> =
            if request.service_waypoint_l7_termination {
                mesh.virtual_service_http_routes
                    .iter()
                    .flat_map(|routes| routes.authorized_cross_namespace_targets.iter())
                    .map(|target| (target.namespace.clone(), target.name.clone()))
                    .collect()
            } else {
                BTreeSet::new()
            };
        // A ServiceWaypoint terminates traffic for destination-visible services,
        // but trusted Ambient UDP evidence can name a source pod from any
        // namespace this CP is allowed to serve. An explicit bearer claim
        // further intersects this superset with all namespaces authorized by
        // that claim. Preserve only
        // pod-addressable source workloads and their policy namespaces beyond
        // the destination view; the slice builder performs the exact
        // UID/SPIFFE/selector bind.
        let ambient_udp_source_namespaces: BTreeSet<String> = if request.ambient_udp_source_scoping
        {
            mesh.workloads
                .iter()
                .filter(|workload| {
                    workload.pod_uid.is_some()
                        && Self::ambient_udp_source_namespace_allowed(&workload.namespace, scope)
                        && bearer_namespaces
                            .is_none_or(|allowed| allowed.contains(&workload.namespace))
                })
                .map(|workload| workload.namespace.clone())
                .collect()
        } else {
            BTreeSet::new()
        };
        let istio_root_namespace = mesh.istio_root_namespace.clone();

        // Raw authoritative configs never carry this runtime-only field. When
        // a stream-local config is refiltered after an incremental delta,
        // though, it may already contain source assertors that are no longer
        // visible in `mesh.workloads`; preserve them rather than shrinking the
        // allow-list to the destination-visible workload slice. Re-apply the
        // CP-scope and bearer `ns` bounds to that carried inventory so a
        // narrower claim cannot inherit identities the current request is not
        // authorized to see. Destination-visibility is NOT re-applied here:
        // that is the gate recomputing from the already-narrowed workload
        // view would weaken. An assertor whose asserted identities are all
        // filtered out is dropped as inert: an object with `asserts: []`
        // authorizes nothing (`NodeWaypointAssertor` and
        // `parse_trusted_hbone_assertors`), so retaining or dropping it is
        // equivalent for authorization. Drop the empty entry so the stream
        // does not carry a dead assertor key.
        if mesh.node_waypoint_assertors.is_empty() {
            mesh.node_waypoint_assertors = Self::node_waypoint_assertors_for_request(
                mesh,
                namespace,
                allow_cross_namespace_mesh_visibility,
                scope,
                bearer_namespaces,
            );
        } else {
            mesh.node_waypoint_assertors = Self::retain_authorized_node_waypoint_assertors(
                std::mem::take(&mut mesh.node_waypoint_assertors),
                scope,
                bearer_namespaces,
            );
        }

        // NodeWaypoint transparent-inbound-capture inventory (issue #3287).
        // Resolved HERE — before the `workloads` / `peer_authentications` retains
        // below narrow both to the subscription namespace — because a
        // NodeWaypoint captures direct plaintext for every ENROLLED pod on its
        // node, and those pods can live in other namespaces. Deriving it after
        // the retains would drop exactly the cross-namespace destination whose
        // STRICT PeerAuthentication must be enforced, and the capture resolver
        // would then see no policy and default PERMISSIVE.
        //
        // Least privilege: only workloads whose trusted
        // `Workload.node_waypoint.spiffe_id` names THIS NodeWaypoint, and only
        // within namespaces this CP scope and the bearer's `ns` claim authorize.
        // The result rides its own slice fields — the ordinary routing views are
        // untouched.
        //
        // Preserved when already present for the same reason the assertor
        // inventory is: a stream-local config refiltered after an incremental
        // delta has ALREADY had its `workloads` narrowed, so recomputing would
        // shrink the inventory to the destination-visible slice. Deltas never
        // carry mesh resources (mesh changes arrive as full snapshots, which
        // refilter from the authoritative config), so the preserved value cannot
        // go stale.
        //
        // Provenance is explicit (`node_waypoint_capture_inventory_state`), not
        // inferred from emptiness: an authorized-EMPTY inventory is a complete
        // answer, and must never let the slice builder rebuild one from the
        // narrowed routing views below (a Sidecar egress import can keep a
        // foreign workload routable that the capture bearer bound withheld,
        // while its namespace's policies are narrowed away).
        //
        // * `Unfiltered` — this is the authoritative snapshot: resolve all three
        //   inventories now, before any retain, and mark them `Resolved`.
        // * `Resolved` — an incremental refilter of the stream-local config:
        //   preserve the inventory as-is (recomputing from the already-narrowed
        //   views would shrink it).
        // * `NotResolved` — the config was already narrowed without an
        //   inventory, so none can be derived: leave it empty and unresolved,
        //   which the DP refuses / resolves nothing for (fail closed).
        //
        // When the request carries no workload identity (the xDS prefilter runs
        // before the node's identity is applied), the destination inventory is
        // every scope/bearer-authorized workload with a NodeWaypoint enrollment
        // — an in-process candidate superset that never leaves the CP; the slice
        // builder narrows it to the exact requesting NodeWaypoint identity.
        use crate::modes::mesh::config::NodeWaypointCaptureInventoryState;
        if request.node_waypoint_capture_scoping {
            match mesh.node_waypoint_capture_inventory_state {
                NodeWaypointCaptureInventoryState::Resolved => {}
                NodeWaypointCaptureInventoryState::NotResolved => {
                    mesh.node_waypoint_capture_destinations.clear();
                    mesh.node_waypoint_capture_peer_authentications.clear();
                    mesh.node_waypoint_capture_mesh_policies.clear();
                }
                NodeWaypointCaptureInventoryState::Unfiltered => {
                    let authorized = mesh.workloads.iter().filter(|workload| {
                        Self::node_waypoint_capture_namespace_allowed(&workload.namespace, scope)
                            && bearer_namespaces
                                .is_none_or(|allowed| allowed.contains(&workload.namespace))
                    });
                    let identity = request
                        .workload_spiffe_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|identity| !identity.is_empty());
                    let destinations = match identity {
                        Some(identity) => node_waypoint_capture_destinations_from_workloads(
                            authorized,
                            Some(identity),
                        ),
                        None => authorized
                            .filter(|workload| workload.node_waypoint.is_some())
                            .cloned()
                            .collect(),
                    };
                    // Destination AuthorizationPolicy inventory, resolved for
                    // the same reason and at the same point: the
                    // `mesh_policies` retain below keeps only policies
                    // applicable to the SUBSCRIPTION namespace, so a captured
                    // `payments` pod's own DENY/ALLOW would be gone, and the
                    // capture relay — which stamps that pod's exact policy
                    // scope — would authorize against an incomplete set.
                    // Owner-namespace bound: only policies owned by a captured
                    // destination's namespace (already CP-scope/bearer
                    // authorized above) or by the root namespace can ride, so
                    // no unauthorized namespace's policy leaks. The slice
                    // builder then narrows it to the exact per-destination set
                    // the scoped evaluator applies.
                    mesh.node_waypoint_capture_peer_authentications =
                        Self::node_waypoint_capture_peer_authentications_for_destinations(
                            &mesh.peer_authentications,
                            &destinations,
                            &istio_root_namespace,
                        );
                    mesh.node_waypoint_capture_mesh_policies =
                        Self::node_waypoint_capture_mesh_policies_for_destinations(
                            &mesh.mesh_policies,
                            &destinations,
                            &istio_root_namespace,
                        );
                    mesh.node_waypoint_capture_destinations = destinations;
                    mesh.node_waypoint_capture_inventory_state =
                        NodeWaypointCaptureInventoryState::Resolved;
                }
            }
        } else if mesh.node_waypoint_capture_inventory_state
            == NodeWaypointCaptureInventoryState::Unfiltered
        {
            // Narrowed below without an inventory: a later capture-scoped build
            // from this config must not reconstruct one.
            mesh.node_waypoint_capture_inventory_state =
                NodeWaypointCaptureInventoryState::NotResolved;
        }
        // Resolve `ServiceEntry.workload_selector` against the complete,
        // scope-admitted `mesh.workloads` BEFORE `mesh.workloads.retain`
        // narrows workloads to this subscriber's `visible_namespaces`. Without
        // this, an exported `ServiceEntry` in `backend` (visible to `frontend`)
        // would lose all of its `backend`-namespace selected endpoints on both
        // native MeshSubscribe and xDS distribution paths.
        {
            let workloads_snapshot = &mesh.workloads;
            for entry in &mut mesh.service_entries {
                if !Self::namespace_allowed_by_scope(&entry.namespace, scope) {
                    continue;
                }
                crate::modes::mesh::config::resolve_service_entry_workload_selector_from_workloads(
                    entry,
                    workloads_snapshot,
                );
            }
        }
        mesh.workloads.retain(|workload| {
            visible_namespaces.contains(&workload.namespace)
                || (workload.pod_uid.is_some()
                    && ambient_udp_source_namespaces.contains(&workload.namespace))
                || (workload.attached_service_namespace() == workload.namespace
                    && service_waypoint_cross_namespace_targets
                        .contains(&(workload.namespace.clone(), workload.service_name.clone())))
        });
        if request.ambient_udp_source_scoping {
            // Destination-visible ServiceWaypoint workloads must remain in the
            // ordinary workload view for routing and destination-policy scope,
            // even when their namespace is outside the CP-authorized SOURCE
            // evidence boundary. `MeshSlice` derives its separate Ambient UDP
            // source inventory from `pod_uid.is_some()`, so clear only that
            // source-attestation key on destination-only records. This avoids
            // reintroducing a cross-namespace source pod through the common
            // workload carrier without dropping the destination workload.
            for workload in &mut mesh.workloads {
                if !ambient_udp_source_namespaces.contains(&workload.namespace) {
                    workload.pod_uid = None;
                }
            }
        }
        // Capture the authoritative `(namespace, name)` Service ownership set
        // BEFORE `mesh.services.retain_mut` narrows `mesh.services` to the
        // waypoint's visible namespaces, so `service_waypoint_http_route_set`
        // can still strip unbound-Service hostnames (including off-visible
        // Services) from carried multi-host VirtualServices without placing
        // that inventory on the wire. Preserved across incremental refilters
        // once populated.
        if request.service_waypoint_http_routes
            && mesh
                .service_waypoint_authoritative_service_identities
                .is_empty()
        {
            mesh.service_waypoint_authoritative_service_identities = mesh
                .services
                .iter()
                .map(|service| (service.namespace.clone(), service.name.clone()))
                .collect();
        }
        let gamma_parent_metadata_services: BTreeSet<(String, String)> =
            if request.sidecar_http_routes || request.node_waypoint_capture_scoping {
                mesh.virtual_service_http_routes
                    .iter()
                    .filter(|routes| routes.namespace == namespace)
                    .filter_map(|routes| {
                        crate::modes::mesh::config::gamma_binding_service_key(&routes.name)
                    })
                    .filter(|(svc_ns, _)| {
                        *svc_ns != namespace
                            && !visible_namespaces.contains(*svc_ns)
                            && Self::cross_namespace_route_target_allowed_by_scope(svc_ns, scope)
                            && bearer_namespaces.is_none_or(|allowed| allowed.contains(*svc_ns))
                    })
                    .map(|(svc_ns, svc_name)| (svc_ns.to_string(), svc_name.to_string()))
                    .collect()
            } else {
                BTreeSet::new()
            };
        let workload_ids: HashSet<_> = mesh
            .workloads
            .iter()
            .map(|workload| workload.spiffe_id.clone())
            .collect();
        mesh.services.retain_mut(|service| {
            let visible_or_sw_target = visible_namespaces.contains(&service.namespace)
                || service_waypoint_cross_namespace_targets
                    .contains(&(service.namespace.clone(), service.name.clone()));
            if visible_or_sw_target {
                service
                    .workloads
                    .retain(|workload| workload_ids.contains(&workload.spiffe_id));
                true
            } else if gamma_parent_metadata_services
                .contains(&(service.namespace.clone(), service.name.clone()))
            {
                // Issue #7538: retain a consumer GAMMA route's foreign parent
                // Service as metadata-only (endpoint-free) when Sidecar
                // enforcement is off so `MeshSlice` and `RouterCache` still
                // index its ClusterIP without leaking foreign pod endpoints.
                service.workloads.clear();
                true
            } else {
                false
            }
        });
        mesh.mesh_policies.retain(|policy| {
            Self::policy_scope_can_apply_to_namespace(
                &policy.namespace,
                &policy.scope,
                namespace,
                &istio_root_namespace,
            ) || (request.waypoint_name.is_some()
                && visible_namespaces.iter().any(|destination_namespace| {
                    Self::policy_scope_can_apply_to_namespace(
                        &policy.namespace,
                        &policy.scope,
                        destination_namespace,
                        &istio_root_namespace,
                    )
                }))
                || (request.ambient_udp_source_scoping
                    && ambient_udp_source_namespaces
                        .iter()
                        .any(|candidate_namespace| {
                            Self::policy_scope_can_apply_to_namespace(
                                &policy.namespace,
                                &policy.scope,
                                candidate_namespace,
                                &istio_root_namespace,
                            )
                        }))
                || cross_namespace_destination_namespaces
                    .iter()
                    .any(|destination_namespace| {
                        Self::policy_scope_can_apply_to_namespace(
                            &policy.namespace,
                            &policy.scope,
                            destination_namespace,
                            &istio_root_namespace,
                        )
                    })
        });
        mesh.peer_authentications.retain(|policy| {
            Self::peer_auth_can_apply_to_namespace(policy, namespace, &istio_root_namespace)
        });
        mesh.service_entries.retain(|entry| {
            if !Self::namespace_allowed_by_scope(&entry.namespace, scope) {
                return false;
            }
            if allow_cross_namespace_mesh_visibility {
                service_entry_exported_to_namespace(entry, namespace)
            } else {
                entry.namespace == namespace
            }
        });
        // A waypoint also needs the RequestAuthentications that select the
        // destinations it fronts (issue #6670): the visible namespaces its
        // routes reach and, on a NodeWaypoint, its capture destinations'
        // namespaces. The slice builder narrows them to those exact workloads.
        // Like the `mesh_policies` waypoint expansion above, this is NOT
        // narrowed by the bearer namespaces: those destinations are served
        // under the waypoint's binding, so withholding their resources would
        // serve them with an incomplete policy set (fail open).
        let capture_destination_namespaces: BTreeSet<&str> = mesh
            .node_waypoint_capture_destinations
            .iter()
            .map(|workload| workload.namespace.as_str())
            .collect();
        let waypoint_destination_request_auth =
            request.waypoint_name.is_some() || request.node_waypoint_capture_scoping;
        mesh.request_authentications.retain(|resource| {
            let can_apply_to = |candidate_namespace: &str| {
                Self::policy_scope_can_apply_to_namespace(
                    &resource.namespace,
                    &resource.scope,
                    candidate_namespace,
                    &istio_root_namespace,
                )
            };
            can_apply_to(namespace)
                || (waypoint_destination_request_auth
                    && (visible_namespaces
                        .iter()
                        .any(|destination_namespace| can_apply_to(destination_namespace))
                        || capture_destination_namespaces
                            .iter()
                            .any(|destination_namespace| can_apply_to(destination_namespace))
                        || cross_namespace_destination_namespaces
                            .iter()
                            .any(|destination_namespace| can_apply_to(destination_namespace))))
        });
        mesh.telemetry_resources.retain(|resource| {
            Self::policy_scope_can_apply_to_namespace(
                &resource.namespace,
                &resource.scope,
                namespace,
                &istio_root_namespace,
            )
        });
        // The configured root namespace is an Istio lookup tier, not an
        // ordinary destination namespace. Preserve its rules — and rules in
        // namespaces that exported a visible ServiceEntry — through this
        // coarse CP prefilter; `MeshSlice::from_gateway_config` subsequently
        // applies export visibility, host scope, and the shared
        // client → service → root resolver (and ServiceWaypoint narrowing).
        // Dropping an exported external ServiceEntry owner's DestinationRule
        // here would let its ServiceEntry and route survive without its TLS
        // policy.
        let service_entry_namespaces: BTreeSet<&str> = mesh
            .service_entries
            .iter()
            .map(|entry| entry.namespace.as_str())
            .collect();
        mesh.destination_rules.retain(|rule| {
            visible_namespaces.contains(&rule.namespace)
                || cross_namespace_destination_namespaces.contains(&rule.namespace)
                || (!istio_root_namespace.trim().is_empty()
                    && rule.namespace.trim() == istio_root_namespace.trim())
                || (allow_cross_namespace_mesh_visibility
                    && service_entry_namespaces.contains(rule.namespace.as_str()))
        });
        mesh.proxy_configs.retain(|config| {
            Self::policy_scope_can_apply_to_namespace(
                &config.namespace,
                &config.scope,
                namespace,
                &istio_root_namespace,
            )
        });
        mesh.sidecars.retain(|sidecar| {
            sidecar.namespace == namespace || sidecar.namespace == istio_root_namespace
        });
        let requested_waypoint = request
            .waypoint_name
            .as_deref()
            .filter(|name| !name.trim().is_empty());
        mesh.waypoint_bindings.retain_mut(|binding| {
            if binding.namespace != namespace {
                return false;
            }
            if allow_cross_namespace_mesh_visibility && let Some(waypoint) = requested_waypoint {
                return binding.name == waypoint;
            }
            {
                binding
                    .services
                    .retain(|service| service.namespace == namespace);
                true
            }
        });
        if let Some(multi_cluster) = mesh.multi_cluster.as_mut() {
            multi_cluster
                .east_west_gateways
                .retain(|gateway| gateway.namespace == namespace);
        }
        if let Some(local_services) = mesh.local_inbound_services.as_mut() {
            local_services.retain(|service| service.namespace == namespace);
        }
        mesh.local_inbound_tcp_routes
            .retain(|route| route.namespace == namespace);
        mesh.extension_configs
            .retain(|extension| visible_namespaces.contains(&extension.namespace));
    }

    /// `pub` so external integration tests can assert the namespace
    /// projection directly; this is the primary tenant boundary for every
    /// full-snapshot publication path.
    pub fn filter_config_to_namespace_for_scope(
        config: &GatewayConfig,
        namespace: &str,
        scope: &CpScope,
    ) -> GatewayConfig {
        Self::filter_config_and_projection(config, namespace, scope).0
    }

    /// The shared body of every namespace-scoped snapshot projection.
    ///
    /// Classifies the trust authorities BEFORE the clear, so a database record
    /// sitting next to a file/overlay value is still visible as two authorities
    /// (issue #3727), then partitions, then applies the single resolved
    /// projection. Callers that need the exact side-channel encoding —
    /// including the ambiguity refusal, which cannot be expressed as an
    /// `Option` — use [`Self::filter_config_and_trust_for_scope`].
    fn filter_config_and_projection(
        config: &GatewayConfig,
        namespace: &str,
        scope: &CpScope,
    ) -> (
        GatewayConfig,
        crate::config::gateway_trust::NamespaceTrustProjection,
    ) {
        let projection = Self::resolve_namespace_trust_projection(config, namespace, scope);
        let mut filtered = Self::filter_config_to_namespace(config, namespace);
        if scope.requires_namespace_claim_by_default() {
            Self::clear_unpartitioned_trust_material(&mut filtered);
        }
        Self::apply_trust_projection(&mut filtered, &projection);
        (filtered, projection)
    }

    fn mesh_visible_namespaces(
        mesh: &MeshConfig,
        request: &MeshSliceRequest,
        allow_cross_namespace_mesh_visibility: bool,
    ) -> BTreeSet<String> {
        let mut namespaces = BTreeSet::new();
        namespaces.insert(request.namespace.clone());
        if !allow_cross_namespace_mesh_visibility {
            return namespaces;
        }
        Self::add_waypoint_visible_namespaces(mesh, request, &mut namespaces);
        if request.enforce_sidecar_egress || request.sidecar_egress_dry_run {
            Self::add_sidecar_visible_namespaces(mesh, request, &mut namespaces);
        }
        namespaces
    }

    fn add_waypoint_visible_namespaces(
        mesh: &MeshConfig,
        request: &MeshSliceRequest,
        namespaces: &mut BTreeSet<String>,
    ) {
        let Some(waypoint_name) = request
            .waypoint_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
        else {
            return;
        };
        if let Some(binding) = mesh
            .waypoint_bindings
            .iter()
            .find(|binding| binding.name == waypoint_name && binding.namespace == request.namespace)
        {
            namespaces.extend(
                binding
                    .services
                    .iter()
                    .map(|service| service.namespace.clone()),
            );
        }
    }

    fn add_sidecar_visible_namespaces(
        mesh: &MeshConfig,
        request: &MeshSliceRequest,
        namespaces: &mut BTreeSet<String>,
    ) {
        let all_resource_namespaces = Self::mesh_resource_namespaces(mesh);
        for sidecar in &mesh.sidecars {
            if !Self::sidecar_can_apply_to_request_namespace(
                sidecar,
                &request.namespace,
                &mesh.istio_root_namespace,
            ) {
                continue;
            }
            let sidecar_namespace = Self::sidecar_host_match_namespace(
                sidecar,
                &request.namespace,
                &mesh.istio_root_namespace,
            );
            for egress in &sidecar.egress {
                Self::add_namespaces_from_sidecar_egress(
                    egress,
                    sidecar_namespace,
                    namespaces,
                    &all_resource_namespaces,
                );
            }
        }
    }

    fn sidecar_can_apply_to_request_namespace(
        sidecar: &MeshSidecar,
        request_namespace: &str,
        root_namespace: &str,
    ) -> bool {
        let selector_can_apply = sidecar.workload_selector.as_ref().is_none_or(|selector| {
            Self::selector_can_apply_to_namespace(selector, request_namespace)
        });
        selector_can_apply
            && (sidecar.namespace == request_namespace
                || (!root_namespace.is_empty() && sidecar.namespace == root_namespace))
    }

    fn sidecar_host_match_namespace<'a>(
        sidecar: &'a MeshSidecar,
        request_namespace: &'a str,
        root_namespace: &str,
    ) -> &'a str {
        if !root_namespace.is_empty()
            && sidecar.namespace == root_namespace
            && sidecar.namespace != request_namespace
        {
            request_namespace
        } else {
            sidecar.namespace.as_str()
        }
    }

    fn add_namespaces_from_sidecar_egress(
        egress: &MeshSidecarEgress,
        sidecar_namespace: &str,
        namespaces: &mut BTreeSet<String>,
        all_resource_namespaces: &BTreeSet<String>,
    ) {
        for host in &egress.hosts {
            match MeshSidecarEgress::parse_host_pattern(host) {
                SidecarHostPattern::AllowAll | SidecarHostPattern::AnyNamespaceHost { .. } => {
                    namespaces.extend(all_resource_namespaces.iter().cloned());
                }
                SidecarHostPattern::SameNamespaceHost { .. }
                | SidecarHostPattern::SameNamespaceHostBare { .. } => {
                    namespaces.insert(sidecar_namespace.to_string());
                }
                SidecarHostPattern::NamespaceWildcard { namespace }
                | SidecarHostPattern::NamespaceHost { namespace, .. } => {
                    namespaces.insert(namespace.to_string());
                }
            }
        }
    }

    fn mesh_resource_namespaces(mesh: &MeshConfig) -> BTreeSet<String> {
        let mut namespaces = BTreeSet::new();
        namespaces.extend(mesh.workloads.iter().map(|w| w.namespace.clone()));
        namespaces.extend(mesh.services.iter().map(|s| s.namespace.clone()));
        namespaces.extend(mesh.destination_rules.iter().map(|d| d.namespace.clone()));
        namespaces.extend(mesh.extension_configs.iter().map(|e| e.namespace.clone()));
        namespaces.retain(|namespace| !namespace.trim().is_empty());
        namespaces
    }

    fn constrain_visible_namespaces_to_scope(
        namespaces: &mut BTreeSet<String>,
        scope: Option<&CpScope>,
    ) {
        namespaces.retain(|namespace| Self::namespace_allowed_by_scope(namespace, scope));
    }

    fn namespace_allowed_by_scope(namespace: &str, scope: Option<&CpScope>) -> bool {
        match scope {
            Some(CpScope::Set(scope_namespaces)) => scope_namespaces.contains(namespace),
            _ => true,
        }
    }

    /// Whether a VirtualService HTTP route may reach a Service in `namespace`
    /// across namespaces under this CP scope (issue #7499). Stricter than
    /// [`Self::namespace_allowed_by_scope`]: a `Single` CP is one tenant's
    /// authority and never routes a carried route into another namespace,
    /// whatever a binding lists; a `Set` CP only into namespaces it serves.
    fn cross_namespace_route_target_allowed_by_scope(
        namespace: &str,
        scope: Option<&CpScope>,
    ) -> bool {
        match scope {
            Some(CpScope::Single(scope_namespace)) => namespace == scope_namespace,
            Some(CpScope::Set(scope_namespaces)) => scope_namespaces.contains(namespace),
            Some(CpScope::All) | None => true,
        }
    }

    fn ambient_udp_source_namespace_allowed(namespace: &str, scope: Option<&CpScope>) -> bool {
        match scope {
            // `Single` historically permits cross-namespace destination
            // visibility for a ServiceWaypoint binding, so the general scope
            // helper above intentionally treats it as unrestricted. Ambient
            // UDP SOURCE evidence is different: the single-namespace CP is an
            // authorization boundary, and a no-claim token must never receive
            // pod identities/policies from namespaces other than its validated
            // subscription namespace.
            Some(CpScope::Single(scope_namespace)) => namespace == scope_namespace,
            Some(CpScope::Set(scope_namespaces)) => scope_namespaces.contains(namespace),
            Some(CpScope::All) | None => true,
        }
    }

    /// Namespace authorization for the NodeWaypoint capture destination
    /// inventory (issue #3287).
    ///
    /// Identical boundary to Ambient UDP source evidence, and deliberately so: a
    /// `Single`-scope CP is an authorization boundary for cross-namespace
    /// EVIDENCE even though the general helper treats `Single` as unrestricted
    /// for ordinary destination visibility. A no-claim token must never receive
    /// pod records or policy from namespaces other than its validated
    /// subscription namespace, whichever cross-namespace inventory asked.
    fn node_waypoint_capture_namespace_allowed(namespace: &str, scope: Option<&CpScope>) -> bool {
        Self::ambient_udp_source_namespace_allowed(namespace, scope)
    }

    /// PeerAuthentication candidates the CP may hand a NodeWaypoint for its
    /// capture destinations (issue #3287).
    ///
    /// Namespace-level applicability only — the CP does not evaluate selectors
    /// against a destination it is not serving. The exact per-workload narrowing
    /// (and Istio precedence / port overrides) happens in the slice builder and
    /// at capture time, so this hop stays the coarsest of the three while still
    /// carrying strictly less than the whole mesh's PeerAuthentication set.
    fn node_waypoint_capture_peer_authentications_for_destinations(
        peer_authentications: &[PeerAuthentication],
        destinations: &[Workload],
        root_namespace: &str,
    ) -> Vec<PeerAuthentication> {
        if destinations.is_empty() {
            return Vec::new();
        }
        let destination_namespaces: BTreeSet<&str> = destinations
            .iter()
            .map(|workload| workload.namespace.as_str())
            .collect();
        peer_authentications
            .iter()
            .filter(|policy| {
                destination_namespaces.iter().any(|namespace| {
                    Self::peer_auth_can_apply_to_namespace(policy, namespace, root_namespace)
                })
            })
            .cloned()
            .collect()
    }

    /// AuthorizationPolicy candidates the CP may hand a NodeWaypoint for its
    /// capture destinations.
    ///
    /// Namespace-level applicability with the owner-namespace bound of
    /// [`Self::policy_scope_can_apply_to_namespace`] (owner = destination
    /// namespace or the root namespace), mirroring the PeerAuthentication
    /// candidate hop above. The exact per-workload narrowing happens in the
    /// slice builder, before anything leaves the CP.
    fn node_waypoint_capture_mesh_policies_for_destinations(
        mesh_policies: &[MeshPolicy],
        destinations: &[Workload],
        root_namespace: &str,
    ) -> Vec<MeshPolicy> {
        if destinations.is_empty() {
            return Vec::new();
        }
        let destination_namespaces: BTreeSet<&str> = destinations
            .iter()
            .map(|workload| workload.namespace.as_str())
            .collect();
        mesh_policies
            .iter()
            .filter(|policy| {
                destination_namespaces.iter().any(|namespace| {
                    Self::policy_scope_can_apply_to_namespace(
                        &policy.namespace,
                        &policy.scope,
                        namespace,
                        root_namespace,
                    )
                })
            })
            .cloned()
            .collect()
    }

    fn node_waypoint_assertors_for_request(
        mesh: &MeshConfig,
        namespace: &str,
        allow_cross_namespace_mesh_visibility: bool,
        scope: Option<&CpScope>,
        bearer_namespaces: Option<&HashSet<String>>,
    ) -> Vec<NodeWaypointAssertor> {
        node_waypoint_assertors_from_workloads(mesh.workloads.iter().filter(|workload| {
            Self::node_waypoint_assertor_contributing_namespace_allowed(
                &workload.namespace,
                namespace,
                allow_cross_namespace_mesh_visibility,
                scope,
                bearer_namespaces,
            )
        }))
    }

    /// Every gate that admits a contributing workload into the NodeWaypoint
    /// assertor inventory: destination/cross-namespace visibility, CP scope,
    /// and the explicit bearer `ns` claim. All three must allow the namespace.
    fn node_waypoint_assertor_contributing_namespace_allowed(
        workload_namespace: &str,
        request_namespace: &str,
        allow_cross_namespace_mesh_visibility: bool,
        scope: Option<&CpScope>,
        bearer_namespaces: Option<&HashSet<String>>,
    ) -> bool {
        if !allow_cross_namespace_mesh_visibility && workload_namespace != request_namespace {
            return false;
        }
        Self::namespace_allowed_by_scope(workload_namespace, scope)
            && bearer_namespaces.is_none_or(|allowed| allowed.contains(workload_namespace))
    }

    /// Re-apply CP-scope and bearer bounds to a carried assertor inventory
    /// without consulting the (already destination-narrowed) workload view.
    fn retain_authorized_node_waypoint_assertors(
        assertors: Vec<NodeWaypointAssertor>,
        scope: Option<&CpScope>,
        bearer_namespaces: Option<&HashSet<String>>,
    ) -> Vec<NodeWaypointAssertor> {
        assertors
            .into_iter()
            .filter_map(|mut assertor| {
                assertor.asserts.retain(|identity| {
                    Self::node_waypoint_asserted_identity_allowed(
                        identity,
                        scope,
                        bearer_namespaces,
                    )
                });
                if assertor.asserts.is_empty() {
                    None
                } else {
                    Some(assertor)
                }
            })
            .collect()
    }

    fn node_waypoint_asserted_identity_allowed(
        identity: &crate::identity::SpiffeId,
        scope: Option<&CpScope>,
        bearer_namespaces: Option<&HashSet<String>>,
    ) -> bool {
        let Some(namespace) = identity.namespace() else {
            // A namespace-less identity cannot be proven against a Single or
            // Set CP scope, or against an explicit bearer `ns` claim. Keep it
            // only when neither a namespace-bounding scope nor a bearer bound
            // applies (All / no-scope, with no bearer).
            return bearer_namespaces.is_none()
                && !matches!(scope, Some(CpScope::Single(_) | CpScope::Set(_)));
        };
        Self::namespace_allowed_by_scope(namespace, scope)
            && bearer_namespaces.is_none_or(|allowed| allowed.contains(namespace))
    }

    fn policy_scope_can_apply_to_namespace(
        owner_namespace: &str,
        scope: &PolicyScope,
        namespace: &str,
        root_namespace: &str,
    ) -> bool {
        if !Self::resource_owner_can_apply_to_namespace(owner_namespace, namespace, root_namespace)
        {
            return false;
        }
        match scope {
            PolicyScope::MeshWide => true,
            PolicyScope::Namespace {
                namespace: policy_namespace,
            } => policy_namespace == namespace,
            PolicyScope::WorkloadSelector { selector } => {
                Self::selector_can_apply_to_namespace(selector, namespace)
            }
            // Coarse namespace visibility only — the DP re-checks the exact
            // attachment against its own waypoint/destination identity, so this
            // hop must never be the thing that decides applicability.
            //
            // Service/Gateway attachments are same-namespace by contract
            // (translation rejects anything else), so a policy is visible to a
            // namespace exactly when one of its attachments names it.
            // GatewayClass is cluster-scoped: `resource_owner_can_apply_to_namespace`
            // above has already required the owner to be the root namespace,
            // which is precisely the Istio rule for a class-wide policy.
            PolicyScope::TargetRefs { attachments } => attachments.iter().any(|attachment| {
                use crate::modes::mesh::config::PolicyTargetAttachment;
                match attachment {
                    PolicyTargetAttachment::Service {
                        namespace: target_ns,
                        ..
                    }
                    | PolicyTargetAttachment::Gateway {
                        namespace: target_ns,
                        ..
                    } => target_ns == namespace,
                    PolicyTargetAttachment::GatewayClass { .. } => true,
                }
            }),
        }
    }

    fn peer_auth_can_apply_to_namespace(
        policy: &PeerAuthentication,
        namespace: &str,
        root_namespace: &str,
    ) -> bool {
        Self::policy_scope_can_apply_to_namespace(
            &policy.namespace,
            &policy.scope,
            namespace,
            root_namespace,
        )
    }

    fn selector_can_apply_to_namespace(selector: &WorkloadSelector, namespace: &str) -> bool {
        selector
            .namespace
            .as_deref()
            .is_none_or(|selector_namespace| selector_namespace == namespace)
    }

    fn resource_owner_can_apply_to_namespace(
        owner_namespace: &str,
        namespace: &str,
        root_namespace: &str,
    ) -> bool {
        owner_namespace == namespace
            || (!root_namespace.is_empty() && owner_namespace == root_namespace)
    }

    fn clear_unpartitioned_trust_material(config: &mut GatewayConfig) {
        config.trust_bundles = None;
        if let Some(mesh) = config.mesh.as_mut() {
            mesh.trust_bundles = None;
        }
    }

    /// Broadcast a full config snapshot to all DPs in `namespace`.
    ///
    /// The CP polling loop calls this directly and partitions the work by
    /// namespace.
    pub fn broadcast_namespace_update(
        broadcasts: &NamespaceBroadcasts,
        namespace: &str,
        config: &GatewayConfig,
        registry: &DpNodeRegistry,
        scope: &CpScope,
    ) {
        let Some(channel) = broadcasts.try_channel_for(namespace) else {
            return;
        };
        let (filtered, trust_json) = match Self::filter_config_and_trust_for_scope(
            config, namespace, scope,
        ) {
            Ok(publication) => publication,
            Err(failure_class) => {
                error!(
                    namespace = %crate::startup::sanitize_startup_cause(
                        format!("{:?}", namespace),
                        &[]
                    ),
                    failure_class,
                    "Refusing namespace configuration publication because gateway trust is unusable"
                );
                return;
            }
        };
        if Self::broadcast_update_with_trust_json(
            &channel.updates,
            Some(&channel.wakes),
            filtered,
            trust_json,
            namespace,
        ) {
            registry.touch_namespace(namespace);
        }
    }

    /// Broadcast an incremental delta to all DPs in `namespace`. The caller
    /// must pre-filter `result` to entries belonging to that namespace; this
    /// helper does not filter to avoid re-walking large vectors.
    pub fn broadcast_namespace_delta(
        broadcasts: &NamespaceBroadcasts,
        namespace: &str,
        result: &crate::config::db_loader::IncrementalResult,
        version: &str,
        registry: &DpNodeRegistry,
        trust: GatewayTrustPublication<'_>,
        scope: &CpScope,
    ) {
        let Some(channel) = broadcasts.try_channel_for(namespace) else {
            return;
        };
        if let GatewayTrustPublication::Replace(bundle) = &trust
            && crate::config::gateway_trust::validate_trust_bundle_set(bundle).is_err()
        {
            error!(
                namespace = %crate::startup::sanitize_startup_cause(
                    format!("{:?}", namespace),
                    &[]
                ),
                failure_class = "gateway_trust_validation_failed",
                "Refusing namespace delta publication because gateway trust is unusable"
            );
            return;
        }
        // Defense in depth: a multi-namespace CP must never put an
        // unpartitioned trust value on a namespace-scoped stream. The caller
        // supplies a namespace-resolved publication, so a `Replace` that
        // survived to here should already be this namespace's own record; on a
        // claim-requiring scope we still refuse to forward one, and we refuse it
        // as `Unchanged` rather than `Clear` so an unrelated resource delta can
        // never revoke trust the subscriber legitimately holds (issue #3727).
        let trust = if scope.requires_namespace_claim_by_default()
            && matches!(trust, GatewayTrustPublication::Replace(_))
        {
            GatewayTrustPublication::Unchanged
        } else {
            trust
        };
        if Self::broadcast_scoped_delta_with_trust_bundles(
            &channel.updates,
            Some(&channel.wakes),
            result,
            version,
            trust,
            namespace,
        ) {
            registry.touch_namespace(namespace);
        }
    }

    /// Build a keepalive frame for a ConfigSync Subscribe stream.
    fn build_configsync_heartbeat(version: String) -> ConfigUpdate {
        ConfigUpdate {
            update_type: 0,
            config_json: String::new(),
            version,
            timestamp: crate::time_compat::UtcTimestamp::now().unix_timestamp(),
            ferrum_version: FERRUM_VERSION.to_string(),
            trust_bundles_json: String::new(),
            heartbeat: true,
            config_sync_build: config_sync_build_identity().to_string(),
            config_source_stale_ms: 0,
        }
    }

    /// Build the namespace-filtered FULL_SNAPSHOT a lagged ConfigSync
    /// Subscribe stream sends to recover, without re-leaking other
    /// namespaces' config.
    #[allow(clippy::result_large_err)]
    fn configsync_lag_recovery_snapshot(
        current: &GatewayConfig,
        namespace: &str,
        scope: &CpScope,
    ) -> Result<ConfigUpdate, Status> {
        let publication = Self::filter_config_and_trust_for_scope(current, namespace, scope);
        let (filtered, trust_bundles_json) = match publication {
            Ok(publication) => publication,
            Err(failure_class) => {
                error!(
                    namespace = %crate::startup::sanitize_startup_scalar(namespace.to_string()),
                    failure_class,
                    "Terminating ConfigSync recovery because gateway trust is unusable"
                );
                return Err(Status::internal(
                    "Failed to prepare ConfigSync recovery snapshot",
                ));
            }
        };
        match Self::config_json_for_dp(filtered) {
            Ok(config_json) => Ok(ConfigUpdate {
                update_type: 0, // FULL_SNAPSHOT
                config_json,
                version: current.loaded_at.to_rfc3339(),
                timestamp: crate::time_compat::UtcTimestamp::now().unix_timestamp(),
                ferrum_version: FERRUM_VERSION.to_string(),
                trust_bundles_json,
                heartbeat: false,
                config_sync_build: config_sync_build_identity().to_string(),
                config_source_stale_ms: 0,
            }),
            Err(e) => {
                error!(
                    "{}",
                    crate::startup::sanitize_startup_cause(
                        format!("Failed to serialize recovery snapshot: {}", e),
                        &[]
                    )
                );
                Err(Status::internal(
                    "Failed to serialize ConfigSync recovery snapshot",
                ))
            }
        }
    }

    /// Test support: broadcast an unpartitioned full config snapshot on one
    /// raw sender. Returns whether a bounded message was sent to at least one
    /// subscriber.
    ///
    /// Production never calls this. The CP publishes per namespace through
    /// [`Self::broadcast_namespace_update`], which filters config and trust to
    /// each namespace; do not use this helper outside tests.
    #[doc(hidden)]
    pub fn broadcast_update(tx: &broadcast::Sender<ConfigUpdate>, config: &GatewayConfig) -> bool {
        let trust_bundles_json = match Self::trust_bundles_json(config.trust_bundles.as_deref()) {
            Ok(json) => json,
            Err(e) => {
                error!(
                    "{}",
                    crate::startup::sanitize_startup_cause(
                        format!(
                            "Failed to serialize gateway trust bundles for broadcast; skipping \
                             update: {}",
                            e
                        ),
                        &[]
                    )
                );
                return false;
            }
        };
        Self::broadcast_update_with_trust_json(
            tx,
            None,
            config.clone(),
            trust_bundles_json,
            "unpartitioned",
        )
    }

    /// Broadcast a full config snapshot with an already-resolved trust side
    /// channel.
    ///
    /// The side channel is passed in rather than re-derived from
    /// `config.trust_bundles`, because the `Option` in that slot cannot express
    /// the ambiguous-authority refusal: an empty string means "say nothing, keep
    /// the trust you already applied", which is distinct from the `"null"` an
    /// absent slot would otherwise produce (issue #3727).
    fn broadcast_update_with_trust_json(
        tx: &broadcast::Sender<ConfigUpdate>,
        wakes: Option<&WakeChannel>,
        config: GatewayConfig,
        trust_bundles_json: String,
        namespace: &str,
    ) -> bool {
        let version = config.loaded_at.to_rfc3339();
        let config_json = match Self::config_json_for_dp(config) {
            Ok(json) => json,
            Err(e) => {
                error!(
                    "{}",
                    crate::startup::sanitize_startup_cause(
                        format!("Refusing to publish configuration to data planes: {}", e),
                        &[]
                    )
                );
                return false;
            }
        };
        let update = ConfigUpdate {
            update_type: 0, // FULL_SNAPSHOT
            config_json,
            version,
            timestamp: crate::time_compat::UtcTimestamp::now().unix_timestamp(),
            ferrum_version: FERRUM_VERSION.to_string(),
            trust_bundles_json,
            heartbeat: false,
            config_sync_build: config_sync_build_identity().to_string(),
            config_source_stale_ms: 0,
        };
        Self::send_bounded_update(tx, wakes, update, namespace)
    }

    /// Broadcast an incremental delta to all connected DPs.
    ///
    /// Sends only the resources that changed (added/modified/removed) instead
    /// of the full config. DPs apply the delta via `ProxyState::apply_incremental`.
    pub fn broadcast_delta(
        tx: &broadcast::Sender<ConfigUpdate>,
        result: &crate::config::db_loader::IncrementalResult,
        version: &str,
    ) {
        Self::broadcast_delta_with_trust_bundles_json(
            tx,
            None,
            result,
            version,
            String::new(),
            "unpartitioned",
        );
    }

    /// Broadcast an incremental delta with an explicit gateway trust
    /// publication.
    ///
    /// The three-way [`GatewayTrustPublication`] is the whole point: before
    /// issue #3727 this took an `Option`, and `None` encoded as JSON `null` —
    /// an explicit CLEAR — so every ordinary resource delta silently revoked
    /// whatever trust the subscriber had been given. `Unchanged` now encodes as
    /// an empty side channel, which the DP leaves alone, and only a real
    /// revocation produces `null`.
    pub fn broadcast_delta_with_trust_bundles(
        tx: &broadcast::Sender<ConfigUpdate>,
        result: &crate::config::db_loader::IncrementalResult,
        version: &str,
        trust: GatewayTrustPublication<'_>,
    ) -> bool {
        Self::broadcast_scoped_delta_with_trust_bundles(
            tx,
            None,
            result,
            version,
            trust,
            "unpartitioned",
        )
    }

    fn broadcast_scoped_delta_with_trust_bundles(
        tx: &broadcast::Sender<ConfigUpdate>,
        wakes: Option<&WakeChannel>,
        result: &crate::config::db_loader::IncrementalResult,
        version: &str,
        trust: GatewayTrustPublication<'_>,
        namespace: &str,
    ) -> bool {
        let trust_bundles_json = match Self::trust_publication_json(&trust) {
            Ok(json) => json,
            Err(e) => {
                error!(
                    "{}",
                    crate::startup::sanitize_startup_cause(
                        format!(
                            "Failed to serialize gateway trust bundles for delta broadcast; \
                             skipping update: {}",
                            e
                        ),
                        &[]
                    )
                );
                return false;
            }
        };
        Self::broadcast_delta_with_trust_bundles_json(
            tx,
            wakes,
            result,
            version,
            trust_bundles_json,
            namespace,
        )
    }

    fn broadcast_delta_with_trust_bundles_json(
        tx: &broadcast::Sender<ConfigUpdate>,
        wakes: Option<&WakeChannel>,
        result: &crate::config::db_loader::IncrementalResult,
        version: &str,
        trust_bundles_json: String,
        namespace: &str,
    ) -> bool {
        let config_json = match serde_json::to_string(result) {
            Ok(json) => json,
            Err(e) => {
                error!(
                    "{}",
                    crate::startup::sanitize_startup_cause(
                        format!("Failed to serialize delta for broadcast: {}", e),
                        &[]
                    )
                );
                return false;
            }
        };
        let update = ConfigUpdate {
            update_type: 1, // DELTA
            config_json,
            version: version.to_string(),
            timestamp: crate::time_compat::UtcTimestamp::now().unix_timestamp(),
            ferrum_version: FERRUM_VERSION.to_string(),
            trust_bundles_json,
            heartbeat: false,
            config_sync_build: config_sync_build_identity().to_string(),
            config_source_stale_ms: 0,
        };
        Self::send_bounded_update(tx, wakes, update, namespace)
    }

    /// Check the complete protobuf body, including trust and metadata. The
    /// five-byte gRPC framing header is not part of tonic's message-size limit.
    #[allow(clippy::result_large_err)]
    fn check_message_size(message: &impl Message, namespace: &str) -> Result<(), Status> {
        let encoded_bytes = message.encoded_len();
        if encoded_bytes > MESH_CONFIG_GRPC_MAX_DECODING_MESSAGE_SIZE {
            warn!(
                namespace,
                encoded_bytes,
                max_bytes = MESH_CONFIG_GRPC_MAX_DECODING_MESSAGE_SIZE,
                "Refusing oversized ConfigSync message"
            );
            return Err(Status::resource_exhausted(CONFIGSYNC_MESSAGE_TOO_LARGE));
        }
        Ok(())
    }

    fn send_bounded_update(
        tx: &broadcast::Sender<ConfigUpdate>,
        wakes: Option<&WakeChannel>,
        update: ConfigUpdate,
        namespace: &str,
    ) -> bool {
        let within_limit = Self::check_message_size(&update, namespace).is_ok();
        // Existing subscribers must observe an oversized publication. Their
        // outgoing stream guard converts it to RESOURCE_EXHAUSTED and closes
        // the stream instead of letting heartbeats mask stale configuration.
        // Still report the publication as rejected so registry freshness is
        // not advanced.
        let delivered = tx.send(update).is_ok();
        // ADS streams are subscribers of this publication too: wake them for
        // every update sent, and count them as having received it. Look the
        // channel up only now, so a subscription made while this update was
        // being serialized is woken as well.
        let woken = wakes.is_some_and(WakeChannel::wake);
        within_limit && (delivered || woken)
    }

    /// Encode a [`GatewayTrustPublication`] for the side channel.
    ///
    /// `Unchanged` short-circuits to an empty string before any validation:
    /// there is nothing to validate and nothing to say. `Replace` runs the same
    /// bounded deep validation as a snapshot. Invalid material fails the whole
    /// publication and never becomes an explicit clear.
    fn trust_publication_json(trust: &GatewayTrustPublication<'_>) -> Result<String, &'static str> {
        match trust {
            GatewayTrustPublication::Unchanged => Ok(String::new()),
            GatewayTrustPublication::Clear => Ok("null".to_string()),
            GatewayTrustPublication::Replace(bundle) => Self::trust_bundles_json(Some(*bundle)),
        }
    }

    fn trust_bundles_json(
        trust_bundles: Option<&crate::modes::mesh::config::TrustBundleSet>,
    ) -> Result<String, &'static str> {
        match trust_bundles {
            Some(trust_bundles) => {
                crate::config::gateway_trust::validate_trust_bundle_set(trust_bundles)
                    .map_err(|_| "gateway_trust_validation_failed")?;
                serde_json::to_string(trust_bundles)
                    .map_err(|_| "gateway_trust_serialization_failed")
            }
            None => Ok("null".to_string()),
        }
    }

    /// Serialize a namespace-filtered snapshot for distribution to a DP.
    ///
    /// This is the single funnel every full-snapshot publication path uses
    /// (initial `Subscribe` snapshot, broadcast update, recovery snapshot,
    /// `GetFullConfig`), which is why the FIPS gateway-document gate lives
    /// here: a document a FIPS data plane could not start with must not be
    /// distributed to one either. The gate is inert when FIPS mode is off, so
    /// ordinary CP behaviour is unchanged.
    ///
    /// Incremental deltas are deliberately not gated here — they carry
    /// individual resources rather than a `GatewayConfig` — but the DP applies
    /// every delta through `ProxyState::update_config`, which runs the same
    /// policy and keeps the last known-good config on rejection.
    ///
    /// Takes the snapshot by value: every publication path already owns a
    /// filtered copy, so clearing the trust slots in place avoids a second
    /// deep clone of the whole configuration (issue #7208).
    /// For ordinary (non-mesh) ConfigSync snapshots, remove any producer GAMMA
    /// root proxy that coexists on `/` with a VirtualService root proxy in the
    /// same namespace (plus its exclusively owned plugins, upstreams, and mesh
    /// binding reference). Ordinary ConfigSync DPs do not run mesh slice
    /// precedence or know custom cluster domains, so shipping both root proxies
    /// would cause the DP to reject the namespace snapshot; MeshSubscribe and
    /// xDS read the unstripped CP snapshot directly and preserve both routes.
    /// Return whether ordinary ConfigSync projection would strip any coexisting
    /// producer GAMMA proxy from `namespace` in `config`.
    pub(crate) fn config_sync_projection_changes_namespace(
        config: &GatewayConfig,
        namespace: &str,
    ) -> bool {
        if config.mesh.is_none()
            || !config.proxies.iter().any(|p| {
                p.namespace == namespace
                    && crate::modes::mesh::config::is_gamma_http_route_proxy_id(&p.id)
            })
        {
            return false;
        }
        let mut filtered = Self::filter_config_to_namespace(config, namespace);
        Self::strip_coexisting_producer_gamma_for_config_sync(&mut filtered)
    }

    fn strip_coexisting_producer_gamma_for_config_sync(snapshot: &mut GatewayConfig) -> bool {
        let Some(mesh) = snapshot.mesh.as_deref() else {
            return false;
        };
        let mut producer_gamma_ids: HashSet<(String, String)> = HashSet::new();
        for binding in &mesh.virtual_service_http_routes {
            if let Some((svc_ns, _)) =
                crate::modes::mesh::config::gamma_binding_service_key(&binding.name)
                && svc_ns == binding.namespace
                && binding.export_to.iter().any(|t| t == "*")
            {
                for id in &binding.proxy_ids {
                    if crate::modes::mesh::config::is_gamma_http_route_proxy_id(id) {
                        producer_gamma_ids.insert((binding.namespace.clone(), id.clone()));
                    }
                }
            }
        }
        if producer_gamma_ids.is_empty() {
            return false;
        }
        let canonical_host = |host: &str| host.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut vs_root_hosts_by_ns: HashMap<&str, HashSet<String>> = HashMap::new();
        for proxy in &snapshot.proxies {
            if crate::modes::mesh::config::is_virtual_service_http_route_proxy_id(&proxy.id)
                && !crate::modes::mesh::config::is_gamma_http_route_proxy_id(&proxy.id)
                && proxy.listen_path.as_deref() == Some("/")
                && proxy.listen_port.is_none()
            {
                let entry = vs_root_hosts_by_ns
                    .entry(proxy.namespace.as_str())
                    .or_default();
                for host in &proxy.hosts {
                    entry.insert(canonical_host(host));
                }
            }
        }
        if vs_root_hosts_by_ns.is_empty() {
            return false;
        }
        let mut removed_gamma: HashSet<(String, String)> = HashSet::new();
        for proxy in &snapshot.proxies {
            if proxy.listen_path.as_deref() == Some("/")
                && proxy.listen_port.is_none()
                && producer_gamma_ids.contains(&(proxy.namespace.clone(), proxy.id.clone()))
                && vs_root_hosts_by_ns
                    .get(proxy.namespace.as_str())
                    .is_some_and(|vs_hosts| {
                        proxy
                            .hosts
                            .iter()
                            .any(|h| vs_hosts.contains(&canonical_host(h)))
                    })
            {
                removed_gamma.insert((proxy.namespace.clone(), proxy.id.clone()));
            }
        }
        if removed_gamma.is_empty() {
            return false;
        }
        let mut candidate_upstreams: HashSet<(String, String)> = HashSet::new();
        for proxy in &snapshot.proxies {
            if removed_gamma.contains(&(proxy.namespace.clone(), proxy.id.clone()))
                && let Some(uid) = proxy.upstream_id.as_ref()
            {
                candidate_upstreams.insert((proxy.namespace.clone(), uid.clone()));
            }
        }
        for plugin in &snapshot.plugin_configs {
            if plugin.plugin_name == "mesh_route_dispatch"
                && let Some(pid) = plugin.proxy_id.as_deref()
                && removed_gamma.contains(&(plugin.namespace.clone(), pid.to_string()))
            {
                for uid in
                    crate::modes::mesh::slice::mesh_route_dispatch_rule_upstream_ids(&plugin.config)
                {
                    candidate_upstreams.insert((plugin.namespace.clone(), uid.to_string()));
                }
            }
        }
        snapshot
            .proxies
            .retain(|p| !removed_gamma.contains(&(p.namespace.clone(), p.id.clone())));
        snapshot.plugin_configs.retain(|plugin| {
            plugin.proxy_id.as_deref().is_none_or(|pid| {
                !removed_gamma.contains(&(plugin.namespace.clone(), pid.to_string()))
            })
        });
        if !candidate_upstreams.is_empty() {
            let mut still_referenced: HashSet<(String, String)> = snapshot
                .proxies
                .iter()
                .filter_map(|p| {
                    p.upstream_id
                        .as_ref()
                        .map(|uid| (p.namespace.clone(), uid.clone()))
                })
                .collect();
            for plugin in &snapshot.plugin_configs {
                if plugin.plugin_name == "mesh_route_dispatch" {
                    for uid in crate::modes::mesh::slice::mesh_route_dispatch_rule_upstream_ids(
                        &plugin.config,
                    ) {
                        still_referenced.insert((plugin.namespace.clone(), uid.to_string()));
                    }
                }
            }
            snapshot.upstreams.retain(|u| {
                let key = (u.namespace.clone(), u.id.clone());
                !candidate_upstreams.contains(&key) || still_referenced.contains(&key)
            });
        }
        if let Some(mesh) = snapshot.mesh.as_deref_mut() {
            for binding in &mut mesh.virtual_service_http_routes {
                binding
                    .proxy_ids
                    .retain(|id| !removed_gamma.contains(&(binding.namespace.clone(), id.clone())));
            }
            mesh.virtual_service_http_routes
                .retain(|binding| !binding.proxy_ids.is_empty());
        }
        true
    }

    fn config_json_for_dp(mut snapshot: GatewayConfig) -> Result<String, String> {
        Self::strip_coexisting_producer_gamma_for_config_sync(&mut snapshot);
        crate::fips::policy::check_gateway_config(&snapshot)
            .map_err(|error| format!("FIPS policy rejected the configuration: {error}"))?;
        // Trust material travels exclusively through
        // `ConfigUpdate.trust_bundles_json`. BOTH trust slots are cleared here:
        // the unpartitioned `trust_bundles` set and the authoritative
        // per-namespace `gateway_trust_bundles` resource vector, whose records
        // carry raw authority material plus server-assigned metadata
        // (revision, actor, timestamps). Keeping them out of the regular
        // GatewayConfig JSON makes the wire boundary fail closed at the single
        // publication funnel rather than depending on `gateway_trust_bundles`
        // keeping its `#[serde(skip)]` attribute.
        snapshot.trust_bundles = None;
        snapshot.gateway_trust_bundles.clear();
        serde_json::to_string(&snapshot).map_err(|error| error.to_string())
    }
}

/// Builder for [`CpGrpcServer`]. Construction-order independent — call the
/// setters in any order, then `.build()`.
pub struct CpGrpcServerBuilder {
    config: Arc<ArcSwap<GatewayConfig>>,
    admission: CpGrpcAdmissionController,
    verifier: Arc<CpDpVerifierStore>,
    max_stream_lifetime: Duration,
    channel_capacity: usize,
    registry: Option<Arc<DpNodeRegistry>>,
    expected_issuer: String,
    scope: CpScope,
    require_ns_claim: bool,
    real_ip_header: Option<String>,
    publication_gate: CpPublicationGate,
    config_source_freshness: Option<Arc<CpConfigSourceFreshness>>,
}

impl CpGrpcServerBuilder {
    /// Share the CP's configuration-source freshness so every ConfigSync frame
    /// reports whether this CP can still reach its database (issue #7639).
    pub fn config_source_freshness(mut self, freshness: Arc<CpConfigSourceFreshness>) -> Self {
        self.config_source_freshness = Some(freshness);
        self
    }

    pub fn admission(mut self, admission: CpGrpcAdmissionController) -> Self {
        self.admission = admission;
        self
    }

    pub fn channel_capacity(mut self, capacity: usize) -> Self {
        self.channel_capacity = capacity;
        self
    }

    pub fn registry(mut self, registry: Arc<DpNodeRegistry>) -> Self {
        self.registry = Some(registry);
        self
    }

    pub fn expected_issuer(mut self, issuer: String) -> Self {
        self.expected_issuer = issuer;
        self
    }

    pub fn verifier_store(mut self, verifier: Arc<CpDpVerifierStore>) -> Self {
        self.verifier = verifier;
        self
    }

    pub fn max_stream_lifetime(mut self, lifetime: Duration) -> Self {
        self.max_stream_lifetime = lifetime;
        self
    }

    pub fn scope(mut self, scope: CpScope) -> Self {
        self.scope = scope;
        self
    }

    pub fn require_ns_claim(mut self, require: bool) -> Self {
        self.require_ns_claim = require;
        self
    }

    pub fn real_ip_header(mut self, real_ip_header: Option<String>) -> Self {
        self.real_ip_header = real_ip_header;
        self
    }

    /// Share the gate the CP config publishers hold across commit +
    /// broadcast. Without it the server uses a private gate, which orders
    /// nothing against callers that publish without it (issue #6163).
    pub fn publication_gate(mut self, publication_gate: CpPublicationGate) -> Self {
        self.publication_gate = publication_gate;
        self
    }

    /// Finish construction. Per-namespace senders are reached through
    /// [`CpGrpcServer::broadcasts`].
    pub fn build(self) -> CpGrpcServer {
        let registry = self
            .registry
            .unwrap_or_else(|| Arc::new(DpNodeRegistry::new()));
        let broadcasts = Arc::new(NamespaceBroadcasts::new(self.channel_capacity));

        // Pre-create the broadcast channel for every explicit namespace so the
        // polling loop never silently drops the very first delta —
        // `try_sender_for` skips broadcasting when no channel exists, which
        // would race the polling loop's first tick against the first
        // subscriber. A cluster-wide `All` scope has no explicit namespaces;
        // its channels are created as subscribers arrive.
        match &self.scope {
            CpScope::Single(ns) => {
                let _ = broadcasts.sender_for(ns);
            }
            CpScope::Set(set) => {
                for ns in set {
                    let _ = broadcasts.sender_for(ns);
                }
            }
            CpScope::All => {}
        }

        CpGrpcServer {
            config: self.config,
            admission: self.admission,
            verifier: self.verifier,
            max_stream_lifetime: self.max_stream_lifetime,
            expected_issuer: self.expected_issuer,
            broadcasts,
            registry,
            scope: self.scope,
            require_ns_claim: self.require_ns_claim,
            real_ip_header: self.real_ip_header,
            publication_gate: self.publication_gate,
            config_source_freshness: self.config_source_freshness,
        }
    }
}

#[tonic::async_trait]
impl ConfigSync for CpGrpcServer {
    type SubscribeStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<ConfigUpdate, Status>> + Send>>;

    async fn subscribe(
        &self,
        request: Request<SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let identity = match self.verify_jwt_metadata(request.metadata(), request.extensions()) {
            Ok(identity) => identity,
            Err(status) => {
                let req = request.get_ref();
                Self::audit_tenant_subscription(
                    "ConfigSync.Subscribe",
                    &req.node_id,
                    &req.namespace,
                    "failure",
                    tenant_authentication_rejection_reason(&status),
                );
                return Err(status);
            }
        };
        let allowed = &identity.allowed_namespaces;

        let inner = request.into_inner();
        // Match MeshSubscribe: only the authenticated subject may claim this
        // registry key. Reject before allocating any subscription state.
        if inner.node_id.trim() != identity.subject {
            Self::audit_tenant_subscription(
                "ConfigSync.Subscribe",
                &identity.subject,
                &inner.namespace,
                "failure",
                tenant_rejection_reason::NODE_ID_MISMATCH,
            );
            return Err(Status::permission_denied(
                "Subscribe node_id must match the authenticated JWT subject",
            ));
        }
        let node_id = inner.node_id;
        let dp_version = inner.ferrum_version;
        let dp_namespace = inner.namespace;
        // Recorded, never enforced: an absent or unrecognised report is kept
        // as unknown so the CP cannot attest a policy it was not told.
        let backend_egress_policy =
            ReportedEgressPolicy::from_report(inner.backend_egress_policy.as_ref());

        // CP and DP must run the same build: refuse any other build before
        // streaming config.
        Self::check_config_sync_build(
            "ConfigSync.Subscribe",
            &node_id,
            &dp_namespace,
            &inner.config_sync_build,
        )?;
        if let Err(status) =
            self.check_real_ip_header_compatibility(inner.real_ip_header.as_deref())
        {
            Self::audit_tenant_subscription(
                "ConfigSync.Subscribe",
                &node_id,
                &dp_namespace,
                "failure",
                tenant_rejection_reason::REAL_IP_HEADER_MISMATCH,
            );
            return Err(status);
        }
        // Reject DPs whose namespace fails the JWT `ns` claim or CP scope
        // check. The returned sender is the per-namespace broadcast channel
        // — DPs in different namespaces are guaranteed to receive only their
        // own slice.
        let namespace_tx = match self.authorise_namespace(allowed, &dp_namespace) {
            Ok(tx) => tx,
            Err(status) => {
                Self::audit_tenant_subscription(
                    "ConfigSync.Subscribe",
                    &node_id,
                    &dp_namespace,
                    "failure",
                    tenant_rejection_reason::NAMESPACE_NOT_AUTHORIZED,
                );
                return Err(status);
            }
        };
        // The native request already carries its node id, so all five layers
        // are acquired before broadcast subscription, snapshot filtering /
        // serialization, registry insertion, or response-stream allocation.
        let admission_permit =
            match self
                .admission
                .reserve_native_stream(&dp_namespace, &identity.subject, &node_id)
            {
                Ok(permit) => permit,
                Err(rejection) => {
                    record_native_rejection(CpGrpcStreamSurface::ConfigSync, rejection);
                    let status = rejection.into_native_status();
                    Self::audit_tenant_subscription(
                        "ConfigSync.Subscribe",
                        "",
                        &dp_namespace,
                        "failure",
                        rejection.metric_reason(),
                    );
                    return Err(status);
                }
            };
        // Register the receiver before loading the initial snapshot so a
        // concurrent CP broadcast is either captured by this stream or already
        // reflected in the loaded snapshot.
        let rx = namespace_tx.subscribe();
        // The queued count and the snapshot are read together under the
        // publication gate, so the queued positions are exactly the
        // publications the snapshot contains (issue #6163).
        let (queued, config) =
            capture_configsync_snapshot_coverage(&self.publication_gate, &rx, &self.config, || {});
        let snapshot_cursor = SubscriberSnapshotCursor::new(queued);

        // Send initial full config — filtered to the DP's namespace so the
        // initial snapshot matches the per-namespace broadcast stream.
        let (filtered, trust_bundles_json) =
            Self::filter_config_and_trust_for_scope(config.as_ref(), &dp_namespace, &self.scope)
                .map_err(|failure_class| {
                    error!(
                        namespace = %crate::startup::sanitize_startup_cause(
                            format!("{:?}", dp_namespace),
                            &[]
                        ),
                        failure_class,
                        "Refusing initial ConfigSync snapshot because gateway trust is unusable"
                    );
                    Status::internal("Failed to prepare configuration snapshot")
                })?;
        let config_json = Self::config_json_for_dp(filtered).map_err(|e| {
            error!(
                "{}",
                crate::startup::sanitize_startup_cause(
                    format!("Refusing to publish configuration in subscribe: {}", e),
                    &[]
                )
            );
            Status::internal("Failed to serialize configuration")
        })?;
        let initial = ConfigUpdate {
            update_type: 0, // FULL_SNAPSHOT
            config_json,
            version: config.loaded_at.to_rfc3339(),
            timestamp: crate::time_compat::UtcTimestamp::now().unix_timestamp(),
            ferrum_version: FERRUM_VERSION.to_string(),
            trust_bundles_json,
            heartbeat: false,
            config_sync_build: config_sync_build_identity().to_string(),
            config_source_stale_ms: 0,
        };

        Self::check_message_size(&initial, &dp_namespace)?;

        // Only a subscriber for which the complete initial config+trust
        // generation was prepared is registered or audited as successful.
        // Invalid trust therefore leaves no ghost registry entry behind.
        Self::audit_tenant_subscription(
            "ConfigSync.Subscribe",
            &node_id,
            &dp_namespace,
            "success",
            "",
        );
        info!(
            "{}",
            crate::startup::sanitize_startup_cause(
                format!(
                    "DP node {:?} (v{:?}) subscribed for config updates (namespace={:?}, \
                     scope={:?})",
                    node_id,
                    dp_version,
                    dp_namespace,
                    self.scope.describe()
                ),
                &[]
            )
        );
        let now = UtcTimestamp::now();
        // One entry per admitted stream, keyed by namespace, principal, node
        // id and a fresh stream sequence number (#6020).
        let stream_key = self.registry.register_stream(
            &identity.subject,
            DpNodeInfo {
                node_id,
                version: dp_version,
                namespace: dp_namespace.clone(),
                connected_at: now,
                last_update_at: now,
                backend_egress_policy,
            },
        );

        // A lagged receiver resumes at the oldest retained broadcast, so
        // updates already folded into a snapshot this stream sent may follow
        // it. Drop only publications proven covered by broadcast position,
        // never by timestamp, instead of letting the DP fence end the stream
        // (issue #6163).
        let broadcast_state = ConfigSyncBroadcastState {
            rx,
            snapshot_cursor,
            publication_gate: self.publication_gate.clone(),
            config: self.config.clone(),
            namespace: dp_namespace.clone(),
            scope: self.scope.clone(),
        };
        // Boxed: the unfold future is `!Unpin` and `TrackedStream` requires
        // `Unpin`; one allocation per subscription, not per frame.
        let stream = Box::pin(stream::unfold(broadcast_state, |mut state| async move {
            loop {
                match state.rx.recv().await {
                    Ok(update) => {
                        // Count the position even for heartbeats.
                        if state.snapshot_cursor.admit_next() || update.heartbeat {
                            return Some((Ok(update), state));
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        state.snapshot_cursor.record_lag(n);
                        warn!(
                            "DP config stream lagged behind by {} updates — sending full snapshot to recover",
                            n
                        );
                        // Captured together under the publication gate: the
                        // retained positions queued now are exactly the
                        // publications the recovery snapshot contains.
                        let (queued, current) = capture_configsync_snapshot_coverage(
                            &state.publication_gate,
                            &state.rx,
                            &state.config,
                            || {},
                        );
                        let recovery = Self::configsync_lag_recovery_snapshot(
                            current.as_ref(),
                            &state.namespace,
                            &state.scope,
                        );
                        if recovery.is_ok() {
                            state.snapshot_cursor.record_snapshot(queued);
                        }
                        return Some((recovery, state));
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        }));

        // Prepend initial config, interleave application heartbeats for
        // silent-partition detection, then wrap in TrackedStream so the DP is
        // automatically de-registered when the gRPC stream is dropped.
        let initial_stream = tokio_stream::once(Ok(initial));
        let heartbeat_config = self.config.clone();
        let heartbeat_stream = IntervalStream::new(interval_at(
            Instant::now() + CONFIGSYNC_SUBSCRIBE_HEARTBEAT_INTERVAL,
            CONFIGSYNC_SUBSCRIBE_HEARTBEAT_INTERVAL,
        ))
        .map(move |_| {
            let version = heartbeat_config.load_full().loaded_at.to_rfc3339();
            Ok(Self::build_configsync_heartbeat(version))
        });
        // Guard every outgoing frame, including lag recovery and callers that
        // hold a raw broadcast sender. Initial admission was checked above so
        // an oversized snapshot never becomes a successful registry entry.
        #[allow(clippy::result_large_err)]
        // Stamp the CP's configuration-source freshness as each frame leaves,
        // so a broadcast or heartbeat queued before an outage still reports
        // the source state at send time (issue #7639).
        let source_freshness = self.config_source_freshness.clone();
        let combined = initial_stream
            .chain(stream::select(stream, heartbeat_stream))
            .map(move |result| {
                result.and_then(|mut update| {
                    update.config_source_stale_ms = source_freshness
                        .as_ref()
                        .map_or(0, |freshness| freshness.stale_ms_for(&dp_namespace));
                    Self::check_message_size(&update, &dp_namespace)?;
                    Ok(update)
                })
            });
        let tracked = TrackedStream {
            inner: Box::pin(combined),
            _admission_permit: admission_permit,
            registry: self.registry.clone(),
            stream_key,
        };
        let authorized = AuthorizedResponseStream::new(
            tracked,
            &identity,
            self.verifier.clone(),
            self.max_stream_lifetime,
            StreamAuthSurface::ConfigSync,
        );

        Ok(Response::new(Box::pin(authorized)))
    }

    async fn get_full_config(
        &self,
        request: Request<FullConfigRequest>,
    ) -> Result<Response<FullConfigResponse>, Status> {
        let rejected_request = request.get_ref();
        let identity = match self.verify_jwt_metadata(request.metadata(), request.extensions()) {
            Ok(identity) => identity,
            Err(status) => {
                Self::audit_tenant_subscription(
                    "ConfigSync.GetFullConfig",
                    &rejected_request.node_id,
                    &rejected_request.namespace,
                    "failure",
                    tenant_authentication_rejection_reason(&status),
                );
                return Err(status);
            }
        };
        let allowed = identity.allowed_namespaces;

        let req = request.get_ref();
        let dp_version = &req.ferrum_version;
        if req.node_id.trim() != identity.subject {
            Self::audit_tenant_subscription(
                "ConfigSync.GetFullConfig",
                &req.node_id,
                &req.namespace,
                "failure",
                tenant_rejection_reason::NODE_ID_MISMATCH,
            );
            return Err(Status::permission_denied(
                "GetFullConfig node_id must match the authenticated JWT subject",
            ));
        }
        Self::check_config_sync_build(
            "ConfigSync.GetFullConfig",
            &req.node_id,
            &req.namespace,
            &req.config_sync_build,
        )?;
        if let Err(status) = self.check_real_ip_header_compatibility(req.real_ip_header.as_deref())
        {
            Self::audit_tenant_subscription(
                "ConfigSync.GetFullConfig",
                &req.node_id,
                &req.namespace,
                "failure",
                tenant_rejection_reason::REAL_IP_HEADER_MISMATCH,
            );
            return Err(status);
        }
        // Same cross-namespace guard as `Subscribe` — without it
        // `GetFullConfig` would leak the wrong namespace's snapshot.
        if let Err(status) = self.authorise_namespace(&allowed, &req.namespace) {
            Self::audit_tenant_subscription(
                "ConfigSync.GetFullConfig",
                &req.node_id,
                &req.namespace,
                "failure",
                tenant_rejection_reason::NAMESPACE_NOT_AUTHORIZED,
            );
            return Err(status);
        }
        if let Err(rejection) = self
            .admission
            .reserve_full_config_rate(&req.namespace, &identity.subject)
        {
            record_native_rejection(CpGrpcStreamSurface::ConfigSync, rejection);
            let status = rejection.into_native_status();
            Self::audit_tenant_subscription(
                "ConfigSync.GetFullConfig",
                &req.node_id,
                &req.namespace,
                "failure",
                rejection.metric_reason(),
            );
            return Err(status);
        }
        let admission_permit = match self.admission.reserve_native_stream(
            &req.namespace,
            &identity.subject,
            &req.node_id,
        ) {
            Ok(permit) => permit,
            Err(rejection) => {
                record_native_rejection(CpGrpcStreamSurface::ConfigSync, rejection);
                let status = rejection.into_native_status();
                Self::audit_tenant_subscription(
                    "ConfigSync.GetFullConfig",
                    &req.node_id,
                    &req.namespace,
                    "failure",
                    rejection.metric_reason(),
                );
                return Err(status);
            }
        };
        let config = self.config.load_full();
        let (filtered, trust_bundles_json) =
            Self::filter_config_and_trust_for_scope(config.as_ref(), &req.namespace, &self.scope)
                .map_err(|failure_class| {
                error!(
                    namespace = %crate::startup::sanitize_startup_cause(
                        format!("{:?}", req.namespace),
                        &[]
                    ),
                    failure_class,
                    "Refusing GetFullConfig snapshot because gateway trust is unusable"
                );
                Status::internal("Failed to prepare configuration snapshot")
            })?;
        let config_json = Self::config_json_for_dp(filtered).map_err(|e| {
            error!(
                "{}",
                crate::startup::sanitize_startup_cause(
                    format!(
                        "Refusing to publish configuration in get_full_config: {}",
                        e
                    ),
                    &[]
                )
            );
            Status::internal("Failed to serialize configuration")
        })?;
        let response = FullConfigResponse {
            config_json,
            version: config.loaded_at.to_rfc3339(),
            ferrum_version: FERRUM_VERSION.to_string(),
            trust_bundles_json,
            config_sync_build: config_sync_build_identity().to_string(),
        };
        Self::check_message_size(&response, &req.namespace)?;
        Self::audit_tenant_subscription(
            "ConfigSync.GetFullConfig",
            &req.node_id,
            &req.namespace,
            "success",
            "",
        );
        info!(
            "{}",
            crate::startup::sanitize_startup_cause(
                format!(
                    "DP {:?} (v{:?}) requested full config (namespace={:?})",
                    req.node_id, dp_version, req.namespace
                ),
                &[]
            )
        );

        let mut tonic_response = Response::new(response);
        tonic_response
            .extensions_mut()
            .insert(FullConfigPermitHandle::new(admission_permit));
        Ok(tonic_response)
    }
}

// Version compatibility is tested inline because `check_version_compatibility` is private.
#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use std::collections::HashMap;

    fn test_root_ca_der_base64(common_name: &str) -> String {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("test CA key generates");
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("test CA params build");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        let cert = params.self_signed(&key).expect("test CA self-signs");
        base64::engine::general_purpose::STANDARD.encode(cert.der())
    }

    fn test_trust_bundles() -> crate::modes::mesh::config::TrustBundleSet {
        crate::modes::mesh::config::TrustBundleSet {
            local: crate::modes::mesh::config::TrustBundle {
                trust_domain: crate::identity::TrustDomain::new("cluster.local")
                    .expect("test trust domain should be valid"),
                x509_authorities: vec![test_root_ca_der_base64("cp-side-channel-root")],
                jwt_authorities: Vec::new(),
                refresh_hint_seconds: None,
            },
            federated: Vec::new(),
        }
    }

    fn invalid_test_trust_bundles() -> crate::modes::mesh::config::TrustBundleSet {
        crate::modes::mesh::config::TrustBundleSet {
            local: crate::modes::mesh::config::TrustBundle {
                trust_domain: crate::identity::TrustDomain::new("cluster.local")
                    .expect("test trust domain should be valid"),
                x509_authorities: Vec::new(),
                jwt_authorities: Vec::new(),
                refresh_hint_seconds: None,
            },
            federated: Vec::new(),
        }
    }

    /// A fully populated namespace trust record: raw authority material plus
    /// the server-assigned metadata (revision, actor) a DP must never see on
    /// the ordinary `config_json` wire. The material is deliberately distinct
    /// from [`test_trust_bundles`] so an assertion can tell the two apart.
    fn test_gateway_trust_record(
        namespace: &str,
    ) -> crate::config::gateway_trust::GatewayTrustBundleRecord {
        let bundle = crate::modes::mesh::config::TrustBundleSet {
            local: crate::modes::mesh::config::TrustBundle {
                trust_domain: crate::identity::TrustDomain::new("record.internal")
                    .expect("test trust domain should be valid"),
                x509_authorities: vec![test_root_ca_der_base64("cp-record-root")],
                jwt_authorities: Vec::new(),
                refresh_hint_seconds: None,
            },
            federated: Vec::new(),
        };
        let mut record = crate::config::gateway_trust::GatewayTrustBundleRecord::new(
            namespace, namespace, bundle,
        );
        record.revision = 4242;
        record.updated_by = Some("trust-actor@example.test".to_string());
        record
    }

    fn registry_info(node_id: &str, version: &str, connected_at: UtcTimestamp) -> DpNodeInfo {
        DpNodeInfo {
            node_id: node_id.to_string(),
            version: version.to_string(),
            namespace: "ferrum".to_string(),
            connected_at,
            last_update_at: connected_at,
            backend_egress_policy: None,
        }
    }

    #[test]
    fn registry_keeps_each_stream_of_the_same_dp_node() {
        let registry = DpNodeRegistry::new();
        let first_connected_at = "2026-05-05T12:00:01Z".parse::<UtcTimestamp>().unwrap();
        let second_connected_at = "2026-05-05T12:00:02Z".parse::<UtcTimestamp>().unwrap();

        let first = registry_info("node-a", "old-version", first_connected_at);
        let second = registry_info("node-a", "new-version", second_connected_at);
        let first_key = registry.register_stream("node-a", first);
        let second_key = registry.register_stream("node-a", second);

        assert_ne!(first_key, second_key);
        assert_eq!(registry.snapshot().len(), 2);
    }

    #[test]
    fn config_json_for_dp_strips_gateway_trust_bundles() {
        let mut config = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            // Fixed so the numeric metadata assertion below cannot collide with
            // digits from a wall-clock timestamp.
            loaded_at: "2026-05-05T12:00:00Z".parse::<UtcTimestamp>().unwrap(),
            trust_bundles: Some(Box::new(test_trust_bundles())),
            gateway_trust_bundles: vec![test_gateway_trust_record("ferrum")],
            ..Default::default()
        };
        config.known_namespaces.push("ferrum".to_string());
        let side_channel = config.trust_bundles.as_deref().expect("trust bundle");
        let side_channel_authority = side_channel.local.x509_authorities[0].clone();
        let record_authority = config.gateway_trust_bundles[0]
            .bundle
            .local
            .x509_authorities[0]
            .clone();

        let json =
            CpGrpcServer::config_json_for_dp(config.clone()).expect("DP config should serialize");
        let value: serde_json::Value =
            serde_json::from_str(&json).expect("DP config JSON should parse");
        assert!(value.get("trust_bundles").is_none());
        assert!(value.get("gateway_trust_bundles").is_none());
        // Neither trust slot's authority material may appear anywhere in the
        // ordinary DP document, nor the record's server-assigned metadata.
        assert!(!json.contains(&side_channel_authority));
        assert!(!json.contains(&record_authority));
        assert!(!json.contains("cluster.local"));
        assert!(!json.contains("record.internal"));
        assert!(!json.contains("trust-actor@example.test"));
        assert!(!json.contains("4242"));

        let parsed: GatewayConfig =
            serde_json::from_str(&json).expect("stripped DP config should deserialize");
        assert!(parsed.trust_bundles.is_none());
        assert!(parsed.gateway_trust_bundles.is_empty());
        assert_eq!(parsed.known_namespaces, vec!["ferrum"]);
    }

    #[test]
    fn broadcast_update_sends_trust_bundles_only_in_side_channel() {
        let config = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            loaded_at: UtcTimestamp::now(),
            trust_bundles: Some(Box::new(test_trust_bundles())),
            gateway_trust_bundles: vec![test_gateway_trust_record("ferrum")],
            ..Default::default()
        };
        let record_authority = config.gateway_trust_bundles[0]
            .bundle
            .local
            .x509_authorities[0]
            .clone();
        let (tx, mut rx) = broadcast::channel(1);

        CpGrpcServer::broadcast_update(&tx, &config);
        let update = rx.try_recv().expect("broadcast should deliver update");

        let value: serde_json::Value =
            serde_json::from_str(&update.config_json).expect("config JSON should parse");
        assert!(value.get("trust_bundles").is_none());
        assert!(value.get("gateway_trust_bundles").is_none());
        assert!(!update.config_json.contains("record.internal"));
        assert!(!update.config_json.contains(&record_authority));
        assert!(!update.config_json.contains("trust-actor@example.test"));
        // The side channel is unaffected by the wire-boundary strip.
        assert_ne!(update.trust_bundles_json, "null");
        assert!(update.trust_bundles_json.contains("cluster.local"));
    }

    #[test]
    fn broadcast_update_refuses_invalid_trust_bundle_without_emitting_clear() {
        let config = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            loaded_at: UtcTimestamp::now(),
            trust_bundles: Some(Box::new(invalid_test_trust_bundles())),
            ..Default::default()
        };
        let (tx, mut rx) = broadcast::channel(1);

        CpGrpcServer::broadcast_update(&tx, &config);
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ),
            "an invalid Replace must emit no config and no synthetic Clear"
        );
    }

    #[test]
    fn registry_stale_drop_does_not_remove_newer_dp_entry() {
        let registry = DpNodeRegistry::new();
        let old_connected_at = "2026-05-05T12:00:01Z".parse::<UtcTimestamp>().unwrap();
        let new_connected_at = "2026-05-05T12:00:02Z".parse::<UtcTimestamp>().unwrap();

        let old = registry_info("node-a", "old-version", old_connected_at);
        let new = registry_info("node-a", "new-version", new_connected_at);
        let old_key = registry.register_stream("node-a", old);
        registry.register_stream("node-a", new);
        registry.remove_stream(&old_key);

        let snapshot = registry.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].version, "new-version");
        assert_eq!(snapshot[0].connected_at, new_connected_at);
    }

    #[test]
    fn version_check_same_version_ok() {
        assert!(CpGrpcServer::check_version_compatibility(FERRUM_VERSION).is_ok());
    }

    #[test]
    fn version_check_empty_version_rejected() {
        let result = CpGrpcServer::check_version_compatibility("");
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    }

    #[test]
    fn version_check_same_major_minor_different_patch_ok() {
        let parts: Vec<&str> = FERRUM_VERSION.split('.').collect();
        if parts.len() >= 3 {
            let patch: u32 = parts[2].parse().unwrap_or(0);
            let modified = format!("{}.{}.{}", parts[0], parts[1], patch + 1);
            assert!(CpGrpcServer::check_version_compatibility(&modified).is_ok());
        }
    }

    #[test]
    fn version_check_different_minor_rejected() {
        let parts: Vec<&str> = FERRUM_VERSION.split('.').collect();
        if parts.len() >= 2 {
            let minor: u32 = parts[1].parse().unwrap_or(0);
            let modified = format!("{}.{}.0", parts[0], minor + 1);
            let result = CpGrpcServer::check_version_compatibility(&modified);
            assert!(result.is_err());
        }
    }

    #[test]
    fn version_check_unparseable_version_rejected() {
        let result = CpGrpcServer::check_version_compatibility("1");
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(status.message().contains("Unable to parse"));
    }

    #[test]
    fn version_check_garbage_version_rejected() {
        let result = CpGrpcServer::check_version_compatibility("garbage");
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::FailedPrecondition);
    }

    #[test]
    fn version_check_prerelease_same_major_minor_ok() {
        let parts: Vec<&str> = FERRUM_VERSION.split('.').collect();
        if parts.len() >= 2 {
            let peer = format!("{}.{}.0-rc.1", parts[0], parts[1]);
            assert!(CpGrpcServer::check_version_compatibility(&peer).is_ok());
        }
    }

    #[test]
    fn version_check_different_major_rejected() {
        let parts: Vec<&str> = FERRUM_VERSION.split('.').collect();
        if !parts.is_empty() {
            let major: u64 = parts[0].parse().unwrap_or(0);
            let modified = format!("{}.0.0", major + 1);
            let result = CpGrpcServer::check_version_compatibility(&modified);
            assert!(result.is_err());
            assert_eq!(result.unwrap_err().code(), tonic::Code::FailedPrecondition);
        }
    }

    fn cp_with_namespace(namespace: &str) -> CpGrpcServer {
        let cfg = Arc::new(ArcSwap::new(Arc::new(GatewayConfig::default())));
        CpGrpcServer::builder(cfg, "test-secret".to_string())
            .channel_capacity(128)
            .registry(Arc::new(DpNodeRegistry::new()))
            .scope(CpScope::Single(namespace.to_string()))
            .build()
    }

    fn cp_with_scope(scope: CpScope, require_ns_claim: bool) -> CpGrpcServer {
        let cfg = Arc::new(ArcSwap::new(Arc::new(GatewayConfig::default())));
        CpGrpcServer::builder(cfg, "test-secret".to_string())
            .channel_capacity(128)
            .registry(Arc::new(DpNodeRegistry::new()))
            .scope(scope)
            .require_ns_claim(require_ns_claim)
            .build()
    }

    // ── Single-namespace scope ──────────────────────────────────────────────

    #[test]
    fn single_scope_accepts_matching_namespace() {
        let server = cp_with_namespace("production");
        let allowed = AllowedNamespaces::empty();
        assert!(server.authorise_namespace(&allowed, "production").is_ok());
    }

    #[test]
    fn single_scope_rejects_mismatched_namespace_with_both_in_message() {
        let server = cp_with_namespace("production");
        let err = server
            .authorise_namespace(&AllowedNamespaces::empty(), "staging")
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        let msg = err.message();
        assert!(
            msg.contains("staging") && msg.contains("production"),
            "error message should mention both namespaces, got: {}",
            msg
        );
    }

    #[test]
    fn single_scope_rejects_empty_dp_namespace() {
        // Empty DP namespace must not silently match the default; tests
        // that the comparison is strict equality, not "default if empty".
        let server = cp_with_namespace("ferrum");
        assert!(
            server
                .authorise_namespace(&AllowedNamespaces::empty(), "")
                .is_err()
        );
    }

    // ── CpScope ─────────────────────────────────────────────────────────────

    #[test]
    fn cp_scope_from_env_empty_falls_back_to_single() {
        let scope = CpScope::from_env(&[], "ferrum");
        assert_eq!(scope, CpScope::Single("ferrum".to_string()));
    }

    #[test]
    fn cp_scope_from_env_star_yields_all() {
        let scope = CpScope::from_env(&["*".to_string()], "ferrum");
        assert_eq!(scope, CpScope::All);
    }

    #[test]
    fn cp_scope_from_env_single_entry_collapses_to_single() {
        let scope = CpScope::from_env(&["prod".to_string()], "ferrum");
        assert_eq!(scope, CpScope::Single("prod".to_string()));
    }

    #[test]
    fn cp_scope_from_env_csv_yields_set() {
        let scope = CpScope::from_env(&["prod".to_string(), "staging".to_string()], "ferrum");
        if let CpScope::Set(set) = scope {
            assert!(set.contains("prod"));
            assert!(set.contains("staging"));
            assert_eq!(set.len(), 2);
        } else {
            panic!("expected Set scope");
        }
    }

    #[test]
    fn cp_scope_from_env_trims_whitespace() {
        let scope = CpScope::from_env(&[" prod ".to_string(), " staging ".to_string()], "ferrum");
        if let CpScope::Set(set) = scope {
            assert!(set.contains("prod"));
            assert!(set.contains("staging"));
        } else {
            panic!("expected Set scope");
        }
    }

    #[test]
    fn cp_scope_includes_single() {
        let scope = CpScope::Single("prod".to_string());
        assert!(scope.includes("prod"));
        assert!(!scope.includes("staging"));
    }

    #[test]
    fn cp_scope_includes_set() {
        let mut set = HashSet::new();
        set.insert("prod".to_string());
        set.insert("staging".to_string());
        let scope = CpScope::Set(set);
        assert!(scope.includes("prod"));
        assert!(scope.includes("staging"));
        assert!(!scope.includes("dev"));
    }

    #[test]
    fn cp_scope_includes_all_is_universal() {
        let scope = CpScope::All;
        assert!(scope.includes("prod"));
        assert!(scope.includes("anything-else"));
    }

    #[test]
    fn cp_scope_explicit_namespaces_returns_none_for_all() {
        assert_eq!(CpScope::All.explicit_namespaces(), None);
    }

    #[test]
    fn cp_scope_explicit_namespaces_returns_sorted_set() {
        let mut set = HashSet::new();
        set.insert("z-ns".to_string());
        set.insert("a-ns".to_string());
        set.insert("m-ns".to_string());
        let scope = CpScope::Set(set);
        let v = scope
            .explicit_namespaces()
            .expect("set should be enumerable");
        assert_eq!(v, vec!["a-ns", "m-ns", "z-ns"]);
    }

    // ── Set scope: only allowed namespaces accepted ────────────────────────

    #[test]
    fn set_scope_rejects_missing_claim_by_default() {
        let mut set = HashSet::new();
        set.insert("prod".to_string());
        set.insert("staging".to_string());
        let server = cp_with_scope(CpScope::Set(set), false);
        let err = server
            .authorise_namespace(&AllowedNamespaces::empty(), "prod")
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("Multi-namespace"));
    }

    #[test]
    fn set_scope_accepts_listed_namespace_with_claim() {
        let mut set = HashSet::new();
        set.insert("prod".to_string());
        set.insert("staging".to_string());
        let server = cp_with_scope(CpScope::Set(set), false);
        let mut allowed = HashSet::new();
        allowed.insert("prod".to_string());
        let allowed = AllowedNamespaces::claimed(allowed);
        assert!(server.authorise_namespace(&allowed, "prod").is_ok());
    }

    #[test]
    fn set_scope_rejects_unlisted_namespace() {
        let mut set = HashSet::new();
        set.insert("prod".to_string());
        set.insert("staging".to_string());
        let server = cp_with_scope(CpScope::Set(set), false);
        let mut allowed = HashSet::new();
        allowed.insert("dev".to_string());
        let allowed = AllowedNamespaces::claimed(allowed);
        let err = server.authorise_namespace(&allowed, "dev").unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("dev"));
    }

    // ── All scope: any namespace accepted, claim still respected ──────────

    #[test]
    fn all_scope_rejects_missing_claim_by_default() {
        let server = cp_with_scope(CpScope::All, false);
        let err = server
            .authorise_namespace(&AllowedNamespaces::empty(), "any-ns")
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn all_scope_accepts_any_namespace_with_claim() {
        let server = cp_with_scope(CpScope::All, false);
        let mut allowed = HashSet::new();
        allowed.insert("any-ns".to_string());
        let allowed = AllowedNamespaces::claimed(allowed);
        assert!(server.authorise_namespace(&allowed, "any-ns").is_ok());
    }

    #[test]
    fn single_scope_xds_accepts_array_claim_containing_scope_namespace() {
        let mut set = HashSet::new();
        set.insert("prod".to_string());
        set.insert("staging".to_string());
        let allowed = AllowedNamespaces::claimed(set);

        let namespace = CpGrpcServer::resolve_stream_namespace_for_scope(
            &CpScope::Single("prod".to_string()),
            false,
            &allowed,
        )
        .expect("single-scope xDS should resolve to the configured namespace");

        assert_eq!(namespace, "prod");
    }

    #[test]
    fn single_scope_xds_rejects_array_claim_missing_scope_namespace() {
        let mut set = HashSet::new();
        set.insert("staging".to_string());
        set.insert("dev".to_string());
        let allowed = AllowedNamespaces::claimed(set);

        let err = CpGrpcServer::resolve_stream_namespace_for_scope(
            &CpScope::Single("prod".to_string()),
            false,
            &allowed,
        )
        .expect_err("claim that omits the single scope namespace must be rejected");

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    // ── JWT claim authorisation ────────────────────────────────────────────

    #[test]
    fn claim_present_must_authorise_requested_namespace() {
        let mut set = HashSet::new();
        set.insert("staging".to_string());
        let allowed = AllowedNamespaces::claimed(set);
        let server = cp_with_scope(CpScope::All, false);
        // Claim only allows staging — production must be rejected.
        let err = server
            .authorise_namespace(&allowed, "production")
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("production"));
    }

    #[test]
    fn claim_present_allowing_namespace_passes_scope_check() {
        let mut set = HashSet::new();
        set.insert("production".to_string());
        let allowed = AllowedNamespaces::claimed(set);
        let server = cp_with_scope(CpScope::Single("production".to_string()), false);
        assert!(server.authorise_namespace(&allowed, "production").is_ok());
    }

    #[test]
    fn require_claim_rejects_missing_claim() {
        let server = cp_with_scope(CpScope::Single("prod".to_string()), true);
        let err = server
            .authorise_namespace(&AllowedNamespaces::empty(), "prod")
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("FERRUM_CP_REQUIRE_NAMESPACE_CLAIM"));
    }

    #[test]
    fn require_claim_accepts_when_claim_matches() {
        let mut set = HashSet::new();
        set.insert("prod".to_string());
        let allowed = AllowedNamespaces::claimed(set);
        let server = cp_with_scope(CpScope::Single("prod".to_string()), true);
        assert!(server.authorise_namespace(&allowed, "prod").is_ok());
    }

    #[test]
    fn server_derived_effective_set_without_claim_still_constrains() {
        // Trust-bundle / SPIFFE ceiling with no JWT `ns` claim: is_present is
        // false (claim requirement still applies for multi-namespace), but the
        // effective set must still authorise the requested namespace.
        let mut set = HashSet::new();
        set.insert("prod".to_string());
        let allowed = AllowedNamespaces::resolved(false, Some(set));
        let server = cp_with_scope(CpScope::Single("prod".to_string()), false);
        assert!(server.authorise_namespace(&allowed, "prod").is_ok());
        let err = server.authorise_namespace(&allowed, "staging").unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("staging"));
    }

    #[test]
    fn all_scope_xds_rejects_effective_sole_namespace_without_claim() {
        // The pre-fix bug: a single-namespace-bound credential with no `ns`
        // claim produced an effective sole namespace that xDS misread as a
        // present claim under CpScope::All.
        let mut set = HashSet::new();
        set.insert("tenant-a".to_string());
        let allowed = AllowedNamespaces::resolved(false, Some(set));
        let err = CpGrpcServer::resolve_stream_namespace_for_scope(&CpScope::All, false, &allowed)
            .expect_err("missing claim must not be satisfied by a server-derived sole namespace");
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("ns"));
    }

    // ── Per-namespace broadcast partition ──────────────────────────────────

    #[test]
    fn broadcasts_create_per_namespace_channels_lazily() {
        let b = NamespaceBroadcasts::new(16);
        assert!(b.is_empty());
        let _ = b.sender_for("ns-a");
        assert_eq!(b.len(), 1);
        let _ = b.sender_for("ns-a");
        // Re-using a namespace must not double-create.
        assert_eq!(b.len(), 1);
        let _ = b.sender_for("ns-b");
        assert_eq!(b.len(), 2);
    }

    #[test]
    fn broadcasts_try_sender_returns_none_for_unseen_namespace() {
        let b = NamespaceBroadcasts::new(16);
        assert!(b.try_sender_for("ns-a").is_none());
        let _ = b.sender_for("ns-a");
        assert!(b.try_sender_for("ns-a").is_some());
    }

    #[test]
    fn broadcasts_partition_a_delta_does_not_reach_other_namespace() {
        let b = NamespaceBroadcasts::new(16);
        let tx_a = b.sender_for("ns-a");
        let tx_b = b.sender_for("ns-b");
        let mut rx_a = tx_a.subscribe();
        let mut rx_b = tx_b.subscribe();

        // Send to ns-a only.
        let config_a = GatewayConfig {
            version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
            loaded_at: UtcTimestamp::now(),
            ..Default::default()
        };
        CpGrpcServer::broadcast_update(&tx_a, &config_a);

        let _update = rx_a
            .try_recv()
            .expect("ns-a subscriber must receive update");
        assert!(
            matches!(
                rx_b.try_recv(),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ),
            "ns-b subscriber must NOT receive ns-a's update"
        );
    }

    fn publish_to(broadcasts: &NamespaceBroadcasts, namespace: &str) {
        CpGrpcServer::broadcast_namespace_update(
            broadcasts,
            namespace,
            &GatewayConfig::default(),
            &DpNodeRegistry::new(),
            &CpScope::All,
        );
    }

    #[test]
    fn wake_channel_exists_only_after_an_ads_subscription() {
        let b = NamespaceBroadcasts::new(16);
        let mut dp = b.sender_for("ns-a").subscribe();
        publish_to(&b, "ns-a");
        assert!(dp.try_recv().is_ok());
        assert!(b.channel_for("ns-a").wakes.sender().is_none());

        let _ads = b.subscribe_wakes("ns-b");
        assert!(b.channel_for("ns-b").wakes.sender().is_some());
        assert!(
            b.channel_for("ns-a").wakes.sender().is_none(),
            "ADS in one namespace must not create another namespace's channel"
        );
    }

    /// Concurrent first subscribers share one channel, and each is woken by an
    /// update it publishes after its own subscription returned.
    #[test]
    fn concurrent_first_ads_subscribers_share_one_wake_channel() {
        for _ in 0..64 {
            let b = NamespaceBroadcasts::new(16);
            let start = std::sync::Barrier::new(2);
            let subscribe_then_publish = || {
                start.wait();
                let mut wakes = b.subscribe_wakes("ns-a");
                publish_to(&b, "ns-a");
                assert!(wakes.try_recv().is_ok(), "a later update must wake");
                wakes
            };
            let receivers = std::thread::scope(|scope| {
                let first = scope.spawn(subscribe_then_publish);
                let second = scope.spawn(subscribe_then_publish);
                [first.join().unwrap(), second.join().unwrap()]
            });
            let channel = b.channel_for("ns-a");
            let wakes = channel.wakes.sender().expect("wake channel");
            assert_eq!(wakes.receiver_count(), receivers.len());
        }
    }

    /// Side by side in one namespace, an ADS receiver lags by the same count,
    /// keeps the same number of queued updates and closes like a ConfigSync
    /// receiver of the payload channel.
    #[test]
    fn ads_wakes_lag_and_close_like_configsync_payloads() {
        use tokio::sync::broadcast::error::TryRecvError;

        fn drain<T>(rx: &mut broadcast::Receiver<T>) -> Vec<Result<(), TryRecvError>>
        where
            T: Clone,
        {
            let mut seen = Vec::new();
            loop {
                let next = rx.try_recv().map(|_| ());
                let end = matches!(next, Err(TryRecvError::Empty | TryRecvError::Closed));
                seen.push(next);
                if end {
                    return seen;
                }
            }
        }

        let b = NamespaceBroadcasts::new(2);
        let mut dp = b.sender_for("ns-a").subscribe();
        let mut ads = b.subscribe_wakes("ns-a");
        for _ in 0..5 {
            publish_to(&b, "ns-a");
        }
        let lagged = vec![
            Err(TryRecvError::Lagged(3)),
            Ok(()),
            Ok(()),
            Err(TryRecvError::Empty),
        ];
        assert_eq!(drain(&mut dp), lagged);
        assert_eq!(drain(&mut ads), lagged);

        publish_to(&b, "ns-a");
        drop(b);
        let closed = vec![Ok(()), Err(TryRecvError::Closed)];
        assert_eq!(drain(&mut dp), closed);
        assert_eq!(drain(&mut ads), closed);
    }

    #[test]
    fn namespace_filter_strips_cross_namespace_resources() {
        use crate::config::types::*;
        let p_a = serde_json::from_value::<Proxy>(serde_json::json!({
            "id": "p-a",
            "namespace": "ns-a",
            "backend_host": "example.com",
            "backend_port": 443,
        }))
        .expect("proxy fixture should deserialize");
        let p_b = serde_json::from_value::<Proxy>(serde_json::json!({
            "id": "p-b",
            "namespace": "ns-b",
            "backend_host": "example.com",
            "backend_port": 443,
        }))
        .expect("proxy fixture should deserialize");

        let config = GatewayConfig {
            version: CURRENT_CONFIG_VERSION.to_string(),
            loaded_at: UtcTimestamp::now(),
            proxies: vec![p_a, p_b],
            ..Default::default()
        };
        let filtered = CpGrpcServer::filter_config_to_namespace(&config, "ns-a");
        assert_eq!(filtered.proxies.len(), 1);
        assert_eq!(filtered.proxies[0].namespace, "ns-a");
        assert_eq!(filtered.proxies[0].id, "p-a");
    }

    /// Issue #7208: the per-resource partition clone must produce exactly what
    /// cloning the whole config and `retain`ing one namespace produced.
    #[test]
    fn namespace_partition_clone_matches_clone_then_retain() {
        use crate::config::types::*;
        let proxy = |id: &str, ns: &str| {
            serde_json::from_value::<Proxy>(serde_json::json!({
                "id": id,
                "namespace": ns,
                "backend_host": "example.com",
                "backend_port": 443,
            }))
            .expect("proxy fixture should deserialize")
        };
        let consumer = |id: &str, ns: &str| {
            serde_json::from_value::<Consumer>(serde_json::json!({
                "id": id,
                "namespace": ns,
                "username": id,
            }))
            .expect("consumer fixture should deserialize")
        };
        let upstream = |id: &str, ns: &str| {
            serde_json::from_value::<Upstream>(serde_json::json!({
                "id": id,
                "namespace": ns,
                "targets": [{"host": "10.0.0.1", "port": 80}],
            }))
            .expect("upstream fixture should deserialize")
        };
        let mut config = GatewayConfig {
            version: CURRENT_CONFIG_VERSION.to_string(),
            loaded_at: UtcTimestamp::now(),
            proxies: vec![
                proxy("p-b1", "ns-b"),
                proxy("p-a1", "ns-a"),
                proxy("p-b2", "ns-b"),
                proxy("p-a2", "ns-a"),
            ],
            consumers: vec![consumer("c-a", "ns-a"), consumer("c-b", "ns-b")],
            upstreams: vec![upstream("u-b", "ns-b"), upstream("u-a", "ns-a")],
            known_namespaces: vec!["ns-a".to_string(), "ns-b".to_string()],
            quarantined_plugin_configs: vec!["q-1".to_string()],
            ..Default::default()
        };
        config
            .http_tls_listen_ports
            .insert(("ns-a".to_string(), 8443));
        config
            .http_tls_listen_ports
            .insert(("ns-b".to_string(), 9443));

        let mut expected = config.clone();
        expected.proxies.retain(|p| p.namespace == "ns-a");
        expected.consumers.retain(|c| c.namespace == "ns-a");
        expected.plugin_configs.retain(|pc| pc.namespace == "ns-a");
        expected.upstreams.retain(|u| u.namespace == "ns-a");
        expected
            .http_tls_listen_ports
            .retain(|(entry_namespace, _)| entry_namespace == "ns-a");
        expected
            .gateway_trust_bundles
            .retain(|record| record.namespace == "ns-a");
        expected.known_namespaces = vec!["ns-a".to_string()];
        filter_frontend_tls_sources_to_namespace(&mut expected, "ns-a");

        let filtered = CpGrpcServer::filter_config_to_namespace(&config, "ns-a");
        assert_eq!(
            serde_json::to_value(&filtered).expect("serialize filtered"),
            serde_json::to_value(&expected).expect("serialize expected"),
        );
        let ids: Vec<&str> = filtered.proxies.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["p-a1", "p-a2"], "element order is preserved");
    }

    /// The Gateway-listener TLS classification is tenant topology: it names
    /// other namespaces and the ports they terminate TLS on. It must be pruned
    /// here, at the CP's own authorization boundary — not left for the remote
    /// DP's defense-in-depth filter to remove after the CP already serialized
    /// it to that subscriber.
    #[test]
    fn namespace_filter_strips_foreign_gateway_listener_tls_classification() {
        use crate::config::types::*;
        let p_a = serde_json::from_value::<Proxy>(serde_json::json!({
            "id": "p-a",
            "namespace": "ns-a",
            "backend_host": "example.com",
            "backend_port": 443,
            "listen_port": 8443,
        }))
        .expect("proxy fixture should deserialize");

        let mut config = GatewayConfig {
            version: CURRENT_CONFIG_VERSION.to_string(),
            loaded_at: UtcTimestamp::now(),
            proxies: vec![p_a],
            ..Default::default()
        };
        config
            .http_tls_listen_ports
            .insert(("ns-a".to_string(), 8443));
        config
            .http_tls_listen_ports
            .insert(("ns-b".to_string(), 9443));

        let filtered = CpGrpcServer::filter_config_to_namespace(&config, "ns-a");
        assert_eq!(
            filtered.http_tls_listen_ports,
            [("ns-a".to_string(), 8443)].into_iter().collect(),
            "only the subscriber's own listener classification may cross the CP boundary"
        );
        let serialized = serde_json::to_string(&filtered).expect("serialize filtered snapshot");
        let wire: serde_json::Value =
            serde_json::from_str(&serialized).expect("deserialize filtered snapshot wire form");
        assert_eq!(
            wire["http_tls_listen_ports"],
            serde_json::json!([["ns-a", 8443]]),
            "the wire classification must contain only the subscriber's own listener"
        );
        assert!(
            !serialized.contains("\"ns-b\""),
            "no foreign namespace may appear on the wire: {serialized}"
        );
    }

    #[test]
    fn namespace_filter_preserves_mesh_wide_root_namespace_policies() {
        use crate::modes::mesh::config::{
            MeshRequestAuthentication, MeshTelemetryConfig, MeshTelemetryResource, MtlsMode,
        };

        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                istio_root_namespace: "istio-system".to_string(),
                mesh_policies: vec![
                    crate::modes::mesh::config::MeshPolicy {
                        name: "root-authz".to_string(),
                        namespace: "istio-system".to_string(),
                        scope: PolicyScope::MeshWide,
                        rules: Vec::new(),
                    },
                    crate::modes::mesh::config::MeshPolicy {
                        name: "other-authz".to_string(),
                        namespace: "ns-b".to_string(),
                        scope: PolicyScope::Namespace {
                            namespace: "ns-b".to_string(),
                        },
                        rules: Vec::new(),
                    },
                    crate::modes::mesh::config::MeshPolicy {
                        name: "foreign-mesh-wide".to_string(),
                        namespace: "ns-b".to_string(),
                        scope: PolicyScope::MeshWide,
                        rules: Vec::new(),
                    },
                ],
                peer_authentications: vec![PeerAuthentication {
                    name: "root-peer".to_string(),
                    namespace: "istio-system".to_string(),
                    scope: PolicyScope::MeshWide,
                    mtls_mode: MtlsMode::Strict,
                    port_overrides: Default::default(),
                }],
                request_authentications: vec![MeshRequestAuthentication {
                    refused: false,
                    name: "root-ra".to_string(),
                    namespace: "istio-system".to_string(),
                    scope: PolicyScope::MeshWide,
                    jwt_rules: Vec::new(),
                }],
                telemetry_resources: vec![MeshTelemetryResource {
                    name: "root-telemetry".to_string(),
                    namespace: "istio-system".to_string(),
                    scope: PolicyScope::MeshWide,
                    config: MeshTelemetryConfig::default(),
                }],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };

        let filtered = CpGrpcServer::filter_config_to_namespace(&config, "ns-a");
        let mesh = filtered.mesh.expect("mesh should remain");

        assert_eq!(mesh.mesh_policies.len(), 1);
        assert_eq!(mesh.mesh_policies[0].name, "root-authz");
        assert_eq!(mesh.peer_authentications.len(), 1);
        assert_eq!(mesh.request_authentications.len(), 1);
        assert_eq!(mesh.telemetry_resources.len(), 1);
    }

    #[test]
    fn namespace_filter_keeps_namespaced_extension_configs_in_multi_scope() {
        use crate::modes::mesh::slice::MeshExtensionConfig;

        let mut set = HashSet::new();
        set.insert("ns-a".to_string());
        set.insert("ns-b".to_string());
        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                extension_configs: vec![
                    MeshExtensionConfig {
                        name: "ext-a".to_string(),
                        namespace: "ns-a".to_string(),
                        type_url: "type.googleapis.com/ferrum.ext.A".to_string(),
                        value: b"a".to_vec(),
                    },
                    MeshExtensionConfig {
                        name: "ext-b".to_string(),
                        namespace: "ns-b".to_string(),
                        type_url: "type.googleapis.com/ferrum.ext.B".to_string(),
                        value: b"b".to_vec(),
                    },
                ],
                ..MeshConfig::default()
            })),
            trust_bundles: Some(Box::new(test_trust_bundles())),
            ..GatewayConfig::default()
        };

        let filtered =
            CpGrpcServer::filter_config_to_namespace_for_scope(&config, "ns-a", &CpScope::Set(set));
        let mesh = filtered.mesh.expect("mesh should remain");

        assert!(filtered.trust_bundles.is_none());
        assert_eq!(mesh.extension_configs.len(), 1);
        assert_eq!(mesh.extension_configs[0].name, "ext-a");
    }

    #[test]
    fn mesh_request_filter_preserves_exported_service_entries() {
        use crate::modes::mesh::config::{Resolution, ServiceEntry, ServiceEntryLocation};

        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                service_entries: vec![
                    ServiceEntry {
                        name: "shared-api".to_string(),
                        namespace: "shared".to_string(),
                        hosts: vec!["shared.example.com".to_string()],
                        endpoints: Vec::new(),
                        resolution: Resolution::Dns,
                        location: ServiceEntryLocation::MeshExternal,
                        ports: Vec::new(),
                        export_to: vec!["ns-a".to_string()],
                        workload_selector: None,
                    },
                    ServiceEntry {
                        name: "private-api".to_string(),
                        namespace: "ns-b".to_string(),
                        hosts: vec!["private.example.com".to_string()],
                        endpoints: Vec::new(),
                        resolution: Resolution::Dns,
                        location: ServiceEntryLocation::MeshExternal,
                        ports: Vec::new(),
                        export_to: Vec::new(),
                        workload_selector: None,
                    },
                ],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let request = MeshSliceRequest {
            namespace: "ns-a".to_string(),
            ..MeshSliceRequest::default()
        };

        let mesh_config = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &request,
            &CpScope::Single("ns-a".to_string()),
        );
        let strict_config = CpGrpcServer::filter_config_to_namespace(&config, "ns-a");

        let mesh = mesh_config
            .mesh
            .expect("mesh request view should retain mesh");
        assert_eq!(mesh.service_entries.len(), 1);
        assert_eq!(mesh.service_entries[0].name, "shared-api");
        assert!(
            strict_config
                .mesh
                .expect("strict view should retain mesh")
                .service_entries
                .is_empty(),
            "ConfigSync namespace filtering must not serialize foreign ServiceEntries"
        );

        let mut ns_a_only = HashSet::new();
        ns_a_only.insert("ns-a".to_string());
        let scoped_config = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &request,
            &CpScope::Set(ns_a_only),
        );
        assert!(
            scoped_config
                .mesh
                .expect("mesh request view should retain mesh")
                .service_entries
                .is_empty(),
            "explicit Set scope must not serialize exported ServiceEntries owned by namespaces outside FERRUM_CP_NAMESPACES"
        );
    }

    #[test]
    fn mesh_request_filter_preserves_waypoint_bound_cross_namespace_services() {
        use crate::identity::spiffe::{SpiffeId, TrustDomain};
        use crate::modes::mesh::config::{
            AppProtocol, MeshService, MeshWaypointBinding, MeshWaypointServiceRef, ServicePort,
            Workload, WorkloadRef,
        };

        let destination_spiffe = SpiffeId::new("spiffe://cluster.local/ns/default/sa/reviews")
            .expect("destination SPIFFE ID");
        let service = MeshService {
            name: "reviews".to_string(),
            namespace: "default".to_string(),
            ports: vec![ServicePort {
                port: 8080,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
                target_port: None,
            }],
            workloads: vec![WorkloadRef {
                spiffe_id: destination_spiffe.clone(),
            }],
            protocol_overrides: Default::default(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        };
        let source_workload = Workload {
            spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/clients/sa/client")
                .expect("source SPIFFE ID"),
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "client".to_string())]),
                namespace: Some("clients".to_string()),
            },
            service_name: "client".to_string(),
            service_namespace: None,
            addresses: vec!["10.2.0.11".to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("cluster.local").expect("source trust domain"),
            namespace: "clients".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: Some("client".to_string()),
            pod_uid: Some("16b2c3d4-9dad-11d1-80b4-00c04fd430c8".to_string()),
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        };
        let destination_workload = Workload {
            spiffe_id: destination_spiffe,
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "reviews".to_string())]),
                namespace: Some("default".to_string()),
            },
            service_name: "reviews".to_string(),
            service_namespace: None,
            addresses: vec!["10.2.0.12".to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("cluster.local").expect("destination trust domain"),
            namespace: "default".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: Some("reviews".to_string()),
            pod_uid: Some("26b2c3d4-9dad-11d1-80b4-00c04fd430c8".to_string()),
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        };
        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                workloads: vec![source_workload, destination_workload],
                services: vec![service],
                mesh_policies: vec![
                    crate::modes::mesh::config::MeshPolicy {
                        name: "clients-source-policy".to_string(),
                        namespace: "clients".to_string(),
                        scope: PolicyScope::Namespace {
                            namespace: "clients".to_string(),
                        },
                        rules: Vec::new(),
                    },
                    crate::modes::mesh::config::MeshPolicy {
                        name: "reviews-destination-policy".to_string(),
                        namespace: "default".to_string(),
                        scope: PolicyScope::Namespace {
                            namespace: "default".to_string(),
                        },
                        rules: Vec::new(),
                    },
                ],
                waypoint_bindings: vec![MeshWaypointBinding {
                    name: "waypoint".to_string(),
                    namespace: "infra".to_string(),
                    waypoint_for: "service".to_string(),
                    gateway_class_name: None,
                    services: vec![MeshWaypointServiceRef {
                        namespace: "default".to_string(),
                        name: "reviews".to_string(),
                    }],
                }],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let request = MeshSliceRequest {
            namespace: "infra".to_string(),
            waypoint_name: Some("waypoint".to_string()),
            ambient_udp_source_scoping: true,
            ..MeshSliceRequest::default()
        };

        let mesh_config =
            CpGrpcServer::filter_config_to_mesh_request_for_scope(&config, &request, &CpScope::All);
        let single_scope_config = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &request,
            &CpScope::Single("infra".to_string()),
        );
        let mut request_without_udp_scoping = request.clone();
        request_without_udp_scoping.ambient_udp_source_scoping = false;
        let mesh_config_without_udp_scoping = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &request_without_udp_scoping,
            &CpScope::Single("infra".to_string()),
        );
        let bearer_restricted = CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            &config,
            &request,
            &CpScope::Set(HashSet::from([
                "infra".to_string(),
                "clients".to_string(),
                "default".to_string(),
            ])),
            Some(&HashSet::from(["infra".to_string()])),
        );
        let strict_config = CpGrpcServer::filter_config_to_namespace(&config, "infra");

        let mesh = mesh_config
            .mesh
            .expect("mesh request view should retain mesh");
        assert_eq!(mesh.services.len(), 1);
        assert_eq!(mesh.services[0].namespace, "default");
        assert_eq!(mesh.services[0].name, "reviews");
        assert_eq!(mesh.waypoint_bindings.len(), 1);
        assert_eq!(mesh.waypoint_bindings[0].services.len(), 1);
        assert_eq!(mesh.waypoint_bindings[0].services[0].namespace, "default");
        assert_eq!(mesh.workloads.len(), 2);
        assert!(
            mesh.workloads
                .iter()
                .any(|workload| workload.namespace == "clients" && workload.pod_uid.is_some())
        );
        assert_eq!(mesh.mesh_policies.len(), 2);
        assert!(
            mesh.mesh_policies
                .iter()
                .any(|policy| policy.name == "clients-source-policy")
        );
        assert!(
            mesh.mesh_policies
                .iter()
                .any(|policy| policy.name == "reviews-destination-policy")
        );
        let single_scope_mesh = single_scope_config
            .mesh
            .expect("single-scope mesh view should remain");
        assert_eq!(single_scope_mesh.services.len(), 1);
        assert_eq!(single_scope_mesh.workloads.len(), 1);
        assert_eq!(single_scope_mesh.workloads[0].namespace, "default");
        assert!(single_scope_mesh.workloads[0].pod_uid.is_none());
        assert_eq!(single_scope_mesh.mesh_policies.len(), 1);
        assert_eq!(
            single_scope_mesh.mesh_policies[0].name,
            "reviews-destination-policy"
        );
        let bearer_mesh = bearer_restricted
            .mesh
            .expect("bearer-restricted mesh view should remain");
        assert_eq!(bearer_mesh.workloads.len(), 1);
        assert_eq!(bearer_mesh.workloads[0].namespace, "default");
        assert!(bearer_mesh.workloads[0].pod_uid.is_none());
        assert_eq!(bearer_mesh.mesh_policies.len(), 1);
        assert_eq!(
            bearer_mesh.mesh_policies[0].name,
            "reviews-destination-policy"
        );
        assert_eq!(bearer_mesh.services.len(), 1);
        assert!(
            mesh_config_without_udp_scoping
                .mesh
                .expect("mesh request view should retain mesh")
                .mesh_policies
                .iter()
                .all(|policy| policy.name != "clients-source-policy"),
            "cross-namespace source policies require the explicit Ambient UDP scoping request; destination policies remain visible"
        );
        assert!(
            strict_config
                .mesh
                .expect("strict view should retain mesh")
                .services
                .is_empty(),
            "ConfigSync namespace filtering must not serialize foreign services"
        );
    }

    #[test]
    fn mesh_request_filter_preserves_source_node_waypoint_assertors_before_workload_narrowing() {
        use crate::identity::spiffe::{SpiffeId, TrustDomain};
        use crate::modes::mesh::config::{NodeWaypointEndpoint, Workload};
        use crate::modes::mesh::slice::MeshSlice;

        let waypoint_alpha = "spiffe://test.local/ns/ferrum-system/sa/node-waypoint-alpha";
        let waypoint_beta = "spiffe://test.local/ns/ferrum-system/sa/node-waypoint-beta";
        let workload =
            |namespace: &str, service_name: &str, waypoint_spiffe: &str, address: &str| Workload {
                spiffe_id: SpiffeId::new(format!(
                    "spiffe://test.local/ns/{namespace}/sa/{service_name}"
                ))
                .expect("fixture SPIFFE ID should be valid"),
                selector: WorkloadSelector {
                    labels: HashMap::from([("app".to_string(), service_name.to_string())]),
                    namespace: Some(namespace.to_string()),
                },
                service_name: service_name.to_string(),
                service_namespace: None,
                addresses: vec![address.to_string()],
                ports: Vec::new(),
                trust_domain: TrustDomain::new("test.local")
                    .expect("fixture trust domain should be valid"),
                namespace: namespace.to_string(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: Some(service_name.to_string()),
                pod_uid: None,
                node_waypoint: Some(NodeWaypointEndpoint {
                    address: address.to_string(),
                    hbone_port: 15008,
                    spiffe_id: SpiffeId::new(waypoint_spiffe)
                        .expect("fixture waypoint SPIFFE ID should be valid"),
                    node_name: None,
                    node_uid: None,
                    network: None,
                    cluster: None,
                }),
                remote_provenance: false,
                mesh_transport: None,
            };
        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                workloads: vec![
                    workload("alpha", "client", waypoint_alpha, "10.2.0.11"),
                    workload("beta", "reviews", waypoint_beta, "10.2.0.12"),
                ],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let request = MeshSliceRequest {
            namespace: "beta".to_string(),
            ..MeshSliceRequest::default()
        };

        let mut full_scope = HashSet::new();
        full_scope.insert("alpha".to_string());
        full_scope.insert("beta".to_string());
        let filtered = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &request,
            &CpScope::Set(full_scope),
        );
        let mesh = filtered.mesh.as_ref().expect("mesh should remain");
        assert_eq!(mesh.workloads.len(), 1);
        assert_eq!(mesh.workloads[0].namespace, "beta");
        assert_eq!(
            mesh.node_waypoint_assertors
                .iter()
                .map(|assertor| assertor.spiffe_id.as_str())
                .collect::<Vec<_>>(),
            vec![waypoint_alpha, waypoint_beta],
            "CP should derive assertors from scope-authorized workloads before request-visible workload narrowing"
        );

        let slice = MeshSlice::from_gateway_config(&filtered, request.clone());
        assert_eq!(
            slice
                .node_waypoint_assertors
                .iter()
                .map(|assertor| assertor.spiffe_id.as_str())
                .collect::<Vec<_>>(),
            vec![waypoint_alpha, waypoint_beta],
            "the narrowed slice must carry source-node assertors that are no longer visible as workloads"
        );

        let mut beta_only_scope = HashSet::new();
        beta_only_scope.insert("beta".to_string());
        let beta_only = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &request,
            &CpScope::Set(beta_only_scope),
        );
        let beta_only_mesh = beta_only.mesh.as_ref().expect("mesh should remain");
        assert_eq!(
            beta_only_mesh
                .node_waypoint_assertors
                .iter()
                .map(|assertor| assertor.spiffe_id.as_str())
                .collect::<Vec<_>>(),
            vec![waypoint_beta],
            "explicit CP namespace scopes must bound the assertor inventory"
        );
    }

    /// Issue #4274: a bearer `ns` claim that is a strict subset of the CP
    /// scope must bound the NodeWaypoint assertor inventory the same way it
    /// bounds capture destinations. Otherwise a beta-only token on an
    /// {alpha,beta} CP receives alpha identities (and alpha-only assertors)
    /// and can honor HBONE baggage for a tenant it is not authorized to see.
    #[test]
    fn mesh_request_filter_bounds_node_waypoint_assertors_to_bearer_namespaces() {
        use crate::identity::spiffe::{SpiffeId, TrustDomain};
        use crate::modes::mesh::config::{NodeWaypointEndpoint, Workload};
        use crate::modes::mesh::slice::MeshSlice;

        let waypoint_alpha = "spiffe://test.local/ns/ferrum-system/sa/node-waypoint-alpha";
        let waypoint_beta = "spiffe://test.local/ns/ferrum-system/sa/node-waypoint-beta";
        let waypoint_mixed = "spiffe://test.local/ns/ferrum-system/sa/node-waypoint-mixed";
        let workload =
            |namespace: &str, service_name: &str, waypoint_spiffe: &str, address: &str| Workload {
                spiffe_id: SpiffeId::new(format!(
                    "spiffe://test.local/ns/{namespace}/sa/{service_name}"
                ))
                .expect("fixture SPIFFE ID should be valid"),
                selector: WorkloadSelector {
                    labels: HashMap::from([("app".to_string(), service_name.to_string())]),
                    namespace: Some(namespace.to_string()),
                },
                service_name: service_name.to_string(),
                service_namespace: None,
                addresses: vec![address.to_string()],
                ports: Vec::new(),
                trust_domain: TrustDomain::new("test.local")
                    .expect("fixture trust domain should be valid"),
                namespace: namespace.to_string(),
                network: None,
                cluster: None,
                weight: None,
                locality: None,
                service_account: Some(service_name.to_string()),
                pod_uid: None,
                node_waypoint: Some(NodeWaypointEndpoint {
                    address: address.to_string(),
                    hbone_port: 15008,
                    spiffe_id: SpiffeId::new(waypoint_spiffe)
                        .expect("fixture waypoint SPIFFE ID should be valid"),
                    node_name: None,
                    node_uid: None,
                    network: None,
                    cluster: None,
                }),
                remote_provenance: false,
                mesh_transport: None,
            };
        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                workloads: vec![
                    workload("alpha", "client", waypoint_alpha, "10.2.0.11"),
                    workload("beta", "reviews", waypoint_beta, "10.2.0.12"),
                    workload("alpha", "ledger", waypoint_mixed, "10.2.0.13"),
                    workload("beta", "catalog", waypoint_mixed, "10.2.0.14"),
                ],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let request = MeshSliceRequest {
            namespace: "beta".to_string(),
            ..MeshSliceRequest::default()
        };
        let scope = CpScope::Set(HashSet::from(["alpha".to_string(), "beta".to_string()]));

        let full = CpGrpcServer::filter_config_to_mesh_request_for_scope(&config, &request, &scope);
        let full_mesh = full.mesh.as_ref().expect("mesh should remain");
        let full_ids: Vec<&str> = full_mesh
            .node_waypoint_assertors
            .iter()
            .map(|assertor| assertor.spiffe_id.as_str())
            .collect();
        assert_eq!(
            full_ids,
            vec![waypoint_alpha, waypoint_beta, waypoint_mixed],
            "full-scope / no-bearer must still serialize every scope-authorized assertor"
        );
        let mixed_full = full_mesh
            .node_waypoint_assertors
            .iter()
            .find(|assertor| assertor.spiffe_id.as_str() == waypoint_mixed)
            .expect("mixed assertor present without bearer bound");
        let mixed_full_asserts: Vec<&str> =
            mixed_full.asserts.iter().map(|id| id.as_str()).collect();
        assert_eq!(
            mixed_full_asserts,
            vec![
                "spiffe://test.local/ns/alpha/sa/ledger",
                "spiffe://test.local/ns/beta/sa/catalog",
            ]
        );

        let bearer = CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            &config,
            &request,
            &scope,
            Some(&HashSet::from(["beta".to_string()])),
        );
        let bearer_mesh = bearer.mesh.as_ref().expect("mesh should remain");
        let bearer_ids: Vec<&str> = bearer_mesh
            .node_waypoint_assertors
            .iter()
            .map(|assertor| assertor.spiffe_id.as_str())
            .collect();
        assert_eq!(
            bearer_ids,
            vec![waypoint_beta, waypoint_mixed],
            "an alpha-only assertor must not be serialized to a beta-restricted bearer"
        );
        assert!(
            bearer_mesh
                .node_waypoint_assertors
                .iter()
                .all(|assertor| assertor.spiffe_id.as_str() != waypoint_alpha),
            "alpha-only NodeWaypoint must not survive as an empty/widening entry"
        );
        let serialized_identities: Vec<&str> = bearer_mesh
            .node_waypoint_assertors
            .iter()
            .flat_map(|assertor| assertor.asserts.iter().map(|id| id.as_str()))
            .collect();
        assert!(
            serialized_identities
                .iter()
                .all(|id| id.contains("/ns/beta/")),
            "no alpha identity may be serialized under a beta-only bearer: {serialized_identities:?}"
        );
        assert!(
            serialized_identities.contains(&"spiffe://test.local/ns/beta/sa/reviews"),
            "beta identity fronted by the beta-only waypoint must remain"
        );
        assert!(
            serialized_identities.contains(&"spiffe://test.local/ns/beta/sa/catalog"),
            "beta identity on a mixed waypoint must remain after alpha identities are stripped"
        );
        let mixed_bearer = bearer_mesh
            .node_waypoint_assertors
            .iter()
            .find(|assertor| assertor.spiffe_id.as_str() == waypoint_mixed)
            .expect("mixed assertor remains with its beta identities");
        assert_eq!(
            mixed_bearer
                .asserts
                .iter()
                .map(|id| id.as_str())
                .collect::<Vec<_>>(),
            vec!["spiffe://test.local/ns/beta/sa/catalog"]
        );

        let slice = MeshSlice::from_gateway_config(&bearer, request.clone());
        assert_eq!(
            slice
                .node_waypoint_assertors
                .iter()
                .map(|assertor| assertor.spiffe_id.as_str())
                .collect::<Vec<_>>(),
            vec![waypoint_beta, waypoint_mixed],
            "the narrowed slice must carry the bearer-bound inventory, not re-widen from remaining workloads"
        );

        // Stream-local refilter: inventory is already present, so derivation
        // from destination-narrowed workloads is skipped. The carried field
        // must still drop identities the current bearer is not allowed to see.
        let mut already_filtered = bearer.clone();
        already_filtered
            .mesh
            .as_mut()
            .expect("mesh should remain")
            .node_waypoint_assertors = full_mesh.node_waypoint_assertors.clone();
        let refiltered = CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            &already_filtered,
            &request,
            &scope,
            Some(&HashSet::from(["beta".to_string()])),
        );
        let refiltered_ids: Vec<&str> = refiltered
            .mesh
            .as_ref()
            .expect("mesh should remain")
            .node_waypoint_assertors
            .iter()
            .map(|assertor| assertor.spiffe_id.as_str())
            .collect();
        assert_eq!(
            refiltered_ids,
            vec![waypoint_beta, waypoint_mixed],
            "refiltering a carried full-scope inventory must still apply the bearer bound"
        );
    }

    /// A namespace-less asserted identity cannot be proven inside a Single or
    /// Set CP scope, or against an explicit bearer `ns` bound. It may remain
    /// only for All / no-scope with no bearer.
    #[test]
    fn node_waypoint_asserted_identity_allowed_fails_closed_for_namespaceless() {
        use crate::identity::spiffe::SpiffeId;

        let namespaceless = SpiffeId::new("spiffe://test.local/sa/client")
            .expect("fixture SPIFFE ID should be valid");
        let namespaced = SpiffeId::new("spiffe://test.local/ns/alpha/sa/client")
            .expect("fixture SPIFFE ID should be valid");
        let single = CpScope::Single("alpha".to_string());
        let set = CpScope::Set(HashSet::from(["alpha".to_string(), "beta".to_string()]));
        let bearer = HashSet::from(["alpha".to_string()]);

        assert!(
            !CpGrpcServer::node_waypoint_asserted_identity_allowed(
                &namespaceless,
                Some(&single),
                None,
            ),
            "Single is a namespace-bounding scope; a namespace-less identity cannot be proven inside it"
        );
        assert!(
            !CpGrpcServer::node_waypoint_asserted_identity_allowed(
                &namespaceless,
                Some(&set),
                None,
            ),
            "Set is a namespace-bounding scope; a namespace-less identity cannot be proven inside it"
        );
        assert!(
            CpGrpcServer::node_waypoint_asserted_identity_allowed(
                &namespaceless,
                Some(&CpScope::All),
                None,
            ),
            "All with no bearer bound has no namespace boundary to prove against"
        );
        assert!(
            CpGrpcServer::node_waypoint_asserted_identity_allowed(&namespaceless, None, None),
            "no-scope with no bearer bound has no namespace boundary to prove against"
        );
        assert!(
            !CpGrpcServer::node_waypoint_asserted_identity_allowed(
                &namespaceless,
                Some(&CpScope::All),
                Some(&bearer),
            ),
            "an explicit bearer bound still requires a namespace that can be proven"
        );
        assert!(
            !CpGrpcServer::node_waypoint_asserted_identity_allowed(
                &namespaceless,
                None,
                Some(&bearer),
            ),
            "an explicit bearer bound still requires a namespace that can be proven"
        );
        assert!(
            !CpGrpcServer::node_waypoint_asserted_identity_allowed(
                &namespaceless,
                Some(&single),
                Some(&bearer),
            ),
            "Single plus a bearer bound must still fail closed for a namespace-less identity"
        );
        assert!(
            CpGrpcServer::node_waypoint_asserted_identity_allowed(&namespaced, Some(&single), None,),
            "a namespaced identity remains subject to the ordinary scope/bearer check"
        );
        assert!(
            CpGrpcServer::node_waypoint_asserted_identity_allowed(&namespaced, Some(&set), None),
            "a namespaced identity in a Set member remains allowed"
        );
        assert!(
            !CpGrpcServer::node_waypoint_asserted_identity_allowed(
                &namespaced,
                Some(&CpScope::Set(HashSet::from(["beta".to_string()]))),
                None,
            ),
            "a namespaced identity outside the Set is still rejected"
        );
    }

    /// Stream-local refilter must apply the same fail-closed rule: a carried
    /// namespace-less asserted identity is dropped under Single/Set (and under
    /// All when a bearer bound is present), and kept only for All/no-scope
    /// with no bearer.
    #[test]
    fn stream_local_refilter_fails_closed_for_namespaceless_asserted_identity() {
        use crate::identity::spiffe::SpiffeId;

        let waypoint = "spiffe://test.local/ns/ferrum-system/sa/node-waypoint";
        let namespaced = "spiffe://test.local/ns/alpha/sa/client";
        let namespaceless = "spiffe://test.local/sa/cluster-local";
        let carried = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                node_waypoint_assertors: vec![NodeWaypointAssertor {
                    spiffe_id: SpiffeId::new(waypoint)
                        .expect("fixture waypoint SPIFFE ID should be valid"),
                    asserts: vec![
                        SpiffeId::new(namespaced)
                            .expect("fixture namespaced SPIFFE ID should be valid"),
                        SpiffeId::new(namespaceless)
                            .expect("fixture namespaceless SPIFFE ID should be valid"),
                    ],
                }],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let request = MeshSliceRequest {
            namespace: "alpha".to_string(),
            ..MeshSliceRequest::default()
        };
        let asserted = |config: &GatewayConfig| -> Vec<String> {
            config
                .mesh
                .as_ref()
                .expect("mesh should remain")
                .node_waypoint_assertors
                .iter()
                .flat_map(|assertor| assertor.asserts.iter().map(|id| id.as_str().to_string()))
                .collect()
        };

        let single = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &carried,
            &request,
            &CpScope::Single("alpha".to_string()),
        );
        assert_eq!(
            asserted(&single),
            vec![namespaced],
            "stream-local refilter under Single must drop a namespace-less asserted identity"
        );

        let set = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &carried,
            &request,
            &CpScope::Set(HashSet::from(["alpha".to_string(), "beta".to_string()])),
        );
        assert_eq!(
            asserted(&set),
            vec![namespaced],
            "stream-local refilter under Set must drop a namespace-less asserted identity"
        );

        let all = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &carried,
            &request,
            &CpScope::All,
        );
        assert_eq!(
            asserted(&all),
            vec![namespaced, namespaceless],
            "stream-local refilter under All with no bearer may retain a namespace-less asserted identity"
        );

        let all_bearer = CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            &carried,
            &request,
            &CpScope::All,
            Some(&HashSet::from(["alpha".to_string()])),
        );
        assert_eq!(
            asserted(&all_bearer),
            vec![namespaced],
            "stream-local refilter under All with a bearer bound must drop a namespace-less asserted identity"
        );
    }

    /// Issue #3287 root finding: a NodeWaypoint deployed in `ferrum` captures
    /// direct plaintext for an enrolled pod in `payments`. The CP narrows
    /// `workloads` and `peer_authentications` to the subscription namespace, so
    /// without a dedicated inventory the `payments` STRICT PeerAuthentication
    /// never reaches the DP and the capture resolver defaults PERMISSIVE.
    ///
    /// Also pins the authorization boundary: an unauthorized namespace (outside
    /// the CP scope, or outside the bearer `ns` claim) contributes NOTHING, and a
    /// pod enrolled on a DIFFERENT NodeWaypoint is never carried.
    #[test]
    fn mesh_request_filter_carries_cross_namespace_node_waypoint_capture_inventory() {
        use crate::identity::spiffe::{SpiffeId, TrustDomain};
        use crate::modes::mesh::config::{MtlsMode, NodeWaypointEndpoint, Workload};
        use crate::modes::mesh::slice::MeshSlice;

        let this_waypoint = "spiffe://test.local/ns/ferrum/sa/node-waypoint-a";
        let other_waypoint = "spiffe://test.local/ns/ferrum/sa/node-waypoint-b";
        let workload = |namespace: &str, name: &str, waypoint: &str, address: &str| Workload {
            spiffe_id: SpiffeId::new(format!("spiffe://test.local/ns/{namespace}/sa/{name}"))
                .expect("fixture SPIFFE ID should be valid"),
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), name.to_string())]),
                namespace: Some(namespace.to_string()),
            },
            service_name: name.to_string(),
            service_namespace: None,
            addresses: vec![address.to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("test.local")
                .expect("fixture trust domain should be valid"),
            namespace: namespace.to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: Some(name.to_string()),
            pod_uid: None,
            node_waypoint: Some(NodeWaypointEndpoint {
                address: "10.0.0.1".to_string(),
                hbone_port: 15008,
                spiffe_id: SpiffeId::new(waypoint)
                    .expect("fixture waypoint SPIFFE ID should be valid"),
                node_name: None,
                node_uid: None,
                network: None,
                cluster: None,
            }),
            remote_provenance: false,
            mesh_transport: None,
        };
        let namespace_peer_auth = |namespace: &str, mode: MtlsMode| PeerAuthentication {
            name: format!("{namespace}-default"),
            namespace: namespace.to_string(),
            scope: PolicyScope::Namespace {
                namespace: namespace.to_string(),
            },
            mtls_mode: mode,
            port_overrides: HashMap::new(),
        };
        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                workloads: vec![
                    // Enrolled on THIS NodeWaypoint, in another namespace.
                    workload("payments", "ledger", this_waypoint, "10.244.1.7"),
                    // Enrolled on ANOTHER node's NodeWaypoint.
                    workload("payments", "reports", other_waypoint, "10.244.1.8"),
                    // Enrolled on THIS NodeWaypoint but in a namespace the
                    // restricted scopes below do not authorize.
                    workload("secrets", "vault", this_waypoint, "10.244.1.9"),
                ],
                peer_authentications: vec![
                    namespace_peer_auth("payments", MtlsMode::Strict),
                    namespace_peer_auth("secrets", MtlsMode::Strict),
                ],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let request = MeshSliceRequest {
            namespace: "ferrum".to_string(),
            workload_spiffe_id: Some(this_waypoint.to_string()),
            node_waypoint_capture_scoping: true,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
            ..MeshSliceRequest::default()
        };

        let filtered =
            CpGrpcServer::filter_config_to_mesh_request_for_scope(&config, &request, &CpScope::All);
        let mesh = filtered.mesh.as_ref().expect("mesh should remain");
        assert!(
            mesh.workloads.is_empty() && mesh.peer_authentications.is_empty(),
            "the ordinary namespace views must stay narrowed to `ferrum` — the inventory is the \
             ONLY channel, so this must not widen routing visibility"
        );
        assert_eq!(
            mesh.node_waypoint_capture_destinations
                .iter()
                .map(|workload| workload.service_name.as_str())
                .collect::<Vec<_>>(),
            vec!["ledger", "vault"],
            "only workloads enrolled on THIS NodeWaypoint may enter the capture inventory"
        );
        assert_eq!(
            mesh.node_waypoint_capture_peer_authentications
                .iter()
                .map(|policy| policy.namespace.as_str())
                .collect::<Vec<_>>(),
            vec!["payments", "secrets"],
            "each captured destination's own-namespace PeerAuthentication must be carried"
        );

        let slice = MeshSlice::from_gateway_config(&filtered, request.clone());
        assert_eq!(
            slice
                .node_waypoint_capture_destinations
                .iter()
                .map(|workload| workload.service_name.as_str())
                .collect::<Vec<_>>(),
            vec!["ledger", "vault"],
            "the narrowed slice must carry capture destinations that are no longer visible as \
             workloads"
        );
        assert_eq!(
            slice.node_waypoint_capture_peer_authentications.len(),
            2,
            "and the PeerAuthentication candidates applicable to them"
        );

        // A `Single`-scope CP is an authorization boundary for cross-namespace
        // evidence: only its own namespace may contribute, so a NodeWaypoint
        // subscribed as `ferrum` gets NOTHING here.
        let single = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &request,
            &CpScope::Single("ferrum".to_string()),
        );
        let single_mesh = single.mesh.as_ref().expect("mesh should remain");
        assert!(
            single_mesh.node_waypoint_capture_destinations.is_empty()
                && single_mesh
                    .node_waypoint_capture_peer_authentications
                    .is_empty(),
            "a single-namespace CP scope must not hand out other namespaces' pods or policy"
        );

        // An explicit bearer `ns` claim intersects the scope: `payments` is
        // authorized, `secrets` is not.
        let bearer = CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            &config,
            &request,
            &CpScope::Set(HashSet::from([
                "ferrum".to_string(),
                "payments".to_string(),
                "secrets".to_string(),
            ])),
            Some(&HashSet::from(["payments".to_string()])),
        );
        let bearer_mesh = bearer.mesh.as_ref().expect("mesh should remain");
        assert_eq!(
            bearer_mesh
                .node_waypoint_capture_destinations
                .iter()
                .map(|workload| workload.namespace.as_str())
                .collect::<Vec<_>>(),
            vec!["payments"],
            "an unauthorized namespace must be absent from the capture inventory"
        );
        assert_eq!(
            bearer_mesh
                .node_waypoint_capture_peer_authentications
                .iter()
                .map(|policy| policy.namespace.as_str())
                .collect::<Vec<_>>(),
            vec!["payments"],
            "and its policy must not ride along either"
        );

        // Without the flag the CP resolves no inventory at all.
        let mut unflagged_request = request;
        unflagged_request.node_waypoint_capture_scoping = false;
        let unflagged = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &unflagged_request,
            &CpScope::All,
        );
        let unflagged_mesh = unflagged.mesh.as_ref().expect("mesh should remain");
        assert!(
            unflagged_mesh.node_waypoint_capture_destinations.is_empty()
                && unflagged_mesh
                    .node_waypoint_capture_peer_authentications
                    .is_empty(),
            "a non-NodeWaypoint subscription must not receive the capture inventory"
        );
    }

    /// The CP must hand a NodeWaypoint the AuthorizationPolicy of every
    /// destination it captures for — resolved BEFORE `mesh_policies` is
    /// narrowed to the subscription namespace — on the dedicated capture field
    /// only, bounded by the same CP scope / bearer authorization as the
    /// destinations themselves, and preserved across an incremental refilter.
    /// Kept inline only because the CP filter seam is crate-private; the slice
    /// builder's exact per-destination narrowing is pinned in
    /// `tests/integration/mesh_node_waypoint_stream_scope_tests.rs`.
    #[test]
    fn mesh_request_filter_carries_capture_destination_authorization_policies() {
        use crate::identity::spiffe::{SpiffeId, TrustDomain};
        use crate::modes::mesh::config::{
            MeshPolicy, MeshRule, NodeWaypointEndpoint, PolicyAction, Workload,
        };

        let this_waypoint = "spiffe://test.local/ns/ferrum/sa/node-waypoint-a";
        let other_waypoint = "spiffe://test.local/ns/ferrum/sa/node-waypoint-b";
        let workload = |namespace: &str, name: &str, waypoint: &str, address: &str| Workload {
            spiffe_id: SpiffeId::new(format!("spiffe://test.local/ns/{namespace}/sa/{name}"))
                .expect("fixture SPIFFE ID should be valid"),
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), name.to_string())]),
                namespace: Some(namespace.to_string()),
            },
            service_name: name.to_string(),
            service_namespace: None,
            addresses: vec![address.to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("test.local")
                .expect("fixture trust domain should be valid"),
            namespace: namespace.to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: Some(name.to_string()),
            pod_uid: None,
            node_waypoint: Some(NodeWaypointEndpoint {
                address: "10.0.0.1".to_string(),
                hbone_port: 15008,
                spiffe_id: SpiffeId::new(waypoint)
                    .expect("fixture waypoint SPIFFE ID should be valid"),
                node_name: None,
                node_uid: None,
                network: None,
                cluster: None,
            }),
            remote_provenance: false,
            mesh_transport: None,
        };
        let policy = |namespace: &str, name: &str, scope: PolicyScope| MeshPolicy {
            name: name.to_string(),
            namespace: namespace.to_string(),
            scope,
            rules: vec![MeshRule {
                from: Vec::new(),
                to: Vec::new(),
                when: Vec::new(),
                request_principals: Vec::new(),
                not_request_principals: Vec::new(),
                source_negation: Default::default(),
                never_matches: false,
                action: PolicyAction::Deny,
            }],
        };
        let namespace_scope = |namespace: &str| PolicyScope::Namespace {
            namespace: namespace.to_string(),
        };
        let app_scope = |namespace: &str, app: &str| PolicyScope::WorkloadSelector {
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), app.to_string())]),
                namespace: Some(namespace.to_string()),
            },
        };
        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                workloads: vec![
                    // Enrolled on THIS NodeWaypoint, in another namespace.
                    workload("payments", "ledger", this_waypoint, "10.244.1.7"),
                    // Enrolled on ANOTHER node's NodeWaypoint.
                    workload("payments", "reports", other_waypoint, "10.244.1.8"),
                    // Enrolled on THIS NodeWaypoint, outside the bearer claim.
                    workload("secrets", "vault", this_waypoint, "10.244.1.9"),
                ],
                mesh_policies: vec![
                    policy("payments", "payments-deny", namespace_scope("payments")),
                    policy("payments", "ledger-deny", app_scope("payments", "ledger")),
                    policy("payments", "reports-deny", app_scope("payments", "reports")),
                    policy("secrets", "secrets-deny", namespace_scope("secrets")),
                    policy("inventory", "inventory-deny", namespace_scope("inventory")),
                    // A non-root owner cannot reach another namespace even with
                    // a mesh-wide scope.
                    policy("inventory", "inventory-mesh-wide", PolicyScope::MeshWide),
                    policy("istio-system", "root-deny", PolicyScope::MeshWide),
                ],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let request = MeshSliceRequest {
            namespace: "ferrum".to_string(),
            workload_spiffe_id: Some(this_waypoint.to_string()),
            node_waypoint_capture_scoping: true,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
            ..MeshSliceRequest::default()
        };
        let names = |policies: &[MeshPolicy]| {
            let mut names: Vec<String> =
                policies.iter().map(|policy| policy.name.clone()).collect();
            names.sort_unstable();
            names
        };

        let filtered =
            CpGrpcServer::filter_config_to_mesh_request_for_scope(&config, &request, &CpScope::All);
        let mesh = filtered.mesh.as_ref().expect("mesh should remain");
        assert_eq!(
            names(mesh.mesh_policies.as_slice()),
            vec!["root-deny".to_string()],
            "the ordinary AuthorizationPolicy view must stay narrowed to `ferrum` + root"
        );
        assert_eq!(
            names(mesh.node_waypoint_capture_mesh_policies.as_slice()),
            vec![
                "ledger-deny".to_string(),
                "payments-deny".to_string(),
                "reports-deny".to_string(),
                "root-deny".to_string(),
                "secrets-deny".to_string(),
            ],
            "the CP hop is namespace-level: owner = a captured destination's namespace or root"
        );

        // Incremental refilter of the stream-local config (whose
        // `mesh_policies` is already narrowed) must PRESERVE the inventory, not
        // recompute it from the narrowed view and drop every foreign policy.
        let refiltered = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &filtered,
            &request,
            &CpScope::All,
        );
        let refiltered_mesh = refiltered.mesh.as_ref().expect("mesh should remain");
        assert_eq!(
            refiltered_mesh.node_waypoint_capture_mesh_policies,
            mesh.node_waypoint_capture_mesh_policies,
            "a refilter must preserve the CP-resolved destination policy inventory"
        );
        assert_eq!(
            refiltered_mesh.node_waypoint_capture_destinations,
            mesh.node_waypoint_capture_destinations
        );

        // `Single`-scope CP: no cross-namespace destination, so no foreign
        // policy either.
        let single = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &request,
            &CpScope::Single("ferrum".to_string()),
        );
        let single_mesh = single.mesh.as_ref().expect("mesh should remain");
        assert!(single_mesh.node_waypoint_capture_mesh_policies.is_empty());

        // Explicit bearer `ns` claim: `secrets` is not authorized, so neither
        // its destination nor its policy rides.
        let bearer = CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            &config,
            &request,
            &CpScope::Set(HashSet::from([
                "ferrum".to_string(),
                "payments".to_string(),
                "secrets".to_string(),
            ])),
            Some(&HashSet::from(["payments".to_string()])),
        );
        let bearer_mesh = bearer.mesh.as_ref().expect("mesh should remain");
        assert!(
            bearer_mesh
                .node_waypoint_capture_mesh_policies
                .iter()
                .all(|policy| policy.namespace != "secrets"),
            "an unauthorized namespace's policy must not ride the capture inventory"
        );
        assert!(
            bearer_mesh
                .node_waypoint_capture_mesh_policies
                .iter()
                .any(|policy| policy.name == "payments-deny")
        );

        // Without the flag the CP resolves no inventory at all.
        let mut unflagged_request = request;
        unflagged_request.node_waypoint_capture_scoping = false;
        let unflagged = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &unflagged_request,
            &CpScope::All,
        );
        assert!(
            unflagged
                .mesh
                .as_ref()
                .expect("mesh should remain")
                .node_waypoint_capture_mesh_policies
                .is_empty()
        );
    }

    /// A capture inventory the CP resolved as EMPTY is a complete answer. A
    /// Sidecar egress import can keep a foreign workload in the ordinary
    /// routing view that the capture bearer bound withheld, while that
    /// namespace's AuthorizationPolicy is narrowed away; the slice builder must
    /// not rebuild a capture destination from that routing view and certify an
    /// incomplete policy set. When the bearer DOES authorize the namespace, the
    /// destination keeps its own DENY all the way through stream authorization
    /// — including when the CP filter ran without the workload identity (the
    /// xDS prefilter shape) and only the slice builder applies it.
    #[tokio::test]
    async fn capture_inventory_is_never_rebuilt_from_a_narrowed_routing_view() {
        use crate::identity::spiffe::{SpiffeId, TrustDomain};
        use crate::modes::mesh::config::{
            MeshPolicy, MeshRule, MeshSidecarEgress, NodeWaypointCaptureInventoryState,
            NodeWaypointEndpoint, PolicyAction, Workload,
        };
        use crate::modes::mesh::runtime::PolicyScopeCache;
        use crate::modes::mesh::slice::MeshSlice;
        use crate::plugins::Plugin;

        let this_waypoint = "spiffe://test.local/ns/ferrum/sa/node-waypoint-a";
        let ledger = Workload {
            spiffe_id: SpiffeId::new("spiffe://test.local/ns/payments/sa/ledger")
                .expect("fixture SPIFFE ID should be valid"),
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "ledger".to_string())]),
                namespace: Some("payments".to_string()),
            },
            service_name: "ledger".to_string(),
            service_namespace: None,
            addresses: vec!["10.244.1.7".to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("test.local")
                .expect("fixture trust domain should be valid"),
            namespace: "payments".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: Some("ledger".to_string()),
            pod_uid: None,
            node_waypoint: Some(NodeWaypointEndpoint {
                address: "10.0.0.1".to_string(),
                hbone_port: 15008,
                spiffe_id: SpiffeId::new(this_waypoint)
                    .expect("fixture waypoint SPIFFE ID should be valid"),
                node_name: None,
                node_uid: None,
                network: None,
                cluster: None,
            }),
            remote_provenance: false,
            mesh_transport: None,
        };
        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                workloads: vec![ledger.clone()],
                mesh_policies: vec![MeshPolicy {
                    name: "payments-deny".to_string(),
                    namespace: "payments".to_string(),
                    scope: PolicyScope::Namespace {
                        namespace: "payments".to_string(),
                    },
                    rules: vec![MeshRule {
                        action: PolicyAction::Deny,
                        ..MeshRule::default()
                    }],
                }],
                // A namespace-default Sidecar in `ferrum` importing `payments/*`
                // keeps `payments` workloads routable from the subscription.
                sidecars: vec![MeshSidecar {
                    name: "default".to_string(),
                    namespace: "ferrum".to_string(),
                    workload_selector: None,
                    egress_inherits_defaults: false,
                    egress: vec![MeshSidecarEgress {
                        hosts: vec!["payments/*".to_string()],
                        port: None,
                    }],
                    ingress_declared: false,
                    ingress: Vec::new(),
                    outbound_traffic_policy: None,
                }],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let request = MeshSliceRequest {
            namespace: "ferrum".to_string(),
            workload_spiffe_id: Some(this_waypoint.to_string()),
            enforce_sidecar_egress: true,
            node_waypoint_capture_scoping: true,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
            ..MeshSliceRequest::default()
        };

        // Bearer `ns` claim authorizes only `ferrum`: no capture destination,
        // however routable `payments/ledger` is.
        let ferrum_only = HashSet::from(["ferrum".to_string()]);
        let filtered = CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            &config,
            &request,
            &CpScope::All,
            Some(&ferrum_only),
        );
        let mesh = filtered.mesh.as_ref().expect("mesh should remain");
        assert_eq!(
            mesh.node_waypoint_capture_inventory_state,
            NodeWaypointCaptureInventoryState::Resolved
        );
        assert!(mesh.node_waypoint_capture_destinations.is_empty());
        let slice = MeshSlice::from_gateway_config(&filtered, request.clone());
        assert!(
            slice.node_waypoint_capture_destinations.is_empty(),
            "a destination the capture bearer bound withheld must not be rebuilt from the \
             routing view"
        );
        assert!(slice.node_waypoint_capture_mesh_policies.is_empty());

        // Incremental refilter of that stream-local config preserves the
        // complete-empty answer rather than rebuilding it.
        let refiltered = CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            &filtered,
            &request,
            &CpScope::All,
            Some(&ferrum_only),
        );
        assert!(
            MeshSlice::from_gateway_config(&refiltered, request.clone())
                .node_waypoint_capture_destinations
                .is_empty()
        );

        // A config narrowed for a NON-capture request cannot be turned into a
        // capture inventory later: empty and without completeness evidence.
        let mut non_capture = request.clone();
        non_capture.node_waypoint_capture_scoping = false;
        let narrowed = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &non_capture,
            &CpScope::All,
        );
        let rebuilt = MeshSlice::from_gateway_config(&narrowed, request.clone());
        assert!(rebuilt.node_waypoint_capture_destinations.is_empty());
        assert!(!rebuilt.node_waypoint_capture_mesh_policies_resolved);

        // Authorized namespace, filtered WITHOUT the identity (xDS prefilter
        // shape): the builder narrows the CP candidates to this NodeWaypoint and
        // the destination keeps its own DENY.
        let mut identity_less = request.clone();
        identity_less.workload_spiffe_id = None;
        let authorized = HashSet::from(["ferrum".to_string(), "payments".to_string()]);
        let filtered = CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            &config,
            &identity_less,
            &CpScope::All,
            Some(&authorized),
        );
        assert!(
            filtered
                .mesh
                .as_ref()
                .expect("mesh should remain")
                .mesh_policies
                .iter()
                .all(|policy| policy.name != "payments-deny"),
            "precondition: the ordinary view no longer carries the destination DENY"
        );
        let slice = MeshSlice::from_gateway_config(&filtered, request);
        assert_eq!(
            slice.node_waypoint_capture_destinations,
            vec![ledger.clone()]
        );
        assert!(slice.node_waypoint_capture_mesh_policies_resolved);
        assert!(
            slice
                .node_waypoint_capture_mesh_policies
                .iter()
                .any(|policy| policy.name == "payments-deny")
        );

        let plugin = crate::plugins::mesh::authz::MeshAuthz::new(&serde_json::json!({
            "mesh_slice": slice,
            "per_pod_policy_scoping": true,
        }))
        .expect("mesh_authz builds from the CP slice");
        let mut ctx = crate::plugins::StreamConnectionContext::new(
            "10.244.9.9".to_string(),
            "10.244.9.9".to_string(),
            "__mesh-nw-capture".to_string(),
            None,
            15006,
            crate::config::types::BackendScheme::Tcp,
            Arc::new(crate::ConsumerIndex::new(&[])),
        );
        ctx.node_waypoint_policy_scope = Some(Arc::new(PolicyScopeCache::from_workload(&ledger)));
        assert!(matches!(
            plugin.on_stream_connect(&mut ctx).await,
            crate::plugins::PluginResult::Reject {
                status_code: 403,
                ..
            }
        ));
    }

    #[test]
    fn mesh_request_filter_preserves_sidecar_admitted_cross_namespace_services() {
        use crate::modes::mesh::config::{
            AppProtocol, MeshDestinationRule, MeshService, MeshSidecar, MeshSidecarEgress,
            ServicePort,
        };
        use crate::modes::mesh::slice::MeshSlice;

        let service = |namespace: &str, name: &str| MeshService {
            name: name.to_string(),
            namespace: namespace.to_string(),
            ports: vec![ServicePort {
                port: 8080,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
                target_port: None,
            }],
            workloads: Vec::new(),
            protocol_overrides: Default::default(),
            cluster_ips: Vec::new(),
            uid: None,
            allow_path_parameters: false,
        };
        let destination_rule = |namespace: &str, name: &str, host: &str| MeshDestinationRule {
            name: name.to_string(),
            namespace: namespace.to_string(),
            host: host.to_string(),
            traffic_policy: None,
            port_level_settings: Default::default(),
            subsets: Vec::new(),
            export_to: vec!["*".to_string()],
        };
        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                istio_root_namespace: "mesh-root".to_string(),
                sidecars: vec![MeshSidecar {
                    name: "beta-egress".to_string(),
                    namespace: "alpha".to_string(),
                    workload_selector: None,
                    egress_inherits_defaults: false,
                    egress: vec![MeshSidecarEgress {
                        hosts: vec!["beta/*".to_string()],
                        port: None,
                    }],
                    ingress_declared: false,
                    ingress: Vec::new(),
                    outbound_traffic_policy: None,
                }],
                services: vec![
                    service("alpha", "reviews"),
                    service("beta", "checkout"),
                    service("beta", "catalog"),
                    service("gamma", "payments"),
                ],
                destination_rules: vec![
                    destination_rule("alpha", "alpha-reviews-dr", "reviews"),
                    destination_rule("beta", "beta-checkout-dr", "checkout"),
                    destination_rule(
                        "mesh-root",
                        "root-catalog-dr",
                        "catalog.beta.svc.cluster.local",
                    ),
                    destination_rule("gamma", "gamma-payments-dr", "payments"),
                ],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let request = MeshSliceRequest {
            namespace: "alpha".to_string(),
            enforce_sidecar_egress: true,
            ..MeshSliceRequest::default()
        };

        let filtered = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &request,
            &CpScope::Single("alpha".to_string()),
        );
        let mesh = filtered.mesh.as_ref().expect("mesh should remain");

        assert!(
            mesh.services
                .iter()
                .any(|service| service.namespace == "beta" && service.name == "checkout"),
            "sidecar-admitted beta service must survive the prefilter"
        );
        assert!(
            !mesh
                .services
                .iter()
                .any(|service| service.namespace == "gamma"),
            "unadmitted gamma service must still be dropped before slicing"
        );
        assert!(
            mesh.destination_rules
                .iter()
                .any(|rule| rule.name == "beta-checkout-dr"),
            "sidecar-admitted beta DestinationRule must survive the prefilter"
        );
        assert!(
            mesh.destination_rules
                .iter()
                .any(|rule| rule.name == "root-catalog-dr"),
            "the configured root fallback must survive independently of the Sidecar's imported namespaces"
        );
        assert!(
            !mesh
                .destination_rules
                .iter()
                .any(|rule| rule.name == "gamma-payments-dr"),
            "unadmitted gamma DestinationRule must still be dropped before slicing"
        );

        let mut alpha_only_scope = HashSet::new();
        alpha_only_scope.insert("alpha".to_string());
        let alpha_only = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &request,
            &CpScope::Set(alpha_only_scope),
        );
        let alpha_only_mesh = alpha_only.mesh.as_ref().expect("mesh should remain");
        assert!(
            !alpha_only_mesh
                .services
                .iter()
                .any(|service| service.namespace == "beta"),
            "explicit Set scope must not serialize sidecar-visible namespaces outside FERRUM_CP_NAMESPACES"
        );
        assert!(
            !alpha_only_mesh
                .destination_rules
                .iter()
                .any(|rule| rule.namespace == "beta"),
            "explicit Set scope must not serialize sidecar-visible DestinationRules outside FERRUM_CP_NAMESPACES"
        );

        let slice = MeshSlice::from_gateway_config(&filtered, request);
        assert_eq!(slice.services.len(), 2);
        assert!(
            slice
                .services
                .iter()
                .all(|service| service.namespace == "beta")
        );
        assert!(
            slice
                .services
                .iter()
                .any(|service| service.name == "checkout")
        );
        assert!(
            slice
                .services
                .iter()
                .any(|service| service.name == "catalog")
        );
        let admitted_rule_names: HashSet<_> = slice
            .destination_rules
            .iter()
            .map(|rule| rule.name.as_str())
            .collect();
        assert_eq!(
            admitted_rule_names,
            HashSet::from(["beta-checkout-dr", "root-catalog-dr"])
        );
    }

    #[test]
    fn multi_scope_filter_preserves_namespace_scoped_multicluster_config() {
        use crate::modes::mesh::config::{EastWestGateway, MultiClusterConfig, RemoteCluster};

        let mut set = HashSet::new();
        set.insert("ns-a".to_string());
        set.insert("ns-b".to_string());
        let config = GatewayConfig {
            trust_bundles: Some(Box::new(test_trust_bundles())),
            mesh: Some(Box::new(MeshConfig {
                trust_bundles: Some(test_trust_bundles()),
                multi_cluster: Some(MultiClusterConfig {
                    local_cluster: Some("local".to_string()),
                    federation_endpoint: Some("https://federation.example.test".to_string()),
                    remote_clusters: vec![RemoteCluster {
                        name: "remote".to_string(),
                        trust_domain: crate::identity::TrustDomain::new("remote.test")
                            .expect("test trust domain should be valid"),
                        network: Some("remote-net".to_string()),
                        control_plane_url: Some("https://remote-cp.example.test".to_string()),
                        federation_endpoint: Some("https://remote-fed.example.test".to_string()),
                        discovery_credential_ref: None,
                    }],
                    east_west_gateways: vec![
                        EastWestGateway {
                            name: "ewa".to_string(),
                            namespace: "ns-a".to_string(),
                            host: "ewa.example.test".to_string(),
                            port: 15443,
                            sni_hosts: vec!["*.ns-a.remote.test".to_string()],
                            trust_domain: Some(
                                crate::identity::TrustDomain::new("ns-a.test")
                                    .expect("test trust domain should be valid"),
                            ),
                            network: Some("net-a".to_string()),
                        },
                        EastWestGateway {
                            name: "ewb".to_string(),
                            namespace: "ns-b".to_string(),
                            host: "ewb.example.test".to_string(),
                            port: 15443,
                            sni_hosts: vec!["*.ns-b.remote.test".to_string()],
                            trust_domain: None,
                            network: Some("net-b".to_string()),
                        },
                    ],
                }),
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let request = MeshSliceRequest {
            namespace: "ns-a".to_string(),
            ..MeshSliceRequest::default()
        };

        let filtered = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &config,
            &request,
            &CpScope::Set(set),
        );
        let mesh = filtered.mesh.expect("mesh should remain");
        let multi_cluster = mesh
            .multi_cluster
            .expect("namespace-scoped multicluster metadata should remain");

        assert!(filtered.trust_bundles.is_none());
        assert!(mesh.trust_bundles.is_none());
        assert_eq!(multi_cluster.local_cluster.as_deref(), Some("local"));
        assert_eq!(multi_cluster.remote_clusters.len(), 1);
        assert_eq!(multi_cluster.east_west_gateways.len(), 1);
        assert_eq!(multi_cluster.east_west_gateways[0].namespace, "ns-a");
        assert_eq!(multi_cluster.east_west_gateways[0].name, "ewa");
    }

    #[test]
    fn namespace_filter_keeps_granted_cross_namespace_frontend_tls_secret_sources() {
        use crate::config::types::*;

        let config = GatewayConfig {
            version: CURRENT_CONFIG_VERSION.to_string(),
            loaded_at: UtcTimestamp::now(),
            frontend_tls_cert_path: Some("k8s://ns-b/gateway-cert#tls.crt".to_string()),
            frontend_tls_key_path: Some("k8s://ns-b/gateway-cert#tls.key".to_string()),
            frontend_tls_source_namespace: Some("ns-a".to_string()),
            ..Default::default()
        };

        let filtered = CpGrpcServer::filter_config_to_namespace(&config, "ns-a");
        assert_eq!(
            filtered.frontend_tls_cert_path.as_deref(),
            Some("k8s://ns-b/gateway-cert#tls.crt")
        );
        assert_eq!(
            filtered.frontend_tls_key_path.as_deref(),
            Some("k8s://ns-b/gateway-cert#tls.key")
        );
    }

    #[test]
    fn namespace_filter_projects_namespace_scoped_gateway_frontend_tls_sources() {
        use crate::config::types::*;

        let config = GatewayConfig {
            version: CURRENT_CONFIG_VERSION.to_string(),
            loaded_at: UtcTimestamp::now(),
            frontend_tls_cert_path: Some("k8s://ns-a/gateway-cert#tls.crt".to_string()),
            frontend_tls_key_path: Some("k8s://ns-a/gateway-cert#tls.key".to_string()),
            frontend_tls_source_namespace: Some("ns-a".to_string()),
            frontend_tls_certificate_sources: vec![
                FrontendTlsCertificateSource {
                    namespace: "ns-a".to_string(),
                    cert_path: "k8s://ns-a/gateway-cert#tls.crt".to_string(),
                    key_path: "k8s://ns-a/gateway-cert#tls.key".to_string(),
                    ..Default::default()
                },
                FrontendTlsCertificateSource {
                    namespace: "ns-b".to_string(),
                    cert_path: "k8s://ns-b/gateway-cert#tls.crt".to_string(),
                    key_path: "k8s://ns-b/gateway-cert#tls.key".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let filtered = CpGrpcServer::filter_config_to_namespace(&config, "ns-b");
        assert_eq!(
            filtered.frontend_tls_cert_path.as_deref(),
            Some("k8s://ns-b/gateway-cert#tls.crt")
        );
        assert_eq!(
            filtered.frontend_tls_key_path.as_deref(),
            Some("k8s://ns-b/gateway-cert#tls.key")
        );
        assert_eq!(
            filtered.frontend_tls_source_namespace.as_deref(),
            Some("ns-b")
        );
        // The whole set the subscribing namespace owns is retained — a
        // namespace is not a one-certificate slot (#3268) — and every other
        // namespace's entries are gone before the snapshot leaves the CP.
        assert_eq!(filtered.frontend_tls_certificate_sources.len(), 1);
        assert_eq!(
            filtered.frontend_tls_certificate_sources[0].namespace,
            "ns-b"
        );
        assert!(filtered.frontend_tls_certificate_sources[0].default_certificate);
    }

    #[test]
    fn namespace_filter_strips_foreign_gateway_frontend_tls_sources() {
        use crate::config::types::*;

        let config = GatewayConfig {
            version: CURRENT_CONFIG_VERSION.to_string(),
            loaded_at: UtcTimestamp::now(),
            frontend_tls_cert_path: Some("k8s://ns-b/gateway-cert#tls.crt".to_string()),
            frontend_tls_key_path: Some("k8s://ns-b/gateway-cert#tls.key".to_string()),
            frontend_tls_source_namespace: Some("ns-b".to_string()),
            ..Default::default()
        };

        let filtered = CpGrpcServer::filter_config_to_namespace(&config, "ns-a");
        assert_eq!(filtered.frontend_tls_cert_path, None);
        assert_eq!(filtered.frontend_tls_key_path, None);
        assert_eq!(filtered.frontend_tls_source_namespace, None);
    }

    #[test]
    fn namespace_filter_does_not_leak_gamma_foreign_parent_service_metadata() {
        use crate::config::types::*;
        use crate::modes::mesh::config::{
            AppProtocol, MeshConfig, MeshService, MeshVirtualServiceHttpRoutes, ServicePort,
        };

        let config = GatewayConfig {
            version: CURRENT_CONFIG_VERSION.to_string(),
            loaded_at: UtcTimestamp::now(),
            mesh: Some(Box::new(MeshConfig {
                services: vec![
                    MeshService {
                        name: "reviews".to_string(),
                        namespace: "default".to_string(),
                        cluster_ips: vec!["10.96.0.20".to_string()],
                        ports: vec![ServicePort {
                            name: Some("http".to_string()),
                            port: 8080,
                            protocol: AppProtocol::Http,
                            target_port: None,
                        }],
                        workloads: Vec::new(),
                        protocol_overrides: HashMap::new(),
                        uid: None,
                        allow_path_parameters: false,
                    },
                    MeshService {
                        name: "local-svc".to_string(),
                        namespace: "clients".to_string(),
                        cluster_ips: vec!["10.96.0.30".to_string()],
                        ports: vec![ServicePort {
                            name: Some("http".to_string()),
                            port: 8080,
                            protocol: AppProtocol::Http,
                            target_port: None,
                        }],
                        workloads: Vec::new(),
                        protocol_overrides: HashMap::new(),
                        uid: None,
                        allow_path_parameters: false,
                    },
                ],
                virtual_service_http_routes: vec![MeshVirtualServiceHttpRoutes {
                    name: "gamma_default_reviews".to_string(),
                    namespace: "clients".to_string(),
                    export_to: vec![".".to_string()],
                    proxy_ids: vec!["istio-vs-gamma_service-clients-default-reviews".to_string()],
                    authorized_cross_namespace_targets: Vec::new(),
                }],
                ..Default::default()
            })),
            ..Default::default()
        };
        assert_eq!(
            crate::modes::mesh::config::gamma_binding_service_key("gamma_default_reviews"),
            Some(("default", "reviews")),
            "fixture must exercise the real GAMMA binding name format"
        );

        // Ordinary ConfigSync namespace filtering (`sidecar_http_routes == false`,
        // `node_waypoint_http_routes == false`) must NEVER retain the foreign
        // GAMMA parent Service or serialize its ClusterIP/ports onto the wire.
        let filtered = CpGrpcServer::filter_config_to_namespace(&config, "clients");
        let mesh = filtered.mesh.as_deref().expect("mesh retained");
        assert!(
            mesh.services
                .iter()
                .all(|svc| svc.namespace == "clients" && svc.name != "reviews"),
            "ordinary ConfigSync snapshot must not leak foreign GAMMA parent Service: {:?}",
            mesh.services
        );
        let wire_json =
            CpGrpcServer::config_json_for_dp(filtered).expect("ConfigSync snapshot serializes");
        assert!(
            !wire_json.contains("10.96.0.20"),
            "ordinary ConfigSync JSON must not serialize foreign parent ClusterIP: {wire_json}"
        );
    }

    #[test]
    fn config_sync_projection_strips_coexisting_custom_domain_gamma_while_mesh_preserves_both() {
        let obj = |kind: &str, api_version: &str, ns: &str, name: &str, spec: serde_json::Value| {
            serde_json::from_value::<crate::config_sources::k8s::K8sObject>(serde_json::json!({
                "apiVersion": api_version,
                "kind": kind,
                "metadata": { "name": name, "namespace": ns },
                "spec": spec
            }))
            .expect("valid K8sObject")
        };
        let reviews_fqdn = "reviews.default.svc.example.org";
        let ratings_fqdn = "ratings.default.svc.example.org";
        let objects = vec![
            obj(
                "Service",
                "v1",
                "default",
                "reviews",
                serde_json::json!({
                    "selector": { "app": "reviews" },
                    "ports": [{ "name": "http", "port": 8080, "protocol": "TCP" }]
                }),
            ),
            obj(
                "Service",
                "v1",
                "default",
                "ratings",
                serde_json::json!({
                    "selector": { "app": "ratings" },
                    "ports": [{ "name": "http", "port": 8080, "protocol": "TCP" }]
                }),
            ),
            obj(
                "VirtualService",
                "networking.istio.io/v1",
                "default",
                "reviews-private-vs",
                serde_json::json!({
                    "hosts": [reviews_fqdn],
                    "exportTo": ["."],
                    "http": [{
                        "route": [{ "destination": { "host": ratings_fqdn, "port": { "number": 8080 } } }]
                    }]
                }),
            ),
            obj(
                "HTTPRoute",
                "gateway.networking.k8s.io/v1",
                "default",
                "reviews-gamma",
                serde_json::json!({
                    "parentRefs": [{ "group": "", "kind": "Service", "name": "reviews" }],
                    "rules": [{
                        "matches": [{ "path": { "type": "PathPrefix", "value": "/gamma" } }],
                        "backendRefs": [
                            { "name": "reviews", "port": 8080, "weight": 80 },
                            { "name": "ratings", "port": 8080, "weight": 20 }
                        ]
                    }]
                }),
            ),
        ];
        let options = crate::config_sources::k8s::K8sTranslationOptions::new(
            "default".to_string(),
            crate::identity::TrustDomain::new("example.org").expect("valid trust domain"),
        )
        .with_cluster_domain("example.org".to_string());
        let mut translated = crate::config_sources::k8s::translate_k8s_objects(&objects, options)
            .expect("custom-domain translation succeeds");
        translated.config.normalize_fields();
        translated
            .config
            .validate_unique_listen_paths_with_cluster_domain("example.org")
            .expect(
                "CP snapshot with custom-domain GAMMA + private VS validates under example.org",
            );

        // Precondition: capture concrete GAMMA and VirtualService IDs (proxies,
        // bindings, dispatch plugin, weighted upstream) before projection.
        let gamma_proxy_id = translated
            .config
            .proxies
            .iter()
            .find(|p| crate::modes::mesh::config::is_gamma_http_route_proxy_id(&p.id))
            .map(|p| p.id.clone())
            .expect("CP snapshot must retain producer GAMMA proxy for MeshSubscribe/xDS");
        let vs_proxy_id = translated
            .config
            .proxies
            .iter()
            .find(|p| {
                crate::modes::mesh::config::is_virtual_service_http_route_proxy_id(&p.id)
                    && !crate::modes::mesh::config::is_gamma_http_route_proxy_id(&p.id)
            })
            .map(|p| p.id.clone())
            .expect("CP snapshot must retain namespace-private VirtualService proxy");
        let gamma_dispatch_plugin_id = translated
            .config
            .plugin_configs
            .iter()
            .find(|p| {
                p.plugin_name == "mesh_route_dispatch"
                    && p.proxy_id.as_deref() == Some(gamma_proxy_id.as_str())
            })
            .map(|p| p.id.clone())
            .expect("GAMMA proxy must own a mesh_route_dispatch plugin");
        let gamma_weighted_upstream_id = translated
            .config
            .upstreams
            .iter()
            .find(|u| {
                u.id.starts_with(crate::modes::mesh::config::GAMMA_ROUTE_UPSTREAM_ID_PREFIX)
            })
            .map(|u| u.id.clone())
            .expect("GAMMA proxy must own a weighted-split upstream");
        let cp_mesh = translated.config.mesh.as_deref().expect("CP mesh");
        let gamma_binding_name = cp_mesh
            .virtual_service_http_routes
            .iter()
            .find(|b| b.proxy_ids.contains(&gamma_proxy_id))
            .map(|b| b.name.clone())
            .expect("CP mesh must contain producer GAMMA route binding");
        let vs_binding_name = cp_mesh
            .virtual_service_http_routes
            .iter()
            .find(|b| b.proxy_ids.contains(&vs_proxy_id))
            .map(|b| b.name.clone())
            .expect("CP mesh must contain VirtualService route binding");

        // MeshSubscribe slice AND decoded xDS HttpRoutesCarrier both preserve
        // BOTH routes on the custom `example.org` domain.
        let mesh_req = MeshSliceRequest {
            namespace: "default".to_string(),
            cluster_domain: "example.org".to_string(),
            sidecar_http_routes: true,
            ..MeshSliceRequest::default()
        };
        let mesh_filtered = CpGrpcServer::filter_config_to_mesh_request_for_scope(
            &translated.config,
            &mesh_req,
            &CpScope::All,
        );
        let slice =
            crate::modes::mesh::slice::MeshSlice::from_gateway_config(&mesh_filtered, mesh_req);
        let slice_proxy_ids: Vec<&str> = slice
            .http_routes
            .proxies
            .iter()
            .filter_map(|p| p.get("id").and_then(serde_json::Value::as_str))
            .collect();
        assert!(
            slice_proxy_ids.contains(&gamma_proxy_id.as_str())
                && slice_proxy_ids.contains(&vs_proxy_id.as_str()),
            "custom-domain MeshSubscribe slice must carry both GAMMA and VS routes: {slice_proxy_ids:?}"
        );
        let xds_carrier = crate::xds::carrier::build_slice_carriers(&slice)
            .into_iter()
            .find(|c| matches!(c, crate::xds::carrier::MeshSliceCarrier::HttpRoutes(_)))
            .expect("xDS HttpRoutesCarrier must be emitted");
        let encoded_xds = xds_carrier.encode_value().expect("encode xDS carrier");
        let decoded_http_routes = match crate::xds::carrier::MeshSliceCarrier::decode(
            xds_carrier.type_url(),
            &encoded_xds,
        )
        .expect("decode xDS carrier")
        .expect("recognized HttpRoutesCarrier")
        {
            crate::xds::carrier::MeshSliceCarrier::HttpRoutes(routes) => routes,
            other => panic!("expected HttpRoutesCarrier, got {other:?}"),
        };
        let xds_proxy_ids: Vec<&str> = decoded_http_routes
            .proxies
            .iter()
            .filter_map(|p| p.get("id").and_then(serde_json::Value::as_str))
            .collect();
        assert!(
            xds_proxy_ids.contains(&gamma_proxy_id.as_str())
                && xds_proxy_ids.contains(&vs_proxy_id.as_str()),
            "decoded xDS HttpRoutesCarrier must carry both GAMMA and VS routes: {xds_proxy_ids:?}"
        );

        // Ordinary ConfigSync DP projection strips the coexisting producer GAMMA
        // proxy, its dispatch plugin, its exclusive weighted upstream, and its
        // mesh route binding, while preserving the VirtualService and its binding.
        let filtered = CpGrpcServer::filter_config_to_namespace(&translated.config, "default");
        let wire_json =
            CpGrpcServer::config_json_for_dp(filtered).expect("ConfigSync snapshot serializes");
        let dp_config: GatewayConfig =
            serde_json::from_str(&wire_json).expect("ConfigSync JSON deserializes cleanly");
        assert!(
            !dp_config.proxies.iter().any(|p| p.id == gamma_proxy_id),
            "ConfigSync DP snapshot must strip coexisting producer GAMMA proxy"
        );
        assert!(
            dp_config.proxies.iter().any(|p| p.id == vs_proxy_id),
            "ConfigSync DP snapshot must retain the namespace-private VirtualService proxy"
        );
        assert!(
            !dp_config.plugin_configs.iter().any(|p| {
                p.id == gamma_dispatch_plugin_id
                    || p.proxy_id.as_deref() == Some(gamma_proxy_id.as_str())
            }),
            "ConfigSync DP snapshot must drop GAMMA's dispatch plugin"
        );
        assert!(
            !dp_config
                .upstreams
                .iter()
                .any(|u| u.id == gamma_weighted_upstream_id),
            "ConfigSync DP snapshot must drop GAMMA's exclusively owned weighted upstream"
        );
        let dp_mesh = dp_config.mesh.as_deref().expect("DP mesh retained");
        assert!(
            !dp_mesh
                .virtual_service_http_routes
                .iter()
                .any(|b| b.name == gamma_binding_name || b.proxy_ids.contains(&gamma_proxy_id)),
            "ConfigSync DP snapshot must not retain a dangling GAMMA route binding: {:?}",
            dp_mesh.virtual_service_http_routes
        );
        assert!(
            dp_mesh
                .virtual_service_http_routes
                .iter()
                .any(|b| b.name == vs_binding_name && b.proxy_ids.contains(&vs_proxy_id)),
            "ConfigSync DP snapshot must preserve the VirtualService route binding: {:?}",
            dp_mesh.virtual_service_http_routes
        );
        dp_config.validate_unique_listen_paths().expect(
            "ConfigSync DP snapshot must pass default cluster.local unique listen-path validation",
        );
        dp_config
            .validate_plugin_references()
            .expect("ConfigSync DP snapshot must have no dangling plugin references");
        dp_config
            .validate_upstream_references()
            .expect("ConfigSync DP snapshot must have no dangling upstream references");
    }
}
