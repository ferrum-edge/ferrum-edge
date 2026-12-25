use crate::fips::approved::Sha256;
use arc_swap::ArcSwap;
use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tracing::{debug, warn};

use super::admission::{
    XdsAdmissionController, XdsAdmissionLimits, XdsAdmissionRejection, XdsStreamPermit,
    authenticated_principal_key, redacted_identifier, xds_state_key,
};
use super::bounded_xds_log_value;
use super::nonce::{AckOutcome, XdsNonceTracker};
use super::proto::aggregated_discovery_service_server::{
    AggregatedDiscoveryService, AggregatedDiscoveryServiceServer,
};
use super::proto::{
    ControlPlane, DeltaDiscoveryRequest, DeltaDiscoveryResponse, DiscoveryRequest,
    DiscoveryResponse,
};
use super::snapshot::{XdsConfigFingerprint, XdsResource, XdsSnapshot, XdsSnapshotCache};
use super::translator::{translate_mesh_slice_to_snapshot, xds_type_url_log_label};
use crate::FERRUM_VERSION;
use crate::config::incremental_apply::apply_incremental_to_config_snapshot;
use crate::config::types::GatewayConfig;
use crate::grpc::auth::{
    AllowedNamespaces, AuthorizedResponseStream, DEFAULT_GRPC_MAX_STREAM_LIFETIME_SECONDS,
    GrpcAudiencePolicy, StreamAuthSurface, StreamAuthorizationLease, VerifiedGrpcIdentity,
};
use crate::grpc::cp_server::{CpGrpcServer, CpScope, NamespaceBroadcasts};
use crate::grpc::cp_trust::{CpDpVerifier, CpDpVerifierStore, CpGrpcConnectInfo};
use crate::grpc::proto::ConfigUpdate;
use crate::modes::mesh::slice::{MeshSlice, MeshSliceRequest};
use crate::xds::carrier::XdsNodeScoping;

/// Defence-in-depth cap on distinct subscribed type URLs per stream.
///
/// Unreachable today: `ensure_supported_type_url` runs first and admits only
/// the fixed `XDS_TYPE_URLS` set, which the assert below keeps under this cap.
/// It bounds per-stream state if that admission is ever widened.
const MAX_SUBSCRIPTIONS_PER_STREAM: usize = 32;
const _: () = assert!(super::translator::XDS_TYPE_URLS.len() <= MAX_SUBSCRIPTIONS_PER_STREAM);
const MAX_RESOURCE_NAMES_PER_REQUEST: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct XdsSubscription {
    node_id: String,
    type_url: String,
    resource_names: Vec<String>,
    wildcard: bool,
}

#[derive(Clone)]
struct XdsStreamConfig {
    config: GatewayConfig,
    fingerprint: XdsConfigFingerprint,
}

impl XdsStreamConfig {
    fn new(config: GatewayConfig) -> Self {
        let fingerprint = config_fingerprint(&config);
        Self {
            config,
            fingerprint,
        }
    }

    fn apply_update(&mut self, update: &ConfigUpdate) -> bool {
        if !XdsAdsServer::apply_update_to_stream_config(&mut self.config, update) {
            return false;
        }
        self.fingerprint = config_fingerprint(&self.config);
        true
    }
}

/// What one ADS stream learned from its client's `Node.metadata`: the workload
/// identity, the waypoint name, and the negotiated capabilities.
///
/// Owned by the SotW/Delta stream task, never by a map keyed by node: two
/// streams of one node can overlap (an old and a new data plane during a
/// rollout, a reconnect racing its predecessor's teardown, SotW beside Delta),
/// and each must keep the wire contract it declared itself (issue #8088).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct XdsStreamNodeMetadata {
    /// Needed for Sidecar narrowing and the un-narrowed local-inbound-service
    /// view when `Node.id` is not a SPIFFE id.
    workload_spiffe_id: Option<String>,
    waypoint_name: Option<String>,
    /// One value rather than parallel booleans: the flags select different
    /// inventories and wire shapes, so applying some and dropping others would
    /// serve a slice this data plane did not ask for.
    scoping: XdsNodeScoping,
}

impl From<crate::xds::carrier::XdsNodeMetadata> for XdsStreamNodeMetadata {
    fn from(metadata: crate::xds::carrier::XdsNodeMetadata) -> Self {
        let scoping = XdsNodeScoping::from(&metadata);
        Self {
            workload_spiffe_id: metadata
                .workload_spiffe_id
                .filter(|value| !value.trim().is_empty()),
            waypoint_name: metadata
                .waypoint_name
                .filter(|value| !value.trim().is_empty()),
            scoping,
        }
    }
}

/// The per-stream inputs every ADS response is built from.
#[derive(Clone, Copy)]
struct XdsStreamContext<'a> {
    /// [`xds_snapshot_cache_key`] of this stream.
    cache_key: &'a str,
    /// This stream's own key in the shared nonce tracker.
    nonce_key: &'a str,
    node_id: &'a str,
    metadata: &'a XdsStreamNodeMetadata,
}

#[cfg(test)]
impl<'a> XdsStreamContext<'a> {
    fn for_test_node(node_id: &'a str, metadata: &'a XdsStreamNodeMetadata) -> Self {
        Self {
            cache_key: node_id,
            nonce_key: node_id,
            node_id,
            metadata,
        }
    }
}

/// Snapshot cache key: the node state key (the tenant and principal boundary)
/// plus everything the stream declared that shapes its snapshot.
///
/// Streams with equal inputs share one cached snapshot, so a large fleet pays
/// for one per node and capability set, not one per stream. The exhaustive
/// destructuring makes a new capability flag a compile error here until it is
/// part of the key.
fn xds_snapshot_cache_key(state_key: &str, metadata: &XdsStreamNodeMetadata) -> String {
    let XdsStreamNodeMetadata {
        workload_spiffe_id,
        waypoint_name,
        scoping:
            XdsNodeScoping {
                ambient_udp_source_scoping,
                node_waypoint_capture_scoping,
                sidecar_http_routes,
                service_waypoint_http_routes,
                service_waypoint_l7_termination,
                egress_admitted_workload_import,
            },
    } = metadata;
    let mut hasher = Sha256::new();
    for value in [
        Some(state_key),
        workload_spiffe_id.as_deref(),
        waypoint_name.as_deref(),
    ] {
        // Presence and length prefixes keep client-supplied values from
        // running into each other.
        hasher.update([u8::from(value.is_some())]);
        let value = value.unwrap_or_default();
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    hasher.update([
        u8::from(*ambient_udp_source_scoping),
        u8::from(*node_waypoint_capture_scoping),
        u8::from(*sidecar_http_routes),
        u8::from(*service_waypoint_http_routes),
        u8::from(*service_waypoint_l7_termination),
        u8::from(*egress_admitted_workload_import),
    ]);
    hex::encode(hasher.finalize())
}

/// One event that may change an ADS stream's config.
enum XdsStreamUpdate {
    /// The stream's namespace was published: rebuild from the shared config.
    Wake,
    /// The change itself, for a server without per-namespace broadcasts.
    Payload(ConfigUpdate),
}

/// Where one ADS stream learns of config changes.
enum XdsUpdateReceiver {
    /// Payload-free wake-ups of the stream's own namespace (issue #8280).
    Wakes(broadcast::Receiver<()>),
    Payloads(broadcast::Receiver<ConfigUpdate>),
}

impl XdsUpdateReceiver {
    /// Cancel-safe, like [`broadcast::Receiver::recv`].
    async fn recv(&mut self) -> Result<XdsStreamUpdate, broadcast::error::RecvError> {
        match self {
            Self::Wakes(wakes) => wakes.recv().await.map(|()| XdsStreamUpdate::Wake),
            Self::Payloads(updates) => updates.recv().await.map(XdsStreamUpdate::Payload),
        }
    }

    fn try_recv(&mut self) -> Result<XdsStreamUpdate, broadcast::error::TryRecvError> {
        match self {
            Self::Wakes(wakes) => wakes.try_recv().map(|()| XdsStreamUpdate::Wake),
            Self::Payloads(updates) => updates.try_recv().map(XdsStreamUpdate::Payload),
        }
    }
}

/// Envoy ADS implementation for Phase B.
#[derive(Clone)]
pub struct XdsAdsServer {
    config: Arc<ArcSwap<GatewayConfig>>,
    update_tx: broadcast::Sender<ConfigUpdate>,
    namespace_broadcasts: Option<Arc<NamespaceBroadcasts>>,
    /// Shared with the ConfigSync and mesh servers so ADS enforces the same
    /// namespace-bound verification credentials, not a second authorization
    /// source (advisory GHSA-3f2j-wwqw-grmg).
    verifier: Arc<CpDpVerifierStore>,
    max_stream_lifetime: Duration,
    expected_issuer: String,
    namespace: String,
    scope: CpScope,
    require_ns_claim: bool,
    stream_channel_capacity: usize,
    snapshot_cache: Arc<XdsSnapshotCache>,
    nonce_tracker: Arc<XdsNonceTracker>,
    /// Source of the per-stream `nonce_tracker` keys. xDS nonces are scoped to
    /// one stream, so concurrent streams of one node must not share them: the
    /// ACK of one would otherwise be refused as stale because the other was
    /// sent a response in between.
    next_stream_id: Arc<AtomicU64>,
    /// Shared ADS admission accounting (issue #3741). One controller per CP
    /// process, cloned by reference into every SotW and Delta stream so the two
    /// methods draw from ONE aggregate budget and cannot be split against each
    /// other.
    admission: XdsAdmissionController,
    /// Per-stream bearer boundary. Network handlers set this on their cloned
    /// server after JWT verification; an explicit `ns` claim restricts the
    /// Ambient UDP source workload/policy superset to the claim's namespaces.
    ambient_udp_source_bearer_namespaces: Option<HashSet<String>>,
    /// Mirror of `EnvConfig.mesh_sidecar_enforced`. When `true`, the slice
    /// builder applies Istio `Sidecar` egress scope narrowing. Default
    /// `false` preserves existing CP behavior.
    sidecar_enforced: bool,
    /// Mirror of `EnvConfig.mesh_sidecar_enforced_dry_run`.
    sidecar_enforced_dry_run: bool,
    /// Mirror of `EnvConfig.mesh_sidecar_identity_narrowing` (default `true`,
    /// like the env var). Only takes effect when `sidecar_enforced` is also
    /// true.
    sidecar_identity_narrowing: bool,
    /// Cluster DNS suffix used when synthesizing MeshService FQDN aliases for
    /// Sidecar egress matching.
    cluster_domain: String,
}

/// Per-stream cleanup owner (issue #3741).
///
/// Holds the [`XdsStreamPermit`] that carries this stream's total /
/// namespace / principal reservation and node registration, this stream's
/// share of its snapshot cache entry, and its nonce key. Dropping the guard
/// removes exactly this stream's state: the shared snapshot only when no other
/// stream uses the same cache key, never anything of a concurrent stream of
/// the same node (issue #8088). It then drops the permit, which releases the
/// aggregate reservation exactly once.
///
/// The guard lives inside the spawned relay task, so an abort, a panic, a
/// client disconnect, a receiver drop, and process shutdown all unwind through
/// this `Drop` — no termination path needs an explicit release.
struct XdsStreamGuard {
    node_state_key: Option<String>,
    snapshot_cache_key: Option<String>,
    nonce_key: String,
    permit: XdsStreamPermit,
    snapshot_cache: Arc<XdsSnapshotCache>,
    nonce_tracker: Arc<XdsNonceTracker>,
}

impl XdsStreamGuard {
    fn new(
        permit: XdsStreamPermit,
        nonce_key: String,
        snapshot_cache: Arc<XdsSnapshotCache>,
        nonce_tracker: Arc<XdsNonceTracker>,
    ) -> Self {
        Self {
            node_state_key: None,
            snapshot_cache_key: None,
            nonce_key,
            permit,
            snapshot_cache,
            nonce_tracker,
        }
    }

    fn nonce_key(&self) -> &str {
        &self.nonce_key
    }

    /// Register the stream's resolved node state key against the innermost
    /// (per-node) and distinct-node budgets.
    ///
    /// On `Err` nothing was registered, so no matching release is owed and the
    /// stream still holds only its aggregate reservation.
    fn set_node_state_key(&mut self, state_key: &str) -> Result<(), XdsAdmissionRejection> {
        if self.node_state_key.as_deref() == Some(state_key) {
            return Ok(());
        }
        self.clear_current();
        self.permit.register_node(state_key)?;
        self.node_state_key = Some(state_key.to_string());
        Ok(())
    }

    /// Move this stream to the snapshot cache entry `cache_key`, giving up the
    /// entry it used before its metadata changed.
    fn set_snapshot_cache_key(&mut self, cache_key: &str) {
        if self.snapshot_cache_key.as_deref() == Some(cache_key) {
            return;
        }
        if let Some(previous) = self.snapshot_cache_key.replace(cache_key.to_string()) {
            self.snapshot_cache.release_key(&previous);
        }
        self.snapshot_cache.retain_key(cache_key);
    }

    fn clear_current(&mut self) {
        if let Some(cache_key) = self.snapshot_cache_key.take() {
            self.snapshot_cache.release_key(&cache_key);
        }
        if self.node_state_key.take().is_some() {
            self.nonce_tracker.remove_node(&self.nonce_key);
            let _ = self.permit.release_node();
        }
    }
}

impl Drop for XdsStreamGuard {
    fn drop(&mut self) {
        self.clear_current();
    }
}

impl XdsAdsServer {
    pub fn new(
        config: Arc<ArcSwap<GatewayConfig>>,
        update_tx: broadcast::Sender<ConfigUpdate>,
        jwt_secret: String,
        expected_issuer: String,
        namespace: String,
        stream_channel_capacity: usize,
    ) -> Self {
        Self::with_sidecar_enforcement(
            config,
            update_tx,
            jwt_secret,
            expected_issuer,
            namespace,
            stream_channel_capacity,
            false,
        )
    }

    pub fn with_sidecar_enforcement(
        config: Arc<ArcSwap<GatewayConfig>>,
        update_tx: broadcast::Sender<ConfigUpdate>,
        jwt_secret: String,
        expected_issuer: String,
        namespace: String,
        stream_channel_capacity: usize,
        sidecar_enforced: bool,
    ) -> Self {
        Self {
            config,
            update_tx,
            namespace_broadcasts: None,
            verifier: Arc::new(CpDpVerifierStore::new(CpDpVerifier::SharedSecret(
                jwt_secret,
            ))),
            max_stream_lifetime: Duration::from_secs(DEFAULT_GRPC_MAX_STREAM_LIFETIME_SECONDS),
            expected_issuer,
            namespace: namespace.clone(),
            scope: CpScope::Single(namespace),
            require_ns_claim: false,
            stream_channel_capacity: stream_channel_capacity.max(1),
            snapshot_cache: Arc::new(XdsSnapshotCache::new()),
            nonce_tracker: Arc::new(XdsNonceTracker::new()),
            next_stream_id: Arc::new(AtomicU64::new(0)),
            admission: XdsAdmissionController::new(XdsAdmissionLimits::default()),
            ambient_udp_source_bearer_namespaces: None,
            sidecar_enforced,
            sidecar_enforced_dry_run: false,
            sidecar_identity_narrowing: true,
            cluster_domain: crate::modes::mesh::dns_proxy::DEFAULT_CLUSTER_DOMAIN.to_string(),
        }
    }

    pub fn with_sidecar_enforcement_dry_run(mut self, dry_run: bool) -> Self {
        self.sidecar_enforced_dry_run = dry_run;
        self
    }

    pub fn with_scope(mut self, scope: CpScope) -> Self {
        self.scope = scope;
        self
    }

    pub fn with_verifier_store(mut self, verifier: Arc<CpDpVerifierStore>) -> Self {
        self.verifier = verifier;
        self
    }

    pub fn with_max_stream_lifetime(mut self, lifetime: Duration) -> Self {
        self.max_stream_lifetime = lifetime;
        self
    }

    pub fn with_require_namespace_claim(mut self, require: bool) -> Self {
        self.require_ns_claim = require;
        self
    }

    pub fn with_namespace_broadcasts(mut self, broadcasts: Arc<NamespaceBroadcasts>) -> Self {
        self.namespace_broadcasts = Some(broadcasts);
        self
    }

    pub fn with_sidecar_identity_narrowing(mut self, sidecar_identity_narrowing: bool) -> Self {
        self.sidecar_identity_narrowing = sidecar_identity_narrowing;
        self
    }

    pub fn with_cluster_domain(mut self, cluster_domain: String) -> Self {
        self.cluster_domain = cluster_domain;
        self
    }

    /// Override every ADS admission budget at once. Replaces the shared
    /// controller, so call this during setup before any stream is served.
    pub fn with_admission_limits(mut self, limits: XdsAdmissionLimits) -> Self {
        self.admission = XdsAdmissionController::new(limits);
        self
    }

    /// Install the ADS facade for the process-wide CP gRPC admission
    /// controller. Production uses this so native and ADS methods cannot split
    /// a flood across independent budgets.
    pub fn with_admission_controller(mut self, admission: XdsAdmissionController) -> Self {
        self.admission = admission;
        self
    }

    /// Override only the per-node concurrent ADS stream ceiling, keeping every
    /// other budget at its default. `0` disables that one cap (unbounded).
    /// Replaces the controller, so call this during setup before any stream is
    /// served.
    pub fn with_max_streams_per_node(self, max_streams_per_node: usize) -> Self {
        let limits = XdsAdmissionLimits {
            max_streams_per_node,
            ..*self.admission.limits()
        };
        self.with_admission_limits(limits)
    }

    /// The shared ADS admission controller. Exposed so operators' tests and the
    /// CP runtime can read current occupancy without reaching into internals.
    pub fn admission(&self) -> XdsAdmissionController {
        self.admission.clone()
    }

    /// Reserve an aggregate permit for the existing inline guard tests, which
    /// exercise node-scoped cleanup rather than the aggregate budget.
    #[cfg(test)]
    #[cfg(test)]
    fn test_permit(&self) -> XdsStreamPermit {
        self.admission
            .reserve_stream(&self.namespace, "test-principal")
            .expect("default aggregate budget admits a test stream")
    }

    pub fn into_service(self) -> AggregatedDiscoveryServiceServer<Self> {
        AggregatedDiscoveryServiceServer::new(self)
    }

    /// Verify the stream's bearer and return BOTH the tenant ceiling and the
    /// authenticated principal (JWT `sub`).
    ///
    /// The audience posture is [`GrpcAudiencePolicy::ReservedForbidden`], as on
    /// the other non-remote-discovery surfaces. The subject is kept because ADS
    /// needs it to keep unrelated principals off one mutable state key and one
    /// quota (issue #3741).
    #[allow(clippy::result_large_err)]
    fn verify_jwt_metadata(
        &self,
        metadata: &tonic::metadata::MetadataMap,
        extensions: &tonic::Extensions,
    ) -> Result<VerifiedGrpcIdentity, Status> {
        let verifier_snapshot = self.verifier.load();
        verifier_snapshot
            .verify_and_bind_grpc_identity_with_audience(
                metadata,
                &self.expected_issuer,
                GrpcAudiencePolicy::ReservedForbidden,
                extensions.get::<CpGrpcConnectInfo>(),
                &self.verifier,
            )
            .map_err(|(status, _)| status)
    }

    /// Reserve total + namespace + principal ADS capacity for one stream.
    ///
    /// MUST be called before the relay task is spawned, before the per-stream
    /// response channel is allocated, and before the filtered `GatewayConfig`
    /// snapshot is built — those are exactly the allocations the aggregate
    /// budget exists to bound (issue #3741).
    #[allow(clippy::result_large_err)]
    fn reserve_stream_capacity(
        &self,
        method: &'static str,
        namespace: &str,
        principal_key: &str,
    ) -> Result<XdsStreamPermit, Status> {
        self.admission
            .reserve_stream(namespace, principal_key)
            .map_err(|rejection| {
                record_xds_admission_rejection(method, namespace, None, rejection);
                rejection.into_status()
            })
    }

    #[allow(clippy::result_large_err)]
    fn resolve_xds_namespace(&self, allowed: &AllowedNamespaces) -> Result<String, Status> {
        CpGrpcServer::resolve_stream_namespace_for_scope(
            &self.scope,
            self.require_ns_claim,
            allowed,
        )
    }

    fn filter_config_for_xds_request(
        &self,
        config: &GatewayConfig,
        namespace: &str,
        waypoint_name: Option<String>,
        scoping: XdsNodeScoping,
    ) -> GatewayConfig {
        let request = MeshSliceRequest {
            namespace: namespace.to_string(),
            waypoint_name,
            ..MeshSliceRequest::default()
        }
        .with_enforce_sidecar_egress(self.sidecar_enforced)
        .with_sidecar_egress_dry_run(self.sidecar_enforced_dry_run)
        .with_enforce_sidecar_identity_narrowing(self.sidecar_identity_narrowing)
        .with_ambient_udp_source_scoping(scoping.ambient_udp_source_scoping)
        .with_node_waypoint_capture_scoping(scoping.node_waypoint_capture_scoping)
        .with_sidecar_http_routes(scoping.sidecar_http_routes)
        .with_service_waypoint_http_routes(scoping.service_waypoint_http_routes)
        .with_service_waypoint_l7_termination(scoping.service_waypoint_l7_termination)
        .with_egress_admitted_workload_import(scoping.egress_admitted_workload_import);
        CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            config,
            &request,
            &self.scope,
            self.ambient_udp_source_bearer_namespaces.as_ref(),
        )
    }

    fn replace_stream_config_if_changed(
        &self,
        stream_config: &mut XdsStreamConfig,
        config: GatewayConfig,
    ) -> bool {
        let fingerprint = config_fingerprint(&config);
        if stream_config.fingerprint == fingerprint {
            return false;
        }
        *stream_config = XdsStreamConfig {
            config,
            fingerprint,
        };
        true
    }

    fn refresh_stream_config_from_current(
        &self,
        stream_config: &mut XdsStreamConfig,
        namespace: &str,
        waypoint_name: Option<String>,
        scoping: XdsNodeScoping,
    ) -> bool {
        let current = self.config.load_full();
        let filtered =
            self.filter_config_for_xds_request(current.as_ref(), namespace, waypoint_name, scoping);
        self.replace_stream_config_if_changed(stream_config, filtered)
    }

    fn apply_xds_update_to_stream_config(
        &self,
        stream_config: &mut XdsStreamConfig,
        update: &XdsStreamUpdate,
        namespace: &str,
        waypoint_name: Option<String>,
        scoping: XdsNodeScoping,
    ) -> bool {
        let update = match update {
            // Multi-namespace broadcast payloads are ConfigSync-strict on purpose.
            // xDS needs the mesh request view, so the per-namespace event is only
            // a wake-up: rebuild from the current shared config before serializing.
            XdsStreamUpdate::Wake => {
                return self.refresh_stream_config_from_current(
                    stream_config,
                    namespace,
                    waypoint_name,
                    scoping,
                );
            }
            XdsStreamUpdate::Payload(update) => update,
        };
        let previous_fingerprint = stream_config.fingerprint.clone();
        if !stream_config.apply_update(update) {
            return false;
        }
        let filtered = self.filter_config_for_xds_request(
            &stream_config.config,
            namespace,
            waypoint_name,
            scoping,
        );
        *stream_config = XdsStreamConfig::new(filtered);
        stream_config.fingerprint != previous_fingerprint
    }

    fn apply_pre_node_xds_update_to_stream_config(
        &self,
        stream_config: &mut XdsStreamConfig,
        update: &XdsStreamUpdate,
        namespace: &str,
    ) {
        let _ = self.apply_xds_update_to_stream_config(
            stream_config,
            update,
            namespace,
            None,
            XdsNodeScoping::default(),
        );
    }

    fn updates_for_namespace(&self, namespace: &str) -> XdsUpdateReceiver {
        match &self.namespace_broadcasts {
            Some(broadcasts) => XdsUpdateReceiver::Wakes(broadcasts.subscribe_wakes(namespace)),
            None => XdsUpdateReceiver::Payloads(self.update_tx.subscribe()),
        }
    }

    fn snapshot_namespace_for_config(&self, config: &GatewayConfig) -> String {
        if config.known_namespaces.len() == 1 {
            return config.known_namespaces[0].clone();
        }
        self.namespace.clone()
    }

    #[cfg(test)]
    fn rebuild_snapshot(&self, node_id: &str) -> XdsSnapshot {
        let config = self.config.load_full();
        self.rebuild_snapshot_from_config(node_id, config.as_ref())
    }

    #[cfg(test)]
    fn rebuild_snapshot_from_config(&self, node_id: &str, config: &GatewayConfig) -> XdsSnapshot {
        self.rebuild_snapshot_from_config_for_node(
            node_id,
            &XdsStreamNodeMetadata::default(),
            config,
        )
    }

    fn rebuild_snapshot_from_config_for_node(
        &self,
        node_id: &str,
        metadata: &XdsStreamNodeMetadata,
        config: &GatewayConfig,
    ) -> XdsSnapshot {
        let namespace = self.snapshot_namespace_for_config(config);
        let scoping = metadata.scoping;
        let request = MeshSliceRequest::from_xds_node(node_id.to_string(), namespace)
            // The workload SPIFFE (from `Node.metadata`) takes precedence over
            // the `node_id`-derived one so Sidecar narrowing / the local-inbound
            // view are computed for the right workload even with a hostname node.
            .with_workload_spiffe_id(metadata.workload_spiffe_id.clone())
            .with_waypoint_name(metadata.waypoint_name.clone())
            .with_cluster_domain(self.cluster_domain.clone())
            .with_enforce_sidecar_egress(self.sidecar_enforced)
            .with_sidecar_egress_dry_run(self.sidecar_enforced_dry_run)
            .with_enforce_sidecar_identity_narrowing(self.sidecar_identity_narrowing)
            .with_ambient_udp_source_scoping(scoping.ambient_udp_source_scoping)
            .with_node_waypoint_capture_scoping(scoping.node_waypoint_capture_scoping)
            .with_sidecar_http_routes(scoping.sidecar_http_routes)
            .with_service_waypoint_http_routes(scoping.service_waypoint_http_routes)
            .with_service_waypoint_l7_termination(scoping.service_waypoint_l7_termination)
            .with_egress_admitted_workload_import(scoping.egress_admitted_workload_import);
        let mut config = config.clone();
        config.normalize_fields();
        config.normalize_mesh_fields();
        let slice = MeshSlice::from_gateway_config(&config, request);
        translate_mesh_slice_to_snapshot(&slice)
    }

    #[cfg(test)]
    fn snapshot_for_config(&self, node_id: &str, config: &GatewayConfig) -> Arc<XdsSnapshot> {
        // Non-stream helper for tests and one-off callers. ADS streams carry
        // XdsStreamConfig so request/ACK cache hits do not rehash config.
        let fingerprint = config_fingerprint(config);
        self.snapshot_for_config_with_fingerprint(
            node_id,
            node_id,
            &XdsStreamNodeMetadata::default(),
            config,
            &fingerprint,
        )
    }

    #[cfg(test)]
    fn snapshot_for_stream_config(
        &self,
        node_id: &str,
        stream_config: &XdsStreamConfig,
    ) -> Arc<XdsSnapshot> {
        self.snapshot_for_stream_config_with_cache_key(
            node_id,
            node_id,
            &XdsStreamNodeMetadata::default(),
            stream_config,
        )
    }

    fn snapshot_for_stream_config_with_cache_key(
        &self,
        cache_key: &str,
        node_id: &str,
        metadata: &XdsStreamNodeMetadata,
        stream_config: &XdsStreamConfig,
    ) -> Arc<XdsSnapshot> {
        self.snapshot_for_config_with_fingerprint(
            cache_key,
            node_id,
            metadata,
            &stream_config.config,
            &stream_config.fingerprint,
        )
    }

    fn snapshot_for_config_with_fingerprint(
        &self,
        cache_key: &str,
        node_id: &str,
        metadata: &XdsStreamNodeMetadata,
        config: &GatewayConfig,
        fingerprint: &XdsConfigFingerprint,
    ) -> Arc<XdsSnapshot> {
        if let Some(snapshot) = self
            .snapshot_cache
            .get_if_fingerprint(cache_key, fingerprint)
        {
            return snapshot;
        }

        let next = self.rebuild_snapshot_from_config_for_node(node_id, metadata, config);
        self.snapshot_cache.insert_with_fingerprint_for_key(
            cache_key.to_string(),
            next,
            fingerprint.clone(),
        )
    }

    /// Reconcile a request's `Node.metadata` into this stream's own metadata
    /// and, when it changed OR this is the stream's first node-identified
    /// request, rebuild the stream config from the authoritative shared config
    /// under that metadata. Returns `true` when the metadata changed.
    ///
    /// Every stream starts from a placeholder filtered with default scoping
    /// (the node is unknown before its first request). That placeholder is
    /// narrowed without a NodeWaypoint capture inventory, and a narrowed config
    /// can never yield one later, so the refilter must start from the shared
    /// config, not from the placeholder.
    fn bind_stream_config_to_node(
        &self,
        stream_config: &mut XdsStreamConfig,
        stream_metadata: &mut XdsStreamNodeMetadata,
        namespace: &str,
        node: Option<&super::proto::Node>,
        first_identified_request: bool,
    ) -> bool {
        let metadata_changed = node.is_some_and(|node| {
            let next = XdsStreamNodeMetadata::from(crate::xds::carrier::decode_node_metadata(
                &node.metadata,
            ));
            if *stream_metadata != next {
                *stream_metadata = next;
                true
            } else {
                false
            }
        });
        if metadata_changed || first_identified_request {
            self.refresh_stream_config_from_current(
                stream_config,
                namespace,
                stream_metadata.waypoint_name.clone(),
                stream_metadata.scoping,
            );
        }
        metadata_changed
    }

    fn stream_guard(&self, permit: XdsStreamPermit) -> XdsStreamGuard {
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed) + 1;
        XdsStreamGuard::new(
            permit,
            format!("stream:{stream_id}"),
            self.snapshot_cache.clone(),
            self.nonce_tracker.clone(),
        )
    }

    fn sotw_response_with_nonce_key(
        &self,
        snapshot: &XdsSnapshot,
        subscription: &XdsSubscription,
        nonce_node_key: &str,
    ) -> DiscoveryResponse {
        let nonce = self.nonce_tracker.issue_nonce(
            nonce_node_key,
            &subscription.type_url,
            &snapshot.version,
        );
        DiscoveryResponse {
            version_info: snapshot.version.clone(),
            resources: snapshot
                .filtered_resources(
                    &subscription.type_url,
                    &subscription.resource_names,
                    subscription.wildcard,
                )
                .map(|resource| resource.to_any())
                .collect(),
            canary: false,
            type_url: subscription.type_url.clone(),
            nonce,
            control_plane: Some(ControlPlane {
                identifier: format!("ferrum-edge/{FERRUM_VERSION}"),
            }),
        }
    }

    #[cfg(test)]
    fn delta_response(
        &self,
        snapshot: &XdsSnapshot,
        previous: Option<&XdsSnapshot>,
        subscription: &XdsSubscription,
        initial_resource_versions: &HashMap<String, String>,
        explicitly_subscribed_names: &[String],
        explicitly_unsubscribed_names: &[String],
    ) -> DeltaDiscoveryResponse {
        self.delta_response_with_nonce_key(
            snapshot,
            previous,
            subscription,
            initial_resource_versions,
            explicitly_subscribed_names,
            explicitly_unsubscribed_names,
            &snapshot.node_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn delta_response_with_nonce_key(
        &self,
        snapshot: &XdsSnapshot,
        previous: Option<&XdsSnapshot>,
        subscription: &XdsSubscription,
        initial_resource_versions: &HashMap<String, String>,
        explicitly_subscribed_names: &[String],
        explicitly_unsubscribed_names: &[String],
        nonce_node_key: &str,
    ) -> DeltaDiscoveryResponse {
        let nonce = self.nonce_tracker.issue_nonce(
            nonce_node_key,
            &subscription.type_url,
            &snapshot.version,
        );
        let candidates = snapshot.filtered_resources(
            &subscription.type_url,
            &subscription.resource_names,
            subscription.wildcard,
        );
        // True delta semantics — only include resources that have CHANGED
        // since the client's last-known state, plus any resource the client
        // explicitly re-subscribed to (so a re-subscribe always re-flows a
        // fresh copy even if unchanged). The wire-byte reduction is the
        // point of delta xDS; sending unchanged resources on every snapshot
        // turn defeats the protocol's purpose.
        //
        // "Client's last-known state" is either:
        //   1. `initial_resource_versions` — the client's per-resource
        //      version map, sent in the first delta request after a
        //      reconnect; or
        //   2. the server-side `previous` snapshot, when we know what the
        //      client ACKed last for this type URL over this stream.
        //
        // If neither source has the resource, treat it as new and include
        // it. `resource.version` is always server-computed (see
        // `per_resource_version`); a client-supplied version in
        // `initial_resource_versions` can only suppress its own delivery by
        // claiming a value that the server independently re-derives from
        // current bytes, so a spoofed claim is at worst a self-DoS. On the
        // previous-ACKed-snapshot path, the `value` byte-equality check is a
        // defensive guard against the 64-bit truncation in the per-resource
        // hash.
        let explicit_wildcard_subscribe =
            explicitly_subscribed_names.iter().any(|name| name == "*");
        let explicit_subscribe_set: HashSet<&str> = explicitly_subscribed_names
            .iter()
            .map(String::as_str)
            .filter(|name| *name != "*")
            .collect();
        let previous_resources_by_name =
            previous_resources_indexed(previous, &subscription.type_url);
        let resources: Vec<_> = candidates
            .filter(|resource| {
                if explicit_wildcard_subscribe
                    || explicit_subscribe_set.contains(resource.name.as_str())
                {
                    return true;
                }
                if let Some(client_version) = initial_resource_versions.get(&resource.name)
                    && client_version == &resource.version
                {
                    return false;
                }
                if let Some(prev_resource) = previous_resources_by_name.get(resource.name.as_str())
                    && prev_resource.version == resource.version
                    && prev_resource.value == resource.value
                {
                    return false;
                }
                true
            })
            .collect();
        let current_names: HashSet<String> = snapshot
            .resources(&subscription.type_url)
            .iter()
            .map(|r| r.name.clone())
            .collect();
        let mut removed_resources = if initial_resource_versions.is_empty() {
            previous
                .map(|prev| prev.removed_resource_names(snapshot, &subscription.type_url))
                .unwrap_or_default()
        } else {
            let mut removed: Vec<String> = initial_resource_versions
                .keys()
                .filter(|name| !current_names.contains(*name))
                .cloned()
                .collect();
            removed.sort();
            removed.dedup();
            removed
        };
        if !subscription.wildcard && !removed_resources.is_empty() {
            if subscription.resource_names.is_empty() {
                removed_resources.clear();
            } else {
                let wanted: HashSet<&str> = subscription
                    .resource_names
                    .iter()
                    .map(String::as_str)
                    .collect();
                removed_resources.retain(|name| wanted.contains(name.as_str()));
            }
        }
        let response_resource_names: HashSet<&str> = resources
            .iter()
            .map(|resource| resource.name.as_str())
            .collect();
        for name in explicitly_subscribed_names
            .iter()
            .chain(explicitly_unsubscribed_names)
        {
            if name == "*" || response_resource_names.contains(name.as_str()) {
                continue;
            }
            removed_resources.push(name.clone());
        }
        removed_resources.sort();
        removed_resources.dedup();
        DeltaDiscoveryResponse {
            system_version_info: snapshot.version.clone(),
            resources: resources
                .into_iter()
                .map(|resource| resource.to_delta_resource())
                .collect(),
            type_url: subscription.type_url.clone(),
            nonce,
            removed_resources,
        }
    }

    #[cfg(test)]
    fn sotw_responses_for_subscriptions(
        &self,
        node_id: &str,
        subscriptions: &HashMap<String, XdsSubscription>,
    ) -> Vec<DiscoveryResponse> {
        let config = self.config.load_full();
        self.sotw_responses_for_subscriptions_from_config(node_id, subscriptions, config.as_ref())
    }

    #[cfg(test)]
    fn sotw_responses_for_subscriptions_from_config(
        &self,
        node_id: &str,
        subscriptions: &HashMap<String, XdsSubscription>,
        config: &GatewayConfig,
    ) -> Vec<DiscoveryResponse> {
        let previous = self.snapshot_cache.get(node_id);
        self.sotw_responses_for_subscriptions_from_config_with_previous(
            node_id,
            subscriptions,
            config,
            previous.as_deref(),
        )
        .1
    }

    #[cfg(test)]
    fn sotw_responses_for_subscriptions_from_config_with_previous(
        &self,
        node_id: &str,
        subscriptions: &HashMap<String, XdsSubscription>,
        config: &GatewayConfig,
        previous: Option<&XdsSnapshot>,
    ) -> (Arc<XdsSnapshot>, Vec<DiscoveryResponse>) {
        let fingerprint = config_fingerprint(config);
        let default_metadata = XdsStreamNodeMetadata::default();
        self.sotw_responses_for_subscriptions_from_config_with_fingerprint(
            XdsStreamContext::for_test_node(node_id, &default_metadata),
            subscriptions,
            config,
            &fingerprint,
            previous,
        )
    }

    fn sotw_responses_for_stream_config_with_previous_key(
        &self,
        ctx: XdsStreamContext<'_>,
        subscriptions: &HashMap<String, XdsSubscription>,
        stream_config: &XdsStreamConfig,
        previous: Option<&XdsSnapshot>,
    ) -> (Arc<XdsSnapshot>, Vec<DiscoveryResponse>) {
        self.sotw_responses_for_subscriptions_from_config_with_fingerprint(
            ctx,
            subscriptions,
            &stream_config.config,
            &stream_config.fingerprint,
            previous,
        )
    }

    fn sotw_responses_for_subscriptions_from_config_with_fingerprint(
        &self,
        ctx: XdsStreamContext<'_>,
        subscriptions: &HashMap<String, XdsSubscription>,
        config: &GatewayConfig,
        fingerprint: &XdsConfigFingerprint,
        previous: Option<&XdsSnapshot>,
    ) -> (Arc<XdsSnapshot>, Vec<DiscoveryResponse>) {
        let snapshot = self.snapshot_for_config_with_fingerprint(
            ctx.cache_key,
            ctx.node_id,
            ctx.metadata,
            config,
            fingerprint,
        );
        let force_required_refresh = required_mesh_slice_resources_changed(previous, &snapshot);
        let responses = subscriptions
            .values()
            .filter(|subscription| {
                subscription_resources_changed(previous, &snapshot, subscription)
                    || (force_required_refresh
                        && is_required_mesh_slice_sotw_type_url(&subscription.type_url))
            })
            .map(|subscription| {
                self.sotw_response_with_nonce_key(&snapshot, subscription, ctx.nonce_key)
            })
            .collect();
        (snapshot, responses)
    }

    #[cfg(test)]
    fn sotw_response_for_request(
        &self,
        node_id: &str,
        config: &GatewayConfig,
        subscriptions: &mut HashMap<String, XdsSubscription>,
        request: &DiscoveryRequest,
    ) -> Option<(Arc<XdsSnapshot>, DiscoveryResponse)> {
        let fingerprint = config_fingerprint(config);
        let default_metadata = XdsStreamNodeMetadata::default();
        self.sotw_response_for_request_with_fingerprint(
            XdsStreamContext::for_test_node(node_id, &default_metadata),
            config,
            &fingerprint,
            subscriptions,
            request,
        )
    }

    #[cfg(test)]
    fn sotw_response_for_stream_request(
        &self,
        node_id: &str,
        stream_config: &XdsStreamConfig,
        subscriptions: &mut HashMap<String, XdsSubscription>,
        request: &DiscoveryRequest,
    ) -> Option<(Arc<XdsSnapshot>, DiscoveryResponse)> {
        let default_metadata = XdsStreamNodeMetadata::default();
        self.sotw_response_for_stream_request_key(
            XdsStreamContext::for_test_node(node_id, &default_metadata),
            stream_config,
            subscriptions,
            request,
        )
    }

    fn sotw_response_for_stream_request_key(
        &self,
        ctx: XdsStreamContext<'_>,
        stream_config: &XdsStreamConfig,
        subscriptions: &mut HashMap<String, XdsSubscription>,
        request: &DiscoveryRequest,
    ) -> Option<(Arc<XdsSnapshot>, DiscoveryResponse)> {
        self.sotw_response_for_request_with_fingerprint(
            ctx,
            &stream_config.config,
            &stream_config.fingerprint,
            subscriptions,
            request,
        )
    }

    fn sotw_response_for_request_with_fingerprint(
        &self,
        ctx: XdsStreamContext<'_>,
        config: &GatewayConfig,
        fingerprint: &XdsConfigFingerprint,
        subscriptions: &mut HashMap<String, XdsSubscription>,
        request: &DiscoveryRequest,
    ) -> Option<(Arc<XdsSnapshot>, DiscoveryResponse)> {
        if !request.response_nonce.is_empty() {
            match self.record_sotw_ack(ctx.nonce_key, request) {
                AckOutcome::Acked => debug!(
                    node = %redacted_identifier(ctx.node_id),
                    type_url = xds_type_url_log_label(&request.type_url),
                    "xDS ACK accepted"
                ),
                AckOutcome::Nacked { message } => {
                    warn!(
                        node = %redacted_identifier(ctx.node_id),
                        type_url = xds_type_url_log_label(&request.type_url),
                        error = %message,
                        "xDS NACK received"
                    );
                }
                outcome => {
                    warn!(
                        node = %redacted_identifier(ctx.node_id),
                        type_url = xds_type_url_log_label(&request.type_url),
                        outcome = ?outcome,
                        "xDS ACK ignored"
                    );
                }
            }
        }

        let previous_subscription = subscriptions.get(&request.type_url).cloned();
        let subscription = build_sotw_subscription(
            previous_subscription.as_ref(),
            ctx.node_id,
            &request.type_url,
            &request.resource_names,
        );
        let resource_names_changed = previous_subscription
            .as_ref()
            .is_none_or(|previous| previous != &subscription);
        subscriptions.insert(request.type_url.clone(), subscription.clone());
        if should_send_sotw_response(request, resource_names_changed) {
            let snapshot = self.snapshot_for_config_with_fingerprint(
                ctx.cache_key,
                ctx.node_id,
                ctx.metadata,
                config,
                fingerprint,
            );
            if !request.response_nonce.is_empty()
                && !subscription_change_affects_resources(
                    &snapshot,
                    previous_subscription.as_ref(),
                    &subscription,
                )
            {
                return None;
            }
            let response =
                self.sotw_response_with_nonce_key(&snapshot, &subscription, ctx.nonce_key);
            Some((snapshot, response))
        } else {
            None
        }
    }

    #[cfg(test)]
    fn delta_response_for_stream_request(
        &self,
        node_id: &str,
        stream_config: &XdsStreamConfig,
        subscriptions: &mut HashMap<String, XdsSubscription>,
        request: &DeltaDiscoveryRequest,
        previous: Option<&XdsSnapshot>,
    ) -> Option<(Arc<XdsSnapshot>, DeltaDiscoveryResponse)> {
        let _ = self.record_and_log_delta_ack(node_id, node_id, request);
        self.delta_response_for_stream_request_without_ack(
            node_id,
            stream_config,
            subscriptions,
            request,
            previous,
        )
    }

    #[cfg(test)]
    fn delta_response_for_stream_request_without_ack(
        &self,
        node_id: &str,
        stream_config: &XdsStreamConfig,
        subscriptions: &mut HashMap<String, XdsSubscription>,
        request: &DeltaDiscoveryRequest,
        previous: Option<&XdsSnapshot>,
    ) -> Option<(Arc<XdsSnapshot>, DeltaDiscoveryResponse)> {
        let default_metadata = XdsStreamNodeMetadata::default();
        self.delta_response_for_stream_request_without_ack_key(
            XdsStreamContext::for_test_node(node_id, &default_metadata),
            stream_config,
            subscriptions,
            request,
            previous,
        )
    }

    fn delta_response_for_stream_request_without_ack_key(
        &self,
        ctx: XdsStreamContext<'_>,
        stream_config: &XdsStreamConfig,
        subscriptions: &mut HashMap<String, XdsSubscription>,
        request: &DeltaDiscoveryRequest,
        previous: Option<&XdsSnapshot>,
    ) -> Option<(Arc<XdsSnapshot>, DeltaDiscoveryResponse)> {
        self.delta_response_for_request_with_fingerprint_without_ack(
            ctx,
            &stream_config.config,
            &stream_config.fingerprint,
            subscriptions,
            request,
            previous,
        )
    }

    fn delta_response_for_request_with_fingerprint_without_ack(
        &self,
        ctx: XdsStreamContext<'_>,
        config: &GatewayConfig,
        fingerprint: &XdsConfigFingerprint,
        subscriptions: &mut HashMap<String, XdsSubscription>,
        request: &DeltaDiscoveryRequest,
        previous: Option<&XdsSnapshot>,
    ) -> Option<(Arc<XdsSnapshot>, DeltaDiscoveryResponse)> {
        let previous_subscription = subscriptions.get(&request.type_url);
        let (subscription, resource_names_changed, explicit_subscription_request) =
            build_delta_subscription(
                previous_subscription,
                ctx.node_id,
                &request.type_url,
                &request.resource_names_subscribe,
                &request.resource_names_unsubscribe,
            );
        subscriptions.insert(request.type_url.clone(), subscription.clone());
        if should_send_delta_response(
            request,
            resource_names_changed,
            explicit_subscription_request,
        ) {
            let snapshot = self.snapshot_for_config_with_fingerprint(
                ctx.cache_key,
                ctx.node_id,
                ctx.metadata,
                config,
                fingerprint,
            );
            let response = self.delta_response_with_nonce_key(
                &snapshot,
                previous,
                &subscription,
                &request.initial_resource_versions,
                &request.resource_names_subscribe,
                &request.resource_names_unsubscribe,
                ctx.nonce_key,
            );
            Some((snapshot, response))
        } else {
            None
        }
    }

    fn record_and_log_delta_ack(
        &self,
        nonce_key: &str,
        node_id: &str,
        request: &DeltaDiscoveryRequest,
    ) -> Option<AckOutcome> {
        if request.response_nonce.is_empty() {
            return None;
        }
        let outcome = self.record_delta_ack(nonce_key, request);
        match &outcome {
            AckOutcome::Acked | AckOutcome::VersionDrift { .. } => debug!(
                node = %redacted_identifier(node_id),
                type_url = xds_type_url_log_label(&request.type_url),
                "xDS delta ACK accepted"
            ),
            AckOutcome::Nacked { message } => {
                warn!(
                    node = %redacted_identifier(node_id),
                    type_url = xds_type_url_log_label(&request.type_url),
                    error = %message,
                    "xDS delta NACK received"
                );
            }
            outcome => {
                warn!(
                    node = %redacted_identifier(node_id),
                    type_url = xds_type_url_log_label(&request.type_url),
                    outcome = ?outcome,
                    "xDS delta ACK ignored"
                );
            }
        }
        Some(outcome)
    }

    fn delta_responses_for_stream_config_with_previous_by_type_key(
        &self,
        ctx: XdsStreamContext<'_>,
        subscriptions: &HashMap<String, XdsSubscription>,
        stream_config: &XdsStreamConfig,
        previous_by_type: &HashMap<String, Arc<XdsSnapshot>>,
    ) -> (Arc<XdsSnapshot>, Vec<DeltaDiscoveryResponse>) {
        let snapshot = self.snapshot_for_stream_config_with_cache_key(
            ctx.cache_key,
            ctx.node_id,
            ctx.metadata,
            stream_config,
        );
        let responses = subscriptions
            .values()
            .filter_map(|subscription| {
                let previous = previous_by_type
                    .get(&subscription.type_url)
                    .map(Arc::as_ref);
                subscription_resources_changed(previous, &snapshot, subscription).then(|| {
                    self.delta_response_with_nonce_key(
                        &snapshot,
                        previous,
                        subscription,
                        &HashMap::new(),
                        &[],
                        &[],
                        ctx.nonce_key,
                    )
                })
            })
            .collect();
        (snapshot, responses)
    }

    fn record_sotw_ack(&self, nonce_key: &str, request: &DiscoveryRequest) -> AckOutcome {
        let error_message = request
            .error_detail
            .as_ref()
            .filter(|detail| detail.code != 0 || !detail.message.is_empty())
            .map(|detail| detail.message.as_str());
        self.nonce_tracker.record_response(
            nonce_key,
            &request.type_url,
            &request.response_nonce,
            &request.version_info,
            error_message,
        )
    }

    fn record_delta_ack(&self, nonce_key: &str, request: &DeltaDiscoveryRequest) -> AckOutcome {
        let error_message = request
            .error_detail
            .as_ref()
            .filter(|detail| detail.code != 0 || !detail.message.is_empty())
            .map(|detail| detail.message.as_str());
        self.nonce_tracker.record_response(
            nonce_key,
            &request.type_url,
            &request.response_nonce,
            "",
            error_message,
        )
    }

    fn apply_update_to_stream_config(
        stream_config: &mut GatewayConfig,
        update: &ConfigUpdate,
    ) -> bool {
        match update.update_type {
            0 => match serde_json::from_str::<GatewayConfig>(&update.config_json) {
                Ok(mut config) => {
                    config.normalize_fields();
                    *stream_config = config;
                    true
                }
                Err(err) => {
                    warn!("Failed to deserialize full config for xDS stream: {}", err);
                    false
                }
            },
            1 => match serde_json::from_str::<crate::config::db_loader::IncrementalResult>(
                &update.config_json,
            ) {
                Ok(delta) => {
                    apply_incremental_to_config_snapshot(stream_config, delta);
                    stream_config.normalize_fields();
                    true
                }
                Err(err) => {
                    warn!("Failed to deserialize delta config for xDS stream: {}", err);
                    false
                }
            },
            update_type => {
                warn!("Ignoring unknown xDS config update type: {}", update_type);
                false
            }
        }
    }

    fn catch_up_pending_updates(
        &self,
        updates: &mut XdsUpdateReceiver,
        stream_config: &mut XdsStreamConfig,
        namespace: &str,
        waypoint_name: Option<String>,
        scoping: XdsNodeScoping,
    ) {
        // Catch-up runs on the request path before a stream has emitted its
        // first response. Neither it nor the live update branches invalidate
        // the shared snapshot cache: the next lookup compares the updated
        // XdsStreamConfig fingerprint and rebuilds on mismatch. Dropping the
        // entry would only make streams that share it build it again.
        loop {
            match updates.try_recv() {
                Ok(update) => {
                    self.apply_xds_update_to_stream_config(
                        stream_config,
                        &update,
                        namespace,
                        waypoint_name.clone(),
                        scoping,
                    );
                }
                Err(broadcast::error::TryRecvError::Empty) => return,
                Err(broadcast::error::TryRecvError::Lagged(n)) => {
                    warn!(
                        "xDS ADS stream lagged by {} config updates while catching up; using current shared snapshot",
                        n
                    );
                    self.refresh_stream_config_from_current(
                        stream_config,
                        namespace,
                        waypoint_name.clone(),
                        scoping,
                    );
                }
                Err(broadcast::error::TryRecvError::Closed) => return,
            }
        }
    }
}

fn ensure_supported_type_url(type_url: &str) -> Result<(), Status> {
    if type_url.is_empty() {
        return Err(Status::invalid_argument("xDS type_url is required"));
    }
    if !super::translator::XDS_TYPE_URLS.contains(&type_url) {
        return Err(Status::invalid_argument(format!(
            "unsupported xDS type_url: {}",
            bounded_xds_log_value(type_url)
        )));
    }
    Ok(())
}

fn enforce_subscription_limits(
    subscriptions: &HashMap<String, XdsSubscription>,
    type_url: &str,
    resource_name_count: usize,
) -> Result<(), Status> {
    if !subscriptions.contains_key(type_url) && subscriptions.len() >= MAX_SUBSCRIPTIONS_PER_STREAM
    {
        return Err(Status::resource_exhausted(format!(
            "xDS subscription limit exceeded (max {MAX_SUBSCRIPTIONS_PER_STREAM})"
        )));
    }
    if resource_name_count > MAX_RESOURCE_NAMES_PER_REQUEST {
        return Err(Status::resource_exhausted(format!(
            "xDS resource name limit exceeded (max {MAX_RESOURCE_NAMES_PER_REQUEST})"
        )));
    }
    Ok(())
}

/// Structured warning for a rejected ADS request.
///
/// The node id is redacted to a non-reversible digest: it is client-supplied,
/// so logging it raw would let an authenticated peer inject arbitrary bytes
/// into the CP's log stream and inflate log volume (issue #3741).
fn warn_xds_request_rejected(
    method: &'static str,
    namespace: &str,
    node_id: &str,
    type_url: &str,
    resource_name_count: usize,
    status: &Status,
) {
    warn!(
        method,
        namespace,
        node = %redacted_identifier(node_id),
        type_url = xds_type_url_log_label(type_url),
        resource_name_count,
        status_code = ?status.code(),
        status_message = %bounded_xds_log_value(status.message()),
        "xDS request rejected"
    );
}

pub(crate) fn config_fingerprint(config: &GatewayConfig) -> XdsConfigFingerprint {
    // This serializes the full GatewayConfig, including HashMap fields whose
    // iteration order is process-local. That is fine for the in-memory xDS
    // snapshot cache: fingerprints only need to be stable within one process
    // lifetime, and a restart starts with an empty cache anyway. Do not reuse
    // this helper for persisted cross-process cache keys without canonicalizing
    // map order first.
    let config_bytes = match serde_json::to_vec(config) {
        Ok(bytes) => bytes,
        Err(error) => {
            let error = error.to_string();
            return fingerprint_bytes([b"full-config-error".as_slice(), error.as_bytes()]);
        }
    };
    // `MeshConfig.node_waypoint_assertors` is deliberately `serde(skip)` so it
    // never rides raw ConfigSync `GatewayConfig` JSON, but xDS CP filtering
    // stores it in the in-process filtered config before snapshot translation.
    // Include it here so off-visible source-waypoint inventory changes still
    // invalidate the stream/snapshot cache. The NodeWaypoint capture
    // inventory (destinations, their PeerAuthentication, and their
    // AuthorizationPolicy) is the same kind of runtime-only, cross-namespace
    // field: a DENY added in a captured pod's namespace changes nothing else in
    // the filtered config, so it must be fingerprinted too or the stream would
    // keep serving the snapshot without it.
    let assertor_bytes = match config
        .mesh
        .as_ref()
        .map(|mesh| {
            serde_json::to_vec(&(
                &mesh.node_waypoint_assertors,
                &mesh.node_waypoint_capture_destinations,
                &mesh.node_waypoint_capture_peer_authentications,
                &mesh.node_waypoint_capture_mesh_policies,
                // Provenance too: a narrowed placeholder and a resolved-empty
                // inventory have identical vectors but build different slices.
                mesh.node_waypoint_capture_inventory_state.as_str(),
                // Off-visible Service ownership used to prune unbound-Service
                // hostnames from carried ServiceWaypoint multi-host routes.
                &mesh.service_waypoint_authoritative_service_identities,
            ))
        })
        .transpose()
    {
        Ok(Some(bytes)) => bytes,
        Ok(None) => Vec::new(),
        Err(error) => {
            let error = error.to_string();
            return fingerprint_bytes([b"full-config-runtime-error".as_slice(), error.as_bytes()]);
        }
    };
    fingerprint_bytes([
        b"full-config".as_slice(),
        config_bytes.as_slice(),
        b"node-waypoint-assertors".as_slice(),
        assertor_bytes.as_slice(),
    ])
}

fn fingerprint_bytes<const N: usize>(parts: [&[u8]; N]) -> XdsConfigFingerprint {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
        hasher.update([0xff]);
    }
    let digest = hex::encode(hasher.finalize());
    XdsConfigFingerprint::new(digest[..16].to_string())
}

#[tonic::async_trait]
impl AggregatedDiscoveryService for XdsAdsServer {
    type StreamAggregatedResourcesStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<DiscoveryResponse, Status>> + Send>>;
    type DeltaAggregatedResourcesStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<DeltaDiscoveryResponse, Status>> + Send>>;

    async fn stream_aggregated_resources(
        &self,
        request: Request<tonic::Streaming<DiscoveryRequest>>,
    ) -> Result<Response<Self::StreamAggregatedResourcesStream>, Status> {
        let identity = match self.verify_jwt_metadata(request.metadata(), request.extensions()) {
            Ok(identity) => identity,
            Err(status) => {
                warn!(
                    method = "xDS.StreamAggregatedResources",
                    status_code = ?status.code(),
                    status_message = %status.message(),
                    "xDS stream authentication rejected"
                );
                CpGrpcServer::audit_tenant_subscription(
                    "xDS.StreamAggregatedResources",
                    "",
                    "",
                    "failure",
                    crate::grpc::cp_server::tenant_authentication_rejection_reason(&status),
                );
                return Err(status);
            }
        };
        let stream_namespace = match self.resolve_xds_namespace(&identity.allowed_namespaces) {
            Ok(namespace) => namespace,
            Err(status) => {
                warn!(
                    method = "xDS.StreamAggregatedResources",
                    status_code = ?status.code(),
                    status_message = %status.message(),
                    "xDS stream namespace resolution rejected"
                );
                CpGrpcServer::audit_tenant_subscription(
                    "xDS.StreamAggregatedResources",
                    "",
                    "",
                    "failure",
                    crate::grpc::cp_server::tenant_rejection_reason::NAMESPACE_NOT_AUTHORIZED,
                );
                return Err(status);
            }
        };
        let stream_principal_key =
            authenticated_principal_key(&stream_namespace, &identity.subject);
        // Reserve aggregate capacity BEFORE the relay task, the response
        // channel, the broadcast subscription, and the filtered config snapshot
        // exist. A refusal here allocates none of them (issue #3741).
        let permit = self.reserve_stream_capacity(
            "xDS.StreamAggregatedResources",
            &stream_namespace,
            &stream_principal_key,
        )?;

        CpGrpcServer::audit_tenant_subscription(
            "xDS.StreamAggregatedResources",
            "",
            &stream_namespace,
            "success",
            "",
        );

        let mut requests = request.into_inner();
        let mut server = self.clone();
        server.ambient_udp_source_bearer_namespaces =
            identity.allowed_namespaces.effective_namespaces().cloned();
        let mut updates = server.updates_for_namespace(&stream_namespace);
        let (tx, rx) = mpsc::channel(server.stream_channel_capacity);
        let authorization = StreamAuthorizationLease::new(
            &identity,
            self.verifier.clone(),
            self.max_stream_lifetime,
        );
        let max_node_id_bytes = server.admission.limits().max_node_id_bytes;
        let first_request_timeout = server.admission.limits().first_request_timeout;

        tokio::spawn(async move {
            let authorization_end = authorization.wait_for_end();
            tokio::pin!(authorization_end);
            // Owns the permit for the whole stream lifetime; its `Drop` is the
            // single release path for every normal, error, cancellation, abort,
            // and shutdown exit below.
            let mut stream_guard = server.stream_guard(permit);
            let first_request_deadline = tokio::time::sleep(first_request_timeout);
            tokio::pin!(first_request_deadline);
            let mut node_id: Option<String> = None;
            let mut node_state_key: Option<String> = None;
            let mut stream_metadata = XdsStreamNodeMetadata::default();
            let mut snapshot_cache_key: Option<String> = None;
            let mut subscriptions: HashMap<String, XdsSubscription> = HashMap::new();
            let mut stream_config = XdsStreamConfig::new(server.filter_config_for_xds_request(
                server.config.load_full().as_ref(),
                &stream_namespace,
                None,
                XdsNodeScoping::default(),
            ));
            let mut last_snapshot: Option<Arc<XdsSnapshot>> = None;
            loop {
                tokio::select! {
                    reason = &mut authorization_end => {
                        // Deliver the authoritative status into the authorized
                        // response wrapper. Dropping the producer alone can race
                        // paused-time deadline auto-advance on the wrapper and
                        // surface an unrelated Unauthenticated closure.
                        let _ = tx.send(Err(reason.status())).await;
                        return;
                    }
                    // Bounds a stalled stream that holds a task, a channel, a
                    // config snapshot, and a permit without ever identifying a
                    // node. Disabled the moment a node id is resolved, and
                    // disabled entirely when the deadline is configured to `0`.
                    _ = &mut first_request_deadline,
                        if node_id.is_none() && !first_request_timeout.is_zero() =>
                    {
                        record_xds_admission_rejection(
                            "xDS.StreamAggregatedResources",
                            &stream_namespace,
                            None,
                            XdsAdmissionRejection::FirstRequestTimeout,
                        );
                        let _ = tx
                            .send(Err(XdsAdmissionRejection::FirstRequestTimeout.into_status()))
                            .await;
                        return;
                    }
                    // The outbound response receiver is gone (tonic ended the
                    // RPC, or an in-process consumer dropped the stream):
                    // nothing can observe further work, so exit and let the
                    // guard release the permit, node-scoped state, broadcast
                    // receiver, and channel.
                    _ = tx.closed() => {
                        return;
                    }
                    maybe_request = requests.next() => {
                        let Some(request) = maybe_request else {
                            return;
                        };
                        let request = match request {
                            Ok(request) => request,
                            Err(err) => {
                                let _ = tx.send(Err(Status::internal(format!("ADS request stream error: {err}")))).await;
                                return;
                            }
                        };
                        // Validate the client-supplied `Node.id` BEFORE it is
                        // cloned, stored in any map, folded into a state key, or
                        // reaches a log line.
                        let requested_id = match requested_node_id(
                            request.node.as_ref(),
                            max_node_id_bytes,
                        ) {
                            Ok(requested) => requested,
                            Err(rejection) => {
                                record_xds_admission_rejection(
                                    "xDS.StreamAggregatedResources",
                                    &stream_namespace,
                                    None,
                                    rejection,
                                );
                                let _ = tx.send(Err(rejection.into_status())).await;
                                return;
                            }
                        };
                        let current_node_id = match resolve_stream_node_id(
                            node_id.as_deref(),
                            requested_id,
                        ) {
                            Ok(node_id) => node_id,
                            Err(status) => {
                                // First-message `Node` omission is the only
                                // resolve failure while no node is established
                                // yet. Route it through the same bounded
                                // rejection accounting as an explicitly present
                                // empty id (counted above via
                                // `requested_node_id`) — never double-count.
                                if node_id.is_none() {
                                    record_xds_admission_rejection(
                                        "xDS.StreamAggregatedResources",
                                        &stream_namespace,
                                        None,
                                        XdsAdmissionRejection::NodeIdEmpty,
                                    );
                                }
                                let _ = tx.send(Err(status)).await;
                                return;
                            }
                        };
                        let current_state_key = node_state_key.clone().unwrap_or_else(|| {
                            xds_state_key(
                                &stream_namespace,
                                &stream_principal_key,
                                &current_node_id,
                            )
                        });
                        let first_identified_request = node_id.is_none();
                        if node_id.is_none() {
                            if let Err(rejection) =
                                stream_guard.set_node_state_key(&current_state_key)
                            {
                                record_xds_admission_rejection(
                                    "xDS.StreamAggregatedResources",
                                    &stream_namespace,
                                    Some(&current_node_id),
                                    rejection,
                                );
                                let _ = tx.send(Err(rejection.into_status())).await;
                                return;
                            }
                            node_id = Some(current_node_id.clone());
                            node_state_key = Some(current_state_key.clone());
                        };

                        // Record what this stream's `Node.metadata` declares
                        // before any snapshot is built, so Sidecar narrowing /
                        // the local-inbound view are computed for the right
                        // workload, and use the snapshot cache entry that
                        // matches it. ACKs carry `node: None` and keep what the
                        // stream already declared.
                        let metadata_changed = server.bind_stream_config_to_node(
                            &mut stream_config,
                            &mut stream_metadata,
                            &stream_namespace,
                            request.node.as_ref(),
                            first_identified_request,
                        );
                        let current_cache_key = match snapshot_cache_key.as_ref() {
                            Some(existing) if !metadata_changed => existing.clone(),
                            _ => {
                                let next_key =
                                    xds_snapshot_cache_key(&current_state_key, &stream_metadata);
                                stream_guard.set_snapshot_cache_key(&next_key);
                                snapshot_cache_key = Some(next_key.clone());
                                next_key
                            }
                        };

                        if let Err(status) = ensure_supported_type_url(&request.type_url) {
                            warn_xds_request_rejected(
                                "xDS.StreamAggregatedResources",
                                &stream_namespace,
                                &current_node_id,
                                &request.type_url,
                                request.resource_names.len(),
                                &status,
                            );
                            let _ = tx.send(Err(status)).await;
                            return;
                        }
                        if let Err(status) = enforce_subscription_limits(
                            &subscriptions,
                            &request.type_url,
                            request.resource_names.len(),
                        ) {
                            warn_xds_request_rejected(
                                "xDS.StreamAggregatedResources",
                                &stream_namespace,
                                &current_node_id,
                                &request.type_url,
                                request.resource_names.len(),
                                &status,
                            );
                            let _ = tx.send(Err(status)).await;
                            return;
                        }
                        if subscriptions.is_empty() {
                            server.catch_up_pending_updates(
                                &mut updates,
                                &mut stream_config,
                                &stream_namespace,
                                stream_metadata.waypoint_name.clone(),
                                stream_metadata.scoping,
                            );
                        }

                        let stream_ctx = XdsStreamContext {
                            cache_key: &current_cache_key,
                            nonce_key: stream_guard.nonce_key(),
                            node_id: &current_node_id,
                            metadata: &stream_metadata,
                        };
                        let send_failed = if let Some((snapshot, response)) = server
                            .sotw_response_for_stream_request_key(
                                stream_ctx,
                                &stream_config,
                                &mut subscriptions,
                                &request,
                            )
                        {
                            last_snapshot = Some(snapshot);
                            tx.send(Ok(response)).await.is_err()
                        } else {
                            false
                        };
                        if send_failed {
                            return;
                        }
                    }
                    update = updates.recv() => {
                        match update {
                            Ok(update) => {
                                let (Some(current_node_id), Some(current_cache_key)) =
                                    (node_id.as_ref(), snapshot_cache_key.as_ref())
                                else {
                                    server.apply_pre_node_xds_update_to_stream_config(
                                        &mut stream_config,
                                        &update,
                                        &stream_namespace,
                                    );
                                    continue;
                                };
                                if !server.apply_xds_update_to_stream_config(
                                    &mut stream_config,
                                    &update,
                                    &stream_namespace,
                                    stream_metadata.waypoint_name.clone(),
                                    stream_metadata.scoping,
                                ) {
                                    continue;
                                }
                                if subscriptions.is_empty() {
                                    continue;
                                }
                                let stream_ctx = XdsStreamContext {
                                    cache_key: current_cache_key,
                                    nonce_key: stream_guard.nonce_key(),
                                    node_id: current_node_id,
                                    metadata: &stream_metadata,
                                };
                                let (snapshot, responses) = server
                                    .sotw_responses_for_stream_config_with_previous_key(
                                        stream_ctx,
                                        &subscriptions,
                                        &stream_config,
                                        last_snapshot.as_deref(),
                                    );
                                last_snapshot = Some(snapshot);
                                for response in responses {
                                    if tx.send(Ok(response)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(n)) => {
                                warn!("xDS ADS stream lagged by {} config updates; sending fresh snapshots", n);
                                let (Some(current_node_id), Some(current_cache_key)) =
                                    (node_id.as_ref(), snapshot_cache_key.as_ref())
                                else {
                                    server.refresh_stream_config_from_current(
                                        &mut stream_config,
                                        &stream_namespace,
                                        None,
                                        XdsNodeScoping::default(),
                                    );
                                    continue;
                                };
                                server.refresh_stream_config_from_current(
                                    &mut stream_config,
                                    &stream_namespace,
                                    stream_metadata.waypoint_name.clone(),
                                    stream_metadata.scoping,
                                );
                                if subscriptions.is_empty() {
                                    continue;
                                }
                                let stream_ctx = XdsStreamContext {
                                    cache_key: current_cache_key,
                                    nonce_key: stream_guard.nonce_key(),
                                    node_id: current_node_id,
                                    metadata: &stream_metadata,
                                };
                                let (snapshot, responses) = server
                                    .sotw_responses_for_stream_config_with_previous_key(
                                        stream_ctx,
                                        &subscriptions,
                                        &stream_config,
                                        last_snapshot.as_deref(),
                                    );
                                last_snapshot = Some(snapshot);
                                for response in responses {
                                    if tx.send(Ok(response)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => return,
                        }
                    }
                }
            }
        });

        let authorized = AuthorizedResponseStream::new(
            ReceiverStream::new(rx),
            &identity,
            self.verifier.clone(),
            self.max_stream_lifetime,
            StreamAuthSurface::XdsSotw,
        );
        Ok(Response::new(Box::pin(authorized)))
    }

    async fn delta_aggregated_resources(
        &self,
        request: Request<tonic::Streaming<DeltaDiscoveryRequest>>,
    ) -> Result<Response<Self::DeltaAggregatedResourcesStream>, Status> {
        let identity = match self.verify_jwt_metadata(request.metadata(), request.extensions()) {
            Ok(identity) => identity,
            Err(status) => {
                warn!(
                    method = "xDS.DeltaAggregatedResources",
                    status_code = ?status.code(),
                    status_message = %status.message(),
                    "xDS stream authentication rejected"
                );
                CpGrpcServer::audit_tenant_subscription(
                    "xDS.DeltaAggregatedResources",
                    "",
                    "",
                    "failure",
                    crate::grpc::cp_server::tenant_authentication_rejection_reason(&status),
                );
                return Err(status);
            }
        };
        let stream_namespace = match self.resolve_xds_namespace(&identity.allowed_namespaces) {
            Ok(namespace) => namespace,
            Err(status) => {
                warn!(
                    method = "xDS.DeltaAggregatedResources",
                    status_code = ?status.code(),
                    status_message = %status.message(),
                    "xDS stream namespace resolution rejected"
                );
                CpGrpcServer::audit_tenant_subscription(
                    "xDS.DeltaAggregatedResources",
                    "",
                    "",
                    "failure",
                    crate::grpc::cp_server::tenant_rejection_reason::NAMESPACE_NOT_AUTHORIZED,
                );
                return Err(status);
            }
        };
        let stream_principal_key =
            authenticated_principal_key(&stream_namespace, &identity.subject);
        // Delta reserves from the SAME controller as SotW, so splitting a flood
        // across the two ADS methods (or across connections) cannot double a
        // client's budget (issue #3741).
        let permit = self.reserve_stream_capacity(
            "xDS.DeltaAggregatedResources",
            &stream_namespace,
            &stream_principal_key,
        )?;

        CpGrpcServer::audit_tenant_subscription(
            "xDS.DeltaAggregatedResources",
            "",
            &stream_namespace,
            "success",
            "",
        );

        let mut requests = request.into_inner();
        let mut server = self.clone();
        server.ambient_udp_source_bearer_namespaces =
            identity.allowed_namespaces.effective_namespaces().cloned();
        let mut updates = server.updates_for_namespace(&stream_namespace);
        let (tx, rx) = mpsc::channel(server.stream_channel_capacity);
        let authorization = StreamAuthorizationLease::new(
            &identity,
            self.verifier.clone(),
            self.max_stream_lifetime,
        );
        let max_node_id_bytes = server.admission.limits().max_node_id_bytes;
        let first_request_timeout = server.admission.limits().first_request_timeout;

        tokio::spawn(async move {
            let authorization_end = authorization.wait_for_end();
            tokio::pin!(authorization_end);
            // Owns the permit for the whole stream lifetime; its `Drop` is the
            // single release path for every normal, error, cancellation, abort,
            // and shutdown exit below.
            let mut stream_guard = server.stream_guard(permit);
            let first_request_deadline = tokio::time::sleep(first_request_timeout);
            tokio::pin!(first_request_deadline);
            let mut node_id: Option<String> = None;
            let mut node_state_key: Option<String> = None;
            let mut stream_metadata = XdsStreamNodeMetadata::default();
            let mut snapshot_cache_key: Option<String> = None;
            let mut subscriptions: HashMap<String, XdsSubscription> = HashMap::new();
            let mut stream_config = XdsStreamConfig::new(server.filter_config_for_xds_request(
                server.config.load_full().as_ref(),
                &stream_namespace,
                None,
                XdsNodeScoping::default(),
            ));
            let mut last_sent_snapshot_by_type: HashMap<String, Arc<XdsSnapshot>> = HashMap::new();
            let mut last_accepted_snapshot_by_type: HashMap<String, Arc<XdsSnapshot>> =
                HashMap::new();
            loop {
                tokio::select! {
                    reason = &mut authorization_end => {
                        // Deliver the authoritative status into the authorized
                        // response wrapper. Dropping the producer alone can race
                        // paused-time deadline auto-advance on the wrapper and
                        // surface an unrelated Unauthenticated closure.
                        let _ = tx.send(Err(reason.status())).await;
                        return;
                    }
                    _ = &mut first_request_deadline,
                        if node_id.is_none() && !first_request_timeout.is_zero() =>
                    {
                        record_xds_admission_rejection(
                            "xDS.DeltaAggregatedResources",
                            &stream_namespace,
                            None,
                            XdsAdmissionRejection::FirstRequestTimeout,
                        );
                        let _ = tx
                            .send(Err(XdsAdmissionRejection::FirstRequestTimeout.into_status()))
                            .await;
                        return;
                    }
                    // The outbound response receiver is gone (tonic ended the
                    // RPC, or an in-process consumer dropped the stream):
                    // nothing can observe further work, so exit and let the
                    // guard release the permit, node-scoped state, broadcast
                    // receiver, and channel.
                    _ = tx.closed() => {
                        return;
                    }
                    maybe_request = requests.next() => {
                        let Some(request) = maybe_request else {
                            return;
                        };
                        let request = match request {
                            Ok(request) => request,
                            Err(err) => {
                                let _ = tx.send(Err(Status::internal(format!("Delta ADS request stream error: {err}")))).await;
                                return;
                            }
                        };
                        let requested_id = match requested_node_id(
                            request.node.as_ref(),
                            max_node_id_bytes,
                        ) {
                            Ok(requested) => requested,
                            Err(rejection) => {
                                record_xds_admission_rejection(
                                    "xDS.DeltaAggregatedResources",
                                    &stream_namespace,
                                    None,
                                    rejection,
                                );
                                let _ = tx.send(Err(rejection.into_status())).await;
                                return;
                            }
                        };
                        let current_node_id = match resolve_stream_node_id(
                            node_id.as_deref(),
                            requested_id,
                        ) {
                            Ok(node_id) => node_id,
                            Err(status) => {
                                // First-message `Node` omission is the only
                                // resolve failure while no node is established
                                // yet. Route it through the same bounded
                                // rejection accounting as an explicitly present
                                // empty id (counted above via
                                // `requested_node_id`) — never double-count.
                                if node_id.is_none() {
                                    record_xds_admission_rejection(
                                        "xDS.DeltaAggregatedResources",
                                        &stream_namespace,
                                        None,
                                        XdsAdmissionRejection::NodeIdEmpty,
                                    );
                                }
                                let _ = tx.send(Err(status)).await;
                                return;
                            }
                        };
                        let current_state_key = node_state_key.clone().unwrap_or_else(|| {
                            xds_state_key(
                                &stream_namespace,
                                &stream_principal_key,
                                &current_node_id,
                            )
                        });
                        let first_identified_request = node_id.is_none();
                        if node_id.is_none() {
                            if let Err(rejection) =
                                stream_guard.set_node_state_key(&current_state_key)
                            {
                                record_xds_admission_rejection(
                                    "xDS.DeltaAggregatedResources",
                                    &stream_namespace,
                                    Some(&current_node_id),
                                    rejection,
                                );
                                let _ = tx.send(Err(rejection.into_status())).await;
                                return;
                            }
                            node_id = Some(current_node_id.clone());
                            node_state_key = Some(current_state_key.clone());
                        };

                        // Record what this stream's `Node.metadata` declares
                        // before any snapshot is built, so Sidecar narrowing /
                        // the local-inbound view are computed for the right
                        // workload, and use the snapshot cache entry that
                        // matches it. ACKs carry `node: None` and keep what the
                        // stream already declared.
                        let metadata_changed = server.bind_stream_config_to_node(
                            &mut stream_config,
                            &mut stream_metadata,
                            &stream_namespace,
                            request.node.as_ref(),
                            first_identified_request,
                        );
                        let current_cache_key = match snapshot_cache_key.as_ref() {
                            Some(existing) if !metadata_changed => existing.clone(),
                            _ => {
                                let next_key =
                                    xds_snapshot_cache_key(&current_state_key, &stream_metadata);
                                stream_guard.set_snapshot_cache_key(&next_key);
                                snapshot_cache_key = Some(next_key.clone());
                                next_key
                            }
                        };

                        if let Err(status) = ensure_supported_type_url(&request.type_url) {
                            warn_xds_request_rejected(
                                "xDS.DeltaAggregatedResources",
                                &stream_namespace,
                                &current_node_id,
                                &request.type_url,
                                request.resource_names_subscribe.len(),
                                &status,
                            );
                            let _ = tx.send(Err(status)).await;
                            return;
                        }
                        if let Err(status) = enforce_subscription_limits(
                            &subscriptions,
                            &request.type_url,
                            request.resource_names_subscribe.len(),
                        ) {
                            warn_xds_request_rejected(
                                "xDS.DeltaAggregatedResources",
                                &stream_namespace,
                                &current_node_id,
                                &request.type_url,
                                request.resource_names_subscribe.len(),
                                &status,
                            );
                            let _ = tx.send(Err(status)).await;
                            return;
                        }
                        if subscriptions.is_empty() {
                            server.catch_up_pending_updates(
                                &mut updates,
                                &mut stream_config,
                                &stream_namespace,
                                stream_metadata.waypoint_name.clone(),
                                stream_metadata.scoping,
                            );
                        }

                        let ack_outcome = server.record_and_log_delta_ack(
                            stream_guard.nonce_key(),
                            &current_node_id,
                            &request,
                        );
                        remember_delta_accepted_snapshot(
                            ack_outcome.as_ref(),
                            &request.type_url,
                            &last_sent_snapshot_by_type,
                            &mut last_accepted_snapshot_by_type,
                        );
                        let previous = last_accepted_snapshot_by_type
                            .get(&request.type_url)
                            .cloned();
                        let stream_ctx = XdsStreamContext {
                            cache_key: &current_cache_key,
                            nonce_key: stream_guard.nonce_key(),
                            node_id: &current_node_id,
                            metadata: &stream_metadata,
                        };
                        if let Some((snapshot, response)) = server
                            .delta_response_for_stream_request_without_ack_key(
                                stream_ctx,
                                &stream_config,
                                &mut subscriptions,
                                &request,
                                previous.as_deref(),
                            )
                        {
                            let response_type_url = response.type_url.clone();
                            if tx.send(Ok(response)).await.is_err() {
                                return;
                            }
                            last_sent_snapshot_by_type.insert(response_type_url, snapshot);
                        }
                    }
                    update = updates.recv() => {
                        match update {
                            Ok(update) => {
                                let (Some(current_node_id), Some(current_cache_key)) =
                                    (node_id.as_ref(), snapshot_cache_key.as_ref())
                                else {
                                    server.apply_pre_node_xds_update_to_stream_config(
                                        &mut stream_config,
                                        &update,
                                        &stream_namespace,
                                    );
                                    continue;
                                };
                                if !server.apply_xds_update_to_stream_config(
                                    &mut stream_config,
                                    &update,
                                    &stream_namespace,
                                    stream_metadata.waypoint_name.clone(),
                                    stream_metadata.scoping,
                                ) {
                                    continue;
                                }
                                if subscriptions.is_empty() {
                                    continue;
                                }
                                let stream_ctx = XdsStreamContext {
                                    cache_key: current_cache_key,
                                    nonce_key: stream_guard.nonce_key(),
                                    node_id: current_node_id,
                                    metadata: &stream_metadata,
                                };
                                let (snapshot, responses) = server
                                    .delta_responses_for_stream_config_with_previous_by_type_key(
                                        stream_ctx,
                                        &subscriptions,
                                        &stream_config,
                                        &last_accepted_snapshot_by_type,
                                    );
                                for response in responses {
                                    let response_type_url = response.type_url.clone();
                                    if tx.send(Ok(response)).await.is_err() {
                                        return;
                                    }
                                    last_sent_snapshot_by_type
                                        .insert(response_type_url, Arc::clone(&snapshot));
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(n)) => {
                                warn!("xDS delta ADS stream lagged by {} config updates; sending fresh snapshots", n);
                                let (Some(current_node_id), Some(current_cache_key)) =
                                    (node_id.as_ref(), snapshot_cache_key.as_ref())
                                else {
                                    server.refresh_stream_config_from_current(
                                        &mut stream_config,
                                        &stream_namespace,
                                        None,
                                        XdsNodeScoping::default(),
                                    );
                                    continue;
                                };
                                server.refresh_stream_config_from_current(
                                    &mut stream_config,
                                    &stream_namespace,
                                    stream_metadata.waypoint_name.clone(),
                                    stream_metadata.scoping,
                                );
                                if subscriptions.is_empty() {
                                    continue;
                                }
                                let stream_ctx = XdsStreamContext {
                                    cache_key: current_cache_key,
                                    nonce_key: stream_guard.nonce_key(),
                                    node_id: current_node_id,
                                    metadata: &stream_metadata,
                                };
                                let (snapshot, responses) = server
                                    .delta_responses_for_stream_config_with_previous_by_type_key(
                                        stream_ctx,
                                        &subscriptions,
                                        &stream_config,
                                        &last_accepted_snapshot_by_type,
                                    );
                                for response in responses {
                                    let response_type_url = response.type_url.clone();
                                    if tx.send(Ok(response)).await.is_err() {
                                        return;
                                    }
                                    last_sent_snapshot_by_type
                                        .insert(response_type_url, Arc::clone(&snapshot));
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => return,
                        }
                    }
                }
            }
        });

        let authorized = AuthorizedResponseStream::new(
            ReceiverStream::new(rx),
            &identity,
            self.verifier.clone(),
            self.max_stream_lifetime,
            StreamAuthSurface::XdsDelta,
        );
        Ok(Response::new(Box::pin(authorized)))
    }
}

/// Extract and validate the `Node.id` carried on one ADS request.
///
/// Returns `Ok(None)` when the message carries no node (ACK/NACK follow-ups
/// legitimately omit it). An explicitly present empty id is rejected and
/// counted here. A **first-message** omission (`Ok(None)` while no node is
/// established yet) is rejected and counted at the resolve site in both SotW
/// and Delta relays, using the same `node_id_empty` reason without
/// double-counting this explicit-empty path. A **present** id is validated
/// against the configured contract before it is cloned, stored, keyed, or
/// logged, so a hostile value never reaches a map or a log line (issue #3741).
fn requested_node_id(
    node: Option<&super::proto::Node>,
    max_node_id_bytes: usize,
) -> Result<Option<&str>, XdsAdmissionRejection> {
    let Some(node) = node else {
        return Ok(None);
    };
    if node.id.is_empty() {
        return Err(XdsAdmissionRejection::NodeIdEmpty);
    }
    crate::xds::admission::validate_node_id(&node.id, max_node_id_bytes)?;
    Ok(Some(node.id.as_str()))
}

fn resolve_stream_node_id(
    current: Option<&str>,
    requested: Option<&str>,
) -> Result<String, Status> {
    match (current, requested) {
        (None, Some(requested)) => Ok(requested.to_string()),
        (None, None) => Err(Status::invalid_argument(
            XdsAdmissionRejection::NodeIdEmpty.status_message(),
        )),
        (Some(current), None) => Ok(current.to_string()),
        (Some(current), Some(requested)) if requested == current => Ok(requested.to_string()),
        // Never echo either id: both are client-supplied. The redacted digests
        // still let an operator correlate the two values across log lines.
        (Some(current), Some(requested)) => Err(Status::invalid_argument(format!(
            "xDS Node.id cannot change on an established stream: {} -> {}",
            redacted_identifier(current),
            redacted_identifier(requested)
        ))),
    }
}

/// Log and count one ADS admission rejection.
///
/// `namespace` is the CP-resolved tenant (server-side, bounded by CP
/// configuration), never caller-supplied text. The node id is reduced to a
/// non-reversible digest, and the metric carries only the bounded
/// [`XdsAdmissionRejection::metric_reason`] label — no node id, principal,
/// subject, token, or SPIFFE URI reaches `/metrics` or the log.
fn record_xds_admission_rejection(
    method: &'static str,
    namespace: &str,
    node_id: Option<&str>,
    rejection: XdsAdmissionRejection,
) {
    warn!(
        method,
        namespace,
        node = %node_id.map(redacted_identifier).unwrap_or_else(|| "unresolved".to_string()),
        reason = rejection.metric_reason(),
        "Rejecting xDS ADS stream at admission"
    );
    crate::plugins::mesh::prometheus_helpers::increment_xds_stream_rejected();
    crate::plugins::mesh::prometheus_helpers::increment_xds_stream_admission_rejection(
        rejection.metric_reason(),
    );
    crate::plugins::mesh::prometheus_helpers::increment_cp_grpc_stream_admission_rejection(
        "xds",
        rejection.metric_reason(),
    );
}

fn remember_delta_accepted_snapshot(
    ack_outcome: Option<&AckOutcome>,
    type_url: &str,
    last_sent_by_type: &HashMap<String, Arc<XdsSnapshot>>,
    last_accepted_by_type: &mut HashMap<String, Arc<XdsSnapshot>>,
) {
    if !matches!(
        ack_outcome,
        Some(AckOutcome::Acked | AckOutcome::VersionDrift { .. })
    ) {
        return;
    }
    if let Some(snapshot) = last_sent_by_type.get(type_url) {
        last_accepted_by_type.insert(type_url.to_string(), Arc::clone(snapshot));
    }
}

fn previous_resources_indexed<'a>(
    previous: Option<&'a XdsSnapshot>,
    type_url: &str,
) -> HashMap<&'a str, &'a XdsResource> {
    previous
        .map(|prev| {
            prev.resources(type_url)
                .iter()
                .map(|resource| (resource.name.as_str(), resource))
                .collect()
        })
        .unwrap_or_default()
}

/// SotW type URLs that make up a coherent mesh slice on the DP. Mirrors the DP
/// client's `REQUIRED_MESH_SLICE_TYPE_URLS`; keep the two in sync.
const REQUIRED_MESH_SLICE_SOTW_TYPE_URLS: [&str; 5] = [
    super::translator::CDS_TYPE_URL,
    super::translator::EDS_TYPE_URL,
    super::translator::LDS_TYPE_URL,
    super::translator::RDS_TYPE_URL,
    super::translator::ECDS_TYPE_URL,
];

fn is_required_mesh_slice_sotw_type_url(type_url: &str) -> bool {
    REQUIRED_MESH_SLICE_SOTW_TYPE_URLS.contains(&type_url)
}

/// True when any required mesh-slice type's resources changed between the
/// previous and current snapshot, regardless of which types the DP currently
/// subscribes to.
///
/// Coherence is a property of the snapshot, not of the current subscription
/// set. A policy-only ECDS change — or any required-type change that lands
/// during a startup/reconnect race before the DP has registered its full
/// required subscription set — must still force every subscribed required type
/// to be re-sent at the new snapshot version. Filtering to the currently
/// subscribed types would miss an ECDS-only change while the DP has only CDS
/// subscribed, leaving the DP's coherent required-version gate stuck (e.g.
/// CDS=vN while a later ECDS request lands ECDS=vN+1) until an unrelated change
/// or reconnect, hanging `wait_for_first_slice()`.
fn required_mesh_slice_resources_changed(
    previous: Option<&XdsSnapshot>,
    snapshot: &XdsSnapshot,
) -> bool {
    let Some(previous) = previous else {
        return false;
    };
    REQUIRED_MESH_SLICE_SOTW_TYPE_URLS.iter().any(|type_url| {
        !resources_equal_ignoring_version(
            previous.resources(type_url),
            snapshot.resources(type_url),
        )
    })
}

fn subscription_resources_changed(
    previous: Option<&XdsSnapshot>,
    snapshot: &XdsSnapshot,
    subscription: &XdsSubscription,
) -> bool {
    let Some(previous) = previous else {
        return true;
    };
    let previous_resources = previous.filtered_resources(
        &subscription.type_url,
        &subscription.resource_names,
        subscription.wildcard,
    );
    let next_resources = snapshot.filtered_resources(
        &subscription.type_url,
        &subscription.resource_names,
        subscription.wildcard,
    );
    !resources_equal_ignoring_version(previous_resources, next_resources)
}

fn subscription_change_affects_resources(
    snapshot: &XdsSnapshot,
    previous: Option<&XdsSubscription>,
    next: &XdsSubscription,
) -> bool {
    let Some(previous) = previous else {
        return true;
    };
    let previous_resources = snapshot.filtered_resources(
        &previous.type_url,
        &previous.resource_names,
        previous.wildcard,
    );
    let next_resources =
        snapshot.filtered_resources(&next.type_url, &next.resource_names, next.wildcard);
    !resources_equal_ignoring_version(previous_resources, next_resources)
}

fn resources_equal_ignoring_version<'a>(
    left: impl IntoIterator<Item = &'a XdsResource>,
    right: impl IntoIterator<Item = &'a XdsResource>,
) -> bool {
    fn content(resource: &XdsResource) -> (&str, &str, &[u8]) {
        (
            resource.name.as_str(),
            resource.type_url.as_str(),
            resource.value.as_slice(),
        )
    }
    left.into_iter()
        .map(content)
        .eq(right.into_iter().map(content))
}

fn build_sotw_subscription(
    previous: Option<&XdsSubscription>,
    node_id: &str,
    type_url: &str,
    resource_names: &[String],
) -> XdsSubscription {
    let has_wildcard = resource_names.iter().any(|name| name == "*")
        || (resource_names.is_empty() && previous.is_none_or(|subscription| subscription.wildcard));
    let mut resource_names = resource_names
        .iter()
        .filter(|name| name.as_str() != "*")
        .cloned()
        .collect::<Vec<_>>();
    resource_names.sort();
    resource_names.dedup();

    XdsSubscription {
        node_id: node_id.to_string(),
        type_url: type_url.to_string(),
        resource_names,
        wildcard: has_wildcard,
    }
}

fn build_delta_subscription(
    previous: Option<&XdsSubscription>,
    node_id: &str,
    type_url: &str,
    resource_names_subscribe: &[String],
    resource_names_unsubscribe: &[String],
) -> (XdsSubscription, bool, bool) {
    let explicit_subscription_request =
        !resource_names_subscribe.is_empty() || !resource_names_unsubscribe.is_empty();
    let mut resource_names = previous
        .map(|subscription| subscription.resource_names.clone())
        .unwrap_or_default();
    let mut wildcard = previous
        .map(|subscription| subscription.wildcard)
        .unwrap_or(resource_names_subscribe.is_empty() && resource_names_unsubscribe.is_empty());

    for name in resource_names_subscribe {
        if name == "*" {
            wildcard = true;
            continue;
        }
        if !resource_names.contains(name) {
            resource_names.push(name.clone());
        }
    }
    if !resource_names_subscribe.is_empty() {
        resource_names.sort();
    }
    if !resource_names_unsubscribe.is_empty() {
        let removed: HashSet<&str> = resource_names_unsubscribe
            .iter()
            .map(String::as_str)
            .collect();
        if removed.contains("*") {
            wildcard = false;
        }
        resource_names.retain(|name| !removed.contains(name.as_str()));
    }

    let subscription = XdsSubscription {
        node_id: node_id.to_string(),
        type_url: type_url.to_string(),
        resource_names,
        wildcard,
    };
    let changed = previous.is_none_or(|previous| previous != &subscription);
    (subscription, changed, explicit_subscription_request)
}

fn should_send_sotw_response(request: &DiscoveryRequest, resource_names_changed: bool) -> bool {
    request.response_nonce.is_empty() || resource_names_changed
}

fn should_send_delta_response(
    request: &DeltaDiscoveryRequest,
    resource_names_changed: bool,
    explicit_subscription_request: bool,
) -> bool {
    request.response_nonce.is_empty()
        || resource_names_changed
        || explicit_subscription_request
        || !request.initial_resource_versions.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::db_loader::IncrementalResult;
    use crate::identity::spiffe::{SpiffeId, TrustDomain};
    use crate::modes::mesh::config::{
        AppProtocol, MeshConfig, MeshPolicy, MeshService, MeshSidecar, MeshSidecarEgress,
        MeshWaypointBinding, MeshWaypointServiceRef, MtlsMode, PeerAuthentication, PolicyScope,
        ServicePort, Workload, WorkloadSelector,
    };
    use crate::time_compat::UtcTimestamp;
    use prost::Message;

    fn gateway_config_with_service(include_service: bool, version_second: u32) -> GatewayConfig {
        if include_service {
            gateway_config_with_named_service("api", version_second)
        } else {
            GatewayConfig {
                mesh: Some(Box::new(MeshConfig {
                    services: Vec::new(),
                    ..MeshConfig::default()
                })),
                loaded_at: format!("2026-05-05T12:00:{version_second:02}Z")
                    .parse::<UtcTimestamp>()
                    .unwrap(),
                ..GatewayConfig::default()
            }
        }
    }

    fn gateway_config_with_named_service(name: &str, version_second: u32) -> GatewayConfig {
        gateway_config_with_services(&[name], version_second)
    }

    fn gateway_config_with_services(names: &[&str], version_second: u32) -> GatewayConfig {
        GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                services: names.iter().map(|name| mesh_service(name)).collect(),
                ..MeshConfig::default()
            })),
            loaded_at: format!("2026-05-05T12:00:{version_second:02}Z")
                .parse::<UtcTimestamp>()
                .unwrap(),
            ..GatewayConfig::default()
        }
    }

    fn gateway_config_with_service_and_peer_auth(version_second: u32) -> GatewayConfig {
        GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                services: vec![mesh_service("api")],
                peer_authentications: vec![PeerAuthentication {
                    name: "strict".to_string(),
                    namespace: "default".to_string(),
                    scope: PolicyScope::Namespace {
                        namespace: "default".to_string(),
                    },
                    mtls_mode: MtlsMode::Strict,
                    port_overrides: HashMap::new(),
                }],
                ..MeshConfig::default()
            })),
            loaded_at: format!("2026-05-05T12:00:{version_second:02}Z")
                .parse::<UtcTimestamp>()
                .unwrap(),
            ..GatewayConfig::default()
        }
    }

    fn mesh_service(name: &str) -> MeshService {
        mesh_service_in_namespace("default", name)
    }

    fn mesh_service_in_namespace(namespace: &str, name: &str) -> MeshService {
        MeshService {
            cluster_ips: Vec::new(),
            name: name.to_string(),
            namespace: namespace.to_string(),
            ports: vec![ServicePort {
                port: 8080,
                protocol: AppProtocol::Http,
                name: Some("http".to_string()),
                target_port: None,
            }],
            workloads: Vec::new(),
            protocol_overrides: HashMap::new(),
            uid: None,
            allow_path_parameters: false,
        }
    }

    fn waypoint_gateway_config(service_name: &str, version_second: u32) -> GatewayConfig {
        GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                services: vec![mesh_service_in_namespace("default", service_name)],
                waypoint_bindings: vec![MeshWaypointBinding {
                    name: "waypoint".to_string(),
                    namespace: "infra".to_string(),
                    waypoint_for: "service".to_string(),
                    gateway_class_name: None,
                    services: vec![MeshWaypointServiceRef {
                        namespace: "default".to_string(),
                        name: service_name.to_string(),
                    }],
                }],
                ..MeshConfig::default()
            })),
            loaded_at: format!("2026-05-05T12:00:{version_second:02}Z")
                .parse::<UtcTimestamp>()
                .unwrap(),
            ..GatewayConfig::default()
        }
    }

    fn cluster_names(response: &DiscoveryResponse) -> Vec<String> {
        response
            .resources
            .iter()
            .map(|resource| {
                super::super::proto::Cluster::decode(resource.value.as_slice())
                    .expect("cluster resource should decode")
                    .name
            })
            .collect()
    }

    fn route_names(response: &DiscoveryResponse) -> Vec<String> {
        response
            .resources
            .iter()
            .map(|resource| {
                super::super::proto::RouteConfiguration::decode(resource.value.as_slice())
                    .expect("route resource should decode")
                    .name
            })
            .collect()
    }

    fn delta_cluster_names(response: &DeltaDiscoveryResponse) -> Vec<String> {
        response
            .resources
            .iter()
            .map(|resource| {
                let resource = resource
                    .resource
                    .as_ref()
                    .expect("delta resource should carry an Any payload");
                super::super::proto::Cluster::decode(resource.value.as_slice())
                    .expect("cluster resource should decode")
                    .name
            })
            .collect()
    }

    fn delta_route_names(response: &DeltaDiscoveryResponse) -> Vec<String> {
        response
            .resources
            .iter()
            .map(|resource| {
                let resource = resource
                    .resource
                    .as_ref()
                    .expect("delta resource should carry an Any payload");
                super::super::proto::RouteConfiguration::decode(resource.value.as_slice())
                    .expect("route resource should decode")
                    .name
            })
            .collect()
    }

    fn snapshot_cluster_names(snapshot: &XdsSnapshot) -> Vec<String> {
        snapshot
            .resources(super::super::translator::CDS_TYPE_URL)
            .iter()
            .map(|resource| {
                super::super::proto::Cluster::decode(resource.value.as_slice())
                    .expect("cluster resource should decode")
                    .name
            })
            .collect()
    }

    fn empty_delta(version_second: u32) -> IncrementalResult {
        IncrementalResult {
            added_or_modified_proxies: Vec::new(),
            removed_proxy_ids: Vec::new(),
            added_or_modified_consumers: Vec::new(),
            removed_consumer_ids: Vec::new(),
            added_or_modified_plugin_configs: Vec::new(),
            removed_plugin_config_ids: Vec::new(),
            added_or_modified_upstreams: Vec::new(),
            removed_upstream_ids: Vec::new(),
            sequence_cursor: 0,
            poll_timestamp: format!("2026-05-05T12:00:{version_second:02}Z")
                .parse::<UtcTimestamp>()
                .unwrap(),
        }
    }

    fn config_update(update_type: i32, config_json: String, version: String) -> ConfigUpdate {
        ConfigUpdate {
            update_type,
            config_json,
            version,
            timestamp: 0,
            ferrum_version: crate::FERRUM_VERSION.to_string(),
            trust_bundles_json: String::new(),
            heartbeat: false,
            config_sync_build: String::new(),
            config_source_stale_ms: 0,
        }
    }

    fn full_config_update(config: &GatewayConfig) -> ConfigUpdate {
        config_update(
            0,
            serde_json::to_string(config).expect("full config should serialize"),
            config.loaded_at.to_rfc3339(),
        )
    }

    fn delta_config_update(delta: &IncrementalResult) -> ConfigUpdate {
        config_update(
            1,
            serde_json::to_string(delta).expect("delta config should serialize"),
            delta.poll_timestamp.to_rfc3339(),
        )
    }

    fn test_server(config: GatewayConfig) -> XdsAdsServer {
        let (tx, _) = broadcast::channel(1);
        XdsAdsServer::new(
            Arc::new(ArcSwap::from_pointee(config)),
            tx,
            "x".repeat(32),
            "issuer".to_string(),
            "default".to_string(),
            32,
        )
    }

    fn test_server_with_sidecar_enforcement(
        config: GatewayConfig,
        sidecar_enforced: bool,
    ) -> XdsAdsServer {
        let (tx, _) = broadcast::channel(1);
        XdsAdsServer::with_sidecar_enforcement(
            Arc::new(ArcSwap::from_pointee(config)),
            tx,
            "x".repeat(32),
            "issuer".to_string(),
            "default".to_string(),
            32,
            sidecar_enforced,
        )
    }

    fn cds_subscription() -> HashMap<String, XdsSubscription> {
        wildcard_subscription(super::super::translator::CDS_TYPE_URL)
    }

    fn wildcard_subscription(type_url: &str) -> HashMap<String, XdsSubscription> {
        HashMap::from([(
            type_url.to_string(),
            XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: type_url.to_string(),
                resource_names: Vec::new(),
                wildcard: true,
            },
        )])
    }

    fn required_core_and_ecds_subscriptions() -> HashMap<String, XdsSubscription> {
        let mut subscriptions = wildcard_subscription(super::super::translator::CDS_TYPE_URL);
        subscriptions.extend(wildcard_subscription(
            super::super::translator::ECDS_TYPE_URL,
        ));
        subscriptions
    }

    fn test_guard(
        controller: &XdsAdmissionController,
        snapshot_cache: Arc<XdsSnapshotCache>,
        nonce_tracker: Arc<XdsNonceTracker>,
    ) -> XdsStreamGuard {
        let permit = controller
            .reserve_stream("ferrum", "principal-a")
            .expect("aggregate capacity available");
        XdsStreamGuard::new(
            permit,
            "test-stream".to_string(),
            snapshot_cache,
            nonce_tracker,
        )
    }

    #[test]
    fn stream_guard_set_node_state_key_propagates_ceiling_error() {
        let snapshot_cache = Arc::new(XdsSnapshotCache::new());
        let nonce_tracker = Arc::new(XdsNonceTracker::new());
        let controller = XdsAdmissionController::new(XdsAdmissionLimits {
            max_streams_per_node: 1,
            ..XdsAdmissionLimits::default()
        });

        let mut first = test_guard(&controller, snapshot_cache.clone(), nonce_tracker.clone());
        first
            .set_node_state_key("node-a")
            .expect("first stream for node admitted");

        let mut second = test_guard(&controller, snapshot_cache.clone(), nonce_tracker.clone());
        let rejection = second
            .set_node_state_key("node-a")
            .expect_err("second concurrent stream rejected by guard");
        assert_eq!(rejection, XdsAdmissionRejection::NodeStreams);
        assert_eq!(
            rejection.into_status().code(),
            tonic::Code::ResourceExhausted
        );

        // The rejected guard never registered, so dropping it must not free the
        // first stream's slot.
        drop(second);
        assert_eq!(
            controller.node_streams("node-a"),
            1,
            "a failed registration must neither consume nor free a slot"
        );

        // Releasing the first (registered) guard frees the only slot.
        drop(first);
        assert_eq!(controller.node_streams("node-a"), 0);
        assert_eq!(controller.active_nodes(), 0);
        assert_eq!(controller.active_streams(), 0);
        let mut third = test_guard(&controller, snapshot_cache, nonce_tracker);
        assert!(
            third.set_node_state_key("node-a").is_ok(),
            "after the registered stream drops, the slot is available"
        );
    }

    #[test]
    fn resolve_stream_node_id_rejects_mid_stream_mutation() {
        assert_eq!(
            resolve_stream_node_id(None, Some("node-a")).unwrap(),
            "node-a"
        );
        assert_eq!(
            resolve_stream_node_id(Some("node-a"), None).unwrap(),
            "node-a"
        );
        assert!(resolve_stream_node_id(Some("node-a"), Some("node-a")).is_ok());
        assert!(resolve_stream_node_id(Some("node-a"), Some("node-b")).is_err());
        let omitted = resolve_stream_node_id(None, None).expect_err("first-message Node omission");
        assert_eq!(omitted.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            omitted.message(),
            XdsAdmissionRejection::NodeIdEmpty.status_message()
        );
        assert!(
            !omitted.message().contains("node-"),
            "omission rejection must never echo caller data"
        );
    }

    #[test]
    fn ensure_supported_type_url_rejects_unknown_values() {
        assert!(ensure_supported_type_url(super::super::translator::CDS_TYPE_URL).is_ok());
        assert!(ensure_supported_type_url("type.googleapis.com/example.Unknown").is_err());
    }

    #[test]
    fn enforce_subscription_limits_rejects_new_type_url_beyond_limit() {
        let mut subscriptions = HashMap::new();
        for idx in 0..MAX_SUBSCRIPTIONS_PER_STREAM {
            subscriptions.insert(
                format!("type.googleapis.com/envoy.test.{idx}"),
                XdsSubscription {
                    node_id: "node-a".to_string(),
                    type_url: format!("type.googleapis.com/envoy.test.{idx}"),
                    resource_names: Vec::new(),
                    wildcard: true,
                },
            );
        }
        assert!(
            enforce_subscription_limits(&subscriptions, "type.googleapis.com/envoy.new", 0)
                .is_err()
        );
        assert!(
            enforce_subscription_limits(&subscriptions, "type.googleapis.com/envoy.test.0", 0)
                .is_ok()
        );
    }

    #[test]
    fn xds_sidecar_enforcement_filters_snapshot_services() {
        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                services: vec![mesh_service("api"), mesh_service("checkout")],
                sidecars: vec![MeshSidecar {
                    name: "default-scope".to_string(),
                    namespace: "default".to_string(),
                    workload_selector: None,
                    egress_inherits_defaults: false,
                    egress: vec![MeshSidecarEgress {
                        hosts: vec!["./api".to_string()],
                        port: None,
                    }],
                    ingress_declared: false,
                    ingress: Vec::new(),
                    outbound_traffic_policy: None,
                }],
                ..MeshConfig::default()
            })),
            loaded_at: "2026-05-05T12:00:00Z".parse::<UtcTimestamp>().unwrap(),
            ..GatewayConfig::default()
        };
        let server = test_server_with_sidecar_enforcement(config.clone(), true);

        let snapshot = server.snapshot_for_config("xds-node", &config);

        assert_eq!(
            snapshot_cluster_names(&snapshot),
            vec!["cluster/default/api/8080".to_string()]
        );
    }

    #[test]
    fn xds_prefilter_preserves_sidecar_admitted_cross_namespace_services() {
        let config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                services: vec![
                    mesh_service("api"),
                    mesh_service_in_namespace("beta", "checkout"),
                    mesh_service_in_namespace("gamma", "payments"),
                ],
                sidecars: vec![MeshSidecar {
                    name: "beta-egress".to_string(),
                    namespace: "default".to_string(),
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
                ..MeshConfig::default()
            })),
            loaded_at: "2026-05-05T12:00:00Z".parse::<UtcTimestamp>().unwrap(),
            ..GatewayConfig::default()
        };
        let server = test_server_with_sidecar_enforcement(config.clone(), true);

        let filtered = server.filter_config_for_xds_request(
            &config,
            "default",
            None,
            XdsNodeScoping::default(),
        );
        let mesh = filtered.mesh.as_ref().expect("mesh should remain");
        assert!(
            mesh.services
                .iter()
                .any(|service| service.namespace == "beta" && service.name == "checkout"),
            "xDS prefilter must keep sidecar-admitted beta service before snapshot slicing"
        );
        assert!(
            !mesh
                .services
                .iter()
                .any(|service| service.namespace == "gamma"),
            "xDS prefilter must still drop namespaces not admitted by the Sidecar"
        );

        let snapshot = server.snapshot_for_config("xds-node", &filtered);
        assert_eq!(
            snapshot_cluster_names(&snapshot),
            vec!["cluster/beta/checkout/8080".to_string()]
        );
    }

    /// The real ADS path for a NodeWaypoint: the prefilter runs without the
    /// node's workload identity, then the snapshot builder applies it. The
    /// capture inventory must come from the CP's pre-narrowing resolution: a
    /// destination outside the bearer bound is never rebuilt from a
    /// Sidecar-widened routing view, and an authorized destination keeps its
    /// own DENY on the AuthorizationPolicy carrier.
    #[test]
    fn xds_prefilter_to_snapshot_keeps_the_capture_inventory_authoritative() {
        use crate::modes::mesh::config::{MeshRule, NodeWaypointEndpoint, PolicyAction};
        use crate::xds::carrier::MeshSliceCarrier;

        let this_waypoint = "spiffe://cluster.local/ns/ferrum/sa/node-waypoint-a";
        let ledger = Workload {
            spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/payments/sa/ledger")
                .expect("spiffe"),
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "ledger".to_string())]),
                namespace: Some("payments".to_string()),
            },
            service_name: "ledger".to_string(),
            service_namespace: None,
            addresses: vec!["10.244.1.7".to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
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
                spiffe_id: SpiffeId::new(this_waypoint).expect("spiffe"),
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
                workloads: vec![ledger],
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
        let scoping = XdsNodeScoping {
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: true,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        };
        let capture_carriers = |server: &XdsAdsServer| {
            let metadata = XdsStreamNodeMetadata {
                workload_spiffe_id: Some(this_waypoint.to_string()),
                waypoint_name: None,
                scoping,
            };
            let filtered = server.filter_config_for_xds_request(&config, "ferrum", None, scoping);
            let snapshot =
                server.rebuild_snapshot_from_config_for_node("node-a", &metadata, &filtered);
            let mut destinations = Vec::new();
            let mut policies = None;
            for resource in snapshot.resources(super::super::translator::ECDS_TYPE_URL) {
                let typed_extension =
                    crate::xds::proto::TypedExtensionConfig::decode(resource.value.as_slice())
                        .expect("ECDS resource decodes");
                let Some(inner) = typed_extension.typed_config.as_ref() else {
                    continue;
                };
                match MeshSliceCarrier::decode(&inner.type_url, &inner.value)
                    .expect("carrier decodes")
                {
                    Some(MeshSliceCarrier::NodeWaypointCaptureDestinations(value)) => {
                        destinations = value;
                    }
                    Some(MeshSliceCarrier::NodeWaypointCaptureMeshPolicies(value)) => {
                        policies = Some(value);
                    }
                    _ => {}
                }
            }
            (destinations, policies)
        };

        let mut withheld =
            test_server_with_sidecar_enforcement(config.clone(), true).with_scope(CpScope::All);
        withheld.ambient_udp_source_bearer_namespaces = Some(HashSet::from(["ferrum".to_string()]));
        let (destinations, policies) = capture_carriers(&withheld);
        assert!(
            destinations.is_empty(),
            "a capture destination outside the bearer bound must not be rebuilt"
        );
        assert_eq!(
            policies,
            Some(Vec::new()),
            "the resolved (empty) inventory still carries its completeness evidence"
        );

        let mut authorized =
            test_server_with_sidecar_enforcement(config.clone(), true).with_scope(CpScope::All);
        authorized.ambient_udp_source_bearer_namespaces = Some(HashSet::from([
            "ferrum".to_string(),
            "payments".to_string(),
        ]));
        let (destinations, policies) = capture_carriers(&authorized);
        assert_eq!(
            destinations
                .iter()
                .map(|workload| workload.service_name.as_str())
                .collect::<Vec<_>>(),
            vec!["ledger"]
        );
        assert!(
            policies
                .expect("completeness evidence")
                .iter()
                .any(|policy| policy.name == "payments-deny"),
            "the authorized destination keeps its own DENY through the ADS prefilter"
        );
    }

    /// A second stream for a node whose metadata is already recorded (a
    /// reconnect racing the predecessor's teardown, or SotW beside Delta) must
    /// still leave the default-scoping placeholder: its first identified
    /// request rebuilds the stream config from the authoritative config under
    /// the node's capture scoping, so the inventory is `Resolved`.
    #[test]
    fn a_stream_for_an_already_known_node_resolves_its_capture_inventory() {
        use crate::modes::mesh::config::{NodeWaypointCaptureInventoryState, NodeWaypointEndpoint};

        let this_waypoint = "spiffe://cluster.local/ns/ferrum/sa/node-waypoint-a";
        let ledger = Workload {
            spiffe_id: SpiffeId::new("spiffe://cluster.local/ns/payments/sa/ledger")
                .expect("spiffe"),
            selector: WorkloadSelector {
                labels: HashMap::from([("app".to_string(), "ledger".to_string())]),
                namespace: Some("payments".to_string()),
            },
            service_name: "ledger".to_string(),
            service_namespace: None,
            addresses: vec!["10.244.1.7".to_string()],
            ports: Vec::new(),
            trust_domain: TrustDomain::new("cluster.local").expect("trust domain"),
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
                spiffe_id: SpiffeId::new(this_waypoint).expect("spiffe"),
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
                workloads: vec![ledger],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let server = test_server(config.clone()).with_scope(CpScope::All);
        let node = super::super::proto::Node {
            id: "node-a".to_string(),
            cluster: "ferrum".to_string(),
            metadata: crate::xds::carrier::encode_node_metadata_with_scoping(
                Some(this_waypoint),
                None,
                XdsNodeScoping {
                    ambient_udp_source_scoping: false,
                    node_waypoint_capture_scoping: true,
                    sidecar_http_routes: false,
                    service_waypoint_http_routes: false,
                    service_waypoint_l7_termination: false,
                    egress_admitted_workload_import: false,
                },
            ),
        };
        let placeholder = || {
            XdsStreamConfig::new(server.filter_config_for_xds_request(
                &config,
                "ferrum",
                None,
                XdsNodeScoping::default(),
            ))
        };
        let state = |stream: &XdsStreamConfig| {
            let mesh = stream.config.mesh.as_deref().expect("mesh");
            (
                mesh.node_waypoint_capture_inventory_state,
                mesh.node_waypoint_capture_destinations.len(),
            )
        };

        // First stream: metadata is new.
        let mut first = placeholder();
        let mut first_metadata = XdsStreamNodeMetadata::default();
        assert_eq!(
            state(&first).0,
            NodeWaypointCaptureInventoryState::NotResolved,
            "precondition: the placeholder is narrowed without an inventory"
        );
        assert!(server.bind_stream_config_to_node(
            &mut first,
            &mut first_metadata,
            "ferrum",
            Some(&node),
            true,
        ));
        assert_eq!(
            state(&first),
            (NodeWaypointCaptureInventoryState::Resolved, 1)
        );

        // Second stream of the same node: it owns its metadata, so its first
        // identified request binds its own placeholder too.
        let mut second = placeholder();
        let mut second_metadata = XdsStreamNodeMetadata::default();
        assert!(server.bind_stream_config_to_node(
            &mut second,
            &mut second_metadata,
            "ferrum",
            Some(&node),
            true,
        ));
        assert_eq!(
            state(&second),
            (NodeWaypointCaptureInventoryState::Resolved, 1)
        );

        // A later request with unchanged metadata does not refilter.
        let fingerprint = second.fingerprint.clone();
        assert!(!server.bind_stream_config_to_node(
            &mut second,
            &mut second_metadata,
            "ferrum",
            Some(&node),
            false,
        ));
        assert_eq!(second.fingerprint, fingerprint);
    }

    #[test]
    fn xds_config_fingerprint_distinguishes_capture_inventory_provenance() {
        use crate::modes::mesh::config::NodeWaypointCaptureInventoryState;

        let mut placeholder = gateway_config_with_service(true, 0);
        placeholder
            .mesh
            .as_mut()
            .expect("mesh should exist")
            .node_waypoint_capture_inventory_state = NodeWaypointCaptureInventoryState::NotResolved;
        let mut resolved = placeholder.clone();
        resolved
            .mesh
            .as_mut()
            .expect("mesh should exist")
            .node_waypoint_capture_inventory_state = NodeWaypointCaptureInventoryState::Resolved;
        assert_ne!(
            config_fingerprint(&placeholder),
            config_fingerprint(&resolved)
        );
    }

    #[test]
    fn xds_config_fingerprint_includes_runtime_capture_authorization_inventory() {
        let left = gateway_config_with_service(true, 0);
        let mut right = left.clone();
        right
            .mesh
            .as_mut()
            .expect("mesh should exist")
            .node_waypoint_capture_mesh_policies = vec![crate::modes::mesh::config::MeshPolicy {
            name: "payments-deny".to_string(),
            namespace: "payments".to_string(),
            scope: crate::modes::mesh::config::PolicyScope::Namespace {
                namespace: "payments".to_string(),
            },
            rules: vec![crate::modes::mesh::config::MeshRule {
                action: crate::modes::mesh::config::PolicyAction::Deny,
                ..crate::modes::mesh::config::MeshRule::default()
            }],
        }];

        assert_eq!(
            serde_json::to_vec(&left).expect("serialized config"),
            serde_json::to_vec(&right).expect("serialized config"),
            "the runtime-only capture inventory is skipped from raw GatewayConfig JSON"
        );
        assert_ne!(
            config_fingerprint(&left),
            config_fingerprint(&right),
            "a capture-only AuthorizationPolicy change must invalidate the xDS stream config"
        );
    }

    #[test]
    fn xds_config_fingerprint_includes_runtime_node_waypoint_assertors() {
        let mut left = gateway_config_with_service(true, 0);
        let mut right = left.clone();
        let waypoint_a =
            SpiffeId::new("spiffe://cluster.local/ns/ferrum/sa/node-waypoint-a").unwrap();
        let waypoint_b =
            SpiffeId::new("spiffe://cluster.local/ns/ferrum/sa/node-waypoint-b").unwrap();
        left.mesh
            .as_mut()
            .expect("mesh should exist")
            .node_waypoint_assertors = vec![crate::modes::mesh::config::NodeWaypointAssertor {
            spiffe_id: waypoint_a,
            asserts: Vec::new(),
        }];
        right
            .mesh
            .as_mut()
            .expect("mesh should exist")
            .node_waypoint_assertors = vec![crate::modes::mesh::config::NodeWaypointAssertor {
            spiffe_id: waypoint_b,
            asserts: Vec::new(),
        }];

        assert_eq!(
            serde_json::to_vec(&left).expect("serialized config"),
            serde_json::to_vec(&right).expect("serialized config"),
            "runtime-only assertors are intentionally skipped from raw GatewayConfig JSON"
        );
        assert_ne!(
            config_fingerprint(&left),
            config_fingerprint(&right),
            "xDS fingerprints must still invalidate when only runtime assertors change"
        );
    }

    #[test]
    fn xds_updates_subscribe_to_authenticated_namespace_channel() {
        let broadcasts = Arc::new(NamespaceBroadcasts::new(4));
        let server = test_server(gateway_config_with_service(true, 0))
            .with_namespace_broadcasts(broadcasts.clone());
        let mut tenant_a_updates = server.updates_for_namespace("tenant-a");
        let mut tenant_b_updates = server.updates_for_namespace("tenant-b");

        publish_namespace(&broadcasts, "tenant-b");

        assert!(matches!(
            tenant_a_updates.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            tenant_b_updates.try_recv(),
            Ok(XdsStreamUpdate::Wake)
        ));
        assert!(matches!(
            tenant_b_updates.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
    }

    fn publish_namespace(broadcasts: &NamespaceBroadcasts, namespace: &str) {
        CpGrpcServer::broadcast_namespace_update(
            broadcasts,
            namespace,
            &gateway_config_with_service(false, 1),
            &crate::grpc::cp_server::DpNodeRegistry::new(),
            &CpScope::All,
        );
    }

    /// Issue #8280: ADS streams never hold a receiver of the serialized
    /// payload, whatever kind of update is published, while a ConfigSync
    /// subscriber of the namespace still gets every payload.
    #[test]
    fn xds_streams_wake_without_receiving_the_configsync_payload() {
        let broadcasts = Arc::new(NamespaceBroadcasts::new(4));
        let server = test_server(gateway_config_with_service(true, 0))
            .with_namespace_broadcasts(broadcasts.clone());
        let mut ads: Vec<_> = (0..100)
            .map(|_| server.updates_for_namespace("tenant-a"))
            .collect();
        let payloads = broadcasts.sender_for("tenant-a");
        assert_eq!(payloads.receiver_count(), 0);
        let mut dp = payloads.subscribe();

        publish_namespace(&broadcasts, "tenant-a");
        CpGrpcServer::broadcast_namespace_delta(
            &broadcasts,
            "tenant-a",
            &empty_delta(2),
            "v2",
            &crate::grpc::cp_server::DpNodeRegistry::new(),
            // A trust-only change wakes ADS like any other publication.
            crate::config::gateway_trust::GatewayTrustPublication::Clear,
            &CpScope::All,
        );

        for updates in &mut ads {
            assert!(matches!(updates.try_recv(), Ok(XdsStreamUpdate::Wake)));
            assert!(matches!(updates.try_recv(), Ok(XdsStreamUpdate::Wake)));
            assert!(matches!(
                updates.try_recv(),
                Err(broadcast::error::TryRecvError::Empty)
            ));
        }
        assert_eq!(dp.try_recv().expect("full snapshot").update_type, 0);
        assert_eq!(dp.try_recv().expect("delta").update_type, 1);
    }

    /// A stream that fell behind the wake-ups is told so, and catching up
    /// leaves it on the current shared config.
    #[test]
    fn xds_lagged_wakes_recover_the_current_config() {
        let broadcasts = Arc::new(NamespaceBroadcasts::new(2));
        let server = test_server(gateway_config_with_named_service("old", 0))
            .with_namespace_broadcasts(broadcasts.clone());
        let mut updates = server.updates_for_namespace("default");
        let mut stream_config = XdsStreamConfig::new(server.filter_config_for_xds_request(
            &server.config.load_full(),
            "default",
            None,
            XdsNodeScoping::default(),
        ));
        server
            .config
            .store(Arc::new(gateway_config_with_named_service("new", 1)));
        for _ in 0..5 {
            publish_namespace(&broadcasts, "default");
        }

        server.catch_up_pending_updates(
            &mut updates,
            &mut stream_config,
            "default",
            None,
            XdsNodeScoping::default(),
        );

        let snapshot = server.snapshot_for_stream_config("node-a", &stream_config);
        assert_eq!(
            snapshot_cluster_names(&snapshot),
            vec!["cluster/default/new/8080".to_string()]
        );
        assert!(matches!(
            updates.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
    }

    /// Issue #8275: the change checks read borrowed resources, compare name,
    /// type and bytes in order, and ignore a version-only change.
    #[test]
    fn xds_change_checks_compare_borrowed_content() {
        const TYPE_URL: &str = "type.googleapis.com/test";
        let snapshot = |version: &str, resources: &[(&str, &[u8])]| {
            XdsSnapshot::new(
                "node-a".to_string(),
                version.to_string(),
                resources
                    .iter()
                    .map(|(name, value)| XdsResource {
                        name: name.to_string(),
                        type_url: TYPE_URL.to_string(),
                        version: version.to_string(),
                        value: value.to_vec(),
                    })
                    .collect(),
            )
        };
        let subscription = |names: &[&str], wildcard: bool| XdsSubscription {
            node_id: "node-a".to_string(),
            type_url: TYPE_URL.to_string(),
            resource_names: names.iter().map(|name| name.to_string()).collect(),
            wildcard,
        };
        let base = snapshot("v1", &[("a", b"1"), ("b", b"2"), ("c", b"3")]);

        // Selection keeps snapshot order and hands out the snapshot's own bytes.
        let names = ["c".to_string(), "a".to_string()];
        let selected: Vec<_> = base.filtered_resources(TYPE_URL, &names, false).collect();
        let stored = base.resources(TYPE_URL);
        assert_eq!(selected.len(), 2);
        assert!(std::ptr::eq(selected[0], &stored[0]));
        assert!(std::ptr::eq(selected[1], &stored[2]));
        // An empty selection has nothing left to scan, not just no match.
        let empty = base.filtered_resources(TYPE_URL, &[], false);
        assert_eq!(empty.size_hint(), (0, Some(0)));
        assert_eq!(empty.count(), 0);
        assert_eq!(base.filtered_resources(TYPE_URL, &[], true).count(), 3);

        let changed = |next: &XdsSnapshot, names: &[&str], wildcard: bool| {
            subscription_resources_changed(Some(&base), next, &subscription(names, wildcard))
        };
        let version_only = snapshot("v2", &[("a", b"1"), ("b", b"2"), ("c", b"3")]);
        assert!(!changed(&version_only, &[], true));
        let one_changed = snapshot("v2", &[("a", b"1"), ("b", b"x"), ("c", b"3")]);
        assert!(changed(&one_changed, &[], true));
        assert!(changed(&one_changed, &["b"], false));
        assert!(!changed(&one_changed, &["a", "c"], false));
        // A removal at the end leaves every remaining pair equal.
        let removed = snapshot("v2", &[("a", b"1"), ("b", b"2")]);
        assert!(changed(&removed, &[], true));
        assert!(changed(&removed, &["c"], false));
        assert!(!changed(&removed, &["a"], false));
        assert!(subscription_resources_changed(
            None,
            &base,
            &subscription(&[], true)
        ));

        assert!(!subscription_change_affects_resources(
            &base,
            Some(&subscription(&["a", "b", "c"], false)),
            &subscription(&[], true),
        ));
        assert!(subscription_change_affects_resources(
            &base,
            Some(&subscription(&["a"], false)),
            &subscription(&["a", "b"], false),
        ));
    }

    #[test]
    fn xds_state_keys_partition_same_node_id_by_namespace() {
        let server = test_server(gateway_config_with_service(true, 0));
        let stream_config = XdsStreamConfig::new(gateway_config_with_service(true, 0));
        let metadata = XdsStreamNodeMetadata::default();
        let tenant_a_key = xds_state_key("tenant-a", "principal-a", "node-a");
        let tenant_b_key = xds_state_key("tenant-b", "principal-a", "node-a");
        let tenant_a_cache_key = xds_snapshot_cache_key(&tenant_a_key, &metadata);
        let tenant_b_cache_key = xds_snapshot_cache_key(&tenant_b_key, &metadata);

        let tenant_a_snapshot = server.snapshot_for_stream_config_with_cache_key(
            &tenant_a_cache_key,
            "node-a",
            &metadata,
            &stream_config,
        );
        let tenant_b_snapshot = server.snapshot_for_stream_config_with_cache_key(
            &tenant_b_cache_key,
            "node-a",
            &metadata,
            &stream_config,
        );

        assert_ne!(tenant_a_key, tenant_b_key);
        assert_ne!(tenant_a_cache_key, tenant_b_cache_key);
        assert_eq!(tenant_a_snapshot.node_id, "node-a");
        assert_eq!(tenant_b_snapshot.node_id, "node-a");
        assert!(server.snapshot_cache.get(&tenant_a_cache_key).is_some());
        assert!(server.snapshot_cache.get(&tenant_b_cache_key).is_some());
        assert!(server.snapshot_cache.get("node-a").is_none());
    }

    #[test]
    fn xds_node_metadata_uses_authenticated_state_key_for_snapshot_build() {
        let config = waypoint_gateway_config("reviews", 0);
        let server = test_server(config.clone());
        let tenant_key = xds_state_key("infra", "principal-a", "node-a");
        let bare_node_key = "node-a";
        let metadata = XdsStreamNodeMetadata::from(crate::xds::carrier::XdsNodeMetadata {
            workload_spiffe_id: None,
            waypoint_name: Some("waypoint".to_string()),
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        });
        let tenant_cache_key = xds_snapshot_cache_key(&tenant_key, &metadata);
        let bare_cache_key = xds_snapshot_cache_key(bare_node_key, &metadata);

        let filtered = server.filter_config_for_xds_request(
            &config,
            "infra",
            metadata.waypoint_name.clone(),
            metadata.scoping,
        );
        let stream_config = XdsStreamConfig::new(filtered);
        let snapshot = server.snapshot_for_stream_config_with_cache_key(
            &tenant_cache_key,
            bare_node_key,
            &metadata,
            &stream_config,
        );

        assert_eq!(snapshot.node_id, bare_node_key);
        assert_eq!(
            snapshot_cluster_names(&snapshot),
            vec!["cluster/default/reviews/8080".to_string()]
        );
        assert!(server.snapshot_cache.get(&tenant_cache_key).is_some());
        assert!(server.snapshot_cache.get(&bare_cache_key).is_none());
    }

    #[test]
    fn xds_prefilter_preserves_waypoint_udp_source_policies_when_metadata_enables_scoping() {
        let mut config = waypoint_gateway_config("reviews", 0);
        let mesh = config.mesh.as_mut().expect("mesh should exist");
        mesh.workloads.push(Workload {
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
        });
        mesh.mesh_policies.push(MeshPolicy {
            name: "clients-source-policy".to_string(),
            namespace: "clients".to_string(),
            scope: PolicyScope::Namespace {
                namespace: "clients".to_string(),
            },
            rules: Vec::new(),
        });
        let source_scope =
            CpScope::Set(HashSet::from(["infra".to_string(), "clients".to_string()]));
        let server = test_server(config.clone()).with_scope(source_scope.clone());
        let mut bearer_multi_namespace_server =
            test_server(config.clone()).with_scope(source_scope.clone());
        bearer_multi_namespace_server.ambient_udp_source_bearer_namespaces =
            Some(HashSet::from(["infra".to_string(), "clients".to_string()]));
        let mut bearer_restricted_server = test_server(config.clone()).with_scope(source_scope);
        bearer_restricted_server.ambient_udp_source_bearer_namespaces =
            Some(HashSet::from(["infra".to_string()]));

        let without_udp = server.filter_config_for_xds_request(
            &config,
            "infra",
            Some("waypoint".to_string()),
            XdsNodeScoping::default(),
        );
        let with_udp = server.filter_config_for_xds_request(
            &config,
            "infra",
            Some("waypoint".to_string()),
            XdsNodeScoping {
                ambient_udp_source_scoping: true,
                node_waypoint_capture_scoping: false,
                sidecar_http_routes: false,
                service_waypoint_http_routes: false,
                service_waypoint_l7_termination: false,
                egress_admitted_workload_import: false,
            },
        );
        let bearer_restricted = bearer_restricted_server.filter_config_for_xds_request(
            &config,
            "infra",
            Some("waypoint".to_string()),
            XdsNodeScoping {
                ambient_udp_source_scoping: true,
                node_waypoint_capture_scoping: false,
                sidecar_http_routes: false,
                service_waypoint_http_routes: false,
                service_waypoint_l7_termination: false,
                egress_admitted_workload_import: false,
            },
        );
        let bearer_multi_namespace = bearer_multi_namespace_server.filter_config_for_xds_request(
            &config,
            "infra",
            Some("waypoint".to_string()),
            XdsNodeScoping {
                ambient_udp_source_scoping: true,
                node_waypoint_capture_scoping: false,
                sidecar_http_routes: false,
                service_waypoint_http_routes: false,
                service_waypoint_l7_termination: false,
                egress_admitted_workload_import: false,
            },
        );

        assert!(
            without_udp
                .mesh
                .expect("mesh should remain")
                .mesh_policies
                .is_empty()
        );
        assert_eq!(
            with_udp
                .mesh
                .expect("mesh should remain")
                .mesh_policies
                .len(),
            1,
            "xDS prefilter must retain source policies before snapshot slicing"
        );
        assert_eq!(
            bearer_multi_namespace
                .mesh
                .expect("mesh should remain")
                .mesh_policies
                .len(),
            1,
            "xDS prefilter must retain every bearer-authorized source namespace"
        );
        let restricted_mesh = bearer_restricted.mesh.expect("mesh should remain");
        assert!(restricted_mesh.workloads.is_empty());
        assert!(restricted_mesh.mesh_policies.is_empty());
    }

    #[test]
    fn xds_namespace_broadcast_refresh_preserves_waypoint_bound_services() {
        let config = waypoint_gateway_config("reviews", 0);
        let server = test_server(config.clone())
            .with_namespace_broadcasts(Arc::new(NamespaceBroadcasts::new(4)));
        let strict_payload = CpGrpcServer::filter_config_to_namespace(&config, "infra");
        let mut stream_config = XdsStreamConfig::new(strict_payload);

        assert!(server.apply_xds_update_to_stream_config(
            &mut stream_config,
            &XdsStreamUpdate::Wake,
            "infra",
            Some("waypoint".to_string()),
            XdsNodeScoping::default(),
        ));
        let state_key = xds_state_key("infra", "principal-a", "node-a");
        let metadata = XdsStreamNodeMetadata::from(crate::xds::carrier::XdsNodeMetadata {
            workload_spiffe_id: None,
            waypoint_name: Some("waypoint".to_string()),
            ambient_udp_source_scoping: false,
            node_waypoint_capture_scoping: false,
            sidecar_http_routes: false,
            service_waypoint_http_routes: false,
            service_waypoint_l7_termination: false,
            egress_admitted_workload_import: false,
        });
        let cache_key = xds_snapshot_cache_key(&state_key, &metadata);
        let snapshot = server.snapshot_for_stream_config_with_cache_key(
            &cache_key,
            "node-a",
            &metadata,
            &stream_config,
        );

        assert_eq!(
            snapshot_cluster_names(&snapshot),
            vec!["cluster/default/reviews/8080".to_string()]
        );
    }

    #[test]
    fn sotw_lag_recovery_rebuilds_and_sends_current_snapshot() {
        let server = test_server(gateway_config_with_service(true, 0));
        let subscriptions = cds_subscription();

        let initial = server.sotw_responses_for_subscriptions("node-a", &subscriptions);
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].resources.len(), 1);

        server
            .config
            .store(Arc::new(gateway_config_with_service(false, 1)));
        let recovered = server.sotw_responses_for_subscriptions("node-a", &subscriptions);

        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].resources.len(), 0);
        assert_ne!(recovered[0].nonce, initial[0].nonce);
    }

    #[test]
    fn sotw_update_skips_resend_when_only_loaded_at_changes() {
        // A bare `loaded_at` re-stamp with byte-identical mesh content (e.g. a
        // no-op DB re-poll) leaves every resource's bytes unchanged, so
        // content-based change detection sends nothing — no redundant SOTW
        // response (incl. the large workloads/services ECDS carriers) is
        // re-sent.
        let server = test_server(gateway_config_with_service(true, 0));
        let subscriptions = cds_subscription();

        let initial = server.sotw_responses_for_subscriptions("node-a", &subscriptions);
        assert_eq!(initial.len(), 1);

        server
            .config
            .store(Arc::new(gateway_config_with_service(true, 1)));
        let refreshed = server.sotw_responses_for_subscriptions("node-a", &subscriptions);

        assert!(
            refreshed.is_empty(),
            "a loaded_at-only bump with identical content must not re-send required mesh-slice types"
        );
    }

    #[test]
    fn sotw_policy_only_update_resends_unchanged_required_cds_for_coherence() {
        // ECDS carries mesh security policy. When a policy-only update changes
        // ECDS, subscribed required core resources are force-re-sent with the
        // new snapshot version so the DP never applies a mixed routing/policy
        // slice.
        //
        // This also covers the startup/reconnect race: the DP here has only
        // subscribed to CDS (its ECDS request has not landed yet), so the change
        // detection must inspect the whole snapshot, not just the current
        // subscription set. If CDS were left at the old version, a later initial
        // ECDS response at the new version would strand the DP at CDS=old/
        // ECDS=new and hang `wait_for_first_slice()` until an unrelated change.
        let server = test_server(gateway_config_with_service(true, 0));
        let subscriptions = cds_subscription();

        let initial = server.sotw_responses_for_subscriptions("node-a", &subscriptions);
        assert_eq!(initial.len(), 1);
        let initial_version = initial[0].version_info.clone();

        server
            .config
            .store(Arc::new(gateway_config_with_service_and_peer_auth(1)));
        let refreshed = server.sotw_responses_for_subscriptions("node-a", &subscriptions);

        assert_eq!(refreshed.len(), 1);
        assert_eq!(
            refreshed[0].type_url,
            super::super::translator::CDS_TYPE_URL
        );
        assert_ne!(
            refreshed[0].version_info, initial_version,
            "force-re-sent CDS must advance to the new snapshot version so a \
             later ECDS at that version converges coherently"
        );
    }

    #[test]
    fn sotw_update_skips_unchanged_non_required_effective_resources() {
        let server = test_server(gateway_config_with_service(true, 0));
        let subscriptions = wildcard_subscription(super::super::translator::SDS_TYPE_URL);

        let initial = server.sotw_responses_for_subscriptions("node-a", &subscriptions);
        assert_eq!(initial.len(), 1);
        assert!(initial[0].resources.is_empty());

        server
            .config
            .store(Arc::new(gateway_config_with_service(true, 1)));
        let unchanged = server.sotw_responses_for_subscriptions("node-a", &subscriptions);

        assert!(unchanged.is_empty());
    }

    #[test]
    fn sotw_policy_only_update_resends_required_core_and_ecds() {
        let server = test_server(gateway_config_with_service(true, 0));
        let subscriptions = required_core_and_ecds_subscriptions();

        let initial = server.sotw_responses_for_subscriptions("node-a", &subscriptions);
        assert_eq!(initial.len(), 2);

        server
            .config
            .store(Arc::new(gateway_config_with_service_and_peer_auth(1)));
        let refreshed = server.sotw_responses_for_subscriptions("node-a", &subscriptions);

        assert_eq!(
            refreshed.len(),
            2,
            "policy changes must refresh subscribed required types for coherent DP apply"
        );
        assert!(
            refreshed
                .iter()
                .any(|response| response.type_url == super::super::translator::ECDS_TYPE_URL)
        );
        assert!(
            refreshed
                .iter()
                .any(|response| response.type_url == super::super::translator::CDS_TYPE_URL)
        );
        assert_eq!(refreshed[0].version_info, refreshed[1].version_info);
    }

    #[test]
    fn sotw_update_uses_broadcast_payload_before_shared_config_swap() {
        let server = test_server(gateway_config_with_named_service("old", 0));
        let subscriptions = cds_subscription();
        let initial = server.sotw_responses_for_subscriptions("node-a", &subscriptions);
        assert_eq!(
            cluster_names(&initial[0]),
            vec!["cluster/default/old/8080".to_string()]
        );

        let mut stream_config = gateway_config_with_named_service("old", 0);
        let update_config = gateway_config_with_named_service("new", 1);
        let update = full_config_update(&update_config);

        assert!(XdsAdsServer::apply_update_to_stream_config(
            &mut stream_config,
            &update
        ));
        let responses = server.sotw_responses_for_subscriptions_from_config(
            "node-a",
            &subscriptions,
            &stream_config,
        );

        assert_eq!(responses.len(), 1);
        assert_eq!(
            cluster_names(&responses[0]),
            vec!["cluster/default/new/8080".to_string()]
        );
    }

    #[test]
    fn sotw_stream_previous_snapshot_is_not_shared_between_streams() {
        let server = test_server(gateway_config_with_service(true, 0));
        let subscriptions = cds_subscription();
        let previous = server.snapshot_for_config("node-a", &gateway_config_with_service(true, 0));
        let first_previous = Some(previous.clone());
        let second_previous = Some(previous);
        let next_config = gateway_config_with_service(false, 1);

        let (_, first_responses) = server
            .sotw_responses_for_subscriptions_from_config_with_previous(
                "node-a",
                &subscriptions,
                &next_config,
                first_previous.as_deref(),
            );
        let (_, second_responses) = server
            .sotw_responses_for_subscriptions_from_config_with_previous(
                "node-a",
                &subscriptions,
                &next_config,
                second_previous.as_deref(),
            );

        assert_eq!(first_responses.len(), 1);
        assert_eq!(second_responses.len(), 1);
        assert!(first_responses[0].resources.is_empty());
        assert!(second_responses[0].resources.is_empty());
    }

    #[test]
    fn stream_config_delta_update_uses_broadcast_payload_version() {
        let mut stream_config = gateway_config_with_service(true, 0);
        let delta = empty_delta(42);
        let update = delta_config_update(&delta);

        assert!(XdsAdsServer::apply_update_to_stream_config(
            &mut stream_config,
            &update
        ));

        assert_eq!(stream_config.loaded_at, delta.poll_timestamp);
    }

    #[test]
    fn pending_update_before_first_sotw_request_updates_stream_config() {
        let old_config = gateway_config_with_named_service("old", 0);
        let server = test_server(old_config.clone());
        let mut updates = server.updates_for_namespace("default");
        let new_config = gateway_config_with_named_service("new", 1);
        server
            .update_tx
            .send(full_config_update(&new_config))
            .expect("pending update should send");
        let mut stream_config = XdsStreamConfig::new(old_config);
        server.catch_up_pending_updates(
            &mut updates,
            &mut stream_config,
            "default",
            None,
            XdsNodeScoping::default(),
        );
        let mut subscriptions = HashMap::new();
        let request = DiscoveryRequest {
            type_url: super::super::translator::CDS_TYPE_URL.to_string(),
            resource_names: vec!["*".to_string()],
            ..DiscoveryRequest::default()
        };

        let (_, response) = server
            .sotw_response_for_stream_request(
                "node-a",
                &stream_config,
                &mut subscriptions,
                &request,
            )
            .expect("first SotW request should receive the caught-up snapshot");

        assert_eq!(
            cluster_names(&response),
            vec!["cluster/default/new/8080".to_string()]
        );
    }

    #[test]
    fn recv_update_before_first_sotw_request_updates_stream_config() {
        let old_config = gateway_config_with_named_service("old", 0);
        let server = test_server(old_config.clone());
        let new_config = gateway_config_with_named_service("new", 1);
        let update = XdsStreamUpdate::Payload(full_config_update(&new_config));
        let mut stream_config = XdsStreamConfig::new(old_config);

        server.apply_pre_node_xds_update_to_stream_config(&mut stream_config, &update, "default");

        let mut subscriptions = HashMap::new();
        let request = DiscoveryRequest {
            type_url: super::super::translator::CDS_TYPE_URL.to_string(),
            resource_names: vec!["*".to_string()],
            ..DiscoveryRequest::default()
        };
        let (_, response) = server
            .sotw_response_for_stream_request(
                "node-a",
                &stream_config,
                &mut subscriptions,
                &request,
            )
            .expect("first SotW request should receive the pre-node update snapshot");

        assert_eq!(
            cluster_names(&response),
            vec!["cluster/default/new/8080".to_string()]
        );
    }

    #[test]
    fn pending_update_before_first_delta_request_updates_stream_config() {
        let old_config = gateway_config_with_named_service("old", 0);
        let server = test_server(old_config.clone());
        let mut updates = server.updates_for_namespace("default");
        let new_config = gateway_config_with_named_service("new", 1);
        server
            .update_tx
            .send(full_config_update(&new_config))
            .expect("pending update should send");
        let mut stream_config = XdsStreamConfig::new(old_config);
        server.catch_up_pending_updates(
            &mut updates,
            &mut stream_config,
            "default",
            None,
            XdsNodeScoping::default(),
        );
        let request = DeltaDiscoveryRequest {
            type_url: super::super::translator::CDS_TYPE_URL.to_string(),
            resource_names_subscribe: vec!["*".to_string()],
            ..DeltaDiscoveryRequest::default()
        };
        let (subscription, _, _) = build_delta_subscription(
            None,
            "node-a",
            &request.type_url,
            &request.resource_names_subscribe,
            &request.resource_names_unsubscribe,
        );
        let previous = server.snapshot_cache.get("node-a");
        let snapshot = server.snapshot_for_stream_config("node-a", &stream_config);

        let response = server.delta_response(
            &snapshot,
            previous.as_deref(),
            &subscription,
            &request.initial_resource_versions,
            &request.resource_names_subscribe,
            &request.resource_names_unsubscribe,
        );

        assert_eq!(
            delta_cluster_names(&response),
            vec!["cluster/default/new/8080".to_string()]
        );
    }

    #[test]
    fn sotw_subscription_change_skips_response_when_effective_resources_match() {
        let config = gateway_config_with_service(true, 0);
        let server = test_server(config.clone());
        let mut subscriptions = cds_subscription();
        let snapshot = server.snapshot_for_config("node-a", &config);
        assert_eq!(
            snapshot
                .resources(super::super::translator::CDS_TYPE_URL)
                .len(),
            1
        );
        let name = "cluster/default/api/8080".to_string();
        let request = DiscoveryRequest {
            type_url: super::super::translator::CDS_TYPE_URL.to_string(),
            response_nonce: "stale-or-unknown".to_string(),
            resource_names: vec![name.clone()],
            ..DiscoveryRequest::default()
        };

        let response =
            server.sotw_response_for_request("node-a", &config, &mut subscriptions, &request);

        assert!(response.is_none());
        let subscription = subscriptions
            .get(super::super::translator::CDS_TYPE_URL)
            .expect("subscription should be tracked");
        assert!(!subscription.wildcard);
        assert_eq!(subscription.resource_names, vec![name]);
    }

    #[test]
    fn sotw_ack_outcome_still_applies_effective_subscription_change() {
        let config = gateway_config_with_services(&["api", "admin"], 0);
        let server = test_server(config.clone());
        let mut subscriptions = cds_subscription();
        let name = "cluster/default/api/8080".to_string();
        let request = DiscoveryRequest {
            type_url: super::super::translator::CDS_TYPE_URL.to_string(),
            response_nonce: "stale-or-unknown".to_string(),
            resource_names: vec![name.clone()],
            ..DiscoveryRequest::default()
        };

        let (_, response) = server
            .sotw_response_for_request("node-a", &config, &mut subscriptions, &request)
            .expect("subscription update should send the requested resource");

        let subscription = subscriptions
            .get(super::super::translator::CDS_TYPE_URL)
            .expect("subscription should be tracked");
        assert!(!subscription.wildcard);
        assert_eq!(subscription.resource_names, vec![name]);
        assert_eq!(response.resources.len(), 1);
    }

    #[test]
    fn sotw_explicit_rds_subscription_returns_only_requested_route() {
        let config = gateway_config_with_services(&["api", "admin"], 0);
        let server = test_server(config.clone());
        let mut subscriptions = HashMap::new();
        let requested = "route/default/api".to_string();
        let request = DiscoveryRequest {
            type_url: super::super::translator::RDS_TYPE_URL.to_string(),
            resource_names: vec![requested.clone()],
            ..DiscoveryRequest::default()
        };

        let (_, response) = server
            .sotw_response_for_request("node-a", &config, &mut subscriptions, &request)
            .expect("explicit RDS request should receive a response");

        let subscription = subscriptions
            .get(super::super::translator::RDS_TYPE_URL)
            .expect("RDS subscription should be tracked");
        assert!(!subscription.wildcard);
        assert_eq!(subscription.resource_names, vec![requested]);
        assert_eq!(route_names(&response), subscription.resource_names);
    }

    #[test]
    fn delta_explicit_rds_subscription_returns_only_requested_route() {
        let config = gateway_config_with_services(&["api", "admin"], 0);
        let server = test_server(config.clone());
        let stream_config = XdsStreamConfig::new(config);
        let mut subscriptions = HashMap::new();
        let requested = "route/default/api".to_string();
        let request = DeltaDiscoveryRequest {
            type_url: super::super::translator::RDS_TYPE_URL.to_string(),
            resource_names_subscribe: vec![requested.clone()],
            ..DeltaDiscoveryRequest::default()
        };

        let (_, response) = server
            .delta_response_for_stream_request(
                "node-a",
                &stream_config,
                &mut subscriptions,
                &request,
                None,
            )
            .expect("explicit RDS delta request should receive a response");

        assert_eq!(delta_route_names(&response), vec![requested]);
        assert!(response.removed_resources.is_empty());
        let subscription = subscriptions
            .get(super::super::translator::RDS_TYPE_URL)
            .expect("RDS subscription should be tracked");
        assert!(!subscription.wildcard);
        assert_eq!(subscription.resource_names, delta_route_names(&response));
    }

    #[test]
    fn delta_explicit_rds_subscription_unsubscribe_removes_route() {
        let config = gateway_config_with_services(&["api", "admin"], 0);
        let server = test_server(config.clone());
        let stream_config = XdsStreamConfig::new(config);
        let mut subscriptions = HashMap::new();
        let requested = "route/default/api".to_string();

        let subscribe_request = DeltaDiscoveryRequest {
            type_url: super::super::translator::RDS_TYPE_URL.to_string(),
            resource_names_subscribe: vec![requested.clone()],
            ..DeltaDiscoveryRequest::default()
        };
        let (subscribe_snapshot, subscribe_response) = server
            .delta_response_for_stream_request(
                "node-a",
                &stream_config,
                &mut subscriptions,
                &subscribe_request,
                None,
            )
            .expect("initial RDS subscribe should produce a response");
        assert_eq!(
            delta_route_names(&subscribe_response),
            vec![requested.clone()]
        );

        let unsubscribe_request = DeltaDiscoveryRequest {
            type_url: super::super::translator::RDS_TYPE_URL.to_string(),
            resource_names_unsubscribe: vec![requested.clone()],
            ..DeltaDiscoveryRequest::default()
        };
        let (_, unsubscribe_response) = server
            .delta_response_for_stream_request(
                "node-a",
                &stream_config,
                &mut subscriptions,
                &unsubscribe_request,
                Some(subscribe_snapshot.as_ref()),
            )
            .expect("RDS unsubscribe should produce a response");

        assert!(
            !delta_route_names(&unsubscribe_response).contains(&requested),
            "unsubscribed route should not appear in response resources"
        );
        assert_eq!(unsubscribe_response.removed_resources, vec![requested]);
        let subscription = subscriptions
            .get(super::super::translator::RDS_TYPE_URL)
            .expect("RDS subscription should still be tracked");
        assert!(!subscription.wildcard);
        assert!(subscription.resource_names.is_empty());
    }

    #[test]
    fn sotw_request_returns_exact_snapshot_for_stream_state() {
        let config = gateway_config_with_named_service("old", 0);
        let server = test_server(config.clone());
        let mut subscriptions = HashMap::new();
        let request = DiscoveryRequest {
            type_url: super::super::translator::CDS_TYPE_URL.to_string(),
            resource_names: vec!["*".to_string()],
            ..DiscoveryRequest::default()
        };

        let (last_sent_snapshot, initial_response) = server
            .sotw_response_for_request("node-a", &config, &mut subscriptions, &request)
            .expect("initial SotW request should send a snapshot");
        assert_eq!(
            cluster_names(&initial_response),
            vec!["cluster/default/old/8080".to_string()]
        );

        let next_config = gateway_config_with_named_service("new", 1);
        let shared_snapshot = server.snapshot_for_config("node-a", &next_config);
        assert!(
            shared_snapshot
                .version
                .starts_with(&format!("{}:", next_config.loaded_at.to_rfc3339()))
        );

        let (_, responses) = server.sotw_responses_for_subscriptions_from_config_with_previous(
            "node-a",
            &subscriptions,
            &next_config,
            Some(last_sent_snapshot.as_ref()),
        );

        assert_eq!(responses.len(), 1);
        assert_eq!(
            cluster_names(&responses[0]),
            vec!["cluster/default/new/8080".to_string()]
        );
    }

    #[test]
    fn snapshot_cache_rebuilds_when_same_timestamp_content_changes() {
        let old_config = gateway_config_with_named_service("old", 0);
        let server = test_server(old_config.clone());
        let old_snapshot = server.snapshot_for_config("node-a", &old_config);
        assert_eq!(
            old_snapshot.resources(super::super::translator::CDS_TYPE_URL)[0].name,
            "cluster/default/old/8080"
        );

        let new_config = gateway_config_with_named_service("new", 0);
        let new_snapshot = server.snapshot_for_config("node-a", &new_config);

        assert_eq!(
            new_snapshot.resources(super::super::translator::CDS_TYPE_URL)[0].name,
            "cluster/default/new/8080"
        );
        assert_ne!(old_snapshot.version, new_snapshot.version);
    }

    #[test]
    fn snapshot_cache_reuses_same_config_content_across_streams() {
        let config = gateway_config_with_named_service("api", 0);
        let server = test_server(config.clone());
        let first_stream = XdsStreamConfig::new(config.clone());
        let second_stream = XdsStreamConfig::new(config);

        let first = server.snapshot_for_stream_config("node-a", &first_stream);
        let second = server.snapshot_for_stream_config("node-a", &second_stream);

        assert!(std::sync::Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn snapshot_cache_rebuilds_after_stream_config_update() {
        let old_config = gateway_config_with_named_service("old", 0);
        let new_config = gateway_config_with_named_service("new", 0);
        let server = test_server(old_config.clone());
        let mut stream_config = XdsStreamConfig::new(old_config);

        let old_snapshot = server.snapshot_for_stream_config("node-a", &stream_config);
        assert!(stream_config.apply_update(&full_config_update(&new_config)));
        let new_snapshot = server.snapshot_for_stream_config("node-a", &stream_config);

        assert_eq!(
            new_snapshot.resources(super::super::translator::CDS_TYPE_URL)[0].name,
            "cluster/default/new/8080"
        );
        assert_ne!(old_snapshot.version, new_snapshot.version);
    }

    #[test]
    fn snapshot_cache_shares_one_snapshot_across_streams_after_a_config_update() {
        let old_config = gateway_config_with_named_service("old", 0);
        let update = full_config_update(&gateway_config_with_named_service("new", 1));
        let server = test_server(old_config.clone());
        let mut first_stream = XdsStreamConfig::new(old_config.clone());
        let mut second_stream = XdsStreamConfig::new(old_config);
        let before = server.snapshot_for_stream_config("node-a", &first_stream);

        assert!(first_stream.apply_update(&update));
        let first = server.snapshot_for_stream_config("node-a", &first_stream);
        assert!(second_stream.apply_update(&update));
        let second = server.snapshot_for_stream_config("node-a", &second_stream);

        assert!(!Arc::ptr_eq(&before, &first));
        assert!(Arc::ptr_eq(&first, &second));
    }

    /// Issue #8088: whatever a stream declares that shapes its snapshot must be
    /// part of the key, or two streams of one node serve each other's snapshot.
    #[test]
    fn snapshot_cache_key_covers_the_state_key_and_every_declared_input() {
        let base = XdsStreamNodeMetadata {
            workload_spiffe_id: Some("spiffe://cluster.local/ns/default/sa/client".to_string()),
            ..XdsStreamNodeMetadata::default()
        };
        let changed = |change: fn(&mut XdsStreamNodeMetadata)| {
            let mut metadata = base.clone();
            change(&mut metadata);
            metadata
        };
        let declared = [
            base.clone(),
            changed(|metadata| metadata.workload_spiffe_id = None),
            changed(|metadata| {
                metadata.workload_spiffe_id =
                    Some("spiffe://cluster.local/ns/default/sa/other".to_string());
            }),
            changed(|metadata| metadata.waypoint_name = Some("waypoint".to_string())),
            changed(|metadata| metadata.waypoint_name = metadata.workload_spiffe_id.take()),
            changed(|metadata| metadata.scoping.ambient_udp_source_scoping = true),
            changed(|metadata| metadata.scoping.node_waypoint_capture_scoping = true),
            changed(|metadata| metadata.scoping.sidecar_http_routes = true),
            changed(|metadata| metadata.scoping.service_waypoint_http_routes = true),
            changed(|metadata| metadata.scoping.service_waypoint_l7_termination = true),
            changed(|metadata| metadata.scoping.egress_admitted_workload_import = true),
        ];

        let mut keys = HashSet::new();
        for state_key in ["state-a", "state-b"] {
            for metadata in &declared {
                assert!(
                    keys.insert(xds_snapshot_cache_key(state_key, metadata)),
                    "{state_key} {metadata:?} must not share a key with another input"
                );
            }
        }
        assert!(
            keys.contains(&xds_snapshot_cache_key("state-a", &base)),
            "equal inputs must share one key"
        );
    }

    /// Resend a Delta generation exactly as the live stream does after a config
    /// update or broadcast lag: each subscribed type is diffed against the
    /// snapshot that type last had ACKed (`last_accepted_snapshot_by_type`).
    fn delta_resend(
        server: &XdsAdsServer,
        subscriptions: &HashMap<String, XdsSubscription>,
        config: GatewayConfig,
        accepted_by_type: &HashMap<String, Arc<XdsSnapshot>>,
    ) -> (Arc<XdsSnapshot>, Vec<DeltaDiscoveryResponse>) {
        let stream_config = XdsStreamConfig::new(config);
        let default_metadata = XdsStreamNodeMetadata::default();
        server.delta_responses_for_stream_config_with_previous_by_type_key(
            XdsStreamContext::for_test_node("node-a", &default_metadata),
            subscriptions,
            &stream_config,
            accepted_by_type,
        )
    }

    /// Record `snapshot` as ACKed for every subscribed type.
    fn accepted_for_all(
        subscriptions: &HashMap<String, XdsSubscription>,
        snapshot: &Arc<XdsSnapshot>,
    ) -> HashMap<String, Arc<XdsSnapshot>> {
        subscriptions
            .keys()
            .map(|type_url| (type_url.clone(), Arc::clone(snapshot)))
            .collect()
    }

    #[test]
    fn delta_lag_recovery_reports_removed_resources() {
        let server = test_server(gateway_config_with_service(true, 0));
        let subscriptions = cds_subscription();

        let (initial_snapshot, initial) = delta_resend(
            &server,
            &subscriptions,
            gateway_config_with_service(true, 0),
            &HashMap::new(),
        );
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].resources.len(), 1);
        assert!(initial[0].removed_resources.is_empty());

        let (_, recovered) = delta_resend(
            &server,
            &subscriptions,
            gateway_config_with_service(false, 1),
            &accepted_for_all(&subscriptions, &initial_snapshot),
        );

        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].resources.len(), 0);
        assert_eq!(
            recovered[0].removed_resources,
            vec!["cluster/default/api/8080".to_string()]
        );
    }

    #[test]
    fn delta_update_skips_unchanged_effective_resources() {
        let server = test_server(gateway_config_with_service(true, 0));
        let subscriptions = cds_subscription();

        let (initial_snapshot, initial) = delta_resend(
            &server,
            &subscriptions,
            gateway_config_with_service(true, 0),
            &HashMap::new(),
        );
        assert_eq!(initial.len(), 1);

        let (_, unchanged) = delta_resend(
            &server,
            &subscriptions,
            gateway_config_with_service(true, 1),
            &accepted_for_all(&subscriptions, &initial_snapshot),
        );

        assert!(unchanged.is_empty());
    }

    /// The resend diffs each type against ITS OWN last-accepted snapshot, not
    /// one shared previous: a type whose earlier response was never ACKed is
    /// re-sent in full even though a sibling type is already current.
    #[test]
    fn delta_resend_diffs_each_type_against_its_own_accepted_snapshot() {
        let server = test_server(gateway_config_with_service(true, 0));
        let cds = super::super::translator::CDS_TYPE_URL;
        let eds = super::super::translator::EDS_TYPE_URL;
        let mut subscriptions = wildcard_subscription(cds);
        subscriptions.extend(wildcard_subscription(eds));

        let (current, _) = delta_resend(
            &server,
            &subscriptions,
            gateway_config_with_service(true, 0),
            &HashMap::new(),
        );
        // CDS ACKed the current generation; EDS has nothing accepted yet.
        let accepted = HashMap::from([(cds.to_string(), Arc::clone(&current))]);

        let (_, responses) = delta_resend(
            &server,
            &subscriptions,
            gateway_config_with_service(true, 1),
            &accepted,
        );

        let resent: Vec<&str> = responses
            .iter()
            .map(|response| response.type_url.as_str())
            .collect();
        assert_eq!(
            resent,
            vec![eds],
            "only the type without an accepted snapshot is re-sent"
        );
        assert!(!responses[0].resources.is_empty());
        assert!(responses[0].removed_resources.is_empty());
    }

    #[test]
    fn delta_stream_previous_snapshot_is_not_shared_between_streams() {
        let server = test_server(gateway_config_with_service(true, 0));
        let subscriptions = cds_subscription();
        let previous = server.snapshot_for_config("node-a", &gateway_config_with_service(true, 0));
        let first_accepted = accepted_for_all(&subscriptions, &previous);
        let second_accepted = accepted_for_all(&subscriptions, &previous);

        let (_, first_responses) = delta_resend(
            &server,
            &subscriptions,
            gateway_config_with_service(false, 1),
            &first_accepted,
        );
        let (_, second_responses) = delta_resend(
            &server,
            &subscriptions,
            gateway_config_with_service(false, 1),
            &second_accepted,
        );

        assert_eq!(first_responses.len(), 1);
        assert_eq!(second_responses.len(), 1);
        assert!(first_responses[0].resources.is_empty());
        assert_eq!(
            first_responses[0].removed_resources,
            vec!["cluster/default/api/8080".to_string()]
        );
        assert!(second_responses[0].resources.is_empty());
        assert_eq!(
            second_responses[0].removed_resources,
            vec!["cluster/default/api/8080".to_string()]
        );
    }

    #[test]
    fn delta_initial_resource_versions_drive_removals_even_with_cached_snapshot() {
        let server = test_server(gateway_config_with_service(true, 0));
        let snapshot = server.rebuild_snapshot("node-a");
        server.snapshot_cache.insert(snapshot.clone());
        let cached_previous = server.snapshot_cache.get("node-a");
        let initial_resource_versions = HashMap::from([(
            "cluster/default/stale/8080".to_string(),
            "v-old".to_string(),
        )]);

        let response = server.delta_response(
            &snapshot,
            cached_previous.as_deref(),
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: Vec::new(),
                wildcard: true,
            },
            &initial_resource_versions,
            &[],
            &[],
        );

        assert_eq!(
            response.removed_resources,
            vec!["cluster/default/stale/8080".to_string()]
        );
    }

    #[test]
    fn delta_explicit_empty_subscription_returns_no_resources() {
        let server = test_server(gateway_config_with_service(true, 0));
        let snapshot = server.rebuild_snapshot("node-a");
        let response = server.delta_response(
            &snapshot,
            None,
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: Vec::new(),
                wildcard: false,
            },
            &HashMap::new(),
            &[],
            &[],
        );

        assert!(response.resources.is_empty());
        assert!(response.removed_resources.is_empty());
    }

    #[test]
    fn delta_subscription_resubscribe_is_explicit_without_state_change() {
        let previous = XdsSubscription {
            node_id: "node-a".to_string(),
            type_url: super::super::translator::CDS_TYPE_URL.to_string(),
            resource_names: vec!["cluster/default/api/8080".to_string()],
            wildcard: false,
        };
        let (subscription, changed, explicit) = build_delta_subscription(
            Some(&previous),
            "node-a",
            super::super::translator::CDS_TYPE_URL,
            &["cluster/default/api/8080".to_string()],
            &[],
        );

        assert_eq!(subscription, previous);
        assert!(!changed);
        assert!(explicit);

        let request = DeltaDiscoveryRequest {
            response_nonce: "stale-nonce".to_string(),
            resource_names_subscribe: vec!["cluster/default/api/8080".to_string()],
            ..DeltaDiscoveryRequest::default()
        };
        assert!(should_send_delta_response(&request, changed, explicit));
    }

    #[test]
    fn sotw_empty_after_explicit_subscription_is_not_wildcard() {
        let previous = build_sotw_subscription(
            None,
            "node-a",
            super::super::translator::CDS_TYPE_URL,
            &["cluster/default/api/8080".to_string()],
        );
        let subscription = build_sotw_subscription(
            Some(&previous),
            "node-a",
            super::super::translator::CDS_TYPE_URL,
            &[],
        );

        assert!(!subscription.wildcard);
        assert!(subscription.resource_names.is_empty());
    }

    #[test]
    fn sotw_initial_empty_subscription_is_wildcard() {
        let subscription =
            build_sotw_subscription(None, "node-a", super::super::translator::CDS_TYPE_URL, &[]);

        assert!(subscription.wildcard);
        assert!(subscription.resource_names.is_empty());
    }

    #[test]
    fn sotw_empty_after_explicit_wildcard_preserves_wildcard() {
        let previous = build_sotw_subscription(
            None,
            "node-a",
            super::super::translator::CDS_TYPE_URL,
            &["*".to_string()],
        );
        assert!(previous.wildcard);
        assert!(previous.resource_names.is_empty());

        let subscription = build_sotw_subscription(
            Some(&previous),
            "node-a",
            super::super::translator::CDS_TYPE_URL,
            &[],
        );

        assert!(subscription.wildcard);
        assert!(subscription.resource_names.is_empty());
    }

    #[test]
    fn delta_named_subscription_keeps_existing_wildcard_until_star_unsubscribed() {
        let previous = XdsSubscription {
            node_id: "node-a".to_string(),
            type_url: super::super::translator::CDS_TYPE_URL.to_string(),
            resource_names: Vec::new(),
            wildcard: true,
        };
        let (subscription, changed, explicit) = build_delta_subscription(
            Some(&previous),
            "node-a",
            super::super::translator::CDS_TYPE_URL,
            &["cluster/default/api/8080".to_string()],
            &[],
        );

        assert!(changed);
        assert!(explicit);
        assert!(subscription.wildcard);
        assert_eq!(
            subscription.resource_names,
            vec!["cluster/default/api/8080".to_string()]
        );

        let (subscription, changed, explicit) = build_delta_subscription(
            Some(&subscription),
            "node-a",
            super::super::translator::CDS_TYPE_URL,
            &[],
            &["*".to_string()],
        );

        assert!(changed);
        assert!(explicit);
        assert!(!subscription.wildcard);
        assert_eq!(
            subscription.resource_names,
            vec!["cluster/default/api/8080".to_string()]
        );
    }

    #[test]
    fn delta_initial_empty_subscription_is_wildcard() {
        let (subscription, changed, explicit) = build_delta_subscription(
            None,
            "node-a",
            super::super::translator::CDS_TYPE_URL,
            &[],
            &[],
        );

        assert!(changed);
        assert!(!explicit);
        assert!(subscription.wildcard);
        assert!(subscription.resource_names.is_empty());
    }

    #[test]
    fn delta_explicit_missing_subscription_returns_removed_resource() {
        let server = test_server(gateway_config_with_service(false, 0));
        let snapshot = server.rebuild_snapshot("node-a");
        let subscribed = "cluster/default/missing/8080".to_string();
        let response = server.delta_response(
            &snapshot,
            None,
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: vec![subscribed.clone()],
                wildcard: false,
            },
            &HashMap::new(),
            std::slice::from_ref(&subscribed),
            &[],
        );

        assert!(response.resources.is_empty());
        assert_eq!(response.removed_resources, vec![subscribed]);
    }

    #[test]
    fn delta_explicit_unsubscribe_returns_removed_when_absent_from_response() {
        let server = test_server(gateway_config_with_service(true, 0));
        let snapshot = server.rebuild_snapshot("node-a");
        let unsubscribed = "cluster/default/missing/8080".to_string();
        let previous_subscription = XdsSubscription {
            node_id: "node-a".to_string(),
            type_url: super::super::translator::CDS_TYPE_URL.to_string(),
            resource_names: vec![unsubscribed.clone()],
            wildcard: true,
        };
        let (subscription, changed, explicit) = build_delta_subscription(
            Some(&previous_subscription),
            "node-a",
            super::super::translator::CDS_TYPE_URL,
            &[],
            std::slice::from_ref(&unsubscribed),
        );

        assert!(changed);
        assert!(explicit);
        assert!(subscription.wildcard);
        assert!(subscription.resource_names.is_empty());

        let response = server.delta_response(
            &snapshot,
            None,
            &subscription,
            &HashMap::new(),
            &[],
            std::slice::from_ref(&unsubscribed),
        );

        assert_eq!(
            delta_cluster_names(&response),
            vec!["cluster/default/api/8080".to_string()]
        );
        assert_eq!(response.removed_resources, vec![unsubscribed]);
    }

    #[test]
    fn delta_subscription_unsubscribe_all_is_empty_not_wildcard() {
        let previous = XdsSubscription {
            node_id: "node-a".to_string(),
            type_url: super::super::translator::CDS_TYPE_URL.to_string(),
            resource_names: vec!["cluster/default/api/8080".to_string()],
            wildcard: false,
        };
        let (subscription, changed, explicit) = build_delta_subscription(
            Some(&previous),
            "node-a",
            super::super::translator::CDS_TYPE_URL,
            &[],
            &["cluster/default/api/8080".to_string()],
        );

        assert!(changed);
        assert!(explicit);
        assert!(!subscription.wildcard);
        assert!(subscription.resource_names.is_empty());
    }

    #[test]
    fn stream_guard_cleans_node_state_when_last_stream_exits() {
        let server = test_server(gateway_config_with_service(true, 0));
        let stream_config = XdsStreamConfig::new(gateway_config_with_service(true, 0));
        let metadata = XdsStreamNodeMetadata::default();
        let cache_key = xds_snapshot_cache_key("node-a", &metadata);

        {
            let mut guard = server.stream_guard(server.test_permit());
            guard
                .set_node_state_key("node-a")
                .expect("stream registers");
            guard.set_snapshot_cache_key(&cache_key);
            let _ = server.snapshot_for_stream_config_with_cache_key(
                &cache_key,
                "node-a",
                &metadata,
                &stream_config,
            );
            server.nonce_tracker.issue_nonce(
                guard.nonce_key(),
                super::super::translator::CDS_TYPE_URL,
                "v1",
            );
            assert!(server.snapshot_cache.get(&cache_key).is_some());
            assert_eq!(server.nonce_tracker.len(), 1);
        }

        assert!(server.snapshot_cache.get(&cache_key).is_none());
        assert!(server.nonce_tracker.is_empty());
        assert_eq!(server.admission.active_nodes(), 0);
        assert_eq!(server.admission.active_streams(), 0);
    }

    /// Three streams of one node, two of them with the same metadata: each exit
    /// takes only what no other stream uses (issue #8088).
    #[test]
    fn stream_guard_removes_only_its_own_state_of_a_shared_node() {
        const CDS: &str = super::super::translator::CDS_TYPE_URL;
        let server = test_server(gateway_config_with_service(true, 0));
        let stream_config = XdsStreamConfig::new(gateway_config_with_service(true, 0));
        let open = |metadata: &XdsStreamNodeMetadata| {
            let mut guard = server.stream_guard(server.test_permit());
            guard
                .set_node_state_key("node-a")
                .expect("stream registers within the per-node cap");
            let cache_key = xds_snapshot_cache_key("node-a", metadata);
            guard.set_snapshot_cache_key(&cache_key);
            server.snapshot_for_stream_config_with_cache_key(
                &cache_key,
                "node-a",
                metadata,
                &stream_config,
            );
            let nonce = server
                .nonce_tracker
                .issue_nonce(guard.nonce_key(), CDS, "v1");
            (guard, nonce)
        };
        let ack = |guard: &XdsStreamGuard, nonce: &str| {
            server
                .nonce_tracker
                .record_response(guard.nonce_key(), CDS, nonce, "v1", None)
        };
        let cached = |metadata: &XdsStreamNodeMetadata| {
            server
                .snapshot_cache
                .get(&xds_snapshot_cache_key("node-a", metadata))
                .is_some()
        };
        let old = XdsStreamNodeMetadata::default();
        let mut new = old.clone();
        new.scoping.egress_admitted_workload_import = true;

        let (old_first, old_first_nonce) = open(&old);
        let (old_second, old_second_nonce) = open(&old);
        let (mut upgraded, upgraded_nonce) = open(&new);
        assert_eq!(server.snapshot_cache.len(), 2, "one per capability set");
        assert_eq!(server.admission.active_nodes(), 1);
        // Each stream was sent a response after the previous one, and none of
        // that made another stream's ACK stale.
        assert_eq!(ack(&old_first, &old_first_nonce), AckOutcome::Acked);
        assert_eq!(ack(&old_second, &old_second_nonce), AckOutcome::Acked);
        assert_eq!(ack(&upgraded, &upgraded_nonce), AckOutcome::Acked);

        drop(old_first);
        assert!(cached(&old), "the second stream still uses it");
        assert_eq!(server.nonce_tracker.len(), 2);
        assert_eq!(ack(&old_second, &old_second_nonce), AckOutcome::Acked);

        drop(old_second);
        assert!(!cached(&old));
        assert!(cached(&new));
        assert_eq!(ack(&upgraded, &upgraded_nonce), AckOutcome::Acked);

        // A stream whose metadata changes gives up the entry it used before.
        upgraded.set_snapshot_cache_key(&xds_snapshot_cache_key("node-a", &old));
        assert!(!cached(&new));

        drop(upgraded);
        assert!(server.snapshot_cache.is_empty());
        assert!(server.nonce_tracker.is_empty());
        assert_eq!(server.admission.active_nodes(), 0);
        assert_eq!(server.admission.active_streams(), 0);
    }

    // ── Delta wire-byte reduction (GAP-2L.2) ──
    //
    // True delta xDS only sends resources the client doesn't already have:
    // - Resources known via `initial_resource_versions` with a matching version
    //   are omitted (the client already has the same bytes).
    // - Resources whose previous snapshot version + value match are omitted
    //   (no change since the last ACKed response for this type URL).
    // - Explicit re-subscribes still re-flow a fresh copy of the resource.

    #[test]
    fn delta_response_skips_unchanged_resources_against_previous_snapshot() {
        let server = test_server(gateway_config_with_services(&["api", "admin"], 0));
        let previous = server.snapshot_for_config(
            "node-a",
            &gateway_config_with_services(&["api", "admin"], 0),
        );
        // Update only "admin"; keep "api" identical to provoke wire-byte
        // reduction on the unchanged resource.
        let mut next_config = gateway_config_with_services(&["api", "admin"], 1);
        if let Some(mesh) = next_config.mesh.as_mut() {
            for service in &mut mesh.services {
                if service.name == "admin"
                    && let Some(port) = service.ports.first_mut()
                {
                    port.port = 8081;
                }
            }
        }
        let next_snapshot = server.snapshot_for_config("node-a", &next_config);

        let response = server.delta_response(
            &next_snapshot,
            Some(&previous),
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: Vec::new(),
                wildcard: true,
            },
            &HashMap::new(),
            &[],
            &[],
        );

        let names: Vec<_> = response.resources.iter().map(|r| r.name.clone()).collect();
        assert!(
            !names.iter().any(|n| n == "cluster/default/api/8080"),
            "unchanged resource should be omitted from delta response, got: {names:?}"
        );
        assert!(
            names
                .iter()
                .any(|n| n.starts_with("cluster/default/admin/")),
            "changed resource should appear, got: {names:?}"
        );
    }

    #[test]
    fn delta_response_skips_unchanged_resources_against_initial_resource_versions() {
        let server = test_server(gateway_config_with_service(true, 0));
        let snapshot = server.snapshot_for_config("node-a", &gateway_config_with_service(true, 0));
        let cluster_name = "cluster/default/api/8080".to_string();
        let cluster_version = snapshot
            .resources(super::super::translator::CDS_TYPE_URL)
            .iter()
            .find(|r| r.name == cluster_name)
            .map(|r| r.version.clone())
            .expect("CDS resource should be present");

        let initial_resource_versions = HashMap::from([(cluster_name.clone(), cluster_version)]);

        let response = server.delta_response(
            &snapshot,
            None,
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: Vec::new(),
                wildcard: true,
            },
            &initial_resource_versions,
            &[],
            &[],
        );

        assert!(
            response.resources.is_empty(),
            "client-known resource should be omitted on initial delta sync, got: {:?}",
            response
                .resources
                .iter()
                .map(|r| &r.name)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn delta_response_includes_resource_with_changed_version_against_initial() {
        let server = test_server(gateway_config_with_service(true, 0));
        let snapshot = server.snapshot_for_config("node-a", &gateway_config_with_service(true, 0));
        let cluster_name = "cluster/default/api/8080".to_string();
        let initial_resource_versions =
            HashMap::from([(cluster_name.clone(), "v-stale".to_string())]);

        let response = server.delta_response(
            &snapshot,
            None,
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: Vec::new(),
                wildcard: true,
            },
            &initial_resource_versions,
            &[],
            &[],
        );

        let names: Vec<_> = response.resources.iter().map(|r| r.name.clone()).collect();
        assert_eq!(
            names,
            vec![cluster_name],
            "stale-version resource should be re-flowed on initial delta sync"
        );
    }

    #[test]
    fn delta_response_resends_explicitly_resubscribed_unchanged_resource() {
        let server = test_server(gateway_config_with_service(true, 0));
        let previous = server.snapshot_for_config("node-a", &gateway_config_with_service(true, 0));
        let next_snapshot =
            server.snapshot_for_config("node-a", &gateway_config_with_service(true, 0));
        let cluster_name = "cluster/default/api/8080".to_string();

        let response = server.delta_response(
            &next_snapshot,
            Some(&previous),
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: vec![cluster_name.clone()],
                wildcard: false,
            },
            &HashMap::new(),
            std::slice::from_ref(&cluster_name),
            &[],
        );

        let names: Vec<_> = response.resources.iter().map(|r| r.name.clone()).collect();
        assert_eq!(
            names,
            vec![cluster_name],
            "explicit re-subscribe should re-flow the resource even when unchanged"
        );
    }

    #[test]
    fn delta_response_resends_explicit_wildcard_resubscribed_unchanged_resources() {
        let server = test_server(gateway_config_with_services(&["api", "admin"], 0));
        let previous = server.snapshot_for_config(
            "node-a",
            &gateway_config_with_services(&["api", "admin"], 0),
        );
        let next_snapshot = server.snapshot_for_config(
            "node-a",
            &gateway_config_with_services(&["api", "admin"], 0),
        );

        let response = server.delta_response(
            &next_snapshot,
            Some(&previous),
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: Vec::new(),
                wildcard: true,
            },
            &HashMap::new(),
            &["*".to_string()],
            &[],
        );

        let mut names: Vec<_> = response.resources.iter().map(|r| r.name.clone()).collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "cluster/default/admin/8080".to_string(),
                "cluster/default/api/8080".to_string(),
            ],
            "explicit wildcard re-subscribe should re-flow unchanged resources"
        );
    }

    #[test]
    fn delta_ack_baseline_advances_on_ack_but_not_nack() {
        let server = test_server(gateway_config_with_service(true, 0));
        let snapshot = server.snapshot_for_config("node-a", &gateway_config_with_service(true, 0));
        let type_url = super::super::translator::CDS_TYPE_URL.to_string();
        let last_sent = HashMap::from([(type_url.clone(), Arc::clone(&snapshot))]);
        let mut last_accepted = HashMap::new();

        remember_delta_accepted_snapshot(
            Some(&AckOutcome::Nacked {
                message: "invalid cluster".to_string(),
            }),
            &type_url,
            &last_sent,
            &mut last_accepted,
        );
        assert!(
            last_accepted.is_empty(),
            "NACKed delta responses must not become the skip baseline"
        );

        remember_delta_accepted_snapshot(
            Some(&AckOutcome::Acked),
            &type_url,
            &last_sent,
            &mut last_accepted,
        );
        let accepted = last_accepted
            .get(&type_url)
            .expect("ACK should promote the last sent snapshot");
        assert!(Arc::ptr_eq(accepted, &snapshot));
    }

    #[test]
    fn delta_response_includes_new_resource_not_in_previous_snapshot() {
        let server = test_server(gateway_config_with_services(&["api"], 0));
        let previous =
            server.snapshot_for_config("node-a", &gateway_config_with_services(&["api"], 0));
        let next_snapshot = server.snapshot_for_config(
            "node-a",
            &gateway_config_with_services(&["api", "billing"], 1),
        );

        let response = server.delta_response(
            &next_snapshot,
            Some(&previous),
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: Vec::new(),
                wildcard: true,
            },
            &HashMap::new(),
            &[],
            &[],
        );

        let names: Vec<_> = response.resources.iter().map(|r| r.name.clone()).collect();
        assert_eq!(
            names,
            vec!["cluster/default/billing/8080".to_string()],
            "delta should ship the newly-introduced resource only"
        );
    }

    /// Edge case: client reports a malformed (empty-string) version for a known
    /// resource name in `initial_resource_versions`. The empty string cannot
    /// match any server-computed per-resource version (which is a non-empty hex
    /// hash), so the resource must be re-flowed. Spoofing the version field is
    /// a no-op attack — the client just won't get the resource skipped.
    #[test]
    fn delta_response_reflows_resource_when_initial_version_is_empty_string() {
        let server = test_server(gateway_config_with_service(true, 0));
        let snapshot = server.snapshot_for_config("node-a", &gateway_config_with_service(true, 0));
        let cluster_name = "cluster/default/api/8080".to_string();
        let initial_resource_versions = HashMap::from([(cluster_name.clone(), String::new())]);

        let response = server.delta_response(
            &snapshot,
            None,
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: Vec::new(),
                wildcard: true,
            },
            &initial_resource_versions,
            &[],
            &[],
        );

        let names: Vec<_> = response.resources.iter().map(|r| r.name.clone()).collect();
        assert_eq!(
            names,
            vec![cluster_name],
            "malformed (empty-string) client version must not skip the resource"
        );
    }

    /// Mixed scenario: one resource removed AND one unchanged across snapshots.
    /// The delta filter must skip the unchanged resource on the response while
    /// `removed_resources` still surfaces the dropped name — the two paths are
    /// orthogonal.
    #[test]
    fn delta_response_emits_removed_resource_and_skips_unchanged_resource() {
        let server = test_server(gateway_config_with_services(&["api", "admin"], 0));
        let previous = server.snapshot_for_config(
            "node-a",
            &gateway_config_with_services(&["api", "admin"], 0),
        );
        // Drop "admin" entirely; keep "api" identical so it stays unchanged.
        let next_snapshot =
            server.snapshot_for_config("node-a", &gateway_config_with_services(&["api"], 0));

        let response = server.delta_response(
            &next_snapshot,
            Some(&previous),
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: Vec::new(),
                wildcard: true,
            },
            &HashMap::new(),
            &[],
            &[],
        );

        let names: Vec<_> = response.resources.iter().map(|r| r.name.clone()).collect();
        assert!(
            names.is_empty(),
            "unchanged resource must be omitted from delta, got: {names:?}"
        );
        assert_eq!(
            response.removed_resources,
            vec!["cluster/default/admin/8080".to_string()],
            "removed resource must still be surfaced alongside the delta filter"
        );
    }

    /// Defensive guard: even if a malicious or buggy client tries to spoof
    /// `initial_resource_versions` with a guessed hash that happens to match a
    /// stale server-computed version (functionally impossible with a 64-bit
    /// truncation, but check the contract anyway), the server's per-resource
    /// version is always recomputed from current resource bytes. A client
    /// claim is honored only when it byte-matches the server's current view,
    /// so a stale claim cannot suppress a real change.
    #[test]
    fn delta_response_reflows_resource_when_content_changes_even_if_client_spoofs_old_version() {
        let server = test_server(gateway_config_with_service(true, 0));
        let initial_snapshot =
            server.snapshot_for_config("node-a", &gateway_config_with_service(true, 0));
        let cluster_name = "cluster/default/api/8080".to_string();
        let old_version = initial_snapshot
            .resources(super::super::translator::CDS_TYPE_URL)
            .iter()
            .find(|r| r.name == cluster_name)
            .map(|r| r.version.clone())
            .expect("CDS resource should be present in initial snapshot");

        // Server-side content changes — port flips from 8080 to 8081, which
        // also renames the cluster. Build a fresh snapshot that carries a
        // cluster with name `cluster/default/api/8081` AND keep the client
        // claiming "I already have cluster/default/api/8080 at <old_version>".
        let mut next_config = gateway_config_with_service(true, 1);
        if let Some(mesh) = next_config.mesh.as_mut() {
            for service in &mut mesh.services {
                if let Some(port) = service.ports.first_mut() {
                    port.port = 8081;
                }
            }
        }
        let next_snapshot = server.snapshot_for_config("node-a", &next_config);
        let initial_resource_versions = HashMap::from([(cluster_name.clone(), old_version)]);

        let response = server.delta_response(
            &next_snapshot,
            None,
            &XdsSubscription {
                node_id: "node-a".to_string(),
                type_url: super::super::translator::CDS_TYPE_URL.to_string(),
                resource_names: Vec::new(),
                wildcard: true,
            },
            &initial_resource_versions,
            &[],
            &[],
        );

        let names: Vec<_> = response.resources.iter().map(|r| r.name.clone()).collect();
        assert_eq!(
            names,
            vec!["cluster/default/api/8081".to_string()],
            "renamed resource must be shipped; client's stale claim for the old name only suppresses the old name (which no longer exists)"
        );
        assert_eq!(
            response.removed_resources,
            vec![cluster_name],
            "old name absent from current snapshot must be reported removed even when client claimed a version for it"
        );
    }
}
