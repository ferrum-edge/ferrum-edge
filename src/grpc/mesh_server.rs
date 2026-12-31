//! Mesh gRPC server implementing the `MeshConfigSync` service.

use arc_swap::ArcSwap;
use futures_util::stream;
use std::collections::HashSet;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::broadcast;
use tokio::time::{Instant, interval_at};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{BroadcastStream, IntervalStream};
use tonic::{Request, Response, Status};
use tracing::{error, info, warn};

use super::admission::{
    CpGrpcAdmissionController, CpGrpcAdmissionLimits, CpGrpcStreamPermit, CpGrpcStreamSurface,
    record_native_rejection,
};
use super::auth::{
    AllowedNamespaces, AudienceRejectReason, AuthorizedResponseStream,
    DEFAULT_GRPC_MAX_STREAM_LIFETIME_SECONDS, GrpcAudiencePolicy, MESH_LOCAL_SUBSCRIBE_AUDIENCE,
    StreamAuthSurface, VerifiedGrpcIdentity, remote_discovery_audience,
};
use super::cp_server::{CpGrpcServer, CpScope, DEFAULT_CP_DP_JWT_ISSUER};
use super::cp_trust::{CpDpVerifier, CpDpVerifierStore, CpGrpcConnectInfo};
use super::mesh_registry::{MeshNodeInfo, MeshNodeRegistry};
use super::mesh_slice_drift::{
    MeshSliceDriftAdmitError, MeshSliceDriftRegistry, MeshSliceReportRejection,
    MeshSliceReportStatus, validate_version,
};
use super::proto::mesh_config_sync_server::{MeshConfigSync, MeshConfigSyncServer};
use super::proto::{
    MeshConfigUpdate, MeshSliceRejectReason, MeshSliceStatusPhase, MeshSliceStatusReport,
    MeshSliceStatusResponse, MeshSubscribeRequest,
};
use crate::FERRUM_VERSION;
use crate::config::db_loader::IncrementalResult;
use crate::config::incremental_apply::apply_incremental_to_config_snapshot;
use crate::config::types::{GatewayConfig, default_namespace};
use crate::modes::mesh::slice::{MeshSlice, MeshSliceRequest};
use crate::time_compat::UtcTimestamp;

pub const MESH_SUBSCRIBE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub enum MeshConfigBroadcast {
    Full(Arc<GatewayConfig>),
    /// The accepted partitions of one poll. Shared, never copied per receiver:
    /// each stream clones only the rows it can use (issue #8281).
    Delta {
        result: Arc<IncrementalResult>,
        version: String,
    },
}

struct TrackedMeshStream<S> {
    inner: Pin<Box<S>>,
    _admission_permit: CpGrpcStreamPermit,
    registry: Arc<MeshNodeRegistry>,
    drift: Arc<MeshSliceDriftRegistry>,
    config: Arc<ArcSwap<GatewayConfig>>,
    node_id: String,
    drift_key: String,
    connected_at: UtcTimestamp,
    /// Opaque drift-session generation. Never logged or published.
    session_token: Option<String>,
}

impl<S> Drop for TrackedMeshStream<S> {
    fn drop(&mut self) {
        self.registry
            .remove_if_stale_key(&self.drift_key, self.connected_at);
        if let Some(session_token) = self.session_token.as_deref() {
            self.drift.mark_disconnected_with_config(
                &self.drift_key,
                session_token,
                self.config.as_ref(),
                UtcTimestamp::now(),
            );
        }
        info!(
            "{}",
            crate::startup::sanitize_startup_cause(
                format!("Mesh node {:?} disconnected (stream dropped)", self.node_id),
                &[]
            )
        );
    }
}

impl<S> tokio_stream::Stream for TrackedMeshStream<S>
where
    S: tokio_stream::Stream,
{
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(item)) => {
                self.registry
                    .touch_heartbeat_key(&self.drift_key, self.connected_at);
                Poll::Ready(Some(item))
            }
            other => other,
        }
    }
}

pub struct MeshGrpcServer {
    config: Arc<ArcSwap<GatewayConfig>>,
    admission: CpGrpcAdmissionController,
    /// Shared with the ConfigSync and xDS servers so native MeshSubscribe
    /// enforces the same namespace-bound verification credentials
    /// (advisory GHSA-3f2j-wwqw-grmg).
    verifier: Arc<CpDpVerifierStore>,
    max_stream_lifetime: Duration,
    expected_issuer: String,
    mesh_update_tx: broadcast::Sender<MeshConfigBroadcast>,
    registry: Arc<MeshNodeRegistry>,
    namespace: String,
    scope: CpScope,
    require_ns_claim: bool,
    /// Mirror of `EnvConfig.mesh_sidecar_enforced`. Threaded through every
    /// per-subscriber slice request so DP-facing slices honor the operator's
    /// rollout decision. Default `false` preserves existing CP behavior.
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
    /// Mirror of `FERRUM_MESH_CLUSTER_AUDIENCE`: the stable, operator-visible
    /// identifier THIS cluster is known by to its multi-cluster peers (the
    /// value peers put in `RemoteCluster.name`). Cross-cluster remote-discovery
    /// subscriptions must present a JWT whose single `aud` is
    /// `remote_discovery_audience(this value)`. `None` means the operator has
    /// not enabled cross-cluster discovery serving here, and every
    /// `remote_discovery` subscription is refused (fail closed) — it is never
    /// a permissive posture. Issue #2475.
    ///
    /// Precomputed at build time into the full expected `aud` string so the
    /// per-subscription check is a borrow + compare, never a `format!`.
    expected_remote_discovery_audience: Option<String>,
    /// CP-side per-DP desired/sent/ack/nack tracker (issue #3265).
    drift: Arc<MeshSliceDriftRegistry>,
}

pub struct MeshGrpcServerBuilder {
    config: Arc<ArcSwap<GatewayConfig>>,
    admission: CpGrpcAdmissionController,
    verifier: Arc<CpDpVerifierStore>,
    max_stream_lifetime: Duration,
    channel_capacity: usize,
    registry: Arc<MeshNodeRegistry>,
    drift: Arc<MeshSliceDriftRegistry>,
    expected_issuer: String,
    namespace: String,
    scope: CpScope,
    require_ns_claim: bool,
    sidecar_enforced: bool,
    sidecar_enforced_dry_run: bool,
    sidecar_identity_narrowing: bool,
    cluster_domain: String,
    cluster_audience: Option<String>,
}

impl MeshGrpcServerBuilder {
    fn new(config: Arc<ArcSwap<GatewayConfig>>, jwt_secret: String) -> Self {
        Self {
            config,
            admission: CpGrpcAdmissionController::new(CpGrpcAdmissionLimits::default()),
            verifier: Arc::new(CpDpVerifierStore::new(CpDpVerifier::SharedSecret(
                jwt_secret,
            ))),
            max_stream_lifetime: Duration::from_secs(DEFAULT_GRPC_MAX_STREAM_LIFETIME_SECONDS),
            channel_capacity: 128,
            registry: Arc::new(MeshNodeRegistry::new()),
            drift: Arc::new(MeshSliceDriftRegistry::new()),
            expected_issuer: DEFAULT_CP_DP_JWT_ISSUER.to_string(),
            namespace: default_namespace(),
            scope: CpScope::Single(default_namespace()),
            require_ns_claim: false,
            sidecar_enforced: false,
            sidecar_enforced_dry_run: false,
            sidecar_identity_narrowing: true,
            cluster_domain: crate::modes::mesh::dns_proxy::DEFAULT_CLUSTER_DOMAIN.to_string(),
            cluster_audience: None,
        }
    }

    pub fn channel_capacity(mut self, channel_capacity: usize) -> Self {
        self.channel_capacity = channel_capacity;
        self
    }

    pub fn admission(mut self, admission: CpGrpcAdmissionController) -> Self {
        self.admission = admission;
        self
    }

    pub fn registry(mut self, registry: Arc<MeshNodeRegistry>) -> Self {
        self.registry = registry;
        self
    }

    pub fn drift(mut self, drift: Arc<MeshSliceDriftRegistry>) -> Self {
        self.drift = drift;
        self
    }

    pub fn expected_issuer(mut self, expected_issuer: String) -> Self {
        self.expected_issuer = expected_issuer;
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

    pub fn namespace(mut self, namespace: String) -> Self {
        self.scope = CpScope::Single(namespace.clone());
        self.namespace = namespace;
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

    pub fn sidecar_enforced(mut self, sidecar_enforced: bool) -> Self {
        self.sidecar_enforced = sidecar_enforced;
        self
    }

    pub fn sidecar_enforced_dry_run(mut self, sidecar_enforced_dry_run: bool) -> Self {
        self.sidecar_enforced_dry_run = sidecar_enforced_dry_run;
        self
    }

    pub fn sidecar_identity_narrowing(mut self, sidecar_identity_narrowing: bool) -> Self {
        self.sidecar_identity_narrowing = sidecar_identity_narrowing;
        self
    }

    pub fn cluster_domain(mut self, cluster_domain: String) -> Self {
        self.cluster_domain = cluster_domain;
        self
    }

    /// Set this cluster's remote-discovery audience identity
    /// (`FERRUM_MESH_CLUSTER_AUDIENCE`). An empty/blank value is treated as
    /// unset, which keeps cross-cluster discovery refused rather than
    /// accepting an empty audience.
    pub fn cluster_audience(mut self, cluster_audience: Option<String>) -> Self {
        self.cluster_audience = cluster_audience
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        self
    }

    pub fn build(self) -> (MeshGrpcServer, broadcast::Sender<MeshConfigBroadcast>) {
        let (tx, _) = broadcast::channel(self.channel_capacity.max(1));
        let tx_clone = tx.clone();
        (
            MeshGrpcServer {
                config: self.config,
                admission: self.admission,
                verifier: self.verifier,
                max_stream_lifetime: self.max_stream_lifetime,
                expected_issuer: self.expected_issuer,
                mesh_update_tx: tx,
                registry: self.registry,
                drift: self.drift,
                namespace: self.namespace,
                scope: self.scope,
                require_ns_claim: self.require_ns_claim,
                sidecar_enforced: self.sidecar_enforced,
                sidecar_enforced_dry_run: self.sidecar_enforced_dry_run,
                sidecar_identity_narrowing: self.sidecar_identity_narrowing,
                cluster_domain: self.cluster_domain,
                expected_remote_discovery_audience: self
                    .cluster_audience
                    .as_deref()
                    .map(remote_discovery_audience),
            },
            tx_clone,
        )
    }
}

impl MeshGrpcServer {
    pub fn builder(
        config: Arc<ArcSwap<GatewayConfig>>,
        jwt_secret: String,
    ) -> MeshGrpcServerBuilder {
        MeshGrpcServerBuilder::new(config, jwt_secret)
    }

    pub fn into_service(self) -> MeshConfigSyncServer<Self> {
        MeshConfigSyncServer::new(self)
    }

    fn check_namespace(
        &self,
        mesh_namespace: &str,
        allowed: &AllowedNamespaces,
    ) -> Result<(), Status> {
        CpGrpcServer::authorise_namespace_for_scope(
            &self.scope,
            self.require_ns_claim,
            allowed,
            mesh_namespace,
        )
        .map_err(|status| {
            if matches!(self.scope, CpScope::Single(_))
                && status.code() == tonic::Code::FailedPrecondition
            {
                return Status::failed_precondition(format!(
                    "Mesh namespace {:?} does not match CP namespace {:?}. \
                     A single CP serves a single namespace; deploy a separate CP \
                     instance per namespace.",
                    mesh_namespace, self.namespace
                ));
            }
            status
        })
    }

    /// Audience policy for one `MeshSubscribe` request.
    ///
    /// Both branches require distinct audiences and fail closed, which is why
    /// trusting the client-supplied `remote_discovery` flag is safe:
    ///
    /// - A cross-cluster poll (`remote_discovery = true`) must present exactly
    ///   one `aud` naming THIS cluster. A control plane with no
    ///   `FERRUM_MESH_CLUSTER_AUDIENCE` cannot state which cluster it is, so it
    ///   refuses outright ([`GrpcAudiencePolicy::Unconfigured`]).
    /// - An ordinary local subscription (`remote_discovery = false`) must
    ///   present the fixed local-mesh purpose audience. A legacy token with no
    ///   audience and a discovery token minted for cluster B both fail.
    fn audience_policy_for(&self, remote_discovery: bool) -> GrpcAudiencePolicy<'_> {
        if !remote_discovery {
            return GrpcAudiencePolicy::Required(MESH_LOCAL_SUBSCRIBE_AUDIENCE);
        }
        match self.expected_remote_discovery_audience.as_deref() {
            Some(expected) => GrpcAudiencePolicy::Required(expected),
            None => GrpcAudiencePolicy::Unconfigured,
        }
    }

    #[allow(clippy::result_large_err, clippy::type_complexity)]
    fn verify_jwt_metadata(
        &self,
        metadata: &tonic::metadata::MetadataMap,
        extensions: &tonic::Extensions,
        remote_discovery: bool,
    ) -> Result<VerifiedGrpcIdentity, (Status, Option<AudienceRejectReason>)> {
        let verifier_snapshot = self.verifier.load();
        verifier_snapshot.verify_and_bind_grpc_identity_with_audience(
            metadata,
            &self.expected_issuer,
            self.audience_policy_for(remote_discovery),
            extensions.get::<CpGrpcConnectInfo>(),
            &self.verifier,
        )
    }

    fn filter_config_for_request(
        &self,
        config: &GatewayConfig,
        request: &MeshSliceRequest,
        bearer_namespaces: Option<&HashSet<String>>,
    ) -> GatewayConfig {
        CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            config,
            request,
            &self.scope,
            bearer_namespaces,
        )
    }

    fn filter_config_for_request_and_scope(
        config: &GatewayConfig,
        request: &MeshSliceRequest,
        scope: &CpScope,
        bearer_namespaces: Option<&HashSet<String>>,
    ) -> GatewayConfig {
        CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            config,
            request,
            scope,
            bearer_namespaces,
        )
    }

    #[allow(clippy::result_large_err)]
    fn build_mesh_config_update_from_slice(
        slice: MeshSlice,
        session_token: &str,
    ) -> Result<MeshConfigUpdate, Status> {
        let version = slice.version.clone();
        validate_version(&version).map_err(|error| {
            error!(
                field = error.field_name(),
                "Refused internally generated mesh slice version"
            );
            Status::internal("Failed to build canonical mesh slice version")
        })?;
        // Duplicate the slice's own ordering revision onto the envelope
        // (issue #2473), exactly as `version` is duplicated. Consumers refuse a
        // frame whose two copies disagree, so both must be derived from the one
        // slice here rather than from any ambient CP state.
        let (config_authority, config_sequence) = slice
            .revision
            .as_ref()
            .filter(|revision| revision.is_well_formed())
            .map_or_else(
                || (String::new(), 0),
                |revision| (revision.authority.clone(), revision.sequence),
            );
        let mesh_slice_json = serde_json::to_string(&slice).map_err(|e| {
            error!(
                "{}",
                crate::startup::sanitize_startup_cause(
                    format!("Failed to serialize mesh slice: {}", e),
                    &[]
                )
            );
            Status::internal("Failed to serialize mesh slice")
        })?;
        Ok(MeshConfigUpdate {
            version,
            timestamp: crate::time_compat::UtcTimestamp::now().unix_timestamp(),
            mesh_slice_json,
            ferrum_version: FERRUM_VERSION.to_string(),
            heartbeat: false,
            config_authority,
            config_sequence,
            session_token: session_token.to_string(),
        })
    }

    fn build_mesh_subscribe_heartbeat(version: String) -> MeshConfigUpdate {
        MeshConfigUpdate {
            version,
            timestamp: crate::time_compat::UtcTimestamp::now().unix_timestamp(),
            mesh_slice_json: String::new(),
            ferrum_version: FERRUM_VERSION.to_string(),
            heartbeat: true,
            // Heartbeats carry no slice, so they carry no ordering revision:
            // they must never be able to advance (or be ordered against) the
            // subscriber's accepted revision.
            config_authority: String::new(),
            config_sequence: 0,
            session_token: String::new(),
        }
    }

    #[allow(clippy::result_large_err)]
    fn build_mesh_config_update_if_changed(
        config: &GatewayConfig,
        slice_request: MeshSliceRequest,
        previous_slice: &MeshSlice,
    ) -> Result<(MeshSlice, Option<MeshConfigUpdate>), Status> {
        crate::fips::policy::check_gateway_config(config).map_err(|error| {
            Status::failed_precondition(format!(
                "FIPS policy rejected the mesh configuration: {error}"
            ))
        })?;
        let next_slice = MeshSlice::from_gateway_config(config, slice_request);
        if previous_slice.content_eq(&next_slice) {
            return Ok((next_slice, None));
        }
        let update = Self::build_mesh_config_update_from_slice(next_slice.clone(), "")?;
        Ok((next_slice, Some(update)))
    }

    /// Clone the part of a shared delta that can reach one subscriber's view.
    ///
    /// Consumers are kept for the subscription namespace only: the request
    /// filter that runs right after the delta is applied keeps no other
    /// consumer, and the stream's base already holds none, so a foreign
    /// consumer's upsert or removal could never have an effect. Every other
    /// kind is kept whole, because that filter can admit cross-namespace rows
    /// of it (waypoint-bound and GAMMA producer routes) and stays the one place
    /// that decides which.
    fn select_delta_for_subscriber(
        delta: &IncrementalResult,
        namespace: &str,
    ) -> IncrementalResult {
        // Exhaustive, so a new resource kind must be classified here.
        let IncrementalResult {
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
        } = delta;
        IncrementalResult {
            added_or_modified_proxies: added_or_modified_proxies.clone(),
            removed_proxy_ids: removed_proxy_ids.clone(),
            added_or_modified_consumers: added_or_modified_consumers
                .iter()
                .filter(|consumer| consumer.namespace == namespace)
                .cloned()
                .collect(),
            removed_consumer_ids: removed_consumer_ids
                .iter()
                .filter(|key| key.namespace == namespace)
                .cloned()
                .collect(),
            added_or_modified_plugin_configs: added_or_modified_plugin_configs.clone(),
            removed_plugin_config_ids: removed_plugin_config_ids.clone(),
            added_or_modified_upstreams: added_or_modified_upstreams.clone(),
            removed_upstream_ids: removed_upstream_ids.clone(),
            sequence_cursor: *sequence_cursor,
            poll_timestamp: *poll_timestamp,
        }
    }

    fn apply_mesh_delta_to_stream_config(
        stream_config: &mut GatewayConfig,
        delta: &IncrementalResult,
        slice_request: MeshSliceRequest,
        previous_slice: &MeshSlice,
        scope: &CpScope,
        bearer_namespaces: Option<&HashSet<String>>,
    ) -> Result<(MeshSlice, Option<MeshConfigUpdate>), Status> {
        let mut candidate = stream_config.clone();
        // Advance the authoritative revision before the slice is built (issue
        // #2473). On this channel the cursor is the revision of the snapshot
        // that committed the delta, a sum over namespaces. `max` guards a peer
        // that sent no cursor (0): the per-stream base must never move
        // backwards, or a subscriber would quarantine its own CP's frames.
        //
        // A Kubernetes-domain revision is refused outright (issue #3611): its
        // sequence is a `resourceVersion` convergence watermark, and a database
        // change cursor is not a value in that space. Deltas on such a CP carry
        // no mesh content anyway — the mesh block is authored wholly by the K8s
        // overlay — so the per-stream base keeps the revision the snapshot was
        // stamped with.
        if let Some(revision) = candidate.mesh_revision.as_mut() {
            revision.advance_change_log_sequence(delta.sequence_cursor);
        }
        apply_incremental_to_config_snapshot(
            &mut candidate,
            Self::select_delta_for_subscriber(delta, &slice_request.namespace),
        );
        candidate = Self::filter_config_for_request_and_scope(
            &candidate,
            &slice_request,
            scope,
            bearer_namespaces,
        );
        candidate.normalize_fields();
        candidate.normalize_mesh_fields();
        // A policy rejection must not advance the per-stream accumulator: the
        // next accepted delta has to apply to the last known-good base. This is
        // intentionally before the assignment below, while serialization
        // failures still retain the established advance-on-consumption
        // behaviour documented there.
        crate::fips::policy::check_gateway_config(&candidate).map_err(|error| {
            Status::failed_precondition(format!("FIPS policy rejected the mesh delta: {error}"))
        })?;
        // Advance the per-stream base BEFORE building the wire frame: the delta
        // is logically consumed regardless of whether THIS frame serializes.
        // Deferring this past the `?` below would drop the delta from the
        // accumulator on a serialization failure, so every subsequent delta
        // would apply onto a base missing this one — a persistent per-stream
        // config divergence. (The Full/Lagged arms always advance the snapshot;
        // the caller still gates `previous_slice` advancement on a built update
        // and drops the frame on Err, so the next delta converges cleanly.)
        *stream_config = candidate;
        let result = Self::build_mesh_config_update_if_changed(
            stream_config,
            slice_request,
            previous_slice,
        )?;
        Ok(result)
    }

    /// Open a best-effort drift-tracking session for a local MeshSubscribe.
    ///
    /// Drift tracking is observability, so every failure here degrades to
    /// `None` — an untracked subscription that still receives its full mesh
    /// config and every later update, exactly like a remote-discovery one-shot
    /// — instead of refusing the subscription. Diagnostics carry only the
    /// closed-set field label, never caller-supplied bytes.
    #[allow(clippy::too_many_arguments)]
    fn open_drift_session(
        &self,
        node_id: &str,
        drift_key: &str,
        namespace: &str,
        now: UtcTimestamp,
        initial_slice: &MeshSlice,
        slice_request: MeshSliceRequest,
        bearer_namespaces: Option<HashSet<String>>,
    ) -> Option<String> {
        let session_token = match self.drift.open_projected_session_scoped(
            node_id,
            drift_key,
            namespace,
            now,
            initial_slice,
            slice_request,
            self.scope.clone(),
            bearer_namespaces,
        ) {
            Ok(session_token) => session_token,
            Err(error) => {
                warn!(
                    field = error.field_name(),
                    "Mesh slice drift declined this subscription; serving mesh config untracked"
                );
                return None;
            }
        };
        record_sent_best_effort(&self.drift, drift_key, &session_token, initial_slice);
        // Close the subscribe/publication race: the snapshot this subscription
        // already loaded was read BEFORE the row existed, so a publication
        // landing in that window reconciled a registry that did not yet contain
        // this identity, while the already-subscribed stream still receives
        // (and records as sent) the newer slice. Re-stamping desired from the
        // currently published config prevents a permanently drifted row.
        let published = self.config.as_ref();
        self.drift.reconcile_session_desired(
            drift_key,
            &session_token,
            published,
            UtcTimestamp::now(),
        );
        Some(session_token)
    }

    pub fn broadcast_full_with_registry(
        tx: &broadcast::Sender<MeshConfigBroadcast>,
        config: Arc<GatewayConfig>,
        registry: &MeshNodeRegistry,
    ) {
        if let Some(drift) = registry.drift() {
            drift.reconcile_desired(config.as_ref(), UtcTimestamp::now());
        }
        let _ = tx.send(MeshConfigBroadcast::Full(config));
        registry.touch_all();
    }

    pub fn broadcast_delta_with_registry(
        tx: &broadcast::Sender<MeshConfigBroadcast>,
        result: IncrementalResult,
        version: &str,
        config: Arc<GatewayConfig>,
        registry: &MeshNodeRegistry,
    ) {
        if let Some(drift) = registry.drift() {
            drift.reconcile_desired(config.as_ref(), UtcTimestamp::now());
        }
        let _ = tx.send(MeshConfigBroadcast::Delta {
            result: Arc::new(result),
            version: version.to_string(),
        });
        registry.touch_all();
    }
}

#[tonic::async_trait]
impl MeshConfigSync for MeshGrpcServer {
    type MeshSubscribeStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<MeshConfigUpdate, Status>> + Send>>;

    async fn mesh_subscribe(
        &self,
        request: Request<MeshSubscribeRequest>,
    ) -> Result<Response<Self::MeshSubscribeStream>, Status> {
        let remote_discovery = request.get_ref().remote_discovery;
        let identity = match self.verify_jwt_metadata(
            request.metadata(),
            request.extensions(),
            remote_discovery,
        ) {
            Ok(identity) => identity,
            Err((status, audience_reason)) => {
                let req = request.get_ref();
                if let Some(reason) = audience_reason {
                    // Fixed-cardinality diagnostics only: the subscription
                    // class and a closed-set reason label. The token, its
                    // claims, the expected audience, and the JWT secret are
                    // never rendered.
                    let subscription_class = if remote_discovery {
                        "remote_discovery"
                    } else {
                        "local"
                    };
                    crate::plugins::mesh::prometheus_helpers::increment_mesh_subscribe_audience_rejection(
                        subscription_class,
                        reason.as_metric_label(),
                    );
                    warn!(
                        audit.event = "mesh_subscribe_audience_rejected",
                        surface = "MeshConfigSync.MeshSubscribe",
                        subscription_class,
                        reason = reason.as_metric_label(),
                        "Refused MeshSubscribe: JWT audience does not match subscription purpose"
                    );
                }
                let audit_reason = match audience_reason {
                    Some(reason) => reason.as_metric_label(),
                    None => super::cp_server::tenant_authentication_rejection_reason(&status),
                };
                CpGrpcServer::audit_tenant_subscription(
                    "MeshConfigSync.MeshSubscribe",
                    &req.node_id,
                    &req.namespace,
                    "failure",
                    audit_reason,
                );
                return Err(status);
            }
        };
        let allowed = &identity.allowed_namespaces;

        let inner = request.into_inner();
        CpGrpcServer::check_version_compatibility(&inner.ferrum_version)?;
        if let Err(status) = self.check_namespace(&inner.namespace, allowed) {
            CpGrpcServer::audit_tenant_subscription(
                "MeshConfigSync.MeshSubscribe",
                &inner.node_id,
                &inner.namespace,
                "failure",
                super::cp_server::tenant_rejection_reason::NAMESPACE_NOT_AUTHORIZED,
            );
            return Err(status);
        }
        if inner.node_id.is_empty() {
            return Err(Status::invalid_argument(
                "MeshSubscribe node_id is required",
            ));
        }
        // Authenticated identity wins: the request node_id is display/scope
        // input only when it matches JWT `sub`. A mismatch fails closed so a
        // stolen token cannot register under a forged registry key.
        if inner.node_id.trim() != identity.subject {
            CpGrpcServer::audit_tenant_subscription(
                "MeshConfigSync.MeshSubscribe",
                &identity.subject,
                &inner.namespace,
                "failure",
                super::cp_server::tenant_rejection_reason::NODE_ID_MISMATCH,
            );
            return Err(Status::permission_denied(
                "MeshSubscribe node_id must match the authenticated JWT subject",
            ));
        }
        // All five layers must be held before broadcast subscription, slice
        // filtering/serialization, drift or connection registry insertion, or
        // response-stream allocation.
        let admission_permit = match self.admission.reserve_native_stream(
            &inner.namespace,
            &identity.subject,
            &inner.node_id,
        ) {
            Ok(permit) => permit,
            Err(rejection) => {
                record_native_rejection(CpGrpcStreamSurface::MeshSubscribe, rejection);
                let status = rejection.into_native_status();
                CpGrpcServer::audit_tenant_subscription(
                    "MeshConfigSync.MeshSubscribe",
                    "",
                    &inner.namespace,
                    "failure",
                    rejection.metric_reason(),
                );
                return Err(status);
            }
        };
        let node_id = identity.subject.clone();
        let drift_key = super::admission::authenticated_principal_key(&inner.namespace, &node_id);
        CpGrpcServer::audit_tenant_subscription(
            "MeshConfigSync.MeshSubscribe",
            &node_id,
            &inner.namespace,
            "success",
            "",
        );

        info!(
            "{}",
            crate::startup::sanitize_startup_cause(
                format!(
                    "Mesh node {:?} (v{:?}) subscribed for mesh config (namespace={:?})",
                    node_id, inner.ferrum_version, inner.namespace
                ),
                &[]
            )
        );

        let waypoint_name = if inner.waypoint_name.trim().is_empty() {
            None
        } else {
            Some(inner.waypoint_name.clone())
        };
        let node_version = inner.ferrum_version;
        let node_namespace = inner.namespace;
        let bearer_namespaces = allowed.effective_namespaces().cloned();

        let slice_request = MeshSliceRequest::from_native(
            node_id.clone(),
            node_namespace.clone(),
            inner.workload_spiffe_id,
            inner.labels,
        )
        .with_waypoint_name(waypoint_name)
        .with_cluster_domain(self.cluster_domain.clone())
        .with_enforce_sidecar_egress(self.sidecar_enforced)
        .with_sidecar_egress_dry_run(self.sidecar_enforced_dry_run)
        .with_enforce_sidecar_identity_narrowing(self.sidecar_identity_narrowing);
        let slice_request = slice_request
            .with_ambient_udp_source_scoping(inner.ambient_udp_source_scoping)
            .with_node_waypoint_capture_scoping(inner.node_waypoint_capture_scoping)
            .with_sidecar_http_routes(inner.sidecar_http_routes)
            .with_service_waypoint_http_routes(inner.service_waypoint_http_routes)
            .with_service_waypoint_l7_termination(inner.service_waypoint_l7_termination)
            .with_egress_admitted_workload_import(inner.egress_admitted_workload_import);
        // Register the receiver before loading the initial snapshot so a
        // concurrent CP broadcast is either captured by this stream or already
        // reflected in the loaded snapshot.
        let rx = self.mesh_update_tx.subscribe();
        let config = self.config.load_full();
        let mut initial_config = self.filter_config_for_request(
            config.as_ref(),
            &slice_request,
            bearer_namespaces.as_ref(),
        );
        initial_config.normalize_fields();
        initial_config.normalize_mesh_fields();
        crate::fips::policy::check_gateway_config(&initial_config).map_err(|error| {
            Status::failed_precondition(format!(
                "FIPS policy rejected the initial mesh configuration: {error}"
            ))
        })?;
        let initial_slice = MeshSlice::from_gateway_config(&initial_config, slice_request.clone());
        let mut initial = Self::build_mesh_config_update_from_slice(initial_slice.clone(), "")?;
        let now = UtcTimestamp::now();
        // Remote-discovery one-shots are not long-lived DPs and must not
        // inflate the CP drift registry, so they subscribe untracked.
        //
        // Slice-drift tracking is an OBSERVABILITY surface: it must never gate
        // mesh configuration delivery. A refusal (cardinality cap, oversized
        // retained selector) or any other registry failure degrades this
        // subscription to the same untracked shape remote discovery already
        // uses — the DP still receives its full mesh config. Diagnostics are
        // fixed-cardinality: only the closed-set field label is rendered, never
        // caller-supplied bytes (same posture as NACK privacy).
        let session_token = if remote_discovery {
            None
        } else {
            self.open_drift_session(
                &node_id,
                &drift_key,
                &node_namespace,
                now,
                &initial_slice,
                slice_request.clone(),
                bearer_namespaces.clone(),
            )
        };
        if let Some(token) = session_token.as_deref() {
            initial.session_token = token.to_string();
        }
        self.registry.insert(MeshNodeInfo {
            node_id: node_id.clone(),
            version: node_version,
            namespace: node_namespace.clone(),
            connected_at: now,
            last_heartbeat_at: now,
            last_update_at: now,
        });

        let mut stream_config = initial_config;
        let mut previous_slice = initial_slice;
        let config_for_recovery = self.config.clone();
        let stream_slice_request = slice_request.clone();
        let stream_scope = self.scope.clone();
        let stream_bearer_namespaces = bearer_namespaces;
        let stream_drift = self.drift.clone();
        let stream_node_id = drift_key.clone();
        let stream_session_token = session_token.clone();
        let stream = BroadcastStream::new(rx).filter_map(move |result| {
            let slice_request = stream_slice_request.clone();
            match result {
                Ok(MeshConfigBroadcast::Full(config)) => {
                    let mut config = Self::filter_config_for_request_and_scope(
                        config.as_ref(),
                        &slice_request,
                        &stream_scope,
                        stream_bearer_namespaces.as_ref(),
                    );
                    config.normalize_fields();
                    config.normalize_mesh_fields();
                    match Self::build_mesh_config_update_if_changed(
                        &config,
                        slice_request,
                        &previous_slice,
                    ) {
                        Ok((next_slice, Some(mut mesh_update))) => {
                            if let Some(token) = stream_session_token.as_deref() {
                                mesh_update.session_token = token.to_string();
                                record_sent_best_effort(
                                    &stream_drift,
                                    &stream_node_id,
                                    token,
                                    &next_slice,
                                );
                            }
                            stream_config = config;
                            previous_slice = next_slice;
                            Some(Ok(mesh_update))
                        }
                        Ok((_, None)) => {
                            stream_config = config;
                            None
                        }
                        Err(e) => Some(Err(e)),
                    }
                }
                Ok(MeshConfigBroadcast::Delta { result, version }) => {
                    match Self::apply_mesh_delta_to_stream_config(
                        &mut stream_config,
                        &result,
                        slice_request,
                        &previous_slice,
                        &stream_scope,
                        stream_bearer_namespaces.as_ref(),
                    ) {
                        Ok((next_slice, maybe_update)) => {
                            if let Some(mut mesh_update) = maybe_update {
                                if let Some(token) = stream_session_token.as_deref() {
                                    mesh_update.session_token = token.to_string();
                                    record_sent_best_effort(
                                        &stream_drift,
                                        &stream_node_id,
                                        token,
                                        &next_slice,
                                    );
                                }
                                previous_slice = next_slice;
                                Some(Ok(mesh_update))
                            } else {
                                None
                            }
                        }
                        Err(e) => {
                            warn!(
                                version = %crate::startup::sanitize_startup_cause(
                                    format!("{version:?}"),
                                    &[]
                                ),
                                error = %crate::startup::sanitize_startup_cause(&e, &[]),
                                "Failed to build mesh delta update"
                            );
                            Some(Err(e))
                        }
                    }
                }
                Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(n)) => {
                    warn!(
                        "Mesh config stream lagged behind by {} updates — sending full mesh slice to recover",
                        n
                    );
                    let current = config_for_recovery.load_full();
                    let mut current_config = Self::filter_config_for_request_and_scope(
                        current.as_ref(),
                        &slice_request,
                        &stream_scope,
                        stream_bearer_namespaces.as_ref(),
                    );
                    current_config.normalize_fields();
                    current_config.normalize_mesh_fields();
                    match Self::build_mesh_config_update_if_changed(
                        &current_config,
                        slice_request,
                        &previous_slice,
                    ) {
                        Ok((next_slice, Some(mut update))) => {
                            if let Some(token) = stream_session_token.as_deref() {
                                update.session_token = token.to_string();
                                record_sent_best_effort(
                                    &stream_drift,
                                    &stream_node_id,
                                    token,
                                    &next_slice,
                                );
                            }
                            stream_config = current_config;
                            previous_slice = next_slice;
                            Some(Ok(update))
                        }
                        Ok((_, None)) => {
                            stream_config = current_config;
                            None
                        }
                        Err(e) => Some(Err(e)),
                    }
                }
            }
        });

        let initial_stream = tokio_stream::once(Ok(initial));
        let heartbeat_config = self.config.clone();
        let heartbeat_stream = IntervalStream::new(interval_at(
            Instant::now() + MESH_SUBSCRIBE_HEARTBEAT_INTERVAL,
            MESH_SUBSCRIBE_HEARTBEAT_INTERVAL,
        ))
        .map(move |_| {
            let current = heartbeat_config.load_full();
            Ok(Self::build_mesh_subscribe_heartbeat(
                current.loaded_at.to_rfc3339(),
            ))
        });
        let combined = initial_stream.chain(stream::select(stream, heartbeat_stream));
        let tracked = TrackedMeshStream {
            inner: Box::pin(combined),
            _admission_permit: admission_permit,
            registry: self.registry.clone(),
            drift: self.drift.clone(),
            config: self.config.clone(),
            node_id,
            drift_key,
            connected_at: now,
            session_token,
        };
        let surface = if remote_discovery {
            StreamAuthSurface::MeshSubscribeRemote
        } else {
            StreamAuthSurface::MeshSubscribeLocal
        };
        let authorized = AuthorizedResponseStream::new(
            tracked,
            &identity,
            self.verifier.clone(),
            self.max_stream_lifetime,
            surface,
        );
        Ok(Response::new(Box::pin(authorized)))
    }

    async fn report_mesh_slice_status(
        &self,
        request: Request<MeshSliceStatusReport>,
    ) -> Result<Response<MeshSliceStatusResponse>, Status> {
        // Status reports are local-mesh only. Remote-discovery tokens must not
        // mutate another cluster's drift registry.
        let identity = match self.verify_jwt_metadata(
            request.metadata(),
            request.extensions(),
            false,
        ) {
            Ok(identity) => identity,
            Err((status, audience_reason)) => {
                if let Some(reason) = audience_reason {
                    crate::plugins::mesh::prometheus_helpers::increment_mesh_subscribe_audience_rejection(
                        "local",
                        reason.as_metric_label(),
                    );
                    warn!(
                        audit.event = "mesh_slice_status_audience_rejected",
                        surface = "MeshConfigSync.ReportMeshSliceStatus",
                        reason = reason.as_metric_label(),
                        "Refused ReportMeshSliceStatus: JWT audience does not match local mesh purpose"
                    );
                }
                return Err(status);
            }
        };

        let report = request.into_inner();
        // Issue #4812: the DP reports the lifecycle stage and a closed refusal
        // enum. Anything the control plane does not recognise is refused rather
        // than recorded, so an unknown wire value can never land on the admin
        // surface as an unlabelled or misattributed verdict.
        let status = mesh_slice_report_status(report.phase, report.reject_reason)
            .map_err(mesh_slice_drift_status)?;
        let mut recorded = false;
        let namespaces: Vec<&str> = match identity.allowed_namespaces.effective_namespaces() {
            Some(namespaces) => {
                let mut namespaces: Vec<_> = namespaces.iter().map(String::as_str).collect();
                namespaces.sort_unstable();
                namespaces
            }
            None => match &self.scope {
                CpScope::Single(namespace) => vec![namespace.as_str()],
                CpScope::Set(_) | CpScope::All => Vec::new(),
            },
        };
        for namespace in namespaces {
            let key = super::admission::authenticated_principal_key(namespace, &identity.subject);
            match self.drift.record_status(
                &key,
                &report.session_token,
                &report.version,
                status,
                UtcTimestamp::now(),
            ) {
                Ok(()) => {
                    recorded = true;
                    break;
                }
                Err(MeshSliceDriftAdmitError::UnknownNode) => {}
                Err(MeshSliceDriftAdmitError::SessionMismatch) => {}
                Err(error) => return Err(mesh_slice_drift_status(error)),
            }
        }
        if !recorded {
            return Err(mesh_slice_drift_status(
                MeshSliceDriftAdmitError::UnknownNode,
            ));
        }

        Ok(Response::new(MeshSliceStatusResponse {}))
    }
}

/// Map a `ReportMeshSliceStatus` phase + refusal category onto the registry's
/// verdict (issue #4812), failing closed on any unrecognised wire value.
fn mesh_slice_report_status(
    phase: i32,
    reject_reason: i32,
) -> Result<MeshSliceReportStatus, MeshSliceDriftAdmitError> {
    let phase = MeshSliceStatusPhase::try_from(phase)
        .map_err(|_| MeshSliceDriftAdmitError::UnknownStatusPhase)?;
    let reason = MeshSliceRejectReason::try_from(reject_reason)
        .map_err(|_| MeshSliceDriftAdmitError::UnknownRejectReason)?;
    let rejection = match reason {
        MeshSliceRejectReason::Unspecified => {
            return Ok(match phase {
                MeshSliceStatusPhase::Accepted => MeshSliceReportStatus::Accepted,
                MeshSliceStatusPhase::Applied => MeshSliceReportStatus::Applied,
            });
        }
        MeshSliceRejectReason::InstallRefused => MeshSliceReportRejection::InstallRefused,
        MeshSliceRejectReason::RuntimeConfigBuild => MeshSliceReportRejection::RuntimeConfigBuild,
        MeshSliceRejectReason::RuntimeProxyRefused => MeshSliceReportRejection::RuntimeProxyRefused,
        MeshSliceRejectReason::RuntimeTrustUnusable => {
            MeshSliceReportRejection::RuntimeTrustUnusable
        }
        MeshSliceRejectReason::RuntimeTlsReload => MeshSliceReportRejection::RuntimeTlsReload,
        MeshSliceRejectReason::RuntimeDtlsCandidate => {
            MeshSliceReportRejection::RuntimeDtlsCandidate
        }
    };
    Ok(MeshSliceReportStatus::Rejected(rejection))
}

/// Record a delivered slice on the drift registry without ever failing the
/// delivery. Drift tracking is observability: an established mesh config stream
/// must not be torn down because a bookkeeping row could not be updated. The
/// diagnostic is fixed-cardinality (closed-set field label only). The stamp is
/// the wall clock at record time, which is what every drift age is measured
/// against.
fn record_sent_best_effort(
    drift: &MeshSliceDriftRegistry,
    node_id: &str,
    session_token: &str,
    slice: &MeshSlice,
) {
    if let Err(error) =
        drift.record_projected_sent(node_id, session_token, slice, UtcTimestamp::now())
    {
        warn!(
            field = error.field_name(),
            "Mesh slice drift could not record a sent slice; mesh config delivery continues"
        );
    }
}

fn mesh_slice_drift_status(error: MeshSliceDriftAdmitError) -> Status {
    match error {
        MeshSliceDriftAdmitError::UnknownNode
        | MeshSliceDriftAdmitError::DisconnectedNode
        | MeshSliceDriftAdmitError::SessionMismatch
        | MeshSliceDriftAdmitError::VersionMismatch => {
            Status::failed_precondition(error.as_status_message())
        }
        MeshSliceDriftAdmitError::EmptyVersion
        | MeshSliceDriftAdmitError::VersionTooLong
        | MeshSliceDriftAdmitError::VersionHasSurroundingWhitespace
        | MeshSliceDriftAdmitError::VersionHasControlCharacter
        | MeshSliceDriftAdmitError::EmptyNodeId
        | MeshSliceDriftAdmitError::NodeIdTooLong
        | MeshSliceDriftAdmitError::EmptyNamespace
        | MeshSliceDriftAdmitError::UnknownStatusPhase
        | MeshSliceDriftAdmitError::UnknownRejectReason => Status::invalid_argument(format!(
            "{} (field={})",
            error.as_status_message(),
            error.field_name()
        )),
        MeshSliceDriftAdmitError::CardinalityExceeded
        | MeshSliceDriftAdmitError::ProjectionContextTooLarge => {
            Status::resource_exhausted(error.as_status_message())
        }
        MeshSliceDriftAdmitError::ProjectionFailed => {
            Status::unavailable(error.as_status_message())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::db_loader::NamespacedResourceId;
    use crate::config::types::Consumer;
    use crate::identity::spiffe::{SpiffeId, TrustDomain};
    use crate::modes::mesh::config::{
        AppProtocol, MeshConfig, MeshService, NodeWaypointEndpoint, ServicePort, Workload,
        WorkloadSelector,
    };

    fn mesh_config_with_service(version_second: u32) -> GatewayConfig {
        mesh_config_with_named_service("api", version_second)
    }

    fn mesh_config_with_named_service(name: &str, version_second: u32) -> GatewayConfig {
        GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                services: vec![MeshService {
                    cluster_ips: Vec::new(),
                    name: name.to_string(),
                    namespace: "ferrum".to_string(),
                    ports: vec![ServicePort {
                        port: 8080,
                        protocol: AppProtocol::Http,
                        name: Some("http".to_string()),
                        target_port: None,
                    }],
                    workloads: Vec::new(),
                    protocol_overrides: std::collections::HashMap::new(),
                    uid: None,
                    allow_path_parameters: false,
                }],
                ..MeshConfig::default()
            })),
            loaded_at: format!("2026-05-05T12:00:{version_second:02}Z")
                .parse::<UtcTimestamp>()
                .unwrap(),
            ..GatewayConfig::default()
        }
    }

    fn node_waypoint_workload(
        namespace: &str,
        service_name: &str,
        waypoint_spiffe: &str,
        address: &str,
    ) -> Workload {
        Workload {
            spiffe_id: SpiffeId::new(format!(
                "spiffe://test.local/ns/{namespace}/sa/{service_name}"
            ))
            .expect("fixture SPIFFE ID should be valid"),
            selector: WorkloadSelector {
                labels: std::collections::HashMap::from([(
                    "app".to_string(),
                    service_name.to_string(),
                )]),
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
        }
    }

    fn mesh_server_with_scope(scope: CpScope, require_ns_claim: bool) -> MeshGrpcServer {
        let cfg = Arc::new(ArcSwap::new(Arc::new(GatewayConfig::default())));
        let (server, _tx) = MeshGrpcServer::builder(cfg, "test-secret".to_string())
            .scope(scope)
            .require_ns_claim(require_ns_claim)
            .build();
        server
    }

    fn allowed_namespaces(namespaces: &[&str]) -> AllowedNamespaces {
        AllowedNamespaces::claimed(namespaces.iter().map(|ns| ns.to_string()).collect())
    }

    #[test]
    fn mesh_subscribe_all_scope_rejects_missing_claim() {
        let server = mesh_server_with_scope(CpScope::All, false);
        let err = server
            .check_namespace("ferrum-ebpf-live", &AllowedNamespaces::empty())
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("Multi-namespace CP scope"));
    }

    #[test]
    fn mesh_subscribe_all_scope_accepts_workload_namespace_with_claim() {
        let server = mesh_server_with_scope(CpScope::All, false);
        let allowed = allowed_namespaces(&["ferrum-ebpf-live"]);

        assert!(server.check_namespace("ferrum-ebpf-live", &allowed).is_ok());
    }

    #[test]
    fn mesh_subscribe_single_scope_rejects_other_namespace() {
        let server = mesh_server_with_scope(CpScope::Single("ferrum".to_string()), false);
        let err = server
            .check_namespace("ferrum-ebpf-live", &AllowedNamespaces::empty())
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("ferrum-ebpf-live"));
        assert!(err.message().contains("ferrum"));
    }

    #[test]
    fn mesh_subscribe_require_claim_rejects_missing_claim() {
        let server = mesh_server_with_scope(CpScope::Single("ferrum-ebpf-live".to_string()), true);
        let err = server
            .check_namespace("ferrum-ebpf-live", &AllowedNamespaces::empty())
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("FERRUM_CP_REQUIRE_NAMESPACE_CLAIM"));
    }

    #[test]
    fn mesh_subscribe_claim_must_allow_requested_namespace() {
        let server = mesh_server_with_scope(CpScope::All, false);
        let allowed = allowed_namespaces(&["prod"]);
        let err = server
            .check_namespace("ferrum-ebpf-live", &allowed)
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(err.message().contains("ferrum-ebpf-live"));
    }

    #[test]
    fn mesh_delta_update_skips_unchanged_mesh_slice_content() {
        let mut stream_config = mesh_config_with_service(0);
        let poll_timestamp = "2026-05-05T12:00:42Z".parse::<UtcTimestamp>().unwrap();
        let delta = IncrementalResult {
            added_or_modified_proxies: Vec::new(),
            removed_proxy_ids: Vec::new(),
            added_or_modified_consumers: Vec::new(),
            removed_consumer_ids: Vec::new(),
            added_or_modified_plugin_configs: Vec::new(),
            removed_plugin_config_ids: Vec::new(),
            added_or_modified_upstreams: Vec::new(),
            removed_upstream_ids: vec![NamespacedResourceId::new("ferrum", "stale-upstream")],
            sequence_cursor: 0,
            poll_timestamp,
        };
        let slice_request = MeshSliceRequest::from_native(
            "node-a".to_string(),
            "ferrum".to_string(),
            String::new(),
            std::collections::HashMap::new(),
        );
        let previous_slice = MeshSlice::from_gateway_config(&stream_config, slice_request.clone());
        let (next_slice, update) = MeshGrpcServer::apply_mesh_delta_to_stream_config(
            &mut stream_config,
            &delta,
            slice_request,
            &previous_slice,
            &CpScope::Single("ferrum".to_string()),
            None,
        )
        .expect("mesh delta should build");

        assert!(update.is_none());
        assert_eq!(stream_config.loaded_at, poll_timestamp);
        assert_eq!(next_slice.version, poll_timestamp.to_rfc3339());
        assert_eq!(next_slice.services.len(), 1);
        // The base advanced: this delta is now baked into stream_config, so the
        // next delta applies on top of it rather than re-diverging. (The fix
        // makes this advancement unconditional — it no longer hinges on the wire
        // frame building successfully; see apply_mesh_delta_to_stream_config.)
    }

    /// Issue #8281: a stream clones its own namespace's consumer rows only, and
    /// still ends in the state that applying the whole delta and then
    /// filtering produces.
    #[test]
    fn mesh_delta_selects_consumer_rows_before_cloning() {
        let consumer = |namespace: &str, id: &str, username: &str| -> Consumer {
            serde_json::from_value(serde_json::json!({
                "id": id,
                "namespace": namespace,
                "username": username,
            }))
            .expect("fixture consumer should deserialize")
        };
        let slice_request = MeshSliceRequest {
            namespace: "ferrum".to_string(),
            ..MeshSliceRequest::default()
        };
        let scope = CpScope::All;
        let mut base = mesh_config_with_service(0);
        base.consumers = vec![
            consumer("ferrum", "shared", "old"),
            consumer("ferrum", "gone", "gone"),
        ];
        let stream_config = MeshGrpcServer::filter_config_for_request_and_scope(
            &base,
            &slice_request,
            &scope,
            None,
        );

        let mut foreign: Vec<Consumer> = (0..100)
            .map(|index| consumer("tenant-a", &format!("c{index}"), &format!("u{index}")))
            .collect();
        foreign.push(consumer("tenant-a", "shared", "foreign"));
        let mut delta = IncrementalResult {
            added_or_modified_proxies: Vec::new(),
            removed_proxy_ids: Vec::new(),
            added_or_modified_consumers: foreign,
            // Another tenant's removal of an id this subscriber also uses.
            removed_consumer_ids: vec![NamespacedResourceId::new("tenant-a", "gone")],
            added_or_modified_plugin_configs: Vec::new(),
            removed_plugin_config_ids: Vec::new(),
            added_or_modified_upstreams: Vec::new(),
            removed_upstream_ids: vec![NamespacedResourceId::new("tenant-a", "up")],
            sequence_cursor: 7,
            poll_timestamp: "2026-05-05T12:00:42Z".parse::<UtcTimestamp>().unwrap(),
        };

        let selected = MeshGrpcServer::select_delta_for_subscriber(&delta, "ferrum");
        assert!(selected.added_or_modified_consumers.is_empty());
        assert!(selected.removed_consumer_ids.is_empty());
        assert_eq!(selected.removed_upstream_ids, delta.removed_upstream_ids);
        assert_eq!(selected.sequence_cursor, 7);
        assert_eq!(selected.poll_timestamp, delta.poll_timestamp);

        let converges = |delta: &IncrementalResult| {
            let mut expected = stream_config.clone();
            apply_incremental_to_config_snapshot(&mut expected, delta.clone());
            let mut expected = MeshGrpcServer::filter_config_for_request_and_scope(
                &expected,
                &slice_request,
                &scope,
                None,
            );
            expected.normalize_fields();
            expected.normalize_mesh_fields();
            let mut actual = stream_config.clone();
            let previous = MeshSlice::from_gateway_config(&actual, slice_request.clone());
            MeshGrpcServer::apply_mesh_delta_to_stream_config(
                &mut actual,
                delta,
                slice_request.clone(),
                &previous,
                &scope,
                None,
            )
            .expect("mesh delta should build");
            assert_eq!(
                serde_json::to_value(&actual).expect("serialize actual"),
                serde_json::to_value(&expected).expect("serialize expected")
            );
            actual
                .consumers
                .iter()
                .map(|consumer| consumer.username.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(converges(&delta), ["old", "gone"]);

        delta
            .added_or_modified_consumers
            .push(consumer("ferrum", "shared", "new"));
        delta
            .removed_consumer_ids
            .push(NamespacedResourceId::new("ferrum", "gone"));
        assert_eq!(converges(&delta), ["new"]);
    }

    /// Receivers of one broadcast share the delta instead of copying it.
    #[test]
    fn mesh_delta_broadcast_is_shared_between_receivers() {
        let (tx, mut first) = broadcast::channel(4);
        let mut second = tx.subscribe();
        MeshGrpcServer::broadcast_delta_with_registry(
            &tx,
            IncrementalResult {
                added_or_modified_proxies: Vec::new(),
                removed_proxy_ids: Vec::new(),
                added_or_modified_consumers: Vec::new(),
                removed_consumer_ids: vec![NamespacedResourceId::new("tenant-a", "c1")],
                added_or_modified_plugin_configs: Vec::new(),
                removed_plugin_config_ids: Vec::new(),
                added_or_modified_upstreams: Vec::new(),
                removed_upstream_ids: Vec::new(),
                sequence_cursor: 1,
                poll_timestamp: UtcTimestamp::now(),
            },
            "v1",
            Arc::new(GatewayConfig::default()),
            &MeshNodeRegistry::new(),
        );
        match (first.try_recv(), second.try_recv()) {
            (
                Ok(MeshConfigBroadcast::Delta { result: left, .. }),
                Ok(MeshConfigBroadcast::Delta { result: right, .. }),
            ) => assert!(Arc::ptr_eq(&left, &right)),
            _ => panic!("both receivers must get the delta"),
        }
    }

    #[test]
    fn mesh_delta_refilter_preserves_carried_node_waypoint_assertors() {
        let waypoint_alpha = "spiffe://test.local/ns/ferrum-system/sa/node-waypoint-alpha";
        let waypoint_beta = "spiffe://test.local/ns/ferrum-system/sa/node-waypoint-beta";
        let full_config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                workloads: vec![
                    node_waypoint_workload("alpha", "client", waypoint_alpha, "10.2.0.11"),
                    node_waypoint_workload("beta", "reviews", waypoint_beta, "10.2.0.12"),
                ],
                ..MeshConfig::default()
            })),
            loaded_at: "2026-05-05T12:00:00Z".parse::<UtcTimestamp>().unwrap(),
            ..GatewayConfig::default()
        };
        let slice_request = MeshSliceRequest {
            namespace: "beta".to_string(),
            ..MeshSliceRequest::default()
        };
        let mut scope = std::collections::HashSet::new();
        scope.insert("alpha".to_string());
        scope.insert("beta".to_string());
        let scope = CpScope::Set(scope);
        let mut stream_config = MeshGrpcServer::filter_config_for_request_and_scope(
            &full_config,
            &slice_request,
            &scope,
            None,
        );
        let mesh = stream_config.mesh.as_ref().expect("mesh should remain");
        assert_eq!(mesh.workloads.len(), 1);
        assert_eq!(mesh.workloads[0].namespace, "beta");
        assert_eq!(
            mesh.node_waypoint_assertors
                .iter()
                .map(|assertor| assertor.spiffe_id.as_str())
                .collect::<Vec<_>>(),
            vec![waypoint_alpha, waypoint_beta]
        );
        let previous_slice = MeshSlice::from_gateway_config(&stream_config, slice_request.clone());
        let poll_timestamp = "2026-05-05T12:00:42Z".parse::<UtcTimestamp>().unwrap();
        let delta = IncrementalResult {
            added_or_modified_proxies: Vec::new(),
            removed_proxy_ids: Vec::new(),
            added_or_modified_consumers: Vec::new(),
            removed_consumer_ids: Vec::new(),
            added_or_modified_plugin_configs: Vec::new(),
            removed_plugin_config_ids: Vec::new(),
            added_or_modified_upstreams: Vec::new(),
            removed_upstream_ids: vec![NamespacedResourceId::new("ferrum", "unrelated-upstream")],
            sequence_cursor: 0,
            poll_timestamp,
        };

        let (next_slice, _update) = MeshGrpcServer::apply_mesh_delta_to_stream_config(
            &mut stream_config,
            &delta,
            slice_request,
            &previous_slice,
            &scope,
            None,
        )
        .expect("mesh delta should build");

        assert_eq!(
            stream_config
                .mesh
                .as_ref()
                .expect("mesh should remain")
                .node_waypoint_assertors
                .iter()
                .map(|assertor| assertor.spiffe_id.as_str())
                .collect::<Vec<_>>(),
            vec![waypoint_alpha, waypoint_beta],
            "incremental refiltering must not shrink carried source assertors"
        );
        assert_eq!(
            next_slice
                .node_waypoint_assertors
                .iter()
                .map(|assertor| assertor.spiffe_id.as_str())
                .collect::<Vec<_>>(),
            vec![waypoint_alpha, waypoint_beta]
        );
    }

    #[test]
    fn mesh_full_update_emits_when_mesh_slice_content_changes() {
        let stream_config = mesh_config_with_named_service("stream-local", 0);
        let next_config = mesh_config_with_named_service("new-service", 43);
        let slice_request = MeshSliceRequest::from_native(
            "node-a".to_string(),
            "ferrum".to_string(),
            String::new(),
            std::collections::HashMap::new(),
        );
        let previous_slice = MeshSlice::from_gateway_config(&stream_config, slice_request.clone());
        let (_next_slice, update) = MeshGrpcServer::build_mesh_config_update_if_changed(
            &next_config,
            slice_request,
            &previous_slice,
        )
        .expect("mesh full update should build");
        let update = update.expect("changed mesh content should emit an update");
        let slice: MeshSlice =
            serde_json::from_str(&update.mesh_slice_json).expect("mesh slice should deserialize");

        assert_eq!(slice.version, next_config.loaded_at.to_rfc3339());
        assert_eq!(slice.services[0].name, "new-service");
        assert_eq!(
            stream_config.mesh.as_ref().unwrap().services[0].name,
            "stream-local"
        );
    }

    #[test]
    fn mesh_subscribe_heartbeat_is_lightweight() {
        let heartbeat = MeshGrpcServer::build_mesh_subscribe_heartbeat("v1".to_string());

        assert!(heartbeat.heartbeat);
        assert_eq!(heartbeat.version, "v1");
        assert!(heartbeat.mesh_slice_json.is_empty());
        assert_eq!(heartbeat.ferrum_version, crate::FERRUM_VERSION);
    }

    #[test]
    fn mesh_subscribe_sidecar_narrowing_survives_wire_serialization() {
        // Verifies that when `sidecar_enforced=true`, the slice the CP emits
        // on the wire is already narrowed: only the egress-admitted resources
        // survive, and the `sidecars` array itself is empty on the DP side
        // (DPs do not need the originals — the slice they receive is the
        // authoritative view).
        use crate::modes::mesh::config::{MeshSidecar, MeshSidecarEgress};

        let mut mesh = MeshConfig {
            services: vec![
                MeshService {
                    cluster_ips: Vec::new(),
                    name: "reviews".to_string(),
                    namespace: "alpha".to_string(),
                    ports: vec![ServicePort {
                        port: 8080,
                        protocol: AppProtocol::Http,
                        name: Some("http".to_string()),
                        target_port: None,
                    }],
                    workloads: Vec::new(),
                    protocol_overrides: std::collections::HashMap::new(),
                    uid: None,
                    allow_path_parameters: false,
                },
                MeshService {
                    cluster_ips: Vec::new(),
                    name: "checkout".to_string(),
                    namespace: "alpha".to_string(),
                    ports: vec![ServicePort {
                        port: 8080,
                        protocol: AppProtocol::Http,
                        name: Some("http".to_string()),
                        target_port: None,
                    }],
                    workloads: Vec::new(),
                    protocol_overrides: std::collections::HashMap::new(),
                    uid: None,
                    allow_path_parameters: false,
                },
            ],
            ..MeshConfig::default()
        };
        mesh.sidecars = vec![MeshSidecar {
            name: "default-sc".to_string(),
            namespace: "alpha".to_string(),
            workload_selector: None,
            egress_inherits_defaults: false,
            egress: vec![MeshSidecarEgress {
                hosts: vec!["./reviews".to_string()],
                port: None,
            }],
            ingress_declared: false,
            ingress: Vec::new(),
            outbound_traffic_policy: None,
        }];
        let config = GatewayConfig {
            mesh: Some(Box::new(mesh)),
            loaded_at: "2026-05-05T12:00:00Z".parse::<UtcTimestamp>().unwrap(),
            ..GatewayConfig::default()
        };
        let slice_request = MeshSliceRequest::from_native(
            "node-a".to_string(),
            "alpha".to_string(),
            String::new(),
            std::collections::HashMap::new(),
        )
        .with_enforce_sidecar_egress(true);
        let slice = MeshSlice::from_gateway_config(&config, slice_request);
        // The CP narrowed the slice before serialization — only `reviews`
        // should survive, and no Sidecar resource is carried on the wire.
        let update =
            MeshGrpcServer::build_mesh_config_update_from_slice(slice.clone(), "test-session")
                .expect("update builds");
        let parsed: MeshSlice = serde_json::from_str(&update.mesh_slice_json)
            .expect("mesh slice round-trips through JSON");
        assert_eq!(parsed.services.len(), 1);
        assert_eq!(parsed.services[0].name, "reviews");
    }
}
