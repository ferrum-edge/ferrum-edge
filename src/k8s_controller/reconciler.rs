use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwap;
use futures_util::future::OptionFuture;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{broadcast, watch};
use tracing::{debug, error, info, warn};

use crate::config::config_pattern::with_namespace_budget_already_checked;
use crate::config::types::{GatewayConfig, K8sMeshOverlay, PluginConfig};
use crate::config::validation_pipeline::{
    collect_rejecting_generated_plugin_config_errors,
    collect_rejecting_runtime_config_errors_with_cluster_domain, effective_k8s_cluster_domain,
};
use crate::config_sources::k8s::route_resource_admission::refuse_route_proxy_requests;
use crate::config_sources::k8s::{
    Containment, GatewayApiListenerParentKind, K8sObject, K8sTranslateError, K8sTranslation,
    K8sTranslationOptions, NodeWaypointInventory, PodClaimInventory, VirtualServicesByNamespace,
    translate_k8s_objects_collecting_skips, withdraw_unpermitted_resources,
};
use crate::grpc::cp_server::{CpGrpcServer, CpScope, DpNodeRegistry, NamespaceBroadcasts};
use crate::grpc::mesh_registry::MeshNodeRegistry;
use crate::grpc::mesh_server::{MeshConfigBroadcast, MeshGrpcServer};
use crate::identity::spiffe::TrustDomain;
use crate::k8s_controller::ControllerTaskRegistry;
use crate::k8s_controller::istio_status::{
    IstioStatusUpdate, IstioStatusWriter, plan_istio_status_updates_budgeted,
};
use crate::k8s_controller::metrics::ControllerMetrics;
use crate::k8s_controller::resource_store::ResourceStoreSet;
use crate::k8s_controller::revision::K8sConfigRevisionTracker;
use crate::k8s_controller::status::{
    GatewayApiStatusContext, GatewayApiStatusPlanOutcome, GatewayApiStatusWriter,
    StatusTranslationReuse, gateway_api_data_plane_service_ready,
    plan_gateway_api_status_updates_budgeted,
};
use crate::k8s_controller::status_budget::{STATUS_BATCH_BACKSTOP, STATUS_PATCH_PARALLELISM};
use crate::k8s_controller::status_plan::{
    DEFAULT_STATUS_PLAN_WORK_BUDGET, STATUS_WINDOW_MAX_FAILED_BATCHES, StatusPlanBudget,
    StatusWindowBatch, StatusWindowCursorDecision, status_window_cursor_after_batch,
};
use crate::k8s_controller::watcher::namespaces_with_istio_root;
use crate::modes::mesh::config::{MeshConfig, MeshVirtualServiceHttpRoutes};
use crate::modes::mesh::revision::{MeshConfigRevision, MeshRevisionOrder};
use crate::modes::mesh::slice::{slice_route_resources, strip_carried_record_timestamps};

const INITIAL_STORE_READINESS_TIMEOUT: Duration = Duration::from_secs(30);
const GATEWAY_API_STATUS_UPDATES_PER_RECONCILE_CAP: usize = DEFAULT_STATUS_PLAN_WORK_BUDGET;
/// Defensive outer bound on a status patch batch.
///
/// Before issue #4239 this was the ONLY bound: it was 60 seconds, it matched the
/// Gateway API conformance suite's own parent-status wait exactly, and dropping
/// the whole batch on expiry destroyed the evidence of which write had stalled.
/// Both writers now bound every request and every object against their own
/// batch budget, so reaching this backstop means a patch path escaped its
/// budget — it is counted and warned about rather than treated as routine.
const STATUS_PATCH_BATCH_TIMEOUT: Duration = STATUS_BATCH_BACKSTOP;

/// Last reconciler-accepted Kubernetes translation, held independently of the
/// DB-authored `GatewayConfig` snapshot. CP full reloads re-merge this overlay
/// before publication so a DB poll can no longer wipe in-memory K8s-derived
/// state and broadcast the wipe (issues #2982 / #2984).
/// Deliberately not `Debug`: `translation` is a `GatewayConfig`, which carries
/// consumer credentials. Matching the CP-side `FullLoadMultiOutcome` /
/// `PartitionComposeOutcome` contract keeps the overlay out of any log line.
#[derive(Clone)]
pub struct AcceptedK8sOverlay {
    pub translation: GatewayConfig,
    pub managed_namespaces: BTreeSet<String>,
    /// Authoritative mesh config revision for this overlay (issue #3611).
    ///
    /// Lives on the overlay, not on the DB snapshot, because on a
    /// Kubernetes-controller CP the mesh block is authored ENTIRELY by this
    /// overlay — CP database full loads clear `mesh` unconditionally and re-merge
    /// it from here (#2982). Anything else would let a DB reload publish a mesh
    /// snapshot stamped with a revision that did not describe it, or (as before
    /// this change) wipe the revision entirely on the next poll.
    ///
    /// Bound atomically to everything Kubernetes owns that can ride a
    /// `MeshSlice`: the mesh block, and the VirtualService and Service-attached
    /// routes with their upstreams and plugin configs. When that content
    /// changed under an equal scalar, `translation` still holds the current
    /// one, and `translation.k8s_mesh_slice_source` the one this revision was
    /// published with, which every slice keeps carrying.
    ///
    /// `None` when revision publication is disabled or no convergence evidence
    /// has ever been established.
    pub mesh_revision: Option<MeshConfigRevision>,
}

/// Shared slot written by the K8s reconciler and read by CP DB publication.
pub type K8sOverlaySlot = Arc<ArcSwap<Option<AcceptedK8sOverlay>>>;

/// Create an empty overlay slot (no K8s translation accepted yet).
pub fn empty_k8s_overlay_slot() -> K8sOverlaySlot {
    Arc::new(ArcSwap::from_pointee(None))
}

/// Serializes CP configuration publication so the order in which snapshots are
/// committed to `config_arc` is the order in which DP and mesh subscribers
/// observe them.
///
/// Both CP writers — the DB poll loop and the K8s reconciler — compare-and-swap
/// into the same `ArcSwap` and then broadcast. CAS alone only makes each commit
/// atomic; it says nothing about the emissions that follow. Without a shared
/// gate the two steps interleave: the poller commits DB snapshot `D1`, the
/// reconciler commits `D1 + overlay` and broadcasts it, and the poller then
/// broadcasts its older `D1` — leaving every DP and mesh node on a snapshot
/// older than `config_arc`. The reverse order lets a reconciler full snapshot
/// land after a newer poll delta and erase it. Neither consumer can repair the
/// inversion: `ConfigUpdate.version` is informational on the DP and
/// `MeshConfigBroadcast::Full` carries no monotonic generation, so both apply
/// strictly in arrival order.
///
/// ConfigSync Subscribe streams also take it, only long enough to read their
/// broadcast receiver's queued count and load `config_arc` together, so a
/// snapshot's coverage cannot straddle a publication (issue #6163).
///
/// Deliberately a plain synchronous mutex. Everything it guards is a background
/// task's CAS, serialization, and `broadcast::Sender::send`, or a Subscribe
/// stream's two reads — all synchronous and short. Nothing on the proxy
/// request path takes it, and because
/// [`Self::publish`] accepts a synchronous `FnOnce`, a future can never hold it
/// across an `.await`; that is enforced by the signature, not by convention.
#[derive(Clone, Default)]
pub struct CpPublicationGate {
    inner: Arc<Mutex<()>>,
}

impl CpPublicationGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Run `publish` with exclusive CP publication rights.
    ///
    /// Poison-free by construction: the gate guards `()`, so a panic in another
    /// publication leaves behind no state a later publisher could misread. The
    /// poison flag is therefore recovered rather than propagated — a panic in
    /// one background task must not wedge config distribution for the process,
    /// and recovering here keeps the path free of `unwrap`/`expect`.
    pub fn publish<R>(&self, publish: impl FnOnce() -> R) -> R {
        let _guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        publish()
    }
}

/// Record the last accepted K8s translation for later CP full-reload re-merge.
///
/// Only ever called after a translation SUCCEEDS, so a failed translate never
/// overwrites the last accepted overlay with an empty one.
///
/// Mesh retention matches [`merge_k8s_translation`] and is gated on the same
/// ownership marker (#2982, then #2452):
///
/// * With no Kubernetes mesh authority, a translate that omits `mesh` carries
///   no mesh update at all, so the previously accepted block is retained. The
///   overlay slot is the sole mesh source on CP full-reload re-merge (DB
///   snapshots clear `mesh`), so dropping it would let the next DB poll wipe
///   mesh from `config_arc` even though merging the same translate into the
///   live snapshot would have kept it.
/// * With Kubernetes mesh authority, an omitted `mesh` is an authoritative
///   empty set. Retaining the previous block here would resurrect withdrawn
///   mesh objects on the next CP full reload, so the translation is stored
///   exactly as translated.
pub fn store_accepted_k8s_overlay(
    slot: &K8sOverlaySlot,
    mut translation: GatewayConfig,
    managed_namespaces: BTreeSet<String>,
    mesh_revision: Option<MeshConfigRevision>,
) {
    if !translation.k8s_mesh_overlay.is_authoritative()
        && translation.mesh.is_none()
        && let Some(previous) = slot.load_full().as_ref()
    {
        translation.mesh = previous.translation.mesh.clone();
    }
    slot.store(Arc::new(Some(AcceptedK8sOverlay {
        translation,
        managed_namespaces,
        mesh_revision,
    })));
}

/// Compose a DB-authored snapshot with the independently owned K8s overlay.
///
/// When the slot is empty the DB snapshot is returned unchanged.
pub fn compose_db_with_k8s_overlay(
    db_config: &GatewayConfig,
    overlay_slot: &K8sOverlaySlot,
) -> GatewayConfig {
    let slot = overlay_slot.load_full();
    let Some(overlay) = slot.as_ref() else {
        return db_config.clone();
    };
    let translation = &overlay.translation;
    let managed = &overlay.managed_namespaces;
    let mut composed = merge_k8s_translation(db_config, translation, managed);
    apply_k8s_mesh_revision(&mut composed, overlay.mesh_revision.as_ref());
    composed
}

/// Stamp the Kubernetes-authored mesh config revision onto a composed snapshot
/// (issue #3611).
///
/// The single site both CP publishers use, so the DB poll loop and the
/// reconciler can never stamp differently for the same overlay.
///
/// `None` leaves the snapshot's existing revision untouched rather than clearing
/// it. Clearing would turn a *versioned* CP into an *unversioned* one mid-flight,
/// and a data plane that has already accepted a revision quarantines the next
/// unversioned slice (`missing_revision`) — so "no evidence right now" must not
/// be published as "this authority has no ordering". The tracker's own
/// retain-last-good rule normally makes this arm unreachable once a sequence is
/// established; it stays fail-safe for the ordering in which a DB reload composes
/// before the first reconcile has published anything.
fn apply_k8s_mesh_revision(config: &mut GatewayConfig, revision: Option<&MeshConfigRevision>) {
    let Some(revision) = revision else {
        return;
    };
    config.mesh_revision = Some(revision.clone());
}

pub struct ReconcilerConfig {
    pub namespace: String,
    pub controller_namespace: String,
    pub trust_domain: String,
    pub cluster_domain: String,
    pub istio_root_namespace: String,
    pub watch_namespaces: Vec<String>,
    pub debounce_ms: u64,
    pub full_sync_interval_secs: u64,
    pub pod_discovery_enabled: bool,
    /// `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS`; see
    /// [`crate::config_sources::k8s::K8sTranslationOptions::allow_selectorless_external_endpoints`].
    pub allow_selectorless_external_endpoints: bool,
    pub gateway_api_data_plane_service_namespace: Option<String>,
    pub gateway_api_data_plane_service_name: Option<String>,
    pub gateway_api_status_address: Option<String>,
    /// Effective Sidecar `ingress[]` materialization gate
    /// (`FERRUM_MESH_SIDECAR_ENFORCED && !FERRUM_MESH_SIDECAR_ENFORCED_DRY_RUN`),
    /// passed to the Istio status writer so it reports `ingress_modeled` only
    /// when the data plane actually materializes the listeners (F6 §6.2).
    pub mesh_sidecar_ingress_enforced: bool,
    /// Whether this controller is an authoritative owner of mesh state
    /// (issue #2452). See
    /// [`crate::config_sources::k8s::K8sTranslationOptions::mesh_overlay_authority`].
    pub mesh_overlay_authority: bool,
    /// Whether the root `istio` ConfigMap's `outboundTrafficPolicy` is
    /// consumed (issue #7808). See
    /// [`crate::config_sources::k8s::K8sTranslationOptions::mesh_config_outbound_policy_enabled`].
    pub mesh_config_outbound_policy_enabled: bool,
}

pub struct ReconcileBroadcasters {
    pub broadcasts: Arc<NamespaceBroadcasts>,
    pub cp_scope: CpScope,
    pub dp_registry: Arc<DpNodeRegistry>,
    pub mesh_update_tx: broadcast::Sender<MeshConfigBroadcast>,
    pub mesh_registry: Arc<MeshNodeRegistry>,
    /// Shared with the CP DB poll loop so reconciler and poller publications
    /// are totally ordered against each other (see [`CpPublicationGate`]).
    pub publication_gate: CpPublicationGate,
}

/// Register the reconcile loop with `registry`, returning whether it was
/// accepted (it is refused only if shutdown already closed the registry).
///
/// Registering rather than returning a `JoinHandle` is what gives control-plane
/// teardown a terminal join boundary for the reconciler (#3220).
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_reconcile_loop(
    store_set: Arc<tokio::sync::Mutex<ResourceStoreSet>>,
    config_arc: Arc<ArcSwap<GatewayConfig>>,
    overlay_slot: K8sOverlaySlot,
    broadcasters: ReconcileBroadcasters,
    reconciler_config: ReconcilerConfig,
    gateway_status_writer: Option<GatewayApiStatusWriter>,
    istio_status_writer: Option<IstioStatusWriter>,
    metrics: Arc<ControllerMetrics>,
    revision: Arc<K8sConfigRevisionTracker>,
    shutdown: watch::Receiver<bool>,
    registry: &ControllerTaskRegistry,
) -> bool {
    // Funnel the loop through a named `async fn` so the spawned future has a
    // concrete type signature (no anonymous future generated from an
    // `async move { ... }`). The previous inline form tripped a rustc HRTB
    // limitation on `tokio::spawn`'s `Send + 'static` bound for the
    // `&Arc<tokio::sync::Mutex<ResourceStoreSet>>` borrows held across the
    // `do_reconcile(...).await` calls.
    let reconcile_task = run_reconcile_loop(
        store_set,
        config_arc,
        overlay_slot,
        broadcasters,
        reconciler_config,
        gateway_status_writer,
        istio_status_writer,
        metrics,
        revision,
        shutdown.clone(),
    );

    registry.spawn_named("reconciler", reconcile_task, shutdown)
}

#[allow(clippy::too_many_arguments)]
async fn run_reconcile_loop(
    store_set: Arc<tokio::sync::Mutex<ResourceStoreSet>>,
    config_arc: Arc<ArcSwap<GatewayConfig>>,
    overlay_slot: K8sOverlaySlot,
    broadcasters: ReconcileBroadcasters,
    reconciler_config: ReconcilerConfig,
    gateway_status_writer: Option<GatewayApiStatusWriter>,
    istio_status_writer: Option<IstioStatusWriter>,
    metrics: Arc<ControllerMetrics>,
    revision: Arc<K8sConfigRevisionTracker>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut change_rx = {
        let set = store_set.lock().await;
        set.subscribe()
    };

    let debounce = Duration::from_millis(reconciler_config.debounce_ms);
    let full_sync_interval = full_sync_interval_duration(reconciler_config.full_sync_interval_secs);
    if reconciler_config.full_sync_interval_secs == 0 {
        warn!(
            "FERRUM_K8S_FULL_SYNC_INTERVAL_SECS=0 is invalid, clamping K8s full-sync interval to 1s"
        );
    }
    let mut full_sync_timer = tokio::time::interval(full_sync_interval);
    full_sync_timer.tick().await; // skip first immediate tick

    let trust_domain = match TrustDomain::new(&reconciler_config.trust_domain) {
        Ok(td) => td,
        Err(e) => {
            error!(
                trust_domain = reconciler_config.trust_domain,
                error = %e,
                "Invalid trust domain for K8s controller, stopping reconciler"
            );
            return;
        }
    };

    if !wait_for_initial_store_readiness(Arc::clone(&store_set), &mut change_rx, &mut shutdown)
        .await
    {
        return;
    }

    let node_waypoint_inventory = NodeWaypointInventory::new();
    let pod_claim_inventory = PodClaimInventory::new();

    // Initial reconciliation (single attempt; later attempts come from watch
    // events and the full-sync timer).
    do_reconcile(
        Arc::clone(&store_set),
        ReconcileContext {
            config_arc: Arc::clone(&config_arc),
            overlay_slot: Arc::clone(&overlay_slot),
            broadcasts: Arc::clone(&broadcasters.broadcasts),
            cp_scope: broadcasters.cp_scope.clone(),
            dp_registry: Arc::clone(&broadcasters.dp_registry),
            mesh_update_tx: broadcasters.mesh_update_tx.clone(),
            mesh_registry: Arc::clone(&broadcasters.mesh_registry),
            publication_gate: broadcasters.publication_gate.clone(),
            namespace: reconciler_config.namespace.clone(),
            controller_namespace: reconciler_config.controller_namespace.clone(),
            cluster_domain: reconciler_config.cluster_domain.clone(),
            istio_root_namespace: reconciler_config.istio_root_namespace.clone(),
            watch_namespaces: reconciler_config.watch_namespaces.clone(),
            trust_domain: trust_domain.clone(),
            pod_discovery_enabled: reconciler_config.pod_discovery_enabled,
            allow_selectorless_external_endpoints: reconciler_config
                .allow_selectorless_external_endpoints,
            gateway_api_data_plane_service_namespace: reconciler_config
                .gateway_api_data_plane_service_namespace
                .clone(),
            gateway_api_data_plane_service_name: reconciler_config
                .gateway_api_data_plane_service_name
                .clone(),
            gateway_api_status_address: reconciler_config.gateway_api_status_address.clone(),
            mesh_sidecar_ingress_enforced: reconciler_config.mesh_sidecar_ingress_enforced,
            mesh_overlay_authority: reconciler_config.mesh_overlay_authority,
            mesh_config_outbound_policy_enabled: reconciler_config
                .mesh_config_outbound_policy_enabled,
            gateway_status_writer: gateway_status_writer.clone(),
            istio_status_writer: istio_status_writer.clone(),
            metrics: Arc::clone(&metrics),
            revision: Arc::clone(&revision),
            node_waypoint_inventory: node_waypoint_inventory.clone(),
            pod_claim_inventory: pod_claim_inventory.clone(),
        },
    )
    .await;

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("K8s reconciler shutting down");
                    return;
                }
            }
            _ = full_sync_timer.tick() => {
                debug!("Periodic full-sync reconciliation");
                metrics.full_syncs.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                do_reconcile(
                    Arc::clone(&store_set),
                    ReconcileContext {
                        config_arc: Arc::clone(&config_arc),
                        overlay_slot: Arc::clone(&overlay_slot),
                        broadcasts: Arc::clone(&broadcasters.broadcasts),
                        cp_scope: broadcasters.cp_scope.clone(),
                        dp_registry: Arc::clone(&broadcasters.dp_registry),
                        mesh_update_tx: broadcasters.mesh_update_tx.clone(),
                        mesh_registry: Arc::clone(&broadcasters.mesh_registry),
                        publication_gate: broadcasters.publication_gate.clone(),
                        namespace: reconciler_config.namespace.clone(),
                        controller_namespace: reconciler_config.controller_namespace.clone(),
                        cluster_domain: reconciler_config.cluster_domain.clone(),
                        istio_root_namespace: reconciler_config.istio_root_namespace.clone(),
                        watch_namespaces: reconciler_config.watch_namespaces.clone(),
                        trust_domain: trust_domain.clone(),
                        pod_discovery_enabled: reconciler_config.pod_discovery_enabled,
                        allow_selectorless_external_endpoints: reconciler_config
                            .allow_selectorless_external_endpoints,
                        gateway_api_data_plane_service_namespace: reconciler_config
                            .gateway_api_data_plane_service_namespace
                            .clone(),
                        gateway_api_data_plane_service_name: reconciler_config
                            .gateway_api_data_plane_service_name
                            .clone(),
                        gateway_api_status_address: reconciler_config
                            .gateway_api_status_address
                            .clone(),
                        mesh_sidecar_ingress_enforced: reconciler_config
                            .mesh_sidecar_ingress_enforced,
                        mesh_overlay_authority: reconciler_config.mesh_overlay_authority,
            mesh_config_outbound_policy_enabled: reconciler_config
                .mesh_config_outbound_policy_enabled,
                        gateway_status_writer: gateway_status_writer.clone(),
                        istio_status_writer: istio_status_writer.clone(),
                        metrics: Arc::clone(&metrics),
                        revision: Arc::clone(&revision),
                        node_waypoint_inventory: node_waypoint_inventory.clone(),
                        pod_claim_inventory: pod_claim_inventory.clone(),
                    },
                ).await;
            }
            result = change_rx.changed() => {
                if result.is_err() {
                    info!("Change channel closed, stopping reconciler");
                    return;
                }
                // Debounce: wait for events to settle before reconciling.
                debounce_events(&mut change_rx, debounce).await;
                do_reconcile(
                    Arc::clone(&store_set),
                    ReconcileContext {
                        config_arc: Arc::clone(&config_arc),
                        overlay_slot: Arc::clone(&overlay_slot),
                        broadcasts: Arc::clone(&broadcasters.broadcasts),
                        cp_scope: broadcasters.cp_scope.clone(),
                        dp_registry: Arc::clone(&broadcasters.dp_registry),
                        mesh_update_tx: broadcasters.mesh_update_tx.clone(),
                        mesh_registry: Arc::clone(&broadcasters.mesh_registry),
                        publication_gate: broadcasters.publication_gate.clone(),
                        namespace: reconciler_config.namespace.clone(),
                        controller_namespace: reconciler_config.controller_namespace.clone(),
                        cluster_domain: reconciler_config.cluster_domain.clone(),
                        istio_root_namespace: reconciler_config.istio_root_namespace.clone(),
                        watch_namespaces: reconciler_config.watch_namespaces.clone(),
                        trust_domain: trust_domain.clone(),
                        pod_discovery_enabled: reconciler_config.pod_discovery_enabled,
                        allow_selectorless_external_endpoints: reconciler_config
                            .allow_selectorless_external_endpoints,
                        gateway_api_data_plane_service_namespace: reconciler_config
                            .gateway_api_data_plane_service_namespace
                            .clone(),
                        gateway_api_data_plane_service_name: reconciler_config
                            .gateway_api_data_plane_service_name
                            .clone(),
                        gateway_api_status_address: reconciler_config
                            .gateway_api_status_address
                            .clone(),
                        mesh_sidecar_ingress_enforced: reconciler_config
                            .mesh_sidecar_ingress_enforced,
                        mesh_overlay_authority: reconciler_config.mesh_overlay_authority,
            mesh_config_outbound_policy_enabled: reconciler_config
                .mesh_config_outbound_policy_enabled,
                        gateway_status_writer: gateway_status_writer.clone(),
                        istio_status_writer: istio_status_writer.clone(),
                        metrics: Arc::clone(&metrics),
                        revision: Arc::clone(&revision),
                        node_waypoint_inventory: node_waypoint_inventory.clone(),
                        pod_claim_inventory: pod_claim_inventory.clone(),
                    },
                ).await;
            }
        }
    }
}

async fn debounce_events(change_rx: &mut watch::Receiver<u64>, window: Duration) {
    let started = tokio::time::Instant::now();
    let mut deadline = started + window;
    let hard_cap = started + window * 4;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() || tokio::time::Instant::now() >= hard_cap {
            break;
        }

        tokio::select! {
            _ = tokio::time::sleep(remaining) => break,
            result = change_rx.changed() => {
                if result.is_err() {
                    break;
                }
                deadline = refresh_debounce_deadline(tokio::time::Instant::now(), window, hard_cap);
            }
        }
    }
}

fn refresh_debounce_deadline(
    now: tokio::time::Instant,
    window: Duration,
    hard_cap: tokio::time::Instant,
) -> tokio::time::Instant {
    let next_deadline = now + window;
    if next_deadline < hard_cap {
        next_deadline
    } else {
        hard_cap
    }
}

fn full_sync_interval_duration(configured_secs: u64) -> Duration {
    Duration::from_secs(configured_secs.max(1))
}

async fn wait_for_initial_store_readiness(
    store_set: Arc<tokio::sync::Mutex<ResourceStoreSet>>,
    change_rx: &mut watch::Receiver<u64>,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    wait_for_initial_store_readiness_with_timeout(
        store_set,
        change_rx,
        shutdown,
        INITIAL_STORE_READINESS_TIMEOUT,
    )
    .await
}

async fn wait_for_initial_store_readiness_with_timeout(
    store_set: Arc<tokio::sync::Mutex<ResourceStoreSet>>,
    change_rx: &mut watch::Receiver<u64>,
    shutdown: &mut watch::Receiver<bool>,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        if tokio::time::Instant::now() >= deadline {
            warn!(
                timeout_ms = timeout.as_millis(),
                "Timed out waiting for initial K8s reflector stores; reconciling available state"
            );
            return true;
        }

        let stores = {
            // See `do_reconcile` rustdoc on `lock_owned` for the HRTB Send
            // reasoning: same constraint here, same fix.
            let set = Arc::clone(&store_set).lock_owned().await;
            set.stores()
        };

        if !stores.is_empty() {
            for store in stores {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    warn!(
                        timeout_ms = timeout.as_millis(),
                        "Timed out waiting for initial K8s reflector stores; reconciling available state"
                    );
                    return true;
                }
                tokio::select! {
                    // `wait_until_ready_owned` captures the `Arc<CrdResourceStore>`
                    // by value so no `&CrdResourceStore` borrow is held across
                    // the timeout's `.await`. See `CrdResourceStore::wait_until_ready_owned`.
                    result = tokio::time::timeout(remaining, store.wait_until_ready_owned()) => {
                        match result {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => {
                                warn!(
                                    error = %e,
                                    "K8s reflector store failed before initial readiness; reconciling available state"
                                );
                                return true;
                            }
                            Err(_) => {
                                warn!(
                                    timeout_ms = timeout.as_millis(),
                                    "Timed out waiting for initial K8s reflector stores; reconciling available state"
                                );
                                return true;
                            }
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            info!("K8s reconciler shutting down before initial store readiness");
                            return false;
                        }
                    }
                }
            }
            return true;
        }

        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    info!("K8s reconciler shutting down before any CRD stores became available");
                    return false;
                }
            }
            _ = tokio::time::sleep(deadline.saturating_duration_since(tokio::time::Instant::now())) => {
                warn!(
                    timeout_ms = timeout.as_millis(),
                    "Timed out waiting for initial K8s CRD stores; reconciling available state"
                );
                return true;
            }
            changed = change_rx.changed() => {
                if changed.is_err() {
                    info!("K8s CRD store change channel closed before initial readiness");
                    return false;
                }
            }
        }
    }
}

/// Owned ReconcileContext — every field is an owned value or a cheap-to-clone
/// `Arc`. Previously this struct carried `&'a` references with a lifetime
/// parameter, which tripped a rustc HRTB inference bug on `tokio::spawn`'s
/// `Send + 'static` bound: the compiler proved `Send` for `&'0 T` for a
/// specific `'0` but not for all lifetimes, so the spawned future was rejected.
/// Cloning `Arc`s (refcount bumps) and the small `Clone` writer/notifier
/// values once per reconcile is cheap relative to the reconciliation work.
struct ReconcileContext {
    config_arc: Arc<ArcSwap<GatewayConfig>>,
    /// Independently owned last-accepted K8s translation for CP full-reload
    /// re-merge (issues #2982 / #2984).
    overlay_slot: K8sOverlaySlot,
    broadcasts: Arc<NamespaceBroadcasts>,
    cp_scope: CpScope,
    dp_registry: Arc<DpNodeRegistry>,
    mesh_update_tx: broadcast::Sender<MeshConfigBroadcast>,
    mesh_registry: Arc<MeshNodeRegistry>,
    publication_gate: CpPublicationGate,
    namespace: String,
    controller_namespace: String,
    cluster_domain: String,
    istio_root_namespace: String,
    watch_namespaces: Vec<String>,
    trust_domain: TrustDomain,
    pod_discovery_enabled: bool,
    allow_selectorless_external_endpoints: bool,
    gateway_api_data_plane_service_namespace: Option<String>,
    gateway_api_data_plane_service_name: Option<String>,
    gateway_api_status_address: Option<String>,
    mesh_sidecar_ingress_enforced: bool,
    /// Kubernetes mesh-overlay ownership gate (issue #2452).
    mesh_overlay_authority: bool,
    /// meshConfig outbound-policy source gate (issue #7808).
    mesh_config_outbound_policy_enabled: bool,
    gateway_status_writer: Option<GatewayApiStatusWriter>,
    /// T2-B: Istio CRD status sub-resource patcher. `None` when the
    /// controller couldn't be built (no Istio CRD watching, or the
    /// kube client isn't available). The reconciler short-circuits to
    /// a no-op when None — every other code path stays unchanged.
    istio_status_writer: Option<IstioStatusWriter>,
    metrics: Arc<ControllerMetrics>,
    /// Kubernetes `resourceVersion` convergence evidence and the authoritative
    /// mesh config revision derived from it (issue #3611).
    revision: Arc<K8sConfigRevisionTracker>,
    /// Last Ready NodeWaypoint endpoint per node, shared across reconciles.
    /// Applied only with same-node trusted replacement evidence.
    node_waypoint_inventory: NodeWaypointInventory,
    /// Pod IP claims seen within the EndpointSlice attribution grace window,
    /// shared across reconciles (issue #6108).
    pod_claim_inventory: PodClaimInventory,
}

fn namespaces_for_broadcast(
    config: &GatewayConfig,
    fallback_namespace: &str,
    cp_scope: &CpScope,
    broadcasts: &NamespaceBroadcasts,
) -> Vec<String> {
    let mut namespaces = BTreeSet::new();
    namespaces.extend(config.known_namespaces.iter().cloned());
    namespaces.extend(config.proxies.iter().map(|p| p.namespace.clone()));
    namespaces.extend(config.consumers.iter().map(|c| c.namespace.clone()));
    namespaces.extend(config.plugin_configs.iter().map(|pc| pc.namespace.clone()));
    namespaces.extend(config.upstreams.iter().map(|u| u.namespace.clone()));
    if let Some(mesh) = config.mesh.as_ref() {
        namespaces.extend(mesh.workloads.iter().map(|w| w.namespace.clone()));
        namespaces.extend(mesh.services.iter().map(|s| s.namespace.clone()));
        namespaces.extend(mesh.mesh_policies.iter().map(|p| p.namespace.clone()));
        namespaces.extend(
            mesh.peer_authentications
                .iter()
                .map(|p| p.namespace.clone()),
        );
        namespaces.extend(mesh.service_entries.iter().map(|e| e.namespace.clone()));
        namespaces.extend(
            mesh.request_authentications
                .iter()
                .map(|r| r.namespace.clone()),
        );
        namespaces.extend(mesh.telemetry_resources.iter().map(|t| t.namespace.clone()));
        namespaces.extend(mesh.destination_rules.iter().map(|d| d.namespace.clone()));
        namespaces.extend(mesh.proxy_configs.iter().map(|p| p.namespace.clone()));
        namespaces.extend(mesh.sidecars.iter().map(|s| s.namespace.clone()));
        namespaces.extend(mesh.waypoint_bindings.iter().map(|w| w.namespace.clone()));
    }
    match cp_scope {
        CpScope::Single(namespace) => {
            namespaces.insert(namespace.clone());
        }
        CpScope::Set(scope_namespaces) => {
            namespaces.extend(scope_namespaces.iter().cloned());
        }
        CpScope::All => {
            namespaces.extend(broadcasts.namespaces());
        }
    }
    namespaces.retain(|namespace| !namespace.trim().is_empty());
    if namespaces.is_empty() {
        namespaces.insert(fallback_namespace.to_string());
    }
    namespaces.into_iter().collect()
}

/// What one [`publish_k8s_reconcile`] did.
pub struct K8sPublication {
    /// The published snapshot, or `None` when nothing was published: the merge
    /// changed no content, or the translation was refused.
    pub config: Option<Arc<GatewayConfig>>,
    /// Namespaces where the translation differs from what is published because
    /// the publication was refused there. Each one keeps its last accepted
    /// Kubernetes resources, and status reports its routes as not programmed.
    pub held_namespaces: BTreeSet<String>,
    /// The VirtualServices the held namespaces still serve, as they were last
    /// accepted. The current ones may not serve there any more.
    pub held_virtual_services: VirtualServicesByNamespace,
    /// `(namespace, name)` of the ListenerSet listener Services whose change was
    /// not published. A listener's port rides this Service, in the ListenerSet's
    /// namespace, while its routes serve in that of the parent Gateway. Only a
    /// publication refused as a whole holds one back.
    pub held_listener_services: BTreeSet<(String, String)>,
    /// `(namespace, id)` of published route proxies that answer every request
    /// with a 500, because a data plane would refuse a plugin configuration
    /// their routes generated.
    pub refused_route_proxies: BTreeSet<(String, String)>,
}

impl K8sPublication {
    /// A translation refused whole: nothing is published, which holds back
    /// every namespace whose data-plane view it would have changed.
    fn refused(
        active: &GatewayConfig,
        translation: &GatewayConfig,
        previous: Option<&GatewayConfig>,
        managed_namespaces: &BTreeSet<String>,
    ) -> Self {
        let candidate = merge_k8s_translation(active, translation, managed_namespaces);
        let mut namespaces = k8s_overlay_namespaces(active, translation, managed_namespaces);
        namespaces.extend(gateway_listener_namespaces(&candidate));
        namespaces.extend(gateway_listener_namespaces(active));
        let mut held_namespaces: BTreeSet<String> = namespaces
            .into_iter()
            .filter(|namespace| {
                gateway_config_content_changed(
                    &CpGrpcServer::filter_config_to_namespace(&candidate, namespace),
                    &CpGrpcServer::filter_config_to_namespace(active, namespace),
                )
            })
            .collect();
        // A namespace's view leaves out what its VirtualServices export only to
        // other namespaces.
        let no_mesh = MeshConfig::default();
        let before = active.mesh.as_deref().unwrap_or(&no_mesh);
        let after = candidate.mesh.as_deref().unwrap_or(&no_mesh);
        let routes = changed_resources(
            &before.virtual_service_http_routes,
            &after.virtual_service_http_routes,
            |routes| (routes.namespace.as_str(), routes.name.as_str()),
        );
        let cors_policies = changed_resources(
            &before.virtual_service_cors_policies,
            &after.virtual_service_cors_policies,
            |policy| (policy.namespace.as_str(), policy.name.as_str()),
        );
        let changed = routes.into_iter().chain(cors_policies);
        held_namespaces.extend(changed.map(|(namespace, _)| namespace));
        let listenerset_service = format!(
            "{}-",
            GatewayApiListenerParentKind::ListenerSet.mesh_service_kind_prefix()
        );
        let mut held_listener_services =
            changed_resources(&before.services, &after.services, |service| {
                (service.namespace.as_str(), service.name.as_str())
            });
        held_listener_services.retain(|(_, name)| name.starts_with(&listenerset_service));
        let held_virtual_services = previous
            .map(|previous| {
                previous
                    .k8s_granted_references
                    .virtual_services_in(&held_namespaces)
            })
            .unwrap_or_default();
        Self {
            config: None,
            held_namespaces,
            held_virtual_services,
            held_listener_services,
            refused_route_proxies: BTreeSet::new(),
        }
    }
}

/// Publish an accepted K8s translation: record the overlay, CAS the merged
/// snapshot into `config_arc`, and emit the per-namespace DP updates plus the
/// mesh full snapshot — all inside one [`CpPublicationGate`] section, so the
/// CP DB poll loop can never slip a commit or a broadcast between them.
///
/// Returns the published snapshot, if any, and the namespaces the refusals
/// below held back; see [`K8sPublication`].
///
/// Inside the gate this also **binds what mesh slices carry to the
/// authoritative revision** (issue #3611): when the sequence equals the last
/// accepted overlay's but the content of mesh slices differs, slices keep the
/// content that sequence was published with
/// ([`GatewayConfig::k8s_mesh_slice_source`]). Everything else is published
/// from the candidate. The value stored in [`K8sOverlaySlot`], merged into
/// `config_arc`, and broadcast is one and the same, so a later DB reload cannot
/// release content that was withheld. Unversioned publication (no sequence
/// established yet) is unchanged bootstrap behavior.
///
/// Withholding also raises
/// [`K8sConfigRevisionTracker::request_evidence_refresh`] on `revision_tracker`
/// (when one is supplied), so the new content is released after one relist
/// round trip instead of after a whole idle-relist window.
///
/// The data-plane admission runs first, so the binding compares what would
/// really be published: a namespace held on its last accepted resources is not
/// a content change on every reconcile.
///
/// The overlay slot is still written BEFORE the CAS. Holding the gate means
/// there is no losing CAS writer in practice, but the ordering is preserved so
/// the CAS retry loops stay correct on their own terms: a writer that did lose
/// re-composes against the newest accepted overlay rather than an older one.
#[allow(clippy::too_many_arguments)]
pub fn publish_k8s_reconcile(
    publication_gate: &CpPublicationGate,
    config_arc: &ArcSwap<GatewayConfig>,
    overlay_slot: &K8sOverlaySlot,
    translation: &GatewayConfig,
    managed_namespaces: &BTreeSet<String>,
    fallback_namespace: &str,
    broadcasts: &NamespaceBroadcasts,
    dp_registry: &DpNodeRegistry,
    cp_scope: &CpScope,
    mesh_update_tx: &broadcast::Sender<MeshConfigBroadcast>,
    mesh_registry: &MeshNodeRegistry,
    mesh_revision: Option<&MeshConfigRevision>,
    revision_tracker: Option<&K8sConfigRevisionTracker>,
) -> K8sPublication {
    publication_gate.publish(|| {
        let previous = overlay_slot.load_full();
        // Every ConfigSync data plane runs the CP's rejecting contract on its
        // namespace's view and refuses the WHOLE snapshot when it fails,
        // freezing that namespace on its last accepted configuration (issue
        // #8052). Run the same contract on every namespace view this
        // translation changes. A namespace that fails keeps its last accepted
        // Kubernetes resources, so one conflicting tenant never blocks
        // another's publication; see `admit_k8s_overlay_for_data_planes`.
        let active = config_arc.load_full();
        let accepted = previous
            .as_ref()
            .as_ref()
            .map(|overlay| &overlay.translation);
        let admission = admit_k8s_overlay_for_data_planes(
            active.as_ref(),
            translation,
            accepted,
            managed_namespaces,
        );
        let refused =
            || K8sPublication::refused(active.as_ref(), translation, accepted, managed_namespaces);
        // An ordinary reconcile publishes the candidate as it arrived, with no
        // clone of the whole configuration.
        let (mut effective_translation, mut precomposed, held_namespaces, refused_route_proxies) =
            match admission {
                K8sOverlayAdmission::Admitted(composed) => (
                    Cow::Borrowed(translation),
                    composed,
                    BTreeSet::new(),
                    BTreeSet::new(),
                ),
                K8sOverlayAdmission::Contained {
                    translation,
                    composed,
                    namespaces,
                    refused_route_proxies,
                } => (
                    Cow::Owned(*translation),
                    composed,
                    namespaces,
                    refused_route_proxies,
                ),
                K8sOverlayAdmission::Refused => return refused(),
            };

        let K8sMeshRevisionBinding {
            revision: effective_revision,
            slice_source,
        } = bind_k8s_mesh_revision_publication(
            previous.as_ref().as_ref(),
            &effective_translation,
            mesh_revision,
        );
        if let Some(slice_source) = slice_source {
            // Withholding is the fail-closed answer, but it means the mesh data
            // planes serve content older than the cluster's. The aggregate
            // watermark is a MINIMUM, so a quiet scope pins it until its next
            // generation adopts a fresh boundary: ask for that generation now
            // instead of waiting out `FERRUM_K8S_WATCH_IDLE_RELIST_SECS`. This
            // asks for PROOF; it never fabricates a watermark, so nothing about
            // the ordering or content-identity contract relaxes (issue #3611).
            if let Some(tracker) = revision_tracker {
                tracker.request_evidence_refresh();
            }
            if let Some(composed) = precomposed.as_deref_mut() {
                composed.k8s_mesh_slice_source =
                    Some(compose_k8s_mesh_slice_source(composed, &slice_source));
            }
            effective_translation.to_mut().k8s_mesh_slice_source = Some(slice_source);
        }
        let effective_translation: &GatewayConfig = &effective_translation;

        // Validate the exact composed candidate before retaining the overlay
        // or making it visible. Kubernetes translation can synthesize plugin
        // configurations, so without this gate it could bypass the CP full and
        // incremental admission paths. The publication gate keeps the base
        // stable between this composition and the CAS below.
        //
        // Reuse the composed candidate already built by
        // `admit_k8s_overlay_for_data_planes` when available so FIPS checking
        // and the CAS swap below do not pay for extra deep clones of `active`.
        //
        // FIPS runs on the EFFECTIVE translation, the one that is stored. What
        // slices keep carrying passed this check when it was published. The
        // namespace views above include the same check, so a violation in the
        // resources of one namespace was contained there; what is left for this
        // one is content that is not Kubernetes-owned.
        if crate::fips::is_enforcing() {
            let candidate = precomposed.take().unwrap_or_else(|| {
                Box::new(merge_k8s_translation(
                    active.as_ref(),
                    effective_translation,
                    managed_namespaces,
                ))
            });
            if let Err(error) = crate::fips::policy::check_gateway_config(&candidate) {
                error!("Kubernetes configuration rejected — FIPS policy: {}", error);
                return refused();
            }
            precomposed = Some(candidate);
        }
        let held_virtual_services = effective_translation
            .k8s_granted_references
            .virtual_services_in(&held_namespaces);
        // Persist the translation independently of `config_arc` so CP DB full
        // reloads can re-merge it instead of broadcasting a wipe (#2982).
        store_accepted_k8s_overlay(
            overlay_slot,
            effective_translation.clone(),
            managed_namespaces.clone(),
            effective_revision.clone(),
        );
        let Some(new_config) = swap_merged_k8s_translation_with_precomposed(
            config_arc,
            effective_translation,
            managed_namespaces,
            effective_revision.as_ref(),
            precomposed.map(|merged| (Arc::clone(&active), *merged)),
        ) else {
            return K8sPublication {
                config: None,
                held_namespaces,
                held_virtual_services,
                held_listener_services: BTreeSet::new(),
                refused_route_proxies,
            };
        };

        // Notify DPs and mesh subscribers of the config change.
        for namespace in
            namespaces_for_broadcast(&new_config, fallback_namespace, cp_scope, broadcasts)
        {
            CpGrpcServer::broadcast_namespace_update(
                broadcasts,
                &namespace,
                &new_config,
                dp_registry,
                cp_scope,
            );
        }
        MeshGrpcServer::broadcast_full_with_registry(
            mesh_update_tx,
            Arc::clone(&new_config),
            mesh_registry,
        );
        K8sPublication {
            config: Some(new_config),
            held_namespaces,
            held_virtual_services,
            held_listener_services: BTreeSet::new(),
            refused_route_proxies,
        }
    })
}

/// Test-only counters observing overlay merge and namespace-view validation
/// work during [`publish_k8s_reconcile`].
#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct K8sOverlayAdmissionStats {
    /// Calls to [`merge_k8s_translation`] (full clones of `active`).
    pub active_merges: usize,
    /// Calls to `k8s_namespace_view_errors` (full CP rejecting contract checks
    /// including plugin construction).
    pub namespace_view_validations: usize,
}

#[cfg(feature = "test-support")]
thread_local! {
    static OVERLAY_ADMISSION_STATS: std::cell::Cell<Option<K8sOverlayAdmissionStats>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(feature = "test-support")]
struct OverlayAdmissionStatsGuard {
    previous: Option<K8sOverlayAdmissionStats>,
}

#[cfg(feature = "test-support")]
impl Drop for OverlayAdmissionStatsGuard {
    fn drop(&mut self) {
        OVERLAY_ADMISSION_STATS.with(|cell| cell.set(self.previous));
    }
}

/// Run `f` while collecting [`K8sOverlayAdmissionStats`] on the current thread.
#[cfg(feature = "test-support")]
pub fn with_k8s_overlay_admission_stats<T>(f: impl FnOnce() -> T) -> (T, K8sOverlayAdmissionStats) {
    let previous = OVERLAY_ADMISSION_STATS
        .with(|cell| cell.replace(Some(K8sOverlayAdmissionStats::default())));
    let _guard = OverlayAdmissionStatsGuard { previous };
    let result = f();
    let stats = OVERLAY_ADMISSION_STATS.with(|cell| cell.get().unwrap_or_default());
    (result, stats)
}

#[cfg(feature = "test-support")]
fn record_active_merge() {
    OVERLAY_ADMISSION_STATS.with(|cell| {
        if let Some(mut stats) = cell.get() {
            stats.active_merges += 1;
            cell.set(Some(stats));
        }
    });
}

#[cfg(not(feature = "test-support"))]
#[inline]
fn record_active_merge() {}

#[cfg(feature = "test-support")]
fn record_namespace_view_validation() {
    OVERLAY_ADMISSION_STATS.with(|cell| {
        if let Some(mut stats) = cell.get() {
            stats.namespace_view_validations += 1;
            cell.set(Some(stats));
        }
    });
}

#[cfg(not(feature = "test-support"))]
#[inline]
fn record_namespace_view_validation() {}

/// Outcome of [`admit_k8s_overlay_for_data_planes`].
enum K8sOverlayAdmission {
    /// Every namespace view the translation changes passes the data plane's
    /// rejecting contract: publish the translation as it is. Carries the
    /// already-composed candidate when one was built against `active`.
    Admitted(Option<Box<GatewayConfig>>),
    /// Publish this translation instead: where a data plane would refuse the
    /// new view of a namespace, the routes behind it refuse their requests, or
    /// the namespace carries its previously accepted Kubernetes resources. Comes
    /// with its already-composed candidate against `active`.
    Contained {
        translation: Box<GatewayConfig>,
        composed: Option<Box<GatewayConfig>>,
        /// The namespaces held on their previously accepted resources.
        namespaces: BTreeSet<String>,
        /// See [`K8sPublication::refused_route_proxies`].
        refused_route_proxies: BTreeSet<(String, String)>,
    },
    /// No containment helps: publish nothing and keep the last accepted
    /// overlay.
    Refused,
}

/// Hold a Kubernetes translation to the rejecting contract every data plane
/// applies to its namespace view before it can be published (issue #8052).
///
/// A data plane that receives a namespace snapshot the contract rejects
/// (`Overlapping host+listen_path`, a stream port no shared listener can
/// serve, a dangling upstream reference, an unconstructible plugin, ...)
/// refuses it whole, keeps serving its last accepted configuration, and
/// applies no later change to that namespace — including changes that have
/// nothing to do with Kubernetes. The translator arbitrates every conflict it
/// can attribute to a route object; this gate is the backstop for the rest,
/// including a Kubernetes route that conflicts with a database-authored one.
///
/// Validation runs on the exact composed candidate, filtered per namespace as
/// `ConfigSync` sends it, and only for namespaces whose composed data-plane
/// view actually changed relative to `active`. The composed candidate is
/// returned so the FIPS gate and CAS swap reuse it without cloning `active` a
/// second time. Mirroring the CP incremental poll's per-namespace isolation
/// (#2983), a failing namespace is contained rather than allowed to block every
/// other namespace, in the smallest unit that passes:
///
/// 1. When plugin configs that routes generated are what fails, only the
///    proxies those routes serve through are taken out of service: they answer
///    every request with a 500 ([`refuse_route_proxy_requests`]). The rest of
///    the namespace is published as translated. This needs no previous overlay,
///    so one route cannot hold a namespace back after a restart either. The
///    translator checks each route on its own first, so this step only sees
///    what routes merged into one plugin config do together.
/// 2. Otherwise, or when that is not enough, the namespace's Kubernetes-owned
///    proxies, upstreams, plugin configs and listener-port flags are taken from
///    the last accepted overlay.
///
/// A namespace whose contained view still fails is published only when a data
/// plane already refuses that namespace's current view, because the
/// publication then leaves it no worse. Otherwise the references and routes
/// withdrawn from its restored resources are what fails, and it keeps those
/// resources as they were accepted: the view its data planes have now. Only if
/// that fails as well is the whole translation refused. The objects of one
/// namespace therefore never hold back another one.
fn admit_k8s_overlay_for_data_planes(
    active: &GatewayConfig,
    translation: &GatewayConfig,
    previous: Option<&GatewayConfig>,
    managed_namespaces: &BTreeSet<String>,
) -> K8sOverlayAdmission {
    let cluster_domain = effective_k8s_cluster_domain();
    let namespaces = k8s_overlay_namespaces(active, translation, managed_namespaces);
    let (candidate, rejected) = k8s_overlay_namespace_rejections(
        active,
        translation,
        managed_namespaces,
        &namespaces,
        &cluster_domain,
        true,
    );
    if rejected.is_empty() {
        return K8sOverlayAdmission::Admitted(candidate.map(Box::new));
    }
    for (namespace, errors) in &rejected {
        for message in errors {
            error!(
                namespace = %crate::startup::sanitize_startup_scalar(namespace),
                "Kubernetes configuration rejected for namespace — a data plane would refuse \
                 it: {}",
                crate::startup::sanitize_startup_cause(message, &[])
            );
        }
    }

    let mut rejected_namespaces: BTreeSet<String> = rejected
        .into_iter()
        .map(|(namespace, _)| namespace)
        .collect();
    let mut refused_route_proxies = candidate
        .as_ref()
        .map(|candidate| {
            route_proxies_of_rejected_plugins(candidate, translation, &rejected_namespaces)
        })
        .unwrap_or_default();
    let mut refusing = None;
    if !refused_route_proxies.is_empty() {
        let mut edited = translation.clone();
        refuse_route_proxy_requests(&mut edited, &refused_route_proxies);
        let (edited_candidate, still_rejected) = k8s_overlay_namespace_rejections(
            active,
            &edited,
            managed_namespaces,
            &rejected_namespaces,
            &cluster_domain,
            false,
        );
        rejected_namespaces = still_rejected
            .into_iter()
            .map(|(namespace, _)| namespace)
            .collect();
        refused_route_proxies.retain(|(namespace, _)| !rejected_namespaces.contains(namespace));
        for (namespace, proxy_id) in &refused_route_proxies {
            error!(
                namespace = %crate::startup::sanitize_startup_scalar(namespace),
                proxy_id = %crate::startup::sanitize_startup_scalar(proxy_id),
                "Generated route configuration rejected — answering the requests of this route \
                 proxy with 500 and publishing the rest of its namespace"
            );
        }
        if rejected_namespaces.is_empty() {
            return K8sOverlayAdmission::Contained {
                translation: Box::new(edited),
                composed: edited_candidate.map(Box::new),
                namespaces: BTreeSet::new(),
                refused_route_proxies,
            };
        }
        // What the edit did in a namespace that still fails is replaced below
        // with the rest of that namespace.
        refusing = Some(edited);
    }
    for namespace in &rejected_namespaces {
        error!(
            namespace = %crate::startup::sanitize_startup_scalar(namespace),
            "Keeping the namespace's last accepted Kubernetes resources"
        );
    }
    let contain = |unedited: &BTreeSet<String>| {
        let contained = contain_k8s_overlay_namespaces(
            refusing.as_ref().unwrap_or(translation),
            previous,
            &rejected_namespaces,
            unedited,
        );
        let (candidate, still_rejected) = k8s_overlay_namespace_rejections(
            active,
            &contained,
            managed_namespaces,
            &rejected_namespaces,
            &cluster_domain,
            false,
        );
        // Namespaces a data plane accepts today and would refuse after this.
        let mut newly_rejected = BTreeSet::new();
        for (namespace, errors) in still_rejected {
            let active_view = CpGrpcServer::filter_config_to_namespace(active, &namespace);
            let already_rejected =
                !k8s_namespace_view_errors(&active_view, &cluster_domain).is_empty();
            for message in &errors {
                error!(
                    namespace = %crate::startup::sanitize_startup_scalar(&namespace),
                    already_rejected,
                    "Kubernetes configuration rejected for namespace — its last accepted \
                     Kubernetes resources do not pass either: {}",
                    crate::startup::sanitize_startup_cause(message, &[])
                );
            }
            if !already_rejected {
                newly_rejected.insert(namespace);
            }
        }
        (contained, candidate, newly_rejected)
    };
    let (mut contained, mut contained_candidate, mut newly_rejected) = contain(&BTreeSet::new());
    if !newly_rejected.is_empty() {
        for namespace in &newly_rejected {
            error!(
                namespace = %crate::startup::sanitize_startup_scalar(namespace),
                "Keeping the namespace's last accepted Kubernetes resources exactly as they were \
                 accepted — it still serves references and routes that are no longer permitted"
            );
        }
        (contained, contained_candidate, newly_rejected) = contain(&newly_rejected);
    }
    if !newly_rejected.is_empty() {
        error!(
            "Kubernetes configuration rejected — publishing it would make a data plane refuse a \
             namespace it accepts today; keeping the last accepted Kubernetes configuration"
        );
        return K8sOverlayAdmission::Refused;
    }
    K8sOverlayAdmission::Contained {
        translation: Box::new(contained),
        composed: contained_candidate.map(Box::new),
        namespaces: rejected_namespaces,
        refused_route_proxies,
    }
}

/// The route proxies of `translation` in `namespaces` that carry a generated
/// plugin config a data plane refuses on its own account, as `(namespace, id)`.
/// `candidate` is `translation` composed with the active configuration, whose
/// normalized plugin configs are what a data plane would receive.
fn route_proxies_of_rejected_plugins(
    candidate: &GatewayConfig,
    translation: &GatewayConfig,
    namespaces: &BTreeSet<String>,
) -> BTreeSet<(String, String)> {
    let route_proxies: HashSet<(&str, &str)> = translation
        .proxies
        .iter()
        .filter(|proxy| {
            namespaces.contains(&proxy.namespace)
                && has_any_prefix(&proxy.id, K8S_MANAGED_PROXY_ID_PREFIXES)
        })
        .map(|proxy| (proxy.namespace.as_str(), proxy.id.as_str()))
        .collect();
    let route_proxy_of = |plugin: &PluginConfig| {
        let proxy_id = plugin.proxy_id.as_deref()?;
        (has_any_prefix(&plugin.id, K8S_MANAGED_PLUGIN_CONFIG_ID_PREFIXES)
            && route_proxies.contains(&(plugin.namespace.as_str(), proxy_id)))
        .then(|| (plugin.namespace.clone(), proxy_id.to_string()))
    };
    let generated = GatewayConfig {
        plugin_configs: candidate
            .plugin_configs
            .iter()
            .filter(|plugin| route_proxy_of(plugin).is_some())
            .cloned()
            .collect(),
        ..GatewayConfig::default()
    };
    // The regular-expression bound of a whole namespace is no route's own fault,
    // and charging it here would name whichever route comes last.
    let unconstructible = with_namespace_budget_already_checked(|| {
        collect_rejecting_generated_plugin_config_errors(&generated)
    })
    .into_iter()
    .filter_map(|rejected| generated.plugin_configs.get(rejected.index));
    generated
        .plugin_configs
        .iter()
        .filter(|plugin| plugin.validate_fields().is_err())
        .chain(unconstructible)
        .filter_map(route_proxy_of)
        .collect()
}

/// Namespaces whose data-plane view composing `translation` onto `active` can
/// change: every namespace the translation publishes a resource in, plus every
/// managed namespace holding a previously published Kubernetes resource the
/// composition withdraws.
fn k8s_overlay_namespaces(
    active: &GatewayConfig,
    translation: &GatewayConfig,
    managed_namespaces: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut namespaces = BTreeSet::new();
    namespaces.extend(translation.proxies.iter().map(|p| p.namespace.clone()));
    namespaces.extend(translation.upstreams.iter().map(|u| u.namespace.clone()));
    namespaces.extend(
        translation
            .plugin_configs
            .iter()
            .map(|pc| pc.namespace.clone()),
    );
    let withdrawn = |namespace: &str, id: &str, prefixes: &[&str]| {
        namespace_is_managed(namespace, managed_namespaces) && has_any_prefix(id, prefixes)
    };
    namespaces.extend(
        active
            .proxies
            .iter()
            .filter(|p| withdrawn(&p.namespace, &p.id, K8S_MANAGED_PROXY_ID_PREFIXES))
            .map(|p| p.namespace.clone()),
    );
    namespaces.extend(
        active
            .upstreams
            .iter()
            .filter(|u| withdrawn(&u.namespace, &u.id, K8S_MANAGED_UPSTREAM_ID_PREFIXES))
            .map(|u| u.namespace.clone()),
    );
    namespaces.extend(
        active
            .plugin_configs
            .iter()
            .filter(|pc| withdrawn(&pc.namespace, &pc.id, K8S_MANAGED_PLUGIN_CONFIG_ID_PREFIXES))
            .map(|pc| pc.namespace.clone()),
    );
    namespaces.retain(|namespace| !namespace.trim().is_empty());
    namespaces
}

/// `(namespace, name)` of the resources that `before` and `after` do not have
/// alike. Several resources can share a name.
fn changed_resources<T: PartialEq>(
    before: &[T],
    after: &[T],
    key: fn(&T) -> (&str, &str),
) -> BTreeSet<(String, String)> {
    fn by_name<'a, T>(
        resources: &'a [T],
        key: fn(&T) -> (&str, &str),
    ) -> BTreeMap<(&'a str, &'a str), Vec<&'a T>> {
        let mut by_name: BTreeMap<_, Vec<&T>> = BTreeMap::new();
        for resource in resources {
            by_name.entry(key(resource)).or_default().push(resource);
        }
        by_name
    }
    let before = by_name(before, key);
    let after = by_name(after, key);
    before
        .iter()
        .filter(|(name, resources)| after.get(*name) != Some(*resources))
        .chain(after.iter().filter(|(name, _)| !before.contains_key(*name)))
        .map(|((namespace, name), _)| (namespace.to_string(), name.to_string()))
        .collect()
}

/// Namespaces in which `config` describes Gateway listeners: their frontend
/// certificates, their ports, and their mesh Services. A Gateway without routes
/// publishes nothing else, so [`k8s_overlay_namespaces`] does not name it.
fn gateway_listener_namespaces(config: &GatewayConfig) -> impl Iterator<Item = String> + '_ {
    let services = config.mesh.iter().flat_map(|mesh| &mesh.services);
    config
        .frontend_tls_certificate_sources
        .iter()
        .map(|source| &source.namespace)
        .chain(&config.frontend_tls_source_namespace)
        .chain(
            config
                .http_tls_listen_ports
                .iter()
                .map(|(namespace, _)| namespace),
        )
        .chain(
            config
                .stream_tls_alpn_disabled_ports
                .iter()
                .map(|(namespace, _)| namespace),
        )
        .chain(services.map(|service| &service.namespace))
        .cloned()
}

/// The composed candidate and rejecting-contract errors of each of
/// `namespaces`' views of `active` composed with `translation`, for the
/// namespaces that have any. When `skip_unchanged` is true, namespaces whose
/// filtered data-plane view is identical to `active` are skipped so unchanged
/// tenants do not rebuild every plugin on every reconcile.
fn k8s_overlay_namespace_rejections(
    active: &GatewayConfig,
    translation: &GatewayConfig,
    managed_namespaces: &BTreeSet<String>,
    namespaces: &BTreeSet<String>,
    cluster_domain: &str,
    skip_unchanged: bool,
) -> (Option<GatewayConfig>, Vec<(String, Vec<String>)>) {
    if namespaces.is_empty() {
        return (None, Vec::new());
    }
    // `merge_k8s_translation` already runs `normalize_fields()`, which
    // includes `resolve_upstream_tls()`.
    let candidate = merge_k8s_translation(active, translation, managed_namespaces);
    if skip_unchanged && !gateway_config_content_changed(&candidate, active) {
        return (Some(candidate), Vec::new());
    }
    let rejections = namespaces
        .iter()
        .filter_map(|namespace| {
            let view = CpGrpcServer::filter_config_to_namespace(&candidate, namespace);
            if skip_unchanged {
                let active_view = CpGrpcServer::filter_config_to_namespace(active, namespace);
                if !gateway_config_content_changed(&view, &active_view) {
                    return None;
                }
            }
            let errors = k8s_namespace_view_errors(&view, cluster_domain);
            (!errors.is_empty()).then(|| (namespace.clone(), errors))
        })
        .collect();
    (Some(candidate), rejections)
}

/// What a data plane of one namespace would refuse `view` for: the snapshot
/// field and host checks it runs first (`grpc::dp_client`), then the CP's
/// shared rejecting contract.
fn k8s_namespace_view_errors(view: &GatewayConfig, cluster_domain: &str) -> Vec<String> {
    record_namespace_view_validation();
    let mut errors = Vec::new();
    if let Err(found) = view.validate_all_fields_without_node_local_checks() {
        errors.extend(found);
    }
    if let Err(found) = view.validate_hosts() {
        errors.extend(found);
    }
    errors.extend(collect_rejecting_runtime_config_errors_with_cluster_domain(
        view,
        cluster_domain,
    ));
    errors
}

/// `translation` with the Kubernetes-owned resources of `namespaces` replaced
/// by those of the last accepted overlay (none, before the first one): the
/// proxies, upstreams and plugin configs, the listener-port flags and frontend
/// certificate sources that describe those proxies' listeners, and the mesh
/// bindings that name those proxies, so a restored proxy is never published
/// under a newer binding or certificate set than it was accepted with.
///
/// References no `ReferenceGrant` permits any more and routes no Gateway
/// listener admits any more are withdrawn from the restored resources, except
/// in the namespaces that are also in `unedited`.
fn contain_k8s_overlay_namespaces(
    translation: &GatewayConfig,
    previous: Option<&GatewayConfig>,
    namespaces: &BTreeSet<String>,
    unedited: &BTreeSet<String>,
) -> GatewayConfig {
    let contained_namespace = |namespace: &str| namespaces.contains(namespace);
    let mut contained = translation.clone();
    contained
        .proxies
        .retain(|proxy| !contained_namespace(&proxy.namespace));
    contained
        .upstreams
        .retain(|upstream| !contained_namespace(&upstream.namespace));
    contained
        .plugin_configs
        .retain(|plugin| !contained_namespace(&plugin.namespace));
    contained
        .http_tls_listen_ports
        .retain(|(namespace, _)| !contained_namespace(namespace));
    contained
        .stream_tls_alpn_disabled_ports
        .retain(|(namespace, _)| !contained_namespace(namespace));
    if let Some(previous) = previous {
        contained.proxies.extend(
            previous
                .proxies
                .iter()
                .filter(|proxy| contained_namespace(&proxy.namespace))
                .cloned(),
        );
        contained.upstreams.extend(
            previous
                .upstreams
                .iter()
                .filter(|upstream| contained_namespace(&upstream.namespace))
                .cloned(),
        );
        contained.plugin_configs.extend(
            previous
                .plugin_configs
                .iter()
                .filter(|plugin| contained_namespace(&plugin.namespace))
                .cloned(),
        );
        keep_accepted_order(&mut contained.proxies, &previous.proxies, |proxy| {
            (proxy.namespace.as_str(), proxy.id.as_str())
        });
        keep_accepted_order(&mut contained.upstreams, &previous.upstreams, |upstream| {
            (upstream.namespace.as_str(), upstream.id.as_str())
        });
        keep_accepted_order(
            &mut contained.plugin_configs,
            &previous.plugin_configs,
            |plugin| (plugin.namespace.as_str(), plugin.id.as_str()),
        );
        contained.http_tls_listen_ports.extend(
            previous
                .http_tls_listen_ports
                .iter()
                .filter(|(namespace, _)| contained_namespace(namespace))
                .cloned(),
        );
        contained.stream_tls_alpn_disabled_ports.extend(
            previous
                .stream_tls_alpn_disabled_ports
                .iter()
                .filter(|(namespace, _)| contained_namespace(namespace))
                .cloned(),
        );
    }
    contain_k8s_frontend_tls(&mut contained, previous, &contained_namespace);
    contain_k8s_virtual_service_bindings(&mut contained, previous, &contained_namespace);
    contained.k8s_granted_references = withdraw_unpermitted_resources(
        &mut contained,
        &translation.k8s_granted_references,
        previous.map(|previous| &previous.k8s_granted_references),
        &|namespace: &str| match (contained_namespace(namespace), unedited.contains(namespace)) {
            (false, _) => Containment::Published,
            (true, false) => Containment::Held,
            (true, true) => Containment::HeldUnedited,
        },
    );
    contained
}

/// Put `resources` in the order they had in `accepted`, and new ones last.
///
/// Slices carry their routes in this order and compare them in it, so holding a
/// namespace whose resources did not change must not move them.
fn keep_accepted_order<T>(resources: &mut [T], accepted: &[T], key: fn(&T) -> (&str, &str)) {
    let positions: HashMap<(&str, &str), usize> = accepted
        .iter()
        .enumerate()
        .map(|(position, resource)| (key(resource), position))
        .collect();
    resources.sort_by_key(|resource| {
        positions
            .get(&key(resource))
            .copied()
            .unwrap_or(accepted.len())
    });
}

/// Frontend certificate sources of contained namespaces come from the last
/// accepted overlay, and so does the single-certificate frontend TLS block when
/// either side attributes it to a contained namespace.
fn contain_k8s_frontend_tls(
    contained: &mut GatewayConfig,
    previous: Option<&GatewayConfig>,
    contained_namespace: &dyn Fn(&str) -> bool,
) {
    contained
        .frontend_tls_certificate_sources
        .retain(|source| !contained_namespace(&source.namespace));
    if let Some(previous) = previous {
        contained.frontend_tls_certificate_sources.extend(
            previous
                .frontend_tls_certificate_sources
                .iter()
                .filter(|source| contained_namespace(&source.namespace))
                .cloned(),
        );
    }
    let single_certificate_contained = contained
        .frontend_tls_source_namespace
        .as_deref()
        .is_some_and(contained_namespace)
        || previous
            .and_then(|previous| previous.frontend_tls_source_namespace.as_deref())
            .is_some_and(contained_namespace);
    if !single_certificate_contained {
        return;
    }
    // The single-certificate block is process-wide, so it is restored only
    // when the last accepted one also came from a contained namespace. A
    // certificate another namespace has since withdrawn is never brought back.
    let restored = previous.filter(|previous| {
        previous
            .frontend_tls_source_namespace
            .as_deref()
            .is_some_and(contained_namespace)
    });
    if contained
        .frontend_tls_source_namespace
        .as_deref()
        .is_some_and(contained_namespace)
        || restored.is_some()
    {
        contained.frontend_tls_cert_path = restored.and_then(|p| p.frontend_tls_cert_path.clone());
        contained.frontend_tls_key_path = restored.and_then(|p| p.frontend_tls_key_path.clone());
        contained.frontend_tls_source_namespace =
            restored.and_then(|p| p.frontend_tls_source_namespace.clone());
    }
}

/// VirtualService mesh route bindings of contained namespaces come from the
/// last accepted overlay. A binding names route proxy ids that ride mesh
/// slices; pairing a new binding with a restored proxy could carry a route to
/// mesh workloads that its accepted VirtualService never bound to the mesh.
///
/// Authorization is never restored, only narrowed: a restored binding keeps a
/// cross-namespace target only while the current translation still authorizes
/// it for the same VirtualService, so a revoked `ReferenceGrant` takes effect
/// in a contained namespace too.
fn contain_k8s_virtual_service_bindings(
    contained: &mut GatewayConfig,
    previous: Option<&GatewayConfig>,
    contained_namespace: &dyn Fn(&str) -> bool,
) {
    let current_targets = |binding: &MeshVirtualServiceHttpRoutes| {
        contained
            .mesh
            .as_ref()
            .and_then(|mesh| {
                mesh.virtual_service_http_routes.iter().find(|current| {
                    current.namespace == binding.namespace && current.name == binding.name
                })
            })
            .map(|current| current.authorized_cross_namespace_targets.clone())
            .unwrap_or_default()
    };
    let restored: Vec<MeshVirtualServiceHttpRoutes> = previous
        .and_then(|previous| previous.mesh.as_ref())
        .map(|mesh| {
            mesh.virtual_service_http_routes
                .iter()
                .filter(|binding| contained_namespace(&binding.namespace))
                .map(|binding| {
                    let still_authorized = current_targets(binding);
                    let mut restored = binding.clone();
                    restored
                        .authorized_cross_namespace_targets
                        .retain(|target| still_authorized.contains(target));
                    restored
                })
                .collect()
        })
        .unwrap_or_default();
    match contained.mesh.as_mut() {
        Some(mesh) => {
            mesh.virtual_service_http_routes
                .retain(|binding| !contained_namespace(&binding.namespace));
            mesh.virtual_service_http_routes.extend(restored);
            if let Some(accepted) = previous.and_then(|previous| previous.mesh.as_ref()) {
                keep_accepted_order(
                    &mut mesh.virtual_service_http_routes,
                    &accepted.virtual_service_http_routes,
                    |binding| (binding.namespace.as_str(), binding.name.as_str()),
                );
            }
        }
        // An authoritative translation without a mesh withdraws every
        // Kubernetes mesh object, so a restored binding needs a mesh block to
        // ride on. A translation without mesh authority leaves the mesh as it
        // is: a block supplied here would replace another source's mesh.
        None if !restored.is_empty() && contained.k8s_mesh_overlay.is_authoritative() => {
            contained.mesh = Some(Box::new(MeshConfig {
                virtual_service_http_routes: restored,
                ..MeshConfig::default()
            }));
        }
        None => {}
    }
}

/// Outcome of [`bind_k8s_mesh_revision_publication`].
struct K8sMeshRevisionBinding {
    /// The revision that must stamp this publication.
    revision: Option<MeshConfigRevision>,
    /// What mesh slices keep carrying under `revision`, when the translation's
    /// own content cannot be published under it. `None` on every ordinary
    /// reconcile.
    ///
    /// Withholding is CORRECT but must be BRIEF: the mesh data planes run older
    /// content than the cluster describes for as long as it lasts. The caller
    /// turns this into a [`K8sConfigRevisionTracker::request_evidence_refresh`],
    /// which is the only way a quiet scope's watermark — and therefore the
    /// aggregate minimum — can move before the idle relist window elapses.
    slice_source: Option<Arc<GatewayConfig>>,
}

impl K8sMeshRevisionBinding {
    /// Slices carry the translation's own content under `revision`.
    fn released(revision: Option<MeshConfigRevision>) -> Self {
        Self {
            revision,
            slice_source: None,
        }
    }
}

/// Bind what mesh slices may carry to the authoritative Kubernetes config
/// revision (issue #3611).
///
/// `K8sConfigRevisionTracker::publish` may retain/republish an equal scalar
/// while `do_reconcile` has already evolved the reflector snapshot (incomplete
/// evidence, or a complete aggregate MIN pinned by a quiet scope). Sending
/// changed content under the old scalar is exactly what `MeshRevisionGate` must
/// reject as `divergent_content`, and a mesh data plane that rejects a slice
/// ends its stream and gets the same slice again on the next one. The producer
/// therefore keeps the last published content for slices until the sequence
/// advances, and reports it so the caller can request the evidence that would
/// let it advance.
///
/// The content is the mesh block AND the routes that ride slices: an edit of
/// one VirtualService `http[]` rule changes nothing else.
///
/// Decision happens only at the publication boundary; callers must invoke this
/// inside [`CpPublicationGate`].
fn bind_k8s_mesh_revision_publication(
    previous: Option<&AcceptedK8sOverlay>,
    translation: &GatewayConfig,
    mesh_revision: Option<&MeshConfigRevision>,
) -> K8sMeshRevisionBinding {
    let Some((previous, previous_revision)) = previous.and_then(|previous| {
        let revision = previous.mesh_revision.as_ref()?;
        revision.is_well_formed().then_some((previous, revision))
    }) else {
        // Unversioned bootstrap, disabled authority, or the first established
        // sequence after unversioned publication: no prior scalar exists to
        // bind. A present malformed value is retained for the existing
        // downstream validation boundary to reject rather than normalized.
        return K8sMeshRevisionBinding::released(mesh_revision.cloned());
    };
    let advanced = mesh_revision
        .filter(|candidate| candidate.is_well_formed())
        .filter(|candidate| {
            matches!(
                MeshConfigRevision::compare(Some(previous_revision), Some(candidate)),
                MeshRevisionOrder::Newer | MeshRevisionOrder::Incomparable
            )
        });
    if let Some(advanced) = advanced {
        // Sequence advanced (or a new ordering domain): release the newest
        // content, including authoritative withdrawals.
        return K8sMeshRevisionBinding::released(Some(advanced.clone()));
    }
    // Every other claim cannot authorize changed content: an equal sequence, an
    // older one (the tracker floor normally prevents it), or an absent or
    // malformed one once a usable sequence is established.
    if k8s_published_mesh_content_matches(&previous.translation, translation) {
        return K8sMeshRevisionBinding::released(Some(previous_revision.clone()));
    }
    warn!(
        retained_sequence = previous_revision.sequence,
        "Kubernetes mesh content changed under an unchanged authoritative revision; mesh slices \
         keep the content they were last published with, and fresh convergence evidence is \
         requested so the sequence can advance"
    );
    K8sMeshRevisionBinding {
        revision: Some(previous_revision.clone()),
        slice_source: Some(published_mesh_slice_source(&previous.translation)),
    }
}

/// The content mesh slices carry for an accepted translation, on its own.
fn published_mesh_slice_source(accepted: &GatewayConfig) -> Arc<GatewayConfig> {
    if let Some(source) = accepted.k8s_mesh_slice_source.as_ref() {
        return Arc::clone(source);
    }
    let routes = slice_route_resources(accepted);
    Arc::new(GatewayConfig {
        mesh: accepted.mesh.clone(),
        k8s_mesh_overlay: accepted.k8s_mesh_overlay.clone(),
        proxies: routes.proxies.into_iter().cloned().collect(),
        upstreams: routes.upstreams.into_iter().cloned().collect(),
        plugin_configs: routes.plugin_configs.into_iter().cloned().collect(),
        ..GatewayConfig::default()
    })
}

/// Whether mesh slices built from two translations carry the same content
/// under one [`MeshConfigRevision`].
///
/// Uses the shared canonical digest so the control plane and the data-plane
/// equal-revision identity agree on semantic equality. Digests are compared,
/// never logged. An uncomputable identity fails closed (not a match).
fn k8s_published_mesh_content_matches(left: &GatewayConfig, right: &GatewayConfig) -> bool {
    match (
        k8s_published_mesh_content_identity(left),
        k8s_published_mesh_content_identity(right),
    ) {
        (Some(left_id), Some(right_id)) => left_id == right_id,
        _ => false,
    }
}

fn k8s_published_mesh_content_identity(config: &GatewayConfig) -> Option<[u8; 32]> {
    let source = config.k8s_mesh_slice_source.as_deref().unwrap_or(config);
    let routes = slice_route_resources(source);

    // Preserve array order exactly: MeshSlice content equality and its
    // canonical digest treat arrays as order-sensitive. The tuple contains
    // precisely the Kubernetes-owned content that
    // `MeshSlice::from_gateway_config` can serialize for any namespace.
    crate::grpc::mesh_slice_drift::canonical_content_digest(&(
        source.mesh.as_deref(),
        carried_records(&routes.proxies)?,
        carried_records(&routes.upstreams)?,
        carried_records(&routes.plugin_configs)?,
    ))
    .ok()
}

/// `resources` as slices compare them: without the timestamps every
/// translation stamps anew.
fn carried_records<T: Serialize>(resources: &[&T]) -> Option<Vec<Value>> {
    resources
        .iter()
        .map(|resource| {
            let mut record = serde_json::to_value(resource).ok()?;
            strip_carried_record_timestamps(&mut record);
            Some(record)
        })
        .collect()
}

async fn do_reconcile(store_set: Arc<tokio::sync::Mutex<ResourceStoreSet>>, ctx: ReconcileContext) {
    let start = std::time::Instant::now();
    ctx.metrics
        .reconciliations
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let (revision_watermark, objects) = {
        // `lock_owned` keeps the guard from holding a `&Mutex<…>` borrow across
        // the `.await`, which would otherwise force rustc into an HRTB Send
        // analysis it can't satisfy when the future is `tokio::spawn`-ed.
        let set = Arc::clone(&store_set).lock_owned().await;
        // Coherence point (issue #3611). The scope set is pinned under the same
        // lock that materializes the snapshot, and the watermark is read FIRST:
        // between the two reads a reflector store can only move forward, so the
        // snapshot is never older than the sequence claims. Reading it after
        // would allow the reverse — a sequence covering changes the snapshot
        // does not contain.
        let scopes = set.scope_keys();
        let watermark = ctx.revision.converged_watermark(scopes.iter());
        (watermark, set.snapshot_all())
    };
    // Publication applies the in-process monotonic floor and the
    // retain-last-good sequence rule for incomplete evidence. Equal-sequence
    // mesh retention (when the candidate mesh diverges under that scalar) is
    // applied later inside `publish_k8s_reconcile`.
    let mesh_revision = ctx.revision.publish(revision_watermark);

    let resource_count = objects.len();
    debug!(resource_count, "Starting reconciliation");

    let source_namespaces =
        namespaces_with_istio_root(&ctx.watch_namespaces, &ctx.istio_root_namespace);
    let options = K8sTranslationOptions::new(ctx.namespace.clone(), ctx.trust_domain.clone())
        .with_cluster_domain(ctx.cluster_domain.clone())
        .with_istio_root_namespace(ctx.istio_root_namespace.clone())
        .with_node_waypoint_namespace(ctx.controller_namespace.clone())
        .with_source_namespaces(source_namespaces)
        .with_pod_source_namespaces(ctx.watch_namespaces.clone())
        .with_pod_discovery_enabled(ctx.pod_discovery_enabled)
        .with_selectorless_external_endpoints_allowed(ctx.allow_selectorless_external_endpoints)
        .with_mesh_sidecar_ingress_enforced(ctx.mesh_sidecar_ingress_enforced)
        .with_mesh_overlay_authority(ctx.mesh_overlay_authority)
        .with_mesh_config_outbound_policy_enabled(ctx.mesh_config_outbound_policy_enabled)
        .with_node_waypoint_inventory(ctx.node_waypoint_inventory.clone())
        .with_pod_claim_inventory(ctx.pod_claim_inventory.clone());
    let Some((objects, translated)) =
        translate_off_runtime(objects, options.clone(), Arc::clone(&ctx.metrics)).await
    else {
        // Nothing to publish: the last published configuration stays in place.
        return;
    };
    let gateway_api_status_context = gateway_api_status_context(&objects, &ctx);
    let translation = translated.translation.as_ref();

    let managed_namespaces = managed_k8s_namespaces(
        &ctx.namespace,
        &ctx.watch_namespaces,
        &translation.config.known_namespaces,
    );
    // Commit and broadcast as one publication, serialized against the CP DB
    // poll loop. Kubernetes status-patch I/O stays outside the section.
    //
    // This runs on the reconcile task, with no await between the translation
    // result and the commit, and never on the blocking pool: a blocking job
    // cannot be cancelled, so one that published could still commit after the
    // controller was shut down.
    let publication = publish_k8s_reconcile(
        &ctx.publication_gate,
        &ctx.config_arc,
        &ctx.overlay_slot,
        &translation.config,
        &managed_namespaces,
        &ctx.namespace,
        ctx.broadcasts.as_ref(),
        &ctx.dp_registry,
        &ctx.cp_scope,
        &ctx.mesh_update_tx,
        &ctx.mesh_registry,
        mesh_revision.as_ref(),
        Some(ctx.revision.as_ref()),
    );
    let translated = translated
        .with_held_namespaces(publication.held_namespaces)
        .with_held_virtual_services(publication.held_virtual_services)
        .with_held_listener_services(publication.held_listener_services)
        .with_refused_route_proxies(&publication.refused_route_proxies);
    let Some(new_config) = publication.config else {
        // Issue #4491: a reconcile that changes nothing used to leave no trace
        // above debug level, so a missed delete and a quiet cluster looked
        // identical in the logs. One rate-limited info line carrying the
        // watch counters tells them apart from the log alone.
        let counters = ctx.metrics.snapshot();
        if super::metrics::should_log_idle_reconcile(
            &ctx.metrics.idle_reconcile_last_logged_ms,
            super::metrics::monotonic_now_ms(),
        ) {
            info!(
                resource_count,
                reconciliations = counters.reconciliations,
                config_publications = counters.config_publications,
                watch_deletes = counters.watch_deletes,
                watch_idle_relists = counters.watch_idle_relists,
                watch_relist_missed_deletes = counters.watch_relist_missed_deletes,
                watch_relist_missed_adds = counters.watch_relist_missed_adds,
                watch_errors = counters.watch_errors,
                "Reconciliation found no config change"
            );
        } else {
            debug!("No config changes detected, skipping swap");
        }
        // Status writers share one immutable `Arc<[K8sObject]>` generation
        // (see [`shared_status_objects_snapshot`]). Deployments that don't
        // watch Gateway API / Istio CRDs (the default) pay zero per-
        // reconcile move cost.
        run_status_patchers(StatusPatchersRequest {
            gateway_writer: ctx.gateway_status_writer,
            istio_writer: ctx.istio_status_writer,
            objects,
            options,
            gateway_api_status_context,
            translated,
            metrics: Arc::clone(&ctx.metrics),
        })
        .await;
        let elapsed = start.elapsed();
        ctx.metrics.last_reconcile_duration_ms.store(
            elapsed.as_millis() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        return;
    };

    // Issue #4491: `reconciliations` counts passes started, including the ones
    // that swap nothing. Only this counter proves the reconciler turned an
    // observed cluster change into newly served configuration, which is what
    // separates "the control plane never saw the withdrawal" from "it did, and
    // the data plane is still serving the old route".
    ctx.metrics
        .config_publications
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    // Same shared-snapshot contract as the no-change branch above.
    run_status_patchers(StatusPatchersRequest {
        gateway_writer: ctx.gateway_status_writer,
        istio_writer: ctx.istio_status_writer,
        objects,
        options,
        gateway_api_status_context,
        translated,
        metrics: Arc::clone(&ctx.metrics),
    })
    .await;

    let elapsed = start.elapsed();
    ctx.metrics.last_reconcile_duration_ms.store(
        elapsed.as_millis() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );

    let counters = ctx.metrics.snapshot();
    info!(
        resource_count,
        proxies = new_config.proxies.len(),
        upstreams = new_config.upstreams.len(),
        elapsed_ms = elapsed.as_millis() as u64,
        watch_deletes = counters.watch_deletes,
        watch_idle_relists = counters.watch_idle_relists,
        watch_relist_missed_deletes = counters.watch_relist_missed_deletes,
        "Reconciliation complete"
    );
}

/// Build the immutable object generation shared by Gateway API and Istio
/// status writers for one reconcile.
///
/// Returns `None` when neither writer will run so the default deployment
/// (no Gateway API / Istio status watching) pays zero snapshot cost and the
/// caller's `Vec` is dropped without wrapping. When at least one writer is
/// present, the already-owned reconcile `Vec<K8sObject>` is moved into one
/// `Arc<[K8sObject]>` without cloning elements or their `spec`/`status`
/// payloads; a second writer only bumps the refcount.
///
/// Both planners borrow this one generation inside one blocking job before any
/// status I/O starts, so no snapshot borrow is held across an await inside the
/// reconciler's `tokio::spawn`, and the store's mutable reflector state is
/// never aliased — each reconcile owns a distinct generation.
pub(crate) fn shared_status_objects_snapshot(
    objects: Vec<K8sObject>,
    gateway_writer_present: bool,
    istio_writer_present: bool,
) -> Option<Arc<[K8sObject]>> {
    if !gateway_writer_present && !istio_writer_present {
        return None;
    }
    // `From<Vec<T>> for Arc<[T]>` moves the allocation; do not use
    // `Arc::from(&[T])`, which deep-clones every `K8sObject` (#2397).
    Some(Arc::<[K8sObject]>::from(objects))
}

/// Inputs for one reconcile's Gateway API / Istio status patch dispatch.
struct StatusPatchersRequest {
    gateway_writer: Option<GatewayApiStatusWriter>,
    istio_writer: Option<IstioStatusWriter>,
    objects: Vec<K8sObject>,
    options: K8sTranslationOptions,
    gateway_api_status_context: GatewayApiStatusContext,
    /// The translation this reconcile published from `objects`. Status reports
    /// that result; planning never translates the generation again.
    translated: StatusTranslationReuse,
    metrics: Arc<ControllerMetrics>,
}

/// Dispatch to whichever status patchers are configured.
///
/// Both writers observe the same immutable object generation
/// ([`shared_status_objects_snapshot`]) while retaining independent bounded
/// update plans, patch concurrency, route-conflict inputs, and failure
/// handling. Writers are taken by value so they can be moved into the helper
/// futures (required for `tokio::spawn`'s HRTB Send check — see the
/// `Send is not general enough` history in `spawn_reconcile_loop`).
///
/// Both writers plan first. The two patch batches then run concurrently when
/// the Istio batch has at most [`STATUS_PATCH_PARALLELISM`] updates, so the
/// reconcile loop is held for the slower batch rather than for their sum;
/// a larger Istio batch runs after the Gateway API batch.
async fn run_status_patchers(request: StatusPatchersRequest) {
    let StatusPatchersRequest {
        gateway_writer,
        istio_writer,
        objects,
        options,
        gateway_api_status_context,
        translated,
        metrics,
    } = request;
    let Some(snapshot) =
        shared_status_objects_snapshot(objects, gateway_writer.is_some(), istio_writer.is_some())
    else {
        return;
    };

    // Plan both batches first, in the old order (Gateway API, then Istio), so
    // neither writer's request or batch clocks run while the other plans.
    // Planning walks every object without an await, so it runs on the blocking
    // pool like the translation it reports; the job releases the generation
    // and the translation when it ends, before the patch I/O. Gateway API
    // planning still records the cursor for an empty plan exactly as before.
    let plan_metrics = Arc::clone(&metrics);
    let planned = tokio::task::spawn_blocking(move || {
        let gateway_batch = gateway_writer.and_then(|writer| {
            plan_gateway_api_status_batch(
                &snapshot,
                options.clone(),
                gateway_api_status_context,
                &translated,
                &plan_metrics,
            )
            .map(|batch| (writer, batch))
        });
        let istio_batch = istio_writer.and_then(|writer| {
            let updates = plan_istio_statuses(&snapshot, options, &translated);
            (!updates.is_empty()).then_some((writer, updates))
        });
        (gateway_batch, istio_batch)
    })
    .await;
    let (gateway_batch, istio_batch) = match planned {
        Ok(batches) => batches,
        Err(error) => {
            metrics
                .errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            error!(%error, "K8s status planning did not finish; statuses are planned again on the next reconcile");
            return;
        }
    };

    // Safe to patch concurrently: the writers patch disjoint object sets
    // (Gateway API kinds vs Istio kinds) from already-built plans, and neither
    // result feeds the other. Only the Gateway arm writes the status-plan
    // cursor. Both arms log their own errors, so `join!` (not `try_join!`)
    // keeps each batch's failure handling, and each keeps its own batch
    // budget and backstop.
    //
    // Threshold: the Istio writer starts every update at once (unbounded, so a
    // stalled object never holds a slot a later one needs). Overlap only an
    // Istio batch no larger than the Gateway API writer's own fan-out, so
    // concurrent status I/O on the shared kube client stays at most 32 + 32
    // and a large Istio flood never queues the Gateway API batch past its
    // budgets. Larger Istio batches run after the Gateway API batch, as before.
    let istio_updates = istio_batch.as_ref().map_or(0, |(_, updates)| updates.len());
    let metrics: &ControllerMetrics = &metrics;
    let gateway: OptionFuture<_> = gateway_batch
        .map(|(writer, batch)| patch_gateway_api_statuses(writer, batch, metrics))
        .into();
    let istio: OptionFuture<_> = istio_batch
        .map(|(writer, updates)| patch_istio_statuses(writer, updates, metrics))
        .into();
    if istio_updates <= STATUS_PATCH_PARALLELISM {
        tokio::join!(gateway, istio);
    } else {
        gateway.await;
        istio.await;
    }
}

/// Test-only entry into [`run_status_patchers`] (default Gateway API status
/// context) so integration tests drive the production translation and dispatch.
pub(crate) async fn run_status_patchers_for_test(
    gateway_writer: Option<GatewayApiStatusWriter>,
    istio_writer: Option<IstioStatusWriter>,
    objects: Vec<K8sObject>,
    options: K8sTranslationOptions,
    metrics: &Arc<ControllerMetrics>,
) {
    let Some((objects, translated)) =
        translate_off_runtime(objects, options.clone(), Arc::clone(metrics)).await
    else {
        return;
    };
    run_status_patchers(StatusPatchersRequest {
        gateway_writer,
        istio_writer,
        objects,
        options,
        gateway_api_status_context: GatewayApiStatusContext::default(),
        translated,
        metrics: Arc::clone(metrics),
    })
    .await;
}

/// One planned Gateway API status batch and the cursor it was planned from.
struct PlannedGatewayApiStatusBatch {
    cursor: usize,
    outcome: GatewayApiStatusPlanOutcome,
}

/// Plan this reconcile's Gateway API status window (synchronous, no I/O).
///
/// Returns `None` for an empty write set, after recording that round so the
/// fair-window cursor still advances.
fn plan_gateway_api_status_batch(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
    status_context: GatewayApiStatusContext,
    translated: &StatusTranslationReuse,
    metrics: &ControllerMetrics,
) -> Option<PlannedGatewayApiStatusBatch> {
    let cursor = metrics
        .gateway_api_status_plan_cursor
        .load(std::sync::atomic::Ordering::Relaxed) as usize;
    let outcome = plan_gateway_api_status_updates_budgeted(
        objects,
        options,
        &translated.translation.route_conflicts,
        status_context,
        translated,
        StatusPlanBudget::new(GATEWAY_API_STATUS_UPDATES_PER_RECONCILE_CAP, cursor),
    );
    // Advance the cursor when planning succeeds with an empty write set (fairness
    // must progress) or after a successful patch batch. Patch errors and batch
    // timeouts leave the prior cursor so the same bounded window retries on the
    // next serialized reconcile (#2397), but only up to
    // STATUS_WINDOW_MAX_FAILED_BATCHES consecutive failures: a persistently
    // failing object must not starve healthy candidates outside the window
    // (#6370).
    if outcome.updates.is_empty() {
        record_gateway_api_status_batch(
            metrics,
            cursor,
            outcome.next_cursor,
            StatusWindowBatch::Succeeded,
        );
        return None;
    }
    if outcome.eligible_candidates > GATEWAY_API_STATUS_UPDATES_PER_RECONCILE_CAP {
        warn!(
            eligible = outcome.eligible_candidates,
            planned = outcome.planned_candidates,
            updates = outcome.updates.len(),
            cap = GATEWAY_API_STATUS_UPDATES_PER_RECONCILE_CAP,
            cursor,
            next_cursor = outcome.next_cursor,
            "Budgeted Gateway API status planning for this reconcile round"
        );
    }
    Some(PlannedGatewayApiStatusBatch { cursor, outcome })
}

/// Patch one planned Gateway API status batch and record the round on the
/// status-plan cursor.
async fn patch_gateway_api_statuses(
    writer: GatewayApiStatusWriter,
    batch: PlannedGatewayApiStatusBatch,
    metrics: &ControllerMetrics,
) {
    let PlannedGatewayApiStatusBatch { cursor, outcome } = batch;
    let updates = outcome.updates;
    let updates_len = updates.len();
    match await_status_patch_batch(writer.patch_updates(updates), STATUS_PATCH_BATCH_TIMEOUT).await
    {
        Ok(Ok(())) => {
            record_gateway_api_status_batch(
                metrics,
                cursor,
                outcome.next_cursor,
                StatusWindowBatch::Succeeded,
            );
        }
        Ok(Err(error)) => {
            let decision = record_gateway_api_status_batch(
                metrics,
                cursor,
                outcome.next_cursor,
                StatusWindowBatch::Failed,
            );
            if decision.advanced_past_failures {
                warn!(
                    error = %error,
                    updates = updates_len,
                    cursor,
                    next_cursor = decision.cursor,
                    max_failed_batches = STATUS_WINDOW_MAX_FAILED_BATCHES,
                    "Failed to patch Gateway API status; window kept failing, advancing status-plan cursor so other candidates progress (failed objects retry when the rotation wraps)"
                );
            } else {
                warn!(
                    error = %error,
                    updates = updates_len,
                    cursor,
                    failed_batches = decision.failed_batches,
                    max_failed_batches = STATUS_WINDOW_MAX_FAILED_BATCHES,
                    "Failed to patch Gateway API status; leaving status-plan cursor unchanged to retry this window"
                );
            }
        }
        Err(_) => {
            metrics
                .status_batch_timeouts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let decision = record_gateway_api_status_batch(
                metrics,
                cursor,
                outcome.next_cursor,
                StatusWindowBatch::Failed,
            );
            if decision.advanced_past_failures {
                warn!(
                    updates = updates_len,
                    timeout_secs = STATUS_PATCH_BATCH_TIMEOUT.as_secs(),
                    cursor,
                    next_cursor = decision.cursor,
                    max_failed_batches = STATUS_WINDOW_MAX_FAILED_BATCHES,
                    "Gateway API status patch batch exceeded its defensive backstop; window kept failing, advancing status-plan cursor so other candidates progress (failed objects retry when the rotation wraps)"
                );
            } else {
                warn!(
                    updates = updates_len,
                    timeout_secs = STATUS_PATCH_BATCH_TIMEOUT.as_secs(),
                    cursor,
                    failed_batches = decision.failed_batches,
                    max_failed_batches = STATUS_WINDOW_MAX_FAILED_BATCHES,
                    "Gateway API status patch batch exceeded its defensive backstop; leaving status-plan cursor unchanged so this window retries on a later reconcile"
                );
            }
        }
    }
}

/// Persist the Gateway API status-plan cursor and failure streak after one
/// planning/patch round (#2397, #6370).
///
/// The only writer of both atomics; called from the serialized reconcile loop.
fn record_gateway_api_status_batch(
    metrics: &ControllerMetrics,
    cursor: usize,
    next_cursor: usize,
    batch: StatusWindowBatch,
) -> StatusWindowCursorDecision {
    let decision = status_window_cursor_after_batch(
        cursor,
        next_cursor,
        metrics
            .gateway_api_status_window_failed_batches
            .load(std::sync::atomic::Ordering::Relaxed),
        batch,
    );
    metrics.gateway_api_status_window_failed_batches.store(
        decision.failed_batches,
        std::sync::atomic::Ordering::Relaxed,
    );
    metrics
        .gateway_api_status_plan_cursor
        .store(decision.cursor as u64, std::sync::atomic::Ordering::Relaxed);
    decision
}

fn gateway_api_status_context(
    objects: &[K8sObject],
    ctx: &ReconcileContext,
) -> GatewayApiStatusContext {
    let data_plane_ready = match (
        ctx.gateway_api_data_plane_service_namespace.as_deref(),
        ctx.gateway_api_data_plane_service_name.as_deref(),
    ) {
        (Some(namespace), Some(name)) => {
            gateway_api_data_plane_service_ready(objects, namespace, name)
        }
        _ => true,
    };
    GatewayApiStatusContext {
        data_plane_ready,
        status_address: ctx.gateway_api_status_address.clone(),
    }
}

/// T2-B: plan `status.conditions[]` patches for the Istio CRDs supported
/// by [`crate::k8s_controller::istio_status::plan_istio_status_updates`]
/// (synchronous, no I/O). Shares the same immutable object generation as the
/// Gateway API planner when both are enabled.
fn plan_istio_statuses(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
    translated: &StatusTranslationReuse,
) -> Vec<IstioStatusUpdate> {
    plan_istio_status_updates_budgeted(objects, options, translated, StatusPlanBudget::unlimited(0))
        .updates
}

/// T2-B: apply a planned, non-empty Istio status batch. Not called when the
/// writer wasn't built (Istio CRD watching is off, or kube client
/// unavailable) or when the plan is empty. Failures are logged and never
/// abort reconcile.
async fn patch_istio_statuses(
    writer: IstioStatusWriter,
    updates: Vec<IstioStatusUpdate>,
    metrics: &ControllerMetrics,
) {
    let updates_len = updates.len();
    match await_status_patch_batch(writer.patch_updates(updates), STATUS_PATCH_BATCH_TIMEOUT).await
    {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            warn!(
                error = %error,
                updates = updates_len,
                "Failed to patch Istio status (CRD may not have a status subresource)"
            );
        }
        Err(_) => {
            metrics
                .status_batch_timeouts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            warn!(
                updates = updates_len,
                timeout_secs = STATUS_PATCH_BATCH_TIMEOUT.as_secs(),
                "Istio status patch batch exceeded its defensive backstop; unfinished updates will retry on a later reconcile"
            );
        }
    }
}

async fn await_status_patch_batch<F, E>(
    future: F,
    timeout: Duration,
) -> Result<Result<(), E>, tokio::time::error::Elapsed>
where
    F: Future<Output = Result<(), E>>,
{
    tokio::time::timeout(timeout, future).await
}

/// Commit one Kubernetes translation into `config_arc`.
///
/// The merge is recomputed on every CAS retry, so the mesh overlay is always
/// withdrawn from — and layered onto — the snapshot that actually loses the
/// race, and the winning store publishes ONE complete snapshot. A consumer
/// holding an older `Arc` keeps a consistent pre-withdrawal view for the life
/// of its request; the next load sees the complete post-withdrawal view.
pub fn swap_merged_k8s_translation(
    config_arc: &ArcSwap<GatewayConfig>,
    k8s_config: &GatewayConfig,
    managed_namespaces: &BTreeSet<String>,
    mesh_revision: Option<&MeshConfigRevision>,
) -> Option<Arc<GatewayConfig>> {
    swap_merged_k8s_translation_with_precomposed(
        config_arc,
        k8s_config,
        managed_namespaces,
        mesh_revision,
        None,
    )
}

fn swap_merged_k8s_translation_with_precomposed(
    config_arc: &ArcSwap<GatewayConfig>,
    k8s_config: &GatewayConfig,
    managed_namespaces: &BTreeSet<String>,
    mesh_revision: Option<&MeshConfigRevision>,
    mut precomposed: Option<(Arc<GatewayConfig>, GatewayConfig)>,
) -> Option<Arc<GatewayConfig>> {
    let mut old_config = config_arc.load();

    loop {
        let base = old_config.as_ref();
        let mut merged = match precomposed.take() {
            Some((base_arc, merged)) if Arc::ptr_eq(&*old_config, &base_arc) => merged,
            _ => merge_k8s_translation(base, k8s_config, managed_namespaces),
        };
        apply_k8s_mesh_revision(&mut merged, mesh_revision);
        let new_config = Arc::new(merged);
        // `GatewayConfig.mesh_revision` is `#[serde(skip)]`, so the content
        // comparison below does not see it. That is deliberate and matches the
        // slice-level contract (`MeshSlice::content_eq` ignores `revision`): a
        // revision-only change is not a config change and must not fan a frame
        // out to every subscriber. The advanced sequence is still recorded on
        // the overlay slot, so the next content change carries it.
        if !gateway_config_content_changed(&new_config, old_config.as_ref()) {
            return None;
        }

        let previous = config_arc.compare_and_swap(&*old_config, new_config.clone());
        if Arc::ptr_eq(&*old_config, &*previous) {
            log_mesh_overlay_transition(old_config.as_ref(), &new_config, k8s_config);
            return Some(new_config);
        }

        old_config = previous;
    }
}

fn gateway_config_content_changed(new_config: &GatewayConfig, old_config: &GatewayConfig) -> bool {
    stable_config_value(new_config) != stable_config_value(old_config)
}

/// Report a Kubernetes mesh-overlay transition on the winning publication so
/// operators can correlate "the last mesh resource was deleted" with the exact
/// snapshot that withdrew it (issue #2452).
///
/// The message carries no resource identifiers, selectors, or policy contents,
/// so a mesh withdrawal cannot become a configuration-disclosure surface in
/// logs.
fn log_mesh_overlay_transition(
    old_config: &GatewayConfig,
    new_config: &GatewayConfig,
    k8s_config: &GatewayConfig,
) {
    if !k8s_config.k8s_mesh_overlay.is_authoritative() || k8s_config.mesh.is_some() {
        return;
    }
    if old_config.mesh.is_some() && new_config.mesh.is_none() {
        info!(
            "Kubernetes mesh overlay withdrawn: the managed Kubernetes snapshot supplies no \
             mesh resources and no other source owns any"
        );
    } else if old_config.mesh.is_some() {
        info!("Kubernetes mesh overlay withdrawn; other sources' mesh state retained");
    }
}

const K8S_MANAGED_PROXY_ID_PREFIXES: &[&str] = &["gwapi-route-", "gwapi-l4-", "istio-vs-"];
/// Every generated-upstream id prefix the translator can emit. A prefix missing
/// here is never withdrawn from the active snapshot, so each compose appends
/// another copy of the same upstream — unbounded growth plus a spurious
/// "config changed" republication on every reconcile.
///
/// The two L4 prefixes are NOT covered by their HTTP counterparts and must both
/// be listed: `gwapi-l4-upstream-` is the weighted backend set generated for a
/// multi-leg UDPRoute/TCPRoute/TLSRoute rule, and `istio-vs-l4-upstream-` is the
/// one generated for VirtualService `tcp[]`/`tls[]` weighted splits. Without
/// them a deleted or shrunk route leaves a stale upstream in live config.
const K8S_MANAGED_UPSTREAM_ID_PREFIXES: &[&str] = &[
    "gwapi-route-upstream-",
    "gwapi-l4-upstream-",
    "istio-vs-upstream-",
    crate::proxy::stream_match::ISTIO_VS_L4_UPSTREAM_ID_PREFIX,
];
const K8S_MANAGED_PLUGIN_CONFIG_ID_PREFIXES: &[&str] = &[
    "istio-vs-cors-",
    "istio-vs-mirror-",
    "istio-vs-mrd-",
    "istio-vs-rt-",
    "istio-vs-req-xform-",
    "istio-vs-resp-xform-",
];

fn managed_k8s_namespaces(
    namespace: &str,
    watch_namespaces: &[String],
    k8s_known_namespaces: &[String],
) -> BTreeSet<String> {
    if watch_namespaces.is_empty() {
        return BTreeSet::new();
    }

    let mut namespaces: BTreeSet<String> = watch_namespaces.iter().cloned().collect();
    namespaces.extend(k8s_known_namespaces.iter().cloned());
    if namespaces.is_empty() {
        namespaces.insert(namespace.to_string());
    }
    namespaces
}

fn namespace_is_managed(namespace: &str, managed_namespaces: &BTreeSet<String>) -> bool {
    managed_namespaces.is_empty() || managed_namespaces.contains(namespace)
}

/// Compose the active snapshot with one Kubernetes translation.
///
/// While slices wait for the next config revision, the translation also carries
/// what they keep carrying until then, and so does the result.
///
/// Mesh state follows `k8s_config.k8s_mesh_overlay` (issue #2452):
///
/// * [`K8sMeshOverlay::NoAuthority`] — Kubernetes is not a mesh source. Mesh
///   state owned by another source is left exactly as found, and a mesh block
///   the caller did supply still replaces the active one (the pre-#2452
///   contract for hand-composed overlays).
/// * [`K8sMeshOverlay::Authoritative`] — Kubernetes owns an overlay layered on
///   a retained non-Kubernetes base. The composed mesh is rebuilt from that
///   base plus this translation's objects, so an authoritatively EMPTY
///   translation withdraws every Kubernetes-owned mesh object and leaves the
///   base exactly as another source authored it — same namespace, same kind,
///   or same name included.
///
/// The result is a whole new `GatewayConfig`; the caller publishes it through
/// a single `ArcSwap` compare-and-swap, so an in-flight consumer observes
/// either the complete old snapshot or the complete new one — never a
/// half-withdrawn mesh.
pub fn merge_k8s_translation(
    active: &GatewayConfig,
    k8s_config: &GatewayConfig,
    managed_namespaces: &BTreeSet<String>,
) -> GatewayConfig {
    record_active_merge();
    let mut merged = active.clone();

    merged.proxies.retain(|proxy| {
        !(namespace_is_managed(&proxy.namespace, managed_namespaces)
            && has_any_prefix(&proxy.id, K8S_MANAGED_PROXY_ID_PREFIXES))
    });
    merged.upstreams.retain(|upstream| {
        !(namespace_is_managed(&upstream.namespace, managed_namespaces)
            && has_any_prefix(&upstream.id, K8S_MANAGED_UPSTREAM_ID_PREFIXES))
    });
    merged.plugin_configs.retain(|plugin| {
        !(namespace_is_managed(&plugin.namespace, managed_namespaces)
            && has_any_prefix(&plugin.id, K8S_MANAGED_PLUGIN_CONFIG_ID_PREFIXES))
    });

    merged.proxies.extend(k8s_config.proxies.clone());
    merged.upstreams.extend(k8s_config.upstreams.clone());
    merged
        .plugin_configs
        .extend(k8s_config.plugin_configs.clone());
    merge_k8s_frontend_tls(&mut merged, k8s_config);
    merge_http_tls_listen_ports(&mut merged, k8s_config, managed_namespaces);

    let mut namespaces: BTreeSet<String> = merged.known_namespaces.iter().cloned().collect();
    namespaces.extend(k8s_config.known_namespaces.iter().cloned());
    merged.known_namespaces = namespaces.into_iter().collect();

    merge_k8s_mesh_overlay(&mut merged, k8s_config);
    merged.k8s_mesh_slice_source = k8s_config
        .k8s_mesh_slice_source
        .as_deref()
        .map(|published| compose_k8s_mesh_slice_source(&merged, published));

    merged.normalize_fields();
    merged
}

/// Compose what mesh slices keep carrying
/// ([`GatewayConfig::k8s_mesh_slice_source`]) with the snapshot it belongs to:
/// its Kubernetes mesh objects are layered onto the same non-Kubernetes base as
/// those of `merged`.
fn compose_k8s_mesh_slice_source(
    merged: &GatewayConfig,
    published: &GatewayConfig,
) -> Arc<GatewayConfig> {
    let mut source = GatewayConfig {
        mesh: merged.mesh.clone(),
        k8s_mesh_overlay: merged.k8s_mesh_overlay.clone(),
        proxies: published.proxies.clone(),
        upstreams: published.upstreams.clone(),
        plugin_configs: published.plugin_configs.clone(),
        ..GatewayConfig::default()
    };
    merge_k8s_mesh_overlay(&mut source, published);
    source.normalize_fields();
    Arc::new(source)
}

/// Recompose `merged.mesh` from its non-Kubernetes base layer plus the
/// Kubernetes overlay this translation carries (issue #2452).
///
/// Ownership is by OBJECT IDENTITY, never by namespace. A namespace routinely
/// holds objects from several sources at once — a `Service`-derived
/// `MeshService` next to a natively authored one, an Istio `AuthorizationPolicy`
/// next to a file-authored `MeshPolicy` — so withdrawing a namespace would
/// erase mesh state Kubernetes never published. Instead:
///
/// 1. The base layer is recovered. When the active snapshot already carries a
///    Kubernetes overlay, its retained `base_mesh` IS the base; otherwise the
///    active `mesh` is entirely non-Kubernetes and becomes the base.
/// 2. The translation's objects are layered onto a copy of that base
///    ([`MeshConfig::overlay_objects_from`]), shadowing a base object only on
///    an exact same-collection `(namespace, key)` collision.
/// 3. The base is retained on the result, so the NEXT publish recomposes from
///    it. An authoritatively empty translation therefore yields the base
///    verbatim — every Kubernetes object gone, every other source's object
///    intact, and any base object the overlay had shadowed restored.
///
/// Because step 2 rebuilds from the base rather than editing the composed
/// view, a Kubernetes object is withdrawn purely by being absent from the new
/// translation. Nothing depends on the watch scope, so shrinking
/// `FERRUM_K8S_WATCH_NAMESPACES` cannot strand an object — including a
/// waypoint binding or policy whose own namespace differs from the namespace
/// of the services it governs.
///
/// Mesh-global blocks (`trust_bundles`, `multi_cluster`, `extension_configs`)
/// ride the base untouched: the Kubernetes translator does not produce them,
/// so it does not own them. The one exception is `outbound_traffic_policy`,
/// which the translator reads from the root-namespace `istio` ConfigMap
/// (`meshConfig.outboundTrafficPolicy.mode`, issue #7808): while the
/// translation declares a mode it overrides the base value, and once the
/// ConfigMap stops declaring one the recomposition from the retained base
/// restores the base value. `istio_root_namespace` is adopted from the
/// translation only when the translation actually carries a mesh block. The
/// root-namespace ext-authz providers the translator binds to admitted CUSTOM
/// policies ARE layered, keyed by provider name (see
/// [`MeshConfig::overlay_objects_from`]).
fn merge_k8s_mesh_overlay(merged: &mut GatewayConfig, k8s_config: &GatewayConfig) {
    if !k8s_config.k8s_mesh_overlay.is_authoritative() {
        // No Kubernetes mesh authority: this source may not withdraw anything.
        // A mesh block it did supply still replaces the active one (the
        // pre-#2452 contract for hand-composed overlays), and that replacement
        // is wholly non-Kubernetes-owned.
        if k8s_config.mesh.is_some() {
            merged.mesh = k8s_config.mesh.clone();
            merged.k8s_mesh_overlay = K8sMeshOverlay::NoAuthority;
        }
        return;
    }

    let base_mesh: Option<Box<MeshConfig>> = match &merged.k8s_mesh_overlay {
        K8sMeshOverlay::Authoritative { base_mesh } => base_mesh.clone(),
        K8sMeshOverlay::NoAuthority => merged.mesh.clone(),
    };

    let mut composed = base_mesh.as_deref().cloned().unwrap_or_default();
    if let Some(k8s_mesh) = k8s_config.mesh.as_deref() {
        composed.istio_root_namespace = k8s_mesh.istio_root_namespace.clone();
        composed.overlay_objects_from(k8s_mesh);
        if let Some(policy) = k8s_mesh.outbound_traffic_policy {
            composed.outbound_traffic_policy = Some(policy);
        }
    }

    merged.mesh = if composed.is_empty_overlay() {
        None
    } else {
        Some(Box::new(composed))
    };
    merged.k8s_mesh_overlay = K8sMeshOverlay::Authoritative { base_mesh };
}

/// Recompose the `(namespace, listen_port)` TLS classification for Gateway API
/// listener ports.
///
/// This field is derived state that must travel with the proxies it describes.
/// Composition rebuilds `merged.proxies` from the retained base plus this
/// translation, so the classification is rebuilt the same way: drop every entry
/// no surviving HTTP-family proxy still claims (that is how a deleted Gateway
/// listener is withdrawn), then adopt this translation's entries.
///
/// Dropping this step is not cosmetic — an HTTPS listener's routes would be
/// published classified as plaintext and every TLS request to them would 404.
fn merge_http_tls_listen_ports(
    merged: &mut GatewayConfig,
    k8s_config: &GatewayConfig,
    managed_namespaces: &BTreeSet<String>,
) {
    let claimed: BTreeSet<(String, u16)> = merged
        .proxies
        .iter()
        .filter_map(|proxy| {
            proxy
                .listen_port
                .map(|port| (proxy.namespace.clone(), port))
        })
        .collect();
    merged.http_tls_listen_ports.retain(|entry| {
        // A current translation is authoritative for every managed
        // namespace. Do not infer ownership from a surviving proxy at the
        // same `(namespace, port)`: that proxy may be file/native-authored,
        // and retaining the old Kubernetes bit would silently reclassify
        // it as TLS after the Gateway listener was deleted.
        !namespace_is_managed(&entry.0, managed_namespaces) && claimed.contains(entry)
    });
    merged
        .http_tls_listen_ports
        .extend(k8s_config.http_tls_listen_ports.iter().cloned());
    merged.stream_tls_alpn_disabled_ports.retain(|entry| {
        !namespace_is_managed(&entry.0, managed_namespaces) && claimed.contains(entry)
    });
    merged
        .stream_tls_alpn_disabled_ports
        .extend(k8s_config.stream_tls_alpn_disabled_ports.iter().cloned());
}

fn merge_k8s_frontend_tls(merged: &mut GatewayConfig, k8s_config: &GatewayConfig) {
    let k8s_supplies_tls = !k8s_config.frontend_tls_certificate_sources.is_empty()
        || k8s_config.frontend_tls_cert_path.is_some()
        || k8s_config.frontend_tls_key_path.is_some();
    if k8s_supplies_tls {
        merged.frontend_tls_cert_path = k8s_config.frontend_tls_cert_path.clone();
        merged.frontend_tls_key_path = k8s_config.frontend_tls_key_path.clone();
        merged.frontend_tls_source_namespace = k8s_config.frontend_tls_source_namespace.clone();
        merged.frontend_tls_certificate_sources =
            k8s_config.frontend_tls_certificate_sources.clone();
        return;
    }

    if merged.frontend_tls_source_namespace.is_some()
        || !merged.frontend_tls_certificate_sources.is_empty()
    {
        merged.frontend_tls_cert_path = None;
        merged.frontend_tls_key_path = None;
        merged.frontend_tls_source_namespace = None;
        merged.frontend_tls_certificate_sources.clear();
    }
}

fn has_any_prefix(id: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| id.starts_with(prefix))
}

fn stable_config_value(config: &GatewayConfig) -> Value {
    let mut value = serde_json::json!({
        "version": &config.version,
        "proxies": &config.proxies,
        "consumers": &config.consumers,
        "plugin_configs": &config.plugin_configs,
        "upstreams": &config.upstreams,
        "known_namespaces": &config.known_namespaces,
        "frontend_tls_cert_path": &config.frontend_tls_cert_path,
        "frontend_tls_key_path": &config.frontend_tls_key_path,
        "frontend_tls_source_namespace": &config.frontend_tls_source_namespace,
        "frontend_tls_certificate_sources": &config.frontend_tls_certificate_sources,
        // Derived Gateway-listener TLS classification. Included because a
        // listener flipping HTTP<->HTTPS leaves every other field identical,
        // and a dedupe that ignored it would keep serving the old class.
        "http_tls_listen_ports": &config.http_tls_listen_ports,
        "stream_tls_alpn_disabled_ports": &config.stream_tls_alpn_disabled_ports,
        "mesh": &config.mesh,
        // Releasing withheld content changes nothing but this.
        "mesh_slice_source": config.k8s_mesh_slice_source.as_deref().map(|source| {
            serde_json::json!({
                "mesh": &source.mesh,
                "proxies": &source.proxies,
                "upstreams": &source.upstreams,
                "plugin_configs": &source.plugin_configs,
            })
        }),
    });
    strip_record_timestamps(&mut value);
    strip_record_timestamps(&mut value["mesh_slice_source"]);
    sort_top_level_collection(&mut value, "proxies", "id");
    sort_top_level_collection(&mut value, "consumers", "id");
    sort_top_level_collection(&mut value, "plugin_configs", "id");
    sort_top_level_collection(&mut value, "upstreams", "id");
    sort_string_array(&mut value, "known_namespaces");
    sort_mesh_collection(&mut value, "workloads", "spiffe_id");
    sort_mesh_collection(&mut value, "services", "name");
    sort_mesh_service_workloads(&mut value);
    value
}

/// Drop the `created_at` / `updated_at` metadata of each record: the translator
/// stamps both anew on every pass, so they say nothing about content.
///
/// Only the record's own two fields go. The same names deeper in a record (a
/// field of a plugin's `config`, say) are content an operator wrote.
fn strip_record_timestamps(value: &mut Value) {
    for collection in ["proxies", "consumers", "plugin_configs", "upstreams"] {
        let Some(records) = value.get_mut(collection).and_then(Value::as_array_mut) else {
            continue;
        };
        for record in records.iter_mut().filter_map(Value::as_object_mut) {
            record.remove("created_at");
            record.remove("updated_at");
        }
    }
}

fn sort_top_level_collection(value: &mut Value, field: &str, key: &str) {
    let Some(items) = value.get_mut(field).and_then(Value::as_array_mut) else {
        return;
    };

    items.sort_by(|left, right| {
        let left_key = left.get(key).and_then(Value::as_str).unwrap_or_default();
        let right_key = right.get(key).and_then(Value::as_str).unwrap_or_default();
        left_key.cmp(right_key)
    });
}

fn sort_string_array(value: &mut Value, field: &str) {
    let Some(items) = value.get_mut(field).and_then(Value::as_array_mut) else {
        return;
    };

    items.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
}

fn sort_mesh_collection(value: &mut Value, field: &str, key: &str) {
    let Some(items) = value
        .get_mut("mesh")
        .and_then(Value::as_object_mut)
        .and_then(|mesh| mesh.get_mut(field))
        .and_then(Value::as_array_mut)
    else {
        return;
    };

    items.sort_by_cached_key(|item| {
        (
            item.get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            canonical_json_sort_key(item),
        )
    });
}

fn sort_mesh_service_workloads(value: &mut Value) {
    let Some(services) = value
        .get_mut("mesh")
        .and_then(Value::as_object_mut)
        .and_then(|mesh| mesh.get_mut("services"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };

    for service in services {
        let Some(workloads) = service.get_mut("workloads").and_then(Value::as_array_mut) else {
            continue;
        };
        workloads.sort_by_cached_key(|item| {
            (
                item.get("spiffe_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                canonical_json_sort_key(item),
            )
        });
    }
}

fn canonical_json_sort_key(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            let mut key = String::from("{");
            for (index, (name, child)) in entries.into_iter().enumerate() {
                if index > 0 {
                    key.push(',');
                }
                key.push_str(&serde_json::to_string(name).unwrap_or_default());
                key.push(':');
                key.push_str(&canonical_json_sort_key(child));
            }
            key.push('}');
            key
        }
        Value::Array(items) => {
            let mut key = String::from("[");
            for (index, child) in items.iter().enumerate() {
                if index > 0 {
                    key.push(',');
                }
                key.push_str(&canonical_json_sort_key(child));
            }
            key.push(']');
            key
        }
        _ => value.to_string(),
    }
}

/// Translate one object generation on the blocking pool.
///
/// Translation walks the whole snapshot without an await, a bounded number of
/// times. On a runtime worker that would hold up every other task scheduled
/// there: health probes, configuration streams, and the watches themselves.
///
/// * Order: the serialized reconcile loop awaits this result before it reads
///   its next snapshot, so one translation runs at a time and generations are
///   published in the order they were read. The inventories shared through
///   `options` rely on that too.
/// * Cancellation: the job only computes. If the reconcile task is aborted at
///   this await, the job still runs to its pass limit, but its result is
///   dropped and nothing reaches the overlay, the live snapshot or a
///   subscriber.
///
/// Hands `objects` back so the status writers can move the same generation.
/// `None` when no translation was produced; the last published configuration
/// then stays in place until a later reconcile.
async fn translate_off_runtime(
    objects: Vec<K8sObject>,
    options: K8sTranslationOptions,
    metrics: Arc<ControllerMetrics>,
) -> Option<(Vec<K8sObject>, StatusTranslationReuse)> {
    let job_metrics = Arc::clone(&metrics);
    let joined = tokio::task::spawn_blocking(move || {
        translate_with_skip_retries(&objects, options, &job_metrics).map(|(translation, errors)| {
            (
                objects,
                StatusTranslationReuse::from_owned(translation, errors),
            )
        })
    })
    .await;
    joined.unwrap_or_else(|error| {
        record_abandoned_translation(&metrics);
        error!(%error, "K8s translation did not finish; keeping the last published configuration");
        None
    })
}

/// Count a reconcile whose snapshot produced no translation to publish.
fn record_abandoned_translation(metrics: &ControllerMetrics) {
    metrics
        .errors
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    metrics
        .translations_abandoned
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

fn translate_with_skip_retries(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
    metrics: &ControllerMetrics,
) -> Option<(
    K8sTranslation,
    std::collections::HashMap<crate::config_sources::k8s::K8sResourceKey, K8sTranslateError>,
)> {
    let outcome = translate_k8s_objects_collecting_skips(objects, options);
    if let Some((ref translation, ref errors)) = outcome {
        // Retained diagnostics also feed structured status. Sanitize only at
        // this logging boundary, without changing the translation or status.
        for warning in &translation.warnings {
            warn!(
                warning = %crate::startup::sanitize_startup_cause(warning, &[]),
                "K8s translation warning"
            );
        }
        let skipped = errors.len() as u64;
        if skipped > 0 {
            metrics
                .errors
                .fetch_add(skipped, std::sync::atomic::Ordering::Relaxed);
            for error in errors.values() {
                log_skipped_resource(error);
            }
        }
    } else {
        record_abandoned_translation(metrics);
        error!(
            "K8s translation did not settle within its pass limit; keeping the last published configuration"
        );
    }
    outcome
}

fn log_skipped_resource(error: &K8sTranslateError) {
    match error {
        K8sTranslateError::Unsupported(resource) => {
            warn!(
                kind = %crate::startup::sanitize_startup_scalar(&resource.kind),
                namespace = %crate::startup::sanitize_startup_scalar(&resource.namespace),
                name = %crate::startup::sanitize_startup_scalar(&resource.name),
                reason = %crate::startup::sanitize_startup_cause(&resource.reason, &[]),
                "Unsupported K8s resource skipped"
            );
        }
        K8sTranslateError::InvalidResource {
            kind,
            namespace,
            name,
            message,
        } => {
            warn!(
                kind = %crate::startup::sanitize_startup_scalar(kind),
                namespace = %crate::startup::sanitize_startup_scalar(namespace),
                name = %crate::startup::sanitize_startup_scalar(name),
                message = %crate::startup::sanitize_startup_cause(message, &[]),
                "Invalid K8s resource, skipping"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::types::{
        FrontendTlsCertificateSource, PluginConfig, PluginScope, Proxy, Upstream,
    };
    use crate::config_sources::k8s::{K8sMetadata, K8sObject};
    use crate::identity::spiffe::SpiffeId;
    use crate::k8s_controller::istio_status::plan_istio_status_updates;
    use crate::k8s_controller::resource_store::CrdResourceStore;
    use crate::k8s_controller::status::plan_gateway_api_status_updates_with_context;
    use crate::modes::mesh::config::{
        MeshConfig, MeshPolicy, MeshService, PolicyScope, Workload, WorkloadRef, WorkloadSelector,
    };
    use crate::time_compat::UtcTimestamp;
    use kube::api::ApiResource;
    use kube::runtime::reflector;
    use serde_json::json;
    use std::collections::{HashMap, HashSet};

    fn plugin_config(id: &str, config: Value) -> PluginConfig {
        PluginConfig {
            labels: Default::default(),
            id: id.to_string(),
            plugin_name: "rate_limiting".to_string(),
            namespace: "ferrum".to_string(),
            config,
            scope: PluginScope::Global,
            proxy_id: None,
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        }
    }

    fn proxy(id: &str, backend_host: &str) -> Proxy {
        serde_json::from_value(json!({
            "id": id,
            "namespace": "ferrum",
            "hosts": ["example.com"],
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": backend_host,
            "backend_port": 80
        }))
        .expect("test proxy should deserialize")
    }

    fn upstream(id: &str, host: &str) -> Upstream {
        serde_json::from_value(json!({
            "id": id,
            "namespace": "ferrum",
            "name": id,
            "targets": [{
                "host": host,
                "port": 80,
                "weight": 1
            }]
        }))
        .expect("test upstream should deserialize")
    }

    fn root_policy_only_config() -> GatewayConfig {
        GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                istio_root_namespace: "istio-system".to_string(),
                mesh_policies: vec![MeshPolicy {
                    name: "root-authz".to_string(),
                    namespace: "istio-system".to_string(),
                    scope: PolicyScope::MeshWide,
                    rules: Vec::new(),
                }],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        }
    }

    #[test]
    fn shared_status_snapshot_skipped_when_no_writers() {
        let objects = vec![status_snapshot_object("ConfigMap", "cm")];
        assert!(shared_status_objects_snapshot(objects, false, false).is_none());
    }

    #[test]
    fn shared_status_snapshot_built_once_for_single_writer() {
        let objects = vec![status_snapshot_object("HTTPRoute", "api")];
        let expected = objects.clone();
        let gateway_only = shared_status_objects_snapshot(objects.clone(), true, false)
            .expect("gateway writer requires a snapshot");
        let istio_only = shared_status_objects_snapshot(objects, false, true)
            .expect("istio writer requires a snapshot");
        assert_eq!(gateway_only.as_ref(), expected.as_slice());
        assert_eq!(istio_only.as_ref(), expected.as_slice());
        assert_eq!(Arc::strong_count(&gateway_only), 1);
        assert_eq!(Arc::strong_count(&istio_only), 1);
    }

    #[test]
    fn shared_status_snapshot_moves_owned_vec_without_element_deep_copy() {
        let mut large_spec = serde_json::Map::new();
        large_spec.insert("payload".to_string(), Value::String("x".repeat(64 * 1024)));
        let objects = vec![K8sObject {
            api_version: "gateway.networking.k8s.io/v1".to_string(),
            kind: "HTTPRoute".to_string(),
            metadata: K8sMetadata {
                name: "large".to_string(),
                uid: "uid-large".to_string(),
                namespace: "default".to_string(),
                generation: Some(1),
                labels: HashMap::new(),
                annotations: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
            },
            spec: Value::Object(large_spec),
            status: json!({"observedGeneration": 1}),
        }];
        // Heap pointers inside the moved `K8sObject` must be preserved. A
        // slice-based `Arc::from(&[T])` deep clone would allocate new String
        // buffers and change these addresses.
        let name_ptr = objects[0].metadata.name.as_ptr();
        let payload_ptr = objects[0].spec["payload"]
            .as_str()
            .expect("payload")
            .as_ptr();

        let snapshot = shared_status_objects_snapshot(objects, true, true)
            .expect("both writers share one snapshot");
        assert_eq!(snapshot[0].metadata.name.as_ptr(), name_ptr);
        assert_eq!(
            snapshot[0].spec["payload"]
                .as_str()
                .expect("payload")
                .as_ptr(),
            payload_ptr
        );
        assert_eq!(Arc::strong_count(&snapshot), 1);

        // Simulate the reconciler handoff: each writer receives an Arc clone,
        // not a second deep copy of the large JSON payloads.
        let gateway_view = Arc::clone(&snapshot);
        let istio_view = Arc::clone(&snapshot);
        assert!(Arc::ptr_eq(&gateway_view, &istio_view));
        assert_eq!(Arc::strong_count(&snapshot), 3);
        assert_eq!(
            gateway_view[0].spec["payload"].as_str().map(str::len),
            Some(64 * 1024)
        );
        // Dropping one writer view must not invalidate the other.
        drop(gateway_view);
        assert_eq!(Arc::strong_count(&snapshot), 2);
        assert_eq!(istio_view.len(), 1);
    }

    #[test]
    fn shared_status_snapshot_is_one_arc_generation_for_both_writers() {
        let mut large_spec = serde_json::Map::new();
        large_spec.insert("payload".to_string(), Value::String("x".repeat(64 * 1024)));
        let objects = vec![K8sObject {
            api_version: "gateway.networking.k8s.io/v1".to_string(),
            kind: "HTTPRoute".to_string(),
            metadata: K8sMetadata {
                name: "large".to_string(),
                uid: "uid-large".to_string(),
                namespace: "default".to_string(),
                generation: Some(1),
                labels: HashMap::new(),
                annotations: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
            },
            spec: Value::Object(large_spec),
            status: json!({"observedGeneration": 1}),
        }];

        let snapshot = shared_status_objects_snapshot(objects, true, true)
            .expect("both writers share one snapshot");
        assert_eq!(Arc::strong_count(&snapshot), 1);

        let gateway_view = Arc::clone(&snapshot);
        let istio_view = Arc::clone(&snapshot);
        assert!(Arc::ptr_eq(&gateway_view, &istio_view));
        assert_eq!(Arc::strong_count(&snapshot), 3);
    }

    #[test]
    fn shared_status_snapshot_reload_replaces_generation_without_aliasing() {
        let first_objects = vec![
            status_snapshot_object("HTTPRoute", "keep"),
            status_snapshot_object("VirtualService", "gone"),
        ];
        let first =
            shared_status_objects_snapshot(first_objects, true, true).expect("initial generation");

        let reloaded_objects = vec![status_snapshot_object("HTTPRoute", "keep")];
        let reloaded = shared_status_objects_snapshot(reloaded_objects, true, true)
            .expect("reload generation");

        assert!(!Arc::ptr_eq(&first, &reloaded));
        assert_eq!(first.len(), 2);
        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded[0].metadata.name, "keep");
        assert!(
            !reloaded.iter().any(|object| object.metadata.name == "gone"),
            "deleted objects must not appear in the reload generation"
        );
        // Prior generation remains independently readable after reload.
        assert!(first.iter().any(|object| object.metadata.name == "gone"));
    }

    #[test]
    fn shared_status_snapshot_planning_parity_matches_slice_inputs() {
        let objects = vec![
            status_snapshot_object("HTTPRoute", "api"),
            status_snapshot_object("VirtualService", "vs"),
            status_snapshot_object("ConfigMap", "noise"),
        ];
        let snapshot = shared_status_objects_snapshot(objects.clone(), true, true)
            .expect("both writers present");
        let options = K8sTranslationOptions::new(
            "default".to_string(),
            TrustDomain::new("cluster.local").expect("test trust domain"),
        );

        let gateway_from_slice = plan_gateway_api_status_updates_with_context(
            &objects,
            options.clone(),
            &[],
            Default::default(),
        );
        let gateway_from_arc = plan_gateway_api_status_updates_with_context(
            &snapshot,
            options.clone(),
            &[],
            Default::default(),
        );
        assert_status_update_identity_parity(&gateway_from_slice, &gateway_from_arc);

        let istio_from_slice = plan_istio_status_updates(&objects, options.clone());
        let istio_from_arc = plan_istio_status_updates(&snapshot, options);
        assert_eq!(istio_from_slice.len(), istio_from_arc.len());
        for (left, right) in istio_from_slice.iter().zip(istio_from_arc.iter()) {
            assert_eq!(left.kind, right.kind);
            assert_eq!(left.namespace, right.namespace);
            assert_eq!(left.name, right.name);
            assert_eq!(left.ferrum_detail, right.ferrum_detail);
        }
    }

    #[test]
    fn status_writer_plans_stay_independent_on_shared_snapshot() {
        let objects = vec![
            status_snapshot_object("HTTPRoute", "api"),
            status_snapshot_object("VirtualService", "vs"),
        ];
        let snapshot =
            shared_status_objects_snapshot(objects, true, true).expect("both writers present");
        let options = K8sTranslationOptions::new(
            "default".to_string(),
            TrustDomain::new("cluster.local").expect("test trust domain"),
        );

        let gateway = plan_gateway_api_status_updates_with_context(
            &snapshot,
            options.clone(),
            &[],
            Default::default(),
        );
        let istio = plan_istio_status_updates(&snapshot, options);

        assert!(
            gateway.iter().all(|update| {
                matches!(
                    update.kind.as_str(),
                    "HTTPRoute"
                        | "Gateway"
                        | "GatewayClass"
                        | "GRPCRoute"
                        | "TCPRoute"
                        | "TLSRoute"
                )
            }),
            "gateway planner must not emit Istio kinds"
        );
        assert!(
            istio.iter().all(|update| update.kind != "HTTPRoute"),
            "istio planner must not emit Gateway API kinds"
        );
        // Independent planners: an empty Gateway plan must not suppress Istio
        // updates (and vice versa) when both kinds are present.
        assert!(
            !istio.is_empty(),
            "VirtualService on the shared snapshot must still plan Istio status"
        );
    }

    fn status_snapshot_object(kind: &str, name: &str) -> K8sObject {
        let (api_version, spec) = match kind {
            "HTTPRoute" => (
                "gateway.networking.k8s.io/v1",
                json!({
                    "parentRefs": [{"name": "edge"}],
                    "rules": [{"backendRefs": [{"name": "svc", "port": 80}]}]
                }),
            ),
            "VirtualService" => (
                "networking.istio.io/v1beta1",
                json!({
                    "hosts": ["example.com"],
                    "http": [{"route": [{"destination": {"host": "svc"}}]}]
                }),
            ),
            _ => ("v1", json!({})),
        };
        K8sObject {
            api_version: api_version.to_string(),
            kind: kind.to_string(),
            metadata: K8sMetadata {
                name: name.to_string(),
                uid: format!("uid-{name}"),
                namespace: "default".to_string(),
                generation: Some(1),
                labels: HashMap::new(),
                annotations: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
            },
            spec,
            status: Value::Object(serde_json::Map::new()),
        }
    }

    fn assert_status_update_identity_parity(
        left: &[crate::k8s_controller::status::GatewayApiStatusUpdate],
        right: &[crate::k8s_controller::status::GatewayApiStatusUpdate],
    ) {
        assert_eq!(left.len(), right.len());
        for (a, b) in left.iter().zip(right.iter()) {
            assert_eq!(a.api_version, b.api_version);
            assert_eq!(a.kind, b.kind);
            assert_eq!(a.namespace, b.namespace);
            assert_eq!(a.name, b.name);
            assert_eq!(a.patch_gateway_addresses, b.patch_gateway_addresses);
            assert_eq!(a.patch_gateway_listeners, b.patch_gateway_listeners);
        }
    }

    #[test]
    fn broadcast_namespaces_include_explicit_cp_scope_namespaces() {
        let mut scope = HashSet::new();
        scope.insert("tenant-a".to_string());
        scope.insert("tenant-b".to_string());
        let broadcasts = NamespaceBroadcasts::new(4);

        let namespaces = namespaces_for_broadcast(
            &root_policy_only_config(),
            "fallback",
            &CpScope::Set(scope),
            &broadcasts,
        );

        assert!(namespaces.iter().any(|namespace| namespace == "tenant-a"));
        assert!(namespaces.iter().any(|namespace| namespace == "tenant-b"));
        assert!(
            namespaces
                .iter()
                .any(|namespace| namespace == "istio-system")
        );
    }

    #[test]
    fn broadcast_namespaces_include_all_scope_subscribed_namespaces() {
        let broadcasts = NamespaceBroadcasts::new(4);
        let _ = broadcasts.sender_for("tenant-a");

        let namespaces = namespaces_for_broadcast(
            &root_policy_only_config(),
            "fallback",
            &CpScope::All,
            &broadcasts,
        );

        assert!(namespaces.iter().any(|namespace| namespace == "tenant-a"));
        assert!(
            namespaces
                .iter()
                .any(|namespace| namespace == "istio-system")
        );
    }

    fn mesh_workload(service_account: &str) -> Workload {
        let trust_domain = TrustDomain::new("cluster.local").expect("test trust domain");
        Workload {
            spiffe_id: SpiffeId::new(format!(
                "spiffe://cluster.local/ns/default/sa/{service_account}"
            ))
            .expect("test SPIFFE ID"),
            selector: WorkloadSelector::default(),
            service_name: "reviews".to_string(),
            service_namespace: None,
            addresses: vec!["10.1.0.10".to_string()],
            ports: Vec::new(),
            trust_domain,
            namespace: "default".to_string(),
            network: None,
            cluster: None,
            weight: None,
            locality: None,
            service_account: Some(service_account.to_string()),
            pod_uid: None,
            node_waypoint: None,
            remote_provenance: false,
            mesh_transport: None,
        }
    }

    fn mesh_workload_ref(service_account: &str) -> WorkloadRef {
        WorkloadRef {
            spiffe_id: SpiffeId::new(format!(
                "spiffe://cluster.local/ns/default/sa/{service_account}"
            ))
            .expect("test SPIFFE ID"),
        }
    }

    fn mesh_service_with_workloads(workloads: Vec<WorkloadRef>) -> MeshService {
        MeshService {
            cluster_ips: Vec::new(),
            name: "reviews".to_string(),
            namespace: "default".to_string(),
            ports: Vec::new(),
            workloads,
            protocol_overrides: HashMap::new(),
            uid: None,
            allow_path_parameters: false,
        }
    }

    #[test]
    fn content_change_detects_same_count_plugin_edit() {
        let mut old_config = GatewayConfig::default();
        old_config.plugin_configs.push(plugin_config(
            "rate",
            json!({"limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]}),
        ));
        let mut new_config = old_config.clone();
        new_config.plugin_configs[0].config =
            json!({"limits": [{"scope": "default", "window_seconds": 60, "max_requests": 200}]});

        assert!(gateway_config_content_changed(&new_config, &old_config));
    }

    #[test]
    fn content_change_ignores_volatile_timestamps() {
        let mut old_config = GatewayConfig::default();
        old_config.plugin_configs.push(plugin_config(
            "rate",
            json!({"limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]}),
        ));
        let mut new_config = old_config.clone();
        new_config.loaded_at = old_config
            .loaded_at
            .checked_add(::time::SignedDuration::seconds(5))
            .unwrap();
        new_config.plugin_configs[0].updated_at = old_config.plugin_configs[0]
            .updated_at
            .checked_add(::time::SignedDuration::seconds(5))
            .unwrap();

        assert!(!gateway_config_content_changed(&new_config, &old_config));
    }

    #[test]
    fn content_change_ignores_top_level_resource_order() {
        let mut old_config = GatewayConfig::default();
        old_config
            .plugin_configs
            .push(plugin_config("b", json!({"value": 2})));
        old_config
            .plugin_configs
            .push(plugin_config("a", json!({"value": 1})));
        let mut new_config = old_config.clone();
        new_config.plugin_configs.reverse();

        assert!(!gateway_config_content_changed(&new_config, &old_config));
    }

    #[test]
    fn content_change_ignores_mesh_workload_order() {
        let old_config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                workloads: vec![mesh_workload("b"), mesh_workload("a")],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let mut new_config = old_config.clone();
        new_config
            .mesh
            .as_mut()
            .expect("mesh config")
            .workloads
            .reverse();

        assert!(!gateway_config_content_changed(&new_config, &old_config));
    }

    #[test]
    fn content_change_ignores_duplicate_spiffe_mesh_workload_order() {
        let mut workload_a = mesh_workload("reviews");
        workload_a.addresses = vec!["10.1.0.10".to_string()];
        let mut workload_b = mesh_workload("reviews");
        workload_b.addresses = vec!["10.1.0.11".to_string()];
        let old_config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                workloads: vec![workload_a, workload_b],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let mut new_config = old_config.clone();
        new_config
            .mesh
            .as_mut()
            .expect("mesh config")
            .workloads
            .reverse();

        assert!(!gateway_config_content_changed(&new_config, &old_config));
    }

    #[test]
    fn content_change_ignores_mesh_service_workload_ref_order() {
        let workload_a = mesh_workload_ref("a");
        let workload_b = mesh_workload_ref("b");
        let old_config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                services: vec![mesh_service_with_workloads(vec![
                    workload_b.clone(),
                    workload_a.clone(),
                ])],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let new_config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                services: vec![mesh_service_with_workloads(vec![workload_a, workload_b])],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };

        assert!(!gateway_config_content_changed(&new_config, &old_config));
    }

    #[test]
    fn content_change_ignores_mesh_service_order() {
        let mut service_a = mesh_service_with_workloads(vec![mesh_workload_ref("a")]);
        service_a.name = "api".to_string();
        let mut service_b = mesh_service_with_workloads(vec![mesh_workload_ref("b")]);
        service_b.name = "reviews".to_string();
        let old_config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                services: vec![service_b.clone(), service_a.clone()],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };
        let new_config = GatewayConfig {
            mesh: Some(Box::new(MeshConfig {
                services: vec![service_a, service_b],
                ..MeshConfig::default()
            })),
            ..GatewayConfig::default()
        };

        assert!(!gateway_config_content_changed(&new_config, &old_config));
    }

    #[test]
    fn merge_k8s_translation_preserves_db_resources_and_replaces_k8s_overlay() {
        let mut active = GatewayConfig::default();
        active.proxies.push(proxy("db-proxy", "db.internal"));
        active.plugin_configs.push(plugin_config(
            "operator-rate-limit",
            json!({"limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]}),
        ));
        active
            .proxies
            .push(proxy("gwapi-route-ferrum-old-0", "old.internal"));
        active.upstreams.push(upstream(
            "gwapi-route-upstream-ferrum-old-0",
            "old.internal",
        ));
        active.plugin_configs.push(plugin_config(
            "istio-vs-mrd-ferrum-old-0",
            json!({"rules": [{"match": {"methods": ["GET"]}, "destination": {"upstream_id": "old"}}]}),
        ));
        active.plugin_configs.push(plugin_config(
            "istio-vs-rt-ferrum-old-0",
            json!({"status_code": 404, "message": "unsupported Istio VirtualService match predicate"}),
        ));
        active.plugin_configs.push(plugin_config(
            "istio-vs-mirror-ferrum-old-0",
            json!({"mirror_host": "old-mirror.internal", "mirror_port": 8080, "percentage": 100.0}),
        ));
        active.known_namespaces.push("db".to_string());

        let mut k8s = GatewayConfig::default();
        k8s.proxies
            .push(proxy("gwapi-route-ferrum-new-0", "new.internal"));
        k8s.upstreams.push(upstream(
            "gwapi-route-upstream-ferrum-new-0",
            "new.internal",
        ));
        k8s.plugin_configs.push(plugin_config(
            "istio-vs-mrd-ferrum-new-0",
            json!({"rules": [{"match": {"methods": ["GET"]}, "destination": {"upstream_id": "new"}}]}),
        ));
        k8s.plugin_configs.push(plugin_config(
            "istio-vs-mirror-ferrum-new-0",
            json!({"mirror_host": "new-mirror.internal", "mirror_port": 8080, "percentage": 100.0}),
        ));
        k8s.known_namespaces.push("k8s".to_string());

        let managed = BTreeSet::from(["ferrum".to_string()]);
        let merged = merge_k8s_translation(&active, &k8s, &managed);

        assert!(merged.proxies.iter().any(|proxy| proxy.id == "db-proxy"));
        assert!(
            merged
                .proxies
                .iter()
                .any(|proxy| proxy.id == "gwapi-route-ferrum-new-0")
        );
        assert!(
            merged
                .proxies
                .iter()
                .all(|proxy| proxy.id != "gwapi-route-ferrum-old-0")
        );
        assert!(
            merged
                .upstreams
                .iter()
                .all(|upstream| upstream.id != "gwapi-route-upstream-ferrum-old-0")
        );
        assert!(
            merged
                .plugin_configs
                .iter()
                .any(|plugin| plugin.id == "operator-rate-limit")
        );
        assert!(
            merged
                .plugin_configs
                .iter()
                .any(|plugin| plugin.id == "istio-vs-mrd-ferrum-new-0")
        );
        assert!(
            merged
                .plugin_configs
                .iter()
                .all(|plugin| plugin.id != "istio-vs-mrd-ferrum-old-0")
        );
        assert!(
            merged
                .plugin_configs
                .iter()
                .all(|plugin| plugin.id != "istio-vs-rt-ferrum-old-0")
        );
        assert!(
            merged
                .plugin_configs
                .iter()
                .any(|plugin| plugin.id == "istio-vs-mirror-ferrum-new-0")
        );
        assert!(
            merged
                .plugin_configs
                .iter()
                .all(|plugin| plugin.id != "istio-vs-mirror-ferrum-old-0")
        );
        assert!(merged.known_namespaces.contains(&"db".to_string()));
        assert!(merged.known_namespaces.contains(&"k8s".to_string()));
    }

    #[test]
    fn merge_k8s_translation_preserves_operator_frontend_tls_when_k8s_has_none() {
        let active = GatewayConfig {
            frontend_tls_cert_path: Some("/etc/ferrum/operator.crt".to_string()),
            frontend_tls_key_path: Some("/etc/ferrum/operator.key".to_string()),
            frontend_tls_source_namespace: None,
            ..GatewayConfig::default()
        };
        let k8s = GatewayConfig::default();

        let merged = merge_k8s_translation(&active, &k8s, &BTreeSet::new());

        assert_eq!(
            merged.frontend_tls_cert_path.as_deref(),
            Some("/etc/ferrum/operator.crt")
        );
        assert_eq!(
            merged.frontend_tls_key_path.as_deref(),
            Some("/etc/ferrum/operator.key")
        );
        assert_eq!(merged.frontend_tls_source_namespace, None);
    }

    #[test]
    fn merge_k8s_translation_clears_stale_gateway_frontend_tls_when_k8s_has_none() {
        let active = GatewayConfig {
            frontend_tls_cert_path: Some("k8s://default/cert#tls.crt?sha256=old".to_string()),
            frontend_tls_key_path: Some("k8s://default/cert#tls.key?sha256=old".to_string()),
            frontend_tls_source_namespace: Some("default".to_string()),
            ..GatewayConfig::default()
        };
        let k8s = GatewayConfig::default();

        let merged = merge_k8s_translation(&active, &k8s, &BTreeSet::new());

        assert_eq!(merged.frontend_tls_cert_path, None);
        assert_eq!(merged.frontend_tls_key_path, None);
        assert_eq!(merged.frontend_tls_source_namespace, None);
    }

    #[test]
    fn merge_k8s_translation_replaces_operator_frontend_tls_when_k8s_supplies_gateway_tls() {
        let active = GatewayConfig {
            frontend_tls_cert_path: Some("/etc/ferrum/operator.crt".to_string()),
            frontend_tls_key_path: Some("/etc/ferrum/operator.key".to_string()),
            frontend_tls_source_namespace: None,
            ..GatewayConfig::default()
        };
        let k8s = GatewayConfig {
            frontend_tls_cert_path: Some("k8s://default/cert#tls.crt?sha256=new".to_string()),
            frontend_tls_key_path: Some("k8s://default/cert#tls.key?sha256=new".to_string()),
            frontend_tls_source_namespace: Some("default".to_string()),
            ..GatewayConfig::default()
        };

        let merged = merge_k8s_translation(&active, &k8s, &BTreeSet::new());

        assert_eq!(
            merged.frontend_tls_cert_path.as_deref(),
            Some("k8s://default/cert#tls.crt?sha256=new")
        );
        assert_eq!(
            merged.frontend_tls_key_path.as_deref(),
            Some("k8s://default/cert#tls.key?sha256=new")
        );
        assert_eq!(
            merged.frontend_tls_source_namespace.as_deref(),
            Some("default")
        );
    }

    #[test]
    fn merge_k8s_translation_preserves_namespace_scoped_gateway_frontend_tls() {
        let active = GatewayConfig {
            frontend_tls_cert_path: Some("/etc/ferrum/operator.crt".to_string()),
            frontend_tls_key_path: Some("/etc/ferrum/operator.key".to_string()),
            frontend_tls_source_namespace: None,
            ..GatewayConfig::default()
        };
        let k8s = GatewayConfig {
            frontend_tls_cert_path: Some("k8s://ns-a/cert#tls.crt?sha256=a".to_string()),
            frontend_tls_key_path: Some("k8s://ns-a/cert#tls.key?sha256=a".to_string()),
            frontend_tls_source_namespace: Some("ns-a".to_string()),
            frontend_tls_certificate_sources: vec![
                FrontendTlsCertificateSource {
                    namespace: "ns-a".to_string(),
                    cert_path: "k8s://ns-a/cert#tls.crt?sha256=a".to_string(),
                    key_path: "k8s://ns-a/cert#tls.key?sha256=a".to_string(),
                    ..Default::default()
                },
                FrontendTlsCertificateSource {
                    namespace: "ns-b".to_string(),
                    cert_path: "k8s://ns-b/cert#tls.crt?sha256=b".to_string(),
                    key_path: "k8s://ns-b/cert#tls.key?sha256=b".to_string(),
                    ..Default::default()
                },
            ],
            ..GatewayConfig::default()
        };

        let merged = merge_k8s_translation(&active, &k8s, &BTreeSet::new());

        assert_eq!(merged.frontend_tls_certificate_sources.len(), 2);
        assert!(
            merged
                .frontend_tls_certificate_sources
                .iter()
                .any(|source| source.namespace == "ns-a")
        );
        assert!(
            merged
                .frontend_tls_certificate_sources
                .iter()
                .any(|source| source.namespace == "ns-b")
        );
    }

    #[test]
    fn merge_k8s_translation_removes_stale_vs_l4_and_cors_resources() {
        // VirtualService L4 stream proxies (istio-vs-tls-/istio-vs-tcp-) and the
        // per-route cors plugin (istio-vs-cors-) must be cleaned up by the
        // managed-prefix retain. Otherwise a deleted/changed VirtualService
        // leaks its old stream proxy and the translator appends duplicate copies
        // on every later reconcile.
        let mut active = GatewayConfig::default();
        active
            .proxies
            .push(proxy("istio-vs-ferrum-secure-tls-0-0", "old-tls.internal"));
        active
            .proxies
            .push(proxy("istio-vs-ferrum-raw-tcp-0-0", "old-tcp.internal"));
        active.plugin_configs.push(plugin_config(
            "istio-vs-cors-istio-vs-ferrum-api-0",
            json!({"allowed_origins": ["https://old.example.com"]}),
        ));

        // VirtualService removed from the cluster → empty k8s overlay.
        let k8s = GatewayConfig::default();
        let managed = BTreeSet::from(["ferrum".to_string()]);
        let merged = merge_k8s_translation(&active, &k8s, &managed);

        assert!(
            merged
                .proxies
                .iter()
                .all(|p| p.id != "istio-vs-ferrum-secure-tls-0-0"),
            "stale VS tls[] stream proxy must be removed on reconcile, got {:?}",
            merged.proxies.iter().map(|p| &p.id).collect::<Vec<_>>()
        );
        assert!(
            merged
                .proxies
                .iter()
                .all(|p| p.id != "istio-vs-ferrum-raw-tcp-0-0"),
            "stale VS tcp[] stream proxy must be removed on reconcile"
        );
        assert!(
            merged
                .plugin_configs
                .iter()
                .all(|p| p.id != "istio-vs-cors-istio-vs-ferrum-api-0"),
            "stale VS cors plugin must be removed on reconcile, got {:?}",
            merged
                .plugin_configs
                .iter()
                .map(|p| &p.id)
                .collect::<Vec<_>>()
        );
    }

    /// A source with NO mesh authority carries no mesh update at all, so the
    /// active mesh survives. Issue #2452 changed only the authoritative case:
    /// see `tests/unit/config/k8s_mesh_overlay_withdrawal_tests.rs` for the
    /// withdrawal coverage.
    #[test]
    fn merge_k8s_translation_preserves_existing_mesh_when_k8s_has_no_authority() {
        let mut active = GatewayConfig {
            mesh: Some(Box::new(MeshConfig::default())),
            ..GatewayConfig::default()
        };
        active.mesh.as_mut().expect("mesh exists").services.push(
            crate::modes::mesh::config::MeshService {
                cluster_ips: Vec::new(),
                name: "stale".to_string(),
                namespace: "ferrum".to_string(),
                ports: Vec::new(),
                workloads: Vec::new(),
                protocol_overrides: std::collections::HashMap::new(),
                uid: None,
                allow_path_parameters: false,
            },
        );

        let k8s = GatewayConfig::default();

        let managed = BTreeSet::from(["ferrum".to_string()]);
        let merged = merge_k8s_translation(&active, &k8s, &managed);

        assert!(merged.mesh.is_some());
    }

    #[test]
    fn merge_k8s_translation_preserves_prefixed_operator_resources_outside_managed_namespaces() {
        let mut active = GatewayConfig::default();
        active
            .proxies
            .push(proxy("gwapi-route-operator-owned", "db.internal"));
        active.proxies[0].namespace = "ops".to_string();
        active.upstreams.push(upstream(
            "gwapi-route-upstream-operator-owned",
            "db.internal",
        ));
        active.upstreams[0].namespace = "ops".to_string();
        active.plugin_configs.push(plugin_config(
            "istio-vs-mrd-operator-owned",
            json!({"rules": [{"match": {"methods": ["GET"]}, "destination": {"upstream_id": "operator"}}]}),
        ));
        active.plugin_configs[0].namespace = "ops".to_string();

        let k8s = GatewayConfig::default();
        let managed = BTreeSet::from(["ferrum".to_string()]);
        let merged = merge_k8s_translation(&active, &k8s, &managed);

        assert!(
            merged
                .proxies
                .iter()
                .any(|proxy| proxy.id == "gwapi-route-operator-owned")
        );
        assert!(
            merged
                .upstreams
                .iter()
                .any(|upstream| upstream.id == "gwapi-route-upstream-operator-owned")
        );
        assert!(
            merged
                .plugin_configs
                .iter()
                .any(|plugin| plugin.id == "istio-vs-mrd-operator-owned")
        );
    }

    #[test]
    fn merge_k8s_translation_keeps_operator_plugin_ids_no_translator_emits() {
        // Fault injection moved onto `mesh_route_dispatch`, so no translator
        // emits `istio-vs-fi-` any more; an operator plugin config with that
        // id in a managed namespace must not be withdrawn on every reconcile.
        let mut active = GatewayConfig::default();
        active.plugin_configs.push(plugin_config(
            "istio-vs-fi-operator-owned",
            json!({"abort": {"percentage": 10.0, "status_code": 503}}),
        ));
        active.plugin_configs[0].namespace = "ferrum".to_string();

        let k8s = GatewayConfig::default();
        let managed = BTreeSet::from(["ferrum".to_string()]);
        let merged = merge_k8s_translation(&active, &k8s, &managed);

        assert!(
            merged
                .plugin_configs
                .iter()
                .any(|plugin| plugin.id == "istio-vs-fi-operator-owned")
        );
    }

    #[test]
    fn merge_k8s_translation_prunes_k8s_overlay_from_all_namespaces_when_watch_all() {
        let mut active = GatewayConfig::default();
        active
            .proxies
            .push(proxy("gwapi-route-default-old-0", "old.default.internal"));
        active.proxies[0].namespace = "default".to_string();
        active
            .proxies
            .push(proxy("gwapi-route-prod-old-0", "old.prod.internal"));
        active.proxies[1].namespace = "prod".to_string();
        active.upstreams.push(upstream(
            "gwapi-route-upstream-default-old-0",
            "old.default.internal",
        ));
        active.upstreams[0].namespace = "default".to_string();
        active.upstreams.push(upstream(
            "gwapi-route-upstream-prod-old-0",
            "old.prod.internal",
        ));
        active.upstreams[1].namespace = "prod".to_string();
        active.plugin_configs.push(plugin_config(
            "istio-vs-cors-default-old-0",
            json!({"allowed_origins": ["https://old.example"]}),
        ));
        active.plugin_configs[0].namespace = "default".to_string();
        active.plugin_configs.push(plugin_config(
            "istio-vs-mrd-prod-old-0",
            json!({"rules": [{"match": {"methods": ["GET"]}, "destination": {"upstream_id": "old"}}]}),
        ));
        active.plugin_configs[1].namespace = "prod".to_string();
        active.plugin_configs.push(plugin_config(
            "istio-vs-rt-default-old-0",
            json!({"status_code": 404, "message": "unsupported Istio VirtualService match predicate"}),
        ));
        active.plugin_configs[2].namespace = "default".to_string();

        let k8s = GatewayConfig::default();
        let managed = BTreeSet::new();
        let merged = merge_k8s_translation(&active, &k8s, &managed);

        assert!(merged.proxies.is_empty());
        assert!(merged.upstreams.is_empty());
        assert!(merged.plugin_configs.is_empty());
    }

    fn gateway_selector_reconcile_objects(selector: Value) -> Vec<K8sObject> {
        let metadata = |name: &str, namespace: &str| K8sMetadata {
            name: name.to_string(),
            uid: String::new(),
            namespace: namespace.to_string(),
            generation: Some(1),
            labels: HashMap::new(),
            annotations: HashMap::new(),
            creation_timestamp: None,
            deletion_timestamp: None,
        };
        let mut tenant = K8sObject {
            api_version: "v1".to_string(),
            kind: "Namespace".to_string(),
            metadata: metadata("tenant", ""),
            spec: json!({}),
            status: json!({}),
        };
        tenant
            .metadata
            .labels
            .insert("team".to_string(), "payments".to_string());
        // Order: GatewayClass (cluster-scoped), Namespace, Gateway, HTTPRoute.
        // Deletion phases slice by prefix while keeping the authoritative class.
        vec![
            K8sObject {
                api_version: "gateway.networking.k8s.io/v1".to_string(),
                kind: "GatewayClass".to_string(),
                metadata: metadata("ferrum", ""),
                spec: json!({
                    "controllerName": "ferrum.io/gateway-controller"
                }),
                status: json!({}),
            },
            tenant,
            K8sObject {
                api_version: "gateway.networking.k8s.io/v1".to_string(),
                kind: "Gateway".to_string(),
                metadata: metadata("edge", "platform"),
                spec: json!({
                    "gatewayClassName": "ferrum",
                    "listeners": [{
                        "name": "web",
                        "port": 80,
                        "protocol": "HTTP",
                        "allowedRoutes": {
                            "namespaces": {
                                "from": "Selector",
                                "selector": selector
                            }
                        }
                    }]
                }),
                status: json!({}),
            },
            K8sObject {
                api_version: "gateway.networking.k8s.io/v1".to_string(),
                kind: "HTTPRoute".to_string(),
                metadata: metadata("payments", "tenant"),
                spec: json!({
                    "parentRefs": [{
                        "name": "edge",
                        "namespace": "platform",
                        "sectionName": "web"
                    }],
                    "rules": [{
                        "backendRefs": [{"name": "payments", "port": 8080}]
                    }]
                }),
                status: json!({}),
            },
        ]
    }

    fn gateway_selector_translation(objects: &[K8sObject]) -> K8sTranslation {
        let options = K8sTranslationOptions::new(
            "default".to_string(),
            TrustDomain::new("cluster.local").expect("test trust domain"),
        )
        .with_source_namespaces(Vec::new());
        translate_with_skip_retries(objects, options, &ControllerMetrics::default())
            .expect("reconciliation translation")
            .0
    }

    #[test]
    fn reconcile_withdraws_invalid_selector_attachment_and_recovers_without_stale_state() {
        let valid_objects =
            gateway_selector_reconcile_objects(json!({"matchLabels": {"team": "payments"}}));
        let valid = gateway_selector_translation(&valid_objects);
        let managed = BTreeSet::new();
        let active = merge_k8s_translation(&GatewayConfig::default(), &valid.config, &managed);
        assert_eq!(active.proxies.len(), 1);

        let invalid_objects = gateway_selector_reconcile_objects(json!({
            "matchExpressions": [
                {"key": "team", "operator": "In", "values": ["payments"]},
                {"key": "security", "operator": "In", "values": []}
            ]
        }));
        let invalid = gateway_selector_translation(&invalid_objects);
        let withdrawn = merge_k8s_translation(&active, &invalid.config, &managed);
        assert!(
            withdrawn.proxies.is_empty(),
            "valid-to-invalid reload must remove the prior attachment"
        );

        let recovered = gateway_selector_translation(&valid_objects);
        let restored = merge_k8s_translation(&withdrawn, &recovered.config, &managed);
        assert_eq!(restored.proxies.len(), 1);

        let route_deleted = gateway_selector_translation(&valid_objects[..3]);
        let after_route_delete = merge_k8s_translation(&restored, &route_deleted.config, &managed);
        assert!(after_route_delete.proxies.is_empty());

        let gateway_deleted = gateway_selector_translation(&valid_objects[..2]);
        let after_gateway_delete =
            merge_k8s_translation(&restored, &gateway_deleted.config, &managed);
        assert!(after_gateway_delete.proxies.is_empty());
    }

    #[test]
    fn full_sync_interval_zero_is_clamped_before_timer_creation() {
        assert_eq!(full_sync_interval_duration(0), Duration::from_secs(1));
        assert_eq!(full_sync_interval_duration(300), Duration::from_secs(300));
    }

    #[tokio::test]
    async fn stalled_status_patch_batch_releases_the_reconcile_loop() {
        let stalled = std::future::pending::<Result<(), ()>>();
        let result = await_status_patch_batch(stalled, Duration::from_millis(1)).await;

        assert!(
            result.is_err(),
            "a stalled Kubernetes status request must not retain the reconcile loop"
        );
    }

    #[test]
    fn debounce_deadline_refreshes_without_exceeding_hard_cap() {
        let start = tokio::time::Instant::now();
        let window = Duration::from_millis(100);
        let hard_cap = start + Duration::from_millis(250);

        assert_eq!(
            refresh_debounce_deadline(start + Duration::from_millis(50), window, hard_cap),
            start + Duration::from_millis(150)
        );
        assert_eq!(
            refresh_debounce_deadline(start + Duration::from_millis(200), window, hard_cap),
            hard_cap
        );
    }

    #[tokio::test]
    async fn initial_readiness_timeout_reconciles_available_state_for_never_ready_store() {
        let ar = ApiResource {
            group: "example.com".to_string(),
            version: "v1".to_string(),
            api_version: "example.com/v1".to_string(),
            kind: "Widget".to_string(),
            plural: "widgets".to_string(),
        };
        let writer = reflector::store::Writer::new(ar);
        let store = Arc::new(CrdResourceStore::new(
            "example.com/v1".to_string(),
            "Widget".to_string(),
            writer.as_reader(),
        ));

        let mut set = ResourceStoreSet::new();
        assert!(set.add_store(store));
        let store_set = Arc::new(tokio::sync::Mutex::new(set));
        let mut change_rx = {
            let set = store_set.lock().await;
            set.subscribe()
        };
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let ready = wait_for_initial_store_readiness_with_timeout(
            Arc::clone(&store_set),
            &mut change_rx,
            &mut shutdown_rx,
            Duration::from_millis(5),
        )
        .await;

        assert!(
            ready,
            "timed-out readiness should continue with available stores"
        );
    }
}

#[cfg(test)]
#[path = "../../tests/unit/gateway_core/k8s_controller_diagnostics_tests.rs"]
mod diagnostic_tests;

#[cfg(test)]
#[path = "../../tests/unit/gateway_core/k8s_reconcile_blocking_pool_tests.rs"]
mod blocking_pool_tests;
