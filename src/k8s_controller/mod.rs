//! Kubernetes CRD controller (Layer 8).
//!
//! Watches Istio + Gateway API CRDs via kube-rs reflectors and feeds them
//! through `config_sources::k8s::translate_k8s_objects()` into the canonical
//! Layer 2 mesh model. Enabled in CP mode with `FERRUM_K8S_CONTROLLER_ENABLED=true`.

pub mod convert;
pub mod istio_status;
pub mod metrics;
pub mod reconciler;
pub mod resource_store;
pub mod revision;
pub mod status;
pub mod status_budget;
pub mod status_plan;
pub mod watcher;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::{broadcast, watch};
use tracing::{error, info, warn};

use crate::config::types::GatewayConfig;
use crate::grpc::cp_server::{CpScope, DpNodeRegistry, NamespaceBroadcasts};
use crate::grpc::mesh_registry::MeshNodeRegistry;
use crate::grpc::mesh_server::MeshConfigBroadcast;
use istio_status::IstioStatusWriter;
use metrics::ControllerMetrics;
pub use reconciler::ReconcileBroadcasters;
pub use reconciler::{
    CpPublicationGate, K8sOverlaySlot, compose_db_with_k8s_overlay, empty_k8s_overlay_slot,
};
use reconciler::{ReconcilerConfig, spawn_reconcile_loop};
use resource_store::ResourceStoreSet;
use revision::K8sConfigRevisionTracker;
use status::GatewayApiStatusWriter;
use watcher::{RelistPolicy, WatcherSelection, spawn_crd_reprobe_task, start_crd_watchers};

pub struct K8sControllerConfig {
    pub namespace: String,
    pub controller_namespace: String,
    pub trust_domain: String,
    pub cluster_domain: String,
    pub istio_root_namespace: String,
    pub watch_namespaces: Vec<String>,
    pub watch_istio: bool,
    /// `FERRUM_K8S_WATCH_MESH_CONFIG` — opt-out for clusters where the
    /// gateway runs in a different trust boundary from `istio-system` and
    /// cannot easily grant cross-namespace `configmaps` RBAC. Only
    /// effective when `watch_istio` is true (without Istio CRDs there is
    /// no Telemetry resource that would consume meshConfig providers).
    pub watch_mesh_config: bool,
    pub watch_gateway_api: bool,
    pub pod_discovery_enabled: bool,
    /// `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS`; see
    /// [`crate::config_sources::k8s::K8sTranslationOptions::allow_selectorless_external_endpoints`].
    pub allow_selectorless_external_endpoints: bool,
    pub watch_node_locality: bool,
    pub gateway_api_data_plane_service_namespace: Option<String>,
    pub gateway_api_data_plane_service_name: Option<String>,
    pub gateway_api_status_address: Option<String>,
    /// Effective Sidecar `ingress[]` materialization gate
    /// (`FERRUM_MESH_SIDECAR_ENFORCED && !FERRUM_MESH_SIDECAR_ENFORCED_DRY_RUN`).
    /// Threaded to the Istio status writer so it reports `ingress_modeled` only
    /// when the data plane actually materializes the listeners (F6 §6.2),
    /// matching the slice builder's ingress gate.
    pub mesh_sidecar_ingress_enforced: bool,
    pub debounce_ms: u64,
    pub full_sync_interval_secs: u64,
    /// `FERRUM_K8S_WATCH_IDLE_RELIST_SECS`, already clamped to
    /// `0..=86_400` by the env parser. Rebuild a watch scope's reflector from
    /// an authoritative list when it has delivered no event for this long; `0`
    /// disables it. This is the only bound on a watch that stalls without
    /// failing — `full_sync_interval_secs` re-reconciles from the same
    /// reflector store, so it cannot recover objects the store never received.
    pub watch_idle_relist_secs: u64,
    pub kubeconfig_path: Option<String>,
    /// Ordering domain this control plane advertises for authoritative mesh
    /// config revisions (issue #3611), already composed and validated by
    /// `EnvConfig` (`k8s`, or `k8s:<FERRUM_MESH_CONFIG_K8S_AUTHORITY_ID>`).
    ///
    /// `None` disables revision publication, restoring the pre-#3611 behaviour
    /// in which mesh data planes apply no cross-CP ordering to this authority.
    pub mesh_config_authority: Option<String>,
}

/// A controller task that failed to terminate cleanly (panic or cancellation).
#[derive(Debug, Clone)]
pub struct K8sControllerTaskFailure {
    pub task: String,
    /// `true` when the task panicked, `false` when it was cancelled/aborted
    /// externally. Both are unexpected for a controller task that is supposed
    /// to observe the shutdown watch channel and return.
    pub panicked: bool,
    pub detail: String,
}

/// Terminal disposition of every task owned by [`K8sControllerHandle`].
///
/// Returned by [`K8sControllerHandle::shutdown`] so the control plane can log
/// and propagate controller-task failures instead of detaching them (#3220).
#[derive(Debug, Default)]
pub struct K8sControllerShutdownOutcome {
    /// Tasks that were still running when shutdown was requested and then
    /// observed it and returned within the grace period.
    pub completed: Vec<String>,
    /// Tasks that returned *before* their shutdown receiver had observed
    /// `true`. A watcher, reconciler, or reprobe loop returning during normal
    /// operation means that part of the controller silently stopped
    /// reconciling — degraded service, not a clean exit — so it is reported
    /// separately and fails the process through [`Self::failure_error`].
    pub exited_before_shutdown: Vec<String>,
    /// Tasks that panicked or were cancelled by something other than this
    /// shutdown path.
    pub failed: Vec<K8sControllerTaskFailure>,
    /// Tasks still running at the grace deadline. They are aborted, and the
    /// abort is reported instead of silently detaching them.
    pub timed_out: Vec<String>,
    /// Subset of [`Self::timed_out`] whose terminal join was *not* confirmed
    /// inside the abort-settle budget. For these the abort was issued but no
    /// happens-before boundary was established, so the task may still be
    /// unwinding when `shutdown()` returns. Reported explicitly rather than
    /// claimed as settled.
    pub abort_unconfirmed: Vec<String>,
}

impl K8sControllerShutdownOutcome {
    /// `true` when every owned task stopped on its own, on time, without a
    /// panic and without having exited early.
    pub fn is_clean(&self) -> bool {
        // `abort_unconfirmed` is a subset of `timed_out`, so it needs no
        // separate term here.
        self.exited_before_shutdown.is_empty()
            && self.failed.is_empty()
            && self.timed_out.is_empty()
    }

    /// An error describing abnormally terminated controller tasks, if any.
    ///
    /// Two conditions are process-failing:
    ///
    /// * a panicked/cancelled task — a real defect;
    /// * a task that returned successfully *before* shutdown was requested —
    ///   a silently dead watcher/reconciler/reprobe loop is degraded service,
    ///   and a control plane that keeps running with one is worse than one
    ///   that exits and gets restarted.
    ///
    /// A grace-period timeout is deliberately *not* an error: a stuck task is
    /// aborted and warned about, mirroring background-task drain elsewhere in
    /// the modes.
    pub fn failure_error(&self) -> Option<anyhow::Error> {
        if self.failed.is_empty() && self.exited_before_shutdown.is_empty() {
            return None;
        }
        let mut details: Vec<String> = self
            .failed
            .iter()
            .map(|failure| {
                let kind = if failure.panicked {
                    "panicked"
                } else {
                    "cancelled"
                };
                format!("{} {kind}: {}", failure.task, failure.detail)
            })
            .collect();
        for task in &self.exited_before_shutdown {
            details.push(format!("{task} exited before shutdown was requested"));
        }
        Some(anyhow::anyhow!(
            "Kubernetes controller task(s) terminated abnormally: {}",
            details.join("; ")
        ))
    }
}

/// How long a deadline-aborted task gets to reach its terminal join before the
/// abort is reported as unconfirmed. Keeps total teardown bounded at
/// `grace + ABORT_SETTLE_BUDGET`; an abort normally lands in microseconds, so
/// this only matters for a task wedged in a blocking `Drop`.
const ABORT_SETTLE_BUDGET: Duration = Duration::from_secs(1);

/// What a controller task's own lifecycle wrapper observed when the task
/// returned.
struct TaskCompletion {
    /// The shutdown watch's value, read inside the controller task itself in
    /// the same poll that resolved the task's future — there is no `.await`
    /// between the two, so the task cannot be descheduled in the window.
    ///
    /// Sampling it anywhere else (a separate supervisor task awaiting an
    /// already-spawned `JoinHandle`, `is_finished()`, a teardown-time scan)
    /// races the global watch flip: a task that returned while the watch was
    /// still `false` would be re-read as `true` on another runtime thread's
    /// timeline, and a silently dead watcher would be reported as a clean
    /// shutdown.
    shutdown_observed: bool,
}

/// One controller task owned by [`ControllerTaskRegistry`].
struct SupervisedTask {
    name: String,
    /// Join handle of the controller task itself, running inside
    /// [`run_supervised_task`]. Never drop this while the task is live:
    /// dropping a `JoinHandle` *detaches* the task, which is precisely the
    /// defect #3220 exists to close.
    handle: tokio::task::JoinHandle<TaskCompletion>,
    /// Abort handle for the same task, kept separately so the grace-deadline
    /// path can stop the work while `handle` is owned by the join set.
    abort: tokio::task::AbortHandle,
}

/// Terminal classification of a single controller task, resolved once and then
/// materialized into [`K8sControllerShutdownOutcome`] in registration order.
enum TaskDisposition {
    Completed,
    ExitedBeforeShutdown,
    Failed(K8sControllerTaskFailure),
    TimedOut { abort_confirmed: bool },
}

/// Run a controller task and record the shutdown state at its own completion
/// boundary.
///
/// `fut.await` and the `borrow()` below run in one poll of this future: when
/// `fut` resolves, control returns here synchronously, so the read happens
/// before the task yields back to the scheduler.
async fn run_supervised_task<F>(fut: F, shutdown: watch::Receiver<bool>) -> TaskCompletion
where
    F: Future<Output = ()>,
{
    fut.await;
    TaskCompletion {
        shutdown_observed: *shutdown.borrow(),
    }
}

/// Shared owner of every task the Kubernetes controller spawns (#3220).
///
/// Controller tasks are never `tokio::spawn`ed directly. They go through
/// [`Self::spawn_named`], which wraps the future in [`run_supervised_task`] and
/// keeps the resulting `JoinHandle` here, so:
///
/// * the CRD reprobe loop's *dynamically created* replacement watchers are
///   owned exactly like the startup ones. They used to be spawned and dropped
///   on the floor, so a watcher created after startup outlived control-plane
///   teardown with no terminal join boundary at all;
/// * registration and the shutdown-time close are one atomic step under the
///   same lock, so a reprobe racing teardown either hands its watcher over
///   (and it is awaited) or is refused *before the task is ever spawned*.
///   There is no window in which a just-created watcher exists unowned.
pub(crate) struct ControllerTaskRegistry {
    state: std::sync::Mutex<RegistryState>,
}

struct RegistryState {
    /// Set once by [`ControllerTaskRegistry::close_and_take`]; refuses new
    /// registrations from then on.
    closed: bool,
    next_seq: u64,
    tasks: Vec<SupervisedTask>,
}

impl ControllerTaskRegistry {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: std::sync::Mutex::new(RegistryState {
                closed: false,
                next_seq: 0,
                tasks: Vec::new(),
            }),
        })
    }

    /// Recover a poisoned guard instead of propagating the panic: every
    /// critical section here is a handful of infallible field writes plus
    /// `tokio::spawn`, and shutdown must not panic.
    fn state(&self) -> std::sync::MutexGuard<'_, RegistryState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Spawn `fut` as an owned controller task named `{label}#{seq}`.
    ///
    /// `label` must be built from compile-time identifiers only (the task's
    /// role plus a static Kubernetes kind from `ISTIO_CRDS` /
    /// `GATEWAY_API_CRDS` / the core resource tables) — never from cluster
    /// object contents — because the name is logged and carried in shutdown
    /// errors. `seq` is a monotonic registration counter, so names are unique
    /// and the shutdown outcome is reported in a deterministic order.
    ///
    /// Returns `false` when shutdown has already closed the registry. The task
    /// is **not** spawned in that case, so a caller that loses the race leaks
    /// nothing and should abandon whatever it was setting up.
    pub(crate) fn spawn_named<F>(
        &self,
        label: &str,
        fut: F,
        shutdown: watch::Receiver<bool>,
    ) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        // Spawn *inside* the lock so registration is atomic with the closed
        // check: shutdown can never observe a task that exists but is unowned.
        let mut state = self.state();
        if state.closed {
            return false;
        }
        let seq = state.next_seq;
        state.next_seq += 1;
        let handle = tokio::spawn(run_supervised_task(fut, shutdown));
        let abort = handle.abort_handle();
        state.tasks.push(SupervisedTask {
            name: format!("{label}#{seq}"),
            handle,
            abort,
        });
        true
    }

    /// `true` once shutdown has taken ownership of the task set. Lets a
    /// long-running producer (the CRD reprobe loop) stop promptly instead of
    /// looping on refusals.
    pub(crate) fn is_closed(&self) -> bool {
        self.state().closed
    }

    /// Stop accepting new tasks and take everything registered so far.
    /// Idempotent: a second call returns an empty set.
    fn close_and_take(&self) -> Vec<SupervisedTask> {
        let mut state = self.state();
        state.closed = true;
        std::mem::take(&mut state.tasks)
    }
}

pub struct K8sControllerHandle {
    pub metrics: Arc<ControllerMetrics>,
    registry: Arc<ControllerTaskRegistry>,
}

impl K8sControllerHandle {
    /// Take terminal ownership of a controller task registry.
    ///
    /// Kept crate-visible plus a `_test_support` seam so external tests can
    /// drive the real registry and the real shutdown path with synthetic tasks
    /// without widening the production API.
    pub(crate) fn new(
        metrics: Arc<ControllerMetrics>,
        registry: Arc<ControllerTaskRegistry>,
    ) -> Self {
        Self { metrics, registry }
    }

    /// Signal shutdown, then await every owned task with a bounded grace
    /// period, aborting whatever is still running at the deadline and
    /// confirming those aborts within a bounded settle phase.
    ///
    /// The signal is published here idempotently through `ShutdownSender`,
    /// preserving the first drain deadline, so the ordering is structural:
    /// no caller can await controller tasks that were never told to stop.
    /// Whether a task exited early was already decided inside the task itself
    /// at its completion boundary, not by the state of the channel here.
    pub async fn shutdown(
        self,
        shutdown_tx: &crate::overload::ShutdownSender,
        grace: Duration,
    ) -> K8sControllerShutdownOutcome {
        shutdown_tx.shutdown();

        // Signal first, then close. Closing stops the CRD reprobe loop from
        // registering further watchers, and the two steps together drain the
        // reprobe race: a probe already inside `start_crd_watchers` either
        // registered its replacement watcher before this point (so it is in
        // `tasks` and awaited below) or is refused after it (so the watcher is
        // never spawned). Neither outcome loses a live task.
        let tasks = self.registry.close_and_take();

        let mut outcome = K8sControllerShutdownOutcome::default();
        for (name, disposition) in await_controller_tasks(tasks, grace).await {
            match disposition {
                TaskDisposition::Completed => outcome.completed.push(name),
                TaskDisposition::ExitedBeforeShutdown => {
                    error!(
                        task = %name,
                        "Kubernetes controller task exited before shutdown was requested"
                    );
                    outcome.exited_before_shutdown.push(name);
                }
                TaskDisposition::Failed(failure) => {
                    error!(
                        task = %failure.task,
                        panicked = failure.panicked,
                        error = %failure.detail,
                        "Kubernetes controller task did not terminate cleanly"
                    );
                    outcome.failed.push(failure);
                }
                TaskDisposition::TimedOut { abort_confirmed } => {
                    if !abort_confirmed {
                        warn!(
                            task = %name,
                            settle_secs = ABORT_SETTLE_BUDGET.as_secs_f64(),
                            "Kubernetes controller task abort was not confirmed within the \
                             settle budget; its termination is not established"
                        );
                        outcome.abort_unconfirmed.push(name.clone());
                    }
                    outcome.timed_out.push(name);
                }
            }
        }
        outcome
    }
}

/// Await supervised controller tasks concurrently under a single deadline,
/// then abort and settle whatever is left.
///
/// Concurrent (rather than sequential) so a slow watcher does not hide a
/// reconciler panic behind it, and so the whole set — startup watchers,
/// reconciler, reprobe, and any watcher the reprobe registered later — shares
/// one grace budget. Returns dispositions in registration order regardless of
/// completion order, so the outcome is deterministic.
async fn await_controller_tasks(
    tasks: Vec<SupervisedTask>,
    grace: Duration,
) -> Vec<(String, TaskDisposition)> {
    use futures_util::stream::{FuturesUnordered, StreamExt};
    use std::collections::{BTreeMap, BTreeSet};

    if tasks.is_empty() {
        return Vec::new();
    }

    let mut names: Vec<String> = Vec::with_capacity(tasks.len());
    let mut dispositions: BTreeMap<usize, TaskDisposition> = BTreeMap::new();
    // Task abort handles, keyed by registration index. The `JoinHandle`s
    // themselves move into `futures` below and are never dropped while their
    // task is still live, so no controller task is ever detached here.
    let mut pending: BTreeMap<usize, tokio::task::AbortHandle> = BTreeMap::new();
    let mut futures = FuturesUnordered::new();
    for (index, task) in tasks.into_iter().enumerate() {
        names.push(task.name.clone());
        pending.insert(index, task.abort);
        let handle = task.handle;
        futures.push(async move { (index, handle.await) });
    }

    let deadline = tokio::time::Instant::now() + grace;
    let mut timed_out: Vec<usize> = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, futures.next()).await {
            Ok(Some((index, joined))) => {
                pending.remove(&index);
                let name = names.get(index).cloned().unwrap_or_default();
                dispositions.insert(index, classify_completion(name, joined));
            }
            Ok(None) => break,
            Err(_) => {
                for (index, abort) in std::mem::take(&mut pending) {
                    if let Some(name) = names.get(index) {
                        warn!(
                            task = %name,
                            grace_secs = grace.as_secs_f64(),
                            "Kubernetes controller task still running at grace deadline; aborting"
                        );
                    }
                    abort.abort();
                    timed_out.push(index);
                }
                break;
            }
        }
    }

    // Bounded abort-settle phase: an aborted task's `JoinHandle` resolves only
    // after its future has actually been dropped, so awaiting the handles here
    // is what turns "abort was requested" into "termination happened".
    // Dropping `futures` without this would reintroduce detach-on-drop.
    if !timed_out.is_empty() {
        let mut confirmed: BTreeSet<usize> = BTreeSet::new();
        let settle_deadline = tokio::time::Instant::now() + ABORT_SETTLE_BUDGET;
        while confirmed.len() < timed_out.len() {
            match tokio::time::timeout_at(settle_deadline, futures.next()).await {
                Ok(Some((index, joined))) => {
                    // The task was aborted by *this* path, so a cancellation
                    // JoinError is the expected terminal state and must not be
                    // double-counted as a separate failure. A panic racing the
                    // abort can only be observed in `panic = "unwind"` builds;
                    // shipping profiles abort the process first (issue #4166).
                    #[cfg(panic = "unwind")]
                    if let Err(err) = &joined
                        && err.is_panic()
                    {
                        let name = names.get(index).cloned().unwrap_or_default();
                        error!(
                            task = %name,
                            error = %err,
                            "Kubernetes controller task panicked while being aborted at the \
                             grace deadline"
                        );
                    }
                    #[cfg(panic = "abort")]
                    let _ = joined;
                    confirmed.insert(index);
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
        for index in timed_out {
            dispositions.insert(
                index,
                TaskDisposition::TimedOut {
                    abort_confirmed: confirmed.contains(&index),
                },
            );
        }
    }

    // Anything still unresolved here was already aborted above, so its future
    // is being torn down rather than left running. The situation is reported
    // as `abort_unconfirmed` rather than claimed as a settled termination.
    drop(futures);

    let mut resolved: Vec<(String, TaskDisposition)> = Vec::with_capacity(names.len());
    for (index, name) in names.into_iter().enumerate() {
        let disposition = match dispositions.remove(&index) {
            Some(disposition) => disposition,
            // Unreachable: every index is either joined above, or aborted and
            // recorded by the settle phase. Classified conservatively rather
            // than panicking on the shutdown path.
            None => TaskDisposition::TimedOut {
                abort_confirmed: false,
            },
        };
        resolved.push((name, disposition));
    }
    resolved
}

/// Turn a controller task's join result into a terminal disposition.
fn classify_completion(
    name: String,
    joined: Result<TaskCompletion, tokio::task::JoinError>,
) -> TaskDisposition {
    match joined {
        Ok(completion) if completion.shutdown_observed => TaskDisposition::Completed,
        // Returned successfully while the shutdown watch was still `false` at
        // the task's own completion boundary: that part of the controller
        // stopped reconciling on its own.
        Ok(_) => TaskDisposition::ExitedBeforeShutdown,
        // A panic inside the task unwinds through the lifecycle wrapper, so it
        // never records a completion; the same arm also covers a cancellation
        // from outside this shutdown path. `panicked` is true only in
        // `panic = "unwind"` builds; shipping profiles abort the process
        // before a JoinError exists (issue #4166).
        Err(err) => TaskDisposition::Failed(K8sControllerTaskFailure {
            task: name,
            panicked: err.is_panic(),
            detail: err.to_string(),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn start_k8s_controller(
    controller_config: K8sControllerConfig,
    config_arc: Arc<ArcSwap<GatewayConfig>>,
    overlay_slot: K8sOverlaySlot,
    broadcasts: Arc<NamespaceBroadcasts>,
    cp_scope: CpScope,
    dp_registry: Arc<DpNodeRegistry>,
    mesh_update_tx: broadcast::Sender<MeshConfigBroadcast>,
    mesh_registry: Arc<MeshNodeRegistry>,
    publication_gate: CpPublicationGate,
    shutdown: watch::Receiver<bool>,
) -> Result<K8sControllerHandle, anyhow::Error> {
    info!(
        watch_istio = controller_config.watch_istio,
        watch_gateway_api = controller_config.watch_gateway_api,
        pod_discovery_enabled = controller_config.pod_discovery_enabled,
        watch_node_locality = controller_config.watch_node_locality,
        gateway_api_data_plane_service_namespace = ?controller_config
            .gateway_api_data_plane_service_namespace,
        gateway_api_data_plane_service_name = ?controller_config.gateway_api_data_plane_service_name,
        gateway_api_status_address = ?controller_config.gateway_api_status_address,
        istio_root_namespace = %controller_config.istio_root_namespace,
        watch_namespaces = ?controller_config.watch_namespaces,
        namespace = controller_config.namespace,
        controller_namespace = controller_config.controller_namespace,
        "Starting Kubernetes controller"
    );

    let client = build_kube_client(&controller_config.kubeconfig_path).await?;

    let store_set = Arc::new(tokio::sync::Mutex::new(ResourceStoreSet::new()));
    let metrics = Arc::new(ControllerMetrics::new());
    crate::plugins::prometheus_metrics::global_registry()
        .set_k8s_controller_metrics(metrics.clone());
    // Shared by every watch scope (evidence producers) and the reconciler
    // (the single consumer that stamps a published snapshot) — issue #3611.
    let revision = Arc::new(K8sConfigRevisionTracker::new(
        controller_config.mesh_config_authority.clone(),
    ));
    if let Some(authority) = revision.authority() {
        info!(
            authority,
            "Kubernetes control plane publishes authoritative mesh config revisions from a \
             resourceVersion convergence watermark; mesh data planes apply cross-CP freshness \
             ordering"
        );
    } else {
        warn!(
            "Mesh config revision publication is disabled \
             (FERRUM_MESH_CONFIG_AUTHORITY_ID is empty); mesh data planes apply no cross-CP \
             freshness ordering to this control plane"
        );
    }
    let watcher_selection = WatcherSelection {
        watch_istio: controller_config.watch_istio,
        watch_gateway_api: controller_config.watch_gateway_api,
        watch_core: controller_config.pod_discovery_enabled,
        watch_gateway_api_data_plane_service: controller_config.watch_gateway_api
            && controller_config
                .gateway_api_data_plane_service_namespace
                .is_some()
            && controller_config
                .gateway_api_data_plane_service_name
                .is_some(),
        watch_node_locality: controller_config.watch_node_locality,
        // Without Istio CRDs there is no Telemetry resource that would
        // consume meshConfig providers, so the configmaps watch and its
        // associated RBAC requirement are skipped automatically.
        watch_mesh_config: controller_config.watch_istio && controller_config.watch_mesh_config,
    };
    let controller_namespace = controller_config.controller_namespace.clone();
    let istio_root_namespace = controller_config.istio_root_namespace.clone();
    let gateway_api_data_plane_service_namespace = controller_config
        .gateway_api_data_plane_service_namespace
        .clone();

    // Every controller task — startup watchers, the reconciler, the CRD
    // reprobe loop, and the replacement watchers that loop creates later — is
    // registered here, so `K8sControllerHandle::shutdown` has a terminal join
    // boundary for all of them (#3220).
    let registry = ControllerTaskRegistry::new();

    let relist_policy = RelistPolicy::from_idle_secs(controller_config.watch_idle_relist_secs);
    if relist_policy.idle_window.is_none() {
        warn!(
            "FERRUM_K8S_WATCH_IDLE_RELIST_SECS=0 disables watch-staleness recovery: a watch \
             that stops delivering without failing will keep serving its last-known objects \
             until the control plane restarts"
        );
    }

    let watchers_started = start_crd_watchers(
        client.clone(),
        store_set.clone(),
        watcher_selection,
        controller_config.watch_namespaces.clone(),
        controller_namespace.clone(),
        istio_root_namespace.clone(),
        gateway_api_data_plane_service_namespace.clone(),
        relist_policy,
        metrics.clone(),
        Arc::clone(&revision),
        shutdown.clone(),
        &registry,
        STARTUP_WATCHER_LABEL,
    )
    .await;

    info!(
        watchers = watchers_started,
        watch_idle_relist_secs = controller_config.watch_idle_relist_secs,
        "CRD watchers started"
    );

    let reconciler_config = ReconcilerConfig {
        namespace: controller_config.namespace,
        controller_namespace: controller_config.controller_namespace,
        trust_domain: controller_config.trust_domain,
        cluster_domain: controller_config.cluster_domain,
        istio_root_namespace: controller_config.istio_root_namespace,
        watch_namespaces: controller_config.watch_namespaces.clone(),
        debounce_ms: controller_config.debounce_ms,
        full_sync_interval_secs: controller_config.full_sync_interval_secs,
        pod_discovery_enabled: controller_config.pod_discovery_enabled,
        allow_selectorless_external_endpoints: controller_config
            .allow_selectorless_external_endpoints,
        gateway_api_data_plane_service_namespace: controller_config
            .gateway_api_data_plane_service_namespace,
        gateway_api_data_plane_service_name: controller_config.gateway_api_data_plane_service_name,
        gateway_api_status_address: controller_config.gateway_api_status_address,
        mesh_sidecar_ingress_enforced: controller_config.mesh_sidecar_ingress_enforced,
        // Kubernetes owns mesh state only when it actually watches a
        // mesh-contributing kind (issue #2452): Istio CRDs, Gateway API
        // (waypoint bindings and Gateway-derived mesh services), or core
        // Pod/Service/EndpointSlice discovery. A controller watching none of
        // them owns no mesh objects and must never withdraw mesh state that a
        // native/file/xDS source published.
        mesh_overlay_authority: controller_config.watch_istio
            || controller_config.watch_gateway_api
            || controller_config.pod_discovery_enabled,
        // The same gate as the name-scoped meshConfig watch below: a root
        // `istio` ConfigMap seen only through another ConfigMap watch must not
        // change egress enforcement (issue #7808).
        mesh_config_outbound_policy_enabled: controller_config.watch_istio
            && controller_config.watch_mesh_config,
    };
    let gateway_status_writer = controller_config
        .watch_gateway_api
        .then(|| GatewayApiStatusWriter::new(client.clone()).with_metrics(metrics.clone()));
    // T2-B: the Istio status writer mirrors the Gateway API writer's
    // construction — only build it when the controller is actually
    // watching Istio CRDs, so non-Istio installs don't pay the (tiny)
    // overhead of an unused writer carrying a kube client clone.
    let istio_status_writer = controller_config
        .watch_istio
        .then(|| IstioStatusWriter::new(client.clone()).with_metrics(metrics.clone()));

    let reconciler_registered = spawn_reconcile_loop(
        store_set.clone(),
        config_arc,
        overlay_slot,
        ReconcileBroadcasters {
            broadcasts,
            cp_scope,
            dp_registry,
            mesh_update_tx,
            mesh_registry,
            publication_gate,
        },
        reconciler_config,
        gateway_status_writer,
        istio_status_writer,
        metrics.clone(),
        Arc::clone(&revision),
        shutdown.clone(),
        &registry,
    );
    report_if_unregistered(reconciler_registered, "reconciler");

    let reprobe_registered = spawn_crd_reprobe_task(
        client,
        store_set,
        watcher_selection,
        controller_config.watch_namespaces,
        controller_namespace,
        istio_root_namespace,
        gateway_api_data_plane_service_namespace,
        relist_policy,
        metrics.clone(),
        revision,
        shutdown,
        Duration::from_secs(300),
        &registry,
    );
    report_if_unregistered(reprobe_registered, "crd-reprobe");

    Ok(K8sControllerHandle::new(metrics, registry))
}

/// Label prefix for the watchers started during controller startup.
pub(crate) const STARTUP_WATCHER_LABEL: &str = "crd-watcher";

/// Label prefix for the replacement watchers the CRD reprobe loop creates when
/// a CRD group shows up after startup. Distinguishing them keeps a shutdown
/// report readable without putting any cluster-supplied text in a task name.
pub(crate) const REPROBE_WATCHER_LABEL: &str = "crd-watcher-reprobe";

/// Startup registration is expected to always succeed: the registry is created
/// in [`start_k8s_controller`] and is only closed by
/// [`K8sControllerHandle::shutdown`], which consumes a handle that does not
/// exist yet. A refusal means the task was never spawned — nothing is detached
/// — but the controller would be silently missing a component, so say so.
fn report_if_unregistered(registered: bool, task: &str) {
    if !registered {
        error!(
            task,
            "Kubernetes controller task was refused by a closed task registry; \
             the controller is running without it"
        );
    }
}

/// Response read timeout every Ferrum Kubernetes client sets: kube 3's default.
pub const KUBE_CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(295);

/// Restores the kube 3 client defaults that Ferrum's Kubernetes callers rely on.
///
/// kube 4 made two client defaults looser. It dropped the 295 s response read
/// timeout (`read_timeout: None`), so a non-watch call to a stalled API server
/// could hang without bound. It also enabled `default_retry`, which retries
/// 429/503/504 up to 15 times with backoff of up to 1000 s. The controller, node
/// agent, CNI hook, CLI and TLS sources bound their calls and own their retry
/// and backoff (lease renewal, status writes, watcher re-lists), so every client
/// is built through this function and keeps the kube 3 behavior.
pub fn with_ferrum_client_defaults(mut config: kube::Config) -> kube::Config {
    config.read_timeout = Some(KUBE_CLIENT_READ_TIMEOUT);
    config.default_retry = false;
    config
}

/// `kube::Client::try_default()`, built through [`build_kube_client_from_config`]
/// from a configuration loaded by [`infer_kube_config`].
pub async fn try_default_kube_client() -> Result<kube::Client, String> {
    let config = infer_kube_config().await?;
    build_kube_client_from_config(config)
}

/// The one constructor for every Ferrum Kubernetes client.
///
/// It applies [`with_ferrum_client_defaults`] and wraps the client's service
/// stack in [`redact_kube_auth_error`], so a credential-bearing exec-plugin
/// parse error raised on any later request (including a token refresh) reaches
/// callers and logs as fixed text. A construction error is rendered through
/// [`redacted_kube_config_error`].
///
/// It also makes sure a rustls process-default provider exists first.
/// kube-client builds its TLS configuration with rustls's provider-less
/// `ClientConfig` builder, which reads that default and, when none
/// is installed, the provider rustls's crate features name. The ordinary build
/// links both of rustls's providers, so that fallback is ambiguous and the call
/// panics. The gateway installs a provider at bootstrap, but `ferrum-cni
/// await-cleanup` reaches this constructor with no bootstrap at all, so the
/// constructor installs the build's baseline provider itself when none is
/// present.
pub fn build_kube_client_from_config(config: kube::Config) -> Result<kube::Client, String> {
    crate::fips::ensure_internal_client_crypto_provider()
        .map_err(|error| format!("failed to build Kubernetes client: {error}"))?;
    assemble_kube_client(&with_ferrum_client_defaults(config)).map_err(|error| {
        format!(
            "failed to build Kubernetes client: {}",
            redacted_kube_config_error(&*error)
        )
    })
}

/// Text of the error for a cluster that is only reachable through a proxy.
/// kube-client's own error would print the proxy URL, userinfo included.
const KUBE_CLUSTER_PROXY_UNSUPPORTED: &str = "the kubeconfig `proxy-url` or HTTPS_PROXY names a \
     proxy for the cluster, which Ferrum's Kubernetes client does not support";

/// kube-client's default service stack for `config`, except that its TLS
/// sessions are never reused.
///
/// kube-client's own builder accepts no TLS configuration, so the stack is
/// assembled here from the layers `ConfigExt` provides. kube-client replaces
/// the server verifier while the client runs (the in-cluster CA file is re-read),
/// and a resumed handshake does not call it, so every new connection must verify
/// the API server in full. Clients keep their connections open, so this costs
/// one full handshake where a resumed one was possible.
///
/// What differs from kube-client besides that: there is no retry layer
/// ([`with_ferrum_client_defaults`] turns it off), a failed request is logged by
/// tower-http's default tracing layer, and no expiration of an exec-plugin
/// certificate is recorded on the client, because nothing reads it.
fn assemble_kube_client(config: &kube::Config) -> Result<kube::Client, tower::BoxError> {
    use kube::client::ConfigExt as _;

    if config.proxy_url.is_some() {
        return Err(KUBE_CLUSTER_PROXY_UNSUPPORTED.into());
    }
    let auth_layer = config.auth_layer()?;

    let tls = crate::tls::client_sessions::without_session_reuse(config.rustls_client_config()?);
    let mut https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http();
    if let Some(name) = &config.tls_server_name {
        let name = rustls::pki_types::ServerName::try_from(name.clone())?;
        https = https.with_server_name_resolver(hyper_rustls::FixedServerNameResolver::new(name));
    }
    let mut tcp = hyper_util::client::legacy::connect::HttpConnector::new();
    tcp.enforce_http(false);
    let mut connector =
        hyper_timeout::TimeoutConnector::new(https.enable_http1().wrap_connector(tcp));
    connector.set_connect_timeout(config.connect_timeout);
    connector.set_read_timeout(config.read_timeout);
    connector.set_write_timeout(config.write_timeout);
    connector.set_reset_reader_on_write(config.reset_reader_on_write);
    let http: hyper_util::client::legacy::Client<_, kube::client::Body> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(connector);

    let redact: fn(tower::BoxError) -> tower::BoxError = redact_kube_auth_error;
    let service = tower::ServiceBuilder::new()
        .map_err(redact)
        .layer(config.base_uri_layer())
        .option_layer(auth_layer)
        .layer(config.extra_headers_layer()?)
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .map_err(tower::BoxError::from)
        .service(http);
    Ok(kube::client::ClientBuilder::new(service, config.default_namespace.clone()).build())
}

/// Fixed text that replaces a kubeconfig YAML parse error.
pub const KUBECONFIG_PARSE_ERROR_REDACTED: &str =
    "kubeconfig YAML could not be parsed (parser detail withheld: it quotes kubeconfig source)";

/// Fixed text that replaces a kube exec-plugin output parse error.
pub const KUBE_AUTH_EXEC_PARSE_ERROR_REDACTED: &str = "failed to parse auth exec output \
     (parser detail withheld: it quotes the credential plugin's output)";

/// Which credential-bearing parse error, if any, is in `error`'s source chain.
///
/// kube 4 parses kubeconfigs and exec credential-plugin output with
/// serde-saphyr, whose errors quote the source around the failure. Both inputs
/// hold tokens, passwords and keys, so either error would put a credential into
/// a log line or a returned error.
fn credential_bearing_parse_error(
    error: &(dyn std::error::Error + 'static),
) -> Option<&'static str> {
    let mut current = Some(error);
    while let Some(err) = current {
        if matches!(
            err.downcast_ref::<kube::config::KubeconfigError>(),
            Some(kube::config::KubeconfigError::Parse(_))
        ) {
            return Some(KUBECONFIG_PARSE_ERROR_REDACTED);
        }
        if matches!(
            err.downcast_ref::<kube::client::AuthError>(),
            Some(kube::client::AuthError::AuthExecParse(_))
        ) {
            return Some(KUBE_AUTH_EXEC_PARSE_ERROR_REDACTED);
        }
        current = err.source();
    }
    None
}

/// Render a kube configuration or client error without kubeconfig or
/// exec-plugin source text: any credential-bearing parse error in the chain
/// renders as fixed text.
pub fn redacted_kube_config_error(error: &(dyn std::error::Error + 'static)) -> String {
    match credential_bearing_parse_error(error) {
        Some(redacted) => redacted.to_string(),
        None => error.to_string(),
    }
}

#[derive(Debug)]
struct RedactedKubeParseError(&'static str);

impl std::fmt::Display for RedactedKubeParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for RedactedKubeParseError {}

/// Service-stack error mapper for [`build_kube_client_from_config`]: replaces
/// a credential-bearing parse error with fixed text and passes others through.
pub fn redact_kube_auth_error(error: tower::BoxError) -> tower::BoxError {
    match credential_bearing_parse_error(&*error) {
        Some(redacted) => Box::new(RedactedKubeParseError(redacted)),
        None => error,
    }
}

/// `kube::Config::infer()` without kubeconfig source text in its errors.
///
/// Same order as kube's `infer`: the kubeconfig (`KUBECONFIG` or
/// `~/.kube/config`) first, then the in-cluster service account, then
/// `apply_debug_overrides`. kube's own `infer` also writes the raw kubeconfig
/// error to a trace event, so it is not called.
pub async fn infer_kube_config() -> Result<kube::Config, String> {
    let mut config =
        match kube::Config::from_kubeconfig(&kube::config::KubeConfigOptions::default()).await {
            Ok(config) => config,
            Err(kubeconfig_err) => kube::Config::incluster().map_err(|in_cluster_err| {
                format!(
                    "failed to infer Kubernetes config: in-cluster: ({in_cluster_err}), \
                     kubeconfig: ({})",
                    redacted_kube_config_error(&kubeconfig_err)
                )
            })?,
        };
    config.apply_debug_overrides();
    Ok(config)
}

async fn build_kube_client(
    kubeconfig_path: &Option<String>,
) -> Result<kube::Client, anyhow::Error> {
    let config = if let Some(path) = kubeconfig_path {
        info!(path, "Loading kubeconfig from explicit path");
        let kubeconfig = kube::config::Kubeconfig::read_from(path)
            .map_err(|error| anyhow::anyhow!(redacted_kube_config_error(&error)))?;
        kube::Config::from_custom_kubeconfig(kubeconfig, &Default::default())
            .await
            .map_err(|error| anyhow::anyhow!(redacted_kube_config_error(&error)))?
    } else {
        match kube::Config::incluster() {
            Ok(c) => {
                info!("Using in-cluster Kubernetes config");
                c
            }
            Err(in_cluster_err) => match infer_kube_config().await {
                Ok(c) => {
                    info!("Using inferred kubeconfig (not in-cluster)");
                    c
                }
                Err(infer_err) => {
                    error!(
                        in_cluster_error = %in_cluster_err,
                        infer_error = %infer_err,
                        "Failed to build Kubernetes client config"
                    );
                    return Err(anyhow::anyhow!(
                        "Cannot create Kubernetes client: in-cluster failed ({in_cluster_err}), \
                         kubeconfig inference failed ({infer_err}). \
                         Set FERRUM_K8S_KUBECONFIG_PATH for out-of-cluster use."
                    ));
                }
            },
        }
    };

    build_kube_client_from_config(config).map_err(anyhow::Error::msg)
}
