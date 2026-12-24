use futures_util::StreamExt;
use kube::Client;
use kube::api::{Api, ApiResource, DynamicObject, Patch, PatchParams};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tracing::warn;

use crate::config_sources::k8s::backend_tls_policy::{
    MAX_POLICY_ANCESTORS, policy_status_ancestor_capacity, policy_status_ancestor_services,
};
use crate::config_sources::k8s::udp_amplification_policy::lookup_route_posture;
use crate::config_sources::k8s::{
    GAMMA_CONSUMER_ROUTE_PROGRAMMED_SCOPE_NOTE, GAMMA_PRODUCER_ROUTE_PROGRAMMED_SCOPE_NOTE,
    GammaParentKey, GammaParentOutcome, GatewayApiAllowedRoutesNamespaces,
    GatewayApiBackendTlsPolicyStatus, GatewayApiListenerKey, GatewayApiListenerParentKind,
    GatewayApiMaterializedRouteParent, GatewayApiRouteAttachment, GatewayApiRouteConflict,
    GatewayApiRouteConflictKey, GatewayClassAuthority, INCOMPATIBLE_FILTERS_MARKER, K8sObject,
    K8sResourceKey, K8sTranslateError, K8sTranslation, K8sTranslationOptions,
    UNSUPPORTED_SHAPE_MARKER, VirtualServicesByNamespace, backend_lb_policy_conflict_losers,
    backend_lb_policy_status, gamma_parent_ref_key, gateway_api_listener_mesh_service_name,
    gateway_api_route_conflict_keys_with_acc, gateway_api_section_name_is_valid,
    gateway_api_status_conflict_context, gateway_frontend_client_validation_error,
    merge_backend_lb_policy_status, namespace_selector_matches, parent_ref_is_service,
    parse_gateway_listener_allowed_route_namespaces, parse_reference_grant_permissions,
    route_has_service_parent_ref, secret_object_is_valid_tls_certificate,
    translate_k8s_objects_collecting_skips, validate_gateway_listener_allowed_routes,
    validate_listenerset_listener_entry,
};
use crate::k8s_controller::convert::k8s_time_to_rfc3339;
use crate::k8s_controller::metrics::{
    ControllerMetrics, record_route_status_publication, unix_now_ms,
};
use crate::k8s_controller::status_budget::{
    STATUS_BATCH_BUDGET, STATUS_BATCH_SLOW_WARN, STATUS_PATCH_PARALLELISM, STATUS_REQUEST_BUDGET,
    STATUS_UPDATE_BUDGET, StatusOperation, await_status_operation, status_operation_budget,
};
use crate::k8s_controller::status_plan::{
    StatusPlanBudget, fair_work_window_iter, select_fair_work_window,
};
use crate::modes::mesh::config::is_gamma_http_route_proxy_id;
use crate::udp_amplification::{
    UDP_AMPLIFICATION_POLICY_KIND, UDP_AMPLIFICATION_POLICY_PLURAL,
    UDP_AMPLIFICATION_POLICY_VERSION,
};

pub use crate::config_sources::k8s::FERRUM_GATEWAY_CONTROLLER_NAME;
pub use crate::config_sources::k8s::FERRUM_MESH_CONTROLLER_NAME;

/// Stable server-side-apply owner shared by every Ferrum controller replica.
/// Using the Gateway API controller name keeps ownership stable across restarts
/// and replicas without inventing a pod- or process-specific identity.
const GATEWAY_API_STATUS_FIELD_MANAGER: &str = FERRUM_GATEWAY_CONTROLLER_NAME;
const ROUTE_STATUS_PATCH_MAX_ATTEMPTS: usize = 5;
const ROUTE_STATUS_PATCH_RETRY_BASE_MS: u64 = 10;

#[derive(Debug, Clone, PartialEq)]
pub struct GatewayApiStatusUpdate {
    pub api_version: String,
    pub kind: String,
    pub namespace: String,
    pub name: String,
    pub status: Value,
    pub patch_gateway_addresses: bool,
    pub patch_gateway_listeners: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayApiStatusContext {
    pub data_plane_ready: bool,
    pub status_address: Option<String>,
}

impl Default for GatewayApiStatusContext {
    fn default() -> Self {
        Self {
            data_plane_ready: true,
            status_address: None,
        }
    }
}

#[derive(Clone)]
pub struct GatewayApiStatusWriter {
    client: Client,
    metrics: Option<Arc<ControllerMetrics>>,
}

impl GatewayApiStatusWriter {
    pub fn new(client: Client) -> Self {
        Self {
            client,
            metrics: None,
        }
    }

    /// Attach unlabeled controller counters for route parent-status publication.
    pub fn with_metrics(mut self, metrics: Arc<ControllerMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    pub async fn patch_updates(
        &self,
        updates: Vec<GatewayApiStatusUpdate>,
    ) -> Result<(), kube::Error> {
        // Every batch carries one deadline (issue #4239). The batch is awaited
        // inline on the serialized reconcile loop, so the deadline is also the
        // longest a stalled Kubernetes status write can stop *every other*
        // object's status from being published.
        let started = Instant::now();
        let deadline = started + STATUS_BATCH_BUDGET;
        // Build one future per update that captures its identity by *move* so
        // partial failures can be logged with the resource they failed on,
        // and so the resulting futures stay `Send + 'static` for
        // `tokio::spawn` (no `&GatewayApiStatusUpdate` borrows held across
        // awaits — that would trip rustc's HRTB Send check).
        let client = self.client.clone();
        let metrics = self.metrics.clone();
        let futures = updates.into_iter().filter_map(move |update| {
            let Some(ar) = api_resource_for_update(&update) else {
                warn!(
                    api_version = %update.api_version,
                    kind = %update.kind,
                    namespace = %update.namespace,
                    name = %update.name,
                    "Skipping Gateway API status update for unsupported resource version"
                );
                return None;
            };
            let api: Api<DynamicObject> = if update.kind == "GatewayClass" {
                Api::all_with(client.clone(), &ar)
            } else {
                Api::namespaced_with(client.clone(), &update.namespace, &ar)
            };
            let name = update.name.clone();
            let kind = update.kind.clone();
            let namespace = update.namespace.clone();
            let metrics = metrics.clone();
            Some(async move {
                let object_deadline = update_deadline(deadline);
                let result = if route_status_kind(&update.kind) || policy_status_kind(&update.kind)
                {
                    // `status.parents` / `status.ancestors` are atomic arrays in
                    // the upstream CRDs: they cannot be split by server-side
                    // apply ownership, so both follow the Gateway API
                    // read-modify-write mandate with a resourceVersion guard.
                    patch_route_status_with_retry(
                        &api,
                        &update,
                        metrics.as_deref(),
                        object_deadline,
                    )
                    .await
                } else {
                    patch_gateway_status_with_apply(
                        &api,
                        &update,
                        metrics.as_deref(),
                        object_deadline,
                    )
                    .await
                };
                (kind, namespace, name, result)
            })
        });
        let mut first_error: Option<kube::Error> = None;
        // Patch Gateway API status updates with bounded concurrency so bursty
        // reconcile rounds cannot fan out unbounded API requests.
        let mut stream =
            futures_util::stream::iter(futures).buffer_unordered(STATUS_PATCH_PARALLELISM);
        while let Some((kind, namespace, name, result)) = stream.next().await {
            match result {
                Err(error) if gateway_api_status_error_is_not_found(&error) => {
                    // Status plans race ordinary object deletion. Once the API
                    // server proves the target is gone, there is nothing left
                    // to retry: treating this expected terminal state as a
                    // batch failure would pin the fairness cursor on a stale
                    // object and starve every later status update.
                    warn!(
                        %kind,
                        %namespace,
                        %name,
                        "Gateway API status object was not found; skipping stale write"
                    );
                }
                Err(error) => {
                    warn!(
                        %kind,
                        %namespace,
                        %name,
                        error = %error,
                        "Gateway API status patch failed"
                    );
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
                Ok(()) => {}
            }
        }
        let elapsed = started.elapsed();
        if elapsed >= STATUS_BATCH_SLOW_WARN {
            warn!(
                elapsed_ms = elapsed.as_millis() as u64,
                budget_ms = STATUS_BATCH_BUDGET.as_millis() as u64,
                "Gateway API status patch batch held the reconcile loop; the API server's status \
                 path is slow"
            );
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

/// Deadline for one object's status update: its own budget, never past the
/// batch deadline the whole reconcile loop is waiting on.
fn update_deadline(batch_deadline: Instant) -> Instant {
    let now = Instant::now();
    match status_operation_budget(now, batch_deadline, STATUS_UPDATE_BUDGET) {
        Some(budget) => now + budget,
        None => now,
    }
}

async fn patch_gateway_status_with_apply(
    api: &Api<DynamicObject>,
    update: &GatewayApiStatusUpdate,
    metrics: Option<&ControllerMetrics>,
    deadline: Instant,
) -> Result<(), kube::Error> {
    // The apply document must carry this read's resourceVersion. Dropping a
    // timed-out SSA future does not prove the API server rejected it; without a
    // CAS token, the same forced field manager can land a stale apply after a
    // newer successful reconcile. Fail closed so the status-plan cursor stays
    // put and the object retries.
    let live = match await_status_operation(
        status_operation("read", update),
        deadline,
        STATUS_REQUEST_BUDGET,
        metrics,
        api.get_status(&update.name),
    )
    .await
    {
        Ok(live) => live,
        Err(error) => {
            warn!(
                api_version = %update.api_version,
                kind = %update.kind,
                namespace = %update.namespace,
                name = %update.name,
                error = %error,
                "Gateway API status read failed; refusing unguarded SSA write"
            );
            return Err(error);
        }
    };
    let Some(resource_version) = live_status_resource_version(&live) else {
        warn!(
            api_version = %update.api_version,
            kind = %update.kind,
            namespace = %update.namespace,
            name = %update.name,
            "Gateway API status read returned no resourceVersion; refusing unguarded SSA write"
        );
        return Err(missing_status_resource_version_error(update));
    };
    let Some(patch) =
        gateway_status_apply_patch_for_update(update, live.data.get("status"), resource_version)
    else {
        warn!(
            api_version = %update.api_version,
            kind = %update.kind,
            namespace = %update.namespace,
            name = %update.name,
            "Gateway API status apply document refused an empty resourceVersion"
        );
        return Err(missing_status_resource_version_error(update));
    };

    // Gateway/GatewayClass condition and listener arrays are structural
    // list-maps, so SSA can own Ferrum's keyed entries without copying fields
    // owned by another manager. Force adopts Ferrum's legacy merge-patch fields;
    // the apply document remains limited to the status fields Ferrum reconciles.
    let params = gateway_api_status_apply_params();
    await_status_operation(
        status_operation("patch", update),
        deadline,
        STATUS_REQUEST_BUDGET,
        metrics,
        api.patch_status(&update.name, &params, &Patch::Apply(&patch)),
    )
    .await
    .map(|_| ())
}

fn live_status_resource_version(live: &DynamicObject) -> Option<&str> {
    live.metadata
        .resource_version
        .as_deref()
        .filter(|value| !value.is_empty())
}

fn missing_status_resource_version_error(update: &GatewayApiStatusUpdate) -> kube::Error {
    let message = format!(
        "Ferrum refused Gateway API status write for {} {}/{}: live status had no resourceVersion",
        update.kind, update.namespace, update.name
    );
    let mut status = kube::core::Status::failure(&message, "Invalid");
    status.code = 422;
    kube::Error::Api(status.boxed())
}

fn status_operation<'a>(phase: &'a str, update: &'a GatewayApiStatusUpdate) -> StatusOperation<'a> {
    StatusOperation {
        phase,
        kind: &update.kind,
        namespace: &update.namespace,
        name: &update.name,
    }
}

async fn patch_route_status_with_retry(
    api: &Api<DynamicObject>,
    update: &GatewayApiStatusUpdate,
    metrics: Option<&ControllerMetrics>,
    deadline: Instant,
) -> Result<(), kube::Error> {
    for attempt in 1..=ROUTE_STATUS_PATCH_MAX_ATTEMPTS {
        // A budget expiry surfaces as a non-409 error, so it leaves the loop
        // through the ordinary error arms: the object keeps its place in the
        // status plan and is replanned on the next reconcile.
        let live = await_status_operation(
            status_operation("read", update),
            deadline,
            STATUS_REQUEST_BUDGET,
            metrics,
            api.get_status(&update.name),
        )
        .await?;
        // Same fail-closed rule as the SSA path: an empty token would send an
        // unguarded merge patch over a concurrent third-party write, and a
        // missing one is not a success — returning an error keeps the object
        // in the status plan so it retries.
        let Some(resource_version) = live_status_resource_version(&live) else {
            warn!(
                api_version = %update.api_version,
                kind = %update.kind,
                namespace = %update.namespace,
                name = %update.name,
                "Gateway API route status read returned no resourceVersion; refusing unguarded \
                 merge-patch write"
            );
            return Err(missing_status_resource_version_error(update));
        };
        let patch = if policy_status_kind(&update.kind) {
            policy_status_merge_patch_for_update(update, live.data.get("status"), resource_version)
        } else {
            route_status_merge_patch_for_update(update, live.data.get("status"), resource_version)
        };
        let params = route_status_patch_params();
        match await_status_operation(
            status_operation("patch", update),
            deadline,
            STATUS_REQUEST_BUDGET,
            metrics,
            api.patch_status(&update.name, &params, &Patch::Merge(&patch)),
        )
        .await
        {
            Ok(_) => {
                if route_status_kind(&update.kind)
                    && let Some(metrics) = metrics
                    && let Some(published_unix_ms) = unix_now_ms()
                {
                    let created = live
                        .metadata
                        .creation_timestamp
                        .as_ref()
                        .map(k8s_time_to_rfc3339);
                    record_route_status_publication(
                        metrics,
                        &update.kind,
                        &update.namespace,
                        &update.name,
                        created.as_deref(),
                        published_unix_ms,
                    );
                }
                return Ok(());
            }
            Err(error)
                if kube_error_is_conflict(&error) && attempt < ROUTE_STATUS_PATCH_MAX_ATTEMPTS =>
            {
                tokio::time::sleep(route_status_retry_delay(attempt)).await;
            }
            Err(error) if kube_error_is_conflict(&error) => {
                warn!(
                    api_version = %update.api_version,
                    kind = %update.kind,
                    namespace = %update.namespace,
                    name = %update.name,
                    attempts = ROUTE_STATUS_PATCH_MAX_ATTEMPTS,
                    error = %error,
                    "Gateway API route status remained conflicted; leaving resource for the next reconcile"
                );
                return Ok(());
            }
            Err(error) => return Err(error),
        }
    }

    Ok(())
}

fn route_status_kind(kind: &str) -> bool {
    matches!(
        kind,
        "HTTPRoute" | "GRPCRoute" | "TCPRoute" | "TLSRoute" | "UDPRoute"
    )
}

/// Kinds whose status is a Gateway API `PolicyStatus` (`status.ancestors[]`)
/// rather than a `RouteStatus` (`status.parents[]`).
fn policy_status_kind(kind: &str) -> bool {
    matches!(kind, "BackendTLSPolicy" | "UDPResponseAmplificationPolicy")
}

fn kube_error_is_conflict(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(response) if response.code == 409)
}

/// Whether a Gateway API status target no longer exists.
///
/// Exposed for the external unit suite. A 404 is a terminal success for a
/// status-only write: the deleted resource has no status left to publish, so it
/// must not retain the status-plan cursor and starve live objects behind it.
#[doc(hidden)]
pub fn gateway_api_status_error_is_not_found(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(response) if response.code == 404)
}

fn route_status_retry_delay(attempt: usize) -> Duration {
    let exponent = attempt.saturating_sub(1).min(6) as u32;
    let base_ms = ROUTE_STATUS_PATCH_RETRY_BASE_MS
        .saturating_mul(1_u64 << exponent)
        .min(100);
    let jitter_window_ms = (base_ms / 2).max(1);
    let jitter_ms = crate::util::backoff::random_backoff_entropy() % jitter_window_ms;
    Duration::from_millis(base_ms.saturating_sub(base_ms / 4) + jitter_ms)
}

#[derive(Debug, Clone, PartialEq)]
pub struct GatewayApiStatusPlanOutcome {
    pub updates: Vec<GatewayApiStatusUpdate>,
    /// Cursor to persist so the next reconcile rotates the fair window.
    pub next_cursor: usize,
    /// Eligible managed status-bearing objects before the work budget.
    pub eligible_candidates: usize,
    /// Candidates that received expensive status computation this pass.
    pub planned_candidates: usize,
}

/// The translation a reconcile published, as the status planners read it
/// (#2397).
///
/// Status reports what was published, so the budgeted planners take this
/// instead of translating the snapshot again: that would cost every pass of
/// the translation a second time, and could disagree with the published result.
/// Per-object accept/reject comes from the refusals collected while producing
/// the translation.
#[derive(Debug, Clone)]
pub struct StatusTranslationReuse {
    pub translation: Arc<K8sTranslation>,
    pub errors: Arc<HashMap<K8sResourceKey, K8sTranslateError>>,
    /// Namespaces whose part of `translation` the publication gate held back
    /// (`publish_k8s_reconcile`). Data planes keep their last accepted
    /// Kubernetes configuration there, so status must not report the current
    /// one as programmed.
    pub held_namespaces: BTreeSet<String>,
    /// The VirtualServices the held namespaces still serve, as they were last
    /// accepted.
    pub(crate) held_virtual_services: VirtualServicesByNamespace,
    /// The listener Services, by `(namespace, name)`, whose change a refused
    /// publication kept back.
    held_listener_services: BTreeSet<(String, String)>,
    /// Routes behind the route proxies the publication gate took out of
    /// service, with the namespace of each such proxy.
    refused_routes: HashMap<K8sResourceKey, BTreeSet<String>>,
    /// The same for routes attached to a mesh Service (GAMMA), whose proxy
    /// serves in the route's own namespace.
    refused_service_routes: HashSet<K8sResourceKey>,
}

impl StatusTranslationReuse {
    pub fn from_owned(
        translation: K8sTranslation,
        errors: HashMap<K8sResourceKey, K8sTranslateError>,
    ) -> Self {
        Self {
            translation: Arc::new(translation),
            errors: Arc::new(errors),
            held_namespaces: BTreeSet::new(),
            held_virtual_services: VirtualServicesByNamespace::new(),
            held_listener_services: BTreeSet::new(),
            refused_routes: HashMap::new(),
            refused_service_routes: HashSet::new(),
        }
    }

    /// Record the namespaces the publication gate held back.
    pub fn with_held_namespaces(mut self, held_namespaces: BTreeSet<String>) -> Self {
        self.held_namespaces = held_namespaces;
        self
    }

    /// Record the VirtualServices the held namespaces still serve.
    pub fn with_held_virtual_services(
        mut self,
        held_virtual_services: VirtualServicesByNamespace,
    ) -> Self {
        self.held_virtual_services = held_virtual_services;
        self
    }

    /// Record the listener Services whose change was not published.
    pub fn with_held_listener_services(
        mut self,
        held_listener_services: BTreeSet<(String, String)>,
    ) -> Self {
        self.held_listener_services = held_listener_services;
        self
    }

    /// Whether data planes do not have the current `listener` of a ListenerSet,
    /// or for `None` of any, also one that the ListenerSet no longer has.
    fn holds_listenerset_listener(&self, listenerset: &K8sObject, listener: Option<&str>) -> bool {
        let namespace = listenerset.metadata.namespace.clone();
        let service = gateway_api_listener_mesh_service_name(
            GatewayApiListenerParentKind::ListenerSet,
            &listenerset.metadata.name,
            listener.unwrap_or_default(),
        );
        let key = (namespace, service);
        if listener.is_some() {
            return self.held_listener_services.contains(&key);
        }
        // The name starts with the length of the ListenerSet's, so no other
        // ListenerSet has a Service with this prefix.
        self.held_listener_services
            .range::<(String, String), _>(&key..)
            .next()
            .is_some_and(|(namespace, name)| *namespace == key.0 && name.starts_with(&key.1))
    }

    /// Record the route proxies, by `(namespace, id)`, whose requests the
    /// published configuration answers with a 500.
    pub fn with_refused_route_proxies(mut self, proxies: &BTreeSet<(String, String)>) -> Self {
        for proxy in proxies {
            let owners = self.translation.route_proxy_owners.get(proxy);
            for route in owners.into_iter().flatten().cloned() {
                if is_gamma_http_route_proxy_id(&proxy.1) {
                    self.refused_service_routes.insert(route);
                } else {
                    self.refused_routes
                        .entry(route)
                        .or_default()
                        .insert(proxy.0.clone());
                }
            }
        }
        self
    }

    /// Whether the published configuration refuses requests of `route` in
    /// `namespace`, or in any namespace when it is `None`.
    pub(crate) fn refuses_route_requests(
        &self,
        route: &K8sResourceKey,
        namespace: Option<&str>,
    ) -> bool {
        self.refused_routes
            .get(route)
            .is_some_and(|namespaces| namespace.is_none_or(|name| namespaces.contains(name)))
    }

    /// Look up the primary translate outcome for a live object.
    ///
    /// Exact `(api_version, kind, namespace, name)` hits first. When the skip
    /// map carries a versionless key, a second O(1) get finds it. Never linearly
    /// scans the error map (#2397).
    pub fn result_for<'a>(
        &'a self,
        object: &K8sObject,
    ) -> Result<&'a K8sTranslation, &'a K8sTranslateError> {
        let exact = K8sResourceKey::from_object(object);
        if let Some(error) = self.errors.get(&exact) {
            return Err(error);
        }
        if !exact.api_version.is_empty() {
            let versionless = K8sResourceKey {
                api_version: String::new(),
                kind: exact.kind,
                namespace: exact.namespace,
                name: exact.name,
            };
            if let Some(error) = self.errors.get(&versionless) {
                return Err(error);
            }
        }
        Ok(self.translation.as_ref())
    }
}

/// Condition reason for configuration the publication gate held back.
pub(crate) const NAMESPACE_HELD_REASON: &str = "NamespaceHeld";

/// Why a namespace does not serve its current Kubernetes configuration.
///
/// The failed check is left to the controller log: a shared Gateway namespace
/// carries routes of many tenants, and the check can name another tenant's
/// resource or quote its plugin configuration.
pub(crate) fn namespace_held_detail(namespace: &str) -> String {
    format!(
        "namespace {namespace:?} keeps its last accepted Kubernetes configuration: the \
         controller refused to publish the current one, and its log names the failed check"
    )
}

/// Condition reason for a route whose generated configuration the publication
/// gate took out of service on its own.
pub(crate) const ROUTE_CONFIGURATION_REFUSED_REASON: &str = "RouteConfigurationRefused";

/// Why requests of a route are refused although it was translated. Like
/// [`namespace_held_detail`], it leaves the failed check to the log: the
/// configuration can combine rules of several routes.
pub(crate) const ROUTE_CONFIGURATION_REFUSED_DETAIL: &str = "requests for at least one of \
     its hosts and paths are answered with 500, because the configuration generated for them, \
     from this route and any other route that shares them, failed a data-plane check; the \
     controller log names the check";

/// Whether data planes serve what a Gateway or ListenerSet currently declares,
/// and the `Programmed=False` reason when they do not.
struct GatewayServingState {
    ready: bool,
    reason: &'static str,
    detail: String,
}

impl GatewayServingState {
    /// `namespace` is the one whose snapshot carries the listeners.
    fn new(data_plane_ready: bool, held_namespaces: &BTreeSet<String>, namespace: &str) -> Self {
        if !data_plane_ready {
            Self {
                ready: false,
                reason: "DataPlaneNotReady",
                detail: "the serving Ferrum data plane is not ready".to_string(),
            }
        } else if held_namespaces.contains(namespace) {
            Self::held(namespace)
        } else {
            Self {
                ready: true,
                reason: "Programmed",
                detail: String::new(),
            }
        }
    }

    fn held(namespace: &str) -> Self {
        Self {
            ready: false,
            reason: NAMESPACE_HELD_REASON,
            detail: namespace_held_detail(namespace),
        }
    }

    /// The `Programmed=False` message for an accepted `subject`.
    fn not_ready_message(&self, subject: &str) -> String {
        format!("Ferrum accepted this {subject}, but {}", self.detail)
    }
}

/// Named-or-wildcard allow set for one ReferenceGrant `(from × to kind)` cell.
///
/// Built once per reconcile; lookups are allocation-free (#2397).
#[derive(Default)]
struct ReferenceGrantNameAllow<'a> {
    wildcard: bool,
    names: HashSet<&'a str>,
}

impl<'a> ReferenceGrantNameAllow<'a> {
    fn insert(&mut self, to_name: Option<&'a str>) {
        match to_name {
            None => {
                self.wildcard = true;
                self.names.clear();
            }
            Some(name) if !self.wildcard => {
                self.names.insert(name);
            }
            Some(_) => {}
        }
    }

    fn allows(&self, to_name: Option<&str>) -> bool {
        if self.wildcard {
            return true;
        }
        to_name.is_some_and(|name| self.names.contains(name))
    }
}

/// `(from_namespace, from_group, from_kind)` ReferenceGrant source key.
type ReferenceGrantFromKey<'a> = (&'a str, &'a str, &'a str);
/// `(to_group, to_kind)` ReferenceGrant destination kind key.
type ReferenceGrantToKey<'a> = (&'a str, &'a str);
/// Named/wildcard allows keyed by destination group+kind.
type ReferenceGrantToAllows<'a> = HashMap<ReferenceGrantToKey<'a>, ReferenceGrantNameAllow<'a>>;
/// Destination allows keyed by grant `from` identity.
type ReferenceGrantFromAllows<'a> = HashMap<ReferenceGrantFromKey<'a>, ReferenceGrantToAllows<'a>>;
/// Full permission map keyed by grant target namespace.
type ReferenceGrantEntries<'a> = HashMap<&'a str, ReferenceGrantFromAllows<'a>>;

/// Immutable per-reconcile ReferenceGrant permission index.
///
/// Every valid `from × to` combination is recorded once under the grant's
/// target namespace. Lookups are O(1)-average and borrow `&str` keys — never
/// scan or reparse grant objects per certificate/backend reference (#2397).
#[derive(Default)]
struct ReferenceGrantPermissionIndex<'a> {
    /// to_namespace → from × to permission cells
    entries: ReferenceGrantEntries<'a>,
}

/// Borrowed lookup key for one ReferenceGrant from×to permission check.
struct ReferenceGrantAllowQuery<'a> {
    from_namespace: &'a str,
    from_group: &'a str,
    from_kind: &'a str,
    to_namespace: &'a str,
    to_group: &'a str,
    to_kind: &'a str,
    to_name: Option<&'a str>,
}

impl<'a> ReferenceGrantPermissionIndex<'a> {
    fn ingest(&mut self, grant: &'a K8sObject) {
        // Same whole-object parser as canonical `collect_reference_grant`: any
        // malformed present from/to entry grants nothing from this object
        // (including malformed from when `to` is absent/non-array).
        let Ok(permissions) = parse_reference_grant_permissions(grant) else {
            return;
        };
        let to_namespace = grant.metadata.namespace.as_str();
        for permission in permissions {
            self.entries
                .entry(to_namespace)
                .or_default()
                .entry((
                    permission.from_namespace,
                    permission.from_group,
                    permission.from_kind,
                ))
                .or_default()
                .entry((permission.to_group, permission.to_kind))
                .or_default()
                .insert(permission.to_name);
        }
    }

    fn allows(&self, query: &ReferenceGrantAllowQuery<'_>) -> bool {
        self.entries
            .get(query.to_namespace)
            .and_then(|by_from| {
                by_from.get(&(query.from_namespace, query.from_group, query.from_kind))
            })
            .and_then(|by_to| by_to.get(&(query.to_group, query.to_kind)))
            .is_some_and(|allow| allow.allows(query.to_name))
    }
}

/// Immutable per-reconcile indexes for Gateway API status planning.
struct GatewayApiStatusIndexes<'a> {
    gateways_by_ns_name: HashMap<(&'a str, &'a str), &'a K8sObject>,
    managed_gateways: HashSet<(&'a str, &'a str)>,
    listenersets_by_ns_name: HashMap<(&'a str, &'a str), &'a K8sObject>,
    /// ListenerSets whose parentRef selects a Ferrum-managed Gateway.
    listenersets_on_managed_gateways: HashSet<(&'a str, &'a str)>,
    /// ListenerSets rejected by their parent Gateway's allowedListeners policy.
    listenersets_not_allowed: HashSet<(&'a str, &'a str)>,
    secrets_by_ns_name: HashMap<(&'a str, &'a str), &'a K8sObject>,
    services_by_ns_name: HashMap<(&'a str, &'a str), &'a K8sObject>,
    service_imports_by_ns_name: HashMap<(&'a str, &'a str), &'a K8sObject>,
    namespaces_by_name: HashMap<&'a str, &'a K8sObject>,
    /// Routes that parentRef a Gateway, keyed by `(gateway_ns, gateway_name)`.
    /// Built once so attachedRoutes and listener evaluation never rescan the
    /// full snapshot per listener (#2397).
    routes_by_gateway: HashMap<(&'a str, &'a str), Vec<&'a K8sObject>>,
    /// Routes that parentRef a ListenerSet, keyed by `(ns, name)`.
    routes_by_listenerset: HashMap<(&'a str, &'a str), Vec<&'a K8sObject>>,
    /// Precomputed ReferenceGrant from×to permissions (not raw grant vectors).
    reference_grant_permissions: ReferenceGrantPermissionIndex<'a>,
    has_any_service: bool,
    conflicts_by_loser: HashMap<K8sResourceKey, Vec<&'a GatewayApiRouteConflict>>,
    /// Backend Services `(namespace, name)` that a managed Gateway actually
    /// carries traffic to.
    ///
    /// This scopes Ferrum's `BackendTLSPolicy` status responsibility. Membership
    /// requires a route that **materialized** on a parentRef targeting a managed
    /// Gateway, not merely a route that names one: a parentRef rejected by the
    /// Gateway's `allowedRoutes`, or one that produced no live configuration,
    /// must not make Ferrum claim the policy is effective anywhere.
    effective_backend_services: HashSet<(&'a str, &'a str)>,
    /// The translation's EndpointSlice attribution verdicts, so `ResolvedRefs`
    /// reports exactly the backendRefs translation refused.
    endpoint_slices: &'a crate::config_sources::k8s::backend_ref::EndpointSliceGuard,
}

impl<'a> GatewayApiStatusIndexes<'a> {
    fn build(
        objects: &'a [K8sObject],
        route_conflicts: &'a [GatewayApiRouteConflict],
        materialized_route_parents: &HashSet<GatewayApiMaterializedRouteParent>,
        translation: &'a crate::config_sources::k8s::K8sTranslation,
    ) -> Self {
        let mut gateway_classes_by_name = HashMap::new();
        let mut gateways_by_ns_name = HashMap::new();
        let mut listenersets_by_ns_name = HashMap::new();
        let mut secrets_by_ns_name = HashMap::new();
        let mut services_by_ns_name = HashMap::new();
        let mut service_imports_by_ns_name = HashMap::new();
        let mut namespaces_by_name = HashMap::new();
        let mut routes_by_gateway: HashMap<(&str, &str), Vec<&K8sObject>> = HashMap::new();
        let mut routes_by_listenerset: HashMap<(&str, &str), Vec<&K8sObject>> = HashMap::new();
        let mut reference_grant_permissions = ReferenceGrantPermissionIndex::default();
        let mut has_any_service = false;

        for object in objects {
            match object.kind.as_str() {
                "GatewayClass" => {
                    gateway_classes_by_name.insert(object.metadata.name.as_str(), object);
                }
                "Gateway" => {
                    gateways_by_ns_name.insert(
                        (
                            object.metadata.namespace.as_str(),
                            object.metadata.name.as_str(),
                        ),
                        object,
                    );
                }
                "ListenerSet" => {
                    listenersets_by_ns_name.insert(
                        (
                            object.metadata.namespace.as_str(),
                            object.metadata.name.as_str(),
                        ),
                        object,
                    );
                }
                "Secret" => {
                    secrets_by_ns_name.insert(
                        (
                            object.metadata.namespace.as_str(),
                            object.metadata.name.as_str(),
                        ),
                        object,
                    );
                }
                "Service" => {
                    has_any_service = true;
                    services_by_ns_name.insert(
                        (
                            object.metadata.namespace.as_str(),
                            object.metadata.name.as_str(),
                        ),
                        object,
                    );
                }
                "ServiceImport"
                    if crate::config_sources::k8s::backend_ref::is_service_import_object(
                        object,
                    ) =>
                {
                    service_imports_by_ns_name.insert(
                        (
                            object.metadata.namespace.as_str(),
                            object.metadata.name.as_str(),
                        ),
                        object,
                    );
                }
                "Namespace" => {
                    namespaces_by_name.insert(object.metadata.name.as_str(), object);
                }
                "ReferenceGrant" => {
                    reference_grant_permissions.ingest(object);
                }
                "HTTPRoute" | "GRPCRoute" | "TCPRoute" | "TLSRoute" | "UDPRoute" => {
                    let mut seen_gateway_parents = HashSet::new();
                    let mut seen_listenerset_parents = HashSet::new();
                    for parent_ref in route_parent_refs_borrowed(object) {
                        if let Some((namespace, name)) =
                            parent_ref_gateway_target(object, parent_ref)
                            && seen_gateway_parents.insert((namespace, name))
                        {
                            routes_by_gateway
                                .entry((namespace, name))
                                .or_default()
                                .push(object);
                        }
                        if let Some((namespace, name)) =
                            parent_ref_listenerset_target(object, parent_ref)
                            && seen_listenerset_parents.insert((namespace, name))
                        {
                            routes_by_listenerset
                                .entry((namespace, name))
                                .or_default()
                                .push(object);
                        }
                    }
                }
                _ => {}
            }
        }

        let mut managed_gateways = HashSet::new();
        for ((namespace, name), gateway) in &gateways_by_ns_name {
            if gateway_is_managed_by_ferrum_indexed(gateway, &gateway_classes_by_name) {
                managed_gateways.insert((*namespace, *name));
            }
        }

        let mut listenersets_on_managed_gateways = HashSet::new();
        let mut listenersets_not_allowed = HashSet::new();
        for status in &translation.listenerset_statuses {
            if !status.accepted && status.accepted_reason == "NotAllowed" {
                listenersets_not_allowed.insert((
                    status.resource.namespace.as_str(),
                    status.resource.name.as_str(),
                ));
            }
        }
        for ((namespace, name), listenerset) in &listenersets_by_ns_name {
            if let Some(parent_ref) = listenerset.spec.get("parentRef") {
                let group = parent_ref
                    .get("group")
                    .and_then(Value::as_str)
                    .unwrap_or("gateway.networking.k8s.io");
                let kind = parent_ref
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("Gateway");
                let Some(parent_name) = parent_ref.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if group != "gateway.networking.k8s.io" || kind != "Gateway" {
                    continue;
                }
                let parent_namespace = parent_ref
                    .get("namespace")
                    .and_then(Value::as_str)
                    .unwrap_or(namespace);
                if managed_gateways.contains(&(parent_namespace, parent_name)) {
                    listenersets_on_managed_gateways.insert((*namespace, *name));
                }
            }
        }

        let mut conflicts_by_loser: HashMap<K8sResourceKey, Vec<&GatewayApiRouteConflict>> =
            HashMap::new();
        for conflict in route_conflicts {
            conflicts_by_loser
                .entry(conflict.loser.clone())
                .or_default()
                .push(conflict);
        }

        // Backend Services a managed Gateway effectively routes to. A route
        // only counts through a parentRef the translator actually materialized,
        // so a parentRef the Gateway's listeners rejected — or one that emitted
        // no configuration — never widens Ferrum's policy-status scope.
        let mut effective_backend_services: HashSet<(&str, &str)> = HashSet::new();
        for object in objects {
            if !matches!(object.kind.as_str(), "HTTPRoute" | "GRPCRoute") {
                continue;
            }
            let route_key = K8sResourceKey::from_object(object);
            let attached = route_parent_refs_borrowed(object).iter().any(|parent_ref| {
                let targets_managed = parent_ref_gateway_target(object, parent_ref)
                    .is_some_and(|target| managed_gateways.contains(&target))
                    || parent_ref_listenerset_target(object, parent_ref)
                        .is_some_and(|target| listenersets_on_managed_gateways.contains(&target));
                targets_managed
                    && materialized_route_parents.contains(&GatewayApiMaterializedRouteParent {
                        route: route_key.clone(),
                        parent_ref: route_parent_ref_key(object, parent_ref),
                    })
            });
            if !attached {
                continue;
            }
            effective_backend_services.extend(route_backend_service_targets(object));
        }

        Self {
            gateways_by_ns_name,
            managed_gateways,
            listenersets_by_ns_name,
            listenersets_on_managed_gateways,
            listenersets_not_allowed,
            secrets_by_ns_name,
            services_by_ns_name,
            service_imports_by_ns_name,
            namespaces_by_name,
            routes_by_gateway,
            routes_by_listenerset,
            reference_grant_permissions,
            has_any_service,
            conflicts_by_loser,
            effective_backend_services,
            endpoint_slices: &translation.endpoint_slices,
        }
    }
}

/// Backend Service `(namespace, name)` targets named by an HTTP-family route.
///
/// Mirrors [`route_unresolved_backend_ref`]'s traversal: core-group
/// `Service` kind only, zero-weight refs skipped (they receive no traffic, so a
/// policy on them is not effective for this Gateway).
fn route_backend_service_targets(route: &K8sObject) -> Vec<(&str, &str)> {
    route
        .spec
        .get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|rule| rule.get("backendRefs").and_then(Value::as_array))
        .flatten()
        .filter(|backend_ref| backend_ref.get("weight").and_then(Value::as_u64) != Some(0))
        .filter(|backend_ref| {
            let group = backend_ref
                .get("group")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let kind = backend_ref
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("Service");
            group.is_empty() && kind == "Service"
        })
        .filter_map(|backend_ref| {
            let name = backend_ref.get("name").and_then(Value::as_str)?;
            let namespace = backend_ref
                .get("namespace")
                .and_then(Value::as_str)
                .unwrap_or(route.metadata.namespace.as_str());
            Some((namespace, name))
        })
        .collect()
}

fn gateway_is_managed_by_ferrum_indexed(
    gateway: &K8sObject,
    gateway_classes_by_name: &HashMap<&str, &K8sObject>,
) -> bool {
    GatewayClassAuthority::for_gateway(gateway, |class_name| {
        gateway_classes_by_name
            .get(class_name)
            .copied()
            .map(GatewayClassAuthority::from_gateway_class)
    })
    .is_ferrum_owned()
}

pub fn plan_gateway_api_status_updates(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
    route_conflicts: &[GatewayApiRouteConflict],
) -> Vec<GatewayApiStatusUpdate> {
    plan_gateway_api_status_updates_with_context(
        objects,
        options,
        route_conflicts,
        GatewayApiStatusContext::default(),
    )
}

pub fn plan_gateway_api_status_updates_with_context(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
    route_conflicts: &[GatewayApiRouteConflict],
    status_context: GatewayApiStatusContext,
) -> Vec<GatewayApiStatusUpdate> {
    let Some((translation, errors)) =
        translate_k8s_objects_collecting_skips(objects, options.clone())
    else {
        return Vec::new();
    };
    plan_gateway_api_status_updates_budgeted(
        objects,
        options,
        route_conflicts,
        status_context,
        &StatusTranslationReuse::from_owned(translation, errors),
        StatusPlanBudget::unlimited(0),
    )
    .updates
}

/// Plan Gateway API status updates from the published translation of `objects`,
/// with shared indexes and a fair work budget applied *before* expensive
/// per-object computation.
pub fn plan_gateway_api_status_updates_budgeted(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
    route_conflicts: &[GatewayApiRouteConflict],
    status_context: GatewayApiStatusContext,
    reuse: &StatusTranslationReuse,
    budget: StatusPlanBudget,
) -> GatewayApiStatusPlanOutcome {
    let plan_started = std::time::Instant::now();
    let conflict_context = gateway_api_status_conflict_context(objects, options.clone());
    let backend_lb_conflict_losers = backend_lb_policy_conflict_losers(objects, &options);

    let conflict_elapsed = plan_started.elapsed();
    let indexing_started = std::time::Instant::now();

    // Built after translation: policy-status scoping needs the materialized
    // route→parentRef records, which only exist once translation has run.
    let indexes = GatewayApiStatusIndexes::build(
        objects,
        route_conflicts,
        &reuse.translation.materialized_route_parents,
        &reuse.translation,
    );

    let mut eligible: Vec<&K8sObject> = objects
        .iter()
        .filter(|object| is_status_kind(&object.kind))
        .filter(|object| status_candidate_is_eligible(object, &indexes))
        .collect();
    eligible.sort_by(|left, right| {
        (
            left.kind.as_str(),
            left.metadata.namespace.as_str(),
            left.metadata.name.as_str(),
        )
            .cmp(&(
                right.kind.as_str(),
                right.metadata.namespace.as_str(),
                right.metadata.name.as_str(),
            ))
    });

    let indexing_elapsed = indexing_started.elapsed();
    let window_started = std::time::Instant::now();
    let window = select_fair_work_window(eligible.len(), budget);
    let mut updates = Vec::new();
    for (_, object) in fair_work_window_iter(&eligible, window) {
        // Materialize borrowed parent-ref slices only for the selected window.
        let managed_parent_refs = if route_status_kind(&object.kind) {
            managed_route_parent_refs_indexed(object, &indexes)
        } else {
            Vec::new()
        };
        let resource_key = K8sResourceKey::from_object(object);
        let managed_parent_ref_keys: HashSet<String> = managed_parent_refs
            .iter()
            .map(|parent_ref| route_parent_ref_key(object, parent_ref))
            .collect();
        let object_conflicts: Vec<&GatewayApiRouteConflict> = indexes
            .conflicts_by_loser
            .get(&resource_key)
            .into_iter()
            .flatten()
            .copied()
            .filter(|conflict| {
                managed_parent_ref_keys.is_empty()
                    || managed_parent_ref_keys.contains(&conflict.key.parent_ref)
            })
            .collect();
        let route_keys = if route_status_kind(&object.kind) {
            gateway_api_route_conflict_keys_with_acc(object, &conflict_context)
                .into_iter()
                .filter(|key| managed_parent_ref_keys.contains(&key.parent_ref))
                .collect()
        } else {
            Vec::new()
        };
        let translation_result = reuse.result_for(object);
        let status = desired_status_for_object(
            object,
            &DesiredStatusForObject {
                indexes: &indexes,
                status_context: &status_context,
                translation_result,
                reuse,
                route_conflicts: &object_conflicts,
                route_keys: &route_keys,
                managed_parent_refs: &managed_parent_refs,
                backend_lb_conflict_losers: &backend_lb_conflict_losers,
            },
        );
        if status == object.status {
            continue;
        }
        updates.push(GatewayApiStatusUpdate {
            api_version: object.api_version.clone(),
            kind: object.kind.clone(),
            namespace: object.metadata.namespace.clone(),
            name: object.metadata.name.clone(),
            status,
            patch_gateway_addresses: object.kind == "Gateway"
                && status_context.status_address.is_some(),
            patch_gateway_listeners: object.kind == "Gateway",
        });
    }

    tracing::debug!(
        objects = objects.len(),
        conflict_us = conflict_elapsed.as_micros() as u64,
        indexing_us = indexing_elapsed.as_micros() as u64,
        window_us = window_started.elapsed().as_micros() as u64,
        total_us = plan_started.elapsed().as_micros() as u64,
        "Gateway API status planning phase timings"
    );
    GatewayApiStatusPlanOutcome {
        updates,
        next_cursor: window.next_cursor,
        eligible_candidates: eligible.len(),
        planned_candidates: window.take,
    }
}

/// Borrowed inputs for one object's desired Gateway API status.
///
/// References only — no hot-path clones of the snapshot, indexes, or
/// translation reuse result (#2397).
struct DesiredStatusForObject<'a> {
    indexes: &'a GatewayApiStatusIndexes<'a>,
    status_context: &'a GatewayApiStatusContext,
    translation_result: Result<&'a K8sTranslation, &'a K8sTranslateError>,
    reuse: &'a StatusTranslationReuse,
    route_conflicts: &'a [&'a GatewayApiRouteConflict],
    route_keys: &'a [GatewayApiRouteConflictKey],
    managed_parent_refs: &'a [&'a Value],
    backend_lb_conflict_losers: &'a HashSet<K8sResourceKey>,
}

fn desired_status_for_object(object: &K8sObject, ctx: &DesiredStatusForObject<'_>) -> Value {
    if object.kind == "GatewayClass" {
        return gateway_class_status(object);
    }

    match object.kind.as_str() {
        "Gateway" => gateway_status(
            object,
            ctx.indexes,
            ctx.translation_result,
            ctx.status_context,
            &ctx.reuse.held_namespaces,
        ),
        "HTTPRoute" | "GRPCRoute" | "TCPRoute" | "TLSRoute" | "UDPRoute" => route_status(
            object,
            ctx.indexes,
            ctx.translation_result,
            ctx.reuse,
            ctx.managed_parent_refs,
            ctx.route_conflicts,
            ctx.route_keys,
        ),
        "BackendTLSPolicy" => backend_tls_policy_status(object, ctx.translation_result),
        "UDPResponseAmplificationPolicy" => {
            udp_amplification_policy_status(object, ctx.translation_result)
        }
        "BackendLBPolicy" | "XBackendTrafficPolicy" => {
            let conflicted = ctx
                .backend_lb_conflict_losers
                .contains(&K8sResourceKey::from_object(object));
            backend_lb_policy_status(object, conflicted)
        }
        "ListenerSet" => listenerset_status(
            object,
            ctx.indexes,
            ctx.translation_result,
            ctx.status_context,
            ctx.reuse,
        ),
        _ => Value::Object(Default::default()),
    }
}

/// Desired `status.ancestors` for one `BackendTLSPolicy`.
///
/// Ferrum's ancestor is the **targeted Service**, not the managed Gateways that
/// route to it. See `backend_tls_policy::policy_status_ancestor_services` for
/// why that is exact here: nothing on the overlay or verdict path takes a
/// Gateway as input, so the conditions cannot vary per Gateway. It also bounds
/// Ferrum's own contribution at one entry, so no number of Gateways can push
/// `status.ancestors` toward the MaxItems=16 ceiling.
///
/// The remaining way to reach the ceiling is third-party controllers filling
/// it. Gateway API forbids adding an entry then, so Ferrum publishes none.
/// This status-output constraint does not affect data-plane translation.
fn backend_tls_policy_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
) -> Value {
    let policy_key = K8sResourceKey::from_object(object);
    let outcome = match result {
        Ok(translation) => translation
            .backend_tls_policy_statuses
            .iter()
            .find(|entry| entry.policy == policy_key),
        Err(_) => None,
    };

    let ancestors_set = policy_status_ancestor_services(object);
    let verdict = policy_condition_verdict(result, outcome);

    let existing_ancestors = object.status.get("ancestors");
    let mut ancestors = retained_non_ferrum_status_entries(&object.status, "ancestors");
    // Capacity is measured over the retained third-party entries only.
    // All-or-nothing: a partial write would be the silent truncation the spec
    // forbids.
    let representable = ancestors_set.len() <= policy_status_ancestor_capacity(&object.status);
    debug_assert_eq!(
        policy_status_ancestor_capacity(&object.status),
        MAX_POLICY_ANCESTORS.saturating_sub(ancestors.len()),
        "policy ancestor capacity must be measured over the same retained entries"
    );
    if representable {
        for (service_namespace, service_name) in ancestors_set {
            let ancestor_ref = json!({
                "group": "",
                "kind": "Service",
                "namespace": service_namespace,
                "name": service_name,
            });
            let existing_conditions =
                existing_ancestor_conditions(existing_ancestors, object, &ancestor_ref);
            let conditions = vec![
                condition_at(
                    object,
                    existing_conditions,
                    "Accepted",
                    verdict.accepted,
                    &verdict.accepted_reason,
                    &verdict.accepted_message,
                ),
                condition_at(
                    object,
                    existing_conditions,
                    "ResolvedRefs",
                    verdict.resolved_refs,
                    &verdict.resolved_refs_reason,
                    &verdict.resolved_refs_message,
                ),
            ];
            let conditions = merge_condition_entries(existing_conditions, conditions);
            ancestors.push(json!({
                "ancestorRef": ancestor_ref,
                "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME,
                "conditions": conditions,
            }));
        }
    }

    let mut status = object.status.clone();
    ensure_status_object(&mut status).insert("ancestors".to_string(), Value::Array(ancestors));
    status
}

/// Desired `status.ancestors` for one Ferrum `UDPResponseAmplificationPolicy`.
fn udp_amplification_policy_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
) -> Value {
    let policy_key = K8sResourceKey::from_object(object);
    let outcome = match result {
        Ok(translation) => translation
            .udp_amplification_policy_statuses
            .iter()
            .find(|entry| entry.policy == policy_key),
        Err(_) => None,
    };

    let existing_ancestors = object.status.get("ancestors");
    let mut ancestors = retained_non_ferrum_status_entries(&object.status, "ancestors");
    let ancestor_refs: Vec<(String, String, String, Option<String>)> = outcome
        .map(|entry| {
            entry
                .ancestors
                .iter()
                .map(|ancestor| {
                    (
                        ancestor.kind.clone(),
                        ancestor.namespace.clone(),
                        ancestor.name.clone(),
                        ancestor.section_name.clone(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let representable = ancestor_refs.len() <= policy_status_ancestor_capacity(&object.status);
    if representable {
        let accepted = outcome.map(|entry| entry.accepted).unwrap_or(false);
        let accepted_reason = outcome
            .map(|entry| entry.accepted_reason.as_str())
            .unwrap_or("Invalid");
        let accepted_message = outcome
            .map(|entry| entry.accepted_message.as_str())
            .unwrap_or("Ferrum did not evaluate this UDPResponseAmplificationPolicy in the translated configuration scope");
        let resolved_refs = outcome.map(|entry| entry.resolved_refs).unwrap_or(false);
        let resolved_refs_reason = outcome
            .map(|entry| entry.resolved_refs_reason.as_str())
            .unwrap_or("Invalid");
        let resolved_refs_message = outcome
            .map(|entry| entry.resolved_refs_message.as_str())
            .unwrap_or(accepted_message);
        for (kind, namespace, name, section_name) in ancestor_refs {
            let mut ancestor_ref = json!({
                "group": "gateway.networking.k8s.io",
                "kind": kind,
                "namespace": namespace,
                "name": name,
            });
            if let Some(section) = section_name
                && let Value::Object(map) = &mut ancestor_ref
            {
                map.insert("sectionName".to_string(), Value::String(section));
            }
            let existing_conditions =
                existing_ancestor_conditions(existing_ancestors, object, &ancestor_ref);
            let conditions = vec![
                condition_at(
                    object,
                    existing_conditions,
                    "Accepted",
                    accepted,
                    accepted_reason,
                    accepted_message,
                ),
                condition_at(
                    object,
                    existing_conditions,
                    "ResolvedRefs",
                    resolved_refs,
                    resolved_refs_reason,
                    resolved_refs_message,
                ),
            ];
            let conditions = merge_condition_entries(existing_conditions, conditions);
            ancestors.push(json!({
                "ancestorRef": ancestor_ref,
                "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME,
                "conditions": conditions,
            }));
        }
    }

    let mut status = object.status.clone();
    ensure_status_object(&mut status).insert("ancestors".to_string(), Value::Array(ancestors));
    status
}

/// The two Ferrum-authored policy conditions for one `BackendTLSPolicy`.
struct PolicyConditionVerdict {
    accepted: bool,
    accepted_reason: String,
    accepted_message: String,
    resolved_refs: bool,
    resolved_refs_reason: String,
    resolved_refs_message: String,
}

const POLICY_REFS_OK: &str = "All BackendTLSPolicy references accepted by Ferrum";

fn policy_condition_verdict(
    result: Result<&K8sTranslation, &K8sTranslateError>,
    outcome: Option<&GatewayApiBackendTlsPolicyStatus>,
) -> PolicyConditionVerdict {
    match (result, outcome) {
        (Err(error), _) => {
            let message = format!("Ferrum rejected this BackendTLSPolicy: {error}");
            PolicyConditionVerdict {
                accepted: false,
                accepted_reason: "Invalid".to_string(),
                accepted_message: message.clone(),
                resolved_refs: false,
                resolved_refs_reason: "Invalid".to_string(),
                resolved_refs_message: message,
            }
        }
        (Ok(_), Some(outcome)) => PolicyConditionVerdict {
            accepted: outcome.accepted,
            accepted_reason: outcome.accepted_reason.clone(),
            accepted_message: outcome.accepted_message.clone(),
            resolved_refs: outcome.resolved_refs,
            resolved_refs_reason: outcome.resolved_refs_reason.clone(),
            resolved_refs_message: outcome.resolved_refs_message.clone(),
        },
        // The snapshot translated, but this policy produced no outcome — it was
        // filtered out of the translated configuration scope. Report it as not
        // accepted rather than silently claiming success.
        (Ok(_), None) => PolicyConditionVerdict {
            accepted: false,
            accepted_reason: "Invalid".to_string(),
            accepted_message: NOT_EVALUATED_MESSAGE.to_string(),
            resolved_refs: true,
            resolved_refs_reason: "ResolvedRefs".to_string(),
            resolved_refs_message: POLICY_REFS_OK.to_string(),
        },
    }
}

const NOT_EVALUATED_MESSAGE: &str =
    "Ferrum did not evaluate this BackendTLSPolicy in the translated configuration scope";

/// Whether a managed Gateway effectively carries traffic to this Service.
///
/// Deliberately a scan rather than a hash lookup: the set members borrow the
/// snapshot, while a caller's Service name may borrow the translation instead,
/// and the two lifetimes are unrelated. The set holds one entry per distinct
/// routed backend Service and this runs only per policy target inside the
/// already-budgeted status window.
fn service_is_effectively_routed(
    indexes: &GatewayApiStatusIndexes<'_>,
    namespace: &str,
    name: &str,
) -> bool {
    indexes
        .effective_backend_services
        .iter()
        .any(|(entry_namespace, entry_name)| *entry_namespace == namespace && *entry_name == name)
}

fn existing_ancestor_conditions<'a>(
    existing_ancestors: Option<&'a Value>,
    object: &K8sObject,
    ancestor_ref: &Value,
) -> Option<&'a [Value]> {
    let key = route_parent_ref_key(object, ancestor_ref);
    existing_ancestors
        .and_then(Value::as_array)
        .and_then(|ancestors| {
            ancestors.iter().find(|ancestor| {
                ancestor.get("controllerName").and_then(Value::as_str)
                    == Some(FERRUM_GATEWAY_CONTROLLER_NAME)
                    && ancestor.get("ancestorRef").is_some_and(|existing_ref| {
                        route_parent_ref_key(object, existing_ref) == key
                    })
            })
        })
        .and_then(|ancestor| ancestor.get("conditions"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
}

fn gateway_class_status(object: &K8sObject) -> Value {
    let conditions = vec![
        condition(
            object,
            &object.status,
            "Accepted",
            true,
            "Accepted",
            "Ferrum accepted this GatewayClass",
        ),
        condition(
            object,
            &object.status,
            "SupportedVersion",
            true,
            "SupportedVersion",
            "Ferrum supports Gateway API v1",
        ),
    ];

    let mut status = object.status.clone();
    merge_status_conditions(&mut status, &["Accepted", "SupportedVersion"], conditions);
    status
}

#[derive(Debug, Clone, Copy)]
struct ListenerReferenceStatus {
    resolved: bool,
    reason: &'static str,
    message: &'static str,
}

#[derive(Debug, Clone)]
struct ListenerRouteKindStatus {
    protocol_supported: bool,
    route_kinds_valid: bool,
    supported_kinds: Vec<Value>,
}

impl ListenerReferenceStatus {
    const RESOLVED: Self = Self {
        resolved: true,
        reason: "ResolvedRefs",
        message: "All listener references accepted by Ferrum",
    };

    const REF_NOT_PERMITTED: Self = Self {
        resolved: false,
        reason: "RefNotPermitted",
        message: "Ferrum could not resolve this listener because a cross-namespace reference is not permitted",
    };

    const INVALID_CERTIFICATE_REF: Self = Self {
        resolved: false,
        reason: "InvalidCertificateRef",
        message: "Ferrum could not resolve this listener certificateRef",
    };
}

fn gateway_reference_status(
    gateway: &K8sObject,
    indexes: &GatewayApiStatusIndexes<'_>,
) -> ListenerReferenceStatus {
    gateway
        .spec
        .get("listeners")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|listener| listener_reference_status(gateway, listener, indexes))
        .find(|status| !status.resolved)
        .unwrap_or(ListenerReferenceStatus::RESOLVED)
}

fn listener_reference_status(
    parent: &K8sObject,
    listener: &Value,
    indexes: &GatewayApiStatusIndexes<'_>,
) -> ListenerReferenceStatus {
    let certificate_refs = listener
        .get("tls")
        .and_then(|tls| tls.get("certificateRefs"))
        .and_then(Value::as_array);
    if listener_is_terminating_tls(listener) && certificate_refs.is_none_or(|refs| refs.is_empty())
    {
        return ListenerReferenceStatus::INVALID_CERTIFICATE_REF;
    }
    let Some(certificate_refs) = certificate_refs else {
        return ListenerReferenceStatus::RESOLVED;
    };

    // ReferenceGrants are never inherited across Gateway ↔ ListenerSet.
    let from_kind = match parent.kind.as_str() {
        "ListenerSet" => "ListenerSet",
        _ => "Gateway",
    };

    for certificate_ref in certificate_refs {
        let group = certificate_ref
            .get("group")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let kind = certificate_ref
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("Secret");
        let Some(name) = certificate_ref.get("name").and_then(Value::as_str) else {
            return ListenerReferenceStatus::INVALID_CERTIFICATE_REF;
        };
        if !group.is_empty() || kind != "Secret" {
            return ListenerReferenceStatus::INVALID_CERTIFICATE_REF;
        }
        let namespace = certificate_ref
            .get("namespace")
            .and_then(Value::as_str)
            .unwrap_or(&parent.metadata.namespace);
        if namespace != parent.metadata.namespace
            && !reference_grant_allows_secret_indexed(
                indexes,
                &parent.metadata.namespace,
                from_kind,
                namespace,
                name,
            )
        {
            return ListenerReferenceStatus::REF_NOT_PERMITTED;
        }
        let Some(secret) = indexes.secrets_by_ns_name.get(&(namespace, name)).copied() else {
            return ListenerReferenceStatus::INVALID_CERTIFICATE_REF;
        };
        if !secret_object_is_valid_tls_certificate(secret) {
            return ListenerReferenceStatus::INVALID_CERTIFICATE_REF;
        }
    }

    ListenerReferenceStatus::RESOLVED
}

fn listener_is_terminating_tls(listener: &Value) -> bool {
    let Some(protocol) = listener.get("protocol").and_then(Value::as_str) else {
        return false;
    };
    if !protocol.eq_ignore_ascii_case("HTTPS")
        && !protocol.eq_ignore_ascii_case("GRPCS")
        && !protocol.eq_ignore_ascii_case("TLS")
    {
        return false;
    }
    crate::config_sources::k8s::parse_tls_listener_mode(listener)
        == crate::config_sources::k8s::TlsListenerMode::Terminate
}

fn reference_grant_allows_secret_indexed(
    indexes: &GatewayApiStatusIndexes<'_>,
    from_namespace: &str,
    from_kind: &str,
    to_namespace: &str,
    secret_name: &str,
) -> bool {
    indexes
        .reference_grant_permissions
        .allows(&ReferenceGrantAllowQuery {
            from_namespace,
            from_group: "gateway.networking.k8s.io",
            from_kind,
            to_namespace,
            to_group: "",
            to_kind: "Secret",
            to_name: Some(secret_name),
        })
}

fn gateway_status(
    object: &K8sObject,
    indexes: &GatewayApiStatusIndexes<'_>,
    result: Result<&crate::config_sources::k8s::K8sTranslation, &K8sTranslateError>,
    status_context: &GatewayApiStatusContext,
    held_namespaces: &BTreeSet<String>,
) -> Value {
    let references = gateway_reference_status(object, indexes);
    let serving = GatewayServingState::new(
        status_context.data_plane_ready,
        held_namespaces,
        &object.metadata.namespace,
    );
    let not_ready_message = serving.not_ready_message("Gateway");
    let (accepted, materialized, resolved_refs, programmed, message) = match result {
        Ok(translation) => {
            let materialized = gateway_programmed(object, translation);
            (
                true,
                materialized,
                references.resolved,
                materialized && serving.ready && references.resolved,
                "Ferrum accepted this Gateway".to_string(),
            )
        }
        Err(error) => {
            let message = format!("Ferrum rejected this Gateway: {error}");
            (false, false, false, false, message)
        }
    };

    let conditions = vec![
        condition(
            object,
            &object.status,
            "Accepted",
            accepted,
            if accepted { "Accepted" } else { "Invalid" },
            &message,
        ),
        condition(
            object,
            &object.status,
            "ResolvedRefs",
            accepted && resolved_refs,
            if accepted && resolved_refs {
                "ResolvedRefs"
            } else if accepted {
                references.reason
            } else {
                "TranslationFailed"
            },
            if accepted && resolved_refs {
                "All Gateway references accepted by Ferrum"
            } else if accepted {
                references.message
            } else {
                &message
            },
        ),
        condition(
            object,
            &object.status,
            "Programmed",
            programmed,
            if programmed {
                "Programmed"
            } else if accepted && materialized && !resolved_refs {
                references.reason
            } else if accepted && materialized {
                serving.reason
            } else if accepted {
                "NoListeners"
            } else {
                "TranslationFailed"
            },
            if programmed {
                "Ferrum programmed this Gateway"
            } else if accepted && materialized && !resolved_refs {
                references.message
            } else if accepted && materialized {
                &not_ready_message
            } else if accepted {
                "Ferrum accepted this Gateway but found no materialized listeners"
            } else {
                &message
            },
        ),
        condition(
            object,
            &object.status,
            "Conflicted",
            false,
            "NoConflicts",
            "No Gateway API conflicts detected by Ferrum",
        ),
    ];

    let mut status = object.status.clone();
    merge_status_conditions(
        &mut status,
        &["Accepted", "ResolvedRefs", "Programmed", "Conflicted"],
        conditions,
    );
    if let Some(address) = status_context.status_address.as_deref() {
        ensure_status_object(&mut status).insert(
            "addresses".to_string(),
            Value::Array(vec![gateway_status_address(address)]),
        );
    }
    ensure_status_object(&mut status).insert(
        "listeners".to_string(),
        Value::Array(gateway_listener_statuses(
            object,
            indexes,
            result.ok(),
            accepted,
            &serving,
        )),
    );
    let attached_listener_sets = result
        .ok()
        .map(|translation| {
            translation
                .listenerset_statuses
                .iter()
                .filter(|status| {
                    status.attached
                        && status.parent_gateway.as_ref().is_some_and(|(ns, name)| {
                            ns == &object.metadata.namespace && name == &object.metadata.name
                        })
                })
                .count()
        })
        .unwrap_or(0);
    ensure_status_object(&mut status).insert(
        "attachedListenerSets".to_string(),
        Value::from(attached_listener_sets as u64),
    );
    status
}

fn listenerset_status(
    object: &K8sObject,
    indexes: &GatewayApiStatusIndexes<'_>,
    result: Result<&crate::config_sources::k8s::K8sTranslation, &K8sTranslateError>,
    status_context: &GatewayApiStatusContext,
    reuse: &StatusTranslationReuse,
) -> Value {
    let outcome = result.ok().and_then(|translation| {
        translation
            .listenerset_statuses
            .iter()
            .find(|status| status.resource.matches_object(object))
    });
    // ListenerSet listeners serve in their parent Gateway's namespace. Only the
    // Service that carries their port is in their own, and only a publication
    // refused as a whole holds it back.
    let parent_serving = GatewayServingState::new(
        status_context.data_plane_ready,
        &reuse.held_namespaces,
        outcome
            .and_then(|status| status.parent_gateway.as_ref())
            .map_or(object.metadata.namespace.as_str(), |(namespace, _)| {
                namespace.as_str()
            }),
    );
    let own_hold = GatewayServingState::held(&object.metadata.namespace);
    let serving = if parent_serving.ready && reuse.holds_listenerset_listener(object, None) {
        &own_hold
    } else {
        &parent_serving
    };
    let not_ready_message = serving.not_ready_message("ListenerSet");

    let (
        accepted,
        accepted_reason,
        accepted_message,
        programmed_base,
        programmed_reason,
        programmed_message,
    ) = match outcome {
        Some(status) => (
            status.accepted,
            status.accepted_reason.as_str(),
            status.accepted_message.as_str(),
            status.programmed,
            status.programmed_reason.as_str(),
            status.programmed_message.as_str(),
        ),
        None => (
            false,
            "Pending",
            "[ferrum-edge] Ferrum has not evaluated this ListenerSet yet",
            false,
            "Pending",
            "[ferrum-edge] Ferrum has not evaluated this ListenerSet yet",
        ),
    };

    let programmed = accepted && programmed_base && serving.ready;
    let (programmed_reason, programmed_message) = if programmed {
        ("Programmed", "Ferrum programmed this ListenerSet")
    } else if accepted && programmed_base {
        (serving.reason, not_ready_message.as_str())
    } else if accepted {
        (programmed_reason, programmed_message)
    } else {
        (accepted_reason, accepted_message)
    };

    let conditions = vec![
        condition(
            object,
            &object.status,
            "Accepted",
            accepted,
            accepted_reason,
            accepted_message,
        ),
        condition(
            object,
            &object.status,
            "Programmed",
            programmed,
            programmed_reason,
            programmed_message,
        ),
    ];

    let mut status = object.status.clone();
    merge_status_conditions(&mut status, &["Accepted", "Programmed"], conditions);
    ensure_status_object(&mut status).insert(
        "listeners".to_string(),
        Value::Array(listenerset_listener_statuses(
            object,
            indexes,
            accepted,
            &parent_serving,
            reuse,
            result.ok(),
        )),
    );
    status
}

fn listenerset_status_candidate_is_eligible(
    object: &K8sObject,
    indexes: &GatewayApiStatusIndexes<'_>,
) -> bool {
    let key = (
        object.metadata.namespace.as_str(),
        object.metadata.name.as_str(),
    );
    indexes.listenersets_on_managed_gateways.contains(&key)
        || has_ferrum_condition_status(&object.status)
}

fn has_ferrum_condition_status(status: &Value) -> bool {
    status
        .get("conditions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|condition| {
            // ListenerSet conditions carry no controllerName, and reasons such
            // as Accepted/Pending are shared across implementations. Only the
            // explicit message marker written by Ferrum proves ownership for a
            // stale-status cleanup after the parent stops being managed.
            condition
                .get("message")
                .and_then(Value::as_str)
                .is_some_and(|message| message.starts_with("[ferrum-edge] "))
        })
}

fn listenerset_listener_statuses(
    listenerset: &K8sObject,
    indexes: &GatewayApiStatusIndexes<'_>,
    listenerset_accepted: bool,
    parent_serving: &GatewayServingState,
    reuse: &StatusTranslationReuse,
    translation: Option<&crate::config_sources::k8s::K8sTranslation>,
) -> Vec<Value> {
    let own_hold = GatewayServingState::held(&listenerset.metadata.namespace);
    listenerset
        .spec
        .get("listeners")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        // Bound hostile oversized arrays even if translation already rejected them.
        .take(64)
        .map(|listener| {
            let references = listener_reference_status(listenerset, listener, indexes);
            let listener_name = listener
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| gateway_api_section_name_is_valid(name))
                .unwrap_or("");
            let existing_listener_conditions = if listener_name.is_empty() {
                None
            } else {
                existing_listener_status(listenerset, listener_name).and_then(existing_conditions)
            };
            let protocol = listener
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("");
            let route_kinds = listener_route_kind_status(protocol, listener);
            // The parent Gateway's unsupported `spec.tls.frontend` client
            // validation refuses this listener in translation; report it the
            // same way here. The parent is the one translation attached.
            let listener_validation_error =
                validate_listenerset_listener_entry(listener).err().or_else(|| {
                    let (parent_namespace, parent_name) = translation?
                        .listenerset_statuses
                        .iter()
                        .find(|status| status.resource.matches_object(listenerset))?
                        .parent_gateway
                        .as_ref()?;
                    let parent = indexes
                        .gateways_by_ns_name
                        .get(&(parent_namespace.as_str(), parent_name.as_str()))?;
                    gateway_frontend_client_validation_error(parent, listener)
                });
            let conflict_reason = translation.and_then(|translation| {
                translation
                    .listenerset_statuses
                    .iter()
                    .find(|status| status.resource.matches_object(listenerset))
                    .and_then(|status| {
                        status
                            .listener_conflicts
                            .iter()
                            .find(|(name, _)| name == listener_name)
                            .map(|(_, reason)| reason.as_str())
                    })
            });
            let conflicted = conflict_reason.is_some();
            // Keep Accepted / Programmed / Conflicted / ResolvedRefs separate:
            // conflicts do not rewrite reference resolution, and unresolved refs
            // do not by themselves flip Accepted.
            let spec_accepted = listenerset_accepted
                && route_kinds.protocol_supported
                && listener_validation_error.is_none();
            let accepted = spec_accepted && !conflicted;
            let resolved_refs =
                spec_accepted && references.resolved && route_kinds.route_kinds_valid;
            let materialized = translation.is_some_and(|translation| {
                translation
                    .listenerset_statuses
                    .iter()
                    .find(|status| status.resource.matches_object(listenerset))
                    .is_some_and(|status| {
                        status
                            .programmed_listeners
                            .iter()
                            .any(|name| name == listener_name)
                    })
            });
            let serving = if parent_serving.ready
                && reuse.holds_listenerset_listener(listenerset, Some(listener_name))
            {
                &own_hold
            } else {
                parent_serving
            };
            let not_ready_message = serving.not_ready_message("listener");
            let programmed = resolved_refs && materialized && serving.ready && !conflicted;
            let unresolved_reason = if !route_kinds.route_kinds_valid {
                "InvalidRouteKinds"
            } else {
                listenerset_resolved_refs_reason(references.reason)
            };
            let unresolved_message = if !route_kinds.route_kinds_valid {
                "Listener allowedRoutes.kinds contains route kinds Ferrum does not support for this listener protocol"
            } else {
                references.message
            };
            let accepted_reason = if conflicted {
                // ListenerEntry Accepted/Programmed use PortUnavailable when
                // a higher-precedence listener owns the port. Preserve the
                // specific HostnameConflict/ProtocolConflict reason only on
                // the orthogonal Conflicted condition.
                "PortUnavailable"
            } else if !listenerset_accepted {
                "Invalid"
            } else if !route_kinds.protocol_supported {
                "UnsupportedProtocol"
            } else if listener_validation_error.is_some() {
                "Invalid"
            } else {
                "Accepted"
            };
            let accepted_message = if conflicted {
                "Listener conflicts with a higher-precedence Gateway or ListenerSet listener"
            } else if !listenerset_accepted {
                "Ferrum did not accept this ListenerSet"
            } else if !route_kinds.protocol_supported {
                "Ferrum does not support this listener protocol"
            } else if let Some(error) = listener_validation_error.as_ref() {
                // Display uses static field+message only (no hostile input).
                listenerset_validation_status_message(error)
            } else {
                "Ferrum accepted this listener"
            };
            let conditions = vec![
                condition_at(
                    listenerset,
                    existing_listener_conditions,
                    "Accepted",
                    accepted,
                    accepted_reason,
                    accepted_message,
                ),
                condition_at(
                    listenerset,
                    existing_listener_conditions,
                    "ResolvedRefs",
                    resolved_refs,
                    if resolved_refs {
                        "ResolvedRefs"
                    } else if spec_accepted {
                        unresolved_reason
                    } else if listener_validation_error.is_some() {
                        "Invalid"
                    } else if !route_kinds.protocol_supported {
                        "UnsupportedProtocol"
                    } else {
                        "Invalid"
                    },
                    if resolved_refs {
                        "All listener references accepted by Ferrum"
                    } else if spec_accepted {
                        unresolved_message
                    } else if let Some(error) = listener_validation_error.as_ref() {
                        listenerset_validation_status_message(error)
                    } else {
                        "Ferrum could not resolve this listener"
                    },
                ),
                condition_at(
                    listenerset,
                    existing_listener_conditions,
                    "Programmed",
                    programmed,
                    if programmed {
                        "Programmed"
                    } else if conflicted {
                        "PortUnavailable"
                    } else if accepted && !resolved_refs {
                        unresolved_reason
                    } else if accepted && !materialized {
                        "Pending"
                    } else if accepted {
                        serving.reason
                    } else {
                        accepted_reason
                    },
                    if programmed {
                        "Ferrum programmed this listener"
                    } else if conflicted {
                        "Listener conflicts with a higher-precedence Gateway or ListenerSet listener"
                    } else if accepted && !resolved_refs {
                        unresolved_message
                    } else if accepted && !materialized {
                        "Ferrum accepted this listener but found no materialized listener"
                    } else if accepted {
                        &not_ready_message
                    } else {
                        accepted_message
                    },
                ),
                condition_at(
                    listenerset,
                    existing_listener_conditions,
                    "Conflicted",
                    conflicted,
                    if conflicted {
                        conflict_reason.unwrap_or("HostnameConflict")
                    } else {
                        "NoConflicts"
                    },
                    if conflicted {
                        "Listener conflicts with a higher-precedence Gateway or ListenerSet listener"
                    } else {
                        "No Gateway API listener conflicts detected by Ferrum"
                    },
                ),
            ];
            let status_name = if listener_name.is_empty() {
                "invalid"
            } else {
                listener_name
            };
            json!({
                "name": status_name,
                "attachedRoutes": if listener_name.is_empty() {
                    0
                } else {
                    attached_route_count_for_listenerset(indexes, listenerset, listener)
                },
                "supportedKinds": route_kinds.supported_kinds,
                "conditions": conditions,
            })
        })
        .collect()
}

fn listenerset_resolved_refs_reason(reason: &str) -> &'static str {
    match reason {
        "ResolvedRefs" => "ResolvedRefs",
        "InvalidCertificateRef" => "InvalidCertificateRef",
        "InvalidRouteKinds" => "InvalidRouteKinds",
        "RefNotPermitted" => "RefNotPermitted",
        // Map Gateway-only UnsupportedValue multi-cert outcomes onto the pinned
        // ListenerEntry ResolvedRefs vocabulary.
        _ => "InvalidCertificateRef",
    }
}

fn listenerset_validation_status_message(
    error: &crate::config_sources::k8s::GatewayApiListenerValidationError,
) -> &'static str {
    // GatewayApiListenerValidationError Display allocates; keep status messages
    // on a small static set keyed by field path.
    match error.field() {
        "spec.listeners[].name" => "ListenerSet listener name is invalid",
        "spec.listeners[].port" => "ListenerSet listener port is invalid",
        "spec.listeners[].protocol" => "ListenerSet listener protocol is invalid",
        "spec.listeners[].hostname" => "ListenerSet listener hostname is invalid",
        "spec.listeners[].tls" | "spec.listeners[].tls.mode" => {
            "ListenerSet listener TLS configuration is invalid"
        }
        "spec.tls.frontend" => {
            "Parent Gateway spec.tls.frontend client certificate validation is not supported by \
             Ferrum; this TLS listener is not served"
        }
        _ => "ListenerSet listener configuration is invalid",
    }
}

fn attached_route_count_for_listenerset(
    indexes: &GatewayApiStatusIndexes<'_>,
    listenerset: &K8sObject,
    listener: &Value,
) -> usize {
    let key = (
        listenerset.metadata.namespace.as_str(),
        listenerset.metadata.name.as_str(),
    );
    indexes
        .routes_by_listenerset
        .get(&key)
        .into_iter()
        .flatten()
        .filter(|route| {
            route_parent_refs_borrowed(route).iter().any(|parent_ref| {
                parent_ref_targets_listenerset(route, parent_ref, listenerset)
                    && parent_ref_matches_listener(parent_ref, listener)
                    && route_allowed_by_listener(indexes, route, listenerset, listener)
                    && route_kind_allowed_by_listener(route, listener)
                    && route_intersects_listener_hostname(route, listener)
            })
        })
        .count()
}

fn parent_ref_targets_listenerset(
    route: &K8sObject,
    parent_ref: &Value,
    listenerset: &K8sObject,
) -> bool {
    let group = parent_ref
        .get("group")
        .and_then(Value::as_str)
        .unwrap_or("gateway.networking.k8s.io");
    let kind = parent_ref
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("Gateway");
    let Some(name) = parent_ref.get("name").and_then(Value::as_str) else {
        return false;
    };
    if group != "gateway.networking.k8s.io" || kind != "ListenerSet" {
        return false;
    }
    let namespace = parent_ref
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(&route.metadata.namespace);
    namespace == listenerset.metadata.namespace && name == listenerset.metadata.name
}

fn gateway_status_address(address: &str) -> Value {
    let address_type = if address.parse::<std::net::IpAddr>().is_ok() {
        "IPAddress"
    } else {
        "Hostname"
    };
    json!({
        "type": address_type,
        "value": address,
    })
}

fn gateway_listener_statuses(
    gateway: &K8sObject,
    indexes: &GatewayApiStatusIndexes<'_>,
    translation: Option<&crate::config_sources::k8s::K8sTranslation>,
    gateway_accepted: bool,
    serving: &GatewayServingState,
) -> Vec<Value> {
    let not_ready_message = serving.not_ready_message("listener");
    gateway
        .spec
        .get("listeners")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|listener| {
            let references = listener_reference_status(gateway, listener, indexes);
            let listener_name = listener
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("listener");
            let existing_listener_conditions =
                existing_listener_status(gateway, listener_name).and_then(existing_conditions);
            let protocol = listener
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("HTTP");
            let route_kinds = listener_route_kind_status(protocol, listener);
            // Same order as translation: allowedRoutes first, then the
            // Gateway's unsupported `spec.tls.frontend` client validation.
            let listener_validation_error = validate_gateway_listener_allowed_routes(listener)
                .err()
                .or_else(|| gateway_frontend_client_validation_error(gateway, listener));
            // A listener that lost a Gateway TLS SNI hostname collision keeps
            // its Accepted/ResolvedRefs status — its own references are valid —
            // but serves no route traffic, exactly as the translator withdrew
            // it. Reported as `Conflicted`, the Gateway API condition for it.
            let hostname_conflict_winner = translation.and_then(|translation| {
                translation.frontend_tls_hostname_conflicts.get(&GatewayApiListenerKey {
                    namespace: gateway.metadata.namespace.clone(),
                    parent_kind: GatewayApiListenerParentKind::Gateway,
                    gateway: gateway.metadata.name.clone(),
                    listener: listener_name.to_string(),
                })
            });
            let hostname_conflict_message = hostname_conflict_winner.map(|winner| {
                format!(
                    "Listener hostname is already served with a different certificate by Gateway {}/{} listener {}",
                    winner.namespace, winner.gateway, winner.listener
                )
            });
            // A listener the translator refused for a physical same-port shape
            // conflict is unservable no matter how valid its own spec is: it
            // reports `Conflicted=True`, `Accepted=False`/`PortUnavailable`,
            // and `Programmed=False`. `ResolvedRefs` still describes the
            // listener's own references, which the conflict does not touch.
            let physical_conflict = translation.and_then(|translation| {
                translation
                    .listener_conflicts
                    .get(&crate::config_sources::k8s::GatewayApiListenerKey {
                        namespace: gateway.metadata.namespace.clone(),
                        parent_kind: GatewayApiListenerParentKind::Gateway,
                        gateway: gateway.metadata.name.clone(),
                        listener: listener_name.to_string(),
                    })
            });
            let spec_accepted = gateway_accepted
                && route_kinds.protocol_supported
                && listener_validation_error.is_none();
            let accepted = spec_accepted && physical_conflict.is_none();
            let resolved_refs =
                spec_accepted && references.resolved && route_kinds.route_kinds_valid;
            let materialized = translation.is_some_and(|translation| {
                gateway_listener_programmed(gateway, listener, translation)
            });
            let programmed = resolved_refs
                && materialized
                && serving.ready
                && physical_conflict.is_none()
                && hostname_conflict_winner.is_none();
            let unresolved_reason = if listener_validation_error.is_some() {
                "Invalid"
            } else if !route_kinds.route_kinds_valid {
                "InvalidRouteKinds"
            } else {
                references.reason
            };
            let validation_message = listener_validation_error.map(|error| error.to_string());
            let unresolved_message = if let Some(message) = validation_message.as_deref() {
                message
            } else if !route_kinds.route_kinds_valid {
                "Listener allowedRoutes.kinds contains route kinds Ferrum does not support for this listener protocol"
            } else {
                references.message
            };
            let accepted_reason = if !gateway_accepted {
                "TranslationFailed"
            } else if !route_kinds.protocol_supported {
                "UnsupportedProtocol"
            } else if listener_validation_error.is_some() {
                "Invalid"
            } else if physical_conflict.is_some() {
                // The listener spec is valid; the PORT cannot be allocated for
                // it because a sibling listener claims it with an
                // incompatible frontend shape.
                "PortUnavailable"
            } else {
                "Accepted"
            };
            let accepted_message = if !gateway_accepted {
                "Ferrum rejected this Gateway"
            } else if !listener_protocol_mode_is_supported(listener) {
                "Ferrum supports protocol TLS only with spec.listeners[].tls.mode=Terminate or Passthrough"
            } else if !route_kinds.protocol_supported {
                "Ferrum does not support this listener protocol"
            } else if let Some(conflict) = physical_conflict {
                conflict.message.as_str()
            } else {
                validation_message
                    .as_deref()
                    .unwrap_or("Ferrum accepted this listener")
            };
            let conditions = vec![
                condition_at(
                    gateway,
                    existing_listener_conditions,
                    "Accepted",
                    accepted,
                    accepted_reason,
                    accepted_message,
                ),
                condition_at(
                    gateway,
                    existing_listener_conditions,
                    "ResolvedRefs",
                    resolved_refs,
                    // A Gateway that failed translation names that cause on
                    // every listener, as its own `Accepted` condition does,
                    // rather than blaming the listener's protocol.
                    if resolved_refs {
                        "ResolvedRefs"
                    } else if spec_accepted {
                        unresolved_reason
                    } else if !gateway_accepted {
                        "TranslationFailed"
                    } else if listener_validation_error.is_some() {
                        "Invalid"
                    } else {
                        "UnsupportedProtocol"
                    },
                    if resolved_refs {
                        "All listener references accepted by Ferrum"
                    } else if spec_accepted {
                        unresolved_message
                    } else if !gateway_accepted {
                        "Ferrum rejected this Gateway"
                    } else if listener_validation_error.is_some() {
                        unresolved_message
                    } else {
                        "Ferrum could not resolve this listener"
                    },
                ),
                condition_at(
                    gateway,
                    existing_listener_conditions,
                    "Programmed",
                    programmed,
                    if programmed {
                        "Programmed"
                    } else if !gateway_accepted {
                        "TranslationFailed"
                    } else if physical_conflict.is_some() {
                        "Invalid"
                    } else if accepted && !resolved_refs {
                        unresolved_reason
                    } else if listener_validation_error.is_some() {
                        "Invalid"
                    } else if hostname_conflict_winner.is_some() {
                        "HostnameConflict"
                    } else if accepted && !materialized {
                        "NoListeners"
                    } else if accepted {
                        serving.reason
                    } else {
                        "UnsupportedProtocol"
                    },
                    if programmed {
                        "Ferrum programmed this listener"
                    } else if !gateway_accepted {
                        "Ferrum rejected this Gateway"
                    } else if let Some(conflict) = physical_conflict {
                        conflict.message.as_str()
                    } else if (accepted && !resolved_refs)
                        || listener_validation_error.is_some()
                    {
                        unresolved_message
                    } else if let Some(message) = hostname_conflict_message.as_deref() {
                        message
                    } else if accepted && !materialized {
                        "Ferrum accepted this listener but found no materialized listener"
                    } else if accepted {
                        &not_ready_message
                    } else {
                        "Ferrum did not program this listener"
                    },
                ),
                condition_at(
                    gateway,
                    existing_listener_conditions,
                    "Conflicted",
                    physical_conflict.is_some() || hostname_conflict_winner.is_some(),
                    if let Some(conflict) = physical_conflict {
                        conflict.reason
                    } else if hostname_conflict_winner.is_some() {
                        "HostnameConflict"
                    } else {
                        "NoConflicts"
                    },
                    physical_conflict.map_or_else(
                        || {
                            hostname_conflict_message.as_deref().unwrap_or(
                                "No Gateway API listener conflicts detected by Ferrum",
                            )
                        },
                        |conflict| conflict.message.as_str(),
                    ),
                ),
            ];
            json!({
                "name": listener_name,
                "attachedRoutes": attached_route_count(indexes, gateway, listener),
                "supportedKinds": route_kinds.supported_kinds,
                "conditions": conditions,
            })
        })
        .collect()
}

fn existing_listener_status<'a>(gateway: &'a K8sObject, listener_name: &str) -> Option<&'a Value> {
    gateway
        .status
        .get("listeners")
        .and_then(Value::as_array)?
        .iter()
        .find(|listener| listener.get("name").and_then(Value::as_str) == Some(listener_name))
}

fn listener_route_kind_status(protocol: &str, listener: &Value) -> ListenerRouteKindStatus {
    if !listener_protocol_mode_is_supported(listener) {
        return ListenerRouteKindStatus {
            protocol_supported: false,
            route_kinds_valid: false,
            supported_kinds: Vec::new(),
        };
    }
    let protocol_kinds = listener_protocol_route_kinds(protocol);
    if protocol_kinds.is_empty() {
        return ListenerRouteKindStatus {
            protocol_supported: false,
            route_kinds_valid: false,
            supported_kinds: Vec::new(),
        };
    }

    let Some(kinds) = listener
        .get("allowedRoutes")
        .and_then(|allowed_routes| allowed_routes.get("kinds"))
        .and_then(Value::as_array)
    else {
        return ListenerRouteKindStatus {
            protocol_supported: true,
            route_kinds_valid: true,
            supported_kinds: protocol_kinds
                .iter()
                .map(|kind| route_group_kind(kind))
                .collect(),
        };
    };

    let mut route_kinds_valid = true;
    let mut supported_kinds = Vec::new();
    for kind in kinds {
        if let Some(route_kind) = listener_allowed_route_kind(kind, &protocol_kinds) {
            let group_kind = route_group_kind(route_kind);
            if !supported_kinds.contains(&group_kind) {
                supported_kinds.push(group_kind);
            }
        } else {
            route_kinds_valid = false;
        }
    }

    ListenerRouteKindStatus {
        protocol_supported: true,
        route_kinds_valid,
        supported_kinds,
    }
}

fn listener_protocol_route_kinds(protocol: &str) -> Vec<&'static str> {
    match protocol.to_ascii_uppercase().as_str() {
        "HTTP" | "HTTPS" => vec!["HTTPRoute", "GRPCRoute"],
        "GRPC" | "GRPCS" => vec!["GRPCRoute"],
        "TCP" => vec!["TCPRoute"],
        "TLS" => vec!["TLSRoute"],
        "UDP" => vec!["UDPRoute"],
        _ => Vec::new(),
    }
}

fn route_group_kind(kind: &str) -> Value {
    json!({
        "group": "gateway.networking.k8s.io",
        "kind": kind,
    })
}

fn listener_allowed_route_kind<'a>(kind: &Value, protocol_kinds: &'a [&str]) -> Option<&'a str> {
    let group = kind
        .get("group")
        .and_then(Value::as_str)
        .unwrap_or("gateway.networking.k8s.io");
    let kind = kind.get("kind").and_then(Value::as_str)?;
    if group != "gateway.networking.k8s.io" {
        return None;
    }
    protocol_kinds
        .iter()
        .copied()
        .find(|allowed| *allowed == kind)
}

fn attached_route_count(
    indexes: &GatewayApiStatusIndexes<'_>,
    gateway: &K8sObject,
    listener: &Value,
) -> usize {
    let gateway_key = (
        gateway.metadata.namespace.as_str(),
        gateway.metadata.name.as_str(),
    );
    indexes
        .routes_by_gateway
        .get(&gateway_key)
        .into_iter()
        .flatten()
        .filter(|route| {
            route_parent_refs_borrowed(route).iter().any(|parent_ref| {
                parent_ref_targets_gateway(route, parent_ref, gateway)
                    && parent_ref_matches_listener(parent_ref, listener)
                    && route_allowed_by_listener(indexes, route, gateway, listener)
                    && route_kind_allowed_by_listener(route, listener)
                    && route_intersects_listener_hostname(route, listener)
            })
        })
        .count()
}

fn route_kind_allowed_by_listener(route: &K8sObject, listener: &Value) -> bool {
    if !listener_protocol_mode_is_supported(listener) {
        return false;
    }
    let protocol_kinds = listener_protocol_route_kinds(
        listener
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    if protocol_kinds.is_empty() {
        return false;
    }
    if !protocol_kinds.contains(&route.kind.as_str()) {
        return false;
    }
    let Some(kinds) = listener
        .get("allowedRoutes")
        .and_then(|allowed_routes| allowed_routes.get("kinds"))
        .and_then(Value::as_array)
    else {
        return true;
    };
    kinds
        .iter()
        .any(|kind| listener_allowed_route_kind(kind, &protocol_kinds) == Some(route.kind.as_str()))
}

fn listener_protocol_mode_is_supported(listener: &Value) -> bool {
    crate::config_sources::k8s::listener_protocol_mode_is_supported(listener)
}

fn route_allowed_by_listener(
    indexes: &GatewayApiStatusIndexes<'_>,
    route: &K8sObject,
    gateway: &K8sObject,
    listener: &Value,
) -> bool {
    let Ok(namespaces) = parse_gateway_listener_allowed_route_namespaces(listener) else {
        return false;
    };
    // A Gateway listener refused for unsupported `spec.tls.frontend` client
    // validation admits no route, exactly as translation refuses it.
    if gateway.kind == "Gateway"
        && gateway_frontend_client_validation_error(gateway, listener).is_some()
    {
        return false;
    }
    match namespaces {
        GatewayApiAllowedRoutesNamespaces::Same => {
            route.metadata.namespace == gateway.metadata.namespace
        }
        GatewayApiAllowedRoutesNamespaces::All => true,
        GatewayApiAllowedRoutesNamespaces::Selector(selector) => indexes
            .namespaces_by_name
            .get(route.metadata.namespace.as_str())
            .copied()
            .is_some_and(|namespace| {
                namespace_selector_matches(&namespace.metadata.labels, &selector)
            }),
        GatewayApiAllowedRoutesNamespaces::Invalid => false,
    }
}

fn route_intersects_listener_hostname(route: &K8sObject, listener: &Value) -> bool {
    let Some(listener_hostname) = listener
        .get("hostname")
        .and_then(Value::as_str)
        .map(normalize_hostname)
    else {
        return true;
    };
    route_hostnames(route).into_iter().any(|route_hostname| {
        hostnames_intersect(route_hostname.as_str(), listener_hostname.as_str())
    })
}

fn route_hostnames(route: &K8sObject) -> Vec<String> {
    let hostnames: Vec<String> = route
        .spec
        .get("hostnames")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(normalize_hostname)
        .collect();
    if hostnames.is_empty() {
        vec!["*".to_string()]
    } else {
        hostnames
    }
}

fn normalize_hostname(hostname: &str) -> String {
    hostname.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn hostnames_intersect(route_hostname: &str, listener_hostname: &str) -> bool {
    if route_hostname == "*" || listener_hostname == "*" {
        return true;
    }
    match (
        wildcard_hostname_suffix(route_hostname),
        wildcard_hostname_suffix(listener_hostname),
    ) {
        (None, None) => route_hostname == listener_hostname,
        (Some(route_suffix), None) => hostname_matches_wildcard(listener_hostname, route_suffix),
        (None, Some(listener_suffix)) => hostname_matches_wildcard(route_hostname, listener_suffix),
        (Some(route_suffix), Some(listener_suffix)) => {
            route_suffix == listener_suffix
                || suffix_is_within(route_suffix, listener_suffix)
                || suffix_is_within(listener_suffix, route_suffix)
        }
    }
}

fn wildcard_hostname_suffix(hostname: &str) -> Option<&str> {
    hostname.strip_prefix("*.")
}

fn hostname_matches_wildcard(hostname: &str, suffix: &str) -> bool {
    hostname != suffix && suffix_is_within(hostname, suffix)
}

fn suffix_is_within(hostname: &str, suffix: &str) -> bool {
    hostname
        .strip_suffix(suffix)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Route kinds whose only predicate is the listen port (`UDPRoute`,
/// `TCPRoute`): two of them on one port of a serving namespace are arbitrated
/// oldest-wins and the newer one stays attached but unprogrammed there (issue
/// #8052 for `TCPRoute`).
fn listener_exclusive_route_kind(kind: &str) -> bool {
    matches!(kind, "UDPRoute" | "TCPRoute")
}

fn route_conflict_message(conflict: &GatewayApiRouteConflict) -> String {
    // Gateway API v1.5.1 forbids merging between HTTPRoutes and GRPCRoutes on a
    // shared listener. With listener-aware route representation the rejection is
    // confined to the overlapping listener claim; name that listener (and its
    // port when known) so the operator can tell which sibling survived.
    if conflict.loser.kind != conflict.winner.kind {
        let listener = match (&conflict.key.listener, conflict.key.listen_port) {
            (Some(listener), Some(port)) => format!(" listener={listener} port={port}"),
            (Some(listener), None) => format!(" listener={listener}"),
            (None, _) => String::new(),
        };
        return format!(
            "Ferrum rejected this route claim on parent={}{} because Gateway API forbids merging {} and {} rules on a shared listener and host={} overlaps; winner is {} {}/{}. Claims this route holds on other listeners are retained.",
            conflict.key.parent_ref,
            listener,
            conflict.loser.kind,
            conflict.winner.kind,
            conflict.key.hostname,
            conflict.winner.kind,
            conflict.winner.namespace,
            conflict.winner.name
        );
    }
    if listener_exclusive_route_kind(&conflict.loser.kind) {
        // UDPRoute / TCPRoute listen-port arbitration suppresses traffic
        // ownership only: the loser stays Accepted (attached) under the
        // upstream multiple-route attachment contract, while
        // Programmed/Conflicted carry non-effective ownership. Do not phrase
        // this as an Accepted rejection.
        let kind = conflict.loser.kind.as_str();
        let transport = if kind == "TCPRoute" { "TCP" } else { "UDP" };
        let port = conflict
            .key
            .listen_port
            .map(|port| format!(" {port}"))
            .unwrap_or_default();
        return format!(
            "Ferrum did not program this {kind} on parent={} ({}) because another {kind} already owns effective traffic on {transport} port{port} in the same serving namespace; winner is {}/{}",
            conflict.key.parent_ref,
            conflict.key.listen_path,
            conflict.winner.namespace,
            conflict.winner.name
        );
    }
    format!(
        "Ferrum rejected part of this route because it conflicts on parent={} host={} path={}; winner is {}/{}",
        conflict.key.parent_ref,
        conflict.key.hostname,
        conflict.key.listen_path,
        conflict.winner.namespace,
        conflict.winner.name
    )
}

fn ensure_status_object(status: &mut Value) -> &mut serde_json::Map<String, Value> {
    if !status.is_object() {
        *status = Value::Object(Default::default());
    }
    match status {
        Value::Object(map) => map,
        _ => unreachable!("status was normalized to an object"),
    }
}

fn merge_status_conditions(status: &mut Value, owned_types: &[&str], desired: Vec<Value>) {
    let status_object = ensure_status_object(status);
    let mut conditions = status_object
        .get("conditions")
        .and_then(Value::as_array)
        .map(|existing| {
            existing
                .iter()
                .filter(|condition| {
                    let Some(condition_type) = condition.get("type").and_then(Value::as_str) else {
                        return true;
                    };
                    !owned_types.contains(&condition_type)
                })
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    conditions.extend(desired);
    status_object.insert("conditions".to_string(), Value::Array(conditions));
}

/// Status-only UDPRoute amplification reason when no `(route, parentRef)`
/// posture was recorded. Never a translator fallback: `FiniteDefault` is only
/// truthful for a materialized parent whose proxy actually received the
/// controller default.
const UDP_AMPLIFICATION_NOT_PROGRAMMED_REASON: &str = "NotProgrammed";
const UDP_AMPLIFICATION_NOT_PROGRAMMED_MESSAGE: &str =
    "Ferrum did not program a UDP response-amplification limit";

fn route_status(
    object: &K8sObject,
    indexes: &GatewayApiStatusIndexes<'_>,
    result: Result<&crate::config_sources::k8s::K8sTranslation, &K8sTranslateError>,
    reuse: &StatusTranslationReuse,
    managed_parent_refs: &[&Value],
    route_conflicts: &[&GatewayApiRouteConflict],
    route_keys: &[GatewayApiRouteConflictKey],
) -> Value {
    let route_key = K8sResourceKey::from_object(object);
    // The translator records this typed route -> parentRef relationship at
    // the point where it emits HTTP, gRPC, TCP, or TLS proxies. Keep that
    // forward mapping authoritative here: proxy IDs are operational names,
    // not a status back-reference contract, and must never be parsed to
    // reconstruct their source route.
    let materialized_parent_refs: HashSet<String> = match result {
        Ok(translation) => materialized_route_parent_refs_for_route(
            &translation.materialized_route_parents,
            object,
        ),
        Err(_) => HashSet::new(),
    };
    // Claims the translator refused because two different Gateway API
    // listeners materialize one physical route slot. The runtime withdrawal is
    // fail-closed, so status must never report those claims programmed. Sorted
    // for a stable condition message across reconciles.
    let refused_attachments = refused_route_attachments_for_route(result, object);
    // Claims refused because they share one listener's route slot with an
    // earlier claim that dials its backend over a different transport. A
    // separate cause, so it gets its own message.
    let transport_refused_attachments =
        transport_refused_route_attachments_for_route(result, object);
    let (accepted, resolved_refs, programmed, accepted_reason, resolved_refs_reason, message) =
        match result {
            Ok(_) => {
                let programmed = !materialized_parent_refs.is_empty();
                let unresolved_ref = route_unresolved_backend_ref(object, indexes);
                let resolved_refs = unresolved_ref.is_none();
                let resolved_refs_reason = unresolved_ref
                    .as_ref()
                    .map_or("ResolvedRefs", |unresolved| unresolved.reason);
                (
                    true,
                    resolved_refs,
                    programmed,
                    if programmed { "Accepted" } else { "NoRules" },
                    resolved_refs_reason,
                    if !resolved_refs {
                        // The reason alone cannot tell a missing ReferenceGrant
                        // from an EndpointSlice attribution refusal (issue
                        // #7806), so the message names the cause.
                        match unresolved_ref.and_then(|unresolved| unresolved.detail) {
                            Some(detail) => format!(
                                "Ferrum accepted this route but could not resolve all \
                                 backendRefs: {resolved_refs_reason}: {detail}"
                            ),
                            None => format!(
                                "Ferrum accepted this route but could not resolve all \
                                 backendRefs: {resolved_refs_reason}"
                            ),
                        }
                    } else if programmed {
                        "Ferrum accepted and programmed this route".to_string()
                    } else {
                        "Ferrum accepted this route but no materialized rule was produced"
                            .to_string()
                    },
                )
            }
            Err(error) => {
                if error_is_reference_resolution(error) {
                    let resolved_refs_reason = reference_resolution_reason(error);
                    (
                        true,
                        false,
                        false,
                        "Accepted",
                        resolved_refs_reason,
                        format!(
                            "Ferrum accepted this route but could not resolve all backendRefs: {error}"
                        ),
                    )
                } else if error_is_parent_ref_not_allowed(error) {
                    (
                        false,
                        true,
                        false,
                        "NotAllowedByListeners",
                        "ResolvedRefs",
                        format!("Ferrum rejected this route attachment: {error}"),
                    )
                } else if error_is_parent_ref_no_matching(error) {
                    (
                        false,
                        true,
                        false,
                        "NoMatchingParent",
                        "ResolvedRefs",
                        format!("Ferrum rejected this route attachment: {error}"),
                    )
                } else if error_is_unsupported_shape(error) || error_is_incompatible_filters(error)
                {
                    // An object that is valid under the pinned Gateway API CRD
                    // but names a shape Ferrum does not implement is
                    // `Accepted=False` / `UnsupportedValue`, or the more
                    // specific `IncompatibleFilters` for known filter actions,
                    // rather than the generic `Invalid`,
                    // which would report a well-formed object as malformed.
                    // Reference resolution is independent of the unsupported
                    // field, so it is still reported on its own terms.
                    let unresolved_ref = route_unresolved_backend_ref(object, indexes);
                    let resolved_refs = unresolved_ref.is_none();
                    let resolved_refs_reason = unresolved_ref
                        .as_ref()
                        .map_or("ResolvedRefs", |unresolved| unresolved.reason);
                    // Name the unresolved backendRef's cause too (issue #7806).
                    let unresolved_detail = unresolved_ref
                        .and_then(|unresolved| unresolved.detail)
                        .map(|detail| {
                            format!(
                                "; could not resolve all backendRefs: \
                                 {resolved_refs_reason}: {detail}"
                            )
                        })
                        .unwrap_or_default();
                    (
                        false,
                        resolved_refs,
                        false,
                        if error_is_incompatible_filters(error) {
                            "IncompatibleFilters"
                        } else {
                            "UnsupportedValue"
                        },
                        resolved_refs_reason,
                        format!(
                            "Ferrum does not implement this route shape: {error}{unresolved_detail}"
                        ),
                    )
                } else {
                    (
                        false,
                        false,
                        false,
                        "Invalid",
                        "Invalid",
                        format!("Ferrum rejected this route: {error}"),
                    )
                }
            }
        };

    let mut parents = retained_existing_parent_statuses(&object.status);
    let retained_parents = parents.len();
    for parent_ref in managed_parent_refs {
        let existing_parent_status = existing_parent_status(&object.status, object, parent_ref);
        let parent_ref_key = route_parent_ref_key(object, parent_ref);
        let parent_conflicts: Vec<&GatewayApiRouteConflict> = route_conflicts
            .iter()
            .copied()
            .filter(|conflict| conflict.key.parent_ref == parent_ref_key)
            .collect();
        let parent_conflict_keys: HashSet<&GatewayApiRouteConflictKey> = parent_conflicts
            .iter()
            .map(|conflict| &conflict.key)
            .collect();
        let parent_route_keys: Vec<&GatewayApiRouteConflictKey> = route_keys
            .iter()
            .filter(|key| key.parent_ref == parent_ref_key)
            .collect();
        // Listener-exact refusals under this parentRef.
        let refused_claims: Vec<&GatewayApiRouteAttachment> = refused_attachments
            .iter()
            .copied()
            .filter(|attachment| attachment.parent_ref == parent_ref_key)
            .collect();
        let transport_refused_claims: Vec<&GatewayApiRouteAttachment> =
            transport_refused_attachments
                .iter()
                .copied()
                .filter(|attachment| attachment.parent_ref == parent_ref_key)
                .collect();
        let any_claim_refused = !refused_claims.is_empty() || !transport_refused_claims.is_empty();
        let parent_materialized = materialized_parent_refs.contains(&parent_ref_key);
        // A refused claim on one listener is a conflict for this parentRef, but
        // it only withdraws the parentRef when nothing under it still serves —
        // a sibling listener or rule that kept its claim keeps the parent
        // programmed.
        let all_parent_claims_refused = any_claim_refused && !parent_materialized;
        let cross_kind_conflict = !parent_conflicts.is_empty();
        let has_conflict = cross_kind_conflict || any_claim_refused;
        let all_parent_matches_conflicted = cross_kind_conflict
            && !parent_route_keys.is_empty()
            && parent_route_keys
                .iter()
                .all(|key| parent_conflict_keys.contains(key));
        // Gateway API UDPRoute multiple-route attachment: two otherwise-valid
        // UDPRoutes on one listen port both report Accepted=True; only the oldest
        // is effective/Programmed. Do not use same-kind UDP conflict to flip
        // Accepted false (HTTP/GRPC cross-kind and same-path acceptance stay
        // on the conflict-rejects path below). Listener-exact physical
        // refusals still reject the affected parent even for UDPRoute.
        let parent_programming_conflicted =
            all_parent_matches_conflicted || all_parent_claims_refused;
        let conflict_rejects_acceptance = all_parent_claims_refused
            || (all_parent_matches_conflicted && !listener_exclusive_route_kind(&object.kind));
        let udp_fully_shadowed =
            listener_exclusive_route_kind(&object.kind) && all_parent_matches_conflicted;
        let conflict_message = parent_conflicts
            .first()
            .map(|conflict| route_conflict_message(conflict))
            .or_else(|| {
                refused_claims
                    .first()
                    .map(|attachment| route_slot_ambiguity_message(attachment))
            })
            .or_else(|| {
                transport_refused_claims
                    .first()
                    .map(|attachment| route_transport_refusal_message(attachment))
            });
        let not_allowed_by_listener = accepted
            && !parent_programming_conflicted
            && route_parent_ref_not_allowed_by_listener(object, parent_ref, indexes);
        let no_matching_parent = accepted
            && !not_allowed_by_listener
            && !route_parent_ref_has_matching_parent(object, parent_ref, indexes);
        let no_matching_listener_hostname = accepted
            && !no_matching_parent
            && !not_allowed_by_listener
            && !route_parent_ref_has_matching_listener(object, parent_ref, indexes);
        let accepted_for_parent = accepted
            && !conflict_rejects_acceptance
            && !not_allowed_by_listener
            && !no_matching_parent
            && !no_matching_listener_hostname;
        let accepted_reason = if conflict_rejects_acceptance {
            "Conflicted"
        } else if not_allowed_by_listener {
            "NotAllowedByListeners"
        } else if no_matching_parent {
            "NoMatchingParent"
        } else if no_matching_listener_hostname {
            "NoMatchingListenerHostname"
        } else if udp_fully_shadowed {
            // Attachment is accepted; empty materialization here means the
            // newer route lost traffic ownership, not that the route had no
            // rules — keep reason Accepted (not NoRules/Conflicted).
            "Accepted"
        } else {
            accepted_reason
        };
        let materialized_for_parent = programmed
            && parent_materialized
            && !parent_programming_conflicted
            && !not_allowed_by_listener
            && !no_matching_parent
            && !no_matching_listener_hostname;
        // The translation carries this claim, but the publication gate held
        // its namespace back, so data planes do not serve the claim as it is
        // now. `Accepted` stays: the route itself is valid and attached, and
        // consumers such as DNS controllers withdraw a route that loses it
        // while its last accepted form still serves.
        // The same goes for a claim it took out of service on its own.
        let withheld = materialized_for_parent
            .then(|| route_parent_serving_namespace(object, parent_ref, indexes))
            .and_then(|namespace| {
                if reuse.held_namespaces.contains(namespace) {
                    Some((NAMESPACE_HELD_REASON, namespace_held_detail(namespace)))
                } else {
                    reuse
                        .refuses_route_requests(&route_key, Some(namespace))
                        .then(|| {
                            (
                                ROUTE_CONFIGURATION_REFUSED_REASON,
                                ROUTE_CONFIGURATION_REFUSED_DETAIL.to_string(),
                            )
                        })
                }
            });
        let withheld_accepted_message = withheld
            .as_ref()
            .map(|(_, detail)| format!("Ferrum accepted this route, but {detail}"));
        let withheld_programmed_message = withheld
            .as_ref()
            .map(|(_, detail)| format!("Ferrum did not program this route: {detail}"));
        let accepted_message = if conflict_rejects_acceptance {
            conflict_message.as_deref().unwrap_or(&message)
        } else if not_allowed_by_listener {
            "Ferrum rejected this route attachment because it is not permitted by the target parent listener"
        } else if no_matching_parent {
            "Ferrum rejected this route attachment because no matching parent listener was found"
        } else if no_matching_listener_hostname {
            "Ferrum rejected this route attachment because no matching listener hostname was found"
        } else if udp_fully_shadowed {
            "Ferrum accepted this route attachment"
        } else {
            withheld_accepted_message.as_deref().unwrap_or(&message)
        };
        let programmed_for_parent = materialized_for_parent && withheld.is_none();
        let programmed_reason = if programmed_for_parent {
            "Programmed"
        } else if let Some((reason, _)) = withheld.as_ref() {
            *reason
        } else if parent_programming_conflicted {
            "Conflicted"
        } else if not_allowed_by_listener {
            "NotAllowedByListeners"
        } else if no_matching_parent {
            "NoMatchingParent"
        } else if no_matching_listener_hostname {
            "NoMatchingListenerHostname"
        } else if !resolved_refs {
            resolved_refs_reason
        } else if accepted_for_parent && !parent_materialized {
            "NoRules"
        } else if accepted_for_parent {
            accepted_reason
        } else {
            "TranslationFailed"
        };
        let programmed_message = if programmed_for_parent {
            "Ferrum programmed this route"
        } else if let Some(message) = withheld_programmed_message.as_deref() {
            message
        } else if parent_programming_conflicted {
            conflict_message.as_deref().unwrap_or(&message)
        } else if not_allowed_by_listener {
            "Ferrum did not program this route because it is not permitted by the target parent listener"
        } else if no_matching_listener_hostname {
            "Ferrum did not program this route because no matching listener hostname was found"
        } else if accepted_for_parent && !parent_materialized {
            "Ferrum accepted this route but no materialized rule was produced for this parentRef"
        } else {
            &message
        };
        let conflicted_message = conflict_message
            .as_deref()
            .unwrap_or("No Gateway API conflicts detected by Ferrum");
        let mut conditions = vec![
            condition_at(
                object,
                existing_parent_status,
                "Accepted",
                accepted_for_parent,
                accepted_reason,
                accepted_message,
            ),
            condition_at(
                object,
                existing_parent_status,
                "ResolvedRefs",
                resolved_refs,
                if resolved_refs {
                    "ResolvedRefs"
                } else {
                    resolved_refs_reason
                },
                if resolved_refs {
                    "All backendRefs accepted by Ferrum"
                } else {
                    &message
                },
            ),
            condition_at(
                object,
                existing_parent_status,
                "Programmed",
                programmed_for_parent,
                programmed_reason,
                programmed_message,
            ),
            condition_at(
                object,
                existing_parent_status,
                "Conflicted",
                has_conflict,
                if has_conflict {
                    "Conflicted"
                } else {
                    "NoConflicts"
                },
                conflicted_message,
            ),
        ];
        if object.kind == "UDPRoute" {
            let posture = match result {
                Ok(translation) if withheld.is_none() => lookup_route_posture(
                    &translation.udp_amplification_route_postures,
                    &route_key,
                    &parent_ref_key,
                ),
                _ => None,
            };
            // Missing posture (translation failure, unmaterialized parent, an
            // unaccepted claim, or a held namespace) is not FiniteDefault: no
            // proxy was programmed. Always emit a replacement condition so
            // merge cannot retain a stale True from a previous reconcile.
            let (protected, reason, message) = match posture {
                Some(posture) => (
                    posture.condition_status(),
                    posture.reason(),
                    posture.message(),
                ),
                None => (
                    false,
                    UDP_AMPLIFICATION_NOT_PROGRAMMED_REASON,
                    UDP_AMPLIFICATION_NOT_PROGRAMMED_MESSAGE,
                ),
            };
            conditions.push(condition_at(
                object,
                existing_parent_status,
                "UDPAmplificationProtection",
                protected,
                reason,
                message,
            ));
        }
        let conditions = merge_condition_entries(existing_parent_status, conditions);
        parents.push(json!({
            "parentRef": parent_ref,
            "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME,
            "conditions": conditions,
        }));
    }

    // GAMMA `Service` parents (issue #7538), under the mesh controller name.
    if route_has_service_parent_ref(object) {
        let verdict = GammaRouteVerdict {
            accepted,
            resolved_refs,
            accepted_reason,
            resolved_refs_reason,
            message: &message,
        };
        for parent_ref in route_parent_refs_borrowed(object)
            .iter()
            .filter(|parent_ref| parent_ref_is_service(parent_ref))
        {
            parents.push(gamma_service_parent_status(
                object, parent_ref, result, reuse, &verdict, indexes,
            ));
        }
    }

    cap_route_parent_statuses(&mut parents, retained_parents);
    let mut status = object.status.clone();
    ensure_status_object(&mut status).insert("parents".to_string(), Value::Array(parents));
    status
}

/// Upper bound of `RouteStatus.parents` (`+kubebuilder:validation:MaxItems=32`).
const MAX_ROUTE_PARENT_STATUSES: usize = 32;

/// Keep a route's `status.parents` within the schema bound, which the API
/// server enforces on the whole patch. Entries other controllers wrote (the
/// first `retained`) are never dropped; Ferrum's own entries (Gateway parents,
/// then GAMMA Service parents, in spec order) fill the remaining capacity.
fn cap_route_parent_statuses(parents: &mut Vec<Value>, retained: usize) {
    parents.truncate(MAX_ROUTE_PARENT_STATUSES.max(retained));
}

/// This route's refused same-slot claims, in a deterministic order.
///
/// Entries carry the exact [`GatewayApiRouteAttachment`] the translator
/// withdrew — listener identity included — so status never has to reconstruct
/// the claim from a proxy id, a numeric port, or a hostname.
fn refused_route_attachments_for_route<'a>(
    result: Result<&'a K8sTranslation, &K8sTranslateError>,
    route: &K8sObject,
) -> Vec<&'a GatewayApiRouteAttachment> {
    let Ok(translation) = result else {
        return Vec::new();
    };
    let route_key = K8sResourceKey::from_object(route);
    let mut attachments: Vec<&GatewayApiRouteAttachment> = translation
        .refused_route_attachments
        .iter()
        .filter(|attachment| attachment.route == route_key)
        .collect();
    attachments.sort();
    attachments
}

/// This route's claims refused for mixed backend transport on one route slot,
/// in a deterministic order.
fn transport_refused_route_attachments_for_route<'a>(
    result: Result<&'a K8sTranslation, &K8sTranslateError>,
    route: &K8sObject,
) -> Vec<&'a GatewayApiRouteAttachment> {
    let Ok(translation) = result else {
        return Vec::new();
    };
    let route_key = K8sResourceKey::from_object(route);
    let mut attachments: Vec<&GatewayApiRouteAttachment> = translation
        .transport_refused_route_attachments
        .iter()
        .filter(|attachment| attachment.route == route_key)
        .collect();
    attachments.sort();
    attachments
}

/// Operator-facing reason one route claim was refused because an earlier
/// claim on the same listener, hosts, and path dials its backend over a
/// different transport. Only the later claim is withdrawn; the earlier one
/// keeps serving, so requests only the refused rule would match get no route.
fn route_transport_refusal_message(attachment: &GatewayApiRouteAttachment) -> String {
    let scope = match attachment.listener.as_ref() {
        Some(listener) => format!(" on Gateway listener {listener}"),
        None => String::new(),
    };
    format!(
        "Ferrum refused a rule of this route{scope}: an earlier rule claims the same hosts, \
         path, and listener but dials its backend over a different transport \
         (BackendTLSPolicy coverage differs), and one route slot dials only one transport, so \
         the earlier rule keeps serving and requests only this rule would match get no route"
    )
}

/// Operator-facing reason one route claim was refused for same-slot listener
/// ambiguity. Names the listener by identity, never by port alone.
fn route_slot_ambiguity_message(attachment: &GatewayApiRouteAttachment) -> String {
    let scope = match attachment.listener.as_ref() {
        Some(listener) => format!(" on Gateway listener {listener}"),
        None => String::new(),
    };
    format!(
        "Ferrum refused this route claim{scope}: another Gateway API listener claims the same \
         hosts, path, and listen port, so both claims fail closed"
    )
}

/// The namespace whose snapshot carries a route's claim on `parent_ref`: the
/// parent Gateway's, which for a ListenerSet is the Gateway it extends.
fn route_parent_serving_namespace<'a>(
    route: &'a K8sObject,
    parent_ref: &'a Value,
    indexes: &'a GatewayApiStatusIndexes<'_>,
) -> &'a str {
    if let Some((namespace, name)) = parent_ref_listenerset_target(route, parent_ref) {
        return indexes
            .listenersets_by_ns_name
            .get(&(namespace, name))
            .and_then(|listenerset| listenerset.spec.pointer("/parentRef/namespace"))
            .and_then(Value::as_str)
            .unwrap_or(namespace);
    }
    parent_ref_gateway_target(route, parent_ref)
        .map_or(route.metadata.namespace.as_str(), |(namespace, _)| {
            namespace
        })
}

fn materialized_route_parent_refs_for_route(
    materialized_route_parents: &HashSet<GatewayApiMaterializedRouteParent>,
    route: &K8sObject,
) -> HashSet<String> {
    let route_key = K8sResourceKey::from_object(route);
    materialized_route_parents
        .iter()
        .filter(|entry| entry.route == route_key)
        .map(|entry| entry.parent_ref.clone())
        .collect()
}

fn gateway_api_status_apply_params() -> PatchParams {
    PatchParams::apply(GATEWAY_API_STATUS_FIELD_MANAGER).force()
}

fn route_status_patch_params() -> PatchParams {
    PatchParams {
        field_manager: Some(GATEWAY_API_STATUS_FIELD_MANAGER.to_string()),
        ..PatchParams::default()
    }
}

/// Build the Gateway/GatewayClass/ListenerSet (and other SSA-kind) status apply
/// document. Returns `None` when `resource_version` is empty so a caller cannot
/// emit an unguarded SSA write.
///
/// kube serializes [`Patch::Apply`] with `serde_json::to_vec` and sends that
/// body as `application/apply-patch+yaml`. Kubernetes unmarshals
/// `metadata.resourceVersion` from that body and uses it as the etcd
/// compare-and-swap precondition on the subsequent update; `force` wins field
/// ownership, not a stale resourceVersion.
pub fn gateway_status_apply_patch_for_update(
    update: &GatewayApiStatusUpdate,
    live_status: Option<&Value>,
    resource_version: &str,
) -> Option<Value> {
    if resource_version.is_empty() {
        return None;
    }
    let mut status_patch = serde_json::Map::new();

    match update.kind.as_str() {
        "GatewayClass" | "Gateway" | "ListenerSet" => {
            let desired_conditions = preserve_live_condition_transition_times(
                desired_owned_conditions(&update.status, owned_condition_types(&update.kind)),
                live_status.and_then(existing_conditions),
            );
            status_patch.insert("conditions".to_string(), Value::Array(desired_conditions));
            if update.kind == "Gateway" {
                if update.patch_gateway_addresses
                    && let Some(addresses) = update.status.get("addresses").cloned()
                {
                    status_patch.insert("addresses".to_string(), addresses);
                }
                if update.patch_gateway_listeners
                    && let Some(listeners) = update.status.get("listeners").cloned()
                {
                    status_patch.insert("listeners".to_string(), listeners);
                }
                if let Some(attached) = update.status.get("attachedListenerSets").cloned() {
                    status_patch.insert("attachedListenerSets".to_string(), attached);
                }
            } else if update.kind == "ListenerSet"
                && let Some(listeners) = update.status.get("listeners").cloned()
            {
                status_patch.insert("listeners".to_string(), listeners);
            }
        }
        "BackendLBPolicy" | "XBackendTrafficPolicy" => {
            // `status.ancestors` is shared across implementations and applied as
            // one atomic array, so the document must carry foreign ancestors
            // from the FRESHLY read live status or SSA erases them. The merge is
            // idempotent, so re-merging the planner's already-merged snapshot
            // cannot duplicate an entry.
            status_patch = merge_backend_lb_policy_status(&update.status, live_status)
                .as_object()
                .cloned()
                .unwrap_or_default();
        }
        _ => {
            status_patch = update.status.as_object().cloned().unwrap_or_default();
        }
    }

    // Apply requests identify the target in the document as well as in the
    // request URL. Keep namespace absent for the cluster-scoped GatewayClass.
    let mut metadata = serde_json::Map::new();
    metadata.insert("name".to_string(), Value::String(update.name.clone()));
    if update.kind != "GatewayClass" {
        metadata.insert(
            "namespace".to_string(),
            Value::String(update.namespace.clone()),
        );
    }
    metadata.insert(
        "resourceVersion".to_string(),
        Value::String(resource_version.to_string()),
    );

    let mut patch = serde_json::Map::new();
    patch.insert(
        "apiVersion".to_string(),
        Value::String(update.api_version.clone()),
    );
    patch.insert("kind".to_string(), Value::String(update.kind.clone()));
    patch.insert("metadata".to_string(), Value::Object(metadata));
    patch.insert("status".to_string(), Value::Object(status_patch));
    Some(Value::Object(patch))
}

fn route_status_merge_patch_for_update(
    update: &GatewayApiStatusUpdate,
    live_status: Option<&Value>,
    resource_version: &str,
) -> Value {
    let desired_parents = desired_ferrum_parent_statuses(&update.status)
        .into_iter()
        .map(|parent| preserve_live_parent_condition_transition_times(update, parent, live_status))
        .collect();
    let parents = match live_status {
        Some(status) => {
            let retained = retained_existing_parent_statuses(status).len();
            let mut parents = merge_parent_statuses(status, desired_parents);
            cap_route_parent_statuses(&mut parents, retained);
            parents
        }
        None => {
            let mut parents = desired_parents;
            cap_route_parent_statuses(&mut parents, 0);
            parents
        }
    };

    json!({
        "metadata": {
            "resourceVersion": resource_version,
        },
        "status": {
            "parents": parents,
        },
    })
}

/// Merge patch for a Gateway API `PolicyStatus` (`status.ancestors[]`).
///
/// Same contract as [`route_status_merge_patch_for_update`], one array over:
/// non-Ferrum ancestors written by third-party controllers are preserved from
/// the freshly-read live status, Ferrum's own ancestors are replaced, and the
/// write is guarded by `metadata.resourceVersion` so a concurrent third-party
/// write is retried rather than clobbered.
///
/// Ferrum's ancestors are written all-or-nothing, as the planner decides them:
/// when third-party entries grew since the snapshot and Ferrum's no longer all
/// fit under `MAX_POLICY_ANCESTORS`, only the retained third-party entries are
/// written. Keeping a prefix of Ferrum's would be the partial ancestor list the
/// planner's rule forbids.
fn policy_status_merge_patch_for_update(
    update: &GatewayApiStatusUpdate,
    live_status: Option<&Value>,
    resource_version: &str,
) -> Value {
    let desired_ancestors: Vec<Value> = ferrum_status_entries(&update.status, "ancestors")
        .into_iter()
        .map(|ancestor| {
            preserve_live_ancestor_condition_transition_times(update, ancestor, live_status)
        })
        .collect();
    let ancestors = match live_status {
        Some(status) => {
            let mut retained = retained_non_ferrum_status_entries(status, "ancestors");
            let available = MAX_POLICY_ANCESTORS.saturating_sub(retained.len());
            if desired_ancestors.len() <= available {
                retained.extend(desired_ancestors);
            }
            retained
        }
        None if desired_ancestors.len() <= MAX_POLICY_ANCESTORS => desired_ancestors,
        None => Vec::new(),
    };

    json!({
        "metadata": {
            "resourceVersion": resource_version,
        },
        "status": {
            "ancestors": ancestors,
        },
    })
}

fn preserve_live_ancestor_condition_transition_times(
    update: &GatewayApiStatusUpdate,
    mut desired_ancestor: Value,
    live_status: Option<&Value>,
) -> Value {
    let Some(desired_ref) = desired_ancestor.get("ancestorRef") else {
        return desired_ancestor;
    };
    let desired_key = route_parent_ref_key_for_namespace(&update.namespace, desired_ref);
    let live_conditions = live_status
        .and_then(|status| status.get("ancestors"))
        .and_then(Value::as_array)
        .and_then(|ancestors| {
            ancestors.iter().find(|ancestor| {
                ancestor.get("controllerName").and_then(Value::as_str)
                    == Some(FERRUM_GATEWAY_CONTROLLER_NAME)
                    && ancestor.get("ancestorRef").is_some_and(|ancestor_ref| {
                        route_parent_ref_key_for_namespace(&update.namespace, ancestor_ref)
                            == desired_key
                    })
            })
        })
        .and_then(|ancestor| ancestor.get("conditions"))
        .and_then(Value::as_array)
        .map(Vec::as_slice);
    let desired_conditions = desired_ancestor
        .get("conditions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let conditions = preserve_live_condition_transition_times(desired_conditions, live_conditions);
    if let Value::Object(ancestor) = &mut desired_ancestor {
        ancestor.insert("conditions".to_string(), Value::Array(conditions));
    }
    desired_ancestor
}

fn ferrum_status_entries(status: &Value, field: &str) -> Vec<Value> {
    status
        .get(field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| {
            entry.get("controllerName").and_then(Value::as_str)
                == Some(FERRUM_GATEWAY_CONTROLLER_NAME)
        })
        .cloned()
        .collect()
}

fn retained_non_ferrum_status_entries(status: &Value, field: &str) -> Vec<Value> {
    status
        .get(field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| {
            entry.get("controllerName").and_then(Value::as_str)
                != Some(FERRUM_GATEWAY_CONTROLLER_NAME)
        })
        .cloned()
        .collect()
}

fn preserve_live_condition_transition_times(
    desired_conditions: Vec<Value>,
    live_conditions: Option<&[Value]>,
) -> Vec<Value> {
    desired_conditions
        .into_iter()
        .map(|desired| {
            let Some(desired_type) = condition_type(&desired) else {
                return desired;
            };
            let Some(existing) = live_conditions
                .into_iter()
                .flatten()
                .find(|condition| condition_type(condition) == Some(desired_type))
            else {
                return desired;
            };
            preserve_unchanged_transition_time(desired, existing)
        })
        .collect()
}

fn preserve_live_parent_condition_transition_times(
    update: &GatewayApiStatusUpdate,
    mut desired_parent: Value,
    live_status: Option<&Value>,
) -> Value {
    let Some(desired_parent_ref) = desired_parent.get("parentRef") else {
        return desired_parent;
    };
    let desired_key = route_parent_ref_key_for_namespace(&update.namespace, desired_parent_ref);
    // Gateway parents and GAMMA Service parents carry different controller
    // names; match the live entry written under the desired one.
    let desired_controller = desired_parent
        .get("controllerName")
        .and_then(Value::as_str)
        .unwrap_or(FERRUM_GATEWAY_CONTROLLER_NAME);
    let live_conditions = live_status
        .and_then(|status| status.get("parents"))
        .and_then(Value::as_array)
        .and_then(|parents| {
            parents.iter().find(|parent| {
                parent.get("controllerName").and_then(Value::as_str) == Some(desired_controller)
                    && parent.get("parentRef").is_some_and(|parent_ref| {
                        route_parent_ref_key_for_namespace(&update.namespace, parent_ref)
                            == desired_key
                    })
            })
        })
        .and_then(|parent| parent.get("conditions"))
        .and_then(Value::as_array)
        .map(Vec::as_slice);
    let desired_conditions = desired_parent
        .get("conditions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let conditions = preserve_live_condition_transition_times(desired_conditions, live_conditions);
    if let Value::Object(parent) = &mut desired_parent {
        parent.insert("conditions".to_string(), Value::Array(conditions));
    }
    desired_parent
}

fn owned_condition_types(kind: &str) -> &'static [&'static str] {
    match kind {
        "GatewayClass" => &["Accepted", "SupportedVersion"],
        "Gateway" => &["Accepted", "ResolvedRefs", "Programmed", "Conflicted"],
        "ListenerSet" => &["Accepted", "Programmed"],
        _ => &[],
    }
}

fn desired_owned_conditions(status: &Value, owned_types: &[&str]) -> Vec<Value> {
    existing_conditions(status)
        .into_iter()
        .flatten()
        .filter(|condition| {
            condition_type(condition)
                .is_some_and(|condition_type| owned_types.contains(&condition_type))
        })
        .cloned()
        .collect()
}

fn existing_conditions(status: &Value) -> Option<&[Value]> {
    status
        .get("conditions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
}

fn condition(
    object: &K8sObject,
    status: &Value,
    condition_type: &str,
    value: bool,
    reason: &str,
    message: &str,
) -> Value {
    condition_at(
        object,
        existing_conditions(status),
        condition_type,
        value,
        reason,
        message,
    )
}

fn condition_at(
    object: &K8sObject,
    existing_conditions: Option<&[Value]>,
    condition_type: &str,
    value: bool,
    reason: &str,
    message: &str,
) -> Value {
    let status = if value { "True" } else { "False" };
    let last_transition_time = existing_conditions
        .and_then(|conditions| {
            conditions.iter().find(|condition| {
                condition.get("type").and_then(Value::as_str) == Some(condition_type)
            })
        })
        .and_then(|condition| {
            let unchanged = condition.get("status").and_then(Value::as_str) == Some(status)
                && condition.get("reason").and_then(Value::as_str) == Some(reason)
                && condition.get("message").and_then(Value::as_str) == Some(message);
            if unchanged {
                condition
                    .get("lastTransitionTime")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            } else {
                None
            }
        })
        .unwrap_or_else(|| {
            // Match the Kubernetes API server's `Z`-suffixed RFC 3339 form so a
            // re-emitted, value-unchanged condition compares equal to what the
            // server persisted on the previous reconcile and the existing
            // `lastTransitionTime` can be preserved.
            crate::time_compat::UtcTimestamp::now()
                .to_rfc3339_opts(crate::time_compat::SecondsFormat::Secs, true)
        });

    let observed_generation = match object.metadata.generation {
        Some(generation) => generation,
        None => {
            warn!(
                kind = %object.kind,
                namespace = %object.metadata.namespace,
                name = %object.metadata.name,
                "Gateway API resource missing metadata.generation; reporting observedGeneration=1"
            );
            1
        }
    };

    json!({
        "type": condition_type,
        "status": status,
        "observedGeneration": observed_generation,
        "reason": reason,
        "message": message,
        "lastTransitionTime": last_transition_time,
    })
}

fn merge_condition_entries(
    existing_conditions: Option<&[Value]>,
    desired_conditions: Vec<Value>,
) -> Vec<Value> {
    let desired_types: HashSet<String> = desired_conditions
        .iter()
        .filter_map(condition_type)
        .map(ToOwned::to_owned)
        .collect();
    let mut inserted_types = HashSet::new();
    let mut merged = Vec::new();

    for existing_condition in existing_conditions.into_iter().flatten() {
        let Some(existing_type) = condition_type(existing_condition) else {
            merged.push(existing_condition.clone());
            continue;
        };
        if !desired_types.contains(existing_type) {
            merged.push(existing_condition.clone());
            continue;
        }
        if inserted_types.insert(existing_type.to_string())
            && let Some(desired_condition) = desired_conditions
                .iter()
                .find(|condition| condition_type(condition) == Some(existing_type))
        {
            // If the desired condition's value matches the existing one,
            // preserve the existing `lastTransitionTime` — the merge target may
            // be a freshly re-read live status whose timestamp is fresher than
            // (or differently formatted from) the snapshot value we computed
            // earlier in the planning pass.
            merged.push(preserve_unchanged_transition_time(
                desired_condition.clone(),
                existing_condition,
            ));
        }
    }

    for desired_condition in desired_conditions {
        let Some(desired_type) = condition_type(&desired_condition) else {
            merged.push(desired_condition);
            continue;
        };
        if inserted_types.insert(desired_type.to_string()) {
            merged.push(desired_condition);
        }
    }

    merged
}

pub(crate) fn preserve_unchanged_transition_time(mut desired: Value, existing: &Value) -> Value {
    let same_value = desired.get("status").and_then(Value::as_str)
        == existing.get("status").and_then(Value::as_str)
        && desired.get("reason").and_then(Value::as_str)
            == existing.get("reason").and_then(Value::as_str)
        && desired.get("message").and_then(Value::as_str)
            == existing.get("message").and_then(Value::as_str);
    if !same_value {
        return desired;
    }
    let Some(existing_time) = existing.get("lastTransitionTime").cloned() else {
        return desired;
    };
    if let Value::Object(map) = &mut desired {
        map.insert("lastTransitionTime".to_string(), existing_time);
    }
    desired
}

fn condition_type(condition: &Value) -> Option<&str> {
    condition.get("type").and_then(Value::as_str)
}

fn existing_parent_status<'a>(
    status: &'a Value,
    object: &K8sObject,
    parent_ref: &Value,
) -> Option<&'a [Value]> {
    existing_parent_status_for_controller(
        status,
        object,
        parent_ref,
        FERRUM_GATEWAY_CONTROLLER_NAME,
    )
}

fn existing_parent_status_for_controller<'a>(
    status: &'a Value,
    object: &K8sObject,
    parent_ref: &Value,
    controller_name: &str,
) -> Option<&'a [Value]> {
    let parent_ref_key = route_parent_ref_key(object, parent_ref);
    status
        .get("parents")
        .and_then(Value::as_array)
        .and_then(|parents| {
            parents.iter().find(|parent| {
                parent.get("controllerName").and_then(Value::as_str) == Some(controller_name)
                    && parent.get("parentRef").is_some_and(|existing_ref| {
                        route_parent_ref_key(object, existing_ref) == parent_ref_key
                    })
            })
        })
        .and_then(|parent| parent.get("conditions"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
}

/// Route-level translation verdict a GAMMA parent inherits when the route
/// itself was refused (or its backendRefs did not all resolve).
struct GammaRouteVerdict<'a> {
    accepted: bool,
    resolved_refs: bool,
    accepted_reason: &'a str,
    resolved_refs_reason: &'a str,
    message: &'a str,
}

/// Desired `status.parents[]` entry for one GAMMA `Service` parentRef (issue
/// #7538), from the outcome translation recorded for it.
fn gamma_service_parent_status(
    object: &K8sObject,
    parent_ref: &Value,
    result: Result<&K8sTranslation, &K8sTranslateError>,
    reuse: &StatusTranslationReuse,
    verdict: &GammaRouteVerdict<'_>,
    indexes: &GatewayApiStatusIndexes<'_>,
) -> Value {
    // A consumer route (its Service parent lives in another namespace) needs
    // no ReferenceGrant for a cross-namespace backendRef; a producer route
    // does. Translation applies the same rule, so ResolvedRefs is judged per
    // parent rather than from the route-wide Gateway verdict.
    let parent_namespace = parent_ref
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(&object.metadata.namespace);
    let producer_parent = parent_namespace == object.metadata.namespace;
    let (resolved_refs, resolved_refs_reason, resolved_refs_detail) = match result {
        Ok(_) => {
            match route_unresolved_backend_ref_with_grant_policy(object, indexes, producer_parent) {
                Some(unresolved) => (false, unresolved.reason, unresolved.detail),
                None => (true, "ResolvedRefs", None),
            }
        }
        // A route refused for its shape still reports its backendRefs on
        // their own terms, under this parent's grant policy (issue #7806).
        Err(error) if error_is_unsupported_shape(error) || error_is_incompatible_filters(error) => {
            match route_unresolved_backend_ref_with_grant_policy(object, indexes, producer_parent) {
                Some(unresolved) => (false, unresolved.reason, unresolved.detail),
                None => (true, "ResolvedRefs", None),
            }
        }
        Err(_) => (verdict.resolved_refs, verdict.resolved_refs_reason, None),
    };
    // The route-wide message for a shape refusal judged backendRefs with a
    // grant required; this parent's verdict above may differ (a consumer
    // route needs no grant), so every condition of it uses this instead.
    let shape_error_message = match result {
        Err(error) if error_is_unsupported_shape(error) || error_is_incompatible_filters(error) => {
            Some(match (resolved_refs, resolved_refs_detail.as_deref()) {
                (true, _) => format!("Ferrum does not implement this route shape: {error}"),
                (false, Some(detail)) => format!(
                    "Ferrum does not implement this route shape: {error}; could not resolve all \
                     backendRefs: {resolved_refs_reason}: {detail}"
                ),
                (false, None) => format!(
                    "Ferrum does not implement this route shape: {error}; could not resolve all \
                     backendRefs: {resolved_refs_reason}"
                ),
            })
        }
        _ => None,
    };
    let existing = existing_parent_status_for_controller(
        &object.status,
        object,
        parent_ref,
        FERRUM_MESH_CONTROLLER_NAME,
    );
    let key = GammaParentKey {
        route: K8sResourceKey::from_object(object),
        parent_ref: gamma_parent_ref_key(&object.metadata.namespace, parent_ref),
    };
    let (
        accepted,
        accepted_reason,
        accepted_message,
        programmed,
        programmed_reason,
        programmed_message,
        conflict,
    ) = match result {
        Err(_) => (
            verdict.accepted,
            verdict.accepted_reason.to_string(),
            shape_error_message
                .clone()
                .unwrap_or_else(|| verdict.message.to_string()),
            false,
            if resolved_refs {
                "TranslationFailed".to_string()
            } else {
                resolved_refs_reason.to_string()
            },
            shape_error_message
                .clone()
                .unwrap_or_else(|| verdict.message.to_string()),
            None,
        ),
        Ok(translation) => match translation.gamma_route_parents.get(&key) {
            Some(GammaParentOutcome::Programmed { producer }) => {
                if *producer
                    && let Some((prog_msg, conflict_msg)) =
                        translation.gamma_route_scoped_conflicts.get(&key)
                {
                    (
                        true,
                        "Accepted".to_string(),
                        "Ferrum accepted this producer route for the mesh".to_string(),
                        true,
                        "Programmed".to_string(),
                        prog_msg.clone(),
                        Some(conflict_msg.clone()),
                    )
                } else {
                    let (role, scope_note) = if *producer {
                        ("producer", GAMMA_PRODUCER_ROUTE_PROGRAMMED_SCOPE_NOTE)
                    } else {
                        ("consumer", GAMMA_CONSUMER_ROUTE_PROGRAMMED_SCOPE_NOTE)
                    };
                    (
                        true,
                        "Accepted".to_string(),
                        format!("Ferrum accepted this {role} route for the mesh"),
                        true,
                        "Programmed".to_string(),
                        format!("Ferrum programmed this {role} route: {scope_note}"),
                        None,
                    )
                }
            }
            Some(GammaParentOutcome::NoRules) => (
                true,
                "Accepted".to_string(),
                "Ferrum accepted this route for the mesh".to_string(),
                false,
                "NoRules".to_string(),
                "Ferrum accepted this route but no materialized rule was produced for this \
                     Service parent"
                    .to_string(),
                None,
            ),
            Some(GammaParentOutcome::Pending { message }) => (
                true,
                "Accepted".to_string(),
                "Ferrum accepted this route for the mesh".to_string(),
                false,
                "Pending".to_string(),
                format!("Ferrum did not program this route: {message}"),
                None,
            ),
            Some(GammaParentOutcome::NoMatchingParent { message }) => (
                false,
                "NoMatchingParent".to_string(),
                format!("Ferrum rejected this route attachment: {message}"),
                false,
                "NoMatchingParent".to_string(),
                format!("Ferrum did not program this route: {message}"),
                None,
            ),
            Some(GammaParentOutcome::UnsupportedValue { message }) => (
                false,
                "UnsupportedValue".to_string(),
                format!("Ferrum does not implement this route shape for the mesh: {message}"),
                false,
                "UnsupportedValue".to_string(),
                format!("Ferrum did not program this route: {message}"),
                None,
            ),
            Some(GammaParentOutcome::Conflicted { message }) => (
                false,
                "Conflicted".to_string(),
                format!("Ferrum did not apply this route: {message}"),
                false,
                "Conflicted".to_string(),
                format!("Ferrum did not program this route: {message}"),
                Some(message.clone()),
            ),
            None => (
                false,
                "Pending".to_string(),
                "Ferrum has not evaluated this Service parent".to_string(),
                false,
                "Pending".to_string(),
                "Ferrum has not evaluated this Service parent".to_string(),
                None,
            ),
        },
    };
    // GAMMA routes serve in the route's own namespace. See `route_status` for
    // why what the publication gate withheld leaves `Accepted` alone.
    let withheld = if !programmed {
        None
    } else if reuse.held_namespaces.contains(&object.metadata.namespace) {
        Some((
            NAMESPACE_HELD_REASON,
            namespace_held_detail(&object.metadata.namespace),
        ))
    } else {
        reuse
            .refused_service_routes
            .contains(&K8sResourceKey::from_object(object))
            .then(|| {
                (
                    ROUTE_CONFIGURATION_REFUSED_REASON,
                    ROUTE_CONFIGURATION_REFUSED_DETAIL.to_string(),
                )
            })
    };
    let (programmed, programmed_reason, programmed_message) = match withheld {
        Some((reason, detail)) => (
            false,
            reason.to_string(),
            format!("Ferrum did not program this route: {detail}"),
        ),
        None => (programmed, programmed_reason, programmed_message),
    };
    let resolved_refs_message = if resolved_refs {
        "All backendRefs accepted by Ferrum".to_string()
    } else if result.is_ok() {
        // Name the cause: the reason alone cannot tell a missing
        // ReferenceGrant from an EndpointSlice attribution refusal (#7806).
        match resolved_refs_detail {
            Some(detail) => format!(
                "Ferrum accepted this route but could not resolve all backendRefs: \
                 {resolved_refs_reason}: {detail}"
            ),
            None => format!(
                "Ferrum accepted this route but could not resolve all backendRefs: \
                 {resolved_refs_reason}"
            ),
        }
    } else if let Some(message) = shape_error_message {
        message
    } else {
        verdict.message.to_string()
    };
    let has_conflict = conflict.is_some();
    let conflicted_message =
        conflict.unwrap_or_else(|| "No GAMMA route conflicts detected by Ferrum".to_string());
    let conditions = vec![
        condition_at(
            object,
            existing,
            "Accepted",
            accepted,
            &accepted_reason,
            &accepted_message,
        ),
        condition_at(
            object,
            existing,
            "ResolvedRefs",
            resolved_refs,
            resolved_refs_reason,
            &resolved_refs_message,
        ),
        condition_at(
            object,
            existing,
            "Programmed",
            programmed,
            &programmed_reason,
            &programmed_message,
        ),
        condition_at(
            object,
            existing,
            "Conflicted",
            has_conflict,
            if has_conflict {
                "Conflicted"
            } else {
                "NoConflicts"
            },
            &conflicted_message,
        ),
    ];
    let conditions = merge_condition_entries(existing, conditions);
    json!({
        "parentRef": parent_ref,
        "controllerName": FERRUM_MESH_CONTROLLER_NAME,
        "conditions": conditions,
    })
}

fn merge_parent_statuses(status: &Value, desired_ferrum_parents: Vec<Value>) -> Vec<Value> {
    retained_existing_parent_statuses(status)
        .into_iter()
        .chain(desired_ferrum_parents)
        .collect()
}

fn desired_ferrum_parent_statuses(status: &Value) -> Vec<Value> {
    status
        .get("parents")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|parent| is_ferrum_parent_status(parent))
        .cloned()
        .collect()
}

fn retained_existing_parent_statuses(status: &Value) -> Vec<Value> {
    status
        .get("parents")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|parent| !is_ferrum_parent_status(parent))
        .cloned()
        .collect()
}

/// Route parents Ferrum owns: Gateway/ListenerSet parents under the gateway
/// controller name and GAMMA `Service` parents under the mesh controller name.
fn is_ferrum_parent_controller(controller_name: Option<&str>) -> bool {
    matches!(
        controller_name,
        Some(FERRUM_GATEWAY_CONTROLLER_NAME | FERRUM_MESH_CONTROLLER_NAME)
    )
}

fn is_ferrum_parent_status(parent: &Value) -> bool {
    is_ferrum_parent_controller(parent.get("controllerName").and_then(Value::as_str))
}

fn has_ferrum_parent_status(status: &Value) -> bool {
    status
        .get("parents")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(is_ferrum_parent_status)
}

fn route_parent_refs_borrowed(object: &K8sObject) -> &[Value] {
    object
        .spec
        .get("parentRefs")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .filter(|refs| !refs.is_empty())
        .unwrap_or(&[])
}

fn status_candidate_is_eligible(object: &K8sObject, indexes: &GatewayApiStatusIndexes<'_>) -> bool {
    match object.kind.as_str() {
        "GatewayClass" => gateway_class_is_managed_by_ferrum(object),
        "Gateway" => indexes.managed_gateways.contains(&(
            object.metadata.namespace.as_str(),
            object.metadata.name.as_str(),
        )),
        "HTTPRoute" | "GRPCRoute" | "TCPRoute" | "TLSRoute" | "UDPRoute" => {
            // Borrowed predicate only — do not deep-clone parentRefs before the
            // fair work budget selects the expensive status window (#2397).
            // A GAMMA `Service` parent is Ferrum's mesh to report on (#7538).
            route_has_managed_parent_ref_indexed(object, indexes)
                || route_has_service_parent_ref(object)
                || has_ferrum_parent_status(&object.status)
        }
        // A policy is Ferrum's business when at least one target Service is
        // effectively routed to by a managed Gateway — attachment, not a bare
        // parentRef — or when Ferrum previously wrote ancestors on it, so a
        // policy that fell out of scope still gets its stale Ferrum entries
        // reconciled away rather than left behind.
        "BackendTLSPolicy" => {
            let is_in_scope = policy_status_ancestor_services(object)
                .into_iter()
                .any(|(namespace, name)| service_is_effectively_routed(indexes, &namespace, &name));
            is_in_scope || has_ferrum_status_entry(&object.status, "ancestors")
        }
        "UDPResponseAmplificationPolicy" => true,
        "BackendLBPolicy" | "XBackendTrafficPolicy" => true,
        "ListenerSet" => listenerset_status_candidate_is_eligible(object, indexes),
        _ => false,
    }
}

fn has_ferrum_status_entry(status: &Value, field: &str) -> bool {
    status
        .get(field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|entry| {
            entry.get("controllerName").and_then(Value::as_str)
                == Some(FERRUM_GATEWAY_CONTROLLER_NAME)
        })
}

fn route_has_managed_parent_ref_indexed(
    route: &K8sObject,
    indexes: &GatewayApiStatusIndexes<'_>,
) -> bool {
    route_parent_refs_borrowed(route)
        .iter()
        .any(|parent_ref| parent_ref_targets_managed_gateway_indexed(route, parent_ref, indexes))
}

fn managed_route_parent_refs_indexed<'a>(
    route: &'a K8sObject,
    indexes: &GatewayApiStatusIndexes<'_>,
) -> Vec<&'a Value> {
    route_parent_refs_borrowed(route)
        .iter()
        .filter(|parent_ref| parent_ref_targets_managed_gateway_indexed(route, parent_ref, indexes))
        .collect()
}

fn parent_ref_gateway_target<'a>(
    route: &'a K8sObject,
    parent_ref: &'a Value,
) -> Option<(&'a str, &'a str)> {
    let group = parent_ref
        .get("group")
        .and_then(Value::as_str)
        .unwrap_or("gateway.networking.k8s.io");
    let kind = parent_ref
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("Gateway");
    let name = parent_ref.get("name").and_then(Value::as_str)?;
    if group != "gateway.networking.k8s.io" || kind != "Gateway" {
        return None;
    }
    let namespace = parent_ref
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(&route.metadata.namespace);
    Some((namespace, name))
}

fn parent_ref_listenerset_target<'a>(
    route: &'a K8sObject,
    parent_ref: &'a Value,
) -> Option<(&'a str, &'a str)> {
    let group = parent_ref
        .get("group")
        .and_then(Value::as_str)
        .unwrap_or("gateway.networking.k8s.io");
    let kind = parent_ref
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("Gateway");
    let name = parent_ref.get("name").and_then(Value::as_str)?;
    if group != "gateway.networking.k8s.io" || kind != "ListenerSet" {
        return None;
    }
    let namespace = parent_ref
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(&route.metadata.namespace);
    Some((namespace, name))
}

fn parent_ref_targets_managed_gateway_indexed(
    route: &K8sObject,
    parent_ref: &Value,
    indexes: &GatewayApiStatusIndexes<'_>,
) -> bool {
    if let Some((namespace, name)) = parent_ref_gateway_target(route, parent_ref) {
        return indexes.managed_gateways.contains(&(namespace, name));
    }
    if let Some((namespace, name)) = parent_ref_listenerset_target(route, parent_ref) {
        return indexes
            .listenersets_on_managed_gateways
            .contains(&(namespace, name));
    }
    false
}

fn parent_ref_targets_gateway(route: &K8sObject, parent_ref: &Value, gateway: &K8sObject) -> bool {
    let Some((namespace, name)) = parent_ref_gateway_target(route, parent_ref) else {
        return false;
    };
    namespace == gateway.metadata.namespace && name == gateway.metadata.name
}

fn route_parent_ref_has_matching_listener(
    route: &K8sObject,
    parent_ref: &Value,
    indexes: &GatewayApiStatusIndexes<'_>,
) -> bool {
    let Some(parent) = route_parent_object(route, parent_ref, indexes) else {
        return true;
    };
    parent
        .spec
        .get("listeners")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|listener| {
            route_kind_allowed_by_listener(route, listener)
                && parent_ref_matches_listener(parent_ref, listener)
                && route_allowed_by_listener(indexes, route, parent, listener)
                && route_intersects_listener_hostname(route, listener)
        })
}

fn route_parent_ref_not_allowed_by_listener(
    route: &K8sObject,
    parent_ref: &Value,
    indexes: &GatewayApiStatusIndexes<'_>,
) -> bool {
    if parent_ref_listenerset_target(route, parent_ref)
        .is_some_and(|target| indexes.listenersets_not_allowed.contains(&target))
    {
        return true;
    }
    let Some(parent) = route_parent_object(route, parent_ref, indexes) else {
        return false;
    };

    let mut saw_matching_listener = false;
    for listener in parent
        .spec
        .get("listeners")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if !parent_ref_matches_listener(parent_ref, listener) {
            continue;
        }
        saw_matching_listener = true;
        if route_kind_allowed_by_listener(route, listener)
            && route_allowed_by_listener(indexes, route, parent, listener)
        {
            return false;
        }
    }
    saw_matching_listener
}

fn route_parent_ref_has_matching_parent(
    route: &K8sObject,
    parent_ref: &Value,
    indexes: &GatewayApiStatusIndexes<'_>,
) -> bool {
    let Some(parent) = route_parent_object(route, parent_ref, indexes) else {
        return false;
    };
    parent
        .spec
        .get("listeners")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|listener| {
            route_kind_allowed_by_listener(route, listener)
                && parent_ref_matches_listener(parent_ref, listener)
                && route_allowed_by_listener(indexes, route, parent, listener)
        })
}

/// Resolve the direct parent named by a Route parentRef without conflating a
/// ListenerSet with a same-named Gateway. ListenerSet routes have their own
/// listener namespace/section/port policy and must be evaluated against that
/// object for status just as they are during translation.
fn route_parent_object<'a>(
    route: &K8sObject,
    parent_ref: &Value,
    indexes: &GatewayApiStatusIndexes<'a>,
) -> Option<&'a K8sObject> {
    if let Some(target) = parent_ref_gateway_target(route, parent_ref) {
        return indexes.gateways_by_ns_name.get(&target).copied();
    }
    if let Some(target) = parent_ref_listenerset_target(route, parent_ref) {
        return indexes.listenersets_by_ns_name.get(&target).copied();
    }
    None
}

fn parent_ref_matches_listener(parent_ref: &Value, listener: &Value) -> bool {
    if let Some(section_name) = parent_ref.get("sectionName").and_then(Value::as_str) {
        let listener_name = listener
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("listener");
        if section_name != listener_name {
            return false;
        }
    }
    if let Some(parent_port) = parent_ref.get("port").and_then(Value::as_u64)
        && listener.get("port").and_then(Value::as_u64) != Some(parent_port)
    {
        return false;
    }
    true
}

pub fn gateway_api_data_plane_service_ready(
    objects: &[K8sObject],
    namespace: &str,
    name: &str,
) -> bool {
    objects.iter().any(|object| {
        object.kind == "EndpointSlice"
            && object.metadata.namespace == namespace
            && object
                .metadata
                .labels
                .get("kubernetes.io/service-name")
                .is_some_and(|service_name| service_name == name)
            && endpoint_slice_has_ready_endpoint(object)
    })
}

fn endpoint_slice_has_ready_endpoint(object: &K8sObject) -> bool {
    object
        .spec
        .get("endpoints")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(crate::util::endpointslice::endpoint_slice_endpoint_is_ready)
}

fn route_parent_ref_key(route: &K8sObject, parent_ref: &Value) -> String {
    route_parent_ref_key_for_namespace(&route.metadata.namespace, parent_ref)
}

fn route_parent_ref_key_for_namespace(route_namespace: &str, parent_ref: &Value) -> String {
    let group = parent_ref
        .get("group")
        .and_then(Value::as_str)
        .unwrap_or("gateway.networking.k8s.io");
    let kind = parent_ref
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("Gateway");
    let namespace = parent_ref
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(route_namespace);
    let name = parent_ref
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("*");
    let section = parent_ref
        .get("sectionName")
        .and_then(Value::as_str)
        .unwrap_or("*");
    let port = parent_ref
        .get("port")
        .and_then(Value::as_u64)
        .map_or_else(|| "*".to_string(), |port| port.to_string());
    format!("{group}/{kind}/{namespace}/{name}/{section}/{port}")
}

fn gateway_programmed(object: &K8sObject, translation: &K8sTranslation) -> bool {
    let Some(listeners) = object.spec.get("listeners").and_then(Value::as_array) else {
        return false;
    };
    listeners
        .iter()
        .any(|listener| gateway_listener_programmed(object, listener, translation))
}

fn gateway_listener_programmed(
    object: &K8sObject,
    listener: &Value,
    translation: &K8sTranslation,
) -> bool {
    let listener_name = listener
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("listener");
    translation.materialized_gateway_listeners.contains(
        &crate::config_sources::k8s::GatewayApiListenerKey {
            namespace: object.metadata.namespace.clone(),
            parent_kind: GatewayApiListenerParentKind::Gateway,
            gateway: object.metadata.name.clone(),
            listener: listener_name.to_string(),
        },
    )
}

/// The first unresolved non-zero-weight backendRef of a route, with its
/// `ResolvedRefs` reason and, where the reason alone cannot tell causes apart,
/// a detail for the condition message (issue #7806).
fn route_unresolved_backend_ref(
    route: &K8sObject,
    indexes: &GatewayApiStatusIndexes<'_>,
) -> Option<crate::config_sources::k8s::backend_ref::UnresolvedBackendRef> {
    route_unresolved_backend_ref_with_grant_policy(route, indexes, true)
}

/// [`route_unresolved_backend_ref`] with an explicit cross-namespace
/// ReferenceGrant policy. `false` is only for a GAMMA consumer route's Service
/// parent, which translation admits without a grant (issue #7538).
fn route_unresolved_backend_ref_with_grant_policy(
    route: &K8sObject,
    indexes: &GatewayApiStatusIndexes<'_>,
    require_reference_grant: bool,
) -> Option<crate::config_sources::k8s::backend_ref::UnresolvedBackendRef> {
    use crate::config_sources::k8s::backend_ref::{
        BackendRefStatusInventory, unresolved_backend_ref,
    };

    let inventory = BackendRefStatusInventory {
        services_by_ns_name: &indexes.services_by_ns_name,
        service_imports_by_ns_name: &indexes.service_imports_by_ns_name,
        has_any_service: indexes.has_any_service,
        endpoint_slices: indexes.endpoint_slices,
    };

    for backend_ref in route
        .spec
        .get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|rule| rule.get("backendRefs").and_then(Value::as_array))
        .flatten()
    {
        if backend_ref.get("weight").and_then(Value::as_u64) == Some(0) {
            continue;
        }
        if let Some(reason) = unresolved_backend_ref(
            route,
            backend_ref,
            &inventory,
            |to_namespace, to_group, to_kind, to_name| {
                !require_reference_grant
                    || reference_grant_allows_backend_ref(
                        indexes,
                        route,
                        to_namespace,
                        to_group,
                        to_kind,
                        to_name,
                    )
            },
        ) {
            return Some(reason);
        }
    }

    None
}

fn reference_grant_allows_backend_ref(
    indexes: &GatewayApiStatusIndexes<'_>,
    route: &K8sObject,
    to_namespace: &str,
    to_group: &str,
    to_kind: &str,
    to_name: Option<&str>,
) -> bool {
    indexes
        .reference_grant_permissions
        .allows(&ReferenceGrantAllowQuery {
            from_namespace: route.metadata.namespace.as_str(),
            from_group: api_group(&route.api_version),
            from_kind: route.kind.as_str(),
            to_namespace,
            to_group,
            to_kind,
            to_name,
        })
}

fn api_group(api_version: &str) -> &str {
    api_version
        .split_once('/')
        .map(|(group, _version)| group)
        .unwrap_or_default()
}

fn error_is_reference_resolution(error: &K8sTranslateError) -> bool {
    use crate::config_sources::k8s::backend_ref::message_is_endpoint_slice_refusal;

    match error {
        K8sTranslateError::InvalidResource { message, .. } => {
            message.contains("ReferenceGrant")
                || crate::config_sources::k8s::backend_ref::message_is_unsupported_backend_kind(
                    message,
                )
                || crate::config_sources::k8s::backend_ref::message_is_backend_not_found(message)
                || crate::config_sources::k8s::backend_ref::message_is_unsupported_backend_protocol(
                    message,
                )
                || message_is_endpoint_slice_refusal(message)
        }
        K8sTranslateError::Unsupported(_) => false,
    }
}

fn reference_resolution_reason(error: &K8sTranslateError) -> &'static str {
    match error {
        K8sTranslateError::InvalidResource { message, .. }
            if crate::config_sources::k8s::backend_ref::message_is_unsupported_backend_protocol(
                message,
            ) =>
        {
            "UnsupportedProtocol"
        }
        K8sTranslateError::InvalidResource { message, .. }
            if crate::config_sources::k8s::backend_ref::message_is_unsupported_backend_kind(
                message,
            ) =>
        {
            "InvalidKind"
        }
        K8sTranslateError::InvalidResource { message, .. }
            if crate::config_sources::k8s::backend_ref::message_is_backend_not_found(message) =>
        {
            "BackendNotFound"
        }
        _ => "RefNotPermitted",
    }
}

fn error_is_parent_ref_not_allowed(error: &K8sTranslateError) -> bool {
    match error {
        K8sTranslateError::InvalidResource { message, .. } => {
            message.contains("parentRef.namespace")
                && (message.contains("not permitted by the target Gateway listener")
                    || message.contains("not permitted by the target ListenerSet listener"))
        }
        K8sTranslateError::Unsupported(_) => false,
    }
}

fn error_is_parent_ref_no_matching(error: &K8sTranslateError) -> bool {
    match error {
        K8sTranslateError::InvalidResource { message, .. } => {
            message.contains("parentRef")
                && (message.contains("does not match any known Gateway listener")
                    || message.contains("does not match any known ListenerSet listener"))
        }
        K8sTranslateError::Unsupported(_) => false,
    }
}

fn error_is_incompatible_filters(error: &K8sTranslateError) -> bool {
    matches!(error, K8sTranslateError::InvalidResource { message, .. }
        if message.starts_with(INCOMPATIBLE_FILTERS_MARKER))
}

/// True when the translator rejected an object that is **valid** under the
/// pinned Gateway API CRD schema because Ferrum does not implement that shape.
///
/// The diagnostic carries [`UNSUPPORTED_SHAPE_MARKER`] verbatim and names the
/// offending field, so the route reports the upstream `UnsupportedValue`
/// reason instead of the generic `Invalid`. A malformed object (a field the
/// CRD does not define, a value outside the CRD's own bounds) is not tagged
/// and keeps reporting `Invalid`.
fn error_is_unsupported_shape(error: &K8sTranslateError) -> bool {
    match error {
        K8sTranslateError::InvalidResource { message, .. } => {
            message.contains(UNSUPPORTED_SHAPE_MARKER)
        }
        K8sTranslateError::Unsupported(_) => false,
    }
}

fn is_status_kind(kind: &str) -> bool {
    matches!(
        kind,
        "GatewayClass"
            | "Gateway"
            | "ListenerSet"
            | "HTTPRoute"
            | "GRPCRoute"
            | "TCPRoute"
            | "TLSRoute"
            | "UDPRoute"
            | "BackendTLSPolicy"
            | "UDPResponseAmplificationPolicy"
            | "BackendLBPolicy"
            | "XBackendTrafficPolicy"
    )
}

fn api_resource_for_update(update: &GatewayApiStatusUpdate) -> Option<ApiResource> {
    let (group, version) = update.api_version.split_once('/')?;
    let plural = match (update.kind.as_str(), version) {
        ("GatewayClass", "v1" | "v1beta1") => "gatewayclasses",
        ("Gateway", "v1" | "v1beta1") => "gateways",
        ("HTTPRoute", "v1" | "v1beta1") => "httproutes",
        ("GRPCRoute", "v1") => "grpcroutes",
        ("TCPRoute", "v1alpha2") => "tcproutes",
        ("TLSRoute", "v1" | "v1alpha2") => "tlsroutes",
        ("UDPRoute", "v1alpha2") => "udproutes",
        // Both channels Ferrum watches. An object served under any other
        // version is skipped rather than patched through a guessed plural.
        ("BackendTLSPolicy", "v1" | "v1alpha3") => "backendtlspolicies",
        (UDP_AMPLIFICATION_POLICY_KIND, UDP_AMPLIFICATION_POLICY_VERSION) => {
            UDP_AMPLIFICATION_POLICY_PLURAL
        }
        ("BackendLBPolicy", "v1alpha2") => "backendlbpolicies",
        ("XBackendTrafficPolicy", "v1alpha1") => "xbackendtrafficpolicies",
        ("ListenerSet", "v1") => "listenersets",
        _ => return None,
    };

    Some(ApiResource {
        group: group.to_string(),
        version: version.to_string(),
        api_version: update.api_version.clone(),
        kind: update.kind.clone(),
        plural: plural.to_string(),
    })
}

fn gateway_class_is_managed_by_ferrum(object: &K8sObject) -> bool {
    GatewayClassAuthority::from_gateway_class(object).is_ferrum_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_sources::k8s::{
        K8sMetadata, K8sTranslationOptions, gateway_api_route_conflicts,
    };
    use crate::identity::spiffe::TrustDomain;

    fn options() -> K8sTranslationOptions {
        K8sTranslationOptions::new(
            "default".to_string(),
            TrustDomain::new("cluster.local").expect("test trust domain"),
        )
    }

    /// Convenience wrapper that recomputes conflicts over the supplied
    /// `objects`. In production the reconciler instead threads the
    /// translator's filtered conflict list through, but the existing tests
    /// don't exercise the invalid-route case and the full-set computation
    /// gives them the same answer.
    fn plan_status_updates(
        objects: &[K8sObject],
        options: K8sTranslationOptions,
    ) -> Vec<GatewayApiStatusUpdate> {
        let conflicts = gateway_api_route_conflicts(objects, &options);
        plan_gateway_api_status_updates(objects, options, &conflicts)
    }

    fn plan_status_updates_with_context(
        objects: &[K8sObject],
        options: K8sTranslationOptions,
        status_context: GatewayApiStatusContext,
    ) -> Vec<GatewayApiStatusUpdate> {
        let conflicts = gateway_api_route_conflicts(objects, &options);
        plan_gateway_api_status_updates_with_context(objects, options, &conflicts, status_context)
    }

    fn object(kind: &str, name: &str, spec: Value) -> K8sObject {
        K8sObject {
            api_version: "gateway.networking.k8s.io/v1".to_string(),
            kind: kind.to_string(),
            metadata: K8sMetadata {
                name: name.to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: Some(7),
                labels: Default::default(),
                annotations: Default::default(),
                creation_timestamp: None,
                deletion_timestamp: None,
            },
            spec,
            status: Value::Object(Default::default()),
        }
    }

    fn ferrum_gateway_class() -> K8sObject {
        object(
            "GatewayClass",
            "ferrum",
            json!({ "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME }),
        )
    }

    fn other_gateway_class() -> K8sObject {
        object(
            "GatewayClass",
            "other",
            json!({ "controllerName": "example.com/other-controller" }),
        )
    }

    fn ferrum_gateway(name: &str) -> K8sObject {
        object(
            "Gateway",
            name,
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}]
            }),
        )
    }

    fn namespace(name: &str, labels: &[(&str, &str)]) -> K8sObject {
        let mut namespace = object("Namespace", name, json!({}));
        namespace.api_version = "v1".to_string();
        namespace.metadata.namespace = String::new();
        namespace.metadata.labels = labels
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        namespace
    }

    fn update_for<'a>(
        updates: &'a [GatewayApiStatusUpdate],
        kind: &str,
        name: &str,
    ) -> &'a GatewayApiStatusUpdate {
        updates
            .iter()
            .find(|update| update.kind == kind && update.name == name)
            .unwrap_or_else(|| panic!("missing status update for {kind}/{name}"))
    }

    #[test]
    fn status_writer_supports_gateway_api_v1beta1_status_resources() {
        for (kind, plural) in [
            ("GatewayClass", "gatewayclasses"),
            ("Gateway", "gateways"),
            ("HTTPRoute", "httproutes"),
        ] {
            let update = GatewayApiStatusUpdate {
                api_version: "gateway.networking.k8s.io/v1beta1".to_string(),
                kind: kind.to_string(),
                namespace: "default".to_string(),
                name: "example".to_string(),
                status: json!({}),
                patch_gateway_addresses: false,
                patch_gateway_listeners: false,
            };

            let resource = api_resource_for_update(&update)
                .expect("v1beta1 Gateway API status resource should be supported");

            assert_eq!(resource.group, "gateway.networking.k8s.io");
            assert_eq!(resource.version, "v1beta1");
            assert_eq!(resource.api_version, "gateway.networking.k8s.io/v1beta1");
            assert_eq!(resource.kind, kind);
            assert_eq!(resource.plural, plural);
        }
    }

    #[test]
    fn status_writer_supports_tlsroute_v1_and_v1alpha2() {
        for version in ["v1", "v1alpha2"] {
            let update = GatewayApiStatusUpdate {
                api_version: format!("gateway.networking.k8s.io/{version}"),
                kind: "TLSRoute".to_string(),
                namespace: "default".to_string(),
                name: "db".to_string(),
                status: json!({}),
                patch_gateway_addresses: false,
                patch_gateway_listeners: false,
            };

            let resource = api_resource_for_update(&update)
                .expect("TLSRoute status resource should be supported");

            assert_eq!(resource.group, "gateway.networking.k8s.io");
            assert_eq!(resource.version, version);
            assert_eq!(
                resource.api_version,
                format!("gateway.networking.k8s.io/{version}")
            );
            assert_eq!(resource.kind, "TLSRoute");
            assert_eq!(resource.plural, "tlsroutes");
        }
    }

    #[test]
    fn status_writer_skips_unwatched_tlsroute_version() {
        let update = GatewayApiStatusUpdate {
            api_version: "gateway.networking.k8s.io/v1alpha3".to_string(),
            kind: "TLSRoute".to_string(),
            namespace: "default".to_string(),
            name: "db".to_string(),
            status: json!({}),
            patch_gateway_addresses: false,
            patch_gateway_listeners: false,
        };

        assert!(
            api_resource_for_update(&update).is_none(),
            "an unwatched TLSRoute version must be skipped, not patched"
        );
    }

    #[test]
    fn tlsroute_status_write_follows_snapshot_api_version() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "tls",
                    "port": 15443,
                    "protocol": "TLS",
                    "tls": {"mode": "Passthrough"},
                    "allowedRoutes": {"kinds": [{"kind": "TLSRoute"}]}
                }]
            }),
        );
        let mut route = object(
            "TLSRoute",
            "db",
            json!({
                "parentRefs": [{"name": "edge", "sectionName": "tls"}],
                "hostnames": ["db.example.com"],
                "rules": [{"backendRefs": [{"name": "db", "port": 5432}]}]
            }),
        );
        route.api_version = "gateway.networking.k8s.io/v1".to_string();

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());
        let tls_updates: Vec<_> = updates
            .iter()
            .filter(|update| update.kind == "TLSRoute")
            .collect();
        assert_eq!(tls_updates.len(), 1);
        assert_eq!(tls_updates[0].api_version, "gateway.networking.k8s.io/v1");
        let resource = api_resource_for_update(tls_updates[0])
            .expect("v1 TLSRoute status write must map to a GVK");
        assert_eq!(resource.version, "v1");
        assert_eq!(resource.plural, "tlsroutes");
    }

    fn route_with_created_at(name: &str, created_at: &str) -> K8sObject {
        let mut route = object(
            "HTTPRoute",
            name,
            json!({
                "hostnames": ["api.example.com"],
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
                    "backendRefs": [{"name": "api", "port": 8080}]
                }]
            }),
        );
        route.metadata.creation_timestamp = Some(created_at.to_string());
        route
    }

    #[test]
    fn gateway_class_status_reports_accepted_for_ferrum_controller() {
        let gateway_class = ferrum_gateway_class();

        let updates = plan_status_updates(&[gateway_class], options());

        assert_eq!(updates.len(), 1);
        let conditions = updates[0].status["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "SupportedVersion", "True");
    }

    #[test]
    fn gateway_class_status_skips_other_controllers() {
        let gateway_class = other_gateway_class();

        let updates = plan_status_updates(&[gateway_class], options());

        assert!(updates.is_empty());
    }

    #[test]
    fn gateway_status_skips_gateway_for_other_controller() {
        let gateway_class = other_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "other",
                "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, gateway], options());

        assert!(updates.is_empty());
    }

    #[test]
    fn gateway_status_skips_unobserved_class_named_ferrum() {
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}]
            }),
        );

        let updates = plan_status_updates(&[gateway], options());

        assert!(
            !updates
                .iter()
                .any(|update| update.kind == "Gateway" && update.name == "edge"),
            "an unobserved GatewayClass must not plan Gateway Accepted/Programmed status"
        );
    }

    #[test]
    fn gateway_status_honors_observed_ferrum_class_controller() {
        let gateway_class = object(
            "GatewayClass",
            "ferrum",
            json!({ "controllerName": "example.com/other-controller" }),
        );
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, gateway], options());

        assert!(updates.is_empty());
    }

    #[test]
    fn route_status_skips_unobserved_class_named_ferrum() {
        let gateway = ferrum_gateway("edge");
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );

        let updates = plan_status_updates(&[gateway, route], options());

        assert!(
            !updates
                .iter()
                .any(|update| update.kind == "Gateway" && update.name == "edge"),
            "an unobserved GatewayClass must not plan Gateway status"
        );
        assert!(
            !updates
                .iter()
                .any(|update| update.kind == "HTTPRoute" && update.name == "api"),
            "an unobserved GatewayClass must not plan new route Accepted/Programmed status"
        );
    }

    #[test]
    fn route_status_skips_route_without_ferrum_parent() {
        let gateway_class = other_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "other",
                "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}]
            }),
        );
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        assert!(updates.is_empty());
    }

    #[test]
    fn route_status_skips_route_without_parent_refs() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("api");
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        assert!(updates.iter().all(|update| update.kind != "HTTPRoute"));
    }

    #[test]
    fn gateway_status_reports_accepted_and_programmed() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");

        let updates = plan_status_updates(&[gateway_class, gateway], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let conditions = gateway_update.status["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "ResolvedRefs", "True");
        assert_condition(conditions, "Programmed", "True");
        assert_condition(conditions, "Conflicted", "False");
    }

    #[test]
    fn gateway_status_honors_custom_ferrum_gateway_class_name() {
        let gateway_class = object(
            "GatewayClass",
            "edge-class",
            json!({ "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME }),
        );
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "edge-class",
                "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, gateway], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let conditions = gateway_update.status["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "Programmed", "True");
    }

    #[test]
    fn gateway_listener_status_preserves_unchanged_listener_condition_transition_time() {
        let gateway_class = ferrum_gateway_class();
        let mut gateway = ferrum_gateway("edge");
        gateway.status = json!({
            "listeners": [{
                "name": "http",
                "conditions": [{
                    "type": "Accepted",
                    "status": "True",
                    "observedGeneration": 7,
                    "reason": "Accepted",
                    "message": "Ferrum accepted this listener",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }]
            }]
        });

        let updates = plan_status_updates(&[gateway_class, gateway], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listeners = gateway_update.status["listeners"].as_array().unwrap();
        let listener = listener_status_by_name(listeners, "http");
        let conditions = listener["conditions"].as_array().unwrap();
        assert_eq!(
            find_condition(conditions, "Accepted")["lastTransitionTime"].as_str(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    #[test]
    fn gateway_status_waits_for_ready_data_plane_before_programmed_true() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");

        let updates = plan_status_updates_with_context(
            &[gateway_class, gateway],
            options(),
            GatewayApiStatusContext {
                data_plane_ready: false,
                status_address: Some("127.0.0.1".to_string()),
            },
        );

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let conditions = gateway_update.status["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "ResolvedRefs", "True");
        assert_condition(conditions, "Programmed", "False");
        assert_eq!(
            find_condition(conditions, "Programmed")["reason"].as_str(),
            Some("DataPlaneNotReady")
        );
        assert_eq!(
            gateway_update.status["addresses"],
            json!([{"type": "IPAddress", "value": "127.0.0.1"}])
        );
    }

    #[test]
    fn gateway_listener_status_reports_invalid_route_kinds() {
        let gateway_class = ferrum_gateway_class();
        let only_invalid = object(
            "Gateway",
            "gateway-only-invalid-route-kind",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "http",
                    "port": 80,
                    "protocol": "HTTP",
                    "allowedRoutes": {
                        "namespaces": { "from": "All" },
                        "kinds": [{ "kind": "InvalidRoute" }]
                    }
                }]
            }),
        );
        let mixed = object(
            "Gateway",
            "gateway-supported-and-invalid-route-kind",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "http",
                    "port": 80,
                    "protocol": "HTTP",
                    "allowedRoutes": {
                        "namespaces": { "from": "All" },
                        "kinds": [{ "kind": "InvalidRoute" }, { "kind": "HTTPRoute" }]
                    }
                }]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, only_invalid, mixed], options());

        let only_invalid_update =
            update_for(&updates, "Gateway", "gateway-only-invalid-route-kind");
        let only_invalid_listener = listener_status_by_name(
            only_invalid_update.status["listeners"].as_array().unwrap(),
            "http",
        );
        assert_eq!(
            only_invalid_listener["supportedKinds"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        let conditions = only_invalid_listener["conditions"].as_array().unwrap();
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("InvalidRouteKinds")
        );

        let mixed_update = update_for(
            &updates,
            "Gateway",
            "gateway-supported-and-invalid-route-kind",
        );
        let mixed_listener =
            listener_status_by_name(mixed_update.status["listeners"].as_array().unwrap(), "http");
        assert_eq!(
            mixed_listener["supportedKinds"],
            json!([{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute"}])
        );
        let conditions = mixed_listener["conditions"].as_array().unwrap();
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("InvalidRouteKinds")
        );
    }

    #[test]
    fn gateway_http_listener_status_allows_grpc_route_kind() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "http",
                    "port": 80,
                    "protocol": "HTTP",
                    "allowedRoutes": {
                        "namespaces": { "from": "All" },
                        "kinds": [{ "kind": "GRPCRoute" }]
                    }
                }]
            }),
        );
        let route = object(
            "GRPCRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{"backendRefs": [{"name": "api", "port": 50051}]}]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listener = listener_status_by_name(
            gateway_update.status["listeners"].as_array().unwrap(),
            "http",
        );
        assert_eq!(
            listener["supportedKinds"],
            json!([{"group": "gateway.networking.k8s.io", "kind": "GRPCRoute"}])
        );
        assert_eq!(listener["attachedRoutes"].as_u64(), Some(1));
        let conditions = listener["conditions"].as_array().unwrap();
        assert_condition(conditions, "ResolvedRefs", "True");
    }

    #[test]
    fn gateway_listener_attached_routes_require_hostname_intersection() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "httproute-hostname-intersection",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [
                    {
                        "name": "listener-1",
                        "port": 80,
                        "protocol": "HTTP",
                        "hostname": "very.specific.com",
                        "allowedRoutes": { "namespaces": { "from": "Same" } }
                    },
                    {
                        "name": "listener-2",
                        "port": 80,
                        "protocol": "HTTP",
                        "hostname": "*.wildcard.io",
                        "allowedRoutes": { "namespaces": { "from": "Same" } }
                    },
                    {
                        "name": "listener-3",
                        "port": 80,
                        "protocol": "HTTP",
                        "hostname": "*.anotherwildcard.io",
                        "allowedRoutes": { "namespaces": { "from": "Same" } }
                    }
                ]
            }),
        );
        let routes = [
            object(
                "HTTPRoute",
                "specific-host-matches-listener-specific-host",
                json!({
                    "parentRefs": [{"name": "httproute-hostname-intersection"}],
                    "hostnames": [
                        "non.matching.com",
                        "*.nonmatchingwildcard.io",
                        "very.specific.com"
                    ],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/s1"}}],
                        "backendRefs": [{"name": "infra-backend-v1", "port": 8080}]
                    }]
                }),
            ),
            object(
                "HTTPRoute",
                "specific-host-matches-listener-wildcard-host",
                json!({
                    "parentRefs": [{"name": "httproute-hostname-intersection"}],
                    "hostnames": [
                        "non.matching.com",
                        "wildcard.io",
                        "foo.wildcard.io",
                        "bar.wildcard.io",
                        "foo.bar.wildcard.io"
                    ],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/s2"}}],
                        "backendRefs": [{"name": "infra-backend-v2", "port": 8080}]
                    }]
                }),
            ),
            object(
                "HTTPRoute",
                "wildcard-host-matches-listener-specific-host",
                json!({
                    "parentRefs": [{"name": "httproute-hostname-intersection"}],
                    "hostnames": ["non.matching.com", "*.specific.com"],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/s3"}}],
                        "backendRefs": [{"name": "infra-backend-v3", "port": 8080}]
                    }]
                }),
            ),
            object(
                "HTTPRoute",
                "wildcard-host-matches-listener-wildcard-host",
                json!({
                    "parentRefs": [{"name": "httproute-hostname-intersection"}],
                    "hostnames": ["*.anotherwildcard.io"],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/s4"}}],
                        "backendRefs": [{"name": "infra-backend-v1", "port": 8080}]
                    }]
                }),
            ),
            object(
                "HTTPRoute",
                "no-intersecting-hosts",
                json!({
                    "parentRefs": [{"name": "httproute-hostname-intersection"}],
                    "hostnames": ["specific.but.wrong.com", "wildcard.io"],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/s5"}}],
                        "backendRefs": [{"name": "infra-backend-v2", "port": 8080}]
                    }]
                }),
            ),
        ];
        let mut objects = vec![gateway_class, gateway];
        objects.extend(routes);

        let updates = plan_status_updates(&objects, options());

        let gateway_update = update_for(&updates, "Gateway", "httproute-hostname-intersection");
        let listeners = gateway_update.status["listeners"].as_array().unwrap();
        assert_eq!(
            listener_status_by_name(listeners, "listener-1")["attachedRoutes"].as_u64(),
            Some(2)
        );
        assert_eq!(
            listener_status_by_name(listeners, "listener-2")["attachedRoutes"].as_u64(),
            Some(1)
        );
        assert_eq!(
            listener_status_by_name(listeners, "listener-3")["attachedRoutes"].as_u64(),
            Some(1)
        );

        let route_update = update_for(&updates, "HTTPRoute", "no-intersecting-hosts");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "False");
        assert_eq!(
            find_condition(conditions, "Accepted")["reason"].as_str(),
            Some("NoMatchingListenerHostname")
        );
        assert_condition(conditions, "Programmed", "False");
    }

    #[test]
    fn gateway_listener_namespace_selector_empty_selector_matches_all_namespaces() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "http",
                    "port": 80,
                    "protocol": "HTTP",
                    "allowedRoutes": {
                        "namespaces": {
                            "from": "Selector",
                            "selector": {}
                        }
                    }
                }]
            }),
        );
        let mut route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge", "namespace": "default"}],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );
        route.metadata.namespace = "tenant-a".to_string();
        let tenant = namespace("tenant-a", &[]);

        let updates = plan_status_updates(&[gateway_class, gateway, tenant, route], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listeners = gateway_update.status["listeners"].as_array().unwrap();
        assert_eq!(
            listener_status_by_name(listeners, "http")["attachedRoutes"].as_u64(),
            Some(1)
        );
    }

    #[test]
    fn gateway_listener_namespace_selector_matches_expressions_without_match_labels() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "http",
                    "port": 80,
                    "protocol": "HTTP",
                    "allowedRoutes": {
                        "namespaces": {
                            "from": "Selector",
                            "selector": {
                                "matchExpressions": [
                                    {"key": "env", "operator": "In", "values": ["prod"]},
                                    {"key": "team", "operator": "Exists"}
                                ]
                            }
                        }
                    }
                }]
            }),
        );
        let mut selected_route = object(
            "HTTPRoute",
            "selected",
            json!({
                "parentRefs": [{"name": "edge", "namespace": "default"}],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );
        selected_route.metadata.namespace = "selected".to_string();
        let mut rejected_route = object(
            "HTTPRoute",
            "rejected",
            json!({
                "parentRefs": [{"name": "edge", "namespace": "default"}],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );
        rejected_route.metadata.namespace = "rejected".to_string();
        let selected_namespace = namespace("selected", &[("env", "prod"), ("team", "payments")]);
        let rejected_namespace = namespace("rejected", &[("env", "dev"), ("team", "payments")]);

        let updates = plan_status_updates(
            &[
                gateway_class,
                gateway,
                selected_namespace,
                rejected_namespace,
                selected_route,
                rejected_route,
            ],
            options(),
        );

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listeners = gateway_update.status["listeners"].as_array().unwrap();
        assert_eq!(
            listener_status_by_name(listeners, "http")["attachedRoutes"].as_u64(),
            Some(1)
        );
    }

    #[test]
    fn gateway_listener_certificate_ref_requires_reference_grant_for_cross_namespace_secret() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "https",
                    "port": 443,
                    "protocol": "HTTPS",
                    "tls": {
                        "certificateRefs": [{
                            "group": "",
                            "kind": "Secret",
                            "name": "certificate",
                            "namespace": "backend"
                        }]
                    }
                }]
            }),
        );
        let secret = tls_secret("certificate", "backend", true);

        let updates = plan_status_updates(
            &[gateway_class.clone(), gateway.clone(), secret.clone()],
            options().with_source_namespaces(vec!["default".to_string(), "backend".to_string()]),
        );

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listener = listener_status_by_name(
            gateway_update.status["listeners"].as_array().unwrap(),
            "https",
        );
        let conditions = listener["conditions"].as_array().unwrap();
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("RefNotPermitted")
        );
        assert_condition(conditions, "Programmed", "False");

        let grant = reference_grant_for_gateway_secret("default", "backend", "certificate");
        let updates = plan_status_updates(
            &[gateway_class, gateway, secret, grant],
            options().with_source_namespaces(vec!["default".to_string(), "backend".to_string()]),
        );

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listener = listener_status_by_name(
            gateway_update.status["listeners"].as_array().unwrap(),
            "https",
        );
        let conditions = listener["conditions"].as_array().unwrap();
        assert_condition(conditions, "ResolvedRefs", "True");
        assert_condition(conditions, "Programmed", "True");
    }

    #[test]
    fn gateway_listener_certificate_ref_reports_invalid_for_missing_or_malformed_secret() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "https",
                    "port": 443,
                    "protocol": "HTTPS",
                    "tls": {
                        "certificateRefs": [{
                            "name": "malformed-certificate"
                        }]
                    }
                }]
            }),
        );
        let malformed = tls_secret("malformed-certificate", "default", false);

        let updates = plan_status_updates(&[gateway_class.clone(), gateway.clone()], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listener = listener_status_by_name(
            gateway_update.status["listeners"].as_array().unwrap(),
            "https",
        );
        let conditions = listener["conditions"].as_array().unwrap();
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("InvalidCertificateRef")
        );
        assert_condition(conditions, "Programmed", "False");

        let updates = plan_status_updates(
            &[gateway_class.clone(), gateway.clone(), malformed],
            options(),
        );

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listener = listener_status_by_name(
            gateway_update.status["listeners"].as_array().unwrap(),
            "https",
        );
        let conditions = listener["conditions"].as_array().unwrap();
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("InvalidCertificateRef")
        );
        assert_condition(conditions, "Programmed", "False");

        let mismatched = tls_secret_with_mismatched_key("malformed-certificate", "default");
        let updates = plan_status_updates(&[gateway_class, gateway, mismatched], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listener = listener_status_by_name(
            gateway_update.status["listeners"].as_array().unwrap(),
            "https",
        );
        let conditions = listener["conditions"].as_array().unwrap();
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("InvalidCertificateRef")
        );
        assert_condition(conditions, "Programmed", "False");
    }

    #[test]
    fn gateway_listener_without_certificate_refs_reports_invalid() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "https",
                    "port": 443,
                    "protocol": "HTTPS",
                    "tls": {}
                }]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, gateway], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listener = listener_status_by_name(
            gateway_update.status["listeners"].as_array().unwrap(),
            "https",
        );
        let conditions = listener["conditions"].as_array().unwrap();
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("InvalidCertificateRef")
        );
        assert_condition(conditions, "Programmed", "False");
    }

    #[test]
    fn tls_terminate_listener_without_certificate_refs_fails_closed_and_invalid_mode_is_unsupported()
     {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [
                    {
                        "name": "tls-terminate",
                        "port": 15443,
                        "protocol": "TLS",
                        "tls": {"mode": "Terminate"},
                        "allowedRoutes": {"kinds": [{"kind": "TLSRoute"}]}
                    },
                    {
                        "name": "tls-unsupported",
                        "port": 15444,
                        "protocol": "TLS",
                        "tls": {"mode": "UnsupportedMode"},
                        "allowedRoutes": {"kinds": [{"kind": "TLSRoute"}]}
                    }
                ]
            }),
        );
        let route_term = object(
            "TLSRoute",
            "db",
            json!({
                "parentRefs": [{"name": "edge", "sectionName": "tls-terminate"}],
                "hostnames": ["db.example.com"],
                "rules": [{"backendRefs": [{"name": "db", "port": 5432}]}]
            }),
        );
        let route_bad_mode = object(
            "TLSRoute",
            "db-bad",
            json!({
                "parentRefs": [{"name": "edge", "sectionName": "tls-unsupported"}],
                "hostnames": ["bad.example.com"],
                "rules": [{"backendRefs": [{"name": "db", "port": 5432}]}]
            }),
        );

        let updates = plan_status_updates(
            &[gateway_class, gateway, route_term, route_bad_mode],
            options(),
        );

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let term_listener = listener_status_by_name(
            gateway_update.status["listeners"].as_array().unwrap(),
            "tls-terminate",
        );
        assert_eq!(term_listener["attachedRoutes"].as_u64(), Some(1));
        let term_conditions = term_listener["conditions"].as_array().unwrap();
        assert_condition(term_conditions, "Accepted", "True");
        assert_condition(term_conditions, "ResolvedRefs", "False");
        assert_eq!(
            find_condition(term_conditions, "ResolvedRefs")["reason"].as_str(),
            Some("InvalidCertificateRef")
        );
        assert_condition(term_conditions, "Programmed", "False");

        let bad_listener = listener_status_by_name(
            gateway_update.status["listeners"].as_array().unwrap(),
            "tls-unsupported",
        );
        assert_eq!(bad_listener["attachedRoutes"].as_u64(), Some(0));
        let bad_conditions = bad_listener["conditions"].as_array().unwrap();
        assert_condition(bad_conditions, "Accepted", "False");
        assert_eq!(
            find_condition(bad_conditions, "Accepted")["reason"].as_str(),
            Some("UnsupportedProtocol")
        );
        assert_condition(bad_conditions, "Programmed", "False");

        let bad_route_update = update_for(&updates, "TLSRoute", "db-bad");
        let bad_route_conditions = bad_route_update.status["parents"][0]["conditions"]
            .as_array()
            .unwrap();
        assert_condition(bad_route_conditions, "Accepted", "False");
        assert_eq!(
            find_condition(bad_route_conditions, "Accepted")["reason"].as_str(),
            Some("NotAllowedByListeners")
        );
        assert_condition(bad_route_conditions, "Programmed", "False");
    }

    #[test]
    fn gateway_listener_status_accepts_multiple_distinct_certificate_refs() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [
                    {
                        "name": "https-a",
                        "port": 443,
                        "protocol": "HTTPS",
                        "hostname": "a.example.com",
                        "tls": {"certificateRefs": [{"name": "certificate-a"}]}
                    },
                    {
                        "name": "https-b",
                        "port": 8443,
                        "protocol": "HTTPS",
                        "hostname": "b.example.com",
                        "tls": {"certificateRefs": [{"name": "certificate-b"}]}
                    }
                ]
            }),
        );
        let secret_a = tls_secret("certificate-a", "default", true);
        let secret_b = tls_secret("certificate-b", "default", true);

        let updates = plan_status_updates(&[gateway_class, gateway, secret_a, secret_b], options());

        // Issue #3267: distinct certificateRefs on one Gateway are served by
        // SNI, not refused as an unsupported value.
        let gateway_update = update_for(&updates, "Gateway", "edge");
        let conditions = gateway_update.status["conditions"].as_array().unwrap();
        assert_condition(conditions, "ResolvedRefs", "True");
        let listeners = gateway_update.status["listeners"].as_array().unwrap();
        for listener_name in ["https-a", "https-b"] {
            let listener = listener_status_by_name(listeners, listener_name);
            let listener_conditions = listener["conditions"].as_array().unwrap();
            assert_condition(listener_conditions, "ResolvedRefs", "True");
            assert_condition(listener_conditions, "Conflicted", "False");
        }
    }

    #[test]
    fn gateway_listener_status_reports_a_tls_hostname_collision_as_conflicted() {
        let gateway_class = ferrum_gateway_class();
        let mut older = object(
            "Gateway",
            "edge-old",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "https",
                    "port": 443,
                    "protocol": "HTTPS",
                    "hostname": "shop.example.com",
                    "tls": {"certificateRefs": [{"name": "certificate-a"}]}
                }]
            }),
        );
        older.metadata.creation_timestamp = Some("2026-01-01T00:00:00Z".to_string());
        let mut younger = object(
            "Gateway",
            "edge-new",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "https",
                    "port": 8443,
                    "protocol": "HTTPS",
                    "hostname": "shop.example.com",
                    "tls": {"certificateRefs": [{"name": "certificate-b"}]}
                }]
            }),
        );
        younger.metadata.creation_timestamp = Some("2026-06-01T00:00:00Z".to_string());
        let secret_a = tls_secret("certificate-a", "default", true);
        let secret_b = tls_secret("certificate-b", "default", true);

        let updates = plan_status_updates(
            &[gateway_class, younger, older, secret_a, secret_b],
            options(),
        );

        let winner = update_for(&updates, "Gateway", "edge-old");
        let winner_listener =
            listener_status_by_name(winner.status["listeners"].as_array().unwrap(), "https");
        let winner_conditions = winner_listener["conditions"].as_array().unwrap();
        assert_condition(winner_conditions, "Conflicted", "False");

        let loser = update_for(&updates, "Gateway", "edge-new");
        let loser_listener =
            listener_status_by_name(loser.status["listeners"].as_array().unwrap(), "https");
        let loser_conditions = loser_listener["conditions"].as_array().unwrap();
        // Its own references are fine; what it lost is the contested hostname.
        assert_condition(loser_conditions, "ResolvedRefs", "True");
        assert_condition(loser_conditions, "Conflicted", "True");
        assert_eq!(
            find_condition(loser_conditions, "Conflicted")["reason"].as_str(),
            Some("HostnameConflict")
        );
        assert_condition(loser_conditions, "Programmed", "False");
        assert_eq!(
            find_condition(loser_conditions, "Programmed")["reason"].as_str(),
            Some("HostnameConflict")
        );
    }

    #[test]
    fn tls_terminate_listener_participates_in_hostname_arbitration_while_unsupported_mode_cannot() {
        let gateway_class = ferrum_gateway_class();
        let mut older_tls = object(
            "Gateway",
            "edge-tls",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "tls-terminate",
                    "port": 443,
                    "protocol": "TLS",
                    "hostname": "shop.example.com",
                    "tls": {
                        "mode": "Terminate",
                        "certificateRefs": [{"name": "certificate-a"}]
                    }
                }]
            }),
        );
        older_tls.metadata.creation_timestamp = Some("2026-01-01T00:00:00Z".to_string());
        let mut newer_https = object(
            "Gateway",
            "edge-https",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "https",
                    "port": 8443,
                    "protocol": "HTTPS",
                    "hostname": "shop.example.com",
                    "tls": {"certificateRefs": [{"name": "certificate-b"}]}
                }]
            }),
        );
        newer_https.metadata.creation_timestamp = Some("2026-06-01T00:00:00Z".to_string());
        let secret_a = tls_secret("certificate-a", "default", true);
        let secret_b = tls_secret("certificate-b", "default", true);

        let updates = plan_status_updates(
            &[
                gateway_class.clone(),
                older_tls,
                newer_https.clone(),
                secret_a.clone(),
                secret_b.clone(),
            ],
            options(),
        );

        let tls_gw = update_for(&updates, "Gateway", "edge-tls");
        let tls_listener = listener_status_by_name(
            tls_gw.status["listeners"].as_array().unwrap(),
            "tls-terminate",
        );
        assert_condition(
            tls_listener["conditions"].as_array().unwrap(),
            "Accepted",
            "True",
        );
        assert_condition(
            tls_listener["conditions"].as_array().unwrap(),
            "Conflicted",
            "False",
        );

        let https_gw = update_for(&updates, "Gateway", "edge-https");
        let https_listener =
            listener_status_by_name(https_gw.status["listeners"].as_array().unwrap(), "https");
        let https_conds = https_listener["conditions"].as_array().unwrap();
        assert_condition(https_conds, "ResolvedRefs", "True");
        assert_condition(https_conds, "Conflicted", "True");
        assert_eq!(
            find_condition(https_conds, "Conflicted")["reason"].as_str(),
            Some("HostnameConflict")
        );

        // An unsupported `tls.mode` still cannot claim an HTTPS hostname.
        let mut unsupported = object(
            "Gateway",
            "edge-unsupported",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "tls-bogus",
                    "port": 443,
                    "protocol": "TLS",
                    "hostname": "shop.example.com",
                    "tls": {
                        "mode": "UnsupportedMode",
                        "certificateRefs": [{"name": "certificate-a"}]
                    }
                }]
            }),
        );
        unsupported.metadata.creation_timestamp = Some("2026-01-01T00:00:00Z".to_string());
        let updates_bad = plan_status_updates(
            &[gateway_class, unsupported, newer_https, secret_a, secret_b],
            options(),
        );
        let bad_gw = update_for(&updates_bad, "Gateway", "edge-unsupported");
        let bad_listener =
            listener_status_by_name(bad_gw.status["listeners"].as_array().unwrap(), "tls-bogus");
        assert_condition(
            bad_listener["conditions"].as_array().unwrap(),
            "Accepted",
            "False",
        );
        let valid_https = update_for(&updates_bad, "Gateway", "edge-https");
        let valid_listener =
            listener_status_by_name(valid_https.status["listeners"].as_array().unwrap(), "https");
        assert_condition(
            valid_listener["conditions"].as_array().unwrap(),
            "Conflicted",
            "False",
        );
    }

    #[test]
    fn same_namespace_gateway_tls_listeners_are_both_programmed() {
        let gateway_class = ferrum_gateway_class();
        let gateway_a = object(
            "Gateway",
            "edge-a",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "https-a",
                    "port": 443,
                    "protocol": "HTTPS",
                    "tls": {"certificateRefs": [{"name": "certificate-a"}]}
                }]
            }),
        );
        let gateway_b = object(
            "Gateway",
            "edge-b",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "https-b",
                    "port": 8443,
                    "protocol": "HTTPS",
                    "tls": {"certificateRefs": [{"name": "certificate-b"}]}
                }]
            }),
        );
        let secret_a = tls_secret("certificate-a", "default", true);
        let secret_b = tls_secret("certificate-b", "default", true);

        let updates = plan_status_updates(
            &[gateway_class, gateway_a, gateway_b, secret_a, secret_b],
            options(),
        );

        for gateway_name in ["edge-a", "edge-b"] {
            let gateway_update = update_for(&updates, "Gateway", gateway_name);
            let conditions = gateway_update.status["conditions"].as_array().unwrap();
            assert_condition(conditions, "ResolvedRefs", "True");
            assert_condition(conditions, "Programmed", "True");

            let listeners = gateway_update.status["listeners"].as_array().unwrap();
            let listener = listener_status_by_name(
                listeners,
                if gateway_name == "edge-a" {
                    "https-a"
                } else {
                    "https-b"
                },
            );
            let listener_conditions = listener["conditions"].as_array().unwrap();
            assert_condition(listener_conditions, "ResolvedRefs", "True");
            assert_condition(listener_conditions, "Programmed", "True");
        }
    }

    #[test]
    fn gateway_listener_programmed_is_per_listener_when_sibling_refs_fail() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [
                    {"name": "http", "port": 80, "protocol": "HTTP"},
                    {
                        "name": "https",
                        "port": 443,
                        "protocol": "HTTPS",
                        "tls": {"certificateRefs": [{"name": "missing-cert"}]}
                    }
                ]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, gateway], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listeners = gateway_update.status["listeners"].as_array().unwrap();
        let http = listener_status_by_name(listeners, "http");
        let http_conditions = http["conditions"].as_array().unwrap();
        assert_condition(http_conditions, "ResolvedRefs", "True");
        assert_condition(http_conditions, "Programmed", "True");
        let https = listener_status_by_name(listeners, "https");
        let https_conditions = https["conditions"].as_array().unwrap();
        assert_condition(https_conditions, "ResolvedRefs", "False");
        assert_condition(https_conditions, "Programmed", "False");
        assert_eq!(
            find_condition(https_conditions, "Programmed")["reason"].as_str(),
            Some("InvalidCertificateRef")
        );
    }

    #[test]
    fn route_status_attaches_to_unmaterialized_tls_listener_and_reports_backend_ref() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "tls",
                    "port": 443,
                    "protocol": "HTTPS",
                    "tls": {"certificateRefs": [{"name": "does-not-exist"}]}
                }]
            }),
        );
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge", "sectionName": "tls"}],
                "rules": [{"backendRefs": [{"name": "does-not-exist", "port": 8080}]}]
            }),
        );
        let service = {
            let mut service = object(
                "Service",
                "observed",
                json!({"selector": {"app": "observed"}, "ports": [{"name": "http", "port": 8080}]}),
            );
            service.api_version = "v1".to_string();
            service
        };

        let updates = plan_status_updates(&[gateway_class, gateway, route, service], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listener = listener_status_by_name(
            gateway_update.status["listeners"].as_array().unwrap(),
            "tls",
        );
        assert_eq!(listener["attachedRoutes"].as_u64(), Some(1));

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_condition(conditions, "Programmed", "False");
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("BackendNotFound")
        );
    }

    #[test]
    fn route_status_programmed_is_scoped_to_each_parent_ref() {
        let gateway_class = ferrum_gateway_class();
        let http_gateway = ferrum_gateway("edge-http");
        let tls_gateway = object(
            "Gateway",
            "edge-tls",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "https",
                    "port": 443,
                    "protocol": "HTTPS",
                    "tls": {"certificateRefs": [{"name": "missing-cert"}]}
                }]
            }),
        );
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [
                    {"name": "edge-http"},
                    {"name": "edge-tls", "sectionName": "https"}
                ],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );
        let mut service = object(
            "Service",
            "api",
            json!({"selector": {"app": "api"}, "ports": [{"name": "http", "port": 8080}]}),
        );
        service.api_version = "v1".to_string();

        let updates = plan_status_updates(
            &[gateway_class, http_gateway, tls_gateway, route, service],
            options(),
        );

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let http_parent = parents
            .iter()
            .find(|parent| parent["parentRef"]["name"].as_str() == Some("edge-http"))
            .expect("HTTP parent status");
        let tls_parent = parents
            .iter()
            .find(|parent| parent["parentRef"]["name"].as_str() == Some("edge-tls"))
            .expect("TLS parent status");

        assert_condition(
            http_parent["conditions"].as_array().unwrap(),
            "Programmed",
            "True",
        );
        let tls_conditions = tls_parent["conditions"].as_array().unwrap();
        assert_condition(tls_conditions, "Accepted", "True");
        assert_condition(tls_conditions, "ResolvedRefs", "True");
        assert_condition(tls_conditions, "Programmed", "False");
        assert_eq!(
            find_condition(tls_conditions, "Programmed")["reason"].as_str(),
            Some("NoRules")
        );
    }

    #[test]
    fn gateway_api_data_plane_service_ready_requires_ready_endpoint_slice_endpoint() {
        let mut endpoint_slice = object(
            "EndpointSlice",
            "ferrum-dp-abc",
            json!({
                "endpoints": [{
                    "conditions": {"ready": true}
                }]
            }),
        );
        endpoint_slice.metadata.namespace = "ferrum".to_string();
        endpoint_slice.metadata.labels.insert(
            "kubernetes.io/service-name".to_string(),
            "ferrum-gateway".to_string(),
        );

        assert!(gateway_api_data_plane_service_ready(
            &[endpoint_slice.clone()],
            "ferrum",
            "ferrum-gateway"
        ));

        endpoint_slice.spec = json!({
            "endpoints": [{
                "conditions": {"ready": false}
            }]
        });
        assert!(!gateway_api_data_plane_service_ready(
            &[endpoint_slice],
            "ferrum",
            "ferrum-gateway"
        ));
    }

    #[test]
    fn gateway_status_updates_v1beta1_conformance_base_gateway_conditions() {
        let mut gateway_class = ferrum_gateway_class();
        gateway_class.metadata.namespace = String::new();
        let mut gateway = object(
            "Gateway",
            "all-namespaces",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "http",
                    "port": 80,
                    "protocol": "HTTP",
                    "allowedRoutes": { "namespaces": { "from": "All" } }
                }]
            }),
        );
        gateway.api_version = "gateway.networking.k8s.io/v1beta1".to_string();
        gateway.metadata.namespace = "gateway-conformance-infra".to_string();
        gateway.metadata.generation = Some(1);
        gateway.status = json!({
            "conditions": [
                {
                    "type": "Accepted",
                    "status": "False",
                    "observedGeneration": 0,
                    "reason": "Pending",
                    "message": "waiting for controller",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                },
                {
                    "type": "Programmed",
                    "status": "False",
                    "observedGeneration": 0,
                    "reason": "Pending",
                    "message": "waiting for controller",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }
            ]
        });

        let updates = plan_status_updates(
            &[gateway_class, gateway],
            options().with_source_namespaces(Vec::new()),
        );

        let gateway_update = update_for(&updates, "Gateway", "all-namespaces");
        assert_eq!(
            gateway_update.api_version,
            "gateway.networking.k8s.io/v1beta1"
        );
        assert_eq!(gateway_update.namespace, "gateway-conformance-infra");
        let conditions = gateway_update.status["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "Programmed", "True");
        assert_eq!(
            find_condition(conditions, "Accepted")["observedGeneration"].as_i64(),
            Some(1)
        );
        assert_eq!(
            find_condition(conditions, "Programmed")["observedGeneration"].as_i64(),
            Some(1)
        );
    }

    #[test]
    fn gateway_status_preserves_non_owned_conditions() {
        let gateway_class = ferrum_gateway_class();
        let mut gateway = ferrum_gateway("edge");
        gateway.status = json!({
            "conditions": [
                {
                    "type": "example.com/CustomReady",
                    "status": "True",
                    "observedGeneration": 6,
                    "reason": "CustomReady",
                    "message": "owned by another status extension",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                },
                {
                    "type": "Accepted",
                    "status": "False",
                    "observedGeneration": 6,
                    "reason": "Old",
                    "message": "old status",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }
            ]
        });

        let updates = plan_status_updates(&[gateway_class, gateway], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let conditions = gateway_update.status["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_eq!(
            find_condition(conditions, "example.com/CustomReady")["message"].as_str(),
            Some("owned by another status extension")
        );
    }

    #[test]
    fn gateway_class_status_preserves_non_owned_conditions() {
        let mut gateway_class = ferrum_gateway_class();
        gateway_class.status = json!({
            "conditions": [{
                "type": "example.com/PolicyReady",
                "status": "True",
                "observedGeneration": 6,
                "reason": "PolicyReady",
                "message": "custom condition",
                "lastTransitionTime": "2026-01-01T00:00:00Z"
            }]
        });

        let updates = plan_status_updates(&[gateway_class], options());

        let conditions = updates[0].status["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "SupportedVersion", "True");
        assert_eq!(
            find_condition(conditions, "example.com/PolicyReady")["message"].as_str(),
            Some("custom condition")
        );
    }

    #[test]
    fn http_route_status_reports_parent_conditions() {
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "backendRefs": [{"name": "api", "port": 8080}]
                }]
            }),
        );

        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        assert_eq!(parents.len(), 1);
        assert_eq!(
            parents[0]["controllerName"].as_str(),
            Some(FERRUM_GATEWAY_CONTROLLER_NAME)
        );
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "ResolvedRefs", "True");
        assert_condition(conditions, "Programmed", "True");
        assert_condition(conditions, "Conflicted", "False");
    }

    #[test]
    fn route_status_reports_no_matching_parent_for_missing_section_name() {
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge", "sectionName": "http1"}],
                "rules": [{
                    "backendRefs": [{"name": "api", "port": 8080}]
                }]
            }),
        );

        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "False");
        assert_eq!(
            find_condition(conditions, "Accepted")["reason"].as_str(),
            Some("NoMatchingParent")
        );
        assert_condition(conditions, "ResolvedRefs", "True");
        assert_condition(conditions, "Programmed", "False");
    }

    #[test]
    fn route_status_reports_no_matching_parent_for_missing_parent_ref_port() {
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge", "port": 81}],
                "rules": [{
                    "backendRefs": [{"name": "api", "port": 8080}]
                }]
            }),
        );

        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "False");
        assert_eq!(
            find_condition(conditions, "Accepted")["reason"].as_str(),
            Some("NoMatchingParent")
        );
        assert_condition(conditions, "ResolvedRefs", "True");
        assert_condition(conditions, "Programmed", "False");
    }

    #[test]
    fn route_status_reports_unresolved_cross_namespace_backend_ref() {
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "backendRefs": [{
                        "name": "api",
                        "namespace": "backend",
                        "port": 8080
                    }]
                }]
            }),
        );

        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_condition(conditions, "Programmed", "True");
        assert_eq!(
            find_condition(conditions, "Accepted")["reason"].as_str(),
            Some("Accepted")
        );
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("RefNotPermitted")
        );
    }

    #[test]
    fn route_status_reports_cross_namespace_parent_ref_not_allowed_with_resolved_refs_true() {
        let mut route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "name": "edge",
                    "namespace": "gateway-conformance-infra"
                }],
                "rules": [{
                    "backendRefs": [{"name": "api", "port": 8080}]
                }]
            }),
        );
        route.metadata.namespace = "gateway-conformance-web-backend".to_string();

        let gateway_class = ferrum_gateway_class();
        let mut gateway = ferrum_gateway("edge");
        gateway.metadata.namespace = "gateway-conformance-infra".to_string();
        let updates = plan_status_updates(
            &[gateway_class, gateway, route],
            options().with_source_namespaces(vec![]),
        );

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        assert_eq!(parents.len(), 1);
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "False");
        assert_condition(conditions, "ResolvedRefs", "True");
        assert_condition(conditions, "Programmed", "False");
        assert_eq!(
            find_condition(conditions, "Accepted")["reason"].as_str(),
            Some("NotAllowedByListeners")
        );
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("ResolvedRefs")
        );
    }

    #[test]
    fn route_status_scopes_not_allowed_to_disallowed_parent_ref() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [
                    {
                        "name": "web",
                        "port": 80,
                        "protocol": "HTTP",
                        "allowedRoutes": {
                            "namespaces": {"from": "All"},
                            "kinds": [{"kind": "HTTPRoute"}]
                        }
                    },
                    {
                        "name": "grpc",
                        "port": 8080,
                        "protocol": "HTTP",
                        "allowedRoutes": {
                            "namespaces": {"from": "All"},
                            "kinds": [{"kind": "GRPCRoute"}]
                        }
                    }
                ]
            }),
        );
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [
                    {"name": "edge", "sectionName": "web"},
                    {"name": "edge", "sectionName": "grpc"}
                ],
                "rules": [{
                    "backendRefs": [{"name": "api", "port": 8080}]
                }]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let web_parent = parents
            .iter()
            .find(|parent| parent["parentRef"]["sectionName"].as_str() == Some("web"))
            .expect("web parent status");
        let grpc_parent = parents
            .iter()
            .find(|parent| parent["parentRef"]["sectionName"].as_str() == Some("grpc"))
            .expect("grpc parent status");

        let web_conditions = web_parent["conditions"].as_array().unwrap();
        assert_condition(web_conditions, "Accepted", "True");
        assert_condition(web_conditions, "Programmed", "True");

        let grpc_conditions = grpc_parent["conditions"].as_array().unwrap();
        assert_condition(grpc_conditions, "Accepted", "False");
        assert_condition(grpc_conditions, "Programmed", "False");
        assert_eq!(
            find_condition(grpc_conditions, "Accepted")["reason"].as_str(),
            Some("NotAllowedByListeners")
        );
        assert_eq!(
            find_condition(grpc_conditions, "Programmed")["reason"].as_str(),
            Some("NotAllowedByListeners")
        );
    }

    #[test]
    fn route_status_reports_unresolved_non_service_backend_ref() {
        // Guards status `InvalidKind` against wording drift in the shared
        // backend-kind classifier: unknown groups/kinds must stay
        // `Accepted=True, ResolvedRefs=False` rather than flipping Accepted.
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "backendRefs": [{
                        "group": "example.com",
                        "kind": "ExternalService",
                        "name": "api",
                        "port": 8080
                    }]
                }]
            }),
        );

        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("InvalidKind")
        );
    }

    #[test]
    fn route_status_reports_unresolved_backend_ref_to_missing_service_port() {
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "backendRefs": [{
                        "name": "api",
                        "port": 9090
                    }]
                }]
            }),
        );
        let service = object(
            "Service",
            "api",
            json!({
                "selector": {"app": "api"},
                "ports": [{"name": "http", "port": 8080}]
            }),
        );

        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let updates = plan_status_updates(&[gateway_class, gateway, route, service], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("BackendNotFound")
        );
    }

    #[test]
    fn route_status_rejects_invalid_backend_ref_weight() {
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "backendRefs": [{
                        "name": "api",
                        "port": 8080,
                        "weight": 1_000_001
                    }]
                }]
            }),
        );

        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "False");
        assert_condition(conditions, "ResolvedRefs", "False");
        assert_condition(conditions, "Programmed", "False");
        assert_eq!(
            find_condition(conditions, "Accepted")["reason"].as_str(),
            Some("Invalid")
        );
        assert_eq!(
            find_condition(conditions, "ResolvedRefs")["reason"].as_str(),
            Some("Invalid")
        );
    }

    #[test]
    fn route_status_uses_no_rules_programmed_reason_for_empty_route() {
        let route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}]
            }),
        );

        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "ResolvedRefs", "True");
        assert_condition(conditions, "Programmed", "False");
        assert_eq!(
            find_condition(conditions, "Accepted")["reason"].as_str(),
            Some("NoRules")
        );
        assert_eq!(
            find_condition(conditions, "Programmed")["reason"].as_str(),
            Some("NoRules")
        );
    }

    #[test]
    fn tcp_route_status_reports_programmed_after_l4_materialization() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "tcp",
                    "port": 5432,
                    "protocol": "TCP",
                    "allowedRoutes": {"kinds": [{"kind": "TCPRoute"}]}
                }]
            }),
        );
        let route = object(
            "TCPRoute",
            "db",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "backendRefs": [{"name": "db", "port": 5432}]
                }]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "TCPRoute", "db");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "ResolvedRefs", "True");
        assert_condition(conditions, "Programmed", "True");
    }

    #[test]
    fn tcp_route_status_programmed_when_l4_listener_port_differs_from_backend_port() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [
                    {
                        "name": "web",
                        "port": 5432,
                        "protocol": "HTTP"
                    },
                    {
                        "name": "tcp",
                        "port": 15432,
                        "protocol": "TCP",
                        "allowedRoutes": {"kinds": [{"kind": "TCPRoute"}]}
                    }
                ]
            }),
        );
        let route = object(
            "TCPRoute",
            "db",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "backendRefs": [{"name": "db", "port": 5432}]
                }]
            }),
        );

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "TCPRoute", "db");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "ResolvedRefs", "True");
        assert_condition(conditions, "Programmed", "True");
    }

    #[test]
    fn route_status_does_not_match_overlapping_route_name_prefix() {
        let empty_route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}]
            }),
        );
        let programmed_overlap = object(
            "HTTPRoute",
            "api-httproute",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "backendRefs": [{"name": "api", "port": 8080}]
                }]
            }),
        );

        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let updates = plan_status_updates(
            &[gateway_class, gateway, empty_route, programmed_overlap],
            options(),
        );

        let empty_update = update_for(&updates, "HTTPRoute", "api");
        let parents = empty_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "Programmed", "False");
        assert_eq!(
            find_condition(conditions, "Programmed")["reason"].as_str(),
            Some("NoRules")
        );
    }

    #[test]
    fn newer_conflicting_route_reports_conflicted() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let older = route_with_created_at("api-a", "2026-01-01T00:00:00Z");
        let newer = route_with_created_at("api-b", "2026-01-02T00:00:00Z");

        let updates = plan_status_updates(&[gateway_class, gateway, newer, older], options());
        let newer_update = updates
            .iter()
            .find(|update| update.name == "api-b")
            .expect("newer route status");
        let parents = newer_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();

        assert_condition(conditions, "Accepted", "False");
        assert_condition(conditions, "Programmed", "False");
        assert_condition(conditions, "Conflicted", "True");
        assert_eq!(
            find_condition(conditions, "Accepted")["reason"].as_str(),
            Some("Conflicted")
        );
    }

    #[test]
    fn backend_lb_policy_status_planning_marks_newer_challenger_conflicted() {
        let mut older = object(
            "BackendLBPolicy",
            "older",
            json!({
                "targetRefs": [{"group": "", "kind": "Service", "name": "api"}],
                "sessionPersistence": {"type": "Cookie", "sessionName": "older"}
            }),
        );
        older.api_version = "gateway.networking.k8s.io/v1alpha2".to_string();
        older.metadata.creation_timestamp = Some("2026-01-01T00:00:00Z".to_string());

        let mut newer = object(
            "XBackendTrafficPolicy",
            "newer",
            json!({
                "targetRefs": [{"group": "", "kind": "Service", "name": "api"}],
                "sessionPersistence": {"type": "Cookie", "sessionName": "newer"}
            }),
        );
        newer.api_version = "gateway.networking.x-k8s.io/v1alpha1".to_string();
        newer.metadata.creation_timestamp = Some("2026-01-02T00:00:00Z".to_string());

        // Reversed input order must not change which policy is Conflicted.
        let updates = plan_status_updates(&[newer.clone(), older.clone()], options());
        let older_update = update_for(&updates, "BackendLBPolicy", "older");
        let newer_update = update_for(&updates, "XBackendTrafficPolicy", "newer");

        let older_condition = &older_update.status["ancestors"][0]["conditions"][0];
        assert_eq!(older_condition["status"], "True");
        assert_eq!(older_condition["reason"], "Accepted");

        let newer_condition = &newer_update.status["ancestors"][0]["conditions"][0];
        assert_eq!(newer_condition["status"], "False");
        assert_eq!(newer_condition["reason"], "Conflicted");
        assert!(
            !newer_condition["message"]
                .as_str()
                .unwrap_or("")
                .contains("api"),
            "Conflicted message must not echo the Service name"
        );
    }

    #[test]
    fn gateway_listener_attached_routes_counts_conflicted_attached_routes() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let older = route_with_created_at("api-a", "2026-01-01T00:00:00Z");
        let newer = route_with_created_at("api-b", "2026-01-02T00:00:00Z");

        let updates = plan_status_updates(&[gateway_class, gateway, newer, older], options());

        let gateway_update = update_for(&updates, "Gateway", "edge");
        let listener = listener_status_by_name(
            gateway_update.status["listeners"].as_array().unwrap(),
            "http",
        );
        assert_eq!(listener["attachedRoutes"].as_u64(), Some(2));
    }

    #[test]
    fn hostless_route_conflict_status_uses_listener_intersected_hostname() {
        let gateway_class = ferrum_gateway_class();
        let gateway = object(
            "Gateway",
            "edge",
            json!({
                "gatewayClassName": "ferrum",
                "listeners": [{
                    "name": "http",
                    "port": 80,
                    "protocol": "HTTP",
                    "hostname": "api.example.com"
                }]
            }),
        );
        let mut older = route_with_created_at("api-a", "2026-01-01T00:00:00Z");
        older.spec.as_object_mut().unwrap().remove("hostnames");
        let mut newer = route_with_created_at("api-b", "2026-01-02T00:00:00Z");
        newer.spec.as_object_mut().unwrap().remove("hostnames");

        let updates = plan_status_updates(&[gateway_class, gateway, newer, older], options());
        let newer_update = update_for(&updates, "HTTPRoute", "api-b");
        let parents = newer_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();

        assert_condition(conditions, "Accepted", "False");
        assert_condition(conditions, "Programmed", "False");
        assert_condition(conditions, "Conflicted", "True");
        assert_eq!(
            find_condition(conditions, "Accepted")["reason"].as_str(),
            Some("Conflicted")
        );
    }

    #[test]
    fn newer_conflicting_route_with_parent_ref_port_reports_conflicted() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let mut older = route_with_created_at("api-a", "2026-01-01T00:00:00Z");
        older.spec["parentRefs"] = json!([{"name": "edge", "port": 80}]);
        let mut newer = route_with_created_at("api-b", "2026-01-02T00:00:00Z");
        newer.spec["parentRefs"] = json!([{"name": "edge", "port": 80}]);

        let updates = plan_status_updates(&[gateway_class, gateway, newer, older], options());
        let newer_update = updates
            .iter()
            .find(|update| update.name == "api-b")
            .expect("newer route status");
        let parents = newer_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();

        assert_condition(conditions, "Accepted", "False");
        assert_condition(conditions, "Programmed", "False");
        assert_condition(conditions, "Conflicted", "True");
    }

    #[test]
    fn partially_conflicting_route_reports_accepted_and_conflicted() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let older = route_with_created_at("api-a", "2026-01-01T00:00:00Z");
        let mut mixed = object(
            "HTTPRoute",
            "api-b",
            json!({
                "hostnames": ["api.example.com"],
                "parentRefs": [{"name": "edge"}],
                "rules": [
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
                        "backendRefs": [{"name": "api", "port": 8080}]
                    },
                    {
                        "matches": [{"path": {"type": "PathPrefix", "value": "/admin"}}],
                        "backendRefs": [{"name": "admin", "port": 9090}]
                    }
                ]
            }),
        );
        mixed.metadata.creation_timestamp = Some("2026-01-02T00:00:00Z".to_string());

        let updates = plan_status_updates(&[gateway_class, gateway, mixed, older], options());
        let mixed_update = updates
            .iter()
            .find(|update| update.name == "api-b")
            .expect("partially conflicting route status");
        let parents = mixed_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();

        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "Programmed", "True");
        assert_condition(conditions, "Conflicted", "True");
    }

    #[test]
    fn translator_filtered_conflicts_keep_valid_route_unconflicted() {
        // When the translator drops an older sibling for invalid backendRefs,
        // its conflict list excludes that route. The status planner should
        // honour that filtered view rather than recomputing conflicts over
        // the full object set — otherwise a valid, materialized route ends
        // up with `Conflicted=True` against a sibling the data plane never
        // saw.
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let mut invalid_older = object(
            "HTTPRoute",
            "api-old",
            json!({
                "hostnames": ["api.example.com"],
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
                    "backendRefs": [{"name": "api", "port": 8080, "weight": 1_000_001}]
                }]
            }),
        );
        invalid_older.metadata.creation_timestamp = Some("2026-01-01T00:00:00Z".to_string());
        let mut valid_newer = object(
            "HTTPRoute",
            "api-new",
            json!({
                "hostnames": ["api.example.com"],
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
                    "backendRefs": [{"name": "api", "port": 8080}]
                }]
            }),
        );
        valid_newer.metadata.creation_timestamp = Some("2026-01-02T00:00:00Z".to_string());

        let objects = vec![gateway_class, gateway, valid_newer, invalid_older];
        // Simulate the translator's filtered conflict list: with the invalid
        // route skipped, the only surviving route has no peers to conflict
        // with, so the list is empty.
        let updates = plan_gateway_api_status_updates(&objects, options(), &[]);

        let valid_update = updates
            .iter()
            .find(|update| update.name == "api-new")
            .expect("valid route status");
        let parents = valid_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_condition(conditions, "Programmed", "True");
        assert_condition(conditions, "Conflicted", "False");
    }

    #[test]
    fn conflict_tie_breaker_uses_route_name_when_timestamps_match() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let left = route_with_created_at("api-a", "2026-01-01T00:00:00Z");
        let right = route_with_created_at("api-b", "2026-01-01T00:00:00Z");

        let updates = plan_status_updates(&[gateway_class, gateway, right, left], options());
        let loser = updates
            .iter()
            .find(|update| update.name == "api-b")
            .expect("name loser status");
        let parents = loser.status["parents"].as_array().unwrap();

        assert_condition(
            parents[0]["conditions"].as_array().unwrap(),
            "Conflicted",
            "True",
        );
    }

    #[test]
    fn unchanged_status_does_not_emit_update() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let mut route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{
                    "backendRefs": [{"name": "api", "port": 8080}]
                }]
            }),
        );
        let first = plan_status_updates(
            &[gateway_class.clone(), gateway.clone(), route.clone()],
            options(),
        );
        route.status = update_for(&first, "HTTPRoute", "api").status.clone();

        let second = plan_status_updates(&[gateway_class, gateway, route], options());

        assert!(second.iter().all(|update| update.kind != "HTTPRoute"));
    }

    #[test]
    fn status_updates_preserve_unknown_status_fields() {
        let gateway_class = ferrum_gateway_class();
        let mut gateway = ferrum_gateway("edge");
        gateway.status = json!({
            "addresses": [{"type": "IPAddress", "value": "10.0.0.10"}]
        });

        let updates = plan_status_updates(&[gateway_class, gateway], options());
        let gateway_update = update_for(&updates, "Gateway", "edge");

        assert_eq!(
            gateway_update.status["addresses"][0]["value"].as_str(),
            Some("10.0.0.10")
        );
        assert!(gateway_update.status["conditions"].is_array());
    }

    #[test]
    fn gateway_status_preserves_non_ferrum_conditions() {
        let gateway_class = ferrum_gateway_class();
        let mut gateway = ferrum_gateway("edge");
        gateway.status = json!({
            "conditions": [
                {
                    "type": "example.com/ExternalReady",
                    "status": "True",
                    "observedGeneration": 7,
                    "reason": "ExternalReady",
                    "message": "owned by another controller",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                },
                {
                    "type": "Accepted",
                    "status": "False",
                    "observedGeneration": 1,
                    "reason": "OldValue",
                    "message": "stale Ferrum condition",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }
            ]
        });

        let updates = plan_status_updates(&[gateway_class, gateway], options());
        let gateway_update = update_for(&updates, "Gateway", "edge");
        let conditions = gateway_update.status["conditions"].as_array().unwrap();

        assert_condition(conditions, "example.com/ExternalReady", "True");
        assert_condition(conditions, "Accepted", "True");
        assert_eq!(
            conditions
                .iter()
                .filter(
                    |condition| condition.get("type").and_then(Value::as_str) == Some("Accepted")
                )
                .count(),
            1
        );
    }

    #[test]
    fn route_status_preserves_non_ferrum_parent_entries() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let mut route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );
        route.status = json!({
            "parents": [{
                "parentRef": {"name": "edge"},
                "controllerName": "example.com/other-controller",
                "conditions": [{
                    "type": "Accepted",
                    "status": "True",
                    "observedGeneration": 3,
                    "reason": "Accepted",
                    "message": "owned by another controller",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }]
            }]
        });

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        assert_eq!(parents.len(), 2);
        assert!(parents.iter().any(|parent| {
            parent.get("controllerName").and_then(Value::as_str)
                == Some("example.com/other-controller")
        }));
        assert!(parents.iter().any(|parent| {
            parent.get("controllerName").and_then(Value::as_str)
                == Some(FERRUM_GATEWAY_CONTROLLER_NAME)
        }));
    }

    #[test]
    fn route_status_preserves_non_owned_parent_conditions() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let mut route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );
        route.status = json!({
            "parents": [{
                "parentRef": {"name": "edge"},
                "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME,
                "conditions": [{
                    "type": "example.com/CustomParentReady",
                    "status": "True",
                    "observedGeneration": 6,
                    "reason": "CustomParentReady",
                    "message": "custom parent condition",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }]
            }]
        });

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_eq!(
            find_condition(conditions, "example.com/CustomParentReady")["message"].as_str(),
            Some("custom parent condition")
        );
    }

    #[test]
    fn route_status_drops_stale_ferrum_parent_entries() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let mut route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );
        route.status = json!({
            "parents": [
                {
                    "parentRef": {"name": "old-edge"},
                    "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME,
                    "conditions": []
                },
                {
                    "parentRef": {"name": "edge"},
                    "controllerName": "example.com/other-controller",
                    "conditions": []
                }
            ]
        });

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        assert!(!parents.iter().any(|parent| {
            parent.get("controllerName").and_then(Value::as_str)
                == Some(FERRUM_GATEWAY_CONTROLLER_NAME)
                && parent.get("parentRef") == Some(&json!({"name": "old-edge"}))
        }));
        assert!(parents.iter().any(|parent| {
            parent.get("controllerName").and_then(Value::as_str)
                == Some(FERRUM_GATEWAY_CONTROLLER_NAME)
                && parent.get("parentRef") == Some(&json!({"name": "edge"}))
        }));
        assert!(parents.iter().any(|parent| {
            parent.get("controllerName").and_then(Value::as_str)
                == Some("example.com/other-controller")
        }));
    }

    #[test]
    fn detached_route_status_clears_ferrum_parent_entries() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let mut route = object(
            "HTTPRoute",
            "api",
            json!({
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );
        route.status = json!({
            "parents": [{
                "parentRef": {"name": "edge"},
                "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME,
                "conditions": []
            }]
        });

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        assert!(parents.is_empty());
    }

    #[test]
    fn route_status_matches_existing_parent_refs_after_defaulting() {
        let gateway_class = ferrum_gateway_class();
        let gateway = ferrum_gateway("edge");
        let mut route = object(
            "HTTPRoute",
            "api",
            json!({
                "parentRefs": [{"name": "edge"}],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }),
        );
        route.status = json!({
            "parents": [{
                "parentRef": {
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "namespace": "default",
                    "name": "edge"
                },
                "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME,
                "conditions": [{
                    "type": "Accepted",
                    "status": "True",
                    "observedGeneration": 7,
                    "reason": "Accepted",
                    "message": "Ferrum accepted and programmed this route",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }]
            }]
        });

        let updates = plan_status_updates(&[gateway_class, gateway, route], options());

        let route_update = update_for(&updates, "HTTPRoute", "api");
        let parents = route_update.status["parents"].as_array().unwrap();
        let conditions = parents[0]["conditions"].as_array().unwrap();
        assert_eq!(
            find_condition(conditions, "Accepted")["lastTransitionTime"].as_str(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    #[test]
    fn emitted_conditions_include_observed_generation() {
        let gateway_class = ferrum_gateway_class();

        let updates = plan_status_updates(&[gateway_class], options());

        let conditions = updates[0].status["conditions"].as_array().unwrap();
        assert_eq!(
            find_condition(conditions, "Accepted")["observedGeneration"].as_i64(),
            Some(7)
        );
    }

    #[test]
    fn status_apply_patch_contains_only_ferrum_owned_fields() {
        let update = GatewayApiStatusUpdate {
            api_version: "gateway.networking.k8s.io/v1".to_string(),
            kind: "Gateway".to_string(),
            namespace: "default".to_string(),
            name: "edge".to_string(),
            status: json!({
                "addresses": [{"type": "IPAddress", "value": "stale"}],
                "conditions": [{
                    "type": "Accepted",
                    "status": "True",
                    "observedGeneration": 7,
                    "reason": "Accepted",
                    "message": "Ferrum accepted this Gateway",
                    "lastTransitionTime": "2026-02-01T00:00:00Z"
                }]
            }),
            patch_gateway_addresses: false,
            patch_gateway_listeners: false,
        };
        let live_status = json!({
            "addresses": [{"type": "IPAddress", "value": "10.0.0.10"}],
            "conditions": [
                {
                    "type": "Accepted",
                    "status": "True",
                    "observedGeneration": 7,
                    "reason": "Accepted",
                    "message": "Ferrum accepted this Gateway",
                    "lastTransitionTime": "2026-03-01T00:00:00Z"
                },
                {
                    "type": "example.com/CustomReady",
                    "status": "True",
                    "observedGeneration": 8,
                    "reason": "CustomReady",
                    "message": "fresh custom status",
                    "lastTransitionTime": "2026-03-01T00:00:00Z"
                }
            ]
        });

        let patch = gateway_status_apply_patch_for_update(&update, Some(&live_status), "77")
            .expect("non-empty resourceVersion must produce an apply document");

        assert_eq!(
            patch["apiVersion"].as_str(),
            Some("gateway.networking.k8s.io/v1")
        );
        assert_eq!(patch["kind"].as_str(), Some("Gateway"));
        assert_eq!(patch["metadata"]["name"].as_str(), Some("edge"));
        assert_eq!(patch["metadata"]["namespace"].as_str(), Some("default"));
        assert_eq!(patch["metadata"]["resourceVersion"].as_str(), Some("77"));
        assert!(patch["status"].get("addresses").is_none());
        let conditions = patch["status"]["conditions"].as_array().unwrap();
        assert_condition(conditions, "Accepted", "True");
        assert_eq!(conditions.len(), 1);
        assert_eq!(
            conditions[0]["lastTransitionTime"].as_str(),
            Some("2026-03-01T00:00:00Z")
        );
        assert!(conditions.iter().all(|condition| {
            condition.get("type").and_then(Value::as_str) != Some("example.com/CustomReady")
        }));

        let listenerset_update = GatewayApiStatusUpdate {
            api_version: "gateway.networking.k8s.io/v1".to_string(),
            kind: "ListenerSet".to_string(),
            namespace: "default".to_string(),
            name: "extra".to_string(),
            status: json!({
                "conditions": [
                    {
                        "type": "Accepted",
                        "status": "True",
                        "observedGeneration": 7,
                        "reason": "Accepted",
                        "message": "[ferrum-edge] accepted",
                        "lastTransitionTime": "2026-02-01T00:00:00Z"
                    },
                    {
                        "type": "example.com/CustomReady",
                        "status": "True"
                    }
                ],
                "listeners": [{"name": "http", "conditions": []}],
                "example.com/foreignField": "must not be claimed"
            }),
            patch_gateway_addresses: false,
            patch_gateway_listeners: false,
        };
        let listenerset_patch =
            gateway_status_apply_patch_for_update(&listenerset_update, None, "11")
                .expect("non-empty resourceVersion must produce an apply document");
        assert_eq!(
            listenerset_patch["status"]["conditions"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        assert_eq!(
            listenerset_patch["status"]["conditions"][0]["type"].as_str(),
            Some("Accepted")
        );
        assert_eq!(
            listenerset_patch["status"]["listeners"][0]["name"].as_str(),
            Some("http")
        );
        assert!(
            listenerset_patch["status"]
                .get("example.com/foreignField")
                .is_none()
        );
    }

    #[test]
    fn route_status_merge_patch_uses_live_parents_and_resource_version() {
        let update = GatewayApiStatusUpdate {
            api_version: "gateway.networking.k8s.io/v1".to_string(),
            kind: "HTTPRoute".to_string(),
            namespace: "default".to_string(),
            name: "api".to_string(),
            status: json!({
                "parents": [
                    {
                        "parentRef": {"name": "edge"},
                        "controllerName": "example.com/stale-controller",
                        "conditions": []
                    },
                    {
                        "parentRef": {"name": "edge"},
                        "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME,
                        "conditions": [{"type": "Accepted", "status": "True"}]
                    }
                ]
            }),
            patch_gateway_addresses: false,
            patch_gateway_listeners: false,
        };
        let live_status = json!({
            "parents": [
                {
                    "parentRef": {"name": "edge"},
                    "controllerName": "example.com/fresh-controller",
                    "conditions": [{"type": "Accepted", "status": "True"}]
                },
                {
                    "parentRef": {"name": "old-edge"},
                    "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME,
                    "conditions": []
                }
            ]
        });

        let patch = route_status_merge_patch_for_update(&update, Some(&live_status), "42");

        let parents = patch["status"]["parents"].as_array().unwrap();
        assert_eq!(patch["metadata"]["resourceVersion"].as_str(), Some("42"));
        assert_eq!(parents.len(), 2);
        assert!(!parents.iter().any(|parent| {
            parent["controllerName"].as_str() == Some("example.com/stale-controller")
        }));
        assert!(parents.iter().any(|parent| {
            parent["controllerName"].as_str() == Some("example.com/fresh-controller")
        }));
        assert!(!parents.iter().any(|parent| {
            parent["controllerName"].as_str() == Some(FERRUM_GATEWAY_CONTROLLER_NAME)
                && parent["parentRef"]["name"].as_str() == Some("old-edge")
        }));
        assert!(parents.iter().any(|parent| {
            parent["controllerName"].as_str() == Some(FERRUM_GATEWAY_CONTROLLER_NAME)
                && parent["parentRef"]["name"].as_str() == Some("edge")
        }));
    }

    #[test]
    fn policy_status_merge_patch_never_writes_a_partial_ferrum_ancestor_list() {
        let ferrum_ancestor = |name: &str| {
            json!({
                "ancestorRef": {"group": "", "kind": "Service", "name": name},
                "controllerName": FERRUM_GATEWAY_CONTROLLER_NAME,
                "conditions": [{"type": "Accepted", "status": "True"}]
            })
        };
        let foreign_ancestor = |index: usize| {
            json!({
                "ancestorRef": {"group": "", "kind": "Service", "name": format!("svc-{index}")},
                "controllerName": "example.com/other-controller",
                "conditions": []
            })
        };
        let update = GatewayApiStatusUpdate {
            api_version: "gateway.networking.x-k8s.io/v1alpha1".to_string(),
            kind: "XBackendTrafficPolicy".to_string(),
            namespace: "default".to_string(),
            name: "sticky".to_string(),
            status: json!({"ancestors": [ferrum_ancestor("a"), ferrum_ancestor("b")]}),
            patch_gateway_addresses: false,
            patch_gateway_listeners: false,
        };

        // Third-party entries grew to leave room for only one of Ferrum's two
        // ancestors: Ferrum writes none rather than a truncated list.
        let crowded = json!({
            "ancestors": (0..MAX_POLICY_ANCESTORS - 1).map(foreign_ancestor).collect::<Vec<_>>()
        });
        let patch = policy_status_merge_patch_for_update(&update, Some(&crowded), "7");
        let ancestors = patch["status"]["ancestors"].as_array().unwrap();
        assert_eq!(ancestors.len(), MAX_POLICY_ANCESTORS - 1);
        assert!(!ancestors.iter().any(|ancestor| {
            ancestor["controllerName"].as_str() == Some(FERRUM_GATEWAY_CONTROLLER_NAME)
        }));

        // With room for both, both are written beside the retained entries.
        let roomy = json!({
            "ancestors": (0..MAX_POLICY_ANCESTORS - 2).map(foreign_ancestor).collect::<Vec<_>>()
        });
        let patch = policy_status_merge_patch_for_update(&update, Some(&roomy), "7");
        let ancestors = patch["status"]["ancestors"].as_array().unwrap();
        assert_eq!(ancestors.len(), MAX_POLICY_ANCESTORS);
        assert_eq!(
            ancestors
                .iter()
                .filter(|ancestor| {
                    ancestor["controllerName"].as_str() == Some(FERRUM_GATEWAY_CONTROLLER_NAME)
                })
                .count(),
            2
        );
    }

    #[test]
    fn status_apply_uses_stable_forced_field_manager() {
        let params = gateway_api_status_apply_params();

        assert_eq!(
            params.field_manager.as_deref(),
            Some(FERRUM_GATEWAY_CONTROLLER_NAME)
        );
        assert!(params.force);
    }

    #[test]
    fn gateway_class_apply_identity_is_cluster_scoped() {
        let update = GatewayApiStatusUpdate {
            api_version: "gateway.networking.k8s.io/v1".to_string(),
            kind: "GatewayClass".to_string(),
            namespace: String::new(),
            name: "ferrum".to_string(),
            status: json!({"conditions": []}),
            patch_gateway_addresses: false,
            patch_gateway_listeners: false,
        };

        let patch = gateway_status_apply_patch_for_update(&update, None, "9")
            .expect("non-empty resourceVersion must produce an apply document");

        assert_eq!(patch["metadata"]["name"].as_str(), Some("ferrum"));
        assert!(patch["metadata"].get("namespace").is_none());
        assert_eq!(patch["metadata"]["resourceVersion"].as_str(), Some("9"));
    }

    fn assert_condition(conditions: &[Value], condition_type: &str, status: &str) {
        assert_eq!(
            find_condition(conditions, condition_type)["status"].as_str(),
            Some(status),
            "unexpected status for {condition_type}"
        );
    }

    fn find_condition<'a>(conditions: &'a [Value], condition_type: &str) -> &'a Value {
        conditions
            .iter()
            .find(|condition| condition["type"].as_str() == Some(condition_type))
            .unwrap_or_else(|| panic!("missing condition {condition_type}"))
    }

    fn listener_status_by_name<'a>(listeners: &'a [Value], name: &str) -> &'a Value {
        listeners
            .iter()
            .find(|listener| listener["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("missing listener status {name}"))
    }

    fn tls_secret(name: &str, namespace: &str, valid: bool) -> K8sObject {
        use base64::Engine as _;

        let (cert, key) = if valid {
            (
                include_str!("../../tests/certs/server.crt"),
                include_str!("../../tests/certs/server.key"),
            )
        } else {
            ("Hello world", "Hello world")
        };
        let mut secret = object(
            "Secret",
            name,
            json!({
                "type": "kubernetes.io/tls",
                "data": {
                    "tls.crt": base64::engine::general_purpose::STANDARD.encode(cert),
                    "tls.key": base64::engine::general_purpose::STANDARD.encode(key),
                }
            }),
        );
        secret.api_version = "v1".to_string();
        secret.metadata.namespace = namespace.to_string();
        secret
    }

    fn tls_secret_with_mismatched_key(name: &str, namespace: &str) -> K8sObject {
        use base64::Engine as _;

        let key_pair =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate key");
        let mut secret = tls_secret(name, namespace, true);
        secret.spec["data"]["tls.key"] =
            json!(base64::engine::general_purpose::STANDARD.encode(key_pair.serialize_pem()));
        secret
    }

    fn reference_grant_for_gateway_secret(
        from_namespace: &str,
        to_namespace: &str,
        secret_name: &str,
    ) -> K8sObject {
        let mut grant = object(
            "ReferenceGrant",
            "allow-gateway-secret",
            json!({
                "from": [{
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "namespace": from_namespace
                }],
                "to": [{
                    "group": "",
                    "kind": "Secret",
                    "name": secret_name
                }]
            }),
        );
        grant.metadata.namespace = to_namespace.to_string();
        grant
    }
}
