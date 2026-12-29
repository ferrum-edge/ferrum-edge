//! Status sub-resource patcher for Istio CRDs.
//!
//! Operators run `kubectl describe authorizationpolicy <name>` (and the
//! sibling commands for the other Istio CRDs) to see how Ferrum
//! interpreted their policy. Without a `status.conditions[]` block, those
//! commands return only the operator-supplied `spec`, with no visible
//! signal that Ferrum accepted/rejected the policy or what it actually
//! programmed. This module fills that gap.
//!
//! All ten translated Istio CRDs are covered:
//!
//! - `AuthorizationPolicy` — status confirms `ALLOW` with no rules
//!   compiles to a synthetic never-match rule (Istio allow-nothing
//!   semantics), or that the policy was rejected with a translator error.
//! - `PeerAuthentication` — status confirms the resolved mTLS mode
//!   (UNSET inherits the next-higher tier, PERMISSIVE when none applies)
//!   and surfaces port-level overrides.
//! - `DestinationRule` — status reports whether the rule's host could be
//!   matched and which `connectionPool` knobs landed vs. were deferred.
//! - `VirtualService` — status reports host/HTTP-route counts. `tcp`/`tls` L4
//!   route blocks are translated to stream proxies (port / SNI-passthrough);
//!   HTTP `mirror`/`rewrite`/`redirect`/`corsPolicy` are translated. L4 match
//!   predicates (source identity/labels, CIDRs, and gateways) compile onto the
//!   stream matcher; weighted multi-destination splits materialize an
//!   upstream-backed stream proxy, while malformed predicates,
//!   `destination.subset`, and invalid weights are rejected fail-closed
//!   (`Invalid`).
//! - `ServiceEntry` — status reports the resolved `resolution`/`location`
//!   and host/endpoint/port counts.
//! - `RequestAuthentication` — status reports the resolved scope and the
//!   number of JWT rules (permissive-by-default semantics).
//! - `Sidecar` — status reports the egress scope and the modeled `ingress[]`
//!   listener count. Only ingress entries Ferrum cannot model (an inadmissible
//!   Unix-socket path, non-loopback `defaultEndpoint`, or unrecognized/UDP
//!   protocol) remain in `deferred_fields`; resolvable HTTP- and stream-family
//!   listeners are materialized.
//! - `Telemetry` — status reports which sections (tracing / metrics /
//!   accessLogging) are present.
//! - `WorkloadEntry` — status reports the derived SPIFFE service account
//!   and service binding.
//! - `ProxyConfig` — status reports resolved scope plus concurrency / image /
//!   environment / tracing.sampling translation outcome. Istio's
//!   `proxyconfigs.networking.istio.io` CRD declares `subresources.status`
//!   (authoritative Istio API manifests), so FerrumAccepted is writable.
//!   Only `selector`, `concurrency`, `image`, and `environmentVariables`
//!   exist in that CRD's structural spec schema, so cluster-sourced objects
//!   always report `tracing.sampling: <unset>` — the API server prunes
//!   `spec.tracing`, which arrives over native/file/xDS mesh config instead.
//!
//! For each kind a rejection (`K8sTranslateError`) flips `FerrumAccepted`
//! to `False`/`Invalid` with the translator's reason, so a hard rejection
//! is never silent to operators.
//!
//! ## Subresource availability
//!
//! Istio's own CRD manifests include `subresources: { status: {} }` on the
//! Istio CRDs, so `patch_status` works against any standard Istio install.
//! If a cluster has stripped the subresource (rare; usually an intentional
//! admission-policy decision), `patch_status` returns
//! `kube::Error::Api(_)` with `code: 404` — the writer skips that object's
//! write with a warn and an `istio_status_unsupported` count, never panics,
//! never aborts reconcile. Nothing remembers the outcome: the planner keeps
//! emitting an update for every such object whose live status differs (always,
//! when no write can land), so each reconcile costs one `get_status` and one
//! warn per affected object until the subresource is restored or
//! `watch_istio` is turned off. The Gateway API path uses the same defensive
//! pattern; see [`status.rs`].
//!
//! ## Concurrency
//!
//! JSON Merge Patch (RFC 7396) replaces `status.conditions[]` as one
//! array. `Patch::Merge` is not Server-Side Apply: setting
//! `field_manager` does not create per-condition SSA ownership or close
//! the GET → merge → PATCH race. Each attempt therefore:
//!
//! 1. reads the live status subresource;
//! 2. captures `metadata.resourceVersion` and UID;
//! 3. merges only `Ferrum*` condition types into the latest foreign
//!    array, leaving unrelated status fields untouched;
//! 4. writes a merge patch that includes those optimistic-concurrency
//!    preconditions.
//!
//! HTTP 409 triggers a bounded re-read/re-merge/retry. A plan without a
//! watch-snapshot UID is refused before GET/PATCH. UID change,
//! delete/recreate, not-found, unsupported status subresource, or
//! exhausted retries abort without falling back to an unversioned write.
//! `field_manager = "ferrum.io/istio-controller"` remains an identity
//! string on the merge patch (distinct from the Gateway API writer), not
//! an apply-conflict detector.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use kube::Client;
use kube::api::{Api, ApiResource, DynamicObject, Patch, PatchParams};
use serde_json::{Value, json};
use tokio::time::Instant as TokioInstant;
use tracing::warn;

use crate::config_sources::k8s::{
    K8sObject, K8sResourceKey, K8sTranslateError, K8sTranslation, K8sTranslationOptions,
    RefusedTargetRefsReach, SidecarOutboundPolicy, VirtualServiceGatewayRefusals,
    VirtualServiceMeshL4Scope, classify_sidecar_outbound_traffic_policy, refused_destination_rule,
    refused_sidecar, route_local_fault_delay_for_rule,
    service_entry_endpoint_is_network_gateway_only, service_entry_spec_has_udp_exact_host,
    service_entry_spec_has_udp_wildcard_host,
    service_entry_spec_has_unresolvable_static_http_wildcard_host,
    service_entry_spec_has_unresolvable_stream_wildcard_host_with_endpoint_count,
    sidecar_selector_from_istio, translate_k8s_objects_collecting_skips,
    virtual_service_mesh_l4_scope, workload_entry_service_key_from_host,
    workload_selector_from_istio,
};
use crate::k8s_controller::metrics::ControllerMetrics;
use crate::k8s_controller::status::{
    NAMESPACE_HELD_REASON, ROUTE_CONFIGURATION_REFUSED_DETAIL, ROUTE_CONFIGURATION_REFUSED_REASON,
    StatusTranslationReuse, namespace_held_detail,
};
use crate::k8s_controller::status_budget::{
    STATUS_BATCH_BUDGET, STATUS_UPDATE_BUDGET, StatusOperation, await_status_operation,
};
use crate::k8s_controller::status_plan::{
    StatusPlanBudget, fair_work_window_iter, select_fair_work_window,
};
use crate::modes::mesh::dns_proxy::{DnsAudience, service_entry_dns_audience};
use crate::modes::mesh::{ServiceEntryEgressConflict, service_entry_egress_conflicts};

const ISTIO_STATUS_PATCH_MAX_ATTEMPTS: usize = 5;
const ISTIO_STATUS_PATCH_RETRY_BASE_MS: u64 = 10;
const ISTIO_STATUS_PATCH_RETRY_DEADLINE: Duration = Duration::from_secs(2);

/// Field manager stamped on every Istio status merge patch.
///
/// This is an identity string for `PatchParams.field_manager`. It does
/// **not** enable Server-Side Apply ownership or conflict detection;
/// concurrency is the resourceVersion/UID precondition on each merge
/// patch. Distinct from the Gateway API writer's controller name so the
/// two writers remain identifiable if they ever share a resource.
pub const FERRUM_ISTIO_CONTROLLER_NAME: &str = "ferrum.io/istio-controller";

/// One Istio CRD status patch. Built by [`plan_istio_status_updates`] and
/// applied to the API server by [`IstioStatusWriter::patch_updates`].
#[derive(Debug, Clone, PartialEq)]
pub struct IstioStatusUpdate {
    pub api_version: String,
    pub kind: String,
    pub namespace: String,
    pub name: String,
    /// Planned object UID from the watch-cache snapshot. Required for every
    /// production plan: an empty UID cannot bind object identity, so the
    /// writer refuses the write before GET/PATCH. A live GET with a
    /// different UID is treated as delete/recreate and aborts the write.
    pub uid: String,
    /// Desired `status` sub-object. The writer extracts
    /// `status.conditions[]` from this and merges it into the live status.
    pub status: Value,
    /// Optional translator detail block. Surfaces as
    /// `status.ferrum.translation = {...}` so operators can grep for it
    /// in `kubectl describe`/`kubectl get -o json`.
    pub ferrum_detail: Option<Value>,
}

#[derive(Clone)]
pub struct IstioStatusWriter {
    client: Client,
    metrics: Option<Arc<ControllerMetrics>>,
}

impl IstioStatusWriter {
    pub fn new(client: Client) -> Self {
        Self {
            client,
            metrics: None,
        }
    }

    /// Attach unlabeled controller counters for conflict/retry outcomes.
    pub fn with_metrics(mut self, metrics: Arc<ControllerMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Apply each update via `Api::patch_status` with a resourceVersion/UID
    /// compare-and-swap. Failures on individual resources (missing status
    /// subresource, not-found, recreate, or a transient API-server hiccup)
    /// are logged and skipped — they never abort reconcile. Exhausted
    /// conflicts return a retryable error so the caller can alert without
    /// falling back to an unversioned write. Returns the first error so
    /// callers can metric / alert on the failure rate without losing the
    /// rest of the batch.
    pub async fn patch_updates(&self, updates: Vec<IstioStatusUpdate>) -> Result<(), kube::Error> {
        // One deadline for the whole batch (issue #4239): this is awaited inline
        // on the serialized reconcile loop, so an unbounded per-object write
        // would stop every other object's status from being published for as
        // long as the API server keeps the request open.
        let deadline = TokioInstant::now() + STATUS_BATCH_BUDGET;
        // Take `updates` by value and consume via `into_iter` so the per-
        // update closure / async block owns its `update` rather than
        // capturing `&IstioStatusUpdate`. Otherwise the spawned reconciler
        // future fails rustc's HRTB Send check on `&IstioStatusUpdate`.
        let client = self.client.clone();
        let metrics = self.metrics.clone();
        let futures = updates.into_iter().filter_map(move |update| {
            let Some(ar) = istio_api_resource(&update) else {
                warn!(
                    api_version = %update.api_version,
                    kind = %update.kind,
                    namespace = %update.namespace,
                    name = %update.name,
                    "Skipping Istio status update for unsupported resource version"
                );
                return None;
            };
            // All Istio CRDs we patch in this PR are namespaced.
            let api: Api<DynamicObject> =
                Api::namespaced_with(client.clone(), &update.namespace, &ar);
            let name = update.name.clone();
            let kind = update.kind.clone();
            let namespace = update.namespace.clone();
            let metrics = metrics.clone();
            Some(async move {
                let result = await_status_operation(
                    StatusOperation {
                        phase: "update",
                        kind: &update.kind,
                        namespace: &update.namespace,
                        name: &update.name,
                    },
                    deadline,
                    STATUS_UPDATE_BUDGET,
                    metrics.as_deref(),
                    patch_istio_status_with_retry(&api, &update, metrics.as_deref()),
                )
                .await;
                (kind, namespace, name, result)
            })
        });
        let mut first_error: Option<kube::Error> = None;
        for (kind, namespace, name, result) in join_all(futures).await {
            if let Err(error) = result {
                warn!(
                    %kind,
                    %namespace,
                    %name,
                    error = %error,
                    "Istio status patch failed (CRD may not have a status subresource enabled)"
                );
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

/// Map the update's `apiVersion + kind` onto the [`ApiResource`] that
/// `kube-rs` needs for `Api::namespaced_with`. Returns `None` for
/// unknown versions so the writer can skip them with a warn instead of
/// panicking — the alternative is propagating an `Option<ApiResource>`
/// through the whole pipeline.
fn istio_api_resource(update: &IstioStatusUpdate) -> Option<ApiResource> {
    let (group, version) = update.api_version.split_once('/')?;
    // Keep the plural/group mapping in lock-step with `ISTIO_CRDS` in
    // `src/k8s_controller/watcher.rs` — that array is the source of truth for
    // which kinds the controller translates. (`ISTIO_GATEWAY_CRD` is watched
    // beside it, but the Gateway gets no Ferrum status.)
    let plural = match (update.kind.as_str(), group, version) {
        ("AuthorizationPolicy", "security.istio.io", _) => "authorizationpolicies",
        ("PeerAuthentication", "security.istio.io", _) => "peerauthentications",
        ("RequestAuthentication", "security.istio.io", _) => "requestauthentications",
        ("DestinationRule", "networking.istio.io", _) => "destinationrules",
        ("VirtualService", "networking.istio.io", _) => "virtualservices",
        ("ServiceEntry", "networking.istio.io", _) => "serviceentries",
        ("WorkloadEntry", "networking.istio.io", _) => "workloadentries",
        ("Sidecar", "networking.istio.io", _) => "sidecars",
        ("Telemetry", "telemetry.istio.io", _) => "telemetries",
        ("ProxyConfig", "networking.istio.io", "v1beta1") => "proxyconfigs",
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

async fn patch_istio_status_with_retry(
    api: &Api<DynamicObject>,
    update: &IstioStatusUpdate,
    metrics: Option<&ControllerMetrics>,
) -> Result<(), kube::Error> {
    if update.uid.is_empty() {
        bump_istio_status_metric(metrics, |m| &m.istio_status_missing_uid);
        warn!(
            api_version = %update.api_version,
            kind = %update.kind,
            namespace = %update.namespace,
            name = %update.name,
            "Istio status plan omitted object UID; refusing write"
        );
        return Ok(());
    }
    let deadline = Instant::now() + ISTIO_STATUS_PATCH_RETRY_DEADLINE;
    let params = istio_status_patch_params();
    for attempt in 1..=ISTIO_STATUS_PATCH_MAX_ATTEMPTS {
        let live = match api.get_status(&update.name).await {
            Ok(live) => live,
            Err(error) if kube_error_is_unsupported_status(&error) => {
                bump_istio_status_metric(metrics, |m| &m.istio_status_unsupported);
                warn!(
                    api_version = %update.api_version,
                    kind = %update.kind,
                    namespace = %update.namespace,
                    name = %update.name,
                    "Istio status resource or subresource is not served; skipping write"
                );
                return Ok(());
            }
            Err(error) if kube_error_is_not_found(&error) => {
                bump_istio_status_metric(metrics, |m| &m.istio_status_not_found);
                warn!(
                    api_version = %update.api_version,
                    kind = %update.kind,
                    namespace = %update.namespace,
                    name = %update.name,
                    "Istio status object was not found; skipping write"
                );
                return Ok(());
            }
            Err(error) => return Err(error),
        };

        let Some(resource_version) = live
            .metadata
            .resource_version
            .as_deref()
            .filter(|value| !value.is_empty())
        else {
            warn!(
                api_version = %update.api_version,
                kind = %update.kind,
                namespace = %update.namespace,
                name = %update.name,
                "Istio status read returned no resourceVersion; skipping write"
            );
            return Ok(());
        };
        let Some(uid) = live
            .metadata
            .uid
            .as_deref()
            .filter(|value| !value.is_empty())
        else {
            warn!(
                api_version = %update.api_version,
                kind = %update.kind,
                namespace = %update.namespace,
                name = %update.name,
                "Istio status read returned no UID; skipping write"
            );
            return Ok(());
        };
        if update.uid != uid {
            bump_istio_status_metric(metrics, |m| &m.istio_status_recreated);
            warn!(
                api_version = %update.api_version,
                kind = %update.kind,
                namespace = %update.namespace,
                name = %update.name,
                "Istio status object UID changed (delete/recreate); aborting stale status plan"
            );
            return Ok(());
        }

        maybe_intercept_after_live_get(attempt).await;

        let patch = istio_status_patch(update, live.data.get("status"), resource_version, uid);
        match api
            .patch_status(&update.name, &params, &Patch::Merge(&patch))
            .await
        {
            Ok(_) => {
                if attempt > 1 {
                    bump_istio_status_metric(metrics, |m| &m.istio_status_retries);
                }
                return Ok(());
            }
            Err(error) if kube_error_is_conflict(&error) => {
                bump_istio_status_metric(metrics, |m| &m.istio_status_conflicts);
                let delay = istio_status_retry_delay(attempt);
                if attempt < ISTIO_STATUS_PATCH_MAX_ATTEMPTS && Instant::now() + delay < deadline {
                    tokio::time::sleep(delay).await;
                    continue;
                }
                bump_istio_status_metric(metrics, |m| &m.istio_status_retry_exhausted);
                warn!(
                    api_version = %update.api_version,
                    kind = %update.kind,
                    namespace = %update.namespace,
                    name = %update.name,
                    attempts = attempt,
                    "Istio status remained conflicted; leaving newer foreign status intact"
                );
                return Err(error);
            }
            Err(error) if kube_error_is_unsupported_status(&error) => {
                bump_istio_status_metric(metrics, |m| &m.istio_status_unsupported);
                warn!(
                    api_version = %update.api_version,
                    kind = %update.kind,
                    namespace = %update.namespace,
                    name = %update.name,
                    "Istio status resource or subresource is not served; skipping write"
                );
                return Ok(());
            }
            Err(error) if kube_error_is_not_found(&error) => {
                bump_istio_status_metric(metrics, |m| &m.istio_status_not_found);
                warn!(
                    api_version = %update.api_version,
                    kind = %update.kind,
                    namespace = %update.namespace,
                    name = %update.name,
                    "Istio status object was not found; skipping write"
                );
                return Ok(());
            }
            Err(error) => return Err(error),
        }
    }

    Ok(())
}

fn istio_status_patch_params() -> PatchParams {
    PatchParams {
        field_manager: Some(FERRUM_ISTIO_CONTROLLER_NAME.to_string()),
        ..PatchParams::default()
    }
}

fn kube_error_is_conflict(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(response) if response.code == 409)
}

/// Any other 404 on the status subresource.
///
/// This covers a deleted object **and** a CRD served without
/// `subresources: { status: {} }`: the apiserver's CRD handler answers an
/// unhandled subresource with the ordinary `NewNotFound` response for the named
/// object, so the two are indistinguishable on the wire. That is why the
/// stripped-subresource case is counted here rather than under
/// `istio_status_unsupported`; both outcomes skip the write either way.
fn kube_error_is_not_found(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(response) if response.code == 404)
        && !kube_error_is_unsupported_status(error)
}

/// The API server does not serve this resource at all.
///
/// HTTP 405, or a 404 whose body says the requested *resource* could not be
/// found (the Istio CRD or the watched version is gone). It is **not** the
/// stripped-`status`-subresource signal — see [`kube_error_is_not_found`].
fn kube_error_is_unsupported_status(error: &kube::Error) -> bool {
    match error {
        kube::Error::Api(response) if response.code == 405 => true,
        kube::Error::Api(response) if response.code == 404 => response
            .message
            .contains("could not find the requested resource"),
        _ => false,
    }
}

fn istio_status_retry_delay(attempt: usize) -> Duration {
    let exponent = attempt.saturating_sub(1).min(6) as u32;
    let base_ms = ISTIO_STATUS_PATCH_RETRY_BASE_MS
        .saturating_mul(1_u64 << exponent)
        .min(100);
    let jitter_window_ms = (base_ms / 2).max(1);
    let jitter_ms = crate::util::backoff::random_backoff_entropy() % jitter_window_ms;
    Duration::from_millis(base_ms.saturating_sub(base_ms / 4) + jitter_ms)
}

fn bump_istio_status_metric(
    metrics: Option<&ControllerMetrics>,
    pick: impl Fn(&ControllerMetrics) -> &std::sync::atomic::AtomicU64,
) {
    if let Some(metrics) = metrics {
        pick(metrics).fetch_add(1, Ordering::Relaxed);
    }
}

static WRITE_INTERCEPT_PAIR: Mutex<
    Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
> = Mutex::new(None);

/// Install a one-shot GET/PATCH intercept for live competing-writer tests.
///
/// After the first live GET that still matches the planned UID, the writer
/// signals `after_get` and waits for `resume` before issuing PATCH. Production
/// never installs a pair.
pub(crate) fn install_istio_status_write_intercept_for_test(
    after_get: tokio::sync::oneshot::Sender<()>,
    resume: tokio::sync::oneshot::Receiver<()>,
) {
    if let Ok(mut slot) = WRITE_INTERCEPT_PAIR.lock() {
        *slot = Some((after_get, resume));
    }
}

pub(crate) fn clear_istio_status_write_intercept_for_test() {
    if let Ok(mut slot) = WRITE_INTERCEPT_PAIR.lock() {
        *slot = None;
    }
}

async fn maybe_intercept_after_live_get(attempt: usize) {
    if attempt != 1 {
        return;
    }
    let pair = WRITE_INTERCEPT_PAIR
        .lock()
        .ok()
        .and_then(|mut slot| slot.take());
    if let Some((after_get, resume)) = pair {
        let _ = after_get.send(());
        let _ = resume.await;
    }
}

/// Plan a batch of [`IstioStatusUpdate`]s for the supported Istio CRDs in
/// `objects`, translating them once.
///
/// The reconciler already holds the translation it published, so it calls
/// [`plan_istio_status_updates_budgeted`] with that instead.
pub fn plan_istio_status_updates(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
) -> Vec<IstioStatusUpdate> {
    let Some((translation, errors)) =
        translate_k8s_objects_collecting_skips(objects, options.clone())
    else {
        return Vec::new();
    };
    plan_istio_status_updates_budgeted(
        objects,
        options,
        &StatusTranslationReuse::from_owned(translation, errors),
        StatusPlanBudget::unlimited(0),
    )
    .updates
}

/// Outcome of a budgeted Istio status planning pass.
#[derive(Debug, Clone, PartialEq)]
pub struct IstioStatusPlanOutcome {
    pub updates: Vec<IstioStatusUpdate>,
    pub next_cursor: usize,
    pub eligible_candidates: usize,
    pub planned_candidates: usize,
}

/// Plan Istio status updates from the published translation of `objects`, with
/// an optional fair work budget applied before expensive per-object status
/// construction. Accept/reject comes from the refusals collected while
/// producing that translation (#2397).
pub fn plan_istio_status_updates_budgeted(
    objects: &[K8sObject],
    options: K8sTranslationOptions,
    reuse: &StatusTranslationReuse,
    budget: StatusPlanBudget,
) -> IstioStatusPlanOutcome {
    let mut eligible: Vec<&K8sObject> = objects
        .iter()
        .filter(|object| is_supported_istio_kind(&object.kind) && !object.metadata.uid.is_empty())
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

    let window = select_fair_work_window(eligible.len(), budget);
    // One pass over the translated ServiceEntries for the whole plan: which
    // external hosts, ports and destinations each entry loses to an earlier one.
    let service_entry_conflicts = reuse
        .translation
        .config
        .mesh
        .as_deref()
        .filter(|_| eligible.iter().any(|object| object.kind == "ServiceEntry"))
        .map(|mesh| {
            service_entry_egress_conflicts(&mesh.service_entries, &mesh.istio_root_namespace)
        })
        .unwrap_or_default();
    let mut updates = Vec::new();
    for (_, object) in fair_work_window_iter(&eligible, window) {
        let result = reuse.result_for(object);
        let (status, ferrum_detail) = match object.kind.as_str() {
            "AuthorizationPolicy" => {
                let target_reach = reuse
                    .translation
                    .refused_authorization_policy_reach
                    .get(&K8sResourceKey::from_object(object));
                authorization_policy_status(object, result, &options, target_reach)
            }
            "PeerAuthentication" => {
                peer_authentication_status(object, result, &options.istio_root_namespace)
            }
            "DestinationRule" => destination_rule_status(object, result, &options),
            "VirtualService" => virtual_service_status(
                object,
                result,
                &options.cluster_domain,
                virtual_service_withheld(object, reuse),
                closed_virtual_service_hosts(object, reuse),
            ),
            "ServiceEntry" => {
                let conflicts = service_entry_conflicts
                    .get(&(
                        object.metadata.namespace.clone(),
                        object.metadata.name.clone(),
                    ))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                service_entry_status(object, result, conflicts, &options.cluster_domain)
            }
            "RequestAuthentication" => request_authentication_status(object, result, &options),
            "WorkloadEntry" => workload_entry_status(object, result, &options.cluster_domain),
            "Sidecar" => sidecar_status(
                object,
                result,
                &options.istio_root_namespace,
                options.mesh_sidecar_ingress_enforced,
            ),
            "Telemetry" => telemetry_status(object, result),
            "ProxyConfig" => proxy_config_status(object, result, &options.istio_root_namespace),
            _ => continue,
        };
        if status == object.status && ferrum_detail_matches(&object.status, &ferrum_detail) {
            continue;
        }
        updates.push(IstioStatusUpdate {
            api_version: object.api_version.clone(),
            kind: object.kind.clone(),
            namespace: object.metadata.namespace.clone(),
            name: object.metadata.name.clone(),
            uid: object.metadata.uid.clone(),
            status,
            ferrum_detail,
        });
    }

    IstioStatusPlanOutcome {
        updates,
        next_cursor: window.next_cursor,
        eligible_candidates: eligible.len(),
        planned_candidates: window.take,
    }
}

fn ferrum_detail_matches(status: &Value, desired: &Option<Value>) -> bool {
    desired
        .as_ref()
        .is_none_or(|detail| status.get("ferrum") == Some(detail))
}

/// JSON Merge Patch (RFC 7396) that turns `live` into exactly `desired`.
///
/// For objects on both sides this recurses key by key and adds an explicit
/// `null` for every live key `desired` lacks; anything else (scalars, arrays,
/// or a type change) replaces the live value wholesale, as merge patch does.
/// Recursion follows `desired`, which Ferrum builds, so its depth is bounded
/// by Ferrum's own detail shape rather than by the live object.
fn merge_patch_replacing(live: Option<&Value>, desired: &Value) -> Value {
    let (Some(Value::Object(live)), Value::Object(desired)) = (live, desired) else {
        return desired.clone();
    };
    let mut patch = serde_json::Map::with_capacity(desired.len());
    for (key, desired_value) in desired {
        patch.insert(
            key.clone(),
            merge_patch_replacing(live.get(key), desired_value),
        );
    }
    for key in live.keys() {
        if !desired.contains_key(key) {
            patch.insert(key.clone(), Value::Null);
        }
    }
    Value::Object(patch)
}

fn is_supported_istio_kind(kind: &str) -> bool {
    matches!(
        kind,
        "AuthorizationPolicy"
            | "PeerAuthentication"
            | "RequestAuthentication"
            | "DestinationRule"
            | "VirtualService"
            | "ServiceEntry"
            | "WorkloadEntry"
            | "Sidecar"
            | "Telemetry"
            | "ProxyConfig"
    )
}

/// Build the JSON Merge Patch for an Istio CRD status subresource.
///
/// The Istio CRDs' `status` is freeform — Istio writes
/// `status.observedGeneration` and `status.validationMessages[]`. We
/// stamp our own `status.conditions[]` (K8s standard `Condition` shape)
/// next to whatever Istio wrote, plus a `status.ferrum.translation`
/// block carrying translator detail. The live status is merged
/// condition-by-condition so we don't clobber Istio's own fields.
/// `resource_version` and `uid` are copied into `metadata` so the API
/// server rejects the write if the object changed since this GET.
fn istio_status_patch(
    update: &IstioStatusUpdate,
    live_status: Option<&Value>,
    resource_version: &str,
    uid: &str,
) -> Value {
    let mut status_patch = serde_json::Map::new();

    // Owned conditions from `update.status`, merged with the live array
    // so we don't accidentally remove or duplicate non-Ferrum-owned
    // conditions.
    let desired_conditions =
        update
            .status
            .get("conditions")
            .and_then(Value::as_array)
            .map(|conditions| {
                conditions
                    .iter()
                    .filter(|condition| {
                        condition.get("type").and_then(Value::as_str).is_some_and(
                            |condition_type| condition_type.starts_with(FERRUM_CONDITION_PREFIX),
                        )
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
    let live_conditions = live_status
        .and_then(|status| status.get("conditions"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let merged = merge_owned_conditions(live_conditions, desired_conditions);
    status_patch.insert("conditions".to_string(), Value::Array(merged));

    if let Some(detail) = &update.ferrum_detail {
        // Pin the Ferrum-specific block under `status.ferrum` so the
        // existing `status` fields Istio writes stay untouched. This is
        // a JSON Merge Patch so `null` would delete; only insert when
        // Some. The detail's key set differs per outcome (a rejection
        // carries `translation.error`, an acceptance does not), and RFC 7396
        // leaves keys absent from the patch untouched, so every key the live
        // block has but the desired one lacks is deleted explicitly. Without
        // that a fixed resource would keep its stale `error` beside
        // `FerrumAccepted=True`, and `ferrum_detail_matches` would never
        // match again, re-patching the object on every reconcile.
        let live_detail = live_status.and_then(|status| status.get("ferrum"));
        status_patch.insert(
            "ferrum".to_string(),
            merge_patch_replacing(live_detail, detail),
        );
    }

    let mut patch = serde_json::Map::new();
    patch.insert(
        "metadata".to_string(),
        json!({
            "resourceVersion": resource_version,
            "uid": uid,
        }),
    );
    patch.insert("status".to_string(), Value::Object(status_patch));
    Value::Object(patch)
}

/// Merge owned (`Ferrum*`) conditions into the live conditions list,
/// preserving any conditions written by other controllers (Istio
/// itself, Gateway API translator, etc.). A condition is considered
/// owned by Ferrum iff its `type` starts with the
/// [`FERRUM_CONDITION_PREFIX`] sentinel.
fn merge_owned_conditions(
    live_conditions: Vec<Value>,
    desired_conditions: Vec<Value>,
) -> Vec<Value> {
    let desired_types: std::collections::HashSet<String> = desired_conditions
        .iter()
        .filter_map(|c| c.get("type").and_then(Value::as_str).map(ToOwned::to_owned))
        .collect();
    // Index the LIVE conditions by type so a value-unchanged desired condition
    // can carry the live `lastTransitionTime` forward. `condition()` computes
    // the timestamp against the planning snapshot (the watch cache, which can
    // lag the live status); without this second, live-status preservation layer
    // a value-unchanged `FerrumAccepted` condition would be stamped with
    // `now()` whenever the cache and live status diverge, making the
    // K8s-standard `lastTransitionTime` flap (it should change only on a real
    // status transition). The Gateway API writer already guards this via the
    // same shared `preserve_unchanged_transition_time` helper.
    let live_by_type: std::collections::HashMap<String, Value> = live_conditions
        .iter()
        .filter_map(|c| {
            c.get("type")
                .and_then(Value::as_str)
                .map(|condition_type| (condition_type.to_owned(), c.clone()))
        })
        .collect();
    let mut merged: Vec<Value> = live_conditions
        .into_iter()
        .filter(|existing| {
            let Some(condition_type) = existing.get("type").and_then(Value::as_str) else {
                // Preserve non-conformant conditions verbatim — they may
                // belong to a controller we don't know about.
                return true;
            };
            if condition_type.starts_with(FERRUM_CONDITION_PREFIX)
                && desired_types.contains(condition_type)
            {
                // Our owned condition: drop the stale copy; the desired
                // replacement is appended below.
                return false;
            }
            true
        })
        .collect();
    merged.extend(desired_conditions.into_iter().map(|desired| {
        match desired
            .get("type")
            .and_then(Value::as_str)
            .and_then(|condition_type| live_by_type.get(condition_type))
        {
            Some(live) => super::status::preserve_unchanged_transition_time(desired, live),
            None => desired,
        }
    }));
    merged
}

const FERRUM_CONDITION_PREFIX: &str = "Ferrum";

/// Who a refused AuthorizationPolicy's or RequestAuthentication's fail-closed
/// marker applies to, read from the translator's own
/// [`refused_policy_scope`](crate::config_sources::k8s::refused_policy_scope)
/// (issue #7863): `(enforcement_scope, reach, note)`.
///
/// A refused `targetRef(s)` resource whose targets the translator could not
/// place covers the whole namespace, or the whole mesh in the Istio root
/// namespace: every sidecar and waypoint there, not only the targets a valid
/// policy would reach. The message says so instead of "the workloads it
/// selects". A refused AuthorizationPolicy whose targets were placed is
/// reported by [`refused_target_refs_marker_reach`] instead.
fn refused_marker_reach(
    options: &K8sTranslationOptions,
    object: &K8sObject,
) -> (&'static str, String, &'static str) {
    let targeted = declared_target_ref_count(&object.spec) > 0;
    let note = if targeted {
        " A refused targetRefs resource cannot be limited to its targets, so the fail-closed \
         marker covers every sidecar and waypoint in that scope, not only the targets."
    } else {
        ""
    };
    match crate::config_sources::k8s::refused_policy_scope(options, object) {
        crate::modes::mesh::config::PolicyScope::Namespace { namespace } => (
            "namespace",
            format!("every workload in namespace {namespace:?}"),
            note,
        ),
        crate::modes::mesh::config::PolicyScope::MeshWide => {
            ("mesh", "every workload in the mesh".to_string(), note)
        }
        _ => ("selector", "the workloads it selects".to_string(), note),
    }
}

/// The reach of a refused `targetRefs` AuthorizationPolicy's marker once the
/// translator placed its targets (issue #7863): `(enforcement_scope, reach)`,
/// or `None` when every arm names an absent unsupported `GatewayClass` and no
/// marker is published.
fn refused_target_refs_marker_reach(
    target_reach: &RefusedTargetRefsReach,
) -> Option<(&'static str, String)> {
    match target_reach {
        RefusedTargetRefsReach::Attachments(attachments) => Some((
            "target_refs",
            format!(
                "its {} targetRefs attachment(s) at the waypoints of the targets that exist \
                 (a target that does not exist matches nothing, and sidecars are not affected, \
                 as for a valid targetRefs policy)",
                attachments.len()
            ),
        )),
        RefusedTargetRefsReach::Nothing => None,
    }
}

fn authorization_policy_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
    options: &K8sTranslationOptions,
    target_reach: Option<&RefusedTargetRefsReach>,
) -> (Value, Option<Value>) {
    let action = object
        .spec
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("ALLOW")
        .to_string();
    let has_rules = object
        .spec
        .get("rules")
        .and_then(Value::as_array)
        .is_some_and(|rules| !rules.is_empty());

    let (accepted, reason, message, detail) = match result {
        Ok(_translation) => {
            // T1-A status — translation succeeded. Spell out the
            // Istio-empty-rules semantics so operators know whether
            // their ALLOW with no rules was treated as allow-nothing.
            if action == "ALLOW" && !has_rules {
                let message = "AuthorizationPolicy ALLOW with no rules: \
                    Istio allow-nothing semantics preserved \
                    (synthesised never-match ALLOW rule). \
                    Add `rules:` entries to grant access.";
                let detail = json!({
                    "translation": {
                        "action": action,
                        "rules_translated": 0,
                        "empty_rules_semantics": "allow_nothing",
                    }
                });
                (true, "AllowNothing", message.to_string(), Some(detail))
            } else if (action == "DENY" || action == "AUDIT") && !has_rules {
                // Istio: DENY/AUDIT with no rules is a no-op.
                let message = format!(
                    "{action} AuthorizationPolicy with no rules is a no-op \
                    (Istio semantics). Add `rules:` entries to enforce."
                );
                let detail = json!({
                    "translation": {
                        "action": action,
                        "rules_translated": 0,
                        "empty_rules_semantics": "noop",
                    }
                });
                (true, "NoOp", message, Some(detail))
            } else if action == "CUSTOM" {
                // Issue #3235. A CUSTOM policy is only ever accepted with a
                // bound provider (translation refuses it otherwise), so the
                // status states which provider now decides matching requests
                // and how a provider failure resolves — operators cannot see
                // either from the resource alone.
                let rule_count = object
                    .spec
                    .get("rules")
                    .and_then(Value::as_array)
                    .map(|rules| rules.len())
                    .unwrap_or(0);
                let provider = object
                    .spec
                    .get("provider")
                    .and_then(|provider| provider.get("name"))
                    .and_then(Value::as_str)
                    .map(crate::modes::mesh::config::sanitize_mesh_ext_authz_diagnostic)
                    .unwrap_or_default();
                let message = format!(
                    "Ferrum accepted this CUSTOM AuthorizationPolicy ({rule_count} rule(s)); \
                     matching HTTP requests are delegated to meshConfig.extensionProviders \
                     '{provider}'. A provider timeout, transport error, or malformed response \
                     denies unless the provider sets failOpen. Matching non-HTTP (TCP/UDP) \
                     traffic is denied: an external check cannot be performed on it."
                );
                let detail = json!({
                    "translation": {
                        "action": action,
                        "rules_translated": rule_count,
                        "custom_provider": provider,
                    }
                });
                (true, "Accepted", message, Some(detail))
            } else {
                let rule_count = object
                    .spec
                    .get("rules")
                    .and_then(Value::as_array)
                    .map(|v| v.len())
                    .unwrap_or(0);
                let target_refs = declared_target_ref_entries(&object.spec)
                    .into_iter()
                    .filter_map(|entry| {
                        let kind = entry.get("kind")?.as_str()?;
                        let name = entry.get("name")?.as_str()?;
                        let group = entry.get("group").and_then(Value::as_str).unwrap_or("");
                        Some(json!({
                            "group": group,
                            "kind": kind,
                            "name": name,
                            "namespace": entry
                                .get("namespace")
                                .and_then(Value::as_str)
                                .unwrap_or(&object.metadata.namespace),
                        }))
                    })
                    .collect::<Vec<_>>();
                let message = if target_refs.is_empty() {
                    format!("Ferrum accepted this AuthorizationPolicy ({rule_count} rule(s))")
                } else {
                    format!(
                        "Ferrum accepted this AuthorizationPolicy ({rule_count} rule(s), {} targetRefs attachment(s))",
                        target_refs.len()
                    )
                };
                let detail = json!({
                    "translation": {
                        "action": action,
                        "rules_translated": rule_count,
                        "target_refs": target_refs,
                    }
                });
                (true, "Accepted", message, Some(detail))
            }
        }
        Err(error) => {
            // GHSA-2r85-85hh-23mw: the rejected policy is published as a
            // fail-closed marker (`refused_authorization_policy`), so state its
            // effect on the workloads it selects.
            //
            // Issue #7863: the marker's reach is stated from the scope the
            // translator gives it: the targets of a `targetRefs` policy at
            // their waypoints, nothing when every arm names an absent
            // unsupported `GatewayClass`, or the whole namespace (or mesh)
            // when its targets cannot be placed.
            let action_value = object.spec.get("action");
            let (enforcement_scope, reach, note) = match target_reach {
                Some(target_reach) => match refused_target_refs_marker_reach(target_reach) {
                    Some((scope, reach)) => (scope, reach, ""),
                    None => ("none", String::new(), ""),
                },
                None => refused_marker_reach(options, object),
            };
            let applies_to_nothing = enforcement_scope == "none";
            let (enforcement, consequence) = match action_value.map(Value::as_str) {
                Some(Some("AUDIT")) => ("none", String::new()),
                _ if applies_to_nothing => (
                    "none",
                    "; none of its targetRefs names an existing GatewayClass or a waypoint class \
                     Ferrum serves, so like Istio it applies to nothing and no fail-closed marker \
                     is published."
                        .to_string(),
                ),
                None | Some(Some("ALLOW")) => (
                    "allow_nothing",
                    format!(
                        "; it is enforced as allow-nothing for {reach} until it is fixed (fail \
                         closed): those workloads accept only what their other ALLOW policies \
                         grant.{note}"
                    ),
                ),
                Some(_) => (
                    "deny_all",
                    format!(
                        "; every request and connection to {reach} is denied until it is fixed \
                         (fail closed).{note}"
                    ),
                ),
            };
            let message = format!("Ferrum rejected this AuthorizationPolicy: {error}{consequence}");
            let mut translation = json!({
                "action": action,
                "enforcement": enforcement,
                "error": format!("{error}"),
            });
            if enforcement != "none" {
                translation["enforcement_scope"] = Value::from(enforcement_scope);
            }
            let detail = json!({ "translation": translation });
            (false, "Invalid", message, Some(detail))
        }
    };

    accepted_status(object, accepted, reason, &message, detail)
}

fn peer_authentication_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
    istio_root_namespace: &str,
) -> (Value, Option<Value>) {
    let resolved_mode = object
        .spec
        .get("mtls")
        .and_then(|m| m.get("mode"))
        .and_then(Value::as_str)
        .unwrap_or("UNSET")
        .to_string();
    let scope = istio_policy_scope_label(object, istio_root_namespace);
    let configured_port_overrides: Vec<String> = object
        .spec
        .get("portLevelMtls")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(port, value)| {
                    let mode = value.get("mode").and_then(Value::as_str).unwrap_or("UNSET");
                    format!("port {port} -> {mode}")
                })
                .collect()
        })
        .unwrap_or_default();
    let has_workload_selector = scope == "WorkloadSelector";
    let port_overrides_ignored_without_nonempty_selector =
        !has_workload_selector && !configured_port_overrides.is_empty();
    let port_overrides = if has_workload_selector {
        configured_port_overrides
    } else {
        Vec::new()
    };

    let (accepted, reason, message, detail) = match result {
        Ok(_translation) => {
            // T1-A: PeerAuthentication is single-winner per workload
            // (WorkloadSelector > Namespace > MeshWide). Surface the
            // resolved mode so operators can confirm without grepping
            // Ferrum-side state.
            let effective_mode = if resolved_mode == "UNSET" {
                "UNSET (inherits the next-higher tier's mode; PERMISSIVE when none applies)"
            } else {
                resolved_mode.as_str()
            };
            let ignored_suffix = if port_overrides_ignored_without_nonempty_selector {
                "; portLevelMtls ignored because no non-empty workload selector is specified"
            } else {
                ""
            };
            let message = format!(
                "Ferrum accepted this PeerAuthentication (scope: {scope}; resolved mTLS mode: {effective_mode}{ignored_suffix})"
            );
            let detail = json!({
                "translation": {
                    "scope": scope,
                    "configured_mtls_mode": resolved_mode,
                    "port_level_overrides": port_overrides,
                    "port_level_overrides_ignored_without_nonempty_selector": port_overrides_ignored_without_nonempty_selector,
                }
            });
            (true, "Accepted", message, Some(detail))
        }
        Err(error) => {
            // GHSA-2r85-85hh-23mw: the rejected resource is published as a
            // STRICT marker (`refused_peer_authentication`) instead of being
            // dropped, which would let its workloads fall back to a laxer tier.
            let message = format!(
                "Ferrum rejected this PeerAuthentication: {error}; the workloads it selects are \
                 held at STRICT mTLS until it is fixed (fail closed)"
            );
            let detail = json!({
                "translation": {
                    "scope": scope,
                    "configured_mtls_mode": resolved_mode,
                    "enforcement": "strict",
                    "error": format!("{error}"),
                }
            });
            (false, "Invalid", message, Some(detail))
        }
    };

    accepted_status(object, accepted, reason, &message, detail)
}

fn destination_rule_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
    options: &K8sTranslationOptions,
) -> (Value, Option<Value>) {
    let host = object
        .spec
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let (accepted, reason, message, detail) = match result {
        Ok(_translation) => {
            // Deferred fields: the parsed-but-dropped connectionPool.http knobs
            // the translator only warns on. `maxRequestsPerConnection` is
            // universally deferred because Ferrum does not enforce
            // close-after-N backend requests. `idleTimeout`, `http2MaxRequests`,
            // `maxConcurrentStreams`, `h2UpgradePolicy`, `maxRetries`, and
            // `http1MaxPendingRequests` are
            // enforced at top-level, `portLevelSettings`, and selected-subset
            // scope. Now APPLIED (no longer deferred): per-subset
            // connectionPool.tcp.connectTimeout (overrides backend_connect_timeout_ms
            // for subset-bound proxies), portLevelSettings[].tls (per-port backend
            // TLS projected onto the effective proxy's resolved_tls), and the full
            // per-subset outlierDetection — thresholds (consecutive 5xx / gateway /
            // local-origin / splitExternalLocalOriginErrors / interval / base-ejection)
            // plus both `maxEjectionPercent` and `minHealthPercent` bounds resolved by
            // `LoadBalancerCache::passive_ejection_bounds_resolved_from` with the
            // same per-port > per-subset > upstream precedence as the thresholds.
            // `subsets[].trafficPolicy.portLevelSettings` remains deferred (not
            // applied; Istio's highest-precedence tier) — keep in sync with
            // `translate_subset` in `src/config_sources/k8s/istio.rs`.
            // Surface the rest so operators see the gap in `kubectl describe`.
            let mut deferred: Vec<&'static str> = Vec::new();
            deferred.extend(deferred_connection_pool_http_fields(&object.spec));
            if subset_has_port_level_settings(&object.spec) {
                deferred.push(DEFERRED_SUBSET_PORT_LEVEL_SETTINGS);
            }
            deferred.extend(deferred_locality_lb_fields(&object.spec));
            deferred.extend(deferred_consistent_hash_fields(&object.spec));
            deferred.extend(
                crate::config_sources::k8s::destination_rule_deferred_traffic_policy_fields(
                    &object.spec,
                ),
            );
            let message = if deferred.is_empty() {
                format!("Ferrum accepted this DestinationRule (host: {host})")
            } else {
                format!(
                    "Ferrum accepted this DestinationRule (host: {host}); \
                     deferred fields: {}",
                    deferred.join(", ")
                )
            };
            let detail = json!({
                "translation": {
                    "host": host,
                    "subsets_translated": object
                        .spec
                        .get("subsets")
                        .and_then(Value::as_array)
                        .map(|v| v.len())
                        .unwrap_or(0),
                    "deferred_fields": deferred,
                }
            });
            (true, "Accepted", message, Some(detail))
        }
        Err(error) => {
            let mut message = format!("Ferrum rejected this DestinationRule: {error}");
            let mut detail = json!({
                "translation": {
                    "host": host,
                    "error": format!("{error}"),
                }
            });
            if refused_destination_rule(options, object).is_some() {
                message.push_str(
                    "; until it is fixed, the whole destination is closed wherever the rule's TLS \
                     settings would have applied",
                );
                detail["translation"]["enforcement"] = Value::from("fail_closed");
            }
            (false, "Invalid", message, Some(detail))
        }
    };

    accepted_status(object, accepted, reason, &message, detail)
}

/// `connectionPool.http` knobs the translator parses but drops with an
/// operator-visible warning IN EVERY SCOPE (top-level / `portLevelSettings` /
/// subset) — see `translate_connection_pool_http` in
/// `src/config_sources/k8s/istio.rs`. Keep this list in sync with the
/// translator's always-deferred loop.
///
/// `maxRequestsPerConnection` is universally deferred: it is parsed and
/// validated, but not projected because the backend pools do not support
/// close-after-N-request semantics.
///
/// The remaining applied knobs (`idleTimeout`, `http2MaxRequests`,
/// `maxConcurrentStreams`, `h2UpgradePolicy`, `maxRetries`,
/// `http1MaxPendingRequests`) are enforced at
/// top-level, `portLevelSettings`, AND selected-subset scope.
///
/// `http2MaxRequests` is the destination-wide ACTIVE-REQUEST breaker
/// (`src/backend_active_request_limit.rs`), applying to HTTP/1.1 and HTTP/2
/// alike; `maxConcurrentStreams` is the separate per-HTTP/2-connection stream
/// control. Both are applied, so neither is deferred.
const DEFERRED_CONNECTION_POOL_HTTP_FIELDS: &[(&str, &str)] = &[(
    "maxRequestsPerConnection",
    "connectionPool.http.maxRequestsPerConnection (not applied: backend close-after-N-requests is unsupported)",
)];

/// `loadBalancer.consistentHash` ring/table tuning keys that are accepted but
/// not applied: Ferrum hashes onto its own consistent-hash ring, so the
/// operator's choice of Maglev or ring hash and its sizing have no effect.
/// Checked across top-level, `portLevelSettings`, and subset policies. Keep in
/// sync with the warning in `translate_load_balancer`
/// (`src/config_sources/k8s/istio.rs`).
const DEFERRED_CONSISTENT_HASH_FIELDS: &[(&str, &str)] = &[
    (
        "maglev",
        "loadBalancer.consistentHash.maglev (not applied: Ferrum's own consistent-hash ring is used; tableSize is ignored)",
    ),
    (
        "ringHash",
        "loadBalancer.consistentHash.ringHash (not applied: Ferrum's own consistent-hash ring is used; minimumRingSize is ignored)",
    ),
    (
        "minimumRingSize",
        "loadBalancer.consistentHash.minimumRingSize (not applied: Ferrum's own consistent-hash ring is used)",
    ),
];

/// Subset-scoped `portLevelSettings` are never parsed or applied. Keep the
/// label in sync with the warning in `translate_subset`.
const DEFERRED_SUBSET_PORT_LEVEL_SETTINGS: &str = "subsets[].trafficPolicy.portLevelSettings (not applied: subset-scoped port-level settings are unsupported)";

/// True when any subset carries a non-empty `trafficPolicy.portLevelSettings`
/// array. Empty arrays are ignored so a no-op block does not look deferred.
fn subset_has_port_level_settings(spec: &Value) -> bool {
    spec.get("subsets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|subset| {
            subset
                .get("trafficPolicy")
                .and_then(|tp| tp.get("portLevelSettings"))
                .and_then(Value::as_array)
                .is_some_and(|entries| !entries.is_empty())
        })
}

/// Surface when an accepted `failoverPriority` is inert because its effective
/// DestinationRule policy has no `outlierDetection`. Ferrum active health can
/// also enable the ranks, but that signal is outside the Istio object and
/// therefore cannot be inferred by this status projection.
fn deferred_locality_lb_fields(spec: &Value) -> Vec<&'static str> {
    let mut deferred = Vec::new();
    let Some(traffic_policy) = spec.get("trafficPolicy") else {
        return deferred;
    };
    // A `subsets[].trafficPolicy.outlierDetection` resolves into that subset's
    // `SubsetDefinition.traffic_policy.passive_health_check`, which the load
    // balancer's `failover_enabled_for_subset` / `failover_enabled_for_port_subset`
    // treat as an activating signal. Reporting "inactive" while a subset lane is
    // in fact ranking would be a wrong advisory, so any subset-scoped
    // outlierDetection suppresses it the same way a top-level one does.
    let subset_outlier = spec
        .get("subsets")
        .and_then(Value::as_array)
        .is_some_and(|subsets| {
            subsets.iter().any(|subset| {
                subset
                    .get("trafficPolicy")
                    .is_some_and(|policy| policy.get("outlierDetection").is_some())
            })
        });
    let activating_outlier = traffic_policy.get("outlierDetection").is_some() || subset_outlier;
    let top_level_failover_priority = traffic_policy
        .get("loadBalancer")
        .and_then(|lb| lb.get("localityLbSetting"))
        .is_some_and(has_failover_priority);
    if top_level_failover_priority && !activating_outlier {
        deferred.push(
            "trafficPolicy.loadBalancer.localityLbSetting.failoverPriority (accepted but inactive without applicable outlierDetection or Ferrum active health; baseline locality selection is unchanged)",
        );
    }
    if let Some(ports) = traffic_policy
        .get("portLevelSettings")
        .and_then(Value::as_array)
    {
        for entry in ports {
            let port_failover_priority = entry
                .get("loadBalancer")
                .and_then(|lb| lb.get("localityLbSetting"))
                .is_some_and(has_failover_priority);
            let port_outlier = entry.get("outlierDetection").is_some();
            if port_failover_priority && !activating_outlier && !port_outlier {
                deferred.push(
                    "trafficPolicy.portLevelSettings[].loadBalancer.localityLbSetting.failoverPriority (accepted but inactive without applicable outlierDetection or Ferrum active health; baseline locality selection is unchanged)",
                );
                break;
            }
        }
    }
    deferred
}

fn has_failover_priority(locality: &Value) -> bool {
    locality
        .get("failoverPriority")
        .and_then(Value::as_array)
        .is_some_and(|entries| !entries.is_empty())
}

/// Collect the deferred `loadBalancer.consistentHash` ring/table labels
/// ([`DEFERRED_CONSISTENT_HASH_FIELDS`]) present in the top-level,
/// `portLevelSettings`, or subset policy (issue #7815).
fn deferred_consistent_hash_fields(spec: &Value) -> Vec<&'static str> {
    let top_level = spec.get("trafficPolicy");
    let port_level_policies = top_level
        .and_then(|policy| policy.get("portLevelSettings"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let subset_scope_policies = spec
        .get("subsets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|subset| subset.get("trafficPolicy"));
    let consistent_hashes: Vec<&Value> = top_level
        .into_iter()
        .chain(port_level_policies)
        .chain(subset_scope_policies)
        .filter_map(|policy| {
            policy
                .get("loadBalancer")
                .and_then(|lb| lb.get("consistentHash"))
        })
        .collect();
    DEFERRED_CONSISTENT_HASH_FIELDS
        .iter()
        .filter(|(field, _)| {
            consistent_hashes
                .iter()
                .any(|consistent_hash| consistent_hash.get(field).is_some_and(|v| !v.is_null()))
        })
        .map(|(_, label)| *label)
        .collect()
}

/// Collect the deferred `connectionPool.http.*` field labels.
///
/// [`DEFERRED_CONNECTION_POOL_HTTP_FIELDS`] is checked across top-level,
/// `portLevelSettings`, and subset policies. Mirrors the translator's warning
/// emission so the same gap shows up in `kubectl describe`.
fn deferred_connection_pool_http_fields(spec: &Value) -> Vec<&'static str> {
    let top_level = spec.get("trafficPolicy");
    let port_level_policies = top_level
        .and_then(|policy| policy.get("portLevelSettings"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let subset_scope_policies = spec
        .get("subsets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|subset| subset.get("trafficPolicy"));

    let all_scope_policies: Vec<&Value> = top_level
        .into_iter()
        .chain(port_level_policies)
        .chain(subset_scope_policies)
        .collect();

    let http_has = |policy: &Value, field: &str| {
        policy
            .get("connectionPool")
            .and_then(|cp| cp.get("http"))
            .and_then(|http| http.get(field))
            .is_some()
    };

    DEFERRED_CONNECTION_POOL_HTTP_FIELDS
        .iter()
        .filter(|(field, _)| {
            all_scope_policies
                .iter()
                .any(|policy| http_has(policy, field))
        })
        .map(|(_, label)| *label)
        .collect()
}

/// Shared tail for the per-kind status builders: stamp a single
/// `FerrumAccepted` condition onto a clone of the object's existing status
/// and return it alongside the optional translator-detail block. Mirrors
/// the inline tail the original three CRDs used so every kind produces an
/// identical condition shape.
fn accepted_status(
    object: &K8sObject,
    accepted: bool,
    reason: &str,
    message: &str,
    detail: Option<Value>,
) -> (Value, Option<Value>) {
    let conditions = vec![condition(
        object,
        Some(&object.status),
        "FerrumAccepted",
        accepted,
        reason,
        message,
    )];
    let mut status = object.status.clone();
    merge_status_conditions(&mut status, &["FerrumAccepted"], conditions);
    (status, detail)
}

/// `status.ferrum.translation.mesh_http_routes` for a mesh-bound
/// VirtualService with `http[]` routes (issues #7390, #7423, #7501): the
/// control plane projects and supports those routes for Sidecar, NodeWaypoint,
/// and ServiceWaypoint data planes (a ServiceWaypoint for the Services bound to
/// it, once upgraded to L7 HTTP termination inside HBONE tunnels).
pub const VIRTUAL_SERVICE_MESH_HTTP_ROUTES_SCOPE: &str = "sidecar_node_and_service_waypoint";

/// The `FerrumAccepted` message note describing control-plane mesh HTTP route
/// support and naming the topology that does NOT apply a mesh-bound
/// VirtualService's `http[]` routes (issues #7390, #7423, #7501).
pub const VIRTUAL_SERVICE_MESH_HTTP_ROUTES_NOTE: &str = "control plane supports mesh http[] \
     routes for Sidecar, NodeWaypoint and ServiceWaypoint data planes (ServiceWaypoints apply \
     them once upgraded to L7 termination); Ambient data planes (the L4 data plane) ignore them \
     and route to the destination Service";

/// `status.ferrum.translation.mesh_l4_routes` for a VirtualService whose
/// `tcp[]` / `tls[]` routes bind the mesh: each opens a listener in the data
/// planes it reaches, so only the VirtualService's own namespace applies them.
pub const VIRTUAL_SERVICE_MESH_L4_ROUTES_OWN_NAMESPACE: &str = "own_namespace";
/// The same field when `exportTo` leaves the VirtualService's own namespace out.
pub const VIRTUAL_SERVICE_MESH_L4_ROUTES_NONE: &str = "none";

/// The `FerrumAccepted` message note for
/// [`VIRTUAL_SERVICE_MESH_L4_ROUTES_OWN_NAMESPACE`].
pub const VIRTUAL_SERVICE_MESH_L4_ROUTES_NOTE: &str = "mesh tcp[]/tls[] routes open a listener \
     only in the data planes of this VirtualService's own namespace, whatever exportTo says, and \
     not on a port such a data plane or its workload already uses; declare the route in each \
     namespace that needs it";
/// The `FerrumAccepted` message note for
/// [`VIRTUAL_SERVICE_MESH_L4_ROUTES_NONE`].
pub const VIRTUAL_SERVICE_MESH_L4_ROUTES_NONE_NOTE: &str = "no data plane applies the mesh \
     tcp[]/tls[] routes: they apply only in this VirtualService's own namespace, which exportTo \
     leaves out";

/// The `FerrumAccepted` reason, with status `False`, of a VirtualService that
/// has no route a data plane serves, because every one of them is bound to a
/// named gateway that does not serve it.
pub const VIRTUAL_SERVICE_NO_SERVING_GATEWAY_REASON: &str = "NoServingGateway";

/// Most unserved bindings listed in
/// `status.ferrum.translation.gateway_route_refusals`; one more entry counts
/// the rest.
pub const MAX_VIRTUAL_SERVICE_GATEWAY_REFUSALS: usize = 32;

/// The `FerrumAccepted` message note for a VirtualService with `tcp[]` /
/// `tls[]` routes that a named gateway does not serve. It spells out the first.
fn virtual_service_gateway_refusals_note(refused: &VirtualServiceGatewayRefusals) -> String {
    let first = refused.refusals.first().map_or_else(String::new, |first| {
        format!(
            "; {}[] on port {} at {}: {}",
            first.route.as_str(),
            first.port,
            first.gateway,
            first.reason.message()
        )
    });
    format!(
        "{} tcp[]/tls[] route binding(s) to a named gateway are not served, listed in \
         status.ferrum.translation.gateway_route_refusals{first}",
        refused.refusals.len()
    )
}

/// The `status.ferrum.translation.gateway_route_refusals` entries, bounded by
/// [`MAX_VIRTUAL_SERVICE_GATEWAY_REFUSALS`].
fn virtual_service_gateway_refusal_entries(refused: &VirtualServiceGatewayRefusals) -> Vec<Value> {
    let mut entries: Vec<Value> = refused
        .refusals
        .iter()
        .take(MAX_VIRTUAL_SERVICE_GATEWAY_REFUSALS)
        .map(|refusal| {
            json!({
                "gateway": refusal.gateway,
                "route": refusal.route.as_str(),
                "port": refusal.port,
                "reason": refusal.reason.as_str(),
            })
        })
        .collect();
    let omitted = refused.refusals.len() - entries.len();
    if omitted > 0 {
        entries.push(json!({ "omitted": omitted }));
    }
    entries
}

/// The `FerrumAccepted` message note for a mesh-bound VirtualService whose
/// `http[]` routes reach Services in other namespaces (issues #7499, #7501). Those
/// destinations passed ReferenceGrant, Service and EndpointSlice admission;
/// whether a given data plane routes them still depends on that data plane's
/// view, so the note says what happens when it cannot.
pub const VIRTUAL_SERVICE_CROSS_NAMESPACE_DESTINATIONS_NOTE: &str = "cross-namespace destinations \
     admitted by ReferenceGrant (status.ferrum.translation.cross_namespace_destinations) are \
     routed by Sidecar, NodeWaypoint and ServiceWaypoint data planes whose control-plane namespace \
     scope covers the destination namespace and that see the destination Service (namespace \
     visibility, a Sidecar egress import, or for ServiceWaypoint an exact ReferenceGrant target \
     within control-plane and bearer namespace scope); NodeWaypoint and ServiceWaypoint authorize \
     them against the destination namespace's AuthorizationPolicy and RequestAuthentication, and a \
     data plane that cannot route one does not receive the route, leaving plain Service routing \
     for that host where it already exists";

/// The first namespace the publication gate held back in which this
/// VirtualService's routes should serve, or still do as they were last accepted:
/// its own, or that of a gateway its L4 routes name or named.
fn virtual_service_held_namespace<'a>(
    object: &K8sObject,
    reuse: &'a StatusTranslationReuse,
) -> Option<&'a str> {
    let held = &reuse.held_namespaces;
    if held.is_empty() {
        return None;
    }
    let key = K8sResourceKey::from_object(object);
    let current = reuse
        .translation
        .config
        .k8s_granted_references
        .virtual_services();
    let serves_in = |namespace: &str| {
        [current, &reuse.held_virtual_services]
            .into_iter()
            .filter_map(|virtual_services| virtual_services.get(namespace))
            .any(|names| names.contains(&key))
    };
    let own = held.get(object.metadata.namespace.as_str());
    own.into_iter()
        .chain(held)
        .map(String::as_str)
        .find(|namespace| serves_in(namespace))
}

/// Why published configuration does not serve this VirtualService as it was
/// translated, as a condition reason and a detail.
fn virtual_service_withheld(
    object: &K8sObject,
    reuse: &StatusTranslationReuse,
) -> Option<(&'static str, String)> {
    if let Some(namespace) = virtual_service_held_namespace(object, reuse) {
        return Some((NAMESPACE_HELD_REASON, namespace_held_detail(namespace)));
    }
    reuse
        .refuses_route_requests(&K8sResourceKey::from_object(object), None)
        .then(|| {
            (
                ROUTE_CONFIGURATION_REFUSED_REASON,
                ROUTE_CONFIGURATION_REFUSED_DETAIL.to_string(),
            )
        })
}

/// How many hosts of a refused VirtualService the translation keeps closed, if
/// any, and why published configuration does not have those routes.
fn closed_virtual_service_hosts(
    object: &K8sObject,
    reuse: &StatusTranslationReuse,
) -> Option<(usize, Option<String>)> {
    let closed = &reuse.translation.closed_virtual_service_hosts;
    let hosts = *closed.get(&K8sResourceKey::from_object(object))?;
    let namespace = object.metadata.namespace.as_str();
    let held = reuse.held_namespaces.contains(namespace);
    Some((hosts, held.then(|| namespace_held_detail(namespace))))
}

/// Status for `VirtualService`. The translator consumes `spec.http` routes
/// (incl. `mirror` / `rewrite` / `redirect` / `corsPolicy`) and `spec.tcp` /
/// `spec.tls` L4 route blocks (translated to stream proxies: port / SNI
/// passthrough) with supported L4 match predicates compiled onto
/// `Proxy.stream_match` and weighted multi-destination splits materializing an
/// upstream-backed stream proxy. Malformed predicates, `destination.subset`,
/// invalid weights, and any other `K8sTranslateError` (bad backend, etc.)
/// surface through the `Invalid` arm. A `tcp[]` / `tls[]` route that a named
/// gateway does not serve is listed instead, and only a VirtualService with no
/// other route is `NoServingGateway`. `corsPolicy` is deferred only for a
/// policy combination Ferrum cannot represent faithfully (a
/// malformed/unknown origin matcher, an over-budget
/// matcher list or value, an un-compilable/over-complex regex, an unparseable
/// `maxAge`, or credentialed exact `*` / opaque exact `null` / effectively
/// universal prefix or regex); exact/prefix/regex origin matchers are
/// otherwise translated.
fn virtual_service_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
    cluster_domain: &str,
    withheld: Option<(&'static str, String)>,
    closed_hosts: Option<(usize, Option<String>)>,
) -> (Value, Option<Value>) {
    let host_count = object
        .spec
        .get("hosts")
        .and_then(Value::as_array)
        .map(|v| v.len())
        .unwrap_or(0);
    let http_route_count = object
        .spec
        .get("http")
        .and_then(Value::as_array)
        .map(|v| v.len())
        .unwrap_or(0);

    match result {
        Ok(translation) => {
            let deferred = virtual_service_deferred_fields(&object.spec);
            let clamped = virtual_service_clamped_fields(&object.spec);
            // Issue #7499: the cross-namespace Services this VirtualService's
            // mesh binding was admitted to reach, read from the translation
            // itself so status reports exactly what the translator authorized.
            let cross_namespace_destinations: Vec<String> = translation
                .config
                .mesh
                .as_ref()
                .and_then(|mesh| {
                    mesh.virtual_service_http_routes.iter().find(|binding| {
                        binding.namespace == object.metadata.namespace
                            && binding.name == object.metadata.name
                    })
                })
                .map(|binding| {
                    binding
                        .authorized_cross_namespace_targets
                        .iter()
                        .map(|target| format!("{}/{}", target.namespace, target.name))
                        .collect()
                })
                .unwrap_or_default();
            // Issues #7390, #7423, #7501: a mesh-bound VirtualService's
            // `http[]` routes reach Sidecar, NodeWaypoint, and ServiceWaypoint
            // data planes (`MeshSlice.http_routes`), while Ambient data planes
            // keep routing to the plain Service. Report this control-plane
            // capability instead of the route count alone.
            let mesh_http_routes = (http_route_count > 0
                && crate::config_sources::k8s::virtual_service_binds_mesh(object))
            .then_some(VIRTUAL_SERVICE_MESH_HTTP_ROUTES_SCOPE);
            let mesh_l4_routes = virtual_service_mesh_l4_scope(object).map(|scope| match scope {
                VirtualServiceMeshL4Scope::OwnNamespace => (
                    VIRTUAL_SERVICE_MESH_L4_ROUTES_OWN_NAMESPACE,
                    VIRTUAL_SERVICE_MESH_L4_ROUTES_NOTE,
                ),
                VirtualServiceMeshL4Scope::Nowhere => (
                    VIRTUAL_SERVICE_MESH_L4_ROUTES_NONE,
                    VIRTUAL_SERVICE_MESH_L4_ROUTES_NONE_NOTE,
                ),
            });
            // A named gateway serves an L4 route only when its Istio Gateway
            // admits it. Report every binding it does not, and do not call a
            // VirtualService accepted when nothing of it is served.
            let gateway_refusals = translation
                .virtual_service_gateway_refusals
                .get(&K8sResourceKey::from_object(object));
            let serves_a_route = http_route_count > 0
                || gateway_refusals.is_none_or(|refused| refused.serves_other_l4_routes);
            // Issue #7500: a Service this VirtualService routes is bound to a
            // ServiceWaypoint that will not carry its routes (owner or
            // `exportTo` rule). Never a silent drop: report each one.
            let (service_waypoint_excluded, service_waypoint_exclusions) =
                virtual_service_service_waypoint_exclusions(object, translation, cluster_domain);
            let mut notes = Vec::new();
            if let Some(refused) = gateway_refusals {
                notes.push(virtual_service_gateway_refusals_note(refused));
            }
            if !deferred.is_empty() {
                notes.push(format!("deferred fields: {}", deferred.join(", ")));
            }
            if !clamped.is_empty() {
                notes.push(format!("clamped fields: {}", clamped.join(", ")));
            }
            if service_waypoint_excluded > 0 {
                notes.push(format!(
                    "{} Service(s) these http[] routes name are bound to a ServiceWaypoint that \
                     does not carry them (a VirtualService in the Service's namespace must be \
                     exported to the waypoint's namespace, one in the waypoint's namespace must \
                     be exported to the Service's namespace, and any other namespace is refused; \
                     issue #7500); see status.ferrum.translation.service_waypoint_route_exclusions",
                    service_waypoint_excluded
                ));
            }
            if mesh_http_routes.is_some() {
                notes.push(VIRTUAL_SERVICE_MESH_HTTP_ROUTES_NOTE.to_string());
            }
            if let Some((_, note)) = mesh_l4_routes {
                notes.push(note.to_string());
            }
            if !cross_namespace_destinations.is_empty() {
                notes.push(VIRTUAL_SERVICE_CROSS_NAMESPACE_DESTINATIONS_NOTE.to_string());
            }
            let outcome = if serves_a_route {
                format!(
                    "Ferrum accepted this VirtualService ({host_count} host(s), {http_route_count} HTTP route(s))"
                )
            } else {
                "No data plane serves a route of this VirtualService".to_string()
            };
            let message = if notes.is_empty() {
                outcome
            } else {
                format!("{outcome}; {}", notes.join("; "))
            };
            let mut detail = json!({
                "translation": {
                    "hosts": host_count,
                    "http_routes_translated": http_route_count,
                    "deferred_fields": deferred,
                    "clamped_fields": clamped,
                }
            });
            if let Some(scope) = mesh_http_routes {
                detail["translation"]["mesh_http_routes"] = json!(scope);
            }
            if let Some((scope, _)) = mesh_l4_routes {
                detail["translation"]["mesh_l4_routes"] = json!(scope);
            }
            if !cross_namespace_destinations.is_empty() {
                detail["translation"]["cross_namespace_destinations"] =
                    json!(cross_namespace_destinations);
            }
            if !service_waypoint_exclusions.is_empty() {
                detail["translation"]["service_waypoint_route_exclusions"] =
                    Value::Array(service_waypoint_exclusions);
            }
            if let Some(refused) = gateway_refusals {
                detail["translation"]["gateway_route_refusals"] =
                    Value::Array(virtual_service_gateway_refusal_entries(refused));
            }
            // `FerrumAccepted` is the only condition on an Istio resource, so
            // it also says when the translated routes are not published.
            if let Some((reason, withheld_detail)) = withheld {
                let message = format!(
                    "Ferrum translated this VirtualService but has not applied it: \
                     {withheld_detail}"
                );
                return accepted_status(object, false, reason, &message, Some(detail));
            }
            let reason = if serves_a_route {
                "Accepted"
            } else {
                VIRTUAL_SERVICE_NO_SERVING_GATEWAY_REASON
            };
            accepted_status(object, serves_a_route, reason, &message, Some(detail))
        }
        Err(error) => {
            let mut message = format!("Ferrum rejected this VirtualService: {error}");
            // Issue #7499: a destination in another namespace that ReferenceGrant,
            // Service or EndpointSlice admission refused is a reference
            // resolution failure, reported with the Gateway API vocabulary.
            let reason = match error {
                K8sTranslateError::InvalidResource { message, .. }
                    if crate::config_sources::k8s::message_is_virtual_service_cross_namespace_refusal(
                        message,
                    ) =>
                {
                    "RefNotPermitted"
                }
                _ => "Invalid",
            };
            let mut detail = json!({
                "translation": {
                    "hosts": host_count,
                    "http_routes_translated": 0,
                    "error": format!("{error}"),
                }
            });
            match closed_hosts {
                None => {}
                Some((_, Some(held))) => {
                    message.push_str(&format!("; its hosts are served as before: {held}"));
                }
                Some((closed_hosts, None)) => {
                    let named = object.spec.get("hosts").and_then(Value::as_array);
                    let named: std::collections::HashSet<String> = named
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_lowercase)
                        .collect();
                    let hosts = if closed_hosts < named.len() {
                        format!("{closed_hosts} of its {} hosts", named.len())
                    } else {
                        "its hosts".to_string()
                    };
                    message.push_str(&format!(
                        "; until it is fixed, a catch-all route answers HTTP requests to {hosts} \
                         with 500, unless a more specific route serves them"
                    ));
                    detail["translation"]["enforcement"] = Value::from("fail_closed");
                    detail["translation"]["closed_hosts"] = Value::from(closed_hosts);
                }
            }
            accepted_status(object, false, reason, &message, Some(detail))
        }
    }
}

/// Most bound Services listed in
/// `status.ferrum.translation.service_waypoint_route_exclusions` (issue
/// #7500); one more entry counts the rest.
pub const MAX_VIRTUAL_SERVICE_SERVICE_WAYPOINT_EXCLUSIONS: usize = 32;

/// The bound Services whose ServiceWaypoint will not carry this mesh-bound
/// VirtualService's routes, each `{service: "<ns>/<name>", reason}`, read with
/// the projection's own rule (`slice::service_waypoint_route_exclusions`).
/// Only the Service the VirtualService itself names is reported, never the
/// waypoint's identity. Bounded by
/// [`MAX_VIRTUAL_SERVICE_SERVICE_WAYPOINT_EXCLUSIONS`].
fn virtual_service_service_waypoint_exclusions(
    object: &K8sObject,
    translation: &K8sTranslation,
    cluster_domain: &str,
) -> (usize, Vec<Value>) {
    let Some(mesh) = translation.config.mesh.as_deref() else {
        return (0, Vec::new());
    };
    let Some(binding) = mesh.virtual_service_http_routes.iter().find(|binding| {
        binding.namespace == object.metadata.namespace && binding.name == object.metadata.name
    }) else {
        return (0, Vec::new());
    };
    let exclusions = crate::modes::mesh::slice::service_waypoint_route_exclusions(
        &translation.config,
        binding,
        cluster_domain,
    );
    let mut entries: Vec<Value> = exclusions
        .iter()
        .take(MAX_VIRTUAL_SERVICE_SERVICE_WAYPOINT_EXCLUSIONS)
        .map(|exclusion| {
            json!({
                "service": format!("{}/{}", exclusion.service_namespace, exclusion.service_name),
                "reason": exclusion.reason.as_str(),
            })
        })
        .collect();
    if exclusions.len() > MAX_VIRTUAL_SERVICE_SERVICE_WAYPOINT_EXCLUSIONS {
        entries.push(json!({
            "omitted": exclusions.len() - MAX_VIRTUAL_SERVICE_SERVICE_WAYPOINT_EXCLUSIONS,
        }));
    }
    (exclusions.len(), entries)
}
/// VirtualService HTTP-route fields the translator parses past but never
/// projects. `tcp` / `tls` route arrays are not listed here: they are
/// translated to stream proxies (L4 match predicates compile onto
/// `stream_match`; weighted multi-destination splits materialize an
/// upstream-backed stream proxy, and a rejected L4 route surfaces via the
/// `Invalid` arm, not as deferred). `corsPolicy` is translated to a `cors`
/// plugin when the complete source combination is representable; otherwise it
/// is deferred.
fn virtual_service_deferred_fields(spec: &Value) -> Vec<&'static str> {
    let mut deferred: Vec<&'static str> = Vec::new();
    // `spec.tcp[]` / `spec.tls[]` are NOT listed as deferred: the translator
    // materializes them as stream proxies (including L4 match predicates on
    // `Proxy.stream_match`, and weighted multi-destination splits onto an
    // upstream-backed stream proxy). Malformed predicates, `destination.subset`,
    // and invalid weights surface via the `Invalid` arm of
    // `virtual_service_status`. `mirror` /
    // `mirrorPercentage` / `redirect` / `rewrite` are translated (a non-zero
    // mirror to anything but a loopback IP literal is omitted and reported
    // below, GHSA-gcwp-xp94-4pcv), and
    // `corsPolicy` is translated to a proxy-scoped `cors` plugin when its
    // origins are representable — `allowOrigins[]` `exact`/`prefix`/`regex`
    // `StringMatch` (exact projected LITERALLY, so a wildcard-shaped or
    // non-canonical exact is representable rather than deferred — issue #3254;
    // regex must compile within the shared byte/complexity bounds — issue
    // #3253) or the legacy `allowOrigin` exact list, plus a parseable maxAge. It
    // remains a deferred field when an origin matcher is malformed/unknown, a
    // matcher list or value exceeds its bound, a `regex` does not compile or is
    // too complex, maxAge is unparseable, or credentials are combined with
    // exact `*`, opaque exact `null`, or an effectively universal prefix/regex
    // (issue #4269; the
    // native wildcard representation cannot preserve that source behavior). The
    // shared `cors_policy_translatable` predicate keeps the
    // translator and this report in lockstep.
    let http_routes = spec.get("http").and_then(Value::as_array);
    if http_routes.is_some_and(|routes| {
        routes.iter().any(|route| {
            route
                .get("corsPolicy")
                .is_some_and(|cors| !crate::config_sources::k8s::cors_policy_translatable(cors))
        })
    }) {
        deferred.push(
            "http[].corsPolicy with an unrepresentable policy combination \
             (not projected; use the cors plugin)",
        );
    }
    // A valid `http[].mirror` the translator omits instead of opting in to
    // cleartext, and the never-projected `http[].mirrors` list. The shared
    // predicates are the translator's own decision (GHSA-gcwp-xp94-4pcv).
    if http_routes.is_some_and(|routes| {
        routes
            .iter()
            .any(crate::config_sources::k8s::virtual_service_route_mirror_is_deferred)
    }) {
        deferred.push(
            "http[].mirror to a destination other than a loopback IP literal (not projected; \
             Ferrum would send the mirror traffic in cleartext outside the mesh's mTLS, and a \
             VirtualService cannot express the request_mirror allow_plaintext opt-in — use a \
             request_mirror plugin with mirror_protocol https)",
        );
    }
    if http_routes.is_some_and(|routes| {
        routes
            .iter()
            .any(crate::config_sources::k8s::virtual_service_route_mirrors_are_deferred)
    }) {
        deferred.push(
            "http[].mirrors (not projected; only a single http[].mirror to a loopback IP literal \
             is translated)",
        );
    }
    // `http[].route[].destination.subset` is parsed but no HTTP route selects
    // a subset: the destination is the whole Service (issue #7862). The
    // translator warns from the same predicate.
    if http_routes.is_some_and(|routes| {
        routes
            .iter()
            .any(crate::config_sources::k8s::virtual_service_route_subset_is_deferred)
    }) {
        deferred.push(
            "http[].route[].destination.subset (not projected; Ferrum does not select \
             DestinationRule subsets from an HTTP route, so the route is served by every \
             endpoint of the destination Service — use one Service per version)",
        );
    }
    // `http[].headers.{request,response}.{set,add,remove}` IS translated onto
    // the emitted `mesh_route_dispatch` rules and consumed by the auto-attached
    // request/response transformer instances (issue #4304), so it is not
    // deferred. Per-DESTINATION `http[].route[].headers` is translated only for
    // a single-destination route: a weighted split materializes one upstream
    // with weighted targets, so there is no per-destination rule to carry the
    // transform and applying it would hit every share of the split.
    if http_routes.is_some_and(|routes| {
        routes.iter().any(|route| {
            route
                .get("route")
                .and_then(Value::as_array)
                .is_some_and(|destinations| {
                    destinations.len() > 1
                        && destinations
                            .iter()
                            .any(|destination| destination.get("headers").is_some())
                })
        })
    }) {
        deferred.push(
            "http[].route[].headers on a weighted multi-destination route \
             (not projected; per-destination transforms cannot be bound to one \
             share of a weighted split — move them to http[].headers)",
        );
    }
    // Istio-valid `retries` settings the translator accepts but does not
    // enforce (`perTryTimeout`, `retryRemoteLocalities`, `backoff`,
    // `retryIgnorePreviousHosts`, and `retryOn` policies outside Ferrum's
    // retry model). Invalid `retryOn` tokens refuse the resource instead and
    // surface through the `Invalid` arm.
    for retries in http_routes
        .into_iter()
        .flatten()
        .filter_map(|route| route.get("retries"))
    {
        for field in crate::config_sources::k8s::virtual_service_retry_deferred_fields(retries) {
            if !deferred.contains(&field) {
                deferred.push(field);
            }
        }
    }
    deferred
}

/// VirtualService values that are valid in Istio but exceed a Ferrum runtime
/// limit and are therefore translated with an operator-visible clamp.
fn virtual_service_clamped_fields(spec: &Value) -> Vec<&'static str> {
    let has_clamped_fault_delay =
        spec.get("http")
            .and_then(Value::as_array)
            .is_some_and(|routes| {
                routes.iter().any(|route| {
                    route
                        .get("fault")
                        .and_then(route_local_fault_delay_for_rule)
                        .is_some_and(|delay| delay.was_clamped())
                })
            });
    if has_clamped_fault_delay {
        vec!["http[].fault.delay.fixedDelay above 60s (clamped to 60s)"]
    } else {
        Vec::new()
    }
}

/// How many conflicting declarations one ServiceEntry's status lists. The
/// total is always reported.
const MAX_REPORTED_SERVICE_ENTRY_CONFLICTS: usize = 10;

/// Status for `ServiceEntry`. Reports the resolved `resolution`/`location`
/// (both default when omitted, matching Istio) and host/endpoint/port
/// counts so operators can confirm Ferrum's view of an external service.
///
/// A `protocol: UDP` port is ACCEPTED (it translates to `AppProtocol::Udp`) but
/// its external egress is CONDITIONAL (issue #3263): the EgressGateway admits
/// it into a datagram allowlist only with `FERRUM_MESH_EGRESS_STREAM_ENABLED`,
/// and Sidecar/Ambient sources capture it only for a `MESH_EXTERNAL`,
/// `resolution: STATIC` entry with IP-literal endpoints. No listener is ever
/// bound for it. Surface those conditions as a `deferred_fields` entry
/// (keeping `FerrumAccepted=True`), detected via the SHARED
/// `service_entry_port_protocol_is_udp` predicate so the status report can never
/// diverge from the translator's classification.
///
/// A wildcard `spec.hosts[]` element on a stream-family port is reported the
/// same way (issue #4535): the stream materialization branch refuses a wildcard
/// host unless the entry declares `resolution: STATIC` or `DNS` with a
/// non-empty `endpoints[]`, because a raw stream has no request authority from
/// which to concretize the dial target. HTTP-family ports with no `endpoints[]`
/// under `DNS`/`NONE` are exempt — dispatch replaces the wildcard target with
/// the matching request authority. That detection
/// routes through the SHARED `service_entry_spec_has_unresolvable_stream_wildcard_host`
/// wrapper over the materializer's own predicate, so the report and the skip
/// stay in lock-step.
///
/// `conflicts` lists the external hosts, TCP ports and UDP destinations this
/// entry declares that an earlier ServiceEntry already supplies
/// (`service_entry_egress_conflicts`). The entry stays accepted, because the
/// rest of it is still served, with the reason `Conflicted` and the entry that
/// holds each claim.
///
/// Two more wildcard refusals are reported the same way (issue #7805): any
/// wildcard host on a UDP/DTLS port (the datagram materializer refuses every
/// wildcard, so the "conditional" UDP note is kept only for exact hosts), and
/// an HTTP-family wildcard host under `resolution: STATIC` with no usable
/// endpoint.
///
/// Hosts the mesh DNS proxy does not answer from this entry are reported the
/// same way, through the proxy's own rule (`service_entry_dns_audience`).
fn service_entry_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
    conflicts: &[ServiceEntryEgressConflict],
    cluster_domain: &str,
) -> (Value, Option<Value>) {
    let resolution = object
        .spec
        .get("resolution")
        .and_then(Value::as_str)
        .unwrap_or("NONE")
        .to_string();
    let location = object
        .spec
        .get("location")
        .and_then(Value::as_str)
        .unwrap_or("MESH_EXTERNAL")
        .to_string();
    let host_count = object
        .spec
        .get("hosts")
        .and_then(Value::as_array)
        .map(|v| v.len())
        .unwrap_or(0);
    let declared_endpoint_count = object
        .spec
        .get("endpoints")
        .and_then(Value::as_array)
        .map(|v| v.len())
        .unwrap_or(0);
    let declared_active_endpoint_count = object
        .spec
        .get("endpoints")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|ep| ep.get("weight").and_then(Value::as_u64) != Some(0))
                .count()
        })
        .unwrap_or(0);
    // When `spec.workloadSelector` is present and translation succeeded, report
    // the resolved endpoint count selected from matching Pods/WorkloadEntries
    // rather than raw `spec.endpoints`. Wildcard stream admission checks count
    // only non-drained (`weight != Some(0)`) endpoints.
    let translated_entry = result
        .ok()
        .and_then(|translation| translation.config.mesh.as_deref())
        .and_then(|mesh| {
            mesh.service_entries.iter().find(|entry| {
                entry.namespace == object.metadata.namespace && entry.name == object.metadata.name
            })
        });
    let endpoint_count = translated_entry
        .map(|entry| entry.endpoints.len())
        .unwrap_or(declared_endpoint_count);
    let active_endpoint_count = translated_entry
        .map(|entry| {
            entry
                .endpoints
                .iter()
                .filter(|ep| ep.weight != Some(0))
                .count()
        })
        .unwrap_or(declared_active_endpoint_count);
    let port_count = object
        .spec
        .get("ports")
        .and_then(Value::as_array)
        .map(|v| v.len())
        .unwrap_or(0);

    // A `protocol: UDP` ServiceEntry is accepted (it translates to
    // `AppProtocol::Udp`), but external UDP egress needs conditions the
    // resource alone does not establish (see the doc comment above). Detect UDP
    // ports on the raw spec via the SHARED predicate the translator's
    // classifier feeds, so this report stays in lock-step with it. The
    // "conditional" note applies only to exact hosts: a wildcard host is never
    // served on a UDP port and is reported below instead (issue #7805).
    let mut deferred: Vec<&'static str> = Vec::new();
    if service_entry_spec_has_udp_exact_host(&object.spec) {
        deferred.push(
            "spec.ports[].protocol: UDP — external UDP egress is conditional (the \
             EgressGateway admits it only with FERRUM_MESH_EGRESS_STREAM_ENABLED; \
             Sidecar/Ambient sources capture it only for a MESH_EXTERNAL, \
             resolution: STATIC entry with IP-literal endpoints; no UDP listener is \
             bound)",
        );
    }

    // A wildcard `spec.hosts[]` element is only materializable on the
    // stream-family branch when the operator declared concrete `endpoints[]`
    // under `resolution: STATIC` or `DNS` — a raw stream has no request authority from
    // which to concretize the dial target, so the materializer skips the host.
    // Report that through the SAME shared predicate, keeping
    // `FerrumAccepted=True` (the resource IS translated, just inert for that
    // host on its stream ports) exactly as the UDP lane does. HTTP-family
    // ports are exempt: dispatch replaces the wildcard target with the
    // matching request authority before DNS, SNI, and pool selection.
    if service_entry_spec_has_unresolvable_stream_wildcard_host_with_endpoint_count(
        &object.spec,
        active_endpoint_count,
    ) {
        deferred.push(
            "spec.hosts[]: wildcard host on a stream-family port — egress materialization \
             deferred (a stream-family wildcard host is only materializable with \
             resolution: STATIC or DNS and a non-empty endpoints[]; a raw stream has no request \
             authority from which to concretize the dial target)",
        );
    }

    // The datagram egress materializer refuses every wildcard host on a
    // UDP/DTLS port, under any resolution (issue #7805).
    if service_entry_spec_has_udp_wildcard_host(&object.spec) {
        deferred.push(
            "spec.hosts[]: wildcard host on a UDP/DTLS port — never materialized \
             (datagram egress matches the CONNECT authority exactly, so a wildcard \
             authority can never be named by a client)",
        );
    }

    // An HTTP-family wildcard host under `resolution: STATIC` dials only the
    // declared endpoints; when a port resolves no dial target (no active
    // endpoint, or no endpoint whose `ports` map resolves it) the materializer
    // refuses it (issue #7805). Ask the materializer's own target resolution
    // on the translated entry; fall back to the raw-spec endpoint count when
    // the entry did not translate.
    let static_http_wildcard_refused = match translated_entry {
        Some(entry) => crate::modes::mesh::egress_static_http_wildcard_host_is_refused(entry),
        None => service_entry_spec_has_unresolvable_static_http_wildcard_host(
            &object.spec,
            active_endpoint_count,
        ),
    };
    if static_http_wildcard_refused {
        deferred.push(
            "spec.hosts[]: wildcard host on an HTTP-family port with resolution: STATIC \
             (or DNS with endpoints[]) and no usable endpoint — not materialized (declared \
             endpoints never fall back to the route host or request authority)",
        );
    }

    // Names in the cluster's own DNS domain belong to their namespace. Ask the
    // mesh DNS proxy's own rule which hosts it leaves out, on the translated
    // entry, where a Service's two-label name is already written out in full.
    let root_namespace = result
        .ok()
        .and_then(|translation| translation.config.mesh.as_deref())
        .map(|mesh| mesh.istio_root_namespace.as_str())
        .unwrap_or_default();
    let some_host_is_answered_for = |audience: DnsAudience| {
        translated_entry.is_some_and(|entry| {
            entry.hosts.iter().any(|host| {
                service_entry_dns_audience(host, &entry.namespace, root_namespace, cluster_domain)
                    == audience
            })
        })
    };
    if some_host_is_answered_for(DnsAudience::Nobody) {
        deferred.push(
            "spec.hosts[]: Service or pod name of another namespace, or cluster-domain name \
             of no namespace — not answered by the mesh DNS proxy (only a ServiceEntry in \
             the named namespace or in the mesh root namespace is)",
        );
    }
    if some_host_is_answered_for(DnsAudience::OwnNamespace) {
        deferred.push(
            "spec.hosts[]: wildcard over a single label, which also covers Service names of \
             another namespace — answered by the mesh DNS proxy only for workloads in this \
             ServiceEntry's namespace",
        );
    }

    // An address-less endpoint that names a `network` is valid Istio (reached
    // through that network's gateway) but is skipped by the translator through
    // the SAME shared predicate; report it rather than counting it served.
    if object
        .spec
        .get("endpoints")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(service_entry_endpoint_is_network_gateway_only)
    {
        deferred.push(
            "spec.endpoints[] without address (network-gateway endpoints are not \
             materialized)",
        );
    }

    // `spec.workloadSelector` resolves matching same-namespace Pods and
    // WorkloadEntries only when `resolution: STATIC`, `labels` is non-empty,
    // and no explicit `spec.endpoints[]` are declared. Non-STATIC resolutions,
    // empty label maps, and legacy combined `workloadSelector` + `endpoints[]`
    // declarations remain accepted for Istio / 1.1.1 compatibility, so surface
    // the deferred/deprecated behavior explicitly while keeping
    // `FerrumAccepted=True`.
    if let Some(ws) = object
        .spec
        .get("workloadSelector")
        .and_then(Value::as_object)
    {
        if declared_endpoint_count > 0 {
            deferred.push(
                "spec.workloadSelector — deprecated when combined with explicit \
                 spec.endpoints[] (explicit endpoints[] remain authoritative; remove one \
                 before the next major release)",
            );
        } else {
            if !resolution.eq_ignore_ascii_case("STATIC") {
                deferred.push(
                    "spec.workloadSelector — workload-selected endpoints are only materialized \
                     for resolution: STATIC",
                );
            }
            let has_labels = ws
                .get("labels")
                .and_then(Value::as_object)
                .is_some_and(|labels| !labels.is_empty());
            if !has_labels {
                deferred
                    .push("spec.workloadSelector.labels — empty label map selects no workloads");
            }
        }
    }

    match result {
        Ok(_translation) => {
            let mut message = format!(
                "Ferrum accepted this ServiceEntry ({host_count} host(s), resolution: {resolution}, location: {location})"
            );
            if !deferred.is_empty() {
                message.push_str("; deferred fields: ");
                message.push_str(&deferred.join(", "));
            }
            let mut detail = json!({
                "translation": {
                    "hosts": host_count,
                    "endpoints": endpoint_count,
                    "ports": port_count,
                    "resolution": resolution,
                    "location": location,
                    "deferred_fields": deferred,
                }
            });
            if conflicts.is_empty() {
                return accepted_status(object, true, "Accepted", &message, Some(detail));
            }
            // Bounded: one entry may declare any number of hosts.
            let reported = &conflicts[..conflicts.len().min(MAX_REPORTED_SERVICE_ENTRY_CONFLICTS)];
            let rendered: Vec<String> = reported
                .iter()
                .map(|conflict| {
                    format!(
                        "{} (ServiceEntry {}/{})",
                        conflict.claim, conflict.holder_namespace, conflict.holder_name
                    )
                })
                .collect();
            message.push_str(&format!(
                "; an EgressGateway takes {} declaration(s) from another ServiceEntry that comes \
                 first (the gateway's own namespace, then the mesh root namespace, then the \
                 oldest ServiceEntry): {}",
                conflicts.len(),
                rendered.join(", ")
            ));
            if reported.len() < conflicts.len() {
                message.push_str(", ...");
            }
            detail["translation"]["conflict_count"] = json!(conflicts.len());
            detail["translation"]["conflicts"] = reported
                .iter()
                .map(|conflict| {
                    json!({
                        "claim": conflict.claim,
                        "service_entry": format!(
                            "{}/{}",
                            conflict.holder_namespace, conflict.holder_name
                        ),
                    })
                })
                .collect();
            accepted_status(object, true, "Conflicted", &message, Some(detail))
        }
        Err(error) => {
            let message = format!("Ferrum rejected this ServiceEntry: {error}");
            let detail = json!({
                "translation": {
                    "hosts": host_count,
                    "resolution": resolution,
                    "location": location,
                    "error": format!("{error}"),
                }
            });
            accepted_status(object, false, "Invalid", &message, Some(detail))
        }
    }
}

/// Status for `RequestAuthentication`. Surfaces the resolved scope and JWT
/// rule count, plus a reminder of Istio's permissive-by-default semantics
/// (RequestAuthentication only declares which JWTs are *valid*, not which
/// are *required*).
fn request_authentication_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
    options: &K8sTranslationOptions,
) -> (Value, Option<Value>) {
    let scope = istio_policy_scope_label(object, &options.istio_root_namespace);
    let jwt_rule_count = object
        .spec
        .get("jwtRules")
        .and_then(Value::as_array)
        .map(|v| v.len())
        .unwrap_or(0);
    // COUNT only (issue #4305). A rejected targetRef(s) attachment must be
    // visible without republishing the referenced resource identities into a
    // cluster-readable status block.
    let declared_target_refs = declared_target_ref_count(&object.spec);

    match result {
        Ok(_translation) => {
            let deferred = request_authentication_deferred_fields(&object.spec);
            let message = if deferred.is_empty() {
                format!(
                    "Ferrum accepted this RequestAuthentication (scope: {scope}; {jwt_rule_count} JWT rule(s); \
                     permissive by default — a request with no JWT passes, an invalid JWT is rejected, \
                     require a JWT via AuthorizationPolicy)"
                )
            } else {
                format!(
                    "Ferrum accepted this RequestAuthentication (scope: {scope}; {jwt_rule_count} JWT rule(s); \
                     permissive by default — a request with no JWT passes, an invalid JWT is rejected, \
                     require a JWT via AuthorizationPolicy); deferred fields: {}",
                    deferred.join(", ")
                )
            };
            let detail = json!({
                "translation": {
                    "scope": scope,
                    "jwt_rules": jwt_rule_count,
                    "enforcement": "permissive",
                    "deferred_fields": deferred,
                    "target_refs_declared": declared_target_refs,
                }
            });
            accepted_status(object, true, "Accepted", &message, Some(detail))
        }
        Err(error) => {
            // Issue #6656: the rejected resource is published as a fail-closed
            // marker, so the workloads it selects refuse every HTTP request
            // rather than running without JWT validation.
            // Issue #7863: name the marker's real reach (a refused
            // `targetRef(s)` resource covers its namespace or the mesh).
            let (enforcement_scope, reach, note) = refused_marker_reach(options, object);
            let message = format!(
                "Ferrum rejected this RequestAuthentication: {error}; HTTP requests to {reach} \
                 are refused until it is fixed (fail closed).{note}"
            );
            let detail = json!({
                "translation": {
                    "scope": scope,
                    "jwt_rules": jwt_rule_count,
                    "target_refs_declared": declared_target_refs,
                    "enforcement": "refuse_all",
                    "enforcement_scope": enforcement_scope,
                    "error": format!("{error}"),
                }
            });
            accepted_status(object, false, "Invalid", &message, Some(detail))
        }
    }
}

/// `RequestAuthentication.jwtRules[]` fields Ferrum recognizes but does not
/// enforce (issue #4277).
///
/// `outputClaimToHeaders` is NOT here — it is translated onto
/// `MeshJwtRule.output_claim_to_headers` and enforced by the injected
/// `jwks_auth` plugin (declared headers are stripped from every inbound
/// request and re-asserted only from a validated claim).
///
/// Labels name the FIELD only. A value is never echoed: a `fromCookies` entry
/// names the cookie a token rides in, and repeating it into a cluster-readable
/// status object would publish a credential location beside the issuer.
fn request_authentication_deferred_fields(spec: &Value) -> Vec<&'static str> {
    let mut deferred: Vec<&'static str> = Vec::new();
    let rules = spec.get("jwtRules").and_then(Value::as_array);
    let any_rule_has = |field: &str| {
        rules.is_some_and(|rules| {
            rules.iter().any(|rule| {
                rule.get(field)
                    .is_some_and(|value| value.as_array().is_none_or(|list| !list.is_empty()))
            })
        })
    };
    if any_rule_has("outputPayloadToHeader") {
        deferred.push(
            "jwtRules[].outputPayloadToHeader (not applied: the base64 token payload is not \
             published to a backend header; use outputClaimToHeaders)",
        );
    }
    if any_rule_has("fromCookies") {
        deferred.push(
            "jwtRules[].fromCookies (not applied: cookie-borne token extraction is unsupported; \
             use fromHeaders or fromParams)",
        );
    }
    if any_rule_has("timeout") {
        deferred.push(
            "jwtRules[].timeout (not applied: the JWKS fetch uses the gateway's own HTTP client \
             timeout)",
        );
    }
    if rules.is_some_and(|rules| {
        rules
            .iter()
            .any(|rule| rule.get("presence").and_then(Value::as_str) == Some("PERMISSIVE"))
    }) {
        deferred.push(
            "jwtRules[].presence PERMISSIVE (not applied: a request with an invalid token is \
             still refused)",
        );
    }
    deferred
}

/// Status for `WorkloadEntry`. Reports the derived SPIFFE service-account
/// identity and the service the entry binds to so operators can confirm
/// the workload's mesh identity without inspecting slice state.
fn workload_entry_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
    cluster_domain: &str,
) -> (Value, Option<Value>) {
    let service_account = object
        .spec
        .get("serviceAccount")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string();
    let address = object
        .spec
        .get("address")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let service_host = object
        .spec
        .get("service")
        .and_then(Value::as_str)
        .unwrap_or(object.metadata.name.as_str());
    // Derive the expected Service identity once and keep it for the full status
    // scope so host-parser borrows remain valid after branches (avoids E0597 on
    // temporary Option). Used both to correlate translator-stamped workloads and
    // for rejected/not-materialised diagnostics.
    let expected_service_key = workload_entry_service_key_from_host(
        service_host,
        &object.metadata.namespace,
        cluster_domain,
    );
    let expected_service_name = expected_service_key
        .as_ref()
        .map(|key| key.name.as_str())
        .unwrap_or(service_host);
    let expected_service_namespace = expected_service_key
        .as_ref()
        .map(|key| key.namespace.as_str())
        .unwrap_or(object.metadata.namespace.as_str());
    // Prefer the translator-stamped attachment when present so status mirrors
    // the authoritative association carried into the mesh slice (not merely the
    // raw host string). Correlate by namespace, expected Service identity, and
    // optional address so multiple accepted entries in one namespace (especially
    // with absent/empty addresses) do not pick another entry's workload.
    let stamped = result.ok().and_then(|translation| {
        translation.config.mesh.as_ref().and_then(|mesh| {
            mesh.workloads.iter().find(|workload| {
                workload.namespace == object.metadata.namespace
                    && workload.service_name == expected_service_name
                    && workload.attached_service_namespace() == expected_service_namespace
                    && (address.is_empty()
                        || workload
                            .addresses
                            .iter()
                            .any(|candidate| candidate == &address))
            })
        })
    });
    let (service_name, service_namespace, cross_namespace) = if let Some(workload) = stamped {
        let service_namespace = workload.attached_service_namespace();
        (
            workload.service_name.as_str(),
            service_namespace,
            service_namespace != object.metadata.namespace.as_str(),
        )
    } else {
        let cross_namespace = expected_service_namespace != object.metadata.namespace.as_str();
        (
            expected_service_name,
            expected_service_namespace,
            cross_namespace,
        )
    };

    match result {
        Ok(_translation) => {
            let message = if cross_namespace {
                format!(
                    "Ferrum accepted this WorkloadEntry (service account: {service_account}; \
                     address: {}; attached service: {service_namespace}/{service_name})",
                    if address.is_empty() {
                        "<none>"
                    } else {
                        &address
                    }
                )
            } else {
                format!(
                    "Ferrum accepted this WorkloadEntry (service account: {service_account}; address: {})",
                    if address.is_empty() {
                        "<none>"
                    } else {
                        &address
                    }
                )
            };
            let detail = json!({
                "translation": {
                    "service_account": service_account,
                    "address": address,
                    "service": service_name,
                    "service_namespace": service_namespace,
                    "cross_namespace_service": cross_namespace,
                }
            });
            accepted_status(object, true, "Accepted", &message, Some(detail))
        }
        Err(error) => {
            let message = format!("Ferrum rejected this WorkloadEntry: {error}");
            let detail = json!({
                "translation": {
                    "service_account": service_account,
                    "error": format!("{error}"),
                }
            });
            accepted_status(object, false, "Invalid", &message, Some(detail))
        }
    }
}

/// Status for `Sidecar`. Ferrum models the egress scope AND (F6 §6.2) the
/// `ingress[]` custom inbound listeners. Egress narrowing is gated by
/// `FERRUM_MESH_SIDECAR_ENFORCED` (Sidecars are always parsed/persisted).
/// Ingress entries that Ferrum cannot represent (an inadmissible Unix-socket
/// path, non-loopback `defaultEndpoint`, or unrecognized/UDP protocol) stay in
/// `deferred_fields`; resolvable listeners are materialized and reported via
/// `ingress_modeled`.
///
/// `ingress_enforced` is the EFFECTIVE ingress materialization gate
/// (`FERRUM_MESH_SIDECAR_ENFORCED && !FERRUM_MESH_SIDECAR_ENFORCED_DRY_RUN`),
/// mirroring the slice builder's `sidecar_enforced && !sidecar_dry_run` ingress
/// predicate. Ingress is materialized ONLY when it is true, so `ingress_modeled`
/// is reported as `0` otherwise — the `FerrumAccepted` status must never claim a
/// listener is modeled while the data plane is still serving the default inbound
/// behavior in the default dry-run / disabled posture (keeps the translator and
/// the status writer in lock-step on what is actually applied).
///
/// `spec.outboundTrafficPolicy` (issue #3262) is reported the same way: the
/// translated mode lands on `outbound_traffic_policy`, and
/// `outbound_traffic_policy_enforced` reports that SAME gate — the slice builder
/// resolves the workload-scoped policy under the identical predicate, so an
/// operator reading this status can tell a translated-but-inert policy from an
/// eligible one. Its meaning is deliberately NARROW and resource-local: `true`
/// means only that (a) this Sidecar carries a translatable workload-scoped policy
/// and (b) the rollout gate is on. It does NOT mean this Sidecar was SELECTED for
/// any workload — selection is per-workload, happens later at slice build
/// (`select_applicable_sidecar` tier precedence over the workload's own
/// namespace/labels), and the status writer has no workload in hand. A Sidecar
/// whose `workloadSelector` matches nothing still reports `true`. A
/// present-but-unrepresentable block is reported in `deferred_fields` with the
/// enforced fail-closed outcome (`REGISTRY_ONLY`) named explicitly; the
/// classification comes from the same shared predicate the translator applies.
/// A REJECTED Sidecar is published as a fail-closed marker
/// ([`refused_sidecar`], GHSA-2r85-85hh-23mw), so its detail reports what that
/// marker enforces: its `outbound_traffic_policy` (REGISTRY_ONLY when `egress`
/// did not translate), `outbound_traffic_policy_enforced` under the same gate as
/// an accepted Sidecar, and `egress_blocked` / `ingress_blocked`.
fn sidecar_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
    istio_root_namespace: &str,
    ingress_enforced: bool,
) -> (Value, Option<Value>) {
    let egress_entry_count = object
        .spec
        .get("egress")
        .and_then(Value::as_array)
        .map(|v| v.len())
        .unwrap_or(0);
    let has_workload_selector = object
        .spec
        .get("workloadSelector")
        .is_some_and(|selector| !sidecar_selector_from_istio(Some(selector)).is_empty());
    let scope = if has_workload_selector {
        "WorkloadSelector"
    } else if object.metadata.namespace == istio_root_namespace
        || object.metadata.namespace.is_empty()
    {
        "MeshWide"
    } else {
        "Namespace"
    };

    let outbound_policy = classify_sidecar_outbound_traffic_policy(&object.spec);
    let outbound_mode = sidecar_outbound_policy_label(&outbound_policy);

    match result {
        Ok(_translation) => {
            let (ingress_modelable, ingress_deferred) =
                classify_sidecar_ingress_entries(&object.spec);
            // Ingress is MATERIALIZED only under the enforcement gate
            // (`FERRUM_MESH_SIDECAR_ENFORCED && !dry_run`), exactly like the slice
            // builder. Report the shape-modelable count as `ingress_modeled` only
            // when the gate is on; otherwise report `0` so an operator using the
            // `FerrumAccepted` status to verify rollout never sees a false positive
            // while the data plane is still serving the default inbound behavior.
            let ingress_modeled = if ingress_enforced {
                ingress_modelable
            } else {
                0
            };
            let mut deferred: Vec<String> = Vec::new();
            for reason in &ingress_deferred {
                deferred.push(format!("ingress[] {reason}"));
            }
            // Issue #3262: a present-but-unrepresentable `outboundTrafficPolicy`
            // is accepted and enforced fail-closed as REGISTRY_ONLY. Surface the
            // exact field + outcome so the degradation is never silent.
            if let Some(reason) = outbound_policy.deferred {
                deferred.push(reason.to_string());
            }
            // When ingress modeling is gated off, surface the modelable-but-not-
            // applied count so operators still see the shapes Ferrum WOULD model
            // once they enable enforcement (the gate, not the resource, is why
            // `ingress_modeled` is 0).
            let ingress_clause = if ingress_enforced {
                format!("{ingress_modeled} ingress listener(s) modeled")
            } else {
                format!(
                    "ingress listeners not materialized (FERRUM_MESH_SIDECAR_ENFORCED off / dry-run; \
                     {ingress_modelable} modelable when enabled)"
                )
            };
            // Same gate-honest framing as `ingress_clause`, and deliberately no
            // stronger: the writer knows the resource and the gate, never which
            // workloads (if any) this Sidecar is selected for, so it claims
            // eligibility rather than live enforcement on a specific workload.
            let outbound_clause = if outbound_policy.policy.is_none() {
                "outboundTrafficPolicy inherited from the mesh-wide policy".to_string()
            } else if ingress_enforced {
                format!(
                    "outboundTrafficPolicy {outbound_mode} enforced for the workloads this \
                     Sidecar is selected for"
                )
            } else {
                format!(
                    "outboundTrafficPolicy {outbound_mode} not applied \
                     (FERRUM_MESH_SIDECAR_ENFORCED off / dry-run)"
                )
            };
            let message = if deferred.is_empty() {
                format!(
                    "Ferrum accepted this Sidecar (scope: {scope}; {egress_entry_count} egress entry/entries; \
                     {ingress_clause}; {outbound_clause}; egress narrowing gated by FERRUM_MESH_SIDECAR_ENFORCED)"
                )
            } else {
                format!(
                    "Ferrum accepted this Sidecar (scope: {scope}; {egress_entry_count} egress entry/entries; \
                     {ingress_clause}; {outbound_clause}); deferred fields: {}",
                    deferred.join(", ")
                )
            };
            // Resource-local eligibility, NOT per-workload selection: "this
            // Sidecar carries a translatable policy AND the rollout gate is on".
            // Which workloads it actually governs is decided at slice build.
            let outbound_enforced = outbound_policy.policy.is_some() && ingress_enforced;
            let detail = json!({
                "translation": {
                    "scope": scope,
                    "egress_entries": egress_entry_count,
                    "ingress_modeled": ingress_modeled,
                    "outbound_traffic_policy": outbound_mode,
                    "outbound_traffic_policy_enforced": outbound_enforced,
                    "deferred_fields": deferred,
                }
            });
            accepted_status(object, true, "Accepted", &message, Some(detail))
        }
        Err(error) => {
            // GHSA-2r85-85hh-23mw: a rejected Sidecar is not dropped (that would
            // widen the egress scope, REGISTRY_ONLY registry, and inbound
            // listeners of the workloads it selects). Translation publishes the
            // fail-closed marker built here, under the same rollout gate as an
            // accepted Sidecar, so report what that marker enforces.
            let marker = refused_sidecar(object);
            // Whether the published marker blocks all egress / all inbound
            // listeners (an untranslatable block, or an explicit empty one).
            let egress_blocked = !marker.egress_inherits_defaults && marker.egress.is_empty();
            let ingress_blocked = marker.ingress_declared && marker.ingress.is_empty();
            let marker_outbound = SidecarOutboundPolicy {
                policy: marker.outbound_traffic_policy,
                deferred: None,
            };
            let message = format!(
                "Ferrum rejected this Sidecar: {error}; it is enforced fail closed until it is \
                 fixed: a block that does not translate takes its most restrictive form \
                 (egress: [] with REGISTRY_ONLY, ingress: []) for the workloads it selects"
            );
            let detail = json!({
                "translation": {
                    "scope": scope,
                    "egress_entries": egress_entry_count,
                    "outbound_traffic_policy": sidecar_outbound_policy_label(&marker_outbound),
                    "outbound_traffic_policy_enforced":
                        marker.outbound_traffic_policy.is_some() && ingress_enforced,
                    "enforcement": "fail_closed",
                    "egress_blocked": egress_blocked,
                    "ingress_blocked": ingress_blocked,
                    "error": format!("{error}"),
                }
            });
            accepted_status(object, false, "Invalid", &message, Some(detail))
        }
    }
}

/// Render a classified `Sidecar.outboundTrafficPolicy` as the Istio-facing token
/// operators wrote in their YAML (issue #3262), or `Inherit` when the Sidecar
/// omitted the block entirely and the mesh-wide policy stays in force.
///
/// A fail-closed degradation renders as `REGISTRY_ONLY` — the mode Ferrum
/// actually enforces — with the reason carried separately in `deferred_fields`,
/// so the reported mode always matches the enforced one.
fn sidecar_outbound_policy_label(classified: &SidecarOutboundPolicy) -> &'static str {
    use crate::modes::mesh::config::OutboundTrafficPolicy;

    match classified.policy {
        None => "Inherit",
        Some(OutboundTrafficPolicy::AllowAny) => "ALLOW_ANY",
        Some(OutboundTrafficPolicy::RegistryOnly) => "REGISTRY_ONLY",
    }
}

/// Classify a Sidecar's `spec.ingress[]` entries into (modeled_count,
/// deferred_reasons) so the status writer reports which listeners Ferrum
/// materialized and which it left deferred. Mirrors
/// `MeshSidecarIngress::resolve` and the slice resolver's fail-closed semantics
/// on the raw spec so the translator predicate and the status writer stay in
/// lock-step: an entry is modeled iff its protocol is HTTP- or stream-family,
/// its `defaultEndpoint` is either a loopback / instance-IP `host:port` or (for
/// HTTP-family only) a syntactically admissible `unix://` path, and its listener
/// port has not already been claimed by an earlier modeled entry. Inadmissible
/// Unix paths, Unix endpoints paired with stream protocols, non-loopback
/// endpoints, unrecognized/UDP protocols, unparseable shapes, and DUPLICATE
/// listener ports are deferred (the translator still accepts the resource;
/// only the unmodeled entries surface here).
///
/// The duplicate-port dedup mirrors `resolve_selected_sidecar_ingress` in
/// `src/modes/mesh/slice.rs`, which reserves a listener port only for the FIRST
/// successfully resolved entry on that port and warns + drops later entries with
/// the same port. Counting each supported entry would over-report `ingress_modeled`
/// (more listeners than Ferrum actually materializes) and mislead `kubectl`
/// rollout verification, so a supported entry on an already-claimed port is
/// reported as a deferred duplicate instead of inflating the modeled count.
fn classify_sidecar_ingress_entries(spec: &Value) -> (usize, Vec<&'static str>) {
    let Some(entries) = spec.get("ingress").and_then(Value::as_array) else {
        return (0, Vec::new());
    };
    let mut modeled = 0usize;
    let mut deferred: Vec<&'static str> = Vec::new();
    // Listener ports already claimed by a modeled entry. Mirrors the slice
    // resolver's `seen_ports` (reserved only on a SUCCESSFUL resolve, so a
    // deferred entry never consumes a port a later valid entry could use).
    let mut seen_modeled_ports: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    let push_unique = |deferred: &mut Vec<&'static str>, reason: &'static str| {
        if !deferred.contains(&reason) {
            deferred.push(reason);
        }
    };
    for entry in entries {
        let protocol = entry
            .get("port")
            .and_then(|p| p.get("protocol"))
            .and_then(Value::as_str);
        // Classify through the SAME shared predicates `MeshSidecarIngress::resolve`
        // uses (raw string → `sidecar_ingress_app_protocol` → HTTP/stream/modeled),
        // so resolution and this deferred-field report never disagree. `https` is
        // recognized HTTP-family; recognized stream protocols (`tcp`/`tls`/db) and
        // a MISSING protocol (Istio → TCP) are stream-modeled (#3260); an
        // UNRECOGNIZED protocol (e.g. a `HTPS` typo) maps to `Unknown` and is
        // deferred — never guessed onto either lane.
        let modeled_protocol =
            crate::config_sources::k8s::sidecar_ingress_protocol_is_modeled(protocol);
        let http_protocol =
            crate::config_sources::k8s::sidecar_ingress_protocol_is_http_family(protocol);
        let endpoint = entry
            .get("defaultEndpoint")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !modeled_protocol {
            push_unique(
                &mut deferred,
                "unrecognized or unsupported ingress protocol (not HTTP/stream-modeled)",
            );
            continue;
        }
        // Issue #3266: validate `bind` with the same parse as resolve() so a
        // custom address is never reported modeled while the runtime would
        // refuse it.
        let bind = entry.get("bind").and_then(Value::as_str);
        match crate::modes::mesh::config::parse_ingress_bind(bind) {
            Ok(crate::modes::mesh::config::IngressBind::Dedicated(_))
                if endpoint.starts_with("unix://") =>
            {
                push_unique(
                    &mut deferred,
                    "dedicated bind cannot own a TCP listener for a unix defaultEndpoint",
                );
                continue;
            }
            Ok(_) => {}
            Err(crate::modes::mesh::config::IngressListenerUnsupported::UnixBindUnsupported) => {
                push_unique(
                    &mut deferred,
                    "bind must not be a unix socket (Istio ingress listeners reject UDS binds)",
                );
                continue;
            }
            Err(crate::modes::mesh::config::IngressListenerUnsupported::BindNotRepresentable) => {
                push_unique(
                    &mut deferred,
                    "bind must be omitted, unspecified (0.0.0.0/::), or loopback for dedicated ownership",
                );
                continue;
            }
            Err(_) => {
                push_unique(
                    &mut deferred,
                    "bind must be a bare IPv4/IPv6 address (not host:port or hostname)",
                );
                continue;
            }
        }
        // A `unix://` endpoint IS modeled (Unix-stream backend) as long as its
        // path passes the same SYNTACTIC admission rules
        // `MeshSidecarIngress::resolve` applies. Only an inadmissible path is
        // deferred, and the reason echoes the specific rule it broke — never the
        // operator-supplied path itself.
        //
        // Containment (`FERRUM_MESH_UNIX_SOCKET_ALLOWED_ROOTS`) is deliberately
        // NOT applied here: it is a DATA-PLANE policy and a control plane does
        // not share the workload's filesystem, so a listener counted as modeled
        // is still subject to the data plane's allowlist (and to the file-type /
        // ownership / mode checks at the dial). Applying a CP-local allowlist
        // would report a decision the data plane does not make.
        if let Some(socket_path) = endpoint.strip_prefix("unix://") {
            if !http_protocol {
                push_unique(
                    &mut deferred,
                    "unix defaultEndpoint requires an HTTP-family ingress protocol",
                );
                continue;
            }
            if let Err(rejection) = crate::util::unix_socket::validate_unix_socket_path(socket_path)
            {
                push_unique(&mut deferred, rejection.reason());
                continue;
            }
        } else {
            let endpoint_ok = matches!(
                endpoint.parse::<std::net::SocketAddr>(),
                Ok(addr) if addr.port() != 0 && (addr.ip().is_loopback() || addr.ip().is_unspecified())
            );
            if !endpoint_ok {
                push_unique(
                    &mut deferred,
                    "defaultEndpoint must be a loopback/instance-IP host:port",
                );
                continue;
            }
        }
        // The entry would resolve. Reserve its listener port; a later supported
        // entry on the same port is dropped by the slice resolver, so report it
        // as a deferred duplicate rather than counting a listener Ferrum does not
        // materialize. `port.number` is present and valid here — the translator
        // rejects a missing/out-of-range `port.number` before this classifier
        // runs (it only runs on an accepted resource).
        let listener_port = entry
            .get("port")
            .and_then(|p| p.get("number"))
            .and_then(Value::as_u64);
        match listener_port {
            Some(port) if !seen_modeled_ports.insert(port) => {
                push_unique(
                    &mut deferred,
                    "duplicate listener port (only the first entry is modeled)",
                );
            }
            _ => modeled += 1,
        }
    }
    (modeled, deferred)
}

/// Status for `Telemetry`. Reports which top-level sections (tracing /
/// metrics / accessLogging) the resource declares. Unsupported tracing
/// provider references are dropped with a translator warning rather than a
/// hard error, so the condition stays `Accepted` in that case.
fn telemetry_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
) -> (Value, Option<Value>) {
    let has_tracing = object
        .spec
        .get("tracing")
        .and_then(Value::as_array)
        .is_some_and(|v| !v.is_empty());
    let has_metrics = object
        .spec
        .get("metrics")
        .and_then(Value::as_array)
        .is_some_and(|v| !v.is_empty());
    let has_access_logging = object
        .spec
        .get("accessLogging")
        .and_then(Value::as_array)
        .is_some_and(|v| !v.is_empty());

    // COUNT only — see `request_authentication_status` (issue #4305).
    let declared_target_refs = declared_target_ref_count(&object.spec);

    let mut sections: Vec<&'static str> = Vec::new();
    if has_tracing {
        sections.push("tracing");
    }
    if has_metrics {
        sections.push("metrics");
    }
    if has_access_logging {
        sections.push("accessLogging");
    }

    match result {
        Ok(translation) => {
            let mut deferred: Vec<String> =
                crate::config_sources::k8s::telemetry_deferred_fields(&object.spec)
                    .into_iter()
                    .map(str::to_string)
                    .collect();
            // Tracing providers the translator skipped (issue #7814).
            if let Some(skipped) = translation.telemetry_skipped_tracing_providers.get(&(
                object.metadata.namespace.clone(),
                object.metadata.name.clone(),
            )) {
                deferred.extend(skipped.entries.iter().cloned());
                if skipped.omitted > 0 {
                    deferred.push(format!(
                        "{} more skipped tracing provider reference(s) not listed",
                        skipped.omitted
                    ));
                }
            }
            let mut message = if sections.is_empty() {
                "Ferrum accepted this Telemetry (no tracing/metrics/accessLogging sections)"
                    .to_string()
            } else {
                format!(
                    "Ferrum accepted this Telemetry (sections: {})",
                    sections.join(", ")
                )
            };
            if !deferred.is_empty() {
                message.push_str(&format!("; deferred fields: {}", deferred.join(", ")));
            }
            let detail = json!({
                "translation": {
                    "sections": sections,
                    "target_refs_declared": declared_target_refs,
                    "deferred_fields": deferred,
                }
            });
            accepted_status(object, true, "Accepted", &message, Some(detail))
        }
        Err(error) => {
            let message = format!("Ferrum rejected this Telemetry: {error}");
            let detail = json!({
                "translation": {
                    "sections": sections,
                    "target_refs_declared": declared_target_refs,
                    "error": format!("{error}"),
                }
            });
            accepted_status(object, false, "Invalid", &message, Some(detail))
        }
    }
}

/// Status for `ProxyConfig`. Surfaces resolved policy scope plus the
/// translated concurrency / image / environment / tracing.sampling fields.
///
/// Authoritative evidence: Istio's `proxyconfigs.networking.istio.io` CRD
/// (istio/api `customresourcedefinitions.gen.yaml`) declares
/// `subresources: { status: {} }` on the served `v1beta1` version with a
/// conditions-shaped status schema, so `FerrumAccepted` is writable the same
/// way as the other watched Istio kinds.
///
/// That CRD's structural spec schema admits only `selector`, `concurrency`,
/// `image`, and `environmentVariables`; `spec.tracing` is pruned by the API
/// server, so `tracing_sampling` reads `<unset>` for every cluster-sourced
/// object. It is reported anyway to stay in lock-step with the translator's
/// field set for non-pruned object feeds.
fn proxy_config_status(
    object: &K8sObject,
    result: Result<&K8sTranslation, &K8sTranslateError>,
    istio_root_namespace: &str,
) -> (Value, Option<Value>) {
    let scope = istio_policy_scope_label(object, istio_root_namespace);
    let concurrency = object
        .spec
        .get("concurrency")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let image = object
        .spec
        .get("image")
        .and_then(|img| img.get("imageType"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let environment_count = object
        .spec
        .get("environmentVariables")
        .and_then(Value::as_object)
        .map(|m| m.len())
        .unwrap_or(0);
    let tracing_sampling = object
        .spec
        .get("tracing")
        .and_then(|tracing| tracing.get("sampling"))
        .and_then(Value::as_f64);

    match result {
        Ok(_translation) => {
            let message = format!(
                "Ferrum accepted this ProxyConfig (scope: {scope}; concurrency: {}; image: {}; \
                 environment vars: {environment_count}; tracing.sampling: {})",
                concurrency
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "<unset>".to_string()),
                image.as_deref().unwrap_or("<unset>"),
                tracing_sampling
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "<unset>".to_string()),
            );
            let detail = json!({
                "translation": {
                    "scope": scope,
                    "concurrency": concurrency,
                    "image": image,
                    "environment_vars": environment_count,
                    "tracing_sampling": tracing_sampling,
                }
            });
            accepted_status(object, true, "Accepted", &message, Some(detail))
        }
        Err(error) => {
            let message = format!("Ferrum rejected this ProxyConfig: {error}");
            let detail = json!({
                "translation": {
                    "scope": scope,
                    "concurrency": concurrency,
                    "image": image,
                    "environment_vars": environment_count,
                    "tracing_sampling": tracing_sampling,
                    "error": format!("{error}"),
                }
            });
            accepted_status(object, false, "Invalid", &message, Some(detail))
        }
    }
}

/// Declared `spec.targetRef` / `spec.targetRefs` entries, with no interpretation.
fn declared_target_ref_entries(spec: &Value) -> Vec<&Value> {
    let mut entries = Vec::new();
    if let Some(entry) = spec.get("targetRef") {
        entries.push(entry);
    }
    if let Some(target_refs) = spec.get("targetRefs").and_then(Value::as_array) {
        entries.extend(target_refs);
    }
    entries
}

/// Number of declared `spec.targetRef` / `spec.targetRefs` entries, with NO
/// resource identities.
///
/// `RequestAuthentication` / `Telemetry` reject either target-reference form (issue
/// #4305) rather than widening to namespace/mesh scope; the count is what makes
/// the refusal legible in `kubectl describe` without republishing the target
/// group/kind/name/namespace into a cluster-readable object.
fn declared_target_ref_count(spec: &Value) -> usize {
    declared_target_ref_entries(spec).len()
}

/// Resolve the Istio policy scope label for selector-driven CRDs
/// (`RequestAuthentication`, etc.) the same way the translator's
/// `istio_policy_scope` does: a non-empty selector means `WorkloadSelector`,
/// the root namespace means `MeshWide`, otherwise `Namespace`.
fn istio_policy_scope_label(object: &K8sObject, istio_root_namespace: &str) -> &'static str {
    if workload_selector_from_istio(object.spec.get("selector"), None).is_some() {
        "WorkloadSelector"
    } else if object.metadata.namespace == istio_root_namespace
        || object.metadata.namespace.is_empty()
    {
        "MeshWide"
    } else {
        "Namespace"
    }
}

/// Build a K8s-standard `Condition` value. Mirrors the shape used by the
/// Gateway API writer (`Accepted`, `Programmed`, etc.) so operators don't
/// have to learn two formats.
fn condition(
    object: &K8sObject,
    existing_status: Option<&Value>,
    condition_type: &str,
    value: bool,
    reason: &str,
    message: &str,
) -> Value {
    let status = if value { "True" } else { "False" };
    let existing_conditions = existing_status
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array);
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
            crate::time_compat::UtcTimestamp::now()
                .to_rfc3339_opts(crate::time_compat::SecondsFormat::Secs, true)
        });

    let observed_generation = object.metadata.generation.unwrap_or(1);

    json!({
        "type": condition_type,
        "status": status,
        "observedGeneration": observed_generation,
        "reason": reason,
        "message": message,
        "lastTransitionTime": last_transition_time,
    })
}

fn merge_status_conditions(status: &mut Value, owned_types: &[&str], desired: Vec<Value>) {
    if !status.is_object() {
        *status = Value::Object(Default::default());
    }
    let Value::Object(map) = status else {
        unreachable!("normalised above")
    };
    let mut conditions = map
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
    map.insert("conditions".to_string(), Value::Array(conditions));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_sources::k8s::{K8sMetadata, K8sTranslationOptions};
    use crate::identity::spiffe::TrustDomain;
    use serde_json::json;

    fn options() -> K8sTranslationOptions {
        K8sTranslationOptions::new(
            "default".to_string(),
            TrustDomain::new("cluster.local").expect("test trust domain"),
        )
    }

    /// Options with the Sidecar ingress materialization gate ON, mirroring
    /// `FERRUM_MESH_SIDECAR_ENFORCED=true` (not dry-run). The status writer
    /// reports `ingress_modeled` as materialized only under this gate, so the
    /// ingress-modeling tests use it; the default `options()` leaves the gate
    /// off (the default dry-run/disabled posture, where modeling is not applied).
    fn options_ingress_enforced() -> K8sTranslationOptions {
        options().with_mesh_sidecar_ingress_enforced(true)
    }

    fn object(api_version: &str, kind: &str, name: &str, spec: Value) -> K8sObject {
        K8sObject {
            api_version: api_version.to_string(),
            kind: kind.to_string(),
            metadata: K8sMetadata {
                name: name.to_string(),
                uid: format!("uid-{name}"),
                namespace: "default".to_string(),
                generation: Some(11),
                labels: Default::default(),
                annotations: Default::default(),
                creation_timestamp: None,
                deletion_timestamp: None,
            },
            spec,
            status: Value::Object(Default::default()),
        }
    }

    fn find_condition<'a>(conditions: &'a [Value], condition_type: &str) -> &'a Value {
        conditions
            .iter()
            .find(|c| c.get("type").and_then(Value::as_str) == Some(condition_type))
            .unwrap_or_else(|| panic!("missing condition {condition_type}"))
    }

    // ── lastTransitionTime preservation (vs live status) ───────────────────

    #[test]
    fn merge_owned_conditions_preserves_last_transition_time_for_unchanged_value() {
        // Live status carries FerrumAccepted=True/Accepted/msg @ T1. The planning
        // pass recomputed the SAME value but stamped @ T2 (the watch cache lagged
        // the live write). The merge must carry T1 forward so lastTransitionTime
        // does not flap on a value-unchanged reconcile (K8s Condition semantics).
        let live = vec![json!({
            "type": "FerrumAccepted",
            "status": "True",
            "reason": "Accepted",
            "message": "translated",
            "lastTransitionTime": "2026-01-01T00:00:00Z"
        })];
        let desired = vec![json!({
            "type": "FerrumAccepted",
            "status": "True",
            "reason": "Accepted",
            "message": "translated",
            "lastTransitionTime": "2026-05-30T12:00:00Z"
        })];
        let merged = merge_owned_conditions(live, desired);
        let c = find_condition(&merged, "FerrumAccepted");
        assert_eq!(
            c["lastTransitionTime"].as_str(),
            Some("2026-01-01T00:00:00Z"),
            "unchanged condition value must keep the live lastTransitionTime"
        );
    }

    #[test]
    fn merge_owned_conditions_advances_last_transition_time_on_changed_value() {
        // A genuine transition (True/Accepted -> False/Invalid) must adopt the
        // new timestamp.
        let live = vec![json!({
            "type": "FerrumAccepted",
            "status": "True",
            "reason": "Accepted",
            "message": "translated",
            "lastTransitionTime": "2026-01-01T00:00:00Z"
        })];
        let desired = vec![json!({
            "type": "FerrumAccepted",
            "status": "False",
            "reason": "Invalid",
            "message": "rejected",
            "lastTransitionTime": "2026-05-30T12:00:00Z"
        })];
        let merged = merge_owned_conditions(live, desired);
        let c = find_condition(&merged, "FerrumAccepted");
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(
            c["lastTransitionTime"].as_str(),
            Some("2026-05-30T12:00:00Z"),
            "a real status transition must advance lastTransitionTime"
        );
    }

    // ── AuthorizationPolicy ────────────────────────────────────────────────

    #[test]
    fn auth_policy_allow_with_no_rules_reports_allow_nothing() {
        // Istio: ALLOW + no `rules` means allow-nothing. The translator
        // synthesises a never-match rule; status surfaces that to operators.
        let obj = object(
            "security.istio.io/v1",
            "AuthorizationPolicy",
            "lock-down",
            json!({ "action": "ALLOW" }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        assert_eq!(updates.len(), 1);
        let update = &updates[0];
        let conditions = update.status["conditions"].as_array().unwrap();
        let c = find_condition(conditions, "FerrumAccepted");
        assert_eq!(c["status"].as_str(), Some("True"));
        assert_eq!(c["reason"].as_str(), Some("AllowNothing"));
        assert!(
            c["message"].as_str().unwrap().contains("allow-nothing"),
            "message should explain Istio allow-nothing semantics: {}",
            c["message"]
        );
        let detail = update.ferrum_detail.as_ref().expect("translation detail");
        assert_eq!(detail["translation"]["action"].as_str(), Some("ALLOW"));
        assert_eq!(
            detail["translation"]["empty_rules_semantics"].as_str(),
            Some("allow_nothing")
        );
    }

    #[test]
    fn auth_policy_deny_with_no_rules_reports_noop() {
        let obj = object(
            "security.istio.io/v1",
            "AuthorizationPolicy",
            "noop-deny",
            json!({ "action": "DENY" }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let update = &updates[0];
        let conditions = update.status["conditions"].as_array().unwrap();
        let c = find_condition(conditions, "FerrumAccepted");
        assert_eq!(c["reason"].as_str(), Some("NoOp"));
        assert!(c["message"].as_str().unwrap().contains("no-op"));
    }

    #[test]
    fn auth_policy_with_rules_reports_accepted_with_rule_count() {
        let obj = object(
            "security.istio.io/v1",
            "AuthorizationPolicy",
            "api-rules",
            json!({
                "action": "ALLOW",
                "rules": [
                    { "to": [{ "operation": { "paths": ["/healthz"], "methods": ["GET"] } }] },
                    { "to": [{ "operation": { "paths": ["/api/*"] } }] },
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let update = &updates[0];
        let c = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        assert_eq!(c["reason"].as_str(), Some("Accepted"));
        let detail = update.ferrum_detail.as_ref().unwrap();
        assert_eq!(detail["translation"]["rules_translated"].as_u64(), Some(2));
    }

    #[test]
    fn auth_policy_invalid_action_reports_invalid() {
        // The translator rejects `action: HACK` — status should reflect
        // the rejection, not a silent acceptance.
        let obj = object(
            "security.istio.io/v1",
            "AuthorizationPolicy",
            "bad-action",
            json!({ "action": "HACK" }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let update = &updates[0];
        let c = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
        assert!(
            c["message"].as_str().unwrap().contains("rejected"),
            "message should mention rejection: {}",
            c["message"]
        );
    }

    // ── PeerAuthentication ─────────────────────────────────────────────────

    #[test]
    fn peer_auth_unset_mode_reports_permissive() {
        // Istio: UNSET inherits from the next-higher tier and falls back to
        // PERMISSIVE only when no tier sets a mode — surface both.
        let obj = object(
            "security.istio.io/v1",
            "PeerAuthentication",
            "default",
            json!({}),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let update = &updates[0];
        let c = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        assert!(
            c["message"].as_str().unwrap().contains("PERMISSIVE"),
            "message should surface PERMISSIVE default: {}",
            c["message"]
        );
        assert!(
            c["message"].as_str().unwrap().contains("inherits"),
            "message should surface UNSET inheritance: {}",
            c["message"]
        );
        let detail = update.ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["configured_mtls_mode"].as_str(),
            Some("UNSET")
        );
    }

    #[test]
    fn peer_auth_strict_mode_reports_strict() {
        let obj = object(
            "security.istio.io/v1",
            "PeerAuthentication",
            "strict-default",
            json!({ "mtls": { "mode": "STRICT" } }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let update = &updates[0];
        let c = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert!(
            c["message"].as_str().unwrap().contains("STRICT"),
            "message should surface STRICT mode: {}",
            c["message"]
        );
        let detail = update.ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["configured_mtls_mode"].as_str(),
            Some("STRICT")
        );
    }

    #[test]
    fn peer_auth_with_selector_reports_workload_selector_scope() {
        let obj = object(
            "security.istio.io/v1",
            "PeerAuthentication",
            "api-strict",
            json!({
                "selector": { "matchLabels": { "app": "api" } },
                "mtls": { "mode": "STRICT" },
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let update = &updates[0];
        let detail = update.ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["scope"].as_str(),
            Some("WorkloadSelector")
        );
    }

    #[test]
    fn peer_auth_root_namespace_without_selector_reports_mesh_wide_scope() {
        let obj = object(
            "security.istio.io/v1",
            "PeerAuthentication",
            "mesh-default",
            json!({ "mtls": { "mode": "STRICT" } }),
        );
        let updates = plan_istio_status_updates(
            &[obj],
            options().with_istio_root_namespace("default".to_string()),
        );
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(detail["translation"]["scope"].as_str(), Some("MeshWide"));
    }

    #[test]
    fn peer_auth_port_level_overrides_appear_in_detail() {
        let obj = object(
            "security.istio.io/v1",
            "PeerAuthentication",
            "mixed-modes",
            json!({
                "selector": { "matchLabels": { "app": "api" } },
                "mtls": { "mode": "STRICT" },
                "portLevelMtls": {
                    "8080": { "mode": "PERMISSIVE" },
                    "9090": { "mode": "DISABLE" },
                }
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let overrides = detail["translation"]["port_level_overrides"]
            .as_array()
            .expect("port_level_overrides should be an array");
        // Map iteration order is unstable; check membership instead.
        let labels: Vec<&str> = overrides.iter().filter_map(Value::as_str).collect();
        assert!(
            labels
                .iter()
                .any(|l| l.contains("8080") && l.contains("PERMISSIVE")),
            "expected 8080 -> PERMISSIVE in overrides, got {labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("9090") && l.contains("DISABLE")),
            "expected 9090 -> DISABLE in overrides, got {labels:?}"
        );
    }

    // ── DestinationRule ────────────────────────────────────────────────────

    #[test]
    fn destination_rule_with_only_host_reports_accepted() {
        let obj = object(
            "networking.istio.io/v1",
            "DestinationRule",
            "reviews-default",
            json!({ "host": "reviews.default.svc.cluster.local" }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let update = &updates[0];
        let c = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        assert_eq!(c["reason"].as_str(), Some("Accepted"));
        let detail = update.ferrum_detail.as_ref().unwrap();
        let deferred = detail["translation"]["deferred_fields"]
            .as_array()
            .expect("deferred_fields array");
        assert!(
            deferred.is_empty(),
            "no deferred fields expected for simple DR"
        );
    }

    #[test]
    fn destination_rule_with_port_level_tls_is_applied_not_deferred() {
        // portLevelSettings[].tls is now applied per-port (resolved onto the
        // effective proxy's resolved_tls at dispatch), so it must NOT be
        // reported as a deferred field.
        let obj = object(
            "networking.istio.io/v1",
            "DestinationRule",
            "secure-dr",
            json!({
                "host": "secure.default.svc.cluster.local",
                "trafficPolicy": {
                    "portLevelSettings": [
                        { "port": { "number": 443 }, "tls": { "mode": "SIMPLE" } }
                    ]
                }
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !deferred
                .iter()
                .any(|f| f.contains("portLevelSettings[].tls")),
            "portLevelSettings[].tls is applied now and must not be deferred, got {deferred:?}"
        );
    }

    #[test]
    fn destination_rule_threshold_only_subset_outlier_not_deferred() {
        // A subset outlierDetection that sets only thresholds (no
        // maxEjectionPercent) is applied per-subset, so the status must NOT
        // surface the maxEjectionPercent deferred field.
        let obj = object(
            "networking.istio.io/v1",
            "DestinationRule",
            "outlier-thresholds-dr",
            json!({
                "host": "reviews.default.svc.cluster.local",
                "subsets": [{
                    "name": "v1",
                    "labels": {"version": "v1"},
                    "trafficPolicy": {
                        "outlierDetection": {"consecutive5xxErrors": 3, "interval": "5s"}
                    }
                }]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !deferred.iter().any(|f| f.contains("maxEjectionPercent")),
            "threshold-only subset outlierDetection must not surface a maxEjectionPercent deferred field, got {deferred:?}"
        );
    }

    #[test]
    fn destination_rule_subset_outlier_max_ejection_percent_not_deferred() {
        // The maxEjectionPercent *cap* is now applied per-subset (resolved with
        // the same per-port > per-subset > upstream precedence as the
        // thresholds), so a subset that sets it must NOT surface any deferred
        // field — neither the cap nor the thresholds are deferred.
        let obj = object(
            "networking.istio.io/v1",
            "DestinationRule",
            "outlier-cap-dr",
            json!({
                "host": "reviews.default.svc.cluster.local",
                "subsets": [{
                    "name": "v1",
                    "labels": {"version": "v1"},
                    "trafficPolicy": {
                        "outlierDetection": {"consecutive5xxErrors": 3, "maxEjectionPercent": 50}
                    }
                }]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !deferred.iter().any(|f| f.contains("maxEjectionPercent")),
            "subset maxEjectionPercent is applied per-subset now and must not be deferred, got {deferred:?}"
        );
    }

    #[test]
    fn destination_rule_port_level_http1_max_pending_requests_is_applied_not_deferred() {
        // F5.1 final knob: `http1MaxPendingRequests` is now PROJECTED and
        // ENFORCED at top-level / `portLevelSettings` as a per-`(host, policy
        // port, selected subset)` concurrent in-flight gate on the reqwest/H1
        // path, so it must NOT appear in
        // `deferred_fields` at port level. Only `maxRequestsPerConnection` and
        // `useClientProtocol` are deferred connectionPool.http knobs.
        let obj = object(
            "networking.istio.io/v1",
            "DestinationRule",
            "port-http-dr",
            json!({
                "host": "reviews.default.svc.cluster.local",
                "trafficPolicy": {
                    "portLevelSettings": [
                        {
                            "port": { "number": 8080 },
                            "connectionPool": {
                                "http": { "http1MaxPendingRequests": 64 }
                            }
                        }
                    ]
                }
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !deferred
                .iter()
                .any(|f| f.contains("http1MaxPendingRequests")),
            "port-level http1MaxPendingRequests is applied now and must NOT be deferred, got {deferred:?}"
        );
        assert!(
            deferred.is_empty(),
            "a port-level connectionPool.http with only applied knobs must defer nothing, got {deferred:?}"
        );
    }

    #[test]
    fn destination_rule_max_requests_per_connection_surfaces_as_deferred_all_scopes() {
        let obj = object(
            "networking.istio.io/v1",
            "DestinationRule",
            "max-reqs-dr",
            json!({
                "host": "reviews.default.svc.cluster.local",
                "trafficPolicy": {
                    "connectionPool": { "http": { "maxRequestsPerConnection": 2 } },
                    "portLevelSettings": [{
                        "port": { "number": 8080 },
                        "connectionPool": { "http": { "maxRequestsPerConnection": 3 } }
                    }]
                },
                "subsets": [{
                    "name": "v1",
                    "labels": { "version": "v1" },
                    "trafficPolicy": {
                        "connectionPool": { "http": { "maxRequestsPerConnection": 4 } }
                    }
                }]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred
                .iter()
                .any(|f| { f.contains("maxRequestsPerConnection") && f.contains("not applied") }),
            "maxRequestsPerConnection must be operator-visible as deferred, got {deferred:?}"
        );
    }

    #[test]
    fn destination_rule_subset_scoped_http_connection_pool_knobs_are_not_deferred() {
        let obj = object(
            "networking.istio.io/v1",
            "DestinationRule",
            "subset-http-dr",
            json!({
                "host": "reviews.default.svc.cluster.local",
                "trafficPolicy": {
                    // Top-level: applied — must NOT appear as deferred.
                    "connectionPool": { "http": { "h2UpgradePolicy": "UPGRADE", "maxRetries": 4, "http1MaxPendingRequests": 32 } }
                },
                "subsets": [{
                    "name": "v1",
                    "labels": { "version": "v1" },
                    // Subset: applied — must NOT appear as deferred.
                    "trafficPolicy": {
                        "connectionPool": { "http": { "h2UpgradePolicy": "DO_NOT_UPGRADE", "maxRetries": 9, "http1MaxPendingRequests": 16 } }
                    }
                }]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.is_empty(),
            "applied top-level/subset h2UpgradePolicy, maxRetries, and http1MaxPendingRequests must not be deferred: {deferred:?}"
        );
    }

    #[test]
    fn destination_rule_subset_port_level_settings_are_deferred() {
        let obj = object(
            "networking.istio.io/v1",
            "DestinationRule",
            "subset-pls-dr",
            json!({
                "host": "reviews.default.svc.cluster.local",
                "subsets": [{
                    "name": "v1",
                    "labels": { "version": "v1" },
                    "trafficPolicy": {
                        "connectionPool": { "http": { "maxRetries": 2 } },
                        "portLevelSettings": [{
                            "port": { "number": 8080 },
                            "connectionPool": { "http": { "h2UpgradePolicy": "UPGRADE" } }
                        }]
                    }
                }]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.iter().any(|f| {
                f.contains("subsets[].trafficPolicy.portLevelSettings") && f.contains("not applied")
            }),
            "subset portLevelSettings must be operator-visible as deferred, got {deferred:?}"
        );
        // Applied subset connectionPool knobs must not ride along as deferred.
        assert!(
            !deferred.iter().any(|f| f.contains("maxRetries")),
            "applied subset maxRetries must not be deferred: {deferred:?}"
        );
    }

    #[test]
    fn destination_rule_missing_host_is_rejected() {
        let obj = object(
            "networking.istio.io/v1",
            "DestinationRule",
            "bad-dr",
            json!({}), // no host
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let update = &updates[0];
        let c = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
    }

    // ── Patch shape ────────────────────────────────────────────────────────

    #[test]
    fn patch_status_preserves_existing_non_ferrum_conditions() {
        let live_status = json!({
            "conditions": [
                {
                    "type": "Reconciled",
                    "status": "True",
                    "reason": "Istio",
                    "message": "Istio reconciled this AuthorizationPolicy",
                    "lastTransitionTime": "2026-01-01T00:00:00Z",
                    "observedGeneration": 1,
                }
            ]
        });
        let desired = json!({
            "conditions": [
                {
                    "type": "Reconciled",
                    "status": "True",
                    "reason": "Istio",
                    "message": "Istio reconciled this AuthorizationPolicy",
                    "lastTransitionTime": "2026-01-01T00:00:00Z",
                    "observedGeneration": 1,
                },
                {
                    "type": "FerrumAccepted",
                    "status": "True",
                    "reason": "Accepted",
                    "message": "Ferrum accepted",
                    "lastTransitionTime": "2026-05-19T12:00:00Z",
                    "observedGeneration": 5,
                }
            ]
        });
        let update = IstioStatusUpdate {
            api_version: "security.istio.io/v1".to_string(),
            kind: "AuthorizationPolicy".to_string(),
            namespace: "default".to_string(),
            name: "test".to_string(),
            uid: String::new(),
            status: desired,
            ferrum_detail: None,
        };
        let patch = istio_status_patch(&update, Some(&live_status), "42", "uid-test");
        assert_eq!(patch["metadata"]["resourceVersion"].as_str(), Some("42"));
        assert_eq!(patch["metadata"]["uid"].as_str(), Some("uid-test"));
        assert!(patch["status"].get("observedGeneration").is_none());
        assert!(patch["status"].get("validationMessages").is_none());
        let conditions = patch["status"]["conditions"].as_array().unwrap();
        assert!(
            conditions
                .iter()
                .any(|c| c["type"].as_str() == Some("Reconciled"))
        );
        assert_eq!(
            conditions
                .iter()
                .filter(|c| c["type"].as_str() == Some("Reconciled"))
                .count(),
            1,
            "non-Ferrum conditions from update.status must not duplicate live status"
        );
        // Ferrum's `FerrumAccepted` condition must be present.
        assert!(
            conditions
                .iter()
                .any(|c| c["type"].as_str() == Some("FerrumAccepted"))
        );
    }

    #[test]
    fn patch_status_replaces_stale_ferrum_condition() {
        // If the live status already had an outdated FerrumAccepted condition,
        // we replace it instead of appending a duplicate.
        let live_status = json!({
            "conditions": [
                {
                    "type": "FerrumAccepted",
                    "status": "False",
                    "reason": "Invalid",
                    "message": "old failure message",
                    "lastTransitionTime": "2026-01-01T00:00:00Z",
                    "observedGeneration": 1,
                },
                {
                    "type": "Reconciled",
                    "status": "True",
                    "reason": "Istio",
                    "message": "preserved",
                    "lastTransitionTime": "2026-01-01T00:00:00Z",
                    "observedGeneration": 1,
                }
            ]
        });
        let desired = json!({
            "conditions": [
                {
                    "type": "FerrumAccepted",
                    "status": "True",
                    "reason": "Accepted",
                    "message": "fresh success",
                    "lastTransitionTime": "2026-05-19T12:00:00Z",
                    "observedGeneration": 5,
                }
            ]
        });
        let update = IstioStatusUpdate {
            api_version: "security.istio.io/v1".to_string(),
            kind: "AuthorizationPolicy".to_string(),
            namespace: "default".to_string(),
            name: "test".to_string(),
            uid: String::new(),
            status: desired,
            ferrum_detail: None,
        };
        let patch = istio_status_patch(&update, Some(&live_status), "42", "uid-test");
        let conditions = patch["status"]["conditions"].as_array().unwrap();
        let ferrum: Vec<&Value> = conditions
            .iter()
            .filter(|c| c["type"].as_str() == Some("FerrumAccepted"))
            .collect();
        assert_eq!(ferrum.len(), 1, "should have exactly one FerrumAccepted");
        assert_eq!(ferrum[0]["message"].as_str(), Some("fresh success"));
        // Non-Ferrum conditions still present.
        assert!(
            conditions
                .iter()
                .any(|c| c["type"].as_str() == Some("Reconciled"))
        );
    }

    #[test]
    fn patch_status_includes_ferrum_detail_block_when_supplied() {
        let update = IstioStatusUpdate {
            api_version: "security.istio.io/v1".to_string(),
            kind: "PeerAuthentication".to_string(),
            namespace: "default".to_string(),
            name: "test".to_string(),
            uid: String::new(),
            status: json!({ "conditions": [] }),
            ferrum_detail: Some(json!({
                "translation": { "scope": "Namespace", "configured_mtls_mode": "STRICT" }
            })),
        };
        let patch = istio_status_patch(&update, None, "42", "uid-test");
        assert_eq!(patch["metadata"]["resourceVersion"].as_str(), Some("42"));
        assert_eq!(patch["metadata"]["uid"].as_str(), Some("uid-test"));
        assert_eq!(
            patch["status"]["ferrum"]["translation"]["scope"].as_str(),
            Some("Namespace")
        );
    }

    /// RFC 7396 `MergePatch(target, patch)`.
    fn apply_merge_patch(target: &mut Value, patch: &Value) {
        let Value::Object(patch) = patch else {
            *target = patch.clone();
            return;
        };
        if !target.is_object() {
            *target = json!({});
        }
        let target = target.as_object_mut().unwrap();
        for (key, value) in patch {
            if value.is_null() {
                target.remove(key);
            } else {
                apply_merge_patch(target.entry(key.clone()).or_insert(Value::Null), value);
            }
        }
    }

    #[test]
    fn patch_status_removes_stale_ferrum_detail_keys_after_a_fix() {
        // The object was rejected last reconcile; it is accepted now. The
        // stale `translation.error` (and any other key the new detail lacks)
        // must be deleted, or the live block never matches the desired one
        // and the object is re-patched forever (issue #7261).
        let live_status = json!({
            "conditions": [],
            "validationMessages": [{"type": "istio"}],
            "ferrum": {
                "translation": {"action": "rejected", "error": "spec.foo is invalid"},
                "legacy": {"note": "old"}
            }
        });
        let desired_detail = json!({
            "translation": {"action": "accepted", "rules_translated": 2, "target_refs": []}
        });
        let update = IstioStatusUpdate {
            api_version: "security.istio.io/v1".to_string(),
            kind: "AuthorizationPolicy".to_string(),
            namespace: "default".to_string(),
            name: "test".to_string(),
            uid: String::new(),
            status: json!({ "conditions": [] }),
            ferrum_detail: Some(desired_detail.clone()),
        };
        let patch = istio_status_patch(&update, Some(&live_status), "42", "uid-test");

        let mut patched = live_status.clone();
        apply_merge_patch(&mut patched, &patch["status"]);
        assert_eq!(patched["ferrum"], desired_detail);
        assert!(ferrum_detail_matches(&patched, &Some(desired_detail)));
        // Istio's own fields are untouched.
        assert_eq!(
            patched["validationMessages"],
            live_status["validationMessages"]
        );
    }

    #[test]
    fn supported_kind_filter_accepts_proxy_config() {
        // ProxyConfig is watched (`ISTIO_CRDS`) and the status writer surfaces
        // FerrumAccepted — Istio's CRD declares subresources.status.
        let obj = object(
            "networking.istio.io/v1beta1",
            "ProxyConfig",
            "default-pc",
            json!({
                "concurrency": 4,
                "tracing": { "sampling": 12.5 }
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].kind, "ProxyConfig");
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(detail["translation"]["scope"].as_str(), Some("Namespace"));
        assert_eq!(detail["translation"]["concurrency"].as_u64(), Some(4));
        assert_eq!(
            detail["translation"]["tracing_sampling"].as_f64(),
            Some(12.5)
        );
    }

    #[test]
    fn api_resource_returns_proxy_config_v1beta1() {
        let update = IstioStatusUpdate {
            api_version: "networking.istio.io/v1beta1".to_string(),
            kind: "ProxyConfig".to_string(),
            namespace: "default".to_string(),
            name: "pc".to_string(),
            uid: String::new(),
            status: Value::Null,
            ferrum_detail: None,
        };
        let ar = istio_api_resource(&update).expect("ProxyConfig is a status-writer kind");
        assert_eq!(ar.group, "networking.istio.io");
        assert_eq!(ar.version, "v1beta1");
        assert_eq!(ar.plural, "proxyconfigs");
    }

    #[test]
    fn api_resource_returns_none_for_unsupported_kind() {
        let update = IstioStatusUpdate {
            api_version: "networking.istio.io/v1beta1".to_string(),
            kind: "EnvoyFilter".to_string(),
            namespace: "default".to_string(),
            name: "ef".to_string(),
            uid: String::new(),
            status: Value::Null,
            ferrum_detail: None,
        };
        assert!(
            istio_api_resource(&update).is_none(),
            "EnvoyFilter is not a status-writer kind"
        );
    }

    #[test]
    fn proxy_config_rejection_surfaces_invalid_condition() {
        let obj = object(
            "networking.istio.io/v1beta1",
            "ProxyConfig",
            "bad-pc",
            json!({ "concurrency": -1 }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        assert_eq!(updates.len(), 1);
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
    }

    #[test]
    fn proxy_config_unusable_tracing_sampling_surfaces_invalid_condition() {
        // An out-of-range sampling value must land as
        // FerrumAccepted=False/Invalid rather than Accepted with a silently
        // dropped or unvalidated percentage. Note that Istio's v1beta1
        // ProxyConfig CRD has no `tracing` property in its structural spec
        // schema, so the API server prunes this field on a real cluster; this
        // pins the planner contract for non-pruned object feeds.
        let obj = object(
            "networking.istio.io/v1beta1",
            "ProxyConfig",
            "bad-sampling",
            json!({ "tracing": { "sampling": 5000.0 } }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        assert_eq!(updates.len(), 1);
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
        assert!(
            c["message"]
                .as_str()
                .unwrap_or_default()
                .contains("tracing.sampling"),
            "status message must name the offending field: {:?}",
            c["message"]
        );
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["tracing_sampling"].as_f64(),
            Some(5000.0),
            "detail should retain the rejected numeric sampling for operators"
        );
    }

    #[test]
    fn api_resource_for_authorization_policy_v1() {
        let update = IstioStatusUpdate {
            api_version: "security.istio.io/v1".to_string(),
            kind: "AuthorizationPolicy".to_string(),
            namespace: "default".to_string(),
            name: "policy".to_string(),
            uid: String::new(),
            status: Value::Null,
            ferrum_detail: None,
        };
        let ar = istio_api_resource(&update).expect("known kind");
        assert_eq!(ar.group, "security.istio.io");
        assert_eq!(ar.version, "v1");
        assert_eq!(ar.plural, "authorizationpolicies");
    }

    #[test]
    fn merge_owned_conditions_preserves_unknown_typed_entries() {
        // Defensive: a condition entry with no `type` is preserved verbatim
        // — we have no basis for deciding it's ours.
        let live = vec![json!({ "message": "weird entry without type" })];
        let desired = vec![json!({
            "type": "FerrumAccepted",
            "status": "True",
        })];
        let merged = merge_owned_conditions(live, desired);
        assert_eq!(merged.len(), 2);
        assert!(merged.iter().any(|c| c.get("type").is_none()
            && c["message"].as_str() == Some("weird entry without type")));
    }

    #[test]
    fn planner_skips_resource_when_status_and_detail_are_current() {
        let obj = object(
            "security.istio.io/v1",
            "AuthorizationPolicy",
            "already-current",
            json!({ "action": "ALLOW", "rules": [{"to": [{"operation": {"methods": ["GET"]}}]}] }),
        );
        let first = plan_istio_status_updates(std::slice::from_ref(&obj), options());
        assert_eq!(first.len(), 1);

        let mut current = obj;
        current.status = first[0].status.clone();
        current.status.as_object_mut().unwrap().insert(
            "ferrum".to_string(),
            first[0].ferrum_detail.clone().expect("translation detail"),
        );

        let second = plan_istio_status_updates(&[current], options());
        assert!(
            second.is_empty(),
            "already-current status should not be patched again"
        );
    }

    #[test]
    fn planner_updates_resource_when_detail_is_stale() {
        let obj = object(
            "security.istio.io/v1",
            "AuthorizationPolicy",
            "stale-detail",
            json!({ "action": "ALLOW", "rules": [{"to": [{"operation": {"methods": ["GET"]}}]}] }),
        );
        let first = plan_istio_status_updates(std::slice::from_ref(&obj), options());
        assert_eq!(first.len(), 1);

        let mut stale = obj;
        stale.status = first[0].status.clone();
        stale.status.as_object_mut().unwrap().insert(
            "ferrum".to_string(),
            json!({"translation": {"action": "STALE"}}),
        );

        let second = plan_istio_status_updates(&[stale], options());
        assert_eq!(
            second.len(),
            1,
            "stale Ferrum detail must be refreshed even when conditions match"
        );
    }

    // ── VirtualService ─────────────────────────────────────────────────────

    #[test]
    fn virtual_service_valid_routes_report_accepted() {
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "reviews-vs",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [
                    { "route": [
                        { "destination": { "host": "reviews.default.svc.cluster.local" } }
                    ] }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        assert_eq!(updates.len(), 1);
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        assert_eq!(c["reason"].as_str(), Some("Accepted"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(detail["translation"]["hosts"].as_u64(), Some(1));
        assert_eq!(
            detail["translation"]["http_routes_translated"].as_u64(),
            Some(1)
        );
    }

    #[test]
    fn virtual_service_clamped_fault_delay_is_operator_visible() {
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "slow-vs",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [{
                    "route": [{
                        "destination": {
                            "host": "reviews.default.svc.cluster.local",
                            "port": {"number": 8080}
                        }
                    }],
                    "fault": {
                        "delay": {
                            "fixedDelay": "61s",
                            "percentage": {"value": 100.0}
                        }
                    }
                }]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        assert_eq!(updates.len(), 1);
        let condition = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(condition["status"].as_str(), Some("True"));
        assert_eq!(condition["reason"].as_str(), Some("Accepted"));
        assert!(condition["message"].as_str().is_some_and(|message| {
            message.contains("clamped fields") && message.contains("fixedDelay")
        }));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["clamped_fields"],
            json!(["http[].fault.delay.fixedDelay above 60s (clamped to 60s)"])
        );
        assert_eq!(detail["translation"]["deferred_fields"], json!([]));
    }

    #[test]
    fn virtual_service_missing_destination_host_is_rejected() {
        // A route with a destination but no host fails translation.
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "bad-vs",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [
                    { "route": [ { "destination": { "subset": "v1" } } ] }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        assert_eq!(updates.len(), 1);
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
        assert!(c["message"].as_str().unwrap().contains("rejected"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert!(detail["translation"]["error"].is_string());
    }

    #[test]
    fn virtual_service_tcp_source_labels_accepted() {
        // `spec.tcp[]` / `spec.tls[]` translate L4 match predicates
        // (`sourceLabels` here) onto `Proxy.stream_match` and accept the VS.
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "tcp-vs",
            json!({
                "hosts": ["db.default.svc.cluster.local"],
                "tcp": [ {
                    "match": [ { "port": 3306, "sourceLabels": { "app": "billing" } } ],
                    "route": [ { "destination": { "host": "db.default.svc.cluster.local", "port": { "number": 3306 } } } ]
                } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
    }

    #[test]
    fn virtual_service_tcp_malformed_source_labels_rejected() {
        // Invalid label keys still fail closed as `Invalid` with field-specific
        // diagnostics — never silently drop or broaden the route.
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "tcp-bad-labels",
            json!({
                "hosts": ["db.default.svc.cluster.local"],
                "tcp": [ {
                    "match": [ { "port": 3306, "sourceLabels": { "": "billing" } } ],
                    "route": [ { "destination": { "host": "db.default.svc.cluster.local", "port": { "number": 3306 } } } ]
                } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let error = detail["translation"]["error"].as_str().unwrap();
        assert!(
            error.contains("sourceLabels"),
            "rejection error should mention sourceLabels, got: {error}"
        );
    }

    #[test]
    fn virtual_service_supported_tcp_route_is_accepted() {
        // A plain port-routed `spec.tcp[]` block translates to a stream proxy
        // and is accepted.
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "tcp-ok-vs",
            json!({
                "hosts": ["db.default.svc.cluster.local"],
                "tcp": [ {
                    "match": [ { "port": 3306 } ],
                    "route": [ { "destination": { "host": "db.default.svc.cluster.local", "port": { "number": 3306 } } } ]
                } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
    }

    #[test]
    fn virtual_service_cors_policy_exact_origin_not_deferred() {
        // `mirror` and an exact-origin `corsPolicy` are both translated now, so
        // neither is reported as deferred.
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "cors-vs",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [
                    {
                        "route": [ { "destination": { "host": "reviews.default.svc.cluster.local" } } ],
                        "mirror": { "host": "127.0.0.1" },
                        "corsPolicy": { "allowOrigins": [ { "exact": "https://example.com" } ] }
                    }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !deferred.iter().any(|f| f.contains("corsPolicy")),
            "exact-origin http[].corsPolicy is translated and must not be deferred, got {deferred:?}"
        );
        assert!(
            !deferred.iter().any(|f| f.contains("mirror")),
            "http[].mirror is translated and must not be deferred, got {deferred:?}"
        );
    }

    /// GHSA-gcwp-xp94-4pcv: a mirror to a Service host is omitted, not
    /// refused. The VirtualService stays accepted and the omission is reported
    /// in `deferred_fields`, as is the never-projected `mirrors` list.
    #[test]
    fn virtual_service_cleartext_mirror_is_deferred_not_refused() {
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "mirror-vs",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [
                    {
                        "route": [ { "destination": { "host": "reviews.default.svc.cluster.local" } } ],
                        "mirror": { "host": "reviews-canary.default.svc.cluster.local" },
                        "mirrors": [ { "destination": { "host": "reviews-shadow.default.svc.cluster.local" } } ]
                    }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(
            c["status"].as_str(),
            Some("True"),
            "the VirtualService must stay accepted"
        );
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred
                .iter()
                .any(|f| f.starts_with("http[].mirror to a destination") && f.contains("mTLS")),
            "the omitted mirror must be reported with its reason, got {deferred:?}"
        );
        assert!(
            deferred.iter().any(|f| f.starts_with("http[].mirrors ")),
            "the unprojected mirrors list must be reported, got {deferred:?}"
        );
    }

    #[test]
    fn virtual_service_cors_policy_regex_and_prefix_origins_translated_not_deferred() {
        // `regex` / `prefix` origin matchers now project onto the extended
        // `cors` plugin, so the policy is translated and must NOT be reported as
        // a deferred field (FerrumAccepted=True, routing applies).
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "cors-vs-regex",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [
                    {
                        "route": [ { "destination": { "host": "reviews.default.svc.cluster.local" } } ],
                        "corsPolicy": { "allowOrigins": [
                            { "regex": "https://.*\\.example\\.com" },
                            { "prefix": "https://app." }
                        ] }
                    }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !deferred.iter().any(|f| f.contains("corsPolicy")),
            "regex/prefix-origin http[].corsPolicy is now translated and must not be deferred, got {deferred:?}"
        );
    }

    #[test]
    fn virtual_service_cors_policy_uncompilable_regex_origin_deferred() {
        // A `regex` matcher that does not compile cannot be projected into a
        // valid `cors` plugin, so the translator leaves the policy unprojected
        // and the status writer still reports it as deferred (fail-closed —
        // routing applies, FerrumAccepted=True).
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "cors-vs-bad-regex",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [
                    {
                        "route": [ { "destination": { "host": "reviews.default.svc.cluster.local" } } ],
                        // Unbalanced group → invalid RE2.
                        "corsPolicy": { "allowOrigins": [ { "regex": "https://(example" } ] }
                    }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.iter().any(|f| f.contains("corsPolicy")),
            "uncompilable-regex http[].corsPolicy should still be flagged as deferred, got {deferred:?}"
        );
    }

    #[test]
    fn virtual_service_cors_policy_credentialed_wildcard_is_deferred() {
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "cors-vs-credentialed-star",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [
                    {
                        "route": [ { "destination": { "host": "reviews.default.svc.cluster.local" } } ],
                        "corsPolicy": {
                            "allowOrigins": [ { "exact": "*" } ],
                            "allowCredentials": true
                        }
                    }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.iter().any(|f| f.contains("corsPolicy")),
            "credentialed wildcard http[].corsPolicy must remain deferred, got {deferred:?}"
        );
    }

    #[test]
    fn virtual_service_cors_policy_credentialed_universal_prefix_is_deferred() {
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "cors-vs-credentialed-prefix",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [
                    {
                        "route": [ { "destination": { "host": "reviews.default.svc.cluster.local" } } ],
                        "corsPolicy": {
                            "allowOrigins": [ { "prefix": "https://" } ],
                            "allowCredentials": true
                        }
                    }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.iter().any(|f| f.contains("corsPolicy")),
            "credentialed universal-prefix http[].corsPolicy must remain deferred, got {deferred:?}"
        );
    }

    /// Helper: the `corsPolicy`-related `deferred_fields` entries for one VS.
    fn cors_deferred_fields(spec: Value) -> Vec<String> {
        let obj = object("networking.istio.io/v1", "VirtualService", "cors-vs", spec);
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        updates[0].ferrum_detail.as_ref().unwrap()["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .filter(|field| field.contains("corsPolicy"))
            .map(str::to_string)
            .collect()
    }

    fn cors_vs_spec(cors: Value) -> Value {
        json!({
            "hosts": ["reviews.default.svc.cluster.local"],
            "http": [
                {
                    "route": [ { "destination": { "host": "reviews.default.svc.cluster.local" } } ],
                    "corsPolicy": cors
                }
            ]
        })
    }

    /// Issue #3254: an exact origin that merely LOOKS like native wildcard
    /// syntax, and a non-canonical exact, are projected literally now — the
    /// status report must stop calling them deferred.
    #[test]
    fn virtual_service_cors_policy_literal_exact_origins_not_deferred() {
        for cors in [
            json!({ "allowOrigins": [ { "exact": "*.example.com" } ] }),
            json!({ "allowOrigins": [ { "exact": "https://Example.com:443" } ] }),
            json!({ "allowOrigin": ["*.example.com"] }),
        ] {
            let deferred = cors_deferred_fields(cors_vs_spec(cors.clone()));
            assert!(
                deferred.is_empty(),
                "literal exact corsPolicy {cors} must be translated, got {deferred:?}"
            );
        }
    }

    /// Issue #3253: matchers outside the explicit bounds stay fail-closed
    /// (deferred + unprojected), never silently truncated or approximated.
    #[test]
    fn virtual_service_cors_policy_out_of_bounds_matchers_stay_deferred() {
        let oversized = "a".repeat(crate::plugins::cors::MAX_ORIGIN_MATCHER_BYTES + 1);
        let too_many: Vec<Value> = (0..=crate::plugins::cors::MAX_ALLOWED_ORIGIN_ENTRIES)
            .map(|i| json!({ "exact": format!("https://app{i}.example.com") }))
            .collect();
        for cors in [
            json!({ "allowOrigins": [ { "exact": oversized } ] }),
            json!({ "allowOrigins": [ { "regex": format!("https://{}", "a".repeat(crate::plugins::cors::MAX_ORIGIN_MATCHER_BYTES)) } ] }),
            json!({ "allowOrigins": [ { "regex": "((((((((((((((((((((((((((((a))))))))))))))))))))))))))))" } ] }),
            json!({ "allowOrigins": too_many }),
        ] {
            let deferred = cors_deferred_fields(cors_vs_spec(cors.clone()));
            assert!(
                !deferred.is_empty(),
                "out-of-bounds corsPolicy {cors} must remain deferred, got {deferred:?}"
            );
        }
    }

    // ── ServiceEntry ───────────────────────────────────────────────────────

    #[test]
    fn service_entry_valid_reports_accepted_with_resolution_and_location() {
        let obj = object(
            "networking.istio.io/v1",
            "ServiceEntry",
            "external-api",
            json!({
                "hosts": ["api.example.com"],
                "resolution": "DNS",
                "location": "MESH_EXTERNAL",
                "ports": [ { "number": 443, "name": "https", "protocol": "TLS" } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        assert!(c["message"].as_str().unwrap().contains("DNS"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(detail["translation"]["resolution"].as_str(), Some("DNS"));
        assert_eq!(
            detail["translation"]["location"].as_str(),
            Some("MESH_EXTERNAL")
        );
        assert_eq!(detail["translation"]["ports"].as_u64(), Some(1));
        // A TLS-only (non-UDP) ServiceEntry must NOT surface the UDP egress
        // deferral — its egress lane is fully materialized.
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.is_empty(),
            "TLS-only ServiceEntry must surface no deferred fields, got {deferred:?}"
        );
    }

    #[test]
    fn service_entry_udp_port_surfaces_egress_deferral_but_stays_accepted() {
        // F3 §3.3 stage 1: a `protocol: UDP` ServiceEntry translates fine
        // (`AppProtocol::Udp`) but the EgressGateway materializer skips UDP ports
        // as inert — so `kubectl describe` must show it ACCEPTED yet flag the
        // deferred egress lane in `deferred_fields`, never silently fully-accepted
        // while no proxy/listener/upstream is produced.
        let obj = object(
            "networking.istio.io/v1",
            "ServiceEntry",
            "udp-dns",
            json!({
                "hosts": ["dns.external.com"],
                "resolution": "DNS",
                "location": "MESH_EXTERNAL",
                "ports": [ { "number": 53, "name": "dns", "protocol": "UDP" } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        // Still accepted (deferral, not rejection — rejecting would break the CRD).
        assert_eq!(c["status"].as_str(), Some("True"));
        assert_eq!(c["reason"].as_str(), Some("Accepted"));
        assert!(
            c["message"].as_str().unwrap().contains("deferred"),
            "message should flag the deferral, got {:?}",
            c["message"].as_str()
        );
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred
                .iter()
                .any(|f| f.contains("UDP") && f.contains("external UDP egress is conditional")),
            "deferred_fields should state the UDP egress conditions, got {deferred:?}"
        );
    }

    #[test]
    fn service_entry_mixed_tcp_udp_ports_surface_udp_egress_deferral() {
        // A DNS-like ServiceEntry exposing BOTH TCP/53 and UDP/53: the UDP port
        // alone is enough to surface the deferral (the TCP lane materializes; the
        // UDP lane is inert), and the resource stays accepted. Mirrors the
        // materializer test `egress_materializes_tcp_but_not_udp_for_dual_protocol_service`.
        let obj = object(
            "networking.istio.io/v1",
            "ServiceEntry",
            "dual-dns",
            json!({
                "hosts": ["dns.external.com"],
                "resolution": "DNS",
                "location": "MESH_EXTERNAL",
                "ports": [
                    { "number": 53, "name": "dns-tcp", "protocol": "TCP" },
                    { "number": 53, "name": "dns-udp", "protocol": "UDP" }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.iter().any(|f| f.contains("UDP")),
            "a UDP port among TCP ports must still surface the UDP egress deferral, got {deferred:?}"
        );
    }

    #[test]
    fn service_entry_without_hosts_is_rejected() {
        let obj = object(
            "networking.istio.io/v1",
            "ServiceEntry",
            "no-hosts",
            json!({ "resolution": "DNS" }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
    }

    // ── RequestAuthentication ────────────────────────────────────────────────

    #[test]
    fn request_authentication_valid_reports_accepted_and_permissive() {
        let obj = object(
            "security.istio.io/v1",
            "RequestAuthentication",
            "jwt-req",
            json!({
                "selector": { "matchLabels": { "app": "api" } },
                "jwtRules": [ {
                    "issuer": "https://issuer.example.com",
                    "jwksUri": "https://issuer.example.com/jwks"
                } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        assert!(c["message"].as_str().unwrap().contains("permissive"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(detail["translation"]["jwt_rules"].as_u64(), Some(1));
        assert_eq!(
            detail["translation"]["scope"].as_str(),
            Some("WorkloadSelector")
        );
        assert_eq!(
            detail["translation"]["enforcement"].as_str(),
            Some("permissive")
        );
    }

    #[test]
    fn request_authentication_without_jwks_source_is_refused() {
        // Ferrum has no OIDC discovery: an issuer-only rule cannot be enforced,
        // so it is refused (fail closed) rather than reported Accepted and then
        // rejected by mesh admission, which would veto the whole reload.
        let obj = object(
            "security.istio.io/v1",
            "RequestAuthentication",
            "issuer-only",
            json!({ "jwtRules": [ { "issuer": "https://issuer.example.com" } ] }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["enforcement"].as_str(),
            Some("refuse_all")
        );
    }

    #[test]
    fn request_authentication_missing_issuer_is_rejected() {
        // jwtRules[].issuer is required; an entry without it fails translation.
        let obj = object(
            "security.istio.io/v1",
            "RequestAuthentication",
            "bad-jwt",
            json!({ "jwtRules": [ { "audiences": ["aud"] } ] }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
        // Issue #6656: the status states the fail-closed consequence.
        assert!(c["message"].as_str().unwrap().contains("fail closed"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["enforcement"].as_str(),
            Some("refuse_all")
        );
    }

    // ── WorkloadEntry ─────────────────────────────────────────────────────────

    #[test]
    fn workload_entry_valid_reports_accepted_with_service_account() {
        let obj = object(
            "networking.istio.io/v1",
            "WorkloadEntry",
            "vm-1",
            json!({
                "address": "10.0.0.5",
                "serviceAccount": "payments",
                "labels": { "app": "payments" }
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["service_account"].as_str(),
            Some("payments")
        );
        assert_eq!(detail["translation"]["address"].as_str(), Some("10.0.0.5"));
    }

    #[test]
    fn workload_entry_cross_namespace_service_is_rejected() {
        // Unauthorized cross-namespace `service` hosts fail closed; status must
        // surface the ReferenceGrant requirement.
        let obj = object(
            "networking.istio.io/v1",
            "WorkloadEntry",
            "vm-cross",
            json!({
                "address": "10.0.0.6",
                "serviceAccount": "payments",
                "service": "payments.other-ns.svc.cluster.local"
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let error = detail["translation"]["error"].as_str().unwrap_or("");
        assert!(
            error.contains("ReferenceGrant"),
            "status error should mention ReferenceGrant: {error}"
        );
    }

    #[test]
    fn workload_entry_cross_namespace_service_accepted_with_grant_reports_attachment() {
        let service = object(
            "v1",
            "Service",
            "payments",
            json!({ "ports": [{ "port": 8080, "name": "http" }] }),
        );
        let mut service = service;
        service.metadata.namespace = "other-ns".to_string();
        let grant = object(
            "gateway.networking.k8s.io/v1beta1",
            "ReferenceGrant",
            "allow-we",
            json!({
                "from": [{
                    "group": "networking.istio.io",
                    "kind": "WorkloadEntry",
                    "namespace": "default"
                }],
                "to": [{ "group": "", "kind": "Service", "name": "payments" }]
            }),
        );
        let mut grant = grant;
        grant.metadata.namespace = "other-ns".to_string();
        let we = object(
            "networking.istio.io/v1",
            "WorkloadEntry",
            "vm-cross",
            json!({
                "address": "10.0.0.6",
                "serviceAccount": "payments",
                "service": "payments.other-ns.svc.cluster.local"
            }),
        );
        let updates = plan_istio_status_updates(
            &[service, grant, we],
            options().with_source_namespaces(Vec::new()),
        );
        let update = updates
            .iter()
            .find(|update| update.kind == "WorkloadEntry")
            .expect("WorkloadEntry status update");
        let c = find_condition(
            update.status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = update.ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["service_namespace"].as_str(),
            Some("other-ns")
        );
        assert_eq!(detail["translation"]["service"].as_str(), Some("payments"));
        assert_eq!(
            detail["translation"]["cross_namespace_service"].as_bool(),
            Some(true)
        );
    }

    #[test]
    fn workload_entry_status_correlates_stamped_workload_by_service_identity() {
        // Multiple accepted WorkloadEntries in one namespace with absent addresses
        // must each report their own attached service — not the first stamped
        // workload that shares namespace + empty address.
        let payments_svc = object(
            "v1",
            "Service",
            "payments",
            json!({ "ports": [{ "port": 8080, "name": "http" }] }),
        );
        let reviews_svc = object(
            "v1",
            "Service",
            "reviews",
            json!({ "ports": [{ "port": 8080, "name": "http" }] }),
        );
        let we_payments = object(
            "networking.istio.io/v1",
            "WorkloadEntry",
            "vm-payments",
            json!({
                "serviceAccount": "payments",
                "service": "payments.default.svc.cluster.local"
            }),
        );
        let we_reviews = object(
            "networking.istio.io/v1",
            "WorkloadEntry",
            "vm-reviews",
            json!({
                "serviceAccount": "reviews",
                "service": "reviews.default.svc.cluster.local"
            }),
        );
        let updates = plan_istio_status_updates(
            &[payments_svc, reviews_svc, we_payments, we_reviews],
            options(),
        );
        let payments_update = updates
            .iter()
            .find(|update| update.kind == "WorkloadEntry" && update.name == "vm-payments")
            .expect("payments WorkloadEntry status update");
        let reviews_update = updates
            .iter()
            .find(|update| update.kind == "WorkloadEntry" && update.name == "vm-reviews")
            .expect("reviews WorkloadEntry status update");
        let payments_detail = payments_update.ferrum_detail.as_ref().unwrap();
        let reviews_detail = reviews_update.ferrum_detail.as_ref().unwrap();
        assert_eq!(
            payments_detail["translation"]["service"].as_str(),
            Some("payments")
        );
        assert_eq!(
            payments_detail["translation"]["service_namespace"].as_str(),
            Some("default")
        );
        assert_eq!(
            reviews_detail["translation"]["service"].as_str(),
            Some("reviews")
        );
        assert_eq!(
            reviews_detail["translation"]["service_namespace"].as_str(),
            Some("default")
        );
    }

    // ── Sidecar ────────────────────────────────────────────────────────────

    #[test]
    fn sidecar_valid_egress_reports_accepted() {
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "default-sidecar",
            json!({
                "workloadSelector": { "labels": { "app": "frontend" } },
                "egress": [ { "hosts": ["./*", "istio-system/*"] } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(detail["translation"]["egress_entries"].as_u64(), Some(1));
        assert_eq!(
            detail["translation"]["scope"].as_str(),
            Some("WorkloadSelector")
        );
    }

    #[test]
    fn sidecar_empty_selector_reports_namespace_scope() {
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "empty-selector",
            json!({
                "workloadSelector": { "labels": {} },
                "egress": [ { "hosts": ["./*"] } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(detail["translation"]["scope"].as_str(), Some("Namespace"));
    }

    #[test]
    fn sidecar_root_namespace_default_reports_mesh_wide_scope() {
        let mut obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "root-default",
            json!({ "egress": [{ "hosts": ["*/*"] }] }),
        );
        obj.metadata.namespace = "istio-config".to_string();

        let updates = plan_istio_status_updates(
            &[obj],
            options().with_istio_root_namespace("istio-config".to_string()),
        );
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(detail["translation"]["scope"].as_str(), Some("MeshWide"));
    }

    #[test]
    fn sidecar_supported_ingress_is_modeled_not_deferred() {
        // A loopback HTTP listener is modeled (F6 §6.2): reported via
        // `ingress_modeled`, NOT flagged deferred.
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "ingress-sidecar",
            json!({
                "ingress": [ { "port": { "number": 9080, "protocol": "HTTP", "name": "http" }, "defaultEndpoint": "127.0.0.1:8080" } ],
                "egress": [ { "hosts": ["./*"] } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options_ingress_enforced());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["ingress_modeled"].as_u64(),
            Some(1),
            "a loopback HTTP listener is modeled"
        );
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.is_empty(),
            "a fully supported ingress listener is not deferred, got {deferred:?}"
        );
    }

    #[test]
    fn sidecar_dedicated_loopback_bind_is_modeled() {
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "ingress-bind",
            json!({
                "ingress": [{
                    "port": { "number": 9080, "protocol": "TCP" },
                    "bind": "127.0.0.1",
                    "defaultEndpoint": "127.0.0.1:8080"
                }]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options_ingress_enforced());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(detail["translation"]["ingress_modeled"].as_u64(), Some(1));
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.is_empty(),
            "dedicated loopback bind must be modeled, got {deferred:?}"
        );
    }

    #[test]
    fn sidecar_unsupported_bind_is_deferred_field_specifically() {
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "ingress-bad-bind",
            json!({
                "ingress": [{
                    "port": { "number": 9080, "protocol": "TCP" },
                    "bind": "10.0.0.5",
                    "defaultEndpoint": "127.0.0.1:8080"
                }]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options_ingress_enforced());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(detail["translation"]["ingress_modeled"].as_u64(), Some(0));
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.iter().any(|d| d.contains("bind must be omitted")),
            "non-loopback bind must be field-specifically deferred, got {deferred:?}"
        );
    }

    #[test]
    fn sidecar_unsupported_ingress_surfaces_deferred_field() {
        // Admissible Unix, loopback HTTP, and loopback TCP listeners are
        // modeled together. Inadmissible socket paths and unrecognized
        // protocols remain deferred with field-specific reasons.
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "ingress-sidecar",
            json!({
                "ingress": [
                    { "port": { "number": 9080, "protocol": "HTTP" }, "defaultEndpoint": "127.0.0.1:8080" },
                    { "port": { "number": 7000, "protocol": "GRPC" }, "defaultEndpoint": "unix:///var/run/grpc.sock" },
                    { "port": { "number": 7100, "protocol": "GRPC" }, "defaultEndpoint": "unix://../etc/passwd" },
                    { "port": { "number": 7200, "protocol": "GRPC" }, "defaultEndpoint": "unix:///var/run/padded.sock " },
                    { "port": { "number": 6000, "protocol": "TCP" }, "defaultEndpoint": "127.0.0.1:6000" },
                    { "port": { "number": 6100, "protocol": "TCP" }, "defaultEndpoint": "unix:///var/run/tcp.sock" },
                    { "port": { "number": 5000, "protocol": "HTPS" }, "defaultEndpoint": "127.0.0.1:5000" }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options_ingress_enforced());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["ingress_modeled"].as_u64(),
            Some(3),
            "loopback HTTP, loopback TCP, and admissible unix listeners are modeled"
        );
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.iter().any(|f| f.contains("not absolute")),
            "inadmissible unix-socket path must be deferred, got {deferred:?}"
        );
        assert!(
            deferred.iter().any(|f| f.contains("whitespace")),
            "a padded unix-socket path must not be silently rewritten, got {deferred:?}"
        );
        assert!(
            deferred
                .iter()
                .any(|f| f.contains("requires an HTTP-family")),
            "a stream protocol must not be reported as modeled over unix, got {deferred:?}"
        );
        assert!(
            deferred
                .iter()
                .any(|f| f.contains("unrecognized") || f.contains("unsupported")),
            "mistyped protocol must be deferred, got {deferred:?}"
        );
    }

    #[test]
    fn sidecar_https_ingress_is_modeled_not_deferred() {
        // F6 §6.2 (round-1 Finding 5, preserved by round-2): an HTTPS ingress
        // listener is a recognized HTTP-family protocol (mapped to a routable
        // `AppProtocol` by `sidecar_ingress_app_protocol`), which resolution
        // MATERIALIZES. The status classifier must agree (it routes the protocol
        // through the same shared predicate), so the live listener is reported as
        // modeled — NOT falsely reported as a deferred non-HTTP-family listener.
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "ingress-sidecar",
            json!({
                "ingress": [ { "port": { "number": 8443, "protocol": "HTTPS", "name": "https" }, "defaultEndpoint": "127.0.0.1:8080" } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options_ingress_enforced());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["ingress_modeled"].as_u64(),
            Some(1),
            "an HTTPS listener (recognized HTTP-family) is modeled"
        );
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !deferred.iter().any(|f| f.contains("non-HTTP-family")),
            "an HTTPS listener must NOT be reported as a deferred non-HTTP listener, got {deferred:?}"
        );
    }

    #[test]
    fn sidecar_mistyped_ingress_protocol_is_deferred_not_modeled() {
        // Codex round-2 P2: a mistyped protocol (`HTPS`) must NOT be reported as
        // modeled — the status writer must keep it in deferred_fields (matching
        // resolution, which now defers it as a non-HTTP listener) rather than
        // counting a non-HTTP listener as a live HTTP route.
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "typo-sidecar",
            json!({
                "ingress": [ { "port": { "number": 8443, "protocol": "HTPS" }, "defaultEndpoint": "127.0.0.1:8080" } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options_ingress_enforced());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["ingress_modeled"].as_u64(),
            Some(0),
            "a mistyped protocol must not be counted as a modeled listener (even when enforced)"
        );
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred
                .iter()
                .any(|f| f.contains("unrecognized") || f.contains("unsupported")),
            "a mistyped protocol must be reported as deferred, got {deferred:?}"
        );
    }

    #[test]
    fn sidecar_tcp_ingress_is_modeled_not_deferred() {
        // Issue #3260: a recognized TCP Sidecar ingress listener with a
        // loopback defaultEndpoint is modeled (raw-TCP inbound relay).
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "tcp-ingress-sidecar",
            json!({
                "ingress": [ { "port": { "number": 6379, "protocol": "TCP", "name": "redis" }, "defaultEndpoint": "127.0.0.1:6379" } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options_ingress_enforced());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["ingress_modeled"].as_u64(),
            Some(1),
            "a TCP listener with a loopback defaultEndpoint is modeled"
        );
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred.is_empty(),
            "a fully supported TCP ingress listener is not deferred, got {deferred:?}"
        );
    }

    #[test]
    fn sidecar_duplicate_ingress_port_counts_one_modeled() {
        // Codex round-3 P3: two supported `ingress[]` entries on the SAME listener
        // port. The slice resolver keeps only the first (reserves the port, warns
        // + drops the second), so the status writer must report ONE modeled
        // listener (not two) and surface the duplicate as a deferred field —
        // otherwise `kubectl` reports more modeled listeners than Ferrum
        // materializes, misleading rollout verification.
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "dup-port-sidecar",
            json!({
                "ingress": [
                    { "port": { "number": 8443, "protocol": "HTTP" }, "defaultEndpoint": "127.0.0.1:8080" },
                    { "port": { "number": 8443, "protocol": "HTTP2" }, "defaultEndpoint": "127.0.0.1:9090" }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options_ingress_enforced());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["ingress_modeled"].as_u64(),
            Some(1),
            "two entries on the same listener port model only one listener"
        );
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred
                .iter()
                .any(|f| f.contains("duplicate listener port")),
            "the duplicate listener port must be reported as deferred, got {deferred:?}"
        );
    }

    #[test]
    fn sidecar_deferred_entry_does_not_reserve_port_for_later_valid_entry() {
        // A DEFERRED entry (unrecognized protocol) on a port must NOT reserve
        // that port: a later VALID entry on the same port number is still
        // modeled — mirroring the slice resolver, which reserves a port only on
        // a SUCCESSFUL resolve.
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "deferred-then-valid-sidecar",
            json!({
                "ingress": [
                    { "port": { "number": 8443, "protocol": "HTPS" }, "defaultEndpoint": "127.0.0.1:8080" },
                    { "port": { "number": 8443, "protocol": "HTTP" }, "defaultEndpoint": "127.0.0.1:9090" }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options_ingress_enforced());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["ingress_modeled"].as_u64(),
            Some(1),
            "the valid entry is modeled even though a deferred entry shares its port"
        );
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            deferred
                .iter()
                .any(|f| f.contains("unrecognized") || f.contains("unsupported")),
            "the mistyped entry is deferred, got {deferred:?}"
        );
        assert!(
            !deferred
                .iter()
                .any(|f| f.contains("duplicate listener port")),
            "a deferred entry must not make a later valid entry a duplicate, got {deferred:?}"
        );
    }

    /// Codex round-4 P2: in the DEFAULT posture (`FERRUM_MESH_SIDECAR_ENFORCED`
    /// off / dry-run) the slice builder materializes NO ingress listeners, so the
    /// status writer must report `ingress_modeled == 0` even for a shape-modelable
    /// loopback HTTP listener — never a false positive while the data plane is
    /// still serving the default inbound behavior. The message makes the gated-off
    /// state explicit (and surfaces the modelable-when-enabled count).
    #[test]
    fn sidecar_ingress_not_modeled_when_enforcement_gate_off() {
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "ingress-sidecar-dry-run",
            json!({
                "ingress": [ { "port": { "number": 9080, "protocol": "HTTP", "name": "http" }, "defaultEndpoint": "127.0.0.1:8080" } ],
                "egress": [ { "hosts": ["./*"] } ]
            }),
        );
        // Default options() leaves mesh_sidecar_ingress_enforced = false.
        let updates = plan_istio_status_updates(&[obj], options());
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            detail["translation"]["ingress_modeled"].as_u64(),
            Some(0),
            "with the enforcement gate off the data plane materializes no ingress, so \
             ingress_modeled must be 0 even for a shape-modelable listener"
        );
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        // Still accepted (the resource is valid); only materialization is gated.
        assert_eq!(c["status"].as_str(), Some("True"));
        let message = c["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("not materialized") && message.contains("1 modelable when enabled"),
            "the message must surface that ingress is gated off and the modelable count, got: {message}"
        );

        // Flipping the gate on materializes the same listener and reports it.
        let obj_enforced = object(
            "networking.istio.io/v1",
            "Sidecar",
            "ingress-sidecar-dry-run",
            json!({
                "ingress": [ { "port": { "number": 9080, "protocol": "HTTP", "name": "http" }, "defaultEndpoint": "127.0.0.1:8080" } ],
                "egress": [ { "hosts": ["./*"] } ]
            }),
        );
        let enforced = plan_istio_status_updates(&[obj_enforced], options_ingress_enforced());
        let enforced_detail = enforced[0].ferrum_detail.as_ref().unwrap();
        assert_eq!(
            enforced_detail["translation"]["ingress_modeled"].as_u64(),
            Some(1),
            "the same listener is reported modeled once the enforcement gate is on"
        );
    }

    #[test]
    fn sidecar_invalid_egress_is_rejected() {
        // egress[].hosts must be a non-empty array; an empty array is rejected.
        let obj = object(
            "networking.istio.io/v1",
            "Sidecar",
            "bad-sidecar",
            json!({ "egress": [ { "hosts": [] } ] }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
    }

    // ── Telemetry ──────────────────────────────────────────────────────────

    #[test]
    fn telemetry_valid_reports_accepted_with_sections() {
        let obj = object(
            "telemetry.istio.io/v1",
            "Telemetry",
            "mesh-default",
            json!({
                "metrics": [ { "providers": [ { "name": "prometheus" } ] } ],
                "accessLogging": [ { "disabled": false } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let sections: Vec<&str> = detail["translation"]["sections"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(sections.contains(&"metrics"));
        assert!(sections.contains(&"accessLogging"));
    }

    #[test]
    fn telemetry_reports_entries_past_the_first_as_deferred() {
        let obj = object(
            "telemetry.istio.io/v1",
            "Telemetry",
            "multi-provider",
            json!({
                "metrics": [
                    { "providers": [ { "name": "prometheus" } ] },
                    { "providers": [ { "name": "stackdriver" } ], "overrides": [ { "disabled": true } ] }
                ],
                "accessLogging": [ { "disabled": false } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(deferred.len(), 1, "{deferred:?}");
        assert!(deferred[0].starts_with("metrics[1..]"));
        assert!(
            c["message"]
                .as_str()
                .is_some_and(|message| message.contains("deferred fields: metrics[1..]"))
        );
    }

    #[test]
    fn virtual_service_reports_unenforced_retry_settings_as_deferred() {
        let obj = object(
            "networking.istio.io/v1",
            "VirtualService",
            "retry-vs",
            json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "http": [
                    {
                        "route": [ { "destination": { "host": "reviews.default.svc.cluster.local" } } ],
                        "retries": { "attempts": 2, "retryOn": "5xx,retriable-4xx", "perTryTimeout": "1s" }
                    },
                    {
                        "route": [ { "destination": { "host": "reviews.default.svc.cluster.local" } } ],
                        "retries": {
                            "attempts": 2,
                            "perTryTimeout": "1s",
                            "backoff": "250ms",
                            "retryIgnorePreviousHosts": true
                        }
                    }
                ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("True"));
        let detail = updates[0].ferrum_detail.as_ref().unwrap();
        let deferred: Vec<&str> = detail["translation"]["deferred_fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            deferred
                .iter()
                .filter(|field| field.starts_with("http[].retries.perTryTimeout"))
                .count(),
            1,
            "{deferred:?}"
        );
        assert!(
            deferred
                .iter()
                .any(|field| field.starts_with("http[].retries.retryOn")),
            "{deferred:?}"
        );
        for expected in [
            "http[].retries.backoff",
            "http[].retries.retryIgnorePreviousHosts",
        ] {
            assert!(
                deferred.iter().any(|field| field.starts_with(expected)),
                "{expected} missing from {deferred:?}"
            );
        }
    }

    #[test]
    fn telemetry_invalid_environment_custom_tag_is_rejected() {
        let obj = object(
            "telemetry.istio.io/v1",
            "Telemetry",
            "bad-env-tag",
            json!({
                "tracing": [{
                    "customTags": {
                        "cluster": {
                            "environment": {
                                "name": "BAD-NAME"
                            }
                        }
                    }
                }]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
        let message = c["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("invalid environment variable name"),
            "expected visible env-tag rejection, got {message}"
        );
    }

    #[test]
    fn telemetry_invalid_tracing_mode_is_rejected() {
        // tracing.match.mode of an unknown value is rejected by the translator.
        let obj = object(
            "telemetry.istio.io/v1",
            "Telemetry",
            "bad-telemetry",
            json!({
                "tracing": [ { "match": { "mode": "NONSENSE" } } ]
            }),
        );
        let updates = plan_istio_status_updates(&[obj], options());
        let c = find_condition(
            updates[0].status["conditions"].as_array().unwrap(),
            "FerrumAccepted",
        );
        assert_eq!(c["status"].as_str(), Some("False"));
        assert_eq!(c["reason"].as_str(), Some("Invalid"));
    }

    // ── api_resource mapping for newly-covered kinds ─────────────────────────

    #[test]
    fn api_resource_maps_all_translated_istio_kinds() {
        let cases = [
            (
                "security.istio.io/v1",
                "RequestAuthentication",
                "security.istio.io",
                "requestauthentications",
            ),
            (
                "networking.istio.io/v1",
                "VirtualService",
                "networking.istio.io",
                "virtualservices",
            ),
            (
                "networking.istio.io/v1",
                "ServiceEntry",
                "networking.istio.io",
                "serviceentries",
            ),
            (
                "networking.istio.io/v1",
                "WorkloadEntry",
                "networking.istio.io",
                "workloadentries",
            ),
            (
                "networking.istio.io/v1",
                "Sidecar",
                "networking.istio.io",
                "sidecars",
            ),
            (
                "telemetry.istio.io/v1",
                "Telemetry",
                "telemetry.istio.io",
                "telemetries",
            ),
        ];
        for (api_version, kind, group, plural) in cases {
            let update = IstioStatusUpdate {
                api_version: api_version.to_string(),
                kind: kind.to_string(),
                namespace: "default".to_string(),
                name: "x".to_string(),
                uid: String::new(),
                status: Value::Null,
                ferrum_detail: None,
            };
            let ar = istio_api_resource(&update)
                .unwrap_or_else(|| panic!("expected ApiResource for {kind}"));
            assert_eq!(ar.group, group, "group mismatch for {kind}");
            assert_eq!(ar.plural, plural, "plural mismatch for {kind}");
            assert_eq!(ar.kind, kind);
        }
    }
}
