use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{Stream, TryStreamExt};
use kube::api::{ApiResource, DynamicObject, ListParams};
use kube::discovery;
// `WatchStreamExt` supplies `default_backoff`. `watcher()` yields its errors to
// the consumer without pausing, so a watch that can never succeed — an RBAC gap
// on an installed CRD, a served kind the API server rejects — would otherwise be
// retried as fast as the task is polled, starving every other watcher's relist
// generation on the same runtime.
use kube::runtime::{WatchStreamExt, reflector, watcher};
use kube::{Api, Client};
use tracing::{debug, error, info, warn};

use super::metrics::ControllerMetrics;
use super::resource_store::{CrdResourceStore, ResourceChangeNotifier, ResourceStoreSet};
use super::revision::{K8sConfigRevisionTracker, K8sWatchScopeKey, parse_resource_version};
use super::{ControllerTaskRegistry, REPROBE_WATCHER_LABEL};

use crate::udp_amplification::{
    UDP_AMPLIFICATION_POLICY_GROUP, UDP_AMPLIFICATION_POLICY_KIND, UDP_AMPLIFICATION_POLICY_PLURAL,
    UDP_AMPLIFICATION_POLICY_VERSION,
};

pub struct CrdSpec {
    pub group: &'static str,
    pub version: &'static str,
    pub kind: &'static str,
    pub plural: &'static str,
    pub namespaced: bool,
}

pub struct CoreResourceSpec {
    pub group: &'static str,
    pub version: &'static str,
    pub kind: &'static str,
    pub plural: &'static str,
    pub namespaced: bool,
    /// Optional Kubernetes field selector applied to the watcher. Used to
    /// scope a namespaced watcher to a single named object (e.g.,
    /// `metadata.name=istio`) so unrelated objects in that namespace don't
    /// trigger no-op reconciliations. `None` watches every object in scope.
    pub field_selector: Option<&'static str>,
}

#[derive(Clone, Copy)]
pub struct WatcherSelection {
    pub watch_istio: bool,
    pub watch_gateway_api: bool,
    pub watch_core: bool,
    pub watch_gateway_api_data_plane_service: bool,
    pub watch_node_locality: bool,
    pub watch_mesh_config: bool,
}

impl WatcherSelection {
    /// Every CRD this selection watches where the cluster serves it.
    pub fn crd_specs(self) -> Vec<&'static CrdSpec> {
        let mut specs: Vec<&'static CrdSpec> = Vec::new();
        if self.watch_istio {
            specs.extend(ISTIO_CRDS);
            specs.push(&ISTIO_GATEWAY_CRD);
        }
        if self.watch_gateway_api {
            specs.extend(GATEWAY_API_CRDS);
        }
        specs
    }
}

pub const ISTIO_CRDS: &[CrdSpec] = &[
    CrdSpec {
        group: "security.istio.io",
        version: "v1",
        kind: "AuthorizationPolicy",
        plural: "authorizationpolicies",
        namespaced: true,
    },
    CrdSpec {
        group: "security.istio.io",
        version: "v1",
        kind: "PeerAuthentication",
        plural: "peerauthentications",
        namespaced: true,
    },
    CrdSpec {
        group: "security.istio.io",
        version: "v1",
        kind: "RequestAuthentication",
        plural: "requestauthentications",
        namespaced: true,
    },
    CrdSpec {
        group: "networking.istio.io",
        version: "v1",
        kind: "VirtualService",
        plural: "virtualservices",
        namespaced: true,
    },
    CrdSpec {
        group: "networking.istio.io",
        version: "v1",
        kind: "DestinationRule",
        plural: "destinationrules",
        namespaced: true,
    },
    CrdSpec {
        group: "networking.istio.io",
        version: "v1",
        kind: "ServiceEntry",
        plural: "serviceentries",
        namespaced: true,
    },
    CrdSpec {
        group: "networking.istio.io",
        version: "v1",
        kind: "WorkloadEntry",
        plural: "workloadentries",
        namespaced: true,
    },
    CrdSpec {
        group: "networking.istio.io",
        version: "v1",
        kind: "Sidecar",
        plural: "sidecars",
        namespaced: true,
    },
    CrdSpec {
        group: "telemetry.istio.io",
        version: "v1",
        kind: "Telemetry",
        plural: "telemetries",
        namespaced: true,
    },
    // Served as networking.istio.io/v1beta1 only (Istio has no v1 ProxyConfig).
    // Discovered at runtime via find_crd_resource; absent clusters skip
    // registration and the reprobe task restarts the watcher once installed —
    // same last-known-good / relist path as every other ISTIO_CRDS entry.
    CrdSpec {
        group: "networking.istio.io",
        version: "v1beta1",
        kind: "ProxyConfig",
        plural: "proxyconfigs",
        namespaced: true,
    },
];

/// The Istio `Gateway`, watched with [`ISTIO_CRDS`] but not one of them: it is
/// neither translated nor given a status. It decides which VirtualService
/// `tcp[]` / `tls[]` routes the data planes of a named gateway serve
/// (`config_sources::k8s::istio_gateway`).
pub const ISTIO_GATEWAY_CRD: CrdSpec = CrdSpec {
    group: "networking.istio.io",
    version: "v1",
    kind: "Gateway",
    plural: "gateways",
    namespaced: true,
};

pub const GATEWAY_API_CRDS: &[CrdSpec] = &[
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1",
        kind: "GatewayClass",
        plural: "gatewayclasses",
        namespaced: false,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1beta1",
        kind: "GatewayClass",
        plural: "gatewayclasses",
        namespaced: false,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1",
        kind: "Gateway",
        plural: "gateways",
        namespaced: true,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1beta1",
        kind: "Gateway",
        plural: "gateways",
        namespaced: true,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1",
        kind: "HTTPRoute",
        plural: "httproutes",
        namespaced: true,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1beta1",
        kind: "HTTPRoute",
        plural: "httproutes",
        namespaced: true,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1",
        kind: "GRPCRoute",
        plural: "grpcroutes",
        namespaced: true,
    },
    // TLSRoute graduated to v1 on Gateway API v1.5.1 standard-install
    // (v1alpha2/v1alpha3 remain on that CRD with served:false). Experimental
    // still serves v1alpha2. Discovery skips an unserved version; snapshot_all
    // de-duplicates dual served versions the same way as HTTPRoute v1/v1beta1.
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1",
        kind: "TLSRoute",
        plural: "tlsroutes",
        namespaced: true,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1alpha2",
        kind: "TLSRoute",
        plural: "tlsroutes",
        namespaced: true,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1alpha2",
        kind: "TCPRoute",
        plural: "tcproutes",
        namespaced: true,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1alpha2",
        kind: "UDPRoute",
        plural: "udproutes",
        namespaced: true,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1",
        kind: "ReferenceGrant",
        plural: "referencegrants",
        namespaced: true,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1beta1",
        kind: "ReferenceGrant",
        plural: "referencegrants",
        namespaced: true,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1",
        kind: "BackendTLSPolicy",
        plural: "backendtlspolicies",
        namespaced: true,
    },
    // ListenerSet (Gateway API v1.5+): optional additional listeners attached to
    // a managed Gateway that opts in via spec.allowedListeners. Discovery skips
    // cleanly when the CRD is absent.
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1",
        kind: "ListenerSet",
        plural: "listenersets",
        namespaced: true,
    },
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1alpha3",
        kind: "BackendTLSPolicy",
        plural: "backendtlspolicies",
        namespaced: true,
    },
    // Ferrum-owned UDP response-amplification Direct Policy Attachment.
    // Discovery skips cleanly when the CRD is absent; translation still
    // projects the finite controller default onto every UDPRoute.
    CrdSpec {
        group: UDP_AMPLIFICATION_POLICY_GROUP,
        version: UDP_AMPLIFICATION_POLICY_VERSION,
        kind: UDP_AMPLIFICATION_POLICY_KIND,
        plural: UDP_AMPLIFICATION_POLICY_PLURAL,
        namespaced: true,
    },
    // BackendLBPolicy was removed from the Gateway API experimental channel in
    // v1.3+ (replaced by XBackendTrafficPolicy). Keep watching the historical
    // v1alpha2 shape so clusters that still install the older CRD get sticky
    // session translation; discovery skips cleanly when the CRD is absent.
    CrdSpec {
        group: "gateway.networking.k8s.io",
        version: "v1alpha2",
        kind: "BackendLBPolicy",
        plural: "backendlbpolicies",
        namespaced: true,
    },
    // Successor to BackendLBPolicy on the pinned v1.5.1 experimental channel
    // (gateway.networking.x-k8s.io). Representable cookie session persistence
    // is translated; unsupported retry budgets reject the whole policy.
    CrdSpec {
        group: "gateway.networking.x-k8s.io",
        version: "v1alpha1",
        kind: "XBackendTrafficPolicy",
        plural: "xbackendtrafficpolicies",
        namespaced: true,
    },
    // GEP-1748 Extended: MCS ServiceImport as a Gateway API backendRef target.
    // Discovery skips cleanly when the MCS CRD is not installed.
    CrdSpec {
        group: "multicluster.x-k8s.io",
        version: "v1alpha1",
        kind: "ServiceImport",
        plural: "serviceimports",
        namespaced: true,
    },
];

pub const K8S_CORE_RESOURCES: &[CoreResourceSpec] = &[
    CoreResourceSpec {
        group: "",
        version: "v1",
        kind: "Pod",
        plural: "pods",
        namespaced: true,
        field_selector: None,
    },
    CoreResourceSpec {
        group: "",
        version: "v1",
        kind: "Service",
        plural: "services",
        namespaced: true,
        field_selector: None,
    },
    CoreResourceSpec {
        group: "discovery.k8s.io",
        version: "v1",
        kind: "EndpointSlice",
        plural: "endpointslices",
        namespaced: true,
        field_selector: None,
    },
];

pub const K8S_NAMESPACE_RESOURCES: &[CoreResourceSpec] = &[CoreResourceSpec {
    group: "",
    version: "v1",
    kind: "Namespace",
    plural: "namespaces",
    namespaced: false,
    field_selector: None,
}];

// Istio VirtualService destinations may select a Service port by name. Keep
// this input available even when native Pod discovery is explicitly disabled;
// otherwise the translator cannot resolve an otherwise valid destination.
pub const ISTIO_CORE_RESOURCES: &[CoreResourceSpec] = &[CoreResourceSpec {
    group: "",
    version: "v1",
    kind: "Service",
    plural: "services",
    namespaced: true,
    field_selector: None,
}];

pub const GATEWAY_API_CORE_RESOURCES: &[CoreResourceSpec] = &[
    CoreResourceSpec {
        group: "",
        version: "v1",
        kind: "Secret",
        plural: "secrets",
        namespaced: true,
        field_selector: None,
    },
    CoreResourceSpec {
        group: "",
        version: "v1",
        kind: "ConfigMap",
        plural: "configmaps",
        namespaced: true,
        field_selector: None,
    },
    CoreResourceSpec {
        group: "",
        version: "v1",
        kind: "Service",
        plural: "services",
        namespaced: true,
        field_selector: None,
    },
    CoreResourceSpec {
        group: "discovery.k8s.io",
        version: "v1",
        kind: "EndpointSlice",
        plural: "endpointslices",
        namespaced: true,
        field_selector: None,
    },
];

pub const GATEWAY_API_DATA_PLANE_STATUS_RESOURCES: &[CoreResourceSpec] = &[CoreResourceSpec {
    group: "discovery.k8s.io",
    version: "v1",
    kind: "EndpointSlice",
    plural: "endpointslices",
    namespaced: true,
    field_selector: None,
}];

pub const K8S_NODE_LOCALITY_RESOURCES: &[CoreResourceSpec] = &[CoreResourceSpec {
    group: "",
    version: "v1",
    kind: "Node",
    plural: "nodes",
    namespaced: false,
    field_selector: None,
}];

// The only ConfigMap Ferrum consumes from the istio root namespace is the
// `istio` MeshConfig. Scoping the watch with a name field selector means
// unrelated ConfigMap churn (CA root cert, sidecar injector, dashboards, ...)
// does not trigger no-op reconciliations.
pub const ISTIO_MESH_CONFIG_RESOURCES: &[CoreResourceSpec] = &[CoreResourceSpec {
    group: "",
    version: "v1",
    kind: "ConfigMap",
    plural: "configmaps",
    namespaced: true,
    field_selector: Some("metadata.name=istio"),
}];

// Node labels can enrich workloads with topology.kubernetes.io/{region,zone},
// but locality is optional. Keep Node out of the unconditional pod-discovery
// watcher set so namespaced discovery does not require cluster-scoped RBAC.
fn selected_core_resources(watch_node_locality: bool) -> Vec<&'static CoreResourceSpec> {
    let mut resources: Vec<&'static CoreResourceSpec> = K8S_CORE_RESOURCES.iter().collect();
    if watch_node_locality {
        resources.extend(K8S_NODE_LOCALITY_RESOURCES);
    }
    resources
}

fn watch_scopes(namespaces: &[String]) -> Vec<Option<String>> {
    if namespaces.is_empty() {
        return vec![None];
    }
    namespaces.iter().cloned().map(Some).collect()
}

fn watch_scope_label(scope: Option<&str>) -> String {
    match scope {
        Some(namespace) => format!("namespace:{namespace}"),
        None => "all".to_string(),
    }
}

pub(crate) fn namespaces_with_istio_root(
    namespaces: &[String],
    istio_root_namespace: &str,
) -> Vec<String> {
    if namespaces.is_empty() {
        return Vec::new();
    }

    let mut merged = namespaces.to_vec();
    if !istio_root_namespace.is_empty()
        && !merged
            .iter()
            .any(|namespace| namespace == istio_root_namespace)
    {
        merged.push(istio_root_namespace.to_string());
    }
    merged
}

fn crd_watch_namespaces(
    crd: &CrdSpec,
    namespaces: &[String],
    istio_root_namespace: &str,
) -> Vec<String> {
    if crd.group.ends_with(".istio.io") {
        namespaces_with_istio_root(namespaces, istio_root_namespace)
    } else {
        namespaces.to_vec()
    }
}

fn pod_discovery_core_watch_namespaces(
    resource: &CoreResourceSpec,
    namespaces: &[String],
    node_waypoint_namespace: &str,
) -> Vec<String> {
    if resource.kind != "Pod" || namespaces.is_empty() || node_waypoint_namespace.is_empty() {
        return namespaces.to_vec();
    }
    let mut merged = namespaces.to_vec();
    if !merged
        .iter()
        .any(|namespace| namespace == node_waypoint_namespace)
    {
        merged.push(node_waypoint_namespace.to_string());
    }
    merged
}

fn gateway_api_data_plane_status_watch_namespaces(
    namespaces: &[String],
    data_plane_service_namespace: Option<&str>,
) -> Vec<String> {
    if namespaces.is_empty() {
        return Vec::new();
    }
    let mut status_namespaces = namespaces.to_vec();
    if let Some(namespace) = data_plane_service_namespace
        && !namespace.is_empty()
        && !status_namespaces
            .iter()
            .any(|existing| existing == namespace)
    {
        status_namespaces.push(namespace.to_string());
    }
    status_namespaces
}

fn build_apis_for_resource(
    client: &Client,
    ar: &ApiResource,
    namespaces: &[String],
    namespaced: bool,
) -> Vec<(Api<DynamicObject>, ApiResource, String)> {
    let scopes = if namespaced {
        watch_scopes(namespaces)
    } else {
        vec![None]
    };
    scopes
        .into_iter()
        .map(|scope| {
            let api = match scope.as_deref() {
                Some(namespace) => Api::namespaced_with(client.clone(), namespace, ar),
                None => Api::all_with(client.clone(), ar),
            };
            let scope_label = watch_scope_label(scope.as_deref());
            (api, ar.clone(), scope_label)
        })
        .collect()
}

fn find_crd_resource(api_group: &discovery::ApiGroup, crd: &CrdSpec) -> Option<ApiResource> {
    api_group
        .versioned_resources(crd.version)
        .into_iter()
        .map(|(ar, _caps)| ar)
        .find(|ar| ar.kind == crd.kind && ar.plural == crd.plural)
}

/// Identity of one watched `(apiVersion, kind, scope)` triple, plus the static
/// label used when logging about it. Every field is compile-time-derived or a
/// namespace from configuration — never cluster object contents.
#[derive(Clone)]
pub(crate) struct WatchTarget {
    pub api_version: String,
    pub kind: String,
    pub scope: String,
    pub resource: ApiResource,
    /// `"CRD watcher"` or `"K8s core watcher"`, so one shared task body keeps
    /// the two families' log wording.
    pub watcher_label: &'static str,
}

/// Documented opt-out for `FERRUM_K8S_WATCH_IDLE_RELIST_SECS`: no idle relist.
pub const K8S_WATCH_IDLE_RELIST_SECS_MIN: u64 = 0;

/// Upper bound for `FERRUM_K8S_WATCH_IDLE_RELIST_SECS` (24 hours).
///
/// The parser clamps to this, which is what keeps every duration derived from
/// the window inside its own range: [`RelistPolicy::readiness_timeout`]
/// multiplies it by two, the watcher adds it to a [`tokio::time::Instant`], and
/// the jitter converts a quarter of it to milliseconds. An unbounded `u64` from
/// the environment would expose all three to an overflow panic at startup.
pub const K8S_WATCH_IDLE_RELIST_SECS_MAX: u64 = 86_400;

/// Default idle-relist window.
///
/// Bookmarks are consumed inside kube-rs, so a healthy but quiet scope is
/// indistinguishable from a stalled one and *will* relist on every window. A
/// controller watching three namespaces runs on the order of 39 scope watchers
/// (about 69 with Istio and core resources enabled), and the count grows with
/// the namespace count — so the window is a per-scope full-list rate against
/// the API server, not just a recovery bound. Five minutes keeps that load
/// modest while still bounding staleness well below an operator's patience.
pub const K8S_WATCH_IDLE_RELIST_SECS_DEFAULT: u64 = 300;

/// When a watcher rebuilds its reflector from an authoritative list.
///
/// A kube-rs `watcher` surfaces an error only when the watch *fails*. A watch
/// that stops delivering without failing — a silently stalled or black-holed
/// connection, where no FIN, RST, or HTTP/2 GOAWAY ever arrives — leaves the
/// task alive, the reflector store serving whatever it held when delivery
/// stopped, and objects created in Kubernetes from then on absent from every
/// reconcile snapshot. `FERRUM_K8S_FULL_SYNC_INTERVAL_SECS` does not help — it
/// re-reconciles from the same stale store — so this is the only bound on that
/// blindness. The recovery is deliberately cause-agnostic: it is driven by the
/// observable symptom (no event for a whole window), not by any particular
/// diagnosis of where the stream was lost.
#[derive(Clone, Copy)]
pub(crate) struct RelistPolicy {
    /// Rebuild the reflector when the scope has produced no event for this
    /// long. `None` disables idle relisting
    /// (`FERRUM_K8S_WATCH_IDLE_RELIST_SECS=0`).
    ///
    /// Watch bookmarks are consumed inside kube-rs and never reach us, so
    /// "no event" cannot distinguish a quiet scope from a dead one. The window
    /// is therefore a bound on *staleness*, and a busy scope never pays it.
    pub idle_window: Option<Duration>,
    /// How long a replacement generation may take to finish its initial list
    /// before it is abandoned and another one is started. Without this, a
    /// replacement that inherited the same stalled path would leave the scope
    /// pinned to its last-known-good state forever.
    pub readiness_timeout: Duration,
}

impl RelistPolicy {
    pub(crate) fn from_idle_secs(idle_relist_secs: u64) -> Self {
        // The parser clamps to `K8S_WATCH_IDLE_RELIST_SECS_MAX`; clamp again
        // here so a direct caller (tests, future call sites) can never build a
        // window whose doubling below would overflow.
        let idle_relist_secs = idle_relist_secs.min(K8S_WATCH_IDLE_RELIST_SECS_MAX);
        let idle_window = (idle_relist_secs > 0).then(|| Duration::from_secs(idle_relist_secs));
        // Two idle windows, floored, so a replacement gets a generous but
        // bounded chance to list before it is retried.
        let readiness_timeout = idle_window
            .map(|window| (window * 2).max(MIN_RELIST_READINESS_TIMEOUT))
            .unwrap_or(MIN_RELIST_READINESS_TIMEOUT);
        Self {
            idle_window,
            readiness_timeout,
        }
    }
}

/// Floor for [`RelistPolicy::readiness_timeout`]; also the value used when idle
/// relisting is disabled (where it is unreachable, since no replacement
/// generation is ever started).
const MIN_RELIST_READINESS_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a watch scope the API server refused with HTTP 403 is held before
/// its stream is polled again (issue #4491).
///
/// kube-rs's `DefaultBackoff` (0.8 s doubling to a 30 s cap, jittered) cannot
/// space a refused list: `StreamBackoff` resets on every `Ok` item, and each
/// list attempt yields `Ok(Init)` *before* the list request is issued
/// (kube-runtime 3.1.0 `step_trampolined`, `State::Empty`), so a list that
/// keeps failing is retried at the 0.8 s floor forever. An authorization
/// refusal is also different in kind: it is an operator's RBAC gap on a served
/// kind, it does not heal on its own, and every retry is a full list attempt
/// the API server audits and refuses. Two minutes keeps that at one attempt
/// per hold — a RoleBinding fix is picked up within the window. While a hold
/// is active the scope's idle-relist and replacement-readiness clocks are
/// paused: the hold *is* the retry, and the failure that armed it has already
/// been logged, so neither a relist nor a "did not finish its initial list"
/// warning is started against it.
pub const FORBIDDEN_WATCH_HOLD: Duration = Duration::from_secs(120);

/// First hold after an initial list fails for any reason other than an
/// authorization refusal (issue #4491): kube-rs's own floor.
pub const LIST_FAILURE_HOLD_FLOOR: Duration = Duration::from_millis(800);

/// Longest hold a failing initial list is retried under: kube-rs's own cap.
///
/// Together with [`LIST_FAILURE_HOLD_FLOOR`] this restores the exponential
/// spacing `DefaultBackoff` intends but cannot deliver for list-phase failures
/// (see [`FORBIDDEN_WATCH_HOLD`]): the hold doubles from the floor on every
/// consecutive failure and stops here, so an API server that is refusing or
/// timing out lists is asked again at most every 30 s per scope instead of
/// every 0.8 s, while a single blip still recovers on the very next attempt.
pub const LIST_FAILURE_HOLD_CAP: Duration = Duration::from_secs(30);

/// Coarse class of one watch stream error, chosen for retry and logging policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchErrorClass {
    /// The API server refused the list or watch with HTTP 403 (`Forbidden`):
    /// an RBAC gap on a served kind. Held for [`FORBIDDEN_WATCH_HOLD`].
    Forbidden,
    /// The initial list failed for any other reason (a 5xx, a timeout, a
    /// malformed list carrying no `resourceVersion`). kube-rs restarts these
    /// from its empty state, and the `Init` each fresh attempt yields resets
    /// its backoff, so the watcher holds them itself: doubling from
    /// [`LIST_FAILURE_HOLD_FLOOR`] to [`LIST_FAILURE_HOLD_CAP`].
    ListFailed,
    /// Every other failure — a failed watch start after a successful list, a
    /// transport error mid-stream, a `410 Gone` or other `Status` event. The
    /// stream stays in a listed or watching state for these, so kube-rs's own
    /// backoff grows between attempts and no hold is added.
    Other,
}

impl WatchErrorClass {
    /// Hold this watcher imposes before the stream is polled again, given how
    /// many consecutive failures (this one included) the scope has recorded.
    pub fn hold(self, attempts: u64) -> Option<Duration> {
        match self {
            Self::Forbidden => Some(FORBIDDEN_WATCH_HOLD),
            Self::ListFailed => Some(list_failure_hold(attempts)),
            Self::Other => None,
        }
    }

    /// Closed-set label for logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Forbidden => "forbidden",
            Self::ListFailed => "list_failed",
            Self::Other => "other",
        }
    }

    /// What the watcher does about this class, for the once-per-transition
    /// error line.
    pub fn retry_policy(self) -> &'static str {
        match self {
            Self::Forbidden => {
                "refused by the API server with HTTP 403 (RBAC gap on a served \
                 kind); holding this scope between attempts"
            }
            Self::ListFailed => {
                "the initial list failed; holding this scope for a doubling \
                 interval between attempts"
            }
            Self::Other => "the stream backs off before retrying",
        }
    }
}

/// Hold before the `attempts`-th consecutive failed initial list is retried:
/// [`LIST_FAILURE_HOLD_FLOOR`] doubled per prior failure, capped at
/// [`LIST_FAILURE_HOLD_CAP`].
pub fn list_failure_hold(attempts: u64) -> Duration {
    // 0.8 s << 6 already exceeds the cap, so the shift is bounded before the
    // multiplication can overflow.
    let doublings = attempts.saturating_sub(1).min(6) as u32;
    (LIST_FAILURE_HOLD_FLOOR * (1u32 << doublings)).min(LIST_FAILURE_HOLD_CAP)
}

/// Classify one `watcher` stream error.
///
/// Only the API server's own `Status` can say `Forbidden`; it arrives either
/// wrapped in a `kube::Error::Api` from the list/watch request or as an inline
/// watch `Status` event. A failed initial list that is not a refusal, and a
/// list answered without any `resourceVersion`, are [`WatchErrorClass::ListFailed`]:
/// kube-rs returns to its empty state after both, so the next attempt starts
/// over with an `Init` that resets its backoff. Everything else — including
/// errors whose source is not a `Status` at all — is [`WatchErrorClass::Other`].
pub fn classify_watch_error(error: &watcher::Error) -> WatchErrorClass {
    let forbidden = match error {
        watcher::Error::InitialListFailed(source)
        | watcher::Error::WatchStartFailed(source)
        | watcher::Error::WatchFailed(source) => {
            matches!(source, kube::Error::Api(status) if status_is_forbidden(status))
        }
        watcher::Error::WatchError(status) => status_is_forbidden(status),
        _ => false,
    };
    if forbidden {
        WatchErrorClass::Forbidden
    } else if matches!(
        error,
        watcher::Error::InitialListFailed(_) | watcher::Error::NoResourceVersion
    ) {
        WatchErrorClass::ListFailed
    } else {
        WatchErrorClass::Other
    }
}

/// `Forbidden` by the API server's stated reason, or by a bare HTTP 403 when
/// the `Status` carries no reason at all. kube-core's `is_forbidden` consults
/// only the textual reason (apimachinery's `ReasonForError` rule), so a proxy
/// or an older server that answers with just the code would otherwise be
/// retried at the stream's ordinary cadence.
fn status_is_forbidden(status: &kube::core::Status) -> bool {
    status.is_forbidden() || (status.reason.is_empty() && status.code == 403)
}

/// What one recorded watch failure means for logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchFailureTransition {
    /// First failure after a healthy stretch.
    Entered(WatchErrorClass),
    /// The failure class changed mid-streak (for example a transport error
    /// that turned into a 403 once the request reached the API server).
    Changed {
        from: WatchErrorClass,
        to: WatchErrorClass,
    },
    /// Same class again; `attempts` counts the whole streak.
    Repeated {
        class: WatchErrorClass,
        attempts: u64,
    },
}

/// Consecutive-failure state of one watch scope (issue #4491).
///
/// Kept across relist generations so a scope that cannot succeed announces
/// its fault once, at error level, and then only when the fault changes or
/// the watch recovers — not once per backoff step and not again on every
/// idle relist. Repeats stay visible at debug level with the attempt count.
///
/// Only a *delivered* item ends a streak: a listed or watched object, or the
/// `InitDone` that completes a list. kube-rs's `Init` is excluded — it is
/// yielded before the list request is issued and again after every failed
/// one, so counting it would report a recovery on each attempt against a
/// scope the API server keeps refusing.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct WatchFailureStreak {
    failures: u64,
    class: Option<WatchErrorClass>,
}

impl WatchFailureStreak {
    /// Record one failed attempt and say how it should be logged.
    pub fn record_failure(&mut self, class: WatchErrorClass) -> WatchFailureTransition {
        self.failures = self.failures.saturating_add(1);
        let transition = match self.class {
            None => WatchFailureTransition::Entered(class),
            Some(previous) if previous != class => WatchFailureTransition::Changed {
                from: previous,
                to: class,
            },
            Some(_) => WatchFailureTransition::Repeated {
                class,
                attempts: self.failures,
            },
        };
        self.class = Some(class);
        transition
    }

    /// A delivered item (anything but `Init`) ends the streak. Returns how
    /// many attempts had failed first, so recovery is logged exactly once, or
    /// `None` when the scope was already healthy.
    pub fn record_success(&mut self) -> Option<u64> {
        if self.failures == 0 {
            return None;
        }
        let failed = self.failures;
        *self = Self::default();
        Some(failed)
    }

    /// Consecutive failures recorded since the last delivered event.
    pub fn failures(&self) -> u64 {
        self.failures
    }
}

/// `(namespace, name)` of one watched object; cluster-scoped objects carry an
/// empty namespace.
pub type ObjectIdentity = (String, String);

/// How many object names one relist-divergence warning spells out before
/// summarizing the rest as a count.
pub const RELIST_DIVERGENCE_LOG_LIMIT: usize = 16;

/// Objects whose presence differs between a scope's last-known store and the
/// authoritative list that replaced it (issue #4491).
///
/// A healthy stream leaves both sets identical, because every creation and
/// withdrawal reached the store as an event before the relist. A difference
/// is therefore the proof a black-box "deleted route kept serving" failure
/// cannot produce on its own: the watch missed an event. The one benign
/// source of a small divergence is an object that changed inside the relist's
/// own list window, after the previous generation was frozen.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RelistDivergence {
    /// Held by the previous generation, absent from the authoritative list:
    /// withdrawn without a `Delete` event reaching this process. Sorted.
    pub vanished: Vec<String>,
    /// Present in the authoritative list, unknown to the previous generation:
    /// created without an `Apply` event reaching this process. Sorted.
    pub appeared: Vec<String>,
}

impl RelistDivergence {
    pub fn is_empty(&self) -> bool {
        self.vanished.is_empty() && self.appeared.is_empty()
    }
}

/// Compare a retiring store's object set with the relisted one.
pub fn relist_divergence(
    previous: &[ObjectIdentity],
    relisted: &[ObjectIdentity],
) -> RelistDivergence {
    let previous: BTreeSet<&ObjectIdentity> = previous.iter().collect();
    let relisted: BTreeSet<&ObjectIdentity> = relisted.iter().collect();
    RelistDivergence {
        vanished: previous
            .difference(&relisted)
            .map(|identity| render_object_identity(identity))
            .collect(),
        appeared: relisted
            .difference(&previous)
            .map(|identity| render_object_identity(identity))
            .collect(),
    }
}

fn render_object_identity((namespace, name): &ObjectIdentity) -> String {
    if namespace.is_empty() {
        name.clone()
    } else {
        format!("{namespace}/{name}")
    }
}

/// Join up to [`RELIST_DIVERGENCE_LOG_LIMIT`] identities for one log field and
/// say how many more were omitted, so a mass divergence cannot turn one log
/// line into a dump of the whole scope.
pub fn render_object_list(identities: &[String]) -> String {
    let shown = identities
        .iter()
        .take(RELIST_DIVERGENCE_LOG_LIMIT)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let omitted = identities.len().saturating_sub(RELIST_DIVERGENCE_LOG_LIMIT);
    if omitted == 0 {
        shown
    } else {
        format!("{shown} (+{omitted} more)")
    }
}

/// Wall-clock ceiling on one authoritative-boundary read (issue #3611).
///
/// The read gates the start of a watcher generation, so an API server that
/// never answers must not hold the scope's watcher hostage. A timed-out read
/// yields no boundary, which only *understates* that generation's convergence.
const BOUNDARY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Minimum spacing between demand-driven evidence refreshes of ONE scope
/// (issue #3611).
///
/// The reconciler publication boundary asks for a refresh whenever it had to
/// withhold changed mesh content under a sequence it could not advance
/// ([`super::revision::K8sConfigRevisionTracker::request_evidence_refresh`]).
/// Honouring every request immediately would let a churning cluster relist
/// every scope on every change, so each scope serves at most one refresh per
/// this interval, measured from the start of its current generation. Five
/// seconds keeps mesh propagation prompt (the alternative was waiting out a
/// whole `FERRUM_K8S_WATCH_IDLE_RELIST_SECS` window, which is 300 s by default)
/// while capping the extra API-server load at one relist sweep per interval,
/// and only while mesh content is actually being withheld.
const REVISION_EVIDENCE_REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(5);

/// Ceiling for one scope's backed-off evidence-refresh spacing (issue #7259):
/// the default `FERRUM_K8S_WATCH_IDLE_RELIST_SECS` window, which every scope
/// relists on anyway.
const REVISION_EVIDENCE_REFRESH_MAX_INTERVAL: Duration = Duration::from_secs(300);

/// Spacing of ONE scope's demand-driven evidence refreshes (issue #7259).
///
/// A refresh only helps while relisting can produce the missing proof. When a
/// scope can never gain evidence (an authorization refusal, a list that keeps
/// failing), the watermark stays unavailable, every reconcile retains and asks
/// again, and a fixed floor would relist every scope every
/// [`REVISION_EVIDENCE_REFRESH_MIN_INTERVAL`] for as long as the fault lasts.
/// So the spacing doubles each time a refresh fires without the published
/// sequence having advanced since the previous one, up to
/// [`REVISION_EVIDENCE_REFRESH_MAX_INTERVAL`], and drops back to the floor as
/// soon as the sequence advances. Retention and the request itself are
/// unchanged: this bounds the relist rate, it never relaxes the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EvidenceRefreshBackoff {
    interval: Duration,
    published_floor_at_last_refresh: Option<u64>,
}

impl Default for EvidenceRefreshBackoff {
    fn default() -> Self {
        Self {
            interval: REVISION_EVIDENCE_REFRESH_MIN_INTERVAL,
            published_floor_at_last_refresh: None,
        }
    }
}

impl EvidenceRefreshBackoff {
    /// Spacing to apply before the next demand-driven refresh, measured from
    /// the start of the current generation.
    fn interval(&self) -> Duration {
        self.interval
    }

    /// Record that a demand-driven refresh fired while the tracker's published
    /// sequence floor was `published_floor`.
    fn record_refresh(&mut self, published_floor: u64) {
        match self.published_floor_at_last_refresh {
            Some(previous) if published_floor <= previous => {
                self.interval = self
                    .interval
                    .saturating_mul(2)
                    .min(REVISION_EVIDENCE_REFRESH_MAX_INTERVAL);
            }
            _ => self.interval = REVISION_EVIDENCE_REFRESH_MIN_INTERVAL,
        }
        self.published_floor_at_last_refresh = Some(published_floor);
    }
}

/// Reads the authoritative `resourceVersion` boundary for one watch scope.
///
/// Invoked once per watcher generation, immediately BEFORE the generation's own
/// list is issued. See [`super::revision`] for why a *pre-list* read is a sound
/// lower bound and a post-list read is not.
pub(crate) type WatchBoundaryReader =
    Box<dyn FnMut() -> Pin<Box<dyn Future<Output = Option<u64>> + Send>> + Send>;

/// One-item consistent list whose `ListMeta.resourceVersion` is the boundary.
///
/// `limit: 1` keeps the read tiny; the selectors mirror the watcher's own
/// config so the request is identical in scope (and therefore in RBAC) to the
/// list it precedes. `resource_version` and `version_match` are deliberately
/// unset: that is the `MostRecent` semantic kube-rs's `watcher` defaults to, so
/// the value returned here is a quorum read at the current cluster revision and
/// is necessarily ≤ the revision of the generation's own list.
fn boundary_list_params(config: &watcher::Config) -> ListParams {
    ListParams {
        label_selector: config.label_selector.clone(),
        field_selector: config.field_selector.clone(),
        limit: Some(1),
        ..ListParams::default()
    }
}

/// Build the boundary reader for one scope's `Api`.
fn scope_boundary_reader(api: Api<DynamicObject>, config: &watcher::Config) -> WatchBoundaryReader {
    let params = boundary_list_params(config);
    Box::new(move || {
        let api = api.clone();
        let params = params.clone();
        Box::pin(async move {
            match tokio::time::timeout(BOUNDARY_READ_TIMEOUT, api.list(&params)).await {
                Ok(Ok(list)) => list
                    .metadata
                    .resource_version
                    .as_deref()
                    .and_then(parse_resource_version),
                Ok(Err(error)) => {
                    debug!(
                        error = %error,
                        "Authoritative resourceVersion boundary read failed; this watch \
                         generation will establish its convergence evidence from listed objects \
                         and watch events only"
                    );
                    None
                }
                Err(_) => {
                    debug!(
                        timeout_secs = BOUNDARY_READ_TIMEOUT.as_secs(),
                        "Authoritative resourceVersion boundary read timed out; this watch \
                         generation will establish its convergence evidence from listed objects \
                         and watch events only"
                    );
                    None
                }
            }
        })
    })
}

/// One random seed per controller process, folded into every scope's jitter.
///
/// Without it the offset would be a pure function of the watched triple, so
/// every control-plane replica would compute the *same* offset for the same
/// scope and issue its full list in the same instant — the thundering herd the
/// jitter exists to prevent, just moved from "all scopes on one replica" to
/// "one scope on all replicas". `RandomState` is the standard library's own
/// per-instance random seed, so this needs no new dependency and no RNG crate.
fn process_relist_jitter_seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};

    static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SEED.get_or_init(|| {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(0);
        hasher.finish()
    })
}

/// Bounded per-scope offset added to the idle deadline so that watchers which
/// went quiet together (typically all of them, right after startup) do not
/// relist in the same tick. Spreads over the first quarter of the window.
///
/// Stable *within* a process — a scope's deadline must not wander between
/// iterations — but seeded per process by [`process_relist_jitter_seed`], so
/// replicas of the same control plane stagger independently. Callers must
/// therefore never assume a particular offset; only that it is in
/// `0..window/4`.
pub(crate) fn idle_relist_jitter(
    api_version: &str,
    kind: &str,
    scope: &str,
    idle_window: Option<Duration>,
) -> Duration {
    let Some(window) = idle_window else {
        return Duration::ZERO;
    };
    // The window is clamped to `K8S_WATCH_IDLE_RELIST_SECS_MAX`, so a quarter
    // of it in milliseconds is far inside `u64`.
    let spread = (window.as_millis() / 4) as u64;
    if spread == 0 {
        return Duration::ZERO;
    }
    // FNV-1a over the watched triple, offset-basis-mixed with the process seed:
    // distinct scopes land on distinct offsets, distinct processes on distinct
    // sets of offsets.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325 ^ process_relist_jitter_seed();
    for part in [
        api_version.as_bytes(),
        "|".as_bytes(),
        kind.as_bytes(),
        "|".as_bytes(),
        scope.as_bytes(),
    ] {
        for byte in part {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x1000_0000_01b3);
        }
    }
    Duration::from_millis(hash % spread)
}

async fn sleep_until_or_pending(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Drive one watch scope for the lifetime of the controller task, rebuilding
/// its reflector whenever the scope goes idle for longer than the policy allows.
///
/// Generation 0 uses `initial_writer`, whose store the caller has already
/// registered in `store_set` (so duplicate-start detection and the reconciler's
/// initial readiness wait both see it synchronously). Later generations build
/// their own writer/store pair and are swapped in **make-before-break**: the
/// previous store stays registered, serving its last-known-good objects, until
/// the replacement reports `InitDone`. There is no window in which the scope
/// contributes nothing, so a relist can never be mistaken for a mass deletion.
///
/// Ownership is unchanged: this is one task per scope for the process lifetime.
/// Relisting spawns nothing, registers nothing new with the task registry, and
/// leaves the stream-end contract (deregister the scope, return, let the CRD
/// reprobe loop restart it) exactly as it was.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_watcher_generations<S, F>(
    target: WatchTarget,
    initial_writer: reflector::store::Writer<DynamicObject>,
    store_set: Arc<tokio::sync::Mutex<ResourceStoreSet>>,
    change_notifier: ResourceChangeNotifier,
    policy: RelistPolicy,
    metrics: Arc<ControllerMetrics>,
    revision: Arc<K8sConfigRevisionTracker>,
    mut read_boundary: WatchBoundaryReader,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    mut make_stream: F,
) where
    F: FnMut(reflector::store::Writer<DynamicObject>) -> S,
    S: Stream<Item = Result<watcher::Event<DynamicObject>, watcher::Error>>,
{
    let jitter = idle_relist_jitter(
        &target.api_version,
        &target.kind,
        &target.scope,
        policy.idle_window,
    );
    let scope_key: K8sWatchScopeKey =
        super::revision::watch_scope_key(&target.api_version, &target.kind, &target.scope);
    // Demand-driven evidence refresh (issue #3611). Mark the current value seen
    // so only requests raised from now on trigger a generation: the first one
    // this watcher will ever start already takes a fresh boundary read.
    let mut refresh_requests = revision.subscribe_evidence_refresh();
    refresh_requests.mark_unchanged();
    let mut initial_writer = Some(initial_writer);
    // Issue #4491: failure state outlives a generation, so an idle relist of a
    // scope that still cannot list does not re-announce the same fault.
    let mut failure_streak = WatchFailureStreak::default();
    // Whether the store registered for this scope has ever completed an
    // initial list. A relist diff against a store that never listed would
    // report every object as "appeared without an event".
    let mut live_store_listed = false;
    // Issue #7259: outlives a generation so a scope that keeps being asked
    // for evidence it cannot produce backs off instead of relisting on the
    // floor forever.
    let mut refresh_backoff = EvidenceRefreshBackoff::default();
    // Issue #7399: the live stream of a generation a demand-driven evidence
    // refresh retired. A refresh is not a symptom of a stalled watch (that is
    // the idle relist's job), so the live watch keeps feeding the registered
    // store while the replacement lists. Dropping it left the scope blind for
    // as long as the replacement took to list — bounded only by
    // `readiness_timeout`, two idle windows — so a `Delete` arriving in that
    // window was not observed until the replacement finished, and nothing
    // above debug said so. `Some` only while a replacement is pending.
    let mut retiring_live: Option<Pin<Box<S>>> = None;
    // Set when the retiring live stream delivered before the replacement
    // finished listing: the next generation resumes it instead of listing.
    let mut resume_live: Option<Pin<Box<S>>> = None;

    loop {
        // `pending` is `Some` only for a replacement generation, i.e. exactly
        // while an older store is still the one registered for this scope.
        let (mut stream, mut pending): (Pin<Box<S>>, Option<Arc<CrdResourceStore>>) =
            if let Some(live) = resume_live.take() {
                // The registered store's own watch, proven alive. Its writer
                // is the registered store's, so there is nothing to swap and
                // no boundary to read: its evidence keeps advancing from the
                // events it applies.
                (live, None)
            } else {
                let (writer, pending) = match initial_writer.take() {
                    Some(writer) => (writer, None),
                    None => {
                        let writer = reflector::store::Writer::new(target.resource.clone());
                        let store = Arc::new(CrdResourceStore::new_scoped(
                            target.api_version.clone(),
                            target.kind.clone(),
                            target.scope.clone(),
                            writer.as_reader(),
                        ));
                        (writer, Some(store))
                    }
                };

                // Capture the authoritative boundary BEFORE the generation's
                // own list is issued (issue #3611). kube-rs surfaces neither
                // the list revision nor watch bookmarks, and its list defaults
                // to `MostRecent` (a quorum read at the current cluster
                // revision), so a revision read here is necessarily at or below
                // the revision this generation's store will be coherent as of.
                // The boundary is only adopted at `InitDone`, when that store
                // actually holds the listed content.
                let boundary = tokio::select! {
                    biased;
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            debug!(
                                kind = %target.kind,
                                scope = %target.scope,
                                "Watcher shutting down"
                            );
                            return;
                        }
                        // Not a shutdown: skip this generation's boundary
                        // rather than re-racing it. No boundary only
                        // understates convergence.
                        None
                    }
                    boundary = read_boundary() => boundary,
                };
                revision.begin_generation(&scope_key, boundary);

                (Box::pin(make_stream(writer)), pending)
            };
        // Set when this (live) generation ends for a demand-driven evidence
        // refresh: its stream then becomes `retiring_live` instead of being
        // dropped.
        let mut keep_live_for_refresh = false;

        let generation_start = tokio::time::Instant::now();
        // When the current attempt began: the generation start, or the end of
        // the most recent hold (issue #4491). The replacement-readiness clock
        // runs from here, and the idle clock never reads earlier than it.
        let mut attempt_start = generation_start;
        let mut last_event = generation_start;
        let mut refresh_requested = false;
        // `Some` while a failed list or an authorization refusal holds this
        // stream unpolled (issue #4491). Per generation: a relist is a fresh
        // attempt.
        let mut stream_hold: Option<tokio::time::Instant> = None;

        loop {
            // A held stream is neither idle nor listing slowly: the hold IS
            // its retry schedule, and the failure that armed it has already
            // been logged. Neither clock runs until the hold clears, so a
            // refused replacement does not warn and count a relist on every
            // `readiness_timeout`, and a refused live scope does not relist
            // into the same refusal.
            let idle_deadline = match (pending.as_ref(), stream_hold) {
                (_, Some(_)) => None,
                (Some(_), None) => Some(attempt_start + policy.readiness_timeout),
                (None, None) => policy
                    .idle_window
                    .map(|window| last_event.max(attempt_start) + window + jitter),
            };
            // A refresh request is satisfied by any COMPLETED generation, so a
            // replacement already listing needs no second trigger — it will
            // adopt a boundary read taken after the request was raised.
            let refresh_deadline = (refresh_requested && pending.is_none())
                .then(|| generation_start + refresh_backoff.interval());
            // Preserve the reason as well as the earliest deadline. An armed
            // refresh can coexist with an earlier idle deadline; classifying
            // that wake-up from `refresh_requested` alone would both mislabel
            // the log and inflate the long-standing `watch_idle_relists`
            // metric with demand-driven refreshes.
            let (deadline, relist_for_evidence_refresh) = match (idle_deadline, refresh_deadline) {
                (Some(idle), Some(refresh)) if refresh <= idle => (Some(refresh), true),
                (Some(idle), Some(_)) | (Some(idle), None) => (Some(idle), false),
                (None, Some(refresh)) => (Some(refresh), true),
                (None, None) => (None, false),
            };

            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        debug!(
                            kind = %target.kind,
                            scope = %target.scope,
                            "Watcher shutting down"
                        );
                        return;
                    }
                }
                _ = sleep_until_or_pending(deadline) => {
                    if !relist_for_evidence_refresh {
                        metrics
                            .watch_idle_relists
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    if pending.is_some() {
                        warn!(
                            kind = %target.kind,
                            api_version = %target.api_version,
                            scope = %target.scope,
                            timeout_secs = policy.readiness_timeout.as_secs_f64(),
                            "Replacement {} did not finish its initial list in time; \
                             retrying (the previous store keeps serving meanwhile)",
                            target.watcher_label
                        );
                    } else if relist_for_evidence_refresh {
                        refresh_backoff.record_refresh(revision.published_floor());
                        metrics
                            .watch_evidence_refresh_relists
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        // Issue #7399: keep the live watch delivering while
                        // the replacement lists (see `retiring_live`).
                        keep_live_for_refresh = true;
                        debug!(
                            kind = %target.kind,
                            api_version = %target.api_version,
                            scope = %target.scope,
                            next_refresh_spacing_secs = refresh_backoff.interval().as_secs(),
                            "{} rebuilding its reflector from an authoritative list because \
                             mesh config publication is withholding content under a revision \
                             this scope cannot advance; its live watch keeps delivering until \
                             the replacement is listed",
                            target.watcher_label
                        );
                    } else {
                        debug!(
                            kind = %target.kind,
                            api_version = %target.api_version,
                            scope = %target.scope,
                            "{} idle past the relist window; rebuilding its reflector from \
                             an authoritative list",
                            target.watcher_label
                        );
                    }
                    break;
                }
                // The reconciler is withholding changed mesh content because
                // the authoritative sequence cannot advance (issue #3611).
                // Arm a bounded relist rather than acting immediately, so a
                // churning cluster cannot turn per-change requests into a
                // per-change list storm. Disabled once armed: further requests
                // coalesce into the generation this one already schedules.
                _ = refresh_requests.changed(), if !refresh_requested => {
                    refresh_requested = true;
                }
                // The hold expired; the next iteration polls the stream again
                // (kube-rs's own backoff may still be running inside it) and
                // the clocks resume from now.
                _ = sleep_until_or_pending(stream_hold), if stream_hold.is_some() => {
                    stream_hold = None;
                    attempt_start = tokio::time::Instant::now();
                }
                // Issue #7399: the registered store's own watch, still running
                // while a refresh replacement lists. Its writer is the
                // registered store's, so whatever it delivers is already
                // visible to the reconciler.
                item = async {
                    match retiring_live.as_mut() {
                        Some(live) => live.try_next().await,
                        None => std::future::pending().await,
                    }
                }, if pending.is_some() && retiring_live.is_some() => {
                    match item {
                        // Proves nothing, exactly as on the generation stream.
                        Ok(Some(watcher::Event::Init)) => {}
                        Ok(Some(event)) => {
                            // A delivered item ends a failure streak whichever
                            // stream polled it (issue #4491), so a later fault
                            // is announced as a new streak, not a repeat.
                            if let Some(failed_attempts) = failure_streak.record_success() {
                                info!(
                                    kind = %target.kind,
                                    api_version = %target.api_version,
                                    scope = %target.scope,
                                    failed_attempts,
                                    "{} recovered; the watch is delivering again",
                                    target.watcher_label
                                );
                            }
                            if matches!(event, watcher::Event::Delete(_)) {
                                metrics
                                    .watch_deletes
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            // The live watch is delivering, so it is not the
                            // stall a relist repairs. Abandon the replacement
                            // and resume the live watch. Forget the evidence
                            // the replacement buffered (its pre-list boundary
                            // and listed revisions describe a store that will
                            // never be registered) BEFORE recording this event,
                            // so a live `InitDone` cannot adopt them. Dropping
                            // buffered evidence only understates convergence.
                            revision.begin_generation(&scope_key, None);
                            record_watch_evidence(&revision, &scope_key, &event, false);
                            if matches!(event, watcher::Event::InitDone) {
                                revision.commit_list(&scope_key);
                                live_store_listed = true;
                            }
                            change_notifier.notify_change();
                            info!(
                                kind = %target.kind,
                                api_version = %target.api_version,
                                scope = %target.scope,
                                "{} kept delivering while a revision-evidence refresh relisted \
                                 it; abandoning the replacement and keeping the live watch",
                                target.watcher_label
                            );
                            resume_live = retiring_live.take();
                            break;
                        }
                        // The live watch ended or failed: from here on the
                        // replacement alone repairs the scope, exactly as it
                        // did before #7399.
                        Ok(None) => {
                            debug!(
                                kind = %target.kind,
                                api_version = %target.api_version,
                                scope = %target.scope,
                                "{} live watch ended while a refresh replacement was listing",
                                target.watcher_label
                            );
                            retiring_live = None;
                        }
                        Err(e) => {
                            metrics
                                .watch_errors
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            debug!(
                                kind = %target.kind,
                                api_version = %target.api_version,
                                scope = %target.scope,
                                error = %e,
                                "{} live watch failed while a refresh replacement was listing; \
                                 the replacement alone repairs the scope",
                                target.watcher_label
                            );
                            retiring_live = None;
                        }
                    }
                }
                item = stream.try_next(), if stream_hold.is_none() => {
                    match item {
                        Ok(Some(watcher::Event::Init)) => {
                            // kube-rs yields `Init` from its empty state BEFORE
                            // it issues the list request, and returns to that
                            // state after a failed list, a `410 Gone`, or a
                            // list without a `resourceVersion` (kube-runtime
                            // 3.1.0 `step_trampolined`). Every attempt against
                            // a scope the API server keeps refusing therefore
                            // begins with one, so it proves nothing: it is not
                            // a delivered item for the failure streak, not
                            // activity for the idle clock, and not a store
                            // change worth waking the reconciler for. The
                            // reflector has already reset its list buffer; a
                            // pending replacement stays pending.
                        }
                        Ok(Some(event)) => {
                            last_event = tokio::time::Instant::now();
                            if let Some(failed_attempts) = failure_streak.record_success() {
                                info!(
                                    kind = %target.kind,
                                    api_version = %target.api_version,
                                    scope = %target.scope,
                                    failed_attempts,
                                    "{} recovered; the watch is delivering again",
                                    target.watcher_label
                                );
                            }
                            // Issue #4491: a black-box "the withdrawn route is
                            // still served" failure cannot tell a stalled watch
                            // from a reconcile that ran and published. Count
                            // every observed withdrawal here, before any
                            // buffering decision, so the first half of that
                            // question has an answer on `/metrics`. A relist
                            // that drops an object delivers no `Delete`, so a
                            // flat counter alongside a rising
                            // `watch_idle_relists` is the stalled-stream shape.
                            if matches!(event, watcher::Event::Delete(_)) {
                                metrics
                                    .watch_deletes
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            // Convergence evidence for the revision watermark
                            // (issue #3611). Listed objects are buffered until
                            // the matching `InitDone` because the reflector
                            // publishes an initial list to its store atomically
                            // there — and, for a replacement generation, that is
                            // also when the store becomes the registered one.
                            let listing = pending.is_some();
                            record_watch_evidence(&revision, &scope_key, &event, listing);
                            let Some(store) = pending.take() else {
                                if matches!(event, watcher::Event::InitDone) {
                                    revision.commit_list(&scope_key);
                                    live_store_listed = true;
                                }
                                change_notifier.notify_change();
                                continue;
                            };
                            if !matches!(event, watcher::Event::InitDone) {
                                // Still listing. The replacement's objects are
                                // buffered inside its writer and become visible
                                // atomically at `InitDone`.
                                pending = Some(store);
                                continue;
                            }
                            // The reflector applied `InitDone` to this writer
                            // before yielding it, so the replacement's store
                            // already holds the complete authoritative list.
                            let relisted = store.object_identities();
                            let (replaced, divergence) = {
                                let mut set = store_set.lock().await;
                                // Issue #4491: the generation about to retire is
                                // frozen (its stream was dropped when the relist
                                // began), so what it still holds versus what the
                                // authoritative list says exists is exactly the
                                // set of events the watch missed.
                                let divergence = live_store_listed
                                    .then(|| {
                                        set.store_for_scope(
                                            &target.api_version,
                                            &target.kind,
                                            &target.scope,
                                        )
                                    })
                                    .flatten()
                                    .map(|previous| {
                                        relist_divergence(&previous.object_identities(), &relisted)
                                    });
                                let replaced = set
                                    .replace_or_add_store_for_scope_without_notify(store);
                                // Commit the generation's revision evidence while
                                // holding the SAME store-set lock that protects the
                                // replacement. Reconciliation reads in this order
                                // too (store set -> revision tracker), so it can see
                                // neither the new store with the old watermark nor
                                // the new watermark with the old store. Notify only
                                // after the pair is coherent; a quiet relisted scope
                                // may never produce another event to repair a missed
                                // publication (issue #3611).
                                revision.commit_list(&scope_key);
                                set.notify_change();
                                (replaced, divergence)
                            };
                            live_store_listed = true;
                            // The replacement is registered: the watch that fed
                            // the store it retired is retired with it.
                            retiring_live = None;
                            match divergence {
                                Some(divergence) if !divergence.is_empty() => {
                                    metrics
                                        .watch_relist_missed_deletes
                                        .fetch_add(
                                            divergence.vanished.len() as u64,
                                            std::sync::atomic::Ordering::Relaxed,
                                        );
                                    metrics
                                        .watch_relist_missed_adds
                                        .fetch_add(
                                            divergence.appeared.len() as u64,
                                            std::sync::atomic::Ordering::Relaxed,
                                        );
                                    warn!(
                                        kind = %target.kind,
                                        api_version = %target.api_version,
                                        scope = %target.scope,
                                        replaced,
                                        vanished = divergence.vanished.len(),
                                        appeared = divergence.appeared.len(),
                                        vanished_objects = %render_object_list(&divergence.vanished),
                                        appeared_objects = %render_object_list(&divergence.appeared),
                                        "Relisted {} store disagrees with the generation it \
                                         replaced: these objects changed without a watch event \
                                         reaching this process",
                                        target.watcher_label
                                    );
                                }
                                _ => {
                                    debug!(
                                        kind = %target.kind,
                                        api_version = %target.api_version,
                                        scope = %target.scope,
                                        replaced,
                                        "Relisted {} store is live",
                                        target.watcher_label
                                    );
                                }
                            }
                        }
                        Ok(None) => {
                            error!(
                                kind = %target.kind,
                                api_version = %target.api_version,
                                scope = %target.scope,
                                "{} stream ended unexpectedly; \
                                 removing stale store so reprobe will restart",
                                target.watcher_label
                            );
                            let removed = {
                                let mut set = store_set.lock().await;
                                let removed = set.remove_store_for_scope(
                                    &target.api_version,
                                    &target.kind,
                                    &target.scope,
                                );
                                // Keep deregistration and evidence removal ordered
                                // under the store-set lock. Otherwise a reprobe can
                                // register and begin the replacement scope between
                                // these operations, only for this old generation to
                                // erase the new evidence afterward.
                                revision.forget_scope(&scope_key);
                                removed
                            };
                            if !removed {
                                debug!(
                                    kind = %target.kind,
                                    api_version = %target.api_version,
                                    scope = %target.scope,
                                    "Stale store already absent at stream end"
                                );
                            }
                            return;
                        }
                        Err(e) => {
                            // Issue #4491. kube-rs's `DefaultBackoff` spaces a
                            // failed watch start or a mid-stream failure, but
                            // not a failed initial list: `StreamBackoff` resets
                            // on every `Ok` item and each list attempt yields
                            // `Ok(Init)` first, so those would retry at the
                            // 0.8 s floor forever. The watcher therefore holds
                            // a refused scope for `FORBIDDEN_WATCH_HOLD` and any
                            // other failed list for a doubling interval, and
                            // logs the fault at error level once per state
                            // change instead of once per attempt.
                            metrics
                                .watch_errors
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let class = classify_watch_error(&e);
                            let transition = failure_streak.record_failure(class);
                            let hold = class.hold(failure_streak.failures());
                            if let Some(hold) = hold {
                                stream_hold = Some(tokio::time::Instant::now() + hold);
                            }
                            let hold_secs = hold.map_or(0.0, |duration| duration.as_secs_f64());
                            match transition {
                                WatchFailureTransition::Entered(_)
                                | WatchFailureTransition::Changed { .. } => error!(
                                    kind = %target.kind,
                                    api_version = %target.api_version,
                                    scope = %target.scope,
                                    error = %e,
                                    class = class.as_str(),
                                    hold_secs,
                                    "{} watch error: {}; logged again only when the failure \
                                     changes or the watch recovers",
                                    target.watcher_label,
                                    class.retry_policy()
                                ),
                                WatchFailureTransition::Repeated { attempts, .. } => debug!(
                                    kind = %target.kind,
                                    api_version = %target.api_version,
                                    scope = %target.scope,
                                    error = %e,
                                    class = class.as_str(),
                                    attempts,
                                    "{} watch error repeated",
                                    target.watcher_label
                                ),
                            }
                        }
                    }
                }
            }
        }
        if keep_live_for_refresh {
            retiring_live = Some(stream);
        }
    }
}

/// Record one watch event's `resourceVersion` as convergence evidence.
///
/// `generation_pending` is true while a make-before-break replacement is still
/// listing: its store is not the registered one, so nothing it delivers may
/// advance the live watermark until its `InitDone` swaps it in.
///
/// A `Delete` carries the object stamped with the *deletion* revision, which is
/// why a withdrawal advances the watermark here instead of lowering it — the
/// failure mode that rules out ordering on live object metadata.
fn record_watch_evidence(
    revision: &K8sConfigRevisionTracker,
    scope: &K8sWatchScopeKey,
    event: &watcher::Event<DynamicObject>,
    generation_pending: bool,
) {
    let (object, buffered) = match event {
        watcher::Event::InitApply(object) => (object, true),
        watcher::Event::Apply(object) | watcher::Event::Delete(object) => {
            (object, generation_pending)
        }
        watcher::Event::Init | watcher::Event::InitDone => return,
    };
    let resource_version = object.metadata.resource_version.as_deref();
    if buffered {
        revision.observe_listed(scope, resource_version);
    } else {
        revision.observe_applied(scope, resource_version);
    }
}

/// Start every selected CRD and core-resource watcher, registering each one
/// with `registry` so the control plane owns it (#3220).
///
/// Returns the number of watchers started. Watcher tasks are never handed back
/// as bare `JoinHandle`s: a dropped handle detaches the task, and the CRD
/// reprobe loop calls this function too, so its replacement watchers must land
/// in the same owned set as the startup ones.
///
/// `task_label` is the registry label prefix (`crd-watcher` at startup,
/// `crd-watcher-reprobe` from the reprobe loop); the per-watcher suffix is the
/// static Kubernetes kind, never cluster object data.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_crd_watchers(
    client: Client,
    store_set: Arc<tokio::sync::Mutex<ResourceStoreSet>>,
    selection: WatcherSelection,
    namespaces: Vec<String>,
    node_waypoint_namespace: String,
    istio_root_namespace: String,
    gateway_api_data_plane_service_namespace: Option<String>,
    relist_policy: RelistPolicy,
    metrics: Arc<ControllerMetrics>,
    revision: Arc<K8sConfigRevisionTracker>,
    shutdown: tokio::sync::watch::Receiver<bool>,
    registry: &ControllerTaskRegistry,
    task_label: &str,
) -> usize {
    let mut started = 0usize;

    let crd_specs = selection.crd_specs();

    // Deduplicate discovery by group, but gate watcher registration by the
    // exact served kind/version below. A cluster can expose a group without
    // serving every optional CRD version Ferrum knows about.
    let mut checked_groups = HashSet::new();
    let mut installed_groups: HashMap<&'static str, discovery::ApiGroup> = HashMap::new();
    // Group discovery runs at startup and again on every reprobe pass. Only the
    // startup pass reports group presence at info/warn: repeating it on each
    // reprobe would warn forever about every optional group a cluster does not
    // install. A group that appears later is reported by the reprobe loop's
    // "started additional watchers" event.
    let reprobe = task_label == REPROBE_WATCHER_LABEL;

    for crd in &crd_specs {
        if !checked_groups.insert(crd.group) {
            continue;
        }
        match discovery::oneshot::group(&client, crd.group).await {
            Ok(api_group) => {
                installed_groups.insert(crd.group, api_group);
                if reprobe {
                    debug!(group = crd.group, "CRD group detected");
                } else {
                    info!(group = crd.group, "CRD group detected");
                }
            }
            Err(e) if reprobe => {
                debug!(
                    group = crd.group,
                    error = %e,
                    "CRD group still not installed; it will be re-probed"
                );
            }
            Err(e) => {
                warn!(
                    group = crd.group,
                    error = %e,
                    "CRD group not installed, its resources will not be watched until it is. \
                     The controller re-probes CRD groups periodically and starts the watchers \
                     once the CRDs are installed; no restart is needed."
                );
            }
        }
    }

    for crd in crd_specs {
        let Some(api_group) = installed_groups.get(crd.group) else {
            continue;
        };
        let api_version = format!("{}/{}", crd.group, crd.version);
        let kind = crd.kind.to_string();

        let Some(ar) = find_crd_resource(api_group, crd) else {
            debug!(
                group = crd.group,
                version = crd.version,
                kind = crd.kind,
                "CRD kind/version not served, skipping watcher registration"
            );
            continue;
        };

        let crd_namespaces = crd_watch_namespaces(crd, &namespaces, &istio_root_namespace);
        for (api, ar, scope) in
            build_apis_for_resource(&client, &ar, &crd_namespaces, crd.namespaced)
        {
            if store_set
                .lock()
                .await
                .has_store_for_scope(&api_version, &kind, &scope)
            {
                debug!(
                    kind = %kind,
                    api_version = %api_version,
                    scope = %scope,
                    "CRD watcher already running, skipping duplicate start"
                );
                continue;
            }

            let writer = reflector::store::Writer::new(ar.clone());
            let store = writer.as_reader();
            let crd_store = Arc::new(CrdResourceStore::new_scoped(
                api_version.clone(),
                kind.clone(),
                scope.clone(),
                store,
            ));

            let change_notifier = {
                let mut set = store_set.lock().await;
                if !set.add_store(crd_store) {
                    debug!(
                        kind = %kind,
                        api_version = %api_version,
                        scope = %scope,
                        "CRD watcher already running, skipping duplicate start"
                    );
                    continue;
                }
                set.change_notifier()
            };

            let watcher_config = watcher::Config::default();
            let target = WatchTarget {
                api_version: api_version.clone(),
                kind: kind.clone(),
                scope: scope.clone(),
                resource: ar.clone(),
                watcher_label: "CRD watcher",
            };
            let read_boundary = scope_boundary_reader(api.clone(), &watcher_config);
            let watcher_task = run_watcher_generations(
                target,
                writer,
                store_set.clone(),
                change_notifier,
                relist_policy,
                Arc::clone(&metrics),
                Arc::clone(&revision),
                read_boundary,
                shutdown.clone(),
                move |writer| {
                    reflector::reflector(
                        writer,
                        watcher(api.clone(), watcher_config.clone()).default_backoff(),
                    )
                },
            );

            let name = format!("{task_label}/{}", crd.kind);
            if !registry.spawn_named(&name, watcher_task, shutdown.clone()) {
                abandon_watcher_start(&store_set, &api_version, &kind, &scope).await;
                return started;
            }

            started += 1;
            info!(
                kind = crd.kind,
                group = crd.group,
                scope = %scope,
                "Started CRD watcher"
            );
        }
    }

    let mut core_watch_plan: Vec<(&CoreResourceSpec, Vec<String>)> = Vec::new();
    if selection.watch_core {
        core_watch_plan.extend(
            selected_core_resources(selection.watch_node_locality)
                .into_iter()
                .map(|resource| {
                    (
                        resource,
                        pod_discovery_core_watch_namespaces(
                            resource,
                            &namespaces,
                            &node_waypoint_namespace,
                        ),
                    )
                }),
        );
    }
    if selection.watch_istio {
        core_watch_plan.extend(
            ISTIO_CORE_RESOURCES
                .iter()
                .map(|resource| (resource, namespaces.clone())),
        );
    }
    if selection.watch_gateway_api {
        core_watch_plan.extend(
            K8S_NAMESPACE_RESOURCES
                .iter()
                .map(|resource| (resource, Vec::new())),
        );
        core_watch_plan.extend(
            GATEWAY_API_CORE_RESOURCES
                .iter()
                .map(|resource| (resource, namespaces.clone())),
        );
    }
    if selection.watch_gateway_api_data_plane_service {
        let status_namespaces = gateway_api_data_plane_status_watch_namespaces(
            &namespaces,
            gateway_api_data_plane_service_namespace.as_deref(),
        );
        core_watch_plan.extend(
            GATEWAY_API_DATA_PLANE_STATUS_RESOURCES
                .iter()
                .map(|resource| (resource, status_namespaces.clone())),
        );
    }
    if selection.watch_mesh_config {
        core_watch_plan.extend(
            ISTIO_MESH_CONFIG_RESOURCES
                .iter()
                .map(|resource| (resource, vec![istio_root_namespace.clone()])),
        );
    }

    if !core_watch_plan.is_empty() {
        for (resource, resource_namespaces) in core_watch_plan {
            let api_version = if resource.group.is_empty() {
                resource.version.to_string()
            } else {
                format!("{}/{}", resource.group, resource.version)
            };
            let ar = ApiResource {
                group: resource.group.to_string(),
                version: resource.version.to_string(),
                api_version: api_version.clone(),
                kind: resource.kind.to_string(),
                plural: resource.plural.to_string(),
            };
            let kind = resource.kind.to_string();

            for (api, ar, scope) in
                build_apis_for_resource(&client, &ar, &resource_namespaces, resource.namespaced)
            {
                if store_set
                    .lock()
                    .await
                    .has_store_for_scope(&api_version, &kind, &scope)
                {
                    debug!(
                        kind = %kind,
                        api_version = %api_version,
                        scope = %scope,
                        "K8s core watcher already running, skipping duplicate start"
                    );
                    continue;
                }

                let writer = reflector::store::Writer::new(ar.clone());
                let store = writer.as_reader();
                let crd_store = Arc::new(CrdResourceStore::new_scoped(
                    api_version.clone(),
                    kind.clone(),
                    scope.clone(),
                    store,
                ));

                let change_notifier = {
                    let mut set = store_set.lock().await;
                    if !set.add_store(crd_store) {
                        debug!(
                            kind = %kind,
                            api_version = %api_version,
                            scope = %scope,
                            "K8s core watcher already running, skipping duplicate start"
                        );
                        continue;
                    }
                    set.change_notifier()
                };

                let watcher_config = match resource.field_selector {
                    Some(selector) => watcher::Config::default().fields(selector),
                    None => watcher::Config::default(),
                };
                let target = WatchTarget {
                    api_version: api_version.clone(),
                    kind: kind.clone(),
                    scope: scope.clone(),
                    resource: ar.clone(),
                    watcher_label: "K8s core watcher",
                };
                let read_boundary = scope_boundary_reader(api.clone(), &watcher_config);
                let watcher_task = run_watcher_generations(
                    target,
                    writer,
                    store_set.clone(),
                    change_notifier,
                    relist_policy,
                    Arc::clone(&metrics),
                    Arc::clone(&revision),
                    read_boundary,
                    shutdown.clone(),
                    move |writer| {
                        reflector::reflector(
                            writer,
                            watcher(api.clone(), watcher_config.clone()).default_backoff(),
                        )
                    },
                );

                let name = format!("{task_label}/{}", resource.kind);
                if !registry.spawn_named(&name, watcher_task, shutdown.clone()) {
                    abandon_watcher_start(&store_set, &api_version, &kind, &scope).await;
                    return started;
                }

                started += 1;
                info!(
                    kind = resource.kind,
                    group = resource.group,
                    scope = %scope,
                    "Started K8s core watcher"
                );
            }
        }
    }

    started
}

/// Roll back the half-finished registration of one watcher.
///
/// Reached only when the controller task registry was closed by shutdown
/// between adding this watcher's store and registering its task. The task was
/// never spawned, so nothing is detached; the store it would have fed is
/// removed so it cannot linger as a source no watcher updates. The caller stops
/// starting further watchers.
async fn abandon_watcher_start(
    store_set: &Arc<tokio::sync::Mutex<ResourceStoreSet>>,
    api_version: &str,
    kind: &str,
    scope: &str,
) {
    store_set
        .lock()
        .await
        .remove_store_for_scope(api_version, kind, scope);
    debug!(
        kind = %kind,
        api_version = %api_version,
        scope = %scope,
        "Controller shutdown closed the task registry; stopping watcher startup"
    );
}

/// Register the CRD reprobe loop with `registry`, returning whether it was
/// accepted (it is refused only if shutdown already closed the registry).
///
/// The loop is itself an owned controller task, and every watcher it creates is
/// registered with the same registry, so a CRD group that appears after startup
/// no longer produces watchers outside structured ownership (#3220).
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_crd_reprobe_task(
    client: Client,
    store_set: Arc<tokio::sync::Mutex<ResourceStoreSet>>,
    selection: WatcherSelection,
    namespaces: Vec<String>,
    node_waypoint_namespace: String,
    istio_root_namespace: String,
    gateway_api_data_plane_service_namespace: Option<String>,
    relist_policy: RelistPolicy,
    metrics: Arc<ControllerMetrics>,
    revision: Arc<K8sConfigRevisionTracker>,
    shutdown: tokio::sync::watch::Receiver<bool>,
    interval: Duration,
    registry: &Arc<ControllerTaskRegistry>,
) -> bool {
    let mut reprobe_shutdown = shutdown.clone();
    let watcher_shutdown = shutdown.clone();
    // Weak on purpose: the registry owns this task's `JoinHandle`, so holding a
    // strong reference back would make a cycle that keeps every handle alive.
    // A failed upgrade means the controller handle is gone, which is a reason
    // to stop — never a reason to spawn a watcher nobody owns.
    let registry_ref = Arc::downgrade(registry);

    let reprobe_task = async move {
        let mut timer = tokio::time::interval(interval);
        timer.tick().await; // skip first

        loop {
            tokio::select! {
                biased;
                _ = reprobe_shutdown.changed() => {
                    if *reprobe_shutdown.borrow() {
                        return;
                    }
                }
                _ = timer.tick() => {
                    let Some(registry) = registry_ref.upgrade() else {
                        debug!("Controller task registry released; stopping CRD reprobe");
                        return;
                    };
                    debug!("Re-probing CRD group availability");
                    let new_watchers = start_crd_watchers(
                        client.clone(),
                        store_set.clone(),
                        selection,
                        namespaces.clone(),
                        node_waypoint_namespace.clone(),
                        istio_root_namespace.clone(),
                        gateway_api_data_plane_service_namespace.clone(),
                        relist_policy,
                        Arc::clone(&metrics),
                        Arc::clone(&revision),
                        watcher_shutdown.clone(),
                        &registry,
                        REPROBE_WATCHER_LABEL,
                    ).await;
                    if new_watchers > 0 {
                        info!(watchers = new_watchers, "CRD reprobe started additional watchers");
                    }
                    if registry.is_closed() {
                        // Shutdown began while this probe was in flight; the
                        // watchers above (if any) were handed over, and further
                        // registrations would be refused.
                        debug!("Controller shutdown closed the task registry; stopping reprobe");
                        return;
                    }
                }
            }
        }
    };

    registry.spawn_named("crd-reprobe", reprobe_task, shutdown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_refresh_backoff_doubles_while_the_sequence_cannot_advance() {
        // Issue #7259: a scope that can never gain evidence keeps the
        // watermark unavailable, so every reconcile asks again. Unproductive
        // refreshes must space out instead of relisting on the floor forever.
        let mut backoff = EvidenceRefreshBackoff::default();
        assert_eq!(backoff.interval(), REVISION_EVIDENCE_REFRESH_MIN_INTERVAL);

        backoff.record_refresh(100);
        assert_eq!(
            backoff.interval(),
            REVISION_EVIDENCE_REFRESH_MIN_INTERVAL,
            "the first refresh has nothing to compare against"
        );
        let mut seen = Vec::new();
        for _ in 0..10 {
            backoff.record_refresh(100);
            seen.push(backoff.interval().as_secs());
        }
        assert_eq!(seen, vec![10, 20, 40, 80, 160, 300, 300, 300, 300, 300]);

        // The sequence advanced: refreshes are productive again, back to the
        // floor so the quiet-scope case stays prompt.
        backoff.record_refresh(101);
        assert_eq!(backoff.interval(), REVISION_EVIDENCE_REFRESH_MIN_INTERVAL);
        backoff.record_refresh(101);
        assert_eq!(backoff.interval(), Duration::from_secs(10));
    }

    #[test]
    fn watch_scopes_uses_all_namespaces_when_unset() {
        assert_eq!(watch_scopes(&[]), vec![None]);
    }

    #[test]
    fn watch_scopes_preserves_each_configured_namespace() {
        assert_eq!(
            watch_scopes(&["default".to_string(), "prod".to_string()]),
            vec![Some("default".to_string()), Some("prod".to_string())]
        );
        assert_eq!(
            watch_scope_label(Some("prod")),
            "namespace:prod".to_string()
        );
    }

    #[test]
    fn istio_watch_namespaces_include_root_namespace_when_namespaced() {
        assert_eq!(
            namespaces_with_istio_root(&["default".to_string()], "istio-system"),
            vec!["default".to_string(), "istio-system".to_string()]
        );
        assert_eq!(
            namespaces_with_istio_root(
                &["default".to_string(), "istio-system".to_string()],
                "istio-system"
            ),
            vec!["default".to_string(), "istio-system".to_string()]
        );
    }

    #[test]
    fn pod_discovery_pod_watch_includes_mesh_namespace_when_scoped() {
        let pod = K8S_CORE_RESOURCES
            .iter()
            .find(|resource| resource.kind == "Pod")
            .expect("pod resource");
        assert_eq!(
            pod_discovery_core_watch_namespaces(
                pod,
                &["prod".to_string(), "staging".to_string()],
                "ferrum-system",
            ),
            vec![
                "prod".to_string(),
                "staging".to_string(),
                "ferrum-system".to_string(),
            ]
        );
    }

    #[test]
    fn pod_discovery_non_pod_and_all_namespace_watches_stay_unchanged() {
        let service = K8S_CORE_RESOURCES
            .iter()
            .find(|resource| resource.kind == "Service")
            .expect("service resource");
        assert_eq!(
            pod_discovery_core_watch_namespaces(service, &["prod".to_string()], "ferrum-system"),
            vec!["prod".to_string()]
        );

        let pod = K8S_CORE_RESOURCES
            .iter()
            .find(|resource| resource.kind == "Pod")
            .expect("pod resource");
        assert!(pod_discovery_core_watch_namespaces(pod, &[], "ferrum-system").is_empty());
    }

    #[test]
    fn istio_watch_namespaces_keep_cluster_wide_scope_when_unset() {
        assert!(
            namespaces_with_istio_root(&[], "istio-system").is_empty(),
            "empty namespace list means Api::all and already includes root"
        );
    }

    #[test]
    fn crd_watch_namespaces_only_add_root_for_istio_crds() {
        let authz = ISTIO_CRDS
            .iter()
            .find(|resource| resource.kind == "AuthorizationPolicy")
            .expect("AuthorizationPolicy spec");
        let http_route = GATEWAY_API_CRDS
            .iter()
            .find(|resource| resource.kind == "HTTPRoute")
            .expect("HTTPRoute spec");

        assert_eq!(
            crd_watch_namespaces(authz, &["default".to_string()], "istio-system"),
            vec!["default".to_string(), "istio-system".to_string()]
        );
        assert_eq!(
            crd_watch_namespaces(http_route, &["default".to_string()], "istio-system"),
            vec!["default".to_string()]
        );
    }

    #[test]
    fn proxy_config_is_watched_as_networking_v1beta1() {
        let proxy_config = ISTIO_CRDS
            .iter()
            .find(|resource| resource.kind == "ProxyConfig")
            .expect("ProxyConfig must be in ISTIO_CRDS");
        assert_eq!(proxy_config.group, "networking.istio.io");
        assert_eq!(proxy_config.version, "v1beta1");
        assert_eq!(proxy_config.plural, "proxyconfigs");
        assert!(
            proxy_config.namespaced,
            "ProxyConfig is a namespaced Istio CRD"
        );
        assert_eq!(
            crd_watch_namespaces(proxy_config, &["default".to_string()], "istio-system"),
            vec!["default".to_string(), "istio-system".to_string()],
            "ProxyConfig watches configured namespaces plus the Istio root namespace"
        );
        assert!(
            namespaces_with_istio_root(&[], "istio-system").is_empty(),
            "empty watch list keeps Api::all (already includes root); no extra scoped store"
        );
    }

    #[test]
    fn istio_watch_selection_registers_proxy_config_with_other_crds() {
        let kinds: HashSet<&str> = ISTIO_CRDS.iter().map(|crd| crd.kind).collect();
        assert!(kinds.contains("ProxyConfig"));
        assert_eq!(
            ISTIO_CRDS.len(),
            10,
            "ten Istio kinds are watched (nine historical + ProxyConfig)"
        );
        // Selection gate: watch_istio drives registration of ISTIO_CRDS.
        let selection = WatcherSelection {
            watch_istio: true,
            watch_gateway_api: false,
            watch_core: false,
            watch_gateway_api_data_plane_service: false,
            watch_node_locality: false,
            watch_mesh_config: false,
        };
        let planned: Vec<&str> = selection.crd_specs().iter().map(|crd| crd.kind).collect();
        assert!(
            planned.contains(&"ProxyConfig"),
            "watch_istio selection must plan a ProxyConfig watcher"
        );
    }

    #[test]
    fn data_plane_status_watch_namespaces_include_configured_service_namespace() {
        assert_eq!(
            gateway_api_data_plane_status_watch_namespaces(&["routes".to_string()], Some("ferrum")),
            vec!["routes".to_string(), "ferrum".to_string()]
        );
        assert_eq!(
            gateway_api_data_plane_status_watch_namespaces(&["ferrum".to_string()], Some("ferrum")),
            vec!["ferrum".to_string()]
        );
        assert!(
            gateway_api_data_plane_status_watch_namespaces(&[], Some("ferrum")).is_empty(),
            "empty watch namespace list keeps Api::all semantics"
        );
    }

    #[test]
    fn k8s_core_resources_cover_required_namespaced_pod_discovery_inputs() {
        let kinds: HashSet<&str> = K8S_CORE_RESOURCES
            .iter()
            .map(|resource| resource.kind)
            .collect();
        assert!(kinds.contains("Pod"));
        assert!(kinds.contains("Service"));
        assert!(kinds.contains("EndpointSlice"));
        assert!(
            !kinds.contains("Node"),
            "Node locality is optional and must not require cluster-scoped RBAC for pod discovery"
        );
    }

    #[test]
    fn istio_core_resources_include_services_for_named_destination_ports() {
        assert!(
            ISTIO_CORE_RESOURCES
                .iter()
                .any(|resource| resource.kind == "Service"),
            "Istio translation must watch Services even without Pod discovery"
        );
    }

    #[test]
    fn selected_core_resources_adds_node_only_for_locality_enrichment() {
        let base_kinds: HashSet<&str> = selected_core_resources(false)
            .into_iter()
            .map(|resource| resource.kind)
            .collect();
        let locality_kinds: HashSet<&str> = selected_core_resources(true)
            .into_iter()
            .map(|resource| resource.kind)
            .collect();

        assert!(!base_kinds.contains("Node"));
        assert!(locality_kinds.contains("Node"));
        assert!(locality_kinds.contains("Pod"));
        assert!(locality_kinds.contains("Service"));
        assert!(locality_kinds.contains("EndpointSlice"));
    }

    #[test]
    fn gateway_api_data_plane_status_resources_watch_endpoint_slices() {
        let kinds: HashSet<&str> = GATEWAY_API_DATA_PLANE_STATUS_RESOURCES
            .iter()
            .map(|resource| resource.kind)
            .collect();

        assert_eq!(kinds, HashSet::from(["EndpointSlice"]));
    }

    #[test]
    fn gateway_api_watches_gateway_class_cluster_scoped() {
        let gateway_class = GATEWAY_API_CRDS
            .iter()
            .find(|resource| resource.kind == "GatewayClass")
            .expect("GatewayClass watcher spec");

        assert!(!gateway_class.namespaced);
        assert_eq!(gateway_class.plural, "gatewayclasses");
    }

    #[test]
    fn gateway_api_core_resources_cover_backend_refs_and_certificate_refs() {
        let kinds: HashSet<&str> = GATEWAY_API_CORE_RESOURCES
            .iter()
            .map(|resource| resource.kind)
            .collect();
        assert_eq!(
            kinds,
            HashSet::from(["Secret", "ConfigMap", "Service", "EndpointSlice"])
        );

        for resource in GATEWAY_API_CORE_RESOURCES {
            assert!(
                resource.namespaced,
                "{} Gateway API core watch should be namespaced",
                resource.kind
            );
        }
    }

    fn tlsroute_versions_registered_for_served(served: &[&str]) -> Vec<&'static str> {
        GATEWAY_API_CRDS
            .iter()
            .filter(|resource| resource.kind == "TLSRoute" && served.contains(&resource.version))
            .map(|resource| resource.version)
            .collect()
    }

    #[test]
    fn gateway_api_watches_tlsroute_v1_and_v1alpha2() {
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "TLSRoute"
                && resource.version == "v1"
                && resource.plural == "tlsroutes"
                && resource.namespaced
        }));
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "TLSRoute"
                && resource.version == "v1alpha2"
                && resource.plural == "tlsroutes"
                && resource.namespaced
        }));
        assert!(
            !GATEWAY_API_CRDS
                .iter()
                .any(|resource| resource.kind == "TLSRoute" && resource.version == "v1alpha3"),
            "v1alpha3 is served on experimental-install but is not a Ferrum watch pin"
        );
    }

    #[test]
    fn standard_channel_tlsroute_starts_v1_reflector() {
        // Pinned Gateway API v1.5.1 standard-install serves TLSRoute v1 only.
        let registered = tlsroute_versions_registered_for_served(&["v1"]);
        assert_eq!(registered, vec!["v1"]);
    }

    #[test]
    fn experimental_channel_tlsroute_registers_served_watch_pins_only() {
        // experimental-install serves v1 + v1alpha2 + v1alpha3. Ferrum watches
        // v1 (storage) and v1alpha2 (compat); an unlisted served version is
        // skipped without error, matching find_crd_resource for a missing spec.
        let registered = tlsroute_versions_registered_for_served(&["v1", "v1alpha2", "v1alpha3"]);
        assert_eq!(registered, vec!["v1", "v1alpha2"]);
        assert!(tlsroute_versions_registered_for_served(&["v1alpha3"]).is_empty());
    }

    #[test]
    fn gateway_api_watches_backend_tls_policy() {
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "BackendTLSPolicy"
                && resource.version == "v1"
                && resource.plural == "backendtlspolicies"
                && resource.namespaced
        }));
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "BackendTLSPolicy"
                && resource.version == "v1alpha3"
                && resource.plural == "backendtlspolicies"
                && resource.namespaced
        }));
    }

    #[test]
    fn gateway_api_watches_udp_response_amplification_policy() {
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "UDPResponseAmplificationPolicy"
                && resource.group == "gateway.ferrum.io"
                && resource.version == "v1alpha1"
                && resource.plural == "udpresponseamplificationpolicies"
                && resource.namespaced
        }));
    }

    #[test]
    fn gateway_api_watches_served_v1beta1_compatibility_versions() {
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "Gateway" && resource.version == "v1beta1" && resource.namespaced
        }));
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "HTTPRoute" && resource.version == "v1beta1" && resource.namespaced
        }));
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "ReferenceGrant" && resource.version == "v1" && resource.namespaced
        }));
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "BackendLBPolicy"
                && resource.version == "v1alpha2"
                && resource.namespaced
        }));
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "XBackendTrafficPolicy"
                && resource.group == "gateway.networking.x-k8s.io"
                && resource.version == "v1alpha1"
                && resource.namespaced
        }));
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "ListenerSet"
                && resource.group == "gateway.networking.k8s.io"
                && resource.version == "v1"
                && resource.plural == "listenersets"
                && resource.namespaced
        }));
        assert!(GATEWAY_API_CRDS.iter().any(|resource| {
            resource.kind == "ServiceImport"
                && resource.group == "multicluster.x-k8s.io"
                && resource.version == "v1alpha1"
                && resource.plural == "serviceimports"
                && resource.namespaced
        }));
    }

    #[test]
    fn mesh_config_watcher_resource_is_root_namespace_configmap_only() {
        assert_eq!(ISTIO_MESH_CONFIG_RESOURCES.len(), 1);
        let resource = &ISTIO_MESH_CONFIG_RESOURCES[0];
        assert_eq!(resource.group, "");
        assert_eq!(resource.version, "v1");
        assert_eq!(resource.kind, "ConfigMap");
        assert_eq!(resource.plural, "configmaps");
        assert!(
            resource.namespaced,
            "Istio meshConfig lives in the root namespace ConfigMap"
        );
        assert_eq!(
            resource.field_selector,
            Some("metadata.name=istio"),
            "mesh-config watcher must be name-scoped so unrelated ConfigMaps in \
             the istio root namespace do not trigger no-op reconciliations"
        );
    }

    #[test]
    fn k8s_core_resources_have_no_field_selector() {
        for resource in K8S_CORE_RESOURCES {
            assert!(
                resource.field_selector.is_none(),
                "core resource {} should match every object in scope",
                resource.kind
            );
        }
        for resource in K8S_NODE_LOCALITY_RESOURCES {
            assert!(
                resource.field_selector.is_none(),
                "node-locality resource {} should match every object in scope",
                resource.kind
            );
        }
    }
}
