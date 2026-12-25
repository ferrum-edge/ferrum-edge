use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::fips::approved::Sha256;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::Value;

use crate::ebpf::pod_watcher::{EnrollmentDecision, evaluate_enrollment};
use crate::identity::spiffe::SpiffeId;
use crate::modes::mesh::config::{
    AppProtocol, MeshService, NodeWaypointEndpoint, ServicePort, ServiceTargetPort, Workload,
    WorkloadMeshTransport, WorkloadPort, WorkloadRef, WorkloadSelector,
    default_node_waypoint_hbone_port,
};

use super::backend_ref::{EndpointSliceFindings, EndpointSliceGuard};
use super::refusals::ObjectRefusal;
use super::{
    K8sAccumulator, K8sObject, K8sServiceKey, K8sTranslateError, K8sTranslationOptions,
    RouteBackend, port_from_u64, string_field,
};

#[derive(Debug, Default)]
pub(super) struct CoreState {
    services: HashMap<K8sServiceKey, CoreService>,
    secrets: HashMap<K8sServiceKey, CoreSecret>,
    configmaps: HashMap<K8sServiceKey, CoreConfigMap>,
    pods: HashMap<PodKey, CorePod>,
    /// The one non-host-network, non-terminal Pod claiming each IP, or `None`
    /// when several do. An EndpointSlice endpoint without a `targetRef`
    /// resolves its Pod here: a host-network Pod reports its Node's IP, which
    /// never identifies one Pod, and an IP two Pods report identifies neither
    /// (issue #6123).
    sole_pod_by_ip: HashMap<IpAddr, Option<PodKey>>,
    /// Namespaces of the non-host-network, non-terminal Pods claiming each IP.
    ///
    /// This keeps every claim, so an IP two namespaces' Pods report is never
    /// attributed to either one.
    pod_ip_namespaces: HashMap<IpAddr, BTreeSet<String>>,
    /// Append-only through [`Self::push_endpoint_slice`], which keeps
    /// `endpoint_slice_positions` in step.
    endpoint_slices: Vec<CoreEndpointSlice>,
    /// Positions in `endpoint_slices` of each backend's slices, in collection
    /// order, so resolving one backend never walks the whole snapshot.
    endpoint_slice_positions: HashMap<K8sServiceKey, EndpointSlicePositions>,
    node_localities: HashMap<String, String>,
    node_uids: HashMap<String, String>,
    /// IPs observed Nodes report in `status.addresses`. A Service endpoint on
    /// one reaches the kubelet and every NodePort, so it is never treated as
    /// an external host (issue #6108).
    node_addresses: HashSet<IpAddr>,
    /// Observed Nodes' `spec.podCIDRs` (fallback `spec.podCIDR`). An endpoint
    /// IP inside one is a Pod, even one outside the Pod watch scope.
    node_pod_cidrs: PodCidrIndex,
    /// At least one Node was observed. Without the Node watch, Node addresses
    /// and Node Pod CIDRs are unknown, so the selector-less external-endpoint
    /// opt-in stays inactive (issue #6108).
    nodes_observed: bool,
    node_waypoints_by_node: HashMap<String, CoreNodeWaypointPod>,
}

/// Positions of the slices backing one namespaced name, by backend kind: a
/// core Service and an MCS ServiceImport may share the name.
#[derive(Debug, Default)]
struct EndpointSlicePositions {
    service: Vec<usize>,
    service_import: Vec<usize>,
}

impl CoreState {
    fn push_endpoint_slice(&mut self, slice: CoreEndpointSlice) {
        let position = self.endpoint_slices.len();
        let positions = self
            .endpoint_slice_positions
            .entry(slice.service_key.clone())
            .or_default();
        match slice.backend_kind {
            EndpointSliceBackendKind::Service => positions.service.push(position),
            EndpointSliceBackendKind::ServiceImport => positions.service_import.push(position),
        }
        self.endpoint_slices.push(slice);
    }

    /// Positions of the slices backing `key` as `kind`, in collection order.
    fn endpoint_slice_positions(
        &self,
        key: &K8sServiceKey,
        kind: EndpointSliceBackendKind,
    ) -> &[usize] {
        self.endpoint_slice_positions
            .get(key)
            .map(|positions| match kind {
                EndpointSliceBackendKind::Service => positions.service.as_slice(),
                EndpointSliceBackendKind::ServiceImport => positions.service_import.as_slice(),
            })
            .unwrap_or_default()
    }

    /// The slices backing `key` as `kind`, in collection order.
    fn endpoint_slices_for<'a>(
        &'a self,
        key: &K8sServiceKey,
        kind: EndpointSliceBackendKind,
    ) -> impl Iterator<Item = &'a CoreEndpointSlice> + use<'a> {
        self.endpoint_slice_positions(key, kind)
            .iter()
            .filter_map(move |&position| self.endpoint_slices.get(position))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct PodKey {
    namespace: String,
    name: String,
}

impl PodKey {
    fn new(namespace: impl Into<String>, name: impl Into<String>) -> Option<Self> {
        let namespace = namespace.into();
        let name = name.into();
        if namespace.trim().is_empty() || name.trim().is_empty() {
            return None;
        }
        Some(Self { namespace, name })
    }
}

#[derive(Debug)]
struct CoreService {
    ports: Vec<ServicePort>,
    /// Whether each entry of `ports` (same index) is an L4 `protocol: TCP`
    /// port. `ServicePort.protocol` folds SCTP into `Unknown`, which cannot
    /// tell a TCP port from an SCTP one sharing its number.
    port_is_tcp: Vec<bool>,
    /// `spec.internalTrafficPolicy: Local`: kube-proxy sends in-cluster
    /// traffic only to Pods on the client's own Node, which Ferrum cannot
    /// reproduce by dialing Pods directly.
    node_local_internal_traffic: bool,
    has_selector: bool,
    /// Explicit headless declaration (`spec.clusterIP: "None"` or
    /// `spec.clusterIPs` containing `"None"`). Empty VIP lists alone are not
    /// headless — ExternalName and malformed objects also omit ClusterIP.
    is_headless: bool,
    /// `spec.clusterIPs` (fallback `spec.clusterIP`), excluding the headless
    /// sentinel `"None"` and empty strings. Raw-TCP egress maps captured
    /// original destinations to services through these VIPs.
    cluster_ips: Vec<String>,
    /// Kubernetes `metadata.uid` for H1 pending-admission lane isolation
    /// across Service delete/recreate (issue #3778). Empty when absent.
    uid: String,
    /// The Service's [`ALLOW_PATH_PARAMETERS_ANNOTATION`] opt-in, carried onto
    /// `MeshService.allow_path_parameters` (issue #5937).
    allow_path_parameters: bool,
}

/// Service annotation that opts a meshed service in to `;` path parameters
/// (`MeshService.allow_path_parameters`, issue #5937). Only the value `true`
/// (any ASCII case) enables it; `false` and anything else keep the default
/// refusal, and a value other than `true` / `false` is warned about.
pub(crate) const ALLOW_PATH_PARAMETERS_ANNOTATION: &str = "ferrum.io/allow-path-parameters";

/// Set once the first malformed [`ALLOW_PATH_PARAMETERS_ANNOTATION`] value has
/// been warned about.
static MALFORMED_PATH_PARAMETER_ANNOTATION_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Read [`ALLOW_PATH_PARAMETERS_ANNOTATION`] from a Service. Fails closed: a
/// malformed value leaves path parameters refused.
fn service_allows_path_parameters(object: &K8sObject) -> bool {
    let Some(value) = object
        .metadata
        .annotations
        .get(ALLOW_PATH_PARAMETERS_ANNOTATION)
    else {
        return false;
    };
    let value = value.trim();
    if value.eq_ignore_ascii_case("true") {
        return true;
    }
    if !value.eq_ignore_ascii_case("false") {
        report_malformed_path_parameter_annotation(object);
    }
    false
}

/// Report a malformed [`ALLOW_PATH_PARAMETERS_ANNOTATION`] value without
/// steady-state log noise.
///
/// Translation re-runs on every reconcile and full sync, so a per-pass `warn!`
/// would repeat for as long as the Service keeps the value. This emits one
/// `debug!` per occurrence, naming the Service, and exactly one `warn!` per
/// process, for the first malformed value seen. The annotation value itself is
/// never logged.
fn report_malformed_path_parameter_annotation(object: &K8sObject) {
    use std::sync::atomic::Ordering;

    tracing::debug!(
        namespace = %object.metadata.namespace,
        service = %object.metadata.name,
        annotation = ALLOW_PATH_PARAMETERS_ANNOTATION,
        "Ignoring a Service path-parameter annotation that is neither \"true\" nor \"false\"; \
         path parameters stay refused for this service"
    );
    let first_in_process = MALFORMED_PATH_PARAMETER_ANNOTATION_WARNED
        .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok();
    if first_in_process {
        tracing::warn!(
            namespace = %object.metadata.namespace,
            service = %object.metadata.name,
            annotation = ALLOW_PATH_PARAMETERS_ANNOTATION,
            "Ignoring a Service path-parameter annotation that is neither \"true\" nor \"false\"; \
             path parameters stay refused for this service. This warning is emitted once per \
             process; enable debug logging to see every Service with a malformed value"
        );
    }
}

#[derive(Debug)]
struct CoreSecret {
    valid_tls_certificate: bool,
    tls_material_digest: Option<String>,
    /// SHA-256 hex digest of the Secret `data["ca.crt"]` payload when present
    /// and PEM-decodable. Used by Gateway API `BackendTLSPolicy` CA refs.
    ca_bundle_digest: Option<String>,
}

#[derive(Debug)]
struct CoreConfigMap {
    /// Inline PEM text from ConfigMap `data["ca.crt"]` / `binaryData["ca.crt"]`
    /// when present and PEM-decodable. BackendTLSPolicy emits this as an inline
    /// CA source because runtime `k8s://` loading is Secret-only today.
    ///
    /// No digest counterpart here, unlike [`CoreSecret`]: the Secret path emits
    /// a `k8s://…?sha256=` REFERENCE, so it needs a digest for the projected
    /// value to change when the bundle rotates. This path emits the PEM itself,
    /// so the content already is the change signal.
    ca_bundle_pem: Option<String>,
}

#[derive(Debug)]
struct CorePod {
    namespace: String,
    name: String,
    /// Kubernetes `metadata.uid`; threaded onto each per-pod `Workload` so the
    /// node-waypoint resolver can key policy scope by the exact pod UID the
    /// eBPF capture stamps. Empty when the pod object carried no UID.
    uid: String,
    labels: HashMap<String, String>,
    annotations: HashMap<String, String>,
    service_account: String,
    addresses: Vec<String>,
    ports: Vec<WorkloadPort>,
    node_name: Option<String>,
    host_network: bool,
    ready: bool,
    /// `status.phase` is `Succeeded` or `Failed`: the Pod released its IPs.
    terminal: bool,
    node_waypoint_proxy: bool,
}

#[derive(Debug)]
struct CoreEndpointSlice {
    service_key: K8sServiceKey,
    /// Whether this slice backs a core Service or an MCS ServiceImport.
    backend_kind: EndpointSliceBackendKind,
    /// The core Service its `kubernetes.io/service-name` label names, even
    /// when the MCS label makes `backend_kind` a ServiceImport: kube-proxy and
    /// CoreDNS map a slice to a Service by that label alone, so the
    /// EndpointSlice attribution guard must too (issue #6108).
    guarded_service_key: Option<K8sServiceKey>,
    /// `metadata.name`, for translation warnings.
    name: String,
    /// `endpointslice.kubernetes.io/managed-by` names a controller other than
    /// Kubernetes' own EndpointSlice controllers. KEP-1645 has the MCS
    /// controller mark every imported slice it manages this way (issue #6123).
    managed_by_mcs_controller: bool,
    /// ServiceImport expansion may use this slice; set only by
    /// [`verify_service_import_endpoint_slices`] (issue #6123).
    import_admitted: bool,
    /// Addresses of this slice ServiceImport expansion refuses; set by
    /// [`verify_service_import_endpoint_slices`].
    refused_import_addresses: HashSet<String>,
    ports: Vec<CoreEndpointSlicePort>,
    endpoints: Vec<CoreEndpoint>,
}

/// The `managed-by` label of an EndpointSlice.
const ENDPOINT_SLICE_MANAGED_BY_LABEL: &str = "endpointslice.kubernetes.io/managed-by";

/// The `managed-by` values of Kubernetes' own EndpointSlice and EndpointSlice
/// mirroring controllers. Neither manages an MCS-imported slice.
const KUBERNETES_ENDPOINT_SLICE_MANAGERS: [&str; 2] = [
    "endpointslice-controller.k8s.io",
    "endpointslicemirroring-controller.k8s.io",
];

/// Whether an EndpointSlice `managed-by` value names a controller other than
/// Kubernetes' own EndpointSlice controllers.
fn endpoint_slice_manager_is_mcs_controller(manager: &str) -> bool {
    !manager.is_empty() && !KUBERNETES_ENDPOINT_SLICE_MANAGERS.contains(&manager)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointSliceBackendKind {
    Service,
    ServiceImport,
}

#[derive(Debug)]
struct CoreEndpointSlicePort {
    name: Option<String>,
    port: Option<u16>,
    /// `protocol` is TCP (the Kubernetes default when omitted).
    tcp: bool,
}

#[derive(Debug)]
struct CoreEndpoint {
    pod_key: Option<PodKey>,
    addresses: Vec<String>,
    ready: bool,
    /// `conditions.ready` and `conditions.serving` are both explicitly
    /// `false`; see [`endpoint_is_out_of_service`].
    out_of_service: bool,
    /// `conditions.terminating` is explicitly `true` and `conditions.ready`
    /// explicitly `false`; see [`endpoint_is_terminating`].
    terminating: bool,
    node_name: Option<String>,
}

#[derive(Debug, Clone)]
struct CoreNodeWaypointPod {
    address: String,
    hbone_port: u16,
    spiffe_id: SpiffeId,
}

/// Last Ready NodeWaypoint endpoint observed per Kubernetes node.
///
/// Destination `Workload.node_waypoint` is derived from trusted host-network
/// proxy pods that are Ready *now*. A rolling DaemonSet restart withdraws that
/// Ready set without advancing the Kubernetes mesh revision watermark, so the
/// CP would otherwise publish a metadata-stripped snapshot and then retain it.
///
/// Retention is node-scoped. Restore a node's last Ready endpoint only when
/// the current snapshot still contains a trusted NodeWaypoint pod on that
/// same node that is not Ready or is terminating — explicit evidence the
/// DaemonSet is replacing the proxy there. Another node's trusted pod cannot
/// retain a withdrawn node. A node with no trusted waypoint object is a
/// deliberate per-node withdrawal: that remembered endpoint is dropped and
/// destination metadata is cleared. A newly Ready same-node endpoint replaces
/// the retained one. Fail-closed identity pinning is unchanged: only a
/// previously Ready trusted endpoint (already admitted with a trusted SVID)
/// can be restored.
#[derive(Clone, Default)]
pub struct NodeWaypointInventory {
    inner: Arc<Mutex<HashMap<String, CoreNodeWaypointPod>>>,
}

impl std::fmt::Debug for NodeWaypointInventory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let nodes = self.lock().len();
        f.debug_struct("NodeWaypointInventory")
            .field("nodes", &nodes)
            .finish()
    }
}

impl NodeWaypointInventory {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, CoreNodeWaypointPod>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn remember(&self, node_name: String, waypoint: CoreNodeWaypointPod) {
        self.lock().insert(node_name, waypoint);
    }

    /// Restore last Ready endpoints only for nodes that have a trusted
    /// not-Ready or terminating replacement in this snapshot, and drop
    /// remembered endpoints for nodes without either a live endpoint or that
    /// narrow replacement evidence.
    ///
    /// `replacement_nodes` is the set of `spec.nodeName` values on trusted
    /// not-Ready or terminating waypoint pods. A Ready pod with valid endpoint
    /// material already populated `dest` during collect. A Ready pod without
    /// valid endpoint material is not replacement evidence and must withdraw
    /// remembered metadata rather than republishing stale identity.
    fn apply_to(
        &self,
        dest: &mut HashMap<String, CoreNodeWaypointPod>,
        replacement_nodes: &HashSet<String>,
    ) {
        let mut guard = self.lock();
        guard.retain(|node, _| dest.contains_key(node) || replacement_nodes.contains(node));
        for node in replacement_nodes {
            if let Some(waypoint) = guard.get(node) {
                dest.entry(node.clone()).or_insert_with(|| waypoint.clone());
            }
        }
    }
}

/// How long a Pod's IP claim outlives the Pod in EndpointSlice attribution
/// (issue #6108).
///
/// The Pod and EndpointSlice watches are not snapshotted together. A Pod
/// leaves the API, and the Pod store, before the EndpointSlice controller
/// drops its terminating endpoint, and that lag grows under load or with
/// `--endpoint-updates-batch-period`. A reconcile in that gap would see an
/// endpoint no Pod claims and refuse the whole Service backend.
pub const POD_CLAIM_GRACE_WINDOW: Duration = Duration::from_secs(60);

/// Pod IP claims of the Pods observed now and of those that left the Pod
/// inventory within the last [`POD_CLAIM_GRACE_WINDOW`], carried across
/// reconciles like [`NodeWaypointInventory`].
///
/// EndpointSlice attribution consults it only for an IP no Pod observed now
/// claims, and for a `targetRef` naming a Pod that is no longer observed or no
/// longer reports the address. A current claim always wins: an IP reused by an
/// observed Pod of another namespace is that namespace's. While the Pod watch
/// scope covers every namespace it is consulted for every endpoint. With a
/// restricted scope an IP reused by a Pod outside the scope would still look
/// like the old Pod's, so it is consulted only for an endpoint reporting
/// `terminating: true` with an explicit `ready: false`: the EndpointSlice
/// controller marks a Pod's endpoint that way before the Pod leaves the API,
/// and nothing but kube-proxy's no-ready-endpoint fallback dials one. A
/// claim's window starts at the first refresh that no longer observes it,
/// however long ago the Pod was last observed. Memory is bounded by the Pods
/// observed now plus those that left within the window; every refresh prunes
/// the expired claims.
#[derive(Clone)]
pub struct PodClaimInventory {
    grace: Duration,
    inner: Arc<Mutex<RecentPodClaims>>,
}

impl Default for PodClaimInventory {
    fn default() -> Self {
        Self::with_grace_window(POD_CLAIM_GRACE_WINDOW)
    }
}

impl std::fmt::Debug for PodClaimInventory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("PodClaimInventory");
        debug.field("grace", &self.grace);
        // `try_lock`: formatting must never wait on, or deadlock against, an
        // EndpointSlice attribution pass holding the lock.
        if let Ok(claims) = self.inner.try_lock() {
            debug
                .field("ips", &claims.ip_namespaces.len())
                .field("pods", &claims.pod_addresses.len());
        }
        debug.finish()
    }
}

impl PodClaimInventory {
    /// An empty inventory with the [`POD_CLAIM_GRACE_WINDOW`] grace window.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty inventory whose claims outlive their Pods by `grace`.
    pub fn with_grace_window(grace: Duration) -> Self {
        Self {
            grace,
            inner: Arc::new(Mutex::new(RecentPodClaims::default())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RecentPodClaims> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// The claims a [`PodClaimInventory`] remembers. Each is `None` while the
/// latest refresh observed it, or the time of the first refresh that no longer
/// did, from which its grace window counts.
#[derive(Debug, Default)]
struct RecentPodClaims {
    /// `ip → namespace → gone since`, from non-host-network Pods, exactly the
    /// claims [`CoreState::pod_ip_namespaces`] records.
    ip_namespaces: HashMap<IpAddr, HashMap<String, Option<Instant>>>,
    /// `pod → ip → gone since`, from every Pod, host-network included, for
    /// `targetRef` checks.
    pod_addresses: HashMap<PodKey, HashMap<IpAddr, Option<Instant>>>,
}

impl RecentPodClaims {
    /// Record every non-terminal Pod observed now, start the grace window of
    /// every claim it no longer observes, then drop claims gone `grace` or
    /// longer.
    fn refresh(&mut self, pods: &HashMap<PodKey, CorePod>, now: Instant, grace: Duration) {
        // Mark every claim gone; re-observing it below clears the mark, so
        // only a claim missing now starts (or keeps) its countdown.
        for namespaces in self.ip_namespaces.values_mut() {
            for gone_since in namespaces.values_mut() {
                gone_since.get_or_insert(now);
            }
        }
        for addresses in self.pod_addresses.values_mut() {
            for gone_since in addresses.values_mut() {
                gone_since.get_or_insert(now);
            }
        }
        for (key, pod) in pods {
            if pod.terminal {
                continue;
            }
            for address in &pod.addresses {
                let Some(ip) = parse_endpoint_ip(address) else {
                    continue;
                };
                match self.pod_addresses.get_mut(key) {
                    Some(addresses) => {
                        addresses.insert(ip, None);
                    }
                    None => {
                        self.pod_addresses
                            .insert(key.clone(), HashMap::from([(ip, None)]));
                    }
                }
                if !pod.host_network {
                    let namespaces = self.ip_namespaces.entry(ip).or_default();
                    match namespaces.get_mut(&pod.namespace) {
                        Some(gone_since) => *gone_since = None,
                        None => {
                            namespaces.insert(pod.namespace.clone(), None);
                        }
                    }
                }
            }
        }
        let live = |gone_since: Option<Instant>| {
            gone_since.is_none_or(|gone| now.saturating_duration_since(gone) < grace)
        };
        self.ip_namespaces.retain(|_, namespaces| {
            namespaces.retain(|_, gone_since| live(*gone_since));
            !namespaces.is_empty()
        });
        self.pod_addresses.retain(|_, addresses| {
            addresses.retain(|_, gone_since| live(*gone_since));
            !addresses.is_empty()
        });
    }
}

#[derive(Debug)]
struct CoreAutoWorkload {
    pod_key: PodKey,
    workload: Workload,
}

pub(super) fn is_core_resource_kind(kind: &str) -> bool {
    matches!(
        kind,
        "Pod" | "Service" | "EndpointSlice" | "Node" | "Namespace" | "Secret" | "ConfigMap"
    )
}

pub(super) fn is_cluster_scoped_core_resource_kind(kind: &str) -> bool {
    matches!(kind, "Node" | "Namespace")
}

pub(super) fn collect(
    acc: &mut K8sAccumulator,
    object: &K8sObject,
) -> Result<(), K8sTranslateError> {
    match object.kind.as_str() {
        "Service" => collect_service(acc, object),
        "Secret" => {
            collect_secret(acc, object);
            Ok(())
        }
        "ConfigMap" => {
            collect_configmap(acc, object);
            Ok(())
        }
        "Pod" => {
            collect_pod(acc, object);
            Ok(())
        }
        "EndpointSlice" => {
            collect_endpoint_slice(acc, object);
            Ok(())
        }
        "Node" => {
            collect_node(acc, object);
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The Pods a pass refuses because no workload identity can be derived for them,
/// each with its error. One Pod can back several Services.
#[derive(Default)]
struct RefusedPods(BTreeMap<PodKey, K8sTranslateError>);

impl RefusedPods {
    fn record(&mut self, pod: PodKey, error: K8sTranslateError) {
        self.0.entry(pod).or_insert(error);
    }

    /// The refusals by exact object, in the order of `objects`.
    fn into_refusals(mut self, objects: &[&K8sObject]) -> Vec<ObjectRefusal> {
        if self.0.is_empty() {
            return Vec::new();
        }
        objects
            .iter()
            .filter(|object| object.kind == "Pod")
            .filter_map(|object| {
                let pod = PodKey::new(
                    object.metadata.namespace.as_str(),
                    object.metadata.name.as_str(),
                )?;
                let error = self.0.remove(&pod)?;
                Some(ObjectRefusal::new(object, error))
            })
            .collect()
    }
}

/// Publish the Pod-derived mesh inventory. Returns the Pods to refuse, every
/// one of them, in which case the pass is discarded.
pub(super) fn finalize(acc: &mut K8sAccumulator, objects: &[&K8sObject]) -> Vec<ObjectRefusal> {
    let replacement_nodes = node_waypoint_replacement_nodes(acc);
    acc.options
        .node_waypoint_inventory
        .apply_to(&mut acc.core.node_waypoints_by_node, &replacement_nodes);

    let mut service_keys: Vec<K8sServiceKey> = acc.core.services.keys().cloned().collect();
    service_keys.sort();

    let mut workload_refs_by_service: HashMap<K8sServiceKey, Vec<String>> = HashMap::new();
    for workload in &acc.mesh.workloads {
        if let Some(key) = K8sServiceKey::new(
            workload.attached_service_namespace().to_string(),
            workload.service_name.clone(),
        ) {
            // Keep duplicate SPIFFE IDs: replicated pods can share one service
            // account identity while still requiring distinct WorkloadRefs.
            // Cross-namespace WorkloadEntry attachments resolve against the
            // stamped service_namespace (authoritative Service identity).
            workload_refs_by_service
                .entry(key)
                .or_default()
                .push(workload.spiffe_id.as_str().to_string());
        }
    }

    let mut service_backed_pod_keys = BTreeSet::new();
    let mut refused_pods = RefusedPods::default();

    for key in service_keys {
        if acc.explicit_service_entries.contains(&key) {
            continue;
        }

        let Some(service) = acc.core.services.get(&key) else {
            continue;
        };
        let mut workload_ref_strings = workload_refs_by_service.remove(&key).unwrap_or_default();
        let mut refused = RefusedWorkloadAddresses::default();

        if !acc.explicit_workload_services.contains(&key) {
            let auto_workloads = auto_workloads_for_service(
                acc,
                &key,
                acc.core
                    .endpoint_slice_positions(&key, EndpointSliceBackendKind::Service),
                &mut refused,
                &mut refused_pods,
            );
            for auto in auto_workloads {
                service_backed_pod_keys.insert(auto.pod_key);
                workload_ref_strings.push(auto.workload.spiffe_id.as_str().to_string());
                acc.mesh.workloads.push(auto.workload);
            }
        }

        let workloads = workload_ref_strings
            .into_iter()
            .filter_map(|spiffe| SpiffeId::new(spiffe).ok())
            .map(|spiffe_id| WorkloadRef { spiffe_id })
            .collect();

        acc.mesh.services.push(MeshService {
            name: key.name.clone(),
            namespace: key.namespace.clone(),
            ports: service.ports.clone(),
            workloads,
            protocol_overrides: HashMap::new(),
            cluster_ips: service.cluster_ips.clone(),
            uid: (!service.uid.is_empty()).then(|| service.uid.clone()),
            allow_path_parameters: service.allow_path_parameters,
        });
        if let Some(warning) = refused.warning(&key) {
            acc.push_warning_once(warning);
        }
    }

    add_identity_only_workloads(acc, &service_backed_pod_keys, &mut refused_pods);
    refused_pods.into_refusals(objects)
}

/// Write a two-label ServiceEntry host that is a Service of another namespace
/// (`payments.bank`) out as the Service's full name.
///
/// The short form looks like an external host such as `example.com`, and a data
/// plane sees only the Services its own slice carries, so it could not tell the
/// two apart. The Service inventory is complete here. Afterwards the host
/// follows the rules for Service names: the mesh DNS proxy answers it only from
/// the Service's namespace (`service_entry_dns_audience`). An entry in the mesh
/// root namespace may answer for any name and keeps its hosts.
pub(super) fn qualify_foreign_service_hosts(acc: &mut K8sAccumulator) {
    let cluster_domain = acc.options.cluster_domain.trim().trim_matches('.');
    let suffix = if cluster_domain.is_empty() {
        ".svc".to_string()
    } else {
        format!(".svc.{}", cluster_domain.to_ascii_lowercase())
    };
    let mut entries = std::mem::take(&mut acc.mesh.service_entries);
    for entry in &mut entries {
        if entry.namespace == acc.mesh.istio_root_namespace {
            continue;
        }
        let mut qualified = false;
        for host in &mut entry.hosts {
            let name = host.trim().trim_end_matches('.').to_ascii_lowercase();
            let Some((service, namespace)) = name.split_once('.') else {
                continue;
            };
            if namespace != entry.namespace && acc.service_exists(namespace, service) {
                *host = format!("{name}{suffix}");
                qualified = true;
            }
        }
        if qualified {
            let mut listed = HashSet::new();
            entry
                .hosts
                .retain(|host| listed.insert(host.to_ascii_lowercase()));
        }
    }
    acc.mesh.service_entries = entries;
}

/// Resolve every `ServiceEntry` carrying a `workload_selector` into concrete
/// `endpoints[]` selected from matching ready, non-terminal Kubernetes Pods in
/// `acc.core.pods` and matching Istio `WorkloadEntry` objects in
/// `acc.mesh.workloads`, scoped strictly to the `ServiceEntry`'s namespace.
pub(super) fn resolve_service_entry_workload_selectors(acc: &mut K8sAccumulator) {
    use crate::modes::mesh::config::{
        Resolution, SelectedWorkloadEndpointInput, apply_resolved_service_entry_endpoints,
        build_service_entry_endpoints_for_workload,
    };

    if !acc
        .mesh
        .service_entries
        .iter()
        .any(|se| se.workload_selector.is_some())
    {
        return;
    }

    let mut pod_keys: Vec<PodKey> = acc.core.pods.keys().cloned().collect();
    pod_keys.sort();

    let mut warnings = Vec::new();
    for entry in &mut acc.mesh.service_entries {
        let Some(selector) = entry.workload_selector.take() else {
            continue;
        };
        if !entry.endpoints.is_empty() {
            warnings.push(format!(
                "Deprecated: ServiceEntry {:?}/{:?} specifies both spec.workloadSelector and \
                 explicit spec.endpoints[]; keeping explicit endpoints[] as authoritative and \
                 ignoring workloadSelector (remove one before the next major release)",
                entry.namespace, entry.name
            ));
            continue;
        }
        if entry.resolution != Resolution::Static {
            warnings.push(format!(
                "ServiceEntry {:?}/{:?} declares spec.workloadSelector with resolution {:?}; \
                 endpoint selection currently applies only to resolution: STATIC (no workload \
                 endpoints were selected)",
                entry.namespace, entry.name, entry.resolution
            ));
            continue;
        }
        if selector.labels.is_empty() {
            warnings.push(format!(
                "ServiceEntry {:?}/{:?} declares an empty spec.workloadSelector.labels; \
                 selecting no endpoints (fail-closed)",
                entry.namespace, entry.name
            ));
            continue;
        }
        let mut selected = Vec::new();
        let mut refused_pod_ips = 0usize;
        let mut skipped_non_ip_workloads = 0usize;

        // 1. Matching ready, non-terminal Kubernetes Pods in the same namespace.
        for pod_key in &pod_keys {
            let Some(pod) = acc.core.pods.get(pod_key) else {
                continue;
            };
            if pod.namespace != entry.namespace
                || !pod.ready
                || pod.terminal
                || pod.node_waypoint_proxy
                || pod.addresses.is_empty()
            {
                continue;
            }
            if !selector
                .labels
                .iter()
                .all(|(k, v)| pod.labels.get(k) == Some(v))
            {
                continue;
            }
            let mut valid_addresses = Vec::with_capacity(pod.addresses.len());
            for addr in &pod.addresses {
                match attachable_workload_address(&acc.core, pod, addr) {
                    Ok((_, own_addr)) => valid_addresses.push(own_addr.to_string()),
                    Err(_) => refused_pod_ips += 1,
                }
            }
            if !valid_addresses.is_empty() {
                let locality = nonempty_node_name(pod.node_name.as_deref())
                    .and_then(|node| acc.core.node_localities.get(node).map(String::as_str));
                let (eps, non_ip) = build_service_entry_endpoints_for_workload(
                    &entry.ports,
                    &SelectedWorkloadEndpointInput {
                        addresses: &valid_addresses,
                        ports: &pod.ports,
                        labels: &pod.labels,
                        network: None,
                        weight: None,
                        locality,
                        allow_unknown_port_protocol: false,
                    },
                );
                skipped_non_ip_workloads += non_ip;
                selected.extend(eps);
            }
        }

        // 2. Matching Istio `WorkloadEntry` workloads in the same namespace.
        for workload in &acc.mesh.workloads {
            if workload.pod_uid.is_some()
                || workload.namespace != entry.namespace
                || workload.weight == Some(0)
                || workload.addresses.is_empty()
            {
                continue;
            }
            if !selector
                .labels
                .iter()
                .all(|(k, v)| workload.selector.labels.get(k) == Some(v))
            {
                continue;
            }
            let (eps, non_ip) = build_service_entry_endpoints_for_workload(
                &entry.ports,
                &SelectedWorkloadEndpointInput {
                    addresses: &workload.addresses,
                    ports: &workload.ports,
                    labels: &workload.selector.labels,
                    network: workload.network.as_deref(),
                    weight: workload.weight,
                    locality: workload.locality.as_deref(),
                    allow_unknown_port_protocol: true,
                },
            );
            skipped_non_ip_workloads += non_ip;
            selected.extend(eps);
        }

        apply_resolved_service_entry_endpoints(entry, selected);

        if refused_pod_ips > 0 {
            warnings.push(format!(
                "ServiceEntry {:?}/{:?} workloadSelector skipped {refused_pod_ips} pod address(es) refused by workload IP ownership/backend checks",
                entry.namespace, entry.name
            ));
        }
        if skipped_non_ip_workloads > 0 {
            warnings.push(format!(
                "ServiceEntry {:?}/{:?} STATIC workloadSelector skipped {skipped_non_ip_workloads} non-IP workload address(es)",
                entry.namespace, entry.name
            ));
        }
    }

    for warning in warnings {
        acc.push_warning_once(warning);
    }
}

/// True when the Service declares the Kubernetes headless sentinel.
fn service_spec_is_headless(spec: &Value) -> bool {
    let cluster_ips = spec.get("clusterIPs").and_then(Value::as_array);
    let plural_is_headless = cluster_ips
        .is_some_and(|ips| matches!(ips.as_slice(), [only] if only.as_str() == Some("None")));

    match string_field(spec, "clusterIP") {
        // Canonical objects carry both fields. If the plural field is present,
        // require its exact singleton sentinel too; a mixed sentinel/VIP list
        // is malformed and must keep the safer Service-port fallback.
        Some("None") => cluster_ips.is_none() || plural_is_headless,
        Some(_) => false,
        // Accept the equivalent plural-only shape used by older fixtures, but
        // only when it is the exact singleton sentinel.
        None => plural_is_headless,
    }
}

fn collect_service(acc: &mut K8sAccumulator, object: &K8sObject) -> Result<(), K8sTranslateError> {
    let Some(key) = K8sServiceKey::new(
        object.metadata.namespace.clone(),
        object.metadata.name.clone(),
    ) else {
        return Ok(());
    };
    let ports = object
        .spec
        .get("ports")
        .and_then(Value::as_array)
        .map(|ports| ports.as_slice())
        .unwrap_or(&[]);
    let mut service_ports = Vec::new();
    let mut port_is_tcp = Vec::new();
    for port_entry in ports {
        let Some(raw_port) = port_entry.get("port").and_then(Value::as_u64) else {
            continue;
        };
        let port = port_from_u64(object, raw_port, "Service.spec.ports[].port")?;
        let name = string_field(port_entry, "name").map(ToOwned::to_owned);
        let protocol = service_app_protocol(port_entry, name.as_deref());
        // `targetPort` is IntOrString: a numeric container port or a named one.
        let target_port = match port_entry.get("targetPort") {
            Some(Value::Number(n)) => n
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .map(ServiceTargetPort::Number),
            Some(Value::String(s)) if !s.is_empty() => Some(ServiceTargetPort::Name(s.clone())),
            _ => None,
        };
        service_ports.push(ServicePort {
            port,
            protocol,
            name,
            target_port,
        });
        port_is_tcp.push(l4_protocol_is_tcp(port_entry));
    }
    // Ports that share one number and L4 transport (e.g. `3868/TCP` plus
    // `3868/SCTP`, which has no mesh transport model) would share one
    // cross-cluster east-west SNI alias. The Service still translates in full;
    // the east-west materializers skip only that port for cross-cluster routing
    // (with a rate-limited warning), exactly as for native/file/xDS sources.
    // `spec.clusterIPs` carries the dual-stack VIP list; older objects may
    // only have the singular `spec.clusterIP`. Headless services declare the
    // literal string "None" — skip it (and empties): an absent VIP list means
    // "not raw-TCP-egress routable", never an invalid address.
    let mut cluster_ips: Vec<String> = object
        .spec
        .get("clusterIPs")
        .and_then(Value::as_array)
        .map(|ips| {
            ips.iter()
                .filter_map(Value::as_str)
                .filter(|ip| !ip.is_empty() && *ip != "None")
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if cluster_ips.is_empty()
        && let Some(ip) = string_field(&object.spec, "clusterIP")
        && !ip.is_empty()
        && ip != "None"
    {
        cluster_ips.push(ip.to_owned());
    }
    acc.core.services.insert(
        key,
        CoreService {
            ports: service_ports,
            port_is_tcp,
            node_local_internal_traffic: string_field(&object.spec, "internalTrafficPolicy")
                .is_some_and(|policy| policy.eq_ignore_ascii_case("Local")),
            has_selector: super::backend_ref::service_object_has_selector(object),
            is_headless: service_spec_is_headless(&object.spec),
            cluster_ips,
            uid: object.metadata.uid.clone(),
            allow_path_parameters: service_allows_path_parameters(object),
        },
    );
    Ok(())
}

fn collect_pod(acc: &mut K8sAccumulator, object: &K8sObject) {
    let Some(key) = PodKey::new(
        object.metadata.namespace.clone(),
        object.metadata.name.clone(),
    ) else {
        return;
    };
    let addresses = pod_addresses(object);
    let mut pod = CorePod {
        namespace: object.metadata.namespace.clone(),
        name: object.metadata.name.clone(),
        uid: object.metadata.uid.clone(),
        labels: object.metadata.labels.clone(),
        annotations: object.metadata.annotations.clone(),
        service_account: pod_service_account(object).to_string(),
        addresses,
        ports: pod_ports(object),
        node_name: object_node_name(object).map(ToOwned::to_owned),
        host_network: pod_host_network(object),
        ready: pod_is_ready(object),
        terminal: pod_phase_is_terminal(object),
        node_waypoint_proxy: false,
    };
    // Mark every trusted NodeWaypoint proxy pod, including not-Ready and
    // terminating replacements. That per-node presence is the only evidence
    // that may restore this node's last Ready endpoint during a rolling
    // restart; a missing object on this node is a withdrawal.
    if trusted_node_waypoint_pod_object(&acc.options, object) {
        pod.node_waypoint_proxy = true;
    }
    // A host-network Pod reports its node's IP, and a Succeeded/Failed Pod has
    // released its IP for reuse; neither proves the IP belongs to the Pod's
    // namespace.
    if !pod.host_network && !pod.terminal {
        for address in &pod.addresses {
            let Some(ip) = parse_endpoint_ip(address) else {
                continue;
            };
            acc.core
                .pod_ip_namespaces
                .entry(ip)
                .or_default()
                .insert(pod.namespace.clone());
            match acc.core.sole_pod_by_ip.get_mut(&ip) {
                Some(claimant) => {
                    if claimant.as_ref().is_some_and(|claimant| *claimant != key) {
                        tracing::debug!(
                            ip = %ip,
                            "Kubernetes pod IP is reported by several pods; it identifies none"
                        );
                        *claimant = None;
                    }
                }
                None => {
                    acc.core.sole_pod_by_ip.insert(ip, Some(key.clone()));
                }
            }
        }
    }
    if let Some((node_name, address)) = node_waypoint_pod_candidate(acc, object, &pod) {
        pod.node_waypoint_proxy = true;
        if let Some(node_waypoint) = node_waypoint_pod_endpoint(object, &pod, address) {
            acc.options
                .node_waypoint_inventory
                .remember(node_name.clone(), node_waypoint.clone());
            acc.core
                .node_waypoints_by_node
                .insert(node_name, node_waypoint);
        }
    }
    acc.core.pods.insert(key, pod);
}

fn collect_endpoint_slice(acc: &mut K8sAccumulator, object: &K8sObject) {
    let service_label = object
        .metadata
        .labels
        .get("kubernetes.io/service-name")
        .cloned()
        .or_else(|| string_field(&object.spec, "serviceName").map(ToOwned::to_owned))
        .filter(|name| !name.is_empty());
    // Prefer the MCS ServiceImport label when both are present so an import's
    // derived slices are never mistaken for a same-named local Service.
    let (service_name, backend_kind) = if let Some(name) = object
        .metadata
        .labels
        .get("multicluster.kubernetes.io/service-name")
        .cloned()
        .filter(|name| !name.is_empty())
    {
        (name, EndpointSliceBackendKind::ServiceImport)
    } else if let Some(name) = service_label.clone() {
        (name, EndpointSliceBackendKind::Service)
    } else {
        return;
    };
    let Some(service_key) = K8sServiceKey::new(object.metadata.namespace.clone(), service_name)
    else {
        return;
    };
    let guarded_service_key =
        service_label.and_then(|name| K8sServiceKey::new(object.metadata.namespace.clone(), name));
    let managed_by_mcs_controller = object
        .metadata
        .labels
        .get(ENDPOINT_SLICE_MANAGED_BY_LABEL)
        .map(String::as_str)
        .is_some_and(endpoint_slice_manager_is_mcs_controller);

    let ports = object
        .spec
        .get("ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|port| {
            let tcp = l4_protocol_is_tcp(port);
            let name = string_field(port, "name")
                .filter(|name| !name.is_empty())
                .map(ToOwned::to_owned);
            let port = port
                .get("port")
                .and_then(Value::as_u64)
                .filter(|port| *port != 0 && *port <= u16::MAX as u64)
                .map(|port| port as u16);
            if name.is_none() && port.is_none() {
                None
            } else {
                Some(CoreEndpointSlicePort { name, port, tcp })
            }
        })
        .collect();

    let endpoints = object
        .spec
        .get("endpoints")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|endpoint| {
            let pod_key = endpoint.get("targetRef").and_then(|target| {
                if string_field(target, "kind").unwrap_or("Pod") != "Pod" {
                    return None;
                }
                let namespace = string_field(target, "namespace").unwrap_or(&service_key.namespace);
                let name = string_field(target, "name")?;
                PodKey::new(namespace.to_string(), name.to_string())
            });
            CoreEndpoint {
                pod_key,
                addresses: string_array_from_value(endpoint, "addresses"),
                ready: crate::util::endpointslice::endpoint_slice_endpoint_is_ready(endpoint),
                out_of_service: endpoint_is_out_of_service(endpoint),
                terminating: endpoint_is_terminating(endpoint),
                node_name: nonempty_node_name(string_field(endpoint, "nodeName"))
                    .map(ToOwned::to_owned),
            }
        })
        .collect();

    acc.core.push_endpoint_slice(CoreEndpointSlice {
        service_key,
        backend_kind,
        guarded_service_key,
        name: object.metadata.name.clone(),
        managed_by_mcs_controller,
        import_admitted: false,
        refused_import_addresses: HashSet::new(),
        ports,
        endpoints,
    });
}

pub(super) fn secret_is_valid_tls_certificate(
    acc: &K8sAccumulator,
    namespace: &str,
    name: &str,
) -> bool {
    K8sServiceKey::new(namespace.to_string(), name.to_string())
        .and_then(|key| acc.core.secrets.get(&key))
        .is_some_and(|secret| secret.valid_tls_certificate)
}

pub(super) fn secret_tls_material_digest<'a>(
    acc: &'a K8sAccumulator,
    namespace: &str,
    name: &str,
) -> Option<&'a str> {
    K8sServiceKey::new(namespace.to_string(), name.to_string())
        .and_then(|key| acc.core.secrets.get(&key))
        .and_then(|secret| secret.tls_material_digest.as_deref())
}

pub(super) fn secret_ca_bundle_digest<'a>(
    acc: &'a K8sAccumulator,
    namespace: &str,
    name: &str,
) -> Option<&'a str> {
    K8sServiceKey::new(namespace.to_string(), name.to_string())
        .and_then(|key| acc.core.secrets.get(&key))
        .and_then(|secret| secret.ca_bundle_digest.as_deref())
}

pub(super) fn configmap_ca_bundle_pem<'a>(
    acc: &'a K8sAccumulator,
    namespace: &str,
    name: &str,
) -> Option<&'a str> {
    K8sServiceKey::new(namespace.to_string(), name.to_string())
        .and_then(|key| acc.core.configmaps.get(&key))
        .and_then(|configmap| configmap.ca_bundle_pem.as_deref())
}

fn collect_secret(acc: &mut K8sAccumulator, object: &K8sObject) {
    let Some(key) = K8sServiceKey::new(
        object.metadata.namespace.clone(),
        object.metadata.name.clone(),
    ) else {
        return;
    };
    let valid_tls_certificate = secret_object_is_valid_tls_certificate(object);
    acc.core.secrets.insert(
        key,
        CoreSecret {
            valid_tls_certificate,
            tls_material_digest: valid_tls_certificate
                .then(|| secret_tls_material_digest_for_object(object))
                .flatten(),
            ca_bundle_digest: secret_ca_bundle_digest_for_object(object),
        },
    );
}

fn collect_configmap(acc: &mut K8sAccumulator, object: &K8sObject) {
    let Some(key) = K8sServiceKey::new(
        object.metadata.namespace.clone(),
        object.metadata.name.clone(),
    ) else {
        return;
    };
    let ca_bundle_pem = configmap_ca_bundle_pem_for_object(object);
    acc.core
        .configmaps
        .insert(key, CoreConfigMap { ca_bundle_pem });
}

fn secret_tls_material_digest_for_object(secret: &K8sObject) -> Option<String> {
    let data = secret.spec.get("data").and_then(Value::as_object)?;
    let cert = data.get("tls.crt").and_then(Value::as_str)?;
    let key = data.get("tls.key").and_then(Value::as_str)?;
    // One definition shared with the data plane, which checks the material it
    // reads against this digest before it may retain it.
    Some(crate::tls::multi_cert::tls_secret_material_digest(
        cert, key,
    ))
}

fn secret_ca_bundle_digest_for_object(secret: &K8sObject) -> Option<String> {
    let data = secret.spec.get("data").and_then(Value::as_object)?;
    let ca = data.get("ca.crt").and_then(Value::as_str)?;
    let _ = secret_data_decodes_to_certificate_chain(ca)?;
    let mut digest = Sha256::new();
    digest.update(ca.as_bytes());
    Some(hex::encode(digest.finalize()))
}

/// Maximum admitted inline ConfigMap CA bundle size for BackendTLSPolicy.
const MAX_CONFIGMAP_CA_BUNDLE_BYTES: usize = 256 * 1024;

fn configmap_ca_bundle_pem_for_object(configmap: &K8sObject) -> Option<String> {
    if let Some(pem) = configmap
        .spec
        .get("data")
        .and_then(Value::as_object)
        .and_then(|data| data.get("ca.crt"))
        .and_then(Value::as_str)
    {
        return validate_inline_ca_bundle_pem(pem).map(str::to_string);
    }

    let encoded = configmap
        .spec
        .get("binaryData")
        .and_then(Value::as_object)
        .and_then(|data| data.get("ca.crt"))
        .and_then(Value::as_str)?;
    use base64::Engine as _;
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return None;
    };
    if bytes.len() > MAX_CONFIGMAP_CA_BUNDLE_BYTES {
        return None;
    }
    let Ok(pem) = String::from_utf8(bytes) else {
        return None;
    };
    // Validate against a borrow, then hand back the owned bundle. `.map(|_| pem)`
    // would move `pem` into the closure while the validation borrow is still
    // live (E0505), and cloning just to satisfy the borrow checker would copy
    // the whole bundle on every ConfigMap read.
    validate_inline_ca_bundle_pem(&pem)?;
    Some(pem)
}

fn validate_inline_ca_bundle_pem(pem: &str) -> Option<&str> {
    if pem.len() > MAX_CONFIGMAP_CA_BUNDLE_BYTES {
        return None;
    }
    if !pem.contains("-----BEGIN CERTIFICATE-----") {
        return None;
    }
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    (!certs.is_empty()).then_some(pem)
}

pub(crate) fn secret_object_is_valid_tls_certificate(secret: &K8sObject) -> bool {
    if secret.spec.get("type").and_then(Value::as_str) != Some("kubernetes.io/tls") {
        return false;
    }
    let Some(data) = secret.spec.get("data").and_then(Value::as_object) else {
        return false;
    };
    let Some(cert) = data.get("tls.crt").and_then(Value::as_str) else {
        return false;
    };
    let Some(key) = data.get("tls.key").and_then(Value::as_str) else {
        return false;
    };
    secret_data_decodes_to_valid_tls_pair(cert, key)
}

fn secret_data_decodes_to_valid_tls_pair(cert_value: &str, key_value: &str) -> bool {
    let Some(certs) = secret_data_decodes_to_certificate_chain(cert_value) else {
        return false;
    };
    let Some(key) = secret_data_decodes_to_private_key(key_value) else {
        return false;
    };
    let provider = std::sync::Arc::new(crate::fips::base_crypto_provider());
    rustls::sign::CertifiedKey::from_der(certs, key, &provider).is_ok()
}

fn secret_data_decodes_to_certificate_chain(value: &str) -> Option<Vec<CertificateDer<'static>>> {
    secret_data_decodes_to_bytes(value, |bytes| {
        let certs = CertificateDer::pem_slice_iter(bytes)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        (!certs.is_empty()).then_some(certs)
    })
}

fn secret_data_decodes_to_private_key(value: &str) -> Option<PrivateKeyDer<'static>> {
    secret_data_decodes_to_bytes(value, |bytes| PrivateKeyDer::from_pem_slice(bytes).ok())
}

fn secret_data_decodes_to_bytes<T>(
    value: &str,
    predicate: impl FnOnce(&[u8]) -> Option<T>,
) -> Option<T> {
    use base64::Engine as _;

    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(value) else {
        return None;
    };
    predicate(&bytes)
}

/// Why a Service backendRef produced no EndpointSlice backends, so the caller
/// dials the Service DNS name instead. Used for the session-persistence
/// warning, which names the cause (issues #7835, #7846).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServiceEndpointFallback {
    PodDiscoveryDisabled,
    UnknownService,
    NodeLocalTraffic,
    NamespaceOutsidePodWatch,
    UnattributedEndpoints,
    NoTcpServicePort,
    NoReadyEndpoint,
    TooManyEndpoints,
    TooManyDirectEndpoints,
}

impl ServiceEndpointFallback {
    /// A fixed, value-free description of the cause.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::PodDiscoveryDisabled => "pod discovery is disabled",
            Self::UnknownService => "the Service is not known",
            Self::NodeLocalTraffic => "the Service sets `internalTrafficPolicy: Local`",
            Self::NamespaceOutsidePodWatch => {
                "the Service namespace is outside the Pod watch scope"
            }
            Self::UnattributedEndpoints => {
                "an EndpointSlice endpoint of the Service is not attributed to a Pod of its \
                 namespace"
            }
            Self::NoTcpServicePort => "the Service has no TCP port with the backendRef port",
            Self::NoReadyEndpoint => "no ready EndpointSlice endpoint is known",
            Self::TooManyEndpoints | Self::TooManyDirectEndpoints => {
                "the Service has more ready endpoints than the per-upstream target limit \
                 (`MAX_TARGETS_PER_UPSTREAM`, 1000)"
            }
        }
    }
}

/// Ready EndpointSlice backends for a Gateway API Service backendRef, or the
/// reason an empty expansion fell back to the Service DNS name (or refused an
/// oversized direct expansion).
///
/// Selector-less and headless Services always expand. A selector-backed
/// ClusterIP Service is normally dialed through its Service DNS name so
/// kube-proxy picks the Pod; it expands onto its Pods only when
/// `pin_cluster_ip_endpoints` is set, which the caller does for a rule that
/// carries session persistence (issues #7835, #7846): a binding to the Service
/// VIP pins nothing, because kube-proxy chooses a Pod per connection. That
/// expansion additionally requires the Service's namespace to be inside the
/// Pod watch scope and the EndpointSlice guard to hold no finding for the
/// Service, so every dialed address is an attributed Pod of its namespace.
pub(super) fn service_endpoint_expansion(
    acc: &K8sAccumulator,
    namespace: &str,
    service_name: &str,
    service_port: u16,
    weight: u32,
    pin_cluster_ip_endpoints: bool,
) -> Result<Vec<RouteBackend>, ServiceEndpointFallback> {
    if !acc.options.pod_discovery_enabled {
        return Err(ServiceEndpointFallback::PodDiscoveryDisabled);
    }
    let Some(service_key) = K8sServiceKey::new(namespace.to_string(), service_name.to_string())
    else {
        return Err(ServiceEndpointFallback::UnknownService);
    };
    let Some(service) = acc.core.services.get(&service_key) else {
        return Err(ServiceEndpointFallback::UnknownService);
    };
    let pinned_cluster_ip = service.has_selector && !service.cluster_ips.is_empty();
    if pinned_cluster_ip {
        if !pin_cluster_ip_endpoints {
            // Not a session rule: kube-proxy picks the Pod. No warning names
            // this case, so the cause is immaterial.
            return Err(ServiceEndpointFallback::NoReadyEndpoint);
        }
        // Dialing Pods directly would bypass the node-local restriction.
        if service.node_local_internal_traffic {
            return Err(ServiceEndpointFallback::NodeLocalTraffic);
        }
        if !acc.options.includes_pod_namespace(namespace) {
            return Err(ServiceEndpointFallback::NamespaceOutsidePodWatch);
        }
        if !acc
            .endpoint_slice_guard()
            .admits_every_route(namespace, service_name)
        {
            return Err(ServiceEndpointFallback::UnattributedEndpoints);
        }
    }

    // An HTTP-family backendRef is TCP: prefer the TCP Service port of that
    // number over a UDP or SCTP port sharing it (`443/UDP` beside `443/TCP`).
    let tcp_port_spec = service
        .ports
        .iter()
        .zip(&service.port_is_tcp)
        .find(|(candidate, is_tcp)| candidate.port == service_port && **is_tcp)
        .map(|(candidate, _)| candidate);
    let service_port_spec = if pinned_cluster_ip {
        // kube-proxy forwards a ClusterIP Service port only to the slice port
        // of the same name, so the pinned expansion takes exactly that and
        // none of the manual-slice fallbacks below.
        let Some(spec) = tcp_port_spec else {
            return Err(ServiceEndpointFallback::NoTcpServicePort);
        };
        Some(spec)
    } else {
        tcp_port_spec.or_else(|| {
            service
                .ports
                .iter()
                .find(|candidate| candidate.port == service_port)
        })
    };
    let mut seen = BTreeSet::new();
    let mut backends = Vec::new();
    for slice in acc
        .core
        .endpoint_slices_for(&service_key, EndpointSliceBackendKind::Service)
    {
        let target_port = if pinned_cluster_ip {
            controller_slice_endpoint_port(service_port_spec, slice, true)
        } else {
            endpoint_backend_port(service_port_spec, service_port, slice)
        };
        let Some(target_port) = target_port else {
            continue;
        };
        for endpoint in slice.endpoints.iter().filter(|endpoint| endpoint.ready) {
            for address in &endpoint.addresses {
                if address.is_empty() {
                    continue;
                }
                if seen.insert((address.clone(), target_port)) {
                    // Every data plane refuses an Upstream whose target list
                    // exceeds `MAX_TARGETS_PER_UPSTREAM`. A selector-backed
                    // ClusterIP Service keeps its kube-proxy VIP DNS fallback
                    // (issues #7835, #7846); a headless or selector-less
                    // Service expands directly onto its endpoints, so refuse
                    // the route instead of silently truncating or publishing an
                    // oversized Upstream.
                    if backends.len() >= crate::config::types::MAX_TARGETS_PER_UPSTREAM {
                        return Err(if pinned_cluster_ip {
                            ServiceEndpointFallback::TooManyEndpoints
                        } else {
                            ServiceEndpointFallback::TooManyDirectEndpoints
                        });
                    }
                    backends.push(RouteBackend {
                        host: address.clone(),
                        port: target_port,
                        weight,
                        service_namespace: Some(namespace.to_string()),
                        service_name: Some(service_name.to_string()),
                        service_port: Some(service_port),
                    });
                }
            }
        }
    }
    if backends.is_empty() {
        return Err(ServiceEndpointFallback::NoReadyEndpoint);
    }
    Ok(backends)
}

/// Attribute every Service's EndpointSlice endpoints to observed Pods for the
/// Gateway API backendRef guard (issue #6108).
///
/// Every non-ExternalName Service is checked, with or without a selector:
/// anyone who can write EndpointSlices in a namespace can attach a slice to a
/// selector-backed Service by its `kubernetes.io/service-name` label, and
/// kube-proxy and CoreDNS honour it. The slices the EndpointSlice controller
/// manages name only Pods of the Service's namespace, so a legitimate Service
/// passes at the cost of one lookup per endpoint address.
///
/// Every endpoint counts, ready or not, except one that explicitly reports
/// both `ready: false` and `serving: false`: no consumer ever dials it (see
/// [`endpoint_is_out_of_service`]). A Pod's IP claim outlives the Pod by
/// [`POD_CLAIM_GRACE_WINDOW`] (see [`PodClaimInventory`]), so a terminating
/// endpoint the EndpointSlice controller has not yet dropped still belongs to
/// its Pod's namespace. With a restricted Pod watch scope that memory is used
/// only for endpoints reporting `terminating: true` with an explicit
/// `ready: false`.
///
/// A `targetRef` is authored with the slice, so on its own it can only make an
/// endpoint look worse. The one thing it can do for a selector-backed Service
/// is point at a same-namespace Pod whose own status reports the address: a
/// host-network Pod (a DaemonSet) reports its Node's IP, which no other Pod
/// claims.
///
/// Services in a namespace outside the Pod watch scope are left to the caller,
/// which records the selector-less ones as unverifiable. `cluster_ips` is
/// [`observed_cluster_ips`].
pub(super) fn endpoint_slice_guard(
    acc: &K8sAccumulator,
    cluster_ips: &HashSet<IpAddr>,
) -> EndpointSliceGuard {
    // With a restricted Pod watch scope an IP reused by an unwatched Pod
    // would still look like the departed Pod's, so there the remembered
    // claims vouch only for terminating endpoints.
    let remember_every_endpoint = acc.options.watches_every_pod_namespace();
    let inventory = &acc.options.pod_claim_inventory;
    let mut recent = inventory.lock();
    recent.refresh(&acc.core.pods, Instant::now(), inventory.grace);
    let mut findings_by_service: BTreeMap<&K8sServiceKey, EndpointSliceFindings> = BTreeMap::new();
    for slice in &acc.core.endpoint_slices {
        let Some(service_key) = slice.guarded_service_key.as_ref() else {
            continue;
        };
        let Some(service) = acc.core.services.get(service_key) else {
            continue;
        };
        let namespace = service_key.namespace.as_str();
        if acc.service_is_external_name(namespace, &service_key.name)
            || !acc.options.includes_pod_namespace(namespace)
        {
            continue;
        }
        let attribution = EndpointAttribution {
            state: &acc.core,
            recent: &recent,
            remember_every_endpoint,
            cluster_ips,
            exempt_cluster_ips: &[],
            service_namespace: namespace,
            service_has_selector: service.has_selector,
        };
        let findings = findings_by_service.entry(service_key).or_default();
        findings.selectorless = !service.has_selector;
        for endpoint in &slice.endpoints {
            if endpoint.out_of_service {
                continue;
            }
            for address in &endpoint.addresses {
                if address.is_empty() {
                    continue;
                }
                match attribution.classify(endpoint, address) {
                    EndpointAddress::NamespacePod => {}
                    EndpointAddress::Foreign => findings.foreign = true,
                    EndpointAddress::Unattributed => findings.unattributed = true,
                }
            }
        }
    }
    drop(recent);
    let mut guard = EndpointSliceGuard::new(external_endpoints_opt_in_active(acc));
    for (key, findings) in findings_by_service {
        guard.record(&key.namespace, &key.name, findings);
    }
    guard
}

/// Every observed Service ClusterIP, in any namespace. Computed once per
/// translation for [`endpoint_slice_guard`] and
/// [`verify_service_import_endpoint_slices`].
pub(super) fn observed_cluster_ips(acc: &K8sAccumulator) -> HashSet<IpAddr> {
    acc.core
        .services
        .values()
        .flat_map(|service| service.cluster_ips.iter())
        .filter_map(|ip| parse_endpoint_ip(ip.as_str()))
        .collect()
}

/// Decide which MCS `ServiceImport` EndpointSlices, and which of their
/// addresses, Gateway API ServiceImport expansion may dial (issue #6123).
///
/// An imported endpoint usually lives in another cluster, so unlike a
/// Service's it cannot be attributed to an observed Pod. An imported slice is
/// trusted only as far as the MCS controller that writes it, and the
/// EndpointSlice write RBAC that keeps everyone else from writing one, are.
/// What this cluster can check, it does:
///
/// * the slice must carry `endpointslice.kubernetes.io/managed-by` naming a
///   controller other than Kubernetes' own EndpointSlice controllers (KEP-1645
///   has the MCS controller mark the slices it manages; the label is not
///   authentication, it only excludes slices Kubernetes' controllers wrote
///   from a Service's or an Endpoints object's labels), its
///   `multicluster.kubernetes.io/service-name` label must name an observed
///   ServiceImport of the slice's own namespace, and that namespace must be
///   inside the Pod watch scope (otherwise the import's own Pods cannot be
///   told from anything else, and the backend keeps its ClusterSet DNS name);
/// * an address is refused when it can never be a backend (the deny list
///   Service attribution applies), does not parse as an IP, belongs to an
///   endpoint whose `targetRef` names another namespace, or is this cluster's
///   own infrastructure without being a Pod of the import's namespace: an
///   observed Pod of another namespace, a Service ClusterIP, a Node address,
///   or an IP inside an observed Node's Pod CIDR. The ClusterIP of the
///   exported Service itself (the same-named Service of the import's
///   namespace) is this cluster's own endpoint of the ClusterSet Service, as
///   Submariner Lighthouse writes it, and stays admitted while
///   [`endpoint_slice_guard`] recorded no finding for that Service: kube-proxy
///   also sends that ClusterIP to any extra slice labelled with its name.
///
/// Any other address is admitted as a remote endpoint. Node addresses and
/// Pod CIDRs are known only with the Node watch, and other namespaces' Pods
/// only within the Pod watch scope, so when either is missing one translation
/// warning says what went unchecked. Expansion skips every slice this has not
/// admitted, so a translation that never runs it falls back to ClusterSet
/// DNS. `cluster_ips` is [`observed_cluster_ips`]; the caller has already
/// refreshed the Pod claim inventory through [`endpoint_slice_guard`].
pub(super) fn verify_service_import_endpoint_slices(
    acc: &mut K8sAccumulator,
    cluster_ips: &HashSet<IpAddr>,
) {
    if !acc
        .core
        .endpoint_slices
        .iter()
        .any(|slice| slice.backend_kind == EndpointSliceBackendKind::ServiceImport)
    {
        return;
    }
    let remember_every_endpoint = acc.options.watches_every_pod_namespace();
    let inventory = acc.options.pod_claim_inventory.clone();
    let recent = inventory.lock();
    let mut verdicts = Vec::new();
    let mut warnings = Vec::new();
    for (index, slice) in acc.core.endpoint_slices.iter().enumerate() {
        if slice.backend_kind != EndpointSliceBackendKind::ServiceImport {
            continue;
        }
        let namespace = slice.service_key.namespace.as_str();
        let import = slice.service_key.name.as_str();
        // A slice naming no observed ServiceImport backs no backendRef.
        if acc.service_import_port_index(namespace, import).is_none() {
            continue;
        }
        if !slice.managed_by_mcs_controller {
            warnings.push(format!(
                "MCS EndpointSlice {namespace:?}/{:?} of ServiceImport {namespace:?}/{import:?} \
                 is ignored: its `{ENDPOINT_SLICE_MANAGED_BY_LABEL}` label is missing or names \
                 a Kubernetes EndpointSlice controller rather than the MCS controller",
                slice.name
            ));
            continue;
        }
        if !acc.options.includes_pod_namespace(namespace) {
            warnings.push(format!(
                "MCS EndpointSlice {namespace:?}/{:?} of ServiceImport {namespace:?}/{import:?} \
                 is ignored: its namespace is outside the controller's Pod watch scope, so its \
                 addresses cannot be told from that namespace's own Pods; the backend uses its \
                 ClusterSet DNS name",
                slice.name
            ));
            continue;
        }
        // kube-proxy sends the exported Service's ClusterIP to every slice
        // labelled with its name, so it is exempt only while the guard found
        // nothing wrong with that Service's own slices (issue #6121).
        let exported_clean = acc
            .endpoint_slice_guard()
            .admits_every_route(namespace, import);
        let exported_cluster_ips: Vec<IpAddr> = acc
            .core
            .services
            .get(&slice.service_key)
            .filter(|_| exported_clean)
            .map(|service| {
                service
                    .cluster_ips
                    .iter()
                    .filter_map(|ip| parse_endpoint_ip(ip.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        let attribution = EndpointAttribution {
            state: &acc.core,
            recent: &recent,
            remember_every_endpoint,
            cluster_ips,
            exempt_cluster_ips: &exported_cluster_ips,
            service_namespace: namespace,
            service_has_selector: false,
        };
        let mut refused = HashSet::new();
        for endpoint in &slice.endpoints {
            for address in &endpoint.addresses {
                if !address.is_empty()
                    && attribution.classify(endpoint, address) == EndpointAddress::Foreign
                {
                    refused.insert(address.clone());
                }
            }
        }
        if !refused.is_empty() {
            warnings.push(format!(
                "MCS EndpointSlice {namespace:?}/{:?} of ServiceImport {namespace:?}/{import:?}: \
                 {} endpoint address(es) refused because they can never be a backend, name \
                 another namespace, or are this cluster's infrastructure rather than a Pod of \
                 the import's namespace",
                slice.name,
                refused.len()
            ));
        }
        verdicts.push((index, refused));
    }
    drop(recent);
    if !verdicts.is_empty() {
        warnings.extend(service_import_unchecked_warning(acc));
    }
    for (index, refused) in verdicts {
        if let Some(slice) = acc.core.endpoint_slices.get_mut(index) {
            slice.import_admitted = true;
            slice.refused_import_addresses = refused;
        }
    }
    for warning in warnings {
        acc.push_warning_once(warning);
    }
}

/// Translation warning for a reconcile that admits MCS ServiceImport
/// EndpointSlices without the inventory to refuse every local address in
/// them (issue #6123), or `None` when the controller observes Nodes and
/// watches Pods in every namespace.
fn service_import_unchecked_warning(acc: &K8sAccumulator) -> Option<String> {
    let nodes = (!acc.core.nodes_observed).then_some(
        "Node addresses or Node Pod CIDRs, because the controller observes no Kubernetes Node \
         (set FERRUM_K8S_NODE_LOCALITY_ENABLED=true and grant the controller `nodes` list/watch \
         RBAC, ferrum-mesh chart `controlPlane.rbac.nodeLocality`)",
    );
    let pods = (!acc.options.watches_every_pod_namespace()).then_some(
        "Pods of namespaces outside the Pod watch scope, unless an observed Node's Pod CIDR \
         covers them (watch every namespace: FERRUM_CP_NAMESPACES=\"*\" with \
         FERRUM_K8S_WATCH_NAMESPACES unset)",
    );
    let unchecked = match (nodes, pods) {
        (None, None) => return None,
        (Some(nodes), Some(pods)) => format!("{nodes}, nor against {pods}"),
        (Some(only), None) | (None, Some(only)) => only.to_string(),
    };
    Some(format!(
        "MCS ServiceImport EndpointSlice addresses are admitted as remote endpoints without \
         being checked against {unchecked}"
    ))
}

/// Whether `FERRUM_K8S_ALLOW_SELECTORLESS_EXTERNAL_ENDPOINTS` is in effect for
/// this translation: requested, and at least one Node observed. Without the
/// Node watch a Node address or an unwatched Pod's IP looks external, so the
/// opt-in stays inactive (issue #6108).
pub(super) fn external_endpoints_opt_in_active(acc: &K8sAccumulator) -> bool {
    acc.options.allow_selectorless_external_endpoints && acc.core.nodes_observed
}

/// Whether an EndpointSlice endpoint explicitly reports `terminating: true`
/// together with an explicit `ready: false`.
///
/// kube-proxy and CoreDNS treat an endpoint whose `ready` is true or omitted
/// as a normal endpoint whatever `terminating` says, so only an explicit
/// `ready: false` keeps it out of normal service. The EndpointSlice
/// controller always writes `ready: false` on a terminating endpoint.
fn endpoint_is_terminating(endpoint: &Value) -> bool {
    let condition = |name: &str| {
        endpoint
            .get("conditions")
            .and_then(|conditions| conditions.get(name))
            .and_then(Value::as_bool)
    };
    condition("terminating") == Some(true) && condition("ready") == Some(false)
}

/// Whether an EndpointSlice endpoint explicitly reports both `ready: false`
/// and `serving: false`.
///
/// No consumer dials one: Ferrum and CoreDNS use ready endpoints, and
/// kube-proxy falls back only to serving terminating ones. kube-proxy reads an
/// omitted condition as true, so only an explicit `false` for both counts.
fn endpoint_is_out_of_service(endpoint: &Value) -> bool {
    let condition = |name: &str| {
        endpoint
            .get("conditions")
            .and_then(|conditions| conditions.get(name))
            .and_then(Value::as_bool)
    };
    condition("ready") == Some(false) && condition("serving") == Some(false)
}

/// One EndpointSlice endpoint address, relative to the Service's namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointAddress {
    /// A Pod of the Service's namespace, and of no other namespace.
    NamespacePod,
    /// Another namespace's Pod, or an address no Pod of the namespace can
    /// have.
    Foreign,
    /// An IP nothing observed claims: an external host, or a Pod the
    /// controller cannot see that no observed Node's Pod CIDR covers.
    Unattributed,
}

/// The inventory one Service's endpoint addresses are judged against.
struct EndpointAttribution<'a> {
    state: &'a CoreState,
    /// Claims of Pods observed now or within [`POD_CLAIM_GRACE_WINDOW`].
    recent: &'a RecentPodClaims,
    /// Whether `recent` vouches for every endpoint (the Pod watch scope
    /// covers every namespace) or only for terminating ones.
    remember_every_endpoint: bool,
    /// Every observed Service ClusterIP, in any namespace.
    cluster_ips: &'a HashSet<IpAddr>,
    /// ClusterIPs among `cluster_ips` that are not refused as cluster
    /// infrastructure: for an MCS ServiceImport, its exported Service's own.
    exempt_cluster_ips: &'a [IpAddr],
    service_namespace: &'a str,
    service_has_selector: bool,
}

impl EndpointAttribution<'_> {
    fn classify(&self, endpoint: &CoreEndpoint, address: &str) -> EndpointAddress {
        let vouches = self.remember_every_endpoint || endpoint.terminating;
        let recent = vouches.then_some(self.recent);
        if endpoint
            .pod_key
            .as_ref()
            .is_some_and(|pod| pod.namespace != self.service_namespace)
        {
            return EndpointAddress::Foreign;
        }
        // An FQDN endpoint is a DNS alias, exactly like an ExternalName
        // Service; a zone id, leading zero, or stray whitespace is no IP
        // either.
        let Some(ip) = parse_endpoint_ip(address) else {
            return EndpointAddress::Foreign;
        };
        // A NAT64 or IPv4-compatible address is never a Pod's own address; it
        // reaches whatever its embedded IPv4 reaches.
        if let Some(embedded) = embedded_ipv4(ip) {
            let embedded = IpAddr::V4(embedded);
            if ip_is_never_a_backend(embedded)
                || self.pod_claim(embedded, recent).is_some()
                || self.is_cluster_infrastructure(embedded)
            {
                return EndpointAddress::Foreign;
            }
            return EndpointAddress::Unattributed;
        }
        // Checked before any Pod claim: a Pod status reporting loopback,
        // link-local, or a metadata address does not make it a backend.
        if ip_is_never_a_backend(ip) {
            return EndpointAddress::Foreign;
        }
        if let Some(only_service_namespace) = self.pod_claim(ip, recent) {
            return if only_service_namespace {
                EndpointAddress::NamespacePod
            } else {
                EndpointAddress::Foreign
            };
        }
        if self.service_has_selector && self.target_pod_reports(endpoint, ip, recent) {
            return EndpointAddress::NamespacePod;
        }
        if self.is_cluster_infrastructure(ip) {
            return EndpointAddress::Foreign;
        }
        EndpointAddress::Unattributed
    }

    /// `Some(true)` when only Pods of the Service's namespace claim `ip`,
    /// `Some(false)` when another namespace's Pod does too, `None` when no
    /// Pod does. The Pods observed now decide; a claim from within the grace
    /// window (`recent`, when it may vouch for this endpoint) counts only for
    /// an IP no observed Pod claims.
    fn pod_claim(&self, ip: IpAddr, recent: Option<&RecentPodClaims>) -> Option<bool> {
        let namespace = self.service_namespace;
        if let Some(namespaces) = self.state.pod_ip_namespaces.get(&ip) {
            return Some(namespaces.iter().all(|claimant| claimant == namespace));
        }
        let namespaces = recent?.ip_namespaces.get(&ip)?;
        Some(namespaces.keys().all(|claimant| claimant == namespace))
    }

    /// Whether the endpoint's `targetRef` names a Pod of the Service's
    /// namespace that reports `ip`: an observed, non-terminal Pod now, or one
    /// that did within the grace window (`recent`, when it may vouch for this
    /// endpoint). The caller has already refused a `targetRef` into another
    /// namespace.
    fn target_pod_reports(
        &self,
        endpoint: &CoreEndpoint,
        ip: IpAddr,
        recent: Option<&RecentPodClaims>,
    ) -> bool {
        let Some(pod_key) = endpoint.pod_key.as_ref() else {
            return false;
        };
        if let Some(pod) = self.state.pods.get(pod_key)
            && !pod.terminal
            && pod
                .addresses
                .iter()
                .any(|address| parse_endpoint_ip(address) == Some(ip))
        {
            return true;
        }
        recent
            .and_then(|recent| recent.pod_addresses.get(pod_key))
            .is_some_and(|addresses| addresses.contains_key(&ip))
    }

    /// A Service ClusterIP (kube-proxy forwards it to that Service's
    /// endpoints) other than an exempt one, a Node address (the kubelet,
    /// every NodePort, and host-network Pods), or an IP inside a Node's Pod
    /// CIDR (a Pod the controller does not watch).
    fn is_cluster_infrastructure(&self, ip: IpAddr) -> bool {
        let state = self.state;
        (self.cluster_ips.contains(&ip) && !self.exempt_cluster_ips.contains(&ip))
            || state.node_addresses.contains(&ip)
            || state.node_pod_cidrs.contains(ip)
    }
}

/// Observed Nodes' Pod CIDRs, indexed by prefix length so a lookup costs one
/// hash probe per distinct prefix length (normally one per address family)
/// rather than one comparison per Node.
#[derive(Debug, Default)]
struct PodCidrIndex {
    v4: BTreeMap<u8, HashSet<u32>>,
    v6: BTreeMap<u8, HashSet<u128>>,
}

impl PodCidrIndex {
    /// Index a `network/prefix` CIDR; one that does not parse is skipped.
    fn insert(&mut self, cidr: &str) {
        let Some((network, prefix)) = parse_cidr(cidr) else {
            return;
        };
        match network {
            IpAddr::V4(network) => {
                let masked = u32::from(network) & ipv4_prefix_mask(prefix);
                self.v4.entry(prefix).or_default().insert(masked);
            }
            IpAddr::V6(network) => {
                let masked = u128::from(network) & ipv6_prefix_mask(prefix);
                self.v6.entry(prefix).or_default().insert(masked);
            }
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => {
                let ip = u32::from(ip);
                for (prefix, networks) in &self.v4 {
                    if networks.contains(&(ip & ipv4_prefix_mask(*prefix))) {
                        return true;
                    }
                }
            }
            IpAddr::V6(ip) => {
                let ip = u128::from(ip);
                for (prefix, networks) in &self.v6 {
                    if networks.contains(&(ip & ipv6_prefix_mask(*prefix))) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// `(network, prefix)` of a `network/prefix` CIDR. An IPv4-mapped IPv6 CIDR
/// becomes the IPv4 range it maps, matching how endpoint IPs are
/// canonicalised.
fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (network, prefix) = cidr.trim().split_once('/')?;
    let network = network.parse::<IpAddr>().ok()?;
    let prefix = prefix.parse::<u8>().ok()?;
    let (network, prefix) = match network {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
            (network.to_canonical(), prefix.checked_sub(96)?)
        }
        _ => (network, prefix),
    };
    let max_prefix = if network.is_ipv4() { 32 } else { 128 };
    (prefix <= max_prefix).then_some((network, prefix))
}

fn ipv4_prefix_mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

fn ipv6_prefix_mask(prefix: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0)
}

fn parse_endpoint_ip(address: &str) -> Option<IpAddr> {
    address.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// The IPv4 address a NAT64 (`64:ff9b::/96`, RFC 6052) or deprecated
/// IPv4-compatible (`::a.b.c.d`, RFC 4291) IPv6 address embeds. IPv4-mapped
/// addresses are already canonicalised to IPv4 by [`parse_endpoint_ip`].
fn embedded_ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V6(ip) = ip else {
        return None;
    };
    let segments = ip.segments();
    let nat64 = segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
    let ipv4_compatible = segments[..6] == [0; 6] && !ip.is_unspecified() && !ip.is_loopback();
    if !nat64 && !ipv4_compatible {
        return None;
    }
    let [.., a, b, c, d] = ip.octets();
    Some(Ipv4Addr::new(a, b, c, d))
}

/// Addresses that are never a Service backend, whoever claims them: loopback
/// reaches the gateway itself, link-local and the cloud metadata addresses
/// reach node and instance services, and the rest are not unicast hosts.
fn ip_is_never_a_backend(ip: IpAddr) -> bool {
    if crate::config::is_cloud_metadata_host(&ip) {
        return true;
    }
    match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.octets()[0] == 0
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
        }
    }
}

fn pod_phase_is_terminal(object: &K8sObject) -> bool {
    matches!(
        string_field(&object.status, "phase"),
        Some("Succeeded" | "Failed")
    )
}

/// Dial port used when a Service backend cannot expand onto ready endpoints
/// and therefore falls back to cluster DNS.
///
/// ClusterIP Services — including selectorless ones backed by manual
/// EndpointSlices — keep `service_port`. kube-proxy / the CNI maps that port
/// onto each endpoint's targetPort, so Ferrum can keep dialing the stable
/// Service DNS name even before (or without) seeing the slices.
///
/// Headless Services (`spec.clusterIP: None`) have no VIP. CoreDNS returns
/// ready endpoint addresses, which listen on `targetPort`, not `service_port`.
/// Falling back to the Service port here is what made Gateway API conformance
/// `HTTPRouteServiceTypes` `/headless-manual-endpointslices` fail closed with
/// `connection_failure`: empty manual slices translated to
/// `headless-manual-endpointslices.….svc:8080`, CoreDNS later returned the
/// pod IP, and Ferrum kept dialing `:8080` while the echo container listened
/// on `:3000`. Selector-based headless Services avoid this because
/// kube-controller-manager populates EndpointSlices before first translation,
/// so expansion uses targetPort. Manual slices are patched *after* the route
/// is Accepted, so DNS fallback must already carry the container port.
pub(super) fn service_dns_fallback_dial_port(
    acc: &K8sAccumulator,
    namespace: &str,
    service_name: &str,
    service_port: u16,
) -> u16 {
    let Some(service_key) = K8sServiceKey::new(namespace.to_string(), service_name.to_string())
    else {
        return service_port;
    };
    let Some(service) = acc.core.services.get(&service_key) else {
        return service_port;
    };
    if !service.is_headless {
        return service_port;
    }

    let service_port_spec = service
        .ports
        .iter()
        .find(|candidate| candidate.port == service_port);
    if let Some(port) = acc
        .core
        .endpoint_slices_for(&service_key, EndpointSliceBackendKind::Service)
        .find_map(|slice| endpoint_backend_port(service_port_spec, service_port, slice))
    {
        return port;
    }
    match service_port_spec.and_then(|port| port.target_port.as_ref()) {
        Some(ServiceTargetPort::Number(port)) if *port != 0 => *port,
        _ => service_port,
    }
}

/// Expand an MCS `ServiceImport` onto ready EndpointSlice addresses.
///
/// Slices are selected by `multicluster.kubernetes.io/service-name`. Unlike
/// Service expansion, there is no selector/ClusterIP short-circuit — Imports
/// are ClusterSet-scoped and always endpoint-oriented when slices exist. Only
/// slices and addresses [`verify_service_import_endpoint_slices`] admitted are
/// used (issue #6123).
pub(super) fn endpoint_route_backends_for_service_import(
    acc: &K8sAccumulator,
    namespace: &str,
    import_name: &str,
    service_port: u16,
    weight: u32,
) -> Result<Vec<RouteBackend>, ServiceEndpointFallback> {
    if !acc.options.pod_discovery_enabled {
        return Ok(Vec::new());
    }
    let Some(service_key) = K8sServiceKey::new(namespace.to_string(), import_name.to_string())
    else {
        return Ok(Vec::new());
    };
    // MCS-derived EndpointSlices mirror the exporting cluster's slices, so
    // `ports[].port` is the backing container port and `ports[].name` is the
    // ClusterSet port's name. `ServiceImport` carries no `targetPort`, so the
    // name is the only mapping available — see `service_import_endpoint_port`.
    let import_port_name = acc
        .service_import_port_index(namespace, import_name)
        .and_then(|ports| ports.get(&service_port))
        .and_then(|entry| entry.name.as_deref());

    let mut seen = BTreeSet::new();
    let mut backends = Vec::new();
    for slice in acc
        .core
        .endpoint_slices_for(&service_key, EndpointSliceBackendKind::ServiceImport)
        .filter(|slice| slice.import_admitted)
    {
        let Some(target_port) = service_import_endpoint_port(import_port_name, slice) else {
            continue;
        };
        for endpoint in slice.endpoints.iter().filter(|endpoint| endpoint.ready) {
            for address in &endpoint.addresses {
                if address.is_empty() || slice.refused_import_addresses.contains(address) {
                    continue;
                }
                if seen.insert((address.clone(), target_port)) {
                    if backends.len() >= crate::config::types::MAX_TARGETS_PER_UPSTREAM {
                        return Err(ServiceEndpointFallback::TooManyDirectEndpoints);
                    }
                    backends.push(RouteBackend {
                        host: address.clone(),
                        port: target_port,
                        weight,
                        service_namespace: None,
                        service_name: None,
                        service_port: None,
                    });
                }
            }
        }
    }
    Ok(backends)
}

/// Backing container port for one MCS-derived EndpointSlice.
///
/// A `ServiceImport` has no `targetPort`, so a *named* ClusterSet port resolves
/// against the slice's like-named port exactly as a core Service resolves a
/// named `targetPort`. An unnamed port is single-port by Kubernetes rules, so
/// the slice's sole port is unambiguous. Anything else returns `None` and the
/// slice is skipped: with no slice left the backend falls back to the stable
/// ClusterSet DNS name, which is correct, rather than dialing the ClusterSet
/// port number directly on a pod IP that may not serve it.
fn service_import_endpoint_port(
    import_port_name: Option<&str>,
    slice: &CoreEndpointSlice,
) -> Option<u16> {
    if let Some(name) = import_port_name {
        return slice
            .ports
            .iter()
            .find(|port| port.name.as_deref() == Some(name))
            .and_then(|port| port.port);
    }
    match slice.ports.as_slice() {
        [only] => only.port,
        _ => None,
    }
}

/// The slice port that carries one Service port: the slice port of the same
/// name, or a single unnamed slice port for an unnamed Service port. This is
/// exactly what the EndpointSlice controller writes and what kube-proxy reads.
///
/// With `tcp_only`, a slice port of another transport never matches: a stale
/// UDP slice left over from a Service that changed the port's protocol but
/// kept its name must not supply the TCP dial port.
fn controller_slice_endpoint_port(
    service_port_spec: Option<&ServicePort>,
    slice: &CoreEndpointSlice,
    tcp_only: bool,
) -> Option<u16> {
    let transport_matches = |port: &CoreEndpointSlicePort| !tcp_only || port.tcp;
    // EndpointSlice port names correspond to Service port names, not named
    // targetPorts (which name container ports). The slice already resolved
    // the container number and is authoritative for direct endpoint dials.
    if let Some(name) = service_port_spec
        .and_then(|port| port.name.as_deref())
        .filter(|name| !name.is_empty())
    {
        slice
            .ports
            .iter()
            .find(|port| port.name.as_deref() == Some(name))
            .filter(|port| transport_matches(port))
            .and_then(|port| port.port)
    } else {
        match slice.ports.as_slice() {
            [only] if only.name.is_none() && transport_matches(only) => only.port,
            _ => None,
        }
    }
}

/// Whether a Service or EndpointSlice port entry's L4 `protocol` is TCP
/// (Kubernetes defaults an omitted protocol to TCP).
fn l4_protocol_is_tcp(port_entry: &Value) -> bool {
    string_field(port_entry, "protocol").is_none_or(|protocol| protocol.eq_ignore_ascii_case("TCP"))
}

fn endpoint_backend_port(
    service_port_spec: Option<&ServicePort>,
    service_port: u16,
    slice: &CoreEndpointSlice,
) -> Option<u16> {
    let endpoint_port = controller_slice_endpoint_port(service_port_spec, slice, false);
    match service_port_spec.and_then(|port| port.target_port.as_ref()) {
        // Kubernetes also defaults targetPort to the Service port; neither
        // that default nor an explicit number overrides a matching slice.
        Some(ServiceTargetPort::Number(port)) if *port != 0 => endpoint_port.or(Some(*port)),
        Some(ServiceTargetPort::Name(name)) => endpoint_port.or_else(|| {
            // Preserve the existing fallback for manually managed slices
            // whose port uses the target name rather than the Service name.
            slice
                .ports
                .iter()
                .find(|port| port.name.as_deref() == Some(name.as_str()))
                .and_then(|port| port.port)
        }),
        Some(ServiceTargetPort::Number(_)) => None,
        None => endpoint_port.or(Some(service_port)),
    }
}

fn collect_node(acc: &mut K8sAccumulator, object: &K8sObject) {
    acc.core.nodes_observed = true;
    if !object.metadata.uid.is_empty() {
        acc.core
            .node_uids
            .insert(object.metadata.name.clone(), object.metadata.uid.clone());
    }
    let addresses = object
        .status
        .get("addresses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| string_field(entry, "address"))
        .filter_map(parse_endpoint_ip);
    acc.core.node_addresses.extend(addresses);
    let mut pod_cidrs = string_array_from_value(&object.spec, "podCIDRs");
    if pod_cidrs.is_empty()
        && let Some(cidr) = string_field(&object.spec, "podCIDR")
    {
        pod_cidrs.push(cidr.to_string());
    }
    for cidr in &pod_cidrs {
        acc.core.node_pod_cidrs.insert(cidr);
    }
    let Some(locality) = node_locality(&object.metadata.labels) else {
        return;
    };
    acc.core
        .node_localities
        .insert(object.metadata.name.clone(), locality);
}

/// Derive one Service's Pod workloads from its EndpointSlices.
///
/// A slice's endpoints are authored with the slice: anyone who can write
/// EndpointSlices in the Service's namespace can name any Pod in a
/// `targetRef` and any address beside it. So an address is attached to a
/// Pod's workload identity only when the Pod is in the Service's own
/// namespace (the EndpointSlice controller never names another) and its own
/// status reports that address, which no observed Pod of another namespace
/// also reports (issue #6123). The workload carries the Pod's own spelling of
/// each address, de-duplicated by IP. Every other address is dropped and
/// counted in `refused`; an endpoint left with no address attaches nothing. A
/// Pod without a valid identity is recorded in `refused_pods`.
fn auto_workloads_for_service(
    acc: &K8sAccumulator,
    service_key: &K8sServiceKey,
    endpoint_slice_indices: &[usize],
    refused: &mut RefusedWorkloadAddresses,
    refused_pods: &mut RefusedPods,
) -> Vec<CoreAutoWorkload> {
    let mut endpoints_by_pod = BTreeMap::new();
    let mut seen_endpoint_addresses: BTreeMap<PodKey, HashSet<IpAddr>> = BTreeMap::new();
    for &slice_index in endpoint_slice_indices {
        let Some(slice) = acc.core.endpoint_slices.get(slice_index) else {
            continue;
        };
        for endpoint in &slice.endpoints {
            if !endpoint.ready {
                continue;
            }
            let pod_key = endpoint
                .pod_key
                .clone()
                .or_else(|| pod_key_for_endpoint_addresses(&acc.core, &endpoint.addresses));
            let Some(pod_key) = pod_key else {
                continue;
            };
            if pod_key.namespace != service_key.namespace {
                refused.other_namespace += endpoint.addresses.len().max(1);
                continue;
            }
            let Some(pod) = acc.core.pods.get(&pod_key) else {
                continue;
            };
            // An endpoint without addresses (the API requires one) falls back
            // to the Pod's own, which pass the same checks.
            let candidates = if endpoint.addresses.is_empty() {
                &pod.addresses
            } else {
                &endpoint.addresses
            };
            let mut attached = Vec::with_capacity(candidates.len());
            for address in candidates {
                match attachable_workload_address(&acc.core, pod, address) {
                    Ok(attachable) => attached.push(attachable),
                    Err(refusal) => refused.record(refusal),
                }
            }
            if attached.is_empty() {
                continue;
            }
            let merged = endpoints_by_pod
                .entry(pod_key.clone())
                .or_insert_with(|| CoreEndpoint {
                    pod_key: Some(pod_key.clone()),
                    addresses: Vec::new(),
                    ready: true,
                    out_of_service: false,
                    terminating: false,
                    node_name: endpoint.node_name.clone(),
                });
            let seen_addresses = seen_endpoint_addresses.entry(pod_key).or_default();
            for (ip, address) in attached {
                if seen_addresses.insert(ip) {
                    merged.addresses.push(address.to_string());
                }
            }
            if nonempty_node_name(merged.node_name.as_deref()).is_none()
                && let Some(node_name) = nonempty_node_name(endpoint.node_name.as_deref())
            {
                merged.node_name = Some(node_name.to_string());
            }
        }
    }

    let mut workloads = Vec::with_capacity(endpoints_by_pod.len());
    for (pod_key, endpoint) in endpoints_by_pod {
        let Some(pod) = acc.core.pods.get(&pod_key) else {
            continue;
        };
        // EndpointSlice readiness controls service membership, while pod readiness
        // keeps stale cache entries from resurfacing terminating pods.
        if !pod.ready || pod.node_waypoint_proxy {
            continue;
        }
        match workload_from_pod(acc, service_key, pod, &endpoint) {
            Ok(workload) => workloads.push(CoreAutoWorkload { pod_key, workload }),
            Err(error) => refused_pods.record(pod_key, error),
        }
    }
    workloads
}

/// Why mesh workload derivation refused to attach an EndpointSlice address to
/// a Pod's workload identity (issue #6123).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkloadAddressRefusal {
    /// The Pod's own `status.podIP` / `status.podIPs` does not report it, or
    /// it is not an IP at all.
    NotReportedByPod,
    /// An observed, non-host-network Pod of another namespace reports it too.
    ClaimedByAnotherNamespace,
    /// Loopback, link-local, cloud metadata, or another address that is never
    /// a backend, whatever a Pod status reports.
    NeverABackend,
}

/// EndpointSlice addresses one Service's workload derivation refused, by
/// reason, for its translation warning.
#[derive(Debug, Default)]
struct RefusedWorkloadAddresses {
    /// Named a Pod outside the Service's namespace, by `targetRef` or by an
    /// IP lookup.
    other_namespace: usize,
    not_reported_by_pod: usize,
    claimed_by_another_namespace: usize,
    never_a_backend: usize,
}

impl RefusedWorkloadAddresses {
    fn record(&mut self, refusal: WorkloadAddressRefusal) {
        match refusal {
            WorkloadAddressRefusal::NotReportedByPod => self.not_reported_by_pod += 1,
            WorkloadAddressRefusal::ClaimedByAnotherNamespace => {
                self.claimed_by_another_namespace += 1;
            }
            WorkloadAddressRefusal::NeverABackend => self.never_a_backend += 1,
        }
    }

    /// The translation warning for `service`, or `None` when nothing was
    /// refused.
    fn warning(&self, service: &K8sServiceKey) -> Option<String> {
        let total = self.other_namespace
            + self.not_reported_by_pod
            + self.claimed_by_another_namespace
            + self.never_a_backend;
        if total == 0 {
            return None;
        }
        Some(format!(
            "mesh workload derivation attached no workload identity to {total} EndpointSlice \
             endpoint address(es) of Service {:?}/{:?}: {} name a Pod outside the Service's \
             namespace, {} are not reported by the named Pod's own status, {} are also reported \
             by another namespace's Pod, {} can never be a backend",
            service.namespace,
            service.name,
            self.other_namespace,
            self.not_reported_by_pod,
            self.claimed_by_another_namespace,
            self.never_a_backend
        ))
    }
}

/// The IP of `address`, with the Pod's own spelling of it, when `address` may
/// join `pod`'s workload identity: the Pod's own status reports it, no
/// observed non-host-network Pod of another namespace does, and it is not an
/// address that is never a backend. Otherwise why not.
///
/// A host-network Pod of another namespace reporting the same Node IP does
/// not refuse it: every host-network Pod on a Node reports that IP, and the
/// data plane tells them apart by Pod UID.
fn attachable_workload_address<'pod>(
    state: &CoreState,
    pod: &'pod CorePod,
    address: &str,
) -> Result<(IpAddr, &'pod str), WorkloadAddressRefusal> {
    let Some(ip) = parse_endpoint_ip(address) else {
        return Err(WorkloadAddressRefusal::NotReportedByPod);
    };
    let embedded = embedded_ipv4(ip).map(IpAddr::V4);
    if ip_is_never_a_backend(ip) || embedded.is_some_and(ip_is_never_a_backend) {
        return Err(WorkloadAddressRefusal::NeverABackend);
    }
    // Publish the Pod's spelling: a slice may write `::ffff:10.1.0.10` for a
    // Pod reporting `10.1.0.10`.
    let Some(own) = pod
        .addresses
        .iter()
        .find(|own| parse_endpoint_ip(own) == Some(ip))
    else {
        return Err(WorkloadAddressRefusal::NotReportedByPod);
    };
    let claimed_elsewhere = state
        .pod_ip_namespaces
        .get(&ip)
        .is_some_and(|claimants| claimants.iter().any(|other| *other != pod.namespace));
    if claimed_elsewhere {
        return Err(WorkloadAddressRefusal::ClaimedByAnotherNamespace);
    }
    Ok((ip, own.as_str()))
}

fn add_identity_only_workloads(
    acc: &mut K8sAccumulator,
    service_backed_pod_keys: &BTreeSet<PodKey>,
    refused_pods: &mut RefusedPods,
) {
    let mut pod_keys: Vec<PodKey> = acc.core.pods.keys().cloned().collect();
    pod_keys.sort();
    for pod_key in pod_keys {
        if service_backed_pod_keys.contains(&pod_key) {
            continue;
        }
        let Some(pod) = acc.core.pods.get(&pod_key) else {
            continue;
        };
        if !pod.ready || pod.uid.is_empty() || pod.node_waypoint_proxy {
            continue;
        }
        match identity_only_workload_from_pod(acc, pod) {
            Ok(workload) => acc.mesh.workloads.push(workload),
            Err(error) => refused_pods.record(pod_key, error),
        }
    }
}

fn workload_from_pod(
    acc: &K8sAccumulator,
    service_key: &K8sServiceKey,
    pod: &CorePod,
    endpoint: &CoreEndpoint,
) -> Result<Workload, K8sTranslateError> {
    let path = format!("ns/{}/sa/{}", pod.namespace, pod.service_account);
    let spiffe_id = SpiffeId::from_parts(&acc.options.trust_domain, &path)
        .map_err(|_| invalid_resource_for_core_pod(pod, "invalid pod SPIFFE ID".to_string()))?;
    let mut addresses = if endpoint.addresses.is_empty() {
        pod.addresses.clone()
    } else {
        endpoint.addresses.clone()
    };
    addresses.sort();
    addresses.dedup();
    let node_name = nonempty_node_name(endpoint.node_name.as_deref())
        .or_else(|| nonempty_node_name(pod.node_name.as_deref()));
    let locality = node_name.and_then(|node| acc.core.node_localities.get(node).cloned());
    let node_waypoint = node_name.and_then(|node| node_waypoint_for_node(acc, node));

    Ok(Workload {
        spiffe_id,
        selector: WorkloadSelector {
            labels: pod.labels.clone(),
            namespace: Some(pod.namespace.clone()),
        },
        service_name: service_key.name.clone(),
        service_namespace: None,
        addresses,
        ports: pod.ports.clone(),
        trust_domain: acc.options.trust_domain.clone(),
        namespace: pod.namespace.clone(),
        network: None,
        cluster: None,
        weight: None,
        locality,
        service_account: Some(pod.service_account.clone()),
        // Per-pod UID for node-waypoint scope keying; `None` when the pod
        // object carried no UID so the resolver falls back to SPIFFE scope.
        pod_uid: (!pod.uid.is_empty()).then(|| pod.uid.clone()),
        node_waypoint,
        remote_provenance: false,
        mesh_transport: workload_mesh_transport_for_pod(pod),
    })
}

/// The transport a mesh peer uses to reach this pod's own data plane (issue
/// #7500): a pod the Ferrum injector marked (`ferrum.io/injected: "true"`)
/// runs a Ferrum Sidecar on `:15006`; an `istio.io/dataplane-mode: ambient`
/// pod (label or annotation) is reached over HBONE. Anything else is unknown,
/// and a ServiceWaypoint keeps its HBONE default for it.
fn workload_mesh_transport_for_pod(pod: &CorePod) -> Option<WorkloadMeshTransport> {
    if pod
        .annotations
        .get("ferrum.io/injected")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"))
    {
        return Some(WorkloadMeshTransport::SidecarMtls);
    }
    let ambient = |value: Option<&String>| {
        value.is_some_and(|value| value.trim().eq_ignore_ascii_case("ambient"))
    };
    if ambient(pod.labels.get("istio.io/dataplane-mode"))
        || ambient(pod.annotations.get("istio.io/dataplane-mode"))
    {
        return Some(WorkloadMeshTransport::Hbone);
    }
    None
}

fn identity_only_workload_from_pod(
    acc: &K8sAccumulator,
    pod: &CorePod,
) -> Result<Workload, K8sTranslateError> {
    let path = format!("ns/{}/sa/{}", pod.namespace, pod.service_account);
    let spiffe_id = SpiffeId::from_parts(&acc.options.trust_domain, &path)
        .map_err(|_| invalid_resource_for_core_pod(pod, "invalid pod SPIFFE ID".to_string()))?;
    let node_name = nonempty_node_name(pod.node_name.as_deref());
    let locality = node_name.and_then(|node| acc.core.node_localities.get(node).cloned());
    // Only ambient-enrolled pods are fronted by a NodeWaypoint. Merely sharing
    // its node is not authority for that waypoint to assert this pod's identity.
    let node_waypoint = if identity_only_pod_is_ambient_enrolled(acc, pod) {
        node_name.and_then(|node| node_waypoint_for_node(acc, node))
    } else {
        None
    };

    Ok(Workload {
        spiffe_id,
        selector: WorkloadSelector {
            labels: pod.labels.clone(),
            namespace: Some(pod.namespace.clone()),
        },
        service_name: pod.name.clone(),
        service_namespace: None,
        // Enrolled identity-only pods feed node-waypoint source identity,
        // scoped authz, and the per-assertor HBONE inventory. They are not
        // Service backends, so keep them out of direct Pod-IP routing and
        // outbound registries.
        addresses: Vec::new(),
        ports: Vec::new(),
        trust_domain: acc.options.trust_domain.clone(),
        namespace: pod.namespace.clone(),
        network: None,
        cluster: None,
        weight: None,
        locality,
        service_account: Some(pod.service_account.clone()),
        pod_uid: Some(pod.uid.clone()),
        node_waypoint,
        remote_provenance: false,
        mesh_transport: None,
    })
}

fn identity_only_pod_is_ambient_enrolled(acc: &K8sAccumulator, pod: &CorePod) -> bool {
    // Reuse the node-agent predicate so assertion grants cannot drift from
    // capture enrollment (excluded namespaces, host-network, sidecar skip,
    // opt-out / opt-in order).
    matches!(
        evaluate_enrollment(
            &pod.labels,
            &pod.annotations,
            &pod.namespace,
            &acc.options.excluded_namespaces,
            pod.host_network,
        ),
        EnrollmentDecision::Enroll
    )
}

fn node_waypoint_pod_candidate(
    acc: &K8sAccumulator,
    object: &K8sObject,
    pod: &CorePod,
) -> Option<(String, String)> {
    if !pod.ready
        || !trusted_node_waypoint_pod_object(&acc.options, object)
        || !pod_host_network(object)
    {
        return None;
    }
    let topology = pod_env_value(object, "FERRUM_MESH_TOPOLOGY")?;
    if !matches_node_waypoint_topology(topology) {
        return None;
    }
    let node_name = nonempty_node_name(pod.node_name.as_deref())?;
    let address = pod
        .addresses
        .iter()
        .find(|address| !address.trim().is_empty())?
        .clone();
    Some((node_name.to_string(), address))
}

fn node_waypoint_pod_endpoint(
    object: &K8sObject,
    pod: &CorePod,
    address: String,
) -> Option<CoreNodeWaypointPod> {
    let hbone_port = node_waypoint_hbone_port(object, pod);
    let spiffe_id = node_waypoint_spiffe_id(object)?;
    Some(CoreNodeWaypointPod {
        address,
        hbone_port,
        spiffe_id,
    })
}

/// ServiceAccount the `ferrum-mesh` chart binds to the Ambient/NodeWaypoint
/// DaemonSet. No other mesh component runs under it, so a pod that only copies
/// the labels and topology env cannot be trusted as a NodeWaypoint.
const NODE_WAYPOINT_SERVICE_ACCOUNT: &str = "ferrum-mesh-ambient";

pub(super) fn trusted_node_waypoint_pod_object(
    options: &K8sTranslationOptions,
    object: &K8sObject,
) -> bool {
    object.kind == "Pod"
        && object.metadata.namespace == options.node_waypoint_namespace
        && pod_host_network(object)
        && object
            .metadata
            .labels
            .get("app.kubernetes.io/name")
            .is_some_and(|value| value == "ferrum-mesh-ambient")
        && pod_service_account(object) == NODE_WAYPOINT_SERVICE_ACCOUNT
        && pod_env_value(object, "FERRUM_MESH_TOPOLOGY").is_some_and(matches_node_waypoint_topology)
}

fn node_waypoint_hbone_port(object: &K8sObject, pod: &CorePod) -> u16 {
    pod_env_value(object, "FERRUM_MESH_HBONE_LISTEN_ADDR")
        .and_then(port_from_socket_addr_env)
        .or_else(|| {
            pod.ports
                .iter()
                .find(|port| port.name.as_deref() == Some("hbone") && port.port != 0)
                .map(|port| port.port)
        })
        .unwrap_or_else(default_node_waypoint_hbone_port)
}

fn port_from_socket_addr_env(value: &str) -> Option<u16> {
    value
        .trim()
        .parse::<std::net::SocketAddr>()
        .ok()
        .map(|addr| addr.port())
        .filter(|port| *port != 0)
}

fn node_waypoint_spiffe_id(object: &K8sObject) -> Option<SpiffeId> {
    if pod_env_bool_true(object, "FERRUM_MESH_ALLOW_NO_CA") {
        return None;
    }
    for name in ["FERRUM_MESH_WORKLOAD_SPIFFE_ID", "FERRUM_GATEWAY_SPIFFE_ID"] {
        if let Some(spiffe_id) =
            pod_env_value_resolved(object, name).and_then(|value| SpiffeId::new(value).ok())
        {
            return Some(spiffe_id);
        }
    }
    None
}

fn node_waypoint_replacement_nodes(acc: &K8sAccumulator) -> HashSet<String> {
    acc.core
        .pods
        .values()
        .filter(|pod| pod.node_waypoint_proxy && !pod.ready)
        .filter_map(|pod| {
            let name = pod.node_name.as_deref()?.trim();
            (!name.is_empty()).then(|| name.to_string())
        })
        .collect()
}

fn node_waypoint_for_node(acc: &K8sAccumulator, node_name: &str) -> Option<NodeWaypointEndpoint> {
    let node_name = nonempty_node_name(Some(node_name))?;
    let waypoint = acc.core.node_waypoints_by_node.get(node_name)?;
    Some(NodeWaypointEndpoint {
        address: waypoint.address.clone(),
        hbone_port: waypoint.hbone_port,
        spiffe_id: waypoint.spiffe_id.clone(),
        node_name: Some(node_name.to_string()),
        node_uid: acc.core.node_uids.get(node_name).cloned(),
        network: None,
        cluster: None,
    })
}

fn matches_node_waypoint_topology(value: &str) -> bool {
    let normalized = value.trim().to_ascii_lowercase().replace('-', "_");
    normalized == "node_waypoint"
}

fn pod_host_network(object: &K8sObject) -> bool {
    object
        .spec
        .get("hostNetwork")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn pod_service_account(object: &K8sObject) -> &str {
    string_field(&object.spec, "serviceAccountName")
        .filter(|value| !value.is_empty())
        .or_else(|| string_field(&object.spec, "serviceAccount").filter(|value| !value.is_empty()))
        .unwrap_or("default")
}

fn object_node_name(object: &K8sObject) -> Option<&str> {
    nonempty_node_name(string_field(&object.spec, "nodeName"))
}

fn nonempty_node_name(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|name| !name.is_empty())
}

fn pod_env_value<'a>(object: &'a K8sObject, name: &str) -> Option<&'a str> {
    object
        .spec
        .get("containers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|container| {
            container
                .get("env")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .find_map(|env| {
            (string_field(env, "name") == Some(name))
                .then(|| string_field(env, "value"))
                .flatten()
        })
}

fn pod_env_value_resolved(object: &K8sObject, name: &str) -> Option<String> {
    for container in object
        .spec
        .get("containers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let mut values = HashMap::new();
        for env in container
            .get("env")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(env_name) = string_field(env, "name") else {
                continue;
            };
            // Kubernetes stores fieldRef env vars with an omitted or empty
            // `value` beside `valueFrom`. An empty companion value must not
            // win: kubelet uses valueFrom, and treating "" as resolved would
            // expand `$(FERRUM_K8S_NODE_NAME)` to an empty SPIFFE path segment
            // that SpiffeId rejects — publishing no NodeWaypoint metadata.
            let field_ref = pod_env_field_ref_value(object, env);
            let literal = string_field(env, "value")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| expand_pod_env_refs(value, &values));
            let Some(resolved) = field_ref.or(literal) else {
                continue;
            };
            if env_name == name {
                return Some(resolved);
            }
            values.insert(env_name.to_string(), resolved);
        }
    }
    None
}

fn expand_pod_env_refs(value: &str, values: &HashMap<String, String>) -> String {
    let mut resolved = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find("$(") {
        resolved.push_str(&rest[..start]);
        let after_marker = &rest[start + 2..];
        let Some(end) = after_marker.find(')') else {
            resolved.push_str(&rest[start..]);
            return resolved;
        };
        let name = &after_marker[..end];
        if let Some(replacement) = values.get(name) {
            resolved.push_str(replacement);
        } else {
            resolved.push_str("$(");
            resolved.push_str(name);
            resolved.push(')');
        }
        rest = &after_marker[end + 1..];
    }
    resolved.push_str(rest);
    resolved
}

fn pod_env_field_ref_value(object: &K8sObject, env: &Value) -> Option<String> {
    let field_ref = env.get("valueFrom")?.get("fieldRef")?;
    let field_path = field_ref.get("fieldPath")?.as_str()?;
    match field_path {
        "metadata.name" => Some(object.metadata.name.clone()),
        "metadata.namespace" => Some(object.metadata.namespace.clone()),
        "metadata.uid" => Some(object.metadata.uid.clone()),
        "spec.nodeName" => object_node_name(object).map(ToOwned::to_owned),
        _ => None,
    }
}

fn pod_env_bool_true(object: &K8sObject, name: &str) -> bool {
    pod_env_value(object, name).is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "y" | "on"
        )
    })
}

fn invalid_resource_for_core_pod(pod: &CorePod, message: impl Into<String>) -> K8sTranslateError {
    K8sTranslateError::InvalidResource {
        kind: "Pod".to_string(),
        namespace: pod.namespace.clone(),
        name: pod.name.clone(),
        message: message.into(),
    }
}

/// The Pod an EndpointSlice endpoint without a `targetRef` belongs to: the one
/// non-host-network, non-terminal Pod reporting one of its addresses. A Node
/// IP (host-network Pods) or an IP several Pods report identifies no Pod;
/// attaching a host-network Pod takes an explicit same-namespace `targetRef`,
/// which the EndpointSlice controller always writes (issue #6123).
fn pod_key_for_endpoint_addresses(state: &CoreState, addresses: &[String]) -> Option<PodKey> {
    addresses.iter().find_map(|address| {
        let ip = parse_endpoint_ip(address)?;
        let pod_key = state.sole_pod_by_ip.get(&ip)?.as_ref()?;
        state
            .pods
            .get(pod_key)
            .is_some_and(|pod| !pod.node_waypoint_proxy)
            .then(|| pod_key.clone())
    })
}

fn pod_addresses(object: &K8sObject) -> Vec<String> {
    let mut addresses = Vec::new();
    if let Some(pod_ip) = string_field(&object.status, "podIP")
        && !pod_ip.is_empty()
    {
        addresses.push(pod_ip.to_string());
    }
    for ip in object
        .status
        .get("podIPs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| string_field(entry, "ip"))
    {
        if !addresses.iter().any(|existing| existing == ip) {
            addresses.push(ip.to_string());
        }
    }
    addresses
}

fn pod_ports(object: &K8sObject) -> Vec<WorkloadPort> {
    let mut ports = Vec::new();
    let app_containers = object
        .spec
        .get("containers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    // KEP-753 native sidecar init containers (`restartPolicy: Always`) run
    // alongside app containers for the lifetime of the Pod and expose ports
    // identically (matching Istio's `pod.go` port extraction).
    let sidecar_init_containers = object
        .spec
        .get("initContainers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|container| string_field(container, "restartPolicy") == Some("Always"));
    for container in app_containers.chain(sidecar_init_containers) {
        for port_entry in container
            .get("ports")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(raw_port) = port_entry.get("containerPort").and_then(Value::as_u64) else {
                continue;
            };
            if raw_port == 0 || raw_port > u16::MAX as u64 {
                continue;
            }
            ports.push(WorkloadPort {
                port: raw_port as u16,
                protocol: workload_port_protocol(string_field(port_entry, "protocol")),
                name: string_field(port_entry, "name").map(ToOwned::to_owned),
            });
        }
    }
    ports
}

fn pod_is_ready(object: &K8sObject) -> bool {
    if object.metadata.deletion_timestamp.is_some() {
        return false;
    }
    if matches!(
        string_field(&object.status, "phase"),
        Some("Pending" | "Failed" | "Succeeded")
    ) {
        return false;
    }
    let conditions = object
        .status
        .get("conditions")
        .and_then(Value::as_array)
        .map(|conditions| conditions.as_slice())
        .unwrap_or(&[]);
    if !condition_is_true(conditions, "Ready") {
        return false;
    }
    for gate in object
        .spec
        .get("readinessGates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|gate| string_field(gate, "conditionType"))
    {
        if !condition_is_true(conditions, gate) {
            return false;
        }
    }
    true
}

fn condition_is_true(conditions: &[Value], condition_type: &str) -> bool {
    conditions.iter().any(|condition| {
        string_field(condition, "type") == Some(condition_type)
            && string_field(condition, "status") == Some("True")
    })
}

fn string_array_from_value(value: &Value, field: &str) -> Vec<String> {
    value
        .get(field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect()
}

pub(super) fn service_app_protocol(port_entry: &Value, port_name: Option<&str>) -> AppProtocol {
    // L4 transport wins over any L7 naming/appProtocol hint: a Service port with
    // `protocol: UDP` is UDP regardless of an `appProtocol: http` or a name like
    // `http3`, because those L7 hints describe the application protocol carried
    // OVER the transport, not the transport itself. Classifying a UDP port as
    // HTTP-family from a hint would route it into TCP/H2 route materialization
    // instead of the inert UDP lane. Check the L4 protocol FIRST and short-circuit
    // when it is a non-HTTP-routable transport (today: `Udp`). TCP stays
    // hint-overridable (the long-standing convention — a `protocol: TCP` port
    // named `http` is an HTTP listener over TCP), so only `Udp` pre-empts here.
    let l4 = workload_port_protocol(string_field(port_entry, "protocol"));
    if matches!(l4, AppProtocol::Udp) {
        // `dtls` is the ONE L7 hint allowed to refine a UDP port, and it refines
        // it WITHIN the same L4 transport (issue #3286): it selects frontend
        // DTLS termination on a NodeWaypoint UDP listener instead of an opaque
        // datagram relay. Every other hint is still ignored on a UDP port —
        // `appProtocol: http` describes what rides the datagrams, not the
        // transport, and must never pull the port into HTTP-family routing. A
        // `protocol: TCP` port can therefore never become `Dtls`.
        if string_field(port_entry, "appProtocol").is_some_and(hint_is_dtls)
            || port_name.is_some_and(hint_is_dtls)
        {
            return AppProtocol::Dtls;
        }
        return l4;
    }
    if let Some(protocol) = string_field(port_entry, "appProtocol").and_then(app_protocol_from_hint)
    {
        return protocol;
    }
    if let Some(protocol) = port_name.and_then(app_protocol_from_hint) {
        return protocol;
    }
    l4
}

fn workload_port_protocol(protocol: Option<&str>) -> AppProtocol {
    match protocol.unwrap_or("TCP").to_ascii_uppercase().as_str() {
        "TCP" => AppProtocol::Tcp,
        // UDP is modeled as a distinct L4 transport so it partitions out of both
        // HTTP-family routing and the raw-TCP stream lane (it was previously
        // swallowed as `Unknown`, i.e. silently treated as HTTP-family) and
        // takes the datagram capture/egress lane instead.
        "UDP" => AppProtocol::Udp,
        // Other K8s Service protocols (e.g. SCTP) have no mesh transport model
        // yet; keep them unknown until a stage consumes them.
        _ => AppProtocol::Unknown,
    }
}

/// Whether an `appProtocol` / port-name hint names DTLS.
///
/// Deliberately NOT part of [`app_protocol_from_hint`]: DTLS is only meaningful
/// on a `protocol: UDP` port, and folding it into the generic hint table would
/// let a `protocol: TCP` port named `dtls` classify as a datagram transport.
/// Matches the same lowercase-prefix convention as the generic table
/// (`dtls`, `dtls-sip`, …) so a named port carries the hint.
fn hint_is_dtls(value: &str) -> bool {
    value.to_ascii_lowercase().starts_with("dtls")
}

fn app_protocol_from_hint(value: &str) -> Option<AppProtocol> {
    let value = value.to_ascii_lowercase();
    if value.contains("grpc") {
        Some(AppProtocol::Grpc)
    } else if value.contains("http2") || value.contains("h2c") {
        Some(AppProtocol::Http2)
    } else if value.starts_with("tls") || value == "https" {
        // Keep this before generic HTTP prefix matching so service hints like
        // `https` keep their TLS transport semantics instead of becoming HTTP.
        Some(AppProtocol::Tls)
    } else if value.starts_with("http")
        || value == "kubernetes.io/ws"
        || value == "ws"
        || value == "wss"
    {
        Some(AppProtocol::Http)
    } else if value.starts_with("mongo") {
        Some(AppProtocol::Mongo)
    } else if value.starts_with("redis") {
        Some(AppProtocol::Redis)
    } else if value.starts_with("mysql") {
        Some(AppProtocol::Mysql)
    } else if value.starts_with("postgres") {
        Some(AppProtocol::Postgres)
    } else if value.starts_with("tcp") {
        Some(AppProtocol::Tcp)
    } else {
        None
    }
}

fn node_locality(labels: &HashMap<String, String>) -> Option<String> {
    let region = labels
        .get("topology.kubernetes.io/region")
        .or_else(|| labels.get("failure-domain.beta.kubernetes.io/region"))?;
    let zone = labels
        .get("topology.kubernetes.io/zone")
        .or_else(|| labels.get("failure-domain.beta.kubernetes.io/zone"));
    let sub_zone = labels.get("topology.kubernetes.io/subzone");

    let mut locality = region.clone();
    if let Some(zone) = zone {
        locality.push('/');
        locality.push_str(zone);
        if let Some(sub_zone) = sub_zone {
            locality.push('/');
            locality.push_str(sub_zone);
        }
    }
    Some(locality)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_sources::k8s::{K8sMetadata, K8sTranslationOptions, translate_k8s_objects};
    use crate::identity::spiffe::TrustDomain;
    use serde_json::json;

    fn options() -> K8sTranslationOptions {
        K8sTranslationOptions::new(
            "default".to_string(),
            TrustDomain::new("cluster.local").expect("test trust domain"),
        )
        .with_source_namespaces(Vec::new())
        .with_pod_discovery_enabled(true)
    }

    fn object(kind: &str, namespace: &str, name: &str, spec: Value) -> K8sObject {
        K8sObject {
            api_version: if kind == "EndpointSlice" {
                "discovery.k8s.io/v1".to_string()
            } else {
                "v1".to_string()
            },
            kind: kind.to_string(),
            metadata: K8sMetadata {
                name: name.to_string(),
                uid: String::new(),
                namespace: namespace.to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec,
            status: Value::Object(serde_json::Map::new()),
        }
    }

    fn ready_pod(name: &str, ip: &str) -> K8sObject {
        let mut pod = object(
            "Pod",
            "default",
            name,
            json!({
                "serviceAccountName": "reviews",
                "nodeName": "node-a",
                "containers": [{
                    "ports": [{"name": "http", "containerPort": 9080, "protocol": "TCP"}]
                }]
            }),
        );
        pod.metadata
            .labels
            .insert("app".to_string(), "reviews".to_string());
        pod.status = json!({
            "phase": "Running",
            "podIP": ip,
            "conditions": [{"type": "Ready", "status": "True"}]
        });
        pod
    }

    fn service() -> K8sObject {
        object(
            "Service",
            "default",
            "reviews",
            json!({
                "ports": [{
                    "name": "http",
                    "port": 9080,
                    "targetPort": 9080,
                    "appProtocol": "http"
                }]
            }),
        )
    }

    #[test]
    fn app_protocol_hints_classify_https_as_tls_before_generic_http() {
        assert_eq!(app_protocol_from_hint("https"), Some(AppProtocol::Tls));
        assert_eq!(app_protocol_from_hint("HTTPS"), Some(AppProtocol::Tls));
        assert_eq!(app_protocol_from_hint("http"), Some(AppProtocol::Http));
        assert_eq!(app_protocol_from_hint("http2"), Some(AppProtocol::Http2));
        assert_eq!(app_protocol_from_hint("ws"), Some(AppProtocol::Http));
        assert_eq!(app_protocol_from_hint("wss"), Some(AppProtocol::Http));
        assert_eq!(
            app_protocol_from_hint("kubernetes.io/ws"),
            Some(AppProtocol::Http)
        );
    }

    fn endpoint_slice(pods: Vec<(&str, &str)>) -> K8sObject {
        let endpoints: Vec<Value> = pods
            .into_iter()
            .map(|(pod, ip)| {
                json!({
                    "addresses": [ip],
                    "targetRef": {"kind": "Pod", "name": pod, "namespace": "default"},
                    "conditions": {"ready": true}
                })
            })
            .collect();
        let mut slice = object(
            "EndpointSlice",
            "default",
            "reviews-abc",
            json!({
                "addressType": "IPv4",
                "endpoints": endpoints,
                "ports": [{"name": "http", "port": 9080}]
            }),
        );
        slice.metadata.labels.insert(
            "kubernetes.io/service-name".to_string(),
            "reviews".to_string(),
        );
        slice
    }

    /// Issue #8276: a backend visits its own slices only, and the index
    /// selects and orders exactly what a walk of the snapshot would.
    #[test]
    fn endpoint_slice_index_matches_a_snapshot_walk() {
        const SERVICES: usize = 50;
        let mut acc = K8sAccumulator::new(options());
        let mut collect = |namespace: &str, name: String, labels: &[(&str, String)]| {
            let mut slice = object("EndpointSlice", namespace, &name, json!({"endpoints": []}));
            for (label, value) in labels {
                slice
                    .metadata
                    .labels
                    .insert(label.to_string(), value.clone());
            }
            collect_endpoint_slice(&mut acc, &slice);
        };
        let service_label = "kubernetes.io/service-name";
        let import_label = "multicluster.kubernetes.io/service-name";
        // Two rounds, so each Service's slices are not adjacent.
        for round in 0..2 {
            for index in 0..SERVICES {
                let service = format!("svc-{index}");
                for namespace in ["default", "other"] {
                    collect(
                        namespace,
                        format!("{service}-{round}"),
                        &[(service_label, service.clone())],
                    );
                }
                // Both labels: the slice backs the ServiceImport only.
                collect(
                    "default",
                    format!("{service}-import-{round}"),
                    &[(service_label, service.clone()), (import_label, service)],
                );
            }
        }

        let total = acc.core.endpoint_slices.len();
        assert_eq!(total, 2 * SERVICES * 3);
        let mut visited = 0;
        for namespace in ["default", "other"] {
            for index in 0..SERVICES {
                let key = K8sServiceKey::new(namespace, format!("svc-{index}")).expect("key");
                for kind in [
                    EndpointSliceBackendKind::Service,
                    EndpointSliceBackendKind::ServiceImport,
                ] {
                    let walked: Vec<&str> = acc
                        .core
                        .endpoint_slices
                        .iter()
                        .filter(|slice| slice.service_key == key && slice.backend_kind == kind)
                        .map(|slice| slice.name.as_str())
                        .collect();
                    let indexed: Vec<&str> = acc
                        .core
                        .endpoint_slices_for(&key, kind)
                        .map(|slice| slice.name.as_str())
                        .collect();
                    assert_eq!(indexed, walked, "{key:?} {kind:?}");
                    visited += acc.core.endpoint_slice_positions(&key, kind).len();
                }
            }
        }
        assert_eq!(
            visited, total,
            "resolving every backend visits each slice once"
        );
        let unknown = K8sServiceKey::new("default", "absent").expect("key");
        assert!(
            acc.core
                .endpoint_slice_positions(&unknown, EndpointSliceBackendKind::Service)
                .is_empty()
        );
    }

    #[test]
    fn core_service_pod_and_endpoint_slice_materialize_mesh_service() {
        let translation = translate_k8s_objects(
            &[
                service(),
                ready_pod("reviews-v1", "10.1.0.10"),
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.services.len(), 1);
        assert_eq!(mesh.services[0].name, "reviews");
        assert_eq!(mesh.services[0].ports[0].port, 9080);
        // The Service `targetPort` is captured for inbound backend resolution.
        assert_eq!(
            mesh.services[0].ports[0].target_port,
            Some(crate::modes::mesh::config::ServiceTargetPort::Number(9080))
        );
        assert_eq!(mesh.services[0].workloads.len(), 1);
        assert_eq!(mesh.workloads.len(), 1);
        assert_eq!(mesh.workloads[0].addresses, vec!["10.1.0.10"]);
        assert_eq!(
            mesh.workloads[0].spiffe_id.as_str(),
            "spiffe://cluster.local/ns/default/sa/reviews"
        );
    }

    #[test]
    fn source_only_ready_pod_materializes_identity_without_service_ref() {
        let mut dst = ready_pod("reviews-v1", "10.1.0.10");
        dst.metadata.uid = "11111111-1111-4111-8111-111111111111".to_string();

        let mut src = ready_pod("src-a", "10.1.0.20");
        src.metadata.uid = "22222222-2222-4222-8222-222222222222".to_string();
        src.spec["serviceAccountName"] = json!("src-a");
        src.metadata
            .labels
            .insert("app".to_string(), "src-a".to_string());

        let translation = translate_k8s_objects(
            &[
                service(),
                dst,
                src,
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.services.len(), 1);
        assert_eq!(mesh.services[0].workloads.len(), 1);
        assert_eq!(mesh.workloads.len(), 2);

        let source = mesh
            .workloads
            .iter()
            .find(|workload| {
                workload.pod_uid.as_deref() == Some("22222222-2222-4222-8222-222222222222")
            })
            .expect("source-only pod identity workload");
        assert_eq!(
            source.spiffe_id.as_str(),
            "spiffe://cluster.local/ns/default/sa/src-a"
        );
        assert_eq!(
            source.selector.labels.get("app").map(String::as_str),
            Some("src-a")
        );
        assert!(source.addresses.is_empty());
        assert!(source.ports.is_empty());
        assert!(
            mesh.services[0]
                .workloads
                .iter()
                .all(|workload| workload.spiffe_id != source.spiffe_id),
            "source-only identity workload must not be added to service workload refs"
        );
    }

    #[test]
    fn workload_port_protocol_classifies_udp_distinctly() {
        // A K8s Service `protocol: UDP` port must map to the distinct `Udp`
        // transport, NOT the `Unknown` (HTTP-family) bucket it was silently
        // swallowed into before. TCP keeps mapping to `Tcp`; an unknown
        // transport (e.g. SCTP) still falls through to `Unknown`.
        assert_eq!(workload_port_protocol(Some("UDP")), AppProtocol::Udp);
        assert_eq!(workload_port_protocol(Some("udp")), AppProtocol::Udp);
        assert_eq!(workload_port_protocol(Some("TCP")), AppProtocol::Tcp);
        assert_eq!(workload_port_protocol(None), AppProtocol::Tcp);
        assert_eq!(workload_port_protocol(Some("SCTP")), AppProtocol::Unknown);
    }

    #[test]
    fn service_app_protocol_l4_udp_overrides_l7_name_and_appprotocol_hints() {
        // L4 `protocol: UDP` must WIN over any L7 appProtocol / port-name hint:
        // a UDP port carrying `appProtocol: http` or a name like `http3` is still
        // the UDP transport (the hint describes what rides OVER UDP, not the
        // transport), so it must classify `Udp` and partition out of HTTP route
        // materialization rather than becoming HTTP-family.
        let udp_with_http_appprotocol = json!({
            "name": "metrics",
            "port": 8125,
            "protocol": "UDP",
            "appProtocol": "http"
        });
        assert_eq!(
            service_app_protocol(&udp_with_http_appprotocol, Some("metrics")),
            AppProtocol::Udp,
            "protocol: UDP must override an appProtocol: http hint"
        );

        let udp_named_http3 = json!({
            "name": "http3",
            "port": 443,
            "protocol": "UDP"
        });
        assert_eq!(
            service_app_protocol(&udp_named_http3, Some("http3")),
            AppProtocol::Udp,
            "protocol: UDP must override an http3 port-name hint"
        );

        // Regression guard: a TCP port keeps the long-standing hint-override
        // convention (a `protocol: TCP` port named `http` is an HTTP listener),
        // so only Udp pre-empts the L7 hint — not every L4 protocol.
        let tcp_named_http = json!({
            "name": "http",
            "port": 80,
            "protocol": "TCP"
        });
        assert_eq!(
            service_app_protocol(&tcp_named_http, Some("http")),
            AppProtocol::Http,
            "protocol: TCP must stay hint-overridable (http name → HTTP)"
        );

        // And a UDP port with NO HTTP hint still classifies Udp via the L4 field.
        let bare_udp = json!({ "name": "dns", "port": 53, "protocol": "UDP" });
        assert_eq!(
            service_app_protocol(&bare_udp, Some("dns")),
            AppProtocol::Udp
        );
    }

    #[test]
    fn core_service_udp_port_translates_to_udp_app_protocol() {
        // End-to-end: a K8s Service with a `protocol: UDP` port (no
        // HTTP-classifying appProtocol/name hint) materializes a mesh service
        // whose port carries `AppProtocol::Udp` — so it partitions out of HTTP
        // route materialization instead of being mis-routed as HTTP.
        let udp_service = object(
            "Service",
            "default",
            "dns",
            json!({
                "ports": [{
                    "name": "dns",
                    "port": 53,
                    "targetPort": 53,
                    "protocol": "UDP"
                }]
            }),
        );
        let translation = translate_k8s_objects(
            &[udp_service, ready_pod("dns-v1", "10.1.0.11"), {
                let mut slice = endpoint_slice(vec![("dns-v1", "10.1.0.11")]);
                slice.metadata.name = "dns-abc".to_string();
                slice
                    .metadata
                    .labels
                    .insert("kubernetes.io/service-name".to_string(), "dns".to_string());
                slice.spec["ports"] = json!([{"name": "dns", "port": 53}]);
                slice
            }],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        let svc = mesh
            .services
            .iter()
            .find(|s| s.name == "dns")
            .expect("dns service materialized");
        assert_eq!(svc.ports[0].port, 53);
        assert_eq!(
            svc.ports[0].protocol,
            AppProtocol::Udp,
            "Service protocol: UDP port must classify as AppProtocol::Udp"
        );
    }

    #[test]
    fn auto_workload_refuses_target_ref_into_another_namespace() {
        // The EndpointSlice controller never names another namespace's Pod, so
        // a slice that does cannot lend that Pod's identity to the Service
        // (issue #6123).
        let mut pod = ready_pod("reviews-v1", "10.1.0.10");
        pod.metadata.namespace = "workloads".to_string();
        let mut slice = endpoint_slice(vec![("reviews-v1", "10.1.0.10")]);
        slice.spec["endpoints"][0]["targetRef"]["namespace"] = json!("workloads");

        let translation = translate_k8s_objects(&[service(), pod, slice], options())
            .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.services.len(), 1);
        assert_eq!(mesh.services[0].namespace, "default");
        assert!(mesh.services[0].workloads.is_empty());
        assert!(mesh.workloads.is_empty());
        let warned = translation
            .warnings
            .iter()
            .any(|warning| warning.contains("1 name a Pod outside the Service's namespace"));
        assert!(warned, "{:?}", translation.warnings);
    }

    #[test]
    fn auto_workload_merges_addresses_from_multiple_endpoint_slices() {
        let mut ipv4_slice = endpoint_slice(vec![("reviews-v1", "10.1.0.10")]);
        ipv4_slice.metadata.name = "reviews-ipv4".to_string();
        let mut ipv6_slice = endpoint_slice(vec![("reviews-v1", "fd00::10")]);
        ipv6_slice.metadata.name = "reviews-ipv6".to_string();
        ipv6_slice.spec["addressType"] = json!("IPv6");
        // A dual-stack Pod reports both families in `status.podIPs`; each
        // slice address must be one of them (issue #6123).
        let mut pod = ready_pod("reviews-v1", "10.1.0.10");
        pod.status["podIPs"] = json!([{"ip": "10.1.0.10"}, {"ip": "fd00::10"}]);

        let translation =
            translate_k8s_objects(&[service(), pod, ipv4_slice, ipv6_slice], options())
                .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.workloads.len(), 1);
        assert_eq!(
            mesh.workloads[0].addresses,
            vec!["10.1.0.10".to_string(), "fd00::10".to_string()]
        );
        assert_eq!(mesh.services[0].workloads.len(), 1);
    }

    #[test]
    fn replicated_pods_with_same_service_account_keep_distinct_workload_refs() {
        let translation = translate_k8s_objects(
            &[
                service(),
                ready_pod("reviews-v1", "10.1.0.10"),
                ready_pod("reviews-v2", "10.1.0.11"),
                endpoint_slice(vec![
                    ("reviews-v1", "10.1.0.10"),
                    ("reviews-v2", "10.1.0.11"),
                ]),
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.workloads.len(), 2);
        assert_eq!(mesh.services[0].workloads.len(), 2);
        assert_eq!(
            mesh.services[0].workloads[0].spiffe_id, mesh.services[0].workloads[1].spiffe_id,
            "replicated Pods share the same service-account SPIFFE ID"
        );
        let addresses: Vec<&str> = mesh
            .workloads
            .iter()
            .flat_map(|workload| workload.addresses.iter().map(String::as_str))
            .collect();
        assert_eq!(addresses, vec!["10.1.0.10", "10.1.0.11"]);
    }

    #[test]
    fn pod_without_ready_condition_is_not_surfaced() {
        let mut pod = ready_pod("reviews-v1", "10.1.0.10");
        pod.status = json!({
            "phase": "Running",
            "podIP": "10.1.0.10",
            "conditions": [{"type": "Ready", "status": "False"}]
        });

        let translation = translate_k8s_objects(
            &[
                service(),
                pod,
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.services[0].workloads.len(), 0);
        assert_eq!(mesh.workloads.len(), 0);
    }

    #[test]
    fn pod_with_deletion_timestamp_is_not_surfaced() {
        let mut pod = ready_pod("reviews-v1", "10.1.0.10");
        pod.metadata.deletion_timestamp = Some("2026-05-14T12:00:00Z".to_string());

        let translation = translate_k8s_objects(
            &[
                service(),
                pod,
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.services[0].workloads.len(), 0);
        assert_eq!(mesh.workloads.len(), 0);
    }

    #[test]
    fn endpoint_slice_ready_false_is_not_surfaced() {
        let mut slice = endpoint_slice(vec![("reviews-v1", "10.1.0.10")]);
        slice.spec["endpoints"][0]["conditions"]["ready"] = json!(false);

        let translation = translate_k8s_objects(
            &[service(), ready_pod("reviews-v1", "10.1.0.10"), slice],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.services[0].workloads.len(), 0);
        assert_eq!(mesh.workloads.len(), 0);
    }

    #[test]
    fn endpoint_slice_terminating_is_not_surfaced() {
        let mut slice = endpoint_slice(vec![("reviews-v1", "10.1.0.10")]);
        slice.spec["endpoints"][0]["conditions"]["terminating"] = json!(true);

        let translation = translate_k8s_objects(
            &[service(), ready_pod("reviews-v1", "10.1.0.10"), slice],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.services[0].workloads.len(), 0);
        assert_eq!(mesh.workloads.len(), 0);
    }

    #[test]
    fn node_topology_labels_project_workload_locality() {
        let mut node = object("Node", "default", "node-a", json!({}));
        node.metadata.namespace = "default".to_string();
        node.metadata.labels.insert(
            "topology.kubernetes.io/region".to_string(),
            "us-east1".to_string(),
        );
        node.metadata.labels.insert(
            "topology.kubernetes.io/zone".to_string(),
            "us-east1-b".to_string(),
        );

        let translation = translate_k8s_objects(
            &[
                node,
                service(),
                ready_pod("reviews-v1", "10.1.0.10"),
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(
            mesh.workloads[0].locality.as_deref(),
            Some("us-east1/us-east1-b")
        );
    }

    #[test]
    fn cluster_scoped_node_survives_namespace_filter_for_pod_discovery() {
        let mut node = object("Node", "", "node-a", json!({}));
        node.metadata.labels.insert(
            "topology.kubernetes.io/region".to_string(),
            "us-east1".to_string(),
        );
        node.metadata.labels.insert(
            "topology.kubernetes.io/zone".to_string(),
            "us-east1-b".to_string(),
        );
        let mut service = service();
        service.metadata.namespace = "prod".to_string();
        let mut pod = ready_pod("reviews-v1", "10.1.0.10");
        pod.metadata.namespace = "prod".to_string();
        let mut slice = endpoint_slice(vec![("reviews-v1", "10.1.0.10")]);
        slice.metadata.namespace = "prod".to_string();
        slice.spec["endpoints"][0]["targetRef"]["namespace"] = json!("prod");

        let translation = translate_k8s_objects(
            &[node, service, pod, slice],
            K8sTranslationOptions::new(
                "prod".to_string(),
                TrustDomain::new("cluster.local").expect("test trust domain"),
            )
            .with_source_namespaces(vec!["prod".to_string()])
            .with_pod_discovery_enabled(true),
        )
        .expect("core translation succeeds");

        assert_eq!(translation.config.known_namespaces, vec!["prod"]);
        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(
            mesh.workloads[0].locality.as_deref(),
            Some("us-east1/us-east1-b")
        );
    }

    #[test]
    fn endpoint_zone_without_node_region_does_not_emit_locality() {
        let mut slice = endpoint_slice(vec![("reviews-v1", "10.1.0.10")]);
        slice.spec["endpoints"][0]["zone"] = json!("us-east1-b");

        let translation = translate_k8s_objects(
            &[service(), ready_pod("reviews-v1", "10.1.0.10"), slice],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.workloads[0].locality, None);
    }

    #[test]
    fn explicit_workload_entry_overrides_auto_pod_workload() {
        let workload_entry = K8sObject {
            kind: "WorkloadEntry".to_string(),
            api_version: "networking.istio.io/v1".to_string(),
            metadata: K8sMetadata {
                name: "vm-reviews".to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec: json!({
                "service": "reviews",
                "address": "10.2.0.1",
                "serviceAccount": "reviews"
            }),
            status: Value::Object(serde_json::Map::new()),
        };

        let translation = translate_k8s_objects(
            &[
                service(),
                ready_pod("reviews-v1", "10.1.0.10"),
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
                workload_entry,
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.workloads.len(), 1);
        assert_eq!(mesh.workloads[0].addresses, vec!["10.2.0.1"]);
        assert_eq!(mesh.services[0].workloads.len(), 1);
    }

    #[test]
    fn explicit_workload_entry_qualified_service_overrides_auto_pod_workload() {
        let workload_entry = K8sObject {
            kind: "WorkloadEntry".to_string(),
            api_version: "networking.istio.io/v1".to_string(),
            metadata: K8sMetadata {
                name: "vm-reviews".to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec: json!({
                "service": "reviews.default.svc.cluster.local",
                "address": "10.2.0.1",
                "serviceAccount": "reviews"
            }),
            status: Value::Object(serde_json::Map::new()),
        };

        let translation = translate_k8s_objects(
            &[
                service(),
                ready_pod("reviews-v1", "10.1.0.10"),
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
                workload_entry,
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.workloads.len(), 1);
        assert_eq!(mesh.workloads[0].addresses, vec!["10.2.0.1"]);
        assert_eq!(mesh.services[0].workloads.len(), 1);
    }

    #[test]
    fn explicit_workload_entry_same_namespace_service_host_overrides_auto_pod_workload() {
        let workload_entry = K8sObject {
            kind: "WorkloadEntry".to_string(),
            api_version: "networking.istio.io/v1".to_string(),
            metadata: K8sMetadata {
                name: "vm-reviews".to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec: json!({
                "service": "reviews.default",
                "address": "10.2.0.1",
                "serviceAccount": "reviews"
            }),
            status: Value::Object(serde_json::Map::new()),
        };

        let translation = translate_k8s_objects(
            &[
                service(),
                ready_pod("reviews-v1", "10.1.0.10"),
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
                workload_entry,
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.workloads.len(), 1);
        assert_eq!(mesh.workloads[0].addresses, vec!["10.2.0.1"]);
        assert_eq!(mesh.services[0].workloads.len(), 1);
    }

    #[test]
    fn explicit_service_entry_overrides_auto_service() {
        let service_entry = K8sObject {
            kind: "ServiceEntry".to_string(),
            api_version: "networking.istio.io/v1".to_string(),
            metadata: K8sMetadata {
                name: "manual-reviews".to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec: json!({
                "hosts": ["reviews.default.svc.cluster.local"],
                "ports": [{"number": 9080, "name": "http", "protocol": "HTTP"}]
            }),
            status: Value::Object(serde_json::Map::new()),
        };

        let translation = translate_k8s_objects(
            &[
                service(),
                ready_pod("reviews-v1", "10.1.0.10"),
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
                service_entry,
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert!(mesh.services.is_empty());
        assert_eq!(mesh.service_entries.len(), 1);
    }

    #[test]
    fn explicit_service_entry_same_namespace_service_host_overrides_auto_service() {
        let service_entry = K8sObject {
            kind: "ServiceEntry".to_string(),
            api_version: "networking.istio.io/v1".to_string(),
            metadata: K8sMetadata {
                name: "manual-reviews".to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec: json!({
                "hosts": ["reviews.default"],
                "ports": [{"number": 9080, "name": "http", "protocol": "HTTP"}]
            }),
            status: Value::Object(serde_json::Map::new()),
        };

        let translation = translate_k8s_objects(
            &[
                service(),
                ready_pod("reviews-v1", "10.1.0.10"),
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
                service_entry,
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert!(mesh.services.is_empty());
        assert_eq!(mesh.service_entries.len(), 1);
    }

    #[test]
    fn explicit_service_entry_cross_namespace_service_host_does_not_override_auto_service() {
        let service_entry = K8sObject {
            kind: "ServiceEntry".to_string(),
            api_version: "networking.istio.io/v1".to_string(),
            metadata: K8sMetadata {
                name: "manual-reviews".to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec: json!({
                "hosts": ["reviews.prod.svc.cluster.local"],
                "ports": [{"number": 9080, "name": "http", "protocol": "HTTP"}]
            }),
            status: Value::Object(serde_json::Map::new()),
        };
        let mut prod_service = service();
        prod_service.metadata.namespace = "prod".to_string();
        let mut prod_pod = ready_pod("reviews-v1", "10.1.0.10");
        prod_pod.metadata.namespace = "prod".to_string();
        let mut prod_slice = endpoint_slice(vec![("reviews-v1", "10.1.0.10")]);
        prod_slice.metadata.namespace = "prod".to_string();
        prod_slice.spec["endpoints"][0]["targetRef"]["namespace"] = json!("prod");

        let translation = translate_k8s_objects(
            &[prod_service, prod_pod, prod_slice, service_entry],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.services.len(), 1);
        assert_eq!(mesh.services[0].name, "reviews");
        assert_eq!(mesh.services[0].namespace, "prod");
        assert_eq!(mesh.service_entries.len(), 1);
    }

    #[test]
    fn service_entry_name_matching_service_does_not_override_unrelated_hosts() {
        let service_entry = K8sObject {
            kind: "ServiceEntry".to_string(),
            api_version: "networking.istio.io/v1".to_string(),
            metadata: K8sMetadata {
                name: "reviews".to_string(),
                uid: String::new(),
                namespace: "default".to_string(),
                generation: None,
                labels: HashMap::new(),
                creation_timestamp: None,
                deletion_timestamp: None,
                annotations: HashMap::new(),
            },
            spec: json!({
                "hosts": ["api.external.example.com"],
                "ports": [{"number": 443, "name": "https", "protocol": "HTTPS"}]
            }),
            status: Value::Object(serde_json::Map::new()),
        };

        let translation = translate_k8s_objects(
            &[
                service(),
                ready_pod("reviews-v1", "10.1.0.10"),
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
                service_entry,
            ],
            options(),
        )
        .expect("core translation succeeds");

        let mesh = translation.config.mesh.expect("mesh config");
        assert_eq!(mesh.services.len(), 1);
        assert_eq!(mesh.services[0].name, "reviews");
        assert_eq!(mesh.service_entries.len(), 1);
    }

    #[test]
    fn pod_discovery_is_disabled_by_default() {
        let translation = translate_k8s_objects(
            &[
                service(),
                ready_pod("reviews-v1", "10.1.0.10"),
                endpoint_slice(vec![("reviews-v1", "10.1.0.10")]),
            ],
            K8sTranslationOptions::new(
                "default".to_string(),
                TrustDomain::new("cluster.local").expect("test trust domain"),
            )
            .with_source_namespaces(Vec::new()),
        )
        .expect("translation succeeds");

        assert!(translation.config.mesh.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn core_translation_10k_pod_fixture_stays_under_memory_budget() {
        let mut objects = Vec::with_capacity(10_102);
        objects.push(service());
        for node_index in 0..2 {
            let mut node = object("Node", "default", &format!("node-{node_index}"), json!({}));
            node.metadata.labels.insert(
                "topology.kubernetes.io/region".to_string(),
                "us-east1".to_string(),
            );
            node.metadata.labels.insert(
                "topology.kubernetes.io/zone".to_string(),
                format!("us-east1-{node_index}"),
            );
            objects.push(node);
        }
        for pod_index in 0..10_000 {
            let mut pod = ready_pod(
                &format!("reviews-{pod_index}"),
                &format!("10.42.{}.{}", pod_index / 250, pod_index % 250),
            );
            pod.spec["nodeName"] = json!(format!("node-{}", pod_index % 2));
            objects.push(pod);
        }
        for slice_index in 0..100 {
            let endpoints: Vec<Value> = (0..100)
                .map(|offset| {
                    let pod_index = slice_index * 100 + offset;
                    json!({
                        "addresses": [format!("10.42.{}.{}", pod_index / 250, pod_index % 250)],
                        "targetRef": {
                            "kind": "Pod",
                            "name": format!("reviews-{pod_index}"),
                            "namespace": "default"
                        },
                        "conditions": {"ready": true}
                    })
                })
                .collect();
            let mut slice = object(
                "EndpointSlice",
                "default",
                &format!("reviews-{slice_index}"),
                json!({
                    "addressType": "IPv4",
                    "endpoints": endpoints,
                    "ports": [{"name": "http", "port": 9080}]
                }),
            );
            slice.metadata.labels.insert(
                "kubernetes.io/service-name".to_string(),
                "reviews".to_string(),
            );
            objects.push(slice);
        }

        let translation =
            translate_k8s_objects(&objects, options()).expect("10k pod translation succeeds");
        let mesh = translation.config.mesh.expect("mesh config");

        assert_eq!(mesh.services.len(), 1);
        assert_eq!(mesh.workloads.len(), 10_000);
        assert!(
            peak_rss_bytes() < 2 * 1024 * 1024 * 1024,
            "synthetic 10k-pod translation should keep peak RSS below 2 GiB"
        );
    }

    #[cfg(target_os = "linux")]
    fn peak_rss_bytes() -> u64 {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
        // SAFETY: getrusage initializes the provided rusage struct on success.
        let result = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
        if result != 0 {
            return 0;
        }
        // SAFETY: result == 0 means getrusage initialized usage.
        let usage = unsafe { usage.assume_init() };
        (usage.ru_maxrss as u64) * 1024
    }
}
